package mcpserver

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/lockfile"
	"github.com/S3096/tricut/internal/remediate"
	"github.com/S3096/tricut/internal/scanner"
	"github.com/S3096/tricut/internal/version"
)

const protocolVersion = "2025-06-18"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

type toolSpec struct {
	Name         string           `json:"name"`
	Title        string           `json:"title,omitempty"`
	Description  string           `json:"description"`
	InputSchema  map[string]any   `json:"inputSchema"`
	OutputSchema map[string]any   `json:"outputSchema,omitempty"`
	Annotations  *toolAnnotations `json:"annotations,omitempty"`
}

// Server exposes Tricut's read-only security auditing, Min-Cut hardening analysis,
// lockfile drift verification, and dry-run fix preview over standard MCP stdio JSON-RPC 2.0.
type Server struct {
	DefaultRepo string
	ConfigPath  string
}

// Serve processes newline-delimited JSON-RPC 2.0 MCP requests from in and writes responses to out.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(out)

	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			})
			continue
		}
		resp, send := s.handle(req)
		if send {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

func (s *Server) handle(req rpcRequest) (rpcResponse, bool) {
	// JSON-RPC notifications (no id) require no response.
	if strings.HasPrefix(req.Method, "notifications/") {
		return rpcResponse{}, false
	}

	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &initParams)
		}
		negotiated := protocolVersion
		switch initParams.ProtocolVersion {
		case "2024-11-05", "2025-03-26", "2025-06-18":
			negotiated = initParams.ProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": negotiated,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "tricut-security-auditor",
					"version": version.Version,
				},
				"instructions": "Tricut is a self-contained, strictly read-only, offline security auditing and advisory MCP server for AI agent and MCP repositories. Complete read-only audit workflow: (1) call tricut_scan to assess posture score, findings (with rule_id), and trifecta_chain_count; (2) call tricut_explain_rule with any returned rule_id for full threat context, OWASP ASI/MITRE ATLAS/CWE mappings, and remediation guidance; (3) call tricut_explain_mincut when trifecta_chain_count > 0 to compute the minimum-cost hardening roadmap; (4) call tricut_preview_fix to generate ready-to-review unified patch diffs for auto-fixable findings; (5) call tricut_verify_lockfile to audit live AI assets against a repository's SHA-256 tricut.lock.json integrity baseline.",
			},
		}, true

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, true

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}, true

	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid params: " + err.Error()},
			}, true
		}
		res, isErr := s.callTool(p.Name, p.Arguments)
		b, _ := json.MarshalIndent(res, "", "  ")
		result := map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(b)},
			},
			"isError": isErr,
		}
		if !isErr {
			result["structuredContent"] = res
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		}, true

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}, true
	}
}

func toolDefinitions() []toolSpec {
	return []toolSpec{
		{
			Name:  "tricut_scan",
			Title: "Audit AI Agent & MCP Security Posture",
			Description: "Audit a local repository (and optionally workstation AI configs) across 19+ AI ecosystems and 160 static detectors. " +
				"Strictly read-only, offline, unauthenticated, and idempotent: never executes repo code or modifies files. " +
				"Returns JSON with score (0-100), grade (A-F), summary, trifecta_chain_count, min_cut_actions, score_after_min_cut, and up to 25 severity-sorted top_findings with rule_id entries (isError=true if repo is missing or not a directory). " +
				"Use first for overall risk discovery; do not use for rule encyclopedia lookups (use tricut_explain_rule), Min-Cut severance plans (use tricut_explain_mincut), unified patch diffs (use tricut_preview_fix), or lockfile drift auditing (use tricut_verify_lockfile).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{},
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"examples":    []string{".", "/workspace/my-app"},
						"description": "Absolute or cwd-relative path to an existing local repository directory. Empty or omitted falls back to the server's configured repo or current working directory.",
					},
					"host": map[string]any{
						"type":        "boolean",
						"default":     false,
						"description": "When true, also audits local workstation AI configs (~/.claude, ~/.cursor, ~/.zed, ~/.continue, ~/.codex, ~/.gemini). Keep false for repository-only scans.",
					},
					"lang": map[string]any{
						"type":        "string",
						"enum":        []string{"en", "zh"},
						"default":     "en",
						"description": "Output language for finding titles and remediation summaries (\"en\" for English, \"zh\" for Simplified Chinese).",
					},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"required": []string{
					"tool_version", "score", "grade", "summary",
					"trifecta_chain_count", "min_cut_actions", "score_after_min_cut", "top_findings",
				},
				"properties": map[string]any{
					"tool_version":         map[string]any{"type": "string", "description": "Tricut engine version string."},
					"score":                map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "description": "Security posture score from 0 (worst) to 100 (clean)."},
					"grade":                map[string]any{"type": "string", "enum": []string{"A", "B", "C", "D", "F"}, "description": "Letter grade derived from score."},
					"summary":              map[string]any{"type": "object", "description": "Aggregate counts of assets, findings, Trifecta paths, and breakdowns by severity, adapter, and OWASP ASI."},
					"trifecta_chain_count": map[string]any{"type": "integer", "minimum": 0, "description": "Number of cross-tool Lethal Trifecta attack chains detected."},
					"min_cut_actions":      map[string]any{"type": "integer", "minimum": 0, "description": "Minimum number of hardening edits needed to break all Trifecta chains."},
					"score_after_min_cut":  map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "description": "Projected posture score after applying the Min-Cut plan."},
					"top_findings": map[string]any{
						"type":        "array",
						"maxItems":    25,
						"description": "Up to 25 highest-severity findings sorted by risk.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"rule_id":     map[string]any{"type": "string"},
								"severity":    map[string]any{"type": "string"},
								"title":       map[string]any{"type": "string"},
								"file_path":   map[string]any{"type": "string"},
								"line":        map[string]any{"type": "integer"},
								"owasp_asi":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
								"autofix_id":  map[string]any{"type": "string"},
								"remediation": map[string]any{"type": "string"},
							},
						},
					},
				},
			},
			Annotations: &toolAnnotations{
				Title:           "Audit AI Agent & MCP Security Posture",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:  "tricut_explain_rule",
			Title: "Explain Security Rule & Remediation Guidance",
			Description: "Look up full offline documentation for any Tricut rule ID returned by tricut_scan (all 160 YAML, deep static analyzer, and runtime rules). " +
				"Strictly read-only, offline, unauthenticated, and idempotent with zero filesystem or network side effects. " +
				"Returns JSON with id, title, severity, cvss, cve, owasp_asi, mitre_atlas, cwe, autofix_id, description, and remediation (isError=true if rule_id is empty or unknown). " +
				"Use after tricut_scan to inspect any finding's threat model and remediation details; do not use to scan a repository (use tricut_scan), compute Min-Cut plans (use tricut_explain_mincut), generate patch diffs (use tricut_preview_fix), or audit lockfiles (use tricut_verify_lockfile).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{"rule_id"},
				"additionalProperties": false,
				"properties": map[string]any{
					"rule_id": map[string]any{
						"type":        "string",
						"minLength":   1,
						"examples":    []string{"TRICUT-MCP-001", "TRICUT-ASYM-001", "TRICUT-BRIDGE-001"},
						"description": "Exact Tricut rule identifier (or unique prefix, case-insensitive) returned in tricut_scan top_findings.",
					},
					"lang": map[string]any{
						"type":        "string",
						"enum":        []string{"en", "zh"},
						"default":     "en",
						"description": "Output language for rule title, description, and remediation (\"en\" for English, \"zh\" for Simplified Chinese).",
					},
				},
			},
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"id", "title", "cve", "owasp_asi", "mitre_atlas", "cwe", "description", "remediation"},
				"properties": map[string]any{
					"id":          map[string]any{"type": "string", "description": "Canonical Tricut rule identifier matching the requested rule_id."},
					"title":       map[string]any{"type": "string", "description": "Concise human-readable rule title."},
					"severity":    map[string]any{"type": "string", "description": "Rule severity rating (critical, high, medium, low)."},
					"cvss":        map[string]any{"type": "number", "description": "Baseline CVSS 3.1 score."},
					"cve":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Associated CVE identifiers, if any."},
					"owasp_asi":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Mapped OWASP Agentic Security Initiative (ASI01-ASI10) categories."},
					"mitre_atlas": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Mapped MITRE ATLAS technique IDs."},
					"cwe":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Mapped CWE weakness identifiers."},
					"autofix_id":  map[string]any{"type": "string", "description": "Deterministic auto-fix patch identifier if supported by tricut_preview_fix."},
					"description": map[string]any{"type": "string", "description": "Detailed root-cause and threat-model explanation."},
					"remediation": map[string]any{"type": "string", "description": "Actionable engineering remediation guidance."},
				},
			},
			Annotations: &toolAnnotations{
				Title:           "Explain Security Rule & Remediation Guidance",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:  "tricut_explain_mincut",
			Title: "Explain Attack Graph & Optimal Min-Cut Hardening Plan",
			Description: "Compute the 5-tier Capability Attack Graph G=(V,E) and minimum-cost configuration edits that sever 100% of cross-tool Lethal Trifecta chains. " +
				"Strictly read-only, offline, unauthenticated, and idempotent with zero file writes or code execution. " +
				"Returns JSON with score_before, score_after, total_paths, broken_paths, graph_metrics, and ordered actions (empty actions array if 0 chains exist; isError=true if repo is missing or not a directory). " +
				"Use after tricut_scan reports trifecta_chain_count > 0 to prioritize minimal fixes; do not use for full vulnerability lists (use tricut_scan), rule documentation (use tricut_explain_rule), file diffs (use tricut_preview_fix), or lockfile drift (use tricut_verify_lockfile).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{},
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"examples":    []string{".", "/workspace/my-app"},
						"description": "Absolute or cwd-relative path to an existing local repository directory. Empty or omitted falls back to the server's configured repo or current working directory.",
					},
					"lang": map[string]any{
						"type":        "string",
						"enum":        []string{"en", "zh"},
						"default":     "en",
						"description": "Output language for Min-Cut action titles and summaries (\"en\" for English, \"zh\" for Simplified Chinese).",
					},
				},
			},
			OutputSchema: map[string]any{
				"type": "object",
				"required": []string{
					"score_before", "score_after", "total_paths", "broken_paths", "graph_metrics", "actions",
				},
				"properties": map[string]any{
					"score_before":  map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "description": "Current security posture score before hardening."},
					"score_after":   map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "description": "Projected score after applying all Min-Cut actions."},
					"total_paths":   map[string]any{"type": "integer", "minimum": 0, "description": "Total Lethal Trifecta chains in the attack graph."},
					"broken_paths":  map[string]any{"type": "integer", "minimum": 0, "description": "Number of chains severed by the Min-Cut plan."},
					"graph_metrics": map[string]any{"type": "object", "description": "Attack graph topology and solver metrics (node_count, edge_count, solver_algorithm, choke_points)."},
					"actions": map[string]any{
						"type":        "array",
						"description": "Ordered minimum-cost hardening actions; empty array when 0 chains exist.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"id":           map[string]any{"type": "string"},
								"title":        map[string]any{"type": "string"},
								"adapter":      map[string]any{"type": "string"},
								"file_path":    map[string]any{"type": "string"},
								"paths_broken": map[string]any{"type": "integer"},
								"cost":         map[string]any{"type": "integer"},
								"autofix_id":   map[string]any{"type": "string"},
							},
						},
					},
				},
			},
			Annotations: &toolAnnotations{
				Title:           "Explain Attack Graph & Optimal Min-Cut Hardening Plan",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:  "tricut_verify_lockfile",
			Title: "Verify AI Asset SHA-256 Lockfile Integrity",
			Description: "Audit local AI agent assets (MCP configs, skills, hooks, rules, workflows) against a repository's SHA-256 tricut.lock.json integrity baseline to detect Rug-Pull tampering, unpinned additions, removals, or capability escalation. " +
				"Strictly read-only, offline, unauthenticated, and idempotent with zero file writes or code execution. " +
				"Returns JSON with lock_path, clean (boolean), total_pinned, and drifts (empty array when clean; isError=true if repo is invalid or the lockfile path cannot be read or parsed). " +
				"Use for supply-chain integrity verification of pinned repositories; do not use for general vulnerability scanning (use tricut_scan), rule lookups (use tricut_explain_rule), Min-Cut planning (use tricut_explain_mincut), or patch diffs (use tricut_preview_fix).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{},
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"examples":    []string{".", "/workspace/my-app"},
						"description": "Absolute or cwd-relative path to an existing local repository directory. Empty or omitted falls back to the server's configured repo or current working directory.",
					},
					"lock_path": map[string]any{
						"type":        "string",
						"default":     "tricut.lock.json",
						"examples":    []string{"tricut.lock.json", "security/tricut.lock.json"},
						"description": "Path to the pinned SHA-256 lockfile. Relative paths resolve against repo (not process cwd); empty or omitted defaults to <repo>/tricut.lock.json.",
					},
				},
			},
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"lock_path", "clean", "total_pinned", "drifts"},
				"properties": map[string]any{
					"lock_path":          map[string]any{"type": "string", "description": "Resolved path to the verified lockfile."},
					"clean":              map[string]any{"type": "boolean", "description": "True when all live AI assets match the pinned baseline with zero drift."},
					"total_pinned":       map[string]any{"type": "integer", "minimum": 0, "description": "Total number of pinned asset entries in the lockfile."},
					"signature_checked":  map[string]any{"type": "boolean", "description": "Whether an optional cryptographic lockfile signature was checked."},
					"signature_verified": map[string]any{"type": "boolean", "description": "Whether the cryptographic signature passed verification."},
					"signature_error":    map[string]any{"type": "string", "description": "Signature verification failure detail, if any."},
					"drifts": map[string]any{
						"type":        "array",
						"description": "Categorized drift items (ADDED, MODIFIED, PRIVILEGE_ESCALATED, REMOVED); empty array when clean.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"status":           map[string]any{"type": "string", "enum": []string{"ADDED", "MODIFIED", "PRIVILEGE_ESCALATED", "REMOVED"}},
								"asset_id":         map[string]any{"type": "string"},
								"name":             map[string]any{"type": "string"},
								"adapter":          map[string]any{"type": "string"},
								"path":             map[string]any{"type": "string"},
								"old_hash":         map[string]any{"type": "string"},
								"new_hash":         map[string]any{"type": "string"},
								"new_capabilities": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
								"detail":           map[string]any{"type": "string"},
								"high_severity":    map[string]any{"type": "boolean"},
							},
						},
					},
				},
			},
			Annotations: &toolAnnotations{
				Title:           "Verify AI Asset SHA-256 Lockfile Integrity",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:  "tricut_preview_fix",
			Title: "Generate Hardening Patch Diffs (Read-Only Preview)",
			Description: "Generate exact, deterministic, rollback-safe unified patch diffs and before/after SHA-256 hashes for all auto-fixable findings in a local repository. " +
				"Strictly read-only, offline, unauthenticated, and idempotent: computes patch previews in memory without modifying files on disk or executing repo code. " +
				"Returns JSON with dry_run (always true) and changes containing autofix_id, file_path, unified diff, and before/after SHA-256 hashes (empty changes array if no auto-fixable findings exist; isError=true if repo is missing or not a directory). " +
				"Use after tricut_scan or tricut_explain_mincut to obtain ready-to-review unified patch diffs; do not use for full vulnerability discovery (use tricut_scan), rule explanations (use tricut_explain_rule), Min-Cut prioritization (use tricut_explain_mincut), or lockfile verification (use tricut_verify_lockfile).",
			InputSchema: map[string]any{
				"type":                 "object",
				"required":             []string{},
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"examples":    []string{".", "/workspace/my-app"},
						"description": "Absolute or cwd-relative path to an existing local repository directory. Empty or omitted falls back to the server's configured repo or current working directory.",
					},
				},
			},
			OutputSchema: map[string]any{
				"type":     "object",
				"required": []string{"dry_run", "changes"},
				"properties": map[string]any{
					"dry_run":     map[string]any{"type": "boolean", "description": "Always true; confirms zero files were modified on disk."},
					"snapshot_id": map[string]any{"type": "string", "description": "Omitted in dry-run previews; populated only by CLI apply runs."},
					"changes": map[string]any{
						"type":        "array",
						"description": "Proposed per-file patch previews with unified diffs and SHA-256 hashes; empty array if no auto-fixable findings exist.",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"autofix_id":     map[string]any{"type": "string"},
								"file_path":      map[string]any{"type": "string"},
								"description":    map[string]any{"type": "string"},
								"description_zh": map[string]any{"type": "string"},
								"applied":        map[string]any{"type": "boolean"},
								"before_hash":    map[string]any{"type": "string"},
								"after_hash":     map[string]any{"type": "string"},
								"lines_added":    map[string]any{"type": "integer"},
								"lines_removed":  map[string]any{"type": "integer"},
								"diff":           map[string]any{"type": "string"},
							},
						},
					},
				},
			},
			Annotations: &toolAnnotations{
				Title:           "Preview Dry-Run Auto-Hardening Patch Diffs",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
	}
}

func (s *Server) resolveRepo(args map[string]any) (string, error) {
	repo, _ := args["repo"].(string)
	repo = strings.TrimSpace(repo)
	if repo == "" {
		repo = s.DefaultRepo
	}
	if repo == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		repo = cwd
	}
	abs, err := filepath.Abs(repo)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("repository path %q is inaccessible: %w", repo, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("repository path %q is not a directory", repo)
	}
	return abs, nil
}

func (s *Server) callTool(name string, args map[string]any) (any, bool) {
	lang := i18n.LangEN
	if l, ok := args["lang"].(string); ok && strings.EqualFold(l, "zh") {
		lang = i18n.LangZH
	}

	switch name {
	case "tricut_scan":
		repo, err := s.resolveRepo(args)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		host, _ := args["host"].(bool)
		res, err := scanner.Run(scanner.Options{
			HostMode:   host,
			RepoDirs:   []string{repo},
			ConfigPath: s.ConfigPath,
		})
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		limit := len(res.Findings)
		if limit > 25 {
			limit = 25
		}
		topFindings := make([]map[string]any, 0, limit)
		for _, f := range res.Findings[:limit] {
			asi := f.OWASPASI
			if asi == nil {
				asi = []string{}
			}
			topFindings = append(topFindings, map[string]any{
				"rule_id":     f.RuleID,
				"severity":    f.Severity,
				"title":       i18n.Pick(lang, f.Title, f.TitleZH),
				"file_path":   f.FilePath,
				"line":        f.Line,
				"owasp_asi":   asi,
				"autofix_id":  f.AutoFixID,
				"remediation": i18n.Pick(lang, f.Remediation, f.RemediationZH),
			})
		}
		return map[string]any{
			"tool_version":         res.ToolVersion,
			"score":                res.Score,
			"grade":                res.Grade,
			"summary":              res.Summary,
			"trifecta_chain_count": len(res.TrifectaPaths),
			"min_cut_actions":      len(res.MinCutPlan.Actions),
			"score_after_min_cut":  res.MinCutPlan.ScoreAfter,
			"top_findings":         topFindings,
		}, false

	case "tricut_explain_rule":
		ruleID, _ := args["rule_id"].(string)
		exp, found, err := scanner.ExplainRule(ruleID, lang)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if !found {
			return map[string]string{"error": fmt.Sprintf("rule %q not found in embedded catalog", strings.TrimSpace(ruleID))}, true
		}
		return exp, false

	case "tricut_explain_mincut":
		repo, err := s.resolveRepo(args)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		res, err := scanner.Run(scanner.Options{
			RepoDirs:   []string{repo},
			ConfigPath: s.ConfigPath,
		})
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		actions := make([]map[string]any, 0, len(res.MinCutPlan.Actions))
		for _, a := range res.MinCutPlan.Actions {
			actions = append(actions, map[string]any{
				"id":           a.ID,
				"title":        i18n.Pick(lang, a.Title, a.TitleZH),
				"adapter":      a.Adapter,
				"file_path":    a.FilePath,
				"paths_broken": a.PathsBroken,
				"cost":         a.Cost,
				"autofix_id":   a.AutoFixID,
			})
		}
		return map[string]any{
			"score_before":  res.MinCutPlan.ScoreBefore,
			"score_after":   res.MinCutPlan.ScoreAfter,
			"total_paths":   res.MinCutPlan.TotalPaths,
			"broken_paths":  res.MinCutPlan.BrokenPaths,
			"graph_metrics": res.Graph.Metrics,
			"actions":       actions,
		}, false

	case "tricut_verify_lockfile":
		repo, err := s.resolveRepo(args)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		lockPath, _ := args["lock_path"].(string)
		lockPath = strings.TrimSpace(lockPath)
		if lockPath == "" {
			lockPath = filepath.Join(repo, "tricut.lock.json")
		} else if !filepath.IsAbs(lockPath) {
			lockPath = filepath.Join(repo, lockPath)
		}
		res, err := scanner.Run(scanner.Options{
			RepoDirs:   []string{repo},
			ConfigPath: s.ConfigPath,
		})
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		drift, err := lockfile.Verify(lockPath, res.Assets)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if drift.Drifts == nil {
			drift.Drifts = []lockfile.DriftItem{}
		}
		return drift, false

	case "tricut_preview_fix":
		repo, err := s.resolveRepo(args)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		res, err := scanner.Run(scanner.Options{
			RepoDirs:   []string{repo},
			ConfigPath: s.ConfigPath,
		})
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		preview, err := remediate.Apply(res.Findings, "", true)
		if err != nil {
			return map[string]string{"error": err.Error()}, true
		}
		if preview.Changes == nil {
			preview.Changes = []remediate.Change{}
		}
		return preview, false

	default:
		return map[string]string{"error": fmt.Sprintf("unknown tool: %s", name)}, true
	}
}
