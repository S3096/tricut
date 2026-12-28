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

const protocolVersion = "2025-03-26"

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
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description"`
	InputSchema map[string]any   `json:"inputSchema"`
	Annotations *toolAnnotations `json:"annotations,omitempty"`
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
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "tricut-security-auditor",
					"version": version.Version,
				},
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
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(b)},
				},
				"isError": isErr,
			},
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
			Description: "Run a read-only, offline, zero-execution security audit of a local repository (and optionally workstation AI configs) across 19+ AI ecosystems and 128 detectors. " +
				"Returns JSON with score (0-100), grade (A-F), summary, trifecta_chain_count, min_cut_actions, score_after_min_cut, and up to 25 prioritized top_findings (or isError=true if the path is invalid). " +
				"Use this as the starting point to assess overall risk; follow up with tricut_explain_mincut for exact attack-graph severance plans, tricut_preview_fix for line-by-line patch diffs, or tricut_verify_lockfile for SHA-256 baseline drift checks.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"description": "Absolute or relative path to the local repository directory to audit (e.g. \"/workspace/my-app\"). Defaults to the server's configured repository or current working directory when omitted.",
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
			Annotations: &toolAnnotations{
				Title:           "Audit AI Agent & MCP Security Posture",
				ReadOnlyHint:    true,
				DestructiveHint: false,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
		},
		{
			Name:  "tricut_explain_mincut",
			Title: "Explain Attack Graph & Optimal Min-Cut Hardening Plan",
			Description: "Compute the 5-tier Capability Attack Graph G=(V,E) and the exact Minimum-Cut set of configuration edits that severs 100% of cross-tool Lethal Trifecta chains with minimal change cost. " +
				"Operates strictly read-only, offline, and idempotently with zero file modifications; returns JSON containing score_before, score_after, total_paths, broken_paths, graph_metrics, and ordered actions (empty actions list when 0 chains exist; isError=true if the repo path is inaccessible). " +
				"Use this after tricut_scan reports trifecta_chain_count > 0 to prioritize the smallest surgical fixes; use tricut_scan for full finding lists or tricut_preview_fix to inspect exact file diffs.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"description": "Absolute or relative path to the local repository directory to analyze (e.g. \"/workspace/my-app\"). Defaults to the server's configured repository or current working directory when omitted.",
					},
					"lang": map[string]any{
						"type":        "string",
						"enum":        []string{"en", "zh"},
						"default":     "en",
						"description": "Output language for Min-Cut action titles and summaries (\"en\" for English, \"zh\" for Simplified Chinese).",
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
			Description: "Verify local AI agent assets (MCP configs, skills, hooks, rules, workflows) against a pinned tricut.lock.json baseline to detect Rug-Pull tampering, unexpected file additions/removals, or silent capability escalation. " +
				"Operates strictly read-only, offline, and idempotently; returns a JSON drift report with clean (boolean) and categorized drift entries (returns isError=true if the lockfile does not exist or cannot be parsed). " +
				"Use this for supply-chain integrity verification when a tricut.lock.json baseline already exists; do not use it for general vulnerability scanning (use tricut_scan instead).",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"description": "Absolute or relative path to the local repository directory to verify (e.g. \"/workspace/my-app\"). Defaults to the server's configured repository or current working directory when omitted.",
					},
					"lock_path": map[string]any{
						"type":        "string",
						"default":     "tricut.lock.json",
						"description": "Path to the pinned SHA-256 lockfile to verify against (e.g. \"/workspace/my-app/tricut.lock.json\"). Defaults to <repo>/tricut.lock.json when omitted.",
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
			Title: "Preview Dry-Run Auto-Hardening Patch Diffs",
			Description: "Generate a strictly read-only dry-run preview of deterministic, rollback-safe auto-hardening patches for findings in a local repository without modifying any files on disk. " +
				"Operates offline and idempotently; returns JSON with dry_run=true, proposed file changes, unified line diffs, and before/after SHA-256 hashes (returns an empty change list when no auto-fixable findings exist; isError=true if the repo path is invalid). " +
				"Use this after tricut_scan or tricut_explain_mincut to review exact config edits before applying fixes locally via `tricut fix --apply`.",
			InputSchema: map[string]any{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					"repo": map[string]any{
						"type":        "string",
						"default":     ".",
						"description": "Absolute or relative path to the local repository directory to preview hardening patches for (e.g. \"/workspace/my-app\"). Defaults to the server's configured repository or current working directory when omitted.",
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
	return filepath.Abs(repo)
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
			topFindings = append(topFindings, map[string]any{
				"rule_id":     f.RuleID,
				"severity":    f.Severity,
				"title":       i18n.Pick(lang, f.Title, f.TitleZH),
				"file_path":   f.FilePath,
				"line":        f.Line,
				"owasp_asi":   f.OWASPASI,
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
		return preview, false

	default:
		return map[string]string{"error": fmt.Sprintf("unknown tool: %s", name)}, true
	}
}
