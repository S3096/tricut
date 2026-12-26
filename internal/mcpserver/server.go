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

type toolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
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
			Name:        "tricut_scan",
			Description: "Read-only AI Agent & MCP security audit of a local repository or workstation. Returns posture score, grade, top security findings, OWASP ASI coverage, and Lethal Trifecta attack chains.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo": map[string]any{"type": "string", "description": "Repository directory to audit (defaults to current workspace)"},
					"host": map[string]any{"type": "boolean", "description": "Include local workstation AI configs (~/.claude, ~/.cursor, etc.)"},
					"lang": map[string]any{"type": "string", "enum": []string{"en", "zh"}, "description": "Language for titles and recommendations"},
				},
			},
		},
		{
			Name:        "tricut_explain_mincut",
			Description: "Compute the 5-tier Capability Attack Graph G=(V,E) and optimal Minimum-Cut hardening roadmap that severs all Lethal Trifecta chains with minimum configuration changes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo": map[string]any{"type": "string", "description": "Repository directory to analyze"},
					"lang": map[string]any{"type": "string", "enum": []string{"en", "zh"}, "description": "Language for Min-Cut action titles and summaries"},
				},
			},
		},
		{
			Name:        "tricut_verify_lockfile",
			Description: "Verify AI agent assets (MCP configs, skills, hooks, rules) against a pinned SHA-256 tricut.lock.json baseline to detect Rug-Pull tampering or silent capability escalation.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo":      map[string]any{"type": "string", "description": "Repository directory to verify"},
					"lock_path": map[string]any{"type": "string", "description": "Path to tricut.lock.json (default: <repo>/tricut.lock.json)"},
				},
			},
		},
		{
			Name:        "tricut_preview_fix",
			Description: "Generate a strictly read-only dry-run preview of rollback-safe auto-hardening patches (with line diffs and SHA-256 hashes). Never modifies files on disk.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"repo": map[string]any{"type": "string", "description": "Repository directory to preview hardening fixes for"},
				},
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
		if strings.TrimSpace(lockPath) == "" {
			lockPath = filepath.Join(repo, "tricut.lock.json")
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
