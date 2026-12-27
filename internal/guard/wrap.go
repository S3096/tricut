package guard

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/adapter"
)

// WrapOptions configures zero-config wrapping/unwrapping of MCP servers behind `tricut proxy`.
type WrapOptions struct {
	RepoDir      string
	HostMode     bool
	HomeDir      string
	TricutBin    string // Path or binary name used in wrapped MCP command (default "tricut")
	Policy       string // "strict" | "audit" | "approve" (default "approve")
	PolicyFile   string // Optional YAML/JSON LeastPrivilegePolicy path passed to `tricut proxy --policy-file`
	AuditLog     string // Audit JSONL path passed to `tricut proxy --audit-log`
	ApprovalFile string // Approval queue JSON path passed when Policy == "approve"
	DryRun       bool
}

// WrappedFile records changes made (or previewed) for a single MCP configuration file.
type WrappedFile struct {
	FilePath       string   `json:"file_path"`
	WrappedServers []string `json:"wrapped_servers"`
	Applied        bool     `json:"applied"`
}

// WrapResult summarizes all MCP configs wrapped or unwrapped in a run.
type WrapResult struct {
	Mode          string        `json:"mode"` // "wrap" | "unwrap"
	DryRun        bool          `json:"dry_run"`
	Files         []WrappedFile `json:"files"`
	TotalServers  int           `json:"total_servers"`
	BackupDir     string        `json:"backup_dir,omitempty"`
}

// Wrap transparently wraps every discovered stdio MCP server behind `tricut proxy`.
func Wrap(opts WrapOptions) (WrapResult, error) {
	return transformMCPConfigs(opts, false)
}

// Unwrap cleanly removes `tricut proxy` wrappers and restores original MCP commands & args.
func Unwrap(opts WrapOptions) (WrapResult, error) {
	return transformMCPConfigs(opts, true)
}

func transformMCPConfigs(opts WrapOptions, unwrap bool) (WrapResult, error) {
	mode := "wrap"
	if unwrap {
		mode = "unwrap"
	}
	res := WrapResult{Mode: mode, DryRun: opts.DryRun}

	tricutBin := strings.TrimSpace(opts.TricutBin)
	if tricutBin == "" {
		tricutBin = "tricut"
	}
	policy := strings.ToLower(strings.TrimSpace(opts.Policy))
	if policy != "strict" && policy != "audit" && policy != "approve" {
		policy = "approve"
	}
	auditLog := strings.TrimSpace(opts.AuditLog)
	if auditLog == "" {
		auditLog = ".tricut/proxy-audit.jsonl"
	}
	policyFile := strings.TrimSpace(opts.PolicyFile)
	approvalFile := strings.TrimSpace(opts.ApprovalFile)
	if approvalFile == "" && policy == "approve" {
		approvalFile = ".tricut/approvals.json"
	}

	paths := discoverMCPJSONConfigs(opts.RepoDir, opts.HostMode, opts.HomeDir)
	for _, p := range paths {
		rawBytes, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var root map[string]any
		if err := json.Unmarshal([]byte(adapter.StripJSONC(string(rawBytes))), &root); err != nil {
			continue
		}

		changedNames := []string{}
		for _, key := range []string{"mcpServers", "mcp_servers", "servers"} {
			servers, ok := root[key].(map[string]any)
			if !ok {
				continue
			}
			for srvName, entryRaw := range servers {
				entry, ok := entryRaw.(map[string]any)
				if !ok {
					continue
				}
				if unwrap {
					if unwrapServerEntry(entry) {
						changedNames = append(changedNames, srvName)
					}
				} else {
					if wrapServerEntry(entry, tricutBin, policy, policyFile, auditLog, approvalFile) {
						changedNames = append(changedNames, srvName)
					}
				}
			}
		}

		if len(changedNames) == 0 {
			continue
		}

		wf := WrappedFile{
			FilePath:       p,
			WrappedServers: changedNames,
			Applied:        !opts.DryRun,
		}
		if !opts.DryRun {
			if !opts.HostMode && strings.TrimSpace(opts.RepoDir) != "" {
				if err := ensurePathWithinDir(opts.RepoDir, p); err != nil {
					return res, fmt.Errorf("unsafe config target %s: %w", p, err)
				}
			}
			formatted, err := json.MarshalIndent(root, "", "  ")
			if err != nil {
				return res, err
			}
			formatted = append(formatted, '\n')
			if err := writeFileNoFollowAtomic(p, formatted, 0o600); err != nil {
				return res, fmt.Errorf("write %s: %w", p, err)
			}
		}
		res.Files = append(res.Files, wf)
		res.TotalServers += len(changedNames)
	}

	return res, nil
}

func wrapServerEntry(entry map[string]any, tricutBin, policy, policyFile, auditLog, approvalFile string) bool {
	cmd, _ := entry["command"].(string)
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return false // HTTP/SSE URL-only entry; stdio wrapping does not apply
	}
	// Idempotency: skip if already wrapped by tricut proxy OR if it is Tricut's own self-hosting mcp-server.
	baseCmd := strings.ToLower(filepath.Base(cmd))
	args := toStringSlice(entry["args"])
	if baseCmd == "tricut" || baseCmd == "tricut.exe" {
		if len(args) > 0 && (args[0] == "proxy" || args[0] == "mcp-server") {
			return false
		}
	}

	newArgs := []string{"proxy", "--policy", policy, "--audit-log", auditLog}
	if policyFile != "" {
		newArgs = append(newArgs, "--policy-file", policyFile)
	}
	if policy == "approve" && approvalFile != "" {
		newArgs = append(newArgs, "--approval-file", approvalFile)
	}
	newArgs = append(newArgs, "--", cmd)
	newArgs = append(newArgs, args...)

	anyArgs := make([]any, len(newArgs))
	for i, a := range newArgs {
		anyArgs[i] = a
	}
	entry["command"] = tricutBin
	entry["args"] = anyArgs
	return true
}

func unwrapServerEntry(entry map[string]any) bool {
	cmd, _ := entry["command"].(string)
	baseCmd := strings.ToLower(filepath.Base(strings.TrimSpace(cmd)))
	if baseCmd != "tricut" && baseCmd != "tricut.exe" {
		return false
	}
	args := toStringSlice(entry["args"])
	if len(args) < 3 || args[0] != "proxy" {
		return false
	}
	sepIdx := -1
	for i, a := range args {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 || sepIdx+1 >= len(args) {
		return false
	}
	origCmd := args[sepIdx+1]
	origArgs := args[sepIdx+2:]
	anyArgs := make([]any, len(origArgs))
	for i, a := range origArgs {
		anyArgs[i] = a
	}
	entry["command"] = origCmd
	entry["args"] = anyArgs
	return true
}

func toStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func discoverMCPJSONConfigs(repoDir string, hostMode bool, homeDir string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if seen[abs] {
			return
		}
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			seen[abs] = true
			out = append(out, abs)
		}
	}

	if hostMode {
		if homeDir == "" {
			homeDir, _ = os.UserHomeDir()
		}
		if homeDir != "" {
			candidates := []string{
				filepath.Join(homeDir, ".claude.json"),
				filepath.Join(homeDir, ".cursor", "mcp.json"),
				filepath.Join(homeDir, ".windsurf", "mcp_config.json"),
				filepath.Join(homeDir, ".workbuddy", ".mcp.json"),
				filepath.Join(homeDir, ".workbuddy", "mcp.json"),
				filepath.Join(homeDir, ".codebuddy", ".mcp.json"),
				filepath.Join(homeDir, ".codebuddy", "mcp.json"),
				filepath.Join(homeDir, ".qwen", "settings.json"),
				filepath.Join(homeDir, ".kimi-code", "mcp.json"),
				filepath.Join(homeDir, ".qoder", "settings.json"),
				filepath.Join(homeDir, ".trae", "mcp.json"),
				filepath.Join(homeDir, ".cline", "mcp.json"),
			}
			for _, c := range candidates {
				add(c)
			}
		}
	}

	if repoDir != "" {
		suffixes := []string{
			".mcp.json",
			".cursor/mcp.json",
			".windsurf/mcp_config.json",
			".vscode/mcp.json",
			".cline/mcp.json",
			".trae/mcp.json",
			".kiro/settings/mcp.json",
			".workbuddy/mcp.json",
			".workbuddy/.mcp.json",
			".codebuddy/mcp.json",
			".codebuddy/.mcp.json",
			".qwen/settings.json",
			".kimi-code/mcp.json",
			".qoder/settings.json",
		}
		_ = adapter.WalkFiltered(repoDir, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			for _, suf := range suffixes {
				if rel == suf || strings.HasSuffix(rel, "/"+suf) {
					add(path)
					break
				}
			}
			return nil
		})
	}
	return out
}
