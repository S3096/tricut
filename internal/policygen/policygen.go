package policygen

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
)

// LeastPrivilegePolicy is an automatically synthesized Zero-Trust runtime & sandbox policy
// derived from static capability analysis + optional observed MCP/LLM proxy audit traffic.
type LeastPrivilegePolicy struct {
	Version             string   `yaml:"version" json:"version"`
	GeneratedFor        string   `yaml:"generated_for" json:"generated_for"`
	EnforcementMode     string   `yaml:"enforcement_mode" json:"enforcement_mode"`
	CrossCallTaintGuard bool     `yaml:"cross_call_taint_guard" json:"cross_call_taint_guard"`
	SandboxTarget       string   `yaml:"sandbox_target" json:"sandbox_target"`
	AllowNetwork        bool     `yaml:"allow_network" json:"allow_network"`
	AllowedWorkspaces   []string `yaml:"allowed_workspaces" json:"allowed_workspaces"`
	AllowedTools        []string `yaml:"allowed_tools" json:"allowed_tools"`
	DeniedTools         []string `yaml:"denied_tools" json:"denied_tools"`
	PinnedMCPServers    []string `yaml:"pinned_mcp_servers,omitempty" json:"pinned_mcp_servers,omitempty"`
	Rationale           []string `yaml:"rationale" json:"rationale"`
	RationaleZH         []string `yaml:"rationale_zh" json:"rationale_zh"`
	RecommendedRunCmd   string   `yaml:"recommended_run_cmd" json:"recommended_run_cmd"`
	RecommendedProxyCmd string   `yaml:"recommended_proxy_cmd" json:"recommended_proxy_cmd"`
}

// Synthesize analyzes res and an optional JSONL proxy audit log to produce a minimal-privilege
// runtime allowlist & OS sandbox policy.
func Synthesize(res model.ScanResult, repoDir string, auditLogPath string) (LeastPrivilegePolicy, error) {
	ws := strings.TrimSpace(repoDir)
	if ws == "" && len(res.Targets) > 0 {
		ws = res.Targets[0]
	}
	if ws == "" {
		ws = "."
	}
	if abs, err := filepath.Abs(ws); err == nil {
		ws = abs
	}

	allowedSet := map[string]bool{}
	deniedSet := map[string]bool{
		"run_shell": true,
		"exec":      true,
		"bash":      true,
	}
	pinnedMCPs := map[string]bool{}
	var rationale, rationaleZH []string

	// 1. Inspect static assets & Lethal Trifecta risk
	hasDangerousExec := false
	for _, a := range res.Assets {
		if a.Kind == model.AssetMCPServer && a.Name != "" {
			pinnedMCPs[a.Name] = true
		}
		for _, c := range a.Capabilities {
			if c == model.CapCodeExec {
				hasDangerousExec = true
			}
		}
	}
	if len(res.TrifectaPaths) > 0 {
		rationale = append(rationale, fmt.Sprintf("Disabled sandbox outbound network to physically sever %d Lethal Trifecta exfiltration chain(s).", len(res.TrifectaPaths)))
		rationaleZH = append(rationaleZH, fmt.Sprintf("默认关闭沙箱出网权限，从操作系统内核层物理阻断 %d 条致命三要素外泄链。", len(res.TrifectaPaths)))
	}
	if hasDangerousExec {
		rationale = append(rationale, "Explicitly denied unrestricted shell/exec tools and enabled HITL `approve` policy.")
		rationaleZH = append(rationaleZH, "显式拉黑高危任意命令执行工具（run_shell/exec/bash）并推荐启用 HITL 人工审批策略。")
	}

	// 2. Inspect observed traffic from auditLogPath (if supplied) to build real observed allowlist / denylist
	observedAllowed, observedBlocked := 0, 0
	if strings.TrimSpace(auditLogPath) != "" {
		if f, err := os.Open(auditLogPath); err == nil {
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
			for sc.Scan() {
				var ev proxy.AuditEvent
				if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
					continue
				}
				tool := strings.TrimSpace(ev.Tool)
				if tool == "" {
					continue
				}
				switch ev.Action {
				case "allow", "allow_once", "allow_session":
					if !deniedSet[strings.ToLower(tool)] {
						allowedSet[tool] = true
						observedAllowed++
					}
				case "block", "sanitize":
					deniedSet[tool] = true
					delete(allowedSet, tool)
					observedBlocked++
				}
			}
			_ = f.Close()
		}
	}
	if observedAllowed > 0 || observedBlocked > 0 {
		rationale = append(rationale, fmt.Sprintf("Learned from %d observed runtime call(s): promoted %d clean tool(s) to allowlist and blocked %d offending tool(s).", observedAllowed+observedBlocked, len(allowedSet), observedBlocked))
		rationaleZH = append(rationaleZH, fmt.Sprintf("基于 %d 条真实运行时审计流量自动学习：收录 %d 个安全工具进入白名单，拉黑 %d 次违规工具。", observedAllowed+observedBlocked, len(allowedSet), observedBlocked))
	}
	if len(allowedSet) == 0 {
		allowedSet["list_directory"] = true
		allowedSet["read_file"] = true
		rationale = append(rationale, "No audit log supplied; seeded read-only workspace baseline tools (`list_directory`, `read_file`).")
		rationaleZH = append(rationaleZH, "未提供历史代理日志，已生成最小只读工作区基线白名单（list_directory、read_file）。")
	}

	sbTarget := "docker"
	switch runtime.GOOS {
	case "darwin":
		sbTarget = "seatbelt"
	case "linux":
		sbTarget = "bwrap"
	}

	mode := "strict"
	if len(res.TrifectaPaths) > 0 || hasDangerousExec {
		mode = "approve"
	}

	allowed := sortedKeys(allowedSet)
	denied := sortedKeys(deniedSet)
	mcps := sortedKeys(pinnedMCPs)

	denyFlag := ""
	if len(denied) > 0 {
		denyFlag = " --deny-tools " + strings.Join(denied, ",")
	}
	runCmd := fmt.Sprintf("tricut run --sandbox %s --repo %q --policy %s%s --audit-log .tricut/proxy-audit.jsonl -- <mcp-cmd>", sbTarget, ws, mode, denyFlag)
	proxyCmd := fmt.Sprintf("tricut proxy --policy %s%s --audit-log .tricut/proxy-audit.jsonl -- <mcp-cmd>", mode, denyFlag)

	return LeastPrivilegePolicy{
		Version:             "1.0",
		GeneratedFor:        ws,
		EnforcementMode:     mode,
		CrossCallTaintGuard: true,
		SandboxTarget:       sbTarget,
		AllowNetwork:        false,
		AllowedWorkspaces:   []string{ws},
		AllowedTools:        allowed,
		DeniedTools:         denied,
		PinnedMCPServers:    mcps,
		Rationale:           rationale,
		RationaleZH:         rationaleZH,
		RecommendedRunCmd:   runCmd,
		RecommendedProxyCmd: proxyCmd,
	}, nil
}

// RenderYAML encodes the synthesized LeastPrivilegePolicy as clean YAML.
func RenderYAML(p LeastPrivilegePolicy) ([]byte, error) {
	hdr := "# Synthesized automatically by `tricut policy-gen` — Least-Privilege AI Agent & MCP Policy\n"
	b, err := yaml.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]byte(hdr), b...), nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
