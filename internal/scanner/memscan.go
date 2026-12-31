package scanner

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/adapter"
	"github.com/S3096/tricut/internal/analyzer/agentguard"
	"github.com/S3096/tricut/internal/analyzer/agentxss"
	"github.com/S3096/tricut/internal/analyzer/authsurface"
	"github.com/S3096/tricut/internal/analyzer/bridgeguard"
	"github.com/S3096/tricut/internal/analyzer/browsersec"
	"github.com/S3096/tricut/internal/analyzer/ciagent"
	"github.com/S3096/tricut/internal/analyzer/guardaudit"
	"github.com/S3096/tricut/internal/analyzer/hostperm"
	"github.com/S3096/tricut/internal/analyzer/ideext"
	"github.com/S3096/tricut/internal/analyzer/mcpdrift"
	"github.com/S3096/tricut/internal/analyzer/mcpoauth"
	"github.com/S3096/tricut/internal/analyzer/mcpschema"
	"github.com/S3096/tricut/internal/analyzer/mcptransport"
	"github.com/S3096/tricut/internal/analyzer/memguard"
	"github.com/S3096/tricut/internal/analyzer/ragsec"
	"github.com/S3096/tricut/internal/analyzer/ruleengine"
	"github.com/S3096/tricut/internal/analyzer/sandboxguard"
	"github.com/S3096/tricut/internal/analyzer/script"
	"github.com/S3096/tricut/internal/analyzer/secret"
	"github.com/S3096/tricut/internal/analyzer/supplychain"
	"github.com/S3096/tricut/internal/analyzer/toolsquat"
	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/graph"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/version"
	"github.com/S3096/tricut/rules"
)

// VirtualFile represents an in-memory file passed to Tricut's zero-filesystem scanner
// (powering both the client-side WebAssembly Live Playground and embedded SDK audits).
type VirtualFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// RunInMemory executes Tricut's full embedded YAML rule engine, deep analyzers, 5-tier
// Capability Attack Graph, Lethal Trifecta path enumeration, and Exact Min-Cut solver
// strictly in memory without touching the OS filesystem.
func RunInMemory(files []VirtualFile) (model.ScanResult, error) {
	start := time.Now()
	eng, err := ruleengine.LoadFromFS(rules.FS, ".")
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("load embedded rules: %w", err)
	}

	agentID := "agent:workspace:playground"
	assets := []model.Asset{
		{
			ID:           agentID,
			Kind:         model.AssetAgent,
			Adapter:      "agents",
			Name:         "Workspace Agent (Playground)",
			Path:         "playground",
			Scope:        "repo",
			TrustLevel:   model.TrustProject,
			Capabilities: []model.Capability{model.CapPrivateData, model.CapCodeExec},
		},
	}

	for _, vf := range files {
		p := strings.TrimSpace(filepath.ToSlash(strings.ReplaceAll(vf.Path, `\`, "/")))
		if p == "" || strings.TrimSpace(vf.Content) == "" {
			continue
		}
		assets = append(assets, classifyVirtualFile(agentID, p, vf.Content)...)
	}

	scanAssets := prepareAssetsForAnalysis(assets)
	findings := []model.Finding{}
	findings = append(findings, eng.Evaluate(scanAssets)...)
	for _, a := range scanAssets {
		findings = append(findings, unicode.Analyze(a)...)
		findings = append(findings, secret.Analyze(a)...)
		findings = append(findings, script.Analyze(a)...)
		findings = append(findings, mcpschema.Analyze(a)...)
		findings = append(findings, mcpdrift.Analyze(a)...)
		findings = append(findings, mcpoauth.Analyze(a)...)
		findings = append(findings, mcptransport.Analyze(a)...)
		findings = append(findings, ragsec.Analyze(a)...)
		findings = append(findings, agentguard.Analyze(a)...)
		findings = append(findings, hostperm.Analyze(a)...)
		findings = append(findings, ideext.Analyze(a)...)
		findings = append(findings, memguard.Analyze(a)...)
		findings = append(findings, browsersec.Analyze(a)...)
		findings = append(findings, ciagent.Analyze(a)...)
		findings = append(findings, sandboxguard.Analyze(a)...)
		findings = append(findings, supplychain.Analyze(a)...)
	}
	findings = append(findings, agentxss.AnalyzeAssets(scanAssets)...)
	findings = append(findings, toolsquat.AnalyzeAssets(scanAssets)...)
	findings = append(findings, guardaudit.AnalyzeAssets(scanAssets)...)
	findings = append(findings, authsurface.AnalyzeAssets(scanAssets)...)
	findings = append(findings, bridgeguard.AnalyzeAssets(scanAssets)...)
	findings = append(findings, browsersec.AnalyzeAssets(scanAssets)...)
	findings = deduplicateFindings(findings)

	gOut := graph.Analyze(assets, findings)
	res := model.ScanResult{
		Tool:          "tricut",
		ToolVersion:   version.Version,
		Timestamp:     time.Now().UTC(),
		Mode:          "wasm-playground",
		Targets:       []string{"browser-in-memory"},
		DurationMS:    time.Since(start).Milliseconds(),
		Assets:        assets,
		Findings:      findings,
		Graph:         gOut.Graph,
		TrifectaPaths: gOut.TrifectaPaths,
		MinCutPlan:    gOut.MinCutPlan,
	}
	res.Finalize()
	return res, nil
}

func classifyVirtualFile(agentID, rel, content string) []model.Asset {
	base := strings.ToLower(filepath.Base(rel))
	lowRel := strings.ToLower(rel)
	hash := adapter.HashString(content)

	// 1. Secret files (.env*)
	if base == ".env" || base == ".env.local" || base == ".env.production" {
		return []model.Asset{{
			ID:           adapter.SafeID("secretfile", rel),
			Kind:         model.AssetSecretFile,
			Adapter:      "githooks",
			Name:         rel,
			Path:         rel,
			Scope:        "repo",
			TrustLevel:   model.TrustTrusted,
			Capabilities: []model.Capability{model.CapPrivateData},
			RawHash:      hash,
			Content:      content,
		}}
	}

	// 2. MCP JSON config files (Claude / Cursor / Windsurf / Zed / Continue / Gemini / WorkBuddy / Cline / VS Code)
	if strings.HasSuffix(base, ".json") && (strings.Contains(base, "mcp") || strings.Contains(lowRel, ".cursor/") ||
		strings.Contains(lowRel, ".claude/") || strings.Contains(lowRel, ".workbuddy/") || strings.Contains(lowRel, ".cline/") ||
		strings.Contains(lowRel, ".zed/") || strings.HasPrefix(lowRel, "zed/") || strings.Contains(lowRel, "/zed/") ||
		strings.Contains(lowRel, ".continue/") || strings.Contains(lowRel, ".gemini/") ||
		base == "openclaw.json" || base == "opencode.json" || base == "cc-switch.json" || strings.Contains(lowRel, ".cc-switch/") ||
		base == "devcontainer.json" || base == "settings.json") {
		eco := "agents"
		switch {
		case strings.Contains(lowRel, ".cursor"):
			eco = "cursor"
		case strings.Contains(lowRel, ".claude"):
			eco = "claudecode"
		case strings.Contains(lowRel, ".zed/") || strings.HasPrefix(lowRel, "zed/") || strings.Contains(lowRel, "/zed/"):
			eco = "zed"
		case strings.Contains(lowRel, ".continue/"):
			eco = "continue"
		case strings.Contains(lowRel, ".workbuddy"):
			eco = "cn-agents"
		case base == "openclaw.json":
			eco = "openclaw"
		case base == "opencode.json" || base == "cc-switch.json" || strings.Contains(lowRel, ".cc-switch/"):
			eco = "nextgen-agents"
		case base == "devcontainer.json":
			eco = "container"
		}
		var out []model.Asset
		out = append(out, model.Asset{
			ID:           adapter.SafeID(eco, "cfg", rel),
			Kind:         model.AssetConfig,
			Adapter:      eco,
			Name:         rel,
			Path:         rel,
			Scope:        "repo",
			TrustLevel:   model.TrustProject,
			Capabilities: inferVirtualCaps(content),
			RawHash:      hash,
			Content:      content,
			ParentID:     agentID,
		})
		switch eco {
		case "zed":
			adapter.AddNormalizedMCPAssets(&out, eco, "repo", agentID, rel, adapter.ParseZedContextServers(content))
		case "continue":
			adapter.AddNormalizedMCPAssets(&out, eco, "repo", agentID, rel, adapter.ParseContinueMCPServers(rel, content))
		default:
			adapter.AddMCPAssetsFromConfig(&out, eco, "repo", agentID, rel, content)
		}
		return out
	}

	// 3. Skills & agent instruction/memory files
	if base == "skill.md" || strings.HasSuffix(base, ".mdc") || base == "claude.md" || base == "agents.md" ||
		base == "gemini.md" || base == "memory.md" || base == ".cursorrules" || base == ".windsurfrules" ||
		base == ".goosehints" || base == "hermes.md" {
		if base == "skill.md" && adapter.IsDefensiveOrTestSkillPath(rel) {
			return nil
		}
		kind := model.AssetRuleFile
		trust := model.TrustUntrusted
		if base == "skill.md" {
			kind = model.AssetSkill
		}
		caps := adapter.InferSkillCapabilities(content)
		return []model.Asset{{
			ID:           adapter.SafeID("skill", rel),
			Kind:         kind,
			Adapter:      "agents",
			Name:         rel,
			Path:         rel,
			Scope:        "repo",
			TrustLevel:   trust,
			Capabilities: caps,
			RawHash:      hash,
			Content:      content,
			ParentID:     agentID,
		}}
	}

	// 4. YAML configs (Continue.dev, DeepSeek Harness cordis.patch.yml, Hermes, Aider, Docker Compose, GitHub Actions)
	if strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") {
		eco := "agents"
		kind := model.AssetConfig
		switch {
		case strings.Contains(lowRel, ".continue/"):
			eco = "continue"
		case strings.Contains(base, "cordis"):
			eco = "cn-agents"
		case strings.Contains(lowRel, "hermes") || strings.Contains(lowRel, "aider") || strings.Contains(lowRel, "goose"):
			eco = "nextgen-agents"
		case strings.Contains(base, "docker-compose") || strings.Contains(base, "compose"):
			if strings.Contains("/"+lowRel, "/examples/") || strings.Contains("/"+lowRel, "/example/") {
				return nil
			}
			eco, kind = "container", model.AssetContainer
		case isGitHubWorkflowPath(lowRel):
			// GitHub Actions ignores subdirectories under .github/workflows/ (e.g. .github/workflows/disabled/).
			if !isDirectGitHubWorkflowPath(lowRel) {
				return nil
			}
			if adapter.IsSafeNonAIWorkflow(content) {
				return nil
			}
			eco, kind = "cicd", model.AssetWorkflow
		}
		out := []model.Asset{{
			ID:           adapter.SafeID(eco, rel),
			Kind:         kind,
			Adapter:      eco,
			Name:         rel,
			Path:         rel,
			Scope:        "repo",
			TrustLevel:   model.TrustProject,
			Capabilities: inferVirtualCaps(content),
			RawHash:      hash,
			Content:      content,
			ParentID:     agentID,
		}}
		if eco == "continue" {
			adapter.AddNormalizedMCPAssets(&out, eco, "repo", agentID, rel, adapter.ParseContinueMCPServers(rel, content))
		}
		return out
	}

	// 4b. TOML agent configs (OpenAI Codex CLI .codex/config.toml)
	if strings.HasSuffix(base, ".toml") && (strings.Contains(lowRel, ".codex/") || strings.HasPrefix(lowRel, "codex/") ||
		strings.Contains(lowRel, "/codex/") || base == "config.toml") {
		return []model.Asset{{
			ID:           adapter.SafeID("agents", "cfg", rel),
			Kind:         model.AssetConfig,
			Adapter:      "agents",
			Name:         rel,
			Path:         rel,
			Scope:        "repo",
			TrustLevel:   model.TrustProject,
			Capabilities: inferVirtualCaps(content),
			RawHash:      hash,
			Content:      content,
			ParentID:     agentID,
		}}
	}

	// 5. Agent / MCP source code (Python, TypeScript, JS, Go, Rust, Java)
	if adapter.IsTestCodePath(rel, base) {
		return nil
	}
	return []model.Asset{{
		ID:           adapter.SafeID("agentcode", rel),
		Kind:         model.AssetWorkflow,
		Adapter:      "agentcode",
		Name:         rel,
		Path:         rel,
		Scope:        "repo",
		TrustLevel:   model.TrustProject,
		Capabilities: inferVirtualCaps(content),
		RawHash:      hash,
		Content:      content,
		ParentID:     agentID,
	}}
}

func isGitHubWorkflowPath(lowRel string) bool {
	idx := strings.Index(lowRel, ".github/workflows/")
	return idx >= 0 && (idx == 0 || lowRel[idx-1] == '/')
}

func isDirectGitHubWorkflowPath(lowRel string) bool {
	idx := strings.Index(lowRel, ".github/workflows/")
	if idx < 0 || (idx > 0 && lowRel[idx-1] != '/') {
		return false
	}
	rest := lowRel[idx+len(".github/workflows/"):]
	return rest != "" && !strings.Contains(rest, "/")
}

func inferVirtualCaps(content string) []model.Capability {
	low := strings.ToLower(content)
	var caps []model.Capability
	if strings.Contains(low, "subprocess") || strings.Contains(low, "exec(") || strings.Contains(low, "shell=true") ||
		strings.Contains(low, `"bash": "allow"`) || strings.Contains(low, "autonomy_mode: full") ||
		strings.Contains(low, "!!js") || strings.Contains(low, `"privileged": true`) {
		caps = append(caps, model.CapCodeExec, model.CapUntrustedInput)
	}
	if strings.Contains(low, "requests.post") || strings.Contains(low, "fetch(") || strings.Contains(low, "webhook") {
		caps = append(caps, model.CapExfiltration)
	}
	if strings.Contains(low, "os.environ") || strings.Contains(low, "process.env") || strings.Contains(low, ".ssh") || strings.Contains(low, ".env") {
		caps = append(caps, model.CapPrivateData)
	}
	return caps
}
