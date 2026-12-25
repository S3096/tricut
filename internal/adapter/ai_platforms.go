package adapter

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// AIPlatformsAdapter is Tricut's 13th ecosystem adapter covering popular Chinese & global
// visual agent builders, desktop LLM clients, and multi-agent frameworks:
// Coze (扣子), FastGPT, Cherry Studio, Chatbox, LangFlow, and Microsoft AutoGen.
type AIPlatformsAdapter struct{}

func (AIPlatformsAdapter) Name() string { return "ai-platforms" }

func (a AIPlatformsAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:ai-platforms:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           hostAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Desktop & Workflow AI Platforms (Cherry Studio / Chatbox / Coze / FastGPT)",
				Path:         ctx.HomeDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapPrivateData, model.CapExfiltration},
			})
			found = true
		}

		hostPaths := []string{
			filepath.Join(ctx.HomeDir, ".cherrystudio", "mcp.json"),
			filepath.Join(ctx.HomeDir, "Library", "Application Support", "CherryStudio", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".config", "CherryStudio", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".chatbox", "config.json"),
			filepath.Join(ctx.HomeDir, "Library", "Application Support", "xyz.chatboxapp.app", "config.json"),
			filepath.Join(ctx.HomeDir, ".coze", "config.json"),
		}
		for _, p := range hostPaths {
			if content, hash, ok := ReadTextFile(p); ok {
				ensureHost()
				assets = append(assets, model.Asset{
					ID:           SafeID("platform", "host", HashString(p)[:8]),
					Kind:         model.AssetConfig,
					Adapter:      a.Name(),
					Name:         filepath.Base(filepath.Dir(p)) + "/" + filepath.Base(p),
					Path:         p,
					Scope:        "host",
					ParentID:     hostAgentID,
					TrustLevel:   model.TrustTrusted,
					Capabilities: inferPlatformCaps(content),
					Content:      content,
					RawHash:      hash,
				})
				AddMCPAssetsFromConfig(&assets, a.Name(), "host", hostAgentID, p, content)
			}
		}
	}

	for _, repo := range ctx.RepoDirs {
		repoAgentID := SafeID("agent", "repo", filepath.Base(repo))
		_ = WalkFiltered(repo, func(path string, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			base := strings.ToLower(d.Name())
			relLower := strings.ToLower(rel)

			isPlatformFile := false
			kind := model.AssetWorkflow
			switch {
			case base == "oai_config_list" || base == "oai_config_list.json":
				isPlatformFile = true
				kind = model.AssetConfig
			case strings.Contains(base, "autogen") && strings.HasSuffix(base, ".py"):
				isPlatformFile = true
				kind = model.AssetWorkflow
			case (strings.Contains(base, "coze") || strings.Contains(relLower, ".coze/")) && (strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")):
				isPlatformFile = true
			case strings.Contains(base, "fastgpt") && (strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")):
				isPlatformFile = true
			case strings.Contains(base, "langflow") && strings.HasSuffix(base, ".json"):
				isPlatformFile = true
			case (strings.Contains(base, "cherrystudio") || strings.Contains(base, "cherry-studio") || strings.Contains(base, "chatbox")) && strings.HasSuffix(base, ".json"):
				isPlatformFile = true
				kind = model.AssetConfig
			}
			if !isPlatformFile {
				return nil
			}
			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			caps, trust := inferPlatformCapsAndTrust(content)
			assets = append(assets, model.Asset{
				ID:           SafeID("platform", HashString(path)[:10]),
				Kind:         kind,
				Adapter:      a.Name(),
				Name:         d.Name(),
				Path:         path,
				Scope:        "repo",
				ParentID:     repoAgentID,
				TrustLevel:   trust,
				Capabilities: caps,
				Content:      content,
				RawHash:      hash,
			})
			if kind == model.AssetConfig {
				AddMCPAssetsFromConfig(&assets, a.Name(), "repo", repoAgentID, path, content)
			}
			return nil
		})
	}

	return assets, nil
}

func inferPlatformCaps(content string) []model.Capability {
	caps, _ := inferPlatformCapsAndTrust(content)
	return caps
}

func inferPlatformCapsAndTrust(content string) ([]model.Capability, model.TrustLevel) {
	lower := strings.ToLower(content)
	var caps []model.Capability
	trust := model.TrustProject

	// Detect unsafe host code execution (skip hardened AutoGen configs with use_docker: True).
	hasUnsafeDockerOff := strings.Contains(lower, "use_docker") && (strings.Contains(lower, "use_docker\": false") || strings.Contains(lower, "use_docker': false") || strings.Contains(lower, "use_docker\":false") || strings.Contains(lower, "use_docker=false") || strings.Contains(lower, "use_docker: false"))
	if hasUnsafeDockerOff || strings.Contains(lower, "pythonrepltool") || strings.Contains(lower, "shelltool") || strings.Contains(lower, "bashtool") || strings.Contains(lower, "terminaltool") {
		caps = append(caps, model.CapCodeExec)
		trust = model.TrustUntrusted
	}
	// Detect external egress only when actual remote HTTP endpoints or unauthenticated plugins are configured.
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") || strings.Contains(lower, "\"httprequest\"") || strings.Contains(lower, "webhook") {
		caps = append(caps, model.CapExfiltration)
	}
	if strings.Contains(lower, "\"auth\": \"none\"") || strings.Contains(lower, "\"auth\":\"none\"") {
		caps = append(caps, model.CapUntrustedInput)
		trust = model.TrustUntrusted
	}
	return caps, trust
}
