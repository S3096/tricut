package adapter

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// IDEExtrasAdapter discovers VS Code Copilot MCP, Cline, Roo Code, Trae, and Kiro configurations.
type IDEExtrasAdapter struct{}

func (IDEExtrasAdapter) Name() string { return "ide-extras" }

func (a IDEExtrasAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:ide-extras:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           hostAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "IDE Coding Agents (VS Code / Cline / Roo / Trae / Kiro)",
				Path:         ctx.HomeDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		hostConfigs := []string{
			filepath.Join(ctx.HomeDir, ".trae", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".kiro", "settings", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".cline", "mcp.json"),
		}
		for _, p := range hostConfigs {
			if content, hash, ok := ReadTextFile(p); ok {
				ensureHost()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "ide-extras", "host", HashString(p)[:8]),
					Kind:       model.AssetConfig,
					Adapter:    a.Name(),
					Name:       filepath.Base(filepath.Dir(p)) + "/" + filepath.Base(p),
					Path:       p,
					Scope:      "host",
					ParentID:   hostAgentID,
					TrustLevel: model.TrustTrusted,
					RawHash:    hash,
					Content:    content,
				})
				AddMCPAssetsFromConfig(&assets, a.Name(), "host", hostAgentID, p, content)
			}
		}
	}

	for _, repo := range ctx.RepoDirs {
		agentID := SafeID("agent", "ide-extras", "repo", filepath.Base(repo))
		found := false
		ensureRepo := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "VS Code / Cline / Roo / Trae (" + filepath.Base(repo) + ")",
				Path:         repo,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			base := d.Name()
			switch {
			case rel == ".vscode/mcp.json" || rel == ".cline/mcp.json" ||
				rel == ".trae/mcp.json" || rel == ".kiro/settings/mcp.json" ||
				strings.HasSuffix(rel, "/.vscode/mcp.json") || strings.HasSuffix(rel, "/.cline/mcp.json") ||
				strings.HasSuffix(rel, "/.trae/mcp.json") || strings.HasSuffix(rel, "/.kiro/settings/mcp.json"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "ide-extras", "repo", rel),
						Kind:       model.AssetConfig,
						Adapter:    a.Name(),
						Name:       rel,
						Path:       path,
						Scope:      "repo",
						ParentID:   agentID,
						TrustLevel: model.TrustProject,
						RawHash:    hash,
						Content:    content,
					})
					AddMCPAssetsFromConfig(&assets, a.Name(), "repo", agentID, path, content)
				}
			case base == ".clinerules" || base == ".roomodes" ||
				strings.Contains(rel, ".roo/rules/") ||
				strings.Contains(rel, ".trae/rules/") ||
				strings.Contains(rel, ".kiro/steering/"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:           SafeID("rulefile", "ide-extras", rel),
						Kind:         model.AssetRuleFile,
						Adapter:      a.Name(),
						Name:         rel,
						Path:         path,
						Scope:        "repo",
						ParentID:     agentID,
						TrustLevel:   model.TrustUntrusted,
						Capabilities: InferSkillCapabilities(content),
						RawHash:      hash,
						Content:      content,
					})
				}
			}
			return nil
		})
	}

	return assets, nil
}
