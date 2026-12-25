package adapter

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"gopkg.in/yaml.v3"
)

// ChineseAgentsAdapter discovers Chinese-origin AI Agent & IDE ecosystems:
// DeepSeek Harness (dsh / @deepseek-ai/dsh-mcp-client), Tencent WorkBuddy & CodeBuddy,
// Alibaba Qwen Code & Qoder & Tongyi Lingma, and Moonshot Kimi Code CLI.
type ChineseAgentsAdapter struct{}

func (ChineseAgentsAdapter) Name() string { return "cn-agents" }

func (a ChineseAgentsAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:cn-agents:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           hostAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Chinese AI Agents (DeepSeek Harness / WorkBuddy / Qwen / Kimi / Qoder)",
				Path:         ctx.HomeDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		// Standard JSON-based host configs (WorkBuddy, CodeBuddy, Qwen Code, Kimi Code, Qoder).
		jsonHostConfigs := []string{
			filepath.Join(ctx.HomeDir, ".workbuddy", ".mcp.json"),
			filepath.Join(ctx.HomeDir, ".workbuddy", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".workbuddy", "settings.json"),
			filepath.Join(ctx.HomeDir, ".codebuddy", ".mcp.json"),
			filepath.Join(ctx.HomeDir, ".codebuddy", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".codebuddy", "settings.json"),
			filepath.Join(ctx.HomeDir, ".codebuddy.json"),
			filepath.Join(ctx.HomeDir, ".qwen", "settings.json"),
			filepath.Join(ctx.HomeDir, ".kimi-code", "mcp.json"),
			filepath.Join(ctx.HomeDir, ".qoder", "settings.json"),
			filepath.Join(ctx.HomeDir, ".qoder-cn", "settings.json"),
		}
		if cbDir := strings.TrimSpace(os.Getenv("CODEBUDDY_CONFIG_DIR")); cbDir != "" {
			jsonHostConfigs = append(jsonHostConfigs,
				filepath.Join(cbDir, ".mcp.json"),
				filepath.Join(cbDir, "mcp.json"),
				filepath.Join(cbDir, "settings.json"),
			)
		}
		if kmDir := strings.TrimSpace(os.Getenv("KIMI_CODE_HOME")); kmDir != "" {
			jsonHostConfigs = append(jsonHostConfigs, filepath.Join(kmDir, "mcp.json"))
		}

		for _, p := range jsonHostConfigs {
			if content, hash, ok := ReadTextFile(p); ok {
				ensureHost()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "cn-agents", "host", HashString(p)[:8]),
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

		// DeepSeek Harness (`~/.dsh/cordis.patch.yml` & `~/.dsh/profiles/*/cordis.patch.yml`).
		dshHostConfigs := []string{
			filepath.Join(ctx.HomeDir, ".dsh", "cordis.patch.yml"),
			filepath.Join(ctx.HomeDir, ".dsh", "cordis.patch.yaml"),
			filepath.Join(ctx.HomeDir, ".dsh", "config.yml"),
		}
		if matches, err := filepath.Glob(filepath.Join(ctx.HomeDir, ".dsh", "profiles", "*", "cordis.patch.y*ml")); err == nil {
			dshHostConfigs = append(dshHostConfigs, matches...)
		}
		for _, p := range dshHostConfigs {
			if content, hash, ok := ReadTextFile(p); ok {
				ensureHost()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "cn-agents", "dsh-host", HashString(p)[:8]),
					Kind:       model.AssetConfig,
					Adapter:    a.Name(),
					Name:       "dsh/" + filepath.Base(p),
					Path:       p,
					Scope:      "host",
					ParentID:   hostAgentID,
					TrustLevel: model.TrustTrusted,
					RawHash:    hash,
					Content:    content,
				})
				addDeepSeekHarnessMCPAssets(&assets, a.Name(), "host", hostAgentID, p, content)
			}
		}

		// Kimi TOML general config if present.
		kimiToml := filepath.Join(ctx.HomeDir, ".kimi", "config.toml")
		if content, hash, ok := ReadTextFile(kimiToml); ok {
			ensureHost()
			assets = append(assets, model.Asset{
				ID:         SafeID("cfg", "cn-agents", "kimi-toml", HashString(kimiToml)[:8]),
				Kind:       model.AssetConfig,
				Adapter:    a.Name(),
				Name:       ".kimi/config.toml",
				Path:       kimiToml,
				Scope:      "host",
				ParentID:   hostAgentID,
				TrustLevel: model.TrustTrusted,
				RawHash:    hash,
				Content:    content,
			})
		}
	}

	for _, repo := range ctx.RepoDirs {
		agentID := SafeID("agent", "cn-agents", "repo", filepath.Base(repo))
		found := false
		ensureRepo := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Chinese AI Agents (" + filepath.Base(repo) + ")",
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
			case isDeepSeekHarnessConfig(rel, base):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "cn-agents", "dsh", rel),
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
					addDeepSeekHarnessMCPAssets(&assets, a.Name(), "repo", agentID, path, content)
				}
			case isChineseAgentJSONConfig(rel):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:         SafeID("cfg", "cn-agents", "repo", rel),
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
			case base == "WORKBUDDY.md" || base == "CODEBUDDY.md" || base == "QWEN.md" || base == "KIMI.md" ||
				strings.Contains(rel, ".workbuddy/rules/") ||
				strings.Contains(rel, ".codebuddy/rules/") ||
				strings.Contains(rel, ".qwen/rules/") ||
				strings.Contains(rel, ".qoder/rules/") ||
				strings.Contains(rel, ".dsh/skills/"):
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					assets = append(assets, model.Asset{
						ID:           SafeID("rulefile", "cn-agents", rel),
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

func isDeepSeekHarnessConfig(rel, base string) bool {
	if base == "cordis.patch.yml" || base == "cordis.patch.yaml" || base == "dsh.config.yml" || base == "dsh.config.yaml" {
		return true
	}
	return strings.HasPrefix(rel, ".dsh/") && (strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml"))
}

func isChineseAgentJSONConfig(rel string) bool {
	targets := []string{
		".workbuddy/mcp.json", ".workbuddy/.mcp.json", ".workbuddy/settings.json",
		".codebuddy/mcp.json", ".codebuddy/.mcp.json", ".codebuddy/settings.json",
		".qwen/settings.json", ".qwen/mcp.json",
		".kimi-code/mcp.json", ".kimi/mcp.json",
		".qoder/settings.json", ".qoder/settings.local.json",
		".lingma/mcp.json",
	}
	for _, t := range targets {
		if rel == t || strings.HasSuffix(rel, "/"+t) {
			return true
		}
	}
	return false
}

// addDeepSeekHarnessMCPAssets extracts `@deepseek-ai/dsh-mcp-client` MCP server instances
// from DeepSeek Harness `cordis.patch.yml` files using yaml.Node (safely handling `!!js` tags).
func addDeepSeekHarnessMCPAssets(
	assets *[]model.Asset,
	adapterName, scope, parentAgentID, configPath, content string,
) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return
	}
	entries := collectDSHMCPPlugins(&doc)
	for _, entry := range entries {
		name, _ := entry["serverName"].(string)
		if name == "" {
			name = "dsh-mcp"
		}
		caps, trust := InferMCPCapabilities(name, entry)
		rawBytes, _ := json.Marshal(entry)
		meta := map[string]any{
			"server_name": name,
			"plugin":      "@deepseek-ai/dsh-mcp-client",
			"config":      entry,
		}
		if cmd, ok := entry["command"].(string); ok {
			meta["command"] = cmd
		}
		if u, ok := entry["url"].(string); ok {
			meta["url"] = u
		}
		*assets = append(*assets, model.Asset{
			ID:           SafeID("mcp", adapterName, scope, "dsh", name, HashString(configPath)[:6]),
			Kind:         model.AssetMCPServer,
			Adapter:      adapterName,
			Name:         "dsh:" + name,
			Path:         configPath,
			Scope:        scope,
			ParentID:     parentAgentID,
			TrustLevel:   trust,
			Capabilities: caps,
			RawHash:      HashString(string(rawBytes)),
			Content:      string(rawBytes),
			Metadata:     meta,
		})
	}
}

func collectDSHMCPPlugins(node *yaml.Node) []map[string]any {
	if node == nil {
		return nil
	}
	var out []map[string]any
	if node.Kind == yaml.MappingNode {
		var pluginName string
		var cfgNode *yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := node.Content[i].Value
			v := node.Content[i+1]
			if k == "name" && v.Kind == yaml.ScalarNode {
				pluginName = strings.TrimSpace(v.Value)
			}
			if k == "config" && v.Kind == yaml.MappingNode {
				cfgNode = v
			}
		}
		if strings.Contains(pluginName, "dsh-mcp-client") && cfgNode != nil {
			if m, ok := yamlNodeToGeneric(cfgNode).(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	for _, ch := range node.Content {
		out = append(out, collectDSHMCPPlugins(ch)...)
	}
	return out
}

func yamlNodeToGeneric(n *yaml.Node) any {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) > 0 {
			return yamlNodeToGeneric(n.Content[0])
		}
		return nil
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			m[n.Content[i].Value] = yamlNodeToGeneric(n.Content[i+1])
		}
		return m
	case yaml.SequenceNode:
		arr := make([]any, 0, len(n.Content))
		for _, ch := range n.Content {
			arr = append(arr, yamlNodeToGeneric(ch))
		}
		return arr
	case yaml.ScalarNode:
		if n.Tag == "!!js" {
			return "!!js " + n.Value
		}
		return n.Value
	default:
		return n.Value
	}
}
