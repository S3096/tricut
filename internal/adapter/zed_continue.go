package adapter

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"gopkg.in/yaml.v3"
)

// ZedAdapter discovers Zed Editor MCP context_servers configurations across
// workstation (~/.config/zed/settings.json, platform AppData) and repository (.zed/settings.json) scopes.
type ZedAdapter struct{}

func (ZedAdapter) Name() string { return "zed" }

func (a ZedAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:zed:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           hostAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Zed Editor AI",
				Path:         ctx.HomeDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		seenPaths := map[string]bool{}
		var seenInfos []os.FileInfo
		candidates := []string{
			filepath.Join(ctx.HomeDir, ".config", "zed", "settings.json"),
		}
		for _, dir := range CrossPlatformAppDataDirs(ctx.HomeDir) {
			candidates = append(candidates,
				filepath.Join(dir, "zed", "settings.json"),
				filepath.Join(dir, "Zed", "settings.json"),
			)
		}
		for _, p := range candidates {
			clean := filepath.Clean(p)
			if seenPaths[clean] {
				continue
			}
			seenPaths[clean] = true
			if fi, err := os.Stat(clean); err == nil {
				dup := false
				for _, prev := range seenInfos {
					if os.SameFile(prev, fi) {
						dup = true
						break
					}
				}
				if dup {
					continue
				}
				seenInfos = append(seenInfos, fi)
			}
			content, hash, ok := ReadTextFile(clean)
			if !ok {
				continue
			}
			servers := ParseZedContextServers(content)
			if len(servers) == 0 && !hasInvalidJSONSyntax(content) && !hasZedAgentConfig(content) {
				continue
			}
			ensureHost()
			assets = append(assets, model.Asset{
				ID:         SafeID("cfg", "zed", "host", HashString(clean)[:8]),
				Kind:       model.AssetConfig,
				Adapter:    a.Name(),
				Name:       "zed/settings.json",
				Path:       clean,
				Scope:      "host",
				ParentID:   hostAgentID,
				TrustLevel: model.TrustTrusted,
				RawHash:    hash,
				Content:    content,
			})
			if len(servers) > 0 {
				appendNormalizedMCPServers(&assets, a.Name(), "host", hostAgentID, clean, servers)
			}
		}
	}

	for _, repo := range ctx.RepoDirs {
		repoTag := HashString(filepath.Clean(repo))[:6]
		agentID := SafeID("agent", "zed", "repo", filepath.Base(repo), repoTag)
		found := false
		ensureRepo := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Zed Editor AI (" + filepath.Base(repo) + ")",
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
			if rel == ".zed/settings.json" || strings.HasSuffix(rel, "/.zed/settings.json") {
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				servers := ParseZedContextServers(content)
				if len(servers) == 0 && !hasInvalidJSONSyntax(content) && !hasZedAgentConfig(content) {
					return nil
				}
				ensureRepo()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "zed", "repo", repoTag, rel),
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
				if len(servers) > 0 {
					appendNormalizedMCPServers(&assets, a.Name(), "repo", agentID, path, servers)
				}
			}
			return nil
		})
	}

	return assets, nil
}

func hasZedAgentConfig(content string) bool {
	low := strings.ToLower(content)
	for _, k := range []string{`"always_allow_tool_actions"`, `"tool_permissions"`, `"agent"`, `"assistant"`, `"language_models"`} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

// AddNormalizedMCPAssets converts pre-parsed MCP server maps (e.g., from Zed or Continue.dev)
// into normalized model.Asset entries.
func AddNormalizedMCPAssets(assets *[]model.Asset, adapterName, scope, parentAgentID, configPath string, servers map[string]map[string]any) {
	if len(servers) > 0 {
		appendNormalizedMCPServers(assets, adapterName, scope, parentAgentID, configPath, servers)
	}
}

// ParseZedContextServers parses Zed's JSONC `context_servers` (and `agent_servers`) blocks,
// normalizing both nested `command: {path, args, env}` and flat `command/args/env/url` schemas.
func ParseZedContextServers(raw string) map[string]map[string]any {
	var root map[string]any
	if err := json.Unmarshal([]byte(StripJSONC(raw)), &root); err != nil {
		return nil
	}
	out := map[string]map[string]any{}
	for _, key := range []string{"context_servers", "agent_servers"} {
		blk, ok := root[key].(map[string]any)
		if !ok {
			continue
		}
		for name, entry := range blk {
			cfgMap, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			if enabled, has := cfgMap["enabled"].(bool); has && !enabled {
				continue
			}
			out[name] = normalizeZedServerConfig(cfgMap)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeZedServerConfig(cfg map[string]any) map[string]any {
	norm := map[string]any{}
	for k, v := range cfg {
		norm[k] = v
	}
	if cmdObj, ok := cfg["command"].(map[string]any); ok {
		if p, ok := cmdObj["path"].(string); ok && strings.TrimSpace(p) != "" {
			norm["command"] = p
		} else if p, ok := cmdObj["command"].(string); ok && strings.TrimSpace(p) != "" {
			norm["command"] = p
		}
		if args, ok := cmdObj["args"]; ok {
			norm["args"] = args
		}
		if env, ok := cmdObj["env"]; ok {
			norm["env"] = env
		}
	}
	return norm
}

// ContinueAdapter discovers Continue.dev configurations across workstation
// (~/.continue/config.{yaml,yml,json}, ~/.continue/mcpServers/*) and repository
// (.continue/config.{yaml,yml,json}, .continue/mcpServers/*, .continue/rules/*, .continuerules) scopes.
type ContinueAdapter struct{}

func (ContinueAdapter) Name() string { return "continue" }

func (a ContinueAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		hostAgentID := "agent:continue:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           hostAgentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Continue.dev AI Agent",
				Path:         ctx.HomeDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData},
			})
			found = true
		}

		contDir := filepath.Join(ctx.HomeDir, ".continue")
		hostFiles := []string{
			filepath.Join(contDir, "config.yaml"),
			filepath.Join(contDir, "config.yml"),
			filepath.Join(contDir, "config.json"),
		}
		mcpDir := filepath.Join(contDir, "mcpServers")
		if entries, err := os.ReadDir(mcpDir); err == nil {
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				ext := strings.ToLower(filepath.Ext(ent.Name()))
				if ext == ".yaml" || ext == ".yml" || ext == ".json" {
					hostFiles = append(hostFiles, filepath.Join(mcpDir, ent.Name()))
				}
			}
		}

		for _, p := range hostFiles {
			content, hash, ok := ReadTextFile(p)
			if !ok {
				continue
			}
			servers := ParseContinueMCPServers(p, content)
			if len(servers) == 0 && filepath.Dir(p) == contDir {
				// Still emit config if Continue config file exists with model/provider settings
				ensureHost()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "continue", "host", HashString(p)[:8]),
					Kind:       model.AssetConfig,
					Adapter:    a.Name(),
					Name:       ".continue/" + filepath.Base(p),
					Path:       p,
					Scope:      "host",
					ParentID:   hostAgentID,
					TrustLevel: model.TrustTrusted,
					RawHash:    hash,
					Content:    content,
				})
				continue
			}
			if len(servers) == 0 {
				continue
			}
			ensureHost()
			relName := ".continue/" + filepath.Base(p)
			if filepath.Base(filepath.Dir(p)) == "mcpServers" {
				relName = ".continue/mcpServers/" + filepath.Base(p)
			}
			assets = append(assets, model.Asset{
				ID:         SafeID("cfg", "continue", "host", HashString(p)[:8]),
				Kind:       model.AssetConfig,
				Adapter:    a.Name(),
				Name:       relName,
				Path:       p,
				Scope:      "host",
				ParentID:   hostAgentID,
				TrustLevel: model.TrustTrusted,
				RawHash:    hash,
				Content:    content,
			})
			appendNormalizedMCPServers(&assets, a.Name(), "host", hostAgentID, p, servers)
		}
	}

	for _, repo := range ctx.RepoDirs {
		repoTag := HashString(filepath.Clean(repo))[:6]
		agentID := SafeID("agent", "continue", "repo", filepath.Base(repo), repoTag)
		found := false
		ensureRepo := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "Continue.dev (" + filepath.Base(repo) + ")",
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
			lowerExt := strings.ToLower(filepath.Ext(base))
			isContinueCfg := rel == ".continue/config.yaml" || rel == ".continue/config.yml" || rel == ".continue/config.json" ||
				strings.HasSuffix(rel, "/.continue/config.yaml") || strings.HasSuffix(rel, "/.continue/config.yml") || strings.HasSuffix(rel, "/.continue/config.json")
			isContinueMCPFile := (strings.HasPrefix(rel, ".continue/mcpServers/") || strings.Contains(rel, "/.continue/mcpServers/")) &&
				(lowerExt == ".yaml" || lowerExt == ".yml" || lowerExt == ".json")
			isContinueRule := base == ".continuerules" ||
				((strings.HasPrefix(rel, ".continue/rules/") || strings.Contains(rel, "/.continue/rules/")) && (lowerExt == ".md" || lowerExt == ".txt" || lowerExt == ".yaml" || lowerExt == ".yml"))

			switch {
			case isContinueCfg || isContinueMCPFile:
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				ensureRepo()
				assets = append(assets, model.Asset{
					ID:         SafeID("cfg", "continue", "repo", repoTag, rel),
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
				servers := ParseContinueMCPServers(path, content)
				appendNormalizedMCPServers(&assets, a.Name(), "repo", agentID, path, servers)

			case isContinueRule:
				content, hash, ok := ReadTextFile(path)
				if !ok {
					return nil
				}
				ensureRepo()
				assets = append(assets, model.Asset{
					ID:           SafeID("rulefile", "continue", repoTag, rel),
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
			return nil
		})
	}

	return assets, nil
}

// ParseContinueMCPServers parses Continue.dev YAML/JSON MCP server configs across all
// official Continue.dev formats:
//  1. `mcpServers: [ { name, command, args, env, url, type }, ... ]` (v1 YAML / Hub blocks)
//  2. `mcpServers: { name: { command, args, env, url } }` (map format)
//  3. `experimental.modelContextProtocolServers: [ { transport: { command, args, url, env } } ]` (legacy config.json)
//  4. Single standalone server file under `.continue/mcpServers/*.yaml` with top-level `command` or `url`.
func ParseContinueMCPServers(filePath, raw string) map[string]map[string]any {
	cleanRaw := strings.TrimPrefix(raw, "\xef\xbb\xbf")
	ext := strings.ToLower(filepath.Ext(filePath))

	var root map[string]any
	if ext == ".json" {
		if err := json.Unmarshal([]byte(StripJSONC(cleanRaw)), &root); err != nil {
			return nil
		}
	} else {
		if err := yaml.Unmarshal([]byte(cleanRaw), &root); err != nil {
			return nil
		}
	}
	if len(root) == 0 {
		return nil
	}

	out := map[string]map[string]any{}
	addEntry := func(defaultName string, m map[string]any) {
		if m == nil {
			return
		}
		norm := normalizeContinueServer(m)
		if _, hasCmd := norm["command"]; !hasCmd {
			if _, hasURL := norm["url"]; !hasURL {
				return
			}
		}
		name := defaultName
		if n, ok := norm["name"].(string); ok && strings.TrimSpace(n) != "" {
			name = strings.TrimSpace(n)
		}
		if name == "" {
			name = strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
		}
		out[name] = norm
	}

	// 1 & 2. mcpServers / mcp_servers (list or map)
	for _, key := range []string{"mcpServers", "mcp_servers", "servers"} {
		val, ok := root[key]
		if !ok {
			continue
		}
		switch typed := val.(type) {
		case []any:
			for idx, item := range typed {
				if m, ok := toStringAnyMap(item); ok {
					addEntry(fmt.Sprintf("%s-%d", strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath)), idx+1), m)
				}
			}
		case map[string]any:
			for k, item := range typed {
				if m, ok := toStringAnyMap(item); ok {
					addEntry(k, m)
				}
			}
		}
	}

	// 3. Legacy Continue.dev `experimental.modelContextProtocolServers`
	if exp, ok := toStringAnyMap(root["experimental"]); ok {
		if arr, ok := exp["modelContextProtocolServers"].([]any); ok {
			for idx, item := range arr {
				if m, ok := toStringAnyMap(item); ok {
					addEntry(fmt.Sprintf("continue-mcp-%d", idx+1), m)
				}
			}
		}
	}

	// 4. Standalone `.continue/mcpServers/*.yaml` single-server descriptor
	if len(out) == 0 {
		addEntry(strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath)), root)
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

func hasInvalidJSONSyntax(raw string) bool {
	cleaned := strings.TrimSpace(StripJSONC(raw))
	if cleaned == "" {
		return false
	}
	var v any
	return json.Unmarshal([]byte(cleaned), &v) != nil
}

func normalizeContinueServer(m map[string]any) map[string]any {
	norm := map[string]any{}
	for k, v := range m {
		norm[k] = v
	}
	if tr, ok := toStringAnyMap(m["transport"]); ok {
		for _, field := range []string{"command", "args", "env", "url", "type"} {
			if v, exists := tr[field]; exists {
				norm[field] = v
			}
		}
	}
	// Normalize yaml.v3 env map[string]any if needed
	if envMap, ok := toStringAnyMap(norm["env"]); ok {
		norm["env"] = envMap
	}
	return norm
}

func toStringAnyMap(v any) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	if m, ok := v.(map[string]any); ok {
		return m, true
	}
	return nil, false
}

func appendNormalizedMCPServers(
	assets *[]model.Asset,
	adapterName, scope, parentAgentID, configPath string,
	servers map[string]map[string]any,
) {
	if len(servers) == 0 {
		return
	}
	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		cfg := servers[name]
		caps, trust := InferMCPCapabilities(name, cfg)
		rawBytes, _ := json.Marshal(cfg)
		meta := map[string]any{
			"server_name": name,
			"config":      cfg,
		}
		if cmd, ok := cfg["command"].(string); ok {
			meta["command"] = cmd
		}
		if u, ok := cfg["url"].(string); ok {
			meta["url"] = u
		}
		*assets = append(*assets, model.Asset{
			ID:           SafeID("mcp", adapterName, scope, name, HashString(configPath)[:6]),
			Kind:         model.AssetMCPServer,
			Adapter:      adapterName,
			Name:         name,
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
