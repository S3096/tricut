package adapter

import (
	"encoding/json"
	"io/fs"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/model"
)

// OpenClawAdapter discovers OpenClaw gateway configurations, memory/soul files,
// skills, and exposed local WebSocket listeners (CVE-2026-25253).
type OpenClawAdapter struct{}

func (OpenClawAdapter) Name() string { return "openclaw" }

func (a OpenClawAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	if ctx.HostMode && ctx.HomeDir != "" {
		ocDir := filepath.Join(ctx.HomeDir, ".openclaw")
		agentID := "agent:openclaw:host"
		found := false
		ensureHost := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "OpenClaw Gateway (Host)",
				Path:         ocDir,
				Scope:        "host",
				TrustLevel:   model.TrustTrusted,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData, model.CapExfiltration},
			})
			found = true
		}

		for _, name := range []string{"openclaw.json", "MEMORY.md", "SOUL.md"} {
			p := filepath.Join(ocDir, name)
			if content, hash, ok := ReadTextFile(p); ok {
				ensureHost()
				a.appendOpenClawFile(&assets, "host", agentID, p, name, content, hash)
			}
		}

		// Passive local port check for default OpenClaw WebSocket gateway (18789).
		if conn, err := net.DialTimeout("tcp", "127.0.0.1:18789", 150*time.Millisecond); err == nil {
			_ = conn.Close()
			ensureHost()
			assets = append(assets, model.Asset{
				ID:           "port:openclaw:18789",
				Kind:         model.AssetPortListener,
				Adapter:      a.Name(),
				Name:         "OpenClaw Gateway Port 18789",
				Path:         "tcp://127.0.0.1:18789",
				Scope:        "host",
				ParentID:     agentID,
				TrustLevel:   model.TrustUntrusted,
				Capabilities: []model.Capability{model.CapNetworkListen, model.CapUntrustedInput, model.CapCodeExec},
				Metadata:     map[string]any{"port": 18789},
			})
		}

		skillsDir := filepath.Join(ocDir, "skills")
		_ = WalkFiltered(skillsDir, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() || !strings.EqualFold(d.Name(), "SKILL.md") {
				return nil
			}
			if content, hash, ok := ReadTextFile(path); ok {
				ensureHost()
				assets = append(assets, model.Asset{
					ID:           SafeID("skill", "openclaw", "host", rel),
					Kind:         model.AssetSkill,
					Adapter:      a.Name(),
					Name:         filepath.Base(filepath.Dir(path)),
					Path:         path,
					Scope:        "host",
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

	for _, repo := range ctx.RepoDirs {
		agentID := SafeID("agent", "openclaw", "repo", filepath.Base(repo))
		found := false
		ensureRepo := func() {
			if found {
				return
			}
			assets = append(assets, model.Asset{
				ID:           agentID,
				Kind:         model.AssetAgent,
				Adapter:      a.Name(),
				Name:         "OpenClaw (" + filepath.Base(repo) + ")",
				Path:         repo,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: []model.Capability{model.CapCodeExec, model.CapPrivateData, model.CapExfiltration},
			})
			found = true
		}

		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			base := d.Name()
			if base == "openclaw.json" || base == "MEMORY.md" || base == "SOUL.md" {
				if content, hash, ok := ReadTextFile(path); ok {
					ensureRepo()
					a.appendOpenClawFile(&assets, "repo", agentID, path, rel, content, hash)
				}
			}
			return nil
		})
	}

	return assets, nil
}

func (a OpenClawAdapter) appendOpenClawFile(
	assets *[]model.Asset,
	scope, parentID, path, name, content, hash string,
) {
	kind := model.AssetRuleFile
	var caps []model.Capability
	meta := map[string]any{}

	if strings.HasSuffix(strings.ToLower(path), "openclaw.json") {
		kind = model.AssetConfig
		var parsed map[string]any
		if err := json.Unmarshal([]byte(StripJSONC(content)), &parsed); err == nil {
			if gw, ok := parsed["gateway"].(map[string]any); ok {
				if host, ok := gw["host"].(string); ok {
					meta["gateway_host"] = host
					if host == "0.0.0.0" || host == "::" || host == "*" {
						caps = append(caps, model.CapNetworkListen, model.CapUntrustedInput)
					}
				}
				if auth, ok := gw["auth"].(string); ok {
					meta["gateway_auth"] = auth
					if strings.EqualFold(auth, "none") {
						caps = append(caps, model.CapUntrustedInput, model.CapCodeExec)
					}
				}
			}
			if tools, ok := parsed["tools"].(map[string]any); ok {
				if fsMap, ok := tools["fs"].(map[string]any); ok {
					if ws, ok := fsMap["workspaceOnly"].(bool); ok && !ws {
						caps = append(caps, model.CapPrivateData)
					}
				}
			}
			if sb, ok := parsed["sandbox"].(map[string]any); ok {
				if en, ok := sb["enabled"].(bool); ok && !en {
					caps = append(caps, model.CapCodeExec, model.CapExfiltration)
				}
			}
		}
		AddMCPAssetsFromConfig(assets, a.Name(), scope, parentID, path, content)
	} else {
		caps = InferSkillCapabilities(content)
	}

	*assets = append(*assets, model.Asset{
		ID:           SafeID("openclaw", scope, name, HashString(path)[:6]),
		Kind:         kind,
		Adapter:      a.Name(),
		Name:         name,
		Path:         path,
		Scope:        scope,
		ParentID:     parentID,
		TrustLevel:   model.TrustProject,
		Capabilities: caps,
		RawHash:      hash,
		Content:      content,
		Metadata:     meta,
	})
}
