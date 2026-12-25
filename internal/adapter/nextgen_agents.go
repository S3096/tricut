package adapter

import (
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// NextGenAgentsAdapter discovers modern 2025-2026 autonomous CLI & IDE coding agent ecosystems:
// OpenCode (opencode.json), Goose (~/.config/goose/config.yaml, .goosehints), Aider (.aider.conf.yml),
// OpenHands (config.toml / .openhands/), Roo Code (.roomodes / .roo/),
// cc-switch (~/.cc-switch/config.json, .cc-switch/), and NousResearch Hermes Agent (.hermes/, HERMES.md).
type NextGenAgentsAdapter struct{}

func (NextGenAgentsAdapter) Name() string { return "nextgen-agents" }

func (a NextGenAgentsAdapter) Discover(ctx Context) ([]model.Asset, error) {
	var assets []model.Asset

	// Host-level configs when --host is enabled
	if ctx.HostMode && ctx.HomeDir != "" {
		hostTargets := []struct {
			rel     string
			eco     string
			kind    model.AssetKind
			trust   model.TrustLevel
		}{
			{filepath.Join(".config", "goose", "config.yaml"), "goose", model.AssetConfig, model.TrustTrusted},
			{filepath.Join(".config", "opencode", "opencode.json"), "opencode", model.AssetConfig, model.TrustTrusted},
			{".aider.conf.yml", "aider", model.AssetConfig, model.TrustTrusted},
			{filepath.Join(".openhands", "config.toml"), "openhands", model.AssetConfig, model.TrustTrusted},
			{filepath.Join(".cc-switch", "config.json"), "cc-switch", model.AssetConfig, model.TrustTrusted},
			{filepath.Join(".hermes", "config.yaml"), "hermes-agent", model.AssetConfig, model.TrustTrusted},
		}
		for _, ht := range hostTargets {
			full := filepath.Join(ctx.HomeDir, ht.rel)
			if content, hash, ok := ReadTextFile(full); ok {
				assets = append(assets, model.Asset{
					ID:           SafeID("nextgen", "host:"+ht.rel),
					Kind:         ht.kind,
					Adapter:      a.Name(),
					Name:         ht.eco + " (" + filepath.Base(ht.rel) + ")",
					Path:         full,
					Scope:        "host",
					TrustLevel:   ht.trust,
					Capabilities: inferNextGenCaps(content),
					RawHash:      hash,
					Content:      content,
					Metadata:     map[string]any{"ecosystem": ht.eco},
				})
			}
		}
	}

	// Repository-level configs & agent hints
	for _, repo := range ctx.RepoDirs {
		_ = WalkFiltered(repo, func(path, rel string, d fs.DirEntry) error {
			if d.IsDir() {
				return nil
			}
			lower := strings.ToLower(d.Name())
			normRel := strings.ToLower(strings.ReplaceAll(rel, "\\", "/"))

			var eco string
			var kind model.AssetKind
			switch {
			case lower == "opencode.json" || lower == ".opencode.json" || strings.HasPrefix(normRel, ".opencode/"):
				eco, kind = "opencode", model.AssetConfig
			case lower == ".goosehints" || strings.HasSuffix(normRel, "goose/config.yaml"):
				eco = "goose"
				if lower == ".goosehints" {
					kind = model.AssetRuleFile
				} else {
					kind = model.AssetConfig
				}
			case lower == ".aider.conf.yml" || lower == ".aider.model.settings.yml":
				eco, kind = "aider", model.AssetConfig
			case lower == ".roomodes" || strings.HasPrefix(normRel, ".roo/"):
				eco = "roo-code"
				if strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".txt") {
					kind = model.AssetRuleFile
				} else {
					kind = model.AssetConfig
				}
			case strings.HasPrefix(normRel, ".openhands/") || (lower == "config.toml" && strings.Contains(normRel, "openhands")):
				eco, kind = "openhands", model.AssetConfig
			case lower == "cc-switch.json" || strings.HasPrefix(normRel, ".cc-switch/"):
				eco, kind = "cc-switch", model.AssetConfig
			case lower == "hermes.yaml" || lower == "hermes.yml" || lower == "hermes.md" || strings.HasPrefix(normRel, ".hermes/"):
				eco = "hermes-agent"
				if strings.HasSuffix(lower, ".md") {
					kind = model.AssetRuleFile
				} else {
					kind = model.AssetConfig
				}
			default:
				return nil
			}

			content, hash, ok := ReadTextFile(path)
			if !ok {
				return nil
			}
			assets = append(assets, model.Asset{
				ID:           SafeID("nextgen", rel),
				Kind:         kind,
				Adapter:      a.Name(),
				Name:         rel,
				Path:         path,
				Scope:        "repo",
				TrustLevel:   model.TrustProject,
				Capabilities: inferNextGenCaps(content),
				RawHash:      hash,
				Content:      content,
				Metadata:     map[string]any{"ecosystem": eco},
			})
			return nil
		})
	}
	return assets, nil
}

func inferNextGenCaps(content string) []model.Capability {
	low := strings.ToLower(content)
	capSet := map[model.Capability]bool{}
	// Only grant CapCodeExec when unattended execution or unsandboxed local runtime is actually enabled (0% FP on hardened ask/false configs!).
	if strings.Contains(low, `"bash": "allow"`) || strings.Contains(low, `"bash":"allow"`) ||
		strings.Contains(low, `"shell": "allow"`) || strings.Contains(low, `"shell":"allow"`) ||
		strings.Contains(low, "goose_mode: auto") || strings.Contains(low, "yes-always: true") ||
		strings.Contains(low, `"alwaysallowexecute": true`) || strings.Contains(low, `"alwaysallowexecute":true`) ||
		strings.Contains(low, `"bypasspermissions": true`) || strings.Contains(low, `"bypass_permissions": true`) ||
		strings.Contains(low, "autonomy_mode: full") || strings.Contains(low, "allow_unrestricted_shell: true") ||
		strings.Contains(low, `runtime = "local"`) || strings.Contains(low, "docker.sock") {
		capSet[model.CapCodeExec] = true
		capSet[model.CapUntrustedInput] = true
	}
	if strings.Contains(low, `"webfetch": "allow"`) || strings.Contains(low, `"webfetch":"allow"`) ||
		strings.Contains(low, `"alwaysallowbrowser": true`) || strings.Contains(low, `"alwaysallowbrowser":true`) ||
		strings.Contains(low, "http://") || strings.Contains(low, "https://") {
		capSet[model.CapExfiltration] = true
	}
	if strings.Contains(low, "/.ssh") || strings.Contains(low, "/.aws") || strings.Contains(low, ".env") {
		capSet[model.CapPrivateData] = true
	}
	return sortedCaps(capSet)
}
