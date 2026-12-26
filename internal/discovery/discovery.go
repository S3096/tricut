package discovery

import (
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/S3096/tricut/internal/adapter"
	"github.com/S3096/tricut/internal/model"
)

// Engine coordinates concurrent multi-ecosystem discovery across host and repository targets.
type Engine struct {
	adapters []adapter.Adapter
}

// NewDefaultEngine returns the standard set of Tricut ecosystem adapters.
func NewDefaultEngine() *Engine {
	return &Engine{
		adapters: []adapter.Adapter{
			adapter.ClaudeCodeAdapter{},
			adapter.CursorAdapter{},
			adapter.WindsurfAdapter{},
			adapter.OpenClawAdapter{},
			adapter.GenericAgentAdapter{},
			adapter.IDEExtrasAdapter{},
			adapter.ZedAdapter{},
			adapter.ContinueAdapter{},
			adapter.ChineseAgentsAdapter{},
			adapter.NextGenAgentsAdapter{},
			adapter.AIPlatformsAdapter{},
			adapter.GitHooksAdapter{},
			adapter.WorkflowAdapter{},
			adapter.ContainerAdapter{},
			adapter.K8sAgentAdapter{},
			adapter.AgentCodeAdapter{},
			adapter.CICDAdapter{},
		},
	}
}

// Discover runs all adapters concurrently and collects normalized assets plus host crown-jewel metadata.
func (e *Engine) Discover(ctx adapter.Context) ([]model.Asset, error) {
	if ctx.HostMode && ctx.HomeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			ctx.HomeDir = h
		}
	}

	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		assets []model.Asset
	)

	for _, ad := range e.adapters {
		wg.Add(1)
		go func(a adapter.Adapter) {
			defer wg.Done()
			found, err := a.Discover(ctx)
			if err != nil || len(found) == 0 {
				return
			}
			mu.Lock()
			assets = append(assets, found...)
			mu.Unlock()
		}(ad)
	}
	wg.Wait()

	// Optional read-only live MCP tools/list introspection (--probe-mcp).
	if ctx.ProbeMCP {
		probed := adapter.ProbeLiveMCPServers(assets)
		if len(probed) > 0 {
			assets = append(assets, probed...)
		}
	}

	// In host mode, record existence of high-value local crown-jewel directories (metadata ONLY; never read private keys).
	if ctx.HostMode && ctx.HomeDir != "" {
		crownJewels := []struct {
			name string
			rel  string
		}{
			{"SSH Keys (~/.ssh)", ".ssh"},
			{"AWS Credentials (~/.aws/credentials)", filepath.Join(".aws", "credentials")},
			{"Kubernetes Config (~/.kube/config)", filepath.Join(".kube", "config")},
			{"NPM Auth (~/.npmrc)", ".npmrc"},
		}
		for _, cj := range crownJewels {
			full := filepath.Join(ctx.HomeDir, cj.rel)
			if _, err := os.Stat(full); err == nil {
				assets = append(assets, model.Asset{
					ID:           adapter.SafeID("crownjewel", cj.rel),
					Kind:         model.AssetSecretFile,
					Adapter:      "host",
					Name:         cj.name,
					Path:         full,
					Scope:        "host",
					TrustLevel:   model.TrustTrusted,
					Capabilities: []model.Capability{model.CapPrivateData},
					Metadata:     map[string]any{"crown_jewel": true},
				})
			}
		}
	}

	// Sort deterministically BEFORE deduplicating so concurrent adapter outputs never race on collisions.
	sort.SliceStable(assets, func(i, j int) bool {
		if assets[i].Adapter != assets[j].Adapter {
			return assets[i].Adapter < assets[j].Adapter
		}
		if assets[i].ID != assets[j].ID {
			return assets[i].ID < assets[j].ID
		}
		return assets[i].Path < assets[j].Path
	})
	seen := make(map[string]bool, len(assets))
	dedup := make([]model.Asset, 0, len(assets))
	for _, a := range assets {
		if seen[a.ID] {
			continue
		}
		seen[a.ID] = true
		dedup = append(dedup, a)
	}

	return dedup, nil
}
