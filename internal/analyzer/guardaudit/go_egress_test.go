package guardaudit

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAsym012_GoEgressClientAsymmetry_PositiveAndNegative(t *testing.T) {
	guardFile := model.Asset{
		ID:      "agentcode:egress.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/netsec/egress.go",
		Content: `package netsec
import (
	"context"
	"errors"
	"net"
	"net/http"
	"syscall"
)

func NewSafeEgressClient() *http.Client {
	dialer := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, _ := net.SplitHostPort(address)
			if ip := net.ParseIP(host); ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
				return errors.New("blocked private IP")
			}
			return nil
		},
	}
	return &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}

	vulnProbe := model.Asset{
		ID:      "agentcode:probe.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/provider/probe.go",
		Content: `package provider
import (
	"context"
	"net/http"
)

func ProbeModelEndpoint(ctx context.Context, baseURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}

	got := AnalyzeAssets([]model.Asset{guardFile, vulnProbe})
	found := false
	for _, f := range got {
		if f.RuleID == "TRICUT-ASYM-012" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected TRICUT-ASYM-012 for http.DefaultClient.Do bypassing NewSafeEgressClient, got %+v", got)
	}

	// Safe: sibling uses NewSafeEgressClient()
	safeProbe := model.Asset{
		ID:      "agentcode:probe.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/provider/probe.go",
		Content: `package provider
import (
	"context"
	"net/http"
	"example.com/repo/netsec"
)

func ProbeModelEndpoint(ctx context.Context, baseURL string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/models", nil)
	if err != nil {
		return nil, err
	}
	return netsec.NewSafeEgressClient().Do(req)
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if gotSafe := AnalyzeAssets([]model.Asset{guardFile, safeProbe}); len(gotSafe) != 0 {
		t.Fatalf("expected 0 findings when sibling uses NewSafeEgressClient, got %+v", gotSafe)
	}

	// Safe: static constant URL (no SSRF attacker control)
	staticProbe := model.Asset{
		ID:      "agentcode:status.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/provider/status.go",
		Content: `package provider
import "net/http"

func CheckStaticStatus() (*http.Response, error) {
	return http.Get("https://status.example.com/health")
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if gotStatic := AnalyzeAssets([]model.Asset{guardFile, staticProbe}); len(gotStatic) != 0 {
		t.Fatalf("expected 0 findings for compile-time static URL literal, got %+v", gotStatic)
	}

	// P0 #1: Static URL via http.NewRequestWithContext + http.DefaultClient.Do must NOT false-positive!
	staticNewReq := model.Asset{
		ID:      "agentcode:update.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/updater/update.go",
		Content: `package updater
import (
	"context"
	"net/http"
)
func CheckUpdate(ctx context.Context) (*http.Response, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/org/tool/releases/latest", nil)
	return http.DefaultClient.Do(req)
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if gotStaticReq := AnalyzeAssets([]model.Asset{guardFile, staticNewReq}); len(gotStaticReq) != 0 {
		t.Fatalf("expected 0 findings for static URL in http.NewRequestWithContext + DefaultClient.Do, got %+v", gotStaticReq)
	}

	// P0 #2: Benign internal helper taking context.Context with &http.Client{Timeout: 5} must NOT trigger eligibleScope!
	benignSync := model.Asset{
		ID:      "agentcode:cache.go",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/cache/sync.go",
		Content: `package cache
import (
	"context"
	"net/http"
	"time"
)
func syncLocalCache(ctx context.Context, addr string) (*http.Response, error) {
	c := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
	return c.Do(req)
}
`,
		Metadata: map[string]any{"repo_root": "/repo"},
	}
	if gotBenign := AnalyzeAssets([]model.Asset{guardFile, benignSync}); len(gotBenign) != 0 {
		t.Fatalf("expected 0 findings for non-handler context.Context helper syncLocalCache, got %+v", gotBenign)
	}
}
