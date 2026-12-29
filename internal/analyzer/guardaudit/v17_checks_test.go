package guardaudit

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestGoCORSFallbackAndWSCheckOriginAsymmetry(t *testing.T) {
	assets := []model.Asset{
		{
			ID:      "go-app",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "/repo/core/http/app.go",
			Content: `package httpapp
import (
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)
func NewApp(e *echo.Echo, corsEnabled bool) {
	if corsEnabled {
		e.Use(middleware.CORSWithConfig(middleware.CORSConfig{AllowOrigins: []string{"https://app.example"}}))
	} else {
		e.Use(middleware.CORS())
	}
}`,
		},
		{
			ID:      "go-ws-guarded",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "/repo/core/http/logs_ws.go",
			Content: `package httpapp
import (
	"net/http"
	"net/url"
	"github.com/gorilla/websocket"
)
var safeUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		u, err := url.Parse(r.Header.Get("Origin"))
		return err == nil && u.Host == r.Host
	},
}`,
		},
		{
			ID:      "go-ws-vuln",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "/repo/core/http/realtime_ws.go",
			Content: `package httpapp
import (
	"net/http"
	"github.com/gorilla/websocket"
)
var openUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}`,
		},
	}

	findings := AnalyzeAssets(assets)
	corsHit := false
	wsHit := false
	for _, f := range findings {
		if f.RuleID == "TRICUT-TRANS-006" && f.AssetID == "go-app" {
			corsHit = true
		}
		if f.RuleID == "TRICUT-TRANS-006" && f.AssetID == "go-ws-vuln" {
			wsHit = true
		}
	}
	if !corsHit || !wsHit {
		t.Fatalf("expected both Go CORS fallback and WS CheckOrigin asymmetry TRICUT-TRANS-006 findings, got: %+v", findings)
	}
}

func TestPythonLLMAndCDPSSRFAsymmetry(t *testing.T) {
	assets := []model.Asset{
		{
			ID:      "py-llm-asym",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "/repo/app/llm/dispatch.py",
			Content: `import httpx, litellm

def call_provider_a(api_base, msgs):
    client = httpx.AsyncClient(follow_redirects=False)
    return litellm.acompletion(model="gpt", api_base=api_base, messages=msgs, client=client)

def call_provider_b(api_base, msgs):
    return litellm.acompletion(model="custom", api_base=api_base, messages=msgs)
`,
		},
		{
			ID:      "py-cdp-guard",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "/repo/app/browser/cdp_retry.py",
			Content: `import httpx
def connect_over_cdp_with_retry(url):
    resp = httpx.get(url + "/json/version", follow_redirects=False)
    ws_url = resp.json()["webSocketDebuggerUrl"]
    if not validate_browser_host(ws_url):
        raise ValueError("private ip blocked")
    return PinnedCdpRelay(ws_url)
`,
		},
		{
			ID:      "py-cdp-raw",
			Kind:    model.AssetWorkflow,
			Adapter: "agentcode",
			Path:    "/repo/app/browser/cdp_diag.py",
			Content: `async def connect_with_diag(playwright, remote_browser_url):
    return await playwright.chromium.connect_over_cdp(remote_browser_url)
`,
		},
	}

	findings := AnalyzeAssets(assets)
	llmHit := false
	cdpHit := false
	for _, f := range findings {
		if f.RuleID == "TRICUT-ASYM-013" && f.AssetID == "py-llm-asym" {
			llmHit = true
		}
		if f.RuleID == "TRICUT-ASYM-013" && f.AssetID == "py-cdp-raw" {
			cdpHit = true
		}
	}
	if !llmHit || !cdpHit {
		t.Fatalf("expected both LLM redirect and CDP webSocketDebuggerUrl TRICUT-ASYM-013 findings, got: %+v", findings)
	}
}

func TestV17GuardAuditEdgeCases(t *testing.T) {
	// 1. Go `else if cfg.EnableCORS { e.Use(middleware.CORS()) }` must NOT trigger TRICUT-TRANS-006.
	elseIfSafe := model.Asset{
		ID:      "go-cors-elseif",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/http/app.go",
		Content: `package app
import (
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)
func New(e *echo.Echo, customCORS, enableCORS bool) {
	if customCORS {
		e.Use(middleware.CORSWithConfig(middleware.CORSConfig{AllowOrigins: []string{"https://ok.example"}}))
	} else if enableCORS {
		e.Use(middleware.CORS())
	}
}`,
	}
	if got := AnalyzeAssets([]model.Asset{elseIfSafe}); len(got) != 0 {
		t.Fatalf("expected 0 findings on else-if CORS branch, got: %+v", got)
	}

	// 2. Go WS CheckOrigin: return true with `// TODO: add Bearer auth` comment MUST still fire TRICUT-TRANS-006.
	wsGuarded := model.Asset{
		ID:      "go-ws-ok",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/http/logs.go",
		Content: `package app
import ("net/http"; "net/url"; "github.com/gorilla/websocket")
var u1 = websocket.Upgrader{ CheckOrigin: func(r *http.Request) bool { u, _ := url.Parse(r.Header.Get("Origin")); return u != nil && u.Host == r.Host } }`,
	}
	wsCommentDecoy := model.Asset{
		ID:      "go-ws-comment",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/http/chat.go",
		Content: `package app
import ("net/http"; "github.com/gorilla/websocket")
// TODO: add Authorization Bearer check later
var u2 = websocket.Upgrader{ CheckOrigin: func(r *http.Request) bool { return true } }`,
	}
	if got := AnalyzeAssets([]model.Asset{wsGuarded, wsCommentDecoy}); len(got) != 1 || got[0].RuleID != "TRICUT-TRANS-006" {
		t.Fatalf("expected TRICUT-TRANS-006 despite Bearer comment decoy, got: %+v", got)
	}

	// 3. Python ASYM-013A: unrelated `if` statement before unconditional `follow_redirects=False` -> 0 FP.
	pyUncondSafe := model.Asset{
		ID:      "py-llm-uncond-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/app/llm/safe_dispatch.py",
		Content: `import httpx, litellm

def call_any(api_base, msgs, debug=False):
    if debug:
        print("calling", api_base)
    client = httpx.AsyncClient(follow_redirects=False)
    return litellm.acompletion(model="custom", api_base=api_base, messages=msgs, client=client)
`,
	}
	if got := AnalyzeAssets([]model.Asset{pyUncondSafe}); len(got) != 0 {
		t.Fatalf("expected 0 findings when follow_redirects=False is unconditional after unrelated if, got: %+v", got)
	}

	// 4. Go ASYM-012: multi-return dynamic URL getter (`if custom != "" { return custom }; return "https://..."`) must NOT be treated as static!
	goGuard := model.Asset{
		ID:      "go-ssrf-guard",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/net/egress.go",
		Content: `package netguard
import ("context"; "errors"; "net"; "net/http"; "syscall")
func SafeClient() *http.Client {
	d := &net.Dialer{Control: func(network, addr string, c syscall.RawConn) error {
		host, _, _ := net.SplitHostPort(addr)
		ip := net.ParseIP(host)
		if ip != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) { return errors.New("blocked") }
		return nil
	}}
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) { return d.DialContext(ctx, n, a) }}}
}`,
	}
	goDynGetter := model.Asset{
		ID:      "go-dyn-getter",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/api/probe.go",
		Content: `package api
import "net/http"
func resolveEndpoint(custom string) string {
	if custom != "" {
		return custom
	}
	return "https://api.default.example"
}
func ProbeProvider(custom string) (*http.Response, error) {
	return http.DefaultClient.Get(resolveEndpoint(custom))
}`,
	}
	if got := AnalyzeAssets([]model.Asset{goGuard, goDynGetter}); len(got) != 1 || got[0].RuleID != "TRICUT-ASYM-012" {
		t.Fatalf("expected TRICUT-ASYM-012 when URL getter has dynamic return branch, got: %+v", got)
	}
}
