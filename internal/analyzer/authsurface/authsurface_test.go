package authsurface

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeAssets_FastAPIRawHeaderBypass(t *testing.T) {
	vuln := model.Asset{
		ID:       "agentcode:api/files.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-auth/api/files.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-auth"},
		Content: `from fastapi import APIRouter, Depends, Header

router = APIRouter()

@router.get("/workspace/list")
async def list_files(user_id: str = Depends(get_current_user_id)):
    return {"user": user_id}

@router.get("/workspace/files")
async def download_file(token: str = None, x_user_id: str = Header(default=None, alias="X-User-ID")):
    if token:
        user_id = verify_token(token)
    elif x_user_id:
        user_id = x_user_id
    return {"user": user_id}
`,
	}
	got := AnalyzeAssets([]model.Asset{vuln})
	if len(got) != 1 || got[0].RuleID != "TRICUT-AUTH-001" {
		t.Fatalf("expected TRICUT-AUTH-001 on FastAPI raw X-User-ID fallback, got %+v", got)
	}

	safe := model.Asset{
		ID:       "agentcode:api/files_safe.py",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-auth-safe/api/files.py",
		Metadata: map[string]any{"repo_root": "/tmp/synth-auth-safe"},
		Content: `from fastapi import APIRouter, Depends

router = APIRouter()

@router.get("/workspace/files")
async def download_file(user_id: str = Depends(get_current_user_id)):
    return {"user": user_id}
`,
	}
	if sgot := AnalyzeAssets([]model.Asset{safe}); len(sgot) != 0 {
		t.Fatalf("expected 0 findings on Depends-protected route, got %+v", sgot)
	}
}

func TestAnalyzeAssets_SpringMVCInterceptorPrefixGap(t *testing.T) {
	cfg := model.Asset{
		ID:       "agentcode:config/WebConfig.java",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-spring/src/main/java/WebConfig.java",
		Metadata: map[string]any{"repo_root": "/tmp/synth-spring"},
		Content: `public class WebConfig implements WebMvcConfigurer {
  @Override
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(authInterceptor).addPathPatterns("/console/v1/**", "/api/v1/**");
  }
}`,
	}
	exposedCtrl := model.Asset{
		ID:       "agentcode:controller/PromptController.java",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-spring/src/main/java/PromptController.java",
		Metadata: map[string]any{"repo_root": "/tmp/synth-spring"},
		Content: `@RestController
@RequestMapping("/api/prompts")
public class PromptController {
  @PostMapping("/run")
  public String runPrompt() { return "ok"; }
}`,
	}
	protectedCtrl := model.Asset{
		ID:       "agentcode:controller/ConsoleController.java",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-spring/src/main/java/ConsoleController.java",
		Metadata: map[string]any{"repo_root": "/tmp/synth-spring"},
		Content: `@RestController
@RequestMapping("/console/v1/items")
public class ConsoleController {
  @GetMapping
  public String list() { return "ok"; }
}`,
	}
	healthCtrl := model.Asset{
		ID:       "agentcode:controller/HealthController.java",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-spring/src/main/java/HealthController.java",
		Metadata: map[string]any{"repo_root": "/tmp/synth-spring"},
		Content: `@RestController
@RequestMapping("/health")
public class HealthController {
  @GetMapping
  public String ok() { return "ok"; }
}`,
	}
	got := AnalyzeAssets([]model.Asset{cfg, exposedCtrl, protectedCtrl, healthCtrl})
	if len(got) != 1 || got[0].RuleID != "TRICUT-AUTH-001" || got[0].FilePath != exposedCtrl.Path {
		t.Fatalf("expected exactly 1 TRICUT-AUTH-001 on unguarded /api/prompts controller, got %+v", got)
	}

	// Global SecurityFilterChain must suppress all findings (0% FPR).
	secBean := model.Asset{
		ID:       "agentcode:config/SecurityConfig.java",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-spring/src/main/java/SecurityConfig.java",
		Metadata: map[string]any{"repo_root": "/tmp/synth-spring"},
		Content:  `@EnableWebSecurity public class SecurityConfig { public SecurityFilterChain chain() { return null; } }`,
	}
	if sgot := AnalyzeAssets([]model.Asset{cfg, exposedCtrl, secBean}); len(sgot) != 0 {
		t.Fatalf("expected 0 findings when SecurityFilterChain is present, got %+v", sgot)
	}
}

func TestAnalyzeAssets_GoProxyWasmFailOpen(t *testing.T) {
	vuln := model.Asset{
		ID:       "agentcode:filter/auth.go",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-wasm/filter/auth.go",
		Metadata: map[string]any{"repo_root": "/tmp/synth-wasm"},
		Content: `package filter
import "net/url"
func (ctx *httpCtx) OnHttpRequestHeaders(numHeaders int, endOfStream bool) types.Action {
	defer recoverPanic()
	u, _ := url.Parse(rawPath)
	if u.Path == "/admin" {
		return types.ActionPause
	}
	return types.ActionContinue
}
`,
	}
	got := AnalyzeAssets([]model.Asset{vuln})
	if len(got) != 1 || got[0].RuleID != "TRICUT-AUTH-001" {
		t.Fatalf("expected TRICUT-AUTH-001 on fail-open Proxy-Wasm filter, got %+v", got)
	}

	safe := model.Asset{
		ID:       "agentcode:filter/auth_safe.go",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/tmp/synth-wasm-safe/filter/auth.go",
		Metadata: map[string]any{"repo_root": "/tmp/synth-wasm-safe"},
		Content: `package filter
import "net/url"
func (ctx *httpCtx) OnHttpRequestHeaders(numHeaders int, endOfStream bool) (action types.Action) {
	defer func() {
		if r := recover(); r != nil {
			action = types.ActionPause
		}
	}()
	u, err := url.Parse(rawPath)
	if err != nil {
		return types.ActionPause
	}
	if u.Path == "/admin" {
		return types.ActionPause
	}
	return types.ActionContinue
}
`,
	}
	if sgot := AnalyzeAssets([]model.Asset{safe}); len(sgot) != 0 {
		t.Fatalf("expected 0 findings on named-return fail-closed Proxy-Wasm filter, got %+v", sgot)
	}
}
