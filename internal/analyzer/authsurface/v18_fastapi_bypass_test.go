package authsurface

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestFastAPIDirectCallDependencyBypass(t *testing.T) {
	vuln := model.Asset{
		ID:       "py-fastapi-bypass",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/app/routers/settings.py",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `from fastapi import APIRouter, Depends

router = APIRouter()

@router.put("/resource")
async def update_resource(body: dict, admin=Depends(require_admin())):
    return {"updated": True}

@router.put("/agents/{agent_id}/resource")
async def legacy_update_resource(agent_id: str, body: dict, user=Depends(get_current_user)):
    return await update_resource(body)
`,
	}
	got := AnalyzeAssets([]model.Asset{vuln})
	if len(got) != 1 || got[0].RuleID != "TRICUT-AUTH-003" {
		t.Fatalf("expected TRICUT-AUTH-003 on direct await to admin route, got: %+v", got)
	}

	safe := model.Asset{
		ID:       "py-fastapi-safe",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/app/routers/settings_safe.py",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `from fastapi import APIRouter, Depends

router = APIRouter()

@router.put("/resource")
async def update_resource(body: dict, admin=Depends(require_admin())):
    return {"updated": True}

@router.put("/agents/{agent_id}/resource")
async def legacy_update_resource(agent_id: str, body: dict, admin=Depends(require_admin())):
    return await update_resource(body, admin=admin)
`,
	}
	if res := AnalyzeAssets([]model.Asset{safe}); len(res) != 0 {
		t.Fatalf("expected 0 findings when caller route enforces require_admin, got: %+v", res)
	}

	// P0 #2 regression: method call `service.update_resource(...)` and nested `def update_resource()` must NOT FP.
	methodCallSafe := model.Asset{
		ID:       "py-fastapi-method-safe",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/app/routers/method_safe.py",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `from fastapi import APIRouter, Depends

router = APIRouter()

@router.put("/admin/resource")
async def update_resource(body: dict, admin=Depends(require_admin())):
    return {"updated": True}

@router.put("/user/resource")
async def user_update(body: dict, user=Depends(get_current_user)):
    def update_resource(x):
        return x
    return await service.update_resource(body)
`,
	}
	if res := AnalyzeAssets([]model.Asset{methodCallSafe}); len(res) != 0 {
		t.Fatalf("expected 0 findings for service.update_resource() method call & nested def, got: %+v", res)
	}

	// P1 #4 regression: cross-file explicit import from unauthenticated router (no Depends) + single-line body + router-level admin dep.
	crossAdmin := model.Asset{
		ID:       "py-fastapi-cross-admin",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/app/routers/admin_ops.py",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `from fastapi import APIRouter, Depends

router = APIRouter(dependencies=[Depends(require_admin)])

@router.post("/wipe")
async def wipe_state(payload: dict):
    return {"wiped": True}
`,
	}
	crossUnauth := model.Asset{
		ID:       "py-fastapi-cross-unauth",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repo/app/routers/legacy_ops.py",
		Metadata: map[string]any{"repo_root": "/repo"},
		Content: `from fastapi import APIRouter
from app.routers.admin_ops import wipe_state

router = APIRouter()

@router.post("/legacy-wipe")
async def legacy_wipe(payload: dict): return await wipe_state(payload)
`,
	}
	if res := AnalyzeAssets([]model.Asset{crossAdmin, crossUnauth}); len(res) != 1 || res[0].RuleID != "TRICUT-AUTH-003" {
		t.Fatalf("expected TRICUT-AUTH-003 on cross-file unauthenticated direct call, got: %+v", res)
	}
}
