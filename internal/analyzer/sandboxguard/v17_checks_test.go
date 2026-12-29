package sandboxguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestClientControlledContainerPrivEsc(t *testing.T) {
	vulnPy := model.Asset{
		ID:      "py-sandbox-privesc",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/services/docker_service.py",
		Content: `def create_container(self, request):
    host_config = {"cap_drop": ["ALL"]}
    if request.extensions.get("bootstrap.isolation") == "enable":
        host_config["cap_add"] = ["SYS_ADMIN"]
        host_config["security_opt"] = ["seccomp=unconfined", "apparmor=unconfined"]
        host_config["MaskedPaths"] = []
    return host_config`,
	}
	got := Analyze(vulnPy)
	if len(got) != 1 || got[0].RuleID != "TRICUT-SANDBOX-004" {
		t.Fatalf("expected TRICUT-SANDBOX-004 for client-controlled container privesc, got: %+v", got)
	}

	safePy := model.Asset{
		ID:      "py-sandbox-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/services/docker_service.py",
		Content: `def create_container(self, request):
    host_config = {"cap_drop": ["ALL"]}
    if self.config.allow_privileged_runtime and request.platform.os == "windows":
        host_config["privileged"] = True
    return host_config`,
	}
	if res := Analyze(safePy); len(res) != 0 {
		t.Fatalf("expected 0 findings when gated by server operator config flag, got: %+v", res)
	}
}

func TestCallerTrustRemoteCode(t *testing.T) {
	vuln := model.Asset{
		ID:      "py-finetune-vuln",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/backend/python/finetune/backend.py",
		Content: `def start_job(request):
    extra = request.extra_options or {}
    model_kwargs = {}
    if extra.get("trust_remote_code", "false").lower() == "true":
        model_kwargs["trust_remote_code"] = True
    return AutoModelForCausalLM.from_pretrained(request.model, **model_kwargs)`,
	}
	got := Analyze(vuln)
	if len(got) != 1 || got[0].RuleID != "TRICUT-SANDBOX-005" {
		t.Fatalf("expected TRICUT-SANDBOX-005 for caller-controlled trust_remote_code, got: %+v", got)
	}

	safe := model.Asset{
		ID:      "py-finetune-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/backend/python/finetune/backend.py",
		Content: `def start_job(request):
    extra = request.extra_options or {}
    allow = os.environ.get("ALLOW_TRUST_REMOTE_CODE", "false").lower() == "true"
    trc = allow and extra.get("trust_remote_code", "false").lower() == "true"
    return AutoModelForCausalLM.from_pretrained(request.model, trust_remote_code=trc)`,
	}
	if res := Analyze(safe); len(res) != 0 {
		t.Fatalf("expected 0 findings when trust_remote_code requires server env opt-in, got: %+v", res)
	}

	// Local CLI config loader without API/request serving context -> 0 FP.
	localCLI := model.Asset{
		ID:      "py-local-cli-safe",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/src/cli/eval_local.py",
		Content: `def load_local_weights(config):
    return AutoModelForCausalLM.from_pretrained(config.model_path, trust_remote_code=config.trust_remote_code)`,
	}
	if res := Analyze(localCLI); len(res) != 0 {
		t.Fatalf("expected 0 findings on local non-API config.trust_remote_code loader, got: %+v", res)
	}

	// Dict-subscript cap_add=["SYS_ADMIN"] alone MUST trigger TRICUT-SANDBOX-004.
	capAddOnly := model.Asset{
		ID:      "py-cap-add-only",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "/repo/server/services/docker_service.py",
		Content: `def create_container(self, request):
    host_config = {"cap_drop": ["ALL"]}
    if request.extensions.get("bootstrap.isolation") == "enable":
        host_config["cap_add"] = ["SYS_ADMIN"]
    return host_config`,
	}
	if res := Analyze(capAddOnly); len(res) != 1 || res[0].RuleID != "TRICUT-SANDBOX-004" {
		t.Fatalf("expected TRICUT-SANDBOX-004 on dict-subscript host_config['cap_add'] = ['SYS_ADMIN'], got: %+v", res)
	}
}
