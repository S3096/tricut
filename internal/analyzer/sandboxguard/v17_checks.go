package sandboxguard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-SANDBOX-004: Client-Controlled Sandbox Container Privilege Escalation Overrides ---
	reContainerSpecCtx    = regexp.MustCompile(`(?i)(?:securityContext|security_context|host_config|HostConfig|PodSpec|cap_add|cap_drop|ContainerConfig|sandbox_?config|sandbox_?spec)`)
	reCallerFieldTrigger  = regexp.MustCompile(`(?i)(?:\b(?:request|req|spec|payload|params|body)\.(?:platform|extensions|template|profile|isolation|runtime_?options)\b|\bextensions\s*(?:\.get\s*\(|\[)\s*["'][^"']+["']|\bplatform\.os\s*==\s*["']windows["']|\b(?:req|request)\.Extensions\b)`)
	rePrivEscContainerMut = regexp.MustCompile(`(?i)(?:["']privileged["']\s*\]?\s*[:=]\s*(?:True|true)\b|\bPrivileged\s*:\s*(?:ptr\.To\s*\(\s*true\s*\)|true)\b|(?:["']cap_add["']\s*\]|cap_add)(?:\.(?:add|append)\s*\(|\s*[\+=]\s*\[)[^\n]{0,80}["'](?:CAP_)?SYS_ADMIN["']|\b(?:CapAdd|Capabilities)\b[^\n]{0,80}["'](?:CAP_)?SYS_ADMIN["']|(?:apparmor|seccomp)\s*=\s*unconfined\b|(?:seccompProfile|appArmorProfile)[^\n]{0,60}Unconfined\b|host_config\s*\[\s*["']MaskedPaths["']\s*\]\s*=\s*\[\s*\]|/dev/kvm)`)
	reOperatorOptInGate   = regexp.MustCompile(`(?i)(?:self\.config\.(?:allow|enable)_[a-z0-9_]*(?:privileged|windows|kvm|isolation|sys_admin)|config\.(?:allow|enable)_[a-z0-9_]*(?:privileged|windows|kvm|isolation)|os\.environ\.get\s*\([^)\n]*(?:ALLOW|ENABLE)_(?:PRIVILEGED|WINDOWS|KVM|ISOLATION)|os\.Getenv\s*\([^)\n]*(?:ALLOW|ENABLE)_(?:PRIVILEGED|WINDOWS|KVM|ISOLATION)|image_digest_allowlist|allowed_privileged_images)`)

	// --- TRICUT-SANDBOX-005: Caller-Controlled trust_remote_code=True in Model Loader / Fine-Tuning API ---
	reFromPretrainedCall   = regexp.MustCompile(`(?i)(?:\.from_pretrained\s*\(|AutoModel[A-Za-z0-9_]*\.from_pretrained|AutoTokenizer\.from_pretrained|load_dataset\s*\()`)
	reCallerTrustRemote    = regexp.MustCompile(`(?i)(?:(?:extra|extra_options|options|params|payload|req|request|body)\s*(?:\.get\s*\(\s*["']trust_remote_code["']|\[\s*["']trust_remote_code["']\s*\]|\.trust_remote_code\b)|model_kwargs\s*\[\s*["']trust_remote_code["']\s*\]\s*=\s*(?:True|trust_remote_code))`)
	reGenericTrustRemote   = regexp.MustCompile(`(?i)(?:config|kwargs)\s*(?:\.get\s*\(\s*["']trust_remote_code["']|\[\s*["']trust_remote_code["']\s*\]|\.trust_remote_code\b)`)
	reModelServingAPICtx   = regexp.MustCompile(`(?i)(?:@app\.|@router\.|FastAPI|APIRouter|grpc|servicer|\brequest\.|\breq\.|def\s+[a-z_]*(?:start_finetune|fine_tune|finetune|load_model|serve_model|create_job|start_job))`)
	reHardcodedTrustFalse  = regexp.MustCompile(`(?i)trust_remote_code\s*[:=]\s*False\b`)
	reTrustRemoteDynamic   = regexp.MustCompile(`(?i)trust_remote_code\s*[:=]\s*(?:True\b|bool\s*\(|[a-zA-Z_][a-zA-Z0-9_.]*)`)
	reTrustRemoteEnvOptIn  = regexp.MustCompile(`(?i)(?:ALLOW_TRUST_REMOTE_CODE|allow_trust_remote_code|ENABLE_TRUST_REMOTE_CODE|enable_trust_remote_code)`)
	reOfflineBenchPath     = regexp.MustCompile(`(?i)/(?:bench|benchmarks|evals|notebooks|scripts)/`)
)

// analyzeClientControlledContainerPrivEsc detects TRICUT-SANDBOX-004 across Python and Go
// sandbox orchestrators where caller-supplied API request fields (e.g., `request.platform`,
// `request.extensions[...]`) inject `privileged=true`, `CAP_SYS_ADMIN`, `seccomp/apparmor=unconfined`,
// `MaskedPaths=[]`, or host `/dev/kvm` into container specs without an operator opt-in gate.
func analyzeClientControlledContainerPrivEsc(asset model.Asset, ext string) []model.Finding {
	var active string
	if ext == ".py" {
		active = maskPythonCommentsAndDocstrings(asset.Content)
	} else {
		active = maskCStyleComments(asset.Content)
	}
	if !reContainerSpecCtx.MatchString(active) || !reCallerFieldTrigger.MatchString(active) {
		return nil
	}
	if reOperatorOptInGate.MatchString(active) {
		return nil
	}
	for _, loc := range rePrivEscContainerMut.FindAllStringIndex(active, -1) {
		// Ensure a caller-controlled field trigger appears within a reasonable proximity (±2500 bytes) of the privilege mutation.
		winStart := loc[0] - 2500
		if winStart < 0 {
			winStart = 0
		}
		winEnd := loc[1] + 600
		if winEnd > len(active) {
			winEnd = len(active)
		}
		if !reCallerFieldTrigger.MatchString(active[winStart:winEnd]) {
			continue
		}

		line := lineNumber(asset.Content, loc[0])
		ev := strings.Join(strings.Fields(active[loc[0]:loc[1]]), " ")
		if len(ev) > 140 {
			ev = ev[:137] + "..."
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-SANDBOX-004:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-SANDBOX-004",
			Title:         "Client-Controlled Sandbox Request Injects Privileged Container Escape Posture (`privileged` / `CAP_SYS_ADMIN` / `unconfined`)",
			TitleZH:       "沙箱创建接口允许客户端字段直接注入容器逃逸特权（`privileged` / `CAP_SYS_ADMIN` / `unconfined`）",
			Description:   "This sandbox orchestrator reads a caller-controlled request field (`platform` / `extensions` / `profile`) and injects host-escape-capable Linux container privileges (`privileged: true`, `CAP_SYS_ADMIN`, `seccomp/apparmor=unconfined`, `MaskedPaths=[]`, or host `/dev/kvm`) without checking a server-side operator opt-in configuration flag or image digest allowlist.",
			DescriptionZH: "该沙箱编排服务根据调用方传入的请求字段（`platform` / `extensions` / `profile`）直接向容器配置注入 `privileged: true`、`CAP_SYS_ADMIN`、`seccomp/apparmor=unconfined`、`MaskedPaths=[]` 或宿主机 `/dev/kvm`，却缺少服务端运维 opt-in 开关与镜像白名单校验，任意租户可直接逃逸至宿主机 Root。",
			Severity:      model.SeverityCritical,
			CVSS:          9.6,
			OWASPASI:      []string{"ASI05"},
			CWE:           []string{"CWE-250", "CWE-269"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      fmt.Sprintf("caller request field drives container privilege mutation (%s) without operator opt-in gate", ev),
			Remediation:   "Gate privileged container profiles, `CAP_SYS_ADMIN`, `/dev/kvm`, and unconfined seccomp/AppArmor overrides behind an explicit server-side operator config boolean (default `false`) and pinned image-digest allowlists; never allow client `extensions` to clear `cap_drop` or `MaskedPaths`.",
			RemediationZH: "为特权容器模式、`CAP_SYS_ADMIN`、`/dev/kvm` 与 `unconfined` 策略增加默认关闭的服务端运维开关与镜像摘要白名单，严禁客户端扩展参数覆盖 `cap_drop` 或清空 `MaskedPaths`。",
			FixCost:       1,
		}}
	}
	return nil
}

// analyzeCallerTrustRemoteCode detects TRICUT-SANDBOX-005:
// Python AI serving or fine-tuning backends forwarding caller-supplied `trust_remote_code`
// into HuggingFace `from_pretrained(...)` without an explicit server-side opt-in env guard.
func analyzeCallerTrustRemoteCode(asset model.Asset) []model.Finding {
	normPath := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(asset.Path, `\`, "/")))
	if reOfflineBenchPath.MatchString(normPath) {
		return nil
	}
	active := maskPythonCommentsAndDocstrings(asset.Content)
	if !reFromPretrainedCall.MatchString(active) || reTrustRemoteEnvOptIn.MatchString(active) {
		return nil
	}
	locs := reCallerTrustRemote.FindAllStringIndex(active, -1)
	if len(locs) == 0 && reModelServingAPICtx.MatchString(active) {
		locs = reGenericTrustRemote.FindAllStringIndex(active, -1)
	}
	for _, loc := range locs {
		// If every `from_pretrained(...)` / assignment in this window hardcodes `trust_remote_code=False`
		// with no non-False assignment, skip.
		winStart := loc[0] - 80
		if winStart < 0 {
			winStart = 0
		}
		winEnd := loc[1] + 280
		if winEnd > len(active) {
			winEnd = len(active)
		}
		win := active[winStart:winEnd]
		if reHardcodedTrustFalse.MatchString(win) {
			hasNonFalse := false
			for _, dm := range reTrustRemoteDynamic.FindAllString(win, -1) {
				if !reHardcodedTrustFalse.MatchString(dm) {
					hasNonFalse = true
					break
				}
			}
			if !hasNonFalse {
				continue
			}
		}

		line := lineNumber(asset.Content, loc[0])
		ev := strings.Join(strings.Fields(active[loc[0]:loc[1]]), " ")
		if len(ev) > 140 {
			ev = ev[:137] + "..."
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-SANDBOX-005:%s:%d", asset.ID, line),
			RuleID:        "TRICUT-SANDBOX-005",
			Title:         "Caller-Controlled `trust_remote_code=True` Forwarded to Model Loader Without Server Opt-In Gate",
			TitleZH:       "模型加载/微调接口允许调用方传入 `trust_remote_code=True` 且缺少服务端安全开关（任意代码执行）",
			Description:   "This Python serving or fine-tuning backend reads `trust_remote_code` from caller-supplied request options and forwards it into `from_pretrained(...)` without enforcing a server-side operator opt-in environment variable (`ALLOW_TRUST_REMOTE_CODE`). Any caller able to trigger model loading or fine-tuning can execute arbitrary Python code from an attacker-controlled model repository.",
			DescriptionZH: "该 Python 推理或微调后端直接从请求参数读取 `trust_remote_code` 并透传至 `from_pretrained(...)`，未受服务端运维环境变量（如 `ALLOW_TRUST_REMOTE_CODE`）保护，攻击者可指定恶意模型仓库在服务端执行任意 Python 代码。",
			Severity:      model.SeverityCritical,
			CVSS:          9.4,
			OWASPASI:      []string{"ASI05"},
			CWE:           []string{"CWE-94", "CWE-502"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          line,
			Evidence:      fmt.Sprintf("caller-controlled %s passed to from_pretrained() without server opt-in env guard", ev),
			Remediation:   "Reject or strip caller-supplied `trust_remote_code=True` by default and require an explicit server-side opt-in environment variable (e.g., `ALLOW_TRUST_REMOTE_CODE=true`, default `false`) plus admin authorization.",
			RemediationZH: "默认强制拒绝并剥离请求中的 `trust_remote_code=True`，仅在显式开启服务端运维开关（如 `ALLOW_TRUST_REMOTE_CODE=true`）且具备管理员鉴权时允许启用。",
			FixCost:       1,
		}}
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
