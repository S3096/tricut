package sandbox

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
)

func TestGenerateAndPlanWinJobTarget(t *testing.T) {
	ws := t.TempDir()
	res := model.ScanResult{
		Assets:        []model.Asset{{ID: "mcp:1", Kind: model.AssetMCPServer, Name: "filesystem"}},
		TrifectaPaths: []model.TrifectaPath{{ID: "TRIFECTA-001"}},
	}

	prof, err := Generate(Options{
		Target:       TargetWinJob,
		WorkspaceDir: ws,
		Command:      "node server.js",
	}, res)
	if err != nil {
		t.Fatalf("Generate(TargetWinJob) failed: %v", err)
	}
	if prof.Target != TargetWinJob || prof.Filename != "tricut-winjob.ps1" {
		t.Fatalf("unexpected winjob metadata: %+v", prof)
	}
	for _, want := range []string{"CreateJobObjectW", "SetInformationJobObject", "AssignProcessToJobObject", "TRICUT_SANDBOX"} {
		if !strings.Contains(prof.Content, want) {
			t.Fatalf("expected %q in generated winjob profile", want)
		}
	}

	plan, err := BuildLaunchPlan(RunOptions{
		Target:       TargetWinJob,
		WorkspaceDir: ws,
		Command:      []string{"node", "server.js"},
	})
	if err != nil {
		t.Fatalf("BuildLaunchPlan(TargetWinJob) failed: %v", err)
	}
	if !plan.Sandboxed || plan.EffectiveTarget != TargetWinJob || plan.Binary != "node" {
		t.Fatalf("unexpected winjob launch plan: %+v", plan)
	}

	if runtime.GOOS == "windows" {
		autoPlan, err := BuildLaunchPlan(RunOptions{
			Target:       TargetAuto,
			WorkspaceDir: ws,
			Command:      []string{"sort"},
		})
		if err != nil || autoPlan.EffectiveTarget != TargetWinJob || !autoPlan.Sandboxed {
			t.Fatalf("expected TargetAuto on Windows to resolve TargetWinJob, got err=%v plan=%+v", err, autoPlan)
		}
	}
}

func TestSanitizeSandboxEnvStripsHostSecrets(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"SYSTEMROOT=C:\\Windows",
		"HOME=/Users/dev",
		"TRICUT_LANG=en",
		"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"GITHUB_TOKEN=ghp_1234567890abcdef1234567890abcdef1234",
		"OPENAI_API_KEY=sk-proj-secret",
		"CUSTOM_DB_PASSWORD=supersecret",
		"INTERNAL_SERVICE_API_KEY=secret123",
		"DATABASE_URL=postgres://user:pass@host/db",
		"PGPASSWORD=dbsecret",
		"NPM_CONFIG__AUTHTOKEN=npm_secret",
		"TRICUT_SANDBOX=old_value",
		"SAFE_APP_MODE=development",
	}
	clean := SanitizeSandboxEnv(base, "/workspace/demo")
	joined := "\n" + strings.Join(clean, "\n") + "\n"

	for _, mustKeep := range []string{"PATH=/usr/bin", "SYSTEMROOT=C:\\Windows", "HOME=/Users/dev", "TRICUT_LANG=en", "SAFE_APP_MODE=development", "TRICUT_SANDBOX=winjob", "TRICUT_WORKSPACE=/workspace/demo"} {
		if !strings.Contains(joined, "\n"+mustKeep+"\n") {
			t.Fatalf("expected safe env var %q preserved, got:\n%s", mustKeep, joined)
		}
	}
	if strings.Count(joined, "\nTRICUT_SANDBOX=") != 1 {
		t.Fatalf("expected deduplicated TRICUT_SANDBOX env var, got:\n%s", joined)
	}
	for _, mustDrop := range []string{"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "OPENAI_API_KEY", "CUSTOM_DB_PASSWORD", "INTERNAL_SERVICE_API_KEY", "DATABASE_URL", "PGPASSWORD", "NPM_CONFIG__AUTHTOKEN"} {
		if strings.Contains(joined, mustDrop) {
			t.Fatalf("expected sensitive env var %q scrubbed, got:\n%s", mustDrop, joined)
		}
	}
}

func TestWinJobLiveProcessAttachmentOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("live Win32 Job Object attachment runs on Windows hosts")
	}
	ws := t.TempDir()
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"~/.ssh/id_rsa"}}}` + "\n")
	var out, errBuf, auditBuf bytes.Buffer
	err := RunWithProxy(context.Background(), RunOptions{
		Target:         TargetWinJob,
		WorkspaceDir:   ws,
		RequireSandbox: true,
		Command:        []string{"sort"},
	}, proxy.Config{
		Mode:     proxy.ModeStrict,
		AuditOut: &auditBuf,
	}, in, &out, &errBuf)
	if err != nil {
		t.Fatalf("RunWithProxy(TargetWinJob) failed on Windows: %v (stderr=%s)", err, errBuf.String())
	}
	if !strings.Contains(out.String(), "TRICUT-RT-001") {
		t.Fatalf("expected TRICUT-RT-001 block inside Windows Job Object, got stdout=%q", out.String())
	}
}
