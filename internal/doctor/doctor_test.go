package doctor

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/i18n"
)

func TestDoctorDiagnoseAndRender(t *testing.T) {
	ws := t.TempDir()
	fakeHome := t.TempDir()
	fakeBin := t.TempDir()
	binName := "tricut"
	if runtime.GOOS == "windows" {
		binName = "tricut.exe"
	}
	_ = os.WriteFile(filepath.Join(fakeBin, binName), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("TRICUT_CA_BUNDLE", "")
	t.Setenv("SSL_CERT_FILE", "")
	_ = os.WriteFile(filepath.Join(ws, ".tricut.yaml"), []byte("min_severity: low\n"), 0o644)
	_ = os.WriteFile(filepath.Join(ws, "tricut.lock.json"), []byte(`{"entries":[]}`), 0o644)
	_ = os.MkdirAll(filepath.Join(fakeHome, ".claude"), 0o755)
	_ = os.WriteFile(filepath.Join(fakeHome, ".claude", "settings.json"), []byte(`{"hooks":{"PreToolUse":[{"matcher":".*","hooks":[{"type":"command","command":"tricut hook eval"}]}]}}`), 0o644)

	rep, err := Diagnose(ws, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Score != 100 || rep.Grade != "A" {
		t.Fatalf("expected 100/A on clean protected repo, got %d/%s", rep.Score, rep.Grade)
	}
	for _, c := range rep.Checks {
		if c.Status != "pass" {
			t.Fatalf("expected all checks pass on protected repo, got %+v", c)
		}
	}

	// Also exercise unprotected/vulnerable branch to verify recommendations and rendering.
	vulnWS := t.TempDir()
	vulnHome := t.TempDir()
	t.Setenv("HOME", vulnHome)
	t.Setenv("USERPROFILE", vulnHome)
	_ = os.MkdirAll(filepath.Join(vulnWS, ".cursor"), 0o755)
	_ = os.WriteFile(filepath.Join(vulnWS, ".cursor", "mcp.json"), []byte(`{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/"]}}}`), 0o644)
	repVuln, err := Diagnose(vulnWS, false)
	if err != nil {
		t.Fatal(err)
	}
	if repVuln.TotalMCPServers != 1 || repVuln.WrappedMCPServers != 0 || len(repVuln.NextActions) < 2 {
		t.Fatalf("expected unprotected MCP recommendations, got %+v", repVuln)
	}

	var buf bytes.Buffer
	RenderTerminal(&buf, repVuln, i18n.LangEN)
	if !strings.Contains(buf.String(), "TRICUT DOCTOR") || !strings.Contains(buf.String(), "Recommended Next Steps") {
		t.Fatalf("unexpected EN output:\n%s", buf.String())
	}
	buf.Reset()
	RenderTerminal(&buf, repVuln, i18n.LangZH)
	if !strings.Contains(buf.String(), "一键体检") || !strings.Contains(buf.String(), "建议立即执行的加固动作") {
		t.Fatalf("unexpected ZH output:\n%s", buf.String())
	}
}
