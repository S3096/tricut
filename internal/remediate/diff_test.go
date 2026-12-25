package remediate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestUnifiedDiffAndSelectiveApply(t *testing.T) {
	tmp := t.TempDir()
	f1 := filepath.Join(tmp, "openclaw.json")
	f2 := filepath.Join(tmp, "docker-compose.yml")

	orig1 := `{"gateway":{"host":"0.0.0.0","auth":"none"}}`
	orig2 := "services:\n  ai:\n    ports:\n      - \"0.0.0.0:18789:18789\"\n"
	if err := os.WriteFile(f1, []byte(orig1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte(orig2), 0o644); err != nil {
		t.Fatal(err)
	}

	findings := []model.Finding{
		{FilePath: f1, AutoFixID: "openclaw-bind-loopback"},
		{FilePath: f2, AutoFixID: "docker-bind-loopback"},
	}

	// Dry-run preview must return unified diffs for both files.
	preview, err := Apply(findings, filepath.Join(tmp, "snaps"), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(preview.Changes) != 2 {
		t.Fatalf("expected 2 preview changes, got %d", len(preview.Changes))
	}
	for _, ch := range preview.Changes {
		if ch.Diff == "" || !strings.Contains(ch.Diff, "--- a/") || ch.LinesAdded == 0 || ch.LinesRemoved == 0 {
			t.Fatalf("expected non-empty unified diff with +/- counts, got %+v", ch)
		}
	}

	// Selective apply: harden ONLY f2, leave f1 untouched!
	applied, err := ApplySelected(findings, filepath.Join(tmp, "snaps"), false, []string{f2})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied.Changes) != 1 || applied.Changes[0].FilePath != f2 || applied.SnapshotID == "" {
		t.Fatalf("expected selective apply of only f2, got %+v", applied)
	}

	b1, _ := os.ReadFile(f1)
	b2, _ := os.ReadFile(f2)
	if string(b1) != orig1 {
		t.Fatalf("expected unselected file f1 to remain untouched")
	}
	if !strings.Contains(string(b2), "127.0.0.1:18789:18789") {
		t.Fatalf("expected selected file f2 to be hardened, got: %s", string(b2))
	}
}

func TestV07FourNewAutofixersAndBilingualDesc(t *testing.T) {
	tmp := t.TempDir()
	compose := filepath.Join(tmp, "docker-compose.yml")
	gha := filepath.Join(tmp, "ai.yml")
	mcp := filepath.Join(tmp, "mcp.json")
	dotenv := filepath.Join(tmp, ".env")

	_ = os.WriteFile(compose, []byte("services:\n  ai:\n    network_mode: host\n"), 0o644)
	_ = os.WriteFile(gha, []byte("name: AI\npermissions: write-all\njobs: {}\n"), 0o644)
	_ = os.WriteFile(mcp, []byte(`{"mcpServers":{"remote":{"url":"http://remote.mcp.invalid/sse"},"local":{"url":"http://127.0.0.1:8080/sse"}}}`), 0o644)
	_ = os.WriteFile(dotenv, []byte("OPENAI_API_KEY=sk-live-1234567890abcdef1234\nSAFE_KEY=EXAMPLE_PLACEHOLDER\n"), 0o644)

	findings := []model.Finding{
		{FilePath: compose, AutoFixID: "docker-disable-host-network"},
		{FilePath: gha, AutoFixID: "gha-tighten-permissions"},
		{FilePath: mcp, AutoFixID: "mcp-upgrade-http-to-https"},
		{FilePath: dotenv, AutoFixID: "dotenv-redact-secrets"},
	}

	res, err := Apply(findings, filepath.Join(tmp, "snaps"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Changes) != 4 {
		t.Fatalf("expected 4 hardened files, got %d", len(res.Changes))
	}
	for _, ch := range res.Changes {
		if ch.DescriptionZH == "" || ch.Diff == "" {
			t.Fatalf("expected bilingual DescriptionZH and unified diff on %+v", ch)
		}
	}

	cBytes, _ := os.ReadFile(compose)
	gBytes, _ := os.ReadFile(gha)
	mBytes, _ := os.ReadFile(mcp)
	eBytes, _ := os.ReadFile(dotenv)
	if !strings.Contains(string(cBytes), "network_mode: bridge") {
		t.Fatalf("docker-disable-host-network failed: %s", string(cBytes))
	}
	if !strings.Contains(string(gBytes), "permissions: read-all") {
		t.Fatalf("gha-tighten-permissions failed: %s", string(gBytes))
	}
	if !strings.Contains(string(mBytes), "https://remote.mcp.invalid/sse") || !strings.Contains(string(mBytes), "http://127.0.0.1:8080/sse") {
		t.Fatalf("mcp-upgrade-http-to-https should upgrade remote only: %s", string(mBytes))
	}
	if !strings.Contains(string(eBytes), "PLACEHOLDER_USE_SECRET_MANAGER") || !strings.Contains(string(eBytes), "EXAMPLE_PLACEHOLDER") {
		t.Fatalf("dotenv-redact-secrets failed: %s", string(eBytes))
	}
}
