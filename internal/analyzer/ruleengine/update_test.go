package ruleengine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateFromSource_RemoteSignedHTTPAndTamperReject(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srcDir := t.TempDir()
	ruleYAML := `id: TRICUT-COMM-UPDATE-001
info:
  name: Community Hot-Updated Rule
  name_zh: 社区热更新测试规则
  severity: high
  cvss: 8.1
  owasp_asi: [ASI04]
  cwe: [CWE-829]
  description: Test hot-update rule.
  description_zh: 社区热更新测试规则说明。
target:
  asset_kinds: [config]
match:
  condition: or
  clauses:
    - type: regex
      pattern: "HOT_UPDATE_MARKER"
remediation:
  summary: Fix marker.
  summary_zh: 修复标记。
`
	if err := os.WriteFile(filepath.Join(srcDir, "hot-rule.yaml"), []byte(ruleYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SignPack(srcDir, priv); err != nil {
		t.Fatalf("SignPack failed: %v", err)
	}

	srv := httptest.NewServer(http.FileServer(http.Dir(srcDir)))
	defer srv.Close()

	// 1. Valid Ed25519 signed remote catalog update succeeds!
	dest := filepath.Join(t.TempDir(), "installed")
	sum, err := UpdateFromSource(context.Background(), srv.URL, dest, pub)
	if err != nil || sum.InstalledCount != 1 || !sum.VerifiedSig {
		t.Fatalf("expected 1 verified rule installed via HTTP, sum=%+v err=%v", sum, err)
	}

	// 2. Remote update WITHOUT pubkey MUST be refused!
	if _, err := UpdateFromSource(context.Background(), srv.URL, dest, nil); err == nil {
		t.Fatalf("expected remote update without pubkey to fail")
	}

	// 3. Tamper served YAML after signing -> SHA-256 mismatch MUST reject!
	_ = os.WriteFile(filepath.Join(srcDir, "hot-rule.yaml"), []byte(ruleYAML+"\n# tampered\n"), 0o644)
	if _, err := UpdateFromSource(context.Background(), srv.URL, filepath.Join(t.TempDir(), "bad"), pub); err == nil {
		t.Fatalf("expected tampered remote rule download to fail SHA-256 check")
	}

	// 4. Local directory mirror + edge-case validations.
	if _, err := UpdateFromSource(context.Background(), "", "", pub); err == nil {
		t.Fatalf("expected empty source error")
	}
	localSrc := t.TempDir()
	_ = os.WriteFile(filepath.Join(localSrc, "hot-rule.yaml"), []byte(ruleYAML), 0o644)
	if _, err := SignPack(localSrc, priv); err != nil {
		t.Fatal(err)
	}
	localDest := filepath.Join(t.TempDir(), "local-installed")
	lSum, err := UpdateFromSource(context.Background(), localSrc, localDest, pub)
	if err != nil || lSum.InstalledCount != 1 || !lSum.VerifiedSig {
		t.Fatalf("local mirror update failed: %+v %v", lSum, err)
	}
	// Direct /pack.sig.json URL suffix works too.
	srv2 := httptest.NewServer(http.FileServer(http.Dir(localSrc)))
	defer srv2.Close()
	if sum2, err := UpdateFromSource(context.Background(), srv2.URL+"/pack.sig.json", filepath.Join(t.TempDir(), "u2"), pub); err != nil || sum2.InstalledCount != 1 {
		t.Fatalf("manifest URL suffix update failed: %+v %v", sum2, err)
	}
}
