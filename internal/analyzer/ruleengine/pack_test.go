package ruleengine

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestSignedRulePackVerifyInstallAndTamperReject(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	packDir := filepath.Join(tmp, "my-pack")
	_ = os.MkdirAll(packDir, 0o755)
	rulePath := filepath.Join(packDir, "r1.yaml")
	ruleYAML := `id: TRICUT-PACK-001
info:
  name: Sample signed pack rule
  name_zh: 示例签名规则包规则
  severity: high
  cvss: 8.0
  owasp_asi: [ASI01]
  cwe: [CWE-20]
  description: Test rule
  description_zh: 测试规则
target:
  asset_kinds: [config]
match:
  condition: or
  clauses:
    - type: regex
      pattern: "DANGEROUS_PACK_MARKER"
remediation:
  summary: Fix it
  summary_zh: 修复它
`
	_ = os.WriteFile(rulePath, []byte(ruleYAML), 0o644)

	manifest, err := SignPack(packDir, priv)
	if err != nil || manifest.Signature == "" {
		t.Fatalf("SignPack failed: err=%v m=%+v", err, manifest)
	}

	destDir := filepath.Join(tmp, "installed")
	n, err := VerifyAndInstallPack(packDir, destDir, pub)
	if err != nil || n != 1 {
		t.Fatalf("VerifyAndInstallPack failed: err=%v n=%d", err, n)
	}

	// Tamper rule file after signing -> MUST be rejected!
	_ = os.WriteFile(rulePath, []byte(ruleYAML+"\n# tampered\n"), 0o644)
	if _, err := VerifyAndInstallPack(packDir, filepath.Join(tmp, "installed2"), pub); err == nil {
		t.Fatal("expected tampered signed rule pack to be rejected")
	}
}
