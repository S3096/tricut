package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV300CLICommandsEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	_ = os.MkdirAll(filepath.Join(tmp, ".git", "hooks"), 0o755)
	_ = os.WriteFile(filepath.Join(tmp, "README.md"), []byte("# Clean Repo\n"), 0o644)

	// 1. tricut top --demo --once --no-color
	cmdTop := newRootCmd()
	var buf bytes.Buffer
	cmdTop.SetOut(&buf)
	cmdTop.SetErr(&buf)
	cmdTop.SetArgs([]string{"top", "--demo", "--once", "--no-color"})
	if err := cmdTop.Execute(); err != nil {
		t.Fatalf("tricut top --demo --once failed: %v", err)
	}
	if !strings.Contains(buf.String(), "TRICUT TOP") || !strings.Contains(buf.String(), "apr-demo-001") {
		t.Fatalf("unexpected top output: %s", buf.String())
	}

	// 2. tricut watch --repo <tmp> --once --state <state>
	stateFile := filepath.Join(tmp, "watch.json")
	cmdWatch := newRootCmd()
	buf.Reset()
	cmdWatch.SetOut(&buf)
	cmdWatch.SetErr(&buf)
	cmdWatch.SetArgs([]string{"watch", "--repo", tmp, "--once", "--probe=false", "--state", stateFile})
	if err := cmdWatch.Execute(); err != nil {
		t.Fatalf("tricut watch --once failed: %v", err)
	}
	if !strings.Contains(buf.String(), "Watch sweep OK") {
		t.Fatalf("unexpected watch output: %s", buf.String())
	}

	// 3. tricut compliance --repo <tmp> --executive
	cmdComp := newRootCmd()
	buf.Reset()
	cmdComp.SetOut(&buf)
	cmdComp.SetErr(&buf)
	cmdComp.SetArgs([]string{"compliance", "--repo", tmp, "--executive"})
	if err := cmdComp.Execute(); err != nil {
		t.Fatalf("tricut compliance --executive failed: %v", err)
	}
	if !strings.Contains(buf.String(), "EU AI Act") || !strings.Contains(buf.String(), "SOC 2") {
		t.Fatalf("expected 6-framework executive brief, got: %s", buf.String())
	}

	// 4. tricut hook install --git --repo <tmp> --apply
	cmdHook := newRootCmd()
	buf.Reset()
	cmdHook.SetOut(&buf)
	cmdHook.SetErr(&buf)
	cmdHook.SetArgs([]string{"hook", "install", "--git", "--repo", tmp, "--apply"})
	if err := cmdHook.Execute(); err != nil {
		t.Fatalf("tricut hook install --git failed: %v", err)
	}
	if !strings.Contains(buf.String(), "[INSTALLED]") {
		t.Fatalf("expected [INSTALLED] output, got: %s", buf.String())
	}

	// 5. tricut lock --keygen + tricut rules sign-pack + tricut rules install --pubkey
	keyDir := filepath.Join(tmp, "keys")
	cKG := newRootCmd()
	cKG.SetOut(&buf)
	cKG.SetArgs([]string{"lock", "--keygen", keyDir})
	if err := cKG.Execute(); err != nil {
		t.Fatalf("lock --keygen failed: %v", err)
	}
	packDir := filepath.Join(tmp, "pack1")
	_ = os.MkdirAll(packDir, 0o755)
	_ = os.WriteFile(filepath.Join(packDir, "r1.yaml"), []byte(`id: TRICUT-CLI-PACK-001
info:
  name: CLI pack rule
  name_zh: CLI 规则包测试
  severity: high
  cvss: 8.0
  owasp_asi: [ASI01]
  cwe: [CWE-20]
  description: d
  description_zh: d
target:
  asset_kinds: [config]
match:
  condition: or
  clauses:
    - type: regex
      pattern: "PACK_TEST_XYZ"
remediation:
  summary: s
  summary_zh: s
`), 0o644)

	cSign := newRootCmd()
	buf.Reset()
	cSign.SetOut(&buf)
	cSign.SetArgs([]string{"rules", "sign-pack", packDir, "--key", filepath.Join(keyDir, "tricut-lock.key")})
	if err := cSign.Execute(); err != nil {
		t.Fatalf("rules sign-pack failed: %v", err)
	}

	cInst := newRootCmd()
	buf.Reset()
	cInst.SetOut(&buf)
	cInst.SetArgs([]string{"rules", "install", packDir, "--pubkey", filepath.Join(keyDir, "tricut-lock.pub"), "--dest", filepath.Join(tmp, "installed-pack")})
	if err := cInst.Execute(); err != nil {
		t.Fatalf("rules install failed: %v", err)
	}
	if !strings.Contains(buf.String(), "Verified & installed 1 rule(s)") {
		t.Fatalf("unexpected rules install output: %s", buf.String())
	}
}
