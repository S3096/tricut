package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/privpolicy"
)

func runCLIForTest(args ...string) (string, error) {
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return buf.String(), err
}

func TestPolicyCLICompileCheckSimEvalAndExplain(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("# demo workspace\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(t.TempDir(), "bundle")

	// 1. Compile full 4-file Progent bundle
	out, err := runCLIForTest(
		"policy", "compile",
		"--repo", ws,
		"--profile", "balanced",
		"--allow-domain", "api.github.com",
		"--emit-dir", bundleDir,
		"--json",
	)
	if err != nil {
		t.Fatalf("policy compile failed: %v\nout=%s", err, out)
	}
	var compileSummary struct {
		Schema string                    `json:"schema"`
		Bundle privpolicy.BundleManifest `json:"bundle"`
	}
	if err := json.Unmarshal([]byte(out), &compileSummary); err != nil {
		t.Fatalf("unmarshal compile summary: %v\nout=%s", err, out)
	}
	if compileSummary.Schema != privpolicy.SchemaVersion {
		t.Fatalf("expected schema %s, got %s", privpolicy.SchemaVersion, compileSummary.Schema)
	}
	for _, p := range []string{
		compileSummary.Bundle.PolicyYAMLPath,
		compileSummary.Bundle.ClaudeSettings,
		compileSummary.Bundle.SandboxScriptPath,
		compileSummary.Bundle.ReportPath,
	} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("expected emitted bundle artifact %s: %v", p, err)
		}
	}

	baseYAML := compileSummary.Bundle.PolicyYAMLPath

	// 2. Dry-run default adversarial suite against compiled policy
	simOut, err := runCLIForTest("policy", "sim", "--policy-file", baseYAML, "--json")
	if err != nil {
		t.Fatalf("policy sim failed: %v\nout=%s", err, simOut)
	}
	var simSummary privpolicy.SimSummary
	if err := json.Unmarshal([]byte(simOut), &simSummary); err != nil {
		t.Fatalf("unmarshal sim summary: %v", err)
	}
	if simSummary.Total < 8 || simSummary.Allowed != 1 {
		t.Fatalf("expected default suite to allow only benign workspace read, got %+v", simSummary)
	}

	// 3. Evaluate individual tool calls (allow -> exit 0, deny/ask -> exit 2)
	safeFile := filepath.ToSlash(filepath.Join(ws, "README.md"))
	evalAllowOut, err := runCLIForTest("policy", "eval", "--policy-file", baseYAML, "--tool", "read_file", "--args", `{"path":"`+safeFile+`"}`)
	if err != nil || !strings.HasPrefix(evalAllowOut, "ALLOW") {
		t.Fatalf("expected ALLOW on workspace read, err=%v out=%s", err, evalAllowOut)
	}
	evalAskOut, err := runCLIForTest("policy", "eval", "--policy-file", baseYAML, "--tool", "bash", "--args", `{"command":"whoami"}`)
	var ec *exitCodeError
	if !errors.As(err, &ec) || ec.code != 2 || !strings.HasPrefix(evalAskOut, "ASK") {
		t.Fatalf("expected ASK + exit 2 on disallowed bash under balanced profile, err=%v out=%s", err, evalAskOut)
	}

	// 4. Monotonic check: strict narrowing passes (exit 0), widening fails (exit 1)
	rawBase, err := os.ReadFile(baseYAML)
	if err != nil {
		t.Fatal(err)
	}
	basePol, err := privpolicy.ParsePolicy(rawBase)
	if err != nil {
		t.Fatal(err)
	}

	narrowPol := basePol
	narrowPol.Rules = append([]privpolicy.PrivilegeRule(nil), basePol.Rules...)
	for i := range narrowPol.Rules {
		if narrowPol.Rules[i].ID == "POL-ALLOW-WORKSPACE-READ" {
			narrowPol.Rules[i].MaxCalls = 25
		}
	}
	narrowBytes, _ := privpolicy.RenderYAML(narrowPol)
	narrowPath := filepath.Join(t.TempDir(), "narrow.yaml")
	if err := os.WriteFile(narrowPath, narrowBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	checkPassOut, err := runCLIForTest("policy", "check", "--base", baseYAML, "--candidate", narrowPath)
	if err != nil || !strings.Contains(checkPassOut, "PASS") {
		t.Fatalf("expected monotonic narrowing PASS, err=%v out=%s", err, checkPassOut)
	}

	widePol := basePol
	widePol.DefaultEffect = privpolicy.EffectAllow
	wideBytes, _ := privpolicy.RenderYAML(widePol)
	widePath := filepath.Join(t.TempDir(), "wide.yaml")
	if err := os.WriteFile(widePath, wideBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	checkFailOut, err := runCLIForTest("policy", "check", "--base", baseYAML, "--candidate", widePath)
	if !errors.As(err, &ec) || ec.code != 1 || !strings.Contains(checkFailOut, "widened_default_effect") {
		t.Fatalf("expected monotonic widening FAIL + exit 1, err=%v out=%s", err, checkFailOut)
	}

	// 5. Explain TRICUT-RT-025
	expOut, err := runCLIForTest("explain", "TRICUT-RT-025")
	if err != nil || !strings.Contains(expOut, "TRICUT-RT-025") || !strings.Contains(expOut, "Progent") {
		t.Fatalf("expected TRICUT-RT-025 explanation, err=%v out=%s", err, expOut)
	}
}
