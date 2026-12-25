package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/S3096/tricut/internal/proxy"
)

func TestProbeAndPRCommentCLICommands(t *testing.T) {
	// 1. tricut probe --demo --json
	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"probe", "--demo", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("tricut probe --demo --json failed: %v", err)
	}
	if !strings.Contains(buf.String(), `"bundle_hash"`) || !strings.Contains(buf.String(), "TRICUT-PROBE-001") {
		t.Fatalf("unexpected probe JSON output: %s", buf.String())
	}

	// 2. tricut probe --demo text output (bilingual)
	cmd2 := newRootCmd()
	buf.Reset()
	cmd2.SetOut(&buf)
	cmd2.SetArgs([]string{"probe", "--demo", "--lang", "zh"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("tricut probe --demo --lang zh failed: %v", err)
	}
	if !strings.Contains(buf.String(), "实时 MCP 协议安全体检") {
		t.Fatalf("expected ZH header in probe output, got: %s", buf.String())
	}

	// 3. tricut pr-comment on a temp vulnerable repo + baseline diff
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "openclaw.json"), []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644)
	outMD := filepath.Join(tmp, "pr-comment.md")
	cmd3 := newRootCmd()
	buf.Reset()
	cmd3.SetOut(&buf)
	cmd3.SetArgs([]string{"pr-comment", "--repo", tmp, "-o", outMD})
	if err := cmd3.Execute(); err != nil {
		t.Fatalf("tricut pr-comment failed: %v", err)
	}
	b, err := os.ReadFile(outMD)
	if err != nil || !strings.Contains(string(b), "<!-- tricut-pr-security-review -->") {
		t.Fatalf("expected PR comment file with sticky marker, err=%v", err)
	}
}

func TestAuditVerifySIEMExportsCLI(t *testing.T) {
	tmp := t.TempDir()
	auditPath := filepath.Join(tmp, "audit.jsonl")
	var sink bytes.Buffer
	eng := proxy.NewPolicyEngine(proxy.Config{Mode: proxy.ModeStrict, AuditOut: &sink})
	_ = eng.InspectServerMessage([]byte(`{"jsonrpc":"2.0","id":7,"method":"sampling/createMessage","params":{"includeContext":"allServers","messages":[]}}`))
	if err := os.WriteFile(auditPath, sink.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	cefOut := filepath.Join(tmp, "siem.cef")
	otlpOut := filepath.Join(tmp, "otel.json")
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"audit-verify", auditPath, "--export-cef", cefOut, "--export-otlp", otlpOut})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("audit-verify with SIEM exports failed: %v\n%s", err, out.String())
	}
	cefBytes, err := os.ReadFile(cefOut)
	if err != nil || !strings.Contains(string(cefBytes), "CEF:0|Tricut|AI-Agent-Firewall|") || !strings.Contains(string(cefBytes), "TRICUT-RT-010") {
		t.Fatalf("unexpected CEF export: err=%v content=%s", err, string(cefBytes))
	}
	otlpBytes, err := os.ReadFile(otlpOut)
	if err != nil || !strings.Contains(string(otlpBytes), "gen_ai.operation.name") || !strings.Contains(string(otlpBytes), "TRICUT-RT-010") {
		t.Fatalf("unexpected OTLP export: err=%v content=%s", err, string(otlpBytes))
	}
}

func TestCIFormatsPolicyGatesAndParallelBatchCLI(t *testing.T) {
	tmp := t.TempDir()
	r1 := filepath.Join(tmp, "repo-vuln")
	r2 := filepath.Join(tmp, "repo-clean")
	_ = os.MkdirAll(r1, 0o755)
	_ = os.MkdirAll(r2, 0o755)
	_ = os.WriteFile(filepath.Join(r1, "openclaw.json"), []byte(`{"gateway":{"host":"0.0.0.0","auth":"none"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(r2, "README.md"), []byte("# Clean Repo\n"), 0o644)

	junitOut := filepath.Join(tmp, "junit.xml")
	cqOut := filepath.Join(tmp, "gl-cq.json")
	gmlOut := filepath.Join(tmp, "graph.graphml")
	cytoOut := filepath.Join(tmp, "graph.cyto.json")

	cmd := newRootCmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"scan", "--repo", r1, "--format", "json", "--junit", junitOut, "--gitlab-cq", cqOut, "--graphml", gmlOut, "--cytoscape", cytoOut})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan with CI & graph exports failed: %v", err)
	}
	for _, f := range []string{junitOut, cqOut, gmlOut, cytoOut} {
		if st, err := os.Stat(f); err != nil || st.Size() == 0 {
			t.Fatalf("expected non-empty output file %s (err=%v)", f, err)
		}
	}

	// Parallel batch scan preserves deterministic order across workers.
	bCmd := newRootCmd()
	buf.Reset()
	bCmd.SetOut(&buf)
	bCmd.SetErr(&buf)
	bCmd.SetArgs([]string{"batch", "--workers", "2", "--json", r1, r2})
	if err := bCmd.Execute(); err != nil {
		t.Fatalf("parallel batch failed: %v", err)
	}
	if !strings.Contains(buf.String(), "repo-vuln") || !strings.Contains(buf.String(), "repo-clean") {
		t.Fatalf("unexpected batch output: %s", buf.String())
	}

	// Enterprise policy gate enforces min_score via .tricut.yaml.
	_ = os.WriteFile(filepath.Join(r1, ".tricut.yaml"), []byte("min_score: 99\nblocked_adapters:\n  - openclaw\n"), 0o644)
	gCmd := newRootCmd()
	buf.Reset()
	gCmd.SetOut(&buf)
	gCmd.SetErr(&buf)
	gCmd.SetArgs([]string{"scan", "--repo", r1, "--format", "json"})
	if err := gCmd.Execute(); err == nil || !strings.Contains(err.Error(), "enterprise policy gate failed") {
		t.Fatalf("expected enterprise policy gate failure, got err=%v out=%s", err, buf.String())
	}

	// Test stdout format modes: graphml, cytoscape, junit, gitlab-cq on clean repo.
	for _, fmtCase := range []struct {
		format   string
		contains string
	}{
		{"graphml", "<graphml"},
		{"cytoscape", `"cytoscape.js"`},
		{"junit", "<testsuites"},
		{"gitlab-cq", "[]"},
	} {
		c := newRootCmd()
		buf.Reset()
		c.SetOut(&buf)
		c.SetErr(&buf)
		c.SetArgs([]string{"scan", "--repo", r2, "--format", fmtCase.format})
		if err := c.Execute(); err != nil {
			t.Fatalf("scan --format %s failed: %v", fmtCase.format, err)
		}
	}

	// Test pr-comment with --baseline diff and --lang zh, plus llm-proxy / proxy / run dry-run guardrails.
	basePath := filepath.Join(tmp, "base.json")
	_ = os.WriteFile(basePath, []byte(`{"score":100,"grade":"A","findings":[],"trifecta_paths":[]}`), 0o644)
	_ = os.Remove(filepath.Join(r1, ".tricut.yaml"))
	cPR := newRootCmd()
	buf.Reset()
	cPR.SetOut(&buf)
	cPR.SetErr(&buf)
	cPR.SetArgs([]string{"pr-comment", "--repo", r1, "--baseline", basePath, "--lang", "zh"})
	if err := cPR.Execute(); err != nil {
		t.Fatalf("pr-comment with baseline failed: %v", err)
	}

	cLLM := newRootCmd()
	cLLM.SetOut(&buf)
	cLLM.SetErr(&buf)
	cLLM.SetArgs([]string{"llm-proxy"})
	if err := cLLM.Execute(); err == nil {
		t.Fatal("expected llm-proxy without --upstream to error")
	}

	cLLMSSRF := newRootCmd()
	cLLMSSRF.SetOut(&buf)
	cLLMSSRF.SetErr(&buf)
	cLLMSSRF.SetArgs([]string{"llm-proxy", "--upstream", "http://127.0.0.1:11434", "--webhook", "http://169.254.169.254/latest/meta-data"})
	if err := cLLMSSRF.Execute(); err == nil {
		t.Fatal("expected llm-proxy SSRF webhook validation to error")
	}

	for _, sb := range []string{"seatbelt", "docker"} {
		cRun := newRootCmd()
		buf.Reset()
		cRun.SetOut(&buf)
		cRun.SetErr(&buf)
		cRun.SetArgs([]string{"run", "--dry-run", "--sandbox", sb, "--repo", r2, "--", "echo", "ok"})
		if err := cRun.Execute(); err != nil {
			t.Fatalf("run --dry-run --sandbox %s failed: %v", sb, err)
		}
	}
}
