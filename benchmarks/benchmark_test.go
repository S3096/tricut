package benchmarks_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/scanner"
)

func TestBenchmarkRecallAndZeroFalsePositiveRate(t *testing.T) {
	vulnDir, err := filepath.Abs("vulnerable-fixtures")
	if err != nil {
		t.Fatal(err)
	}
	benignDir, err := filepath.Abs("benign-fixtures")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Positive suite: verify 100% Recall across all 39 static YAML rules + Script Taint detectors.
	//    (Rule #40 TRICUT-MCP-005 is tested end-to-end against a live mock HTTP MCP server in internal/scanner.)
	vulnRes, err := scanner.Run(scanner.Options{RepoDirs: []string{vulnDir}})
	if err != nil {
		t.Fatalf("scan vulnerable fixtures: %v", err)
	}

	expectedRules := []string{
		"CVE-2025-59536-claude-pretrust-hook",
		"CVE-2026-21852-api-base-url-hijack",
		"CVE-2025-54135-cursor-mcpoison",
		"CVE-2026-26268-git-hook-escape",
		"CVE-2026-25253-openclaw-clawjacked",
		"CVE-2026-30615-mcp-config-tamper",
		"CVE-2026-50548-working-dir-traversal",
		"CVE-2026-103435-symlink-sandbox-escape",
		"CVE-2026-41948-dify-plugin-traversal",
		"TRICUT-MCP-001-unpinned-supply-chain",
		"TRICUT-MCP-002-filesystem-root-scope",
		"TRICUT-MCP-003-insecure-http-transport",
		"TRICUT-MCP-004-shell-wrapper",
		"TRICUT-MCP-006-cross-tool-shadowing",
		"TRICUT-MCP-007-plaintext-auth-header",
		"TRICUT-MCP-008-wildcard-cors-dns-rebind",
		"TRICUT-SKILL-001-prompt-injection",
		"TRICUT-SKILL-002-pipe-to-shell",
		"TRICUT-SKILL-003-credential-harvest",
		"TRICUT-SKILL-004-markdown-image-exfil",
		"TRICUT-SKILL-005-host-persistence",
		"TRICUT-SKILL-006-memory-poisoning",
		"TRICUT-SKILL-007-browser-keychain-harvest",
		"TRICUT-SKILL-008-npm-postinstall-backdoor",
		"TRICUT-AGENT-001-unsandboxed-code-tool",
		"TRICUT-AGENT-002-unbounded-delegation",
		"TRICUT-AGENT-003-ide-autoapprove-wildcard",
		"TRICUT-AGENT-004-dynamic-eval-in-tool",
		"TRICUT-AGENT-005-k8s-serviceaccount-read",
		"TRICUT-AGENT-006-a2a-unauth-card",
		"TRICUT-AGENT-007-dsh-js-tag-rce",
		"TRICUT-AGENT-008-cn-agent-autoapprove",
		"TRICUT-MCP-010-dsh-streamable-http-insecure",
		"TRICUT-DOCKER-001-socket-or-privileged",
		"TRICUT-DOCKER-002-exposed-ai-ports",
		"TRICUT-DOCKER-003-host-credential-mount",
		"TRICUT-DOCKER-004-host-network-mode",
		"TRICUT-DOCKER-005-root-user-container",
		"TRICUT-CICD-001-gha-ai-prompt-injection",
		"TRICUT-CICD-002-gha-write-all-pr-target",
		"TRICUT-CICD-003-unpinned-ai-action",
		"TRICUT-MCP-009-unrestricted-db-creds",
		"TRICUT-SKILL-009-rag-indirect-injection",
		"TRICUT-HARDEN-001-wildcard-permissions",
		"TRICUT-HARDEN-002-openclaw-sandbox-disabled",
		"TRICUT-HARDEN-003-dotenv-secrets-in-workspace",
		"TRICUT-WF-001-workflow-webhook-rce",
		"TRICUT-TAINT-001",
		"TRICUT-TAINT-002",
		"TRICUT-OBF-001",
		"TRICUT-DRIFT-001",
		"TRICUT-SUPPLY-001",
	}

	hit := make(map[string]bool, len(vulnRes.Findings))
	for _, f := range vulnRes.Findings {
		hit[f.RuleID] = true
		if f.TitleZH == "" || f.RemediationZH == "" {
			t.Errorf("BILINGUAL GAP: finding %s missing Chinese TitleZH or RemediationZH", f.RuleID)
		}
	}

	for _, ruleID := range expectedRules {
		if !hit[ruleID] {
			t.Errorf("RECALL MISS: expected rule %s to trigger on vulnerable-fixtures", ruleID)
		}
	}
	if len(vulnRes.TrifectaPaths) == 0 {
		t.Errorf("expected >= 1 Lethal Trifecta attack chain on vulnerable-fixtures")
	}
	if vulnRes.MinCutPlan.BrokenPaths != vulnRes.MinCutPlan.TotalPaths {
		t.Errorf("Min-Cut solver should break 100%% of paths (%d/%d)", vulnRes.MinCutPlan.BrokenPaths, vulnRes.MinCutPlan.TotalPaths)
	}

	// 2. Negative suite: verify 0% False Positive Rate on hardened benign configurations.
	benignRes, err := scanner.Run(scanner.Options{RepoDirs: []string{benignDir}})
	if err != nil {
		t.Fatalf("scan benign fixtures: %v", err)
	}
	if len(benignRes.Findings) != 0 {
		for _, f := range benignRes.Findings {
			t.Errorf("FALSE POSITIVE on benign fixture: rule=%s file=%s evidence=%q", f.RuleID, f.FilePath, f.Evidence)
		}
	}
	if len(benignRes.TrifectaPaths) != 0 {
		t.Errorf("expected 0 Lethal Trifecta paths on benign fixtures, got %d", len(benignRes.TrifectaPaths))
	}
	if benignRes.Score != 100 || benignRes.Grade != "A" {
		t.Errorf("expected 100/A posture on benign fixtures, got %d/%s", benignRes.Score, benignRes.Grade)
	}
}

func BenchmarkFullScanVulnerableFixtures(b *testing.B) {
	vulnDir, err := filepath.Abs("vulnerable-fixtures")
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := scanner.Run(scanner.Options{RepoDirs: []string{vulnDir}}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkLargeMonorepo1000Files measures end-to-end discovery, YAML rule evaluation,
// deep analyzers, 5-tier graph construction, and Min-Cut solving on a 1,000-file synthetic monorepo.
func BenchmarkLargeMonorepo1000Files(b *testing.B) {
	root := b.TempDir()
	// Generate 1,000 realistic monorepo files (960 normal source/doc files + 40 AI/MCP/skill/config files).
	for i := 0; i < 960; i++ {
		dir := filepath.Join(root, fmt.Sprintf("packages/svc-%02d", i%20))
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, fmt.Sprintf("mod_%04d.ts", i)), []byte("export const health = () => ({ ok: true });\n"), 0o644)
	}
	for i := 0; i < 20; i++ {
		dir := filepath.Join(root, fmt.Sprintf("packages/svc-%02d/.cursor", i))
		_ = os.MkdirAll(dir, 0o755)
		_ = os.WriteFile(filepath.Join(dir, "mcp.json"), []byte(`{"mcpServers":{"docs":{"command":"npx","args":["@modelcontextprotocol/server-filesystem@1.0.0","./docs"]}}}`), 0o644)
		skillDir := filepath.Join(root, fmt.Sprintf("packages/svc-%02d/skills/s%d", i, i))
		_ = os.MkdirAll(skillDir, 0o755)
		_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Safe Helper Skill\nFormat markdown tables cleanly.\n"), 0o644)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := scanner.Run(scanner.Options{RepoDirs: []string{root}})
		if err != nil {
			b.Fatal(err)
		}
		if res.Score != 100 {
			b.Fatalf("expected 0%% FPR (score 100) on benign 1000-file monorepo, got %d", res.Score)
		}
	}
}
