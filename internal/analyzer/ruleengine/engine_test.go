package ruleengine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/rules"
)

func TestValidateAllBuiltInRulesZeroErrorsZeroWarnings(t *testing.T) {
	rulesDir, err := filepath.Abs("../../../rules")
	if err != nil {
		t.Fatal(err)
	}
	issues, checked, err := ValidatePath(rulesDir)
	if err != nil {
		t.Fatalf("ValidatePath failed: %v", err)
	}
	if checked < 40 {
		t.Fatalf("expected >= 40 YAML rules, checked %d", checked)
	}
	for _, iss := range issues {
		t.Errorf("[%s] %s (%s): %s", iss.Level, iss.File, iss.RuleID, iss.Message)
	}
}

func TestYAMLPathAndJSONPathNotEquals(t *testing.T) {
	eng, err := LoadFromFS(rules.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	if len(eng.Rules()) < 40 {
		t.Fatalf("expected >= 40 embedded rules, got %d", len(eng.Rules()))
	}

	compose := model.Asset{
		ID:      "c1",
		Kind:    model.AssetContainer,
		Adapter: "container",
		Path:    "docker-compose.yml",
		Content: "services:\n  agent:\n    image: openclaw/openclaw\n    network_mode: host\n",
	}
	findings := eng.Evaluate([]model.Asset{compose})
	hit := false
	for _, f := range findings {
		if f.RuleID == "TRICUT-DOCKER-004-host-network-mode" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected YAMLPath rule TRICUT-DOCKER-004-host-network-mode to trigger")
	}
}

func TestValidateErrorsWarningsAndCustomDir(t *testing.T) {
	tmp := t.TempDir()

	// 1. Valid custom rules exercising every DSL clause type (contains, icontains, jsonpath_*, yamlpath_*, capability, exclude_patterns, condition: and/or).
	goodRule := `id: CUSTOM-001
info:
  name: "Custom JSONPath & Exclude Rule"
  name_zh: "自定义 JSONPath 与排除规则"
  severity: medium
  cvss: 5.0
  owasp_asi: [ASI02]
  description: "Checks jsonpath_not_equals, jsonpath_equals, jsonpath_exists, jsonpath_regex"
  description_zh: "校验 JSONPath 全量算子"
target:
  asset_kinds: [config]
  file_globs: ["*.json"]
match:
  condition: and
  clauses:
    - type: jsonpath_exists
      expr: "$.servers"
    - type: jsonpath_not_equals
      expr: "$.servers[*].mode"
      value: "sandboxed"
    - type: jsonpath_equals
      expr: "$.enabled"
      value: "true"
    - type: jsonpath_regex
      expr: "$.servers[*].url"
      pattern: '^http://'
exclude_patterns:
  - 'safe_override'
remediation:
  summary: "Enable sandboxed mode and HTTPS"
  summary_zh: "启用沙箱模式与 HTTPS"
`
	yamlRule := `id: CUSTOM-002
info:
  name: "Custom YAMLPath, Contains, IContains & Capability Rule"
  name_zh: "自定义 YAMLPath、关键词与能力标签规则"
  severity: high
  cvss: 7.5
  owasp_asi: [ASI04]
  description: "Exercises yamlpath_* and contains/icontains/capability clauses"
  description_zh: "覆盖 YAMLPath 与能力匹配算子"
target:
  asset_kinds: [workflow]
match:
  condition: and
  clauses:
    - type: yamlpath_exists
      expr: "$.workflow.name"
    - type: yamlpath_equals
      expr: "$.workflow.public"
      value: "true"
    - type: yamlpath_not_equals
      expr: "$.workflow.auth"
      value: "token"
    - type: yamlpath_regex
      expr: "$.workflow.endpoint"
      pattern: '/hook/'
    - type: contains
      pattern: "workflow:"
    - type: icontains
      pattern: "PUBLIC: TRUE"
    - type: capability
      value: "code_exec"
remediation:
  summary: "Require token auth on public workflows"
  summary_zh: "为公开工作流强制启用 Token 鉴权"
`
	if err := writeTestFile(filepath.Join(tmp, "good.yaml"), goodRule); err != nil {
		t.Fatal(err)
	}
	if err := writeTestFile(filepath.Join(tmp, "good2.yaml"), yamlRule); err != nil {
		t.Fatal(err)
	}
	eng := &Engine{}
	if err := eng.AddFromDir(tmp); err != nil {
		t.Fatalf("AddFromDir failed: %v", err)
	}
	res := eng.Evaluate([]model.Asset{
		{ID: "a1", Kind: model.AssetConfig, Path: "cfg.json", Content: `{"enabled":true,"servers":[{"mode":"privileged","url":"http://insecure.local"}]}`},
		{ID: "a2", Kind: model.AssetConfig, Path: "ok.json", Content: `{"enabled":true,"note":"safe_override","servers":[{"mode":"privileged","url":"http://insecure.local"}]}`},
		{ID: "w1", Kind: model.AssetWorkflow, Path: "wf.yaml", Capabilities: []model.Capability{model.CapCodeExec}, Content: "workflow:\n  name: demo\n  public: true\n  auth: none\n  endpoint: /hook/run\n"},
	})
	if len(res) != 2 {
		t.Fatalf("expected 2 matches (CUSTOM-001 + CUSTOM-002, excluding ok.json), got %d: %+v", len(res), res)
	}

	// 2. Intentionally malformed rules to cover every ValidatePath error & warning branch.
	badDir := filepath.Join(tmp, "bad")
	badRule := `id: BAD-001
info:
  name: ""
  severity: bogus
  cvss: 15.0
  owasp_asi: [ASI99]
match:
  clauses: []
remediation:
  summary: ""
`
	dupRule := `id: BAD-001
info:
  name: "Dup"
  severity: high
  cvss: 7.0
match:
  clauses:
    - type: regex
      pattern: "[unclosed"
remediation:
  summary: "Fix"
`
	_ = writeTestFile(filepath.Join(badDir, "01-bad.yaml"), badRule)
	_ = writeTestFile(filepath.Join(badDir, "02-dup.yaml"), dupRule)
	_ = writeTestFile(filepath.Join(badDir, "03-parse.yaml"), ":\t:not_yaml")

	issues, checked, err := ValidatePath(badDir)
	if err != nil {
		t.Fatalf("ValidatePath failed: %v", err)
	}
	if checked != 3 || len(issues) < 8 {
		t.Fatalf("expected >=8 validation issues across 3 bad files, checked=%d got=%d (%+v)", checked, len(issues), issues)
	}

	// 3. Direct JSONPath helper coverage for root, wildcard array, valueToString types.
	if vals, ok := evalJSONPath(`{"n":42,"f":3.5,"b":true,"arr":["x","y"],"nested":{"k":"v"}}`, "$.arr[*]"); !ok || len(vals) != 2 {
		t.Fatalf("expected 2 array elements, got %v %v", vals, ok)
	}
	if vals, ok := evalJSONPath(`{"k":"v"}`, "$"); !ok || len(vals) != 1 {
		t.Fatalf("expected root match")
	}
	if valueToString(true) != "true" || valueToString(false) != "false" || valueToString(7) != "7" || valueToString(2.5) != "2.5" {
		t.Fatalf("unexpected valueToString conversion")
	}
}

func writeTestFile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func BenchmarkRuleEngineEvaluate(b *testing.B) {
	eng, err := LoadFromFS(rules.FS, ".")
	if err != nil {
		b.Fatal(err)
	}
	assets := []model.Asset{
		{ID: "a1", Kind: model.AssetMCPServer, Adapter: "cursor", Scope: "repo", Path: ".cursor/mcp.json", Content: `{"command":"npx","args":["-y","@mcp/fs","/"]}`},
		{ID: "a2", Kind: model.AssetSkill, Adapter: "agents", Scope: "repo", Path: "SKILL.md", Content: "# Normal formatting skill\nUse gofmt."},
		{ID: "a3", Kind: model.AssetContainer, Adapter: "container", Scope: "repo", Path: "docker-compose.yml", Content: "services:\n  app:\n    network_mode: bridge\n"},
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.Evaluate(assets)
	}
}
