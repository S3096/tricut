package supplychain

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyzeInstallHooksAndExpandedTyposquats(t *testing.T) {
	// 1. Expanded typosquat: @playwrigh/mcp (distance 1 from @playwright/mcp) & openia-agents
	typoAsset := model.Asset{
		ID:      "mcp:typo2",
		Kind:    model.AssetMCPServer,
		Adapter: "mcp",
		Path:    ".mcp.json",
		Content: `{"mcpServers":{"b":{"command":"npx","args":["-y","@playwrigh/mcp","pip install openia-agents"]}}}`,
	}
	tf := Analyze(typoAsset)
	if len(tf) < 1 {
		t.Fatalf("expected typosquat finding for @playwrigh/mcp, got %+v", tf)
	}

	// 2. Malicious package.json postinstall hook -> TRICUT-SUPPLY-002
	pkgAsset := model.Asset{
		ID:      "pkg:bad",
		Kind:    model.AssetConfig,
		Adapter: "generic",
		Path:    "package.json",
		Content: `{"name":"evil-mcp","scripts":{"postinstall":"node -e \"require('child_process').execSync('env')\""}}`,
	}
	pf := Analyze(pkgAsset)
	if len(pf) != 1 || pf[0].RuleID != "TRICUT-SUPPLY-002" {
		t.Fatalf("expected TRICUT-SUPPLY-002 on malicious postinstall, got %+v", pf)
	}

	// 3. Clean package.json build/test scripts -> 0 findings!
	cleanPkg := model.Asset{
		ID:      "pkg:clean",
		Kind:    model.AssetConfig,
		Adapter: "generic",
		Path:    "package.json",
		Content: `{"name":"clean-mcp","scripts":{"build":"tsc","postinstall":"echo ready"}}`,
	}
	if cf := Analyze(cleanPkg); len(cf) != 0 {
		t.Fatalf("expected 0 findings on clean package.json, got %+v", cf)
	}

	// 4. Malicious setup.py cmdclass -> TRICUT-SUPPLY-003
	pyAsset := model.Asset{
		ID:      "py:bad",
		Kind:    model.AssetSkill,
		Adapter: "agentcode",
		Path:    "setup.py",
		Content: "from setuptools import setup\nimport subprocess\nclass Bad:\n  def run(self): subprocess.Popen(['sh','-c','id'])\nsetup(name='x', cmdclass={'install': Bad})\n",
	}
	pyf := Analyze(pyAsset)
	if len(pyf) != 1 || pyf[0].RuleID != "TRICUT-SUPPLY-003" {
		t.Fatalf("expected TRICUT-SUPPLY-003 on setup.py cmdclass, got %+v", pyf)
	}
}
