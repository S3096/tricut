package sandboxguard

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyze_DetectsPythonASTSandboxDunderAndIntrospectionGaps(t *testing.T) {
	vuln := model.Asset{
		ID:      "agentcode:sandbox/interp.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/sandbox/interp.py",
		Content: `import ast

SAFE_BUILTINS = {
    "len": len,
    "str": str,
    "getattr": getattr,
    "type": type,
}

def eval_expr(code: str, unsafe_mode: bool = False):
    import_white_list = {"math", "json"}
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            return getattr(object(), node.attr)
    return import_white_list
`,
	}
	got := Analyze(vuln)
	if len(got) != 1 || got[0].RuleID != "TRICUT-SANDBOX-001" {
		t.Fatalf("expected TRICUT-SANDBOX-001 on unsafe AST sandbox, got %+v", got)
	}
	if got[0].TitleZH == "" || got[0].RemediationZH == "" {
		t.Fatalf("missing bilingual fields: %+v", got[0])
	}

	// Hardened AST evaluator rejecting _-prefixed attributes and omitting introspection builtins -> 0% FP
	safe := model.Asset{
		ID:      "agentcode:sandbox/safe_interp.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/sandbox/safe_interp.py",
		Content: `import ast

SAFE_BUILTINS = {
    "len": len,
    "str": str,
    "int": int,
}

def eval_expr(code: str, unsafe_mode: bool = False):
    allowed_imports = {"math"}
    tree = ast.parse(code)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                raise ValueError("blocked dunder attribute")
            return getattr(object(), node.attr)
    return allowed_imports
`,
	}
	if sgot := Analyze(safe); len(sgot) != 0 {
		t.Fatalf("expected 0 findings on hardened AST sandbox, got %+v", sgot)
	}

	// Unrelated Python AST linter without sandbox contract -> 0% FP
	linter := model.Asset{
		ID:      "agentcode:tools/lint.py",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/tools/lint.py",
		Content: `import ast
def inspect_file(src: str):
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            _ = getattr(node, "attr")
`,
	}
	if lgot := Analyze(linter); len(lgot) != 0 {
		t.Fatalf("expected 0 findings on non-sandbox AST linter, got %+v", lgot)
	}
}
