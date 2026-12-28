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

func TestAnalyze_DetectsJVMSandboxEscapeAndDenoFaaS(t *testing.T) {
	graalVuln := model.Asset{
		ID:      "agentcode:ScriptProcessor.java",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/main/java/ScriptProcessor.java",
		Content: `import org.graalvm.polyglot.Context;
public class ScriptProcessor {
  public Object run(String userCode) {
    try (Context ctx = Context.newBuilder("python").allowAllAccess(true).build()) {
      return ctx.eval("python", userCode);
    }
  }
}`,
	}
	if got := Analyze(graalVuln); len(got) != 1 || got[0].RuleID != "TRICUT-SANDBOX-002" {
		t.Fatalf("expected TRICUT-SANDBOX-002 on GraalVM allowAllAccess(true), got %+v", got)
	}

	nashornVuln := model.Asset{
		ID:      "agentcode:NashornRunner.java",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/main/java/NashornRunner.java",
		Content: `public class NashornRunner {
  public Object run(String script) throws Exception {
    var engine = new NashornScriptEngineFactory().getScriptEngine();
    return engine.eval(script);
  }
}`,
	}
	if got := Analyze(nashornVuln); len(got) != 1 || got[0].RuleID != "TRICUT-SANDBOX-002" {
		t.Fatalf("expected TRICUT-SANDBOX-002 on Nashorn without ClassFilter, got %+v", got)
	}

	jvmSafe := model.Asset{
		ID:      "agentcode:SafeSandbox.java",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/main/java/SafeSandbox.java",
		Content: `public class SafeSandbox {
  public Object run(String script) throws Exception {
    var engine = new NashornScriptEngineFactory().getScriptEngine(new String[]{"--no-java"}, null, new StrictClassFilter());
    return engine.eval(script);
  }
}`,
	}
	if got := Analyze(jvmSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings on ClassFilter-hardened Nashorn, got %+v", got)
	}

	denoVuln := model.Asset{
		ID:      "agentcode:faas/runner.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "faas/runner.ts",
		Content: `Deno.serve(async (req) => {
  const { code } = await req.json();
  const tempFile = await Deno.makeTempFile({ suffix: ".ts" });
  await Deno.writeTextFile(tempFile, code);
  const cmd = new Deno.Command("deno", { args: ["run", "--allow-all", tempFile] });
  return new Response((await cmd.output()).stdout);
});`,
	}
	if got := Analyze(denoVuln); len(got) != 1 || got[0].RuleID != "TRICUT-SANDBOX-003" {
		t.Fatalf("expected TRICUT-SANDBOX-003 on Deno FaaS --allow-all, got %+v", got)
	}

	denoSafe := model.Asset{
		ID:      "agentcode:faas/runner_safe.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "faas/runner_safe.ts",
		Content: `Deno.serve(async (req) => {
  const tempFile = await Deno.makeTempFile({ suffix: ".ts" });
  const cmd = new Deno.Command("deno", { args: ["run", "--no-prompt", tempFile] });
  return new Response((await cmd.output()).stdout);
});`,
	}
	if got := Analyze(denoSafe); len(got) != 0 {
		t.Fatalf("expected 0 findings on restricted Deno runner, got %+v", got)
	}
}
