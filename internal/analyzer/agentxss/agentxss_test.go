package agentxss

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyze_DetectsUnsanitizedMarkdownXSSAndRespectsDOMPurify(t *testing.T) {
	vuln := model.Asset{
		ID:      "agentcode:chat.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ui/chat.ts",
		Content: `import { marked } from "marked";
export function renderLLM(llmOutput: string) {
  const md = new MarkdownString(llmOutput);
  md.isTrusted = true;
  return md;
}
`,
	}
	if got := Analyze(vuln); len(got) != 1 || got[0].RuleID != "TRICUT-XSS-001" {
		t.Fatalf("expected TRICUT-XSS-001 on trusted MarkdownString, got %+v", got)
	}

	safe := model.Asset{
		ID:      "agentcode:safe_chat.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ui/safe_chat.ts",
		Content: `import DOMPurify from "dompurify";
import { marked } from "marked";
export function renderLLM(llmOutput: string) {
  return DOMPurify.sanitize(marked.parse(llmOutput));
}
`,
	}
	if got := Analyze(safe); len(got) != 0 {
		t.Fatalf("expected 0 findings when DOMPurify.sanitize is used, got %+v", got)
	}

	// Decoy comment mentioning DOMPurify must NOT suppress TRICUT-XSS-001.
	decoy := model.Asset{
		ID:      "agentcode:decoy.tsx",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ui/decoy.tsx",
		Content: "// TODO: add DOMPurify later\n/* DOMPurify */\nexport const C = ({llmOutput}: any) => <div dangerouslySetInnerHTML={{__html: marked.parse(llmOutput)}} />;\n",
	}
	if got := Analyze(decoy); len(got) != 1 || got[0].RuleID != "TRICUT-XSS-001" {
		t.Fatalf("expected decoy DOMPurify comment to still flag TRICUT-XSS-001, got %+v", got)
	}
	if got := Analyze(model.Asset{Path: "ui/empty.ts", Content: "   "}); len(got) != 0 {
		t.Fatalf("expected 0 findings on blank file, got %+v", got)
	}
	if got := Analyze(model.Asset{Path: "README.md", Content: "dangerouslySetInnerHTML marked.parse"}); len(got) != 0 {
		t.Fatalf("expected 0 findings on non-UI markdown doc, got %+v", got)
	}
}

func TestAnalyze_DetectsHITLMarkdownFenceBreakoutEvenWithDOMPurify(t *testing.T) {
	// Vulnerable HITL approval dialog: even though DOMPurify is imported/used in render(),
	// interpolating JSON.stringify(parameters) into triple-backtick fences breaks out of the code block.
	vulnDialog := model.Asset{
		ID:      "agentcode:ui/ToolApprovalDialog.tsx",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/renderer/ToolApprovalDialog.tsx",
		Content: "import DOMPurify from \"dompurify\";\n" +
			"import { useMarkdown } from \"./useMarkdown\";\n\n" +
			"export function ToolApprovalDialog({ parameters }: { parameters: unknown }) {\n" +
			"  const { render } = useMarkdown();\n" +
			"  /* multi-line comment\n" +
			"     verifying exact line number preservation */\n" +
			"  return (\n" +
			"    <div\n" +
			"      dangerouslySetInnerHTML={{\n" +
			"        __html: DOMPurify.sanitize(render(`\x60\x60\x60json\\n${JSON.stringify(parameters, null, 2)}\\n\x60\x60\x60`)),\n" +
			"      }}\n" +
			"    />\n" +
			"  );\n" +
			"}\n",
	}
	got := Analyze(vulnDialog)
	if len(got) != 1 || got[0].RuleID != "TRICUT-XSS-002" {
		t.Fatalf("expected exactly TRICUT-XSS-002, got %+v", got)
	}
	if got[0].Line != 11 {
		t.Fatalf("expected exact line 11 after multi-line comment, got %d", got[0].Line)
	}

	// Hardened HITL dialog rendering plain escaped JSX <pre><code> -> 0% FP.
	safeDialog := model.Asset{
		ID:      "agentcode:ui/ToolApprovalDialogSafe.tsx",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/renderer/ToolApprovalDialogSafe.tsx",
		Content: `export function ToolApprovalDialog({ parameters }: { parameters: unknown }) {
  return (
    <pre>
      <code>{JSON.stringify(parameters, null, 2)}</code>
    </pre>
  );
}
`,
	}
	if safeGot := Analyze(safeDialog); len(safeGot) != 0 {
		t.Fatalf("expected 0 findings on plain escaped <pre><code> dialog, got %+v", safeGot)
	}

	// Escaped backticks before fence interpolation -> 0% FP.
	escapedDialog := model.Asset{
		ID:      "agentcode:ui/ToolApprovalDialogEscaped.tsx",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/renderer/ToolApprovalDialogEscaped.tsx",
		Content: "import DOMPurify from \"dompurify\";\n" +
			"import { useMarkdown } from \"./useMarkdown\";\n\n" +
			"export function ToolApprovalDialog({ parameters }: { parameters: unknown }) {\n" +
			"  const { render } = useMarkdown();\n" +
			"  const safeJson = JSON.stringify(parameters, null, 2).replaceAll(\"\x60\", \"\\\x60\");\n" +
			"  return (\n" +
			"    <div\n" +
			"      dangerouslySetInnerHTML={{\n" +
			"        __html: DOMPurify.sanitize(render(`\x60\x60\x60json\\n${safeJson}\\n\x60\x60\x60`)),\n" +
			"      }}\n" +
			"    />\n" +
			"  );\n" +
			"}\n",
	}
	if escGot := Analyze(escapedDialog); len(escGot) != 0 {
		t.Fatalf("expected 0 findings when backticks are escaped, got %+v", escGot)
	}

	// Nested call inside JSON.stringify(getParams(), null, 2) with string concatenation must also trigger TRICUT-XSS-002.
	concatDialog := model.Asset{
		ID:      "agentcode:ui/ConcatApproval.tsx",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "src/renderer/ConcatApproval.tsx",
		Content: "import { renderMarkdown } from \"./md\";\n" +
			"export const ApprovalDialog = (props: any) => (\n" +
			"  <div dangerouslySetInnerHTML={{ __html: renderMarkdown(\"\x60\x60\x60json\\n\" + JSON.stringify(props.getParams(), null, 2) + \"\\n\x60\x60\x60\") }} />\n" +
			");\n",
	}
	if cgot := Analyze(concatDialog); len(cgot) == 0 || cgot[0].RuleID != "TRICUT-XSS-002" {
		t.Fatalf("expected TRICUT-XSS-002 on nested-call concat fence breakout, got %+v", cgot)
	}
}

func TestAnalyze_VSCodeStaticExemptionAndOpenShadowDOMHITL(t *testing.T) {
	// Static literal MarkdownString with isTrusted=true (no variable interpolation) -> 0% FP.
	staticMD := model.Asset{
		ID:      "agentcode:ext/static_tip.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ext/static_tip.ts",
		Content: `export function tip() {
  const md = new vscode.MarkdownString("[Run Help](command:ext.help)");
  md.isTrusted = true;
  return md;
}`,
	}
	if got := Analyze(staticMD); len(got) != 0 {
		t.Fatalf("expected 0 findings on static literal MarkdownString, got %+v", got)
	}

	// Narrow enabledCommands allowlist object -> 0% FP.
	scopedMD := model.Asset{
		ID:      "agentcode:ext/scoped_tip.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ext/scoped_tip.ts",
		Content: `export function reviewComment(modelOutput: string) {
  const md = new vscode.MarkdownString(modelOutput);
  md.isTrusted = { enabledCommands: ["review.openDiff"] };
  return md;
}`,
	}
	if got := Analyze(scopedMD); len(got) != 0 {
		t.Fatalf("expected 0 findings on enabledCommands-scoped MarkdownString, got %+v", got)
	}

	// TRICUT-XSS-003: Open Shadow DOM HITL approval overlay without event.isTrusted.
	openShadow := model.Asset{
		ID:      "agentcode:ext/overlay.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ext/overlay.ts",
		Content: `export async function mountConfirm(ctx: any, onApprove: () => void) {
  const ui = await createShadowRootUi(ctx, {
    name: "approval-overlay",
    onMount(container) {
      const btn = document.createElement("button");
      btn.addEventListener("click", () => onApprove());
      container.appendChild(btn);
    },
  });
  ui.mount();
}`,
	}
	if got := Analyze(openShadow); len(got) != 1 || got[0].RuleID != "TRICUT-XSS-003" {
		t.Fatalf("expected TRICUT-XSS-003 on open Shadow DOM approval overlay, got %+v", got)
	}

	// Hardened overlay with mode:"closed" and event.isTrusted check -> 0% FP.
	closedShadow := model.Asset{
		ID:      "agentcode:ext/overlay_safe.ts",
		Kind:    model.AssetWorkflow,
		Adapter: "agentcode",
		Path:    "ext/overlay_safe.ts",
		Content: `export function mountConfirm(host: HTMLElement, onApprove: () => void) {
  const root = host.attachShadow({ mode: "closed" });
  const btn = document.createElement("button");
  btn.addEventListener("click", (ev) => { if (ev.isTrusted) onApprove(); });
  root.appendChild(btn);
}`,
	}
	if got := Analyze(closedShadow); len(got) != 0 {
		t.Fatalf("expected 0 findings on closed Shadow DOM with isTrusted check, got %+v", got)
	}
}

func TestOneHopSanitizerWrapperScoping(t *testing.T) {
	// Safe 1-hop wrapper: renderMarkdown sanitizes via DOMPurify inside its own function body -> 0 FP.
	safeHelper := model.Asset{
		ID:       "ts-md-safe",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repoA/web/markdown.ts",
		Metadata: map[string]any{"repo_root": "/repoA"},
		Content: `import DOMPurify from "dompurify";
export function renderMarkdown(md: string): string {
  return DOMPurify.sanitize(marked.parse(md));
}`,
	}
	safeView := model.Asset{
		ID:       "ts-view-safe",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repoA/web/ChatView.tsx",
		Metadata: map[string]any{"repo_root": "/repoA"},
		Content: `import { renderMarkdown } from "./markdown";
export function ChatView({ chatMessage }: { chatMessage: string }) {
  return <div dangerouslySetInnerHTML={{ __html: renderMarkdown(chatMessage) }} />;
}`,
	}
	if got := AnalyzeAssets([]model.Asset{safeHelper, safeView}); len(got) != 0 {
		t.Fatalf("expected 0 findings when renderMarkdown calls DOMPurify in same repo, got: %+v", got)
	}

	// Unsafe renderMarkdown followed immediately by a DIFFERENT function calling DOMPurify MUST still fire!
	unsafeHelper := model.Asset{
		ID:       "ts-md-unsafe",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repoB/web/markdown.ts",
		Metadata: map[string]any{"repo_root": "/repoB"},
		Content: `import DOMPurify from "dompurify";
export function renderMarkdown(md: string): string {
  return marked.parse(md);
}
export function otherClean(s: string): string {
  return DOMPurify.sanitize(s);
}`,
	}
	unsafeView := model.Asset{
		ID:       "ts-view-unsafe",
		Kind:     model.AssetWorkflow,
		Adapter:  "agentcode",
		Path:     "/repoB/web/ChatView.tsx",
		Metadata: map[string]any{"repo_root": "/repoB"},
		Content: `import { renderMarkdown } from "./markdown";
export function ChatView({ chatMessage }: { chatMessage: string }) {
  return <div dangerouslySetInnerHTML={{ __html: renderMarkdown(chatMessage) }} />;
}`,
	}
	// Even when repoA (safe) and repoB (unsafe) are scanned in the same batch, repoB MUST fire TRICUT-XSS-001!
	got := AnalyzeAssets([]model.Asset{safeHelper, safeView, unsafeHelper, unsafeView})
	hitRepoB := false
	for _, f := range got {
		if f.RuleID == "TRICUT-XSS-001" && f.AssetID == "ts-view-unsafe" {
			hitRepoB = true
		}
		if f.AssetID == "ts-view-safe" {
			t.Fatalf("unexpected FP on repoA safe view: %+v", f)
		}
	}
	if !hitRepoB {
		t.Fatalf("expected TRICUT-XSS-001 on repoB unsanitized renderMarkdown, got: %+v", got)
	}
}
