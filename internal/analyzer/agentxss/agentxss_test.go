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
