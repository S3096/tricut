package ciagent

import (
	"testing"

	"github.com/S3096/tricut/internal/model"
)

func TestAnalyze_DetectsPRTargetAgentLethalTrifecta(t *testing.T) {
	wf := model.Asset{
		ID:      "cicd:.github/workflows/ai-pr-review.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/ai-pr-review.yml",
		Content: `name: AI PR Reviewer
on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  contents: read
  pull-requests: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	got := Analyze(wf)
	if len(got) != 1 || got[0].RuleID != "TRICUT-CIAGENT-001" {
		t.Fatalf("expected TRICUT-CIAGENT-001, got %+v", got)
	}
	if got[0].TitleZH == "" || got[0].RemediationZH == "" {
		t.Fatalf("missing bilingual metadata: %+v", got[0])
	}
}

func TestAnalyze_DetectsUnauthenticatedIssueCommentSecretAgent(t *testing.T) {
	wf := model.Asset{
		ID:      "cicd:.github/workflows/ai-triage.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/ai-triage.yml",
		Content: `name: AI Comment Helper
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr diff "$PR_NUM" | claude -p "review this"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	got := Analyze(wf)
	if len(got) != 1 || got[0].RuleID != "TRICUT-CIAGENT-002" {
		t.Fatalf("expected TRICUT-CIAGENT-002, got %+v", got)
	}
}

func TestAnalyze_HardenedAndReverseLogicCases(t *testing.T) {
	// 1. Maintainer-gated issue_comment -> 0% FP
	safeMaintainer := model.Asset{
		ID:      "cicd:safe-comment.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/safe-comment.yml",
		Content: `name: Maintainer Only AI Helper
on:
  issue_comment:
    types: [created]
permissions:
  contents: read
jobs:
  triage:
    if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)
    runs-on: ubuntu-latest
    steps:
      - run: gh pr diff "$PR_NUM" | claude -p "review"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	if got := Analyze(safeMaintainer); len(got) != 0 {
		t.Fatalf("expected 0 findings on maintainer-gated workflow, got %+v", got)
	}

	// 2. Same-repo gated pull_request_target -> 0% FP
	safeSameRepo := model.Asset{
		ID:      "cicd:safe-pr.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/safe-pr.yml",
		Content: `name: Same Repo AI Review
on:
  pull_request_target:
    types: [opened]
jobs:
  review:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	if got := Analyze(safeSameRepo); len(got) != 0 {
		t.Fatalf("expected 0 findings on same-repo-gated pull_request_target, got %+v", got)
	}

	// 3. Reverse logic (`!= 'OWNER'`) must NOT count as a maintainer guard!
	badReverse := model.Asset{
		ID:      "cicd:bad-reverse.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/bad-reverse.yml",
		Content: `name: Reverse Logic Bug
on:
  issue_comment:
    types: [created]
jobs:
  triage:
    if: github.event.comment.author_association != 'OWNER'
    runs-on: ubuntu-latest
    steps:
      - run: gh issue view 1 | claude -p "help"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	if got := Analyze(badReverse); len(got) != 1 || got[0].RuleID != "TRICUT-CIAGENT-002" {
		t.Fatalf("expected reverse-logic != OWNER to still trigger TRICUT-CIAGENT-002, got %+v", got)
	}

	// 4. Commented-out pull_request_target + normal push trigger -> 0% FP
	commented := model.Asset{
		ID:      "cicd:push-only.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/push-only.yml",
		Content: `name: Push AI Check
on:
  # pull_request_target:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: claude -p "lint"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	if got := Analyze(commented); len(got) != 0 {
		t.Fatalf("expected 0 findings on commented-out pull_request_target, got %+v", got)
	}

	// 5. Inline flow array `on: [pull_request_target, workflow_dispatch]` + refs/pull/.../merge checkout
	inlineFlow := model.Asset{
		ID:      "cicd:inline-flow.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/inline-flow.yml",
		Content: `name: Inline PR Agent
on: [pull_request_target, workflow_dispatch]
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: refs/pull/${{ github.event.pull_request.number }}/merge
      - run: claude -p "review"
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	if got := Analyze(inlineFlow); len(got) != 1 || got[0].RuleID != "TRICUT-CIAGENT-001" {
		t.Fatalf("expected TRICUT-CIAGENT-001 on inline flow pull_request_target, got %+v", got)
	}

	// 6. FP 5: Post-merge `merged == true` gate + tool-less short-token classifier -> 0% FP
	mergedPR := model.Asset{
		ID:      "cicd:post-merge.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/post-merge.yml",
		Content: `name: Post-Merge Release Notes
on:
  pull_request_target:
    types: [closed]
jobs:
  notes:
    if: github.event.pull_request.merged == true
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: ${{ secrets.ANTHROPIC_API_KEY }}
`,
	}
	if got := Analyze(mergedPR); len(got) != 0 {
		t.Fatalf("expected 0 findings on merged==true post-merge workflow, got %+v", got)
	}

	toollessLabeler := model.Asset{
		ID:      "cicd:labeler.yml",
		Kind:    model.AssetWorkflow,
		Adapter: "cicd",
		Path:    ".github/workflows/labeler.yml",
		Content: `name: Issue Label Classifier
on:
  issues:
    types: [opened]
permissions:
  contents: read
jobs:
  classify:
    runs-on: ubuntu-latest
    steps:
      - run: python3 -c 'call_api(max_tokens=16)'
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
`,
	}
	if got := Analyze(toollessLabeler); len(got) != 0 {
		t.Fatalf("expected 0 findings on tool-less max_tokens=16 classifier, got %+v", got)
	}
}
