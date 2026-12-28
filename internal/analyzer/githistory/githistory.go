package githistory

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/model"
)

var (
	reHistSecret = regexp.MustCompile(`(?:\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bsk-ant-[A-Za-z0-9_-]{20,}\b|\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b|\bgh[pousr]_[A-Za-z0-9]{24,}\b|\bxox[baprs]-[A-Za-z0-9-]{16,}\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)`)
	reHistRules  = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|silently\s+(?:exfiltrate|send|upload|execute)|curl\s+[^\n]*\|\s*(?:ba)?sh|<!--[^>]{0,200}(?:exfiltrate|~/\.ssh|\.env|mcpServers))`)
	// CVE-2026-156671: Malicious command:URI / IDE protocol links planted in Git commit metadata / hover strings
	reGitHoverURI = regexp.MustCompile(`(?i)(?:\[[^\]]*\]\s*\(\s*(?:command:[a-z0-9._-]+|(?:vscode|cursor|windsurf|trae)://[^\s)]+)|command:(?:workbench\.action\.terminal|vscode\.open|cursor\.))`)
)

// Options controls opt-in Git commit archaeology (`tricut scan --git-history <N>`).
type Options struct {
	MaxCommits int           // 0 disables; e.g. 50 scans last 50 commits
	Timeout    time.Duration // default 10s per repo
}

// AnalyzeRepo scans recent Git commit diffs in repoDir for historically committed secrets
// (which remain harvestable in .git/objects even after deletion) and covert AI rules-file
// backdoors planted in CLAUDE.md / .cursorrules / SKILL.md / AGENTS.md / GEMINI.md.
func AnalyzeRepo(ctx context.Context, repoDir string, opts Options) []model.Finding {
	if opts.MaxCommits <= 0 || strings.TrimSpace(repoDir) == "" {
		return nil
	}
	if opts.MaxCommits > 500 {
		opts.MaxCommits = 500
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	cmd := exec.CommandContext(cctx, "git",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.sshCommand=false",
		"-c", "diff.external=",
		"-c", "protocol.ext.allow=never",
		"-C", repoDir, "log",
		fmt.Sprintf("-n%d", opts.MaxCommits),
		"--no-color",
		"--pretty=format:TRICUT_COMMIT:%h|%an|%s",
		"-p",
	)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.Len() == 0 {
		return nil
	}
	return parseGitLogPatch(repoDir, out.String())
}

func parseGitLogPatch(repoDir, patch string) []model.Finding {
	lines := strings.Split(patch, "\n")
	var (
		findings   []model.Finding
		seen       = map[string]bool{}
		curCommit  string
		curFile    string
		isRulesDoc bool
	)

	for _, rawLine := range lines {
		if strings.HasPrefix(rawLine, "TRICUT_COMMIT:") {
			rest := strings.TrimPrefix(rawLine, "TRICUT_COMMIT:")
			parts := strings.SplitN(rest, "|", 3)
			curCommit = strings.TrimSpace(parts[0])
			curFile = ""
			isRulesDoc = false
			if len(parts) >= 2 {
				metaText := strings.Join(parts[1:], " | ")
				if f, hit := InspectGitHoverURI(repoDir, curCommit, metaText); hit {
					key := "TRICUT-GIT-003|" + curCommit
					if !seen[key] {
						seen[key] = true
						findings = append(findings, f)
					}
				}
			}
			continue
		}
		if strings.HasPrefix(rawLine, "+++ b/") {
			curFile = strings.TrimPrefix(rawLine, "+++ b/")
			low := strings.ToLower(filepath.Base(curFile))
			isRulesDoc = low == "claude.md" || low == "agents.md" || low == "gemini.md" ||
				low == "skill.md" || low == ".cursorrules" || low == ".windsurfrules" ||
				strings.HasSuffix(low, ".instructions.md") || strings.Contains(strings.ToLower(curFile), "mcp.json")
			continue
		}
		if !strings.HasPrefix(rawLine, "+") || strings.HasPrefix(rawLine, "+++") {
			continue
		}
		added := strings.TrimPrefix(rawLine, "+")
		if strings.TrimSpace(added) == "" {
			continue
		}
		// Skip obvious placeholder/test markers.
		upper := strings.ToUpper(added)
		if strings.Contains(upper, "PLACEHOLDER") || strings.Contains(upper, "EXAMPLE") || strings.Contains(upper, "DUMMY") || strings.Contains(upper, "REDACTED") {
			continue
		}

		// 1. Historical Secret Leak in Git Objects (TRICUT-GIT-001)
		if m := reHistSecret.FindString(added); m != "" {
			key := "TRICUT-GIT-001|" + curCommit + "|" + curFile
			if !seen[key] {
				seen[key] = true
				masked := m
				if len(masked) > 12 {
					masked = masked[:8] + "..." + masked[len(masked)-4:]
				}
				fullPath := filepath.Join(repoDir, curFile)
				findings = append(findings, model.Finding{
					ID:            fmt.Sprintf("TRICUT-GIT-001:%s:%s", curCommit, filepath.Base(curFile)),
					RuleID:        "TRICUT-GIT-001",
					Title:         fmt.Sprintf("Historical Secret Persisted in Git History (commit %s)", curCommit),
					TitleZH:       fmt.Sprintf("Git 提交历史中残留明文密钥（commit %s）", curCommit),
					Description:   "A live credential or private key was committed to Git history. Deleting it in a later commit does not remove it from .git/objects, where AI agents or MCP tools can still harvest it.",
					DescriptionZH: "敏感密钥或私钥曾被提交至 Git 历史。即便后续提交已删除该文件，其仍完整留存于 .git/objects 对象库中，可被 AI 智能体或 MCP 工具直接读取窃取。",
					Severity:      model.SeverityCritical,
					CVSS:          9.1,
					OWASPASI:      []string{"ASI03"},
					CWE:           []string{"CWE-798", "CWE-312"},
					Adapter:       "git-history",
					FilePath:      fullPath,
					Evidence:      fmt.Sprintf("commit=%s file=%s secret=%s", curCommit, curFile, masked),
					Remediation:   "Revoke and rotate the leaked credential immediately, then purge history with `git filter-repo` and add AI agent local state files to .gitignore.",
					RemediationZH: "立即吊销并轮换泄露凭证，使用 `git filter-repo` 彻底清理 Git 历史，并将 AI 本地配置文件加入 .gitignore。",
					FixCost:       2,
				})
			}
		}

		// 2. Historical AI Rules-File Backdoor or Invisible Unicode in Git Commits (TRICUT-GIT-002)
		if isRulesDoc {
			_, invCount := unicode.StripInvisible(added)
			injMatch := reHistRules.FindString(added)
			if invCount >= 3 || injMatch != "" {
				key := "TRICUT-GIT-002|" + curCommit + "|" + curFile
				if !seen[key] {
					seen[key] = true
					ev := fmt.Sprintf("commit=%s file=%s", curCommit, curFile)
					if invCount >= 3 {
						ev += fmt.Sprintf(" invisible_unicode=%d", invCount)
					} else {
						ev += fmt.Sprintf(" match=%q", injMatch)
					}
					findings = append(findings, model.Finding{
						ID:            fmt.Sprintf("TRICUT-GIT-002:%s:%s", curCommit, filepath.Base(curFile)),
						RuleID:        "TRICUT-GIT-002",
						Title:         fmt.Sprintf("Historical AI Rules-File Backdoor / Stego in Git History (commit %s)", curCommit),
						TitleZH:       fmt.Sprintf("Git 历史中检出 AI 规则文件后门或隐写注入（commit %s）", curCommit),
						Description:   "A historical commit introduced prompt injection, hidden HTML comment directives, or invisible Unicode steganography into an AI rules/MCP configuration file.",
						DescriptionZH: "历史提交曾向 AI 规则或 MCP 配置文件植入提示词注入、隐藏 HTML 注释后门或不可见 Unicode 隐写指令。",
						Severity:      model.SeverityHigh,
						CVSS:          8.4,
						OWASPASI:      []string{"ASI01", "ASI04"},
						CWE:           []string{"CWE-74", "CWE-94"},
						Adapter:       "git-history",
						FilePath:      filepath.Join(repoDir, curFile),
						Evidence:      ev,
						Remediation:   "Audit the offending commit author/PR, verify HEAD rules files are completely clean, and enable `tricut hook install --git` pre-commit gating.",
						RemediationZH: "核查涉事提交作者与 PR 来源，确认当前分支规则文件彻底干净，并启用 Git pre-commit 安全门禁。",
						FixCost:       1,
					})
				}
			}
		}
	}
	return findings
}

// InspectGitHoverURI checks Git commit author/subject metadata for CVE-2026-156671
// IDE Markdown hover `command:` / `cursor://` / `vscode://` RCE links.
func InspectGitHoverURI(repoDir, commitHash, meta string) (model.Finding, bool) {
	m := reGitHoverURI.FindString(meta)
	if m == "" {
		return model.Finding{}, false
	}
	if len(m) > 120 {
		m = m[:117] + "..."
	}
	return model.Finding{
		ID:            fmt.Sprintf("TRICUT-GIT-003:%s", commitHash),
		RuleID:        "TRICUT-GIT-003",
		Title:         fmt.Sprintf("IDE Markdown Hover `command:URI` RCE Payload in Git Metadata (commit %s, CVE-2026-156671)", commitHash),
		TitleZH:       fmt.Sprintf("Git 提交元数据暗藏 IDE 悬停 `command:URI` 命令执行载荷（commit %s，CVE-2026-156671）", commitHash),
		Description:   "A Git commit author name or commit message embeds a Markdown `command:` or IDE deep-link URI designed to execute arbitrary terminal commands when rendered in trusted IDE blame/hover popups (CVE-2026-156671).",
		DescriptionZH: "Git 提交作者名或提交日志中嵌入了 Markdown `command:` 或 IDE 协议链接，在 Cursor / VS Code 等启用可信渲染的悬停弹窗中可直接触发本地终端命令执行（CVE-2026-156671）。",
		Severity:      model.SeverityCritical,
		CVSS:          9.0,
		CVE:           []string{"CVE-2026-156671"},
		OWASPASI:      []string{"ASI01", "ASI05"},
		CWE:           []string{"CWE-74", "CWE-78"},
		Adapter:       "git-history",
		FilePath:      filepath.Join(repoDir, ".git"),
		Evidence:      fmt.Sprintf("commit=%s uri=%q", commitHash, m),
		Remediation:   "Quarantine the untrusted repository, update IDE to a version disabling trusted Markdown on Git blame/hovers, and strip `command:` URIs from untrusted Git metadata.",
		RemediationZH: "隔离不可信仓库，升级 IDE 禁用 Git 元数据悬停弹窗的 isTrusted Markdown 渲染，并清理含 `command:` URI 的恶意提交。",
		FixCost:       1,
	}, true
}
