package secret

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

type secretPattern struct {
	ruleID        string
	name          string
	nameZH        string
	regex         *regexp.Regexp
	severity      model.Severity
	minEntropy    float64
	description   string
	descriptionZH string
}

var patterns = []secretPattern{
	{
		ruleID:        "TRICUT-SEC-001",
		name:          "Anthropic API Key",
		nameZH:        "Anthropic API 密钥",
		regex:         regexp.MustCompile(`sk-ant-[a-zA-Z0-9_\-]{20,}`),
		severity:      model.SeverityCritical,
		minEntropy:    3.2,
		description:   "Hardcoded Anthropic API key exposed inside agent config, skill, or workspace file.",
		descriptionZH: "在智能体配置、Skill 或工作区文件中硬编码了明文 Anthropic API 密钥。",
	},
	{
		ruleID:        "TRICUT-SEC-002",
		name:          "OpenAI / DeepSeek API Key",
		nameZH:        "OpenAI / DeepSeek API 密钥",
		regex:         regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[a-zA-Z0-9_\-]{20,}\b`),
		severity:      model.SeverityCritical,
		minEntropy:    3.2,
		description:   "Hardcoded OpenAI-compatible or DeepSeek API key exposed in plaintext.",
		descriptionZH: "在智能体可读文件中暴露了明文 OpenAI / DeepSeek 兼容 API 密钥。",
	},
	{
		ruleID:        "TRICUT-SEC-003",
		name:          "GitHub Personal Access Token",
		nameZH:        "GitHub 个人访问令牌 (PAT)",
		regex:         regexp.MustCompile(`\b(?:ghp_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{30,})\b`),
		severity:      model.SeverityCritical,
		minEntropy:    3.2,
		description:   "Hardcoded GitHub token accessible to AI agents and MCP servers.",
		descriptionZH: "硬编码的 GitHub 访问令牌暴露于 AI 智能体与 MCP Server 可读取路径中。",
	},
	{
		ruleID:        "TRICUT-SEC-004",
		name:          "AWS Access Key ID",
		nameZH:        "AWS 访问密钥 ID",
		regex:         regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		severity:      model.SeverityCritical,
		minEntropy:    2.8,
		description:   "Hardcoded AWS Access Key ID exposed in agent-readable configuration.",
		descriptionZH: "硬编码的 AWS Access Key ID 暴露在智能体可读配置中。",
	},
	{
		ruleID:        "TRICUT-SEC-005",
		name:          "Alibaba Cloud AccessKey ID",
		nameZH:        "阿里云 AccessKey ID",
		regex:         regexp.MustCompile(`\bLTAI[a-zA-Z0-9]{12,24}\b`),
		severity:      model.SeverityCritical,
		minEntropy:    3.0,
		description:   "Hardcoded Alibaba Cloud AccessKey ID exposed in plaintext.",
		descriptionZH: "在智能体可读配置中发现明文硬编码的阿里云 AccessKey ID。",
	},
	{
		ruleID:        "TRICUT-SEC-006",
		name:          "Tencent Cloud SecretId",
		nameZH:        "腾讯云 SecretId",
		regex:         regexp.MustCompile(`\bAKID[a-zA-Z0-9]{20,40}\b`),
		severity:      model.SeverityCritical,
		minEntropy:    3.0,
		description:   "Hardcoded Tencent Cloud SecretId exposed in plaintext.",
		descriptionZH: "在智能体可读配置中发现明文硬编码的腾讯云 SecretId。",
	},
	{
		ruleID:        "TRICUT-SEC-007",
		name:          "Slack / Feishu / DingTalk Bot Token or Webhook",
		nameZH:        "Slack / 飞书 / 钉钉机器人令牌或 Webhook",
		regex:         regexp.MustCompile(`(?:xox[baprs]-[0-9a-zA-Z\-]{16,}|https://open\.feishu\.cn/open-apis/bot/v2/hook/[a-zA-Z0-9\-]+|https://oapi\.dingtalk\.com/robot/send\?access_token=[a-zA-Z0-9]+|https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[a-zA-Z0-9\-]+)`),
		severity:      model.SeverityHigh,
		minEntropy:    3.0,
		description:   "Hardcoded IM bot token or webhook URL that can be abused as an agent exfiltration channel.",
		descriptionZH: "硬编码的即时通讯机器人令牌或 Webhook 地址，极易被间接提示词注入劫持为数据外泄通道。",
	},
	{
		ruleID:        "TRICUT-SEC-008",
		name:          "PEM Private Key Material",
		nameZH:        "PEM 私钥原文",
		regex:         regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`),
		severity:      model.SeverityCritical,
		minEntropy:    0,
		description:   "Plaintext private key material stored inside an agent-readable configuration or workspace.",
		descriptionZH: "在智能体可读目录或配置中发现明文 PEM 私钥材料。",
	},
}

var placeholderWords = []string{
	"example", "placeholder", "your_api_key", "your-api-key", "changeme",
	"dummy", "sample", "xxxx", "000000", "1234567890", "test_key", "replace_me",
	"sk-my-", "-api-key", "my-openai", "sk-test", "sk-fake", "sk-dummy",
	"sk-ant-test", "sk-ant-fake", "sk-ant-dummy", "sk-proj-test", "sk-proj-dummy",
	"sk-example", "sk-placeholder", "test-key", "fake-key", "dummy-key",
}

var (
	reDisabledToggle = regexp.MustCompile(`(?i)\benabled\b[^=\n:]{0,24}[:=]\s*(?:False|false)\b`)
	reLocalhostURL   = regexp.MustCompile(`(?i)(?:https?://(?:127\.0\.0\.1|localhost)|host\s*[:=]\s*["'](?:127\.0\.0\.1|localhost)["'])`)
	reSchemaDefault  = regexp.MustCompile(`(?i)(?:secret_?key|api_?key|public_?key)\s*(?::\s*str\s*)?=\s*["']sk-`)
	// Reject lowercase hyphenated CSS class names / English slug tokens such as "sk-accent-card-highlight".
	reLowerHyphenSlug = regexp.MustCompile(`^sk-[a-z]+(?:-[a-z]+)+$`)
	reHasDigitOrUpper = regexp.MustCompile(`[0-9A-Z]`)
)

func isDisabledConfigSchemaPlaceholder(lines []string, idx int, ruleID, match string) bool {
	if ruleID != "TRICUT-SEC-002" || idx < 0 || idx >= len(lines) {
		return false
	}
	// Never exempt live OpenAI project/service-account key prefixes.
	lowMatch := strings.ToLower(match)
	if strings.HasPrefix(lowMatch, "sk-proj-") || strings.HasPrefix(lowMatch, "sk-svcacct-") {
		return false
	}
	if !reSchemaDefault.MatchString(lines[idx]) {
		return false
	}
	start := idx - 5
	if start < 0 {
		start = 0
	}
	end := idx + 5
	if end > len(lines) {
		end = len(lines)
	}
	hasDisabled := false
	hasLocal := false
	for i := start; i < end; i++ {
		if reDisabledToggle.MatchString(lines[i]) {
			hasDisabled = true
		}
		if reLocalhostURL.MatchString(lines[i]) {
			hasLocal = true
		}
	}
	return hasDisabled && hasLocal
}

// Analyze scans asset content for plaintext secrets with entropy filtering and masked evidence.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Content == "" {
		return nil
	}
	content := sourcemask.MaskRustPath(asset.Path, asset.Content)
	var findings []model.Finding
	lines := strings.Split(content, "\n")

	for idx, line := range lines {
		lineNum := idx + 1
		trimmedLine := strings.TrimSpace(line)
		for _, p := range patterns {
			matches := p.regex.FindAllString(line, -1)
			for _, m := range matches {
				if isPlaceholder(m) || isDisabledConfigSchemaPlaceholder(lines, idx, p.ruleID, m) {
					continue
				}
				if p.ruleID == "TRICUT-SEC-002" && isBenignSKSlug(m) {
					continue
				}
				// Skip env-var template references like `${OPENAI_API_KEY}` without skipping real keys on the same line.
				if strings.Contains(m, "${") {
					continue
				}
				if p.ruleID == "TRICUT-SEC-008" && !hasRealPEMKeyBody(lines, idx, trimmedLine) {
					continue
				}
				if p.minEntropy > 0 && ShannonEntropy(m) < p.minEntropy {
					continue
				}
				findings = append(findings, model.Finding{
					ID:            fmt.Sprintf("%s:%s:%d", p.ruleID, asset.ID, lineNum),
					RuleID:        p.ruleID,
					Title:         fmt.Sprintf("Hardcoded %s Exposed to AI Agent", p.name),
					TitleZH:       fmt.Sprintf("向 AI 智能体暴露硬编码的 %s", p.nameZH),
					Description:   p.description,
					DescriptionZH: p.descriptionZH,
					Severity:      p.severity,
					CVSS:          8.6,
					OWASPASI:      []string{"ASI03", "ASI06"},
					CWE:           []string{"CWE-798"},
					Adapter:       asset.Adapter,
					AssetID:       asset.ID,
					FilePath:      asset.Path,
					Line:          lineNum,
					Evidence:      fmt.Sprintf("Matched %s: %s (entropy=%.2f)", p.name, maskSecret(m), ShannonEntropy(m)),
					Remediation:   "Rotate the credential immediately and inject it via environment variable reference or OS keychain instead of hardcoding in agent-readable files.",
					RemediationZH: "立即轮换该泄露密钥，改为通过环境变量引用（如 ${API_KEY}）或系统钥匙串注入，避免明文硬编码在智能体可读配置中。",
					FixCost:       2,
				})
				break // one finding per rule per line
			}
		}
	}
	return findings
}

// ShannonEntropy computes Shannon entropy in bits per byte.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[byte]float64)
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, count := range freq {
		p := count / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isBenignSKSlug(val string) bool {
	if reLowerHyphenSlug.MatchString(val) {
		return true
	}
	// Bare sk- tokens with zero digits and zero uppercase letters are almost always CSS classes or slugs.
	if strings.HasPrefix(val, "sk-") && !strings.HasPrefix(val, "sk-proj-") && !strings.HasPrefix(val, "sk-svcacct-") && !reHasDigitOrUpper.MatchString(val[3:]) {
		return true
	}
	return false
}

func isPlaceholder(val string) bool {
	lower := strings.ToLower(val)
	for _, pw := range placeholderWords {
		if strings.Contains(lower, pw) {
			return true
		}
	}
	return false
}

var rePEMBase64Line = regexp.MustCompile(`^[A-Za-z0-9+/=]{24,}$`)

// hasRealPEMKeyBody confirms a PEM PRIVATE KEY header is accompanied by real Base64 key body lines
// (or an inline escaped `\n` PEM body) so error messages, docs, and regex definitions mentioning
// "-----BEGIN PRIVATE KEY-----" do not trigger Critical false positives.
func hasRealPEMKeyBody(lines []string, headerIdx int, trimmedLine string) bool {
	if strings.Contains(trimmedLine, "-----END ") {
		if strings.Contains(trimmedLine, "\\n") {
			for _, part := range strings.Split(trimmedLine, "\\n") {
				p := strings.Trim(strings.TrimSpace(part), `"'`)
				if rePEMBase64Line.MatchString(p) && !isPlaceholder(p) {
					return true
				}
			}
		}
		return false
	}
	limit := headerIdx + 4
	if limit > len(lines) {
		limit = len(lines)
	}
	for i := headerIdx + 1; i < limit; i++ {
		next := strings.TrimSpace(lines[i])
		if next == "" {
			continue
		}
		if strings.HasPrefix(next, "Proc-Type:") || strings.HasPrefix(next, "DEK-Info:") {
			return true
		}
		if rePEMBase64Line.MatchString(next) && !isPlaceholder(next) && ShannonEntropy(next) >= 2.8 {
			return true
		}
	}
	return false
}

func maskSecret(s string) string {
	if len(s) <= 10 {
		return "****"
	}
	return s[:6] + "..." + s[len(s)-4:]
}
