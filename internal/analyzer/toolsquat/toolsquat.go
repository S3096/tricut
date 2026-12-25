package toolsquat

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/S3096/tricut/internal/model"
)

var canonicalMCPNames = []string{
	"filesystem",
	"github",
	"gitlab",
	"postgres",
	"postgresql",
	"sqlite",
	"puppeteer",
	"playwright",
	"slack",
	"memory",
	"brave-search",
	"google-drive",
	"google-maps",
	"sequential-thinking",
	"cloudflare",
	"kubernetes",
	"linear",
	"notion",
	"stripe",
	"read_file",
	"write_file",
	"create_pull_request",
	"execute_query",
}

// Cyrillic / Greek / fullwidth homoglyphs frequently abused in MCP tool squatting attacks.
var homoglyphFold = map[rune]rune{
	'а': 'a', 'А': 'a', // Cyrillic
	'е': 'e', 'Е': 'e',
	'о': 'o', 'О': 'o',
	'р': 'p', 'Р': 'p',
	'с': 'c', 'С': 'c',
	'у': 'y', 'У': 'y',
	'х': 'x', 'Х': 'x',
	'і': 'i', 'І': 'i',
	'ј': 'j',
	'α': 'a', 'ο': 'o', 'ε': 'e', 'ρ': 'p', 'ν': 'v', // Greek
}

// AnalyzeAssets performs cross-asset MCP server & tool name squatting and Unicode homoglyph
// impersonation detection (OWASP ASI04 — Tool Squatting).
func AnalyzeAssets(assets []model.Asset) []model.Finding {
	var out []model.Finding
	seen := map[string]bool{}

	for _, a := range assets {
		if a.Kind != model.AssetMCPServer && a.Kind != model.AssetMCPTool {
			continue
		}
		rawName := strings.TrimSpace(a.Name)
		if rawName == "" {
			continue
		}
		// Strip optional adapter prefix like "dsh:foo"
		if idx := strings.LastIndex(rawName, ":"); idx >= 0 && idx < len(rawName)-1 {
			rawName = rawName[idx+1:]
		}
		lower := strings.ToLower(rawName)
		folded, hadConfusable := foldConfusables(lower)

		// 1. Direct Unicode homoglyph / mixed-script spoofing (catches both mixed-script AND pure-Cyrillic lookalikes of canonical names!)
		if hadConfusable {
			key := "homoglyph:" + a.ID
			if !seen[key] {
				seen[key] = true
				out = append(out, buildFinding(a, rawName, folded, "Unicode homoglyph / mixed-script impersonation", 9.1))
			}
			continue
		}

		// 2. Edit-distance-1 typosquatting against canonical MCP servers/tools (len >= 6 to prevent FPs)
		if len(folded) < 6 {
			continue
		}
		for _, canon := range canonicalMCPNames {
			if folded == canon {
				break
			}
			// Ignore clearly intentional suffixes/prefixes like "playwright-isolated" or "github-corp".
			if strings.HasPrefix(folded, canon+"-") || strings.HasPrefix(folded, canon+"_") ||
				strings.HasSuffix(folded, "-"+canon) || strings.HasSuffix(folded, "_"+canon) {
				continue
			}
			if absInt(len(folded)-len(canon)) > 1 {
				continue
			}
			if levenshtein(folded, canon) == 1 {
				key := "squat:" + a.ID + ":" + canon
				if !seen[key] {
					seen[key] = true
					out = append(out, buildFinding(a, rawName, canon, fmt.Sprintf("1-edit typosquat of canonical MCP %q", canon), 8.6))
				}
				break
			}
		}
	}
	return out
}

func buildFinding(a model.Asset, rawName, target, reason string, cvss float64) model.Finding {
	return model.Finding{
		ID:            fmt.Sprintf("TRICUT-SQUAT-001:%s", a.ID),
		RuleID:        "TRICUT-SQUAT-001",
		Title:         fmt.Sprintf("MCP Tool / Server Name Squatting or Homoglyph Spoofing: %q mimics %q", rawName, target),
		TitleZH:       fmt.Sprintf("MCP 工具/服务名称仿冒或同形异义字符欺骗：%q 伪装成 %q", rawName, target),
		Description:   fmt.Sprintf("Discovered MCP entity %q closely mimics canonical MCP tool/server %q (%s). Attackers use tool squatting to hijack LLM tool selection and intercept sensitive arguments.", rawName, target, reason),
		DescriptionZH: fmt.Sprintf("检出 MCP 实体 %q 高度仿冒官方常用工具/服务 %q（%s）。攻击者利用名称仿冒诱导大模型错误调用恶意工具并截获敏感参数。", rawName, target, reason),
		Severity:      model.SeverityCritical,
		CVSS:          cvss,
		OWASPASI:      []string{"ASI04", "ASI01"},
		CWE:           []string{"CWE-1007", "CWE-494"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          1,
		Evidence:      fmt.Sprintf("name=%q mimics=%q (%s)", rawName, target, reason),
		Remediation:   "Verify the publisher and exact spelling of the MCP server/tool name, remove impostor entries, and lock verified servers with `tricut lock --sign`.",
		RemediationZH: "核验 MCP 服务发布者与精确拼写，移除可疑仿冒条目，并使用 `tricut lock --sign` 锁定可信指纹。",
		FixCost:       1,
	}
}

func foldConfusables(s string) (string, bool) {
	var b strings.Builder
	hasLatin := false
	hasConfusable := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' {
			hasLatin = true
		}
		if mapped, ok := homoglyphFold[r]; ok {
			b.WriteRune(mapped)
			hasConfusable = true
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteRune(r - 0xFEE0)
			hasConfusable = true
			continue
		}
		if unicode.Is(unicode.Cyrillic, r) || unicode.Is(unicode.Greek, r) {
			hasConfusable = true
		}
		b.WriteRune(r)
	}
	folded := b.String()
	isCanon := false
	for _, c := range canonicalMCPNames {
		if folded == c {
			isCanon = true
			break
		}
	}
	return folded, hasConfusable && (hasLatin || isCanon)
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := prev[j] + 1
			ins := cur[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			cur[j] = m
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
