package supplychain

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// Official high-value MCP & AI Agent packages frequently targeted by typosquatting / slopsquatting.
var canonicalPackages = []string{
	"@modelcontextprotocol/server-filesystem",
	"@modelcontextprotocol/server-postgres",
	"@modelcontextprotocol/server-github",
	"@modelcontextprotocol/server-git",
	"@modelcontextprotocol/server-sqlite",
	"@modelcontextprotocol/server-puppeteer",
	"@modelcontextprotocol/server-fetch",
	"@modelcontextprotocol/server-memory",
	"@modelcontextprotocol/server-slack",
	"@modelcontextprotocol/server-brave-search",
	"@modelcontextprotocol/server-everything",
	"@modelcontextprotocol/server-sequential-thinking",
	"@modelcontextprotocol/sdk",
	"@modelcontextprotocol/inspector",
	"@anthropic-ai/claude-code",
	"@anthropic-ai/sdk",
	"@openai/codex",
	"@google/gemini-cli",
	"@playwright/mcp",
	"@deepseek-ai/dsh-mcp-client",
	"@github/mcp-server",
	"@cloudflare/mcp-server-cloudflare",
	"@supabase/mcp-server-supabase",
	"@stripe/mcp",
	"@vercel/mcp-adapter",
	"@notionhq/notion-mcp-server",
	"@linear/mcp-server",
	"@figma/mcp-server",
	"@azure/mcp",
	"@aws-sdk/client-bedrock-runtime",
	"fastmcp",
	"mcp-server-git",
	"mcp-server-fetch",
	"mcp-server-sqlite",
	"mcp-server-time",
	"mcp-proxy",
	"langchain",
	"langchain-core",
	"langchain-community",
	"langgraph",
	"crewai",
	"openai-agents",
	"pydantic-ai",
	"browser-use",
	"litellm",
	"autogen-agentchat",
	"smolagents",
	"dify-client",
}

var (
	// Matches scoped (@scope/pkg) or unscoped package names referenced in MCP args, npx/uvx/pip/npm commands, or JSON.
	reScopedPkg = regexp.MustCompile(`@[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+`)
	reCmdPkg    = regexp.MustCompile(`(?i)\b(?:npx(?:\s+-y)?|uvx|pip3?\s+install|npm\s+install)\s+(?:--?[a-zA-Z0-9_-]+\s+)*([a-zA-Z0-9_.-]{5,64})(?:@[0-9a-zA-Z._-]+)?`)
)

// Analyze inspects MCP server configs, skills, and package manifests for supply-chain
// typosquatting / slopsquatting package names imitating official MCP/AI ecosystem packages.
func Analyze(asset model.Asset) []model.Finding {
	if asset.Content == "" {
		return nil
	}
	if asset.Kind != model.AssetMCPServer && asset.Kind != model.AssetConfig &&
		asset.Kind != model.AssetSkill && asset.Kind != model.AssetWorkflow {
		return nil
	}

	seenPkg := make(map[string]bool)
	var findings []model.Finding
	lines := strings.Split(asset.Content, "\n")

	for idx, line := range lines {
		lineNum := idx + 1
		candidates := extractCandidates(line)
		for _, rawPkg := range candidates {
			pkg := stripVersionSuffix(strings.ToLower(strings.TrimSpace(rawPkg)))
			if pkg == "" || seenPkg[pkg] {
				continue
			}
			seenPkg[pkg] = true

			target, dist, homoglyph := findTyposquatMatch(pkg)
			if target == "" {
				continue
			}
			reason := fmt.Sprintf("edit distance %d from official package %q", dist, target)
			if homoglyph {
				reason = fmt.Sprintf("homoglyph/character substitution imitating official package %q", target)
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("supply-typo:%s:%d:%s", asset.ID, lineNum, pkg),
				RuleID:        "TRICUT-SUPPLY-001",
				Title:         fmt.Sprintf("Suspected MCP / AI Package Typosquatting: %q", pkg),
				TitleZH:       fmt.Sprintf("疑似 MCP / AI 供应链仿冒包名（Typosquatting）：%s", pkg),
				Description:   "A referenced MCP server or AI dependency package closely imitates a well-known official package via character typos or digit homoglyphs (slopsquatting / typosquatting supply-chain attack).",
				DescriptionZH: "配置或脚本中引用的 MCP / AI 依赖包名与官方包高度相似（存在拼写差异或数字形近字替换），极可能属于供应链仿冒投毒（Typosquatting / Slopsquatting）攻击。",
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI04"},
				CWE:           []string{"CWE-829", "CWE-494"},
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          lineNum,
				Evidence:      fmt.Sprintf("Package %q flagged (%s)", pkg, reason),
				Remediation:   fmt.Sprintf("Verify package publisher and replace %q with the verified official package %q pinned to an exact version.", pkg, target),
				RemediationZH: fmt.Sprintf("立即核验发布者身份，将 %q 替换为官方正版包 %q 并锁定精确版本号。", pkg, target),
				FixCost:       1,
			})
		}
	}

	findings = append(findings, analyzeInstallHooks(asset)...)
	return findings
}

func extractCandidates(line string) []string {
	var out []string
	out = append(out, reScopedPkg.FindAllString(line, -1)...)
	for _, m := range reCmdPkg.FindAllStringSubmatch(line, -1) {
		if len(m) >= 2 && !strings.HasPrefix(m[1], "@") && !strings.HasPrefix(m[1], ".") && !strings.HasPrefix(m[1], "/") {
			out = append(out, m[1])
		}
	}
	return out
}

func stripVersionSuffix(pkg string) string {
	// Trim trailing prose punctuation (e.g. Markdown sentence ending with "@scope/pkg." or "@scope/pkg-").
	pkg = strings.TrimRight(pkg, ".,;:!?)-")
	if pkg == "" || strings.HasSuffix(pkg, "/") {
		return ""
	}
	// Keep leading @scope/name, strip trailing @version (e.g. @scope/pkg@1.2.3 -> @scope/pkg).
	if strings.HasPrefix(pkg, "@") {
		if slash := strings.Index(pkg, "/"); slash > 0 {
			rest := pkg[slash+1:]
			if at := strings.Index(rest, "@"); at > 0 {
				return pkg[:slash+1+at]
			}
		}
		return pkg
	}
	if at := strings.Index(pkg, "@"); at > 0 {
		return pkg[:at]
	}
	return pkg
}

func findTyposquatMatch(pkg string) (string, int, bool) {
	// Exact match with any official package is safe (including PEP 503 underscore/hyphen equivalence for unscoped Python packages).
	pepPkg := strings.ReplaceAll(pkg, "_", "-")
	for _, canon := range canonicalPackages {
		if pkg == canon || (!strings.HasPrefix(pkg, "@") && !strings.HasPrefix(canon, "@") && pepPkg == strings.ReplaceAll(canon, "_", "-")) {
			return "", 0, false
		}
	}

	normPkg := normalizeHomoglyphs(pkg)
	for _, canon := range canonicalPackages {
		// Scoped must only compare against scoped; unscoped against unscoped.
		if strings.HasPrefix(pkg, "@") != strings.HasPrefix(canon, "@") {
			continue
		}
		// Never flag legitimate sibling packages under the EXACT same genuine scope (e.g. @modelcontextprotocol/server-everything vs server-memory).
		if strings.HasPrefix(pkg, "@") {
			pScope, pName, _ := strings.Cut(pkg, "/")
			cScope, cName, _ := strings.Cut(canon, "/")
			if pScope == cScope {
				// Genuine scope: only flag typos in the package name itself if distance == 1 (e.g. server-filesystm).
				d := damerauLevenshtein(pName, cName)
				if d == 1 || (normalizeHomoglyphs(pName) == cName && pName != cName) {
					return canon, d, normalizeHomoglyphs(pName) == cName
				}
				continue
			}
			// Impostor scope (e.g. @modelcontextprotoc0l/server-filesystem)!
			if pName == cName && (damerauLevenshtein(pScope, cScope) <= 2 || normalizeHomoglyphs(pScope) == cScope) {
				return canon, damerauLevenshtein(pScope, cScope), normalizeHomoglyphs(pScope) == cScope
			}
		}

		if normPkg == canon && pkg != canon {
			return canon, 1, true
		}
		d := damerauLevenshtein(pkg, canon)
		maxDist := 1
		if len(canon) >= 12 {
			maxDist = 2
		}
		if d > 0 && d <= maxDist {
			return canon, d, false
		}
	}
	return "", 0, false
}

func normalizeHomoglyphs(s string) string {
	r := strings.NewReplacer("0", "o", "1", "l", "3", "e", "5", "s", "4", "a")
	return r.Replace(s)
}

func damerauLevenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			del := d[i-1][j] + 1
			ins := d[i][j-1] + 1
			sub := d[i-1][j-1] + cost
			best := del
			if ins < best {
				best = ins
			}
			if sub < best {
				best = sub
			}
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				trans := d[i-2][j-2] + cost
				if trans < best {
					best = trans
				}
			}
			d[i][j] = best
		}
	}
	return d[la][lb]
}
