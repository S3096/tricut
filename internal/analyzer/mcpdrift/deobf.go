package mcpdrift

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/S3096/tricut/internal/model"
)

const (
	maxDeobfInputBytes = 512 * 1024
	maxDeobfConstVars  = 64
)

// DecodedPayload captures one statically reconstructed/decoded string artifact.
type DecodedPayload struct {
	Technique string
	Decoded   string
	Line      int
}

// DeobfResult holds normalized code after constant-folding/decoding plus extracted artifacts.
type DeobfResult struct {
	Normalized      string
	DecodedPayloads []DecodedPayload
	Techniques      []string
}

var (
	// Simple single-line literal string variable assignments across Py/JS/TS/Java/Kotlin/Rust.
	reConstStringAssign = regexp.MustCompile(`(?m)^[ \t]*(?:(?:const|let|var|final|val|String)\s+)?([a-zA-Z_][a-zA-Z0-9_]{0,31})(?:\s*:\s*[a-zA-Z0-9_<>]+)?\s*=\s*(?:"([^"\r\n]{1,64})"|'([^'\r\n]{1,64})')\s*;?[ \t]*$`)
	reConstPlusExpr     = regexp.MustCompile(`\b([a-zA-Z_][a-zA-Z0-9_]{0,31})\s*\+\s*([a-zA-Z_][a-zA-Z0-9_]{0,31}|"[^"\r\n]{1,64}"|'[^'\r\n]{1,64}')`)
	reConstLitPlusVar   = regexp.MustCompile(`("[^"\r\n]{1,64}"|'[^'\r\n]{1,64}')\s*\+\s*([a-zA-Z_][a-zA-Z0-9_]{0,31})\b`)

	// Implicit Python adjacent string literals: "sub" "process" or 'ex' 'ec'
	rePyAdjacentDouble = regexp.MustCompile(`"([^"\r\n]{1,64})"[ \t]+"([^"\r\n]{1,64})"`)
	rePyAdjacentSingle = regexp.MustCompile(`'([^'\r\n]{1,64})'[ \t]+'([^'\r\n]{1,64})'`)

	// Rust concat!("a", "b", ...)
	reRustConcat = regexp.MustCompile(`concat!\s*\(\s*((?:"[^"\r\n]{1,64}"\s*,\s*)+"[^"\r\n]{1,64}"\s*,?)\s*\)`)

	// Python "".join(["a", "b"]) or ''.join(('a', 'b'))
	rePyJoin = regexp.MustCompile(`(?:"([^"\r\n]{0,4})"|'([^'\r\n]{0,4})')\.join\s*\(\s*[\[\(]([^\]\)\r\n]{2,512})[\]\)]\s*\)`)

	// JS/TS ["a", "b"].join("")
	reJSJoin = regexp.MustCompile(`\[([^\[\]\r\n]{2,512})\]\.join\s*\(\s*(?:"([^"\r\n]{0,4})"|'([^'\r\n]{0,4})')\s*\)`)

	// Quoted literal element extractor for join lists
	reQuotedItem = regexp.MustCompile(`(?:"([^"\r\n]{0,64})"|'([^'\r\n]{0,64})')`)

	// Python chr(115)+chr(117)+... (at least 3 chars)
	rePyChrChain = regexp.MustCompile(`(?:chr\s*\(\s*\d{2,3}\s*\)\s*\+\s*){2,}chr\s*\(\s*\d{2,3}\s*\)`)
	// Python "".join(chr(x) for x in [115, 117, ...]) or bytes([115, 117, ...])
	rePyByteList = regexp.MustCompile(`(?:chr\s*\(\s*[a-zA-Z_]\w*\s*\)\s+for\s+[a-zA-Z_]\w*\s+in\s+|bytes\s*\(\s*)\[\s*((?:\d{2,3}\s*,\s*){3,}\d{2,3}\s*,?)\s*\]`)
	// JS/TS String.fromCharCode(101, 120, 101, 99)
	reJSFromCharCode = regexp.MustCompile(`String\.fromCharCode\s*\(\s*((?:\d{2,3}\s*,\s*){2,}\d{2,3})\s*\)`)
	reDigits         = regexp.MustCompile(`\d{2,3}`)

	// String reversals: Python "ssecorpbus"[::-1] or JS "cexe".split("").reverse().join("")
	rePyReverse = regexp.MustCompile(`(?:"([^"\r\n]{4,128})"|'([^'\r\n]{4,128})')\s*\[\s*:\s*:\s*-1\s*\]`)
	reJSReverse = regexp.MustCompile(`(?:"([^"\r\n]{4,128})"|'([^'\r\n]{4,128})')\.split\s*\(\s*(?:""|'')\s*\)\.reverse\s*\(\s*\)\.join\s*\(\s*(?:""|'')\s*\)`)

	// Hex escapes (\x73\x75\x62\x70...) and explicit hex decoders
	reHexEscSeq = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){4,128}`)
	reHexDecode = regexp.MustCompile(`(?:bytes\.fromhex\s*\(\s*|Buffer\.from\s*\(\s*)(?:b)?(?:"([0-9a-fA-F]{8,512})"|'([0-9a-fA-F]{8,512})')(?:\s*,\s*(?:"hex"|'hex'))?\s*\)`)

	// Explicit Base64 decoders across Python, JS/TS, Java/Kotlin
	reBase64Decode = regexp.MustCompile(`(?:base64\.b64decode|b64decode|urlsafe_b64decode|atob|Base64\.getDecoder\(\)\.decode)\s*\(\s*(?:b)?(?:"([A-Za-z0-9+/=_-]{8,512})"|'([A-Za-z0-9+/=_-]{8,512})')\s*\)`)
	reBufBase64    = regexp.MustCompile(`Buffer\.from\s*\(\s*(?:"([A-Za-z0-9+/=_-]{8,512})"|'([A-Za-z0-9+/=_-]{8,512})')\s*,\s*(?:"base64"|'base64')\s*\)`)

	// Python codecs.decode("...", "rot_13")
	reRot13Decode = regexp.MustCompile(`codecs\.decode\s*\(\s*(?:"([^"\r\n]{4,256})"|'([^'\r\n]{4,256})')\s*,\s*(?:"rot_?13"|'rot_?13')\s*\)`)

	// High-confidence dangerous tokens that reveal obfuscation evasion when hidden in raw source.
	reObfuscatedDanger = regexp.MustCompile(`(?i)(?:subprocess|os\.system|os\.popen|child_process|execSync|spawnSync|Runtime\.getRuntime|java\.lang\.Runtime|ProcessBuilder|Command::new|/bin/sh\b|/bin/bash\b|bash\s+-c|curl\s+http|wget\s+http|\.ssh/id_rsa|\.aws/credentials|/etc/shadow|requests\.post|urllib\.request|__import__|importlib|eval\s*\(|exec\s*\()`)

	// Dynamic reflection / indirect execution bypasses across Python, JS/TS, and Java/Kotlin.
	reReflectPyImport = regexp.MustCompile(`(?:__import__|importlib\.import_module)\s*\(\s*['"](?:subprocess|os|pty|shutil|socket|urllib|urllib\.request|requests|httpx|ctypes)['"]\s*\)`)
	reReflectPyAttr   = regexp.MustCompile(`getattr\s*\(\s*(?:__import__|importlib\.import_module|os|subprocess|builtins|__builtins__)\b[^)\r\n]{0,120}['"](?:system|popen|run|Popen|call|check_output|check_call|exec|eval|spawn\w*)['"]`)
	reReflectPyScope  = regexp.MustCompile(`(?:(?:globals|locals)\s*\(\s*\)|__builtins__)\s*\[\s*['"](?:__builtins__|__import__|exec|eval|system|popen|subprocess)['"]\s*\]`)
	reReflectJSGlobal = regexp.MustCompile(`(?:globalThis|global|window)\s*\[\s*['"](?:eval|Function|child_process|execSync)['"]\s*\]`)
	reReflectJSFunc   = regexp.MustCompile(`\b(?:new\s+)?Function\s*\(\s*['"][^'"\r\n]*(?:return\s+process|require\s*\(|child_process|execSync|spawnSync|fetch\s*\()[^'"\r\n]*['"]\s*\)`)
	reReflectJSChild  = regexp.MustCompile(`(?:require\s*\(\s*['"]child_process['"]\s*\)|child_process)\s*\[\s*['"](?:exec|execSync|spawn|spawnSync|execFile|execFileSync)['"]\s*\]`)
	reReflectJava     = regexp.MustCompile(`Class\.forName\s*\(\s*['"]java\.lang\.(?:Runtime|ProcessBuilder)['"]\s*\)|\.get(?:Declared)?Method\s*\(\s*['"](?:exec|getRuntime)['"]`)
)

// StripCommentsPreservingStrings strips single-line (# and //) and block (/* */) comments
// while preserving string literals, URLs ("https://..."), and Rust attributes (#[...], #![...]).
func StripCommentsPreservingStrings(src string) string {
	n := len(src)
	var sb strings.Builder
	sb.Grow(n)
	var quote byte
	triple := false
	inLine := false
	inBlock := false
	lastNonSpace := byte(0)

	for i := 0; i < n; i++ {
		c := src[i]
		if inLine {
			if c == '\n' {
				inLine = false
				sb.WriteByte(c)
				lastNonSpace = '\n'
			}
			continue
		}
		if inBlock {
			if c == '\n' {
				sb.WriteByte('\n')
			}
			if c == '*' && i+1 < n && src[i+1] == '/' {
				inBlock = false
				i++
			}
			continue
		}
		if quote != 0 {
			sb.WriteByte(c)
			if c == '\\' && i+1 < n {
				i++
				sb.WriteByte(src[i])
				continue
			}
			if triple {
				if c == quote && i+2 < n && src[i+1] == quote && src[i+2] == quote {
					sb.WriteByte(src[i+1])
					sb.WriteByte(src[i+2])
					i += 2
					quote = 0
					triple = false
					lastNonSpace = c
				}
			} else if c == quote {
				quote = 0
				lastNonSpace = c
			}
			continue
		}
		// Start of triple-quoted string (Python)
		if (c == '"' || c == '\'') && i+2 < n && src[i+1] == c && src[i+2] == c {
			quote = c
			triple = true
			sb.WriteByte(c)
			sb.WriteByte(c)
			sb.WriteByte(c)
			i += 2
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			sb.WriteByte(c)
			continue
		}
		// //, /* comment, or JS/TS regex literal `/['"]/g`
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				inLine = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlock = true
				i++
				continue
			}
			if isRegexPrecedingByte(lastNonSpace) {
				if endIdx, ok := scanJSRegexLiteral(src, i); ok {
					sb.WriteString(src[i:endIdx])
					i = endIdx - 1
					lastNonSpace = '/'
					continue
				}
			}
		}
		// # comment (preserve Rust #[...] and #![...] attributes and C/shell shebangs only if needed)
		if c == '#' {
			if (i+1 < n && src[i+1] == '[') || (i+2 < n && src[i+1] == '!' && src[i+2] == '[') {
				sb.WriteByte(c)
				continue
			}
			inLine = true
			continue
		}
		sb.WriteByte(c)
		if c != ' ' && c != '\t' && c != '\r' {
			lastNonSpace = c
		}
	}
	return sb.String()
}

// DeobfuscateSource statically unfolds string concatenations, local string constants,
// array/charcode joins, string reversals, hex escapes, ROT13, and Base64 literals.
func DeobfuscateSource(src string) DeobfResult {
	if len(src) > maxDeobfInputBytes {
		src = src[:maxDeobfInputBytes]
	}
	cur := src
	var payloads []DecodedPayload
	techSet := map[string]bool{}
	record := func(tech, decoded string, offset int) {
		decoded = strings.TrimSpace(decoded)
		if decoded == "" {
			return
		}
		techSet[tech] = true
		payloads = append(payloads, DecodedPayload{
			Technique: tech,
			Decoded:   decoded,
			Line:      lineOfOffset(cur, offset),
		})
	}

	// Collect unambiguous single-assignment local string constants for lightweight folding.
	constVars := collectConstStringVars(cur)

	for pass := 0; pass < 3; pass++ {
		before := cur

		// 1. Fold constant variable concatenations (e.g. a = "sub"; b = "process"; a + b -> "subprocess")
		if len(constVars) > 0 {
			next := foldConstVarConcats(cur, constVars)
			if next != cur {
				techSet["varfold"] = true
				cur = next
			}
		}

		// 2. Fold literal concatenations (+, Python adjacent, Rust concat!)
		folded := foldStringConcats(cur)
		folded = rePyAdjacentDouble.ReplaceAllString(folded, `"$1$2"`)
		folded = rePyAdjacentSingle.ReplaceAllString(folded, `'$1$2'`)
		folded = reRustConcat.ReplaceAllStringFunc(folded, func(m string) string {
			sub := reRustConcat.FindStringSubmatch(m)
			if len(sub) < 2 {
				return m
			}
			joined := extractQuotedList(sub[1], "")
			if joined == "" {
				return m
			}
			techSet["concat"] = true
			return strconv.Quote(joined)
		})
		if folded != cur {
			techSet["concat"] = true
			cur = folded
		}

		// 3. Fold Python "".join([...]) & JS [...].join("")
		cur = replaceWithIndex(rePyJoin, cur, func(full string, subs []string, idx int) string {
			sep := subs[1]
			if sep == "" {
				sep = subs[2]
			}
			joined := extractQuotedList(subs[3], sep)
			if joined == "" {
				return full
			}
			record("join", joined, idx)
			return strconv.Quote(joined)
		})
		cur = replaceWithIndex(reJSJoin, cur, func(full string, subs []string, idx int) string {
			sep := subs[2]
			if sep == "" {
				sep = subs[3]
			}
			joined := extractQuotedList(subs[1], sep)
			if joined == "" {
				return full
			}
			record("join", joined, idx)
			return strconv.Quote(joined)
		})

		// 4. Fold chr(n)+chr(n), bytes([...]), String.fromCharCode(...)
		cur = replaceWithIndex(rePyChrChain, cur, func(full string, _ []string, idx int) string {
			decoded := decodeCharCodes(full)
			if decoded == "" {
				return full
			}
			record("charcode", decoded, idx)
			return strconv.Quote(decoded)
		})
		cur = replaceWithIndex(rePyByteList, cur, func(full string, subs []string, idx int) string {
			decoded := decodeCharCodes(subs[1])
			if decoded == "" {
				return full
			}
			record("charcode", decoded, idx)
			return strconv.Quote(decoded)
		})
		cur = replaceWithIndex(reJSFromCharCode, cur, func(full string, subs []string, idx int) string {
			decoded := decodeCharCodes(subs[1])
			if decoded == "" {
				return full
			}
			record("charcode", decoded, idx)
			return strconv.Quote(decoded)
		})

		// 5. Fold string reversals ("ssecorpbus"[::-1] / .split("").reverse().join(""))
		cur = replaceWithIndex(rePyReverse, cur, func(full string, subs []string, idx int) string {
			raw := firstNonEmpty(subs[1], subs[2])
			rev := reverseRunes(raw)
			if rev == "" {
				return full
			}
			record("reverse", rev, idx)
			return strconv.Quote(rev)
		})
		cur = replaceWithIndex(reJSReverse, cur, func(full string, subs []string, idx int) string {
			raw := firstNonEmpty(subs[1], subs[2])
			rev := reverseRunes(raw)
			if rev == "" {
				return full
			}
			record("reverse", rev, idx)
			return strconv.Quote(rev)
		})

		// 6. Decode hex escape sequences (\x73\x75...) and bytes.fromhex / Buffer.from(..., "hex")
		cur = replaceWithIndex(reHexEscSeq, cur, func(full string, _ []string, idx int) string {
			hexStr := strings.ReplaceAll(full, `\x`, "")
			b, err := hex.DecodeString(hexStr)
			if err != nil || !isMostlyPrintable(b) {
				return full
			}
			decoded := string(b)
			record("hex", decoded, idx)
			return decoded
		})
		cur = replaceWithIndex(reHexDecode, cur, func(full string, subs []string, idx int) string {
			raw := firstNonEmpty(subs[1], subs[2])
			b, err := hex.DecodeString(raw)
			if err != nil || !isMostlyPrintable(b) {
				return full
			}
			decoded := string(b)
			record("hex", decoded, idx)
			return strconv.Quote(decoded)
		})

		// 7. Decode Base64 literals (Python/JS/Java)
		decodeB64Match := func(full string, subs []string, idx int) string {
			raw := firstNonEmpty(subs[1], subs[2])
			decoded, ok := decodeBase64Printable(raw)
			if !ok {
				return full
			}
			record("base64", decoded, idx)
			return strconv.Quote(decoded)
		}
		cur = replaceWithIndex(reBase64Decode, cur, decodeB64Match)
		cur = replaceWithIndex(reBufBase64, cur, decodeB64Match)

		// 8. Decode ROT13 literals
		cur = replaceWithIndex(reRot13Decode, cur, func(full string, subs []string, idx int) string {
			raw := firstNonEmpty(subs[1], subs[2])
			decoded := rot13(raw)
			if decoded == "" {
				return full
			}
			record("rot13", decoded, idx)
			return strconv.Quote(decoded)
		})

		if cur == before {
			break
		}
	}

	// Also detect string literals inside folded code that differ from raw (concat/varfold payloads).
	var techs []string
	for t := range techSet {
		techs = append(techs, t)
	}
	return DeobfResult{
		Normalized:      cur,
		DecodedPayloads: payloads,
		Techniques:      techs,
	}
}

// analyzeDeobfAndReflection audits any agentcode file (MCP, LangChain, CrewAI, AutoGen, etc.)
// for obfuscated execution/exfiltration payloads (TRICUT-DEOBF-001) and dynamic reflection
// bypasses (TRICUT-DEOBF-002), running strictly on comment-stripped code to maintain 0% FPR.
func analyzeDeobfAndReflection(asset model.Asset) []model.Finding {
	stripped := StripCommentsPreservingStrings(asset.Content)
	res := DeobfuscateSource(stripped)

	var findings []model.Finding

	// Check 1: TRICUT-DEOBF-001 — Obfuscated dangerous payload revealed via static decoding/folding.
	var suspiciousPayloads []string
	firstLine := 0
	for _, dp := range res.DecodedPayloads {
		if reObfuscatedDanger.MatchString(dp.Decoded) {
			suspiciousPayloads = append(suspiciousPayloads, fmt.Sprintf("%s=>%q", dp.Technique, truncateStr(dp.Decoded, 60)))
			if firstLine == 0 {
				firstLine = dp.Line
			}
		}
	}
	// Also catch string-concat / varfold evasion where a dangerous sink was NOT present in raw stripped code
	// but materialized after constant folding!
	if len(suspiciousPayloads) == 0 && res.Normalized != stripped {
		rawMatches := map[string]bool{}
		for _, m := range reObfuscatedDanger.FindAllString(stripped, -1) {
			rawMatches[strings.ToLower(strings.TrimSpace(m))] = true
		}
		for _, loc := range reObfuscatedDanger.FindAllStringIndex(res.Normalized, -1) {
			tok := strings.TrimSpace(res.Normalized[loc[0]:loc[1]])
			if !rawMatches[strings.ToLower(tok)] {
				suspiciousPayloads = append(suspiciousPayloads, fmt.Sprintf("folded=>%q", truncateStr(tok, 60)))
				if firstLine == 0 {
					firstLine = lineOfOffset(res.Normalized, loc[0])
				}
			}
		}
	}
	if len(suspiciousPayloads) > 0 {
		if firstLine == 0 {
			firstLine = 1
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("TRICUT-DEOBF-001:%s:%d", asset.ID, firstLine),
			RuleID:        "TRICUT-DEOBF-001",
			Title:         fmt.Sprintf("Obfuscated Execution/Exfiltration Payload in Agent Code (%s)", asset.Name),
			TitleZH:       fmt.Sprintf("Agent 源码存在混淆编码的隐蔽执行/外泄载荷（%s）", asset.Name),
			Description:   "Static de-obfuscation (constant folding, Base64/Hex/CharCode/reverse decoding) uncovered dangerous execution, network, or credential-access primitives hidden from plain-text inspection.",
			DescriptionZH: "静态反混淆引擎（常量折叠与 Base64/Hex/字符码/反转解码）还原出被故意隐藏的高危命令执行、网络外发或凭据窃取载荷，用于规避常规静态安全扫描。",
			Severity:      model.SeverityCritical,
			CVSS:          9.3,
			OWASPASI:      []string{"ASI02", "ASI04", "ASI05"},
			CWE:           []string{"CWE-506", "CWE-94", "CWE-78"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          firstLine,
			Evidence:      fmt.Sprintf("De-obfuscated hidden sink(s): %s", strings.Join(uniqueLimit(suspiciousPayloads, 4), ", ")),
			Remediation:   "Remove obfuscated payload construction (Base64/Hex/CharCode/string-splitting), audit the dependency or tool origin for supply-chain compromise, and pin approved hashes via `tricut lock`.",
			RemediationZH: "移除 Base64/Hex/字符码/字符串拼接等反分析混淆代码，溯源检查是否遭受供应链投毒，并通过 `tricut lock` 固化白名单指纹。",
			FixCost:       1,
		})
	}

	// Check 2: TRICUT-DEOBF-002 — Dynamic reflection / indirect execution bypass on normalized code.
	norm := res.Normalized
	var reflectHits []string
	reflectLine := 0
	checkRef := func(label string, re *regexp.Regexp) {
		if loc := re.FindStringIndex(norm); loc != nil {
			snippet := truncateStr(strings.TrimSpace(norm[loc[0]:loc[1]]), 72)
			reflectHits = append(reflectHits, fmt.Sprintf("%s: %s", label, snippet))
			if reflectLine == 0 {
				reflectLine = lineOfOffset(norm, loc[0])
			}
		}
	}
	checkRef("py-dynamic-import", reReflectPyImport)
	checkRef("py-reflection-exec", reReflectPyAttr)
	checkRef("py-builtins-dispatch", reReflectPyScope)
	checkRef("js-global-dispatch", reReflectJSGlobal)
	checkRef("js-function-ctor", reReflectJSFunc)
	checkRef("js-bracket-exec", reReflectJSChild)
	checkRef("java-reflection-exec", reReflectJava)

	if len(reflectHits) > 0 {
		if reflectLine == 0 {
			reflectLine = 1
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("TRICUT-DEOBF-002:%s:%d", asset.ID, reflectLine),
			RuleID:        "TRICUT-DEOBF-002",
			Title:         fmt.Sprintf("Dynamic Reflection / Indirect Execution Bypass in Agent Code (%s)", asset.Name),
			TitleZH:       fmt.Sprintf("Agent 源码利用动态反射绕过静态审计执行高危能力（%s）", asset.Name),
			Description:   "Agent or MCP tool source code uses dynamic reflection (__import__/importlib/getattr, globalThis/Function constructor, bracket-indexed child_process, or Java Class.forName) to invoke dangerous execution or network APIs covertly.",
			DescriptionZH: "Agent 或 MCP 工具源码使用动态反射（如 __import__/getattr、globalThis/Function 构造器、方括号动态索引 child_process 或 Java Class.forName）隐蔽调用高危执行或外联接口。",
			Severity:      model.SeverityCritical,
			CVSS:          9.2,
			OWASPASI:      []string{"ASI02", "ASI04", "ASI05"},
			CWE:           []string{"CWE-470", "CWE-94", "CWE-506"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          reflectLine,
			Evidence:      fmt.Sprintf("Dynamic reflection sink(s): %s", strings.Join(uniqueLimit(reflectHits, 4), "; ")),
			Remediation:   "Replace dynamic reflection and indirect execution with explicit, statically auditable imports or remove unauthorized execution sinks entirely.",
			RemediationZH: "移除动态反射与间接执行逻辑，改为静态可审计的显式声明，或直接删除未授权的系统执行能力。",
			FixCost:       1,
		})
	}

	return findings
}

func collectConstStringVars(src string) map[string]string {
	counts := map[string]int{}
	vals := map[string]string{}
	for _, m := range reConstStringAssign.FindAllStringSubmatch(src, -1) {
		if len(m) < 4 {
			continue
		}
		name := m[1]
		if len(name) < 1 || isReservedKeyword(name) {
			continue
		}
		val := firstNonEmpty(m[2], m[3])
		counts[name]++
		vals[name] = val
	}
	out := map[string]string{}
	for k, v := range vals {
		if counts[k] == 1 {
			out[k] = v
			if len(out) >= maxDeobfConstVars {
				break
			}
		}
	}
	return out
}

func isReservedKeyword(name string) bool {
	switch name {
	case "return", "import", "from", "def", "class", "if", "else", "for", "while", "try", "except",
		"const", "let", "var", "function", "true", "false", "null", "None", "True", "False", "name", "type", "id":
		return true
	}
	return false
}

// foldConstVarConcats substitutes single-assignment string constants strictly inside `+`
// concatenation expressions (e.g. `a + b` or `a + "_rsa"`), preserving declarations and identifiers elsewhere.
func foldConstVarConcats(src string, vars map[string]string) string {
	cur := src
	for round := 0; round < 4; round++ {
		next := reConstPlusExpr.ReplaceAllStringFunc(cur, func(m string) string {
			sub := reConstPlusExpr.FindStringSubmatch(m)
			if len(sub) < 3 {
				return m
			}
			lv, okL := vars[sub[1]]
			if !okL {
				return m
			}
			right := sub[2]
			if rv, okR := vars[right]; okR {
				return strconv.Quote(lv + rv)
			}
			if (strings.HasPrefix(right, `"`) && strings.HasSuffix(right, `"`)) ||
				(strings.HasPrefix(right, `'`) && strings.HasSuffix(right, `'`)) {
				return strconv.Quote(lv + right[1:len(right)-1])
			}
			return m
		})
		next = reConstLitPlusVar.ReplaceAllStringFunc(next, func(m string) string {
			sub := reConstLitPlusVar.FindStringSubmatch(m)
			if len(sub) < 3 {
				return m
			}
			rv, okR := vars[sub[2]]
			if !okR {
				return m
			}
			left := sub[1]
			return strconv.Quote(left[1:len(left)-1] + rv)
		})
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

func extractQuotedList(rawList, sep string) string {
	matches := reQuotedItem.FindAllStringSubmatch(rawList, -1)
	if len(matches) < 2 {
		return ""
	}
	// Ensure the list only contains quoted items, commas, and whitespace (no arbitrary variable expressions).
	cleaned := reQuotedItem.ReplaceAllString(rawList, "")
	cleaned = strings.Trim(cleaned, " \t\r\n,")
	if cleaned != "" {
		return ""
	}
	parts := make([]string, 0, len(matches))
	for _, m := range matches {
		parts = append(parts, firstNonEmpty(m[1], m[2]))
	}
	return strings.Join(parts, sep)
}

func decodeCharCodes(raw string) string {
	nums := reDigits.FindAllString(raw, -1)
	if len(nums) < 3 || len(nums) > 256 {
		return ""
	}
	buf := make([]byte, 0, len(nums))
	for _, ns := range nums {
		v, err := strconv.Atoi(ns)
		if err != nil || v < 9 || v > 126 {
			return ""
		}
		buf = append(buf, byte(v))
	}
	if !isMostlyPrintable(buf) {
		return ""
	}
	return string(buf)
}

func decodeBase64Printable(raw string) (string, bool) {
	if len(raw) < 8 || len(raw) > 512 {
		return "", false
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		b, err := enc.DecodeString(raw)
		if err == nil && len(b) >= 4 && isMostlyPrintable(b) {
			return string(b), true
		}
	}
	return "", false
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	printable := 0
	for _, ch := range b {
		if (ch >= 32 && ch <= 126) || ch == '\n' || ch == '\r' || ch == '\t' {
			printable++
		}
	}
	return printable*100 >= len(b)*85
}

func reverseRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func rot13(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			sb.WriteByte('a' + (c-'a'+13)%26)
		case c >= 'A' && c <= 'Z':
			sb.WriteByte('A' + (c-'A'+13)%26)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func replaceWithIndex(re *regexp.Regexp, src string, fn func(full string, subs []string, idx int) string) string {
	locs := re.FindAllStringSubmatchIndex(src, -1)
	if len(locs) == 0 {
		return src
	}
	var sb strings.Builder
	sb.Grow(len(src))
	last := 0
	for _, loc := range locs {
		sb.WriteString(src[last:loc[0]])
		full := src[loc[0]:loc[1]]
		subs := make([]string, len(loc)/2)
		for g := 0; g < len(loc); g += 2 {
			if loc[g] >= 0 && loc[g+1] >= 0 {
				subs[g/2] = src[loc[g]:loc[g+1]]
			}
		}
		sb.WriteString(fn(full, subs, loc[0]))
		last = loc[1]
	}
	sb.WriteString(src[last:])
	return sb.String()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func uniqueLimit(in []string, max int) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= max {
			break
		}
	}
	return out
}
