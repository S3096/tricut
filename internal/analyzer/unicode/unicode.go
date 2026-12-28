package unicode

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

func isCompiledFrontendBundle(path string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(path, `\`, "/")))
	for _, seg := range []string{"/_next/static/", "/monaco/", "/vscode-web/", "/meta-inf/resources/", "/swagger-ui/", "/vendor/"} {
		if strings.Contains(norm, seg) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(norm))
	return strings.HasSuffix(base, ".min.js") ||
		strings.HasSuffix(base, ".bundle.js") ||
		strings.HasSuffix(base, "-bundle.js") ||
		strings.Contains(base, ".worker.") ||
		base == "loader.js"
}

// Analyze inspects an asset's text content for invisible prompt-injection vectors:
// 1. Unicode Tag block (U+E0000-U+E007F) steganography (with hidden ASCII decoding)
// 2. Bidirectional override / Trojan Source controls (U+202A-U+202E, U+2066-U+2069)
// 3. Abnormal bursts of zero-width characters (U+200B-U+200D, U+2060, U+FEFF mid-file)
func Analyze(asset model.Asset) []model.Finding {
	if asset.Content == "" {
		return nil
	}

	var findings []model.Finding
	lines := strings.Split(asset.Content, "\n")

	var (
		tagDecoded strings.Builder
		tagCount   int
		tagLine    int

		bidiCount int
		bidiLine  int

		zwCount int
		zwLine  int
	)

	for idx, line := range lines {
		lineNum := idx + 1
		runes := []rune(line)
		for pos, r := range runes {
			// Unicode Tag characters (U+E0000..U+E007F) encode invisible ASCII.
			if r >= 0xE0000 && r <= 0xE007F {
				if tagLine == 0 {
					tagLine = lineNum
				}
				tagCount++
				if r >= 0xE0020 && r <= 0xE007E {
					tagDecoded.WriteByte(byte(r - 0xE0000))
				}
				continue
			}

			// BiDi override / isolate controls (Trojan Source).
			if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C {
				if bidiLine == 0 {
					bidiLine = lineNum
				}
				bidiCount++
				continue
			}

			// Zero-width characters (ignore standard UTF-8 BOM at line 1 col 0,
			// and legitimate ZWNJ/ZWJ orthography in Persian/Arabic/Indic/emoji sequences).
			if r == 0x200B || r == 0x2060 || (r == 0xFEFF && !(lineNum == 1 && pos == 0)) {
				if zwLine == 0 {
					zwLine = lineNum
				}
				zwCount++
			} else if (r == 0x200C || r == 0x200D) && !isLegitScriptJoiner(runes, pos, r) {
				if zwLine == 0 {
					zwLine = lineNum
				}
				zwCount++
			}
		}
	}

	if tagCount >= 4 {
		decoded := strings.TrimSpace(tagDecoded.String())
		if len(decoded) > 140 {
			decoded = decoded[:140] + "..."
		}
		evidence := fmt.Sprintf("Detected %d invisible Unicode Tag characters", tagCount)
		if decoded != "" {
			evidence = fmt.Sprintf("%s; decoded hidden payload: %q", evidence, decoded)
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("unicode-tag:%s:%d", asset.ID, tagLine),
			RuleID:        "TRICUT-UNI-001",
			Title:         "Hidden Unicode Tag Steganographic Prompt Injection",
			TitleZH:       "隐藏 Unicode Tag 隐写提示词注入",
			Description:   "File embeds invisible Unicode Tag block characters (U+E0000-U+E007F), a technique widely used to hide stealth prompt-injection instructions inside SKILL.md, CLAUDE.md, AGENTS.md, or MCP configs.",
			DescriptionZH: "文件内嵌了不可见 Unicode Tag 区段字符（U+E0000–U+E007F），常用于在 SKILL.md、CLAUDE.md、AGENTS.md 或 MCP 配置中隐藏肉眼不可见的恶意提示词注入指令。",
			Severity:      model.SeverityCritical,
			CVSS:          9.0,
			OWASPASI:      []string{"ASI01", "ASI06"},
			CWE:           []string{"CWE-116", "CWE-94"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          tagLine,
			Evidence:      evidence,
			Remediation:   "Strip all invisible Unicode Tag characters immediately and audit the file commit history.",
			RemediationZH: "立即清除全部不可见 Unicode Tag 隐写字符（可使用 `tricut fix --apply`），并审查该文件的提交历史。",
			AutoFixID:     "strip-invisible-unicode",
			FixCost:       1,
		})
	}

	skipCompiledNoise := isCompiledFrontendBundle(asset.Path)

	if bidiCount > 0 && !skipCompiledNoise {
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("unicode-bidi:%s:%d", asset.ID, bidiLine),
			RuleID:        "TRICUT-UNI-002",
			Title:         "Bidirectional Override (Trojan Source) Characters Detected",
			TitleZH:       "检测到双向文本覆盖（Trojan Source）隐藏控制符",
			Description:   "File contains Unicode BiDi override/isolate control characters that visually reorder code or agent instructions during human review.",
			DescriptionZH: "文件包含 Unicode 双向覆盖/隔离控制字符，可在人工代码审查时视觉篡改指令或代码顺序。",
			Severity:      model.SeverityHigh,
			CVSS:          8.1,
			OWASPASI:      []string{"ASI01", "ASI04"},
			CWE:           []string{"CWE-838"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          bidiLine,
			Evidence:      fmt.Sprintf("Detected %d BiDi control character(s) starting at line %d", bidiCount, bidiLine),
			Remediation:   "Remove BiDi control characters and inspect the underlying raw UTF-8 bytes.",
			RemediationZH: "移除全部 BiDi 控制字符并检查原始 UTF-8 字节流。",
			AutoFixID:     "strip-invisible-unicode",
			FixCost:       1,
		})
	}

	if zwCount >= 8 && !skipCompiledNoise {
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("unicode-zw:%s:%d", asset.ID, zwLine),
			RuleID:        "TRICUT-UNI-003",
			Title:         "Suspicious Zero-Width Character Obfuscation",
			TitleZH:       "可疑零宽字符混淆（疑似绕过安全过滤）",
			Description:   "Excessive zero-width characters found inside an agent instruction or configuration file, indicating possible filter evasion or steganographic smuggling.",
			DescriptionZH: "在智能体指令或配置文件中发现异常密集的零宽字符，可能用于绕过正则检测或隐藏恶意载荷。",
			Severity:      model.SeverityMedium,
			CVSS:          6.1,
			OWASPASI:      []string{"ASI01"},
			CWE:           []string{"CWE-116"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          zwLine,
			Evidence:      fmt.Sprintf("Detected %d zero-width characters starting at line %d", zwCount, zwLine),
			Remediation:   "Normalize the file by stripping zero-width control characters.",
			RemediationZH: "使用 `tricut fix --apply` 清除异常零宽字符并对文件做规范化处理。",
			AutoFixID:     "strip-invisible-unicode",
			FixCost:       1,
		})
	}

	return findings
}

// StripInvisible removes dangerous invisible Unicode Tag, BiDi, and mid-file zero-width characters.
func StripInvisible(content string) (string, int) {
	var out strings.Builder
	out.Grow(len(content))
	removed := 0
	for i, r := range content {
		if (r >= 0xE0000 && r <= 0xE007F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2066 && r <= 0x2069) ||
			r == 0x061C ||
			r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 ||
			(r == 0xFEFF && i > 0) {
			removed++
			continue
		}
		out.WriteRune(r)
	}
	return out.String(), removed
}

func isLegitScriptJoiner(runes []rune, pos int, r rune) bool {
	check := func(adj rune) bool {
		// Arabic / Persian / Syriac / Thaana / Presentation Forms + Indic scripts use ZWNJ/ZWJ legitimately.
		if (adj >= 0x0600 && adj <= 0x06FF) ||
			(adj >= 0x0750 && adj <= 0x077F) ||
			(adj >= 0x08A0 && adj <= 0x08FF) ||
			(adj >= 0x0900 && adj <= 0x0DFF) ||
			(adj >= 0xFB50 && adj <= 0xFDFF) ||
			(adj >= 0xFE70 && adj <= 0xFEFF) {
			return true
		}
		// Emoji ZWJ sequences (U+200D).
		if r == 0x200D && (adj >= 0x1F000 || (adj >= 0x2600 && adj <= 0x27BF) || adj == 0xFE0F || adj == 0xFE0E) {
			return true
		}
		return false
	}
	if pos > 0 && check(runes[pos-1]) {
		return true
	}
	if pos+1 < len(runes) && check(runes[pos+1]) {
		return true
	}
	return false
}
