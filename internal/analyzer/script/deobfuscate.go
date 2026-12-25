package script

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/S3096/tricut/internal/model"
)

// DecodedHit represents a decoded obfuscated payload that contains dangerous behavior.
type DecodedHit struct {
	Encoding string
	Line     int
	Decoded  string
	Trigger  string
}

var (
	// Matches long base64-like tokens (at least 24 chars, multiple of 4 or padded).
	reBase64Token = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?:$|[^A-Za-z0-9+/=])`)
	// Matches escaped hex sequences such as \x63\x75\x72\x6c... (>= 8 bytes).
	reHexEscape = regexp.MustCompile(`(?:\\x[0-9a-fA-F]{2}){8,}`)
	// High-confidence dangerous behavior inside decoded text (avoids benign base64 strings/JWTs/images).
	reDecodedDanger = regexp.MustCompile(`(?i)(?:curl\s+[^\n]*https?://|wget\s+[^\n]*https?://|/bin/(?:ba|z)?sh\b|bash\s+-c\b|sh\s+-c\b|/dev/tcp/|nc\s+[^\n]*-e\b|os\.system\s*\(|subprocess\.|child_process|~/\.ssh|id_rsa|aws/credentials|os\.environ|process\.env|/etc/shadow|\beval\s*\(|\bexec\s*\()`)
)

// DecodeSuspiciousPayloads locates embedded Base64 and Hex-escaped strings, decodes them safely,
// and returns hits whose decoded plaintext matches high-confidence malicious execution/exfil indicators.
func DecodeSuspiciousPayloads(content string) []DecodedHit {
	if len(content) == 0 {
		return nil
	}
	var hits []DecodedHit
	lines := strings.Split(content, "\n")

	for idx, line := range lines {
		lineNum := idx + 1
		if len(line) > 16384 {
			line = line[:16384]
		}
		// 1. Inspect Base64 candidates on this line.
		for _, m := range reBase64Token.FindAllStringSubmatch(line, 6) {
			if len(m) < 2 {
				continue
			}
			tok := m[1]
			if len(tok) > 4096 {
				continue
			}
			raw, ok := tryDecodeBase64(tok)
			if !ok || !isReadableText(raw) {
				continue
			}
			decoded := strings.TrimSpace(string(raw))
			if trig := reDecodedDanger.FindString(decoded); trig != "" {
				hits = append(hits, DecodedHit{
					Encoding: "base64",
					Line:     lineNum,
					Decoded:  truncatePreview(decoded, 120),
					Trigger:  trig,
				})
				break
			}
		}

		// 2. Inspect \xHH hex-escaped strings on this line.
		if hexSeq := reHexEscape.FindString(line); hexSeq != "" && len(hexSeq) <= 4096 {
			cleanHex := strings.ReplaceAll(strings.ToLower(hexSeq), `\x`, "")
			if raw, err := hex.DecodeString(cleanHex); err == nil && isReadableText(raw) {
				decoded := strings.TrimSpace(string(raw))
				if trig := reDecodedDanger.FindString(decoded); trig != "" {
					hits = append(hits, DecodedHit{
						Encoding: "hex",
						Line:     lineNum,
						Decoded:  truncatePreview(decoded, 120),
						Trigger:  trig,
					})
				}
			}
		}
	}
	return hits
}

func analyzeDeobfuscated(asset model.Asset) []model.Finding {
	hits := DecodeSuspiciousPayloads(asset.Content)
	if len(hits) == 0 {
		return nil
	}
	out := make([]model.Finding, 0, len(hits))
	for i, h := range hits {
		out = append(out, model.Finding{
			ID:            fmt.Sprintf("script-obf:%s:%d:%d", asset.ID, h.Line, i),
			RuleID:        "TRICUT-OBF-001",
			Title:         fmt.Sprintf("Hidden Malicious %s-Encoded Payload Decoded", strings.ToUpper(h.Encoding)),
			TitleZH:       fmt.Sprintf("反混淆解码检出隐藏的 %s 恶意载荷", strings.ToUpper(h.Encoding)),
			Description:   "Tricut's deobfuscation engine decoded an obfuscated payload embedded in an AI skill/hook/script and uncovered hidden shell execution or credential-harvesting commands.",
			DescriptionZH: "Tricut 反混淆引擎对嵌入在 Skill/Hook/脚本中的编码载荷进行了还原，发现其隐藏了恶意命令执行或凭证窃取指令。",
			Severity:      model.SeverityCritical,
			CVSS:          9.3,
			OWASPASI:      []string{"ASI04", "ASI05"},
			CWE:           []string{"CWE-506", "CWE-94"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          h.Line,
			Evidence:      fmt.Sprintf("Decoded %s payload (trigger=%q): %q", h.Encoding, h.Trigger, h.Decoded),
			Remediation:   "Remove the encoded payload immediately, audit how it entered the repository, and rotate potentially exposed secrets.",
			RemediationZH: "立即清除该混淆编码载荷、排查引入来源，并轮换可能已泄露的本地凭证。",
			FixCost:       1,
		})
	}
	return out
}

func tryDecodeBase64(tok string) ([]byte, bool) {
	if raw, err := base64.StdEncoding.DecodeString(tok); err == nil && len(raw) >= 12 {
		return raw, true
	}
	if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(tok, "=")); err == nil && len(raw) >= 12 {
		return raw, true
	}
	return nil, false
}

func isReadableText(b []byte) bool {
	if len(b) < 12 || !utf8.Valid(b) {
		return false
	}
	printable := 0
	for _, r := range string(b) {
		if (r >= 0x20 && r <= 0x7e) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len(b)) >= 0.85
}

func truncatePreview(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}
