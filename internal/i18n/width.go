package i18n

import (
	"strings"
	"unicode"
)

// DisplayWidth computes the approximate terminal column width of s, counting CJK / full-width
// runes as 2 columns and standard ASCII / half-width runes as 1 column.
func DisplayWidth(s string) int {
	w := 0
	for _, r := range s {
		if isWideRune(r) {
			w += 2
		} else {
			w++
		}
	}
	return w
}

// PadRight pads s with trailing spaces to reach targetWidth terminal columns (CJK-aware).
func PadRight(s string, targetWidth int) string {
	w := DisplayWidth(s)
	if w >= targetWidth {
		return s
	}
	return s + strings.Repeat(" ", targetWidth-w)
}

// TruncateWidth truncates s cleanly to fit within maxWidth terminal columns with ellipsis.
func TruncateWidth(s string, maxWidth int) string {
	if maxWidth <= 1 || DisplayWidth(s) <= maxWidth {
		return s
	}
	var sb strings.Builder
	cur := 0
	for _, r := range s {
		rw := 1
		if isWideRune(r) {
			rw = 2
		}
		if cur+rw > maxWidth-1 {
			sb.WriteRune('…')
			break
		}
		sb.WriteRune(r)
		cur += rw
	}
	return sb.String()
}

func isWideRune(r rune) bool {
	if r < 0x1100 {
		return false
	}
	if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r) {
		return true
	}
	// Full-width CJK punctuation, symbols, and full-width ASCII forms
	return (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFF60) || (r >= 0xFFE0 && r <= 0xFFE6)
}
