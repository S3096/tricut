package report

import (
	"fmt"
	"html"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

// RenderBadgeSVG renders a zero-dependency Shields-style SVG security posture badge
// suitable for embedding directly in GitHub READMEs or CI artifacts.
func RenderBadgeSVG(res model.ScanResult, lang i18n.Lang) []byte {
	label := "Tricut Security"
	val := fmt.Sprintf("Grade %s · %d/100 · %d Trifecta", res.Grade, res.Score, len(res.TrifectaPaths))
	if lang == i18n.LangZH {
		label = "Tricut 安全评级"
		val = fmt.Sprintf("%s 级 · %d/100 · %d 攻击链", res.Grade, res.Score, len(res.TrifectaPaths))
	}

	bg := "#d93025" // Google Red (F)
	switch {
	case res.Score >= 85:
		bg = "#188038" // Google Green (A)
	case res.Score >= 70:
		bg = "#1a73e8" // Google Blue (B)
	case res.Score >= 50:
		bg = "#e37400" // Google Amber (C/D)
	}

	leftW := estimateBadgeWidth(label) + 18
	rightW := estimateBadgeWidth(val) + 18
	totalW := leftW + rightW
	leftX := leftW / 2
	rightX := leftW + rightW/2

	svg := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="22" role="img" aria-label="%s: %s">
  <title>%s: %s</title>
  <linearGradient id="s" x2="0" y2="100%%">
    <stop offset="0" stop-color="#fff" stop-opacity=".14"/>
    <stop offset="1" stop-opacity=".14"/>
  </linearGradient>
  <clipPath id="r"><rect width="%d" height="22" rx="5" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="%d" height="22" fill="#202124"/>
    <rect x="%d" width="%d" height="22" fill="%s"/>
    <rect width="%d" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="11">
    <text x="%d" y="15" fill="#010101" fill-opacity=".28" font-weight="600">%s</text>
    <text x="%d" y="14" font-weight="600">%s</text>
    <text x="%d" y="15" fill="#010101" fill-opacity=".28" font-weight="700">%s</text>
    <text x="%d" y="14" font-weight="700">%s</text>
  </g>
</svg>
`, totalW, html.EscapeString(label), html.EscapeString(val),
		html.EscapeString(label), html.EscapeString(val),
		totalW, leftW, leftW, rightW, bg, totalW,
		leftX, html.EscapeString(label), leftX, html.EscapeString(label),
		rightX, html.EscapeString(val), rightX, html.EscapeString(val))
	return []byte(svg)
}

func estimateBadgeWidth(s string) int {
	w := 0
	for _, r := range s {
		if r > 0x2E80 {
			w += 12 // CJK ideograph width
		} else {
			w += 7
		}
	}
	return w
}
