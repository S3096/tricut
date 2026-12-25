package i18n

import (
	"os"
	"strings"
)

// Lang represents a supported display language ("en" or "zh").
type Lang string

const (
	LangEN Lang = "en"
	LangZH Lang = "zh"
)

// Resolve determines the active language from explicit flag or TRICUT_LANG,
// defaulting to English ("en") unless Chinese is explicitly requested.
func Resolve(flagVal string) Lang {
	v := strings.ToLower(strings.TrimSpace(flagVal))
	if v == "" {
		v = strings.ToLower(strings.TrimSpace(os.Getenv("TRICUT_LANG")))
	}
	if v == "" {
		return LangEN
	}
	if strings.HasPrefix(v, "zh") || v == "cn" || v == "chinese" {
		return LangZH
	}
	return LangEN
}

// Pick returns zh when lang == LangZH and zh is non-empty, otherwise en.
func Pick(lang Lang, en, zh string) string {
	if lang == LangZH && strings.TrimSpace(zh) != "" {
		return zh
	}
	return en
}

// SeverityLabel returns localized severity badge text.
func SeverityLabel(lang Lang, sev string) string {
	if lang != LangZH {
		return strings.ToUpper(sev)
	}
	switch strings.ToLower(sev) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "提示"
	}
}

// OWASPASIMeta holds bilingual labels for OWASP Top 10 for Agentic Applications (ASI01-ASI10).
type OWASPASIMeta struct {
	ID     string `json:"id"`
	NameEN string `json:"name_en"`
	NameZH string `json:"name_zh"`
}

// OWASPASITop10 lists all 10 official OWASP Agentic Security Initiative categories.
var OWASPASITop10 = []OWASPASIMeta{
	{ID: "ASI01", NameEN: "Agent Goal Hijack", NameZH: "智能体目标劫持"},
	{ID: "ASI02", NameEN: "Tool Misuse & Exploitation", NameZH: "工具滥用与越权利用"},
	{ID: "ASI03", NameEN: "Identity & Privilege Abuse", NameZH: "身份与权限滥用"},
	{ID: "ASI04", NameEN: "Agentic Supply Chain Compromise", NameZH: "智能体供应链投毒"},
	{ID: "ASI05", NameEN: "Unexpected Code Execution (RCE)", NameZH: "非预期代码执行 (RCE)"},
	{ID: "ASI06", NameEN: "Memory & Context Poisoning", NameZH: "记忆与上下文投毒"},
	{ID: "ASI07", NameEN: "Insecure Inter-Agent Communication", NameZH: "不安全的跨智能体通信"},
	{ID: "ASI08", NameEN: "Cascading Agent Failures", NameZH: "级联失控与雪崩故障"},
	{ID: "ASI09", NameEN: "Human-Agent Trust Exploitation", NameZH: "人机信任机制利用"},
	{ID: "ASI10", NameEN: "Rogue Agents", NameZH: "失控与越轨智能体"},
}
