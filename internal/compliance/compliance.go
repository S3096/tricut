package compliance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
)

// EvidenceItem attaches a machine-verifiable audit artifact (finding location + SHA-256 digest,
// Lethal Trifecta attack chain, or positive asset manifest verification) to a compliance control.
type EvidenceItem struct {
	Kind      string `json:"kind"` // "finding" | "trifecta_chain" | "asset_verified"
	RuleID    string `json:"rule_id,omitempty"`
	FilePath  string `json:"file_path,omitempty"`
	Line      int    `json:"line,omitempty"`
	Severity  string `json:"severity,omitempty"`
	AssetHash string `json:"asset_hash,omitempty"`
	Detail    string `json:"detail"`
}

// ControlResult captures compliance status and verifiable evidence for one control mapped from OWASP Agentic findings.
type ControlResult struct {
	ID         string         `json:"id"`
	Title      string         `json:"title"`
	TitleZH    string         `json:"title_zh"`
	MappedASI  []string       `json:"mapped_asi"`
	Status     string         `json:"status"` // "PASS" | "FAIL"
	Violations int            `json:"violations"`
	RuleIDs    []string       `json:"rule_ids,omitempty"`
	Evidence   []EvidenceItem `json:"evidence,omitempty"`
}

// FrameworkReport summarizes compliance readiness across a single security/governance framework.
type FrameworkReport struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	NameZH   string          `json:"name_zh"`
	Passed   int             `json:"passed"`
	Total    int             `json:"total"`
	ScorePct int             `json:"score_pct"`
	Controls []ControlResult `json:"controls"`
}

// Report aggregates evidence-backed compliance evaluations across all 7 enterprise governance frameworks.
type Report struct {
	EvaluatedAt       time.Time         `json:"evaluated_at"`
	ScanScore         int               `json:"scan_score"`
	ScanGrade         string            `json:"scan_grade"`
	AuditedAssets     int               `json:"audited_assets"`
	TrifectaChains    int               `json:"trifecta_chains"`
	AttestationDigest string            `json:"attestation_digest"`
	Frameworks        []FrameworkReport `json:"frameworks"`
}

type controlSpec struct {
	id, title, titleZH string
	asi                []string
	requireZeroChains  bool
}

type frameworkSpec struct {
	id, name, nameZH string
	controls         []controlSpec
}

var allFrameworks = []frameworkSpec{
	{
		id: "nist-ai-rmf", name: "NIST AI RMF 1.0", nameZH: "NIST AI 风险管理框架 1.0",
		controls: []controlSpec{
			{id: "GOVERN-1.2", title: "AI Agent Policy & Supply-Chain Governance", titleZH: "AI 智能体策略与供应链治理", asi: []string{"ASI04", "ASI09"}},
			{id: "MAP-2.3", title: "Cross-Tool Blast Radius & Lethal Trifecta Isolation", titleZH: "跨工具爆炸半径与致命三要素边界隔离", asi: []string{"ASI01", "ASI02"}, requireZeroChains: true},
			{id: "MEASURE-2.6", title: "Credential Exposure, Prompt Injection & Tool Drift Detection", titleZH: "凭证泄露、提示词注入与工具漂移检测", asi: []string{"ASI01", "ASI03", "ASI06"}},
			{id: "MANAGE-2.4", title: "Execution Containment, Sandbox & Rogue-Agent Recovery", titleZH: "执行隔离、沙箱防护与失控智能体熔断", asi: []string{"ASI05", "ASI07", "ASI08", "ASI10"}},
		},
	},
	{
		id: "iso-42001", name: "ISO/IEC 42001:2023 (AIMS)", nameZH: "ISO/IEC 42001:2023 人工智能管理体系",
		controls: []controlSpec{
			{id: "A.6.2.6", title: "AI System Deployment & Runtime Isolation Boundaries", titleZH: "AI 系统部署与运行时隔离边界", asi: []string{"ASI05", "ASI08"}},
			{id: "A.7.4", title: "Sensitive Data Protection & Secret Minimization", titleZH: "敏感数据保护与凭据最小化", asi: []string{"ASI03", "ASI06"}},
			{id: "A.8.4", title: "Third-Party MCP, Skill & Agent Supply-Chain Integrity", titleZH: "第三方 MCP、Skill 与供应链完整性", asi: []string{"ASI04", "ASI07"}},
			{id: "A.9.3", title: "Autonomous Action Oversight & Human-in-the-Loop Controls", titleZH: "自主操作监督与人工审批（HITL）控制", asi: []string{"ASI01", "ASI02", "ASI09", "ASI10"}, requireZeroChains: true},
		},
	},
	{
		id: "cn-mlps-tc260", name: "China MLPS 2.0 & TC260-003 GenAI Security", nameZH: "中国等保 2.0 与 TC260-003 生成式 AI 安全基本要求",
		controls: []controlSpec{
			{id: "TC260-DATA", title: "Host Credential, Secret & PII Non-Exfiltration", titleZH: "数据安全：宿主机密钥、凭证与个人信息防外泄", asi: []string{"ASI03", "ASI06"}, requireZeroChains: true},
			{id: "TC260-INJ", title: "Prompt Injection, Unicode Steganography & Content Safety", titleZH: "内容与指令安全：提示词注入与 Unicode 隐写防御", asi: []string{"ASI01", "ASI09"}},
			{id: "TC260-AUTH", title: "Gateway Authentication, Least Privilege & A2A Access Control", titleZH: "身份鉴别与访问控制：网关鉴权、最小权限与 A2A 委托", asi: []string{"ASI02", "ASI07"}},
			{id: "TC260-SUPPLY", title: "MCP / Plugin / Container Supply-Chain & RCE Hardening", titleZH: "供应链与执行安全：MCP/插件/容器加固与防 RCE", asi: []string{"ASI04", "ASI05"}},
			{id: "TC260-AUDIT", title: "Runaway Loop Protection & Tamper-Evident Security Auditing", titleZH: "安全审计与容错：失控循环熔断与防篡改日志存证", asi: []string{"ASI08", "ASI10"}},
		},
	},
	{
		id: "owasp-asi", name: "OWASP Agentic Top 10 (2026)", nameZH: "OWASP 智能体应用十大安全风险（ASI01–ASI10）",
		controls: []controlSpec{
			{id: "ASI01", title: "Agent Goal Hijack & Prompt Injection", titleZH: "智能体目标劫持与提示词注入", asi: []string{"ASI01"}},
			{id: "ASI02", title: "Tool Misuse & Unrestricted Execution", titleZH: "工具滥用与越权调用", asi: []string{"ASI02"}},
			{id: "ASI03", title: "Identity, Credential & Privilege Abuse", titleZH: "身份凭证与权限滥用", asi: []string{"ASI03"}},
			{id: "ASI04", title: "Agentic Supply Chain Vulnerabilities", titleZH: "智能体与 MCP 供应链风险", asi: []string{"ASI04"}},
			{id: "ASI05", title: "Unexpected Code Execution (RCE)", titleZH: "意外代码执行（RCE）", asi: []string{"ASI05"}},
			{id: "ASI06", title: "Memory, Context & RAG Poisoning", titleZH: "记忆体、上下文与 RAG 投毒", asi: []string{"ASI06"}},
			{id: "ASI07", title: "Insecure Inter-Agent (A2A) Communication", titleZH: "不安全的跨智能体（A2A）通信", asi: []string{"ASI07"}},
			{id: "ASI08", title: "Cascading Failures & Missing Guardrails", titleZH: "级联故障与防护栏缺失", asi: []string{"ASI08"}},
			{id: "ASI09", title: "Human-Agent Trust Exploitation", titleZH: "人机信任机制滥用", asi: []string{"ASI09"}},
			{id: "ASI10", title: "Rogue Agents & Unbounded Autonomy", titleZH: "失控智能体与无边界自治", asi: []string{"ASI10"}},
		},
	},
	{
		id: "eu-ai-act", name: "EU AI Act (2026) — High-Risk & GPAI", nameZH: "欧盟 AI 法案（2026）高风险与通用 AI 合规要求",
		controls: []controlSpec{
			{id: "Art.9", title: "Risk Management & Cross-Tool Blast-Radius Isolation", titleZH: "第 9 条：风险管理体系与跨工具爆炸半径隔离", asi: []string{"ASI01", "ASI02"}, requireZeroChains: true},
			{id: "Art.12", title: "Tamper-Evident Logging & Runtime Traceability", titleZH: "第 12 条：防篡改日志留痕与运行时可追溯性", asi: []string{"ASI08", "ASI10"}},
			{id: "Art.14", title: "Human Oversight & HITL Interception Boundaries", titleZH: "第 14 条：人类监督与人工审批（HITL）边界", asi: []string{"ASI02", "ASI09", "ASI10"}, requireZeroChains: true},
			{id: "Art.15", title: "Accuracy, Robustness & Cybersecurity (Injection / Supply-Chain / RCE)", titleZH: "第 15 条：鲁棒性与网络安全（防注入 / 供应链 / RCE）", asi: []string{"ASI01", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07"}},
		},
	},
	{
		id: "soc2-ai", name: "SOC 2 Type II — Trust Services (AI Agents)", nameZH: "SOC 2 Type II 信任服务准则（AI 智能体安全）",
		controls: []controlSpec{
			{id: "CC6.1", title: "Logical Access, OAuth 2.1 & Credential Protection", titleZH: "CC6.1 逻辑访问控制、OAuth 2.1 与凭据保护", asi: []string{"ASI03", "ASI07"}},
			{id: "CC6.6", title: "External Boundary, Egress & Exfiltration Defense", titleZH: "CC6.6 外部边界防护与防静默外泄控制", asi: []string{"ASI01", "ASI02", "ASI06"}, requireZeroChains: true},
			{id: "CC7.2", title: "Runtime Anomaly Detection & Runaway Loop Recovery", titleZH: "CC7.2 运行时异常监测与失控循环熔断恢复", asi: []string{"ASI08", "ASI10"}},
			{id: "CC8.1", title: "Change Management & MCP / Skill Supply-Chain Integrity", titleZH: "CC8.1 变更管理与 MCP / Skill 供应链完整性", asi: []string{"ASI04", "ASI05"}},
		},
	},
	{
		id: "mitre-atlas", name: "MITRE ATLAS™ — Adversarial AI Threat Matrix", nameZH: "MITRE ATLAS 人工智能对抗威胁矩阵",
		controls: []controlSpec{
			{id: "AML.T0051", title: "LLM Prompt Injection (Direct & Indirect Context Hijack)", titleZH: "AML.T0051 大模型提示词注入（直接与间接上下文劫持）", asi: []string{"ASI01"}},
			{id: "AML.T0010", title: "AI Agent, MCP & Plugin Supply-Chain Compromise", titleZH: "AML.T0010 AI 智能体、MCP 与插件供应链投毒", asi: []string{"ASI04"}},
			{id: "AML.T0020", title: "RAG Vector Store & Persistent Agent Memory Poisoning", titleZH: "AML.T0020 RAG 向量库与智能体长期记忆投毒", asi: []string{"ASI06"}},
			{id: "AML.T0048", title: "Data Exfiltration via AI Agent Tool Chains", titleZH: "AML.T0048 经由 AI 智能体工具链实施敏感数据外泄", asi: []string{"ASI02", "ASI03"}, requireZeroChains: true},
			{id: "AML.T0054", title: "LLM Guardrail Bypass, Code Execution & Rogue Autonomy", titleZH: "AML.T0054 护栏绕过、命令执行与失控自治逃逸", asi: []string{"ASI05", "ASI07", "ASI08", "ASI09", "ASI10"}},
		},
	},
}

// MITREATLASTags maps OWASP Agentic ASI codes to corresponding MITRE ATLAS technique IDs.
func MITREATLASTags(asi []string) []string {
	m := map[string]string{
		"ASI01": "AML.T0051",
		"ASI02": "AML.T0048",
		"ASI03": "AML.T0056",
		"ASI04": "AML.T0010",
		"ASI05": "AML.T0054",
		"ASI06": "AML.T0020",
		"ASI07": "AML.T0054",
		"ASI08": "AML.T0054",
		"ASI09": "AML.T0051",
		"ASI10": "AML.T0054",
	}
	seen := map[string]bool{}
	var out []string
	for _, code := range asi {
		if tag, ok := m[strings.ToUpper(strings.TrimSpace(code))]; ok && !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	return out
}

// Evaluate maps a Tricut ScanResult onto all (or selected) enterprise compliance frameworks,
// attaching machine-verifiable evidence artifacts (file paths, lines, asset SHA-256 digests,
// Trifecta chains, or positive manifest verification proofs) to every control.
func Evaluate(res model.ScanResult, frameworkFilter string) Report {
	byASI := map[string][]model.Finding{}
	for _, f := range res.Findings {
		for _, asi := range f.OWASPASI {
			key := strings.ToUpper(strings.TrimSpace(asi))
			byASI[key] = append(byASI[key], f)
		}
	}

	assetHashByID := make(map[string]string, len(res.Assets))
	assetHashByPath := make(map[string]string, len(res.Assets))
	ecoSet := map[string]bool{}
	var manifestHashes []string
	for _, a := range res.Assets {
		if a.ID != "" && a.RawHash != "" {
			assetHashByID[a.ID] = a.RawHash
		}
		if a.Path != "" && a.RawHash != "" {
			assetHashByPath[a.Path] = a.RawHash
		}
		if a.Adapter != "" {
			ecoSet[a.Adapter] = true
		}
		manifestHashes = append(manifestHashes, a.ID+"="+a.RawHash)
	}
	sort.Strings(manifestHashes)
	mSum := sha256.Sum256([]byte(strings.Join(manifestHashes, "\n")))
	manifestDigest := hex.EncodeToString(mSum[:16])

	filter := strings.ToLower(strings.TrimSpace(frameworkFilter))
	var fReports []FrameworkReport
	for _, fw := range allFrameworks {
		if filter != "" && filter != "all" && fw.id != filter {
			continue
		}
		var controls []ControlResult
		passed := 0
		for _, c := range fw.controls {
			seenFinding := map[string]bool{}
			seenRule := map[string]bool{}
			var ruleIDs []string
			var evidence []EvidenceItem
			violations := 0
			for _, asi := range c.asi {
				for _, f := range byASI[asi] {
					if seenFinding[f.ID] {
						continue
					}
					seenFinding[f.ID] = true
					violations++
					if !seenRule[f.RuleID] {
						seenRule[f.RuleID] = true
						ruleIDs = append(ruleIDs, f.RuleID)
					}
					if len(evidence) < 12 {
						aHash := assetHashByID[f.AssetID]
						if aHash == "" {
							aHash = assetHashByPath[f.FilePath]
						}
						det := f.Title
						if det == "" {
							det = f.Evidence
						}
						evidence = append(evidence, EvidenceItem{
							Kind:      "finding",
							RuleID:    f.RuleID,
							FilePath:  f.FilePath,
							Line:      f.Line,
							Severity:  string(f.Severity),
							AssetHash: aHash,
							Detail:    det,
						})
					}
				}
			}
			if c.requireZeroChains && len(res.TrifectaPaths) > 0 {
				violations += len(res.TrifectaPaths)
				if !seenRule["LETHAL-TRIFECTA"] {
					ruleIDs = append(ruleIDs, "LETHAL-TRIFECTA")
				}
				for i, tp := range res.TrifectaPaths {
					if i >= 6 {
						break
					}
					evidence = append(evidence, EvidenceItem{
						Kind:     "trifecta_chain",
						RuleID:   "LETHAL-TRIFECTA",
						Severity: string(tp.Severity),
						Detail:   fmt.Sprintf("%s: %s", tp.ID, tp.Summary),
					})
				}
			}
			status := "PASS"
			if violations > 0 {
				status = "FAIL"
			} else {
				passed++
				evidence = append(evidence, EvidenceItem{
					Kind:      "asset_verified",
					AssetHash: manifestDigest,
					Detail:    fmt.Sprintf("Audited %d asset(s) across %d ecosystem(s); 0 violations mapped to %s", len(res.Assets), len(ecoSet), strings.Join(c.asi, "/")),
				})
			}
			controls = append(controls, ControlResult{
				ID:         c.id,
				Title:      c.title,
				TitleZH:    c.titleZH,
				MappedASI:  c.asi,
				Status:     status,
				Violations: violations,
				RuleIDs:    ruleIDs,
				Evidence:   evidence,
			})
		}
		pct := 100
		if len(controls) > 0 {
			pct = (passed * 100) / len(controls)
		}
		fReports = append(fReports, FrameworkReport{
			ID:       fw.id,
			Name:     fw.name,
			NameZH:   fw.nameZH,
			Passed:   passed,
			Total:    len(controls),
			ScorePct: pct,
			Controls: controls,
		})
	}

	evalAt := res.Timestamp
	if evalAt.IsZero() {
		evalAt = time.Now().UTC()
	}
	rep := Report{
		EvaluatedAt:    evalAt,
		ScanScore:      res.Score,
		ScanGrade:      res.Grade,
		AuditedAssets:  len(res.Assets),
		TrifectaChains: len(res.TrifectaPaths),
		Frameworks:     fReports,
	}
	repBytes, _ := json.Marshal(rep)
	dSum := sha256.Sum256(repBytes)
	rep.AttestationDigest = hex.EncodeToString(dSum[:])
	return rep
}

// RenderTerminal writes a crisp bilingual compliance matrix to w.
func RenderTerminal(w io.Writer, rep Report, lang i18n.Lang) {
	fmt.Fprintf(w, "\n%s  (Score %d/100 · Grade %s · Chains %d)\n",
		i18n.Pick(lang, "TRICUT MULTI-FRAMEWORK COMPLIANCE ASSESSMENT", "TRICUT 多标准合规审计评估报告"),
		rep.ScanScore, rep.ScanGrade, rep.TrifectaChains)
	fmt.Fprintln(w, strings.Repeat("─", 84))
	for _, fw := range rep.Frameworks {
		fmt.Fprintf(w, "\n  ■ %s — %d/%d %s (%d%%)\n",
			i18n.Pick(lang, fw.Name, fw.NameZH), fw.Passed, fw.Total,
			i18n.Pick(lang, "controls passed", "项控制项通过"), fw.ScorePct)
		for _, c := range fw.Controls {
			tag := "[PASS]"
			extra := ""
			if c.Status == "FAIL" {
				tag = "[FAIL]"
				extra = fmt.Sprintf(" (%d violation(s): %s)", c.Violations, strings.Join(limitSlice(c.RuleIDs, 4), ", "))
			}
			label := i18n.PadRight(i18n.Pick(lang, c.Title, c.TitleZH), 58)
			fmt.Fprintf(w, "    %s %-13s %s%s\n", tag, c.ID, label, extra)
		}
	}
	fmt.Fprintln(w)
}

// RenderMarkdown produces an auditor-ready Markdown compliance attestation report with verifiable evidence pointers.
func RenderMarkdown(rep Report, lang i18n.Lang) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s\n\n", i18n.Pick(lang, "Tricut AI Agent & MCP Compliance Attestation Report", "Tricut AI Agent 与 MCP 多框架合规评估报告"))
	digestShort := rep.AttestationDigest
	if len(digestShort) > 16 {
		digestShort = digestShort[:16]
	}
	fmt.Fprintf(&sb, "- **%s**: `%d/100 (Grade %s)` | **%s**: `%d` | **%s**: `%d` | **SHA-256 Attestation**: `%s`\n\n",
		i18n.Pick(lang, "Posture Score", "安全态势评分"), rep.ScanScore, rep.ScanGrade,
		i18n.Pick(lang, "Audited Assets", "审计资产数"), rep.AuditedAssets,
		i18n.Pick(lang, "Active Lethal Trifecta Chains", "活跃致命三要素链"), rep.TrifectaChains,
		digestShort)

	for _, fw := range rep.Frameworks {
		fmt.Fprintf(&sb, "## %s (`%d/%d` · **%d%%**)\n\n", i18n.Pick(lang, fw.Name, fw.NameZH), fw.Passed, fw.Total, fw.ScorePct)
		sb.WriteString("| Control ID | Control | OWASP ASI | Status | Violations | Verifiable Evidence |\n")
		sb.WriteString("| :--- | :--- | :--- | :---: | :---: | :--- |\n")
		for _, c := range fw.Controls {
			evSummary := formatEvidenceSummary(c.Evidence)
			fmt.Fprintf(&sb, "| `%s` | %s | `%s` | **%s** | %d | %s |\n",
				c.ID, i18n.Pick(lang, c.Title, c.TitleZH), strings.Join(c.MappedASI, ", "), c.Status, c.Violations, evSummary)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func formatEvidenceSummary(items []EvidenceItem) string {
	if len(items) == 0 {
		return "—"
	}
	var parts []string
	for i, ev := range items {
		if i >= 2 {
			parts = append(parts, fmt.Sprintf("+%d more", len(items)-2))
			break
		}
		switch ev.Kind {
		case "finding":
			loc := filepath.Base(ev.FilePath)
			if ev.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, ev.Line)
			}
			parts = append(parts, fmt.Sprintf("`%s` @ `%s`", ev.RuleID, loc))
		case "trifecta_chain":
			parts = append(parts, fmt.Sprintf("`LETHAL-TRIFECTA` (%s)", ev.Detail))
		default:
			shortHash := ev.AssetHash
			if len(shortHash) > 10 {
				shortHash = shortHash[:10]
			}
			parts = append(parts, fmt.Sprintf("Verified manifest `%s`", shortHash))
		}
	}
	return strings.Join(parts, "; ")
}

func limitSlice(in []string, max int) []string {
	if len(in) <= max {
		return in
	}
	out := append([]string(nil), in[:max]...)
	out = append(out, fmt.Sprintf("+%d more", len(in)-max))
	return out
}
