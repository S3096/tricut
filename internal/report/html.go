package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"html/template"

	"github.com/S3096/tricut/internal/analyzer/ruleengine"
	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/history"
	"github.com/S3096/tricut/internal/hub"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/policygen"
	"github.com/S3096/tricut/internal/redteam"
	"github.com/S3096/tricut/internal/sandbox"
	"github.com/S3096/tricut/rules"
)

//go:embed assets/dashboard.html
var dashboardHTMLTemplate string

// RenderHTMLOptions configures interactive HTML report generation.
type RenderHTMLOptions struct {
	DefaultLang  i18n.Lang
	LiveMode     bool
	DemoMode     bool // Enables interactive offline Runtime Shield, Fleet Hub, Red-Team & Toolkit showcase demos
	CSRFToken    string
	History      []history.Entry
	HubOverview  *hub.Overview
	RedTeam      *redteam.Report
	TargetInfo   map[string]any
}

type ruleCatalogEntry struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	NameZH        string   `json:"name_zh,omitempty"`
	Severity      string   `json:"severity"`
	CVSS          float64  `json:"cvss,omitempty"`
	OWASPASI      []string `json:"owasp_asi,omitempty"`
	CVE           []string `json:"cve,omitempty"`
	Adapters      []string `json:"adapters,omitempty"`
	AutoFixID     string   `json:"autofix_id,omitempty"`
	Description   string   `json:"description,omitempty"`
	DescriptionZH string   `json:"description_zh,omitempty"`
	Summary       string   `json:"summary,omitempty"`
	SummaryZH     string   `json:"summary_zh,omitempty"`
}

func loadRuleCatalogEntries() []ruleCatalogEntry {
	eng, err := ruleengine.LoadFromFS(rules.FS, ".")
	if err != nil || eng == nil {
		return []ruleCatalogEntry{}
	}
	rs := eng.Rules()
	out := make([]ruleCatalogEntry, 0, len(rs))
	for _, r := range rs {
		out = append(out, ruleCatalogEntry{
			ID:            r.ID,
			Name:          r.Info.Name,
			NameZH:        r.Info.NameZH,
			Severity:      r.Info.Severity,
			CVSS:          r.Info.CVSS,
			OWASPASI:      r.Info.OWASPASI,
			CVE:           r.Info.CVE,
			Adapters:      r.Target.Adapters,
			AutoFixID:     r.Remediation.AutoFixID,
			Description:   r.Info.Description,
			DescriptionZH: r.Info.DescriptionZH,
			Summary:       r.Remediation.Summary,
			SummaryZH:     r.Remediation.SummaryZH,
		})
	}
	return out
}

// RenderHTML generates a zero-dependency, self-contained interactive bilingual (EN/ZH)
// Google Material Design 3 Attack Surface Topology & Min-Cut Hardening Console.
func RenderHTML(res model.ScanResult, defaultLang i18n.Lang, liveMode bool) ([]byte, error) {
	return RenderHTMLWithOptions(res, RenderHTMLOptions{
		DefaultLang: defaultLang,
		LiveMode:    liveMode,
	})
}

// RenderHTMLWithOptions renders the interactive console with optional live CSRF token support.
func RenderHTMLWithOptions(res model.ScanResult, opts RenderHTMLOptions) ([]byte, error) {
	if opts.DefaultLang == "" {
		opts.DefaultLang = i18n.LangEN
	}
	res.DefaultLang = string(opts.DefaultLang)

	payload, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	owaspJSON, err := json.Marshal(i18n.OWASPASITop10)
	if err != nil {
		return nil, err
	}
	mermaidJSON, err := json.Marshal(RenderMermaid(res))
	if err != nil {
		return nil, err
	}
	rulesJSON, err := json.Marshal(loadRuleCatalogEntries())
	if err != nil {
		return nil, err
	}
	badgeENJSON, err := json.Marshal(string(RenderBadgeSVG(res, i18n.LangEN)))
	if err != nil {
		return nil, err
	}
	badgeZHJSON, err := json.Marshal(string(RenderBadgeSVG(res, i18n.LangZH)))
	if err != nil {
		return nil, err
	}
	histEntries := opts.History
	if len(histEntries) == 0 && opts.DemoMode {
		histEntries = history.DemoEntries(res)
	}
	if histEntries == nil {
		histEntries = []history.Entry{}
	}
	historyJSON, err := json.Marshal(histEntries)
	if err != nil {
		return nil, err
	}
	complianceJSON, err := json.Marshal(compliance.Evaluate(res, "all"))
	if err != nil {
		return nil, err
	}

	var hubOv hub.Overview
	if opts.HubOverview != nil {
		hubOv = *opts.HubOverview
	} else if opts.DemoMode {
		ms := hub.NewMemoryStore()
		ms.SeedDemo(res)
		hubOv = ms.Overview()
	} else {
		ms := hub.NewMemoryStore()
		_ = ms.AddReport(hub.BuildFleetReport("", res))
		hubOv = ms.Overview()
	}
	hubJSON, err := json.Marshal(hubOv)
	if err != nil {
		return nil, err
	}

	var rtRep any = nil
	if opts.RedTeam != nil {
		rtRep = opts.RedTeam
	} else if opts.DemoMode {
		r := redteam.Run()
		r.EngineRuntime = "pre-run snapshot"
		rtRep = r
	}
	redTeamJSON, err := json.Marshal(rtRep)
	if err != nil {
		return nil, err
	}

	targetInfo := opts.TargetInfo
	if targetInfo == nil {
		targetInfo = map[string]any{
			"mode":    res.Mode,
			"targets": res.Targets,
		}
	}
	targetInfoJSON, err := json.Marshal(targetInfo)
	if err != nil {
		return nil, err
	}

	// Precompute lightweight offline toolkit previews so even static HTML exports & initial render have instant data!
	bomRaw, _ := RenderCycloneDX(res)
	pol, _ := policygen.Synthesize(res, "", "")
	polYAML, _ := policygen.RenderYAML(pol)
	sbSeatbelt, _ := sandbox.Generate(sandbox.Options{Target: sandbox.TargetSeatbelt}, res)
	sbBwrap, _ := sandbox.Generate(sandbox.Options{Target: sandbox.TargetBwrap}, res)
	sbWinJob, _ := sandbox.Generate(sandbox.Options{Target: sandbox.TargetWinJob}, res)
	sbDocker, _ := sandbox.Generate(sandbox.Options{Target: sandbox.TargetDocker}, res)
	toolkitInit := map[string]any{
		"bom_json":    string(bomRaw),
		"policy":      pol,
		"policy_yaml": string(polYAML),
		"sandboxes": map[string]any{
			"seatbelt": sbSeatbelt,
			"bwrap":    sbBwrap,
			"winjob":   sbWinJob,
			"docker":   sbDocker,
		},
	}
	toolkitJSON, err := json.Marshal(toolkitInit)
	if err != nil {
		return nil, err
	}

	tpl, err := template.New("tricut-dashboard").Parse(dashboardHTMLTemplate)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	err = tpl.Execute(&buf, struct {
		DataJSON       template.JS
		OWASPJSON      template.JS
		MermaidJSON    template.JS
		RulesJSON      template.JS
		BadgeENJSON    template.JS
		BadgeZHJSON    template.JS
		HistoryJSON    template.JS
		ComplianceJSON template.JS
		HubJSON        template.JS
		RedTeamJSON    template.JS
		TargetInfoJSON template.JS
		ToolkitJSON    template.JS
		Version        string
		LiveMode       bool
		DemoMode       bool
		ShowShield     bool
		CSRFToken      string
	}{
		DataJSON:       template.JS(payload),
		OWASPJSON:      template.JS(owaspJSON),
		MermaidJSON:    template.JS(mermaidJSON),
		RulesJSON:      template.JS(rulesJSON),
		BadgeENJSON:    template.JS(badgeENJSON),
		BadgeZHJSON:    template.JS(badgeZHJSON),
		HistoryJSON:    template.JS(historyJSON),
		ComplianceJSON: template.JS(complianceJSON),
		HubJSON:        template.JS(hubJSON),
		RedTeamJSON:    template.JS(redTeamJSON),
		TargetInfoJSON: template.JS(targetInfoJSON),
		ToolkitJSON:    template.JS(toolkitJSON),
		Version:        res.ToolVersion,
		LiveMode:       opts.LiveMode,
		DemoMode:       opts.DemoMode,
		ShowShield:     opts.LiveMode || opts.DemoMode,
		CSRFToken:      opts.CSRFToken,
	})
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
