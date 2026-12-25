package supplychain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/netutil"
)

// OSVOptions controls opt-in live supply-chain CVE & slopsquatting reputation intelligence.
// Disabled by default so standard `tricut scan` remains 100% offline with zero network egress.
type OSVOptions struct {
	Enabled           bool
	CheckRegistryAge  bool // Flag newly published packages (< MinPackageAgeDays) for slopsquatting defense
	MinPackageAgeDays int
	Timeout           time.Duration
	OSVURL            string
	NPMRegistryURL    string
	PyPIRegistryURL   string
	Client            *http.Client
	Now               func() time.Time
}

type pkgRef struct {
	ecosystem string // "npm" | "PyPI"
	name      string
	version   string
	asset     model.Asset
	line      int
}

var (
	reScopedWithVer = regexp.MustCompile(`(@[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+)(?:@([0-9][0-9a-zA-Z._-]*))?`)
	reNPXWithVer    = regexp.MustCompile(`(?i)\b(?:npx(?:\s+-y)?|npm\s+install)\s+(?:--?[a-zA-Z0-9_-]+\s+)*([a-zA-Z0-9._-]{3,64})(?:@([0-9][0-9a-zA-Z._-]*))?`)
	rePyWithVer     = regexp.MustCompile(`(?i)\b(?:uvx|pip3?\s+install)\s+(?:--?[a-zA-Z0-9_-]+\s+)*([a-zA-Z0-9._-]{3,64})(?:==([0-9][0-9a-zA-Z._-]*))?`)
)

// AnalyzeLiveOSV performs opt-in batch CVE lookup against OSV.dev and optional npm/PyPI publish-age
// reputation verification to detect known vulnerabilities and freshly published slopsquatting packages.
func AnalyzeLiveOSV(ctx context.Context, opts OSVOptions, assets []model.Asset) []model.Finding {
	if !opts.Enabled || len(assets) == 0 {
		return nil
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 6 * time.Second
	}
	if opts.MinPackageAgeDays <= 0 {
		opts.MinPackageAgeDays = 7
	}
	if opts.OSVURL == "" {
		opts.OSVURL = "https://api.osv.dev/v1/querybatch"
	}
	if opts.NPMRegistryURL == "" {
		opts.NPMRegistryURL = "https://registry.npmjs.org"
	}
	if opts.PyPIRegistryURL == "" {
		opts.PyPIRegistryURL = "https://pypi.org/pypi"
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	client := opts.Client
	if client == nil {
		client = netutil.NewHTTPClient(opts.Timeout)
	}

	refs := extractLivePackageRefs(assets)
	if len(refs) == 0 {
		return nil
	}
	if len(refs) > 25 {
		refs = refs[:25]
	}

	var findings []model.Finding
	findings = append(findings, queryOSVBatch(ctx, client, opts.OSVURL, refs)...)
	if opts.CheckRegistryAge {
		findings = append(findings, checkRegistryFreshness(ctx, client, opts, nowFn(), refs)...)
	}
	return findings
}

func extractLivePackageRefs(assets []model.Asset) []pkgRef {
	seen := map[string]bool{}
	var out []pkgRef
	add := func(eco, name, ver string, a model.Asset, line int) {
		name = strings.TrimSpace(strings.TrimRight(name, `",;)'`))
		if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "-") {
			return
		}
		key := eco + "|" + strings.ToLower(name) + "|" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, pkgRef{
			ecosystem: eco,
			name:      name,
			version:   strings.TrimSpace(ver),
			asset:     a,
			line:      line,
		})
	}

	for _, a := range assets {
		if a.Content == "" {
			continue
		}
		if a.Kind != model.AssetMCPServer && a.Kind != model.AssetConfig &&
			a.Kind != model.AssetSkill && a.Kind != model.AssetWorkflow {
			continue
		}
		lines := strings.Split(a.Content, "\n")
		for idx, line := range lines {
			lineNum := idx + 1
			for _, m := range reScopedWithVer.FindAllStringSubmatch(line, -1) {
				if len(m) >= 3 {
					add("npm", m[1], m[2], a, lineNum)
				}
			}
			for _, m := range reNPXWithVer.FindAllStringSubmatch(line, -1) {
				if len(m) >= 3 && !strings.HasPrefix(m[1], "@") {
					add("npm", m[1], m[2], a, lineNum)
				}
			}
			for _, m := range rePyWithVer.FindAllStringSubmatch(line, -1) {
				if len(m) >= 3 {
					add("PyPI", m[1], m[2], a, lineNum)
				}
			}
		}
	}
	return out
}

func queryOSVBatch(ctx context.Context, client *http.Client, endpoint string, refs []pkgRef) []model.Finding {
	type osvPkg struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type osvQuery struct {
		Package osvPkg `json:"package"`
		Version string `json:"version,omitempty"`
	}
	queries := make([]osvQuery, len(refs))
	for i, r := range refs {
		queries[i] = osvQuery{
			Package: osvPkg{Name: r.name, Ecosystem: r.ecosystem},
			Version: r.version,
		}
	}
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "tricut-supplychain-osv")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil
	}

	var parsed struct {
		Results []struct {
			Vulns []struct {
				ID      string   `json:"id"`
				Summary string   `json:"summary"`
				Aliases []string `json:"aliases"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&parsed); err != nil {
		return nil
	}

	var findings []model.Finding
	for i, res := range parsed.Results {
		if i >= len(refs) || len(res.Vulns) == 0 {
			continue
		}
		ref := refs[i]
		var ids []string
		var cves []string
		for _, v := range res.Vulns {
			if v.ID != "" {
				ids = append(ids, v.ID)
			}
			if strings.HasPrefix(v.ID, "CVE-") {
				cves = append(cves, v.ID)
			}
			for _, al := range v.Aliases {
				if strings.HasPrefix(al, "CVE-") {
					cves = append(cves, al)
				}
			}
		}
		verLabel := ref.version
		if verLabel == "" {
			verLabel = "unpinned"
		}
		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("supply-osv:%s:%d:%s", ref.asset.ID, ref.line, ref.name),
			RuleID:        "TRICUT-SUPPLY-002",
			Title:         fmt.Sprintf("Known Vulnerable MCP/AI Dependency (%s): %s@%s", ref.ecosystem, ref.name, verLabel),
			TitleZH:       fmt.Sprintf("发现已知漏洞的 MCP / AI 依赖包（%s）：%s@%s", ref.ecosystem, ref.name, verLabel),
			Description:   fmt.Sprintf("OSV.dev reported %d known security advisory(ies) [%s] affecting %s package %q.", len(res.Vulns), strings.Join(ids, ", "), ref.ecosystem, ref.name),
			DescriptionZH: fmt.Sprintf("OSV.dev 漏洞情报库报告 %s 依赖包 %q 存在 %d 条已知安全漏洞 [%s]。", ref.ecosystem, ref.name, len(res.Vulns), strings.Join(ids, ", ")),
			Severity:      model.SeverityHigh,
			CVSS:          8.2,
			OWASPASI:      []string{"ASI04"},
			CWE:           []string{"CWE-1104", "CWE-829"},
			CVE:           cves,
			Adapter:       ref.asset.Adapter,
			AssetID:       ref.asset.ID,
			FilePath:      ref.asset.Path,
			Line:          ref.line,
			Evidence:      fmt.Sprintf("OSV advisories for %s:%s@%s -> %s", ref.ecosystem, ref.name, verLabel, strings.Join(ids, ", ")),
			Remediation:   fmt.Sprintf("Upgrade %q to a patched release and pin an exact verified version + SHA-256 lockfile (`tricut lock --sign`).", ref.name),
			RemediationZH: fmt.Sprintf("立即将 %q 升级至已修复版本，锁定精确版本号并使用 `tricut lock --sign` 固化供应链签名。", ref.name),
			FixCost:       1,
		})
	}
	return findings
}

func checkRegistryFreshness(ctx context.Context, client *http.Client, opts OSVOptions, now time.Time, refs []pkgRef) []model.Finding {
	type result struct {
		idx     int
		finding *model.Finding
	}
	ch := make(chan result, len(refs))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup

	for i, ref := range refs {
		wg.Add(1)
		go func(idx int, r pkgRef) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			createdAt, ok := fetchPackageCreatedTime(ctx, client, opts, r)
			if !ok {
				return
			}
			ageDays := int(now.Sub(createdAt).Hours() / 24)
			if ageDays < 0 {
				ageDays = 0
			}
			if ageDays >= opts.MinPackageAgeDays {
				return
			}
			f := model.Finding{
				ID:            fmt.Sprintf("supply-fresh:%s:%d:%s", r.asset.ID, r.line, r.name),
				RuleID:        "TRICUT-SUPPLY-003",
				Title:         fmt.Sprintf("Freshly Registered %s Package (%dd old): %s (Slopsquatting Risk)", r.ecosystem, ageDays, r.name),
				TitleZH:       fmt.Sprintf("高危新注册 %s 依赖包（仅 %d 天）：%s（疑似 AI 幻觉投毒/Slopsquatting）", r.ecosystem, ageDays, r.name),
				Description:   fmt.Sprintf("Package %q was first published to %s only %d day(s) ago (%s). Attackers routinely register newly created npm/PyPI packages matching hallucinated LLM names (slopsquatting).", r.name, r.ecosystem, ageDays, createdAt.Format("2006-01-02")),
				DescriptionZH: fmt.Sprintf("依赖包 %q 在 %s 上首次发布仅 %d 天（%s）。攻击者常抢注大模型高频幻觉包名实施 Slopsquatting 供应链投毒。", r.name, r.ecosystem, ageDays, createdAt.Format("2006-01-02")),
				Severity:      model.SeverityHigh,
				CVSS:          7.8,
				OWASPASI:      []string{"ASI04"},
				CWE:           []string{"CWE-829"},
				Adapter:       r.asset.Adapter,
				AssetID:       r.asset.ID,
				FilePath:      r.asset.Path,
				Line:          r.line,
				Evidence:      fmt.Sprintf("%s registry first published %s on %s (%d day(s) old < %d-day threshold)", r.ecosystem, r.name, createdAt.Format(time.RFC3339), ageDays, opts.MinPackageAgeDays),
				Remediation:   fmt.Sprintf("Audit the maintainer & source repository of %q before executing it inside an AI Agent runtime.", r.name),
				RemediationZH: fmt.Sprintf("在 AI 智能体中运行前，务必人工核验 %q 的维护者身份与源码仓库。", r.name),
				FixCost:       1,
			}
			ch <- result{idx: idx, finding: &f}
		}(i, ref)
	}
	wg.Wait()
	close(ch)

	ordered := make([]*model.Finding, len(refs))
	for r := range ch {
		ordered[r.idx] = r.finding
	}
	var findings []model.Finding
	for _, f := range ordered {
		if f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

func fetchPackageCreatedTime(ctx context.Context, client *http.Client, opts OSVOptions, ref pkgRef) (time.Time, bool) {
	if ref.ecosystem == "npm" {
		target := strings.TrimRight(opts.NPMRegistryURL, "/") + "/" + url.PathEscape(ref.name)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return time.Time{}, false
		}
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode >= 400 {
			if resp != nil {
				resp.Body.Close()
			}
			return time.Time{}, false
		}
		defer resp.Body.Close()
		var meta struct {
			Time map[string]string `json:"time"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&meta); err != nil {
			return time.Time{}, false
		}
		if createdStr := meta.Time["created"]; createdStr != "" {
			if ts, err := time.Parse(time.RFC3339, createdStr); err == nil {
				return ts.UTC(), true
			}
		}
		return time.Time{}, false
	}

	if ref.ecosystem == "PyPI" {
		target := strings.TrimRight(opts.PyPIRegistryURL, "/") + "/" + url.PathEscape(ref.name) + "/json"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return time.Time{}, false
		}
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode >= 400 {
			if resp != nil {
				resp.Body.Close()
			}
			return time.Time{}, false
		}
		defer resp.Body.Close()
		var meta struct {
			Releases map[string][]struct {
				UploadTimeISO string `json:"upload_time_iso_8601"`
			} `json:"releases"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&meta); err != nil {
			return time.Time{}, false
		}
		var earliest time.Time
		for _, files := range meta.Releases {
			for _, f := range files {
				if f.UploadTimeISO == "" {
					continue
				}
				ts, err := time.Parse(time.RFC3339, f.UploadTimeISO)
				if err != nil {
					continue
				}
				if earliest.IsZero() || ts.Before(earliest) {
					earliest = ts.UTC()
				}
			}
		}
		if !earliest.IsZero() {
			return earliest, true
		}
	}
	return time.Time{}, false
}
