package report

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/model"
)

var (
	reBomScopedNPM = regexp.MustCompile(`(@[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+)(?:@([0-9][0-9a-zA-Z._-]*))?`)
	reBomNPXCmd    = regexp.MustCompile(`(?i)\b(?:npx(?:\s+-y)?|npm\s+install)\s+(?:--?[a-zA-Z0-9_-]+\s+)*([a-zA-Z0-9._-]+)(?:@([0-9][0-9a-zA-Z._-]*))?`)
	reBomPyCmd     = regexp.MustCompile(`(?i)\b(?:uvx|pip3?\s+install)\s+(?:--?[a-zA-Z0-9_-]+\s+)*([a-zA-Z0-9._-]+)(?:==([0-9][0-9a-zA-Z._-]*))?`)
)

// RenderCycloneDX exports discovered AI Agent / MCP assets and security findings as a
// standards-compliant CycloneDX 1.6 AI-BOM (AI Bill of Materials) JSON document.
func RenderCycloneDX(res model.ScanResult) ([]byte, error) {
	ts := res.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	seenPURL := map[string]bool{}
	depMap := map[string]map[string]bool{}
	addDep := func(from, to string) {
		if from == "" || to == "" || from == to {
			return
		}
		if depMap[from] == nil {
			depMap[from] = map[string]bool{}
		}
		depMap[from][to] = true
	}

	components := make([]map[string]any, 0, len(res.Assets))
	for _, a := range res.Assets {
		compType := "application"
		switch a.Kind {
		case model.AssetSkill, model.AssetRuleFile, model.AssetMCPTool:
			compType = "library"
		case model.AssetSecretFile, model.AssetConfig:
			compType = "data"
		case model.AssetContainer:
			compType = "container"
		}

		props := []map[string]string{
			{"name": "tricut:kind", "value": string(a.Kind)},
			{"name": "tricut:adapter", "value": a.Adapter},
			{"name": "tricut:scope", "value": a.Scope},
			{"name": "tricut:trust_level", "value": string(a.TrustLevel)},
			{"name": "tricut:path", "value": a.Path},
		}
		if len(a.Capabilities) > 0 {
			caps := make([]string, 0, len(a.Capabilities))
			for _, c := range a.Capabilities {
				caps = append(caps, string(c))
			}
			props = append(props, map[string]string{"name": "tricut:capabilities", "value": strings.Join(caps, ",")})
		}

		comp := map[string]any{
			"bom-ref":    a.ID,
			"type":       compType,
			"name":       a.Name,
			"group":      a.Adapter,
			"properties": props,
		}
		if a.RawHash != "" {
			comp["hashes"] = []map[string]string{
				{"alg": "SHA-256", "content": a.RawHash},
			}
		}
		components = append(components, comp)

		// Extract referenced npm / PyPI package dependencies as standard PURL components.
		for _, pkg := range extractAssetPackages(a) {
			purl := buildPURL(pkg.ecosystem, pkg.name, pkg.version)
			addDep(a.ID, purl)
			if seenPURL[purl] {
				continue
			}
			seenPURL[purl] = true
			pComp := map[string]any{
				"bom-ref": purl,
				"type":    "library",
				"name":    pkg.name,
				"purl":    purl,
				"properties": []map[string]string{
					{"name": "tricut:ecosystem", "value": pkg.ecosystem},
					{"name": "tricut:discovered_in", "value": a.Path},
				},
			}
			if pkg.version != "" {
				pComp["version"] = pkg.version
			}
			components = append(components, pComp)
		}
	}

	for _, e := range res.Graph.Edges {
		addDep(e.From, e.To)
	}

	// Enrich CycloneDX 1.6 AI-BOM with real software dependencies parsed from repository manifests
	// (package.json, requirements.txt, pyproject.toml, go.mod, Cargo.toml) with exact PURLs.
	for _, repoDir := range collectManifestRoots(res) {
		manifestPkgs := extractRepoManifestPackages(repoDir)
		if len(manifestPkgs) == 0 {
			continue
		}
		repoRef := "repo:" + filepath.Base(repoDir)
		for _, pkg := range manifestPkgs {
			purl := buildPURL(pkg.ecosystem, pkg.name, pkg.version)
			addDep(repoRef, purl)
			// Also link discovered agent assets inside this repo to its manifest packages for BOM graph fidelity.
			for _, a := range res.Assets {
				if a.Kind == model.AssetAgent {
					addDep(a.ID, purl)
				}
			}
			if seenPURL[purl] {
				continue
			}
			seenPURL[purl] = true
			pComp := map[string]any{
				"bom-ref": purl,
				"type":    "library",
				"name":    pkg.name,
				"purl":    purl,
				"properties": []map[string]string{
					{"name": "tricut:ecosystem", "value": pkg.ecosystem},
					{"name": "tricut:manifest", "value": pkg.source},
				},
			}
			if pkg.version != "" {
				pComp["version"] = pkg.version
			}
			components = append(components, pComp)
		}
	}

	dependencies := make([]map[string]any, 0, len(depMap))
	depKeys := make([]string, 0, len(depMap))
	for k := range depMap {
		depKeys = append(depKeys, k)
	}
	sort.Strings(depKeys)
	for _, k := range depKeys {
		targets := make([]string, 0, len(depMap[k]))
		for t := range depMap[k] {
			targets = append(targets, t)
		}
		sort.Strings(targets)
		dependencies = append(dependencies, map[string]any{
			"ref":       k,
			"dependsOn": targets,
		})
	}

	vulns := make([]map[string]any, 0, len(res.Findings))
	for _, f := range res.Findings {
		vulnID := f.RuleID
		if len(f.CVE) > 0 {
			vulnID = f.CVE[0]
		}
		rating := map[string]any{
			"severity": string(f.Severity),
			"method":   "CVSSv31",
		}
		if f.CVSS > 0 {
			rating["score"] = f.CVSS
		}

		v := map[string]any{
			"bom-ref":        f.ID,
			"id":             vulnID,
			"description":    f.Title,
			"detail":         f.Description,
			"recommendation": f.Remediation,
			"ratings":        []map[string]any{rating},
			"source": map[string]string{
				"name": "Tricut Security Auditor",
			},
		}
		if f.AssetID != "" {
			v["affects"] = []map[string]string{{"ref": f.AssetID}}
		}
		if len(f.OWASPASI) > 0 {
			v["properties"] = []map[string]string{
				{"name": "tricut:rule_id", "value": f.RuleID},
				{"name": "tricut:owasp_asi", "value": strings.Join(f.OWASPASI, ",")},
			}
		}
		vulns = append(vulns, v)
	}

	bom := map[string]any{
		"$schema":      "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": fmt.Sprintf("urn:uuid:tricut-%d", ts.UnixNano()),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": ts.Format(time.RFC3339),
			"tools": map[string]any{
				"components": []map[string]any{
					{
						"type":    "application",
						"name":    "tricut",
						"version": res.ToolVersion,
					},
				},
			},
			"properties": []map[string]string{
				{"name": "tricut:score", "value": fmt.Sprintf("%d", res.Score)},
				{"name": "tricut:grade", "value": res.Grade},
				{"name": "tricut:trifecta_paths", "value": fmt.Sprintf("%d", len(res.TrifectaPaths))},
			},
		},
		"components":      components,
		"dependencies":    dependencies,
		"vulnerabilities": vulns,
	}

	return json.MarshalIndent(bom, "", "  ")
}

type bomPkg struct {
	ecosystem string
	name      string
	version   string
	source    string
}

func collectManifestRoots(res model.ScanResult) []string {
	seen := map[string]bool{}
	var roots []string
	addDir := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || p == "host" {
			return
		}
		info, err := os.Stat(p)
		if err != nil {
			return
		}
		if !info.IsDir() {
			p = filepath.Dir(p)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = p
		}
		if !seen[abs] {
			seen[abs] = true
			roots = append(roots, abs)
		}
	}
	for _, t := range res.Targets {
		addDir(t)
	}
	for _, a := range res.Assets {
		if a.Scope == "repo" && a.Path != "" {
			addDir(filepath.Dir(a.Path))
		}
	}
	sort.Strings(roots)
	return roots
}

var (
	rePyReqLine    = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|~=|>=|<=)?\s*([0-9][0-9A-Za-z._-]*)?`)
	reGoModRequire = regexp.MustCompile(`^\s*(?:require\s+)?([a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)+)\s+(v[0-9][^\s]+)`)
	reCargoDep     = regexp.MustCompile(`^\s*([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")`)
	rePyProjDep    = regexp.MustCompile(`"([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:\s*(?:==|~=|>=|<=)\s*([0-9][0-9A-Za-z._-]*))?"`)
)

func extractRepoManifestPackages(dir string) []bomPkg {
	var out []bomPkg
	seen := map[string]bool{}
	add := func(eco, name, ver, src string) {
		name = strings.TrimSpace(name)
		ver = strings.TrimLeft(strings.TrimSpace(ver), "^~>=<")
		if name == "" {
			return
		}
		k := eco + "|" + name + "|" + ver
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, bomPkg{ecosystem: eco, name: name, version: ver, source: src})
	}

	// 1. package.json (npm)
	if b, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		var pj struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(b, &pj) == nil {
			for k, v := range pj.Dependencies {
				add("npm", k, v, "package.json")
			}
			for k, v := range pj.DevDependencies {
				add("npm", k, v, "package.json")
			}
		}
	}

	// 2. requirements.txt (pypi)
	if b, err := os.ReadFile(filepath.Join(dir, "requirements.txt")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
				continue
			}
			if m := rePyReqLine.FindStringSubmatch(t); len(m) >= 2 {
				add("pypi", m[1], m[2], "requirements.txt")
			}
		}
	}

	// 3. pyproject.toml (pypi dependencies = [...])
	if b, err := os.ReadFile(filepath.Join(dir, "pyproject.toml")); err == nil {
		s := string(b)
		if idx := strings.Index(s, "dependencies"); idx >= 0 {
			slice := s[idx:]
			if end := strings.Index(slice, "]"); end > 0 {
				for _, m := range rePyProjDep.FindAllStringSubmatch(slice[:end+1], -1) {
					if len(m) >= 2 {
						add("pypi", m[1], m[2], "pyproject.toml")
					}
				}
			}
		}
	}

	// 4. go.mod (golang)
	if b, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "module ") || strings.HasPrefix(t, "go ") || strings.HasPrefix(t, "replace ") {
				continue
			}
			if m := reGoModRequire.FindStringSubmatch(t); len(m) >= 3 {
				add("golang", m[1], m[2], "go.mod")
			}
		}
	}

	// 5. Cargo.toml (cargo)
	if b, err := os.ReadFile(filepath.Join(dir, "Cargo.toml")); err == nil {
		inDeps := false
		for _, line := range strings.Split(string(b), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "[") {
				inDeps = strings.HasPrefix(t, "[dependencies") || strings.HasPrefix(t, "[dev-dependencies")
				continue
			}
			if !inDeps || t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			if m := reCargoDep.FindStringSubmatch(t); len(m) >= 4 {
				ver := m[2]
				if ver == "" {
					ver = m[3]
				}
				add("cargo", m[1], ver, "Cargo.toml")
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ecosystem != out[j].ecosystem {
			return out[i].ecosystem < out[j].ecosystem
		}
		return out[i].name < out[j].name
	})
	return out
}

func extractAssetPackages(a model.Asset) []bomPkg {
	if a.Content == "" {
		return nil
	}
	if a.Kind != model.AssetMCPServer && a.Kind != model.AssetConfig &&
		a.Kind != model.AssetSkill && a.Kind != model.AssetWorkflow {
		return nil
	}
	var out []bomPkg
	seen := map[string]bool{}
	add := func(eco, name, ver string) {
		name = strings.TrimSpace(strings.TrimRight(name, `",;)'`))
		if name == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "-") {
			return
		}
		key := eco + ":" + name + "@" + ver
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, bomPkg{ecosystem: eco, name: name, version: ver})
	}
	for _, m := range reBomScopedNPM.FindAllStringSubmatch(a.Content, -1) {
		if len(m) >= 3 {
			add("npm", m[1], m[2])
		}
	}
	for _, m := range reBomNPXCmd.FindAllStringSubmatch(a.Content, -1) {
		if len(m) >= 3 && !strings.HasPrefix(m[1], "@") {
			add("npm", m[1], m[2])
		}
	}
	for _, m := range reBomPyCmd.FindAllStringSubmatch(a.Content, -1) {
		if len(m) >= 3 {
			add("pypi", m[1], m[2])
		}
	}
	return out
}

func buildPURL(ecosystem, name, version string) string {
	encoded := name
	if strings.HasPrefix(name, "@") {
		if scope, pkg, ok := strings.Cut(name, "/"); ok {
			encoded = "%40" + url.PathEscape(strings.TrimPrefix(scope, "@")) + "/" + url.PathEscape(pkg)
		}
	}
	purl := fmt.Sprintf("pkg:%s/%s", ecosystem, encoded)
	if strings.TrimSpace(version) != "" {
		purl += "@" + strings.TrimSpace(version)
	}
	return purl
}
