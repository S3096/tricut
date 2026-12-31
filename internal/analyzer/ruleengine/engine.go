package ruleengine

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
)

// Rule models a Nuclei-style declarative security detection template.
type Rule struct {
	ID          string          `yaml:"id"`
	Info        RuleInfo        `yaml:"info"`
	Target      RuleTarget      `yaml:"target"`
	Match       RuleMatch       `yaml:"match"`
	Exclude     []string        `yaml:"exclude_patterns,omitempty"`
	Remediation RuleRemediation `yaml:"remediation"`

	compiledClauses        []*regexp.Regexp
	compiledClauseExcludes [][]*regexp.Regexp
	compiledExclude        []*regexp.Regexp
}

type RuleInfo struct {
	Name          string   `yaml:"name"`
	NameZH        string   `yaml:"name_zh,omitempty"`
	Author        string   `yaml:"author"`
	Severity      string   `yaml:"severity"`
	CVSS          float64  `yaml:"cvss,omitempty"`
	OWASPASI      []string `yaml:"owasp_asi,omitempty"`
	CWE           []string `yaml:"cwe,omitempty"`
	CVE           []string `yaml:"cve,omitempty"`
	Description   string   `yaml:"description"`
	DescriptionZH string   `yaml:"description_zh,omitempty"`
	References    []string `yaml:"references,omitempty"`
}

type RuleTarget struct {
	Adapters   []string `yaml:"adapters,omitempty"`
	AssetKinds []string `yaml:"asset_kinds,omitempty"`
	Scopes     []string `yaml:"scopes,omitempty"`
	FileGlobs  []string `yaml:"file_globs,omitempty"`
}

type RuleMatch struct {
	Condition      string        `yaml:"condition"` // "and" or "or" (default "or")
	IgnoreComments bool          `yaml:"ignore_comments,omitempty"`
	MatchComments  bool          `yaml:"match_comments,omitempty"`
	Clauses        []MatchClause `yaml:"clauses"`
}

type MatchClause struct {
	Type    string   `yaml:"type"` // regex, contains, icontains, jsonpath_exists, jsonpath_equals, jsonpath_regex, capability
	Pattern string   `yaml:"pattern,omitempty"`
	Expr    string   `yaml:"expr,omitempty"`
	Value   string   `yaml:"value,omitempty"`
	Exclude []string `yaml:"exclude_patterns,omitempty"`
}

type RuleRemediation struct {
	AutoFixID string `yaml:"autofix_id,omitempty"`
	FixCost   int    `yaml:"fix_cost,omitempty"`
	Summary   string `yaml:"summary"`
	SummaryZH string `yaml:"summary_zh,omitempty"`
}

// Engine holds compiled declarative rules and evaluates them over discovered assets.
type Engine struct {
	rules []Rule
}

// LoadFromFS loads all *.yaml / *.yml rules from an embedded or OS filesystem.
func LoadFromFS(fsys fs.FS, root string) (*Engine, error) {
	eng := &Engine{}
	if err := eng.addFromFS(fsys, root); err != nil {
		return nil, err
	}
	eng.sortRules()
	return eng, nil
}

// AddFromDir appends custom external YAML rules from a local directory.
func (e *Engine) AddFromDir(dir string) error {
	if dir == "" {
		return nil
	}
	if err := e.addFromFS(os.DirFS(dir), "."); err != nil {
		return err
	}
	e.sortRules()
	return nil
}

func (e *Engine) addFromFS(fsys fs.FS, root string) error {
	return fs.WalkDir(fsys, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		lower := strings.ToLower(d.Name())
		if (!strings.HasSuffix(lower, ".yaml") && !strings.HasSuffix(lower, ".yml")) ||
			strings.HasPrefix(lower, "template") {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return fmt.Errorf("read rule %s: %w", path, err)
		}
		var r Rule
		if err := yaml.Unmarshal(data, &r); err != nil {
			return fmt.Errorf("parse YAML rule %s: %w", path, err)
		}
		if r.ID == "" {
			return fmt.Errorf("rule %s missing required id", path)
		}
		if err := r.compile(); err != nil {
			return fmt.Errorf("compile rule %s (%s): %w", r.ID, path, err)
		}
		e.rules = append(e.rules, r)
		return nil
	})
}

func (e *Engine) sortRules() {
	sort.Slice(e.rules, func(i, j int) bool {
		return e.rules[i].ID < e.rules[j].ID
	})
}

// Rules returns all loaded rules (for CLI `tricut rules list`).
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	copy(out, e.rules)
	return out
}

func (r *Rule) compile() error {
	r.compiledClauses = make([]*regexp.Regexp, len(r.Match.Clauses))
	r.compiledClauseExcludes = make([][]*regexp.Regexp, len(r.Match.Clauses))
	for i, c := range r.Match.Clauses {
		if c.Type == "regex" || c.Type == "jsonpath_regex" || c.Type == "yamlpath_regex" {
			re, err := regexp.Compile(c.Pattern)
			if err != nil {
				return fmt.Errorf("clause %d invalid regex %q: %w", i, c.Pattern, err)
			}
			r.compiledClauses[i] = re
		}
		if len(c.Exclude) > 0 {
			r.compiledClauseExcludes[i] = make([]*regexp.Regexp, 0, len(c.Exclude))
			for _, ex := range c.Exclude {
				re, err := regexp.Compile(ex)
				if err != nil {
					return fmt.Errorf("clause %d invalid exclude regex %q: %w", i, ex, err)
				}
				r.compiledClauseExcludes[i] = append(r.compiledClauseExcludes[i], re)
			}
		}
	}
	r.compiledExclude = make([]*regexp.Regexp, 0, len(r.Exclude))
	for _, ex := range r.Exclude {
		re, err := regexp.Compile(ex)
		if err != nil {
			return fmt.Errorf("invalid exclude regex %q: %w", ex, err)
		}
		r.compiledExclude = append(r.compiledExclude, re)
	}
	return nil
}

type assetEvalCache struct {
	jsonTried     bool
	jsonOK        bool
	jsonRoot      any
	yamlTried     bool
	yamlOK        bool
	yamlRoot      any
	maskedTried   bool
	maskedContent string
}

func (c *assetEvalCache) getMasked(path, content string) string {
	if !c.maskedTried {
		c.maskedTried = true
		c.maskedContent = sourcemask.MaskCommentsForPath(content, path)
	}
	return c.maskedContent
}

func (r *Rule) shouldMaskComments(a model.Asset) bool {
	if r.Match.MatchComments {
		return false
	}
	if r.Match.IgnoreComments {
		return true
	}
	switch a.Kind {
	case model.AssetSkill, model.AssetRuleFile, model.AssetSecretFile, model.AssetMCPTool:
		return false
	default:
		return true
	}
}

func (c *assetEvalCache) getJSON(content string) (any, bool) {
	if !c.jsonTried {
		c.jsonTried = true
		c.jsonRoot, c.jsonOK = parseJSONRoot(content)
	}
	return c.jsonRoot, c.jsonOK
}

func (c *assetEvalCache) getYAML(content string) (any, bool) {
	if !c.yamlTried {
		c.yamlTried = true
		c.yamlRoot, c.yamlOK = parseYAMLRoot(content)
	}
	return c.yamlRoot, c.yamlOK
}

// Evaluate runs all loaded rules against the provided asset slice with per-asset AST caching.
func (e *Engine) Evaluate(assets []model.Asset) []model.Finding {
	var findings []model.Finding
	for _, asset := range assets {
		evalAsset := asset
		if strings.EqualFold(filepath.Ext(asset.Path), ".rs") && strings.Contains(asset.Content, "#[") {
			evalAsset.Content = sourcemask.MaskRustTestBlocks(asset.Content)
		}
		cache := &assetEvalCache{}
		for i := range e.rules {
			rule := &e.rules[i]
			if !rule.matchesTarget(evalAsset) {
				continue
			}
			if evalAsset.Adapter == "cicd" && strings.HasPrefix(rule.ID, "TRICUT-CICD-") &&
				sourcemask.AllGHAJobsDisabled(cache.getMasked(evalAsset.Path, evalAsset.Content)) {
				continue
			}
			matched, line, evidence := rule.evaluateAsset(evalAsset, cache)
			if !matched {
				continue
			}
			if rule.ID == "TRICUT-CVE-2026-25130-tool-arg-injection" && isStaticDocPromptArgRef(evalAsset, cache.getMasked(evalAsset.Path, evalAsset.Content), evidence) {
				continue
			}
			cost := rule.Remediation.FixCost
			if cost <= 0 {
				cost = 2
			}
			findings = append(findings, model.Finding{
				ID:            fmt.Sprintf("%s:%s:%d", rule.ID, asset.ID, line),
				RuleID:        rule.ID,
				Title:         rule.Info.Name,
				TitleZH:       rule.Info.NameZH,
				Description:   strings.TrimSpace(rule.Info.Description),
				DescriptionZH: strings.TrimSpace(rule.Info.DescriptionZH),
				Severity:      model.ParseSeverity(rule.Info.Severity),
				CVSS:          rule.Info.CVSS,
				OWASPASI:      rule.Info.OWASPASI,
				CWE:           rule.Info.CWE,
				CVE:           rule.Info.CVE,
				Adapter:       asset.Adapter,
				AssetID:       asset.ID,
				FilePath:      asset.Path,
				Line:          line,
				Evidence:      evidence,
				Remediation:   strings.TrimSpace(rule.Remediation.Summary),
				RemediationZH: strings.TrimSpace(rule.Remediation.SummaryZH),
				AutoFixID:     rule.Remediation.AutoFixID,
				FixCost:       cost,
				References:    rule.Info.References,
			})
		}
	}
	return findings
}

var (
	reCodeExecSinkCue    = regexp.MustCompile(`(?i)(?:\b(?:spawn|execFile|execSync|execFileSync|spawnSync|child_process|subprocess|os\.system|Popen)\b|exec\.Command(?:Context)?|Command::new|\bmcpServers\b)`)
	rePayloadShellMeta   = regexp.MustCompile(`(?i)(?:\$\(|\b(?:sh|bash|zsh)\s+-c\b|/bin/(?:ba)?sh|\b(?:curl|wget)\s+|--checkpoint-action\s*=\s*exec=)`)
	reStaticDocGuideCue  = regexp.MustCompile(`(?i)(?:##\s+|example:|usage:|documentation|ssh\s+config|jump\s*host|bastion|%h\s+%p|cloudflared\s+access\s+ssh|never\s+pass|avoid\s+passing|guide|prompt_?lines|help_?text|doc_?lines|instructions?\s*[:=]\s*\[)`)
)

// isStaticDocPromptArgRef suppresses TRICUT-CVE-2026-25130 false positives in source files
// where an SSH/Git flag string appears strictly inside static documentation/guide/prompt
// text arrays with zero executable sink cues and zero shell-injection metacharacters.
func isStaticDocPromptArgRef(a model.Asset, masked, evidence string) bool {
	if a.Adapter != "agentcode" {
		return false
	}
	ext := strings.ToLower(filepath.Ext(a.Path))
	switch ext {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rs":
	default:
		return false
	}
	if reCodeExecSinkCue.MatchString(masked) || rePayloadShellMeta.MatchString(evidence) || rePayloadShellMeta.MatchString(masked) {
		return false
	}
	return reStaticDocGuideCue.MatchString(masked)
}

func (r *Rule) matchesTarget(a model.Asset) bool {
	if len(r.Target.Adapters) > 0 && !containsFold(r.Target.Adapters, a.Adapter) {
		return false
	}
	if len(r.Target.AssetKinds) > 0 && !containsFold(r.Target.AssetKinds, string(a.Kind)) {
		return false
	}
	if len(r.Target.Scopes) > 0 && !containsFold(r.Target.Scopes, a.Scope) {
		return false
	}
	if len(r.Target.FileGlobs) > 0 {
		slashPath := filepath.ToSlash(strings.ReplaceAll(a.Path, `\`, "/"))
		base := slashPath
		if idx := strings.LastIndex(slashPath, "/"); idx >= 0 {
			base = slashPath[idx+1:]
		}
		ok := false
		for _, g := range r.Target.FileGlobs {
			if matchGlob(g, slashPath, base) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (r *Rule) evaluateAsset(a model.Asset, cache *assetEvalCache) (bool, int, string) {
	excludeTarget := a.Content
	if r.Match.IgnoreComments {
		excludeTarget = cache.getMasked(a.Path, a.Content)
	}
	for _, ex := range r.compiledExclude {
		if ex.MatchString(excludeTarget) {
			return false, 0, ""
		}
	}

	cond := strings.ToLower(strings.TrimSpace(r.Match.Condition))
	if cond == "" {
		cond = "or"
	}

	matchedAny := false
	matchedAll := true
	bestLine := 0
	var evidences []string

	for i, c := range r.Match.Clauses {
		ok, line, ev := r.evalClause(a, i, c, cache)
		if ok {
			matchedAny = true
			if bestLine == 0 && line > 0 {
				bestLine = line
			}
			if ev != "" {
				evidences = append(evidences, ev)
			}
		} else {
			matchedAll = false
		}
	}

	if cond == "and" {
		if !matchedAll || len(r.Match.Clauses) == 0 {
			return false, 0, ""
		}
		return true, bestLine, strings.Join(evidences, " | ")
	}

	if !matchedAny {
		return false, 0, ""
	}
	ev := ""
	if len(evidences) > 0 {
		ev = evidences[0]
	}
	return true, bestLine, ev
}

func (r *Rule) evalClause(a model.Asset, idx int, c MatchClause, cache *assetEvalCache) (bool, int, string) {
	content := a.Content
	if r.shouldMaskComments(a) {
		switch strings.ToLower(c.Type) {
		case "regex", "contains", "icontains":
			content = cache.getMasked(a.Path, a.Content)
		}
	}
	if idx < len(r.compiledClauseExcludes) {
		for _, ex := range r.compiledClauseExcludes[idx] {
			if ex.MatchString(content) {
				return false, 0, ""
			}
		}
	}
	switch strings.ToLower(c.Type) {
	case "regex":
		re := r.compiledClauses[idx]
		if re == nil || content == "" {
			return false, 0, ""
		}
		loc := re.FindStringIndex(content)
		if loc == nil {
			return false, 0, ""
		}
		line := lineNumberAtOffset(content, loc[0])
		snippet := strings.TrimSpace(content[loc[0]:loc[1]])
		if len(snippet) > 120 {
			snippet = snippet[:120] + "..."
		}
		return true, line, snippet

	case "contains":
		if c.Pattern == "" || !strings.Contains(content, c.Pattern) {
			return false, 0, ""
		}
		off := strings.Index(content, c.Pattern)
		return true, lineNumberAtOffset(content, off), c.Pattern

	case "icontains":
		if c.Pattern == "" {
			return false, 0, ""
		}
		lower := strings.ToLower(content)
		needle := strings.ToLower(c.Pattern)
		off := strings.Index(lower, needle)
		if off < 0 {
			return false, 0, ""
		}
		return true, lineNumberAtOffset(content, off), c.Pattern

	case "jsonpath_exists":
		root, ok := cache.getJSON(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok || len(vals) == 0 {
			return false, 0, ""
		}
		valStr := valueToString(vals[0])
		if len(valStr) > 100 {
			valStr = valStr[:100] + "..."
		}
		return true, findKeyLine(a.Content, c.Expr), fmt.Sprintf("%s = %s", c.Expr, valStr)

	case "jsonpath_equals":
		root, ok := cache.getJSON(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok {
			return false, 0, ""
		}
		for _, v := range vals {
			if strings.EqualFold(valueToString(v), c.Value) {
				return true, findKeyLine(a.Content, c.Expr), fmt.Sprintf("%s == %s", c.Expr, c.Value)
			}
		}
		return false, 0, ""

	case "jsonpath_not_equals":
		root, ok := cache.getJSON(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok {
			return false, 0, ""
		}
		for _, v := range vals {
			s := valueToString(v)
			if !strings.EqualFold(s, c.Value) {
				return true, findKeyLine(a.Content, c.Expr), fmt.Sprintf("%s = %s (!= %s)", c.Expr, s, c.Value)
			}
		}
		return false, 0, ""

	case "jsonpath_regex":
		re := r.compiledClauses[idx]
		if re == nil {
			return false, 0, ""
		}
		root, ok := cache.getJSON(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok {
			return false, 0, ""
		}
		for _, v := range vals {
			s := valueToString(v)
			if re.MatchString(s) {
				if len(s) > 100 {
					s = s[:100] + "..."
				}
				return true, findKeyLine(a.Content, c.Expr), fmt.Sprintf("%s matched %q", c.Expr, s)
			}
		}
		return false, 0, ""

	case "yamlpath_exists":
		root, ok := cache.getYAML(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok || len(vals) == 0 {
			return false, 0, ""
		}
		return true, findYAMLKeyLine(cache.getMasked(a.Path, a.Content), c.Expr), fmt.Sprintf("%s = %s", c.Expr, valueToString(vals[0]))

	case "yamlpath_equals":
		root, ok := cache.getYAML(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok {
			return false, 0, ""
		}
		for _, v := range vals {
			if strings.EqualFold(valueToString(v), c.Value) {
				return true, findYAMLKeyLine(cache.getMasked(a.Path, a.Content), c.Expr), fmt.Sprintf("%s == %s", c.Expr, c.Value)
			}
		}
		return false, 0, ""

	case "yamlpath_not_equals":
		root, ok := cache.getYAML(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok {
			return false, 0, ""
		}
		for _, v := range vals {
			s := valueToString(v)
			if !strings.EqualFold(s, c.Value) {
				return true, findYAMLKeyLine(cache.getMasked(a.Path, a.Content), c.Expr), fmt.Sprintf("%s = %s (!= %s)", c.Expr, s, c.Value)
			}
		}
		return false, 0, ""

	case "yamlpath_regex":
		re := r.compiledClauses[idx]
		if re == nil {
			return false, 0, ""
		}
		root, ok := cache.getYAML(a.Content)
		if !ok {
			return false, 0, ""
		}
		vals, ok := evalPathOnRoot(root, c.Expr)
		if !ok {
			return false, 0, ""
		}
		for _, v := range vals {
			s := valueToString(v)
			if re.MatchString(s) {
				return true, findYAMLKeyLine(cache.getMasked(a.Path, a.Content), c.Expr), fmt.Sprintf("%s matched %q", c.Expr, s)
			}
		}
		return false, 0, ""

	case "gha_unsafe_event_interp":
		line, snip, ok := sourcemask.FindUnsafeGHAEventInterpolation(cache.getMasked(a.Path, a.Content))
		if !ok {
			return false, 0, ""
		}
		return true, line, snip

	case "capability":
		if a.HasCapability(model.Capability(c.Value)) {
			return true, 0, fmt.Sprintf("asset carries capability %s", c.Value)
		}
		return false, 0, ""
	}
	return false, 0, ""
}

func findYAMLKeyLine(maskedContent, expr string) int {
	parts := splitJSONPath(strings.TrimPrefix(strings.TrimPrefix(expr, "$"), "."))
	lines := strings.Split(maskedContent, "\n")
	for i := len(parts) - 1; i >= 0; i-- {
		k := strings.TrimSuffix(parts[i], "[*]")
		if k == "*" || k == "" {
			continue
		}
		for lnIdx, rawLn := range lines {
			trimmed := strings.TrimSpace(rawLn)
			if strings.HasPrefix(trimmed, "- ") {
				trimmed = strings.TrimSpace(trimmed[2:])
			}
			if strings.HasPrefix(trimmed, k+":") || strings.HasPrefix(trimmed, `"`+k+`":`) || strings.HasPrefix(trimmed, `'`+k+`':`) {
				return lnIdx + 1
			}
		}
	}
	return 1
}

func lineNumberAtOffset(content string, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(content) {
		offset = len(content)
	}
	return strings.Count(content[:offset], "\n") + 1
}

func findKeyLine(content, expr string) int {
	parts := splitJSONPath(strings.TrimPrefix(strings.TrimPrefix(expr, "$"), "."))
	for i := len(parts) - 1; i >= 0; i-- {
		k := strings.TrimSuffix(parts[i], "[*]")
		if k == "*" || k == "" {
			continue
		}
		needle := `"` + k + `"`
		if off := strings.Index(content, needle); off >= 0 {
			return lineNumberAtOffset(content, off)
		}
	}
	return 1
}

func containsFold(list []string, target string) bool {
	for _, item := range list {
		if strings.EqualFold(item, target) {
			return true
		}
	}
	return false
}

func matchGlob(glob, slashPath, base string) bool {
	glob = filepath.ToSlash(strings.TrimSpace(glob))
	slashPath = filepath.ToSlash(strings.TrimPrefix(slashPath, "./"))
	if glob == "" {
		return false
	}
	if strings.HasPrefix(glob, "**/") {
		suffix := strings.TrimPrefix(glob, "**/")
		if strings.HasSuffix(slashPath, "/"+suffix) || slashPath == suffix {
			return true
		}
		if matchGlobSegments(strings.Split(suffix, "/"), strings.Split(slashPath, "/"), true) {
			return true
		}
		if !strings.Contains(suffix, "/") {
			if ok, _ := filepath.Match(suffix, base); ok {
				return true
			}
		}
		return false
	}
	if strings.Contains(glob, "**") {
		return matchGlobSegments(strings.Split(glob, "/"), strings.Split(slashPath, "/"), false)
	}
	if ok, _ := filepath.Match(glob, base); ok {
		return true
	}
	if ok, _ := filepath.Match(glob, slashPath); ok {
		return true
	}
	return false
}

func matchGlobSegments(patSegs, pathSegs []string, matchAnySuffix bool) bool {
	if matchAnySuffix {
		for start := 0; start <= len(pathSegs); start++ {
			if matchSegsDP(patSegs, pathSegs[start:]) {
				return true
			}
		}
		return false
	}
	return matchSegsDP(patSegs, pathSegs)
}

func matchSegsDP(pat, path []string) bool {
	m, n := len(pat), len(path)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true
	for i := 1; i <= m && pat[i-1] == "**"; i++ {
		dp[i][0] = true
	}
	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if pat[i-1] == "**" {
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if ok, _ := filepath.Match(pat[i-1], path[j-1]); ok {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[m][n]
}
