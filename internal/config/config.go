package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/model"
)

// Suppression represents a documented, optionally time-bounded rule/path allowlist entry in .tricut.yaml.
type Suppression struct {
	RuleID    string `yaml:"rule_id" json:"rule_id"`
	Path      string `yaml:"path,omitempty" json:"path,omitempty"`
	Reason    string `yaml:"reason,omitempty" json:"reason,omitempty"`
	ExpiresAt string `yaml:"expires_at,omitempty" json:"expires_at,omitempty"` // Optional YYYY-MM-DD expiry
}

// IsExpired reports whether the suppression has a valid ExpiresAt date strictly before today (UTC).
func (s Suppression) IsExpired(now time.Time) bool {
	exp := strings.TrimSpace(s.ExpiresAt)
	if exp == "" {
		return false
	}
	t, err := time.Parse("2006-01-02", exp)
	if err != nil {
		return false
	}
	return now.UTC().Truncate(24 * time.Hour).After(t.UTC().Truncate(24 * time.Hour))
}

// Policy configures repository- or workspace-level Tricut scan policies via .tricut.yaml.
type Policy struct {
	Lang              string        `yaml:"lang,omitempty" json:"lang,omitempty"`
	MinSeverity       string        `yaml:"min_severity,omitempty" json:"min_severity,omitempty"`
	FailOn            string        `yaml:"fail_on,omitempty" json:"fail_on,omitempty"`
	CustomRulesDir    string        `yaml:"custom_rules_dir,omitempty" json:"custom_rules_dir,omitempty"`
	IgnoreRules       []string      `yaml:"ignore_rules,omitempty" json:"ignore_rules,omitempty"`
	IgnorePaths       []string      `yaml:"ignore_paths,omitempty" json:"ignore_paths,omitempty"`
	Suppressions      []Suppression `yaml:"suppressions,omitempty" json:"suppressions,omitempty"`
	MinScore          int           `yaml:"min_score,omitempty" json:"min_score,omitempty"`
	MaxTrifectaChains *int          `yaml:"max_trifecta_chains,omitempty" json:"max_trifecta_chains,omitempty"`
	BlockedAdapters   []string      `yaml:"blocked_adapters,omitempty" json:"blocked_adapters,omitempty"`
	BlockedMCPDomains []string      `yaml:"blocked_mcp_domains,omitempty" json:"blocked_mcp_domains,omitempty"`
	RequireLockfile   bool          `yaml:"require_lockfile,omitempty" json:"require_lockfile,omitempty"`
}

// GateViolation describes a single enterprise Policy-as-Code gate failure evaluated against a scan.
type GateViolation struct {
	Gate    string `json:"gate"`
	Message string `json:"message"`
}

// EvaluateGates checks enterprise Policy-as-Code gates defined in .tricut.yaml against a ScanResult.
func (p Policy) EvaluateGates(res model.ScanResult, repoDir string) []GateViolation {
	var violations []GateViolation
	if p.MinScore > 0 && res.Score < p.MinScore {
		violations = append(violations, GateViolation{
			Gate:    "min_score",
			Message: fmt.Sprintf("security posture score %d/100 is below required minimum %d/100", res.Score, p.MinScore),
		})
	}
	if p.MaxTrifectaChains != nil && len(res.TrifectaPaths) > *p.MaxTrifectaChains {
		violations = append(violations, GateViolation{
			Gate:    "max_trifecta_chains",
			Message: fmt.Sprintf("detected %d Lethal Trifecta attack chain(s), exceeding policy limit %d", len(res.TrifectaPaths), *p.MaxTrifectaChains),
		})
	}
	if len(p.BlockedAdapters) > 0 {
		blocked := make(map[string]bool, len(p.BlockedAdapters))
		for _, a := range p.BlockedAdapters {
			if k := strings.ToLower(strings.TrimSpace(a)); k != "" {
				blocked[k] = true
			}
		}
		seen := make(map[string]bool)
		for _, a := range res.Assets {
			ad := strings.ToLower(strings.TrimSpace(a.Adapter))
			if blocked[ad] && !seen[ad] {
				seen[ad] = true
				violations = append(violations, GateViolation{
					Gate:    "blocked_adapters",
					Message: fmt.Sprintf("unapproved AI agent ecosystem %q discovered at %s", a.Adapter, a.Path),
				})
			}
		}
	}
	if len(p.BlockedMCPDomains) > 0 {
		seenDom := make(map[string]bool)
		for _, dom := range p.BlockedMCPDomains {
			d := strings.ToLower(strings.TrimSpace(dom))
			if d == "" {
				continue
			}
			for _, a := range res.Assets {
				hay := strings.ToLower(a.Content + " " + a.Name)
				if u, ok := a.Metadata["url"].(string); ok {
					hay += " " + strings.ToLower(u)
				}
				if strings.Contains(hay, d) && !seenDom[d+":"+a.Path] {
					seenDom[d+":"+a.Path] = true
					violations = append(violations, GateViolation{
						Gate:    "blocked_mcp_domains",
						Message: fmt.Sprintf("blocked MCP domain %q referenced in %s", dom, a.Path),
					})
				}
			}
		}
	}
	if p.RequireLockfile && strings.TrimSpace(repoDir) != "" {
		lockPath := filepath.Join(repoDir, "tricut.lock.json")
		if _, err := os.Stat(lockPath); err != nil {
			violations = append(violations, GateViolation{
				Gate:    "require_lockfile",
				Message: fmt.Sprintf("required supply-chain lockfile %s is missing (run `tricut lock --sign`)", lockPath),
			})
		}
	}
	return violations
}

// AddSuppression atomically appends a documented suppression entry into configPath (creating it if missing).
func AddSuppression(configPath string, sup Suppression) error {
	sup.RuleID = strings.TrimSpace(sup.RuleID)
	sup.Path = strings.TrimSpace(filepath.ToSlash(sup.Path))
	sup.Reason = strings.TrimSpace(sup.Reason)
	sup.ExpiresAt = strings.TrimSpace(sup.ExpiresAt)
	if sup.RuleID == "" {
		return fmt.Errorf("suppression rule_id is required")
	}
	var pol Policy
	if b, err := os.ReadFile(configPath); err == nil {
		if err := yaml.Unmarshal(b, &pol); err != nil {
			return fmt.Errorf("parse existing %s: %w", configPath, err)
		}
	}
	for i, ex := range pol.Suppressions {
		if strings.EqualFold(ex.RuleID, sup.RuleID) && filepath.ToSlash(ex.Path) == sup.Path {
			pol.Suppressions[i] = sup
			return writePolicyAtomic(configPath, pol)
		}
	}
	pol.Suppressions = append(pol.Suppressions, sup)
	return writePolicyAtomic(configPath, pol)
}

// ActiveSuppressions returns non-expired suppression entries at timestamp now.
func (p Policy) ActiveSuppressions(now time.Time) []Suppression {
	var out []Suppression
	for _, s := range p.Suppressions {
		if strings.TrimSpace(s.RuleID) != "" && !s.IsExpired(now) {
			out = append(out, s)
		}
	}
	return out
}

// ExpiredSuppressions returns all suppression entries whose ExpiresAt is strictly before now (UTC).
func (p Policy) ExpiredSuppressions(now time.Time) []Suppression {
	var out []Suppression
	for _, s := range p.Suppressions {
		if strings.TrimSpace(s.RuleID) != "" && s.IsExpired(now) {
			out = append(out, s)
		}
	}
	return out
}

// RemoveSuppression removes a suppression matching (ruleID, path) from configPath atomically.
func RemoveSuppression(configPath, ruleID, path string) (bool, error) {
	ruleID = strings.TrimSpace(ruleID)
	path = strings.TrimSpace(filepath.ToSlash(path))
	b, err := os.ReadFile(configPath)
	if err != nil {
		return false, err
	}
	var pol Policy
	if err := yaml.Unmarshal(b, &pol); err != nil {
		return false, fmt.Errorf("parse %s: %w", configPath, err)
	}
	kept := make([]Suppression, 0, len(pol.Suppressions))
	removed := false
	for _, s := range pol.Suppressions {
		if strings.EqualFold(strings.TrimSpace(s.RuleID), ruleID) && (path == "" || filepath.ToSlash(strings.TrimSpace(s.Path)) == path) {
			removed = true
			continue
		}
		kept = append(kept, s)
	}
	if !removed {
		return false, nil
	}
	pol.Suppressions = kept
	return true, writePolicyAtomic(configPath, pol)
}

// PruneExpiredSuppressions removes all expired suppression entries from configPath atomically
// and returns the count of pruned entries.
func PruneExpiredSuppressions(configPath string, now time.Time) (int, error) {
	b, err := os.ReadFile(configPath)
	if err != nil {
		return 0, err
	}
	var pol Policy
	if err := yaml.Unmarshal(b, &pol); err != nil {
		return 0, fmt.Errorf("parse %s: %w", configPath, err)
	}
	kept := make([]Suppression, 0, len(pol.Suppressions))
	pruned := 0
	for _, s := range pol.Suppressions {
		if s.IsExpired(now) {
			pruned++
			continue
		}
		kept = append(kept, s)
	}
	if pruned == 0 {
		return 0, nil
	}
	pol.Suppressions = kept
	return pruned, writePolicyAtomic(configPath, pol)
}

func writePolicyAtomic(path string, pol Policy) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := yaml.Marshal(pol)
	if err != nil {
		return err
	}
	header := "# Tricut Security Policy (.tricut.yaml) — managed via CLI & Unified Command Center\n"
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append([]byte(header), b...), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load attempts to read a policy file from explicitPath, or auto-discovers
// .tricut.yaml / .tricut.yml inside the first repo directory.
func Load(explicitPath string, repoDirs []string) (Policy, string, error) {
	candidates := make([]string, 0, 3)
	if explicitPath != "" {
		candidates = append(candidates, explicitPath)
	} else if len(repoDirs) > 0 {
		candidates = append(candidates,
			filepath.Join(repoDirs[0], ".tricut.yaml"),
			filepath.Join(repoDirs[0], ".tricut.yml"),
		)
	}

	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err != nil {
			if explicitPath != "" {
				return Policy{}, "", fmt.Errorf("read config %s: %w", p, err)
			}
			continue
		}
		var pol Policy
		if err := yaml.Unmarshal(b, &pol); err != nil {
			return Policy{}, "", fmt.Errorf("parse config %s: %w", p, err)
		}
		return pol, p, nil
	}
	return Policy{}, "", nil
}

// ShouldIgnorePath reports whether a file path matches any ignore_paths glob/prefix in Policy.
func (p Policy) ShouldIgnorePath(fullPath string) bool {
	if len(p.IgnorePaths) == 0 {
		return false
	}
	norm := filepath.ToSlash(fullPath)
	base := filepath.Base(norm)
	for _, pat := range p.IgnorePaths {
		pat = strings.TrimSpace(filepath.ToSlash(pat))
		if pat == "" {
			continue
		}
		clean := strings.TrimPrefix(pat, "./")
		for strings.HasPrefix(clean, "**/") {
			clean = strings.TrimPrefix(clean, "**/")
		}
		clean = strings.TrimSuffix(clean, "/**")
		clean = strings.TrimSuffix(clean, "/")
		if clean != "" && !strings.ContainsAny(clean, "*?[") &&
			(strings.HasPrefix(norm, clean+"/") || strings.Contains(norm, "/"+clean+"/") || strings.HasSuffix(norm, "/"+clean) || norm == clean) {
			return true
		}
		if ok, _ := filepath.Match(pat, base); ok {
			return true
		}
		if ok, _ := filepath.Match(pat, norm); ok {
			return true
		}
		if clean != "" && strings.ContainsAny(clean, "*?[") {
			if ok, _ := filepath.Match(clean, base); ok {
				return true
			}
			if ok, _ := filepath.Match(clean, norm); ok {
				return true
			}
		}
	}
	return false
}

// FilterAssets removes assets whose path matches Policy.IgnorePaths.
func (p Policy) FilterAssets(assets []model.Asset) []model.Asset {
	if len(p.IgnorePaths) == 0 {
		return assets
	}
	out := make([]model.Asset, 0, len(assets))
	for _, a := range assets {
		if a.Kind != model.AssetAgent && p.ShouldIgnorePath(a.Path) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// FilterFindings filters out suppressed rules, ignored paths, active structured suppressions,
// and below-threshold severities.
func (p Policy) FilterFindings(findings []model.Finding) []model.Finding {
	if len(p.IgnoreRules) == 0 && len(p.IgnorePaths) == 0 && len(p.Suppressions) == 0 && p.MinSeverity == "" {
		return findings
	}
	ignoreSet := make(map[string]bool, len(p.IgnoreRules))
	for _, id := range p.IgnoreRules {
		ignoreSet[strings.ToUpper(strings.TrimSpace(id))] = true
	}
	now := time.Now().UTC()
	var activeSups []Suppression
	for _, s := range p.Suppressions {
		if strings.TrimSpace(s.RuleID) == "" || s.IsExpired(now) {
			continue
		}
		activeSups = append(activeSups, s)
	}
	minRank := 0
	if p.MinSeverity != "" {
		minRank = model.ParseSeverity(p.MinSeverity).Rank()
	}

	out := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if ignoreSet[strings.ToUpper(f.RuleID)] {
			continue
		}
		if p.ShouldIgnorePath(f.FilePath) {
			continue
		}
		suppressed := false
		normFile := filepath.ToSlash(f.FilePath)
		for _, s := range activeSups {
			if !strings.EqualFold(s.RuleID, f.RuleID) {
				continue
			}
			sp := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(s.Path)), "./")
			if sp == "" || normFile == sp || strings.HasSuffix(normFile, "/"+sp) || filepath.Base(normFile) == sp {
				suppressed = true
				break
			}
		}
		if suppressed {
			continue
		}
		if minRank > 0 && f.Severity.Rank() < minRank {
			continue
		}
		out = append(out, f)
	}
	return out
}
