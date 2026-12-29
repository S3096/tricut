package scanner

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/S3096/tricut/internal/adapter"
	"github.com/S3096/tricut/internal/analyzer/agentguard"
	"github.com/S3096/tricut/internal/analyzer/agentxss"
	"github.com/S3096/tricut/internal/analyzer/authsurface"
	"github.com/S3096/tricut/internal/analyzer/bridgeguard"
	"github.com/S3096/tricut/internal/analyzer/browsersec"
	"github.com/S3096/tricut/internal/analyzer/ciagent"
	"github.com/S3096/tricut/internal/analyzer/githistory"
	"github.com/S3096/tricut/internal/analyzer/guardaudit"
	"github.com/S3096/tricut/internal/analyzer/hostperm"
	"github.com/S3096/tricut/internal/analyzer/ideext"
	"github.com/S3096/tricut/internal/analyzer/llmjudge"
	"github.com/S3096/tricut/internal/analyzer/mcpdrift"
	"github.com/S3096/tricut/internal/analyzer/mcpoauth"
	"github.com/S3096/tricut/internal/analyzer/mcpschema"
	"github.com/S3096/tricut/internal/analyzer/mcptransport"
	"github.com/S3096/tricut/internal/analyzer/memguard"
	"github.com/S3096/tricut/internal/analyzer/ragsec"
	"github.com/S3096/tricut/internal/analyzer/ruleengine"
	"github.com/S3096/tricut/internal/analyzer/sandboxguard"
	"github.com/S3096/tricut/internal/analyzer/script"
	"github.com/S3096/tricut/internal/analyzer/secret"
	"github.com/S3096/tricut/internal/analyzer/supplychain"
	"github.com/S3096/tricut/internal/analyzer/toolsquat"
	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/config"
	"github.com/S3096/tricut/internal/discovery"
	"github.com/S3096/tricut/internal/graph"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/sourcemask"
	"github.com/S3096/tricut/internal/version"
	"github.com/S3096/tricut/rules"
)

// Options controls a full Tricut scan pipeline execution.
type Options struct {
	HostMode   bool
	HomeDir    string
	RepoDirs   []string
	RulesDir   string
	ConfigPath string
	ProbeMCP   bool
	StagedOnly bool   // Scan strictly Git-staged files (`tricut scan --staged`)
	SinceRef   string // Scan strictly files changed since Git ref (`tricut scan --since <ref>`)
	GitHistory int    // Optional commit depth for Git history secret & rules-backdoor archaeology (0 disables)
	CheckOSV   supplychain.OSVOptions
	LLMJudge   llmjudge.Options
	Policy     *config.Policy // Optional pre-loaded policy override
}

// Run executes discovery, policy filtering, optional live read-only MCP introspection,
// built-in analyzers (Unicode steganography, multi-cloud secrets, multi-line script taint,
// MCP schema semantics), declarative YAML rules, Capability Attack Graph construction,
// Lethal Trifecta path enumeration, and Min-Cut hardening optimization.
func Run(opts Options) (model.ScanResult, error) {
	start := time.Now()

	for _, rdir := range opts.RepoDirs {
		info, err := os.Stat(rdir)
		if err != nil {
			return model.ScanResult{}, fmt.Errorf("repository path %q is not accessible: %w", rdir, err)
		}
		if !info.IsDir() {
			return model.ScanResult{}, fmt.Errorf("repository path %q is not a directory", rdir)
		}
	}

	var pol config.Policy
	if opts.Policy != nil {
		pol = *opts.Policy
	} else {
		loaded, _, err := config.Load(opts.ConfigPath, opts.RepoDirs)
		if err != nil {
			return model.ScanResult{}, err
		}
		pol = loaded
	}

	rulesDir := opts.RulesDir
	if rulesDir == "" && pol.CustomRulesDir != "" {
		rulesDir = pol.CustomRulesDir
	}

	eng, err := ruleengine.LoadFromFS(rules.FS, ".")
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("load built-in rules: %w", err)
	}
	if rulesDir != "" {
		if err := eng.AddFromDir(rulesDir); err != nil {
			return model.ScanResult{}, fmt.Errorf("load custom rules %s: %w", rulesDir, err)
		}
	}

	disc := discovery.NewDefaultEngine()
	assets, err := disc.Discover(adapter.Context{
		HostMode: opts.HostMode,
		HomeDir:  opts.HomeDir,
		RepoDirs: opts.RepoDirs,
		ProbeMCP: opts.ProbeMCP,
	})
	if err != nil {
		return model.ScanResult{}, fmt.Errorf("discovery failed: %w", err)
	}
	assets = pol.FilterAssets(assets)
	if opts.StagedOnly || strings.TrimSpace(opts.SinceRef) != "" {
		changed := make(map[string]bool)
		for _, rdir := range opts.RepoDirs {
			cset, derr := ResolveGitChangedFiles(rdir, opts.StagedOnly, opts.SinceRef)
			if derr != nil {
				return model.ScanResult{}, derr
			}
			for k := range cset {
				changed[k] = true
			}
		}
		assets = filterAssetsByChangedFiles(assets, changed)
	}

	scanAssets := prepareAssetsForAnalysis(assets)

	var findings []model.Finding
	findings = append(findings, eng.Evaluate(scanAssets)...)

	// Run deep analyzers concurrently across assets via a bounded worker pool while preserving deterministic order.
	if len(scanAssets) > 0 {
		perAsset := make([][]model.Finding, len(scanAssets))
		workers := runtime.GOMAXPROCS(0)
		if workers < 2 {
			workers = 2
		}
		if workers > len(scanAssets) {
			workers = len(scanAssets)
		}
		jobs := make(chan int, len(scanAssets))
		for i := range scanAssets {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		wg.Add(workers)
		for w := 0; w < workers; w++ {
			go func() {
				defer wg.Done()
				for idx := range jobs {
					a := scanAssets[idx]
					var local []model.Finding
					local = append(local, unicode.Analyze(a)...)
					local = append(local, secret.Analyze(a)...)
					local = append(local, script.Analyze(a)...)
					local = append(local, mcpschema.Analyze(a)...)
					local = append(local, mcpoauth.Analyze(a)...)
					local = append(local, mcptransport.Analyze(a)...)
					local = append(local, ragsec.Analyze(a)...)
					local = append(local, agentguard.Analyze(a)...)
					local = append(local, hostperm.Analyze(a)...)
					local = append(local, ideext.Analyze(a)...)
					local = append(local, memguard.Analyze(a)...)
					local = append(local, browsersec.Analyze(a)...)
					local = append(local, ciagent.Analyze(a)...)
					local = append(local, sandboxguard.Analyze(a)...)
					local = append(local, mcpdrift.Analyze(a)...)
					local = append(local, supplychain.Analyze(a)...)
					perAsset[idx] = local
				}
			}()
		}
		wg.Wait()

		for _, local := range perAsset {
			findings = append(findings, local...)
		}
		findings = append(findings, agentxss.AnalyzeAssets(scanAssets)...)
		findings = append(findings, toolsquat.AnalyzeAssets(scanAssets)...)
		findings = append(findings, guardaudit.AnalyzeAssets(scanAssets)...)
		findings = append(findings, authsurface.AnalyzeAssets(scanAssets)...)
		findings = append(findings, bridgeguard.AnalyzeAssets(scanAssets)...)
	}
	if opts.GitHistory > 0 {
		for _, repo := range opts.RepoDirs {
			findings = append(findings, githistory.AnalyzeRepo(context.Background(), repo, githistory.Options{MaxCommits: opts.GitHistory})...)
		}
	}
	if opts.CheckOSV.Enabled {
		findings = append(findings, supplychain.AnalyzeLiveOSV(context.Background(), opts.CheckOSV, assets)...)
	}
	if opts.LLMJudge.Enabled {
		findings = append(findings, llmjudge.Analyze(context.Background(), opts.LLMJudge, assets)...)
	}
	findings = deduplicateFindings(findings)
	findings = pol.FilterFindings(findings)

	gOut := graph.Analyze(assets, findings)

	mode := "repo"
	targets := append([]string(nil), opts.RepoDirs...)
	if opts.HostMode && len(opts.RepoDirs) > 0 {
		mode = "all"
		targets = append([]string{"host"}, targets...)
	} else if opts.HostMode {
		mode = "host"
		targets = []string{"host"}
	}

	var warnings []model.ScanWarning
	warnings = append(warnings, adapter.CollectConfigWarnings(assets)...)
	warnings = append(warnings, adapter.ScanRepoWalkWarnings(opts.RepoDirs)...)

	res := model.ScanResult{
		Tool:          "tricut",
		ToolVersion:   version.Version,
		Timestamp:     time.Now().UTC(),
		Mode:          mode,
		Targets:       targets,
		DurationMS:    time.Since(start).Milliseconds(),
		Assets:        assets,
		Findings:      findings,
		Warnings:      warnings,
		Graph:         gOut.Graph,
		TrifectaPaths: gOut.TrifectaPaths,
		MinCutPlan:    gOut.MinCutPlan,
	}
	res.Finalize()
	return res, nil
}

// LoadRuleEngine loads embedded rules plus optional external YAML rules.
func LoadRuleEngine(customDir string) (*ruleengine.Engine, error) {
	eng, err := ruleengine.LoadFromFS(rules.FS, ".")
	if err != nil {
		return nil, err
	}
	if customDir != "" {
		if err := eng.AddFromDir(customDir); err != nil {
			return nil, err
		}
	}
	return eng, nil
}

// prepareAssetsForAnalysis returns a shallow copy of assets with Rust inline unit-test
// modules (`#[cfg(test)]` / `#[test]`) space-masked (preserving exact line numbers) so
// production security rules never false-positive on synthetic Rust test fixtures.
func prepareAssetsForAnalysis(in []model.Asset) []model.Asset {
	out := make([]model.Asset, len(in))
	copy(out, in)
	for i := range out {
		out[i].Content = sourcemask.MaskRustPath(out[i].Path, out[i].Content)
	}
	return out
}

func deduplicateFindings(in []model.Finding) []model.Finding {
	seen := make(map[string]bool, len(in))
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		key := fmt.Sprintf("%s|%s|%d", f.RuleID, f.FilePath, f.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
