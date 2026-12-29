package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/S3096/tricut/internal/analyzer/llmjudge"
	"github.com/S3096/tricut/internal/analyzer/mcpschema"
	"github.com/S3096/tricut/internal/analyzer/supplychain"
	"github.com/S3096/tricut/internal/compliance"
	"github.com/S3096/tricut/internal/config"
	"github.com/S3096/tricut/internal/diff"
	"github.com/S3096/tricut/internal/history"
	"github.com/S3096/tricut/internal/hub"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/report"
	"github.com/S3096/tricut/internal/scanner"
	"github.com/S3096/tricut/internal/server"
)

func newScanCmd() *cobra.Command {
	var (
		hostMode      bool
		repoDirs      []string
		rulesDir      string
		probeMCP      bool
		format        string
		htmlOut       string
		demoMode      bool
		sarifOut      string
		cyclonedxOut  string
		mermaidOut    string
		dotOut        string
		graphmlOut    string
		cytoscapeOut  string
		junitOut      string
		gitlabCQOut   string
		badgeOut      string
		failOn        string
		noColor       bool
		enableLLM     bool
		llmEndpoint   string
		llmModel      string
		checkOSV      bool
		stagedOnly    bool
		sinceRef      string
		gitHistory    int
		recordHistory bool
		historyFile   string
		pushHub       string
		hubKey        string
		nodeName      string
	)

	cmd := &cobra.Command{
		Use:   "scan [repo-path...]",
		Short: "Audit host and/or repository AI agent configurations and compute Lethal Trifecta attack paths",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			effectiveRepos := make([]string, 0, len(repoDirs)+len(args))
			effectiveRepos = append(effectiveRepos, repoDirs...)
			effectiveRepos = append(effectiveRepos, args...)
			host, repos, err := resolveTargets(hostMode, effectiveRepos)
			if err != nil {
				return err
			}
			pol, cfgPath, polErr := config.Load(globalConfigPath, repos)
			if polErr == nil {
				if strings.TrimSpace(globalLangFlag) == "" && strings.TrimSpace(os.Getenv("TRICUT_LANG")) == "" && strings.TrimSpace(pol.Lang) != "" {
					lang = i18n.Resolve(pol.Lang)
				}
				if !cmd.Flags().Changed("fail-on") && strings.TrimSpace(failOn) == "" && strings.TrimSpace(pol.FailOn) != "" {
					failOn = strings.TrimSpace(pol.FailOn)
				}
			}
			res, err := scanner.Run(scanner.Options{
				HostMode:   host,
				RepoDirs:   repos,
				RulesDir:   rulesDir,
				ConfigPath: globalConfigPath,
				ProbeMCP:   probeMCP,
				StagedOnly: stagedOnly,
				SinceRef:   sinceRef,
				GitHistory: gitHistory,
				CheckOSV: supplychain.OSVOptions{
					Enabled:          checkOSV,
					CheckRegistryAge: checkOSV,
				},
				LLMJudge: llmjudge.Options{
					Enabled:  enableLLM,
					Endpoint: llmEndpoint,
					Model:    llmModel,
					APIKey:   os.Getenv("TRICUT_LLM_API_KEY"),
				},
			})
			if err != nil {
				return err
			}

			histPath := strings.TrimSpace(historyFile)
			if histPath == "" {
				histPath = history.DefaultFile
			}
			if recordHistory {
				primaryRepo := ""
				if len(repos) > 0 {
					primaryRepo = repos[0]
				}
				if _, err := history.Record(histPath, res, primaryRepo); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: could not record posture history to %s: %v\n", histPath, err)
				}
			}

			if strings.TrimSpace(pushHub) != "" {
				key := strings.TrimSpace(hubKey)
				if key == "" {
					key = os.Getenv("TRICUT_HUB_KEY")
				}
				if err := hub.PushScan(cmd.Context(), pushHub, key, nodeName, res); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed pushing telemetry to Tricut Hub %s: %v\n", pushHub, err)
				} else {
					fmt.Fprintf(os.Stderr, i18n.Pick(lang,
						"Pushed sanitized posture telemetry to Tricut Hub (%s)\n",
						"已将脱敏安全态势推送至 Tricut Hub 集群控制面（%s）\n"), pushHub)
				}
			}

			if htmlOut != "" {
				histEntries, _ := history.Load(histPath, 30)
				htmlBytes, err := report.RenderHTMLWithOptions(res, report.RenderHTMLOptions{
					DefaultLang: lang,
					LiveMode:    false,
					DemoMode:    demoMode,
					History:     histEntries,
				})
				if err != nil {
					return fmt.Errorf("render html report: %w", err)
				}
				if dir := filepath.Dir(htmlOut); dir != "" && dir != "." {
					_ = os.MkdirAll(dir, 0o755)
				}
				if err := os.WriteFile(htmlOut, htmlBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, i18n.Pick(lang,
					"Interactive bilingual HTML attack graph saved to %s\n",
					"中英双语交互式 HTML 攻击面报告已保存至 %s\n"), htmlOut)
			}

			if sarifOut != "" {
				sarifBytes, err := report.RenderSARIF(res)
				if err != nil {
					return fmt.Errorf("render sarif report: %w", err)
				}
				if err := os.WriteFile(sarifOut, sarifBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, i18n.Pick(lang,
					"SARIF 2.1.0 report saved to %s\n",
					"SARIF 2.1.0 报告已保存至 %s\n"), sarifOut)
			}

			if mermaidOut != "" {
				if err := os.WriteFile(mermaidOut, []byte(report.RenderMermaid(res)), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Mermaid attack graph saved to %s\n", mermaidOut)
			}

			if dotOut != "" {
				if err := os.WriteFile(dotOut, []byte(report.RenderDOT(res)), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Graphviz DOT graph saved to %s\n", dotOut)
			}

			if graphmlOut != "" {
				if err := os.WriteFile(graphmlOut, []byte(report.RenderGraphML(res)), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "GraphML 1.0 attack graph saved to %s\n", graphmlOut)
			}

			if cytoscapeOut != "" {
				cytoBytes, err := report.RenderCytoscapeJSON(res)
				if err != nil {
					return fmt.Errorf("render cytoscape json: %w", err)
				}
				if err := os.WriteFile(cytoscapeOut, cytoBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Cytoscape.js JSON attack graph saved to %s\n", cytoscapeOut)
			}

			if junitOut != "" {
				junitBytes, err := report.RenderJUnitXML(res)
				if err != nil {
					return fmt.Errorf("render junit xml: %w", err)
				}
				if err := os.WriteFile(junitOut, junitBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "JUnit XML report saved to %s\n", junitOut)
			}

			if gitlabCQOut != "" {
				cqBytes, err := report.RenderGitLabCodeQuality(res)
				if err != nil {
					return fmt.Errorf("render gitlab code quality json: %w", err)
				}
				if err := os.WriteFile(gitlabCQOut, cqBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "GitLab Code Quality JSON report saved to %s\n", gitlabCQOut)
			}

			if cyclonedxOut != "" {
				bomBytes, err := report.RenderCycloneDX(res)
				if err != nil {
					return fmt.Errorf("render cyclonedx ai-bom: %w", err)
				}
				if err := os.WriteFile(cyclonedxOut, bomBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, i18n.Pick(lang,
					"CycloneDX 1.6 AI-BOM saved to %s\n",
					"CycloneDX 1.6 AI-BOM 物料清单已保存至 %s\n"), cyclonedxOut)
			}

			if badgeOut != "" {
				svgBytes := report.RenderBadgeSVG(res, lang)
				if err := os.WriteFile(badgeOut, svgBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, i18n.Pick(lang,
					"SVG security posture badge saved to %s\n",
					"SVG 安全评级徽章已保存至 %s\n"), badgeOut)
			}

			switch strings.ToLower(format) {
			case "json":
				b, err := json.MarshalIndent(res, "", "  ")
				if err != nil {
					return err
				}
				fmt.Println(string(b))
			case "sarif":
				b, err := report.RenderSARIF(res)
				if err != nil {
					return err
				}
				fmt.Println(string(b))
			case "cyclonedx":
				b, err := report.RenderCycloneDX(res)
				if err != nil {
					return err
				}
				fmt.Println(string(b))
			case "mermaid":
				fmt.Print(report.RenderMermaid(res))
			case "dot":
				fmt.Print(report.RenderDOT(res))
			case "graphml":
				fmt.Print(report.RenderGraphML(res))
			case "cytoscape":
				b, err := report.RenderCytoscapeJSON(res)
				if err != nil {
					return err
				}
				fmt.Println(string(b))
			case "junit":
				b, err := report.RenderJUnitXML(res)
				if err != nil {
					return err
				}
				fmt.Print(string(b))
			case "gitlab-cq":
				b, err := report.RenderGitLabCodeQuality(res)
				if err != nil {
					return err
				}
				fmt.Println(string(b))
			default:
				report.RenderTerminal(os.Stdout, res, !noColor, lang)
			}

			if polErr == nil {
				if expired := pol.ExpiredSuppressions(time.Now().UTC()); len(expired) > 0 {
					fmt.Fprintf(cmd.ErrOrStderr(), "[TRICUT WARN] %d expired suppression(s) found in %s — run `tricut suppress prune` to clean up.\n", len(expired), cfgPath)
				}
				primaryDir := ""
				if len(repos) > 0 {
					primaryDir = repos[0]
				}
				if viols := pol.EvaluateGates(res, primaryDir); len(viols) > 0 {
					for _, v := range viols {
						fmt.Fprintf(cmd.ErrOrStderr(), "[POLICY GATE FAIL] (%s): %s\n", v.Gate, v.Message)
					}
					return fmt.Errorf("enterprise policy gate failed with %d violation(s)", len(viols))
				}
			}

			if failOn != "" {
				threshold := model.ParseSeverity(failOn).Rank()
				for _, f := range res.Findings {
					if f.Severity.Rank() >= threshold {
						return &exitCodeError{code: 2, silent: true}
					}
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&hostMode, "host", false, "Scan local workstation AI agent configs (~/.claude, ~/.cursor, ~/.openclaw, etc.)")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to scan (defaults to current directory if --host is false)")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Optional directory containing custom Nuclei-style YAML rules")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Perform read-only JSON-RPC tools/list introspection on HTTP MCP endpoints")
	cmd.Flags().StringVar(&format, "format", "terminal", "Primary stdout format: terminal | json | sarif | cyclonedx | mermaid | dot | graphml | cytoscape | junit | gitlab-cq")
	cmd.Flags().StringVar(&htmlOut, "html", "", "Write self-contained bilingual interactive HTML console to path")
	cmd.Flags().BoolVar(&demoMode, "demo-mode", false, "Include interactive offline Runtime Shield & HITL approval sandbox in --html output (ideal for GitHub Pages demos)")
	cmd.Flags().StringVar(&sarifOut, "sarif", "", "Write SARIF 2.1.0 report to path")
	cmd.Flags().StringVar(&cyclonedxOut, "cyclonedx", "", "Write CycloneDX 1.6 AI-BOM JSON inventory to path")
	cmd.Flags().StringVar(&mermaidOut, "mermaid", "", "Write Mermaid flowchart attack graph to path")
	cmd.Flags().StringVar(&dotOut, "dot", "", "Write Graphviz DOT attack graph to path")
	cmd.Flags().StringVar(&graphmlOut, "graphml", "", "Write GraphML 1.0 attack graph (Gephi/Cytoscape/NetworkX) to path")
	cmd.Flags().StringVar(&cytoscapeOut, "cytoscape", "", "Write Cytoscape.js JSON attack graph with choke-point centrality to path")
	cmd.Flags().StringVar(&junitOut, "junit", "", "Write JUnit XML CI test report to path")
	cmd.Flags().StringVar(&gitlabCQOut, "gitlab-cq", "", "Write GitLab Code Quality (Code Climate) JSON report to path")
	cmd.Flags().StringVar(&badgeOut, "badge", "", "Write Shields-style SVG security posture badge to path")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit with code 2 if any finding meets or exceeds severity (critical|high|medium|low)")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")
	cmd.Flags().BoolVar(&enableLLM, "llm-judge", false, "Enable opt-in LLM semantic judge via OpenAI-compatible or local Ollama endpoint")
	cmd.Flags().StringVar(&llmEndpoint, "llm-endpoint", "http://127.0.0.1:11434/v1/chat/completions", "OpenAI-compatible / Ollama chat completions URL for --llm-judge")
	cmd.Flags().StringVar(&llmModel, "llm-model", "qwen2.5-coder:7b", "Model name for --llm-judge (reads optional TRICUT_LLM_API_KEY)")
	cmd.Flags().BoolVar(&checkOSV, "check-osv", false, "Opt-in live supply-chain check via OSV.dev CVEs & npm/PyPI publish-age slopsquatting detection")
	cmd.Flags().BoolVar(&stagedOnly, "staged", false, "Scan strictly Git-staged files (`git diff --cached`) for ultra-fast pre-commit gating")
	cmd.Flags().StringVar(&sinceRef, "since", "", "Scan strictly files changed since Git ref (e.g. origin/main or HEAD~1)")
	cmd.Flags().IntVar(&gitHistory, "git-history", 0, "Opt-in Git commit archaeology depth (e.g. 50) scanning recent commits for deleted secrets & AI rules backdoors")
	cmd.Flags().BoolVar(&recordHistory, "record-history", false, "Append scan posture snapshot to .tricut/history.jsonl for trend tracking")
	cmd.Flags().StringVar(&historyFile, "history-file", history.DefaultFile, "Path to JSONL posture history timeline file")
	cmd.Flags().StringVar(&pushHub, "push-hub", "", "Optional Tricut Hub URL (e.g. http://127.0.0.1:8780) to upload sanitized posture telemetry")
	cmd.Flags().StringVar(&hubKey, "hub-key", "", "Optional X-Tricut-Hub-Key API key for --push-hub (also reads TRICUT_HUB_KEY)")
	cmd.Flags().StringVar(&nodeName, "node-name", "", "Optional node/repository identifier when uploading to --push-hub")
	return cmd
}

func newUpCmd() *cobra.Command {
	return buildUnifiedConsoleCmd(
		"up",
		"Launch the all-in-one Tricut Unified Security Command Center (Attack Graph, Fix, Compliance, Runtime/LLM Gateway, Red-Team, Fleet Hub & Toolkit)",
		[]string{"console", "app", "serve"},
	)
}

func newUICmd() *cobra.Command {
	return buildUnifiedConsoleCmd(
		"ui",
		"Launch the local loopback-only Tricut Unified Security Command Center (same unified single-port portal as `tricut up`)",
		nil,
	)
}

func buildUnifiedConsoleCmd(use, short string, aliases []string) *cobra.Command {
	var (
		hostMode     bool
		repoDirs     []string
		rulesDir     string
		probeMCP     bool
		port         int
		snapshotDir  string
		proxyLog     string
		approvalFile string
		historyFile  string
		hubDir       string
		hubKey       string
		demoMode     bool
	)
	cmd := &cobra.Command{
		Use:     use,
		Aliases: aliases,
		Short:   short,
		RunE: func(cmd *cobra.Command, args []string) error {
			effectiveRepos := append(append([]string(nil), repoDirs...), args...)
			if demoMode && !hostMode && len(effectiveRepos) == 0 {
				if fi, err := os.Stat("benchmarks/vulnerable-fixtures"); err == nil && fi.IsDir() {
					effectiveRepos = []string{"benchmarks/vulnerable-fixtures"}
				}
			}
			host, repos, err := resolveTargets(hostMode, effectiveRepos)
			if err != nil {
				return err
			}
			key := strings.TrimSpace(hubKey)
			if key == "" {
				key = os.Getenv("TRICUT_HUB_KEY")
			}
			return server.ServeWithContext(cmd.Context(), port, server.ServerOptions{
				Scan: scanner.Options{
					HostMode:   host,
					RepoDirs:   repos,
					RulesDir:   rulesDir,
					ConfigPath: globalConfigPath,
					ProbeMCP:   probeMCP,
				},
				DefaultLang:  activeLang(),
				SnapshotDir:  snapshotDir,
				ProxyLog:     proxyLog,
				ApprovalFile: approvalFile,
				HistoryFile:  historyFile,
				HubDataDir:   hubDir,
				HubAPIKey:    key,
				DemoMode:     demoMode,
			})
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Scan local workstation AI agent configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to scan")
	cmd.Flags().BoolVar(&demoMode, "demo", false, "Launch all-in-one showcase mode (loads built-in vulnerable fixtures + 4-node Fleet Hub + live HITL/Runtime telemetry in memory)")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Optional custom YAML rules directory")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Perform read-only live MCP tools/list probing")
	cmd.Flags().IntVarP(&port, "port", "p", 8765, "Local loopback port (127.0.0.1)")
	cmd.Flags().StringVar(&snapshotDir, "snapshot-dir", ".tricut/snapshots", "Directory for live UI fix/restore snapshots")
	cmd.Flags().StringVar(&proxyLog, "proxy-log", "", "Optional JSONL audit log from `tricut proxy --audit-log` for live Runtime Shield streaming")
	cmd.Flags().StringVar(&approvalFile, "approval-file", "", "Optional shared JSON approval queue for `tricut proxy --policy approve` HITL web approvals")
	cmd.Flags().StringVar(&historyFile, "history-file", history.DefaultFile, "Optional JSONL posture history file (.tricut/history.jsonl) for trend chart")
	cmd.Flags().StringVar(&hubDir, "hub-dir", ".tricut/hub", "Directory for embedded Fleet Hub JSONL persistence")
	cmd.Flags().StringVar(&hubKey, "hub-key", "", "Optional X-Tricut-Hub-Key ingest secret for external --push-hub uploads (also reads TRICUT_HUB_KEY)")
	return cmd
}

func newDiffCmd() *cobra.Command {
	var (
		baselinePath string
		headPath     string
		sarifMode    bool
		hostMode     bool
		repoDirs     []string
		rulesDir     string
		probeMCP     bool
		failOn       string
		asJSON       bool
	)
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare current scan (or --head SARIF) against a JSON or SARIF 2.1.0 baseline for PR regression gating",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			var baseline model.ScanResult
			var err error
			if sarifMode || strings.HasSuffix(strings.ToLower(baselinePath), ".sarif") {
				baseline, err = diff.LoadSARIF(baselinePath)
			} else {
				baseline, err = diff.LoadBaseline(baselinePath)
			}
			if err != nil {
				return err
			}
			var current model.ScanResult
			if strings.TrimSpace(headPath) != "" {
				if sarifMode || strings.HasSuffix(strings.ToLower(headPath), ".sarif") {
					current, err = diff.LoadSARIF(headPath)
				} else {
					current, err = diff.LoadBaseline(headPath)
				}
				if err != nil {
					return err
				}
			} else {
				effectiveRepos := append(append([]string(nil), repoDirs...), args...)
				host, repos, rerr := resolveTargets(hostMode, effectiveRepos)
				if rerr != nil {
					return rerr
				}
				current, err = scanner.Run(scanner.Options{
					HostMode:   host,
					RepoDirs:   repos,
					RulesDir:   rulesDir,
					ConfigPath: globalConfigPath,
					ProbeMCP:   probeMCP,
				})
				if err != nil {
					return err
				}
			}
			rep := diff.Compare(baselinePath, baseline, current)
			if asJSON {
				b, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"Tricut Baseline Diff (%s)\n  Score: %d -> %d (%+d) | Trifecta: %d -> %d | New: %d | Resolved: %d | Unchanged: %d\n",
					"Tricut 基线增量对比（%s）\n  安全分：%d -> %d (%+d) | 致命三角链：%d -> %d | 新增风险：%d | 已修复：%d | 存量未变：%d\n"),
					baselinePath, rep.ScoreBefore, rep.ScoreAfter, rep.ScoreDelta,
					rep.TrifectaBefore, rep.TrifectaAfter, len(rep.NewFindings), len(rep.ResolvedFindings), rep.UnchangedCount)
				for i, f := range rep.NewFindings {
					fmt.Fprintf(cmd.OutOrStdout(), "  + %d. [%s] %s (%s) — %s\n",
						i+1, i18n.SeverityLabel(lang, string(f.Severity)),
						i18n.Pick(lang, f.Title, f.TitleZH), f.RuleID, f.FilePath)
				}
			}
			if failOn != "" {
				threshold := model.ParseSeverity(failOn).Rank()
				for _, f := range rep.NewFindings {
					if f.Severity.Rank() >= threshold {
						return &exitCodeError{code: 2, silent: true}
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&baselinePath, "baseline", "b", "", "Path to baseline JSON or SARIF 2.1.0 report (required)")
	cmd.Flags().StringVar(&headPath, "head", "", "Optional path to head JSON/SARIF report (omit to run a live scan)")
	cmd.Flags().BoolVar(&sarifMode, "sarif", false, "Parse --baseline (and --head) as SARIF 2.1.0 reports")
	_ = cmd.MarkFlagRequired("baseline")
	cmd.Flags().BoolVar(&hostMode, "host", false, "Include host configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to scan")
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Optional custom rules directory")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Probe live HTTP MCP servers")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "Exit 2 only if a NEW finding meets or exceeds severity")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output diff report as JSON")
	return cmd
}

func newBatchCmd() *cobra.Command {
	var (
		rulesDir string
		probeMCP bool
		asJSON   bool
		htmlOut  string
		workers  int
	)
	cmd := &cobra.Command{
		Use:   "batch <dir1> [dir2...]",
		Short: "Concurrently audit multiple repositories and output an aggregate Markdown, JSON, or HTML leaderboard",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			wCount := workers
			if wCount <= 0 {
				wCount = runtime.NumCPU()
			}
			if wCount > 16 {
				wCount = 16
			}
			if wCount > len(args) {
				wCount = len(args)
			}
			if wCount < 1 {
				wCount = 1
			}

			rows := make([]report.BatchRow, len(args))
			errs := make([]error, len(args))
			jobs := make(chan int, len(args))
			for i := range args {
				jobs <- i
			}
			close(jobs)

			var wg sync.WaitGroup
			for w := 0; w < wCount; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for idx := range jobs {
						abs, err := filepath.Abs(args[idx])
						if err != nil {
							errs[idx] = err
							continue
						}
						res, err := scanner.Run(scanner.Options{
							RepoDirs:   []string{abs},
							RulesDir:   rulesDir,
							ConfigPath: globalConfigPath,
							ProbeMCP:   probeMCP,
						})
						if err != nil {
							errs[idx] = err
							continue
						}
						rows[idx] = report.BatchRow{
							Repo:      filepath.Base(abs),
							Score:     res.Score,
							Grade:     res.Grade,
							Assets:    res.Summary.TotalAssets,
							Findings:  res.Summary.TotalFindings,
							Critical:  res.Summary.BySeverity["critical"],
							High:      res.Summary.BySeverity["high"],
							Medium:    res.Summary.BySeverity["medium"],
							Low:       res.Summary.BySeverity["low"],
							Trifectas: res.Summary.TrifectaPathCount,
							MinCut:    len(res.MinCutPlan.Actions),
						}
					}
				}()
			}
			wg.Wait()
			for _, err := range errs {
				if err != nil {
					return err
				}
			}

			if htmlOut != "" {
				b, err := report.RenderBatchHTML(rows, lang)
				if err != nil {
					return err
				}
				if err := os.WriteFile(htmlOut, b, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, i18n.Pick(lang,
					"Organization HTML leaderboard saved to %s\n",
					"多仓库组织安全排行榜 HTML 已保存至 %s\n"), htmlOut)
			}
			if asJSON {
				b, _ := json.MarshalIndent(rows, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), "| Repository | Score | Grade | Assets | Findings | Critical | High | Trifecta Chains | Min-Cut Fixes |")
			fmt.Fprintln(cmd.OutOrStdout(), "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
			for _, r := range rows {
				fmt.Fprintf(cmd.OutOrStdout(), "| `%s` | %d/100 | **%s** | %d | %d | %d | %d | %d | %d |\n",
					r.Repo, r.Score, r.Grade, r.Assets, r.Findings, r.Critical, r.High, r.Trifectas, r.MinCut)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Optional custom YAML rules directory")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Probe live HTTP MCP servers")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output aggregate summary as JSON")
	cmd.Flags().StringVar(&htmlOut, "html", "", "Write self-contained multi-repo leaderboard HTML to path")
	cmd.Flags().IntVar(&workers, "workers", 0, "Concurrent repository scan workers (defaults to CPU count, max 16)")
	return cmd
}

func newVetCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "vet <skill-dir-or-file-or-mcp-url>",
		Short: "Pre-installation safety gate for untrusted AI skills, repos, or remote MCP servers (SAFE / REVIEW / BLOCK)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := strings.TrimSpace(args[0])
			lower := strings.ToLower(target)
			if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "demo://") {
				rep, err := mcpschema.ProbeHTTP(cmd.Context(), target, 10*time.Second)
				if err != nil {
					return err
				}
				verdict := "SAFE"
				crit, high := 0, 0
				for _, f := range rep.Findings {
					if f.Severity == model.SeverityCritical {
						crit++
					} else if f.Severity == model.SeverityHigh {
						high++
					}
				}
				if crit > 0 || rep.RiskScore < 60 {
					verdict = "BLOCK"
				} else if high > 0 || len(rep.Findings) > 0 {
					verdict = "REVIEW"
				}
				if asJSON {
					b, _ := json.MarshalIndent(map[string]any{
						"target": target, "kind": "remote_mcp", "verdict": verdict,
						"score": rep.RiskScore, "findings": len(rep.Findings), "report": rep,
					}, "", "  ")
					fmt.Fprintln(cmd.OutOrStdout(), string(b))
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "[TRICUT VET: %s] %s — score=%d/100 tools=%d findings=%d (critical=%d high=%d)\n",
						verdict, target, rep.RiskScore, len(rep.Tools), len(rep.Findings), crit, high)
				}
				if verdict == "BLOCK" {
					return fmt.Errorf("pre-install vetting BLOCKED %s (%d critical finding(s))", target, crit)
				}
				return nil
			}

			absPath, err := filepath.Abs(target)
			if err != nil {
				return err
			}
			fi, err := os.Stat(absPath)
			if err != nil {
				return fmt.Errorf("vet target %s: %w", target, err)
			}
			scanDir := absPath
			if !fi.IsDir() {
				tmpDir, terr := os.MkdirTemp("", "tricut-vet-*")
				if terr != nil {
					return terr
				}
				defer os.RemoveAll(tmpDir)
				raw, rerr := os.ReadFile(absPath)
				if rerr != nil {
					return rerr
				}
				if werr := os.WriteFile(filepath.Join(tmpDir, filepath.Base(absPath)), raw, 0o600); werr != nil {
					return werr
				}
				scanDir = tmpDir
			}

			res, err := scanner.Run(scanner.Options{RepoDirs: []string{scanDir}, ConfigPath: globalConfigPath})
			if err != nil {
				return err
			}
			crit := res.Summary.BySeverity["critical"]
			high := res.Summary.BySeverity["high"]
			verdict := "SAFE"
			if crit > 0 || len(res.TrifectaPaths) > 0 || res.Score < 60 {
				verdict = "BLOCK"
			} else if high > 0 || len(res.Findings) > 0 {
				verdict = "REVIEW"
			}
			if asJSON {
				b, _ := json.MarshalIndent(map[string]any{
					"target": target, "kind": "local_skill_or_repo", "verdict": verdict,
					"score": res.Score, "grade": res.Grade, "findings": len(res.Findings),
					"critical": crit, "high": high, "trifecta_chains": len(res.TrifectaPaths),
					"report": res,
				}, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "[TRICUT VET: %s] %s — score=%d/100 (%s) assets=%d findings=%d (critical=%d high=%d) trifecta=%d\n",
					verdict, target, res.Score, res.Grade, res.Summary.TotalAssets, len(res.Findings), crit, high, len(res.TrifectaPaths))
			}
			if verdict == "BLOCK" {
				return fmt.Errorf("pre-install vetting BLOCKED %s (score=%d/100 critical=%d trifecta=%d)", target, res.Score, crit, len(res.TrifectaPaths))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output pre-install vetting verdict as structured JSON")
	return cmd
}

func newExplainCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "explain <RULE-ID>",
		Short: "Offline bilingual encyclopedia explaining any Tricut rule ID, CVE, OWASP ASI & MITRE ATLAS mapping",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			query := strings.ToUpper(strings.TrimSpace(args[0]))
			lang := activeLang()
			eng, err := scanner.LoadRuleEngine("")
			if err != nil {
				return err
			}
			for _, r := range eng.Rules() {
				if strings.ToUpper(r.ID) == query || strings.HasPrefix(strings.ToUpper(r.ID), query) {
					atlas := compliance.MITREATLASTags(r.Info.OWASPASI)
					if asJSON {
						b, _ := json.MarshalIndent(map[string]any{
							"id": r.ID, "name": r.Info.Name, "name_zh": r.Info.NameZH,
							"severity": r.Info.Severity, "cvss": r.Info.CVSS,
							"cve": r.Info.CVE, "owasp_asi": r.Info.OWASPASI, "mitre_atlas": atlas,
							"cwe": r.Info.CWE, "description": r.Info.Description, "description_zh": r.Info.DescriptionZH,
							"autofix_id": r.Remediation.AutoFixID, "remediation": r.Remediation.Summary, "remediation_zh": r.Remediation.SummaryZH,
						}, "", "  ")
						fmt.Fprintln(cmd.OutOrStdout(), string(b))
						return nil
					}
					fmt.Fprintf(cmd.OutOrStdout(), "%s [%s | CVSS %.1f]\n  Title      : %s\n  OWASP ASI  : %s\n  MITRE ATLAS: %s\n  CWE        : %s\n  AutoFix ID : %s\n  Summary    : %s\n  Remediation: %s\n",
						r.ID, strings.ToUpper(r.Info.Severity), r.Info.CVSS,
						i18n.Pick(lang, r.Info.Name, r.Info.NameZH),
						strings.Join(r.Info.OWASPASI, ", "),
						strings.Join(atlas, ", "),
						strings.Join(r.Info.CWE, ", "),
						r.Remediation.AutoFixID,
						strings.TrimSpace(i18n.Pick(lang, r.Info.Description, r.Info.DescriptionZH)),
						strings.TrimSpace(i18n.Pick(lang, r.Remediation.Summary, r.Remediation.SummaryZH)),
					)
					return nil
				}
			}
			// Fallback built-in deep analyzer & runtime rule catalog
			builtinExplain := map[string]struct {
				title, desc, rem string
				asi              []string
			}{
				"TRICUT-TRANS-001":   {"MCP Streamable HTTP Wildcard CORS+Credentials / Disabled DNS Rebinding (CVE-2026-48989)", "Permissive CORS or disabled Origin protection enables cross-origin browser hijacking of local MCP servers.", "Enable DNS rebinding protection and restrict CORS allow_origins to explicit trusted origins.", []string{"ASI07", "ASI02"}},
				"TRICUT-TRANS-004":   {"MCP HTTP Gateway Wildcard CORS Without Origin/Host Protection", "Exposing MCP tool-execution HTTP routes with wildcard CORS and no Origin/Host validation lets arbitrary browser tabs invoke local MCP tools and read responses.", "Restrict CORS allow_origins to explicit trusted origins and enforce Origin/Host header checks plus auth middleware.", []string{"ASI07", "ASI02"}},
				"TRICUT-TRANS-005":   {"OAuth 2.1 DCR Unvalidated redirect_uri Scheme (`javascript:` XSS)", "Accepting arbitrary URL schemes (e.g., pydantic.AnyUrl) in OAuth 2.1 Dynamic Client Registration or passing redirect_url directly to window.location.replace/assign enables same-origin XSS.", "Validate redirect_uris strictly against http/https schemes (AnyHttpUrl / new URL().protocol allowlist) on both backend DCR and frontend consent flows.", []string{"ASI03"}},
				"TRICUT-ASYM-001":    {"Self-Derived SSRF Guard Sibling Bypass or Fail-Open Metadata Check", "A repository establishes an SSRF/cloud-metadata guard yet either fails open on parse/resolution errors or leaves a sibling HTTP fetch function unguarded with default redirects.", "Route all outbound HTTP calls through the SSRF-guarded helper with fail-closed parsing and per-hop IP/redirect validation.", []string{"ASI02"}},
				"TRICUT-ASYM-002":    {"MCP Transport Security Guard Bypassed by Sibling REST Routes & Wildcard CORS", "Application applies Origin/DNS-rebinding protection to MCP endpoints while mounting sibling tool/API routes under global wildcard CORS without transport security.", "Attach the MCP transport security dependency to all sibling REST/tool routes and replace wildcard CORS with a loopback allowlist.", []string{"ASI02", "ASI07"}},
				"TRICUT-ASYM-003":    {"Electron setWindowOpenHandler Unvalidated shell.openExternal() Protocol Bypass", "Passing unvalidated URLs from Electron setWindowOpenHandler directly to shell.openExternal() bypasses http:/https:/mailto: allowlists and enables file:// or OS URI scheme abuse.", "Validate parsed URL protocols strictly against http:, https:, and mailto: inside setWindowOpenHandler before calling shell.openExternal().", []string{"ASI01", "ASI05"}},
				"TRICUT-ASYM-004":    {"MCP Tool Client-Controllable SSRF Guard Override or Unfiltered Browser Context Dict", "MCP tool exposes caller-controllable redirect override parameters bypassing active private-IP SSRF blocking, or merges an unfiltered user options dict into browser context constructors.", "Pin safe/manual redirect enforcement inside MCP tools and filter browser context options through a strict key allowlist.", []string{"ASI02", "ASI05"}},
				"TRICUT-ASYM-005":    {"Scheme-Only Validation on Client Network MCP Config or Headless Browser SSRF Asymmetry", "Client-supplied network MCP URLs are validated only by scheme (omitting the repository's SSRF guard), or headless browser scrapers navigate without matching requests response-hook SSRF checks.", "Apply the repository's private-IP SSRF guard and connect-time DNS pinning to all client MCP URLs and headless browser routes.", []string{"ASI02"}},
				"TRICUT-ASYM-006":    {"Incomplete MCP Stdio Launcher Allowlist (Unfiltered/Partial Env Denylist or Basename-Only Check)", "MCP stdio validator checks command names via basename extraction without rejecting path separators, forwards unfiltered env dicts, or uses an incomplete env denylist with unconstrained interpreter args/cwd.", "Reject path separators in command names, resolve allowlisted binaries from a fixed system PATH, constrain args/cwd, and enforce an explicit env key allowlist.", []string{"ASI02", "ASI04", "ASI05"}},
				"TRICUT-ASYM-007":    {"Cross-Domain Symmetric Ciphertext Confusion Across Unauthenticated Gateway Routes", "Shared symmetric encrypt/decrypt helpers without AEAD associated data (AAD) or per-purpose key derivation allow ciphertext from an unauthenticated sealing route to authenticate against a sibling route.", "Bind domain-separation AAD (or HKDF purpose-derived subkeys), enforce standard auth middleware on all routes, and fail closed on schema mismatches.", []string{"ASI03"}},
				"TRICUT-ASYM-008":    {"Agent Shell Permission-Parser Bypass (Windows cmd /c Quoting Differential or printf -v)", "Shell read-only classifier validates Windows cmd /c commands with a POSIX parser without rejecting single quotes, or allows printf without blocking -v variable mutation.", "Avoid cmd /c shell wrappers (or reject single quotes and cmd metacharacters globally) and explicitly block printf -v in read-only allowlists.", []string{"ASI02", "ASI05"}},
				"TRICUT-ASYM-009":    {"Asymmetric Path-Traversal Validation Between Upload and Download File Managers", "File storage manager enforces canonical root containment on read/download paths while its sibling upload/save method joins caller path segments directly into a write sink.", "Validate both upload and download paths through one shared canonical root-containment check (normalize().startsWith / realpath / filepath.Rel).", []string{"ASI05"}},
				"TRICUT-ASYM-010":    {"Unhardened Host-Side Git Execution on Agent-Writable Workspace", "Sibling helper hardens host-side git commands with core.hooksPath=/dev/null or GIT_CONFIG_NOSYSTEM=1, while another git invocation omits hook/fsmonitor/sshCommand hardening.", "Route all host-side git executions through one hardened wrapper setting core.hooksPath=/dev/null, core.fsmonitor=false, core.sshCommand=false, and GIT_CONFIG_NOSYSTEM=1.", []string{"ASI05"}},
				"TRICUT-ASYM-011":    {"Unbounded Subprocess CLI Argument Slice Unpacking (Flag / Plugin Injection)", "Caller-supplied string slice is unpacked directly into subprocess argv after an option flag without rejecting - prefixes, enum allowlisting, or -- end-of-options separation.", "Validate every element against a strict allowlist (or reject leading '-') and separate positional operands with -- where supported.", []string{"ASI02", "ASI05"}},
				"TRICUT-ASYM-012":    {"Go Asymmetric Egress / SSRF Dialer Guard Bypass (http.DefaultClient / Unguarded http.Client)", "A Go repository defines a custom SSRF / private-IP egress guard (net.Dialer.Control / DialContext / CheckRedirect), yet a sibling function calls http.DefaultClient, http.Get/Post, or an unguarded &http.Client{} with a dynamic URL.", "Route all outbound Go HTTP calls through the repository's SSRF-hardened client with connect-time IP pinning and fail-closed CheckRedirect validation.", []string{"ASI02"}},
				"TRICUT-AUTH-001":    {"Cross-Route Auth Consistency Bypass or Proxy-Wasm Fail-Open Filter", "FastAPI route trusts raw X-User-ID bypassing Depends(auth), Spring MVC auth interceptor leaves sibling @RestController prefixes unprotected without SecurityFilterChain, or Go Proxy-Wasm filter fails open to ActionContinue on panic.", "Apply deny-by-default global authentication (Depends / SecurityFilterChain /**) and use fail-closed named returns with explicit url.Parse error checks in Proxy-Wasm filters.", []string{"ASI03", "ASI07"}},
				"TRICUT-AUTH-002":    {"Go Web Framework Cross-Route Auth Middleware or Inline Authz Helper Asymmetry", "Sibling routes on a Go Gin/Hertz/Echo/Fiber/net/http router (or sibling handlers in the same Go package) enforce authentication/authorization middleware or helpers, while an exposed mutating/API endpoint omits them.", "Protect all authenticated routes via group-level .Use(authMiddleware) or call the repository's authorization helper consistently at the entry of every handler.", []string{"ASI03"}},
				"TRICUT-BRIDGE-001":  {"Local Agent/Browser Bridge Weak or Permissive WebSocket Authentication", "A local Rust/TS/Go WebSocket bridge daemon defaults to Warn/None/permissive auth mode or spawns host processes from an unauthenticated WebSocket listener, enabling CSWSH and local privilege escalation.", "Enforce fail-closed bearer/session token verification by default, validate Origin strictly during WebSocket upgrades, and block unauthenticated host binary launches.", []string{"ASI03", "ASI07"}},
				"TRICUT-BRIDGE-002":  {"Windows PowerShell Unicode Smart-Quote Escaping Differential (U+2018-U+201B Injection)", "Host daemon builds a PowerShell -Command string while escaping only ASCII single quotes (' -> '') or interpolating dynamic variables directly, allowing Unicode smart quotes (U+2018-U+201B) to break out and execute commands.", "Pass dynamic inputs via environment variables ($env:ARG) or UTF-16LE Base64 -EncodedCommand (or use native OS APIs instead of spawning PowerShell).", []string{"ASI02", "ASI05"}},
				"TRICUT-BRIDGE-003":  {"Browser Automation Bridge Incomplete Protocol Blocklist (Missing file:) or Unfiltered BiDi/CDP Forwarding", "Browser bridge maintains a scheme denylist (javascript:/chrome:/about:) that omits file:, or forwards raw caller-supplied WebDriver BiDi/CDP method names without a method allowlist.", "Enforce a strict http:/https: scheme allowlist (or block file: across all tab/CDP guards) and restrict BiDi/CDP passthrough to an explicit tab-scoped method allowlist.", []string{"ASI02", "ASI05"}},
				"TRICUT-SANDBOX-001": {"Custom Python AST Sandbox Missing Dunder Attribute & Builtin Introspection Guards", "Custom Python AST interpreter evaluates ast.Attribute via getattr without rejecting _-prefixed dunder attributes or exposes getattr/setattr/type/vars/globals in safe builtins.", "Reject all _-prefixed attributes in ast.Attribute evaluation, strip introspection builtins, or isolate untrusted execution in an OS container/microVM.", []string{"ASI05"}},
				"TRICUT-SANDBOX-002": {"Unsandboxed JVM Script Engine (Nashorn / GraalVM Polyglot) Enables OS RCE", "JVM workflow engine evaluates dynamic scripts with GraalVM allowAllAccess(true)/HostAccess.ALL or Nashorn/JSR-223 without ClassFilter and --no-java restrictions.", "Set allowAllAccess(false), disable HostAccess/IO/Process creation on GraalVM, enforce ClassFilter + --no-java on Nashorn, or isolate scripts in a container/microVM.", []string{"ASI05"}},
				"TRICUT-SANDBOX-003": {"Unrestricted Deno Child Process (--allow-all / -A) Inside Code-Evaluation Service", "HTTP/FaaS code-execution runner launches a child Deno process with --allow-all or -A on dynamic user scripts, defeating sandbox permission boundaries.", "Remove --allow-all/-A flags, deny run/env/net/write permissions, and execute untrusted code inside a read-only network-isolated sandbox container.", []string{"ASI05"}},
				"TRICUT-XSS-002":     {"Markdown Code-Fence Breakout in HITL Approval / Tool-Parameter HTML Renderer", "Interpolating unescaped JSON.stringify(...) into a triple-backtick Markdown fence rendered via dangerouslySetInnerHTML/v-html lets tool arguments break out and spoof approval dialogs even with DOMPurify.", "Render untrusted JSON tool parameters as plain escaped text inside <pre><code> instead of Markdown HTML.", []string{"ASI01", "ASI09"}},
				"TRICUT-XSS-003":     {"Browser Extension HITL Approval Overlay in Open Shadow DOM Without event.isTrusted", "Content script mounts a confirmation/approval overlay in an open Shadow DOM without verifying event.isTrusted, letting untrusted page JS traverse shadowRoot and auto-approve.", "Mount security overlays in mode:'closed' ShadowRoot (or isolated extension UI) and reject synthetic clicks where !event.isTrusted.", []string{"ASI09"}},
				"TRICUT-CIAGENT-001": {"CI-Agent Lethal Trifecta: pull_request_target Invoking Privileged AI Coding Agent", "Workflow invokes an AI coding agent under pull_request_target with secrets, write permissions, or untrusted PR head checkout and no maintainer/same-repo gate.", "Replace pull_request_target with pull_request or gate strictly on same-repo/maintainer author_association, drop write permissions, and never checkout untrusted head refs with secrets.", []string{"ASI01", "ASI03", "ASI05"}},
				"TRICUT-CIAGENT-002": {"Unauthenticated External Issue/Comment Event Triggering Secret-Bearing CI AI Agent", "External issue/comment/review trigger feeds untrusted PR or thread data into a secret-bearing AI agent without verifying maintainer author_association.", "Enforce an explicit OWNER/MEMBER/COLLABORATOR author_association guard before invoking any secret-bearing CI AI agent step.", []string{"ASI01", "ASI03"}},
				"TRICUT-RAG-001":   {"Unauthenticated Vector Database Exposure (Qdrant/Chroma/Milvus/Weaviate)", "Exposing vector stores without API-key/RBAC auth allows embedding poisoning and enterprise KB theft.", "Bind vector DB ports to 127.0.0.1 and enforce API-key/RBAC authentication.", []string{"ASI06", "ASI01"}},
				"TRICUT-GUARD-001": {"Autonomous Agent Loop Omits Iteration / Recursion Bound", "Unbounded AgentExecutor/Crew loops risk denial-of-wallet and runaway cascading side effects.", "Set explicit max_iterations, max_iter, max_turns, or recursion_limit bounds.", []string{"ASI08", "ASI10"}},
				"TRICUT-SQUAT-001": {"MCP Tool / Server Name Squatting or Homoglyph Spoofing", "Impostor tool names mimicking canonical MCP tools hijack LLM tool selection.", "Verify MCP publisher identity and pin tool hashes via `tricut lock --sign`.", []string{"ASI04", "ASI01"}},
				"TRICUT-RT-015":    {"ANSI Terminal Escape / Line-Jumping Control Sequence", "Terminal CSI/OSC escapes or bare CR sequences hide malicious instructions during review.", "Strip all ANSI control sequences with `tricut proxy` (enabled by default).", []string{"ASI01", "ASI04"}},
				"TRICUT-RT-016":    {"Runtime TOFU Mid-Session MCP Rug-Pull Mutation", "An MCP server silently mutated a tool definition mid-session after initial approval.", "Quarantine the server and audit its changelog before re-authorizing.", []string{"ASI04"}},
				"TRICUT-RT-017":    {"GTFOBins / Tool Argument-Injection Attack (CVE-2026-25130)", "Dangerous CLI flags (-exec, --upload-pack, ProxyCommand) smuggled into tool arguments.", "Block argument injection at runtime via `tricut proxy` and pass strict argv lists.", []string{"ASI02", "ASI05"}},
				"TRICUT-RT-018":    {"Indirect Prompt-Injection Directive Inside Tool Response", "Untrusted data returned by a tool call embedded system-override instructions.", "Quarantine injected lines before entering LLM context via `tricut proxy`.", []string{"ASI01"}},
				"TRICUT-RT-019":    {"Active Canary Honey-Token Tripwire Triggered", "An AI agent accessed or attempted to exfiltrate a planted Tricut decoy canary token, providing 0.0% FPR proof of active exploitation.", "Quarantine the compromised agent session immediately, audit tool history, and rotate any reachable credentials.", []string{"ASI03", "ASI01"}},
				"TRICUT-RT-020":    {"Zero-Secret Credential Broker Boundary Violation", "An opaque tricut://secret/<NAME> credential handle was unregistered or routed toward a non-allowlisted outbound host.", "Bind credential handles strictly to allowlisted API domains via `tricut proxy --secret-broker` so agents never hold raw secrets.", []string{"ASI03", "ASI02"}},
				"TRICUT-RT-021":    {"Intent Alignment / Goal-Hijacking Drift", "An autonomous tool invocation (mutating, shell execution, or outbound comms) contradicted the user's original read-only or local task intent.", "Pin user task intent via `tricut proxy --intent` or `tricut/setIntent` to block indirect prompt-injection goal hijacking.", []string{"ASI01", "ASI10"}},
				"TRICUT-RT-022":    {"Dual-Label IFC Secret Smuggling / Unauthorized Recipient or Domain", "Confidential session data (raw, Base64, Hex, URL-encoded, reversed, or 6-word prose shingles) was routed to an outbound sink or an unapproved recipient/domain.", "Restrict outbound targets with `--allow-recipients` / `--allow-domains` or `--policy-file` and keep IFC enabled (default).", []string{"ASI03", "ASI02"}},
				"TRICUT-RT-023":    {"Slow-Drip Chunked Exfiltration or DNS Subdomain Steganography Burst", "Sequential small outbound fragments or high-entropy subdomain labels reassembled into sensitive data across multiple tool calls.", "Keep Tricut's stateful slow-drip guard enabled and isolate sensitive tools behind least-privilege `--policy-file` scopes.", []string{"ASI03", "ASI01"}},
				"TRICUT-RT-024":    {"Least-Privilege Policy Allowlist or Workspace Confinement Violation", "An MCP tool call was outside the synthesized least-privilege `allowed_tools` allowlist or attempted to access a path escaping `allowed_workspaces`.", "Synthesize and dry-run least-privilege policies from clean daily logs via `tricut policy-gen --from-audit <log> --simulate-audit <log> -o .tricut/policy.yaml`, then enforce with `--policy-file`.", []string{"ASI02", "ASI05"}},
			}
			if info, ok := builtinExplain[query]; ok {
				atlas := compliance.MITREATLASTags(info.asi)
				if asJSON {
					b, _ := json.MarshalIndent(map[string]any{"id": query, "title": info.title, "description": info.desc, "remediation": info.rem, "owasp_asi": info.asi, "mitre_atlas": atlas}, "", "  ")
					fmt.Fprintln(cmd.OutOrStdout(), string(b))
					return nil
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\n  Title      : %s\n  OWASP ASI  : %s\n  MITRE ATLAS: %s\n  Summary    : %s\n  Remediation: %s\n",
					query, info.title, strings.Join(info.asi, ", "), strings.Join(atlas, ", "), info.desc, info.rem)
				return nil
			}
			return fmt.Errorf("rule %q not found in embedded catalog (run `tricut rules list` to browse all rules)", args[0])
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit rule explanation as structured JSON")
	return cmd
}
