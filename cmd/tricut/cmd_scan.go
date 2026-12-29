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
			lang := activeLang()
			exp, found, err := scanner.ExplainRule(args[0], lang)
			if err != nil {
				return err
			}
			if !found {
				return fmt.Errorf("rule %q not found in embedded catalog (run `tricut rules list` to browse all rules)", args[0])
			}
			if asJSON {
				if exp.FromYAML {
					b, _ := json.MarshalIndent(map[string]any{
						"id": exp.ID, "name": exp.Title, "name_zh": exp.TitleZH,
						"severity": exp.Severity, "cvss": exp.CVSS,
						"cve": exp.CVE, "owasp_asi": exp.OWASPASI, "mitre_atlas": exp.MITREATLAS,
						"cwe": exp.CWE, "description": exp.Description, "description_zh": exp.DescriptionZH,
						"autofix_id": exp.AutoFixID, "remediation": exp.Remediation, "remediation_zh": exp.RemediationZH,
					}, "", "  ")
					fmt.Fprintln(cmd.OutOrStdout(), string(b))
					return nil
				}
				b, _ := json.MarshalIndent(map[string]any{
					"id": exp.ID, "title": exp.Title, "severity": exp.Severity, "cvss": exp.CVSS,
					"description": exp.Description, "remediation": exp.Remediation,
					"owasp_asi": exp.OWASPASI, "mitre_atlas": exp.MITREATLAS, "cwe": exp.CWE,
				}, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			if exp.FromYAML {
				fmt.Fprintf(cmd.OutOrStdout(), "%s [%s | CVSS %.1f]\n  Title      : %s\n  OWASP ASI  : %s\n  MITRE ATLAS: %s\n  CWE        : %s\n  AutoFix ID : %s\n  Summary    : %s\n  Remediation: %s\n",
					exp.ID, strings.ToUpper(exp.Severity), exp.CVSS,
					exp.Title,
					strings.Join(exp.OWASPASI, ", "),
					strings.Join(exp.MITREATLAS, ", "),
					strings.Join(exp.CWE, ", "),
					exp.AutoFixID,
					exp.Description,
					exp.Remediation,
				)
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "%s\n  Title      : %s\n  OWASP ASI  : %s\n  MITRE ATLAS: %s\n  Summary    : %s\n  Remediation: %s\n",
				exp.ID, exp.Title, strings.Join(exp.OWASPASI, ", "), strings.Join(exp.MITREATLAS, ", "), exp.Description, exp.Remediation)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit rule explanation as structured JSON")
	return cmd
}
