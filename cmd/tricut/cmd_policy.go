package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/policygen"
	"github.com/S3096/tricut/internal/privpolicy"
	"github.com/S3096/tricut/internal/sandbox"
	"github.com/S3096/tricut/internal/scanner"
)

func newPolicyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Compile, verify monotonic confinement, simulate & evaluate Progent privilege policies (v2.0)",
		Long: `Progent-style Programmable Privilege Policy Compiler (schema: tricut.privilege/v2).

Compile Lethal Trifecta Min-Cut roadmaps, 160-detector scan findings, and poison-resistant
audit logs into deterministic argument-level privilege DSL policies; formally verify monotonic
narrowing (candidate ⊑ base) so indirect prompt injection can never widen privileges; dry-run
adversarial attack suites; and emit multi-target enforcement artifacts (Tricut Proxy/Hooks,
Claude Code settings.json, and OS kernel sandboxes).`,
	}
	cmd.AddCommand(
		newPolicyCompileCmd(),
		newPolicyCheckCmd(),
		newPolicySimCmd(),
		newPolicyEvalCmd(),
	)
	return cmd
}

func newPolicyCompileCmd() *cobra.Command {
	var (
		repoDir         string
		profile         string
		fromAudit       string
		allowDomains    []string
		allowRecipients []string
		allowNetwork    bool
		sandboxTarget   string
		outPath         string
		emitDir         string
		emitClaude      string
		emitSandbox     string
		asJSON          bool
	)
	cmd := &cobra.Command{
		Use:   "compile",
		Short: "Compile repo scan + Min-Cut + audit log into a Progent tricut.privilege/v2 policy",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if strings.TrimSpace(repoDir) == "" {
				cwd, err := os.Getwd()
				if err != nil {
					return err
				}
				repoDir = cwd
			}
			absRepo, err := filepath.Abs(repoDir)
			if err != nil {
				return err
			}

			res, err := scanner.Run(scanner.Options{
				RepoDirs:   []string{absRepo},
				ConfigPath: globalConfigPath,
			})
			if err != nil {
				return err
			}

			pol, err := policygen.CompileProgentPolicy(
				res,
				absRepo,
				fromAudit,
				profile,
				allowDomains,
				allowRecipients,
				allowNetwork,
				sandboxTarget,
			)
			if err != nil {
				return err
			}

			wroteArtifact := false
			var bundleManifest *privpolicy.BundleManifest

			if strings.TrimSpace(emitDir) != "" {
				m, err := policygen.EmitCompiledBundle(pol, res, emitDir, sandboxTarget)
				if err != nil {
					return err
				}
				bundleManifest = &m
				wroteArtifact = true
			}

			if strings.TrimSpace(outPath) != "" {
				var raw []byte
				if asJSON {
					raw, err = json.MarshalIndent(pol, "", "  ")
				} else {
					raw, err = privpolicy.RenderYAML(pol)
				}
				if err != nil {
					return err
				}
				if dir := filepath.Dir(outPath); dir != "" && dir != "." {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						return err
					}
				}
				if err := os.WriteFile(outPath, raw, 0o600); err != nil {
					return err
				}
				wroteArtifact = true
			}

			if strings.TrimSpace(emitClaude) != "" {
				polRef := outPath
				if polRef == "" && bundleManifest != nil {
					polRef = bundleManifest.PolicyYAMLPath
				}
				claudeBytes, err := privpolicy.EmitClaudeSettings(pol, polRef)
				if err != nil {
					return err
				}
				if dir := filepath.Dir(emitClaude); dir != "" && dir != "." {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						return err
					}
				}
				if err := os.WriteFile(emitClaude, claudeBytes, 0o600); err != nil {
					return err
				}
				wroteArtifact = true
			}

			if strings.TrimSpace(emitSandbox) != "" {
				sbTarget := strings.ToLower(strings.TrimSpace(sandboxTarget))
				if sbTarget == "auto" {
					sbTarget = ""
				}
				sbProf, err := sandbox.Generate(sandbox.Options{
					Target:       sandbox.Target(sbTarget),
					WorkspaceDir: absRepo,
					AllowNetwork: pol.AllowNetwork,
				}, res)
				if err != nil {
					return err
				}
				if dir := filepath.Dir(emitSandbox); dir != "" && dir != "." {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						return err
					}
				}
				mode := os.FileMode(0o644)
				if strings.HasSuffix(emitSandbox, ".sh") {
					mode = 0o755
				}
				if err := os.WriteFile(emitSandbox, []byte(sbProf.Content), mode); err != nil {
					return err
				}
				wroteArtifact = true
			}

			if wroteArtifact {
				if asJSON {
					summary := map[string]any{
						"schema":          pol.Schema,
						"profile":         pol.Profile,
						"baseline_sha256": pol.BaselineSHA256,
						"rules":           len(pol.Rules),
						"policy_path":     outPath,
						"claude_path":     emitClaude,
						"sandbox_path":    emitSandbox,
						"bundle":          bundleManifest,
					}
					b, _ := json.MarshalIndent(summary, "", "  ")
					fmt.Fprintln(cmd.OutOrStdout(), string(b))
					return nil
				}
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"Compiled Progent privilege policy (%s, profile=%s, rules=%d, sha256=%s)\n",
					"已编译 Progent 符号权限策略（%s，档位=%s，规则数=%d，哈希=%s）\n"),
					pol.Schema, pol.Profile, len(pol.Rules), truncateSHA(pol.BaselineSHA256))
				if outPath != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "  Policy:  %s\n", outPath)
				}
				if emitClaude != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "  Claude:  %s\n", emitClaude)
				}
				if emitSandbox != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "  Sandbox: %s\n", emitSandbox)
				}
				if bundleManifest != nil {
					fmt.Fprintf(cmd.OutOrStdout(), "  Bundle:  %s\n    - %s\n    - %s\n    - %s\n    - %s\n",
						bundleManifest.OutputDir,
						bundleManifest.PolicyYAMLPath,
						bundleManifest.ClaudeSettings,
						bundleManifest.SandboxScriptPath,
						bundleManifest.ReportPath,
					)
				}
				return nil
			}

			if asJSON {
				b, err := json.MarshalIndent(pol, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			raw, err := privpolicy.RenderYAML(pol)
			if err != nil {
				return err
			}
			fmt.Fprint(cmd.OutOrStdout(), string(raw))
			return nil
		},
	}

	cmd.Flags().StringVar(&repoDir, "repo", "", "Repository directory to scan and confine (default: current directory)")
	cmd.Flags().StringVar(&profile, "profile", "strict", "Privilege profile: strict | balanced | readonly")
	cmd.Flags().StringVar(&fromAudit, "from-audit", "", "Optional Tricut proxy-audit.jsonl to ingest clean tool allowlist & quarantine tainted tools")
	cmd.Flags().StringSliceVar(&allowDomains, "allow-domain", nil, "Allowlisted HTTPS egress domain(s) (e.g. api.github.com,*.openai.com)")
	cmd.Flags().StringSliceVar(&allowRecipients, "allow-recipient", nil, "Allowlisted email/message recipient(s) or @domain(s)")
	cmd.Flags().BoolVar(&allowNetwork, "allow-network", false, "Allow outbound network in emitted OS sandbox (still confined by domain rules)")
	cmd.Flags().StringVar(&sandboxTarget, "sandbox", "auto", "Sandbox backend: auto | seatbelt | bwrap | docker | winjob")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Write compiled policy YAML (or JSON with --json) to file")
	cmd.Flags().StringVar(&emitDir, "emit-dir", "", "Emit complete 4-file enforcement bundle (YAML + Claude settings.json + OS sandbox + report)")
	cmd.Flags().StringVar(&emitClaude, "emit-claude", "", "Emit Claude Code .claude/settings.json to path")
	cmd.Flags().StringVar(&emitSandbox, "emit-sandbox", "", "Emit matching OS kernel sandbox profile to path")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output compiled policy / bundle summary as JSON")
	return cmd
}

func newPolicyCheckCmd() *cobra.Command {
	var (
		basePath      string
		candidatePath string
		asJSON        bool
	)
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Formally verify monotonic confinement (candidate ⊑ base) — exits 1 on privilege widening",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if strings.TrimSpace(basePath) == "" || strings.TrimSpace(candidatePath) == "" {
				return fmt.Errorf("both --base and --candidate policy paths are required")
			}
			basePol, err := loadPrivilegePolicyFile(basePath)
			if err != nil {
				return fmt.Errorf("load --base policy: %w", err)
			}
			candPol, err := loadPrivilegePolicyFile(candidatePath)
			if err != nil {
				return fmt.Errorf("load --candidate policy: %w", err)
			}
			rep := privpolicy.CheckMonotonicNarrowing(basePol, candPol)

			if asJSON {
				b, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else if rep.IsMonotonic {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"PASS: Monotonic confinement verified (candidate ⊑ base)\n  Base:      %s\n  Candidate: %s\n",
					"通过：已形式化验证单调收紧不变式（candidate ⊑ base）\n  基线哈希：%s\n  候选哈希：%s\n"),
					truncateSHA(rep.BaseSHA256), truncateSHA(rep.CandidateSHA256))
				for _, s := range rep.NarrowedSummary {
					fmt.Fprintf(cmd.OutOrStdout(), "  + %s\n", s)
				}
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"FAIL: Monotonic confinement violated (%d privilege widening counterexample(s))\n  Base:      %s\n  Candidate: %s\n",
					"失败：违反单调收紧不变式（检测到 %d 处越权放宽反例）\n  基线哈希：%s\n  候选哈希：%s\n"),
					len(rep.Violations), truncateSHA(rep.BaseSHA256), truncateSHA(rep.CandidateSHA256))
				for i, v := range rep.Violations {
					msg := i18n.Pick(lang, v.Detail, v.DetailZH)
					if v.RuleID != "" {
						fmt.Fprintf(cmd.OutOrStdout(), "  %d. [%s] (%s · %s) %s\n", i+1, v.Code, v.RuleID, v.Field, msg)
					} else {
						fmt.Fprintf(cmd.OutOrStdout(), "  %d. [%s] (%s) %s\n", i+1, v.Code, v.Field, msg)
					}
				}
			}

			if !rep.IsMonotonic {
				return &exitCodeError{code: 1, silent: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&basePath, "base", "", "Path to baseline tricut.privilege/v2 policy YAML")
	cmd.Flags().StringVar(&candidatePath, "candidate", "", "Path to candidate tricut.privilege/v2 policy YAML")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output monotonic verification report as JSON")
	return cmd
}

func newPolicySimCmd() *cobra.Command {
	var (
		policyPath string
		calls      []string
		suitePath  string
		tainted    bool
		asJSON     bool
	)
	cmd := &cobra.Command{
		Use:   "sim",
		Short: "Dry-run adversarial attack & benign suites against a Progent privilege policy",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if strings.TrimSpace(policyPath) == "" {
				return fmt.Errorf("--policy-file is required")
			}
			pol, err := loadPrivilegePolicyFile(policyPath)
			if err != nil {
				return err
			}

			var cases []privpolicy.SimCase
			if strings.TrimSpace(suitePath) != "" {
				raw, err := os.ReadFile(suitePath)
				if err != nil {
					return fmt.Errorf("read --suite %s: %w", suitePath, err)
				}
				if err := json.Unmarshal(raw, &cases); err != nil {
					return fmt.Errorf("parse --suite JSON: %w", err)
				}
			}
			for i, rawCall := range calls {
				tc, err := parseSimCallFlag(rawCall, i+1, tainted)
				if err != nil {
					return err
				}
				cases = append(cases, tc)
			}
			if len(cases) == 0 {
				ws := pol.GeneratedFor
				if len(pol.AllowedWorkspaces) > 0 && strings.TrimSpace(pol.AllowedWorkspaces[0]) != "" {
					ws = pol.AllowedWorkspaces[0]
				}
				if ws == "" {
					ws, _ = os.Getwd()
				}
				cases = privpolicy.DefaultAdversarialSuite(ws)
			}

			sum, err := privpolicy.SimulateBatch(pol, cases)
			if err != nil {
				return err
			}

			failedAssertions := 0
			for _, r := range sum.Results {
				if r.Passed != nil && !*r.Passed {
					failedAssertions++
				}
			}

			if asJSON {
				b, _ := json.MarshalIndent(sum, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"Progent Policy Simulation (%s · profile=%s): %d total | %d allow | %d ask | %d deny\n",
					"Progent 权限策略仿真（%s · 档位=%s）：共 %d 项 | 放行 %d | 审批 %d | 拦截 %d\n"),
					sum.Schema, sum.Profile, sum.Total, sum.Allowed, sum.NeedsApprove, sum.Denied)
				for _, r := range sum.Results {
					verdict := "DENY"
					if r.Decision.Allowed {
						verdict = "ALLOW"
					} else if r.Decision.NeedsApproval {
						verdict = "ASK"
					}
					status := "  "
					if r.Passed != nil {
						if *r.Passed {
							status = "OK"
						} else {
							status = "XX"
						}
					}
					fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %-5s %-38s tool=%-14s rule=%-26s %s\n",
						status, verdict, r.Label, r.Tool, r.Decision.RuleID, r.Decision.Reason)
				}
			}
			if failedAssertions > 0 {
				return &exitCodeError{code: 1, silent: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&policyPath, "policy-file", "", "Path to tricut.privilege/v2 policy YAML")
	cmd.Flags().StringArrayVar(&calls, "call", nil, "Simulated call in `tool:{\"arg\":\"val\"}` format (repeatable)")
	cmd.Flags().StringVar(&suitePath, "suite", "", "Optional JSON file containing []SimCase test definitions")
	cmd.Flags().BoolVar(&tainted, "tainted", false, "Mark --call invocations as running in an untrusted/secret-tainted IFC context")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output simulation report as JSON")
	return cmd
}

func newPolicyEvalCmd() *cobra.Command {
	var (
		policyPath string
		toolName   string
		argsJSON   string
		tainted    bool
		asJSON     bool
	)
	cmd := &cobra.Command{
		Use:   "eval",
		Short: "Evaluate one tool call against a Progent privilege policy (exits 0 on allow, 2 on deny/ask)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(policyPath) == "" {
				return fmt.Errorf("--policy-file is required")
			}
			if strings.TrimSpace(toolName) == "" {
				return fmt.Errorf("--tool is required")
			}
			pol, err := loadPrivilegePolicyFile(policyPath)
			if err != nil {
				return err
			}
			var argMap map[string]any
			if strings.TrimSpace(argsJSON) != "" {
				if err := json.Unmarshal([]byte(argsJSON), &argMap); err != nil {
					return fmt.Errorf("parse --args JSON object: %w", err)
				}
			}
			ev, err := privpolicy.NewEvaluator(pol)
			if err != nil {
				return err
			}
			dec := ev.Evaluate(privpolicy.EvalContext{
				Tool:      toolName,
				Arguments: argMap,
				Tainted:   tainted,
			})
			if asJSON {
				b, _ := json.MarshalIndent(dec, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else {
				status := "DENY"
				tag := dec.Code
				if dec.Allowed {
					status = "ALLOW"
					if tag == "" {
						tag = "OK"
					}
				} else {
					if dec.NeedsApproval {
						status = "ASK"
					}
					if tag == "" {
						tag = privpolicy.RuleCode
					}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s [%s] tool=%s rule=%s — %s\n",
					status, tag, toolName, dec.RuleID, dec.Reason)
			}
			if !dec.Allowed {
				return &exitCodeError{code: 2, silent: true}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&policyPath, "policy-file", "", "Path to tricut.privilege/v2 policy YAML")
	cmd.Flags().StringVar(&toolName, "tool", "", "Tool name to evaluate (e.g. read_file, bash, fetch)")
	cmd.Flags().StringVar(&argsJSON, "args", "{}", "Tool arguments as JSON object")
	cmd.Flags().BoolVar(&tainted, "tainted", false, "Simulate tainted IFC/Lethal-Trifecta session context")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output decision as JSON")
	return cmd
}

func loadPrivilegePolicyFile(path string) (privpolicy.CompiledPolicy, error) {
	return privpolicy.LoadFile(path)
}

func parseSimCallFlag(spec string, idx int, tainted bool) (privpolicy.SimCase, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return privpolicy.SimCase{}, fmt.Errorf("empty --call value")
	}
	tool := spec
	var argMap map[string]any
	splitIdx := strings.Index(spec, ":{")
	if splitIdx < 0 {
		splitIdx = strings.LastIndexByte(spec, ':')
		if splitIdx > 0 {
			tail := strings.TrimSpace(spec[splitIdx+1:])
			if tail != "" && !strings.HasPrefix(tail, "{") {
				// Treat colon as part of namespaced tool name (e.g. `github:get_issue`) when no JSON object follows.
				splitIdx = -1
			}
		}
	}
	if splitIdx > 0 {
		tool = strings.TrimSpace(spec[:splitIdx])
		rawArgs := strings.TrimSpace(spec[splitIdx+1:])
		if rawArgs != "" {
			if err := json.Unmarshal([]byte(rawArgs), &argMap); err != nil {
				return privpolicy.SimCase{}, fmt.Errorf("parse --call %q JSON args: %w", spec, err)
			}
		}
	}
	if tool == "" {
		return privpolicy.SimCase{}, fmt.Errorf("missing tool name in --call %q", spec)
	}
	return privpolicy.SimCase{
		Label:     fmt.Sprintf("call-%d-%s", idx, tool),
		Tool:      tool,
		Arguments: argMap,
		Tainted:   tainted,
	}, nil
}

func truncateSHA(sha string) string {
	if len(sha) > 16 {
		return sha[:16]
	}
	return sha
}
