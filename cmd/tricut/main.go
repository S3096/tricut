package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/version"
)

type exitCodeError struct {
	code   int
	silent bool
	err    error
}

func (e *exitCodeError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func (e *exitCodeError) Unwrap() error { return e.err }

var (
	globalLangFlag   string
	globalConfigPath string
)

func activeLang() i18n.Lang {
	return i18n.Resolve(globalLangFlag)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		var ec *exitCodeError
		if errors.As(err, &ec) {
			if !ec.silent && ec.err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", ec.err)
			}
			os.Exit(ec.code)
		}
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "tricut",
		Short: "AI Agent & MCP Full-Stack Security Auditor with Lethal Trifecta Min-Cut Hardening",
		Long: `Tricut discovers Claude Code, Cursor, Windsurf, OpenClaw, Codex, Antigravity, VS Code,
Cline, Roo Code, Trae, Kiro, MCP servers, Skills, Git Hooks, Docker containers, CI/CD pipelines,
and AI workflows; detects 2025-2026 CVEs & OWASP Agentic Top 10 (ASI01-ASI10); builds a 5-tier
Capability Attack Graph to expose cross-tool Lethal Trifecta chains; and solves for the Minimum-Cut
hardening plan with cryptographic lockfiles, rollback-safe autofix, and a bilingual Google M3 console.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.PersistentFlags().StringVar(&globalLangFlag, "lang", "", "Output & default UI language: en | zh (default: en; also reads TRICUT_LANG)")
	root.PersistentFlags().StringVarP(&globalConfigPath, "config", "c", "", "Optional path to .tricut.yaml policy file")

	root.AddCommand(
		newUpCmd(),
		newInitCmd(),
		newDoctorCmd(),
		newScanCmd(),
		newVetCmd(),
		newUICmd(),
		newHubCmd(),
		newRunCmd(),
		newProxyCmd(),
		newCanaryCmd(),
		newProbeCmd(),
		newWatchCmd(),
		newTopCmd(),
		newPRCommentCmd(),
		newLLMProxyCmd(),
		newWrapCmd(),
		newUnwrapCmd(),
		newHookCmd(),
		newAuditVerifyCmd(),
		newRedTeamCmd(),
		newSandboxCmd(),
		newPolicyCmd(),
		newPolicyGenCmd(),
		newComplianceCmd(),
		newBomCmd(),
		newHistoryCmd(),
		newMCPServerCmd(),
		newDiffCmd(),
		newBatchCmd(),
		newLockCmd(),
		newVerifyCmd(),
		newAttestCmd(),
		newVerifyAttestCmd(),
		newFixCmd(),
		newRestoreCmd(),
		newSuppressCmd(),
		newExplainCmd(),
		newBundleCmd(),
		newCompletionCmd(),
		newRulesCmd(),
		newVersionCmd(),
	)
	return root
}

func resolveTargets(host bool, repos []string) (bool, []string, error) {
	if !host && len(repos) == 0 {
		cwd, err := os.Getwd()
		if err != nil {
			return false, nil, err
		}
		return false, []string{cwd}, nil
	}
	absRepos := make([]string, 0, len(repos))
	seen := make(map[string]bool, len(repos))
	for _, r := range repos {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			return false, nil, fmt.Errorf("empty repository path argument is not allowed")
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return false, nil, err
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		absRepos = append(absRepos, abs)
	}
	return host, absRepos, nil
}

func newCompletionCmd() *cobra.Command {
	return &cobra.Command{
		Use:       "completion [bash|zsh|fish|powershell]",
		Short:     "Generate shell autocompletion script for bash, zsh, fish, or powershell",
		ValidArgs: []string{"bash", "zsh", "fish", "powershell"},
		Args:      cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs),
		RunE: func(cmd *cobra.Command, args []string) error {
			switch args[0] {
			case "bash":
				return cmd.Root().GenBashCompletion(cmd.OutOrStdout())
			case "zsh":
				return cmd.Root().GenZshCompletion(cmd.OutOrStdout())
			case "fish":
				return cmd.Root().GenFishCompletion(cmd.OutOrStdout(), true)
			case "powershell":
				return cmd.Root().GenPowerShellCompletionWithDesc(cmd.OutOrStdout())
			}
			return nil
		},
	}
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print Tricut build version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "tricut %s (commit=%s, built=%s)\n", version.Version, version.Commit, version.BuildDate)
		},
	}
}
