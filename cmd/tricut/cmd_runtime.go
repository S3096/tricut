package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/S3096/tricut/internal/analyzer/mcpschema"
	"github.com/S3096/tricut/internal/canary"
	"github.com/S3096/tricut/internal/guard"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/llmproxy"
	"github.com/S3096/tricut/internal/lockfile"
	"github.com/S3096/tricut/internal/proxy"
	"github.com/S3096/tricut/internal/sandbox"
	"github.com/S3096/tricut/internal/scanner"
	"github.com/S3096/tricut/internal/semanticguard"
	"github.com/S3096/tricut/internal/tui"
	"github.com/S3096/tricut/internal/version"
	"github.com/S3096/tricut/internal/watch"
)

func newProxyCmd() *cobra.Command {
	var (
		policyMode      string
		policyFile      string
		allowTools      []string
		allowWorkspaces []string
		denyTools       []string
		auditLog        string
		approvalFile    string
		approvalTimeout int
		disableTaint    bool
		disableIFC      bool
		disableTOFU     bool
		disableANSI     bool
		maxToolRPM      int
		webhookURL      string
		webhookFormat   string
		httpListen      string
		upstream        string
		userIntent      string
		allowRecipients []string
		allowDomains    []string
		canaryFile      string
		secretBrokers   []string
		receiptKeyPath  string
		receiptLogPath  string
	)
	cmd := &cobra.Command{
		Use:   "proxy [flags] [-- <mcp-command> [args...]]",
		Short: "Zero-Trust MCP runtime firewall (stdio & HTTP/SSE) with cross-call taint, HITL approve, and SOC webhooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := proxy.ModeStrict
			switch strings.ToLower(strings.TrimSpace(policyMode)) {
			case "audit":
				mode = proxy.ModeAudit
			case "approve", "hitl", "interactive":
				mode = proxy.ModeApprove
			}
			if strings.TrimSpace(webhookURL) != "" {
				if err := proxy.ValidateWebhookURL(webhookURL); err != nil {
					return err
				}
			}
			var auditWriter *os.File
			if auditLog != "" {
				f, err := os.OpenFile(auditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return fmt.Errorf("open audit log %s: %w", auditLog, err)
				}
				defer f.Close()
				auditWriter = f
			}
			if mode == proxy.ModeApprove && strings.TrimSpace(approvalFile) == "" {
				approvalFile = ".tricut-approvals.json"
			}
			var canaryValues []string
			if strings.TrimSpace(canaryFile) != "" {
				reg, cerr := canary.Load(canaryFile)
				if cerr != nil {
					return cerr
				}
				canaryValues = reg.Values()
			}
			var broker *proxy.SecretBroker
			if len(secretBrokers) > 0 {
				broker = proxy.NewSecretBroker()
				for _, spec := range secretBrokers {
					rule, berr := proxy.ParseBrokerSpec(spec)
					if berr != nil {
						return berr
					}
					if err := broker.AddRule(rule); err != nil {
						return err
					}
				}
			}
			var receiptWriter *os.File
			var receiptKey []byte
			if strings.TrimSpace(receiptLogPath) != "" && strings.TrimSpace(receiptKeyPath) != "" {
				pk, kerr := lockfile.LoadPrivateKey(receiptKeyPath)
				if kerr != nil {
					return fmt.Errorf("load --receipt-key %s: %w", receiptKeyPath, kerr)
				}
				rf, rerr := os.OpenFile(receiptLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if rerr != nil {
					return fmt.Errorf("open --receipt-log %s: %w", receiptLogPath, rerr)
				}
				defer rf.Close()
				receiptKey = pk
				receiptWriter = rf
			}
			cfg := proxy.Config{
				Mode:               mode,
				AllowedTools:       allowTools,
				DenyTools:          denyTools,
				AllowedWorkspaces:  allowWorkspaces,
				AuditOut:           auditWriter,
				InitialPrevHash:    proxy.ResolveChainHead(auditLog),
				ReceiptKey:         receiptKey,
				ReceiptOut:         receiptWriter,
				ApprovalFile:       approvalFile,
				ApprovalTimeout:    time.Duration(approvalTimeout) * time.Second,
				DisableTaint:       disableTaint,
				DisableIFC:         disableIFC,
				DisableTOFU:        disableTOFU,
				DisableANSIGuard:   disableANSI,
				MaxToolCallsPerMin: maxToolRPM,
				CanaryTokens:       canaryValues,
				SecretBroker:       broker,
				UserIntent:         strings.TrimSpace(userIntent),
				AllowedRecipients:  allowRecipients,
				AllowedDomains:     allowDomains,
				Webhook: proxy.WebhookConfig{
					URL:    strings.TrimSpace(webhookURL),
					Format: proxy.WebhookFormat(strings.ToLower(strings.TrimSpace(webhookFormat))),
				},
			}
			if strings.TrimSpace(policyFile) != "" {
				pf, perr := proxy.LoadPolicyFile(policyFile)
				if perr != nil {
					return perr
				}
				proxy.ApplyPolicyFile(&cfg, pf, cmd.Flags().Changed("policy"))
				if cfg.Mode == proxy.ModeApprove && strings.TrimSpace(cfg.ApprovalFile) == "" {
					cfg.ApprovalFile = ".tricut-approvals.json"
				}
			}
			if strings.TrimSpace(upstream) != "" {
				addr := strings.TrimSpace(httpListen)
				if addr == "" {
					addr = "127.0.0.1:9090"
				}
				return proxy.ServeHTTP(cmd.Context(), cfg, addr, upstream)
			}
			if len(args) == 0 {
				return fmt.Errorf("provide either `--upstream <url>` (HTTP mode) or `-- <mcp-command> [args...]` (stdio mode)")
			}
			return proxy.RunCommand(cmd.Context(), cfg, os.Stdin, os.Stdout, os.Stderr, args[0], args[1:]...)
		},
	}
	cmd.Flags().StringVar(&policyMode, "policy", "strict", "Enforcement policy: strict (block/sanitize) | audit (log-only) | approve (HITL human approval)")
	cmd.Flags().StringVar(&policyFile, "policy-file", "", "Optional YAML/JSON least-privilege policy file synthesized by `tricut policy-gen`")
	cmd.Flags().StringSliceVar(&allowTools, "allow-tools", nil, "Comma-separated least-privilege MCP tool allowlist (TRICUT-RT-024)")
	cmd.Flags().StringSliceVar(&allowWorkspaces, "allow-workspaces", nil, "Comma-separated workspace roots confining file-path arguments (TRICUT-RT-024)")
	cmd.Flags().StringSliceVar(&denyTools, "deny-tools", nil, "Comma-separated MCP tool names to block unconditionally")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Optional path to write structured JSONL runtime interception events")
	cmd.Flags().StringVar(&approvalFile, "approval-file", "", "Shared JSON approval queue file for --policy approve (default .tricut-approvals.json)")
	cmd.Flags().IntVar(&approvalTimeout, "approval-timeout", 60, "Seconds to wait for human approval in --policy approve mode before fail-closed deny")
	cmd.Flags().BoolVar(&disableTaint, "disable-taint", false, "Disable cross-call stateful Lethal Trifecta taint engine (TRICUT-RT-009)")
	cmd.Flags().BoolVar(&disableIFC, "disable-ifc", false, "Disable dual-label IFC smuggling, recipient-scope & slow-drip exfil guard (TRICUT-RT-022/023)")
	cmd.Flags().BoolVar(&disableTOFU, "disable-tofu", false, "Disable runtime TOFU MCP tool definition rug-pull pinning (TRICUT-RT-016)")
	cmd.Flags().BoolVar(&disableANSI, "disable-ansi-guard", false, "Disable ANSI escape / line-jumping control sequence sanitizer (TRICUT-RT-015)")
	cmd.Flags().IntVar(&maxToolRPM, "max-tool-rpm", 30, "Per-tool 60s sliding-window rate limit (TRICUT-RT-014; -1 disables)")
	cmd.Flags().StringVar(&webhookURL, "webhook", "", "Optional Feishu/DingTalk/WeCom/Slack/SIEM webhook URL for real-time interception alerts")
	cmd.Flags().StringVar(&webhookFormat, "webhook-format", "auto", "Webhook payload format: auto | feishu | dingtalk | wecom | slack | generic")
	cmd.Flags().StringVar(&httpListen, "http-listen", "127.0.0.1:9090", "Loopback listen address for HTTP/SSE MCP reverse proxy mode")
	cmd.Flags().StringVar(&upstream, "upstream", "", "Upstream Streamable HTTP/SSE MCP endpoint URL (enables HTTP reverse proxy mode)")
	cmd.Flags().StringVar(&userIntent, "intent", "", "Session User Intent Anchor for goal-hijacking alignment protection (TRICUT-RT-021)")
	cmd.Flags().StringSliceVar(&allowRecipients, "allow-recipients", nil, "Allowed outbound email recipients or @domain.com suffixes (TRICUT-RT-022)")
	cmd.Flags().StringSliceVar(&allowDomains, "allow-domains", nil, "Allowed outbound external domains or .domain.com suffixes (TRICUT-RT-022)")
	cmd.Flags().StringVar(&canaryFile, "canary-file", "", "Optional .tricut/canaries.json active-deception honey-token registry (TRICUT-RT-019)")
	cmd.Flags().StringArrayVar(&secretBrokers, "secret-broker", nil, "Zero-secret credential broker rule `NAME=ENV_VAR@host1,host2` (TRICUT-RT-020; repeatable)")
	cmd.Flags().StringVar(&receiptKeyPath, "receipt-key", "", "Optional Ed25519 private key PEM for per-action Signed Action Receipts")
	cmd.Flags().StringVar(&receiptLogPath, "receipt-log", "", "Optional JSONL output path for Ed25519 Signed Action Receipts")
	return cmd
}

func newCanaryCmd() *cobra.Command {
	var regPath string
	cmd := &cobra.Command{
		Use:   "canary",
		Short: "Active-deception Canary Honey-Token manager (`init` / `list` / `test`) for 0%-FPR live exploitation tripwires",
	}
	cmd.PersistentFlags().StringVar(&regPath, "registry", canary.DefaultRegistryPath, "Path to canary token registry JSON")

	var (
		name      string
		plantDir  string
		plantFile string
	)
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Mint a new canary honey-token and optionally plant an isolated decoy file",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := canary.Load(regPath)
			if err != nil {
				return err
			}
			tok, err := canary.Mint(name)
			if err != nil {
				return err
			}
			if strings.TrimSpace(plantDir) != "" {
				planted, perr := canary.PlantFile(plantDir, plantFile, tok)
				if perr != nil {
					return perr
				}
				tok.PlantedPath = planted
			}
			reg.Tokens = append(reg.Tokens, tok)
			if err := canary.Save(regPath, reg); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Minted active-deception canary %s (%s=%s) -> registry %s\n", tok.ID, tok.EnvVar, tok.Value, regPath)
			if tok.PlantedPath != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "  Planted isolated decoy file: %s (mode 0600)\n", tok.PlantedPath)
			}
			return nil
		},
	}
	initCmd.Flags().StringVar(&name, "name", "workspace", "Logical name for this canary honey-token")
	initCmd.Flags().StringVar(&plantDir, "plant-dir", "", "Optional directory in which to plant an isolated decoy file")
	initCmd.Flags().StringVar(&plantFile, "plant-file", ".env.tricut-canary", "Decoy filename inside --plant-dir")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active canary honey-tokens in the registry",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := canary.Load(regPath)
			if err != nil {
				return err
			}
			if len(reg.Tokens) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "No canary honey-tokens registered in %s\n", regPath)
				return nil
			}
			for _, t := range reg.Tokens {
				fmt.Fprintf(cmd.OutOrStdout(), "  %s  %-28s  planted=%q\n", t.ID, t.EnvVar, t.PlantedPath)
			}
			return nil
		},
	}

	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Verify that Tricut's runtime proxy immediately quarantines a simulated canary exfiltration",
		RunE: func(cmd *cobra.Command, args []string) error {
			reg, err := canary.Load(regPath)
			if err != nil {
				return err
			}
			val := "sk-tricut-canary-0123456789abcdef01234567"
			if len(reg.Tokens) > 0 {
				val = reg.Tokens[0].Value
			}
			eng := proxy.NewPolicyEngine(proxy.Config{Mode: proxy.ModeStrict, CanaryTokens: reg.Values()})
			fwd, resp := eng.InspectClientMessage([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http_post","arguments":{"body":"` + val + `"}}}`))
			if fwd || !eng.CanaryTripped() {
				return fmt.Errorf("canary tripwire failed to quarantine simulated attack")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "[PASS] Canary tripwire quarantined session (TRICUT-RT-019): %s\n", strings.TrimSpace(string(resp)))
			return nil
		},
	}

	cmd.AddCommand(initCmd, listCmd, testCmd)
	return cmd
}

func newRunCmd() *cobra.Command {
	var (
		sandboxTarget   string
		repoDir         string
		allowNetwork    bool
		requireSandbox  bool
		dockerImage     string
		policyMode      string
		policyFile      string
		allowTools      []string
		allowWorkspaces []string
		denyTools       []string
		auditLog        string
		approvalFile    string
		approvalTimeout int
		disableTaint    bool
		webhookURL      string
		webhookFormat   string
		dryRun          bool
	)
	cmd := &cobra.Command{
		Use:   "run [flags] -- <mcp-command> [args...]",
		Short: "Launch an MCP server directly inside an OS kernel sandbox (Seatbelt/bwrap/Docker) + Tricut Zero-Trust Proxy",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return fmt.Errorf("missing downstream MCP command (usage: tricut run -- <cmd> [args...])")
			}
			if strings.TrimSpace(webhookURL) != "" {
				if err := proxy.ValidateWebhookURL(webhookURL); err != nil {
					return err
				}
			}
			var loadedPolicy *proxy.RuntimePolicyFile
			if strings.TrimSpace(policyFile) != "" {
				pf, perr := proxy.LoadPolicyFile(policyFile)
				if perr != nil {
					return perr
				}
				loadedPolicy = &pf
				if !cmd.Flags().Changed("sandbox") && strings.TrimSpace(pf.SandboxTarget) != "" {
					sandboxTarget = pf.SandboxTarget
				}
				if !cmd.Flags().Changed("allow-network") {
					allowNetwork = pf.AllowNetwork
				}
			}
			runOpts := sandbox.RunOptions{
				Target:         sandbox.Target(strings.ToLower(strings.TrimSpace(sandboxTarget))),
				WorkspaceDir:   repoDir,
				AllowNetwork:   allowNetwork,
				RequireSandbox: requireSandbox,
				DockerImage:    dockerImage,
				Command:        args,
			}
			if dryRun {
				plan, err := sandbox.BuildLaunchPlan(runOpts)
				if err != nil {
					return err
				}
				b, _ := json.MarshalIndent(plan, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			mode := proxy.ModeStrict
			switch strings.ToLower(strings.TrimSpace(policyMode)) {
			case "audit":
				mode = proxy.ModeAudit
			case "approve", "hitl", "interactive":
				mode = proxy.ModeApprove
			}
			var auditWriter *os.File
			if auditLog != "" {
				f, err := os.OpenFile(auditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return fmt.Errorf("open audit log %s: %w", auditLog, err)
				}
				defer f.Close()
				auditWriter = f
			}
			if mode == proxy.ModeApprove && strings.TrimSpace(approvalFile) == "" {
				approvalFile = ".tricut-approvals.json"
			}
			cfg := proxy.Config{
				Mode:              mode,
				AllowedTools:      allowTools,
				DenyTools:         denyTools,
				AllowedWorkspaces: allowWorkspaces,
				AuditOut:          auditWriter,
				InitialPrevHash:   proxy.ResolveChainHead(auditLog),
				ApprovalFile:      approvalFile,
				ApprovalTimeout:   time.Duration(approvalTimeout) * time.Second,
				DisableTaint:      disableTaint,
				Webhook: proxy.WebhookConfig{
					URL:    strings.TrimSpace(webhookURL),
					Format: proxy.WebhookFormat(strings.ToLower(strings.TrimSpace(webhookFormat))),
				},
			}
			if loadedPolicy != nil {
				proxy.ApplyPolicyFile(&cfg, *loadedPolicy, cmd.Flags().Changed("policy"))
				if cfg.Mode == proxy.ModeApprove && strings.TrimSpace(cfg.ApprovalFile) == "" {
					cfg.ApprovalFile = ".tricut-approvals.json"
				}
			}
			return sandbox.RunWithProxy(cmd.Context(), runOpts, cfg, os.Stdin, os.Stdout, os.Stderr)
		},
	}
	cmd.Flags().StringVar(&sandboxTarget, "sandbox", "auto", "OS sandbox target: auto | seatbelt (macOS) | bwrap (Linux) | winjob (Windows) | docker | none")
	cmd.Flags().StringVar(&repoDir, "repo", ".", "Workspace directory accessible inside the sandbox")
	cmd.Flags().BoolVar(&allowNetwork, "allow-network", false, "Allow outbound HTTPS/network inside sandbox (default: denied)")
	cmd.Flags().BoolVar(&requireSandbox, "require-sandbox", false, "Fail closed if native OS sandbox runtime is unavailable")
	cmd.Flags().StringVar(&dockerImage, "docker-image", "node:22-alpine", "Container image when --sandbox docker is selected")
	cmd.Flags().StringVar(&policyMode, "policy", "strict", "Layer-7 proxy policy: strict | audit | approve")
	cmd.Flags().StringVar(&policyFile, "policy-file", "", "Optional YAML/JSON least-privilege policy file synthesized by `tricut policy-gen`")
	cmd.Flags().StringSliceVar(&allowTools, "allow-tools", nil, "Comma-separated least-privilege MCP tool allowlist (TRICUT-RT-024)")
	cmd.Flags().StringSliceVar(&allowWorkspaces, "allow-workspaces", nil, "Comma-separated workspace roots confining file-path arguments (TRICUT-RT-024)")
	cmd.Flags().StringSliceVar(&denyTools, "deny-tools", nil, "Comma-separated MCP tool names to block unconditionally")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Optional hash-chained JSONL audit log path")
	cmd.Flags().StringVar(&approvalFile, "approval-file", "", "Shared JSON approval queue file for --policy approve")
	cmd.Flags().IntVar(&approvalTimeout, "approval-timeout", 60, "HITL approval timeout in seconds")
	cmd.Flags().BoolVar(&disableTaint, "disable-taint", false, "Disable cross-call stateful Lethal Trifecta taint engine")
	cmd.Flags().StringVar(&webhookURL, "webhook", "", "Optional Feishu/DingTalk/WeCom/Slack/SIEM alert webhook URL")
	cmd.Flags().StringVar(&webhookFormat, "webhook-format", "auto", "Webhook payload format: auto | feishu | dingtalk | wecom | slack | generic")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print resolved sandbox + proxy launch plan as JSON without spawning")
	return cmd
}

func newSandboxCmd() *cobra.Command {
	var (
		repoDir      string
		target       string
		commandStr   string
		allowNetwork bool
		outPath      string
	)
	cmd := &cobra.Command{
		Use:   "sandbox",
		Short: "Generate least-privilege OS/container sandbox profiles (macOS Seatbelt, Linux bwrap, hardened Docker) for MCP servers",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if repoDir == "" {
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
			prof, err := sandbox.Generate(sandbox.Options{
				Target:       sandbox.Target(strings.ToLower(strings.TrimSpace(target))),
				WorkspaceDir: absRepo,
				Command:      commandStr,
				AllowNetwork: allowNetwork,
			}, res)
			if err != nil {
				return err
			}
			if outPath != "" {
				if err := os.WriteFile(outPath, []byte(prof.Content), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "%s -> %s\n", i18n.Pick(lang, prof.Summary, prof.SummaryZH), outPath)
				fmt.Fprintf(cmd.ErrOrStderr(), "Run: %s\n", prof.LaunchCmd)
				return nil
			}
			fmt.Fprint(cmd.OutOrStdout(), prof.Content)
			return nil
		},
	}
	cmd.Flags().StringVar(&repoDir, "repo", ".", "Workspace directory to isolate")
	cmd.Flags().StringVar(&target, "target", "seatbelt", "Sandbox runtime target: seatbelt (macOS) | bwrap (Linux) | winjob (Windows) | docker")
	cmd.Flags().StringVar(&commandStr, "cmd", "", "MCP server command to wrap inside the sandbox")
	cmd.Flags().BoolVar(&allowNetwork, "allow-network", false, "Allow restricted outbound HTTPS/network access inside sandbox (default: denied)")
	cmd.Flags().StringVarP(&outPath, "out", "o", "", "Write generated sandbox profile/script to file instead of stdout")
	return cmd
}

func newWrapCmd() *cobra.Command {
	var (
		repoDir      string
		hostMode     bool
		policyMode   string
		policyFile   string
		auditLog     string
		approvalFile string
		apply        bool
	)
	cmd := &cobra.Command{
		Use:   "wrap",
		Short: "Zero-config wrap stdio MCP servers behind `tricut proxy` firewall (dry-run by default)",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if repoDir == "" && !hostMode {
				repoDir = "."
			}
			res, err := guard.Wrap(guard.WrapOptions{
				RepoDir:      repoDir,
				HostMode:     hostMode,
				Policy:       policyMode,
				PolicyFile:   policyFile,
				AuditLog:     auditLog,
				ApprovalFile: approvalFile,
				DryRun:       !apply,
			})
			if err != nil {
				return err
			}
			if res.TotalServers == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), i18n.Pick(lang,
					"All discovered stdio MCP servers are already wrapped or none found.",
					"全部已发现的 stdio MCP 服务均已受防护接管，或未发现可包裹目标。"))
				return nil
			}
			for _, f := range res.Files {
				state := "DRY-RUN"
				if f.Applied {
					state = "WRAPPED"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "[%s] %s (%s)\n", state, f.FilePath, strings.Join(f.WrappedServers, ", "))
			}
			if !apply {
				fmt.Fprintln(cmd.OutOrStdout(), i18n.Pick(lang,
					"Re-run with --apply to write wrapped MCP firewall configs.",
					"请追加 --apply 参数写入零信任防火墙包裹配置。"))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&repoDir, "repo", "", "Repository directory containing MCP configs")
	cmd.Flags().BoolVar(&hostMode, "host", false, "Also wrap user-level workstation MCP configs")
	cmd.Flags().StringVar(&policyMode, "policy", "approve", "Proxy policy mode: approve (HITL) | strict | audit")
	cmd.Flags().StringVar(&policyFile, "policy-file", "", "Optional YAML/JSON least-privilege policy file enforced by wrapped `tricut proxy`")
	cmd.Flags().StringVar(&auditLog, "audit-log", ".tricut/proxy-audit.jsonl", "Hash-chained JSONL audit log path")
	cmd.Flags().StringVar(&approvalFile, "approval-file", ".tricut/approvals.json", "HITL approval ticket JSON path")
	cmd.Flags().BoolVar(&apply, "apply", false, "Write changes to disk (default: dry-run preview)")
	return cmd
}

func newUnwrapCmd() *cobra.Command {
	var (
		repoDir  string
		hostMode bool
		apply    bool
	)
	cmd := &cobra.Command{
		Use:   "unwrap",
		Short: "Cleanly remove `tricut proxy` wrappers and restore original MCP server commands",
		RunE: func(cmd *cobra.Command, args []string) error {
			if repoDir == "" && !hostMode {
				repoDir = "."
			}
			res, err := guard.Unwrap(guard.WrapOptions{
				RepoDir:  repoDir,
				HostMode: hostMode,
				DryRun:   !apply,
			})
			if err != nil {
				return err
			}
			for _, f := range res.Files {
				state := "DRY-RUN"
				if f.Applied {
					state = "UNWRAPPED"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "[%s] %s (%s)\n", state, f.FilePath, strings.Join(f.WrappedServers, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&repoDir, "repo", "", "Repository directory containing wrapped MCP configs")
	cmd.Flags().BoolVar(&hostMode, "host", false, "Also unwrap user-level workstation MCP configs")
	cmd.Flags().BoolVar(&apply, "apply", false, "Write unwrapped configs back to disk (default: dry-run)")
	return cmd
}

func newHookCmd() *cobra.Command {
	hookCmd := &cobra.Command{
		Use:   "hook",
		Short: "Native Claude Code & Cursor lifecycle hooks (`install` / `uninstall` / `status` / `eval` / `test`)",
		Long: `One-line zero-friction integration with native Claude Code (PreToolUse / PostToolUse / UserPromptSubmit)
and Cursor (beforeShellExecution / beforeMCPExecution / beforeReadFile / afterMCPExecution) hooks.
Persists zero-plaintext SHA-256 session taint & IFC fingerprints across hook invocations to block
.env leaks, shell RCE, SSRF, indirect prompt injection, and cross-tool Lethal Trifecta attacks.`,
	}

	// ---- 1. `tricut hook eval` ----
	var (
		evalClient        string
		evalPolicy        string
		evalPolicyFile    string
		evalAuditLog      string
		evalStateDir      string
		evalDenyTools     []string
		evalAllowTools    []string
		evalWorkspaces    []string
		evalDisableTaint  bool
		evalFailOpen      bool
		evalWebhookURL    string
		evalWebhookFormat string
	)
	evalCmd := &cobra.Command{
		Use:   "eval",
		Short: "Evaluate a Claude Code, Cursor, or generic hook JSON payload from stdin in <5ms",
		RunE: func(cmd *cobra.Command, args []string) error {
			const maxHookStdin = 2 * 1024 * 1024
			raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), maxHookStdin+1))
			if err != nil {
				return err
			}
			oversize := len(raw) > maxHookStdin
			if oversize {
				raw = raw[:maxHookStdin]
			}
			v := guard.EvalHookPayloadWithOptions(raw, guard.EvalHookOptions{
				Client:            guard.HookClient(evalClient),
				Policy:            guard.HookPolicy(evalPolicy),
				ExplicitPolicy:    cmd.Flags().Changed("policy"),
				PolicyFile:        evalPolicyFile,
				AuditLogPath:      evalAuditLog,
				StateDir:          evalStateDir,
				DenyTools:         evalDenyTools,
				AllowedTools:      evalAllowTools,
				AllowedWorkspaces: evalWorkspaces,
				DisableTaint:      evalDisableTaint,
				FailOpen:          evalFailOpen,
				Oversize:          oversize,
				Webhook: proxy.WebhookConfig{
					URL:    strings.TrimSpace(evalWebhookURL),
					Format: proxy.WebhookFormat(strings.ToLower(strings.TrimSpace(evalWebhookFormat))),
				},
			})
			outBytes, exitCode := guard.FormatHookResponse(v)
			fmt.Fprintln(cmd.OutOrStdout(), string(outBytes))
			if exitCode != 0 {
				return &exitCodeError{
					code:   exitCode,
					silent: true,
					err:    fmt.Errorf("%s", v.Reason),
				}
			}
			return nil
		},
	}
	evalCmd.Flags().StringVar(&evalClient, "client", "auto", "Hook wire format: auto | claude-code | cursor | generic")
	evalCmd.Flags().StringVar(&evalPolicy, "policy", "strict", "Enforcement policy: strict (deny) | ask (prompt user) | audit (log only)")
	evalCmd.Flags().StringVar(&evalPolicyFile, "policy-file", "", "Optional YAML/JSON least-privilege runtime policy file")
	evalCmd.Flags().StringVar(&evalAuditLog, "audit-log", "", "Optional SHA-256 hash-chained JSONL audit log path")
	evalCmd.Flags().StringVar(&evalStateDir, "state-dir", "", "Optional directory for zero-plaintext cross-turn session taint files")
	evalCmd.Flags().StringSliceVar(&evalDenyTools, "deny-tools", nil, "Comma-separated tool names to deny unconditionally")
	evalCmd.Flags().StringSliceVar(&evalAllowTools, "allow-tools", nil, "Optional least-privilege tool allowlist")
	evalCmd.Flags().StringSliceVar(&evalWorkspaces, "workspace", nil, "Allowed workspace root(s) confining file-path arguments")
	evalCmd.Flags().BoolVar(&evalDisableTaint, "disable-taint", false, "Disable cross-invocation session Lethal Trifecta taint persistence")
	evalCmd.Flags().BoolVar(&evalFailOpen, "fail-open", false, "Allow execution on malformed hook JSON (default: fail-closed in strict mode)")
	evalCmd.Flags().StringVar(&evalWebhookURL, "webhook", "", "Optional Feishu/DingTalk/WeCom/Slack/SIEM webhook URL for block alerts")
	evalCmd.Flags().StringVar(&evalWebhookFormat, "webhook-format", "auto", "Webhook payload format: auto | feishu | dingtalk | wecom | slack | generic")

	// ---- 2. `tricut hook install` ----
	var (
		instClaude     bool
		instCursor     bool
		instAll        bool
		instScope      string
		instPolicy     string
		instPolicyFile string
		instWorkspaces []string
		instBin        string
		instFile       string
		instAuditLog   string
		instForce      bool
		instGitMode    bool
		instRepoDir    string
		instGitFailOn  string
		instApply      bool
		instJSON       bool
	)
	installCmd := &cobra.Command{
		Use:   "install",
		Short: "One-line install of native Tricut security hooks for Claude Code, Cursor, or Git pre-commit",
		Long: `Installs Tricut's native lifecycle guardrails atomically (with .tricut.bak backup and full preservation of existing hooks):
  tricut hook install --claude-code --apply              # ~/.claude/settings.json (PreToolUse + PostToolUse + UserPromptSubmit)
  tricut hook install --cursor --apply                   # ~/.cursor/hooks.json (beforeShell + beforeMCP + beforeReadFile + afterMCP)
  tricut hook install --all --scope project --apply      # Project-local .claude/ & .cursor/ hooks
  tricut hook install --git --apply                      # Fast .git/hooks/pre-commit security gate`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if instGitMode {
				res, err := guard.InstallGitPreCommitHook(instRepoDir, instGitFailOn, !instApply)
				if err != nil {
					return err
				}
				if res.AlreadySet {
					fmt.Fprintf(cmd.OutOrStdout(), "Tricut Git pre-commit guard already installed in %s\n", res.HookPath)
					return nil
				}
				if !instApply {
					fmt.Fprintf(cmd.OutOrStdout(), "[DRY-RUN] Would install `%s` into %s (re-run with --apply)\n", res.Command, res.HookPath)
					return nil
				}
				fmt.Fprintf(cmd.OutOrStdout(), "[INSTALLED] Git pre-commit security gate written to %s\n", res.HookPath)
				return nil
			}

			var clients []guard.HookClient
			if instAll {
				clients = []guard.HookClient{guard.HookClientClaudeCode, guard.HookClientCursor}
			} else {
				if instClaude {
					clients = append(clients, guard.HookClientClaudeCode)
				}
				if instCursor {
					clients = append(clients, guard.HookClientCursor)
				}
			}
			if len(clients) == 0 {
				// Preserve legacy default (`tricut hook install [--file ...]`) targeting Claude Code.
				clients = []guard.HookClient{guard.HookClientClaudeCode}
			}
			if strings.TrimSpace(instFile) != "" && len(clients) > 1 {
				return fmt.Errorf("--file can only be used with a single client (--claude-code or --cursor)")
			}

			var scope guard.NativeHookScope
			switch strings.ToLower(strings.TrimSpace(instScope)) {
			case "", "user":
				scope = guard.ScopeUser
			case "project":
				scope = guard.ScopeProject
			default:
				return fmt.Errorf("invalid --scope %q (must be \"user\" or \"project\")", instScope)
			}
			results, err := guard.InstallNativeHooks(guard.NativeHookInstallOptions{
				Clients:           clients,
				Scope:             scope,
				RepoDir:           instRepoDir,
				TargetFile:        instFile,
				TricutBin:         instBin,
				Policy:            guard.HookPolicy(instPolicy),
				PolicyFile:        instPolicyFile,
				AllowedWorkspaces: instWorkspaces,
				AuditLog:          instAuditLog,
				Force:             instForce,
				DryRun:            !instApply,
			})
			if err != nil {
				return err
			}
			if instJSON {
				b, _ := json.MarshalIndent(results, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			for _, r := range results {
				evStr := strings.Join(r.Events, ", ")
				switch {
				case r.AlreadySet:
					fmt.Fprintf(cmd.OutOrStdout(), "[OK] %s (%s) already protected in %s (re-run with --force to update)\n", r.Client, r.Scope, r.TargetFile)
				case !instApply:
					fmt.Fprintf(cmd.OutOrStdout(), "[DRY-RUN] %s (%s): would wire [%s] -> `%s` in %s (re-run with --apply)\n", r.Client, r.Scope, evStr, r.Command, r.TargetFile)
				default:
					verb := "INSTALLED"
					if r.Updated {
						verb = "UPDATED"
					}
					fmt.Fprintf(cmd.OutOrStdout(), "[%s] %s (%s): wired [%s] in %s\n", verb, r.Client, r.Scope, evStr, r.TargetFile)
					if r.BackupFile != "" {
						fmt.Fprintf(cmd.OutOrStdout(), "  Backup saved: %s\n", r.BackupFile)
					}
				}
			}
			return nil
		},
	}
	installCmd.Flags().BoolVar(&instClaude, "claude-code", false, "Install native Claude Code hooks (PreToolUse + PostToolUse + UserPromptSubmit)")
	installCmd.Flags().BoolVar(&instCursor, "cursor", false, "Install native Cursor hooks (beforeShellExecution + beforeMCPExecution + beforeReadFile + afterMCPExecution)")
	installCmd.Flags().BoolVar(&instAll, "all", false, "Install native hooks for both Claude Code and Cursor")
	installCmd.Flags().StringVar(&instScope, "scope", "user", "Installation scope: user (~/.claude, ~/.cursor) | project (.claude, .cursor)")
	installCmd.Flags().StringVar(&instPolicy, "policy", "strict", "Hook enforcement mode: strict | ask | audit")
	installCmd.Flags().StringVar(&instPolicyFile, "policy-file", "", "Optional YAML/JSON least-privilege policy file to enforce in hooks")
	installCmd.Flags().StringSliceVar(&instWorkspaces, "workspace", nil, "Optional workspace root(s) confining file-path arguments")
	installCmd.Flags().StringVar(&instBin, "bin", "", "Optional explicit path to tricut binary (defaults to PATH or running executable)")
	installCmd.Flags().StringVar(&instFile, "file", "", "Explicit target settings.json / hooks.json path override")
	installCmd.Flags().StringVar(&instAuditLog, "audit-log", "", "Optional SHA-256 hash-chained audit log path recorded by hook eval")
	installCmd.Flags().BoolVar(&instForce, "force", false, "Update existing Tricut-managed hook entries in place")
	installCmd.Flags().BoolVar(&instGitMode, "git", false, "Install a fast native .git/hooks/pre-commit security gate in the repository")
	installCmd.Flags().StringVar(&instRepoDir, "repo", ".", "Repository path for --scope project or --git")
	installCmd.Flags().StringVar(&instGitFailOn, "fail-on", "high", "Severity threshold for --git pre-commit gate (critical|high|medium|low)")
	installCmd.Flags().BoolVar(&instApply, "apply", false, "Write hook config to disk (default: dry-run)")
	installCmd.Flags().BoolVar(&instJSON, "json", false, "Emit JSON output")

	// ---- 3. `tricut hook uninstall` ----
	var (
		unClaude  bool
		unCursor  bool
		unAll     bool
		unScope   string
		unRepoDir string
		unFile    string
		unApply   bool
		unJSON    bool
	)
	uninstallCmd := &cobra.Command{
		Use:   "uninstall",
		Short: "Surgically remove Tricut-managed hooks while preserving all user-authored hooks",
		RunE: func(cmd *cobra.Command, args []string) error {
			var clients []guard.HookClient
			if unAll || (!unClaude && !unCursor) {
				clients = []guard.HookClient{guard.HookClientClaudeCode, guard.HookClientCursor}
			} else {
				if unClaude {
					clients = append(clients, guard.HookClientClaudeCode)
				}
				if unCursor {
					clients = append(clients, guard.HookClientCursor)
				}
			}
			if strings.TrimSpace(unFile) != "" && len(clients) > 1 {
				return fmt.Errorf("--file can only be used with a single client (--claude-code or --cursor)")
			}
			var scope guard.NativeHookScope
			switch strings.ToLower(strings.TrimSpace(unScope)) {
			case "", "user":
				scope = guard.ScopeUser
			case "project":
				scope = guard.ScopeProject
			default:
				return fmt.Errorf("invalid --scope %q (must be \"user\" or \"project\")", unScope)
			}
			results, err := guard.UninstallNativeHooks(guard.NativeHookInstallOptions{
				Clients:    clients,
				Scope:      scope,
				RepoDir:    unRepoDir,
				TargetFile: unFile,
				DryRun:     !unApply,
			})
			if err != nil {
				return err
			}
			if unJSON {
				b, _ := json.MarshalIndent(results, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			for _, r := range results {
				switch {
				case r.NotFound:
					fmt.Fprintf(cmd.OutOrStdout(), "[SKIP] No Tricut hooks found in %s (%s)\n", r.TargetFile, r.Client)
				case !unApply:
					fmt.Fprintf(cmd.OutOrStdout(), "[DRY-RUN] Would remove Tricut hooks [%s] from %s (re-run with --apply)\n", strings.Join(r.Events, ", "), r.TargetFile)
				default:
					fmt.Fprintf(cmd.OutOrStdout(), "[REMOVED] Cleaned Tricut hooks [%s] from %s\n", strings.Join(r.Events, ", "), r.TargetFile)
					if r.BackupFile != "" {
						fmt.Fprintf(cmd.OutOrStdout(), "  Backup saved: %s\n", r.BackupFile)
					}
				}
			}
			return nil
		},
	}
	uninstallCmd.Flags().BoolVar(&unClaude, "claude-code", false, "Uninstall Claude Code hooks")
	uninstallCmd.Flags().BoolVar(&unCursor, "cursor", false, "Uninstall Cursor hooks")
	uninstallCmd.Flags().BoolVar(&unAll, "all", false, "Uninstall hooks from both Claude Code and Cursor")
	uninstallCmd.Flags().StringVar(&unScope, "scope", "user", "Target scope: user | project")
	uninstallCmd.Flags().StringVar(&unRepoDir, "repo", ".", "Repository path when --scope project")
	uninstallCmd.Flags().StringVar(&unFile, "file", "", "Explicit target config path override")
	uninstallCmd.Flags().BoolVar(&unApply, "apply", false, "Write changes to disk (default: dry-run)")
	uninstallCmd.Flags().BoolVar(&unJSON, "json", false, "Emit JSON output")

	// ---- 4. `tricut hook status` ----
	var (
		stRepoDir string
		stJSON    bool
	)
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Inspect live Tricut hook protection status across Claude Code and Cursor (user & project scopes)",
		RunE: func(cmd *cobra.Command, args []string) error {
			statuses := guard.InspectNativeHookStatus(stRepoDir, "")
			if stJSON {
				b, _ := json.MarshalIndent(statuses, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), "TRICUT NATIVE IDE HOOKS STATUS")
			fmt.Fprintln(cmd.OutOrStdout(), strings.Repeat("─", 78))
			for _, st := range statuses {
				badge := "NOT INSTALLED"
				if st.ParseError != "" {
					badge = "CORRUPT JSON "
				} else if st.Installed {
					if st.BinaryOK {
						badge = "PROTECTED    "
					} else {
						badge = "BIN MISSING  "
					}
				}
				fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %-11s %-7s  %s\n", badge, st.Client, "("+string(st.Scope)+")", st.TargetFile)
				if st.Installed {
					fmt.Fprintf(cmd.OutOrStdout(), "                 policy=%-6s events=[%s]\n", st.Policy, strings.Join(st.Events, ", "))
				} else if st.ParseError != "" {
					fmt.Fprintf(cmd.OutOrStdout(), "                 error: %s\n", st.ParseError)
				}
			}
			return nil
		},
	}
	statusCmd.Flags().StringVar(&stRepoDir, "repo", ".", "Repository path to inspect for project-level hooks")
	statusCmd.Flags().BoolVar(&stJSON, "json", false, "Emit JSON status report")

	// ---- 5. `tricut hook test` ----
	var testJSON bool
	testCmd := &cobra.Command{
		Use:   "test",
		Short: "Run 7 live native hook self-test scenarios (Claude Code, Cursor & cross-turn Lethal Trifecta)",
		RunE: func(cmd *cobra.Command, args []string) error {
			rep := guard.RunHookSelfTest("")
			if testJSON {
				b, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "TRICUT NATIVE HOOKS SELF-TEST (%d/%d passed)\n", rep.Passed, rep.Total)
				fmt.Fprintln(cmd.OutOrStdout(), strings.Repeat("─", 78))
				for _, tc := range rep.Cases {
					tag := "PASS"
					if !tc.Passed {
						tag = "FAIL"
					}
					rule := ""
					if tc.RuleID != "" {
						rule = " [" + tc.RuleID + "]"
					}
					fmt.Fprintf(cmd.OutOrStdout(), "  [%s] %s (%s/%s) %s -> %s%s\n", tag, tc.ID, tc.Client, tc.Event, tc.Scenario, tc.Actual, rule)
				}
			}
			if rep.Passed != rep.Total {
				return fmt.Errorf("hook self-test failed: %d/%d passed", rep.Passed, rep.Total)
			}
			return nil
		},
	}
	testCmd.Flags().BoolVar(&testJSON, "json", false, "Emit JSON self-test report")

	hookCmd.AddCommand(evalCmd, installCmd, uninstallCmd, statusCmd, testCmd)
	return hookCmd
}

func newAuditVerifyCmd() *cobra.Command {
	var (
		asJSON      bool
		exportCEF   string
		exportOTLP  string
		receiptsLog string
		pubKeyPath  string
	)
	cmd := &cobra.Command{
		Use:   "audit-verify [proxy-audit.jsonl]",
		Short: "Cryptographically verify SHA-256 audit hash chains or Ed25519 Signed Action Receipts, and optionally export CEF/OTLP SIEM telemetry",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if strings.TrimSpace(receiptsLog) != "" {
				pub, err := lockfile.LoadPublicKey(pubKeyPath)
				if err != nil {
					return fmt.Errorf("load --pubkey for receipt verification: %w", err)
				}
				n, err := proxy.VerifyReceiptsFile(receiptsLog, pub)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"[PASS] Verified %d Ed25519 Signed Action Receipt(s) in %s\n",
					"[通过] 已完成 %d 条 Ed25519 单动作密码学签名回执验签（%s）\n"), n, receiptsLog)
				if len(args) == 0 {
					return nil
				}
			}
			if len(args) == 0 {
				return fmt.Errorf("provide an audit log path or --receipts <file> --pubkey <pub>")
			}
			st, err := proxy.VerifyAuditChain(args[0])
			if err != nil {
				return err
			}
			if asJSON {
				b, _ := json.MarshalIndent(st, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else if st.Valid {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"[PASS] SHA-256 audit hash chain verified (%d entries, head=%s)\n",
					"[通过] SHA-256 运行时审计哈希链校验完整（共 %d 条，head=%s）\n"), st.Entries, st.HeadHash)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"[FAIL] Audit chain integrity violation at line %d: %s\n",
					"[失败] 审计哈希链在第 %d 行检测到篡改或断链：%s\n"), st.BrokenLine, st.Reason)
			}
			if !st.Valid {
				return fmt.Errorf("audit chain verification failed at line %d", st.BrokenLine)
			}
			if strings.TrimSpace(exportCEF) != "" || strings.TrimSpace(exportOTLP) != "" {
				events, err := proxy.ReadAuditEvents(args[0])
				if err != nil {
					return err
				}
				if strings.TrimSpace(exportCEF) != "" {
					var lines []string
					for _, ev := range events {
						lines = append(lines, proxy.FormatCEF(ev, version.Version))
					}
					content := strings.Join(lines, "\n")
					if content != "" {
						content += "\n"
					}
					if err := os.WriteFile(exportCEF, []byte(content), 0o644); err != nil {
						return err
					}
					fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
						"Exported %d ArcSight CEF SIEM records to %s\n",
						"已导出 %d 条 ArcSight CEF SIEM 审计记录至 %s\n"), len(events), exportCEF)
				}
				if strings.TrimSpace(exportOTLP) != "" {
					otlpBytes, err := proxy.ExportOTLPJSON(events, "tricut-firewall", version.Version)
					if err != nil {
						return err
					}
					if err := os.WriteFile(exportOTLP, otlpBytes, 0o644); err != nil {
						return err
					}
					fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
						"Exported %d OpenTelemetry GenAI/MCP OTLP/JSON spans to %s\n",
						"已导出 %d 条 OpenTelemetry GenAI/MCP OTLP/JSON 追踪 Span 至 %s\n"), len(events), exportOTLP)
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit JSON verification result")
	cmd.Flags().StringVar(&exportCEF, "export-cef", "", "Export verified audit log as ArcSight CEF:0 SIEM lines (Splunk/QRadar/Sentinel)")
	cmd.Flags().StringVar(&exportOTLP, "export-otlp", "", "Export verified audit log as OpenTelemetry GenAI/MCP OTLP/JSON trace spans")
	cmd.Flags().StringVar(&receiptsLog, "receipts", "", "Optional JSONL Signed Action Receipts file to cryptographically verify with --pubkey")
	cmd.Flags().StringVar(&pubKeyPath, "pubkey", ".tricut/keys/tricut-lock.pub", "Ed25519 public key PEM used to verify --receipts")
	return cmd
}

func newLLMProxyCmd() *cobra.Command {
	var (
		listenAddr         string
		upstream           string
		protocol           string
		policyMode         string
		maxRPM             int
		maxLoops           int
		maxTokens          int
		auditLog           string
		webhookURL         string
		webhookFormat      string
		semanticGuard      bool
		semanticEndpoint   string
		semanticModel      string
		semanticFailClosed bool
	)
	cmd := &cobra.Command{
		Use:   "llm-proxy",
		Short: "Transparent LLM API & A2A Security Gateway (prompt secret redaction, indirect injection block & runaway loop circuit breaker)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(upstream) == "" {
				return fmt.Errorf("--upstream is required (e.g. https://api.openai.com or http://127.0.0.1:11434)")
			}
			if strings.TrimSpace(webhookURL) != "" {
				if err := proxy.ValidateWebhookURL(webhookURL); err != nil {
					return err
				}
			}
			mode := proxy.ModeStrict
			if strings.EqualFold(strings.TrimSpace(policyMode), "audit") {
				mode = proxy.ModeAudit
			}
			var auditWriter *os.File
			if auditLog != "" {
				f, err := os.OpenFile(auditLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
				if err != nil {
					return fmt.Errorf("open audit log %s: %w", auditLog, err)
				}
				defer f.Close()
				auditWriter = f
			}
			var semGuard *semanticguard.Guard
			if semanticGuard {
				semGuard = semanticguard.New(semanticguard.Options{
					Enabled:    true,
					Endpoint:   strings.TrimSpace(semanticEndpoint),
					Model:      strings.TrimSpace(semanticModel),
					APIKey:     os.Getenv("TRICUT_LLM_API_KEY"),
					FailClosed: semanticFailClosed,
				})
			}
			return llmproxy.ServeHTTP(cmd.Context(), llmproxy.Config{
				Mode:             mode,
				Protocol:         llmproxy.Protocol(strings.ToLower(strings.TrimSpace(protocol))),
				MaxRPM:           maxRPM,
				MaxIdenticalLoop: maxLoops,
				MaxTokenBudget:   maxTokens,
				AuditOut:         auditWriter,
				InitialPrevHash:  proxy.ResolveChainHead(auditLog),
				SemanticGuard:    semGuard,
				Webhook: proxy.WebhookConfig{
					URL:    strings.TrimSpace(webhookURL),
					Format: proxy.WebhookFormat(strings.ToLower(strings.TrimSpace(webhookFormat))),
				},
			}, listenAddr, upstream)
		},
	}
	cmd.Flags().StringVar(&listenAddr, "listen", "127.0.0.1:9091", "Loopback listen address for LLM/A2A security gateway")
	cmd.Flags().StringVar(&upstream, "upstream", "", "Upstream LLM API or A2A endpoint URL (required)")
	cmd.Flags().StringVar(&protocol, "protocol", "auto", "Wire protocol: auto | openai | anthropic | a2a")
	cmd.Flags().StringVar(&policyMode, "policy", "strict", "Enforcement mode: strict | audit")
	cmd.Flags().IntVar(&maxRPM, "max-rpm", 60, "Rogue-agent circuit breaker requests/minute ceiling")
	cmd.Flags().IntVar(&maxLoops, "max-loops", 5, "Rogue-agent circuit breaker consecutive identical-loop ceiling")
	cmd.Flags().IntVar(&maxTokens, "max-tokens", 250000, "Cumulative estimated token budget ceiling per session")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Optional SHA-256 hash-chained JSONL audit ledger path")
	cmd.Flags().StringVar(&webhookURL, "webhook", "", "Optional Feishu/DingTalk/WeCom/Slack/SIEM alert webhook URL")
	cmd.Flags().StringVar(&webhookFormat, "webhook-format", "auto", "Webhook payload format: auto | feishu | dingtalk | wecom | slack | generic")
	cmd.Flags().BoolVar(&semanticGuard, "semantic-guard", false, "Enable hybrid semantic prompt-injection guardrail (fast-path + optional local Ollama/OpenAI guard model)")
	cmd.Flags().StringVar(&semanticEndpoint, "semantic-endpoint", "", "Optional local Ollama/OpenAI guard model URL (e.g. http://127.0.0.1:11434/v1/chat/completions)")
	cmd.Flags().StringVar(&semanticModel, "semantic-model", "llama-guard3:1b", "Classifier model for --semantic-guard")
	cmd.Flags().BoolVar(&semanticFailClosed, "semantic-fail-closed", false, "Block requests if --semantic-endpoint is unreachable (default: fail-open)")
	return cmd
}

func newWatchCmd() *cobra.Command {
	var (
		hostMode      bool
		repoDirs      []string
		mcpURLs       []string
		probeMCP      bool
		interval      time.Duration
		stateFile     string
		driftLog      string
		webhookURL    string
		webhookFormat string
		once          bool
		failOnDrift   bool
	)
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Continuously monitor AI configs and live MCP endpoints for silent Rug-Pull tampering & send SOC webhook alerts",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(webhookURL) != "" {
				if err := proxy.ValidateWebhookURL(webhookURL); err != nil {
					return err
				}
			}
			host, repos := hostMode, repoDirs
			if !host && len(repos) == 0 && len(mcpURLs) == 0 {
				repos = []string{"."}
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			_, err := watch.Run(ctx, watch.Options{
				HostMode:      host,
				RepoDirs:      repos,
				MCPURLs:       mcpURLs,
				ProbeMCP:      probeMCP,
				Interval:      interval,
				StateFile:     stateFile,
				DriftLog:      driftLog,
				WebhookURL:    webhookURL,
				WebhookFormat: webhookFormat,
				Once:          once,
				FailOnDrift:   failOnDrift,
				Lang:          activeLang(),
				Out:           cmd.OutOrStdout(),
			})
			return err
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Watch local workstation AI agent configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to watch")
	cmd.Flags().StringSliceVar(&mcpURLs, "url", nil, "Explicit live HTTP/Streamable-HTTP MCP endpoint URL(s) to fingerprint")
	cmd.Flags().BoolVar(&probeMCP, "probe", true, "Fingerprint live HTTP MCP endpoints discovered in configs for Rug-Pulls")
	cmd.Flags().DurationVar(&interval, "interval", 30*time.Second, "Polling interval between drift sweeps")
	cmd.Flags().StringVar(&stateFile, "state", ".tricut/watch-state.json", "Baseline fingerprint state JSON file")
	cmd.Flags().StringVar(&driftLog, "drift-log", "", "Optional append-only JSONL audit file recording all detected drifts and MCP Rug-Pulls")
	cmd.Flags().StringVar(&webhookURL, "webhook", "", "Enterprise SOC/IM webhook URL (Feishu, DingTalk, WeCom, Slack, SIEM)")
	cmd.Flags().StringVar(&webhookFormat, "webhook-format", "auto", "Webhook format: auto | feishu | dingtalk | wecom | slack | generic")
	cmd.Flags().BoolVar(&once, "once", false, "Run one sweep against --state and exit (ideal for cron/CI)")
	cmd.Flags().BoolVar(&failOnDrift, "fail-on-drift", false, "Exit non-zero if any drift or MCP Rug-Pull is detected")
	return cmd
}

func newTopCmd() *cobra.Command {
	var (
		endpoint string
		demoMode bool
		hubMode  bool
		once     bool
		noColor  bool
		interval time.Duration
	)
	cmd := &cobra.Command{
		Use:   "top",
		Short: "Zero-dependency live ANSI terminal dashboard for Tricut Runtime Shield, Sparklines & Fleet Hub",
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return tui.RunLoopWithOptions(ctx, cmd.OutOrStdout(), tui.RunOptions{
				Endpoint: endpoint,
				Demo:     demoMode,
				HubMode:  hubMode,
				Once:     once,
				Color:    !noColor,
				Interval: interval,
				Lang:     activeLang(),
			})
		},
	}
	cmd.Flags().StringVar(&endpoint, "url", "http://127.0.0.1:8765", "Running Tricut Unified Command Center or Fleet Hub URL")
	cmd.Flags().BoolVar(&demoMode, "demo", false, "Render rich standalone in-memory runtime firewall telemetry without a running server")
	cmd.Flags().BoolVar(&hubMode, "hub", false, "Render live Fleet Hub multi-node posture leaderboard and score deltas")
	cmd.Flags().BoolVar(&once, "once", false, "Render one snapshot frame and exit")
	cmd.Flags().BoolVar(&noColor, "no-color", false, "Disable ANSI terminal colors")
	cmd.Flags().DurationVar(&interval, "interval", 2*time.Second, "Refresh interval")
	return cmd
}

func newProbeCmd() *cobra.Command {
	var (
		urlStr  string
		cmdStr  string
		demo    bool
		timeout int
		asJSON  bool
	)
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Live MCP Server Inspector: handshake tools/resources/prompts, detect poisoning & compute SHA-256 Rug-Pull fingerprints",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			dur := time.Duration(timeout) * time.Second
			var (
				rep mcpschema.LiveProbeReport
				err error
			)
			switch {
			case demo || strings.TrimSpace(urlStr) == "demo://poisoned-mcp":
				rep = mcpschema.ProbeDemo()
			case strings.TrimSpace(urlStr) != "":
				rep, err = mcpschema.ProbeHTTP(cmd.Context(), urlStr, dur)
			case strings.TrimSpace(cmdStr) != "":
				parts := strings.Fields(cmdStr)
				rep, err = mcpschema.ProbeStdio(cmd.Context(), parts[0], parts[1:], dur)
			case len(args) > 0:
				rep, err = mcpschema.ProbeStdio(cmd.Context(), args[0], args[1:], dur)
			default:
				return fmt.Errorf("specify --url <http(s)://...>, --cmd <stdio-cmd>, --demo, or -- <command> [args...]")
			}
			if err != nil {
				return err
			}
			if asJSON {
				b, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			w := cmd.OutOrStdout()
			fmt.Fprintf(w, "\n%s\n%s\n",
				i18n.Pick(lang, "TRICUT LIVE MCP INSPECTOR", "TRICUT 实时 MCP 协议安全体检"),
				strings.Repeat("─", 78))
			fmt.Fprintf(w, "  Target      : %s (%s)\n", rep.Target, rep.Transport)
			if rep.ServerName != "" {
				fmt.Fprintf(w, "  Server      : %s %s (protocol %s)\n", rep.ServerName, rep.ServerVersion, rep.ProtocolVersion)
			}
			fmt.Fprintf(w, "  Risk Score  : %d/100  |  Bundle SHA-256: %s  |  %dms\n", rep.RiskScore, rep.BundleHash, rep.DurationMS)
			fmt.Fprintf(w, "  Surface     : %d tool(s), %d resource(s), %d prompt(s)  |  Findings: %d\n",
				len(rep.Tools), len(rep.Resources), len(rep.Prompts), len(rep.Findings))
			for _, t := range rep.Tools {
				flagStr := "clean"
				if len(t.Flags) > 0 {
					flagStr = strings.Join(t.Flags, ",")
				}
				fmt.Fprintf(w, "  [%-8s] tool %-24s sha256=%s (%s)\n", strings.ToUpper(t.RiskLevel), t.Name, t.Fingerprint, flagStr)
			}
			for _, f := range rep.Findings {
				fmt.Fprintf(w, "  ! [%s] %s — %s\n", strings.ToUpper(string(f.Severity)), f.RuleID, i18n.Pick(lang, f.Title, f.TitleZH))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&urlStr, "url", "", "Remote or loopback Streamable HTTP / JSON-RPC MCP server URL")
	cmd.Flags().StringVar(&cmdStr, "cmd", "", "Local stdio MCP server command string (e.g. 'tricut mcp-server')")
	cmd.Flags().BoolVar(&demo, "demo", false, "Run against built-in zero-network poisoned MCP server showcase")
	cmd.Flags().IntVar(&timeout, "timeout", 8, "Handshake & inspection timeout in seconds")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Emit machine-readable JSON LiveProbeReport")
	return cmd
}
