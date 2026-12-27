package main

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/S3096/tricut/internal/analyzer/ruleengine"
	"github.com/S3096/tricut/internal/attest"
	"github.com/S3096/tricut/internal/bundle"
	"github.com/S3096/tricut/internal/config"
	"github.com/S3096/tricut/internal/i18n"
	"github.com/S3096/tricut/internal/lockfile"
	"github.com/S3096/tricut/internal/remediate"
	"github.com/S3096/tricut/internal/report"
	"github.com/S3096/tricut/internal/scanner"
)

func newLockCmd() *cobra.Command {
	var (
		hostMode  bool
		repoDirs  []string
		probeMCP  bool
		outPath   string
		signLock  bool
		keyPath   string
		keygenDir string
	)
	cmd := &cobra.Command{
		Use:   "lock",
		Short: "Pin SHA-256 hashes & capability baselines (with optional Ed25519 cryptographic signing)",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			if strings.TrimSpace(keygenDir) != "" {
				privP, pubP, _, _, err := lockfile.GenerateKeyPair(keygenDir)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"Generated Ed25519 signing keypair:\n  Private key (keep secret): %s\n  Public key  (share/CI)   : %s\n",
					"已生成 Ed25519 锁文件签名密钥对：\n  私钥（妥善保管）: %s\n  公钥（用于验签）: %s\n"), privP, pubP)
				return nil
			}
			host, repos, err := resolveTargets(hostMode, repoDirs)
			if err != nil {
				return err
			}
			res, err := scanner.Run(scanner.Options{HostMode: host, RepoDirs: repos, ConfigPath: globalConfigPath, ProbeMCP: probeMCP})
			if err != nil {
				return err
			}
			lf := lockfile.Build(res.Assets)
			if signLock || strings.TrimSpace(keyPath) != "" {
				var priv ed25519.PrivateKey
				if strings.TrimSpace(keyPath) != "" {
					priv, err = lockfile.LoadPrivateKey(keyPath)
					if err != nil {
						return err
					}
				} else {
					privP, pubP, genPriv, _, err := lockfile.GenerateKeyPair(".tricut/keys")
					if err != nil {
						return err
					}
					priv = genPriv
					fmt.Fprintf(os.Stderr, i18n.Pick(lang,
						"Generated default Ed25519 keypair at %s and %s\n",
						"已自动生成默认 Ed25519 密钥对：%s 与 %s\n"), privP, pubP)
				}
				if err := lockfile.Sign(&lf, priv); err != nil {
					return err
				}
			}
			if err := lockfile.Write(outPath, lf); err != nil {
				return err
			}
			if lf.Signature != nil {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"Locked & Ed25519-signed %d AI agent asset(s) to %s (key_id=%s)\n",
					"已锁定并使用 Ed25519 签名 %d 项 AI 智能体资产至 %s（key_id=%s）\n"), len(lf.Entries), outPath, lf.Signature.KeyID)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"Locked %d AI agent asset(s) to %s\n",
					"已将 %d 项 AI 智能体资产指纹固化至锁文件 %s\n"), len(lf.Entries), outPath)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Include host workstation configs in lockfile")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to lock")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Include live MCP tools/list schemas in lockfile")
	cmd.Flags().StringVarP(&outPath, "output", "o", "tricut.lock.json", "Lockfile output path")
	cmd.Flags().BoolVar(&signLock, "sign", false, "Sign the lockfile with Ed25519 cryptographic attestation")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to Ed25519 PKCS#8 PEM private key (implies --sign)")
	cmd.Flags().StringVar(&keygenDir, "keygen", "", "Generate an Ed25519 signing keypair in the given directory and exit")
	return cmd
}

func newVerifyCmd() *cobra.Command {
	var (
		hostMode   bool
		repoDirs   []string
		probeMCP   bool
		lockPath   string
		pubKeyPath string
		asJSON     bool
	)
	cmd := &cobra.Command{
		Use:   "verify",
		Short: "Detect Rug-Pull tampering, lockfile forgery (Ed25519), or silent capability escalation",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			host, repos, err := resolveTargets(hostMode, repoDirs)
			if err != nil {
				return err
			}
			res, err := scanner.Run(scanner.Options{HostMode: host, RepoDirs: repos, ConfigPath: globalConfigPath, ProbeMCP: probeMCP})
			if err != nil {
				return err
			}
			var pub ed25519.PublicKey
			if strings.TrimSpace(pubKeyPath) != "" {
				pub, err = lockfile.LoadPublicKey(pubKeyPath)
				if err != nil {
					return err
				}
			}
			drift, err := lockfile.VerifyWithPublicKey(lockPath, res.Assets, pub)
			if err != nil {
				return err
			}
			if asJSON {
				b, _ := json.MarshalIndent(drift, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else if drift.Clean {
				sigNote := ""
				if drift.SignatureVerified {
					sigNote = i18n.Pick(lang, " [Ed25519 Signature Verified]", " [Ed25519 密码学签名校验通过]")
				}
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"[PASS] All %d locked AI agent asset(s) verified clean against %s%s\n",
					"[通过] 全部 %d 项已锁定 AI 资产指纹校验一致（%s）%s\n"), drift.TotalPinned, lockPath, sigNote)
			} else {
				if drift.SignatureChecked && !drift.SignatureVerified {
					fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
						"[SIGNATURE INVALID] Lockfile cryptographic attestation failed: %s\n",
						"[签名校验失败] 锁文件 Ed25519 密码学签名异常（疑似被篡改）：%s\n"), drift.SignatureError)
				}
				if len(drift.Drifts) > 0 {
					fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
						"[DRIFT DETECTED] %d change(s) found against %s:\n",
						"[检测到篡改/Rug-Pull 漂移] 对比 %s 共发现 %d 项变更：\n"),
						func() any {
							if lang == i18n.LangZH {
								return lockPath
							}
							return len(drift.Drifts)
						}(),
						func() any {
							if lang == i18n.LangZH {
								return len(drift.Drifts)
							}
							return lockPath
						}())
					for _, d := range drift.Drifts {
						fmt.Fprintf(cmd.OutOrStdout(), "  - [%-19s] %s (%s)\n    %s\n", d.Status, d.Name, d.Path, d.Detail)
					}
				}
			}
			if drift.SignatureChecked && !drift.SignatureVerified {
				return fmt.Errorf("lockfile Ed25519 signature verification failed: %s", drift.SignatureError)
			}
			if !drift.Clean {
				return &exitCodeError{code: 2, silent: true}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Include host workstation configs in verification")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to verify")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Compare live MCP tools/list schemas against lockfile")
	cmd.Flags().StringVarP(&lockPath, "lock", "l", "tricut.lock.json", "Lockfile path to verify against")
	cmd.Flags().StringVar(&pubKeyPath, "pubkey", "", "Path to trusted Ed25519 PKIX PEM public key for cryptographic signature verification")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output drift report as JSON")
	return cmd
}

func newFixCmd() *cobra.Command {
	var (
		hostMode    bool
		repoDirs    []string
		apply       bool
		minCutOnly  bool
		snapshotDir string
	)
	cmd := &cobra.Command{
		Use:   "fix",
		Short: "Preview (--dry-run default) or apply (--apply) rollback-safe security hardening patches",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			host, repos, err := resolveTargets(hostMode, repoDirs)
			if err != nil {
				return err
			}
			res, err := scanner.Run(scanner.Options{HostMode: host, RepoDirs: repos, ConfigPath: globalConfigPath})
			if err != nil {
				return err
			}
			dryRun := !apply
			var selectedFiles []string
			if minCutOnly {
				seen := map[string]bool{}
				for _, act := range res.MinCutPlan.Actions {
					if p := strings.TrimSpace(act.FilePath); p != "" && !seen[p] {
						seen[p] = true
						selectedFiles = append(selectedFiles, p)
					}
				}
				if len(selectedFiles) == 0 {
					fmt.Println(i18n.Pick(lang, "No Minimum-Cut hardening files required (0 active Trifecta chains).", "当前无需最小割定点修复（0 条活跃致命三要素链）。"))
					return nil
				}
			}
			fixRes, err := remediate.ApplySelected(res.Findings, snapshotDir, dryRun, selectedFiles)
			if err != nil {
				return err
			}
			if len(fixRes.Changes) == 0 {
				fmt.Println(i18n.Pick(lang, "No auto-fixable findings require modification.", "当前无需要自动修复的安全项。"))
				return nil
			}
			modeLabel := i18n.Pick(lang,
				"DRY-RUN PREVIEW (pass --apply to write changes)",
				"预览模式（传入 --apply 即可写入并自动备份快照）")
			if apply {
				modeLabel = fmt.Sprintf(i18n.Pick(lang,
					"APPLIED (snapshot=%s; undo with `tricut restore %s`)",
					"已应用加固（快照=%s；随时可用 `tricut restore %s` 无损回滚）"), fixRes.SnapshotID, fixRes.SnapshotID)
			}
			fmt.Printf("Tricut Fix — %s\n", modeLabel)
			for i, ch := range fixRes.Changes {
				fmt.Printf("  %d. [%s] %s (+%d/-%d)\n     %s (%s -> %s)\n",
					i+1, ch.AutoFixID, ch.FilePath, ch.LinesAdded, ch.LinesRemoved, ch.Description, ch.BeforeHash, ch.AfterHash)
				if ch.Diff != "" {
					for _, dl := range strings.Split(ch.Diff, "\n") {
						fmt.Printf("     %s\n", dl)
					}
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Scan and fix host workstation configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to fix")
	cmd.Flags().BoolVar(&apply, "apply", false, "Apply fixes to disk after creating a rollback snapshot")
	cmd.Flags().BoolVar(&minCutOnly, "min-cut", false, "Surgically patch ONLY the files selected by Tricut's Minimum-Cut hardening plan")
	cmd.Flags().StringVar(&snapshotDir, "snapshot-dir", ".tricut/snapshots", "Directory to store rollback snapshots")
	return cmd
}

func newRestoreCmd() *cobra.Command {
	var snapshotDir string
	cmd := &cobra.Command{
		Use:   "restore <snapshot-id>",
		Short: "Roll back files modified by a previous `tricut fix --apply` run",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			restored, err := remediate.Restore(snapshotDir, args[0])
			if err != nil {
				return err
			}
			fmt.Printf(i18n.Pick(lang,
				"Restored %d file(s) from snapshot %s:\n",
				"已从快照 %s 字节级还原 %d 个文件：\n"),
				func() any {
					if lang == i18n.LangZH {
						return args[0]
					}
					return len(restored)
				}(),
				func() any {
					if lang == i18n.LangZH {
						return len(restored)
					}
					return args[0]
				}())
			for _, p := range restored {
				fmt.Printf("  - %s\n", p)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&snapshotDir, "snapshot-dir", ".tricut/snapshots", "Snapshot directory")
	return cmd
}

func newRulesCmd() *cobra.Command {
	var rulesDir string
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List or validate built-in and custom YAML security rules",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			eng, err := scanner.LoadRuleEngine(rulesDir)
			if err != nil {
				return err
			}
			list := eng.Rules()
			fmt.Printf(i18n.Pick(lang,
				"Loaded %d declarative YAML rules (+ 46 built-in deep semantic, AST, de-obfuscation, Unicode, Secret, OAuth & MCP-Schema detectors):\n\n",
				"已加载 %d 条声明式 YAML 规则（+ 46 项内置深度语义 / AST / 反混淆 / Unicode 隐写 / 多云密钥 / OAuth / MCP Schema 检测器）：\n\n"), len(list))
			for _, r := range list {
				cve := "-"
				if len(r.Info.CVE) > 0 {
					cve = strings.Join(r.Info.CVE, ",")
				}
				asi := strings.Join(r.Info.OWASPASI, "/")
				title := i18n.Pick(lang, r.Info.Name, r.Info.NameZH)
				fmt.Printf("  %-44s %-8s  OWASP:%-14s  CVE:%-22s  %s\n",
					r.ID, i18n.SeverityLabel(lang, r.Info.Severity), asi, cve, title)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&rulesDir, "rules-dir", "", "Optional custom rules directory")

	var strict bool
	valCmd := &cobra.Command{
		Use:   "validate <file-or-dir>",
		Short: "Validate YAML rule syntax, RE2 regexes, OWASP ASI IDs, and bilingual coverage",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			issues, checked, err := ruleengine.ValidatePath(args[0])
			if err != nil {
				return err
			}
			errCount, warnCount := 0, 0
			for _, iss := range issues {
				if iss.Level == "error" {
					errCount++
				} else {
					warnCount++
				}
				fmt.Printf("  [%-7s] %s (%s): %s\n", strings.ToUpper(iss.Level), iss.File, iss.RuleID, iss.Message)
			}
			fmt.Printf(i18n.Pick(lang,
				"Validated %d rule file(s): %d error(s), %d warning(s)\n",
				"共校验 %d 条规则文件：%d 项错误，%d 项警告\n"), checked, errCount, warnCount)
			if errCount > 0 || (strict && warnCount > 0) {
				return &exitCodeError{code: 2, silent: true}
			}
			return nil
		},
	}
	valCmd.Flags().BoolVar(&strict, "strict", false, "Treat warnings (e.g. missing Chinese translations) as validation failures")
	cmd.AddCommand(valCmd)

	var (
		newSeverity string
		newCategory string
		newOWASP    string
		newOutDir   string
	)
	newRuleCmd := &cobra.Command{
		Use:   "new <rule-id>",
		Short: "Scaffold a new bilingual YAML security rule ready for `rules validate --strict` and PR submission",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ruleID := strings.TrimSpace(args[0])
			if ruleID == "" || strings.ContainsAny(ruleID, "/\\ \t") {
				return fmt.Errorf("invalid rule-id %q", ruleID)
			}
			outDir := newOutDir
			if outDir == "" {
				outDir = filepath.Join("rules", newCategory)
			}
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				return err
			}
			slug := strings.ToLower(strings.ReplaceAll(ruleID, "_", "-"))
			outPath := filepath.Join(outDir, slug+".yaml")
			if _, err := os.Stat(outPath); err == nil {
				return fmt.Errorf("rule file already exists: %s", outPath)
			}
			cvss := 7.5
			switch strings.ToLower(newSeverity) {
			case "critical":
				cvss = 9.2
			case "high":
				cvss = 7.8
			case "medium":
				cvss = 5.5
			case "low":
				cvss = 3.1
			}
			tpl := fmt.Sprintf(`id: %s
info:
  name: "TODO: Concise English rule title for %s"
  name_zh: "TODO: 简明中文安全规则标题（%s）"
  severity: %s
  cvss: %.1f
  owasp_asi:
    - %s
  cwe:
    - CWE-284
  description: "TODO: Explain the attack vector and why this configuration or pattern is risky."
  description_zh: "TODO: 说明该攻击面原理以及为何此配置或模式存在安全风险。"
  references:
    - https://genai.owasp.org/
target:
  asset_kinds:
    - config
    - mcp_server
    - skill
match:
  condition: and
  clauses:
    - type: regex
      pattern: 'TODO_REPLACE_WITH_RE2_PATTERN'
remediation:
  summary: "TODO: Actionable English hardening instruction."
  summary_zh: "TODO: 可直接落地的中文安全加固建议。"
  fix_cost: 1
`, ruleID, ruleID, ruleID, strings.ToLower(newSeverity), cvss, strings.ToUpper(newOWASP))
			if err := os.WriteFile(outPath, []byte(tpl), 0o644); err != nil {
				return err
			}
			lang := activeLang()
			fmt.Printf(i18n.Pick(lang,
				"Created bilingual rule scaffold: %s\nNext steps:\n  1. Fill in the regex/json_path match clause & descriptions.\n  2. Validate with: tricut rules validate --strict %s\n  3. Add 1 vulnerable + 1 benign fixture under benchmarks/ and open a PR!\n",
				"已生成双语安全规则脚手架：%s\n后续步骤：\n  1. 补充 RE2 正则或 json_path 匹配条件与说明。\n  2. 运行校验：tricut rules validate --strict %s\n  3. 在 benchmarks/ 下补充 1 份恶意样本与 1 份正常样本即可提交 PR！\n"), outPath, outPath)
			return nil
		},
	}
	newRuleCmd.Flags().StringVar(&newSeverity, "severity", "high", "Rule severity: critical | high | medium | low")
	newRuleCmd.Flags().StringVar(&newCategory, "category", "mcp", "Rule category subfolder under rules/ (cve|mcp|skills|hardening|docker|agents|cicd)")
	newRuleCmd.Flags().StringVar(&newOWASP, "owasp", "ASI04", "Primary OWASP Agentic Top 10 ID (ASI01-ASI10)")
	newRuleCmd.Flags().StringVar(&newOutDir, "out", "", "Optional explicit output directory (defaults to rules/<category>)")
	cmd.AddCommand(newRuleCmd)

	var (
		signPackKey string
		instPubKey  string
		instDestDir string
	)
	signPackCmd := &cobra.Command{
		Use:   "sign-pack <pack-dir>",
		Short: "Cryptographically sign a community YAML rule pack directory with Ed25519 (writes pack.sig.json)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			privKey, err := lockfile.LoadPrivateKey(signPackKey)
			if err != nil {
				return err
			}
			m, err := ruleengine.SignPack(args[0], privKey)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Signed rule pack %q (%d rules) -> %s\n", m.PackName, len(m.Files), filepath.Join(args[0], "pack.sig.json"))
			return nil
		},
	}
	signPackCmd.Flags().StringVar(&signPackKey, "key", "tricut-lock.key", "Path to Ed25519 private key (generate via `tricut lock --keygen`)")
	cmd.AddCommand(signPackCmd)

	installPackCmd := &cobra.Command{
		Use:   "install <pack-dir>",
		Short: "Verify (Ed25519 + strict YAML lint) and install a community rule pack into .tricut/rules",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var pubKey ed25519.PublicKey
			if strings.TrimSpace(instPubKey) != "" {
				var err error
				pubKey, err = lockfile.LoadPublicKey(instPubKey)
				if err != nil {
					return err
				}
			}
			dest := instDestDir
			if strings.TrimSpace(dest) == "" {
				dest = filepath.Join(".tricut", "rules", filepath.Base(filepath.Clean(args[0])))
			}
			n, err := ruleengine.VerifyAndInstallPack(args[0], dest, pubKey)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Verified & installed %d rule(s) into %s\n", n, dest)
			return nil
		},
	}
	installPackCmd.Flags().StringVar(&instPubKey, "pubkey", "", "Optional Ed25519 public key path to require cryptographic pack signature verification")
	installPackCmd.Flags().StringVar(&instDestDir, "dest", "", "Destination rule pack directory (defaults to .tricut/rules/<pack>)")
	cmd.AddCommand(installPackCmd)

	var (
		updSource string
		updPubKey string
		updDest   string
	)
	updateCmd := &cobra.Command{
		Use:   "update",
		Short: "Sync and cryptographically verify (Ed25519 + SHA-256) a signed community rule catalog from URL or local mirror",
		RunE: func(cmd *cobra.Command, args []string) error {
			var pubKey ed25519.PublicKey
			if strings.TrimSpace(updPubKey) != "" {
				var err error
				pubKey, err = lockfile.LoadPublicKey(updPubKey)
				if err != nil {
					return err
				}
			}
			sum, err := ruleengine.UpdateFromSource(cmd.Context(), updSource, updDest, pubKey)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Updated %d verified rule(s) from %s (%s) -> %s (ed25519=%v)\n",
				sum.InstalledCount, sum.PackName, sum.Source, sum.DestDir, sum.VerifiedSig)
			return nil
		},
	}
	updateCmd.Flags().StringVar(&updSource, "source", "", "Signed rule pack base HTTPS URL or local mirror directory (required)")
	updateCmd.Flags().StringVar(&updPubKey, "pubkey", "", "Ed25519 public key PEM (required for remote HTTP/HTTPS catalogs)")
	updateCmd.Flags().StringVar(&updDest, "dest", filepath.Join(".tricut", "rules", "community"), "Destination directory for verified community rules")
	_ = updateCmd.MarkFlagRequired("source")
	cmd.AddCommand(updateCmd)

	return cmd
}

func newInitCmd() *cobra.Command {
	var (
		repoDir string
		force   bool
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize .tricut.yaml security policy and initial tricut.lock.json baseline in one command",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			target := repoDir
			if target == "" {
				cwd, err := os.Getwd()
				if err != nil {
					return err
				}
				target = cwd
			}
			abs, err := filepath.Abs(target)
			if err != nil {
				return err
			}

			policyPath := filepath.Join(abs, ".tricut.yaml")
			policyCreated := false
			if _, err := os.Stat(policyPath); err != nil || force {
				const starterPolicy = `# Tricut AI Agent & MCP Security Policy
# Docs: https://github.com/S3096/tricut
ignore_paths:
  - "**/node_modules/**"
  - "**/.git/**"
  - "**/testdata/**"
ignore_rules: []
min_severity: low
`
				if err := os.WriteFile(policyPath, []byte(starterPolicy), 0o644); err != nil {
					return err
				}
				policyCreated = true
			}

			lockPath := filepath.Join(abs, "tricut.lock.json")
			lockCreated := false
			pinned := 0
			if _, err := os.Stat(lockPath); err != nil || force {
				res, err := scanner.Run(scanner.Options{RepoDirs: []string{abs}, ConfigPath: policyPath})
				if err != nil {
					return err
				}
				lf := lockfile.Build(res.Assets)
				if err := lockfile.Write(lockPath, lf); err != nil {
					return err
				}
				lockCreated = true
				pinned = len(lf.Entries)
			}

			fmt.Printf(i18n.Pick(lang,
				"Tricut initialized in %s:\n  - Policy: %s (created=%v)\n  - Lockfile: %s (created=%v, pinned=%d assets)\nNext: run `tricut ui --repo %s` or `tricut scan --repo %s --fail-on high`\n",
				"Tricut 已在 %s 完成一键初始化：\n  - 策略文件：%s（新建=%v）\n  - 防篡改锁文件：%s（新建=%v，已锁定 %d 项资产）\n下一步：运行 `tricut ui --repo %s` 或 `tricut scan --repo %s --fail-on high`\n"),
				abs, policyPath, policyCreated, lockPath, lockCreated, pinned, abs, abs)
			return nil
		},
	}
	cmd.Flags().StringVar(&repoDir, "repo", "", "Target repository directory (defaults to current directory)")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing .tricut.yaml and tricut.lock.json")
	return cmd
}

func newBomCmd() *cobra.Command {
	var (
		hostMode bool
		repoDirs []string
		probeMCP bool
		outPath  string
	)
	cmd := &cobra.Command{
		Use:   "bom",
		Short: "Export a CycloneDX 1.6 AI-BOM (assets, npm/PyPI PURLs, dependency graph, and OWASP ASI vulnerabilities)",
		RunE: func(cmd *cobra.Command, args []string) error {
			lang := activeLang()
			host, repos, err := resolveTargets(hostMode, repoDirs)
			if err != nil {
				return err
			}
			res, err := scanner.Run(scanner.Options{
				HostMode:   host,
				RepoDirs:   repos,
				ConfigPath: globalConfigPath,
				ProbeMCP:   probeMCP,
			})
			if err != nil {
				return err
			}
			bomBytes, err := report.RenderCycloneDX(res)
			if err != nil {
				return err
			}
			if outPath != "" {
				if err := os.WriteFile(outPath, bomBytes, 0o644); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), i18n.Pick(lang,
					"CycloneDX 1.6 AI-BOM written to %s (%d assets, %d findings)\n",
					"CycloneDX 1.6 AI-BOM 物料清单已写入 %s（%d 项资产，%d 条风险）\n"),
					outPath, res.Summary.TotalAssets, res.Summary.TotalFindings)
				return nil
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(bomBytes))
			return nil
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Include local workstation AI agent configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to inventory")
	cmd.Flags().BoolVar(&probeMCP, "probe-mcp", false, "Include live HTTP MCP tool schemas")
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "Write CycloneDX 1.6 JSON to file instead of stdout")
	return cmd
}

func newAttestCmd() *cobra.Command {
	var (
		hostMode    bool
		repoDirs    []string
		outPath     string
		keyPath     string
		keyDir      string
		subjectName string
	)
	cmd := &cobra.Command{
		Use:   "attest",
		Short: "Generate an Ed25519-signed in-toto v1 / SLSA DSSE AI security posture attestation",
		RunE: func(cmd *cobra.Command, args []string) error {
			host, repos, err := resolveTargets(hostMode, repoDirs)
			if err != nil {
				return err
			}
			res, err := scanner.Run(scanner.Options{HostMode: host, RepoDirs: repos, ConfigPath: globalConfigPath})
			if err != nil {
				return err
			}
			var privPath, pubPath string
			if strings.TrimSpace(keyPath) != "" {
				privPath = keyPath
			} else {
				privPath = filepath.Join(keyDir, "tricut-lock.key")
				pubPath = filepath.Join(keyDir, "tricut-lock.pub")
			}
			priv, err := lockfile.LoadPrivateKey(privPath)
			if err != nil {
				genPriv, genPub, pKey, _, gerr := lockfile.GenerateKeyPair(keyDir)
				if gerr != nil {
					return fmt.Errorf("generate Ed25519 attestation keypair: %w", gerr)
				}
				priv = pKey
				privPath, pubPath = genPriv, genPub
				fmt.Fprintf(cmd.ErrOrStderr(), "Generated Ed25519 signing keypair: %s (pub: %s)\n", privPath, pubPath)
			}
			stmt := attest.BuildStatement(res, subjectName)
			env, err := attest.Sign(stmt, priv)
			if err != nil {
				return err
			}
			if err := attest.WriteEnvelope(outPath, env); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Signed in-toto v1 DSSE posture attestation -> %s (score=%d/100 grade=%s findings=%d chains=%d key=%s)\n",
				outPath, stmt.Predicate.Score, stmt.Predicate.Grade, stmt.Predicate.FindingsCount, stmt.Predicate.TrifectaChains, env.Signatures[0].KeyID)
			return nil
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Include local workstation AI configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to attest")
	cmd.Flags().StringVar(&outPath, "out", "tricut-posture.intoto.json", "Output DSSE in-toto attestation JSON path")
	cmd.Flags().StringVar(&keyPath, "key", "", "Path to existing Ed25519 PKCS#8 private key PEM (auto-generated in --key-dir if absent)")
	cmd.Flags().StringVar(&keyDir, "key-dir", ".tricut/keys", "Directory to load or generate Ed25519 signing keys")
	cmd.Flags().StringVar(&subjectName, "subject", "", "Logical subject name recorded in the in-toto statement")
	return cmd
}

func newVerifyAttestCmd() *cobra.Command {
	var (
		filePath   string
		pubPath    string
		minScore   int
		maxChains  int
		formatJSON bool
	)
	cmd := &cobra.Command{
		Use:   "verify-attest",
		Short: "Cryptographically verify a DSSE-signed Tricut in-toto v1 posture attestation",
		RunE: func(cmd *cobra.Command, args []string) error {
			pub, err := lockfile.LoadPublicKey(pubPath)
			if err != nil {
				return fmt.Errorf("load public key: %w", err)
			}
			env, err := attest.ReadEnvelope(filePath)
			if err != nil {
				return fmt.Errorf("read attestation: %w", err)
			}
			stmt, err := attest.Verify(env, pub)
			if err != nil {
				return err
			}
			if formatJSON {
				b, _ := json.MarshalIndent(stmt, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "[VERIFIED] in-toto v1 posture attestation (%s): score=%d/100 grade=%s findings=%d chains=%d subjects=%d\n",
					filePath, stmt.Predicate.Score, stmt.Predicate.Grade, stmt.Predicate.FindingsCount, stmt.Predicate.TrifectaChains, len(stmt.Subject))
			}
			if minScore > 0 && stmt.Predicate.Score < minScore {
				return fmt.Errorf("attested posture score %d/100 is below required minimum %d/100", stmt.Predicate.Score, minScore)
			}
			if maxChains >= 0 && stmt.Predicate.TrifectaChains > maxChains {
				return fmt.Errorf("attested Trifecta chains %d exceeds maximum %d", stmt.Predicate.TrifectaChains, maxChains)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&filePath, "file", "tricut-posture.intoto.json", "Path to DSSE in-toto attestation JSON")
	cmd.Flags().StringVar(&pubPath, "pub", ".tricut/keys/tricut-lock.pub", "Path to Ed25519 PKIX public key PEM")
	cmd.Flags().IntVar(&minScore, "min-score", 0, "Optional minimum posture score gate (0 disables)")
	cmd.Flags().IntVar(&maxChains, "max-chains", -1, "Optional maximum Lethal Trifecta chain gate (-1 disables)")
	cmd.Flags().BoolVar(&formatJSON, "json", false, "Print verified in-toto statement as JSON")
	return cmd
}

func newSuppressCmd() *cobra.Command {
	var cfgPath string
	cmd := &cobra.Command{
		Use:   "suppress",
		Short: "Manage time-bounded rule suppressions in .tricut.yaml (list, add, remove, prune expired)",
	}
	cmd.PersistentFlags().StringVar(&cfgPath, "file", ".tricut.yaml", "Path to .tricut.yaml policy file")

	var format string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List active and expired rule suppressions",
		RunE: func(cmd *cobra.Command, args []string) error {
			pol, _, err := config.Load(cfgPath, nil)
			if err != nil {
				return err
			}
			now := time.Now().UTC()
			if format == "json" {
				b, _ := json.MarshalIndent(map[string]any{
					"config_path": cfgPath,
					"active":      pol.ActiveSuppressions(now),
					"expired":     pol.ExpiredSuppressions(now),
				}, "", "  ")
				fmt.Fprintln(cmd.OutOrStdout(), string(b))
				return nil
			}
			if len(pol.Suppressions) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "No suppressions configured in %s\n", cfgPath)
				return nil
			}
			for _, s := range pol.Suppressions {
				status := "ACTIVE"
				if s.IsExpired(now) {
					status = "EXPIRED"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "[%s] %s  path=%q  expires=%q  reason=%q\n", status, s.RuleID, s.Path, s.ExpiresAt, s.Reason)
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&format, "format", "terminal", "Output format: terminal | json")

	var ruleID, pathVal, reason, expires string
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "Add or update a documented, optionally expiring rule suppression",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := config.AddSuppression(cfgPath, config.Suppression{
				RuleID:    ruleID,
				Path:      pathVal,
				Reason:    reason,
				ExpiresAt: expires,
			}); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Added suppression %s (path=%q, expires=%q) to %s\n", ruleID, pathVal, expires, cfgPath)
			return nil
		},
	}
	addCmd.Flags().StringVar(&ruleID, "rule", "", "Rule ID to suppress (required)")
	addCmd.Flags().StringVar(&pathVal, "path", "", "Optional relative file path scope")
	addCmd.Flags().StringVar(&reason, "reason", "", "Justification for audit trail")
	addCmd.Flags().StringVar(&expires, "expires", "", "Optional YYYY-MM-DD expiry date")
	_ = addCmd.MarkFlagRequired("rule")

	var rmRule, rmPath string
	removeCmd := &cobra.Command{
		Use:   "remove",
		Short: "Remove a suppression entry by rule ID (and optional path)",
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := config.RemoveSuppression(cfgPath, rmRule, rmPath)
			if err != nil {
				return err
			}
			if !ok {
				fmt.Fprintf(cmd.OutOrStdout(), "No matching suppression found for %s\n", rmRule)
				return nil
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Removed suppression %s from %s\n", rmRule, cfgPath)
			return nil
		},
	}
	removeCmd.Flags().StringVar(&rmRule, "rule", "", "Rule ID to remove (required)")
	removeCmd.Flags().StringVar(&rmPath, "path", "", "Optional path scope to match")
	_ = removeCmd.MarkFlagRequired("rule")

	pruneCmd := &cobra.Command{
		Use:   "prune",
		Short: "Prune all expired suppressions from .tricut.yaml",
		RunE: func(cmd *cobra.Command, args []string) error {
			n, err := config.PruneExpiredSuppressions(cfgPath, time.Now().UTC())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Pruned %d expired suppression(s) from %s\n", n, cfgPath)
			return nil
		},
	}

	cmd.AddCommand(listCmd, addCmd, removeCmd, pruneCmd)
	return cmd
}

func newBundleCmd() *cobra.Command {
	var (
		hostMode bool
		repoDirs []string
		outPath  string
	)
	cmd := &cobra.Command{
		Use:   "bundle",
		Short: "Export a self-contained air-gapped .tar.gz auditor bundle (JSON + SARIF + CycloneDX + In-Toto + Brief + HTML)",
		RunE: func(cmd *cobra.Command, args []string) error {
			host, repos, err := resolveTargets(hostMode, repoDirs)
			if err != nil {
				return err
			}
			res, err := scanner.Run(scanner.Options{HostMode: host, RepoDirs: repos, ConfigPath: globalConfigPath})
			if err != nil {
				return err
			}
			man, err := bundle.Create(res, outPath, activeLang())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created air-gapped Tricut audit bundle -> %s (%d checksummed artifacts, score=%d/100 grade=%s)\n",
				outPath, len(man.Files), man.Score, man.Grade)
			return nil
		},
	}
	cmd.Flags().BoolVar(&hostMode, "host", false, "Include local workstation AI configs")
	cmd.Flags().StringSliceVar(&repoDirs, "repo", nil, "Repository directory path(s) to bundle")
	cmd.Flags().StringVarP(&outPath, "out", "o", "tricut-audit-bundle.tar.gz", "Output .tar.gz bundle path")
	return cmd
}
