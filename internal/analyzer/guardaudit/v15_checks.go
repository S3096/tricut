package guardaudit

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-ASYM-007: Cross-Domain Symmetric Ciphertext Confusion ---
	reSymEncryptHelper   = regexp.MustCompile(`(?i)\bdef\s+(encrypt_[a-zA-Z0-9_]+|seal_[a-zA-Z0-9_]+)\s*\(|\bfunction\s+(encrypt[A-Za-z0-9_]*)\s*\(`)
	reSymDecryptHelper   = regexp.MustCompile(`(?i)\bdef\s+(decrypt_[a-zA-Z0-9_]+|unseal_[a-zA-Z0-9_]+)\s*\(|\bfunction\s+(decrypt[A-Za-z0-9_]*)\s*\(`)
	reSymCryptoPrimitive = regexp.MustCompile(`(?i)(?:SALT_KEY|MASTER_KEY|SECRET_KEY|Fernet|AESGCM|SecretBox|nacl\.secret|createCipheriv|createDecipheriv|encrypt_value|decrypt_value)`)
	reAEADDomainSepGuard = regexp.MustCompile(`(?i)(?:associated_data\s*=|aad\s*=|setAAD\s*\(|HKDF\s*\(|derive_key|domain_sep|purpose_prefix)`)
	reRouteDecorator     = regexp.MustCompile(`(?im)(?:@(?:app|router)\.(?:post|get|put|patch)\s*\(\s*["']([^"']+)["']|\b(?:app|router)\.(?:post|get|put|patch)\s*\(\s*["']([^"']+)["'])`)
	reRouteAuthDep       = regexp.MustCompile(`(?i)(?:Depends\s*\([^)]*(?:auth|user|key|token|admin|verify|session)|require_auth|verify_api_key|api_key_auth|authMiddleware)`)
	reStandardAuthRoute  = regexp.MustCompile(`(?i)^(?:/api(?:/v\d+)?)?/(?:login|signin|sign-in|refresh|logout|token)(?:/|$)`)

	// --- TRICUT-ASYM-008: Agent Shell Permission-Parser Bypass ---
	reShellPermClassifier = regexp.MustCompile(`(?i)\b(?:is_read_only|SAFE_COMMANDS|READ_ONLY_COMMANDS|ALLOWED_READ_ONLY|BashCommandParser|classify_command|check_command_permission)\b`)
	reWindowsCmdExec      = regexp.MustCompile(`(?i)(?:\[\s*["']cmd(?:\.exe)?["']\s*,\s*["']/c["']|spawn(?:Sync)?\s*\(\s*["']cmd(?:\.exe)?["']\s*,\s*\[\s*["']/c["']|cmd\s+/c\b)`)
	rePOSIXParser         = regexp.MustCompile(`(?i)(?:tree_sitter_bash|tree-sitter-bash|shlex\.split|bashlex)`)
	reWinQuoteReject      = regexp.MustCompile(`(?i)(?:["']'["']\s+in\s+|\.includes\s*\(\s*["']'["']\s*\)|reject_single_quote|WINDOWS_FORBIDDEN_CHARS|cmd_forbidden|disallow_single_quotes)`)
	reAllowlistDeclStart  = regexp.MustCompile(`(?i)(?:SAFE_COMMANDS|READ_ONLY_COMMANDS|ALLOWED_READ_ONLY)\s*(?::[^=\n]+)?=\s*[\{\[\(]`)
	rePrintfLiteral       = regexp.MustCompile(`["']printf["']`)
	rePrintfDashVBlocked  = regexp.MustCompile(`(?is)(?:printf[^\n;]{0,140}(?:["']-v["']|startswith\s*\(\s*["']-v["'])|printf_has_v|block_printf_v|disallow_printf_v|["']-v["'][^\n;]{0,80}printf)`)

	// --- TRICUT-ASYM-009: Asymmetric Path-Traversal Validation (Upload vs Download) ---
	rePathCanonicalGuard  = regexp.MustCompile(`(?i)(?:\.normalize\s*\(\s*\)\.startsWith\s*\(|\.toRealPath\s*\(|os\.path\.realpath\s*\(|os\.path\.commonpath\s*\(|filepath\.Rel\s*\(|path\.resolve\s*\([^)]+\)[\s\S]{0,80}\.startsWith\s*\()`)
	reUploadMethodDecl    = regexp.MustCompile(`(?im)(?:public|private|protected)?\s*(?:static\s+)?(?:[a-zA-Z0-9_<>\[\], ?]+\s+)?(saveFile|uploadFile|storeFile|writeUploadedFile)\s*\(|(?:async\s+)?def\s+(save_file|upload_file|store_file)\s*\(|func\s+(?:\([^)]*\)\s*)?(SaveFile|UploadFile|StoreFile)\s*\(`)
	reUploadJoinWriteSink = regexp.MustCompile(`(?i)(?:new\s+File\s*\(|Paths\.get\s*\(|os\.path\.join\s*\(|filepath\.Join\s*\(|path\.join\s*\()[\s\S]{0,360}(?:transferTo\s*\(|mkdirs\s*\(|Files\.write|os\.WriteFile|writeFile|open\s*\([^)]*["']w)`)
	rePathContainGuard    = regexp.MustCompile(`(?i)(?:\.normalize\s*\(\s*\)\.startsWith\s*\(|\b(?:target|dest|resolved|full|file|out|upload|save)[a-zA-Z0-9_]*\.(?:startsWith|startswith)\s*\(|filepath\.Rel\s*\(|realpath\s*\(|commonpath\s*\(|filepath\.Base\s*\(|os\.path\.basename\s*\(|isSafePath|validatePath|\^\s*\[a-zA-Z0-9_-)`)
	reGeneratedRandomName = regexp.MustCompile(`(?i)(?:UUID\.randomUUID\s*\(|uuid\.uuid4\s*\(|crypto\.randomUUID\s*\()`)

	// --- TRICUT-ASYM-010: Asymmetric Host-Side Git Execution Hardening ---
	reGitHardenedFlag    = regexp.MustCompile(`(?i)(?:core\.hooksPath=/dev/null|GIT_CONFIG_NOSYSTEM=1|core\.sshCommand=false|core\.fsmonitor=|protocol\.allow=never|protocol\.ext\.allow=never)`)
	reGitHooksAndFSMon   = regexp.MustCompile(`(?i)(?:core\.fsmonitor=|core\.sshCommand=false|GIT_CONFIG_NOSYSTEM=1)`)
	reGitStageOrArchive  = regexp.MustCompile(`(?i)(?:["']add["']\s*,\s*["'](?:-A|--all|\.)["']|["']git["'][^\n]{0,160}["']archive["']|\bgit\b[^\n]{0,120}\b(?:add\s+(?:-A|--all|\.)|archive\b))`)
	reGitWorktreePinned  = regexp.MustCompile(`(?i)(?:core\.worktree|--work-tree|GIT_WORK_TREE)`)
	reGitBarePinned      = regexp.MustCompile(`(?i)core\.bare=false`)
	reRawGitExecCall     = regexp.MustCompile(`(?s)(?:exec\.Command(?:Context)?\s*\([^;]{0,80}"git"|subprocess\.(?:run|Popen|check_output|call)\s*\(\s*\[\s*["']git["']|(?:spawn|execFile)(?:Sync)?\s*\(\s*["']git["'])`)
	reBenignGitMetaArgs  = regexp.MustCompile(`(?i)["'](?:--version|--help|rev-parse|status|diff|log|show|branch|tag|ls-files|ls-remote|describe|symbolic-ref|merge-base|cat-file|for-each-ref|check-ignore)["']`)
	reGitHardenedHelper  = regexp.MustCompile(`(?i)\b(?:hardenedGit|safeGit|runSafeGit|gitSafeArgs|gitSafeConfig|hardened_git|safe_git|secureGit|sanitizedGit|vcsHardened)\b`)
	reGitHardenedFnDecl  = regexp.MustCompile(`(?im)(?:\bfunc\s+(?:\([^)]*\)\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|\b(?:export\s+)?(?:async\s+)?function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(|\bdef\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\()`)
	reCIScriptPath       = regexp.MustCompile(`(?i)/(?:\.github|scripts/ci|tools|hack)/`)
	reVariadicGoParam    = regexp.MustCompile(`(?m)\bfunc\s+(?:\([^)]*\)\s*)?[a-z][a-zA-Z0-9_]*\s*\([^)\n]*\b([a-zA-Z_][a-zA-Z0-9_]*)\s+\.\.\.\s*string`)
	reGoFuncDeclStart    = regexp.MustCompile(`(?m)^func\s+`)

	// --- TRICUT-ASYM-011: Unbounded Subprocess CLI Argument Unpacking ---
	reGoArgvAppendFlag  = regexp.MustCompile(`(?s)append\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*"--[a-zA-Z0-9_-]+"[^;]{0,120}\bappend\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*([a-zA-Z0-9_.]+)\.\.\.\s*\)`)
	reGoArgvLiteralFlag = regexp.MustCompile(`(?s)([a-zA-Z_][a-zA-Z0-9_]*)\s*:=\s*\[\]string\s*\{[^}]{0,160}"--[a-zA-Z0-9_-]+"\s*,?\s*\}[^;]{0,120}\bappend\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*,\s*([a-zA-Z0-9_.]+)\.\.\.\s*\)`)
	rePyArgvExtend      = regexp.MustCompile(`(?s)(?:([a-zA-Z_][a-zA-Z0-9_]*)\.append\s*\(\s*["']--[a-zA-Z0-9_-]+["']\s*\)|([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\[[^\]]{0,160}["']--[a-zA-Z0-9_-]+["']\s*,?\s*\])[^\n]{0,120}\n[ \t]*([a-zA-Z_][a-zA-Z0-9_]*)\.extend\s*\(\s*([a-zA-Z0-9_.()]+)\s*\)`)
	reSubprocessExecCue = regexp.MustCompile(`(?:exec\.Command(?:Context)?\s*\(|subprocess\.(?:run|Popen|check_output|call)\s*\()`)
	reDashPrefixGuard   = regexp.MustCompile(`(?i)(?:strings\.HasPrefix\s*\([^,\n]+,\s*"-"\s*\)|\.startswith\s*\(\s*["']-["']\s*\)|allowed[A-Z_][a-zA-Z0-9_]*\[|in\s+ALLOWED_|valid_[a-z_]+_set|re\.fullmatch|regexp\.MustCompile\s*\(\s*` + "`" + `\^\[a-zA-Z0-9)`)
	reArgvEndSentinel   = regexp.MustCompile(`(?:append\s*\([^,\n]+,\s*"--"\s*\)|\.append\s*\(\s*["']--["']\s*\)|,\s*["']--["']\s*,)`)
)

// checkCiphertextConfusion detects TRICUT-ASYM-007:
// A repository defines symmetric encrypt/decrypt helpers without AEAD associated data (AAD) or
// per-purpose key derivation, exposes an unauthenticated sealing route (e.g., `/register`), and
// authenticates a distinct sibling route solely by calling the decrypt helper without standard auth.
func checkCiphertextConfusion(group []model.Asset, maskedByIdx []string) []model.Finding {
	type cryptoPair struct {
		enc, dec, file string
	}
	var pairs []cryptoPair

	for i, a := range group {
		ext := strings.ToLower(filepath.Ext(a.Path))
		if ext != ".py" && ext != ".ts" && ext != ".js" {
			continue
		}
		m := maskedByIdx[i]
		if !reSymCryptoPrimitive.MatchString(m) || reAEADDomainSepGuard.MatchString(m) {
			continue
		}
		var encs, decs []string
		for _, em := range reSymEncryptHelper.FindAllStringSubmatch(m, -1) {
			if name := firstNonEmpty(em[1:]); name != "" {
				encs = append(encs, name)
			}
		}
		for _, dm := range reSymDecryptHelper.FindAllStringSubmatch(m, -1) {
			if name := firstNonEmpty(dm[1:]); name != "" {
				decs = append(decs, name)
			}
		}
		for _, e := range encs {
			for _, d := range decs {
				pairs = append(pairs, cryptoPair{enc: e, dec: d, file: filepath.Base(a.Path)})
			}
		}
	}
	if len(pairs) == 0 {
		return nil
	}

	for _, pair := range pairs {
		sealerRoutes := map[string]bool{}
		var decryptTargetAsset *model.Asset
		decryptHitLine := 0
		decryptRoute := ""

		for i := range group {
			a := &group[i]
			ext := strings.ToLower(filepath.Ext(a.Path))
			if ext != ".py" && ext != ".ts" && ext != ".js" {
				continue
			}
			m := maskedByIdx[i]
			if reAEADDomainSepGuard.MatchString(m) {
				continue
			}
			locs := reRouteDecorator.FindAllStringSubmatchIndex(m, -1)
			for idx, loc := range locs {
				end := len(m)
				if idx+1 < len(locs) {
					end = locs[idx+1][0]
				}
				if end-loc[0] > 2800 {
					end = loc[0] + 2800
				}
				routeSlice := m[loc[0]:end]
				routePath := ""
				if loc[2] >= 0 && loc[3] > loc[2] {
					routePath = m[loc[2]:loc[3]]
				} else if len(loc) >= 6 && loc[4] >= 0 && loc[5] > loc[4] {
					routePath = m[loc[4]:loc[5]]
				}
				if routePath == "" || reStandardAuthRoute.MatchString(routePath) || reRouteAuthDep.MatchString(routeSlice) {
					continue
				}
				callsEnc := strings.Contains(routeSlice, pair.enc+"(")
				callsDec := strings.Contains(routeSlice, pair.dec+"(")
				if callsEnc && !callsDec {
					sealerRoutes[routePath] = true
				}
				if callsDec && !callsEnc && decryptTargetAsset == nil {
					decryptTargetAsset = a
					decryptHitLine = lineNumber(a.Content, loc[0])
					decryptRoute = routePath
				}
			}
		}

		if len(sealerRoutes) == 0 || decryptTargetAsset == nil {
			continue
		}
		sealerRoute := ""
		for sr := range sealerRoutes {
			if sr != decryptRoute {
				sealerRoute = sr
				break
			}
		}
		if sealerRoute == "" {
			continue
		}
		return []model.Finding{{
			ID:            fmt.Sprintf("TRICUT-ASYM-007:%s:%d", decryptTargetAsset.ID, decryptHitLine),
			RuleID:        "TRICUT-ASYM-007",
			Title:         "Cross-Domain Symmetric Ciphertext Confusion Enables Unauthenticated Gateway Access",
			TitleZH:       "跨域对称密文混淆：无鉴权加密接口签发的密文可冒充受信任认证令牌",
			Description:   fmt.Sprintf("Shared symmetric helpers `%s`/`%s` (%s) encrypt and decrypt values under one key without AEAD associated data (AAD) or per-purpose key derivation. An unauthenticated route (`%s`) seals attacker-reachable values with `%s()`, while distinct sibling route `%s` lacks standard auth middleware and accepts values decrypted by `%s()` as valid credentials.", pair.enc, pair.dec, pair.file, sealerRoute, pair.enc, decryptRoute, pair.dec),
			DescriptionZH: fmt.Sprintf("共享对称加解密函数 `%s`/`%s`（%s）未绑定 AEAD 关联数据（AAD）或按用途派生独立子密钥；无鉴权路由 `%s` 调用 `%s()` 签发密文，而缺少常规鉴权中间件的兄弟路由 `%s` 直接将 `%s()` 解密结果当作有效认证凭据，形成跨域密文混淆认证绕过。", pair.enc, pair.dec, pair.file, sealerRoute, pair.enc, decryptRoute, pair.dec),
			Severity:      model.SeverityHigh,
			CVSS:          8.2,
			OWASPASI:      []string{"ASI03"},
			CWE:           []string{"CWE-347", "CWE-287"},
			Adapter:       decryptTargetAsset.Adapter,
			AssetID:       decryptTargetAsset.ID,
			FilePath:      decryptTargetAsset.Path,
			Line:          decryptHitLine,
			Evidence:      fmt.Sprintf("unauth sealer %s (%s) + unauth decrypt-as-auth %s (%s) sharing non-AAD crypto (%s)", sealerRoute, pair.enc, decryptRoute, pair.dec, pair.file),
			Remediation:   "Bind explicit domain-separation AAD (or HKDF purpose-derived subkeys) to every symmetric encryption context, enforce standard auth dependencies on every gateway route, and fail closed when decrypted payloads do not match the expected typed schema.",
			RemediationZH: "为每种业务用途绑定独立的 AEAD AAD 域标签或通过 HKDF 派生独立子密钥，在所有网关路由强制启用标准鉴权依赖，并在解密结构校验失败时严格默认拒绝（Fail-Closed）。",
			FixCost:       2,
		}}
	}
	return nil
}

// checkShellPermissionParserBypass detects TRICUT-ASYM-008:
//  1. POSIX shell parser (shlex / tree-sitter-bash) classifying Windows `cmd /c` commands without rejecting
//     single quotes or cmd.exe metacharacters globally;
//  2. Including `printf` in a read-only/safe shell command allowlist without blocking `-v` variable mutation.
func checkShellPermissionParserBypass(a model.Asset, masked string) []model.Finding {
	if !reShellPermClassifier.MatchString(masked) {
		return nil
	}

	var reasons []string
	hitIdx := -1

	if reWindowsCmdExec.MatchString(masked) && rePOSIXParser.MatchString(masked) && !reWinQuoteReject.MatchString(masked) {
		reasons = append(reasons, "POSIX shell parser classifies Windows `cmd /c` commands without rejecting single-quoted operands")
		if loc := reWindowsCmdExec.FindStringIndex(masked); loc != nil {
			hitIdx = loc[0]
		}
	}

	// Inspect arbitrarily large SAFE_COMMANDS / READ_ONLY_COMMANDS sets/lists via balanced delimiter extraction.
	for _, loc := range reAllowlistDeclStart.FindAllStringIndex(masked, -1) {
		openIdx := loc[1] - 1
		block := extractBalancedDelim(masked, openIdx, 4096)
		if rePrintfLiteral.MatchString(block) && !rePrintfDashVBlocked.MatchString(masked) {
			reasons = append(reasons, "read-only command allowlist permits `printf` without blocking `-v` environment variable reassignment")
			if hitIdx < 0 {
				hitIdx = loc[0]
			}
			break
		}
	}

	if len(reasons) == 0 {
		return nil
	}
	line := lineNumber(a.Content, hitIdx)
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-ASYM-008:%s:%d", a.ID, line),
		RuleID:        "TRICUT-ASYM-008",
		Title:         "Agent Shell Permission-Parser Bypass (Cross-Shell Quoting Differential or `printf -v` Env Mutation)",
		TitleZH:       "智能体 Shell 权限解析器绕过（跨 Shell 引号差异或只读白名单允许 `printf -v` 变量篡改）",
		Description:   "This shell tool permission classifier enforces a read-only or safe-command policy, yet " + strings.Join(reasons, " and ") + ". A prompt-injected command can slip past auto-allow checks to execute arbitrary commands or overwrite shell variables (`PATH`, `IFS`).",
		DescriptionZH: "该 Shell 权限分类器虽实现了只读/安全命令白名单策略，但存在解析差异缺口：" + strings.Join(reasons, "；") + "。被提示词注入的命令可借此绕过自动放行校验并执行任意命令或覆写 `PATH` 等环境变量。",
		Severity:      model.SeverityHigh,
		CVSS:          8.8,
		OWASPASI:      []string{"ASI02", "ASI05"},
		CWE:           []string{"CWE-78", "CWE-863"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          line,
		Evidence:      strings.Join(reasons, "; "),
		Remediation:   "Never validate Windows `cmd.exe` commands with a POSIX shell parser (use direct argv execution without `cmd /c` or enforce a strict non-quote Windows metacharacter denylist), and explicitly reject `printf -v` inside read-only command classifiers.",
		RemediationZH: "严禁使用 POSIX 解析器校验 Windows `cmd /c` 命令（优先无 Shell 数组直调或全局拒绝单引号与 cmd 元字符），并在只读命令白名单中显式禁止 `printf -v` 选项。",
		FixCost:       1,
	}}
}

// checkAsymmetricPathTraversal detects TRICUT-ASYM-009:
// Within the same file storage manager (Java/Go/Python/TS), read/download paths enforce canonical root
// containment (`normalize().startsWith`, `realpath`, `filepath.Rel`), while the sibling save/upload
// method concatenates a caller-controlled path component into a write sink without validation.
func checkAsymmetricPathTraversal(a model.Asset, masked, ext string) []model.Finding {
	if !rePathCanonicalGuard.MatchString(masked) {
		return nil
	}
	locs := reUploadMethodDecl.FindAllStringIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}
	for _, loc := range locs {
		var body string
		if ext == ".py" {
			funcs := extractPythonFunctions(masked)
			for _, fn := range funcs {
				if fn.startByte <= loc[0] && loc[0] < fn.endByte {
					body = fn.body
					break
				}
			}
		} else {
			braceIdx := findJSFuncBodyBrace(masked, loc[1]-1)
			if braceIdx >= 0 {
				endIdx := findMatchingBrace(masked, braceIdx, 4000)
				if endIdx > braceIdx {
					body = masked[loc[0]:endIdx]
				}
			}
		}
		if body == "" {
			continue
		}
		// Exempt upload methods that generate purely random server-side filenames with zero caller filename/subdir join.
		if reGeneratedRandomName.MatchString(body) && !strings.Contains(strings.ToLower(body), "getoriginalfilename") && !strings.Contains(strings.ToLower(body), "category") && !strings.Contains(strings.ToLower(body), "folder") {
			continue
		}
		if reUploadJoinWriteSink.MatchString(body) && !rePathContainGuard.MatchString(body) {
			line := lineNumber(a.Content, loc[0])
			ev := fmt.Sprintf("upload/save method (%s) writes joined path without canonical root check enforced elsewhere in %s",
				strings.TrimSpace(firstLine(body)), filepath.Base(a.Path))
			if len(ev) > 170 {
				ev = ev[:167] + "..."
			}
			return []model.Finding{{
				ID:            fmt.Sprintf("TRICUT-ASYM-009:%s:%d", a.ID, line),
				RuleID:        "TRICUT-ASYM-009",
				Title:         "Asymmetric Path-Traversal Validation: Upload/Save Method Omits Root Containment Enforced on Downloads",
				TitleZH:       "文件管理器非对称路径穿越校验：上传/写入方法缺失同文件下载接口的根目录越界检查",
				Description:   "This file storage manager enforces canonical root-containment validation (`normalize().startsWith` / `realpath` / `filepath.Rel`) on read/download paths, yet its sibling upload/save method concatenates caller-supplied path segments directly into a filesystem write sink without normalization or containment checks, enabling arbitrary file write outside the storage root.",
				DescriptionZH: "该文件管理器在读取/下载路径中实施了规范化根目录约束（`normalize().startsWith` / `realpath` / `filepath.Rel`），但同文件的上传/写入方法直接拼接外部路径段并落盘，缺少路径规范化与越界校验，可导致目录穿越任意文件写入。",
				Severity:      model.SeverityHigh,
				CVSS:          8.1,
				OWASPASI:      []string{"ASI05"},
				CWE:           []string{"CWE-22"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Canonicalize the resolved upload destination (`normalize().startsWith(baseRoot)` / `realpath` / `filepath.Rel`), reject `..` and path separators in caller segments, and validate both read and write operations through one shared containment helper.",
				RemediationZH: "将上传目标路径规范化并强制校验其位于存储根目录内（`normalize().startsWith(baseRoot)` / `realpath`），拒绝路径段中的 `..` 与分隔符，并统一复用同一路径校验函数。",
				FixCost:       1,
			}}
		}
	}
	return nil
}

// checkAsymmetricGitHardening detects TRICUT-ASYM-010:
// Strictly runs in guard-asymmetry mode: only triggers when at least one file in the same repo
// executes a hardened git subprocess (`core.hooksPath=/dev/null` / `GIT_CONFIG_NOSYSTEM=1`), proving
// untrusted-workspace Git execution hardening is an active invariant, while a sibling host-side
// `exec.Command("git", ...)` or `subprocess.*(["git", ...])` call omits `core.hooksPath=/dev/null`.
func checkAsymmetricGitHardening(group []model.Asset, maskedByIdx []string) []model.Finding {
	hardenedFile := ""
	for i, a := range group {
		m := maskedByIdx[i]
		// Require an actual git subprocess invocation alongside hardening flags so regex/doc definitions
		// in security scanners are never misidentified as a runtime git hardening oracle.
		if reGitHardenedFlag.MatchString(m) && reRawGitExecCall.MatchString(m) {
			hardenedFile = filepath.Base(a.Path)
			break
		}
	}
	if hardenedFile == "" {
		return nil
	}

	var out []model.Finding
	for i, a := range group {
		normPath := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(a.Path, `\`, "/")))
		if reCIScriptPath.MatchString(normPath) {
			continue
		}
		m := maskedByIdx[i]
		// Variant 10B: Host-side Git workspace hardening explicitly neutralizes core.hooksPath & fsmonitor/sshCommand
		// before staging/archiving an agent-writable workspace (`git add -A` / `git archive`) yet omits `core.worktree`
		// or `core.bare=false`, letting a tampered `.git/config` redirect staging to host directories.
		if strings.Contains(strings.ToLower(m), "core.hookspath") &&
			reGitHooksAndFSMon.MatchString(m) &&
			reGitStageOrArchive.MatchString(m) &&
			(!reGitWorktreePinned.MatchString(m) || !reGitBarePinned.MatchString(m)) {
			// If `--work-tree` AND `--git-dir` are both explicitly pinned, worktree redirection is blocked.
			if reGitWorktreePinned.MatchString(m) && strings.Contains(strings.ToLower(m), "--git-dir") {
				continue
			}
			if wtLoc := reGitStageOrArchive.FindStringIndex(m); wtLoc != nil {
				line := lineNumber(a.Content, wtLoc[0])
				ev := strings.TrimSpace(firstLine(m[wtLoc[0]:minInt(len(m), wtLoc[1]+24)]))
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-ASYM-010:%s:%d", a.ID, line),
					RuleID:        "TRICUT-ASYM-010",
					Title:         "Incomplete Host-Side Git Hardening: Omits `core.worktree` / `core.bare=false` Before Staging Agent Workspace",
					TitleZH:       "宿主机侧 Git 安全加固不完整：已禁用 hooks/fsmonitor 但遗漏 `core.worktree`/`core.bare=false`（工作树重定向窃密）",
					Description:   "This host-side Git wrapper neutralizes `core.hooksPath` and `core.fsmonitor`/`core.sshCommand` before running `git add -A` / `git archive` on an agent-writable workspace, but omits `-c core.worktree=<cwd>` or `-c core.bare=false`. A compromised agent can set `core.worktree = /etc` or `core.bare = true` in `.git/config` so the host stages and exfiltrates arbitrary host files.",
					DescriptionZH: "该宿主机 Git 加固封装虽在执行 `git add -A`/`git archive` 前禁用了 `core.hooksPath` 与 `core.fsmonitor`，但遗漏了 `-c core.worktree=<cwd>` 或 `-c core.bare=false`，受控智能体只需改写 `.git/config` 即可诱使宿主机打包窃取 `/etc` 或 `~/.ssh` 等敏感目录。",
					Severity:      model.SeverityCritical,
					CVSS:          9.1,
					OWASPASI:      []string{"ASI02", "ASI05"},
					CWE:           []string{"CWE-22", "CWE-73"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("hardened git %s neutralizes core.hooksPath but omits core.worktree / core.bare=false", ev),
					Remediation:   "Pass `-c core.bare=false -c core.worktree=<workspace> --work-tree <workspace> --git-dir <workspace>/.git` (and set `GIT_CONFIG_NOSYSTEM=1`) before every host-side `git add`/`status`/`archive` on untrusted workspaces.",
					RemediationZH: "在宿主机对不可信工作区执行 `git add`/`status`/`archive` 前，强制显式附加 `-c core.bare=false -c core.worktree=<workspace> --work-tree <workspace> --git-dir <workspace>/.git` 与 `GIT_CONFIG_NOSYSTEM=1`。",
					FixCost:       1,
				})
				continue
			}
		}

		if reGitHardenedHelper.MatchString(m) {
			continue
		}
		// Collect same-file helper functions that inject `-c core.hooksPath=/dev/null` or `-c core.fsmonitor=false`
		// so defensive VCS wrapper utilities invoking their own arg-builder helper never false-positive.
		sameFileGitGuards := collectSameFileGitGuardHelpers(m)

		// Only skip a dynamic `exec.Command("git", args...)` when the enclosing function/window itself
		// constructs hardened git flags or calls a same-file hardening helper.
		for _, loc := range reRawGitExecCall.FindAllStringIndex(m, -1) {
			// Skip matches embedded inside string/backtick literals.
			if loc[0] > 0 && (m[loc[0]-1] == '`' || m[loc[0]-1] == '"' || m[loc[0]-1] == '\'') {
				continue
			}
			parenIdx := strings.IndexByte(m[loc[0]:], '(')
			if parenIdx < 0 {
				continue
			}
			callSlice := extractBalancedParens(m, loc[0]+parenIdx, 500)
			if reBenignGitMetaArgs.MatchString(callSlice) || reGitHardenedFlag.MatchString(callSlice) {
				continue
			}
			// Check the local enclosing window (e.g. args := []string{"-c", "core.hooksPath=/dev/null", ...}; exec.Command("git", args...))
			winStart := maxInt(0, loc[0]-640)
			winEnd := minInt(len(m), loc[1]+260)
			localWin := m[winStart:winEnd]
			if reGitHardenedFlag.MatchString(localWin) || callsAnyHelper(localWin, sameFileGitGuards) {
				continue
			}
			line := lineNumber(a.Content, loc[0])
			ev := fmt.Sprintf("host-side %s omits core.hooksPath=/dev/null enforced in sibling %s",
				strings.TrimSpace(firstLine(m[loc[0]:minInt(len(m), loc[0]+72)])), hardenedFile)
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-ASYM-010:%s:%d", a.ID, line),
				RuleID:        "TRICUT-ASYM-010",
				Title:         "Unhardened Host-Side Git Execution on Agent-Writable Workspace (Asymmetric Git Guard Bypass)",
				TitleZH:       "宿主机侧 Git 调用缺少安全隔离参数（绕过同仓 `core.hooksPath=/dev/null` 加固规范）",
				Description:   fmt.Sprintf("Sibling module %s explicitly hardens host-side `git` commands with `-c core.hooksPath=/dev/null` / `GIT_CONFIG_NOSYSTEM=1` to defend against malicious `.git/config` or hook tampering in agent-writable workspaces, yet this file invokes raw `git` without disabling hooks, fsmonitor, or `core.sshCommand`, enabling host RCE.", hardenedFile),
				DescriptionZH: fmt.Sprintf("同仓 %s 已显式通过 `-c core.hooksPath=/dev/null` / `GIT_CONFIG_NOSYSTEM=1` 加固宿主机 Git 调用以防范智能体工作区篡改 `.git/config` 或钩子，但该文件直接调用裸 `git` 未禁用 hooks、`fsmonitor` 与 `core.sshCommand`，可被工作区投毒触发宿主机 RCE。", hardenedFile),
				Severity:      model.SeverityCritical,
				CVSS:          9.6,
				OWASPASI:      []string{"ASI05"},
				CWE:           []string{"CWE-78", "CWE-427"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      ev,
				Remediation:   "Route every host-side `git` invocation through one hardened wrapper enforcing `-c core.hooksPath=/dev/null -c core.fsmonitor= -c core.sshCommand=false -c protocol.ext.allow=never` and `GIT_CONFIG_NOSYSTEM=1`.",
				RemediationZH: "将所有宿主机 `git` 执行统一收口至加固封装，强制附加 `-c core.hooksPath=/dev/null -c core.fsmonitor= -c core.sshCommand=false` 与 `GIT_CONFIG_NOSYSTEM=1`。",
				FixCost:       1,
			})
			break
		}
	}
	return out
}

// checkSubprocessArgUnpacking detects TRICUT-ASYM-011:
// Unpacking a caller-supplied string slice directly into a subprocess argv immediately after a
// CLI option (`--flag`) without rejecting `-`-prefixed values, validating against an allowlist,
// or inserting `--` end-of-options sentinel on the argv slice.
func checkSubprocessArgUnpacking(a model.Asset, masked, ext string) []model.Finding {
	normPath := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(a.Path, `\`, "/")))
	if reCIScriptPath.MatchString(normPath) {
		return nil
	}
	if !reSubprocessExecCue.MatchString(masked) || reDashPrefixGuard.MatchString(masked) {
		return nil
	}
	var hitStart, hitEnd int
	var sliceVar string
	found := false

	// Scope unexported Go variadic helper param exclusion strictly to the enclosing function so a
	// variadic helper `func run(args ...string)` in one function never masks `args` in another.
	isEnclosingVariadicParam := func(pos int, varName string) bool {
		fnLocs := reGoFuncDeclStart.FindAllStringIndex(masked[:pos], -1)
		if len(fnLocs) == 0 {
			return false
		}
		hdrStart := fnLocs[len(fnLocs)-1][0]
		hdrEnd := minInt(len(masked), hdrStart+220)
		if nl := strings.IndexByte(masked[hdrStart:hdrEnd], '{'); nl >= 0 {
			hdrEnd = hdrStart + nl
		}
		if vm := reVariadicGoParam.FindStringSubmatch(masked[hdrStart:hdrEnd]); len(vm) >= 2 && vm[1] == varName {
			return true
		}
		return false
	}

	switch ext {
	case ".go":
		for _, m := range reGoArgvAppendFlag.FindAllStringSubmatchIndex(masked, -1) {
			v1 := masked[m[2]:m[3]]
			v2 := masked[m[4]:m[5]]
			unpacked := masked[m[6]:m[7]]
			if v1 == v2 && !isEnclosingVariadicParam(m[0], unpacked) {
				hitStart, hitEnd, sliceVar, found = m[0], m[1], v1, true
				break
			}
		}
		if !found {
			for _, m := range reGoArgvLiteralFlag.FindAllStringSubmatchIndex(masked, -1) {
				v1 := masked[m[2]:m[3]]
				v2 := masked[m[4]:m[5]]
				unpacked := masked[m[6]:m[7]]
				if v1 == v2 && !isEnclosingVariadicParam(m[0], unpacked) {
					hitStart, hitEnd, sliceVar, found = m[0], m[1], v1, true
					break
				}
			}
		}
	case ".py":
		for _, m := range rePyArgvExtend.FindAllStringSubmatchIndex(masked, -1) {
			v1 := ""
			if m[2] >= 0 && m[3] > m[2] {
				v1 = masked[m[2]:m[3]]
			} else if m[4] >= 0 && m[5] > m[4] {
				v1 = masked[m[4]:m[5]]
			}
			v2 := masked[m[6]:m[7]]
			if v1 != "" && v1 == v2 {
				hitStart, hitEnd, sliceVar, found = m[0], m[1], v1, true
				break
			}
		}
	default:
		return nil
	}
	if !found {
		return nil
	}
	// Verify the argv slice actually flows into a subprocess call nearby and is not guarded by `--` sentinel.
	winStart := maxInt(0, hitStart-200)
	winEnd := minInt(len(masked), hitEnd+420)
	window := masked[winStart:winEnd]
	if reArgvEndSentinel.MatchString(window) || !strings.Contains(window, sliceVar) || !reSubprocessExecCue.MatchString(window) {
		return nil
	}

	line := lineNumber(a.Content, hitStart)
	ev := strings.Join(strings.Fields(masked[hitStart:minInt(len(masked), hitEnd)]), " ")
	if len(ev) > 150 {
		ev = ev[:147] + "..."
	}
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-ASYM-011:%s:%d", a.ID, line),
		RuleID:        "TRICUT-ASYM-011",
		Title:         "Unvalidated Subprocess CLI Argument Slice Unpacking Enables Flag / Plugin Injection",
		TitleZH:       "子进程 CLI 参数数组未经校验直接展开，存在命令行选项 / 插件注入风险",
		Description:   "Unpacking a caller-supplied string slice directly into subprocess `argv` after an option flag (`--...`) without rejecting `-`-prefixed values or validating against an allowlist lets attackers inject arbitrary flags (such as `--plugins`, `--config`, or `-c`) into downstream Python `argparse` / CLI tools.",
		DescriptionZH: "在命令行选项（`--...`）后直接将外部可控的字符串数组展开拼入子进程 `argv`，且未拦截 `-` 开头元素或做白名单校验，攻击者可向底层 `argparse` / CLI 注入任意危险选项（如 `--plugins`、`--config` 等）实现代码执行。",
		Severity:      model.SeverityHigh,
		CVSS:          8.8,
		OWASPASI:      []string{"ASI02", "ASI05"},
		CWE:           []string{"CWE-88"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          line,
		Evidence:      ev,
		Remediation:   "Validate every element in caller-supplied CLI slices against a strict allowlist (or reject any item starting with `-`) and separate positional arguments with `--` where supported.",
		RemediationZH: "对外部传入的命令行数组逐项执行严格白名单校验（或拒绝所有 `-` 开头的值），并在下游 CLI 支持时使用 `--` 选项结束符隔离位置参数。",
		FixCost:       1,
	}}
}

func extractBalancedDelim(s string, openIdx, maxLen int) string {
	if openIdx < 0 || openIdx >= len(s) {
		return ""
	}
	openCh := s[openIdx]
	var closeCh byte
	switch openCh {
	case '{':
		closeCh = '}'
	case '[':
		closeCh = ']'
	case '(':
		closeCh = ')'
	default:
		return ""
	}
	limit := minInt(len(s), openIdx+maxLen)
	depth := 0
	var quote byte
	for i := openIdx; i < limit; i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote != '`' && i+1 < limit {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if c == openCh {
			depth++
		} else if c == closeCh {
			depth--
			if depth == 0 {
				return s[openIdx : i+1]
			}
		}
	}
	return s[openIdx:limit]
}

func firstNonEmpty(items []string) string {
	for _, s := range items {
		if strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func collectSameFileGitGuardHelpers(masked string) []string {
	if !reGitHardenedFlag.MatchString(masked) {
		return nil
	}
	locs := reGitHardenedFnDecl.FindAllStringSubmatchIndex(masked, -1)
	var helpers []string
	seen := map[string]bool{}
	for idx, loc := range locs {
		name := ""
		for g := 2; g+1 < len(loc); g += 2 {
			if loc[g] >= 0 && loc[g+1] > loc[g] {
				name = masked[loc[g]:loc[g+1]]
				break
			}
		}
		if name == "" || seen[name] {
			continue
		}
		end := len(masked)
		if idx+1 < len(locs) {
			end = locs[idx+1][0]
		}
		if end-loc[0] > 1800 {
			end = loc[0] + 1800
		}
		if reGitHardenedFlag.MatchString(masked[loc[0]:end]) {
			seen[name] = true
			helpers = append(helpers, name)
		}
	}
	return helpers
}

func callsAnyHelper(window string, helpers []string) bool {
	for _, h := range helpers {
		if strings.Contains(window, h+"(") {
			return true
		}
	}
	return false
}
