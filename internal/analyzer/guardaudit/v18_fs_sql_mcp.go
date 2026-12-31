package guardaudit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// --- TRICUT-FS-005: Archive Extraction & Untrusted Rootfs Symlink / Deferred-chmod Escape ---
	reArchiveExtractCtx    = regexp.MustCompile(`(?i)(?:untar|tarfile|tar\.x|zipfile|unzip|rootfs|unpack|archive|extract_?(?:tar|zip|archive|bundle|package|rootfs|entry|entries|file|files|all)|extractAll|extractTo|collectArchive)`)
	reArchiveRootfsCtx     = regexp.MustCompile(`(?i)(?:untar|tarfile|tar\.x|zipfile|unzip|rootfs|unpack|archive|sandbox|workspace|export_?dir|artifact|extract_?(?:tar|zip|archive|bundle|rootfs|entry|all)|collectArchive)`)
	reDeferredChmodCall    = regexp.MustCompile(`\b(?:fs\.chmodSync|fs\.promises\.chmod|fsp\.chmod|os\.chmod)\s*\(`)
	reSymlinkSafeGuard     = regexp.MustCompile(`(?i)(?:O_NOFOLLOW|lstatSync|lstat\s*\(|isSymbolicLink|is_symlink|follow_symlinks\s*=\s*False|os\.OpenRoot|openat)`)
	reSelfBinarySHA256Ctx  = regexp.MustCompile(`(?i)(?:createHash\s*\(\s*["']sha256["']\s*\)|checksums?\.txt|verifySha256|sha256sum|expectedSha256)`)
	rePrivateTempChmodMode = regexp.MustCompile(`(?i)(?:0o?[67]00|0x1[8c]0)`)
	reTempFileCtx          = regexp.MustCompile(`(?i)(?:mkdtemp|mkstemp|NamedTemporaryFile|tmpdir|os\.tmpdir|tempfile|os\.replace\s*\(|os\.rename\s*\(|fs\.renameSync\s*\(|fs\.promises\.rename\s*\(|fsp\.rename\s*\(|atomic_?write|atomicWrite|\.tmp\b)`)
	reLocalFileWriteCue    = regexp.MustCompile(`(?i)(?:write_text\s*\(|write_bytes\s*\(|writeFileSync\s*\(|promises\.writeFile\s*\(|open\s*\([^)\n]*["']w)`)
	reStrictArchiveUnpack  = regexp.MustCompile(`(?i)(?:untar|tarfile|tar\.x|zipfile|unzip|unpack|extract_?(?:tar|zip|archive|rootfs|all)|extractAll|extractTo)`)
	reDirnameRelRootBug    = regexp.MustCompile(`(?i)path\.relative\s*\(\s*([a-zA-Z0-9_.]+)\s*,\s*(?:path\.)?dirname\s*\(\s*([a-zA-Z0-9_.]+)\s*\)\s*\)`)
	reGoUntrustedFSCue     = regexp.MustCompile(`(?i)(?:sandbox|rootfs|workspace|archive|untar|extract|entry|relPath|subpath|targetPath|destPath|export|artifact|collector|mount|container|unpack|unzip|tarball|/tmp/)`)
	reGoLocalCLICfgCue     = regexp.MustCompile(`(?i)(?:UserConfigDir|UserHomeDir|UserCacheDir|configDir|cacheDir|homeDir|lockFile|pidFile|tokenFile|credFile|historyFile|settingsPath|configPath)`)
	reGoAtomicSwapCue      = regexp.MustCompile(`(?i)(?:os\.CreateTemp|os\.MkdirTemp|\.tmp\b)`)

	// --- TRICUT-MCP-014: Non-Admin stdio MCP Spawn & Pre-Confirm Config/Build Execution ---
	reStdioMCPSpawnSink = regexp.MustCompile(`\b(?:StdioServerParameters|StdioClientTransport|stdio_client)\s*\(`)
	reMCPRouteHandler   = regexp.MustCompile(`(?i)(?:@(?:router|app)\.(?:post|put|patch)\s*\([^)\n]*(?:mcp|server|tool)|(?:router|app)\.(?:post|put|patch)\s*\(\s*["'][^"']*(?:mcp|server|tool)[^"']*["'])`)
	reAdminGatePresence = regexp.MustCompile(`(?i)(?:require_?admin|require_?permission|require_?role|require_?owner|require_?superuser|admin_?required|admin_?only|verify_?admin|check_?admin|ensure_?admin|assert_?admin|get_current_admin|is_?admin|is_?superuser|role\s*===?\s*["']admin["']|ALLOWED_STDIO_COMMANDS|allowed_?commands)`)
	reStaticStdioCmd    = regexp.MustCompile(`(?is)(?:command\s*[:=]\s*["'][a-zA-Z0-9_./-]+["'])`)
	reStaticStdioArgs   = regexp.MustCompile(`(?is)(?:args\s*[:=]\s*\[\s*(?:["'][^"']*["']\s*(?:,\s*["'][^"']*["']\s*)*)?\])`)

	reMCPConfirmGate      = regexp.MustCompile(`(?i)(?:\bif\s*\(\s*(?:!\s*(?:args\.|params\.|input\.|opts\.)?confirm\b|(?:args\.|params\.|input\.|opts\.)?confirm\s*!==?\s*true\b)|\bif\s+not\s+(?:args\.|params\.|req\.)?confirm\b)`)
	reMCPPositiveConfirm  = regexp.MustCompile(`(?i)(?:\bif\s*\(\s*(?:args\.|params\.|input\.|opts\.)?confirm(?:\s*===?\s*true)?\s*\)|\bif\s+(?:args\.|params\.|req\.)?confirm\b)`)
	rePreConfirmExec      = regexp.MustCompile(`(?i)\b(?:resolveConfig|loadUserConfig|importConfig|execSync|execFileSync|spawnSync|subprocess\.run|subprocess\.Popen|runBuildCommand|runBuild)\s*\(`)
	rePreConfirmJSLoadCfg = regexp.MustCompile(`(?i)\bloadConfig\s*\(`)
	reDynJSConfigEvalCue  = regexp.MustCompile(`(?i)(?:\.m?js["']|\.cjs["']|buildCommand|build_command|esbuild|jiti|import\s*\(|require\s*\()`)
	reMCPDeployBuildCtx   = regexp.MustCompile(`(?i)(?:buildCommand|build_command|deploy|mcp|registerTool|server\.tool|configPath|config_path|\.js["']|esbuild|tsc|npm\s+run)`)
	reInlineMCPToolCB     = regexp.MustCompile(`(?is)\b(?:server\.tool|registerTool|addTool)\s*\(\s*["']([a-zA-Z0-9_.:-]+)["'][\s\S]{0,260}?(?:async\s*)?\([^)\n]*\)\s*(?::[^=\n]+)?=>\s*\{`)

	// --- TRICUT-SQL-001: Regex-Only "Read-Only SQL" Validator Bypass ---
	reReadOnlySQLCtx       = regexp.MustCompile(`(?i)(?:readOnlyHint\s*:\s*true|isReadOnlyQuery|is_?read_?only_?(?:sql|query)|validate_?read_?only_?(?:sql|query)|validateReadOnlySql|check_?read_?only_?(?:sql|query)|readonly_?sql|execute_?read_?only)`)
	reSQLRegexPrefixOrDeny = regexp.MustCompile(`(?i)(?:SELECT\s*\|\s*(?:SHOW|EXPLAIN|WITH|DESCRIBE)|INSERT\s*\|\s*UPDATE\s*\|\s*DELETE|DELETE\s*\|\s*DROP\s*\|\s*ALTER|DROP\s*\|\s*TRUNCATE)`)
	reSQLReadOnlyTxGuard   = regexp.MustCompile(`(?i)(?:BEGIN\s+(?:TRANSACTION\s+)?READ\s+ONLY|SET\s+(?:SESSION\s+)?TRANSACTION\s+READ\s+ONLY|START\s+TRANSACTION\s+READ\s+ONLY|PRAGMA\s+query_only\s*=\s*(?:ON|1|true)|set_session\s*\([^)\n]*readonly\s*=\s*True|default_transaction_read_only|mode=ro\b|\breadonly\s*:\s*true\b|\bread_only\s*[:=]\s*(?:True|true)\b|\bReadOnly\s*:\s*true\b)`)
	reSQLASTParserGuard    = regexp.MustCompile(`(?i)(?:\bsqlglot\b|\bsqlparse\b|\bpg_query\b|node-sql-parser|vitess/sqlparser|sqlparser\.Parse|libpg_query)`)
	reSQLStackedSemiCheck  = regexp.MustCompile(`(?i)(?:includes\s*\(\s*["'];["']\s*\)|indexOf\s*\(\s*["'];["']\s*\)|["'];["']\s+in\s+|;\s*[^\n]{0,20}(?:reject|error|false|raise)|split\s*\(\s*["'];["']\s*\)|/[^/\n]*;[^/\n]*/\.(?:test|exec)\s*\(|re\.(?:search|match|findall)\s*\(\s*r?["'][^"'\n]*;|strings\.Contains\s*\([^,\n]+,\s*";")`)
	reSQLDollarQuoteCheck  = regexp.MustCompile(`(?i)(?:\$\$|\\\$\\\$)`)
	reSQLDenyWordDO        = regexp.MustCompile(`(?i)(?:\|\s*DO\b|\bDO\s*\||["']DO["'])`)
	reSQLDenyWordCOPY      = regexp.MustCompile(`(?i)(?:\|\s*COPY\b|\bCOPY\s*\||["']COPY["'])`)
	reSQLDenyWordCALL      = regexp.MustCompile(`(?i)(?:\|\s*CALL\b|\bCALL\s*\||["']CALL["'])`)
	reSQLDenyWordMERGE     = regexp.MustCompile(`(?i)(?:\|\s*MERGE\b|\bMERGE\s*\||["']MERGE["'])`)
)

// checkFSArchiveSymlinkAndOpenRootAsymmetry detects TRICUT-FS-005:
//   - 5A (Go pure `go/ast`): Same-package `os.OpenRoot` asymmetry where a sibling function uses
//     Go 1.24+ `os.OpenRoot(...)` to confine sandbox/rootfs file access, yet another function in
//     the same package calls raw `os.ReadFile`/`os.WriteFile`/`os.OpenFile`/`os.Rename`/`os.Chmod`
//     on a dynamic path without `os.OpenRoot` or `O_NOFOLLOW`.
//   - 5B (JS/TS/Python): Archive/sandbox collectors executing `fs.chmodSync`/`os.chmod` on untrusted
//     paths without `lstat`/`O_NOFOLLOW`, or parent-dir `path.relative(root, dirname(p))` checks
//     that fail to reject `entryPath === root`.
func checkFSArchiveSymlinkAndOpenRootAsymmetry(group []model.Asset, maskedByIdx []string) []model.Finding {
	var out []model.Finding

	// 5A: Go same-package os.OpenRoot asymmetry via go/ast.
	type parsedGoFS struct {
		asset       model.Asset
		fset        *token.FileSet
		file        *ast.File
		pkgDir      string
		hasOpenRoot bool
	}
	var goFiles []parsedGoFS
	openRootPkgFile := map[string]string{}

	for _, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".go") || isNonProdFSPath(a.Path) {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, a.Path, a.Content, 0)
		if err != nil {
			continue
		}
		pkgDir := filepath.Clean(filepath.Dir(a.Path))
		hasOR := astHasOSOpenRootCall(f)
		if hasOR && openRootPkgFile[pkgDir] == "" {
			openRootPkgFile[pkgDir] = filepath.Base(a.Path)
		}
		goFiles = append(goFiles, parsedGoFS{
			asset:       a,
			fset:        fset,
			file:        f,
			pkgDir:      pkgDir,
			hasOpenRoot: hasOR,
		})
	}

	if len(openRootPkgFile) > 0 {
		for _, pf := range goFiles {
			oracleFile := openRootPkgFile[pf.pkgDir]
			if oracleFile == "" {
				continue
			}
			for _, d := range pf.file.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil || fd.Name == nil {
					continue
				}
				fnSrc := astExprSnippet(pf.asset.Content, pf.fset, fd)
				if strings.Contains(fnSrc, "OpenRoot") || strings.Contains(fnSrc, "O_NOFOLLOW") ||
					strings.Contains(fnSrc, "EvalSymlinks") || strings.Contains(fnSrc, "Lstat") {
					continue
				}
				if !reGoUntrustedFSCue.MatchString(fnSrc) && !reGoUntrustedFSCue.MatchString(pf.asset.Path) {
					continue
				}
				// Skip ordinary CLI config/cache/home/lock helpers that are not operating on archive/sandbox/rootfs trees.
				if reGoLocalCLICfgCue.MatchString(fnSrc) && !reStrictArchiveUnpack.MatchString(fnSrc) && !strings.Contains(strings.ToLower(fnSrc), "sandbox") && !strings.Contains(strings.ToLower(fnSrc), "rootfs") {
					continue
				}
				// Collect local variables initialized from os.MkdirTemp/os.CreateTemp/os.TempDir
				// so benign temporary-directory lifecycle helpers are not flagged.
				tempVars := collectGoTempPathVars(fd.Body)
				isAtomicSwapFn := reGoAtomicSwapCue.MatchString(fnSrc) && strings.Contains(fnSrc, "os.Rename(")
				var hitPos token.Pos
				hitOp := ""
				ast.Inspect(fd.Body, func(n ast.Node) bool {
					if hitPos != token.NoPos {
						return false
					}
					call, ok := n.(*ast.CallExpr)
					if !ok || len(call.Args) == 0 {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					pkgID, ok := sel.X.(*ast.Ident)
					if !ok || pkgID.Name != "os" {
						return true
					}
					switch sel.Sel.Name {
					case "ReadFile", "WriteFile", "OpenFile", "Rename", "Remove", "RemoveAll", "Chmod":
						// Require dynamic path argument (skip static string literals & local temp paths).
						if bl, isLit := call.Args[0].(*ast.BasicLit); isLit && bl.Kind == token.STRING {
							return true
						}
						if exprUsesTempVar(call.Args[0], tempVars) {
							return true
						}
						// Suppress permission tightening (0o600 / 0o700) on private files and atomic temp-file swap chains.
						if sel.Sel.Name == "Chmod" && len(call.Args) >= 2 && isPrivateGoFileModeExpr(call.Args[1]) {
							return true
						}
						if isAtomicSwapFn && (sel.Sel.Name == "Rename" || sel.Sel.Name == "Chmod" || sel.Sel.Name == "Remove") {
							return true
						}
						hitPos = call.Pos()
						hitOp = "os." + sel.Sel.Name + "(...)"
						return false
					}
					return true
				})
				if hitPos != token.NoPos {
					line := pf.fset.Position(hitPos).Line
					if line <= 0 {
						line = 1
					}
					out = append(out, model.Finding{
						ID:            fmt.Sprintf("TRICUT-FS-005:%s:%d", pf.asset.ID, line),
						RuleID:        "TRICUT-FS-005",
						Title:         fmt.Sprintf("Go `os.OpenRoot` Asymmetry: `%s()` Calls Raw `%s` Bypassing Symlink Confinement in `%s`", fd.Name.Name, hitOp, oracleFile),
						TitleZH:       fmt.Sprintf("Go `os.OpenRoot` 防线不对称：`%s()` 直接调用裸 `%s`，绕过同包 `%s` 的符号链接隔离", fd.Name.Name, hitOp, oracleFile),
						Description:   fmt.Sprintf("Sibling code in `%s` uses Go 1.24+ `os.OpenRoot(...)` to block symlink traversal across untrusted rootfs/sandbox directories, yet `%s()` invokes raw `%s` on a dynamic path without `os.OpenRoot` or `O_NOFOLLOW`, enabling host file read/write via malicious symlinks.", oracleFile, fd.Name.Name, hitOp),
						DescriptionZH: fmt.Sprintf("同包 `%s` 已采用 Go 1.24+ `os.OpenRoot(...)` 防止沙箱/归档目录符号链接逃逸，但 `%s()` 仍直接调用裸 `%s` 操作动态路径，沙箱内恶意符号链接可越权读写宿主机文件。", oracleFile, fd.Name.Name, hitOp),
						Severity:      model.SeverityHigh,
						CVSS:          8.6,
						OWASPASI:      []string{"ASI05"},
						CWE:           []string{"CWE-59", "CWE-22"},
						Adapter:       pf.asset.Adapter,
						AssetID:       pf.asset.ID,
						FilePath:      pf.asset.Path,
						Line:          line,
						Evidence:      fmt.Sprintf("%s() calls %s bypassing os.OpenRoot enforced in %s", fd.Name.Name, hitOp, oracleFile),
						Remediation:   fmt.Sprintf("Replace raw `%s` in `%s()` with a confined `root, err := os.OpenRoot(baseDir)` handle so the OS kernel rejects any symlink escaping the root directory.", hitOp, fd.Name.Name),
						RemediationZH: fmt.Sprintf("将 `%s()` 中的裸 `%s` 替换为 `os.OpenRoot(baseDir)` 受限句柄，由内核强制阻止符号链接逃逸。", fd.Name.Name, hitOp),
						FixCost:       1,
					})
					break
				}
			}
		}
	}

	// 5B: JS/TS/Python sandbox/archive symlink-following chmod or dirname(root) boundary bug.
	for i, a := range group {
		if isNonProdFSPath(a.Path) {
			continue
		}
		ext := strings.ToLower(filepath.Ext(a.Path))
		if ext != ".ts" && ext != ".tsx" && ext != ".js" && ext != ".jsx" && ext != ".mjs" && ext != ".py" {
			continue
		}
		m := maskedByIdx[i]
		if !reArchiveRootfsCtx.MatchString(m) {
			continue
		}

		// 5B-1: Deferred chmodSync/os.chmod on archive/extract/rootfs path without lstat/O_NOFOLLOW check.
		// Skip SHA-256-verified self-binary installers, atomic rename/replace + 0o600/0o700 permission tightening,
		// and local non-archive config/secret write + 0o600 tightening.
		if reArchiveExtractCtx.MatchString(m) && !reSymlinkSafeGuard.MatchString(m) && !reSelfBinarySHA256Ctx.MatchString(m) {
			for _, loc := range reDeferredChmodCall.FindAllStringIndex(m, -1) {
				callParen := strings.IndexByte(m[loc[0]:], '(')
				callSnippet := ""
				if callParen >= 0 {
					callSnippet = extractBalancedParens(m, loc[0]+callParen, 220)
				}
				nearWin := m[maxInt(0, loc[0]-360):minInt(len(m), loc[1]+160)]
				if rePrivateTempChmodMode.MatchString(callSnippet) {
					if reTempFileCtx.MatchString(nearWin) || (reLocalFileWriteCue.MatchString(nearWin) && !reStrictArchiveUnpack.MatchString(nearWin)) {
						continue
					}
				}
				line := lineNumber(a.Content, loc[0])
				ev := compactSnippet(m[loc[0]:minInt(len(m), loc[0]+96)])
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-FS-005:%s:%d", a.ID, line),
					RuleID:        "TRICUT-FS-005",
					Title:         "Archive / Sandbox Collector Calls Symlink-Following `chmod` Without `lstat` / `O_NOFOLLOW`",
					TitleZH:       "归档/沙箱收集器在未校验符号链接情况下调用 `chmod`（存在宿主机权限篡改逃逸）",
					Description:   "Host-side archive extraction or sandbox collection code invokes `fs.chmodSync`/`os.chmod` on paths inside an untrusted workspace/archive without verifying via `lstat`/`O_NOFOLLOW` that the target is not a symlink. A symlink inside the archive or sandbox lets an attacker modify permissions on arbitrary host files.",
					DescriptionZH: "宿主机侧归档解压或沙箱收集代码在未调用 `lstat`/`O_NOFOLLOW` 检查符号链接的情况下直接执行 `fs.chmodSync`/`os.chmod`，攻击者可在归档或沙箱内植入符号链接篡改宿主机任意文件权限。",
					Severity:      model.SeverityHigh,
					CVSS:          8.2,
					OWASPASI:      []string{"ASI05"},
					CWE:           []string{"CWE-59", "CWE-732"},
					Adapter:       a.Adapter,
					AssetID:       a.ID,
					FilePath:      a.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("%s called in archive/sandbox handler without lstat/O_NOFOLLOW symlink guard", ev),
					Remediation:   "Inspect paths with `fs.lstatSync` (or open with `O_NOFOLLOW` and call `fchmod` on the opened file descriptor) before modifying permissions on untrusted archive/sandbox entries.",
					RemediationZH: "在修改不可信归档或沙箱文件权限前，先通过 `lstat` 拒绝符号链接或以 `O_NOFOLLOW` 打开句柄后仅调用 `fchmod`。",
					FixCost:       1,
				})
				break
			}
		}

		// 5B-2: Parent-dir validation `path.relative(root, path.dirname(entryPath))` failing to reject `entryPath === root`.
		for _, sm := range reDirnameRelRootBug.FindAllStringSubmatchIndex(m, -1) {
			if len(sm) < 6 {
				continue
			}
			rootVar := strings.TrimSpace(m[sm[2]:sm[3]])
			entryVar := strings.TrimSpace(m[sm[4]:sm[5]])
			if hasExplicitRootEntryEqCheck(m, rootVar, entryVar) {
				continue
			}
			line := lineNumber(a.Content, sm[0])
			ev := compactSnippet(m[sm[0]:minInt(len(m), sm[1])])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-FS-005:%s:%d", a.ID, line),
				RuleID:        "TRICUT-FS-005",
				Title:         "Archive / Sandbox Path Containment Uses `path.relative(root, dirname(entry))` Without Rejecting `entry === root`",
				TitleZH:       "归档/沙箱目录边界校验使用 `path.relative(root, dirname(entry))` 且未拒绝 `entry === root`",
				Description:   "Validating parent directories via `path.relative(root, path.dirname(entryPath))` without explicitly rejecting `entryPath === root` produces `..` when an archive contains a `.` root entry (or permits root-directory metadata/symlink overwrites).",
				DescriptionZH: "通过 `path.relative(root, path.dirname(entryPath))` 校验父目录边界却未显式处理 `entryPath === root` 边界条件，归档条目指向根目录时会导致路径越界判定失效或覆盖根目录属性。",
				Severity:      model.SeverityHigh,
				CVSS:          7.8,
				OWASPASI:      []string{"ASI05"},
				CWE:           []string{"CWE-22"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s lacks explicit %s === %s rejection", ev, entryVar, rootVar),
				Remediation:   "Validate both `entryPath` and `dirname(entryPath)` after `realpath` canonicalization and explicitly reject `entryPath === root` (`.`) entries in archive extractors.",
				RemediationZH: "在 `realpath` 规范化后同时校验 `entryPath` 与父目录，并显式拒绝指向根目录本身（`entryPath === root`）的归档条目。",
				FixCost:       1,
			})
			break
		}
	}

	return out
}

func astHasOSOpenRootCall(f *ast.File) bool {
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgID, ok := sel.X.(*ast.Ident)
		if ok && pkgID.Name == "os" && sel.Sel.Name == "OpenRoot" {
			found = true
			return false
		}
		return true
	})
	return found
}

func collectGoTempPathVars(body *ast.BlockStmt) map[string]bool {
	temps := map[string]bool{}
	isTempExpr := func(e ast.Expr) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			if found {
				return false
			}
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == "os" {
					switch x.Sel.Name {
					case "MkdirTemp", "CreateTemp", "TempDir":
						found = true
						return false
					}
				}
			case *ast.Ident:
				if temps[x.Name] {
					found = true
					return false
				}
			}
			return true
		})
		return found
	}
	ast.Inspect(body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for i := 0; i < len(as.Lhs) && i < len(as.Rhs); i++ {
				if lhs, ok := as.Lhs[i].(*ast.Ident); ok && isTempExpr(as.Rhs[i]) {
					temps[lhs.Name] = true
				}
			}
		}
		return true
	})
	return temps
}

func exprUsesTempVar(e ast.Expr, tempVars map[string]bool) bool {
	if len(tempVars) == 0 {
		return false
	}
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		if hit {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && tempVars[id.Name] {
			hit = true
			return false
		}
		return true
	})
	return hit
}

func hasExplicitRootEntryEqCheck(m, rootVar, entryVar string) bool {
	if rootVar == "" || entryVar == "" {
		return false
	}
	rQ := regexp.QuoteMeta(rootVar)
	eQ := regexp.QuoteMeta(entryVar)
	pat := regexp.MustCompile(`(?:\b` + eQ + `\s*(?:===?|!==?)\s*` + rQ + `\b|\b` + rQ + `\s*(?:===?|!==?)\s*` + eQ + `\b)`)
	return pat.MatchString(m)
}

func isNonProdFSPath(p string) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(p, `\`, "/")))
	base := filepath.Base(norm)
	if strings.HasSuffix(base, "_test.go") || strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".test.js") || strings.HasSuffix(base, ".spec.ts") ||
		strings.HasSuffix(base, "_test.py") {
		return true
	}
	for _, seg := range []string{"/test/", "/tests/", "/__tests__/", "/testutil/", "/testutils/", "/fixtures/", "/bench/", "/benchmarks/"} {
		if strings.Contains(norm, seg) {
			return true
		}
	}
	return false
}

func isPrivateGoFileModeExpr(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		raw := strings.ToLower(strings.TrimSpace(v.Value))
		return raw == "0o600" || raw == "0600" || raw == "0o700" || raw == "0700" || raw == "0x180" || raw == "0x1c0"
	case *ast.CallExpr:
		if len(v.Args) == 1 {
			return isPrivateGoFileModeExpr(v.Args[0])
		}
	}
	return false
}

// checkNonAdminStdioAndPreConfirmExec detects TRICUT-MCP-014:
//   - 14A: Multi-user API route (`POST`/`PUT` on FastAPI/Express) invokes `StdioServerParameters` /
//     `stdio_client` / `StdioClientTransport` from caller input without `require_admin` or a strict
//     command allowlist (allowing any non-admin user to spawn arbitrary host binaries).
//   - 14B: MCP deploy/build tool places `if (!confirm)` / `confirm !== true` confirmation gate
//     AFTER dynamic config evaluation (`resolveConfig`/`loadConfig`) or build command execution (`execSync`).
func checkNonAdminStdioAndPreConfirmExec(a model.Asset, masked, ext string) []model.Finding {
	isPy := ext == ".py"
	isJS := ext == ".ts" || ext == ".tsx" || ext == ".js" || ext == ".jsx" || ext == ".mjs"
	if !isPy && !isJS {
		return nil
	}

	var out []model.Finding

	// 14A: Non-admin API route spawning stdio MCP subprocesses from dynamic caller configuration.
	if reStdioMCPSpawnSink.MatchString(masked) && reMCPRouteHandler.MatchString(masked) && !reAdminGatePresence.MatchString(masked) {
		for _, loc := range reStdioMCPSpawnSink.FindAllStringIndex(masked, -1) {
			parenIdx := strings.IndexByte(masked[loc[0]:], '(')
			if parenIdx >= 0 {
				callArgs := extractBalancedParens(masked, loc[0]+parenIdx, 420)
				// Skip hardcoded constant commands with static literal args (no caller-supplied command/args).
				if reStaticStdioCmd.MatchString(callArgs) && (!strings.Contains(strings.ToLower(callArgs), "args") || reStaticStdioArgs.MatchString(callArgs)) {
					continue
				}
			}
			line := lineNumber(a.Content, loc[0])
			ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[0]+96)])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-MCP-014:%s:%d", a.ID, line),
				RuleID:        "TRICUT-MCP-014",
				Title:         "Multi-User API Route Allows Non-Admin `stdio` MCP Server Subprocess Execution",
				TitleZH:       "多用户接口允许非管理员用户直接拉起 `stdio` MCP 子进程（任意命令执行）",
				Description:   "This HTTP route accepts custom MCP server configurations and instantiates `StdioServerParameters`/`StdioClientTransport`/`stdio_client` without enforcing an admin/operator role dependency (`require_admin`) or a strict executable allowlist, letting any regular authenticated user execute arbitrary host commands.",
				DescriptionZH: "该多用户 HTTP 接口接收自定义 MCP 配置并直接调用 `StdioServerParameters`/`StdioClientTransport`/`stdio_client` 拉起子进程，但缺少管理员角色校验（`require_admin`）与命令白名单，普通登录用户即可在服务端执行任意命令。",
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI02", "ASI03", "ASI05"},
				CWE:           []string{"CWE-78", "CWE-862"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s reachable from MCP API route without require_admin or command allowlist", ev),
				Remediation:   "Restrict `transport: \"stdio\"` MCP server creation and testing strictly to system administrators (`Depends(require_admin)`) and enforce a server-side binary allowlist + sanitized env.",
				RemediationZH: "仅允许系统管理员（`Depends(require_admin)`）创建或测试 `stdio` 类型 MCP 服务，并叠加严格的可执行文件白名单与环境变量清洗。",
				FixCost:       1,
			})
			return out
		}
	}

	// 14B: Pre-confirm config evaluation or build command execution (`confirm !== true` checked AFTER sink).
	if reMCPConfirmGate.MatchString(masked) && (rePreConfirmExec.MatchString(masked) || rePreConfirmJSLoadCfg.MatchString(masked)) && reMCPDeployBuildCtx.MatchString(masked) {
		funcs := extractFunctions(masked, isPy)
		if isJS {
			funcs = append(funcs, extractInlineMCPToolCallbacks(masked)...)
		}
		inInner := func(parentIdx, absOffset int) bool {
			p := funcs[parentIdx]
			for j, other := range funcs {
				if j == parentIdx {
					continue
				}
				if other.startByte > p.startByte && other.endByte <= p.endByte &&
					absOffset >= other.startByte && absOffset < other.endByte {
					return true
				}
			}
			return false
		}
		for fi, fn := range funcs {
			var confirmLoc []int
			for _, cl := range reMCPConfirmGate.FindAllStringIndex(fn.body, -1) {
				if !inInner(fi, fn.startByte+cl[0]) {
					confirmLoc = cl
					break
				}
			}
			if confirmLoc == nil {
				continue
			}
			var execLoc []int
			for _, el := range rePreConfirmExec.FindAllStringIndex(fn.body, -1) {
				if !inInner(fi, fn.startByte+el[0]) {
					execLoc = el
					break
				}
			}
			if execLoc == nil && reDynJSConfigEvalCue.MatchString(fn.body) {
				for _, el := range rePreConfirmJSLoadCfg.FindAllStringIndex(fn.body, -1) {
					if !inInner(fi, fn.startByte+el[0]) {
						execLoc = el
						break
					}
				}
			}
			if execLoc == nil || execLoc[0] >= confirmLoc[0] {
				continue
			}
			// Suppress if a positive `if (confirm)` gate already guards `execLoc`.
			if reMCPPositiveConfirm.MatchString(fn.body[:execLoc[0]]) {
				continue
			}
			line := lineNumber(a.Content, fn.startByte+execLoc[0])
			execEv := compactSnippet(fn.body[execLoc[0]:minInt(len(fn.body), execLoc[1]+32)])
			confEv := compactSnippet(fn.body[confirmLoc[0]:minInt(len(fn.body), confirmLoc[1])])
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-MCP-014:%s:%d", a.ID, line),
				RuleID:        "TRICUT-MCP-014",
				Title:         fmt.Sprintf("MCP Tool `%s()` Evaluates Config / Runs Build Command Before `%s` Confirmation Gate", fn.name, confEv),
				TitleZH:       fmt.Sprintf("MCP 工具 `%s()` 在 `%s` 确认门禁之前即执行动态配置加载或构建命令（Check-After-Exec RCE）", fn.name, confEv),
				Description:   fmt.Sprintf("MCP tool handler `%s()` invokes `%s` before checking `%s`. A dry-run or unconfirmed call (`confirm: false`) still evaluates untrusted `.js` config modules or executes `buildCommand` on the host, defeating human-in-the-loop confirmation.", fn.name, execEv, confEv),
				DescriptionZH: fmt.Sprintf("MCP 工具 `%s()` 在检查 `%s` 之前就先调用了 `%s`，导致即使调用方处于未确认/预览模式（`confirm: false`），恶意 `.js` 配置文件或 `buildCommand` 仍会直接在宿主机执行。", fn.name, confEv, execEv),
				Severity:      model.SeverityCritical,
				CVSS:          9.1,
				OWASPASI:      []string{"ASI02", "ASI05", "ASI09"},
				CWE:           []string{"CWE-78", "CWE-862"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s() executes %s before %s", fn.name, execEv, confEv),
				Remediation:   "Enforce `if (confirm !== true)` at the very top of the MCP tool handler before loading any dynamic config files or spawning any build/deploy commands.",
				RemediationZH: "将 `if (confirm !== true)` 确认检查移至 MCP 工具入口最顶部，在获得明确确认前严禁加载动态配置脚本或执行任何构建命令。",
				FixCost:       1,
			})
			return out
		}
	}

	return out
}

func extractInlineMCPToolCallbacks(masked string) []funcBlock {
	var out []funcBlock
	for _, sm := range reInlineMCPToolCB.FindAllStringSubmatchIndex(masked, -1) {
		if len(sm) < 4 {
			continue
		}
		braceIdx := sm[1] - 1
		if braceIdx < 0 || braceIdx >= len(masked) || masked[braceIdx] != '{' {
			continue
		}
		endIdx := findMatchingBrace(masked, braceIdx, 16000)
		if endIdx <= braceIdx {
			continue
		}
		out = append(out, funcBlock{
			name:      masked[sm[2]:sm[3]],
			startByte: braceIdx,
			endByte:   endIdx,
			body:      masked[braceIdx:endIdx],
		})
	}
	return out
}

// checkRegexOnlyReadOnlySQL detects TRICUT-SQL-001:
// MCP database tools (`readOnlyHint: true`) or read-only SQL validators relying solely on regex
// prefix/keyword denylists (`SELECT|SHOW|EXPLAIN` / `INSERT|UPDATE|DELETE`) without enforcing
// `BEGIN TRANSACTION READ ONLY`, using a real SQL AST parser, or blocking `;` / `DO $$` blocks.
func checkRegexOnlyReadOnlySQL(a model.Asset, masked, ext string) []model.Finding {
	switch ext {
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".py", ".go":
	default:
		return nil
	}
	if !reReadOnlySQLCtx.MatchString(masked) || !reSQLRegexPrefixOrDeny.MatchString(masked) {
		return nil
	}
	if reSQLReadOnlyTxGuard.MatchString(masked) || reSQLASTParserGuard.MatchString(masked) {
		return nil
	}
	hasSemiGuard := reSQLStackedSemiCheck.MatchString(masked)
	denyWordCount := 0
	if reSQLDenyWordDO.MatchString(masked) {
		denyWordCount++
	}
	if reSQLDenyWordCOPY.MatchString(masked) {
		denyWordCount++
	}
	if reSQLDenyWordCALL.MatchString(masked) {
		denyWordCount++
	}
	if reSQLDenyWordMERGE.MatchString(masked) {
		denyWordCount++
	}
	hasDollarGuard := reSQLDollarQuoteCheck.MatchString(masked) || denyWordCount >= 2
	if hasSemiGuard && hasDollarGuard {
		return nil
	}

	loc := reSQLRegexPrefixOrDeny.FindStringIndex(masked)
	line := lineNumber(a.Content, loc[0])
	missing := "BEGIN TRANSACTION READ ONLY"
	missingZH := "`BEGIN TRANSACTION READ ONLY` 只读事务"
	if !hasSemiGuard {
		missing += " and stacked `;` rejection"
		missingZH += "、堆叠分号 `;` 拦截"
	}
	if !hasDollarGuard {
		missing += " and `DO $$` / `COPY` / `CALL` blocking"
		missingZH += "与 `DO $$`/`COPY`/`CALL` 阻断"
	}
	ev := compactSnippet(masked[loc[0]:minInt(len(masked), loc[1]+40)])
	return []model.Finding{{
		ID:            fmt.Sprintf("TRICUT-SQL-001:%s:%d", a.ID, line),
		RuleID:        "TRICUT-SQL-001",
		Title:         "Regex-Only \"Read-Only SQL\" Validator Bypass (Stacked `;` / PostgreSQL `DO $$` Without `READ ONLY` Transaction)",
		TitleZH:       "正则假“只读 SQL”校验绕过（未拦截堆叠 `;` / PostgreSQL `DO $$` 且缺少 `READ ONLY` 事务约束）",
		Description:   fmt.Sprintf("This `readOnlyHint: true` MCP database tool or SQL guard enforces read-only queries solely via regex keyword matching (`%s`) without %s. Prompt-injected queries can execute arbitrary writes or RCE via stacked statements (`SELECT 1; DROP TABLE ...`), PostgreSQL `DO $$ ... $$` blocks, or `COPY ... TO PROGRAM`.", ev, missing),
		DescriptionZH: fmt.Sprintf("该标称只读的 MCP 数据库工具或 SQL 校验器仅依赖正则关键词匹配（`%s`），缺少 %s。间接提示词注入可通过堆叠语句（`;`）、PostgreSQL `DO $$ ... $$` 块或 `COPY` 轻松绕过只读限制执行写操作乃至 RCE。", ev, missingZH),
		Severity:      model.SeverityHigh,
		CVSS:          8.4,
		OWASPASI:      []string{"ASI01", "ASI02"},
		CWE:           []string{"CWE-89", "CWE-184"},
		Adapter:       a.Adapter,
		AssetID:       a.ID,
		FilePath:      a.Path,
		Line:          line,
		Evidence:      fmt.Sprintf("regex-only read-only SQL check (%s) omits %s", ev, missing),
		Remediation:   "Enforce read-only execution at the database layer using a read-only DB role plus `BEGIN TRANSACTION READ ONLY` (or SQLite `mode=ro`), parse queries with a real SQL AST parser, and reject multi-statements (`;`) and `DO`/`COPY`/`CALL`/`MERGE`.",
		RemediationZH: "在数据库层强制使用只读账号并包裹 `BEGIN TRANSACTION READ ONLY`（或 SQLite `mode=ro`），同时改用真实 SQL AST 解析器并拒绝多语句（`;`）与 `DO`/`COPY`/`CALL`/`MERGE`。",
		FixCost:       1,
	}}
}
