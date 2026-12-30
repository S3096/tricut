package authsurface

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Matches FastAPI route decorators `@router.put(...)` / `@app.post(...)` immediately preceding a def/async def.
	rePyRouteDecorator = regexp.MustCompile(`(?m)^([ \t]*)@(?:router|app)\.(?:get|post|put|patch|delete|api_route)\s*\(`)
	rePyFuncDefLine    = regexp.MustCompile(`^([ \t]*)(?:async\s+)?def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(`)
	rePyStrictAdminDep = regexp.MustCompile(`(?i)\b(?:Depends|Security)\s*\(\s*([a-zA-Z0-9_.]*(?:require_?admin|require_?permission|require_?role|require_?owner|require_?superuser|require_?staff|admin_?required|verify_?admin|check_?admin|get_current_admin|get_admin_user)[a-zA-Z0-9_.]*)`)
	rePyRouterAdminDep = regexp.MustCompile(`(?is)\bAPIRouter\s*\([^)]{0,600}dependencies\s*=\s*\[[^\]]*(?:Depends|Security)\s*\(\s*([a-zA-Z0-9_.]*(?:require_?admin|require_?permission|require_?role|require_?owner|require_?superuser|require_?staff|admin_?required|verify_?admin|check_?admin|get_current_admin|get_admin_user)[a-zA-Z0-9_.]*)`)
	rePyInlineAdminChk = regexp.MustCompile(`(?i)(?:\b(?:require_?admin|require_?permission|require_?role|verify_?admin|check_?admin|assert_?admin|ensure_?admin)\s*\(|\.(?:is_admin|is_superuser)\b|\brole\s*(?:==|!=|in|not\s+in)\s*[^\n]*(?:admin|owner|superuser))`)
	rePyFromImportStmt = regexp.MustCompile(`(?m)^[ \t]*from\s+([a-zA-Z0-9_.]+)\s+import\s+(\([^)]+\)|[^\n]+)`)
)

type pyFastAPIRoute struct {
	fileIdx      int
	moduleBase   string
	name         string
	decStartByte int
	bodyStart    int
	body         string
	adminDep     string
	hasAdminDep  bool
}

// checkFastAPIDirectCallDependencyBypass detects TRICUT-AUTH-003:
// Within FastAPI router modules, a privileged `@router.*` handler H2 enforces strict authorization
// via `Depends(require_admin / require_permission)`, while a lower-privilege sibling `@router.*`
// route H1 (e.g., legacy alias using only `Depends(current_user)` or no auth) directly `await`s or
// invokes H2 as a Python function — bypassing FastAPI's dependency injection layer entirely.
func checkFastAPIDirectCallDependencyBypass(group []model.Asset, maskedByIdx []string) []model.Finding {
	var routes []pyFastAPIRoute
	privByFile := map[int][]pyFastAPIRoute{}
	var allPriv []pyFastAPIRoute

	for idx, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".py") {
			continue
		}
		m := maskedByIdx[idx]
		if !rePyRouteDecorator.MatchString(m) {
			continue
		}
		routerAdminDep := ""
		if rm := rePyRouterAdminDep.FindStringSubmatch(m); len(rm) >= 2 {
			routerAdminDep = rm[1]
		}
		modBase := strings.TrimSuffix(filepath.Base(a.Path), filepath.Ext(a.Path))
		extracted := extractPyFastAPIRoutes(idx, modBase, m, routerAdminDep)
		for _, r := range extracted {
			routes = append(routes, r)
			if r.hasAdminDep {
				privByFile[idx] = append(privByFile[idx], r)
				allPriv = append(allPriv, r)
			}
		}
	}
	if len(allPriv) == 0 {
		return nil
	}

	// Pre-extract explicit `from <mod> import ...` bindings per Python file for cross-file resolution.
	importsByFile := map[int]map[string][]string{}
	getImports := func(fileIdx int) map[string][]string {
		if imp, ok := importsByFile[fileIdx]; ok {
			return imp
		}
		imp := parsePyFromImports(maskedByIdx[fileIdx])
		importsByFile[fileIdx] = imp
		return imp
	}

	var out []model.Finding
	flagged := map[string]bool{}

	for _, r := range routes {
		if r.hasAdminDep || rePyInlineAdminChk.MatchString(r.body) {
			continue
		}
		a := group[r.fileIdx]

		// Order candidates: same-file privileged routes first, then explicitly imported cross-file routes.
		tryCandidate := func(cand pyFastAPIRoute) bool {
			if cand.name == r.name {
				return false
			}
			if cand.fileIdx != r.fileIdx {
				fileImports := getImports(r.fileIdx)
				modPaths, imported := fileImports[cand.name]
				if !imported {
					return false
				}
				modMatched := false
				for _, mp := range modPaths {
					if mp == "." || mp == cand.moduleBase || strings.HasSuffix(mp, "."+cand.moduleBase) {
						modMatched = true
						break
					}
				}
				if !modMatched {
					return false
				}
			}
			callOffset := findDirectPyFuncCall(r.body, cand.name)
			if callOffset < 0 {
				return false
			}
			absPos := r.bodyStart + callOffset
			line := lineNumber(a.Content, absPos)
			key := fmt.Sprintf("%s:%d", a.ID, line)
			if flagged[key] {
				return false
			}
			flagged[key] = true

			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-AUTH-003:%s:%d", a.ID, line),
				RuleID:        "TRICUT-AUTH-003",
				Title:         fmt.Sprintf("FastAPI Route `%s()` Directly Invokes Admin Route `%s()`, Bypassing `Depends(%s)`", r.name, cand.name, cand.adminDep),
				TitleZH:       fmt.Sprintf("FastAPI 路由 `%s()` 直接调用管理员路由 `%s()`，绕过 `Depends(%s)` 权限注入", r.name, cand.name, cand.adminDep),
				Description:   fmt.Sprintf("Route handler `%s()` directly calls FastAPI route coroutine `%s()` as a plain Python function. FastAPI only evaluates `Depends(%s)` on HTTP ingress—not on direct Python calls—so any non-admin caller able to reach `%s()` bypasses the admin/permission dependency entirely.", r.name, cand.name, cand.adminDep, r.name),
				DescriptionZH: fmt.Sprintf("路由处理器 `%s()` 直接以普通 Python 协程方式调用了受保护的路由函数 `%s()`。FastAPI 仅在 HTTP 入口处执行 `Depends(%s)` 依赖注入，直接函数调用会完全跳过管理员权限校验，造成垂直越权。", r.name, cand.name, cand.adminDep),
				Severity:      model.SeverityHigh,
				CVSS:          8.8,
				OWASPASI:      []string{"ASI03"},
				CWE:           []string{"CWE-862", "CWE-863"},
				Adapter:       a.Adapter,
				AssetID:       a.ID,
				FilePath:      a.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s() directly invokes @router handler %s() bypassing Depends(%s)", r.name, cand.name, cand.adminDep),
				Remediation:   fmt.Sprintf("Attach `Depends(%s)` directly to `%s()` (or extract the business logic into an internal service helper and enforce the authorization dependency on every route).", cand.adminDep, r.name),
				RemediationZH: fmt.Sprintf("为 `%s()` 显式补充 `Depends(%s)` 依赖校验（或将核心逻辑抽离为内部服务函数并在每条路由入口统一鉴权）。", r.name, cand.adminDep),
				FixCost:       1,
			})
			return true
		}

		matched := false
		for _, cand := range privByFile[r.fileIdx] {
			if tryCandidate(cand) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		for _, cand := range allPriv {
			if cand.fileIdx == r.fileIdx {
				continue
			}
			if tryCandidate(cand) {
				break
			}
		}
	}
	return out
}

// parsePyFromImports maps imported local symbol names to their source module paths.
func parsePyFromImports(masked string) map[string][]string {
	out := map[string][]string{}
	for _, m := range rePyFromImportStmt.FindAllStringSubmatch(masked, -1) {
		if len(m) < 3 {
			continue
		}
		modPath := strings.TrimSpace(m[1])
		namesRaw := strings.TrimSpace(m[2])
		namesRaw = strings.TrimPrefix(namesRaw, "(")
		namesRaw = strings.TrimSuffix(namesRaw, ")")
		for _, part := range strings.Split(namesRaw, ",") {
			p := strings.TrimSpace(part)
			if p == "" || p == "*" {
				continue
			}
			// Keep original name only if not aliased away (`from m import foo as bar` binds `bar`, not `foo`).
			fields := strings.Fields(p)
			if len(fields) == 0 {
				continue
			}
			sym := fields[0]
			if len(fields) >= 3 && fields[1] == "as" {
				// Symbol bound under alias; still record only if alias == sym.
				if fields[2] != sym {
					continue
				}
			}
			out[sym] = append(out[sym], modPath)
		}
	}
	return out
}

// findDirectPyFuncCall locates a direct function call `name(` in Python source, ignoring
// string literals, attribute/method calls (`obj.name(`), and nested `def name(` declarations.
func findDirectPyFuncCall(body, name string) int {
	n := len(body)
	nameLen := len(name)
	if nameLen == 0 || n < nameLen+2 {
		return -1
	}
	for i := 0; i < n; {
		c := body[i]
		// Skip single/double/triple-quoted strings so string literals never trigger false hits.
		if c == '"' || c == '\'' {
			if i+2 < n && body[i+1] == c && body[i+2] == c {
				q := c
				i += 3
				for i < n {
					if body[i] == '\\' && i+1 < n {
						i += 2
						continue
					}
					if i+2 < n && body[i] == q && body[i+1] == q && body[i+2] == q {
						i += 3
						break
					}
					i++
				}
				continue
			}
			q := c
			i++
			for i < n && body[i] != '\n' {
				if body[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if body[i] == q {
					i++
					break
				}
				i++
			}
			continue
		}
		if i+nameLen < n && body[i:i+nameLen] == name {
			leftOK := i == 0 || !isPyIdentChar(body[i-1])
			rightOK := i+nameLen == n || !isPyIdentChar(body[i+nameLen])
			if leftOK && rightOK {
				// Must be followed by optional spaces + `(`.
				j := i + nameLen
				for j < n && (body[j] == ' ' || body[j] == '\t') {
					j++
				}
				if j < n && body[j] == '(' {
					// Walk back over horizontal whitespace to reject `.name(` and `def name(`.
					k := i - 1
					for k >= 0 && (body[k] == ' ' || body[k] == '\t') {
						k--
					}
					isAttrCall := k >= 0 && body[k] == '.'
					isDefDecl := k >= 2 && body[k-2:k+1] == "def" && (k-2 == 0 || !isPyIdentChar(body[k-3]))
					if !isAttrCall && !isDefDecl {
						return i
					}
				}
			}
		}
		i++
	}
	return -1
}

func isPyIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func extractPyFastAPIRoutes(fileIdx int, modBase, masked, routerAdminDep string) []pyFastAPIRoute {
	var out []pyFastAPIRoute
	locs := rePyRouteDecorator.FindAllStringIndex(masked, -1)
	if len(locs) == 0 {
		return nil
	}
	n := len(masked)
	seenDef := map[int]bool{}

	for _, loc := range locs {
		// Scan forward from decorator start to locate the corresponding `def`/`async def` line
		// (allowing stacked decorators and multi-line OpenAPI response_model descriptions).
		pos := loc[0]
		scanEnd := pos + 4096
		if scanEnd > n {
			scanEnd = n
		}
		defStart := -1
		defName := ""
		defIndent := 0

		lineStart := pos
		for lineStart < scanEnd {
			nl := strings.IndexByte(masked[lineStart:scanEnd], '\n')
			var lineEnd int
			if nl < 0 {
				lineEnd = scanEnd
			} else {
				lineEnd = lineStart + nl
			}
			line := masked[lineStart:lineEnd]
			if m := rePyFuncDefLine.FindStringSubmatch(line); len(m) >= 3 {
				defStart = lineStart
				defIndent = len(m[1])
				defName = m[2]
				break
			}
			if nl < 0 {
				break
			}
			lineStart = lineEnd + 1
		}
		if defStart < 0 || seenDef[defStart] {
			continue
		}
		seenDef[defStart] = true

		// Find end of `def foo(...):` signature (quote-aware balanced parens + depth-0 `:`).
		openParen := strings.IndexByte(masked[defStart:], '(')
		if openParen < 0 {
			continue
		}
		sigPos := defStart + openParen
		pDepth := 0
		bDepth := 0
		cDepth := 0
		sigEnd := -1
		afterParams := false
		limit := sigPos + 8192
		if limit > n {
			limit = n
		}
		for i := sigPos; i < limit; i++ {
			ch := masked[i]
			if ch == '"' || ch == '\'' {
				if i+2 < limit && masked[i+1] == ch && masked[i+2] == ch {
					q := ch
					i += 3
					for i < limit {
						if masked[i] == '\\' && i+1 < limit {
							i += 2
							continue
						}
						if i+2 < limit && masked[i] == q && masked[i+1] == q && masked[i+2] == q {
							i += 2
							break
						}
						i++
					}
					continue
				}
				q := ch
				i++
				for i < limit && masked[i] != '\n' {
					if masked[i] == '\\' && i+1 < limit {
						i += 2
						continue
					}
					if masked[i] == q {
						break
					}
					i++
				}
				continue
			}
			switch ch {
			case '(':
				pDepth++
			case ')':
				if pDepth > 0 {
					pDepth--
					if !afterParams && pDepth == 0 {
						afterParams = true
					}
				}
			case '[':
				bDepth++
			case ']':
				if bDepth > 0 {
					bDepth--
				}
			case '{':
				cDepth++
			case '}':
				if cDepth > 0 {
					cDepth--
				}
			case ':':
				if afterParams && pDepth == 0 && bDepth == 0 && cDepth == 0 {
					sigEnd = i + 1
					i = limit
				}
			}
		}
		if sigEnd < 0 {
			continue
		}

		// Handle both single-line suites (`def f(): return await g()`) and indented block bodies.
		bodyStart := sigEnd
		bodyEnd := sigEnd
		nl := strings.IndexByte(masked[sigEnd:], '\n')
		sameLineEnd := n
		if nl >= 0 {
			sameLineEnd = sigEnd + nl
		}
		if strings.TrimSpace(masked[sigEnd:sameLineEnd]) != "" {
			bodyStart = sigEnd
			bodyEnd = sameLineEnd
		} else {
			if nl >= 0 {
				bodyStart = sameLineEnd + 1
			}
			bodyEnd = bodyStart
			cur := bodyStart
			for cur < n {
				nl2 := strings.IndexByte(masked[cur:], '\n')
				var next int
				if nl2 < 0 {
					next = n
				} else {
					next = cur + nl2 + 1
				}
				raw := masked[cur:next]
				trimmed := strings.TrimSpace(raw)
				if trimmed != "" {
					ind := len(raw) - len(strings.TrimLeft(raw, " \t"))
					if ind <= defIndent {
						break
					}
				}
				bodyEnd = next
				cur = next
			}
		}

		headerBlock := masked[loc[0]:sigEnd]
		adminDep := ""
		if dm := rePyStrictAdminDep.FindStringSubmatch(headerBlock); len(dm) >= 2 {
			adminDep = dm[1]
		} else if routerAdminDep != "" && strings.Contains(masked[loc[0]:minInt(n, loc[0]+24)], "@router.") {
			adminDep = routerAdminDep
		}
		out = append(out, pyFastAPIRoute{
			fileIdx:      fileIdx,
			moduleBase:   modBase,
			name:         defName,
			decStartByte: loc[0],
			bodyStart:    bodyStart,
			body:         masked[bodyStart:bodyEnd],
			adminDep:     adminDep,
			hasAdminDep:  adminDep != "",
		})
	}
	return out
}
