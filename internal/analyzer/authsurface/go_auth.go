package authsurface

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	// Matches Go auth / authorization middleware and helper identifiers (including CamelCase
	// Gin/Echo/Fiber/Chi helpers like BasicAuth, KeyAuth, TokenAuth, ServiceAuth, DaemonAuth,
	// NewAuthMiddleware, validateToken, isAdmin, hasPermission, canAccess) while excluding
	// rate-limiters, CSRF/CORS/logging helpers, and data/config objects like AuthDB/AuthConfig.
	reGoAuthIdent = regexp.MustCompile(`(?i)(?:^|_)(?:auth|jwt|session|rbac|acl|casbin|oauth|oidc|bearer|apikey|api_?key|require_?(?:auth|login|user|role|admin|owner|member|writer|editor|project|workspace|tenant|org|perm|token|session)|check_?(?:auth|role|admin|owner|member|writer|perm|access|project|workspace|tenant)|verify_?(?:auth|jwt|token|session|user|role|owner|perm|access)|validate_?(?:auth|jwt|token|session|key|user|role|perm|access)|authorize|ensure_?(?:auth|role|owner|member|writer|admin|access)|must_?(?:auth|admin|owner|role|login)|is_?(?:admin|owner|authenticated|authorized)|(?:has|can)_?(?:role|perm|access|write|edit)|protect|with_?auth|authenticated|login_?required|admin_?only|member_?only)|[A-Za-z0-9_]+Auth(?:z|Middleware|Required|Guard|Handler|Func|Check|Verify)?\b`)
	reGoNonAuthMW = regexp.MustCompile(`(?i)(?:csrf|cors|checkmutation|checkbrowserwrite|logger|logging|recovery|recover|ratelimit|limiter|throttle|timeout|compress|gzip|prometheus|metrics|otel|trace|requestid|bodylimit|authdb|authstore|authconfig|authcfg|authrepo|authclient|authmodel|authservice|authpool|(?:no|skip|bypass|optional|un|disable|mock|fake|guest|public)_?auth)|[A-Za-z0-9_]RL$`)
	reGoMWChainFn = regexp.MustCompile(`(?i)^(?:chain|compose|wrap|then|thenfunc|use|with|middleware)$`)
	reGoHelperFn  = regexp.MustCompile(`^(?:decode|encode|write|read|parse|format|render|extract|respond|reply|send|log|build|make|bind|marshal|unmarshal)[A-Z]`)

	// High-specificity inline authorization helper names for same-package handler consistency checks.
	reGoInlineAuthzHelper = regexp.MustCompile(`(?i)^(?:require|assert|ensure|check|verify|authorize|enforce|must)(?:project|workspace|tenant|org|team|owner|admin|role|perm|auth|access|member|writer|editor|user)[a-z0-9_]*$`)
	reGoRoleEscalationFn  = regexp.MustCompile(`(?i)(?:admin|owner|writer|editor|superuser|moderator)`)

	reGoPublicRoute = regexp.MustCompile(`(?i)^/(?:$|healthz?$|readyz?$|livez?$|ping$|status$|metrics$|version$|favicon\.ico$|hub$|index\.html$|login|signin|sign-in|signup|sign-up|register|logout|refresh|forgot-password|reset-password|oauth|oauth2|callback|auth/|public/|static/|assets/|swagger|docs/|openapi|ui/|web/|(?:api(?:/v\d+)?|v\d+)/(?:healthz?|readyz?|livez?|status|version|ping|login|signin|sign-in|signup|sign-up|register|logout|refresh|forgot-password|reset-password|auth|oauth|oauth2|callback|public)(?:/|$))`)
	reGoPublicFn    = regexp.MustCompile(`(?i)(?:health|ready|live|ping|login|signin|signup|register|logout|refresh|oauth|callback|metrics|version|index|static|assets|swagger|openapi|public|favicon|home)`)
	reGoAPIPrefix   = regexp.MustCompile(`(?i)^/(?:api|admin|v\d+|console|internal|projects|workspaces|tenants|agents|chats|models|settings|users)/`)
	reGoSensitiveOp = regexp.MustCompile(`(?i)(?:project|workspace|tenant|org|owner|admin|user|chat|agent|model|prompt|secret|credential|token|config|setting|delete|update|create|write|patch|exec|run|bindjson|shouldbind|decode|unmarshal|post|put)`)
	reGoGenericName = regexp.MustCompile(`(?i)^(?:get|post|put|patch|delete|create|update|list|handle|index|run|do|servehttp)$`)
)

type parsedGoFile struct {
	asset       model.Asset
	fset        *token.FileSet
	file        *ast.File
	pkgDir      string
	pkg         string
	importsEcho bool
}

type goRouteReg struct {
	fileIdx      int
	routerKey    string
	method       string
	path         string
	pos          token.Pos
	hasAuthMW    bool
	authMWName   string
	handlerLit   *ast.FuncLit
	handlerSym   string
	inlineAuthOK bool
	inlineName   string
}

// checkGoWebAuthConsistency detects TRICUT-AUTH-002 across Go Gin, Hertz, Echo, Fiber, Chi, and
// net/http applications using stdlib go/ast analysis:
//   - Part A: Route-registration middleware/auth asymmetry on the same lexically-scoped router/mux.
//   - Part B: Same-package HTTP handler inline authorization helper asymmetry.
func checkGoWebAuthConsistency(group []model.Asset) []model.Finding {
	var files []parsedGoFile
	for _, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, a.Path, a.Content, 0)
		if err != nil {
			continue
		}
		if !importsGoWebOrHTTP(f) {
			continue
		}
		files = append(files, parsedGoFile{
			asset:       a,
			fset:        fset,
			file:        f,
			pkgDir:      filepath.Clean(filepath.Dir(a.Path)),
			pkg:         f.Name.Name,
			importsEcho: importsGoEcho(f),
		})
	}
	if len(files) == 0 {
		return nil
	}

	// Index ONLY real Go HTTP handler FuncDecls by package directory + name so non-HTTP methods
	// (like DB store.Create) never collide with route handlers.
	type declEntry struct {
		fileIdx int
		decl    *ast.FuncDecl
	}
	declsByPkgAndName := map[string][]declEntry{}
	declsByName := map[string][]declEntry{}
	for idx, pf := range files {
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil || !isGoHTTPHandlerFunc(fd) {
				continue
			}
			key := pf.pkgDir + "::" + fd.Name.Name
			declsByPkgAndName[key] = append(declsByPkgAndName[key], declEntry{fileIdx: idx, decl: fd})
			if !reGoGenericName.MatchString(fd.Name.Name) {
				declsByName[fd.Name.Name] = append(declsByName[fd.Name.Name], declEntry{fileIdx: idx, decl: fd})
			}
		}
	}

	// Pass 1: Lexically scoped router tracking per function/closure so Chi closure shadowing
	// `r.Group(func(r chi.Router) { r.Use(authMW) })` and chained `r.Group("/x").Use(authMW)`
	// NEVER poison outer/root router variables.
	routerGlobalAuth := map[string]bool{}
	routerSegment := map[string]string{}
	routerParent := map[string]string{}
	pkgHasGlobalRouterAuth := map[string]bool{}
	var routes []goRouteReg
	nextScopeID := 1

	for idx, pf := range files {
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fnScopeID := nextScopeID
			nextScopeID++

			// Track 1-hop local handler vars `h := authMW(mux)` for `&http.Server{Handler: h}` / `ListenAndServe(addr, h)`,
			// and root router vars initialized via `echo.New()` / `gin.New()` / `gin.Default()` / `fiber.New()` / `chi.NewRouter()`.
			localAuthWrappedVars := map[string]bool{}
			rootRouterVars := map[string]bool{}
			if fd.Type != nil && fd.Type.Params != nil {
				for _, field := range fd.Type.Params.List {
					tStr := exprTypeString(field.Type)
					if strings.Contains(tStr, "echo.Echo") || strings.Contains(tStr, "gin.Engine") ||
						strings.Contains(tStr, "fiber.App") || strings.Contains(tStr, "server.Hertz") {
						for _, n := range field.Names {
							rootRouterVars[n.Name] = true
						}
					}
				}
			}

			var walkBlock func(stmts []ast.Stmt, scopeID int, scopeMap map[string]string)
			walkBlock = func(stmts []ast.Stmt, scopeID int, scopeMap map[string]string) {
				lookupKey := func(varName string) string {
					if k, ok := scopeMap[varName]; ok {
						return k
					}
					return fmt.Sprintf("f%d:s%d:%s", idx, scopeID, varName)
				}
				cloneScope := func() map[string]string {
					cp := make(map[string]string, len(scopeMap)+2)
					for k, v := range scopeMap {
						cp[k] = v
					}
					return cp
				}

				for _, stmt := range stmts {
					ast.Inspect(stmt, func(n ast.Node) bool {
						// Do not descend blindly into nested FuncLit bodies that belong to Chi Group/Route
						// (handled explicitly below with child scopes) or route handler FuncLits.
						if asgn, ok := n.(*ast.AssignStmt); ok && len(asgn.Lhs) == 1 && len(asgn.Rhs) == 1 {
							if lhsIdent, ok := asgn.Lhs[0].(*ast.Ident); ok {
								if exprWrapperAuthIdent(asgn.Rhs[0]) != "" {
									localAuthWrappedVars[lhsIdent.Name] = true
								}
								if call, ok := asgn.Rhs[0].(*ast.CallExpr); ok {
									if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
										if isRootRouterCtor(sel) {
											rootRouterVars[lhsIdent.Name] = true
										}
										if isGroupMethod(sel.Sel.Name) {
											parentVar := directRouterVarName(sel.X)
											if parentVar != "" {
												parentKey := lookupKey(parentVar)
												childKey := fmt.Sprintf("f%d:s%d:%s@%d", idx, scopeID, lhsIdent.Name, asgn.Pos())
												scopeMap[lhsIdent.Name] = childKey
												routerParent[childKey] = parentKey
												delete(rootRouterVars, lhsIdent.Name)
												if len(call.Args) >= 1 {
													if lit, ok := stringLitValue(call.Args[0]); ok {
														routerSegment[childKey] = lit
													}
												}
												for _, arg := range call.Args[minInt(1, len(call.Args)):] {
													if exprMiddlewareAuthIdent(arg) != "" {
														routerGlobalAuth[childKey] = true
														break
													}
												}
											}
										}
									}
								}
							}
						}

						// Detect `&http.Server{Handler: authMW(mux)}` or `&http.Server{Handler: wrappedVar}`
						if cl, ok := n.(*ast.CompositeLit); ok {
							if sel, ok := cl.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Server" {
								if pkgID, ok := sel.X.(*ast.Ident); ok && pkgID.Name == "http" {
									for _, elt := range cl.Elts {
										if kv, ok := elt.(*ast.KeyValueExpr); ok {
											if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Handler" {
												if exprWrapperAuthIdent(kv.Value) != "" {
													pkgHasGlobalRouterAuth[pf.pkgDir] = true
												} else if id, ok := kv.Value.(*ast.Ident); ok && localAuthWrappedVars[id.Name] {
													pkgHasGlobalRouterAuth[pf.pkgDir] = true
												}
											}
										}
									}
								}
							}
						}

						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						sel, ok := call.Fun.(*ast.SelectorExpr)
						if !ok {
							return true
						}

						// Global HTTP server wrapper: http.ListenAndServe(addr, authMW(mux)) or local var
						if sel.Sel.Name == "ListenAndServe" || sel.Sel.Name == "ListenAndServeTLS" {
							for _, arg := range call.Args {
								if exprWrapperAuthIdent(arg) != "" {
									pkgHasGlobalRouterAuth[pf.pkgDir] = true
								} else if id, ok := arg.(*ast.Ident); ok && localAuthWrappedVars[id.Name] {
									pkgHasGlobalRouterAuth[pf.pkgDir] = true
								}
							}
						}

						// Chi closure groups: r.Group(func(r chi.Router) { ... }) or r.Route("/admin", func(r chi.Router) { ... })
						if (sel.Sel.Name == "Group" || sel.Sel.Name == "Route") && len(call.Args) >= 1 {
							if fl, ok := call.Args[len(call.Args)-1].(*ast.FuncLit); ok && fl.Body != nil {
								parentVar := directRouterVarName(sel.X)
								if parentVar != "" {
									parentKey := lookupKey(parentVar)
									childScopeID := nextScopeID
									nextScopeID++
									childMap := cloneScope()
									paramName := parentVar
									if fl.Type != nil && fl.Type.Params != nil && len(fl.Type.Params.List) > 0 && len(fl.Type.Params.List[0].Names) > 0 {
										paramName = fl.Type.Params.List[0].Names[0].Name
									}
									childKey := fmt.Sprintf("f%d:s%d:%s", idx, childScopeID, paramName)
									childMap[paramName] = childKey
									routerParent[childKey] = parentKey
									if len(call.Args) >= 2 {
										if lit, ok := stringLitValue(call.Args[0]); ok {
											routerSegment[childKey] = lit
										}
									}
									walkBlock(fl.Body.List, childScopeID, childMap)
									return false
								}
							}
						}

						// `.Use(authMW)` — ONLY apply to direct router identifiers, NEVER chained `r.Group("/x").Use(authMW)`!
						if sel.Sel.Name == "Use" {
							if _, isChainedCall := sel.X.(*ast.CallExpr); !isChainedCall {
								rVar := directRouterVarName(sel.X)
								if rVar != "" {
									rKey := lookupKey(rVar)
									for _, arg := range call.Args {
										if exprMiddlewareAuthIdent(arg) != "" {
											routerGlobalAuth[rKey] = true
											if rootRouterVars[rVar] && routerParent[rKey] == "" && routerSegment[rKey] == "" {
												pkgHasGlobalRouterAuth[pf.pkgDir] = true
											}
											break
										}
									}
								}
							}
						}

						// Route registration calls
						rVar := routeReceiverVarName(sel.X)
						if rVar == "" {
							return true
						}
						rKey := lookupKey(rVar)
						basePrefix := resolveRouterPrefix(rKey, routerSegment, routerParent)
						if method, pathLit, handlerArgs, ok := extractGoRouteCall(sel, call.Args, basePrefix != ""); ok {
							fullPath := joinGoRoute(basePrefix, pathLit)
							reg := goRouteReg{
								fileIdx:   idx,
								routerKey: rKey,
								method:    method,
								path:      fullPath,
								pos:       call.Pos(),
							}
							// Check chained middleware like `r.With(authMW).Post(...)`
							if chainAuth := exprMiddlewareAuthIdent(sel.X); chainAuth != "" {
								reg.hasAuthMW = true
								reg.authMWName = chainAuth
							}
							// Extract middleware args for both Gin/Hertz/Fiber (`mw..., handler`) and Echo (`handler, mw...`),
							// while NEVER mistaking handler-factory constructor arguments like `newChatHandler(app.AuthDB())` for middleware.
							handlerIdx := len(handlerArgs) - 1
							if len(handlerArgs) > 1 {
								// In Echo, `e.GET("/p", handler, mw...)` always places the handler first.
								firstLooksLikeHandler := pf.importsEcho ||
									(isLikelyHandlerArg(handlerArgs[0]) && !isLikelyHandlerArg(handlerArgs[len(handlerArgs)-1])) ||
									(exprMiddlewareAuthIdent(handlerArgs[len(handlerArgs)-1]) != "" && exprMiddlewareAuthIdent(handlerArgs[0]) == "")
								if firstLooksLikeHandler {
									handlerIdx = 0
								}
								for ai, mwArg := range handlerArgs {
									if ai == handlerIdx {
										continue
									}
									if mwName := exprMiddlewareAuthIdent(mwArg); mwName != "" {
										reg.hasAuthMW = true
										reg.authMWName = mwName
									}
								}
							}
							if len(handlerArgs) > 0 && handlerIdx >= 0 && handlerIdx < len(handlerArgs) {
								targetArg := handlerArgs[handlerIdx]
								switch h := targetArg.(type) {
								case *ast.FuncLit:
									reg.handlerLit = h
								case *ast.Ident:
									reg.handlerSym = h.Name
								case *ast.SelectorExpr:
									reg.handlerSym = h.Sel.Name
								case *ast.CallExpr:
									// e.g. mux.Handle("/api/x", requireAuth(handler)) — check ONLY outer wrapper call target,
									// never constructor dependency args like `newChatHandler(app.AuthDB())`.
									if wrapAuth := exprWrapperAuthIdent(h); wrapAuth != "" {
										reg.hasAuthMW = true
										reg.authMWName = wrapAuth
										if len(h.Args) > 0 {
											switch inner := h.Args[len(h.Args)-1].(type) {
											case *ast.FuncLit:
												reg.handlerLit = inner
											case *ast.Ident:
												reg.handlerSym = inner.Name
											case *ast.SelectorExpr:
												reg.handlerSym = inner.Sel.Name
											}
										}
									}
								}
							}
							routes = append(routes, reg)
							return false
						}

						return true
					})
				}
			}

			walkBlock(fd.Body.List, fnScopeID, map[string]string{})
		}
	}

	// Propagate parent group global auth down to child groups.
	for child := range routerParent {
		if hasInheritedGlobalAuth(child, routerGlobalAuth, routerParent) {
			routerGlobalAuth[child] = true
		}
	}

	repoHasAnyGlobalRouterAuth := len(pkgHasGlobalRouterAuth) > 0
	for _, ok := range routerGlobalAuth {
		if ok {
			repoHasAnyGlobalRouterAuth = true
			break
		}
	}

	// Track handlers proven protected at route/group level so Part B never flags cross-package handlers
	// already guarded by a router in another package.
	routeProtectedSyms := map[string]bool{}
	routeUnguardedSyms := map[string]bool{}
	for _, r := range routes {
		if r.handlerSym == "" {
			continue
		}
		if r.hasAuthMW || routerGlobalAuth[r.routerKey] {
			routeProtectedSyms[r.handlerSym] = true
		} else {
			routeUnguardedSyms[r.handlerSym] = true
		}
	}

	// Evaluate inline auth inside each route's handler body.
	type handlerCheckResult struct {
		resolved bool
		hasAuth  bool
		authName string
		isHTML   bool
	}
	checkHandler := func(reg goRouteReg) handlerCheckResult {
		if reg.handlerLit != nil {
			ok, name := blockHasGoAuthCheck(reg.handlerLit.Body)
			return handlerCheckResult{resolved: true, hasAuth: ok, authName: name, isHTML: blockIsPublicHTMLOnly(reg.handlerLit.Body)}
		}
		if reg.handlerSym != "" {
			pf := files[reg.fileIdx]
			entries := declsByPkgAndName[pf.pkgDir+"::"+reg.handlerSym]
			if len(entries) == 0 && !reGoGenericName.MatchString(reg.handlerSym) {
				entries = declsByName[reg.handlerSym]
			}
			if len(entries) > 0 {
				res := handlerCheckResult{resolved: true}
				for _, e := range entries {
					if ok, name := blockHasGoAuthCheck(e.decl.Body); ok {
						res.hasAuth = true
						res.authName = name
						break
					}
					if blockIsPublicHTMLOnly(e.decl.Body) {
						res.isHTML = true
					}
				}
				return res
			}
		}
		return handlerCheckResult{resolved: false}
	}

	// Group routes by routerKey and run Part A.
	routesByRouter := map[string][]goRouteReg{}
	var routerOrder []string
	for i := range routes {
		hr := checkHandler(routes[i])
		routes[i].inlineAuthOK = hr.hasAuth
		routes[i].inlineName = hr.authName
		rk := routes[i].routerKey
		if _, seen := routesByRouter[rk]; !seen {
			routerOrder = append(routerOrder, rk)
		}
		routesByRouter[rk] = append(routesByRouter[rk], routes[i])
	}

	var out []model.Finding
	flaggedFiles := map[string]bool{}

	for _, rk := range routerOrder {
		if routerGlobalAuth[rk] {
			continue
		}
		rList := routesByRouter[rk]
		if len(rList) == 0 {
			continue
		}
		if pkgHasGlobalRouterAuth[files[rList[0].fileIdx].pkgDir] {
			continue
		}
		protectedCount := 0
		protectedMWCount := 0
		protectedMethods := map[string]bool{}
		repGuard := ""

		for _, r := range rList {
			if r.hasAuthMW || r.inlineAuthOK {
				protectedCount++
				protectedMethods[r.method] = true
				if r.hasAuthMW {
					protectedMWCount++
					if repGuard == "" {
						repGuard = r.authMWName
					}
				} else if repGuard == "" {
					repGuard = r.inlineName
				}
			}
		}
		if protectedCount < 2 {
			continue
		}

		for _, r := range rList {
			if r.hasAuthMW || r.inlineAuthOK {
				continue
			}
			if isPublicGoRoute(r.path) {
				continue
			}
			hr := checkHandler(r)
			if hr.isHTML {
				continue
			}
			if !hr.resolved && protectedMWCount < 2 {
				continue
			}
			isMutating := r.method == "POST" || r.method == "PUT" || r.method == "PATCH" || r.method == "DELETE"
			isAPI := reGoAPIPrefix.MatchString(r.path)
			if !isMutating && !isAPI {
				continue
			}
			if !isMutating && !protectedMethods[r.method] && !protectedMethods["ANY"] {
				continue
			}

			pf := files[r.fileIdx]
			line := pf.fset.Position(r.pos).Line
			if line <= 0 {
				line = 1
			}
			flagKey := fmt.Sprintf("%s:%d", pf.asset.ID, line)
			if flaggedFiles[flagKey] {
				continue
			}
			flaggedFiles[flagKey] = true

			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-AUTH-002:%s:%d", pf.asset.ID, line),
				RuleID:        "TRICUT-AUTH-002",
				Title:         fmt.Sprintf("Go Web Route `%s %s` Omits Auth Guard (`%s`) Enforced on Sibling Routes", r.method, r.path, repGuard),
				TitleZH:       fmt.Sprintf("Go Web 路由 `%s %s` 遗漏同路由组鉴权守卫（`%s`）", r.method, r.path, repGuard),
				Description:   fmt.Sprintf("On the same Go HTTP router, %d sibling routes enforce authentication/authorization via `%s`, yet `%s %s` neither attaches the auth middleware nor performs an inline authorization check, exposing the endpoint to unauthorized callers.", protectedCount, repGuard, r.method, r.path),
				DescriptionZH: fmt.Sprintf("同一 Go 路由组中已有 %d 个兄弟路由通过 `%s` 实施鉴权/权限校验，但 `%s %s` 既未挂载鉴权中间件，处理函数内部也缺少任何鉴权或角色检查，存在未授权访问风险。", protectedCount, repGuard, r.method, r.path),
				Severity:      model.SeverityHigh,
				CVSS:          8.5,
				OWASPASI:      []string{"ASI03"},
				CWE:           []string{"CWE-862", "CWE-306"},
				Adapter:       pf.asset.Adapter,
				AssetID:       pf.asset.ID,
				FilePath:      pf.asset.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s %s omits %s enforced on %d sibling Go routes", r.method, r.path, repGuard, protectedCount),
				Remediation:   fmt.Sprintf("Protect `%s %s` with `%s` (or move all authenticated routes into a router group guarded globally via `.Use(...)` so new endpoints cannot accidentally bypass auth).", r.method, r.path, repGuard),
				RemediationZH: fmt.Sprintf("为 `%s %s` 补充 `%s` 鉴权校验，或将所有受保护路由统一收敛到已调用 `.Use(...)` 的路由分组中，默认拒绝未认证请求。", r.method, r.path, repGuard),
				FixCost:       1,
			})
			break
		}
	}

	// Part B: Same-package HTTP handler inline authorization helper consistency.
	type pkgHandler struct {
		fileIdx    int
		decl       *ast.FuncDecl
		authHelper string
		hasAnyAuth bool
		isHTML     bool
	}
	handlersByPkg := map[string][]pkgHandler{}
	var pkgOrder []string
	for idx, pf := range files {
		if pkgHasGlobalRouterAuth[pf.pkgDir] {
			continue
		}
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil || !isGoHTTPHandlerFunc(fd) {
				continue
			}
			helper := findSpecificInlineAuthzHelper(fd.Body)
			anyAuth, _ := blockHasGoAuthCheck(fd.Body)
			if _, seen := handlersByPkg[pf.pkgDir]; !seen {
				pkgOrder = append(pkgOrder, pf.pkgDir)
			}
			handlersByPkg[pf.pkgDir] = append(handlersByPkg[pf.pkgDir], pkgHandler{
				fileIdx:    idx,
				decl:       fd,
				authHelper: helper,
				hasAnyAuth: anyAuth,
				isHTML:     blockIsPublicHTMLOnly(fd.Body),
			})
		}
	}

	for _, pkgDir := range pkgOrder {
		hList := handlersByPkg[pkgDir]
		helperCounts := map[string]int{}
		for _, h := range hList {
			if h.authHelper != "" {
				helperCounts[h.authHelper]++
			}
		}
		dominantHelper := ""
		dominantCount := 0
		for name, cnt := range helperCounts {
			if cnt > dominantCount || (cnt == dominantCount && name < dominantHelper) {
				dominantHelper = name
				dominantCount = cnt
			}
		}
		if dominantCount < 3 {
			continue
		}

		isRoleEscalation := reGoRoleEscalationFn.MatchString(dominantHelper)
		for _, h := range hList {
			if h.hasAnyAuth || h.isHTML {
				continue
			}
			fnName := h.decl.Name.Name
			if reGoPublicFn.MatchString(fnName) || reGoHelperFn.MatchString(fnName) {
				continue
			}
			// Skip handlers already proven mounted under global/middleware auth in Part A.
			if routeProtectedSyms[fnName] {
				continue
			}
			// If the repo already has global router auth in a separate router package and the
			// dominant inline helper is a role-escalation check (Admin/Writer/Owner), only flag
			// if the handler is explicitly observed on an unguarded route.
			if repoHasAnyGlobalRouterAuth && isRoleEscalation && !routeUnguardedSyms[fnName] {
				continue
			}
			pf := files[h.fileIdx]
			bodySrc := nodeSource(pf.asset.Content, pf.fset, h.decl)
			if !reGoSensitiveOp.MatchString(fnName) && !reGoSensitiveOp.MatchString(bodySrc) {
				continue
			}
			line := pf.fset.Position(h.decl.Pos()).Line
			if line <= 0 {
				line = 1
			}
			flagKey := fmt.Sprintf("%s:%d", pf.asset.ID, line)
			if flaggedFiles[flagKey] {
				continue
			}
			flaggedFiles[flagKey] = true

			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-AUTH-002:%s:%d", pf.asset.ID, line),
				RuleID:        "TRICUT-AUTH-002",
				Title:         fmt.Sprintf("Go Handler `%s` Omits Authorization Helper `%s` Enforced by %d Sibling Handlers", fnName, dominantHelper, dominantCount),
				TitleZH:       fmt.Sprintf("Go 接口处理器 `%s` 遗漏同包 %d 个兄弟接口使用的权限校验 `%s`", fnName, dominantCount, dominantHelper),
				Description:   fmt.Sprintf("In Go package `%s`, %d sibling HTTP handlers enforce tenant/resource authorization via `%s(...)`, yet handler `%s` accesses or mutates application resources without calling `%s` or any equivalent auth check (IDOR / missing authorization).", pf.pkg, dominantCount, dominantHelper, fnName, dominantHelper),
				DescriptionZH: fmt.Sprintf("在 Go 包 `%s` 中，已有 %d 个兄弟 HTTP 处理器调用 `%s(...)` 进行租户/项目级权限校验，唯独处理器 `%s` 在操作业务资源时遗漏了该校验且无其他鉴权防线，存在越权访问/混乱代理风险。", pf.pkg, dominantCount, dominantHelper, fnName),
				Severity:      model.SeverityHigh,
				CVSS:          8.5,
				OWASPASI:      []string{"ASI03"},
				CWE:           []string{"CWE-862", "CWE-639"},
				Adapter:       pf.asset.Adapter,
				AssetID:       pf.asset.ID,
				FilePath:      pf.asset.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("handler %s omits %s() called by %d sibling handlers in package %s", fnName, dominantHelper, dominantCount, pf.pkg),
				Remediation:   fmt.Sprintf("Enforce `%s(...)` (or group-level RBAC middleware) at the entry of `%s` before reading or mutating any tenant/project resource.", dominantHelper, fnName),
				RemediationZH: fmt.Sprintf("在 `%s` 入口处强制调用 `%s(...)`（或上移至路由组级 RBAC 中间件）校验资源归属与角色权限。", fnName, dominantHelper),
				FixCost:       1,
			})
			break
		}
	}

	return out
}

func importsGoWebOrHTTP(f *ast.File) bool {
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if p == "net/http" ||
			strings.HasPrefix(p, "github.com/gin-gonic/gin") ||
			strings.HasPrefix(p, "github.com/cloudwego/hertz") ||
			strings.HasPrefix(p, "github.com/labstack/echo") ||
			strings.HasPrefix(p, "github.com/gofiber/fiber") ||
			strings.HasPrefix(p, "github.com/go-chi/chi") {
			return true
		}
	}
	return false
}

func importsGoEcho(f *ast.File) bool {
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err == nil && strings.HasPrefix(p, "github.com/labstack/echo") {
			return true
		}
	}
	return false
}

func isGroupMethod(name string) bool {
	switch name {
	case "Group", "Route", "With":
		return true
	default:
		return false
	}
}

func extractGoRouteCall(sel *ast.SelectorExpr, args []ast.Expr, hasParentPrefix bool) (method, pathLit string, handlerArgs []ast.Expr, ok bool) {
	if len(args) < 2 {
		return "", "", nil, false
	}
	// Reject obvious HTTP client calls like `http.Post(url, "application/json", body)` or `client.Post(...)`
	if pkgID, okID := sel.X.(*ast.Ident); okID {
		low := strings.ToLower(pkgID.Name)
		if low == "http" || low == "client" || low == "httpclient" || low == "cli" {
			return "", "", nil, false
		}
	}

	switch sel.Sel.Name {
	case "GET", "Get":
		method = "GET"
	case "POST", "Post":
		method = "POST"
	case "PUT", "Put":
		method = "PUT"
	case "PATCH", "Patch":
		method = "PATCH"
	case "DELETE", "Delete":
		method = "DELETE"
	case "Any", "ANY", "All":
		method = "ANY"
	case "HandleFunc":
		method = "ANY"
	case "Handle", "Add", "Method", "MethodFunc":
		// Gin/Hertz/Echo/Fiber/Chi: Handle/Add/Method(httpMethod, path, handlers...)
		if len(args) >= 3 {
			if mLit, ok1 := httpMethodArgValue(args[0]); ok1 {
				if pLit, ok2 := stringLitValue(args[1]); ok2 {
					if !strings.HasPrefix(pLit, "/") && !hasParentPrefix {
						return "", "", nil, false
					}
					return strings.ToUpper(mLit), pLit, args[2:], true
				}
			}
		}
		if sel.Sel.Name != "Handle" {
			return "", "", nil, false
		}
		method = "ANY"
	default:
		return "", "", nil, false
	}
	pLit, okLit := stringLitValue(args[0])
	if !okLit {
		return "", "", nil, false
	}
	// Support Go 1.22 ServeMux patterns like "POST /api/projects"
	if fields := strings.Fields(pLit); len(fields) == 2 {
		switch strings.ToUpper(fields[0]) {
		case "GET", "POST", "PUT", "PATCH", "DELETE":
			method = strings.ToUpper(fields[0])
			pLit = fields[1]
		}
	}
	if !strings.HasPrefix(pLit, "/") && !hasParentPrefix {
		return "", "", nil, false
	}
	// Guard against client calls whose second argument is a MIME string literal ("application/json")
	if _, isStr := stringLitValue(args[1]); isStr {
		return "", "", nil, false
	}
	return method, pLit, args[1:], true
}

func httpMethodArgValue(expr ast.Expr) (string, bool) {
	if s, ok := stringLitValue(expr); ok {
		return s, true
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		switch sel.Sel.Name {
		case "MethodGet":
			return "GET", true
		case "MethodPost":
			return "POST", true
		case "MethodPut":
			return "PUT", true
		case "MethodPatch":
			return "PATCH", true
		case "MethodDelete":
			return "DELETE", true
		}
	}
	return "", false
}

func stringLitValue(expr ast.Expr) (string, bool) {
	bl, ok := expr.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(bl.Value)
	if err != nil {
		return "", false
	}
	return v, true
}

func directRouterVarName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	}
	return ""
}

func routeReceiverVarName(expr ast.Expr) string {
	if name := directRouterVarName(expr); name != "" {
		return name
	}
	// Support chained Chi `r.With(authMW).Post(...)`
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "With" {
			return routeReceiverVarName(sel.X)
		}
	}
	return ""
}

func isRootRouterCtor(sel *ast.SelectorExpr) bool {
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	switch pkg.Name {
	case "echo", "fiber":
		return sel.Sel.Name == "New"
	case "gin":
		return sel.Sel.Name == "New" || sel.Sel.Name == "Default"
	case "chi":
		return sel.Sel.Name == "NewRouter" || sel.Sel.Name == "NewMux"
	case "server":
		return sel.Sel.Name == "New" || sel.Sel.Name == "Default"
	case "http":
		return sel.Sel.Name == "NewServeMux"
	}
	return false
}

func isLikelyHandlerArg(expr ast.Expr) bool {
	if _, ok := expr.(*ast.FuncLit); ok {
		return true
	}
	if exprMiddlewareAuthIdent(expr) != "" {
		return false
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		if exprWrapperAuthIdent(call) != "" {
			return false
		}
		var name string
		switch f := call.Fun.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			name = f.Sel.Name
		}
		low := strings.ToLower(name)
		if strings.Contains(low, "handler") || strings.Contains(low, "endpoint") {
			return true
		}
	}
	return false
}

// exprMiddlewareAuthIdent inspects a middleware argument expression without ever descending into
// a FuncLit body (so local variable names like `sessionID` inside an inline handler never false-negative)
// or into arguments of a non-auth call like `newChatHandler(app.AuthDB())`.
func exprMiddlewareAuthIdent(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		if isAuthIdentName(e.Name) {
			return e.Name
		}
		return ""
	case *ast.SelectorExpr:
		if isAuthIdentName(e.Sel.Name) {
			return e.Sel.Name
		}
		return ""
	case *ast.CallExpr:
		// Check chained receiver calls (e.g., `r.With(middleware.ServiceAuth(cfg))`)
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "With" {
			for _, arg := range e.Args {
				if name := exprMiddlewareAuthIdent(arg); name != "" {
					return name
				}
			}
			return exprMiddlewareAuthIdent(sel.X)
		}
		// Direct middleware factory call like `middleware.ServiceAuth(cfg)` or `RequireAuth()`
		if name := exprMiddlewareAuthIdent(e.Fun); name != "" {
			return name
		}
		// Only inspect args if the outer call is a middleware chain combinator.
		var fnName string
		switch f := e.Fun.(type) {
		case *ast.Ident:
			fnName = f.Name
		case *ast.SelectorExpr:
			fnName = f.Sel.Name
		}
		if reGoMWChainFn.MatchString(fnName) {
			for _, arg := range e.Args {
				if name := exprMiddlewareAuthIdent(arg); name != "" {
					return name
				}
			}
		}
		return ""
	case *ast.FuncLit:
		return ""
	}
	return ""
}

// exprWrapperAuthIdent checks outer wrapper call targets (e.g. `requireAuth(handler)` or `authMW(mux)`)
// without inspecting arbitrary handler-factory constructor arguments (e.g. `newChatHandler(app.AuthDB())`).
func exprWrapperAuthIdent(expr ast.Expr) string {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return ""
	}
	if name := exprMiddlewareAuthIdent(call.Fun); name != "" {
		return name
	}
	var fnName string
	switch f := call.Fun.(type) {
	case *ast.Ident:
		fnName = f.Name
	case *ast.SelectorExpr:
		fnName = f.Sel.Name
	}
	if reGoMWChainFn.MatchString(fnName) {
		for _, arg := range call.Args {
			if name := exprMiddlewareAuthIdent(arg); name != "" {
				return name
			}
		}
	}
	return ""
}

func isAuthIdentName(name string) bool {
	if name == "" || reGoNonAuthMW.MatchString(name) {
		return false
	}
	return reGoAuthIdent.MatchString(name)
}

func blockHasGoAuthCheck(body *ast.BlockStmt) (bool, string) {
	if body == nil {
		return false, ""
	}
	found := ""
	hasAuthStatus := false
	hasRoleOrUser := false

	ast.Inspect(body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			var fnName string
			switch f := x.Fun.(type) {
			case *ast.Ident:
				fnName = f.Name
			case *ast.SelectorExpr:
				fnName = f.Sel.Name
			}
			if isAuthIdentName(fnName) || strings.EqualFold(fnName, "ConstantTimeCompare") || strings.EqualFold(fnName, "writeForbidden") || strings.EqualFold(fnName, "writeUnauthorized") {
				found = fnName
				return false
			}
		case *ast.Ident:
			low := strings.ToLower(x.Name)
			if x.Name == "StatusUnauthorized" || x.Name == "StatusForbidden" || strings.Contains(low, "errunauthorized") || strings.Contains(low, "errforbidden") {
				hasAuthStatus = true
			}
			if low == "role" || low == "principal" || low == "userid" || low == "currentuser" || low == "claims" || low == "authorization" || low == "isadmin" || low == "tenantid" {
				hasRoleOrUser = true
			}
		case *ast.BasicLit:
			if x.Kind == token.INT && (x.Value == "401" || x.Value == "403") {
				hasAuthStatus = true
			}
			if x.Kind == token.STRING {
				low := strings.ToLower(x.Value)
				if strings.Contains(low, "unauthorized") || strings.Contains(low, "forbidden") {
					hasAuthStatus = true
				}
				if low == `"role"` || low == `"user_id"` || low == `"userid"` || low == `"user"` || low == `"x-api-key"` || low == `"authorization"` {
					hasRoleOrUser = true
				}
			}
		}
		return true
	})
	if found != "" {
		return true, found
	}
	if hasAuthStatus && hasRoleOrUser {
		return true, "inline-role-check"
	}
	return false, ""
}

func findSpecificInlineAuthzHelper(body *ast.BlockStmt) string {
	if body == nil {
		return ""
	}
	found := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var fnName string
		switch f := call.Fun.(type) {
		case *ast.Ident:
			fnName = f.Name
		case *ast.SelectorExpr:
			fnName = f.Sel.Name
		}
		if fnName != "" && !reGoNonAuthMW.MatchString(fnName) && reGoInlineAuthzHelper.MatchString(fnName) {
			found = fnName
			return false
		}
		return true
	})
	return found
}

func blockIsPublicHTMLOnly(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	hasHTML := false
	hasJSON := false
	ast.Inspect(body, func(n ast.Node) bool {
		if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING {
			low := strings.ToLower(bl.Value)
			if strings.Contains(low, "text/html") {
				hasHTML = true
			}
			if strings.Contains(low, "application/json") {
				hasJSON = true
			}
		}
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if sel.Sel.Name == "ServeFile" || sel.Sel.Name == "FileServer" {
				hasHTML = true
			}
			if sel.Sel.Name == "JSON" || sel.Sel.Name == "Encode" || sel.Sel.Name == "Marshal" {
				hasJSON = true
			}
		}
		return true
	})
	return hasHTML && !hasJSON
}

func isGoHTTPHandlerFunc(fd *ast.FuncDecl) bool {
	if fd.Type == nil || fd.Type.Params == nil {
		return false
	}
	paramCount := 0
	for _, field := range fd.Type.Params.List {
		if len(field.Names) == 0 {
			paramCount++
		} else {
			paramCount += len(field.Names)
		}
	}
	resultCount := 0
	singleErrorReturn := false
	if fd.Type.Results != nil {
		for _, field := range fd.Type.Results.List {
			if len(field.Names) == 0 {
				resultCount++
			} else {
				resultCount += len(field.Names)
			}
		}
		if resultCount == 1 && len(fd.Type.Results.List) == 1 && exprTypeString(fd.Type.Results.List[0].Type) == "error" {
			singleErrorReturn = true
		}
	}

	hasGin := false
	hasHertz := false
	hasEchoOrFiber := false
	hasRW := false
	hasReq := false
	hasCtx := false
	for _, field := range fd.Type.Params.List {
		tStr := exprTypeString(field.Type)
		switch {
		case strings.Contains(tStr, "gin.Context"):
			hasGin = true
		case strings.Contains(tStr, "app.RequestContext"):
			hasHertz = true
		case strings.Contains(tStr, "echo.Context"),
			strings.Contains(tStr, "fiber.Ctx"):
			hasEchoOrFiber = true
		case strings.Contains(tStr, "context.Context"):
			hasCtx = true
		case strings.Contains(tStr, "http.ResponseWriter"):
			hasRW = true
		case strings.Contains(tStr, "http.Request"):
			hasReq = true
		}
	}
	if hasGin {
		return paramCount == 1 && resultCount == 0
	}
	if hasHertz {
		return (paramCount == 1 || (paramCount == 2 && hasCtx)) && resultCount == 0
	}
	if hasEchoOrFiber {
		return paramCount == 1 && (resultCount == 0 || singleErrorReturn)
	}
	// Standard net/http.HandlerFunc must have exact params (http.ResponseWriter, *http.Request) and 0 return values,
	// excluding helper functions like `decodeInput(w, r) (string, bool)` or `writeErrorResp(w, r, err) bool`.
	return hasRW && hasReq && paramCount == 2 && resultCount == 0
}

func exprTypeString(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return "*" + exprTypeString(t.X)
	case *ast.SelectorExpr:
		return exprTypeString(t.X) + "." + t.Sel.Name
	case *ast.Ident:
		return t.Name
	default:
		return ""
	}
}

func isPublicGoRoute(route string) bool {
	return reGoPublicRoute.MatchString(strings.TrimSpace(route))
}

// resolveRouterPrefix recursively composes parent group segments down to the target router.
func resolveRouterPrefix(key string, segments, parents map[string]string) string {
	var parts []string
	visited := map[string]bool{}
	cur := key
	for !visited[cur] {
		visited[cur] = true
		if seg := strings.TrimSpace(segments[cur]); seg != "" {
			parts = append(parts, seg)
		}
		parent, ok := parents[cur]
		if !ok {
			break
		}
		cur = parent
	}
	out := ""
	for i := len(parts) - 1; i >= 0; i-- {
		out = joinGoRoute(out, parts[i])
	}
	return out
}

func hasInheritedGlobalAuth(key string, global map[string]bool, parents map[string]string) bool {
	visited := map[string]bool{}
	cur := key
	for !visited[cur] {
		visited[cur] = true
		if global[cur] {
			return true
		}
		parent, ok := parents[cur]
		if !ok {
			break
		}
		cur = parent
	}
	return false
}

func joinGoRoute(prefix, p string) string {
	if prefix == "" {
		return p
	}
	cp := strings.TrimSuffix(prefix, "/")
	if p == "" || p == "/" {
		return cp
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return cp + p
}

func nodeSource(src string, fset *token.FileSet, n ast.Node) string {
	start := fset.Position(n.Pos()).Offset
	end := fset.Position(n.End()).Offset
	if start < 0 || end <= start || end > len(src) {
		return ""
	}
	return src[start:end]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
