package guardaudit

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

var (
	reGoEgressGuardFn   = regexp.MustCompile(`(?i)(?:egress|ssrf|safe.*(?:http|client|dial)|guard.*(?:client|http|dial)|validate.*(?:url|endpoint|host|target|egress|webhook)|check.*ssrf|block.*(?:private|metadata|ip)|is.*(?:blocked|private|safe|public).*(?:ip|host|url|endpoint)|withexternalonly)`)
	reGoPrivateIPStrict = regexp.MustCompile(`(?i)(?:IsPrivate|IsLinkLocalUnicast|IsLinkLocalMulticast|IsUnspecified|IsPublicIP|IsGlobalUnicast|169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|isBlockedMetadata|isPrivateIP|blockedCIDR|privateCIDR|WithExternalOnly|ValidateExternalURL)`)
	reGoProbeOrFetchFn  = regexp.MustCompile(`(?i)(?:probe|discover|model|provider|webhook|mcp|upstream|proxy|scrape|crawl|download|remote|workflow|tool|agent|fetchurl|fetchpage|forward|connect|analyze|review|eval)`)
	reGoStaticHostURL   = regexp.MustCompile(`(?i)^https?://(?:127\.0\.0\.1|localhost|\[::1\]|[a-z0-9.-]+\.[a-z]{2,})(?::\d+)?(?:/|$)`)
	reGoHTTPSenderName  = regexp.MustCompile(`(?i)(?:do|send|fetch|post|get|probe|call|eval|evaluate|request|query|submit|invoke|forward)`)
	reGoVendorSDKPath   = regexp.MustCompile(`(?i)/(?:providers?|sdk|llm|openai|anthropic|gemini|bedrock|azure|vertex|ollama|qwen|deepseek|hunyuan)/`)
	reGoSDKCtorOrMethod = regexp.MustCompile(`^(?:New[A-Z][A-Za-z0-9_]*(?:Client|Provider|Model|SDK|Adapter)|createChatCompletion|CreateChatCompletion|GenerateContent|Embed|Embedding|InvokeModel|Stream)$`)
	reGoUserURLCue      = regexp.MustCompile(`(?i)(?:req\.|body\.|payload\.|input\.|params\.|webhook|probe|health|fetch|crawl|scrape|download|callback|target_?url|user_?url|mcp_?url|remote_?url)`)
	reGoStartupOIDCCue  = regexp.MustCompile(`(?i)(?:well-known/openid-configuration|well-known/jwks\.json|oidc\.NewProvider|fetchJWKS|loadJWKS|discoverOIDC|initOIDC)`)
	reGoReqInputOnlyCue = regexp.MustCompile(`(?i)(?:req\.|body\.|payload\.|input\.|params\.|target_?url|user_?url|mcp_?url|remote_?url)`)
)

type goGuardOracle struct {
	name            string
	file            string
	pkgDir          string
	isDialerPinning bool
}

type parsedGoEgressFile struct {
	asset          model.Asset
	fset           *token.FileSet
	file           *ast.File
	pkgDir         string
	importsNetHTTP bool
	importsWebFW   bool
	pkgStaticStrs  map[string]bool
	staticURLFns   map[string]bool
}

// checkGoEgressClientAsymmetry detects TRICUT-ASYM-012 using Go's stdlib go/ast parser:
// When a Go repository defines a custom SSRF / private-IP egress guard (`net.Dialer.Control`,
// `DialContext` IP checks, `CheckRedirect`, or `new*EgressClient` / `newSSRFProtectedClient`),
// sibling Go functions invoking `http.DefaultClient`, `http.Get`/`http.Post`, or an unguarded
// `&http.Client{}` (missing custom dialer Transport & CheckRedirect) with a dynamic URL bypass it.
func checkGoEgressClientAsymmetry(group []model.Asset) []model.Finding {
	var files []parsedGoEgressFile
	for _, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, a.Path, a.Content, 0)
		if err != nil {
			continue
		}
		impHTTP := false
		impNet := false
		impWebFW := false
		for _, spec := range f.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			if p == "net/http" {
				impHTTP = true
			}
			if p == "net" || p == "net/netip" {
				impNet = true
			}
			if strings.HasPrefix(p, "github.com/gin-gonic/gin") ||
				strings.HasPrefix(p, "github.com/cloudwego/hertz") ||
				strings.HasPrefix(p, "github.com/labstack/echo") ||
				strings.HasPrefix(p, "github.com/gofiber/fiber") ||
				strings.HasPrefix(p, "github.com/go-chi/chi") {
				impWebFW = true
			}
		}
		if !impHTTP && !impNet {
			continue
		}
		files = append(files, parsedGoEgressFile{
			asset:          a,
			fset:           fset,
			file:           f,
			pkgDir:         filepath.Clean(filepath.Dir(a.Path)),
			importsNetHTTP: impHTTP,
			importsWebFW:   impWebFW,
			pkgStaticStrs:  collectPkgStaticStrings(f),
			staticURLFns:   collectStaticURLFuncs(f),
		})
	}
	if len(files) == 0 {
		return nil
	}

	// Merge static strings and static URL getter funcs across files in the same package directory.
	pkgMergedStaticStrs := map[string]map[string]bool{}
	pkgMergedStaticFns := map[string]map[string]bool{}
	for _, pf := range files {
		if pkgMergedStaticStrs[pf.pkgDir] == nil {
			pkgMergedStaticStrs[pf.pkgDir] = map[string]bool{}
		}
		for k, v := range pf.pkgStaticStrs {
			pkgMergedStaticStrs[pf.pkgDir][k] = v
		}
		if pkgMergedStaticFns[pf.pkgDir] == nil {
			pkgMergedStaticFns[pf.pkgDir] = map[string]bool{}
		}
		for k, v := range pf.staticURLFns {
			pkgMergedStaticFns[pf.pkgDir][k] = v
		}
	}

	// Pass 1: Discover repository-defined Go SSRF / safe egress guards via comment-free AST inspection.
	// Require genuine private-IP/metadata blocking semantics (either inline or via a directly called
	// private-IP helper) so generic connection pools or K8s exec DialContext helpers never act as oracles.
	privateIPHelperFns := map[string]bool{}
	for _, pf := range files {
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			if astHasPrivateIPSignal(fd.Body) && !reCloudIPDetectName.MatchString(fd.Name.Name) {
				privateIPHelperFns[strings.ToLower(fd.Name.Name)] = true
			}
		}
	}

	guards := map[string]goGuardOracle{}
	guardPkgDirs := map[string]bool{}
	repoHasDialerPinningGuard := false
	var repGuard goGuardOracle

	registerGuard := func(name, fileBase, pkgDir string, dialerPin bool) {
		key := strings.ToLower(name)
		if existing, exists := guards[key]; exists {
			if dialerPin && !existing.isDialerPinning {
				existing.isDialerPinning = true
				guards[key] = existing
			}
		} else {
			info := goGuardOracle{name: name, file: fileBase, pkgDir: pkgDir, isDialerPinning: dialerPin}
			guards[key] = info
			guardPkgDirs[pkgDir] = true
			if repGuard.name == "" || (dialerPin && !repGuard.isDialerPinning) || strings.Contains(key, "client") {
				repGuard = info
			}
		}
		if dialerPin {
			repoHasDialerPinningGuard = true
		}
	}

	for _, pf := range files {
		fileBase := filepath.Base(pf.asset.Path)
		for _, d := range pf.file.Decls {
			switch decl := d.(type) {
			case *ast.FuncDecl:
				if decl.Body == nil || decl.Name == nil {
					continue
				}
				fnName := decl.Name.Name
				if reCloudIPDetectName.MatchString(fnName) {
					continue
				}
				hasPriv := astHasPrivateIPSignal(decl.Body)
				callsPrivHelper := astCallsAnyFuncName(decl.Body, privateIPHelperFns)
				hasLoop := astHasIdent(decl.Body, "IsLoopback")
				hasDialPin := astHasDialerPinning(decl.Body)
				hasRedirect := astHasFieldOrIdent(decl.Body, "CheckRedirect")
				// Require real private/metadata IP check (inline or directly invoked helper), or
				// explicit SSRF/egress-named dialer pinning with IsLoopback, so generic connection-pool
				// DialContext wrappers are never misclassified as SSRF guards.
				isRealGuard := ((hasPriv || callsPrivHelper) && (hasDialPin || hasRedirect || reGoEgressGuardFn.MatchString(fnName))) ||
					(hasDialPin && hasLoop && reGoEgressGuardFn.MatchString(fnName))
				if !isRealGuard {
					continue
				}
				registerGuard(fnName, fileBase, pf.pkgDir, hasDialPin || hasRedirect)
			case *ast.GenDecl:
				if decl.Tok != token.VAR {
					continue
				}
				for _, spec := range decl.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						val := vs.Values[i]
						hasDialPin := astHasDialerPinning(val)
						hasRedirect := astHasFieldOrIdent(val, "CheckRedirect")
						if (hasDialPin || hasRedirect) && (astHasPrivateIPSignal(val) || astCallsAnyFuncName(val, privateIPHelperFns)) {
							registerGuard(name.Name, fileBase, pf.pkgDir, hasDialPin || hasRedirect)
						}
					}
				}
			}
		}
	}
	if len(guards) == 0 {
		return nil
	}

	// Pass 2: Inspect sibling net/http functions for unguarded outbound HTTP calls.
	var out []model.Finding
	for _, pf := range files {
		if !pf.importsNetHTTP {
			continue
		}
		if strings.EqualFold(filepath.Base(pf.pkgDir), "tui") || isGoNonServerToolPath(pf.asset.Path, pf.importsWebFW) {
			continue
		}
		samePkgAsGuard := guardPkgDirs[pf.pkgDir]
		pkgStatics := pkgMergedStaticStrs[pf.pkgDir]
		pkgStaticFns := pkgMergedStaticFns[pf.pkgDir]
		normGoPath := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(pf.asset.Path, `\`, "/")))
		isVendorSDKPath := reGoVendorSDKPath.MatchString(normGoPath)

		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			fnName := fd.Name.Name
			if _, isGuard := guards[strings.ToLower(fnName)]; isGuard {
				continue
			}
			// Down-weight fixed vendor/LLM SDK provider client wrappers (configured by operator base URL)
			// and startup-only OIDC/JWKS discovery helpers unless they live in the guard package, are HTTP handlers,
			// or reference user-supplied URL/probe fields.
			fnSrc := astExprSnippet(pf.asset.Content, pf.fset, fd)
			if !samePkgAsGuard && !isGoHandlerSignature(fd) {
				if isVendorSDKPath && !reGoUserURLCue.MatchString(fnSrc) {
					continue
				}
				if reGoStartupOIDCCue.MatchString(fnSrc) && !reGoReqInputOnlyCue.MatchString(fnSrc) {
					continue
				}
			}
			if astHasPrivateIPSignal(fd.Body) || astHasDialerPinning(fd.Body) || astHasFieldOrIdent(fd.Body, "CheckRedirect") {
				continue
			}
			if goFuncCallsEffectiveGuard(fd.Body, guards, repoHasDialerPinningGuard) {
				continue
			}

			// Collect local compile-time static string assignments & *http.Request parameter names.
			localStaticStrs := make(map[string]bool, len(pkgStatics)+4)
			for k, v := range pkgStatics {
				localStaticStrs[k] = v
			}
			reqParams := collectHTTPRequestParams(fd)

			type clientEntry struct {
				name string
				pos  token.Pos
			}
			unguardedClients := map[string]token.Pos{}
			reqDynamic := map[string]bool{}
			anyDynamicNewReq := false
			anyStaticNewReq := false

			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for i := 0; i < len(x.Lhs) && i < len(x.Rhs); i++ {
						// Clear unguarded flag if `c.Transport = ...` or `c.CheckRedirect = ...` is configured post-init.
						if sel, ok := x.Lhs[i].(*ast.SelectorExpr); ok {
							if recv, ok := sel.X.(*ast.Ident); ok && (sel.Sel.Name == "Transport" || sel.Sel.Name == "CheckRedirect") {
								if !isDefaultTransportExpr(x.Rhs[i]) {
									delete(unguardedClients, recv.Name)
								}
							}
							continue
						}
						lhsIdent, ok := x.Lhs[i].(*ast.Ident)
						if !ok {
							continue
						}
						if isStaticGoStringExpr(x.Rhs[i], localStaticStrs, pkgStaticFns) {
							localStaticStrs[lhsIdent.Name] = true
						} else {
							delete(localStaticStrs, lhsIdent.Name)
						}
						if isUnguardedHTTPClientLit(x.Rhs[i]) {
							unguardedClients[lhsIdent.Name] = x.Rhs[i].Pos()
						}
						if call, ok := x.Rhs[i].(*ast.CallExpr); ok {
							if urlArg, isNewReq := extractHTTPNewRequestURLArg(call); isNewReq {
								dyn := isDynamicGoURL(urlArg, localStaticStrs, pkgStaticFns)
								reqDynamic[lhsIdent.Name] = dyn
								if dyn {
									anyDynamicNewReq = true
								} else {
									anyStaticNewReq = true
								}
							}
						}
					}
				case *ast.ValueSpec:
					for i, name := range x.Names {
						if i < len(x.Values) {
							if isStaticGoStringExpr(x.Values[i], localStaticStrs, pkgStaticFns) {
								localStaticStrs[name.Name] = true
							}
							if isUnguardedHTTPClientLit(x.Values[i]) {
								unguardedClients[name.Name] = x.Values[i].Pos()
							}
							if call, ok := x.Values[i].(*ast.CallExpr); ok {
								if urlArg, isNewReq := extractHTTPNewRequestURLArg(call); isNewReq {
									dyn := isDynamicGoURL(urlArg, localStaticStrs, pkgStaticFns)
									reqDynamic[name.Name] = dyn
									if dyn {
										anyDynamicNewReq = true
									} else {
										anyStaticNewReq = true
									}
								}
							}
						} else if isHTTPClientTypeExpr(x.Type) {
							// `var c http.Client` (zero-value client uses http.DefaultTransport + default redirects)
							unguardedClients[name.Name] = name.Pos()
						}
					}
				case *ast.CallExpr:
					if urlArg, isNewReq := extractHTTPNewRequestURLArg(x); isNewReq {
						if isDynamicGoURL(urlArg, localStaticStrs, pkgStaticFns) {
							anyDynamicNewReq = true
						} else {
							anyStaticNewReq = true
						}
					}
				}
				return true
			})

			hitPos := token.NoPos
			sinkDesc := ""
			eligibleInlineScope := samePkgAsGuard || isGoHandlerSignature(fd) || reGoProbeOrFetchFn.MatchString(fnName) || reGoProbeOrFetchFn.MatchString(filepath.Base(pf.asset.Path))

			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if hitPos != token.NoPos {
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

				// Case A1: package-level http.Get / http.Post / http.PostForm / http.Head
				if pkgID, ok := sel.X.(*ast.Ident); ok && pkgID.Name == "http" {
					switch sel.Sel.Name {
					case "Get", "Post", "PostForm", "Head":
						if len(call.Args) >= 1 && isDynamicGoURL(call.Args[0], localStaticStrs, pkgStaticFns) {
							hitPos = call.Pos()
							sinkDesc = "http." + sel.Sel.Name + "(...)"
							return false
						}
					}
				}

				// Case A2: http.DefaultClient.Do / Get / Post / PostForm / Head
				if innerSel, ok := sel.X.(*ast.SelectorExpr); ok {
					if pkgID, ok := innerSel.X.(*ast.Ident); ok && pkgID.Name == "http" && innerSel.Sel.Name == "DefaultClient" {
						switch sel.Sel.Name {
						case "Do":
							if len(call.Args) >= 1 && goReqArgIsDynamic(call.Args[0], reqDynamic, reqParams, anyDynamicNewReq, anyStaticNewReq, localStaticStrs, pkgStaticFns) {
								hitPos = call.Pos()
								sinkDesc = "http.DefaultClient.Do(...)"
								return false
							}
						case "Get", "Post", "PostForm", "Head":
							if len(call.Args) >= 1 && isDynamicGoURL(call.Args[0], localStaticStrs, pkgStaticFns) {
								hitPos = call.Pos()
								sinkDesc = "http.DefaultClient." + sel.Sel.Name + "(...)"
								return false
							}
						}
					}
				}

				// Case B1: Inline `(&http.Client{}).Do(...)` / `(&http.Client{}).Get(...)`
				if eligibleInlineScope {
					recvExpr := unwrapParen(sel.X)
					if isUnguardedHTTPClientLit(recvExpr) {
						switch sel.Sel.Name {
						case "Do":
							if len(call.Args) >= 1 && goReqArgIsDynamic(call.Args[0], reqDynamic, reqParams, anyDynamicNewReq, anyStaticNewReq, localStaticStrs, pkgStaticFns) {
								hitPos = call.Pos()
								sinkDesc = "&http.Client{}." + sel.Sel.Name + "(...)"
								return false
							}
						case "Get", "Post", "PostForm", "Head":
							if len(call.Args) >= 1 && isDynamicGoURL(call.Args[0], localStaticStrs, pkgStaticFns) {
								hitPos = call.Pos()
								sinkDesc = "&http.Client{}." + sel.Sel.Name + "(...)"
								return false
							}
						}
					}
				}

				// Case B2: Local `&http.Client{...}` variable without custom Transport/CheckRedirect
				if recvID, ok := sel.X.(*ast.Ident); ok && eligibleInlineScope {
					if _, isUnguarded := unguardedClients[recvID.Name]; isUnguarded {
						switch sel.Sel.Name {
						case "Do":
							if len(call.Args) >= 1 && goReqArgIsDynamic(call.Args[0], reqDynamic, reqParams, anyDynamicNewReq, anyStaticNewReq, localStaticStrs, pkgStaticFns) {
								hitPos = call.Pos()
								sinkDesc = "&http.Client{}." + sel.Sel.Name + "(...)"
								return false
							}
						case "Get", "Post", "PostForm", "Head":
							if len(call.Args) >= 1 && isDynamicGoURL(call.Args[0], localStaticStrs, pkgStaticFns) {
								hitPos = call.Pos()
								sinkDesc = "&http.Client{}." + sel.Sel.Name + "(...)"
								return false
							}
						}
					}
				}

				return true
			})

			// Case B3: Same-package `client := &http.Client{Timeout: ...}` passed into an HTTP-sending helper with a dynamic URL arg.
			if hitPos == token.NoPos && samePkgAsGuard && len(unguardedClients) > 0 {
				ordered := make([]clientEntry, 0, len(unguardedClients))
				for name, pos := range unguardedClients {
					ordered = append(ordered, clientEntry{name: name, pos: pos})
				}
				sort.Slice(ordered, func(i, j int) bool { return ordered[i].pos < ordered[j].pos })
				for _, ce := range ordered {
					if clientPassedToHTTPSender(fd.Body, ce.name, localStaticStrs, pkgStaticFns) {
						hitPos = ce.pos
						sinkDesc = "&http.Client{} (missing Transport/CheckRedirect)"
						break
					}
				}
			}

			if hitPos == token.NoPos {
				continue
			}

			line := pf.fset.Position(hitPos).Line
			if line <= 0 {
				line = 1
			}
			cvss := 7.7
			if repGuard.isDialerPinning && samePkgAsGuard {
				cvss = 8.2
			}
			out = append(out, model.Finding{
				ID:            fmt.Sprintf("TRICUT-ASYM-012:%s:%d", pf.asset.ID, line),
				RuleID:        "TRICUT-ASYM-012",
				Title:         fmt.Sprintf("Go Guard-Asymmetry SSRF: `%s()` Uses Unguarded `%s` Bypassing `%s`", fnName, sinkDesc, repGuard.name),
				TitleZH:       fmt.Sprintf("Go 防线不对称 SSRF：`%s()` 使用未加固 `%s`，绕过同仓 `%s` 守卫", fnName, sinkDesc, repGuard.name),
				Description:   fmt.Sprintf("Sibling Go module `%s` implements an SSRF/egress guard (`%s`), yet `%s()` issues an outbound HTTP request via `%s` with a dynamic URL and default redirect-following without private-IP dialer pinning or redirect validation.", repGuard.file, repGuard.name, fnName, sinkDesc),
				DescriptionZH: fmt.Sprintf("同仓 `%s` 已实现 Go 出站 SSRF/私有网段防护（`%s`），但 `%s()` 直接通过未加固的 `%s` 请求动态 URL 并默认跟随 3xx 重定向，绕过了连接期 IP 校验与重定向拦截。", repGuard.file, repGuard.name, fnName, sinkDesc),
				Severity:      model.SeverityHigh,
				CVSS:          cvss,
				OWASPASI:      []string{"ASI02"},
				CWE:           []string{"CWE-918"},
				Adapter:       pf.asset.Adapter,
				AssetID:       pf.asset.ID,
				FilePath:      pf.asset.Path,
				Line:          line,
				Evidence:      fmt.Sprintf("%s() calls %s bypassing Go egress guard %s (%s)", fnName, sinkDesc, repGuard.name, repGuard.file),
				Remediation:   fmt.Sprintf("Route outbound HTTP requests in `%s()` through `%s` (using a `net.Dialer.Control`/`DialContext` IP-pinning transport and a fail-closed `CheckRedirect` policy).", fnName, repGuard.name),
				RemediationZH: fmt.Sprintf("将 `%s()` 中的出站 HTTP 请求统一切换至 `%s`（具备 `net.Dialer.Control`/`DialContext` 连接期 IP 钉扎与 `CheckRedirect` 校验）。", fnName, repGuard.name),
				FixCost:       1,
			})
			break
		}
	}

	return out
}

func isGoNonServerToolPath(p string, importsWebFW bool) bool {
	norm := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(p, `\`, "/")))
	base := filepath.Base(norm)
	if strings.HasSuffix(base, "_test.go") {
		return true
	}
	for _, seg := range []string{
		"/.github/", "/tools/", "/scripts/", "/hack/", "/bench/", "/benchmarks/",
		"/test/", "/tests/", "/testutil/", "/testutils/", "/testing/",
		"/e2e/", "/integration/", "/fixtures/", "/mock/", "/mocks/", "/examples/",
	} {
		if strings.Contains(norm, seg) {
			return true
		}
	}
	// Standalone CLI entrypoints under cmd/ without web framework imports are operator diagnostics, not HTTP servers.
	if !importsWebFW && strings.Contains(norm, "/cmd/") {
		if strings.Contains(base, "doctor") || strings.Contains(base, "cli") || strings.Contains(base, "diag") || strings.Contains(base, "check") {
			return true
		}
	}
	return false
}

func collectPkgStaticStrings(f *ast.File) map[string]bool {
	out := map[string]bool{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) && isStaticGoStringExpr(vs.Values[i], out, nil) {
					out[name.Name] = true
				}
			}
		}
	}
	return out
}

func collectStaticURLFuncs(f *ast.File) map[string]bool {
	out := map[string]bool{}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Body == nil || fd.Name == nil || len(fd.Body.List) == 0 {
			continue
		}
		allStaticHost := true
		hasReturn := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if !allStaticHost {
				return false
			}
			ret, ok := n.(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return true
			}
			hasReturn = true
			if bl, ok := ret.Results[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
				if v, err := strconv.Unquote(bl.Value); err == nil && reGoStaticHostURL.MatchString(v) {
					return true
				}
			}
			allStaticHost = false
			return false
		})
		if hasReturn && allStaticHost {
			out[fd.Name.Name] = true
		}
	}
	return out
}

func astCallsAnyFuncName(node ast.Node, names map[string]bool) bool {
	if len(names) == 0 {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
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
		if names[strings.ToLower(fnName)] {
			found = true
			return false
		}
		return true
	})
	return found
}

func collectHTTPRequestParams(fd *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	if fd.Type == nil || fd.Type.Params == nil {
		return out
	}
	for _, field := range fd.Type.Params.List {
		if st, ok := field.Type.(*ast.StarExpr); ok {
			if sel, ok := st.X.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "http" && sel.Sel.Name == "Request" {
					for _, n := range field.Names {
						out[n.Name] = true
					}
				}
			}
		}
	}
	return out
}

func astHasPrivateIPSignal(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.Ident:
			if reGoPrivateIPStrict.MatchString(x.Name) {
				found = true
				return false
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING && reGoPrivateIPStrict.MatchString(x.Value) {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func astHasDialerPinning(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if kv, ok := n.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok && (key.Name == "Control" || key.Name == "DialContext" || key.Name == "DialTLSContext") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func astHasIdent(node ast.Node, name string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
			return false
		}
		return true
	})
	return found
}

func astHasFieldOrIdent(node ast.Node, name string) bool {
	return astHasIdent(node, name)
}

func isDefaultTransportExpr(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "DefaultTransport"
}

func isHTTPClientTypeExpr(expr ast.Expr) bool {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "Client"
}

func unwrapParen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isUnguardedHTTPClientLit(expr ast.Expr) bool {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	if !isHTTPClientTypeExpr(cl.Type) {
		return false
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		if key.Name == "CheckRedirect" {
			return false
		}
		if key.Name == "Transport" {
			if isDefaultTransportExpr(kv.Value) {
				continue
			}
			// Inline `&http.Transport{TLSClientConfig: ...}` without DialContext/Dial/Control is still unguarded for SSRF.
			if isInlineTransportWithoutDialer(kv.Value) {
				continue
			}
			return false
		}
	}
	return true
}

func isInlineTransportWithoutDialer(expr ast.Expr) bool {
	if u, ok := expr.(*ast.UnaryExpr); ok && u.Op == token.AND {
		expr = u.X
	}
	cl, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	sel, ok := cl.Type.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "http" || sel.Sel.Name != "Transport" {
		return false
	}
	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok {
				if key.Name == "DialContext" || key.Name == "Dial" || key.Name == "DialTLSContext" || key.Name == "DialTLS" {
					return false
				}
			}
		}
	}
	return true
}

func extractHTTPNewRequestURLArg(call *ast.CallExpr) (ast.Expr, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok || pkg.Name != "http" {
		return nil, false
	}
	switch sel.Sel.Name {
	case "NewRequest":
		if len(call.Args) >= 2 {
			return call.Args[1], true
		}
	case "NewRequestWithContext":
		if len(call.Args) >= 3 {
			return call.Args[2], true
		}
	}
	return nil, false
}

func isStaticGoStringExpr(expr ast.Expr, staticStrs, staticFns map[string]bool) bool {
	switch e := expr.(type) {
	case *ast.BasicLit:
		return e.Kind == token.STRING
	case *ast.Ident:
		return staticStrs[e.Name]
	case *ast.CallExpr:
		var fnName string
		switch f := e.Fun.(type) {
		case *ast.Ident:
			fnName = f.Name
		case *ast.SelectorExpr:
			fnName = f.Sel.Name
		}
		if fnName != "" && staticFns != nil && staticFns[fnName] {
			return true
		}
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			return isStaticGoStringExpr(e.X, staticStrs, staticFns) && isStaticGoStringExpr(e.Y, staticStrs, staticFns)
		}
	}
	return false
}

func isStaticGoHostPrefix(expr ast.Expr, staticStrs, staticFns map[string]bool) bool {
	if bl, ok := expr.(*ast.BasicLit); ok && bl.Kind == token.STRING {
		if v, err := strconv.Unquote(bl.Value); err == nil && reGoStaticHostURL.MatchString(v) {
			return true
		}
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if (sel.Sel.Name == "TrimRight" || sel.Sel.Name == "TrimSuffix") && len(call.Args) >= 1 {
				return isStaticGoHostPrefix(call.Args[0], staticStrs, staticFns)
			}
			if sel.Sel.Name == "JoinPath" && len(call.Args) >= 1 {
				return isStaticGoHostPrefix(call.Args[0], staticStrs, staticFns)
			}
		}
	}
	if isStaticGoStringExpr(expr, staticStrs, staticFns) {
		// Identifiers / static-URL functions resolved in this package pin the scheme+host.
		if _, isLit := expr.(*ast.BasicLit); !isLit {
			return true
		}
	}
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
		return isStaticGoHostPrefix(bin.X, staticStrs, staticFns)
	}
	return false
}

func isDynamicGoURL(expr ast.Expr, staticStrs, staticFns map[string]bool) bool {
	if isStaticGoStringExpr(expr, staticStrs, staticFns) {
		return false
	}
	if isStaticGoHostPrefix(expr, staticStrs, staticFns) {
		return false
	}
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		if e.Op == token.ADD {
			// Hardcoded origin + path prefix (e.g., "https://api.github.com/repos/" + owner) or
			// AST-verified constant baseURL / BaseURL() + "/v1/" + id pins the host statically.
			if isStaticGoHostPrefix(e.X, staticStrs, staticFns) {
				return false
			}
			return isDynamicGoURL(e.X, staticStrs, staticFns) || isDynamicGoURL(e.Y, staticStrs, staticFns)
		}
	case *ast.CallExpr:
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Sprintf" && len(e.Args) >= 1 {
			if bl, ok := e.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
				if v, err := strconv.Unquote(bl.Value); err == nil {
					if reGoStaticHostURL.MatchString(v) || strings.HasPrefix(strings.ToLower(v), "http://127.0.0.1:") || strings.HasPrefix(strings.ToLower(v), "http://localhost:") {
						return false
					}
					if strings.HasPrefix(v, "%s/") && len(e.Args) >= 2 && isStaticGoHostPrefix(e.Args[1], staticStrs, staticFns) {
						return false
					}
				}
			}
		}
	}
	return true
}

func goReqArgIsDynamic(arg ast.Expr, reqDynamic, reqParams map[string]bool, anyDynamicNewReq, anyStaticNewReq bool, staticStrs, staticFns map[string]bool) bool {
	if id, ok := arg.(*ast.Ident); ok {
		if dyn, known := reqDynamic[id.Name]; known {
			return dyn
		}
		if reqParams[id.Name] {
			return true
		}
		if anyDynamicNewReq {
			return true
		}
		if anyStaticNewReq {
			return false
		}
		return false
	}
	if call, ok := arg.(*ast.CallExpr); ok {
		if urlArg, okReq := extractHTTPNewRequestURLArg(call); okReq {
			return isDynamicGoURL(urlArg, staticStrs, staticFns)
		}
	}
	return anyDynamicNewReq
}

func clientPassedToHTTPSender(body *ast.BlockStmt, clientVar string, staticStrs, staticFns map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var callee string
		switch f := call.Fun.(type) {
		case *ast.Ident:
			callee = f.Name
		case *ast.SelectorExpr:
			callee = f.Sel.Name
		}
		if !reGoHTTPSenderName.MatchString(callee) {
			return true
		}
		hasClient := false
		hasDynamicOtherArg := false
		for _, arg := range call.Args {
			if id, ok := arg.(*ast.Ident); ok && id.Name == clientVar {
				hasClient = true
				continue
			}
			if !isStaticGoStringExpr(arg, staticStrs, staticFns) {
				hasDynamicOtherArg = true
			}
		}
		if hasClient && hasDynamicOtherArg {
			found = true
			return false
		}
		return true
	})
	return found
}

func goFuncCallsEffectiveGuard(body *ast.BlockStmt, guards map[string]goGuardOracle, repoHasDialerPinning bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var name string
		switch f := call.Fun.(type) {
		case *ast.Ident:
			name = f.Name
		case *ast.SelectorExpr:
			name = f.Sel.Name
		}
		low := strings.ToLower(name)
		if g, ok := guards[low]; ok {
			if !repoHasDialerPinning || g.isDialerPinning {
				found = true
				return false
			}
		}
		if !repoHasDialerPinning && reGoEgressGuardFn.MatchString(name) {
			found = true
			return false
		}
		return true
	})
	return found
}

// isGoHandlerSignature strictly matches concrete Go web framework handler signatures
// (never matching generic `context.Context`).
func isGoHandlerSignature(fd *ast.FuncDecl) bool {
	if fd.Type == nil || fd.Type.Params == nil {
		return false
	}
	hasRW := false
	hasReq := false
	for _, field := range fd.Type.Params.List {
		switch t := field.Type.(type) {
		case *ast.StarExpr:
			if sel, ok := t.X.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok {
					switch {
					case pkg.Name == "gin" && sel.Sel.Name == "Context":
						return true
					case pkg.Name == "app" && sel.Sel.Name == "RequestContext":
						return true
					case pkg.Name == "fiber" && sel.Sel.Name == "Ctx":
						return true
					case pkg.Name == "http" && sel.Sel.Name == "Request":
						hasReq = true
					}
				}
			}
		case *ast.SelectorExpr:
			if pkg, ok := t.X.(*ast.Ident); ok {
				if pkg.Name == "echo" && t.Sel.Name == "Context" {
					return true
				}
				if pkg.Name == "http" && t.Sel.Name == "ResponseWriter" {
					hasRW = true
				}
			}
		}
	}
	return hasRW && hasReq
}
