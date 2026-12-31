package guardaudit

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
	"github.com/S3096/tricut/internal/sourcemask"
)

var (
	reOAuth2CredFnCue  = regexp.MustCompile(`(?i)(?:upload|import|connect|configure|parse|cred|connector|provider|datasource|source|sync|auth|oauth|token|gcp|google|serviceaccount|bigquery|gcs|vertex)`)
	reTokenURLValidate = regexp.MustCompile(`(?i)(?:TokenURL|token_uri|oauth2\.googleapis\.com|accounts\.google\.com|allowedToken|validateTokenURL|checkTokenURL|isAllowedTokenHost)`)
	reSensitiveAuthHdr = regexp.MustCompile(`(?i)^(?:authorization|proxy-authorization|x-api-key|api-key|x-auth-token|cookie|x-goog-api-key|anthropic-api-key)$`)
	reRTOriginGuardCue = regexp.MustCompile(`(?i)(?:\b[A-Za-z_][A-Za-z0-9_]*\.URL\.(?:Host|Hostname|Scheme)\b|allowedHost|expectedHost|baseHost|sameOrigin|isAllowedOrigin)`)
)

// checkGoOAuth2AndRoundTripperAsymmetry detects TRICUT-ASYM-014 via Go's stdlib go/ast parser:
//   - 14A: Go OAuth2 service-account untrusted `token_uri` SSRF (`JWTConfigFromJSON` /
//     `CredentialsFromJSON` called on dynamic caller JSON without allowlisting `conf.TokenURL`
//     or injecting an SSRF-pinned `oauth2.HTTPClient` transport into `ctx`).
//   - 14B: Custom Go `http.RoundTripper` (`RoundTrip(*http.Request)`) injecting `Authorization`
//     or secret API-key headers on every hop without verifying `req.URL.Host`/`Scheme` and paired
//     with an `*http.Client` lacking `CheckRedirect` (defeating net/http's cross-origin header strip).
func checkGoOAuth2AndRoundTripperAsymmetry(group []model.Asset) []model.Finding {
	type parsedGo struct {
		asset         model.Asset
		fset          *token.FileSet
		file          *ast.File
		pkgDir        string
		importsOAuth  bool
		importsHTTP   bool
		importsWebFW  bool
		hasCheckRedir bool
	}

	var files []parsedGo
	repoHasSSRFGuard := false
	pkgHasCheckRedir := map[string]bool{}

	for _, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, a.Path, a.Content, 0)
		if err != nil {
			continue
		}
		impOAuth := false
		impHTTP := false
		impWebFW := false
		for _, spec := range f.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			if strings.Contains(p, "golang.org/x/oauth2") {
				impOAuth = true
			}
			if p == "net/http" {
				impHTTP = true
			}
			if strings.HasPrefix(p, "github.com/gin-gonic/gin") ||
				strings.HasPrefix(p, "github.com/cloudwego/hertz") ||
				strings.HasPrefix(p, "github.com/labstack/echo") ||
				strings.HasPrefix(p, "github.com/gofiber/fiber") ||
				strings.HasPrefix(p, "github.com/go-chi/chi") {
				impWebFW = true
			}
		}
		if isGoNonServerToolPath(a.Path, impWebFW) {
			continue
		}
		pkgDir := filepath.Clean(filepath.Dir(a.Path))
		hasCR := astHasFieldOrIdent(f, "CheckRedirect") || astHasFieldOrIdent(f, "ErrUseLastResponse")
		if hasCR {
			pkgHasCheckRedir[pkgDir] = true
		}
		if astHasPrivateIPSignal(f) && (astHasDialerPinning(f) || hasCR) {
			repoHasSSRFGuard = true
		}
		files = append(files, parsedGo{
			asset:         a,
			fset:          fset,
			file:          f,
			pkgDir:        pkgDir,
			importsOAuth:  impOAuth,
			importsHTTP:   impHTTP,
			importsWebFW:  impWebFW,
			hasCheckRedir: hasCR,
		})
	}
	if len(files) == 0 {
		return nil
	}

	var out []model.Finding

	for _, pf := range files {
		for _, d := range pf.file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Name == nil {
				continue
			}
			fnSrc := sourcemask.MaskComments(astExprSnippet(pf.asset.Content, pf.fset, fd), ".go")

			// --- 14A: Go OAuth2 service-account untrusted token_uri SSRF ---
			if pf.importsOAuth {
				var hitPos token.Pos
				hitCall := ""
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
					switch sel.Sel.Name {
					case "JWTConfigFromJSON":
						if isStaticBytesArg(call.Args[0]) {
							return true
						}
						hitPos = call.Pos()
						hitCall = sel.Sel.Name + "(...)"
						return false
					case "CredentialsFromJSON", "CredentialsFromJSONWithType", "CredentialsFromJSONWithParams":
						// CredentialsFromJSON*(ctx, jsonData, ...) takes JSON bytes at Args[1].
						if len(call.Args) >= 2 && isStaticBytesArg(call.Args[1]) {
							return true
						}
						hitPos = call.Pos()
						hitCall = sel.Sel.Name + "(...)"
						return false
					}
					return true
				})
				if hitPos != token.NoPos {
					validatesTokenURL := reTokenURLValidate.MatchString(fnSrc) || astHasPrivateIPSignal(fd.Body)
					bindsSafeOAuthHTTP := strings.Contains(fnSrc, "oauth2.HTTPClient")
					eligible := repoHasSSRFGuard || isGoHandlerSignature(fd) || reOAuth2CredFnCue.MatchString(fd.Name.Name) || reOAuth2CredFnCue.MatchString(pf.asset.Path)
					if eligible && !validatesTokenURL && !bindsSafeOAuthHTTP {
						line := pf.fset.Position(hitPos).Line
						if line <= 0 {
							line = 1
						}
						out = append(out, model.Finding{
							ID:            fmt.Sprintf("TRICUT-ASYM-014:%s:%d", pf.asset.ID, line),
							RuleID:        "TRICUT-ASYM-014",
							Title:         fmt.Sprintf("Go OAuth2 Service-Account Untrusted `token_uri` SSRF in `%s()` (`%s`)", fd.Name.Name, hitCall),
							TitleZH:       fmt.Sprintf("Go OAuth2 服务账号未校验 `token_uri` 导致 SSRF（`%s()` 调用 `%s`）", fd.Name.Name, hitCall),
							Description:   fmt.Sprintf("`%s()` parses caller-supplied service-account JSON via `%s` without allowlisting `conf.TokenURL` (e.g., `https://oauth2.googleapis.com/token`) and without binding an SSRF-pinned `oauth2.HTTPClient` in `ctx`. An attacker can set `\"token_uri\": \"http://169.254.169.254/...\"` or an internal host to bypass sibling egress guards.", fd.Name.Name, hitCall),
							DescriptionZH: fmt.Sprintf("`%s()` 通过 `%s` 解析外部传入的服务账号 JSON，但既未对 `conf.TokenURL` 做受信域名白名单校验，也未向 `ctx` 注入带 SSRF 隔离的 `oauth2.HTTPClient`，攻击者只需构造恶意 `token_uri` 即可穿透内网与云元数据防线。", fd.Name.Name, hitCall),
							Severity:      model.SeverityHigh,
							CVSS:          8.8,
							OWASPASI:      []string{"ASI02", "ASI03"},
							CWE:           []string{"CWE-918"},
							Adapter:       pf.asset.Adapter,
							AssetID:       pf.asset.ID,
							FilePath:      pf.asset.Path,
							Line:          line,
							Evidence:      fmt.Sprintf("%s() calls %s without TokenURL allowlist or oauth2.HTTPClient SSRF transport", fd.Name.Name, hitCall),
							Remediation:   "Validate `conf.TokenURL` strictly against `https://oauth2.googleapis.com/token` (or an explicit HTTPS allowlist) and bind `context.WithValue(ctx, oauth2.HTTPClient, safeClient)` using a dialer-pinned SSRF transport.",
							RemediationZH: "严格白名单校验 `conf.TokenURL`（仅允许 `https://oauth2.googleapis.com/token` 等官方 HTTPS 端点），并通过 `context.WithValue(ctx, oauth2.HTTPClient, safeClient)` 注入连接期 IP 钉扎客户端。",
							FixCost:       1,
						})
					}
				}
			}

			// --- 14B: Custom http.RoundTripper cross-origin redirect credential re-injection ---
			if pf.importsHTTP && fd.Recv != nil && fd.Name.Name == "RoundTrip" && isRoundTripperSignature(fd) {
				if reRTOriginGuardCue.MatchString(fnSrc) || pkgHasCheckRedir[pf.pkgDir] {
					continue
				}
				credPos, hdrName := findRoundTripCredentialInjection(fd.Body)
				if credPos == token.NoPos {
					continue
				}
				line := pf.fset.Position(credPos).Line
				if line <= 0 {
					line = 1
				}
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-ASYM-014:%s:%d", pf.asset.ID, line),
					RuleID:        "TRICUT-ASYM-014",
					Title:         fmt.Sprintf("Go `http.RoundTripper` Re-Injects `%s` on Every Hop Without Origin Check or `CheckRedirect`", hdrName),
					TitleZH:       fmt.Sprintf("Go 自定义 `http.RoundTripper` 无源校验注入 `%s`，3xx 跨域重定向将泄露凭据", hdrName),
					Description:   fmt.Sprintf("Custom `RoundTrip(*http.Request)` injects `%s` unconditionally on every outgoing request without checking `req.URL.Host`/`Scheme`, and the package configures no `CheckRedirect` policy. Because `net/http.Client` invokes `RoundTrip` after following 3xx redirects, this defeats Go's built-in cross-origin `Authorization` stripping and leaks credentials to attacker-controlled redirect targets.", hdrName),
					DescriptionZH: fmt.Sprintf("自定义 `RoundTrip(*http.Request)` 在未校验 `req.URL.Host`/`Scheme` 的情况下为每次请求写入 `%s`，且同包未配置 `CheckRedirect`。由于 `net/http.Client` 在跟随 3xx 重定向后会再次调用 `RoundTrip`，此写法会绕过 Go 原生跨域凭据剥离保护并将密钥泄露给重定向目标。", hdrName),
					Severity:      model.SeverityHigh,
					CVSS:          7.5,
					OWASPASI:      []string{"ASI02", "ASI03"},
					CWE:           []string{"CWE-522", "CWE-601"},
					Adapter:       pf.asset.Adapter,
					AssetID:       pf.asset.ID,
					FilePath:      pf.asset.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("RoundTrip() injects %s header without req.URL.Host/Scheme pinning or package CheckRedirect", hdrName),
					Remediation:   "Pin `req.URL.Scheme == \"https\"` and `req.URL.Host == expectedHost` inside `RoundTrip` before attaching credentials, and configure an explicit `CheckRedirect` handler on the `*http.Client` rejecting cross-origin or downgrade redirects.",
					RemediationZH: "在 `RoundTrip` 写入凭据前强制校验 `req.URL.Scheme == \"https\"` 且 `req.URL.Host == expectedHost`，并为 `*http.Client` 配置严格的 `CheckRedirect` 阻止跨域或协议降级重定向。",
					FixCost:       1,
				})
			}
		}
	}

	return out
}

func isStaticBytesArg(expr ast.Expr) bool {
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if bl, ok := call.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
			return true
		}
	}
	if bl, ok := expr.(*ast.BasicLit); ok && bl.Kind == token.STRING {
		return true
	}
	return false
}

func isRoundTripperSignature(fd *ast.FuncDecl) bool {
	if fd.Type == nil || fd.Type.Params == nil || len(fd.Type.Params.List) != 1 {
		return false
	}
	st, ok := fd.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := st.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "Request"
}

func findRoundTripCredentialInjection(body *ast.BlockStmt) (token.Pos, string) {
	var hitPos token.Pos
	hdrName := ""
	ast.Inspect(body, func(n ast.Node) bool {
		if hitPos != token.NoPos {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "SetBasicAuth" {
				hitPos = node.Pos()
				hdrName = "Basic Authorization"
				return false
			}
			if (sel.Sel.Name == "Set" || sel.Sel.Name == "Add") && len(node.Args) >= 2 {
				if bl, ok := node.Args[0].(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if k, err := strconv.Unquote(bl.Value); err == nil && reSensitiveAuthHdr.MatchString(strings.TrimSpace(k)) {
						hitPos = node.Pos()
						hdrName = strings.TrimSpace(k)
						return false
					}
				}
			}
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				idxExpr, ok := lhs.(*ast.IndexExpr)
				if !ok {
					continue
				}
				sel, ok := idxExpr.X.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Header" {
					continue
				}
				if bl, ok := idxExpr.Index.(*ast.BasicLit); ok && bl.Kind == token.STRING {
					if k, err := strconv.Unquote(bl.Value); err == nil && reSensitiveAuthHdr.MatchString(strings.TrimSpace(k)) {
						hitPos = node.Pos()
						hdrName = strings.TrimSpace(k)
						return false
					}
				}
			}
		}
		return true
	})
	return hitPos, hdrName
}
