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
	reGoCORSFlagExpr = regexp.MustCompile(`(?i)cors`)
	reGoWSNonCookie  = regexp.MustCompile(`(?i)(?:Authorization|Bearer|X-API-Key|api_?key|ws_?ticket|verifyToken|validateToken|requireAuth|ConstantTimeCompare)`)
)

// checkGoCORSFallbackAndWSAsymmetry implements TRICUT-TRANS-006 using Go's stdlib go/ast parser:
//   - 6A: Default `if cfg.CORS { ... } else { e.Use(middleware.CORS()) }` wildcard CORS fallback
//     that inadvertently enables Echo/Gin default wildcard `*` CORS whenever CORS is disabled.
//   - 6B: Intra-repo Go WebSocket `CheckOrigin: func(*http.Request) bool { return true }` asymmetry
//     when another WebSocket upgrader in the same repo enforces same-origin / Host validation.
func checkGoCORSFallbackAndWSAsymmetry(group []model.Asset) []model.Finding {
	type parsedGo struct {
		asset       model.Asset
		fset        *token.FileSet
		file        *ast.File
		importsWS   bool
		importsWeb  bool
		importsHTTP bool
	}

	var files []parsedGo
	for _, a := range group {
		if !strings.EqualFold(filepath.Ext(a.Path), ".go") {
			continue
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, a.Path, a.Content, 0)
		if err != nil {
			continue
		}
		impWS := false
		impWeb := false
		impHTTP := false
		for _, spec := range f.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				continue
			}
			if p == "net/http" {
				impHTTP = true
			}
			if strings.Contains(p, "gorilla/websocket") || strings.Contains(p, "coder/websocket") || strings.Contains(p, "nhooyr.io/websocket") {
				impWS = true
			}
			if strings.HasPrefix(p, "github.com/labstack/echo") ||
				strings.HasPrefix(p, "github.com/gin-gonic/gin") ||
				strings.HasPrefix(p, "github.com/gofiber/fiber") ||
				strings.HasPrefix(p, "github.com/gin-contrib/cors") {
				impWeb = true
			}
		}
		if !impWS && !impWeb && !impHTTP {
			continue
		}
		files = append(files, parsedGo{
			asset:       a,
			fset:        fset,
			file:        f,
			importsWS:   impWS,
			importsWeb:  impWeb,
			importsHTTP: impHTTP,
		})
	}
	if len(files) == 0 {
		return nil
	}

	var out []model.Finding

	// 6A: Detect `if <cond mentioning CORS> { ... } else { e.Use(middleware.CORS()) / r.Use(cors.Default()) }`
	for _, pf := range files {
		if !pf.importsWeb {
			continue
		}
		ast.Inspect(pf.file, func(n ast.Node) bool {
			ifStmt, ok := n.(*ast.IfStmt)
			if !ok || ifStmt.Else == nil {
				return true
			}
			// Only inspect unconditional `else { ... }` blocks — never `else if <cond> { ... }`.
			elseBlock, isBlock := ifStmt.Else.(*ast.BlockStmt)
			if !isBlock {
				return true
			}
			condSrc := astExprSnippet(pf.asset.Content, pf.fset, ifStmt.Cond)
			condTrim := strings.TrimSpace(condSrc)
			if !reGoCORSFlagExpr.MatchString(condSrc) || strings.HasPrefix(condTrim, "!") || strings.Contains(condTrim, "== false") {
				return true
			}
			if hitPos, hitDesc := findDefaultWildcardCORSUse(elseBlock); hitPos != token.NoPos {
				line := pf.fset.Position(hitPos).Line
				if line <= 0 {
					line = 1
				}
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-TRANS-006:%s:%d", pf.asset.ID, line),
					RuleID:        "TRICUT-TRANS-006",
					Title:         fmt.Sprintf("Go CORS Fallback Logic Inadvertently Enables Global Wildcard CORS (`else { %s }`)", hitDesc),
					TitleZH:       fmt.Sprintf("Go CORS 配置回退分支反向开启全局通配符 CORS（`else { %s }`）", hitDesc),
					Description:   fmt.Sprintf("When CORS configuration (`%s`) is disabled (the default), the `else` branch registers `%s` — enabling framework default `Access-Control-Allow-Origin: *` globally across all endpoints and exposing localhost or authenticated APIs to arbitrary cross-origin browser pages.", strings.TrimSpace(condSrc), hitDesc),
					DescriptionZH: fmt.Sprintf("当 CORS 开关（`%s`）保持默认关闭状态时，`else` 分支反而全局注册了 `%s`，使框架默认放行 `Access-Control-Allow-Origin: *`，任意外部网页均可跨域读取本地或服务接口数据。", strings.TrimSpace(condSrc), hitDesc),
					Severity:      model.SeverityHigh,
					CVSS:          8.1,
					OWASPASI:      []string{"ASI07"},
					CWE:           []string{"CWE-942", "CWE-346"},
					Adapter:       pf.asset.Adapter,
					AssetID:       pf.asset.ID,
					FilePath:      pf.asset.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("if %s { ... } else { %s } enables wildcard CORS by default", strings.TrimSpace(condSrc), hitDesc),
					Remediation:   "Remove the `else` branch wildcard CORS fallback so cross-origin access remains disabled by default unless an explicit trusted origin allowlist is configured.",
					RemediationZH: "删除 `else` 分支中的默认通配符 CORS 注册，确保未显式配置可信来源白名单时默认禁用跨域放行。",
					FixCost:       1,
				})
				return false
			}
			return true
		})
	}

	// 6B: Intra-repo Go WebSocket CheckOrigin guard asymmetry
	guardedWSFile := ""
	for _, pf := range files {
		if !pf.importsWS {
			continue
		}
		ast.Inspect(pf.file, func(n ast.Node) bool {
			if guardedWSFile != "" {
				return false
			}
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || key.Name != "CheckOrigin" {
				return true
			}
			if !isAlwaysTrueFuncLit(kv.Value) && isSubstantiveOriginCheck(kv.Value) {
				guardedWSFile = filepath.Base(pf.asset.Path)
				return false
			}
			return true
		})
	}

	if guardedWSFile != "" {
		for _, pf := range files {
			if !pf.importsWS {
				continue
			}
			maskedGo := sourcemask.MaskComments(pf.asset.Content, ".go")
			if reGoWSNonCookie.MatchString(maskedGo) {
				// Still check per-file: only exempt if bearer/ticket auth is enforced directly in this WS file.
				continue
			}
			ast.Inspect(pf.file, func(n ast.Node) bool {
				kv, ok := n.(*ast.KeyValueExpr)
				if !ok {
					return true
				}
				key, ok := kv.Key.(*ast.Ident)
				if !ok || key.Name != "CheckOrigin" {
					return true
				}
				if !isAlwaysTrueFuncLit(kv.Value) {
					return true
				}
				line := pf.fset.Position(kv.Pos()).Line
				if line <= 0 {
					line = 1
				}
				out = append(out, model.Finding{
					ID:            fmt.Sprintf("TRICUT-TRANS-006:%s:%d", pf.asset.ID, line),
					RuleID:        "TRICUT-TRANS-006",
					Title:         fmt.Sprintf("Go WebSocket `CheckOrigin: return true` CSWSH Bypass (Asymmetric vs `%s`)", guardedWSFile),
					TitleZH:       fmt.Sprintf("Go WebSocket `CheckOrigin` 无条件放行（与同仓 `%s` 校验不对称，存在 CSWSH 风险）", guardedWSFile),
					Description:   fmt.Sprintf("Sibling Go WebSocket handler `%s` explicitly enforces `CheckOrigin` host/origin validation, yet this `websocket.Upgrader` sets `CheckOrigin: func(*http.Request) bool { return true }` without non-cookie bearer authentication, allowing arbitrary websites to hijack authenticated or localhost WebSocket sessions (CSWSH).", guardedWSFile),
					DescriptionZH: fmt.Sprintf("同仓 WebSocket 处理器 `%s` 已显式实施 `CheckOrigin` 同源/Host 校验，但当前 `websocket.Upgrader` 无条件返回 `true` 且未强制非 Cookie 令牌鉴权，任意恶意网页可发起跨站 WebSocket 劫持（CSWSH）。", guardedWSFile),
					Severity:      model.SeverityHigh,
					CVSS:          8.1,
					OWASPASI:      []string{"ASI07"},
					CWE:           []string{"CWE-346", "CWE-942"},
					Adapter:       pf.asset.Adapter,
					AssetID:       pf.asset.ID,
					FilePath:      pf.asset.Path,
					Line:          line,
					Evidence:      fmt.Sprintf("CheckOrigin unconditionally returns true bypassing origin guard enforced in %s", guardedWSFile),
					Remediation:   fmt.Sprintf("Reuse the same-origin / allowlisted `CheckOrigin` validator from `%s` across every `websocket.Upgrader` in the repository.", guardedWSFile),
					RemediationZH: fmt.Sprintf("在仓库所有 `websocket.Upgrader` 中统一复用 `%s` 的同源/白名单 `CheckOrigin` 校验逻辑。", guardedWSFile),
					FixCost:       1,
				})
				return false
			})
		}
	}

	return out
}

func findDefaultWildcardCORSUse(elseNode ast.Stmt) (token.Pos, string) {
	var hitPos token.Pos
	hitDesc := ""
	ast.Inspect(elseNode, func(n ast.Node) bool {
		if hitPos != token.NoPos {
			return false
		}
		// Do not descend into nested conditional `if` statements inside the else block.
		if _, isNestedIf := n.(*ast.IfStmt); isNestedIf {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Use" {
			return true
		}
		for _, arg := range call.Args {
			innerCall, ok := arg.(*ast.CallExpr)
			if !ok {
				continue
			}
			innerSel, ok := innerCall.Fun.(*ast.SelectorExpr)
			if !ok {
				continue
			}
			pkgIdent, ok := innerSel.X.(*ast.Ident)
			if !ok {
				continue
			}
			// Echo: middleware.CORS() (0 args = AllowOrigins: ["*"])
			// Gin: cors.Default() (0 args = AllowAllOrigins: true)
			// Fiber: cors.New() (0 args = AllowOrigins: "*")
			if (strings.EqualFold(pkgIdent.Name, "middleware") && innerSel.Sel.Name == "CORS" && len(innerCall.Args) == 0) ||
				(strings.EqualFold(pkgIdent.Name, "cors") && (innerSel.Sel.Name == "Default" || innerSel.Sel.Name == "New") && len(innerCall.Args) == 0) {
				hitPos = call.Pos()
				hitDesc = fmt.Sprintf("%s.%s()", pkgIdent.Name, innerSel.Sel.Name)
				return false
			}
		}
		return true
	})
	return hitPos, hitDesc
}

func isAlwaysTrueFuncLit(expr ast.Expr) bool {
	fl, ok := expr.(*ast.FuncLit)
	if !ok || fl.Body == nil || len(fl.Body.List) != 1 {
		return false
	}
	ret, ok := fl.Body.List[0].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return false
	}
	id, ok := ret.Results[0].(*ast.Ident)
	return ok && id.Name == "true"
}

func isSubstantiveOriginCheck(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.Ident:
		return strings.Contains(strings.ToLower(e.Name), "origin")
	case *ast.SelectorExpr:
		return strings.Contains(strings.ToLower(e.Sel.Name), "origin")
	case *ast.FuncLit:
		if e.Body == nil {
			return false
		}
		found := false
		ast.Inspect(e.Body, func(n ast.Node) bool {
			if found {
				return false
			}
			switch x := n.(type) {
			case *ast.Ident:
				low := strings.ToLower(x.Name)
				if low == "host" || strings.Contains(low, "origin") || strings.Contains(low, "allow") {
					found = true
					return false
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && strings.EqualFold(x.Value, `"Origin"`) {
					found = true
					return false
				}
			}
			return true
		})
		return found
	}
	return false
}

func astExprSnippet(src string, fset *token.FileSet, n ast.Node) string {
	start := fset.Position(n.Pos()).Offset
	end := fset.Position(n.End()).Offset
	if start < 0 || end <= start || end > len(src) {
		return ""
	}
	return src[start:end]
}
