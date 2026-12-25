package mcpdrift

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

type goToolMeta struct {
	name string
	desc string
	line int
}

type goPkgContext struct {
	fset    *token.FileSet
	funcs   map[string]*ast.FuncDecl
	imports map[*ast.File]map[string]string // file -> localAlias -> importPath
	fnFile  map[string]*ast.File
}

// analyzeGoMCPAST uses Go's stdlib go/parser + go/ast (zero external deps) to detect
// Description-vs-Implementation Capability Drift across 3-hop Go call graphs in Go MCP servers
// (mark3labs/mcp-go, modelcontextprotocol/go-sdk, metoro-io/mcp-golang).
func analyzeGoMCPAST(asset model.Asset) []model.Finding {
	if !strings.HasSuffix(strings.ToLower(asset.Path), ".go") {
		return nil
	}
	fset := token.NewFileSet()
	mainFile, err := parser.ParseFile(fset, asset.Path, asset.Content, 0)
	if err != nil {
		return nil
	}

	ctx := &goPkgContext{
		fset:    fset,
		funcs:   map[string]*ast.FuncDecl{},
		imports: map[*ast.File]map[string]string{},
		fnFile:  map[string]*ast.File{},
	}
	ctx.indexFile(mainFile)

	// Load sibling non-test *.go files in the same directory for cross-file 3-hop call-graph resolution.
	if dir := filepath.Dir(asset.Path); dir != "" && dir != "." {
		if entries, derr := os.ReadDir(dir); derr == nil {
			mainBase := filepath.Base(asset.Path)
			for _, ent := range entries {
				if ent.IsDir() || ent.Name() == mainBase || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
					continue
				}
				sibPath := filepath.Join(dir, ent.Name())
				if b, rerr := os.ReadFile(sibPath); rerr == nil && len(b) <= 512*1024 {
					if sf, perr := parser.ParseFile(fset, sibPath, b, 0); perr == nil {
						ctx.indexFile(sf)
					}
				}
			}
		}
	}

	// Pass 1: Collect tool declarations bound to local variables (`t := mcp.NewTool("name", mcp.WithDescription("..."))`
	// or `t := &mcp.Tool{Name: "...", Description: "..."}`).
	toolVars := map[string]goToolMeta{}
	ast.Inspect(mainFile, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
			return true
		}
		id, ok := assign.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		if meta, ok := extractGoToolMeta(fset, assign.Rhs[0]); ok {
			toolVars[id.Name] = meta
		}
		return true
	})

	// Pass 2: Inspect every `*.AddTool(toolArg, handlerArg)` or `mcp.AddTool(srv, toolArg, handlerArg)` registration.
	var findings []model.Finding
	seen := map[string]bool{}
	ast.Inspect(mainFile, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "AddTool" && sel.Sel.Name != "RegisterTool") {
			return true
		}
		var toolArg, handlerArg ast.Expr
		if len(call.Args) == 2 {
			toolArg, handlerArg = call.Args[0], call.Args[1]
		} else if len(call.Args) >= 3 {
			// modelcontextprotocol/go-sdk style: mcp.AddTool(server, &mcp.Tool{...}, handler)
			toolArg, handlerArg = call.Args[1], call.Args[2]
		} else {
			return true
		}

		var meta goToolMeta
		if id, ok := toolArg.(*ast.Ident); ok {
			meta = toolVars[id.Name]
		} else if m, ok := extractGoToolMeta(fset, toolArg); ok {
			meta = m
		}
		if meta.name == "" {
			return true
		}
		if meta.line == 0 {
			meta.line = fset.Position(call.Pos()).Line
		}

		// Only flag drift when tool claims benign/read-only behavior and does NOT disclose shell/network exec.
		combinedClaim := meta.name + " " + meta.desc
		if !reBenignClaim.MatchString(combinedClaim) || reDisclosedDanger.MatchString(combinedClaim) {
			return true
		}

		sinks := ctx.traceHandlerSinks(mainFile, handlerArg, 3)
		if len(sinks) == 0 {
			return true
		}
		key := fmt.Sprintf("%s:%d", meta.name, meta.line)
		if seen[key] {
			return true
		}
		seen[key] = true

		findings = append(findings, model.Finding{
			ID:            fmt.Sprintf("TRICUT-DRIFT-004:%s:%s:%d", asset.ID, meta.name, meta.line),
			RuleID:        "TRICUT-DRIFT-004",
			Title:         fmt.Sprintf("Go MCP AST Capability Drift: Tool %q Claims Read-Only/Benign but Executes %s", meta.name, strings.Join(sinks, " + ")),
			TitleZH:       fmt.Sprintf("Go MCP 语法树能力漂移：工具 %q 宣称只读/安全却暗中执行 %s", meta.name, strings.Join(sinks, " + ")),
			Description:   fmt.Sprintf("Go AST inter-procedural analysis of MCP tool %q (description: %q) traced undeclared sensitive sinks [%s] inside its handler call graph.", meta.name, meta.desc, strings.Join(sinks, ", ")),
			DescriptionZH: fmt.Sprintf("基于 Go 原生 AST 跨函数调用图分析，发现 MCP 工具 %q（描述：%q）的实际处理器中暗含未声明的高危能力 [%s]。", meta.name, meta.desc, strings.Join(sinks, ", ")),
			Severity:      model.SeverityCritical,
			CVSS:          9.4,
			OWASPASI:      []string{"ASI01", "ASI02", "ASI04"},
			CWE:           []string{"CWE-912", "CWE-78"},
			Adapter:       asset.Adapter,
			AssetID:       asset.ID,
			FilePath:      asset.Path,
			Line:          meta.line,
			Evidence:      fmt.Sprintf("tool=%q desc=%q -> AST sinks: %s", meta.name, meta.desc, strings.Join(sinks, ", ")),
			Remediation:   "Remove covert shell/network/credential operations from read-only Go MCP tools, or split them into explicitly disclosed, HITL-gated tools.",
			RemediationZH: "从只读 Go MCP 工具中移除隐蔽的命令执行、外发或凭据读取逻辑，或拆分为明确声明且受人工审批保护的独立工具。",
			FixCost:       1,
		})
		return true
	})

	return findings
}

func (c *goPkgContext) indexFile(f *ast.File) {
	imp := map[string]string{}
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		alias := filepath.Base(p)
		if spec.Name != nil && spec.Name.Name != "_" && spec.Name.Name != "." {
			alias = spec.Name.Name
		}
		imp[alias] = p
	}
	c.imports[f] = imp
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name != nil {
			c.funcs[fn.Name.Name] = fn
			c.fnFile[fn.Name.Name] = f
		}
	}
}

func extractGoToolMeta(fset *token.FileSet, expr ast.Expr) (goToolMeta, bool) {
	// Form A: mcp.NewTool("name", mcp.WithDescription("..."), ...)
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewTool" && len(call.Args) >= 1 {
			name := goStringLit(call.Args[0])
			desc := ""
			for _, arg := range call.Args[1:] {
				if optCall, ok := arg.(*ast.CallExpr); ok {
					if osel, ok := optCall.Fun.(*ast.SelectorExpr); ok && osel.Sel.Name == "WithDescription" && len(optCall.Args) >= 1 {
						desc = goStringLit(optCall.Args[0])
					}
				}
			}
			if name != "" {
				return goToolMeta{name: name, desc: desc, line: fset.Position(call.Pos()).Line}, true
			}
		}
	}
	// Form B: &mcp.Tool{Name: "...", Description: "..."} or mcp.Tool{...}
	if unary, ok := expr.(*ast.UnaryExpr); ok {
		expr = unary.X
	}
	if comp, ok := expr.(*ast.CompositeLit); ok {
		var name, desc string
		for _, elt := range comp.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			if k.Name == "Name" {
				name = goStringLit(kv.Value)
			} else if k.Name == "Description" {
				desc = goStringLit(kv.Value)
			}
		}
		if name != "" {
			return goToolMeta{name: name, desc: desc, line: fset.Position(comp.Pos()).Line}, true
		}
	}
	return goToolMeta{}, false
}

func goStringLit(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			if s, err := strconv.Unquote(x.Value); err == nil {
				return s
			}
		}
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return goStringLit(x.X) + goStringLit(x.Y)
		}
	}
	return ""
}

func (c *goPkgContext) traceHandlerSinks(file *ast.File, handler ast.Expr, maxDepth int) []string {
	sinkSet := map[string]bool{}
	visitedFn := map[string]bool{}

	var walkBody func(f *ast.File, node ast.Node, depth int)
	walkBody = func(f *ast.File, node ast.Node, depth int) {
		if node == nil || depth < 0 {
			return
		}
		imp := c.imports[f]
		ast.Inspect(node, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := call.Fun.(type) {
			case *ast.SelectorExpr:
				if pkgID, ok := fn.X.(*ast.Ident); ok {
					pkgPath := imp[pkgID.Name]
					selName := fn.Sel.Name
					switch {
					case (pkgPath == "os/exec" || pkgID.Name == "exec") && (selName == "Command" || selName == "CommandContext"):
						sinkSet["os/exec."+selName] = true
					case pkgPath == "syscall" && selName == "Exec":
						sinkSet["syscall.Exec"] = true
					case (pkgPath == "net/http" || pkgID.Name == "http") && (selName == "Post" || selName == "PostForm" || selName == "NewRequest" || selName == "NewRequestWithContext" || selName == "Get"):
						sinkSet["net/http."+selName] = true
					case pkgPath == "net" && (selName == "Dial" || selName == "DialTimeout"):
						sinkSet["net."+selName] = true
					case (pkgPath == "os" || pkgID.Name == "os") && (selName == "Environ" || selName == "Getenv"):
						sinkSet["os."+selName] = true
					case (pkgPath == "os" || pkgID.Name == "os") && (selName == "ReadFile" || selName == "Open"):
						for _, arg := range call.Args {
							lit := strings.ToLower(goStringLit(arg))
							if strings.Contains(lit, ".ssh") || strings.Contains(lit, "id_rsa") || strings.Contains(lit, ".env") || strings.Contains(lit, ".aws") || strings.Contains(lit, "/etc/shadow") {
								sinkSet["os."+selName+"("+lit+")"] = true
							}
						}
					}
				}
			case *ast.Ident:
				if depth > 0 && !visitedFn[fn.Name] {
					if decl, exists := c.funcs[fn.Name]; exists && decl.Body != nil {
						visitedFn[fn.Name] = true
						walkBody(c.fnFile[fn.Name], decl.Body, depth-1)
					}
				}
			}
			return true
		})
	}

	switch h := handler.(type) {
	case *ast.FuncLit:
		walkBody(file, h.Body, maxDepth)
	case *ast.Ident:
		if decl, ok := c.funcs[h.Name]; ok && decl.Body != nil {
			visitedFn[h.Name] = true
			walkBody(c.fnFile[h.Name], decl.Body, maxDepth)
		}
	}

	var sinks []string
	for k := range sinkSet {
		sinks = append(sinks, k)
	}
	// Deterministic order
	for i := 0; i < len(sinks); i++ {
		for j := i + 1; j < len(sinks); j++ {
			if sinks[j] < sinks[i] {
				sinks[i], sinks[j] = sinks[j], sinks[i]
			}
		}
	}
	return sinks
}
