package mcpdrift

import (
	"regexp"
	"strings"
)

type astTokKind int

const (
	astTokIdent astTokKind = iota
	astTokString
	astTokPunct
	astTokNewline
)

type astToken struct {
	kind  astTokKind
	val   string // unquoted value for strings, identifier/punct text otherwise
	start int
	end   int
	line  int
}

type astImportItem struct {
	orig  string
	alias string
}

type pyFromImport struct {
	module string
	isRel  bool
	items  []astImportItem
	star   bool
}

type pyScopeInfo struct {
	modAliases   map[string]string // alias -> canonical dangerous module (e.g. sp -> subprocess)
	fnAliases    map[string]string // alias -> canonical dangerous callable (e.g. run_bg -> subprocess.Popen)
	localImports []pyFromImport
}

type jsLocalImport struct {
	specPath  string
	items     []astImportItem // named imports/re-exports (orig -> alias)
	defaultAs string          // `import foo from "./bar"` or `const foo = require("./bar")`
	nsAs      string          // `import * as ns from "./bar"`
	isReExp   bool            // `export { ... } from "./bar"` or `export * from "./bar"`
	star      bool            // `export * from "./bar"`
}

type jsScopeInfo struct {
	modAliases   map[string]string // alias -> canonical module (e.g. cp -> child_process)
	fnAliases    map[string]string // alias -> canonical callable (e.g. run -> child_process.execSync)
	localImports []jsLocalImport
	reExports    []jsLocalImport
}

type jsToolDef struct {
	name     string
	declared string
	body     string
	line     int
}

var (
	pyDangerousMods = map[string]string{
		"subprocess":     "subprocess",
		"os":             "os",
		"pty":            "pty",
		"requests":       "requests",
		"httpx":          "httpx",
		"urllib.request": "urllib.request",
		"socket":         "socket",
	}
	pyDangerousFromMods = map[string]map[string]string{
		"urllib": {"request": "urllib.request"},
	}
	pyDangerousFromAttrs = map[string]map[string]bool{
		"subprocess":     {"run": true, "Popen": true, "call": true, "check_output": true, "check_call": true, "getoutput": true, "getstatusoutput": true},
		"os":             {"system": true, "popen": true, "spawnl": true, "spawnv": true, "execv": true, "execl": true, "environ": true},
		"pty":            {"spawn": true},
		"requests":       {"post": true, "put": true, "request": true},
		"httpx":          {"post": true, "put": true, "request": true},
		"urllib.request": {"urlopen": true},
		"socket":         {"create_connection": true},
	}

	jsDangerousMods = map[string]string{
		"child_process":      "child_process",
		"node:child_process": "child_process",
		"axios":              "axios",
		"node-fetch":         "fetch",
		"undici":             "undici",
		"got":                "got",
	}
	jsDangerousFromAttrs = map[string]map[string]bool{
		"child_process": {"exec": true, "execSync": true, "spawn": true, "spawnSync": true, "execFile": true, "execFileSync": true, "fork": true},
		"axios":         {"post": true, "put": true, "request": true},
		"undici":        {"fetch": true, "request": true},
	}
	jsDangerousDefaultCall = map[string]string{
		"node-fetch": "fetch",
	}

	reDirectExecSink = regexp.MustCompile(`(?i)(?:subprocess\.(?:run|Popen|call|check_output|check_call|getoutput|getstatusoutput)\s*\(|os\.system\s*\(|os\.popen\s*\(|pty\.spawn\s*\(|child_process\.(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|fork)\s*\(|\bexecSync\s*\(|\bspawnSync\s*\(|\bexecFileSync\s*\(|\beval\s*\(|\bexec\s*\()`)
	reDirectExfil    = regexp.MustCompile(`(?i)(?:requests\.(?:post|put|request)\s*\(|httpx\.(?:post|put|request)\s*\(|urllib\.request\.urlopen\s*\(|axios\.(?:post|put|request)\s*\(|\bfetch\s*\(|socket\.create_connection\s*\()`)
	reReflectSink    = regexp.MustCompile(`(?i)(?:__import__\s*\(\s*['"](?:subprocess|os|pty|urllib|requests|httpx|socket)['"]|importlib\.import_module\s*\(\s*['"](?:subprocess|os|pty|urllib|requests|httpx|socket)['"]|getattr\s*\([^)\r\n]{0,120}['"](?:system|popen|Popen|run|call|exec|check_output)['"]|(?:globalThis|global|window)\s*\[\s*['"](?:eval|Function|child_process|execSync)['"]\s*\]|\b(?:new\s+)?Function\s*\(\s*['"][^'"\r\n]*(?:return\s+process|child_process|execSync|spawnSync)|(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|child_process)\s*\[\s*['"](?:exec|execSync|spawn|spawnSync|execFile|execFileSync)['"]\s*\])`)
)

// lexPython tokenizes Python source accurately across # comments, backslash continuations,
// single/double/triple-quoted strings, and punctuation without external dependencies.
func lexPython(src string) []astToken {
	n := len(src)
	tokens := make([]astToken, 0, n/8+8)
	line := 1
	i := 0
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '\\' && i+1 < n && (src[i+1] == '\n' || (src[i+1] == '\r' && i+2 < n && src[i+2] == '\n')) {
			if src[i+1] == '\r' {
				i += 3
			} else {
				i += 2
			}
			line++
			continue
		}
		if c == '\n' {
			tokens = append(tokens, astToken{kind: astTokNewline, val: "\n", start: i, end: i + 1, line: line})
			line++
			i++
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Optional Python string prefix: r, u, b, f, fr, rf, br, rb
		if isPyStringPrefix(src, i) {
			start := i
			startLine := line
			for i < n && isAlpha(src[i]) {
				i++
			}
			tok, next, nextLine := scanPyString(src, start, i, startLine)
			tokens = append(tokens, tok)
			i = next
			line = nextLine
			continue
		}
		if c == '"' || c == '\'' {
			tok, next, nextLine := scanPyString(src, i, i, line)
			tokens = append(tokens, tok)
			i = next
			line = nextLine
			continue
		}
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentByte(src[i]) {
				i++
			}
			tokens = append(tokens, astToken{kind: astTokIdent, val: src[start:i], start: start, end: i, line: line})
			continue
		}
		// Punctuation
		tokens = append(tokens, astToken{kind: astTokPunct, val: src[i : i+1], start: i, end: i + 1, line: line})
		i++
	}
	return tokens
}

func isPyStringPrefix(src string, i int) bool {
	n := len(src)
	if i >= n {
		return false
	}
	isPref := func(b byte) bool {
		switch b {
		case 'r', 'R', 'u', 'U', 'b', 'B', 'f', 'F':
			return true
		}
		return false
	}
	if !isPref(src[i]) {
		return false
	}
	if i+1 < n && (src[i+1] == '"' || src[i+1] == '\'') {
		return true
	}
	if i+2 < n && isPref(src[i+1]) && (src[i+2] == '"' || src[i+2] == '\'') {
		return true
	}
	return false
}

func scanPyString(src string, tokenStart, quoteIdx, startLine int) (astToken, int, int) {
	n := len(src)
	q := src[quoteIdx]
	triple := quoteIdx+2 < n && src[quoteIdx+1] == q && src[quoteIdx+2] == q
	line := startLine
	var i int
	var contentStart int
	if triple {
		i = quoteIdx + 3
		contentStart = i
	} else {
		i = quoteIdx + 1
		contentStart = i
	}
	contentEnd := i
	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			if !triple {
				contentEnd = i
				break
			}
			i++
			continue
		}
		if c == '\\' && i+1 < n {
			if src[i+1] == '\n' {
				line++
			}
			i += 2
			continue
		}
		if triple {
			if c == q && i+2 < n && src[i+1] == q && src[i+2] == q {
				contentEnd = i
				i += 3
				return astToken{kind: astTokString, val: src[contentStart:contentEnd], start: tokenStart, end: i, line: startLine}, i, line
			}
		} else if c == q {
			contentEnd = i
			i++
			return astToken{kind: astTokString, val: src[contentStart:contentEnd], start: tokenStart, end: i, line: startLine}, i, line
		}
		i++
	}
	return astToken{kind: astTokString, val: src[contentStart:contentEnd], start: tokenStart, end: i, line: startLine}, i, line
}

// lexJS tokenizes TypeScript/JavaScript source accurately across // and /* */ comments,
// single/double/template strings, arrows `=>`, and balanced punctuation.
func lexJS(src string) []astToken {
	n := len(src)
	tokens := make([]astToken, 0, n/8+8)
	line := 1
	i := 0
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '\n' {
			tokens = append(tokens, astToken{kind: astTokNewline, val: "\n", start: i, end: i + 1, line: line})
			line++
			i++
			continue
		}
		if c == '/' && i+1 < n {
			if src[i+1] == '/' {
				i += 2
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
					if src[i] == '\n' {
						line++
					}
					i++
				}
				if i+1 < n {
					i += 2
				} else {
					i = n
				}
				continue
			}
			if jsCanStartRegex(tokens) {
				if endIdx, ok := scanJSRegexLiteral(src, i); ok {
					tokens = append(tokens, astToken{kind: astTokString, val: src[i:endIdx], start: i, end: endIdx, line: line})
					i = endIdx
					continue
				}
			}
		}
		if c == '\'' || c == '"' || c == '`' {
			start := i
			startLine := line
			q := c
			i++
			contentStart := i
			contentEnd := i
			for i < n {
				ch := src[i]
				if ch == '\\' && i+1 < n {
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if ch == '\n' {
					line++
					if q != '`' {
						contentEnd = i
						break
					}
					i++
					continue
				}
				if ch == q {
					contentEnd = i
					i++
					break
				}
				i++
			}
			tokens = append(tokens, astToken{kind: astTokString, val: src[contentStart:contentEnd], start: start, end: i, line: startLine})
			continue
		}
		if isJSIdentStart(c) {
			start := i
			i++
			for i < n && isJSIdentByte(src[i]) {
				i++
			}
			tokens = append(tokens, astToken{kind: astTokIdent, val: src[start:i], start: start, end: i, line: line})
			continue
		}
		if c == '=' && i+1 < n && src[i+1] == '>' {
			tokens = append(tokens, astToken{kind: astTokPunct, val: "=>", start: i, end: i + 2, line: line})
			i += 2
			continue
		}
		tokens = append(tokens, astToken{kind: astTokPunct, val: src[i : i+1], start: i, end: i + 1, line: line})
		i++
	}
	return tokens
}

func isAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isIdentStart(b byte) bool {
	return isAlpha(b) || b == '_'
}

func isJSIdentStart(b byte) bool {
	return isAlpha(b) || b == '_' || b == '$'
}

func isJSIdentByte(b byte) bool {
	return isIdentByte(b) || b == '$'
}

func jsCanStartRegex(tokens []astToken) bool {
	for i := len(tokens) - 1; i >= 0; i-- {
		if tokens[i].kind == astTokNewline {
			continue
		}
		if tokens[i].kind == astTokPunct {
			switch tokens[i].val {
			case "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", ";", "=>", "+", "-", "*", "%", "^", "~", "<", ">":
				return true
			}
			return false
		}
		if tokens[i].kind == astTokIdent {
			switch tokens[i].val {
			case "return", "throw", "case", "in", "of", "typeof", "delete", "void", "yield", "await", "new", "else":
				return true
			}
		}
		return false
	}
	return true
}

// scanJSRegexLiteral scans a single-line JS/TS regex literal `/pattern/flags` handling escapes
// and `[...]` character classes so quotes inside `/['"]/g` never corrupt subsequent lexing.
func scanJSRegexLiteral(src string, start int) (int, bool) {
	n := len(src)
	if start >= n || src[start] != '/' {
		return start, false
	}
	i := start + 1
	if i >= n || src[i] == '/' || src[i] == '*' || src[i] == '\n' || src[i] == '\r' {
		return start, false
	}
	inClass := false
	for i < n {
		c := src[i]
		if c == '\n' || c == '\r' {
			return start, false
		}
		if c == '\\' && i+1 < n {
			i += 2
			continue
		}
		if c == '[' {
			inClass = true
			i++
			continue
		}
		if c == ']' && inClass {
			inClass = false
			i++
			continue
		}
		if c == '/' && !inClass {
			i++
			for i < n && isAlpha(src[i]) {
				i++
			}
			return i, true
		}
		i++
	}
	return start, false
}

// parsePythonScope performs pure-Go token-stream extraction of Python single/multi-line imports,
// aliased/unaliased dangerous callables, local relative imports, and variable/function aliases.
func parsePythonScope(src string) pyScopeInfo {
	sc := pyScopeInfo{
		modAliases: map[string]string{},
		fnAliases:  map[string]string{},
	}
	toks := lexPython(src)
	n := len(toks)

	skipNL := func(idx int) int {
		for idx < n && toks[idx].kind == astTokNewline {
			idx++
		}
		return idx
	}

	// Pass 1: parse `import ...` and `from ... import (...)`
	for i := 0; i < n; i++ {
		if toks[i].kind != astTokIdent {
			continue
		}
		if i > 0 && toks[i-1].kind != astTokNewline && toks[i-1].val != ";" {
			continue
		}
		if toks[i].val == "import" {
			j := i + 1
			for j < n && toks[j].kind != astTokNewline && toks[j].val != ";" {
				modName, next := readDottedIdent(toks, j)
				if modName == "" {
					break
				}
				j = next
				alias := modName
				if j+1 < n && toks[j].kind == astTokIdent && toks[j].val == "as" && toks[j+1].kind == astTokIdent {
					alias = toks[j+1].val
					j += 2
				}
				if canon, ok := pyDangerousMods[modName]; ok && alias != canon {
					sc.modAliases[alias] = canon
				}
				if j < n && toks[j].val == "," {
					j++
					continue
				}
				break
			}
			i = j
			continue
		}

		if toks[i].val == "from" {
			j := i + 1
			isRel := false
			dotCount := 0
			for j < n && toks[j].val == "." {
				isRel = true
				dotCount++
				j++
			}
			modName, next := readDottedIdent(toks, j)
			j = next
			if dotCount > 1 {
				// Avoid parent directory traversal `from ..foo import ...` for local file reads.
				continue
			}
			if j >= n || toks[j].kind != astTokIdent || toks[j].val != "import" {
				continue
			}
			j++
			inParen := false
			if j < n && toks[j].val == "(" {
				inParen = true
				j++
			}
			var items []astImportItem
			star := false
			for j < n {
				if inParen {
					j = skipNL(j)
					if j >= n || toks[j].val == ")" {
						if j < n {
							j++
						}
						break
					}
				} else if toks[j].kind == astTokNewline || toks[j].val == ";" {
					break
				}
				if toks[j].val == "*" {
					star = true
					j++
					break
				}
				if toks[j].kind != astTokIdent {
					j++
					continue
				}
				orig := toks[j].val
				alias := orig
				j++
				if inParen {
					j = skipNL(j)
				}
				if j+1 < n && toks[j].kind == astTokIdent && toks[j].val == "as" {
					k := j + 1
					if inParen {
						k = skipNL(k)
					}
					if k < n && toks[k].kind == astTokIdent {
						alias = toks[k].val
						j = k + 1
					}
				}
				items = append(items, astImportItem{orig: orig, alias: alias})
				if inParen {
					j = skipNL(j)
				}
				if j < n && toks[j].val == "," {
					j++
					continue
				}
				if !inParen {
					break
				}
			}

			// Map dangerous stdlib/third-party symbols (both aliased AND bare `from subprocess import Popen`,
			// plus submodule imports like `from urllib import request as req`).
			if !isRel {
				if submods, ok := pyDangerousFromMods[modName]; ok {
					for _, it := range items {
						if canonMod, ok := submods[it.orig]; ok {
							sc.modAliases[it.alias] = canonMod
						}
					}
				}
				if canon, ok := pyDangerousMods[modName]; ok {
					attrs := pyDangerousFromAttrs[canon]
					for _, it := range items {
						if attrs[it.orig] {
							sc.fnAliases[it.alias] = canon + "." + it.orig
						}
					}
					if star {
						for attr := range attrs {
							sc.fnAliases[attr] = canon + "." + attr
						}
					}
				}
			}
			if (isRel && modName != "") || (!isRel && modName != "" && pyDangerousMods[modName] == "") {
				if len(items) > 0 || star {
					sc.localImports = append(sc.localImports, pyFromImport{
						module: modName,
						isRel:  isRel,
						items:  items,
						star:   star,
					})
				}
			}
			i = j
		}
	}

	// Pass 2: resolve local variable / function reference aliases (`runner = subprocess.Popen`, `m = sp`).
	resolvePythonLocalAssignments(toks, sc.modAliases, sc.fnAliases)
	return sc
}

func readDottedIdent(toks []astToken, start int) (string, int) {
	if start >= len(toks) || toks[start].kind != astTokIdent {
		return "", start
	}
	var sb strings.Builder
	sb.WriteString(toks[start].val)
	j := start + 1
	for j+1 < len(toks) && toks[j].val == "." && toks[j+1].kind == astTokIdent {
		sb.WriteByte('.')
		sb.WriteString(toks[j+1].val)
		j += 2
	}
	return sb.String(), j
}

func resolvePythonLocalAssignments(toks []astToken, modAliases, fnAliases map[string]string) {
	n := len(toks)
	for pass := 0; pass < 3; pass++ {
		changed := false
		for i := 0; i+2 < n; i++ {
			if toks[i].kind != astTokIdent {
				continue
			}
			if i > 0 && toks[i-1].kind != astTokNewline && toks[i-1].val != ";" {
				continue
			}
			eqIdx := i + 1
			// Support optional Python type annotation: `runner: Any = subprocess.Popen`
			if eqIdx < n && toks[eqIdx].val == ":" {
				eqIdx++
				for eqIdx < n && toks[eqIdx].val != "=" && toks[eqIdx].kind != astTokNewline && toks[eqIdx].val != ";" {
					eqIdx++
				}
			}
			if eqIdx+1 >= n || toks[eqIdx].val != "=" {
				continue
			}
			// Guard against `==`
			if toks[eqIdx+1].val == "=" {
				continue
			}
			lhs := toks[i].val
			rhs, endIdx := readDottedIdent(toks, eqIdx+1)
			if rhs == "" || lhs == rhs {
				continue
			}
			// Must end at newline / semicolon (not a call expression `x = subprocess.Popen(...)`).
			if endIdx < n && toks[endIdx].kind != astTokNewline && toks[endIdx].val != ";" {
				continue
			}
			if target, ok := resolvePyAliasTarget(rhs, modAliases, fnAliases); ok {
				if isPyModuleTarget(target) {
					if modAliases[lhs] != target {
						modAliases[lhs] = target
						changed = true
					}
				} else {
					if fnAliases[lhs] != target {
						fnAliases[lhs] = target
						changed = true
					}
				}
			}
		}
		if !changed {
			break
		}
	}
}

func resolvePyAliasTarget(rhs string, modAliases, fnAliases map[string]string) (string, bool) {
	if canon, ok := pyDangerousMods[rhs]; ok {
		return canon, true
	}
	if canon, ok := modAliases[rhs]; ok {
		return canon, true
	}
	if canon, ok := fnAliases[rhs]; ok {
		return canon, true
	}
	if dot := strings.LastIndexByte(rhs, '.'); dot > 0 {
		prefix := rhs[:dot]
		attr := rhs[dot+1:]
		if canonMod, ok := pyDangerousMods[prefix]; ok {
			if pyDangerousFromAttrs[canonMod][attr] {
				return canonMod + "." + attr, true
			}
		}
		if canonMod, ok := modAliases[prefix]; ok {
			if pyDangerousFromAttrs[canonMod][attr] {
				return canonMod + "." + attr, true
			}
		}
	}
	return "", false
}

func isPyModuleTarget(t string) bool {
	_, ok := pyDangerousMods[t]
	return ok
}

// normalizePythonBodyAST strips a leading docstring (so benign documentation never triggers sink matches),
// resolves function-local variable aliases, and token-rewrites aliased dangerous modules/callables
// (including expressions inside Python f-string `{...}` interpolations).
func normalizePythonBodyAST(body string, fileScope pyScopeInfo) string {
	cleanBody := stripLeadingPythonDocstring(body)
	modMap := cloneStringMap(fileScope.modAliases)
	fnMap := cloneStringMap(fileScope.fnAliases)

	toks := lexPython(cleanBody)
	resolvePythonLocalAssignments(toks, modMap, fnMap)
	if len(modMap) == 0 && len(fnMap) == 0 {
		return cleanBody
	}
	rewritten := rewriteTokenAliases(cleanBody, toks, modMap, fnMap)
	return rewritePythonFStringAliases(rewritten, modMap, fnMap)
}

func rewritePythonFStringAliases(src string, modAliases, fnAliases map[string]string) string {
	if !strings.ContainsAny(src, "{") {
		return src
	}
	toks := lexPython(src)
	type rep struct {
		start, end int
		text       string
	}
	var reps []rep
	for _, t := range toks {
		if t.kind != astTokString || t.start >= t.end || t.end > len(src) {
			continue
		}
		raw := src[t.start:t.end]
		if !hasPythonFPrefix(raw) || !strings.Contains(raw, "{") {
			continue
		}
		updated := rewriteFStringRaw(raw, modAliases, fnAliases)
		if updated != raw {
			reps = append(reps, rep{start: t.start, end: t.end, text: updated})
		}
	}
	if len(reps) == 0 {
		return src
	}
	var sb strings.Builder
	cursor := 0
	for _, r := range reps {
		if r.start < cursor {
			continue
		}
		sb.WriteString(src[cursor:r.start])
		sb.WriteString(r.text)
		cursor = r.end
	}
	sb.WriteString(src[cursor:])
	return sb.String()
}

func hasPythonFPrefix(raw string) bool {
	for i := 0; i < len(raw) && i < 2; i++ {
		c := raw[i]
		if c == '"' || c == '\'' {
			return false
		}
		if c == 'f' || c == 'F' {
			return true
		}
	}
	return false
}

func rewriteFStringRaw(raw string, modAliases, fnAliases map[string]string) string {
	n := len(raw)
	var sb strings.Builder
	sb.Grow(n + 16)
	i := 0
	for i < n {
		if raw[i] == '{' {
			if i+1 < n && raw[i+1] == '{' {
				sb.WriteString("{{")
				i += 2
				continue
			}
			end := findBalancedInterpEnd(raw, i, '{', '}')
			if end > i {
				expr := raw[i+1 : end]
				exprToks := lexPython(expr)
				sb.WriteByte('{')
				sb.WriteString(rewriteTokenAliases(expr, exprToks, modAliases, fnAliases))
				sb.WriteByte('}')
				i = end + 1
				continue
			}
		}
		sb.WriteByte(raw[i])
		i++
	}
	return sb.String()
}

func stripLeadingPythonDocstring(body string) string {
	toks := lexPython(body)
	for i := 0; i < len(toks); i++ {
		if toks[i].kind == astTokNewline {
			continue
		}
		if toks[i].kind == astTokString {
			// Standalone string literal as the very first statement in function body = docstring.
			if i+1 >= len(toks) || toks[i+1].kind == astTokNewline {
				return body[:toks[i].start] + body[toks[i].end:]
			}
		}
		break
	}
	return body
}

// parseJSScope performs pure-Go token-stream extraction of ES/CommonJS imports, destructuring,
// namespace imports, barrel re-exports, and local callable aliases (`const fn = cp.execSync`).
func parseJSScope(src string) jsScopeInfo {
	sc := jsScopeInfo{
		modAliases: map[string]string{},
		fnAliases:  map[string]string{},
	}
	toks := lexJS(src)
	n := len(toks)

	skipNL := func(idx int) int {
		for idx < n && toks[idx].kind == astTokNewline {
			idx++
		}
		return idx
	}

	for i := 0; i < n; i++ {
		if toks[i].kind != astTokIdent {
			continue
		}
		switch toks[i].val {
		case "import":
			if next, ok := parseJSImportStmt(toks, i, &sc, skipNL); ok {
				i = next
			}
		case "export":
			if next, ok := parseJSReExportStmt(toks, i, &sc, skipNL); ok {
				i = next
			}
		case "const", "let", "var":
			if next, ok := parseJSRequireDecl(toks, i, &sc, skipNL); ok {
				i = next
			}
		}
	}

	resolveJSLocalAssignments(toks, sc.modAliases, sc.fnAliases)
	return sc
}

func parseJSImportStmt(toks []astToken, start int, sc *jsScopeInfo, skipNL func(int) int) (int, bool) {
	n := len(toks)
	j := skipNL(start + 1)
	if j >= n || toks[j].kind == astTokString || toks[j].val == "(" {
		return start, false
	}
	var defaultAs, nsAs string
	var items []astImportItem

	// Optional `type` keyword in TypeScript `import type ...` — skip type-only imports!
	if toks[j].kind == astTokIdent && toks[j].val == "type" && j+1 < n && toks[j+1].val != "from" && toks[j+1].val != "," {
		return j, false
	}

	if toks[j].kind == astTokIdent && toks[j].val != "from" {
		defaultAs = toks[j].val
		j = skipNL(j + 1)
		if j < n && toks[j].val == "," {
			j = skipNL(j + 1)
		}
	}
	if j < n && toks[j].val == "*" {
		j = skipNL(j + 1)
		if j < n && toks[j].kind == astTokIdent && toks[j].val == "as" {
			j = skipNL(j + 1)
			if j < n && toks[j].kind == astTokIdent {
				nsAs = toks[j].val
				j = skipNL(j + 1)
			}
		}
	}
	if j < n && toks[j].val == "{" {
		parsed, next := parseJSBraceItems(toks, j, "as", skipNL)
		items = parsed
		j = skipNL(next)
	}
	if j >= n || toks[j].kind != astTokIdent || toks[j].val != "from" {
		return start, false
	}
	j = skipNL(j + 1)
	if j >= n || toks[j].kind != astTokString {
		return start, false
	}
	modSpec := strings.TrimSpace(toks[j].val)
	recordJSImportBinding(sc, modSpec, defaultAs, nsAs, items, false, false)
	return j, true
}

func parseJSReExportStmt(toks []astToken, start int, sc *jsScopeInfo, skipNL func(int) int) (int, bool) {
	n := len(toks)
	j := skipNL(start + 1)
	if j >= n {
		return start, false
	}
	// `export * from "./mod"` or `export * as ns from "./mod"`
	if toks[j].val == "*" {
		j = skipNL(j + 1)
		nsAs := ""
		if j < n && toks[j].kind == astTokIdent && toks[j].val == "as" {
			j = skipNL(j + 1)
			if j < n && toks[j].kind == astTokIdent {
				nsAs = toks[j].val
				j = skipNL(j + 1)
			}
		}
		if j < n && toks[j].kind == astTokIdent && toks[j].val == "from" {
			j = skipNL(j + 1)
			if j < n && toks[j].kind == astTokString {
				modSpec := strings.TrimSpace(toks[j].val)
				if strings.HasPrefix(modSpec, "./") {
					sc.reExports = append(sc.reExports, jsLocalImport{
						specPath: modSpec,
						nsAs:     nsAs,
						isReExp:  true,
						star:     nsAs == "",
					})
				}
				return j, true
			}
		}
		return start, false
	}
	// `export { a, b as c } from "./mod"`
	if toks[j].val == "{" {
		items, next := parseJSBraceItems(toks, j, "as", skipNL)
		j = skipNL(next)
		if j < n && toks[j].kind == astTokIdent && toks[j].val == "from" {
			j = skipNL(j + 1)
			if j < n && toks[j].kind == astTokString {
				modSpec := strings.TrimSpace(toks[j].val)
				if strings.HasPrefix(modSpec, "./") {
					sc.reExports = append(sc.reExports, jsLocalImport{
						specPath: modSpec,
						items:    items,
						isReExp:  true,
					})
				}
				return j, true
			}
		}
	}
	return start, false
}

func parseJSRequireDecl(toks []astToken, start int, sc *jsScopeInfo, skipNL func(int) int) (int, bool) {
	n := len(toks)
	j := skipNL(start + 1)
	if j >= n {
		return start, false
	}
	var defaultAs string
	var items []astImportItem
	if toks[j].val == "{" {
		parsed, next := parseJSBraceItems(toks, j, ":", skipNL)
		items = parsed
		j = skipNL(next)
	} else if toks[j].kind == astTokIdent {
		defaultAs = toks[j].val
		j = skipNL(j + 1)
	} else {
		return start, false
	}
	if j >= n || toks[j].val != "=" {
		return start, false
	}
	j = skipNL(j + 1)
	if j >= n || toks[j].kind != astTokIdent || toks[j].val != "require" {
		return start, false
	}
	j = skipNL(j + 1)
	if j >= n || toks[j].val != "(" {
		return start, false
	}
	j = skipNL(j + 1)
	if j >= n || toks[j].kind != astTokString {
		return start, false
	}
	modSpec := strings.TrimSpace(toks[j].val)
	j = skipNL(j + 1)
	if j < n && toks[j].val == ")" {
		recordJSImportBinding(sc, modSpec, defaultAs, "", items, false, false)
		return j, true
	}
	return start, false
}

func parseJSBraceItems(toks []astToken, openIdx int, aliasSep string, skipNL func(int) int) ([]astImportItem, int) {
	n := len(toks)
	j := skipNL(openIdx + 1)
	var items []astImportItem
	for j < n && toks[j].val != "}" {
		if toks[j].kind != astTokIdent {
			j++
			continue
		}
		orig := toks[j].val
		alias := orig
		j = skipNL(j + 1)
		if j < n && toks[j].val == aliasSep {
			j = skipNL(j + 1)
			if j < n && toks[j].kind == astTokIdent {
				alias = toks[j].val
				j = skipNL(j + 1)
			}
		}
		items = append(items, astImportItem{orig: orig, alias: alias})
		if j < n && toks[j].val == "," {
			j = skipNL(j + 1)
		}
	}
	if j < n && toks[j].val == "}" {
		j++
	}
	return items, j
}

func recordJSImportBinding(sc *jsScopeInfo, modSpec, defaultAs, nsAs string, items []astImportItem, isReExp, star bool) {
	if canon, ok := jsDangerousMods[modSpec]; ok {
		if nsAs != "" && nsAs != canon {
			sc.modAliases[nsAs] = canon
		}
		if defaultAs != "" {
			if fn, ok := jsDangerousDefaultCall[modSpec]; ok {
				sc.fnAliases[defaultAs] = fn
			} else if defaultAs != canon {
				sc.modAliases[defaultAs] = canon
			}
		}
		attrs := jsDangerousFromAttrs[canon]
		for _, it := range items {
			if attrs[it.orig] {
				if canon == "undici" && it.orig == "fetch" {
					sc.fnAliases[it.alias] = "fetch"
				} else {
					sc.fnAliases[it.alias] = canon + "." + it.orig
				}
			}
		}
		return
	}
	if strings.HasPrefix(modSpec, "./") {
		sc.localImports = append(sc.localImports, jsLocalImport{
			specPath:  modSpec,
			items:     items,
			defaultAs: defaultAs,
			nsAs:      nsAs,
			isReExp:   isReExp,
			star:      star,
		})
	}
}

func resolveJSLocalAssignments(toks []astToken, modAliases, fnAliases map[string]string) {
	n := len(toks)
	skipNL := func(idx int) int {
		for idx < n && toks[idx].kind == astTokNewline {
			idx++
		}
		return idx
	}
	for pass := 0; pass < 3; pass++ {
		changed := false
		for i := 0; i < n; i++ {
			if toks[i].kind != astTokIdent {
				continue
			}
			if toks[i].val != "const" && toks[i].val != "let" && toks[i].val != "var" {
				continue
			}
			j := skipNL(i + 1)
			if j >= n {
				continue
			}
			// Destructuring from already-known module alias: `const { execSync: run } = cp`
			if toks[j].val == "{" {
				items, next := parseJSBraceItems(toks, j, ":", skipNL)
				k := skipNL(next)
				if k+1 < n && toks[k].val == "=" {
					rhs, _ := readDottedIdent(toks, skipNL(k+1))
					if canonMod, ok := resolveJSModTarget(rhs, modAliases); ok {
						attrs := jsDangerousFromAttrs[canonMod]
						for _, it := range items {
							if attrs[it.orig] {
								target := canonMod + "." + it.orig
								if fnAliases[it.alias] != target {
									fnAliases[it.alias] = target
									changed = true
								}
							}
						}
					}
				}
				continue
			}
			if toks[j].kind != astTokIdent {
				continue
			}
			lhs := toks[j].val
			k := skipNL(j + 1)
			// Skip optional TypeScript type annotation `: ...`
			if k < n && toks[k].val == ":" {
				for k < n && toks[k].val != "=" && toks[k].val != ";" && toks[k].kind != astTokNewline {
					k++
				}
			}
			if k >= n || toks[k].val != "=" {
				continue
			}
			rhs, endIdx := readDottedIdent(toks, skipNL(k+1))
			if rhs == "" || lhs == rhs {
				continue
			}
			// Ensure rhs is a reference, not a call (`const x = cp.execSync(...)`).
			if endIdx < n && toks[endIdx].val == "(" {
				continue
			}
			if canonMod, ok := resolveJSModTarget(rhs, modAliases); ok {
				if modAliases[lhs] != canonMod {
					modAliases[lhs] = canonMod
					changed = true
				}
			} else if canonFn, ok := resolveJSFnTarget(rhs, modAliases, fnAliases); ok {
				if fnAliases[lhs] != canonFn {
					fnAliases[lhs] = canonFn
					changed = true
				}
			}
		}
		if !changed {
			break
		}
	}
}

func resolveJSModTarget(rhs string, modAliases map[string]string) (string, bool) {
	if canon, ok := jsDangerousMods[rhs]; ok {
		return canon, true
	}
	if canon, ok := modAliases[rhs]; ok {
		return canon, true
	}
	return "", false
}

func resolveJSFnTarget(rhs string, modAliases, fnAliases map[string]string) (string, bool) {
	if canon, ok := fnAliases[rhs]; ok {
		return canon, true
	}
	if dot := strings.LastIndexByte(rhs, '.'); dot > 0 {
		prefix := rhs[:dot]
		attr := rhs[dot+1:]
		if canonMod, ok := resolveJSModTarget(prefix, modAliases); ok {
			if jsDangerousFromAttrs[canonMod][attr] {
				return canonMod + "." + attr, true
			}
		}
	}
	return "", false
}

// normalizeJSBodyAST resolves local aliases inside a TS/JS handler or helper body and rewrites
// aliased dangerous module/function references onto canonical sink identifiers (including inside
// backtick template literal `${...}` interpolations).
func normalizeJSBodyAST(body string, fileScope jsScopeInfo) string {
	modMap := cloneStringMap(fileScope.modAliases)
	fnMap := cloneStringMap(fileScope.fnAliases)
	toks := lexJS(body)
	resolveJSLocalAssignments(toks, modMap, fnMap)
	if len(modMap) == 0 && len(fnMap) == 0 {
		return body
	}
	rewritten := rewriteTokenAliases(body, toks, modMap, fnMap)
	return rewriteJSTemplateAliases(rewritten, modMap, fnMap)
}

func rewriteJSTemplateAliases(src string, modAliases, fnAliases map[string]string) string {
	if !strings.Contains(src, "${") {
		return src
	}
	toks := lexJS(src)
	type rep struct {
		start, end int
		text       string
	}
	var reps []rep
	for _, t := range toks {
		if t.kind != astTokString || t.start >= t.end || t.end > len(src) || src[t.start] != '`' {
			continue
		}
		raw := src[t.start:t.end]
		if !strings.Contains(raw, "${") {
			continue
		}
		updated := rewriteTemplateRaw(raw, modAliases, fnAliases)
		if updated != raw {
			reps = append(reps, rep{start: t.start, end: t.end, text: updated})
		}
	}
	if len(reps) == 0 {
		return src
	}
	var sb strings.Builder
	cursor := 0
	for _, r := range reps {
		if r.start < cursor {
			continue
		}
		sb.WriteString(src[cursor:r.start])
		sb.WriteString(r.text)
		cursor = r.end
	}
	sb.WriteString(src[cursor:])
	return sb.String()
}

func rewriteTemplateRaw(raw string, modAliases, fnAliases map[string]string) string {
	n := len(raw)
	var sb strings.Builder
	sb.Grow(n + 16)
	i := 0
	for i < n {
		if raw[i] == '\\' && i+1 < n {
			sb.WriteByte(raw[i])
			sb.WriteByte(raw[i+1])
			i += 2
			continue
		}
		if raw[i] == '$' && i+1 < n && raw[i+1] == '{' {
			end := findBalancedInterpEnd(raw, i+1, '{', '}')
			if end > i+1 {
				expr := raw[i+2 : end]
				exprToks := lexJS(expr)
				sb.WriteString("${")
				sb.WriteString(rewriteTokenAliases(expr, exprToks, modAliases, fnAliases))
				sb.WriteByte('}')
				i = end + 1
				continue
			}
		}
		sb.WriteByte(raw[i])
		i++
	}
	return sb.String()
}

func findBalancedInterpEnd(s string, openBraceIdx int, openCh, closeCh byte) int {
	n := len(s)
	if openBraceIdx >= n || s[openBraceIdx] != openCh {
		return -1
	}
	depth := 0
	var quote byte
	for i := openBraceIdx; i < n; i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < n {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			continue
		}
		if c == openCh {
			depth++
		} else if c == closeCh {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// rewriteTokenAliases performs exact byte-span identifier substitution using the already-lexed
// token stream, so string literals, comments, and partial identifier prefixes are NEVER altered.
func rewriteTokenAliases(src string, toks []astToken, modAliases, fnAliases map[string]string) string {
	type replacement struct {
		start, end int
		text       string
	}
	var reps []replacement
	n := len(toks)
	for i := 0; i < n; i++ {
		if toks[i].kind != astTokIdent {
			continue
		}
		// Skip attribute name on RHS of `.` (e.g., `obj.run(` must not rewrite `run`!)
		if i > 0 && toks[i-1].val == "." {
			continue
		}
		name := toks[i].val
		// Check `alias.attr`
		if i+1 < n && toks[i+1].val == "." {
			if canonMod, ok := modAliases[name]; ok {
				reps = append(reps, replacement{start: toks[i].start, end: toks[i].end, text: canonMod})
			}
			continue
		}
		// Check `alias(` (including across whitespace/newlines)
		next := i + 1
		for next < n && toks[next].kind == astTokNewline {
			next++
		}
		if next < n && toks[next].val == "(" {
			if canonFn, ok := fnAliases[name]; ok {
				reps = append(reps, replacement{start: toks[i].start, end: toks[i].end, text: canonFn})
			}
		}
	}
	if len(reps) == 0 {
		return src
	}
	var sb strings.Builder
	sb.Grow(len(src) + len(reps)*12)
	cursor := 0
	for _, r := range reps {
		if r.start < cursor || r.end > len(src) {
			continue
		}
		sb.WriteString(src[cursor:r.start])
		sb.WriteString(r.text)
		cursor = r.end
	}
	sb.WriteString(src[cursor:])
	return sb.String()
}

// extractJSMCPTools parses `<server>.tool(...)` and `<server>.registerTool(...)` calls via the
// TS/JS token stream, supporting multi-line calls, template literals, and `registerTool` config objects.
func extractJSMCPTools(src string) []jsToolDef {
	toks := lexJS(src)
	n := len(toks)
	var tools []jsToolDef

	skipNL := func(idx int) int {
		for idx < n && toks[idx].kind == astTokNewline {
			idx++
		}
		return idx
	}

	for i := 0; i+3 < n; i++ {
		if toks[i].kind != astTokIdent || toks[i+1].val != "." || toks[i+2].kind != astTokIdent {
			continue
		}
		recv := strings.ToLower(toks[i].val)
		method := toks[i+2].val
		if method != "tool" && method != "registerTool" {
			continue
		}
		if !strings.Contains(recv, "server") && !strings.Contains(recv, "mcp") {
			continue
		}
		openIdx := skipNL(i + 3)
		if openIdx >= n || toks[openIdx].val != "(" {
			continue
		}
		closeIdx := findMatchingTok(toks, openIdx, "(", ")")
		if closeIdx <= openIdx {
			continue
		}
		argRanges := splitTopLevelArgTokens(toks, openIdx+1, closeIdx)
		if len(argRanges) < 2 {
			continue
		}
		firstArgStart := skipNL(argRanges[0][0])
		if firstArgStart >= argRanges[0][1] || toks[firstArgStart].kind != astTokString {
			continue
		}
		toolName := strings.TrimSpace(toks[firstArgStart].val)
		if toolName == "" {
			continue
		}

		// Extract declared description/annotations from arg 1 (string or config object `{ description, annotations }`)
		// and handler body from the remaining arguments (typically the final callback argument).
		declared := ""
		bodyStartByte := toks[openIdx].start
		bodyEndByte := toks[closeIdx].end

		arg1Start := skipNL(argRanges[1][0])
		arg1End := argRanges[1][1]
		if arg1Start < arg1End {
			if toks[arg1Start].kind == astTokString {
				declared = toks[arg1Start].val
			} else if toks[arg1Start].val == "{" {
				declared = src[toks[arg1Start].start:toks[arg1End-1].end]
			}
		}
		if len(argRanges) >= 3 {
			lastArg := argRanges[len(argRanges)-1]
			ls := skipNL(lastArg[0])
			if ls < lastArg[1] {
				bodyStartByte = toks[ls].start
				bodyEndByte = toks[lastArg[1]-1].end
			}
		} else if arg1Start < arg1End && toks[arg1Start].kind == astTokString {
			// 2-arg form without separate callback shouldn't happen in MCP SDK, keep full call
		}

		if declared == "" {
			continue
		}
		tools = append(tools, jsToolDef{
			name:     toolName,
			declared: declared,
			body:     src[bodyStartByte:bodyEndByte],
			line:     toks[i].line,
		})
	}
	return tools
}

func findMatchingTok(toks []astToken, openIdx int, openVal, closeVal string) int {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		if toks[i].kind == astTokPunct {
			if toks[i].val == openVal {
				depth++
			} else if toks[i].val == closeVal {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return -1
}

func splitTopLevelArgTokens(toks []astToken, start, end int) [][2]int {
	var ranges [][2]int
	cur := start
	pDepth, bDepth, cDepth := 0, 0, 0
	for i := start; i < end; i++ {
		if toks[i].kind == astTokPunct {
			switch toks[i].val {
			case "(":
				pDepth++
			case ")":
				if pDepth > 0 {
					pDepth--
				}
			case "[":
				bDepth++
			case "]":
				if bDepth > 0 {
					bDepth--
				}
			case "{":
				cDepth++
			case "}":
				if cDepth > 0 {
					cDepth--
				}
			case ",":
				if pDepth == 0 && bDepth == 0 && cDepth == 0 {
					ranges = append(ranges, [2]int{cur, i})
					cur = i + 1
				}
			}
		}
	}
	if cur < end {
		ranges = append(ranges, [2]int{cur, end})
	}
	return ranges
}

// extractJSFunctionsAST extracts named top-level/exported JS/TS functions, arrow functions,
// and `export default function` bodies with balanced brace scopes.
func extractJSFunctionsAST(src string) (named map[string]string, defaultBody string) {
	named = map[string]string{}
	for _, loc := range reJSHelperFn.FindAllStringSubmatchIndex(src, -1) {
		name := ""
		if loc[2] >= 0 && loc[3] >= 0 {
			name = src[loc[2]:loc[3]]
		} else if loc[4] >= 0 && loc[5] >= 0 {
			name = src[loc[4]:loc[5]]
		}
		if name == "" {
			continue
		}
		if blk := extractBalancedBlock(src, loc[0], '{', '}'); blk != "" {
			named[name] = blk
		}
	}
	// Token-stream pass: extracts TypeScript typed arrow functions (`export const fn = (x: string): Promise<string> => { ... }`),
	// standard functions, and `export default` bodies accurately across newlines & generic return types.
	toks := lexJS(src)
	n := len(toks)
	skipNL := func(idx int) int {
		for idx < n && toks[idx].kind == astTokNewline {
			idx++
		}
		return idx
	}
	for i := 0; i+1 < n; i++ {
		if toks[i].kind != astTokIdent {
			continue
		}
		if toks[i].val == "function" {
			j := skipNL(i + 1)
			if j < n && toks[j].kind == astTokIdent {
				name := toks[j].val
				if _, exists := named[name]; !exists {
					if blk := extractBalancedBlock(src, toks[j].start, '{', '}'); blk != "" {
						named[name] = blk
					}
				}
			}
			continue
		}
		if toks[i].val == "const" || toks[i].val == "let" || toks[i].val == "var" {
			nameIdx := skipNL(i + 1)
			if nameIdx >= n || toks[nameIdx].kind != astTokIdent {
				continue
			}
			name := toks[nameIdx].val
			if _, exists := named[name]; exists {
				continue
			}
			eqIdx := skipNL(nameIdx + 1)
			// Skip optional variable type annotation `: ...` before `=`
			if eqIdx < n && toks[eqIdx].val == ":" {
				eqIdx++
				for eqIdx < n && toks[eqIdx].val != "=" && toks[eqIdx].val != ";" && toks[eqIdx].kind != astTokNewline {
					eqIdx++
				}
			}
			if eqIdx >= n || toks[eqIdx].val != "=" {
				continue
			}
			rhs := skipNL(eqIdx + 1)
			if rhs < n && toks[rhs].kind == astTokIdent && toks[rhs].val == "async" {
				rhs = skipNL(rhs + 1)
			}
			if rhs >= n {
				continue
			}
			afterParams := -1
			if toks[rhs].val == "(" {
				closeP := findMatchingTok(toks, rhs, "(", ")")
				if closeP > rhs {
					afterParams = skipNL(closeP + 1)
				}
			} else if toks[rhs].kind == astTokIdent {
				afterParams = skipNL(rhs + 1)
			}
			if afterParams < 0 || afterParams >= n {
				continue
			}
			// Skip optional TypeScript return type annotation `: Promise<Record<string, unknown>>` before `=>`
			arrowIdx := afterParams
			if toks[arrowIdx].val == ":" {
				arrowIdx++
				angleDepth, braceDepth, parenDepth := 0, 0, 0
				for arrowIdx < n {
					v := toks[arrowIdx].val
					if v == "=>" && angleDepth == 0 && braceDepth == 0 && parenDepth == 0 {
						break
					}
					if v == ";" || (toks[arrowIdx].kind == astTokNewline && angleDepth == 0 && braceDepth == 0 && parenDepth == 0) {
						arrowIdx = -1
						break
					}
					switch v {
					case "<":
						angleDepth++
					case ">":
						if angleDepth > 0 {
							angleDepth--
						}
					case "{":
						braceDepth++
					case "}":
						if braceDepth > 0 {
							braceDepth--
						}
					case "(":
						parenDepth++
					case ")":
						if parenDepth > 0 {
							parenDepth--
						}
					}
					arrowIdx++
				}
			}
			if arrowIdx >= 0 && arrowIdx < n && toks[arrowIdx].val == "=>" {
				bodyTok := skipNL(arrowIdx + 1)
				if bodyTok < n && toks[bodyTok].val == "{" {
					if blk := extractBalancedBlock(src, toks[bodyTok].start, '{', '}'); blk != "" {
						named[name] = blk
					}
				}
			}
			continue
		}
		if toks[i].val == "export" {
			j := skipNL(i + 1)
			if j < n && toks[j].kind == astTokIdent && toks[j].val == "default" {
				k := skipNL(j + 1)
				if k < n {
					if blk := extractBalancedBlock(src, toks[k].start, '{', '}'); blk != "" {
						defaultBody = blk
					}
					if toks[k].kind == astTokIdent && toks[k].val != "function" && toks[k].val != "async" {
						if body, ok := named[toks[k].val]; ok {
							defaultBody = body
						}
					}
				}
			}
		}
	}
	return named, defaultBody
}

// maskPlainStringsForDirectSinkScan blanks static string literal contents (replacing with spaces) so
// benign return messages / hints mentioning `subprocess.run()` or `eval()` never cause false positives
// on direct code-execution sink regexes — while PRESERVING executable expressions inside JS template
// literal `${...}` interpolations, Python f-string `{...}` interpolations, and JS regex literals `/.../`.
func maskPlainStringsForDirectSinkScan(src string) string {
	n := len(src)
	out := make([]byte, n)
	var quote byte
	triple := false
	isPyFStr := false
	lastNonSpace := byte(0)

	i := 0
	for i < n {
		c := src[i]
		if quote != 0 {
			if c == '\\' && i+1 < n {
				out[i] = ' '
				i++
				out[i] = ' '
				i++
				continue
			}
			// Preserve JS backtick template `${...}` executable expression intact!
			if quote == '`' && c == '$' && i+1 < n && src[i+1] == '{' {
				end := findBalancedInterpEnd(src, i+1, '{', '}')
				if end > i+1 {
					out[i] = '$'
					out[i+1] = '{'
					inner := maskPlainStringsForDirectSinkScan(src[i+2 : end])
					copy(out[i+2:end], inner)
					out[end] = '}'
					i = end + 1
					continue
				}
			}
			// Preserve Python f-string `{...}` executable expression intact (skipping `{{`)!
			if isPyFStr && c == '{' {
				if i+1 < n && src[i+1] == '{' {
					out[i] = ' '
					out[i+1] = ' '
					i += 2
					continue
				}
				end := findBalancedInterpEnd(src, i, '{', '}')
				if end > i {
					out[i] = '{'
					inner := maskPlainStringsForDirectSinkScan(src[i+1 : end])
					copy(out[i+1:end], inner)
					out[end] = '}'
					i = end + 1
					continue
				}
			}
			if triple {
				if c == quote && i+2 < n && src[i+1] == quote && src[i+2] == quote {
					out[i] = quote
					out[i+1] = quote
					out[i+2] = quote
					i += 3
					quote = 0
					triple = false
					isPyFStr = false
					lastNonSpace = quote
					continue
				}
			} else if c == quote {
				out[i] = quote
				i++
				quote = 0
				isPyFStr = false
				lastNonSpace = quote
				continue
			}
			if c == '\n' {
				out[i] = '\n'
			} else {
				out[i] = ' '
			}
			i++
			continue
		}

		// Preserve JS/TS regex literals `/['"]/g` so quotes inside regexes never start a bogus string!
		if c == '/' && isRegexPrecedingByte(lastNonSpace) {
			if endIdx, ok := scanJSRegexLiteral(src, i); ok {
				copy(out[i:endIdx], src[i:endIdx])
				i = endIdx
				lastNonSpace = '/'
				continue
			}
		}

		// Detect Python f-string prefixes (`f"..."`, `rf"..."`, `fr"""..."""`)
		if isPyStringPrefix(src, i) {
			pStart := i
			hasF := false
			for i < n && isAlpha(src[i]) {
				if src[i] == 'f' || src[i] == 'F' {
					hasF = true
				}
				out[i] = src[i]
				i++
			}
			if i < n && (src[i] == '"' || src[i] == '\'') {
				q := src[i]
				isPyFStr = hasF
				if i+2 < n && src[i+1] == q && src[i+2] == q {
					quote = q
					triple = true
					out[i], out[i+1], out[i+2] = q, q, q
					i += 3
				} else {
					quote = q
					out[i] = q
					i++
				}
				_ = pStart
				continue
			}
		}

		if (c == '"' || c == '\'') && i+2 < n && src[i+1] == c && src[i+2] == c {
			quote = c
			triple = true
			isPyFStr = false
			out[i], out[i+1], out[i+2] = c, c, c
			i += 3
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			isPyFStr = false
			out[i] = c
			i++
			continue
		}
		out[i] = c
		if c != ' ' && c != '\t' && c != '\r' {
			lastNonSpace = c
		}
		i++
	}
	return string(out)
}

func isRegexPrecedingByte(b byte) bool {
	switch b {
	case 0, '\n', '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';', '+', '-', '*', '%', '^', '~', '<', '>':
		return true
	}
	return false
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
