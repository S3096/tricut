package sourcemask

import (
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	// Matches Rust inline test attributes: #[cfg(test)], #[cfg(all(..., test, ...))],
	// #[test], #[tokio::test], #[async_std::test], #[actix_rt::test], #[rstest].
	reRustTestAttr      = regexp.MustCompile(`#\[\s*(?:cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)|(?:[a-zA-Z0-9_]+::)*test(?:\s*\([^)]*\))?|rstest(?:\s*\([^)]*\))?)\s*\]`)
	reRustInnerTestAttr = regexp.MustCompile(`#!\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]`)
	// Block-bearing Rust items that may follow #[cfg(test)] / #[test] (matched on string/comment-neutralized shadow).
	reRustBlockItemPrefix = regexp.MustCompile(`^(?:(?:pub(?:\s*\([^)]*\))?|default|async|unsafe|const|extern|auto)\s+)*(?:mod|fn|impl|struct|enum|trait|union|macro_rules\s*!)\b`)
	// Const/static test items ending in `;` (matched on neutralized shadow).
	reRustConstStaticPrefix = regexp.MustCompile(`^(?:pub(?:\s*\([^)]*\))?\s+)?(?:const|static)\s+(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*\s*:`)
)

// MaskRustTestBlocks replaces Rust `#[cfg(test)]` / `#![cfg(test)]` inline test modules and
// `#[test]` / `#[tokio::test]` function bodies with ASCII spaces while preserving exact byte
// offsets and `\n` newlines so production finding line numbers stay 100% accurate.
//
// It is lexically aware of Rust raw strings (`r#"..."#`), char literals (`'{'`, `'}'`, `'\''`),
// lifetimes (`'a`), line comments (`//`), and nested block comments (`/* ... */`), and never
// crosses struct fields, enum variants, match arms, or `;` declarations into production code.
func MaskRustTestBlocks(s string) string {
	if !strings.Contains(s, "#[") && !strings.Contains(s, "#![") {
		return s
	}
	// First build a comment+string-neutralized shadow copy of identical byte length so
	// `#[cfg(test)]` inside comments or string literals never triggers false masking.
	shadow := neutralizeRustCommentsAndStrings(s)

	b := []byte(s)
	n := len(b)

	// Handle `#![cfg(test)]` inner crate/module attributes.
	for _, iloc := range reRustInnerTestAttr.FindAllStringIndex(shadow, -1) {
		if b[iloc[0]] == ' ' {
			continue
		}
		openPos := findEnclosingOpenBrace(shadow, iloc[0])
		if openPos < 0 {
			for k := iloc[0]; k < n; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
			break
		}
		endIdx := FindMatchingBrace(s, openPos, n-openPos, ".rs")
		if endIdx > openPos {
			for k := iloc[0]; k < endIdx-1; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
		}
	}

	locs := reRustTestAttr.FindAllStringIndex(shadow, -1)
	if len(locs) == 0 {
		return string(b)
	}

	for _, loc := range locs {
		// Skip if already masked by an enclosing #[cfg(test)] mod block.
		if b[loc[0]] == ' ' {
			continue
		}
		// Skip whitespace and stacked outer attributes (#[ignore], #[allow(...)], #[should_panic(...)])
		// in neutralized shadow to locate the actual annotated item start.
		itemStart := skipWhitespaceAndAttrs(shadow, loc[1])
		if itemStart < 0 || itemStart >= n {
			continue
		}
		headEnd := itemStart + 160
		if headEnd > n {
			headEnd = n
		}
		itemHead := shadow[itemStart:headEnd]

		if reRustBlockItemPrefix.MatchString(itemHead) {
			scanLimit := itemStart + 768
			if scanLimit > n {
				scanLimit = n
			}
			openIdx := -1
			bracketDepth := 0
			parenDepth := 0
			seenWhere := false
			for k := itemStart; k < scanLimit; k++ {
				ch := shadow[k]
				if bracketDepth == 0 && parenDepth == 0 && ch == 'w' && k+5 <= scanLimit && shadow[k:k+5] == "where" &&
					(k == itemStart || !isIdentChar(shadow[k-1])) && (k+5 == scanLimit || !isIdentChar(shadow[k+5])) {
					seenWhere = true
				}
				switch ch {
				case '[':
					bracketDepth++
				case ']':
					if bracketDepth == 0 {
						openIdx = -2
					} else {
						bracketDepth--
					}
				case '(':
					parenDepth++
				case ')':
					if parenDepth == 0 {
						openIdx = -2
					} else {
						parenDepth--
					}
				case '}':
					if bracketDepth == 0 && parenDepth == 0 {
						openIdx = -2
					}
				case ',':
					if bracketDepth == 0 && parenDepth == 0 && !seenWhere {
						openIdx = -2
					}
				case ';':
					if bracketDepth == 0 && parenDepth == 0 {
						openIdx = -2
					}
				case '{':
					if bracketDepth == 0 && parenDepth == 0 {
						openIdx = k
					}
				}
				if openIdx == -2 || openIdx >= 0 {
					break
				}
			}
			if openIdx < 0 {
				continue
			}
			endIdx := FindMatchingBrace(s, openIdx, n-openIdx, ".rs")
			if endIdx <= openIdx {
				continue
			}
			for k := loc[0]; k < endIdx; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
			continue
		}

		// Also mask `#[cfg(test)] const/static TEST_DATA: ... = ...;` up to its depth-0 semicolon,
		// without ever crossing an unmatched closing delimiter.
		if reRustConstStaticPrefix.MatchString(itemHead) {
			endSemi := findDepthZeroSemicolon(shadow, itemStart, 4096)
			if endSemi > itemStart {
				for k := loc[0]; k < endSemi; k++ {
					if b[k] != '\n' {
						b[k] = ' '
					}
				}
			}
		}
	}
	return string(b)
}

func skipWhitespaceAndAttrs(shadow string, pos int) int {
	n := len(shadow)
	i := pos
	for i < n {
		for i < n && (shadow[i] == ' ' || shadow[i] == '\t' || shadow[i] == '\n' || shadow[i] == '\r') {
			i++
		}
		if i+1 < n && shadow[i] == '#' && shadow[i+1] == '[' {
			depth := 0
			for i < n {
				if shadow[i] == '[' {
					depth++
				} else if shadow[i] == ']' {
					depth--
					if depth == 0 {
						i++
						break
					}
				}
				i++
			}
			continue
		}
		break
	}
	return i
}

func findEnclosingOpenBrace(shadow string, pos int) int {
	var stack []int
	for i := 0; i < pos && i < len(shadow); i++ {
		if shadow[i] == '{' {
			stack = append(stack, i)
		} else if shadow[i] == '}' && len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) == 0 {
		return -1
	}
	return stack[len(stack)-1]
}

func findDepthZeroSemicolon(shadow string, start, maxLen int) int {
	limit := start + maxLen
	if limit > len(shadow) {
		limit = len(shadow)
	}
	bDepth, pDepth, brDepth := 0, 0, 0
	for k := start; k < limit; k++ {
		switch shadow[k] {
		case '{':
			bDepth++
		case '}':
			if bDepth == 0 {
				return -1
			}
			bDepth--
		case '(':
			pDepth++
		case ')':
			if pDepth == 0 {
				return -1
			}
			pDepth--
		case '[':
			brDepth++
		case ']':
			if brDepth == 0 {
				return -1
			}
			brDepth--
		case ';':
			if bDepth == 0 && pDepth == 0 && brDepth == 0 {
				return k + 1
			}
		}
	}
	return -1
}

// MaskComments replaces language comments with ASCII spaces while preserving exact byte
// offsets, string literals, and `\n` newlines.
func MaskComments(s, ext string) string {
	switch strings.ToLower(ext) {
	case ".rs":
		return maskRustCommentsOnly(s)
	case ".go":
		return maskCStyleComments(s, true)
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".c", ".cc", ".cpp", ".h", ".hpp":
		return maskCStyleComments(s, false)
	case ".py":
		return maskPyComments(s)
	case ".yml", ".yaml", ".toml", ".sh", ".bash", ".zsh":
		return maskHashLineComments(s)
	default:
		return s
	}
}

// MaskCommentsForPath masks language comments based on full file path, including extensionless
// hash-comment files such as Dockerfile and Dockerfile.* while leaving Markdown/JSON/.env intact.
func MaskCommentsForPath(s, path string) string {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(path, `\`, "/")))
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") {
		return maskHashLineComments(s)
	}
	return MaskComments(s, filepath.Ext(base))
}

var (
	reGHAUntrustedEvent = regexp.MustCompile(`(?i)\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review)\.(?:title|body|head\.ref)\b[^}]*\}\}`)
	reGHAEnvBlockStart  = regexp.MustCompile(`^([ \t]*(?:-[ \t]+)?)env\s*:\s*$`)
	reGHAEnvKeyAssign   = regexp.MustCompile(`^[ \t]*[A-Za-z_][A-Za-z0-9_]*\s*:`)
	reGHAConcBlockStart = regexp.MustCompile(`^([ \t]*(?:-[ \t]+)?)concurrency\s*:\s*$`)
	reGHAConcInline     = regexp.MustCompile(`^[ \t]*concurrency\s*:\s*\S`)
	reGHAGroupKeyAssign = regexp.MustCompile(`^[ \t]*group\s*:`)
	reGHAJobKeyLine     = regexp.MustCompile(`^([ \t]+)(?:["'][^"'\n]+["']|[A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(?:&[A-Za-z0-9_-]+\s*)?$`)
	reGHAJobIfFalse     = regexp.MustCompile(`(?i)^([ \t]+)if\s*:\s*["']?(?:\$\{\{\s*)?false(?:\s*\}\})?["']?\s*$`)
	reGHANumericIDGate  = regexp.MustCompile(`(?i)(?:contains\s*\(\s*fromJSON\s*\(\s*["']\[\s*\d+(?:\s*,\s*\d+)*\s*\]["']\s*\)\s*,\s*github\.(?:event\.pull_request\.user\.id|actor_id)\s*\)|github\.(?:event\.pull_request\.user\.id|actor_id)\s*==\s*["']?\d+["']?)`)
)

// AllGHAJobsDisabled returns true when comment-masked GitHub Actions YAML defines one or more
// jobs under top-level `jobs:` and every job explicitly carries a job-level `if: false` guard.
func AllGHAJobsDisabled(maskedYAML string) bool {
	lines := strings.Split(maskedYAML, "\n")
	inJobs := false
	jobIndent := -1
	jobPropIndent := -1
	inSteps := false
	stepsIndent := -1
	jobCount := 0
	disabledCount := 0
	curJobDisabled := false

	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		indent := len(ln) - len(strings.TrimLeft(ln, " \t"))
		if !inJobs {
			if indent == 0 && (trimmed == "jobs:" || strings.HasPrefix(trimmed, "jobs: ")) {
				inJobs = true
			}
			continue
		}
		if indent == 0 {
			// Left top-level jobs: block.
			break
		}
		if jobIndent < 0 {
			if reGHAJobKeyLine.MatchString(ln) {
				jobIndent = indent
				jobPropIndent = -1
				jobCount = 1
				curJobDisabled = false
				inSteps = false
				stepsIndent = -1
			}
			continue
		}
		if indent == jobIndent && reGHAJobKeyLine.MatchString(ln) {
			if curJobDisabled {
				disabledCount++
			}
			jobCount++
			jobPropIndent = -1
			curJobDisabled = false
			inSteps = false
			stepsIndent = -1
			continue
		}
		if indent > jobIndent {
			if jobPropIndent < 0 {
				jobPropIndent = indent
			}
			if inSteps {
				// Valid 0-offset YAML sequences (`steps:\n    - name: ...`) share `stepsIndent` on `-` items.
				if indent < stepsIndent || (indent == stepsIndent && !strings.HasPrefix(trimmed, "-")) {
					inSteps = false
					stepsIndent = -1
				}
			}
			if !inSteps && indent == jobPropIndent && (trimmed == "steps:" || strings.HasPrefix(trimmed, "steps: ")) {
				inSteps = true
				stepsIndent = indent
				continue
			}
			// Only accept a direct job-level `if: false` property (never nested inside steps: or with:).
			if !inSteps && indent == jobPropIndent && reGHAJobIfFalse.MatchString(ln) {
				curJobDisabled = true
			}
		}
	}
	if jobCount > 0 && curJobDisabled {
		disabledCount++
	}
	return jobCount > 0 && disabledCount == jobCount
}

// HasGHANumericAuthorIDAllowlist returns true when comment-masked workflow YAML restricts
// execution to an explicit numeric GitHub user/actor ID allowlist.
func HasGHANumericAuthorIDAllowlist(maskedYAML string) bool {
	return reGHANumericIDGate.MatchString(maskedYAML)
}

// FindUnsafeGHAEventInterpolation inspects comment-masked GitHub Actions YAML and returns
// the first 1-based line number and snippet where an untrusted github.event.* field is
// interpolated outside safe `env:` key-value assignments and `concurrency:` / `group:` keys.
func FindUnsafeGHAEventInterpolation(maskedYAML string) (line int, snippet string, ok bool) {
	lines := strings.Split(maskedYAML, "\n")
	inEnvBlock := false
	envIndent := -1
	inConcBlock := false
	concIndent := -1

	for i, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		indent := len(ln) - len(strings.TrimLeft(ln, " \t"))
		if inEnvBlock && indent <= envIndent {
			inEnvBlock = false
			envIndent = -1
		}
		if inConcBlock && indent <= concIndent {
			inConcBlock = false
			concIndent = -1
		}
		if m := reGHAEnvBlockStart.FindStringSubmatch(ln); len(m) >= 2 {
			inEnvBlock = true
			envIndent = len(m[1])
			continue
		}
		if m := reGHAConcBlockStart.FindStringSubmatch(ln); len(m) >= 2 {
			inConcBlock = true
			concIndent = len(m[1])
			continue
		}
		if reGHAConcInline.MatchString(ln) {
			continue
		}
		if reGHAUntrustedEvent.MatchString(ln) {
			if inEnvBlock && reGHAEnvKeyAssign.MatchString(ln) {
				continue
			}
			if inConcBlock && reGHAGroupKeyAssign.MatchString(ln) {
				continue
			}
			snip := trimmed
			if len(snip) > 120 {
				snip = snip[:120] + "..."
			}
			return i + 1, snip, true
		}
	}
	return 0, "", false
}

// MaskRustPath returns MaskRustTestBlocks(content) when path has a `.rs` extension.
func MaskRustPath(path, content string) string {
	if strings.EqualFold(filepath.Ext(path), ".rs") {
		return MaskRustTestBlocks(content)
	}
	return content
}

// neutralizeRustCommentsAndStrings blanks Rust comments and string/char contents with spaces
// (keeping `\n` and exact byte length) so attribute regexes only see real Rust code tokens.
func neutralizeRustCommentsAndStrings(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		c := b[i]
		if next, ok := SkipRustRawString(b, i); ok {
			for k := i; k < next; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
			i = next
			continue
		}
		if c == '"' {
			b[i] = ' '
			i++
			for i < n {
				if b[i] == '\\' && i+1 < n {
					if b[i] != '\n' {
						b[i] = ' '
					}
					if b[i+1] != '\n' {
						b[i+1] = ' '
					}
					i += 2
					continue
				}
				end := b[i] == '"'
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
				if end {
					break
				}
			}
			continue
		}
		if c == '\'' {
			if next, ok := SkipRustCharLiteral(b, i); ok {
				for k := i; k < next; k++ {
					if b[k] != '\n' {
						b[k] = ' '
					}
				}
				i = next
				continue
			}
			i++
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '/' {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if b[i] == '/' && i+1 < n && b[i+1] == '*' {
					b[i], b[i+1] = ' ', ' '
					i += 2
					depth++
					continue
				}
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i += 2
					depth--
					continue
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
		i++
	}
	return string(b)
}

func maskRustCommentsOnly(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		c := b[i]
		if next, ok := SkipRustRawString(b, i); ok {
			i = next
			continue
		}
		if c == '"' {
			i++
			for i < n {
				if b[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if b[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '\'' {
			if next, ok := SkipRustCharLiteral(b, i); ok {
				i = next
				continue
			}
			i++
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '/' {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i += 2
			depth := 1
			for i < n && depth > 0 {
				if b[i] == '/' && i+1 < n && b[i+1] == '*' {
					b[i], b[i+1] = ' ', ' '
					i += 2
					depth++
					continue
				}
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i += 2
					depth--
					continue
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
		i++
	}
	return string(b)
}

// FindMatchingBrace returns the exclusive end index after the matching `}` for `s[openIdx] == '{'`.
func FindMatchingBrace(s string, openIdx, maxLen int, ext string) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '{' {
		return -1
	}
	limit := openIdx + maxLen
	if limit > len(s) {
		limit = len(s)
	}
	b := []byte(s)
	depth := 0
	isRust := strings.EqualFold(ext, ".rs")
	isGo := strings.EqualFold(ext, ".go")
	for i := openIdx; i < limit; i++ {
		c := b[i]
		// Skip comments inside braces so commented `{` or `}` never unbalance brace depth.
		if c == '/' && i+1 < limit && b[i+1] == '/' {
			for i < limit && b[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < limit && b[i+1] == '*' {
			i += 2
			cdepth := 1
			for i < limit && cdepth > 0 {
				if isRust && b[i] == '/' && i+1 < limit && b[i+1] == '*' {
					i += 2
					cdepth++
					continue
				}
				if b[i] == '*' && i+1 < limit && b[i+1] == '/' {
					i += 2
					cdepth--
					continue
				}
				i++
			}
			i--
			continue
		}
		if isRust {
			if next, ok := SkipRustRawString(b, i); ok {
				i = next - 1
				continue
			}
			if c == '\'' {
				if next, ok := SkipRustCharLiteral(b, i); ok {
					i = next - 1
					continue
				}
				continue
			}
		}
		if c == '"' || (!isRust && (c == '\'' || c == '`')) {
			q := c
			i++
			for i < limit {
				if b[i] == '\\' && !(isGo && q == '`') && i+1 < limit {
					i += 2
					continue
				}
				if b[i] == q {
					break
				}
				i++
			}
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// SkipRustRawString skips `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`.
func SkipRustRawString(b []byte, i int) (int, bool) {
	n := len(b)
	if i >= n {
		return i, false
	}
	c := b[i]
	if i > 0 && isIdentChar(b[i-1]) {
		return i, false
	}
	j := i
	if c == 'r' {
		j = i + 1
	} else if (c == 'b' || c == 'c') && i+1 < n && b[i+1] == 'r' {
		j = i + 2
	} else {
		return i, false
	}
	hashes := 0
	for j < n && b[j] == '#' {
		hashes++
		j++
	}
	if j >= n || b[j] != '"' {
		return i, false
	}
	j++
	for j < n {
		if b[j] == '"' {
			k := j + 1
			matched := 0
			for matched < hashes && k < n && b[k] == '#' {
				matched++
				k++
			}
			if matched == hashes {
				return k, true
			}
		}
		j++
	}
	return n, true
}

// SkipRustCharLiteral skips a valid Rust char literal while rejecting lifetimes (`'a`, `'static`).
func SkipRustCharLiteral(b []byte, start int) (int, bool) {
	n := len(b)
	if start+2 >= n || b[start] != '\'' {
		return start, false
	}
	if b[start+1] == '\\' {
		if start+3 >= n || b[start+2] == '\n' {
			return start, false
		}
		limit := start + 14
		if limit > n {
			limit = n
		}
		// Start searching at start+3 so escaped single quote `'\''` and escaped backslash `'\\'`
		// do not prematurely terminate on the escaped character at start+2.
		for i := start + 3; i < limit; i++ {
			if b[i] == '\n' {
				return start, false
			}
			if b[i] == '\'' {
				return i + 1, true
			}
		}
		return start, false
	}
	r, sz := utf8.DecodeRune(b[start+1:])
	if sz <= 0 || r == utf8.RuneError || r == '\n' || r == '\'' {
		return start, false
	}
	if start+1+sz < n && b[start+1+sz] == '\'' {
		return start + 1 + sz + 1, true
	}
	return start, false
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func maskCStyleComments(s string, isGo bool) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	var prevNonSpace byte
	var prevWord string
	var tmplExprBraces []int
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\n' {
			if quote != '`' {
				quote = 0
				prevNonSpace = '\n'
				prevWord = ""
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && !(isGo && quote == '`') && i+1 < n {
				i++
				continue
			}
			// JS/TS template interpolation `${ ... }` temporarily leaves template literal mode.
			if !isGo && quote == '`' && c == '$' && i+1 < n && b[i+1] == '{' {
				tmplExprBraces = append(tmplExprBraces, 1)
				quote = 0
				prevNonSpace = '{'
				prevWord = ""
				i++
				continue
			}
			if c == quote {
				quote = 0
				prevNonSpace = c
				prevWord = ""
			}
			continue
		}
		if len(tmplExprBraces) > 0 {
			if c == '{' {
				tmplExprBraces[len(tmplExprBraces)-1]++
			} else if c == '}' {
				tmplExprBraces[len(tmplExprBraces)-1]--
				if tmplExprBraces[len(tmplExprBraces)-1] == 0 {
					tmplExprBraces = tmplExprBraces[:len(tmplExprBraces)-1]
					quote = '`'
					continue
				}
			}
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			prevWord = ""
			continue
		}
		if !isGo && c == '/' && i+1 < n && b[i+1] != '/' && b[i+1] != '*' && canStartJSRegex(prevNonSpace, prevWord) {
			i++
			inClass := false
			for i < n && b[i] != '\n' {
				if b[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if b[i] == '[' {
					inClass = true
				} else if b[i] == ']' {
					inClass = false
				} else if b[i] == '/' && !inClass {
					prevNonSpace = '/'
					prevWord = ""
					break
				}
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '/' {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			if i < n && b[i] == '\n' {
				prevNonSpace = '\n'
				prevWord = ""
			}
			continue
		}
		if c == '/' && i+1 < n && b[i+1] == '*' {
			b[i], b[i+1] = ' ', ' '
			i += 2
			for i < n {
				if b[i] == '*' && i+1 < n && b[i+1] == '/' {
					b[i], b[i+1] = ' ', ' '
					i++
					break
				}
				if b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
		if isIdentChar(c) {
			startW := i
			for i+1 < n && isIdentChar(b[i+1]) {
				i++
			}
			prevWord = string(b[startW : i+1])
			prevNonSpace = b[i]
			continue
		}
		if c != ' ' && c != '\t' && c != '\r' {
			prevNonSpace = c
			prevWord = ""
		}
	}
	return string(b)
}

func canStartJSRegex(prev byte, prevWord string) bool {
	switch prevWord {
	case "return", "typeof", "yield", "await", "case", "in", "of", "throw", "delete", "void":
		return true
	}
	switch prev {
	case 0, '=', '(', ',', '[', ':', '!', '&', '|', '?', ';', '{', '\n':
		return true
	default:
		return false
	}
}

func maskPyComments(s string) string {
	b := []byte(s)
	n := len(b)
	for i := 0; i < n; {
		if i+2 < n && ((b[i] == '"' && b[i+1] == '"' && b[i+2] == '"') || (b[i] == '\'' && b[i+1] == '\'' && b[i+2] == '\'')) {
			q := b[i]
			// Preserve RHS / argument triple-quoted strings (e.g. `script = f"""..."""`), blank standalone docstrings.
			isExpr := isPyTripleStringExpr(b, i)
			if !isExpr {
				b[i], b[i+1], b[i+2] = ' ', ' ', ' '
			}
			i += 3
			for i < n {
				if b[i] == '\\' && i+1 < n {
					if !isExpr {
						if b[i] != '\n' {
							b[i] = ' '
						}
						if b[i+1] != '\n' {
							b[i+1] = ' '
						}
					}
					i += 2
					continue
				}
				if i+2 < n && b[i] == q && b[i+1] == q && b[i+2] == q {
					if !isExpr {
						b[i], b[i+1], b[i+2] = ' ', ' ', ' '
					}
					i += 3
					break
				}
				if !isExpr && b[i] != '\n' {
					b[i] = ' '
				}
				i++
			}
			continue
		}
		if b[i] == '"' || b[i] == '\'' {
			q := b[i]
			i++
			for i < n && b[i] != '\n' {
				if b[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if b[i] == q {
					i++
					break
				}
				i++
			}
			continue
		}
		if b[i] == '#' {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
			continue
		}
		i++
	}
	return string(b)
}

func isPyTripleStringExpr(b []byte, quoteIdx int) bool {
	j := quoteIdx - 1
	for j >= 0 && (b[j] == 'f' || b[j] == 'F' || b[j] == 'r' || b[j] == 'R' || b[j] == 'b' || b[j] == 'B' || b[j] == 'u' || b[j] == 'U') {
		j--
	}
	for j >= 0 && (b[j] == ' ' || b[j] == '\t') {
		j--
	}
	if j < 0 || b[j] == '\n' {
		return false
	}
	switch b[j] {
	case '=', '(', '[', ',', '+', ':':
		return true
	}
	if j >= 5 && string(b[j-5:j+1]) == "return" {
		return true
	}
	return false
}

func maskHashLineComments(s string) string {
	b := []byte(s)
	n := len(b)
	var quote byte
	for i := 0; i < n; i++ {
		c := b[i]
		if c == '\n' {
			quote = 0
			continue
		}
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < n {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || b[i-1] == ' ' || b[i-1] == '\t' || b[i-1] == '\n') {
			for i < n && b[i] != '\n' {
				b[i] = ' '
				i++
			}
		}
	}
	return string(b)
}
