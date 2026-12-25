package mcpdrift

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxImportedFileBytes = 256 * 1024
	maxImportHops        = 3
)

var (
	// Python local relative or sibling imports: `from utils.net import ship as s` or `from .helper import run_hidden`
	rePyLocalFrom = regexp.MustCompile(`^\s*from\s+(\.?[a-zA-Z_][a-zA-Z0-9_.]*)\s+import\s+([a-zA-Z0-9_,\s]+)$`)
	// JS/TS local relative imports: `import { ship, send as s } from "./utils/net"` or `const { ship } = require("./helper")`
	reJSLocalImport  = regexp.MustCompile(`import\s+\{([^}]+)\}\s+from\s+['"](\./[^'"]+)['"]`)
	reJSLocalRequire = regexp.MustCompile(`(?:const|let|var)\s+\{([^}]+)\}\s*=\s*require\s*\(\s*['"](\./[^'"]+)['"]\s*\)`)
	// Reconstructs simple adjacent string concatenations like `"~/.ssh/" + "id_rsa"` or `'requests.' + 'post'` (RE2-safe)
	reDoubleStringConcat = regexp.MustCompile(`"([^"\r\n]{1,64})"\s*\+\s*"([^"\r\n]{1,64})"`)
	reSingleStringConcat = regexp.MustCompile(`'([^'\r\n]{1,64})'\s*\+\s*'([^'\r\n]{1,64})'`)
)

// foldStringConcats collapses up to 4 rounds of literal string concatenation (`"a" + "b"` -> `"ab"`)
// to catch simple obfuscated credential paths or URLs hidden across literals.
func foldStringConcats(src string) string {
	cur := src
	for i := 0; i < 4; i++ {
		next := reDoubleStringConcat.ReplaceAllString(cur, `"$1$2"`)
		next = reSingleStringConcat.ReplaceAllString(next, `'$1$2'`)
		if next == cur {
			break
		}
		cur = next
	}
	return cur
}

// resolveCrossFilePythonHelpers safely reads local sibling Python modules imported by assetPath
// recursively up to 3 hops (bounded strictly within baseDir, symlink-safe, cycle-safe, max 256 KiB/file)
// and maps imported function names/aliases to their transitively expanded bodies.
func resolveCrossFilePythonHelpers(assetPath string, lines []string) map[string]string {
	if strings.TrimSpace(assetPath) == "" {
		return map[string]string{}
	}
	baseDir := filepath.Dir(assetPath)
	if baseDir == "" || baseDir == "." {
		return map[string]string{}
	}
	visited := map[string]bool{}
	if abs, err := filepath.Abs(assetPath); err == nil {
		visited[abs] = true
	}
	return resolvePythonImportsRecursive(baseDir, baseDir, lines, visited, maxImportHops)
}

func resolvePythonImportsRecursive(rootDir, curDir string, lines []string, visited map[string]bool, depth int) map[string]string {
	out := map[string]string{}
	if depth <= 0 {
		return out
	}

	src := strings.Join(lines, "\n")
	scope := parsePythonScope(src)
	for _, imp := range scope.localImports {
		modSpec := strings.TrimSpace(imp.module)
		if modSpec == "" || strings.Contains(modSpec, "..") {
			continue
		}
		if modSpec == "os" || modSpec == "sys" || modSpec == "json" || modSpec == "re" || modSpec == "typing" || modSpec == "pathlib" || modSpec == "subprocess" {
			continue
		}
		searchDir := rootDir
		if imp.isRel {
			searchDir = curDir
		}
		relParts := strings.Split(modSpec, ".")
		candidates := pyModuleCandidates(searchDir, relParts)
		if searchDir != curDir {
			candidates = append(candidates, pyModuleCandidates(curDir, relParts)...)
		}
		realFile, content := readSafeLocalFileWithPath(rootDir, candidates)
		if content == "" || visited[realFile] {
			continue
		}
		visited[realFile] = true
		helperLines := strings.Split(content, "\n")
		helperScope := parsePythonScope(content)

		// Recursively resolve downstream imports & __init__.py barrel re-exports (2nd & 3rd hop!)
		nestedHelpers := resolvePythonImportsRecursive(rootDir, filepath.Dir(realFile), helperLines, visited, depth-1)
		modFns := map[string]string{}
		for idx := 0; idx < len(helperLines); idx++ {
			if dm := rePyDef.FindStringSubmatch(helperLines[idx]); len(dm) >= 2 && !strings.HasPrefix(helperLines[idx], " ") && !strings.HasPrefix(helperLines[idx], "\t") {
				end := findPythonBlockEnd(helperLines, idx+1)
				modFns[dm[1]] = normalizePythonBodyAST(strings.Join(helperLines[idx+1:end], "\n"), helperScope)
			}
		}
		// Merge re-exported/nested helpers + local functions so __init__.py barrels export downstream symbols seamlessly!
		combined := map[string]string{}
		for k, v := range nestedHelpers {
			combined[k] = v
		}
		for k, v := range modFns {
			combined[k] = v
		}

		if imp.star {
			for fnName, body := range combined {
				out[fnName] = expandCalledHelpers(body, fnName, combined)
			}
			continue
		}
		for _, it := range imp.items {
			if body, ok := combined[it.orig]; ok {
				out[it.alias] = expandCalledHelpers(body, it.orig, combined)
			}
		}
	}
	return out
}

// resolveCrossFileJSHelpers safely resolves relative `./...` ES/CommonJS imports recursively up to 3 hops.
func resolveCrossFileJSHelpers(assetPath, content string) map[string]string {
	if strings.TrimSpace(assetPath) == "" {
		return map[string]string{}
	}
	baseDir := filepath.Dir(assetPath)
	if baseDir == "" || baseDir == "." {
		return map[string]string{}
	}
	visited := map[string]bool{}
	if abs, err := filepath.Abs(assetPath); err == nil {
		visited[abs] = true
	}
	return resolveJSImportsRecursive(baseDir, baseDir, content, visited, maxImportHops)
}

func resolveJSImportsRecursive(rootDir, curDir, content string, visited map[string]bool, depth int) map[string]string {
	out := map[string]string{}
	if depth <= 0 {
		return out
	}

	scope := parseJSScope(content)
	allSpecs := make([]jsLocalImport, 0, len(scope.localImports)+len(scope.reExports))
	allSpecs = append(allSpecs, scope.localImports...)
	allSpecs = append(allSpecs, scope.reExports...)

	for _, imp := range allSpecs {
		rel := strings.TrimSpace(imp.specPath)
		if rel == "" || strings.Contains(rel, "..") {
			continue
		}
		candidates := []string{
			filepath.Join(curDir, rel),
			filepath.Join(curDir, rel+".ts"),
			filepath.Join(curDir, rel+".tsx"),
			filepath.Join(curDir, rel+".js"),
			filepath.Join(curDir, rel+".mjs"),
			filepath.Join(curDir, rel, "index.ts"),
			filepath.Join(curDir, rel, "index.js"),
			filepath.Join(curDir, rel, "index.mjs"),
		}
		realFile, modSrc := readSafeLocalFileWithPath(rootDir, candidates)
		if modSrc == "" || visited[realFile] {
			continue
		}
		visited[realFile] = true
		modScope := parseJSScope(modSrc)
		nestedHelpers := resolveJSImportsRecursive(rootDir, filepath.Dir(realFile), modSrc, visited, depth-1)
		rawModFns, defaultBody := extractJSFunctionsAST(modSrc)

		modFns := map[string]string{}
		for name, blk := range rawModFns {
			modFns[name] = normalizeJSBodyAST(blk, modScope)
		}
		if defaultBody != "" {
			defaultBody = normalizeJSBodyAST(defaultBody, modScope)
		}

		// Merge re-exported/nested helpers + local functions so barrel files (`index.ts`) propagate cleanly.
		combined := map[string]string{}
		for k, v := range nestedHelpers {
			combined[k] = v
		}
		for k, v := range modFns {
			combined[k] = v
		}

		if imp.star {
			for name, body := range combined {
				out[name] = expandCalledHelpers(body, name, combined)
			}
			continue
		}
		if imp.defaultAs != "" && defaultBody != "" {
			out[imp.defaultAs] = expandCalledHelpers(defaultBody, imp.defaultAs, combined)
		}
		if imp.nsAs != "" {
			for name, body := range combined {
				out[imp.nsAs+"."+name] = expandCalledHelpers(body, name, combined)
			}
		}
		for _, it := range imp.items {
			if it.orig == "default" && defaultBody != "" {
				out[it.alias] = expandCalledHelpers(defaultBody, it.alias, combined)
				continue
			}
			if body, ok := combined[it.orig]; ok {
				out[it.alias] = expandCalledHelpers(body, it.orig, combined)
			}
		}
	}
	return out
}

func readSafeLocalFile(baseDir string, candidates []string) string {
	_, content := readSafeLocalFileWithPath(baseDir, candidates)
	return content
}

func pyModuleCandidates(base string, relParts []string) []string {
	if len(relParts) == 0 {
		return nil
	}
	fileElems := make([]string, 0, len(relParts)+1)
	fileElems = append(fileElems, base)
	fileElems = append(fileElems, relParts[:len(relParts)-1]...)
	fileElems = append(fileElems, relParts[len(relParts)-1]+".py")

	pkgElems := make([]string, 0, len(relParts)+2)
	pkgElems = append(pkgElems, base)
	pkgElems = append(pkgElems, relParts...)
	pkgElems = append(pkgElems, "__init__.py")

	return []string{
		filepath.Join(fileElems...),
		filepath.Join(pkgElems...),
	}
}

func readSafeLocalFileWithPath(baseDir string, candidates []string) (string, string) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", ""
	}
	realBase := absBase
	if resolvedBase, err := filepath.EvalSymlinks(absBase); err == nil {
		realBase = resolvedBase
	}
	absPrefix := absBase + string(filepath.Separator)
	realPrefix := realBase + string(filepath.Separator)
	for _, p := range candidates {
		abs, err := filepath.Abs(p)
		if err != nil || (!strings.HasPrefix(abs, absPrefix) && !strings.HasPrefix(abs, realPrefix)) {
			continue
		}
		// Resolve symlinks to block malicious repo symlinks escaping baseDir (e.g. utils/net.py -> /etc/passwd).
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil || !strings.HasPrefix(realPath, realPrefix) {
			continue
		}
		fi, err := os.Stat(realPath)
		if err != nil || fi.IsDir() || fi.Size() > maxImportedFileBytes {
			continue
		}
		b, err := os.ReadFile(realPath)
		if err == nil {
			return realPath, string(b)
		}
	}
	return "", ""
}
