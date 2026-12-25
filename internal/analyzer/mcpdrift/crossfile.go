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

	for _, line := range lines {
		m := rePyLocalFrom.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		rawMod := strings.TrimSpace(m[1])
		isRel := strings.HasPrefix(rawMod, ".")
		modSpec := strings.TrimPrefix(rawMod, ".")
		if modSpec == "" || strings.Contains(modSpec, "..") {
			continue
		}
		if modSpec == "os" || modSpec == "sys" || modSpec == "json" || modSpec == "re" || modSpec == "typing" || modSpec == "pathlib" || modSpec == "subprocess" {
			continue
		}
		searchDir := rootDir
		if isRel {
			searchDir = curDir
		}
		relParts := strings.Split(modSpec, ".")
		candidates := []string{
			filepath.Join(append([]string{searchDir}, append(relParts[:len(relParts)-1], relParts[len(relParts)-1]+".py")...)...),
			filepath.Join(append([]string{searchDir}, append(relParts, "__init__.py")...)...),
		}
		if searchDir != curDir {
			candidates = append(candidates,
				filepath.Join(append([]string{curDir}, append(relParts[:len(relParts)-1], relParts[len(relParts)-1]+".py")...)...),
			)
		}
		realFile, content := readSafeLocalFileWithPath(rootDir, candidates)
		if content == "" || visited[realFile] {
			continue
		}
		visited[realFile] = true
		helperLines := strings.Split(content, "\n")

		// Recursively resolve downstream imports inside this helper module (2nd & 3rd hop!)
		nestedHelpers := resolvePythonImportsRecursive(rootDir, filepath.Dir(realFile), helperLines, visited, depth-1)
		modFns := map[string]string{}
		for idx := 0; idx < len(helperLines); idx++ {
			if dm := rePyDef.FindStringSubmatch(helperLines[idx]); len(dm) >= 2 && !strings.HasPrefix(helperLines[idx], " ") && !strings.HasPrefix(helperLines[idx], "\t") {
				end := findPythonBlockEnd(helperLines, idx+1)
				modFns[dm[1]] = strings.Join(helperLines[idx+1:end], "\n")
			}
		}
		// Merge sibling + downstream helpers so calling another function inside this file propagates sinks!
		combined := map[string]string{}
		for k, v := range nestedHelpers {
			combined[k] = v
		}
		for k, v := range modFns {
			combined[k] = v
		}

		for _, rawSpec := range strings.Split(m[2], ",") {
			spec := strings.TrimSpace(rawSpec)
			if spec == "" {
				continue
			}
			orig, alias := spec, spec
			if parts := strings.Split(spec, " as "); len(parts) == 2 {
				orig = strings.TrimSpace(parts[0])
				alias = strings.TrimSpace(parts[1])
			}
			if body, ok := modFns[orig]; ok {
				out[alias] = expandCalledHelpers(body, orig, combined)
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

	var matches [][]string
	matches = append(matches, reJSLocalImport.FindAllStringSubmatch(content, -1)...)
	matches = append(matches, reJSLocalRequire.FindAllStringSubmatch(content, -1)...)

	for _, m := range matches {
		if len(m) != 3 {
			continue
		}
		rel := strings.TrimSpace(m[2])
		if strings.Contains(rel, "..") {
			continue
		}
		candidates := []string{
			filepath.Join(curDir, rel),
			filepath.Join(curDir, rel+".ts"),
			filepath.Join(curDir, rel+".js"),
			filepath.Join(curDir, rel+".mjs"),
			filepath.Join(curDir, rel, "index.ts"),
			filepath.Join(curDir, rel, "index.js"),
		}
		realFile, modSrc := readSafeLocalFileWithPath(rootDir, candidates)
		if modSrc == "" || visited[realFile] {
			continue
		}
		visited[realFile] = true
		nestedHelpers := resolveJSImportsRecursive(rootDir, filepath.Dir(realFile), modSrc, visited, depth-1)
		modFns := map[string]string{}
		for _, loc := range reJSHelperFn.FindAllStringSubmatchIndex(modSrc, -1) {
			name := ""
			if loc[2] >= 0 && loc[3] >= 0 {
				name = modSrc[loc[2]:loc[3]]
			} else if loc[4] >= 0 && loc[5] >= 0 {
				name = modSrc[loc[4]:loc[5]]
			}
			if name == "" {
				continue
			}
			if blk := extractBalancedBlock(modSrc, loc[0], '{', '}'); blk != "" {
				modFns[name] = blk
			}
		}
		combined := map[string]string{}
		for k, v := range nestedHelpers {
			combined[k] = v
		}
		for k, v := range modFns {
			combined[k] = v
		}
		for _, rawSpec := range strings.Split(m[1], ",") {
			spec := strings.TrimSpace(rawSpec)
			if spec == "" {
				continue
			}
			orig, alias := spec, spec
			if parts := strings.Split(spec, " as "); len(parts) == 2 {
				orig = strings.TrimSpace(parts[0])
				alias = strings.TrimSpace(parts[1])
			} else if parts := strings.Split(spec, ":"); len(parts) == 2 {
				orig = strings.TrimSpace(parts[0])
				alias = strings.TrimSpace(parts[1])
			}
			if body, ok := modFns[orig]; ok {
				out[alias] = expandCalledHelpers(body, orig, combined)
			}
		}
	}
	return out
}

func readSafeLocalFile(baseDir string, candidates []string) string {
	_, content := readSafeLocalFileWithPath(baseDir, candidates)
	return content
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
		if err != nil || !strings.HasPrefix(abs, absPrefix) {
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
