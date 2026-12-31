package proxy

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/S3096/tricut/internal/privpolicy"
)

// RuntimePolicyFile is the YAML/JSON runtime policy schema synthesized by `tricut policy-gen` (v1.1)
// or `tricut policy compile` (`tricut.privilege/v2` Progent-style programmable privilege DSL)
// and enforced live by `tricut proxy`, `tricut run`, `tricut wrap`, and `tricut hook eval`.
type RuntimePolicyFile struct {
	Schema              string                     `yaml:"schema,omitempty" json:"schema,omitempty"`
	Version             string                     `yaml:"version" json:"version"`
	GeneratedFor        string                     `yaml:"generated_for" json:"generated_for"`
	EnforcementMode     string                     `yaml:"enforcement_mode" json:"enforcement_mode"`
	CrossCallTaintGuard *bool                      `yaml:"cross_call_taint_guard,omitempty" json:"cross_call_taint_guard,omitempty"`
	SandboxTarget       string                     `yaml:"sandbox_target,omitempty" json:"sandbox_target,omitempty"`
	AllowNetwork        bool                       `yaml:"allow_network" json:"allow_network"`
	AllowedWorkspaces   []string                   `yaml:"allowed_workspaces,omitempty" json:"allowed_workspaces,omitempty"`
	AllowedTools        []string                   `yaml:"allowed_tools,omitempty" json:"allowed_tools,omitempty"`
	DeniedTools         []string                   `yaml:"denied_tools,omitempty" json:"denied_tools,omitempty"`
	AllowedDomains      []string                   `yaml:"allowed_domains,omitempty" json:"allowed_domains,omitempty"`
	AllowedRecipients   []string                   `yaml:"allowed_recipients,omitempty" json:"allowed_recipients,omitempty"`
	PrivilegePolicy     *privpolicy.CompiledPolicy `yaml:"-" json:"privilege_policy,omitempty"`
}

// LoadPolicyFile reads and validates either a v1.1 LeastPrivilegePolicy or a v2.0.0
// `tricut.privilege/v2` Progent-style CompiledPolicy YAML/JSON file for runtime enforcement.
func LoadPolicyFile(path string) (RuntimePolicyFile, error) {
	clean := strings.TrimSpace(path)
	if clean == "" {
		return RuntimePolicyFile{}, fmt.Errorf("empty --policy-file path")
	}
	raw, err := os.ReadFile(clean)
	if err != nil {
		return RuntimePolicyFile{}, fmt.Errorf("read policy file %s: %w", clean, err)
	}
	if privpolicy.IsPrivilegePolicyBytes(raw) {
		pp, err := privpolicy.ParsePolicy(raw)
		if err != nil {
			return RuntimePolicyFile{}, fmt.Errorf("parse privilege policy %s: %w", clean, err)
		}
		taintGuard := pp.CrossCallTaintGuard
		return RuntimePolicyFile{
			Schema:              pp.Schema,
			Version:             pp.Version,
			GeneratedFor:        pp.GeneratedFor,
			EnforcementMode:     pp.EnforcementMode,
			CrossCallTaintGuard: &taintGuard,
			SandboxTarget:       pp.SandboxTarget,
			AllowNetwork:        pp.AllowNetwork,
			AllowedWorkspaces:   append([]string(nil), pp.AllowedWorkspaces...),
			AllowedDomains:      append([]string(nil), pp.AllowedDomains...),
			AllowedRecipients:   append([]string(nil), pp.AllowedRecipients...),
			PrivilegePolicy:     &pp,
		}, nil
	}
	// Fail closed if the policy declares an unknown schema or contains v2-only privilege fields
	// (`rules`, `default_effect`, `monotonic_lock`) without valid `schema: tricut.privilege/v2`.
	var probe map[string]any
	if err := yaml.Unmarshal(raw, &probe); err != nil {
		return RuntimePolicyFile{}, fmt.Errorf("parse policy file %s: %w", clean, err)
	}
	if rawSchema, ok := probe["schema"]; ok {
		if s := strings.TrimSpace(fmt.Sprintf("%v", rawSchema)); s != "" && !strings.EqualFold(s, privpolicy.SchemaVersion) {
			return RuntimePolicyFile{}, fmt.Errorf("unsupported policy schema %q in %s (expected %q or omit schema for v1.1)", s, clean, privpolicy.SchemaVersion)
		}
	}
	for _, v2Key := range []string{"rules", "default_effect", "monotonic_lock"} {
		if _, has := probe[v2Key]; has {
			return RuntimePolicyFile{}, fmt.Errorf("policy file %s contains v2 privilege field %q without `schema: %s` (rejected fail-closed)", clean, v2Key, privpolicy.SchemaVersion)
		}
	}
	var pol RuntimePolicyFile
	if err := yaml.Unmarshal(raw, &pol); err != nil {
		return RuntimePolicyFile{}, fmt.Errorf("parse policy file %s: %w", clean, err)
	}
	if mode := strings.ToLower(strings.TrimSpace(pol.EnforcementMode)); mode != "" &&
		mode != "strict" && mode != "audit" && mode != "approve" && mode != "hitl" && mode != "interactive" {
		return RuntimePolicyFile{}, fmt.Errorf("invalid enforcement_mode %q in policy file %s (choose strict|audit|approve)", pol.EnforcementMode, clean)
	}
	return pol, nil
}

// ApplyPolicyFile merges a loaded RuntimePolicyFile into cfg. Explicit CLI flags take precedence
// for Mode (when explicitMode is true) and append onto allow/deny/scope lists without duplicates.
func ApplyPolicyFile(cfg *Config, pol RuntimePolicyFile, explicitMode bool) {
	if cfg == nil {
		return
	}
	if !explicitMode {
		switch strings.ToLower(strings.TrimSpace(pol.EnforcementMode)) {
		case "strict":
			cfg.Mode = ModeStrict
		case "audit":
			cfg.Mode = ModeAudit
		case "approve", "hitl", "interactive":
			cfg.Mode = ModeApprove
		}
	}
	if pol.CrossCallTaintGuard != nil && !*pol.CrossCallTaintGuard {
		cfg.DisableTaint = true
	}
	cfg.AllowedTools = mergeUniqueStrings(pol.AllowedTools, cfg.AllowedTools, true)
	cfg.DenyTools = mergeUniqueStrings(pol.DeniedTools, cfg.DenyTools, true)
	cfg.AllowedWorkspaces = mergeUniqueStrings(pol.AllowedWorkspaces, cfg.AllowedWorkspaces, false)
	cfg.AllowedDomains = mergeUniqueStrings(pol.AllowedDomains, cfg.AllowedDomains, true)
	cfg.AllowedRecipients = mergeUniqueStrings(pol.AllowedRecipients, cfg.AllowedRecipients, true)
	if pol.PrivilegePolicy != nil {
		cp := *pol.PrivilegePolicy
		cfg.PrivilegePolicy = &cp
	}
}

func mergeUniqueStrings(base, extra []string, lowerKey bool) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	add := func(list []string) {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			key := trimmed
			if lowerKey {
				key = strings.ToLower(trimmed)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, trimmed)
		}
	}
	add(base)
	add(extra)
	return out
}

var pathArgKeys = map[string]bool{
	"path":        true,
	"paths":       true,
	"file":        true,
	"files":       true,
	"filepath":    true,
	"file_path":   true,
	"filename":    true,
	"dir":         true,
	"dirpath":     true,
	"dir_path":    true,
	"directory":   true,
	"folder":      true,
	"cwd":         true,
	"root":        true,
	"workspace":   true,
	"base_dir":    true,
	"base_path":   true,
	"target":      true,
	"target_path": true,
	"source":      true,
	"src":         true,
	"dest":        true,
	"destination": true,
	"uri":         true,
	"file_uri":    true,
}

// ExtractAuditHints extracts non-secret, deduplicated scope metadata (external domains, email
// recipients, and safe path prefixes) from an allowed tool call so `tricut policy-gen --from-audit`
// can synthesize fine-grained least-privilege scopes from daily audit traffic.
func ExtractAuditHints(args any, argStr string) (domains, recipients, paths []string) {
	if argStr != "" {
		for _, u := range reExternalURL.FindAllString(argStr, -1) {
			if host := extractURLHost(u); host != "" && !isLoopbackHost(host) {
				if bad, _ := privpolicy.IsPrivateOrMetadataTarget(host); !bad {
					domains = appendUniqueLimited(domains, host, 8)
				}
			}
		}
		for _, em := range reEmailAddr.FindAllString(argStr, -1) {
			recipients = appendUniqueLimited(recipients, strings.ToLower(em), 8)
		}
	}
	for _, p := range extractPathArguments(args) {
		clean := sanitizeObservedPath(p)
		if clean != "" {
			paths = appendUniqueLimited(paths, clean, 8)
		}
	}
	return domains, recipients, paths
}

func appendUniqueLimited(slice []string, val string, limit int) []string {
	if val == "" || len(slice) >= limit {
		return slice
	}
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
}

func sanitizeObservedPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" || len(p) > 260 {
		return ""
	}
	if strings.Contains(p, "://") || strings.Contains(p, "..") || strings.HasPrefix(p, "~") {
		return ""
	}
	if reSensitivePath.MatchString(p) {
		return ""
	}
	return filepath.ToSlash(filepath.Clean(p))
}

func extractPathArguments(v any) []string {
	var out []string
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > 6 || len(out) >= 16 || node == nil {
			return
		}
		switch x := node.(type) {
		case map[string]any:
			for k, val := range x {
				kl := strings.ToLower(strings.TrimSpace(k))
				if pathArgKeys[kl] {
					switch s := val.(type) {
					case string:
						if strings.TrimSpace(s) != "" {
							out = append(out, strings.TrimSpace(s))
						}
					case []any:
						for _, elem := range s {
							if es, ok := elem.(string); ok && strings.TrimSpace(es) != "" {
								out = append(out, strings.TrimSpace(es))
							}
						}
					}
				} else {
					walk(val, depth+1)
				}
			}
		case []any:
			for _, elem := range x {
				walk(elem, depth+1)
			}
		}
	}
	walk(v, 0)
	return out
}

func normalizeWorkspaceRoots(roots []string) []string {
	out := make([]string, 0, len(roots))
	seen := make(map[string]bool, len(roots))
	for _, r := range roots {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		norm := normalizeComparablePath(r)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	return out
}

func normalizeComparablePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	// Normalize both POSIX and Windows separators uniformly so cross-OS tests and configs behave identically.
	s := strings.ReplaceAll(p, `\`, "/")
	if !strings.HasPrefix(s, "/") && !isWindowsDrivePath(s) {
		if abs, err := filepath.Abs(p); err == nil {
			s = strings.ReplaceAll(abs, `\`, "/")
		}
	}
	s = cleanSlashPath(s)
	if isWindowsDrivePath(s) {
		s = strings.ToLower(s[:2]) + s[2:]
		if len(s) == 3 && s[2] == '/' {
			return s // preserve drive root e.g. "c:/"
		}
	}
	if s == "/" {
		return "/"
	}
	return strings.TrimSuffix(s, "/")
}

func cleanSlashPath(s string) string {
	if isWindowsDrivePath(s) {
		drive := s[:2]
		rest := filepath.ToSlash(filepath.Clean("/" + strings.TrimPrefix(s[2:], "/")))
		if rest == "/" {
			return drive + "/"
		}
		return drive + rest
	}
	return filepath.ToSlash(filepath.Clean(s))
}

func isWindowsDrivePath(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) && s[1] == ':'
}

func isAbsoluteAnyOS(s string) bool {
	s = strings.ReplaceAll(strings.TrimSpace(s), `\`, "/")
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") || s == "~" || isWindowsDrivePath(s)
}

func hasPathTraversal(s string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(s), `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func decodeFileURI(raw string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "file:") {
		return "", false, nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", true, fmt.Errorf("file URI contains forbidden NUL byte")
	}
	var rest string
	if strings.HasPrefix(lower, "file://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", true, fmt.Errorf("invalid file URI %q", trimmed)
		}
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			return "", true, fmt.Errorf("remote file:// host %q rejected fail-closed", u.Host)
		}
		rest = u.EscapedPath()
		if rest == "" {
			rest = u.Path
		}
	} else {
		rest = trimmed[len("file:"):]
	}
	for i := 0; i < 5; i++ {
		unescaped, err := url.PathUnescape(rest)
		if err != nil {
			return "", true, fmt.Errorf("malformed percent-encoding in file URI %q", trimmed)
		}
		if unescaped == rest {
			break
		}
		rest = unescaped
	}
	if unescaped, err := url.PathUnescape(rest); err == nil && unescaped != rest {
		return "", true, fmt.Errorf("excessive nested percent-encoding in file URI rejected fail-closed")
	}
	if strings.ContainsRune(rest, '\x00') {
		return "", true, fmt.Errorf("decoded file URI contains forbidden NUL byte")
	}
	if len(rest) >= 4 && rest[0] == '/' && isWindowsDrivePath(rest[1:]) && rest[3] == '/' {
		rest = rest[1:]
	}
	if rest == "" {
		return "/", true, nil
	}
	return rest, true, nil
}

func isWindowsDriveRelative(raw string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")
	if !isWindowsDrivePath(s) {
		return false
	}
	// Valid absolute Windows path is `C:/...` (or bare `C:/`); `C:foo` is drive-relative and ambiguous.
	return len(s) == 2 || s[2] != '/'
}

// checkAllowedWorkspaces enforces workspace path confinement (TRICUT-RT-024) when AllowedWorkspaces is configured.
func checkAllowedWorkspaces(toolName string, args any, allowedRoots []string) (string, string) {
	if len(allowedRoots) == 0 {
		return "", ""
	}
	paths := extractPathArguments(args)
	for _, raw := range paths {
		if strings.ContainsRune(raw, '\x00') {
			return "TRICUT-RT-024", fmt.Sprintf("NUL byte in path %q in tool %q rejected fail-closed", raw, toolName)
		}
		if decoded, isFileURI, err := decodeFileURI(raw); isFileURI {
			if err != nil {
				return "TRICUT-RT-024", fmt.Sprintf("invalid file URI in tool %q: %v", toolName, err)
			}
			raw = decoded
		} else if strings.Contains(raw, "://") {
			continue
		}
		if hasPathTraversal(raw) {
			return "TRICUT-RT-024", fmt.Sprintf("path traversal %q in tool %q escapes allowed workspace policy", raw, toolName)
		}
		if isWindowsDriveRelative(raw) {
			return "TRICUT-RT-024", fmt.Sprintf("ambiguous drive-relative path %q in tool %q is outside allowed workspaces [%s]", raw, toolName, strings.Join(allowedRoots, ", "))
		}
		if strings.HasPrefix(strings.TrimSpace(raw), "~") {
			return "TRICUT-RT-024", fmt.Sprintf("home-directory path %q in tool %q is outside allowed workspaces [%s]", raw, toolName, strings.Join(allowedRoots, ", "))
		}
		if !isAbsoluteAnyOS(raw) {
			// Clean relative path without `..` stays within the active workspace.
			continue
		}
		cand := normalizeComparablePath(raw)
		allowed := false
		for _, root := range allowedRoots {
			if root == "/" || cand == root {
				allowed = true
				break
			}
			if strings.HasSuffix(root, "/") {
				if strings.HasPrefix(cand, root) {
					allowed = true
					break
				}
			} else if strings.HasPrefix(cand, root+"/") {
				allowed = true
				break
			}
		}
		if !allowed {
			return "TRICUT-RT-024", fmt.Sprintf("absolute path %q in tool %q is outside allowed workspaces [%s]", raw, toolName, strings.Join(allowedRoots, ", "))
		}
	}
	return "", ""
}
