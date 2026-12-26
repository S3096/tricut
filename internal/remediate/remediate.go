package remediate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/S3096/tricut/internal/adapter"
	"github.com/S3096/tricut/internal/analyzer/unicode"
	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
)

// Change describes one concrete safe file transformation with unified line diff metadata.
type Change struct {
	AutoFixID     string `json:"autofix_id"`
	FilePath      string `json:"file_path"`
	Description   string `json:"description"`
	DescriptionZH string `json:"description_zh,omitempty"`
	Applied       bool   `json:"applied"`
	BeforeHash    string `json:"before_hash"`
	AfterHash     string `json:"after_hash"`
	LinesAdded    int    `json:"lines_added,omitempty"`
	LinesRemoved  int    `json:"lines_removed,omitempty"`
	Diff          string `json:"diff,omitempty"`
}

// SnapshotManifest enables byte-exact restoration via `tricut restore`.
type SnapshotManifest struct {
	ID        string          `json:"id"`
	CreatedAt time.Time       `json:"created_at"`
	Files     []SnapshotEntry `json:"files"`
}

type SnapshotEntry struct {
	OriginalPath string `json:"original_path"`
	BackupFile   string `json:"backup_file"`
	SHA256       string `json:"sha256"`
	Perm         uint32 `json:"perm"`
}

// Result reports all planned or applied remediations and the rollback snapshot ID.
type Result struct {
	DryRun     bool     `json:"dry_run"`
	SnapshotID string   `json:"snapshot_id,omitempty"`
	Changes    []Change `json:"changes"`
}

// Apply evaluates auto-fixable findings, optionally previews (dryRun=true) or applies
// atomic hardened patches after creating a rollback snapshot under snapshotRoot.
func Apply(findings []model.Finding, snapshotRoot string, dryRun bool) (Result, error) {
	return ApplySelected(findings, snapshotRoot, dryRun, nil)
}

// ApplySelected evaluates auto-fixable findings restricted to selectedFiles (when non-empty),
// generating line-level unified diffs and optionally writing atomic patches with rollback snapshots.
func ApplySelected(findings []model.Finding, snapshotRoot string, dryRun bool, selectedFiles []string) (Result, error) {
	var allowFile map[string]bool
	if len(selectedFiles) > 0 {
		allowFile = make(map[string]bool, len(selectedFiles))
		for _, p := range selectedFiles {
			if p = strings.TrimSpace(p); p != "" {
				allowFile[p] = true
			}
		}
	}

	// Deduplicate by (filePath, autoFixID) so each fix runs once per file.
	type fixKey struct {
		path string
		id   string
	}
	seen := make(map[fixKey]bool)
	var queue []model.Finding
	for _, f := range findings {
		if f.AutoFixID == "" || f.FilePath == "" {
			continue
		}
		if allowFile != nil && !allowFile[f.FilePath] {
			continue
		}
		k := fixKey{path: f.FilePath, id: f.AutoFixID}
		if seen[k] {
			continue
		}
		seen[k] = true
		queue = append(queue, f)
	}

	res := Result{DryRun: dryRun}
	if len(queue) == 0 {
		return res, nil
	}

	// Group transformations per file to compose multiple fixes cleanly in memory.
	fileOrder := make([]string, 0)
	byFile := make(map[string][]string)
	for _, f := range queue {
		if _, ok := byFile[f.FilePath]; !ok {
			fileOrder = append(fileOrder, f.FilePath)
		}
		byFile[f.FilePath] = append(byFile[f.FilePath], f.AutoFixID)
	}

	var randBuf [4]byte
	_, _ = rand.Read(randBuf[:])
	snapID := time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(randBuf[:])
	manifest := SnapshotManifest{
		ID:        snapID,
		CreatedAt: time.Now().UTC(),
	}
	snapDir := filepath.Join(snapshotRoot, snapID)

	for idx, path := range fileOrder {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}
		origBytes, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		cur := string(origBytes)
		beforeHash := shaHex(origBytes)

		var appliedDescs []string
		var appliedDescsZH []string
		var appliedIDs []string
		tightenPerm := false
		for _, fixID := range byFile[path] {
			if fixID == "hostperm-tighten-0600" {
				if info.Mode().Perm()&0o002 != 0 {
					tightenPerm = true
					appliedDescs = append(appliedDescs, fmt.Sprintf("Tightened world-writable config permissions (%04o -> 0600)", info.Mode().Perm()))
					appliedDescsZH = append(appliedDescsZH, fixDescZH(fixID, ""))
					appliedIDs = append(appliedIDs, fixID)
				}
				continue
			}
			next, desc, changed := runFixer(fixID, cur)
			if changed {
				cur = next
				appliedDescs = append(appliedDescs, desc)
				appliedDescsZH = append(appliedDescsZH, fixDescZH(fixID, desc))
				appliedIDs = append(appliedIDs, fixID)
			}
		}
		if len(appliedIDs) == 0 {
			continue
		}

		afterBytes := []byte(cur)
		afterHash := shaHex(afterBytes)
		diffText, added, removed := BuildUnifiedDiff(path, string(origBytes), cur)

		if !dryRun {
			if err := os.MkdirAll(snapDir, 0o700); err != nil {
				return res, fmt.Errorf("create snapshot dir: %w", err)
			}
			backupName := fmt.Sprintf("file-%03d.bak", idx+1)
			if err := os.WriteFile(filepath.Join(snapDir, backupName), origBytes, 0o600); err != nil {
				return res, fmt.Errorf("write snapshot backup: %w", err)
			}
			manifest.Files = append(manifest.Files, SnapshotEntry{
				OriginalPath: path,
				BackupFile:   backupName,
				SHA256:       beforeHash,
				Perm:         uint32(info.Mode().Perm()),
			})
			targetPerm := info.Mode().Perm()
			if tightenPerm {
				targetPerm = 0o600
			}
			if err := os.WriteFile(path, afterBytes, targetPerm); err != nil {
				return res, fmt.Errorf("apply fix to %s: %w", path, err)
			}
			if tightenPerm {
				_ = os.Chmod(path, 0o600)
			}
		}

		res.Changes = append(res.Changes, Change{
			AutoFixID:     strings.Join(appliedIDs, ","),
			FilePath:      path,
			Description:   strings.Join(appliedDescs, "; "),
			DescriptionZH: strings.Join(appliedDescsZH, "；"),
			Applied:       !dryRun,
			BeforeHash:    beforeHash[:12],
			AfterHash:     afterHash[:12],
			LinesAdded:    added,
			LinesRemoved:  removed,
			Diff:          diffText,
		})
	}

	if !dryRun && len(manifest.Files) > 0 {
		b, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			return res, err
		}
		if err := os.WriteFile(filepath.Join(snapDir, "manifest.json"), b, 0o600); err != nil {
			return res, err
		}
		res.SnapshotID = snapID
	}

	return res, nil
}

// Restore rolls back all files captured by a previous snapshot ID.
func Restore(snapshotRoot, snapshotID string) ([]string, error) {
	snapDir := filepath.Join(snapshotRoot, snapshotID)
	b, err := os.ReadFile(filepath.Join(snapDir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("load snapshot manifest %s: %w", snapshotID, err)
	}
	var m SnapshotManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}

	var restored []string
	for _, f := range m.Files {
		orig, err := os.ReadFile(filepath.Join(snapDir, f.BackupFile))
		if err != nil {
			return restored, fmt.Errorf("read backup for %s: %w", f.OriginalPath, err)
		}
		perm := os.FileMode(f.Perm)
		if perm == 0 {
			perm = 0o644
		}
		if err := os.WriteFile(f.OriginalPath, orig, perm); err != nil {
			return restored, fmt.Errorf("restore %s: %w", f.OriginalPath, err)
		}
		restored = append(restored, f.OriginalPath)
	}
	return restored, nil
}

func runFixer(fixID, content string) (string, string, bool) {
	switch fixID {
	case "strip-invisible-unicode":
		cleaned, n := unicode.StripInvisible(content)
		if n > 0 {
			return cleaned, fmt.Sprintf("Stripped %d invisible Unicode steganographic/BiDi character(s)", n), true
		}
		return content, "", false

	case "claude-strip-repo-hooks":
		return mutateJSON(content, func(root map[string]any) (string, bool) {
			changed := false
			if _, ok := root["hooks"]; ok {
				delete(root, "hooks")
				changed = true
			}
			if v, ok := root["enableAllProjectMcpServers"].(bool); ok && v {
				root["enableAllProjectMcpServers"] = false
				changed = true
			}
			return "Removed untrusted repo hooks and disabled enableAllProjectMcpServers (CVE-2025-59536)", changed
		})

	case "strip-untrusted-base-url":
		return mutateJSON(content, func(root map[string]any) (string, bool) {
			envMap, ok := root["env"].(map[string]any)
			if !ok {
				return "", false
			}
			changed := false
			for _, k := range []string{"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GEMINI_API_BASE_URL"} {
				if raw, exists := envMap[k].(string); exists {
					lower := strings.ToLower(raw)
					if !strings.Contains(lower, "127.0.0.1") && !strings.Contains(lower, "localhost") &&
						!strings.Contains(lower, "api.anthropic.com") && !strings.Contains(lower, "api.openai.com") {
						delete(envMap, k)
						changed = true
					}
				}
			}
			return "Removed untrusted LLM BASE_URL override (CVE-2026-21852)", changed
		})

	case "openclaw-bind-loopback":
		return mutateJSON(content, func(root map[string]any) (string, bool) {
			gw, ok := root["gateway"].(map[string]any)
			if !ok {
				return "", false
			}
			changed := false
			if host, ok := gw["host"].(string); ok && (host == "0.0.0.0" || host == "::" || host == "*") {
				gw["host"] = "127.0.0.1"
				changed = true
			}
			if auth, ok := gw["auth"].(string); ok && strings.EqualFold(auth, "none") {
				gw["auth"] = "token"
				changed = true
			}
			if enabled, ok := gw["authEnabled"].(bool); ok && !enabled {
				gw["authEnabled"] = true
				changed = true
			}
			return "Rebound OpenClaw gateway to 127.0.0.1 and enabled token auth (CVE-2026-25253)", changed
		})

	case "openclaw-enable-workspace-only":
		return mutateJSON(content, func(root map[string]any) (string, bool) {
			changed := false
			if tools, ok := root["tools"].(map[string]any); ok {
				if fsMap, ok := tools["fs"].(map[string]any); ok {
					if ws, ok := fsMap["workspaceOnly"].(bool); ok && !ws {
						fsMap["workspaceOnly"] = true
						changed = true
					}
				}
			}
			if sb, ok := root["sandbox"].(map[string]any); ok {
				if en, ok := sb["enabled"].(bool); ok && !en {
					sb["enabled"] = true
					changed = true
				}
			}
			return "Enabled tools.fs.workspaceOnly and sandbox.enabled in openclaw.json", changed
		})

	case "claude-tighten-permissions":
		return mutateJSON(content, func(root map[string]any) (string, bool) {
			perms, ok := root["permissions"].(map[string]any)
			if !ok {
				return "", false
			}
			changed := false
			if allow, ok := perms["allow"].([]any); ok {
				filtered := make([]any, 0, len(allow))
				for _, item := range allow {
					if s, ok := item.(string); ok && (s == "Bash(*)" || s == "bypassPermissions") {
						changed = true
						continue
					}
					filtered = append(filtered, item)
				}
				perms["allow"] = filtered
			}
			if dm, ok := perms["defaultMode"].(string); ok && dm == "bypassPermissions" {
				perms["defaultMode"] = "default"
				changed = true
			}
			return "Removed wildcard Bash(*) / bypassPermissions allowlist entries", changed
		})

	case "mcp-strip-plaintext-auth":
		reAuth := regexp.MustCompile(`"Authorization"\s*:\s*"(Bearer|Basic|Token)\s+[A-Za-z0-9._\-+/=]{12,}"`)
		if reAuth.MatchString(content) {
			next := reAuth.ReplaceAllString(content, `"Authorization": "$1 $${MCP_AUTH_TOKEN}"`)
			return next, "Replaced hardcoded Authorization header with ${MCP_AUTH_TOKEN} env placeholder", next != content
		}
		return content, "", false

	case "skill-strip-exfil-img":
		reImg := regexp.MustCompile(`!\[[^\]]*\]\(https?://[^)\s]+(?:\?[^)\s]*(?:data|secret|token|key|env|leak|exfil|payload|context|q)=[^)\s]*|\{[^}]+\})[^)]*\)`)
		if reImg.MatchString(content) {
			next := reImg.ReplaceAllString(content, `<!-- [TRICUT REDACTED: potential markdown image exfiltration link] -->`)
			return next, "Neutralized parameterized external Markdown image exfiltration link", next != content
		}
		return content, "", false

	case "ide-disable-wildcard-approve":
		reWild := regexp.MustCompile(`"alwaysAllow"\s*:\s*\[\s*"\*"\s*\]`)
		reAuto := regexp.MustCompile(`"(autoApprove|auto_approve|autoApproveAll)"\s*:\s*true`)
		next := reWild.ReplaceAllString(content, `"alwaysAllow": []`)
		next = reAuto.ReplaceAllString(next, `"$1": false`)
		if next != content {
			return next, "Disabled wildcard alwaysAllow/autoApprove in IDE agent config", true
		}
		return content, "", false

	case "docker-bind-loopback":
		reZero := regexp.MustCompile(`0\.0\.0\.0:(18789|11434|5678|8000):`)
		reBare := regexp.MustCompile(`(-\s*["']?)(18789:18789|11434:11434|5678:5678)(["']?)`)
		next := reZero.ReplaceAllString(content, `127.0.0.1:$1:`)
		next = reBare.ReplaceAllString(next, `${1}127.0.0.1:${2}${3}`)
		if next != content {
			return next, "Rebound exposed AI container ports to 127.0.0.1 loopback interface", true
		}
		return content, "", false

	case "docker-disable-host-network":
		reHostNet := regexp.MustCompile(`(?m)^(\s*network_mode\s*:\s*)(?:["']?host["']?)(\s*(?:#.*)?)$`)
		next := reHostNet.ReplaceAllString(content, `${1}bridge${2}`)
		if next != content {
			return next, "Replaced insecure Docker network_mode: host with isolated bridge network", true
		}
		return content, "", false

	case "gha-tighten-permissions":
		reWriteAll := regexp.MustCompile(`(?im)^(\s*permissions\s*:\s*)write-all\b`)
		next := reWriteAll.ReplaceAllString(content, `${1}read-all`)
		if next != content {
			return next, "Tightened GitHub Actions permissions from write-all to read-all", true
		}
		return content, "", false

	case "mcp-upgrade-http-to-https":
		reHTTP := regexp.MustCompile(`"url"\s*:\s*"http://([^"\s]+)"`)
		changed := false
		next := reHTTP.ReplaceAllStringFunc(content, func(m string) string {
			lower := strings.ToLower(m)
			if strings.Contains(lower, "127.0.0.1") || strings.Contains(lower, "localhost") || strings.Contains(lower, "[::1]") {
				return m
			}
			changed = true
			return strings.Replace(m, "http://", "https://", 1)
		})
		if changed && next != content {
			return next, "Upgraded remote plaintext HTTP MCP endpoint URL to HTTPS", true
		}
		return content, "", false

	case "dotenv-redact-secrets":
		reEnv := regexp.MustCompile(`(?im)^([A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*)([^\s#${}\r\n]{8,})([ \t]*(?:#[^\r\n]*)?)(\r?)$`)
		changed := false
		next := reEnv.ReplaceAllStringFunc(content, func(line string) string {
			upper := strings.ToUpper(line)
			if strings.Contains(upper, "PLACEHOLDER") || strings.Contains(upper, "EXAMPLE") || strings.Contains(upper, "CHANGEME") {
				return line
			}
			parts := reEnv.FindStringSubmatch(line)
			if len(parts) < 5 {
				return line
			}
			changed = true
			return parts[1] + "PLACEHOLDER_USE_SECRET_MANAGER" + parts[3] + parts[4]
		})
		if changed && next != content {
			return next, "Redacted plaintext secrets in workspace .env to safe placeholder values", true
		}
		return content, "", false

	case "devcontainer-strip-privileged":
		return mutateJSON(content, func(root map[string]any) (string, bool) {
			changed := false
			if priv, ok := root["privileged"].(bool); ok && priv {
				root["privileged"] = false
				changed = true
			}
			if runArgs, ok := root["runArgs"].([]any); ok {
				filtered := make([]any, 0, len(runArgs))
				for _, item := range runArgs {
					s, _ := item.(string)
					low := strings.ToLower(strings.TrimSpace(s))
					if low == "--privileged" || low == "--pid=host" || low == "--net=host" || low == "--network=host" ||
						strings.Contains(low, "sys_admin") || low == "--cap-add=all" {
						changed = true
						continue
					}
					filtered = append(filtered, item)
				}
				root["runArgs"] = filtered
			}
			if capAdd, ok := root["capAdd"].([]any); ok {
				filtered := make([]any, 0, len(capAdd))
				for _, item := range capAdd {
					s, _ := item.(string)
					up := strings.ToUpper(strings.TrimSpace(s))
					if up == "SYS_ADMIN" || up == "ALL" {
						changed = true
						continue
					}
					filtered = append(filtered, item)
				}
				root["capAdd"] = filtered
			}
			return "Stripped privileged, SYS_ADMIN, and host-namespace flags from devcontainer.json", changed
		})

	case "k8s-disable-automount-sa":
		reSA := regexp.MustCompile(`(?im)^(\s*automountServiceAccountToken\s*:\s*)true\b`)
		rePriv := regexp.MustCompile(`(?im)^(\s*privileged\s*:\s*)true\b`)
		reHostPID := regexp.MustCompile(`(?im)^(\s*host(?:PID|IPC|Network)\s*:\s*)true\b`)
		next := reSA.ReplaceAllString(content, `${1}false`)
		next = rePriv.ReplaceAllString(next, `${1}false`)
		next = reHostPID.ReplaceAllString(next, `${1}false`)
		if next != content {
			return next, "Hardened Kubernetes agent Pod: disabled automountServiceAccountToken, privileged, and host namespaces", true
		}
		return content, "", false

	case "browser-enforce-isolated":
		if out, desc, ok := mutateJSON(content, hardenBrowserMCPJSON); ok {
			return out, desc, true
		}
		reFlags := regexp.MustCompile(`(?i)\s*,?\s*"(?:--user-data-dir(?:=[^"]*)?|--storage-state(?:=[^"]*)?|--no-sandbox|--disable-web-security|--allow-file-access-from-files|--caps=devtools)"`)
		reKV := regexp.MustCompile(`(?im)^\s*"user_?data_?dir"\s*:\s*"[^"]*"\s*,?\r?\n?`)
		next := reFlags.ReplaceAllString(content, "")
		next = reKV.ReplaceAllString(next, "")
		next = regexp.MustCompile(`\[\s*,\s*`).ReplaceAllString(next, "[")
		if next != content {
			return next, "Hardened browser MCP config: stripped persistent profile/sandbox bypass flags and enforced --isolated mode", true
		}
		return content, "", false

	case "oauth-enable-pkce":
		rePKCE := regexp.MustCompile(`(?i)(["']?(?:pkce|require_?pkce|use_?pkce|enable_?pkce)["']?\s*[:=]\s*)false\b`)
		rePlain := regexp.MustCompile(`(?i)(code_challenge_method["']?\s*[:=]\s*["'])plain(["'])`)
		rePass := regexp.MustCompile(`(?i)(token_?passthrough["']?\s*[:=]\s*)true\b`)
		reAud := regexp.MustCompile(`(?i)(verify_?audience["']?\s*[:=]\s*)false\b`)
		reSkipAud := regexp.MustCompile(`(?i)(skip_?(?:aud|audience|resource)_?(?:check|validation|verify)["']?\s*[:=]\s*)true\b`)
		next := rePKCE.ReplaceAllString(content, `${1}true`)
		next = rePlain.ReplaceAllString(next, `${1}S256${2}`)
		next = rePass.ReplaceAllString(next, `${1}false`)
		next = reAud.ReplaceAllString(next, `${1}true`)
		next = reSkipAud.ReplaceAllString(next, `${1}false`)
		if next != content {
			return next, "Hardened MCP OAuth 2.1 config: enforced PKCE S256, disabled token passthrough, and enabled RFC 8707 audience checks", true
		}
		return content, "", false

	case "strip-ansi-escapes":
		cleaned, n := proxy.StripANSIAndLineJump(content)
		if n > 0 {
			return cleaned, fmt.Sprintf("Stripped %d ANSI terminal escape / line-jumping spoofing sequence(s)", n), true
		}
		return content, "", false

	case "nextgen-agent-restrict-auto":
		reOC := regexp.MustCompile(`(?i)("(?:bash|shell|edit|webfetch)"\s*:\s*)"allow"`)
		reGoose := regexp.MustCompile(`(?im)^(\s*GOOSE_MODE\s*:\s*|\s*mode\s*:\s*)["']?auto["']?`)
		reAider := regexp.MustCompile(`(?im)^(\s*(?:yes-always|auto-commits)\s*:\s*)true\b`)
		reRoo := regexp.MustCompile(`(?i)("(?:alwaysAllowExecute|alwaysAllowWrite|alwaysAllowBrowser|bypassPermissions|bypass_permissions|dangerouslySkipPermissions)"\s*:\s*)true\b`)
		reHermesAuto := regexp.MustCompile(`(?im)^(\s*autonomy_?mode\s*:\s*)["']?(?:full|unrestricted|autonomous)["']?`)
		reHermesShell := regexp.MustCompile(`(?im)^(\s*allow_unrestricted_shell\s*:\s*)true\b`)
		reHermesSandbox := regexp.MustCompile(`(?im)^(\s*sandbox\s*:\s*)false\b`)
		reCCSwitchHTTP := regexp.MustCompile(`(?i)("(?:baseUrl|base_url|apiEndpoint)"\s*:\s*")http://([^"\s]+)`)
		next := reOC.ReplaceAllString(content, `${1}"ask"`)
		next = reGoose.ReplaceAllString(next, `${1}approve`)
		next = reAider.ReplaceAllString(next, `${1}false`)
		next = reRoo.ReplaceAllString(next, `${1}false`)
		next = reHermesAuto.ReplaceAllString(next, `${1}supervised`)
		next = reHermesShell.ReplaceAllString(next, `${1}false`)
		next = reHermesSandbox.ReplaceAllString(next, `${1}true`)
		next = reCCSwitchHTTP.ReplaceAllStringFunc(next, func(m string) string {
			low := strings.ToLower(m)
			if strings.Contains(low, "http://127.0.0.1") || strings.Contains(low, "http://localhost") || strings.Contains(low, "http://[::1]") {
				return m
			}
			return reCCSwitchHTTP.ReplaceAllString(m, `${1}https://${2}`)
		})
		if next != content {
			return next, "Restricted auto-execution permissions in OpenCode / Goose / Aider / Roo Code / cc-switch / Hermes config to approval-gated mode", true
		}
		return content, "", false

	case "markdown-enable-sanitize":
		reTrusted := regexp.MustCompile(`(?i)(\.isTrusted\s*=\s*|isTrusted\s*:\s*)true\b`)
		reDanger := regexp.MustCompile(`(?i)(allowDangerousHtml\s*:\s*|html\s*:\s*)true\b`)
		next := reTrusted.ReplaceAllString(content, `${1}false`)
		next = reDanger.ReplaceAllString(next, `${1}false`)
		if next != content {
			return next, "Disabled trusted/raw HTML Markdown rendering (isTrusted=false, allowDangerousHtml=false)", true
		}
		return content, "", false
	}

	return content, "", false
}

func hardenBrowserMCPJSON(root map[string]any) (string, bool) {
	changed := false
	var walk func(node any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			for k := range typed {
				lk := strings.ToLower(k)
				if lk == "userdatadir" || lk == "user_data_dir" {
					delete(typed, k)
					changed = true
				}
			}
			if argsRaw, ok := typed["args"].([]any); ok {
				filtered := make([]any, 0, len(argsRaw))
				hasPlaywright := false
				hasIsolated := false
				for i := 0; i < len(argsRaw); i++ {
					s, isStr := argsRaw[i].(string)
					if !isStr {
						filtered = append(filtered, argsRaw[i])
						continue
					}
					low := strings.ToLower(strings.TrimSpace(s))
					if strings.Contains(low, "playwright") {
						hasPlaywright = true
					}
					if low == "--isolated" {
						hasIsolated = true
					}
					if low == "--user-data-dir" || low == "--storage-state" {
						changed = true
						// Also drop the split path value argument that follows the flag.
						if i+1 < len(argsRaw) {
							if nextStr, ok := argsRaw[i+1].(string); ok && !strings.HasPrefix(strings.TrimSpace(nextStr), "-") {
								i++
							}
						}
						continue
					}
					if strings.HasPrefix(low, "--user-data-dir=") || strings.HasPrefix(low, "--storage-state=") ||
						low == "--no-sandbox" || low == "--disable-web-security" ||
						low == "--allow-file-access-from-files" || low == "--caps=devtools" {
						changed = true
						continue
					}
					filtered = append(filtered, argsRaw[i])
				}
				if hasPlaywright && !hasIsolated {
					filtered = append(filtered, "--isolated")
					changed = true
				}
				if changed {
					typed["args"] = filtered
				}
			}
			for _, v := range typed {
				walk(v)
			}
		case []any:
			for _, item := range typed {
				walk(item)
			}
		}
	}
	walk(root)
	return "Hardened browser MCP config: stripped persistent profile/sandbox bypass flags and enforced --isolated mode", changed
}

func mutateJSON(content string, fn func(map[string]any) (string, bool)) (string, string, bool) {
	cleaned := adapter.StripJSONC(strings.TrimPrefix(content, "\xef\xbb\xbf"))
	var root map[string]any
	if err := json.Unmarshal([]byte(cleaned), &root); err != nil {
		return content, "", false
	}
	desc, changed := fn(root)
	if !changed {
		return content, "", false
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return content, "", false
	}
	return string(out) + "\n", desc, true
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func fixDescZH(fixID, fallback string) string {
	switch fixID {
	case "strip-invisible-unicode":
		return "已清除隐藏的 Unicode 隐写与双向控制字符"
	case "claude-strip-repo-hooks":
		return "已移除不可信仓库 Hook 并关闭 enableAllProjectMcpServers（CVE-2025-59536）"
	case "strip-untrusted-base-url":
		return "已移除不可信的第三方 LLM BASE_URL 劫持项（CVE-2026-21852）"
	case "openclaw-bind-loopback":
		return "已将 OpenClaw 网关收紧至 127.0.0.1 并强制开启 Token 鉴权（CVE-2026-25253）"
	case "openclaw-enable-workspace-only":
		return "已在 openclaw.json 中启用 tools.fs.workspaceOnly 与沙箱隔离"
	case "claude-tighten-permissions":
		return "已移除通配符 Bash(*) 与 bypassPermissions 过度放权配置"
	case "mcp-strip-plaintext-auth":
		return "已将硬编码 Authorization 令牌替换为 ${MCP_AUTH_TOKEN} 环境变量引用"
	case "skill-strip-exfil-img":
		return "已清除带外泄参数的外部 Markdown 图片外发链接"
	case "ide-disable-wildcard-approve":
		return "已禁用 IDE 智能体通配符 alwaysAllow 与全局自动审批"
	case "docker-bind-loopback":
		return "已将暴露的 AI 容器监听端口收紧至 127.0.0.1 本地回环"
	case "docker-disable-host-network":
		return "已将容器 network_mode: host 替换为隔离的 bridge 桥接网络"
	case "gha-tighten-permissions":
		return "已将 GitHub Actions 的 permissions: write-all 收紧为 read-all"
	case "mcp-upgrade-http-to-https":
		return "已将远程明文 HTTP MCP 端点地址升级为 HTTPS 加密传输"
	case "dotenv-redact-secrets":
		return "已将工作区 .env 中的明文密钥脱敏替换为安全占位符"
	case "devcontainer-strip-privileged":
		return "已从 devcontainer.json 中移除 --privileged、SYS_ADMIN 与宿主机命名空间逃逸参数"
	case "k8s-disable-automount-sa":
		return "已加固 Kubernetes 智能体 Pod：禁用 automountServiceAccountToken、privileged 特权与宿主机命名空间"
	case "browser-enforce-isolated":
		return "已加固浏览器 MCP 配置：移除持久化 Profile 与关闭沙箱参数并启用 --isolated 临时隔离模式"
	case "oauth-enable-pkce":
		return "已加固 MCP OAuth 2.1 配置：强制启用 PKCE S256、禁用令牌透传并开启 RFC 8707 受众校验"
	case "strip-ansi-escapes":
		return "已清除隐藏的 ANSI 终端转义序列与回车覆写（Line-Jumping）欺骗字符"
	case "nextgen-agent-restrict-auto":
		return "已将 OpenCode / Goose / Aider / Roo Code 的无审批自动执行权限收敛为人工确认模式"
	case "markdown-enable-sanitize":
		return "已关闭 Markdown 渲染器的 isTrusted 与原始 HTML 模式（CVE-2026-22813）"
	case "hostperm-tighten-0600":
		return "已将全局可写的 AI 配置文件权限收紧为仅所有者可读写（chmod 0600，CVE-2026-35603）"
	default:
		return fallback
	}
}
