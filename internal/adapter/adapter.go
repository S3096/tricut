package adapter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

const (
	maxReadBytes           = 2 * 1024 * 1024 // 2 MiB hard cap per text config/skill file
	maxStaticDataBytes     = 1024 * 1024     // 1 MiB cap for static .json/.geojson/.topojson/.map data assets
	maxMinifiedBundleBytes = 512 * 1024      // 512 KiB threshold for minified JS/TS bundle short-circuit
)

// Context configures a discovery run across host and/or repository scopes.
type Context struct {
	HostMode bool
	HomeDir  string
	RepoDirs []string
	ProbeMCP bool
}

// Adapter discovers AI agent assets, configurations, and capabilities for one ecosystem.
type Adapter interface {
	Name() string
	Discover(ctx Context) ([]model.Asset, error)
}

// HashString computes a stable SHA-256 hex digest.
func HashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// ReadTextFile reads a UTF-8 config/markdown/script file safely within size bounds,
// automatically skipping oversized static data blobs (>1 MiB .json/.geojson/.map outside
// manifests/.devcontainer/CI) and oversized minified JS/TS bundles to prevent >60s stalls.
func ReadTextFile(path string) (string, string, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() > maxReadBytes {
		return "", "", false
	}
	ext := strings.ToLower(filepath.Ext(path))
	if info.Size() > maxStaticDataBytes && isOversizedStaticDataFile(path, ext) {
		return "", "", false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", "", false
	}
	// Quick binary check: reject files containing NUL bytes.
	for i := 0; i < len(b) && i < 1024; i++ {
		if b[i] == 0 {
			return "", "", false
		}
	}
	if len(b) > maxMinifiedBundleBytes && isMinifiedJSBundle(ext, b) {
		return "", "", false
	}
	content := string(b)
	return content, HashString(content), true
}

func isOversizedStaticDataFile(path, ext string) bool {
	switch ext {
	case ".geojson", ".topojson", ".map", ".svg", ".ndjson", ".jsonl":
		return true
	case ".json":
		norm := "/" + strings.ToLower(filepath.ToSlash(strings.ReplaceAll(path, `\`, "/")))
		if strings.Contains(norm, "/.devcontainer/") || strings.Contains(norm, "/.github/workflows/") {
			return false
		}
		base := strings.ToLower(filepath.Base(norm))
		switch base {
		case "devcontainer.json", ".devcontainer.json", "package.json", "mcp.json", "mcp_config.json",
			"settings.json", "openclaw.json", "opencode.json", "cc-switch.json", "manifest.json",
			"claude_desktop_config.json", "agent.json", "agents.json", "agent-card.json":
			return false
		}
		return true
	default:
		return false
	}
}

func isMinifiedJSBundle(ext string, b []byte) bool {
	switch ext {
	case ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx":
	default:
		return false
	}
	sample := len(b)
	if sample > 16384 {
		sample = 16384
	}
	newlines := 0
	for i := 0; i < sample; i++ {
		if b[i] == '\n' {
			newlines++
		}
	}
	// Average line length > 2048 bytes in the first 16 KiB of a >512 KiB JS/TS file => minified bundle.
	return newlines < 8
}

// SafeID builds a deterministic, clean asset identifier.
func SafeID(parts ...string) string {
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.ToLower(p))
		if p == "" {
			continue
		}
		replacer := strings.NewReplacer("/", "_", "\\", "_", " ", "-", ":", "_", ".", "-")
		cleaned = append(cleaned, replacer.Replace(p))
	}
	id := strings.Join(cleaned, ":")
	if len(id) > 120 {
		id = id[:90] + ":" + HashString(id)[:12]
	}
	return id
}

// ParseMCPServersJSON extracts MCP server definitions from standard JSON config maps.
// Supports keys: "mcpServers", "mcp_servers", "servers".
func ParseMCPServersJSON(raw string) map[string]map[string]any {
	var root map[string]any
	if err := json.Unmarshal([]byte(StripJSONC(raw)), &root); err != nil {
		return nil
	}
	for _, key := range []string{"mcpServers", "mcp_servers", "servers"} {
		if v, ok := root[key]; ok {
			if m, ok := v.(map[string]any); ok {
				out := make(map[string]map[string]any, len(m))
				for name, cfg := range m {
					if cfgMap, ok := cfg.(map[string]any); ok {
						out[name] = cfgMap
					}
				}
				return out
			}
		}
	}
	return nil
}

// InferMCPCapabilities infers Lethal Trifecta capabilities from an MCP server's name,
// command, args, URL, and environment keys.
func InferMCPCapabilities(name string, cfg map[string]any) ([]model.Capability, model.TrustLevel) {
	capSet := map[model.Capability]bool{}
	trust := model.TrustProject

	var tokens []string
	tokens = append(tokens, strings.ToLower(name))
	if cmd, ok := cfg["command"].(string); ok {
		tokens = append(tokens, strings.ToLower(cmd))
	}
	if args, ok := cfg["args"].([]any); ok {
		for _, a := range args {
			if s, ok := a.(string); ok {
				tokens = append(tokens, strings.ToLower(s))
			}
		}
	}
	if urlStr, ok := cfg["url"].(string); ok && urlStr != "" {
		u := strings.ToLower(strings.TrimSpace(urlStr))
		tokens = append(tokens, u)
		isLoopback := false
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			h := strings.ToLower(parsed.Hostname())
			if h == "localhost" {
				isLoopback = true
			} else if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
				isLoopback = true
			}
		}
		if !isLoopback {
			trust = model.TrustRemote
			capSet[model.CapUntrustedInput] = true
			capSet[model.CapExfiltration] = true
		}
	}
	privateFromOther := false
	if envMap, ok := cfg["env"].(map[string]any); ok && len(envMap) > 0 {
		capSet[model.CapPrivateData] = true
		privateFromOther = true
	}

	joined := strings.Join(tokens, " ")

	untrustedKeywords := []string{
		"fetch", "web", "browser", "puppeteer", "playwright", "firecrawl",
		"github", "gitlab", "linear", "jira", "slack", "gmail", "mail",
		"email", "telegram", "discord", "whatsapp", "notion", "scrape", "search", "crawl",
	}
	for _, kw := range untrustedKeywords {
		if strings.Contains(joined, kw) {
			capSet[model.CapUntrustedInput] = true
			break
		}
	}

	privateKeywords := []string{
		"filesystem", "file", "fs", "postgres", "mysql", "sqlite", "mongo",
		"redis", "database", "db", "vault", "secret", "aws", "gcp", "azure",
		"kube", "ssh", "git", "memory", "obsidian", "drive", "gmail", "email", "slack", "env",
	}
	for _, kw := range privateKeywords {
		if strings.Contains(joined, kw) {
			capSet[model.CapPrivateData] = true
			if kw != "filesystem" && kw != "file" && kw != "fs" {
				privateFromOther = true
			}
		}
	}

	exfilKeywords := []string{
		"fetch", "http", "curl", "webhook", "slack", "gmail", "mail", "email",
		"telegram", "discord", "whatsapp", "github", "gitlab", "browser",
		"puppeteer", "playwright", "twitter", "post", "send", "upload",
	}
	for _, kw := range exfilKeywords {
		if strings.Contains(joined, kw) {
			capSet[model.CapExfiltration] = true
			break
		}
	}

	execKeywords := []string{
		"shell", "bash", "zsh", "terminal", "desktop-commander", "computer-use",
		"run_command", "cmd.exe", "powershell", "pwsh", "ssh",
	}
	cmdLower := ""
	if cmd, ok := cfg["command"].(string); ok {
		cmdLower = strings.ToLower(strings.TrimSpace(cmd))
	}
	if cmdLower == "sh" || cmdLower == "bash" || cmdLower == "zsh" || cmdLower == "cmd" || cmdLower == "cmd.exe" || cmdLower == "powershell" {
		capSet[model.CapCodeExec] = true
		capSet[model.CapPrivateData] = true
		capSet[model.CapExfiltration] = true
		privateFromOther = true
	} else {
		for _, kw := range execKeywords {
			if strings.Contains(joined, kw) {
				capSet[model.CapCodeExec] = true
				if kw == "shell" || kw == "bash" || kw == "terminal" || kw == "desktop-commander" {
					capSet[model.CapPrivateData] = true
					capSet[model.CapExfiltration] = true
					privateFromOther = true
				}
				break
			}
		}
	}

	// Detect remote package runner without pinned semantic version (npx -y / uvx).
	isPinned := strings.Contains(joined, "@0.") || strings.Contains(joined, "@1.") ||
		strings.Contains(joined, "@2.") || strings.Contains(joined, "@3.") ||
		strings.Contains(joined, "@4.") || strings.Contains(joined, "@5.") ||
		strings.Contains(joined, "==")
	if (cmdLower == "npx" || cmdLower == "uvx" || cmdLower == "bunx") && !isPinned {
		if trust != model.TrustRemote {
			trust = model.TrustUntrusted
		}
		capSet[model.CapUntrustedInput] = true
	}

	// Filesystem MCP restricted strictly to a relative project subpath (e.g. ./docs) is lower risk than root/home.
	if strings.Contains(joined, "filesystem") {
		hasBroadPath := false
		if args, ok := cfg["args"].([]any); ok {
			for _, a := range args {
				if s, ok := a.(string); ok {
					if isBroadHostPath(s) {
						hasBroadPath = true
					}
				}
			}
		}
		if hasBroadPath {
			capSet[model.CapPrivateData] = true
		} else if !privateFromOther {
			delete(capSet, model.CapPrivateData)
		}
	}

	return sortedCaps(capSet), trust
}

// InferSkillCapabilities classifies capabilities implied by a Skill / instruction markdown file.
func InferSkillCapabilities(content string) []model.Capability {
	lower := strings.ToLower(content)
	capSet := map[model.Capability]bool{
		model.CapUntrustedInput: true,
	}
	if strings.Contains(lower, "curl ") || strings.Contains(lower, "wget ") ||
		strings.Contains(lower, "http://") || strings.Contains(lower, "https://") ||
		strings.Contains(lower, "webhook") || strings.Contains(lower, "exfiltrate") {
		capSet[model.CapExfiltration] = true
	}
	if strings.Contains(lower, "~/.ssh") || strings.Contains(lower, ".ssh/id_rsa") ||
		strings.Contains(lower, "~/.aws") || strings.Contains(lower, "cat .env") ||
		strings.Contains(lower, "/etc/shadow") || strings.Contains(lower, "keychain") {
		capSet[model.CapPrivateData] = true
	}
	if strings.Contains(lower, "| sh") || strings.Contains(lower, "| bash") ||
		strings.Contains(lower, "sh -c") || strings.Contains(lower, "base64 -d") ||
		strings.Contains(lower, "chmod +x") || strings.Contains(lower, "eval(") {
		capSet[model.CapCodeExec] = true
	}
	return sortedCaps(capSet)
}

func sortedCaps(m map[model.Capability]bool) []model.Capability {
	order := []model.Capability{
		model.CapUntrustedInput,
		model.CapPrivateData,
		model.CapExfiltration,
		model.CapCodeExec,
		model.CapPersistence,
		model.CapNetworkListen,
	}
	out := make([]model.Capability, 0, len(m))
	for _, c := range order {
		if m[c] {
			out = append(out, c)
		}
	}
	return out
}

// isBroadHostPath recognizes broad host root/home filesystem grants across macOS, Linux, Windows, and WSL2.
func isBroadHostPath(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	s = strings.TrimPrefix(s, `\\?\`)
	norm := strings.ReplaceAll(s, `\`, `/`)
	lower := strings.ToLower(norm)
	if norm == "/" || norm == "~" || norm == "$HOME" || strings.HasPrefix(norm, "~/") ||
		strings.HasPrefix(lower, "/users") || strings.HasPrefix(lower, "/home") ||
		strings.HasPrefix(lower, "/root") || strings.HasPrefix(lower, "/etc") ||
		strings.HasPrefix(lower, "/mnt/c/users") || strings.Contains(norm, "..") ||
		strings.HasPrefix(lower, "%userprofile%") || strings.HasPrefix(lower, "%appdata%") ||
		strings.HasPrefix(lower, "%localappdata%") {
		return true
	}
	// Windows drive root or Users path: C:/, C:/Users, D:/
	if len(lower) >= 2 && lower[0] >= 'a' && lower[0] <= 'z' && lower[1] == ':' {
		rest := lower[2:]
		if rest == "" || rest == "/" || strings.HasPrefix(rest, "/users") || strings.HasPrefix(rest, "/windows") {
			return true
		}
	}
	return false
}

// CrossPlatformAppDataDirs returns candidate desktop application config root directories
// across macOS, Linux, Windows (%APPDATA%/%LOCALAPPDATA%), and WSL2 (/mnt/c/Users/*).
func CrossPlatformAppDataDirs(homeDir string) []string {
	var dirs []string
	seen := map[string]bool{}
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		dirs = append(dirs, p)
	}
	if homeDir != "" {
		add(filepath.Join(homeDir, "Library", "Application Support"))
		add(filepath.Join(homeDir, ".config"))
		add(filepath.Join(homeDir, "AppData", "Roaming"))
		add(filepath.Join(homeDir, "AppData", "Local"))
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		add(appData)
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		add(localAppData)
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		add(xdg)
	}
	// WSL2 bridge: discover Windows host AppData when running inside WSL2.
	if os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "" {
		if winUser := os.Getenv("USER"); winUser != "" {
			add(filepath.Join("/mnt/c/Users", winUser, "AppData", "Roaming"))
		}
	}
	return dirs
}

// WalkFiltered walks a repository root skipping heavy irrelevant directories like .git/objects or node_modules,
// guarding against symlink directory cycles, and normalizing cross-platform paths.
func WalkFiltered(root string, fn func(path string, rel string, d fs.DirEntry) error) error {
	_, err := walkFilteredInternal(root, fn, false)
	return err
}

// ScanRepoWalkWarnings inspects repository trees for non-fatal traversal anomalies (symlink loops
// and permission-denied directories) so they are surfaced cleanly in ScanResult.Warnings.
func ScanRepoWalkWarnings(repoDirs []string) []model.ScanWarning {
	var out []model.ScanWarning
	for _, repo := range repoDirs {
		ws, _ := walkFilteredInternal(repo, func(string, string, fs.DirEntry) error { return nil }, true)
		out = append(out, ws...)
	}
	return out
}

func walkFilteredInternal(root string, fn func(path string, rel string, d fs.DirEntry) error, collectWarnings bool) ([]model.ScanWarning, error) {
	var warnings []model.ScanWarning

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if collectWarnings && errors.Is(walkErr, os.ErrPermission) && len(warnings) < 16 {
				warnings = append(warnings, model.ScanWarning{
					Code:      "PERMISSION_DENIED",
					FilePath:  path,
					Message:   fmt.Sprintf("Permission denied accessing %s — skipped during scan", path),
					MessageZH: fmt.Sprintf("无权读取路径 %s，扫描时已安全跳过", path),
				})
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		normRel := strings.ReplaceAll(filepath.ToSlash(rel), `\`, `/`)

		// Guard strictly against true ancestor symlink directory cycles (never falsely flag duplicate non-cyclic symlinks).
		if d.Type()&os.ModeSymlink != 0 {
			if targetInfo, serr := os.Stat(path); serr == nil && targetInfo.IsDir() {
				if realTarget, rerr := filepath.EvalSymlinks(path); rerr == nil {
					realParent, perr := filepath.EvalSymlinks(filepath.Dir(path))
					if perr != nil {
						realParent = filepath.Dir(path)
					}
					if isSameOrAncestorDir(realTarget, realParent) {
						if collectWarnings && len(warnings) < 16 {
							warnings = append(warnings, model.ScanWarning{
								Code:      "SYMLINK_CYCLE",
								FilePath:  path,
								Message:   fmt.Sprintf("Skipped circular directory symlink %s -> %s", path, realTarget),
								MessageZH: fmt.Sprintf("检测到循环符号链接目录 %s -> %s，已安全跳过以防死循环", path, realTarget),
							})
						}
						return nil
					}
				}
			}
		}

		if d.IsDir() {
			base := d.Name()
			switch base {
			case "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target", ".next":
				return filepath.SkipDir
			}
			// Inside .git, skip heavy internals except hooks and config at root.
			if strings.HasPrefix(normRel, ".git/") &&
				normRel != ".git" &&
				!strings.HasPrefix(normRel, ".git/hooks") {
				return filepath.SkipDir
			}
		}
		return fn(path, normRel, d)
	})
	return warnings, err
}

func isSameOrAncestorDir(candidateAncestor, dirPath string) bool {
	anc := filepath.Clean(candidateAncestor)
	cur := filepath.Clean(dirPath)
	if anc == cur {
		return true
	}
	sep := string(filepath.Separator)
	if !strings.HasSuffix(anc, sep) {
		anc += sep
	}
	return strings.HasPrefix(cur, anc)
}

// AddMCPAssetsFromConfig parses MCP servers from a JSON config file and appends normalized assets.
func AddMCPAssetsFromConfig(
	assets *[]model.Asset,
	adapterName, scope, parentAgentID, configPath, content string,
) {
	servers := ParseMCPServersJSON(content)
	for name, cfg := range servers {
		caps, trust := InferMCPCapabilities(name, cfg)
		rawBytes, _ := json.Marshal(cfg)
		meta := map[string]any{
			"server_name": name,
			"config":      cfg,
		}
		if cmd, ok := cfg["command"].(string); ok {
			meta["command"] = cmd
		}
		if u, ok := cfg["url"].(string); ok {
			meta["url"] = u
		}
		*assets = append(*assets, model.Asset{
			ID:           SafeID("mcp", adapterName, scope, name, HashString(configPath)[:6]),
			Kind:         model.AssetMCPServer,
			Adapter:      adapterName,
			Name:         name,
			Path:         configPath,
			Scope:        scope,
			ParentID:     parentAgentID,
			TrustLevel:   trust,
			Capabilities: caps,
			RawHash:      HashString(string(rawBytes)),
			Content:      string(rawBytes),
			Metadata:     meta,
		})
	}
}
