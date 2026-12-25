package sandbox

import (
	"strings"
)

// WinJobLimits configures OS kernel limits enforced by a Windows Job Object on isolated MCP servers.
type WinJobLimits struct {
	MaxActiveProcesses    uint32
	MaxProcessMemoryBytes uintptr
	KillOnJobClose        bool
	IsolateUI             bool
}

// DefaultWinJobLimits returns conservative zero-trust limits suitable for local MCP servers.
func DefaultWinJobLimits() WinJobLimits {
	return WinJobLimits{
		MaxActiveProcesses:    32,
		MaxProcessMemoryBytes: 512 * 1024 * 1024, // 512 MiB per process
		KillOnJobClose:        true,
		IsolateUI:             true,
	}
}

var sandboxSafeEnvAllowExact = map[string]bool{
	"PATH":                   true,
	"PATHEXT":                true,
	"SYSTEMROOT":             true,
	"SYSTEMDRIVE":            true,
	"WINDIR":                 true,
	"COMSPEC":                true,
	"TEMP":                   true,
	"TMP":                    true,
	"HOME":                   true,
	"HOMEDRIVE":              true,
	"HOMEPATH":               true,
	"USERPROFILE":            true,
	"USERNAME":               true,
	"APPDATA":                true,
	"LOCALAPPDATA":           true,
	"PROGRAMFILES":           true,
	"PROGRAMFILES(X86)":      true,
	"PROGRAMW6432":           true,
	"PROGRAMDATA":            true,
	"COMMONPROGRAMFILES":     true,
	"NUMBER_OF_PROCESSORS":   true,
	"PROCESSOR_ARCHITECTURE": true,
	"OS":                     true,
	"LANG":                   true,
	"LC_ALL":                 true,
	"TERM":                   true,
	"COLORTERM":              true,
	"NODE_ENV":               true,
	"PYTHONUTF8":             true,
	"PYTHONIOENCODING":       true,
	"GOPATH":                 true,
	"GOROOT":                 true,
}

var sandboxSecretEnvPrefixes = []string{
	"AWS_",
	"AZURE_",
	"GCP_",
	"GOOGLE_CLOUD_",
	"GOOGLE_APPLICATION_",
	"OPENAI_",
	"ANTHROPIC_",
	"GEMINI_",
	"DEEPSEEK_",
	"GITHUB_",
	"GH_",
	"GITLAB_",
	"NPM_",
	"NPM_CONFIG_",
	"PYPI_",
	"STRIPE_",
	"SLACK_",
	"FEISHU_",
	"DINGTALK_",
	"WECOM_",
	"DOCKER_AUTH",
	"KUBECONFIG",
	"VAULT_",
	"SSH_AUTH_SOCK",
	"HF_TOKEN",
	"HUGGINGFACE_",
	"PGPASSWORD",
	"MYSQL_PWD",
	"DATABASE_URL",
	"REDIS_URL",
	"MONGODB_URI",
	"CONNECTION_STRING",
}

var sandboxSecretEnvSuffixes = []string{
	"_SECRET",
	"_SECRETS",
	"_TOKEN",
	"_API_KEY",
	"_APIKEY",
	"_ACCESS_KEY",
	"_PRIVATE_KEY",
	"_PASSWORD",
	"_PASSWD",
	"_CREDENTIAL",
	"_CREDENTIALS",
	"_PAT",
	"_WEBHOOK",
	"_AUTH",
}

// SanitizeSandboxEnv removes sensitive host credential environment variables before launching
// an isolated child MCP server, preventing accidental secret theft via os.environ / process.env.
func SanitizeSandboxEnv(baseEnv []string, workspaceDir string) []string {
	out := make([]string, 0, len(baseEnv)+2)
	for _, entry := range baseEnv {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(entry[:eq])
		upper := strings.ToUpper(key)
		if upper == "TRICUT_SANDBOX" || upper == "TRICUT_WORKSPACE" {
			continue
		}
		if isSensitiveEnvKey(upper) {
			continue
		}
		out = append(out, entry)
	}
	out = append(out, "TRICUT_SANDBOX=winjob")
	if strings.TrimSpace(workspaceDir) != "" {
		out = append(out, "TRICUT_WORKSPACE="+workspaceDir)
	}
	return out
}

func isSensitiveEnvKey(upper string) bool {
	if upper == "" {
		return true
	}
	if sandboxSafeEnvAllowExact[upper] || strings.HasPrefix(upper, "TRICUT_") {
		return false
	}
	for _, p := range sandboxSecretEnvPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	for _, s := range sandboxSecretEnvSuffixes {
		if strings.HasSuffix(upper, s) {
			return true
		}
	}
	return false
}
