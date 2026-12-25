package sandbox

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/S3096/tricut/internal/model"
)

// Target specifies the host OS / container sandbox runtime format to generate.
type Target string

const (
	TargetSeatbelt Target = "seatbelt" // macOS sandbox-exec (.sb)
	TargetBwrap    Target = "bwrap"    // Linux bubblewrap
	TargetDocker   Target = "docker"   // Hardened read-only rootless Docker wrapper
)

// Options controls least-privilege sandbox profile synthesis.
type Options struct {
	Target       Target
	WorkspaceDir string
	Command      string
	AllowNetwork bool
}

// GeneratedProfile contains the synthesized sandbox artifact and ready-to-run command.
type GeneratedProfile struct {
	Target      Target `json:"target"`
	Filename    string `json:"filename"`
	Content     string `json:"content"`
	LaunchCmd   string `json:"launch_cmd"`
	Summary     string `json:"summary"`
	SummaryZH   string `json:"summary_zh"`
}

// Generate synthesizes a least-privilege OS or container sandbox profile tailored to
// the workspace and Tricut's scan results (physically blocking ~/.ssh, ~/.aws, ~/.kube,
// Keychains, .env secrets, and unauthorized egress).
func Generate(opts Options, res model.ScanResult) (GeneratedProfile, error) {
	ws := strings.TrimSpace(opts.WorkspaceDir)
	if ws == "" {
		ws = "."
	}
	absWS, err := filepath.Abs(ws)
	if err == nil {
		ws = absWS
	}
	cmdStr := strings.TrimSpace(opts.Command)
	if cmdStr == "" {
		cmdStr = "npx -y @modelcontextprotocol/server-filesystem@1.0.0 ."
	}

	mcpNames := collectMCPNames(res)
	mcpNote := "none detected"
	if len(mcpNames) > 0 {
		mcpNote = strings.Join(mcpNames, ", ")
	}
	chains := len(res.TrifectaPaths)

	switch opts.Target {
	case TargetSeatbelt, "":
		return generateSeatbelt(ws, cmdStr, opts.AllowNetwork, mcpNote, chains), nil
	case TargetBwrap:
		return generateBwrap(ws, cmdStr, opts.AllowNetwork, mcpNote, chains), nil
	case TargetDocker:
		return generateDocker(ws, cmdStr, opts.AllowNetwork, mcpNote, chains), nil
	default:
		return GeneratedProfile{}, fmt.Errorf("unsupported sandbox target %q (choose: seatbelt | bwrap | docker)", opts.Target)
	}
}

func generateSeatbelt(ws, cmdStr string, allowNet bool, mcpNote string, chains int) GeneratedProfile {
	netRule := "(deny network*)"
	netComment := "Outbound network blocked by default (prevents Lethal Trifecta exfiltration)"
	if allowNet {
		netRule = "(allow network-outbound (remote tcp \"*:443\"))\n(allow network-outbound (remote unix-socket))"
		netComment = "Outbound network restricted strictly to HTTPS (443) + local unix sockets"
	}
	escapedWS := strings.ReplaceAll(strings.ReplaceAll(ws, `\`, `\\`), `"`, `\"`)
	profile := fmt.Sprintf(`;; ============================================================================
;; Tricut Least-Privilege macOS Seatbelt Profile (sandbox-exec)
;; Workspace    : %s
;; MCP Servers  : %s
;; Chains Mitig.: %d Lethal Trifecta chain(s) physically contained
;; Network Mode : %s
;; Usage        : sandbox-exec -f tricut-sandbox.sb %s
;; ============================================================================
(version 1)
(deny default)
(import "bsd.sb")

;; Allow basic process execution & read-only system runtime libraries (Apple Silicon / dyld-safe)
(allow process-exec)
(allow process-fork)
(allow process-info* (target self))
(allow sysctl-read)
(allow mach-lookup)
(allow file-read-metadata)
(allow file-read*
  (subpath "/usr")
  (subpath "/bin")
  (subpath "/sbin")
  (subpath "/System")
  (subpath "/Library/Frameworks")
  (subpath "/opt/homebrew")
  (subpath "/private/var/db")
  (subpath "/private/var/dyld")
  (literal "/dev/null")
  (literal "/dev/urandom")
  (literal "/dev/zero"))

;; Restrict workspace read/write strictly to target project directory + /tmp
(allow file-read* file-write*
  (subpath "%s")
  (subpath "/private/tmp")
  (subpath "/tmp"))

;; Explicitly deny host crown-jewel credentials & .env secret files
(deny file-read* file-write*
  (regex #"^/Users/[^/]+/\.ssh(/|$)")
  (regex #"^/Users/[^/]+/\.aws(/|$)")
  (regex #"^/Users/[^/]+/\.kube(/|$)")
  (regex #"^/Users/[^/]+/\.gnupg(/|$)")
  (regex #"^/Users/[^/]+/\.npmrc$")
  (regex #"^/Users/[^/]+/\.netrc$")
  (regex #"^/Users/[^/]+/Library/Keychains(/|$)")
  (regex #"/\.env(\.[^/]+)?$"))

;; Network egress policy
%s
`, ws, mcpNote, chains, netComment, cmdStr, escapedWS, netRule)

	return GeneratedProfile{
		Target:    TargetSeatbelt,
		Filename:  "tricut-sandbox.sb",
		Content:   profile,
		LaunchCmd: fmt.Sprintf("sandbox-exec -f tricut-sandbox.sb %s", cmdStr),
		Summary:   fmt.Sprintf("macOS Seatbelt profile isolating %s (blocks ~/.ssh, ~/.aws, ~/.kube, Keychains, .env; allowNetwork=%v)", ws, allowNet),
		SummaryZH: fmt.Sprintf("macOS Seatbelt 沙箱配置已生成：将访问锁死在 %s 内并物理屏蔽 ~/.ssh、~/.aws、~/.kube、钥匙串与 .env（允许出网=%v）", ws, allowNet),
	}
}

func generateBwrap(ws, cmdStr string, allowNet bool, mcpNote string, chains int) GeneratedProfile {
	netFlag := "--unshare-net"
	if allowNet {
		netFlag = "--share-net"
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
# ============================================================================
# Tricut Least-Privilege Linux Bubblewrap Sandbox Wrapper
# Workspace    : %s
# MCP Servers  : %s
# Chains Mitig.: %d Lethal Trifecta chain(s) physically contained
# ============================================================================
set -euo pipefail

exec bwrap \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind /etc/resolv.conf /etc/resolv.conf \
  --ro-bind /etc/ssl /etc/ssl \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --tmpfs /home/sandbox \
  --bind %q /workspace \
  --chdir /workspace \
  --setenv HOME /home/sandbox \
  --unshare-user --unshare-pid --unshare-ipc --unshare-uts %s \
  --die-with-parent \
  --new-session \
  -- %s
`, ws, mcpNote, chains, ws, netFlag, cmdStr)

	return GeneratedProfile{
		Target:    TargetBwrap,
		Filename:  "tricut-bwrap.sh",
		Content:   script,
		LaunchCmd: "bash tricut-bwrap.sh",
		Summary:   fmt.Sprintf("Linux Bubblewrap isolation wrapper mounting only %s with empty HOME and namespace isolation (allowNetwork=%v)", ws, allowNet),
		SummaryZH: fmt.Sprintf("Linux Bubblewrap 最小权限隔离脚本已生成：仅挂载 %s、隔离空 HOME 与 PID/IPC/User 命名空间（允许出网=%v）", ws, allowNet),
	}
}

func generateDocker(ws, cmdStr string, allowNet bool, mcpNote string, chains int) GeneratedProfile {
	netFlag := "--network=none"
	if allowNet {
		netFlag = "--network=bridge"
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
# ============================================================================
# Tricut Least-Privilege Hardened Docker Sandbox Wrapper
# Workspace    : %s
# MCP Servers  : %s
# Chains Mitig.: %d Lethal Trifecta chain(s) physically contained
# ============================================================================
set -euo pipefail

exec docker run --rm -i \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user 65534:65534 \
  %s \
  --pids-limit=128 \
  --memory=512m \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -v %q:/workspace:ro \
  -w /workspace \
  node:22-alpine sh -c %q
`, ws, mcpNote, chains, netFlag, ws, cmdStr)

	return GeneratedProfile{
		Target:    TargetDocker,
		Filename:  "tricut-docker-sandbox.sh",
		Content:   script,
		LaunchCmd: "bash tricut-docker-sandbox.sh",
		Summary:   fmt.Sprintf("Hardened read-only rootless Docker wrapper (--cap-drop=ALL, --read-only, UID 65534, allowNetwork=%v)", allowNet),
		SummaryZH: fmt.Sprintf("加固只读无特权 Docker 沙箱启动脚本已生成（--read-only、--cap-drop=ALL、UID 65534，允许出网=%v）", allowNet),
	}
}

func collectMCPNames(res model.ScanResult) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range res.Assets {
		if a.Kind == model.AssetMCPServer && !seen[a.Name] {
			seen[a.Name] = true
			out = append(out, a.Name)
			if len(out) >= 6 {
				break
			}
		}
	}
	return out
}
