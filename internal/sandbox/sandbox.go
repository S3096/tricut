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
	TargetWinJob   Target = "winjob"   // Windows native Job Object + scrubbed environment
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
	case TargetWinJob:
		return generateWinJob(ws, cmdStr, opts.AllowNetwork, mcpNote, chains), nil
	case TargetDocker:
		return generateDocker(ws, cmdStr, opts.AllowNetwork, mcpNote, chains), nil
	default:
		return GeneratedProfile{}, fmt.Errorf("unsupported sandbox target %q (choose: seatbelt | bwrap | winjob | docker)", opts.Target)
	}
}

func generateSeatbelt(ws, cmdStr string, allowNet bool, mcpNote string, chains int) GeneratedProfile {
	netRule := "(deny network*)"
	netComment := "Outbound network blocked by default (prevents Lethal Trifecta exfiltration)"
	if allowNet {
		netRule = "(allow network-outbound (remote tcp \"*:443\"))\n(allow network-outbound (remote unix-socket))"
		netComment = "Outbound network restricted strictly to HTTPS (443) + local unix sockets"
	}
	cleanWS := strings.NewReplacer("\r", "", "\n", "").Replace(ws)
	escapedWS := strings.ReplaceAll(strings.ReplaceAll(cleanWS, `\`, `\\`), `"`, `\"`)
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

func generateWinJob(ws, cmdStr string, allowNet bool, mcpNote string, chains int) GeneratedProfile {
	netNote := "Layer-7 egress enforced by `tricut proxy` (Windows Job Objects enforce process/memory/UI caps; pair with Windows Firewall or `--sandbox docker` for kernel-level network drop)"
	if allowNet {
		netNote = "Network allowed for MCP runtime; Layer-7 IFC/DLP/allowlist enforced by `tricut proxy`"
	}
	cleanWS := strings.NewReplacer("\r", "", "\n", "").Replace(ws)
	cleanCmd := strings.NewReplacer("\r", "", "\n", "").Replace(cmdStr)
	escapedWS := strings.ReplaceAll(cleanWS, `'`, `''`)
	escapedCmd := strings.ReplaceAll(cleanCmd, `'`, `''`)
	script := fmt.Sprintf(`# ============================================================================
# Tricut Least-Privilege Windows Job Object Sandbox Wrapper (PowerShell)
# Workspace    : %s
# MCP Servers  : %s
# Chains Mitig.: %d Lethal Trifecta chain(s) contained via Job Object + Env Scrub
# Network Note : %s
# Usage        : powershell -NoProfile -ExecutionPolicy Bypass -File tricut-winjob.ps1
# ============================================================================
$ErrorActionPreference = 'Stop'

# 1. Scrub host secret/credential environment variables before spawning child MCP process
$secretPatterns = @(
  '^(AWS|AZURE|GCP|GOOGLE_CLOUD|GOOGLE_APPLICATION|OPENAI|ANTHROPIC|GEMINI|DEEPSEEK|GITHUB|GH|GITLAB|NPM|PYPI|STRIPE|SLACK|FEISHU|DINGTALK|WECOM|VAULT|HUGGINGFACE)_',
  '(_SECRET|_SECRETS|_TOKEN|_API_KEY|_APIKEY|_ACCESS_KEY|_PRIVATE_KEY|_PASSWORD|_PASSWD|_CREDENTIAL|_CREDENTIALS|_PAT|_WEBHOOK|_AUTH)$',
  '^(KUBECONFIG|HF_TOKEN|SSH_AUTH_SOCK)$'
)
Get-ChildItem Env: | ForEach-Object {
  foreach ($pat in $secretPatterns) {
    if ($_.Name -imatch $pat) {
      Remove-Item "Env:$($_.Name)" -ErrorAction SilentlyContinue
      break
    }
  }
}
$env:TRICUT_SANDBOX = 'winjob'
$env:TRICUT_WORKSPACE = '%s'

# 2. Enforce Win32 Job Object limits: ActiveProcess<=32, ProcessMemory<=512MiB, UI/Clipboard Isolation, KillOnJobClose
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class TricutWinJob {
  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    public long PerProcessUserTimeLimit;
    public long PerJobUserTimeLimit;
    public uint LimitFlags;
    public UIntPtr MinimumWorkingSetSize;
    public UIntPtr MaximumWorkingSetSize;
    public uint ActiveProcessLimit;
    public UIntPtr Affinity;
    public uint PriorityClass;
    public uint SchedulingClass;
  }
  [StructLayout(LayoutKind.Sequential)]
  public struct IO_COUNTERS {
    public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
    public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
  }
  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
    public IO_COUNTERS IoInfo;
    public UIntPtr ProcessMemoryLimit;
    public UIntPtr JobMemoryLimit;
    public UIntPtr PeakProcessMemoryUsed;
    public UIntPtr PeakJobMemoryUsed;
  }
  [StructLayout(LayoutKind.Sequential)]
  public struct JOBOBJECT_BASIC_UI_RESTRICTIONS {
    public uint UIRestrictionsClass;
  }

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  public static extern IntPtr CreateJobObjectW(IntPtr attrs, string name);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint len);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [DllImport("kernel32.dll", SetLastError = true)]
  public static extern bool CloseHandle(IntPtr handle);

  public static IntPtr CreateHardenedJob() {
    IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
    if (job == IntPtr.Zero) throw new System.ComponentModel.Win32Exception();
    var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
    ext.BasicLimitInformation.LimitFlags = 0x2000u | 0x0400u | 0x0008u | 0x0100u; // KillOnClose|DieOnUnhandled|ActiveProcess|ProcessMemory
    ext.BasicLimitInformation.ActiveProcessLimit = 32;
    ext.ProcessMemoryLimit = new UIntPtr(512UL * 1024UL * 1024UL);
    int extSize = Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION));
    IntPtr extPtr = Marshal.AllocHGlobal(extSize);
    try {
      Marshal.StructureToPtr(ext, extPtr, false);
      if (!SetInformationJobObject(job, 9, extPtr, (uint)extSize)) throw new System.ComponentModel.Win32Exception();
    } finally { Marshal.FreeHGlobal(extPtr); }

    var ui = new JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass = 0x000000FFu };
    int uiSize = Marshal.SizeOf(typeof(JOBOBJECT_BASIC_UI_RESTRICTIONS));
    IntPtr uiPtr = Marshal.AllocHGlobal(uiSize);
    try {
      Marshal.StructureToPtr(ui, uiPtr, false);
      if (!SetInformationJobObject(job, 4, uiPtr, (uint)uiSize)) throw new System.ComponentModel.Win32Exception();
    } finally { Marshal.FreeHGlobal(uiPtr); }
    return job;
  }
}
"@

$job = [TricutWinJob]::CreateHardenedJob()
try {
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = 'cmd.exe'
  $psi.Arguments = '/c ' + '%s'
  $psi.WorkingDirectory = '%s'
  $psi.UseShellExecute = $false
  $proc = [System.Diagnostics.Process]::Start($psi)
  if (-not [TricutWinJob]::AssignProcessToJobObject($job, $proc.Handle)) {
    $proc.Kill()
    throw 'Failed to assign MCP server process to Windows Job Object'
  }
  $proc.WaitForExit()
  exit $proc.ExitCode
} finally {
  [TricutWinJob]::CloseHandle($job) | Out-Null
}
`, ws, mcpNote, chains, netNote, escapedWS, escapedCmd, escapedWS)

	return GeneratedProfile{
		Target:    TargetWinJob,
		Filename:  "tricut-winjob.ps1",
		Content:   script,
		LaunchCmd: "powershell -NoProfile -ExecutionPolicy Bypass -File tricut-winjob.ps1",
		Summary:   fmt.Sprintf("Windows native Job Object isolation (ActiveProcess<=32, ProcessMemory<=512MiB, UI/Clipboard isolation, KillOnJobClose + scrubbed secret env vars; workspace=%s)", ws),
		SummaryZH: fmt.Sprintf("Windows 原生 Job Object 隔离配置已生成（进程上限 32、单进程内存上限 512MiB、UI/剪贴板隔离、退出强杀子进程树 + 敏感环境变量清洗；工作区=%s）", ws),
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
