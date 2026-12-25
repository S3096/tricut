package sandbox

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/S3096/tricut/internal/model"
	"github.com/S3096/tricut/internal/proxy"
)

// TargetAuto selects the native host OS sandbox automatically (macOS Seatbelt, Linux bwrap, or fallback).
const (
	TargetAuto Target = "auto"
	TargetNone Target = "none"
)

// RunOptions controls unified OS-sandbox + Zero-Trust MCP proxy launching (`tricut run`).
type RunOptions struct {
	Target         Target
	WorkspaceDir   string
	AllowNetwork   bool
	RequireSandbox bool
	Command        []string
	DockerImage    string
}

// LaunchPlan is the concrete, shell-injection-free argv execution plan synthesized by BuildLaunchPlan.
type LaunchPlan struct {
	EffectiveTarget Target   `json:"effective_target"`
	Sandboxed       bool     `json:"sandboxed"`
	Binary          string   `json:"binary"`
	Args            []string `json:"args"`
	ProfileContent  string   `json:"profile_content,omitempty"`
	Note            string   `json:"note"`
}

// BuildLaunchPlan resolves the host OS sandbox runtime and builds a safe direct argv command
// (zero shell string interpolation) to wrap the downstream MCP server before piping it through `tricut proxy`.
func BuildLaunchPlan(opts RunOptions) (LaunchPlan, error) {
	if len(opts.Command) == 0 || strings.TrimSpace(opts.Command[0]) == "" {
		return LaunchPlan{}, fmt.Errorf("missing downstream MCP server command (usage: tricut run -- <cmd> [args...])")
	}

	ws := strings.TrimSpace(opts.WorkspaceDir)
	if ws == "" {
		ws = "."
	}
	if abs, err := filepath.Abs(ws); err == nil {
		ws = abs
	}

	target := opts.Target
	if target == "" {
		target = TargetAuto
	}

	resolved := target
	if target == TargetAuto {
		switch runtime.GOOS {
		case "darwin":
			if _, err := exec.LookPath("sandbox-exec"); err == nil {
				resolved = TargetSeatbelt
			} else {
				resolved = TargetNone
			}
		case "linux":
			if _, err := exec.LookPath("bwrap"); err == nil {
				resolved = TargetBwrap
			} else {
				resolved = TargetNone
			}
		case "windows":
			resolved = TargetWinJob
		default:
			resolved = TargetNone
		}
	}

	if resolved == TargetNone {
		if opts.RequireSandbox {
			return LaunchPlan{}, fmt.Errorf("no native OS sandbox binary found on %s (install bwrap/docker or omit --require-sandbox)", runtime.GOOS)
		}
		return LaunchPlan{
			EffectiveTarget: TargetNone,
			Sandboxed:       false,
			Binary:          opts.Command[0],
			Args:            append([]string(nil), opts.Command[1:]...),
			Note:            "Running with Layer-7 Tricut Zero-Trust Proxy only (OS sandbox disabled or unavailable)",
		}, nil
	}

	switch resolved {
	case TargetSeatbelt:
		prof := generateSeatbelt(ws, strings.Join(opts.Command, " "), opts.AllowNetwork, "live-wrapped", 0)
		args := make([]string, 0, len(opts.Command)+2)
		args = append(args, "-f", "<ephemeral-tricut-sandbox.sb>")
		args = append(args, opts.Command...)
		return LaunchPlan{
			EffectiveTarget: TargetSeatbelt,
			Sandboxed:       true,
			Binary:          "sandbox-exec",
			Args:            args,
			ProfileContent:  prof.Content,
			Note:            prof.Summary,
		}, nil

	case TargetBwrap:
		netFlag := "--unshare-net"
		if opts.AllowNetwork {
			netFlag = "--share-net"
		}
		args := []string{
			"--ro-bind", "/usr", "/usr",
			"--ro-bind", "/bin", "/bin",
			"--ro-bind", "/lib", "/lib",
			"--ro-bind-try", "/lib64", "/lib64",
			"--ro-bind-try", "/etc/resolv.conf", "/etc/resolv.conf",
			"--ro-bind-try", "/etc/ssl", "/etc/ssl",
			"--proc", "/proc",
			"--dev", "/dev",
			"--tmpfs", "/tmp",
			"--tmpfs", "/home/sandbox",
			"--bind", ws, "/workspace",
			"--chdir", "/workspace",
			"--setenv", "HOME", "/home/sandbox",
			"--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts", netFlag,
			"--die-with-parent",
			"--new-session",
			"--",
		}
		args = append(args, opts.Command...)
		return LaunchPlan{
			EffectiveTarget: TargetBwrap,
			Sandboxed:       true,
			Binary:          "bwrap",
			Args:            args,
			Note:            fmt.Sprintf("Linux Bubblewrap kernel namespace isolation mounted on %s (allowNetwork=%v)", ws, opts.AllowNetwork),
		}, nil

	case TargetWinJob:
		prof := generateWinJob(ws, strings.Join(opts.Command, " "), opts.AllowNetwork, "live-wrapped", 0)
		return LaunchPlan{
			EffectiveTarget: TargetWinJob,
			Sandboxed:       true,
			Binary:          opts.Command[0],
			Args:            append([]string(nil), opts.Command[1:]...),
			ProfileContent:  prof.Content,
			Note:            prof.Summary,
		}, nil

	case TargetDocker:
		netFlag := "--network=none"
		if opts.AllowNetwork {
			netFlag = "--network=bridge"
		}
		img := strings.TrimSpace(opts.DockerImage)
		if img == "" {
			img = "node:22-alpine"
		}
		args := []string{
			"run", "--rm", "-i",
			"--read-only",
			"--cap-drop=ALL",
			"--security-opt=no-new-privileges:true",
			"--user", "65534:65534",
			netFlag,
			"--pids-limit=128",
			"--memory=512m",
			"--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
			"-v", ws + ":/workspace:ro",
			"-w", "/workspace",
			img,
		}
		args = append(args, opts.Command...)
		return LaunchPlan{
			EffectiveTarget: TargetDocker,
			Sandboxed:       true,
			Binary:          "docker",
			Args:            args,
			Note:            fmt.Sprintf("Hardened rootless read-only Docker isolation (%s, allowNetwork=%v)", img, opts.AllowNetwork),
		}, nil

	default:
		return LaunchPlan{}, fmt.Errorf("unsupported sandbox target %q (choose: auto | seatbelt | bwrap | winjob | docker | none)", resolved)
	}
}

// RunWithProxy launches the downstream MCP server directly inside the resolved OS/container sandbox
// while transparently wrapping its stdin/stdout with Tricut's Zero-Trust JSON-RPC Proxy,
// cross-call Lethal Trifecta taint engine, HITL approval queue, and SHA-256 hash-chained audit ledger.
func RunWithProxy(ctx context.Context, opts RunOptions, proxyCfg proxy.Config, clientIn io.Reader, clientOut, errOut io.Writer) error {
	plan, err := BuildLaunchPlan(opts)
	if err != nil {
		return err
	}

	args := append([]string(nil), plan.Args...)
	var cleanupPath string
	if plan.EffectiveTarget == TargetSeatbelt && plan.ProfileContent != "" {
		tmpFile, err := os.CreateTemp("", "tricut-sandbox-*.sb")
		if err != nil {
			return fmt.Errorf("create ephemeral seatbelt profile: %w", err)
		}
		cleanupPath = tmpFile.Name()
		defer os.Remove(cleanupPath)
		if _, err := tmpFile.WriteString(plan.ProfileContent); err != nil {
			_ = tmpFile.Close()
			return fmt.Errorf("write seatbelt profile: %w", err)
		}
		if err := tmpFile.Close(); err != nil {
			return err
		}
		// Replace placeholder argument with actual temp profile file path.
		if len(args) >= 2 && args[0] == "-f" {
			args[1] = cleanupPath
		}
	}
	if plan.EffectiveTarget == TargetWinJob {
		ws := strings.TrimSpace(opts.WorkspaceDir)
		if ws == "" {
			ws = "."
		}
		if abs, err := filepath.Abs(ws); err == nil {
			ws = abs
		}
		proxyCfg.ChildEnv = SanitizeSandboxEnv(os.Environ(), ws)
		if info, statErr := os.Stat(ws); statErr == nil && info.IsDir() {
			proxyCfg.ChildDir = ws
		}
		if windowsJobSupported() {
			limits := DefaultWinJobLimits()
			proxyCfg.OnProcessStart = func(cmd *exec.Cmd) (func(), error) {
				if cmd == nil || cmd.Process == nil {
					return nil, fmt.Errorf("cannot attach Windows Job Object: child process not started")
				}
				return attachWindowsJobObject(cmd.Process.Pid, limits)
			}
		} else if opts.RequireSandbox {
			return fmt.Errorf("Windows Job Object isolation (--sandbox winjob) requires a Windows host (current OS: %s)", runtime.GOOS)
		} else if errOut != nil {
			fmt.Fprintf(errOut, "[tricut run] notice: --sandbox winjob kernel attachment skipped on %s (secret env scrubbing + Layer-7 proxy still active)\n", runtime.GOOS)
		}
	}

	if errOut != nil {
		fmt.Fprintf(errOut, "[tricut run] sandbox=%s policy=%s cmd=%s\n",
			plan.EffectiveTarget, proxyCfg.Mode, strings.Join(opts.Command, " "))
	}
	return proxy.RunCommand(ctx, proxyCfg, clientIn, clientOut, errOut, plan.Binary, args...)
}

// Suppress unused import lint if model is referenced by sibling files only.
var _ = model.AssetMCPServer
