package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const gitPreCommitSentinel = "# TRICUT-PRE-COMMIT-GUARD"

// GitHookInstallResult summarizes a native `.git/hooks/pre-commit` installation.
type GitHookInstallResult struct {
	HookPath   string
	AlreadySet bool
	Command    string
}

// InstallGitPreCommitHook safely installs (or appends to an existing hook preserving user commands)
// a fast <50ms Tricut security pre-commit gate inside `<repoDir>/.git/hooks/pre-commit`.
func InstallGitPreCommitHook(repoDir, failOn string, dryRun bool) (GitHookInstallResult, error) {
	if strings.TrimSpace(repoDir) == "" {
		repoDir = "."
	}
	if strings.TrimSpace(failOn) == "" {
		failOn = "high"
	}
	failOn = strings.ToLower(strings.TrimSpace(failOn))
	switch failOn {
	case "critical", "high", "medium", "low":
	default:
		return GitHookInstallResult{}, fmt.Errorf("invalid --fail-on severity %q (must be critical, high, medium, or low)", failOn)
	}
	gitDir := filepath.Join(repoDir, ".git")
	if st, err := os.Stat(gitDir); err != nil || !st.IsDir() {
		return GitHookInstallResult{}, fmt.Errorf("%s is not a git repository (missing .git directory)", repoDir)
	}
	hooksDir := filepath.Join(gitDir, "hooks")
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := ensurePathWithinDir(repoDir, hookPath); err != nil {
		return GitHookInstallResult{}, err
	}
	cmdLine := fmt.Sprintf("tricut scan --repo . --fail-on %s --no-color", failOn)

	existing, err := os.ReadFile(hookPath)
	if err == nil && strings.Contains(string(existing), gitPreCommitSentinel) {
		return GitHookInstallResult{HookPath: hookPath, AlreadySet: true, Command: cmdLine}, nil
	}

	snippet := fmt.Sprintf("\n%s\nif command -v tricut >/dev/null 2>&1; then\n  %s || exit 1\nfi\n", gitPreCommitSentinel, cmdLine)
	var next string
	if len(existing) == 0 {
		next = "#!/bin/sh\nset -e\n" + snippet
	} else {
		next = strings.TrimRight(string(existing), "\n") + "\n" + snippet
	}
	if dryRun {
		return GitHookInstallResult{HookPath: hookPath, Command: cmdLine}, nil
	}
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return GitHookInstallResult{}, err
	}
	if err := writeFileNoFollowAtomic(hookPath, []byte(next), 0o755); err != nil {
		return GitHookInstallResult{}, err
	}
	return GitHookInstallResult{HookPath: hookPath, Command: cmdLine}, nil
}
