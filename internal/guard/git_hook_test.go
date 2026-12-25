package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallGitPreCommitHookPreservesExistingAndIdempotent(t *testing.T) {
	tmp := t.TempDir()
	hooksDir := filepath.Join(tmp, ".git", "hooks")
	_ = os.MkdirAll(hooksDir, 0o755)
	existingPath := filepath.Join(hooksDir, "pre-commit")
	_ = os.WriteFile(existingPath, []byte("#!/bin/sh\necho user-hook\n"), 0o755)

	// Dry-run does not modify file.
	dry, err := InstallGitPreCommitHook(tmp, "high", true)
	if err != nil || dry.AlreadySet {
		t.Fatalf("dry-run failed: err=%v res=%+v", err, dry)
	}
	b0, _ := os.ReadFile(existingPath)
	if strings.Contains(string(b0), gitPreCommitSentinel) {
		t.Fatal("dry-run unexpectedly modified pre-commit hook")
	}

	// Apply appends safely while preserving user hook.
	res, err := InstallGitPreCommitHook(tmp, "high", false)
	if err != nil || res.AlreadySet {
		t.Fatalf("apply failed: err=%v res=%+v", err, res)
	}
	b1, _ := os.ReadFile(existingPath)
	if !strings.Contains(string(b1), "echo user-hook") || !strings.Contains(string(b1), "tricut scan --repo . --fail-on high") {
		t.Fatalf("unexpected pre-commit hook content:\n%s", string(b1))
	}

	// Second install is idempotent.
	res2, err := InstallGitPreCommitHook(tmp, "high", false)
	if err != nil || !res2.AlreadySet {
		t.Fatalf("expected AlreadySet=true on second install, err=%v res=%+v", err, res2)
	}
}
