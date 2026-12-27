//go:build !windows

package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func withFileLock(lockPath string, fn func() error) error {
	if dir := filepath.Dir(lockPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func defaultTempHookStateDir() string {
	return filepath.Join(os.TempDir(), fmt.Sprintf("tricut-hook-sessions-%d", os.Getuid()))
}
