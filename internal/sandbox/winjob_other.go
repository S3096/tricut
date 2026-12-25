//go:build !windows

package sandbox

import (
	"fmt"
	"runtime"
)

func windowsJobSupported() bool {
	return false
}

func attachWindowsJobObject(_ int, _ WinJobLimits) (func(), error) {
	return nil, fmt.Errorf("Windows Job Object isolation is only supported on Windows hosts (current OS: %s)", runtime.GOOS)
}
