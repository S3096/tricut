//go:build windows

package sandbox

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	jobObjectBasicUIRestrictionsClass      = 4
	jobObjectExtendedLimitInformationClass = 9

	jobObjectLimitActiveProcess           = 0x00000008
	jobObjectLimitProcessMemory           = 0x00000100
	jobObjectLimitDieOnUnhandledException = 0x00000400
	jobObjectLimitKillOnJobClose          = 0x00002000

	jobObjectUILimitAll = 0x000000FF

	processTerminate = 0x0001
	processSetQuota  = 0x0100
)

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

type jobObjectBasicUIRestrictions struct {
	UIRestrictionsClass uint32
}

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = modKernel32.NewProc("AssignProcessToJobObject")
)

func windowsJobSupported() bool {
	return true
}

// attachWindowsJobObject creates a native Win32 Job Object enforcing process count, memory,
// UI/clipboard isolation, and kill-on-close guarantees, and assigns the target PID to it.
// Uses pure Go stdlib syscall (zero CGO) and works without administrator privileges on Windows 8+.
func attachWindowsJobObject(pid int, limits WinJobLimits) (func(), error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid target PID %d for Windows Job Object", pid)
	}
	r1, _, err := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %w", err)
	}
	jobHandle := syscall.Handle(r1)
	cleanupOnErr := func() {
		_ = syscall.CloseHandle(jobHandle)
	}

	var flags uint32 = jobObjectLimitDieOnUnhandledException
	if limits.KillOnJobClose {
		flags |= jobObjectLimitKillOnJobClose
	}
	var info jobObjectExtendedLimitInformation
	if limits.MaxActiveProcesses > 0 {
		flags |= jobObjectLimitActiveProcess
		info.BasicLimitInformation.ActiveProcessLimit = limits.MaxActiveProcesses
	}
	if limits.MaxProcessMemoryBytes > 0 {
		flags |= jobObjectLimitProcessMemory
		info.ProcessMemoryLimit = limits.MaxProcessMemoryBytes
	}
	info.BasicLimitInformation.LimitFlags = flags

	r2, _, err2 := procSetInformationJobObject.Call(
		uintptr(jobHandle),
		uintptr(jobObjectExtendedLimitInformationClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r2 == 0 {
		cleanupOnErr()
		return nil, fmt.Errorf("SetInformationJobObject(ExtendedLimit) failed: %w", err2)
	}

	if limits.IsolateUI {
		ui := jobObjectBasicUIRestrictions{UIRestrictionsClass: jobObjectUILimitAll}
		r3, _, err3 := procSetInformationJobObject.Call(
			uintptr(jobHandle),
			uintptr(jobObjectBasicUIRestrictionsClass),
			uintptr(unsafe.Pointer(&ui)),
			unsafe.Sizeof(ui),
		)
		if r3 == 0 {
			cleanupOnErr()
			return nil, fmt.Errorf("SetInformationJobObject(BasicUIRestrictions) failed: %w", err3)
		}
	}

	procHandle, err := syscall.OpenProcess(processSetQuota|processTerminate, false, uint32(pid))
	if err != nil {
		cleanupOnErr()
		return nil, fmt.Errorf("OpenProcess(pid=%d) failed: %w", pid, err)
	}
	defer syscall.CloseHandle(procHandle)

	r4, _, err4 := procAssignProcessToJobObj.Call(uintptr(jobHandle), uintptr(procHandle))
	if r4 == 0 {
		cleanupOnErr()
		return nil, fmt.Errorf("AssignProcessToJobObject(pid=%d) failed: %w", pid, err4)
	}

	return func() {
		_ = syscall.CloseHandle(jobHandle)
	}, nil
}
