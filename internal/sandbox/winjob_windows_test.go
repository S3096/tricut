//go:build windows

package sandbox

import (
	"testing"
	"unsafe"
)

func TestWinJobStructABISizes(t *testing.T) {
	// Verify exact Win32 ABI struct sizes expected by kernel32!SetInformationJobObject.
	var ext jobObjectExtendedLimitInformation
	var ui jobObjectBasicUIRestrictions
	wantExt := uintptr(144)
	if unsafe.Sizeof(uintptr(0)) == 4 {
		wantExt = 112
	}
	if got := unsafe.Sizeof(ext); got != wantExt {
		t.Fatalf("JOBOBJECT_EXTENDED_LIMIT_INFORMATION size mismatch: got %d want %d", got, wantExt)
	}
	if got := unsafe.Sizeof(ui); got != 4 {
		t.Fatalf("JOBOBJECT_BASIC_UI_RESTRICTIONS size mismatch: got %d want 4", got)
	}
}
