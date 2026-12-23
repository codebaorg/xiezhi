//go:build windows

package safeio

import (
	"runtime"
	"syscall"
	"unsafe"
)

const (
	cpGB18030        = 54936
	cpUTF8           = 65001
	wcNoBestFitChars = 0x00000400
)

var (
	kernel32ACP             = syscall.NewLazyDLL("kernel32.dll")
	procGetACP              = kernel32ACP.NewProc("GetACP")
	procWideCharToMultiByte = kernel32ACP.NewProc("WideCharToMultiByte")
)

// ContainsNonACP reports whether s contains any character that cannot be
// represented losslessly in the active Windows ANSI code page (ACP).
func ContainsNonACP(s string) bool {
	if !ContainsNonASCII(s) {
		return false
	}
	acp, _, _ := procGetACP.Call()
	return containsNonACPForCodePage(s, acp)
}

func containsNonACPForCodePage(s string, acp uintptr) bool {
	if !ContainsNonASCII(s) {
		return false
	}
	if acp == cpUTF8 || acp == cpGB18030 {
		return false
	}
	u16, err := syscall.UTF16FromString(s)
	if err != nil {
		return true
	}
	if len(u16) <= 1 {
		return false
	}
	u16 = u16[:len(u16)-1]
	var usedDefaultChar int32
	r1, _, _ := procWideCharToMultiByte.Call(
		acp,
		wcNoBestFitChars,
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&usedDefaultChar)),
	)
	runtime.KeepAlive(u16)
	if r1 == 0 {
		return true
	}
	return usedDefaultChar != 0
}
