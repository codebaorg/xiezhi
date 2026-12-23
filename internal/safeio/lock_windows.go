//go:build windows

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errLockViolation        = syscall.Errno(33)
)

var (
	kernel32Lock     = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32Lock.NewProc("LockFileEx")
	procUnlockFileEx = kernel32Lock.NewProc("UnlockFileEx")
)

// ErrWouldBlock is returned by TryLockExclusive when another holder owns the lock.
var ErrWouldBlock = errors.New("would_block")

// OpenLockFile opens or creates lockName inside dirPath with
// GENERIC_READ|GENERIC_WRITE, sharing ONLY FILE_SHARE_READ|FILE_SHARE_WRITE
// (deliberately omitting FILE_SHARE_DELETE so the lock file cannot be deleted
// or renamed out from under the holder), non-inheritable security attributes,
// OPEN_ALWAYS (never truncating), and FILE_FLAG_OPEN_REPARSE_POINT.
func OpenLockFile(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	if lockName == "" || lockName == "." || lockName == ".." || strings.ContainsAny(lockName, `/\:`) {
		return nil, &os.PathError{Op: "open", Path: lockName, Err: os.ErrInvalid}
	}
	if root != nil {
		lfi, lErr := root.Lstat(lockName)
		if lErr == nil {
			if IsReparsePoint(lfi) {
				return nil, &os.PathError{Op: "open", Path: lockName, Err: ErrSymlinkOrReparse}
			}
			if !lfi.Mode().IsRegular() {
				return nil, &os.PathError{Op: "open", Path: lockName, Err: ErrNotRegularFile}
			}
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return nil, lErr
		}
	}
	fullPath := filepath.Join(dirPath, lockName)
	p, err := syscall.UTF16PtrFromString(fullPath)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: lockName, Err: err}
	}
	sa := syscall.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		InheritHandle: 0,
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		&sa,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: lockName, Err: err}
	}
	if err := verifyHandleRegularNoReparse(h, lockName); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), fullPath), nil
}

// TryLockExclusive attempts a non-blocking exclusive LockFileEx on byte range [0, 1).
func TryLockExclusive(f *os.File) error {
	var ol syscall.Overlapped
	r1, _, err := procLockFileEx.Call(
		f.Fd(),
		lockfileExclusiveLock|lockfileFailImmediately,
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 != 0 {
		return nil
	}
	if errors.Is(err, errLockViolation) {
		return ErrWouldBlock
	}
	return err
}

// UnlockFile releases the LockFileEx byte range [0, 1) held on f.
func UnlockFile(f *os.File) error {
	var ol syscall.Overlapped
	r1, _, err := procUnlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 != 0 {
		return nil
	}
	return err
}
