//go:build windows

package hooks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"xiezhi/internal/safeio"
)

const (
	lockfileFailImmediately  = 0x00000001
	lockfileExclusiveLock    = 0x00000002
	errLockViolation         = syscall.Errno(33)
	fileFlagOpenReparsePoint = 0x00200000
	fileTypeDisk             = 0x0001
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

var errWouldBlock = errors.New("would_block")

func checkPrivateDirPerm(_ os.FileInfo) error {
	// Go synthesizes 0777/0555 for Windows directories, so POSIX Perm()&0o077
	// always falsely fails normal directories with ledger_dir_not_private.
	// TODO(W2): verify real NTFS owner, DACL, and inheritance restrictions.
	return nil
}

func openLockFile(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	return openLockFileNoDeleteShare(dirPath, root, lockName)
}

// openLockFileNoDeleteShare opens or creates lockName inside dirPath with
// GENERIC_READ|GENERIC_WRITE, sharing ONLY FILE_SHARE_READ|FILE_SHARE_WRITE
// (deliberately omitting FILE_SHARE_DELETE so the lock file cannot be deleted
// or renamed out from under the holder), non-inheritable security attributes,
// OPEN_ALWAYS (never truncating), and FILE_FLAG_OPEN_REPARSE_POINT.
func openLockFileNoDeleteShare(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	if lockName == "" || lockName == "." || lockName == ".." || strings.ContainsAny(lockName, `/\:`) {
		return nil, &os.PathError{Op: "open", Path: lockName, Err: os.ErrInvalid}
	}
	if root != nil {
		lfi, lErr := root.Lstat(lockName)
		if lErr == nil {
			if safeio.IsReparsePoint(lfi) {
				return nil, &os.PathError{Op: "open", Path: lockName, Err: safeio.ErrSymlinkOrReparse}
			}
			if !lfi.Mode().IsRegular() {
				return nil, &os.PathError{Op: "open", Path: lockName, Err: safeio.ErrNotRegularFile}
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
	var info syscall.ByHandleFileInformation
	if sErr := syscall.GetFileInformationByHandle(h, &info); sErr != nil {
		_ = syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "stat", Path: lockName, Err: sErr}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: lockName, Err: safeio.ErrSymlinkOrReparse}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: lockName, Err: safeio.ErrNotRegularFile}
	}
	ft, ftErr := syscall.GetFileType(h)
	if ftErr != nil || ft != fileTypeDisk {
		_ = syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: lockName, Err: safeio.ErrNotRegularFile}
	}
	return os.NewFile(uintptr(h), fullPath), nil
}

func tryLockExclusive(f *os.File) error {
	// Fixed byte range: offset 0, length 1 (exclusive, non-blocking).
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
		return errWouldBlock
	}
	return err
}

func unlockFile(f *os.File) error {
	// Matching byte range: offset 0, length 1.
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
