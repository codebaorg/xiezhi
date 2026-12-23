//go:build windows

// Package safeio Windows boundary notes:
//   - Direct OpenNoFollow* calls pass FILE_FLAG_OPEN_REPARSE_POINT and verify
//     handle attributes/type directly on the opened handle. That guarantees
//     only the FINAL path component is not a reparse point (including NTFS
//     symlinks, junctions, mount points, and cloud placeholders); ancestor
//     directories must be trusted and non-user-writable. Any detected reparse
//     point is rejected fail-closed and never downgraded or reopened.
//   - RootOpen* calls operate through Go's public *os.Root API, which confines
//     resolution to the root directory handle but does NOT replace full-chain
//     NT handle-relative no-reparse opens against concurrent in-root reparse
//     swaps. Callers protecting install roots, rules, ledgers, and sensitive
//     writes must ensure ancestor directories are trusted and non-user-writable.
//   - File-opening APIs strictly reject directories (FILE_ATTRIBUTE_DIRECTORY)
//     and non-disk handles (GetFileType != FILE_TYPE_DISK). Use OpenNoFollowDir
//     explicitly for directory validation/listing.
package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	fileFlagOpenReparsePoint = 0x00200000
	fileTypeDisk             = 0x0001

	errCantAccessFile           = syscall.Errno(1920)
	errReparseAttributeConflict = syscall.Errno(4391)
	errInvalidReparseData       = syscall.Errno(4392)
	errReparseTagInvalid        = syscall.Errno(4393)
	errReparseTagMismatch       = syscall.Errno(4394)
)

// OpenNoFollowRead opens a regular disk file read-only using
// FILE_FLAG_OPEN_REPARSE_POINT and verifies on the opened handle that it is
// neither a reparse point nor a directory.
func OpenNoFollowRead(path string) (*os.File, error) {
	return openWindowsNoFollowFile(path)
}

// OpenNoFollowReadNonBlock opens a regular disk file read-only without
// following reparse points and rejects directories and non-disk files (e.g.
// named pipes or devices) by handle-level verification.
func OpenNoFollowReadNonBlock(path string) (*os.File, error) {
	return openWindowsNoFollowFile(path)
}

// OpenNoFollowDir opens a directory read-only using
// FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT and verifies on the
// opened handle that it is a directory and not a reparse point (junction,
// mount point, or directory symlink).
func OpenNoFollowDir(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := verifyHandleDirNoReparse(h, path); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// OpenReadNonBlock opens a regular disk file read-only and verifies on the
// opened handle that it is not a directory and not a blocking pipe or device.
func OpenReadNonBlock(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := verifyHandleRegularDisk(h, path); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// OpenExclusiveCreate atomically creates path for writing (CREATE_NEW) and
// verifies the opened handle is a regular disk file and not a reparse point.
func OpenExclusiveCreate(path string, _ os.FileMode) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.CREATE_NEW,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := verifyHandleRegularNoReparse(h, path); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

// RootOpenNoFollowRead opens a regular disk file inside root read-only,
// failing closed on any root.Lstat error, reparse point, directory, or
// non-disk handle.
func RootOpenNoFollowRead(root *os.Root, rel string) (*os.File, error) {
	if root == nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: os.ErrInvalid}
	}
	if err := validateRelPath(rel); err != nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: err}
	}
	lfi, lErr := root.Lstat(rel)
	if lErr != nil {
		return nil, lErr
	}
	if IsReparsePoint(lfi) {
		return nil, &os.PathError{Op: "open", Path: rel, Err: ErrSymlinkOrReparse}
	}
	if !lfi.Mode().IsRegular() {
		return nil, &os.PathError{Op: "open", Path: rel, Err: ErrNotRegularFile}
	}
	f, err := root.OpenFile(rel, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	if err := verifyHandleRegularNoReparse(syscall.Handle(f.Fd()), rel); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// RootOpenReadNonBlock opens a regular disk file inside root read-only and
// verifies on the opened handle that it is not a directory or non-disk file.
func RootOpenReadNonBlock(root *os.Root, rel string) (*os.File, error) {
	if root == nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: os.ErrInvalid}
	}
	if err := validateRelPath(rel); err != nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: err}
	}
	f, err := root.OpenFile(rel, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	if err := verifyHandleRegularDisk(syscall.Handle(f.Fd()), rel); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// RootOpenExclusiveCreate atomically creates rel inside root using
// O_WRONLY|O_CREATE|O_EXCL and verifies on the opened handle that it is a
// regular disk file and not a reparse point.
func RootOpenExclusiveCreate(root *os.Root, rel string, perm os.FileMode) (*os.File, error) {
	if root == nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: os.ErrInvalid}
	}
	if err := validateRelPath(rel); err != nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: err}
	}
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return nil, err
	}
	if err := verifyHandleRegularNoReparse(syscall.Handle(f.Fd()), rel); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// RootOpenNoFollowReadWrite opens a regular disk file inside root with flags
// (rejecting O_TRUNC before verification). It fails closed on any root.Lstat
// error other than ErrNotExist when O_CREATE is explicitly set, and verifies
// on the opened handle that it is neither a reparse point nor a directory.
func RootOpenNoFollowReadWrite(root *os.Root, rel string, flags int, perm os.FileMode) (*os.File, error) {
	if root == nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: os.ErrInvalid}
	}
	if err := validateRelPath(rel); err != nil {
		return nil, &os.PathError{Op: "open", Path: rel, Err: err}
	}
	if flags&os.O_TRUNC != 0 {
		return nil, &os.PathError{Op: "open", Path: rel, Err: os.ErrInvalid}
	}
	lfi, lErr := root.Lstat(rel)
	if lErr == nil {
		if IsReparsePoint(lfi) {
			return nil, &os.PathError{Op: "open", Path: rel, Err: ErrSymlinkOrReparse}
		}
		if !lfi.Mode().IsRegular() {
			return nil, &os.PathError{Op: "open", Path: rel, Err: ErrNotRegularFile}
		}
	} else if !errors.Is(lErr, os.ErrNotExist) || flags&os.O_CREATE == 0 {
		return nil, lErr
	}
	f, err := root.OpenFile(rel, flags, perm)
	if err != nil {
		return nil, err
	}
	if err := verifyHandleRegularNoReparse(syscall.Handle(f.Fd()), rel); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// IsSymlinkError reports whether err indicates a symlink or reparse-point
// rejection on Windows.
func IsSymlinkError(err error) bool {
	return errors.Is(err, ErrSymlinkOrReparse) ||
		errors.Is(err, errCantAccessFile) ||
		errors.Is(err, errReparseAttributeConflict) ||
		errors.Is(err, errInvalidReparseData) ||
		errors.Is(err, errReparseTagInvalid) ||
		errors.Is(err, errReparseTagMismatch)
}

// IsReparsePoint reports whether fi represents a symlink or NTFS reparse point
// (such as a junction, mount point, or cloud placeholder).
func IsReparsePoint(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	if fad, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return fad.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

func openWindowsNoFollowFile(path string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_BACKUP_SEMANTICS|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := verifyHandleRegularNoReparse(h, path); err != nil {
		_ = syscall.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func verifyHandleDirNoReparse(h syscall.Handle, path string) error {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return &os.PathError{Op: "open", Path: path, Err: ErrSymlinkOrReparse}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return &os.PathError{Op: "open", Path: path, Err: ErrNotRegularFile}
	}
	return nil
}

func verifyHandleRegularDisk(h syscall.Handle, path string) error {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return &os.PathError{Op: "open", Path: path, Err: ErrNotRegularFile}
	}
	ft, err := syscall.GetFileType(h)
	if err != nil || ft != fileTypeDisk {
		return &os.PathError{Op: "open", Path: path, Err: ErrNotRegularFile}
	}
	return nil
}

func verifyHandleRegularNoReparse(h syscall.Handle, path string) error {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		return &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return &os.PathError{Op: "open", Path: path, Err: ErrSymlinkOrReparse}
	}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return &os.PathError{Op: "open", Path: path, Err: ErrNotRegularFile}
	}
	ft, err := syscall.GetFileType(h)
	if err != nil || ft != fileTypeDisk {
		return &os.PathError{Op: "open", Path: path, Err: ErrNotRegularFile}
	}
	return nil
}

func validateRelPath(rel string) error {
	if rel == "" {
		return os.ErrInvalid
	}
	if filepath.VolumeName(rel) != "" || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return os.ErrInvalid
	}
	norm := strings.ReplaceAll(rel, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return os.ErrInvalid
		}
	}
	return nil
}
