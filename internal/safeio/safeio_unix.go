//go:build unix

package safeio

import (
	"errors"
	"os"
	"syscall"
)

// OpenNoFollowRead opens path read-only without following symlinks and without
// blocking on special files such as FIFOs.
func OpenNoFollowRead(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// OpenNoFollowReadNonBlock opens path read-only with O_NOFOLLOW|O_NONBLOCK so
// symlinks are rejected and FIFOs do not block.
func OpenNoFollowReadNonBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// OpenNoFollowDir opens a directory read-only without following symlinks.
func OpenNoFollowDir(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// OpenReadNonBlock opens path read-only with O_NONBLOCK so special files such
// as FIFOs do not block.
func OpenReadNonBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// OpenExclusiveCreate atomically creates path for writing without following
// symlinks, failing if path already exists.
func OpenExclusiveCreate(path string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, perm)
}

// RootOpenNoFollowRead opens rel inside root read-only without following
// symlinks and without blocking on FIFOs.
func RootOpenNoFollowRead(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// RootOpenReadNonBlock opens rel inside root read-only with O_NONBLOCK.
func RootOpenReadNonBlock(root *os.Root, rel string) (*os.File, error) {
	return root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

// RootOpenExclusiveCreate atomically creates rel inside root for writing
// without following symlinks, failing if rel already exists.
func RootOpenExclusiveCreate(root *os.Root, rel string, perm os.FileMode) (*os.File, error) {
	return root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
}

// RootOpenNoFollowReadWrite opens rel inside root with flags|O_NOFOLLOW,
// rejecting O_TRUNC before any file open or verification.
func RootOpenNoFollowReadWrite(root *os.Root, rel string, flags int, perm os.FileMode) (*os.File, error) {
	if flags&os.O_TRUNC != 0 {
		return nil, &os.PathError{Op: "open", Path: rel, Err: os.ErrInvalid}
	}
	return root.OpenFile(rel, flags|syscall.O_NOFOLLOW, perm)
}

// IsSymlinkError reports whether err indicates a symlink/loop rejection.
func IsSymlinkError(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, ErrSymlinkOrReparse)
}

// IsReparsePoint reports whether fi represents a symlink.
func IsReparsePoint(fi os.FileInfo) bool {
	return fi != nil && fi.Mode()&os.ModeSymlink != 0
}
