//go:build unix

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrWouldBlock is returned by TryLockExclusive when another holder owns the lock.
var ErrWouldBlock = errors.New("would_block")

// OpenLockFile opens or creates lockName inside dirPath without following
// symlinks and without truncating an existing lock file.
func OpenLockFile(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	if lockName == "" || lockName == "." || lockName == ".." || strings.ContainsAny(lockName, `/\:`) {
		return nil, &os.PathError{Op: "open", Path: lockName, Err: os.ErrInvalid}
	}
	if root != nil {
		return RootOpenNoFollowReadWrite(root, lockName, os.O_CREATE|os.O_RDWR, 0o600)
	}
	return os.OpenFile(filepath.Join(dirPath, lockName), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
}

// TryLockExclusive attempts a non-blocking exclusive flock on f.
func TryLockExclusive(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return ErrWouldBlock
	}
	return err
}

// UnlockFile releases the flock held on f.
func UnlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
