//go:build unix

package hooks

import (
	"errors"
	"os"
	"syscall"

	"xiezhi/internal/safeio"
)

var errWouldBlock = errors.New("would_block")

func checkPrivateDirPerm(fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New("ledger_dir_not_private")
	}
	return nil
}

func openLockFile(_ string, root *os.Root, lockName string) (*os.File, error) {
	return safeio.RootOpenNoFollowReadWrite(root, lockName, os.O_CREATE|os.O_RDWR, 0o600)
}

func tryLockExclusive(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
		return errWouldBlock
	}
	return err
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
