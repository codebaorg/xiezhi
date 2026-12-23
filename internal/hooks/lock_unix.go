//go:build unix

package hooks

import (
	"errors"
	"os"

	"xiezhi/internal/safeio"
)

var errWouldBlock = safeio.ErrWouldBlock

func checkPrivateDirPerm(_ string, fi os.FileInfo) error {
	if fi.Mode().Perm()&0o077 != 0 {
		return errors.New("ledger_dir_not_private")
	}
	return nil
}

func openLockFile(dirPath string, root *os.Root, lockName string) (*os.File, error) {
	return safeio.OpenLockFile(dirPath, root, lockName)
}

func tryLockExclusive(f *os.File) error {
	return safeio.TryLockExclusive(f)
}

func unlockFile(f *os.File) error {
	return safeio.UnlockFile(f)
}
