//go:build unix

package gitstate

import (
	"errors"
	"os"
	"syscall"
)

type fileID struct {
	Dev uint64
	Ino uint64
}

func fileIdentityFromFile(_ *os.File, fi os.FileInfo) (fileID, error) {
	if fi == nil {
		return fileID{}, errors.New("file_stat_missing")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fileID{Dev: uint64(st.Dev), Ino: st.Ino}, nil
	}
	return fileID{}, errors.New("file_identity_unavailable")
}
