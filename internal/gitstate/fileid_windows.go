//go:build windows

package gitstate

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

type fileID struct {
	Dev uint64
	Ino uint64
}

func fileIdentityFromFile(f *os.File, _ os.FileInfo) (fileID, error) {
	if f == nil {
		return fileID{}, errors.New("file_handle_missing")
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return fileID{}, fmt.Errorf("file_identity_unavailable: %w", err)
	}
	return fileID{
		Dev: uint64(info.VolumeSerialNumber),
		Ino: (uint64(info.FileIndexHigh) << 32) | uint64(info.FileIndexLow),
	}, nil
}
