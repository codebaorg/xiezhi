//go:build windows

package rulespack

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"xiezhi/internal/safeio"
)

const (
	errSharingViolation = syscall.Errno(32)
	maxRenameRetries    = 5
)

func currentPointerPath(rootDir string) string {
	return filepath.Join(rootDir, StateFileName)
}

// ResolveCurrentPack reads <root>/state.json and verifies the active release
// under <root>/releases/<current> without using NTFS directory symlinks.
func ResolveCurrentPack(rootDir, currentXzhiVersion string) (Pack, error) {
	ver, err := readCurrentVersion(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Pack{}, ErrVersionNotFound
		}
		return Pack{}, err
	}
	targetDir := filepath.Join(rootDir, ReleasesDirName, ver)
	return Verify(VerifyOptions{
		PackDir:            targetDir,
		BaseDir:            rootDir,
		CurrentXzhiVersion: currentXzhiVersion,
		ExpectedVersion:    ver,
		StrictNoExtraFiles: true,
	})
}

func resolvePackDir(origDir, baseAbs string) (string, error) {
	if err := safeio.ValidateNoSymlinkChain(origDir, false); err != nil {
		switch err.Error() {
		case "path_not_found":
			return "", ErrVersionNotFound
		case "symlink_rejected", "symlink_parent_rejected":
			return "", ErrSymlinkForbidden
		case "path_invalid":
			return "", ErrUnsafePath
		default:
			return "", ErrPackInvalid
		}
	}
	lfi, err := os.Lstat(origDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrVersionNotFound
		}
		return "", ErrPackInvalid
	}
	if safeio.IsReparsePoint(lfi) {
		return "", ErrSymlinkForbidden
	}
	if !lfi.IsDir() {
		return "", ErrPackInvalid
	}
	if baseAbs != "" && !safeio.IsWithinRoot(baseAbs, origDir) {
		return "", ErrUnsafePath
	}
	return origDir, nil
}

func readStateFile(rootDir string) (stateFile, error) {
	p := filepath.Join(rootDir, StateFileName)
	data, err := readRegularFileBounded(p, MaxStateBytes)
	if err != nil {
		return stateFile{}, err
	}
	return parseStateJSON(data)
}

func readCurrentVersion(rootDir string) (string, error) {
	st, err := readStateFile(rootDir)
	if err != nil {
		return "", err
	}
	return st.Current, nil
}

func readPreviousVersion(rootDir string) (string, error) {
	st, err := readStateFile(rootDir)
	if err != nil {
		return "", err
	}
	if st.Previous == "" {
		return "", os.ErrNotExist
	}
	return st.Previous, nil
}

func commitSwitchState(rootDir, targetVer, _ string) error {
	var cur stateFile
	existing, err := readStateFile(rootDir)
	if err == nil {
		cur = existing
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	next, err := nextStateOnSwitch(cur, targetVer)
	if err != nil {
		return err
	}
	return writeStateFileAtomic(rootDir, next)
}

func writeStateFileAtomic(rootDir string, st stateFile) error {
	data, err := marshalStateJSON(st)
	if err != nil {
		return ErrPackInvalid
	}
	statePath := filepath.Join(rootDir, StateFileName)
	var preFI os.FileInfo
	if lfi, lErr := os.Lstat(statePath); lErr == nil {
		if safeio.IsReparsePoint(lfi) || !lfi.Mode().IsRegular() {
			return ErrSymlinkForbidden
		}
		preFI = lfi
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return ErrPackInvalid
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return ErrPackInvalid
	}
	tmpPath := filepath.Join(rootDir, ".state-tmp-"+hex.EncodeToString(rnd[:]))
	f, err := safeio.OpenExclusiveCreate(tmpPath, 0o600)
	if err != nil {
		return ErrPackInvalid
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return ErrPackInvalid
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return ErrPackInvalid
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return ErrPackInvalid
	}

	for attempt := 0; attempt < maxRenameRetries; attempt++ {
		if attempt > 0 || preFI == nil {
			// Re-verify target state before rename/retry: never overwrite a file
			// that appeared when preFI == nil or was replaced by a different object.
			curFI, cErr := os.Lstat(statePath)
			if cErr == nil {
				if safeio.IsReparsePoint(curFI) || !curFI.Mode().IsRegular() {
					_ = os.Remove(tmpPath)
					return ErrSymlinkForbidden
				}
				if preFI == nil || !os.SameFile(preFI, curFI) {
					_ = os.Remove(tmpPath)
					return ErrPackInvalid
				}
			} else if !errors.Is(cErr, os.ErrNotExist) || preFI != nil {
				_ = os.Remove(tmpPath)
				return ErrPackInvalid
			}
		}
		rErr := os.Rename(tmpPath, statePath)
		if rErr == nil {
			return nil
		}
		if !errors.Is(rErr, errSharingViolation) {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 15 * time.Millisecond)
	}
	_ = os.Remove(tmpPath)
	return ErrPackInvalid
}
