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

func installLockHeld(lockPath string) (bool, string, error) {
	lfi, err := os.Lstat(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return true, "", ErrPackInvalid
	}
	if safeio.IsReparsePoint(lfi) {
		return true, "", ErrSymlinkForbidden
	}
	if lfi.IsDir() {
		return true, filepath.Join(lockPath, "token"), nil
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err == nil {
		_ = f.Close()
		return false, "", nil
	}
	if errors.Is(err, errSharingViolation) {
		return true, lockPath, nil
	}
	return true, "", ErrPackInvalid
}

func writeStateFileAtomic(rootDir string, st stateFile) error {
	data, err := marshalStateJSON(st)
	if err != nil {
		return ErrPackInvalid
	}
	return writeFileAtomic(filepath.Join(rootDir, StateFileName), data, ".state-tmp-")
}

type switchStateSnapshot struct {
	hadState bool
	data     []byte
}

func snapshotSwitchState(rootDir string) (switchStateSnapshot, error) {
	var snap switchStateSnapshot
	p := filepath.Join(rootDir, StateFileName)
	data, err := readRegularFileBounded(p, MaxStateBytes)
	if err == nil {
		snap.hadState = true
		snap.data = data
	} else if !errors.Is(err, os.ErrNotExist) {
		return snap, err
	}
	return snap, nil
}

func restoreSwitchState(rootDir string, snap switchStateSnapshot) error {
	p := filepath.Join(rootDir, StateFileName)
	if snap.hadState {
		return writeFileAtomic(p, snap.data, ".state-restore-")
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeTempFileSynced(dstPath string, data []byte, tmpPrefix string) (string, os.FileInfo, error) {
	var preFI os.FileInfo
	if lfi, lErr := os.Lstat(dstPath); lErr == nil {
		if safeio.IsReparsePoint(lfi) || !lfi.Mode().IsRegular() {
			return "", nil, ErrSymlinkForbidden
		}
		preFI = lfi
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return "", nil, ErrPackInvalid
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", nil, ErrPackInvalid
	}
	tmpPath := filepath.Join(filepath.Dir(dstPath), tmpPrefix+hex.EncodeToString(rnd[:]))
	f, err := safeio.OpenExclusiveCreate(tmpPath, 0o600)
	if err != nil {
		return "", nil, ErrPackInvalid
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", nil, ErrPackInvalid
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return "", nil, ErrPackInvalid
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", nil, ErrPackInvalid
	}
	return tmpPath, preFI, nil
}

func renameTempReplace(tmpPath, dstPath string, preFI os.FileInfo) error {
	for attempt := 0; attempt < maxRenameRetries; attempt++ {
		if attempt > 0 || preFI == nil {
			// Re-verify target state before rename/retry: never overwrite a file
			// that appeared when preFI == nil or was replaced by a different object.
			curFI, cErr := os.Lstat(dstPath)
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
		rErr := os.Rename(tmpPath, dstPath)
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

func writeFileAtomic(dstPath string, data []byte, tmpPrefix string) error {
	tmpPath, preFI, err := writeTempFileSynced(dstPath, data, tmpPrefix)
	if err != nil {
		return err
	}
	return renameTempReplace(tmpPath, dstPath, preFI)
}
