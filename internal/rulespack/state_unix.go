//go:build unix

package rulespack

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"xiezhi/internal/safeio"
)

func currentPointerPath(rootDir string) string {
	return filepath.Join(rootDir, CurrentLinkName)
}

// ResolveCurrentPack verifies the active rules pack pointed to by <root>/current.
func ResolveCurrentPack(rootDir, currentXzhiVersion string) (Pack, error) {
	return Verify(VerifyOptions{
		PackDir:            filepath.Join(rootDir, CurrentLinkName),
		BaseDir:            rootDir,
		CurrentXzhiVersion: currentXzhiVersion,
	})
}

func resolvePackDir(origDir, baseAbs string) (string, error) {
	lfi, err := os.Lstat(origDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrVersionNotFound
		}
		return "", ErrPackInvalid
	}
	if lfi.Mode()&os.ModeSymlink == 0 {
		if !lfi.IsDir() {
			return "", ErrPackInvalid
		}
		return origDir, nil
	}

	// Only a controlled `<root>/current` symlink pointing into `<root>/releases/<ver>`
	// is allowed to be resolved as the pack directory.
	if filepath.Base(origDir) != CurrentLinkName {
		return "", ErrSymlinkForbidden
	}
	rootDir := filepath.Dir(origDir)
	if baseAbs != "" && !safeio.IsWithinRoot(baseAbs, rootDir) {
		return "", ErrUnsafePath
	}
	return resolveControlledCurrentLink(rootDir)
}

func resolveControlledCurrentLink(rootDir string) (string, error) {
	linkPath := filepath.Join(rootDir, CurrentLinkName)
	target, err := os.Readlink(linkPath)
	if err != nil {
		return "", ErrPackInvalid
	}
	if target == "" || strings.ContainsRune(target, 0) || strings.ContainsRune(target, '\\') {
		return "", ErrUnsafePath
	}
	var candidate string
	if filepath.IsAbs(target) {
		for _, seg := range strings.Split(target, "/") {
			if seg == "." || seg == ".." {
				return "", ErrUnsafePath
			}
		}
		candidate = filepath.Clean(target)
	} else {
		for _, seg := range strings.Split(target, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return "", ErrUnsafePath
			}
		}
		candidate = filepath.Join(rootDir, filepath.FromSlash(target))
	}
	releasesDir := filepath.Join(rootDir, ReleasesDirName)
	if !safeio.IsWithinRoot(releasesDir, candidate) || candidate == releasesDir {
		return "", ErrSymlinkForbidden
	}
	rel, err := filepath.Rel(releasesDir, candidate)
	if err != nil || strings.ContainsRune(rel, os.PathSeparator) || !ValidVersion(rel) {
		return "", ErrSymlinkForbidden
	}
	rfi, err := os.Lstat(releasesDir)
	if err != nil || rfi.Mode()&os.ModeSymlink != 0 || !rfi.IsDir() {
		return "", ErrSymlinkForbidden
	}
	tfi, err := os.Lstat(candidate)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrVersionNotFound
		}
		return "", ErrPackInvalid
	}
	if tfi.Mode()&os.ModeSymlink != 0 || !tfi.IsDir() {
		return "", ErrSymlinkForbidden
	}
	return candidate, nil
}

func readCurrentVersion(rootDir string) (string, error) {
	linkPath := filepath.Join(rootDir, CurrentLinkName)
	lfi, err := os.Lstat(linkPath)
	if err != nil {
		return "", err
	}
	if lfi.Mode()&os.ModeSymlink == 0 {
		return "", ErrSymlinkForbidden
	}
	resolved, err := resolveControlledCurrentLink(rootDir)
	if err != nil {
		return "", err
	}
	return filepath.Base(resolved), nil
}

func readPreviousVersion(rootDir string) (string, error) {
	p := filepath.Join(rootDir, PreviousFileName)
	data, err := readRegularFileBounded(p, 256)
	if err != nil {
		return "", err
	}
	ver := strings.TrimSpace(string(data))
	if !ValidVersion(ver) {
		return "", ErrPackInvalid
	}
	return ver, nil
}

func commitSwitchState(rootDir, targetVer, prevVer string) error {
	currentLink := filepath.Join(rootDir, CurrentLinkName)
	// Refuse if <root>/current exists as a non-symlink file/dir.
	if cfi, cErr := os.Lstat(currentLink); cErr == nil {
		if cfi.Mode()&os.ModeSymlink == 0 {
			return ErrSymlinkForbidden
		}
	} else if !errors.Is(cErr, os.ErrNotExist) {
		return ErrPackInvalid
	}

	// Record previous version only when moving to a different version so repeated
	// switch(X -> X) does not erase the real rollback target.
	if prevVer != "" && prevVer != targetVer {
		if err := writePreviousVersion(rootDir, prevVer); err != nil {
			return err
		}
	}

	// Atomically swap <root>/current using a relative symlink target inside <root>.
	relTarget := filepath.Join(ReleasesDirName, targetVer)
	tmpLink, err := tempLinkName(rootDir)
	if err != nil {
		return ErrPackInvalid
	}
	if err := os.Symlink(relTarget, tmpLink); err != nil {
		return ErrPackInvalid
	}
	if err := os.Rename(tmpLink, currentLink); err != nil {
		_ = os.Remove(tmpLink)
		return ErrPackInvalid
	}
	return nil
}

func writePreviousVersion(rootDir, version string) error {
	if !ValidVersion(version) {
		return ErrPackInvalid
	}
	p := filepath.Join(rootDir, PreviousFileName)
	if lfi, err := os.Lstat(p); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return ErrSymlinkForbidden
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrPackInvalid
	}
	tmp, err := os.CreateTemp(rootDir, ".previous-tmp-*")
	if err != nil {
		return ErrPackInvalid
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(version + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return ErrPackInvalid
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return ErrPackInvalid
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return ErrPackInvalid
	}
	if err := os.Rename(tmpName, p); err != nil {
		_ = os.Remove(tmpName)
		return ErrPackInvalid
	}
	return nil
}

func tempLinkName(dir string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return filepath.Join(dir, ".current-tmp-"+hex.EncodeToString(b[:])), nil
}
