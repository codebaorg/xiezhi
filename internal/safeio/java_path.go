package safeio

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ReasonJavaNonASCIIPathUnsupported is returned when java.exe fails on Windows
// and at least one argv path contains characters not representable in the
// active ANSI code page (ACP).
const ReasonJavaNonASCIIPathUnsupported = "java_non_ascii_path_unsupported"

// ContainsNonASCII reports whether s contains any non-ASCII byte (>= 0x80).
func ContainsNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// HasNonACPPath reports whether any non-empty path contains characters that
// cannot be represented losslessly in the active Windows ANSI code page.
// On non-Windows platforms it always returns false.
func HasNonACPPath(paths ...string) bool {
	for _, p := range paths {
		if p != "" && ContainsNonACP(p) {
			return true
		}
	}
	return false
}

// StageJavaToolFile copies a non-ASCII tool file (jar/xml/config) into an
// ASCII private stage subdirectory under tempDir on Windows so OpenJDK
// java.exe's narrow main(argc, argv) can open it under legacy ANSI code pages
// such as Cp1252. When staging is unnecessary or tempDir itself is non-ASCII,
// it returns srcPath with staged=false and nil error.
func StageJavaToolFile(srcPath, tempDir, dstName string, maxBytes int64) (string, bool, error) {
	return stageJavaToolFileForOS(runtime.GOOS, srcPath, tempDir, dstName, maxBytes)
}

func stageJavaToolFileForOS(goos, srcPath, tempDir, dstName string, maxBytes int64) (string, bool, error) {
	if goos != "windows" || !ContainsNonASCII(srcPath) || tempDir == "" || ContainsNonASCII(tempDir) {
		return srcPath, false, nil
	}
	stageDir := filepath.Join(tempDir, "stage")
	fi, err := os.Lstat(stageDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", false, err
		}
		if mkErr := os.Mkdir(stageDir, 0o700); mkErr != nil {
			return "", false, mkErr
		}
	} else if IsReparsePoint(fi) || !fi.IsDir() {
		return "", false, ErrSymlinkOrReparse
	}
	dst, err := stageFileNoFollow(srcPath, stageDir, dstName, maxBytes)
	if err != nil {
		return "", false, err
	}
	return dst, true, nil
}

func stageFileNoFollow(srcPath, stageDir, dstName string, maxBytes int64) (string, error) {
	if dstName == "" || dstName == "." || dstName == ".." || ContainsNonASCII(dstName) || strings.ContainsAny(dstName, `/\:`) {
		return "", os.ErrInvalid
	}
	if maxBytes <= 0 {
		return "", os.ErrInvalid
	}
	in, err := OpenNoFollowReadNonBlock(srcPath)
	if err != nil {
		return "", err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", ErrNotRegularFile
	}
	if fi.Size() < 0 || fi.Size() > maxBytes {
		return "", errors.New("file_too_large")
	}

	dstPath := filepath.Join(stageDir, dstName)
	out, err := OpenExclusiveCreate(dstPath, 0o600)
	if err != nil {
		return "", err
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return "", copyErr
	}
	if n > maxBytes {
		_ = os.Remove(dstPath)
		return "", errors.New("file_too_large")
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return "", closeErr
	}
	return dstPath, nil
}
