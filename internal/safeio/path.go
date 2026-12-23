package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

const (
	maxValidatedPathLen    = 4096
	batchUnsafeChars       = "%!\"()&|<>^\r\n\x00"
	windowsIllegalNameChar = "<>\"|?*"
)

// IsJavaExecutableBase reports whether base is the expected Java binary name
// for the current OS (exact "java" on Unix; case-insensitive "java.exe" on Windows).
func IsJavaExecutableBase(base string) bool {
	return isJavaExecutableBaseForOS(base, runtime.GOOS)
}

func isJavaExecutableBaseForOS(base, goos string) bool {
	if goos == "windows" {
		return strings.EqualFold(base, "java.exe")
	}
	return base == "java"
}

// ExeName returns base with ".exe" appended on Windows, unchanged on Unix.
func ExeName(base string) string {
	return exeNameForOS(base, runtime.GOOS)
}

func exeNameForOS(base, goos string) string {
	if goos == "windows" && base != "" {
		lower := strings.ToLower(base)
		if !strings.HasSuffix(lower, ".exe") && !strings.HasSuffix(lower, ".cmd") && !strings.HasSuffix(lower, ".bat") {
			return base + ".exe"
		}
	}
	return base
}

// JavaBinPath returns <home>/bin/java (or java.exe on Windows).
func JavaBinPath(home string) string {
	return filepath.Join(home, "bin", ExeName("java"))
}

// IsExecutableFile reports whether fi represents an executable file on the
// current OS (mode bit on Unix; executable extension on Windows where Go
// synthesizes 0666).
func IsExecutableFile(path string, fi os.FileInfo) bool {
	if fi == nil || !fi.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS != "windows" {
		return fi.Mode().Perm()&0o111 != 0
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".exe", ".com", ".cmd", ".bat":
		return true
	default:
		return false
	}
}

// IsBatchScript reports whether path refers to a Windows .cmd or .bat script.
func IsBatchScript(path string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimRight(path, ". ")))
	return ext == ".cmd" || ext == ".bat"
}

// ValidateBatchArgs rejects arguments containing cmd.exe metacharacters,
// percent/bang expansion tokens, quotes, control chars, or newlines.
func ValidateBatchArgs(args []string) error {
	for _, a := range args {
		if !utf8.ValidString(a) {
			return os.ErrInvalid
		}
		if strings.ContainsAny(a, batchUnsafeChars) {
			return os.ErrInvalid
		}
		for _, r := range a {
			if r < 0x20 || r == 0x7f {
				return os.ErrInvalid
			}
		}
	}
	return nil
}

// StripSingleCRLF strips one trailing CRLF/LF on Windows; on Unix it strips
// ONLY a single trailing LF so trailing CR remains preserved as a valid path byte.
func StripSingleCRLF(s string) string {
	return stripSingleCRLFForOS(s, runtime.GOOS)
}

func stripSingleCRLFForOS(s, goos string) string {
	if goos == "windows" && strings.HasSuffix(s, "\r\n") {
		return s[:len(s)-2]
	}
	return strings.TrimSuffix(s, "\n")
}

// IsWindowsReservedName reports whether a path segment matches a reserved DOS
// device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9, including superscript
// variants ¹/²/³), ignoring case, trailing dots/spaces, and any extension
// (e.g. "NUL.txt").
func IsWindowsReservedName(seg string) bool {
	trimmed := strings.TrimRight(seg, ". ")
	if trimmed == "" {
		return false
	}
	base, _, _ := strings.Cut(trimmed, ".")
	base = strings.NewReplacer("¹", "1", "²", "2", "³", "3").Replace(strings.TrimRight(base, " "))
	base = strings.ToUpper(base)
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// HasWindowsDrivePrefix reports whether s begins with an ASCII drive prefix like "C:".
func HasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// ValidateStrictRelSlashPath rejects unsafe relative POSIX paths including
// backslashes, absolute/UNC/device/extended prefixes, drive prefixes, ADS ':',
// trailing dots or spaces, Windows reserved device names, ".", "..", and
// control characters.
func ValidateStrictRelSlashPath(rel string) error {
	if rel == "" || len(rel) > maxValidatedPathLen || !utf8.ValidString(rel) || strings.ContainsRune(rel, 0) {
		return os.ErrInvalid
	}
	if strings.ContainsRune(rel, '\\') || strings.HasPrefix(rel, "/") || HasWindowsDrivePrefix(rel) {
		return os.ErrInvalid
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return os.ErrInvalid
		}
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return os.ErrInvalid
		}
		if strings.ContainsRune(seg, ':') || strings.ContainsAny(seg, windowsIllegalNameChar) {
			return os.ErrInvalid
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return os.ErrInvalid
		}
		if IsWindowsReservedName(seg) {
			return os.ErrInvalid
		}
	}
	return nil
}

// ValidateWindowsAbsPath validates a canonical Windows drive-letter absolute
// path (e.g. "C:\dir\file"), rejecting UNC paths, device/extended namespaces
// (\\.\, \\?\), drive-relative paths (C:foo), single-backslash root-relative
// paths (\foo), ADS ':', trailing dots/spaces, reserved device names, and "."/"..".
func ValidateWindowsAbsPath(raw string) error {
	if raw == "" || len(raw) > maxValidatedPathLen || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return os.ErrInvalid
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return os.ErrInvalid
		}
	}
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, `//`) || strings.HasPrefix(raw, `\`) || strings.HasPrefix(raw, "/") {
		return os.ErrInvalid
	}
	if len(raw) < 3 || !HasWindowsDrivePrefix(raw) || (raw[2] != '\\' && raw[2] != '/') {
		return os.ErrInvalid
	}
	rest := raw[3:]
	if rest == "" {
		return nil
	}
	norm := strings.ReplaceAll(rest, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return os.ErrInvalid
		}
		if strings.ContainsRune(seg, ':') || strings.ContainsAny(seg, windowsIllegalNameChar) {
			return os.ErrInvalid
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return os.ErrInvalid
		}
		if IsWindowsReservedName(seg) {
			return os.ErrInvalid
		}
	}
	return nil
}

// FoldPathKey returns a case-folded slash-normalized key for collision checks.
func FoldPathKey(rel string) string {
	return strings.ToLower(strings.ReplaceAll(rel, `\`, "/"))
}

// IsRootPath reports whether abs is a filesystem root ("/" on Unix, "C:\" on Windows).
func IsRootPath(abs string) bool {
	cleaned := filepath.Clean(abs)
	if runtime.GOOS == "windows" {
		vol := filepath.VolumeName(cleaned)
		return vol != "" && strings.EqualFold(cleaned, vol+`\`)
	}
	return cleaned == "/"
}

// IsWithinRoot reports whether abs equals or is contained under root,
// ignoring drive/path case on Windows and staying case-sensitive on Unix.
func IsWithinRoot(root, abs string) bool {
	return isWithinRootForOS(root, abs, runtime.GOOS)
}

func isWithinRootForOS(root, abs, goos string) bool {
	if root == "" || abs == "" {
		return false
	}
	if goos == "windows" {
		r, okR := cleanWindowsDriveAbs(root)
		a, okA := cleanWindowsDriveAbs(abs)
		if !okR || !okA {
			return false
		}
		if len(r) == 3 { // drive root like "c:\"
			return strings.HasPrefix(a, r)
		}
		return a == r || strings.HasPrefix(a, r+`\`)
	}
	r := filepath.Clean(root)
	a := filepath.Clean(abs)
	if r == a {
		return true
	}
	if r == "/" {
		return strings.HasPrefix(a, "/")
	}
	return strings.HasPrefix(a, r+"/")
}

// cleanWindowsDriveAbs normalizes a Windows drive-letter absolute path
// (lowercasing, turning '/' into '\', resolving '.' and '..' without escaping
// the drive root) independently of the host OS filepath separator.
func cleanWindowsDriveAbs(p string) (string, bool) {
	norm := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	if len(norm) < 3 || !HasWindowsDrivePrefix(norm) || norm[2] != '\\' {
		return "", false
	}
	drive := norm[:3]
	var stack []string
	for _, seg := range strings.Split(norm[3:], `\`) {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		default:
			stack = append(stack, seg)
		}
	}
	return drive + strings.Join(stack, `\`), true
}

// IsVerifiedDarwinRootAlias reports whether p is an exact Darwin system root
// alias (/tmp -> /private/tmp, /var -> /private/var) verified by EvalSymlinks.
func IsVerifiedDarwinRootAlias(p string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	var want string
	switch p {
	case "/tmp":
		want = "/private/tmp"
	case "/var":
		want = "/private/var"
	default:
		return false
	}
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return false
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	return resolved == want
}

// ValidateNoSymlinkChain checks every path component from the filesystem root
// down to absPath. On Darwin, only verified /tmp and /var system aliases are
// permitted. On Windows, UNC/device paths are rejected and every component is
// checked with IsReparsePoint.
func ValidateNoSymlinkChain(absPath string, allowMissingTail bool) error {
	if !filepath.IsAbs(absPath) {
		return errors.New("path_not_absolute")
	}
	if runtime.GOOS == "windows" {
		if err := ValidateWindowsAbsPath(absPath); err != nil {
			return errors.New("path_invalid")
		}
		cleaned := filepath.Clean(absPath)
		vol := filepath.VolumeName(cleaned)
		if vol == "" {
			return errors.New("path_invalid")
		}
		root := vol + `\`
		if strings.EqualFold(cleaned, root) {
			return nil
		}
		rest := strings.TrimPrefix(cleaned, root)
		segs := strings.Split(rest, `\`)
		cur := root
		for i, seg := range segs {
			if seg == "" || seg == "." || seg == ".." {
				return errors.New("path_invalid")
			}
			cur = filepath.Join(cur, seg)
			fi, err := os.Lstat(cur)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if allowMissingTail {
						return nil
					}
					return errors.New("path_not_found")
				}
				return errors.New("path_stat_failed")
			}
			if IsReparsePoint(fi) {
				if i == len(segs)-1 {
					return errors.New("symlink_rejected")
				}
				return errors.New("symlink_parent_rejected")
			}
			if i < len(segs)-1 && !fi.IsDir() {
				return errors.New("parent_not_directory")
			}
		}
		return nil
	}

	cleaned := filepath.Clean(absPath)
	rel, err := filepath.Rel("/", cleaned)
	if err != nil {
		return errors.New("path_invalid")
	}
	if rel == "." {
		return nil
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	for i, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("path_invalid")
		}
		cur += "/" + seg
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				if allowMissingTail {
					return nil
				}
				return errors.New("path_not_found")
			}
			return errors.New("path_stat_failed")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if i == 0 && IsVerifiedDarwinRootAlias(cur) {
				continue
			}
			if i == len(segs)-1 {
				return errors.New("symlink_rejected")
			}
			return errors.New("symlink_parent_rejected")
		}
		if i < len(segs)-1 && !fi.IsDir() {
			return errors.New("parent_not_directory")
		}
	}
	return nil
}

// AppendEnvUnique appends KEY=VALUE entries, deduplicating by key
// (case-insensitively on Windows, case-sensitively on Unix) with last entry winning.
func AppendEnvUnique(env []string, entries ...string) []string {
	return appendEnvUniqueForOS(append([]string{}, env...), entries, runtime.GOOS)
}

func appendEnvUniqueForOS(env, entries []string, goos string) []string {
	norm := func(k string) string {
		if goos == "windows" {
			return strings.ToUpper(k)
		}
		return k
	}
	out := make([]string, 0, len(env)+len(entries))
	idxByKey := make(map[string]int, len(env)+len(entries))
	add := func(e string) {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			return
		}
		nk := norm(k)
		if i, exists := idxByKey[nk]; exists {
			out[i] = e
			return
		}
		idxByKey[nk] = len(out)
		out = append(out, e)
	}
	for _, e := range env {
		add(e)
	}
	for _, e := range entries {
		add(e)
	}
	return out
}

// WindowsSystemEnv returns the minimal read-only Windows system-location
// whitelist (SystemRoot, WINDIR). TEMP, TMP, and COMSPEC are intentionally
// excluded so callers must supply isolated temporary directories and never
// trust caller-controlled COMSPEC. On Unix it returns nil.
func WindowsSystemEnv() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	var out []string
	for _, k := range []string{"SystemRoot", "WINDIR"} {
		if v := os.Getenv(k); v != "" {
			out = append(out, k+"="+v)
		}
	}
	return out
}

// MinimalPATH builds a minimal PATH containing binDir and OS standard system
// directories separated by os.PathListSeparator. Never hardcodes /usr/bin on Windows.
func MinimalPATH(binDir string) string {
	sep := string(os.PathListSeparator)
	if runtime.GOOS == "windows" {
		parts := make([]string, 0, 2)
		if binDir != "" {
			parts = append(parts, binDir)
		}
		if sr := os.Getenv("SystemRoot"); sr != "" {
			parts = append(parts, filepath.Join(sr, "System32"))
		}
		return strings.Join(parts, sep)
	}
	if binDir == "" {
		return "/usr/bin:/bin:/usr/sbin:/sbin"
	}
	return binDir + sep + "/usr/bin:/bin:/usr/sbin:/sbin"
}
