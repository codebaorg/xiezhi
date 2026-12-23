package runtime

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"xiezhi/internal/strictjson"
)

const (
	ManifestSchemaVersion = 1
	MaxManifestBytes      = 256 << 10 // 256 KiB
	MaxManifestDepth      = 16
	MaxManifestTools      = 64
	MaxToolPathLen        = 4096
	MaxToolVersionLen     = 128
	MaxToolFileBytes      = 512 << 20 // 512 MiB safety bound covering JRE/JAR/binaries
	JRE21EnvVar           = "XZHI_JRE21_HOME"
	ManifestEnvVar        = "XZHI_MANIFEST"
)

var (
	ErrManifestSchemaVersion = errors.New("manifest_unsupported_schema_version")
	ErrManifestInvalid       = errors.New("manifest_invalid")
	ErrManifestTooManyTools  = errors.New("manifest_too_many_tools")
	ErrManifestInvalidTool   = errors.New("manifest_invalid_tool_name")
	ErrManifestMissingField  = errors.New("manifest_missing_required_field")
	ErrManifestInvalidPath   = errors.New("manifest_path_must_be_absolute")
	ErrManifestInvalidSHA256 = errors.New("manifest_sha256_invalid")
	ErrManifestInvalidVer    = errors.New("manifest_version_invalid")

	ErrToolPathInvalid    = errors.New("tool_path_invalid")
	ErrToolNotFound       = errors.New("tool_not_found")
	ErrToolStatFailed     = errors.New("tool_stat_failed")
	ErrToolSymlink        = errors.New("tool_symlink_not_allowed")
	ErrToolNotRegular     = errors.New("tool_not_regular_file")
	ErrToolNotExecutable  = errors.New("tool_not_executable")
	ErrToolDigestInvalid  = errors.New("tool_sha256_invalid")
	ErrToolDigestMismatch = errors.New("tool_digest_mismatch")
	ErrToolReadFailed     = errors.New("tool_read_failed")
	ErrToolTooLarge       = errors.New("tool_too_large")
)

// Manifest is the strict locked-version tool manifest (manifest.json, schema_version: 1).
type Manifest struct {
	SchemaVersion int                  `json:"schema_version"`
	Tools         map[string]ToolEntry `json:"tools"`
}

// ToolEntry records one verified tool absolute path, version, and SHA-256 digest.
type ToolEntry struct {
	Version string `json:"version"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
}

type manifestWire struct {
	SchemaVersion *int                     `json:"schema_version"`
	Tools         map[string]toolEntryWire `json:"tools"`
}

type toolEntryWire struct {
	Version *string `json:"version"`
	Path    *string `json:"path"`
	SHA256  *string `json:"sha256"`
}

// LoadManifest reads and strictly validates a manifest.json file.
func LoadManifest(path string) (Manifest, error) {
	if path == "" {
		return Manifest{}, fmt.Errorf("manifest_open_failed")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return Manifest{}, fmt.Errorf("manifest_stat_failed")
		}
		return Manifest{}, fmt.Errorf("manifest_open_failed")
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return Manifest{}, fmt.Errorf("manifest_not_regular_file")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest_open_failed")
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() {
		return Manifest{}, fmt.Errorf("manifest_not_regular_file")
	}
	if ffi.Size() > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("manifest_too_large")
	}
	return ParseManifest(f)
}

// ParseManifest strictly parses manifest.json without echoing input tokens or file content.
func ParseManifest(r io.Reader) (Manifest, error) {
	data, err := strictjson.ReadBounded(r, MaxManifestBytes)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrManifestInvalid, err)
	}
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrManifestInvalid, err)
	}
	var w manifestWire
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{
		MaxBytes: MaxManifestBytes, MaxDepth: MaxManifestDepth, MaxElements: 4096,
	}, &w); err != nil {
		return Manifest{}, fmt.Errorf("%w: %w", ErrManifestInvalid, err)
	}
	if w.SchemaVersion == nil || *w.SchemaVersion != ManifestSchemaVersion {
		return Manifest{}, ErrManifestSchemaVersion
	}
	if w.Tools == nil || len(w.Tools) == 0 {
		return Manifest{}, fmt.Errorf("%w: tools", ErrManifestMissingField)
	}
	if len(w.Tools) > MaxManifestTools {
		return Manifest{}, ErrManifestTooManyTools
	}
	out := Manifest{SchemaVersion: *w.SchemaVersion, Tools: make(map[string]ToolEntry, len(w.Tools))}
	for name, tw := range w.Tools {
		if !validToolName(name) {
			return Manifest{}, ErrManifestInvalidTool
		}
		if tw.Version == nil || tw.Path == nil || tw.SHA256 == nil {
			return Manifest{}, fmt.Errorf("%w: tool_entry", ErrManifestMissingField)
		}
		entry, valErr := validateToolEntry(*tw.Version, *tw.Path, *tw.SHA256)
		if valErr != nil {
			return Manifest{}, valErr
		}
		out.Tools[name] = entry
	}
	return out, nil
}

func validToolName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if c < 'a' || c > 'z' {
				return false
			}
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func validateToolEntry(version, path, sha string) (ToolEntry, error) {
	if err := validateToolVersion(version); err != nil {
		return ToolEntry{}, err
	}
	if err := validateToolPath(path); err != nil {
		return ToolEntry{}, err
	}
	if !ValidToolSHA256(sha) {
		return ToolEntry{}, ErrManifestInvalidSHA256
	}
	return ToolEntry{Version: version, Path: path, SHA256: sha}, nil
}

func validateToolVersion(version string) error {
	if version == "" || utf8.RuneCountInString(version) > MaxToolVersionLen {
		return ErrManifestInvalidVer
	}
	for _, r := range version {
		if r < 0x20 || r == 0x7f {
			return ErrManifestInvalidVer
		}
	}
	return nil
}

func validateToolPath(path string) error {
	if path == "" || len(path) > MaxToolPathLen {
		return ErrManifestInvalidPath
	}
	if !utf8.ValidString(path) || strings.ContainsRune(path, 0) {
		return ErrManifestInvalidPath
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return ErrManifestInvalidPath
		}
	}
	if !filepath.IsAbs(path) {
		return ErrManifestInvalidPath
	}
	normalized := strings.ReplaceAll(path, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "." || seg == ".." {
			return ErrManifestInvalidPath
		}
	}
	if filepath.Clean(path) != path {
		return ErrManifestInvalidPath
	}
	return nil
}

// ValidToolSHA256 reports whether s is exactly 64 lowercase hexadecimal characters.
func ValidToolSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// VerifyTool verifies that entry.Path is a regular file (executable for binaries, or a
// readable .jar), exists, and matches entry.SHA256. It never reads file content into
// errors or logs and never echoes file content.
func VerifyTool(entry ToolEntry) error {
	if err := validateToolPath(entry.Path); err != nil {
		return ErrToolPathInvalid
	}
	if !ValidToolSHA256(entry.SHA256) {
		return ErrToolDigestInvalid
	}
	lfi, err := os.Lstat(entry.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrToolNotFound
		}
		return ErrToolStatFailed
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return ErrToolSymlink
	}
	if !lfi.Mode().IsRegular() {
		return ErrToolNotRegular
	}
	if lfi.Size() < 0 || lfi.Size() > MaxToolFileBytes {
		return ErrToolTooLarge
	}
	f, err := os.OpenFile(entry.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrToolNotFound
		}
		if errors.Is(err, syscall.ELOOP) {
			return ErrToolSymlink
		}
		return ErrToolReadFailed
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ErrToolStatFailed
	}
	if !fi.Mode().IsRegular() {
		return ErrToolNotRegular
	}
	if fi.Mode().Perm()&0o111 == 0 && !strings.EqualFold(filepath.Ext(entry.Path), ".jar") {
		return ErrToolNotExecutable
	}
	if fi.Size() < 0 || fi.Size() > MaxToolFileBytes {
		return ErrToolTooLarge
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxToolFileBytes+1))
	if err != nil {
		return ErrToolReadFailed
	}
	if n > MaxToolFileBytes {
		return ErrToolTooLarge
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(entry.SHA256)) != 1 {
		return ErrToolDigestMismatch
	}
	return nil
}

// DiscoverPrivateJRE21 probes explicitPath (strictly, with no fallback when
// non-empty), otherwise XZHI_JRE21_HOME and then <user-local-share>/xiezhi/runtimes/jre-21.
// It only checks bin/java existence and executable bits and never modifies JAVA_HOME,
// PATH, or any other process environment.
func DiscoverPrivateJRE21(explicitPath string) (string, bool) {
	if explicitPath != "" {
		if isExecutableJRE21Home(explicitPath) {
			return filepath.Clean(explicitPath), true
		}
		return "", false
	}
	if envPath := os.Getenv(JRE21EnvVar); envPath != "" {
		if isExecutableJRE21Home(envPath) {
			return filepath.Clean(envPath), true
		}
	}
	if share := userLocalShareDir(); share != "" {
		candidate := filepath.Join(share, "xiezhi", "runtimes", "jre-21")
		if isExecutableJRE21Home(candidate) {
			return filepath.Clean(candidate), true
		}
	}
	return "", false
}

// DefaultManifestPath returns XZHI_MANIFEST when explicitly set, otherwise the
// user-local trusted manifest location <user-local-share>/xiezhi/manifest.json.
// It returns "" when no path can be determined.
func DefaultManifestPath() string {
	if explicit := os.Getenv(ManifestEnvVar); explicit != "" {
		return explicit
	}
	share := userLocalShareDir()
	if share == "" {
		return ""
	}
	return filepath.Join(share, "xiezhi", "manifest.json")
}

// JRE21JavaPath returns the expected bin/java path under a discovered JRE home.
func JRE21JavaPath(home string) string {
	return filepath.Join(home, "bin", "java")
}

func isExecutableJRE21Home(home string) bool {
	if home == "" || !utf8.ValidString(home) || strings.ContainsRune(home, 0) || !filepath.IsAbs(home) {
		return false
	}
	fi, err := os.Stat(JRE21JavaPath(home))
	if err != nil {
		return false
	}
	return fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
}

func userLocalShareDir() string {
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		if filepath.IsAbs(xdg) {
			return xdg
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share")
}
