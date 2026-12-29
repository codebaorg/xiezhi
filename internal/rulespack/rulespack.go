// Package rulespack implements verification, safe archive installation, listing,
// atomic symlink switching, and rollback for independent enterprise rules packs
// (xzhi-rules).
//
// Security guarantees:
//   - All manifest JSON parsing uses strictjson (rejects unknown fields,
//     duplicate keys, lone surrogates, nulls, trailing data, and over-size input).
//   - All file reads use Lstat + O_NOFOLLOW|O_NONBLOCK with hard size bounds.
//   - Archive extraction strictly blocks Tar Slip (absolute paths, "..", "\",
//     symlinks, hardlinks, FIFOs/devices, duplicate entries, and size/count bombs).
//   - Optional archive SHA-256 (--sha256 / --sha256-file) is verified BEFORE
//     extraction begins.
//   - Version switching and rollback atomically replace only the controlled
//     <root>/current symlink via same-directory temp symlink + rename.
package rulespack

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
)

const (
	SchemaVersion     = 1
	ManifestFileName  = "rules-manifest.json"
	CurrentLinkName   = "current"
	ReleasesDirName   = "releases"
	PreviousFileName  = ".previous"
	StateFileName     = "state.json"
	StateLockFileName = ".state.lock"
	EnvRulesPack      = "XZHI_RULES_PACK"

	MaxManifestBytes  int64 = 1 << 20   // 1 MiB
	MaxStateBytes     int64 = 4096      // 4 KiB
	MaxFileBytes      int64 = 16 << 20  // 16 MiB per rule file
	MaxArchiveBytes   int64 = 128 << 20 // 128 MiB compressed tar.gz
	MaxExtractedBytes int64 = 128 << 20 // 128 MiB total uncompressed
	MaxFiles                = 4096
	MaxPathLen              = 1024
	MaxVersionLen           = 64
	MaxSHA256File     int64 = 4096

	RelPMDRuleset     = "pmd/ruleset.xml"
	RelFormatterXML   = "spotless/eclipse-formatter.xml"
	RelArchUnitConfig = "archunit/default-rules.json"
	RelGitleaksConfig = "gitleaks/default.toml"
	RelGitleaksIgnore = "gitleaks/approved.ignore"
)

var (
	controlledDirs = map[string]bool{
		".rulesync": true,
		"gitleaks":  true,
		"pmd":       true,
		"spotless":  true,
		"archunit":  true,
		"sync":      true,
		"skills":    true,
		"mcp":       true,
	}

	ErrPackInvalid         = errors.New("rules_pack_invalid")
	ErrManifestInvalid     = errors.New("rules_manifest_invalid")
	ErrManifestMissing     = errors.New("rules_manifest_missing")
	ErrVersionIncompatible = errors.New("rules_version_incompatible")
	ErrDigestMismatch      = errors.New("rules_sha256_mismatch")
	ErrSymlinkForbidden    = errors.New("rules_symlink_forbidden")
	ErrUnsafePath          = errors.New("rules_unsafe_path")
	ErrVersionConflict     = errors.New("rules_version_conflict")
	ErrVersionNotFound     = errors.New("rules_version_not_found")
	ErrArchiveInvalid      = errors.New("rules_archive_invalid")
	ErrArchiveTooLarge     = errors.New("rules_archive_too_large")
	ErrArchiveSHA256       = errors.New("rules_archive_sha256_mismatch")
	ErrPreviousMissing     = errors.New("rules_previous_version_missing")
)

// Manifest is the strict wire schema of rules-manifest.json (schema_version: 1).
type Manifest struct {
	SchemaVersion  int         `json:"schema_version"`
	RulesVersion   string      `json:"rules_version"`
	MinXzhiVersion string      `json:"min_xzhi_version"`
	Files          []FileEntry `json:"files"`
}

// FileEntry describes one verified file inside a rules pack.
type FileEntry struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

type manifestWire struct {
	SchemaVersion  *int             `json:"schema_version"`
	RulesVersion   *string          `json:"rules_version"`
	MinXzhiVersion *string          `json:"min_xzhi_version"`
	Files          *[]fileEntryWire `json:"files"`
}

type fileEntryWire struct {
	Path      *string `json:"path"`
	SHA256    *string `json:"sha256"`
	SizeBytes *int64  `json:"size_bytes"`
}

// stateFile is the strict bounded Windows version-pointer state file (<root>/state.json).
type stateFile struct {
	SchemaVersion int    `json:"schema_version"`
	Current       string `json:"current"`
	Previous      string `json:"previous,omitempty"`
}

type stateFileWire struct {
	SchemaVersion *int    `json:"schema_version"`
	Current       *string `json:"current"`
	Previous      *string `json:"previous"`
}

func parseStateJSON(data []byte) (stateFile, error) {
	if len(data) == 0 || int64(len(data)) > MaxStateBytes {
		return stateFile{}, ErrPackInvalid
	}
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return stateFile{}, ErrPackInvalid
	}
	var w stateFileWire
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{
		MaxBytes: MaxStateBytes, MaxDepth: 4, MaxElements: 16,
	}, &w); err != nil {
		return stateFile{}, ErrPackInvalid
	}
	if w.SchemaVersion == nil || *w.SchemaVersion != SchemaVersion || w.Current == nil {
		return stateFile{}, ErrPackInvalid
	}
	if !ValidVersion(*w.Current) {
		return stateFile{}, ErrPackInvalid
	}
	prev := ""
	if w.Previous != nil && *w.Previous != "" {
		if !ValidVersion(*w.Previous) || *w.Previous == *w.Current {
			return stateFile{}, ErrPackInvalid
		}
		prev = *w.Previous
	}
	return stateFile{
		SchemaVersion: *w.SchemaVersion,
		Current:       *w.Current,
		Previous:      prev,
	}, nil
}

// nextStateOnSwitch computes the next state.json transition. Switching to the
// same active version preserves Previous so rollback still targets the prior release.
func nextStateOnSwitch(cur stateFile, targetVer string) (stateFile, error) {
	if !ValidVersion(targetVer) {
		return stateFile{}, ErrPackInvalid
	}
	prev := cur.Previous
	if cur.Current != "" && cur.Current != targetVer {
		prev = cur.Current
	}
	return stateFile{
		SchemaVersion: SchemaVersion,
		Current:       targetVer,
		Previous:      prev,
	}, nil
}

func marshalStateJSON(s stateFile) ([]byte, error) {
	if s.SchemaVersion != SchemaVersion || !ValidVersion(s.Current) {
		return nil, ErrPackInvalid
	}
	if s.Previous != "" && !ValidVersion(s.Previous) {
		return nil, ErrPackInvalid
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Pack is a verified, immutable snapshot handle for a rules pack on disk.
type Pack struct {
	Dir            string               `json:"dir"`
	ResolvedDir    string               `json:"resolved_dir"`
	Manifest       Manifest             `json:"manifest"`
	ManifestSHA256 string               `json:"manifest_sha256"`
	Files          map[string]FileEntry `json:"-"`
}

// FilePath returns the verified absolute path of a relative entry listed in the manifest.
func (p Pack) FilePath(rel string) (string, bool) {
	if p.Files == nil {
		return "", false
	}
	if _, ok := p.Files[rel]; !ok {
		return "", false
	}
	return filepath.Join(p.ResolvedDir, filepath.FromSlash(rel)), true
}

// PMDRulesetPath returns the verified pmd/ruleset.xml path if present in the pack.
func (p Pack) PMDRulesetPath() string {
	path, _ := p.FilePath(RelPMDRuleset)
	return path
}

// FormatterXMLPath returns the verified spotless/eclipse-formatter.xml path if present.
func (p Pack) FormatterXMLPath() string {
	path, _ := p.FilePath(RelFormatterXML)
	return path
}

// ArchUnitConfigPath returns the verified archunit/default-rules.json path if present.
func (p Pack) ArchUnitConfigPath() string {
	path, _ := p.FilePath(RelArchUnitConfig)
	return path
}

// VerifyOptions configures Verify.
type VerifyOptions struct {
	PackDir            string
	BaseDir            string
	CurrentXzhiVersion string
	ExpectedVersion    string
	ExpectedSHA256     string
}

// InstallOptions configures Install.
type InstallOptions struct {
	ArchivePath        string
	SHA256             string
	SHA256File         string
	Root               string
	CurrentXzhiVersion string
	Activate           bool
	Apply              bool
	DryRun             bool
}

// InstallResult summarizes an install (or dry-run preview).
type InstallResult struct {
	Status           string `json:"status"`
	Action           string `json:"action"` // preview | installed | already_installed
	DryRun           bool   `json:"dry_run"`
	Root             string `json:"root"`
	RulesVersion     string `json:"rules_version"`
	MinXzhiVersion   string `json:"min_xzhi_version"`
	ManifestSHA256   string `json:"manifest_sha256"`
	ArchiveSHA256    string `json:"archive_sha256"`
	FileCount        int    `json:"file_count"`
	ReleaseDir       string `json:"release_dir"`
	Activated        bool   `json:"activated"`
	WouldActivate    bool   `json:"would_activate,omitempty"`
	PreviousVersion  string `json:"previous_version,omitempty"`
	AlreadyInstalled bool   `json:"already_installed,omitempty"`
}

// ListOptions configures List.
type ListOptions struct {
	Root string
}

// ListResult summarizes installed rules pack versions and current/previous pointers.
type ListResult struct {
	Status          string   `json:"status"`
	Root            string   `json:"root"`
	CurrentVersion  string   `json:"current_version,omitempty"`
	PreviousVersion string   `json:"previous_version,omitempty"`
	Versions        []string `json:"versions"`
}

// SwitchOptions configures Switch.
type SwitchOptions struct {
	Root               string
	Version            string
	CurrentXzhiVersion string
	DryRun             bool
}

// RollbackOptions configures Rollback.
type RollbackOptions struct {
	Root               string
	Version            string
	CurrentXzhiVersion string
	DryRun             bool
}

// SwitchResult summarizes a switch or rollback operation.
type SwitchResult struct {
	Status          string `json:"status"`
	Action          string `json:"action"` // switch | rollback | preview_switch | preview_rollback
	DryRun          bool   `json:"dry_run"`
	Root            string `json:"root"`
	Version         string `json:"version"`
	PreviousVersion string `json:"previous_version,omitempty"`
	ManifestSHA256  string `json:"manifest_sha256"`
	CurrentLink     string `json:"current_link"`
}

// ResolvePackDir resolves a rules pack directory, allowing only a controlled
// `<root>/current` symlink pointing strictly into `<root>/releases/<ver>` on
// Unix while rejecting all other symlinks/reparse points.
func ResolvePackDir(dir string) (string, error) {
	return resolvePackDir(dir, "")
}

// ResolveRulesPack verifies a rules pack directory against rules-manifest.json
// and checks min_xzhi_version compatibility with currentXzhiVersion.
func ResolveRulesPack(dir, currentXzhiVersion string) (Pack, error) {
	return Verify(VerifyOptions{
		PackDir:            dir,
		CurrentXzhiVersion: currentXzhiVersion,
	})
}

// Verify strictly validates a rules pack directory and all files listed in its
// rules-manifest.json.
func Verify(opts VerifyOptions) (Pack, error) {
	if opts.PackDir == "" {
		return Pack{}, ErrPackInvalid
	}
	if opts.ExpectedSHA256 != "" && !ValidSHA256(opts.ExpectedSHA256) {
		return Pack{}, ErrDigestMismatch
	}
	if opts.ExpectedVersion != "" && !ValidVersion(opts.ExpectedVersion) {
		return Pack{}, ErrManifestInvalid
	}

	origDir, err := validateAbsOrRelCleanDirPath(opts.PackDir)
	if err != nil {
		return Pack{}, err
	}

	var baseAbs string
	if opts.BaseDir != "" {
		baseAbs, err = validateAbsOrRelCleanDirPath(opts.BaseDir)
		if err != nil {
			return Pack{}, err
		}
		bfi, bErr := os.Lstat(baseAbs)
		if bErr != nil || safeio.IsReparsePoint(bfi) || !bfi.IsDir() {
			return Pack{}, ErrSymlinkForbidden
		}
		if !isWithinRoot(baseAbs, origDir) {
			return Pack{}, ErrUnsafePath
		}
	}

	resolvedDir, err := resolvePackDir(origDir, baseAbs)
	if err != nil {
		return Pack{}, err
	}

	manifestPath := filepath.Join(resolvedDir, ManifestFileName)
	manifestBytes, err := readRegularFileBounded(manifestPath, MaxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Pack{}, ErrManifestMissing
		}
		return Pack{}, err
	}
	manifestSHA := sha256Hex(manifestBytes)

	manifest, err := ParseManifest(manifestBytes)
	if err != nil {
		return Pack{}, err
	}
	if opts.ExpectedVersion != "" && manifest.RulesVersion != opts.ExpectedVersion {
		return Pack{}, fmt.Errorf("%w: version_mismatch", ErrPackInvalid)
	}
	if opts.ExpectedSHA256 != "" && subtle.ConstantTimeCompare([]byte(manifestSHA), []byte(opts.ExpectedSHA256)) != 1 {
		return Pack{}, ErrDigestMismatch
	}
	if opts.CurrentXzhiVersion != "" && manifest.MinXzhiVersion != "" {
		if !IsVersionCompatible(opts.CurrentXzhiVersion, manifest.MinXzhiVersion) {
			return Pack{}, ErrVersionIncompatible
		}
	}

	filesMap := make(map[string]FileEntry, len(manifest.Files))
	for _, ent := range manifest.Files {
		if _, dup := filesMap[ent.Path]; dup {
			return Pack{}, fmt.Errorf("%w: duplicate_entry", ErrManifestInvalid)
		}
		fullPath, err := joinAndCheckNoSymlink(resolvedDir, ent.Path, false)
		if err != nil {
			return Pack{}, err
		}
		gotSHA, gotSize, err := hashRegularFileBounded(fullPath, MaxFileBytes)
		if err != nil {
			return Pack{}, err
		}
		if gotSize != ent.SizeBytes {
			return Pack{}, fmt.Errorf("%w: size_mismatch", ErrDigestMismatch)
		}
		if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(ent.SHA256)) != 1 {
			return Pack{}, ErrDigestMismatch
		}
		filesMap[ent.Path] = ent
	}

	// Always enforce strict audit: refuse ANY symlink anywhere in the pack
	// (including root-level symlinks) and ANY unlisted file.
	if err := auditPackEntries(resolvedDir, filesMap); err != nil {
		return Pack{}, err
	}

	return Pack{
		Dir:            origDir,
		ResolvedDir:    resolvedDir,
		Manifest:       manifest,
		ManifestSHA256: manifestSHA,
		Files:          filesMap,
	}, nil
}

func auditPackEntries(resolvedDir string, listed map[string]FileEntry) error {
	return filepath.WalkDir(resolvedDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return ErrPackInvalid
		}
		if p == resolvedDir {
			return nil
		}
		rel, rErr := filepath.Rel(resolvedDir, p)
		if rErr != nil {
			return ErrUnsafePath
		}
		relPOSIX := filepath.ToSlash(rel)

		if d.Type()&os.ModeSymlink != 0 {
			return ErrSymlinkForbidden
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return ErrPackInvalid
		}
		if relPOSIX != ManifestFileName {
			if _, ok := listed[relPOSIX]; !ok {
				return fmt.Errorf("%w: unexpected_file", ErrPackInvalid)
			}
		}
		return nil
	})
}

// ParseManifest strictly validates rules-manifest.json bytes.
func ParseManifest(data []byte) (Manifest, error) {
	if len(data) == 0 || int64(len(data)) > MaxManifestBytes {
		return Manifest{}, ErrManifestInvalid
	}
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return Manifest{}, ErrManifestInvalid
	}
	var w manifestWire
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{
		MaxBytes: MaxManifestBytes, MaxDepth: 16, MaxElements: 100000,
	}, &w); err != nil {
		return Manifest{}, ErrManifestInvalid
	}
	if w.SchemaVersion == nil || *w.SchemaVersion != SchemaVersion ||
		w.RulesVersion == nil || w.Files == nil {
		return Manifest{}, ErrManifestInvalid
	}
	ver := *w.RulesVersion
	if !ValidVersion(ver) {
		return Manifest{}, ErrManifestInvalid
	}
	minVer := ""
	if w.MinXzhiVersion != nil {
		minVer = *w.MinXzhiVersion
		if !ValidVersion(minVer) {
			return Manifest{}, ErrManifestInvalid
		}
	}
	if len(*w.Files) == 0 || len(*w.Files) > MaxFiles {
		return Manifest{}, ErrManifestInvalid
	}
	files := make([]FileEntry, 0, len(*w.Files))
	seen := make(map[string]struct{}, len(*w.Files))
	seenDirs := make(map[string]struct{})
	for _, fw := range *w.Files {
		if fw.Path == nil || fw.SHA256 == nil || fw.SizeBytes == nil {
			return Manifest{}, ErrManifestInvalid
		}
		rel := *fw.Path
		if !ValidRelPath(rel) || rel == ManifestFileName {
			return Manifest{}, ErrUnsafePath
		}
		if err := recordFoldedPath(seen, seenDirs, rel, false); err != nil {
			return Manifest{}, ErrManifestInvalid
		}
		sha := *fw.SHA256
		if !ValidSHA256(sha) {
			return Manifest{}, ErrDigestMismatch
		}
		sz := *fw.SizeBytes
		if sz < 0 || sz > MaxFileBytes {
			return Manifest{}, ErrManifestInvalid
		}
		files = append(files, FileEntry{Path: rel, SHA256: sha, SizeBytes: sz})
	}
	return Manifest{
		SchemaVersion:  *w.SchemaVersion,
		RulesVersion:   ver,
		MinXzhiVersion: minVer,
		Files:          files,
	}, nil
}

// Install verifies and safely extracts a rules pack tar.gz archive into
// <root>/releases/<rules_version>, optionally switching <root>/current atomically.
// Unless Apply or Activate is true (and DryRun is false), it runs in preview
// mode and writes nothing under Root.
func Install(opts InstallOptions) (InstallResult, error) {
	dryRun := opts.DryRun || (!opts.Apply && !opts.Activate)
	if opts.DryRun && opts.Apply {
		return InstallResult{}, fmt.Errorf("%w: conflicting_modes", ErrPackInvalid)
	}
	if opts.ArchivePath == "" || opts.Root == "" {
		return InstallResult{}, ErrPackInvalid
	}
	if opts.SHA256 != "" && opts.SHA256File != "" {
		return InstallResult{}, fmt.Errorf("%w: conflicting_sha256_flags", ErrPackInvalid)
	}

	archivePath, err := validateAbsOrRelCleanFilePath(opts.ArchivePath)
	if err != nil {
		return InstallResult{}, err
	}
	rootDir, err := validateAbsOrRelCleanDirPath(opts.Root)
	if err != nil {
		return InstallResult{}, err
	}

	// Determine expected archive SHA-256 (if provided) BEFORE reading/extracting tar.
	expectedSHA := ""
	if opts.SHA256 != "" {
		if !ValidSHA256(opts.SHA256) {
			return InstallResult{}, ErrArchiveSHA256
		}
		expectedSHA = opts.SHA256
	} else if opts.SHA256File != "" {
		shaPath, sErr := validateAbsOrRelCleanFilePath(opts.SHA256File)
		if sErr != nil {
			return InstallResult{}, sErr
		}
		parsed, pErr := parseSHA256File(shaPath)
		if pErr != nil {
			return InstallResult{}, pErr
		}
		expectedSHA = parsed
	}

	// Verify archive is a regular non-symlink file and hash it BEFORE extraction.
	archiveSHA, archiveSize, err := hashRegularFileBounded(archivePath, MaxArchiveBytes)
	if err != nil {
		return InstallResult{}, err
	}
	if archiveSize == 0 {
		return InstallResult{}, ErrArchiveInvalid
	}
	if expectedSHA != "" && subtle.ConstantTimeCompare([]byte(archiveSHA), []byte(expectedSHA)) != 1 {
		return InstallResult{}, ErrArchiveSHA256
	}

	// Validate root path safety (if it already exists).
	if lfi, lErr := os.Lstat(rootDir); lErr == nil {
		if safeio.IsReparsePoint(lfi) {
			return InstallResult{}, ErrSymlinkForbidden
		}
		if !lfi.IsDir() {
			return InstallResult{}, ErrPackInvalid
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return InstallResult{}, ErrPackInvalid
	}

	releasesDir := filepath.Join(rootDir, ReleasesDirName)
	if lfi, lErr := os.Lstat(releasesDir); lErr == nil {
		if safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
			return InstallResult{}, ErrSymlinkForbidden
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return InstallResult{}, ErrPackInvalid
	}

	// Prepare isolated staging directory.
	// Dry-run ALWAYS stages outside rootDir (strictly zero writes under rootDir).
	var stageParent string
	if dryRun {
		stageParent = ""
	} else {
		if err := ensureRealDir(rootDir, 0o755); err != nil {
			return InstallResult{}, err
		}
		if err := ensureRealDir(releasesDir, 0o755); err != nil {
			return InstallResult{}, err
		}
		stageParent = releasesDir
	}

	stageDir, err := os.MkdirTemp(stageParent, ".install-tmp-*")
	if err != nil {
		return InstallResult{}, ErrPackInvalid
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	if err := extractTarGzSafe(archivePath, stageDir); err != nil {
		return InstallResult{}, err
	}

	pack, err := Verify(VerifyOptions{
		PackDir:            stageDir,
		CurrentXzhiVersion: opts.CurrentXzhiVersion,
	})
	if err != nil {
		return InstallResult{}, err
	}

	ver := pack.Manifest.RulesVersion
	targetDir := filepath.Join(releasesDir, ver)

	res := InstallResult{
		Status:         "ok",
		DryRun:         dryRun,
		Root:           rootDir,
		RulesVersion:   ver,
		MinXzhiVersion: pack.Manifest.MinXzhiVersion,
		ManifestSHA256: pack.ManifestSHA256,
		ArchiveSHA256:  archiveSHA,
		FileCount:      len(pack.Manifest.Files),
		ReleaseDir:     targetDir,
	}

	var unlock func()
	ownedByInstaller := false
	if !dryRun {
		var lockErr error
		unlock, ownedByInstaller, lockErr = acquireStateLock(rootDir)
		if lockErr != nil {
			return InstallResult{}, lockErr
		}
		defer unlock()
	}

	// Check if target version already exists.
	alreadyInstalled := false
	if lfi, lErr := os.Lstat(targetDir); lErr == nil {
		if safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
			return InstallResult{}, ErrSymlinkForbidden
		}
		existingPack, vErr := Verify(VerifyOptions{
			PackDir:            targetDir,
			BaseDir:            rootDir,
			CurrentXzhiVersion: opts.CurrentXzhiVersion,
		})
		if vErr != nil || subtle.ConstantTimeCompare([]byte(existingPack.ManifestSHA256), []byte(pack.ManifestSHA256)) != 1 ||
			!equalFileMaps(existingPack.Files, pack.Files) {
			return InstallResult{}, ErrVersionConflict
		}
		alreadyInstalled = true
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return InstallResult{}, ErrPackInvalid
	}

	if dryRun {
		res.AlreadyInstalled = alreadyInstalled
		if alreadyInstalled {
			res.Action = "already_installed"
		} else {
			res.Action = "preview"
		}
		res.WouldActivate = opts.Activate
		if cur, cErr := readCurrentVersion(rootDir); cErr == nil {
			res.PreviousVersion = cur
		}
		return res, nil
	}

	if alreadyInstalled {
		res.Action = "already_installed"
		res.AlreadyInstalled = true
	} else {
		// MkdirTemp defaults to 0700; relax to 0755 so shared /opt deployments remain readable.
		if err := os.Chmod(stageDir, 0o755); err != nil {
			return InstallResult{}, fmt.Errorf("%w: chmod_failed", ErrPackInvalid)
		}
		if err := os.Rename(stageDir, targetDir); err != nil {
			return InstallResult{}, fmt.Errorf("%w: rename_failed", ErrPackInvalid)
		}
		cleanupStage = false
		res.Action = "installed"
	}

	if opts.Activate {
		sw, sErr := switchVersionLocked(SwitchOptions{
			Root:               rootDir,
			Version:            ver,
			CurrentXzhiVersion: opts.CurrentXzhiVersion,
			DryRun:             false,
		}, "switch", !ownedByInstaller)
		if sErr != nil {
			return InstallResult{}, sErr
		}
		res.Activated = true
		res.PreviousVersion = sw.PreviousVersion
	}
	return res, nil
}

// List reports installed versions under <root>/releases and the current/previous pointers.
func List(opts ListOptions) (ListResult, error) {
	if opts.Root == "" {
		return ListResult{}, ErrPackInvalid
	}
	rootDir, err := validateAbsOrRelCleanDirPath(opts.Root)
	if err != nil {
		return ListResult{}, err
	}
	rfi, err := os.Lstat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ListResult{}, ErrVersionNotFound
		}
		return ListResult{}, ErrPackInvalid
	}
	if safeio.IsReparsePoint(rfi) || !rfi.IsDir() {
		return ListResult{}, ErrSymlinkForbidden
	}

	cur, err := readCurrentVersion(rootDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ListResult{}, err
	}
	prev, err := readPreviousVersion(rootDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return ListResult{}, err
	}

	versions := []string{}
	releasesDir := filepath.Join(rootDir, ReleasesDirName)
	if lfi, lErr := os.Lstat(releasesDir); lErr == nil {
		if safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
			return ListResult{}, ErrSymlinkForbidden
		}
		entries, rErr := os.ReadDir(releasesDir)
		if rErr != nil {
			return ListResult{}, ErrPackInvalid
		}
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".install-tmp-") {
				continue
			}
			if e.Type()&os.ModeSymlink != 0 {
				return ListResult{}, ErrSymlinkForbidden
			}
			if !e.IsDir() {
				continue
			}
			if !ValidVersion(name) {
				continue
			}
			versions = append(versions, name)
		}
		sort.Strings(versions)
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return ListResult{}, ErrPackInvalid
	}

	return ListResult{
		Status:          "ok",
		Root:            rootDir,
		CurrentVersion:  cur,
		PreviousVersion: prev,
		Versions:        versions,
	}, nil
}

// Switch atomically updates <root>/current symlink to releases/<version> after
// verifying integrity and min_xzhi_version compatibility.
func Switch(opts SwitchOptions) (SwitchResult, error) {
	return switchVersion(opts, "switch")
}

// Rollback verifies and atomically switches <root>/current back to the previous
// version recorded in <root>/.previous (or an explicit opts.Version).
func Rollback(opts RollbackOptions) (SwitchResult, error) {
	if opts.Root == "" {
		return SwitchResult{}, ErrPackInvalid
	}
	rootDir, err := validateAbsOrRelCleanDirPath(opts.Root)
	if err != nil {
		return SwitchResult{}, err
	}
	ownedByInstaller := false
	if !opts.DryRun {
		unlock, owned, lockErr := acquireStateLock(rootDir)
		if lockErr != nil {
			return SwitchResult{}, lockErr
		}
		ownedByInstaller = owned
		defer unlock()
	}
	targetVer := opts.Version
	if targetVer == "" {
		prev, pErr := readPreviousVersion(rootDir)
		if pErr != nil {
			if errors.Is(pErr, os.ErrNotExist) {
				return SwitchResult{}, ErrPreviousMissing
			}
			return SwitchResult{}, pErr
		}
		if prev == "" {
			return SwitchResult{}, ErrPreviousMissing
		}
		targetVer = prev
	}
	return switchVersionLocked(SwitchOptions{
		Root:               rootDir,
		Version:            targetVer,
		CurrentXzhiVersion: opts.CurrentXzhiVersion,
		DryRun:             opts.DryRun,
	}, "rollback", !ownedByInstaller)
}

func acquireStateLock(rootDir string) (func(), bool, error) {
	rfi, err := os.Lstat(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, ErrVersionNotFound
		}
		return nil, false, ErrPackInvalid
	}
	if safeio.IsReparsePoint(rfi) || !rfi.IsDir() {
		return nil, false, ErrSymlinkForbidden
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, false, ErrPackInvalid
	}
	f, err := safeio.OpenLockFile(rootDir, root, StateLockFileName)
	_ = root.Close()
	if err != nil {
		if safeio.IsSymlinkError(err) {
			return nil, false, ErrSymlinkForbidden
		}
		return nil, false, ErrPackInvalid
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		err := safeio.TryLockExclusive(f)
		if err == nil {
			// Check installer lock after holding .state.lock so in-flight CLI ops drain
			// before install snapshots, and queued ops abort once .install.lock is held.
			owned, cErr := checkInstallLock(rootDir)
			if cErr != nil {
				_ = safeio.UnlockFile(f)
				_ = f.Close()
				return nil, false, cErr
			}
			return func() {
				_ = safeio.UnlockFile(f)
				_ = f.Close()
			}, owned, nil
		}
		if !errors.Is(err, safeio.ErrWouldBlock) {
			_ = f.Close()
			return nil, false, ErrPackInvalid
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, false, fmt.Errorf("%w: state_lock_timeout", ErrPackInvalid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func switchVersion(opts SwitchOptions, kind string) (SwitchResult, error) {
	if opts.Root == "" || !ValidVersion(opts.Version) {
		return SwitchResult{}, ErrPackInvalid
	}
	rootDir, err := validateAbsOrRelCleanDirPath(opts.Root)
	if err != nil {
		return SwitchResult{}, err
	}
	ownedByInstaller := false
	if !opts.DryRun {
		unlock, owned, lockErr := acquireStateLock(rootDir)
		if lockErr != nil {
			return SwitchResult{}, lockErr
		}
		ownedByInstaller = owned
		defer unlock()
	}
	opts.Root = rootDir
	return switchVersionLocked(opts, kind, !ownedByInstaller)
}

func switchVersionLocked(opts SwitchOptions, kind string, syncCombo bool) (SwitchResult, error) {
	if opts.Root == "" || !ValidVersion(opts.Version) {
		return SwitchResult{}, ErrPackInvalid
	}
	rootDir, err := validateAbsOrRelCleanDirPath(opts.Root)
	if err != nil {
		return SwitchResult{}, err
	}
	rfi, err := os.Lstat(rootDir)
	if err != nil {
		return SwitchResult{}, ErrVersionNotFound
	}
	if safeio.IsReparsePoint(rfi) || !rfi.IsDir() {
		return SwitchResult{}, ErrSymlinkForbidden
	}

	releasesDir := filepath.Join(rootDir, ReleasesDirName)
	lfi, err := os.Lstat(releasesDir)
	if err != nil {
		return SwitchResult{}, ErrVersionNotFound
	}
	if safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
		return SwitchResult{}, ErrSymlinkForbidden
	}

	targetDir := filepath.Join(releasesDir, opts.Version)
	tfi, err := os.Lstat(targetDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SwitchResult{}, ErrVersionNotFound
		}
		return SwitchResult{}, ErrPackInvalid
	}
	if safeio.IsReparsePoint(tfi) || !tfi.IsDir() {
		return SwitchResult{}, ErrSymlinkForbidden
	}

	pack, err := Verify(VerifyOptions{
		PackDir:            targetDir,
		BaseDir:            rootDir,
		CurrentXzhiVersion: opts.CurrentXzhiVersion,
		ExpectedVersion:    opts.Version,
	})
	if err != nil {
		return SwitchResult{}, err
	}

	currentLink := currentPointerPath(rootDir)
	prevVer, err := readCurrentVersion(rootDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return SwitchResult{}, err
	}

	action := kind
	if opts.DryRun {
		action = "preview_" + kind
		return SwitchResult{
			Status:          "ok",
			Action:          action,
			DryRun:          true,
			Root:            rootDir,
			Version:         opts.Version,
			PreviousVersion: prevVer,
			ManifestSHA256:  pack.ManifestSHA256,
			CurrentLink:     currentLink,
		}, nil
	}

	var (
		comboPath string
		comboTmp  string
		comboPre  os.FileInfo
		snap      switchStateSnapshot
	)
	if syncCombo {
		var comboData []byte
		comboPath, comboData, err = prepareComboActiveSync(rootDir, opts.Version)
		if err != nil {
			return SwitchResult{}, err
		}
		if comboPath != "" {
			// Stage combo update before mutating rules pointers so read-only parent dirs fail cleanly.
			comboTmp, comboPre, err = writeTempFileSynced(comboPath, comboData, ".active.json.tmp-")
			if err != nil {
				return SwitchResult{}, err
			}
			snap, err = snapshotSwitchState(rootDir)
			if err != nil {
				_ = os.Remove(comboTmp)
				return SwitchResult{}, err
			}
		}
	}
	if err := commitSwitchState(rootDir, opts.Version, prevVer); err != nil {
		if comboTmp != "" {
			_ = os.Remove(comboTmp)
		}
		return SwitchResult{}, err
	}
	if comboTmp != "" {
		if err := renameTempReplace(comboTmp, comboPath, comboPre); err != nil {
			_ = os.Remove(comboTmp)
			if rbErr := restoreSwitchState(rootDir, snap); rbErr != nil {
				return SwitchResult{}, fmt.Errorf("%w: combo_commit_and_rollback_failed: %v", err, rbErr)
			}
			return SwitchResult{}, err
		}
	}

	return SwitchResult{
		Status:          "ok",
		Action:          action,
		DryRun:          false,
		Root:            rootDir,
		Version:         opts.Version,
		PreviousVersion: prevVer,
		ManifestSHA256:  pack.ManifestSHA256,
		CurrentLink:     currentLink,
	}, nil
}

type comboEntry struct {
	RuntimeVersion string `json:"runtime_version"`
	RulesVersion   string `json:"rules_version"`
	RuntimeDir     string `json:"runtime_dir"`
	RulesDir       string `json:"rules_dir"`
}

type comboFile struct {
	SchemaVersion  int         `json:"schema_version"`
	RuntimeVersion string      `json:"runtime_version"`
	RulesVersion   string      `json:"rules_version"`
	RuntimeDir     string      `json:"runtime_dir"`
	RulesDir       string      `json:"rules_dir"`
	Previous       *comboEntry `json:"previous,omitempty"`
}

func validComboEntry(e comboEntry) bool {
	return ValidVersion(e.RuntimeVersion) &&
		ValidVersion(e.RulesVersion) &&
		e.RuntimeDir == "runtime/releases/"+e.RuntimeVersion &&
		e.RulesDir == "rules/releases/"+e.RulesVersion
}

func isComboRulesRoot(rootDir string) bool {
	if filepath.Base(rootDir) == "rules" {
		return true
	}
	rfi, err := os.Lstat(rootDir)
	if err != nil {
		return false
	}
	cfi, err := os.Lstat(filepath.Join(filepath.Dir(rootDir), "rules"))
	if err != nil {
		return false
	}
	return os.SameFile(rfi, cfi)
}

func checkInstallLock(rootDir string) (bool, error) {
	if !isComboRulesRoot(rootDir) {
		return false, nil
	}
	lockPath := filepath.Join(filepath.Dir(rootDir), ".install.lock")
	held, tokenPath, err := installLockHeld(lockPath)
	if err != nil {
		return false, err
	}
	if !held {
		return false, nil
	}
	envToken := os.Getenv("XZHI_INSTALL_LOCK_TOKEN")
	if envToken != "" && tokenPath != "" {
		if data, rErr := readRegularFileBounded(tokenPath, 256); rErr == nil {
			tok := strings.TrimSpace(string(data))
			if tok != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(envToken)) == 1 {
				return true, nil
			}
		}
	}
	return false, fmt.Errorf("%w: install_lock_held", ErrPackInvalid)
}

func prepareComboActiveSync(rootDir, targetVer string) (string, []byte, error) {
	if !isComboRulesRoot(rootDir) {
		return "", nil, nil
	}
	activePath := filepath.Join(filepath.Dir(rootDir), "active.json")
	data, err := readRegularFileBounded(activePath, MaxStateBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, nil
		}
		return "", nil, err
	}
	if err := strictjson.RejectNullKeys(data, nil); err != nil {
		return "", nil, ErrPackInvalid
	}
	var cur comboFile
	if err := strictjson.UnmarshalStrict(data, strictjson.Options{
		MaxBytes: MaxStateBytes, MaxDepth: 4, MaxElements: 32,
	}, &cur); err != nil {
		return "", nil, ErrPackInvalid
	}
	oldEntry := comboEntry{
		RuntimeVersion: cur.RuntimeVersion,
		RulesVersion:   cur.RulesVersion,
		RuntimeDir:     cur.RuntimeDir,
		RulesDir:       cur.RulesDir,
	}
	if cur.SchemaVersion != SchemaVersion || !validComboEntry(oldEntry) {
		return "", nil, ErrPackInvalid
	}
	next := comboFile{
		SchemaVersion:  SchemaVersion,
		RuntimeVersion: cur.RuntimeVersion,
		RulesVersion:   targetVer,
		RuntimeDir:     cur.RuntimeDir,
		RulesDir:       "rules/releases/" + targetVer,
	}
	if oldEntry.RulesVersion != targetVer {
		next.Previous = &oldEntry
	} else if cur.Previous != nil && validComboEntry(*cur.Previous) && *cur.Previous != oldEntry {
		next.Previous = cur.Previous
	}
	return activePath, MarshalJSONBytes(next), nil
}

// --- Safe archive extraction ---

func extractTarGzSafe(archivePath, dstDir string) error {
	f, err := safeio.OpenNoFollowReadNonBlock(archivePath)
	if err != nil {
		if safeio.IsSymlinkError(err) {
			return ErrSymlinkForbidden
		}
		return ErrArchiveInvalid
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return ErrArchiveInvalid
	}
	if fi.Size() > MaxArchiveBytes {
		return ErrArchiveTooLarge
	}

	gzr, err := gzip.NewReader(io.LimitReader(f, MaxArchiveBytes+1))
	if err != nil {
		return ErrArchiveInvalid
	}
	defer gzr.Close()

	// Guard against gzip bombs at the stream layer too.
	tr := tar.NewReader(io.LimitReader(gzr, MaxExtractedBytes+16<<20))

	wrapperPrefix := ""
	hasWrapper := false
	wrapperSet := false
	seenFiles := make(map[string]struct{})
	seenDirs := make(map[string]struct{})
	var totalBytes int64
	var fileCount int

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ErrArchiveInvalid
		}
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
			// allowed
		case tar.TypeSymlink, tar.TypeLink:
			return ErrSymlinkForbidden
		default:
			// Reject FIFO, char/block devices, PAX global headers, etc.
			return ErrArchiveInvalid
		}

		if hdr.Linkname != "" {
			return ErrSymlinkForbidden
		}
		cleanRel, err := sanitizeTarEntryName(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if err != nil {
			return err
		}
		if cleanRel == "" {
			// Skip bare "." / "./" directory entry.
			continue
		}

		// Determine consistent single wrapper directory (e.g. xzhi-rules-2026.12.1/) or flat layout.
		top, rest, hasSlash := strings.Cut(cleanRel, "/")
		if !wrapperSet {
			if top == ManifestFileName && !hasSlash {
				hasWrapper = false
				wrapperSet = true
			} else if hdr.Typeflag == tar.TypeDir && !hasSlash && !controlledDirs[top] {
				hasWrapper = true
				wrapperPrefix = top
				wrapperSet = true
				continue
			} else if hasSlash && !controlledDirs[top] {
				hasWrapper = true
				wrapperPrefix = top
				wrapperSet = true
			} else {
				hasWrapper = false
				wrapperSet = true
			}
		}

		rel := cleanRel
		if hasWrapper {
			if top == wrapperPrefix && !hasSlash {
				// Top-level wrapper dir entry itself.
				if hdr.Typeflag != tar.TypeDir {
					return ErrArchiveInvalid
				}
				continue
			}
			if !hasSlash || top != wrapperPrefix {
				return ErrUnsafePath
			}
			rel = rest
			if rel == "" {
				continue
			}
		}

		if !ValidRelPath(rel) {
			return ErrUnsafePath
		}

		if hdr.Typeflag == tar.TypeDir {
			if err := recordFoldedPath(seenFiles, seenDirs, rel, true); err != nil {
				if errors.Is(err, errDuplicateDir) {
					continue
				}
				return fmt.Errorf("%w: duplicate_tar_entry", ErrArchiveInvalid)
			}
			if err := mkdirAllNoSymlink(dstDir, rel); err != nil {
				return err
			}
			continue
		}

		// Regular file.
		if err := recordFoldedPath(seenFiles, seenDirs, rel, false); err != nil {
			return fmt.Errorf("%w: duplicate_tar_entry", ErrArchiveInvalid)
		}
		fileCount++
		if fileCount > MaxFiles {
			return ErrArchiveTooLarge
		}
		if hdr.Size < 0 || hdr.Size > MaxFileBytes {
			return ErrArchiveTooLarge
		}
		if totalBytes+hdr.Size > MaxExtractedBytes {
			return ErrArchiveTooLarge
		}

		parentRel := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rel)))
		if parentRel != "." && parentRel != "" {
			if err := mkdirAllNoSymlink(dstDir, parentRel); err != nil {
				return err
			}
		}
		dstPath := filepath.Join(dstDir, filepath.FromSlash(rel))
		if err := writeExtractedFile(dstPath, tr, hdr.Size); err != nil {
			return err
		}
		totalBytes += hdr.Size
	}

	if fileCount == 0 {
		return ErrArchiveInvalid
	}
	return nil
}

func sanitizeTarEntryName(raw string, isDir bool) (string, error) {
	if raw == "" || len(raw) > MaxPathLen || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return "", ErrUnsafePath
	}
	if strings.ContainsRune(raw, '\\') {
		return "", ErrUnsafePath
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", ErrUnsafePath
		}
	}
	if strings.HasPrefix(raw, "/") {
		return "", ErrUnsafePath
	}
	// Reject Windows drive prefix like "C:/..."
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", ErrUnsafePath
	}
	// Allow a single leading "./" and a single trailing "/" on directories.
	s := strings.TrimPrefix(raw, "./")
	if isDir {
		s = strings.TrimSuffix(s, "/")
	}
	if s == "" || s == "." {
		if isDir {
			return "", nil
		}
		return "", ErrUnsafePath
	}
	if err := safeio.ValidateStrictRelSlashPath(s); err != nil {
		return "", ErrUnsafePath
	}
	return s, nil
}

func mkdirAllNoSymlink(root, relPOSIX string) error {
	cur := root
	for _, part := range strings.Split(relPOSIX, "/") {
		if part == "" || part == "." || part == ".." {
			return ErrUnsafePath
		}
		cur = filepath.Join(cur, part)
		if fi, err := os.Lstat(cur); err == nil {
			if safeio.IsReparsePoint(fi) || !fi.IsDir() {
				return ErrSymlinkForbidden
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return ErrPackInvalid
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return ErrPackInvalid
			}
			fi, lErr := os.Lstat(cur)
			if lErr != nil || safeio.IsReparsePoint(fi) || !fi.IsDir() {
				return ErrSymlinkForbidden
			}
		}
	}
	return nil
}

func writeExtractedFile(dstPath string, r io.Reader, expectedSize int64) error {
	f, err := safeio.OpenExclusiveCreate(dstPath, 0o644)
	if err != nil {
		return ErrArchiveInvalid
	}
	n, cpErr := io.Copy(f, io.LimitReader(r, expectedSize+1))
	closeErr := f.Close()
	if cpErr != nil || closeErr != nil || n != expectedSize {
		_ = os.Remove(dstPath)
		if n > expectedSize {
			return ErrArchiveTooLarge
		}
		return ErrArchiveInvalid
	}
	return nil
}

func ensureRealDir(dir string, perm os.FileMode) error {
	if lfi, err := os.Lstat(dir); err == nil {
		if safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
			return ErrSymlinkForbidden
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrPackInvalid
	}
	if err := os.MkdirAll(dir, perm); err != nil {
		return ErrPackInvalid
	}
	lfi, err := os.Lstat(dir)
	if err != nil || safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
		return ErrSymlinkForbidden
	}
	return nil
}

func validateAbsOrRelCleanDirPath(raw string) (string, error) {
	return validateRawPathToAbs(raw)
}

func validateAbsOrRelCleanFilePath(raw string) (string, error) {
	return validateRawPathToAbs(raw)
}

func validateRawPathToAbs(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return "", ErrUnsafePath
	}
	if runtime.GOOS == "windows" {
		if filepath.IsAbs(raw) {
			if err := safeio.ValidateWindowsAbsPath(raw); err != nil {
				return "", ErrUnsafePath
			}
			return filepath.Clean(raw), nil
		}
		if err := safeio.ValidateStrictRelSlashPath(raw); err != nil {
			return "", ErrUnsafePath
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			return "", ErrUnsafePath
		}
		return filepath.Clean(abs), nil
	}
	if strings.ContainsRune(raw, '\\') {
		return "", ErrUnsafePath
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", ErrUnsafePath
		}
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == "." || seg == ".." {
			return "", ErrUnsafePath
		}
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", ErrUnsafePath
	}
	return filepath.Clean(abs), nil
}

func joinAndCheckNoSymlink(root, relPOSIX string, wantDir bool) (string, error) {
	if !ValidRelPath(relPOSIX) {
		return "", ErrUnsafePath
	}
	cur := root
	parts := strings.Split(relPOSIX, "/")
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", ErrPackInvalid
			}
			return "", ErrPackInvalid
		}
		if safeio.IsReparsePoint(fi) {
			return "", ErrSymlinkForbidden
		}
		if i < len(parts)-1 {
			if !fi.IsDir() {
				return "", ErrPackInvalid
			}
			continue
		}
		if wantDir {
			if !fi.IsDir() {
				return "", ErrPackInvalid
			}
		} else {
			if !fi.Mode().IsRegular() {
				return "", ErrPackInvalid
			}
		}
	}
	return cur, nil
}

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if safeio.IsReparsePoint(lfi) {
		return nil, ErrSymlinkForbidden
	}
	if !lfi.Mode().IsRegular() {
		return nil, ErrPackInvalid
	}
	if lfi.Size() < 0 || lfi.Size() > maxBytes {
		return nil, ErrPackInvalid
	}
	f, err := safeio.OpenNoFollowReadNonBlock(path)
	if err != nil {
		if safeio.IsSymlinkError(err) {
			return nil, ErrSymlinkForbidden
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return nil, ErrPackInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, ErrPackInvalid
	}
	return data, nil
}

func hashRegularFileBounded(path string, maxBytes int64) (string, int64, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, ErrPackInvalid
		}
		return "", 0, ErrPackInvalid
	}
	if safeio.IsReparsePoint(lfi) {
		return "", 0, ErrSymlinkForbidden
	}
	if !lfi.Mode().IsRegular() {
		return "", 0, ErrPackInvalid
	}
	if lfi.Size() < 0 || lfi.Size() > maxBytes {
		return "", 0, ErrPackInvalid
	}
	f, err := safeio.OpenNoFollowReadNonBlock(path)
	if err != nil {
		if safeio.IsSymlinkError(err) {
			return "", 0, ErrSymlinkForbidden
		}
		return "", 0, ErrPackInvalid
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxBytes {
		return "", 0, ErrPackInvalid
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil || n > maxBytes {
		return "", 0, ErrPackInvalid
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func parseSHA256File(path string) (string, error) {
	data, err := readRegularFileBounded(path, MaxSHA256File)
	if err != nil {
		return "", ErrArchiveSHA256
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "", ErrArchiveSHA256
	}
	firstLine, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(firstLine)
	if len(fields) == 0 || !ValidSHA256(fields[0]) {
		return "", ErrArchiveSHA256
	}
	return fields[0], nil
}

func equalFileMaps(a, b map[string]FileEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || va.SHA256 != vb.SHA256 || va.SizeBytes != vb.SizeBytes {
			return false
		}
	}
	return true
}

func isWithinRoot(root, abs string) bool {
	return safeio.IsWithinRoot(root, abs)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ValidSHA256 reports whether s is exactly 64 lowercase hexadecimal characters.
func ValidSHA256(s string) bool {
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

var errDuplicateDir = errors.New("duplicate_dir")

// recordFoldedPath detects case-folded duplicate entries and file/directory
// prefix collisions across relative slash-separated paths.
func recordFoldedPath(seenFiles, seenDirs map[string]struct{}, rel string, isDir bool) error {
	key := safeio.FoldPathKey(rel)
	// Every strict ancestor must not already be registered as a file.
	for i := strings.IndexByte(key, '/'); i >= 0; {
		parent := key[:i]
		if _, isFile := seenFiles[parent]; isFile {
			return errors.New("path_prefix_conflict")
		}
		seenDirs[parent] = struct{}{}
		next := strings.IndexByte(key[i+1:], '/')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	if isDir {
		if _, isFile := seenFiles[key]; isFile {
			return errors.New("path_prefix_conflict")
		}
		if _, dup := seenDirs[key]; dup {
			return errDuplicateDir
		}
		seenDirs[key] = struct{}{}
		return nil
	}
	if _, isDirExist := seenDirs[key]; isDirExist {
		return errors.New("path_prefix_conflict")
	}
	if _, dup := seenFiles[key]; dup {
		return errors.New("duplicate_path")
	}
	seenFiles[key] = struct{}{}
	return nil
}

// ValidVersion reports whether v is a safe rules pack / xzhi version token.
func ValidVersion(v string) bool {
	if v == "" || len(v) > MaxVersionLen {
		return false
	}
	if v[0] == '.' || v[0] == '-' || v[len(v)-1] == '.' {
		return false
	}
	if safeio.IsWindowsReservedName(v) {
		return false
	}
	prevDot := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '+' || c == '-'
		if !ok {
			return false
		}
		if c == '.' && prevDot {
			return false
		}
		prevDot = c == '.'
	}
	return true
}

// ValidRelPath reports whether p is a safe relative POSIX path with no traversal,
// drive prefixes, ADS, trailing dot/space, or Windows reserved device names.
func ValidRelPath(p string) bool {
	if len(p) > MaxPathLen {
		return false
	}
	return safeio.ValidateStrictRelSlashPath(p) == nil
}

// IsVersionCompatible reports whether current satisfies minRequired (major.minor.patch core comparison).
func IsVersionCompatible(current, minRequired string) bool {
	cmaj, cmin, cpat, ok1 := parseSemverCore(current)
	mmaj, mmin, mpat, ok2 := parseSemverCore(minRequired)
	if !ok1 || !ok2 {
		return false
	}
	if cmaj != mmaj {
		return cmaj > mmaj
	}
	if cmin != mmin {
		return cmin > mmin
	}
	return cpat >= mpat
}

func parseSemverCore(v string) (major, minor, patch int, ok bool) {
	v = strings.TrimPrefix(v, "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return 0, 0, 0, false
	}
	parts := strings.Split(v, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return 0, 0, 0, false
	}
	vals := [3]int{}
	for i, p := range parts {
		if p == "" {
			return 0, 0, 0, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return 0, 0, 0, false
		}
		vals[i] = n
	}
	return vals[0], vals[1], vals[2], true
}

// ErrorReason maps rulespack sentinel errors to stable CLI/report reason codes.
func ErrorReason(err error) string {
	switch {
	case errors.Is(err, ErrVersionIncompatible):
		return "rules_version_incompatible"
	case errors.Is(err, ErrDigestMismatch):
		return "rules_sha256_mismatch"
	case errors.Is(err, ErrSymlinkForbidden):
		return "rules_symlink_forbidden"
	case errors.Is(err, ErrUnsafePath):
		return "rules_unsafe_path"
	case errors.Is(err, ErrManifestMissing):
		return "rules_manifest_missing"
	case errors.Is(err, ErrVersionNotFound):
		return "rules_pack_not_found"
	case errors.Is(err, ErrPackInvalid) && strings.Contains(err.Error(), "version_mismatch"):
		return "rules_version_mismatch"
	default:
		return "rules_pack_verify_failed"
	}
}

// MarshalJSONBytes returns indented JSON ending with LF for CLI output.
func MarshalJSONBytes(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return buf.Bytes()
}
