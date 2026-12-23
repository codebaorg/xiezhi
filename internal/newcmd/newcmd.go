// Package newcmd implements `xzhi new`: generating zero-governance-dependency
// multi-module Java DDD project skeletons without requiring Python Copier.
//
// Security guarantees:
//   - Dry-run is the default mode and performs strictly zero writes.
//   - Target directory must not be a symlink, must not contain raw ".." or "\",
//     and if it already exists it must be empty.
//   - Strict input whitelists for project name, Maven groupId, artifactId, and
//     Java version (8 | 17 | 21).
//   - No text/template expression execution: only deterministic fixed
//     placeholder whitelist substitution is permitted.
//   - External template directories are walked inside os.OpenRoot with Lstat,
//     O_NOFOLLOW|O_NONBLOCK, and hard file/size limits.
//   - Generated .xiezhi/new-manifest.json stores only non-sensitive whitelisted
//     parameters (never absolute paths or environment variables).
package newcmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"xiezhi/internal/executil"
	"xiezhi/internal/verdict"
)

const (
	SchemaVersion      = 1
	ModeDryRun         = "dry-run"
	ModeApply          = "apply"
	DefaultJavaVersion = "21"
	ManifestRelPath    = ".xiezhi/new-manifest.json"

	maxPathLen       = 4096
	maxNameLen       = 64
	maxGroupIDLen    = 128
	maxArtifactIDLen = 64
	defaultTimeout   = 300 * time.Second
)

var allowedJavaVersions = map[string]bool{
	"8":  true,
	"17": true,
	"21": true,
}

var javaReservedKeywords = map[string]bool{
	"abstract": true, "assert": true, "boolean": true, "break": true, "byte": true,
	"case": true, "catch": true, "char": true, "class": true, "const": true,
	"continue": true, "default": true, "do": true, "double": true, "else": true,
	"enum": true, "extends": true, "final": true, "finally": true, "float": true,
	"for": true, "goto": true, "if": true, "implements": true, "import": true,
	"instanceof": true, "int": true, "interface": true, "long": true, "native": true,
	"new": true, "package": true, "private": true, "protected": true, "public": true,
	"return": true, "short": true, "static": true, "strictfp": true, "super": true,
	"switch": true, "synchronized": true, "this": true, "throw": true, "throws": true,
	"transient": true, "try": true, "void": true, "volatile": true, "while": true,
	"true": true, "false": true, "null": true,
}

// Options configures a single `xzhi new` invocation.
type Options struct {
	Template       string
	OutDir         string
	Name           string
	GroupID        string
	ArtifactID     string
	JavaVersion    string
	DryRun         bool
	Apply          bool
	Verify         bool
	BuildBin       string
	MavenRepoLocal string
	BuildJDK       string
	Runner         executil.Runner
	Timeout        time.Duration
}

type normalizedOptions struct {
	Template       string
	OutDir         string
	OutAbs         string
	Name           string
	GroupID        string
	ArtifactID     string
	JavaVersion    string
	Mode           string
	Verify         bool
	BuildBin       string
	MavenRepoLocal string
	BuildJDK       string
	Timeout        time.Duration
}

// PlannedFile describes a generated (or planned) file relative to OutDir.
type PlannedFile struct {
	Path      string `json:"path"`
	Action    string `json:"action"`
	SizeBytes int    `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	Applied   bool   `json:"applied,omitempty"`
}

// VerifyResult captures the optional offline compile/test verification outcome.
type VerifyResult struct {
	Executed bool           `json:"executed"`
	Status   verdict.Status `json:"status"`
	Reason   string         `json:"reason"`
}

// Result is the structured output of `xzhi new`.
type Result struct {
	SchemaVersion   int           `json:"schema_version"`
	Mode            string        `json:"mode"`
	Status          verdict.Status `json:"status"`
	ExitCode        int           `json:"exit_code"`
	Reason          string        `json:"reason"`
	TemplateID      string        `json:"template_id,omitempty"`
	TemplateVersion string        `json:"template_version,omitempty"`
	OutDir          string        `json:"out_dir,omitempty"`
	Files           []PlannedFile `json:"files"`
	Verify          *VerifyResult `json:"verify,omitempty"`
	Notes           []string      `json:"notes,omitempty"`
	Errors          []string      `json:"errors,omitempty"`
}

// JSON renders Result as indented JSON with a trailing newline.
func (r Result) JSON() []byte {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return []byte(`{"schema_version":1,"status":"ERROR","exit_code":2,"reason":"json_marshal_failed"}` + "\n")
	}
	return append(b, '\n')
}

// Human renders Result as a concise human-readable summary.
func (r Result) Human() string {
	var b strings.Builder
	fmt.Fprintf(&b, "xzhi new mode=%s status=%s reason=%s", r.Mode, r.Status, r.Reason)
	if r.TemplateID != "" {
		fmt.Fprintf(&b, " template=%s@%s", r.TemplateID, r.TemplateVersion)
	}
	b.WriteByte('\n')
	if r.OutDir != "" {
		fmt.Fprintf(&b, "out: %s\n", r.OutDir)
	}
	for _, f := range r.Files {
		applied := ""
		if f.Applied {
			applied = " [applied]"
		}
		fmt.Fprintf(&b, "  %-6s %s (%d bytes)%s\n", f.Action, f.Path, f.SizeBytes, applied)
	}
	if r.Verify != nil {
		fmt.Fprintf(&b, "verify: status=%s executed=%t reason=%s\n", r.Verify.Status, r.Verify.Executed, r.Verify.Reason)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "error: %s\n", e)
	}
	return b.String()
}

// Run plans and optionally applies skeleton generation.
func Run(ctx context.Context, opts Options) Result {
	res := Result{
		SchemaVersion: SchemaVersion,
		Mode:          ModeDryRun,
		Status:        verdict.StatusError,
		ExitCode:      2,
		Files:         []PlannedFile{},
	}
	if opts.DryRun && opts.Apply {
		res.Reason = "conflicting_modes"
		res.Errors = append(res.Errors, "conflicting_modes")
		return res
	}
	if opts.Apply {
		res.Mode = ModeApply
	}
	if opts.Verify && !opts.Apply {
		res.Reason = "verify_requires_apply"
		res.Errors = append(res.Errors, "verify_requires_apply")
		return res
	}

	norm, err := normalizeAndValidate(opts)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.OutDir = norm.OutDir

	meta, err := loadTemplate(norm.Template)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	res.TemplateID = meta.TemplateID
	res.TemplateVersion = meta.TemplateVersion

	rendered, err := renderTemplateFiles(meta, norm)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	planned := make([]PlannedFile, 0, len(rendered))
	for _, rf := range rendered {
		sum := sha256.Sum256(rf.Content)
		planned = append(planned, PlannedFile{
			Path:      rf.RelPath,
			Action:    "create",
			SizeBytes: len(rf.Content),
			SHA256:    hex.EncodeToString(sum[:]),
		})
	}
	res.Files = planned

	outExisted, err := preflightOutDir(norm.OutAbs)
	if err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}

	if norm.Mode == ModeDryRun {
		res.Status = verdict.StatusPass
		res.ExitCode = 0
		res.Reason = "dry_run_ok"
		return res
	}

	var preflightedVerify *verifyPaths
	if norm.Verify {
		vp, vErr, vStatus := validateVerifyPaths(norm)
		if vErr != "" {
			res.Verify = &VerifyResult{Executed: false, Status: vStatus, Reason: vErr}
			if vStatus == verdict.StatusError {
				res.Status = verdict.StatusError
				res.ExitCode = 2
				res.Reason = vErr
				res.Errors = append(res.Errors, vErr)
				return res
			}
			preflightedVerify = &verifyPaths{earlyResult: res.Verify}
		} else {
			preflightedVerify = vp
		}
	}

	if err := applyFilesAtomic(norm.OutAbs, outExisted, rendered); err != nil {
		res.Reason = err.Error()
		res.Errors = append(res.Errors, err.Error())
		return res
	}
	for i := range res.Files {
		res.Files[i].Applied = true
	}

	if !norm.Verify {
		res.Status = verdict.StatusPass
		res.ExitCode = 0
		res.Reason = "generated_ok"
		return res
	}

	var vr VerifyResult
	if preflightedVerify != nil && preflightedVerify.earlyResult != nil {
		vr = *preflightedVerify.earlyResult
	} else {
		vr = runOfflineVerify(ctx, opts.Runner, norm, preflightedVerify)
	}
	res.Verify = &vr
	res.Status = vr.Status
	res.Reason = vr.Reason
	switch vr.Status {
	case verdict.StatusPass:
		res.ExitCode = 0
	case verdict.StatusViolation:
		res.ExitCode = 1
	case verdict.StatusUncovered:
		res.ExitCode = 3
	default:
		res.ExitCode = 2
	}
	return res
}

func normalizeAndValidate(opts Options) (normalizedOptions, error) {
	mode := ModeDryRun
	if opts.Apply {
		mode = ModeApply
	}
	if opts.OutDir == "" {
		return normalizedOptions{}, errors.New("out_dir_required")
	}
	if err := validateRawDirPath(opts.OutDir); err != nil {
		return normalizedOptions{}, errors.New("out_dir_invalid")
	}
	outAbs, err := filepath.Abs(opts.OutDir)
	if err != nil {
		return normalizedOptions{}, errors.New("out_dir_invalid")
	}
	if opts.Name == "" {
		return normalizedOptions{}, errors.New("name_required")
	}
	if !validIdentifier(opts.Name, maxNameLen) {
		return normalizedOptions{}, errors.New("name_invalid")
	}
	if opts.GroupID == "" {
		return normalizedOptions{}, errors.New("group_id_required")
	}
	if !validGroupID(opts.GroupID) {
		return normalizedOptions{}, errors.New("group_id_invalid")
	}
	artifactID := opts.ArtifactID
	if artifactID == "" {
		artifactID = opts.Name
	}
	if !validIdentifier(artifactID, maxArtifactIDLen) {
		return normalizedOptions{}, errors.New("artifact_id_invalid")
	}
	javaVer := opts.JavaVersion
	if javaVer == "" {
		javaVer = DefaultJavaVersion
	}
	if !allowedJavaVersions[javaVer] {
		return normalizedOptions{}, errors.New("java_version_invalid")
	}
	tmpl := opts.Template
	if tmpl == "" {
		tmpl = DefaultTemplate
	}
	if tmpl != DefaultTemplate {
		if err := validateRawDirPath(tmpl); err != nil {
			return normalizedOptions{}, errors.New("template_path_invalid")
		}
	}
	if opts.BuildBin != "" {
		if err := validateRawDirPath(opts.BuildBin); err != nil {
			return normalizedOptions{}, errors.New("build_bin_invalid")
		}
	}
	if opts.BuildJDK != "" {
		if err := validateRawDirPath(opts.BuildJDK); err != nil {
			return normalizedOptions{}, errors.New("build_jdk_invalid")
		}
	}
	if opts.MavenRepoLocal != "" {
		if err := validateRawDirPath(opts.MavenRepoLocal); err != nil {
			return normalizedOptions{}, errors.New("maven_repo_local_invalid")
		}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return normalizedOptions{
		Template:       tmpl,
		OutDir:         opts.OutDir,
		OutAbs:         outAbs,
		Name:           opts.Name,
		GroupID:        opts.GroupID,
		ArtifactID:     artifactID,
		JavaVersion:    javaVer,
		Mode:           mode,
		Verify:         opts.Verify,
		BuildBin:       opts.BuildBin,
		MavenRepoLocal: opts.MavenRepoLocal,
		BuildJDK:       opts.BuildJDK,
		Timeout:        timeout,
	}, nil
}

func validateRawDirPath(raw string) error {
	if raw == "" || len(raw) > maxPathLen || !utf8.ValidString(raw) {
		return errors.New("invalid_path")
	}
	if strings.ContainsRune(raw, '\\') || hasControlChar(raw) {
		return errors.New("invalid_path")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." || seg == "." {
			return errors.New("invalid_path")
		}
	}
	return nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validIdentifier(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	if strings.HasSuffix(s, "-") || strings.Contains(s, "--") {
		return false
	}
	return true
}

func validGroupID(s string) bool {
	if len(s) == 0 || len(s) > maxGroupIDLen {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	segs := strings.Split(s, ".")
	for _, seg := range segs {
		if len(seg) == 0 {
			return false
		}
		if seg[0] < 'a' || seg[0] > 'z' {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
				continue
			}
			return false
		}
		if javaReservedKeywords[seg] {
			return false
		}
	}
	return true
}

func isVerifiedDarwinRootAlias(p string) bool {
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

// validateNoSymlinkChain checks every path component from "/" down to absPath.
// Only exact darwin root platform aliases (/tmp -> /private/tmp, /var -> /private/var)
// verified by EvalSymlinks are permitted.
func validateNoSymlinkChain(absPath string, allowMissingTail bool) error {
	if !filepath.IsAbs(absPath) {
		return errors.New("path_not_absolute")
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
			if i == 0 && isVerifiedDarwinRootAlias(cur) {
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

func preflightOutDir(outAbs string) (existed bool, err error) {
	if filepath.Clean(outAbs) == "/" {
		return false, errors.New("out_dir_root_rejected")
	}
	if err := validateNoSymlinkChain(outAbs, true); err != nil {
		switch err.Error() {
		case "symlink_rejected":
			return false, errors.New("out_dir_symlink_rejected")
		case "symlink_parent_rejected":
			return false, errors.New("out_dir_symlink_parent_rejected")
		case "parent_not_directory":
			return false, errors.New("out_dir_parent_not_directory")
		default:
			return false, errors.New("out_dir_stat_failed")
		}
	}

	fi, lErr := os.Lstat(outAbs)
	if lErr != nil {
		if errors.Is(lErr, os.ErrNotExist) {
			return false, nil
		}
		return false, errors.New("out_dir_stat_failed")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("out_dir_symlink_rejected")
	}
	if !fi.IsDir() {
		return false, errors.New("out_dir_not_directory")
	}
	entries, rErr := os.ReadDir(outAbs)
	if rErr != nil {
		return false, errors.New("out_dir_read_failed")
	}
	if len(entries) > 0 {
		return false, errors.New("out_dir_not_empty")
	}
	return true, nil
}

func applyFilesAtomic(outAbs string, outExisted bool, files []templateFile) error {
	var createdDirs []string
	if !outExisted {
		var err error
		createdDirs, err = mkdirAllTracked(outAbs, 0o755)
		if err != nil {
			return errors.New("out_dir_create_failed")
		}
	}
	cleanupCreatedDirs := func() {
		for i := len(createdDirs) - 1; i >= 0; i-- {
			_ = os.Remove(createdDirs[i])
		}
	}

	root, err := os.OpenRoot(outAbs)
	if err != nil {
		cleanupCreatedDirs()
		return errors.New("out_dir_open_failed")
	}
	defer root.Close()

	var createdFiles []string
	var createdSubDirs []string
	seenSubDir := map[string]bool{}
	cleanupAll := func() {
		for i := len(createdFiles) - 1; i >= 0; i-- {
			_ = root.Remove(createdFiles[i])
		}
		for i := len(createdSubDirs) - 1; i >= 0; i-- {
			_ = root.Remove(createdSubDirs[i])
		}
		_ = root.Close()
		cleanupCreatedDirs()
	}

	for _, f := range files {
		newDirs, err := ensureParentDirsTracked(root, f.RelPath, seenSubDir)
		createdSubDirs = append(createdSubDirs, newDirs...)
		if err != nil {
			cleanupAll()
			return errors.New("create_parent_dir_failed")
		}
		if err := atomicWriteFile(root, f.RelPath, f.Content, 0o644); err != nil {
			cleanupAll()
			return errors.New("atomic_write_failed")
		}
		createdFiles = append(createdFiles, f.RelPath)
	}
	return nil
}

func mkdirAllTracked(target string, perm os.FileMode) ([]string, error) {
	if !filepath.IsAbs(target) {
		return nil, errors.New("path_not_absolute")
	}
	cleaned := filepath.Clean(target)
	if cleaned == "/" {
		return nil, errors.New("out_dir_root_rejected")
	}
	rel, err := filepath.Rel("/", cleaned)
	if err != nil {
		return nil, errors.New("path_invalid")
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	cur := ""
	var created []string
	rollback := func() {
		for j := len(created) - 1; j >= 0; j-- {
			_ = os.Remove(created[j])
		}
	}
	for i, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			rollback()
			return nil, errors.New("path_invalid")
		}
		cur += "/" + seg
		fi, lErr := os.Lstat(cur)
		if lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				if i == 0 && isVerifiedDarwinRootAlias(cur) {
					continue
				}
				rollback()
				return nil, errors.New("parent_symlink_rejected")
			}
			if !fi.IsDir() {
				rollback()
				return nil, errors.New("parent_not_directory")
			}
			continue
		}
		if !errors.Is(lErr, os.ErrNotExist) {
			rollback()
			return nil, lErr
		}
		if mkErr := os.Mkdir(cur, perm); mkErr != nil {
			rollback()
			return nil, mkErr
		}
		created = append(created, cur)
	}
	return created, nil
}

func ensureParentDirsTracked(root *os.Root, rel string, seen map[string]bool) ([]string, error) {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil, nil
	}
	var created []string
	cur := ""
	for _, seg := range strings.Split(dir, "/") {
		if seg == "" {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		fi, err := root.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return created, errors.New("parent_not_directory")
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return created, err
		}
		if err := root.Mkdir(cur, 0o755); err != nil {
			return created, err
		}
		if !seen[cur] {
			seen[cur] = true
			created = append(created, cur)
		}
	}
	return created, nil
}

func atomicWriteFile(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	if err := validateSafeRelFilePath(rel); err != nil {
		return err
	}
	dir := path.Dir(rel)
	base := path.Base(rel)
	var tmpRel string
	var f *os.File
	for attempt := 0; attempt < 32; attempt++ {
		suf, err := randomHex(8)
		if err != nil {
			return err
		}
		name := "." + base + ".xzhi-tmp-" + suf
		if dir == "." {
			tmpRel = name
		} else {
			tmpRel = dir + "/" + name
		}
		var oErr error
		f, oErr = root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, perm)
		if oErr == nil {
			break
		}
		if errors.Is(oErr, os.ErrExist) {
			continue
		}
		return oErr
	}
	if f == nil {
		return errors.New("temp_file_create_failed")
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if fi, err := root.Lstat(rel); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			_ = root.Remove(tmpRel)
			return errors.New("target_not_regular")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Rename(tmpRel, rel); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type verifyPaths struct {
	buildBin    string
	buildJDK    string
	m2Local     string
	earlyResult *VerifyResult
}

func validateVerifyPaths(norm normalizedOptions) (*verifyPaths, string, verdict.Status) {
	if norm.BuildBin == "" {
		return nil, "verify_build_bin_missing", verdict.StatusUncovered
	}
	if !filepath.IsAbs(norm.BuildBin) {
		return nil, "verify_build_bin_not_absolute", verdict.StatusError
	}
	if err := validateNoSymlinkChain(norm.BuildBin, false); err != nil {
		if err.Error() == "path_not_found" {
			return nil, "verify_build_bin_missing", verdict.StatusUncovered
		}
		return nil, "verify_build_bin_" + err.Error(), verdict.StatusError
	}
	bfi, err := os.Lstat(norm.BuildBin)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "verify_build_bin_missing", verdict.StatusUncovered
		}
		return nil, "verify_build_bin_stat_failed", verdict.StatusError
	}
	if !bfi.Mode().IsRegular() || bfi.Mode().Perm()&0o111 == 0 {
		return nil, "verify_build_bin_invalid", verdict.StatusError
	}

	if norm.BuildJDK == "" {
		return nil, "verify_jdk_missing", verdict.StatusUncovered
	}
	if !filepath.IsAbs(norm.BuildJDK) {
		return nil, "verify_jdk_not_absolute", verdict.StatusError
	}
	if err := validateNoSymlinkChain(norm.BuildJDK, false); err != nil {
		if err.Error() == "path_not_found" {
			return nil, "verify_jdk_missing", verdict.StatusUncovered
		}
		return nil, "verify_jdk_" + err.Error(), verdict.StatusError
	}
	jDirFI, err := os.Lstat(norm.BuildJDK)
	if err != nil || !jDirFI.IsDir() {
		return nil, "verify_jdk_not_directory", verdict.StatusError
	}
	javaBin := filepath.Join(norm.BuildJDK, "bin", "java")
	if err := validateNoSymlinkChain(javaBin, false); err != nil {
		if err.Error() == "path_not_found" {
			return nil, "verify_jdk_missing", verdict.StatusUncovered
		}
		return nil, "verify_jdk_java_" + err.Error(), verdict.StatusError
	}
	jfi, err := os.Lstat(javaBin)
	if err != nil || !jfi.Mode().IsRegular() || jfi.Mode().Perm()&0o111 == 0 {
		return nil, "verify_jdk_invalid", verdict.StatusError
	}

	m2Local := ""
	if norm.MavenRepoLocal != "" {
		if !filepath.IsAbs(norm.MavenRepoLocal) {
			return nil, "verify_maven_repo_not_absolute", verdict.StatusError
		}
		if err := validateNoSymlinkChain(norm.MavenRepoLocal, false); err != nil {
			if err.Error() == "path_not_found" {
				return nil, "verify_maven_repo_missing", verdict.StatusUncovered
			}
			return nil, "verify_maven_repo_" + err.Error(), verdict.StatusError
		}
		mfi, err := os.Lstat(norm.MavenRepoLocal)
		if err != nil || !mfi.IsDir() {
			return nil, "verify_maven_repo_not_directory", verdict.StatusError
		}
		m2Local = norm.MavenRepoLocal
	}

	return &verifyPaths{
		buildBin: norm.BuildBin,
		buildJDK: norm.BuildJDK,
		m2Local:  m2Local,
	}, "", ""
}

func runOfflineVerify(ctx context.Context, runner executil.Runner, norm normalizedOptions, vp *verifyPaths) VerifyResult {
	if vp == nil {
		var reason string
		var st verdict.Status
		vp, reason, st = validateVerifyPaths(norm)
		if reason != "" {
			return VerifyResult{Executed: false, Status: st, Reason: reason}
		}
	}
	if runner == nil {
		runner = executil.SystemRunner{}
	}

	env := []string{
		"LC_ALL=C",
		"JAVA_HOME=" + vp.buildJDK,
		"PATH=" + filepath.Join(vp.buildJDK, "bin") + ":/usr/bin:/bin",
	}

	args := []string{"-o", "-B", "-ntp", "-Dstyle.color=never"}
	if vp.m2Local != "" {
		args = append(args, "-Dmaven.repo.local="+vp.m2Local)
	}
	args = append(args, "test")

	res, err := runner.Run(ctx, executil.Spec{
		Path:           vp.buildBin,
		Args:           args,
		Dir:            norm.OutAbs,
		Env:            env,
		Timeout:        norm.Timeout,
		MaxStdoutBytes: 2 << 20,
		MaxStderrBytes: 1 << 20,
	})
	if err != nil || res.TimedOut || res.Canceled {
		if res.TimedOut || errors.Is(err, context.DeadlineExceeded) {
			return VerifyResult{Executed: true, Status: verdict.StatusError, Reason: "verify_timeout"}
		}
		if errors.Is(err, os.ErrNotExist) {
			return VerifyResult{Executed: false, Status: verdict.StatusUncovered, Reason: "verify_build_bin_missing"}
		}
		return VerifyResult{Executed: true, Status: verdict.StatusError, Reason: "verify_exec_failed"}
	}
	if res.ExitCode != 0 {
		outLower := strings.ToLower(string(res.Stdout) + "\n" + string(res.Stderr))
		if strings.Contains(outLower, "offline mode") || strings.Contains(outLower, "has not been previously downloaded") {
			return VerifyResult{Executed: true, Status: verdict.StatusUncovered, Reason: "verify_offline_dependency_missing"}
		}
		return VerifyResult{Executed: true, Status: verdict.StatusViolation, Reason: "verify_build_or_test_failed"}
	}
	return VerifyResult{Executed: true, Status: verdict.StatusPass, Reason: "verify_passed"}
}
