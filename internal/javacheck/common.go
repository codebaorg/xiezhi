// Package javacheck provides isolated adapters for the external Java rule tooling
// (PMD 7.7.0 CLI, spotless-cli, archunit-runner and Maven Enforcer) used by
// `xzhi check --stage=ci`.
//
// Every adapter returns a four-state verdict (PASS/VIOLATION/UNCOVERED/ERROR) and
// structured findings that never include source text, raw tool logs, or process
// environment values. Java rule tools always run on the private trimmed JRE 21
// through an explicit child-only environment; the current Go process environment
// and the business build JDK are never mutated.
package javacheck

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/executil"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

const (
	DefaultToolTimeout    = 180 * time.Second
	DefaultEnforcerTO     = 300 * time.Second
	DefaultCompileTimeout = 300 * time.Second

	MaxToolFileBytes = 512 << 20 // 512 MiB safety bound for tools/jars/reports
	MaxReportBytes   = 16 << 20  // 16 MiB bounded report reader
	MaxFindings      = 10000
	MaxReasonBytes   = 512
	maxPathBytes     = 4096
)

// Stable, bounded reason codes used by the adapters. No reason ever carries
// source text, tool stdout/stderr, or environment variable values.
const (
	ReasonRunnerJDKMissing        = "rule_runner_jdk_missing"
	ReasonUpstreamCompileFailed   = "upstream_compile_failed"
	ReasonCompileToolMissing      = "compile_tool_missing"
	ReasonCompileFailed           = "compile_failed"
	ReasonCompileTimeout          = "compile_timeout"
	ReasonPMDBinMissing           = "pmd_cli_missing"
	ReasonPMDRulesetMissing       = "pmd_ruleset_missing"
	ReasonPMDAuxClasspathMissing  = "pmd_aux_classpath_missing"
	ReasonPMDSourceMissing        = "pmd_source_missing"
	ReasonPMDNoJavaFiles          = "pmd_no_java_files"
	ReasonSpotlessJarMissing      = "spotless_cli_missing"
	ReasonSpotlessFormatterMiss   = "spotless_formatter_xml_missing"
	ReasonArchUnitJarMissing      = "archunit_runner_missing"
	ReasonArchUnitConfigMissing   = "archunit_config_missing"
	ReasonArchUnitBaselineMissing = "archunit_baseline_missing"
	ReasonArchUnitClassesMissing  = "archunit_classes_missing"
	ReasonArchUnitClassesEmpty    = "archunit_classes_empty"
	ReasonEnforcerToolMissing     = "enforcer_build_tool_missing"
	ReasonEnforcerJDKMissing      = "enforcer_build_jdk_missing"
	ReasonEnforcerPomMissing      = "enforcer_aggregator_pom_missing"
	ReasonEnforcerPluginOffline   = "enforcer_plugin_unavailable_offline"
)

// Path validation sentinel errors. They are stable codes and never echo the
// offending path or any file content.
var (
	ErrPathInvalid    = errors.New("path_invalid")
	ErrFileMissing    = errors.New("file_missing")
	ErrSymlink        = errors.New("symlink_forbidden")
	ErrNotRegular     = errors.New("not_regular_file")
	ErrNotDirectory   = errors.New("not_directory")
	ErrNotExecutable  = errors.New("not_executable")
	ErrFileTooLarge   = errors.New("file_too_large")
	ErrFileUnreadable = errors.New("file_unreadable")
)

// CompileStatus conveys the upstream compile state to bytecode-dependent checks.
type CompileStatus int

const (
	// CompileUnspecified means no compile check was requested or executed.
	CompileUnspecified CompileStatus = iota
	// CompilePassed means the upstream build compiled successfully.
	CompilePassed
	// CompileFailed means the upstream compile actually failed; bytecode-dependent
	// checks must synthesize UNCOVERED (upstream_compile_failed).
	CompileFailed
)

func (s CompileStatus) String() string {
	switch s {
	case CompilePassed:
		return "passed"
	case CompileFailed:
		return "failed"
	default:
		return "unspecified"
	}
}

// Common holds shared adapter dependencies.
type Common struct {
	Runner    executil.Runner
	JRE21Home string
}

func (c Common) runner() executil.Runner {
	if c.Runner != nil {
		return c.Runner
	}
	return executil.SystemRunner{}
}

// RunnerJava describes a validated private JRE 21 executable.
type RunnerJava struct {
	Home    string
	JavaBin string
	Version string
}

// Finding is a sanitized, structured detail entry. It must never contain source
// code text, raw tool logs, or environment values.
type Finding struct {
	RuleID  string `json:"rule_id"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message,omitempty"`
}

// Result embeds the unified verdict.CheckResult and adds structured details that
// are kept out of the serialized ResultBundle.
type Result struct {
	verdict.CheckResult
	Findings         []Finding        `json:"findings,omitempty"`
	MissingShards    []string         `json:"missing_shards,omitempty"`
	RuleCoverage     map[string]int64 `json:"rule_coverage,omitempty"`
	CoverageVerified bool             `json:"coverage_verified"`
}

// newResult builds a Result with a generated opaque evidence reference.
func newResult(checkID, module, defaultCheckID string, st verdict.Status, reason string, executed, skipped int64) Result {
	if checkID == "" {
		checkID = defaultCheckID
	}
	r := Result{
		CheckResult: verdict.CheckResult{
			CheckID:       checkID,
			Module:        module,
			Status:        st,
			ExecutedCount: executed,
			SkippedCount:  skipped,
			Reason:        sanitizeReason(reason, "unknown"),
			EvidenceRef:   verdict.MakeEvidenceRef("javacheck", checkID, module),
		},
	}
	return r
}

func withCheckIdentity(r Result, checkID, module, defaultCheckID string) Result {
	if checkID == "" {
		checkID = defaultCheckID
	}
	r.CheckID = checkID
	r.Module = module
	r.Reason = sanitizeReason(r.Reason, "unknown")
	r.EvidenceRef = verdict.MakeEvidenceRef("javacheck", checkID, module)
	return r
}

// ResolveRunnerJava validates the private trimmed JRE 21 (explicit path, or
// XZHI_JRE21_HOME / default user-local location via internal/runtime discovery).
// On any missing/unusable condition it returns a non-nil Result with status
// UNCOVERED and reason rule_runner_jdk_missing.
func ResolveRunnerJava(explicitJRE21 string) (RunnerJava, *Result) {
	home := explicitJRE21
	if home == "" {
		if envHome := os.Getenv(xzruntime.JRE21EnvVar); envHome != "" {
			// Validate the raw environment path (no pre-validation Clean).
			home = envHome
		} else {
			discovered, ok := xzruntime.DiscoverPrivateJRE21("")
			if !ok {
				r := newResult("runner_jdk", "", "runner_jdk", verdict.StatusUncovered, ReasonRunnerJDKMissing, 0, 0)
				return RunnerJava{}, &r
			}
			home = discovered
		}
	}
	// Do not Clean before validation: raw `.`/`..`/traversal segments must be rejected.
	if err := VerifyDir(home); err != nil {
		r := newResult("runner_jdk", "", "runner_jdk", verdict.StatusUncovered, ReasonRunnerJDKMissing, 0, 0)
		return RunnerJava{}, &r
	}
	bin := safeio.JavaBinPath(home)
	if err := VerifyFile(bin, true); err != nil {
		r := newResult("runner_jdk", "", "runner_jdk", verdict.StatusUncovered, ReasonRunnerJDKMissing, 0, 0)
		return RunnerJava{}, &r
	}
	version := ""
	if relPath := filepath.Join(home, "release"); pathExists(relPath) {
		rel, err := readFileBounded(relPath, 64<<10)
		if err != nil {
			r := newResult("runner_jdk", "", "runner_jdk", verdict.StatusUncovered, ReasonRunnerJDKMissing, 0, 0)
			return RunnerJava{}, &r
		}
		v := parseJavaVersionRelease(string(rel))
		if v == "" || !strings.HasPrefix(v, "21") {
			r := newResult("runner_jdk", "", "runner_jdk", verdict.StatusUncovered, ReasonRunnerJDKMissing, 0, 0)
			return RunnerJava{}, &r
		}
		version = v
	}
	return RunnerJava{Home: home, JavaBin: bin, Version: version}, nil
}

func parseJavaVersionRelease(release string) string {
	for _, line := range strings.Split(release, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "JAVA_VERSION=") {
			continue
		}
		v := strings.TrimPrefix(line, "JAVA_VERSION=")
		v = strings.Trim(v, "\"")
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 64 {
			return ""
		}
		for _, r := range v {
			if !((r >= '0' && r <= '9') || r == '.' || r == '_' || r == '+' || r == '-' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
				return ""
			}
		}
		return v
	}
	return ""
}

func pathExists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// validateAbsCleanPath enforces an absolute, clean, control-character-free path
// with no `.` or `..` segments. It is lexical only and never echoes the path.
func validateAbsCleanPath(p string) error {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return ErrPathInvalid
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return ErrPathInvalid
		}
	}
	if !filepath.IsAbs(p) {
		return ErrPathInvalid
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "." || seg == ".." {
			return ErrPathInvalid
		}
	}
	if filepath.Clean(p) != p {
		return ErrPathInvalid
	}
	return nil
}

// VerifyFile strictly validates that path is an absolute regular file without
// following symlinks (Lstat + O_NOFOLLOW|O_NONBLOCK, mirroring internal/runtime).
// requireExec additionally enforces an executable permission bit.
func VerifyFile(path string, requireExec bool) error {
	if err := validateAbsCleanPath(path); err != nil {
		return err
	}
	lfi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrFileMissing
		}
		return ErrFileUnreadable
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !lfi.Mode().IsRegular() {
		return ErrNotRegular
	}
	if lfi.Size() < 0 || lfi.Size() > MaxToolFileBytes {
		return ErrFileTooLarge
	}
	f, err := safeio.OpenNoFollowReadNonBlock(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return ErrSymlink
		}
		return ErrFileUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ErrFileUnreadable
	}
	if !fi.Mode().IsRegular() {
		return ErrNotRegular
	}
	if fi.Size() < 0 || fi.Size() > MaxToolFileBytes {
		return ErrFileTooLarge
	}
	if requireExec && !safeio.IsExecutableFile(path, fi) {
		return ErrNotExecutable
	}
	return nil
}

// VerifyDir strictly validates an absolute directory without following symlinks.
func VerifyDir(path string) error {
	if err := validateAbsCleanPath(path); err != nil {
		return err
	}
	lfi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrFileMissing
		}
		return ErrFileUnreadable
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !lfi.IsDir() {
		return ErrNotDirectory
	}
	f, err := safeio.OpenNoFollowDir(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return ErrSymlink
		}
		return ErrFileUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ErrFileUnreadable
	}
	if !fi.IsDir() {
		return ErrNotDirectory
	}
	return nil
}

// readFileBounded strictly reads a regular non-symlink file with a hard size cap.
func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxReportBytes
	}
	if err := VerifyFile(path, false); err != nil {
		return nil, err
	}
	f, err := safeio.OpenNoFollowReadNonBlock(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return nil, ErrSymlink
		}
		return nil, ErrFileUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, ErrFileUnreadable
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if fi.Size() > maxBytes {
		return nil, ErrFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, ErrFileUnreadable
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return data, nil
}

func isWithinRoot(root, abs string) bool {
	return safeio.IsWithinRoot(root, abs)
}

// resolveRepoRoot validates and normalizes a repository root directory path.
func resolveRepoRoot(repoRoot string) (string, error) {
	if repoRoot == "" || len(repoRoot) > maxPathBytes || !utf8.ValidString(repoRoot) || strings.ContainsRune(repoRoot, 0) {
		return "", ErrPathInvalid
	}
	normalized := strings.ReplaceAll(repoRoot, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "." || seg == ".." {
			return "", ErrPathInvalid
		}
	}
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", ErrPathInvalid
	}
	abs = filepath.Clean(abs)
	if err := VerifyDir(abs); err != nil {
		return "", err
	}
	return abs, nil
}

// resolveWithinRepo resolves raw (relative to repoRoot or absolute inside it) to
// an existing entry. Every intermediate component below repoRoot is checked with
// Lstat to reject symlink escapes, and any `..`/`.` segment is rejected before
// clean/normalization.
func resolveWithinRepo(repoRoot, raw string, wantDir bool) (abs, relPOSIX string, err error) {
	if raw == "" || len(raw) > maxPathBytes || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return "", "", ErrPathInvalid
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", "", ErrPathInvalid
		}
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	if filepath.IsAbs(raw) {
		// Absolute path: reject any "."/".." segment before cleaning.
		if filepath.VolumeName(raw) != "" && safeio.ValidateWindowsAbsPath(raw) != nil {
			return "", "", ErrPathInvalid
		}
		for _, seg := range strings.Split(normalized, "/") {
			if seg == "." || seg == ".." {
				return "", "", ErrPathInvalid
			}
		}
		abs = filepath.Clean(raw)
		if !isWithinRoot(repoRoot, abs) {
			return "", "", ErrPathInvalid
		}
		rel, rErr := filepath.Rel(repoRoot, abs)
		if rErr != nil || rel == "." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || rel == ".." {
			return "", "", ErrPathInvalid
		}
		relPOSIX = filepath.ToSlash(rel)
	} else {
		if filepath.VolumeName(raw) != "" || strings.HasPrefix(normalized, "/") {
			return "", "", ErrPathInvalid
		}
		// Relative path: split raw on / or \ to catch traversal before Join/Clean.
		segs := strings.FieldsFunc(normalized, func(r rune) bool { return r == '/' || r == '\\' })
		if len(segs) == 0 {
			return "", "", ErrPathInvalid
		}
		for _, seg := range segs {
			if seg == "" || seg == "." || seg == ".." {
				return "", "", ErrPathInvalid
			}
		}
		abs = filepath.Join(repoRoot, filepath.FromSlash(strings.Join(segs, "/")))
		if !isWithinRoot(repoRoot, abs) {
			return "", "", ErrPathInvalid
		}
		relPOSIX = strings.Join(segs, "/")
	}
	if relPOSIX == "" || relPOSIX == "." {
		return "", "", ErrPathInvalid
	}
	// Walk every relative component below repoRoot using Lstat (NOFOLLOW).
	cur := repoRoot
	parts := strings.Split(relPOSIX, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", "", ErrPathInvalid
		}
		cur = filepath.Join(cur, part)
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				return "", "", ErrFileMissing
			}
			return "", "", ErrFileUnreadable
		}
		if safeio.IsReparsePoint(fi) {
			return "", "", ErrSymlink
		}
		if i < len(parts)-1 {
			if !fi.IsDir() {
				return "", "", ErrNotDirectory
			}
			continue
		}
		if wantDir {
			if !fi.IsDir() {
				return "", "", ErrNotDirectory
			}
		} else {
			if !fi.Mode().IsRegular() {
				return "", "", ErrNotRegular
			}
		}
	}
	return abs, relPOSIX, nil
}

// validateSafeRelPath validates a relative POSIX path reported by a tool.
func validateSafeRelPath(p string) error {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return ErrPathInvalid
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return ErrPathInvalid
		}
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(normalized, "/") {
		return ErrPathInvalid
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrPathInvalid
		}
	}
	if filepath.IsAbs(p) {
		return ErrPathInvalid
	}
	return nil
}

// sanitizeReason bounds a reason code to verdict's 512-byte limit and permits
// only a safe token alphabet (letters, digits, '_', '-', '.', ':').
func sanitizeReason(reason, fallback string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > MaxReasonBytes {
		return fallback
	}
	for _, r := range reason {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '_' || r == '-' || r == '.' || r == ':'
		if !ok {
			return fallback
		}
	}
	return reason
}

// sanitizeReportReason accepts only a short lowercase/underscore/dash code from
// a tool's JSON report, otherwise returns fallback.
func sanitizeReportReason(reason, fallback string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 128 {
		return fallback
	}
	for _, r := range reason {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
		if !ok {
			return fallback
		}
	}
	return reason
}

// sanitizeMessage removes control characters, collapses whitespace, and bounds
// rune length. It is used for tool-generated structural messages (class names /
// Maven coordinates), never for raw logs or source text.
func sanitizeMessage(msg string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 256
	}
	var b strings.Builder
	lastSpace := true
	count := 0
	for _, r := range msg {
		if r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if r == ' ' || r == '\t' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		if count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func runnerEnv(jreHome, tempDir string) []string {
	env := []string{
		"LC_ALL=C",
		"LANG=C",
		"TMPDIR=" + tempDir,
		"TEMP=" + tempDir,
		"TMP=" + tempDir,
		"HOME=" + tempDir,
		"USERPROFILE=" + tempDir,
		"XDG_CACHE_HOME=" + filepath.Join(tempDir, ".cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(tempDir, ".config"),
		"JAVA_HOME=" + jreHome,
		"PATH=" + safeio.MinimalPATH(filepath.Join(jreHome, "bin")),
	}
	return safeio.AppendEnvUnique(env, safeio.WindowsSystemEnv()...)
}

func buildToolEnv(buildJDKHome, tempDir string) []string {
	env := []string{
		"LC_ALL=C",
		"LANG=C",
		"TMPDIR=" + tempDir,
		"TEMP=" + tempDir,
		"TMP=" + tempDir,
		"HOME=" + tempDir,
		"USERPROFILE=" + tempDir,
		"XDG_CACHE_HOME=" + filepath.Join(tempDir, ".cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(tempDir, ".config"),
		"JAVA_HOME=" + buildJDKHome,
		"PATH=" + safeio.MinimalPATH(filepath.Join(buildJDKHome, "bin")),
	}
	return safeio.AppendEnvUnique(env, safeio.WindowsSystemEnv()...)
}

// newPrivateTempDir creates a private 0700 temp dir outside the repository root
// so tool reports/lists never land inside business source trees.
func newPrivateTempDir(prefix, repoRoot string) (string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	if repoRoot != "" {
		realRepo, rErr := filepath.EvalSymlinks(repoRoot)
		realTmp, tErr := filepath.EvalSymlinks(dir)
		if rErr == nil && tErr == nil && isWithinRoot(realRepo, realTmp) {
			_ = os.RemoveAll(dir)
			return "", ErrPathInvalid
		}
	}
	return dir, nil
}

func defaultTimeout(t time.Duration, fallback time.Duration) time.Duration {
	if t > 0 {
		return t
	}
	return fallback
}

var hasNonACPPath = safeio.HasNonACPPath

func runJavaJar(ctx context.Context, c Common, jre RunnerJava, jarPath string, args []string, tempDir string, timeout time.Duration, maxStdout, maxStderr int) (executil.Result, error) {
	if maxStdout <= 0 {
		maxStdout = 512 << 10
	}
	if maxStderr <= 0 {
		maxStderr = 256 << 10
	}
	allArgs := make([]string, 0, 4+len(args))
	allArgs = append(allArgs, "-Djava.io.tmpdir="+tempDir, "-Duser.home="+tempDir, "-jar", jarPath)
	allArgs = append(allArgs, args...)
	return c.runner().Run(ctx, executil.Spec{
		Path:           jre.JavaBin,
		Args:           allArgs,
		Dir:            tempDir,
		Env:            runnerEnv(jre.Home, tempDir),
		Timeout:        timeout,
		MaxStdoutBytes: maxStdout,
		MaxStderrBytes: maxStderr,
	})
}

func pathReason(err error) string {
	switch {
	case errors.Is(err, ErrPathInvalid):
		return "unsafe_path"
	case errors.Is(err, ErrSymlink):
		return "symlink_forbidden"
	case errors.Is(err, ErrNotRegular):
		return "not_regular_file"
	case errors.Is(err, ErrNotDirectory):
		return "not_directory"
	case errors.Is(err, ErrNotExecutable):
		return "not_executable"
	case errors.Is(err, ErrFileTooLarge):
		return "file_too_large"
	case errors.Is(err, ErrFileMissing):
		return "file_missing"
	default:
		return "file_unreadable"
	}
}

// countJavaFiles walks validated source paths (files or dirs) without following
// symlinks and returns a bounded .java file count.
func countJavaFiles(paths []string, limit int) (int64, error) {
	if limit <= 0 {
		limit = 100000
	}
	var count int64
	for _, root := range paths {
		fi, err := os.Lstat(root)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return 0, ErrFileMissing
			}
			return 0, ErrFileUnreadable
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return 0, ErrSymlink
		}
		if fi.Mode().IsRegular() {
			if strings.EqualFold(filepath.Ext(root), ".java") {
				count++
			}
			continue
		}
		if !fi.IsDir() {
			continue
		}
		walkErr := filepath.WalkDir(root, func(p string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "target" || name == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() && strings.EqualFold(filepath.Ext(d.Name()), ".java") {
				count++
				if count > int64(limit) {
					return ErrFileTooLarge
				}
			}
			return nil
		})
		if walkErr != nil {
			if errors.Is(walkErr, ErrFileTooLarge) {
				return 0, ErrFileTooLarge
			}
			return 0, ErrFileUnreadable
		}
	}
	return count, nil
}

func dirHasEntries(path string) (bool, error) {
	f, err := safeio.OpenNoFollowDir(path)
	if err != nil {
		if safeio.IsSymlinkError(err) {
			return false, ErrSymlink
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, ErrFileMissing
		}
		return false, ErrFileUnreadable
	}
	defer f.Close()
	names, err := f.Readdirnames(1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, ErrFileUnreadable
	}
	return len(names) > 0, nil
}

func isMvndBinary(path string) bool {
	return strings.Contains(strings.ToLower(filepath.Base(path)), "mvnd")
}

// stopMvndIfNeeded stops the isolated mvnd daemon (if any) using the exact same
// environment as the main invocation before the caller removes its temp dir.
// mvnd 1.0.6 does not support --no-daemon, so explicit cleanup is required.
func stopMvndIfNeeded(runner executil.Runner, bin, dir, tempDir string, env []string) {
	if runner == nil || !isMvndBinary(bin) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = runner.Run(ctx, executil.Spec{
		Path:           bin,
		Args:           []string{"-Duser.home=" + tempDir, "--stop"},
		Dir:            dir,
		Env:            env,
		Timeout:        30 * time.Second,
		MaxStdoutBytes: 64 << 10,
		MaxStderrBytes: 64 << 10,
	})
}
