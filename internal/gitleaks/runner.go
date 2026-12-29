package gitleaks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"xiezhi/internal/executil"
	"xiezhi/internal/gitstate"
	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
	"xiezhi/internal/verdict"
)

const (
	FindingsExitCode   = 42
	DefaultTimeout     = 30 * time.Second
	MaxReportBytes     = 4 << 20 // 4 MiB
	MaxIgnoreFileBytes = 1 << 20 // 1 MiB
)

// Known safe Gitleaks rule IDs; any unknown/custom rule ID is mapped to an opaque hash ref
// so untrusted markers embedded in RuleID can NEVER leak into logs or Agent context.
var knownSafeRuleIDs = map[string]bool{
	"generic-api-key":       true,
	"private-key":           true,
	"aws-access-token":      true,
	"github-pat":            true,
	"gitlab-pat":            true,
	"slack-access-token":    true,
	"jwt":                   true,
	"alibaba-access-key-id": true,
	"alibaba-secret-key":    true,
}

// Options configures a trusted, isolated Gitleaks staged scan.
type Options struct {
	BinaryPath           string          // Trusted absolute path (empty => UNCOVERED)
	ExpectedBinarySHA256 string          // Optional SHA-256 hex verification
	ConfigPath           string          // Trusted --config file path
	IgnorePath           string          // Trusted --gitleaks-ignore-path file path
	ApprovedIgnoreSHA256 map[string]bool // Optional allowlist for repo-root .gitleaksignore
	IgnoreGitleaksAllow  bool            // Pass --ignore-gitleaks-allow when supported
	TrustedPATH          string          // Minimal trusted PATH for child git invocations
	Timeout              time.Duration
}

// CommitRangeOptions configures a trusted, isolated CI Gitleaks commit-range scan (base..target).
type CommitRangeOptions struct {
	Options
	RepoRoot     string // Trusted absolute non-symlink repository root
	GitBin       string // Optional trusted git binary path (defaults to LookPath("git"))
	BaseSHA      string // Lowercase 40- or 64-char hex commit OID
	TargetSHA    string // Lowercase 40- or 64-char hex commit OID
	ObjectFormat string // Optional "sha1" or "sha256"
}

// Finding is the strictly allowlisted, redacted output representation.
// Raw filenames, secrets, matches, and messages are NEVER emitted.
type Finding struct {
	RuleID      string `json:"rule_id"`
	StartLine   int    `json:"start_line"`
	FileRef     string `json:"file_ref"`
	Fingerprint string `json:"fingerprint"`
}

// ScanResult encapsulates the status and redacted findings of a Gitleaks run.
type ScanResult struct {
	Status                       verdict.Status
	ExecutedCount                int64
	CandidateCount               int64
	Reason                       string
	UnapprovedIgnoreFileDetected bool
	Findings                     []Finding
}

func validateOptions(opts Options) *ScanResult {
	if opts.BinaryPath == "" {
		return &ScanResult{Status: verdict.StatusUncovered, Reason: "gitleaks_binary_not_configured"}
	}
	if !filepath.IsAbs(opts.BinaryPath) {
		return &ScanResult{Status: verdict.StatusError, Reason: "gitleaks_binary_path_not_absolute"}
	}
	fi, err := os.Stat(opts.BinaryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &ScanResult{Status: verdict.StatusUncovered, Reason: "gitleaks_binary_not_found"}
		}
		return &ScanResult{Status: verdict.StatusError, Reason: "gitleaks_binary_stat_failed"}
	}
	if !safeio.IsExecutableFile(opts.BinaryPath, fi) {
		return &ScanResult{Status: verdict.StatusError, Reason: "gitleaks_binary_not_executable"}
	}
	if opts.ExpectedBinarySHA256 != "" {
		got, hErr := fileSHA256Bounded(opts.BinaryPath, 256<<20)
		if hErr != nil || !strings.EqualFold(got, opts.ExpectedBinarySHA256) {
			return &ScanResult{Status: verdict.StatusError, Reason: "gitleaks_binary_digest_mismatch"}
		}
	}
	if opts.ConfigPath == "" || !filepath.IsAbs(opts.ConfigPath) {
		return &ScanResult{Status: verdict.StatusError, Reason: "trusted_gitleaks_config_required"}
	}
	if err := verifyRegularFileExists(opts.ConfigPath); err != nil {
		return &ScanResult{Status: verdict.StatusError, Reason: "trusted_gitleaks_config_invalid"}
	}
	if opts.IgnorePath == "" || !filepath.IsAbs(opts.IgnorePath) {
		return &ScanResult{Status: verdict.StatusError, Reason: "trusted_gitleaks_ignore_path_required"}
	}
	if err := verifyRegularFileExists(opts.IgnorePath); err != nil {
		return &ScanResult{Status: verdict.StatusError, Reason: "trusted_gitleaks_ignore_invalid"}
	}
	return nil
}

// checkRepoIgnoreFile detects unapproved source-directory .gitleaksignore
// (including symlink/non-regular/permission errors).
func checkRepoIgnoreFile(repoRoot string, approved map[string]bool) *ScanResult {
	repoIgnore := filepath.Join(repoRoot, ".gitleaksignore")
	lfi, lErr := os.Lstat(repoIgnore)
	if lErr != nil {
		if !errors.Is(lErr, os.ErrNotExist) {
			return &ScanResult{Status: verdict.StatusError, Reason: "repo_gitleaksignore_stat_failed"}
		}
		return nil
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return &ScanResult{
			Status:                       verdict.StatusUncovered,
			Reason:                       "unapproved_repo_gitleaksignore_symlink",
			UnapprovedIgnoreFileDetected: true,
		}
	}
	if !lfi.Mode().IsRegular() {
		return &ScanResult{
			Status:                       verdict.StatusUncovered,
			Reason:                       "unapproved_repo_gitleaksignore_non_regular",
			UnapprovedIgnoreFileDetected: true,
		}
	}
	if len(approved) == 0 {
		return &ScanResult{
			Status:                       verdict.StatusUncovered,
			Reason:                       "unapproved_repo_gitleaksignore_detected",
			UnapprovedIgnoreFileDetected: true,
		}
	}
	sum, sErr := fileSHA256Bounded(repoIgnore, MaxIgnoreFileBytes)
	if sErr != nil || !approved[strings.ToLower(sum)] {
		return &ScanResult{
			Status:                       verdict.StatusUncovered,
			Reason:                       "unapproved_repo_gitleaksignore_detected",
			UnapprovedIgnoreFileDetected: true,
		}
	}
	return nil
}

func isolatedEnv(isoDir, trustedPath string, extra ...string) []string {
	env := []string{
		"PATH=" + trustedPath,
		"HOME=" + isoDir,
		"USERPROFILE=" + isoDir,
		"XDG_CONFIG_HOME=" + isoDir,
		"XDG_CACHE_HOME=" + isoDir,
		"TMPDIR=" + isoDir,
		"TEMP=" + isoDir,
		"TMP=" + isoDir,
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_COUNT=3",
		"GIT_CONFIG_KEY_0=core.attributesfile",
		"GIT_CONFIG_VALUE_0=/dev/null",
		"GIT_CONFIG_KEY_1=diff.noprefix",
		"GIT_CONFIG_VALUE_1=false",
		"GIT_CONFIG_KEY_2=diff.mnemonicPrefix",
		"GIT_CONFIG_VALUE_2=false",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
	}
	env = append(env, extra...)
	return safeio.AppendEnvUnique(env, safeio.WindowsSystemEnv()...)
}

func runGitleaks(ctx context.Context, runner executil.Runner, opts Options, repoRoot string, args, extraEnv []string, trustedPath string, candCount, execCount int64) ScanResult {
	isoDir, err := os.MkdirTemp("", "xzhi-gl-*")
	if err != nil {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_tempdir_failed"}
	}
	defer os.RemoveAll(isoDir)
	_ = os.Chmod(isoDir, 0o700)

	res, err := runner.Run(ctx, executil.Spec{
		Path:           opts.BinaryPath,
		Args:           args,
		Dir:            repoRoot,
		Env:            isolatedEnv(isoDir, trustedPath, extraEnv...),
		Timeout:        opts.Timeout,
		MaxStdoutBytes: MaxReportBytes,
		MaxStderrBytes: 64 << 10,
	})
	if res.TimedOut || res.Canceled || err != nil {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_execution_failed"}
	}
	if res.StderrTruncated {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_stderr_truncated"}
	}
	if res.StdoutTruncated {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_report_truncated"}
	}

	findings, parseErr := parseAndRedactReport(res.Stdout)
	if parseErr != nil {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_report_invalid"}
	}

	stderrFailure := hasGitleaksStderrFailure(res.Stderr)
	switch res.ExitCode {
	case 0:
		if len(findings) != 0 {
			return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_exit0_with_findings"}
		}
		// Gitleaks 8.30.1 may print colored ERR/FTL lines (e.g. a failing git subprocess)
		// to stderr yet still exit 0 with an empty report. Never emit a false PASS, and
		// never echo raw stderr into Reason or any output.
		if stderrFailure {
			return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_git_subprocess_error"}
		}
		return ScanResult{
			Status:         verdict.StatusPass,
			ExecutedCount:  execCount,
			CandidateCount: candCount,
			Reason:         "clean",
			Findings:       []Finding{},
		}
	case FindingsExitCode:
		if len(findings) == 0 {
			return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_exit42_empty_report"}
		}
		return ScanResult{
			Status:         verdict.StatusViolation,
			ExecutedCount:  execCount,
			CandidateCount: candCount,
			Reason:         fmt.Sprintf("secrets_detected_count=%d", len(findings)),
			Findings:       findings,
		}
	default:
		// Runtime error (including exit 1 with partial output): never surface unverified partial findings.
		return ScanResult{
			Status:         verdict.StatusError,
			ExecutedCount:  0,
			CandidateCount: candCount,
			Reason:         fmt.Sprintf("gitleaks_unexpected_exit_code=%d", res.ExitCode),
		}
	}
}

// ScanStaged executes locked-version Gitleaks against a frozen index snapshot bound to the real repo root/HEAD.
func ScanStaged(ctx context.Context, runner executil.Runner, snap *gitstate.IndexSnapshot, opts Options) ScanResult {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if bad := validateOptions(opts); bad != nil {
		return *bad
	}
	if snap == nil || snap.RepoRoot == "" || snap.GitDir == "" || snap.FrozenIndexPath == "" {
		return ScanResult{Status: verdict.StatusError, Reason: "frozen_index_snapshot_required"}
	}
	if bad := checkRepoIgnoreFile(snap.RepoRoot, opts.ApprovedIgnoreSHA256); bad != nil {
		return *bad
	}

	trustedPath := opts.TrustedPATH
	if trustedPath == "" {
		trustedPath = filepath.Dir(snap.GitBin)
	}
	extraEnv := []string{
		"GIT_DIR=" + snap.GitDir,
		"GIT_WORK_TREE=" + snap.RepoRoot,
		"GIT_INDEX_FILE=" + snap.FrozenIndexPath,
	}
	args := []string{
		"git",
		"--staged",
		"--redact=100",
		"--no-banner",
		"--no-color",
		fmt.Sprintf("--exit-code=%d", FindingsExitCode),
		"--report-format=json",
		"--report-path=-",
		"--config=" + opts.ConfigPath,
		"--gitleaks-ignore-path=" + opts.IgnorePath,
	}
	if opts.IgnoreGitleaksAllow {
		args = append(args, "--ignore-gitleaks-allow")
	}
	args = append(args, snap.RepoRoot)

	return runGitleaks(ctx, runner, opts, snap.RepoRoot, args, extraEnv, trustedPath, int64(len(snap.Entries)), 1)
}

func isValidLowerHexOID(s string, wantLen int) bool {
	if len(s) != wantLen || strings.HasPrefix(s, "-") {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

func hasDotDotSegment(p string) bool {
	norm := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func sameResolvedPath(a, b string) bool {
	resolve := func(p string) string {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Clean(real)
		}
		return filepath.Clean(p)
	}
	return resolve(a) == resolve(b)
}

// ScanCommitRange executes locked-version Gitleaks against an explicit base..target commit range for CI.
// It enforces an exact non-shallow worktree root, validates commit OIDs and history connectivity,
// refuses symlink repo roots and unapproved repo .gitleaksignore files, scans merge-commit diffs
// and text-forced diffs against .gitattributes/external-diff bypasses, always passes
// --ignore-gitleaks-allow, and returns UNCOVERED (never silent PASS) on empty ranges.
func ScanCommitRange(ctx context.Context, runner executil.Runner, opts CommitRangeOptions) ScanResult {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if bad := validateOptions(opts.Options); bad != nil {
		return *bad
	}
	if opts.RepoRoot == "" || strings.HasPrefix(opts.RepoRoot, "-") || !filepath.IsAbs(opts.RepoRoot) || hasDotDotSegment(opts.RepoRoot) {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_repo_root_invalid"}
	}
	rfi, rErr := os.Lstat(opts.RepoRoot)
	if rErr != nil {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_repo_root_invalid"}
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_repo_root_symlink_forbidden"}
	}
	if !rfi.IsDir() {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_repo_root_not_dir"}
	}

	oidLen := 0
	switch opts.ObjectFormat {
	case "":
		switch len(opts.TargetSHA) {
		case 40, 64:
			oidLen = len(opts.TargetSHA)
		default:
			return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_invalid_target_sha"}
		}
	case "sha1":
		oidLen = 40
	case "sha256":
		oidLen = 64
	default:
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_invalid_object_format"}
	}
	if !isValidLowerHexOID(opts.BaseSHA, oidLen) {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_invalid_base_sha"}
	}
	if !isValidLowerHexOID(opts.TargetSHA, oidLen) {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_invalid_target_sha"}
	}
	if opts.BaseSHA == opts.TargetSHA {
		return ScanResult{Status: verdict.StatusUncovered, Reason: "gitleaks_empty_commit_range"}
	}
	if bad := checkRepoIgnoreFile(opts.RepoRoot, opts.ApprovedIgnoreSHA256); bad != nil {
		return *bad
	}

	gitBin := opts.GitBin
	if gitBin == "" {
		var gErr error
		gitBin, gErr = exec.LookPath("git")
		if gErr != nil {
			return ScanResult{Status: verdict.StatusUncovered, Reason: "git_binary_not_found"}
		}
	} else if !filepath.IsAbs(gitBin) || strings.HasPrefix(gitBin, "-") {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_git_bin_invalid"}
	}

	trustedPath := opts.TrustedPATH
	if trustedPath == "" {
		trustedPath = filepath.Dir(gitBin)
	}
	gitIsoDir, err := os.MkdirTemp("", "xzhi-gl-git-*")
	if err != nil {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_tempdir_failed"}
	}
	defer os.RemoveAll(gitIsoDir)
	_ = os.Chmod(gitIsoDir, 0o700)
	gitEnv := isolatedEnv(gitIsoDir, trustedPath)

	// Enforce exact repository worktree root (reject subdirectories and parent-repo discovery).
	topRes, topErr := runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"rev-parse", "--show-toplevel"},
		Dir:            opts.RepoRoot,
		Env:            gitEnv,
		Timeout:        opts.Timeout,
		MaxStdoutBytes: 4096,
		MaxStderrBytes: 4096,
	})
	if topErr != nil || topRes.TimedOut || topRes.Canceled || topRes.ExitCode != 0 {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_repo_root_not_toplevel"}
	}
	topDir := safeio.StripSingleCRLF(string(topRes.Stdout))
	if topDir == "" || !sameResolvedPath(opts.RepoRoot, topDir) {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_repo_root_not_toplevel"}
	}

	// Refuse shallow repositories where intermediate commit history may be truncated.
	shRes, shErr := runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"rev-parse", "--is-shallow-repository"},
		Dir:            opts.RepoRoot,
		Env:            gitEnv,
		Timeout:        opts.Timeout,
		MaxStdoutBytes: 1024,
		MaxStderrBytes: 4096,
	})
	if shErr != nil || shRes.TimedOut || shRes.Canceled || shRes.ExitCode != 0 {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_shallow_probe_failed"}
	}
	switch safeio.StripSingleCRLF(string(shRes.Stdout)) {
	case "false":
	case "true":
		return ScanResult{Status: verdict.StatusUncovered, Reason: "gitleaks_shallow_repository"}
	default:
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_shallow_probe_failed"}
	}

	for _, item := range []struct {
		sha    string
		reason string
	}{
		{opts.BaseSHA, "gitleaks_base_commit_unreachable"},
		{opts.TargetSHA, "gitleaks_target_commit_unreachable"},
	} {
		cf, cfErr := runner.Run(ctx, executil.Spec{
			Path:           gitBin,
			Args:           []string{"cat-file", "-t", item.sha},
			Dir:            opts.RepoRoot,
			Env:            gitEnv,
			Timeout:        opts.Timeout,
			MaxStdoutBytes: 1024,
			MaxStderrBytes: 4096,
		})
		if cfErr != nil || cf.TimedOut || cf.Canceled || cf.ExitCode != 0 || safeio.StripSingleCRLF(string(cf.Stdout)) != "commit" {
			return ScanResult{Status: verdict.StatusError, Reason: item.reason}
		}
	}

	// Confirm base and target share a reachable merge-base so history in base..target is connected.
	mbRes, mbErr := runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"merge-base", opts.BaseSHA, opts.TargetSHA},
		Dir:            opts.RepoRoot,
		Env:            gitEnv,
		Timeout:        opts.Timeout,
		MaxStdoutBytes: 1024,
		MaxStderrBytes: 4096,
	})
	if mbErr != nil || mbRes.TimedOut || mbRes.Canceled || mbRes.ExitCode != 0 || !isValidLowerHexOID(safeio.StripSingleCRLF(string(mbRes.Stdout)), oidLen) {
		return ScanResult{Status: verdict.StatusUncovered, Reason: "gitleaks_commit_history_incomplete"}
	}

	rangeSpec := opts.BaseSHA + ".." + opts.TargetSHA
	cntRes, cntErr := runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"rev-list", "--count", rangeSpec},
		Dir:            opts.RepoRoot,
		Env:            gitEnv,
		Timeout:        opts.Timeout,
		MaxStdoutBytes: 1024,
		MaxStderrBytes: 4096,
	})
	if cntErr != nil || cntRes.TimedOut || cntRes.Canceled || cntRes.ExitCode != 0 {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_commit_range_check_failed"}
	}
	commitCount, parseErr := strconv.ParseInt(strings.TrimSpace(string(cntRes.Stdout)), 10, 64)
	if parseErr != nil || commitCount < 0 {
		return ScanResult{Status: verdict.StatusError, Reason: "gitleaks_commit_range_check_failed"}
	}
	if commitCount == 0 {
		return ScanResult{Status: verdict.StatusUncovered, Reason: "gitleaks_empty_commit_range"}
	}

	// Force merge-commit diffs (--diff-merges=first-parent) and text patches without
	// external diff or textconv drivers so merge-only secrets and .gitattributes binary/-diff
	// markers cannot produce false PASS outcomes.
	logOpts := "--diff-merges=first-parent --text --no-ext-diff --no-textconv " + rangeSpec
	args := []string{
		"git",
		"--log-opts=" + logOpts,
		"--redact=100",
		"--no-banner",
		"--no-color",
		fmt.Sprintf("--exit-code=%d", FindingsExitCode),
		"--report-format=json",
		"--report-path=-",
		"--config=" + opts.ConfigPath,
		"--gitleaks-ignore-path=" + opts.IgnorePath,
		"--ignore-gitleaks-allow",
		opts.RepoRoot,
	}
	return runGitleaks(ctx, runner, opts.Options, opts.RepoRoot, args, nil, trustedPath, commitCount, commitCount)
}

// stripANSISequences removes ANSI CSI escape sequences (e.g. "\x1b[31m") so stderr
// level markers can be inspected without echoing or interpreting raw terminal output.
func stripANSISequences(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == 0x1b && i+1 < len(b) && b[i+1] == '[' {
			j := i + 2
			for j < len(b) && b[j] >= 0x20 && b[j] <= 0x3f {
				j++
			}
			if j < len(b) && b[j] >= 0x40 && b[j] <= 0x7e {
				i = j
				continue
			}
		}
		out = append(out, b[i])
	}
	return out
}

// gitleaksFailureLineRE matches a zerolog console record whose level is ERR or FTL.
// The level marker must be anchored at the start of the line (after optional horizontal
// whitespace) or immediately after a zerolog timestamp column. Normal INF/WRN log bodies
// that merely contain substrings such as "ERROR" or "ERR " must NOT match.
var gitleaksFailureLineRE = regexp.MustCompile(`^(?:\d{1,2}:\d{2}(?::\d{2})?(?:AM|PM)?\s+)?(?:ERR|FTL)\s`)

// hasGitleaksStderrFailure detects fatal/error log records on Gitleaks stderr.
// Normal runs log INF ... and WRN leaks found: N, which must NOT be treated as errors.
// Truncated stderr is handled separately by the caller as gitleaks_stderr_truncated.
func hasGitleaksStderrFailure(stderr []byte) bool {
	if len(stderr) == 0 {
		return false
	}
	clean := string(stripANSISequences(stderr))
	// Explicit git subprocess error marker is always fatal regardless of column position.
	if strings.Contains(clean, "ERR [git]") {
		return true
	}
	for _, line := range strings.Split(clean, "\n") {
		line = strings.TrimSuffix(line, "\r")
		line = strings.TrimLeft(line, " \t")
		if line == "" {
			continue
		}
		if gitleaksFailureLineRE.MatchString(line) {
			return true
		}
	}
	return false
}

func parseAndRedactReport(raw []byte) ([]Finding, error) {
	trimmed := strictjson.TrimJSONSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("empty_or_null_report")
	}
	if !bytes.HasPrefix(trimmed, []byte("[")) {
		return nil, errors.New("report_must_be_array")
	}
	if err := strictjson.ValidateSyntax(trimmed, strictjson.Options{
		MaxBytes:    MaxReportBytes,
		MaxDepth:    16,
		MaxElements: 50000,
	}); err != nil {
		return nil, err
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawItems); err != nil {
		return nil, err
	}
	if rawItems == nil {
		return nil, errors.New("null_report_array")
	}

	out := make([]Finding, 0, len(rawItems))
	for _, itemRaw := range rawItems {
		itemTrimmed := strictjson.TrimJSONSpace(itemRaw)
		if !bytes.HasPrefix(itemTrimmed, []byte("{")) {
			return nil, errors.New("report_item_must_be_object")
		}
		var item map[string]json.RawMessage
		if err := json.Unmarshal(itemTrimmed, &item); err != nil || item == nil {
			return nil, errors.New("report_item_invalid")
		}
		ruleRaw, hasRule := item["RuleID"]
		lineRaw, hasLine := item["StartLine"]
		fileRaw, hasFile := item["File"]
		if !hasRule || !hasLine || !hasFile {
			return nil, errors.New("report_item_missing_required_field")
		}
		var ruleID string
		var startLinePtr *int
		var fileStr string
		if err := json.Unmarshal(ruleRaw, &ruleID); err != nil || ruleID == "" {
			return nil, errors.New("report_item_invalid_rule_id")
		}
		if err := json.Unmarshal(lineRaw, &startLinePtr); err != nil || startLinePtr == nil || *startLinePtr < 0 {
			return nil, errors.New("report_item_invalid_start_line")
		}
		startLine := *startLinePtr
		if err := json.Unmarshal(fileRaw, &fileStr); err != nil || fileStr == "" {
			return nil, errors.New("report_item_invalid_file")
		}

		// Redact EVERYTHING: never emit raw File path or arbitrary untrusted RuleID text.
		safeRule := "rule:" + shortHash(ruleID)
		if knownSafeRuleIDs[ruleID] {
			safeRule = ruleID
		}
		fileRef := "<file:" + shortHash(fileStr) + ">"
		fp := shortHash(fmt.Sprintf("%s|%s|%d", ruleID, fileStr, startLine))
		out = append(out, Finding{
			RuleID:      safeRule,
			StartLine:   startLine,
			FileRef:     fileRef,
			Fingerprint: fp,
		})
	}
	return out, nil
}

func verifyRegularFileExists(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not_regular_file")
	}
	return nil
}

func fileSHA256Bounded(path string, maxBytes int64) (string, error) {
	f, err := safeio.OpenReadNonBlock(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return "", errors.New("not_regular_file")
	}
	if fi.Size() > maxBytes {
		return "", errors.New("file_too_large")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil || n > maxBytes {
		return "", errors.New("hash_read_failed")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}
