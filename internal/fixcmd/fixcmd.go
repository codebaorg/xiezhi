// Package fixcmd provides a controlled, preview-first Java formatting repair
// command (`xzhi fix`) backed by the standalone spotless-cli fat JAR running on
// xzhi's private trimmed JRE 21.
//
// Safety guarantees:
//   - Dry-run is the default mode and performs strictly zero writes.
//   - Explicit target selection is mandatory (--files, --files-from, or --staged);
//     the whole repository is never scanned by default.
//   - When --manifest is supplied, every resolved tool entry is strictly verified
//     against its pinned SHA-256 via internal/runtime before any subprocess starts.
//   - All paths are validated without pre-validation filepath.Clean folding; raw
//     ".."/"." segments, backslashes, symlinks, non-regular files, and paths
//     outside the repository root are rejected fail-closed.
//   - Pre-apply SHA-256 hashes are re-verified immediately before --mode=apply to
//     abort on concurrent edits or symlink swaps without writing.
//   - Only files that actually need formatting are passed to --mode=apply; clean
//     and unselected files are untouched, and `git add` is never executed.
//   - Source text and environment variable values are never echoed in results.
package fixcmd

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/executil"
	"xiezhi/internal/gitstate"
	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
	"xiezhi/internal/verdict"
)

const (
	// ModeDryRun previews formatting changes without modifying any file.
	ModeDryRun = "dry-run"
	// ModeApply rewrites only files that require formatting after hash re-verification.
	ModeApply = "apply"

	// MaxSourceFileBytes bounds each target .java file (matches spotless-cli's 8 MiB limit).
	MaxSourceFileBytes int64 = 8 << 20
	// MaxFilesFromBytes bounds the --files-from list file.
	MaxFilesFromBytes int64 = 8 << 20
	// MaxTargetFiles bounds the number of target .java files per invocation.
	MaxTargetFiles = 10000
	// MaxReportBytes bounds spotless-cli JSON report reads.
	MaxReportBytes int64 = 16 << 20
	// MaxToolFileBytes bounds JAR/formatter XML file sizes.
	MaxToolFileBytes int64 = 512 << 20

	maxPathBytes     = 4096
	maxImportOrder   = 512
	defaultTimeout   = 180 * time.Second
	maxStdoutCapture = 256 << 10
	maxStderrCapture = 256 << 10
)

var (
	errPathInvalid   = errors.New("unsafe_path")
	errFileMissing   = errors.New("file_missing")
	errSymlink       = errors.New("symlink_forbidden")
	errNotRegular    = errors.New("not_regular_file")
	errNotDirectory  = errors.New("not_directory")
	errNotExecutable = errors.New("not_executable")
	errFileTooLarge  = errors.New("file_too_large")
	errUnreadable    = errors.New("file_unreadable")
)

// Options configures a single `xzhi fix` invocation.
type Options struct {
	Runner              executil.Runner
	RepoPath            string
	Files               []string
	FilesFrom           string
	Staged              bool
	Apply               bool
	DryRun              bool
	ManifestPath        string
	RulesPackDir        string
	RulesVersion        string
	RulesSHA256         string
	XzhiVersion         string
	JRE21Home           string
	SpotlessJar         string
	FormatterXML        string
	ImportOrder         string
	RemoveUnusedImports bool
	Timeout             time.Duration
}

// FileResult describes the sanitized per-file formatting outcome.
type FileResult struct {
	Path       string `json:"path"`
	Status     string `json:"status"` // clean | needs_format | formatted | error
	PreSHA256  string `json:"pre_sha256,omitempty"`
	PostSHA256 string `json:"post_sha256,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// Result is the structured outcome of `xzhi fix`.
type Result struct {
	SchemaVersion int            `json:"schema_version"`
	Mode          string         `json:"mode"`
	Status        verdict.Status `json:"status"`
	ExitCode      int            `json:"-"`
	Reason        string         `json:"reason"`
	RepoRoot      string         `json:"repo_root,omitempty"`
	ExecutedCount int64          `json:"executed_count"`
	PendingCount  int            `json:"pending_count"`
	AppliedCount  int            `json:"applied_count"`
	CleanCount    int            `json:"clean_count"`
	Files         []FileResult   `json:"files,omitempty"`
}

// JSON returns the deterministic indented JSON representation ending with LF.
func (r Result) JSON() []byte {
	b, _ := json.MarshalIndent(r, "", "  ")
	return append(b, '\n')
}

// Human returns a concise, source-free human-readable summary.
func (r Result) Human() string {
	var b strings.Builder
	fmt.Fprintf(&b, "xzhi fix (%s): %s (%s)\n", r.Mode, r.Status, r.Reason)
	if r.RepoRoot != "" {
		fmt.Fprintf(&b, "repo: %s\n", r.RepoRoot)
	}
	fmt.Fprintf(&b, "executed=%d clean=%d pending=%d applied=%d\n",
		r.ExecutedCount, r.CleanCount, r.PendingCount, r.AppliedCount)
	for _, f := range r.Files {
		if f.Status == "clean" {
			continue
		}
		if f.Reason != "" {
			fmt.Fprintf(&b, "  %-12s %s (%s)\n", f.Status, f.Path, f.Reason)
		} else {
			fmt.Fprintf(&b, "  %-12s %s\n", f.Status, f.Path)
		}
	}
	return b.String()
}

type spotlessReportWire struct {
	SchemaVersion  *int      `json:"schema_version"`
	Tool           *string   `json:"tool"`
	Status         *string   `json:"status"`
	ExecutedCount  *int64    `json:"executed_count"`
	ViolationFiles *[]string `json:"violation_files"`
	ErrorFiles     *[]string `json:"error_files"`
	Reason         *string   `json:"reason"`
}

type parsedReport struct {
	status         string
	executedCount  int64
	violationFiles []string
	errorFiles     []string
	reason         string
}

type jreInfo struct {
	home    string
	javaBin string
}

func makeResult(mode string, st verdict.Status, code int, reason string) Result {
	return Result{
		SchemaVersion: verdict.SchemaVersion,
		Mode:          mode,
		Status:        st,
		ExitCode:      code,
		Reason:        reason,
	}
}

func errResult(mode, reason string) Result {
	return makeResult(mode, verdict.StatusError, 2, reason)
}

func uncoveredResult(mode, reason string) Result {
	return makeResult(mode, verdict.StatusUncovered, 3, reason)
}

// Run executes controlled formatting check/apply according to opts.
func Run(ctx context.Context, opts Options) Result {
	mode := ModeDryRun
	if opts.DryRun && opts.Apply {
		return errResult(ModeDryRun, "conflicting_modes")
	}
	if opts.Apply {
		mode = ModeApply
	}

	// Validate mutually exclusive target source selection.
	sources := 0
	if len(opts.Files) > 0 {
		sources++
	}
	if opts.FilesFrom != "" {
		sources++
	}
	if opts.Staged {
		sources++
	}
	if sources == 0 {
		return errResult(mode, "target_files_required")
	}
	if sources > 1 {
		return errResult(mode, "conflicting_file_sources")
	}

	if err := validateImportOrder(opts.ImportOrder); err != nil {
		return errResult(mode, "invalid_import_order")
	}

	// Resolve and strictly validate repository root.
	repoRoot, err := resolveRepoRoot(opts.RepoPath)
	if err != nil {
		return errResult(mode, "repo_"+err.Error())
	}

	// Verify manifest (when provided) BEFORE any subprocess starts.
	// When --manifest is set, both rule_runner_jdk and spotless_cli MUST come
	// from the verified manifest; CLI flags cannot override them to unverified paths.
	manifestJRE, manifestJar, err := resolveFromManifest(opts.ManifestPath)
	if err != nil {
		return errResult(mode, err.Error())
	}

	jreHomeRaw := opts.JRE21Home
	spotlessJarRaw := opts.SpotlessJar
	if opts.ManifestPath != "" {
		if jreHomeRaw != "" {
			absOverride, oErr := resolveAbsInputPath(jreHomeRaw)
			if oErr != nil {
				return errResult(mode, "jre21_"+oErr.Error())
			}
			if absOverride != manifestJRE {
				return errResult(mode, "manifest_override_forbidden")
			}
		}
		if spotlessJarRaw != "" {
			absOverride, oErr := resolveAbsInputPath(spotlessJarRaw)
			if oErr != nil {
				return errResult(mode, "spotless_tool_"+oErr.Error())
			}
			if absOverride != manifestJar {
				return errResult(mode, "manifest_override_forbidden")
			}
		}
		jreHomeRaw = manifestJRE
		spotlessJarRaw = manifestJar
	}

	// Verify rules pack (when provided) BEFORE tool discovery so tampered or
	// missing rules packs always fail closed with ERROR/2 (not UNCOVERED/3).
	formatterXMLRaw := opts.FormatterXML
	if opts.RulesPackDir == "" {
		if opts.RulesVersion != "" || opts.RulesSHA256 != "" {
			return errResult(mode, "rules_lock_requires_rules_pack")
		}
	} else {
		xzhiVer := opts.XzhiVersion
		if xzhiVer == "" {
			xzhiVer = "0.2.0-phase2"
		}
		packAbs, pErr := resolveAbsInputPath(opts.RulesPackDir)
		if pErr != nil {
			return errResult(mode, "rules_pack_"+pErr.Error())
		}
		pack, vErr := rulespack.Verify(rulespack.VerifyOptions{
			PackDir:            packAbs,
			CurrentXzhiVersion: xzhiVer,
			ExpectedVersion:    opts.RulesVersion,
			ExpectedSHA256:     opts.RulesSHA256,
		})
		if vErr != nil {
			return errResult(mode, rulespack.ErrorReason(vErr))
		}
		lockedResolved, ok := pack.FilePath(rulespack.RelFormatterXML)
		if !ok {
			return errResult(mode, "rules_pack_formatter_missing")
		}
		lockedOrig := filepath.Join(pack.Dir, filepath.FromSlash(rulespack.RelFormatterXML))
		if formatterXMLRaw != "" {
			absOverride, oErr := resolveAbsInputPath(formatterXMLRaw)
			if oErr != nil {
				return errResult(mode, "spotless_formatter_"+oErr.Error())
			}
			if absOverride != lockedResolved && absOverride != lockedOrig {
				return errResult(mode, "rules_pack_override_forbidden")
			}
		}
		formatterXMLRaw = lockedResolved
	}

	jre, failRes := resolveJRE21(mode, jreHomeRaw)
	if failRes != nil {
		failRes.RepoRoot = repoRoot
		return *failRes
	}

	spotlessJar, failRes := resolveToolFile(mode, spotlessJarRaw, "spotless_cli_missing", "spotless_tool_")
	if failRes != nil {
		failRes.RepoRoot = repoRoot
		return *failRes
	}

	formatterXML, failRes := resolveToolFile(mode, formatterXMLRaw, "spotless_formatter_xml_missing", "spotless_formatter_")
	if failRes != nil {
		failRes.RepoRoot = repoRoot
		return *failRes
	}

	runner := opts.Runner
	if runner == nil {
		runner = executil.SystemRunner{}
	}

	// Collect raw target paths from the single selected source.
	rawTargets, srcRes := collectTargets(ctx, runner, mode, repoRoot, opts)
	if srcRes != nil {
		srcRes.RepoRoot = repoRoot
		return *srcRes
	}
	if len(rawTargets) == 0 {
		r := uncoveredResult(mode, "no_java_files")
		r.RepoRoot = repoRoot
		return r
	}

	// Strictly validate every target path inside repoRoot without pre-Clean.
	seen := make(map[string]struct{}, len(rawTargets))
	type targetFile struct {
		rel string
		abs string
	}
	targets := make([]targetFile, 0, len(rawTargets))
	for _, raw := range rawTargets {
		abs, rel, rErr := resolveWithinRepo(repoRoot, raw)
		if rErr != nil {
			r := errResult(mode, "input_"+rErr.Error())
			r.RepoRoot = repoRoot
			return r
		}
		if !strings.HasSuffix(rel, ".java") {
			r := errResult(mode, "input_not_java")
			r.RepoRoot = repoRoot
			return r
		}
		if _, dup := seen[rel]; dup {
			continue
		}
		seen[rel] = struct{}{}
		targets = append(targets, targetFile{rel: rel, abs: abs})
	}
	if len(targets) == 0 {
		r := uncoveredResult(mode, "no_java_files")
		r.RepoRoot = repoRoot
		return r
	}
	if len(targets) > MaxTargetFiles {
		r := errResult(mode, "too_many_target_files")
		r.RepoRoot = repoRoot
		return r
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].rel < targets[j].rel })

	// Step 1: Compute pre-write SHA-256 hashes (Lstat + O_NOFOLLOW|O_NONBLOCK + bounded read).
	preHashes := make(map[string]string, len(targets))
	absByRel := make(map[string]string, len(targets))
	allRel := make([]string, 0, len(targets))
	for _, tf := range targets {
		sum, hErr := hashRegularFile(tf.abs, MaxSourceFileBytes)
		if hErr != nil {
			r := errResult(mode, "input_"+hErr.Error())
			r.RepoRoot = repoRoot
			return r
		}
		preHashes[tf.rel] = sum
		absByRel[tf.rel] = tf.abs
		allRel = append(allRel, tf.rel)
	}

	// Step 2: Run spotless-cli --mode=check in an isolated private temp dir outside repoRoot.
	tempDir, tErr := newPrivateTempDir("xzhi-fix-", repoRoot)
	if tErr != nil {
		r := errResult(mode, "temp_dir_failed")
		r.RepoRoot = repoRoot
		return r
	}
	defer os.RemoveAll(tempDir)

	runJar, _, sErr := safeio.StageJavaToolFile(spotlessJar, tempDir, "spotless-cli.jar", MaxToolFileBytes)
	if sErr != nil {
		r := errResult(mode, "spotless_stage_failed")
		r.RepoRoot = repoRoot
		return r
	}
	runXML, _, sErr := safeio.StageJavaToolFile(formatterXML, tempDir, "formatter.xml", MaxToolFileBytes)
	if sErr != nil {
		r := errResult(mode, "spotless_stage_failed")
		r.RepoRoot = repoRoot
		return r
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	checkReport, runFail := invokeSpotless(ctx, runner, jre, runJar, runXML, repoRoot, tempDir,
		"check", "check", allRel, opts.ImportOrder, opts.RemoveUnusedImports, timeout)
	if runFail != "" {
		r := errResult(mode, runFail)
		r.RepoRoot = repoRoot
		return r
	}
	if err := validateReportedPaths(checkReport, seen); err != nil {
		r := errResult(mode, "spotless_report_mismatch")
		r.RepoRoot = repoRoot
		return r
	}
	if checkReport.status == "ERROR" {
		r := errResult(mode, "spotless_error_"+sanitizeReportReason(checkReport.reason, "internal_error"))
		r.RepoRoot = repoRoot
		r.ExecutedCount = checkReport.executedCount
		for _, ef := range checkReport.errorFiles {
			r.Files = append(r.Files, FileResult{Path: ef, Status: "error", PreSHA256: preHashes[ef]})
		}
		return r
	}

	pendingSet := make(map[string]struct{}, len(checkReport.violationFiles))
	pendingList := make([]string, 0, len(checkReport.violationFiles))
	for _, vf := range checkReport.violationFiles {
		if _, dup := pendingSet[vf]; dup {
			r := errResult(mode, "spotless_report_mismatch")
			r.RepoRoot = repoRoot
			return r
		}
		pendingSet[vf] = struct{}{}
		pendingList = append(pendingList, vf)
	}
	sort.Strings(pendingList)

	// Step 3: Zero violations -> PASS/0 in both dry-run and apply modes.
	if len(pendingList) == 0 {
		files := make([]FileResult, 0, len(allRel))
		for _, rel := range allRel {
			files = append(files, FileResult{Path: rel, Status: "clean", PreSHA256: preHashes[rel]})
		}
		return Result{
			SchemaVersion: verdict.SchemaVersion,
			Mode:          mode,
			Status:        verdict.StatusPass,
			ExitCode:      0,
			Reason:        "all_files_formatted",
			RepoRoot:      repoRoot,
			ExecutedCount: checkReport.executedCount,
			CleanCount:    len(allRel),
			Files:         files,
		}
	}

	// Dry-run mode: strictly zero writes, return VIOLATION/1.
	if mode == ModeDryRun {
		files := make([]FileResult, 0, len(allRel))
		for _, rel := range allRel {
			st := "clean"
			if _, need := pendingSet[rel]; need {
				st = "needs_format"
			}
			files = append(files, FileResult{Path: rel, Status: st, PreSHA256: preHashes[rel]})
		}
		return Result{
			SchemaVersion: verdict.SchemaVersion,
			Mode:          mode,
			Status:        verdict.StatusViolation,
			ExitCode:      1,
			Reason:        "formatting_violations_detected",
			RepoRoot:      repoRoot,
			ExecutedCount: checkReport.executedCount,
			PendingCount:  len(pendingList),
			CleanCount:    len(allRel) - len(pendingList),
			Files:         files,
		}
	}

	// Step 4: Apply mode — re-verify every pending file hash and symlink safety BEFORE writing.
	for _, rel := range pendingList {
		abs, _, rErr := resolveWithinRepo(repoRoot, rel)
		if rErr != nil {
			r := errResult(mode, "pre_apply_"+rErr.Error())
			r.RepoRoot = repoRoot
			return r
		}
		nowSHA, hErr := hashRegularFile(abs, MaxSourceFileBytes)
		if hErr != nil {
			r := errResult(mode, "pre_apply_"+hErr.Error())
			r.RepoRoot = repoRoot
			return r
		}
		if subtle.ConstantTimeCompare([]byte(nowSHA), []byte(preHashes[rel])) != 1 {
			r := errResult(mode, "file_modified_concurrently")
			r.RepoRoot = repoRoot
			r.Files = []FileResult{{Path: rel, Status: "error", PreSHA256: preHashes[rel], PostSHA256: nowSHA, Reason: "file_modified_concurrently"}}
			return r
		}
	}

	// Invoke spotless-cli --mode=apply ONLY on the pending subset (clean/unselected files are untouched).
	applyReport, runFail := invokeSpotless(ctx, runner, jre, runJar, runXML, repoRoot, tempDir,
		"apply", "apply", pendingList, opts.ImportOrder, opts.RemoveUnusedImports, timeout)
	if runFail != "" {
		r := errResult(mode, runFail)
		r.RepoRoot = repoRoot
		return r
	}
	if err := validateReportedPaths(applyReport, pendingSet); err != nil {
		r := errResult(mode, "spotless_report_mismatch")
		r.RepoRoot = repoRoot
		return r
	}
	if applyReport.status != "PASS" {
		reason := sanitizeReportReason(applyReport.reason, "internal_error")
		if reason == "file_changed_during_apply" {
			reason = "file_modified_concurrently"
		} else {
			reason = "spotless_apply_" + reason
		}
		r := errResult(mode, reason)
		r.RepoRoot = repoRoot
		r.ExecutedCount = applyReport.executedCount
		for _, ef := range applyReport.errorFiles {
			r.Files = append(r.Files, FileResult{Path: ef, Status: "error", PreSHA256: preHashes[ef]})
		}
		return r
	}

	appliedSet := make(map[string]struct{}, len(applyReport.violationFiles))
	for _, af := range applyReport.violationFiles {
		appliedSet[af] = struct{}{}
	}

	// Verify post-write hashes and confirm clean files were not altered.
	files := make([]FileResult, 0, len(allRel))
	appliedCount := 0
	for _, rel := range allRel {
		abs, _, rErr := resolveWithinRepo(repoRoot, rel)
		if rErr != nil {
			r := errResult(mode, "post_apply_"+rErr.Error())
			r.RepoRoot = repoRoot
			return r
		}
		postSHA, hErr := hashRegularFile(abs, MaxSourceFileBytes)
		if hErr != nil {
			r := errResult(mode, "post_apply_"+hErr.Error())
			r.RepoRoot = repoRoot
			return r
		}
		if _, wasPending := pendingSet[rel]; !wasPending {
			if subtle.ConstantTimeCompare([]byte(postSHA), []byte(preHashes[rel])) != 1 {
				r := errResult(mode, "unexpected_file_modification")
				r.RepoRoot = repoRoot
				return r
			}
			files = append(files, FileResult{
				Path:       rel,
				Status:     "clean",
				PreSHA256:  preHashes[rel],
				PostSHA256: postSHA,
			})
			continue
		}
		_, reported := appliedSet[rel]
		if !reported || subtle.ConstantTimeCompare([]byte(postSHA), []byte(preHashes[rel])) == 1 {
			r := errResult(mode, "spotless_apply_incomplete")
			r.RepoRoot = repoRoot
			r.ExecutedCount = applyReport.executedCount
			return r
		}
		appliedCount++
		files = append(files, FileResult{
			Path:       rel,
			Status:     "formatted",
			PreSHA256:  preHashes[rel],
			PostSHA256: postSHA,
		})
	}

	return Result{
		SchemaVersion: verdict.SchemaVersion,
		Mode:          mode,
		Status:        verdict.StatusPass,
		ExitCode:      0,
		Reason:        "formatting_applied",
		RepoRoot:      repoRoot,
		ExecutedCount: applyReport.executedCount,
		PendingCount:  0,
		AppliedCount:  appliedCount,
		CleanCount:    len(allRel) - appliedCount,
		Files:         files,
	}
}

func resolveFromManifest(rawPath string) (jreHome, spotlessJar string, err error) {
	if rawPath == "" {
		return "", "", nil
	}
	abs, vErr := resolveAbsInputPath(rawPath)
	if vErr != nil {
		return "", "", fmt.Errorf("manifest_%s", vErr.Error())
	}
	if fErr := verifyRegularFile(abs, xzruntime.MaxManifestBytes); fErr != nil {
		return "", "", fmt.Errorf("manifest_%s", fErr.Error())
	}
	m, lErr := xzruntime.LoadManifest(abs)
	if lErr != nil {
		return "", "", errors.New("manifest_invalid")
	}
	jreEntry, hasJRE := m.Tools["rule_runner_jdk"]
	if !hasJRE {
		return "", "", errors.New("manifest_rule_runner_jdk_missing")
	}
	if vErr := xzruntime.VerifyTool(jreEntry); vErr != nil {
		return "", "", errors.New("manifest_tool_verify_failed")
	}
	binDirBase := filepath.Base(filepath.Dir(jreEntry.Path))
	binOK := binDirBase == "bin"
	if runtime.GOOS == "windows" {
		binOK = strings.EqualFold(binDirBase, "bin")
	}
	if !safeio.IsJavaExecutableBase(filepath.Base(jreEntry.Path)) || !binOK {
		return "", "", errors.New("manifest_rule_runner_jdk_invalid")
	}
	jreHome = filepath.Dir(filepath.Dir(jreEntry.Path))

	jarEntry, hasJar := m.Tools["spotless_cli"]
	if !hasJar {
		return "", "", errors.New("manifest_spotless_cli_missing")
	}
	if vErr := xzruntime.VerifyTool(jarEntry); vErr != nil {
		return "", "", errors.New("manifest_tool_verify_failed")
	}
	spotlessJar = jarEntry.Path
	return jreHome, spotlessJar, nil
}

func resolveJRE21(mode, rawHome string) (jreInfo, *Result) {
	home := rawHome
	if home == "" {
		if envHome := os.Getenv(xzruntime.JRE21EnvVar); envHome != "" {
			home = envHome
		} else {
			discovered, ok := xzruntime.DiscoverPrivateJRE21("")
			if !ok {
				r := uncoveredResult(mode, "rule_runner_jdk_missing")
				return jreInfo{}, &r
			}
			home = discovered
		}
	}
	abs, err := resolveAbsInputPath(home)
	if err != nil {
		r := errResult(mode, "jre21_"+err.Error())
		return jreInfo{}, &r
	}
	if err := verifyDir(abs); err != nil {
		if errors.Is(err, errFileMissing) {
			r := uncoveredResult(mode, "rule_runner_jdk_missing")
			return jreInfo{}, &r
		}
		r := errResult(mode, "jre21_"+err.Error())
		return jreInfo{}, &r
	}
	binDir := filepath.Join(abs, "bin")
	if err := verifyDir(binDir); err != nil {
		if errors.Is(err, errFileMissing) {
			r := uncoveredResult(mode, "rule_runner_jdk_missing")
			return jreInfo{}, &r
		}
		r := errResult(mode, "jre21_"+err.Error())
		return jreInfo{}, &r
	}
	javaBin := filepath.Join(binDir, safeio.ExeName("java"))
	if err := verifyFile(javaBin, true, MaxToolFileBytes); err != nil {
		if errors.Is(err, errFileMissing) {
			r := uncoveredResult(mode, "rule_runner_jdk_missing")
			return jreInfo{}, &r
		}
		r := errResult(mode, "jre21_"+err.Error())
		return jreInfo{}, &r
	}
	releasePath := filepath.Join(abs, "release")
	if _, lErr := os.Lstat(releasePath); lErr != nil {
		if !errors.Is(lErr, os.ErrNotExist) {
			r := errResult(mode, "jre21_release_unreadable")
			return jreInfo{}, &r
		}
	} else {
		relBytes, rErr := readRegularFileBounded(releasePath, 64<<10)
		if rErr != nil {
			r := errResult(mode, "jre21_release_"+rErr.Error())
			return jreInfo{}, &r
		}
		ver := parseJavaVersionRelease(string(relBytes))
		if !isJava21Version(ver) {
			r := errResult(mode, "jre21_wrong_version")
			return jreInfo{}, &r
		}
	}
	return jreInfo{home: abs, javaBin: javaBin}, nil
}

func resolveToolFile(mode, rawPath, missingReason, errPrefix string) (string, *Result) {
	if rawPath == "" {
		r := uncoveredResult(mode, missingReason)
		return "", &r
	}
	abs, err := resolveAbsInputPath(rawPath)
	if err != nil {
		r := errResult(mode, errPrefix+err.Error())
		return "", &r
	}
	if err := verifyRegularFile(abs, MaxToolFileBytes); err != nil {
		if errors.Is(err, errFileMissing) {
			r := uncoveredResult(mode, missingReason)
			return "", &r
		}
		r := errResult(mode, errPrefix+err.Error())
		return "", &r
	}
	return abs, nil
}

func collectTargets(ctx context.Context, runner executil.Runner, mode, repoRoot string, opts Options) ([]string, *Result) {
	switch {
	case len(opts.Files) > 0:
		return opts.Files, nil
	case opts.FilesFrom != "":
		abs, err := resolveAbsInputPath(opts.FilesFrom)
		if err != nil {
			r := errResult(mode, "files_from_"+err.Error())
			return nil, &r
		}
		data, rErr := readRegularFileBounded(abs, MaxFilesFromBytes)
		if rErr != nil {
			r := errResult(mode, "files_from_"+rErr.Error())
			return nil, &r
		}
		if !utf8.Valid(data) {
			r := errResult(mode, "files_from_invalid_utf8")
			return nil, &r
		}
		rawLines := strings.Split(string(data), "\n")
		out := make([]string, 0, len(rawLines))
		for _, line := range rawLines {
			line = strings.TrimSuffix(line, "\r")
			if line == "" {
				continue
			}
			out = append(out, line)
		}
		return out, nil
	case opts.Staged:
		gitBin, err := exec.LookPath("git")
		if err != nil {
			r := uncoveredResult(mode, "git_missing")
			return nil, &r
		}
		snap, sErr := gitstate.CaptureIndexSnapshot(ctx, runner, gitBin, repoRoot, repoRoot, "")
		if sErr != nil {
			r := errResult(mode, "git_staged_read_failed")
			return nil, &r
		}
		defer snap.Cleanup()
		realRepo, rErr := filepath.EvalSymlinks(repoRoot)
		realSnap, sRootErr := filepath.EvalSymlinks(snap.RepoRoot)
		if rErr != nil || sRootErr != nil || realRepo != realSnap {
			r := errResult(mode, "staged_requires_repo_root")
			return nil, &r
		}
		if snap.HasUnmerged {
			r := errResult(mode, "git_index_unmerged_entries")
			return nil, &r
		}
		var out []string
		for _, e := range snap.Entries {
			if e.Status == "D" || e.NewPath == "" {
				continue
			}
			if !strings.HasSuffix(e.NewPath, ".java") {
				continue
			}
			if e.IsNewSymlink() {
				r := errResult(mode, "input_symlink_forbidden")
				return nil, &r
			}
			if !e.IsNewNormalFile() {
				r := errResult(mode, "input_not_regular_file")
				return nil, &r
			}
			out = append(out, e.NewPath)
		}
		return out, nil
	default:
		r := errResult(mode, "target_files_required")
		return nil, &r
	}
}

var hasNonACPPath = safeio.HasNonACPPath

func invokeSpotless(
	ctx context.Context,
	runner executil.Runner,
	jre jreInfo,
	spotlessJar, formatterXML, repoRoot, tempDir string,
	spotlessMode, tag string,
	relFiles []string,
	importOrder string,
	removeUnused bool,
	timeout time.Duration,
) (parsedReport, string) {
	listPath := filepath.Join(tempDir, tag+"-files.txt")
	reportPath := filepath.Join(tempDir, tag+"-report.json")
	javaPaths := []string{jre.javaBin, spotlessJar, formatterXML, repoRoot, tempDir, listPath, reportPath}
	listContent := strings.Join(relFiles, "\n") + "\n"
	if err := os.WriteFile(listPath, []byte(listContent), 0o600); err != nil {
		return parsedReport{}, "list_write_failed"
	}

	args := []string{
		"-Djava.io.tmpdir=" + tempDir,
		"-Duser.home=" + tempDir,
		"-jar", spotlessJar,
		"--mode=" + spotlessMode,
		"--repo-root=" + repoRoot,
		"--formatter-xml=" + formatterXML,
		"--files-from=" + listPath,
		"--report=" + reportPath,
	}
	if importOrder != "" {
		args = append(args, "--import-order="+importOrder)
	}
	if removeUnused {
		args = append(args, "--remove-unused-imports")
	}

	res, runErr := runner.Run(ctx, executil.Spec{
		Path:           jre.javaBin,
		Args:           args,
		Dir:            tempDir,
		Env:            runnerEnv(jre.home, tempDir),
		Timeout:        timeout,
		MaxStdoutBytes: maxStdoutCapture,
		MaxStderrBytes: maxStderrCapture,
	})
	if runErr != nil || res.TimedOut || res.Canceled {
		switch {
		case res.TimedOut || errors.Is(runErr, context.DeadlineExceeded):
			return parsedReport{}, "spotless_timeout"
		case res.Canceled || errors.Is(runErr, context.Canceled):
			return parsedReport{}, "spotless_canceled"
		case hasNonACPPath(javaPaths...):
			return parsedReport{}, safeio.ReasonJavaNonASCIIPathUnsupported
		default:
			return parsedReport{}, "spotless_exec_failed"
		}
	}

	reportBytes, rErr := readRegularFileBounded(reportPath, MaxReportBytes)
	if rErr != nil {
		switch {
		case errors.Is(rErr, errFileMissing):
			if hasNonACPPath(javaPaths...) {
				return parsedReport{}, safeio.ReasonJavaNonASCIIPathUnsupported
			}
			return parsedReport{}, "spotless_report_missing"
		case errors.Is(rErr, errFileTooLarge):
			return parsedReport{}, "spotless_report_too_large"
		default:
			if hasNonACPPath(javaPaths...) {
				return parsedReport{}, safeio.ReasonJavaNonASCIIPathUnsupported
			}
			return parsedReport{}, "spotless_report_unreadable"
		}
	}

	var wire spotlessReportWire
	if err := strictjson.UnmarshalStrict(reportBytes, strictjson.Options{
		MaxBytes: MaxReportBytes, MaxDepth: 16, MaxElements: 100000,
	}, &wire); err != nil {
		return parsedReport{}, "spotless_report_invalid"
	}
	if wire.SchemaVersion == nil || *wire.SchemaVersion != 1 ||
		wire.Tool == nil || *wire.Tool != "spotless-cli" ||
		wire.Status == nil || wire.ExecutedCount == nil ||
		wire.ViolationFiles == nil || wire.ErrorFiles == nil || wire.Reason == nil {
		return parsedReport{}, "spotless_report_invalid"
	}
	if *wire.ExecutedCount < 0 {
		return parsedReport{}, "spotless_report_invalid"
	}
	for _, f := range *wire.ViolationFiles {
		if err := validateSafeRelPath(f); err != nil {
			return parsedReport{}, "spotless_report_invalid_path"
		}
	}
	for _, f := range *wire.ErrorFiles {
		if err := validateSafeRelPath(f); err != nil {
			return parsedReport{}, "spotless_report_invalid_path"
		}
	}

	expectedRC := map[string]int{"PASS": 0, "VIOLATION": 1, "ERROR": 2}
	wantRC, okStatus := expectedRC[*wire.Status]
	if !okStatus || res.ExitCode != wantRC {
		return parsedReport{}, "spotless_report_mismatch"
	}
	switch *wire.Status {
	case "PASS":
		if spotlessMode == "check" && len(*wire.ViolationFiles) != 0 {
			return parsedReport{}, "spotless_report_mismatch"
		}
		if len(*wire.ErrorFiles) != 0 {
			return parsedReport{}, "spotless_report_mismatch"
		}
		if *wire.ExecutedCount != int64(len(relFiles)) {
			return parsedReport{}, "spotless_executed_count_mismatch"
		}
	case "VIOLATION":
		if len(*wire.ViolationFiles) == 0 || len(*wire.ErrorFiles) != 0 {
			return parsedReport{}, "spotless_report_mismatch"
		}
		if *wire.ExecutedCount != int64(len(relFiles)) {
			return parsedReport{}, "spotless_executed_count_mismatch"
		}
	}

	if *wire.Status == "ERROR" && len(*wire.ErrorFiles) == 0 && hasNonACPPath(javaPaths...) {
		allowed := make(map[string]struct{}, len(relFiles))
		for _, rel := range relFiles {
			allowed[rel] = struct{}{}
		}
		if err := validateReportedPaths(parsedReport{violationFiles: *wire.ViolationFiles, errorFiles: *wire.ErrorFiles}, allowed); err != nil {
			return parsedReport{}, "spotless_report_mismatch"
		}
		return parsedReport{}, safeio.ReasonJavaNonASCIIPathUnsupported
	}

	return parsedReport{
		status:         *wire.Status,
		executedCount:  *wire.ExecutedCount,
		violationFiles: *wire.ViolationFiles,
		errorFiles:     *wire.ErrorFiles,
		reason:         *wire.Reason,
	}, ""
}

func validateReportedPaths(rep parsedReport, allowed map[string]struct{}) error {
	for _, f := range rep.violationFiles {
		if _, ok := allowed[f]; !ok {
			return errPathInvalid
		}
	}
	for _, f := range rep.errorFiles {
		if _, ok := allowed[f]; !ok {
			return errPathInvalid
		}
	}
	return nil
}

func validateImportOrder(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > maxImportOrder {
		return errPathInvalid
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '_' || r == '$' || r == '.' || r == ',' || r == '-' || r == '*'
		if !ok {
			return errPathInvalid
		}
	}
	return nil
}

func validateRawPathSyntax(p string) error {
	if p == "" || len(p) > maxPathBytes || !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return errPathInvalid
	}
	if runtime.GOOS == "windows" {
		if filepath.IsAbs(p) || safeio.HasWindowsDrivePrefix(p) || strings.HasPrefix(p, `\`) {
			if err := safeio.ValidateWindowsAbsPath(p); err != nil {
				return errPathInvalid
			}
			return nil
		}
		if err := safeio.ValidateStrictRelSlashPath(p); err != nil {
			return errPathInvalid
		}
		return nil
	}
	if strings.ContainsRune(p, '\\') {
		return errPathInvalid
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return errPathInvalid
		}
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if seg == "." || seg == ".." {
			return errPathInvalid
		}
		if seg == "" && i != 0 {
			return errPathInvalid
		}
	}
	return nil
}

func resolveAbsInputPath(raw string) (string, error) {
	if err := validateRawPathSyntax(raw); err != nil {
		return "", err
	}
	abs := raw
	if !filepath.IsAbs(abs) {
		var err error
		abs, err = filepath.Abs(raw)
		if err != nil {
			return "", errPathInvalid
		}
	}
	if runtime.GOOS == "windows" {
		return filepath.Clean(abs), nil
	}
	if filepath.Clean(abs) != abs {
		return "", errPathInvalid
	}
	return abs, nil
}

func resolveRepoRoot(raw string) (string, error) {
	if raw == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return "", errUnreadable
		}
		raw = cwd
	}
	abs, err := resolveAbsInputPath(raw)
	if err != nil {
		return "", err
	}
	if err := verifyDir(abs); err != nil {
		return "", err
	}
	return abs, nil
}

func resolveWithinRepo(repoRoot, raw string) (abs, relPOSIX string, err error) {
	if err := validateRawPathSyntax(raw); err != nil {
		return "", "", err
	}
	if filepath.IsAbs(raw) {
		abs = filepath.Clean(raw)
		if (runtime.GOOS != "windows" && abs != raw) || !isWithinRoot(repoRoot, abs) {
			return "", "", errPathInvalid
		}
		rel, rErr := filepath.Rel(repoRoot, abs)
		if rErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", "", errPathInvalid
		}
		relPOSIX = filepath.ToSlash(rel)
	} else {
		relPOSIX = raw
		abs = filepath.Join(repoRoot, filepath.FromSlash(raw))
		if !isWithinRoot(repoRoot, abs) {
			return "", "", errPathInvalid
		}
	}
	if relPOSIX == "" || relPOSIX == "." {
		return "", "", errPathInvalid
	}
	// Walk every component below repoRoot with Lstat (no symlink following).
	cur := repoRoot
	parts := strings.Split(relPOSIX, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			return "", "", errPathInvalid
		}
		cur = filepath.Join(cur, part)
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				return "", "", errFileMissing
			}
			return "", "", errUnreadable
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", "", errSymlink
		}
		if i < len(parts)-1 {
			if !fi.IsDir() {
				return "", "", errNotDirectory
			}
			continue
		}
		if !fi.Mode().IsRegular() {
			return "", "", errNotRegular
		}
	}
	return abs, relPOSIX, nil
}

func validateSafeRelPath(p string) error {
	if err := validateRawPathSyntax(p); err != nil {
		return err
	}
	if strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return errPathInvalid
	}
	return nil
}

func verifyDir(abs string) error {
	lfi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errFileMissing
		}
		return errUnreadable
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return errSymlink
	}
	if !lfi.IsDir() {
		return errNotDirectory
	}
	f, err := safeio.OpenNoFollowDir(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return errSymlink
		}
		return errUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return errUnreadable
	}
	if !fi.IsDir() {
		return errNotDirectory
	}
	return nil
}

func verifyRegularFile(abs string, maxBytes int64) error {
	return verifyFile(abs, false, maxBytes)
}

func verifyFile(abs string, requireExec bool, maxBytes int64) error {
	lfi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errFileMissing
		}
		return errUnreadable
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return errSymlink
	}
	if !lfi.Mode().IsRegular() {
		return errNotRegular
	}
	if lfi.Size() < 0 || (maxBytes > 0 && lfi.Size() > maxBytes) {
		return errFileTooLarge
	}
	f, err := safeio.OpenNoFollowReadNonBlock(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return errSymlink
		}
		return errUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return errUnreadable
	}
	if !fi.Mode().IsRegular() {
		return errNotRegular
	}
	if fi.Size() < 0 || (maxBytes > 0 && fi.Size() > maxBytes) {
		return errFileTooLarge
	}
	if requireExec && !safeio.IsExecutableFile(abs, fi) {
		return errNotExecutable
	}
	return nil
}

func readRegularFileBounded(abs string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errFileMissing
		}
		return nil, errUnreadable
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, errSymlink
	}
	if !lfi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if lfi.Size() < 0 || lfi.Size() > maxBytes {
		return nil, errFileTooLarge
	}
	f, err := safeio.OpenNoFollowReadNonBlock(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return nil, errSymlink
		}
		return nil, errUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, errUnreadable
	}
	if !fi.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if fi.Size() < 0 || fi.Size() > maxBytes {
		return nil, errFileTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, errUnreadable
	}
	if int64(len(data)) > maxBytes {
		return nil, errFileTooLarge
	}
	return data, nil
}

func hashRegularFile(abs string, maxBytes int64) (string, error) {
	lfi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errFileMissing
		}
		return "", errUnreadable
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return "", errSymlink
	}
	if !lfi.Mode().IsRegular() {
		return "", errNotRegular
	}
	if lfi.Size() < 0 || lfi.Size() > maxBytes {
		return "", errFileTooLarge
	}
	f, err := safeio.OpenNoFollowReadNonBlock(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errFileMissing
		}
		if safeio.IsSymlinkError(err) {
			return "", errSymlink
		}
		return "", errUnreadable
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", errUnreadable
	}
	if !fi.Mode().IsRegular() {
		return "", errNotRegular
	}
	if fi.Size() < 0 || fi.Size() > maxBytes {
		return "", errFileTooLarge
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", errUnreadable
	}
	if n > maxBytes {
		return "", errFileTooLarge
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isWithinRoot(root, abs string) bool {
	return safeio.IsWithinRoot(root, abs)
}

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
			return "", errPathInvalid
		}
	}
	return dir, nil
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

func isJava21Version(ver string) bool {
	return ver == "21" || strings.HasPrefix(ver, "21.") || strings.HasPrefix(ver, "21-") || strings.HasPrefix(ver, "21+")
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
