package gitstate

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/executil"
	"xiezhi/internal/safeio"
)

var (
	ErrUnsupportedIndex = errors.New("unsupported_git_index_mode")
	ErrIndexMutated     = errors.New("git_index_or_head_changed")
	ErrUnmergedEntries  = errors.New("git_index_unmerged_entries")
	ErrLimitExceeded    = errors.New("blob_export_limit_exceeded")
	ErrInvalidGitPath   = errors.New("unsafe_or_invalid_git_path")
)

const (
	DefaultMaxBlobBytes  int64 = 524288  // 512 KiB
	DefaultMaxTotalBytes int64 = 8 << 20 // 8 MiB
	DefaultMaxIndexBytes int64 = 32 << 20
	DefaultMaxFiles      int   = 500
	DefaultGitTimeout          = 20 * time.Second
)

// ExportLimits bounds blob materialization before writing anything to disk.
type ExportLimits struct {
	MaxBlobBytes  int64
	MaxTotalBytes int64
	MaxFiles      int
}

func (l ExportLimits) withDefaults() ExportLimits {
	if l.MaxBlobBytes <= 0 {
		l.MaxBlobBytes = DefaultMaxBlobBytes
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultMaxFiles
	}
	return l
}

// DiffEntry represents a single entry parsed from `git diff --cached --raw -z --no-abbrev`.
type DiffEntry struct {
	OldMode string
	NewMode string
	OldOID  string
	NewOID  string
	Status  string // A, M, D, T, U, R, C (letter only)
	Score   int    // similarity score for R/C (0..100)
	OldPath string // set for D, R, C, T, M, U
	NewPath string // set for A, M, R, C, T, U
}

// IsNewNormalFile returns true when the NEW side is a regular file (100644 or 100755).
// Crucially, a symlink->regular T transition MUST return true so the new file is inspected!
func (e DiffEntry) IsNewNormalFile() bool {
	return e.NewMode == "100644" || e.NewMode == "100755"
}

// IsNewSymlink checks ONLY the new side mode (120000).
func (e DiffEntry) IsNewSymlink() bool {
	return e.NewMode == "120000"
}

// IsNewSubmodule checks ONLY the new side mode (160000).
func (e DiffEntry) IsNewSubmodule() bool {
	return e.NewMode == "160000"
}

// fileFingerprint records metadata alongside SHA-256 to strengthen mutation detection.
type fileFingerprint struct {
	SHA256    string
	Size      int64
	ModTimeNS int64
	ID        fileID
}

// IndexSnapshot holds an immutable frozen copy of the effective Git index and parsed diff.
type IndexSnapshot struct {
	GitBin          string
	RepoRoot        string
	GitDir          string
	ObjectFormat    string // sha1 | sha256
	SourceIndexPath string
	FrozenIndexPath string
	SourceIndexSHA  string
	FrozenIndexSHA  string
	DiffRawSHA      string
	HeadOID         string
	Unborn          bool
	Entries         []DiffEntry
	HasUnmerged     bool
	sourceFP        fileFingerprint
	tempDir         string
}

func (s *IndexSnapshot) Cleanup() {
	if s != nil && s.tempDir != "" {
		_ = os.RemoveAll(s.tempDir)
		s.tempDir = ""
	}
}

// MaterializedFile describes a single safely exported normal blob.
type MaterializedFile struct {
	RelPath string
	OID     string
	Size    int64
	Mode    string
	Entry   DiffEntry
}

// MaterializedResult contains the isolated export directory and exported file list.
type MaterializedResult struct {
	Dir     string
	Files   []MaterializedFile
	Skipped []SkippedBlob
}

// SkippedBlob records entries intentionally not exported (limits, symlink, submodule, etc.).
type SkippedBlob struct {
	RelPath string
	Reason  string
	Entry   DiffEntry
}

func (m *MaterializedResult) Cleanup() {
	if m != nil && m.Dir != "" {
		_ = os.RemoveAll(m.Dir)
		m.Dir = ""
	}
}

// ReadFile safely re-reads an exported blob through os.OpenRoot with bounded size check
// and verifies the size matches expectedSize (pass < 0 to skip expectedSize check).
func (m *MaterializedResult) ReadFile(relPath string, maxBytes int64, expectedSize int64) ([]byte, error) {
	if m == nil || m.Dir == "" {
		return nil, errors.New("materialized_dir_missing")
	}
	root, err := os.OpenRoot(m.Dir)
	if err != nil {
		return nil, errors.New("open_materialized_dir_failed")
	}
	defer root.Close()
	f, err := safeio.RootOpenReadNonBlock(root, relPath)
	if err != nil {
		return nil, errors.New("open_exported_blob_failed")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("exported_entry_not_regular")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, errors.New("read_exported_blob_failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrLimitExceeded
	}
	if int64(len(data)) != fi.Size() {
		return nil, errors.New("exported_entry_size_changed")
	}
	if expectedSize >= 0 && int64(len(data)) != expectedSize {
		return nil, errors.New("exported_entry_size_mismatch")
	}
	return data, nil
}

// CaptureIndexSnapshot locates the repo, copies the effective index into a private 0700 dir,
// detects unborn HEAD accurately, and parses a single-pass `git diff --cached --raw -z`.
func CaptureIndexSnapshot(ctx context.Context, runner executil.Runner, gitBin, callerCWD, repoArg, indexOverride string) (*IndexSnapshot, error) {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	if gitBin == "" {
		return nil, errors.New("git_binary_required")
	}
	if callerCWD == "" {
		var err error
		callerCWD, err = os.Getwd()
		if err != nil {
			return nil, err
		}
	}
	targetDir := repoArg
	if targetDir == "" {
		targetDir = callerCWD
	} else if !filepath.IsAbs(targetDir) {
		targetDir = filepath.Join(callerCWD, targetDir)
	}

	effectiveIndexOverride := indexOverride
	if effectiveIndexOverride == "" {
		effectiveIndexOverride = os.Getenv("GIT_INDEX_FILE")
	}
	if effectiveIndexOverride != "" && !filepath.IsAbs(effectiveIndexOverride) {
		effectiveIndexOverride = filepath.Join(callerCWD, effectiveIndexOverride)
	}

	baseEnv := cleanGitBaseEnv()
	res, err := runner.Run(ctx, executil.Spec{
		Path:    gitBin,
		Args:    []string{"rev-parse", "--show-toplevel"},
		Dir:     targetDir,
		Env:     baseEnv,
		Timeout: DefaultGitTimeout,
	})
	if err != nil || res.ExitCode != 0 {
		return nil, errors.New("not_a_git_repository")
	}
	repoRoot := stripTrailingNewline(string(res.Stdout))

	res, err = runner.Run(ctx, executil.Spec{
		Path:    gitBin,
		Args:    []string{"rev-parse", "--absolute-git-dir"},
		Dir:     repoRoot,
		Env:     baseEnv,
		Timeout: DefaultGitTimeout,
	})
	if err != nil || res.ExitCode != 0 {
		return nil, errors.New("resolve_git_dir_failed")
	}
	gitDir := stripTrailingNewline(string(res.Stdout))

	res, err = runner.Run(ctx, executil.Spec{
		Path:    gitBin,
		Args:    []string{"rev-parse", "--show-object-format=storage"},
		Dir:     repoRoot,
		Env:     baseEnv,
		Timeout: DefaultGitTimeout,
	})
	if err != nil || res.ExitCode != 0 {
		return nil, errors.New("resolve_object_format_failed")
	}
	objFmt := stripTrailingNewline(string(res.Stdout))
	if objFmt != "sha1" && objFmt != "sha256" {
		return nil, errors.New("unsupported_object_format")
	}

	// Refuse split-index or sparse-checkout across EFFECTIVE config (local + worktree!).
	if err := checkUnsupportedIndexModes(ctx, runner, gitBin, repoRoot, gitDir, baseEnv); err != nil {
		return nil, err
	}

	sourceIndexPath := effectiveIndexOverride
	if sourceIndexPath == "" {
		res, err = runner.Run(ctx, executil.Spec{
			Path:    gitBin,
			Args:    []string{"rev-parse", "--path-format=absolute", "--git-path", "index"},
			Dir:     repoRoot,
			Env:     baseEnv,
			Timeout: DefaultGitTimeout,
		})
		if err != nil || res.ExitCode != 0 {
			return nil, errors.New("resolve_index_path_failed")
		}
		sourceIndexPath = stripTrailingNewline(string(res.Stdout))
	}

	// Stream-read and fingerprint the effective index with hard size cap.
	idxBytes, srcFP, err := readFileFingerprinted(sourceIndexPath, DefaultMaxIndexBytes)
	if err != nil {
		return nil, err
	}

	headOID, unborn, err := resolveHeadState(ctx, runner, gitBin, repoRoot, gitDir, baseEnv)
	if err != nil {
		return nil, err
	}

	tempDir, err := os.MkdirTemp("", "xzhi-idx-*")
	if err != nil {
		return nil, errors.New("create_private_index_dir_failed")
	}
	if err := os.Chmod(tempDir, 0o700); err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, errors.New("chmod_private_index_dir_failed")
	}
	frozenIndexPath := filepath.Join(tempDir, "index")
	if err := os.WriteFile(frozenIndexPath, idxBytes, 0o600); err != nil {
		_ = os.RemoveAll(tempDir)
		return nil, errors.New("write_frozen_index_failed")
	}

	snap := &IndexSnapshot{
		GitBin:          gitBin,
		RepoRoot:        repoRoot,
		GitDir:          gitDir,
		ObjectFormat:    objFmt,
		SourceIndexPath: sourceIndexPath,
		FrozenIndexPath: frozenIndexPath,
		SourceIndexSHA:  srcFP.SHA256,
		FrozenIndexSHA:  srcFP.SHA256,
		HeadOID:         headOID,
		Unborn:          unborn,
		sourceFP:        srcFP,
		tempDir:         tempDir,
	}

	frozenEnv := gitEnvForSnapshot(gitDir, repoRoot, frozenIndexPath)
	args := []string{
		"diff", "--cached", "--raw", "-z", "--no-abbrev",
		"--find-renames", "--find-copies",
		"--no-ext-diff", "--no-textconv",
	}
	if !unborn {
		args = append(args, headOID)
	}
	args = append(args, "--")

	res, err = runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           args,
		Dir:            repoRoot,
		Env:            frozenEnv,
		Timeout:        DefaultGitTimeout,
		MaxStdoutBytes: 8 << 20,
	})
	if err != nil || res.ExitCode != 0 {
		snap.Cleanup()
		return nil, errors.New("git_diff_cached_raw_failed")
	}
	if res.StdoutTruncated {
		snap.Cleanup()
		return nil, ErrLimitExceeded
	}

	snap.DiffRawSHA = sha256Hex(res.Stdout)
	entries, hasUnmerged, err := ParseRawDiffZ(res.Stdout, oidLenForFormat(objFmt))
	if err != nil {
		snap.Cleanup()
		return nil, err
	}
	snap.Entries = entries
	snap.HasUnmerged = hasUnmerged
	return snap, nil
}

// VerifyUnchanged checks source index fingerprint (sha256 + size + mtime + inode),
// frozen copy integrity, and HEAD identity.
// Note: dual-point sampling alone cannot eliminate all theoretical ABA races without external locks.
func (s *IndexSnapshot) VerifyUnchanged(ctx context.Context, runner executil.Runner) error {
	if s == nil {
		return errors.New("nil_snapshot")
	}
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	_, nowFP, err := readFileFingerprinted(s.SourceIndexPath, DefaultMaxIndexBytes)
	if err != nil {
		return ErrIndexMutated
	}
	if nowFP != s.sourceFP {
		return ErrIndexMutated
	}
	_, frozenNow, err := readFileFingerprinted(s.FrozenIndexPath, DefaultMaxIndexBytes)
	if err != nil || frozenNow.SHA256 != s.FrozenIndexSHA {
		return ErrIndexMutated
	}
	headOID, unborn, err := resolveHeadState(ctx, runner, s.GitBin, s.RepoRoot, s.GitDir, cleanGitBaseEnv())
	if err != nil {
		return ErrIndexMutated
	}
	if unborn != s.Unborn || headOID != s.HeadOID {
		return ErrIndexMutated
	}
	return nil
}

// MaterializeIndexBlobs safely exports normal NEW-side blobs by full hex OID into a private 0700 dir
// using Go 1.25 os.OpenRoot, enforcing limits before writing any file.
func (s *IndexSnapshot) MaterializeIndexBlobs(ctx context.Context, runner executil.Runner, limits ExportLimits) (*MaterializedResult, error) {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	limits = limits.withDefaults()
	exportDir, err := os.MkdirTemp("", "xzhi-blobs-*")
	if err != nil {
		return nil, errors.New("create_export_dir_failed")
	}
	if err := os.Chmod(exportDir, 0o700); err != nil {
		_ = os.RemoveAll(exportDir)
		return nil, errors.New("chmod_export_dir_failed")
	}
	out := &MaterializedResult{Dir: exportDir}
	if s.HasUnmerged {
		out.Cleanup()
		return nil, ErrUnmergedEntries
	}

	type candidate struct {
		entry   DiffEntry
		relPath string
		oid     string
	}
	var cands []candidate
	seenLower := make(map[string]string)

	for _, e := range s.Entries {
		if e.Status == "D" {
			continue
		}
		// IMPORTANT: check ONLY NewMode so symlink->regular (T) transitions ARE inspected!
		if e.IsNewSymlink() {
			out.Skipped = append(out.Skipped, SkippedBlob{RelPath: e.NewPath, Reason: "symlink_not_followed", Entry: e})
			continue
		}
		if e.IsNewSubmodule() {
			out.Skipped = append(out.Skipped, SkippedBlob{RelPath: e.NewPath, Reason: "submodule_not_exported", Entry: e})
			continue
		}
		if !e.IsNewNormalFile() {
			out.Skipped = append(out.Skipped, SkippedBlob{RelPath: e.NewPath, Reason: "non_regular_mode_" + e.NewMode, Entry: e})
			continue
		}
		if !utf8.ValidString(e.NewPath) {
			out.Skipped = append(out.Skipped, SkippedBlob{RelPath: "<non-utf8>", Reason: "non_utf8_path", Entry: e})
			continue
		}
		if err := ValidateGitRelPath(e.NewPath); err != nil {
			out.Cleanup()
			return nil, ErrInvalidGitPath
		}
		low := strings.ToLower(e.NewPath)
		if prev, dup := seenLower[low]; dup && prev != e.NewPath {
			out.Cleanup()
			return nil, ErrInvalidGitPath
		}
		seenLower[low] = e.NewPath
		cands = append(cands, candidate{entry: e, relPath: e.NewPath, oid: e.NewOID})
	}

	if len(cands) == 0 {
		return out, nil
	}
	if len(cands) > limits.MaxFiles {
		out.Cleanup()
		return nil, ErrLimitExceeded
	}

	env := gitEnvForSnapshot(s.GitDir, s.RepoRoot, s.FrozenIndexPath)
	var oidInput strings.Builder
	for _, c := range cands {
		oidInput.WriteString(c.oid)
		oidInput.WriteByte('\n')
	}
	checkRes, err := runner.Run(ctx, executil.Spec{
		Path:           s.GitBin,
		Args:           []string{"cat-file", "--batch-check"},
		Dir:            s.RepoRoot,
		Env:            env,
		Stdin:          strings.NewReader(oidInput.String()),
		Timeout:        DefaultGitTimeout,
		MaxStdoutBytes: 2 << 20,
	})
	if err != nil || checkRes.ExitCode != 0 || checkRes.StdoutTruncated {
		out.Cleanup()
		return nil, errors.New("git_cat_file_batch_check_failed")
	}
	if len(checkRes.Stdout) == 0 || checkRes.Stdout[len(checkRes.Stdout)-1] != '\n' {
		out.Cleanup()
		return nil, errors.New("git_cat_file_batch_check_truncated")
	}

	lines := strings.Split(string(checkRes.Stdout[:len(checkRes.Stdout)-1]), "\n")
	if len(lines) != len(cands) {
		out.Cleanup()
		return nil, errors.New("git_cat_file_batch_check_count_mismatch")
	}
	var approved []candidate
	var sizes []int64
	var totalBytes int64
	for i, line := range lines {
		parts := strings.Split(line, " ")
		// Exact 3 columns: <oid> <type> <size> and matching requested OID.
		if len(parts) != 3 || parts[0] != cands[i].oid || parts[1] != "blob" {
			out.Cleanup()
			return nil, errors.New("git_cat_file_object_mismatch")
		}
		sz, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || sz < 0 {
			out.Cleanup()
			return nil, errors.New("git_cat_file_invalid_size")
		}
		if sz > limits.MaxBlobBytes {
			out.Skipped = append(out.Skipped, SkippedBlob{RelPath: cands[i].relPath, Reason: "exceeds_max_blob_bytes", Entry: cands[i].entry})
			continue
		}
		if totalBytes+sz > limits.MaxTotalBytes {
			out.Cleanup()
			return nil, ErrLimitExceeded
		}
		totalBytes += sz
		approved = append(approved, cands[i])
		sizes = append(sizes, sz)
	}
	if len(approved) == 0 {
		return out, nil
	}

	var batchInput strings.Builder
	for _, c := range approved {
		batchInput.WriteString(c.oid)
		batchInput.WriteByte('\n')
	}
	batchRes, err := runner.Run(ctx, executil.Spec{
		Path:           s.GitBin,
		Args:           []string{"cat-file", "--batch"},
		Dir:            s.RepoRoot,
		Env:            env,
		Stdin:          strings.NewReader(batchInput.String()),
		Timeout:        DefaultGitTimeout,
		MaxStdoutBytes: int(limits.MaxTotalBytes + int64(len(approved)*128) + 1024),
	})
	if err != nil || batchRes.ExitCode != 0 || batchRes.StdoutTruncated {
		out.Cleanup()
		return nil, errors.New("git_cat_file_batch_failed")
	}

	root, err := os.OpenRoot(exportDir)
	if err != nil {
		out.Cleanup()
		return nil, errors.New("open_export_dir_failed")
	}
	defer root.Close()

	br := bufio.NewReader(bytes.NewReader(batchRes.Stdout))
	for i, c := range approved {
		hdr, err := br.ReadString('\n')
		if err != nil {
			out.Cleanup()
			return nil, errors.New("git_batch_header_truncated")
		}
		parts := strings.Split(strings.TrimSuffix(hdr, "\n"), " ")
		if len(parts) != 3 || parts[0] != c.oid || parts[1] != "blob" {
			out.Cleanup()
			return nil, errors.New("git_batch_header_mismatch")
		}
		sz, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || sz != sizes[i] {
			out.Cleanup()
			return nil, errors.New("git_batch_size_mismatch")
		}
		data := make([]byte, sz)
		if _, err := io.ReadFull(br, data); err != nil {
			out.Cleanup()
			return nil, errors.New("git_batch_body_truncated")
		}
		trail, err := br.ReadByte()
		if err != nil || trail != '\n' {
			out.Cleanup()
			return nil, errors.New("git_batch_missing_lf")
		}

		if err := mkdirParentsInRoot(root, c.relPath); err != nil {
			out.Cleanup()
			return nil, errors.New("mkdir_exported_blob_failed")
		}
		f, err := safeio.RootOpenExclusiveCreate(root, c.relPath, 0o600)
		if err != nil {
			out.Cleanup()
			return nil, errors.New("create_exported_blob_failed")
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			out.Cleanup()
			return nil, errors.New("write_exported_blob_failed")
		}
		if err := f.Close(); err != nil {
			out.Cleanup()
			return nil, errors.New("close_exported_blob_failed")
		}
		out.Files = append(out.Files, MaterializedFile{
			RelPath: c.relPath,
			OID:     c.oid,
			Size:    sz,
			Mode:    c.entry.NewMode,
			Entry:   c.entry,
		})
	}
	// Confirm exact EOF (no unexpected trailing bytes in batch stream).
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		out.Cleanup()
		return nil, errors.New("git_batch_trailing_bytes")
	}
	return out, nil
}

// ParseRawDiffZ strictly parses binary output of `git diff --cached --raw -z --no-abbrev`.
func ParseRawDiffZ(data []byte, oidLen int) ([]DiffEntry, bool, error) {
	if len(data) == 0 {
		return nil, false, nil
	}
	if data[len(data)-1] != 0 {
		return nil, false, errors.New("raw_diff_missing_trailing_nul")
	}
	tokens := bytes.Split(data[:len(data)-1], []byte{0})
	var entries []DiffEntry
	hasUnmerged := false
	for i := 0; i < len(tokens); {
		hdr := string(tokens[i])
		if !strings.HasPrefix(hdr, ":") {
			return nil, false, errors.New("raw_diff_malformed_header")
		}
		fields := strings.Split(hdr[1:], " ")
		if len(fields) != 5 {
			return nil, false, errors.New("raw_diff_malformed_fields")
		}
		oldMode, newMode, oldOID, newOID, rawStatus := fields[0], fields[1], fields[2], fields[3], fields[4]
		if !isValidGitMode(oldMode) || !isValidGitMode(newMode) {
			return nil, false, errors.New("raw_diff_invalid_mode")
		}
		if !isHexLen(oldOID, oidLen) || !isHexLen(newOID, oidLen) {
			return nil, false, errors.New("raw_diff_invalid_oid")
		}
		if len(rawStatus) == 0 {
			return nil, false, errors.New("raw_diff_empty_status")
		}
		letter := rawStatus[:1]
		score := 0
		if letter == "R" || letter == "C" {
			if len(rawStatus) != 4 || !isASCIIDigit(rawStatus[1]) || !isASCIIDigit(rawStatus[2]) || !isASCIIDigit(rawStatus[3]) {
				return nil, false, errors.New("raw_diff_invalid_rc_score")
			}
			v, err := strconv.Atoi(rawStatus[1:])
			if err != nil || v < 0 || v > 100 {
				return nil, false, errors.New("raw_diff_invalid_rc_score")
			}
			score = v
		} else if len(rawStatus) != 1 {
			return nil, false, errors.New("raw_diff_unexpected_status_suffix")
		}

		i++
		switch letter {
		case "R", "C":
			if i+1 >= len(tokens) {
				return nil, false, errors.New("raw_diff_truncated_dual_path")
			}
			oldP := string(tokens[i])
			newP := string(tokens[i+1])
			if oldP == "" || newP == "" {
				return nil, false, errors.New("raw_diff_empty_path")
			}
			i += 2
			entries = append(entries, DiffEntry{
				OldMode: oldMode, NewMode: newMode, OldOID: oldOID, NewOID: newOID,
				Status: letter, Score: score, OldPath: oldP, NewPath: newP,
			})
		case "A":
			if i >= len(tokens) || len(tokens[i]) == 0 {
				return nil, false, errors.New("raw_diff_invalid_path_a")
			}
			p := string(tokens[i])
			i++
			entries = append(entries, DiffEntry{
				OldMode: oldMode, NewMode: newMode, OldOID: oldOID, NewOID: newOID,
				Status: letter, NewPath: p,
			})
		case "D":
			if i >= len(tokens) || len(tokens[i]) == 0 {
				return nil, false, errors.New("raw_diff_invalid_path_d")
			}
			p := string(tokens[i])
			i++
			entries = append(entries, DiffEntry{
				OldMode: oldMode, NewMode: newMode, OldOID: oldOID, NewOID: newOID,
				Status: letter, OldPath: p,
			})
		case "M", "T", "U":
			if i >= len(tokens) || len(tokens[i]) == 0 {
				return nil, false, errors.New("raw_diff_invalid_path_mtu")
			}
			p := string(tokens[i])
			i++
			if letter == "U" {
				hasUnmerged = true
			}
			entries = append(entries, DiffEntry{
				OldMode: oldMode, NewMode: newMode, OldOID: oldOID, NewOID: newOID,
				Status: letter, OldPath: p, NewPath: p,
			})
		default:
			return nil, false, errors.New("raw_diff_unsupported_status")
		}
	}
	return entries, hasUnmerged, nil
}

func isValidGitMode(m string) bool {
	switch m {
	case "000000", "100644", "100755", "120000", "160000", "040000":
		return true
	default:
		return false
	}
}

// ValidateGitRelPath ensures a raw Git path cannot escape an export directory.
func ValidateGitRelPath(p string) error {
	if p == "" {
		return errors.New("empty_path")
	}
	if strings.HasPrefix(p, "/") {
		return errors.New("absolute_path")
	}
	if strings.ContainsRune(p, 0) {
		return errors.New("nul_byte")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("unsafe_segment")
		}
	}
	return nil
}

func checkUnsupportedIndexModes(ctx context.Context, runner executil.Runner, gitBin, repoRoot, gitDir string, env []string) error {
	matches, _ := filepath.Glob(filepath.Join(gitDir, "sharedindex.*"))
	if len(matches) > 0 {
		return fmt.Errorf("%w: sharedindex", ErrUnsupportedIndex)
	}
	for _, key := range []string{"core.splitIndex", "core.sparseCheckout"} {
		// Query effective config (covers worktree-specific config too, not just --local).
		res, err := runner.Run(ctx, executil.Spec{
			Path:    gitBin,
			Args:    []string{"config", "--bool", key},
			Dir:     repoRoot,
			Env:     env,
			Timeout: DefaultGitTimeout,
		})
		if err != nil {
			return fmt.Errorf("%w: config_probe_failed", ErrUnsupportedIndex)
		}
		if res.ExitCode == 1 {
			continue // key unset
		}
		if res.ExitCode != 0 {
			return fmt.Errorf("%w: config_probe_error", ErrUnsupportedIndex)
		}
		if strings.TrimSpace(string(res.Stdout)) == "true" {
			return fmt.Errorf("%w: %s", ErrUnsupportedIndex, key)
		}
	}
	return nil
}

func resolveHeadState(ctx context.Context, runner executil.Runner, gitBin, repoRoot, gitDir string, env []string) (headOID string, unborn bool, err error) {
	symRes, runErr := runner.Run(ctx, executil.Spec{
		Path:    gitBin,
		Args:    []string{"symbolic-ref", "--quiet", "HEAD"},
		Dir:     repoRoot,
		Env:     env,
		Timeout: DefaultGitTimeout,
	})
	if runErr != nil {
		return "", false, errors.New("head_symbolic_ref_failed")
	}
	if symRes.ExitCode == 0 {
		ref := stripTrailingNewline(string(symRes.Stdout))
		showRes, sErr := runner.Run(ctx, executil.Spec{
			Path:    gitBin,
			Args:    []string{"show-ref", "--verify", "--quiet", ref},
			Dir:     repoRoot,
			Env:     env,
			Timeout: DefaultGitTimeout,
		})
		if sErr != nil {
			return "", false, errors.New("head_show_ref_failed")
		}
		if showRes.ExitCode == 1 {
			if _, statErr := os.Stat(filepath.Join(gitDir, "HEAD")); statErr != nil {
				return "", false, errors.New("head_file_unreadable")
			}
			return "", true, nil
		}
		if showRes.ExitCode != 0 {
			return "", false, errors.New("head_ref_corrupt")
		}
	} else if symRes.ExitCode != 1 {
		return "", false, errors.New("head_corrupt")
	}

	oidRes, oErr := runner.Run(ctx, executil.Spec{
		Path:    gitBin,
		Args:    []string{"rev-parse", "--verify", "HEAD^{commit}"},
		Dir:     repoRoot,
		Env:     env,
		Timeout: DefaultGitTimeout,
	})
	if oErr != nil || oidRes.ExitCode != 0 {
		return "", false, errors.New("head_commit_missing_or_invalid")
	}
	return stripTrailingNewline(string(oidRes.Stdout)), false, nil
}

func readFileFingerprinted(path string, maxBytes int64) ([]byte, fileFingerprint, error) {
	f, err := safeio.OpenReadNonBlock(path)
	if err != nil {
		return nil, fileFingerprint{}, errors.New("index_open_failed")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, fileFingerprint{}, errors.New("index_not_regular_file")
	}
	if fi.Size() > maxBytes {
		return nil, fileFingerprint{}, ErrLimitExceeded
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fileFingerprint{}, errors.New("index_read_failed")
	}
	if int64(len(data)) > maxBytes {
		return nil, fileFingerprint{}, ErrLimitExceeded
	}
	id, err := fileIdentityFromFile(f, fi)
	if err != nil {
		return nil, fileFingerprint{}, errors.New("index_identity_failed")
	}
	return data, fileFingerprint{
		SHA256:    sha256Hex(data),
		Size:      fi.Size(),
		ModTimeNS: fi.ModTime().UnixNano(),
		ID:        id,
	}, nil
}

func mkdirParentsInRoot(root *os.Root, relPath string) error {
	dir := path.Dir(relPath)
	if dir == "." || dir == "" {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, p := range parts {
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

func cleanGitBaseEnv() []string {
	env := []string{
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	if t := os.Getenv("TMPDIR"); t != "" {
		env = append(env, "TMPDIR="+t)
	}
	return safeio.AppendEnvUnique(env, safeio.WindowsSystemEnv()...)
}

func gitEnvForSnapshot(gitDir, workTree, indexFile string) []string {
	env := cleanGitBaseEnv()
	env = append(env,
		"GIT_DIR="+gitDir,
		"GIT_WORK_TREE="+workTree,
		"GIT_INDEX_FILE="+indexFile,
	)
	return env
}

func oidLenForFormat(format string) int {
	if format == "sha256" {
		return 64
	}
	return 40
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// stripTrailingNewline removes a single protocol LF on Unix (preserving trailing CR
// as a valid Unix path byte) or a single CRLF/LF on Windows.
func stripTrailingNewline(s string) string {
	return safeio.StripSingleCRLF(s)
}
