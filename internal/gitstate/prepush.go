package gitstate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"xiezhi/internal/executil"
)

const (
	MaxPrePushBytes = 256 << 10 // 256 KiB
	MaxPrePushRefs  = 200
	MaxPrePushLines = 400
)

// RefUpdate represents a single parsed pre-push stdin line.
type RefUpdate struct {
	LocalRef  string
	LocalOID  string
	RemoteRef string
	RemoteOID string
	IsNewRef  bool
	IsDelete  bool
}

// ResolvedRefUpdate enriches a RefUpdate with repository inspection state.
type ResolvedRefUpdate struct {
	Update          RefUpdate
	MatchesHEAD     bool
	DirtyWorktree   bool
	ObjectExists    bool
	ObjectType      string
	RemoteExists    bool
	IsFastForward   *bool
	ShallowRepo     bool
	UncoveredReason string
	ErrorReason     string
}

// RefInspection holds isolated normal-file exports for the full target tree
// plus separate policy entries (remote..local diff for existing refs, tree entries for new refs).
type RefInspection struct {
	LocalOID       string
	Dir            string
	PolicyEntries  []DiffEntry // Used for A/M/D/R/C/T/U protected-path action policy
	ContentEntries []DiffEntry // Full target tree entries (used for content scanning so untouched bad files are caught!)
	DiffMode       bool        // True when PolicyEntries came from remote_oid..local_oid diff
	Files          []MaterializedFile
	Skipped        []SkippedBlob
}

func (ri *RefInspection) Cleanup() {
	if ri != nil && ri.Dir != "" {
		_ = os.RemoveAll(ri.Dir)
		ri.Dir = ""
	}
}

// ReadFile safely reads an exported file from the ref inspection root with expected-size check.
func (ri *RefInspection) ReadFile(relPath string, maxBytes int64, expectedSize int64) ([]byte, error) {
	mr := &MaterializedResult{Dir: ri.Dir}
	return mr.ReadFile(relPath, maxBytes, expectedSize)
}

// ParsePrePushStdin strictly parses Git pre-push hook stdin tuples.
func ParsePrePushStdin(r io.Reader, objectFormat string) ([]RefUpdate, error) {
	if objectFormat != "sha1" && objectFormat != "sha256" {
		return nil, errors.New("unsupported_object_format")
	}
	oidLen := oidLenForFormat(objectFormat)
	zeroOID := strings.Repeat("0", oidLen)

	lr := io.LimitReader(r, MaxPrePushBytes+1)
	raw, err := io.ReadAll(lr)
	if err != nil {
		return nil, errors.New("pre_push_read_failed")
	}
	if len(raw) > MaxPrePushBytes {
		return nil, ErrLimitExceeded
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("pre_push_invalid_utf8")
	}

	var updates []RefUpdate
	physicalLines := 0
	// Scan ALL physical lines (including blank / unterminated trailing whitespace lines) BEFORE skipping empties!
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 4096), 8192)
	for sc.Scan() {
		physicalLines++
		if physicalLines > MaxPrePushLines {
			return nil, ErrLimitExceeded
		}
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			continue
		}
		if len(updates) >= MaxPrePushRefs {
			return nil, ErrLimitExceeded
		}
		parts := strings.Split(line, " ")
		if len(parts) != 4 {
			return nil, errors.New("malformed_pre_push_line")
		}
		localRef, localOID, remoteRef, remoteOID := parts[0], parts[1], parts[2], parts[3]
		if localRef == "" || remoteRef == "" {
			return nil, errors.New("empty_ref_name")
		}
		if hasControlChars(localRef) || hasControlChars(remoteRef) {
			return nil, errors.New("control_char_in_ref")
		}
		if !isHexLen(localOID, oidLen) || !isHexLen(remoteOID, oidLen) {
			return nil, errors.New("invalid_oid_length")
		}
		isDel := localOID == zeroOID
		isNew := remoteOID == zeroOID
		if isDel && isNew {
			return nil, errors.New("double_zero_oid")
		}
		// Enforce bidirectional consistency between (delete) marker and zero local OID.
		if isDel && localRef != "(delete)" {
			return nil, errors.New("delete_oid_requires_delete_marker")
		}
		if localRef == "(delete)" && !isDel {
			return nil, errors.New("delete_marker_requires_zero_oid")
		}
		updates = append(updates, RefUpdate{
			LocalRef:  localRef,
			LocalOID:  localOID,
			RemoteRef: remoteRef,
			RemoteOID: remoteOID,
			IsNewRef:  isNew,
			IsDelete:  isDel,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("scan_pre_push_stdin_failed")
	}
	return updates, nil
}

// ResolvePrePush inspects each ref update against repoRoot without modifying HEAD or working tree.
func ResolvePrePush(ctx context.Context, runner executil.Runner, gitBin, repoRoot string, updates []RefUpdate) ([]ResolvedRefUpdate, error) {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	env := cleanGitBaseEnv()

	// Detect shallow repository explicitly (history/base checks are incomplete on shallow clones).
	shallow := false
	shRes, shErr := runner.Run(ctx, executil.Spec{
		Path: gitBin, Args: []string{"rev-parse", "--is-shallow-repository"},
		Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
	})
	if shErr != nil || shRes.ExitCode != 0 {
		return nil, errors.New("shallow_probe_failed")
	}
	if stripTrailingNewline(string(shRes.Stdout)) == "true" {
		shallow = true
	}

	// Distinguish valid HEAD commit vs unborn vs genuine error.
	headOID, unborn, hErr := resolveHeadState(ctx, runner, gitBin, repoRoot, "", env)
	if hErr != nil {
		// Try resolving git-dir before failing.
		if gdRes, gdErr := runner.Run(ctx, executil.Spec{
			Path: gitBin, Args: []string{"rev-parse", "--absolute-git-dir"},
			Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
		}); gdErr == nil && gdRes.ExitCode == 0 {
			headOID, unborn, hErr = resolveHeadState(ctx, runner, gitBin, repoRoot, stripTrailingNewline(string(gdRes.Stdout)), env)
		}
		if hErr != nil {
			return nil, errors.New("resolve_head_failed")
		}
	}

	dirty := false
	statusRes, sErr := runner.Run(ctx, executil.Spec{
		Path: gitBin, Args: []string{"status", "--porcelain=v1", "-z", "-uall"},
		Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout, MaxStdoutBytes: 2 << 20,
	})
	if sErr != nil || statusRes.ExitCode != 0 || statusRes.StdoutTruncated {
		return nil, errors.New("git_status_failed")
	}
	if len(statusRes.Stdout) > 0 {
		dirty = true
	}

	out := make([]ResolvedRefUpdate, 0, len(updates))
	for _, u := range updates {
		ru := ResolvedRefUpdate{
			Update:        u,
			MatchesHEAD:   !u.IsDelete && !unborn && headOID != "" && u.LocalOID == headOID,
			DirtyWorktree: dirty,
			ShallowRepo:   shallow,
		}
		if u.IsDelete {
			out = append(out, ru)
			continue
		}
		if shallow {
			ru.UncoveredReason = "shallow_repository"
		}
		typeRes, tErr := runner.Run(ctx, executil.Spec{
			Path: gitBin, Args: []string{"cat-file", "-t", u.LocalOID},
			Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
		})
		if tErr != nil || typeRes.ExitCode != 0 {
			ru.UncoveredReason = "local_oid_missing"
			out = append(out, ru)
			continue
		}
		ru.ObjectExists = true
		ru.ObjectType = stripTrailingNewline(string(typeRes.Stdout))
		if !u.IsNewRef {
			rTypeRes, rErr := runner.Run(ctx, executil.Spec{
				Path: gitBin, Args: []string{"cat-file", "-t", u.RemoteOID},
				Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
			})
			if rErr == nil && rTypeRes.ExitCode == 0 {
				ru.RemoteExists = true
				ancRes, aErr := runner.Run(ctx, executil.Spec{
					Path: gitBin, Args: []string{"merge-base", "--is-ancestor", u.RemoteOID, u.LocalOID},
					Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
				})
				if aErr != nil {
					ru.ErrorReason = "merge_base_failed"
				} else if ancRes.ExitCode == 0 || ancRes.ExitCode == 1 {
					ff := ancRes.ExitCode == 0
					ru.IsFastForward = &ff
				} else {
					ru.ErrorReason = "merge_base_failed"
				}
			} else if ru.UncoveredReason == "" {
				ru.UncoveredReason = "remote_oid_missing"
			}
		}
		out = append(out, ru)
	}
	return out, nil
}

// InspectRefOID exports regular blobs from the target local_oid tree (or remote..local diff
// for existing refs) into an isolated temp directory while preserving ALL entries (including
// symlinks/gitlinks/deletes/renames/type-changes) so protected-path rules never drop entries!
func InspectRefOID(ctx context.Context, runner executil.Runner, gitBin, repoRoot string, upd ResolvedRefUpdate, limits ExportLimits) (*RefInspection, error) {
	if runner == nil {
		runner = executil.SystemRunner{}
	}
	if upd.Update.IsDelete {
		return &RefInspection{LocalOID: upd.Update.LocalOID}, nil
	}
	if !upd.ObjectExists {
		return nil, errors.New("local_oid_missing")
	}
	limits = limits.withDefaults()
	env := cleanGitBaseEnv()

	gitDirRes, err := runner.Run(ctx, executil.Spec{
		Path: gitBin, Args: []string{"rev-parse", "--absolute-git-dir"},
		Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
	})
	if err != nil || gitDirRes.ExitCode != 0 {
		return nil, fmt.Errorf("resolve_git_dir_failed")
	}
	gitDir := stripTrailingNewline(string(gitDirRes.Stdout))

	// Always list the FULL target tree for content scanning (never let an untouched bad file slip past a diff!).
	contentEntries, err := listTreeEntries(ctx, runner, gitBin, repoRoot, env, upd.Update.LocalOID)
	if err != nil {
		return nil, err
	}

	policyEntries := contentEntries
	diffMode := false
	if !upd.Update.IsNewRef && upd.RemoteExists {
		fmtRes, fErr := runner.Run(ctx, executil.Spec{
			Path: gitBin, Args: []string{"rev-parse", "--show-object-format=storage"},
			Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout,
		})
		if fErr != nil || fmtRes.ExitCode != 0 {
			return nil, errors.New("resolve_object_format_failed")
		}
		objFmt := stripTrailingNewline(string(fmtRes.Stdout))
		diffRes, dErr := runner.Run(ctx, executil.Spec{
			Path: gitBin,
			Args: []string{
				"diff", "--raw", "-z", "--no-abbrev",
				"--find-renames", "--find-copies",
				"--no-ext-diff", "--no-textconv",
				upd.Update.RemoteOID, upd.Update.LocalOID, "--",
			},
			Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout, MaxStdoutBytes: 8 << 20,
		})
		if dErr != nil || diffRes.ExitCode != 0 {
			return nil, errors.New("git_diff_ref_range_failed")
		}
		if diffRes.StdoutTruncated {
			return nil, ErrLimitExceeded
		}
		parsed, hasU, pErr := ParseRawDiffZ(diffRes.Stdout, oidLenForFormat(objFmt))
		if pErr != nil {
			return nil, pErr
		}
		if hasU {
			return nil, ErrUnmergedEntries
		}
		policyEntries = parsed
		diffMode = true
	}

	snap := &IndexSnapshot{
		GitBin:   gitBin,
		RepoRoot: repoRoot,
		GitDir:   gitDir,
		Entries:  contentEntries,
	}
	mat, err := snap.MaterializeIndexBlobs(ctx, runner, limits)
	if err != nil {
		return nil, err
	}
	return &RefInspection{
		LocalOID:       upd.Update.LocalOID,
		Dir:            mat.Dir,
		PolicyEntries:  policyEntries,
		ContentEntries: contentEntries,
		DiffMode:       diffMode,
		Files:          mat.Files,
		Skipped:        mat.Skipped,
	}, nil
}

func listTreeEntries(ctx context.Context, runner executil.Runner, gitBin, repoRoot string, env []string, oid string) ([]DiffEntry, error) {
	treeRes, err := runner.Run(ctx, executil.Spec{
		Path: gitBin, Args: []string{"ls-tree", "-r", "-z", "--full-tree", oid},
		Dir: repoRoot, Env: env, Timeout: DefaultGitTimeout, MaxStdoutBytes: 8 << 20,
	})
	if err != nil || treeRes.ExitCode != 0 {
		return nil, errors.New("git_ls_tree_failed")
	}
	if treeRes.StdoutTruncated {
		return nil, ErrLimitExceeded
	}
	if len(treeRes.Stdout) > 0 && treeRes.Stdout[len(treeRes.Stdout)-1] != 0 {
		return nil, errors.New("git_ls_tree_missing_trailing_nul")
	}
	var entries []DiffEntry
	if len(treeRes.Stdout) > 0 {
		tokens := bytes.Split(treeRes.Stdout[:len(treeRes.Stdout)-1], []byte{0})
		for _, tok := range tokens {
			line := string(tok)
			tabIdx := strings.IndexByte(line, '\t')
			if tabIdx < 0 {
				return nil, errors.New("malformed_ls_tree_entry")
			}
			meta := strings.Split(line[:tabIdx], " ")
			if len(meta) != 3 || !isValidGitMode(meta[0]) {
				return nil, errors.New("malformed_ls_tree_meta")
			}
			path := line[tabIdx+1:]
			if path == "" {
				return nil, errors.New("empty_ls_tree_path")
			}
			entries = append(entries, DiffEntry{
				NewMode: meta[0],
				NewOID:  meta[2],
				Status:  "A",
				NewPath: path,
			})
		}
	}
	return entries, nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
