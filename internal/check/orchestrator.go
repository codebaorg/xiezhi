package check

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
	"sort"
	"strings"
	"time"

	"xiezhi/internal/config"
	"xiezhi/internal/executil"
	"xiezhi/internal/fastcheck"
	"xiezhi/internal/gitleaks"
	"xiezhi/internal/gitstate"
	"xiezhi/internal/hooks"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

const (
	MaxHookUniqueFiles  = 32
	MaxHookTotalBytes   = 4 << 20 // 4 MiB
	MaxStopChangedFiles = 32
)

// Options holds validated CLI flags for `xzhi check`.
type Options struct {
	Stage                  string
	Client                 string // claude | codex (for post-tool / stop)
	RepoPath               string
	CallerCWD              string
	ConfigPath             string
	PlanPath               string
	ResultsOutPath         string
	MsgFile                string
	IndexFile              string
	GitleaksBin            string
	GitleaksSHA256         string
	GitleaksConfig         string
	GitleaksIgnore         string
	LedgerDir              string
	AllowContinue          bool
	AllowContinueSet       bool // True when caller explicitly passed --allow-continue=true/false
	MaxContinueRetries     int
	ManifestPath           string
	RulesPackDir           string
	RulesVersion           string
	RulesSHA256            string
	XzhiVersion            string
	JRE21Home              string
	PMDBin                 string
	PMDRuleset             string
	SpotlessJar            string
	FormatterXML           string
	ArchUnitJar            string
	ArchUnitConfig         string
	ArchUnitBaseline       string
	ArchUnitBindings       string
	ArchUnitBindingsSHA256 string
	BuildBin               string
	BuildJDK               string
	MavenRepoLocal         string
	CompileOK              bool
	CompileOKSet           bool
	Runner                 executil.Runner
	Stdin                  io.Reader
}

// Outcome represents the structured output and exit code of any check stage.
type Outcome struct {
	ExitCode int
	JSON     []byte
}

// Run dispatches to the requested check stage while strictly honoring exit-code contracts.
func Run(ctx context.Context, opts Options) Outcome {
	if opts.Runner == nil {
		opts.Runner = executil.SystemRunner{}
	}
	if opts.CallerCWD == "" {
		opts.CallerCWD, _ = os.Getwd()
	}
	if opts.RepoPath == "" {
		opts.RepoPath = opts.CallerCWD
	}

	switch opts.Stage {
	case "post-tool":
		return runPostTool(ctx, opts)
	case "stop":
		return runStop(ctx, opts)
	case "pre-commit":
		return runPreCommit(ctx, opts)
	case "commit-msg":
		return runCommitMsg(opts)
	case "pre-push":
		return runPrePush(ctx, opts)
	case "ci":
		return runCI(ctx, opts)
	default:
		return statusOutcome(verdict.StatusError, "", "invalid_stage", nil)
	}
}

func loadConfig(opts Options) (config.Config, error) {
	return loadConfigForRoot(opts, opts.RepoPath)
}

func loadConfigForRoot(opts Options, repoRoot string) (config.Config, error) {
	if opts.ConfigPath != "" {
		return config.LoadConfigFile(opts.ConfigPath)
	}
	return config.LoadDefaultConfig(repoRoot)
}

func resolveGitRepoRoot(ctx context.Context, runner executil.Runner, gitBin, startDir string) (string, bool) {
	res, err := runner.Run(ctx, executil.Spec{
		Path: gitBin, Args: []string{"rev-parse", "--show-toplevel"},
		Dir: startDir, Env: minimalEnv(), Timeout: 5 * time.Second,
	})
	if err != nil || res.ExitCode != 0 {
		return "", false
	}
	return safeio.StripSingleCRLF(string(res.Stdout)), true
}

func runPostTool(ctx context.Context, opts Options) Outcome {
	cfg, err := loadConfig(opts)
	if err != nil {
		return Outcome{
			ExitCode: 0,
			JSON:     hooks.EncodePostToolUse([]string{"[ERROR] config_load_failed"}, 10),
		}
	}
	ev, err := hooks.ParseEvent(opts.Stdin, opts.Client, "post-tool", opts.RepoPath)
	if err != nil {
		return Outcome{
			ExitCode: 0,
			JSON:     hooks.EncodePostToolUse([]string{"[ERROR] hook_input_invalid"}, cfg.AgentHooks.MaxOutputLines),
		}
	}
	var lines []string
	if !ev.AttributionCertain && ev.UncertainReason != "" {
		lines = append(lines, "[UNCOVERED] attribution_uncertain:"+ev.UncertainReason)
	}

	type cachedBlob struct {
		data []byte
		size int64
		stat readStatus
	}
	cache := make(map[string]cachedBlob)
	var totalBytes int64
	var changes []fastcheck.FileChange

	for _, t := range ev.FileTargets {
		if ctx.Err() != nil {
			lines = append(lines, "[UNCOVERED] post_tool_budget_exceeded")
			break
		}
		if t.Escapes {
			lines = append(lines, "[VIOLATION] path_escapes_repo")
			continue
		}
		// Always append FileChange so protected-path rules run even if content is skipped/over-budget!
		ch := fastcheck.FileChange{Action: t.Action, OldPath: t.OldPath, NewPath: t.NewPath}
		if t.Action != "D" && t.NewPath != "" {
			cb, cached := cache[t.NewPath]
			if !cached {
				if len(cache) >= MaxHookUniqueFiles {
					lines = append(lines, "[UNCOVERED] post_tool_file_budget_exceeded")
					changes = append(changes, ch)
					continue
				}
				rem := MaxHookTotalBytes - totalBytes
				if rem <= 0 {
					lines = append(lines, "[UNCOVERED] post_tool_byte_budget_exhausted")
					changes = append(changes, ch)
					continue
				}
				data, sz, st := readRegularFileBounded(opts.RepoPath, t.NewPath, int64(fastcheck.MaxFileBytes), rem)
				cb = cachedBlob{data: data, size: sz, stat: st}
				cache[t.NewPath] = cb
				if st == readOK {
					totalBytes += int64(len(data))
				}
			}
			// Only set HasData=true when actual bytes were read! Never pass nil bytes as HasData=true.
			switch cb.stat {
			case readOK:
				ch.Content = cb.data
				ch.Size = cb.size
				ch.HasData = true
			case readFileTooLarge:
				lines = append(lines, "[UNCOVERED] post_tool_file_size_limit")
			case readBudgetExhausted:
				lines = append(lines, "[UNCOVERED] post_tool_byte_budget_exhausted")
			case readNotExist:
				lines = append(lines, "[UNCOVERED] target_file_missing")
			case readError:
				lines = append(lines, "[UNCOVERED] target_file_unreadable")
			}
		}
		changes = append(changes, ch)
	}
	if len(changes) > 0 && cfg.Rules.Fastcheck != "off" {
		rep := fastcheck.Check(changes, cfg)
		for _, f := range rep.Findings {
			lines = append(lines, fmt.Sprintf("[%s] %s %s:%d %s", f.Status, f.RuleID, f.FileRef, f.Line, f.Message))
		}
		for _, h := range rep.Hints {
			lines = append(lines, "[HINT] "+h)
		}
	}
	return Outcome{
		ExitCode: 0,
		JSON:     hooks.EncodePostToolUse(lines, cfg.AgentHooks.MaxOutputLines),
	}
}

func runStop(ctx context.Context, opts Options) Outcome {
	gitBin, gErr := exec.LookPath("git")
	configRepoRoot := opts.RepoPath
	preResolvedRoot := ""
	if opts.ConfigPath == "" && gErr == nil {
		if rr, ok := resolveGitRepoRoot(ctx, opts.Runner, gitBin, opts.RepoPath); ok {
			configRepoRoot = rr
			preResolvedRoot = rr
		}
	}
	cfg, err := loadConfigForRoot(opts, configRepoRoot)
	if err != nil {
		return Outcome{
			ExitCode: 0,
			JSON:     hooks.EncodeStopDefault([]string{"[ERROR] config_load_failed"}, 10),
		}
	}

	totalBudget := time.Duration(cfg.AgentHooks.TotalTimeoutSeconds) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, totalBudget)
	defer cancel()

	if gErr != nil {
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[UNCOVERED] git_not_found"}, cfg.AgentHooks.MaxOutputLines)}
	}

	// Resolve real repository top-level root FIRST (fixes running from repo/sub without --repo!).
	repoRoot := preResolvedRoot
	if repoRoot == "" {
		var ok bool
		repoRoot, ok = resolveGitRepoRoot(runCtx, opts.Runner, gitBin, opts.RepoPath)
		if !ok {
			return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[ERROR] git_status_failed"}, cfg.AgentHooks.MaxOutputLines)}
		}
	}

	ev, err := hooks.ParseEvent(opts.Stdin, opts.Client, "stop", repoRoot)
	if err != nil {
		return Outcome{
			ExitCode: 0,
			JSON:     hooks.EncodeStopDefault([]string{"[ERROR] hook_input_invalid"}, cfg.AgentHooks.MaxOutputLines),
		}
	}

	// Three-state override: explicit --allow-continue=false ALWAYS overrides config allow_continue=true!
	allowContinue := cfg.AgentHooks.AllowContinue
	if opts.AllowContinueSet {
		allowContinue = opts.AllowContinue
	}
	maxRetries := cfg.AgentHooks.StopMaxRetries
	if opts.AllowContinueSet && opts.AllowContinue && opts.MaxContinueRetries > 0 {
		maxRetries = opts.MaxContinueRetries
	}
	if !allowContinue {
		maxRetries = 0
	}

	// Capture ledger revision BEFORE running Git status and file checks so a stale clean Stop
	// can NEVER delete a newer dirty Stop's budget state (Round 6 P0 TOCTOU fix!).
	// If the initial NewLedger or Snapshot fails, NEVER fall through to re-acquire/charge (Round 7 P0-1!).
	var preCheckSnap hooks.ScopeSnapshot
	var stopLedger *hooks.Ledger
	var stopLedgerErr string
	var stopLedgerParts hooks.LedgerKeyParts
	if allowContinue && ev.AttributionCertain && strings.TrimSpace(ev.SessionID) != "" && strings.TrimSpace(ev.TurnID) != "" {
		stopLedgerParts = hooks.LedgerKeyParts{
			RepoRoot: repoRoot, Worktree: repoRoot,
			Client: ev.Client, SessionID: ev.SessionID, AgentID: ev.AgentID, LogicalTurn: ev.TurnID,
		}
		if l, lErr := hooks.NewLedger(opts.LedgerDir, repoRoot); lErr == nil {
			stopLedger = l
			preCheckSnap = l.Snapshot(runCtx, stopLedgerParts)
			if preCheckSnap.Status == hooks.SnapshotError {
				stopLedgerErr = preCheckSnap.ErrCode
			}
		} else {
			stopLedgerErr = lErr.Error()
		}
	}

	issues, contentFP, allFixableViolations, stopErrCode := evaluateStopWorktree(runCtx, opts, cfg, gitBin, repoRoot)
	if stopErrCode != "" {
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault(issues, cfg.AgentHooks.MaxOutputLines)}
	}

	if len(issues) == 0 {
		// Only clear ledger on clean Stop when attribution is confirmed, the revision captured
		// BEFORE checking still matches under the scope lock, AND an in-lock final cleanliness
		// recheck confirms the repo is still clean (fixes Round 6 P0 & Round 7 P0-2!).
		if allowContinue && ev.AttributionCertain {
			if stopLedgerErr != "" {
				return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[ERROR] ledger_snapshot_failed"}, cfg.AgentHooks.MaxOutputLines)}
			}
			if stopLedger != nil {
				switch preCheckSnap.Status {
				case hooks.SnapshotAbsent:
					// Nothing existed before check started; never touch a state created concurrently!
				case hooks.SnapshotPresent:
					recheck := func(c context.Context) bool {
						if c.Err() != nil {
							return false
						}
						rIssues, _, _, rErrCode := evaluateStopWorktree(c, opts, cfg, gitBin, repoRoot)
						return c.Err() == nil && rErrCode == "" && len(rIssues) == 0
					}
					if cErr := stopLedger.ClearIfRevisionMatchesAndVerify(runCtx, stopLedgerParts, ev.ParentTurnID, preCheckSnap.Revision, recheck); cErr != nil {
						if runCtx.Err() != nil {
							return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[ERROR] stop_timeout"}, cfg.AgentHooks.MaxOutputLines)}
						}
						if errors.Is(cErr, hooks.ErrStaleRevision) {
							return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[ERROR] ledger_stale_revision"}, cfg.AgentHooks.MaxOutputLines)}
						}
						if errors.Is(cErr, hooks.ErrDirtyRecheck) {
							return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[ERROR] ledger_dirty_recheck"}, cfg.AgentHooks.MaxOutputLines)}
						}
						return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault([]string{"[ERROR] ledger_clear_failed"}, cfg.AgentHooks.MaxOutputLines)}
					}
				}
			}
		}
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault(nil, cfg.AgentHooks.MaxOutputLines)}
	}

	if !allowContinue {
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopDefault(issues, cfg.AgentHooks.MaxOutputLines)}
	}

	// Never re-open or re-acquire after a failed initial NewLedger or Snapshot (Round 7 P0-1!).
	if stopLedgerErr != "" {
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopUnresolved(issues, cfg.AgentHooks.MaxOutputLines, stopLedgerErr)}
	}

	errSum := sha256.Sum256([]byte(strings.Join(issues, "\n")))
	errorFP := hex.EncodeToString(errSum[:12])

	ledger := stopLedger
	if ledger == nil {
		var lErr error
		ledger, lErr = hooks.NewLedger(opts.LedgerDir, repoRoot)
		if lErr != nil {
			return Outcome{ExitCode: 0, JSON: hooks.EncodeStopUnresolved(issues, cfg.AgentHooks.MaxOutputLines, lErr.Error())}
		}
	}
	retryable := ev.AttributionCertain && allFixableViolations && runCtx.Err() == nil
	dec := ledger.EvaluateAndRecordContext(runCtx, hooks.ContinueRequest{
		KeyParts: hooks.LedgerKeyParts{
			RepoRoot:    repoRoot,
			Worktree:    repoRoot,
			Client:      ev.Client,
			SessionID:   ev.SessionID,
			AgentID:     ev.AgentID,
			LogicalTurn: ev.TurnID,
		},
		ParentTurnID:   ev.ParentTurnID,
		EventID:        ev.ToolUseID,
		StopHookActive: ev.StopHookActive,
		ContentFP:      contentFP,
		ErrorFP:        errorFP,
		MaxRetries:     maxRetries,
		Retryable:      retryable,
		AttributionOK:  ev.AttributionCertain,
	})
	if runCtx.Err() != nil {
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopUnresolved(issues, cfg.AgentHooks.MaxOutputLines, "timeout_or_canceled")}
	}
	if !dec.Allow {
		return Outcome{ExitCode: 0, JSON: hooks.EncodeStopUnresolved(issues, cfg.AgentHooks.MaxOutputLines, dec.DenyReason)}
	}
	return Outcome{ExitCode: 0, JSON: hooks.EncodeStopBlock(issues, cfg.AgentHooks.MaxOutputLines)}
}

// evaluateStopWorktree performs the read-only Stop worktree evaluation shared by the outer
// Stop check and the in-lock final recheck (R8 P0-1): Git status, bounded file reads, and
// fastcheck. "Clean" means zero issues (not an empty `git status`), so a genuine repaired
// worktree with valid uncommitted files passes clean Stop.
// errCode is non-empty for infrastructure/timeout failures (git_status_failed / stop_timeout),
// which must always fail the in-lock recheck.
func evaluateStopWorktree(ctx context.Context, opts Options, cfg config.Config, gitBin, repoRoot string) (issues []string, contentFP string, allFixable bool, errCode string) {
	allFixable = true
	stepTimeout := effectiveStepTimeout(ctx, time.Duration(cfg.AgentHooks.StepTimeoutSeconds)*time.Second)
	statusRes, rErr := opts.Runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"status", "--porcelain=v1", "-z", "-uall"},
		Dir:            repoRoot,
		Env:            minimalEnv(),
		Timeout:        stepTimeout,
		MaxStdoutBytes: 2 << 20,
	})
	if rErr != nil || statusRes.TimedOut || statusRes.Canceled || statusRes.ExitCode != 0 || statusRes.StdoutTruncated {
		return []string{"[ERROR] git_status_failed"}, "", false, "git_status_failed"
	}

	entries := parsePorcelainEntriesZ(statusRes.Stdout)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].NewPath != entries[j].NewPath {
			return entries[i].NewPath < entries[j].NewPath
		}
		return entries[i].OldPath < entries[j].OldPath
	})

	fpHash := sha256.New()
	var totalBytes int64
	var changes []fastcheck.FileChange

	for _, e := range entries {
		if ctx.Err() != nil {
			issues = append(issues, "[ERROR] stop_timeout")
			return issues, "", false, "stop_timeout"
		}
		ch := fastcheck.FileChange{Action: e.Action, OldPath: e.OldPath, NewPath: e.NewPath}
		fpHash.Write([]byte(e.Action + "\x00" + e.OldPath + "\x00" + e.NewPath + "\x00"))
		if e.Action == "D" || e.Action == "U" {
			changes = append(changes, ch)
			fpHash.Write([]byte{'\n'})
			continue
		}
		if len(changes) >= MaxStopChangedFiles {
			issues = append(issues, "[UNCOVERED] stop_file_budget_exceeded")
			allFixable = false
			changes = append(changes, ch)
			continue
		}
		rem := MaxHookTotalBytes - totalBytes
		if rem <= 0 {
			issues = append(issues, "[UNCOVERED] stop_byte_budget_exhausted")
			allFixable = false
			changes = append(changes, ch)
			continue
		}
		data, sz, st := readRegularFileBounded(repoRoot, e.NewPath, int64(fastcheck.MaxFileBytes), rem)
		switch st {
		case readOK:
			totalBytes += int64(len(data))
			sum := sha256.Sum256(data)
			fpHash.Write(sum[:])
			ch.Content = data
			ch.Size = sz
			ch.HasData = true
		case readFileTooLarge:
			issues = append(issues, "[UNCOVERED] stop_file_size_limit")
			allFixable = false
		case readBudgetExhausted:
			issues = append(issues, "[UNCOVERED] stop_byte_budget_exhausted")
			allFixable = false
		case readNotExist:
			issues = append(issues, "[UNCOVERED] stop_target_missing")
			allFixable = false
		case readError:
			issues = append(issues, "[UNCOVERED] stop_target_unreadable")
			allFixable = false
		}
		changes = append(changes, ch)
		fpHash.Write([]byte{'\n'})
	}
	contentFP = hex.EncodeToString(fpHash.Sum(nil)[:16])

	if len(changes) > 0 && cfg.Rules.Fastcheck != "off" {
		rep := fastcheck.Check(changes, cfg)
		for _, f := range rep.Findings {
			// Surface ALL findings (including UNCOVERED under warn!) so Stop never silently reports clean {}.
			issues = append(issues, fmt.Sprintf("[%s] %s %s:%d %s", f.Status, f.RuleID, f.FileRef, f.Line, f.Message))
			if f.Status != verdict.StatusViolation {
				allFixable = false
			}
		}
	}

	if ctx.Err() != nil {
		issues = append(issues, "[ERROR] stop_timeout")
		return issues, contentFP, false, "stop_timeout"
	}
	return issues, contentFP, allFixable, ""
}

func runPreCommit(ctx context.Context, opts Options) Outcome {
	gitBin, gitErr := exec.LookPath("git")
	configRepoRoot := opts.RepoPath
	if opts.ConfigPath == "" && gitErr == nil {
		if rr, ok := resolveGitRepoRoot(ctx, opts.Runner, gitBin, opts.RepoPath); ok {
			configRepoRoot = rr
		}
	}
	cfg, err := loadConfigForRoot(opts, configRepoRoot)
	if err != nil {
		return statusOutcome(verdict.StatusError, "pre-commit", "config_error", nil)
	}
	if gitErr != nil {
		return statusOutcome(verdict.StatusUncovered, "pre-commit", "git_binary_not_found", nil)
	}
	snap, err := gitstate.CaptureIndexSnapshot(ctx, opts.Runner, gitBin, opts.CallerCWD, opts.RepoPath, opts.IndexFile)
	if err != nil {
		if errors.Is(err, gitstate.ErrUnsupportedIndex) {
			return statusOutcome(verdict.StatusUncovered, "pre-commit", err.Error(), nil)
		}
		return statusOutcome(verdict.StatusError, "pre-commit", err.Error(), nil)
	}
	defer snap.Cleanup()

	if snap.HasUnmerged {
		return statusOutcome(verdict.StatusViolation, "pre-commit", "index_contains_unmerged_entries", nil)
	}

	mat, err := snap.MaterializeIndexBlobs(ctx, opts.Runner, gitstate.ExportLimits{})
	if err != nil {
		if errors.Is(err, gitstate.ErrLimitExceeded) {
			return statusOutcome(verdict.StatusUncovered, "pre-commit", err.Error(), nil)
		}
		return statusOutcome(verdict.StatusError, "pre-commit", err.Error(), nil)
	}
	defer mat.Cleanup()

	overall := verdict.StatusPass
	var details []map[string]any

	if cfg.Rules.Fastcheck != "off" {
		matByPath := make(map[string]gitstate.MaterializedFile, len(mat.Files))
		for _, f := range mat.Files {
			matByPath[f.RelPath] = f
		}
		changes := make([]fastcheck.FileChange, 0, len(snap.Entries))
		for _, e := range snap.Entries {
			ch := fastcheck.FileChange{
				Action:  e.Status,
				OldPath: e.OldPath,
				NewPath: e.NewPath,
			}
			if e.Status != "D" && e.Status != "U" {
				if mf, ok := matByPath[e.NewPath]; ok {
					data, rErr := mat.ReadFile(mf.RelPath, fastcheck.MaxFileBytes, mf.Size)
					if rErr != nil {
						if errors.Is(rErr, gitstate.ErrLimitExceeded) {
							ch.Size = fastcheck.MaxFileBytes + 1
							ch.HasData = true
						} else {
							return statusOutcome(verdict.StatusError, "pre-commit", "read_exported_blob_failed", nil)
						}
					} else {
						ch.Content = data
						ch.HasData = true
						ch.Size = mf.Size
					}
				}
			}
			changes = append(changes, ch)
		}

		fc := fastcheck.Check(changes, cfg)
		for _, sk := range mat.Skipped {
			if sk.Reason == "exceeds_max_blob_bytes" || sk.Reason == "non_utf8_path" {
				if verdict.StatusUncovered.Severity() > fc.Status.Severity() {
					fc.Status = verdict.StatusUncovered
				}
			}
		}
		if cfg.Rules.Fastcheck == "block" && fc.Status.Severity() > overall.Severity() {
			overall = fc.Status
		}
		details = append(details, map[string]any{
			"check_id":       "fastcheck",
			"level":          cfg.Rules.Fastcheck,
			"status":         fc.Status,
			"executed_count": fc.ExecutedCount,
			"skipped_count":  fc.SkippedCount + int64(len(mat.Skipped)),
			"findings":       fc.Findings,
		})
	}

	gl := gitleaks.ScanStaged(ctx, opts.Runner, snap, gitleaks.Options{
		BinaryPath:           opts.GitleaksBin,
		ExpectedBinarySHA256: opts.GitleaksSHA256,
		ConfigPath:           opts.GitleaksConfig,
		IgnorePath:           opts.GitleaksIgnore,
		IgnoreGitleaksAllow:  true,
		TrustedPATH:          filepath.Dir(gitBin),
	})
	if gl.Status.Severity() > overall.Severity() {
		overall = gl.Status
	}
	details = append(details, map[string]any{
		"check_id":                        "gitleaks.staged",
		"level":                           "block",
		"status":                          gl.Status,
		"executed_count":                  gl.ExecutedCount,
		"candidate_count":                 gl.CandidateCount,
		"reason":                          gl.Reason,
		"unapproved_ignore_file_detected": gl.UnapprovedIgnoreFileDetected,
		"findings":                        gl.Findings,
	})

	if err := snap.VerifyUnchanged(ctx, opts.Runner); err != nil {
		if overall == verdict.StatusPass {
			overall = verdict.StatusUncovered
		}
		details = append(details, map[string]any{
			"check_id": "index.integrity",
			"status":   verdict.StatusUncovered,
			"reason":   err.Error(),
		})
	}

	return statusOutcome(overall, "pre-commit", "completed", details)
}

func runCommitMsg(opts Options) Outcome {
	targetRepo := opts.RepoPath
	if targetRepo == "" {
		targetRepo = opts.CallerCWD
	}
	gitBin, gErr := exec.LookPath("git")
	repoRoot := targetRepo
	if gErr == nil {
		if rr, ok := resolveGitRepoRoot(context.Background(), opts.Runner, gitBin, targetRepo); ok {
			repoRoot = rr
		}
	}
	cfg, err := loadConfigForRoot(opts, repoRoot)
	if err != nil {
		return statusOutcome(verdict.StatusError, "commit-msg", "config_error", nil)
	}
	if opts.MsgFile == "" {
		return statusOutcome(verdict.StatusError, "commit-msg", "msg_file_required", nil)
	}
	if cfg.Rules.CommitMsg == "off" {
		return statusOutcome(verdict.StatusPass, "commit-msg", "rule_off", nil)
	}

	gitDir := ""
	if gErr == nil {
		if res, rErr := opts.Runner.Run(context.Background(), executil.Spec{
			Path: gitBin, Args: []string{"rev-parse", "--absolute-git-dir"},
			Dir: repoRoot, Env: minimalEnv(), Timeout: 5 * time.Second,
		}); rErr == nil && res.ExitCode == 0 {
			gitDir = safeio.StripSingleCRLF(string(res.Stdout))
		}
	}

	err = gitstate.ValidateCommitMsgFile(opts.CallerCWD, repoRoot, gitDir, opts.MsgFile)
	if err != nil {
		msg := err.Error()
		isContentErr := msg == "commit_msg_empty_subject" ||
			msg == "commit_msg_subject_too_long" ||
			msg == "commit_msg_invalid_format" ||
			msg == "commit_msg_invalid_utf8"
		if !isContentErr {
			return statusOutcome(verdict.StatusError, "commit-msg", msg, nil)
		}
		if cfg.Rules.CommitMsg == "warn" {
			return statusOutcome(verdict.StatusPass, "commit-msg", "warn:"+msg, nil)
		}
		return statusOutcome(verdict.StatusViolation, "commit-msg", msg, nil)
	}
	return statusOutcome(verdict.StatusPass, "commit-msg", "valid", nil)
}

func runPrePush(ctx context.Context, opts Options) Outcome {
	gitBin, gitErr := exec.LookPath("git")
	configRepoRoot := opts.RepoPath
	if opts.ConfigPath == "" && gitErr == nil {
		if rr, ok := resolveGitRepoRoot(ctx, opts.Runner, gitBin, opts.RepoPath); ok {
			configRepoRoot = rr
		}
	}
	cfg, err := loadConfigForRoot(opts, configRepoRoot)
	if err != nil {
		return statusOutcome(verdict.StatusError, "pre-push", "config_error", nil)
	}
	if gitErr != nil {
		return statusOutcome(verdict.StatusUncovered, "pre-push", "git_binary_not_found", nil)
	}
	fmtRes, err := opts.Runner.Run(ctx, executil.Spec{
		Path: gitBin, Args: []string{"rev-parse", "--show-object-format=storage"},
		Dir: opts.RepoPath, Env: minimalEnv(), Timeout: 5 * time.Second,
	})
	if err != nil || fmtRes.ExitCode != 0 {
		return statusOutcome(verdict.StatusError, "pre-push", "resolve_object_format_failed", nil)
	}
	objFmt := safeio.StripSingleCRLF(string(fmtRes.Stdout))
	updates, err := gitstate.ParsePrePushStdin(opts.Stdin, objFmt)
	if err != nil {
		return statusOutcome(verdict.StatusError, "pre-push", err.Error(), nil)
	}
	if len(updates) == 0 {
		return statusOutcome(verdict.StatusPass, "pre-push", "no_refs_to_push", nil)
	}
	resolved, err := gitstate.ResolvePrePush(ctx, opts.Runner, gitBin, opts.RepoPath, updates)
	if err != nil {
		return statusOutcome(verdict.StatusError, "pre-push", err.Error(), nil)
	}

	overall := verdict.StatusPass
	var details []map[string]any
	for _, ru := range resolved {
		if ru.Update.IsDelete {
			details = append(details, map[string]any{
				"remote_ref": ru.Update.RemoteRef,
				"action":     "delete",
				"status":     verdict.StatusPass,
			})
			continue
		}
		if ru.ErrorReason != "" {
			overall = verdict.StatusError
			details = append(details, map[string]any{
				"remote_ref": ru.Update.RemoteRef,
				"local_oid":  ru.Update.LocalOID,
				"status":     verdict.StatusError,
				"reason":     ru.ErrorReason,
			})
			continue
		}
		if ru.UncoveredReason != "" {
			if verdict.StatusUncovered.Severity() > overall.Severity() {
				overall = verdict.StatusUncovered
			}
			details = append(details, map[string]any{
				"remote_ref": ru.Update.RemoteRef,
				"local_oid":  ru.Update.LocalOID,
				"shallow":    ru.ShallowRepo,
				"status":     verdict.StatusUncovered,
				"reason":     ru.UncoveredReason,
			})
			continue
		}
		if cfg.Rules.Fastcheck == "off" {
			details = append(details, map[string]any{
				"remote_ref":      ru.Update.RemoteRef,
				"local_oid":       ru.Update.LocalOID,
				"is_fast_forward": ru.IsFastForward,
				"status":          verdict.StatusPass,
				"reason":          "rule_off",
			})
			continue
		}

		insp, iErr := gitstate.InspectRefOID(ctx, opts.Runner, gitBin, opts.RepoPath, ru, gitstate.ExportLimits{})
		if iErr != nil {
			if errors.Is(iErr, gitstate.ErrLimitExceeded) {
				if verdict.StatusUncovered.Severity() > overall.Severity() {
					overall = verdict.StatusUncovered
				}
				details = append(details, map[string]any{
					"remote_ref": ru.Update.RemoteRef,
					"local_oid":  ru.Update.LocalOID,
					"status":     verdict.StatusUncovered,
					"reason":     iErr.Error(),
				})
			} else {
				overall = verdict.StatusError
				details = append(details, map[string]any{
					"remote_ref": ru.Update.RemoteRef,
					"local_oid":  ru.Update.LocalOID,
					"status":     verdict.StatusError,
					"reason":     iErr.Error(),
				})
			}
			continue
		}

		// 1. Policy checks run on PolicyEntries (remote..local diff for existing refs, tree for new refs).
		// 2. Content checks run on ALL ContentEntries (full target tree, SkipPolicyCheck=true on untouched files
		//    so untouched bad files are caught while avoiding bogus protected_path_add_denied!).
		matByPath := make(map[string]gitstate.MaterializedFile, len(insp.Files))
		for _, f := range insp.Files {
			matByPath[f.RelPath] = f
		}
		refStatus := verdict.StatusPass
		readErrCount := 0
		seenContent := make(map[string]bool)
		changes := make([]fastcheck.FileChange, 0, len(insp.PolicyEntries)+len(insp.ContentEntries))

		for _, e := range insp.PolicyEntries {
			ch := fastcheck.FileChange{Action: e.Status, OldPath: e.OldPath, NewPath: e.NewPath}
			if e.Status != "D" && e.Status != "U" {
				if mf, ok := matByPath[e.NewPath]; ok {
					seenContent[e.NewPath] = true
					data, rErr := insp.ReadFile(mf.RelPath, fastcheck.MaxFileBytes, mf.Size)
					if rErr != nil {
						readErrCount++
					} else {
						ch.Content = data
						ch.HasData = true
						ch.Size = mf.Size
					}
				}
			}
			changes = append(changes, ch)
		}
		for _, e := range insp.ContentEntries {
			if e.Status == "D" || seenContent[e.NewPath] {
				continue
			}
			if mf, ok := matByPath[e.NewPath]; ok {
				seenContent[e.NewPath] = true
				data, rErr := insp.ReadFile(mf.RelPath, fastcheck.MaxFileBytes, mf.Size)
				if rErr != nil {
					readErrCount++
				} else {
					changes = append(changes, fastcheck.FileChange{
						Action:          "M",
						NewPath:         e.NewPath,
						Content:         data,
						HasData:         true,
						Size:            mf.Size,
						SkipPolicyCheck: true,
					})
				}
			}
		}
		skippedCount := int64(len(insp.Skipped))
		insp.Cleanup()

		if readErrCount > 0 {
			refStatus = verdict.StatusError
		}
		fc := fastcheck.Check(changes, cfg)
		if fc.Status.Severity() > refStatus.Severity() {
			refStatus = fc.Status
		}
		for _, sk := range insp.Skipped {
			if sk.Reason == "exceeds_max_blob_bytes" || sk.Reason == "non_utf8_path" {
				if verdict.StatusUncovered.Severity() > refStatus.Severity() {
					refStatus = verdict.StatusUncovered
				}
			}
		}
		if cfg.Rules.Fastcheck == "block" && refStatus.Severity() > overall.Severity() {
			overall = refStatus
		}
		details = append(details, map[string]any{
			"remote_ref":      ru.Update.RemoteRef,
			"local_oid":       ru.Update.LocalOID,
			"diff_mode":       insp.DiffMode,
			"matches_head":    ru.MatchesHEAD,
			"dirty_worktree":  ru.DirtyWorktree,
			"is_fast_forward": ru.IsFastForward,
			"executed_count":  fc.ExecutedCount,
			"skipped_count":   skippedCount + fc.SkippedCount,
			"read_errors":     readErrCount,
			"status":          refStatus,
			"findings":        fc.Findings,
		})
	}
	return statusOutcome(overall, "pre-push", "inspected", details)
}

func safeWriteResultFile(planFI os.FileInfo, planPath, outPath string, data []byte) error {
	absPlan, err := filepath.Abs(planPath)
	if err != nil {
		return errors.New("invalid_plan_path")
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return errors.New("invalid_results_out_path")
	}
	if absPlan == absOut {
		return errors.New("results_out_must_not_alias_plan")
	}
	// Resolve symlinks on BOTH parent directories to catch parent-dir symlink aliases (link/plan == real/plan)!
	realOutDir, err := filepath.EvalSymlinks(filepath.Dir(absOut))
	if err != nil {
		return errors.New("results_out_dir_invalid")
	}
	if realPlanDir, pErr := filepath.EvalSymlinks(filepath.Dir(absPlan)); pErr == nil {
		if filepath.Join(realOutDir, filepath.Base(absOut)) == filepath.Join(realPlanDir, filepath.Base(absPlan)) {
			return errors.New("results_out_must_not_alias_plan")
		}
	}
	realOutPath := filepath.Join(realOutDir, filepath.Base(absOut))

	if lfi, lErr := os.Lstat(realOutPath); lErr == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return errors.New("results_out_symlink_forbidden")
		}
		if !lfi.Mode().IsRegular() {
			return errors.New("results_out_not_regular_file")
		}
		if os.SameFile(planFI, lfi) {
			return errors.New("results_out_must_not_alias_plan")
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return errors.New("results_out_stat_failed")
	}

	tmp, err := os.CreateTemp(realOutDir, ".xzhi-res-*")
	if err != nil {
		return errors.New("results_out_create_temp_failed")
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return errors.New("results_out_chmod_failed")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return errors.New("results_out_write_failed")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return errors.New("results_out_sync_failed")
	}
	if err := tmp.Close(); err != nil {
		return errors.New("results_out_close_failed")
	}
	if err := os.Rename(tmpName, realOutPath); err != nil {
		return errors.New("results_out_rename_failed")
	}
	cleanup = false
	return nil
}

type readStatus int

const (
	readOK readStatus = iota
	readFileTooLarge
	readBudgetExhausted
	readNotExist
	readError
)

func readRegularFileBounded(repoRoot, relPath string, perFileMax, remainingBudget int64) ([]byte, int64, readStatus) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, 0, readError
	}
	defer root.Close()
	f, err := safeio.RootOpenReadNonBlock(root, relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, readNotExist
		}
		return nil, 0, readError
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, 0, readError
	}
	if fi.Size() > perFileMax {
		return nil, fi.Size(), readFileTooLarge
	}
	if fi.Size() > remainingBudget {
		return nil, fi.Size(), readBudgetExhausted
	}
	capRead := perFileMax
	if remainingBudget < capRead {
		capRead = remainingBudget
	}
	data, err := io.ReadAll(io.LimitReader(f, capRead+1))
	if err != nil {
		return nil, 0, readError
	}
	if int64(len(data)) > perFileMax {
		return nil, int64(len(data)), readFileTooLarge
	}
	if int64(len(data)) > remainingBudget {
		return nil, int64(len(data)), readBudgetExhausted
	}
	return data, int64(len(data)), readOK
}

type porcelainEntry struct {
	Action  string
	OldPath string
	NewPath string
}

func parsePorcelainEntriesZ(data []byte) []porcelainEntry {
	if len(data) == 0 {
		return nil
	}
	tokens := bytes.Split(data, []byte{0})
	var out []porcelainEntry
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if len(tok) < 4 {
			continue
		}
		x, y := tok[0], tok[1]
		p := string(tok[3:])
		if p == "" {
			continue
		}
		// Unmerged conflicts.
		if x == 'U' || y == 'U' || (x == 'A' && y == 'A') || (x == 'D' && y == 'D') {
			out = append(out, porcelainEntry{Action: "U", OldPath: p, NewPath: p})
			continue
		}
		// Rename/copy carry an extra origin path token in `-z` format.
		if x == 'R' || x == 'C' {
			orig := ""
			if i+1 < len(tokens) {
				i++
				orig = string(tokens[i])
			}
			act := "R"
			if x == 'C' {
				act = "C"
			}
			out = append(out, porcelainEntry{Action: act, OldPath: orig, NewPath: p})
			continue
		}
		// Untracked or newly added (including AM = staged add + worktree modify, still not in HEAD!).
		if (x == '?' && y == '?') || x == 'A' {
			out = append(out, porcelainEntry{Action: "A", NewPath: p})
			continue
		}
		// Deleted in index or worktree.
		if x == 'D' || y == 'D' {
			out = append(out, porcelainEntry{Action: "D", OldPath: p})
			continue
		}
		if x == 'T' || y == 'T' {
			out = append(out, porcelainEntry{Action: "T", OldPath: p, NewPath: p})
			continue
		}
		out = append(out, porcelainEntry{Action: "M", OldPath: p, NewPath: p})
	}
	return out
}

func effectiveStepTimeout(ctx context.Context, step time.Duration) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return time.Millisecond
		}
		if rem < step {
			return rem
		}
	}
	return step
}

func statusOutcome(st verdict.Status, stage, reason string, checks any) Outcome {
	payload := map[string]any{
		"schema_version": 1,
		"stage":          stage,
		"gate_status":    st,
		"allow_action":   st == verdict.StatusPass,
		"reason":         reason,
	}
	if checks != nil {
		payload["checks"] = checks
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	code := 0
	switch st {
	case verdict.StatusPass:
		code = 0
	case verdict.StatusViolation:
		code = 1
	case verdict.StatusError:
		code = 2
	case verdict.StatusUncovered:
		code = 3
	default:
		code = 2
	}
	return Outcome{ExitCode: code, JSON: append(b, '\n')}
}

func minimalEnv() []string {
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
