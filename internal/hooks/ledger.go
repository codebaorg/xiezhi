package hooks

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
)

const (
	DefaultLedgerTTL       = 24 * time.Hour
	DefaultLockTimeout     = 2 * time.Second
	MaxLedgerRecordBytes   = 64 << 10 // 64 KiB
	HardMaxContinueRetries = 2
	MaxBoundTurns          = 64
	maxFutureSkewSeconds   = 60
	maxStoredFPLen         = 128
)

var (
	scopeLockRe  = regexp.MustCompile(`^scope-([0-9a-f]{64})\.lock$`)
	scopeStateRe = regexp.MustCompile(`^scope-([0-9a-f]{64})\.state\.json$`)
	hex64Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	revHexRe     = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ErrStaleRevision is returned when a conditional Clear sees a newer state revision than captured pre-check.
var ErrStaleRevision = errors.New("stale_ledger_revision")

// ErrDirtyRecheck is returned when the in-lock final Stop worktree recheck finds issues, errors, or times out.
var ErrDirtyRecheck = errors.New("repo_not_clean_on_recheck")

func newRevisionToken() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// SnapshotStatus describes the pre-check ledger state captured BEFORE running Stop checks.
type SnapshotStatus int

const (
	SnapshotAbsent SnapshotStatus = iota
	SnapshotPresent
	SnapshotError
)

// ScopeSnapshot captures the state revision of a scope before running potentially slow Stop checks.
type ScopeSnapshot struct {
	Status   SnapshotStatus
	Revision string
	ErrCode  string
}

// LedgerKeyParts uniquely identifies a logical agent turn without delimiter collisions.
type LedgerKeyParts struct {
	RepoRoot    string
	Worktree    string
	Client      string
	SessionID   string
	AgentID     string
	LogicalTurn string
}

// LedgerKeyHash builds a collision-free length-prefixed SHA-256 key.
func LedgerKeyHash(p LedgerKeyParts) string {
	parts := []string{p.RepoRoot, p.Worktree, p.Client, p.SessionID, p.AgentID, p.LogicalTurn}
	var b strings.Builder
	for _, s := range parts {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('|')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// sessionScopeHash produces ONE stable 64-hex hash per (repoRoot, worktree, client, session, agent).
func sessionScopeHash(p LedgerKeyParts) string {
	parts := []string{p.RepoRoot, p.Worktree, p.Client, p.SessionID, p.AgentID}
	var b strings.Builder
	for _, s := range parts {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('|')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func sessionScopeLockName(p LedgerKeyParts) string {
	return "scope-" + sessionScopeHash(p) + ".lock"
}

func sessionScopeStateName(p LedgerKeyParts) string {
	return "scope-" + sessionScopeHash(p) + ".state.json"
}

// digestBounded ensures untrusted strings (e.g. 64 KiB+ tool_use_id) NEVER bloat persisted state.
func digestBounded(s string) string {
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func capFingerprint(s string) string {
	if len(s) <= maxStoredFPLen {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// LedgerRecord is the single authoritative per-scope state stored atomically outside the repo.
type LedgerRecord struct {
	SchemaVersion   int      `json:"schema_version"`
	ScopeHash       string   `json:"scope_hash"`
	ScopeLock       string   `json:"scope_lock"`
	Revision        string   `json:"revision"`
	RootTurnKey     string   `json:"root_turn_key"`
	BoundTurns      []string `json:"bound_turns"`
	ConflictBlocked bool     `json:"conflict_blocked"`
	RetriesUsed     int      `json:"retries_used"`
	LastContentFP   string   `json:"last_content_fp"`
	LastErrorFP     string   `json:"last_error_fp"`
	LastEventDigest string   `json:"last_event_digest"`
	UpdatedAtUnix   int64    `json:"updated_at_unix"`
}

// ContinueRequest supplies inputs for Stop continuation accounting.
type ContinueRequest struct {
	KeyParts       LedgerKeyParts
	ParentTurnID   string
	EventID        string
	StopHookActive bool
	ContentFP      string
	ErrorFP        string
	MaxRetries     int
	Retryable      bool
	AttributionOK  bool
}

// ContinueDecision describes whether a continuation block may be emitted.
type ContinueDecision struct {
	Allow       bool
	DenyReason  string
	RetriesUsed int
}

// Ledger manages cross-process exclusive continuation accounting under one lock and one state file per scope.
type Ledger struct {
	Dir         string
	RepoRoot    string
	TTL         time.Duration
	LockTimeout time.Duration
	Now         func() time.Time
}

// NewLedger validates that dir is STRICTLY outside repoRoot (including symlinks and
// case-insensitive aliases via os.SameFile) BEFORE creating any directory or modifying permissions.
// Rejects existing non-private directories (mode & 0o077 != 0) and never chmods existing directories.
func NewLedger(dir, repoRoot string) (*Ledger, error) {
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return nil, errors.New("ledger_cache_dir_unavailable")
		}
		dir = filepath.Join(base, "xiezhi", "hook-ledger")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, errors.New("ledger_dir_invalid")
	}

	var realRepo string
	var repoFI os.FileInfo
	if repoRoot != "" {
		absRepo, aErr := filepath.Abs(repoRoot)
		if aErr != nil {
			return nil, errors.New("ledger_repo_root_invalid")
		}
		realRepo, err = filepath.EvalSymlinks(absRepo)
		if err != nil {
			realRepo = absRepo
		}
		if rfi, sErr := os.Stat(realRepo); sErr == nil {
			repoFI = rfi
		}
	}

	existed := false
	if lfi, lErr := os.Lstat(absDir); lErr == nil {
		if safeio.IsReparsePoint(lfi) {
			return nil, errors.New("ledger_dir_symlink_forbidden")
		}
		if !lfi.IsDir() {
			return nil, errors.New("ledger_dir_not_directory")
		}
		if err := checkPrivateDirPerm(absDir, lfi); err != nil {
			return nil, err
		}
		existed = true
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return nil, errors.New("ledger_dir_stat_failed")
	}

	realTarget, ok := evalSymlinksDeepest(absDir)
	if !ok {
		return nil, errors.New("ledger_dir_unresolvable")
	}
	if realRepo != "" {
		if realTarget == realRepo || strings.HasPrefix(realTarget, realRepo+string(filepath.Separator)) {
			return nil, errors.New("ledger_dir_inside_repo_forbidden")
		}
		if repoFI != nil && isSameOrDescendant(realTarget, repoFI) {
			return nil, errors.New("ledger_dir_inside_repo_forbidden")
		}
	}

	if !existed {
		if err := safeio.ValidateNoSymlinkChain(realTarget, true); err != nil {
			return nil, errors.New("ledger_dir_symlink_forbidden")
		}
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			return nil, errors.New("ledger_dir_create_failed")
		}
		lfi, lErr := os.Lstat(realTarget)
		if lErr != nil || safeio.IsReparsePoint(lfi) || !lfi.IsDir() {
			return nil, errors.New("ledger_dir_stat_failed")
		}
		if err := checkPrivateDirPerm(realTarget, lfi); err != nil {
			return nil, err
		}
	}
	return &Ledger{
		Dir:         realTarget,
		RepoRoot:    realRepo,
		TTL:         DefaultLedgerTTL,
		LockTimeout: DefaultLockTimeout,
		Now:         time.Now,
	}, nil
}

func isSameOrDescendant(path string, targetFI os.FileInfo) bool {
	cur := path
	for {
		if fi, err := os.Stat(cur); err == nil {
			if os.SameFile(fi, targetFI) {
				return true
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func normalizeKeyParts(p LedgerKeyParts) LedgerKeyParts {
	if absR, err := filepath.Abs(p.RepoRoot); err == nil {
		if rr, rErr := filepath.EvalSymlinks(absR); rErr == nil {
			p.RepoRoot = rr
		} else {
			p.RepoRoot = absR
		}
	}
	if absW, err := filepath.Abs(p.Worktree); err == nil {
		if rw, rErr := filepath.EvalSymlinks(absW); rErr == nil {
			p.Worktree = rw
		} else {
			p.Worktree = absW
		}
	}
	return p
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// EvaluateAndRecord wraps EvaluateAndRecordContext with context.Background().
func (l *Ledger) EvaluateAndRecord(req ContinueRequest) ContinueDecision {
	return l.EvaluateAndRecordContext(context.Background(), req)
}

// EvaluateAndRecordContext atomically tracks the active logical chain, bound turns, conflict
// freeze state, and retry count inside ONE per-scope JSON file under ONE per-scope flock.
// Even if any write fails, the previous committed scope state remains intact on disk, so a
// subsequent parentless or replayed turn can NEVER open a fresh budget and exceed maxRetries.
func (l *Ledger) EvaluateAndRecordContext(ctx context.Context, req ContinueRequest) ContinueDecision {
	if ctx.Err() != nil {
		return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled"}
	}
	if !req.AttributionOK {
		return ContinueDecision{Allow: false, DenyReason: "uncertain_attribution"}
	}
	if strings.TrimSpace(req.KeyParts.LogicalTurn) == "" {
		return ContinueDecision{Allow: false, DenyReason: "missing_turn_id"}
	}
	if req.ParentTurnID != "" && strings.TrimSpace(req.ParentTurnID) == "" {
		return ContinueDecision{Allow: false, DenyReason: "missing_parent_turn_id"}
	}
	maxRetries := req.MaxRetries
	if maxRetries <= 0 {
		return ContinueDecision{Allow: false, DenyReason: "continuation_disabled"}
	}
	if maxRetries > HardMaxContinueRetries {
		maxRetries = HardMaxContinueRetries
	}
	if !req.Retryable && strings.TrimSpace(req.ParentTurnID) == "" {
		return ContinueDecision{Allow: false, DenyReason: "non_retryable"}
	}
	if req.Retryable && strings.TrimSpace(req.ContentFP) == "" {
		return ContinueDecision{Allow: false, DenyReason: "missing_content_fingerprint"}
	}

	keyParts := normalizeKeyParts(req.KeyParts)
	scopeHash := sessionScopeHash(keyParts)
	scopeLock := "scope-" + scopeHash + ".lock"
	stateName := "scope-" + scopeHash + ".state.json"
	turnKey := LedgerKeyHash(keyParts)
	parentKey := ""
	if strings.TrimSpace(req.ParentTurnID) != "" {
		pp := keyParts
		pp.LogicalTurn = req.ParentTurnID
		parentKey = LedgerKeyHash(pp)
	}
	eventDigest := digestBounded(req.EventID)
	contentFP := capFingerprint(req.ContentFP)
	errorFP := capFingerprint(req.ErrorFP)

	root, err := os.OpenRoot(l.Dir)
	if err != nil {
		return ContinueDecision{Allow: false, DenyReason: "ledger_root_open_failed"}
	}
	defer root.Close()

	unlock, err := l.acquireLockInRootCtx(ctx, root, scopeLock)
	if err != nil {
		if ctx.Err() != nil {
			return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled"}
		}
		return ContinueDecision{Allow: false, DenyReason: "lock_timeout"}
	}
	defer unlock()

	if ctx.Err() != nil {
		return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled"}
	}

	now := l.Now().Unix()
	var rec LedgerRecord
	hasActive := false

	raw, readErr := readRegularInRoot(root, stateName, MaxLedgerRecordBytes)
	if readErr == nil {
		parsed, pErr := decodeAndValidateScope(raw, scopeHash, scopeLock, now)
		if pErr != "" {
			return ContinueDecision{Allow: false, DenyReason: pErr}
		}
		if now-parsed.UpdatedAtUnix > int64(l.TTL.Seconds()) {
			if req.StopHookActive || parentKey != "" {
				return ContinueDecision{Allow: false, DenyReason: "expired_parent_budget"}
			}
		} else {
			rec = parsed
			hasActive = true
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return ContinueDecision{Allow: false, DenyReason: "ledger_read_error"}
	} else if req.StopHookActive || parentKey != "" {
		return ContinueDecision{Allow: false, DenyReason: "missing_parent_budget"}
	}

	if !hasActive {
		if !req.Retryable {
			return ContinueDecision{Allow: false, DenyReason: "non_retryable"}
		}
		if ctx.Err() != nil {
			return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled"}
		}
		rev, rErr := newRevisionToken()
		if rErr != nil {
			return ContinueDecision{Allow: false, DenyReason: "ledger_write_error"}
		}
		next := LedgerRecord{
			SchemaVersion:   1,
			ScopeHash:       scopeHash,
			ScopeLock:       scopeLock,
			Revision:        rev,
			RootTurnKey:     turnKey,
			BoundTurns:      []string{turnKey},
			ConflictBlocked: false,
			RetriesUsed:     1,
			LastContentFP:   contentFP,
			LastErrorFP:     errorFP,
			LastEventDigest: eventDigest,
			UpdatedAtUnix:   now,
		}
		if err := atomicWriteJSON(l.Dir, filepath.Join(l.Dir, stateName), next); err != nil {
			return ContinueDecision{Allow: false, DenyReason: "ledger_write_error"}
		}
		if ctx.Err() != nil {
			return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled", RetriesUsed: 1}
		}
		return ContinueDecision{Allow: true, RetriesUsed: 1}
	}

	// Active scope state exists!
	if rec.ConflictBlocked {
		return ContinueDecision{Allow: false, DenyReason: "conflicting_turn_binding", RetriesUsed: rec.RetriesUsed}
	}

	turnBound := containsStr(rec.BoundTurns, turnKey)
	if parentKey != "" {
		if !containsStr(rec.BoundTurns, parentKey) {
			// Conflicting binding: freeze the ENTIRE active scope atomically so neither the
			// original root nor any child/sibling/descendant can obtain another block (C3)!
			rev, rErr := newRevisionToken()
			if rErr != nil {
				return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
			}
			rec.Revision = rev
			rec.ConflictBlocked = true
			rec.UpdatedAtUnix = now
			if err := atomicWriteJSON(l.Dir, filepath.Join(l.Dir, stateName), rec); err != nil {
				return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
			}
			return ContinueDecision{Allow: false, DenyReason: "conflicting_turn_binding", RetriesUsed: rec.RetriesUsed}
		}
	} else if !turnBound {
		// Unknown parentless turn while an active chain has not been cleared!
		// Refuse to spawn a second independent root without trusted new-turn evidence (C2/C3).
		if !req.Retryable {
			return ContinueDecision{Allow: false, DenyReason: "non_retryable", RetriesUsed: rec.RetriesUsed}
		}
		return ContinueDecision{Allow: false, DenyReason: "missing_parent_budget", RetriesUsed: rec.RetriesUsed}
	}

	needBind := !turnBound
	bindTurn := func() error {
		if !needBind {
			return nil
		}
		if len(rec.BoundTurns) >= MaxBoundTurns {
			return errors.New("max_bound_turns_exceeded")
		}
		rev, rErr := newRevisionToken()
		if rErr != nil {
			return rErr
		}
		rec.Revision = rev
		rec.BoundTurns = append(rec.BoundTurns, turnKey)
		rec.UpdatedAtUnix = now
		return atomicWriteJSON(l.Dir, filepath.Join(l.Dir, stateName), rec)
	}

	// Non-retryable continuation (C1): persist turn binding without charging retries!
	if !req.Retryable {
		if err := bindTurn(); err != nil {
			if err.Error() == "max_bound_turns_exceeded" {
				return ContinueDecision{Allow: false, DenyReason: "max_bound_turns_exceeded", RetriesUsed: rec.RetriesUsed}
			}
			return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
		}
		return ContinueDecision{Allow: false, DenyReason: "non_retryable", RetriesUsed: rec.RetriesUsed}
	}

	if eventDigest != "" && rec.LastEventDigest == eventDigest {
		if err := bindTurn(); err != nil {
			if err.Error() == "max_bound_turns_exceeded" {
				return ContinueDecision{Allow: false, DenyReason: "max_bound_turns_exceeded", RetriesUsed: rec.RetriesUsed}
			}
			return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
		}
		return ContinueDecision{Allow: false, DenyReason: "duplicate_event", RetriesUsed: rec.RetriesUsed}
	}
	if contentFP == rec.LastContentFP {
		if err := bindTurn(); err != nil {
			if err.Error() == "max_bound_turns_exceeded" {
				return ContinueDecision{Allow: false, DenyReason: "max_bound_turns_exceeded", RetriesUsed: rec.RetriesUsed}
			}
			return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
		}
		return ContinueDecision{Allow: false, DenyReason: "no_progress", RetriesUsed: rec.RetriesUsed}
	}
	if rec.RetriesUsed >= maxRetries {
		if err := bindTurn(); err != nil {
			if err.Error() == "max_bound_turns_exceeded" {
				return ContinueDecision{Allow: false, DenyReason: "max_bound_turns_exceeded", RetriesUsed: rec.RetriesUsed}
			}
			return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
		}
		return ContinueDecision{Allow: false, DenyReason: "max_retries_exceeded", RetriesUsed: rec.RetriesUsed}
	}

	if ctx.Err() != nil {
		return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled", RetriesUsed: rec.RetriesUsed}
	}

	rev, rErr := newRevisionToken()
	if rErr != nil {
		return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed}
	}
	if needBind {
		if len(rec.BoundTurns) >= MaxBoundTurns {
			return ContinueDecision{Allow: false, DenyReason: "max_bound_turns_exceeded", RetriesUsed: rec.RetriesUsed}
		}
		rec.BoundTurns = append(rec.BoundTurns, turnKey)
	}
	rec.Revision = rev
	rec.RetriesUsed++
	rec.LastContentFP = contentFP
	rec.LastErrorFP = errorFP
	rec.LastEventDigest = eventDigest
	rec.UpdatedAtUnix = now

	if err := atomicWriteJSON(l.Dir, filepath.Join(l.Dir, stateName), rec); err != nil {
		return ContinueDecision{Allow: false, DenyReason: "ledger_write_error", RetriesUsed: rec.RetriesUsed - 1}
	}
	if ctx.Err() != nil {
		return ContinueDecision{Allow: false, DenyReason: "timeout_or_canceled", RetriesUsed: rec.RetriesUsed}
	}
	return ContinueDecision{Allow: true, RetriesUsed: rec.RetriesUsed}
}

func decodeAndValidateScope(raw []byte, expectedScopeHash, expectedScopeLock string, now int64) (LedgerRecord, string) {
	var parsed ledgerRecordWire
	if err := strictjson.DecodeStrict(bytes.NewReader(raw), MaxLedgerRecordBytes, 8, &parsed); err != nil {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	rec, err := parsed.toRecord()
	if err != nil {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if rec.SchemaVersion != 1 || rec.ScopeHash != expectedScopeHash || rec.ScopeLock != expectedScopeLock {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if !hex64Re.MatchString(rec.ScopeHash) || !scopeLockRe.MatchString(rec.ScopeLock) || !revHexRe.MatchString(rec.Revision) {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if !hex64Re.MatchString(rec.RootTurnKey) || len(rec.BoundTurns) == 0 || len(rec.BoundTurns) > MaxBoundTurns {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	seen := make(map[string]bool, len(rec.BoundTurns))
	for _, bt := range rec.BoundTurns {
		if !hex64Re.MatchString(bt) || seen[bt] {
			return LedgerRecord{}, "corrupt_ledger_record"
		}
		seen[bt] = true
	}
	if !seen[rec.RootTurnKey] {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if rec.LastEventDigest != "" && !hex64Re.MatchString(rec.LastEventDigest) {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if rec.RetriesUsed < 0 || rec.RetriesUsed > HardMaxContinueRetries {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if !rec.ConflictBlocked && rec.RetriesUsed < 1 {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if rec.UpdatedAtUnix <= 0 || rec.UpdatedAtUnix > now+maxFutureSkewSeconds {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	if rec.LastContentFP == "" {
		return LedgerRecord{}, "corrupt_ledger_record"
	}
	return rec, ""
}

// Snapshot reads the current scope state revision under lock BEFORE running Stop checks.
func (l *Ledger) Snapshot(ctx context.Context, parts LedgerKeyParts) ScopeSnapshot {
	norm := normalizeKeyParts(parts)
	scopeHash := sessionScopeHash(norm)
	scopeLock := "scope-" + scopeHash + ".lock"
	stateName := "scope-" + scopeHash + ".state.json"

	root, err := os.OpenRoot(l.Dir)
	if err != nil {
		return ScopeSnapshot{Status: SnapshotError, ErrCode: "ledger_root_open_failed"}
	}
	defer root.Close()

	unlock, err := l.acquireLockInRootCtx(ctx, root, scopeLock)
	if err != nil {
		if ctx.Err() != nil {
			return ScopeSnapshot{Status: SnapshotError, ErrCode: "timeout_or_canceled"}
		}
		return ScopeSnapshot{Status: SnapshotError, ErrCode: "lock_timeout"}
	}
	defer unlock()

	raw, readErr := readRegularInRoot(root, stateName, MaxLedgerRecordBytes)
	if errors.Is(readErr, os.ErrNotExist) {
		return ScopeSnapshot{Status: SnapshotAbsent}
	}
	if readErr != nil {
		return ScopeSnapshot{Status: SnapshotError, ErrCode: "ledger_read_error"}
	}
	rec, vErr := decodeAndValidateScope(raw, scopeHash, scopeLock, l.Now().Unix())
	if vErr != "" {
		return ScopeSnapshot{Status: SnapshotError, ErrCode: vErr}
	}
	return ScopeSnapshot{Status: SnapshotPresent, Revision: rec.Revision}
}

// Clear removes the scope state file using context.Background() (unconditional revision for tests/admin).
func (l *Ledger) Clear(parts LedgerKeyParts) error {
	return l.ClearWithParentContext(context.Background(), parts, "")
}

// ClearWithParent removes the scope state file when the turn/parent cleanly belongs to the active scope.
func (l *Ledger) ClearWithParent(parts LedgerKeyParts, parentTurnID string) error {
	return l.ClearWithParentContext(context.Background(), parts, parentTurnID)
}

// ClearWithParentContext respects ctx deadline under the SAME session-scoped lock.
// Refuses to delete anything on blank IDs, corrupt state, conflict freeze, or unrelated turn/parent (C4!).
func (l *Ledger) ClearWithParentContext(ctx context.Context, parts LedgerKeyParts, parentTurnID string) error {
	return l.clearInternal(ctx, parts, parentTurnID, "", false, nil)
}

// ClearIfRevisionMatches atomically removes the scope state file ONLY if its revision still matches
// the snapshot captured BEFORE Stop ran its Git/file checks (eliminating stale clean-Stop TOCTOU races!).
func (l *Ledger) ClearIfRevisionMatches(ctx context.Context, parts LedgerKeyParts, parentTurnID, expectedRevision string) error {
	if !revHexRe.MatchString(expectedRevision) {
		return ErrStaleRevision
	}
	return l.clearInternal(ctx, parts, parentTurnID, expectedRevision, true, nil)
}

// ClearIfRevisionMatchesAndVerify runs verifyClean under the scope lock AFTER validating revision
// and binding, refusing deletion if the repository is no longer clean or recheck fails/times out (R7 P0-2!).
func (l *Ledger) ClearIfRevisionMatchesAndVerify(ctx context.Context, parts LedgerKeyParts, parentTurnID, expectedRevision string, verifyClean func(context.Context) bool) error {
	if !revHexRe.MatchString(expectedRevision) {
		return ErrStaleRevision
	}
	return l.clearInternal(ctx, parts, parentTurnID, expectedRevision, true, verifyClean)
}

func (l *Ledger) clearInternal(ctx context.Context, parts LedgerKeyParts, parentTurnID, expectedRevision string, checkRev bool, verifyClean func(context.Context) bool) error {
	if strings.TrimSpace(parts.SessionID) == "" || strings.TrimSpace(parts.LogicalTurn) == "" {
		return errors.New("missing_turn_id")
	}
	if parentTurnID != "" && strings.TrimSpace(parentTurnID) == "" {
		return errors.New("missing_parent_turn_id")
	}
	norm := normalizeKeyParts(parts)
	scopeHash := sessionScopeHash(norm)
	scopeLock := "scope-" + scopeHash + ".lock"
	stateName := "scope-" + scopeHash + ".state.json"
	turnKey := LedgerKeyHash(norm)
	parentKey := ""
	if strings.TrimSpace(parentTurnID) != "" {
		pp := norm
		pp.LogicalTurn = parentTurnID
		parentKey = LedgerKeyHash(pp)
	}

	root, err := os.OpenRoot(l.Dir)
	if err != nil {
		return err
	}
	defer root.Close()

	unlock, err := l.acquireLockInRootCtx(ctx, root, scopeLock)
	if err != nil {
		return err
	}
	defer unlock()

	raw, readErr := readRegularInRoot(root, stateName, MaxLedgerRecordBytes)
	if errors.Is(readErr, os.ErrNotExist) {
		return nil
	}
	if readErr != nil {
		return readErr
	}
	now := l.Now().Unix()
	rec, vErr := decodeAndValidateScope(raw, scopeHash, scopeLock, now)
	if vErr != "" {
		return errors.New(vErr)
	}
	if rec.ConflictBlocked {
		return errors.New("conflicting_turn_binding")
	}
	if checkRev && rec.Revision != expectedRevision {
		return ErrStaleRevision
	}
	// R8 P2: an expired record must not permanently block a later fresh clean turn. Only a
	// non-conflicted parentless turn may remove it by expiry; explicit parent continuations
	// (parentKey != "") keep the strict expired_parent_budget denial.
	if now-rec.UpdatedAtUnix > int64(l.TTL.Seconds()) && !rec.ConflictBlocked {
		if parentKey != "" {
			return errors.New("expired_parent_budget")
		}
		if err := root.Remove(stateName); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if parentKey != "" && !containsStr(rec.BoundTurns, parentKey) {
		return errors.New("conflicting_turn_binding")
	}
	if parentKey == "" && !containsStr(rec.BoundTurns, turnKey) {
		return errors.New("conflicting_turn_binding")
	}
	if verifyClean != nil {
		if ctx.Err() != nil || !verifyClean(ctx) {
			return ErrDirtyRecheck
		}
	}
	if err := root.Remove(stateName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// SweepExpired removes expired scope state files and stale temp files while holding each scope's
// validated `scope-<64hex>.lock`, re-reading and re-verifying hash, lock name, and expiry before removal.
func (l *Ledger) SweepExpired() (int, error) {
	entries, err := os.ReadDir(l.Dir)
	if err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(l.Dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	now := l.Now().Unix()
	removed := 0
	for _, ent := range entries {
		name := ent.Name()
		if strings.HasPrefix(name, ".ledger-tmp-") {
			if fi, sErr := ent.Info(); sErr == nil && now-fi.ModTime().Unix() > 300 {
				if root.Remove(name) == nil {
					removed++
				}
			}
			continue
		}
		m := scopeStateRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		fileHash := m[1]
		expectedLock := "scope-" + fileHash + ".lock"
		if !scopeLockRe.MatchString(expectedLock) {
			continue
		}
		raw, rErr := readRegularInRoot(root, name, MaxLedgerRecordBytes)
		if rErr != nil {
			continue
		}
		rec, vErr := decodeAndValidateScope(raw, fileHash, expectedLock, now)
		if vErr != "" || now-rec.UpdatedAtUnix <= int64(l.TTL.Seconds()) {
			continue
		}
		unlock, lErr := l.acquireLockInRootCtx(context.Background(), root, expectedLock)
		if lErr != nil {
			continue
		}
		raw2, rErr2 := readRegularInRoot(root, name, MaxLedgerRecordBytes)
		if rErr2 == nil {
			if rec2, vErr2 := decodeAndValidateScope(raw2, fileHash, expectedLock, now); vErr2 == "" &&
				rec2.ScopeHash == fileHash &&
				rec2.ScopeLock == expectedLock &&
				now-rec2.UpdatedAtUnix > int64(l.TTL.Seconds()) {
				if root.Remove(name) == nil {
					removed++
				}
			}
		}
		unlock()
	}
	return removed, nil
}

func (l *Ledger) acquireLockInRootCtx(ctx context.Context, root *os.Root, lockName string) (func(), error) {
	f, err := openLockFile(l.Dir, root, lockName)
	if err != nil {
		return nil, err
	}
	if fi, sErr := f.Stat(); sErr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("lock_file_not_regular")
	}
	deadline := time.Now().Add(l.LockTimeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
		deadline = cd
	}
	for {
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, ctx.Err()
		}
		err = tryLockExclusive(f)
		if err == nil {
			return func() {
				_ = unlockFile(f)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, errWouldBlock) {
			_ = f.Close()
			return nil, err
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, errors.New("flock_timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readRegularInRoot(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	f, err := safeio.RootOpenNoFollowRead(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("ledger_file_not_regular")
	}
	if fi.Size() > maxBytes {
		return nil, errors.New("ledger_file_too_large")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("ledger_file_too_large")
	}
	return data, nil
}

func atomicWriteJSON(dir, target string, rec LedgerRecord) error {
	encoded, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if len(encoded) > MaxLedgerRecordBytes {
		return errors.New("ledger_record_too_large")
	}
	tmp, err := os.CreateTemp(dir, ".ledger-tmp-*")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, target); err != nil {
		return err
	}
	cleanup = false
	if runtime.GOOS == "windows" {
		// Windows rejects FlushFileBuffers on directory handles with ERROR_ACCESS_DENIED.
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	_ = d.Close()
	return syncErr
}

type ledgerRecordWire struct {
	SchemaVersion   *int       `json:"schema_version"`
	ScopeHash       *string    `json:"scope_hash"`
	ScopeLock       *string    `json:"scope_lock"`
	Revision        *string    `json:"revision"`
	RootTurnKey     *string    `json:"root_turn_key"`
	BoundTurns      *[]*string `json:"bound_turns"`
	ConflictBlocked *bool      `json:"conflict_blocked"`
	RetriesUsed     *int       `json:"retries_used"`
	LastContentFP   *string    `json:"last_content_fp"`
	LastErrorFP     *string    `json:"last_error_fp"`
	LastEventDigest *string    `json:"last_event_digest"`
	UpdatedAtUnix   *int64     `json:"updated_at_unix"`
}

func (w ledgerRecordWire) toRecord() (LedgerRecord, error) {
	if w.SchemaVersion == nil || w.ScopeHash == nil || w.ScopeLock == nil ||
		w.Revision == nil || w.RootTurnKey == nil || w.BoundTurns == nil ||
		w.ConflictBlocked == nil || w.RetriesUsed == nil || w.LastContentFP == nil ||
		w.LastErrorFP == nil || w.LastEventDigest == nil || w.UpdatedAtUnix == nil {
		return LedgerRecord{}, errors.New("missing_required_ledger_field")
	}
	turns := make([]string, len(*w.BoundTurns))
	for i, bt := range *w.BoundTurns {
		if bt == nil {
			return LedgerRecord{}, errors.New("null_bound_turn")
		}
		turns[i] = *bt
	}
	return LedgerRecord{
		SchemaVersion:   *w.SchemaVersion,
		ScopeHash:       *w.ScopeHash,
		ScopeLock:       *w.ScopeLock,
		Revision:        *w.Revision,
		RootTurnKey:     *w.RootTurnKey,
		BoundTurns:      turns,
		ConflictBlocked: *w.ConflictBlocked,
		RetriesUsed:     *w.RetriesUsed,
		LastContentFP:   *w.LastContentFP,
		LastErrorFP:     *w.LastErrorFP,
		LastEventDigest: *w.LastEventDigest,
		UpdatedAtUnix:   *w.UpdatedAtUnix,
	}, nil
}
