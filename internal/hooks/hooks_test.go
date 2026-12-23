package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestParseApplyPatchStrictAdjacencyAndEnvelopes(t *testing.T) {
	patch := strings.Join([]string{
		"*** Begin Patch",
		"*** Add File: src/New.java",
		"+*** Delete File: FAKE_IN_BODY.java",
		"*** Update File: src/Old.java",
		"*** Move to: src/Moved.java",
		"@@",
		"+class Moved {}",
		"*** Delete File: src/Gone.java",
		"*** End Patch",
	}, "\n")
	targets, ok, reason := ParseApplyPatch(patch)
	if !ok || reason != "" || len(targets) != 3 {
		t.Fatalf("expected 3 valid targets, got ok=%v reason=%q targets=%+v", ok, reason, targets)
	}

	delayed := strings.Join([]string{
		"*** Begin Patch",
		"*** Update File: src/Old.java",
		"@@",
		"*** Move to: src/Moved.java",
		"*** End Patch",
	}, "\n")
	if _, ok, _ := ParseApplyPatch(delayed); ok {
		t.Fatal("expected delayed Move to after @@ to be incomplete")
	}

	var sb strings.Builder
	sb.WriteString("*** Begin Patch\n")
	for i := 0; i < MaxPatchTargets; i++ {
		sb.WriteString("*** Add File: f" + string(rune('a'+(i%26))) + strings.Repeat("x", i/26) + ".txt\n")
	}
	sb.WriteString("*** End Patch\n")
	if tgs, ok, r := ParseApplyPatch(sb.String()); !ok || len(tgs) != MaxPatchTargets {
		t.Fatalf("expected exactly %d targets to succeed, got ok=%v len=%d reason=%q", MaxPatchTargets, ok, len(tgs), r)
	}

	multi := "*** Begin Patch\n*** Add File: a\n*** End Patch\n*** Begin Patch\n*** Add File: b\n*** End Patch"
	if _, ok, _ := ParseApplyPatch(multi); ok {
		t.Fatal("expected multiple envelopes to be incomplete")
	}
}

func TestParseEventNestedDuplicatesAndTypes(t *testing.T) {
	repo := t.TempDir()
	dup := `{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":"` + repo + `","tool_input":{"file_path":"bad.json","file_path":"good.json"}}`
	if _, err := ParseEvent(strings.NewReader(dup), "claude", "post-tool", repo); err == nil {
		t.Fatal("expected duplicate nested file_path rejected")
	}
	badBool := `{"hook_event_name":"Stop","stop_hook_active":"true"}`
	if _, err := ParseEvent(strings.NewReader(badBool), "codex", "stop", repo); err == nil {
		t.Fatal("expected string stop_hook_active rejected")
	}
	dotdot := `{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":"` + repo + `","tool_input":{"file_path":"sub/../a.txt"}}`
	ev, err := ParseEvent(strings.NewReader(dotdot), "claude", "post-tool", repo)
	if err != nil || !ev.FileTargets[0].Escapes {
		t.Fatalf("expected raw .. rejected as escape, got %+v err=%v", ev, err)
	}
	// Missing cwd on Stop MUST be uncertain_attribution (C4 P1!).
	noCWD := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1"}`
	evStop, err := ParseEvent(strings.NewReader(noCWD), "claude", "stop", repo)
	if err != nil || evStop.AttributionCertain || evStop.UncertainReason != "missing_cwd" {
		t.Fatalf("expected missing cwd on Stop to be uncertain (missing_cwd), got %+v err=%v", evStop, err)
	}
}

func TestStopOutputDefaultZeroContinuation(t *testing.T) {
	clean := EncodeStopDefault(nil, 50)
	if string(clean) != "{}\n" {
		t.Fatalf("expected clean Stop to emit {}, got %q", clean)
	}
	msg := EncodeStopDefault([]string{"[ERROR] issue found"}, 50)
	var m map[string]any
	if err := json.Unmarshal(msg, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if _, hasDec := m["decision"]; hasDec {
		t.Fatalf("default Stop must NOT emit decision: %s", msg)
	}
	if _, hasCtx := m["additionalContext"]; hasCtx {
		t.Fatalf("default Stop must NOT emit additionalContext: %s", msg)
	}
}

func TestNewLedgerDoesNotCreateInsideRepo(t *testing.T) {
	repo := t.TempDir()
	inside := filepath.Join(repo, "must-not-exist")
	if _, err := NewLedger(inside, repo); err == nil {
		t.Fatal("expected ledger inside repo to be rejected")
	}
	if _, err := os.Stat(inside); !os.IsNotExist(err) {
		t.Fatalf("NewLedger must NOT create directory before validating repo boundary!")
	}
}

func TestLedgerSemanticValidationAndContinuation(t *testing.T) {
	rawRepo := t.TempDir()
	repo, _ := filepath.EvalSymlinks(rawRepo)
	ledgerDir := filepath.Join(t.TempDir(), "ledger")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}

	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s1", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "code-v1",
		ErrorFP:       "err-v1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow || d.RetriesUsed != 1 {
		t.Fatalf("expected 1st retry allowed, got %+v", d)
	}

	// Negative retries_used in scope state rejected as corrupt.
	negParts := base.KeyParts
	negParts.SessionID = "s-neg"
	negHash := sessionScopeHash(normalizeKeyParts(negParts))
	negKey := LedgerKeyHash(normalizeKeyParts(negParts))
	now := time.Now().Unix()
	negJSON, _ := json.Marshal(LedgerRecord{
		SchemaVersion: 1, ScopeHash: negHash, ScopeLock: "scope-" + negHash + ".lock",
		Revision:    "0123456789abcdef0123456789abcdef",
		RootTurnKey: negKey, BoundTurns: []string{negKey}, ConflictBlocked: false,
		RetriesUsed: -1, LastContentFP: "x", LastErrorFP: "e", LastEventDigest: "", UpdatedAtUnix: now,
	})
	_ = os.WriteFile(filepath.Join(ledgerDir, "scope-"+negHash+".state.json"), negJSON, 0o600)
	negReq := base
	negReq.KeyParts = negParts
	negReq.EventID = "ev-new"
	negReq.ContentFP = "code-v2"
	if d := l.EvaluateAndRecord(negReq); d.Allow || d.DenyReason != "corrupt_ledger_record" {
		t.Fatalf("expected negative retries rejected as corrupt, got %+v", d)
	}

	// Child turn t2 inherits t1 budget; dropping parent_turn_id on a LATER t2 call MUST STILL share t1!
	t2WithParent := base
	t2WithParent.KeyParts.LogicalTurn = "t2"
	t2WithParent.ParentTurnID = "t1"
	t2WithParent.StopHookActive = true
	t2WithParent.EventID = "ev2"
	t2WithParent.ContentFP = "code-v2"
	if d := l.EvaluateAndRecord(t2WithParent); !d.Allow || d.RetriesUsed != 2 {
		t.Fatalf("expected 2nd retry allowed on shared budget, got %+v", d)
	}
	t2Dropped := base
	t2Dropped.KeyParts.LogicalTurn = "t2"
	t2Dropped.EventID = "ev3"
	t2Dropped.ContentFP = "code-v3"
	if d := l.EvaluateAndRecord(t2Dropped); d.Allow {
		t.Fatalf("dropping parent_turn_id on bound child turn MUST NOT grant 3rd block: %+v", d)
	}

	// t3 -> t2 -> t1 denied (max_retries_exceeded), and dropping parent afterwards STILL denied.
	t3WithParent := base
	t3WithParent.KeyParts.LogicalTurn = "t3"
	t3WithParent.ParentTurnID = "t2"
	t3WithParent.StopHookActive = true
	t3WithParent.EventID = "ev4"
	t3WithParent.ContentFP = "code-v4"
	if d := l.EvaluateAndRecord(t3WithParent); d.Allow || d.DenyReason != "max_retries_exceeded" {
		t.Fatalf("expected t3->t2->t1 denied with max_retries_exceeded, got %+v", d)
	}
	t3Dropped := base
	t3Dropped.KeyParts.LogicalTurn = "t3"
	t3Dropped.EventID = "ev5"
	t3Dropped.ContentFP = "code-v5"
	if d := l.EvaluateAndRecord(t3Dropped); d.Allow {
		t.Fatalf("t3 omitting parent after rejection MUST NOT grant 3rd block: %+v", d)
	}

	// Unrelated turn t99 must NOT clear the active scope!
	t99 := base.KeyParts
	t99.LogicalTurn = "t99"
	if err := l.ClearWithParent(t99, ""); err == nil {
		t.Fatal("unrelated turn must NOT clear active scope")
	}

	// Clean ClearWithParent removes the single scope state file cleanly.
	statePath := filepath.Join(ledgerDir, sessionScopeStateName(normalizeKeyParts(base.KeyParts)))
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected scope state before Clear: %v", err)
	}
	if err := l.ClearWithParent(t2Dropped.KeyParts, "t1"); err != nil {
		t.Fatalf("ClearWithParent failed: %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected scope state deleted by ClearWithParent")
	}

	// Reject existing non-private 0755 dir.
	publicDir := filepath.Join(t.TempDir(), "pub")
	_ = os.Mkdir(publicDir, 0o755)
	if _, err := NewLedger(publicDir, repo); err == nil {
		t.Fatal("expected existing 0755 ledger dir rejected")
	}

	// Reject case-insensitive alias inside repo (macOS APFS).
	caseRepo := filepath.Join(t.TempDir(), "caseRepo")
	_ = os.Mkdir(caseRepo, 0o700)
	upperLedger := filepath.Join(filepath.Dir(caseRepo), "CASEREPO", "ledger")
	if fi1, e1 := os.Stat(caseRepo); e1 == nil {
		if fi2, e2 := os.Stat(filepath.Dir(upperLedger)); e2 == nil && os.SameFile(fi1, fi2) {
			if _, err := NewLedger(upperLedger, caseRepo); err == nil {
				t.Fatal("expected case-alias ledger inside repo rejected")
			}
			if _, err := os.Stat(upperLedger); !os.IsNotExist(err) {
				t.Fatal("must not create case-alias ledger dir inside repo")
			}
		}
	}

	// Future timestamp rejected as corrupt.
	l.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	futParts := base.KeyParts
	futParts.SessionID = "s-fut"
	futHash := sessionScopeHash(normalizeKeyParts(futParts))
	futKey := LedgerKeyHash(normalizeKeyParts(futParts))
	futJSON, _ := json.Marshal(LedgerRecord{
		SchemaVersion: 1, ScopeHash: futHash, ScopeLock: "scope-" + futHash + ".lock",
		Revision:    "0123456789abcdef0123456789abcdef",
		RootTurnKey: futKey, BoundTurns: []string{futKey}, ConflictBlocked: false,
		RetriesUsed: 1, LastContentFP: "x", LastErrorFP: "e", LastEventDigest: "", UpdatedAtUnix: l.Now().Unix() + 3600,
	})
	_ = os.WriteFile(filepath.Join(ledgerDir, "scope-"+futHash+".state.json"), futJSON, 0o600)
	futReq := base
	futReq.KeyParts = futParts
	futReq.EventID = "ev-new"
	futReq.ContentFP = "code-v2"
	if d := l.EvaluateAndRecord(futReq); d.Allow || d.DenyReason != "corrupt_ledger_record" {
		t.Fatalf("expected future timestamp rejected as corrupt, got %+v", d)
	}
}

func TestLedgerC1AndLongEventID(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-c1", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow || d.RetriesUsed != 1 {
		t.Fatalf("t1 expected allow(1), got %+v", d)
	}
	t2 := base
	t2.KeyParts.LogicalTurn = "t2"
	t2.ParentTurnID = "t1"
	t2.StopHookActive = true
	t2.EventID = "ev2"
	t2.ContentFP = "v2"
	if d := l.EvaluateAndRecord(t2); !d.Allow || d.RetriesUsed != 2 {
		t.Fatalf("t2 expected allow(2), got %+v", d)
	}
	// C1: t3 non-retryable binds without charging retries.
	t3NonRetry := base
	t3NonRetry.KeyParts.LogicalTurn = "t3"
	t3NonRetry.ParentTurnID = "t2"
	t3NonRetry.StopHookActive = true
	t3NonRetry.EventID = "ev3"
	t3NonRetry.ContentFP = "v3"
	t3NonRetry.Retryable = false
	if d := l.EvaluateAndRecord(t3NonRetry); d.Allow || d.DenyReason != "non_retryable" {
		t.Fatalf("t3 non-retryable expected non_retryable, got %+v", d)
	}
	// C2: 65536-byte EventID MUST be hashed cleanly (no bloat -> exact max_retries_exceeded!).
	t3LongID := t3NonRetry
	t3LongID.Retryable = true
	t3LongID.EventID = strings.Repeat("x", 65536)
	if d := l.EvaluateAndRecord(t3LongID); d.Allow || d.DenyReason != "max_retries_exceeded" {
		t.Fatalf("long EventID must NOT cause ledger_write_error, got %+v", d)
	}
	// Subsequent parentless t3 MUST still be denied!
	t3Dropped := base
	t3Dropped.KeyParts.LogicalTurn = "t3"
	t3Dropped.EventID = "ev4"
	t3Dropped.ContentFP = "v3"
	if d := l.EvaluateAndRecord(t3Dropped); d.Allow {
		t.Fatalf("parentless t3 MUST NOT grant 3rd block: %+v", d)
	}
}

func TestLedgerC2WriteFailurePreservesActiveScope(t *testing.T) {
	if os.Getenv("XZHI_FSIZE_HELPER") == "1" {
		var rl syscall.Rlimit
		rl.Cur = 100
		rl.Max = 100
		_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &rl)
		l, err := NewLedger(os.Getenv("XZHI_LEDGER_DIR"), os.Getenv("XZHI_LEDGER_REPO"))
		if err != nil {
			os.Exit(9)
		}
		d := l.EvaluateAndRecord(ContinueRequest{
			KeyParts: LedgerKeyParts{
				RepoRoot: os.Getenv("XZHI_LEDGER_REPO"), Worktree: os.Getenv("XZHI_LEDGER_REPO"),
				Client: "claude", SessionID: "s-c2", AgentID: "a1", LogicalTurn: "t3",
			},
			ParentTurnID:   "t2",
			StopHookActive: true,
			EventID:        "ev3-fsize",
			ContentFP:      "v3",
			ErrorFP:        "e3",
			MaxRetries:     2,
			Retryable:      true,
			AttributionOK:  true,
		})
		if !d.Allow && d.DenyReason == "ledger_write_error" {
			os.Exit(11)
		}
		os.Exit(12)
	}

	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger-c2")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-c2", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("t1 expected allow, got %+v", d)
	}
	t2 := base
	t2.KeyParts.LogicalTurn = "t2"
	t2.ParentTurnID = "t1"
	t2.StopHookActive = true
	t2.EventID = "ev2"
	t2.ContentFP = "v2"
	if d := l.EvaluateAndRecord(t2); !d.Allow {
		t.Fatalf("t2 expected allow, got %+v", d)
	}
	// Run t3 in subprocess under RLIMIT_FSIZE=100 -> must fail with ledger_write_error.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=TestLedgerC2WriteFailurePreservesActiveScope")
	cmd.Env = append(os.Environ(),
		"XZHI_FSIZE_HELPER=1",
		"XZHI_LEDGER_DIR="+ledgerDir,
		"XZHI_LEDGER_REPO="+repo,
	)
	runErr := cmd.Run()
	if ee, ok := runErr.(*exec.ExitError); !ok || ee.ExitCode() != 11 {
		t.Fatalf("expected helper exit 11 (ledger_write_error), got err=%v", runErr)
	}
	// After recovery, BOTH parented and parentless t3 MUST be denied (ZERO 3rd block!).
	t3NoParent := base
	t3NoParent.KeyParts.LogicalTurn = "t3"
	t3NoParent.EventID = "ev3-recover-noparent"
	t3NoParent.ContentFP = "v3"
	if d := l.EvaluateAndRecord(t3NoParent); d.Allow {
		t.Fatalf("C2: parentless t3 after write failure MUST NOT grant 3rd block: %+v", d)
	}
	t3WithParent := t3NoParent
	t3WithParent.ParentTurnID = "t2"
	t3WithParent.StopHookActive = true
	t3WithParent.EventID = "ev3-recover-parent"
	if d := l.EvaluateAndRecord(t3WithParent); d.Allow || d.DenyReason != "max_retries_exceeded" {
		t.Fatalf("C2: parented t3 after write failure MUST return max_retries_exceeded, got %+v", d)
	}
}

func TestLedgerC3BothOrdersRaceAndConflictFreezesWholeScope(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-c3", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}

	// Order 1: parentless t2 arrives FIRST while t1 is active -> denied missing_parent_budget, never creates 2nd root!
	l1, err := NewLedger(filepath.Join(t.TempDir(), "order1"), repo)
	if err != nil {
		t.Fatal(err)
	}
	if d := l1.EvaluateAndRecord(base); !d.Allow || d.RetriesUsed != 1 {
		t.Fatalf("t1 expected allow(1), got %+v", d)
	}
	t2NoParent := base
	t2NoParent.KeyParts.LogicalTurn = "t2"
	t2NoParent.EventID = "ev2a"
	t2NoParent.ContentFP = "v2"
	if d := l1.EvaluateAndRecord(t2NoParent); d.Allow || d.DenyReason != "missing_parent_budget" {
		t.Fatalf("parentless unknown t2 during active t1 must be denied missing_parent_budget, got %+v", d)
	}
	t2WithParent := t2NoParent
	t2WithParent.ParentTurnID = "t1"
	t2WithParent.StopHookActive = true
	t2WithParent.EventID = "ev2b"
	if d := l1.EvaluateAndRecord(t2WithParent); !d.Allow || d.RetriesUsed != 2 {
		t.Fatalf("parented t2 expected allow(2), got %+v", d)
	}
	// Verify t3(parent=t2), t3(no parent), t1, and t4(parent=t1) ALL denied!
	t3P := base
	t3P.KeyParts.LogicalTurn = "t3"
	t3P.ParentTurnID = "t2"
	t3P.StopHookActive = true
	t3P.EventID = "ev3a"
	t3P.ContentFP = "v3"
	t3N := t3P
	t3N.ParentTurnID = ""
	t3N.StopHookActive = false
	t3N.EventID = "ev3b"
	t1Again := base
	t1Again.StopHookActive = true
	t1Again.EventID = "ev1b"
	t1Again.ContentFP = "v4"
	t4P := base
	t4P.KeyParts.LogicalTurn = "t4"
	t4P.ParentTurnID = "t1"
	t4P.StopHookActive = true
	t4P.EventID = "ev4a"
	t4P.ContentFP = "v4"
	for name, req := range map[string]ContinueRequest{"t3P": t3P, "t3N": t3N, "t1Again": t1Again, "t4P": t4P} {
		if d := l1.EvaluateAndRecord(req); d.Allow {
			t.Fatalf("C3 order1: %s MUST NOT grant 3rd block: %+v", name, d)
		}
	}

	// Conflicting parent binding (parent not in active scope) freezes ENTIRE scope (including t1 and t4->t1)!
	lc, err := NewLedger(filepath.Join(t.TempDir(), "conflict"), repo)
	if err != nil {
		t.Fatal(err)
	}
	if d := lc.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("t1 expected allow, got %+v", d)
	}
	badBind := base
	badBind.KeyParts.LogicalTurn = "t2"
	badBind.ParentTurnID = "unknown-other-root"
	badBind.StopHookActive = true
	badBind.EventID = "ev-bad"
	badBind.ContentFP = "v2"
	if d := lc.EvaluateAndRecord(badBind); d.Allow || d.DenyReason != "conflicting_turn_binding" {
		t.Fatalf("expected conflicting_turn_binding, got %+v", d)
	}
	// Now t1 AND t4->t1 MUST BOTH be frozen with conflicting_turn_binding!
	if d := lc.EvaluateAndRecord(t1Again); d.Allow || d.DenyReason != "conflicting_turn_binding" {
		t.Fatalf("C3: t1 MUST be frozen after scope conflict, got %+v", d)
	}
	if d := lc.EvaluateAndRecord(t4P); d.Allow || d.DenyReason != "conflicting_turn_binding" {
		t.Fatalf("C3: t4->t1 MUST be frozen after scope conflict, got %+v", d)
	}
	if err := lc.ClearWithParent(base.KeyParts, ""); err == nil {
		t.Fatal("C4: ClearWithParent must refuse to delete conflict-frozen scope")
	}

	// Concurrent race: parented vs parentless t2 -> total blocks MUST stay <= 2 across entire chain.
	lr, err := NewLedger(filepath.Join(t.TempDir(), "race"), repo)
	if err != nil {
		t.Fatal(err)
	}
	if d := lr.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("race t1 expected allow, got %+v", d)
	}
	blocks := 1
	var wg sync.WaitGroup
	res := make([]ContinueDecision, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		r := t2WithParent
		r.EventID = "r-with-parent"
		res[0] = lr.EvaluateAndRecord(r)
	}()
	go func() {
		defer wg.Done()
		r := t2NoParent
		r.EventID = "r-no-parent"
		res[1] = lr.EvaluateAndRecord(r)
	}()
	wg.Wait()
	for _, d := range res {
		if d.Allow {
			blocks++
		}
	}
	for _, req := range []ContinueRequest{t3P, t3N, t1Again, t4P} {
		if d := lr.EvaluateAndRecord(req); d.Allow {
			blocks++
		}
	}
	if blocks > 2 {
		t.Fatalf("C3 race: expected total blocks <= 2, got %d (t2=%+v)", blocks, res)
	}
}

func TestLedgerSweepExpiredHoldsStrictScopeLock(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger-sweep")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-ttl", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("expected allow, got %+v", d)
	}
	// Plant invalid filename (legacy / forged lock) -> SweepExpired MUST ignore it.
	_ = os.WriteFile(filepath.Join(ledgerDir, "scope-.state.json"), []byte(`{}`), 0o600)

	l.LockTimeout = 80 * time.Millisecond
	l.Now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	lockPath := filepath.Join(ledgerDir, sessionScopeLockName(normalizeKeyParts(base.KeyParts)))
	lf, err := os.OpenFile(lockPath, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		t.Fatal(err)
	}
	removedLocked, err := l.SweepExpired()
	if err != nil || removedLocked != 0 {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
		t.Fatalf("SweepExpired MUST NOT delete while ScopeLock is held, got %d err=%v", removedLocked, err)
	}
	_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
	_ = lf.Close()

	removed, err := l.SweepExpired()
	if err != nil || removed != 1 {
		t.Fatalf("expected exactly 1 valid expired record removed after unlock, got %d err=%v", removed, err)
	}
}

func TestLedgerCorruptSemanticsAndBlankClearRejected(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger-p1")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-p1", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("expected allow, got %+v", d)
	}
	statePath := filepath.Join(ledgerDir, sessionScopeStateName(normalizeKeyParts(base.KeyParts)))
	origBytes, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var origMap map[string]any
	if err := json.Unmarshal(origBytes, &origMap); err != nil {
		t.Fatal(err)
	}
	t1Key := origMap["root_turn_key"].(string)

	// Each semantic corruption MUST be rejected with corrupt_ledger_record on Evaluate AND Clear!
	corruptions := map[string]func(m map[string]any){
		"null_bound_turn":       func(m map[string]any) { m["bound_turns"] = []any{t1Key, nil} },
		"nonhex_bound_turn":     func(m map[string]any) { m["bound_turns"] = []any{t1Key, "not-hex"} },
		"duplicate_bound_turn":  func(m map[string]any) { m["bound_turns"] = []any{t1Key, t1Key} },
		"bad_last_event_digest": func(m map[string]any) { m["last_event_digest"] = "!" },
		"bad_root_turn_key": func(m map[string]any) {
			m["root_turn_key"] = "bad-root"
			m["bound_turns"] = []any{"bad-root", t1Key}
		},
		"bad_revision": func(m map[string]any) { m["revision"] = "not-a-rev" },
	}
	for name, mutate := range corruptions {
		cp := make(map[string]any, len(origMap))
		for k, v := range origMap {
			cp[k] = v
		}
		mutate(cp)
		raw, _ := json.Marshal(cp)
		_ = os.WriteFile(statePath, raw, 0o600)
		req := base
		req.EventID = "ev-" + name
		req.ContentFP = "v2-" + name
		if d := l.EvaluateAndRecord(req); d.Allow || d.DenyReason != "corrupt_ledger_record" {
			t.Fatalf("P1-1 %s: expected corrupt_ledger_record, got %+v", name, d)
		}
		if cErr := l.ClearWithParent(base.KeyParts, ""); cErr == nil {
			t.Fatalf("P1-1 %s: ClearWithParent must refuse corrupt state", name)
		}
	}

	// Restore valid state; verify blank turn_id with known parent t1 is REJECTED by Clear (P1-2)!
	_ = os.WriteFile(statePath, origBytes, 0o600)
	blankParts := base.KeyParts
	blankParts.LogicalTurn = "   "
	if err := l.ClearWithParent(blankParts, "t1"); err == nil {
		t.Fatal("P1-2: blank LogicalTurn with known parent t1 MUST NOT clear scope")
	}

	// Verify ClearIfRevisionMatches rejects stale revision AND succeeds on matching revision.
	snap := l.Snapshot(t.Context(), base.KeyParts)
	if snap.Status != SnapshotPresent {
		t.Fatalf("expected SnapshotPresent, got %+v", snap)
	}
	if err := l.ClearIfRevisionMatches(t.Context(), base.KeyParts, "", "00000000000000000000000000000000"); err != ErrStaleRevision {
		t.Fatalf("expected ErrStaleRevision, got %v", err)
	}
	if err := l.ClearIfRevisionMatches(t.Context(), base.KeyParts, "", snap.Revision); err != nil {
		t.Fatalf("expected ClearIfRevisionMatches to succeed on exact revision, got %v", err)
	}
}

func TestLedgerVerifyCleanAndWhitespaceParentAndDotDotCWD(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger-r7")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-r7", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("expected allow, got %+v", d)
	}
	// P2: whitespace-only parent_turn_id rejected consistently in Evaluate and Clear!
	wsParent := base
	wsParent.ParentTurnID = "   "
	if d := l.EvaluateAndRecord(wsParent); d.Allow || d.DenyReason != "missing_parent_turn_id" {
		t.Fatalf("P2: expected missing_parent_turn_id in Evaluate, got %+v", d)
	}
	if err := l.ClearWithParent(base.KeyParts, "   "); err == nil {
		t.Fatal("P2: expected missing_parent_turn_id in Clear")
	}

	// P0-2: ClearIfRevisionMatchesAndVerify MUST keep state when verifyClean returns false!
	snap := l.Snapshot(t.Context(), base.KeyParts)
	if snap.Status != SnapshotPresent {
		t.Fatalf("expected SnapshotPresent, got %+v", snap)
	}
	if err := l.ClearIfRevisionMatchesAndVerify(t.Context(), base.KeyParts, "", snap.Revision, func(context.Context) bool { return false }); err != ErrDirtyRecheck {
		t.Fatalf("P0-2: expected ErrDirtyRecheck when recheck fails, got %v", err)
	}
	if snapAfter := l.Snapshot(t.Context(), base.KeyParts); snapAfter.Status != SnapshotPresent || snapAfter.Revision != snap.Revision {
		t.Fatalf("P0-2: state must remain intact after ErrDirtyRecheck, got %+v", snapAfter)
	}
	if err := l.ClearIfRevisionMatchesAndVerify(t.Context(), base.KeyParts, "", snap.Revision, func(context.Context) bool { return true }); err != nil {
		t.Fatalf("P0-2: expected delete when recheck confirms clean, got %v", err)
	}

	// P1: cwd containing '..' segments rejected BEFORE Join/Abs/Clean!
	outside := t.TempDir()
	extChild := filepath.Join(outside, "child")
	_ = os.MkdirAll(extChild, 0o700)
	_ = os.MkdirAll(filepath.Join(repo, ".git"), 0o700)
	_ = os.Symlink(extChild, filepath.Join(repo, ".git", "link"))
	for name, badCWD := range map[string]string{
		"missing_dotdot":  filepath.Join(repo, "never") + "/..",
		"abs_link_dotdot": filepath.Join(repo, ".git", "link") + "/..",
		"rel_link_dotdot": ".git/link/..",
	} {
		payload := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1","cwd":"` + badCWD + `"}`
		ev, err := ParseEvent(strings.NewReader(payload), "claude", "stop", repo)
		if err != nil || ev.AttributionCertain || ev.UncertainReason != "cwd_contains_parent_ref" {
			t.Fatalf("P1 %s: expected uncertain (cwd_contains_parent_ref), got %+v err=%v", name, ev, err)
		}
	}
	// P2 in parse.go: whitespace-only parent_turn_id marks AttributionCertain=false.
	evWS, err := ParseEvent(strings.NewReader(`{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1","parent_turn_id":"   ","cwd":"`+repo+`"}`), "claude", "stop", repo)
	if err != nil || evWS.AttributionCertain || evWS.UncertainReason != "missing_parent_turn_id" {
		t.Fatalf("P2: expected uncertain (missing_parent_turn_id), got %+v err=%v", evWS, err)
	}
}

func TestLedgerExpiredTTLFreshTurnClearsWithoutBlocking(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger-ttl-fresh")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	baseTime := time.Now()
	l.Now = func() time.Time { return baseTime }
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-ttl-fresh", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("expected allow, got %+v", d)
	}
	statePath := filepath.Join(ledgerDir, sessionScopeStateName(normalizeKeyParts(base.KeyParts)))

	// Advance beyond the 24h TTL.
	l.Now = func() time.Time { return baseTime.Add(25 * time.Hour) }
	snap := l.Snapshot(t.Context(), base.KeyParts)
	if snap.Status != SnapshotPresent || !revHexRe.MatchString(snap.Revision) {
		t.Fatalf("Snapshot must still report the real revision of an expired record, got %+v", snap)
	}
	freshParts := base.KeyParts
	freshParts.LogicalTurn = "t_new_day"

	// Revision comparison remains strict even for expired records.
	if err := l.ClearIfRevisionMatchesAndVerify(t.Context(), freshParts, "", "00000000000000000000000000000000", func(context.Context) bool { return true }); !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("expected ErrStaleRevision for mismatched revision on expired record, got %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expired state must remain after stale revision refusal: %v", err)
	}

	// Explicit parent continuation must NOT be cleared by the expiry path.
	if err := l.ClearIfRevisionMatchesAndVerify(t.Context(), freshParts, "t1", snap.Revision, func(context.Context) bool { return true }); err == nil || err.Error() != "expired_parent_budget" {
		t.Fatalf("expected expired_parent_budget for explicit parent on expired record, got %v", err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expired state must remain after parent continuation refusal: %v", err)
	}

	// Parentless fresh turn clears the expired record by expiry (no verifyClean needed).
	if err := l.ClearIfRevisionMatchesAndVerify(t.Context(), freshParts, "", snap.Revision, func(context.Context) bool { return false }); err != nil {
		t.Fatalf("expected expired record cleared for parentless fresh turn, got %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expired scope state must be removed, stat err=%v", err)
	}
}

func TestLedgerExpiredTTLConflictNotCleared(t *testing.T) {
	repo, _ := filepath.EvalSymlinks(t.TempDir())
	ledgerDir := filepath.Join(t.TempDir(), "ledger-ttl-conflict")
	l, err := NewLedger(ledgerDir, repo)
	if err != nil {
		t.Fatal(err)
	}
	baseTime := time.Now()
	l.Now = func() time.Time { return baseTime }
	base := ContinueRequest{
		KeyParts:      LedgerKeyParts{RepoRoot: repo, Worktree: repo, Client: "claude", SessionID: "s-ttl-conflict", AgentID: "a1", LogicalTurn: "t1"},
		EventID:       "ev1",
		ContentFP:     "v1",
		ErrorFP:       "e1",
		MaxRetries:    2,
		Retryable:     true,
		AttributionOK: true,
	}
	if d := l.EvaluateAndRecord(base); !d.Allow {
		t.Fatalf("expected allow, got %+v", d)
	}
	conflict := base
	conflict.KeyParts.LogicalTurn = "tx"
	conflict.ParentTurnID = "unrelated-parent"
	conflict.StopHookActive = true
	conflict.EventID = "ev-x"
	conflict.ContentFP = "v2-x"
	if d := l.EvaluateAndRecord(conflict); d.Allow || d.DenyReason != "conflicting_turn_binding" {
		t.Fatalf("expected conflict freeze, got %+v", d)
	}
	statePath := filepath.Join(ledgerDir, sessionScopeStateName(normalizeKeyParts(base.KeyParts)))

	l.Now = func() time.Time { return baseTime.Add(25 * time.Hour) }
	freshParts := base.KeyParts
	freshParts.LogicalTurn = "t_new_day"
	if err := l.ClearWithParent(freshParts, ""); err == nil {
		t.Fatal("expired conflict-blocked record MUST NOT be cleared")
	}
	snap := l.Snapshot(t.Context(), freshParts)
	if snap.Status != SnapshotPresent {
		t.Fatalf("expected expired conflict record still present, got %+v", snap)
	}
	if err := l.ClearIfRevisionMatchesAndVerify(t.Context(), freshParts, "", snap.Revision, func(context.Context) bool { return true }); err == nil {
		t.Fatal("expired conflict-blocked record MUST NOT be cleared even with matching revision")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expired conflict state must remain on disk: %v", err)
	}
}

func TestPostToolUseCWDValidationBothClients(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	extChild := filepath.Join(outside, "a", "b")
	if err := os.MkdirAll(extChild, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extChild, filepath.Join(repo, ".git", "link")); err != nil {
		t.Fatal(err)
	}

	dotDotCases := map[string]string{
		"abs_link_dotdot":    filepath.Join(repo, ".git", "link") + "/../..",
		"abs_link_parent":    filepath.Join(repo, ".git", "link") + "/..",
		"rel_link_dotdot":    ".git/link/../..",
		"rel_missing_dotdot": "never/..",
		"abs_missing_dotdot": filepath.Join(repo, "never") + "/..",
		"backslash_dotdot":   `sub\..\..`,
	}
	otherCases := map[string]struct {
		cwd    string
		reason string
	}{
		"missing_dir":             {filepath.Join(repo, "never"), "cwd_not_existing_dir"},
		"rel_missing_dir":         {"never", "cwd_not_existing_dir"},
		"file_not_dir":            {filepath.Join(repo, "bad.json"), "cwd_not_existing_dir"},
		"escape_symlink":          {filepath.Join(repo, ".git", "link"), "cwd_outside_repo"},
		"escape_relative_symlink": {".git/link", "cwd_outside_repo"},
		"outside_abs":             {outside, "cwd_outside_repo"},
	}

	for _, client := range []string{"claude", "codex"} {
		build := func(cwd string) string {
			var payload map[string]any
			if client == "claude" {
				payload = map[string]any{
					"hook_event_name": "PostToolUse",
					"tool_name":       "Edit",
					"cwd":             cwd,
					"tool_input":      map[string]any{"file_path": "bad.json"},
				}
			} else {
				patch := "*** Begin Patch\n*** Update File: bad.json\n@@\n+x\n*** End Patch\n"
				payload = map[string]any{
					"hook_event_name": "PostToolUse",
					"tool_name":       "apply_patch",
					"cwd":             cwd,
					"tool_input":      map[string]any{"command": patch},
				}
			}
			b, _ := json.Marshal(payload)
			return string(b)
		}
		checkEvent := func(name, cwd, wantReason string) {
			t.Helper()
			ev, err := ParseEvent(strings.NewReader(build(cwd)), client, "post-tool", repo)
			if err != nil {
				t.Fatalf("%s/%s: unexpected err %v", client, name, err)
			}
			if ev.AttributionCertain || ev.UncertainReason != wantReason {
				t.Fatalf("%s/%s cwd=%q: expected uncertain %q, got %+v", client, name, cwd, wantReason, ev)
			}
			if len(ev.FileTargets) != 0 {
				t.Fatalf("%s/%s cwd=%q: must not parse relative targets on early uncertain exit, got %+v", client, name, cwd, ev.FileTargets)
			}
		}
		for name, cwd := range dotDotCases {
			checkEvent(name, cwd, "cwd_contains_parent_ref")
		}
		for name, tc := range otherCases {
			checkEvent(name, tc.cwd, tc.reason)
		}
	}
}
