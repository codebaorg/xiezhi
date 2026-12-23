//go:build unix

package hooks

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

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
