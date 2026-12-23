//go:build unix

package check

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestStopSnapshotLockTimeoutNeverFallsThroughToBlock(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"},"agent_hooks":{"allow_continue":true,"stop_max_retries":2,"total_timeout_seconds":5,"step_timeout_seconds":2}}`), 0o600)
	ledgerDir := filepath.Join(t.TempDir(), "ledger")

	badFile := filepath.Join(repo, "bad.json")
	_ = os.WriteFile(badFile, []byte("{v1"), 0o644)
	p1 := `{"hook_event_name":"Stop","session_id":"s-to","turn_id":"t1","tool_use_id":"e1","cwd":"` + repo + `"}`
	out1 := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: repo, CallerCWD: repo, ConfigPath: cfgPath,
		LedgerDir: ledgerDir, Stdin: strings.NewReader(p1),
	})
	if !strings.Contains(string(out1.JSON), `"decision":"block"`) {
		t.Fatalf("expected t1 block, got %s", out1.JSON)
	}

	// Find the single scope lock file and hold it for 2.25s (exceeds Ledger's 2s LockTimeout,
	// while total Stop budget of 5s is still alive!).
	entries, err := os.ReadDir(ledgerDir)
	if err != nil {
		t.Fatal(err)
	}
	var lockPath string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") {
			lockPath = filepath.Join(ledgerDir, e.Name())
		}
	}
	if lockPath == "" {
		t.Fatal("expected scope lock file")
	}
	lf, err := os.OpenFile(lockPath, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lf.Close()
		t.Fatal(err)
	}
	go func() {
		time.Sleep(2250 * time.Millisecond)
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
	}()

	_ = os.WriteFile(badFile, []byte("{v2"), 0o644)
	p2 := `{"hook_event_name":"Stop","session_id":"s-to","turn_id":"t2","parent_turn_id":"t1","stop_hook_active":true,"tool_use_id":"e2","cwd":"` + repo + `"}`
	out2 := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: repo, CallerCWD: repo, ConfigPath: cfgPath,
		LedgerDir: ledgerDir, Stdin: strings.NewReader(p2),
	})
	if strings.Contains(string(out2.JSON), `"decision":"block"`) || !strings.Contains(string(out2.JSON), "lock_timeout") {
		t.Fatalf("R7 P0-1: Snapshot lock_timeout MUST NOT fall through to block, got %s", out2.JSON)
	}
}
