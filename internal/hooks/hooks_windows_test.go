//go:build windows

package hooks

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWindowsLockFileExContentionAndNoDeleteShare(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	lockName := "scope-test.lock"
	lockPath := filepath.Join(dir, lockName)

	f1, err := openLockFileNoDeleteShare(dir, root, lockName)
	if err != nil {
		t.Fatalf("openLockFileNoDeleteShare failed: %v", err)
	}
	if err := tryLockExclusive(f1); err != nil {
		_ = f1.Close()
		t.Fatalf("first tryLockExclusive failed: %v", err)
	}

	// Second handle must see errWouldBlock while f1 holds the lock.
	f2, err := openLockFileNoDeleteShare(dir, root, lockName)
	if err != nil {
		_ = unlockFile(f1)
		_ = f1.Close()
		t.Fatalf("second openLockFileNoDeleteShare failed: %v", err)
	}
	if err := tryLockExclusive(f2); !errors.Is(err, errWouldBlock) {
		_ = f2.Close()
		_ = unlockFile(f1)
		_ = f1.Close()
		t.Fatalf("expected errWouldBlock, got %v", err)
	}
	_ = f2.Close()

	// Deleting the lock file must fail because FILE_SHARE_DELETE is omitted.
	if err := os.Remove(lockPath); err == nil {
		_ = unlockFile(f1)
		_ = f1.Close()
		t.Fatal("expected os.Remove to fail while lock handle without FILE_SHARE_DELETE is open")
	}

	if err := unlockFile(f1); err != nil {
		_ = f1.Close()
		t.Fatalf("unlockFile failed: %v", err)
	}
	_ = f1.Close()

	// After close, lock can be acquired again and file can be removed once closed.
	f3, err := openLockFileNoDeleteShare(dir, root, lockName)
	if err != nil {
		t.Fatalf("reopen after unlock failed: %v", err)
	}
	if err := tryLockExclusive(f3); err != nil {
		_ = f3.Close()
		t.Fatalf("tryLockExclusive after unlock failed: %v", err)
	}
	_ = unlockFile(f3)
	_ = f3.Close()
	if err := os.Remove(lockPath); err != nil {
		t.Fatalf("expected os.Remove to succeed after lock close, got %v", err)
	}
}

func TestWindowsNewLedgerSecondStartAllowed(t *testing.T) {
	repo := t.TempDir()
	ledgerDir := filepath.Join(t.TempDir(), "ledger")
	if _, err := NewLedger(ledgerDir, repo); err != nil {
		t.Fatalf("first NewLedger failed: %v", err)
	}
	if _, err := NewLedger(ledgerDir, repo); err != nil {
		t.Fatalf("second NewLedger must not falsely fail ledger_dir_not_private: %v", err)
	}
}

func TestWindowsNewLedgerRejectsPublicACL(t *testing.T) {
	repo := t.TempDir()
	pubDir := filepath.Join(t.TempDir(), "public-ledger")
	if err := os.MkdirAll(pubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Grant Everyone (S-1-1-0) modify rights; NewLedger must reject it.
	cmd := exec.Command("icacls", pubDir, "/grant", "*S-1-1-0:(OI)(CI)M")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("icacls failed: %v (%s)", err, string(out))
	}
	if _, err := NewLedger(pubDir, repo); err == nil || err.Error() != "ledger_dir_not_private" {
		t.Fatalf("expected ledger_dir_not_private for Everyone-writable dir, got %v", err)
	}
}

func TestWindowsNewLedgerRejectsPublicParentACL(t *testing.T) {
	repo := t.TempDir()
	parent := filepath.Join(t.TempDir(), "public-parent")
	child := filepath.Join(parent, "private-ledger")
	if err := os.MkdirAll(child, 0o700); err != nil {
		t.Fatal(err)
	}
	// Make parent modifiable by Everyone while child drops inherited ACEs so
	// only the parent check can catch rename/delete replacement risk.
	if out, err := exec.Command("icacls", parent, "/grant", "*S-1-1-0:(OI)(CI)M").CombinedOutput(); err != nil {
		t.Fatalf("icacls parent failed: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("icacls", child, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F").CombinedOutput(); err != nil {
		t.Fatalf("icacls child failed: %v (%s)", err, string(out))
	}
	if _, err := NewLedger(child, repo); err == nil || err.Error() != "ledger_dir_not_private" {
		t.Fatalf("expected ledger_dir_not_private for Everyone-writable parent dir, got %v", err)
	}
}
