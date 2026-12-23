//go:build windows

package hooks

import (
	"errors"
	"os"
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
