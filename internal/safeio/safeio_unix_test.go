//go:build unix

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestUnixSymlinkFIFOAndExclusiveCreate(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	lfi, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if !IsReparsePoint(lfi) {
		t.Fatal("expected IsReparsePoint to return true for symlink")
	}
	if _, err := OpenNoFollowRead(link); !IsSymlinkError(err) {
		t.Fatalf("expected symlink error for OpenNoFollowRead, got %v", err)
	}
	if _, err := OpenNoFollowReadNonBlock(link); !IsSymlinkError(err) {
		t.Fatalf("expected symlink error for OpenNoFollowReadNonBlock, got %v", err)
	}
	if _, err := OpenExclusiveCreate(link, 0o600); !errors.Is(err, os.ErrExist) && !IsSymlinkError(err) {
		t.Fatalf("expected ErrExist or symlink error for OpenExclusiveCreate on symlink, got %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if f, err := RootOpenNoFollowRead(root, "link.txt"); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenNoFollowRead to reject symlink")
	} else if !IsSymlinkError(err) && !strings.Contains(err.Error(), "path escapes from parent") {
		t.Fatalf("expected symlink/escape error for RootOpenNoFollowRead, got %v", err)
	}
	if f, err := RootOpenNoFollowReadWrite(root, "link.txt", os.O_CREATE|os.O_RDWR, 0o600); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenNoFollowReadWrite to reject symlink")
	} else if !IsSymlinkError(err) && !strings.Contains(err.Error(), "path escapes from parent") {
		t.Fatalf("expected symlink/escape error for RootOpenNoFollowReadWrite, got %v", err)
	}
	if f, err := RootOpenExclusiveCreate(root, "link.txt", 0o600); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenExclusiveCreate to reject symlink")
	} else if !errors.Is(err, os.ErrExist) && !IsSymlinkError(err) && !strings.Contains(err.Error(), "path escapes from parent") {
		t.Fatalf("expected ErrExist/symlink/escape error for RootOpenExclusiveCreate on symlink, got %v", err)
	}

	fifo := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		f, err := OpenNoFollowReadNonBlock(fifo)
		if err != nil {
			t.Fatalf("expected non-blocking FIFO open to return promptly, got %v", err)
		}
		fi, sErr := f.Stat()
		_ = f.Close()
		if sErr != nil || fi.Mode().IsRegular() {
			t.Fatalf("expected FIFO mode to be non-regular, got %v err=%v", fi.Mode(), sErr)
		}
	}
}
