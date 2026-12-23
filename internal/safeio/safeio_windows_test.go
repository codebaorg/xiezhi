//go:build windows

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsDirAndTruncRejections(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(filePath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// File-opening APIs must strictly reject directories on Windows.
	if f, err := OpenNoFollowRead(subDir); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenNoFollowRead to reject directory")
	} else if !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for OpenNoFollowRead(dir), got %v", err)
	}
	if f, err := OpenNoFollowReadNonBlock(subDir); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenNoFollowReadNonBlock to reject directory")
	} else if !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for OpenNoFollowReadNonBlock(dir), got %v", err)
	}
	if f, err := OpenReadNonBlock(subDir); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenReadNonBlock to reject directory")
	} else if !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for OpenReadNonBlock(dir), got %v", err)
	}

	// OpenNoFollowDir must accept directories and reject regular files.
	df, err := OpenNoFollowDir(subDir)
	if err != nil {
		t.Fatalf("OpenNoFollowDir(dir) failed: %v", err)
	}
	_ = df.Close()
	if f, err := OpenNoFollowDir(filePath); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenNoFollowDir to reject regular file")
	} else if !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for OpenNoFollowDir(file), got %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if f, err := RootOpenNoFollowRead(root, "subdir"); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenNoFollowRead to reject directory")
	} else if !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("expected ErrNotRegularFile for RootOpenNoFollowRead(dir), got %v", err)
	}
	if f, err := RootOpenNoFollowRead(root, "missing.txt"); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenNoFollowRead to fail on missing file")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist for RootOpenNoFollowRead(missing), got %v", err)
	}
	if f, err := RootOpenNoFollowReadWrite(root, "sample.txt", os.O_RDWR|os.O_TRUNC, 0o600); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenNoFollowReadWrite to reject O_TRUNC")
	} else if !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for O_TRUNC, got %v", err)
	}
	if f, err := RootOpenNoFollowReadWrite(root, "missing-no-create.txt", os.O_RDWR, 0o600); err == nil {
		_ = f.Close()
		t.Fatal("expected RootOpenNoFollowReadWrite without O_CREATE to fail on missing file")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist without O_CREATE, got %v", err)
	}
}
