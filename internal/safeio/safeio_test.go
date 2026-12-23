package safeio

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAndRootPrimitives(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(filePath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := OpenNoFollowRead(filePath)
	if err != nil {
		t.Fatalf("OpenNoFollowRead failed: %v", err)
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(data) != "hello" {
		t.Fatalf("unexpected content %q err=%v", data, err)
	}

	f2, err := OpenNoFollowReadNonBlock(filePath)
	if err != nil {
		t.Fatalf("OpenNoFollowReadNonBlock failed: %v", err)
	}
	_ = f2.Close()

	if _, err := OpenNoFollowRead(filepath.Join(dir, "missing.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}

	df, err := OpenNoFollowDir(dir)
	if err != nil {
		t.Fatalf("OpenNoFollowDir failed: %v", err)
	}
	if fi, sErr := df.Stat(); sErr != nil || !fi.IsDir() {
		_ = df.Close()
		t.Fatalf("expected directory from OpenNoFollowDir, got %v err=%v", fi, sErr)
	}
	_ = df.Close()

	createdPath := filepath.Join(dir, "created.txt")
	cf, err := OpenExclusiveCreate(createdPath, 0o600)
	if err != nil {
		t.Fatalf("OpenExclusiveCreate failed: %v", err)
	}
	_, _ = cf.WriteString("new")
	_ = cf.Close()
	if _, err := OpenExclusiveCreate(createdPath, 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected ErrExist on second exclusive create, got %v", err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	rf, err := RootOpenNoFollowRead(root, "sample.txt")
	if err != nil {
		t.Fatalf("RootOpenNoFollowRead failed: %v", err)
	}
	_ = rf.Close()

	ef, err := RootOpenExclusiveCreate(root, "root-created.txt", 0o600)
	if err != nil {
		t.Fatalf("RootOpenExclusiveCreate failed: %v", err)
	}
	_ = ef.Close()
	if _, err := RootOpenExclusiveCreate(root, "root-created.txt", 0o600); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected ErrExist for RootOpenExclusiveCreate, got %v", err)
	}

	rwf, err := RootOpenNoFollowReadWrite(root, "rw.lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("RootOpenNoFollowReadWrite failed: %v", err)
	}
	_ = rwf.Close()
	if tf, err := RootOpenNoFollowReadWrite(root, "rw.lock", os.O_RDWR|os.O_TRUNC, 0o600); err == nil {
		_ = tf.Close()
		t.Fatal("expected RootOpenNoFollowReadWrite to reject O_TRUNC")
	} else if !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for O_TRUNC, got %v", err)
	}

	if IsSymlinkError(nil) {
		t.Fatal("IsSymlinkError(nil) must be false")
	}
	if !IsSymlinkError(ErrSymlinkOrReparse) {
		t.Fatal("IsSymlinkError(ErrSymlinkOrReparse) must be true")
	}
	if IsReparsePoint(nil) {
		t.Fatal("IsReparsePoint(nil) must be false")
	}
}
