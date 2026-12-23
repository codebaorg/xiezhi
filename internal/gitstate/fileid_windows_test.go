//go:build windows

package gitstate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsFileIdentityStableAndDistinct(t *testing.T) {
	dir := t.TempDir()
	p1 := filepath.Join(dir, "a.txt")
	p2 := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(p1, []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p2, []byte("same"), 0o600); err != nil {
		t.Fatal(err)
	}

	f1a, err := os.Open(p1)
	if err != nil {
		t.Fatal(err)
	}
	defer f1a.Close()
	fi1a, err := f1a.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id1a, err := fileIdentityFromFile(f1a, fi1a)
	if err != nil {
		t.Fatalf("fileIdentityFromFile(f1a) failed: %v", err)
	}
	if id1a == (fileID{}) {
		t.Fatal("expected non-zero fileID")
	}

	f1b, err := os.Open(p1)
	if err != nil {
		t.Fatal(err)
	}
	defer f1b.Close()
	fi1b, err := f1b.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id1b, err := fileIdentityFromFile(f1b, fi1b)
	if err != nil {
		t.Fatalf("fileIdentityFromFile(f1b) failed: %v", err)
	}
	if id1a != id1b {
		t.Fatalf("expected identical fileID for same file, got %+v vs %+v", id1a, id1b)
	}

	f2, err := os.Open(p2)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	fi2, err := f2.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id2, err := fileIdentityFromFile(f2, fi2)
	if err != nil {
		t.Fatalf("fileIdentityFromFile(f2) failed: %v", err)
	}
	if id1a == id2 {
		t.Fatalf("expected distinct fileID for different files, both %+v", id1a)
	}

	// nil handle must fail closed rather than returning zero fileID{}.
	if _, err := fileIdentityFromFile(nil, nil); err == nil {
		t.Fatal("expected error for nil file handle")
	}
}
