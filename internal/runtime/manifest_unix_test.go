//go:build unix

package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestVerifyToolChecksFileAndDigestWithoutEchoingContent(t *testing.T) {
	dir := t.TempDir()
	marker := "SYNTH_FILE_CONTENT_MARKER_161803"
	binPath := filepath.Join(dir, "xzhi")
	if err := os.WriteFile(binPath, []byte(marker), 0o755); err != nil {
		t.Fatal(err)
	}
	good := ToolEntry{Version: "1", Path: binPath, SHA256: testSHA(marker)}
	if err := VerifyTool(good); err != nil {
		t.Fatalf("VerifyTool valid binary failed: %v", err)
	}

	badDigest := ToolEntry{Path: binPath, SHA256: strings.Repeat("0", 64)}
	err := VerifyTool(badDigest)
	if !errors.Is(err, ErrToolDigestMismatch) {
		t.Fatalf("expected ErrToolDigestMismatch, got %v", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Fatalf("file content leaked in error: %v", err)
	}

	if got := VerifyTool(ToolEntry{Path: filepath.Join(dir, "missing"), SHA256: testSHA("x")}); !errors.Is(got, ErrToolNotFound) {
		t.Fatalf("expected ErrToolNotFound, got %v", got)
	}
	if got := VerifyTool(ToolEntry{Path: dir, SHA256: testSHA("x")}); !errors.Is(got, ErrToolNotRegular) {
		t.Fatalf("expected ErrToolNotRegular, got %v", got)
	}
	nonExec := filepath.Join(dir, "tool.bin")
	if err := os.WriteFile(nonExec, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := VerifyTool(ToolEntry{Path: nonExec, SHA256: testSHA("data")}); !errors.Is(got, ErrToolNotExecutable) {
		t.Fatalf("expected ErrToolNotExecutable, got %v", got)
	}
	jarPath := filepath.Join(dir, "tool.jar")
	if err := os.WriteFile(jarPath, []byte("jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := VerifyTool(ToolEntry{Path: jarPath, SHA256: testSHA("jar")}); got != nil {
		t.Fatalf("non-executable .jar should verify as a readable regular file, got %v", got)
	}
	if got := VerifyTool(ToolEntry{Path: "relative/xzhi", SHA256: testSHA("x")}); !errors.Is(got, ErrToolPathInvalid) {
		t.Fatalf("expected ErrToolPathInvalid, got %v", got)
	}
	if got := VerifyTool(ToolEntry{Path: binPath, SHA256: strings.Repeat("A", 64)}); !errors.Is(got, ErrToolDigestInvalid) {
		t.Fatalf("expected ErrToolDigestInvalid, got %v", got)
	}

	// Symlinks (even to a valid binary) must be rejected.
	linkPath := filepath.Join(dir, "xzhi-link")
	if err := os.Symlink(binPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if got := VerifyTool(ToolEntry{Path: linkPath, SHA256: testSHA(marker)}); !errors.Is(got, ErrToolSymlink) {
		t.Fatalf("expected ErrToolSymlink, got %v", got)
	}
	// Traversal paths must be rejected before touching the filesystem.
	for _, badPath := range []string{"/opt/xzhi/../bin/xzhi", `/opt\..\bin/xzhi`, "/opt/./xzhi", "/opt//xzhi"} {
		if got := VerifyTool(ToolEntry{Path: badPath, SHA256: testSHA("x")}); !errors.Is(got, ErrToolPathInvalid) {
			t.Fatalf("path %q: expected ErrToolPathInvalid, got %v", badPath, got)
		}
	}
	// FIFO special file must be rejected without blocking.
	fifoPath := filepath.Join(dir, "tool.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err == nil {
		if got := VerifyTool(ToolEntry{Path: fifoPath, SHA256: testSHA("x")}); !errors.Is(got, ErrToolNotRegular) {
			t.Fatalf("expected ErrToolNotRegular for FIFO, got %v", got)
		}
	}
	// Oversized file (sparse so the test does not allocate 512 MiB).
	hugePath := filepath.Join(dir, "huge-tool")
	hf, err := os.OpenFile(hugePath, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := hf.Truncate(MaxToolFileBytes + 1); err != nil {
		hf.Close()
		t.Fatal(err)
	}
	if err := hf.Close(); err != nil {
		t.Fatal(err)
	}
	if got := VerifyTool(ToolEntry{Path: hugePath, SHA256: strings.Repeat("a", 64)}); !errors.Is(got, ErrToolTooLarge) {
		t.Fatalf("expected ErrToolTooLarge, got %v", got)
	}
	// LoadManifest also rejects symlinks.
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(makeTestManifestJSON(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "manifest.json"), filepath.Join(dir, "manifest-link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifest(filepath.Join(dir, "manifest-link.json")); err == nil {
		t.Fatal("expected symlink manifest to be rejected")
	}
}
