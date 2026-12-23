//go:build unix

package fixcmd

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"xiezhi/internal/verdict"
)

func TestParentDirSymlinkFIFOLargeFileAndFilesFromSecurity(t *testing.T) {
	fx := newFixture(t)
	outsideDir := filepath.Join(fx.root, "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "Escape.java"), []byte("class Escape {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(fx.repo, "sub")); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(fx.repo, "Pipe.java")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	bigPath := filepath.Join(fx.repo, "Big.java")
	if err := os.WriteFile(bigPath, make([]byte, MaxSourceFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}

	badList := filepath.Join(fx.root, "bad-list.txt")
	if err := os.WriteFile(badList, []byte("src/../src/main/java/com/example/A.java\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badUTF8List := filepath.Join(fx.root, "bad-utf8.txt")
	if err := os.WriteFile(badUTF8List, []byte{0xff, 0xfe, '\n'}, 0o600); err != nil {
		t.Fatal(err)
	}

	fr := &fakeRunner{}
	cases := []struct {
		name       string
		opts       Options
		wantReason string
	}{
		{"parent dir symlink", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"sub/Escape.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_symlink_forbidden"},
		{"fifo", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"Pipe.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_not_regular_file"},
		{"over 8MiB", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"Big.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_file_too_large"},
		{"files-from traversal", Options{Runner: fr, RepoPath: fx.repo, FilesFrom: badList, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_unsafe_path"},
		{"files-from invalid utf8", Options{Runner: fr, RepoPath: fx.repo, FilesFrom: badUTF8List, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "files_from_invalid_utf8"},
	}
	for _, tc := range cases {
		res := Run(context.Background(), tc.opts)
		if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != tc.wantReason {
			t.Fatalf("%s: expected ERROR/2 reason=%q, got %+v", tc.name, tc.wantReason, res)
		}
	}
	if len(fr.calls) != 0 {
		t.Fatalf("expected zero subprocesses, got %d", len(fr.calls))
	}
}
