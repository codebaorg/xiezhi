package newcmd

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"xiezhi/internal/verdict"
)

func TestNewValidateRawDirPathCrossPlatform(t *testing.T) {
	bad := []string{
		"",
		"a/../b",
		"a/./b",
		"a\x00b",
		"a\nb",
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, `\\server\share\dir`, `\\.\pipe\x`, `C:rel`, `NUL`, `dir `)
	} else {
		bad = append(bad, `a\b`)
	}
	for _, p := range bad {
		if err := validateRawDirPath(p); err == nil {
			t.Fatalf("expected error for %q", p)
		}
	}

	ok := filepath.Join(t.TempDir(), "sample-app")
	if err := validateRawDirPath(ok); err != nil {
		t.Fatalf("expected valid path %q, got %v", ok, err)
	}
}

func TestNewMkdirAllTrackedAndApplyCrossPlatform(t *testing.T) {
	rootPath := "/"
	if runtime.GOOS == "windows" {
		vol := filepath.VolumeName(t.TempDir())
		rootPath = vol + `\`
	}
	if _, err := mkdirAllTracked(rootPath, 0o755); err == nil {
		t.Fatalf("expected root path rejection for %q", rootPath)
	}

	base := t.TempDir()
	nested := filepath.Join(base, "a", "b", "c")
	created, err := mkdirAllTracked(nested, 0o755)
	if err != nil {
		t.Fatalf("mkdirAllTracked(%q): %v", nested, err)
	}
	if len(created) != 3 {
		t.Fatalf("expected 3 created dirs, got %d (%v)", len(created), created)
	}

	outDir := filepath.Join(base, "svc-demo")
	dry := Run(context.Background(), Options{
		OutDir:  outDir,
		Name:    "svc-demo",
		GroupID: "com.example.demo",
		DryRun:  true,
	})
	if dry.Status != verdict.StatusPass || dry.ExitCode != 0 {
		t.Fatalf("dry-run failed: %+v", dry)
	}
	if _, err := os.Lstat(outDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create outDir")
	}

	applied := Run(context.Background(), Options{
		OutDir:  outDir,
		Name:    "svc-demo",
		GroupID: "com.example.demo",
		Apply:   true,
	})
	if applied.Status != verdict.StatusPass || applied.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", applied)
	}
	if _, err := os.Lstat(filepath.Join(outDir, "pom.xml")); err != nil {
		t.Fatalf("pom.xml missing: %v", err)
	}

	again := Run(context.Background(), Options{
		OutDir:  outDir,
		Name:    "svc-demo",
		GroupID: "com.example.demo",
		Apply:   true,
	})
	if again.Status != verdict.StatusError || again.ExitCode != 2 || again.Reason != "out_dir_not_empty" {
		t.Fatalf("expected out_dir_not_empty on second apply, got %+v", again)
	}
}
