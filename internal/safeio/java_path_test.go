package safeio

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestContainsNonASCII(t *testing.T) {
	if ContainsNonASCII("") || ContainsNonASCII(`C:\tools\spotless-cli.jar`) {
		t.Fatal("expected ASCII paths to return false")
	}
	if !ContainsNonASCII(`D:\工具\spotless-cli.jar`) || !ContainsNonASCII("café") {
		t.Fatal("expected non-ASCII strings to return true")
	}
}

func TestStageJavaToolFileForOS(t *testing.T) {
	base := t.TempDir()
	cjkDir := filepath.Join(base, "工具目录")
	asciiTmp := filepath.Join(base, "tmp-ascii")
	cjkTmp := filepath.Join(base, "临时目录")
	for _, d := range []string{cjkDir, asciiTmp, cjkTmp} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cjkJar := filepath.Join(cjkDir, "spotless-cli.jar")
	asciiJar := filepath.Join(asciiTmp, "ascii.jar")
	payload := []byte("fake-jar-bytes-12345")
	if err := os.WriteFile(cjkJar, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asciiJar, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// Non-Windows, ASCII src, and non-ASCII tempDir must all be no-ops.
	if got, staged, err := stageJavaToolFileForOS("darwin", cjkJar, asciiTmp, "spotless-cli.jar", 1024); err != nil || staged || got != cjkJar {
		t.Fatalf("darwin no-op failed: got=%q staged=%v err=%v", got, staged, err)
	}
	if got, staged, err := stageJavaToolFileForOS("windows", asciiJar, asciiTmp, "spotless-cli.jar", 1024); err != nil || staged || got != asciiJar {
		t.Fatalf("ascii src no-op failed: got=%q staged=%v err=%v", got, staged, err)
	}
	if got, staged, err := stageJavaToolFileForOS("windows", cjkJar, cjkTmp, "spotless-cli.jar", 1024); err != nil || staged || got != cjkJar {
		t.Fatalf("non-ascii tempDir no-op failed: got=%q staged=%v err=%v", got, staged, err)
	}

	// Windows non-ASCII src + ASCII tempDir must stage byte-exact copy.
	stagedPath, staged, err := stageJavaToolFileForOS("windows", cjkJar, asciiTmp, "spotless-cli.jar", 1024)
	if err != nil || !staged {
		t.Fatalf("expected staging success, got path=%q staged=%v err=%v", stagedPath, staged, err)
	}
	if ContainsNonASCII(filepath.Base(stagedPath)) || filepath.Dir(stagedPath) != filepath.Join(asciiTmp, "stage") {
		t.Fatalf("unexpected staged path %q", stagedPath)
	}
	gotBytes, err := os.ReadFile(stagedPath)
	if err != nil || string(gotBytes) != string(payload) {
		t.Fatalf("staged bytes mismatch: got=%q err=%v", gotBytes, err)
	}

	// Pre-existing destination must fail (O_EXCL).
	if _, _, err := stageJavaToolFileForOS("windows", cjkJar, asciiTmp, "spotless-cli.jar", 1024); err == nil {
		t.Fatal("expected O_EXCL failure on existing destination")
	}
	// Size cap exceeded must fail and not leave destination file.
	if _, _, err := stageJavaToolFileForOS("windows", cjkJar, asciiTmp, "too-big.jar", 4); err == nil {
		t.Fatal("expected size cap error")
	}
	if _, err := os.Lstat(filepath.Join(asciiTmp, "stage", "too-big.jar")); !os.IsNotExist(err) {
		t.Fatalf("expected oversized staged file removed, stat err=%v", err)
	}
	// Invalid destination names must be rejected.
	for _, bad := range []string{"", ".", "..", "../x.jar", "a/b.jar", `a\b.jar`, "中文.jar"} {
		if _, _, err := stageJavaToolFileForOS("windows", cjkJar, asciiTmp, bad, 1024); err == nil {
			t.Fatalf("expected invalid dstName %q rejected", bad)
		}
	}
	// Symlink source and symlink stage dir must be rejected.
	if runtime.GOOS != "windows" {
		symSrc := filepath.Join(cjkDir, "sym.jar")
		if err := os.Symlink(cjkJar, symSrc); err != nil {
			t.Fatal(err)
		}
		if _, _, err := stageJavaToolFileForOS("windows", symSrc, asciiTmp, "sym.jar", 1024); err == nil {
			t.Fatal("expected symlink src rejected")
		}
		symTmp := filepath.Join(base, "sym-tmp")
		if err := os.MkdirAll(symTmp, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(asciiTmp, "stage"), filepath.Join(symTmp, "stage")); err != nil {
			t.Fatal(err)
		}
		if _, _, err := stageJavaToolFileForOS("windows", cjkJar, symTmp, "ok.jar", 1024); err == nil {
			t.Fatal("expected symlink stage dir rejected")
		}
	}
}
