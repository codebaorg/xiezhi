package fixcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

func fixTestSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestFixRejectsEmptyTargetsCrossPlatform(t *testing.T) {
	res := Run(context.Background(), Options{RepoPath: t.TempDir()})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "target_files_required" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestFixValidateRawPathSyntaxCrossPlatform(t *testing.T) {
	bad := []string{
		"",
		"a/../b.java",
		"./Foo.java",
		"Foo\x00.java",
		"Foo\n.java",
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, `\\server\share\a.java`, `\\.\pipe\x`, `C:rel.java`, `CON.java`, `a.java:ads`)
	} else {
		bad = append(bad, `a\b.java`)
	}
	for _, p := range bad {
		if err := validateRawPathSyntax(p); err == nil {
			t.Fatalf("expected error for raw path %q", p)
		}
	}
}

func TestFixResolveFromManifestCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	jreHome := filepath.Join(dir, "jre-21")
	binDir := filepath.Join(jreHome, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	javaBin := filepath.Join(binDir, safeio.ExeName("java"))
	badJavaBin := filepath.Join(binDir, safeio.ExeName("javac"))
	jarPath := filepath.Join(dir, "spotless-cli.jar")
	javaBytes := []byte("java-stub")
	jarBytes := []byte("jar-stub")

	if err := os.WriteFile(javaBin, javaBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badJavaBin, javaBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jarPath, jarBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	writeM := func(name string, jPath, jSHA, sPath, sSHA string) string {
		p := filepath.Join(dir, name)
		b, err := json.Marshal(map[string]any{
			"schema_version": 1,
			"tools": map[string]any{
				"rule_runner_jdk": map[string]any{"version": "21.0.5", "path": jPath, "sha256": jSHA},
				"spotless_cli":    map[string]any{"version": "1.0.0", "path": sPath, "sha256": sSHA},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	okManifest := writeM("ok.json", javaBin, fixTestSHA(javaBytes), jarPath, fixTestSHA(jarBytes))
	gotJRE, gotJar, err := resolveFromManifest(okManifest)
	if err != nil {
		t.Fatalf("resolveFromManifest(ok): %v", err)
	}
	if gotJRE != jreHome || gotJar != jarPath {
		t.Fatalf("got (%q, %q) want (%q, %q)", gotJRE, gotJar, jreHome, jarPath)
	}

	badBaseManifest := writeM("bad-base.json", badJavaBin, fixTestSHA(javaBytes), jarPath, fixTestSHA(jarBytes))
	if _, _, err := resolveFromManifest(badBaseManifest); err == nil || !strings.Contains(err.Error(), "rule_runner_jdk") {
		t.Fatalf("expected java basename rejection, got %v", err)
	}

	tamperedManifest := writeM("tampered.json", javaBin, strings.Repeat("0", 64), jarPath, fixTestSHA(jarBytes))
	if _, _, err := resolveFromManifest(tamperedManifest); err == nil {
		t.Fatalf("expected tampered digest rejection, got nil")
	}
}
