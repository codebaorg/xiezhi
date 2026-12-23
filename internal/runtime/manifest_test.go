package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func testSHA(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func makeTestManifestJSON(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sha := testSHA("tool")
	tools := []string{"xzhi", "gitleaks", "lefthook", "mvnd", "rule_runner_jdk", "pmd", "spotless_cli", "archunit_runner"}
	var b strings.Builder
	b.WriteString(`{"schema_version":1,"tools":{`)
	for i, name := range tools {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + name + `":{"version":"1.0.0","path":"` + filepath.Join(dir, name) + `","sha256":"` + sha + `"}`)
	}
	b.WriteString(`}}`)
	return b.String()
}

func TestParseManifestValidAndStrict(t *testing.T) {
	raw := makeTestManifestJSON(t)
	m, err := ParseManifest(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if m.SchemaVersion != 1 || len(m.Tools) != 8 {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	entry, ok := m.Tools["rule_runner_jdk"]
	if !ok || entry.Version != "1.0.0" || !filepath.IsAbs(entry.Path) || len(entry.SHA256) != 64 {
		t.Fatalf("unexpected rule_runner_jdk entry: %+v", entry)
	}

	// LoadManifest from disk.
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadManifest(path)
	if err != nil || len(loaded.Tools) != 8 {
		t.Fatalf("LoadManifest failed: %+v err=%v", loaded, err)
	}
	if _, err := LoadManifest(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing manifest file")
	}

	sha := strings.Repeat("a", 64)
	validTool := `"xzhi":{"version":"1","path":"/opt/xzhi/bin/xzhi","sha256":"` + sha + `"}`
	cases := []struct {
		name    string
		raw     string
		wantErr error
	}{
		{"wrong schema", `{"schema_version":2,"tools":{` + validTool + `}}`, ErrManifestSchemaVersion},
		{"missing schema", `{"tools":{` + validTool + `}}`, ErrManifestSchemaVersion},
		{"missing tools", `{"schema_version":1}`, ErrManifestMissingField},
		{"empty tools", `{"schema_version":1,"tools":{}}`, ErrManifestMissingField},
		{"unknown top field", `{"schema_version":1,"extra":true,"tools":{` + validTool + `}}`, ErrManifestInvalid},
		{"unknown tool field", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/xzhi","sha256":"` + sha + `","extra":1}}}`, ErrManifestInvalid},
		{"missing version", `{"schema_version":1,"tools":{"xzhi":{"path":"/opt/xzhi","sha256":"` + sha + `"}}}`, ErrManifestMissingField},
		{"missing path", `{"schema_version":1,"tools":{"xzhi":{"version":"1","sha256":"` + sha + `"}}}`, ErrManifestMissingField},
		{"missing sha", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/xzhi"}}}`, ErrManifestMissingField},
		{"relative path", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"bin/xzhi","sha256":"` + sha + `"}}}`, ErrManifestInvalidPath},
		{"dotdot traversal", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/xzhi/../bin/xzhi","sha256":"` + sha + `"}}}`, ErrManifestInvalidPath},
		{"backslash dotdot traversal", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt\\..\\bin/xzhi","sha256":"` + sha + `"}}}`, ErrManifestInvalidPath},
		{"dot segment", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/./xzhi","sha256":"` + sha + `"}}}`, ErrManifestInvalidPath},
		{"unclean duplicate slash", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt//xzhi","sha256":"` + sha + `"}}}`, ErrManifestInvalidPath},
		{"uppercase sha", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/xzhi","sha256":"` + strings.Repeat("A", 64) + `"}}}`, ErrManifestInvalidSHA256},
		{"short sha", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/xzhi","sha256":"abcd"}}}`, ErrManifestInvalidSHA256},
		{"non hex sha", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"/opt/xzhi","sha256":"` + strings.Repeat("g", 64) + `"}}}`, ErrManifestInvalidSHA256},
		{"invalid tool name", `{"schema_version":1,"tools":{"Bad-Name":{"version":"1","path":"/opt/xzhi","sha256":"` + sha + `"}}}`, ErrManifestInvalidTool},
		{"duplicate key", `{"schema_version":1,"schema_version":1,"tools":{` + validTool + `}}`, ErrManifestInvalid},
		{"null tool entry", `{"schema_version":1,"tools":{"xzhi":null}}`, ErrManifestMissingField},
		{"null tools", `{"schema_version":1,"tools":null}`, ErrManifestInvalid},
		{"null schema", `{"schema_version":null,"tools":{` + validTool + `}}`, ErrManifestInvalid},
		{"invalid json", `{bad`, ErrManifestInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest(strings.NewReader(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want errors.Is(%v)", err, tc.wantErr)
			}
		})
	}
}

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

func makeFakeJRE(t *testing.T, home string, javaMode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(JRE21JavaPath(home), []byte("#!/bin/sh\nexit 0\n"), javaMode); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestDiscoverPrivateJRE21OrderAndNoEnvMutation(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	dataDir := filepath.Join(tmp, "data")
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("XZHI_JRE21_HOME", "")
	sentinelJavaHome := "/sentinel/java-home"
	t.Setenv("JAVA_HOME", sentinelJavaHome)
	pathBefore := os.Getenv("PATH")

	if home, ok := DiscoverPrivateJRE21(""); ok || home != "" {
		t.Fatalf("expected no JRE21, got %q %v", home, ok)
	}

	localShareJRE := makeFakeJRE(t, filepath.Join(dataDir, "xiezhi", "runtimes", "jre-21"), 0o755)
	if home, ok := DiscoverPrivateJRE21(""); !ok || home != localShareJRE {
		t.Fatalf("expected local-share JRE %q, got %q %v", localShareJRE, home, ok)
	}

	envJRE := makeFakeJRE(t, filepath.Join(tmp, "env-jre"), 0o755)
	t.Setenv("XZHI_JRE21_HOME", envJRE)
	if home, ok := DiscoverPrivateJRE21(""); !ok || home != envJRE {
		t.Fatalf("expected env JRE %q, got %q %v", envJRE, home, ok)
	}

	explicitJRE := makeFakeJRE(t, filepath.Join(tmp, "explicit-jre"), 0o755)
	if home, ok := DiscoverPrivateJRE21(explicitJRE); !ok || home != explicitJRE {
		t.Fatalf("expected explicit JRE %q, got %q %v", explicitJRE, home, ok)
	}

	brokenJRE := makeFakeJRE(t, filepath.Join(tmp, "broken-jre"), 0o644)
	if home, ok := DiscoverPrivateJRE21(brokenJRE); ok || home != "" {
		t.Fatalf("broken explicit JRE must fail without fallback, got %q %v", home, ok)
	}

	// Relative paths are not trusted.
	if home, ok := DiscoverPrivateJRE21("relative/jre"); ok || home != "" {
		t.Fatalf("relative explicit path must fail without fallback, got %q %v", home, ok)
	}
	if home, ok := DiscoverPrivateJRE21(""); !ok || home != envJRE {
		t.Fatalf("empty explicit path should still use env JRE %q, got %q %v", envJRE, home, ok)
	}

	if got := os.Getenv("JAVA_HOME"); got != sentinelJavaHome {
		t.Fatalf("JAVA_HOME mutated: got %q", got)
	}
	if got := os.Getenv("PATH"); got != pathBefore {
		t.Fatalf("PATH mutated: got %q want %q", got, pathBefore)
	}

	// No fallback when every candidate is invalid.
	t.Setenv("XZHI_JRE21_HOME", brokenJRE)
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "empty-data"))
	if home, ok := DiscoverPrivateJRE21(""); ok || home != "" {
		t.Fatalf("expected missing when all candidates invalid, got %q %v", home, ok)
	}

	// bin/java must be an executable regular file, not a directory.
	dirJavaHome := filepath.Join(tmp, "dir-java")
	if err := os.MkdirAll(filepath.Join(dirJavaHome, "bin", "java"), 0o755); err != nil {
		t.Fatal(err)
	}
	if home, ok := DiscoverPrivateJRE21(dirJavaHome); ok || home != "" {
		t.Fatalf("directory bin/java must not count, got %q %v", home, ok)
	}
}

func TestDefaultManifestPath(t *testing.T) {
	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	t.Setenv("XDG_DATA_HOME", dataDir)
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	t.Setenv(ManifestEnvVar, "")
	if got, want := DefaultManifestPath(), filepath.Join(dataDir, "xiezhi", "manifest.json"); got != want {
		t.Fatalf("DefaultManifestPath() = %q, want %q", got, want)
	}
	explicit := filepath.Join(tmp, "custom-manifest.json")
	t.Setenv(ManifestEnvVar, explicit)
	if got := DefaultManifestPath(); got != explicit {
		t.Fatalf("DefaultManifestPath() = %q, want explicit %q", got, explicit)
	}
}
