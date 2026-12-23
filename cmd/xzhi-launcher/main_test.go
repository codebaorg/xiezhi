package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"xiezhi/internal/safeio"
)

func TestMain(m *testing.M) {
	if os.Getenv("XZHI_LAUNCHER_TEST_HELPER") == "1" {
		args := os.Args[1:]
		if len(args) > 0 && args[0] == "echo-stdin" {
			_, _ = io.Copy(os.Stdout, os.Stdin)
			os.Exit(0)
		}
		if len(args) > 0 && args[0] == "print-env" {
			_, _ = io.WriteString(os.Stdout, os.Getenv("XZHI_MANIFEST"))
			os.Exit(0)
		}
		if len(args) > 0 && args[0] == "exit-code" && len(args) > 1 {
			rc, err := strconv.Atoi(args[1])
			if err != nil {
				os.Exit(9)
			}
			os.Exit(rc)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type testBundle struct {
	dir          string
	launcherPath string
	xzhiPath     string
	jarPath      string
	manifestPath string
	xzhiSHA      string
	jarSHA       string
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func setupTestBundle(t *testing.T) testBundle {
	t.Helper()
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	toolsDir := filepath.Join(dir, "tools")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(toolsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	selfBytes, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}

	launcherPath := filepath.Join(binDir, safeio.ExeName("xzhi-launcher"))
	xzhiPath := filepath.Join(binDir, safeio.ExeName("xzhi"))
	jarPath := filepath.Join(toolsDir, "spotless-cli.jar")

	if err := os.WriteFile(launcherPath, []byte("launcher-stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xzhiPath, selfBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jarPath, []byte("fake-jar-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	xzhiSHA := sha256File(t, xzhiPath)
	jarSHA := sha256File(t, jarPath)
	manifestPath := filepath.Join(dir, "manifest.json")
	writeManifest(t, manifestPath, map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"xzhi": map[string]any{
				"version": "0.3.0-test",
				"path":    xzhiPath,
				"sha256":  xzhiSHA,
			},
			"spotless_cli": map[string]any{
				"version": "1.0.0",
				"path":    jarPath,
				"sha256":  jarSHA,
			},
		},
	})

	return testBundle{
		dir:          dir,
		launcherPath: launcherPath,
		xzhiPath:     xzhiPath,
		jarPath:      jarPath,
		manifestPath: manifestPath,
		xzhiSHA:      xzhiSHA,
		jarSHA:       jarSHA,
	}
}

func writeManifest(t *testing.T, p string, doc map[string]any) {
	t.Helper()
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPassthroughStreamsAndExitCodes(t *testing.T) {
	b := setupTestBundle(t)
	baseEnv := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1")

	cases := []struct {
		name  string
		input []byte
	}{
		{"empty", []byte{}},
		{"crlf", []byte("line1\r\nline2\r\n")},
		{"no_trailing_newline", []byte("abc\r\ndef")},
		{"binary", []byte{0x00, 0x01, 0xff, 0x0d, 0x0a, 0x7f, 0x80}},
		{"large", bytes.Repeat([]byte("0123456789abcdef\r\n"), 4096)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			rc := resolveAndLaunch(b.launcherPath, []string{"echo-stdin"}, baseEnv, bytes.NewReader(tc.input), &stdout, &stderr)
			if rc != 0 {
				t.Fatalf("rc=%d stderr=%q", rc, stderr.String())
			}
			if !bytes.Equal(stdout.Bytes(), tc.input) {
				t.Fatalf("stream mismatch: got %d bytes want %d bytes", stdout.Len(), len(tc.input))
			}
		})
	}

	for _, wantRC := range []int{0, 1, 3} {
		var stdout, stderr bytes.Buffer
		rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", strconv.Itoa(wantRC)}, baseEnv, bytes.NewReader(nil), &stdout, &stderr)
		if rc != wantRC {
			t.Fatalf("exit code got %d want %d (stderr=%q)", rc, wantRC, stderr.String())
		}
	}
}

func TestForcesXZHI_MANIFESTEnv(t *testing.T) {
	b := setupTestBundle(t)
	env := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1", "XZHI_MANIFEST=/evil/manifest.json")
	var stdout, stderr bytes.Buffer
	rc := resolveAndLaunch(b.launcherPath, []string{"print-env"}, env, bytes.NewReader(nil), &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("rc=%d stderr=%q", rc, stderr.String())
	}
	if stdout.String() != b.manifestPath {
		t.Fatalf("XZHI_MANIFEST got %q want %q", stdout.String(), b.manifestPath)
	}
}

func TestTamperedXzhiAndJarRejected(t *testing.T) {
	b := setupTestBundle(t)
	env := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1")

	// Tamper jar SHA
	if err := os.WriteFile(b.jarPath, []byte("tampered-jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, env, nil, &stdout, &stderr)
	if rc != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "spotless_cli_") {
		t.Fatalf("tampered jar: rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	// Restore jar, tamper xzhi expected digest in manifest
	if err := os.WriteFile(b.jarPath, []byte("fake-jar-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeManifest(t, b.manifestPath, map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"xzhi": map[string]any{
				"version": "0.3.0-test",
				"path":    b.xzhiPath,
				"sha256":  strings.Repeat("0", 64),
			},
		},
	})
	stdout.Reset()
	stderr.Reset()
	rc = resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, env, nil, &stdout, &stderr)
	if rc != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "xzhi_") {
		t.Fatalf("tampered xzhi: rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}
}

func TestManifestStrictValidation(t *testing.T) {
	b := setupTestBundle(t)
	env := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1")

	cases := []struct {
		name string
		raw  []byte // nil => remove file
	}{
		{"missing", nil},
		{"duplicate_key", []byte(`{"schema_version":1,"schema_version":1,"tools":{}}`)},
		{"unknown_field", []byte(`{"schema_version":1,"extra":true,"tools":{"xzhi":{"version":"1","path":"` + filepath.ToSlash(b.xzhiPath) + `","sha256":"` + b.xzhiSHA + `"}}}`)},
		{"trailing_token", []byte(`{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"` + filepath.ToSlash(b.xzhiPath) + `","sha256":"` + b.xzhiSHA + `"}}} {}`)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.raw == nil {
				_ = os.Remove(b.manifestPath)
			} else if err := os.WriteFile(b.manifestPath, tc.raw, 0o644); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, env, nil, &stdout, &stderr)
			if rc != 2 || stdout.Len() != 0 {
				t.Fatalf("%s: rc=%d stdout=%q stderr=%q", tc.name, rc, stdout.String(), stderr.String())
			}
		})
	}
}

func TestConflictingOverridesRejected(t *testing.T) {
	b := setupTestBundle(t)
	boundRules := filepath.Join(b.dir, "rules-a")
	otherRules := filepath.Join(b.dir, "rules-b")
	otherManifest := filepath.Join(b.dir, "other-manifest.json")
	env := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1", "XZHI_RULES_PACK="+boundRules)

	cases := [][]string{
		{"doctor", "--manifest", otherManifest},
		{"doctor", "--manifest=" + otherManifest},
		{"check", "--rules-pack", otherRules},
		{"check", "--rules-pack=" + otherRules},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		rc := resolveAndLaunch(b.launcherPath, args, env, nil, &stdout, &stderr)
		if rc != 2 || stdout.Len() != 0 {
			t.Fatalf("args=%v: rc=%d stdout=%q stderr=%q", args, rc, stdout.String(), stderr.String())
		}
	}

	// Matching --manifest and --rules-pack pass through.
	var stdout, stderr bytes.Buffer
	rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0", "--manifest=" + b.manifestPath, "--rules-pack=" + boundRules}, env, nil, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("matching args failed: rc=%d stderr=%q", rc, stderr.String())
	}
}

func TestRelocatableReleaseManifestLayout(t *testing.T) {
	b := setupTestBundle(t)
	env := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1")

	prefix := "/opt/xzhi/runtime/releases/0.3.0"
	if runtime.GOOS == "windows" {
		prefix = `C:\Program Files\xzhi\runtime\releases\0.3.0`
	}
	writeManifest(t, b.manifestPath, map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"xzhi": map[string]any{
				"version": "0.3.0",
				"path":    filepath.Join(prefix, "bin", safeio.ExeName("xzhi")),
				"sha256":  b.xzhiSHA,
			},
			"spotless_cli": map[string]any{
				"version": "1.0.0",
				"path":    filepath.Join(prefix, "tools", "spotless-cli.jar"),
				"sha256":  b.jarSHA,
			},
		},
	})

	var stdout, stderr bytes.Buffer
	rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, env, nil, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("relocatable layout failed: rc=%d stderr=%q", rc, stderr.String())
	}
}

func TestSymlinkManifestRejectedUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	b := setupTestBundle(t)
	env := append(os.Environ(), "XZHI_LAUNCHER_TEST_HELPER=1")

	realManifest := filepath.Join(b.dir, "real-manifest.json")
	if err := os.Rename(b.manifestPath, realManifest); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realManifest, b.manifestPath); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, env, nil, &stdout, &stderr)
	if rc != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "symlink") {
		t.Fatalf("symlink manifest: rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}
}
