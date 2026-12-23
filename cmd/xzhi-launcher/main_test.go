package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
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
		if len(args) > 0 && args[0] == "print-rules-env" {
			_, _ = io.WriteString(os.Stdout, os.Getenv("XZHI_RULES_PACK"))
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

func TestRuntimeAndRulesCurrentSwitching(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("controlled current symlink switching is Unix-only")
	}
	b := setupTestBundle(t)

	// Empty XZHI_RUNTIME_CURRENT / XZHI_RULES_PACK / XZHI_RULES_CURRENT must fail closed.
	for _, kv := range []string{"XZHI_RUNTIME_CURRENT=", "XZHI_RULES_PACK=", "XZHI_RULES_CURRENT="} {
		var stdout, stderr bytes.Buffer
		if rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, []string{kv}, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
			t.Fatalf("%s expected exit 2 + empty stdout, got rc=%d stdout=%q stderr=%q", kv, rc, stdout.String(), stderr.String())
		}
	}

	// Build a runtime root with releases/0.3.2 and controlled current symlink.
	rtRoot := t.TempDir()
	relDir := filepath.Join(rtRoot, "releases", "0.3.2")
	relBin := filepath.Join(relDir, "bin")
	if err := os.MkdirAll(relBin, 0o755); err != nil {
		t.Fatal(err)
	}
	selfBytes, err := os.ReadFile(b.xzhiPath)
	if err != nil {
		t.Fatal(err)
	}
	relXzhi := filepath.Join(relBin, "xzhi")
	if err := os.WriteFile(relXzhi, selfBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	relManifest := filepath.Join(relDir, "manifest.json")
	mBytes, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"xzhi": map[string]any{
				"version": "0.3.2",
				"path":    relXzhi,
				"sha256":  sha256File(t, relXzhi),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(relManifest, mBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	rtCurrent := filepath.Join(rtRoot, "current")
	if err := os.Symlink(filepath.Join("releases", "0.3.2"), rtCurrent); err != nil {
		t.Fatal(err)
	}

	// Build a rules root with releases/2026.12.1 and controlled current symlink.
	rulesRoot := t.TempDir()
	rulesRel := filepath.Join(rulesRoot, "releases", "2026.12.1")
	if err := os.MkdirAll(rulesRel, 0o755); err != nil {
		t.Fatal(err)
	}
	rulesCurrent := filepath.Join(rulesRoot, "current")
	if err := os.Symlink(filepath.Join("releases", "2026.12.1"), rulesCurrent); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"XZHI_LAUNCHER_TEST_HELPER=1",
		"XZHI_RUNTIME_CURRENT=" + rtCurrent,
		"XZHI_RULES_CURRENT=" + rulesCurrent,
	}
	var stdout, stderr bytes.Buffer
	if rc := resolveAndLaunch(b.launcherPath, []string{"print-env"}, env, nil, &stdout, &stderr); rc != 0 || stdout.String() != relManifest {
		t.Fatalf("expected XZHI_MANIFEST=%q, got rc=%d out=%q err=%q", relManifest, rc, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if rc := resolveAndLaunch(b.launcherPath, []string{"print-rules-env"}, env, nil, &stdout, &stderr); rc != 0 || stdout.String() != rulesRel {
		t.Fatalf("expected XZHI_RULES_PACK=%q, got rc=%d out=%q err=%q", rulesRel, rc, stdout.String(), stderr.String())
	}

	// Conflicting --rules-pack against XZHI_RULES_CURRENT must be rejected.
	stdout.Reset()
	stderr.Reset()
	if rc := resolveAndLaunch(b.launcherPath, []string{"--rules-pack", t.TempDir(), "exit-code", "0"}, env, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
		t.Fatalf("conflicting --rules-pack expected exit 2 + empty stdout, got rc=%d out=%q err=%q", rc, stdout.String(), stderr.String())
	}

	// Escaping and non-current symlinks for XZHI_RUNTIME_CURRENT / XZHI_RULES_CURRENT must fail closed.
	outside := t.TempDir()
	badCurrent := filepath.Join(t.TempDir(), "current")
	if err := os.Symlink(outside, badCurrent); err != nil {
		t.Fatal(err)
	}
	nonCurrent := filepath.Join(rtRoot, "alias")
	if err := os.Symlink(filepath.Join("releases", "0.3.2"), nonCurrent); err != nil {
		t.Fatal(err)
	}
	for _, e := range []string{"XZHI_RUNTIME_CURRENT=" + badCurrent, "XZHI_RUNTIME_CURRENT=" + nonCurrent} {
		stdout.Reset()
		stderr.Reset()
		if rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, []string{e}, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
			t.Fatalf("%s expected exit 2 + empty stdout, got rc=%d out=%q err=%q", e, rc, stdout.String(), stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, []string{"XZHI_RULES_CURRENT=" + badCurrent}, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
		t.Fatalf("escaping XZHI_RULES_CURRENT expected exit 2 + empty stdout, got rc=%d out=%q err=%q", rc, stdout.String(), stderr.String())
	}

	// Launching a REAL built xzhi-launcher binary via <runtime-root>/current/bin/xzhi-launcher
	// (and flat <runtime-root>/current/xzhi-launcher) must succeed and bind relManifest (P1-1).
	builtLauncher := filepath.Join(t.TempDir(), "xzhi-launcher")
	buildCmd := exec.Command("go", "build", "-trimpath", "-o", builtLauncher, ".")
	buildCmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build xzhi-launcher failed: %v (%s)", err, string(out))
	}
	launcherBytes, err := os.ReadFile(builtLauncher)
	if err != nil {
		t.Fatal(err)
	}
	relLauncher := filepath.Join(relBin, "xzhi-launcher")
	if err := os.WriteFile(relLauncher, launcherBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	flatLauncher := filepath.Join(relDir, "xzhi-launcher")
	if err := os.WriteFile(flatLauncher, launcherBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, entryPath := range []string{filepath.Join(rtCurrent, "bin", "xzhi-launcher"), filepath.Join(rtCurrent, "xzhi-launcher")} {
		cmd := exec.Command(entryPath, "print-env")
		cmd.Env = []string{"XZHI_LAUNCHER_TEST_HELPER=1"}
		var cmdOut, cmdErr bytes.Buffer
		cmd.Stdout = &cmdOut
		cmd.Stderr = &cmdErr
		if err := cmd.Run(); err != nil || cmdOut.String() != relManifest {
			t.Fatalf("real launch via %s failed: err=%v out=%q stderr=%q (want %q)", entryPath, err, cmdOut.String(), cmdErr.String(), relManifest)
		}
	}

	// Ancestor symlink in XZHI_RULES_CURRENT must be rejected (P1-2).
	aliasParent := filepath.Join(t.TempDir(), "rules-alias")
	if err := os.Symlink(rulesRoot, aliasParent); err != nil {
		t.Fatal(err)
	}
	aliasPack := filepath.Join(aliasParent, "releases", "2026.12.1")
	stdout.Reset()
	stderr.Reset()
	if rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, []string{"XZHI_RULES_CURRENT=" + aliasPack}, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
		t.Fatalf("ancestor symlink XZHI_RULES_CURRENT (plain dir) expected exit 2, got rc=%d out=%q err=%q", rc, stdout.String(), stderr.String())
	}
	aliasCurrent := filepath.Join(aliasParent, "current")
	stdout.Reset()
	stderr.Reset()
	if rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, []string{"XZHI_RULES_CURRENT=" + aliasCurrent}, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
		t.Fatalf("ancestor symlink XZHI_RULES_CURRENT (current link) expected exit 2, got rc=%d out=%q err=%q", rc, stdout.String(), stderr.String())
	}

	// Explicit empty XZHI_RULES_CURRENT must fail closed even when XZHI_RULES_PACK is non-empty (P2-3).
	stdout.Reset()
	stderr.Reset()
	if rc := resolveAndLaunch(b.launcherPath, []string{"exit-code", "0"}, []string{"XZHI_RULES_PACK=" + rulesRel, "XZHI_RULES_CURRENT="}, nil, &stdout, &stderr); rc != 2 || stdout.Len() != 0 {
		t.Fatalf("XZHI_RULES_CURRENT=\"\" with non-empty XZHI_RULES_PACK expected exit 2, got rc=%d out=%q err=%q", rc, stdout.String(), stderr.String())
	}
}
