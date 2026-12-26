//go:build unix

package doctor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/executil"
)

func TestDoctorRunsWithoutModifyingState(t *testing.T) {
	t.Setenv("XZHI_MANIFEST", "")
	rep := Run(context.Background(), nil)
	if rep.OS == "" || rep.Arch == "" {
		t.Fatalf("expected OS/Arch populated: %+v", rep)
	}
	if len(rep.Tools) == 0 {
		t.Fatal("expected tool checks")
	}
	if len(rep.CommandChecks) != 2 {
		t.Fatalf("expected xz and xzhi collision checks, got %+v", rep.CommandChecks)
	}
}

func findToolCheck(t *testing.T, rep Report, name string) ToolCheck {
	t.Helper()
	for _, tc := range rep.Tools {
		if tc.Name == name {
			return tc
		}
	}
	t.Fatalf("tool check %q not found in %+v", name, rep.Tools)
	return ToolCheck{}
}

func TestDoctorReportsJRE21MissingAndFound(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XZHI_JRE21_HOME", "")
	t.Setenv("XZHI_MANIFEST", "")
	javaHomeBefore := os.Getenv("JAVA_HOME")
	pathBefore := os.Getenv("PATH")

	rep := Run(context.Background(), nil)
	manifestTC := findToolCheck(t, rep, "manifest")
	if manifestTC.Found || manifestTC.Status != "UNAVAILABLE" || rep.Manifest.Note != "empty_manifest_env" {
		t.Fatalf("empty explicit manifest must not fall back: tool=%+v report=%+v", manifestTC, rep.Manifest)
	}
	tc := findToolCheck(t, rep, "jre21")
	if tc.Found || tc.Status != "MISSING" {
		t.Fatalf("expected jre21 MISSING, got %+v", tc)
	}
	if tc.Note == "" {
		t.Fatalf("expected jre21 missing note explaining UNCOVERED behavior, got %+v", tc)
	}

	jreHome := filepath.Join(tmp, "jre-21")
	if err := os.MkdirAll(filepath.Join(jreHome, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	javaContent := []byte("#!/bin/sh\nexit 0\n")
	javaBin := filepath.Join(jreHome, "bin", "java")
	if err := os.WriteFile(javaBin, javaContent, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XZHI_JRE21_HOME", jreHome)
	rep = Run(context.Background(), nil)
	tc = findToolCheck(t, rep, "jre21")
	if !tc.Found || tc.Status != "UNVERIFIED" || tc.DiscoveredPath != javaBin {
		t.Fatalf("expected jre21 UNVERIFIED at %q without manifest, got %+v", javaBin, tc)
	}

	// A verified manifest turns jre21 into OK with version information.
	sum := sha256.Sum256(javaContent)
	manifestPath := filepath.Join(tmp, "manifest.json")
	manifestJSON := `{"schema_version":1,"tools":{"rule_runner_jdk":{"version":"21.0.8","path":"` +
		javaBin + `","sha256":"` + hex.EncodeToString(sum[:]) + `"}}}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XZHI_MANIFEST", manifestPath)
	rep = Run(context.Background(), nil)
	manifestTC = findToolCheck(t, rep, "manifest")
	if !manifestTC.Found || manifestTC.Status != "OK" || manifestTC.DiscoveredPath != manifestPath || rep.Manifest.Status != "OK" {
		t.Fatalf("expected manifest OK, got tool=%+v report=%+v", manifestTC, rep.Manifest)
	}
	tc = findToolCheck(t, rep, "jre21")
	if !tc.Found || tc.Status != "OK" || tc.DiscoveredPath != javaBin || tc.Version != "21.0.8" {
		t.Fatalf("expected jre21 OK at %q with manifest version, got %+v", javaBin, tc)
	}
	if os.Getenv("JAVA_HOME") != javaHomeBefore {
		t.Fatalf("doctor modified JAVA_HOME")
	}
	if os.Getenv("PATH") != pathBefore {
		t.Fatalf("doctor modified PATH")
	}
}

func TestDoctorManifestVerificationFailureIsHonestWithoutEcho(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", filepath.Join(tmp, "home"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("XZHI_JRE21_HOME", "")
	t.Setenv("XZHI_MANIFEST", "")

	jreHome := filepath.Join(tmp, "jre-21")
	if err := os.MkdirAll(filepath.Join(jreHome, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	javaBin := filepath.Join(jreHome, "bin", "java")
	if err := os.WriteFile(javaBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XZHI_JRE21_HOME", jreHome)

	// Wrong digest => manifest UNVERIFIED and jre21 UNVERIFIED (not OK).
	manifestPath := filepath.Join(tmp, "manifest.json")
	manifestJSON := `{"schema_version":1,"tools":{"rule_runner_jdk":{"version":"21.0.8","path":"` +
		javaBin + `","sha256":"` + strings.Repeat("0", 64) + `"}}}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XZHI_MANIFEST", manifestPath)
	rep := Run(context.Background(), nil)
	if m := findToolCheck(t, rep, "manifest"); !m.Found || m.Status != "UNVERIFIED" {
		t.Fatalf("expected manifest UNVERIFIED on digest mismatch, got %+v", m)
	}
	if tc := findToolCheck(t, rep, "jre21"); !tc.Found || tc.Status != "UNVERIFIED" {
		t.Fatalf("expected jre21 UNVERIFIED on manifest digest mismatch, got %+v", tc)
	}

	// Invalid manifest content => UNAVAILABLE and no raw manifest content echoed.
	marker := "SYNTH_MANIFEST_CONTENT_MARKER_424242"
	if err := os.WriteFile(manifestPath, []byte(`{"schema_version":1,"tools":`+marker), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = Run(context.Background(), nil)
	m := findToolCheck(t, rep, "manifest")
	if !m.Found || m.Status != "UNAVAILABLE" {
		t.Fatalf("expected manifest UNAVAILABLE on invalid JSON, got %+v", m)
	}
	if strings.Contains(m.Note, marker) || strings.Contains(m.DiscoveredPath, marker) {
		t.Fatalf("raw manifest content leaked: %+v", m)
	}
	if tc := findToolCheck(t, rep, "jre21"); tc.Status != "UNVERIFIED" {
		t.Fatalf("expected jre21 UNVERIFIED when manifest invalid, got %+v", tc)
	}
}

func TestDoctorExplicitManifestOptions(t *testing.T) {
	tmp := t.TempDir()
	realTmp, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(realTmp, "home"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(realTmp, "data"))
	t.Setenv("XZHI_JRE21_HOME", "")
	t.Setenv("XZHI_MANIFEST", "")

	jreHome := filepath.Join(realTmp, "jre-21")
	if err := os.MkdirAll(filepath.Join(jreHome, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	javaData := []byte("#!/bin/sh\nexit 0\n")
	javaBin := filepath.Join(jreHome, "bin", "java")
	if err := os.WriteFile(javaBin, javaData, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(javaData)
	manifestPath := filepath.Join(realTmp, "explicit-manifest.json")
	manifestJSON := `{"schema_version":1,"tools":{"rule_runner_jdk":{"version":"21.0.8","path":"` +
		javaBin + `","sha256":"` + hex.EncodeToString(sum[:]) + `"}}}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid explicit manifest verifies both manifest and rule_runner_jdk even when XZHI_JRE21_HOME is unset.
	rep := RunWithOptions(context.Background(), nil, Options{ManifestPath: manifestPath})
	t.Setenv("XZHI_MANIFEST", manifestPath)
	bound := RunWithOptions(context.Background(), nil, Options{})
	if got := findToolCheck(t, bound, "jre21"); got.Status != "OK" {
		t.Fatalf("launcher-bound manifest must discover its own JRE: %+v", got)
	}
	if m := findToolCheck(t, rep, "manifest"); m.Status != "OK" || m.DiscoveredPath != manifestPath {
		t.Fatalf("expected explicit manifest OK, got %+v", m)
	}
	if j := findToolCheck(t, rep, "jre21"); j.Status != "OK" || j.DiscoveredPath != javaBin || j.Version != "21.0.8" {
		t.Fatalf("expected jre21 OK from explicit manifest, got %+v", j)
	}

	// Explicit missing manifest must NOT fall back to XZHI_MANIFEST.
	t.Setenv("XZHI_MANIFEST", manifestPath)
	missingPath := filepath.Join(realTmp, "does-not-exist.json")
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: missingPath})
	if m := findToolCheck(t, rep, "manifest"); m.Found || m.Status != "MISSING" {
		t.Fatalf("explicit missing manifest must report MISSING without fallback, got %+v", m)
	}

	// Symlink manifest rejected as UNAVAILABLE.
	symPath := filepath.Join(realTmp, "sym-manifest.json")
	if err := os.Symlink(manifestPath, symPath); err != nil {
		t.Fatal(err)
	}
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: symPath})
	if m := findToolCheck(t, rep, "manifest"); m.Status != "UNAVAILABLE" || m.Note != "manifest_not_regular_file" {
		t.Fatalf("symlink manifest expected UNAVAILABLE/manifest_not_regular_file, got %+v", m)
	}

	// Raw traversal ".." rejected as UNAVAILABLE without folding.
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: realTmp + "/../" + filepath.Base(realTmp) + "/explicit-manifest.json"})
	if m := findToolCheck(t, rep, "manifest"); m.Status != "UNAVAILABLE" || m.Note != "manifest_path_invalid" {
		t.Fatalf("traversal manifest expected UNAVAILABLE/manifest_path_invalid, got %+v", m)
	}

	// Raw traversal in XZHI_JRE21_HOME rejected honestly before Clean.
	t.Setenv("XZHI_JRE21_HOME", realTmp+"/../"+filepath.Base(realTmp)+"/jre-21")
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: manifestPath})
	if j := findToolCheck(t, rep, "jre21"); j.Status != "UNAVAILABLE" || j.Note != "jre21_path_invalid" {
		t.Fatalf("traversal XZHI_JRE21_HOME expected UNAVAILABLE/jre21_path_invalid, got %+v", j)
	}

	// Explicit --manifest must NOT be shadowed by another JRE 21 in $XDG_DATA_HOME/xiezhi/runtimes/jre-21.
	t.Setenv("XZHI_JRE21_HOME", "")
	t.Setenv("XZHI_MANIFEST", "")
	defaultJREBin := filepath.Join(realTmp, "data", "xiezhi", "runtimes", "jre-21", "bin")
	if err := os.MkdirAll(defaultJREBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(defaultJREBin, "java"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: manifestPath})
	if j := findToolCheck(t, rep, "jre21"); !j.Found || j.Status != "OK" || j.DiscoveredPath != javaBin || j.Version != "21.0.8" {
		t.Fatalf("explicit manifest jre21 must not be shadowed by default dir JRE, got %+v", j)
	}

	// Explicit manifest pointing at a non-existent rule_runner_jdk file must report Found: false / MISSING.
	missingJavaBin := filepath.Join(realTmp, "missing-jre", "bin", "java")
	missingManifest := filepath.Join(realTmp, "missing-jre-manifest.json")
	missingJSON := `{"schema_version":1,"tools":{"rule_runner_jdk":{"version":"21.0.8","path":"` +
		missingJavaBin + `","sha256":"` + hex.EncodeToString(sum[:]) + `"}}}`
	if err := os.WriteFile(missingManifest, []byte(missingJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: missingManifest})
	if j := findToolCheck(t, rep, "jre21"); j.Found || j.Status != "MISSING" {
		t.Fatalf("missing rule_runner_jdk file must report Found:false/MISSING, got %+v", j)
	}
}

type recordingRunner struct {
	envs map[string][]string
}

func (r *recordingRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	base := filepath.Base(spec.Path)
	r.envs[base] = append([]string(nil), spec.Env...)
	return executil.Result{ExitCode: 0, Stdout: []byte("stub 1.0\n")}, nil
}

func TestDoctorManifestJavaToolsNeverExecutedAndStrictFailures(t *testing.T) {
	tmp := t.TempDir()
	realTmp, err := filepath.EvalSymlinks(tmp)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", filepath.Join(realTmp, "home"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(realTmp, "data"))
	t.Setenv("XZHI_JRE21_HOME", "")
	t.Setenv("XZHI_MANIFEST", "")

	marker := filepath.Join(realTmp, "pmd-must-not-run")
	writeFile := func(rel string, body []byte, mode os.FileMode) (string, string) {
		p := filepath.Join(realTmp, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, mode); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		return p, hex.EncodeToString(sum[:])
	}
	javaPath, javaSHA := writeFile("jre-21/bin/java", []byte("#!/bin/sh\nexit 0\n"), 0o755)
	pmdPath, pmdSHA := writeFile("tools/pmd/bin/pmd", []byte("#!/bin/sh\ntouch "+marker+"\nexit 0\n"), 0o755)
	spotlessPath, spotlessSHA := writeFile("tools/spotless-cli.jar", []byte("PK-spotless"), 0o644)
	archPath, archSHA := writeFile("tools/archunit-runner.jar", []byte("PK-archunit"), 0o644)

	manifestPath := filepath.Join(realTmp, "manifest.json")
	manifestJSON := `{"schema_version":1,"tools":{` +
		`"rule_runner_jdk":{"version":"21.0.8","path":"` + javaPath + `","sha256":"` + javaSHA + `"},` +
		`"pmd":{"version":"7.7.0","path":"` + pmdPath + `","sha256":"` + pmdSHA + `"},` +
		`"spotless_cli":{"version":"1.0.0","path":"` + spotlessPath + `","sha256":"` + spotlessSHA + `"},` +
		`"archunit_runner":{"version":"1.0.0","path":"` + archPath + `","sha256":"` + archSHA + `"}` +
		`}}`
	if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	rep := RunWithOptions(context.Background(), nil, Options{ManifestPath: manifestPath})
	for _, want := range []struct {
		name string
		ver  string
		path string
	}{
		{"pmd", "7.7.0", pmdPath},
		{"spotless_cli", "1.0.0", spotlessPath},
		{"archunit_runner", "1.0.0", archPath},
	} {
		tc := findToolCheck(t, rep, want.name)
		if !tc.Found || tc.Status != "OK" || tc.Version != want.ver || tc.DiscoveredPath != want.path {
			t.Fatalf("%s expected OK %s at %s, got %+v", want.name, want.ver, want.path, tc)
		}
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("doctor executed manifest pmd script!")
	}
	if failed := StrictFailures(rep); len(failed) != 0 {
		t.Fatalf("expected no StrictFailures when git + 5 runtime tools OK, got %v", failed)
	}

	// Missing tools in manifest => MISSING and reported in StrictFailures.
	partialManifest := filepath.Join(realTmp, "partial.json")
	partialJSON := `{"schema_version":1,"tools":{"rule_runner_jdk":{"version":"21.0.8","path":"` + javaPath + `","sha256":"` + javaSHA + `"}}}`
	if err := os.WriteFile(partialManifest, []byte(partialJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: partialManifest})
	if tc := findToolCheck(t, rep, "pmd"); tc.Status != "MISSING" {
		t.Fatalf("expected pmd MISSING, got %+v", tc)
	}
	if got := strings.Join(StrictFailures(rep), ","); got != "pmd,spotless_cli,archunit_runner" {
		t.Fatalf("unexpected StrictFailures: %q", got)
	}

	// Digest mismatch => UNVERIFIED; missing file => MISSING (Found:false).
	badManifest := filepath.Join(realTmp, "bad.json")
	badJSON := `{"schema_version":1,"tools":{` +
		`"pmd":{"version":"7.7.0","path":"` + pmdPath + `","sha256":"` + strings.Repeat("0", 64) + `"},` +
		`"spotless_cli":{"version":"1.0.0","path":"` + filepath.Join(realTmp, "gone.jar") + `","sha256":"` + spotlessSHA + `"}` +
		`}}`
	if err := os.WriteFile(badManifest, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: badManifest})
	if tc := findToolCheck(t, rep, "pmd"); !tc.Found || tc.Status != "UNVERIFIED" {
		t.Fatalf("expected pmd UNVERIFIED on bad sha, got %+v", tc)
	}
	if tc := findToolCheck(t, rep, "spotless_cli"); tc.Found || tc.Status != "MISSING" {
		t.Fatalf("expected spotless_cli Found:false/MISSING, got %+v", tc)
	}

	// Invalid manifest => UNAVAILABLE for all three manifest-backed tools.
	invalidManifest := filepath.Join(realTmp, "invalid.json")
	if err := os.WriteFile(invalidManifest, []byte(`{bad`), 0o600); err != nil {
		t.Fatal(err)
	}
	rep = RunWithOptions(context.Background(), nil, Options{ManifestPath: invalidManifest})
	for _, name := range []string{"pmd", "spotless_cli", "archunit_runner"} {
		if tc := findToolCheck(t, rep, name); tc.Status != "UNAVAILABLE" {
			t.Fatalf("%s expected UNAVAILABLE on invalid manifest, got %+v", name, tc)
		}
	}

	// StrictFailures ignores optional/external tools (go, java, mvn, mvnd, gitleaks, lefthook).
	minimal := Report{Tools: []ToolCheck{
		{Name: "manifest", Status: "OK"},
		{Name: "jre21", Status: "OK"},
		{Name: "pmd", Status: "OK"},
		{Name: "spotless_cli", Status: "OK"},
		{Name: "archunit_runner", Status: "OK"},
		{Name: "git", Status: "OK"},
		{Name: "go", Status: "MISSING"},
		{Name: "java", Status: "UNAVAILABLE"},
		{Name: "mvn", Status: "UNAVAILABLE"},
		{Name: "mvnd", Status: "MISSING"},
		{Name: "gitleaks", Status: "UNVERIFIED"},
		{Name: "lefthook", Status: "UNVERIFIED"},
	}}
	if failed := StrictFailures(minimal); len(failed) != 0 {
		t.Fatalf("StrictFailures must ignore optional/unverified tools, got %v", failed)
	}
}

func TestDoctorProbeToolPassesJavaHomeOnlyToJavaAndMvn(t *testing.T) {
	binDir := t.TempDir()
	for _, name := range []string{"java", "mvn", "git"} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", binDir)
	t.Setenv("JAVA_HOME", "/opt/fake-jdk-21")
	t.Setenv("JAVA_TOOL_OPTIONS", "-Xmx1m")
	t.Setenv("CLASSPATH", "/evil.jar")
	t.Setenv("MAVEN_OPTS", "-Dfoo=bar")
	t.Setenv("SDKMAN_DIR", "/opt/sdkman")

	rec := &recordingRunner{envs: map[string][]string{}}
	_ = RunWithOptions(context.Background(), rec, Options{})

	hasEnv := func(env []string, key string) (string, bool) {
		prefix := key + "="
		for _, kv := range env {
			if strings.HasPrefix(kv, prefix) {
				return strings.TrimPrefix(kv, prefix), true
			}
		}
		return "", false
	}
	for _, name := range []string{"java", "mvn"} {
		env := rec.envs[name]
		if got, ok := hasEnv(env, "JAVA_HOME"); !ok || got != "/opt/fake-jdk-21" {
			t.Fatalf("%s expected JAVA_HOME=/opt/fake-jdk-21, got %q (ok=%v) env=%v", name, got, ok, env)
		}
		for _, blocked := range []string{"JAVA_TOOL_OPTIONS", "CLASSPATH", "MAVEN_OPTS", "SDKMAN_DIR"} {
			if _, ok := hasEnv(env, blocked); ok {
				t.Fatalf("%s must not inherit %s: %v", name, blocked, env)
			}
		}
	}
	if _, ok := hasEnv(rec.envs["git"], "JAVA_HOME"); ok {
		t.Fatalf("git probe must not receive JAVA_HOME: %v", rec.envs["git"])
	}
}

func TestStrictFailuresSyncStage(t *testing.T) {
	missing := Report{
		Stage: "sync",
		Tools: []ToolCheck{
			{Name: "manifest", Status: "OK"},
			{Name: "rulesync", Status: "MISSING"},
		},
	}
	if got := strings.Join(StrictFailures(missing), ","); got != "rulesync" {
		t.Fatalf("expected rulesync failure for sync stage, got %q", got)
	}
	okRep := Report{
		Stage: "sync",
		Tools: []ToolCheck{
			{Name: "manifest", Status: "OK"},
			{Name: "rulesync", Status: "OK"},
		},
	}
	if got := StrictFailures(okRep); len(got) != 0 {
		t.Fatalf("expected no failures for ready sync stage, got %v", got)
	}
	// Default stage remains backward-compatible with older manifests without rulesync.
	legacyDefault := Report{
		Tools: []ToolCheck{
			{Name: "manifest", Status: "OK"},
			{Name: "jre21", Status: "OK"},
			{Name: "pmd", Status: "OK"},
			{Name: "spotless_cli", Status: "OK"},
			{Name: "archunit_runner", Status: "OK"},
			{Name: "git", Status: "OK"},
			{Name: "rulesync", Status: "MISSING"},
		},
	}
	if got := StrictFailures(legacyDefault); len(got) != 0 {
		t.Fatalf("expected legacy default strict unchanged, got %v", got)
	}
}
