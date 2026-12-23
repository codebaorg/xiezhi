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
	if manifestTC.Found || manifestTC.Status != "MISSING" || rep.Manifest.Status != "MISSING" {
		t.Fatalf("expected manifest MISSING, got tool=%+v report=%+v", manifestTC, rep.Manifest)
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
