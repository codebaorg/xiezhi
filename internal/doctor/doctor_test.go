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
