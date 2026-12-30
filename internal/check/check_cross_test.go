package check

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/rulespack"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

func checkTestSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestApplyCIManifestCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	jreHome := filepath.Join(dir, "jre-21")
	binDir := filepath.Join(jreHome, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	javaBin := filepath.Join(binDir, safeio.ExeName("java"))
	badBin := filepath.Join(binDir, safeio.ExeName("javac"))
	jarPath := filepath.Join(dir, "spotless-cli.jar")
	javaBytes := []byte("java-stub")
	jarBytes := []byte("jar-stub")
	if err := os.WriteFile(javaBin, javaBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badBin, javaBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jarPath, jarBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	writeM := func(name, jPath, jSHA string) string {
		p := filepath.Join(dir, name)
		b, err := json.Marshal(map[string]any{
			"schema_version": 1,
			"tools": map[string]any{
				"rule_runner_jdk": map[string]any{"version": "21.0.5", "path": jPath, "sha256": jSHA},
				"spotless_cli":    map[string]any{"version": "1.0.0", "path": jarPath, "sha256": checkTestSHA(jarBytes)},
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

	var tools ciTools
	okPath := writeM("ok.json", javaBin, checkTestSHA(javaBytes))
	rawOK, err := os.ReadFile(okPath)
	if err != nil {
		t.Fatal(err)
	}
	gotSHA, verifiedTools, err := applyCIManifest(okPath, &tools)
	if err != nil {
		t.Fatalf("applyCIManifest(ok): %v", err)
	}
	if gotSHA != checkTestSHA(rawOK) || !verifiedTools["rule_runner_jdk"] || !verifiedTools["spotless_cli"] {
		t.Fatalf("manifest digest/tools mismatch: sha=%q tools=%v", gotSHA, verifiedTools)
	}
	if tools.jre21 != jreHome || tools.spotlessJar != jarPath {
		t.Fatalf("unexpected tools: %+v", tools)
	}

	// Conflicting CLI override of a manifest tool must fail closed (P1-2).
	overrideTools := ciTools{spotlessJar: filepath.Join(dir, "other.jar")}
	if _, _, err := applyCIManifest(okPath, &overrideTools); err != errManifestToolOverride {
		t.Fatalf("expected errManifestToolOverride for conflicting spotless_cli path, got %v", err)
	}

	var badTools ciTools
	if _, _, err := applyCIManifest(writeM("bad-base.json", badBin, checkTestSHA(javaBytes)), &badTools); err == nil {
		t.Fatalf("expected non-java executable name rejection")
	}

	var tamperTools ciTools
	if _, _, err := applyCIManifest(writeM("tamper.json", javaBin, strings.Repeat("0", 64)), &tamperTools); err == nil {
		t.Fatalf("expected tampered digest rejection")
	}
}

func TestLockRuleAssetRejectsOverrideCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	pack := rulespack.Pack{
		Dir:         dir,
		ResolvedDir: dir,
		Files: map[string]rulespack.FileEntry{
			rulespack.RelFormatterXML: {Path: rulespack.RelFormatterXML},
		},
	}
	locked := filepath.Join(dir, filepath.FromSlash(rulespack.RelFormatterXML))

	target := ""
	if err := lockRuleAsset(&target, pack, rulespack.RelFormatterXML); err != nil {
		t.Fatalf("lockRuleAsset(empty): %v", err)
	}
	if target != locked {
		t.Fatalf("got %q want %q", target, locked)
	}

	override := filepath.Join(dir, "evil.xml")
	if err := lockRuleAsset(&override, pack, rulespack.RelFormatterXML); err == nil || err.Error() != "rules_pack_override_forbidden" {
		t.Fatalf("expected rules_pack_override_forbidden, got %v", err)
	}
}

func TestCICheckWithoutJavaToolIsUncoveredCrossPlatform(t *testing.T) {
	repo := t.TempDir()
	planPath := filepath.Join(t.TempDir(), "plan.json")
	planBytes, err := json.Marshal(verdict.CheckPlan{
		SchemaVersion: verdict.SchemaVersion,
		RunID:         "run-cross-1",
		Stage:         "ci",
		Subject:       verdict.Subject{Kind: "commit", ObjectFormat: "sha1", TargetSHA: strings.Repeat("0", 40)},
		PolicyDigest:  strings.Repeat("a", 64),
		ToolDigest:    strings.Repeat("b", 64),
		Expectations: []verdict.CheckExpectation{
			{CheckID: "spotless", Module: "", Required: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planPath, planBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XZHI_JRE21_HOME", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())

	out := Run(context.Background(), Options{
		Stage:    "ci",
		RepoPath: repo,
		PlanPath: planPath,
	})
	var rep map[string]any
	if err := json.Unmarshal(out.JSON, &rep); err != nil {
		t.Fatalf("invalid output JSON: %v (%s)", err, string(out.JSON))
	}
	if rep["gate_status"] != string(verdict.StatusUncovered) && rep["gate_status"] != string(verdict.StatusError) {
		t.Fatalf("expected UNCOVERED (or ERROR when git/config missing), never PASS: %s", string(out.JSON))
	}
	if rep["gate_status"] == string(verdict.StatusPass) {
		t.Fatalf("must never report PASS without Java tooling: %s", string(out.JSON))
	}
}
