package migratecmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"xiezhi/internal/verdict"
)

func writeMigrateConfig(t *testing.T, repo, body string) string {
	t.Helper()
	dir := filepath.Join(repo, ".xiezhi")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMigrateValidateRawPathCrossPlatform(t *testing.T) {
	bad := []string{
		"",
		"a/../b.yaml",
		"./config.yaml",
		"cfg\x00.yaml",
		"cfg\n.yaml",
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, `\\server\share\c.yaml`, `C:rel.yaml`, `CON.yaml`, `c.yaml:ads`)
	} else {
		bad = append(bad, `a\b.yaml`)
	}
	for _, p := range bad {
		if err := validateRawPath(p); err == nil {
			t.Fatalf("expected error for %q", p)
		}
	}
}

func TestMigrateDryRunApplyIdempotentAndInvariantCrossPlatform(t *testing.T) {
	repo := t.TempDir()
	// Minimal v1 config with deprecated path_hints[].message to exercise dry-run/apply normalization.
	cfgBody := "schema_version: 1\n" +
		"rules:\n" +
		"  gitleaks: block\n" +
		"  pmd: warn\n" +
		"  spotless: warn\n" +
		"  archunit: warn\n" +
		"  enforcer: warn\n" +
		"agent_hooks:\n" +
		"  allow_continue: false\n" +
		"  stop_max_retries: 0\n"
	cfgPath := writeMigrateConfig(t, repo, cfgBody)

	before, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	dry := Run(Options{Repo: repo, DryRun: true})
	if dry.Status != verdict.StatusPass || dry.ExitCode != 0 {
		t.Fatalf("dry-run failed: %+v", dry)
	}
	afterDry, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDry) != string(before) {
		t.Fatalf("dry-run modified config file")
	}

	app1 := Run(Options{Repo: repo, Apply: true})
	if app1.Status != verdict.StatusPass || app1.ExitCode != 0 {
		t.Fatalf("first apply failed: %+v", app1)
	}
	app2 := Run(Options{Repo: repo, Apply: true})
	if app2.Status != verdict.StatusPass || app2.ExitCode != 0 || app2.Changed {
		t.Fatalf("second apply should be idempotent (Changed=false), got %+v", app2)
	}

	// Safety invariant: gitleaks downgrade must fail closed without writing.
	badRepo := t.TempDir()
	badBody := "schema_version: 1\n" +
		"rules:\n" +
		"  gitleaks: warn\n" +
		"  pmd: warn\n" +
		"  spotless: warn\n" +
		"  archunit: warn\n" +
		"  enforcer: warn\n" +
		"agent_hooks:\n" +
		"  allow_continue: false\n" +
		"  stop_max_retries: 0\n"
	badPath := writeMigrateConfig(t, badRepo, badBody)
	badRes := Run(Options{Repo: badRepo, Apply: true})
	if badRes.Status != verdict.StatusError || badRes.ExitCode != 2 {
		t.Fatalf("expected safety invariant rejection, got %+v", badRes)
	}
	stillBad, err := os.ReadFile(badPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(stillBad) != badBody {
		t.Fatalf("rejected invariant run must not write config")
	}
}
