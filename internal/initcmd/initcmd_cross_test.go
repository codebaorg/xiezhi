package initcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	repo := t.TempDir()
	cmd := exec.Command("git", "init", repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v (%s)", err, string(out))
	}
	return repo
}

func TestInitDryRunApplyIdempotentAndUninstallPreservesManualHookCrossPlatform(t *testing.T) {
	repo := initTestGitRepo(t)
	manualHook := "pre-commit:\n  commands:\n    manual-echo:\n      run: echo keep-me\n"
	lhPath := filepath.Join(repo, LefthookRel)
	if err := os.WriteFile(lhPath, []byte(manualHook), 0o644); err != nil {
		t.Fatal(err)
	}

	dry := Run(Options{Repo: repo, Mode: ModeDryRun})
	if dry.Status != "ok" || dry.ExitCode != 0 {
		t.Fatalf("dry-run failed: %+v", dry)
	}
	afterDry, err := os.ReadFile(lhPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDry) != manualHook {
		t.Fatalf("dry-run modified lefthook.yml")
	}
	if _, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(ConfigYAMLRel))); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create config.yaml")
	}

	app1 := Run(Options{Repo: repo, Mode: ModeApply})
	if app1.Status != "ok" || app1.ExitCode != 0 || !app1.Changed {
		t.Fatalf("first apply failed: %+v", app1)
	}
	withManaged, err := os.ReadFile(lhPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(withManaged), "manual-echo") || !strings.Contains(string(withManaged), LefthookBlockBegin) {
		t.Fatalf("expected manual hook and managed block in lefthook.yml: %s", string(withManaged))
	}

	app2 := Run(Options{Repo: repo, Mode: ModeApply})
	if app2.Status != "ok" || app2.ExitCode != 0 || app2.Changed {
		t.Fatalf("second apply must be idempotent (Changed=false), got %+v", app2)
	}

	un := Run(Options{Repo: repo, Mode: ModeUninstall})
	if un.Status != "ok" || un.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", un)
	}
	afterUn, err := os.ReadFile(lhPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterUn), "manual-echo") {
		t.Fatalf("uninstall deleted manual hook: %s", string(afterUn))
	}
	if strings.Contains(string(afterUn), LefthookBlockBegin) {
		t.Fatalf("uninstall left managed block behind: %s", string(afterUn))
	}
}
