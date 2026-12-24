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

func TestValidHookPathArgForOS(t *testing.T) {
	winValid := []string{
		`C:\`,
		`C:/`,
		`C:\xzhi\runtime\releases\0.3.5\bin\xzhi-launcher.exe`,
		`D:\a\_temp\xzhi rules smoke\opt bundle\bin\xzhi-launcher.exe`,
		`D:/a/_temp/xzhi rules smoke/opt bundle/bin/xzhi-launcher.exe`,
		`C:\o'brien xzhi\xzhi-launcher.exe`,
	}
	for _, p := range winValid {
		if !validHookPathArgForOS(p, "windows") {
			t.Fatalf("expected valid Windows hook path %q", p)
		}
		if validHookPathArgForOS(p, "linux") {
			t.Fatalf("expected Windows path %q rejected on unix", p)
		}
	}
	winInvalid := []string{
		"",
		`relative\xzhi.exe`,
		`/opt/bin/xzhi`,
		`\\server\share\xzhi.exe`,
		`C:relative\xzhi.exe`,
		`C:\opt/mixed\xzhi.exe`,
		`C:\opt\\xzhi\xzhi.exe`,
		`C:\opt\xzhi\`,
		`C:\opt\xzhi\..\evil\xzhi.exe`,
		`C:\opt\.\xzhi.exe`,
		`C:\opt\%TEMP%\xzhi.exe`,
		`C:\opt\$HOME\xzhi.exe`,
		"C:\\opt\\`id`\\xzhi.exe",
		`C:\opt\quote"x\xzhi.exe`,
		"C:\\opt\\new\nline\\xzhi.exe",
		`1:\opt\xzhi.exe`,
		`C:\Tools\xzhi-launcher.exe:stream`,
		`C:/Tools/xzhi-launcher.exe:stream`,
		`C:\Tools\file:stream\xzhi-launcher.exe`,
	}
	for _, p := range winInvalid {
		if validHookPathArgForOS(p, "windows") {
			t.Fatalf("expected invalid Windows hook path %q rejected", p)
		}
	}
	if !validHookPathArgForOS("/opt/a:b/xzhi", "linux") {
		t.Fatal("expected colon in Unix path to stay allowed")
	}
	if got := normalizeHookPathForOS(`D:\a\_temp\xzhi rules\xzhi-launcher.exe`, "windows"); got != `D:/a/_temp/xzhi rules/xzhi-launcher.exe` {
		t.Fatalf("unexpected normalized Windows path: %q", got)
	}
	if got := normalizeHookPathForOS(`/opt/xzhi/bin/xzhi-launcher`, "darwin"); got != `/opt/xzhi/bin/xzhi-launcher` {
		t.Fatalf("unexpected normalized unix path: %q", got)
	}
}

func TestInitApplyCheckUninstallWithLauncherPathCrossPlatform(t *testing.T) {
	repo := initTestGitRepo(t)
	launcher := filepath.Join(t.TempDir(), "xzhi install with space", "bin", "xzhi-launcher.exe")
	manualClaude := "{\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"echo manual\"}]}]}}\n"
	claudeDir := filepath.Join(repo, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	claudePath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(claudePath, []byte(manualClaude), 0o644); err != nil {
		t.Fatal(err)
	}

	app := Run(Options{Repo: repo, Mode: ModeApply, XzhiBin: launcher})
	if app.Status != "ok" || app.ExitCode != 0 {
		t.Fatalf("apply with launcher failed: %+v", app)
	}
	chk := Run(Options{Repo: repo, Mode: ModeCheck, XzhiBin: launcher})
	if chk.Status != "ok" || chk.ExitCode != 0 || !chk.Consistent {
		t.Fatalf("check with launcher failed: %+v", chk)
	}
	lh, err := os.ReadFile(filepath.Join(repo, LefthookRel))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(lh), `\`) {
		t.Fatalf("lefthook.yml must use forward slashes for shell safety: %s", string(lh))
	}

	un := Run(Options{Repo: repo, Mode: ModeUninstall})
	if un.Status != "ok" || un.ExitCode != 0 {
		t.Fatalf("uninstall without --xzhi-bin failed: %+v", un)
	}
	afterClaude, err := os.ReadFile(claudePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(afterClaude), "echo manual") || strings.Contains(string(afterClaude), "xzhi-launcher") {
		t.Fatalf("unexpected .claude/settings.json after uninstall: %s", string(afterClaude))
	}
	for _, rel := range []string{ConfigYAMLRel, LefthookRel, CodexHooksRel} {
		if _, err := os.Lstat(filepath.Join(repo, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed by uninstall", rel)
		}
	}
}
