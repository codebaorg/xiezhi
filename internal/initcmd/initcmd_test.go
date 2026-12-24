//go:build unix

package initcmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/config"
)

func initGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("eval symlinks: %v", err)
	}
	return real
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v (%s)", args, err, out)
	}
	return string(out)
}

func writeTestFile(t *testing.T, root, rel string, data []byte, perm os.FileMode) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, root, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

func existsTestFile(t *testing.T, root, rel string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel)))
	if err == nil {
		return true
	}
	if os.IsNotExist(err) {
		return false
	}
	t.Fatalf("lstat %s: %v", rel, err)
	return false
}

func findFileResult(t *testing.T, res Result, rel string) FileResult {
	t.Helper()
	for _, f := range res.Files {
		if f.Path == rel {
			return f
		}
	}
	t.Fatalf("missing file result for %s in %+v", rel, res.Files)
	return FileResult{}
}

func hasStringWith(slice []string, sub string) bool {
	for _, s := range slice {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func tryLefthook(t *testing.T, repo string, args ...string) (bool, int, string) {
	t.Helper()
	path, err := exec.LookPath("lefthook")
	if err != nil {
		return false, 0, ""
	}
	cmd := exec.Command(path, args...)
	cmd.Dir = repo
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, 0, string(out)
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return true, ee.ExitCode(), string(out)
	}
	t.Fatalf("lefthook %v failed to run: %v (%s)", args, err, out)
	return false, -1, ""
}

func requireLefthookOK(t *testing.T, repo string, args ...string) {
	t.Helper()
	ran, rc, out := tryLefthook(t, repo, args...)
	if !ran {
		t.Log("lefthook not installed; skipping real lefthook command check")
		return
	}
	if rc != 0 {
		t.Fatalf("lefthook %v failed rc=%d: %s", args, rc, out)
	}
}

func TestRunFullLifecycleDryRunApplyIdempotentCheckDriftUninstall(t *testing.T) {
	repo := initGitRepo(t)
	pom := []byte("<project><!-- untouched --></project>\n")
	java := []byte("class Main {}\n")
	writeTestFile(t, repo, "pom.xml", pom, 0o644)
	writeTestFile(t, repo, "src/main/java/Main.java", java, 0o644)

	manualLefthook := []byte("pre-commit:\n  commands:\n    manual-lint:\n      run: echo manual\n")
	writeTestFile(t, repo, "lefthook.yml", manualLefthook, 0o644)
	manualClaude := []byte(`{
  "permissions": {"allow": ["Bash(git status)"], "deny": ["Read(.env)"]},
  "env": {"KEEP": "1"},
  "hooks": {
    "PostToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo third-party"}]}
    ]
  }
}
`)
	writeTestFile(t, repo, ".claude/settings.json", manualClaude, 0o600)
	manualCodex := []byte(`{
  "hooks": {
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo third-party-codex"}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "echo stop-third"}]}]
  },
  "custom_manual": true
}
`)
	writeTestFile(t, repo, ".codex/hooks.json", manualCodex, 0o640)

	// 1) dry-run: zero disk writes, previews, notes (including Codex project trust).
	dry := Run(Options{Repo: repo, Mode: ModeDryRun})
	if dry.ExitCode != 0 || dry.Status != "ok" {
		t.Fatalf("dry-run unexpected result: %+v", dry)
	}
	if existsTestFile(t, repo, ".xiezhi/config.yaml") {
		t.Fatal("dry-run must not create .xiezhi/config.yaml")
	}
	if !bytes.Equal(readTestFile(t, repo, "lefthook.yml"), manualLefthook) {
		t.Fatal("dry-run must not modify lefthook.yml")
	}
	if !bytes.Equal(readTestFile(t, repo, ".claude/settings.json"), manualClaude) {
		t.Fatal("dry-run must not modify .claude/settings.json")
	}
	if !bytes.Equal(readTestFile(t, repo, ".codex/hooks.json"), manualCodex) {
		t.Fatal("dry-run must not modify .codex/hooks.json")
	}
	if len(dry.Backups) != 0 {
		t.Fatalf("dry-run must not create backups: %v", dry.Backups)
	}
	for _, rel := range []string{ConfigYAMLRel, LefthookRel, ClaudeSettingsRel, CodexHooksRel} {
		f := findFileResult(t, dry, rel)
		if f.Preview == "" {
			t.Fatalf("dry-run %s missing preview", rel)
		}
	}
	if findFileResult(t, dry, LefthookRel).Action != ActionUpdate {
		t.Fatalf("expected lefthook update plan, got %+v", findFileResult(t, dry, LefthookRel))
	}
	if !hasStringWith(dry.Notes, "trust_level = \"trusted\"") || !hasStringWith(dry.Notes, "--dangerously-bypass-hook-trust") {
		t.Fatalf("missing Codex trust note: %v", dry.Notes)
	}
	var parsed map[string]any
	if err := json.Unmarshal(dry.JSON(), &parsed); err != nil {
		t.Fatalf("dry-run JSON invalid: %v", err)
	}
	notesVal, ok := parsed["notes"].([]any)
	if !ok || len(notesVal) == 0 {
		t.Fatalf("dry-run JSON notes missing: %s", dry.JSON())
	}

	// 2) apply.
	applied := Run(Options{Repo: repo, Mode: ModeApply})
	if applied.ExitCode != 0 || applied.Status != "ok" || !applied.Changed {
		t.Fatalf("apply unexpected result: %+v", applied)
	}
	if len(applied.Backups) != 3 {
		t.Fatalf("expected 3 backups for updated existing files, got %v", applied.Backups)
	}
	for _, b := range applied.Backups {
		if !existsTestFile(t, repo, b) {
			t.Fatalf("backup missing: %s", b)
		}
	}
	cfgBytes := readTestFile(t, repo, ConfigYAMLRel)
	if _, err := config.ParseYAML(bytes.NewReader(cfgBytes)); err != nil {
		t.Fatalf("generated config.yaml must parse strictly: %v", err)
	}
	lh := string(readTestFile(t, repo, LefthookRel))
	if !strings.Contains(lh, "manual-lint") || !strings.Contains(lh, "# xzhi:begin") || !strings.Contains(lh, "# xzhi:end") {
		t.Fatalf("lefthook merge missing manual hook or markers:\n%s", lh)
	}
	if !strings.Contains(lh, "use_stdin: true") {
		t.Fatalf("lefthook block missing use_stdin: true:\n%s", lh)
	}
	claudeOut := string(readTestFile(t, repo, ClaudeSettingsRel))
	for _, want := range []string{"Bash(git status)", "Read(.env)", "echo third-party", "--stage=post-tool", "--stage=stop", "--client=claude"} {
		if !strings.Contains(claudeOut, want) {
			t.Fatalf("claude settings lost %q:\n%s", want, claudeOut)
		}
	}
	codexOut := string(readTestFile(t, repo, CodexHooksRel))
	for _, want := range []string{"echo third-party-codex", "echo stop-third", `"matcher": "apply_patch"`, "--client=codex", "custom_manual"} {
		if !strings.Contains(codexOut, want) {
			t.Fatalf("codex hooks lost %q:\n%s", want, codexOut)
		}
	}
	if mode := fileMode(t, repo, ClaudeSettingsRel); mode != 0o600 {
		t.Fatalf("claude settings perm changed: %o", mode)
	}
	if mode := fileMode(t, repo, CodexHooksRel); mode != 0o640 {
		t.Fatalf("codex hooks perm changed: %o", mode)
	}
	requireLefthookOK(t, repo, "validate")

	snapshot := map[string][]byte{
		ConfigYAMLRel:     readTestFile(t, repo, ConfigYAMLRel),
		LefthookRel:       readTestFile(t, repo, LefthookRel),
		ClaudeSettingsRel: readTestFile(t, repo, ClaudeSettingsRel),
		CodexHooksRel:     readTestFile(t, repo, CodexHooksRel),
	}

	// 3) idempotent second apply: no writes, no backups.
	applied2 := Run(Options{Repo: repo, Mode: ModeApply})
	if applied2.ExitCode != 0 || applied2.Changed {
		t.Fatalf("second apply must be a no-op: %+v", applied2)
	}
	if len(applied2.Backups) != 0 {
		t.Fatalf("second apply must not create backups: %v", applied2.Backups)
	}
	if findFileResult(t, applied2, LefthookRel).Action != ActionUnchanged ||
		findFileResult(t, applied2, ClaudeSettingsRel).Action != ActionUnchanged ||
		findFileResult(t, applied2, CodexHooksRel).Action != ActionUnchanged {
		t.Fatalf("second apply expected unchanged actions: %+v", applied2.Files)
	}
	for rel, want := range snapshot {
		if !bytes.Equal(readTestFile(t, repo, rel), want) {
			t.Fatalf("second apply changed %s", rel)
		}
	}

	// 4) check consistent -> 0.
	checked := Run(Options{Repo: repo, Mode: ModeCheck})
	if checked.ExitCode != 0 || checked.Status != "ok" || !checked.Consistent {
		t.Fatalf("check expected consistent: %+v", checked)
	}

	// 5) manual edit of controlled lefthook block -> check drift (1), apply conflict refuses write.
	driftedLH := strings.Replace(lh, "--stage=pre-push", "--stage=tampered", 1)
	if driftedLH == lh {
		t.Fatal("test setup: failed to tamper controlled block")
	}
	if err := os.WriteFile(filepath.Join(repo, LefthookRel), []byte(driftedLH), 0o644); err != nil {
		t.Fatal(err)
	}
	driftCheck := Run(Options{Repo: repo, Mode: ModeCheck})
	if driftCheck.ExitCode != 1 || driftCheck.Status != "drift" || driftCheck.Consistent {
		t.Fatalf("drift check expected exit 1 drift: %+v", driftCheck)
	}
	conflictApply := Run(Options{Repo: repo, Mode: ModeApply})
	if conflictApply.ExitCode != 1 || conflictApply.Status != "conflict" {
		t.Fatalf("drifted apply must refuse: %+v", conflictApply)
	}
	if string(readTestFile(t, repo, LefthookRel)) != driftedLH {
		t.Fatal("conflicting apply must not overwrite drifted lefthook.yml")
	}
	if !bytes.Equal(readTestFile(t, repo, ConfigYAMLRel), snapshot[ConfigYAMLRel]) {
		t.Fatal("conflicting apply must not touch other targets")
	}

	// Also verify manual edit of controlled JSON node triggers drift + conflict refusal.
	driftedClaude := strings.Replace(claudeOut, "--client=claude", "--client=claude --stage=tampered", 1)
	if driftedClaude == claudeOut {
		t.Fatal("test setup: failed to tamper controlled JSON node")
	}
	if err := os.WriteFile(filepath.Join(repo, ClaudeSettingsRel), []byte(driftedClaude), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonDrift := Run(Options{Repo: repo, Mode: ModeCheck})
	if jsonDrift.ExitCode != 1 || jsonDrift.Status != "drift" {
		t.Fatalf("JSON drift check expected exit 1: %+v", jsonDrift)
	}
	jsonConflict := Run(Options{Repo: repo, Mode: ModeApply})
	if jsonConflict.ExitCode != 1 || jsonConflict.Status != "conflict" {
		t.Fatalf("JSON drift apply must refuse: %+v", jsonConflict)
	}
	if string(readTestFile(t, repo, ClaudeSettingsRel)) != driftedClaude {
		t.Fatal("conflicting apply must not overwrite drifted settings.json")
	}

	// 6) uninstall removes only controlled blocks/nodes, keeps manual config and permissions.
	un := Run(Options{Repo: repo, Mode: ModeUninstall})
	if un.ExitCode != 0 || un.Status != "ok" {
		t.Fatalf("uninstall failed: %+v", un)
	}
	unLH := string(readTestFile(t, repo, LefthookRel))
	if strings.Contains(unLH, "# xzhi:") || !strings.Contains(unLH, "manual-lint") {
		t.Fatalf("uninstall lefthook should remove only controlled block:\n%s", unLH)
	}
	requireLefthookOK(t, repo, "validate")
	unClaude := string(readTestFile(t, repo, ClaudeSettingsRel))
	if strings.Contains(unClaude, "xzhi") || strings.Contains(unClaude, "--stage=") {
		t.Fatalf("uninstall claude settings still has controlled nodes:\n%s", unClaude)
	}
	for _, want := range []string{"Bash(git status)", "Read(.env)", "echo third-party", `"KEEP": "1"`} {
		if !strings.Contains(unClaude, want) {
			t.Fatalf("uninstall claude settings lost manual %q:\n%s", want, unClaude)
		}
	}
	if mode := fileMode(t, repo, ClaudeSettingsRel); mode != 0o600 {
		t.Fatalf("uninstall changed claude settings perm: %o", mode)
	}
	unCodex := string(readTestFile(t, repo, CodexHooksRel))
	if strings.Contains(unCodex, "xzhi") || strings.Contains(unCodex, "--stage=") {
		t.Fatalf("uninstall codex hooks still has controlled nodes:\n%s", unCodex)
	}
	for _, want := range []string{"echo third-party-codex", "echo stop-third", "custom_manual"} {
		if !strings.Contains(unCodex, want) {
			t.Fatalf("uninstall codex hooks lost manual %q:\n%s", want, unCodex)
		}
	}
	if existsTestFile(t, repo, ConfigYAMLRel) {
		t.Fatal("uninstall should remove unchanged generated config.yaml")
	}
	if !bytes.Equal(readTestFile(t, repo, "pom.xml"), pom) {
		t.Fatal("uninstall changed business pom.xml bytes")
	}
	if !bytes.Equal(readTestFile(t, repo, "src/main/java/Main.java"), java) {
		t.Fatal("uninstall changed business src bytes")
	}
	if got := strings.TrimSpace(runGit(t, repo, "config", "--local", "--list")); got != "" {
		// `git init` may set core.bare/core.filemode etc; only assert init did not add xzhi keys.
		if strings.Contains(got, "xzhi") {
			t.Fatalf("git config touched by init: %s", got)
		}
	}
}

func TestRunUninstallFreshRepoRemovesAllGeneratedFiles(t *testing.T) {
	repo := initGitRepo(t)
	writeTestFile(t, repo, "pom.xml", []byte("<project/>\n"), 0o644)
	applied := Run(Options{Repo: repo, Mode: ModeApply})
	if applied.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", applied)
	}
	un := Run(Options{Repo: repo, Mode: ModeUninstall})
	if un.ExitCode != 0 || !un.Changed {
		t.Fatalf("uninstall failed: %+v", un)
	}
	for _, rel := range []string{ConfigYAMLRel, LefthookRel, ClaudeSettingsRel, CodexHooksRel} {
		if existsTestFile(t, repo, rel) {
			t.Fatalf("uninstall left generated file %s", rel)
		}
	}
	for _, dir := range []string{".xiezhi", ".claude", ".codex"} {
		if existsTestFile(t, repo, dir) {
			t.Fatalf("uninstall left empty dir %s", dir)
		}
	}
	// Uninstall on clean repo is a successful no-op.
	again := Run(Options{Repo: repo, Mode: ModeUninstall})
	if again.ExitCode != 0 || again.Changed {
		t.Fatalf("uninstall on clean repo should be no-op: %+v", again)
	}
}

func TestRunPreservesExistingConfigYAML(t *testing.T) {
	repo := initGitRepo(t)
	custom := []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n")
	writeTestFile(t, repo, ConfigYAMLRel, custom, 0o600)

	dry := Run(Options{Repo: repo, Mode: ModeDryRun})
	f := findFileResult(t, dry, ConfigYAMLRel)
	if f.Action != ActionPreserve {
		t.Fatalf("existing config.yaml must be preserved, got %+v", f)
	}
	applied := Run(Options{Repo: repo, Mode: ModeApply})
	if applied.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", applied)
	}
	if !bytes.Equal(readTestFile(t, repo, ConfigYAMLRel), custom) {
		t.Fatal("apply overwrote existing config.yaml")
	}
	if mode := fileMode(t, repo, ConfigYAMLRel); mode != 0o600 {
		t.Fatalf("config.yaml perm changed: %o", mode)
	}
	if checked := Run(Options{Repo: repo, Mode: ModeCheck}); checked.ExitCode != 0 {
		t.Fatalf("check should be consistent after apply: %+v", checked)
	}
	un := Run(Options{Repo: repo, Mode: ModeUninstall})
	if un.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", un)
	}
	if !bytes.Equal(readTestFile(t, repo, ConfigYAMLRel), custom) {
		t.Fatal("uninstall must preserve user-modified config.yaml")
	}
}

func TestRunRejectsCorruptLefthookMarkers(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"unclosed_begin", "# xzhi:begin\npre-commit:\n  commands:\n    a:\n      run: echo a\n"},
		{"end_without_begin", "pre-commit:\n  commands: {}\n# xzhi:end\n"},
		{"duplicate_begin", "# xzhi:begin\na: 1\n# xzhi:begin\nb: 2\n# xzhi:end\n"},
		{"duplicate_end", "# xzhi:begin\na: 1\n# xzhi:end\n# xzhi:end\n"},
		{"reversed", "# xzhi:end\na: 1\n# xzhi:begin\n"},
		{"unknown_marker", "# xzhi:begin\na: 1\n# xzhi:bogus\n# xzhi:end\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t)
			writeTestFile(t, repo, LefthookRel, []byte(tc.content), 0o644)
			dry := Run(Options{Repo: repo, Mode: ModeDryRun})
			if dry.ExitCode != 1 || dry.Status != "conflict" {
				t.Fatalf("dry-run expected conflict: %+v", dry)
			}
			if f := findFileResult(t, dry, LefthookRel); f.Action != ActionConflict {
				t.Fatalf("expected conflict action: %+v", f)
			}
			applied := Run(Options{Repo: repo, Mode: ModeApply})
			if applied.ExitCode != 1 || applied.Status != "conflict" {
				t.Fatalf("apply expected conflict refusal: %+v", applied)
			}
			if existsTestFile(t, repo, ConfigYAMLRel) || existsTestFile(t, repo, ClaudeSettingsRel) || existsTestFile(t, repo, CodexHooksRel) {
				t.Fatal("conflicting apply must not write any other target either")
			}
			if string(readTestFile(t, repo, LefthookRel)) != tc.content {
				t.Fatal("conflicting apply changed corrupt lefthook.yml")
			}
			checked := Run(Options{Repo: repo, Mode: ModeCheck})
			if checked.ExitCode != 1 || checked.Status != "drift" {
				t.Fatalf("check expected drift: %+v", checked)
			}
			un := Run(Options{Repo: repo, Mode: ModeUninstall})
			if un.ExitCode != 1 || un.Status != "conflict" {
				t.Fatalf("uninstall expected conflict refusal: %+v", un)
			}
			if string(readTestFile(t, repo, LefthookRel)) != tc.content {
				t.Fatal("conflicting uninstall changed corrupt lefthook.yml")
			}
		})
	}
}

func TestRunRejectsCorruptJSON(t *testing.T) {
	cases := []struct {
		name   string
		rel    string
		reason string
		data   string
	}{
		{"claude_invalid", ClaudeSettingsRel, "claude_settings_json_corrupt", "{not json"},
		{"claude_duplicate_keys", ClaudeSettingsRel, "claude_settings_json_corrupt", `{"a":1,"a":2}`},
		{"claude_trailing", ClaudeSettingsRel, "claude_settings_json_corrupt", `{"hooks":{}} trailing`},
		{"claude_non_object", ClaudeSettingsRel, "claude_settings_json_corrupt", `[1,2]`},
		{"codex_invalid", CodexHooksRel, "codex_hooks_json_corrupt", `{"hooks": `},
		{"codex_malformed_hooks", CodexHooksRel, "codex_hooks_malformed", `{"hooks": []}`},
		{"claude_malformed_group", ClaudeSettingsRel, "claude_settings_hooks_malformed", `{"hooks":{"PostToolUse":[{"hooks":"bad"}]}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t)
			writeTestFile(t, repo, tc.rel, []byte(tc.data), 0o644)
			applied := Run(Options{Repo: repo, Mode: ModeApply})
			if applied.ExitCode != 1 || applied.Status != "conflict" {
				t.Fatalf("apply expected conflict: %+v", applied)
			}
			f := findFileResult(t, applied, tc.rel)
			if f.Action != ActionConflict || f.Reason != tc.reason {
				t.Fatalf("expected %s conflict, got %+v", tc.reason, f)
			}
			if existsTestFile(t, repo, ConfigYAMLRel) || existsTestFile(t, repo, LefthookRel) {
				t.Fatal("conflicting apply must not create other targets")
			}
			if string(readTestFile(t, repo, tc.rel)) != tc.data {
				t.Fatal("conflicting apply modified corrupt JSON file")
			}
			checked := Run(Options{Repo: repo, Mode: ModeCheck})
			if checked.ExitCode != 1 || checked.Status != "drift" {
				t.Fatalf("check expected drift: %+v", checked)
			}
			un := Run(Options{Repo: repo, Mode: ModeUninstall})
			if un.ExitCode != 1 || un.Status != "conflict" {
				t.Fatalf("uninstall expected conflict: %+v", un)
			}
		})
	}
}

func TestRunJSONDriftAndUninstallNodeLevelPreservation(t *testing.T) {
	repo := initGitRepo(t)
	if res := Run(Options{Repo: repo, Mode: ModeApply}); res.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", res)
	}
	codexPath := filepath.Join(repo, CodexHooksRel)
	b, err := os.ReadFile(codexPath)
	if err != nil {
		t.Fatal(err)
	}
	drifted := strings.Replace(string(b), `"matcher": "apply_patch"`, `"matcher": "Bash"`, 1)
	if drifted == string(b) {
		t.Fatal("test setup: failed to edit codex matcher")
	}
	if err := os.WriteFile(codexPath, []byte(drifted), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := Run(Options{Repo: repo, Mode: ModeCheck}); res.ExitCode != 1 || res.Status != "drift" {
		t.Fatalf("codex matcher drift must be detected: %+v", res)
	}
	if res := Run(Options{Repo: repo, Mode: ModeApply}); res.ExitCode != 1 || res.Status != "conflict" {
		t.Fatalf("codex matcher drift must conflict on apply: %+v", res)
	}
	if got, _ := os.ReadFile(codexPath); string(got) != drifted {
		t.Fatal("conflicting apply overwrote codex hooks")
	}
	if res := Run(Options{Repo: repo, Mode: ModeUninstall}); res.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", res)
	}
	if existsTestFile(t, repo, CodexHooksRel) {
		t.Fatal("uninstall should remove hooks.json when only controlled nodes existed")
	}
}

func TestRunRejectsSymlinkTargetsAndParents(t *testing.T) {
	t.Run("symlink_file_target", func(t *testing.T) {
		repo := initGitRepo(t)
		outside := filepath.Join(t.TempDir(), "outside-lefthook.yml")
		if err := os.WriteFile(outside, []byte("original: true\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, LefthookRel)); err != nil {
			t.Fatal(err)
		}
		res := Run(Options{Repo: repo, Mode: ModeApply})
		if res.ExitCode != 1 || res.Status != "conflict" {
			t.Fatalf("expected symlink conflict: %+v", res)
		}
		if f := findFileResult(t, res, LefthookRel); f.Reason != "symlink_target_rejected" {
			t.Fatalf("expected symlink_target_rejected, got %+v", f)
		}
		got, _ := os.ReadFile(outside)
		if string(got) != "original: true\n" {
			t.Fatal("symlink target outside repo was modified")
		}
		if existsTestFile(t, repo, ConfigYAMLRel) {
			t.Fatal("conflicting apply wrote other files")
		}
	})

	t.Run("symlink_parent_dir", func(t *testing.T) {
		repo := initGitRepo(t)
		outsideDir := filepath.Join(t.TempDir(), "outside-claude")
		if err := os.MkdirAll(outsideDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideDir, filepath.Join(repo, ".claude")); err != nil {
			t.Fatal(err)
		}
		res := Run(Options{Repo: repo, Mode: ModeApply})
		if res.ExitCode != 1 || res.Status != "conflict" {
			t.Fatalf("expected parent symlink conflict: %+v", res)
		}
		if f := findFileResult(t, res, ClaudeSettingsRel); f.Reason != "symlink_parent_rejected" {
			t.Fatalf("expected symlink_parent_rejected, got %+v", f)
		}
		if _, err := os.Stat(filepath.Join(outsideDir, "settings.json")); !os.IsNotExist(err) {
			t.Fatal("write escaped through symlink parent")
		}
	})

	t.Run("symlink_inside_repo_still_rejected", func(t *testing.T) {
		repo := initGitRepo(t)
		realDir := filepath.Join(repo, "real-xiezhi")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real-xiezhi", filepath.Join(repo, ".xiezhi")); err != nil {
			t.Fatal(err)
		}
		res := Run(Options{Repo: repo, Mode: ModeApply})
		if res.ExitCode != 1 || res.Status != "conflict" {
			t.Fatalf("expected symlink conflict: %+v", res)
		}
		if f := findFileResult(t, res, ConfigYAMLRel); f.Action != ActionConflict {
			t.Fatalf("expected config conflict: %+v", f)
		}
	})
}

func TestRunPathsWithSpacesAndDangerousShellChars(t *testing.T) {
	// Repo path also includes a space via a nested directory created by git init.
	spaceRoot := filepath.Join(t.TempDir(), "repo with space")
	if err := os.MkdirAll(spaceRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, spaceRoot, "init", "-q")
	realSpace, err := filepath.EvalSymlinks(spaceRoot)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, realSpace, "pom.xml", []byte("<project/>\n"), 0o644)

	sha := strings.Repeat("a", 64)
	opts := Options{
		Repo:           realSpace,
		Mode:           ModeApply,
		XzhiBin:        "/opt/xzhi install with space/bin/xzhi",
		GitleaksBin:    "/opt/tools with space/gitleaks",
		GitleaksSHA256: sha,
		GitleaksConfig: "/etc/xzhi config/gitleaks.toml",
		GitleaksIgnore: "/etc/xzhi config/gitleaks.ignore",
		ConfigPath:     "/etc/xzhi config/config.yaml",
	}
	res := Run(opts)
	if res.ExitCode != 0 || res.Status != "ok" {
		t.Fatalf("apply with spaced paths failed: %+v", res)
	}
	lh := string(readTestFile(t, realSpace, LefthookRel))
	wantPre := `run: '"/opt/xzhi install with space/bin/xzhi" check --stage=pre-commit --config "/etc/xzhi config/config.yaml" --gitleaks-bin "/opt/tools with space/gitleaks" --gitleaks-sha256 "` + sha + `" --gitleaks-config "/etc/xzhi config/gitleaks.toml" --gitleaks-ignore "/etc/xzhi config/gitleaks.ignore"'`
	if !strings.Contains(lh, wantPre) {
		t.Fatalf("spaced pre-commit command not correctly quoted:\n%s", lh)
	}
	if strings.Contains(lh, "/Users/") || strings.Contains(lh, "/home/") {
		t.Fatalf("generated lefthook contains personal path: %s", lh)
	}
	claudeOut := string(readTestFile(t, realSpace, ClaudeSettingsRel))
	if !strings.Contains(claudeOut, `/opt/xzhi install with space/bin/xzhi`) {
		t.Fatalf("claude hooks missing spaced xzhi path:\n%s", claudeOut)
	}
	ranV, rcV, outV := tryLefthook(t, realSpace, "validate")
	if ranV && rcV != 0 {
		t.Fatalf("lefthook validate failed for spaced paths rc=%d: %s", rcV, outV)
	}
	ranI, rcI, outI := tryLefthook(t, realSpace, "install")
	if ranI && rcI != 0 {
		t.Fatalf("lefthook install failed for spaced paths rc=%d: %s", rcI, outI)
	}
	if ranI && !existsTestFile(t, realSpace, ".git/hooks/pre-commit") {
		t.Fatal("lefthook install did not create .git/hooks/pre-commit")
	}
	checkOpts := opts
	checkOpts.Mode = ModeCheck
	if res := Run(checkOpts); res.ExitCode != 0 {
		t.Fatalf("check after spaced apply should be consistent: %+v", res)
	}

	// Default (omitted) paths must use controlled placeholders, never personal paths.
	repo2 := initGitRepo(t)
	res2 := Run(Options{Repo: repo2, Mode: ModeApply})
	if res2.ExitCode != 0 {
		t.Fatalf("placeholder apply failed: %+v", res2)
	}
	lh2 := string(readTestFile(t, repo2, LefthookRel))
	for _, ph := range []string{"<trusted-xzhi>", "<trusted-config>", "<trusted-gitleaks>", "<trusted-gitleaks-sha256>", "<trusted-gitleaks-config>", "<trusted-gitleaks-ignore>"} {
		if !strings.Contains(lh2, ph) {
			t.Fatalf("lefthook placeholder %s missing:\n%s", ph, lh2)
		}
	}
	if strings.Contains(lh2, "/Users/") {
		t.Fatalf("default lefthook must not hardcode personal path:\n%s", lh2)
	}

	// Reject dangerous shell characters / relative paths / bad SHA-256 before any write.
	badOpts := []Options{
		{Repo: repo2, Mode: ModeApply, XzhiBin: "/opt/$HOME/xzhi"},
		{Repo: repo2, Mode: ModeApply, XzhiBin: "/opt/`id`/xzhi"},
		{Repo: repo2, Mode: ModeApply, XzhiBin: `/opt/quote"x/xzhi`},
		{Repo: repo2, Mode: ModeApply, XzhiBin: `/opt/back\x/xzhi`},
		{Repo: repo2, Mode: ModeApply, XzhiBin: "/opt/new\nline/xzhi"},
		{Repo: repo2, Mode: ModeApply, XzhiBin: "relative/xzhi"},
		{Repo: repo2, Mode: ModeApply, GitleaksSHA256: "deadbeef"},
	}
	for _, o := range badOpts {
		r := Run(o)
		if r.ExitCode != 2 || r.Status != "error" || len(r.Errors) == 0 {
			t.Fatalf("expected option validation error for %+v, got %+v", o, r)
		}
	}

	// Single quotes are safe: doubled inside YAML's single-quoted scalar.
	repo3 := initGitRepo(t)
	r3 := Run(Options{Repo: repo3, Mode: ModeApply, XzhiBin: "/opt/o'brien xzhi/xzhi"})
	if r3.ExitCode != 0 {
		t.Fatalf("single-quote path apply failed: %+v", r3)
	}
	requireLefthookOK(t, repo3, "validate")
}

func TestRunRejectsNonGitRepoAndResolvesSubdirToRealRoot(t *testing.T) {
	nonGit := t.TempDir()
	res := Run(Options{Repo: nonGit, Mode: ModeDryRun})
	if res.ExitCode != 2 || res.Status != "error" {
		t.Fatalf("expected not-git error, got %+v", res)
	}
	repo := initGitRepo(t)
	sub := filepath.Join(repo, "module", "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	applied := Run(Options{Repo: sub, Mode: ModeApply})
	if applied.ExitCode != 0 {
		t.Fatalf("apply from subdir failed: %+v", applied)
	}
	if applied.RepoRoot != repo {
		t.Fatalf("expected real git root %s, got %s", repo, applied.RepoRoot)
	}
	if !existsTestFile(t, repo, LefthookRel) || existsTestFile(t, sub, LefthookRel) {
		t.Fatal("init must write at real git root, not subdir")
	}
}

func TestGeneratedConfigYAMLAndLefthookTemplateContract(t *testing.T) {
	cfg, err := config.ParseYAML(strings.NewReader(defaultConfigYAML))
	if err != nil {
		t.Fatalf("default config yaml must parse strictly: %v", err)
	}
	if cfg.SchemaVersion != 1 || cfg.Rules.Gitleaks != "block" {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	for _, lvl := range []string{cfg.Rules.Fastcheck, cfg.Rules.CommitMsg, cfg.Rules.PMD, cfg.Rules.Spotless, cfg.Rules.Archunit, cfg.Rules.Enforcer} {
		if lvl != "warn" {
			t.Fatalf("expected warn defaults, got %+v", cfg.Rules)
		}
	}
	if cfg.AgentHooks.AllowContinue || cfg.AgentHooks.StopMaxRetries != 0 {
		t.Fatalf("unsafe agent_hooks defaults: %+v", cfg.AgentHooks)
	}

	tpl, err := os.ReadFile(filepath.Join("..", "..", "templates", "lefthook.yml"))
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	block := buildFullLefthookBlock(resolveHookPaths(Options{}))
	for _, line := range strings.Split(string(tpl), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "run: '") || trimmed == "use_stdin: true" {
			if !strings.Contains(block, trimmed) {
				t.Fatalf("generated lefthook block diverges from templates/lefthook.yml line: %s", trimmed)
			}
		}
	}
	if !strings.Contains(block, "lefthook 2.3.3") || !strings.Contains(block, "T") {
		t.Fatal("generated block must document lefthook 2.3.3 pure T type-change gap")
	}
	if strings.Count(block, LefthookBlockBegin) != 1 || strings.Count(block, LefthookBlockEnd) != 1 {
		t.Fatal("generated block must contain exactly one begin/end marker pair")
	}
}

func fileMode(t *testing.T, root, rel string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			out[filepath.ToSlash(rel)] = fmt.Sprintf("symlink:%o:%s", info.Mode().Perm(), target)
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		out[filepath.ToSlash(rel)] = fmt.Sprintf("file:%o:%x", info.Mode().Perm(), b)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func assertSnapshotsEqual(t *testing.T, label string, want, got map[string]string) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("%s: file count changed: want %v got %v", label, want, got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: %s changed: want %q got %q", label, k, v, got[k])
		}
	}
}

// P0-1: GIT_DIR / GIT_WORK_TREE / other git location env vars must not hijack
// the repository selected by --repo.
func TestRunCleansGitEnvAndBindsExplicitRepo(t *testing.T) {
	repoA := initGitRepo(t)
	repoB := initGitRepo(t)
	writeTestFile(t, repoA, "pom.xml", []byte("<project>A</project>\n"), 0o644)
	writeTestFile(t, repoB, "pom.xml", []byte("<project>B</project>\n"), 0o644)
	if res := Run(Options{Repo: repoB, Mode: ModeApply}); res.ExitCode != 0 {
		t.Fatalf("setup apply repoB failed: %+v", res)
	}
	beforeB := snapshotTree(t, repoB)
	beforeA := snapshotTree(t, repoA)

	t.Setenv("GIT_DIR", filepath.Join(repoB, ".git"))
	t.Setenv("GIT_WORK_TREE", repoB)
	t.Setenv("GIT_COMMON_DIR", filepath.Join(repoB, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(repoB, ".git", "index"))
	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(repoB, ".git", "objects"))
	t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", filepath.Join(repoB, ".git", "objects"))
	t.Setenv("GIT_CONFIG_PARAMETERS", "'user.name'='hijack'")

	appliedA := Run(Options{Repo: repoA, Mode: ModeApply})
	if appliedA.ExitCode != 0 || appliedA.Status != "ok" {
		t.Fatalf("apply repoA with hostile git env failed: %+v", appliedA)
	}
	if appliedA.RepoRoot != repoA {
		t.Fatalf("repoA apply resolved wrong root: want %s got %s", repoA, appliedA.RepoRoot)
	}
	if !bytes.Equal(readTestFile(t, repoA, "pom.xml"), []byte("<project>A</project>\n")) {
		t.Fatal("repoA pom.xml changed")
	}
	for _, rel := range []string{ConfigYAMLRel, LefthookRel, ClaudeSettingsRel, CodexHooksRel} {
		if !existsTestFile(t, repoA, rel) {
			t.Fatalf("apply did not create %s in repoA", rel)
		}
	}
	assertSnapshotsEqual(t, "repoB after repoA apply", beforeB, snapshotTree(t, repoB))

	uninstalledA := Run(Options{Repo: repoA, Mode: ModeUninstall})
	if uninstalledA.ExitCode != 0 || uninstalledA.Status != "ok" {
		t.Fatalf("uninstall repoA with hostile git env failed: %+v", uninstalledA)
	}
	if uninstalledA.RepoRoot != repoA {
		t.Fatalf("repoA uninstall resolved wrong root: want %s got %s", repoA, uninstalledA.RepoRoot)
	}
	for _, rel := range []string{ConfigYAMLRel, LefthookRel, ClaudeSettingsRel, CodexHooksRel} {
		if existsTestFile(t, repoA, rel) {
			t.Fatalf("uninstall left %s in repoA", rel)
		}
	}
	assertSnapshotsEqual(t, "repoB after repoA uninstall", beforeB, snapshotTree(t, repoB))
	// repoA should now differ from before only by (none) - restore exact baseline.
	afterA := snapshotTree(t, repoA)
	if len(afterA) != len(beforeA) {
		t.Fatalf("repoA file set changed after apply+uninstall: before=%v after=%v", beforeA, afterA)
	}
	for k, v := range beforeA {
		if afterA[k] != v {
			t.Fatalf("repoA %s not restored after uninstall", k)
		}
	}
}

func TestMinimalGitEnvExcludesLocationOverrides(t *testing.T) {
	t.Setenv("GIT_DIR", "/evil/.git")
	t.Setenv("GIT_WORK_TREE", "/evil")
	t.Setenv("GIT_INDEX_FILE", "/evil/index")
	t.Setenv("GIT_COMMON_DIR", "/evil/common")
	t.Setenv("GIT_OBJECT_DIRECTORY", "/evil/objects")
	t.Setenv("GIT_ALTERNATE_OBJECT_DIRECTORIES", "/evil/alt")
	env := minimalGitEnv()
	joined := strings.Join(env, "\n")
	for _, forbidden := range []string{"GIT_DIR=", "GIT_WORK_TREE=", "GIT_INDEX_FILE=", "GIT_COMMON_DIR=", "GIT_OBJECT_DIRECTORY=", "GIT_ALTERNATE_OBJECT_DIRECTORIES="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("minimalGitEnv leaked %s: %v", forbidden, env)
		}
	}
	for _, required := range []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1"} {
		found := false
		for _, e := range env {
			if e == required {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("minimalGitEnv missing %s: %v", required, env)
		}
	}
}

func TestPathWithinRoot(t *testing.T) {
	cases := []struct {
		target string
		root   string
		want   bool
	}{
		{"/tmp/repo", "/tmp/repo", true},
		{"/tmp/repo/sub/dir", "/tmp/repo", true},
		{"/tmp/repo2", "/tmp/repo", false},
		{"/tmp/repo/../other", "/tmp/repo", false},
		{"/tmp/other", "/tmp/repo", false},
	}
	for _, tc := range cases {
		if got := pathWithinRoot(tc.target, tc.root); got != tc.want {
			t.Fatalf("pathWithinRoot(%q,%q)=%v want %v", tc.target, tc.root, got, tc.want)
		}
	}
}

func TestResolveRepoRootPreservesEdgeSpacesInPath(t *testing.T) {
	base := t.TempDir()
	edgeRepo := filepath.Join(base, " repo edge spaces ")
	if err := os.MkdirAll(edgeRepo, 0o755); err != nil {
		t.Skipf("filesystem does not allow edge-space path: %v", err)
	}
	runGit(t, edgeRepo, "init", "-q")
	realEdge, err := filepath.EvalSymlinks(edgeRepo)
	if err != nil {
		t.Fatal(err)
	}
	res := Run(Options{Repo: realEdge, Mode: ModeApply})
	if res.ExitCode != 0 || res.Status != "ok" {
		t.Fatalf("edge-space repo apply failed: %+v", res)
	}
	if res.RepoRoot != realEdge {
		t.Fatalf("edge-space root trimmed/corrupted: want %q got %q", realEdge, res.RepoRoot)
	}
	if !existsTestFile(t, realEdge, LefthookRel) {
		t.Fatal("edge-space repo did not receive lefthook.yml")
	}
}

// P0-2: a third-party Hook under a repo path containing "xzhi" must never be
// treated as a controlled node (no conflict on apply, no deletion on uninstall).
func TestRunPreservesThirdPartyHooksUnderXzhiNamedRepoPath(t *testing.T) {
	base := t.TempDir()
	repoPath := filepath.Join(base, "xzhi-demo-repo")
	if err := os.MkdirAll(repoPath, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoPath, "init", "-q")
	repo, err := filepath.EvalSymlinks(repoPath)
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, repo, "pom.xml", []byte("<project/>\n"), 0o644)
	script := filepath.Join(repo, "scripts", "custom-lint.sh")
	fakeXzhi := filepath.Join(repo, "scripts", "xzhi")
	thirdClaude1 := script + " --fix"
	thirdClaude2 := fakeXzhi + " --version"
	thirdClaude3 := fakeXzhi + " check --stage=ci --client=claude"
	thirdClaude4 := fakeXzhi + " check --stage=post-tool --client=codex"
	claudeJSON := `{
  "permissions": {"allow": ["Bash(git status)"]},
  "hooks": {
    "PostToolUse": [
      {"matcher": "Bash", "hooks": [
        {"type": "command", "command": ` + mustJSONString(t, thirdClaude1) + `},
        {"type": "command", "command": ` + mustJSONString(t, thirdClaude2) + `},
        {"type": "command", "command": ` + mustJSONString(t, thirdClaude3) + `},
        {"type": "command", "command": ` + mustJSONString(t, thirdClaude4) + `}
      ]}
    ]
  }
}
`
	thirdCodex := script + " --codex"
	codexJSON := `{
  "hooks": {
    "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": ` + mustJSONString(t, thirdCodex) + `}]}],
    "Stop": [{"hooks": [{"type": "command", "command": ` + mustJSONString(t, script+" stop") + `}]}]
  }
}
`
	writeTestFile(t, repo, ClaudeSettingsRel, []byte(claudeJSON), 0o600)
	writeTestFile(t, repo, CodexHooksRel, []byte(codexJSON), 0o644)

	applied := Run(Options{Repo: repo, Mode: ModeApply})
	if applied.ExitCode != 0 || applied.Status != "ok" {
		t.Fatalf("apply must not treat path-substring third-party hooks as managed: %+v", applied)
	}
	if f := findFileResult(t, applied, ClaudeSettingsRel); f.Action != ActionUpdate {
		t.Fatalf("expected settings update (append controlled hooks), got %+v", f)
	}
	claudeOut := string(readTestFile(t, repo, ClaudeSettingsRel))
	for _, want := range []string{thirdClaude1, thirdClaude2, thirdClaude3, thirdClaude4, "Bash(git status)", "--stage=post-tool --client=claude"} {
		if !strings.Contains(claudeOut, want) {
			t.Fatalf("claude settings lost %q:\n%s", want, claudeOut)
		}
	}
	codexOut := string(readTestFile(t, repo, CodexHooksRel))
	for _, want := range []string{thirdCodex, script + " stop", `"matcher": "apply_patch"`} {
		if !strings.Contains(codexOut, want) {
			t.Fatalf("codex hooks lost %q:\n%s", want, codexOut)
		}
	}
	if res := Run(Options{Repo: repo, Mode: ModeCheck}); res.ExitCode != 0 {
		t.Fatalf("check after apply expected 0: %+v", res)
	}

	un := Run(Options{Repo: repo, Mode: ModeUninstall})
	if un.ExitCode != 0 || un.Status != "ok" {
		t.Fatalf("uninstall failed: %+v", un)
	}
	if !existsTestFile(t, repo, ClaudeSettingsRel) || !existsTestFile(t, repo, CodexHooksRel) {
		t.Fatal("uninstall must not delete settings/hooks files containing third-party hooks")
	}
	claudeAfter := string(readTestFile(t, repo, ClaudeSettingsRel))
	for _, want := range []string{thirdClaude1, thirdClaude2, thirdClaude3, thirdClaude4, "Bash(git status)"} {
		if !strings.Contains(claudeAfter, want) {
			t.Fatalf("uninstall removed third-party claude hook %q:\n%s", want, claudeAfter)
		}
	}
	if strings.Contains(claudeAfter, "--stage=stop") || strings.Contains(claudeAfter, "check --stage=post-tool --client=claude") {
		t.Fatalf("uninstall left controlled claude hook:\n%s", claudeAfter)
	}
	codexAfter := string(readTestFile(t, repo, CodexHooksRel))
	for _, want := range []string{thirdCodex, script + " stop"} {
		if !strings.Contains(codexAfter, want) {
			t.Fatalf("uninstall removed third-party codex hook %q:\n%s", want, codexAfter)
		}
	}
	if strings.Contains(codexAfter, "check --stage=stop --client=codex") || strings.Contains(codexAfter, "check --stage=post-tool --client=codex") {
		t.Fatalf("uninstall left controlled codex hook:\n%s", codexAfter)
	}
	if mode := fileMode(t, repo, ClaudeSettingsRel); mode != 0o600 {
		t.Fatalf("uninstall changed settings permission: %o", mode)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestIsManagedCommandPrecision(t *testing.T) {
	claudeSpec := claudeHooksSpec(resolveHookPaths(Options{}))
	codexSpec := codexHooksSpec(resolveHookPaths(Options{}))
	cases := []struct {
		name string
		cmd  string
		spec hooksSpec
		want bool
	}{
		{"placeholder_claude", `"<trusted-xzhi>" check --stage=post-tool --client=claude --config "<trusted-config>"`, claudeSpec, true},
		{"basename_claude", `/usr/local/bin/xzhi check --stage=stop --client=claude --config /etc/x.yaml`, claudeSpec, true},
		{"basename_exe_codex", `/usr/local/bin/xzhi.exe check --stage=post-tool --client=codex`, codexSpec, true},
		{"basename_launcher_claude", `/opt/xzhi/runtime/current/bin/xzhi-launcher check --stage=post-tool --client=claude`, claudeSpec, true},
		{"basename_launcher_exe_codex", `/usr/local/bin/xzhi-launcher.exe check --stage=stop --client=codex`, codexSpec, true},
		{"path_contains_xzhi_script", `/workspace/xzhi-demo-repo/scripts/custom-lint.sh check --stage=post-tool --client=claude`, claudeSpec, false},
		{"basename_xzhi_no_check", `/workspace/xzhi-demo-repo/scripts/xzhi --version`, claudeSpec, false},
		{"basename_xzhi_wrong_stage", `/workspace/xzhi-demo-repo/scripts/xzhi check --stage=ci --client=claude`, claudeSpec, false},
		{"client_mismatch", `"<trusted-xzhi>" check --stage=post-tool --client=codex`, claudeSpec, false},
	}
	for _, tc := range cases {
		if got := isManagedCommand(tc.cmd, tc.spec); got != tc.want {
			t.Fatalf("%s: isManagedCommand(%q)=%v want %v", tc.name, tc.cmd, got, tc.want)
		}
	}

	winCases := []struct {
		name string
		cmd  string
		spec hooksSpec
		want bool
	}{
		{"win_upper_slash", `"C:/Tools/XZHI-LAUNCHER.EXE" check --stage=stop --client=claude`, claudeSpec, true},
		{"win_backslash_quoted", `"C:\Tools\xzhi-launcher.exe" check --stage=stop --client=claude`, claudeSpec, true},
		{"win_backslash_spaces", `"C:\Program Files\xzhi\bin\XZHI-LAUNCHER.EXE" check --stage=post-tool --client=codex`, codexSpec, true},
		{"win_unquoted_backslash", `C:\xzhi\bin\xzhi-launcher.exe check --stage=stop --client=codex`, codexSpec, true},
		{"win_extra_suffix_rejected", `"C:\Tools\xzhi-launcher-extra.exe" check --stage=stop --client=claude`, claudeSpec, false},
		{"win_custom_exe_case_fold", `"D:\Custom\MY-BIN.EXE" check --stage=stop --client=claude`, hooksSpec{client: "claude", exes: []string{"d:/custom/my-bin.exe"}}, true},
		{"win_wrong_client_rejected", `"C:\Tools\xzhi-launcher.exe" check --stage=stop --client=codex`, claudeSpec, false},
	}
	for _, tc := range winCases {
		if got := isManagedCommandForOS(tc.cmd, tc.spec, "windows"); got != tc.want {
			t.Fatalf("%s: isManagedCommandForOS(%q, windows)=%v want %v", tc.name, tc.cmd, got, tc.want)
		}
	}
	if isManagedCommandForOS(`/opt/XZHI-LAUNCHER check --stage=stop --client=claude`, claudeSpec, "linux") {
		t.Fatal("unix must remain case-sensitive for launcher basename")
	}
}

// P1-1: colliding hook/command keys in manual lefthook.yml must conflict/refuse.
func TestRunRejectsLefthookOverlappingHookOrCommandKeys(t *testing.T) {
	commandCases := []struct {
		name    string
		event   string
		command string
	}{
		{"pre_commit_command", "pre-commit", "xzhi-pre-commit"},
		{"commit_msg_command", "commit-msg", "xzhi-commit-msg"},
		{"pre_push_command", "pre-push", "xzhi-pre-push"},
		{"cross_managed_command", "pre-commit", "xzhi-commit-msg"},
	}
	for _, tc := range commandCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initGitRepo(t)
			content := tc.event + ":\n  commands:\n    " + tc.command + ":\n      run: echo manual-collision\n"
			writeTestFile(t, repo, LefthookRel, []byte(content), 0o644)
			dry := Run(Options{Repo: repo, Mode: ModeDryRun})
			if dry.ExitCode != 1 || dry.Status != "conflict" {
				t.Fatalf("dry-run expected conflict: %+v", dry)
			}
			f := findFileResult(t, dry, LefthookRel)
			if f.Action != ActionConflict || f.Reason != "lefthook_managed_command_name_conflict" {
				t.Fatalf("expected lefthook_managed_command_name_conflict, got %+v", f)
			}
			applied := Run(Options{Repo: repo, Mode: ModeApply})
			if applied.ExitCode != 1 || applied.Status != "conflict" {
				t.Fatalf("apply expected conflict refusal: %+v", applied)
			}
			if string(readTestFile(t, repo, LefthookRel)) != content {
				t.Fatal("conflicting apply changed lefthook.yml")
			}
			if existsTestFile(t, repo, ConfigYAMLRel) || existsTestFile(t, repo, ClaudeSettingsRel) || existsTestFile(t, repo, CodexHooksRel) {
				t.Fatal("conflicting apply wrote other targets")
			}
			if checked := Run(Options{Repo: repo, Mode: ModeCheck}); checked.ExitCode != 1 || checked.Status != "drift" {
				t.Fatalf("check expected drift: %+v", checked)
			}
		})
	}

	t.Run("duplicate_top_level_hook_key", func(t *testing.T) {
		repo := initGitRepo(t)
		content := "pre-commit:\n  commands:\n    a:\n      run: echo a\npre-commit:\n  commands:\n    b:\n      run: echo b\n"
		writeTestFile(t, repo, LefthookRel, []byte(content), 0o644)
		applied := Run(Options{Repo: repo, Mode: ModeApply})
		if applied.ExitCode != 1 || applied.Status != "conflict" {
			t.Fatalf("duplicate hook key apply expected conflict: %+v", applied)
		}
		f := findFileResult(t, applied, LefthookRel)
		if f.Action != ActionConflict || f.Reason != "lefthook_multiple_manual_hook_sections_conflict" {
			t.Fatalf("expected duplicate hook conflict reason, got %+v", f)
		}
		if string(readTestFile(t, repo, LefthookRel)) != content {
			t.Fatal("conflicting apply changed lefthook.yml")
		}
	})

	// Single overlapping hook key with non-colliding manual commands remains a
	// supported, valid splice (preserves manual hooks outside the block).
	t.Run("single_overlap_valid_splice", func(t *testing.T) {
		repo := initGitRepo(t)
		content := "pre-commit:\n  commands:\n    manual-lint:\n      run: echo manual\n"
		writeTestFile(t, repo, LefthookRel, []byte(content), 0o644)
		if res := Run(Options{Repo: repo, Mode: ModeApply}); res.ExitCode != 0 {
			t.Fatalf("single overlap apply should succeed: %+v", res)
		}
		if ran, rc, out := tryLefthook(t, repo, "validate"); ran && rc != 0 {
			t.Fatalf("lefthook validate failed after single-overlap splice rc=%d: %s", rc, out)
		}
		if res := Run(Options{Repo: repo, Mode: ModeUninstall}); res.ExitCode != 0 {
			t.Fatalf("single overlap uninstall failed: %+v", res)
		}
		if got := string(readTestFile(t, repo, LefthookRel)); got != content {
			t.Fatalf("single overlap uninstall did not restore manual hooks:\nwant:%s\ngot:%s", content, got)
		}
	})
}

// P2-1: dry-run preflights backup directory symlinks and consistent reflects changes.
func TestRunDryRunBackupDirPreflightAndConsistency(t *testing.T) {
	t.Run("backups_symlink", func(t *testing.T) {
		repo := initGitRepo(t)
		writeTestFile(t, repo, LefthookRel, []byte("pre-commit:\n  commands:\n    manual:\n      run: echo manual\n"), 0o644)
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(repo, ".xiezhi"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(repo, ".xiezhi", "backups")); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, repo)
		for _, mode := range []Mode{ModeDryRun, ModeApply, ModeCheck} {
			res := Run(Options{Repo: repo, Mode: mode})
			if res.ExitCode != 1 {
				t.Fatalf("mode %s expected non-zero conflict/error, got %+v", mode, res)
			}
			if mode != ModeCheck && res.Status != "conflict" {
				t.Fatalf("mode %s expected conflict status, got %+v", mode, res)
			}
			if !hasStringWith(res.Conflicts, ".xiezhi/backups") || !hasStringWith(res.Conflicts, "symlink") {
				t.Fatalf("mode %s conflicts missing backup symlink report: %v", mode, res.Conflicts)
			}
			assertSnapshotsEqual(t, "repo after "+string(mode), before, snapshotTree(t, repo))
			entries, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("mode %s wrote through backups symlink: %v", mode, entries)
			}
		}
	})

	t.Run("xiezhi_dir_symlink_dry_run", func(t *testing.T) {
		repo := initGitRepo(t)
		writeTestFile(t, repo, LefthookRel, []byte("pre-commit:\n  commands:\n    manual:\n      run: echo manual\n"), 0o644)
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(repo, ".xiezhi")); err != nil {
			t.Fatal(err)
		}
		before := snapshotTree(t, repo)
		res := Run(Options{Repo: repo, Mode: ModeDryRun})
		if res.ExitCode != 1 || res.Status != "conflict" {
			t.Fatalf("dry-run expected conflict for .xiezhi symlink: %+v", res)
		}
		if !hasStringWith(res.Conflicts, ".xiezhi") {
			t.Fatalf("conflicts missing .xiezhi symlink: %v", res.Conflicts)
		}
		assertSnapshotsEqual(t, "repo after dry-run", before, snapshotTree(t, repo))
	})

	t.Run("dry_run_consistent_reflects_changes", func(t *testing.T) {
		repo := initGitRepo(t)
		fresh := Run(Options{Repo: repo, Mode: ModeDryRun})
		if fresh.ExitCode != 0 || fresh.Status != "ok" {
			t.Fatalf("fresh dry-run unexpected: %+v", fresh)
		}
		if fresh.Consistent {
			t.Fatalf("dry-run with pending creates must set consistent=false: %+v", fresh)
		}
		if applied := Run(Options{Repo: repo, Mode: ModeApply}); applied.ExitCode != 0 {
			t.Fatalf("apply failed: %+v", applied)
		}
		clean := Run(Options{Repo: repo, Mode: ModeDryRun})
		if clean.ExitCode != 0 || clean.Status != "ok" {
			t.Fatalf("clean dry-run unexpected: %+v", clean)
		}
		if !clean.Consistent {
			t.Fatalf("dry-run with no changes must set consistent=true: %+v", clean)
		}
		if err := os.Remove(filepath.Join(repo, LefthookRel)); err != nil {
			t.Fatal(err)
		}
		needsCreate := Run(Options{Repo: repo, Mode: ModeDryRun})
		if needsCreate.ExitCode != 0 || needsCreate.Consistent {
			t.Fatalf("dry-run with pending create must be inconsistent: %+v", needsCreate)
		}
	})

	t.Run("non_canonical_paths_rejected", func(t *testing.T) {
		cases := []string{
			"/opt//bin/xzhi",
			"/opt/bin//",
			"/opt/bin/xzhi/",
			"//opt/bin/xzhi",
		}
		for _, p := range cases {
			if validHookPathArg(p) {
				t.Fatalf("validHookPathArg(%q) must reject non-canonical path", p)
			}
		}
		if !validHookPathArg("/opt/bin with space/xzhi") {
			t.Fatal("valid clean spaced path must be accepted")
		}
		repo := initGitRepo(t)
		for _, p := range cases {
			res := Run(Options{Repo: repo, Mode: ModeApply, XzhiBin: p})
			if res.ExitCode != 2 || res.Status != "error" {
				t.Fatalf("non-canonical path %q expected validation error, got %+v", p, res)
			}
		}
		if existsTestFile(t, repo, ConfigYAMLRel) {
			t.Fatal("validation error must not write files")
		}
	})
}
