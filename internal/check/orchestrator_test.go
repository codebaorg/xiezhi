//go:build unix

package check

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/executil"
	"xiezhi/internal/fastcheck"
	"xiezhi/internal/verdict"
)

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + dir,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e.com",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e.com",
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, errBuf.String())
	}
	return strings.TrimSpace(out.String())
}

func TestPostToolNoSecretLeakOnTrailingToken(t *testing.T) {
	repo := t.TempDir()
	marker := "SYNTH_MARKER_LEAK_CHECK_777"
	_ = os.WriteFile(filepath.Join(repo, "bad.json"), []byte(`{} "`+marker+`"`), 0o644)
	payload := `{"hook_event_name":"PostToolUse","tool_name":"Edit","cwd":"` + repo + `","tool_input":{"file_path":"bad.json"}}`
	out := Run(context.Background(), Options{
		Stage: "post-tool", Client: "claude", RepoPath: repo, Stdin: strings.NewReader(payload),
	})
	if out.ExitCode != 0 {
		t.Fatalf("expected 0, got %d", out.ExitCode)
	}
	if !strings.Contains(string(out.JSON), "json-syntax") {
		t.Fatalf("expected json-syntax finding, got %s", out.JSON)
	}
	if strings.Contains(string(out.JSON), marker) {
		t.Fatalf("marker leaked in PostToolUse output: %s", out.JSON)
	}
}

func TestStopReadOnlyAndAllowContinueRejected(t *testing.T) {
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "bad.json"), []byte(`{broken`), 0o644)

	cfgDefault := filepath.Join(t.TempDir(), "cfg-default.json")
	_ = os.WriteFile(cfgDefault, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)
	payload := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1","tool_use_id":"u1","cwd":"` + repo + `"}`
	out1 := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: repo, ConfigPath: cfgDefault,
		Stdin: strings.NewReader(payload),
	})
	if out1.ExitCode != 0 {
		t.Fatalf("stop must exit 0, got %d", out1.ExitCode)
	}
	if strings.Contains(string(out1.JSON), `"decision":"block"`) || !strings.Contains(string(out1.JSON), "json-syntax") {
		t.Fatalf("expected read-only systemMessage with json-syntax and no decision:block, got %s", out1.JSON)
	}

	// Old config with allow_continue:true MUST fail closed with config_load_failed (never silently ignored!).
	cfgLegacy := filepath.Join(t.TempDir(), "cfg-legacy.json")
	_ = os.WriteFile(cfgLegacy, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"},"agent_hooks":{"allow_continue":true,"stop_max_retries":2}}`), 0o600)
	out2 := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: repo, ConfigPath: cfgLegacy,
		Stdin: strings.NewReader(payload),
	})
	if out2.ExitCode != 0 || !strings.Contains(string(out2.JSON), "config_load_failed") || strings.Contains(string(out2.JSON), `"decision":"block"`) {
		t.Fatalf("expected legacy allow_continue:true to fail closed with config_load_failed, got %d: %s", out2.ExitCode, out2.JSON)
	}
}

func TestPreCommitSeparateReplaceRefAndTypeChange(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)
	glCfg := filepath.Join(t.TempDir(), "gl.toml")
	glIgn := filepath.Join(t.TempDir(), "gl.ign")
	_ = os.WriteFile(glCfg, []byte("# ok\n"), 0o600)
	_ = os.WriteFile(glIgn, []byte(""), 0o600)
	glStub := filepath.Join(t.TempDir(), "gl-stub")
	_ = os.WriteFile(glStub, []byte("#!/bin/sh\nprintf '[]'\nexit 0\n"), 0o755)

	// Case 1: ONLY replace ref hiding bad d.json.
	r1 := t.TempDir()
	runGitTest(t, r1, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(r1, "d.json"), []byte(`{"ok":true}`+"\n"), 0o644)
	runGitTest(t, r1, "add", "d.json")
	runGitTest(t, r1, "commit", "-m", "chore: base")
	goodBlob := runGitTest(t, r1, "rev-parse", "HEAD:d.json")
	_ = os.WriteFile(filepath.Join(r1, "d.json"), []byte("{bad"), 0o644)
	runGitTest(t, r1, "add", "d.json")
	badBlob := runGitTest(t, r1, "rev-parse", ":d.json")
	runGitTest(t, r1, "replace", badBlob, goodBlob)
	out1 := Run(context.Background(), Options{
		Stage: "pre-commit", RepoPath: r1, CallerCWD: r1, ConfigPath: cfgPath,
		GitleaksBin: glStub, GitleaksConfig: glCfg, GitleaksIgnore: glIgn,
	})
	if out1.ExitCode != 1 || !strings.Contains(string(out1.JSON), "json-syntax") {
		t.Fatalf("expected replace-ref json-syntax VIOLATION (1), got %d: %s", out1.ExitCode, out1.JSON)
	}

	// Case 2: ONLY symlink -> regular bad file T transition.
	r2 := t.TempDir()
	runGitTest(t, r2, "init", "-b", "main")
	_ = os.Symlink("/nonexistent/link", filepath.Join(r2, "a.json"))
	runGitTest(t, r2, "add", "a.json")
	runGitTest(t, r2, "commit", "-m", "chore: base")
	_ = os.Remove(filepath.Join(r2, "a.json"))
	_ = os.WriteFile(filepath.Join(r2, "a.json"), []byte("{bad_t"), 0o644)
	runGitTest(t, r2, "add", "a.json")
	out2 := Run(context.Background(), Options{
		Stage: "pre-commit", RepoPath: r2, CallerCWD: r2, ConfigPath: cfgPath,
		GitleaksBin: glStub, GitleaksConfig: glCfg, GitleaksIgnore: glIgn,
	})
	if out2.ExitCode != 1 || !strings.Contains(string(out2.JSON), "json-syntax") {
		t.Fatalf("expected T-transition json-syntax VIOLATION (1), got %d: %s", out2.ExitCode, out2.JSON)
	}
}

func TestPreCommitGitleaksArgsEnableIgnoreGitleaksAllowAndNoColor(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello\n"), 0o644)
	runGitTest(t, repo, "add", "ok.txt")

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"warn","commit_msg":"block"}}`), 0o600)
	glCfg := filepath.Join(t.TempDir(), "gl.toml")
	glIgn := filepath.Join(t.TempDir(), "gl.ign")
	_ = os.WriteFile(glCfg, []byte("# ok\n"), 0o600)
	_ = os.WriteFile(glIgn, []byte(""), 0o600)

	argsFile := filepath.Join(t.TempDir(), "gl-args.txt")
	glStub := filepath.Join(t.TempDir(), "gl-stub")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"" + argsFile + "\"\nprintf '[]'\nexit 0\n"
	if err := os.WriteFile(glStub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	out := Run(context.Background(), Options{
		Stage: "pre-commit", RepoPath: repo, CallerCWD: repo, ConfigPath: cfgPath,
		GitleaksBin: glStub, GitleaksConfig: glCfg, GitleaksIgnore: glIgn,
	})
	if out.ExitCode != 0 {
		t.Fatalf("expected PASS pre-commit, got %d: %s", out.ExitCode, out.JSON)
	}
	raw, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read captured gitleaks args: %v", err)
	}
	args := string(raw)
	if !strings.Contains(args, "--no-color\n") {
		t.Fatalf("pre-commit gitleaks args missing --no-color: %s", args)
	}
	if !strings.Contains(args, "--ignore-gitleaks-allow\n") {
		t.Fatalf("pre-commit gitleaks args missing --ignore-gitleaks-allow: %s", args)
	}
}

func TestPrePushBlocksForbiddenSymlinkAndModifiedMigration(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.MkdirAll(filepath.Join(repo, "src/main/resources/db/migration"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "src/main/resources/db/migration/V1.sql"), []byte("SELECT 1;\n"), 0o644)
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "feat: init")
	baseOID := runGitTest(t, repo, "rev-parse", "HEAD")

	// Modify published migration + add forbidden symlink.
	_ = os.WriteFile(filepath.Join(repo, "src/main/resources/db/migration/V1.sql"), []byte("SELECT 2;\n"), 0o644)
	_ = os.Symlink("/nonexistent", filepath.Join(repo, "onlylink"))
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "fix: modify migration")
	newOID := runGitTest(t, repo, "rev-parse", "HEAD")

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"},"protected_paths":[{"pattern":"**/src/main/resources/db/migration/V*.sql","allow_actions":["add"]},{"pattern":"onlylink","allow_actions":["modify"]}]}`), 0o600)
	stdin := "refs/heads/main " + newOID + " refs/heads/main " + baseOID + "\n"
	out := Run(context.Background(), Options{
		Stage: "pre-push", RepoPath: repo, CallerCWD: repo, ConfigPath: cfgPath, Stdin: strings.NewReader(stdin),
	})
	if out.ExitCode != 1 || !strings.Contains(string(out.JSON), "protected_path_modify_denied") || !strings.Contains(string(out.JSON), "protected_path_add_denied") {
		t.Fatalf("expected pre-push to catch BOTH modified migration and forbidden symlink (1), got %d: %s", out.ExitCode, out.JSON)
	}
}

func TestPostToolBudgetExhaustionReportsUncovered(t *testing.T) {
	repo := t.TempDir()
	// 7 x 512 KiB + 1 x 511 KiB + 1 x 2 KiB with synthetic private key header (repro F!).
	okLine := append(bytes.Repeat([]byte("a"), 1023), '\n')
	chunk512 := bytes.Repeat(okLine, 512)
	chunk511 := bytes.Repeat(okLine, 511)
	var patch strings.Builder
	patch.WriteString("*** Begin Patch\n")
	for i := 1; i <= 7; i++ {
		name := filepath.Join(repo, "f"+string(rune('0'+i))+".txt")
		_ = os.WriteFile(name, chunk512, 0o644)
		patch.WriteString("*** Update File: f" + string(rune('0'+i)) + ".txt\n@@\n+x\n")
	}
	_ = os.WriteFile(filepath.Join(repo, "f8.txt"), chunk511, 0o644)
	patch.WriteString("*** Update File: f8.txt\n@@\n+x\n")
	_ = os.WriteFile(filepath.Join(repo, "f9.txt"), append([]byte("-----BEGIN SYNTHETIC PRIVATE KEY-----\n"), bytes.Repeat([]byte("b"), 2000)...), 0o644)
	patch.WriteString("*** Update File: f9.txt\n@@\n+x\n")
	patch.WriteString("*** End Patch\n")

	payloadBytes, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"tool_name":       "apply_patch",
		"cwd":             repo,
		"tool_input":      map[string]any{"command": patch.String()},
	})
	out := Run(context.Background(), Options{
		Stage: "post-tool", Client: "codex", RepoPath: repo, Stdin: bytes.NewReader(payloadBytes),
	})
	if out.ExitCode != 0 || !strings.Contains(string(out.JSON), "post_tool_byte_budget_exhausted") {
		t.Fatalf("expected explicit byte budget exhausted UNCOVERED, got %d: %s", out.ExitCode, out.JSON)
	}
}

func TestCIRefusesParentDirSymlinkAlias(t *testing.T) {
	realDir := t.TempDir()
	linkDir := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(realDir, "plan.json")
	orig := `{"schema_version":1,"run_id":"r","stage":"ci","subject":{"kind":"commit_range","object_format":"sha1","target_sha":"` + strings.Repeat("a", 40) + `"},"policy_digest":"p","tool_digest":"t","expectations":[{"check_id":"l1","module":"core","required":true,"level":"block","applicable":true,"require_nonzero_executed":true,"allow_defer":false}],"approved_empty_reason":""}`
	_ = os.WriteFile(planPath, []byte(orig), 0o600)

	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, ResultsOutPath: filepath.Join(linkDir, "plan.json"),
	})
	if out.ExitCode != 2 {
		t.Fatalf("expected parent symlink alias rejected (2), got %d: %s", out.ExitCode, out.JSON)
	}
	after, _ := os.ReadFile(planPath)
	if string(after) != orig {
		t.Fatalf("original plan file was overwritten!")
	}
}

func TestStopExplicitSubdirUsesRealRepoRoot(t *testing.T) {
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	sub := filepath.Join(repo, "sub")
	_ = os.MkdirAll(sub, 0o755)
	_ = os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644)

	payload := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1"}`
	out := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: sub, CallerCWD: sub, Stdin: strings.NewReader(payload),
	})
	if out.ExitCode != 0 || !strings.Contains(string(out.JSON), "json-syntax") {
		t.Fatalf("expected Stop from repo/sub to catch repo-root bad.json, got %d: %s", out.ExitCode, out.JSON)
	}
}

func TestStopDeletedMigrationCaughtZeroContinuation(t *testing.T) {
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.MkdirAll(filepath.Join(repo, "src/main/resources/db/migration"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "src/main/resources/db/migration/V1.sql"), []byte("SELECT 1;\n"), 0o644)
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "feat: init")
	_ = os.Remove(filepath.Join(repo, "src/main/resources/db/migration/V1.sql"))

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)
	payload := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1"}`
	out := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: repo, ConfigPath: cfgPath,
		Stdin: strings.NewReader(payload),
	})
	if out.ExitCode != 0 {
		t.Fatalf("stop must exit 0, got %d", out.ExitCode)
	}
	s := string(out.JSON)
	if strings.Contains(s, `"decision":"block"`) {
		t.Fatalf("Stop MUST never emit decision:block: %s", s)
	}
	if !strings.Contains(s, "protected_path_delete_denied") {
		t.Fatalf("expected deleted migration caught by Stop porcelain parser, got %s", s)
	}
}

func TestPrePushExistingRefCatchesUntouchedBadJSON(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644)
	runGitTest(t, repo, "add", "bad.json")
	runGitTest(t, repo, "commit", "-m", "chore: commit a")
	oidA := runGitTest(t, repo, "rev-parse", "HEAD")

	// Commit b adds only clean ok.txt (bad.json untouched in diff).
	_ = os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("ok\n"), 0o644)
	runGitTest(t, repo, "add", "ok.txt")
	runGitTest(t, repo, "commit", "-m", "chore: commit b")
	oidB := runGitTest(t, repo, "rev-parse", "HEAD")

	// Checkout a so b is NOT HEAD.
	runGitTest(t, repo, "checkout", oidA)

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)
	stdin := "refs/heads/feat " + oidB + " refs/heads/feat " + oidA + "\n"
	out := Run(context.Background(), Options{
		Stage: "pre-push", RepoPath: repo, CallerCWD: repo, ConfigPath: cfgPath, Stdin: strings.NewReader(stdin),
	})
	if out.ExitCode != 1 || !strings.Contains(string(out.JSON), "json-syntax") {
		t.Fatalf("P0-A: expected existing-ref fast-forward push to catch untouched bad.json (1), got %d: %s", out.ExitCode, out.JSON)
	}
}

func TestCarriageReturnRepoPathDoesNotSwitchRepos(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	parent := t.TempDir()
	cleanRepo := filepath.Join(parent, "carriage")
	crRepo := filepath.Join(parent, "carriage\r")
	if err := os.Mkdir(cleanRepo, 0o700); err != nil {
		t.Skip("cannot create carriage repo")
	}
	if err := os.Mkdir(crRepo, 0o700); err != nil {
		t.Skip("filesystem does not allow CR in directory name")
	}
	runGitTest(t, cleanRepo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(cleanRepo, "ok.json"), []byte(`{"ok":true}`+"\n"), 0o644)
	runGitTest(t, cleanRepo, "add", "ok.json")

	runGitTest(t, crRepo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(crRepo, "bad.json"), []byte("{broken"), 0o644)
	runGitTest(t, crRepo, "add", "bad.json")

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)
	glCfg := filepath.Join(t.TempDir(), "gl.toml")
	glIgn := filepath.Join(t.TempDir(), "gl.ign")
	_ = os.WriteFile(glCfg, []byte("# ok\n"), 0o600)
	_ = os.WriteFile(glIgn, []byte(""), 0o600)
	glStub := filepath.Join(t.TempDir(), "gl-stub")
	_ = os.WriteFile(glStub, []byte("#!/bin/sh\nprintf '[]'\nexit 0\n"), 0o755)

	outPC := Run(context.Background(), Options{
		Stage: "pre-commit", RepoPath: crRepo, CallerCWD: crRepo, ConfigPath: cfgPath,
		GitleaksBin: glStub, GitleaksConfig: glCfg, GitleaksIgnore: glIgn,
	})
	if outPC.ExitCode != 1 || !strings.Contains(string(outPC.JSON), "json-syntax") {
		t.Fatalf("P0-E: expected carriage\\r pre-commit to check its OWN bad.json (1), got %d: %s", outPC.ExitCode, outPC.JSON)
	}

	outStop := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: crRepo, CallerCWD: crRepo, ConfigPath: cfgPath,
		Stdin: strings.NewReader(`{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1"}`),
	})
	if !strings.Contains(string(outStop.JSON), "json-syntax") {
		t.Fatalf("P0-E: expected carriage\\r Stop to catch its OWN bad.json, got %s", outStop.JSON)
	}
}

func TestCommitMsgSeparateGitDirTrailingCR(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	parent := t.TempDir()
	realGitDir := filepath.Join(parent, "metadata\r")
	siblingDir := filepath.Join(parent, "metadata")
	if err := os.Mkdir(realGitDir, 0o700); err != nil {
		t.Skip("filesystem does not allow CR in directory name")
	}
	if err := os.Mkdir(siblingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(parent, "wt")
	if err := os.Mkdir(wt, 0o700); err != nil {
		t.Fatal(err)
	}
	// Initialize real git dir and link via non-CR symlink so .git file parses cleanly.
	runGitTest(t, wt, "init", "-b", "main", "--separate-git-dir", realGitDir)
	linkGitDir := filepath.Join(parent, "gitlink")
	if err := os.Symlink(realGitDir, linkGitDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, ".git"), []byte("gitdir: "+linkGitDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	realMsg := filepath.Join(realGitDir, "COMMIT_EDITMSG")
	sibMsg := filepath.Join(siblingDir, "COMMIT_EDITMSG")
	_ = os.WriteFile(realMsg, []byte("feat: valid\n"), 0o600)
	_ = os.WriteFile(sibMsg, []byte("feat: valid\n"), 0o600)

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)

	outReal := Run(context.Background(), Options{
		Stage: "commit-msg", RepoPath: wt, CallerCWD: wt, ConfigPath: cfgPath, MsgFile: realMsg,
	})
	if outReal.ExitCode != 0 {
		t.Fatalf("P0-E: real metadata\\r/COMMIT_EDITMSG must PASS (0), got %d: %s", outReal.ExitCode, outReal.JSON)
	}
	outSib := Run(context.Background(), Options{
		Stage: "commit-msg", RepoPath: wt, CallerCWD: wt, ConfigPath: cfgPath, MsgFile: sibMsg,
	})
	if outSib.ExitCode != 2 {
		t.Fatalf("P0-E: sibling metadata/COMMIT_EDITMSG must be rejected ERROR (2), got %d: %s", outSib.ExitCode, outSib.JSON)
	}
}

func TestStopAMNewMigrationAllowed(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "README.md"), []byte("init\n"), 0o644)
	runGitTest(t, repo, "add", "README.md")
	runGitTest(t, repo, "commit", "-m", "chore: init")

	// Create new allowed migration, git add (A), then edit (AM = still new relative to HEAD!).
	mig := filepath.Join(repo, "src/main/resources/db/migration/V2.sql")
	_ = os.MkdirAll(filepath.Dir(mig), 0o755)
	_ = os.WriteFile(mig, []byte("SELECT 1;\n"), 0o644)
	runGitTest(t, repo, "add", "src/main/resources/db/migration/V2.sql")
	_ = os.WriteFile(mig, []byte("SELECT 2;\n"), 0o644)

	out := Run(context.Background(), Options{
		Stage: "stop", Client: "claude", RepoPath: repo, CallerCWD: repo,
		Stdin: strings.NewReader(`{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1"}`),
	})
	if strings.Contains(string(out.JSON), "protected_path_modify_denied") {
		t.Fatalf("P1: AM newly-added migration must NOT trigger modify_denied: %s", out.JSON)
	}
}

func TestPrePushReportsOversizedSkippedAsUncovered(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello\n"), 0o644)
	big := bytes.Repeat([]byte("a"), fastcheck.MaxFileBytes+1)
	_ = os.WriteFile(filepath.Join(repo, "big.txt"), big, 0o644)
	runGitTest(t, repo, "add", ".")
	runGitTest(t, repo, "commit", "-m", "feat: add big")
	head := runGitTest(t, repo, "rev-parse", "HEAD")

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","fastcheck":"block","commit_msg":"block"}}`), 0o600)
	stdin := "refs/heads/main " + head + " refs/heads/main " + strings.Repeat("0", 40) + "\n"
	out := Run(context.Background(), Options{
		Stage: "pre-push", RepoPath: repo, CallerCWD: repo, ConfigPath: cfgPath, Stdin: strings.NewReader(stdin),
	})
	if out.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED (3) for oversized skipped file, got %d: %s", out.ExitCode, out.JSON)
	}
}

func TestCommitMsgMissingFlagIsError2(t *testing.T) {
	out := Run(context.Background(), Options{Stage: "commit-msg", RepoPath: t.TempDir()})
	if out.ExitCode != 2 {
		t.Fatalf("missing --msg-file must return ERROR (2), got %d: %s", out.ExitCode, out.JSON)
	}
}

func TestCIRoundTripAndLongIDRejected(t *testing.T) {
	dir := t.TempDir()
	plan := verdict.CheckPlan{
		SchemaVersion: 1, RunID: "ci-1", Stage: "ci",
		Subject:      verdict.Subject{Kind: "commit_range", ObjectFormat: "sha1", TargetSHA: strings.Repeat("a", 40), BaseSHA: strings.Repeat("b", 40)},
		PolicyDigest: "sha256:p", ToolDigest: "sha256:t",
		Expectations: []verdict.CheckExpectation{
			{CheckID: "gitleaks.history", Module: "", Required: true, Level: "block", Applicable: true},
			{CheckID: "l1.unit", Module: "core", Required: true, Level: "block", Applicable: true, RequireNonzeroExecuted: true},
		},
	}
	planBytes, _ := json.Marshal(plan)
	planPath := filepath.Join(dir, "plan.json")
	resultsPath := filepath.Join(dir, "results.json")
	_ = os.WriteFile(planPath, planBytes, 0o600)

	out := Run(context.Background(), Options{Stage: "ci", PlanPath: planPath, ResultsOutPath: resultsPath})
	if out.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED (3), got %d: %s", out.ExitCode, out.JSON)
	}
	rf, _ := os.Open(resultsPath)
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatalf("round-trip ParseResultBundle failed: %v", err)
	}
	rep := verdict.Adjudicate("adjudicate", plan, &bundle)
	if rep.GateStatus != verdict.StatusUncovered || rep.ExitCode() != 3 {
		t.Fatalf("round-trip mismatch: %+v", rep)
	}

	// Oversized check_id rejected (ERROR/2), never creates >4 MiB bundle!
	badPlan := plan
	badPlan.Expectations = []verdict.CheckExpectation{
		{CheckID: strings.Repeat("x", 200), Module: "", Required: true, Level: "block", Applicable: true},
	}
	bp, _ := json.Marshal(badPlan)
	badPath := filepath.Join(dir, "bad-plan.json")
	_ = os.WriteFile(badPath, bp, 0o600)
	outBad := Run(context.Background(), Options{Stage: "ci", PlanPath: badPath})
	if outBad.ExitCode != 2 {
		t.Fatalf("oversized check_id must return ERROR (2), got %d: %s", outBad.ExitCode, outBad.JSON)
	}
}

func TestPostToolUseCWDWithDotDotNotFoldedIntoRepo(t *testing.T) {
	repo := t.TempDir()
	_ = os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644)
	outside := t.TempDir()
	extChild := filepath.Join(outside, "a", "b")
	_ = os.MkdirAll(extChild, 0o700)
	_ = os.MkdirAll(filepath.Join(repo, ".git"), 0o700)
	_ = os.Symlink(extChild, filepath.Join(repo, ".git", "link"))

	cases := map[string]string{
		"abs_link_dotdot": filepath.Join(repo, ".git", "link") + "/../..",
		"rel_link_dotdot": ".git/link/../..",
		"missing_dotdot":  filepath.Join(repo, "never") + "/..",
	}
	for _, client := range []string{"claude", "codex"} {
		for name, cwd := range cases {
			var payload []byte
			if client == "claude" {
				payload, _ = json.Marshal(map[string]any{
					"hook_event_name": "PostToolUse", "tool_name": "Edit", "cwd": cwd,
					"tool_input": map[string]any{"file_path": "bad.json"},
				})
			} else {
				patch := "*** Begin Patch\n*** Update File: bad.json\n@@\n+x\n*** End Patch\n"
				payload, _ = json.Marshal(map[string]any{
					"hook_event_name": "PostToolUse", "tool_name": "apply_patch", "cwd": cwd,
					"tool_input": map[string]any{"command": patch},
				})
			}
			out := Run(context.Background(), Options{
				Stage: "post-tool", Client: client, RepoPath: repo, Stdin: bytes.NewReader(payload),
			})
			s := string(out.JSON)
			if out.ExitCode != 0 || strings.Contains(s, "json-syntax") || !strings.Contains(s, "attribution_uncertain:cwd_contains_parent_ref") {
				t.Fatalf("R8 P1 %s/%s: expected uncertain cwd without reading repo bad.json, got %d: %s", client, name, out.ExitCode, s)
			}
		}
	}
}

func setupRepoWithSubdirAndConfig(t *testing.T, configYAML string) (repo, sub string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo = t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "base.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "base.txt")
	runGitTest(t, repo, "commit", "-m", "chore: base")
	sub = filepath.Join(repo, "sub", "dir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	xzDir := filepath.Join(repo, ".xiezhi")
	if err := os.MkdirAll(xzDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xzDir, "config.yaml"), []byte(configYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return repo, sub
}

func TestStagesFromSubdirLoadRepoRootYAMLConfig(t *testing.T) {
	t.Run("commit-msg", func(t *testing.T) {
		_, sub := setupRepoWithSubdirAndConfig(t, "schema_version: 1\nrules:\n  commit_msg: off\n  gitleaks: block\n")
		msgFile := filepath.Join(t.TempDir(), "COMMIT_EDITMSG")
		if err := os.WriteFile(msgFile, []byte("bad message subject"), 0o600); err != nil {
			t.Fatal(err)
		}
		out := Run(context.Background(), Options{
			Stage: "commit-msg", RepoPath: sub, CallerCWD: sub, MsgFile: msgFile,
		})
		if out.ExitCode != 0 || !strings.Contains(string(out.JSON), `"rule_off"`) {
			t.Fatalf("expected repo-root config commit_msg=off from subdir (PASS rule_off), got %d: %s", out.ExitCode, out.JSON)
		}
	})

	t.Run("pre-commit", func(t *testing.T) {
		repo, sub := setupRepoWithSubdirAndConfig(t, "schema_version: 1\nrules:\n  fastcheck: block\n  gitleaks: block\n")
		if err := os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "add", "bad.json")
		glCfg := filepath.Join(t.TempDir(), "gl.toml")
		glIgn := filepath.Join(t.TempDir(), "gl.ign")
		_ = os.WriteFile(glCfg, []byte("# ok\n"), 0o600)
		_ = os.WriteFile(glIgn, []byte(""), 0o600)
		glStub := filepath.Join(t.TempDir(), "gl-stub")
		_ = os.WriteFile(glStub, []byte("#!/bin/sh\nprintf '[]'\nexit 0\n"), 0o755)
		out := Run(context.Background(), Options{
			Stage: "pre-commit", RepoPath: sub, CallerCWD: sub,
			GitleaksBin: glStub, GitleaksConfig: glCfg, GitleaksIgnore: glIgn,
		})
		if out.ExitCode != 1 || !strings.Contains(string(out.JSON), "json-syntax") {
			t.Fatalf("expected repo-root config fastcheck=block from subdir to catch json-syntax, got %d: %s", out.ExitCode, out.JSON)
		}
	})

	t.Run("pre-push", func(t *testing.T) {
		repo, sub := setupRepoWithSubdirAndConfig(t, "schema_version: 1\nrules:\n  fastcheck: off\n  gitleaks: block\n")
		baseOID := runGitTest(t, repo, "rev-parse", "HEAD")
		if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitTest(t, repo, "add", "ok.txt")
		runGitTest(t, repo, "commit", "-m", "feat: ok")
		newOID := runGitTest(t, repo, "rev-parse", "HEAD")
		stdin := "refs/heads/main " + newOID + " refs/heads/main " + baseOID + "\n"
		out := Run(context.Background(), Options{
			Stage: "pre-push", RepoPath: sub, CallerCWD: sub, Stdin: strings.NewReader(stdin),
		})
		if out.ExitCode != 0 || !strings.Contains(string(out.JSON), `"rule_off"`) {
			t.Fatalf("expected repo-root config fastcheck=off from subdir (rule_off), got %d: %s", out.ExitCode, out.JSON)
		}
	})

	t.Run("stop", func(t *testing.T) {
		repo, sub := setupRepoWithSubdirAndConfig(t, "schema_version: 1\nrules:\n  fastcheck: off\n  gitleaks: block\n")
		if err := os.WriteFile(filepath.Join(repo, "bad.json"), []byte("{broken"), 0o644); err != nil {
			t.Fatal(err)
		}
		payload := `{"hook_event_name":"Stop","session_id":"s1","turn_id":"t1","tool_use_id":"u1","cwd":"` + sub + `"}`
		out := Run(context.Background(), Options{
			Stage: "stop", Client: "claude", RepoPath: sub, CallerCWD: sub,
			Stdin: strings.NewReader(payload),
		})
		if out.ExitCode != 0 || string(out.JSON) != "{}\n" {
			t.Fatalf("expected repo-root config fastcheck=off from subdir to emit {}, got %d: %s", out.ExitCode, out.JSON)
		}
	})
}

type ciStubRunner struct {
	specs []executil.Spec
	fn    func(context.Context, executil.Spec) (executil.Result, error)
}

func (r *ciStubRunner) Run(ctx context.Context, spec executil.Spec) (executil.Result, error) {
	r.specs = append(r.specs, spec)
	if r.fn != nil {
		return r.fn(ctx, spec)
	}
	return executil.Result{ExitCode: 0}, nil
}

func ciArgAfter(args []string, key string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			return args[i+1]
		}
	}
	return ""
}

func ciArgPrefix(args []string, prefix string) string {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix)
		}
	}
	return ""
}

func writeCIPlanFile(t *testing.T, exps []verdict.CheckExpectation) (string, verdict.CheckPlan) {
	t.Helper()
	plan := verdict.CheckPlan{
		SchemaVersion: verdict.SchemaVersion,
		RunID:         "ci-m4",
		Stage:         "ci",
		Subject: verdict.Subject{
			Kind: "commit_range", ObjectFormat: "sha1", TargetSHA: strings.Repeat("a", 40),
		},
		PolicyDigest:        "sha256:policy",
		ToolDigest:          "sha256:tools",
		Expectations:        exps,
		ApprovedEmptyReason: "",
	}
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, plan
}

func ciExpectation(checkID, module string, block bool) verdict.CheckExpectation {
	exp := verdict.CheckExpectation{
		CheckID: checkID, Module: module, Required: block, Level: "warn",
		Applicable: true, RequireNonzeroExecuted: false, AllowDefer: false,
	}
	if block {
		exp.Level = "block"
	}
	return exp
}

type ciFixture struct {
	repo           string
	jre            string
	pmdBin         string
	ruleset        string
	spotlessJar    string
	formatter      string
	archJar        string
	archConfig     string
	buildBin       string
	buildJDK       string
	mavenRepo      string
	pmdReportXML   string
	archReport     string
	spotlessReport string
}

func setupCIFixture(t *testing.T) ciFixture {
	t.Helper()
	f := ciFixture{}
	f.repo = t.TempDir()
	write := func(path, content string, mode os.FileMode) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write(filepath.Join(f.repo, "pom.xml"), `<project/>`, 0o644)
	write(filepath.Join(f.repo, "src", "main", "java", "com", "example", "Bad.java"),
		"package com.example;\npublic class Bad { boolean eq(String a, String b) { return a == b; } }\n", 0o644)
	write(filepath.Join(f.repo, "core", "target", "classes", "com", "example", "Bad.class"), "classbytes", 0o644)
	write(filepath.Join(f.repo, ".xiezhi", "archunit-config.json"), `{"schema_version":1,"base_package":"com.example"}`, 0o644)
	f.jre = filepath.Join(t.TempDir(), "jre-21")
	write(filepath.Join(f.jre, "bin", "java"), "#!/bin/sh\nexit 0\n", 0o755)
	write(filepath.Join(f.jre, "release"), "JAVA_VERSION=\"21.0.8\"\n", 0o644)
	f.pmdBin = write(filepath.Join(t.TempDir(), "bin", "pmd"), "#!/bin/sh\nexit 0\n", 0o755)
	f.ruleset = write(filepath.Join(t.TempDir(), "ruleset.xml"), `<ruleset name="test"/>`, 0o644)
	f.spotlessJar = write(filepath.Join(t.TempDir(), "spotless-cli.jar"), "jarbytes", 0o644)
	f.formatter = write(filepath.Join(t.TempDir(), "formatter.xml"), `<profiles/>`, 0o644)
	f.archJar = write(filepath.Join(t.TempDir(), "archunit-runner.jar"), "jarbytes", 0o644)
	f.archConfig = filepath.Join(f.repo, ".xiezhi", "archunit-config.json")
	f.buildBin = write(filepath.Join(t.TempDir(), "bin", "mvn"), "#!/bin/sh\nexit 0\n", 0o755)
	f.buildJDK = filepath.Join(t.TempDir(), "jdk-21")
	write(filepath.Join(f.buildJDK, "bin", "java"), "#!/bin/sh\nexit 0\n", 0o755)
	f.mavenRepo = t.TempDir()

	f.pmdReportXML = `<?xml version="1.0" encoding="UTF-8"?>
<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0" version="7.7.0">
<file name="` + filepath.Join(f.repo, "src", "main", "java", "com", "example", "Bad.java") + `">
<violation beginline="2" endline="2" rule="CompareObjectsWithEquals" ruleset="Error Prone" priority="3">use equals</violation>
</file>
</pmd>`
	f.archReport = `{"schema_version":1,"tool":"archunit-runner","status":"PASS","executed_count":4,"violations":[],"missing_shards":[],"reason":"all_rules_passed"}`
	f.spotlessReport = `{"schema_version":1,"tool":"spotless-cli","status":"PASS","executed_count":1,"violation_files":[],"error_files":[],"reason":"all_files_formatted"}`
	return f
}

func ciOptionsWithTools(planPath string, f ciFixture, runner executil.Runner) Options {
	return Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin, PMDRuleset: f.ruleset,
		SpotlessJar: f.spotlessJar, FormatterXML: f.formatter,
		ArchUnitJar: f.archJar, ArchUnitConfig: f.archConfig,
		BuildBin: f.buildBin, BuildJDK: f.buildJDK, MavenRepoLocal: f.mavenRepo,
		Runner: runner,
	}
}

func TestCICompileFailurePropagatesUncovered(t *testing.T) {
	f := setupCIFixture(t)
	planPath, plan := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "", true),
		ciExpectation("archunit", "", true),
		ciExpectation("spotless", "", false),
	})
	runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		if spec.Path == f.jre+"/bin/java" {
			// Spotless still runs on source; PMD/ArchUnit must never be invoked.
			args := spec.Args
			if strings.Contains(ciArgPrefix(args, "--mode="), "check") {
				reportPath := ciArgPrefix(args, "--report=")
				_ = os.WriteFile(reportPath, []byte(f.spotlessReport), 0o600)
				return executil.Result{ExitCode: 0}, nil
			}
			t.Fatalf("bytecode-dependent jar must not run after compile failure: %v", args)
		}
		t.Fatalf("unexpected subprocess after compile failure: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	resultsPath := filepath.Join(t.TempDir(), "results.json")
	opts := ciOptionsWithTools(planPath, f, runner)
	opts.CompileOK = false
	opts.CompileOKSet = true
	opts.ResultsOutPath = resultsPath
	out := Run(context.Background(), opts)
	if out.ExitCode != 3 {
		t.Fatalf("compile failure must block with UNCOVERED (3), got %d: %s", out.ExitCode, out.JSON)
	}
	rf, err := os.Open(resultsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatalf("results-out must be valid ResultBundle: %v", err)
	}
	byKey := map[string]verdict.CheckResult{}
	for _, r := range bundle.Results {
		byKey[r.CheckID] = r
	}
	for _, id := range []string{"pmd", "archunit"} {
		r, ok := byKey[id]
		if !ok || r.Status != verdict.StatusUncovered || r.Reason != "upstream_compile_failed" {
			t.Fatalf("%s must synthesize UNCOVERED upstream_compile_failed, got %+v", id, r)
		}
	}
	if sp := byKey["spotless"]; sp.Status != verdict.StatusPass {
		t.Fatalf("spotless is source-based and should still PASS, got %+v", sp)
	}
	rep := verdict.Adjudicate("adjudicate", plan, &bundle)
	if rep.GateStatus != verdict.StatusUncovered || rep.ExitCode() != 3 {
		t.Fatalf("adjudicate round-trip mismatch: %+v", rep)
	}
	// PMD/ArchUnit runner must never have been invoked (only spotless Java call).
	if len(runner.specs) != 1 {
		t.Fatalf("expected only spotless invocation, got %d specs", len(runner.specs))
	}
}

func TestCIToolMissingIsUncovered3(t *testing.T) {
	f := setupCIFixture(t)
	planPath, plan := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "", true),
	})
	resultsPath := filepath.Join(t.TempDir(), "results.json")
	runner := &ciStubRunner{}
	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, ResultsOutPath: resultsPath,
		RepoPath: f.repo, JRE21Home: f.jre, Runner: runner,
		CompileOK: true, CompileOKSet: true,
	})
	if out.ExitCode != 3 {
		t.Fatalf("missing PMD tool must be UNCOVERED (3), got %d: %s", out.ExitCode, out.JSON)
	}
	if len(runner.specs) != 0 {
		t.Fatalf("missing tool must not invoke anything, got %d specs", len(runner.specs))
	}
	rf, _ := os.Open(resultsPath)
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Results) != 1 || bundle.Results[0].Status != verdict.StatusUncovered ||
		bundle.Results[0].Reason != "pmd_cli_missing" {
		t.Fatalf("unexpected result: %+v", bundle.Results)
	}
	rep := verdict.Adjudicate("adjudicate", plan, &bundle)
	if rep.GateStatus != verdict.StatusUncovered {
		t.Fatalf("expected UNCOVERED gate: %+v", rep)
	}
}

func TestCIRuleOffIsUncoveredWithoutInvocation(t *testing.T) {
	f := setupCIFixture(t)
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","pmd":"off"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
	runner := &ciStubRunner{}
	opts := ciOptionsWithTools(planPath, f, runner)
	opts.ConfigPath = cfgPath
	opts.CompileOK = true
	opts.CompileOKSet = true
	out := Run(context.Background(), opts)
	if out.ExitCode != 3 {
		t.Fatalf("rule_off with block expectation must be UNCOVERED (3), got %d: %s", out.ExitCode, out.JSON)
	}
	if len(runner.specs) != 0 {
		t.Fatal("rule_off must not invoke tool")
	}
	if !strings.Contains(string(out.JSON), `"rule_off"`) {
		t.Fatalf("expected rule_off reason: %s", out.JSON)
	}
}

func TestCIWarnDoesNotBlockAndBlockBlocks(t *testing.T) {
	t.Run("warn reports violation without blocking gate", func(t *testing.T) {
		f := setupCIFixture(t)
		cfgPath := filepath.Join(t.TempDir(), "cfg.json")
		_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","pmd":"warn","spotless":"block"}}`), 0o600)
		planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{
			ciExpectation("pmd", "", false),
			ciExpectation("spotless", "", true),
		})
		runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if spec.Path == f.pmdBin {
				report := ciArgAfter(spec.Args, "-r")
				_ = os.WriteFile(report, []byte(f.pmdReportXML), 0o600)
				return executil.Result{ExitCode: 4}, nil
			}
			if spec.Path == f.jre+"/bin/java" && strings.Contains(strings.Join(spec.Args, " "), f.spotlessJar) {
				report := ciArgPrefix(spec.Args, "--report=")
				_ = os.WriteFile(report, []byte(f.spotlessReport), 0o600)
				return executil.Result{ExitCode: 0}, nil
			}
			t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
			return executil.Result{ExitCode: 0}, nil
		}}
		opts := ciOptionsWithTools(planPath, f, runner)
		opts.ConfigPath = cfgPath
		opts.CompileOK = true
		opts.CompileOKSet = true
		out := Run(context.Background(), opts)
		if out.ExitCode != 0 {
			t.Fatalf("warn must not block gate, got %d: %s", out.ExitCode, out.JSON)
		}
		var report verdict.AdjudicationReport
		if err := json.Unmarshal(out.JSON, &report); err != nil {
			t.Fatal(err)
		}
		if report.GateStatus != verdict.StatusPass || report.OverallStatus != verdict.StatusViolation {
			t.Fatalf("warn expected gate PASS overall VIOLATION, got %+v", report)
		}
		if len(report.Warnings) == 0 || !strings.Contains(report.Warnings[0], "warn:pmd::VIOLATION") {
			t.Fatalf("expected warn warning, got %v", report.Warnings)
		}
	})

	t.Run("block blocks with VIOLATION", func(t *testing.T) {
		f := setupCIFixture(t)
		cfgPath := filepath.Join(t.TempDir(), "cfg.json")
		_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","pmd":"block"}}`), 0o600)
		planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
		runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if spec.Path == f.pmdBin {
				report := ciArgAfter(spec.Args, "-r")
				_ = os.WriteFile(report, []byte(f.pmdReportXML), 0o600)
				return executil.Result{ExitCode: 4}, nil
			}
			t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
			return executil.Result{ExitCode: 0}, nil
		}}
		opts := ciOptionsWithTools(planPath, f, runner)
		opts.ConfigPath = cfgPath
		opts.CompileOK = true
		opts.CompileOKSet = true
		resultsPath := filepath.Join(t.TempDir(), "results.json")
		opts.ResultsOutPath = resultsPath
		out := Run(context.Background(), opts)
		if out.ExitCode != 1 {
			t.Fatalf("block violation must exit 1, got %d: %s", out.ExitCode, out.JSON)
		}
		var report verdict.AdjudicationReport
		if err := json.Unmarshal(out.JSON, &report); err != nil {
			t.Fatal(err)
		}
		if report.GateStatus != verdict.StatusViolation || report.AllowAction {
			t.Fatalf("block expected gate VIOLATION/not allowed, got %+v", report)
		}
		rf, _ := os.Open(resultsPath)
		defer rf.Close()
		bundle, err := verdict.ParseResultBundle(rf)
		if err != nil || len(bundle.Results) != 1 || bundle.Results[0].Status != verdict.StatusViolation {
			t.Fatalf("unexpected results-out bundle: %+v err=%v", bundle, err)
		}
	})
}

func TestCIAutoCompileAndAllToolsPassEndToEnd(t *testing.T) {
	f := setupCIFixture(t)
	planPath, plan := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("spotless", "", true),
		ciExpectation("archunit", "", true),
		ciExpectation("enforcer", "", true),
	})
	runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		switch {
		case spec.Path == f.buildBin && strings.Contains(joined, " compile"):
			return executil.Result{Stdout: []byte("[INFO] BUILD SUCCESS\n"), ExitCode: 0}, nil
		case spec.Path == f.buildBin && strings.Contains(joined, "maven-enforcer-plugin:3.5.0:enforce"):
			out := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n" +
				"[INFO] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence passed\n" +
				"[INFO] BUILD SUCCESS\n"
			return executil.Result{Stdout: []byte(out), ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.spotlessJar):
			reportPath := ciArgPrefix(spec.Args, "--report=")
			_ = os.WriteFile(reportPath, []byte(f.spotlessReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.archJar):
			reportPath := ciArgPrefix(spec.Args, "--report=")
			_ = os.WriteFile(reportPath, []byte(f.archReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	resultsPath := filepath.Join(t.TempDir(), "results.json")
	opts := ciOptionsWithTools(planPath, f, runner)
	opts.ResultsOutPath = resultsPath
	// CompileOKSet intentionally false: orchestrator must auto-run compile first.
	out := Run(context.Background(), opts)
	if out.ExitCode != 0 {
		t.Fatalf("expected PASS/0 end-to-end, got %d: %s", out.ExitCode, out.JSON)
	}
	if len(runner.specs) != 4 {
		t.Fatalf("expected compile+spotless+archunit+enforcer invocations, got %d", len(runner.specs))
	}
	rf, _ := os.Open(resultsPath)
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Results) != 3 {
		t.Fatalf("expected 3 results, got %+v", bundle.Results)
	}
	for _, r := range bundle.Results {
		if r.Status != verdict.StatusPass {
			t.Fatalf("expected PASS result, got %+v", r)
		}
	}
	rep := verdict.Adjudicate("adjudicate", plan, &bundle)
	if rep.GateStatus != verdict.StatusPass || rep.ExitCode() != 0 {
		t.Fatalf("adjudicate round-trip mismatch: %+v", rep)
	}
}

func TestCIAutoCompileFailureMarksDownstreamUncovered(t *testing.T) {
	f := setupCIFixture(t)
	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("archunit", "", true),
	})
	runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		if spec.Path == f.buildBin && strings.Contains(joined, " compile") {
			return executil.Result{Stdout: []byte("[ERROR] COMPILATION ERROR\n"), ExitCode: 1}, nil
		}
		t.Fatalf("archunit must not run after auto-compile failure: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	resultsPath := filepath.Join(t.TempDir(), "results.json")
	opts := ciOptionsWithTools(planPath, f, runner)
	opts.ResultsOutPath = resultsPath
	out := Run(context.Background(), opts)
	if out.ExitCode != 3 {
		t.Fatalf("auto-compile failure must yield UNCOVERED (3), got %d: %s", out.ExitCode, out.JSON)
	}
	if len(runner.specs) != 1 {
		t.Fatalf("expected only compile invocation, got %d", len(runner.specs))
	}
	rf, _ := os.Open(resultsPath)
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatal(err)
	}
	if len(bundle.Results) != 1 || bundle.Results[0].Status != verdict.StatusUncovered ||
		bundle.Results[0].Reason != "upstream_compile_failed" {
		t.Fatalf("unexpected downstream result: %+v", bundle.Results)
	}
}

func TestCIManifestResolvesToolPaths(t *testing.T) {
	f := setupCIFixture(t)
	sha := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}
	manifest := map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"rule_runner_jdk": map[string]any{"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": sha(filepath.Join(f.jre, "bin", "java"))},
			"pmd":             map[string]any{"version": "7.7.0", "path": f.pmdBin, "sha256": sha(f.pmdBin)},
			"spotless_cli":    map[string]any{"version": "3.1.1", "path": f.spotlessJar, "sha256": sha(f.spotlessJar)},
			"archunit_runner": map[string]any{"version": "1.3.0", "path": f.archJar, "sha256": sha(f.archJar)},
		},
	}
	mb, _ := json.Marshal(manifest)
	manifestPath := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(manifestPath, mb, 0o600); err != nil {
		t.Fatal(err)
	}
	planPath, plan := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "", true),
		ciExpectation("spotless", "", true),
		ciExpectation("archunit", "", true),
	})
	plan.ToolDigest = sha(manifestPath)
	pb, _ := json.Marshal(plan)
	if err := os.WriteFile(planPath, pb, 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		switch {
		case spec.Path == f.pmdBin:
			report := ciArgAfter(spec.Args, "-r")
			_ = os.WriteFile(report, []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.spotlessJar):
			report := ciArgPrefix(spec.Args, "--report=")
			_ = os.WriteFile(report, []byte(f.spotlessReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.archJar):
			report := ciArgPrefix(spec.Args, "--report=")
			_ = os.WriteFile(report, []byte(f.archReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo, ManifestPath: manifestPath,
		PMDRuleset: f.ruleset, FormatterXML: f.formatter, CompileOK: true, CompileOKSet: true, Runner: runner,
	})
	if out.ExitCode != 0 {
		t.Fatalf("manifest-resolved tools should PASS/0, got %d: %s", out.ExitCode, out.JSON)
	}
	if len(runner.specs) != 3 {
		t.Fatalf("expected 3 tool invocations, got %d", len(runner.specs))
	}
}

func TestCIManifestVerificationFailClosed(t *testing.T) {
	writeManifest := func(t *testing.T, m map[string]any) string {
		t.Helper()
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "manifest.json")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	fileSHA := func(t *testing.T, path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	}

	t.Run("forged digest returns ERROR/2 with zero subprocesses", func(t *testing.T) {
		f := setupCIFixture(t)
		manifestPath := writeManifest(t, map[string]any{
			"schema_version": 1,
			"tools": map[string]any{
				"rule_runner_jdk": map[string]any{"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA(t, filepath.Join(f.jre, "bin", "java"))},
				"pmd":             map[string]any{"version": "7.7.0", "path": f.pmdBin, "sha256": strings.Repeat("f", 64)},
				"spotless_cli":    map[string]any{"version": "3.1.1", "path": f.spotlessJar, "sha256": fileSHA(t, f.spotlessJar)},
				"archunit_runner": map[string]any{"version": "1.3.0", "path": f.archJar, "sha256": fileSHA(t, f.archJar)},
			},
		})
		planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
		runner := &ciStubRunner{}
		out := Run(context.Background(), Options{
			Stage: "ci", PlanPath: planPath, RepoPath: f.repo, ManifestPath: manifestPath,
			PMDRuleset: f.ruleset, FormatterXML: f.formatter, CompileOK: true, CompileOKSet: true,
			Runner: runner,
		})
		if out.ExitCode != 2 || !strings.Contains(string(out.JSON), `"manifest_tool_verify_failed"`) {
			t.Fatalf("forged manifest digest must fail closed with ERROR/2, got %d: %s", out.ExitCode, out.JSON)
		}
		if len(runner.specs) != 0 {
			t.Fatalf("forged manifest must not launch any subprocess, got %d", len(runner.specs))
		}
	})

	t.Run("rule_runner_jdk path must be bin/java", func(t *testing.T) {
		for _, rel := range []string{"notjava", filepath.Join("sub", "java")} {
			t.Run(rel, func(t *testing.T) {
				f := setupCIFixture(t)
				badPath := filepath.Join(f.jre, "bin", rel)
				if err := os.MkdirAll(filepath.Dir(badPath), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(badPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				manifestPath := writeManifest(t, map[string]any{
					"schema_version": 1,
					"tools": map[string]any{
						"rule_runner_jdk": map[string]any{"version": "21.0.8", "path": badPath, "sha256": fileSHA(t, badPath)},
					},
				})
				planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
				runner := &ciStubRunner{}
				out := Run(context.Background(), Options{
					Stage: "ci", PlanPath: planPath, RepoPath: f.repo, ManifestPath: manifestPath,
					PMDRuleset: f.ruleset, CompileOK: true, CompileOKSet: true, Runner: runner,
				})
				if out.ExitCode != 2 || !strings.Contains(string(out.JSON), `"manifest_tool_verify_failed"`) {
					t.Fatalf("malformed rule_runner_jdk path must fail closed, got %d: %s", out.ExitCode, out.JSON)
				}
				if len(runner.specs) != 0 {
					t.Fatalf("malformed rule_runner_jdk path must not launch subprocess, got %d", len(runner.specs))
				}
			})
		}
	})
}

func TestCIXiezhiSymlinkFailClosed(t *testing.T) {
	t.Run(".xiezhi directory symlink rejected", func(t *testing.T) {
		f := setupCIFixture(t)
		xzDir := filepath.Join(f.repo, ".xiezhi")
		if err := os.RemoveAll(xzDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), xzDir); err != nil {
			t.Fatal(err)
		}
		planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
		runner := &ciStubRunner{}
		opts := ciOptionsWithTools(planPath, f, runner)
		opts.CompileOK = true
		opts.CompileOKSet = true
		out := Run(context.Background(), opts)
		if out.ExitCode != 2 || !strings.Contains(string(out.JSON), "xiezhi_dir_symlink_forbidden") {
			t.Fatalf(".xiezhi symlink must fail closed with ERROR/2, got %d: %s", out.ExitCode, out.JSON)
		}
		if len(runner.specs) != 0 {
			t.Fatalf(".xiezhi symlink must not launch any subprocess, got %d", len(runner.specs))
		}
	})

	t.Run(".xiezhi archunit-baseline symlink rejected by RunArchUnit", func(t *testing.T) {
		f := setupCIFixture(t)
		baselineLink := filepath.Join(f.repo, ".xiezhi", "archunit-baseline")
		if err := os.Symlink(t.TempDir(), baselineLink); err != nil {
			t.Fatal(err)
		}
		planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("archunit", "", true)})
		runner := &ciStubRunner{}
		opts := ciOptionsWithTools(planPath, f, runner)
		opts.CompileOK = true
		opts.CompileOKSet = true
		out := Run(context.Background(), opts)
		if out.ExitCode != 2 || !strings.Contains(string(out.JSON), "archunit_baseline_symlink_forbidden") {
			t.Fatalf("baseline symlink must fail closed with ERROR/2, got %d: %s", out.ExitCode, out.JSON)
		}
		if len(runner.specs) != 0 {
			t.Fatalf("baseline symlink must not launch subprocess, got %d", len(runner.specs))
		}
	})
}
