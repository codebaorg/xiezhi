//go:build unix

package gitleaks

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
	"xiezhi/internal/gitstate"
	"xiezhi/internal/verdict"
)

func makeStub(t *testing.T, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "gitleaks-stub")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func makeFakeSnap(t *testing.T) *gitstate.IndexSnapshot {
	t.Helper()
	repo := t.TempDir()
	idx := filepath.Join(t.TempDir(), "frozen-index")
	if err := os.WriteFile(idx, []byte("idx"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &gitstate.IndexSnapshot{
		GitBin:          "/usr/bin/git",
		RepoRoot:        repo,
		GitDir:          filepath.Join(repo, ".git"),
		FrozenIndexPath: idx,
		Entries:         []gitstate.DiffEntry{{Status: "A", NewPath: "a.txt"}},
	}
}

func makeTrustedFiles(t *testing.T) (cfg, ign string) {
	t.Helper()
	d := t.TempDir()
	cfg = filepath.Join(d, "gitleaks.toml")
	ign = filepath.Join(d, "gitleaks.ignore")
	_ = os.WriteFile(cfg, []byte("# trusted\n"), 0o600)
	_ = os.WriteFile(ign, []byte(""), 0o600)
	return cfg, ign
}

func TestScanStagedStatusMatrixAndStrictRedaction(t *testing.T) {
	cfg, ign := makeTrustedFiles(t)
	marker := "SYNTH_SECRET_MARKER_987654"

	cases := []struct {
		name   string
		script string
		want   verdict.Status
	}{
		{"clean exit 0", `printf '[]'; exit 0`, verdict.StatusPass},
		{"violation exit 42", `printf '[{"RuleID":"` + marker + `","StartLine":7,"File":"src/` + marker + `.txt","Secret":"` + marker + `","Match":"` + marker + `","Message":"` + marker + `"}]'; exit 42`, verdict.StatusViolation},
		{"exit 42 with [null]", `printf '[null]'; exit 42`, verdict.StatusError},
		{"exit 42 with [{}]", `printf '[{}]'; exit 42`, verdict.StatusError},
		{"exit 42 with StartLine null", `printf '[{"RuleID":"generic-api-key","StartLine":null,"File":"a.java"}]'; exit 42`, verdict.StatusError},
		{"exit 1 partial error", `printf '[{"RuleID":"generic-api-key","StartLine":1,"File":"a.java","Secret":"` + marker + `"}]'; exit 1`, verdict.StatusError},
		{"exit 0 with findings", `printf '[{"RuleID":"r","StartLine":1,"File":"a.java"}]'; exit 0`, verdict.StatusError},
		{"exit 42 empty report", `printf '[]'; exit 42`, verdict.StatusError},
		{"null report", `printf 'null'; exit 0`, verdict.StatusError},
		{"invalid json", `printf '{bad'; exit 0`, verdict.StatusError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := makeFakeSnap(t)
			stub := makeStub(t, tc.script)
			res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{
				BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign,
			})
			if res.Status != tc.want {
				t.Fatalf("got status=%s (reason=%s), want %s", res.Status, res.Reason, tc.want)
			}
			// Also note: exit 1 must NOT attach partial findings.
			if tc.name == "exit 1 partial error" && len(res.Findings) != 0 {
				t.Fatalf("exit 1 must not emit partial findings, got %+v", res.Findings)
			}
			b, _ := json.Marshal(res)
			if strings.Contains(string(b), marker) {
				t.Fatalf("raw secret marker leaked in output: %s", b)
			}
		})
	}
}

func TestScanStagedMissingBinaryAndDigestAndUnapprovedIgnore(t *testing.T) {
	cfg, ign := makeTrustedFiles(t)
	snap := makeFakeSnap(t)

	if res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{ConfigPath: cfg, IgnorePath: ign}); res.Status != verdict.StatusUncovered {
		t.Fatalf("expected UNCOVERED for unconfigured binary, got %+v", res)
	}
	stub := makeStub(t, `printf '[]'; exit 0`)
	if res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{
		BinaryPath: stub, ExpectedBinarySHA256: strings.Repeat("0", 64), ConfigPath: cfg, IgnorePath: ign,
	}); res.Status != verdict.StatusError {
		t.Fatalf("expected ERROR for digest mismatch, got %+v", res)
	}

	raw, _ := os.ReadFile(stub)
	sum := sha256.Sum256(raw)
	// Symlink .gitleaksignore => UNCOVERED.
	outsideIgn := filepath.Join(t.TempDir(), "ign")
	_ = os.WriteFile(outsideIgn, []byte("x"), 0o644)
	_ = os.Symlink(outsideIgn, filepath.Join(snap.RepoRoot, ".gitleaksignore"))
	res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{
		BinaryPath: stub, ExpectedBinarySHA256: hex.EncodeToString(sum[:]), ConfigPath: cfg, IgnorePath: ign,
	})
	if res.Status != verdict.StatusUncovered || !res.UnapprovedIgnoreFileDetected {
		t.Fatalf("expected unapproved symlink ignore detection, got %+v", res)
	}
}

func TestScanStagedSanitizesEnvAndSetsNoReplace(t *testing.T) {
	cfg, ign := makeTrustedFiles(t)
	snap := makeFakeSnap(t)
	outEnv := filepath.Join(t.TempDir(), "captured.txt")
	stub := makeStub(t, `env > "`+outEnv+`"; printf '[]'; exit 0`)

	t.Setenv("GITLEAKS_CONFIG", "/evil/config.toml")
	t.Setenv("GIT_CONFIG_PARAMETERS", "evil=1")

	res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{
		BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign,
	})
	if res.Status != verdict.StatusPass {
		t.Fatalf("unexpected status: %+v", res)
	}
	envBytes, _ := os.ReadFile(outEnv)
	envStr := string(envBytes)
	if strings.Contains(envStr, "/evil/config.toml") || strings.Contains(envStr, "GIT_CONFIG_PARAMETERS") {
		t.Fatalf("dirty env leaked to gitleaks: %s", envStr)
	}
	if !strings.Contains(envStr, "GIT_NO_REPLACE_OBJECTS=1") || !strings.Contains(envStr, "GIT_OPTIONAL_LOCKS=0") {
		t.Fatalf("missing GIT_NO_REPLACE_OBJECTS/GIT_OPTIONAL_LOCKS in env: %s", envStr)
	}
}

func TestScanStagedStderrGitErrorNeverFalsePass(t *testing.T) {
	cfg, ign := makeTrustedFiles(t)
	marker := "SYNTH_STDERR_MARKER_314159"

	cases := []struct {
		name       string
		stderr     string
		wantStatus verdict.Status
		wantReason string
	}{
		{
			name:       "ANSI ERR git error with exit 0 is ERROR",
			stderr:     `\033[31mERR\033[0m \033[1m[git] git: error: xcrun_db ` + marker + ` EPERM\033[0m\n`,
			wantStatus: verdict.StatusError,
			wantReason: "gitleaks_git_subprocess_error",
		},
		{
			name:       "plain ERR git error is ERROR",
			stderr:     `ERR [git] git: error: ` + marker + "\n",
			wantStatus: verdict.StatusError,
			wantReason: "gitleaks_git_subprocess_error",
		},
		{
			name:       "tab-prefixed ERR is ERROR",
			stderr:     "\tERR something failed " + marker + "\n",
			wantStatus: verdict.StatusError,
			wantReason: "gitleaks_git_subprocess_error",
		},
		{
			name:       "FTL is ERROR",
			stderr:     "12:38PM FTL failed to scan " + marker + "\n",
			wantStatus: verdict.StatusError,
			wantReason: "gitleaks_git_subprocess_error",
		},
		{
			name:       "normal INF logs are PASS",
			stderr:     "12:38PM INF 0 commits scanned.\n12:38PM INF scanned ~29 bytes\n",
			wantStatus: verdict.StatusPass,
			wantReason: "clean",
		},
		{
			name:       "normal INF and WRN leaks found are PASS",
			stderr:     "12:38PM INF 1 commits scanned.\n12:38PM WRN leaks found: 0\n",
			wantStatus: verdict.StatusPass,
			wantReason: "clean",
		},
		{
			name:       "INF log body containing ERROR and ERR substrings is PASS",
			stderr:     "12:38PM INF scanned ERROR bytes with ERR foo and ERRORX " + marker + "\n",
			wantStatus: verdict.StatusPass,
			wantReason: "clean",
		},
		{
			name:       "INF log body ending with ERR substring is PASS",
			stderr:     "12:38PM INF upstream said ERR something " + marker + "\n",
			wantStatus: verdict.StatusPass,
			wantReason: "clean",
		},
		{
			name:       "timestamp ERR line is ERROR",
			stderr:     "12:38PM ERR failed to scan " + marker + "\n",
			wantStatus: verdict.StatusError,
			wantReason: "gitleaks_git_subprocess_error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := makeFakeSnap(t)
			// Use printf so ANSI bytes are emitted literally and stdout is an empty report.
			script := `printf '` + tc.stderr + `' >&2; printf '[]'; exit 0`
			stub := makeStub(t, script)
			res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{
				BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign,
			})
			if res.Status != tc.wantStatus {
				t.Fatalf("got status=%s reason=%q, want status=%s", res.Status, res.Reason, tc.wantStatus)
			}
			if res.Reason != tc.wantReason {
				t.Fatalf("got reason=%q, want %q", res.Reason, tc.wantReason)
			}
			if strings.Contains(res.Reason, marker) || strings.Contains(res.Reason, "ERR") || strings.Contains(res.Reason, "git: error") {
				t.Fatalf("raw stderr leaked into reason: %q", res.Reason)
			}
			b, _ := json.Marshal(res)
			if strings.Contains(string(b), marker) || strings.Contains(string(b), "ERR [git]") || strings.Contains(string(b), "git: error") {
				t.Fatalf("raw stderr leaked into ScanResult output: %s", b)
			}
		})
	}
}

type fixedRunner struct {
	res executil.Result
	err error
}

func (f fixedRunner) Run(_ context.Context, _ executil.Spec) (executil.Result, error) {
	return f.res, f.err
}

func TestScanStagedTruncatedStderrReturnsDedicatedErrorReason(t *testing.T) {
	cfg, ign := makeTrustedFiles(t)
	snap := makeFakeSnap(t)
	stub := makeStub(t, `exit 0`)
	marker := "SYNTH_TRUNCATED_STDERR_MARKER_271828"

	res := ScanStaged(context.Background(), fixedRunner{res: executil.Result{
		Stdout:          []byte("[]"),
		Stderr:          []byte("12:38PM ERR " + marker),
		StderrTruncated: true,
		ExitCode:        0,
	}}, snap, Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign})

	if res.Status != verdict.StatusError {
		t.Fatalf("got status=%s, want ERROR", res.Status)
	}
	if res.Reason != "gitleaks_stderr_truncated" {
		t.Fatalf("got reason=%q, want gitleaks_stderr_truncated", res.Reason)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), marker) || strings.Contains(res.Reason, marker) {
		t.Fatalf("raw stderr leaked into output: %s", b)
	}
}

func TestScanStagedArgsNoColorAndIgnoreGitleaksAllow(t *testing.T) {
	cfg, ign := makeTrustedFiles(t)

	run := func(t *testing.T, ignoreAllow bool) []string {
		t.Helper()
		snap := makeFakeSnap(t)
		argsFile := filepath.Join(t.TempDir(), "args.txt")
		stub := makeStub(t, `printf '%s\n' "$@" > "`+argsFile+`"; printf '[]'; exit 0`)
		res := ScanStaged(context.Background(), executil.SystemRunner{}, snap, Options{
			BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign, IgnoreGitleaksAllow: ignoreAllow,
		})
		if res.Status != verdict.StatusPass {
			t.Fatalf("unexpected status: %+v", res)
		}
		raw, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatalf("read captured args: %v", err)
		}
		return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}

	contains := func(args []string, want string) bool {
		for _, a := range args {
			if a == want {
				return true
			}
		}
		return false
	}

	argsDefault := run(t, false)
	if !contains(argsDefault, "--no-color") {
		t.Fatalf("args missing --no-color: %v", argsDefault)
	}
	if !contains(argsDefault, "--no-banner") {
		t.Fatalf("args missing --no-banner: %v", argsDefault)
	}
	if contains(argsDefault, "--ignore-gitleaks-allow") {
		t.Fatalf("--ignore-gitleaks-allow must be absent when option is false: %v", argsDefault)
	}

	argsIgnoreAllowed := run(t, true)
	if !contains(argsIgnoreAllowed, "--no-color") {
		t.Fatalf("args missing --no-color with IgnoreGitleaksAllow: %v", argsIgnoreAllowed)
	}
	if !contains(argsIgnoreAllowed, "--ignore-gitleaks-allow") {
		t.Fatalf("args missing --ignore-gitleaks-allow: %v", argsIgnoreAllowed)
	}
}

func runGitGL(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t",
		"GIT_AUTHOR_EMAIL=t@example.com",
		"GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@example.com",
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, errBuf.String())
	}
	return strings.TrimSpace(out.String())
}

func makeTwoCommitRepo(t *testing.T) (repo, baseSHA, targetSHA string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	repo = t.TempDir()
	runGitGL(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "base.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitGL(t, repo, "add", "base.txt")
	runGitGL(t, repo, "commit", "-m", "chore: base")
	baseSHA = runGitGL(t, repo, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(repo, "feat.txt"), []byte("token = demo # gitleaks:allow\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitGL(t, repo, "add", "feat.txt")
	runGitGL(t, repo, "commit", "-m", "feat: add change")
	targetSHA = runGitGL(t, repo, "rev-parse", "HEAD")
	return repo, baseSHA, targetSHA
}

func TestScanCommitRangeSuccessArgsRedactionAndIgnoreAllow(t *testing.T) {
	repo, baseSHA, targetSHA := makeTwoCommitRepo(t)
	cfg, ign := makeTrustedFiles(t)
	marker := "SYNTH_CI_SECRET_MARKER_445566"

	argsFile := filepath.Join(t.TempDir(), "args.txt")
	envFile := filepath.Join(t.TempDir(), "env.txt")
	// Use POSIX sh builtins (printf) instead of external `env` so the stub works even when
	// isolated PATH points only to a non-/usr/bin git directory (e.g. /opt/homebrew/bin on macOS CI).
	stub := makeStub(t, `printf '%s\n' "$@" > "`+argsFile+`"; printf 'GITLEAKS_CONFIG=%s\nGIT_CONFIG_PARAMETERS=%s\nGIT_CONFIG_NOSYSTEM=%s\nGIT_CONFIG_KEY_0=%s\nGIT_CONFIG_VALUE_0=%s\n' "$GITLEAKS_CONFIG" "$GIT_CONFIG_PARAMETERS" "$GIT_CONFIG_NOSYSTEM" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_0" > "`+envFile+`"; printf '[{"RuleID":"generic-api-key","StartLine":1,"File":"feat.txt","Secret":"`+marker+`","Match":"`+marker+`"}]'; exit 42`)

	t.Setenv("GITLEAKS_CONFIG", "/evil/gitleaks.toml")
	t.Setenv("GIT_CONFIG_PARAMETERS", "evil=1")
	res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:      Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:     repo,
		BaseSHA:      baseSHA,
		TargetSHA:    targetSHA,
		ObjectFormat: "sha1",
	})
	if res.Status != verdict.StatusViolation || res.ExecutedCount != 1 || res.CandidateCount != 1 {
		t.Fatalf("expected VIOLATION with executed=1 candidate=1, got %+v", res)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), marker) || strings.Contains(string(b), "feat.txt") {
		t.Fatalf("secret or raw filename leaked: %s", b)
	}

	rawArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	gotArgs := strings.Split(strings.TrimSuffix(string(rawArgs), "\n"), "\n")
	wantArgs := []string{
		"git",
		"--log-opts=--diff-merges=first-parent --text --no-ext-diff --no-textconv " + baseSHA + ".." + targetSHA,
		"--redact=100",
		"--no-banner",
		"--no-color",
		"--exit-code=42",
		"--report-format=json",
		"--report-path=-",
		"--config=" + cfg,
		"--gitleaks-ignore-path=" + ign,
		"--ignore-gitleaks-allow",
		repo,
	}
	if strings.Join(gotArgs, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("unexpected commit-range args:\ngot:  %v\nwant: %v", gotArgs, wantArgs)
	}
	rawEnv, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	envStr := string(rawEnv)
	if strings.Contains(envStr, "/evil/gitleaks.toml") ||
		strings.Contains(envStr, "evil=1") ||
		!strings.Contains(envStr, "GITLEAKS_CONFIG=\n") ||
		!strings.Contains(envStr, "GIT_CONFIG_PARAMETERS=\n") ||
		!strings.Contains(envStr, "GIT_CONFIG_NOSYSTEM=1\n") ||
		!strings.Contains(envStr, "GIT_CONFIG_KEY_0=core.attributesfile\n") ||
		!strings.Contains(envStr, "GIT_CONFIG_VALUE_0=/dev/null\n") {
		t.Fatalf("env not isolated: %q", envStr)
	}
}

func TestScanCommitRangeValidationEmptyRangeIgnoreAndStderr(t *testing.T) {
	repo, baseSHA, targetSHA := makeTwoCommitRepo(t)
	cfg, ign := makeTrustedFiles(t)
	calledFile := filepath.Join(t.TempDir(), "called")
	stub := makeStub(t, `: > "`+calledFile+`"; printf '[]'; exit 0`)

	// Invalid SHAs (leading '-', uppercase, short, zero OID, mismatched length) must fail closed without invoking gitleaks.
	badSHAs := []struct {
		name   string
		base   string
		target string
		format string
		reason string
	}{
		{"dash base", "-" + strings.Repeat("a", 39), targetSHA, "sha1", "gitleaks_invalid_base_sha"},
		{"uppercase base", strings.ToUpper(baseSHA), targetSHA, "sha1", "gitleaks_invalid_base_sha"},
		{"short target", baseSHA, "abcd1234", "sha1", "gitleaks_invalid_target_sha"},
		{"zero base", strings.Repeat("0", 40), targetSHA, "sha1", "gitleaks_invalid_base_sha"},
		{"mismatched len", strings.Repeat("a", 64), targetSHA, "", "gitleaks_invalid_base_sha"},
		{"invalid format", baseSHA, targetSHA, "md5", "gitleaks_invalid_object_format"},
		{"unreachable base", strings.Repeat("b", 40), targetSHA, "sha1", "gitleaks_base_commit_unreachable"},
		{"unreachable target", baseSHA, strings.Repeat("c", 40), "sha1", "gitleaks_target_commit_unreachable"},
	}
	for _, tc := range badSHAs {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(calledFile)
			res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
				Options:      Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
				RepoRoot:     repo,
				BaseSHA:      tc.base,
				TargetSHA:    tc.target,
				ObjectFormat: tc.format,
			})
			if res.Status != verdict.StatusError || res.Reason != tc.reason {
				t.Fatalf("got %+v, want ERROR/%s", res, tc.reason)
			}
			if _, err := os.Stat(calledFile); err == nil {
				t.Fatalf("gitleaks must not be invoked on invalid input")
			}
		})
	}

	// Symlink repo root rejected.
	linkRepo := filepath.Join(t.TempDir(), "repo-link")
	if err := os.Symlink(repo, linkRepo); err != nil {
		t.Fatal(err)
	}
	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  linkRepo,
		BaseSHA:   baseSHA,
		TargetSHA: targetSHA,
	}); res.Status != verdict.StatusError || res.Reason != "gitleaks_repo_root_symlink_forbidden" {
		t.Fatalf("expected symlink repo rejection, got %+v", res)
	}

	// Empty range (base == target) and reversed range (0 commits in target..base) => UNCOVERED, never silent PASS.
	for _, tc := range []struct {
		name         string
		base, target string
	}{
		{"equal base and target", targetSHA, targetSHA},
		{"zero commits in range", targetSHA, baseSHA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(calledFile)
			res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
				Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
				RepoRoot:  repo,
				BaseSHA:   tc.base,
				TargetSHA: tc.target,
			})
			if res.Status != verdict.StatusUncovered || res.Reason != "gitleaks_empty_commit_range" {
				t.Fatalf("expected UNCOVERED/gitleaks_empty_commit_range, got %+v", res)
			}
			if _, err := os.Stat(calledFile); err == nil {
				t.Fatalf("gitleaks must not be invoked on empty range")
			}
		})
	}

	// Unapproved repo .gitleaksignore => UNCOVERED.
	if err := os.WriteFile(filepath.Join(repo, ".gitleaksignore"), []byte("fingerprint\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  repo,
		BaseSHA:   baseSHA,
		TargetSHA: targetSHA,
	}); res.Status != verdict.StatusUncovered || !res.UnapprovedIgnoreFileDetected {
		t.Fatalf("expected unapproved repo .gitleaksignore UNCOVERED, got %+v", res)
	}
	_ = os.Remove(filepath.Join(repo, ".gitleaksignore"))

	// Stderr git subprocess error with exit 0 => ERROR (never false PASS).
	errStub := makeStub(t, `printf 'ERR [git] git: error: failed\n' >&2; printf '[]'; exit 0`)
	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: errStub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  repo,
		BaseSHA:   baseSHA,
		TargetSHA: targetSHA,
	}); res.Status != verdict.StatusError || res.Reason != "gitleaks_git_subprocess_error" {
		t.Fatalf("expected ERROR/gitleaks_git_subprocess_error, got %+v", res)
	}
}

func TestScanCommitRangeSubdirShallowDetachedAndForcePush(t *testing.T) {
	repo, baseSHA, targetSHA := makeTwoCommitRepo(t)
	cfg, ign := makeTrustedFiles(t)
	stub := makeStub(t, `printf '[]'; exit 0`)

	// 1. Subdirectory of repo must be rejected as non-toplevel (P1-3).
	sub := filepath.Join(repo, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  sub,
		BaseSHA:   baseSHA,
		TargetSHA: targetSHA,
	}); res.Status != verdict.StatusError || res.Reason != "gitleaks_repo_root_not_toplevel" {
		t.Fatalf("subdir expected ERROR/gitleaks_repo_root_not_toplevel, got %+v", res)
	}

	// 2. Shallow clone must return UNCOVERED (P1-3).
	shallowDir := filepath.Join(t.TempDir(), "shallow")
	runGitGL(t, t.TempDir(), "clone", "--depth=1", "file://"+repo, shallowDir)
	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  shallowDir,
		BaseSHA:   baseSHA,
		TargetSHA: targetSHA,
	}); res.Status != verdict.StatusUncovered || res.Reason != "gitleaks_shallow_repository" {
		t.Fatalf("shallow clone expected UNCOVERED/gitleaks_shallow_repository, got %+v", res)
	}

	// 3. Detached HEAD scans cleanly (P1-3).
	runGitGL(t, repo, "checkout", "--detach", targetSHA)
	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  repo,
		BaseSHA:   baseSHA,
		TargetSHA: targetSHA,
	}); res.Status != verdict.StatusPass {
		t.Fatalf("detached HEAD expected PASS, got %+v", res)
	}

	// 4. Diverged / force-push branch (main moved ahead after PR branched) still scans base..target (P1-3).
	runGitGL(t, repo, "checkout", "-b", "pr-rebased", baseSHA)
	_ = os.WriteFile(filepath.Join(repo, "pr.txt"), []byte("rebased\n"), 0o644)
	runGitGL(t, repo, "add", "pr.txt")
	runGitGL(t, repo, "commit", "-m", "feat: force pushed pr")
	prHead := runGitGL(t, repo, "rev-parse", "HEAD")
	// Advance main past baseSHA so main (newBase) is not an ancestor of prHead.
	runGitGL(t, repo, "checkout", "main")
	_ = os.WriteFile(filepath.Join(repo, "main-only.txt"), []byte("main\n"), 0o644)
	runGitGL(t, repo, "add", "main-only.txt")
	runGitGL(t, repo, "commit", "-m", "chore: advance main")
	newBase := runGitGL(t, repo, "rev-parse", "HEAD")

	if res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
		Options:   Options{BinaryPath: stub, ConfigPath: cfg, IgnorePath: ign},
		RepoRoot:  repo,
		BaseSHA:   newBase,
		TargetSHA: prHead,
	}); res.Status != verdict.StatusPass || res.ExecutedCount != 1 {
		t.Fatalf("diverged/force-push range expected PASS with executed=1, got %+v", res)
	}
}

func TestScanCommitRangeRealGitleaksMergeAndGitattributesBypass(t *testing.T) {
	glBin, err := exec.LookPath("gitleaks")
	if err != nil {
		t.Skip("gitleaks not installed on host PATH")
	}
	realGitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	// Prefer direct CLT git over Apple's /usr/bin/git xcrun shim so sandboxed runs do not hit xcrun_db EPERM.
	for _, cand := range []string{"/Library/Developer/CommandLineTools/usr/bin/git", "/opt/homebrew/bin/git"} {
		if fi, sErr := os.Stat(cand); sErr == nil && !fi.IsDir() {
			realGitBin = cand
			break
		}
	}

	trustedDir := t.TempDir()
	cfgPath := filepath.Join(trustedDir, "gitleaks.toml")
	ignPath := filepath.Join(trustedDir, "approved.ignore")
	if err := os.WriteFile(cfgPath, []byte("title = \"ci-regression\"\n[[rules]]\nid = \"generic-api-key\"\ndescription = \"synthetic\"\nregex = '''SYNTH_CI_TOKEN_[A-Z0-9]{12}'''\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ignPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// P0-3: Merge-commit-only secret introduced solely in conflict resolution (absent from both parents).
	t.Run("merge-only conflict secret caught", func(t *testing.T) {
		repo := t.TempDir()
		runGitGL(t, repo, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(repo, "shared.txt"), []byte("base\n"), 0o644)
		runGitGL(t, repo, "add", "shared.txt")
		runGitGL(t, repo, "commit", "-m", "chore: base")
		cBase := runGitGL(t, repo, "rev-parse", "HEAD")

		runGitGL(t, repo, "checkout", "-b", "side", cBase)
		_ = os.WriteFile(filepath.Join(repo, "shared.txt"), []byte("side\n"), 0o644)
		runGitGL(t, repo, "add", "shared.txt")
		runGitGL(t, repo, "commit", "-m", "feat: side")

		runGitGL(t, repo, "checkout", "main")
		_ = os.WriteFile(filepath.Join(repo, "shared.txt"), []byte("main\n"), 0o644)
		runGitGL(t, repo, "add", "shared.txt")
		runGitGL(t, repo, "commit", "-m", "chore: main")
		mainBase := runGitGL(t, repo, "rev-parse", "HEAD")

		// Trigger conflict, then resolve by introducing a synthetic secret only in the merge commit.
		cmd := exec.Command("git", "merge", "--no-commit", "side")
		cmd.Dir = repo
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + repo,
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		}
		_ = cmd.Run()
		secretVal := "SYNTH_CI_TOKEN_MERGE9988776"
		_ = os.WriteFile(filepath.Join(repo, "shared.txt"), []byte("resolved "+secretVal+"\n"), 0o644)
		runGitGL(t, repo, "add", "shared.txt")
		runGitGL(t, repo, "commit", "-m", "chore: resolve merge")
		mergeHead := runGitGL(t, repo, "rev-parse", "HEAD")

		res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
			Options:   Options{BinaryPath: glBin, ConfigPath: cfgPath, IgnorePath: ignPath},
			RepoRoot:  repo,
			GitBin:    realGitBin,
			BaseSHA:   mainBase,
			TargetSHA: mergeHead,
		})
		if res.Status != verdict.StatusViolation || len(res.Findings) == 0 {
			t.Fatalf("merge-only secret must be VIOLATION, got %+v", res)
		}
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), secretVal) || strings.Contains(string(raw), "shared.txt") {
			t.Fatalf("secret or filename leaked in output: %s", raw)
		}
	})

	// P0-4: .gitattributes marking text files as binary / -diff must not bypass gitleaks.
	t.Run("gitattributes binary and -diff bypass blocked", func(t *testing.T) {
		repo := t.TempDir()
		runGitGL(t, repo, "init", "-b", "main")
		_ = os.WriteFile(filepath.Join(repo, "init.txt"), []byte("ok\n"), 0o644)
		runGitGL(t, repo, "add", "init.txt")
		runGitGL(t, repo, "commit", "-m", "chore: base")
		base := runGitGL(t, repo, "rev-parse", "HEAD")

		secret1 := "SYNTH_CI_TOKEN_BIN112233445"
		secret2 := "SYNTH_CI_TOKEN_NDF556677889"
		_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.txt binary\n*.dat -diff\n"), 0o644)
		_ = os.WriteFile(filepath.Join(repo, "masked.txt"), []byte("k="+secret1+"\n"), 0o644)
		_ = os.WriteFile(filepath.Join(repo, "masked.dat"), []byte("k="+secret2+"\n"), 0o644)
		runGitGL(t, repo, "add", ".")
		runGitGL(t, repo, "commit", "-m", "feat: add binary-attributed secrets")
		head := runGitGL(t, repo, "rev-parse", "HEAD")

		res := ScanCommitRange(context.Background(), executil.SystemRunner{}, CommitRangeOptions{
			Options:   Options{BinaryPath: glBin, ConfigPath: cfgPath, IgnorePath: ignPath},
			RepoRoot:  repo,
			GitBin:    realGitBin,
			BaseSHA:   base,
			TargetSHA: head,
		})
		if res.Status != verdict.StatusViolation || len(res.Findings) != 2 {
			t.Fatalf("expected 2 VIOLATION findings despite .gitattributes binary/-diff, got %+v", res)
		}
		raw, _ := json.Marshal(res)
		if strings.Contains(string(raw), secret1) || strings.Contains(string(raw), secret2) {
			t.Fatalf("secret leaked in output: %s", raw)
		}
	})
}
