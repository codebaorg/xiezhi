package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"xiezhi/internal/hooks"
)

func TestCLIAgentStagesAlwaysSingleJSONExit0OnBadFlags(t *testing.T) {
	cases := [][]string{
		{"check", "--client=claude", "--stage=stop", "--json=bad"},
		{"check", "--stage=post-tool", "--unknown-flag"},
		{"check", "--stage=post-tool", "extra-pos"},
		{"check", "--client=codex", "--stage=stop", "--json=false"},
		{"check", "--stage=stop", "--client=claude", "--config", "--stage=ci", "--bad"}, // --stage=ci is value of --config!
		{"check", "--stage=stop", "arg", "--stage=ci"},                                  // fs.Parse stops at positional arg -> valid stage is stop!
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		code := run(args, strings.NewReader("{}"), &out, &errBuf)
		if code != 0 {
			t.Fatalf("args=%v expected exit 0, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
		if errBuf.Len() != 0 {
			t.Fatalf("args=%v must keep stderr empty, got %q", args, errBuf.String())
		}
		var m map[string]any
		if err := json.Unmarshal(out.Bytes(), &m); err != nil {
			t.Fatalf("args=%v must emit single valid JSON, got %q: %v", args, out.String(), err)
		}
	}
	// Reverse case: --repo consumes --stage=stop as its value -> NOT an Agent call -> exit 2!
	var out, errBuf bytes.Buffer
	if code := run([]string{"check", "--repo", "--stage=stop", "--bad"}, strings.NewReader("{}"), &out, &errBuf); code != 2 {
		t.Fatalf("expected non-agent --repo --stage=stop to exit 2, got %d (out=%s)", code, out.String())
	}
}

func TestCLIFlagsAndExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Duplicate --stage rejected with 2.
	code := run([]string{"check", "--stage=post-tool", "--stage=stop"}, strings.NewReader("{}"), &out, &errBuf)
	if code != 2 {
		t.Fatalf("duplicate --stage expected 2, got %d", code)
	}
	// Cross-stage flag mix rejected with 2!
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--stage=pre-push", "--results-out=x.json"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("disallowed flag for pre-push expected 2, got %d", code)
	}
	// New CI Java-check flags are accepted only by ci stage.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--stage=pre-push", "--pmd-bin=/tmp/pmd"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "disallowed_flag_for_stage") {
		t.Fatalf("ci-only flag on pre-push expected disallowed_flag_for_stage, got %d: %s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--stage=ci", "--repo=/tmp", "--pmd-bin=/tmp/pmd", "--compile-ok=true"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), "plan_required") {
		t.Fatalf("ci flags must parse (then require --plan), got %d: %s", code, out.String())
	}
	// Explicit empty CI path flag values fail closed with rc=2 (same as --config="").
	for _, flagName := range []string{
		"repo", "manifest", "jre21-home", "pmd-bin", "pmd-ruleset", "spotless-jar",
		"formatter-xml", "archunit-jar", "archunit-config", "archunit-baseline", "archunit-bindings", "archunit-bindings-sha256",
		"build-bin", "build-jdk", "maven-repo-local",
	} {
		out.Reset()
		errBuf.Reset()
		code = run([]string{"check", "--stage=ci", "--plan=/tmp/none.json", "--" + flagName + "="}, strings.NewReader(""), &out, &errBuf)
		if code != 2 || !strings.Contains(out.String(), "empty_path_flag") {
			t.Fatalf("empty --%s must fail closed with empty_path_flag/2, got %d: %s", flagName, code, out.String())
		}
	}
	// Missing adjudicate flags rejected with 2.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"adjudicate", "--plan=only.json"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("missing --results expected 2, got %d", code)
	}
	// version --json succeeds.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"version", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("version --json expected 0, got %d", code)
	}
	var v map[string]any
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v["name"] != "xzhi" || v["version"] != Version {
		t.Fatalf("unexpected version output: %s err=%v", out.String(), err)
	}
}

func TestCLIDoctorManifestAndFixFlags(t *testing.T) {
	var out, errBuf bytes.Buffer
	// doctor --manifest="" rejected with 2.
	if code := run([]string{"doctor", "--manifest="}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("empty doctor --manifest expected 2, got %d (out=%q err=%q)", code, out.String(), errBuf.String())
	}
	// doctor --strict exits 1 when runtime bundle tools are missing, while non-strict stays 0.
	missingManifest := filepath.Join(t.TempDir(), "missing-manifest.json")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--manifest", missingManifest, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("non-strict doctor expected 0, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--manifest", missingManifest, "--strict", "--json"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("strict doctor with missing manifest expected 1, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var docMap map[string]any
	if err := json.Unmarshal(out.Bytes(), &docMap); err != nil {
		t.Fatalf("strict doctor --json must emit valid JSON: %v (%s)", err, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"doctor", "--manifest", missingManifest, "--strict"}, strings.NewReader(""), &out, &errBuf); code != 1 || !strings.Contains(errBuf.String(), "doctor --strict failed:") {
		t.Fatalf("strict human doctor expected 1 + stderr summary, got %d err=%q", code, errBuf.String())
	}
	// fix flag validation errors return 2.
	badCases := [][]string{
		{"fix"},
		{"fix", "--files=a.java", "--staged"},
		{"fix", "--files=a.java", "--dry-run", "--apply"},
		{"fix", "--files="},
		{"fix", "--files=a.java,,b.java"},
		{"fix", "--manifest=", "--files=a.java"},
		{"fix", "--repo=", "--files=a.java"},
		{"fix", "--files=a.java", "extra"},
		{"fix", "--unknown-flag"},
		{"fix", "--files=a.java", "--files=b.java"},
		{"fix", "--files=a.java", "--json"},
	}
	for _, args := range badCases {
		out.Reset()
		errBuf.Reset()
		code := run(args, strings.NewReader(""), &out, &errBuf)
		if args[len(args)-1] == "--json" {
			// missing tools -> UNCOVERED (3), valid JSON
			if code != 3 && code != 2 {
				t.Fatalf("args=%v expected 2 or 3, got %d (out=%s err=%s)", args, code, out.String(), errBuf.String())
			}
			var m map[string]any
			if err := json.Unmarshal(out.Bytes(), &m); err != nil {
				t.Fatalf("args=%v invalid json: %v (%s)", args, err, out.String())
			}
			continue
		}
		if code != 2 {
			t.Fatalf("args=%v expected exit 2, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
	}
	// Explicit --import-order="" reports empty_flag_value (rc=2).
	out.Reset()
	errBuf.Reset()
	code := run([]string{"fix", "--files=a.java", "--import-order=", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), `"empty_flag_value"`) {
		t.Fatalf("empty --import-order expected empty_flag_value/2, got %d: %s", code, out.String())
	}
}

func TestLedgerTwoProcessConcurrentFlock(t *testing.T) {
	if os.Getenv("XZHI_LEDGER_HELPER") == "1" {
		l, err := hooks.NewLedger(os.Getenv("XZHI_LEDGER_DIR"), os.Getenv("XZHI_LEDGER_REPO"))
		if err != nil {
			os.Exit(9)
		}
		d := l.EvaluateAndRecord(hooks.ContinueRequest{
			KeyParts: hooks.LedgerKeyParts{
				RepoRoot: os.Getenv("XZHI_LEDGER_REPO"), Worktree: os.Getenv("XZHI_LEDGER_REPO"),
				Client: "claude", SessionID: "sess", AgentID: "agent", LogicalTurn: "turn-1",
			},
			EventID:       os.Getenv("XZHI_LEDGER_EV"),
			ContentFP:     "same-code-fp",
			ErrorFP:       "err-" + os.Getenv("XZHI_LEDGER_EV"),
			MaxRetries:    2,
			Retryable:     true,
			AttributionOK: true,
		})
		if d.Allow {
			os.Exit(10)
		}
		os.Exit(20)
	}

	ledgerDir := filepath.Join(t.TempDir(), "ledger")
	repoDir := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cmd := exec.Command(exe, "-test.run=TestLedgerTwoProcessConcurrentFlock")
			cmd.Env = append(os.Environ(),
				"XZHI_LEDGER_HELPER=1",
				"XZHI_LEDGER_DIR="+ledgerDir,
				"XZHI_LEDGER_REPO="+repoDir,
				"XZHI_LEDGER_EV=ev-"+string(rune('a'+idx)),
			)
			err := cmd.Run()
			if err == nil {
				codes[idx] = 0
			} else if ee, ok := err.(*exec.ExitError); ok {
				codes[idx] = ee.ExitCode()
			} else {
				codes[idx] = -1
			}
		}(i)
	}
	wg.Wait()

	allowed := 0
	denied := 0
	for _, c := range codes {
		if c == 10 {
			allowed++
		} else if c == 20 {
			denied++
		} else {
			t.Fatalf("unexpected helper exit code: %v", codes)
		}
	}
	if allowed != 1 || denied != 1 {
		t.Fatalf("expected exactly 1 allowed and 1 denied under concurrent processes, got codes=%v", codes)
	}
}

func TestBinaryEndToEndAdjudicateMissingResults(t *testing.T) {
	tmp := t.TempDir()
	planPath := filepath.Join(tmp, "plan.json")
	missingResults := filepath.Join(tmp, "missing-results.json")
	plan := `{
		"schema_version": 1,
		"run_id": "r1",
		"stage": "ci",
		"subject": {"kind":"commit_range","object_format":"sha1","target_sha":"` + strings.Repeat("a", 40) + `"},
		"policy_digest": "sha256:p",
		"tool_digest": "sha256:t",
		"expectations": [{"check_id":"l1.unit","module":"core","required":true,"level":"block","applicable":true,"applicability_reason":"","require_nonzero_executed":true,"allow_defer":false}],
		"approved_empty_reason": ""
	}`
	if err := os.WriteFile(planPath, []byte(plan), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{"adjudicate", "--plan=" + planPath, "--results=" + missingResults}, strings.NewReader(""), &out, &errBuf)
	if code != 3 {
		t.Fatalf("expected UNCOVERED (3) for missing results file, got %d: %s %s", code, out.String(), errBuf.String())
	}
}

func cliInitGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command("git", "init", "-q")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func TestCLIInitModesExitCodesAndJSON(t *testing.T) {
	repo := cliInitGitRepo(t)
	// Dry-run is default and writes nothing.
	var out, errBuf bytes.Buffer
	code := run([]string{"init", "--repo", repo, "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("init dry-run expected 0/empty stderr, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatalf("init --json emitted invalid JSON: %v (%s)", err, out.String())
	}
	if m["mode"] != "dry-run" || m["status"] != "ok" {
		t.Fatalf("unexpected init dry-run JSON: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(repo, "lefthook.yml")); !os.IsNotExist(err) {
		t.Fatal("dry-run must not write lefthook.yml")
	}

	// Human-readable dry-run includes notes and previews.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--repo", repo, "--dry-run"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init human dry-run expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "preview:") || !strings.Contains(out.String(), "trust_level = \"trusted\"") || !strings.Contains(out.String(), "--dangerously-bypass-hook-trust") {
		t.Fatalf("human dry-run missing previews/Codex trust note: %s", out.String())
	}

	// Apply then check.
	out.Reset()
	errBuf.Reset()
	code = run(append([]string{"init", "--repo", repo, "--apply", "--json"}, cliInitTrust(repo)...), strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init apply expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(repo, "lefthook.yml")); err != nil {
		t.Fatalf("apply did not write lefthook.yml: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	code = run(append([]string{"init", "--repo", repo, "--check", "--json"}, cliInitTrust(repo)...), strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init check expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}

	// Check drift returns 1 and apply refuses (1).
	lhPath := filepath.Join(repo, "lefthook.yml")
	if err := os.WriteFile(lhPath, []byte("# xzhi:begin\nbroken: [\n# xzhi:end\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run(append([]string{"init", "--repo", repo, "--check"}, cliInitTrust(repo)...), strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("drifted check expected 1, got %d: %s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run(append([]string{"init", "--repo", repo, "--apply", "--json"}, cliInitTrust(repo)...), strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("conflicting apply expected 1, got %d: %s", code, out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["status"] != "conflict" {
		t.Fatalf("conflicting apply JSON expected conflict: %s err=%v", out.String(), err)
	}

	// Uninstall succeeds even with modified controlled block (valid markers).
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--repo", repo, "--uninstall", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("uninstall expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(lhPath); !os.IsNotExist(err) {
		t.Fatal("uninstall should remove generated lefthook.yml")
	}

	// Mutually exclusive modes and positional args -> 2.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", "--repo", repo, "--apply", "--check"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("mutually exclusive modes expected 2, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", "--repo", repo, "extra"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("positional arg expected 2, got %d", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"init", "--unknown-flag"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("unknown flag expected 2, got %d", code)
	}
	// Unsafe shell path -> validation error exit 2 with JSON status error.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--repo", repo, "--apply", "--xzhi-bin", "/tmp/$HOME/xzhi", "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("unsafe xzhi-bin expected 2, got %d: %s", code, out.String())
	}
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["status"] != "error" {
		t.Fatalf("expected JSON error result, got %s err=%v", out.String(), err)
	}
}

func TestCLIInitDefaultRepoAndRealGitRoot(t *testing.T) {
	repo := cliInitGitRepo(t)
	sub := filepath.Join(repo, "nested", "module")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	// Explicit subdir resolves to real git root.
	var out, errBuf bytes.Buffer
	code := run(append([]string{"init", "--repo", sub, "--apply", "--json"}, cliInitTrust(repo)...), strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("init --repo subdir expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["repo_root"] != repo {
		t.Fatalf("expected repo_root=%s, got %s err=%v", repo, out.String(), err)
	}
	if _, err := os.Stat(filepath.Join(repo, "lefthook.yml")); err != nil {
		t.Fatal("expected lefthook.yml at real git root")
	}
}

func TestCLISyncFlagsAndLifecycle(t *testing.T) {
	repo := cliInitGitRepo(t)
	src := t.TempDir()
	realSrc, err := filepath.EvalSymlinks(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realSrc, "sync"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realSrc, "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realSrc, "mcp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSrc, "sync", "AGENTS.block.md"), []byte("## Rules\n- Clean.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSrc, "skills", "README.md"), []byte("# Skills\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSrc, "mcp", "catalog.json"), []byte("{\"schema_version\":1,\"servers\":[]}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Flag validation errors -> rc=2.
	badCases := [][]string{
		{"sync", "--repo", repo},
		{"sync", "--repo=", "--source", realSrc},
		{"sync", "--repo", repo, "--source="},
		{"sync", "--repo", repo, "--source", realSrc, "--client="},
		{"sync", "--repo", repo, "--source", realSrc, "--client=invalid"},
		{"sync", "--repo", repo, "--source", realSrc, "--apply", "--check"},
		{"sync", "--repo", repo, "--source", realSrc, "--apply", "--apply"},
		{"sync", "--repo", repo, "--source", realSrc, "--dry-run", "--dry-run"},
		{"sync", "--repo", repo, "--source", realSrc, "--source", realSrc},
		{"sync", "--repo", repo, "--source", realSrc, "--unknown-flag"},
		{"sync", "--repo", repo, "--source", realSrc, "extra"},
	}
	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		if code := run(args, strings.NewReader(""), &out, &errBuf); code != 2 {
			t.Fatalf("args=%v expected exit 2, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
	}

	// Dry-run -> apply -> check -> uninstall.
	var out, errBuf bytes.Buffer
	if code := run([]string{"sync", "--repo", repo, "--source", realSrc, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync dry-run expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["mode"] != "dry-run" || m["manifest_verified"] != false || m["skills_count"] != float64(0) || m["mcp_servers_count"] != float64(0) {
		t.Fatalf("unexpected sync dry-run JSON: %s err=%v", out.String(), err)
	}
	if _, err := os.Stat(filepath.Join(repo, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatal("sync dry-run must not write AGENTS.md")
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repo, "--source", realSrc, "--apply", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync apply expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repo, "--source", realSrc, "--check"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync check expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sync", "--repo", repo, "--uninstall", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync uninstall expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(repo, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatal("sync uninstall should remove empty AGENTS.md")
	}
	if _, err := os.Stat(filepath.Join(repo, "CLAUDE.md")); !os.IsNotExist(err) {
		t.Fatal("sync uninstall should remove empty CLAUDE.md")
	}
}

func TestCLIRulesFlagsAndExitCodes(t *testing.T) {
	badCases := [][]string{
		{"rules"},
		{"rules", "bogus"},
		{"rules", "verify"},
		{"rules", "verify", "--pack="},
		{"rules", "verify", "--pack=/tmp/p", "--unknown"},
		{"rules", "verify", "--pack=/tmp/p", "extra-pos"},
		{"rules", "verify", "--pack=/tmp/a", "--pack=/tmp/b"},
		{"rules", "verify", "--pack=/tmp/p", "--base-dir="},
		{"rules", "verify", "--pack=/tmp/p", "--json", "--json"},
		{"rules", "install"},
		{"rules", "install", "--archive=/tmp/a.tar.gz"},
		{"rules", "install", "--archive=", "--root=/tmp/r"},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root="},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root=/tmp/r", "--sha256="},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root=/tmp/r", "--sha256=abc", "--sha256-file=/tmp/s"},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root=/tmp/r", "--apply", "--dry-run"},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root=/tmp/r", "--dry-run", "--dry-run"},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root=/tmp/r", "--activate", "--activate"},
		{"rules", "install", "--archive=/tmp/a.tar.gz", "--root=/tmp/r", "pos"},
		{"rules", "list"},
		{"rules", "list", "--root="},
		{"rules", "list", "--root=/tmp/r", "pos"},
		{"rules", "list", "--root=/tmp/a", "--root=/tmp/b"},
		{"rules", "switch"},
		{"rules", "switch", "--root=/tmp/r"},
		{"rules", "switch", "--root=/tmp/r", "--version="},
		{"rules", "switch", "--root=/tmp/r", "--version=v1", "--unknown"},
		{"rules", "switch", "--root=/tmp/r", "--version=v1", "--dry-run", "--dry-run"},
		{"rules", "rollback"},
		{"rules", "rollback", "--root="},
		{"rules", "rollback", "--root=/tmp/r", "--version="},
		{"rules", "rollback", "--root=/tmp/r", "pos"},
		{"rules", "rollback", "--root=/tmp/r", "--dry-run", "--dry-run"},
		// New CI/fix rules-pack flag boundaries.
		{"check", "--stage=pre-push", "--rules-pack=/tmp/r"},
		{"check", "--stage=ci", "--plan=/tmp/none.json", "--rules-pack="},
		{"check", "--stage=ci", "--plan=/tmp/none.json", "--rules-version="},
		{"check", "--stage=ci", "--plan=/tmp/none.json", "--rules-sha256="},
		// P2-8: duplicate rules flags on check --stage=ci must fail with rc=2.
		{"check", "--stage=ci", "--plan=/tmp/none.json", "--rules-pack=/tmp/a", "--rules-pack=/tmp/b"},
		{"check", "--stage=ci", "--plan=/tmp/none.json", "--rules-version=1", "--rules-version=2"},
		{"check", "--stage=ci", "--plan=/tmp/none.json", "--rules-sha256=a", "--rules-sha256=b"},
		{"fix", "--files=a.java", "--rules-pack="},
		{"fix", "--files=a.java", "--rules-version="},
		{"fix", "--files=a.java", "--rules-sha256="},
	}

	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("args=%v expected rc=2, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
	}

	// Verify --json error emits valid JSON with status=error.
	var out, errBuf bytes.Buffer
	if code := run([]string{"rules", "verify", "--pack=", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected rc=2, got %d", code)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["status"] != "error" {
		t.Fatalf("expected JSON error payload, got %q err=%v", out.String(), err)
	}

	// P1-6: XZHI_RULES_PACK env var consumed as default by check --stage=ci and fix.
	t.Setenv("XZHI_RULES_PACK", "")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fix", "--files=a.java", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "empty_rules_pack_env") {
		t.Fatalf("expected empty_rules_pack_env/2 on fix, got %d: %s", code, out.String())
	}
	t.Setenv("XZHI_RULES_PACK", filepath.Join(t.TempDir(), "missing-pack"))
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fix", "--files=a.java", "--repo=" + t.TempDir(), "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "rules_pack_not_found") {
		t.Fatalf("expected rules_pack_not_found/2 from XZHI_RULES_PACK on fix, got %d: %s", code, out.String())
	}
	planFile := filepath.Join(t.TempDir(), "plan.json")
	_ = os.WriteFile(planFile, []byte(`{"schema_version":1,"run_id":"r","stage":"ci","subject":{"kind":"commit_range","object_format":"sha1","target_sha":"1111111111111111111111111111111111111111"},"policy_digest":"p","tool_digest":"t","expectations":[{"check_id":"pmd","module":"","required":true,"level":"block","applicable":true,"applicability_reason":"","require_nonzero_executed":true,"allow_defer":false}],"approved_empty_reason":""}`), 0o600)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--stage=ci", "--repo=" + t.TempDir(), "--plan=" + planFile, "--compile-ok=true"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "rules_pack_not_found") {
		t.Fatalf("expected rules_pack_not_found/2 from XZHI_RULES_PACK on check, got %d: %s", code, out.String())
	}

	// P0-1: rules verify rejects unlisted extra file and root symlink even when listed file matches.
	packDir := t.TempDir()
	listedData := []byte("<ruleset/>")
	listedSum := sha256.Sum256(listedData)
	_ = os.MkdirAll(filepath.Join(packDir, "pmd"), 0o755)
	_ = os.WriteFile(filepath.Join(packDir, "pmd", "ruleset.xml"), listedData, 0o644)
	_ = os.WriteFile(filepath.Join(packDir, "pmd", "extra-unlisted.xml"), []byte("<ruleset/>"), 0o644)
	_ = os.WriteFile(filepath.Join(packDir, "rules-manifest.json"), []byte(`{"schema_version":1,"rules_version":"2026.12.1","min_xzhi_version":"0.2.0","files":[{"path":"pmd/ruleset.xml","sha256":"`+hex.EncodeToString(listedSum[:])+`","size_bytes":10}]}`), 0o644)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"rules", "verify", "--pack=" + packDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "unexpected_file") {
		t.Fatalf("expected rules verify unexpected_file/2, got %d: %s", code, out.String())
	}
	_ = os.Remove(filepath.Join(packDir, "pmd", "extra-unlisted.xml"))
	if runtime.GOOS != "windows" {
		if err := os.Symlink("/etc/hosts", filepath.Join(packDir, "root-symlink")); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		if code := run([]string{"rules", "verify", "--pack=" + packDir, "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "rules_symlink_forbidden") {
			t.Fatalf("expected rules verify rules_symlink_forbidden/2, got %d: %s", code, out.String())
		}
	}
}

func TestCLINewAndMigrateFlags(t *testing.T) {
	base := t.TempDir()
	badCases := [][]string{
		// new flags
		{"new"},
		{"new", "--out=", "--name=demo", "--group-id=com.example"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=", "--group-id=com.example"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--artifact-id="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--java-version="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--template="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--build-bin="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--maven-repo-local="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--build-jdk="},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--dry-run", "--apply"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--dry-run", "--verify"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--verify"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--apply", "--apply"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--dry-run", "--dry-run"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--name=other"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "--unknown"},
		{"new", "--out=" + filepath.Join(base, "a"), "--name=demo", "--group-id=com.example", "extra-pos"},
		// migrate flags
		{"migrate", "--repo="},
		{"migrate", "--config="},
		{"migrate", "--to-version="},
		{"migrate", "--to-version=abc"},
		{"migrate", "--to-version=0"},
		{"migrate", "--to-version=+1"},
		{"migrate", "--to-version=2"},
		{"migrate", "--repo=" + base, "--dry-run", "--apply"},
		{"migrate", "--repo=" + base, "--apply", "--apply"},
		{"migrate", "--repo=" + base, "--dry-run", "--dry-run"},
		{"migrate", "--repo=" + base, "--repo=" + base},
		{"migrate", "--repo=" + base, "--unknown"},
		{"migrate", "--repo=" + base, "extra-pos"},
	}
	for _, args := range badCases {
		var out, errBuf bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("args=%v expected rc=2, got %d (out=%q err=%q)", args, code, out.String(), errBuf.String())
		}
	}

	// JSON error payload on bad flags.
	var out, errBuf bytes.Buffer
	if code := run([]string{"new", "--dry-run", "--apply", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected rc=2, got %d", code)
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["status"] != "ERROR" {
		t.Fatalf("expected ERROR JSON from new, got %q err=%v", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"migrate", "--to-version=2", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected rc=2, got %d", code)
	}
	m = nil
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["status"] != "ERROR" {
		t.Fatalf("expected ERROR JSON from migrate, got %q err=%v", out.String(), err)
	}

	// Happy path CLI: new --apply --json followed by migrate --dry-run --json and --apply --json (idempotent).
	demoDir := filepath.Join(base, "cli-demo")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"new", "--template", "java-ddd-multimodule", "--out", demoDir,
		"--name", "demo-app", "--group-id", "com.example.demo", "--java-version", "21",
		"--apply", "--json",
	}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cli new failed rc=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"migrate", "--repo", demoDir, "--to-version", "1", "--dry-run", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cli migrate dry-run failed rc=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["changed"] != false || m["status"] != "PASS" {
		t.Fatalf("expected migrate dry-run PASS changed=false, got %s err=%v", out.String(), err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"migrate", "--repo", demoDir, "--to-version", "1", "--apply", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cli migrate apply failed rc=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	m = nil
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["changed"] != false || m["status"] != "PASS" {
		t.Fatalf("expected migrate apply PASS changed=false, got %s err=%v", out.String(), err)
	}
}

func TestCLIConsumesXZHIManifestEnv(t *testing.T) {
	missingManifest := filepath.Join(t.TempDir(), "missing-manifest.json")

	// Empty XZHI_MANIFEST must fail closed in both fix and check --stage=ci.
	t.Setenv("XZHI_MANIFEST", "")
	var out, errBuf bytes.Buffer
	if code := run([]string{"fix", "--files", "A.java", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "empty_manifest_env") {
		t.Fatalf("fix empty XZHI_MANIFEST expected empty_manifest_env/2, got rc=%d out=%s", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--stage=ci", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "empty_manifest_env") {
		t.Fatalf("check ci empty XZHI_MANIFEST expected empty_manifest_env/2, got rc=%d out=%s", code, out.String())
	}

	// Non-empty XZHI_MANIFEST must be picked up by fix and check --stage=ci (not ignored).
	t.Setenv("XZHI_MANIFEST", missingManifest)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"fix", "--files", "A.java", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "manifest") {
		t.Fatalf("fix with XZHI_MANIFEST expected manifest error/2, got rc=%d out=%s", code, out.String())
	}
	ciDir := t.TempDir()
	planPath := filepath.Join(ciDir, "plan.json")
	planJSON := `{"schema_version":1,"run_id":"r1","stage":"ci","subject":{"kind":"commit_range","object_format":"sha1","target_sha":"0000000000000000000000000000000000000001"},"policy_digest":"0000000000000000000000000000000000000000000000000000000000000000","tool_digest":"0000000000000000000000000000000000000000000000000000000000000000","expectations":[],"approved_empty_reason":"test"}` + "\n"
	if err := os.WriteFile(planPath, []byte(planJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--stage=ci", "--repo", ciDir, "--plan", planPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "manifest") {
		t.Fatalf("check ci with XZHI_MANIFEST expected manifest error/2, got rc=%d out=%s", code, out.String())
	}
}

func TestCLIRulesSubcommandHelpReturnsZero(t *testing.T) {
	for _, sub := range []string{"verify", "install", "list", "switch", "rollback"} {
		for _, helpArgs := range [][]string{
			{"rules", sub, "--help"},
			{"rules", sub, "--help", "--json"},
			{"rules", sub, "--json", "--help"},
		} {
			var out, errBuf bytes.Buffer
			if code := run(helpArgs, strings.NewReader(""), &out, &errBuf); code != 0 {
				t.Fatalf("%v expected 0, got %d (out=%q err=%q)", helpArgs, code, out.String(), errBuf.String())
			}
			if out.Len() != 0 || !strings.Contains(errBuf.String(), "Usage of rules "+sub) {
				t.Fatalf("%v expected empty stdout and usage on stderr, got out=%q err=%q", helpArgs, out.String(), errBuf.String())
			}
		}
		var out, errBuf bytes.Buffer
		if code := run([]string{"rules", sub, "--unknown-flag", "--json"}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "invalid_flags") {
			t.Fatalf("rules %s --unknown-flag --json expected invalid_flags/2, got %d out=%q", sub, code, out.String())
		}
	}
}

func cliInitTrust(repo string) []string {
	return []string{"--xzhi-bin", filepath.Join(repo, "xzhi"), "--config-path", filepath.Join(repo, ".xiezhi", "config.yaml"), "--gitleaks-bin", filepath.Join(repo, "gitleaks"), "--gitleaks-sha256", strings.Repeat("a", 64), "--gitleaks-config", filepath.Join(repo, "gitleaks.toml"), "--gitleaks-ignore", filepath.Join(repo, "approved.ignore")}
}

func TestCheckRejectsDuplicateTrustedSources(t *testing.T) {
	for _, flag := range []string{"manifest", "archunit-bindings", "archunit-bindings-sha256"} {
		var out, stderr bytes.Buffer
		code := run([]string{"check", "--stage=ci", "--" + flag + "=first", "--" + flag + "=second"}, strings.NewReader(""), &out, &stderr)
		if code != 2 || !strings.Contains(out.String(), "invalid_check_flags") {
			t.Fatalf("duplicate %s: exit %d, %s", flag, code, out.String())
		}
	}
}

func TestSetupFalseFlagsDefaultToPreview(t *testing.T) {
	var out, stderr bytes.Buffer
	code := run([]string{"setup", "--uninstall=false", "--apply=false", "--repo", t.TempDir(), "--json"},
		strings.NewReader(""), &out, &stderr)
	if code != 2 || !strings.Contains(out.String(), `"mode": "dry-run"`) {
		t.Fatalf("false flags: exit %d, %s", code, out.String())
	}
}
