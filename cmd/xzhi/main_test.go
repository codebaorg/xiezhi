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
	"testing"
)

func TestCLIAgentStagesAlwaysSingleJSONExit0OnBadFlags(t *testing.T) {
	cases := [][]string{
		{"check", "--client=claude", "--stage=stop", "--json=bad"},
		{"check", "--client=claude", "--stage=stop", "--allow-continue=true"},
		{"check", "--client=claude", "--stage=stop", "--stop-max-retries=1"},
		{"check", "--client=claude", "--stage=stop", "--ledger-dir=/tmp/l"},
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
	if err := os.WriteFile(filepath.Join(realSrc, "rulesync.jsonc"), []byte(`{"targets":{"claudecode":{"rules":true,"mcp":true,"skills":true,"hooks":false,"permissions":false},"codexcli":{"rules":true,"mcp":true,"skills":true,"hooks":false,"permissions":false},"antigravity-cli":{"rules":true,"mcp":true,"skills":true,"hooks":false,"permissions":false}}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(realSrc, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realSrc, "rules", "overview.md"), []byte("# Rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stubSrc := filepath.Join(t.TempDir(), "rulesync_stub.go")
	if err := os.WriteFile(stubSrc, []byte(`package main
import (
	"fmt"
	"os"
	"path/filepath"
)
func main() {
	for _, rel := range []string{"AGENTS.md", "CLAUDE.md"} {
		p := filepath.Join("stage", rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("<!-- Generated by Rulesync -->\n# Rules\n<!-- End of Rulesync -->\n"), 0o644)
	}
	fmt.Println("{\"success\":true,\"data\":{\"hasDiff\":false,\"hasFailedRemoval\":false,\"refused\":[],\"plan\":{\"operations\":[]}}}")
}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	rsStub := filepath.Join(t.TempDir(), "rulesync")
	if runtime.GOOS == "windows" {
		rsStub += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", rsStub, stubSrc).CombinedOutput(); err != nil {
		t.Fatalf("build rulesync stub: %v %s", err, out)
	}
	stubBody, err := os.ReadFile(rsStub)
	if err != nil {
		t.Fatal(err)
	}
	rsSum := sha256.Sum256(stubBody)
	rsSHA := hex.EncodeToString(rsSum[:])

	// Flag validation errors -> rc=2.
	badCases := [][]string{
		{"sync", "--repo", repo, "--rulesync-bin", rsStub, "--rulesync-sha256", rsSHA},
		{"sync", "--repo", repo, "--source", realSrc, "--rulesync-bin", rsStub},
		{"sync", "--repo", repo, "--source", realSrc, "--rulesync-sha256", rsSHA},
		{"sync", "--repo=", "--source", realSrc},
		{"sync", "--repo", repo, "--source="},
		{"sync", "--repo", repo, "--source", realSrc, "--client="},
		{"sync", "--repo", repo, "--source", realSrc, "--client=invalid"},
		{"sync", "--repo", repo, "--source", realSrc, "--targets="},
		{"sync", "--repo", repo, "--source", realSrc, "--rulesync-bin="},
		{"sync", "--repo", repo, "--source", realSrc, "--rulesync-sha256="},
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

	baseArgs := []string{"sync", "--repo", repo, "--rulesync-bin", rsStub, "--rulesync-sha256", rsSHA}

	// Dry-run -> apply -> check -> uninstall.
	var out, errBuf bytes.Buffer
	if code := run(append(append([]string{}, baseArgs...), "--source", realSrc, "--targets", "claudecode,codexcli,antigravity-cli", "--json"), strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync dry-run expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	var m map[string]any
	if err := json.Unmarshal(out.Bytes(), &m); err != nil || m["mode"] != "dry-run" || m["engine"] != "rulesync" || m["status"] != "ok" {
		t.Fatalf("unexpected sync dry-run JSON: %s err=%v", out.String(), err)
	}
	if _, err := os.Stat(filepath.Join(repo, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatal("sync dry-run must not write AGENTS.md")
	}

	out.Reset()
	errBuf.Reset()
	if code := run(append(append([]string{}, baseArgs...), "--source", realSrc, "--apply", "--json"), strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync apply expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(append(append([]string{}, baseArgs...), "--source", realSrc, "--check"), strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync check expected 0, got %d: %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run(append(append([]string{}, baseArgs...), "--uninstall", "--json"), strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("sync uninstall expected 0, got %d: %s %s", code, out.String(), errBuf.String())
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

func TestCLICIGateFlagsAndPlanSubcommand(t *testing.T) {
	// New CI flags rejected on non-ci stages.
	for _, flagArg := range []string{"--policy-config=/tmp/p.yaml", "--checks=java", "--verify-head", "--expected-target-sha=" + strings.Repeat("a", 40)} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"check", "--stage=pre-push", flagArg}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "disallowed_flag_for_stage") {
			t.Fatalf("flag %s on pre-push expected disallowed_flag_for_stage/2, got %d: %s", flagArg, code, out.String())
		}
	}
	// Empty values rejected on CI stage.
	for _, flagName := range []string{"policy-config", "checks", "expected-target-sha", "gitleaks-bin", "gitleaks-sha256", "gitleaks-config", "gitleaks-ignore"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{"check", "--stage=ci", "--plan=/tmp/none.json", "--" + flagName + "="}, strings.NewReader(""), &out, &errBuf); code != 2 || !strings.Contains(out.String(), "empty_path_flag") {
			t.Fatalf("empty --%s on ci expected empty_path_flag/2, got %d: %s", flagName, code, out.String())
		}
	}
	// `xzhi plan --help` returns 0 with usage on stderr.
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"plan", "--help"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(errBuf.String(), "Usage of plan") {
			t.Fatalf("xzhi plan --help expected 0 with usage, got %d out=%q err=%q", code, out.String(), errBuf.String())
		}
	}

	// Build minimal valid manifest + rules pack + repo for `xzhi plan`.
	toolDir := t.TempDir()
	glPath := filepath.Join(toolDir, "gitleaks")
	if runtime.GOOS == "windows" {
		glPath += ".exe"
	}
	glBytes := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(glPath, glBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	glSum := sha256.Sum256(glBytes)
	manifestBytes, _ := json.Marshal(map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"gitleaks": map[string]any{"version": "8.30.1", "path": glPath, "sha256": hex.EncodeToString(glSum[:])},
		},
	})
	manifestPath := filepath.Join(toolDir, "manifest.json")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	manifestSum := sha256.Sum256(manifestBytes)

	packDir := t.TempDir()
	glCfgBytes := []byte("[extend]\nuseDefault = true\n")
	glCfgSum := sha256.Sum256(glCfgBytes)
	if err := os.MkdirAll(filepath.Join(packDir, "gitleaks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, "gitleaks", "default.toml"), glCfgBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	rmBytes, _ := json.Marshal(map[string]any{
		"schema_version":   1,
		"rules_version":    "2026.12.3",
		"min_xzhi_version": "0.2.0",
		"files": []map[string]any{
			{"path": "gitleaks/default.toml", "sha256": hex.EncodeToString(glCfgSum[:]), "size_bytes": len(glCfgBytes)},
		},
	})
	if err := os.WriteFile(filepath.Join(packDir, "rules-manifest.json"), rmBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	rmSum := sha256.Sum256(rmBytes)

	repo := t.TempDir()
	baseSHA := strings.Repeat("1", 40)
	targetSHA := strings.Repeat("2", 40)
	planOut := filepath.Join(t.TempDir(), "plan.json")

	args := []string{
		"plan",
		"--repo", repo,
		"--base-sha", baseSHA,
		"--target-sha", targetSHA,
		"--manifest", manifestPath,
		"--rules-pack", packDir,
		"--checks", "gitleaks,java",
		"--out", planOut,
	}
	var out1, err1 bytes.Buffer
	if code := run(args, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("xzhi plan expected 0, got %d (out=%s err=%s)", code, out1.String(), err1.String())
	}
	written, err := os.ReadFile(planOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != out1.String() {
		t.Fatalf("plan --out content differs from stdout")
	}
	var planMap map[string]any
	if err := json.Unmarshal(written, &planMap); err != nil {
		t.Fatalf("plan JSON invalid: %v (%s)", err, written)
	}
	if planMap["tool_digest"] != hex.EncodeToString(manifestSum[:]) || planMap["policy_digest"] != hex.EncodeToString(rmSum[:]) {
		t.Fatalf("unexpected plan digests: %+v", planMap)
	}

	// Deterministic second run.
	var out2, err2 bytes.Buffer
	if code := run(args, strings.NewReader(""), &out2, &err2); code != 0 || out2.String() != out1.String() {
		t.Fatalf("xzhi plan must be deterministic: rc=%d diff=%v", code, out2.String() != out1.String())
	}

	// Invalid plan flags / duplicate flags / missing target-sha fail closed with exit 2.
	for _, bad := range [][]string{
		{"plan", "--repo", repo, "--manifest", manifestPath, "--rules-pack", packDir},
		{"plan", "--repo", repo, "--target-sha", targetSHA, "--target-sha", targetSHA},
		{"plan", "--repo", repo, "--target-sha", targetSHA, "--json=false"},
		{"plan", "--repo", repo, "--target-sha", targetSHA, "--checks", "unknown"},
	} {
		var bo, be bytes.Buffer
		if code := run(bad, strings.NewReader(""), &bo, &be); code != 2 {
			t.Fatalf("bad plan args %v expected exit 2, got %d: %s", bad, code, bo.String())
		}
	}
}
