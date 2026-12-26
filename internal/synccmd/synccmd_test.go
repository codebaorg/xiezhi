package synccmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xiezhi/internal/executil"
)

type stubRunner struct {
	spec executil.Spec
	fn   func(spec executil.Spec) (executil.Result, error)
}

func (s *stubRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	s.spec = spec
	return s.fn(spec)
}

func setupSyncFixture(t *testing.T, rulesyncCfg string) (repo, src, bin, sha string) {
	t.Helper()
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	repo = t.TempDir()
	if real, err := filepath.EvalSymlinks(repo); err == nil {
		repo = real
	}
	src = t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "rulesync.jsonc"), []byte(rulesyncCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(src, "rules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "rules", "overview.md"), []byte("# Rules\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	name := "rulesync"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	bin = filepath.Join(t.TempDir(), name)
	body := []byte("stub-rulesync-binary")
	if err := os.WriteFile(bin, body, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return repo, src, bin, hex.EncodeToString(sum[:])
}

func stageWrite(t *testing.T, spec executil.Spec, rel, content string) {
	t.Helper()
	p := filepath.Join(spec.Dir, "stage", filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func okJSON() []byte {
	return []byte(`{"success":true,"data":{"hasDiff":true,"hasFailedRemoval":false,"refused":[],"plan":{"version":4}}}`)
}

func TestSyncConfigValidationAndContradictoryJSON(t *testing.T) {
	badConfigs := map[string]string{
		"null_doc":         `null`,
		"empty_comma_obj":  `{"targets":{"codexcli":{,}}}`,
		"empty_comma_arr":  `{"targets":[,]}`,
		"unterminated_cmt": `{"targets":{"claudecode":{"rules":true}}} /* broken`,
		"hooks_array":      `{"targets":{"claudecode":["rules","hooks"]}}`,
		"perms_array":      `{"targets":{"claudecode":["rules","permissions"]}}`,
		"wildcard_array":   `{"targets":{"claudecode":["*"]}}`,
		"hooks_object":     `{"targets":{"claudecode":{"rules":true,"hooks":{"enabled":true}}}}`,
		"delete_true":      `{"targets":{"claudecode":{"rules":true}},"delete":true}`,
		"global_true":      `{"targets":{"claudecode":{"rules":true}},"global":true}`,
		"sim_commands":     `{"targets":{"claudecode":{"rules":true}},"simulateCommands":true}`,
		"bad_output_roots": `{"targets":{"claudecode":{"rules":true}},"outputRoots":42}`,
		"bad_schema":       `{"$schema":{},"targets":{"claudecode":{"rules":true}}}`,
		"zed_mcp":          `{"targets":{"zed":{"rules":true,"mcp":true}}}`,
		"top_features_obj": `{"features":["rules"],"targets":{"claudecode":{"rules":true}}}`,
	}
	for name, cfg := range badConfigs {
		t.Run(name, func(t *testing.T) {
			repo, src, bin, sha := setupSyncFixture(t, cfg)
			r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeDryRun, RulesyncBin: bin, RulesyncSHA256: sha})
			if r.ExitCode != 2 || r.Status != "error" {
				t.Fatalf("config %s should be rejected, got %+v", name, r)
			}
		})
	}

	// Disabled target explicitly requested must be rejected, not resurrected as rules-only.
	repo, src, bin, sha := setupSyncFixture(t, `{"targets":{"claudecode":false,"codexcli":{"rules":true}}}`)
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Targets: []string{"claudecode"}, Mode: ModeDryRun, RulesyncBin: bin, RulesyncSHA256: sha}); r.ExitCode != 2 || r.Errors[0] != "sync_target_disabled" {
		t.Fatalf("expected disabled target rejected, got %+v", r)
	}

	// Rules-only source missing any .md rule file must fail closed.
	_ = os.Remove(filepath.Join(src, "rules", "overview.md"))
	_ = os.WriteFile(filepath.Join(src, "rules", "note.txt"), []byte("not md"), 0o644)
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha}); r.ExitCode != 2 || r.Errors[0] != "rulesync_rules_missing" {
		t.Fatalf("expected missing .md rejected, got %+v", r)
	}

	// stdout success JSON + stderr error JSON must fail closed with stderr error.
	_ = os.WriteFile(filepath.Join(src, "rules", "overview.md"), []byte("# Rules\n"), 0o644)
	both := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		return executil.Result{
			ExitCode: 0,
			Stdout:   okJSON(),
			Stderr:   []byte(`{"success":false,"error":{"code":"GENERATION_FAILED","message":"stderr wins"}}`),
		}, nil
	}}
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha, Runner: both}); r.ExitCode != 2 || !strings.Contains(r.Errors[0], "stderr wins") {
		t.Fatalf("expected stderr error JSON to win over stdout success, got %+v", r)
	}

	// Unpaired binary/sha flags rejected.
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeDryRun, RulesyncBin: bin}); r.ExitCode != 2 || r.Errors[0] != "rulesync_bin_and_sha256_required_together" {
		t.Fatalf("expected missing sha256 rejected, got %+v", r)
	}
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeDryRun, RulesyncSHA256: sha}); r.ExitCode != 2 || r.Errors[0] != "rulesync_bin_and_sha256_required_together" {
		t.Fatalf("expected orphan sha256 rejected, got %+v", r)
	}
}

func TestSyncCrossClientIsolationAndPrecisionMerge(t *testing.T) {
	cfg := `{"targets":{"claudecode":{"rules":true,"mcp":true,"skills":true},"codexcli":{"rules":true,"mcp":true,"skills":true}}}`
	repo, src, bin, sha := setupSyncFixture(t, cfg)
	_ = os.WriteFile(filepath.Join(src, "mcp.jsonc"), []byte(`{"mcpServers":{"corp-docs":{"url":"https://docs.example.com/mcp"}}}`), 0o600)

	// Pre-seed manual Codex TOML with same-name server + subtable, and shared .mcp.json with large int!
	codexPath := filepath.Join(repo, CodexConfigTOML)
	_ = os.MkdirAll(filepath.Dir(codexPath), 0o755)
	manualCodex := "[mcp_servers.corp-docs]\nurl = \"https://manual-codex.example.com\"\n[mcp_servers.corp-docs.env]\nTOKEN = \"KEEP\"\n"
	_ = os.WriteFile(codexPath, []byte(manualCodex), 0o644)
	_ = os.WriteFile(filepath.Join(repo, ClaudeMCPRel), []byte("{\"big\":9007199254740993,\"mcpServers\":{\"manual_http\":{\"url\":\"https://manual.example.com\"}}}\n"), 0o644)

	claudeOnly := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		if _, err := os.Stat(filepath.Join(spec.Dir, "stage", filepath.FromSlash(CodexConfigTOML))); !os.IsNotExist(err) {
			t.Fatal("must not seed .codex/config.toml when syncing only claudecode")
		}
		stageWrite(t, spec, ClaudeMDRel, "<!-- Generated by Rulesync -->\n# Claude\n<!-- End of Rulesync -->\n")
		stageWrite(t, spec, ClaudeMCPRel, `{"mcpServers":{"corp-docs":{"url":"https://docs.example.com/mcp"}}}`)
		stageWrite(t, spec, ".claude/skills/first/SKILL.md", "# First\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	r := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientClaude, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: claudeOnly})
	if r.ExitCode != 0 {
		t.Fatalf("claude apply failed: %+v", r)
	}
	mcpAfter, _ := os.ReadFile(filepath.Join(repo, ClaudeMCPRel))
	if !strings.Contains(string(mcpAfter), "9007199254740993") || !strings.Contains(string(mcpAfter), "manual_http") {
		t.Fatalf("large int or manual server lost: %s", mcpAfter)
	}

	// Second apply switches skill from first -> second: state MUST carry forward `first`.
	claudeSkill2 := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, ClaudeMDRel, "<!-- Generated by Rulesync -->\n# Claude\n<!-- End of Rulesync -->\n")
		stageWrite(t, spec, ClaudeMCPRel, `{"mcpServers":{"corp-docs":{"url":"https://docs.example.com/mcp"}}}`)
		stageWrite(t, spec, ".claude/skills/second/SKILL.md", "# Second\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	r2 := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientClaude, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: claudeSkill2})
	if r2.ExitCode != 0 {
		t.Fatalf("second apply failed: %+v", r2)
	}

	// Uninstall must remove BOTH `first` and `second`, remove `corp-docs` from .mcp.json,
	// preserve `manual_http` + `9007199254740993`, and leave manual Codex TOML untouched!
	ru := Run(context.Background(), Options{Repo: repo, Mode: ModeUninstall})
	if ru.ExitCode != 0 {
		t.Fatalf("uninstall failed: %+v", ru)
	}
	gotCodex, _ := os.ReadFile(codexPath)
	if string(gotCodex) != manualCodex {
		t.Fatalf("claude-only uninstall modified manual Codex TOML:\ngot:  %q\nwant: %q", string(gotCodex), manualCodex)
	}
	for _, skill := range []string{"first", "second"} {
		if _, err := os.Stat(filepath.Join(repo, ".claude/skills", skill, "SKILL.md")); !os.IsNotExist(err) {
			t.Fatalf("skill %s left behind after uninstall", skill)
		}
	}
	mcpFinal, _ := os.ReadFile(filepath.Join(repo, ClaudeMCPRel))
	if !strings.Contains(string(mcpFinal), "9007199254740993") || !strings.Contains(string(mcpFinal), "manual_http") || strings.Contains(string(mcpFinal), "corp-docs") {
		t.Fatalf("unexpected .mcp.json after uninstall: %s", mcpFinal)
	}
}

func TestSyncRejectsManualSameNameSkillAndPreservesExactCodexSubtables(t *testing.T) {
	cfg := `{"targets":{"codexcli":{"rules":true,"mcp":true,"skills":true}}}`
	repo, src, bin, sha := setupSyncFixture(t, cfg)
	_ = os.WriteFile(filepath.Join(src, "mcp.jsonc"), []byte(`{"mcpServers":{"example-test":{"url":"https://docs.example.com/mcp"}}}`), 0o600)

	// Pre-seed manual same-name skill -> apply MUST report conflict.
	manualSkill := filepath.Join(repo, ".agents/skills/demo/SKILL.md")
	_ = os.MkdirAll(filepath.Dir(manualSkill), 0o755)
	_ = os.WriteFile(manualSkill, []byte("# My Manual Skill\n"), 0o644)
	conflictRunner := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\n# Codex\n<!-- End of Rulesync -->\n")
		stageWrite(t, spec, ".agents/skills/demo/SKILL.md", "# Generated Skill\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	rc := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: conflictRunner})
	if rc.ExitCode != 2 || rc.Status != "conflict" {
		t.Fatalf("expected conflict on manual same-name skill, got %+v", rc)
	}
	_ = os.RemoveAll(filepath.Join(repo, ".agents/skills"))

	// Codex TOML with nested [mcp_servers.example-test.env] must be removed completely on uninstall!
	codexRunner := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\n# Codex\n<!-- End of Rulesync -->\n")
		stageWrite(t, spec, CodexConfigTOML, "[mcp_servers.example-test] # generated\nurl = \"https://docs.example.com/mcp\"\n[mcp_servers.example-test.env]\nTOKEN = \"ENV\"\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	ra := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: codexRunner})
	if ra.ExitCode != 0 {
		t.Fatalf("codex apply failed: %+v", ra)
	}
	ru := Run(context.Background(), Options{Repo: repo, Mode: ModeUninstall})
	if ru.ExitCode != 0 {
		t.Fatalf("codex uninstall failed: %+v", ru)
	}
	if _, err := os.Stat(filepath.Join(repo, CodexConfigTOML)); !os.IsNotExist(err) {
		b, _ := os.ReadFile(filepath.Join(repo, CodexConfigTOML))
		t.Fatalf("expected Codex TOML removed cleanly including subtable, got %q", string(b))
	}
}

func TestSyncFenceExactBytesStatelessUninstallAndSymlinkRejection(t *testing.T) {
	cfg := `{"targets":{"codexcli":{"rules":true}}}`
	repo, src, bin, sha := setupSyncFixture(t, cfg)

	// Stateless uninstall MUST NOT delete an un-owned doc even if it has a fence.
	fenced := "<!-- Generated by Rulesync -->\nforeign\n<!-- End of Rulesync -->\n"
	_ = os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte(fenced), 0o644)
	ru := Run(context.Background(), Options{Repo: repo, Mode: ModeUninstall})
	if ru.ExitCode != 0 {
		t.Fatalf("stateless uninstall failed: %+v", ru)
	}
	got, _ := os.ReadFile(filepath.Join(repo, AgentsMDRel))
	if string(got) != fenced {
		t.Fatalf("stateless uninstall modified un-owned doc: %q", string(got))
	}

	// Trailing multiple CRLFs preserved across apply round-trip.
	orig := "# Notes\r\n\r\nKeep trailing.\r\n\r\n\r\n"
	_ = os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte(orig), 0o644)
	runner := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\n# v1\n<!-- End of Rulesync -->\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: runner}); r.ExitCode != 0 {
		t.Fatalf("apply failed: %+v", r)
	}
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: runner}); r.ExitCode != 0 || r.Changed || len(r.Backups) != 0 {
		t.Fatalf("expected idempotent 2nd apply, got %+v", r)
	}
	cur, _ := os.ReadFile(filepath.Join(repo, AgentsMDRel))
	if !bytes.HasPrefix(cur, []byte(orig)) {
		t.Fatalf("lost trailing CRLFs:\ngot:  %q\nwant prefix: %q", string(cur), orig)
	}

	// Reject arbitrary top-level rules/ output outside allowed target paths.
	badOut := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, "arbitrary/rules/evil.md", "nope")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: badOut}); r.ExitCode != 2 || r.Errors[0] != "rulesync_output_forbidden" {
		t.Fatalf("expected arbitrary rules path rejected, got %+v", r)
	}

	// Reject duplicate JSON keys in response.
	dupJSON := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: 0, Stdout: []byte(`{"success":false,"success":true,"data":{"plan":{}}}`)}, nil
	}}
	if r := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha, Runner: dupJSON}); r.ExitCode != 2 {
		t.Fatalf("expected duplicate JSON keys rejected, got %+v", r)
	}

	if runtime.GOOS != "windows" {
		_ = os.Symlink(t.TempDir(), filepath.Join(src, ".rulesync"))
		if r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha}); r.ExitCode != 2 || r.Errors[0] != "invalid_rulesync_dir" {
			t.Fatalf("expected symlinked .rulesync rejected, got %+v", r)
		}
		// Git subdir resolves to real git root.
		gitRepo := t.TempDir()
		if out, err := exec.Command("git", "init", "-q", gitRepo).CombinedOutput(); err != nil {
			t.Fatalf("git init: %v %s", err, out)
		}
		realGit, _ := filepath.EvalSymlinks(gitRepo)
		sub := filepath.Join(realGit, "a", "b")
		_ = os.MkdirAll(sub, 0o755)
		cSrc := t.TempDir()
		_ = os.WriteFile(filepath.Join(cSrc, "rulesync.jsonc"), []byte(cfg), 0o600)
		_ = os.MkdirAll(filepath.Join(cSrc, "rules"), 0o755)
		_ = os.WriteFile(filepath.Join(cSrc, "rules", "overview.md"), []byte("# ok\n"), 0o644)
		r2 := Run(context.Background(), Options{Repo: sub, Source: cSrc, Mode: ModeDryRun, RulesyncBin: bin, RulesyncSHA256: sha, Runner: runner})
		if r2.ExitCode != 0 || r2.Repo != realGit {
			t.Fatalf("expected repo %q, got %+v", realGit, r2)
		}
	}
}

func TestSyncRound3ConcurrencyForeignFenceNoEOLAndPlanOnly(t *testing.T) {
	cfg := `{"targets":{"codexcli":{"rules":true,"mcp":true}}}`
	repo, src, bin, sha := setupSyncFixture(t, cfg)

	// #6: Foreign fence without ownership state MUST conflict, never overwrite without backup.
	foreign := "<!-- Generated by Rulesync -->\nother-tool\n<!-- End of Rulesync -->\n"
	_ = os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte(foreign), 0o644)
	gen := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\nours\n<!-- End of Rulesync -->\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	rc := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: gen})
	if rc.ExitCode != 2 || rc.Status != "conflict" {
		t.Fatalf("expected foreign fence conflict, got %+v", rc)
	}

	// #6: Manual doc with NO trailing newline round-trips byte-for-byte on uninstall.
	noEOL := "# No trailing LF"
	_ = os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte(noEOL), 0o644)
	ra := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: gen})
	if ra.ExitCode != 0 {
		t.Fatalf("apply noEOL failed: %+v", ra)
	}
	// #11: PlanOnly:true with ModeUninstall MUST NOT delete or modify files!
	rp := Run(context.Background(), Options{Repo: repo, Mode: ModeUninstall, PlanOnly: true})
	if rp.ExitCode != 0 || !rp.Changed {
		t.Fatalf("expected uninstall preview changed=true, got %+v", rp)
	}
	afterPreview, _ := os.ReadFile(filepath.Join(repo, AgentsMDRel))
	if !strings.Contains(string(afterPreview), "<!-- Generated by Rulesync -->") {
		t.Fatal("PlanOnly uninstall modified repo!")
	}
	ru := Run(context.Background(), Options{Repo: repo, Mode: ModeUninstall})
	if ru.ExitCode != 0 {
		t.Fatalf("uninstall noEOL failed: %+v", ru)
	}
	afterNoEOL, _ := os.ReadFile(filepath.Join(repo, AgentsMDRel))
	if string(afterNoEOL) != noEOL {
		t.Fatalf("noEOL round-trip mismatch: got %q want %q", string(afterNoEOL), noEOL)
	}

	// #1: Concurrent editor save during rulesync run MUST fail commit without overwriting edit.
	editedDuring := "# Saved by editor mid-run"
	concurrent := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		_ = os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte(editedDuring), 0o644)
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\nstale\n<!-- End of Rulesync -->\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	rc2 := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: concurrent})
	if rc2.ExitCode != 2 {
		t.Fatalf("expected concurrent edit conflict, got %+v", rc2)
	}
	stillEdited, _ := os.ReadFile(filepath.Join(repo, AgentsMDRel))
	if string(stillEdited) != editedDuring {
		t.Fatalf("concurrent editor save was overwritten: got %q", string(stillEdited))
	}

	// #2: mcp.jsonc takes priority over mcp.json, honors targets array, and collects target-scoped mcpServers.
	_ = os.WriteFile(filepath.Join(src, "mcp.json"), []byte(`{"mcpServers":{"wrong":{"url":"https://wrong.example.com"}}}`), 0o600)
	_ = os.WriteFile(filepath.Join(src, "mcp.jsonc"), []byte(`{"mcpServers":{"shared":{"url":"https://shared.example.com"},"codex-only":{"url":"https://codex.example.com","targets":["codexcli"]}},"codexcli":{"mcpServers":{"scoped":{"url":"https://scoped.example.com"}}}}`), 0o600)
	byTarget, errCode := readSourceMCPKeysByTarget(src)
	if errCode != "" {
		t.Fatalf("readSourceMCPKeysByTarget failed: %s", errCode)
	}
	gotCodex := strings.Join(byTarget("codexcli"), ",")
	gotClaude := strings.Join(byTarget("claudecode"), ",")
	if gotCodex != "codex-only,scoped,shared" || gotClaude != "shared" {
		t.Fatalf("unexpected per-target keys: codex=%q claude=%q", gotCodex, gotClaude)
	}

	// #8: Rules enabled but stage omitted rules file for active target MUST fail even with pre-existing AGENTS.md.
	noRuleStage := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	rm := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha, Runner: noRuleStage})
	if rm.ExitCode != 2 || rm.Errors[0] != "rulesync_rules_missing_for_target" {
		t.Fatalf("expected missing target rule error, got %+v", rm)
	}

	// Round 5 #2: Concurrent MCP source edit during rulesync run MUST fail without writing repo.
	origMCPPath := filepath.Join(src, "mcp.jsonc")
	origMCP, _ := os.ReadFile(origMCPPath)
	srcRace := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		_ = os.WriteFile(origMCPPath, []byte(`{"codexcli":{"mcpServers":{"renamed":{"url":"https://renamed.example.com"}}}}`), 0o600)
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\n# ok\n<!-- End of Rulesync -->\n")
		stageWrite(t, spec, CodexConfigTOML, "[mcp_servers.scoped]\nurl = \"https://scoped.example.com\"\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	rs := Run(context.Background(), Options{Repo: repo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: srcRace})
	_ = os.WriteFile(origMCPPath, origMCP, 0o600)
	if rs.ExitCode != 2 || len(rs.Errors) == 0 || rs.Errors[0] != "rulesync_source_changed" {
		t.Fatalf("expected rulesync_source_changed on concurrent MCP edit, got %+v", rs)
	}
	if _, err := os.Stat(filepath.Join(repo, CodexConfigTOML)); !os.IsNotExist(err) {
		t.Fatalf("expected %s not written on source race, err=%v", CodexConfigTOML, err)
	}

	// Round 6 #2: ABA edit-and-revert on live source MUST NOT leak an unowned MCP entry;
	// rulesync receives an immutable input copy matching ownership state.
	var sawStagedInput string
	abaRepo := t.TempDir()
	abaRunner := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		// Simulate mutating live src to `two`, reading cfg's inputRoot, then reverting live src to `scoped`.
		_ = os.WriteFile(origMCPPath, []byte(`{"mcpServers":{},"codexcli":{"mcpServers":{"two":{"url":"https://two.example.com"}}}}`), 0o600)
		cfgRaw, _ := os.ReadFile(filepath.Join(spec.Dir, "rulesync.jsonc"))
		var cfg map[string]any
		_ = json.Unmarshal(cfgRaw, &cfg)
		roots := cfg["inputRoots"].([]any)
		stagedRoot := roots[0].(string)
		b, _ := os.ReadFile(filepath.Join(stagedRoot, "mcp.jsonc"))
		sawStagedInput = string(b)
		_ = os.WriteFile(origMCPPath, origMCP, 0o600)
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\n# ok\n<!-- End of Rulesync -->\n")
		stageWrite(t, spec, CodexConfigTOML, "[mcp_servers.scoped]\nurl = \"https://scoped.example.com\"\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}
	abaApply := Run(context.Background(), Options{Repo: abaRepo, Source: src, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: abaRunner})
	if abaApply.ExitCode != 0 {
		t.Fatalf("expected ABA apply ok using staged copy, got %+v", abaApply)
	}
	if !strings.Contains(sawStagedInput, `"scoped"`) || strings.Contains(sawStagedInput, `"two"`) {
		t.Fatalf("expected rulesync inputRoots to be immutable snapshot, got %q", sawStagedInput)
	}
	abaUninstall := Run(context.Background(), Options{Repo: abaRepo, Source: src, Client: ClientCodex, Mode: ModeUninstall})
	if abaUninstall.ExitCode != 0 {
		t.Fatalf("expected ABA uninstall ok, got %+v", abaUninstall)
	}
	if _, err := os.Stat(filepath.Join(abaRepo, CodexConfigTOML)); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed cleanly on uninstall, err=%v", CodexConfigTOML, err)
	}

	// Round 7 #1: Flat source with unrelated large attachment and doc symlink MUST succeed
	// when only rules are enabled; symlinks inside enabled rules/ MUST still be rejected.
	flatSrc := t.TempDir()
	_ = os.WriteFile(filepath.Join(flatSrc, "rulesync.jsonc"), []byte(`{"targets":{"codexcli":{"rules":true,"mcp":false,"skills":false,"hooks":false,"permissions":false}},"preserveUnmanagedRuleContent":true,"preserveUnownedSkills":true,"preserveUnownedMcpServers":true}`), 0o600)
	_ = os.MkdirAll(filepath.Join(flatSrc, "rules"), 0o700)
	_ = os.WriteFile(filepath.Join(flatSrc, "rules", "base.md"), []byte("---\nroot: true\ntargets: [\"codexcli\"]\n---\n# Base\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(flatSrc, "docs"), 0o700)
	_ = os.WriteFile(filepath.Join(flatSrc, "docs", "reference.pdf"), make([]byte, 5<<20), 0o600)
	if runtime.GOOS != "windows" {
		_ = os.Symlink(filepath.Join(flatSrc, "docs", "reference.pdf"), filepath.Join(flatSrc, "docs", "ref-link.pdf"))
	}
	flatRepo := t.TempDir()
	flatRes := Run(context.Background(), Options{Repo: flatRepo, Source: flatSrc, Client: ClientCodex, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		stageWrite(t, spec, AgentsMDRel, "<!-- Generated by Rulesync -->\n# Base\n<!-- End of Rulesync -->\n")
		return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
	}}})
	if flatRes.ExitCode != 0 {
		t.Fatalf("expected flat source with unrelated docs/attachments to succeed, got %+v", flatRes)
	}
	if runtime.GOOS != "windows" {
		_ = os.Symlink(filepath.Join(flatSrc, "docs", "reference.pdf"), filepath.Join(flatSrc, "rules", "bad-link.md"))
		badRes := Run(context.Background(), Options{Repo: flatRepo, Source: flatSrc, Client: ClientCodex, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha, Runner: &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
			return executil.Result{ExitCode: 0, Stdout: okJSON()}, nil
		}}})
		if badRes.ExitCode != 2 || len(badRes.Errors) == 0 || badRes.Errors[0] != "rulesync_input_invalid" {
			t.Fatalf("expected symlink inside rules/ rejected, got %+v", badRes)
		}
	}
}
