package synccmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/executil"
)

type stubRunner struct {
	args []string
	fn   func(spec executil.Spec) (executil.Result, error)
}

func (s *stubRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	s.args = append([]string(nil), spec.Args...)
	return s.fn(spec)
}

func setupSyncFixture(t *testing.T, rulesyncCfg string) (repo, src, bin, sha string) {
	t.Helper()
	repo = t.TempDir()
	src = t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "rulesync.jsonc"), []byte(rulesyncCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(t.TempDir(), "rulesync")
	body := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(bin, body, 0o755); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	return repo, src, bin, hex.EncodeToString(sum[:])
}

func TestSyncDryRunApplyCheckDriftAndFalseZero(t *testing.T) {
	cfg := `{
  // JSONC comment allowed
  "targets": {
    "claudecode": { "rules": true, "mcp": true, "skills": true, "hooks": false, "permissions": false },
    "codexcli": { "rules": true, "mcp": true, "skills": true, "hooks": false, "permissions": false },
    "antigravity-cli": { "rules": true, "mcp": true, "skills": true, "hooks": false, "permissions": false },
  },
}
`
	repo, src, bin, sha := setupSyncFixture(t, cfg)

	// 1. False-green exit 0 with success=false MUST return error (exit 2).
	falseZero := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		return executil.Result{
			ExitCode: 0,
			Stdout:   []byte(`{"success":false,"error":{"code":"GENERATION_FAILED","message":"boom"}}`),
		}, nil
	}}
	r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: falseZero})
	if r.ExitCode != 2 || r.Status != "error" || !strings.Contains(r.Errors[0], "GENERATION_FAILED") {
		t.Fatalf("expected false-zero failure caught as exit 2, got %+v", r)
	}

	// 2. Check drift reported on stderr (rulesync v55.0.0 error JSON channel) returns exit 1 / status=drift.
	drift := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		return executil.Result{
			ExitCode: 1,
			Stderr:   []byte(`{"success":false,"error":{"code":"GENERATION_FAILED","message":"Files are not up to date. Run 'rulesync generate' to update.","details":{"plan":{"operations":[{"action":"write","kind":"file","feature":"rules","path":"AGENTS.md"}]}}}}`),
		}, nil
	}}
	r = Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeCheck, RulesyncBin: bin, RulesyncSHA256: sha, Runner: drift})
	if r.ExitCode != 1 || r.Status != "drift" || r.Consistent || len(r.Files) != 1 || r.Files[0].Path != "AGENTS.md" {
		t.Fatalf("expected drift exit 1 with AGENTS.md op, got %+v", r)
	}

	// 3. Dry-run forwards --dry-run --strict --json.
	dry := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		return executil.Result{
			ExitCode: 0,
			Stdout:   []byte(`{"success":true,"data":{"hasDiff":true,"hasFailedRemoval":false,"refused":[],"plan":{"operations":[{"action":"write","kind":"file","feature":"rules","path":"AGENTS.md"}]}}}`),
		}, nil
	}}
	r = Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeDryRun, RulesyncBin: bin, RulesyncSHA256: sha, Runner: dry})
	if r.ExitCode != 0 || r.Status != "ok" || !r.Changed {
		t.Fatalf("expected dry-run ok changed=true, got %+v", r)
	}
	joined := strings.Join(dry.args, " ")
	if !strings.Contains(joined, "--dry-run") || !strings.Contains(joined, "--strict") || !strings.Contains(joined, "--json") {
		t.Fatalf("missing expected flags in %q", joined)
	}
}

func TestSyncRejectsHooksPermissionsAndHooksMutation(t *testing.T) {
	badCfg := `{"targets":{"claudecode":{"rules":true,"hooks":true}}}`
	repo, src, bin, sha := setupSyncFixture(t, badCfg)
	r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha})
	if r.ExitCode != 2 || len(r.Errors) == 0 || r.Errors[0] != "rulesync_hooks_forbidden" {
		t.Fatalf("expected rulesync_hooks_forbidden, got %+v", r)
	}

	// Hooks file mutated during execution MUST fail closed.
	goodCfg := `{"targets":{"claudecode":{"rules":true,"hooks":false,"permissions":false}}}`
	repo2, src2, bin2, sha2 := setupSyncFixture(t, goodCfg)
	settingsPath := filepath.Join(repo2, ClaudeSettingsRel)
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mutator := &stubRunner{fn: func(_ executil.Spec) (executil.Result, error) {
		_ = os.WriteFile(settingsPath, []byte(`{"hooks":{"tampered":true}}`), 0o644)
		return executil.Result{ExitCode: 0, Stdout: []byte(`{"success":true,"data":{"hasDiff":false,"hasFailedRemoval":false,"refused":[]}}`)}, nil
	}}
	r = Run(context.Background(), Options{Repo: repo2, Source: src2, Mode: ModeApply, RulesyncBin: bin2, RulesyncSHA256: sha2, Runner: mutator})
	if r.ExitCode != 2 || r.Errors[0] != "hooks_file_modified_by_rulesync" {
		t.Fatalf("expected hooks_file_modified_by_rulesync, got %+v", r)
	}
}

func TestSyncPreservesUnfencedManualAgentsMDAndBacksUpMCP(t *testing.T) {
	cfg := `{"targets":{"claudecode":{"rules":true,"mcp":true,"hooks":false,"permissions":false}}}`
	repo, src, bin, sha := setupSyncFixture(t, cfg)
	origAgents := "# Existing Team Notes\nKeep me.\n"
	if err := os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte(origAgents), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ClaudeMCPRel), []byte(`{"mcpServers":{"manual":{}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	writer := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		_ = os.WriteFile(filepath.Join(repo, AgentsMDRel), []byte("<!-- Generated by Rulesync -->\nshared\n<!-- End of Rulesync -->\n"), 0o644)
		return executil.Result{ExitCode: 0, Stdout: []byte(`{"success":true,"data":{"hasDiff":true,"hasFailedRemoval":false,"refused":[],"plan":{"operations":[{"action":"write","kind":"file","feature":"rules","path":"AGENTS.md"}]}}}`)}, nil
	}}
	r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeApply, RulesyncBin: bin, RulesyncSHA256: sha, Runner: writer})
	if r.ExitCode != 0 || r.Status != "ok" {
		t.Fatalf("expected ok, got %+v", r)
	}
	got, _ := os.ReadFile(filepath.Join(repo, AgentsMDRel))
	s := string(got)
	if !strings.Contains(s, "# Existing Team Notes") || !strings.Contains(s, "<!-- Generated by Rulesync -->") {
		t.Fatalf("expected manual notes preserved above fence, got %q", s)
	}
	if len(r.Backups) != 2 {
		t.Fatalf("expected 2 backups (AGENTS.md and .mcp.json), got %v", r.Backups)
	}
}

func TestSyncUninstallUsesControlledRetireConfig(t *testing.T) {
	cfg := `{"targets":{"claudecode":{"rules":true}}}`
	repo, src, bin, sha := setupSyncFixture(t, cfg)
	cap := &stubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		var cfgArg string
		for i := 0; i+1 < len(spec.Args); i++ {
			if spec.Args[i] == "--config" {
				cfgArg = spec.Args[i+1]
			}
		}
		if filepath.IsAbs(cfgArg) {
			t.Fatalf("expected relative --config basename (avoid rulesync path traversal check), got %q", cfgArg)
		}
		b, err := os.ReadFile(filepath.Join(spec.Dir, cfgArg))
		if err != nil {
			t.Fatalf("missing retire config %q: %v", cfgArg, err)
		}
		text := string(b)
		if !strings.Contains(text, `"targets":[]`) || !strings.Contains(text, `"preserveUnownedSkills":true`) {
			t.Fatalf("unsafe retire config: %s", text)
		}
		return executil.Result{ExitCode: 0, Stdout: []byte(`{"success":true,"data":{"hasDiff":false,"hasFailedRemoval":false,"refused":[]}}`)}, nil
	}}
	r := Run(context.Background(), Options{Repo: repo, Source: src, Mode: ModeUninstall, RulesyncBin: bin, RulesyncSHA256: sha, Runner: cap})
	if r.ExitCode != 0 || r.Status != "ok" {
		t.Fatalf("expected uninstall ok, got %+v", r)
	}
	joined := strings.Join(cap.args, " ")
	if !strings.Contains(joined, "--retire-targets") || !strings.Contains(joined, "--features rules,mcp,skills") {
		t.Fatalf("missing retire args in %q", joined)
	}
}

func TestSyncRejectsTamperedRulesyncDigest(t *testing.T) {
	cfg := `{"targets":{"claudecode":{"rules":true}}}`
	repo, src, bin, _ := setupSyncFixture(t, cfg)
	r := Run(context.Background(), Options{
		Repo: repo, Source: src, Mode: ModeDryRun,
		RulesyncBin: bin, RulesyncSHA256: strings.Repeat("0", 64),
	})
	if r.ExitCode != 2 || r.Errors[0] != "rulesync_verify_failed" {
		t.Fatalf("expected rulesync_verify_failed, got %+v", r)
	}
}
