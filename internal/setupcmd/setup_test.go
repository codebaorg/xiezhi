package setupcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func fixture(t *testing.T) Options {
	t.Helper()
	repo := t.TempDir()
	cmd := exec.Command("git", "init", "-q", repo)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	real, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	repo = real
	base := t.TempDir()
	manifest := filepath.Join(base, "manifest.json")
	tools := map[string]any{}
	for _, name := range []string{"xzhi", "gitleaks", "lefthook"} {
		p := filepath.Join(base, name)
		if runtime.GOOS == "windows" {
			p += ".exe"
		}
		if err := os.WriteFile(p, []byte("fixture-"+name), 0o755); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte("fixture-" + name))
		tools[name] = map[string]string{"version": "0.4.0", "path": p, "sha256": hex.EncodeToString(h[:])}
	}
	launcher := filepath.Join(base, "xzhi-launcher")
	if runtime.GOOS == "windows" {
		launcher += ".exe"
	}
	if err := os.WriteFile(launcher, []byte("launcher"), 0o755); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(map[string]any{"schema_version": 1, "tools": tools})
	if err := os.WriteFile(manifest, data, 0o644); err != nil {
		t.Fatal(err)
	}
	rules := t.TempDir()
	files := []any{}
	for rel, content := range map[string]string{"gitleaks/default.toml": "[extend]\nuseDefault = true\n", "gitleaks/approved.ignore": "", "sync/AGENTS.block.md": "# Shared rules\n"} {
		p := filepath.Join(rules, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256([]byte(content))
		files = append(files, map[string]any{"path": rel, "sha256": hex.EncodeToString(h[:]), "size_bytes": len(content)})
	}
	data, _ = json.Marshal(map[string]any{"schema_version": 1, "rules_version": "2026.12.2", "min_xzhi_version": "0.4.0", "files": files})
	if err := os.WriteFile(filepath.Join(rules, "rules-manifest.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return Options{Repo: repo, Manifest: manifest, RulesPack: rules, Launcher: launcher, Version: "0.4.0", Client: "claude", Mode: "apply"}
}

func TestSetupLifecyclePreservesManualContent(t *testing.T) {
	o := fixture(t)
	if err := os.WriteFile(filepath.Join(o.Repo, "AGENTS.md"), []byte("# Manual\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	o.Mode = "dry-run"
	r := Run(context.Background(), o)
	if r.ExitCode != 1 {
		t.Fatalf("preview: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(o.Repo, "lefthook.yml")); !os.IsNotExist(err) {
		t.Fatal("dry run wrote files")
	}
	o.Mode = "apply"
	r = Run(context.Background(), o)
	if r.ExitCode != 1 || r.Readiness["git_hooks"] != "READY" {
		t.Fatalf("apply: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(o.Repo, ".codex/hooks.json")); !os.IsNotExist(err) {
		t.Fatal("unselected client modified")
	}
	first, err := os.ReadFile(filepath.Join(o.Repo, ".git/hooks/pre-commit"))
	if err != nil {
		t.Fatal(err)
	}
	r = Run(context.Background(), o)
	if r.ExitCode != 1 || r.Changed {
		t.Fatalf("not idempotent: %+v", r)
	}
	o.Mode = "uninstall"
	r = Run(context.Background(), o)
	if r.ExitCode != 0 {
		t.Fatalf("uninstall: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(o.Repo, ".git/hooks/pre-commit")); !os.IsNotExist(err) {
		t.Fatal("owned hook not removed")
	}
	manual, _ := os.ReadFile(filepath.Join(o.Repo, "AGENTS.md"))
	if string(manual) != "# Manual\n" {
		t.Fatalf("manual content lost: %s", manual)
	}
	_ = first
}

func TestSetupRejectsUnknownHookBeforeWriting(t *testing.T) {
	o := fixture(t)
	p := filepath.Join(o.Repo, ".git/hooks/pre-commit")
	if err := os.WriteFile(p, []byte("#!/bin/sh\necho manual\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Run(context.Background(), o)
	if r.ExitCode != 2 {
		t.Fatalf("unknown hook accepted: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(o.Repo, "lefthook.yml")); !os.IsNotExist(err) {
		t.Fatal("conflict partially applied init")
	}
}

func TestSetupUninstallRejectsEditedHook(t *testing.T) {
	o := fixture(t)
	r := Run(context.Background(), o)
	if r.ExitCode != 1 {
		t.Fatal(r)
	}
	p := filepath.Join(o.Repo, ".git/hooks/pre-push")
	if err := os.WriteFile(p, []byte("manual changes"), 0o755); err != nil {
		t.Fatal(err)
	}
	o.Mode = "uninstall"
	r = Run(context.Background(), o)
	if r.ExitCode != 2 {
		t.Fatalf("edited hook removed: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(o.Repo, ".claude/settings.json")); err != nil {
		t.Fatal("partial uninstall")
	}
}
