package setupcmd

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
	"testing"

	"xiezhi/internal/architecture"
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
	for _, name := range []string{"xzhi", "gitleaks", "lefthook", "rulesync"} {
		p := filepath.Join(base, name)
		body := []byte("fixture-" + name)
		if name == "rulesync" {
			body = []byte("#!/bin/sh\nprintf '{\"success\":true,\"data\":{\"hasDiff\":false,\"hasFailedRemoval\":false,\"refused\":[],\"plan\":{\"operations\":[]}}}\\n'\n")
		}
		if runtime.GOOS == "windows" {
			p += ".exe"
		}
		if err := os.WriteFile(p, body, 0o755); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(body)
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
	for rel, content := range map[string]string{"gitleaks/default.toml": "[extend]\nuseDefault = true\n", "gitleaks/approved.ignore": "", "rulesync.jsonc": `{"targets":{"claudecode":{"rules":true,"mcp":true,"skills":true,"hooks":false,"permissions":false}}}`,
		architecture.PolicyName:       `{"schema_version":1,"prefixes":{"org.template":"base_packages","org.template.domain":"domain_packages","org.template.infra":"infra_packages"}}`,
		"archunit/default-rules.json": `{"schema_version":1,"base_package":"org.template","domain_packages":["org.template.domain"],"service_packages":[],"infra_packages":["org.template.infra"],"forbidden_domain_imports":["org.template.infra"],"check_cycles":true}`,
	} {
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

func TestSetupBindingOwnership(t *testing.T) {
	binding := []byte(`{"schema_version":1,"base_packages":["org.demo"],"domain_packages":["org.demo.domain"],"service_packages":["org.demo.service"],"infra_packages":["org.demo.infra"]}`)
	for _, existing := range []string{"manual", "tracked", "absent"} {
		t.Run(existing, func(t *testing.T) {
			o := fixture(t)
			dest := filepath.Join(o.Repo, architecture.FileName)
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				t.Fatal(err)
			}
			if existing != "absent" {
				if err := os.WriteFile(dest, binding, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if existing == "tracked" {
				if out, err := exec.Command("git", "-C", o.Repo, "add", "--", architecture.FileName).CombinedOutput(); err != nil {
					t.Fatalf("git add: %v %s", err, out)
				}
			}
			o.Architecture = filepath.Join(t.TempDir(), "approved.json")
			if err := os.WriteFile(o.Architecture, append(bytes.Clone(binding), '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
			if existing != "absent" {
				if r := Run(context.Background(), o); r.Error != "architecture_binding_conflict" {
					t.Fatalf("overwrites an existing binding: %+v", r)
				}
				o.Architecture = ""
			}
			if r := Run(context.Background(), o); r.ExitCode != 0 {
				t.Fatalf("apply: %+v", r)
			}
			o.Mode = "uninstall"
			if r := Run(context.Background(), o); r.ExitCode != 0 {
				t.Fatalf("uninstall: %+v", r)
			}
			got, err := os.ReadFile(dest)
			if (existing == "absent" && !os.IsNotExist(err)) ||
				(existing != "absent" && (err != nil || !bytes.Equal(got, binding))) {
				t.Fatalf("binding after uninstall: %q, %v", got, err)
			}
		})
	}
}

func TestSetupRejectsPrimaryCheckoutWithLinkedWorktree(t *testing.T) {
	o := fixture(t)
	linked := filepath.Join(t.TempDir(), "linked")
	for _, args := range [][]string{
		{"-c", "user.name=Fixture", "-c", "user.email=fixture@example.com", "commit", "--allow-empty", "-m", "fixture"},
		{"worktree", "add", "--detach", linked, "HEAD"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", o.Repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	for _, repo := range []string{o.Repo, linked} {
		o.Repo = repo
		if r := Run(context.Background(), o); r.Error != "shared_or_nonstandard_git_directory" {
			t.Fatalf("accepted shared hooks: %+v", r)
		}
	}
}

func TestSetupRepairsHookMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix executable permission")
	}
	o := fixture(t)
	Run(context.Background(), o)
	precommit := filepath.Join(o.Repo, ".git/hooks/pre-commit")
	if err := os.Chmod(precommit, 0o644); err != nil {
		t.Fatal(err)
	}
	o.Mode = "check"
	if r := Run(context.Background(), o); r.Readiness["git_hooks"] == "READY" || !r.Changed {
		t.Fatalf("reports a disabled hook ready: %+v", r)
	}
	o.Mode = "apply"
	Run(context.Background(), o)
	fi, err := os.Stat(precommit)
	if err != nil || fi.Mode().Perm()&0o111 == 0 {
		t.Fatalf("hook is still disabled: %v, %v", fi, err)
	}
}

func TestSetupRollbackPreservesInterveningEdit(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before := original{[]byte("before"), 0o600}
	after := original{[]byte("after"), 0o600}
	for path, data := range map[string][]byte{"managed": after.data, "edited": []byte("manual")} {
		if err := root.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := restore(root, []mutation{{"managed", before, after}, {"edited", original{}, after}}); err == nil {
		t.Fatal("expected rollback conflict for intervening edit")
	}
	if !before.matches(root, "managed") || !(original{[]byte("manual"), 0o600}).matches(root, "edited") {
		t.Fatal("rollback did not restore managed data and preserve manual data")
	}
}
