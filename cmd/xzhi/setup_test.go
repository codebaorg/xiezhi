package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitApplyRejectsIncompleteTrustWithoutWrites(t *testing.T) {
	repo := cliInitGitRepo(t)
	var out, stderr bytes.Buffer
	code := run([]string{"init", "--repo", repo, "--apply", "--json"}, strings.NewReader(""), &out, &stderr)
	if code != 2 {
		t.Fatalf("incomplete init accepted: %d %s", code, out.String())
	}
	if _, err := os.Stat(filepath.Join(repo, "lefthook.yml")); !os.IsNotExist(err) {
		t.Fatal("incomplete init wrote hooks")
	}
}

func TestSetupRejectsEmptyOrDuplicateTrustedSources(t *testing.T) {
	for _, args := range [][]string{{"setup", "--manifest="}, {"setup", "--rules-pack="}, {"setup", "--architecture="}, {"setup", "--manifest=a", "--manifest=b"}} {
		var out, stderr bytes.Buffer
		code := run(args, strings.NewReader(""), &out, &stderr)
		if code != 2 || (!strings.Contains(out.String(), "invalid_setup_trusted_source") && stderr.Len() == 0) {
			t.Fatalf("explicit source silently substituted: %v rc=%d %s", args, code, out.String())
		}
	}
}

func TestDoctorHumanPrintsNextStepForReadinessAndTools(t *testing.T) {
	missingManifest := filepath.Join(t.TempDir(), "missing-manifest.json")
	var out, stderr bytes.Buffer
	code := run([]string{"doctor", "--manifest", missingManifest, "--stage", "pre-commit", "--strict"}, strings.NewReader(""), &out, &stderr)
	if code != 1 {
		t.Fatalf("expected strict exit 1, got %d (out=%q err=%q)", code, out.String(), stderr.String())
	}
	got := out.String()
	if !strings.Contains(got, "repo_not_specified") || !strings.Contains(got, "-> 下一步: xzhi doctor --repo . --stage pre-commit --strict") {
		t.Fatalf("expected readiness reason and next-step in human output:\n%s", got)
	}
	if !strings.Contains(got, "-> 下一步: 重新运行安装脚本") {
		t.Fatalf("expected tool next-step for missing manifest:\n%s", got)
	}
}
