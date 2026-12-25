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
