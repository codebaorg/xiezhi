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
