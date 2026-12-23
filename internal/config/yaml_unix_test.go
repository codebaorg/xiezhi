//go:build unix

package config

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDefaultConfigPathAndLoadFailClosedOnSymlinkAndSpecialFiles(t *testing.T) {
	outsideDir := t.TempDir()
	outsideYAML := filepath.Join(outsideDir, "outside.yaml")
	validYAML := "schema_version: 1\nrules:\n  commit_msg: off\n"
	if err := os.WriteFile(outsideYAML, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repo := t.TempDir()
	xzDir := filepath.Join(repo, ".xiezhi")
	if err := os.MkdirAll(xzDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Also provide a valid JSON fallback to prove symlink YAML does not silently fall back.
	jsonPath := filepath.Join(xzDir, "config.json")
	if err := os.WriteFile(jsonPath, []byte(`{"schema_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	yamlLink := filepath.Join(xzDir, "config.yaml")
	if err := os.Symlink(outsideYAML, yamlLink); err != nil {
		t.Fatal(err)
	}
	if got, err := DefaultConfigPath(repo); err == nil || got != "" {
		t.Fatalf("expected fail-closed for symlink config.yaml, got path=%q err=%v", got, err)
	}
	if _, err := LoadDefaultConfig(repo); err == nil {
		t.Fatal("LoadDefaultConfig must fail closed for symlink config.yaml")
	}
	if _, err := LoadForRepo(repo, ""); err == nil {
		t.Fatal("LoadForRepo must fail closed for symlink config.yaml")
	}
	if _, err := LoadConfigFile(yamlLink); err == nil {
		t.Fatal("LoadConfigFile must reject symlink config")
	}

	// Broken symlink must also fail closed rather than falling back to config.json.
	if err := os.Remove(yamlLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "missing.yaml"), yamlLink); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultConfigPath(repo); err == nil {
		t.Fatal("expected fail-closed for broken symlink config.yaml")
	}
	if err := os.Remove(yamlLink); err != nil {
		t.Fatal(err)
	}

	// Directory or FIFO at config path must fail closed too.
	if err := os.Mkdir(yamlLink, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultConfigPath(repo); err == nil {
		t.Fatal("expected fail-closed for directory config.yaml")
	}
	if err := os.Remove(yamlLink); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(yamlLink, 0o600); err == nil {
		if _, err := DefaultConfigPath(repo); err == nil {
			t.Fatal("expected fail-closed for FIFO config.yaml")
		}
		if _, err := LoadConfigFile(yamlLink); err == nil {
			t.Fatal("expected LoadConfigFile to reject FIFO")
		}
		if err := os.Remove(yamlLink); err != nil {
			t.Fatal(err)
		}
	}
	// Without YAML, the valid JSON config is discovered again.
	if got, err := DefaultConfigPath(repo); err != nil || got != jsonPath {
		t.Fatalf("expected JSON fallback %q, got %q err=%v", jsonPath, got, err)
	}

	// A symlinked .xiezhi directory itself must fail closed (outside YAML stays valid).
	outsideRepoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outsideRepoDir, "config.yaml"), []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	repo2 := t.TempDir()
	if err := os.Symlink(outsideRepoDir, filepath.Join(repo2, ".xiezhi")); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultConfigPath(repo2); err == nil {
		t.Fatal("expected fail-closed for symlinked .xiezhi directory")
	}
	if _, err := LoadForRepo(repo2, ""); err == nil {
		t.Fatal("expected LoadForRepo to fail closed for symlinked .xiezhi directory")
	}
}
