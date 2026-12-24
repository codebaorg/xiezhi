package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManifestDiscoveryBindsCurrentBundle(t *testing.T) {
	t.Setenv(ManifestEnvVar, "")
	if _, err := manifestPathForExecutable("", ""); err == nil {
		t.Fatal("empty explicit environment accepted")
	}
	if err := os.Unsetenv(ManifestEnvVar); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(p, []byte("invalid but must not fall back"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := manifestPathForExecutable("", filepath.Join(dir, "bin", "xzhi"))
	if err != nil || got != p {
		t.Fatalf("got %q, %v", got, err)
	}
	explicit := filepath.Join(dir, "missing.json")
	got, err = manifestPathForExecutable(explicit, filepath.Join(dir, "bin", "xzhi"))
	if err != nil || got != explicit {
		t.Fatalf("explicit input replaced: %q %v", got, err)
	}
}
