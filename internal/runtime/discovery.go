package runtime

import (
	"errors"
	"os"
	"path/filepath"
)

// ResolveManifestPath never substitutes another installation for an explicit input.
func ResolveManifestPath(explicit string) (string, error) {
	exe, err := os.Executable()
	if err != nil && explicit == "" {
		return "", errors.New("executable_path_unavailable")
	}
	return manifestPathForExecutable(explicit, exe)
}

func manifestPathForExecutable(explicit, exe string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if p, set := os.LookupEnv(ManifestEnvVar); set {
		if p == "" {
			return "", errors.New("empty_manifest_env")
		}
		return p, nil
	}
	if filepath.Base(filepath.Dir(exe)) != "bin" {
		return "", nil
	}
	p := filepath.Join(filepath.Dir(filepath.Dir(exe)), "manifest.json")
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return p, nil
}
