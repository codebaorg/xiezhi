//go:build windows

package rulespack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"xiezhi/internal/safeio"
)

func writeTestRelease(t *testing.T, rootDir, version string) {
	t.Helper()
	relDir := filepath.Join(rootDir, ReleasesDirName, version)
	content := []byte("<ruleset name=\"test-" + version + "\"/>\n")
	rulePath := filepath.Join(relDir, RelPMDRuleset)
	if err := os.MkdirAll(filepath.Dir(rulePath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rulePath, content, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	m := Manifest{
		SchemaVersion:  SchemaVersion,
		RulesVersion:   version,
		MinXzhiVersion: "0.2.0",
		Files: []FileEntry{
			{
				Path:      RelPMDRuleset,
				SHA256:    hex.EncodeToString(sum[:]),
				SizeBytes: int64(len(content)),
			},
		},
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(relDir, ManifestFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsStateProtocolLifecycleAndLocking(t *testing.T) {
	rootDir := t.TempDir()
	writeTestRelease(t, rootDir, "2026.12.1")
	writeTestRelease(t, rootDir, "2026.12.2")
	writeTestRelease(t, rootDir, "2026.12.3")

	// Missing state.json -> ErrVersionNotFound.
	if _, err := ResolveCurrentPack(rootDir, "0.2.0"); !errors.Is(err, ErrVersionNotFound) {
		t.Fatalf("expected ErrVersionNotFound before first switch, got %v", err)
	}

	// First switch -> A (previous empty).
	if _, err := Switch(SwitchOptions{Root: rootDir, Version: "2026.12.1", CurrentXzhiVersion: "0.2.0"}); err != nil {
		t.Fatalf("first Switch A failed: %v", err)
	}
	p, err := ResolveCurrentPack(rootDir, "0.2.0")
	if err != nil || p.Manifest.RulesVersion != "2026.12.1" {
		t.Fatalf("ResolveCurrentPack A failed: %+v err=%v", p, err)
	}

	// Switch A -> B sets previous=A.
	if _, err := Switch(SwitchOptions{Root: rootDir, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0"}); err != nil {
		t.Fatalf("Switch B failed: %v", err)
	}
	// Re-switch B -> B preserves previous=A.
	if _, err := Switch(SwitchOptions{Root: rootDir, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0"}); err != nil {
		t.Fatalf("re-Switch B failed: %v", err)
	}
	st, err := readStateFile(rootDir)
	if err != nil || st.Current != "2026.12.2" || st.Previous != "2026.12.1" {
		t.Fatalf("unexpected state after B->B: %+v err=%v", st, err)
	}

	// Rollback swaps B -> A (previous=B).
	if _, err := Rollback(RollbackOptions{Root: rootDir, CurrentXzhiVersion: "0.2.0"}); err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	st, err = readStateFile(rootDir)
	if err != nil || st.Current != "2026.12.1" || st.Previous != "2026.12.2" {
		t.Fatalf("unexpected state after rollback: %+v err=%v", st, err)
	}

	// Concurrent switches serialized by .state.lock must always leave a valid state.json.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, e := Switch(SwitchOptions{Root: rootDir, Version: "2026.12.2", CurrentXzhiVersion: "0.2.0"})
			if e != nil {
				errs <- e
			}
		}()
		go func() {
			defer wg.Done()
			_, e := Switch(SwitchOptions{Root: rootDir, Version: "2026.12.3", CurrentXzhiVersion: "0.2.0"})
			if e != nil {
				errs <- e
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent Switch failed: %v", e)
	}
	if _, err := readStateFile(rootDir); err != nil {
		t.Fatalf("state.json invalid after concurrent switches: %v", err)
	}

	// Lock file itself must be held exclusively while .state.lock is open.
	lf, err := safeio.OpenLockFile(rootDir, nil, StateLockFileName)
	if err != nil {
		t.Fatal(err)
	}
	if err := safeio.TryLockExclusive(lf); err != nil {
		_ = lf.Close()
		t.Fatalf("acquire test lock failed: %v", err)
	}
	if err := os.Remove(filepath.Join(rootDir, StateLockFileName)); err == nil {
		_ = safeio.UnlockFile(lf)
		_ = lf.Close()
		t.Fatal("expected removing held .state.lock to fail without FILE_SHARE_DELETE")
	}
	_ = safeio.UnlockFile(lf)
	_ = lf.Close()

	// Corrupt state.json must fail closed.
	if err := os.WriteFile(filepath.Join(rootDir, StateFileName), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveCurrentPack(rootDir, "0.2.0"); !errors.Is(err, ErrPackInvalid) {
		t.Fatalf("expected ErrPackInvalid for corrupt state.json, got %v", err)
	}
}
