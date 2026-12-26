package rulespack

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestStateJSONParseAndTransitions(t *testing.T) {
	// First install: empty state -> v1 (previous remains empty).
	s1, err := nextStateOnSwitch(stateFile{}, "2026.12.1")
	if err != nil || s1.Current != "2026.12.1" || s1.Previous != "" {
		t.Fatalf("unexpected first transition: %+v err=%v", s1, err)
	}
	raw1, err := marshalStateJSON(s1)
	if err != nil {
		t.Fatalf("marshal s1: %v", err)
	}
	parsed1, err := parseStateJSON(raw1)
	if err != nil || parsed1 != s1 {
		t.Fatalf("roundtrip s1 failed: %+v err=%v", parsed1, err)
	}

	// Switch v1 -> v2 records previous=v1.
	s2, err := nextStateOnSwitch(s1, "2026.12.2")
	if err != nil || s2.Current != "2026.12.2" || s2.Previous != "2026.12.1" {
		t.Fatalf("unexpected v1->v2 transition: %+v err=%v", s2, err)
	}

	// Re-switch v2 -> v2 preserves previous=v1.
	s2Again, err := nextStateOnSwitch(s2, "2026.12.2")
	if err != nil || s2Again.Current != "2026.12.2" || s2Again.Previous != "2026.12.1" {
		t.Fatalf("re-switch must preserve previous: %+v err=%v", s2Again, err)
	}

	// Rollback v2 -> v1 swaps current=v1, previous=v2.
	rb, err := nextStateOnSwitch(s2Again, s2Again.Previous)
	if err != nil || rb.Current != "2026.12.1" || rb.Previous != "2026.12.2" {
		t.Fatalf("unexpected rollback transition: %+v err=%v", rb, err)
	}

	// Strict JSON rejection cases.
	badInputs := []string{
		``,
		`{"schema_version":2,"current":"2026.12.1"}`,
		`{"schema_version":1,"current":"2026.12.1","extra":true}`,
		`{"schema_version":1,"current":"2026.12.1","current":"2026.12.2"}`,
		`{"schema_version":1,"current":"../evil"}`,
		`{"schema_version":1,"current":"2026\\evil"}`,
		`{"schema_version":1,"current":"2026.12.1","previous":"../bad"}`,
		`{"schema_version":1,"current":"2026.12.1","previous":"2026.12.1"}`,
		`{"schema_version":1,"current":"2026.12."}`,
		`{"schema_version":1,"current":"CON"}`,
		`{"schema_version":1}`,
		`{"schema_version":1,"current":"2026.12.1"} trailing`,
	}
	for _, in := range badInputs {
		if _, err := parseStateJSON([]byte(in)); !errors.Is(err, ErrPackInvalid) {
			t.Errorf("parseStateJSON(%q) expected ErrPackInvalid, got %v", in, err)
		}
	}

	// ValidVersion rejects trailing dot and Windows reserved device names.
	for _, badVer := range []string{"1.", "CON", "nul", "COM1", "LPT9"} {
		if ValidVersion(badVer) {
			t.Errorf("ValidVersion(%q) must return false", badVer)
		}
	}

	// recordFoldedPath rejects case-folded duplicates and file/dir prefix conflicts.
	sf := map[string]struct{}{}
	sd := map[string]struct{}{}
	if err := recordFoldedPath(sf, sd, "pmd/Ruleset.xml", false); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if err := recordFoldedPath(sf, sd, "pmd/ruleset.xml", false); err == nil {
		t.Fatal("expected case-folded duplicate rejection")
	}
	if err := recordFoldedPath(sf, sd, "pmd/ruleset.xml/child.xml", false); err == nil {
		t.Fatal("expected file/dir prefix conflict rejection")
	}
	if err := recordFoldedPath(sf, sd, "pmd", false); err == nil {
		t.Fatal("expected dir/file prefix conflict rejection")
	}

	// ValidRelPath rejects Windows reserved names, ADS, trailing dot/space, drive prefixes.
	for _, badRel := range []string{"pmd/CON.xml", "pmd/nul", "pmd/a:stream", "pmd/a.", "pmd/a ", "C:foo/bar"} {
		if ValidRelPath(badRel) {
			t.Errorf("ValidRelPath(%q) must return false", badRel)
		}
	}
}

func TestComboSyncAndInstallLock(t *testing.T) {
	base := t.TempDir()
	rulesRoot := filepath.Join(base, "rules")
	if err := os.MkdirAll(rulesRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	activePath := filepath.Join(base, "active.json")
	initCombo := comboFile{
		SchemaVersion:  1,
		RuntimeVersion: "0.4.0",
		RulesVersion:   "2026.12.1",
		RuntimeDir:     "runtime/releases/0.4.0",
		RulesDir:       "rules/releases/2026.12.1",
	}
	if err := os.WriteFile(activePath, MarshalJSONBytes(initCombo), 0o600); err != nil {
		t.Fatal(err)
	}

	// Switch to 2026.12.2 records previous combo; same-version keeps it.
	p, data, err := prepareComboActiveSync(rulesRoot, "2026.12.2")
	if err != nil || p != activePath {
		t.Fatalf("prepareComboActiveSync failed: path=%q err=%v", p, err)
	}
	if err := writeFileAtomic(p, data, ".active.json.tmp-"); err != nil {
		t.Fatal(err)
	}
	var got comboFile
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.RulesVersion != "2026.12.2" || got.RulesDir != "rules/releases/2026.12.2" || got.Previous == nil || got.Previous.RulesVersion != "2026.12.1" {
		t.Fatalf("unexpected combo after switch: %+v", got)
	}
	_, dataSame, err := prepareComboActiveSync(rulesRoot, "2026.12.2")
	if err != nil {
		t.Fatal(err)
	}
	var gotSame comboFile
	if err := json.Unmarshal(dataSame, &gotSame); err != nil {
		t.Fatal(err)
	}
	if gotSame.Previous == nil || gotSame.Previous.RulesVersion != "2026.12.1" {
		t.Fatalf("same-version sync dropped previous: %+v", gotSame)
	}

	// Install lock rejects calls without matching token and allows owning token.
	lockDir := filepath.Join(base, ".install.lock")
	if err := os.Mkdir(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lockDir, "token"), []byte("tok-abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XZHI_INSTALL_LOCK_TOKEN", "")
	if owned, err := checkInstallLock(rulesRoot); owned || err == nil || !strings.Contains(err.Error(), "install_lock_held") {
		t.Fatalf("expected install_lock_held, got owned=%v err=%v", owned, err)
	}
	t.Setenv("XZHI_INSTALL_LOCK_TOKEN", "wrong")
	if owned, err := checkInstallLock(rulesRoot); owned || err == nil || !strings.Contains(err.Error(), "install_lock_held") {
		t.Fatalf("expected install_lock_held on wrong token, got owned=%v err=%v", owned, err)
	}
	// Case-insensitive alias (e.g. Rules == rules on APFS/NTFS) must enforce install lock and combo sync.
	aliasRoot := filepath.Join(base, "Rules")
	if rfi, rErr := os.Lstat(rulesRoot); rErr == nil {
		if afi, aErr := os.Lstat(aliasRoot); aErr == nil && os.SameFile(rfi, afi) {
			t.Setenv("XZHI_INSTALL_LOCK_TOKEN", "")
			if owned, err := checkInstallLock(aliasRoot); owned || err == nil || !strings.Contains(err.Error(), "install_lock_held") {
				t.Fatalf("case alias bypassed install lock: owned=%v err=%v", owned, err)
			}
			if p, _, err := prepareComboActiveSync(aliasRoot, "2026.12.2"); err != nil || p == "" {
				t.Fatalf("case alias bypassed combo sync: path=%q err=%v", p, err)
			}
		}
	}
	t.Setenv("XZHI_INSTALL_LOCK_TOKEN", "tok-abc")
	if owned, err := checkInstallLock(rulesRoot); !owned || err != nil {
		t.Fatalf("expected matching token to pass with owned=true, got owned=%v err=%v", owned, err)
	}

	// Verify snapshot/restore preserves rules pointer and .previous on simulated combo rename failure.
	if runtime.GOOS != "windows" {
		if err := os.RemoveAll(lockDir); err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{"2026.12.1", "2026.12.2"} {
			if err := os.MkdirAll(filepath.Join(rulesRoot, ReleasesDirName, v), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(rulesRoot, PreviousFileName), []byte("2026.12.0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("releases/2026.12.1", filepath.Join(rulesRoot, CurrentLinkName)); err != nil {
			t.Fatal(err)
		}
		snap, err := snapshotSwitchState(rulesRoot)
		if err != nil {
			t.Fatal(err)
		}
		if err := commitSwitchState(rulesRoot, "2026.12.2", "2026.12.1"); err != nil {
			t.Fatal(err)
		}
		if err := restoreSwitchState(rulesRoot, snap); err != nil {
			t.Fatal(err)
		}
		if cur, err := readCurrentVersion(rulesRoot); err != nil || cur != "2026.12.1" {
			t.Fatalf("expected restored current=2026.12.1, got %q err=%v", cur, err)
		}
		if prev, err := readPreviousVersion(rulesRoot); err != nil || prev != "2026.12.0" {
			t.Fatalf("expected restored previous=2026.12.0, got %q err=%v", prev, err)
		}
	}
}
