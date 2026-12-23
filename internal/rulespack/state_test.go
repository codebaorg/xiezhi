package rulespack

import (
	"errors"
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
