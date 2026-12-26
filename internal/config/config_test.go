package config

import (
	"errors"
	"strings"
	"testing"
)

func TestParseStrictConfigConstraints(t *testing.T) {
	valid := `{
		"schema_version": 1,
		"rules": {"gitleaks": "block", "fastcheck": "warn", "commit_msg": "block"},
		"protected_paths": [{"pattern": "**/db/migration/V*.sql", "allow_actions": ["add"]}],
		"path_hints": ["mq-idempotency", "mybatis-xml"],
		"agent_hooks": {"allow_continue": false, "stop_max_retries": 0, "step_timeout_seconds": 30, "total_timeout_seconds": 60, "max_output_lines": 50}
	}`
	cfg, err := Parse(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Rules.Gitleaks != "block" {
		t.Fatalf("unexpected gitleaks rule: %q", cfg.Rules.Gitleaks)
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"wrong schema", `{"schema_version": 2}`},
		{"unknown field", `{"schema_version": 1, "foo": 1}`},
		{"gitleaks off", `{"schema_version": 1, "rules": {"gitleaks": "off"}}`},
		{"gitleaks warn", `{"schema_version": 1, "rules": {"gitleaks": "warn"}}`},
		{"gitleaks null", `{"schema_version": 1, "rules": {"gitleaks": null}}`},
		{"rules null", `{"schema_version": 1, "rules": null}`},
		{"copy action rejected", `{"schema_version": 1, "protected_paths": [{"pattern": "a/**", "allow_actions": ["copy"]}]}`},
		{"unapproved hint", `{"schema_version": 1, "path_hints": ["custom free text"]}`},
		{"retries without allow_continue", `{"schema_version": 1, "agent_hooks": {"allow_continue": false, "stop_max_retries": 1}}`},
		{"allow_continue removed", `{"schema_version": 1, "agent_hooks": {"allow_continue": true, "stop_max_retries": 0}}`},
		{"allow_continue with retries removed", `{"schema_version": 1, "agent_hooks": {"allow_continue": true, "stop_max_retries": 2}}`},
		{"total < step", `{"schema_version": 1, "agent_hooks": {"step_timeout_seconds": 40, "total_timeout_seconds": 20}}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(tc.raw)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pat, path string
		want      bool
	}{
		{"**/V*.sql", "V1.sql", true},
		{"**/V*.sql", "a/b/V2_init.sql", true},
		{"**/src/main/resources/db/migration/V*.sql", "mod-a/src/main/resources/db/migration/V10.sql", true},
		{"**/*-api/src/main/java/**", "demo-api/src/main/java/com/x/Foo.java", true},
		{"**/a[1]+b(2).java", "pkg/a[1]+b(2).java", true},
		{"**/a[1]+b(2).java", "pkg/a1b2.java", false},
		{"dir/?.java", "dir/中.java", true},
		{"dir/?.java", "dir/ab.java", false},
		{"**/**/Foo.java", "Foo.java", true},
	}
	for _, tc := range cases {
		got, err := MatchGlob(tc.pat, tc.path)
		if err != nil {
			t.Fatalf("MatchGlob(%q, %q) unexpected err: %v", tc.pat, tc.path, err)
		}
		if got != tc.want {
			t.Fatalf("MatchGlob(%q, %q) = %v, want %v", tc.pat, tc.path, got, tc.want)
		}
	}

	badPats := []string{"", "/abs/a", "../a", "a/../b", "a**b/c", `a\b`, "a\x00b"}
	for _, p := range badPats {
		if err := ValidateGlob(p); err == nil {
			t.Fatalf("expected ValidateGlob(%q) to fail", p)
		}
	}
	// Invalid candidate path must return ErrInvalidPath (not silent false, nil).
	if _, err := MatchGlob("**/*.java", "../escape.java"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath, got %v", err)
	}
}
