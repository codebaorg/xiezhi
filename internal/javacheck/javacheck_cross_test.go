package javacheck

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xiezhi/internal/safeio"
)

func envToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		m[k] = v
	}
	return m
}

func TestRunnerAndBuildToolEnvIsolationCrossPlatform(t *testing.T) {
	t.Setenv("MAVEN_OPTS", "-javaagent:/evil.jar")
	t.Setenv("JAVA_TOOL_OPTIONS", "-javaagent:/evil2.jar")

	jreHome := filepath.Join(t.TempDir(), "jre-21")
	jdkHome := filepath.Join(t.TempDir(), "jdk-17")
	tmpDir := filepath.Join(t.TempDir(), "iso-tmp")

	for name, env := range map[string][]string{
		"runnerEnv":    runnerEnv(jreHome, tmpDir),
		"buildToolEnv": buildToolEnv(jdkHome, tmpDir),
	} {
		t.Run(name, func(t *testing.T) {
			m := envToMap(env)
			get := func(k string) string {
				if runtime.GOOS == "windows" {
					k = strings.ToUpper(k)
				}
				return m[k]
			}
			for _, k := range []string{"TMPDIR", "TEMP", "TMP", "HOME", "USERPROFILE"} {
				if got := get(k); got != tmpDir {
					t.Fatalf("%s: %s=%q want %q", name, k, got, tmpDir)
				}
			}
			if _, leaked := m["MAVEN_OPTS"]; leaked {
				t.Fatalf("%s leaked MAVEN_OPTS", name)
			}
			if _, leaked := m["JAVA_TOOL_OPTIONS"]; leaked {
				t.Fatalf("%s leaked JAVA_TOOL_OPTIONS", name)
			}
			wantJDK := jreHome
			if name == "buildToolEnv" {
				wantJDK = jdkHome
			}
			if got := get("JAVA_HOME"); got != wantJDK {
				t.Fatalf("%s JAVA_HOME=%q want %q", name, got, wantJDK)
			}
		})
	}
}

func TestValidateBatchArgsRejectsInjectionCrossPlatform(t *testing.T) {
	if err := safeio.ValidateBatchArgs([]string{"-version", "C:\\tools\\app.jar"}); err != nil {
		t.Fatalf("expected clean args accepted, got %v", err)
	}
	bad := [][]string{
		{"%PATH%"},
		{"!VAR!"},
		{`"quoted"`},
		{"a&whoami"},
		{"a|b"},
		{"a\nb"},
		{"a\x00b"},
	}
	for _, args := range bad {
		if err := safeio.ValidateBatchArgs(args); err == nil {
			t.Fatalf("expected injection args %v rejected", args)
		}
	}
}
