//go:build unix

package javacheck

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xiezhi/internal/executil"
	"xiezhi/internal/verdict"
)

type fakeRunner struct {
	specs []executil.Spec
	fn    func(ctx context.Context, spec executil.Spec) (executil.Result, error)
}

func (f *fakeRunner) Run(ctx context.Context, spec executil.Spec) (executil.Result, error) {
	f.specs = append(f.specs, spec)
	if f.fn != nil {
		return f.fn(ctx, spec)
	}
	return executil.Result{ExitCode: 0}, nil
}

func makeFakeJRE(t *testing.T, release string) string {
	t.Helper()
	home := filepath.Join(t.TempDir(), "jre-21")
	if err := os.MkdirAll(filepath.Join(home, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "bin", "java"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if release != "" {
		if err := os.WriteFile(filepath.Join(home, "release"), []byte(release), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func writeFile(t *testing.T, path, content string, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func envValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			return strings.TrimPrefix(e, prefix), true
		}
	}
	return "", false
}

func argAfter(args []string, key string) (string, bool) {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			return args[i+1], true
		}
	}
	return "", false
}

func argPrefix(args []string, prefix string) (string, bool) {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix), true
		}
	}
	return "", false
}

func mustNotContain(t *testing.T, label, haystack, needle string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		t.Fatalf("%s leaked forbidden marker %q", label, needle)
	}
}

func TestResolveRunnerJava(t *testing.T) {
	valid := makeFakeJRE(t, "JAVA_VERSION=\"21.0.8\"\n")
	jre, failure := ResolveRunnerJava(valid)
	if failure != nil {
		t.Fatalf("expected valid JRE, got failure %+v", failure)
	}
	if jre.Home != valid || jre.JavaBin != filepath.Join(valid, "bin", "java") || jre.Version != "21.0.8" {
		t.Fatalf("unexpected JRE resolution: %+v", jre)
	}

	// Explicit missing path always fails closed (never falls back).
	if _, f := ResolveRunnerJava(filepath.Join(t.TempDir(), "missing-jre")); f == nil || f.Status != verdict.StatusUncovered || f.Reason != ReasonRunnerJDKMissing {
		t.Fatalf("missing JRE must be UNCOVERED rule_runner_jdk_missing, got %+v", f)
	}
	// Symlinked JRE dir rejected.
	linkParent := t.TempDir()
	link := filepath.Join(linkParent, "jre-link")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	if _, f := ResolveRunnerJava(link); f == nil || f.Status != verdict.StatusUncovered || f.Reason != ReasonRunnerJDKMissing {
		t.Fatalf("symlink JRE must be UNCOVERED, got %+v", f)
	}
	// Wrong Java major rejected even if bin/java exists.
	wrong := makeFakeJRE(t, "JAVA_VERSION=\"25.0.3\"\n")
	if _, f := ResolveRunnerJava(wrong); f == nil || f.Status != verdict.StatusUncovered || f.Reason != ReasonRunnerJDKMissing {
		t.Fatalf("non-21 JRE must be UNCOVERED, got %+v", f)
	}
	// Non-executable bin/java rejected.
	noExec := makeFakeJRE(t, "")
	_ = os.Chmod(filepath.Join(noExec, "bin", "java"), 0o644)
	if _, f := ResolveRunnerJava(noExec); f == nil || f.Status != verdict.StatusUncovered || f.Reason != ReasonRunnerJDKMissing {
		t.Fatalf("non-executable java must be UNCOVERED, got %+v", f)
	}
	// Default discovery through XZHI_JRE21_HOME works only when explicit path is empty.
	t.Setenv("XZHI_JRE21_HOME", valid)
	if jre, f := ResolveRunnerJava(""); f != nil || jre.Home != valid {
		t.Fatalf("env discovery failed: jre=%+v failure=%+v", jre, f)
	}
	// Raw `..` segments must be rejected before any validation-time cleaning.
	dotdot := filepath.Dir(valid) + string(os.PathSeparator) + "sub" + string(os.PathSeparator) +
		".." + string(os.PathSeparator) + filepath.Base(valid)
	if _, f := ResolveRunnerJava(dotdot); f == nil || f.Status != verdict.StatusUncovered || f.Reason != ReasonRunnerJDKMissing {
		t.Fatalf("dotdot JRE path must be rejected, got %+v", f)
	}
	t.Setenv("XZHI_JRE21_HOME", dotdot)
	if _, f := ResolveRunnerJava(""); f == nil || f.Status != verdict.StatusUncovered || f.Reason != ReasonRunnerJDKMissing {
		t.Fatalf("dotdot XZHI_JRE21_HOME must be rejected, got %+v", f)
	}
}

func setupPMD(t *testing.T) (repo, jre, pmdBin, ruleset, classesDir string) {
	t.Helper()
	repo = t.TempDir()
	writeFile(t, filepath.Join(repo, "src", "main", "java", "com", "example", "Bad.java"),
		"package com.example;\npublic class Bad { boolean eq(String a, String b) { return a == b; } }\n", 0o644)
	classesDir = filepath.Join(repo, "core", "target", "classes")
	writeFile(t, filepath.Join(classesDir, "com", "example", "Bad.class"), "classbytes", 0o644)
	jre = makeFakeJRE(t, "JAVA_VERSION=\"21.0.8\"\n")
	pmdBin = writeFile(t, filepath.Join(t.TempDir(), "bin", "pmd"), "#!/bin/sh\nexit 0\n", 0o755)
	ruleset = writeFile(t, filepath.Join(t.TempDir(), "ruleset.xml"), `<ruleset name="test"/>`, 0o644)
	return
}

func pmdReportPath(t *testing.T, spec executil.Spec) string {
	t.Helper()
	p, ok := argAfter(spec.Args, "-r")
	if !ok {
		t.Fatalf("pmd args missing -r: %v", spec.Args)
	}
	return p
}

func TestPMDStatesAndXMLParsing(t *testing.T) {
	ctx := context.Background()
	const sourceMarker = "SYNTHETIC_SOURCE_MARKER_PMD_777"

	t.Run("pass writes empty report", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		t.Setenv("XZHI_SECRET_ENV", "do_not_leak")
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if got, _ := envValue(spec.Env, "JAVA_HOME"); got != jre {
				t.Fatalf("JAVA_HOME must be private JRE 21, got %q", got)
			}
			if p, _ := envValue(spec.Env, "PATH"); !strings.HasPrefix(p, filepath.Join(jre, "bin")+":") {
				t.Fatalf("PATH must start with private JRE bin, got %q", p)
			}
			if _, ok := envValue(spec.Env, "XZHI_SECRET_ENV"); ok {
				t.Fatalf("secret caller env leaked into child env")
			}
			for _, want := range []string{"check", "--no-progress", "-d", "-R", "--aux-classpath", "-f", "xml"} {
				found := false
				for _, a := range spec.Args {
					if a == want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("pmd args missing %q: %v", want, spec.Args)
				}
			}
			report := pmdReportPath(t, spec)
			_ = os.WriteFile(report, []byte(`<?xml version="1.0" encoding="UTF-8"?><pmd xmlns="http://pmd.sourceforge.net/report/2.0.0" version="7.7.0"></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}}
		res := RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "pmd",
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusPass || res.Reason != "pmd_passed" || res.ExecutedCount != 1 {
			t.Fatalf("unexpected PASS result: %+v", res)
		}
		if len(runner.specs) != 1 || runner.specs[0].Dir == repo {
			t.Fatalf("expected one isolated invocation outside repo: %+v", runner.specs)
		}
	})

	t.Run("violation from rc=4 sanitized report", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			report := pmdReportPath(t, spec)
			xml := `<?xml version="1.0" encoding="UTF-8"?>
<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0" version="7.7.0">
<file name="` + filepath.Join(repo, "src", "main", "java", "com", "example", "Bad.java") + `">
<violation beginline="3" endline="3" rule="CompareObjectsWithEquals" ruleset="Error Prone" priority="3">` + sourceMarker + `</violation>
</file>
</pmd>`
			_ = os.WriteFile(report, []byte(xml), 0o600)
			return executil.Result{ExitCode: 4}, nil
		}}
		res := RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "pmd",
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusViolation || res.Reason != "pmd_violations_found" || res.ExecutedCount != 1 {
			t.Fatalf("unexpected VIOLATION result: %+v", res)
		}
		if len(res.Findings) != 1 || res.Findings[0].RuleID != "CompareObjectsWithEquals" ||
			res.Findings[0].File != "src/main/java/com/example/Bad.java" || res.Findings[0].Line != 3 {
			t.Fatalf("unexpected sanitized findings: %+v", res.Findings)
		}
		b, _ := json.Marshal(res)
		mustNotContain(t, "pmd result", string(b), sourceMarker)
	})

	t.Run("rc=0 with violations is report mismatch", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			_ = os.WriteFile(pmdReportPath(t, spec), []byte(`<pmd><file name="src/main/java/com/example/Bad.java"><violation beginline="3" rule="R"/></file></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}}
		res := RunPMD(ctx, PMDOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes}})
		if res.Status != verdict.StatusError || res.Reason != "pmd_report_mismatch" {
			t.Fatalf("expected report mismatch ERROR, got %+v", res)
		}
	})

	t.Run("processing and config errors never swallowed", func(t *testing.T) {
		cases := []struct {
			name string
			xml  string
			want string
		}{
			{"direct error with source payload", `<pmd><error filename="/x/Broken.java" msg="bad">` + sourceMarker + `</error></pmd>`, "pmd_processing_error"},
			{"processingErrors wrapper", `<pmd><processingErrors><error msg="x">` + sourceMarker + `</error></processingErrors></pmd>`, "pmd_processing_error"},
			{"configErrors wrapper", `<pmd><configErrors><configerror msg="x"/></configErrors></pmd>`, "pmd_config_error"},
			{"direct configerror", `<pmd><configerror msg="x"/></pmd>`, "pmd_config_error"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, jre, pmdBin, ruleset, classes := setupPMD(t)
				runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
					_ = os.WriteFile(pmdReportPath(t, spec), []byte(tc.xml), 0o600)
					return executil.Result{ExitCode: 0}, nil
				}}
				res := RunPMD(ctx, PMDOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes}})
				if res.Status != verdict.StatusError || res.Reason != tc.want {
					t.Fatalf("expected ERROR %s, got %+v", tc.want, res)
				}
				b, _ := json.Marshal(res)
				mustNotContain(t, "pmd error result", string(b), sourceMarker)
			})
		}
	})

	t.Run("corrupt xml, missing report, unexpected rc, timeout", func(t *testing.T) {
		cases := []struct {
			name string
			fn   func(context.Context, executil.Spec) (executil.Result, error)
			want string
		}{
			{"corrupt xml", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				_ = os.WriteFile(pmdReportPath(t, spec), []byte(`<pmd><file name="x">`), 0o600)
				return executil.Result{ExitCode: 0}, nil
			}, "pmd_report_invalid"},
			{"missing report", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				return executil.Result{ExitCode: 0}, nil
			}, "pmd_report_missing"},
			{"rc 1 unexpected", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				_ = os.WriteFile(pmdReportPath(t, spec), []byte(`<pmd></pmd>`), 0o600)
				return executil.Result{ExitCode: 1}, nil
			}, "pmd_unexpected_exit_code"},
			{"timeout", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				return executil.Result{ExitCode: -1, TimedOut: true}, context.DeadlineExceeded
			}, "pmd_timeout"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, jre, pmdBin, ruleset, classes := setupPMD(t)
				runner := &fakeRunner{fn: tc.fn}
				res := RunPMD(ctx, PMDOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes}})
				if res.Status != verdict.StatusError || res.Reason != tc.want {
					t.Fatalf("expected ERROR %s, got %+v", tc.want, res)
				}
			})
		}
	})

	t.Run("uncovered preconditions do not execute", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		cases := []struct {
			name   string
			mutate func(*PMDOptions)
			want   string
		}{
			{"compile failed", func(o *PMDOptions) { o.CompileStatus = CompileFailed }, ReasonUpstreamCompileFailed},
			{"missing jre", func(o *PMDOptions) { o.JRE21Home = filepath.Join(t.TempDir(), "missing") }, ReasonRunnerJDKMissing},
			{"missing pmd", func(o *PMDOptions) { o.PMDBin = "" }, ReasonPMDBinMissing},
			{"missing ruleset", func(o *PMDOptions) { o.RulesetPath = "" }, ReasonPMDRulesetMissing},
			{"missing aux", func(o *PMDOptions) { o.AuxClasspath = nil }, ReasonPMDAuxClasspathMissing},
			{"missing source", func(o *PMDOptions) { o.SourcePaths = []string{"does/not/exist"} }, ReasonPMDSourceMissing},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &fakeRunner{}
				opts := PMDOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes}}
				tc.mutate(&opts)
				res := RunPMD(ctx, opts)
				if res.Status != verdict.StatusUncovered || res.Reason != tc.want {
					t.Fatalf("expected UNCOVERED %s, got %+v", tc.want, res)
				}
				if len(runner.specs) != 0 {
					t.Fatalf("precondition failure must not execute PMD")
				}
			})
		}
	})

	t.Run("symlink ruleset rejected", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		link := filepath.Join(t.TempDir(), "rules-link.xml")
		if err := os.Symlink(ruleset, link); err != nil {
			t.Fatal(err)
		}
		runner := &fakeRunner{}
		res := RunPMD(ctx, PMDOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, PMDBin: pmdBin, RulesetPath: link, AuxClasspath: []string{classes}})
		if res.Status != verdict.StatusError || res.Reason != "pmd_ruleset_symlink_forbidden" || len(runner.specs) != 0 {
			t.Fatalf("symlink ruleset must be ERROR and not execute: %+v", res)
		}
	})

	t.Run("report path outside repo rejected", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			xml := `<pmd><file name="/etc/passwd"><violation beginline="1" rule="R"/></file></pmd>`
			_ = os.WriteFile(pmdReportPath(t, spec), []byte(xml), 0o600)
			return executil.Result{ExitCode: 4}, nil
		}}
		res := RunPMD(ctx, PMDOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes}})
		if res.Status != verdict.StatusError || res.Reason != "pmd_report_invalid_path" {
			t.Fatalf("outside repo report path must be ERROR, got %+v", res)
		}
	})

	t.Run("dotdot tool and aux paths rejected before execution", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		dotdotJRE := filepath.Dir(jre) + string(os.PathSeparator) + "sub" + string(os.PathSeparator) +
			".." + string(os.PathSeparator) + filepath.Base(jre)
		runner := &fakeRunner{}
		res := RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: dotdotJRE}, RepoRoot: repo,
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusUncovered || res.Reason != ReasonRunnerJDKMissing || len(runner.specs) != 0 {
			t.Fatalf("dotdot JRE path must be rejected without execution, got %+v", res)
		}

		dotdotPMD := filepath.Dir(filepath.Dir(pmdBin)) + string(os.PathSeparator) + "sub" +
			string(os.PathSeparator) + ".." + string(os.PathSeparator) + "bin" +
			string(os.PathSeparator) + filepath.Base(pmdBin)
		res = RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			PMDBin: dotdotPMD, RulesetPath: ruleset, AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusError || res.Reason != "pmd_tool_unsafe_path" || len(runner.specs) != 0 {
			t.Fatalf("dotdot PMD binary must be rejected without execution, got %+v", res)
		}

		dotdotAux := filepath.Dir(classes) + string(os.PathSeparator) + "sub" +
			string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(classes)
		res = RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{dotdotAux},
		})
		if res.Status != verdict.StatusError || res.Reason != "pmd_aux_classpath_unsafe_path" || len(runner.specs) != 0 {
			t.Fatalf("dotdot absolute aux classpath must be rejected, got %+v", res)
		}
		res = RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{"../outside-classes"},
		})
		if res.Status != verdict.StatusError || res.Reason != "pmd_aux_classpath_unsafe_path" || len(runner.specs) != 0 {
			t.Fatalf("dotdot relative aux classpath must be rejected, got %+v", res)
		}
	})

	t.Run("zero java files returns uncovered", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		emptySrc := filepath.Join(repo, "empty-src")
		if err := os.MkdirAll(emptySrc, 0o755); err != nil {
			t.Fatal(err)
		}
		runner := &fakeRunner{}
		res := RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			PMDBin: pmdBin, RulesetPath: ruleset, SourcePaths: []string{"empty-src"},
			AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusUncovered || res.Reason != ReasonPMDNoJavaFiles || len(runner.specs) != 0 {
			t.Fatalf("zero java files must be UNCOVERED pmd_no_java_files, got %+v", res)
		}
	})
}

func TestPMDXMLBoundsAndPlatformAlias(t *testing.T) {
	ctx := context.Background()
	t.Run("deeply nested xml rejected", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			deep := strings.Repeat("<a>", maxPMDXMLDepth+5) + strings.Repeat("</a>", maxPMDXMLDepth+5)
			_ = os.WriteFile(pmdReportPath(t, spec), []byte("<pmd><error>"+deep+"</error></pmd>"), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}}
		res := RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusError || res.Reason != "pmd_report_too_large" {
			t.Fatalf("deep PMD XML must be ERROR, got %+v", res)
		}
	})

	t.Run("excessive xml tokens rejected", func(t *testing.T) {
		repo, jre, pmdBin, ruleset, classes := setupPMD(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			flood := strings.Repeat("<a/>", maxPMDXMLTokens)
			_ = os.WriteFile(pmdReportPath(t, spec), []byte("<pmd><error>"+flood+"</error></pmd>"), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}}
		res := RunPMD(ctx, PMDOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			PMDBin: pmdBin, RulesetPath: ruleset, AuxClasspath: []string{classes},
		})
		if res.Status != verdict.StatusError || res.Reason != "pmd_report_too_large" {
			t.Fatalf("token-flood PMD XML must be ERROR, got %+v", res)
		}
	})

	t.Run("platform tmp alias maps relative path and traversal still rejected", func(t *testing.T) {
		baseDir, err := os.MkdirTemp("/tmp", "xzhi-pmd-alias-")
		if err != nil {
			t.Skipf("cannot create /tmp alias fixture: %v", err)
		}
		defer os.RemoveAll(baseDir)
		realDir, err := filepath.EvalSymlinks(baseDir)
		if err != nil {
			t.Fatal(err)
		}
		raw := filepath.Join(realDir, "src", "main", "java", "Foo.java")
		rel, err := sanitizePMDFile(baseDir, raw)
		if err != nil || rel != "src/main/java/Foo.java" {
			t.Fatalf("platform alias mapping failed: rel=%q err=%v (base=%q real=%q)", rel, err, baseDir, realDir)
		}
		escape := filepath.Dir(realDir) + string(os.PathSeparator) + ".." + string(os.PathSeparator) +
			filepath.Base(realDir) + string(os.PathSeparator) + "src" + string(os.PathSeparator) + "Foo.java"
		if _, err := sanitizePMDFile(baseDir, escape); !errors.Is(err, ErrPathInvalid) {
			t.Fatalf("dotdot report path must still be rejected, got %v", err)
		}
		if _, err := sanitizePMDFile(baseDir, "/etc/passwd"); !errors.Is(err, ErrPathInvalid) {
			t.Fatalf("outside absolute path must still be rejected, got %v", err)
		}
	})
}

func setupSpotless(t *testing.T, javaRelPath string) (repo, jre, jar, formatter string) {
	t.Helper()
	repo = t.TempDir()
	writeFile(t, filepath.Join(repo, javaRelPath), "package com.example;\npublic class Foo {}\n", 0o644)
	jre = makeFakeJRE(t, "JAVA_VERSION=\"21.0.8\"\n")
	jar = writeFile(t, filepath.Join(t.TempDir(), "spotless-cli.jar"), "jarbytes", 0o644)
	formatter = writeFile(t, filepath.Join(t.TempDir(), "formatter.xml"), `<profiles/>`, 0o644)
	return
}

func TestSpotlessStates(t *testing.T) {
	ctx := context.Background()
	const relPath = "src/main/java/com/example/Foo[1].java"
	const sourceMarker = "SYNTHETIC_SOURCE_MARKER_SPOTLESS_888"

	t.Run("pass exact list and report", func(t *testing.T) {
		repo, jre, jar, formatter := setupSpotless(t, relPath)
		var listContent string
		var argsSeen []string
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			argsSeen = append([]string{}, spec.Args...)
			if got, _ := envValue(spec.Env, "JAVA_HOME"); got != jre {
				t.Fatalf("JAVA_HOME mismatch: %q", got)
			}
			listPath, _ := argPrefix(spec.Args, "--files-from=")
			data, err := os.ReadFile(listPath)
			if err != nil {
				t.Fatalf("files-from list missing during run: %v", err)
			}
			listContent = string(data)
			reportPath, _ := argPrefix(spec.Args, "--report=")
			_ = os.WriteFile(reportPath, []byte(`{
  "schema_version": 1,
  "tool": "spotless-cli",
  "status": "PASS",
  "executed_count": 1,
  "violation_files": [],
  "error_files": [],
  "reason": "all_files_formatted"
}`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}}
		res := RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "spotless",
			JarPath: jar, FormatterXML: formatter, Files: []string{relPath},
		})
		if res.Status != verdict.StatusPass || res.ExecutedCount != 1 {
			t.Fatalf("unexpected PASS result: %+v", res)
		}
		if strings.TrimSpace(listContent) != relPath {
			t.Fatalf("files-from list must contain exact path, got %q", listContent)
		}
		mode, ok := argPrefix(argsSeen, "--mode=")
		if !ok || mode != "check" {
			t.Fatalf("spotless must run in check-only mode, args=%v", argsSeen)
		}
		if _, ok := argPrefix(argsSeen, "--repo-root="); !ok {
			t.Fatalf("args missing repo-root: %v", argsSeen)
		}
		if _, ok := argPrefix(argsSeen, "--formatter-xml="); !ok {
			t.Fatalf("args missing formatter-xml: %v", argsSeen)
		}
	})

	t.Run("violation report", func(t *testing.T) {
		repo, jre, jar, formatter := setupSpotless(t, relPath)
		_ = os.WriteFile(filepath.Join(repo, relPath), []byte("package x;\n// "+sourceMarker+"\n"), 0o644)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath, _ := argPrefix(spec.Args, "--report=")
			b, _ := json.Marshal(map[string]any{
				"schema_version": 1, "tool": "spotless-cli", "status": "VIOLATION", "executed_count": 1,
				"violation_files": []string{relPath}, "error_files": []string{}, "reason": "formatting_violations_detected",
			})
			_ = os.WriteFile(reportPath, b, 0o600)
			return executil.Result{ExitCode: 1}, nil
		}}
		res := RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "spotless",
			JarPath: jar, FormatterXML: formatter, Files: []string{relPath},
		})
		if res.Status != verdict.StatusViolation || len(res.Findings) != 1 || res.Findings[0].File != relPath {
			t.Fatalf("unexpected VIOLATION result: %+v", res)
		}
		b, _ := json.Marshal(res)
		mustNotContain(t, "spotless result", string(b), sourceMarker)
	})

	t.Run("error report maps to ERROR", func(t *testing.T) {
		repo, jre, jar, formatter := setupSpotless(t, relPath)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath, _ := argPrefix(spec.Args, "--report=")
			_ = os.WriteFile(reportPath, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"ERROR","executed_count":0,"violation_files":[],"error_files":["`+relPath+`"],"reason":"invalid_utf8"}`), 0o600)
			return executil.Result{ExitCode: 2}, nil
		}}
		res := RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "spotless",
			JarPath: jar, FormatterXML: formatter, Files: []string{relPath},
		})
		if res.Status != verdict.StatusError || res.Reason != "spotless_error_invalid_utf8" {
			t.Fatalf("unexpected ERROR result: %+v", res)
		}
	})

	t.Run("corrupt json missing report mismatch unknown field bad path", func(t *testing.T) {
		cases := []struct {
			name   string
			rc     int
			report string
			want   string
		}{
			{"corrupt json", 0, `{"schema_version":1,`, "spotless_report_invalid"},
			{"missing report", 0, "", "spotless_report_missing"},
			{"status rc mismatch", 0, `{"schema_version":1,"tool":"spotless-cli","status":"VIOLATION","executed_count":1,"violation_files":["a.java"],"error_files":[],"reason":"x"}`, "spotless_report_mismatch"},
			{"unknown field", 0, `{"schema_version":1,"tool":"spotless-cli","status":"PASS","executed_count":1,"violation_files":[],"error_files":[],"reason":"ok","extra":true}`, "spotless_report_invalid"},
			{"null field", 0, `{"schema_version":1,"tool":"spotless-cli","status":"PASS","executed_count":1,"violation_files":[],"error_files":[],"reason":null}`, "spotless_report_invalid"},
			{"bad report path", 1, `{"schema_version":1,"tool":"spotless-cli","status":"VIOLATION","executed_count":1,"violation_files":["../evil.java"],"error_files":[],"reason":"x"}`, "spotless_report_invalid_path"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, jre, jar, formatter := setupSpotless(t, relPath)
				runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
					if tc.report != "" {
						reportPath, _ := argPrefix(spec.Args, "--report=")
						_ = os.WriteFile(reportPath, []byte(tc.report), 0o600)
					}
					return executil.Result{ExitCode: tc.rc}, nil
				}}
				res := RunSpotless(ctx, SpotlessOptions{
					Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "spotless",
					JarPath: jar, FormatterXML: formatter, Files: []string{relPath},
				})
				if res.Status != verdict.StatusError || res.Reason != tc.want {
					t.Fatalf("expected ERROR %s, got %+v", tc.want, res)
				}
			})
		}
	})

	t.Run("empty list passes without running", func(t *testing.T) {
		repo, jre, jar, formatter := setupSpotless(t, relPath)
		runner := &fakeRunner{}
		res := RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			JarPath: jar, FormatterXML: formatter, Files: nil,
		})
		if res.Status != verdict.StatusPass || res.Reason != "spotless_no_java_files" || len(runner.specs) != 0 {
			t.Fatalf("empty list must PASS without invocation: %+v specs=%d", res, len(runner.specs))
		}
	})

	t.Run("uncovered preconditions", func(t *testing.T) {
		repo, jre, jar, formatter := setupSpotless(t, relPath)
		cases := []struct {
			name   string
			mutate func(*SpotlessOptions)
			want   string
		}{
			{"missing jre", func(o *SpotlessOptions) { o.JRE21Home = filepath.Join(t.TempDir(), "missing") }, ReasonRunnerJDKMissing},
			{"missing jar", func(o *SpotlessOptions) { o.JarPath = "" }, ReasonSpotlessJarMissing},
			{"missing formatter", func(o *SpotlessOptions) { o.FormatterXML = "" }, ReasonSpotlessFormatterMiss},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &fakeRunner{}
				opts := SpotlessOptions{
					Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
					JarPath: jar, FormatterXML: formatter, Files: []string{relPath},
				}
				tc.mutate(&opts)
				res := RunSpotless(ctx, opts)
				if res.Status != verdict.StatusUncovered || res.Reason != tc.want {
					t.Fatalf("expected UNCOVERED %s, got %+v", tc.want, res)
				}
				if len(runner.specs) != 0 {
					t.Fatal("precondition failure must not execute tool")
				}
			})
		}
	})

	t.Run("unsafe inputs and timeout", func(t *testing.T) {
		repo, jre, jar, formatter := setupSpotless(t, relPath)
		runner := &fakeRunner{}
		res := RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			JarPath: jar, FormatterXML: formatter, Files: []string{"../escape.java"},
		})
		if res.Status != verdict.StatusError || res.Reason != "spotless_input_unsafe_path" {
			t.Fatalf("traversal input must ERROR, got %+v", res)
		}
		linkDir := filepath.Join(repo, "src", "main", "java", "linkdir")
		if err := os.Symlink(t.TempDir(), linkDir); err != nil {
			t.Fatal(err)
		}
		res = RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			JarPath: jar, FormatterXML: formatter, Files: []string{"src/main/java/linkdir/Foo.java"},
		})
		if res.Status != verdict.StatusError || res.Reason != "spotless_input_symlink_forbidden" {
			t.Fatalf("symlink input must ERROR, got %+v", res)
		}
		timeoutRunner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			return executil.Result{ExitCode: -1, TimedOut: true}, context.DeadlineExceeded
		}}
		res = RunSpotless(ctx, SpotlessOptions{
			Common: Common{Runner: timeoutRunner, JRE21Home: jre}, RepoRoot: repo,
			JarPath: jar, FormatterXML: formatter, Files: []string{relPath},
		})
		if res.Status != verdict.StatusError || res.Reason != "spotless_timeout" {
			t.Fatalf("timeout must ERROR, got %+v", res)
		}
	})
}

func setupArchUnit(t *testing.T) (repo, jre, jar, config, classes, baseline string) {
	t.Helper()
	repo = t.TempDir()
	classes = filepath.Join(repo, "core", "target", "classes")
	writeFile(t, filepath.Join(classes, "com", "example", "App.class"), "classbytes", 0o644)
	config = writeFile(t, filepath.Join(repo, ".xiezhi", "archunit-config.json"), `{"schema_version":1,"base_package":"com.example"}`, 0o644)
	baseline = filepath.Join(repo, ".xiezhi", "archunit-baseline")
	writeFile(t, filepath.Join(baseline, "domain_forbidden_dependency.txt"), "# baseline\n", 0o644)
	jre = makeFakeJRE(t, "JAVA_VERSION=\"21.0.8\"\n")
	jar = writeFile(t, filepath.Join(t.TempDir(), "archunit-runner.jar"), "jarbytes", 0o644)
	return
}

func TestArchUnitStates(t *testing.T) {
	ctx := context.Background()
	const configMarker = "SYNTHETIC_CONFIG_MARKER_ARCH_999"

	makeReport := func(status string, executed int64, violations, shards []map[string]string, reason string) string {
		vs := make([]map[string]any, 0, len(violations))
		for _, v := range violations {
			vs = append(vs, map[string]any{"rule_id": v["rule_id"], "message": v["message"]})
		}
		sh := make([]string, 0)
		for _, s := range shards {
			sh = append(sh, s["rule_id"])
		}
		b, _ := json.Marshal(map[string]any{
			"schema_version": 1, "tool": "archunit-runner", "status": status, "executed_count": executed,
			"violations": vs, "missing_shards": sh, "reason": reason,
		})
		return string(b)
	}

	t.Run("clean pass", func(t *testing.T) {
		repo, jre, jar, config, classes, baseline := setupArchUnit(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if got, _ := envValue(spec.Env, "JAVA_HOME"); got != jre {
				t.Fatalf("JAVA_HOME mismatch: %q", got)
			}
			classesArg, _ := argPrefix(spec.Args, "--classes=")
			if classesArg != classes {
				t.Fatalf("classes arg mismatch: %q", classesArg)
			}
			if b, ok := argPrefix(spec.Args, "--baseline-dir="); !ok || b != baseline {
				t.Fatalf("baseline arg missing/mismatch: %v", spec.Args)
			}
			reportPath, _ := argPrefix(spec.Args, "--report=")
			_ = os.WriteFile(reportPath, []byte(makeReport("PASS", 4, nil, nil, "all_rules_passed")), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}}
		res := RunArchUnit(ctx, ArchUnitOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "archunit",
			JarPath: jar, ClassesDirs: []string{"core/target/classes"}, ConfigPath: config, BaselineDir: baseline,
		})
		if res.Status != verdict.StatusPass || res.ExecutedCount != 4 || res.Reason != "all_rules_passed" {
			t.Fatalf("unexpected PASS result: %+v", res)
		}
	})

	t.Run("violations map to findings", func(t *testing.T) {
		repo, jre, jar, config, classes, _ := setupArchUnit(t)
		_ = os.WriteFile(config, []byte(`{"schema_version":1,"base_package":"com.example","marker":"`+configMarker+`"}`), 0o644)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath, _ := argPrefix(spec.Args, "--report=")
			_ = os.WriteFile(reportPath, []byte(makeReport("VIOLATION", 4,
				[]map[string]string{{"rule_id": "domain_forbidden_dependency", "message": "com.example.app.domain.BadOrder -> com.example.app.service.OrderService"}},
				nil, "violations_detected")), 0o600)
			return executil.Result{ExitCode: 1}, nil
		}}
		res := RunArchUnit(ctx, ArchUnitOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "archunit",
			JarPath: jar, ClassesDirs: []string{classes}, ConfigPath: config,
		})
		if res.Status != verdict.StatusViolation || res.ExecutedCount != 4 || len(res.Findings) != 1 ||
			res.Findings[0].RuleID != "domain_forbidden_dependency" || !strings.Contains(res.Findings[0].Message, "BadOrder") {
			t.Fatalf("unexpected VIOLATION result: %+v", res)
		}
		b, _ := json.Marshal(res)
		mustNotContain(t, "archunit result", string(b), configMarker)
	})

	t.Run("executed zero and missing shards are UNCOVERED", func(t *testing.T) {
		cases := []struct {
			name     string
			rc       int
			report   string
			want     string
			wantExec int64
			shards   int
		}{
			{"executed zero pass", 0, makeReport("PASS", 0, nil, nil, "all_rules_passed"), "archunit_zero_executed", 0, 0},
			{"executed zero uncovered", 3, makeReport("UNCOVERED", 0, nil, nil, "classes_dir_empty"), "archunit_zero_executed", 0, 0},
			{"zero scope uncovered keeps executed count", 3, makeReport("UNCOVERED", 4, nil, nil, "no_classes_in_rule_scope"), "archunit_no_classes_in_rule_scope", 4, 0},
			{"missing shards", 3, makeReport("UNCOVERED", 4, nil, []map[string]string{{"rule_id": "domain_forbidden_dependency"}, {"rule_id": "package_cycle"}}, "missing_baseline_shards"), "archunit_missing_baseline_shards", 4, 2},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, jre, jar, config, classes, _ := setupArchUnit(t)
				runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
					reportPath, _ := argPrefix(spec.Args, "--report=")
					_ = os.WriteFile(reportPath, []byte(tc.report), 0o600)
					return executil.Result{ExitCode: tc.rc}, nil
				}}
				res := RunArchUnit(ctx, ArchUnitOptions{
					Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "archunit",
					JarPath: jar, ClassesDirs: []string{classes}, ConfigPath: config,
				})
				if res.Status != verdict.StatusUncovered || res.Reason != tc.want || res.ExecutedCount != tc.wantExec || len(res.MissingShards) != tc.shards {
					t.Fatalf("expected UNCOVERED %s exec=%d shards=%d, got %+v", tc.want, tc.wantExec, tc.shards, res)
				}
			})
		}
	})

	t.Run("uncovered preconditions", func(t *testing.T) {
		repo, jre, jar, config, classes, _ := setupArchUnit(t)
		cases := []struct {
			name   string
			mutate func(*ArchUnitOptions)
			want   string
		}{
			{"compile failed", func(o *ArchUnitOptions) { o.CompileStatus = CompileFailed }, ReasonUpstreamCompileFailed},
			{"missing jre", func(o *ArchUnitOptions) { o.JRE21Home = filepath.Join(t.TempDir(), "missing") }, ReasonRunnerJDKMissing},
			{"missing jar", func(o *ArchUnitOptions) { o.JarPath = "" }, ReasonArchUnitJarMissing},
			{"missing config", func(o *ArchUnitOptions) { o.ConfigPath = "" }, ReasonArchUnitConfigMissing},
			{"missing classes", func(o *ArchUnitOptions) { o.ClassesDirs = nil }, ReasonArchUnitClassesMissing},
			{"missing baseline dir", func(o *ArchUnitOptions) { o.BaselineDir = "missing-baseline" }, ReasonArchUnitBaselineMissing},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &fakeRunner{}
				opts := ArchUnitOptions{
					Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "archunit",
					JarPath: jar, ClassesDirs: []string{classes}, ConfigPath: config,
				}
				tc.mutate(&opts)
				res := RunArchUnit(ctx, opts)
				if res.Status != verdict.StatusUncovered || res.Reason != tc.want {
					t.Fatalf("expected UNCOVERED %s, got %+v", tc.want, res)
				}
				if len(runner.specs) != 0 {
					t.Fatal("precondition failure must not execute tool")
				}
			})
		}
	})

	t.Run("empty classes dir and unsafe paths", func(t *testing.T) {
		repo, jre, jar, config, classes, _ := setupArchUnit(t)
		empty := filepath.Join(repo, "empty", "target", "classes")
		_ = os.MkdirAll(empty, 0o755)
		runner := &fakeRunner{}
		res := RunArchUnit(ctx, ArchUnitOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			JarPath: jar, ClassesDirs: []string{empty}, ConfigPath: config,
		})
		if res.Status != verdict.StatusUncovered || res.Reason != ReasonArchUnitClassesEmpty {
			t.Fatalf("empty classes dir must UNCOVERED, got %+v", res)
		}
		linkParent := filepath.Join(repo, "linkmod")
		if err := os.Symlink(filepath.Dir(classes), linkParent); err != nil {
			t.Fatal(err)
		}
		res = RunArchUnit(ctx, ArchUnitOptions{
			Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo,
			JarPath: jar, ClassesDirs: []string{"linkmod/classes"}, ConfigPath: config,
		})
		if res.Status != verdict.StatusError || res.Reason != "archunit_classes_symlink_forbidden" {
			t.Fatalf("symlink classes dir must ERROR, got %+v", res)
		}
	})

	t.Run("bad json mismatch missing report timeout", func(t *testing.T) {
		cases := []struct {
			name string
			fn   func(context.Context, executil.Spec) (executil.Result, error)
			want string
		}{
			{"corrupt json", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				p, _ := argPrefix(spec.Args, "--report=")
				_ = os.WriteFile(p, []byte(`{"schema_version":1,`), 0o600)
				return executil.Result{ExitCode: 0}, nil
			}, "archunit_report_invalid"},
			{"status rc mismatch", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				p, _ := argPrefix(spec.Args, "--report=")
				_ = os.WriteFile(p, []byte(makeReport("PASS", 4, nil, nil, "all_rules_passed")), 0o600)
				return executil.Result{ExitCode: 1}, nil
			}, "archunit_report_mismatch"},
			{"missing report", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				return executil.Result{ExitCode: 0}, nil
			}, "archunit_report_missing"},
			{"timeout", func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				return executil.Result{ExitCode: -1, TimedOut: true}, context.DeadlineExceeded
			}, "archunit_timeout"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				repo, jre, jar, config, classes, _ := setupArchUnit(t)
				runner := &fakeRunner{fn: tc.fn}
				res := RunArchUnit(ctx, ArchUnitOptions{
					Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, CheckID: "archunit",
					JarPath: jar, ClassesDirs: []string{classes}, ConfigPath: config,
				})
				if res.Status != verdict.StatusError || res.Reason != tc.want {
					t.Fatalf("expected ERROR %s, got %+v", tc.want, res)
				}
			})
		}
	})
}

func TestArchUnitV2RequiresCompleteRuleCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, coverage, config string
		status                 verdict.Status
	}{
		{"zero count", `{"package_cycle":5,"domain_forbidden_dependency":0}`, "", verdict.StatusUncovered},
		{"omitted rule", `{"package_cycle":5}`, "", verdict.StatusUncovered},
		{"null count", `{"package_cycle":null,"domain_forbidden_dependency":5}`, "", verdict.StatusError},
		{"all rules", `{"package_cycle":5,"domain_forbidden_dependency":4}`, "", verdict.StatusPass},
		{"only enabled rule", `{"package_cycle":5}`,
			`{"schema_version":1,"base_package":"com.example","forbidden_domain_imports":[]}`, verdict.StatusPass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, jre, jar, cfg, classes, _ := setupArchUnit(t)
			if tc.config != "" {
				writeFile(t, cfg, tc.config, 0o644)
			}
			runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
				report, _ := argPrefix(spec.Args, "--report=")
				data := `{"schema_version":2,"tool":"archunit-runner","status":"PASS","executed_count":5,"rule_coverage":` +
					tc.coverage + `,"violations":[],"missing_shards":[],"reason":"all_rules_passed"}`
				if err := os.WriteFile(report, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
				return executil.Result{ExitCode: 0}, nil
			}}
			r := RunArchUnit(context.Background(), ArchUnitOptions{Common: Common{Runner: runner, JRE21Home: jre}, RepoRoot: repo, JarPath: jar, ConfigPath: cfg, ClassesDirs: []string{classes}})
			if r.Status != tc.status || r.CoverageVerified != (tc.status == verdict.StatusPass) {
				t.Fatalf("coverage: %+v", r)
			}
		})
	}
}

func setupEnforcer(t *testing.T) (repo, buildBin, buildJDK string) {
	t.Helper()
	repo = t.TempDir()
	writeFile(t, filepath.Join(repo, "pom.xml"), `<project/>`, 0o644)
	buildBin = writeFile(t, filepath.Join(t.TempDir(), "bin", "mvn"), "#!/bin/sh\nexit 0\n", 0o755)
	buildJDK = filepath.Join(t.TempDir(), "jdk-21")
	writeFile(t, filepath.Join(buildJDK, "bin", "java"), "#!/bin/sh\nexit 0\n", 0o755)
	return
}

func TestEnforcerStates(t *testing.T) {
	ctx := context.Background()

	t.Run("pass confirms goal execution and isolates build JDK env", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		jreHome := makeFakeJRE(t, "JAVA_VERSION=\"21.0.8\"\n")
		t.Setenv("JAVA_HOME", jreHome)
		t.Setenv("XZHI_FORBIDDEN_ENV", "secret")
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if got, _ := envValue(spec.Env, "JAVA_HOME"); got != buildJDK {
				t.Fatalf("enforcer must use build JDK %q, got %q", buildJDK, got)
			}
			if _, ok := envValue(spec.Env, "XZHI_FORBIDDEN_ENV"); ok {
				t.Fatal("caller env leaked into enforcer child")
			}
			if spec.Dir != repo {
				t.Fatalf("enforcer must run at real aggregator root %q, got %q", repo, spec.Dir)
			}
			joined := strings.Join(spec.Args, " ")
			for _, want := range []string{"-o", "org.apache.maven.plugins:maven-enforcer-plugin:3.5.0:enforce", "-Drules=dependencyConvergence"} {
				if !strings.Contains(joined, want) {
					t.Fatalf("enforcer args missing %q: %v", want, spec.Args)
				}
			}
			out := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n" +
				"[INFO] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence passed\n" +
				"[INFO] BUILD SUCCESS\n"
			return executil.Result{Stdout: []byte(out), ExitCode: 0}, nil
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, MavenRepoLocal: t.TempDir(), Offline: true,
		})
		if res.Status != verdict.StatusPass || res.Reason != "enforcer_passed" || res.ExecutedCount != 1 {
			t.Fatalf("unexpected enforcer PASS: %+v", res)
		}
		// Process env must never be mutated.
		if os.Getenv("JAVA_HOME") != jreHome {
			t.Fatalf("process JAVA_HOME mutated to %q", os.Getenv("JAVA_HOME"))
		}
		if _, ok := envValue(runner.specs[0].Env, "MAVEN_OPTS"); ok {
			t.Fatal("interfering MAVEN_OPTS must not be passed")
		}
	})

	t.Run("dependency convergence violation extracts coordinates without full log", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		const logMarker = "FULL_BUILD_LOG_SHOULD_NOT_LEAK_123"
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			out := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ conflict ---\n" +
				"[ERROR] Failed to execute goal org.apache.maven.plugins:maven-enforcer-plugin:3.5.0:enforce (default-cli) on project conflict:\n" +
				"[ERROR] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence failed with message:\n" +
				"[ERROR] Failed while enforcing releasability.\n" +
				"[ERROR] \n" +
				"[ERROR] Dependency convergence error for org.slf4j:slf4j-api:jar:1.7.36 paths to dependency are:\n" +
				"[ERROR] +-com.example:conflict:jar:1.0\n" +
				"[ERROR]   +-org.slf4j:slf4j-api:jar:1.7.36:compile\n" +
				"[ERROR] and\n" +
				"[ERROR] +-com.example:conflict:jar:1.0\n" +
				"[ERROR]   +-org.slf4j:slf4j-nop:jar:2.0.12:compile\n" +
				"[ERROR]     +-org.slf4j:slf4j-api:jar:2.0.12:compile\n" +
				"[ERROR] " + logMarker + "\n" +
				"[ERROR] To see the full stack trace of the errors, re-run Maven with the -e switch.\n" +
				"[INFO] BUILD FAILURE\n"
			return executil.Result{Stdout: []byte(out), ExitCode: 1}, nil
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusViolation || res.Reason != "enforcer_violations_found" {
			t.Fatalf("expected enforcer VIOLATION, got %+v", res)
		}
		joined := ""
		for _, f := range res.Findings {
			joined += f.RuleID + " " + f.Message + "\n"
		}
		for _, want := range []string{"org.slf4j:slf4j-api:1.7.36", "org.slf4j:slf4j-api:2.0.12"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("expected coordinate %q in findings, got %q", want, joined)
			}
		}
		b, _ := json.Marshal(res)
		s := string(b)
		mustNotContain(t, "enforcer result", s, logMarker)
		mustNotContain(t, "enforcer result", s, "To see the full stack trace")
	})

	t.Run("skip is never pass", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			out := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n" +
				"[INFO] Skipping Rule Enforcement.\n" +
				"[INFO] BUILD SUCCESS\n"
			return executil.Result{Stdout: []byte(out), ExitCode: 0}, nil
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusUncovered || res.Reason != "enforcer_skipped" {
			t.Fatalf("skip must be UNCOVERED (never PASS), got %+v", res)
		}
	})

	t.Run("truncated output is fail-closed unless explicit violation captured", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		passLikeOutput := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n" +
			"[INFO] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence passed\n"
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			return executil.Result{Stdout: []byte(passLikeOutput), ExitCode: 0, StdoutTruncated: true}, nil
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusError || res.Reason != "enforcer_output_truncated" {
			t.Fatalf("truncated output must be ERROR enforcer_output_truncated, got %+v", res)
		}

		violationOutput := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n" +
			"[ERROR] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence failed with message:\n" +
			"[ERROR] Dependency convergence error for org.slf4j:slf4j-api:jar:1.7.36 paths to dependency are:\n"
		runner.fn = func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			return executil.Result{Stdout: []byte(violationOutput), ExitCode: 1, StderrTruncated: true}, nil
		}
		res = RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusViolation {
			t.Fatalf("truncated output with explicit violation must map VIOLATION, got %+v", res)
		}
	})

	t.Run("dotdot build jdk and repo local rejected", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		dotdotJDK := filepath.Dir(buildJDK) + string(os.PathSeparator) + "sub" +
			string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(buildJDK)
		runner := &fakeRunner{}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: dotdotJDK, Offline: true,
		})
		if res.Status != verdict.StatusError || res.Reason != "enforcer_build_jdk_unsafe_path" || len(runner.specs) != 0 {
			t.Fatalf("dotdot build JDK must be rejected without execution, got %+v", res)
		}
		dotdotRepoLocal := filepath.Dir(repo) + string(os.PathSeparator) + "sub" +
			string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(repo)
		res = RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, MavenRepoLocal: dotdotRepoLocal, Offline: true,
		})
		if res.Status != verdict.StatusError || res.Reason != "enforcer_maven_repo_invalid" || len(runner.specs) != 0 {
			t.Fatalf("dotdot maven repo local must be rejected, got %+v", res)
		}
	})

	t.Run("rc0 without rule confirmation is ERROR", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			return executil.Result{Stdout: []byte("[INFO] BUILD SUCCESS\n"), ExitCode: 0}, nil
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusError || res.Reason != "enforcer_goal_not_confirmed" {
			t.Fatalf("unconfirmed goal must be ERROR, got %+v", res)
		}
	})

	t.Run("offline missing plugin and generic build failure", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		cases := []struct {
			name string
			out  string
			want string
			st   verdict.Status
		}{
			{"offline missing plugin", "[ERROR] Plugin org.apache.maven.plugins:maven-enforcer-plugin:3.5.0 or one of its dependencies could not be resolved:\n[ERROR] Cannot access central in offline mode and the artifact has not been downloaded from it before.\n", ReasonEnforcerPluginOffline, verdict.StatusUncovered},
			{"generic build failure", "[ERROR] COMPILATION ERROR : something broke\n", "enforcer_build_failed", verdict.StatusError},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
					return executil.Result{Stdout: []byte(tc.out), ExitCode: 1}, nil
				}}
				res := RunEnforcer(ctx, EnforcerOptions{
					Runner: runner, RepoRoot: repo, CheckID: "enforcer",
					BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
				})
				if res.Status != tc.st || res.Reason != tc.want {
					t.Fatalf("expected %s/%s, got %+v", tc.st, tc.want, res)
				}
			})
		}
	})

	t.Run("uncovered preconditions and timeout", func(t *testing.T) {
		repo, buildBin, buildJDK := setupEnforcer(t)
		cases := []struct {
			name   string
			mutate func(*EnforcerOptions)
			want   string
		}{
			{"missing pom", func(o *EnforcerOptions) { o.RepoRoot = t.TempDir() }, ReasonEnforcerPomMissing},
			{"missing build bin", func(o *EnforcerOptions) { o.BuildBin = "" }, ReasonEnforcerToolMissing},
			{"missing build jdk", func(o *EnforcerOptions) { o.BuildJDKHome = "" }, ReasonEnforcerJDKMissing},
			{"missing build jdk java", func(o *EnforcerOptions) { o.BuildJDKHome = t.TempDir() }, ReasonEnforcerJDKMissing},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				runner := &fakeRunner{}
				opts := EnforcerOptions{
					Runner: runner, RepoRoot: repo, CheckID: "enforcer",
					BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
				}
				tc.mutate(&opts)
				res := RunEnforcer(ctx, opts)
				if res.Status != verdict.StatusUncovered || res.Reason != tc.want {
					t.Fatalf("expected UNCOVERED %s, got %+v", tc.want, res)
				}
				if len(runner.specs) != 0 {
					t.Fatal("precondition failure must not execute Maven")
				}
			})
		}
		timeoutRunner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			return executil.Result{ExitCode: -1, TimedOut: true}, context.DeadlineExceeded
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: timeoutRunner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusError || res.Reason != "enforcer_timeout" {
			t.Fatalf("timeout must ERROR, got %+v", res)
		}
	})

	t.Run("mvnd isolation env", func(t *testing.T) {
		repo, _, buildJDK := setupEnforcer(t)
		mvndBin := writeFile(t, filepath.Join(t.TempDir(), "mvnd"), "#!/bin/sh\nexit 0\n", 0o755)
		runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if len(spec.Args) == 1 && spec.Args[0] == "--stop" {
				return executil.Result{ExitCode: 0}, nil
			}
			if v, ok := envValue(spec.Env, "MVND_OPTS"); !ok || !strings.Contains(v, "user.home=") {
				t.Fatalf("mvnd must isolate user home, env=%v", spec.Env)
			}
			out := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n" +
				"[INFO] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence passed\n"
			return executil.Result{Stdout: []byte(out), ExitCode: 0}, nil
		}}
		res := RunEnforcer(ctx, EnforcerOptions{
			Runner: runner, RepoRoot: repo, CheckID: "enforcer",
			BuildBin: mvndBin, BuildJDKHome: buildJDK, Offline: true,
		})
		if res.Status != verdict.StatusPass {
			t.Fatalf("expected PASS, got %+v", res)
		}
		if len(runner.specs) != 2 {
			t.Fatalf("expected enforce + mvnd --stop invocations, got %d", len(runner.specs))
		}
		mainSpec := runner.specs[0]
		hasHomeArg := false
		for _, a := range mainSpec.Args {
			if strings.HasPrefix(a, "-Duser.home=") {
				hasHomeArg = true
			}
		}
		if !hasHomeArg {
			t.Fatalf("mvnd main invocation must isolate user.home arg: %v", mainSpec.Args)
		}
		stopSpec := runner.specs[1]
		if stopSpec.Path != mvndBin || len(stopSpec.Args) < 2 || stopSpec.Args[len(stopSpec.Args)-1] != "--stop" ||
			!strings.HasPrefix(stopSpec.Args[0], "-Duser.home=") || stopSpec.Dir != repo {
			t.Fatalf("unexpected mvnd stop invocation: %+v", stopSpec)
		}
		for _, envWant := range []string{"MVND_OPTS=", "JAVA_HOME=" + buildJDK} {
			found := false
			for _, e := range stopSpec.Env {
				if strings.HasPrefix(e, envWant) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("mvnd --stop must reuse main env, missing %q in %v", envWant, stopSpec.Env)
			}
		}
	})
}

func TestRunCompile(t *testing.T) {
	ctx := context.Background()
	repo, buildBin, buildJDK := setupEnforcer(t)
	if res := RunCompile(ctx, CompileOptions{}); res.Status != CompileFailed || res.Reason != ReasonCompileToolMissing {
		t.Fatalf("missing tools must fail compile, got %+v", res)
	}
	runner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		if got, _ := envValue(spec.Env, "JAVA_HOME"); got != buildJDK {
			t.Fatalf("compile JAVA_HOME mismatch: %q", got)
		}
		joined := strings.Join(spec.Args, " ")
		if !strings.Contains(joined, "compile") || !strings.Contains(joined, "-o") {
			t.Fatalf("compile args unexpected: %v", spec.Args)
		}
		return executil.Result{ExitCode: 0}, nil
	}}
	res := RunCompile(ctx, CompileOptions{
		Runner: runner, RepoRoot: repo, BuildBin: buildBin, BuildJDKHome: buildJDK,
		MavenRepoLocal: t.TempDir(), Offline: true,
	})
	if res.Status != CompilePassed {
		t.Fatalf("expected CompilePassed, got %+v", res)
	}
	failRunner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: 1}, nil
	}}
	res = RunCompile(ctx, CompileOptions{
		Runner: failRunner, RepoRoot: repo, BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
	})
	if res.Status != CompileFailed || res.Reason != ReasonCompileFailed {
		t.Fatalf("expected CompileFailed, got %+v", res)
	}
	timeoutRunner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: -1, TimedOut: true}, context.DeadlineExceeded
	}}
	res = RunCompile(ctx, CompileOptions{
		Runner: timeoutRunner, RepoRoot: repo, BuildBin: buildBin, BuildJDKHome: buildJDK, Offline: true,
	})
	if res.Status != CompileFailed || res.Reason != ReasonCompileTimeout {
		t.Fatalf("expected CompileFailed timeout, got %+v", res)
	}

	// Raw `..` paths must be rejected before any invocation.
	for _, tc := range []struct {
		name   string
		mutate func(*CompileOptions)
	}{
		{"dotdot build bin", func(o *CompileOptions) {
			o.BuildBin = filepath.Dir(filepath.Dir(buildBin)) + string(os.PathSeparator) + "sub" +
				string(os.PathSeparator) + ".." + string(os.PathSeparator) + "bin" +
				string(os.PathSeparator) + filepath.Base(buildBin)
		}},
		{"dotdot build jdk", func(o *CompileOptions) {
			o.BuildJDKHome = filepath.Dir(buildJDK) + string(os.PathSeparator) + "sub" +
				string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(buildJDK)
		}},
		{"dotdot maven repo", func(o *CompileOptions) {
			o.MavenRepoLocal = filepath.Dir(repo) + string(os.PathSeparator) + "sub" +
				string(os.PathSeparator) + ".." + string(os.PathSeparator) + filepath.Base(repo)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &fakeRunner{}
			opts := CompileOptions{
				Runner: r, RepoRoot: repo, BuildBin: buildBin, BuildJDKHome: buildJDK,
				MavenRepoLocal: t.TempDir(), Offline: true,
			}
			tc.mutate(&opts)
			res := RunCompile(ctx, opts)
			if res.Status != CompileFailed || len(r.specs) != 0 {
				t.Fatalf("dotdot compile path must be rejected without execution, got %+v specs=%d", res, len(r.specs))
			}
		})
	}

	// mvnd compile must stop its isolated daemon with the same env before temp cleanup.
	mvndBin := writeFile(t, filepath.Join(t.TempDir(), "mvnd"), "#!/bin/sh\nexit 0\n", 0o755)
	mvndRunner := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		if len(spec.Args) == 1 && spec.Args[0] == "--stop" {
			return executil.Result{ExitCode: 0}, nil
		}
		if v, ok := envValue(spec.Env, "MVND_OPTS"); !ok || !strings.Contains(v, "user.home=") {
			t.Fatalf("mvnd compile must isolate user home, env=%v", spec.Env)
		}
		return executil.Result{ExitCode: 0}, nil
	}}
	res = RunCompile(ctx, CompileOptions{
		Runner: mvndRunner, RepoRoot: repo, BuildBin: mvndBin, BuildJDKHome: buildJDK, Offline: true,
	})
	if res.Status != CompilePassed || len(mvndRunner.specs) != 2 {
		t.Fatalf("mvnd compile expected pass + stop, got %+v specs=%d", res, len(mvndRunner.specs))
	}
	stopSpec := mvndRunner.specs[1]
	if len(stopSpec.Args) < 2 || stopSpec.Args[len(stopSpec.Args)-1] != "--stop" ||
		!strings.HasPrefix(stopSpec.Args[0], "-Duser.home=") || stopSpec.Dir != repo {
		t.Fatalf("unexpected mvnd compile stop invocation: %+v", stopSpec)
	}
	hasCompileHome := false
	for _, a := range mvndRunner.specs[0].Args {
		if strings.HasPrefix(a, "-Duser.home=") {
			hasCompileHome = true
		}
	}
	if !hasCompileHome {
		t.Fatalf("mvnd compile must isolate user.home arg: %v", mvndRunner.specs[0].Args)
	}
	foundEnv := false
	for _, e := range stopSpec.Env {
		if strings.HasPrefix(e, "MVND_OPTS=") {
			foundEnv = true
			break
		}
	}
	if !foundEnv {
		t.Fatalf("mvnd compile --stop must reuse MVND_OPTS env, got %v", stopSpec.Env)
	}
}

func TestPathSafetyPrimitives(t *testing.T) {
	dir := t.TempDir()
	file := writeFile(t, filepath.Join(dir, "f.txt"), "x", 0o644)
	if err := VerifyFile(file, false); err != nil {
		t.Fatalf("valid file rejected: %v", err)
	}
	if err := VerifyFile("relative/path", false); !errors.Is(err, ErrPathInvalid) {
		t.Fatalf("relative path must be ErrPathInvalid, got %v", err)
	}
	if err := VerifyFile("/tmp/../etc/passwd", false); !errors.Is(err, ErrPathInvalid) {
		t.Fatalf("dotdot path must be ErrPathInvalid, got %v", err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if err := VerifyFile(link, false); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink must be ErrSymlink, got %v", err)
	}
	repo := t.TempDir()
	writeFile(t, filepath.Join(repo, "sub", "A.java"), "class A {}", 0o644)
	if _, rel, err := resolveWithinRepo(repo, "sub/A.java", false); err != nil || rel != "sub/A.java" {
		t.Fatalf("valid repo relative failed: rel=%q err=%v", rel, err)
	}
	if _, _, err := resolveWithinRepo(repo, "../escape.java", false); !errors.Is(err, ErrPathInvalid) {
		t.Fatalf("traversal must be rejected, got %v", err)
	}
	linkDir := filepath.Join(repo, "linkdir")
	if err := os.Symlink(t.TempDir(), linkDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveWithinRepo(repo, "linkdir/A.java", false); !errors.Is(err, ErrSymlink) {
		t.Fatalf("symlink component must be rejected, got %v", err)
	}
	// Busy loop guard: DefaultEnforcerTO is a positive sanity bound for tests.
	if DefaultEnforcerTO <= time.Second {
		t.Fatal("timeout constants must be positive")
	}
}
