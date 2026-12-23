package fixcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"xiezhi/internal/executil"
	"xiezhi/internal/verdict"
)

type fakeRunner struct {
	calls []executil.Spec
	fn    func(ctx context.Context, spec executil.Spec) (executil.Result, error)
}

func (f *fakeRunner) Run(ctx context.Context, spec executil.Spec) (executil.Result, error) {
	f.calls = append(f.calls, spec)
	if f.fn != nil {
		return f.fn(ctx, spec)
	}
	return executil.Result{ExitCode: 0}, nil
}

type fixFixture struct {
	root         string
	repo         string
	jreHome      string
	javaBin      string
	spotlessJar  string
	formatterXML string
	manifestPath string
	javaSHA      string
	jarSHA       string
}

func newFixture(t *testing.T) fixFixture {
	t.Helper()
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	repo := filepath.Join(realRoot, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "src", "main", "java", "com", "example"), 0o755); err != nil {
		t.Fatal(err)
	}
	jreHome := filepath.Join(realRoot, "jre21")
	if err := os.MkdirAll(filepath.Join(jreHome, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	javaData := []byte("#!/bin/sh\nexit 0\n")
	javaBin := filepath.Join(jreHome, "bin", "java")
	if err := os.WriteFile(javaBin, javaData, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jreHome, "release"), []byte("JAVA_VERSION=\"21.0.8\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jarData := []byte("fake-spotless-jar-bytes")
	spotlessJar := filepath.Join(realRoot, "spotless-cli.jar")
	if err := os.WriteFile(spotlessJar, jarData, 0o644); err != nil {
		t.Fatal(err)
	}
	formatterXML := filepath.Join(realRoot, "eclipse-formatter.xml")
	if err := os.WriteFile(formatterXML, []byte("<profiles/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	javaSum := sha256.Sum256(javaData)
	jarSum := sha256.Sum256(jarData)
	javaSHA := hex.EncodeToString(javaSum[:])
	jarSHA := hex.EncodeToString(jarSum[:])

	manifestPath := filepath.Join(realRoot, "manifest.json")
	manifestJSON := map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"rule_runner_jdk": map[string]string{
				"version": "21.0.8",
				"path":    javaBin,
				"sha256":  javaSHA,
			},
			"spotless_cli": map[string]string{
				"version": "3.1.1",
				"path":    spotlessJar,
				"sha256":  jarSHA,
			},
		},
	}
	mb, _ := json.Marshal(manifestJSON)
	if err := os.WriteFile(manifestPath, mb, 0o600); err != nil {
		t.Fatal(err)
	}
	return fixFixture{
		root:         realRoot,
		repo:         repo,
		jreHome:      jreHome,
		javaBin:      javaBin,
		spotlessJar:  spotlessJar,
		formatterXML: formatterXML,
		manifestPath: manifestPath,
		javaSHA:      javaSHA,
		jarSHA:       jarSHA,
	}
}

func writeJavaFile(t *testing.T, repo, rel, content string) string {
	t.Helper()
	abs := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return abs
}

func extractArgValue(args []string, prefix string) string {
	for _, a := range args {
		if strings.HasPrefix(a, prefix) {
			return strings.TrimPrefix(a, prefix)
		}
	}
	return ""
}

func writeSpotlessReport(t *testing.T, path string, status string, executed int64, viols, errs []string, reason string) {
	t.Helper()
	rep := map[string]any{
		"schema_version":  1,
		"tool":            "spotless-cli",
		"status":          status,
		"executed_count":  executed,
		"violation_files": viols,
		"error_files":     errs,
		"reason":          reason,
	}
	b, _ := json.Marshal(rep)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func sha256File(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestDryRunDefaultZeroWritesAndNoSourceEcho(t *testing.T) {
	fx := newFixture(t)
	secretLine := "SECRET_JAVA_SOURCE_LINE_987654"
	rel := "src/main/java/com/example/Bad.java"
	abs := writeJavaFile(t, fx.repo, rel, "class Bad { String s = \""+secretLine+"\"; }\n")
	before := sha256File(t, abs)

	fr := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			mode := extractArgValue(spec.Args, "--mode=")
			if mode != "check" {
				t.Fatalf("dry-run must only invoke --mode=check, got %q", mode)
			}
			// Verify isolated JAVA_HOME is injected without mutating process env.
			foundJH := false
			for _, e := range spec.Env {
				if e == "JAVA_HOME="+fx.jreHome {
					foundJH = true
				}
			}
			if !foundJH {
				t.Fatalf("expected isolated JAVA_HOME=%s in child env %v", fx.jreHome, spec.Env)
			}
			reportPath := extractArgValue(spec.Args, "--report=")
			writeSpotlessReport(t, reportPath, "VIOLATION", 1, []string{rel}, []string{}, "formatting_violations_detected")
			return executil.Result{ExitCode: 1, Stdout: []byte(secretLine), Stderr: []byte(secretLine)}, nil
		},
	}

	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Mode != ModeDryRun || res.Status != verdict.StatusViolation || res.ExitCode != 1 {
		t.Fatalf("expected dry-run VIOLATION/1, got %+v", res)
	}
	if res.PendingCount != 1 || res.AppliedCount != 0 || res.CleanCount != 0 {
		t.Fatalf("unexpected counts: %+v", res)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("expected exactly 1 spotless check call, got %d", len(fr.calls))
	}
	if sha256File(t, abs) != before {
		t.Fatal("dry-run modified target file")
	}
	outText := string(res.JSON()) + res.Human()
	if strings.Contains(outText, secretLine) {
		t.Fatalf("output leaked source text or tool output: %s", outText)
	}
}

func TestApplyOnlyFormatsPendingSubset(t *testing.T) {
	fx := newFixture(t)
	badRel := "src/main/java/com/example/Bad.java"
	cleanRel := "src/main/java/com/example/Clean.java"
	untouchedRel := "src/main/java/com/example/Untouched.java"
	badAbs := writeJavaFile(t, fx.repo, badRel, "class Bad{int a=1;}\n")
	cleanAbs := writeJavaFile(t, fx.repo, cleanRel, "class Clean {\n}\n")
	untouchedAbs := writeJavaFile(t, fx.repo, untouchedRel, "class Untouched{int b=2;}\n")
	cleanBefore := sha256File(t, cleanAbs)
	untouchedBefore := sha256File(t, untouchedAbs)

	fr := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			mode := extractArgValue(spec.Args, "--mode=")
			listPath := extractArgValue(spec.Args, "--files-from=")
			reportPath := extractArgValue(spec.Args, "--report=")
			listBytes, err := os.ReadFile(listPath)
			if err != nil {
				t.Fatal(err)
			}
			listed := strings.TrimSpace(string(listBytes))
			if mode == "check" {
				writeSpotlessReport(t, reportPath, "VIOLATION", 2, []string{badRel}, []string{}, "formatting_violations_detected")
				return executil.Result{ExitCode: 1}, nil
			}
			if mode == "apply" {
				if listed != badRel {
					t.Fatalf("apply must only receive pending subset %q, got %q", badRel, listed)
				}
				if err := os.WriteFile(badAbs, []byte("class Bad {\n    int a = 1;\n}\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				writeSpotlessReport(t, reportPath, "PASS", 1, []string{badRel}, []string{}, "all_files_formatted")
				return executil.Result{ExitCode: 0}, nil
			}
			return executil.Result{ExitCode: 2}, errors.New("unexpected mode")
		},
	}

	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{badRel, cleanRel},
		Apply:        true,
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Mode != ModeApply || res.Status != verdict.StatusPass || res.ExitCode != 0 {
		t.Fatalf("expected apply PASS/0, got %+v", res)
	}
	if res.AppliedCount != 1 || res.CleanCount != 1 || len(fr.calls) != 2 {
		t.Fatalf("unexpected apply result: %+v calls=%d", res, len(fr.calls))
	}
	if sha256File(t, cleanAbs) != cleanBefore {
		t.Fatal("clean file was modified")
	}
	if sha256File(t, untouchedAbs) != untouchedBefore {
		t.Fatal("unselected file was modified")
	}
}

func TestApplyAbortsOnConcurrentModification(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/Race.java"
	abs := writeJavaFile(t, fx.repo, rel, "class Race{int x=1;}\n")

	fr := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			mode := extractArgValue(spec.Args, "--mode=")
			if mode == "apply" {
				t.Fatal("apply MUST NOT run when pre-write hash drifted")
			}
			// Simulate concurrent modification during check phase.
			if err := os.WriteFile(abs, []byte("class Race{int x=999;}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			reportPath := extractArgValue(spec.Args, "--report=")
			writeSpotlessReport(t, reportPath, "VIOLATION", 1, []string{rel}, []string{}, "formatting_violations_detected")
			return executil.Result{ExitCode: 1}, nil
		},
	}

	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		Apply:        true,
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "file_modified_concurrently" {
		t.Fatalf("expected file_modified_concurrently ERROR/2, got %+v", res)
	}
	if len(fr.calls) != 1 {
		t.Fatalf("expected only 1 check call, got %d", len(fr.calls))
	}
}

func TestApplyAbortsOnSymlinkSwapBeforeApply(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/Swap.java"
	abs := writeJavaFile(t, fx.repo, rel, "class Swap{int x=1;}\n")
	outside := filepath.Join(fx.root, "outside.java")
	if err := os.WriteFile(outside, []byte("class Swap{int x=1;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fr := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			if extractArgValue(spec.Args, "--mode=") == "apply" {
				t.Fatal("apply MUST NOT run after symlink swap")
			}
			_ = os.Remove(abs)
			if err := os.Symlink(outside, abs); err != nil {
				t.Fatal(err)
			}
			reportPath := extractArgValue(spec.Args, "--report=")
			writeSpotlessReport(t, reportPath, "VIOLATION", 1, []string{rel}, []string{}, "formatting_violations_detected")
			return executil.Result{ExitCode: 1}, nil
		},
	}

	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		Apply:        true,
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || !strings.Contains(res.Reason, "symlink_forbidden") {
		t.Fatalf("expected symlink_forbidden ERROR/2, got %+v", res)
	}
}

func TestTamperedManifestFailsClosedZeroSubprocesses(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/A.java"
	writeJavaFile(t, fx.repo, rel, "class A {}\n")

	tampered := filepath.Join(fx.root, "manifest-bad.json")
	mb, _ := json.Marshal(map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"rule_runner_jdk": map[string]string{
				"version": "21.0.8",
				"path":    fx.javaBin,
				"sha256":  fx.javaSHA,
			},
			"spotless_cli": map[string]string{
				"version": "3.1.1",
				"path":    fx.spotlessJar,
				"sha256":  strings.Repeat("0", 64),
			},
		},
	})
	if err := os.WriteFile(tampered, mb, 0o600); err != nil {
		t.Fatal(err)
	}

	fr := &fakeRunner{}
	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		Apply:        true,
		ManifestPath: tampered,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "manifest_tool_verify_failed" {
		t.Fatalf("expected manifest_tool_verify_failed ERROR/2, got %+v", res)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("tampered manifest must launch zero subprocesses, got %d", len(fr.calls))
	}
}

func TestRejectsTraversalBackslashSymlinkAndOutsideRepo(t *testing.T) {
	fx := newFixture(t)
	outside := filepath.Join(fx.root, "Outside.java")
	if err := os.WriteFile(outside, []byte("class Outside {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	symRel := "src/main/java/com/example/Sym.java"
	if err := os.Symlink(outside, filepath.Join(fx.repo, filepath.FromSlash(symRel))); err != nil {
		t.Fatal(err)
	}
	writeJavaFile(t, fx.repo, "src/main/java/com/example/Ok.java", "class Ok {}\n")

	fr := &fakeRunner{}
	cases := []struct {
		name string
		opts Options
	}{
		{"raw dotdot rel", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"src/../src/main/java/com/example/Ok.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"raw dotdot abs", Options{Runner: fr, RepoPath: fx.repo, Files: []string{fx.repo + "/src/../src/main/java/com/example/Ok.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"backslash", Options{Runner: fr, RepoPath: fx.repo, Files: []string{`src\main\java\com\example\Ok.java`}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"symlink file", Options{Runner: fr, RepoPath: fx.repo, Files: []string{symRel}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"outside repo abs", Options{Runner: fr, RepoPath: fx.repo, Files: []string{outside}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"non java", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"pom.xml"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"raw dotdot repo", Options{Runner: fr, RepoPath: fx.repo + "/../repo", Files: []string{"Ok.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"raw dotdot manifest", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"src/main/java/com/example/Ok.java"}, ManifestPath: fx.root + "/../" + filepath.Base(fx.root) + "/manifest.json", FormatterXML: fx.formatterXML}},
		{"conflicting modes", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"src/main/java/com/example/Ok.java"}, DryRun: true, Apply: true, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"no source", Options{Runner: fr, RepoPath: fx.repo, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
		{"conflicting sources", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"src/main/java/com/example/Ok.java"}, Staged: true, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}},
	}
	for _, tc := range cases {
		res := Run(context.Background(), tc.opts)
		if res.Status != verdict.StatusError || res.ExitCode != 2 {
			t.Fatalf("%s: expected ERROR/2, got %+v", tc.name, res)
		}
	}
	if len(fr.calls) != 0 {
		t.Fatalf("expected zero subprocesses for rejected inputs, got %d", len(fr.calls))
	}
}

func TestMissingToolsReturnUncovered(t *testing.T) {
	fx := newFixture(t)
	t.Setenv("HOME", filepath.Join(fx.root, "empty-home"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(fx.root, "empty-xdg"))
	t.Setenv("XZHI_JRE21_HOME", "")
	rel := "src/main/java/com/example/A.java"
	writeJavaFile(t, fx.repo, rel, "class A {}\n")

	fr := &fakeRunner{}
	// Missing JRE 21
	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		SpotlessJar:  fx.spotlessJar,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED/3 for missing JRE 21, got %+v", res)
	}
	// Missing formatter XML
	res = Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED/3 for missing formatter XML, got %+v", res)
	}
	// Missing spotless JAR
	res = Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		JRE21Home:    fx.jreHome,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED/3 for missing spotless JAR, got %+v", res)
	}
}

func TestCorruptSpotlessReportReturnsError(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/A.java"
	writeJavaFile(t, fx.repo, rel, "class A {}\n")

	fr := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath := extractArgValue(spec.Args, "--report=")
			if err := os.WriteFile(reportPath, []byte(`{"schema_version":1,"status":"PASS","status":"ERROR"}`), 0o600); err != nil {
				t.Fatal(err)
			}
			return executil.Result{ExitCode: 0}, nil
		},
	}
	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "spotless_report_invalid" {
		t.Fatalf("expected spotless_report_invalid ERROR/2, got %+v", res)
	}
}

func TestStagedReadsOnlyStagedJavaAndNeverGitAdds(t *testing.T) {
	fx := newFixture(t)
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = fx.repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
		return string(out)
	}
	git("init", "-q")
	stagedRel := "src/main/java/com/example/Staged.java"
	unstagedRel := "src/main/java/com/example/Unstaged.java"
	stagedAbs := writeJavaFile(t, fx.repo, stagedRel, "class Staged{int a=1;}\n")
	writeJavaFile(t, fx.repo, unstagedRel, "class Unstaged{int b=2;}\n")
	writeJavaFile(t, fx.repo, "README.md", "# hi\n")
	git("add", stagedRel, "README.md")
	git("commit", "-q", "-m", "init")

	// Modify both staged and unstaged; only stage Staged.java.
	if err := os.WriteFile(stagedAbs, []byte("class Staged{int a=2;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", stagedRel)
	// Make an unstaged working-tree edit after staging Staged.java so we can detect accidental git add.
	statusBefore := git("status", "--porcelain")

	fr := &fakeRunner{
		fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
			if filepath.Base(spec.Path) == "git" {
				for _, a := range spec.Args {
					if a == "add" {
						t.Fatal("fixcmd MUST NEVER execute git add")
					}
				}
				return executil.SystemRunner{}.Run(ctx, spec)
			}
			mode := extractArgValue(spec.Args, "--mode=")
			listPath := extractArgValue(spec.Args, "--files-from=")
			reportPath := extractArgValue(spec.Args, "--report=")
			listBytes, err := os.ReadFile(listPath)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSpace(string(listBytes)); got != stagedRel {
				t.Fatalf("expected only staged java file %q, got %q", stagedRel, got)
			}
			if mode == "check" {
				writeSpotlessReport(t, reportPath, "VIOLATION", 1, []string{stagedRel}, []string{}, "formatting_violations_detected")
				return executil.Result{ExitCode: 1}, nil
			}
			if err := os.WriteFile(stagedAbs, []byte("class Staged {\n    int a = 2;\n}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			writeSpotlessReport(t, reportPath, "PASS", 1, []string{stagedRel}, []string{}, "all_files_formatted")
			return executil.Result{ExitCode: 0}, nil
		},
	}

	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Staged:       true,
		Apply:        true,
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 || res.AppliedCount != 1 {
		t.Fatalf("expected staged apply PASS/0 with 1 file, got %+v", res)
	}
	// Working tree now differs from staged index entry (M -> MM), proving no automatic git add occurred!
	statusAfter := git("status", "--porcelain")
	if statusAfter == statusBefore || !strings.Contains(statusAfter, "MM "+stagedRel) {
		t.Fatalf("expected MM (unstaged fix diff, no auto git add), before=%q after=%q", statusBefore, statusAfter)
	}
}

func TestManifestLocksToolsAndRejectsOverridesOrMissingEntries(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/A.java"
	writeJavaFile(t, fx.repo, rel, "class A {}\n")

	// Prepare an alternative unverified jar and jre.
	altJar := filepath.Join(fx.root, "unverified.jar")
	if err := os.WriteFile(altJar, []byte("not-a-real-jar"), 0o644); err != nil {
		t.Fatal(err)
	}
	altJRE := filepath.Join(fx.root, "alt-jre21")
	if err := os.MkdirAll(filepath.Join(altJRE, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(altJRE, "bin", "java"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	fr := &fakeRunner{}
	// 1. --manifest + different --spotless-jar -> ERROR/2, zero subprocesses.
	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		SpotlessJar:  altJar,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "manifest_override_forbidden" {
		t.Fatalf("expected manifest_override_forbidden for jar override, got %+v", res)
	}
	// 2. --manifest + different --jre21-home -> ERROR/2, zero subprocesses.
	res = Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		JRE21Home:    altJRE,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "manifest_override_forbidden" {
		t.Fatalf("expected manifest_override_forbidden for jre override, got %+v", res)
	}
	// 3. manifest missing spotless_cli -> ERROR/2, zero subprocesses.
	noJarManifest := filepath.Join(fx.root, "manifest-no-jar.json")
	mb, _ := json.Marshal(map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"rule_runner_jdk": map[string]string{
				"version": "21.0.8",
				"path":    fx.javaBin,
				"sha256":  fx.javaSHA,
			},
		},
	})
	if err := os.WriteFile(noJarManifest, mb, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: noJarManifest,
		SpotlessJar:  fx.spotlessJar,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "manifest_spotless_cli_missing" {
		t.Fatalf("expected manifest_spotless_cli_missing, got %+v", res)
	}
	// 4. manifest missing rule_runner_jdk -> ERROR/2, zero subprocesses.
	noJREManifest := filepath.Join(fx.root, "manifest-no-jre.json")
	mb, _ = json.Marshal(map[string]any{
		"schema_version": 1,
		"tools": map[string]any{
			"spotless_cli": map[string]string{
				"version": "3.1.1",
				"path":    fx.spotlessJar,
				"sha256":  fx.jarSHA,
			},
		},
	})
	if err := os.WriteFile(noJREManifest, mb, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: noJREManifest,
		JRE21Home:    fx.jreHome,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "manifest_rule_runner_jdk_missing" {
		t.Fatalf("expected manifest_rule_runner_jdk_missing, got %+v", res)
	}
	if len(fr.calls) != 0 {
		t.Fatalf("rejected manifest cases must launch zero subprocesses, got %d", len(fr.calls))
	}

	// 5. --manifest + matching exact --spotless-jar and --jre21-home -> allowed.
	frPass := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath := extractArgValue(spec.Args, "--report=")
			writeSpotlessReport(t, reportPath, "PASS", 1, []string{}, []string{}, "all_files_formatted")
			return executil.Result{ExitCode: 0}, nil
		},
	}
	res = Run(context.Background(), Options{
		Runner:       frPass,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		JRE21Home:    fx.jreHome,
		SpotlessJar:  fx.spotlessJar,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 || len(frPass.calls) != 1 {
		t.Fatalf("matching manifest flags should succeed, got %+v calls=%d", res, len(frPass.calls))
	}
}

func TestExecutedCountMismatchAndIncompleteApplyFailClosed(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/A.java"
	writeJavaFile(t, fx.repo, rel, "class A{int x=1;}\n")

	// check reports PASS with executed_count=0 (mismatch with 1 target file).
	frMismatch := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath := extractArgValue(spec.Args, "--report=")
			writeSpotlessReport(t, reportPath, "PASS", 0, []string{}, []string{}, "all_files_formatted")
			return executil.Result{ExitCode: 0}, nil
		},
	}
	res := Run(context.Background(), Options{
		Runner:       frMismatch,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "spotless_executed_count_mismatch" {
		t.Fatalf("expected spotless_executed_count_mismatch ERROR/2, got %+v", res)
	}

	// apply reports PASS with executed_count=1, but does NOT include pending file or modify it.
	frIncomplete := &fakeRunner{
		fn: func(_ context.Context, spec executil.Spec) (executil.Result, error) {
			reportPath := extractArgValue(spec.Args, "--report=")
			if extractArgValue(spec.Args, "--mode=") == "check" {
				writeSpotlessReport(t, reportPath, "VIOLATION", 1, []string{rel}, []string{}, "formatting_violations_detected")
				return executil.Result{ExitCode: 1}, nil
			}
			writeSpotlessReport(t, reportPath, "PASS", 1, []string{}, []string{}, "all_files_formatted")
			return executil.Result{ExitCode: 0}, nil
		},
	}
	res = Run(context.Background(), Options{
		Runner:       frIncomplete,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		Apply:        true,
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "spotless_apply_incomplete" {
		t.Fatalf("expected spotless_apply_incomplete ERROR/2, got %+v", res)
	}
}

func TestParentDirSymlinkFIFOLargeFileAndFilesFromSecurity(t *testing.T) {
	fx := newFixture(t)
	outsideDir := filepath.Join(fx.root, "outside-dir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "Escape.java"), []byte("class Escape {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(fx.repo, "sub")); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(fx.repo, "Pipe.java")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatal(err)
	}

	bigPath := filepath.Join(fx.repo, "Big.java")
	if err := os.WriteFile(bigPath, make([]byte, MaxSourceFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}

	badList := filepath.Join(fx.root, "bad-list.txt")
	if err := os.WriteFile(badList, []byte("src/../src/main/java/com/example/A.java\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badUTF8List := filepath.Join(fx.root, "bad-utf8.txt")
	if err := os.WriteFile(badUTF8List, []byte{0xff, 0xfe, '\n'}, 0o600); err != nil {
		t.Fatal(err)
	}

	fr := &fakeRunner{}
	cases := []struct {
		name       string
		opts       Options
		wantReason string
	}{
		{"parent dir symlink", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"sub/Escape.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_symlink_forbidden"},
		{"fifo", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"Pipe.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_not_regular_file"},
		{"over 8MiB", Options{Runner: fr, RepoPath: fx.repo, Files: []string{"Big.java"}, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_file_too_large"},
		{"files-from traversal", Options{Runner: fr, RepoPath: fx.repo, FilesFrom: badList, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "input_unsafe_path"},
		{"files-from invalid utf8", Options{Runner: fr, RepoPath: fx.repo, FilesFrom: badUTF8List, ManifestPath: fx.manifestPath, FormatterXML: fx.formatterXML}, "files_from_invalid_utf8"},
	}
	for _, tc := range cases {
		res := Run(context.Background(), tc.opts)
		if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != tc.wantReason {
			t.Fatalf("%s: expected ERROR/2 reason=%q, got %+v", tc.name, tc.wantReason, res)
		}
	}
	if len(fr.calls) != 0 {
		t.Fatalf("expected zero subprocesses, got %d", len(fr.calls))
	}
}

func TestJRE21VersionStrictAndStagedSubdirRejected(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/A.java"
	writeJavaFile(t, fx.repo, rel, "class A {}\n")

	// Reject JAVA_VERSION="210.0.1" (must not match prefix "21").
	badJRE := filepath.Join(fx.root, "jre210")
	if err := os.MkdirAll(filepath.Join(badJRE, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badJRE, "bin", "java"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badJRE, "release"), []byte("JAVA_VERSION=\"210.0.1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	res := Run(context.Background(), Options{
		Runner:       fr,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		JRE21Home:    badJRE,
		SpotlessJar:  fx.spotlessJar,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "jre21_wrong_version" {
		t.Fatalf("expected jre21_wrong_version ERROR/2, got %+v", res)
	}

	// Reject --staged when --repo points to a git subdirectory.
	cmd := exec.Command("git", "init", "-q")
	cmd.Dir = fx.repo
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	addCmd := exec.Command("git", "add", rel)
	addCmd.Dir = fx.repo
	if out, err := addCmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, out)
	}
	sub := filepath.Join(fx.repo, "src")
	res = Run(context.Background(), Options{
		Runner:       executil.SystemRunner{},
		RepoPath:     sub,
		Staged:       true,
		ManifestPath: fx.manifestPath,
		FormatterXML: fx.formatterXML,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "staged_requires_repo_root" {
		t.Fatalf("expected staged_requires_repo_root ERROR/2, got %+v", res)
	}
}

func TestFixRulesPackResolveAndOverrideFailClosed(t *testing.T) {
	fx := newFixture(t)
	rel := "src/main/java/com/example/App.java"
	target := filepath.Join(fx.repo, rel)
	if err := os.WriteFile(target, []byte("class App {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	packDir := filepath.Join(fx.root, "rules-pack")
	fmtRel := "spotless/eclipse-formatter.xml"
	fmtData := []byte("<profiles version=\"21\"/>\n")
	if err := os.MkdirAll(filepath.Join(packDir, "spotless"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packDir, fmtRel), fmtData, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fmtData)
	manifestBytes, _ := json.Marshal(map[string]any{
		"schema_version":   1,
		"rules_version":    "2026.12.1",
		"min_xzhi_version": "0.2.0",
		"files": []map[string]any{
			{"path": fmtRel, "sha256": hex.EncodeToString(sum[:]), "size_bytes": len(fmtData)},
		},
	})
	if err := os.WriteFile(filepath.Join(packDir, "rules-manifest.json"), manifestBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Happy path: formatter XML automatically resolved from verified rules pack.
	r := &fakeRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		want := "--formatter-xml=" + filepath.Join(packDir, fmtRel)
		found := false
		for _, a := range spec.Args {
			if a == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected spotless arg %q, got %v", want, spec.Args)
		}
		for _, a := range spec.Args {
			if strings.HasPrefix(a, "--report=") {
				rp := strings.TrimPrefix(a, "--report=")
				_ = os.WriteFile(rp, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"PASS","executed_count":1,"violation_files":[],"error_files":[],"reason":"all_files_formatted"}`), 0o600)
			}
		}
		return executil.Result{ExitCode: 0}, nil
	}}
	res := Run(context.Background(), Options{
		Runner:       r,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		RulesPackDir: packDir,
		XzhiVersion:  "0.2.0-phase2",
	})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 {
		t.Fatalf("expected PASS/0 with rules pack, got %+v", res)
	}

	// Override --formatter-xml with a different path must fail closed with zero subprocesses.
	noRun := &fakeRunner{}
	resBad := Run(context.Background(), Options{
		Runner:       noRun,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		RulesPackDir: packDir,
		FormatterXML: fx.formatterXML,
		XzhiVersion:  "0.2.0-phase2",
	})
	if resBad.Status != verdict.StatusError || resBad.ExitCode != 2 || resBad.Reason != "rules_pack_override_forbidden" || len(noRun.calls) != 0 {
		t.Fatalf("expected rules_pack_override_forbidden/2 with zero calls, got %+v (calls=%d)", resBad, len(noRun.calls))
	}

	// Tampered rules pack file fails closed with zero subprocesses.
	if err := os.WriteFile(filepath.Join(packDir, fmtRel), []byte("<tampered/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	resTamper := Run(context.Background(), Options{
		Runner:       noRun,
		RepoPath:     fx.repo,
		Files:        []string{rel},
		ManifestPath: fx.manifestPath,
		RulesPackDir: packDir,
		XzhiVersion:  "0.2.0-phase2",
	})
	if resTamper.Status != verdict.StatusError || resTamper.ExitCode != 2 || resTamper.Reason != "rules_sha256_mismatch" || len(noRun.calls) != 0 {
		t.Fatalf("expected rules_sha256_mismatch/2 with zero calls, got %+v (calls=%d)", resTamper, len(noRun.calls))
	}

	// P0-1: Extra unlisted file and root-level symlink fail closed with zero subprocesses.
	extraPack := filepath.Join(fx.root, "rules-extra")
	_ = os.MkdirAll(filepath.Join(extraPack, "spotless"), 0o755)
	_ = os.MkdirAll(filepath.Join(extraPack, "pmd"), 0o755)
	_ = os.WriteFile(filepath.Join(extraPack, fmtRel), fmtData, 0o644)
	_ = os.WriteFile(filepath.Join(extraPack, "pmd", "extra-unlisted.xml"), []byte("<ruleset/>"), 0o644)
	_ = os.WriteFile(filepath.Join(extraPack, "rules-manifest.json"), manifestBytes, 0o644)
	resExtra := Run(context.Background(), Options{
		Runner: noRun, RepoPath: fx.repo, Files: []string{rel},
		ManifestPath: fx.manifestPath, RulesPackDir: extraPack, XzhiVersion: "0.2.0-phase2",
	})
	if resExtra.Status != verdict.StatusError || resExtra.ExitCode != 2 || len(noRun.calls) != 0 {
		t.Fatalf("expected ERROR/2 for extra unlisted file, got %+v (calls=%d)", resExtra, len(noRun.calls))
	}
	symPack := filepath.Join(fx.root, "rules-sym")
	_ = os.MkdirAll(filepath.Join(symPack, "spotless"), 0o755)
	_ = os.WriteFile(filepath.Join(symPack, fmtRel), fmtData, 0o644)
	_ = os.WriteFile(filepath.Join(symPack, "rules-manifest.json"), manifestBytes, 0o644)
	_ = os.Symlink("/etc/hosts", filepath.Join(symPack, "root-symlink"))
	resSym := Run(context.Background(), Options{
		Runner: noRun, RepoPath: fx.repo, Files: []string{rel},
		ManifestPath: fx.manifestPath, RulesPackDir: symPack, XzhiVersion: "0.2.0-phase2",
	})
	if resSym.Status != verdict.StatusError || resSym.ExitCode != 2 || resSym.Reason != "rules_symlink_forbidden" || len(noRun.calls) != 0 {
		t.Fatalf("expected rules_symlink_forbidden/2 for root symlink, got %+v (calls=%d)", resSym, len(noRun.calls))
	}
}
