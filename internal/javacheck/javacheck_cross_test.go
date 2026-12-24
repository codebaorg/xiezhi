package javacheck

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xiezhi/internal/executil"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

func TestResolveWithinRepoAbsoluteDirectory(t *testing.T) {
	repo := t.TempDir()
	dir := filepath.Join(repo, "source directory")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{dir, filepath.ToSlash(dir), "source directory"} {
		abs, rel, err := resolveWithinRepo(repo, raw, true)
		if err != nil || abs != dir || rel != "source directory" {
			t.Fatalf("resolve %q: abs=%q rel=%q err=%v", raw, abs, rel, err)
		}
	}
	invalid := []string{t.TempDir(), dir + "/../source directory"}
	if runtime.GOOS == "windows" {
		invalid = append(invalid, filepath.VolumeName(dir)+"source directory", `\source directory`)
	}
	for _, raw := range invalid {
		if _, _, err := resolveWithinRepo(repo, raw, true); !errors.Is(err, ErrPathInvalid) {
			t.Fatalf("resolve %q: got %v, want ErrPathInvalid", raw, err)
		}
	}
}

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

type jcStubRunner struct {
	fn func(spec executil.Spec) (executil.Result, error)
}

func (r jcStubRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	return r.fn(spec)
}

func TestRunPMDUsesPrivateJavaForWindowsDistribution(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows PMD distribution")
	}
	base := t.TempDir()
	repo, jre, pmd := filepath.Join(base, "repo"), filepath.Join(base, "jre21"), filepath.Join(base, "pmd bundle")
	classes := filepath.Join(repo, "target", "classes")
	launcher := filepath.Join(pmd, "bin", "pmd.bat")
	rules := filepath.Join(base, "rules.xml")
	for _, dir := range []string{classes, filepath.Join(jre, "bin"), filepath.Dir(launcher), filepath.Join(pmd, "conf"), filepath.Join(pmd, "lib")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	java := safeio.JavaBinPath(jre)
	for _, file := range []string{java, launcher, rules, filepath.Join(repo, "A.java"), filepath.Join(pmd, "lib", "pmd-cli-7.7.0.jar")} {
		if err := os.WriteFile(file, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runner := jcStubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		classpath := filepath.Join(pmd, "conf") + ";" + filepath.Join(pmd, "lib", "*")
		if spec.Path != java || len(spec.Args) < 4 || spec.Args[0] != "-classpath" || spec.Args[1] != classpath ||
			spec.Args[2] != "net.sourceforge.pmd.cli.PmdCli" || spec.Args[3] != "check" {
			t.Fatalf("expected direct Java CLI, got %q %q", spec.Path, spec.Args)
		}
		for i, arg := range spec.Args {
			if arg == "-r" && i+1 < len(spec.Args) {
				return executil.Result{}, os.WriteFile(spec.Args[i+1], []byte("<pmd/>"), 0o600)
			}
		}
		t.Fatal("missing PMD report path")
		return executil.Result{}, nil
	}}
	res := RunPMD(context.Background(), PMDOptions{Common: Common{Runner: runner, JRE21Home: jre},
		RepoRoot: repo, PMDBin: launcher, RulesetPath: rules, AuxClasspath: []string{classes}})
	if res.Status != verdict.StatusPass || res.ExecutedCount != 1 {
		t.Fatalf("PMD result: %+v", res)
	}
}

func TestSpotlessAndArchUnitNonACPFailureClassification(t *testing.T) {
	orig := hasNonACPPath
	t.Cleanup(func() { hasNonACPPath = orig })
	hasNonACPPath = func(paths ...string) bool {
		for _, p := range paths {
			if safeio.ContainsNonASCII(p) {
				return true
			}
		}
		return false
	}

	base := t.TempDir()
	jreHome := filepath.Join(base, "jre21")
	if err := os.MkdirAll(filepath.Join(jreHome, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	javaBin := filepath.Join(jreHome, "bin", safeio.ExeName("java"))
	if err := os.WriteFile(javaBin, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Join(base, "业务仓")
	classesDir := filepath.Join(repoRoot, "target", "classes")
	baselineDir := filepath.Join(repoRoot, "arch-baseline")
	for _, d := range []string{classesDir, baselineDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	javaFile := filepath.Join(repoRoot, "A.java")
	if err := os.WriteFile(javaFile, []byte("class A {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	classFile := filepath.Join(classesDir, "A.class")
	if err := os.WriteFile(classFile, []byte("cls"), 0o644); err != nil {
		t.Fatal(err)
	}
	jar := filepath.Join(base, "tool.jar")
	cfg := filepath.Join(base, "cfg.xml")
	for _, f := range []string{jar, cfg} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeReport := func(body string, rc int) jcStubRunner {
		return jcStubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
			for _, a := range spec.Args {
				if strings.HasPrefix(a, "--report=") {
					_ = os.WriteFile(strings.TrimPrefix(a, "--report="), []byte(body), 0o600)
				}
			}
			return executil.Result{ExitCode: rc}, nil
		}}
	}

	// Spotless missing report -> java_non_ascii_path_unsupported.
	sr := RunSpotless(context.Background(), SpotlessOptions{
		Common:       Common{JRE21Home: jreHome, Runner: jcStubRunner{fn: func(executil.Spec) (executil.Result, error) { return executil.Result{ExitCode: 1}, nil }}},
		RepoRoot:     repoRoot,
		JarPath:      jar,
		FormatterXML: cfg,
		Files:        []string{"A.java"},
	})
	if sr.Status != verdict.StatusError || sr.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("spotless missing report got %+v", sr)
	}

	// Spotless per-file ERROR must not be masked.
	sr = RunSpotless(context.Background(), SpotlessOptions{
		Common:       Common{JRE21Home: jreHome, Runner: writeReport(`{"schema_version":1,"tool":"spotless-cli","status":"ERROR","executed_count":0,"violation_files":[],"error_files":["A.java"],"reason":"invalid_utf8"}`, 2)},
		RepoRoot:     repoRoot,
		JarPath:      jar,
		FormatterXML: cfg,
		Files:        []string{"A.java"},
	})
	if sr.Status != verdict.StatusError || sr.Reason != "spotless_error_invalid_utf8" {
		t.Fatalf("spotless per-file error got %+v", sr)
	}

	// ArchUnit missing shards with non-ACP baseline -> ERROR java_non_ascii_path_unsupported.
	ar := RunArchUnit(context.Background(), ArchUnitOptions{
		Common:      Common{JRE21Home: jreHome, Runner: writeReport(`{"schema_version":1,"tool":"archunit-runner","status":"UNCOVERED","executed_count":3,"violations":[],"missing_shards":["rule_a"],"reason":"missing_baseline_shards"}`, 3)},
		RepoRoot:    repoRoot,
		JarPath:     jar,
		ConfigPath:  cfg,
		ClassesDirs: []string{"target/classes"},
		BaselineDir: "arch-baseline",
	})
	if ar.Status != verdict.StatusError || ar.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("archunit non-acp baseline got %+v", ar)
	}

	// ArchUnit classes_dir_missing (executed_count=0) with non-ACP classes -> ERROR java_non_ascii_path_unsupported.
	ar = RunArchUnit(context.Background(), ArchUnitOptions{
		Common:      Common{JRE21Home: jreHome, Runner: writeReport(`{"schema_version":1,"tool":"archunit-runner","status":"UNCOVERED","executed_count":0,"violations":[],"missing_shards":[],"reason":"classes_dir_missing"}`, 3)},
		RepoRoot:    repoRoot,
		JarPath:     jar,
		ConfigPath:  cfg,
		ClassesDirs: []string{"target/classes"},
	})
	if ar.Status != verdict.StatusError || ar.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("archunit non-acp classes got %+v", ar)
	}

	// Non-ACP JRE path alone with ASCII repo/jar/cfg and missing report -> ERROR java_non_ascii_path_unsupported.
	cjkJRE := filepath.Join(base, "运行时")
	if err := os.MkdirAll(filepath.Join(cjkJRE, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cjkJRE, "bin", safeio.ExeName("java")), []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	asciiRepo := filepath.Join(base, "repo-ascii")
	asciiClasses := filepath.Join(asciiRepo, "target", "classes")
	if err := os.MkdirAll(asciiClasses, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(asciiRepo, "A.java"), filepath.Join(asciiClasses, "A.class")} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	missCommon := Common{JRE21Home: cjkJRE, Runner: jcStubRunner{fn: func(executil.Spec) (executil.Result, error) { return executil.Result{ExitCode: 2}, nil }}}
	if sr := RunSpotless(context.Background(), SpotlessOptions{Common: missCommon, RepoRoot: asciiRepo, JarPath: jar, FormatterXML: cfg, Files: []string{"A.java"}}); sr.Status != verdict.StatusError || sr.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("spotless non-acp JRE alone got %+v", sr)
	}
	if ar := RunArchUnit(context.Background(), ArchUnitOptions{Common: missCommon, RepoRoot: asciiRepo, JarPath: jar, ConfigPath: cfg, ClassesDirs: []string{"target/classes"}}); ar.Status != verdict.StatusError || ar.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("archunit non-acp JRE alone got %+v", ar)
	}

	// PMD, Compile, and Enforcer non-ACP failure classification (without masking offline/violation/timeout).
	pmdBin := filepath.Join(base, safeio.ExeName("pmd"))
	mvnBin := filepath.Join(base, safeio.ExeName("mvn"))
	pomFile := filepath.Join(repoRoot, "pom.xml")
	for _, f := range []string{pmdBin, mvnBin, pomFile} {
		if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	failExit1 := jcStubRunner{fn: func(executil.Spec) (executil.Result, error) { return executil.Result{ExitCode: 1}, nil }}
	if pr := RunPMD(context.Background(), PMDOptions{Common: Common{JRE21Home: cjkJRE, Runner: failExit1}, RepoRoot: asciiRepo, PMDBin: pmdBin, RulesetPath: cfg, AuxClasspath: []string{asciiClasses}}); pr.Status != verdict.StatusError || pr.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("pmd non-acp JRE got %+v", pr)
	}
	if cr := RunCompile(context.Background(), CompileOptions{Runner: failExit1, RepoRoot: repoRoot, BuildBin: mvnBin, BuildJDKHome: jreHome}); cr.Status != CompileFailed || cr.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("compile non-acp repo got %+v", cr)
	}
	if er := RunEnforcer(context.Background(), EnforcerOptions{Runner: failExit1, RepoRoot: repoRoot, BuildBin: mvnBin, BuildJDKHome: jreHome}); er.Status != verdict.StatusError || er.Reason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("enforcer non-acp repo got %+v", er)
	}
	offlineRunner := jcStubRunner{fn: func(executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: 1, Stderr: []byte("maven-enforcer-plugin is not available in offline mode")}, nil
	}}
	if er := RunEnforcer(context.Background(), EnforcerOptions{Runner: offlineRunner, RepoRoot: repoRoot, BuildBin: mvnBin, BuildJDKHome: jreHome, Offline: true}); er.Status != verdict.StatusUncovered || er.Reason != ReasonEnforcerPluginOffline {
		t.Fatalf("enforcer offline plugin missing must not be masked, got %+v", er)
	}
}
