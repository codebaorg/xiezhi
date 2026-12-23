package newcmd

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"xiezhi/internal/config"
	"xiezhi/internal/executil"
	"xiezhi/internal/verdict"
)

type fakeRunner struct {
	res      executil.Result
	err      error
	lastSpec *executil.Spec
}

func (f fakeRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	if f.lastSpec != nil {
		*f.lastSpec = spec
	}
	return f.res, f.err
}

func makeFakeJDK(t *testing.T, base string) string {
	t.Helper()
	jdkDir := filepath.Join(base, "fake-jdk")
	binDir := filepath.Join(jdkDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "java"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return jdkDir
}

func TestDryRunZeroWritesAndValidPlan(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "demo-out")
	res := Run(context.Background(), Options{
		OutDir:      outDir,
		Name:        "demo-app",
		GroupID:     "com.example.demo",
		JavaVersion: "21",
		DryRun:      true,
	})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 || res.Mode != ModeDryRun {
		t.Fatalf("expected dry-run PASS/0, got %+v", res)
	}
	if _, err := os.Stat(outDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create outDir, stat err=%v", err)
	}
	if len(res.Files) == 0 {
		t.Fatalf("expected planned files in dry-run")
	}
	for _, f := range res.Files {
		if f.Applied {
			t.Fatalf("dry-run file must not be marked applied: %+v", f)
		}
		if len(f.SHA256) != 64 {
			t.Fatalf("expected SHA-256 digest on planned file: %+v", f)
		}
	}
}

func TestApplyZeroGovernanceDepsConfigAndManifest(t *testing.T) {
	for _, javaVer := range []string{"8", "17", "21"} {
		t.Run("jdk-"+javaVer, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "demo-app")
			res := Run(context.Background(), Options{
				OutDir:      outDir,
				Name:        "demo-app",
				GroupID:     "com.example.demo",
				ArtifactID:  "demo-app",
				JavaVersion: javaVer,
				Apply:       true,
			})
			if res.Status != verdict.StatusPass || res.ExitCode != 0 {
				t.Fatalf("apply failed: %+v", res)
			}

			// Verify all expected modules and zero governance dependencies in all pom.xml files.
			forbidden := []string{"spotless", "pmd", "archunit", "enforcer"}
			pomPaths := []string{
				"pom.xml",
				"demo-app-api/pom.xml",
				"demo-app-domain/pom.xml",
				"demo-app-app/pom.xml",
				"demo-app-infra/pom.xml",
			}
			for _, rel := range pomPaths {
				b, err := os.ReadFile(filepath.Join(outDir, rel))
				if err != nil {
					t.Fatalf("missing %s: %v", rel, err)
				}
				lower := strings.ToLower(string(b))
				for _, f := range forbidden {
					if strings.Contains(lower, f) {
						t.Fatalf("pom %s must not contain governance dependency %q", rel, f)
					}
				}
				if rel == "pom.xml" {
					if javaVer == "8" {
						if !strings.Contains(string(b), "<maven.compiler.source>8</maven.compiler.source>") ||
							strings.Contains(string(b), "<maven.compiler.release>") {
							t.Fatalf("JDK 8 pom should use source/target without release:\n%s", string(b))
						}
					} else {
						want := "<maven.compiler.release>" + javaVer + "</maven.compiler.release>"
						if !strings.Contains(string(b), want) {
							t.Fatalf("JDK %s pom missing %s:\n%s", javaVer, want, string(b))
						}
					}
				}
			}

			// Verify .xiezhi/config.yaml parses strictly via internal/config.
			cfg, err := config.LoadConfigFile(filepath.Join(outDir, ".xiezhi/config.yaml"))
			if err != nil {
				t.Fatalf("generated config.yaml failed strict load: %v", err)
			}
			if cfg.SchemaVersion != 1 || cfg.Rules.Gitleaks != "block" || cfg.AgentHooks.AllowContinue {
				t.Fatalf("unexpected generated config defaults: %+v", cfg)
			}

			// Verify .gitignore exists.
			if _, err := os.Stat(filepath.Join(outDir, ".gitignore")); err != nil {
				t.Fatalf("missing .gitignore: %v", err)
			}

			// Verify .xiezhi/new-manifest.json has zero sensitive fields and zero absolute paths.
			mb, err := os.ReadFile(filepath.Join(outDir, ManifestRelPath))
			if err != nil {
				t.Fatalf("missing manifest: %v", err)
			}
			ms := string(mb)
			if strings.Contains(ms, outDir) || strings.Contains(ms, "/Users/") || strings.Contains(ms, "/tmp/") || strings.Contains(ms, "/var/") {
				t.Fatalf("manifest must not leak local absolute paths:\n%s", ms)
			}
			var raw map[string]any
			if err := json.Unmarshal(mb, &raw); err != nil {
				t.Fatalf("invalid manifest json: %v", err)
			}
			allowedTop := map[string]bool{
				"schema_version": true, "template_id": true, "template_version": true,
				"config_schema_version": true, "params": true,
			}
			for k := range raw {
				if !allowedTop[k] {
					t.Fatalf("unexpected manifest key %q", k)
				}
			}
			params, ok := raw["params"].(map[string]any)
			if !ok {
				t.Fatalf("manifest params missing")
			}
			if params["name"] != "demo-app" || params["group_id"] != "com.example.demo" ||
				params["artifact_id"] != "demo-app" || params["java_version"] != javaVer {
				t.Fatalf("unexpected manifest params: %+v", params)
			}
			if len(params) != 4 {
				t.Fatalf("manifest params should only contain 4 whitelisted keys, got %+v", params)
			}
		})
	}
}

func TestValidationRejections(t *testing.T) {
	base := t.TempDir()
	cases := []struct {
		name string
		opts Options
	}{
		{"conflicting modes", Options{OutDir: filepath.Join(base, "a"), Name: "demo", GroupID: "com.example", DryRun: true, Apply: true}},
		{"empty out", Options{Name: "demo", GroupID: "com.example"}},
		{"dotdot out", Options{OutDir: base + "/../escape", Name: "demo", GroupID: "com.example"}},
		{"backslash out", Options{OutDir: base + `\escape`, Name: "demo", GroupID: "com.example"}},
		{"ctrl char out", Options{OutDir: base + "/bad\nname", Name: "demo", GroupID: "com.example"}},
		{"bad name upper", Options{OutDir: filepath.Join(base, "b"), Name: "DemoHR", GroupID: "com.example"}},
		{"bad name underscore", Options{OutDir: filepath.Join(base, "b"), Name: "demo_hr", GroupID: "com.example"}},
		{"bad name start digit", Options{OutDir: filepath.Join(base, "b"), Name: "1demo", GroupID: "com.example"}},
		{"bad name injection", Options{OutDir: filepath.Join(base, "b"), Name: "demo;rm", GroupID: "com.example"}},
		{"bad name trailing dash", Options{OutDir: filepath.Join(base, "b"), Name: "demo-", GroupID: "com.example"}},
		{"bad group empty seg", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com..example"}},
		{"bad group upper", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com.Example"}},
		{"bad group keyword", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com.example.class"}},
		{"bad artifact", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com.example", ArtifactID: "Bad_Art"}},
		{"bad java version", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com.example", JavaVersion: "11"}},
		{"bad java version 25", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com.example", JavaVersion: "25"}},
		{"unknown template", Options{OutDir: filepath.Join(base, "b"), Name: "demo", GroupID: "com.example", Template: "nonexistent-template"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Run(context.Background(), tc.opts)
			if res.Status != verdict.StatusError || res.ExitCode != 2 {
				t.Fatalf("expected ERROR/2, got %+v", res)
			}
		})
	}
}

func TestOutDirNonEmptyAndSymlinkRejected(t *testing.T) {
	base := t.TempDir()

	// Non-empty directory.
	nonEmpty := filepath.Join(base, "nonempty")
	if err := os.MkdirAll(nonEmpty, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmpty, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), Options{OutDir: nonEmpty, Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "out_dir_not_empty" {
		t.Fatalf("expected out_dir_not_empty/2, got %+v", res)
	}

	// Empty existing dir is allowed.
	empty := filepath.Join(base, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{OutDir: empty, Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 {
		t.Fatalf("empty existing dir should succeed, got %+v", res)
	}

	// Symlink target rejected.
	realDir := filepath.Join(base, "real")
	_ = os.MkdirAll(realDir, 0o755)
	symOut := filepath.Join(base, "sym-out")
	if err := os.Symlink(realDir, symOut); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{OutDir: symOut, Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "out_dir_symlink_rejected" {
		t.Fatalf("expected out_dir_symlink_rejected/2, got %+v", res)
	}

	// Symlink immediate parent rejected.
	symParentChild := filepath.Join(symOut, "child")
	res = Run(context.Background(), Options{OutDir: symParentChild, Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "out_dir_symlink_parent_rejected" {
		t.Fatalf("expected out_dir_symlink_parent_rejected/2, got %+v", res)
	}

	// P0-1: Ancestor symlink with real existing direct parent (box/real/link/sub/demo) must be rejected.
	box := filepath.Join(base, "box")
	outsideSub := filepath.Join(box, "outside", "sub")
	realDir2 := filepath.Join(box, "real")
	_ = os.MkdirAll(outsideSub, 0o755)
	_ = os.MkdirAll(realDir2, 0o755)
	if err := os.Symlink(filepath.Join(box, "outside"), filepath.Join(realDir2, "link")); err != nil {
		t.Fatal(err)
	}
	ancestorTarget := filepath.Join(realDir2, "link", "sub", "demo")
	res = Run(context.Background(), Options{OutDir: ancestorTarget, Name: "demo", GroupID: "com.example", DryRun: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "out_dir_symlink_parent_rejected" {
		t.Fatalf("dry-run expected out_dir_symlink_parent_rejected for ancestor symlink, got %+v", res)
	}
	res = Run(context.Background(), Options{OutDir: ancestorTarget, Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "out_dir_symlink_parent_rejected" {
		t.Fatalf("apply expected out_dir_symlink_parent_rejected for ancestor symlink, got %+v", res)
	}
	if _, err := os.Stat(filepath.Join(outsideSub, "demo")); !os.IsNotExist(err) {
		t.Fatalf("ancestor symlink write escaped into outside/sub/demo!")
	}

	// P2-10: Filesystem root "/" explicitly rejected.
	res = Run(context.Background(), Options{OutDir: "/", Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "out_dir_root_rejected" {
		t.Fatalf("expected out_dir_root_rejected/2, got %+v", res)
	}
}

func TestDarwinTmpDirectChildApply(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("darwin-only /tmp root alias test")
	}
	target := filepath.Join("/tmp", "xzhi-newcmd-direct-"+strings.ReplaceAll(filepath.Base(t.TempDir()), " ", "_"))
	_ = os.RemoveAll(target)
	t.Cleanup(func() { _ = os.RemoveAll(target) })

	res := Run(context.Background(), Options{OutDir: target, Name: "demo", GroupID: "com.example", DryRun: true})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 {
		t.Fatalf("darwin /tmp direct child dry-run failed: %+v", res)
	}
	res = Run(context.Background(), Options{OutDir: target, Name: "demo", GroupID: "com.example", Apply: true})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 {
		t.Fatalf("darwin /tmp direct child apply failed: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(target, "pom.xml")); err != nil {
		t.Fatalf("expected pom.xml under %s: %v", target, err)
	}
}

func TestYAMLKeywordProjectNamesValid(t *testing.T) {
	for _, name := range []string{"true", "false", "null"} {
		t.Run(name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "kw-"+name)
			res := Run(context.Background(), Options{
				OutDir:      outDir,
				Name:        name,
				GroupID:     "com.example.kw",
				JavaVersion: "21",
				Apply:       true,
			})
			if res.Status != verdict.StatusPass || res.ExitCode != 0 {
				t.Fatalf("name=%q apply failed: %+v", name, res)
			}
			cfg, err := config.LoadConfigFile(filepath.Join(outDir, ".xiezhi", "config.yaml"))
			if err != nil {
				t.Fatalf("name=%q generated invalid config.yaml: %v", name, err)
			}
			if cfg.Project.Name != name {
				t.Fatalf("expected project.name=%q, got %q", name, cfg.Project.Name)
			}
		})
	}
}

func TestExternalTemplateSecurityChecks(t *testing.T) {
	base := t.TempDir()

	// Valid external template with whitelisted placeholders.
	goodTmpl := filepath.Join(base, "good-tmpl")
	_ = os.MkdirAll(goodTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(goodTmpl, "template.json"), []byte(`{"template_id":"custom-svc","template_version":"1.2.3"}`), 0o644)
	_ = os.WriteFile(filepath.Join(goodTmpl, "README.md"), []byte("# {{PROJECT_NAME}} ({{GROUP_ID}}:{{ARTIFACT_ID}})\nJava {{JAVA_VERSION}}\n"), 0o644)
	outGood := filepath.Join(base, "out-good")
	res := Run(context.Background(), Options{
		Template: goodTmpl,
		OutDir:   outGood,
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusPass || res.TemplateID != "custom-svc" || res.TemplateVersion != "1.2.3" {
		t.Fatalf("valid external template failed: %+v", res)
	}
	rb, _ := os.ReadFile(filepath.Join(outGood, "README.md"))
	if !strings.Contains(string(rb), "# svc-a (com.example.svc:svc-a)") {
		t.Fatalf("unexpected rendered README: %s", string(rb))
	}

	// Template injection via unknown placeholder.
	injTmpl := filepath.Join(base, "inj-tmpl")
	_ = os.MkdirAll(injTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(injTmpl, "bad.txt"), []byte("secret={{.Env.HOME}}"), 0o644)
	res = Run(context.Background(), Options{
		Template: injTmpl,
		OutDir:   filepath.Join(base, "out-inj"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_injection_rejected" {
		t.Fatalf("expected template_injection_rejected, got %+v", res)
	}

	// Unmatched placeholder braces.
	unmatchedTmpl := filepath.Join(base, "unmatched-tmpl")
	_ = os.MkdirAll(unmatchedTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(unmatchedTmpl, "bad.txt"), []byte("hello {{PROJECT_NAME"), 0o644)
	res = Run(context.Background(), Options{
		Template: unmatchedTmpl,
		OutDir:   filepath.Join(base, "out-unmatched"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_injection_rejected" {
		t.Fatalf("expected template_injection_rejected on unmatched braces, got %+v", res)
	}

	// Symlink inside external template rejected.
	symTmpl := filepath.Join(base, "sym-tmpl")
	_ = os.MkdirAll(symTmpl, 0o755)
	_ = os.Symlink("/etc/hosts", filepath.Join(symTmpl, "link.txt"))
	res = Run(context.Background(), Options{
		Template: symTmpl,
		OutDir:   filepath.Join(base, "out-sym"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_symlink_forbidden" {
		t.Fatalf("expected template_symlink_forbidden, got %+v", res)
	}

	// FIFO inside external template rejected.
	fifoTmpl := filepath.Join(base, "fifo-tmpl")
	_ = os.MkdirAll(fifoTmpl, 0o755)
	if err := syscall.Mkfifo(filepath.Join(fifoTmpl, "pipe"), 0o644); err == nil {
		res = Run(context.Background(), Options{
			Template: fifoTmpl,
			OutDir:   filepath.Join(base, "out-fifo"),
			Name:     "svc-a",
			GroupID:  "com.example.svc",
			Apply:    true,
		})
		if res.Status != verdict.StatusError || res.Reason != "template_non_regular_file_forbidden" {
			t.Fatalf("expected template_non_regular_file_forbidden, got %+v", res)
		}
	}

	// Oversized file inside external template rejected.
	bigTmpl := filepath.Join(base, "big-tmpl")
	_ = os.MkdirAll(bigTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(bigTmpl, "big.txt"), make([]byte, MaxTemplateFileBytes+1), 0o644)
	res = Run(context.Background(), Options{
		Template: bigTmpl,
		OutDir:   filepath.Join(base, "out-big"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_file_too_large" {
		t.Fatalf("expected template_file_too_large, got %+v", res)
	}

	// Symlink template root rejected.
	symRoot := filepath.Join(base, "sym-root")
	_ = os.Symlink(goodTmpl, symRoot)
	res = Run(context.Background(), Options{
		Template: symRoot,
		OutDir:   filepath.Join(base, "out-symroot"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_symlink_forbidden" {
		t.Fatalf("expected template_symlink_forbidden on root, got %+v", res)
	}

	// P0-1 / P2-2: Ancestor symlink for external template rejected.
	tmplBox := filepath.Join(base, "tmpl-box")
	tmplReal := filepath.Join(tmplBox, "real")
	tmplSub := filepath.Join(tmplBox, "outside", "my-tmpl")
	_ = os.MkdirAll(tmplReal, 0o755)
	_ = os.MkdirAll(tmplSub, 0o755)
	_ = os.WriteFile(filepath.Join(tmplSub, "README.md"), []byte("# {{PROJECT_NAME}}\n"), 0o644)
	_ = os.Symlink(filepath.Join(tmplBox, "outside"), filepath.Join(tmplReal, "link"))
	res = Run(context.Background(), Options{
		Template: filepath.Join(tmplReal, "link", "my-tmpl"),
		OutDir:   filepath.Join(base, "out-tmpl-ancestor"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_symlink_forbidden" {
		t.Fatalf("expected template_symlink_forbidden on ancestor symlink, got %+v", res)
	}

	// P2-2: MaxTemplateDirs limit enforced.
	dirsTmpl := filepath.Join(base, "dirs-tmpl")
	_ = os.MkdirAll(dirsTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(dirsTmpl, "README.md"), []byte("# {{PROJECT_NAME}}\n"), 0o644)
	for i := 0; i < MaxTemplateDirs+1; i++ {
		_ = os.MkdirAll(filepath.Join(dirsTmpl, "d"+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)), 0o755)
	}
	res = Run(context.Background(), Options{
		Template: dirsTmpl,
		OutDir:   filepath.Join(base, "out-dirs"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_too_many_dirs" {
		t.Fatalf("expected template_too_many_dirs, got %+v", res)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestVerifyBehavior(t *testing.T) {
	base := t.TempDir()
	fakeJDK := makeFakeJDK(t, base)

	// P1-3: Dry-run + verify (and default dry-run + verify) rejected with ERROR/2.
	for _, dry := range []bool{false, true} {
		res := Run(context.Background(), Options{
			OutDir:  filepath.Join(base, "dry"),
			Name:    "demo",
			GroupID: "com.example",
			DryRun:  dry,
			Verify:  true,
		})
		if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "verify_requires_apply" {
			t.Fatalf("dry=%t expected verify_requires_apply/2, got %+v", dry, res)
		}
	}

	// P1-5: Omitting --build-bin must return honest UNCOVERED/3 (no LookPath fallback).
	res := Run(context.Background(), Options{
		OutDir:   filepath.Join(base, "no-build-bin"),
		Name:     "demo",
		GroupID:  "com.example",
		Apply:    true,
		Verify:   true,
		BuildJDK: fakeJDK,
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 || res.Reason != "verify_build_bin_missing" {
		t.Fatalf("expected UNCOVERED/3 verify_build_bin_missing, got %+v", res)
	}

	// Missing explicit build-bin reports honest UNCOVERED/3.
	res = Run(context.Background(), Options{
		OutDir:   filepath.Join(base, "missing-bin"),
		Name:     "demo",
		GroupID:  "com.example",
		Apply:    true,
		Verify:   true,
		BuildBin: filepath.Join(base, "no-such-mvn"),
		BuildJDK: fakeJDK,
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 || res.Reason != "verify_build_bin_missing" {
		t.Fatalf("expected honest UNCOVERED/3 on missing mvn, got %+v", res)
	}

	// P1-5: Omitting --build-jdk must return honest UNCOVERED/3 (no inherited JAVA_HOME).
	fakeMvn := filepath.Join(base, "fake-mvn")
	_ = os.WriteFile(fakeMvn, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	res = Run(context.Background(), Options{
		OutDir:   filepath.Join(base, "no-jdk"),
		Name:     "demo",
		GroupID:  "com.example",
		Apply:    true,
		Verify:   true,
		BuildBin: fakeMvn,
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 || res.Reason != "verify_jdk_missing" {
		t.Fatalf("expected UNCOVERED/3 verify_jdk_missing, got %+v", res)
	}

	// P1-5: Symlink build args rejected with ERROR/2.
	symMvn := filepath.Join(base, "sym-mvn")
	_ = os.Symlink(fakeMvn, symMvn)
	res = Run(context.Background(), Options{
		OutDir:   filepath.Join(base, "sym-bin"),
		Name:     "demo",
		GroupID:  "com.example",
		Apply:    true,
		Verify:   true,
		BuildBin: symMvn,
		BuildJDK: fakeJDK,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 {
		t.Fatalf("expected ERROR/2 on symlink build-bin, got %+v", res)
	}

	realM2 := filepath.Join(base, "real-m2")
	_ = os.MkdirAll(realM2, 0o755)
	symM2 := filepath.Join(base, "sym-m2")
	_ = os.Symlink(realM2, symM2)
	res = Run(context.Background(), Options{
		OutDir:         filepath.Join(base, "sym-m2-out"),
		Name:           "demo",
		GroupID:        "com.example",
		Apply:          true,
		Verify:         true,
		BuildBin:       fakeMvn,
		BuildJDK:       fakeJDK,
		MavenRepoLocal: symM2,
	})
	if res.Status != verdict.StatusError || res.ExitCode != 2 {
		t.Fatalf("expected ERROR/2 on symlink maven-repo-local, got %+v", res)
	}

	// Fake executable mvn returning offline missing dependency -> UNCOVERED/3.
	res = Run(context.Background(), Options{
		OutDir:   filepath.Join(base, "offline-miss"),
		Name:     "demo",
		GroupID:  "com.example",
		Apply:    true,
		Verify:   true,
		BuildBin: fakeMvn,
		BuildJDK: fakeJDK,
		Runner:   fakeRunner{res: executil.Result{ExitCode: 1, Stderr: []byte("Cannot access central in offline mode and the artifact has not been previously downloaded")}},
	})
	if res.Status != verdict.StatusUncovered || res.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED/3 on missing offline dep, got %+v", res)
	}

	// Fake runner build failure -> VIOLATION/1.
	res = Run(context.Background(), Options{
		OutDir:   filepath.Join(base, "build-fail"),
		Name:     "demo",
		GroupID:  "com.example",
		Apply:    true,
		Verify:   true,
		BuildBin: fakeMvn,
		BuildJDK: fakeJDK,
		Runner:   fakeRunner{res: executil.Result{ExitCode: 1, Stderr: []byte("compilation failure")}},
	})
	if res.Status != verdict.StatusViolation || res.ExitCode != 1 {
		t.Fatalf("expected VIOLATION/1 on build failure, got %+v", res)
	}

	// Fake runner success -> PASS/0 + verify minimal whitelisted env (no host PATH/TMPDIR/SECRET).
	t.Setenv("SECRET_TOKEN", "should-not-leak")
	t.Setenv("TMPDIR", "/tmp/custom-host-tmp")
	var captured executil.Spec
	res = Run(context.Background(), Options{
		OutDir:         filepath.Join(base, "build-ok"),
		Name:           "demo",
		GroupID:        "com.example",
		Apply:          true,
		Verify:         true,
		BuildBin:       fakeMvn,
		BuildJDK:       fakeJDK,
		MavenRepoLocal: realM2,
		Runner:         fakeRunner{res: executil.Result{ExitCode: 0}, lastSpec: &captured},
	})
	if res.Status != verdict.StatusPass || res.ExitCode != 0 {
		t.Fatalf("expected PASS/0 on build ok, got %+v", res)
	}
	wantEnv := []string{
		"LC_ALL=C",
		"JAVA_HOME=" + fakeJDK,
		"PATH=" + filepath.Join(fakeJDK, "bin") + ":/usr/bin:/bin",
	}
	if strings.Join(captured.Env, "\n") != strings.Join(wantEnv, "\n") {
		t.Fatalf("unexpected verify env:\ngot:  %v\nwant: %v", captured.Env, wantEnv)
	}
}
