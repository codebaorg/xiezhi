package fixcmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func fixTestSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestFixRejectsEmptyTargetsCrossPlatform(t *testing.T) {
	res := Run(context.Background(), Options{RepoPath: t.TempDir()})
	if res.Status != verdict.StatusError || res.ExitCode != 2 || res.Reason != "target_files_required" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestFixValidateRawPathSyntaxCrossPlatform(t *testing.T) {
	bad := []string{
		"",
		"a/../b.java",
		"./Foo.java",
		"Foo\x00.java",
		"Foo\n.java",
	}
	if runtime.GOOS == "windows" {
		bad = append(bad, `\\server\share\a.java`, `\\.\pipe\x`, `C:rel.java`, `CON.java`, `a.java:ads`)
	} else {
		bad = append(bad, `a\b.java`)
	}
	for _, p := range bad {
		if err := validateRawPathSyntax(p); err == nil {
			t.Fatalf("expected error for raw path %q", p)
		}
	}
}

func TestFixResolveFromManifestCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	jreHome := filepath.Join(dir, "jre-21")
	binDir := filepath.Join(jreHome, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	javaBin := filepath.Join(binDir, safeio.ExeName("java"))
	badJavaBin := filepath.Join(binDir, safeio.ExeName("javac"))
	jarPath := filepath.Join(dir, "spotless-cli.jar")
	javaBytes := []byte("java-stub")
	jarBytes := []byte("jar-stub")

	if err := os.WriteFile(javaBin, javaBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badJavaBin, javaBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jarPath, jarBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	writeM := func(name string, jPath, jSHA, sPath, sSHA string) string {
		p := filepath.Join(dir, name)
		b, err := json.Marshal(map[string]any{
			"schema_version": 1,
			"tools": map[string]any{
				"rule_runner_jdk": map[string]any{"version": "21.0.5", "path": jPath, "sha256": jSHA},
				"spotless_cli":    map[string]any{"version": "1.0.0", "path": sPath, "sha256": sSHA},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	okManifest := writeM("ok.json", javaBin, fixTestSHA(javaBytes), jarPath, fixTestSHA(jarBytes))
	gotJRE, gotJar, err := resolveFromManifest(okManifest)
	if err != nil {
		t.Fatalf("resolveFromManifest(ok): %v", err)
	}
	if gotJRE != jreHome || gotJar != jarPath {
		t.Fatalf("got (%q, %q) want (%q, %q)", gotJRE, gotJar, jreHome, jarPath)
	}

	badBaseManifest := writeM("bad-base.json", badJavaBin, fixTestSHA(javaBytes), jarPath, fixTestSHA(jarBytes))
	if _, _, err := resolveFromManifest(badBaseManifest); err == nil || !strings.Contains(err.Error(), "rule_runner_jdk") {
		t.Fatalf("expected java basename rejection, got %v", err)
	}

	tamperedManifest := writeM("tampered.json", javaBin, strings.Repeat("0", 64), jarPath, fixTestSHA(jarBytes))
	if _, _, err := resolveFromManifest(tamperedManifest); err == nil {
		t.Fatalf("expected tampered digest rejection, got nil")
	}
}

type fixStubRunner struct {
	fn func(spec executil.Spec) (executil.Result, error)
}

func (r fixStubRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	return r.fn(spec)
}

func TestFixInvokeSpotlessNonACPFailureClassification(t *testing.T) {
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

	tmp := t.TempDir()
	cjkRepo := filepath.Join(tmp, "业务仓")
	if err := os.MkdirAll(cjkRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	jre := jreInfo{home: tmp, javaBin: filepath.Join(tmp, safeio.ExeName("java"))}

	// 1. Exec error with non-ACP repo -> java_non_ascii_path_unsupported.
	_, failReason := invokeSpotless(context.Background(), fixStubRunner{fn: func(executil.Spec) (executil.Result, error) {
		return executil.Result{}, errors.New("exit failure")
	}}, jre, "spotless.jar", "formatter.xml", cjkRepo, tmp, "check", "c1", []string{"A.java"}, "", false, 0)
	if failReason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("exec error got %q, want %q", failReason, safeio.ReasonJavaNonASCIIPathUnsupported)
	}

	// 2. Missing report with non-ACP repo -> java_non_ascii_path_unsupported.
	_, failReason = invokeSpotless(context.Background(), fixStubRunner{fn: func(executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: 1}, nil
	}}, jre, "spotless.jar", "formatter.xml", cjkRepo, tmp, "check", "c2", []string{"A.java"}, "", false, 0)
	if failReason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("missing report got %q, want %q", failReason, safeio.ReasonJavaNonASCIIPathUnsupported)
	}

	// 3. Report status=ERROR with empty error_files (e.g. repo_root_invalid) -> java_non_ascii_path_unsupported.
	_, failReason = invokeSpotless(context.Background(), fixStubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		for _, a := range spec.Args {
			if strings.HasPrefix(a, "--report=") {
				p := strings.TrimPrefix(a, "--report=")
				_ = os.WriteFile(p, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"ERROR","executed_count":0,"violation_files":[],"error_files":[],"reason":"repo_root_invalid"}`), 0o600)
			}
		}
		return executil.Result{ExitCode: 2}, nil
	}}, jre, "spotless.jar", "formatter.xml", cjkRepo, tmp, "check", "c3", []string{"A.java"}, "", false, 0)
	if failReason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("report ERROR empty error_files got %q, want %q", failReason, safeio.ReasonJavaNonASCIIPathUnsupported)
	}

	// 4. Report status=ERROR with non-empty error_files must NOT be masked.
	rep, failReason := invokeSpotless(context.Background(), fixStubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		for _, a := range spec.Args {
			if strings.HasPrefix(a, "--report=") {
				p := strings.TrimPrefix(a, "--report=")
				_ = os.WriteFile(p, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"ERROR","executed_count":0,"violation_files":[],"error_files":["A.java"],"reason":"invalid_utf8"}`), 0o600)
			}
		}
		return executil.Result{ExitCode: 2}, nil
	}}, jre, "spotless.jar", "formatter.xml", cjkRepo, tmp, "check", "c4", []string{"A.java"}, "", false, 0)
	if failReason != "" || rep.status != "ERROR" || rep.reason != "invalid_utf8" {
		t.Fatalf("per-file ERROR must be preserved, got rep=%+v fail=%q", rep, failReason)
	}

	// 5. Timeout must remain spotless_timeout.
	_, failReason = invokeSpotless(context.Background(), fixStubRunner{fn: func(executil.Spec) (executil.Result, error) {
		return executil.Result{TimedOut: true}, context.DeadlineExceeded
	}}, jre, "spotless.jar", "formatter.xml", cjkRepo, tmp, "check", "c5", []string{"A.java"}, "", false, 0)
	if failReason != "spotless_timeout" {
		t.Fatalf("timeout got %q, want spotless_timeout", failReason)
	}

	// 6. Non-ACP JRE path alone with missing report -> java_non_ascii_path_unsupported.
	cjkJRE := jreInfo{home: filepath.Join(tmp, "运行时"), javaBin: filepath.Join(tmp, "运行时", "bin", safeio.ExeName("java"))}
	_, failReason = invokeSpotless(context.Background(), fixStubRunner{fn: func(executil.Spec) (executil.Result, error) {
		return executil.Result{ExitCode: 2}, nil
	}}, cjkJRE, "spotless.jar", "formatter.xml", filepath.Join(tmp, "repo"), tmp, "check", "c6", []string{"A.java"}, "", false, 0)
	if failReason != safeio.ReasonJavaNonASCIIPathUnsupported {
		t.Fatalf("non-ACP JRE alone got %q, want %q", failReason, safeio.ReasonJavaNonASCIIPathUnsupported)
	}

	// 7. Protocol membership violation on ERROR must NOT be masked by non-ACP classification.
	_, failReason = invokeSpotless(context.Background(), fixStubRunner{fn: func(spec executil.Spec) (executil.Result, error) {
		for _, a := range spec.Args {
			if strings.HasPrefix(a, "--report=") {
				p := strings.TrimPrefix(a, "--report=")
				_ = os.WriteFile(p, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"ERROR","executed_count":0,"violation_files":["Unrequested.java"],"error_files":[],"reason":"repo_root_invalid"}`), 0o600)
			}
		}
		return executil.Result{ExitCode: 2}, nil
	}}, jre, "spotless.jar", "formatter.xml", cjkRepo, tmp, "check", "c7", []string{"A.java"}, "", false, 0)
	if failReason != "spotless_report_mismatch" {
		t.Fatalf("unrequested violation file got %q, want spotless_report_mismatch", failReason)
	}
}
