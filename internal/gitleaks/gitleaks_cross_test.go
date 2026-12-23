package gitleaks

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/executil"
	"xiezhi/internal/gitstate"
	"xiezhi/internal/verdict"
)

type fakeGitleaksRunner struct {
	gotSpec executil.Spec
	res     executil.Result
	err     error
}

func (f *fakeGitleaksRunner) Run(_ context.Context, spec executil.Spec) (executil.Result, error) {
	f.gotSpec = spec
	return f.res, f.err
}

func TestParseAndRedactReportCrossPlatform(t *testing.T) {
	findings, err := parseAndRedactReport([]byte(`[{"RuleID":"generic-api-key","StartLine":12,"File":"src/Secret.java"}]`))
	if err != nil {
		t.Fatalf("parseAndRedactReport valid: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "generic-api-key" || findings[0].StartLine != 12 {
		t.Fatalf("unexpected findings: %+v", findings)
	}
	if strings.Contains(findings[0].FileRef, "Secret.java") {
		t.Fatalf("raw filename leaked in FileRef: %s", findings[0].FileRef)
	}

	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"null", "null"},
		{"object_not_array", `{}`},
		{"missing_file", `[{"RuleID":"jwt","StartLine":1}]`},
		{"negative_line", `[{"RuleID":"jwt","StartLine":-1,"File":"a.java"}]`},
		{"trailing_token", `[] {}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseAndRedactReport([]byte(tc.raw)); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestScanStagedMissingToolIsUncoveredCrossPlatform(t *testing.T) {
	res := ScanStaged(context.Background(), executil.SystemRunner{}, &gitstate.IndexSnapshot{}, Options{})
	if res.Status != verdict.StatusUncovered || res.Reason != "gitleaks_binary_not_configured" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestScanStagedEnvIsolationAndTruncatedReportCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	toolDir := t.TempDir()
	bin := filepath.Join(toolDir, "gitleaks.exe")
	cfg := filepath.Join(toolDir, "gitleaks.toml")
	ign := filepath.Join(toolDir, ".gitleaksignore")
	binData := []byte("stub")
	sum := sha256.Sum256(binData)
	binSHA := hex.EncodeToString(sum[:])

	if err := os.WriteFile(bin, binData, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("[extend]\nuseDefault = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ign, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	snap := &gitstate.IndexSnapshot{
		RepoRoot:        dir,
		GitDir:          filepath.Join(dir, ".git"),
		FrozenIndexPath: filepath.Join(dir, "frozen.idx"),
		GitBin:          bin,
	}
	opts := Options{
		BinaryPath:           bin,
		ExpectedBinarySHA256: binSHA,
		ConfigPath:           cfg,
		IgnorePath:           ign,
	}

	fake := &fakeGitleaksRunner{res: executil.Result{ExitCode: 0, StdoutTruncated: true}}
	res := ScanStaged(context.Background(), fake, snap, opts)
	if res.Status != verdict.StatusError || res.Reason != "gitleaks_report_truncated" {
		t.Fatalf("expected truncated error, got %+v", res)
	}

	envMap := map[string]string{}
	for _, e := range fake.gotSpec.Env {
		if k, v, ok := strings.Cut(e, "="); ok {
			envMap[k] = v
		}
	}
	for _, req := range []string{"HOME", "USERPROFILE", "TMPDIR", "TEMP", "TMP", "GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT"} {
		if envMap[req] == "" {
			t.Fatalf("missing isolated env var %s in %v", req, fake.gotSpec.Env)
		}
	}
	if envMap["HOME"] != envMap["USERPROFILE"] || envMap["TEMP"] != envMap["TMP"] {
		t.Fatalf("inconsistent isolated temp/home dirs: %v", envMap)
	}

	fakeOK := &fakeGitleaksRunner{res: executil.Result{ExitCode: 0, Stdout: []byte("[]")}}
	if r := ScanStaged(context.Background(), fakeOK, snap, opts); r.Status != verdict.StatusPass {
		t.Fatalf("expected PASS on clean report, got %+v", r)
	}
}
