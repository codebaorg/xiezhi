//go:build unix

package check

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xiezhi/internal/architecture"
	"xiezhi/internal/executil"
	"xiezhi/internal/rulespack"
	"xiezhi/internal/verdict"
)

func createTestRulesPack(t *testing.T, ver, minXzhi string) (dir, manifestSHA string) {
	t.Helper()
	dir = t.TempDir()
	files := map[string][]byte{
		rulespack.RelPMDRuleset:     []byte(`<ruleset name="enterprise"></ruleset>` + "\n"),
		rulespack.RelFormatterXML:   []byte(`<profiles version="21"></profiles>` + "\n"),
		rulespack.RelArchUnitConfig: []byte(`{"schema_version":1,"check_cycles":true}` + "\n"),
	}
	entries := make([]rulespack.FileEntry, 0, len(files))
	for rel, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		entries = append(entries, rulespack.FileEntry{
			Path:      rel,
			SHA256:    hex.EncodeToString(sum[:]),
			SizeBytes: int64(len(data)),
		})
	}
	m := rulespack.Manifest{
		SchemaVersion:  1,
		RulesVersion:   ver,
		MinXzhiVersion: minXzhi,
		Files:          entries,
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	mb = append(mb, '\n')
	if err := os.WriteFile(filepath.Join(dir, rulespack.ManifestFileName), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(mb)
	return dir, hex.EncodeToString(sum[:])
}

func TestCIRulesPackVerifyLockAndOverrideFailClosed(t *testing.T) {
	f := setupCIFixture(t)
	packDir, manifestSHA := createTestRulesPack(t, "2026.12.1", "0.2.0")
	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "", true),
		ciExpectation("spotless", "", true),
		ciExpectation("archunit", "", true),
	})

	// Happy path with locked version + manifest SHA-256.
	runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		switch {
		case spec.Path == f.pmdBin:
			if ciArgAfter(spec.Args, "-R") != filepath.Join(packDir, "pmd", "ruleset.xml") {
				t.Fatalf("pmd did not use rules-pack ruleset: %v", spec.Args)
			}
			_ = os.WriteFile(ciArgAfter(spec.Args, "-r"), []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.spotlessJar):
			if ciArgPrefix(spec.Args, "--formatter-xml=") != filepath.Join(packDir, "spotless", "eclipse-formatter.xml") {
				t.Fatalf("spotless did not use rules-pack formatter: %v", spec.Args)
			}
			_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(f.spotlessReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.archJar):
			if ciArgPrefix(spec.Args, "--config=") != filepath.Join(packDir, "archunit", "default-rules.json") {
				t.Fatalf("archunit did not use rules-pack config: %v", spec.Args)
			}
			_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(f.archReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	resultsPath := filepath.Join(t.TempDir(), "results.json")
	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, ResultsOutPath: resultsPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin, SpotlessJar: f.spotlessJar, ArchUnitJar: f.archJar,
		RulesPackDir: packDir, RulesVersion: "2026.12.1", RulesSHA256: manifestSHA,
		XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: runner,
	})
	if out.ExitCode != 0 {
		t.Fatalf("expected PASS/0 with locked rules pack, got %d: %s", out.ExitCode, out.JSON)
	}
	// Verify metrics emitted in ResultBundle.
	rf, err := os.Open(resultsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Metrics == nil || bundle.Metrics.TotalChecks != 3 || bundle.Metrics.PassCount != 3 ||
		bundle.Metrics.UncoveredRate != 0 || bundle.Metrics.DegradedRate != 0 {
		t.Fatalf("unexpected bundle metrics: %+v", bundle.Metrics)
	}

	// Overriding --pmd-ruleset to a different path must fail closed with zero subprocesses.
	noRun := &ciStubRunner{}
	outOverride := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin, SpotlessJar: f.spotlessJar, ArchUnitJar: f.archJar,
		RulesPackDir: packDir, PMDRuleset: f.ruleset,
		XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outOverride.ExitCode != 2 || !strings.Contains(string(outOverride.JSON), "rules_pack_override_forbidden") || len(noRun.specs) != 0 {
		t.Fatalf("expected rules_pack_override_forbidden/2 with zero subprocesses, got %d: %s (calls=%d)", outOverride.ExitCode, outOverride.JSON, len(noRun.specs))
	}

	// Wrong locked --rules-version / --rules-sha256 fail closed.
	outVer := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: packDir, RulesVersion: "2099.1.1",
		XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outVer.ExitCode != 2 || !strings.Contains(string(outVer.JSON), "rules_version_mismatch") || len(noRun.specs) != 0 {
		t.Fatalf("expected rules_version_mismatch/2, got %d: %s", outVer.ExitCode, outVer.JSON)
	}

	outSHA := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: packDir, RulesSHA256: strings.Repeat("b", 64),
		XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outSHA.ExitCode != 2 || !strings.Contains(string(outSHA.JSON), "rules_sha256_mismatch") || len(noRun.specs) != 0 {
		t.Fatalf("expected rules_sha256_mismatch/2, got %d: %s", outSHA.ExitCode, outSHA.JSON)
	}

	// Locking rules version/sha without --rules-pack fails closed.
	outNoPack := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		RulesVersion: "2026.12.1", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outNoPack.ExitCode != 2 || !strings.Contains(string(outNoPack.JSON), "rules_lock_requires_rules_pack") {
		t.Fatalf("expected rules_lock_requires_rules_pack/2, got %d: %s", outNoPack.ExitCode, outNoPack.JSON)
	}

	// Tampered file inside rules pack fails closed with zero subprocesses.
	tamperDir, _ := createTestRulesPack(t, "2026.12.1", "0.2.0")
	_ = os.WriteFile(filepath.Join(tamperDir, rulespack.RelPMDRuleset), []byte("<ruleset>tampered</ruleset>\n"), 0o644)
	outTamper := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: tamperDir, XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outTamper.ExitCode != 2 || !strings.Contains(string(outTamper.JSON), "rules_sha256_mismatch") || len(noRun.specs) != 0 {
		t.Fatalf("expected tampered rules pack to fail closed with rules_sha256_mismatch/2, got %d: %s", outTamper.ExitCode, outTamper.JSON)
	}

	// Incompatible min_xzhi_version fails closed.
	futureDir, _ := createTestRulesPack(t, "2026.12.9", "9.9.9")
	outCompat := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: futureDir, XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outCompat.ExitCode != 2 || !strings.Contains(string(outCompat.JSON), "rules_version_incompatible") || len(noRun.specs) != 0 {
		t.Fatalf("expected rules_version_incompatible/2, got %d: %s", outCompat.ExitCode, outCompat.JSON)
	}
}

func TestCIMultiModuleSlicingAndFullGraphArchUnit(t *testing.T) {
	f := setupCIFixture(t)
	// Create two real modules: mod-a (has violation) and mod-b (clean).
	modASrc := filepath.Join(f.repo, "mod-a", "src", "main", "java", "com", "example", "a")
	modBSrc := filepath.Join(f.repo, "mod-b", "src", "main", "java", "com", "example", "b")
	modACls := filepath.Join(f.repo, "mod-a", "target", "classes")
	modBCls := filepath.Join(f.repo, "mod-b", "target", "classes")
	for _, d := range []string{modASrc, modBSrc, modACls, modBCls} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(modASrc, "Bad.java"), []byte("package com.example.a; class Bad {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modBSrc, "Good.java"), []byte("package com.example.b; class Good {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(modACls, "Bad.class"), []byte{0xca, 0xfe, 0xba, 0xbe}, 0o644)
	_ = os.WriteFile(filepath.Join(modBCls, "Good.class"), []byte{0xca, 0xfe, 0xba, 0xbe}, 0o644)

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	_ = os.WriteFile(cfgPath, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","pmd":"block","spotless":"block","archunit":"block"}}`), 0o600)

	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "mod-a", true),
		ciExpectation("pmd", "mod-b", true),
		ciExpectation("spotless", "mod-a", true),
		ciExpectation("spotless", "mod-b", true),
		ciExpectation("archunit", "mod-a", true),
		ciExpectation("archunit", "mod-b", true),
	})

	pmdCalls := 0
	spotlessCalls := 0
	archCalls := 0
	runner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		switch {
		case spec.Path == f.pmdBin:
			pmdCalls++
			srcArg := ciArgAfter(spec.Args, "-d")
			report := ciArgAfter(spec.Args, "-r")
			// AuxClasspath must still include both modules for cross-module resolution.
			aux := ciArgAfter(spec.Args, "--aux-classpath")
			if !strings.Contains(aux, modACls) || !strings.Contains(aux, modBCls) {
				t.Fatalf("pmd aux-classpath should retain full classes dirs, got %q", aux)
			}
			if strings.Contains(srcArg, "mod-a") && !strings.Contains(srcArg, "mod-b") {
				_ = os.WriteFile(report, []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"><file name="mod-a/src/main/java/com/example/a/Bad.java"><violation beginline="1" rule="EmptyCatchBlock">msg</violation></file></pmd>`), 0o600)
				return executil.Result{ExitCode: 4}, nil
			}
			if strings.Contains(srcArg, "mod-b") && !strings.Contains(srcArg, "mod-a") {
				_ = os.WriteFile(report, []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"></pmd>`), 0o600)
				return executil.Result{ExitCode: 0}, nil
			}
			t.Fatalf("expected module-scoped PMD -d arg, got %q", srcArg)
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.spotlessJar):
			spotlessCalls++
			filesFrom := ciArgPrefix(spec.Args, "--files-from=")
			listBytes, _ := os.ReadFile(filesFrom)
			list := string(listBytes)
			report := ciArgPrefix(spec.Args, "--report=")
			if strings.Contains(list, "mod-a/src/main/java/com/example/a/Bad.java") && !strings.Contains(list, "mod-b/") {
				_ = os.WriteFile(report, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"VIOLATION","executed_count":1,"violation_files":["mod-a/src/main/java/com/example/a/Bad.java"],"error_files":[],"reason":"formatting_violations"}`), 0o600)
				return executil.Result{ExitCode: 1}, nil
			}
			if strings.Contains(list, "mod-b/src/main/java/com/example/b/Good.java") && !strings.Contains(list, "mod-a/") {
				_ = os.WriteFile(report, []byte(`{"schema_version":1,"tool":"spotless-cli","status":"PASS","executed_count":1,"violation_files":[],"error_files":[],"reason":"all_files_formatted"}`), 0o600)
				return executil.Result{ExitCode: 0}, nil
			}
			t.Fatalf("expected module-scoped spotless file list, got %q", list)
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.archJar):
			archCalls++
			// ArchUnit MUST run once across the full repository graph closure.
			if !strings.Contains(joined, modACls) || !strings.Contains(joined, modBCls) {
				t.Fatalf("archunit must receive full-repo classes closure, got args: %v", spec.Args)
			}
			report := ciArgPrefix(spec.Args, "--report=")
			_ = os.WriteFile(report, []byte(f.archReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}

	resultsPath := filepath.Join(t.TempDir(), "results.json")
	opts := ciOptionsWithTools(planPath, f, runner)
	opts.ConfigPath = cfgPath
	opts.ResultsOutPath = resultsPath
	opts.CompileOK = true
	opts.CompileOKSet = true
	out := Run(context.Background(), opts)
	if out.ExitCode != 1 {
		t.Fatalf("expected VIOLATION/1 from mod-a, got %d: %s", out.ExitCode, out.JSON)
	}
	if pmdCalls != 2 || spotlessCalls != 2 || archCalls != 1 {
		t.Fatalf("expected pmd=2 spotless=2 archunit=1, got pmd=%d spotless=%d archunit=%d", pmdCalls, spotlessCalls, archCalls)
	}

	rf, _ := os.Open(resultsPath)
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatal(err)
	}
	statusByKey := map[string]verdict.Status{}
	for _, r := range bundle.Results {
		statusByKey[r.CheckID+":"+r.Module] = r.Status
	}
	if statusByKey["pmd:mod-a"] != verdict.StatusViolation || statusByKey["pmd:mod-b"] != verdict.StatusPass {
		t.Fatalf("wrong PMD per-module attribution: %+v", statusByKey)
	}
	if statusByKey["spotless:mod-a"] != verdict.StatusViolation || statusByKey["spotless:mod-b"] != verdict.StatusPass {
		t.Fatalf("wrong Spotless per-module attribution: %+v", statusByKey)
	}
	if statusByKey["archunit:mod-a"] != verdict.StatusPass || statusByKey["archunit:mod-b"] != verdict.StatusPass {
		t.Fatalf("wrong ArchUnit attribution: %+v", statusByKey)
	}
	if bundle.Metrics == nil || bundle.Metrics.TotalChecks != 6 || bundle.Metrics.ViolationCount != 2 || bundle.Metrics.PassCount != 4 {
		t.Fatalf("unexpected multi-module metrics: %+v", bundle.Metrics)
	}
}

func TestCIModulePathTraversalAndSymlinkRejected(t *testing.T) {
	f := setupCIFixture(t)
	if err := os.Symlink(t.TempDir(), filepath.Join(f.repo, "sym-mod")); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		module string
		reason string
	}{
		{"dotdot", "../escape", "invalid_module_path"},
		{"backslash", `mod\a`, "invalid_module_path"},
		{"symlink", "sym-mod", "module_symlink_forbidden"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", tc.module, true)})
			runner := &ciStubRunner{}
			opts := ciOptionsWithTools(planPath, f, runner)
			opts.CompileOK = true
			opts.CompileOKSet = true
			out := Run(context.Background(), opts)
			if out.ExitCode != 2 || !strings.Contains(string(out.JSON), tc.reason) || len(runner.specs) != 0 {
				t.Fatalf("module %s expected %s/2 with zero calls, got %d: %s (calls=%d)", tc.module, tc.reason, out.ExitCode, out.JSON, len(runner.specs))
			}
		})
	}
}

func TestCIRulesPackExtraFileRootSymlinkAndMissingAssetOverride(t *testing.T) {
	f := setupCIFixture(t)
	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
	noRun := &ciStubRunner{}

	// P0-1: Extra unlisted file in controlled dir rejected.
	extraDir, _ := createTestRulesPack(t, "2026.12.1", "0.2.0")
	if err := os.WriteFile(filepath.Join(extraDir, "pmd", "extra-unlisted.xml"), []byte("<ruleset/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	outExtra := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: extraDir, XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outExtra.ExitCode != 2 || len(noRun.specs) != 0 {
		t.Fatalf("expected ERROR/2 for extra unlisted file, got %d: %s (calls=%d)", outExtra.ExitCode, outExtra.JSON, len(noRun.specs))
	}

	// P0-1: Root-level symlink inside pack rejected.
	symDir, _ := createTestRulesPack(t, "2026.12.1", "0.2.0")
	if err := os.Symlink("/etc/hosts", filepath.Join(symDir, "root-symlink")); err != nil {
		t.Fatal(err)
	}
	outSym := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: symDir, XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outSym.ExitCode != 2 || !strings.Contains(string(outSym.JSON), "rules_symlink_forbidden") || len(noRun.specs) != 0 {
		t.Fatalf("expected rules_symlink_forbidden/2 for root symlink, got %d: %s (calls=%d)", outSym.ExitCode, outSym.JSON, len(noRun.specs))
	}

	// P1-4: Pack missing an asset + explicit CLI override for that asset must fail closed.
	minimalDir := t.TempDir()
	dummyRel := "sync/AGENTS.block.md"
	dummyData := []byte("<!-- ok -->\n")
	_ = os.MkdirAll(filepath.Join(minimalDir, "sync"), 0o755)
	_ = os.WriteFile(filepath.Join(minimalDir, dummyRel), dummyData, 0o644)
	dSum := sha256.Sum256(dummyData)
	mb, _ := json.Marshal(rulespack.Manifest{
		SchemaVersion:  1,
		RulesVersion:   "2026.12.1",
		MinXzhiVersion: "0.2.0",
		Files:          []rulespack.FileEntry{{Path: dummyRel, SHA256: hex.EncodeToString(dSum[:]), SizeBytes: int64(len(dummyData))}},
	})
	_ = os.WriteFile(filepath.Join(minimalDir, rulespack.ManifestFileName), mb, 0o644)

	overrides := []struct {
		name string
		set  func(*Options)
	}{
		{"pmd-ruleset", func(o *Options) { o.PMDRuleset = f.ruleset }},
		{"formatter-xml", func(o *Options) { o.FormatterXML = f.formatter }},
		{"archunit-config", func(o *Options) { o.ArchUnitConfig = f.archConfig }},
	}
	for _, tc := range overrides {
		t.Run("missing_asset_"+tc.name, func(t *testing.T) {
			opts := Options{
				Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
				JRE21Home: f.jre, PMDBin: f.pmdBin,
				RulesPackDir: minimalDir, XzhiVersion: "0.2.0-phase2", CompileOK: true, CompileOKSet: true, Runner: noRun,
			}
			tc.set(&opts)
			out := Run(context.Background(), opts)
			if out.ExitCode != 2 || !strings.Contains(string(out.JSON), "rules_pack_override_forbidden") || len(noRun.specs) != 0 {
				t.Fatalf("%s override with missing pack asset expected rules_pack_override_forbidden/2, got %d: %s", tc.name, out.ExitCode, out.JSON)
			}
		})
	}
}

func TestCIMissingConcreteModuleReturnsUncovered(t *testing.T) {
	f := setupCIFixture(t)
	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "does-not-exist-mod", true),
		ciExpectation("spotless", "does-not-exist-mod", true),
	})
	resultsPath := filepath.Join(t.TempDir(), "results.json")
	noRun := &ciStubRunner{}
	opts := ciOptionsWithTools(planPath, f, noRun)
	opts.ResultsOutPath = resultsPath
	opts.CompileOK = true
	opts.CompileOKSet = true
	out := Run(context.Background(), opts)
	if out.ExitCode != 3 {
		t.Fatalf("missing concrete module must return UNCOVERED/3, got %d: %s", out.ExitCode, out.JSON)
	}
	if len(noRun.specs) != 0 {
		t.Fatalf("missing concrete module must not fall back to whole-repo execution, got %d calls", len(noRun.specs))
	}
	rf, err := os.Open(resultsPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.Close()
	bundle, err := verdict.ParseResultBundle(rf)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range bundle.Results {
		if r.Status != verdict.StatusUncovered || r.Reason != "module_missing" {
			t.Fatalf("expected UNCOVERED/module_missing, got %+v", r)
		}
	}
}

func TestBoundArchitectureRequiresLockedDefaultRules(t *testing.T) {
	pack, repo := t.TempDir(), t.TempDir()
	declaration := `{"schema_version":1,"prefixes":{"org.template":"base_packages"}}`
	binding := []byte(`{"schema_version":1,"base_packages":["org.demo"],"domain_packages":["org.demo.domain"],"service_packages":["org.demo.service"],"infra_packages":["org.demo.infra"]}`)
	if err := os.MkdirAll(filepath.Join(pack, "archunit"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pack, architecture.PolicyName), []byte(declaration), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.Marshal(rulespack.Manifest{SchemaVersion: 1, RulesVersion: "2026.12.2", MinXzhiVersion: "0.4.0",
		Files: []rulespack.FileEntry{{Path: architecture.PolicyName, SHA256: architecture.Digest([]byte(declaration)), SizeBytes: int64(len(declaration))}}})
	if err := os.WriteFile(filepath.Join(pack, rulespack.ManifestFileName), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".xiezhi"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, architecture.FileName), binding, 0o644); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(repo, ".xiezhi", "archunit-config.json")
	if err := os.WriteFile(config, []byte(`{"schema_version":1,"base_package":"org.template","domain_packages":[],"service_packages":[],"infra_packages":[],"forbidden_domain_imports":[],"check_cycles":false}`), 0o644); err != nil {
		t.Fatal(err)
	}
	bindingSHA := architecture.Digest(binding)
	_, cleanup, err := bindArchitecture(Options{RepoPath: repo, RulesPackDir: pack, XzhiVersion: "0.4.0",
		ArchUnitBindingsSHA256: bindingSHA}, config, architecture.PolicyDigest(architecture.Digest(manifest), bindingSHA))
	defer cleanup()
	if err == nil || err.Error() != "architecture_binding_rules_missing" {
		t.Fatalf("missing locked rules must fail closed, got %v", err)
	}
}

func TestCITimingsSidecarFailurePreservesVerdictAndKeys(t *testing.T) {
	f := setupCIFixture(t)
	planPath, _ := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("unimplemented-check", "", true),
	})
	dir := t.TempDir()
	resultsPath := filepath.Join(dir, "results.json")
	if err := os.Mkdir(resultsPath+".evidence.json", 0o755); err != nil {
		t.Fatal(err)
	}
	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, ResultsOutPath: resultsPath, RepoPath: f.repo,
		Runner: &ciStubRunner{},
	})
	if out.ExitCode != 3 {
		t.Fatalf("timings-only sidecar failure must preserve UNCOVERED/3, got %d: %s", out.ExitCode, out.JSON)
	}
	// Normal path emits all 8 *_ms keys.
	resultsOK := filepath.Join(t.TempDir(), "results.json")
	outOK := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, ResultsOutPath: resultsOK, RepoPath: f.repo,
		Runner: &ciStubRunner{},
	})
	if outOK.ExitCode != 3 {
		t.Fatalf("expected UNCOVERED/3, got %d: %s", outOK.ExitCode, outOK.JSON)
	}
	raw, err := os.ReadFile(resultsOK + ".evidence.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		TimingsMS map[string]int64 `json:"timings_ms"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"manifest_rules_ms", "compile_ms", "discovery_ms", "pmd_ms", "spotless_ms", "archunit_ms", "enforcer_ms", "verdict_write_ms"} {
		if _, ok := doc.TimingsMS[k]; !ok {
			t.Errorf("missing timings_ms key %q in %v", k, doc.TimingsMS)
		}
	}

	// Mandatory coverage evidence aliasing the plan file must fail closed without overwriting results.json.
	aliasDir := t.TempDir()
	aliasResults := filepath.Join(aliasDir, "results.json")
	aliasPlan := aliasResults + ".evidence.json"
	if err := os.WriteFile(aliasResults, []byte("sentinel-keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srcPlan, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("archunit", "", true)})
	planBytes, err := os.ReadFile(srcPlan)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(aliasPlan, planBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	archRunner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		reportV2 := `{"schema_version":2,"tool":"archunit-runner","status":"PASS","executed_count":5,"rule_coverage":{"package_cycle":5,"domain_forbidden_dependency":4},"violations":[],"missing_shards":[],"reason":"all_rules_passed"}`
		_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(reportV2), 0o600)
		return executil.Result{ExitCode: 0}, nil
	}}
	outAlias := Run(context.Background(), Options{
		Stage: "ci", PlanPath: aliasPlan, ResultsOutPath: aliasResults, RepoPath: f.repo,
		JRE21Home: f.jre, ArchUnitJar: f.archJar, ArchUnitConfig: f.archConfig,
		CompileOK: true, CompileOKSet: true, Runner: archRunner,
	})
	if outAlias.ExitCode != 2 || !strings.Contains(string(outAlias.JSON), "results_out_must_not_alias_plan") {
		t.Fatalf("expected results_out_must_not_alias_plan/2, got %d: %s", outAlias.ExitCode, outAlias.JSON)
	}
	kept, err := os.ReadFile(aliasResults)
	if err != nil || string(kept) != "sentinel-keep\n" {
		t.Fatalf("existing results.json was overwritten: %q err=%v", kept, err)
	}
}
