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
	planPath, plan := writeCIPlanFile(t, []verdict.CheckExpectation{
		ciExpectation("pmd", "", true),
		ciExpectation("spotless", "", true),
		ciExpectation("archunit", "", true),
	})
	plan.PolicyDigest = manifestSHA
	pb, _ := json.Marshal(plan)
	if err := os.WriteFile(planPath, pb, 0o600); err != nil {
		t.Fatal(err)
	}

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
	_, _, cleanup, err := bindArchitecture(Options{RepoPath: repo, RulesPackDir: pack, XzhiVersion: "0.4.0",
		ArchUnitBindingsSHA256: bindingSHA}, config, architecture.PolicyDigest(architecture.Digest(manifest), bindingSHA), nil)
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

func writeTestManifestFile(t *testing.T, tools map[string]map[string]any) (path, sha string) {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"tools":          tools,
	})
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return path, hex.EncodeToString(sum[:])
}

func fileSHA256Test(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func createTestRulesPackWithGitleaks(t *testing.T, ver, minXzhi string) (dir, manifestSHA string) {
	t.Helper()
	dir = t.TempDir()
	files := map[string][]byte{
		rulespack.RelPMDRuleset:     []byte(`<ruleset name="enterprise"></ruleset>` + "\n"),
		rulespack.RelFormatterXML:   []byte(`<profiles version="21"></profiles>` + "\n"),
		rulespack.RelArchUnitConfig: []byte(`{"schema_version":1,"base_package":"org.template","domain_packages":["org.template.domain"],"service_packages":["org.template.service"],"infra_packages":["org.template.infra"],"forbidden_domain_imports":["org.template.infra"],"check_cycles":true}` + "\n"),
		architecture.PolicyName:     []byte(`{"schema_version":1,"prefixes":{"org.template":"base_packages","org.template.domain":"domain_packages","org.template.service":"service_packages","org.template.infra":"infra_packages"}}` + "\n"),
		rulespack.RelGitleaksConfig: []byte("[extend]\nuseDefault = true\n"),
		rulespack.RelGitleaksIgnore: []byte(""),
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
	mb, err := json.MarshalIndent(rulespack.Manifest{
		SchemaVersion:  1,
		RulesVersion:   ver,
		MinXzhiVersion: minXzhi,
		Files:          entries,
	}, "", "  ")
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

func TestCIAntiBypassToolDigestAndPolicyDigestWithoutBindings(t *testing.T) {
	f := setupCIFixture(t)
	packDir, _ := createTestRulesPack(t, "2026.12.1", "0.2.0")
	manifestPath, _ := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"pmd":             {"version": "7.7.0", "path": f.pmdBin, "sha256": fileSHA256Test(t, f.pmdBin)},
	})

	// 1. Forged plan.ToolDigest with real manifest must fail closed with manifest_tool_digest_mismatch.
	planTool, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
	noRun := &ciStubRunner{}
	outTool := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planTool, RepoPath: f.repo, ManifestPath: manifestPath,
		PMDRuleset: f.ruleset, CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outTool.ExitCode != 2 || !strings.Contains(string(outTool.JSON), "manifest_tool_digest_mismatch") || len(noRun.specs) != 0 {
		t.Fatalf("forged ToolDigest expected manifest_tool_digest_mismatch/2 with 0 calls, got %d: %s (calls=%d)", outTool.ExitCode, outTool.JSON, len(noRun.specs))
	}

	// 2. Without archunit-bindings.json, forged plan.PolicyDigest with --rules-pack must fail closed with policy_digest_mismatch.
	planPolicy, _ := writeCIPlanFile(t, []verdict.CheckExpectation{ciExpectation("pmd", "", true)})
	outPolicy := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPolicy, RepoPath: f.repo,
		JRE21Home: f.jre, PMDBin: f.pmdBin,
		RulesPackDir: packDir, XzhiVersion: "0.2.0-phase2",
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outPolicy.ExitCode != 2 || !strings.Contains(string(outPolicy.JSON), "policy_digest_mismatch") || len(noRun.specs) != 0 {
		t.Fatalf("forged PolicyDigest without bindings expected policy_digest_mismatch/2 with 0 calls, got %d: %s (calls=%d)", outPolicy.ExitCode, outPolicy.JSON, len(noRun.specs))
	}
}

func TestCIAntiBypassVerifyHeadAndExpectedTargetSHA(t *testing.T) {
	f := setupCIFixture(t)
	packDir, packSHA := createTestRulesPackWithGitleaks(t, "2026.12.3", "0.4.0")
	manifestPath, manifestSHA := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"pmd":             {"version": "7.7.0", "path": f.pmdBin, "sha256": fileSHA256Test(t, f.pmdBin)},
		"spotless_cli":    {"version": "3.1.1", "path": f.spotlessJar, "sha256": fileSHA256Test(t, f.spotlessJar)},
		"archunit_runner": {"version": "1.3.0", "path": f.archJar, "sha256": fileSHA256Test(t, f.archJar)},
	})
	runGitTest(t, f.repo, "init", "-b", "main")
	runGitTest(t, f.repo, "add", ".")
	runGitTest(t, f.repo, "commit", "-m", "chore: commit a")
	shaA := runGitTest(t, f.repo, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(f.repo, "README.md"), []byte("change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, f.repo, "add", "README.md")
	runGitTest(t, f.repo, "commit", "-m", "feat: commit b")
	shaB := runGitTest(t, f.repo, "rev-parse", "HEAD")

	writePlanWithSubject := func(subj verdict.Subject) string {
		t.Helper()
		exp := ciExpectation("pmd", "", true)
		exp.RequireNonzeroExecuted = true
		p, plan := writeCIPlanFile(t, []verdict.CheckExpectation{exp})
		plan.Subject = subj
		plan.ToolDigest = manifestSHA
		plan.PolicyDigest = packSHA
		b, _ := json.Marshal(plan)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// HEAD (shaB) != TargetSHA (shaA) => subject_head_mismatch with 0 tool calls.
	planMismatch := writePlanWithSubject(verdict.Subject{Kind: "commit_range", ObjectFormat: "sha1", BaseSHA: shaA, TargetSHA: shaA})
	outMismatch := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planMismatch, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		ExpectedChecks: []string{"pmd"}, VerifyHead: true, CompileOK: true, CompileOKSet: true,
		Runner: executil.SystemRunner{},
	})
	if outMismatch.ExitCode != 2 || !strings.Contains(string(outMismatch.JSON), "subject_head_mismatch") {
		t.Fatalf("HEAD mismatch expected subject_head_mismatch/2, got %d: %s", outMismatch.ExitCode, outMismatch.JSON)
	}

	// ExpectedTargetSHA mismatch => subject_head_mismatch.
	planB := writePlanWithSubject(verdict.Subject{Kind: "commit_range", ObjectFormat: "sha1", BaseSHA: shaA, TargetSHA: shaB})
	outExp := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planB, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		ExpectedChecks: []string{"pmd"}, VerifyHead: true, ExpectedTargetSHA: shaA,
		CompileOK: true, CompileOKSet: true, Runner: executil.SystemRunner{},
	})
	if outExp.ExitCode != 2 || !strings.Contains(string(outExp.JSON), "subject_head_mismatch") {
		t.Fatalf("ExpectedTargetSHA mismatch expected subject_head_mismatch/2, got %d: %s", outExp.ExitCode, outExp.JSON)
	}

	// Subdirectory of git repo rejected as subject_repo_not_toplevel (P1-3).
	subDir := filepath.Join(f.repo, "src")
	outSub := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planB, RepoPath: subDir,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		ExpectedChecks: []string{"pmd"}, VerifyHead: true, ExpectedTargetSHA: shaB,
		CompileOK: true, CompileOKSet: true, Runner: executil.SystemRunner{},
	})
	if outSub.ExitCode != 2 || !strings.Contains(string(outSub.JSON), "subject_repo_not_toplevel") {
		t.Fatalf("subdir RepoPath expected subject_repo_not_toplevel/2, got %d: %s", outSub.ExitCode, outSub.JSON)
	}

	// Exact match (including MergeResultSHA == HEAD on detached HEAD) proceeds and passes (P1-3).
	runGitTest(t, f.repo, "checkout", "--detach", shaB)
	pmdPassRunner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		if filepath.Base(spec.Path) == "git" {
			return executil.SystemRunner{}.Run(ctx, spec)
		}
		if spec.Path == f.pmdBin {
			_ = os.WriteFile(ciArgAfter(spec.Args, "-r"), []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	planMerge := writePlanWithSubject(verdict.Subject{Kind: "commit_range", ObjectFormat: "sha1", BaseSHA: shaA, TargetSHA: shaA, MergeResultSHA: shaB})
	outOK := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planMerge, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		ExpectedChecks: []string{"pmd"}, VerifyHead: true, ExpectedTargetSHA: shaB,
		CompileOK: true, CompileOKSet: true, Runner: pmdPassRunner,
	})
	if outOK.ExitCode != 0 {
		t.Fatalf("matching MergeResultSHA == detached HEAD expected PASS/0, got %d: %s", outOK.ExitCode, outOK.JSON)
	}
}

func TestCIAntiBypassCentralPolicyIgnoresRepoConfigAndBlocksDowngrade(t *testing.T) {
	f := setupCIFixture(t)
	packDir, packSHA := createTestRulesPackWithGitleaks(t, "2026.12.3", "0.4.0")
	manifestPath, manifestSHA := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"pmd":             {"version": "7.7.0", "path": f.pmdBin, "sha256": fileSHA256Test(t, f.pmdBin)},
		"spotless_cli":    {"version": "3.1.1", "path": f.spotlessJar, "sha256": fileSHA256Test(t, f.spotlessJar)},
		"archunit_runner": {"version": "1.3.0", "path": f.archJar, "sha256": fileSHA256Test(t, f.archJar)},
	})
	// PR attempts to disable PMD in repo's .xiezhi/config.yaml.
	if err := os.WriteFile(filepath.Join(f.repo, ".xiezhi", "config.yaml"), []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: off\n  spotless: off\n  archunit: off\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "central-policy.yaml")
	if err := os.WriteFile(policyPath, []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n  spotless: block\n  archunit: block\n  enforcer: warn\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	writeProtectedPlan := func(exps []verdict.CheckExpectation, approvedEmpty string) string {
		t.Helper()
		p, plan := writeCIPlanFile(t, exps)
		plan.ToolDigest = manifestSHA
		plan.PolicyDigest = packSHA
		plan.ApprovedEmptyReason = approvedEmpty
		b, _ := json.Marshal(plan)
		_ = os.WriteFile(p, b, 0o600)
		return p
	}
	blockExp := func(id, mod string) verdict.CheckExpectation {
		e := ciExpectation(id, mod, true)
		e.RequireNonzeroExecuted = true
		return e
	}

	// 1. With --policy-config + --checks pmd, repo .xiezhi/config.yaml is ignored and PMD still runs & blocks.
	planBlock := writeProtectedPlan([]verdict.CheckExpectation{blockExp("pmd", "")}, "")
	pmdViolRunner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		if spec.Path == f.pmdBin {
			_ = os.WriteFile(ciArgAfter(spec.Args, "-r"), []byte(f.pmdReportXML), 0o600)
			return executil.Result{ExitCode: 4}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planBlock, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"pmd"},
		CompileOK: true, CompileOKSet: true, Runner: pmdViolRunner,
	})
	if out.ExitCode != 1 {
		t.Fatalf("central policy must override repo pmd=off and block (1), got %d: %s", out.ExitCode, out.JSON)
	}

	noRun := &ciStubRunner{}

	// 2. Plan downgrading PMD to warn while central policy is block => rejected via ValidatePolicyUpgrade.
	planWarn := writeProtectedPlan([]verdict.CheckExpectation{
		{CheckID: "pmd", Module: "", Required: false, Level: "warn", Applicable: true, RequireNonzeroExecuted: true},
	}, "attempted_downgrade")
	outWarn := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planWarn, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"pmd"},
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outWarn.ExitCode != 2 || !strings.Contains(string(outWarn.JSON), "policy_upgrade_downgraded") || len(noRun.specs) != 0 {
		t.Fatalf("plan level downgrade expected policy_upgrade_downgraded/2 with 0 calls, got %d: %s", outWarn.ExitCode, outWarn.JSON)
	}

	// 3. Plan marking PMD inapplicable on a Java repo while central policy is block => rejected.
	planDisable := writeProtectedPlan([]verdict.CheckExpectation{
		{CheckID: "pmd", Module: "", Required: false, Level: "warn", Applicable: false, ApplicabilityReason: "fake"},
	}, "fake")
	outDis := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planDisable, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"pmd"},
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outDis.ExitCode != 2 || !strings.Contains(string(outDis.JSON), "policy_upgrade_disabled_expectation") || len(noRun.specs) != 0 {
		t.Fatalf("plan disabling java check expected policy_upgrade_disabled_expectation/2, got %d: %s", outDis.ExitCode, outDis.JSON)
	}

	// 4. P1-1: Independent baseline catches omitted checks (plan has only pmd, scope requires java).
	outOmitted := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planBlock, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"java"},
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outOmitted.ExitCode != 2 || !strings.Contains(string(outOmitted.JSON), "policy_upgrade_removed_expectation") || len(noRun.specs) != 0 {
		t.Fatalf("omitted spotless/archunit expected policy_upgrade_removed_expectation/2, got %d: %s", outOmitted.ExitCode, outOmitted.JSON)
	}

	// 5. P1-1: Independent baseline catches narrowed module scope ("core" instead of whole-repo "").
	planNarrow := writeProtectedPlan([]verdict.CheckExpectation{blockExp("pmd", "core")}, "")
	outNarrow := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planNarrow, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"pmd"},
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outNarrow.ExitCode != 2 || !strings.Contains(string(outNarrow.JSON), "policy_upgrade_removed_expectation") || len(noRun.specs) != 0 {
		t.Fatalf("narrowed module scope expected policy_upgrade_removed_expectation/2, got %d: %s", outNarrow.ExitCode, outNarrow.JSON)
	}

	// 6. P1-1: Central policy enabling enforcer=block on Maven repo catches plan omitting enforcer.
	enforcerPolicy := filepath.Join(t.TempDir(), "enforcer-policy.json")
	if err := os.WriteFile(enforcerPolicy, []byte(`{"schema_version":1,"rules":{"gitleaks":"block","pmd":"block","spotless":"block","archunit":"block","enforcer":"block"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	planNoEnforcer := writeProtectedPlan([]verdict.CheckExpectation{
		blockExp("pmd", ""), blockExp("spotless", ""), blockExp("archunit", ""),
	}, "")
	outNoEnf := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planNoEnforcer, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: enforcerPolicy, ExpectedChecks: []string{"java"},
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outNoEnf.ExitCode != 2 || !strings.Contains(string(outNoEnf.JSON), "policy_upgrade_removed_expectation") || len(noRun.specs) != 0 {
		t.Fatalf("omitted central enforcer=block expected policy_upgrade_removed_expectation/2, got %d: %s", outNoEnf.ExitCode, outNoEnf.JSON)
	}

	// 7. P1-1: Downgrading require_nonzero_executed to false is rejected.
	planZero := writeProtectedPlan([]verdict.CheckExpectation{ciExpectation("pmd", "", true)}, "")
	outZero := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planZero, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"pmd"},
		CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outZero.ExitCode != 2 || !strings.Contains(string(outZero.JSON), "policy_upgrade_downgraded_nonzero") || len(noRun.specs) != 0 {
		t.Fatalf("downgraded require_nonzero_executed expected policy_upgrade_downgraded_nonzero/2, got %d: %s", outZero.ExitCode, outZero.JSON)
	}

	// 8. Policy config inside checked repo is rejected.
	outInRepo := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planBlock, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: filepath.Join(f.repo, ".xiezhi", "config.yaml"),
		Runner: noRun,
	})
	if outInRepo.ExitCode != 2 || !strings.Contains(string(outInRepo.JSON), "policy_config_in_repo_forbidden") {
		t.Fatalf("repo-local policy config expected policy_config_in_repo_forbidden/2, got %d: %s", outInRepo.ExitCode, outInRepo.JSON)
	}
}

func TestCIAntiBypassProtectedArchUnitBaselineAndManifestLock(t *testing.T) {
	f := setupCIFixture(t)
	packDir, packSHA := createTestRulesPackWithGitleaks(t, "2026.12.3", "0.4.0")
	manifestPath, manifestSHA := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"archunit_runner": {"version": "1.3.0", "path": f.archJar, "sha256": fileSHA256Test(t, f.archJar)},
	})
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	_ = os.WriteFile(policyPath, []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n  spotless: block\n  archunit: block\n"), 0o600)

	exp := ciExpectation("archunit", "", true)
	exp.RequireNonzeroExecuted = true
	planPath, plan := writeCIPlanFile(t, []verdict.CheckExpectation{exp})
	plan.ToolDigest = manifestSHA
	plan.PolicyDigest = packSHA
	pb, _ := json.Marshal(plan)
	_ = os.WriteFile(planPath, pb, 0o600)

	// P0-5: PR adds .xiezhi/archunit-baseline inside repo -> protected CI ignores it and records audit flag.
	repoBaseline := filepath.Join(f.repo, ".xiezhi", "archunit-baseline")
	if err := os.MkdirAll(repoBaseline, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoBaseline, "violations.txt"), []byte("suppressed\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var sawBaselineFlag bool
	archRunner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		for _, a := range spec.Args {
			if strings.HasPrefix(a, "--baseline-dir=") {
				sawBaselineFlag = true
			}
		}
		_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(f.archReport), 0o600)
		return executil.Result{ExitCode: 0}, nil
	}}
	resPath := filepath.Join(t.TempDir(), "arch-results.json")
	out := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, ResultsOutPath: resPath, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"archunit"},
		CompileOK: true, CompileOKSet: true, Runner: archRunner,
	})
	if out.ExitCode != 0 {
		t.Fatalf("expected PASS/0 ignoring PR baseline, got %d: %s", out.ExitCode, out.JSON)
	}
	if sawBaselineFlag {
		t.Fatal("protected CI mode must NOT pass PR worktree .xiezhi/archunit-baseline to archunit-runner")
	}
	evBytes, err := os.ReadFile(resPath + ".evidence.json")
	if err != nil || !strings.Contains(string(evBytes), `"ignored_repo_archunit_baseline": true`) {
		t.Fatalf("expected ignored_repo_archunit_baseline audit marker in %s (err=%v)", evBytes, err)
	}

	// P0-5: Explicit --archunit-baseline pointing inside repo fails closed.
	noRun := &ciStubRunner{}
	outInRepoBase := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"archunit"},
		ArchUnitBaseline: repoBaseline, CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outInRepoBase.ExitCode != 2 || !strings.Contains(string(outInRepoBase.JSON), "archunit_baseline_in_repo_forbidden") || len(noRun.specs) != 0 {
		t.Fatalf("repo-local --archunit-baseline expected archunit_baseline_in_repo_forbidden/2, got %d: %s", outInRepoBase.ExitCode, outInRepoBase.JSON)
	}

	// P0-5: Explicit trusted --archunit-baseline outside repo IS passed to archunit-runner.
	trustedBaseline := t.TempDir()
	sawBaselineFlag = false
	outTrustedBase := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"archunit"},
		ArchUnitBaseline: trustedBaseline, CompileOK: true, CompileOKSet: true, Runner: archRunner,
	})
	if outTrustedBase.ExitCode != 0 || !sawBaselineFlag {
		t.Fatalf("trusted external baseline expected PASS with --baseline-dir passed, got rc=%d saw=%v out=%s", outTrustedBase.ExitCode, sawBaselineFlag, outTrustedBase.JSON)
	}

	// P1-2: Protected mode requires --manifest and --rules-pack, and blocks CLI tool overrides.
	outNoMan := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"archunit"}, Runner: noRun,
	})
	if outNoMan.ExitCode != 2 || !strings.Contains(string(outNoMan.JSON), "manifest_required") {
		t.Fatalf("protected mode without manifest expected manifest_required/2, got %d: %s", outNoMan.ExitCode, outNoMan.JSON)
	}
	outNoPack := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		ManifestPath: manifestPath, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"archunit"}, Runner: noRun,
	})
	if outNoPack.ExitCode != 2 || !strings.Contains(string(outNoPack.JSON), "rules_pack_required") {
		t.Fatalf("protected mode without rules-pack expected rules_pack_required/2, got %d: %s", outNoPack.ExitCode, outNoPack.JSON)
	}
	outOverride := Run(context.Background(), Options{
		Stage: "ci", PlanPath: planPath, RepoPath: f.repo,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"archunit"},
		ArchUnitJar: filepath.Join(t.TempDir(), "evil-archunit.jar"), Runner: noRun,
	})
	if outOverride.ExitCode != 2 || !strings.Contains(string(outOverride.JSON), "manifest_tool_override_forbidden") {
		t.Fatalf("CLI override of manifest tool expected manifest_tool_override_forbidden/2, got %d: %s", outOverride.ExitCode, outOverride.JSON)
	}
}

func TestCIPlanMavenPomOnlyAndMergeResultSHAParity(t *testing.T) {
	packDir, _ := createTestRulesPackWithGitleaks(t, "2026.12.3", "0.4.0")
	argsLog := filepath.Join(t.TempDir(), "gl-args.txt")
	glStub := filepath.Join(t.TempDir(), "gitleaks")
	if err := os.WriteFile(glStub, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \""+argsLog+"\"\nprintf '[]'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestPath, _ := writeTestManifestFile(t, map[string]map[string]any{
		"gitleaks": {"version": "8.30.1", "path": glStub, "sha256": fileSHA256Test(t, glStub)},
	})

	// P1-5: Repo with pom.xml and empty src/main/java/.gitkeep (no hand-written .java files pre-build)
	// must NOT be approved empty; pmd/archunit remain applicable/required while spotless is explicitly
	// inapplicable for codegen-only repos, and PMD falls back to target/generated-sources.
	f := setupCIFixture(t)
	pomRepo := t.TempDir()
	if err := os.WriteFile(filepath.Join(pomRepo, "pom.xml"), []byte("<project/>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pomRepo, "src", "main", "java"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pomRepo, "src", "main", "java", ".gitkeep"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	fullManifest, _ := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"pmd":             {"version": "7.7.0", "path": f.pmdBin, "sha256": fileSHA256Test(t, f.pmdBin)},
		"spotless_cli":    {"version": "3.1.1", "path": f.spotlessJar, "sha256": fileSHA256Test(t, f.spotlessJar)},
		"archunit_runner": {"version": "1.3.0", "path": f.archJar, "sha256": fileSHA256Test(t, f.archJar)},
		"gitleaks":        {"version": "8.30.1", "path": glStub, "sha256": fileSHA256Test(t, glStub)},
	})
	pomPlan, err := GeneratePlan(PlanOptions{
		RepoPath:     pomRepo,
		TargetSHA:    strings.Repeat("1", 40),
		ManifestPath: fullManifest,
		RulesPackDir: packDir,
		XzhiVersion:  "0.4.0",
		Checks:       []string{"java"},
	})
	if err != nil {
		t.Fatalf("GeneratePlan(pom-only repo): %v", err)
	}
	if pomPlan.ApprovedEmptyReason != "" {
		t.Fatalf("pom-only repo must not have approved_empty_reason, got %q", pomPlan.ApprovedEmptyReason)
	}
	byID := map[string]verdict.CheckExpectation{}
	for _, exp := range pomPlan.Expectations {
		byID[exp.CheckID] = exp
	}
	for _, id := range []string{"pmd", "archunit"} {
		exp := byID[id]
		if !exp.Applicable || !exp.Required || exp.ApplicabilityReason != "maven_pom_detected" {
			t.Fatalf("pom-only %s should be applicable/required/maven_pom_detected, got %+v", id, exp)
		}
	}
	if sp := byID["spotless"]; sp.Applicable || sp.ApplicabilityReason != "no_handwritten_java_sources_for_spotless" {
		t.Fatalf("pom-only spotless should be explicitly inapplicable, got %+v", sp)
	}
	// End-to-end P1-5 regression: simulate Maven build producing only target/generated-sources + target/classes,
	// then run `xzhi check --stage=ci` and verify adjudication passes with spotless recorded in ExcludedItems.
	genSrc := filepath.Join(pomRepo, "target", "generated-sources", "gen", "Gen.java")
	genCls := filepath.Join(pomRepo, "target", "classes", "gen", "Gen.class")
	_ = os.MkdirAll(filepath.Dir(genSrc), 0o755)
	_ = os.MkdirAll(filepath.Dir(genCls), 0o755)
	_ = os.WriteFile(genSrc, []byte("package gen; public class Gen {}\n"), 0o644)
	_ = os.WriteFile(genCls, []byte{0xca, 0xfe, 0xba, 0xbe}, 0o644)
	pomPlanPath := filepath.Join(t.TempDir(), "pom-only-plan.json")
	pomPlanBytes, _ := json.Marshal(pomPlan)
	_ = os.WriteFile(pomPlanPath, pomPlanBytes, 0o600)
	pomPolicy := filepath.Join(t.TempDir(), "pom-policy.yaml")
	_ = os.WriteFile(pomPolicy, []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n  spotless: block\n  archunit: block\n  enforcer: warn\n"), 0o600)
	pomRunner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		switch {
		case spec.Path == f.pmdBin:
			if !strings.HasSuffix(ciArgAfter(spec.Args, "-d"), filepath.Join("target", "generated-sources")) {
				t.Fatalf("expected PMD -d to fall back to target/generated-sources, got %q", ciArgAfter(spec.Args, "-d"))
			}
			_ = os.WriteFile(ciArgAfter(spec.Args, "-r"), []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.archJar):
			_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(f.archReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation in generated-sources-only repo: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}
	pomResOut := filepath.Join(t.TempDir(), "pom-results.json")
	outPom := Run(context.Background(), Options{
		Stage: "ci", RepoPath: pomRepo, PlanPath: pomPlanPath, ResultsOutPath: pomResOut,
		ManifestPath: fullManifest, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: pomPolicy, ExpectedChecks: []string{"java"},
		CompileOK: true, CompileOKSet: true, Runner: pomRunner,
	})
	if outPom.ExitCode != 0 {
		t.Fatalf("generated-sources-only Maven repo expected PASS/0 (no zero_executed deadlock), got %d: %s", outPom.ExitCode, outPom.JSON)
	}
	var pomRep verdict.AdjudicationReport
	if err := json.Unmarshal(outPom.JSON, &pomRep); err != nil {
		t.Fatal(err)
	}
	if len(pomRep.ExcludedItems) != 1 || pomRep.ExcludedItems[0].CheckID != "spotless" || pomRep.ExcludedItems[0].ApplicabilityReason != "no_handwritten_java_sources_for_spotless" {
		t.Fatalf("expected spotless excluded with no_handwritten_java_sources_for_spotless, got %+v", pomRep.ExcludedItems)
	}

	// P1-3: When MergeResultSHA is set, BOTH --verify-head and gitleaks scan use MergeResultSHA.
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	_ = os.WriteFile(filepath.Join(repo, "a.txt"), []byte("base\n"), 0o644)
	runGitTest(t, repo, "add", "a.txt")
	runGitTest(t, repo, "commit", "-m", "chore: base")
	baseSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	_ = os.WriteFile(filepath.Join(repo, "b.txt"), []byte("pr\n"), 0o644)
	runGitTest(t, repo, "add", "b.txt")
	runGitTest(t, repo, "commit", "-m", "feat: pr")
	prSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	_ = os.WriteFile(filepath.Join(repo, "c.txt"), []byte("merge\n"), 0o644)
	runGitTest(t, repo, "add", "c.txt")
	runGitTest(t, repo, "commit", "-m", "chore: merge result")
	mergeSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	_ = os.WriteFile(policyPath, []byte("schema_version: 1\nrules:\n  gitleaks: block\n"), 0o600)

	glPlan, err := GeneratePlan(PlanOptions{
		RepoPath: repo, BaseSHA: baseSHA, TargetSHA: prSHA, MergeResultSHA: mergeSHA,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, Checks: []string{"gitleaks"},
	})
	if err != nil {
		t.Fatalf("GeneratePlan with MergeResultSHA: %v", err)
	}
	planFile := filepath.Join(t.TempDir(), "merge-plan.json")
	pb, _ := json.Marshal(glPlan)
	_ = os.WriteFile(planFile, pb, 0o600)

	out := Run(context.Background(), Options{
		Stage: "ci", RepoPath: repo, PlanPath: planFile,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"gitleaks"},
		VerifyHead: true, ExpectedTargetSHA: mergeSHA,
	})
	if out.ExitCode != 0 {
		t.Fatalf("MergeResultSHA gitleaks check expected PASS/0, got %d: %s", out.ExitCode, out.JSON)
	}
	captured, err := os.ReadFile(argsLog)
	if err != nil || !strings.Contains(string(captured), baseSHA+".."+mergeSHA) {
		t.Fatalf("gitleaks must scan base..MergeResultSHA (%s..%s), got args:\n%s", baseSHA, mergeSHA, captured)
	}
}

func TestCIPlanAndGitleaksDispatchEndToEnd(t *testing.T) {
	packDir, packSHA := createTestRulesPackWithGitleaks(t, "2026.12.3", "0.4.0")

	// Build a real two-commit non-Java repo + a gitleaks stub.
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "README.md")
	runGitTest(t, repo, "commit", "-m", "chore: init")
	baseSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "add", "app.txt")
	runGitTest(t, repo, "commit", "-m", "feat: add file")
	targetSHA := runGitTest(t, repo, "rev-parse", "HEAD")

	glClean := filepath.Join(t.TempDir(), "gitleaks")
	if err := os.WriteFile(glClean, []byte("#!/bin/sh\nprintf '[]'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifestPath, manifestSHA := writeTestManifestFile(t, map[string]map[string]any{
		"gitleaks": {"version": "8.30.1", "path": glClean, "sha256": fileSHA256Test(t, glClean)},
	})
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(policyPath, []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n  spotless: block\n  archunit: block\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Deterministic GeneratePlan for gitleaks.
	planOpts := PlanOptions{
		RepoPath:         repo,
		BaseSHA:          baseSHA,
		TargetSHA:        targetSHA,
		ManifestPath:     manifestPath,
		RulesPackDir:     packDir,
		XzhiVersion:      "0.4.0",
		PolicyConfigPath: policyPath,
		Checks:           []string{"gitleaks"},
	}
	plan1, err := GeneratePlan(planOpts)
	if err != nil {
		t.Fatalf("GeneratePlan(gitleaks): %v", err)
	}
	plan2, err := GeneratePlan(planOpts)
	if err != nil {
		t.Fatalf("GeneratePlan(gitleaks) second call: %v", err)
	}
	b1, _ := json.Marshal(plan1)
	b2, _ := json.Marshal(plan2)
	if string(b1) != string(b2) {
		t.Fatalf("GeneratePlan must be deterministic:\n%s\nvs\n%s", b1, b2)
	}
	if plan1.ToolDigest != manifestSHA || plan1.PolicyDigest != packSHA {
		t.Fatalf("unexpected plan digests: tool=%s policy=%s", plan1.ToolDigest, plan1.PolicyDigest)
	}

	// 2. Run CI gitleaks end-to-end (clean PASS + timings + redacted evidence).
	planFile := filepath.Join(t.TempDir(), "gl-plan.json")
	if err := os.WriteFile(planFile, b1, 0o600); err != nil {
		t.Fatal(err)
	}
	resFile := filepath.Join(t.TempDir(), "gl-results.json")
	out := Run(context.Background(), Options{
		Stage: "ci", RepoPath: repo, PlanPath: planFile, ResultsOutPath: resFile,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"gitleaks"},
		VerifyHead: true, ExpectedTargetSHA: targetSHA,
	})
	if out.ExitCode != 0 {
		t.Fatalf("CI gitleaks clean expected PASS/0, got %d: %s", out.ExitCode, out.JSON)
	}
	evRaw, err := os.ReadFile(resFile + ".evidence.json")
	if err != nil {
		t.Fatalf("expected gitleaks evidence sidecar: %v", err)
	}
	if !strings.Contains(string(evRaw), `"gitleaks_ms"`) {
		t.Fatalf("expected gitleaks_ms timing key in %s", evRaw)
	}

	// 3. Non-Java repo with checks=java generates approved_empty_reason="no_java_project" and passes CI.
	javaPlan, err := GeneratePlan(PlanOptions{
		RepoPath:         repo,
		TargetSHA:        targetSHA,
		ManifestPath:     manifestPath,
		RulesPackDir:     packDir,
		XzhiVersion:      "0.4.0",
		PolicyConfigPath: policyPath,
		Checks:           []string{"java"},
	})
	if err != nil {
		t.Fatalf("GeneratePlan(java on non-java repo): %v", err)
	}
	if javaPlan.ApprovedEmptyReason != "no_java_project" {
		t.Fatalf("expected approved_empty_reason=no_java_project, got %q", javaPlan.ApprovedEmptyReason)
	}
	jpFile := filepath.Join(t.TempDir(), "java-empty-plan.json")
	jpBytes, _ := json.Marshal(javaPlan)
	_ = os.WriteFile(jpFile, jpBytes, 0o600)
	outNonJava := Run(context.Background(), Options{
		Stage: "ci", RepoPath: repo, PlanPath: jpFile,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, ExpectedChecks: []string{"java"},
		VerifyHead: true, ExpectedTargetSHA: targetSHA,
	})
	if outNonJava.ExitCode != 0 {
		t.Fatalf("non-Java repo with approved empty plan expected PASS/0, got %d: %s", outNonJava.ExitCode, outNonJava.JSON)
	}

	// 4. Non-Java empty plan WITHOUT approved_empty_reason fails closed with exit 2.
	javaPlan.ApprovedEmptyReason = ""
	badJPFile := filepath.Join(t.TempDir(), "java-unapproved-empty.json")
	badJPBytes, _ := json.Marshal(javaPlan)
	_ = os.WriteFile(badJPFile, badJPBytes, 0o600)
	outUnapproved := Run(context.Background(), Options{
		Stage: "ci", RepoPath: repo, PlanPath: badJPFile,
		ManifestPath: manifestPath, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: policyPath, VerifyHead: true, ExpectedTargetSHA: targetSHA,
	})
	if outUnapproved.ExitCode != 2 || !strings.Contains(string(outUnapproved.JSON), "empty_ci_plan_without_approval") {
		t.Fatalf("unapproved empty plan expected empty_ci_plan_without_approval/2, got %d: %s", outUnapproved.ExitCode, outUnapproved.JSON)
	}

	// 5. Repo-internal gitleaks config path is forbidden even without --rules-pack.
	repoCfg := filepath.Join(repo, "evil-gitleaks.toml")
	_ = os.WriteFile(repoCfg, []byte("# evil\n"), 0o644)
	trustedIgn := filepath.Join(t.TempDir(), "ign")
	_ = os.WriteFile(trustedIgn, []byte(""), 0o600)
	outRepoPath := Run(context.Background(), Options{
		Stage: "ci", RepoPath: repo, PlanPath: planFile,
		GitleaksBin: glClean, GitleaksConfig: repoCfg, GitleaksIgnore: trustedIgn,
	})
	if outRepoPath.ExitCode != 2 || !strings.Contains(string(outRepoPath.JSON), "gitleaks_repo_path_forbidden") {
		t.Fatalf("repo-internal gitleaks config expected gitleaks_repo_path_forbidden/2, got %d: %s", outRepoPath.ExitCode, outRepoPath.JSON)
	}

	// 6. Java repo WITH .xiezhi/archunit-bindings.json: gitleaks-only plan does not require bindings SHA,
	//    while java plan requires --archunit-bindings-sha256 and binds PolicyDigest.
	bindingBytes := []byte(`{"schema_version":1,"base_packages":["org.demo"],"domain_packages":["org.demo.domain"],"service_packages":["org.demo.service"],"infra_packages":["org.demo.infra"]}`)
	bindingSHA := architecture.Digest(bindingBytes)
	_ = os.MkdirAll(filepath.Join(repo, "src", "main", "java", "org", "demo"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, "src", "main", "java", "org", "demo", "App.java"), []byte("package org.demo; class App {}\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(repo, ".xiezhi"), 0o755)
	_ = os.WriteFile(filepath.Join(repo, architecture.FileName), bindingBytes, 0o644)

	if _, err := GeneratePlan(planOpts); err != nil {
		t.Fatalf("gitleaks-only plan must succeed on repo with bindings without bindings SHA: %v", err)
	}
	if _, err := GeneratePlan(PlanOptions{
		RepoPath: repo, TargetSHA: targetSHA, ManifestPath: manifestPath,
		RulesPackDir: packDir, XzhiVersion: "0.4.0", PolicyConfigPath: policyPath, Checks: []string{"java"},
	}); err == nil || err.Error() != "archunit_bindings_digest_required" {
		t.Fatalf("java plan on repo with bindings must require digest, got %v", err)
	}
	boundPlan, err := GeneratePlan(PlanOptions{
		RepoPath: repo, TargetSHA: targetSHA, ManifestPath: manifestPath,
		RulesPackDir: packDir, XzhiVersion: "0.4.0", PolicyConfigPath: policyPath,
		ArchUnitBindingsSHA256: bindingSHA, Checks: []string{"java"},
	})
	if err != nil {
		t.Fatalf("java plan with approved bindings SHA failed: %v", err)
	}
	if boundPlan.PolicyDigest != architecture.PolicyDigest(packSHA, bindingSHA) {
		t.Fatalf("unexpected bound PolicyDigest: got %s want %s", boundPlan.PolicyDigest, architecture.PolicyDigest(packSHA, bindingSHA))
	}
}

func TestCIAntiBypassDefaultScopeWithoutChecksAndProtectedEnforcerLock(t *testing.T) {
	f := setupCIFixture(t)
	packDir, _ := createTestRulesPackWithGitleaks(t, "2026.12.3", "0.4.0")
	glStub := filepath.Join(t.TempDir(), "gitleaks")
	_ = os.WriteFile(glStub, []byte("#!/bin/sh\nprintf '[]'\nexit 0\n"), 0o755)

	runGitTest(t, f.repo, "init", "-b", "main")
	runGitTest(t, f.repo, "add", ".")
	runGitTest(t, f.repo, "commit", "-m", "chore: base")
	baseSHA := runGitTest(t, f.repo, "rev-parse", "HEAD")
	_ = os.WriteFile(filepath.Join(f.repo, "README.md"), []byte("change\n"), 0o644)
	runGitTest(t, f.repo, "add", "README.md")
	runGitTest(t, f.repo, "commit", "-m", "feat: change")
	targetSHA := runGitTest(t, f.repo, "rev-parse", "HEAD")

	manifestNoMvnd, _ := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"pmd":             {"version": "7.7.0", "path": f.pmdBin, "sha256": fileSHA256Test(t, f.pmdBin)},
		"spotless_cli":    {"version": "3.1.1", "path": f.spotlessJar, "sha256": fileSHA256Test(t, f.spotlessJar)},
		"archunit_runner": {"version": "1.3.0", "path": f.archJar, "sha256": fileSHA256Test(t, f.archJar)},
		"gitleaks":        {"version": "8.30.1", "path": glStub, "sha256": fileSHA256Test(t, glStub)},
	})
	manifestWithMvnd, _ := writeTestManifestFile(t, map[string]map[string]any{
		"rule_runner_jdk": {"version": "21.0.8", "path": filepath.Join(f.jre, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.jre, "bin", "java"))},
		"build_jdk":       {"version": "21.0.8", "path": filepath.Join(f.buildJDK, "bin", "java"), "sha256": fileSHA256Test(t, filepath.Join(f.buildJDK, "bin", "java"))},
		"mvnd":            {"version": "1.0.2", "path": f.buildBin, "sha256": fileSHA256Test(t, f.buildBin)},
		"pmd":             {"version": "7.7.0", "path": f.pmdBin, "sha256": fileSHA256Test(t, f.pmdBin)},
		"spotless_cli":    {"version": "3.1.1", "path": f.spotlessJar, "sha256": fileSHA256Test(t, f.spotlessJar)},
		"archunit_runner": {"version": "1.3.0", "path": f.archJar, "sha256": fileSHA256Test(t, f.archJar)},
		"gitleaks":        {"version": "8.30.1", "path": glStub, "sha256": fileSHA256Test(t, glStub)},
	})

	warnEnfPolicy := filepath.Join(t.TempDir(), "warn-enf.yaml")
	_ = os.WriteFile(warnEnfPolicy, []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n  spotless: block\n  archunit: block\n  enforcer: warn\n"), 0o600)
	blockEnfPolicy := filepath.Join(t.TempDir(), "block-enf.yaml")
	_ = os.WriteFile(blockEnfPolicy, []byte("schema_version: 1\nrules:\n  gitleaks: block\n  pmd: block\n  spotless: block\n  archunit: block\n  enforcer: block\n"), 0o600)

	allPassRunner := &ciStubRunner{fn: func(ctx context.Context, spec executil.Spec) (executil.Result, error) {
		joined := strings.Join(spec.Args, " ")
		switch {
		case filepath.Base(spec.Path) == "git":
			return executil.SystemRunner{}.Run(ctx, spec)
		case spec.Path == glStub:
			return executil.Result{Stdout: []byte("[]"), ExitCode: 0}, nil
		case spec.Path == f.pmdBin:
			_ = os.WriteFile(ciArgAfter(spec.Args, "-r"), []byte(`<pmd xmlns="http://pmd.sourceforge.net/report/2.0.0"></pmd>`), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.spotlessJar):
			_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(f.spotlessReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.jre+"/bin/java" && strings.Contains(joined, f.archJar):
			_ = os.WriteFile(ciArgPrefix(spec.Args, "--report="), []byte(f.archReport), 0o600)
			return executil.Result{ExitCode: 0}, nil
		case spec.Path == f.buildBin && strings.Contains(joined, "maven-enforcer-plugin"):
			out := "[INFO] --- enforcer:3.5.0:enforce (default-cli) @ app ---\n[INFO] Rule 0: org.apache.maven.enforcer.rules.dependency.DependencyConvergence passed\n[INFO] BUILD SUCCESS\n"
			return executil.Result{Stdout: []byte(out), ExitCode: 0}, nil
		}
		t.Fatalf("unexpected invocation: %s %v", spec.Path, spec.Args)
		return executil.Result{ExitCode: 0}, nil
	}}

	// P1-1: Default GeneratePlan (omitting --checks) on Maven repo with default enforcer=warn MUST pass
	// when `xzhi check --stage=ci --policy-config` also omits --checks (no false rejection!).
	defPlan, err := GeneratePlan(PlanOptions{
		RepoPath: f.repo, BaseSHA: baseSHA, TargetSHA: targetSHA,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: warnEnfPolicy,
	})
	if err != nil {
		t.Fatalf("default GeneratePlan: %v", err)
	}
	defPlanFile := filepath.Join(t.TempDir(), "def-plan.json")
	dpb, _ := json.Marshal(defPlan)
	_ = os.WriteFile(defPlanFile, dpb, 0o600)
	outDef := Run(context.Background(), Options{
		Stage: "ci", RepoPath: f.repo, PlanPath: defPlanFile,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: warnEnfPolicy, VerifyHead: true, ExpectedTargetSHA: targetSHA,
		CompileOK: true, CompileOKSet: true, Runner: allPassRunner,
	})
	if outDef.ExitCode != 0 {
		t.Fatalf("default plan without --checks expected PASS/0, got %d: %s", outDef.ExitCode, outDef.JSON)
	}

	// P1-1: Omitting --checks MUST NOT infer scope from a forged gitleaks-only plan on a Java repo.
	glOnlyPlan, err := GeneratePlan(PlanOptions{
		RepoPath: f.repo, BaseSHA: baseSHA, TargetSHA: targetSHA,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: warnEnfPolicy, Checks: []string{"gitleaks"},
	})
	if err != nil {
		t.Fatal(err)
	}
	glOnlyFile := filepath.Join(t.TempDir(), "gl-only.json")
	gb, _ := json.Marshal(glOnlyPlan)
	_ = os.WriteFile(glOnlyFile, gb, 0o600)
	noRun := &ciStubRunner{}
	outForgedScope := Run(context.Background(), Options{
		Stage: "ci", RepoPath: f.repo, PlanPath: glOnlyFile,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: warnEnfPolicy, CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outForgedScope.ExitCode != 2 || !strings.Contains(string(outForgedScope.JSON), "policy_upgrade_removed_expectation") || len(noRun.specs) != 0 {
		t.Fatalf("gitleaks-only plan without --checks on Java repo expected policy_upgrade_removed_expectation/2, got %d: %s", outForgedScope.ExitCode, outForgedScope.JSON)
	}

	// P1-2: Unmanifested --build-bin or unverified --build-jdk rejected in protected mode.
	outBadBuildBin := Run(context.Background(), Options{
		Stage: "ci", RepoPath: f.repo, PlanPath: defPlanFile,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: warnEnfPolicy, BuildBin: f.buildBin, Runner: noRun,
	})
	if outBadBuildBin.ExitCode != 2 || !strings.Contains(string(outBadBuildBin.JSON), "manifest_tool_override_forbidden") {
		t.Fatalf("unmanifested --build-bin expected manifest_tool_override_forbidden/2, got %d: %s", outBadBuildBin.ExitCode, outBadBuildBin.JSON)
	}
	outBadBuildJDK := Run(context.Background(), Options{
		Stage: "ci", RepoPath: f.repo, PlanPath: defPlanFile,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: warnEnfPolicy, BuildJDK: f.buildJDK, Runner: noRun,
	})
	if outBadBuildJDK.ExitCode != 2 || !strings.Contains(string(outBadBuildJDK.JSON), "manifest_tool_override_forbidden") {
		t.Fatalf("unmanifested --build-jdk expected manifest_tool_override_forbidden/2, got %d: %s", outBadBuildJDK.ExitCode, outBadBuildJDK.JSON)
	}

	// P1-2: Block enforcer without mvnd in manifest fails closed with exit 2 (not silent UNCOVERED).
	enfPlanNoMvnd, err := GeneratePlan(PlanOptions{
		RepoPath: f.repo, BaseSHA: baseSHA, TargetSHA: targetSHA,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: blockEnfPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	enfNoMvndFile := filepath.Join(t.TempDir(), "enf-no-mvnd.json")
	eb1, _ := json.Marshal(enfPlanNoMvnd)
	_ = os.WriteFile(enfNoMvndFile, eb1, 0o600)
	outNoMvnd := Run(context.Background(), Options{
		Stage: "ci", RepoPath: f.repo, PlanPath: enfNoMvndFile,
		ManifestPath: manifestNoMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: blockEnfPolicy, CompileOK: true, CompileOKSet: true, Runner: noRun,
	})
	if outNoMvnd.ExitCode != 2 || !strings.Contains(string(outNoMvnd.JSON), "manifest_enforcer_build_bin_missing") {
		t.Fatalf("enforcer without manifest mvnd expected manifest_enforcer_build_bin_missing/2, got %d: %s", outNoMvnd.ExitCode, outNoMvnd.JSON)
	}

	// P1-2: Block enforcer WITH verified mvnd + build_jdk in manifest runs and passes cleanly.
	enfPlanOK, err := GeneratePlan(PlanOptions{
		RepoPath: f.repo, BaseSHA: baseSHA, TargetSHA: targetSHA,
		ManifestPath: manifestWithMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: blockEnfPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	enfOKFile := filepath.Join(t.TempDir(), "enf-ok.json")
	eb2, _ := json.Marshal(enfPlanOK)
	_ = os.WriteFile(enfOKFile, eb2, 0o600)
	outEnfOK := Run(context.Background(), Options{
		Stage: "ci", RepoPath: f.repo, PlanPath: enfOKFile,
		ManifestPath: manifestWithMvnd, RulesPackDir: packDir, XzhiVersion: "0.4.0",
		PolicyConfigPath: blockEnfPolicy, VerifyHead: true, ExpectedTargetSHA: targetSHA,
		CompileOK: true, CompileOKSet: true, Runner: allPassRunner,
	})
	if outEnfOK.ExitCode != 0 {
		t.Fatalf("block enforcer with verified manifest mvnd+build_jdk expected PASS/0, got %d: %s", outEnfOK.ExitCode, outEnfOK.JSON)
	}
}
