package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"xiezhi/internal/config"
	"xiezhi/internal/javacheck"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/verdict"
)

const (
	maxDiscoveredSourceDirs = 512
	maxDiscoveredClasses    = 1024
	maxDiscoveredJavaFiles  = 20000
)

var (
	errManifestToolVerify = errors.New("manifest_tool_verify_failed")
	errXiezhiDirSymlink   = errors.New("xiezhi_dir_symlink_forbidden")
	errXiezhiDirNotDir    = errors.New("xiezhi_dir_not_directory")
)

type ciTools struct {
	jre21            string
	pmdBin           string
	pmdRuleset       string
	spotlessJar      string
	formatterXML     string
	archunitJar      string
	archunitConfig   string
	archunitBaseline string
	buildBin         string
	buildJDK         string
	mavenRepoLocal   string
}

// normalizeCLIPath converts relative CLI paths to absolute paths while leaving
// paths containing a `..` segment untouched so javacheck's strict path
// validation rejects them instead of silently collapsing traversal.
func normalizeCLIPath(p string) string {
	if p == "" {
		return ""
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return p
		}
	}
	if filepath.IsAbs(p) {
		return p
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	return abs
}

func buildCITools(opts Options) ciTools {
	return ciTools{
		jre21:            normalizeCLIPath(opts.JRE21Home),
		pmdBin:           normalizeCLIPath(opts.PMDBin),
		pmdRuleset:       normalizeCLIPath(opts.PMDRuleset),
		spotlessJar:      normalizeCLIPath(opts.SpotlessJar),
		formatterXML:     normalizeCLIPath(opts.FormatterXML),
		archunitJar:      normalizeCLIPath(opts.ArchUnitJar),
		archunitConfig:   normalizeCLIPath(opts.ArchUnitConfig),
		archunitBaseline: normalizeCLIPath(opts.ArchUnitBaseline),
		buildBin:         normalizeCLIPath(opts.BuildBin),
		buildJDK:         normalizeCLIPath(opts.BuildJDK),
		mavenRepoLocal:   normalizeCLIPath(opts.MavenRepoLocal),
	}
}

func applyCIManifest(path string, tools *ciTools) error {
	if path == "" {
		return nil
	}
	m, err := xzruntime.LoadManifest(normalizeCLIPath(path))
	if err != nil {
		return err
	}
	// Verify every CI execution tool entry present in the manifest before any
	// tool is launched. Any SHA-256/identity failure is fail-closed.
	for _, name := range []string{"rule_runner_jdk", "pmd", "spotless_cli", "archunit_runner", "mvnd"} {
		e, ok := m.Tools[name]
		if !ok {
			continue
		}
		if err := xzruntime.VerifyTool(e); err != nil {
			return errManifestToolVerify
		}
		if name == "rule_runner_jdk" {
			if filepath.Base(e.Path) != "java" || filepath.Base(filepath.Dir(e.Path)) != "bin" {
				return errManifestToolVerify
			}
		}
	}
	if tools.jre21 == "" {
		if e, ok := m.Tools["rule_runner_jdk"]; ok {
			// Manifest records <jre-home>/bin/java as the verified executable.
			tools.jre21 = filepath.Dir(filepath.Dir(e.Path))
		}
	}
	if tools.pmdBin == "" {
		if e, ok := m.Tools["pmd"]; ok {
			tools.pmdBin = e.Path
		}
	}
	if tools.spotlessJar == "" {
		if e, ok := m.Tools["spotless_cli"]; ok {
			tools.spotlessJar = e.Path
		}
	}
	if tools.archunitJar == "" {
		if e, ok := m.Tools["archunit_runner"]; ok {
			tools.archunitJar = e.Path
		}
	}
	if tools.buildBin == "" {
		if e, ok := m.Tools["mvnd"]; ok {
			tools.buildBin = e.Path
		}
	}
	return nil
}

func ciCheckKind(checkID string) string {
	id := checkID
	if i := strings.IndexByte(id, '.'); i >= 0 {
		id = id[:i]
	}
	if i := strings.IndexByte(id, ':'); i >= 0 {
		id = id[:i]
	}
	switch id {
	case "pmd", "spotless", "archunit", "enforcer":
		return id
	default:
		return ""
	}
}

func ciRuleLevel(cfg config.Config, kind string) string {
	switch kind {
	case "pmd":
		return cfg.Rules.PMD
	case "spotless":
		return cfg.Rules.Spotless
	case "archunit":
		return cfg.Rules.Archunit
	case "enforcer":
		return cfg.Rules.Enforcer
	default:
		return "warn"
	}
}

func planNeedsCompile(plan verdict.CheckPlan, cfg config.Config) bool {
	for _, exp := range plan.Expectations {
		if !exp.Applicable {
			continue
		}
		kind := ciCheckKind(exp.CheckID)
		if kind != "pmd" && kind != "archunit" {
			continue
		}
		if ciRuleLevel(cfg, kind) == "off" {
			continue
		}
		return true
	}
	return false
}

func cloneResultForExpectation(src javacheck.Result, exp verdict.CheckExpectation) verdict.CheckResult {
	cr := src.CheckResult
	cr.CheckID = exp.CheckID
	cr.Module = exp.Module
	cr.EvidenceRef = verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module)
	if len(cr.Reason) > verdict.MaxReasonLen {
		cr.Reason = "reason_too_long"
	}
	return cr
}

// discoverSourceDirs finds conventional Maven `**/src/main/java` directories
// without following symlinks or descending into build output directories.
func discoverSourceDirs(root string) []string {
	var out []string
	if root == "" {
		return nil
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == ".git" || d.Name() == "target" || d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.Name() == "java" && filepath.Base(filepath.Dir(p)) == "main" &&
			filepath.Base(filepath.Dir(filepath.Dir(p))) == "src" {
			if len(out) < maxDiscoveredSourceDirs {
				out = append(out, p)
			}
			return filepath.SkipDir
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// discoverClassesDirs finds real module `**/target/classes` directories that
// currently contain entries (non-symlink).
func discoverClassesDirs(root string) []string {
	var out []string
	if root == "" {
		return nil
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if d.Name() == ".git" || d.Name() == "node_modules" {
			return filepath.SkipDir
		}
		if d.Name() == "classes" && filepath.Base(filepath.Dir(p)) == "target" {
			if entries, rErr := os.ReadDir(p); rErr == nil && len(entries) > 0 {
				if len(out) < maxDiscoveredClasses {
					out = append(out, p)
				}
			}
			return filepath.SkipDir
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// discoverJavaFiles collects exact .java relative paths under the repository,
// skipping build output/.git and symlinks.
func discoverJavaFiles(root string) (files []string, skipped int64, tooMany bool, walkErr error) {
	if root == "" {
		return nil, 0, false, nil
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			skipped++
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "target" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !strings.HasSuffix(d.Name(), ".java") {
			return nil
		}
		if len(files) >= maxDiscoveredJavaFiles {
			tooMany = true
			return filepath.SkipAll
		}
		rel, rErr := filepath.Rel(root, p)
		if rErr != nil || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || rel == ".." {
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil && !errors.Is(err, filepath.SkipAll) {
		walkErr = err
	}
	sort.Strings(files)
	return files, skipped, tooMany, walkErr
}

func validateXiezhiDir(root string) error {
	fi, err := os.Lstat(filepath.Join(root, ".xiezhi"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errXiezhiDirSymlink
	}
	if !fi.IsDir() {
		return errXiezhiDirNotDir
	}
	return nil
}

func xiezhiDirErrorReason(err error) string {
	switch {
	case errors.Is(err, errXiezhiDirSymlink):
		return "xiezhi_dir_symlink_forbidden"
	case errors.Is(err, errXiezhiDirNotDir):
		return "xiezhi_dir_not_directory"
	default:
		return "xiezhi_dir_invalid"
	}
}

func defaultArchUnitConfig(root, explicit string) (string, error) {
	if err := validateXiezhiDir(root); err != nil {
		return "", err
	}
	if explicit != "" {
		return explicit, nil
	}
	p := filepath.Join(root, ".xiezhi", "archunit-config.json")
	if _, err := os.Lstat(p); err == nil {
		return p, nil
	}
	return "", nil
}

func defaultArchUnitBaseline(root, explicit string) (string, error) {
	if err := validateXiezhiDir(root); err != nil {
		return "", err
	}
	if explicit != "" {
		return explicit, nil
	}
	p := filepath.Join(root, ".xiezhi", "archunit-baseline")
	if _, err := os.Lstat(p); err == nil {
		// Pass symlinks/non-directories through to RunArchUnit, which rejects
		// them fail-closed instead of silently ignoring the baseline.
		return p, nil
	}
	return "", nil
}

func runCI(ctx context.Context, opts Options) Outcome {
	if opts.PlanPath == "" {
		return statusOutcome(verdict.StatusError, "ci", "plan_required", nil)
	}
	pf, err := os.Open(opts.PlanPath)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", "open_plan_failed", nil)
	}
	defer pf.Close()
	planFI, err := pf.Stat()
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", "stat_plan_failed", nil)
	}
	plan, err := verdict.ParsePlan(pf)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
	}
	if plan.Stage != "ci" {
		return statusOutcome(verdict.StatusError, "ci", "plan_stage_must_be_ci", nil)
	}

	repoRoot := normalizeCLIPath(opts.RepoPath)
	if err := validateXiezhiDir(repoRoot); err != nil {
		return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
	}
	cfgOpts := opts
	cfgOpts.RepoPath = repoRoot
	cfg, err := loadConfig(cfgOpts)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", "config_error", nil)
	}
	tools := buildCITools(opts)
	if err := applyCIManifest(opts.ManifestPath, &tools); err != nil {
		reason := "manifest_invalid"
		if errors.Is(err, errManifestToolVerify) {
			reason = "manifest_tool_verify_failed"
		}
		return statusOutcome(verdict.StatusError, "ci", reason, nil)
	}
	archConfig, err := defaultArchUnitConfig(repoRoot, tools.archunitConfig)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
	}
	archBaseline, err := defaultArchUnitBaseline(repoRoot, tools.archunitBaseline)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
	}

	compileStatus := javacheck.CompileUnspecified
	if opts.CompileOKSet {
		if opts.CompileOK {
			compileStatus = javacheck.CompilePassed
		} else {
			compileStatus = javacheck.CompileFailed
		}
	} else if planNeedsCompile(plan, cfg) && tools.buildBin != "" && tools.buildJDK != "" {
		cr := javacheck.RunCompile(ctx, javacheck.CompileOptions{
			Runner:         opts.Runner,
			RepoRoot:       repoRoot,
			BuildBin:       tools.buildBin,
			BuildJDKHome:   tools.buildJDK,
			MavenRepoLocal: tools.mavenRepoLocal,
			Offline:        true,
		})
		compileStatus = cr.Status
	}

	sourceDirs := discoverSourceDirs(repoRoot)
	if len(sourceDirs) == 0 {
		sourceDirs = []string{repoRoot}
	}
	classesDirs := discoverClassesDirs(repoRoot)
	javaFiles, javaSkipped, javaTooMany, javaWalkErr := discoverJavaFiles(repoRoot)

	results := make([]verdict.CheckResult, 0, len(plan.Expectations))
	// M4 executes each Java rule once at repository aggregate granularity and
	// reuses that result across expectations of the same kind; later iterations
	// may extend this cache to per-module slices.
	cache := make(map[string]javacheck.Result)

	for _, exp := range plan.Expectations {
		if !exp.Applicable {
			continue
		}
		kind := ciCheckKind(exp.CheckID)
		if kind == "" {
			results = append(results, verdict.CheckResult{
				CheckID:       exp.CheckID,
				Module:        exp.Module,
				Status:        verdict.StatusUncovered,
				ExecutedCount: 0,
				SkippedCount:  0,
				Reason:        "not_implemented_in_phase0_offline_prototype",
				EvidenceRef:   verdict.MakeEvidenceRef("phase0", exp.CheckID, exp.Module),
			})
			continue
		}
		if ciRuleLevel(cfg, kind) == "off" {
			results = append(results, verdict.CheckResult{
				CheckID:       exp.CheckID,
				Module:        exp.Module,
				Status:        verdict.StatusUncovered,
				ExecutedCount: 0,
				SkippedCount:  0,
				Reason:        "rule_off",
				EvidenceRef:   verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module),
			})
			continue
		}
		if cached, ok := cache[kind]; ok {
			results = append(results, cloneResultForExpectation(cached, exp))
			continue
		}
		var res javacheck.Result
		switch kind {
		case "pmd":
			res = javacheck.RunPMD(ctx, javacheck.PMDOptions{
				Common:        javacheck.Common{Runner: opts.Runner, JRE21Home: tools.jre21},
				RepoRoot:      repoRoot,
				Module:        exp.Module,
				CheckID:       exp.CheckID,
				PMDBin:        tools.pmdBin,
				RulesetPath:   tools.pmdRuleset,
				SourcePaths:   sourceDirs,
				AuxClasspath:  classesDirs,
				CompileStatus: compileStatus,
			})
		case "spotless":
			switch {
			case javaWalkErr != nil:
				res = javacheck.Result{CheckResult: verdict.CheckResult{
					CheckID:     exp.CheckID,
					Module:      exp.Module,
					Status:      verdict.StatusError,
					Reason:      "spotless_scan_failed",
					EvidenceRef: verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module),
				}}
			case javaTooMany:
				res = javacheck.Result{CheckResult: verdict.CheckResult{
					CheckID:      exp.CheckID,
					Module:       exp.Module,
					Status:       verdict.StatusUncovered,
					SkippedCount: javaSkipped,
					Reason:       "spotless_too_many_java_files",
					EvidenceRef:  verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module),
				}}
			default:
				res = javacheck.RunSpotless(ctx, javacheck.SpotlessOptions{
					Common:       javacheck.Common{Runner: opts.Runner, JRE21Home: tools.jre21},
					RepoRoot:     repoRoot,
					Module:       exp.Module,
					CheckID:      exp.CheckID,
					JarPath:      tools.spotlessJar,
					FormatterXML: tools.formatterXML,
					Files:        javaFiles,
				})
				res.SkippedCount = javaSkipped
				if javaSkipped > 0 && res.Status == verdict.StatusPass {
					res.Status = verdict.StatusUncovered
					res.Reason = "spotless_symlink_files_skipped"
				}
			}
		case "archunit":
			res = javacheck.RunArchUnit(ctx, javacheck.ArchUnitOptions{
				Common:        javacheck.Common{Runner: opts.Runner, JRE21Home: tools.jre21},
				RepoRoot:      repoRoot,
				Module:        exp.Module,
				CheckID:       exp.CheckID,
				JarPath:       tools.archunitJar,
				ClassesDirs:   classesDirs,
				ConfigPath:    archConfig,
				BaselineDir:   archBaseline,
				CompileStatus: compileStatus,
			})
		case "enforcer":
			res = javacheck.RunEnforcer(ctx, javacheck.EnforcerOptions{
				Runner:         opts.Runner,
				RepoRoot:       repoRoot,
				Module:         exp.Module,
				CheckID:        exp.CheckID,
				BuildBin:       tools.buildBin,
				BuildJDKHome:   tools.buildJDK,
				MavenRepoLocal: tools.mavenRepoLocal,
				Offline:        true,
			})
		}
		cache[kind] = res
		results = append(results, cloneResultForExpectation(res, exp))
	}

	bundle := verdict.ResultBundle{
		SchemaVersion: verdict.SchemaVersion,
		RunID:         plan.RunID,
		Stage:         plan.Stage,
		Subject:       plan.Subject,
		PolicyDigest:  plan.PolicyDigest,
		ToolDigest:    plan.ToolDigest,
		Results:       results,
	}
	bundleBytes, _ := json.MarshalIndent(bundle, "", "  ")
	bundleBytes = append(bundleBytes, '\n')
	if _, vErr := verdict.ParseResultBundle(bytes.NewReader(bundleBytes)); vErr != nil {
		return statusOutcome(verdict.StatusError, "ci", "generated_bundle_invalid", nil)
	}

	if opts.ResultsOutPath != "" {
		if err := safeWriteResultFile(planFI, opts.PlanPath, opts.ResultsOutPath, bundleBytes); err != nil {
			return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
		}
	}
	report := verdict.Adjudicate("run", plan, &bundle)
	out, _ := json.MarshalIndent(report, "", "  ")
	return Outcome{ExitCode: report.ExitCode(), JSON: append(out, '\n')}
}
