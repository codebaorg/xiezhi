package check

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/config"
	"xiezhi/internal/javacheck"
	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

const (
	defaultXzhiVersion      = "0.2.0-phase2"
	maxDiscoveredSourceDirs = 512
	maxDiscoveredClasses    = 1024
	maxDiscoveredJavaFiles  = 20000
)

type ciCacheKey struct {
	kind   string
	module string // "" for whole-repo aggregate (always "" for archunit/enforcer)
}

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
			binBase := filepath.Base(filepath.Dir(e.Path))
			binOK := binBase == "bin"
			if runtime.GOOS == "windows" {
				binOK = strings.EqualFold(binBase, "bin")
			}
			if !safeio.IsJavaExecutableBase(filepath.Base(e.Path)) || !binOK {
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

func applyCIRulesPack(opts Options, tools *ciTools) error {
	if opts.RulesPackDir == "" {
		if opts.RulesVersion != "" || opts.RulesSHA256 != "" {
			return errors.New("rules_lock_requires_rules_pack")
		}
		return nil
	}
	xzhiVer := opts.XzhiVersion
	if xzhiVer == "" {
		xzhiVer = defaultXzhiVersion
	}
	pack, err := rulespack.Verify(rulespack.VerifyOptions{
		PackDir:            normalizeCLIPath(opts.RulesPackDir),
		CurrentXzhiVersion: xzhiVer,
		ExpectedVersion:    opts.RulesVersion,
		ExpectedSHA256:     opts.RulesSHA256,
	})
	if err != nil {
		return errors.New(rulespack.ErrorReason(err))
	}
	if err := lockRuleAsset(&tools.pmdRuleset, pack, rulespack.RelPMDRuleset); err != nil {
		return err
	}
	if err := lockRuleAsset(&tools.formatterXML, pack, rulespack.RelFormatterXML); err != nil {
		return err
	}
	if err := lockRuleAsset(&tools.archunitConfig, pack, rulespack.RelArchUnitConfig); err != nil {
		return err
	}
	return nil
}

func lockRuleAsset(target *string, pack rulespack.Pack, rel string) error {
	lockedResolved, ok := pack.FilePath(rel)
	if !ok {
		// Fail closed if caller tries to supply an explicit rule path for an
		// asset not locked inside the active --rules-pack.
		if *target != "" {
			return errors.New("rules_pack_override_forbidden")
		}
		return nil
	}
	lockedOrig := filepath.Join(pack.Dir, filepath.FromSlash(rel))
	if *target != "" {
		cleanRaw := *target
		if runtime.GOOS == "windows" {
			if err := safeio.ValidateWindowsAbsPath(cleanRaw); err != nil {
				return errors.New("rules_pack_override_forbidden")
			}
			normRaw := filepath.Clean(cleanRaw)
			if !strings.EqualFold(normRaw, filepath.Clean(lockedResolved)) && !strings.EqualFold(normRaw, filepath.Clean(lockedOrig)) {
				return errors.New("rules_pack_override_forbidden")
			}
		} else {
			if strings.ContainsRune(cleanRaw, '\\') || strings.ContainsRune(cleanRaw, 0) {
				return errors.New("rules_pack_override_forbidden")
			}
			for _, seg := range strings.Split(cleanRaw, "/") {
				if seg == "." || seg == ".." {
					return errors.New("rules_pack_override_forbidden")
				}
			}
			if cleanRaw != lockedResolved && cleanRaw != lockedOrig {
				return errors.New("rules_pack_override_forbidden")
			}
		}
	}
	*target = lockedResolved
	return nil
}

type moduleSlice struct {
	abs      string
	rel      string
	concrete bool
	missing  bool
}

func resolveConcreteModule(repoRoot, module string) (moduleSlice, error) {
	if module == "" || module == "*" || module == "." || module == "all" {
		return moduleSlice{}, nil
	}
	if !utf8.ValidString(module) || strings.ContainsRune(module, 0) ||
		strings.ContainsRune(module, '\\') || strings.HasPrefix(module, "/") {
		return moduleSlice{}, errors.New("invalid_module_path")
	}
	for _, r := range module {
		if r < 0x20 || r == 0x7f {
			return moduleSlice{}, errors.New("invalid_module_path")
		}
	}
	parts := strings.Split(module, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return moduleSlice{}, errors.New("invalid_module_path")
		}
	}
	cur := repoRoot
	for _, p := range parts {
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Concrete module directory is absent: report explicitly as missing
				// instead of silently falling back to a whole-repo aggregate.
				return moduleSlice{rel: module, missing: true}, nil
			}
			return moduleSlice{}, errors.New("invalid_module_path")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return moduleSlice{}, errors.New("module_symlink_forbidden")
		}
		if !fi.IsDir() {
			return moduleSlice{}, errors.New("invalid_module_path")
		}
	}
	return moduleSlice{abs: cur, rel: module, concrete: true}, nil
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
	if src.RuleCoverage != nil {
		cr.EvidenceRef = src.EvidenceRef
	}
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

	timings := map[string]time.Duration{
		"manifest_rules": 0,
		"compile":        0,
		"discovery":      0,
		"pmd":            0,
		"spotless":       0,
		"archunit":       0,
		"enforcer":       0,
		"verdict_write":  0,
	}
	tMR := time.Now()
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
	if err := applyCIRulesPack(opts, &tools); err != nil {
		return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
	}
	archConfig, err := defaultArchUnitConfig(repoRoot, tools.archunitConfig)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
	}
	boundConfig, cleanup, bindErr := bindArchitecture(cfgOpts, archConfig, plan.PolicyDigest)
	if bindErr != nil {
		return statusOutcome(verdict.StatusError, "ci", bindErr.Error(), nil)
	}
	defer cleanup()
	archConfig = boundConfig
	archBaseline, err := defaultArchUnitBaseline(repoRoot, tools.archunitBaseline)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
	}
	timings["manifest_rules"] = time.Since(tMR)

	// Validate concrete module path specs upfront before executing any subprocess.
	moduleSlices := make(map[string]moduleSlice, len(plan.Expectations))
	for _, exp := range plan.Expectations {
		if !exp.Applicable {
			continue
		}
		kind := ciCheckKind(exp.CheckID)
		if kind != "pmd" && kind != "spotless" {
			continue
		}
		if _, seen := moduleSlices[exp.Module]; seen {
			continue
		}
		ms, mErr := resolveConcreteModule(repoRoot, exp.Module)
		if mErr != nil {
			return statusOutcome(verdict.StatusError, "ci", mErr.Error(), nil)
		}
		moduleSlices[exp.Module] = ms
	}

	compileStatus := javacheck.CompileUnspecified
	if opts.CompileOKSet {
		if opts.CompileOK {
			compileStatus = javacheck.CompilePassed
		} else {
			compileStatus = javacheck.CompileFailed
		}
	} else if planNeedsCompile(plan, cfg) && tools.buildBin != "" && tools.buildJDK != "" {
		tCompile := time.Now()
		cr := javacheck.RunCompile(ctx, javacheck.CompileOptions{
			Runner:         opts.Runner,
			RepoRoot:       repoRoot,
			BuildBin:       tools.buildBin,
			BuildJDKHome:   tools.buildJDK,
			MavenRepoLocal: tools.mavenRepoLocal,
			Offline:        true,
		})
		timings["compile"] = time.Since(tCompile)
		compileStatus = cr.Status
	}

	tDisc := time.Now()
	sourceDirs := discoverSourceDirs(repoRoot)
	if len(sourceDirs) == 0 {
		sourceDirs = []string{repoRoot}
	}
	classesDirs := discoverClassesDirs(repoRoot)
	timings["discovery"] = time.Since(tDisc)
	var (
		javaFiles       []string
		javaSkipped     int64
		javaTooMany     bool
		javaWalkErr     error
		javaFilesLoaded bool
	)
	loadWholeRepoJavaFiles := func() {
		if javaFilesLoaded {
			return
		}
		tWalk := time.Now()
		javaFiles, javaSkipped, javaTooMany, javaWalkErr = discoverJavaFiles(repoRoot)
		timings["discovery"] += time.Since(tWalk)
		javaFilesLoaded = true
	}

	results := make([]verdict.CheckResult, 0, len(plan.Expectations))
	// Cache PMD and Spotless by (kind, concrete-module) so per-module findings
	// and UNCOVERED states are never masked by a whole-repo aggregate run.
	// ArchUnit ALWAYS runs on the full-repo classesDirs closure (module="") so
	// cross-module dependency cycles can never be missed.
	cache := make(map[ciCacheKey]javacheck.Result)
	evidence := map[string]any{}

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

		ms := moduleSlices[exp.Module]
		if (kind == "pmd" || kind == "spotless") && ms.missing {
			results = append(results, verdict.CheckResult{
				CheckID:       exp.CheckID,
				Module:        exp.Module,
				Status:        verdict.StatusUncovered,
				ExecutedCount: 0,
				SkippedCount:  0,
				Reason:        "module_missing",
				EvidenceRef:   verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module),
			})
			continue
		}
		ck := ciCacheKey{kind: kind}
		if (kind == "pmd" || kind == "spotless") && ms.concrete {
			ck.module = ms.rel
		}
		if cached, ok := cache[ck]; ok {
			results = append(results, cloneResultForExpectation(cached, exp))
			continue
		}

		var start time.Time
		ranTool := false
		var res javacheck.Result
		switch kind {
		case "pmd":
			tMod := time.Now()
			pmdSources := sourceDirs
			if ms.concrete {
				modSources := discoverSourceDirs(ms.abs)
				if len(modSources) == 0 {
					modSources = []string{ms.abs}
				}
				pmdSources = modSources
			}
			timings["discovery"] += time.Since(tMod)
			// Keep full classesDirs as AuxClasspath so cross-module types resolve.
			start = time.Now()
			ranTool = true
			res = javacheck.RunPMD(ctx, javacheck.PMDOptions{
				Common:        javacheck.Common{Runner: opts.Runner, JRE21Home: tools.jre21},
				RepoRoot:      repoRoot,
				Module:        exp.Module,
				CheckID:       exp.CheckID,
				PMDBin:        tools.pmdBin,
				RulesetPath:   tools.pmdRuleset,
				SourcePaths:   pmdSources,
				AuxClasspath:  classesDirs,
				CompileStatus: compileStatus,
			})
		case "spotless":
			var (
				sFiles   []string
				sSkipped int64
				sTooMany bool
				sWalkErr error
			)
			if ms.concrete {
				tWalk := time.Now()
				modFiles, mSkipped, mTooMany, mWalkErr := discoverJavaFiles(ms.abs)
				timings["discovery"] += time.Since(tWalk)
				sSkipped, sTooMany, sWalkErr = mSkipped, mTooMany, mWalkErr
				if mWalkErr == nil && !mTooMany {
					sFiles = make([]string, 0, len(modFiles))
					for _, mf := range modFiles {
						sFiles = append(sFiles, ms.rel+"/"+mf)
					}
				}
			} else {
				loadWholeRepoJavaFiles()
				sFiles, sSkipped, sTooMany, sWalkErr = javaFiles, javaSkipped, javaTooMany, javaWalkErr
			}
			switch {
			case sWalkErr != nil:
				res = javacheck.Result{CheckResult: verdict.CheckResult{
					CheckID:     exp.CheckID,
					Module:      exp.Module,
					Status:      verdict.StatusError,
					Reason:      "spotless_scan_failed",
					EvidenceRef: verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module),
				}}
			case sTooMany:
				res = javacheck.Result{CheckResult: verdict.CheckResult{
					CheckID:      exp.CheckID,
					Module:       exp.Module,
					Status:       verdict.StatusUncovered,
					SkippedCount: sSkipped,
					Reason:       "spotless_too_many_java_files",
					EvidenceRef:  verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module),
				}}
			default:
				start = time.Now()
				ranTool = true
				res = javacheck.RunSpotless(ctx, javacheck.SpotlessOptions{
					Common:       javacheck.Common{Runner: opts.Runner, JRE21Home: tools.jre21},
					RepoRoot:     repoRoot,
					Module:       exp.Module,
					CheckID:      exp.CheckID,
					JarPath:      tools.spotlessJar,
					FormatterXML: tools.formatterXML,
					Files:        sFiles,
				})
				res.SkippedCount = sSkipped
				if sSkipped > 0 && res.Status == verdict.StatusPass {
					res.Status = verdict.StatusUncovered
					res.Reason = "spotless_symlink_files_skipped"
				}
			}
		case "archunit":
			// Cross-module dependency cycle detection strictly requires the
			// full-repository classes graph closure (never sliced by module).
			start = time.Now()
			ranTool = true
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
			start = time.Now()
			ranTool = true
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
		if ranTool {
			elapsed := time.Since(start)
			res.DurationMs = elapsed.Milliseconds()
			timings[kind] += elapsed
		}
		if res.RuleCoverage != nil {
			evidence[res.EvidenceRef] = map[string]any{"rule_coverage": res.RuleCoverage, "coverage_verified": res.CoverageVerified, "executed_count": res.ExecutedCount}
		}
		cache[ck] = res
		results = append(results, cloneResultForExpectation(res, exp))
	}

	tVerdict := time.Now()
	bundle := verdict.ResultBundle{
		SchemaVersion: verdict.SchemaVersion,
		RunID:         plan.RunID,
		Stage:         plan.Stage,
		Subject:       plan.Subject,
		PolicyDigest:  plan.PolicyDigest,
		ToolDigest:    plan.ToolDigest,
		Results:       results,
		Metrics:       verdict.ComputeBundleMetrics(results),
	}
	bundleBytes, _ := json.MarshalIndent(bundle, "", "  ")
	bundleBytes = append(bundleBytes, '\n')
	if _, vErr := verdict.ParseResultBundle(bytes.NewReader(bundleBytes)); vErr != nil {
		return statusOutcome(verdict.StatusError, "ci", "generated_bundle_invalid", nil)
	}

	report := verdict.Adjudicate("run", plan, &bundle)
	out, _ := json.MarshalIndent(report, "", "  ")
	if opts.ResultsOutPath != "" {
		evidencePath := opts.ResultsOutPath + ".evidence.json"
		if len(evidence) > 0 {
			// Validate both paths upfront, stage and sync results.json first for consistent
			// verdict_write_ms timing, then publish mandatory evidence before results.json.
			if _, _, err := validateResultOutputPath(planFI, opts.PlanPath, evidencePath); err != nil {
				return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
			}
		}
		tmpRes, realRes, err := stageResultFile(planFI, opts.PlanPath, opts.ResultsOutPath, bundleBytes)
		if err != nil {
			return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
		}
		timings["verdict_write"] = time.Since(tVerdict)
		timingsMS := make(map[string]int64, len(timings))
		for k, d := range timings {
			timingsMS[k+"_ms"] = d.Milliseconds()
		}
		detail, _ := json.MarshalIndent(map[string]any{"schema_version": 1, "evidence": evidence, "timings_ms": timingsMS}, "", "  ")
		detail = append(detail, '\n')
		if len(evidence) > 0 {
			if err := safeWriteResultFile(planFI, opts.PlanPath, evidencePath, detail); err != nil {
				_ = os.Remove(tmpRes)
				return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
			}
			if err := os.Rename(tmpRes, realRes); err != nil {
				_ = os.Remove(tmpRes)
				return statusOutcome(verdict.StatusError, "ci", "results_out_rename_failed", nil)
			}
		} else {
			if err := os.Rename(tmpRes, realRes); err != nil {
				_ = os.Remove(tmpRes)
				return statusOutcome(verdict.StatusError, "ci", "results_out_rename_failed", nil)
			}
			if err := safeWriteResultFile(planFI, opts.PlanPath, evidencePath, detail); err != nil {
				// Timings-only sidecar failure must not alter the adjudicated verdict.
				fmt.Fprintf(os.Stderr, "warning: failed to write timings sidecar: %v\n", err)
			}
		}
	}
	return Outcome{ExitCode: report.ExitCode(), JSON: append(out, '\n')}
}
