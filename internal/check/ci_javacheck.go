package check

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/config"
	"xiezhi/internal/executil"
	"xiezhi/internal/gitleaks"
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
	errManifestToolVerify   = errors.New("manifest_tool_verify_failed")
	errManifestToolOverride = errors.New("manifest_tool_override_forbidden")
	errXiezhiDirSymlink     = errors.New("xiezhi_dir_symlink_forbidden")
	errXiezhiDirNotDir      = errors.New("xiezhi_dir_not_directory")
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
	gitleaksBin      string
	gitleaksSHA256   string
	gitleaksConfig   string
	gitleaksIgnore   string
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
		gitleaksBin:      normalizeCLIPath(opts.GitleaksBin),
		gitleaksSHA256:   opts.GitleaksSHA256,
		gitleaksConfig:   normalizeCLIPath(opts.GitleaksConfig),
		gitleaksIgnore:   normalizeCLIPath(opts.GitleaksIgnore),
	}
}

func applyCIManifest(path string, tools *ciTools) (string, map[string]bool, error) {
	if path == "" {
		return "", nil, nil
	}
	m, manifestSHA, err := xzruntime.LoadManifestWithDigest(normalizeCLIPath(path))
	if err != nil {
		return "", nil, err
	}
	verified := make(map[string]bool, 7)
	// Verify every CI execution tool entry present in the manifest before any
	// tool is launched. Any SHA-256/identity failure is fail-closed.
	for _, name := range []string{"rule_runner_jdk", "build_jdk", "pmd", "spotless_cli", "archunit_runner", "mvnd", "gitleaks"} {
		e, ok := m.Tools[name]
		if !ok {
			continue
		}
		if err := xzruntime.VerifyTool(e); err != nil {
			return "", nil, errManifestToolVerify
		}
		if name == "rule_runner_jdk" || name == "build_jdk" {
			binBase := filepath.Base(filepath.Dir(e.Path))
			binOK := binBase == "bin"
			if runtime.GOOS == "windows" {
				binOK = strings.EqualFold(binBase, "bin")
			}
			if !safeio.IsJavaExecutableBase(filepath.Base(e.Path)) || !binOK {
				return "", nil, errManifestToolVerify
			}
		}
		verified[name] = true
	}
	lockToolPath := func(dst *string, manifestVal string) error {
		if *dst == "" {
			*dst = manifestVal
			return nil
		}
		if !sameResolvedPathCI(*dst, manifestVal) {
			return errManifestToolOverride
		}
		*dst = manifestVal
		return nil
	}
	if e, ok := m.Tools["rule_runner_jdk"]; ok {
		// Manifest records <jre-home>/bin/java as the verified executable.
		if err := lockToolPath(&tools.jre21, filepath.Dir(filepath.Dir(e.Path))); err != nil {
			return "", nil, err
		}
	}
	if e, ok := m.Tools["build_jdk"]; ok {
		if err := lockToolPath(&tools.buildJDK, filepath.Dir(filepath.Dir(e.Path))); err != nil {
			return "", nil, err
		}
	}
	if e, ok := m.Tools["pmd"]; ok {
		if err := lockToolPath(&tools.pmdBin, e.Path); err != nil {
			return "", nil, err
		}
	}
	if e, ok := m.Tools["spotless_cli"]; ok {
		if err := lockToolPath(&tools.spotlessJar, e.Path); err != nil {
			return "", nil, err
		}
	}
	if e, ok := m.Tools["archunit_runner"]; ok {
		if err := lockToolPath(&tools.archunitJar, e.Path); err != nil {
			return "", nil, err
		}
	}
	if e, ok := m.Tools["mvnd"]; ok {
		if err := lockToolPath(&tools.buildBin, e.Path); err != nil {
			return "", nil, err
		}
	}
	if e, ok := m.Tools["gitleaks"]; ok {
		if err := lockToolPath(&tools.gitleaksBin, e.Path); err != nil {
			return "", nil, err
		}
		if tools.gitleaksSHA256 == "" {
			tools.gitleaksSHA256 = e.SHA256
		} else if !strings.EqualFold(tools.gitleaksSHA256, e.SHA256) {
			return "", nil, errManifestToolOverride
		}
	}
	return manifestSHA, verified, nil
}

func applyCIRulesPack(opts Options, tools *ciTools) (*rulespack.Pack, error) {
	if opts.RulesPackDir == "" {
		if opts.RulesVersion != "" || opts.RulesSHA256 != "" {
			return nil, errors.New("rules_lock_requires_rules_pack")
		}
		return nil, nil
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
		return nil, errors.New(rulespack.ErrorReason(err))
	}
	if err := lockRuleAsset(&tools.pmdRuleset, pack, rulespack.RelPMDRuleset); err != nil {
		return nil, err
	}
	if err := lockRuleAsset(&tools.formatterXML, pack, rulespack.RelFormatterXML); err != nil {
		return nil, err
	}
	if err := lockRuleAsset(&tools.archunitConfig, pack, rulespack.RelArchUnitConfig); err != nil {
		return nil, err
	}
	if err := lockRuleAsset(&tools.gitleaksConfig, pack, rulespack.RelGitleaksConfig); err != nil {
		return nil, err
	}
	if err := lockRuleAsset(&tools.gitleaksIgnore, pack, rulespack.RelGitleaksIgnore); err != nil {
		return nil, err
	}
	return &pack, nil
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
	case "pmd", "spotless", "archunit", "enforcer", "gitleaks":
		return id
	default:
		return ""
	}
}

func ciRuleLevel(cfg config.Config, kind string) string {
	switch kind {
	case "gitleaks":
		return cfg.Rules.Gitleaks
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

func planHasApplicableKind(plan verdict.CheckPlan, want string) bool {
	for _, exp := range plan.Expectations {
		if exp.Applicable && ciCheckKind(exp.CheckID) == want {
			return true
		}
	}
	return false
}

func planHasApplicableJavaCheck(plan verdict.CheckPlan) bool {
	for _, exp := range plan.Expectations {
		if !exp.Applicable {
			continue
		}
		switch ciCheckKind(exp.CheckID) {
		case "pmd", "spotless", "archunit", "enforcer":
			return true
		}
	}
	return false
}

func repoHasRootPom(root string) bool {
	if root == "" {
		return false
	}
	fi, err := os.Lstat(filepath.Join(root, "pom.xml"))
	return err == nil && fi.Mode().IsRegular()
}

func repoHasMavenPom(root string) bool {
	if root == "" {
		return false
	}
	if repoHasRootPom(root) {
		return true
	}
	found := false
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
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "target" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && d.Name() == "pom.xml" {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func sameResolvedPathCI(a, b string) bool {
	resolve := func(p string) string {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Clean(real)
		}
		return filepath.Clean(p)
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(resolve(a), resolve(b))
	}
	return resolve(a) == resolve(b)
}

func isProtectedCIMode(opts Options) bool {
	return opts.PolicyConfigPath != "" || opts.VerifyHead || opts.ExpectedTargetSHA != "" || len(opts.ExpectedChecks) > 0
}

func validateProtectedManifestAndPack(plan verdict.CheckPlan, opts Options, tools *ciTools, manifestTools map[string]bool, pack *rulespack.Pack) error {
	if opts.ManifestPath == "" {
		return errors.New("manifest_required")
	}
	if opts.RulesPackDir == "" || pack == nil {
		return errors.New("rules_pack_required")
	}
	// Reject explicit CLI executable overrides when that tool is absent from the verified manifest.
	overrides := []struct {
		flagVal string
		toolKey string
	}{
		{opts.JRE21Home, "rule_runner_jdk"},
		{opts.PMDBin, "pmd"},
		{opts.SpotlessJar, "spotless_cli"},
		{opts.ArchUnitJar, "archunit_runner"},
		{opts.BuildBin, "mvnd"},
		{opts.GitleaksBin, "gitleaks"},
	}
	for _, ov := range overrides {
		if ov.flagVal != "" && !manifestTools[ov.toolKey] {
			return errManifestToolOverride
		}
	}
	// Lock --build-jdk to a verified manifest JDK entry (build_jdk or rule_runner_jdk).
	if opts.BuildJDK != "" && !manifestTools["build_jdk"] {
		if !manifestTools["rule_runner_jdk"] || !sameResolvedPathCI(tools.buildJDK, tools.jre21) {
			return errManifestToolOverride
		}
		tools.buildJDK = tools.jre21
	}
	for _, exp := range plan.Expectations {
		if !exp.Applicable {
			continue
		}
		switch ciCheckKind(exp.CheckID) {
		case "gitleaks":
			if !manifestTools["gitleaks"] {
				return errors.New("manifest_gitleaks_missing")
			}
			if _, ok := pack.FilePath(rulespack.RelGitleaksConfig); !ok {
				return errors.New("rules_pack_gitleaks_config_missing")
			}
			if _, ok := pack.FilePath(rulespack.RelGitleaksIgnore); !ok {
				return errors.New("rules_pack_gitleaks_ignore_missing")
			}
		case "pmd":
			if !manifestTools["rule_runner_jdk"] || !manifestTools["pmd"] {
				return errors.New("manifest_pmd_missing")
			}
			if _, ok := pack.FilePath(rulespack.RelPMDRuleset); !ok {
				return errors.New("rules_pack_pmd_missing")
			}
		case "spotless":
			if !manifestTools["rule_runner_jdk"] || !manifestTools["spotless_cli"] {
				return errors.New("manifest_spotless_missing")
			}
			if _, ok := pack.FilePath(rulespack.RelFormatterXML); !ok {
				return errors.New("rules_pack_spotless_missing")
			}
		case "archunit":
			if !manifestTools["rule_runner_jdk"] || !manifestTools["archunit_runner"] {
				return errors.New("manifest_archunit_missing")
			}
			if _, ok := pack.FilePath(rulespack.RelArchUnitConfig); !ok {
				return errors.New("rules_pack_archunit_missing")
			}
		case "enforcer":
			if !manifestTools["mvnd"] {
				return errors.New("manifest_enforcer_build_bin_missing")
			}
			if !manifestTools["build_jdk"] && !manifestTools["rule_runner_jdk"] {
				return errors.New("manifest_enforcer_jdk_missing")
			}
			if tools.buildJDK == "" && manifestTools["rule_runner_jdk"] {
				tools.buildJDK = tools.jre21
			}
		}
	}
	return nil
}

func repoHasJavaSources(root string) bool {
	if root == "" {
		return false
	}
	found := false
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
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "target" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && strings.HasSuffix(d.Name(), ".java") {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func pathInsideDir(baseDir, candidate string) bool {
	if baseDir == "" || candidate == "" {
		return false
	}
	resolve := func(p string) string {
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			return real
		}
		if realDir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
			return filepath.Join(realDir, filepath.Base(abs))
		}
		return abs
	}
	realBase := resolve(baseDir)
	realCand := resolve(candidate)
	rel, err := filepath.Rel(realBase, realCand)
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != ".." && !filepath.IsAbs(rel))
}

func validatePlanAgainstCentralPolicy(plan verdict.CheckPlan, policyCfg config.Config, repoRoot string, expectedChecks []string) error {
	// Never infer scope from the untrusted plan: when --checks is omitted, use the exact
	// same fixed default scope (`gitleaks,java`) as `xzhi plan`. Split jobs must pass their
	// explicit protected scope via `--checks`.
	_, baseExps, baseEmpty, err := buildPolicyExpectations(repoRoot, policyCfg, expectedChecks)
	if err != nil {
		return err
	}
	baseline := verdict.CheckPlan{
		SchemaVersion:       plan.SchemaVersion,
		RunID:               plan.RunID,
		Stage:               plan.Stage,
		Subject:             plan.Subject,
		PolicyDigest:        plan.PolicyDigest,
		ToolDigest:          plan.ToolDigest,
		Expectations:        baseExps,
		ApprovedEmptyReason: baseEmpty,
	}
	if err := verdict.ValidatePolicyUpgrade(baseline, plan); err != nil {
		return err
	}
	type expKey struct{ id, mod string }
	planByKey := make(map[expKey]verdict.CheckExpectation, len(plan.Expectations))
	for _, pe := range plan.Expectations {
		planByKey[expKey{pe.CheckID, pe.Module}] = pe
	}
	for _, be := range baseline.Expectations {
		if be.Applicable && be.RequireNonzeroExecuted {
			pe := planByKey[expKey{be.CheckID, be.Module}]
			if !pe.RequireNonzeroExecuted {
				return errors.New("policy_upgrade_downgraded_nonzero")
			}
		}
	}
	return nil
}

func verifyCISubjectHead(ctx context.Context, runner executil.Runner, repoRoot string, plan verdict.CheckPlan, opts Options) error {
	if !opts.VerifyHead && opts.ExpectedTargetSHA == "" {
		return nil
	}
	if plan.Subject.Kind != "commit_range" {
		return errors.New("subject_head_mismatch")
	}
	wantHead := plan.Subject.TargetSHA
	if plan.Subject.MergeResultSHA != "" {
		wantHead = plan.Subject.MergeResultSHA
	}
	if opts.ExpectedTargetSHA != "" && opts.ExpectedTargetSHA != wantHead {
		return errors.New("subject_head_mismatch")
	}
	if !opts.VerifyHead {
		return nil
	}
	gitBin, err := exec.LookPath("git")
	if err != nil {
		return errors.New("subject_head_mismatch")
	}
	// Verify repoRoot is the actual Git worktree root (never a subdirectory discovering a parent repo).
	topRes, topErr := runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"rev-parse", "--show-toplevel"},
		Dir:            repoRoot,
		Env:            minimalEnv(),
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 4096,
		MaxStderrBytes: 4096,
	})
	if topErr != nil || topRes.TimedOut || topRes.Canceled || topRes.ExitCode != 0 {
		return errors.New("subject_repo_not_toplevel")
	}
	topDir := safeio.StripSingleCRLF(string(topRes.Stdout))
	if topDir == "" || !sameResolvedPathCI(repoRoot, topDir) {
		return errors.New("subject_repo_not_toplevel")
	}
	res, err := runner.Run(ctx, executil.Spec{
		Path:           gitBin,
		Args:           []string{"rev-parse", "--verify", "HEAD"},
		Dir:            repoRoot,
		Env:            minimalEnv(),
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 1024,
		MaxStderrBytes: 4096,
	})
	if err != nil || res.TimedOut || res.Canceled || res.ExitCode != 0 {
		return errors.New("subject_head_mismatch")
	}
	if safeio.StripSingleCRLF(string(res.Stdout)) != wantHead {
		return errors.New("subject_head_mismatch")
	}
	return nil
}

func runCIGitleaks(ctx context.Context, runner executil.Runner, repoRoot string, plan verdict.CheckPlan, exp verdict.CheckExpectation, tools ciTools) (javacheck.Result, map[string]any) {
	evRef := verdict.MakeEvidenceRef("gitleaks", exp.CheckID, exp.Module)
	fail := func(status verdict.Status, reason string) (javacheck.Result, map[string]any) {
		return javacheck.Result{CheckResult: verdict.CheckResult{
			CheckID:     exp.CheckID,
			Module:      exp.Module,
			Status:      status,
			Reason:      reason,
			EvidenceRef: evRef,
		}}, nil
	}
	if plan.Subject.Kind != "commit_range" || plan.Subject.BaseSHA == "" || plan.Subject.TargetSHA == "" {
		return fail(verdict.StatusError, "gitleaks_commit_range_required")
	}
	for _, p := range []string{tools.gitleaksBin, tools.gitleaksConfig, tools.gitleaksIgnore} {
		if pathInsideDir(repoRoot, p) {
			return fail(verdict.StatusError, "gitleaks_repo_path_forbidden")
		}
	}
	// Scan the exact effective target commit (MergeResultSHA when present, matching --verify-head).
	scanTarget := plan.Subject.TargetSHA
	if plan.Subject.MergeResultSHA != "" {
		scanTarget = plan.Subject.MergeResultSHA
	}
	gl := gitleaks.ScanCommitRange(ctx, runner, gitleaks.CommitRangeOptions{
		Options: gitleaks.Options{
			BinaryPath:           tools.gitleaksBin,
			ExpectedBinarySHA256: tools.gitleaksSHA256,
			ConfigPath:           tools.gitleaksConfig,
			IgnorePath:           tools.gitleaksIgnore,
			IgnoreGitleaksAllow:  true,
		},
		RepoRoot:     repoRoot,
		BaseSHA:      plan.Subject.BaseSHA,
		TargetSHA:    scanTarget,
		ObjectFormat: plan.Subject.ObjectFormat,
	})
	findings := gl.Findings
	if findings == nil {
		findings = []gitleaks.Finding{}
	}
	ev := map[string]any{
		"executed_count":                  gl.ExecutedCount,
		"candidate_count":                 gl.CandidateCount,
		"unapproved_ignore_file_detected": gl.UnapprovedIgnoreFileDetected,
		"findings":                        findings,
	}
	return javacheck.Result{CheckResult: verdict.CheckResult{
		CheckID:       exp.CheckID,
		Module:        exp.Module,
		Status:        gl.Status,
		ExecutedCount: gl.ExecutedCount,
		SkippedCount:  0,
		Reason:        gl.Reason,
		EvidenceRef:   evRef,
	}}, ev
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
	sameTarget := src.CheckID == exp.CheckID && src.Module == exp.Module
	cr.CheckID = exp.CheckID
	cr.Module = exp.Module
	if sameTarget && src.EvidenceRef != "" {
		cr.EvidenceRef = src.EvidenceRef
	} else {
		cr.EvidenceRef = verdict.MakeEvidenceRef("javacheck", exp.CheckID, exp.Module)
	}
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

func sourceDirsContainJava(dirs []string) bool {
	for _, d := range dirs {
		if repoHasJavaSources(d) {
			return true
		}
	}
	return false
}

// discoverGeneratedSourceDirs finds Maven `**/target/generated-sources` directories
// (non-symlink) used as fallback for PMD when a Maven module contains no hand-written
// `src/main/java` sources.
func discoverGeneratedSourceDirs(root string) []string {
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
		if d.Name() == "generated-sources" && filepath.Base(filepath.Dir(p)) == "target" {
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
		"gitleaks":       0,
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
	if err := verifyCISubjectHead(ctx, opts.Runner, repoRoot, plan, opts); err != nil {
		return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
	}
	cfgOpts := opts
	cfgOpts.RepoPath = repoRoot
	protectedCI := isProtectedCIMode(opts)
	var cfg config.Config
	if opts.PolicyConfigPath != "" {
		policyPath := normalizeCLIPath(opts.PolicyConfigPath)
		if pathInsideDir(repoRoot, policyPath) {
			return statusOutcome(verdict.StatusError, "ci", "policy_config_in_repo_forbidden", nil)
		}
		cfg, err = config.LoadConfigFile(policyPath)
		if err != nil {
			return statusOutcome(verdict.StatusError, "ci", "policy_config_error", nil)
		}
		if err := validatePlanAgainstCentralPolicy(plan, cfg, repoRoot, opts.ExpectedChecks); err != nil {
			return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
		}
	} else if protectedCI {
		cfg = defaultCIPolicyConfig()
		if err := validatePlanAgainstCentralPolicy(plan, cfg, repoRoot, opts.ExpectedChecks); err != nil {
			return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
		}
	} else {
		cfg, err = loadConfig(cfgOpts)
		if err != nil {
			return statusOutcome(verdict.StatusError, "ci", "config_error", nil)
		}
	}
	tools := buildCITools(opts)
	manifestSHA, manifestTools, err := applyCIManifest(opts.ManifestPath, &tools)
	if err != nil {
		reason := "manifest_invalid"
		switch {
		case errors.Is(err, errManifestToolVerify):
			reason = "manifest_tool_verify_failed"
		case errors.Is(err, errManifestToolOverride):
			reason = "manifest_tool_override_forbidden"
		}
		return statusOutcome(verdict.StatusError, "ci", reason, nil)
	}
	if manifestSHA != "" && subtle.ConstantTimeCompare([]byte(plan.ToolDigest), []byte(manifestSHA)) != 1 {
		return statusOutcome(verdict.StatusError, "ci", "manifest_tool_digest_mismatch", nil)
	}
	pack, err := applyCIRulesPack(opts, &tools)
	if err != nil {
		return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
	}
	if protectedCI {
		if err := validateProtectedManifestAndPack(plan, opts, &tools, manifestTools, pack); err != nil {
			return statusOutcome(verdict.StatusError, "ci", err.Error(), nil)
		}
	}
	var archConfig string
	if protectedCI {
		archConfig = tools.archunitConfig
	} else {
		archConfig, err = defaultArchUnitConfig(repoRoot, tools.archunitConfig)
		if err != nil {
			return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
		}
	}
	bound := false
	cleanup := func() {}
	if planHasApplicableKind(plan, "archunit") || opts.ArchUnitBindings != "" || opts.ArchUnitBindingsSHA256 != "" {
		var boundConfig string
		var bindErr error
		boundConfig, bound, cleanup, bindErr = bindArchitecture(cfgOpts, archConfig, plan.PolicyDigest, pack)
		if bindErr != nil {
			return statusOutcome(verdict.StatusError, "ci", bindErr.Error(), nil)
		}
		archConfig = boundConfig
	}
	defer cleanup()
	if !bound && pack != nil && subtle.ConstantTimeCompare([]byte(plan.PolicyDigest), []byte(pack.ManifestSHA256)) != 1 {
		return statusOutcome(verdict.StatusError, "ci", "policy_digest_mismatch", nil)
	}
	var archBaseline string
	ignoredRepoArchBaseline := false
	if protectedCI {
		// Protected CI mode never trusts an unapproved PR worktree ArchUnit baseline.
		if tools.archunitBaseline != "" {
			if pathInsideDir(repoRoot, tools.archunitBaseline) {
				return statusOutcome(verdict.StatusError, "ci", "archunit_baseline_in_repo_forbidden", nil)
			}
			archBaseline = tools.archunitBaseline
		} else if _, bErr := os.Lstat(filepath.Join(repoRoot, ".xiezhi", "archunit-baseline")); bErr == nil {
			ignoredRepoArchBaseline = true
		}
	} else {
		archBaseline, err = defaultArchUnitBaseline(repoRoot, tools.archunitBaseline)
		if err != nil {
			return statusOutcome(verdict.StatusError, "ci", xiezhiDirErrorReason(err), nil)
		}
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
	} else if planNeedsCompile(plan, cfg) {
		if protectedCI && tools.buildJDK == "" && manifestTools["rule_runner_jdk"] {
			tools.buildJDK = tools.jre21
		}
		if tools.buildBin != "" && tools.buildJDK != "" {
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
	}

	var sourceDirs, classesDirs []string
	if planHasApplicableJavaCheck(plan) {
		tDisc := time.Now()
		sourceDirs = discoverSourceDirs(repoRoot)
		if !sourceDirsContainJava(sourceDirs) {
			if genDirs := discoverGeneratedSourceDirs(repoRoot); len(genDirs) > 0 {
				sourceDirs = genDirs
			}
		}
		if len(sourceDirs) == 0 {
			sourceDirs = []string{repoRoot}
		}
		classesDirs = discoverClassesDirs(repoRoot)
		timings["discovery"] = time.Since(tDisc)
	}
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
		var extraEvidence map[string]any
		switch kind {
		case "gitleaks":
			start = time.Now()
			ranTool = true
			res, extraEvidence = runCIGitleaks(ctx, opts.Runner, repoRoot, plan, exp, tools)
		case "pmd":
			tMod := time.Now()
			pmdSources := sourceDirs
			if ms.concrete {
				modSources := discoverSourceDirs(ms.abs)
				if !sourceDirsContainJava(modSources) {
					if genDirs := discoverGeneratedSourceDirs(ms.abs); len(genDirs) > 0 {
						modSources = genDirs
					}
				}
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
				Common:                javacheck.Common{Runner: opts.Runner, JRE21Home: tools.jre21},
				RepoRoot:              repoRoot,
				Module:                exp.Module,
				CheckID:               exp.CheckID,
				JarPath:               tools.archunitJar,
				ClassesDirs:           classesDirs,
				ConfigPath:            archConfig,
				BaselineDir:           archBaseline,
				AllowExternalBaseline: protectedCI,
				CompileStatus:         compileStatus,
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
		} else if extraEvidence != nil {
			evidence[res.EvidenceRef] = extraEvidence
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
		sidecarDoc := map[string]any{"schema_version": 1, "evidence": evidence, "timings_ms": timingsMS}
		if ignoredRepoArchBaseline {
			sidecarDoc["ignored_repo_archunit_baseline"] = true
		}
		detail, _ := json.MarshalIndent(sidecarDoc, "", "  ")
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
