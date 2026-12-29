package check

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"xiezhi/internal/architecture"
	"xiezhi/internal/config"
	"xiezhi/internal/rulespack"
	xzruntime "xiezhi/internal/runtime"
	"xiezhi/internal/verdict"
)

// PlanOptions configures deterministic CI CheckPlan generation (`xzhi plan`).
type PlanOptions struct {
	RepoPath               string
	BaseSHA                string
	TargetSHA              string
	MergeResultSHA         string
	ObjectFormat           string
	ManifestPath           string
	RulesPackDir           string
	RulesVersion           string
	RulesSHA256            string
	XzhiVersion            string
	ArchUnitBindings       string
	ArchUnitBindingsSHA256 string
	PolicyConfigPath       string
	Checks                 []string
	RunID                  string
}

func defaultCIPolicyConfig() config.Config {
	cfg := config.Default()
	cfg.Rules.Gitleaks = "block"
	cfg.Rules.PMD = "block"
	cfg.Rules.Spotless = "block"
	cfg.Rules.Archunit = "block"
	cfg.Rules.Enforcer = "warn"
	return cfg
}

func expandPlanChecks(raw []string, policyCfg config.Config, hasRootPom bool) ([]string, error) {
	if len(raw) == 0 {
		raw = []string{"gitleaks", "java"}
	}
	seen := make(map[string]bool, 6)
	out := make([]string, 0, 6)
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for _, entry := range raw {
		for _, tok := range strings.Split(entry, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				return nil, errors.New("invalid_check_kind")
			}
			switch tok {
			case "java":
				add("pmd")
				add("spotless")
				add("archunit")
				// When central policy promotes enforcer to block on a Maven repo,
				// expanding "java" must include enforcer so it cannot be silently omitted.
				if policyCfg.Rules.Enforcer == "block" && hasRootPom {
					add("enforcer")
				}
			case "gitleaks", "pmd", "spotless", "archunit", "enforcer":
				add(tok)
			default:
				return nil, errors.New("invalid_check_kind")
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("invalid_check_kind")
	}
	return out, nil
}

// buildPolicyExpectations is the single source of truth shared by `xzhi plan`
// and `xzhi check --stage=ci --policy-config` to construct independent
// whole-repo expectations from protected job scope and central policy.
func buildPolicyExpectations(repoRoot string, policyCfg config.Config, rawChecks []string) ([]string, []verdict.CheckExpectation, string, error) {
	hasJavaSources := repoHasJavaSources(repoRoot)
	hasAnyPom := repoHasMavenPom(repoRoot)
	hasRootPom := repoHasRootPom(repoRoot)
	// Any Maven POM repo may generate Java sources/bytecode during compilation,
	// so it must NEVER be approved as an empty non-Java project pre-build.
	hasJavaProject := hasJavaSources || hasAnyPom

	checks, err := expandPlanChecks(rawChecks, policyCfg, hasRootPom)
	if err != nil {
		return nil, nil, "", err
	}

	hasGitleaks := false
	expectations := make([]verdict.CheckExpectation, 0, len(checks))
	applicableRequired := 0
	for _, kind := range checks {
		if kind == "gitleaks" {
			hasGitleaks = true
		}
		lvl := ciRuleLevel(policyCfg, kind)
		if lvl == "off" {
			expectations = append(expectations, verdict.CheckExpectation{
				CheckID:             kind,
				Module:              "",
				Required:            false,
				Level:               "warn",
				Applicable:          false,
				ApplicabilityReason: "policy_rule_off",
			})
			continue
		}
		switch kind {
		case "gitleaks":
			expectations = append(expectations, verdict.CheckExpectation{
				CheckID:                "gitleaks",
				Module:                 "",
				Required:               true,
				Level:                  "block",
				Applicable:             true,
				ApplicabilityReason:    "commit_range_secret_scan",
				RequireNonzeroExecuted: true,
			})
			applicableRequired++
		case "pmd", "archunit":
			if hasJavaProject {
				req := lvl == "block"
				reason := "java_sources_detected"
				if !hasJavaSources && hasAnyPom {
					reason = "maven_pom_detected"
				}
				expectations = append(expectations, verdict.CheckExpectation{
					CheckID:                kind,
					Module:                 "",
					Required:               req,
					Level:                  lvl,
					Applicable:             true,
					ApplicabilityReason:    reason,
					RequireNonzeroExecuted: true,
				})
				if req {
					applicableRequired++
				}
			} else {
				expectations = append(expectations, verdict.CheckExpectation{
					CheckID:             kind,
					Module:              "",
					Required:            false,
					Level:               "warn",
					Applicable:          false,
					ApplicabilityReason: "no_java_project",
				})
			}
		case "spotless":
			// Spotless formats hand-written Java sources only (never target/generated-sources).
			// Maven repos without hand-written .java files mark spotless explicitly inapplicable
			// instead of failing with zero_executed while pmd/archunit remain required.
			if hasJavaSources {
				req := lvl == "block"
				expectations = append(expectations, verdict.CheckExpectation{
					CheckID:                "spotless",
					Module:                 "",
					Required:               req,
					Level:                  lvl,
					Applicable:             true,
					ApplicabilityReason:    "java_sources_detected",
					RequireNonzeroExecuted: true,
				})
				if req {
					applicableRequired++
				}
			} else {
				reason := "no_java_project"
				if hasAnyPom {
					reason = "no_handwritten_java_sources_for_spotless"
				}
				expectations = append(expectations, verdict.CheckExpectation{
					CheckID:             "spotless",
					Module:              "",
					Required:            false,
					Level:               "warn",
					Applicable:          false,
					ApplicabilityReason: reason,
				})
			}
		case "enforcer":
			if hasRootPom {
				req := lvl == "block"
				expectations = append(expectations, verdict.CheckExpectation{
					CheckID:                "enforcer",
					Module:                 "",
					Required:               req,
					Level:                  lvl,
					Applicable:             true,
					ApplicabilityReason:    "maven_pom_detected",
					RequireNonzeroExecuted: true,
				})
				if req {
					applicableRequired++
				}
			} else {
				expectations = append(expectations, verdict.CheckExpectation{
					CheckID:             "enforcer",
					Module:              "",
					Required:            false,
					Level:               "warn",
					Applicable:          false,
					ApplicabilityReason: "no_maven_pom",
				})
			}
		}
	}

	approvedEmpty := ""
	if applicableRequired == 0 && !hasGitleaks {
		switch {
		case !hasJavaProject:
			approvedEmpty = "no_java_project"
		default:
			approvedEmpty = "policy_no_blocking_checks"
		}
	}
	return checks, expectations, approvedEmpty, nil
}

func validCommitHexOID(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	allZero := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
		if c != '0' {
			allZero = false
		}
	}
	return !allZero
}

// GeneratePlan deterministically builds a validated CI CheckPlan from trusted inputs.
// It never reads `.xiezhi/config.yaml` from the checked repository.
func GeneratePlan(opts PlanOptions) (verdict.CheckPlan, error) {
	repoInput := opts.RepoPath
	if repoInput == "" {
		repoInput = "."
	}
	repoRoot := normalizeCLIPath(repoInput)
	rfi, err := os.Lstat(repoRoot)
	if err != nil {
		return verdict.CheckPlan{}, errors.New("repo_path_invalid")
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return verdict.CheckPlan{}, errors.New("repo_path_symlink_forbidden")
	}
	if !rfi.IsDir() {
		return verdict.CheckPlan{}, errors.New("repo_path_not_dir")
	}
	if err := validateXiezhiDir(repoRoot); err != nil {
		return verdict.CheckPlan{}, errors.New(xiezhiDirErrorReason(err))
	}

	policyCfg := defaultCIPolicyConfig()
	if opts.PolicyConfigPath != "" {
		policyPath := normalizeCLIPath(opts.PolicyConfigPath)
		if pathInsideDir(repoRoot, policyPath) {
			return verdict.CheckPlan{}, errors.New("policy_config_in_repo_forbidden")
		}
		loaded, lErr := config.LoadConfigFile(policyPath)
		if lErr != nil {
			return verdict.CheckPlan{}, errors.New("policy_config_error")
		}
		policyCfg = loaded
	}

	checks, expectations, approvedEmpty, err := buildPolicyExpectations(repoRoot, policyCfg, opts.Checks)
	if err != nil {
		return verdict.CheckPlan{}, err
	}
	hasGitleaks := false
	archApplicable := false
	for _, exp := range expectations {
		if exp.CheckID == "gitleaks" && exp.Applicable {
			hasGitleaks = true
		}
		if exp.CheckID == "archunit" && exp.Applicable {
			archApplicable = true
		}
	}

	objFmt := opts.ObjectFormat
	if objFmt == "" {
		switch len(opts.TargetSHA) {
		case 40:
			objFmt = "sha1"
		case 64:
			objFmt = "sha256"
		default:
			return verdict.CheckPlan{}, errors.New("invalid_target_sha")
		}
	}
	oidLen := 0
	switch objFmt {
	case "sha1":
		oidLen = 40
	case "sha256":
		oidLen = 64
	default:
		return verdict.CheckPlan{}, errors.New("invalid_object_format")
	}
	if !validCommitHexOID(opts.TargetSHA, oidLen) {
		return verdict.CheckPlan{}, errors.New("invalid_target_sha")
	}
	if opts.BaseSHA != "" {
		if !validCommitHexOID(opts.BaseSHA, oidLen) {
			return verdict.CheckPlan{}, errors.New("invalid_base_sha")
		}
	} else if hasGitleaks {
		return verdict.CheckPlan{}, errors.New("base_sha_required_for_gitleaks")
	}
	if opts.MergeResultSHA != "" && !validCommitHexOID(opts.MergeResultSHA, oidLen) {
		return verdict.CheckPlan{}, errors.New("invalid_merge_result_sha")
	}

	if opts.ManifestPath == "" {
		return verdict.CheckPlan{}, errors.New("manifest_required")
	}
	var tools ciTools
	manifestSHA, _, err := applyCIManifest(opts.ManifestPath, &tools)
	if err != nil {
		if errors.Is(err, errManifestToolVerify) {
			return verdict.CheckPlan{}, errors.New("manifest_tool_verify_failed")
		}
		return verdict.CheckPlan{}, errors.New("manifest_invalid")
	}

	if opts.RulesPackDir == "" {
		return verdict.CheckPlan{}, errors.New("rules_pack_required")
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
		return verdict.CheckPlan{}, errors.New(rulespack.ErrorReason(err))
	}

	policyDigest := pack.ManifestSHA256
	if archApplicable || opts.ArchUnitBindings != "" || opts.ArchUnitBindingsSHA256 != "" {
		bindingsPath := opts.ArchUnitBindings
		bindingsPresent := false
		if bindingsPath != "" {
			bindingsPresent = true
		} else {
			defaultPath := filepath.Join(repoRoot, architecture.FileName)
			if _, sErr := os.Lstat(defaultPath); sErr == nil {
				bindingsPath = defaultPath
				bindingsPresent = true
			} else if !errors.Is(sErr, os.ErrNotExist) {
				return verdict.CheckPlan{}, errors.New("architecture_file_unreadable")
			}
		}
		if bindingsPresent {
			if opts.ArchUnitBindingsSHA256 == "" {
				return verdict.CheckPlan{}, errors.New("archunit_bindings_digest_required")
			}
			if !xzruntime.ValidToolSHA256(opts.ArchUnitBindingsSHA256) {
				return verdict.CheckPlan{}, errors.New("archunit_bindings_digest_invalid")
			}
			data, rErr := architecture.Read(normalizeCLIPath(bindingsPath))
			if rErr != nil {
				return verdict.CheckPlan{}, rErr
			}
			if architecture.Digest(data) != opts.ArchUnitBindingsSHA256 {
				return verdict.CheckPlan{}, errors.New("archunit_bindings_digest_mismatch")
			}
			if _, pErr := architecture.Parse(data); pErr != nil {
				return verdict.CheckPlan{}, pErr
			}
			if _, ok := pack.FilePath(architecture.PolicyName); !ok {
				return verdict.CheckPlan{}, errors.New("architecture_binding_not_supported")
			}
			if _, ok := pack.FilePath(rulespack.RelArchUnitConfig); !ok {
				return verdict.CheckPlan{}, errors.New("architecture_binding_rules_missing")
			}
			policyDigest = architecture.PolicyDigest(pack.ManifestSHA256, opts.ArchUnitBindingsSHA256)
		} else if opts.ArchUnitBindingsSHA256 != "" {
			return verdict.CheckPlan{}, errors.New("archunit_bindings_required")
		}
	}

	runID := opts.RunID
	if runID == "" {
		seed := strings.Join([]string{
			"xzhi-plan-v1",
			opts.BaseSHA,
			opts.TargetSHA,
			opts.MergeResultSHA,
			policyDigest,
			manifestSHA,
			strings.Join(checks, ","),
		}, "\x00")
		sum := sha256.Sum256([]byte(seed))
		runID = "ci-" + hex.EncodeToString(sum[:8])
	}

	plan := verdict.CheckPlan{
		SchemaVersion: verdict.SchemaVersion,
		RunID:         runID,
		Stage:         "ci",
		Subject: verdict.Subject{
			Kind:           "commit_range",
			ObjectFormat:   objFmt,
			BaseSHA:        opts.BaseSHA,
			TargetSHA:      opts.TargetSHA,
			MergeResultSHA: opts.MergeResultSHA,
		},
		PolicyDigest:        policyDigest,
		ToolDigest:          manifestSHA,
		Expectations:        expectations,
		ApprovedEmptyReason: approvedEmpty,
	}
	if err := verdict.ValidatePlan(plan); err != nil {
		return verdict.CheckPlan{}, err
	}
	return plan, nil
}
