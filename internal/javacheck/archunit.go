package javacheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"encoding/json"
	"xiezhi/internal/architecture"
	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
	"xiezhi/internal/verdict"
)

// ArchUnitOptions configures the standalone archunit-runner fat JAR adapter.
type ArchUnitOptions struct {
	Common
	RepoRoot      string
	Module        string
	CheckID       string
	JarPath       string
	ClassesDirs   []string // real module target/classes directories
	ConfigPath    string
	BaselineDir   string // optional read-only baseline directory
	CompileStatus CompileStatus
	Timeout       time.Duration
}

type archunitViolationWire struct {
	RuleID  *string `json:"rule_id"`
	Message *string `json:"message"`
}

type archunitReportWire struct {
	SchemaVersion *int                     `json:"schema_version"`
	Tool          *string                  `json:"tool"`
	Status        *string                  `json:"status"`
	ExecutedCount *int64                   `json:"executed_count"`
	Violations    *[]archunitViolationWire `json:"violations"`
	MissingShards *[]string                `json:"missing_shards"`
	Reason        *string                  `json:"reason"`
	RuleCoverage  *map[string]int64        `json:"rule_coverage"`
}

// RunArchUnit executes archunit-runner.jar on the private JRE 21 against the
// module target/classes directories and strictly parses its JSON report. An
// upstream compile failure, missing JAR/JRE/config/classes, zero imported
// classes, or missing baseline shards all map to UNCOVERED.
func RunArchUnit(ctx context.Context, opts ArchUnitOptions) Result {
	const defaultID = "archunit"
	if opts.CompileStatus == CompileFailed {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonUpstreamCompileFailed, 0, 0)
	}
	jre, failure := ResolveRunnerJava(opts.JRE21Home)
	if failure != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, failure.Status, failure.Reason, 0, 0)
	}
	if opts.JarPath == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitJarMissing, 0, 0)
	}
	if err := VerifyFile(opts.JarPath, false); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitJarMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_tool_"+pathReason(err), 0, 0)
	}
	if opts.ConfigPath == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitConfigMissing, 0, 0)
	}
	if err := VerifyFile(opts.ConfigPath, false); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitConfigMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_config_"+pathReason(err), 0, 0)
	}
	root, err := resolveRepoRoot(opts.RepoRoot)
	if err != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_repo_"+pathReason(err), 0, 0)
	}
	if len(opts.ClassesDirs) == 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitClassesMissing, 0, 0)
	}
	classAbs := make([]string, 0, len(opts.ClassesDirs))
	for _, raw := range opts.ClassesDirs {
		if strings.ContainsRune(raw, ',') {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_classes_path_invalid", 0, 0)
		}
		abs, _, rErr := resolveWithinRepo(root, raw, true)
		if rErr != nil {
			if errors.Is(rErr, ErrFileMissing) {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitClassesMissing, 0, 0)
			}
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_classes_"+pathReason(rErr), 0, 0)
		}
		hasEntries, eErr := dirHasEntries(abs)
		if eErr != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_classes_"+pathReason(eErr), 0, 0)
		}
		if !hasEntries {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitClassesEmpty, 0, 0)
		}
		classAbs = append(classAbs, abs)
	}
	baselineAbs := ""
	if opts.BaselineDir != "" {
		abs, _, bErr := resolveWithinRepo(root, opts.BaselineDir, true)
		if bErr != nil {
			if errors.Is(bErr, ErrFileMissing) {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonArchUnitBaselineMissing, 0, 0)
			}
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_baseline_"+pathReason(bErr), 0, 0)
		}
		baselineAbs = abs
	}

	tempDir, tErr := newPrivateTempDir("xzhi-archunit-", root)
	if tErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_temp_dir_failed", 0, 0)
	}
	defer os.RemoveAll(tempDir)
	reportPath := filepath.Join(tempDir, "report.json")
	runJar, _, sErr := safeio.StageJavaToolFile(opts.JarPath, tempDir, "archunit-runner.jar", MaxToolFileBytes)
	if sErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_stage_failed", 0, 0)
	}
	runConfig, _, sErr := safeio.StageJavaToolFile(opts.ConfigPath, tempDir, "archunit-config.json", MaxToolFileBytes)
	if sErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_stage_failed", 0, 0)
	}
	javaPaths := make([]string, 0, 6+len(classAbs))
	javaPaths = append(javaPaths, jre.JavaBin, runJar, runConfig, tempDir, reportPath)
	javaPaths = append(javaPaths, classAbs...)
	if baselineAbs != "" {
		javaPaths = append(javaPaths, baselineAbs)
	}

	args := []string{
		"--classes=" + strings.Join(classAbs, ","),
		"--config=" + runConfig,
		"--report=" + reportPath,
	}
	if baselineAbs != "" {
		args = append(args, "--baseline-dir="+baselineAbs)
	}
	res, runErr := runJavaJar(ctx, opts.Common, jre, runJar, args, tempDir, defaultTimeout(opts.Timeout, DefaultToolTimeout), 256<<10, 256<<10)
	if runErr != nil || res.TimedOut || res.Canceled {
		reason := "archunit_exec_failed"
		switch {
		case res.TimedOut || errors.Is(runErr, context.DeadlineExceeded):
			reason = "archunit_timeout"
		case res.Canceled || errors.Is(runErr, context.Canceled):
			reason = "archunit_canceled"
		case hasNonACPPath(javaPaths...):
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		case errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist):
			reason = ReasonArchUnitJarMissing
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}

	reportBytes, rErr := readFileBounded(reportPath, MaxReportBytes)
	if rErr != nil {
		reason := "archunit_report_missing"
		if errors.Is(rErr, ErrFileTooLarge) {
			reason = "archunit_report_too_large"
		} else if hasNonACPPath(javaPaths...) {
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		} else if !errors.Is(rErr, ErrFileMissing) {
			reason = "archunit_report_unreadable"
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}
	var wire archunitReportWire
	if err := strictjson.UnmarshalStrict(reportBytes, strictjson.Options{
		MaxBytes: MaxReportBytes, MaxDepth: 16, MaxElements: 100000,
	}, &wire); err != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
	}
	if wire.SchemaVersion == nil || (*wire.SchemaVersion != 1 && *wire.SchemaVersion != 2) ||
		wire.Tool == nil || *wire.Tool != "archunit-runner" ||
		wire.Status == nil || wire.ExecutedCount == nil ||
		wire.Violations == nil || wire.MissingShards == nil || wire.Reason == nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
	}
	if *wire.ExecutedCount < 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
	}
	zeroScope := false
	if *wire.SchemaVersion == 2 {
		if wire.RuleCoverage == nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
		}
		zeroScope = len(*wire.RuleCoverage) == 0
		for id, count := range *wire.RuleCoverage {
			if (id != "domain_forbidden_dependency" && id != "package_cycle") || count < 0 || count > *wire.ExecutedCount {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
			}
			if count == 0 {
				zeroScope = true
			}
		}
	}
	finish := func(r Result) Result {
		if wire.RuleCoverage != nil {
			r.RuleCoverage = *wire.RuleCoverage
			r.CoverageVerified = *wire.SchemaVersion == 2 && len(r.RuleCoverage) > 0 && !zeroScope
			b, _ := json.Marshal(struct {
				CheckID, Module string
				Count           int64
				Coverage        map[string]int64
			}{r.CheckID, r.Module, r.ExecutedCount, r.RuleCoverage})
			r.EvidenceRef = "archunit:" + architecture.Digest(b)
		}
		return r
	}
	expectedRC := map[string]int{"PASS": 0, "VIOLATION": 1, "ERROR": 2, "UNCOVERED": 3}
	wantRC, okStatus := expectedRC[*wire.Status]
	if !okStatus || res.ExitCode != wantRC {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_mismatch", 0, 0)
	}
	shards := make([]string, 0, len(*wire.MissingShards))
	for _, sh := range *wire.MissingShards {
		safe, sErr := sanitizeRuleID(sh)
		if sErr != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
		}
		shards = append(shards, safe)
	}
	if len(shards) > 0 && *wire.Status != "UNCOVERED" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_mismatch", 0, 0)
	}
	findings := make([]Finding, 0, len(*wire.Violations))
	for _, v := range *wire.Violations {
		if v.RuleID == nil || v.Message == nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
		}
		rule, rErr := sanitizeRuleID(*v.RuleID)
		if rErr != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
		}
		msg := sanitizeMessage(*v.Message, 256)
		if msg == "" {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_invalid", 0, 0)
		}
		findings = append(findings, Finding{RuleID: rule, Message: msg})
	}

	switch *wire.Status {
	case "ERROR":
		if hasNonACPPath(javaPaths...) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, safeio.ReasonJavaNonASCIIPathUnsupported, 0, 0)
		}
		code := sanitizeReportReason(*wire.Reason, "internal_error")
		r := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_error_"+code, *wire.ExecutedCount, 0)
		r.Findings = findings
		return r
	case "UNCOVERED":
		if len(shards) > 0 {
			if hasNonACPPath(baselineAbs) {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, safeio.ReasonJavaNonASCIIPathUnsupported, 0, 0)
			}
			r := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "archunit_missing_baseline_shards", *wire.ExecutedCount, 0)
			r.MissingShards = shards
			return r
		}
		if *wire.ExecutedCount == 0 {
			if hasNonACPPath(classAbs...) {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, safeio.ReasonJavaNonASCIIPathUnsupported, 0, 0)
			}
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "archunit_zero_executed", 0, 0)
		}
		code := sanitizeReportReason(*wire.Reason, "uncovered")
		return finish(newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "archunit_"+code, *wire.ExecutedCount, 0))
	case "PASS":
		if *wire.SchemaVersion == 2 && zeroScope {
			return finish(newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "archunit_no_classes_in_rule_scope", *wire.ExecutedCount, 0))
		}
		if *wire.ExecutedCount == 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "archunit_zero_executed", 0, 0)
		}
		if len(findings) != 0 || len(shards) != 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_mismatch", 0, 0)
		}
		code := sanitizeReportReason(*wire.Reason, "archunit_passed")
		return finish(newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusPass, code, *wire.ExecutedCount, 0))
	case "VIOLATION":
		if *wire.ExecutedCount == 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "archunit_zero_executed", 0, 0)
		}
		if len(findings) == 0 || len(shards) != 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_mismatch", 0, 0)
		}
		code := sanitizeReportReason(*wire.Reason, "archunit_violations_detected")
		r := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusViolation, code, *wire.ExecutedCount, 0)
		r.Findings = findings
		return finish(r)
	default:
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "archunit_report_mismatch", 0, 0)
	}
}
