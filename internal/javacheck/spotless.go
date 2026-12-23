package javacheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"xiezhi/internal/safeio"
	"xiezhi/internal/strictjson"
	"xiezhi/internal/verdict"
)

// SpotlessOptions configures the standalone spotless-cli fat JAR adapter.
type SpotlessOptions struct {
	Common
	RepoRoot            string
	Module              string
	CheckID             string
	JarPath             string
	FormatterXML        string
	Files               []string // exact .java paths (relative to RepoRoot or absolute inside RepoRoot)
	ImportOrder         string
	RemoveUnusedImports bool
	Timeout             time.Duration
}

type spotlessReportWire struct {
	SchemaVersion  *int      `json:"schema_version"`
	Tool           *string   `json:"tool"`
	Status         *string   `json:"status"`
	ExecutedCount  *int64    `json:"executed_count"`
	ViolationFiles *[]string `json:"violation_files"`
	ErrorFiles     *[]string `json:"error_files"`
	Reason         *string   `json:"reason"`
}

// RunSpotless executes spotless-cli.jar in check-only mode (`--mode=check`) on
// the private JRE 21 with an exact `--files-from` list and strictly parses the
// deterministic JSON report.
func RunSpotless(ctx context.Context, opts SpotlessOptions) Result {
	const defaultID = "spotless"
	jre, failure := ResolveRunnerJava(opts.JRE21Home)
	if failure != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, failure.Status, failure.Reason, 0, 0)
	}
	if opts.JarPath == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonSpotlessJarMissing, 0, 0)
	}
	if err := VerifyFile(opts.JarPath, false); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonSpotlessJarMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_tool_"+pathReason(err), 0, 0)
	}
	if opts.FormatterXML == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonSpotlessFormatterMiss, 0, 0)
	}
	if err := VerifyFile(opts.FormatterXML, false); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonSpotlessFormatterMiss, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_formatter_"+pathReason(err), 0, 0)
	}
	root, err := resolveRepoRoot(opts.RepoRoot)
	if err != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_repo_"+pathReason(err), 0, 0)
	}
	if opts.ImportOrder != "" {
		for _, r := range opts.ImportOrder {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
				r == '_' || r == '$' || r == '.' || r == ',' || r == '-' || r == '*'
			if !ok {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_invalid_import_order", 0, 0)
			}
		}
	}

	seen := make(map[string]struct{}, len(opts.Files))
	relFiles := make([]string, 0, len(opts.Files))
	for _, raw := range opts.Files {
		_, rel, rErr := resolveWithinRepo(root, raw, false)
		if rErr != nil {
			reason := "spotless_input_" + pathReason(rErr)
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
		}
		if !strings.HasSuffix(rel, ".java") {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_input_not_java", 0, 0)
		}
		if _, dup := seen[rel]; dup {
			continue
		}
		seen[rel] = struct{}{}
		relFiles = append(relFiles, rel)
	}
	if len(relFiles) == 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusPass, "spotless_no_java_files", 0, 0)
	}
	sort.Strings(relFiles)

	tempDir, tErr := newPrivateTempDir("xzhi-spotless-", root)
	if tErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_temp_dir_failed", 0, 0)
	}
	defer os.RemoveAll(tempDir)
	listPath := filepath.Join(tempDir, "files.txt")
	reportPath := filepath.Join(tempDir, "report.json")
	listContent := strings.Join(relFiles, "\n") + "\n"
	if err := os.WriteFile(listPath, []byte(listContent), 0o600); err != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_list_write_failed", 0, 0)
	}

	runJar, _, sErr := safeio.StageJavaToolFile(opts.JarPath, tempDir, "spotless-cli.jar", MaxToolFileBytes)
	if sErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_stage_failed", 0, 0)
	}
	runXML, _, sErr := safeio.StageJavaToolFile(opts.FormatterXML, tempDir, "formatter.xml", MaxToolFileBytes)
	if sErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_stage_failed", 0, 0)
	}
	javaPaths := []string{jre.JavaBin, runJar, runXML, root, tempDir, listPath, reportPath}

	args := []string{
		"--mode=check",
		"--repo-root=" + root,
		"--formatter-xml=" + runXML,
		"--files-from=" + listPath,
		"--report=" + reportPath,
	}
	if opts.ImportOrder != "" {
		args = append(args, "--import-order="+opts.ImportOrder)
	}
	if opts.RemoveUnusedImports {
		args = append(args, "--remove-unused-imports")
	}
	res, runErr := runJavaJar(ctx, opts.Common, jre, runJar, args, tempDir, defaultTimeout(opts.Timeout, DefaultToolTimeout), 256<<10, 256<<10)
	if runErr != nil || res.TimedOut || res.Canceled {
		reason := "spotless_exec_failed"
		switch {
		case res.TimedOut || errors.Is(runErr, context.DeadlineExceeded):
			reason = "spotless_timeout"
		case res.Canceled || errors.Is(runErr, context.Canceled):
			reason = "spotless_canceled"
		case hasNonACPPath(javaPaths...):
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		case errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist):
			reason = "spotless_cli_missing"
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}

	reportBytes, rErr := readFileBounded(reportPath, MaxReportBytes)
	if rErr != nil {
		reason := "spotless_report_missing"
		if errors.Is(rErr, ErrFileTooLarge) {
			reason = "spotless_report_too_large"
		} else if hasNonACPPath(javaPaths...) {
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		} else if !errors.Is(rErr, ErrFileMissing) {
			reason = "spotless_report_unreadable"
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}
	var wire spotlessReportWire
	if err := strictjson.UnmarshalStrict(reportBytes, strictjson.Options{
		MaxBytes: MaxReportBytes, MaxDepth: 16, MaxElements: 100000,
	}, &wire); err != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_invalid", 0, 0)
	}
	if wire.SchemaVersion == nil || *wire.SchemaVersion != 1 ||
		wire.Tool == nil || *wire.Tool != "spotless-cli" ||
		wire.Status == nil || wire.ExecutedCount == nil ||
		wire.ViolationFiles == nil || wire.ErrorFiles == nil || wire.Reason == nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_invalid", 0, 0)
	}
	if *wire.ExecutedCount < 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_invalid", 0, 0)
	}
	for _, f := range append(append([]string{}, (*wire.ViolationFiles)...), (*wire.ErrorFiles)...) {
		if err := validateSafeRelPath(f); err != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_invalid_path", 0, 0)
		}
	}
	expectedRC := map[string]int{"PASS": 0, "VIOLATION": 1, "ERROR": 2}
	wantRC, okStatus := expectedRC[*wire.Status]
	if !okStatus || res.ExitCode != wantRC {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_mismatch", 0, 0)
	}

	switch *wire.Status {
	case "PASS":
		if len(*wire.ViolationFiles) != 0 || len(*wire.ErrorFiles) != 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_mismatch", 0, 0)
		}
		reason := sanitizeReportReason(*wire.Reason, "spotless_passed")
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusPass, reason, *wire.ExecutedCount, 0)
	case "VIOLATION":
		if len(*wire.ViolationFiles) == 0 || len(*wire.ErrorFiles) != 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_report_mismatch", 0, 0)
		}
		findings := make([]Finding, 0, len(*wire.ViolationFiles))
		for _, f := range *wire.ViolationFiles {
			findings = append(findings, Finding{RuleID: "spotless_format", File: f})
		}
		reason := sanitizeReportReason(*wire.Reason, "spotless_formatting_violations")
		r := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusViolation, reason, *wire.ExecutedCount, 0)
		r.Findings = findings
		return r
	default: // ERROR
		if len(*wire.ErrorFiles) == 0 && hasNonACPPath(javaPaths...) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, safeio.ReasonJavaNonASCIIPathUnsupported, 0, 0)
		}
		findings := make([]Finding, 0, len(*wire.ErrorFiles))
		for _, f := range *wire.ErrorFiles {
			findings = append(findings, Finding{RuleID: "spotless_error_file", File: f})
		}
		code := sanitizeReportReason(*wire.Reason, "internal_error")
		r := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "spotless_error_"+code, *wire.ExecutedCount, 0)
		r.Findings = findings
		return r
	}
}
