package javacheck

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"xiezhi/internal/executil"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

// PMDOptions configures the official PMD 7.7.0 standalone CLI adapter.
type PMDOptions struct {
	Common
	RepoRoot      string
	Module        string
	CheckID       string
	PMDBin        string
	RulesetPath   string
	SourcePaths   []string // source directories relative to RepoRoot (or absolute inside RepoRoot); default RepoRoot
	AuxClasspath  []string // compiled classes directories and/or dependency jars
	CompileStatus CompileStatus
	Timeout       time.Duration
}

type pmdViolation struct {
	rule string
	file string
	line int
}

type pmdParsedReport struct {
	violations       []pmdViolation
	processingErrors int
	configErrors     int
}

const (
	maxPMDXMLTokens = 200000
	maxPMDXMLDepth  = 64
)

// RunPMD executes `pmd check --no-progress -d <src> -R <ruleset> --aux-classpath
// <classes/deps> -f xml -r <report>.xml` on the private JRE 21 and maps the
// report strictly to the four-state verdict.
func RunPMD(ctx context.Context, opts PMDOptions) Result {
	const defaultID = "pmd"
	if opts.CompileStatus == CompileFailed {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonUpstreamCompileFailed, 0, 0)
	}
	jre, failure := ResolveRunnerJava(opts.JRE21Home)
	if failure != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, failure.Status, failure.Reason, 0, 0)
	}
	if opts.PMDBin == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDBinMissing, 0, 0)
	}
	if err := VerifyFile(opts.PMDBin, true); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDBinMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_tool_"+pathReason(err), 0, 0)
	}
	if opts.RulesetPath == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDRulesetMissing, 0, 0)
	}
	if err := VerifyFile(opts.RulesetPath, false); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDRulesetMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_ruleset_"+pathReason(err), 0, 0)
	}
	root, err := resolveRepoRoot(opts.RepoRoot)
	if err != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_repo_"+pathReason(err), 0, 0)
	}

	rawSources := opts.SourcePaths
	if len(rawSources) == 0 {
		rawSources = []string{root}
	}
	sourceAbs := make([]string, 0, len(rawSources))
	for _, s := range rawSources {
		if s == root || s == "." {
			sourceAbs = append(sourceAbs, root)
			continue
		}
		abs, _, rErr := resolveWithinRepo(root, s, true)
		if rErr != nil {
			if errors.Is(rErr, ErrFileMissing) {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDSourceMissing, 0, 0)
			}
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_source_"+pathReason(rErr), 0, 0)
		}
		sourceAbs = append(sourceAbs, abs)
	}
	fileCount, cErr := countJavaFiles(sourceAbs, 100000)
	if cErr != nil {
		if errors.Is(cErr, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDSourceMissing, 0, 0)
		}
		if errors.Is(cErr, ErrSymlink) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_source_symlink_forbidden", 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_source_scan_failed", 0, 0)
	}
	if fileCount == 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDNoJavaFiles, 0, 0)
	}

	if len(opts.AuxClasspath) == 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDAuxClasspathMissing, 0, 0)
	}
	auxEntries := make([]string, 0, len(opts.AuxClasspath))
	for _, raw := range opts.AuxClasspath {
		if raw == "" {
			continue
		}
		if strings.ContainsRune(raw, os.PathListSeparator) || strings.ContainsAny(raw, "\r\n\x00") || !utf8.ValidString(raw) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_aux_classpath_invalid", 0, 0)
		}
		if !filepath.IsAbs(raw) {
			if err := validateRelativeSegmentPath(raw); err != nil {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_aux_classpath_"+pathReason(err), 0, 0)
			}
			raw = filepath.Join(root, filepath.FromSlash(strings.ReplaceAll(raw, "\\", "/")))
		}
		// Do not Clean absolute inputs before validation: raw `..`/`.` segments must be rejected.
		if dirErr := VerifyDir(raw); dirErr == nil {
			auxEntries = append(auxEntries, raw)
			continue
		}
		if fileErr := VerifyFile(raw, false); fileErr == nil {
			auxEntries = append(auxEntries, raw)
			continue
		}
		// Report the most specific error: missing -> UNCOVERED, unsafe -> ERROR.
		dirErr := VerifyDir(raw)
		if errors.Is(dirErr, ErrSymlink) || errors.Is(dirErr, ErrPathInvalid) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_aux_classpath_"+pathReason(dirErr), 0, 0)
		}
		fileErr := VerifyFile(raw, false)
		if errors.Is(fileErr, ErrSymlink) || errors.Is(fileErr, ErrPathInvalid) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_aux_classpath_"+pathReason(fileErr), 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDAuxClasspathMissing, 0, 0)
	}
	if len(auxEntries) == 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDAuxClasspathMissing, 0, 0)
	}

	tempDir, tErr := newPrivateTempDir("xzhi-pmd-", root)
	if tErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_temp_dir_failed", 0, 0)
	}
	defer os.RemoveAll(tempDir)
	reportPath := filepath.Join(tempDir, "pmd-report.xml")

	javaPaths := make([]string, 0, 5+len(sourceAbs)+len(auxEntries))
	javaPaths = append(javaPaths, jre.JavaBin, opts.PMDBin, opts.RulesetPath, tempDir, reportPath)
	javaPaths = append(javaPaths, sourceAbs...)
	javaPaths = append(javaPaths, auxEntries...)

	args := []string{
		"check",
		"--no-progress",
		"-d", strings.Join(sourceAbs, ","),
		"-R", opts.RulesetPath,
		"--aux-classpath", strings.Join(auxEntries, string(os.PathListSeparator)),
		"-f", "xml",
		"-r", reportPath,
	}
	execPath := opts.PMDBin
	if runtime.GOOS == "windows" && safeio.IsBatchScript(opts.PMDBin) {
		classpath, err := pmdWindowsClasspath(opts.PMDBin)
		if err != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_distribution_"+pathReason(err), 0, 0)
		}
		execPath = jre.JavaBin
		args = append([]string{"-classpath", classpath, "net.sourceforge.pmd.cli.PmdCli"}, args...)
	} else if safeio.IsBatchScript(opts.PMDBin) {
		if err := safeio.ValidateBatchArgs(append([]string{opts.PMDBin, tempDir}, args...)); err != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_batch_arg_injection_rejected", 0, 0)
		}
	}
	res, runErr := opts.runner().Run(ctx, executil.Spec{
		Path:           execPath,
		Args:           args,
		Dir:            tempDir,
		Env:            runnerEnv(jre.Home, tempDir),
		Timeout:        defaultTimeout(opts.Timeout, DefaultToolTimeout),
		MaxStdoutBytes: 1 << 20,
		MaxStderrBytes: 256 << 10,
	})
	if runErr != nil || res.TimedOut || res.Canceled {
		reason := "pmd_exec_failed"
		switch {
		case res.TimedOut || errors.Is(runErr, context.DeadlineExceeded):
			reason = "pmd_timeout"
		case res.Canceled || errors.Is(runErr, context.Canceled):
			reason = "pmd_canceled"
		case errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist):
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonPMDBinMissing, 0, 0)
		case hasNonACPPath(javaPaths...):
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}

	reportBytes, rErr := readFileBounded(reportPath, MaxReportBytes)
	if rErr != nil {
		reason := "pmd_report_missing"
		if errors.Is(rErr, ErrFileTooLarge) {
			reason = "pmd_report_too_large"
		} else if hasNonACPPath(javaPaths...) {
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		} else if !errors.Is(rErr, ErrFileMissing) {
			reason = "pmd_report_unreadable"
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}
	parsed, pErr := parsePMDXML(reportBytes)
	if pErr != nil {
		if errors.Is(pErr, ErrFileTooLarge) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_too_large", 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_invalid", 0, 0)
	}
	if parsed.processingErrors > 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_processing_error", 0, 0)
	}
	if parsed.configErrors > 0 {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_config_error", 0, 0)
	}

	switch res.ExitCode {
	case 0:
		if len(parsed.violations) > 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_mismatch", 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusPass, "pmd_passed", fileCount, 0)
	case 4:
		if len(parsed.violations) == 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_mismatch", 0, 0)
		}
		findings := make([]Finding, 0, len(parsed.violations))
		for _, v := range parsed.violations {
			rule, rErr := sanitizeRuleID(v.rule)
			if rErr != nil {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_invalid_rule", 0, 0)
			}
			rel, relErr := sanitizePMDFile(root, v.file)
			if relErr != nil {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_invalid_path", 0, 0)
			}
			if v.line < 1 {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_report_invalid_line", 0, 0)
			}
			findings = append(findings, Finding{RuleID: rule, File: rel, Line: v.line})
		}
		res := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusViolation, "pmd_violations_found", fileCount, 0)
		res.Findings = findings
		return res
	default:
		if hasNonACPPath(javaPaths...) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, safeio.ReasonJavaNonASCIIPathUnsupported, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "pmd_unexpected_exit_code", 0, 0)
	}
}

// Use the standalone PMD distribution's classpath without running a batch script.
func pmdWindowsClasspath(launcher string) (string, error) {
	bin := filepath.Dir(launcher)
	if !strings.EqualFold(filepath.Base(launcher), "pmd.bat") || !strings.EqualFold(filepath.Base(bin), "bin") ||
		strings.ContainsAny(launcher, string(os.PathListSeparator)+"*") {
		return "", ErrPathInvalid
	}
	conf, lib := filepath.Join(bin, "..", "conf"), filepath.Join(bin, "..", "lib")
	for _, dir := range []string{conf, lib} {
		if err := VerifyDir(dir); err != nil {
			return "", err
		}
		if err := safeio.ValidateNoSymlinkChain(dir, false); err != nil {
			return "", ErrPathInvalid
		}
	}
	entries, err := os.ReadDir(lib)
	if err != nil {
		return "", ErrFileUnreadable
	}
	for _, entry := range entries {
		if strings.EqualFold(filepath.Ext(entry.Name()), ".jar") {
			if err := VerifyFile(filepath.Join(lib, entry.Name()), false); err != nil {
				return "", err
			}
		}
	}
	return conf + string(os.PathListSeparator) + filepath.Join(lib, "*"), nil
}

func sanitizeRuleID(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 || !utf8.ValidString(s) {
		return "", ErrPathInvalid
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '_' || r == '-' || r == '.'
		if !ok {
			return "", ErrPathInvalid
		}
	}
	return s, nil
}

func validateRelativeSegmentPath(raw string) error {
	if raw == "" || len(raw) > maxPathBytes || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return ErrPathInvalid
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return ErrPathInvalid
		}
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	if normalized == "" || strings.HasPrefix(normalized, "/") {
		return ErrPathInvalid
	}
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return ErrPathInvalid
		}
	}
	return nil
}

func sanitizePMDFile(repoRoot, raw string) (string, error) {
	if raw == "" || len(raw) > maxPathBytes || !utf8.ValidString(raw) || strings.ContainsRune(raw, 0) {
		return "", ErrPathInvalid
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", ErrPathInvalid
		}
	}
	if filepath.IsAbs(raw) {
		for _, seg := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
			if seg == "." || seg == ".." {
				return "", ErrPathInvalid
			}
		}
		clean := filepath.Clean(raw)
		roots := []string{repoRoot}
		if realRoot, err := filepath.EvalSymlinks(repoRoot); err == nil && realRoot != repoRoot {
			roots = append(roots, realRoot)
		}
		for _, root := range roots {
			if !isWithinRoot(root, clean) {
				continue
			}
			rel, err := filepath.Rel(root, clean)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
				continue
			}
			rel = filepath.ToSlash(rel)
			if err := validateSafeRelPath(rel); err != nil {
				return "", err
			}
			return rel, nil
		}
		return "", ErrPathInvalid
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	if err := validateSafeRelPath(normalized); err != nil {
		return "", err
	}
	return normalized, nil
}

type xmlTokenBudget struct {
	tokens    int
	maxTokens int
	maxDepth  int
}

func newXMLTokenBudget(maxTokens, maxDepth int) *xmlTokenBudget {
	return &xmlTokenBudget{maxTokens: maxTokens, maxDepth: maxDepth}
}

func (b *xmlTokenBudget) next(dec *xml.Decoder) (xml.Token, error) {
	if b.tokens >= b.maxTokens {
		return nil, ErrFileTooLarge
	}
	b.tokens++
	tok, err := dec.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, ErrFileUnreadable
	}
	return tok, nil
}

// skipXMLSubtree consumes the remaining tokens of an already-opened element
// with strict token-count and nesting-depth bounds. currentDepth includes the
// element whose StartElement was just consumed.
func skipXMLSubtree(dec *xml.Decoder, budget *xmlTokenBudget, currentDepth int) error {
	if currentDepth > budget.maxDepth {
		return ErrFileTooLarge
	}
	depth := currentDepth
	for {
		tok, err := budget.next(dec)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return ErrFileUnreadable
			}
			return err
		}
		switch tok.(type) {
		case xml.StartElement:
			depth++
			if depth > budget.maxDepth {
				return ErrFileTooLarge
			}
		case xml.EndElement:
			depth--
			if depth == currentDepth-1 {
				return nil
			}
		case xml.Directive:
			return ErrPathInvalid
		}
	}
}

// parsePMDXML performs a bounded token-level parse of the PMD XML report.
// It discards violation text (which may quote source code) and error payloads
// (which include stack traces and source excerpts), and records any
// processingErrors/configErrors so they can never be swallowed as a green PASS.
// Total tokens and nesting depth are strictly bounded, including skipped subtrees.
func parsePMDXML(data []byte) (pmdParsedReport, error) {
	var out pmdParsedReport
	if len(data) == 0 || int64(len(data)) > MaxReportBytes {
		return out, ErrFileTooLarge
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	budget := newXMLTokenBudget(maxPMDXMLTokens, maxPMDXMLDepth)

	type frame struct {
		name string
	}
	var stack []frame
	rootSeen := false
	rootClosed := false
	depth := 0
	curFile := ""

	for {
		tok, err := budget.next(dec)
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.Directive:
			// Reject DOCTYPE/entity directives in reports.
			return out, ErrPathInvalid
		case xml.ProcInst, xml.Comment:
			continue
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				continue
			}
			// Non-whitespace text outside a violation element is invalid.
			return out, ErrPathInvalid
		case xml.StartElement:
			if rootClosed {
				return out, ErrPathInvalid
			}
			if depth == 0 {
				if rootSeen || t.Name.Local != "pmd" {
					return out, ErrPathInvalid
				}
				rootSeen = true
				stack = append(stack, frame{name: "pmd"})
				depth = 1
				continue
			}
			parent := stack[len(stack)-1].name
			switch {
			case parent == "pmd":
				switch t.Name.Local {
				case "file":
					name, ok := attrValue(t.Attr, "name")
					if !ok || name == "" || len(name) > maxPathBytes {
						return out, ErrPathInvalid
					}
					if depth+1 > budget.maxDepth {
						return out, ErrFileTooLarge
					}
					curFile = name
					stack = append(stack, frame{name: "file"})
					depth++
				case "violation":
					// Not valid outside <file>.
					return out, ErrPathInvalid
				case "error":
					out.processingErrors++
					if err := skipXMLSubtree(dec, budget, depth+1); err != nil {
						return out, err
					}
				case "configerror":
					out.configErrors++
					if err := skipXMLSubtree(dec, budget, depth+1); err != nil {
						return out, err
					}
				case "processingErrors":
					nonEmpty, sErr := parseErrorContainer(dec, budget, depth+1)
					if sErr != nil {
						return out, sErr
					}
					if nonEmpty {
						out.processingErrors++
					}
				case "configErrors":
					nonEmpty, sErr := parseErrorContainer(dec, budget, depth+1)
					if sErr != nil {
						return out, sErr
					}
					if nonEmpty {
						out.configErrors++
					}
				case "suppressedviolation":
					if err := skipXMLSubtree(dec, budget, depth+1); err != nil {
						return out, err
					}
				default:
					return out, ErrPathInvalid
				}
			case parent == "file":
				if t.Name.Local != "violation" {
					return out, ErrPathInvalid
				}
				rule, _ := attrValue(t.Attr, "rule")
				lineStr, okLine := attrValue(t.Attr, "beginline")
				line := 0
				if okLine {
					n, pErr := strconv.Atoi(strings.TrimSpace(lineStr))
					if pErr == nil && n >= 0 {
						line = n
					}
				}
				if len(out.violations) >= MaxFindings {
					return out, ErrFileTooLarge
				}
				out.violations = append(out.violations, pmdViolation{rule: rule, file: curFile, line: line})
				// Discard the violation message text to avoid retaining source snippets.
				if err := skipXMLSubtree(dec, budget, depth+1); err != nil {
					return out, err
				}
			default:
				return out, ErrPathInvalid
			}
		case xml.EndElement:
			if depth == 0 || len(stack) == 0 {
				return out, ErrPathInvalid
			}
			if stack[len(stack)-1].name != t.Name.Local {
				return out, ErrPathInvalid
			}
			if stack[len(stack)-1].name == "file" {
				curFile = ""
			}
			stack = stack[:len(stack)-1]
			depth--
			if depth == 0 {
				rootClosed = true
			}
		}
	}
	if !rootSeen || !rootClosed || depth != 0 {
		return out, ErrPathInvalid
	}
	return out, nil
}

func attrValue(attrs []xml.Attr, local string) (string, bool) {
	for _, a := range attrs {
		if a.Name.Local == local && (a.Name.Space == "" || a.Name.Space == "http://pmd.sourceforge.net/report/2.0.0") {
			return a.Value, true
		}
	}
	return "", false
}

func parseErrorContainer(dec *xml.Decoder, budget *xmlTokenBudget, currentDepth int) (bool, error) {
	if currentDepth > budget.maxDepth {
		return false, ErrFileTooLarge
	}
	nonEmpty := false
	for {
		tok, err := budget.next(dec)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return false, ErrFileUnreadable
			}
			return false, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			nonEmpty = true
			if err := skipXMLSubtree(dec, budget, currentDepth+1); err != nil {
				return false, err
			}
		case xml.EndElement:
			return nonEmpty, nil
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				nonEmpty = true
			}
		case xml.Directive:
			return false, ErrPathInvalid
		}
	}
}
