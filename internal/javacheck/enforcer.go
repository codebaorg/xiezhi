package javacheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"

	"xiezhi/internal/executil"
	"xiezhi/internal/safeio"
	"xiezhi/internal/verdict"
)

// EnforcerOptions configures direct invocation of the locked Maven Enforcer
// plugin (org.apache.maven.plugins:maven-enforcer-plugin:3.5.0:enforce) at the
// real business aggregator root. It deliberately uses a separate build JDK and
// never touches the private rule-runner JRE 21.
type EnforcerOptions struct {
	Runner         executil.Runner
	RepoRoot       string
	Module         string
	CheckID        string
	BuildBin       string // absolute path to locked mvn/mvnd executable
	BuildJDKHome   string // absolute path to the business build JDK
	MavenRepoLocal string // optional absolute local maven repository path
	Rules          string // default dependencyConvergence
	Offline        bool
	Timeout        time.Duration
}

func (o EnforcerOptions) runner() executil.Runner {
	if o.Runner != nil {
		return o.Runner
	}
	return executil.SystemRunner{}
}

var (
	enforcerRuleLine = regexp.MustCompile(`(?i)\bRule\s+\d+:\s+([A-Za-z0-9_.$]+)\s+(passed|failed)\b`)
	enforcerTreeLine = regexp.MustCompile(`(?i)^\s*\[(?:ERROR|INFO)\]\s*(?:[+\\|]-)+\s*([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.:@+-]+)\s*$`)
)

// RunEnforcer executes the locked Enforcer goal in the real aggregator root and
// maps its exit code and structured markers to PASS/VIOLATION/UNCOVERED/ERROR.
func RunEnforcer(ctx context.Context, opts EnforcerOptions) Result {
	const defaultID = "enforcer"
	root, err := resolveRepoRoot(opts.RepoRoot)
	if err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "enforcer_repo_missing", 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_repo_"+pathReason(err), 0, 0)
	}
	pomPath, _, pErr := resolveWithinRepo(root, "pom.xml", false)
	if pErr != nil {
		if errors.Is(pErr, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerPomMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_aggregator_"+pathReason(pErr), 0, 0)
	}
	if err := VerifyFile(pomPath, false); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerPomMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_aggregator_"+pathReason(err), 0, 0)
	}
	if opts.BuildBin == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerToolMissing, 0, 0)
	}
	if runtime.GOOS == "windows" && isMvndBinary(opts.BuildBin) {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "mvnd_windows_unsupported", 0, 0)
	}
	if err := VerifyFile(opts.BuildBin, true); err != nil {
		if errors.Is(err, ErrFileMissing) || errors.Is(err, ErrNotExecutable) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerToolMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_build_tool_"+pathReason(err), 0, 0)
	}
	if opts.BuildJDKHome == "" {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerJDKMissing, 0, 0)
	}
	// Validate raw paths without pre-validation Clean so `..` traversal is rejected.
	buildJDK := opts.BuildJDKHome
	if err := VerifyDir(buildJDK); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerJDKMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_build_jdk_"+pathReason(err), 0, 0)
	}
	if err := VerifyFile(safeio.JavaBinPath(buildJDK), true); err != nil {
		if errors.Is(err, ErrFileMissing) || errors.Is(err, ErrNotExecutable) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerJDKMissing, 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_build_jdk_"+pathReason(err), 0, 0)
	}
	rules := strings.TrimSpace(opts.Rules)
	if rules == "" {
		rules = "dependencyConvergence"
	}
	if _, rErr := sanitizeRuleID(rules); rErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_invalid_rules", 0, 0)
	}
	repoLocal := ""
	if opts.MavenRepoLocal != "" {
		repoLocal = opts.MavenRepoLocal
		if err := validateAbsCleanPath(repoLocal); err != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_maven_repo_invalid", 0, 0)
		}
		if _, lErr := os.Lstat(repoLocal); lErr == nil {
			if vErr := VerifyDir(repoLocal); vErr != nil {
				return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_maven_repo_"+pathReason(vErr), 0, 0)
			}
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_maven_repo_unreadable", 0, 0)
		}
	}

	tempDir, tErr := newPrivateTempDir("xzhi-enforcer-", root)
	if tErr != nil {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_temp_dir_failed", 0, 0)
	}
	defer os.RemoveAll(tempDir)

	args := make([]string, 0, 12)
	if opts.Offline {
		args = append(args, "-o")
	}
	args = append(args, "-B", "-ntp", "-Dstyle.color=never")
	if isMvndBinary(opts.BuildBin) {
		args = append(args, "-Duser.home="+tempDir)
	}
	if repoLocal != "" {
		args = append(args, "-Dmaven.repo.local="+repoLocal)
	}
	args = append(args,
		"org.apache.maven.plugins:maven-enforcer-plugin:3.5.0:enforce",
		"-Drules="+rules,
	)
	if safeio.IsBatchScript(opts.BuildBin) {
		if err := safeio.ValidateBatchArgs(append([]string{opts.BuildBin, root, tempDir}, args...)); err != nil {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "batch_arg_injection_rejected", 0, 0)
		}
	}
	env := buildToolEnv(buildJDK, tempDir)
	if isMvndBinary(opts.BuildBin) {
		// Keep any mvnd daemon/registry state inside this run's private home so it
		// never shares mvn's cache/daemon state. Callers using mvnd must also pass
		// an mvnd-specific offline repository, never a cache warmed by mvn.
		env = append(env, "MVND_OPTS=-Duser.home="+tempDir)
	}
	javaPaths := []string{opts.BuildBin, safeio.JavaBinPath(buildJDK), root, tempDir}
	if repoLocal != "" {
		javaPaths = append(javaPaths, repoLocal)
	}
	res, runErr := opts.runner().Run(ctx, executil.Spec{
		Path:           opts.BuildBin,
		Args:           args,
		Dir:            root,
		Env:            env,
		Timeout:        defaultTimeout(opts.Timeout, DefaultEnforcerTO),
		MaxStdoutBytes: 4 << 20,
		MaxStderrBytes: 1 << 20,
	})
	stopMvndIfNeeded(opts.runner(), opts.BuildBin, root, tempDir, env)
	if runErr != nil || res.TimedOut || res.Canceled {
		reason := "enforcer_exec_failed"
		switch {
		case res.TimedOut || errors.Is(runErr, context.DeadlineExceeded):
			reason = "enforcer_timeout"
		case res.Canceled || errors.Is(runErr, context.Canceled):
			reason = "enforcer_canceled"
		case errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist):
			reason = ReasonEnforcerToolMissing
		case hasNonACPPath(javaPaths...):
			reason = safeio.ReasonJavaNonASCIIPathUnsupported
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, reason, 0, 0)
	}
	lines := combinedOutputLines(res.Stdout, res.Stderr)
	parsed := parseEnforcerOutput(lines)
	explicitViolation := parsed.ruleFailed > 0 || len(parsed.coordinates) > 0 || parsed.convergenceError
	if (res.StdoutTruncated || res.StderrTruncated) && !explicitViolation {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_output_truncated", 0, 0)
	}
	if parsed.skipped && !explicitViolation {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "enforcer_skipped", 0, 1)
	}
	if res.ExitCode == 0 {
		if explicitViolation {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_report_mismatch", 0, 0)
		}
		if parsed.goalBanners == 0 || parsed.ruleLines == 0 {
			return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_goal_not_confirmed", 0, 0)
		}
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusPass, "enforcer_passed", int64(parsed.ruleLines), 0)
	}

	// Non-zero exit: distinguish a real rule violation from tool/offline failures.
	if explicitViolation {
		ruleID := parsed.failedRuleID
		if ruleID == "" {
			ruleID = "DependencyConvergence"
		}
		findings := make([]Finding, 0, len(parsed.coordinates)+1)
		if len(parsed.coordinates) > 0 {
			for _, c := range parsed.coordinates {
				findings = append(findings, Finding{RuleID: ruleID, Message: c})
			}
		} else if parsed.ruleFailed > 0 {
			findings = append(findings, Finding{RuleID: ruleID, Message: "rule_failed"})
		} else {
			findings = append(findings, Finding{RuleID: ruleID, Message: "dependency_convergence_error"})
		}
		r := newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusViolation, "enforcer_violations_found", int64(parsed.ruleLines), 0)
		r.Findings = findings
		return r
	}
	if isOfflinePluginMissing(lines) {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, ReasonEnforcerPluginOffline, 0, 0)
	}
	if parsed.skipMentioned {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusUncovered, "enforcer_skipped", 0, 1)
	}
	if hasNonACPPath(javaPaths...) {
		return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, safeio.ReasonJavaNonASCIIPathUnsupported, 0, 0)
	}
	return newResult(opts.CheckID, opts.Module, defaultID, verdict.StatusError, "enforcer_build_failed", 0, 0)
}

type enforcerParsed struct {
	skipped          bool
	skipMentioned    bool
	goalBanners      int
	ruleLines        int
	ruleFailed       int
	failedRuleID     string
	convergenceError bool
	coordinates      []string
}

func combinedOutputLines(stdout, stderr []byte) []string {
	combined := stripANSI(string(stdout)) + "\n" + stripANSI(string(stderr))
	raw := strings.Split(combined, "\n")
	lines := make([]string, 0, len(raw))
	for _, line := range raw {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) {
				c := s[j]
				if (c >= '0' && c <= '9') || c == ';' || c == '?' {
					j++
					continue
				}
				break
			}
			if j < len(s) {
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseEnforcerOutput(lines []string) enforcerParsed {
	var out enforcerParsed
	seenCoord := make(map[string]struct{})
	inConvergence := false
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		lower := strings.ToLower(line)
		if strings.Contains(lower, "skipping rule enforcement") ||
			strings.Contains(lower, "enforcer.skip") ||
			(strings.Contains(lower, "skipping") && strings.Contains(lower, "enforcer")) {
			out.skipMentioned = true
			if strings.Contains(lower, "skipping") {
				out.skipped = true
			}
		}
		if strings.Contains(line, "enforcer:3.5.0:enforce") ||
			strings.Contains(line, "maven-enforcer-plugin:3.5.0:enforce") {
			if strings.Contains(line, "--- ") || strings.Contains(lower, "building") {
				out.goalBanners++
			}
		}
		if m := enforcerRuleLine.FindStringSubmatch(line); m != nil {
			out.ruleLines++
			state := strings.ToLower(m[2])
			ruleID := simpleRuleID(m[1])
			if state == "failed" {
				out.ruleFailed++
				if out.failedRuleID == "" {
					out.failedRuleID = ruleID
				}
			}
		}
		if strings.Contains(lower, "dependency convergence error for ") {
			out.convergenceError = true
			inConvergence = true
			rest := line
			if idx := strings.Index(strings.ToLower(rest), "dependency convergence error for "); idx >= 0 {
				rest = rest[idx+len("dependency convergence error for "):]
			}
			if cut := strings.Index(strings.ToLower(rest), " paths to dependency are"); cut >= 0 {
				rest = rest[:cut]
			}
			if coord := normalizeCoordinate(rest); coord != "" {
				if _, dup := seenCoord[coord]; !dup && len(out.coordinates) < 50 {
					seenCoord[coord] = struct{}{}
					out.coordinates = append(out.coordinates, coord)
				}
			}
			continue
		}
		if inConvergence {
			if strings.HasPrefix(lower, "[error] and") || strings.HasPrefix(lower, "and") {
				continue
			}
			if m := enforcerTreeLine.FindStringSubmatch(line); m != nil {
				if coord := normalizeCoordinate(m[1]); coord != "" {
					if _, dup := seenCoord[coord]; !dup && len(out.coordinates) < 50 {
						seenCoord[coord] = struct{}{}
						out.coordinates = append(out.coordinates, coord)
					}
				}
				continue
			}
			// Stop collecting once the convergence block ends.
			if strings.HasPrefix(lower, "[error] ->") || strings.HasPrefix(lower, "[error] to see") ||
				strings.HasPrefix(lower, "[info]") || strings.HasPrefix(lower, "[warning]") {
				inConvergence = false
			}
		}
	}
	if out.goalBanners == 0 {
		// Fallback: count a bare goal marker line if Maven output differs slightly.
		for _, rawLine := range lines {
			line := strings.TrimSpace(rawLine)
			if strings.HasPrefix(line, "[INFO] --- enforcer:3.5.0:enforce") {
				out.goalBanners++
			}
		}
	}
	return out
}

func simpleRuleID(full string) string {
	full = strings.TrimSpace(full)
	if idx := strings.LastIndex(full, "."); idx >= 0 && idx+1 < len(full) {
		full = full[idx+1:]
	}
	if id, err := sanitizeRuleID(full); err == nil {
		return id
	}
	return "enforcer_rule"
}

// normalizeCoordinate turns a Maven dependency node token such as
// "org.slf4j:slf4j-api:jar:1.7.36:compile" into "org.slf4j:slf4j-api:1.7.36".
func normalizeCoordinate(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimRight(raw, ":,;.")
	if raw == "" || len(raw) > 512 {
		return ""
	}
	parts := strings.Split(raw, ":")
	if len(parts) < 3 {
		return ""
	}
	var coord string
	if len(parts) >= 4 {
		coord = parts[0] + ":" + parts[1] + ":" + parts[3]
	} else {
		coord = parts[0] + ":" + parts[1] + ":" + parts[2]
	}
	for _, p := range strings.Split(coord, ":") {
		if p == "" || len(p) > 128 {
			return ""
		}
		for _, r := range p {
			ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
				r == '_' || r == '-' || r == '.'
			if !ok {
				return ""
			}
		}
	}
	return sanitizeMessage(coord, 200)
}

func isOfflinePluginMissing(lines []string) bool {
	joined := strings.ToLower(strings.Join(lines, "\n"))
	if !strings.Contains(joined, "maven-enforcer-plugin") {
		return false
	}
	for _, marker := range []string{
		"offline mode",
		"could not be resolved",
		"has not been downloaded",
		"not been downloaded from it before",
		"failure to find",
		"cannot access",
		"could not be found",
		"not available in the local repository",
		"plugin or one of its dependencies could not be resolved",
	} {
		if strings.Contains(joined, marker) {
			return true
		}
	}
	return false
}
