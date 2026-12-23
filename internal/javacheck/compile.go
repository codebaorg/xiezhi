package javacheck

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"time"

	"xiezhi/internal/executil"
	"xiezhi/internal/safeio"
)

// CompileOptions configures the optional upstream compile step used by the CI
// orchestrator when bytecode-dependent checks are expected.
type CompileOptions struct {
	Runner         executil.Runner
	RepoRoot       string
	BuildBin       string
	BuildJDKHome   string
	MavenRepoLocal string
	Offline        bool
	Timeout        time.Duration
}

// CompileResult is a bounded compile outcome containing no build log text.
type CompileResult struct {
	Status CompileStatus
	Reason string
}

func (o CompileOptions) runner() executil.Runner {
	if o.Runner != nil {
		return o.Runner
	}
	return executil.SystemRunner{}
}

// RunCompile runs the upstream Maven compile in the real aggregator root with
// the business build JDK, isolated from the private rule-runner JRE.
func RunCompile(ctx context.Context, opts CompileOptions) CompileResult {
	if opts.BuildBin == "" || opts.BuildJDKHome == "" {
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileToolMissing}
	}
	root, err := resolveRepoRoot(opts.RepoRoot)
	if err != nil {
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
	}
	if runtime.GOOS == "windows" && isMvndBinary(opts.BuildBin) {
		return CompileResult{Status: CompileFailed, Reason: "mvnd_windows_unsupported"}
	}
	if err := VerifyFile(opts.BuildBin, true); err != nil {
		if errors.Is(err, ErrFileMissing) || errors.Is(err, ErrNotExecutable) {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileToolMissing}
		}
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
	}
	// Validate raw paths without pre-validation Clean so `..` traversal is rejected.
	buildJDK := opts.BuildJDKHome
	if err := VerifyDir(buildJDK); err != nil {
		if errors.Is(err, ErrFileMissing) {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileToolMissing}
		}
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
	}
	if err := VerifyFile(safeio.JavaBinPath(buildJDK), true); err != nil {
		if errors.Is(err, ErrFileMissing) || errors.Is(err, ErrNotExecutable) {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileToolMissing}
		}
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
	}
	repoLocal := ""
	if opts.MavenRepoLocal != "" {
		repoLocal = opts.MavenRepoLocal
		if err := validateAbsCleanPath(repoLocal); err != nil {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
		}
	}
	tempDir, tErr := newPrivateTempDir("xzhi-compile-", root)
	if tErr != nil {
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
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
	args = append(args, "-DskipTests", "compile")
	if safeio.IsBatchScript(opts.BuildBin) {
		if err := safeio.ValidateBatchArgs(append([]string{opts.BuildBin, root, tempDir}, args...)); err != nil {
			return CompileResult{Status: CompileFailed, Reason: "batch_arg_injection_rejected"}
		}
	}
	env := buildToolEnv(buildJDK, tempDir)
	if isMvndBinary(opts.BuildBin) {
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
		Timeout:        defaultTimeout(opts.Timeout, DefaultCompileTimeout),
		MaxStdoutBytes: 4 << 20,
		MaxStderrBytes: 1 << 20,
	})
	stopMvndIfNeeded(opts.runner(), opts.BuildBin, root, tempDir, env)
	if runErr != nil || res.TimedOut || res.Canceled {
		if res.TimedOut || errors.Is(runErr, context.DeadlineExceeded) {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileTimeout}
		}
		if res.Canceled || errors.Is(runErr, context.Canceled) {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
		}
		if errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist) {
			return CompileResult{Status: CompileFailed, Reason: ReasonCompileToolMissing}
		}
		if hasNonACPPath(javaPaths...) {
			return CompileResult{Status: CompileFailed, Reason: safeio.ReasonJavaNonASCIIPathUnsupported}
		}
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
	}
	if res.ExitCode != 0 {
		if hasNonACPPath(javaPaths...) {
			return CompileResult{Status: CompileFailed, Reason: safeio.ReasonJavaNonASCIIPathUnsupported}
		}
		return CompileResult{Status: CompileFailed, Reason: ReasonCompileFailed}
	}
	return CompileResult{Status: CompilePassed, Reason: "compile_passed"}
}
