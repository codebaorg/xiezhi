//go:build unix

package executil

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync/atomic"
	"syscall"
	"time"
)

func runOS(runCtx context.Context, spec Spec) (Result, error) {
	cmd := exec.CommandContext(runCtx, spec.Path, spec.Args...)
	cmd.Dir = spec.Dir
	if spec.Env != nil {
		cmd.Env = spec.Env
	} else {
		cmd.Env = []string{}
	}
	cmd.Stdin = spec.Stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = spec.WaitDelay

	stdoutBuf := &limitedBuffer{limit: spec.MaxStdoutBytes}
	stderrBuf := &limitedBuffer{limit: spec.MaxStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	var cancelInvoked atomic.Bool
	grace := spec.GracePeriod
	cmd.Cancel = func() error {
		cancelInvoked.Store(true)
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		pgid := cmd.Process.Pid
		// Terminate the owned process group only (never pgid <= 0).
		if err := syscall.Kill(-pgid, syscall.SIGTERM); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		deadline := time.Now().Add(grace)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(-pgid, 0); errors.Is(err, syscall.ESRCH) {
				return nil
			}
			time.Sleep(15 * time.Millisecond)
		}
		err := syscall.Kill(-pgid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		res := Result{
			ExitCode: -1,
			Duration: time.Since(start),
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
		} else if errors.Is(runCtx.Err(), context.Canceled) {
			res.Canceled = true
		}
		return res, fmt.Errorf("executil start: %w", err)
	}
	waitErr := cmd.Wait()
	dur := time.Since(start)

	res := Result{
		Stdout:          stdoutBuf.Bytes(),
		Stderr:          stderrBuf.Bytes(),
		StdoutTruncated: stdoutBuf.Truncated(),
		StderrTruncated: stderrBuf.Truncated(),
		Duration:        dur,
	}

	// Only attribute timeout/cancel if Cancel actually intervened (prevents post-completion race).
	if cancelInvoked.Load() {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			res.ExitCode = -1
			return res, runCtx.Err()
		}
		if errors.Is(runCtx.Err(), context.Canceled) {
			res.Canceled = true
			res.ExitCode = -1
			return res, runCtx.Err()
		}
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		if errors.Is(waitErr, exec.ErrWaitDelay) {
			if cmd.ProcessState != nil {
				res.ExitCode = cmd.ProcessState.ExitCode()
			} else {
				res.ExitCode = -1
			}
			return res, waitErr
		}
		res.ExitCode = -1
		return res, waitErr
	}
	res.ExitCode = 0
	return res, nil
}
