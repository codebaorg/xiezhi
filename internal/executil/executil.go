package executil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	DefaultMaxStdoutBytes = 2 << 20   // 2 MiB
	DefaultMaxStderrBytes = 256 << 10 // 256 KiB
	DefaultWaitDelay      = 500 * time.Millisecond
	DefaultGracePeriod    = 300 * time.Millisecond
)

// Spec defines a controlled subprocess invocation.
type Spec struct {
	Path           string
	Args           []string
	Dir            string
	Env            []string // Explicit whitelist env; if nil, an empty env slice is passed.
	Stdin          io.Reader
	Timeout        time.Duration
	WaitDelay      time.Duration
	GracePeriod    time.Duration
	MaxStdoutBytes int
	MaxStderrBytes int
}

// Result captures the bounded output and exit status of a finished command.
type Result struct {
	Stdout          []byte
	Stderr          []byte
	StdoutTruncated bool
	StderrTruncated bool
	ExitCode        int
	TimedOut        bool
	Canceled        bool
	Duration        time.Duration
}

// Runner executes controlled subprocesses.
type Runner interface {
	Run(ctx context.Context, spec Spec) (Result, error)
}

// SystemRunner executes real OS subprocesses with process-group isolation and cleanup.
type SystemRunner struct{}

func (SystemRunner) Run(ctx context.Context, spec Spec) (Result, error) {
	if spec.Path == "" {
		return Result{ExitCode: -1}, errors.New("executil: empty executable path")
	}
	if spec.MaxStdoutBytes <= 0 {
		spec.MaxStdoutBytes = DefaultMaxStdoutBytes
	}
	if spec.MaxStderrBytes <= 0 {
		spec.MaxStderrBytes = DefaultMaxStderrBytes
	}
	if spec.WaitDelay <= 0 {
		spec.WaitDelay = DefaultWaitDelay
	}
	if spec.GracePeriod <= 0 {
		spec.GracePeriod = DefaultGracePeriod
	}

	// Handle already-canceled / already-expired caller context before starting subprocess.
	if err := ctx.Err(); err != nil {
		return Result{
			ExitCode: -1,
			TimedOut: errors.Is(err, context.DeadlineExceeded),
			Canceled: errors.Is(err, context.Canceled),
		}, err
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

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

// limitedBuffer stores up to limit bytes and keeps draining subsequent writes so children never block.
type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]byte, b.buf.Len())
	copy(cp, b.buf.Bytes())
	return cp
}

func (b *limitedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
