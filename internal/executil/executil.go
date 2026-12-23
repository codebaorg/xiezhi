package executil

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	DefaultMaxStdoutBytes = 2 << 20   // 2 MiB
	DefaultMaxStderrBytes = 256 << 10 // 256 KiB
	DefaultWaitDelay      = 500 * time.Millisecond
	DefaultGracePeriod    = 300 * time.Millisecond
)

// ErrJobAttachFailed is returned on Windows when a subprocess cannot be
// bound to a kill-on-close Job Object before executing user code.
var ErrJobAttachFailed = errors.New("job_object_attach_failed")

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

// SystemRunner executes real OS subprocesses with process-group/job isolation and cleanup.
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

	return runOS(runCtx, spec)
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
