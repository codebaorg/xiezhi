//go:build unix

package executil

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestSystemRunnerOutputTruncationAndDrain(t *testing.T) {
	r := SystemRunner{}
	res, err := r.Run(context.Background(), Spec{
		Path:           "/bin/sh",
		Args:           []string{"-c", "i=0; while [ $i -lt 500 ]; do echo 0123456789abcdef; i=$((i+1)); done"},
		Env:            []string{"PATH=/bin:/usr/bin"},
		Timeout:        5 * time.Second,
		MaxStdoutBytes: 256,
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !res.StdoutTruncated {
		t.Fatal("expected StdoutTruncated=true")
	}
	if len(res.Stdout) != 256 {
		t.Fatalf("got stdout len %d want 256", len(res.Stdout))
	}
	if res.ExitCode != 0 {
		t.Fatalf("got exit code %d want 0", res.ExitCode)
	}
}

func TestSystemRunnerKillsGroupIgnoringTerm(t *testing.T) {
	r := SystemRunner{}
	start := time.Now()
	res, err := r.Run(context.Background(), Spec{
		Path:        "/bin/sh",
		Args:        []string{"-c", "trap '' TERM; sleep 10"},
		Env:         []string{"PATH=/bin:/usr/bin"},
		Timeout:     250 * time.Millisecond,
		GracePeriod: 150 * time.Millisecond,
		WaitDelay:   200 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err == nil || !res.TimedOut {
		t.Fatalf("expected timeout, got err=%v timedOut=%v", err, res.TimedOut)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("process group kill took too long: %v", elapsed)
	}
}

func TestSystemRunnerGrandchildHoldingPipe(t *testing.T) {
	r := SystemRunner{}
	start := time.Now()
	_, _ = r.Run(context.Background(), Spec{
		Path:      "/bin/sh",
		Args:      []string{"-c", "(sleep 5) & echo done"},
		Env:       []string{"PATH=/bin:/usr/bin"},
		Timeout:   2 * time.Second,
		WaitDelay: 250 * time.Millisecond,
	})
	if time.Since(start) > 2*time.Second {
		t.Fatalf("expected WaitDelay to bound return time, took %v", time.Since(start))
	}
}

func TestSystemRunnerStdinAndExitCode(t *testing.T) {
	r := SystemRunner{}
	res, err := r.Run(context.Background(), Spec{
		Path:  "/bin/sh",
		Args:  []string{"-c", "cat; exit 42"},
		Env:   []string{"PATH=/bin:/usr/bin"},
		Stdin: strings.NewReader("hello"),
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if res.ExitCode != 42 || string(res.Stdout) != "hello" {
		t.Fatalf("got code=%d stdout=%q", res.ExitCode, res.Stdout)
	}
}
