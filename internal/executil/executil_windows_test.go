//go:build windows && (amd64 || arm64)

package executil

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWindowsExecutilHelper(t *testing.T) {
	mode := os.Getenv("XZHI_EXECUTIL_HELPER")
	if mode == "" {
		return
	}
	switch mode {
	case "stdin_eof":
		data, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(3)
		}
		fmt.Print(string(data))
		os.Exit(0)
	case "spawn_grandchild":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(4)
		}
		cmd := exec.Command(exe, "-test.run=^TestWindowsExecutilHelper$")
		cmd.Env = []string{
			"XZHI_EXECUTIL_HELPER=hold_file",
			"XZHI_HOLD_FILE=" + os.Getenv("XZHI_HOLD_FILE"),
			"XZHI_READY_FILE=" + os.Getenv("XZHI_READY_FILE"),
		}
		if err := cmd.Start(); err != nil {
			os.Exit(5)
		}
		_ = cmd.Wait()
		os.Exit(0)
	case "hold_file":
		holdPath := os.Getenv("XZHI_HOLD_FILE")
		readyPath := os.Getenv("XZHI_READY_FILE")
		p, err := syscall.UTF16PtrFromString(holdPath)
		if err != nil {
			os.Exit(6)
		}
		// shareMode = 0 prevents deletion while the grandchild is alive.
		h, err := syscall.CreateFile(p, syscall.GENERIC_WRITE, 0, nil, syscall.CREATE_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			os.Exit(7)
		}
		defer syscall.CloseHandle(h)
		if err := os.WriteFile(readyPath, []byte("READY"), 0o600); err != nil {
			os.Exit(8)
		}
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func TestWindowsStdinEOFPropagates(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	want := "hello-windows-stdin-eof\nline2"
	res, err := SystemRunner{}.Run(context.Background(), Spec{
		Path:    exe,
		Args:    []string{"-test.run=^TestWindowsExecutilHelper$"},
		Env:     []string{"XZHI_EXECUTIL_HELPER=stdin_eof"},
		Stdin:   strings.NewReader(want),
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("stdin EOF run failed (possible pipe inheritance deadlock): %v res=%+v", err, res)
	}
	if res.ExitCode != 0 || string(res.Stdout) != want {
		t.Fatalf("unexpected result: exit=%d stdout=%q want=%q stderr=%q", res.ExitCode, string(res.Stdout), want, string(res.Stderr))
	}
}

func TestWindowsJobObjectKillsGrandchildOnCancel(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	holdPath := filepath.Join(dir, "held.lock")
	readyPath := filepath.Join(dir, "ready.txt")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct {
		res Result
		err error
	}, 1)
	go func() {
		r, e := SystemRunner{}.Run(ctx, Spec{
			Path: exe,
			Args: []string{"-test.run=^TestWindowsExecutilHelper$"},
			Env: []string{
				"XZHI_EXECUTIL_HELPER=spawn_grandchild",
				"XZHI_HOLD_FILE=" + holdPath,
				"XZHI_READY_FILE=" + readyPath,
			},
			Timeout:   15 * time.Second,
			WaitDelay: 2 * time.Second,
		})
		done <- struct {
			res Result
			err error
		}{r, e}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		if !time.Now().Before(deadline) {
			cancel()
			t.Fatal("grandchild did not reach READY state in time")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := os.Remove(holdPath); err == nil {
		cancel()
		t.Fatal("expected hold file to be locked while grandchild is alive")
	}

	cancel()
	got := <-done
	if !got.res.Canceled {
		t.Fatalf("expected Canceled=true, got res=%+v err=%v", got.res, got.err)
	}

	rmDeadline := time.Now().Add(3 * time.Second)
	for {
		if err := os.Remove(holdPath); err == nil {
			return
		}
		if !time.Now().Before(rmDeadline) {
			t.Fatal("grandchild still holds exclusive file after Job Object termination")
		}
		time.Sleep(25 * time.Millisecond)
	}
}
