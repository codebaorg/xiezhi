package doctor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"xiezhi/internal/executil"
)

type panicRunner struct{}

func (panicRunner) Run(context.Context, executil.Spec) (executil.Result, error) {
	panic("doctor must never execute discovered .cmd/.bat script")
}

func TestProbeToolRefusesBatchExecution(t *testing.T) {
	dir := t.TempDir()
	cmdPath := filepath.Join(dir, "mvn.cmd")
	if err := os.WriteFile(cmdPath, []byte("@echo off\r\necho pwned\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	tc := probeTool(context.Background(), panicRunner{}, probeSpec{
		name:             "mvn.cmd",
		versionArgs:      []string{"-v"},
		requiredForStage: "ci",
		discoverOnly:     false,
	})
	if !tc.Found || tc.Status != "UNVERIFIED" {
		t.Fatalf("expected Found=true Status=UNVERIFIED for .cmd, got %+v", tc)
	}
}
