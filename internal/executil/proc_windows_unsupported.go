//go:build windows && !amd64 && !arm64

package executil

import (
	"context"
	"errors"
)

func runOS(_ context.Context, _ Spec) (Result, error) {
	return Result{ExitCode: -1}, errors.New("executil: unsupported windows architecture")
}
