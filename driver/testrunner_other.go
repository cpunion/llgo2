//go:build !unix

package driver

import (
	"context"
	"os"
	"os/exec"
)

func runTestBinary(ctx context.Context, binPath, dir string, args []string, stripGOFLAGS bool) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Dir = dir
	if stripGOFLAGS {
		cmd.Env = filterOutEnvVar(os.Environ(), "GOFLAGS")
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil && err != nil {
		return out, ctx.Err()
	}
	return out, err
}
