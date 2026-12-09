//go:build !unix

package driver

import (
	"os"
	"os/exec"
)

func runTestBinary(binPath, dir string, args []string, stripGOFLAGS bool) ([]byte, error) {
	cmd := exec.Command(binPath, args...)
	cmd.Dir = dir
	if stripGOFLAGS {
		cmd.Env = filterOutEnvVar(os.Environ(), "GOFLAGS")
	}
	return cmd.CombinedOutput()
}
