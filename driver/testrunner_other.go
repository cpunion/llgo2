//go:build !unix

package driver

import "os/exec"

func runTestBinary(binPath, dir string, args []string) ([]byte, error) {
	cmd := exec.Command(binPath, args...)
	cmd.Dir = dir
	return cmd.CombinedOutput()
}
