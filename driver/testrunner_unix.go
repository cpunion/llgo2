//go:build unix

package driver

import (
	"bytes"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func runTestBinary(binPath, dir string, args []string, stripGOFLAGS bool) ([]byte, error) {
	cmd := exec.Command(binPath, args...)
	cmd.Dir = dir
	if stripGOFLAGS {
		cmd.Env = filterOutEnvVar(os.Environ(), "GOFLAGS")
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pgid := cmd.Process.Pid
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case <-sigCh:
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		case <-done:
		}
	}()
	err := cmd.Wait()
	close(done)
	signal.Stop(sigCh)
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	return buf.Bytes(), err
}
