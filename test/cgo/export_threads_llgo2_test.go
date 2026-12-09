//go:build !wasm

package cgo

import (
	"os"
	"os/exec"
	"testing"
)

func buildCExportFixture(t *testing.T, dir, output string, mode ...string) {
	t.Helper()
	if os.Getenv("LLGO2_ENABLE_LLGO1_CEXPORT_TESTS") == "" {
		t.Skip("fixture uses LLGo-1 package C exports / bdw-gc allthreads (set LLGO2_ENABLE_LLGO1_CEXPORT_TESTS=1 to run)")
	}
	llgo2Bin := os.Getenv("LLGO2_BIN")
	if llgo2Bin == "" {
		if bin, err := exec.LookPath("llgo2"); err == nil {
			llgo2Bin = bin
		}
	}
	if llgo2Bin == "" {
		t.Skip("LLGO2_BIN not set and llgo2 not in PATH")
	}
	args := []string{"build", "-tags", "cgo", "-o", output}
	if len(mode) > 1 && mode[1] != "" {
		args = []string{"build", "-tags", "cgo," + mode[1], "-o", output}
	}
	args = append(args, ".")
	cmd := exec.Command(llgo2Bin, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("llgo2 build %s failed: %v\n%s", dir, err, out)
	}
}
