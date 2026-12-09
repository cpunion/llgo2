package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

// TestM20NativeDwarfEHAndOpenCodedDefer verifies ADR-02:
//  1. Zero _setjmp / setjmp / _longjmp / longjmp symbols linked on native darwin/linux.
//  2. Open-coded static defers (including conditional defers & named result modification).
//  3. Multi-frame panic unwinding through intermediate non-deferring frames.
//  4. Nested panic inside a deferred function recovered by an earlier defer.
//  5. Loop dynamic defers with panic & recover.
func TestM20NativeDwarfEHAndOpenCodedDefer(t *testing.T) {
	const src = `package main

func openConditional(cond bool) (res int) {
	defer func() { res += 10 }()
	if cond {
		defer func() { res *= 3 }()
	}
	res = 5
	return
}

func deepThrow(n int) {
	if n == 0 {
		panic("deep-boom")
	}
	deepThrow(n - 1)
}

func catchDeep() (msg string) {
	defer func() {
		if r := recover(); r != nil {
			msg = r.(string)
		}
	}()
	deepThrow(8)
	return "unreachable"
}

func rePanicInDefer() (out string) {
	defer func() {
		if r := recover(); r != nil {
			out += "rec:" + r.(string)
		}
	}()
	defer func() {
		out += "d1,"
		panic("second")
	}()
	defer func() {
		out += "d2,"
	}()
	panic("first")
}

func loopDeferRecover() (sum int) {
	defer func() {
		if r := recover(); r != nil {
			sum += 1000
		}
	}()
	for i := 1; i <= 5; i++ {
		v := i
		defer func() { sum += v }()
	}
	panic("loop-boom")
}

func main() {
	if a := openConditional(true); a != 25 {
		panic("openConditional(true) mismatch")
	}
	if b := openConditional(false); b != 15 {
		panic("openConditional(false) mismatch")
	}
	if s := catchDeep(); s != "deep-boom" {
		panic("catchDeep mismatch: " + s)
	}
	if rp := rePanicInDefer(); rp != "d2,d1,rec:second" {
		panic("rePanicInDefer mismatch: " + rp)
	}
	if ls := loopDeferRecover(); ls != 1015 {
		panic("loopDeferRecover mismatch")
	}
	println("M20_DWARF_EH_OK")
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test/m20_eh\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	bin := filepath.Join(dir, "m20_eh")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule(m20_eh) failed: %v", err)
	}

	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("run m20_eh failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "M20_DWARF_EH_OK") {
		t.Fatalf("unexpected output: %s", string(out))
	}

	// Verify ZERO setjmp/longjmp symbols on native darwin/linux arm64/amd64!
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if nmBin, err := exec.LookPath("nm"); err == nil {
			nmOut, _ := exec.Command(nmBin, "-u", bin).CombinedOutput()
			for _, line := range strings.Split(string(nmOut), "\n") {
				if strings.Contains(line, "setjmp") || strings.Contains(line, "longjmp") {
					t.Fatalf("expected ZERO setjmp/longjmp symbols in native DWARF EH binary, found: %s", line)
				}
			}
		}
	}
}
