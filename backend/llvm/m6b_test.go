package llvm_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	llvmbk "github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM6BBidirectionalExportAndCInterop verifies `//export` Go callbacks called
// directly from companion C (`LLGoFiles`) as well as Go calling C (`//llgo:link`).
func TestM6BBidirectionalExportAndCInterop(t *testing.T) {
	modDir := t.TempDir()
	wrapDir := filepath.Join(modDir, "_wrap")
	if err := os.MkdirAll(wrapDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cSrc := `#include <stdint.h>
extern int64_t go_transform(int64_t x);

int64_t c_apply_twice(int64_t v) {
    return go_transform(go_transform(v));
}
`
	if err := os.WriteFile(filepath.Join(wrapDir, "bridge.c"), []byte(cSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	goMod := "module example.com/bidi\n\ngo 1.26\n"
	mainSrc := `package main

const LLGoFiles = "_wrap/bridge.c"

//go:linkname cApplyTwice C.c_apply_twice
func cApplyTwice(v int64) int64

//export go_transform
func goTransform(x int64) int64 {
	return x*3 + 1
}

func main() {
	// cApplyTwice(5) -> go_transform(go_transform(5)) = go_transform(16) = 49
	println("bidi:", cApplyTwice(5))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()

	binPath := filepath.Join(t.TempDir(), "bidi_app")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   t.TempDir(),
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("BuildModule bidi //export failed: %v", err)
	}

	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("bidi binary failed: %v\n%s", err, string(out))
	}
	if string(out) != "bidi: 49\n" {
		t.Fatalf("bidi output mismatch: got %q, want %q", string(out), "bidi: 49\n")
	}
	t.Logf("M6B bidirectional //export Go<->C verified: %s", strings.TrimSpace(string(out)))
}

// TestM6BPythonEmbeddingInterop links against the host Python 3 C-API (when
// python3-config is installed) and executes real Python expressions from Go via
// llgo.cstr + //go:linkname!
func TestM6BPythonEmbeddingInterop(t *testing.T) {
	pyCfg, err := exec.LookPath("python3-config")
	if err != nil {
		t.Skip("python3-config not installed")
	}
	ldOut, err := exec.Command(pyCfg, "--ldflags", "--embed").Output()
	if err != nil {
		t.Skipf("python3-config --ldflags --embed failed: %v", err)
	}
	pyFlags := strings.Fields(string(ldOut))
	// Add rpath for macOS framework Python so the linked test binary finds libpython3.x.
	for _, f := range pyFlags {
		if strings.HasPrefix(f, "-L") {
			pyFlags = append(pyFlags, "-Wl,-rpath,"+strings.TrimPrefix(f, "-L"))
		}
	}

	src := `package main

import "unsafe"

//llgo:link cstr llgo.cstr
func cstr(s string) *byte { return nil }

//go:linkname pyInit C.Py_Initialize
func pyInit()

//go:linkname pyFinalize C.Py_Finalize
func pyFinalize()

//go:linkname pyLongFromLong C.PyLong_FromLong
func pyLongFromLong(v int64) unsafe.Pointer

//go:linkname pyLongAsLong C.PyLong_AsLong
func pyLongAsLong(obj unsafe.Pointer) int64

//go:linkname pyNumberAdd C.PyNumber_Add
func pyNumberAdd(a, b unsafe.Pointer) unsafe.Pointer

//go:linkname pyRunSimple C.PyRun_SimpleString
func pyRunSimple(code *byte) int32

func main() {
	pyInit()
	a := pyLongFromLong(19)
	b := pyLongFromLong(23)
	sum := pyNumberAdd(a, b)
	rc := pyRunSimple(cstr("x = 6 * 7"))
	println("python3:", pyLongAsLong(sum), rc)
	pyFinalize()
}
`

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()

	binPath := filepath.Join(t.TempDir(), "py_app")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		ExtraLibs:  pyFlags,
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("BuildExecutable with libpython failed: %v", err)
	}

	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("python interop binary failed: %v\n%s", err, string(out))
	}
	if string(out) != "python3: 42 0\n" {
		t.Fatalf("python interop output mismatch: got %q, want %q", string(out), "python3: 42 0\n")
	}
	t.Logf("M6B real Python 3 C-API interop verified: %s", strings.TrimSpace(string(out)))
}

// TestM6BWasmtimeRealExecutionZeroAsyncify compiles Go goroutines + unbuffered
// channels to wasm32-unknown-unknown, links with wasm-ld against llgo2_wasm_rt.c
// (zero Binaryen Asyncify, zero llvm.coro), and EXECUTES the resulting .wasm
// module on real `wasmtime`!
func TestM6BWasmtimeRealExecutionZeroAsyncify(t *testing.T) {
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not installed")
	}
	wasmLD := "/opt/homebrew/opt/lld@22/bin/wasm-ld"
	if _, err := os.Stat(wasmLD); err != nil {
		wasmLD, err = exec.LookPath("wasm-ld")
		if err != nil {
			t.Skip("wasm-ld not installed")
		}
	}

	src := `package main

//go:linkname schedRun C.__llgo2_sched_run
//llgo:nonblocking
func schedRun()

var wasmResult int32

func worker(ch chan int32, a int32, b int32) {
	ch <- a + b
}

func driverCoro() {
	ch := make(chan int32)
	go worker(ch, 19, 23)
	wasmResult = <-ch
}

//export run_coro
func runCoro() int32 {
	go driverCoro()
	schedRun()
	return wasmResult
}
`

	wasmSpec := &target.Spec{
		GOOS:         "wasip1",
		GOARCH:       "wasm",
		Triple:       "wasm32-unknown-unknown",
		PointerSize:  4,
		GoWordSize:   4,
		DefaultGC:    target.GCLinear,
		DefaultCWrap: target.CWrapUnwrapped,
	}
	bk, err := llvmbk.New(wasmSpec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New(wasm32) failed: %v", err)
	}
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    wasmSpec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("wasm32 CompilePackage failed: %v", err)
	}

	tmpDir := t.TempDir()
	goObj := filepath.Join(tmpDir, "go.o")
	rtObj := filepath.Join(tmpDir, "rt.o")
	wasmBin := filepath.Join(tmpDir, "coro.wasm")
	if err := os.WriteFile(goObj, res.Object, 0o644); err != nil {
		t.Fatal(err)
	}

	wasmRtC := filepath.Join("..", "..", "runtime", "c", "llgo2_wasm_rt.c")
	ccCmd := exec.Command("clang", "--target=wasm32-unknown-unknown", "-O2", "-ffreestanding", "-c", wasmRtC, "-o", rtObj)
	if out, err := ccCmd.CombinedOutput(); err != nil {
		t.Fatalf("clang wasm32 runtime failed: %v\n%s", err, string(out))
	}

	ldCmd := exec.Command(wasmLD, "--no-entry", "--export=run_coro", goObj, rtObj, "-o", wasmBin)
	if out, err := ldCmd.CombinedOutput(); err != nil {
		t.Fatalf("wasm-ld failed: %v\n%s", err, string(out))
	}

	wtCmd := exec.Command("wasmtime", "run", "--invoke", "run_coro", wasmBin)
	wtOut, err := wtCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("wasmtime execution failed: %v\n%s", err, string(wtOut))
	}
	got := strings.TrimSpace(string(wtOut))
	if !strings.HasSuffix(got, "42") {
		t.Fatalf("wasmtime run_coro mismatch: got %q, want ending in 42", got)
	}
	st, _ := os.Stat(wasmBin)
	t.Logf("M6B REAL Wasmtime execution of stackless Go coroutines + unbuffered chan PASSED! result=%s, wasm size=%d bytes (zero Asyncify!)", got, st.Size())
}

// TestM6BEmbeddedCortexM4AndESP32C3CoroELF compiles Go goroutines + channels
// to real ARM Cortex-M4 (thumbv7em) and ESP32-C3 (riscv32) ELF object files.
func TestM6BEmbeddedCortexM4AndESP32C3CoroELF(t *testing.T) {
	src := `package main

func blink(ch chan int32) {
	ch <- 1
}

func main() {
	ch := make(chan int32)
	go blink(ch)
	_ = <-ch
}
`
	for _, named := range []string{"cortex-m4", "esp32c3"} {
		spec, err := target.Resolve("", "", named)
		if err != nil {
			t.Fatal(err)
		}
		bk, err := llvmbk.New(spec, backend.OptOz, true)
		if err != nil {
			t.Fatalf("llvmbk.New(%s) failed: %v", named, err)
		}
		res, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "main",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
			Backend:   bk,
			Opts:      backend.Options{OptLevel: backend.OptOz, EmitObject: true, EmitIR: true, FunctionSections: true},
		})
		bk.Close()
		if err != nil {
			t.Fatalf("embedded %s CompilePackage failed: %v", named, err)
		}
		if len(res.Object) < 16 || !bytes.Equal(res.Object[:4], []byte{0x7f, 'E', 'L', 'F'}) {
			t.Fatalf("%s: expected valid ELF object", named)
		}
		if strings.Contains(res.IR, "llvm.coro.") {
			t.Fatalf("%s: must not emit llvm.coro intrinsics", named)
		}
		t.Logf("M6B embedded %s (%s) stackless coro ELF emitted cleanly: %d bytes (-Oz)", named, spec.Triple, len(res.Object))
	}
}
