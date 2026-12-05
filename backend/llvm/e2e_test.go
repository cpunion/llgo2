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
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

func runtimeCPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("runtime C file missing at %s: %v", p, err)
	}
	return p
}

func runOfficialGo(t *testing.T, src string) (stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "main.go")
	if err := os.WriteFile(mainPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", mainPath)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("official go run failed: %v\nstderr:\n%s", err, errBuf.String())
	}
	return outBuf.String(), errBuf.String()
}

func TestDifferentialNativeExecutionVsGo(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	src := `package main

func fib(n int) int {
	if n <= 1 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func sumLoop(n int) int {
	s := 0
	for i := 1; i <= n; i = i + 1 {
		s = s + i
	}
	return s
}

func main() {
	println("hello llgo2", fib(15), sumLoop(100), true)
}
`
	wantOut, wantErr := runOfficialGo(t, src)

	for _, opt := range []backend.OptLevel{backend.OptO0, backend.OptO2} {
		be, err := llvm.New(spec, opt, false)
		if err != nil {
			t.Fatalf("llvm.New(opt=%d) failed: %v", opt, err)
		}
		binPath := filepath.Join(t.TempDir(), "app")
		_, err = driver.BuildExecutable(driver.CompileRequest{
			PkgPath:    "main",
			GoVersion:  "go1.26",
			Target:     spec,
			Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
			Backend:    be,
			RuntimeC:   runtimeCPath(t),
			OutputPath: binPath,
			Opts:       backend.Options{OptLevel: opt, EmitObject: true},
		})
		be.Close()
		if err != nil {
			t.Fatalf("BuildExecutable(opt=%d) failed: %v", opt, err)
		}

		cmd := exec.Command(binPath)
		var gotOut, gotErr bytes.Buffer
		cmd.Stdout = &gotOut
		cmd.Stderr = &gotErr
		if err := cmd.Run(); err != nil {
			t.Fatalf("running llgo2 binary (opt=%d) failed: %v\nstderr:\n%s", opt, err, gotErr.String())
		}
		if gotOut.String() != wantOut || gotErr.String() != wantErr {
			t.Fatalf("differential mismatch (opt=%d):\ngot  stdout=%q stderr=%q\nwant stdout=%q stderr=%q",
				opt, gotOut.String(), gotErr.String(), wantOut, wantErr)
		}
	}
}

func TestNativeCInteropAndDefaultSafeWrapping(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	src := `package main
import _ "unsafe"

//go:linkname CStr llgo.cstr
func CStr(s string) *byte

//go:linkname Puts C.puts
func Puts(s *byte) int32

//go:linkname Sqrt C.sqrt
func Sqrt(x float64) float64

//llgo:nonblocking
//go:linkname Abs C.abs
func Abs(x int32) int32

func main() {
	_ = Puts(CStr("c-interop-ok"))
	println(int(Sqrt(81.0)), int(Abs(-42)))
}
`
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	binPath := filepath.Join(t.TempDir(), "cinterop")
	res, err := driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "cinterop.go", Src: src}},
		Backend:    be,
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
		Opts:       backend.Options{OptLevel: backend.OptO0, EmitIR: true, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("BuildExecutable failed: %v", err)
	}

	// Verify ADR-09 in emitted LLVM IR:
	// - Ordinary C.puts uses inline Per-M TLS enter/exit (ZERO __llgo2_enter_c / __llgo2_exit_c calls!).
	// - Allowlisted C.sqrt and //llgo:nonblocking C.abs are NOT wrapped at all.
	if strings.Contains(res.IR, "__llgo2_enter_c") || strings.Contains(res.IR, "__llgo2_exit_c") {
		t.Fatalf("ADR-09 violation: unexpected legacy __llgo2_enter_c/__llgo2_exit_c call in IR:\n%s", res.IR)
	}
	if !strings.Contains(res.IR, "@__llgo2_tls_m_state") || !strings.Contains(res.IR, "@__llgo2_exitsyscall_slow") {
		t.Fatalf("expected ADR-09 inline Per-M TLS enter/exit for C.puts in IR:\n%s", res.IR)
	}
	if strings.Count(res.IR, "store i64 1, ptr %m.state") != 1 {
		t.Fatalf("expected exactly 1 inline TLS enter (only for C.puts, not C.sqrt or //llgo:nonblocking C.abs):\n%s", res.IR)
	}

	cmd := exec.Command(binPath)
	var gotOut, gotErr bytes.Buffer
	cmd.Stdout = &gotOut
	cmd.Stderr = &gotErr
	if err := cmd.Run(); err != nil {
		t.Fatalf("running cinterop binary failed: %v", err)
	}
	if strings.TrimSpace(gotOut.String()) != "c-interop-ok" {
		t.Fatalf("unexpected stdout: %q", gotOut.String())
	}
	if strings.TrimSpace(gotErr.String()) != "9 42" {
		t.Fatalf("unexpected stderr: %q", gotErr.String())
	}
}

func TestMultiTargetInMemoryObjectEmission(t *testing.T) {
	src := `package p
func Add(a, b int32) int32 {
	return a + b
}
`
	targets := []struct {
		goos, goarch, named string
		magic               []byte
	}{
		{"wasip1", "wasm", "", []byte{0x00, 'a', 's', 'm'}},
		{"linux", "amd64", "", []byte{0x7f, 'E', 'L', 'F'}},
		{"", "", "cortex-m4", []byte{0x7f, 'E', 'L', 'F'}},
		{"", "", "esp32c3", []byte{0x7f, 'E', 'L', 'F'}},
	}
	for _, tc := range targets {
		spec, err := target.Resolve(tc.goos, tc.goarch, tc.named)
		if err != nil {
			t.Fatalf("target.Resolve(%s/%s/%s): %v", tc.goos, tc.goarch, tc.named, err)
		}
		be, err := llvm.New(spec, backend.OptOz, true)
		if err != nil {
			t.Fatalf("llvm.New(%s): %v", spec.Triple, err)
		}
		res, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "p",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "add.go", Src: src}},
			Backend:   be,
			Opts:      backend.Options{OptLevel: backend.OptOz, EmitObject: true, EmitBitcode: true},
		})
		be.Close()
		if err != nil {
			t.Fatalf("CompilePackage(%s): %v", spec.Triple, err)
		}
		if len(res.Object) < len(tc.magic) || !bytes.Equal(res.Object[:len(tc.magic)], tc.magic) {
			t.Fatalf("target %s: unexpected object magic %x (len=%d)", spec.Triple, res.Object[:min4(len(res.Object))], len(res.Object))
		}
		if len(res.Bitcode) == 0 {
			t.Fatalf("target %s: expected non-empty bitcode", spec.Triple)
		}
	}
}

func min4(n int) int {
	if n < 4 {
		return n
	}
	return 4
}
