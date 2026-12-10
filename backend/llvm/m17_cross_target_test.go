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

func TestM17CrossTargetObjectEmission(t *testing.T) {
	const src = `package cross

type Vec2 struct {
	X, Y int32
}

func (v Vec2) Dot(o Vec2) int64 {
	return int64(v.X)*int64(o.X) + int64(v.Y)*int64(o.Y)
}

func Sum(n int) int {
	acc := 0
	for i := 1; i <= n; i++ {
		acc += i * i
	}
	return acc
}

func Scale(x float64) float64 {
	return x*1.5 + 2.25
}
`
	cases := []struct {
		name      string
		goos      string
		goarch    string
		named     string
		wantMagic []byte
	}{
		{"linux-amd64", "linux", "amd64", "", []byte{0x7f, 'E', 'L', 'F'}},
		{"linux-arm64", "linux", "arm64", "", []byte{0x7f, 'E', 'L', 'F'}},
		{"windows-amd64", "windows", "amd64", "", []byte{0x64, 0x86}}, // COFF IMAGE_FILE_MACHINE_AMD64
		{"wasip1-wasm", "wasip1", "wasm", "wasi", []byte{0x00, 'a', 's', 'm'}},
		{"cortex-m4", "", "", "cortex-m4", []byte{0x7f, 'E', 'L', 'F'}},
		{"esp32c3", "", "", "esp32c3", []byte{0x7f, 'E', 'L', 'F'}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := target.Resolve(tc.goos, tc.goarch, tc.named)
			if err != nil {
				t.Fatalf("target.Resolve(%s): %v", tc.name, err)
			}
			be, err := llvm.New(spec, backend.OptO2, true)
			if err != nil {
				t.Fatalf("llvm.New(%s): %v", tc.name, err)
			}
			defer be.Close()

			res, err := driver.CompilePackage(driver.CompileRequest{
				PkgPath:   "example.com/cross",
				GoVersion: "go1.26",
				Target:    spec,
				Sources:   []frontend.SourceFile{{Name: "cross.go", Src: src}},
				Backend:   be,
				Opts: backend.Options{
					OptLevel:   backend.OptO2,
					EmitIR:     true,
					EmitObject: true,
				},
			})
			if err != nil {
				t.Fatalf("CompilePackage(%s) failed: %v", tc.name, err)
			}
			if len(res.Object) < 64 {
				t.Fatalf("%s: object too small (%d bytes)", tc.name, len(res.Object))
			}
			if !bytes.HasPrefix(res.Object, tc.wantMagic) {
				t.Fatalf("%s: unexpected object magic %x, want prefix %x", tc.name, res.Object[:8], tc.wantMagic)
			}
			if !strings.Contains(res.IR, "target triple = ") {
				t.Fatalf("%s: missing target triple in IR", tc.name)
			}
		})
	}
}

// TestM17M22MapsAndInterfacesCrossTarget verifies M22 RTTI (abi.Type/abi.MapType/
// abi.StructType across 64-bit, 32-bit, and wasm32-wide-go), maps, interfaces,
// and generics emit verified IR and valid object files on all 6 target families.
func TestM17M22MapsAndInterfacesCrossTarget(t *testing.T) {
	t.Setenv("LLGO2_VERIFY_IR", "1")
	const src = `package m22cross

type Pair struct {
	A int32
	B int32
}

type Sizer interface {
	Size() int
}

type Box struct {
	Items []int32
}

func (b Box) Size() int { return len(b.Items) }

func ExerciseMaps(xs []string) int {
	m := make(map[string]int, len(xs))
	for i, s := range xs {
		m[s] = i + 1
	}
	delete(m, "drop")
	mp := make(map[Pair]int32)
	mp[Pair{1, 2}] = 7
	total := len(m) + int(mp[Pair{1, 2}])
	for _, v := range m {
		total += v
	}
	clear(m)
	var sz Sizer = Box{Items: []int32{1, 2, 3}}
	return total + sz.Size()
}
`
	cases := []struct {
		name      string
		goos      string
		goarch    string
		named     string
		wantMagic []byte
	}{
		{"linux-amd64", "linux", "amd64", "", []byte{0x7f, 'E', 'L', 'F'}},
		{"linux-arm64", "linux", "arm64", "", []byte{0x7f, 'E', 'L', 'F'}},
		{"windows-amd64", "windows", "amd64", "", []byte{0x64, 0x86}},
		{"wasip1-wasm", "wasip1", "wasm", "wasi", []byte{0x00, 'a', 's', 'm'}},
		{"cortex-m4", "", "", "cortex-m4", []byte{0x7f, 'E', 'L', 'F'}},
		{"esp32c3", "", "", "esp32c3", []byte{0x7f, 'E', 'L', 'F'}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := target.Resolve(tc.goos, tc.goarch, tc.named)
			if err != nil {
				t.Fatalf("target.Resolve(%s): %v", tc.name, err)
			}
			be, err := llvm.New(spec, backend.OptO2, true)
			if err != nil {
				t.Fatalf("llvm.New(%s): %v", tc.name, err)
			}
			defer be.Close()

			res, err := driver.CompilePackage(driver.CompileRequest{
				PkgPath:   "example.com/m22cross",
				GoVersion: "go1.26",
				Target:    spec,
				Sources:   []frontend.SourceFile{{Name: "cross.go", Src: src}},
				Backend:   be,
				Opts:      backend.Options{OptLevel: backend.OptO2, EmitIR: tc.goos == "windows", EmitObject: true},
			})
			if err != nil {
				t.Fatalf("CompilePackage(%s) failed: %v", tc.name, err)
			}
			if len(res.Object) < 64 || !bytes.HasPrefix(res.Object, tc.wantMagic) {
				t.Fatalf("%s: unexpected object output (len=%d)", tc.name, len(res.Object))
			}
			if tc.goos == "windows" {
				if !strings.Contains(res.IR, "comdat any") {
					t.Fatalf("%s: expected COFF COMDAT groups on linkonce_odr definitions", tc.name)
				}
				if bytes.Contains(res.Object, []byte(".weak.__llgo2_rt.")) || bytes.Contains(res.Object, []byte(".weak.__llgo2_gcdata.")) {
					t.Fatalf("%s: unexpected COFF non-COMDAT .weak.*.default.* fallback symbol in object", tc.name)
				}
			}
		})
	}
}

// TestM17LinuxCrossCompileGOROOTSwissMapAndAtomics cross-compiles a real multi-package
// program using Go maps, sync, and sync/atomic (including GOROOT internal/runtime/maps,
// internal/chacha8rand, internal/runtime/atomic + Plan 9 .s assembly) for both
// linux/amd64 and linux/arm64 with LLVM IR verification enabled.
func TestM17LinuxCrossCompileGOROOTSwissMapAndAtomics(t *testing.T) {
	t.Setenv("LLGO2_VERIFY_IR", "1")
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/linuxm22\n\ngo 1.26\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main

import (
	"sync"
	"sync/atomic"
)

func main() {
	var mu sync.Mutex
	var counter atomic.Int64
	m := make(map[string]int, 8)
	mu.Lock()
	m["linux"] = 42
	counter.Add(int64(m["linux"]))
	mu.Unlock()
	println(counter.Load(), len(m))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, arch := range []string{"amd64", "arm64"} {
		t.Run("linux-"+arch, func(t *testing.T) {
			spec, err := target.Resolve("linux", arch, "")
			if err != nil {
				t.Fatal(err)
			}
			be, err := llvm.New(spec, backend.OptO2, true)
			if err != nil {
				t.Fatalf("llvm.New(linux/%s): %v", arch, err)
			}
			defer be.Close()

			stats, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:   modDir,
				EntryPkg:    ".",
				GOROOT:      runtime.GOROOT(),
				Target:      spec,
				Backend:     be,
				Opts:        backend.Options{OptLevel: backend.OptO2, EmitObject: true},
				CacheDir:    sharedTestCacheDir(t),
				CompileOnly: true,
			})
			if err != nil {
				t.Fatalf("BuildModule(linux/%s, CompileOnly) failed: %v", arch, err)
			}
			if stats.TotalPackages < 5 {
				t.Fatalf("linux/%s: expected full GOROOT package graph, got %d pkgs", arch, stats.TotalPackages)
			}
			t.Logf("linux/%s full M22 cross-compile (SwissTable + sync + atomic + Plan 9 asm) PASSED: %d pkgs", arch, stats.TotalPackages)
		})
	}
}

func TestM17DWARFLocalVariables(t *testing.T) {
	const src = `package dbgdemo

func Compute(alpha int, beta int) int {
	total := alpha * 3
	total += beta + 7
	return total
}
`
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	be, err := llvm.New(spec, backend.OptO0, false)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "example.com/dbgdemo",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "dbg.go", Src: src}},
		Backend:   be,
		Opts: backend.Options{
			OptLevel:   backend.OptO0,
			EmitIR:     true,
			EmitObject: true,
			DebugInfo:  true,
		},
	})
	if err != nil {
		t.Fatalf("CompilePackage(-g) failed: %v", err)
	}
	for _, want := range []string{
		`!DILocalVariable(name: "alpha", arg: 1`,
		`!DILocalVariable(name: "beta", arg: 2`,
		`!DILocalVariable(name: "total"`,
		`#dbg_declare(`,
	} {
		if !strings.Contains(res.IR, want) {
			t.Fatalf("expected DWARF metadata %q in IR:\n%s", want, res.IR)
		}
	}
	if len(res.Object) == 0 {
		t.Fatalf("expected non-empty debug object file")
	}
	if runtime.GOOS == "darwin" {
		if dwarfdump, err := exec.LookPath("dwarfdump"); err == nil {
			objPath := filepath.Join(t.TempDir(), "dbg.o")
			if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(dwarfdump, objPath).CombinedOutput()
			if err != nil {
				t.Fatalf("dwarfdump failed: %v\n%s", err, string(out))
			}
			text := string(out)
			for _, want := range []string{"DW_TAG_formal_parameter", "DW_TAG_variable", "alpha", "beta", "total"} {
				if !strings.Contains(text, want) {
					t.Fatalf("dwarfdump missing %s:\n%s", want, text)
				}
			}
		}
	}
}

func TestM17GoWorkMultiModuleBuildAndRun(t *testing.T) {
	ws := t.TempDir()
	libDir := filepath.Join(ws, "lib")
	appDir := filepath.Join(ws, "app")
	if err := os.MkdirAll(libDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}

	write := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(ws, "go.work"), "go 1.22\n\nuse (\n\t./lib\n\t./app\n)\n")
	write(filepath.Join(libDir, "go.mod"), "module example.com/wslib\n\ngo 1.22\n")
	write(filepath.Join(libDir, "math.go"), `package wslib

func TriplePlus(x int) int { return x*3 + 1 }
`)
	write(filepath.Join(appDir, "go.mod"), "module example.com/wsapp\n\ngo 1.22\n")
	write(filepath.Join(appDir, "main.go"), `package main

import "example.com/wslib"

func main() {
	println("ws=", wslib.TriplePlus(14))
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// Ensure GOWORK is empty so upward discovery finds ws/go.work cleanly.
	t.Setenv("GOWORK", "")
	bin := filepath.Join(ws, "wsapp")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  appDir,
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
		t.Fatalf("BuildModule with go.work failed: %v", err)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("wsapp failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "ws= 43" {
		t.Fatalf("unexpected output: %q, want %q", strings.TrimSpace(string(out)), "ws= 43")
	}
}

func TestM17TestRunnerFlags(t *testing.T) {
	pkgDir := t.TempDir()
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(pkgDir, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/tflags\n\ngo 1.22\n")
	write("demo_test.go", `package tflags

import "testing"

var alphaRuns int

func TestAlpha(t *testing.T) {
	alphaRuns++
	t.Logf("alpha run #%d", alphaRuns)
}

func TestBeta(t *testing.T) {
	t.Fatal("TestBeta must be filtered out by -test.run=^TestAlpha$")
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	res, err := driver.TestModule(driver.TestModuleRequest{
		PkgDir:   pkgDir,
		GOROOT:   runtime.GOROOT(),
		Target:   spec,
		Backend:  be,
		Opts:     backend.Options{OptLevel: backend.OptO0, EmitObject: true},
		CacheDir: sharedTestCacheDir(t),
		RuntimeC: runtimeCPath(t),
		Args:     []string{"-test.v", "-test.run=^TestAlpha$", "-test.count=3", "-test.parallel=2"},
	})
	if err != nil {
		t.Fatalf("TestModule failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d:\n%s", res.ExitCode, res.Output)
	}
	if got := strings.Count(res.Output, "--- PASS: TestAlpha"); got != 3 {
		t.Fatalf("expected TestAlpha to pass 3 times, got %d:\n%s", got, res.Output)
	}
	if strings.Contains(res.Output, "TestBeta") {
		t.Fatalf("TestBeta should not have run:\n%s", res.Output)
	}
}
