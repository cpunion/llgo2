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

func TestM2StructsMethodsStringsNewExprAndDeferVsGo(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	src := `package main

type Counter struct {
	Base int
	Step int
}

func (c *Counter) Add(times int) {
	for i := range times {
		if i == 2 {
			continue
		}
		c.Base += c.Step
	}
}

func (c Counter) Value() int {
	return c.Base
}

var globalInit int = 100

func init() {
	globalInit += 23
}

func logDefer(tag string) {
	println("defer:", tag)
}

func work() int {
	defer logDefer("first")
	defer logDefer("second")
	c := &Counter{Base: 10, Step: 5}
	c.Add(5) // runs for i=0,1,3,4 -> 4 steps -> 10 + 20 = 30
	p := new(42)
	s := "ll" + "go2"
	eq := s == "llgo2" && len(s) == 5 && s[0] == 'l'
	println(s, eq, globalInit, *p, c.Value())
	return c.Value() + *p
}

func main() {
	println("result:", work())
}
`
	wantOut, wantErr := runOfficialGo(t, src)

	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	bin := filepath.Join(t.TempDir(), "rich")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "rich.go", Src: src}},
		Backend:    be,
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
	})
	if err != nil {
		t.Fatalf("BuildExecutable failed: %v", err)
	}
	gotOut, gotErr := execBinary(t, bin)
	if gotOut != wantOut || gotErr != wantErr {
		t.Fatalf("differential mismatch:\ngot  stdout=%q stderr=%q\nwant stdout=%q stderr=%q", gotOut, gotErr, wantOut, wantErr)
	}
}

func TestM2MultiPackageIncrementalCacheAndInitOrder(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	modDir := t.TempDir()
	cacheDir := t.TempDir()
	writeFile(t, filepath.Join(modDir, "go.mod"), "module example.com/app\n\ngo 1.24\n")
	writeFile(t, filepath.Join(modDir, "mathutil", "mathutil.go"), `package mathutil

var Seed int = 7

func init() {
	Seed = Seed * 2
	println("init:mathutil", Seed)
}

type Acc struct {
	Val int
}

func (a *Acc) Bump(d int) {
	a.Val += d
}

func AddSeed(x int) int {
	return x + Seed
}
`)
	mainV1 := `package main

import "example.com/app/mathutil"

func init() {
	println("init:main", mathutil.Seed)
}

func main() {
	a := &mathutil.Acc{Val: mathutil.AddSeed(6)}
	a.Bump(22)
	println("v1:", a.Val)
}
`
	writeFile(t, filepath.Join(modDir, "main.go"), mainV1)

	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	// 1. Cold build: both packages compile.
	bin1 := filepath.Join(t.TempDir(), "app1")
	st1, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   cacheDir,
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin1,
	})
	if err != nil {
		t.Fatalf("cold BuildModule failed: %v", err)
	}
	if st1.CacheMisses != 2 || st1.CacheHits != 0 {
		t.Fatalf("cold stats = %+v, want 2 misses / 0 hits", st1)
	}
	_, err1 := execBinary(t, bin1)
	want1 := "init:mathutil 14\ninit:main 14\nv1: 42\n"
	if err1 != want1 {
		t.Fatalf("cold output = %q, want %q", err1, want1)
	}

	// 2. Warm no-op rebuild: 100% cache hit (2 hits, 0 misses).
	bin2 := filepath.Join(t.TempDir(), "app2")
	st2, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   cacheDir,
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin2,
	})
	if err != nil {
		t.Fatalf("warm no-op BuildModule failed: %v", err)
	}
	if st2.CacheHits != 2 || st2.CacheMisses != 0 {
		t.Fatalf("warm no-op stats = %+v, want 2 hits / 0 misses", st2)
	}

	// 3. Edit 1 line in main.go: mathutil MUST be a cache hit (skipped codegen!), main misses.
	mainV2 := strings.Replace(mainV1, `println("v1:", a.Val)`, `println("v2:", a.Val+1)`, 1)
	writeFile(t, filepath.Join(modDir, "main.go"), mainV2)
	bin3 := filepath.Join(t.TempDir(), "app3")
	st3, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   cacheDir,
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin3,
	})
	if err != nil {
		t.Fatalf("1-line edit BuildModule failed: %v", err)
	}
	if st3.CacheHits != 1 || st3.CacheMisses != 1 || len(st3.SkippedCodegen) != 1 || st3.SkippedCodegen[0] != "example.com/app/mathutil" {
		t.Fatalf("1-line edit stats = %+v, want mathutil cache hit + main miss", st3)
	}
	_, err3 := execBinary(t, bin3)
	want3 := "init:mathutil 14\ninit:main 14\nv2: 43\n"
	if err3 != want3 {
		t.Fatalf("edited output = %q, want %q", err3, want3)
	}
}

func TestM2GOROOTStdlibSourceReuse(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	writeFile(t, filepath.Join(modDir, "go.mod"), "module example.com/stdtest\n\ngo 1.24\n")
	// Import real GOROOT stdlib package "cmp" directly from local GOROOT/src!
	// Also test a pure-Go stdlib package without generics: "unicode/utf8" or simple helper.
	// Let's compile real GOROOT "internal/godebugs" or "errors" or "math/bits" — check math/bits first!
	writeFile(t, filepath.Join(modDir, "main.go"), `package main

import "math/bits"

func main() {
	println(bits.RotateLeft32(1, 4), bits.ReverseBytes16(0x1234))
}
`)
	// Verify against official go run in modDir.
	goCmd := exec.Command("go", "run", ".")
	goCmd.Dir = modDir
	var wantOut, wantErr bytes.Buffer
	goCmd.Stdout = &wantOut
	goCmd.Stderr = &wantErr
	if err := goCmd.Run(); err != nil {
		t.Fatalf("official go run failed: %v\n%s", err, wantErr.String())
	}

	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	bin := filepath.Join(t.TempDir(), "stdapp")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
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
		t.Fatalf("BuildModule with GOROOT math/bits failed: %v", err)
	}
	gotOut, gotErr := execBinary(t, bin)
	if gotOut != wantOut.String() || gotErr != wantErr.String() {
		t.Fatalf("GOROOT math/bits mismatch:\ngot  stderr=%q\nwant stderr=%q", gotErr, wantErr.String())
	}
}

func TestM2LLGoFilesNativeCompanionC(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	writeFile(t, filepath.Join(modDir, "go.mod"), "module example.com/cwrap\n\ngo 1.24\n")
	writeFile(t, filepath.Join(modDir, "clib", "_wrap", "muladd.c"), `
#include <stdint.h>
int32_t native_mul_add(int32_t a, int32_t b, int32_t c) {
    return a * b + c;
}
`)
	writeFile(t, filepath.Join(modDir, "clib", "clib.go"), `package clib
import _ "unsafe"

const LLGoFiles = "_wrap/muladd.c"

//llgo:nonblocking
//go:linkname MulAdd C.native_mul_add
func MulAdd(a, b, c int32) int32
`)
	writeFile(t, filepath.Join(modDir, "main.go"), `package main

import "example.com/cwrap/clib"

func main() {
	println("muladd:", int(clib.MulAdd(6, 7, 1)))
}
`)

	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	bin := filepath.Join(t.TempDir(), "cwrapapp")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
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
		t.Fatalf("BuildModule with LLGoFiles failed: %v", err)
	}
	_, gotErr := execBinary(t, bin)
	if strings.TrimSpace(gotErr) != "muladd: 43" {
		t.Fatalf("unexpected LLGoFiles output: %q", gotErr)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func execBinary(t *testing.T, bin string) (string, string) {
	t.Helper()
	cmd := exec.Command(bin)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("exec %s failed: %v\nstderr:\n%s", bin, err, errBuf.String())
	}
	return strings.ReplaceAll(outBuf.String(), "\r\n", "\n"), strings.ReplaceAll(errBuf.String(), "\r\n", "\n")
}

func TestTupleCallArgForwardingBothArches(t *testing.T) {
	src := `package main

func f() (int, int) { return 1, 2 }

func consume(args ...any) int { return len(args) }

func main() { _ = consume(f()) }
`
	for _, goarch := range []string{"amd64", "arm64"} {
		spec, err := target.Resolve("linux", goarch, "")
		if err != nil {
			t.Fatalf("target.Resolve(linux/%s): %v", goarch, err)
		}
		be, err := llvm.New(spec, backend.OptO0, true)
		if err != nil {
			t.Fatalf("llvm.New(linux/%s): %v", goarch, err)
		}
		res, cerr := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "main",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
			Backend:   be,
			Opts:      backend.Options{OptLevel: backend.OptO0, EmitIR: true},
		})
		be.Close()
		if cerr != nil {
			t.Fatalf("CompilePackage(linux/%s) failed: %v", goarch, cerr)
		}
		if !strings.Contains(res.IR, `tupadapt$1"(i64 `) {
			t.Fatalf("linux/%s expected scalar-unpacked tupadapt$1 signature, got IR:\n%s", goarch, res.IR)
		}
	}
}
