package llvm_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func TestM21LanguageAndRuntimeEdgeCases(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module m21edge\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"errors"
	"io"
	"math/bits"
	"reflect"
	"runtime"
	"strings"
)

type inner struct{ v int }

func (p *inner) Sum(args ...int) int {
	s := p.v
	for _, x := range args {
		s += x
	}
	return s
}

type outer struct {
	*inner
}

type blankStruct struct {
	a int
	_ int
	b string
}

type myErr struct{ msg string }

func (e myErr) Error() string { return e.msg }

func recoverErrStr(fn func()) (got string) {
	defer func() {
		r := recover()
		if r == nil {
			got = "<no panic>"
			return
		}
		if e, ok := r.(error); ok {
			got = e.Error()
		} else if s, ok := r.(string); ok {
			got = s
		} else {
			got = "<other>"
		}
	}()
	fn()
	return ""
}

func checkOnesCount8(x uint8) int { return bits.OnesCount8(x) }

func main() {
	// 1. -O2 OnesCount8 zero-extension (llvm.ctpop.i8, not sext to i64)
	if g := checkOnesCount8(0xff); g != 8 {
		panic("OnesCount8(0xff) != 8")
	}

	// 2. Integer div-by-zero raises runtime.Error
	if msg := recoverErrStr(func() {
		z := 0
		_ = 42 / z
	}); !strings.Contains(msg, "divide by zero") {
		panic("div0 panic mismatch: " + msg)
	}

	// 3. Slice-to-array and slice-to-array-pointer bounds checks
	bs := make([]byte, 4, 8)
	if msg := recoverErrStr(func() { _ = (*[5]byte)(bs) }); !strings.Contains(msg, "cannot convert slice with length 4") {
		panic("slice->*array panic mismatch: " + msg)
	}
	if msg := recoverErrStr(func() { _ = [5]byte(bs) }); !strings.Contains(msg, "cannot convert slice with length 4") {
		panic("slice->array panic mismatch: " + msg)
	}

	// 4. len/cap on chan and pointer-to-array, plus for-range over *[N]T
	ch := make(chan int, 6)
	ch <- 10
	ch <- 20
	if len(ch) != 2 || cap(ch) != 6 {
		panic("chan len/cap mismatch")
	}
	arr := &[4]int{1, 2, 3, 4}
	if len(arr) != 4 || cap(arr) != 4 {
		panic("ptr-to-array len/cap mismatch")
	}
	sumArr := 0
	for _, x := range arr {
		sumArr += x
	}
	if sumArr != 10 {
		panic("range over *[4]int mismatch")
	}

	// 5. Promoted MethodExpr (direct call & first-class value)
	u := outer{inner: &inner{v: 100}}
	if g := outer.Sum(u, 1, 2, 3); g != 106 {
		panic("MethodExpr direct call mismatch")
	}
	mexpr := outer.Sum
	if g := mexpr(u, 4, 5); g != 109 {
		panic("MethodExpr funcval mismatch")
	}

	// 6. Struct equality skipping blank _ field
	s1 := blankStruct{a: 7, b: "ok"}
	s2 := blankStruct{a: 7, b: "ok"}
	if s1 != s2 {
		panic("blankStruct equality failed")
	}

	// 7. Go 1.22 per-iteration range + multi-LHS := capture with io.Pipe
	chunksList := [][]string{{"ab", "cd"}, {"ef", "gh"}}
	for _, chunks := range chunksList {
		pr, pw := io.Pipe()
		go func() {
			for _, c := range chunks {
				_, _ = pw.Write([]byte(c))
			}
			_ = pw.Close()
		}()
		got, err := io.ReadAll(pr)
		if err != nil || string(got) != strings.Join(chunks, "") {
			panic("io.Pipe loop capture mismatch: " + string(got))
		}
	}

	// 8. reflect ArrayType.Slice & UncommonType.Method & errors.As
	arr3 := [3]int{7, 8, 9}
	rv := reflect.ValueOf(&arr3).Elem()
	sl := rv.Slice(1, 3)
	if sl.Len() != 2 || sl.Index(0).Int() != 8 {
		panic("reflect.Value.Slice on array failed")
	}
	var eTarget myErr
	if !errors.As(myErr{msg: "boom"}, &eTarget) || eTarget.msg != "boom" {
		panic("errors.As failed")
	}
	rt := reflect.TypeOf(myErr{})
	if rt.NumMethod() != 1 || rt.Method(0).Name != "Error" {
		panic("reflect.Type.Method failed")
	}

	// 9. Zero-alloc string([]byte) comparison & fused append(s, make([]int, n)...)
	var b strings.Builder
	p := []byte("hello world")
	b.Write(p)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for i := 0; i < 100; i++ {
		if b.String() != string(p) {
			panic("string([]byte) cmp failed")
		}
	}
	runtime.ReadMemStats(&m1)
	if m1.Mallocs-m0.Mallocs != 0 {
		panic("unexpected alloc in string([]byte) comparison")
	}

	println("M21_EDGE_OK")
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()

	outBin := filepath.Join(dir, "m21edge")
	if runtime.GOOS == "windows" {
		outBin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   sharedTestCacheDir(t),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "M21_EDGE_OK") {
		t.Fatalf("expected M21_EDGE_OK, got:\n%s", out)
	}
}

func TestM21UnmodifiedGOROOTStdlibSmoke(t *testing.T) {
	goroot := runtime.GOROOT()
	if goroot == "" {
		t.Skip("GOROOT not set")
	}
	spec, be := sharedTestBackendO2(t)

	cacheDir := sharedTestCacheDir(t)
	rtC := runtimeCPath(t)
	pkgs := []string{"errors", "math/bits", "hash/crc32", "encoding/base32"}
	var reqs []driver.TestModuleRequest
	var names []string
	for _, pkg := range pkgs {
		pkgDir := filepath.Join(goroot, "src", filepath.FromSlash(pkg))
		if _, err := os.Stat(pkgDir); err != nil {
			continue
		}
		names = append(names, pkg)
		reqs = append(reqs, driver.TestModuleRequest{
			PkgDir:   pkgDir,
			GOROOT:   goroot,
			Target:   spec,
			Backend:  be,
			Opts:     backend.Options{OptLevel: backend.OptO2},
			CacheDir: cacheDir,
			RuntimeC: rtC,
			Args:     []string{"-test.short", "-test.v"},
		})
	}
	if len(reqs) == 0 {
		t.Skip("no GOROOT stdlib packages found")
	}
	results, err := driver.RunTestBatch(context.Background(), reqs, driver.TestBatchOptions{
		SharedStdlibCache: true,
	})
	if err != nil {
		t.Fatalf("RunTestBatch error: %v", err)
	}
	for i, res := range results {
		if res == nil {
			t.Fatalf("GOROOT %s returned nil result", names[i])
		}
		if res.BuildErr != nil {
			t.Fatalf("GOROOT %s build error: %v", names[i], res.BuildErr)
		}
		if res.ExitCode != 0 {
			t.Fatalf("GOROOT %s failed (exit=%d):\n%s", names[i], res.ExitCode, res.Output)
		}
	}
}
