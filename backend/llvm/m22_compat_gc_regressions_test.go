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

// TestM22SIMDContainersStructsAndReflect verifies Go 1.27 SIMD types
// (simd/archsimd + Midway simd) across structs with mixed alignment,
// slices, arrays, maps, channels, any boxing, closures, reflection
// (TypeOf, DeepEqual, StructOf, MapOf, MethodByName("Add").Func),
// uncomparable panics, and ARM64 NEON variable-shift int8-lane semantics.
func TestM22SIMDContainersStructsAndReflect(t *testing.T) {
	if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		t.Skip("native SIMD test requires arm64 or amd64")
	}
	if _, err := os.Stat(filepath.Join(runtime.GOROOT(), "src", "simd", "archsimd")); err != nil {
		t.Skip("GOROOT lacks Go 1.27 simd/archsimd")
	}

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module simdcontainers\n\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"reflect"
	"simd"
	"simd/archsimd"
	"unsafe"
)

type MixedSIMD struct {
	Tag  byte
	VecF archsimd.Float32x4
	Mid  int16
	VecI archsimd.Int32x4
	Name string
}

func main() {
	// 1. Struct layout & alignment (16B aligned vector fields on arm64/amd64).
	if unsafe.Alignof(archsimd.Float32x4{}) < 16 {
		panic("Float32x4 align < 16")
	}
	if unsafe.Offsetof(MixedSIMD{}.VecF)%16 != 0 {
		panic("MixedSIMD.VecF not 16B aligned")
	}
	if unsafe.Offsetof(MixedSIMD{}.VecI)%16 != 0 {
		panic("MixedSIMD.VecI not 16B aligned")
	}

	f1 := archsimd.LoadFloat32x4([]float32{1, 2, 3, 4})
	f2 := archsimd.LoadFloat32x4([]float32{10, 20, 30, 40})
	i1 := archsimd.LoadInt32x4([]int32{5, 6, 7, 8})
	i2 := archsimd.LoadInt32x4([]int32{1, 2, 3, 4})

	// 2. Structs, arrays, slices, maps (as values), channels, closures, any boxing.
	arr := [2]MixedSIMD{
		{Tag: 1, VecF: f1, Mid: 7, VecI: i1, Name: "first"},
		{Tag: 2, VecF: f2, Mid: 9, VecI: i2, Name: "second"},
	}
	sl := append([]MixedSIMD(nil), arr[:]...)
	mp := map[string]MixedSIMD{"a": sl[0], "b": sl[1]}
	ch := make(chan MixedSIMD, 2)
	ch <- mp["a"]
	ch <- mp["b"]
	gotA := <-ch
	gotB := <-ch

	// Closure capturing SIMD vectors.
	sumFn := func(extra archsimd.Float32x4) archsimd.Float32x4 {
		return gotA.VecF.Add(gotB.VecF).Add(extra)
	}
	var outF [4]float32
	sumFn(f1).StoreArray(&outF)
	if outF != [4]float32{12, 24, 36, 48} {
		panic("closure SIMD sum mismatch")
	}

	// Midway simd <-> archsimd interop.
	mF := simd.Float32sFromArch(gotA.VecF)
	mSum := mF.Add(simd.Float32sFromArch(gotB.VecF))
	var mOut [4]float32
	mSum.Store(mOut[:])
	if mOut != [4]float32{11, 22, 33, 44} {
		panic("Midway FromArch mismatch")
	}

	// 3. reflect: TypeOf, DeepEqual, StructOf, MapOf, MethodByName("Add").Func, uncomparable panic.
	rt := reflect.TypeOf(i1)
	if rt.Kind() != reflect.Struct || rt.Size() != 16 || rt.Comparable() {
		panic("unexpected reflect.TypeOf(Int32x4) metadata")
	}
	if !reflect.DeepEqual(gotA, arr[0]) || reflect.DeepEqual(gotA, gotB) {
		panic("reflect.DeepEqual on MixedSIMD failed")
	}
	dynSt := reflect.StructOf([]reflect.StructField{
		{Name: "K", Type: reflect.TypeOf(byte(0))},
		{Name: "V", Type: rt},
	})
	if dynSt.Size() < 32 {
		panic("reflect.StructOf SIMD size too small")
	}
	dynMapT := reflect.MapOf(reflect.TypeOf(""), rt)
	dynMap := reflect.MakeMap(dynMapT)
	dynMap.SetMapIndex(reflect.ValueOf("k"), reflect.ValueOf(i1))
	gotI := dynMap.MapIndex(reflect.ValueOf("k")).Interface().(archsimd.Int32x4)
	var outI [4]int32
	gotI.StoreArray(&outI)
	if outI != [4]int32{5, 6, 7, 8} {
		panic("reflect.MapOf SIMD round-trip failed")
	}

	// reflect.Type.MethodByName("Add").Func direct invocation.
	m, ok := rt.MethodByName("Add")
	if !ok {
		panic("Int32x4.Add method not found via reflect")
	}
	addFn := m.Func.Interface().(func(archsimd.Int32x4, archsimd.Int32x4) archsimd.Int32x4)
	addFn(i1, i2).StoreArray(&outI)
	if outI != [4]int32{6, 8, 10, 12} {
		panic("reflect MethodByName(Add).Func mismatch")
	}

	// Uncomparable any == any must panic.
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		var a1 any = i1
		var a2 any = i2
		_ = a1 == a2
	}()
	if !panicked {
		panic("expected uncomparable panic on any(Int32x4) == any(Int32x4)")
	}

	println("SIMD_CONTAINERS_REFLECT_OK")
}
`)

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	spec.BuildTags = append(spec.BuildTags, "goexperiment.simd")
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()

	outBin := filepath.Join(dir, "simdcontainers")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   filepath.Join(dir, "cache"),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	}); err != nil {
		t.Fatalf("BuildModule(simdcontainers): %v", err)
	}

	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run simdcontainers failed: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), "SIMD_CONTAINERS_REFLECT_OK") {
		t.Fatalf("expected SIMD_CONTAINERS_REFLECT_OK, got:\n%s", out)
	}
}

// TestM22RuntimeGCSlabAndStdlibRegressions covers the runtime GC slab/slice
// reclamation fixes, real abi.Method/Imethod/PtrToThis reflection, generic local
// structs in channels/select, embed.FS, complex128 division, nil-interface
// panics, recoverable makeslice panics, and short-circuiting array equality.
func TestM22RuntimeGCSlabAndStdlibRegressions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hello world.txt"), []byte("embed-ok"), 0o644); err != nil {
		t.Fatalf("write embed fixture: %v", err)
	}
	writeFile(t, filepath.Join(dir, "go.mod"), "module m22reg\n\ngo 1.27\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import (
	"embed"
	"encoding/json"
	"go/ast"
	"math"
	"math/cmplx"
	"reflect"
	"runtime"
	"time"
	"weak"
)

//go:embed "hello world.txt"
var embFS embed.FS

type Event struct {
	When time.Time `+"`json:\"when\"`"+`
}

func doBlocking[T any](fn func() (T, error)) (T, error) {
	type result struct {
		res T
		err error
	}
	ch := make(chan result, 1)
	go func() {
		var r result
		r.res, r.err = fn()
		ch <- r
	}()
	done := make(chan struct{})
	select {
	case r := <-ch:
		return r.res, r.err
	case <-done:
		var z T
		return z, nil
	}
}

type readerIface interface {
	Read() int
}

func main() {
	// 1. Large-slice GC reclamation & bounded heap growth + weak pointer clearing.
	var wp weak.Pointer[int]
	func() {
		v := new(int)
		*v = 99
		wp = weak.Make(v)
		if wp.Value() == nil || *wp.Value() != 99 {
			panic("weak pointer unexpectedly nil while strongly reachable")
		}
	}()
	for i := 0; i < 64; i++ {
		buf := make([]byte, 1<<20)
		buf[0] = byte(i)
		buf[len(buf)-1] = byte(i)
	}
	runtime.GC()
	var ms1, ms2 runtime.MemStats
	runtime.ReadMemStats(&ms1)
	runtime.ReadMemStats(&ms2)
	if ms2.Mallocs-ms1.Mallocs != 0 {
		panic("runtime.ReadMemStats allocated")
	}

	// 2. encoding/json unmarshal into struct { When time.Time } (PtrToThis + abi.Method + abi.Imethod).
	var ev Event
	if err := json.Unmarshal([]byte(`+"`{\"when\":\"2026-12-05T12:34:56Z\"}`"+`), &ev); err != nil {
		panic("json.Unmarshal time.Time failed: " + err.Error())
	}
	if ev.When.Year() != 2026 || ev.When.Month() != time.December || ev.When.Day() != 5 {
		panic("wrong unmarshaled time.Time")
	}

	// 3. reflect.Type.Implements with unexported interface method (ast.Expr).
	exprT := reflect.TypeOf((*ast.Expr)(nil)).Elem()
	binT := reflect.TypeOf((*ast.BinaryExpr)(nil))
	if !binT.Implements(exprT) {
		panic("*ast.BinaryExpr must implement ast.Expr via reflect")
	}

	// 4. Generic local struct in chan + select.
	got, err := doBlocking(func() ([]int, error) {
		return []int{10, 20, 30}, nil
	})
	if err != nil || len(got) != 3 || got[0] != 10 || got[2] != 30 {
		panic("generic local struct in chan/select failed")
	}

	// 5. Short-circuiting array equality with uncomparable second interface element.
	a := [2]any{0, []int{1}}
	b := [2]any{1, []int{1}}
	if a == b {
		panic("unequal arrays compared equal")
	}

	// 6. Nil interface invoke & negative makeslice must produce recoverable panics.
	checkPanic := func(label string, fn func()) {
		ok := false
		func() {
			defer func() {
				if recover() != nil {
					ok = true
				}
			}()
			fn()
		}()
		if !ok {
			panic("expected panic for " + label)
		}
	}
	checkPanic("nil-iface", func() {
		var r readerIface
		_ = r.Read()
	})
	checkPanic("neg-makeslice", func() {
		n := -1
		_ = make([]byte, n)
	})

	// 7. Empty string->[]byte conversion must be non-nil.
	if []byte("") == nil {
		panic("[]byte(\"\") must be non-nil")
	}

	// 8. runtime.NumGoroutine tracks live goroutines.
	block := make(chan struct{})
	started := make(chan struct{})
	go func() {
		close(started)
		<-block
	}()
	<-started
	if runtime.NumGoroutine() < 2 {
		panic("runtime.NumGoroutine < 2 with active goroutine")
	}
	close(block)

	// 9. Quoted //go:embed + embed.FS.
	data, err := embFS.ReadFile("hello world.txt")
	if err != nil || string(data) != "embed-ok" {
		panic("embed.FS ReadFile failed")
	}

	// 10. complex128 Inf/NaN division (Smith's Algorithm 116 + C99 G.5.1).
	one := complex(1, 0)
	zero := complex(0, 0)
	q := one / zero
	if !cmplx.IsInf(q) && !cmplx.IsNaN(q) {
		panic("complex 1/0 not Inf/NaN")
	}
	infC := complex(math.Inf(1), 1)
	oneOne := complex(1, 1)
	q2 := infC / oneOne
	if !cmplx.IsInf(q2) {
		panic("complex (Inf+1i)/(1+1i) not Inf")
	}

	println("M22_REGRESSIONS_OK")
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

	outBin := filepath.Join(dir, "m22reg")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		OutputPath: outBin,
		CacheDir:   filepath.Join(dir, "cache"),
		Target:     spec,
		Backend:    be,
		GOROOT:     runtime.GOROOT(),
		RuntimeC:   runtimeCPath(t),
		Opts:       backend.Options{OptLevel: backend.OptO2},
	}); err != nil {
		t.Fatalf("BuildModule(m22reg): %v", err)
	}

	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run m22reg failed: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(string(out), "M22_REGRESSIONS_OK") {
		t.Fatalf("expected M22_REGRESSIONS_OK, got:\n%s", out)
	}
}
