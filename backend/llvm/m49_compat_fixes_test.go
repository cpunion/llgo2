//go:build llgo2_llvm

package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/kova"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

// TestM49CompatFixes exercises all compatibility regressions fixed from the
// llgo-test/benchmarks 3-way audit (issue #56) under both LLVM -O2 and Kova -O2:
//   1. reflect.Value.Call returning multi-element arrays ([2]int32)
//   2. Darwin/arm64 aggregate struct params with <32-bit integer leaves spilled to stack
//   3. Multiple interfaces in the same package sharing a bound method name
//   4. weak.Pointer + runtime.AddCleanup + runtime.KeepAlive across suspend sites in $coro
//   5. runtime.SetFinalizer running safely on the system worker without inflating NumGoroutine
//   6. NaN propagation for math.Max/Min and builtin max/min
func TestM49CompatFixes(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m49compat\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const src = `package main

import (
	"fmt"
	"math"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"weak"
)

// --- 1. reflect.Value.Call returning [2]int32 ---
type rangePair [2]int32

func makePair(a, b int32) rangePair {
	return rangePair{a, b}
}

func testReflectArrayReturn() {
	fn := reflect.ValueOf(makePair)
	out := fn.Call([]reflect.Value{reflect.ValueOf(int32(1000)), reflect.ValueOf(int32(2000))})
	got := out[0].Interface().(rangePair)
	if got != (rangePair{1000, 2000}) {
		panic(fmt.Sprintf("reflect [2]int32 mismatch: got %v", got))
	}
}

// --- 2. Darwin/arm64 aggregate struct param with <32-bit leaves spilled to stack ---
type tok struct {
	kind  uint8
	attrs uint8
	pos   int
	raw   []byte
	str   string
}

//go:noinline
func tokEquals(a, b tok) bool {
	if a.kind != b.kind || a.attrs != b.attrs || a.pos != b.pos || a.str != b.str {
		return false
	}
	if len(a.raw) != len(b.raw) {
		return false
	}
	for i := range a.raw {
		if a.raw[i] != b.raw[i] {
			return false
		}
	}
	return true
}

func testDarwinArm64SmallLeafStructParam() {
	x := tok{kind: 7, attrs: 3, pos: 42, raw: []byte("hello"), str: "world"}
	y := tok{kind: 7, attrs: 3, pos: 42, raw: []byte("hello"), str: "world"}
	z := tok{kind: 7, attrs: 4, pos: 42, raw: []byte("hello"), str: "world"}
	if !tokEquals(x, y) {
		panic("tokEquals(x, y) returned false")
	}
	if tokEquals(x, z) {
		panic("tokEquals(x, z) returned true")
	}
}

// --- 3. Two interfaces in the same package with bound method values ---
type ifaceA interface {
	ExtraA() int
	Weight(x int) float64
}

type ifaceB interface {
	Weight(x int) float64
	ExtraB() int
}

type implAB struct{ bias float64 }

func (i implAB) ExtraA() int          { return 1 }
func (i implAB) ExtraB() int          { return 2 }
func (i implAB) Weight(x int) float64 { return float64(x) + i.bias }

//go:noinline
func callBound(a ifaceA, b ifaceB) (float64, float64) {
	fa := a.Weight
	fb := b.Weight
	return fa(10), fb(20)
}

func testIfaceBoundMethodThunks() {
	wa, wb := callBound(implAB{bias: 0.5}, implAB{bias: 1.5})
	if wa != 10.5 || wb != 21.5 {
		panic(fmt.Sprintf("bound method mismatch: wa=%v wb=%v", wa, wb))
	}
}

// --- 4. weak.Pointer + AddCleanup + KeepAlive across suspend sites in $coro ---
type trackedObj struct {
	id   int
	pad  [32]byte
}

func testWeakCleanupAcrossSuspends() {
	cleaned := make(chan int, 1)
	obj := &trackedObj{id: 99}
	wp := weak.Make(obj)
	runtime.AddCleanup(obj, func(id int) {
		cleaned <- id
	}, obj.id)

	// Force a suspend point while obj is still live.
	time.Sleep(1 * time.Millisecond)
	if wp.Value() == nil {
		panic("weak.Pointer cleared while obj still live")
	}
	runtime.KeepAlive(obj)
	// obj is now dead; subsequent GC + channel wait must collect it without
	// stale coro.save.common slots pinning it.
	for i := 0; i < 20; i++ {
		runtime.GC()
		select {
		case got := <-cleaned:
			if got != 99 {
				panic(fmt.Sprintf("cleanup arg = %d, want 99", got))
			}
			if wp.Value() != nil {
				panic("weak.Pointer still non-nil after cleanup")
			}
			return
		case <-time.After(15 * time.Millisecond):
		}
	}
	panic("timed out waiting for weak.Pointer / AddCleanup after KeepAlive")
}

// --- 5. SetFinalizer runs on worker goroutine & system worker excluded from NumGoroutine ---
func testFinalizerWorkerAndNumGoroutine() {
	var mu sync.Mutex
	var fired atomic.Int32
	done := make(chan struct{}, 1)

	func() {
		x := &trackedObj{id: 77}
		runtime.SetFinalizer(x, func(p *trackedObj) {
			// Acquiring a mutex + sending on a channel requires a valid goroutine/M context.
			mu.Lock()
			if p.id == 77 {
				fired.Add(1)
			}
			mu.Unlock()
			select {
			case done <- struct{}{}:
			default:
			}
		})
	}()

	ok := false
	for i := 0; i < 30 && !ok; i++ {
		runtime.GC()
		select {
		case <-done:
			ok = true
		case <-time.After(15 * time.Millisecond):
		}
	}
	if !ok || fired.Load() != 1 {
		panic(fmt.Sprintf("SetFinalizer did not run cleanly: ok=%v fired=%d", ok, fired.Load()))
	}
	// System cleanup worker must not inflate runtime.NumGoroutine() beyond main.
	if ng := runtime.NumGoroutine(); ng != 1 {
		panic(fmt.Sprintf("NumGoroutine() = %d, want 1 (system cleanup worker leaked)", ng))
	}
}

// --- 6. NaN propagation in math.Max/Min and builtin max/min ---
//go:noinline
func checkNaN(a, b float64) (float64, float64, float64, float64) {
	return math.Max(a, b), math.Min(a, b), max(a, b), min(a, b)
}

func testFloatMinMaxNaN() {
	m1, m2, b1, b2 := checkNaN(0, math.NaN())
	if !math.IsNaN(m1) || !math.IsNaN(m2) || !math.IsNaN(b1) || !math.IsNaN(b2) {
		panic(fmt.Sprintf("NaN propagation failed: math.Max=%v math.Min=%v max=%v min=%v", m1, m2, b1, b2))
	}
	m1, m2, b1, b2 = checkNaN(math.NaN(), 0)
	if !math.IsNaN(m1) || !math.IsNaN(m2) || !math.IsNaN(b1) || !math.IsNaN(b2) {
		panic(fmt.Sprintf("NaN propagation (lhs) failed: math.Max=%v math.Min=%v max=%v min=%v", m1, m2, b1, b2))
	}
}

func main() {
	testReflectArrayReturn()
	testDarwinArm64SmallLeafStructParam()
	testIfaceBoundMethodThunks()
	testWeakCleanupAcrossSuspends()
	testFinalizerWorkerAndNumGoroutine()
	testFloatMinMaxNaN()
	fmt.Println("M49_COMPAT_FIXES_OK")
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	runWith := func(t *testing.T, name string, be backend.Backend) {
		t.Helper()
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "m49_"+name)
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(%s): %v", name, err)
		}
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M49_COMPAT_FIXES_OK") {
			t.Fatalf("m49_%s failed: err=%v\n%s", name, err, string(out))
		}
	}

	t.Run("llvm_O2", func(t *testing.T) {
		be, err := llvm.New(spec, backend.OptO2, false)
		if err != nil {
			t.Fatal(err)
		}
		runWith(t, "llvm_O2", be)
	})

	t.Run("kova_O2", func(t *testing.T) {
		if _, err := exec.LookPath("kova"); err != nil {
			home, _ := os.UserHomeDir()
			if _, e1 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.dylib")); e1 != nil {
				if _, e2 := os.Stat(filepath.Join(home, ".local", "lib", "libkova.so")); e2 != nil {
					t.Skip("kova toolchain not installed")
				}
			}
		}
		be := kova.New(spec)
		runWith(t, "kova_O2", be)
	})
}
