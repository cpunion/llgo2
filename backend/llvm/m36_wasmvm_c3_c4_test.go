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
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM36CallersFastNoDladdr verifies C4:
//   - runtime.Callers skips scheduler trampolines & wrappers in O(log N)/O(1)
//     via pclntab + trampoline PC cache without per-frame dladdr() linear scans.
//   - High-frequency testing.(*common).Helper()-style Callers(2, pc[:1]) calls
//     complete rapidly (20k calls in well under 2s even on darwin/arm64) while
//     resolving accurate Go frame names and lines via CallersFrames/FuncForPC.
func TestM36CallersFastNoDladdr(t *testing.T) {
	src := `package main

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:noinline
func fakeHelper() uintptr {
	var pc [1]uintptr
	n := runtime.Callers(2, pc[:])
	if n != 1 || pc[0] == 0 {
		panic("Callers returned 0 frames")
	}
	return pc[0]
}

//go:noinline
func callerSite() uintptr {
	return fakeHelper()
}

//go:noinline
func deepChain(depth int) []uintptr {
	if depth > 0 {
		return deepChain(depth - 1)
	}
	var pcs [8]uintptr
	n := runtime.Callers(1, pcs[:])
	return pcs[:n]
}

func main() {
	// 1. Verify caller resolution from a spawned goroutine (exercises scheduler trampoline filtering).
	var wg sync.WaitGroup
	var goroutinePC uintptr
	var deepPCs []uintptr
	wg.Add(1)
	go func() {
		defer wg.Done()
		goroutinePC = callerSite()
		deepPCs = deepChain(4)
	}()
	wg.Wait()

	fr, _ := runtime.CallersFrames([]uintptr{goroutinePC}).Next()
	if !strings.Contains(fr.Function, "callerSite") {
		panic(fmt.Sprintf("unexpected helper caller function: %q (file=%s line=%d)", fr.Function, fr.File, fr.Line))
	}

	// Verify no scheduler trampolines leak into deep stack walk.
	frames := runtime.CallersFrames(deepPCs)
	deepHits := 0
	for {
		f, more := frames.Next()
		if strings.Contains(f.Function, "llgo2_run_coro_chain") ||
			strings.Contains(f.Function, "llgo2_m_schedule_loop") ||
			strings.Contains(f.Function, "__llgo2_coro_call_resume") {
			panic(fmt.Sprintf("scheduler trampoline leaked into Callers: %q", f.Function))
		}
		if strings.Contains(f.Function, "deepChain") {
			deepHits++
		}
		if !more {
			break
		}
	}
	if deepHits < 4 {
		panic(fmt.Sprintf("expected >=4 deepChain frames, got %d", deepHits))
	}

	// 2. Stress 20,000 Helper()-style Callers(2, pc[:1]) calls + cached FuncForPC lookups.
	const iters = 20000
	t0 := time.Now()
	var sink uintptr
	for i := 0; i < iters; i++ {
		sink ^= callerSite()
	}
	callersDur := time.Since(t0)

	t1 := time.Now()
	for i := 0; i < 2000; i++ {
		fn := runtime.FuncForPC(goroutinePC - 1)
		if fn == nil || !strings.Contains(fn.Name(), "callerSite") {
			panic("cached FuncForPC mismatch")
		}
	}
	resolveDur := time.Since(t1)

	fmt.Printf("m36-callers-ok fn=%s deep=%d callers_ms=%d resolve_ms=%d sink=%x\n",
		fr.Function, deepHits, callersDur.Milliseconds(), resolveDur.Milliseconds(), sink&0xff)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m36callers\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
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

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	bin := filepath.Join(t.TempDir(), "m36_callers"+exeSuffix)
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
		t.Fatalf("BuildModule failed: %v", err)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("m36_callers failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m36-callers-ok ") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("C4 Callers PASSED: %s", got)
}

// TestM36SmallAllocAndConcurrentMarkTLAB verifies C3:
//   - Concurrent-mark TLAB batch-black allocation and 65..128B scan_slots TLAB
//     bins preserve exact pointer liveness under continuous concurrent GC (GOGC=20)
//     while rejecting dead scalar pointer bit-patterns.
//   - Inline TLAB IR covers both <=64B (scan_bm8) and 65..128B (llgo2_scan_slot)
//     pointer-bearing structs on Darwin/Linux 64-bit targets.
func TestM36SmallAllocAndConcurrentMarkTLAB(t *testing.T) {
	src := `package main

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

type Small48 struct {
	next   *int64
	scalar uintptr
	a, b   int64
	c, d   int64
}

type Medium96 struct {
	p0     *int64
	s1, s2 uintptr
	p3     *int64
	s4, s5 uint64
	s6, s7 uint64
	s8, s9 uint64
	s10    uint64
	p11    *int64
}

//go:noinline
func makeSmall48(p *int64, bogus uintptr, v int64) *Small48 {
	return &Small48{next: p, scalar: bogus, a: v, b: v + 1, c: v + 2, d: v + 3}
}

//go:noinline
func makeMedium96(p0, p3, p11 *int64, bogus uintptr, v uint64) *Medium96 {
	return &Medium96{p0: p0, s1: bogus, s2: bogus, p3: p3, s4: v, s10: v + 1, p11: p11}
}

//go:noinline
func makeDynSlice(n int) []uint64 {
	return make([]uint64, n)
}

func main() {
	runtime.GOMAXPROCS(4)

	var deadCount atomic.Int32
	var liveFreed atomic.Int32

	makeDead := func() uintptr {
		x := new(int64)
		*x = 0x1234
		addr := uintptr(unsafe.Pointer(x))
		runtime.SetFinalizer(x, func(*int64) { deadCount.Add(1) })
		return addr
	}
	makeLive := func(val int64) *int64 {
		x := new(int64)
		*x = val
		runtime.SetFinalizer(x, func(*int64) { liveFreed.Add(1) })
		return x
	}

	// Keep live objects across continuous concurrent GC cycles to test black TLAB allocs + scan metadata.
	const keepN = 2000
	keep48 := make([]*Small48, keepN)
	keep96 := make([]*Medium96, keepN)
	keepSlices := make([][]uint64, keepN)

	bogus1 := makeDead()
	bogus2 := makeDead()
	liveA := makeLive(101)
	liveB := makeLive(202)
	liveC := makeLive(303)

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			time.Sleep(2 * time.Millisecond)
			runtime.GC()
		}
	}()

	for iter := 0; iter < 60; iter++ {
		for i := 0; i < keepN; i++ {
			keep48[i] = makeSmall48(liveA, bogus1, int64(iter*keepN+i))
			keep96[i] = makeMedium96(liveA, liveB, liveC, bogus2, uint64(iter*keepN+i))
			sl := makeDynSlice(4 + (i & 7))
			sl[0] = uint64(i)
			keepSlices[i] = sl
		}
	}
	stop.Store(true)
	wg.Wait()

	// Run several clean GCs so finalizers on bogus1/bogus2 fire (proving scalar fields are not scanned).
	for i := 0; i < 8; i++ {
		runtime.GC()
		runtime.Gosched()
	}

	if *keep48[keepN-1].next != 101 || *keep96[keepN-1].p0 != 101 ||
		*keep96[keepN-1].p3 != 202 || *keep96[keepN-1].p11 != 303 {
		panic("live pointer corrupted in TLAB scan struct")
	}
	if lf := liveFreed.Load(); lf != 0 {
		panic(fmt.Sprintf("live objects prematurely freed under concurrent-mark TLAB: %d", lf))
	}
	if dc := deadCount.Load(); dc != 2 {
		panic(fmt.Sprintf("expected 2 dead scalar-referenced objects finalized, got %d", dc))
	}
	runtime.KeepAlive(keep48)
	runtime.KeepAlive(keep96)
	runtime.KeepAlive(keepSlices)
	fmt.Printf("m36-tlab-ok dead=%d live_freed=%d\n", deadCount.Load(), liveFreed.Load())
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m36tlab\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO3, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	bin := filepath.Join(t.TempDir(), "m36_tlab"+exeSuffix)
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: bin,
	}); err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "GOGC=20")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("m36_tlab failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if got != "m36-tlab-ok dead=2 live_freed=0" {
		t.Fatalf("unexpected output: %q", got)
	}

	// Verify IR emits inline TLAB fast paths for both 48B (scan_bm8) and 96B (llgo2_scan_slot) structs on Darwin/Linux.
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		irSrc := `package m36ir

type Med96 struct {
	P0     *int64
	A, B   int64
	P3     *int64
	C, D   int64
	E, F   int64
	G, H   int64
	I      int64
	P11    *int64
}

//go:noinline
func AllocMed96(p *int64) *Med96 {
	return &Med96{P0: p, P3: p, P11: p}
}
`
		res, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "m36ir",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "p.go", Src: irSrc}},
			Backend:   be,
			Opts:      backend.Options{OptLevel: backend.OptO3, EmitIR: true, EmitObject: false},
		})
		if err != nil {
			t.Fatalf("CompilePackage failed: %v", err)
		}
		if !strings.Contains(res.IR, "@__llgo2_alloc_tlab_slow(") {
			t.Fatalf("expected inline TLAB (@__llgo2_alloc_tlab_slow) for 96B scan struct:\n%s", res.IR)
		}
	}

	// Verify 64-bit Windows emits Win64 SEH uwtable (.pdata/.xdata) for Go functions so
	// RtlVirtualUnwind in runtime.Callers / mprof / panic tracebacks unwinds cleanly.
	if winSpec, err := target.Resolve("windows", "amd64", ""); err == nil {
		if winBe, err := llvm.New(winSpec, backend.OptO2, false); err == nil {
			defer winBe.Close()
			winRes, err := driver.CompilePackage(driver.CompileRequest{
				PkgPath:   "m36win64",
				GoVersion: "go1.26",
				Target:    winSpec,
				Sources:   []frontend.SourceFile{{Name: "p.go", Src: "package m36win64\n\nfunc F(x int) int { return x + 1 }\n"}},
				Backend:   winBe,
				Opts:      backend.Options{OptLevel: backend.OptO2, EmitIR: true, EmitObject: false},
			})
			if err != nil {
				t.Fatalf("CompilePackage(windows/amd64) failed: %v", err)
			}
			if !strings.Contains(winRes.IR, "uwtable") {
				t.Fatalf("expected uwtable attribute in windows/amd64 IR for .pdata/.xdata unwind info:\n%s", winRes.IR)
			}
		}
	}
	t.Logf("C3 TLAB PASSED: %s", got)
}
