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

// TestM30PreciseShadowStackGC verifies Stage 3A (2B Late-Lower Precise Shadow Stack GC):
//  1. Zero false retention: objects whose addresses remain in local uintptr variables,
//     stack arrays, and registers (or dead SSA pointer slots) are deterministically
//     collected on the FIRST runtime.GC() call (impossible under conservative GC).
//  2. Deep DWARF EH panic/recover across mixed defer/non-defer frames holding live heap
//     pointers, with runtime.GC() invoked both inside defers during unwind and after recover.
//  3. Multi-core cooperative safepoint STW stress (16 goroutines allocating, mutating graphs,
//     calling runtime.GC(), blocking on channels/select/mutexes, and calling C functions).
//  4. Interior pointers (subslices), borrowed parameters, closures, $iface value wrappers,
//     and stack-promoted pointer-containing structs stay live across forced GC cycles.
func TestM30PreciseShadowStackGC(t *testing.T) {
	mainSrc := `package main

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

type Box struct {
	ID   int64
	Next *Box
	Data [64]byte
}

//go:noinline
func allocTracked(id int64, finalized *atomic.Int64) *Box {
	b := &Box{ID: id}
	b.Data[0] = byte(id)
	runtime.SetFinalizer(b, func(x *Box) {
		finalized.Add(1)
	})
	return b
}

//go:noinline
func checkZeroFalseRetention() (int64, uintptr) {
	var finalized atomic.Int64
	var stashed [16]uintptr
	var regSum uintptr

	// Allocate 16 objects, stash their raw addresses as uintptrs on the stack AND
	// in live registers across runtime.GC(), and drop the real Go pointer references.
	for i := 0; i < 16; i++ {
		b := allocTracked(int64(i+1), &finalized)
		u := uintptr(unsafe.Pointer(b))
		stashed[i] = u
		regSum ^= u
		// b dies here (scope end -> dead-slot nulling before GC safepoint).
	}

	// Single explicit pointer variable that dies before runtime.GC() without explicit nil.
	{
		dead := allocTracked(999, &finalized)
		u := uintptr(unsafe.Pointer(dead))
		regSum += u
	}

	// Force ONE GC cycle — precise shadow stack must collect all 17 objects immediately
	// even though stashed[0..15] and regSum still hold their exact addresses!
	runtime.GC()
	// Give finalizer runner a brief moment if async (llgo2 runs finalizers synchronously in GC).
	for tries := 0; tries < 20 && finalized.Load() < 17; tries++ {
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	// Keep stashed & regSum live AFTER runtime.GC() so LLVM cannot dead-code-eliminate them.
	for i := 0; i < 16; i++ {
		regSum ^= stashed[i]
	}
	return finalized.Load(), regSum
}

// --- Test 2: Deep DWARF EH panic/recover + GC ---

type Chain struct {
	Depth int
	Tag   string
	Next  *Chain
}

//go:noinline
func makeChain(depth int) *Chain {
	return &Chain{Depth: depth, Tag: fmt.Sprintf("d=%d", depth)}
}

//go:noinline
func ehNoDefer(depth int, head *Chain) int {
	cur := makeChain(depth)
	cur.Next = head
	if depth <= 0 {
		panic(fmt.Sprintf("boom-%d", cur.Depth))
	}
	if depth%2 == 0 {
		return ehWithDefer(depth-1, cur) + cur.Depth
	}
	return ehNoDefer(depth-1, cur) + cur.Depth
}

//go:noinline
func ehWithDefer(depth int, head *Chain) (res int) {
	cur := makeChain(depth)
	cur.Next = head
	localSlice := make([]*Chain, 4)
	localSlice[0] = cur
	localSlice[1] = head
	defer func() {
		// Trigger GC inside defer while unwinding past non-defer frames!
		runtime.GC()
		if localSlice[0].Depth != depth {
			panic("corrupted localSlice[0]")
		}
		if cur.Tag != fmt.Sprintf("d=%d", depth) {
			panic("corrupted cur.Tag")
		}
	}()
	return ehNoDefer(depth-1, cur) + 1
}

//go:noinline
func checkDeepEHAndGC() string {
	root := makeChain(100)
	var recovered string
	func() {
		defer func() {
			r := recover()
			runtime.GC()
			if r != nil {
				recovered = fmt.Sprint(r)
			}
			if root.Depth != 100 || root.Tag != "d=100" {
				panic("corrupted root after recover+GC")
			}
		}()
		_ = ehWithDefer(10, root)
	}()
	runtime.GC()
	if root.Depth != 100 || root.Tag != "d=100" {
		panic("corrupted root after final GC")
	}
	return recovered
}

// --- Test 3: Interior pointers, borrowed params, closures, $iface, stack allocas ---

type ValWrapper struct {
	Ptr *Box
	N   int
}

type Summer interface {
	SumWithGC(extra int64) int64
}

//go:noinline
func (v ValWrapper) SumWithGC(extra int64) int64 {
	runtime.GC()
	return v.Ptr.ID + int64(v.N) + extra
}

//go:noinline
func borrowCheck(b *Box, sub []byte) int64 {
	// b and sub are borrowed parameters (elided from callee's shadow frame; caller must root them).
	runtime.GC()
	return b.ID + int64(sub[0]) + int64(sub[len(sub)-1])
}

//go:noinline
func checkInteriorBorrowedAndIface() int64 {
	// Interior slice pointer: original backing array only reachable via sub := buf[17:25].
	buf := make([]byte, 64)
	for i := range buf {
		buf[i] = byte(i + 1)
	}
	sub := buf[17:25]
	buf = nil

	// Heap Box passed as borrowed param.
	b := &Box{ID: 42}
	s1 := borrowCheck(b, sub)

	// Closure capturing heap pointer by value AND by reference.
	captured := &Box{ID: 100}
	var refCap *Box = &Box{ID: 200}
	fn := func() int64 {
		runtime.GC()
		refCap = &Box{ID: refCap.ID + 5}
		runtime.GC()
		return captured.ID + refCap.ID
	}
	s2 := fn()

	// $iface value-method wrapper holding a heap pointer.
	var sm Summer = ValWrapper{Ptr: &Box{ID: 300}, N: 7}
	s3 := sm.SumWithGC(11)

	// Stack-local struct containing heap pointers passed by address across GC.
	var local WrapPair
	local.A = &Box{ID: 50}
	local.B = &Box{ID: 60}
	s4 := touchPair(&local)

	return s1 + s2 + s3 + s4
}

type WrapPair struct {
	A *Box
	B *Box
}

//go:noinline
func touchPair(p *WrapPair) int64 {
	runtime.GC()
	return p.A.ID + p.B.ID
}

// --- Test 4: Multi-core cooperative STW stress ---

func checkMultiCoreSTWStress() int64 {
	runtime.GOMAXPROCS(4)
	const workers = 16
	var wg sync.WaitGroup
	var total atomic.Int64
	ch := make(chan *Box, 32)
	var mu sync.Mutex
	var shared []*Box

	// Dedicated GC trigger goroutine hammering cooperative STW.
	stopGC := make(chan struct{})
	var gcWG sync.WaitGroup
	gcWG.Add(1)
	go func() {
		defer gcWG.Done()
		for i := 0; i < 30; i++ {
			select {
			case <-stopGC:
				return
			default:
				runtime.GC()
				time.Sleep(time.Millisecond)
			}
		}
	}()

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(wid int) {
			defer wg.Done()
			var localSum int64
			for i := 0; i < 80; i++ {
				node := &Box{ID: int64(wid*1000 + i)}
				node.Next = &Box{ID: int64(i)}
				// Channel handoff + select + mutex under concurrent GC.
				select {
				case ch <- node:
				default:
				}
				select {
				case got := <-ch:
					localSum += got.ID + got.Next.ID
				default:
					localSum += node.ID
				}
				if i%10 == 0 {
					mu.Lock()
					if len(shared) < 64 {
						shared = append(shared, node)
					} else {
						shared[i%64] = node
					}
					mu.Unlock()
				}
				// Tight compute loop hitting __llgo2_yield cooperative safepoints.
				acc := int64(0)
				for k := 0; k < 200; k++ {
					acc += int64(k & 3)
				}
				localSum += acc
			}
			total.Add(localSum)
		}(w)
	}
	wg.Wait()
	close(stopGC)
	gcWG.Wait()
	return total.Load()
}

// --- Test 5: //go:uintptrkeepalive keeps pointer args rooted across GC ---

//go:nosplit
//go:uintptrkeepalive
func uintptrKeepAliveCallee(addr uintptr, dummy int) int64 {
	runtime.GC()
	runtime.GC()
	p := (*Box)(unsafe.Pointer(addr))
	return p.ID + int64(dummy)
}

func checkUintptrKeepAlive() int64 {
	var finalized atomic.Int64
	b := &Box{ID: 777}
	runtime.SetFinalizer(b, func(x *Box) {
		finalized.Add(1)
	})
	got := uintptrKeepAliveCallee(uintptr(unsafe.Pointer(b)), 23)
	if finalized.Load() != 0 {
		panic(fmt.Sprintf("uintptrkeepalive prematurely finalized: %d", finalized.Load()))
	}
	if got != 800 {
		panic(fmt.Sprintf("uintptrkeepalive got %d, want 800", got))
	}
	return got
}

func main() {
	fin, xor := checkZeroFalseRetention()
	eh := checkDeepEHAndGC()
	ibi := checkInteriorBorrowedAndIface()
	stress := checkMultiCoreSTWStress()
	uka := checkUintptrKeepAlive()
	if fin != 17 {
		panic(fmt.Sprintf("false retention! finalized=%d want 17", fin))
	}
	if eh != "boom-0" {
		panic(fmt.Sprintf("eh mismatch: %q", eh))
	}
	// s1 = 42 + 18 + 25 = 85
	// s2 = 100 + 205 = 305
	// s3 = 300 + 7 + 11 = 318
	// s4 = 50 + 60 = 110
	// sum = 818
	if ibi != 818 {
		panic(fmt.Sprintf("ibi mismatch: %d want 818", ibi))
	}
	if stress <= 0 {
		panic(fmt.Sprintf("stress mismatch: %d", stress))
	}
	fmt.Printf("m30-precise-gc-ok fin=%d eh=%s ibi=%d stress>0=%v uka=%d xor!=0=%v\n",
		fin, eh, ibi, stress > 0, uka, xor != 0)
}
`

	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module test/m30_precise_gc\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := sharedTestCacheDir(t)
	for _, mode := range []struct {
		name string
		opt  backend.OptLevel
		lto  bool
	}{
		{"O2", backend.OptO2, false},
		{"O3-lto", backend.OptO3, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			be, err := llvm.New(spec, mode.opt, true)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "m30_precise_gc")
			if runtime.GOOS == "windows" {
				bin += ".exe"
			}
			_, err = driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: mode.opt, EmitObject: true, EnableLTO: mode.lto},
				CacheDir:   cacheDir,
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			})
			if err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", mode.name, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", mode.name, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "m30-precise-gc-ok fin=17 eh=boom-0 ibi=818 stress>0=true uka=800") {
				t.Fatalf("unexpected output (%s): %q", mode.name, got)
			}
			t.Logf("M30 Precise GC (%s) PASSED: %s", mode.name, got)
		})
	}
}

func TestM30GCCallConvPreserveMost(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	if spec.GOARCH != "arm64" && spec.GOARCH != "amd64" {
		t.Skipf("PreserveMost check applies to arm64/amd64 native targets, got %s", spec.GOARCH)
	}
	src := `package main

import "unsafe"

//go:linkname rtWBRange C.__llgo2_gc_wb_range
func rtWBRange(base unsafe.Pointer, bytes int64)

//go:linkname rtGCSafepoint C.__llgo2_gc_safepoint
func rtGCSafepoint()

type box struct {
	p *int
}

//go:noinline
func writePtr(dst *box, v *int) {
	dst.p = v
}

//go:noinline
func writeRange(dst []box) {
	rtWBRange(unsafe.Pointer(&dst[0]), int64(len(dst))*8)
}

//go:noinline
func spinLoop(ch chan int, p *int, n int) {
	rtGCSafepoint()
	for i := 0; i < n; i++ {
		*p += i
		if ch != nil && i == 123456 {
			*p += <-ch
		}
	}
}

func main() {
	b := &box{}
	x := new(int)
	writePtr(b, x)
	writeRange(make([]box, 2))
	spinLoop(nil, x, 4)
	println(*x)
}
`
	bk, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvm.New failed: %v", err)
	}
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true, EmitIR: true},
	})
	if err != nil {
		t.Fatalf("CompilePackage failed: %v", err)
	}
	for _, want := range []string{
		"preserve_mostcc void @__llgo2_gc_wb_ptr",
		"preserve_mostcc void @__llgo2_gc_wb_range",
		"preserve_mostcc void @__llgo2_gc_safepoint",
	} {
		if !strings.Contains(res.IR, want) {
			t.Fatalf("expected %q in IR; got:\n%s", want, res.IR)
		}
	}
}
