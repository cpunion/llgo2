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
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM33BeforeForkConcurrentGCStress verifies P0-1:
// Concurrent os/exec forks combined with aggressive background GC STW cycles
// must never AB-BA deadlock between __llgo2_gc_before_fork (holding gc_hard_lock)
// and gc_stw_enter (publishing g_gc_stw_active and marking in-C Ms).
func TestM33BeforeForkConcurrentGCStress(t *testing.T) {
	src := `package main

import (
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

func main() {
	runtime.GOMAXPROCS(4)
	var stop atomic.Bool
	var gcCycles atomic.Int64
	var wg sync.WaitGroup

	// 2 background alloc + GC pressure goroutines forcing continuous STW1/STW2 cycles.
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sink := make([][]byte, 32)
			for i := 0; !stop.Load(); i++ {
				b := make([]byte, 8192+(i&7)*1024)
				b[0] = byte(id + i)
				sink[i&31] = b
				if i&15 == 15 {
					runtime.GC()
					gcCycles.Add(1)
				}
			}
			runtime.KeepAlive(sink)
		}(g)
	}

	// 4 concurrent fork/exec workers running real child processes.
	const workers = 4
	const iters = 10
	var execWg sync.WaitGroup
	var errCount atomic.Int64
	for w := 0; w < workers; w++ {
		execWg.Add(1)
		go func(wid int) {
			defer execWg.Done()
			for i := 0; i < iters; i++ {
				var cmd *exec.Cmd
				if runtime.GOOS == "windows" {
					cmd = exec.Command("cmd", "/c", "echo", "fork-ok")
				} else {
					cmd = exec.Command("/bin/echo", "fork-ok")
				}
				out, err := cmd.Output()
				if err != nil || strings.TrimSpace(string(out)) != "fork-ok" {
					errCount.Add(1)
					fmt.Printf("worker %d iter %d err=%v out=%q\n", wid, i, err, string(out))
				}
			}
		}(w)
	}
	execWg.Wait()
	stop.Store(true)
	wg.Wait()
	if errCount.Load() != 0 {
		panic("exec failed during concurrent GC stress")
	}
	fmt.Printf("fork-gc-stress-ok forks=%d gcs=%d\n", workers*iters, gcCycles.Load())
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m33forkstress\n\ngo 1.24\n"), 0o644); err != nil {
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
	bin := filepath.Join(t.TempDir(), "m33_fork_stress"+exeSuffix)
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.WaitDelay = 3 * time.Second
	cmd.Env = append(os.Environ(), "GOGC=20", "LLGO2_STRICT_CORO=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("m33_fork_stress TIMED OUT (BeforeFork vs GC STW deadlock!): %s", string(out))
	}
	if err != nil {
		t.Fatalf("m33_fork_stress failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "fork-gc-stress-ok forks=40 ") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("P0-1 stress PASSED: %s", got)
}

// TestM33ExactGCScanLargeAndTypedSlices verifies P1-2:
//  1. Structs with ptrdata > 512 B use exact GCBYTE bitmaps (live pointers past 512 B
//     are retained; dead pointer bit-patterns stored in scalar fields past 512 B are NOT retained).
//  2. Boxed >512 B structs in interfaces use exact GCBYTE bitmaps.
//  3. Slices of mixed pointer+scalar structs (small, medium, large, append, append-slice,
//     reflect.MakeSlice) use exact REPEAT / packed bitmaps.
//  4. Noscan slices (make([]uint64, N)) are allocated in noscan spans (never conservatively scanned).
func TestM33ExactGCScanLargeAndTypedSlices(t *testing.T) {
	src := `package main

import (
	"fmt"
	"reflect"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"
)

type Leaf struct {
	ID   int64
	Pad  [3]uint64
}

type BigObj struct {
	Pad0 [128]uint64 // 1024 bytes scalar prefix (> 512 B!)
	PtrA *Leaf       // offset 1024
	Pad1 [128]uint64 // 1024 bytes scalar middle
	PtrB *Leaf       // offset 2056
	Tail [64]uint64  // 512 bytes scalar tail
}

type MixedElem struct {
	P    *Leaf
	Data [15]uint64 // 120 B scalar per 128 B element
}

//go:noinline
func makeDeadLeafAddr(collected *atomic.Int32) uintptr {
	x := &Leaf{ID: 9999}
	runtime.SetFinalizer(x, func(*Leaf) {
		collected.Add(1)
	})
	return uintptr(unsafe.Pointer(x))
}

func waitFinalizers(counter *atomic.Int32, want int32) bool {
	for i := 0; i < 40; i++ {
		runtime.GC()
		if counter.Load() >= want {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return counter.Load() >= want
}

//go:noinline
func allocBigObj(a, b *Leaf, deadAddr uintptr) *BigObj {
	obj := new(BigObj)
	obj.PtrA = a
	obj.PtrB = b
	obj.Pad0[10] = uint64(deadAddr)
	obj.Pad1[20] = uint64(deadAddr) // > 512 B scalar slot!
	obj.Tail[5] = uint64(deadAddr)
	return obj
}

//go:noinline
func boxBigObj(a, b *Leaf, deadAddr uintptr) any {
	var v BigObj
	v.PtrA = a
	v.PtrB = b
	v.Pad1[33] = uint64(deadAddr)
	return v
}

func main() {
	var liveCollected atomic.Int32
	var deadCollected atomic.Int32

	// 1. >512 B heap struct (exact GCBYTE bitmap)
	liveA := &Leaf{ID: 111}
	liveB := &Leaf{ID: 222}
	runtime.SetFinalizer(liveA, func(*Leaf) { liveCollected.Add(1) })
	runtime.SetFinalizer(liveB, func(*Leaf) { liveCollected.Add(1) })
	big := allocBigObj(liveA, liveB, makeDeadLeafAddr(&deadCollected))
	liveA, liveB = nil, nil

	// 2. Boxed >512 B struct inside interface
	liveBoxA := &Leaf{ID: 333}
	liveBoxB := &Leaf{ID: 444}
	runtime.SetFinalizer(liveBoxA, func(*Leaf) { liveCollected.Add(1) })
	runtime.SetFinalizer(liveBoxB, func(*Leaf) { liveCollected.Add(1) })
	boxed := boxBigObj(liveBoxA, liveBoxB, makeDeadLeafAddr(&deadCollected))
	liveBoxA, liveBoxB = nil, nil

	// 3. Large typed slice (> 4 KiB, LLGO2_SCAN_KIND_REPEAT) via make
	mixedLarge := make([]MixedElem, 64) // 8192 B
	liveSlice1 := &Leaf{ID: 555}
	runtime.SetFinalizer(liveSlice1, func(*Leaf) { liveCollected.Add(1) })
	mixedLarge[63].P = liveSlice1
	mixedLarge[40].Data[7] = uint64(makeDeadLeafAddr(&deadCollected))
	liveSlice1 = nil

	// 4. Medium typed slice (~1 KiB, small span sc>=19, LLGO2_SCAN_KIND_REPEAT) via append growth
	var mixedGrow []MixedElem
	deadGrow := makeDeadLeafAddr(&deadCollected)
	liveSlice2 := &Leaf{ID: 666}
	runtime.SetFinalizer(liveSlice2, func(*Leaf) { liveCollected.Add(1) })
	for i := 0; i < 10; i++ {
		var el MixedElem
		el.Data[3] = uint64(deadGrow)
		if i == 9 {
			el.P = liveSlice2
		}
		mixedGrow = append(mixedGrow, el)
	}
	deadGrow = 0
	liveSlice2 = nil

	// 5. Typed slice via reflect.MakeSlice (__llgo2_alloc_gc_typed)
	rv := reflect.MakeSlice(reflect.TypeOf([]MixedElem(nil)), 48, 48)
	refSlice := rv.Interface().([]MixedElem)
	liveRef := &Leaf{ID: 777}
	runtime.SetFinalizer(liveRef, func(*Leaf) { liveCollected.Add(1) })
	refSlice[47].P = liveRef
	refSlice[12].Data[9] = uint64(makeDeadLeafAddr(&deadCollected))
	liveRef = nil

	// 6. Noscan slice make([]uint64, 1024) must NOT conservatively retain dead pointers
	u64s := make([]uint64, 1024)
	u64s[500] = uint64(makeDeadLeafAddr(&deadCollected))

	if !waitFinalizers(&deadCollected, 6) {
		panic(fmt.Sprintf("expected all 6 scalar-embedded dead leaves collected, got %d", deadCollected.Load()))
	}
	if liveCollected.Load() != 0 {
		panic(fmt.Sprintf("live leaf prematurely collected: %d", liveCollected.Load()))
	}
	if big.PtrA.ID != 111 || big.PtrB.ID != 222 {
		panic("big struct live pointers corrupted")
	}
	bv := boxed.(BigObj)
	if bv.PtrA.ID != 333 || bv.PtrB.ID != 444 {
		panic("boxed big struct live pointers corrupted")
	}
	if mixedLarge[63].P.ID != 555 || mixedGrow[9].P.ID != 666 || refSlice[47].P.ID != 777 {
		panic("typed slice live pointers corrupted")
	}
	runtime.KeepAlive(big)
	runtime.KeepAlive(boxed)
	runtime.KeepAlive(mixedLarge)
	runtime.KeepAlive(mixedGrow)
	runtime.KeepAlive(refSlice)
	runtime.KeepAlive(u64s)
	fmt.Printf("exact-gc-ok dead=%d live_freed=%d\n", deadCollected.Load(), liveCollected.Load())
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m33exactgc\n\ngo 1.24\n"), 0o644); err != nil {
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
	bin := filepath.Join(t.TempDir(), "m33_exact_gc"+exeSuffix)
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		t.Fatalf("m33_exact_gc failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if got != "exact-gc-ok dead=6 live_freed=0" {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("P1-2 exact GC precision PASSED: %s", got)
}

// TestM33CodegenTLSAndExactAllocIR verifies P1-1 & P1-2 codegen invariants in LLVM IR:
//   - Write barriers inside functions with GC shadow frames upgrade to @__llgo2_gc_wb_ptr_tls
//     (zero per-WB TLS lookup).
//   - Inline TLAB loads of @__llgo2_tls_mc are non-volatile (allowing LICM hoisting).
//   - >512 B struct heap allocation emits @__llgo2_alloc_gc_ext with exact gcdata.
//   - Noscan make([]uint64, n) passes negative -8 to @__llgo2_slice_make_data.
//   - Mixed pointer+scalar make([]Mixed, n) emits @__llgo2_slice_make_data_typed.
func TestM33CodegenTLSAndExactAllocIR(t *testing.T) {
	src := `package m33ir

type Node struct {
	Next *Node
	Val  int64
}

type BigStruct struct {
	Pad [128]uint64
	P   *Node
}

type Mixed struct {
	P    *Node
	Data [8]uint64
}

//go:noinline
func CoroMultiWrite(ch chan int, a, b, c *Node, flag bool) *Node {
	a.Next = b
	v := <-ch
	if flag {
		b.Next = c
	} else {
		c.Next = a
	}
	if v > 0 {
		ch <- v
	}
	a.Next = c
	return a
}

//go:noinline
func AllocLoop(n int) *Node {
	var head *Node
	for i := 0; i < n; i++ {
		nd := &Node{Next: head, Val: int64(i)}
		head = nd
	}
	return head
}

//go:noinline
func AllocBig(p *Node) *BigStruct {
	return &BigStruct{P: p}
}

//go:noinline
func MakeNoscanSlice(n int) []uint64 {
	return make([]uint64, n)
}

//go:noinline
func MakeMixedSlice(n int) []Mixed {
	return make([]Mixed, n)
}
`
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "m33ir",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "m33ir.go", Src: src}},
		Backend:   be,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitIR: true, EmitObject: false},
	})
	if err != nil {
		t.Fatalf("CompilePackage failed: %v", err)
	}
	ir := res.IR
	if len(ir) == 0 {
		t.Fatalf("expected non-empty LLVM IR")
	}
	if !strings.Contains(ir, "@__llgo2_gc_wb_ptr_tls(") {
		t.Fatalf("expected @__llgo2_gc_wb_ptr_tls in IR:\n%s", ir)
	}
	if strings.Contains(ir, "load volatile ptr, ptr @__llgo2_tls_mc") {
		t.Fatalf("expected non-volatile @__llgo2_tls_mc load in TLAB fast path, found volatile load")
	}
	if !strings.Contains(ir, "@__llgo2_alloc_gc_ext(") {
		t.Fatalf("expected @__llgo2_alloc_gc_ext for >512 B BigStruct")
	}
	if !strings.Contains(ir, "@__llgo2_slice_make_data(i64 -8,") {
		t.Fatalf("expected negative elem_size (-8) noscan call to @__llgo2_slice_make_data for []uint64")
	}
	if !strings.Contains(ir, "@__llgo2_slice_make_data_typed(") {
		t.Fatalf("expected @__llgo2_slice_make_data_typed for []Mixed")
	}
	// Verify function-level TLS hoisting: CoroMultiWrite has 2 channel ops + 3 WBs across
	// branches, yet must emit <= 1 call to @__llgo2_tls_ptr() per function body.
	for _, fnChunk := range strings.Split(ir, "\ndefine ")[1:] {
		fnBody := fnChunk
		if endIdx := strings.Index(fnBody, "\n}\n"); endIdx >= 0 {
			fnBody = fnBody[:endIdx+2]
		}
		if strings.Contains(fnBody, "CoroMultiWrite") {
			cnt := strings.Count(fnBody, "@__llgo2_tls_ptr()")
			if cnt > 1 {
				t.Fatalf("CoroMultiWrite emitted %d calls to @__llgo2_tls_ptr(), expected <= 1:\ndefine %s", cnt, fnBody)
			}
		}
	}
	t.Logf("P1-1 & P1-2 IR verification PASSED (%d bytes IR)", len(ir))
}
