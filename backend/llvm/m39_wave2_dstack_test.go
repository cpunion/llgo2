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

// TestM39Wave2DStackAndEscape verifies Wave 2 end-to-end under both -O0 and -O3:
//   - Per-G LIFO data side-stack (llgo2_dstack) eliminates GC heap allocations for
//     non-escaping rule2 locals and .env closures passed to suspending callees
//     (testing.AllocsPerRun == 0 on the synchronous fast path).
//   - Exact 64-bit GC bitmap scanning keeps heap objects reachable ONLY through
//     dstack slots alive across channel suspend/resume, GOMAXPROCS=4 thread
//     migration, and forced runtime.GC() sweeps while parked.
//   - Multi-chunk dstack overflow (>4 KiB via deep recursion) + hysteresis pop
//     and 20,000-iteration loop-body .env reuse keep memory bounded and zero-alloc.
//   - Panic/recover inside nested $coro + dstack functions (both synchronous panic
//     and panic AFTER channel suspend/resume across threads) unwinds dstack cleanly
//     while keeping outer dstack frames intact for outer defers.
//   - runtime.Goexit() inside a nested multi-chunk dstack coroutine cleans up all chunks.
//   - Zero-sized types boxed into interfaces (context.Background(), struct{}{})
//     allocate 0 times on the GC heap.
//   - sync.WaitGroup.Go inside a loop properly escapes closure environments across
//     goroutines outliving the spawning function (StmtGo escape soundness).
func TestM39Wave2DStackAndEscape(t *testing.T) {
	src := `package main

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"testing"
)

type cleanupGuard struct {
	panicked any
	runs     int
}

//go:noinline
func (g *cleanupGuard) capturePanic() {
	if p := recover(); p != nil && g.panicked == nil {
		g.panicked = p
	}
}

//go:noinline
func (g *cleanupGuard) run(fn func()) {
	defer g.capturePanic()
	g.runs++
	fn()
}

type payload struct {
	tag int
	ref *int
	msg string
}

//go:noinline
func suspendAndCheck(ch chan int, p *payload, doBlock bool) int {
	if doBlock {
		v := <-ch
		p.tag += v
	}
	return p.tag + *p.ref + len(p.msg)
}

// Non-escaping rule2 local struct & closure passed to suspending callees.
// Must perform 0 GC heap allocations on the synchronous fast path and survive
// suspend/resume + runtime.GC() across threads when doBlock == true.
//go:noinline
func dstackCaller(ch chan int, base int, doBlock bool, heapPtr *int) int {
	var guard cleanupGuard
	var p payload
	p.tag = base
	p.ref = heapPtr
	p.msg = "dstack-ok"
	acc := 0
	guard.run(func() {
		acc += suspendAndCheck(ch, &p, doBlock)
	})
	if guard.panicked != nil || guard.runs != 1 {
		panic("unexpected guard state")
	}
	return acc
}

// Multi-chunk recursion (> 4 KiB) with pointers stored in dstack slots.
type chunkNode struct {
	depth int
	ref   *int
	pad   [5]int64
}

//go:noinline
func touchNode(ch chan int, n *chunkNode, doBlock bool) int {
	if doBlock {
		n.depth += <-ch
	}
	return n.depth + *n.ref
}

//go:noinline
func deepRecurseDStack(ch chan int, depth int, doBlock bool) int {
	if depth <= 0 {
		if doBlock {
			runtime.GC()
		}
		return 0
	}
	v := new(int)
	*v = depth
	node := chunkNode{depth: depth, ref: v}
	// Drop stack ref to v; only dstack node.ref keeps *v alive across recursion + GC!
	v = nil
	sub := deepRecurseDStack(ch, depth-1, doBlock)
	got := touchNode(ch, &node, doBlock && depth == 1)
	if *node.ref != depth {
		panic(fmt.Sprintf("GC corrupted dstack ptr at depth %d: got %d", depth, *node.ref))
	}
	return sub + got
}

// Loop-body .env reuse: must allocate 0 times on GC heap and zero-init each iter.
//go:noinline
func loopDStackReuse(ch chan int, n int) int {
	var guard cleanupGuard
	sum := 0
	for i := 0; i < n; i++ {
		x := i
		guard.run(func() {
			if false {
				<-ch
			}
			sum += x
		})
	}
	return sum
}

// Panic/recover across nested $coro + dstack frames, both sync AND after resume!
//go:noinline
func innerMaySuspendPanic(ch chan int, doBlock bool, doPanic bool) {
	var guard cleanupGuard
	p := payload{tag: 77, ref: new(int), msg: "inner"}
	*p.ref = 3
	guard.run(func() {
		_ = suspendAndCheck(ch, &p, doBlock)
		if doPanic {
			panic("boom-dstack")
		}
	})
	if guard.panicked != nil {
		// Re-panic so outer defer must unwind inner's + middle's dstack frames!
		panic(guard.panicked)
	}
}

//go:noinline
func outerRecoverDStack(ch chan int, doBlock bool, doPanic bool) (recovered any, outerOK bool) {
	outerVal := new(int)
	*outerVal = 999
	outerP := payload{tag: 100, ref: outerVal, msg: "outer"}
	outerVal = nil
	defer func() {
		recovered = recover()
		// Outer dstack frame MUST still be alive & intact during outer defer!
		outerOK = (outerP.tag == 100 && outerP.ref != nil && *outerP.ref == 999 && outerP.msg == "outer")
	}()
	// Force outerP onto dstack via a suspending call before calling inner.
	_ = suspendAndCheck(ch, &outerP, false)
	innerMaySuspendPanic(ch, doBlock, doPanic)
	return nil, true
}

// Also test a $coro with defer but NO local dstack frame of its own calling a
// dstack-using child that suspends, resumes, and then panics.
//go:noinline
func outerDeferNoLocalDStack(ch chan int) (got any) {
	defer func() {
		got = recover()
	}()
	innerMaySuspendPanic(ch, true, true)
	return nil
}

// runtime.Goexit() from inside a deep multi-chunk dstack coroutine.
//go:noinline
func goexitInDStack(ch chan int, depth int) {
	if depth <= 0 {
		<-ch
		runtime.Goexit()
	}
	v := new(int)
	*v = depth
	node := chunkNode{depth: depth, ref: v}
	goexitInDStack(ch, depth-1)
	_ = touchNode(ch, &node, false)
}

type emptyMarker struct{}

//go:noinline
func boxZeroSized() (context.Context, any) {
	var m emptyMarker
	return context.Background(), m
}

// Regression test for StmtGo escape soundness (sync.WaitGroup.Go in a loop).
func spawnWorkersWaitGroupGo() {
	const N = 8
	chans := make([]chan int, N)
	for i := range chans {
		chans[i] = make(chan int, 1)
	}
	start := func() *sync.WaitGroup {
		var wg sync.WaitGroup
		for i, ch := range chans {
			idx := i
			c := ch
			wg.Go(func() {
				runtime.GC()
				c <- idx*10 + 1
			})
		}
		return &wg
	}
	wg := start()
	runtime.GC()
	wg.Wait()
	for i, ch := range chans {
		got := <-ch
		if got != i*10+1 {
			panic(fmt.Sprintf("WaitGroup.Go worker %d got %d", i, got))
		}
	}
}

func main() {
	runtime.GOMAXPROCS(4)

	// 1. Sync fast path: 0 heap allocations for rule2 local struct + .env closure.
	ch := make(chan int, 1)
	hp := new(int)
	*hp = 42
	if got := dstackCaller(ch, 10, false, hp); got != 10+42+len("dstack-ok") {
		panic(fmt.Sprintf("sync dstackCaller wrong: %d", got))
	}
	if allocs := testing.AllocsPerRun(50, func() {
		_ = dstackCaller(ch, 10, false, hp)
	}); allocs != 0 {
		panic(fmt.Sprintf("dstackCaller sync path allocated %.1f times, want 0", allocs))
	}

	// 2. Actual suspend/resume across GOMAXPROCS=4 + forced runtime.GC() while parked.
	const nWorkers = 16
	var wg sync.WaitGroup
	for w := 0; w < nWorkers; w++ {
		wg.Add(1)
		id := w
		go func() {
			defer wg.Done()
			c := make(chan int)
			done := make(chan int, 1)
			go func() {
				p := new(int)
				*p = id + 100
				// Pass p only into dstackCaller; no other reference exists!
				done <- dstackCaller(c, id, true, p)
			}()
			runtime.Gosched()
			runtime.GC()
			runtime.GC()
			c <- 5
			got := <-done
			want := (id + 5) + (id + 100) + len("dstack-ok")
			if got != want {
				panic(fmt.Sprintf("async dstackCaller worker %d got %d want %d", id, got, want))
			}
		}()
	}
	wg.Wait()

	// 3. Multi-chunk dstack overflow (depth=140 -> >10 KiB) + GC + suspend.
	{
		c := make(chan int)
		done := make(chan int, 1)
		go func() {
			done <- deepRecurseDStack(c, 140, true)
		}()
		runtime.Gosched()
		runtime.GC()
		c <- 1000
		got := <-done
		// Sum of 2*k for k=1..140 is 140*141 = 19740, plus 1000 at depth 1.
		if got != 140*141+1000 {
			panic(fmt.Sprintf("deepRecurseDStack got %d want %d", got, 140*141+1000))
		}
	}

	// 4. Loop-body .env reuse: 0 heap allocs across 20,000 iterations.
	if got := loopDStackReuse(ch, 100); got != 4950 {
		panic(fmt.Sprintf("loopDStackReuse wrong: %d", got))
	}
	if allocs := testing.AllocsPerRun(5, func() {
		if s := loopDStackReuse(ch, 4000); s != 4000*3999/2 {
			panic("bad loop sum")
		}
	}); allocs != 0 {
		panic(fmt.Sprintf("loopDStackReuse allocated %.1f times, want 0", allocs))
	}

	// 5. Panic & recover: sync panic AND panic after suspend/resume across threads.
	if rec, ok := outerRecoverDStack(ch, false, true); rec != "boom-dstack" || !ok {
		panic(fmt.Sprintf("sync panic/recover failed: rec=%v ok=%v", rec, ok))
	}
	{
		c := make(chan int)
		resCh := make(chan bool, 1)
		go func() {
			rec, ok := outerRecoverDStack(c, true, true)
			resCh <- (rec == "boom-dstack" && ok)
		}()
		runtime.Gosched()
		runtime.GC()
		c <- 1
		if !<-resCh {
			panic("async suspend+resume panic/recover failed")
		}
	}
	{
		c := make(chan int)
		resCh := make(chan any, 1)
		go func() {
			resCh <- outerDeferNoLocalDStack(c)
		}()
		runtime.Gosched()
		runtime.GC()
		c <- 1
		if got := <-resCh; got != "boom-dstack" {
			panic(fmt.Sprintf("outerDeferNoLocalDStack got %v", got))
		}
	}

	// 6. runtime.Goexit() from multi-chunk dstack coroutine.
	{
		c := make(chan int)
		done := make(chan struct{})
		go func() {
			defer close(done)
			goexitInDStack(c, 120)
		}()
		runtime.Gosched()
		c <- 1
		<-done
	}

	// 7. Zero-sized interface boxing allocates 0 times.
	if allocs := testing.AllocsPerRun(50, func() {
		ctx, m := boxZeroSized()
		if ctx == nil || m == nil {
			panic("nil box")
		}
	}); allocs != 0 {
		panic(fmt.Sprintf("boxZeroSized allocated %.1f times, want 0", allocs))
	}

	// 8. StmtGo escape soundness (sync.WaitGroup.Go in loop).
	spawnWorkersWaitGroupGo()

	fmt.Println("m39-wave2-ok")
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m39wave2\n\ngo 1.25\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}

	for _, tc := range []struct {
		name string
		opt  backend.OptLevel
	}{
		{"O0", backend.OptO0},
		{"O3", backend.OptO3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be, err := llvm.New(spec, tc.opt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()

			bin := filepath.Join(t.TempDir(), "m39_wave2_"+tc.name+exeSuffix)
			if _, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: tc.opt, EmitObject: true},
				CacheDir:   sharedTestCacheDir(t),
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			}); err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", tc.name, err)
			}

			cmd := exec.Command(bin)
			cmd.Env = append(os.Environ(), "LLGO2_STRICT_CORO=1")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", tc.name, err, string(out))
			}
			if !strings.Contains(string(out), "m39-wave2-ok") {
				t.Fatalf("run(%s) unexpected output:\n%s", tc.name, string(out))
			}
		})
	}
}
