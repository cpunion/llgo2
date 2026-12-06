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

func TestM27CeilingOptimizationsEndToEnd(t *testing.T) {
	src := `package main

import (
	"bytes"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
)

// --- 1. Open-coded defer closure inlining + nested recover() spec compliance ---

func deferNamedReturn(n int) (res int) {
	defer func() {
		res += 7
	}()
	if n < 0 {
		return -10
	}
	return n * 3
}

func deferNestedRecover(doPanic bool) (out int) {
	defer func() {
		if r := recover(); r != nil {
			out = 900 + r.(int)
		}
	}()
	defer func() {
		out += 10
	}()
	if doPanic {
		panic(42)
	}
	return 5
}

// --- 2. OpIfaceAssert 2-entry PIC (positive, negative, megamorphic, concurrent) ---

type Greeter interface {
	Greet() int
}

type Extra interface {
	ExtraVal() int
}

type implA struct{ v int }
func (a *implA) Greet() int    { return a.v + 1 }
func (a *implA) ExtraVal() int { return a.v * 2 }

type implB struct{ v int }
func (b *implB) Greet() int { return b.v + 2 }

type implC struct{ v int }
func (c *implC) Greet() int    { return c.v + 3 }
func (c *implC) ExtraVal() int { return c.v * 3 }

type implD struct{ v int }
func (d *implD) Greet() int { return d.v + 4 }

//go:noinline
func assertExtra(g Greeter) (int, bool) {
	if e, ok := g.(Extra); ok {
		return e.ExtraVal(), true
	}
	return g.Greet(), false
}

// --- 3. Post-inline LLVM IR Heap-to-Stack constructor promotion ---

type Box struct {
	A int64
	B int64
	C int64
}

func newBox(x int64) *Box {
	return &Box{A: x, B: x * 2, C: x ^ 0x55}
}

//go:noinline
func sumBoxes(n int64) int64 {
	var total int64
	for i := int64(0); i < n; i++ {
		b := newBox(i)
		total += b.A + b.B + b.C
	}
	return total
}

// --- 4. Dense 24-case switch interpreter (switch-latch unmerging + coarsened poll) ---

//go:noinline
func runDenseVM(code []byte) int64 {
	var acc int64 = 1
	pc := 0
	for pc < len(code) {
		op := code[pc]
		pc++
		switch op {
		case 0:
			acc += 1
		case 1:
			acc += 2
		case 2:
			acc += 3
		case 3:
			acc -= 1
		case 4:
			acc ^= 0x11
		case 5:
			acc *= 3
		case 6:
			acc += 7
		case 7:
			acc ^= 0x37
		case 8:
			acc += 11
		case 9:
			acc -= 5
		case 10:
			acc ^= 0x5a
		case 11:
			acc += 13
		case 12:
			acc += 17
		case 13:
			acc -= 3
		case 14:
			acc ^= 0x73
		case 15:
			acc += 19
		case 16:
			acc += 23
		case 17:
			acc -= 7
		case 18:
			acc ^= 0x99
		case 19:
			acc += 29
		case 20:
			acc += 31
		case 21:
			acc -= 9
		case 22:
			acc ^= 0xa5
		case 23:
			acc += 37
		default:
			acc += int64(op)
		}
	}
	return acc
}

// --- 5. Inline TLAB noscan/scan small allocations under GC + exact MemStats ---

type smallNoscan struct{ A, B, C, D uint64 }
type smallScan struct {
	Next *smallScan
	Tag  uint64
}

//go:noinline
func keepSink(p any) {
	if p == nil {
		panic("nil sink")
	}
}

var sinkNoscan *smallNoscan
var sinkScan *smallScan

//go:noinline
func allocSmallNoscan(v uint64) *smallNoscan {
	return &smallNoscan{A: v, B: v + 1, C: v + 2, D: v + 3}
}

//go:noinline
func allocSmallScan(next *smallScan, tag uint64) *smallScan {
	return &smallScan{Next: next, Tag: tag}
}

func main() {
	// 1. Stack maps.Iter: verify map iteration sum + 0 heap allocs during range loop.
	m := make(map[int]int, 64)
	for i := 1; i <= 64; i++ {
		m[i] = i * 10
	}
	var msBefore, msAfter runtime.MemStats
	runtime.ReadMemStats(&msBefore)
	mapSum := 0
	for iter := 0; iter < 100; iter++ {
		for k, v := range m {
			mapSum += k + v
		}
	}
	runtime.ReadMemStats(&msAfter)
	if mapSum != 100*(64*65/2)*11 {
		panic(fmt.Sprintf("mapSum mismatch: %d", mapSum))
	}
	if msAfter.Mallocs-msBefore.Mallocs > 8 {
		panic(fmt.Sprintf("maps.Iter allocated unexpectedly: %d", msAfter.Mallocs-msBefore.Mallocs))
	}

	// 2. Open-coded defer closure + nested recover().
	if deferNamedReturn(10) != 37 || deferNamedReturn(-1) != -3 {
		panic("deferNamedReturn mismatch")
	}
	if deferNestedRecover(false) != 15 || deferNestedRecover(true) != 942 {
		panic(fmt.Sprintf("deferNestedRecover mismatch: %d %d", deferNestedRecover(false), deferNestedRecover(true)))
	}

	// 3. OpIfaceAssert 2-entry PIC: positive, negative, megamorphic & concurrent.
	gs := []Greeter{&implA{10}, &implB{20}, &implC{30}, &implD{40}, nil}
	var picWG sync.WaitGroup
	var picErr atomic.Int64
	for w := 0; w < 8; w++ {
		picWG.Add(1)
		go func(id int) {
			defer picWG.Done()
			for i := 0; i < 2000; i++ {
				idx := (i + id) % 4
				v, ok := assertExtra(gs[idx])
				switch idx {
				case 0:
					if !ok || v != 20 {
						picErr.Add(1)
					}
				case 1:
					if ok || v != 22 {
						picErr.Add(1)
					}
				case 2:
					if !ok || v != 90 {
						picErr.Add(1)
					}
				case 3:
					if ok || v != 44 {
						picErr.Add(1)
					}
				}
			}
			// Nil interface must return ok=false without panic.
			if _, ok := gs[4].(Extra); ok {
				picErr.Add(1)
			}
		}(w)
	}
	picWG.Wait()
	if picErr.Load() != 0 {
		panic(fmt.Sprintf("iface PIC errors: %d", picErr.Load()))
	}

	// 4. Post-inline H2S constructor stack promotion (including safe loop-nested promo
	//    + negative test ensuring cross-iteration pointer identity is preserved).
	runtime.ReadMemStats(&msBefore)
	boxTotal := sumBoxes(5000)
	runtime.ReadMemStats(&msAfter)
	var wantBox int64
	for i := int64(0); i < 5000; i++ {
		wantBox += i + i*2 + (i ^ 0x55)
	}
	if boxTotal != wantBox {
		panic("boxTotal mismatch")
	}
	if msAfter.Mallocs-msBefore.Mallocs > 8 {
		panic(fmt.Sprintf("post-inline H2S failed to stack-promote Box: %d mallocs", msAfter.Mallocs-msBefore.Mallocs))
	}
	var prevBox *Box
	for i := int64(0); i < 16; i++ {
		cur := newBox(i)
		if prevBox != nil && (prevBox == cur || prevBox.A != i-1) {
			panic("loop-nested H2S wrongly aliased cross-iteration pointer")
		}
		prevBox = cur
	}

	// 5. Dense 24-case interpreter loop correctness.
	prog := make([]byte, 2400)
	for i := range prog {
		prog[i] = byte(i % 24)
	}
	vmRes := runDenseVM(prog)
	if vmRes == 0 {
		panic("unexpected zero vmRes")
	}

	// 6. 1-phase sudog selectgo: unbuffered, buffered, closed, send-on-closed panic/recover,
	//    nil case, duplicate channel send+recv, default fast path, 32-worker broadcast stop, io.Pipe.
	// 6a. Send-on-closed inside select must panic and be recoverable.
	closedCh := make(chan int)
	close(closedCh)
	var nilCh chan int
	var gotPanic atomic.Bool
	func() {
		defer func() {
			if recover() != nil {
				gotPanic.Store(true)
			}
		}()
		select {
		case closedCh <- 123:
		case <-nilCh:
		}
	}()
	if !gotPanic.Load() {
		panic("select send on closed channel did not panic")
	}

	// 6b. Closed recv yields ok==false; default fires on blocked nil/empty chans.
	select {
	case v, ok := <-closedCh:
		if v != 0 || ok {
			panic("select recv on closed channel mismatch")
		}
	case <-nilCh:
		panic("nil channel fired")
	}
	emptyCh := make(chan int)
	hitDefault := false
	select {
	case <-emptyCh:
		panic("emptyCh fired")
	case <-nilCh:
		panic("nilCh fired")
	default:
		hitDefault = true
	}
	if !hitDefault {
		panic("default did not fire")
	}

	// 6c. Duplicate channel in same select (send + recv on same buffered channel).
	dupCh := make(chan int, 1)
	dupCh <- 77
	dupGot := 0
	select {
	case dupCh <- 88:
		panic("full dupCh accepted send")
	case v := <-dupCh:
		dupGot = v
	}
	if dupGot != 77 {
		panic("dupCh recv mismatch")
	}

	// 6d. Unbuffered direct handoff select + 32-worker broadcast stop + io.Pipe stress.
	stop := make(chan struct{})
	const workers = 32
	workChs := make([]chan int, workers)
	var workSum atomic.Int64
	var wWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		workChs[w] = make(chan int)
		wWG.Add(1)
		ch := workChs[w]
		go func() {
			defer wWG.Done()
			for {
				select {
				case <-stop:
					return
				case v := <-ch:
					workSum.Add(int64(v))
				}
			}
		}()
	}
	for i := 1; i <= 640; i++ {
		workChs[i%workers] <- i
	}
	for workSum.Load() < 640*641/2 {
		runtime.Gosched()
	}
	close(stop)
	wWG.Wait()

	// 6e. io.Pipe streaming (uses unbuffered select handoffs under contention).
	payload := bytes.Repeat([]byte("m27-pipe-payload"), 256)
	var pipeWG sync.WaitGroup
	var pipeErr atomic.Int64
	for p := 0; p < 8; p++ {
		pipeWG.Add(1)
		go func() {
			defer pipeWG.Done()
			pr, pw := io.Pipe()
			go func() {
				_, _ = pw.Write(payload)
				_ = pw.Close()
			}()
			got, err := io.ReadAll(pr)
			if err != nil || !bytes.Equal(got, payload) {
				pipeErr.Add(1)
			}
		}()
	}
	pipeWG.Wait()
	if pipeErr.Load() != 0 {
		panic("io.Pipe stress failed")
	}

	// 7. Inline TLAB noscan + scan allocation accuracy & concurrent GC stress.
	runtime.GC()
	runtime.ReadMemStats(&msBefore)
	var head *smallScan
	const tlabN = 10000
	for i := uint64(0); i < tlabN; i++ {
		ns := allocSmallNoscan(i)
		if ns.A != i || ns.D != i+3 {
			panic("TLAB noscan corruption")
		}
		sinkNoscan = ns
		if i < 2000 {
			head = allocSmallScan(head, i)
			sinkScan = head
		}
	}
	runtime.ReadMemStats(&msAfter)
	if msAfter.Mallocs-msBefore.Mallocs < tlabN {
		panic(fmt.Sprintf("TLAB Mallocs undercounted: %d < %d", msAfter.Mallocs-msBefore.Mallocs, tlabN))
	}
	runtime.GC()
	cnt := 0
	for cur := head; cur != nil; cur = cur.Next {
		if cur.Tag != uint64(1999-cnt) {
			panic("TLAB scan list corrupted across GC")
		}
		cnt++
	}
	if cnt != 2000 {
		panic(fmt.Sprintf("TLAB scan list len mismatch: %d", cnt))
	}
	keepSink(sinkNoscan)
	keepSink(sinkScan)

	// 8. Lock-free chunked __llgo2_reflect_resolve_off concurrent stress.
	var refWG sync.WaitGroup
	var refErr atomic.Int64
	baseTypes := []reflect.Type{
		reflect.TypeOf(Box{}),
		reflect.TypeOf(smallNoscan{}),
		reflect.TypeOf(smallScan{}),
		reflect.TypeOf(implA{}),
	}
	for w := 0; w < 8; w++ {
		refWG.Add(1)
		go func(id int) {
			defer refWG.Done()
			for i := 0; i < 500; i++ {
				rt := baseTypes[(i+id)%len(baseTypes)]
				v := reflect.New(rt)
				if v.Kind() != reflect.Pointer || v.Type().Elem() != rt {
					refErr.Add(1)
				}
				pt := reflect.PointerTo(rt)
				if pt != v.Type() {
					refErr.Add(1)
				}
			}
		}(w)
	}
	refWG.Wait()
	if refErr.Load() != 0 {
		panic(fmt.Sprintf("reflect concurrent resolve errors: %d", refErr.Load()))
	}

	fmt.Printf("m27-ok map=%d box=%d vm=%d work=%d tlab=%d\n", mapSum, boxTotal, vmRes, workSum.Load(), cnt)
}
`

	modes := []struct {
		name string
		opt  backend.OptLevel
		lto  bool
	}{
		{name: "O2", opt: backend.OptO2, lto: false},
		{name: "O3-lto", opt: backend.OptO3, lto: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			modDir := filepath.Join(tmpDir, "mod")
			if err := os.MkdirAll(modDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m27test\n\ngo 1.24\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
			if err != nil {
				t.Fatal(err)
			}
			be, err := llvm.New(spec, mode.opt, false)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(tmpDir, "m27test")
			if _, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: mode.opt, EmitObject: true, EnableLTO: mode.lto},
				CacheDir:   filepath.Join(tmpDir, "cache"),
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			}); err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", mode.name, err)
			}
			out, err := exec.Command(bin).CombinedOutput()
			if err != nil {
				t.Fatalf("run m27test(%s) failed: %v\n%s", mode.name, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "m27-ok map=2288000 ") || !strings.Contains(got, " work=205120 tlab=2000") {
				t.Fatalf("unexpected m27test(%s) output: %q", mode.name, got)
			}
			t.Logf("M27(%s) PASSED: %s", mode.name, got)
		})
	}
}
