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

func TestM43Wave6PerfAndCorrectness(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	buildAndRun := func(t *testing.T, name, modName, src string, opt backend.OptLevel) string {
		t.Helper()
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module "+modName+"\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, opt, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		outBin := filepath.Join(t.TempDir(), name+".bin")
		if runtime.GOOS == "windows" {
			outBin += ".exe"
		}
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: opt, EmitObject: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: outBin,
		}); err != nil {
			t.Fatalf("BuildModule(%s) failed: %v", name, err)
		}
		out, err := exec.Command(outBin).CombinedOutput()
		if err != nil {
			t.Fatalf("Run(%s) failed: %v\noutput:\n%s", name, err, string(out))
		}
		return string(out)
	}

	t.Run("switch_fold_and_iface_eq", func(t *testing.T) {
		const src = `package main

import (
	"errors"
	"fmt"
	"math"
	"unsafe"
)

//go:noinline
func evalMultiSwitch(op int) int {
	acc := 0
	switch op {
	case -2, -1:
		acc = 500 + op
	case 1, 2, 3:
		acc = 10 + op
	case 4, 5:
		acc = 20 + op
	case 6, 7, 8, 9:
		acc = 30 + op
	case 10:
		acc = 100
	case 11, 12:
		acc = 200 + op
	default:
		acc = -op
	}
	return acc
}

type node struct{ id int }
type pair struct{ a, b int }

//go:noinline
func eqAny(a, b any) bool { return a == b }

//go:noinline
func neqAny(a, b any) bool { return a != b }

//go:noinline
func eqErr(a, b error) bool { return a == b }

//go:noinline
func neqErr(a, b error) bool { return a != b }

func main() {
	// 1. Multi-value constant-int switch (folded to single SwitchInst).
	want := map[int]int{
		-2: 498, -1: 499,
		0: 0, 1: 11, 2: 12, 3: 13, 4: 24, 5: 25,
		6: 36, 7: 37, 8: 38, 9: 39, 10: 100, 11: 211, 12: 212, 13: -13, -5: 5,
	}
	for k, w := range want {
		if g := evalMultiSwitch(k); g != w {
			panic(fmt.Sprintf("switch(%d)=%d want %d", k, g, w))
		}
	}

	// 2. any == any / error == error inline pointer/chan/unsafe.Pointer fast path.
	n1 := &node{id: 1}
	n2 := &node{id: 1}
	ch1 := make(chan int)
	ch2 := make(chan int)
	up1 := unsafe.Pointer(n1)
	up2 := unsafe.Pointer(n2)
	var nilAny any
	var nilNode *node
	if !eqAny(nilAny, nil) || neqAny(nilAny, nil) {
		panic("nil == nil")
	}
	if eqAny(nilAny, any(nilNode)) || !neqAny(nilAny, any(nilNode)) {
		panic("nil == typed-nil")
	}
	if !eqAny(n1, n1) || neqAny(n1, n1) {
		panic("same ptr")
	}
	if eqAny(n1, n2) || !neqAny(n1, n2) {
		panic("diff ptr")
	}
	if !eqAny(ch1, ch1) || eqAny(ch1, ch2) {
		panic("chan eq")
	}
	if !eqAny(up1, up1) || eqAny(up1, up2) {
		panic("unsafe.Pointer eq")
	}
	if eqAny(n1, ch1) || eqAny(n1, up1) {
		panic("diff types")
	}
	if !eqAny(pair{1, 2}, pair{1, 2}) || eqAny(pair{1, 2}, pair{1, 3}) {
		panic("struct value eq")
	}
	nan := math.NaN()
	if eqAny(nan, nan) || !neqAny(nan, nan) {
		panic("NaN eq")
	}

	// Uncomparable dynamic type in any == any MUST panic!
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		var s1 any = []int{1, 2}
		var s2 any = []int{1, 2}
		_ = eqAny(s1, s2)
	}()
	if !panicked {
		panic("slice any == any did not panic")
	}

	// error == error fast path (*errors.errorString pointer type)
	e1 := errors.New("e1")
	e2 := errors.New("e1")
	var nilErr error
	if !eqErr(nilErr, nil) || eqErr(nilErr, e1) || !neqErr(nilErr, e1) {
		panic("nil err eq")
	}
	if !eqErr(e1, e1) || neqErr(e1, e1) || eqErr(e1, e2) || !neqErr(e1, e2) {
		panic("err ptr eq")
	}
	fmt.Println("SWITCH_AND_IFACE_OK")
}
`
		out := buildAndRun(t, "switch_iface", "m43switch", src, backend.OptO3)
		if !strings.Contains(out, "SWITCH_AND_IFACE_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})

	t.Run("stack_swiss_map_and_slice_lit", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"runtime"
)

type kvItem struct {
	id   int
	name string
	ref  *int
}

//go:noinline
func useSmallStackMap(n int) int {
	m := make(map[int]int, 8)
	for i := 0; i < n; i++ {
		m[i*3] = i*10 + 1
	}
	sum := 0
	for k, v := range m {
		sum += k + v
	}
	delete(m, 3)
	if _, ok := m[3]; ok && n > 1 {
		panic("delete failed")
	}
	clear(m)
	if len(m) != 0 {
		panic("clear failed")
	}
	return sum
}

//go:noinline
func useGrowingStackMap() int {
	// Starts on stack (hint <= 8), then grows past 8 entries to 64 on heap!
	m := make(map[int]*kvItem, 4)
	for i := 0; i < 64; i++ {
		x := i * 7
		m[i] = &kvItem{id: i, name: "item", ref: &x}
		if i%16 == 0 {
			runtime.GC()
		}
	}
	runtime.GC()
	sum := 0
	for i := 0; i < 64; i++ {
		it, ok := m[i]
		if !ok || it.id != i || *it.ref != i*7 || it.name != "item" {
			panic("corrupted growing map entry")
		}
		sum += *it.ref
	}
	return sum
}

//go:noinline
func useStructSliceLit(x int) int {
	p := x + 1
	xs := []kvItem{
		{},
		{id: x, name: "a", ref: &p},
		{id: x + 2},
		{},
	}
	return xs[0].id + xs[1].id + *xs[1].ref + xs[2].id + len(xs[1].name) + len(xs[3].name)
}

func main() {
	// Warmup then verify steady-state small stack map does 0 heap allocations.
	_ = useSmallStackMap(6)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	acc := 0
	for i := 0; i < 200; i++ {
		acc += useSmallStackMap(6)
	}
	runtime.ReadMemStats(&m1)
	allocs := m1.Mallocs - m0.Mallocs
	if allocs > 2 {
		panic(fmt.Sprintf("small non-escaping Swiss map allocated %d times in 200 calls", allocs))
	}
	if acc == 0 {
		panic("unexpected zero sum")
	}

	// Verify stack-to-heap growth + GC pointer integrity.
	if g := useGrowingStackMap(); g != 63*64/2*7 {
		panic(fmt.Sprintf("growing map sum=%d", g))
	}

	// Verify direct struct slice literal field init + zero-element elision.
	if s := useStructSliceLit(10); s != 10+11+12+1 {
		panic(fmt.Sprintf("slice lit sum=%d", s))
	}
	fmt.Println("STACK_MAP_AND_SLICE_OK")
}
`
		out := buildAndRun(t, "stack_map", "m43smap", src, backend.OptO3)
		if !strings.Contains(out, "STACK_MAP_AND_SLICE_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})

	t.Run("cframe_dstack_select_and_nosuspend", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
)

type payload struct {
	tag int
	val *int
}

//go:noinline
func suspendLeaf(ch chan int, v int) int {
	ch <- v
	return <-ch
}

//go:noinline
func suspendWithDStackSlice(ch chan int, base int) int {
	// Non-escaping small slice surviving across a suspend point (placed on Per-G dstack)
	// while the coroutine suspension frame itself lives on Per-G cframe arena!
	p1 := base + 1
	p2 := base + 2
	items := []payload{
		{tag: base, val: &p1},
		{tag: base + 10, val: &p2},
	}
	got := suspendLeaf(ch, items[0].tag)
	return got + *items[0].val + *items[1].val + items[1].tag
}

//go:noinline
func suspendRecursive(ch chan int, depth int, acc *int) int {
	if depth == 0 {
		return suspendLeaf(ch, *acc)
	}
	local := depth * 3
	v := suspendWithDStackSlice(ch, local)
	if depth == 2 && *acc < 0 {
		panic("coro_cframe_panic")
	}
	return v + suspendRecursive(ch, depth-1, acc)
}

type guardedCounter struct {
	mu sync.Mutex
	n  int
}

// Guard-1 short-mutex wrapper whose fast path sinks nosuspend past Mutex.Lock CAS.
//go:noinline
func (c *guardedCounter) inc() int {
	c.mu.Lock()
	c.n++
	v := c.n
	c.mu.Unlock()
	return v
}

func main() {
	runtime.GOMAXPROCS(4)

	// 1. Deep cframe + dstack suspend/resume + loop reuse + concurrent GC stress.
	ch := make(chan int)
	done := make(chan struct{})
	go func() {
		for {
			v, ok := <-ch
			if !ok {
				close(done)
				return
			}
			ch <- v + 1
		}
	}()
	accVal := 5
	total := 0
	for iter := 0; iter < 100; iter++ {
		total += suspendRecursive(ch, 3, &accVal)
		if iter%20 == 0 {
			runtime.GC()
		}
	}
	if total <= 0 {
		panic("unexpected total")
	}

	// 2. Panic + defer recover across suspended cframe + dstack frames.
	recovered := ""
	func() {
		defer func() {
			if r := recover(); r != nil {
				recovered = fmt.Sprint(r)
			}
		}()
		neg := -1
		_ = suspendRecursive(ch, 3, &neg)
	}()
	if recovered != "coro_cframe_panic" {
		panic("expected coro_cframe_panic, got: " + recovered)
	}
	close(ch)
	<-done

	// 3. __llgo2_selectgo 2-case fast path (ready, closed, nil, blocking, default).
	c1 := make(chan int, 1)
	c2 := make(chan int, 1)
	var nilCh chan int
	select {
	case <-c1:
		panic("unexpected c1")
	case <-nilCh:
		panic("unexpected nilCh")
	default:
	}
	c2 <- 77
	select {
	case <-c1:
		panic("unexpected c1")
	case v := <-c2:
		if v != 77 {
			panic("wrong c2 val")
		}
	}
	// Blocking 2-case select across goroutines.
	b1 := make(chan int)
	b2 := make(chan int)
	go func() { b1 <- 99 }()
	select {
	case v := <-b1:
		if v != 99 {
			panic("wrong b1 val")
		}
	case <-b2:
		panic("unexpected b2")
	}
	close(b2)
	select {
	case <-b1:
		panic("unexpected b1")
	case v, ok := <-b2:
		if ok || v != 0 {
			panic("expected closed b2")
		}
	}

	// 4. Guard-1 nosuspend diamond sinking: both uncontended AND heavily contended Mutex.Lock!
	var gc guardedCounter
	for i := 0; i < 1000; i++ {
		gc.inc()
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				gc.inc()
			}
		}()
	}
	wg.Wait()
	if gc.n != 1000+8*2000 {
		panic(fmt.Sprintf("guardedCounter=%d want %d", gc.n, 1000+8*2000))
	}
	fmt.Println("CFRAME_DSTACK_SELECT_NOSUSPEND_OK")
}
`
		out := buildAndRun(t, "cframe_select", "m43cframe", src, backend.OptO3)
		if !strings.Contains(out, "CFRAME_DSTACK_SELECT_NOSUSPEND_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})
}
