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
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

func TestM46EHCoroO3(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	buildAndRun := func(t *testing.T, name, modName, src string, opt backend.OptLevel, lto bool) string {
		t.Helper()
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module "+modName+"\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, opt, lto)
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
			Opts:       backend.Options{OptLevel: opt, EmitObject: true, EnableLTO: lto},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: outBin,
		}); err != nil {
			t.Fatalf("BuildModule(%s, opt=%v, lto=%v) failed: %v", name, opt, lto, err)
		}
		cmd := exec.Command(outBin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Run(%s, opt=%v, lto=%v) failed: %v\noutput:\n%s", name, opt, lto, err, string(out))
		}
		return string(out)
	}

	// 1. Exact pattern from wasmvm (*operation).hostScalar$coro at non-LTO -O3:
	//    open-coded defer in a $coro function whose defer body locks a captured
	//    guard.mu (MaySuspend) and merges with the normal-path cleanup. Previously,
	//    eh.lpad -> defer.unwind.run -> invoke -> eh.lpad formed a synthetic loop
	//    that triggered LLVM 22 SimpleLoopUnswitchPass (-O3 nontrivial unswitch) to
	//    poison captured `guard` on the eh.lpad unwind edge.
	t.Run("open_defer_coro_mutex_o3", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"sync"
	"sync/atomic"
)

type elem struct {
	id       int
	released int
}

func (e *elem) Release() {
	if e != nil {
		e.released++
	}
}

type callerGuard struct {
	mu     sync.Mutex
	active bool
	values []*elem
}

type operation struct {
	cancelFn  func()
	cancelled atomic.Int32
	interr    atomic.Int32
}

//go:noinline
func (op *operation) cancelContext() {
	if op.cancelFn != nil {
		op.cancelFn()
		return
	}
	op.cancelled.Store(1)
}

//go:noinline
func (op *operation) interrupt() {
	op.interr.Add(1)
}

func (op *operation) cancel() {
	op.cancelContext()
	op.interrupt()
}

func (op *operation) newCaller(vals []*elem) *callerGuard {
	return &callerGuard{active: true, values: vals}
}

//go:noinline
func (op *operation) hostError(err error) error {
	return fmt.Errorf("host: %w", err)
}

//go:noinline
func (op *operation) hostScalar(vals []*elem, fn func() ([]int, error), ch chan struct{}) ([]int, error) {
	guard := op.newCaller(vals)
	panicked := true
	deactivated := false
	defer func() {
		if panicked {
			op.cancel()
		}
		if !deactivated {
			guard.mu.Lock()
			guard.active = false
			guard.mu.Unlock()
		}
		for _, v := range guard.values {
			v.Release()
		}
	}()

	// Suspending call inside body so this function is lowered to $coro.
	<-ch

	out, err := fn()
	panicked = false
	if err != nil {
		return nil, op.hostError(err)
	}
	guard.mu.Lock()
	guard.active = false
	guard.mu.Unlock()
	deactivated = true
	return out, nil
}

func main() {
	// Case A: host callback panics -> eh.lpad -> defer unwind acquires guard.mu and releases values.
	for iter := 0; iter < 8; iter++ {
		op := &operation{}
		e1, e2 := &elem{id: 1}, &elem{id: 2}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		var gotPanic any
		func() {
			defer func() {
				gotPanic = recover()
			}()
			_, _ = op.hostScalar([]*elem{e1, e2}, func() ([]int, error) {
				panic("boom-host")
			}, ch)
		}()
		if gotPanic != "boom-host" {
			panic(fmt.Sprintf("iter %d: gotPanic=%v, want boom-host", iter, gotPanic))
		}
		if op.cancelled.Load() != 1 || op.interr.Load() != 1 {
			panic(fmt.Sprintf("iter %d: cancel=%d interr=%d", iter, op.cancelled.Load(), op.interr.Load()))
		}
		if e1.released != 1 || e2.released != 1 {
			panic(fmt.Sprintf("iter %d: released=(%d,%d), want (1,1)", iter, e1.released, e2.released))
		}
	}

	// Case B: normal error return -> defer.ret acquires guard.mu and releases values.
	{
		op := &operation{}
		e1 := &elem{id: 3}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		_, err := op.hostScalar([]*elem{e1}, func() ([]int, error) {
			return nil, fmt.Errorf("bad-input")
		}, ch)
		if err == nil || e1.released != 1 || op.cancelled.Load() != 0 {
			panic(fmt.Sprintf("case B failed: err=%v released=%d cancel=%d", err, e1.released, op.cancelled.Load()))
		}
	}

	// Case C: normal success return -> body already deactivated guard, defer only releases values.
	{
		op := &operation{}
		e1 := &elem{id: 4}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		out, err := op.hostScalar([]*elem{e1}, func() ([]int, error) {
			return []int{42}, nil
		}, ch)
		if err != nil || len(out) != 1 || out[0] != 42 || e1.released != 1 {
			panic(fmt.Sprintf("case C failed: out=%v err=%v released=%d", out, err, e1.released))
		}
	}

	// Case D: real coroutine suspend before panic (unbuffered channel handoff).
	{
		op := &operation{}
		e1 := &elem{id: 5}
		ch := make(chan struct{})
		go func() {
			ch <- struct{}{}
		}()
		var gotPanic any
		func() {
			defer func() { gotPanic = recover() }()
			_, _ = op.hostScalar([]*elem{e1}, func() ([]int, error) {
				panic("boom-after-suspend")
			}, ch)
		}()
		if gotPanic != "boom-after-suspend" || e1.released != 1 || op.cancelled.Load() != 1 {
			panic(fmt.Sprintf("case D failed: panic=%v released=%d cancel=%d", gotPanic, e1.released, op.cancelled.Load()))
		}
	}

	fmt.Println("OPEN_DEFER_CORO_OK")
}
`
		for _, tc := range []struct {
			name string
			opt  backend.OptLevel
			lto  bool
		}{
			{"O3_nonlto", backend.OptO3, false},
			{"O3_lto", backend.OptO3, true},
			{"O0", backend.OptO0, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := buildAndRun(t, "open_defer_coro_"+tc.name, "m46opendefer", src, tc.opt, tc.lto)
				if !strings.Contains(out, "OPEN_DEFER_CORO_OK") {
					t.Fatalf("unexpected output: %s", out)
				}
			})
		}
	})

	// 2. Multi-defer open-coded unwind chain (3 defers) with nested panics inside
	//    defers, recover in earlier defer, normal-return defer panic, partial-arm
	//    panic, and last-defer re-panic preserving goroutine suspendability.
	t.Run("multi_open_defer_nested_panic_recover", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"sync"
)

type box struct {
	mu    sync.Mutex
	trace []string
}

func (b *box) log(s string) {
	b.mu.Lock()
	b.trace = append(b.trace, s)
	b.mu.Unlock()
}

//go:noinline
func threeDefersNestedPanic(b *box, ch chan struct{}, mode int) (res string) {
	defer func() {
		b.log("d0")
		if r := recover(); r != nil {
			res = fmt.Sprintf("rec:%v", r)
		}
	}()
	defer func() {
		b.log("d1")
		if mode == 1 {
			panic("p-from-d1")
		}
	}()
	if mode == 2 {
		// Panic before d2 is armed: d2 must NOT execute!
		panic("early-before-d2")
	}
	defer func() {
		b.log("d2")
		if mode == 0 || mode == 1 || mode == 3 {
			panic("p-from-d2")
		}
	}()

	<-ch
	if mode == 3 {
		// Normal return: d2 panics during defer.ret, must unwind into d1 then d0 (NOT d2 again!).
		return "normal"
	}
	panic("body-panic")
}

//go:noinline
func lastDeferPanics(b *box, ch chan struct{}) {
	defer func() {
		b.log("last-defer")
		panic("last-defer-boom")
	}()
	<-ch
	panic("initial-boom")
}

func join(xs []string) string {
	out := ""
	for i, s := range xs {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return out
}

func main() {
	// Mode 0: body panics -> d2 panics -> d1 runs -> d0 recovers p-from-d2
	{
		b := &box{}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		got := threeDefersNestedPanic(b, ch, 0)
		if got != "rec:p-from-d2" || join(b.trace) != "d2,d1,d0" {
			panic(fmt.Sprintf("mode 0: got=%q trace=%q", got, join(b.trace)))
		}
	}
	// Mode 1: body panics -> d2 panics -> d1 panics -> d0 recovers p-from-d1
	{
		b := &box{}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		got := threeDefersNestedPanic(b, ch, 1)
		if got != "rec:p-from-d1" || join(b.trace) != "d2,d1,d0" {
			panic(fmt.Sprintf("mode 1: got=%q trace=%q", got, join(b.trace)))
		}
	}
	// Mode 2: panic before d2 armed -> d1 runs, d0 recovers early-before-d2
	{
		b := &box{}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		got := threeDefersNestedPanic(b, ch, 2)
		if got != "rec:early-before-d2" || join(b.trace) != "d1,d0" {
			panic(fmt.Sprintf("mode 2: got=%q trace=%q", got, join(b.trace)))
		}
	}
	// Mode 3: normal return -> d2 panics in defer.ret -> d1 runs -> d0 recovers p-from-d2
	{
		b := &box{}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		got := threeDefersNestedPanic(b, ch, 3)
		if got != "rec:p-from-d2" || join(b.trace) != "d2,d1,d0" {
			panic(fmt.Sprintf("mode 3: got=%q trace=%q", got, join(b.trace)))
		}
	}
	// Last defer panics -> outer caller recovers last-defer-boom, and goroutine can still suspend cleanly!
	{
		b := &box{}
		ch := make(chan struct{}, 1)
		ch <- struct{}{}
		var got any
		func() {
			defer func() { got = recover() }()
			lastDeferPanics(b, ch)
		}()
		if got != "last-defer-boom" || join(b.trace) != "last-defer" {
			panic(fmt.Sprintf("lastDefer: got=%v trace=%q", got, join(b.trace)))
		}
		// Verify no_suspend_depth / tls_eh_catch_top are clean by suspending on an unbuffered chan.
		syncCh := make(chan int)
		go func() { syncCh <- 99 }()
		if v := <-syncCh; v != 99 {
			panic(fmt.Sprintf("post-panic suspend got %d", v))
		}
	}
	fmt.Println("MULTI_DEFER_NESTED_OK")
}
`
		for _, tc := range []struct {
			name string
			opt  backend.OptLevel
			lto  bool
		}{
			{"O3_nonlto", backend.OptO3, false},
			{"O3_lto", backend.OptO3, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := buildAndRun(t, "multi_defer_"+tc.name, "m46multidefer", src, tc.opt, tc.lto)
				if !strings.Contains(out, "MULTI_DEFER_NESTED_OK") {
					t.Fatalf("unexpected output: %s", out)
				}
			})
		}
	})

	// 3. Dynamic defer drain loop (defer inside a for loop) + $coro + nested panic/recover
	//    at -O3 non-LTO and -O3 -lto (verifies eh.lpad.drain + unswitch.disable).
	t.Run("dynamic_loop_defer_coro_panic", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"sync"
)

//go:noinline
func dynDeferCoro(ch chan struct{}) (res string, order []int) {
	var mu sync.Mutex
	for i := 0; i < 5; i++ {
		idx := i
		defer func() {
			mu.Lock()
			order = append(order, idx)
			mu.Unlock()
			if idx == 3 {
				panic("dyn-defer-3")
			}
			if idx == 0 {
				if r := recover(); r != nil {
					res = fmt.Sprintf("dyn-rec:%v", r)
				}
			}
		}()
	}
	<-ch
	panic("dyn-body")
}

func main() {
	ch := make(chan struct{})
	go func() { ch <- struct{}{} }()
	res, order := dynDeferCoro(ch)
	if res != "dyn-rec:dyn-defer-3" {
		panic(fmt.Sprintf("res=%q, want dyn-rec:dyn-defer-3", res))
	}
	want := []int{4, 3, 2, 1, 0}
	if len(order) != len(want) {
		panic(fmt.Sprintf("order=%v, want %v", order, want))
	}
	for i := range want {
		if order[i] != want[i] {
			panic(fmt.Sprintf("order=%v, want %v", order, want))
		}
	}
	fmt.Println("DYN_DEFER_CORO_OK")
}
`
		for _, tc := range []struct {
			name string
			opt  backend.OptLevel
			lto  bool
		}{
			{"O3_nonlto", backend.OptO3, false},
			{"O3_lto", backend.OptO3, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := buildAndRun(t, "dyn_defer_"+tc.name, "m46dyndefer", src, tc.opt, tc.lto)
				if !strings.Contains(out, "DYN_DEFER_CORO_OK") {
					t.Fatalf("unexpected output: %s", out)
				}
			})
		}
	})
}
