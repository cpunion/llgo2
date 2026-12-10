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

func TestM44Wave7PerfAndSoundness(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	buildAndRun := func(t *testing.T, name, modName string, files map[string]string, opt backend.OptLevel, lto bool, extraEnv ...string) (string, string) {
		t.Helper()
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module "+modName+"\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for rel, content := range files {
			full := filepath.Join(modDir, rel)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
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
			t.Fatalf("BuildModule(%s, lto=%v) failed: %v", name, lto, err)
		}
		cmd := exec.Command(outBin)
		if len(extraEnv) > 0 {
			cmd.Env = append(os.Environ(), extraEnv...)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Run(%s, lto=%v) failed: %v\noutput:\n%s", name, lto, err, string(out))
		}
		return string(out), outBin
	}

	// 1. ThinLTO __llgo2_alloc_gc_typed H2S parity + tiny alloc-helper inlining
	//    (mirrors canonical.cases([]*box) across both -O3 and -O3 -lto).
	t.Run("thinlto_typed_alloc_h2s_and_helper_inline", func(t *testing.T) {
		const mainSrc = `package main

import (
	"fmt"
	"testing"
)

type box struct {
	id   int
	name string
}

func pairCases(a, b *box) []*box {
	return []*box{a, b}
}

//go:noinline
func sumPair(a, b *box) int {
	xs := pairCases(a, b)
	total := 0
	for _, x := range xs {
		total += x.id + len(x.name)
	}
	return total
}

func main() {
	a := &box{id: 10, name: "alpha"}
	b := &box{id: 20, name: "beta"}
	if got := sumPair(a, b); got != 39 {
		panic(fmt.Sprintf("sumPair=%d want 39", got))
	}
	allocs := testing.AllocsPerRun(50, func() {
		if sumPair(a, b) != 39 {
			panic("bad sum")
		}
	})
	if allocs != 0 {
		panic(fmt.Sprintf("expected 0 allocs/run for pairCases H2S, got %.1f", allocs))
	}
	fmt.Println("H2S_TYPED_ALLOC_OK")
}
`
		for _, tc := range []struct {
			name string
			lto  bool
		}{
			{"o3", false},
			{"lto", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out, _ := buildAndRun(t, "h2s_"+tc.name, "m44h2s", map[string]string{"main.go": mainSrc}, backend.OptO3, tc.lto)
				if !strings.Contains(out, "H2S_TYPED_ALLOC_OK") {
					t.Fatalf("unexpected output: %s", out)
				}
			})
		}
	})

	// 2. Per-G dstack growable slice packing (0 <= len <= cap inside $coro, e.g. io.ReadAll)
	//    + sync.(*Once).Do(pureInit) Guard-1 NoSuspendWrapper (e.g. CanonicalMIMEHeaderKey).
	t.Run("dstack_growable_slice_and_once_do", func(t *testing.T) {
		const mainSrc = `package main

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
)

var (
	hdrOnce sync.Once
	hdrMap  map[string]string
)

func initHdrMap() {
	hdrMap = map[string]string{"content-type": "Content-Type"}
}

//go:noinline
func lookupHeader(s string) string {
	hdrOnce.Do(initHdrMap)
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	if v, ok := hdrMap[string(b)]; ok {
		return v
	}
	return s
}

//go:noinline
func collectFromChan(ch <-chan []byte) int {
	chunks := make([][]byte, 0, 4)
	for {
		b, ok := <-ch
		if !ok || b == nil {
			break
		}
		chunks = append(chunks, b)
	}
	total := 0
	for _, c := range chunks {
		total += len(c)
	}
	return total
}

func main() {
	// Warm up sync.Once and verify lookupHeader does 0 heap allocs on warm path.
	if got := lookupHeader("Content-Type"); got != "Content-Type" {
		panic("lookupHeader=" + got)
	}
	onceAllocs := testing.AllocsPerRun(50, func() {
		if lookupHeader("Content-Type") != "Content-Type" {
			panic("bad header")
		}
	})
	if onceAllocs != 0 {
		panic(fmt.Sprintf("expected 0 allocs/run for lookupHeader, got %.1f", onceAllocs))
	}

	// Test dstack-packed slice <= 4 elements does 0 heap allocs inside $coro!
	buf := []byte("hello")
	chSmall := make(chan []byte, 4)
	dstackAllocs := testing.AllocsPerRun(30, func() {
		chSmall <- buf
		chSmall <- buf
		chSmall <- nil
		if got := collectFromChan(chSmall); got != 10 {
			panic(fmt.Sprintf("collect small=%d", got))
		}
	})
	if dstackAllocs != 0 {
		panic(fmt.Sprintf("expected 0 allocs/run for dstack-packed growable slice, got %.1f", dstackAllocs))
	}

	// Verify real suspend/resume + GC + growth past initial cap 4.
	chGrow := make(chan []byte)
	go func() {
		for i := 0; i < 12; i++ {
			chGrow <- []byte{byte(i), byte(i + 1), byte(i + 2)}
			if i%3 == 0 {
				runtime.GC()
			}
		}
		close(chGrow)
	}()
	if got := collectFromChan(chGrow); got != 36 {
		panic(fmt.Sprintf("collect grow=%d want 36", got))
	}
	fmt.Println("DSTACK_AND_ONCE_OK")
}
`
		out, _ := buildAndRun(t, "dstack_once", "m44dstack", map[string]string{"main.go": mainSrc}, backend.OptO3, false, "GOMAXPROCS=1")
		if !strings.Contains(out, "DSTACK_AND_ONCE_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})

	// 3. Named function type isolation + soundness:
	//    - Unrelated suspending func() does NOT pollute context.CancelFunc / fastCtx.Err()
	//      even with os/signal.NotifyContext, boxed structs with unexported CancelFunc fields,
	//      and `go func(c context.CancelFunc) { ... }(func() {})` trampolines.
	//    - Genuinely suspending closures flowing into a named function type via direct var,
	//      sparse struct literal (FieldInits), or `go` trampoline MUST still suspend cleanly
	//      at GOMAXPROCS=1 with LLGO2_STRICT_CORO=1!
	t.Run("named_func_type_isolation_and_soundness", func(t *testing.T) {
		const mainSrc = `package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"sync/atomic"
	"time"
)

type fastCtx struct {
	parent   context.Context
	canceled atomic.Bool
	cancel   context.CancelFunc
}

func (c *fastCtx) Deadline() (time.Time, bool) { return c.parent.Deadline() }
func (c *fastCtx) Done() <-chan struct{}       { return c.parent.Done() }
func (c *fastCtx) Value(k any) any             { return c.parent.Value(k) }

//go:noinline
func (c *fastCtx) Err() error {
	if !c.canceled.Load() {
		return nil
	}
	if c.cancel != nil {
		c.cancel()
	}
	return context.Canceled
}

type boxedHolder struct {
	Exported int
	cancel   context.CancelFunc
}

type myHook func()

type hookHolder struct {
	pad  int
	name string
	hook myHook
}

var sinkHook func()

//go:noinline
func callHook(h myHook) {
	if h != nil {
		h()
	}
}

//go:noinline
func invokeHookFromHolder(hh *hookHolder) {
	if hh.hook != nil {
		hh.hook()
	}
}

func main() {
	// Pollute unnamed func() with a genuinely suspending closure.
	unrelCh := make(chan int)
	sinkHook = func() {
		<-unrelCh
	}
	go func() { unrelCh <- 1 }()
	sinkHook()

	// Exercise os/signal.NotifyContext, boxed unexported CancelFunc, and go trampoline with func() {}.
	sigCtx, sigStop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer sigStop()
	var anyBox any = &boxedHolder{Exported: 7, cancel: sigStop}
	if anyBox.(*boxedHolder).Exported != 7 {
		panic("bad boxedHolder")
	}
	doneTramp := make(chan struct{})
	runCancel := func(c context.CancelFunc) {
		c()
		close(doneTramp)
	}
	go runCancel(func() {})
	<-doneTramp

	// Verify fastCtx.Err() works both uncanceled and canceled.
	baseCtx, baseCancel := context.WithCancel(sigCtx)
	fc := &fastCtx{parent: baseCtx, cancel: baseCancel}
	var ctxIface context.Context = fc
	if err := ctxIface.Err(); err != nil {
		panic("unexpected err: " + err.Error())
	}
	fc.canceled.Store(true)
	if err := ctxIface.Err(); err != context.Canceled {
		panic("expected context.Canceled")
	}

	// Soundness: a genuinely suspending unnamed func() flowing into myHook via
	// sparse struct literal (FieldInits) and via go trampoline MUST propagate MaySuspend
	// and suspend cleanly even under GOMAXPROCS=1 + LLGO2_STRICT_CORO=1.
	hch := make(chan int)
	hh := &hookHolder{name: "sparse", hook: func() {
		v := <-hch
		if v != 42 {
			panic("bad hook val")
		}
	}}
	go func() {
		hch <- 42
	}()
	invokeHookFromHolder(hh)

	hch2 := make(chan int)
	done2 := make(chan struct{})
	go callHook(func() {
		if <-hch2 != 99 {
			panic("bad hook2 val")
		}
		close(done2)
	})
	hch2 <- 99
	<-done2

	fmt.Println("NAMED_FUNC_ISO_OK")
}
`
		out, binPath := buildAndRun(t, "named_func_iso", "m44nfiso", map[string]string{"main.go": mainSrc}, backend.OptO3, false, "GOMAXPROCS=1", "LLGO2_STRICT_CORO=1")
		if !strings.Contains(out, "NAMED_FUNC_ISO_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
		// Verify fastCtx.Err stayed non-coro (no fastCtx).Err$coro symbol in binary).
		if nmOut, err := exec.Command("nm", binPath).CombinedOutput(); err == nil {
			if strings.Contains(string(nmOut), "(*fastCtx).Err$coro") {
				t.Fatalf("expected (*fastCtx).Err to stay non-coro, but found (*fastCtx).Err$coro in nm output")
			}
		}
	})

	// 4. Non-LTO -O3 guarded WPD (mono & bimorphic) + cross-pkg OpCallClosure inlining
	//    (sig TypeID shifting regression) + inline OpStringEq & OpUnsafeSlice bounds/nil panics.
	t.Run("non_lto_wpd_closure_inline_stringeq_unsafeslice", func(t *testing.T) {
		const helperSrc = `package helper

type Mono interface {
	Compute(x int) int
}

type Bi interface {
	Eval(x int) int
}

type MonoImpl struct{ Base int }

func (m *MonoImpl) Compute(x int) int { return m.Base + x*2 }

type BiA struct{ K int }
type BiB struct{ K int }

func (a *BiA) Eval(x int) int { return a.K + x }
func (b *BiB) Eval(x int) int { return b.K * x }

// Small cross-pkg inlineable helper invoking a closure (exercises OpCallClosure AuxInt shift).
func ApplyClosure(fn func(int, string) int, n int, s string) int {
	return fn(n, s) + 1
}

// Cross-pkg helper exercising mono & bimorphic WPD at -O3 without LTO.
func RunMono(m Mono, n int) int {
	sum := 0
	for i := 0; i < n; i++ {
		sum += m.Compute(i)
	}
	return sum
}

func RunBi(b Bi, n int) int {
	sum := 0
	for i := 0; i < n; i++ {
		sum += b.Eval(i)
	}
	return sum
}
`
		const mainSrc = `package main

import (
	"fmt"
	"m44wpd/helper"
	"unsafe"
)

//go:noinline
func strEq(a, b string) bool { return a == b }

//go:noinline
func makeUnsafeSlice(p *byte, n int) []byte { return unsafe.Slice(p, n) }

func mustPanic(name string, fn func()) {
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		fn()
	}()
	if !panicked {
		panic(name + " did not panic")
	}
}

func main() {
	// 1. Mono & Bimorphic guarded WPD across packages at -O3 (no LTO).
	m := &helper.MonoImpl{Base: 3}
	if got := helper.RunMono(m, 10); got != 120 {
		panic(fmt.Sprintf("RunMono=%d want 120", got))
	}
	ba := &helper.BiA{K: 5}
	bb := &helper.BiB{K: 3}
	if got := helper.RunBi(ba, 6); got != 45 {
		panic(fmt.Sprintf("RunBi(A)=%d want 45", got))
	}
	if got := helper.RunBi(bb, 6); got != 45 {
		panic(fmt.Sprintf("RunBi(B)=%d want 45", got))
	}

	// 2. Cross-pkg inlined OpCallClosure (sig TypeID shifted cleanly).
	bias := 7
	fn := func(x int, s string) int { return x + len(s) + bias }
	if got := helper.ApplyClosure(fn, 10, "hello"); got != 23 {
		panic(fmt.Sprintf("ApplyClosure=%d want 23", got))
	}

	// 3. Inline OpStringEq fast path.
	s1 := "wasmvm-wave7"
	s2 := string([]byte("wasmvm-wave7"))
	s3 := "wasmvm-wave6"
	if !strEq("", "") || !strEq(s1, s1) || !strEq(s1, s2) || strEq(s1, s3) || strEq(s1, "short") {
		panic("strEq mismatch")
	}

	// 4. Inline OpUnsafeSlice fast path + panic edge cases.
	arr := [4]byte{10, 20, 30, 40}
	sl := makeUnsafeSlice(&arr[0], 4)
	if len(sl) != 4 || cap(sl) != 4 || sl[3] != 40 {
		panic("valid unsafe.Slice failed")
	}
	emptyNil := makeUnsafeSlice(nil, 0)
	if len(emptyNil) != 0 || emptyNil != nil {
		panic("unsafe.Slice(nil, 0) failed")
	}
	mustPanic("nil_nonzero", func() { _ = makeUnsafeSlice(nil, 1) })
	mustPanic("neg_len", func() { _ = makeUnsafeSlice(&arr[0], -1) })

	fmt.Println("WPD_CLOSURE_INLINE_OK")
}
`
		out, _ := buildAndRun(t, "wpd_closure", "m44wpd", map[string]string{
			"helper/helper.go": helperSrc,
			"main.go":          mainSrc,
		}, backend.OptO3, false)
		if !strings.Contains(out, "WPD_CLOSURE_INLINE_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})

	// 5. Backedge OpPreemptCheck on unconditional `for {}` spin loop (still preempts at GOMAXPROCS=1)
	//    + `.coro.ret*` skipZeroInitAlloca soundness across multi-return & closed-channel resume
	//    + atomic + &local NoNormalSafepoint leaf helper.
	t.Run("backedge_preempt_and_coro_ret_resume", func(t *testing.T) {
		const mainSrc = `package main

import (
	"fmt"
	"runtime"
	"sync/atomic"
)

type pair struct {
	a int64
	b string
}

//go:noinline
func bumpAtomic(dst *atomic.Uint32, delta uint32) uint32 {
	var tmp uint32 = delta
	p := &tmp
	return dst.Add(*p)
}

//go:noinline
func recvPair(ch <-chan pair) (pair, bool, int) {
	v, ok := <-ch
	return v, ok, len(v.b)
}

//go:noinline
func callerOfRecv(ch <-chan pair) (pair, bool, int) {
	p, ok, n := recvPair(ch)
	return p, ok, n + 1
}

func main() {
	// 1. Atomic + &local leaf helper.
	var cnt atomic.Uint32
	for i := 0; i < 100; i++ {
		bumpAtomic(&cnt, 2)
	}
	if cnt.Load() != 200 {
		panic("bad atomic count")
	}

	// 2. Unconditional for {} spin loop MUST still preempt at GOMAXPROCS=1.
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		runtime.Gosched()
		stop.Store(true)
		close(done)
	}()
	for {
		if stop.Load() {
			break
		}
	}
	<-done

	// 3. Multi-return suspend/resume & closed-channel resume with unzeroed .coro.ret* slots.
	ch := make(chan pair)
	go func() {
		runtime.GC()
		ch <- pair{a: 12345, b: "resumed"}
		close(ch)
	}()
	p1, ok1, n1 := callerOfRecv(ch)
	if !ok1 || p1.a != 12345 || p1.b != "resumed" || n1 != 8 {
		panic(fmt.Sprintf("bad resume1: %+v %v %d", p1, ok1, n1))
	}
	p2, ok2, n2 := callerOfRecv(ch)
	if ok2 || p2.a != 0 || p2.b != "" || n2 != 1 {
		panic(fmt.Sprintf("bad closed resume: %+v %v %d", p2, ok2, n2))
	}

	fmt.Println("PREEMPT_AND_CORO_RET_OK")
}
`
		out, _ := buildAndRun(t, "preempt_coro_ret", "m44preempt", map[string]string{"main.go": mainSrc}, backend.OptO3, false, "GOMAXPROCS=1")
		if !strings.Contains(out, "PREEMPT_AND_CORO_RET_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})

	// 6. HIR NoEscape soundness: dereferenced pointer fields (`strings.Builder.String()`,
	//    `strings.Join`, chained derefs) must escape the backing buffer even when the
	//    receiver pointer itself does not escape; `*T <-> unsafe.Pointer` conversions
	//    (used by `runtime.AddCleanup` and `reflect.MakeFunc`) must escape.
	t.Run("hir_escape_deref_and_unsafe_ptr", func(t *testing.T) {
		const mainSrc = `package main

import (
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"
)

//go:noinline
func joinParts(parts []string) string {
	return strings.Join(parts, "/")
}

type innerBox struct {
	buf []byte
}

type outerBox struct {
	inner *innerBox
}

//go:noinline
func extractInnerString(o *outerBox) string {
	b := o.inner.buf
	return unsafe.String(unsafe.SliceData(b), len(b))
}

//go:noinline
func makeChainedString(tag string) string {
	in := innerBox{buf: append(make([]byte, 0, 16), tag...)}
	out := outerBox{inner: &in}
	return extractInnerString(&out)
}

//go:noinline
func clobberStack(n int) int {
	var junk [64]byte
	for i := range junk {
		junk[i] = byte(0xAA ^ i ^ n)
	}
	if n <= 0 {
		return int(junk[0])
	}
	return int(junk[n&63]) + clobberStack(n-1)
}

func main() {
	s1 := joinParts([]string{"alpha", "beta", "gamma"})
	s2 := makeChainedString("chained-ok")
	if clobberStack(32) == -1 {
		panic("unreachable")
	}
	if s1 != "alpha/beta/gamma" {
		panic("corrupted strings.Join: " + s1)
	}
	if s2 != "chained-ok" {
		panic("corrupted chained deref: " + s2)
	}

	var cleaned atomic.Int32
	func() {
		obj := new(int64)
		*obj = 99
		runtime.AddCleanup(obj, func(v int64) {
			if v == 99 {
				cleaned.Add(1)
			}
		}, *obj)
	}()
	for i := 0; i < 20 && cleaned.Load() == 0; i++ {
		runtime.GC()
		time.Sleep(2 * time.Millisecond)
	}
	if cleaned.Load() != 1 {
		panic(fmt.Sprintf("cleanup count=%d want 1", cleaned.Load()))
	}

	fmt.Println("HIR_ESCAPE_SOUND_OK")
}
`
		out, _ := buildAndRun(t, "hir_escape_sound", "m44esc", map[string]string{"main.go": mainSrc}, backend.OptO2, false)
		if !strings.Contains(out, "HIR_ESCAPE_SOUND_OK") {
			t.Fatalf("unexpected output: %s", out)
		}
	})
}
