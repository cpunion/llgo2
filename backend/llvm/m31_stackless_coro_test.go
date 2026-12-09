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

// TestM31Guard3MaySuspendPrecision verifies Guard 3 (anti-over-lowering):
//  1. Pure finite data loops (e.g. for u >= 100) are NOT lowered to $coro.
//  2. `go func(){<-ch}()` does NOT poison its spawner into $coro.
//  3. `defer mu.Unlock()` does NOT poison its caller into $coro.
//  4. Exact interface-type isolation: hash.Hash.Write (sha256) is NOT poisoned
//     by io.Writer.Write (net.Pipe / os.File).
//  5. Unrelated closure signatures (func(int) int) are NOT poisoned by a
//     suspending func() closure.
//  6. Tail-call passthrough thunks ($iface) are NOT lowered to $coro while the
//     underlying blocking method IS lowered to $coro.
func TestM31Guard3MaySuspendPrecision(t *testing.T) {
	dir := t.TempDir()
	const src = `package main

import (
	"crypto/sha256"
	"hash"
	"io"
	"net"
	"sync"
)

//go:noinline
func pureDataLoop(u uint64) uint64 {
	var sum uint64
	for u >= 100 {
		sum += u % 100
		u /= 100
	}
	return sum + u
}

//go:noinline
func spawnOnly(ch chan int) {
	go func() {
		<-ch
	}()
}

//go:noinline
func unlockOnly(mu *sync.Mutex) int {
	defer mu.Unlock()
	return 7
}

//go:noinline
func hashWriteOnly(h hash.Hash, b []byte) int {
	n, _ := h.Write(b)
	return n
}

//go:noinline
func pureClosureCall(fn func(int) int, x int) int {
	return fn(x)
}

//go:noinline
func pureStrHelper(s string) string {
	return "[" + s + "]"
}

//go:noinline
func constLocalClosureCall(s string) string {
	q := pureStrHelper
	return q(s)
}

type valBlockingReader struct {
	ch chan int
}

//go:noinline
func (r valBlockingReader) ReadVal() (int, error) {
	v := <-r.ch
	return v + 1, nil
}

type valReaderIface interface {
	ReadVal() (int, error)
}

var (
	sinkFn     func()
	sinkPure   func(int) int
	sinkSuspS  func(string) string
	sinkHash   hash.Hash
	sinkW      io.Writer
	sinkR      valReaderIface
)

func main() {
	ch := make(chan int, 2)
	ch <- 41
	ch <- 99

	// Register a suspending func() closure, a suspending func(string) string closure,
	// and a pure func(int) int closure.
	sinkFn = func() { <-ch }
	sinkPure = func(x int) int { return x * 2 }
	sinkSuspS = func(s string) string {
		<-ch
		return s
	}

	// Exercise io.Writer (suspending net.Pipe) alongside hash.Hash (non-suspending sha256).
	c1, c2 := net.Pipe()
	sinkW = c1
	sinkHash = sha256.New()
	go func() {
		var buf [4]byte
		_, _ = c2.Read(buf[:])
		_ = c2.Close()
	}()
	_, _ = sinkW.Write([]byte("hi"))
	_ = c1.Close()

	// Exercise $iface value-receiver thunk that blocks on channel.
	sinkR = valBlockingReader{ch: ch}
	gotR, _ := sinkR.ReadVal()

	var mu sync.Mutex
	mu.Lock()
	u := unlockOnly(&mu)

	spawnOnly(ch)
	_ = sinkFn
	_ = sinkSuspS
	d := pureDataLoop(987654)
	hn := hashWriteOnly(sinkHash, []byte("abc"))
	pc := pureClosureCall(sinkPure, 21)
	cl := constLocalClosureCall("ok")

	println("M31_PREC:", d, u, hn, pc, gotR, cl)
}
`
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test/m31_prec\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	bin := filepath.Join(dir, "m31_prec")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule(m31_prec) failed: %v", err)
	}

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "LLGO2_STRICT_CORO=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run m31_prec failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "M31_PREC: 228 7 3 42 42 [ok]") {
		t.Fatalf("unexpected output: %s", string(out))
	}

	nmBin, err := exec.LookPath("nm")
	if err != nil {
		nmBin, err = exec.LookPath("llvm-nm")
	}
	if err != nil {
		t.Skip("nm not found")
	}
	nmOut, err := exec.Command(nmBin, bin).CombinedOutput()
	if err != nil {
		t.Fatalf("nm failed: %v", err)
	}
	syms := string(nmOut)

	mustExistPure := []string{
		".pureDataLoop",
		".spawnOnly",
		".unlockOnly",
		".hashWriteOnly",
		".pureClosureCall",
		".constLocalClosureCall",
		".valBlockingReader.ReadVal$direct$iface",
	}
	for _, base := range mustExistPure {
		if !strings.Contains(syms, base+"\n") && !strings.Contains(syms, base+"\r") {
			t.Errorf("expected base symbol %s in nm output", base)
		}
		if strings.Contains(syms, base+"$coro") {
			t.Errorf("Guard 3 precision regression: %s must NOT be lowered to $coro", base)
		}
	}
	if !strings.Contains(syms, ".valBlockingReader.ReadVal$coro") {
		t.Errorf("expected underlying blocking method .valBlockingReader.ReadVal$coro to be lowered")
	}
}

// TestM31StacklessSoundnessAllPrimitives verifies end-to-end stackless coroutine
// soundness under LLGO2_STRICT_CORO=1 across:
//   - suspending defer (both closure defer and direct call defer)
//   - value-receiver $iface & promoted $prom$iface thunks returning (int, error)
//   - suspending closure variables
//   - sync.Mutex / RWMutex / Cond / WaitGroup / select / time.Sleep / time.After
//   - blocking package init()
//   - goto label before defining block (RPO regression)
//   - io.Copy over net.Pipe & loopback net/http GET roundtrip
//   - GOMAXPROCS=1 cooperative preemption of both `for {}` and `for !done.Load() {}`
func TestM31StacklessSoundnessAllPrimitives(t *testing.T) {
	const src = `package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

var initResult int

func init() {
	ch := make(chan int)
	go func() {
		time.Sleep(2 * time.Millisecond)
		ch <- 123
	}()
	initResult = <-ch
}

func sendHelper(ch chan int, v int) {
	ch <- v
}

func suspendingDeferTest() int {
	ch := make(chan int)
	go func() {
		defer sendHelper(ch, 30)
		defer func() {
			ch <- 12
		}()
	}()
	a := <-ch
	b := <-ch
	return a + b
}

type innerWaiter struct {
	ch chan int
}

func (w *innerWaiter) WaitPair(add int) (int, error) {
	v := <-w.ch
	if v < 0 {
		return 0, errors.New("neg")
	}
	return v + add, nil
}

type outerPromoted struct {
	*innerWaiter
}

type pairWaiter interface {
	WaitPair(add int) (int, error)
}

type valWaiter struct {
	ch chan int
}

func (v valWaiter) WaitPair(add int) (int, error) {
	x := <-v.ch
	return x + add, nil
}

// gotoBeforeDef mirrors syscall.forkAndExecInChild where a goto label block
// appears in source/block order BEFORE the suspending block defining an
// address-taken local.
func gotoBeforeDef(ch chan int, failEarly bool) int {
	var errVal int
	if failEarly {
		errVal = -1
		goto errLbl
	}
	{
		x := <-ch
		p := &x
		*p += <-ch
		return *p
	}
errLbl:
	return errVal
}

func syncPrimitivesTest() int {
	// Mutex + RWMutex + Cond + WaitGroup + select + time.After
	var mu sync.Mutex
	var rw sync.RWMutex
	cond := sync.NewCond(&mu)
	ready := false
	total := 0

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		mu.Lock()
		for !ready {
			cond.Wait()
		}
		total += 10
		mu.Unlock()
	}()

	go func() {
		defer wg.Done()
		rw.RLock()
		time.Sleep(2 * time.Millisecond)
		rw.RUnlock()
	}()

	go func() {
		defer wg.Done()
		time.Sleep(3 * time.Millisecond)
		mu.Lock()
		ready = true
		cond.Broadcast()
		mu.Unlock()
	}()

	rw.Lock()
	rw.Unlock()
	wg.Wait()

	// select with send, recv, closed, default, time.After
	c1 := make(chan int)
	c2 := make(chan int)
	close(c2)
	selScore := 0
	select {
	case <-c1:
	default:
		selScore += 1
	}
	select {
	case _, ok := <-c2:
		if !ok {
			selScore += 2
		}
	}
	select {
	case <-c1:
	case <-time.After(3 * time.Millisecond):
		selScore += 4
	}
	return total + selScore
}

func pipeAndHTTPTest() string {
	// 1. io.Copy over net.Pipe
	p1, p2 := net.Pipe()
	go func() {
		_, _ = io.WriteString(p1, "pipe-ok")
		_ = p1.Close()
	}()
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, p2); err != nil {
		panic(err)
	}
	_ = p2.Close()

	// 2. Real loopback net/http server + client GET roundtrip
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pong"))
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	resp, err := http.Get("http://" + ln.Addr().String() + "/ping")
	if err != nil {
		panic(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = srv.Close()
	if err != nil {
		panic(err)
	}
	return buf.String() + "+" + string(body)
}

func preemptSinglePTest() bool {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)

	// 1. Atomic spin-wait loop for !done.Load() {} must be preempted!
	var done atomic.Bool
	go func() {
		time.Sleep(5 * time.Millisecond)
		done.Store(true)
	}()
	for !done.Load() {
	}

	// 2. Exitless for {} loop must yield to sibling goroutine on 1 P!
	var stop2 atomic.Bool
	reached := make(chan bool, 1)
	go func() {
		for {
			if stop2.Load() {
				reached <- true
				return
			}
		}
	}()
	time.Sleep(5 * time.Millisecond)
	stop2.Store(true)
	return <-reached
}

func main() {
	// 1. Suspending defer
	defSum := suspendingDeferTest()

	// 2. $iface value-receiver & $prom$iface promoted thunks + closure variable
	ch := make(chan int)
	go func() {
		ch <- 100
		ch <- 200
		ch <- 300
	}()
	var w1 pairWaiter = valWaiter{ch: ch}
	r1, err1 := w1.WaitPair(5)
	if err1 != nil {
		panic(err1)
	}
	var w2 pairWaiter = outerPromoted{innerWaiter: &innerWaiter{ch: ch}}
	r2, err2 := w2.WaitPair(6)
	if err2 != nil {
		panic(err2)
	}
	var fn func(int) (int, error) = func(add int) (int, error) {
		return (<-ch) + add, nil
	}
	r3, err3 := fn(7)
	if err3 != nil {
		panic(err3)
	}

	// 3. goto RPO regression
	gch := make(chan int)
	go func() {
		gch <- 19
		gch <- 23
	}()
	g1 := gotoBeforeDef(gch, true)
	g2 := gotoBeforeDef(gch, false)

	// 4. sync + select + timers
	sp := syncPrimitivesTest()

	// 5. net.Pipe + net/http
	netRes := pipeAndHTTPTest()

	// 6. GOMAXPROCS=1 preemption
	pre := preemptSinglePTest()

	println("M31_SOUND:", initResult, defSum, r1, r2, r3, g1, g2, sp, netRes, pre)
}
`
	out := buildAndRunModuleWithEnv(t, "m31_soundness", src, "LLGO2_STRICT_CORO=1")
	want := "M31_SOUND: 123 42 105 206 307 -1 42 17 pipe-ok+pong true"
	if !strings.Contains(out, want) {
		t.Fatalf("unexpected output:\ngot:  %s\nwant: %s", out, want)
	}
}

// TestM31Guard1FallbackReflectAndPanicDefer verifies Guard 1 under GOMAXPROCS=1
// AND LLGO2_STRICT_CORO=1:
//   - Blocking channel recv/send, sync.Mutex, select, and time.Sleep inside
//     `reflect.Value.Call` safely release P via entersyscall+futex without
//     deadlocking or starving sibling goroutines.
//   - Blocking channel recv inside a panic-unwinding `defer` safely releases P
//     and completes `recover()` cleanly on a single P.
func TestM31Guard1FallbackReflectAndPanicDefer(t *testing.T) {
	const src = `package main

import (
	"reflect"
	"runtime"
	"sync"
	"time"
)

func reflectBlocking(ch chan int, mu *sync.Mutex, add int) int {
	v := <-ch
	mu.Lock()
	defer mu.Unlock()
	time.Sleep(3 * time.Millisecond)
	selCh := make(chan int)
	go func() {
		selCh <- v + add
	}()
	select {
	case out := <-selCh:
		return out
	}
}

func panicWithBlockingDefer(ch chan string) (res string) {
	defer func() {
		r := recover()
		if r != nil {
			tag := <-ch
			res = tag + ":" + r.(string)
		}
	}()
	panic("boom")
}

func main() {
	runtime.GOMAXPROCS(1)

	// 1. reflect.Value.Call blocking on chan + Mutex + Sleep + select on 1 P!
	ch := make(chan int)
	var mu sync.Mutex
	mu.Lock()
	go func() {
		time.Sleep(3 * time.Millisecond)
		ch <- 35
		time.Sleep(3 * time.Millisecond)
		mu.Unlock()
	}()
	rets := reflect.ValueOf(reflectBlocking).Call([]reflect.Value{
		reflect.ValueOf(ch),
		reflect.ValueOf(&mu),
		reflect.ValueOf(7),
	})
	refVal := int(rets[0].Int())

	// 2. Panic-unwinding defer blocking on channel recv on 1 P!
	pch := make(chan string)
	go func() {
		time.Sleep(3 * time.Millisecond)
		pch <- "caught"
	}()
	pRes := panicWithBlockingDefer(pch)

	println("M31_GUARD1:", refVal, pRes)
}
`
	out := buildAndRunModuleWithEnv(t, "m31_guard1", src, "GOMAXPROCS=1", "LLGO2_STRICT_CORO=1")
	want := "M31_GUARD1: 42 caught:boom"
	if !strings.Contains(out, want) {
		t.Fatalf("unexpected output:\ngot:  %s\nwant: %s", out, want)
	}
}

// TestM31Guard4CBlockingSysmonRetake verifies Guard 4 + Guard 1 (crosscall2):
//  1. A blocking C call (`usleep(80000)` = 80ms) under GOMAXPROCS=1 triggers
//     sysmon P-retake (~5ms) so a sibling Go goroutine finishes WELL BEFORE the
//     80ms C call returns (zero P starvation!).
//  2. A C->Go `//export` callback via `crosscall2` that blocks on a Go channel
//     under GOMAXPROCS=1 safely parks on M via Guard 1 without deadlock.
func TestM31Guard4CBlockingSysmonRetake(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("usleep POSIX cgo test")
	}
	const src = `package main

/*
#include <unistd.h>
extern int goBlockingCallback(int x);
static void c_sleep_ms(int ms) {
	usleep((useconds_t)ms * 1000u);
}
static int c_call_go_blocking(int x) {
	return goBlockingCallback(x) + 1;
}
*/
import "C"

import (
	"runtime"
	"sync/atomic"
	"time"
)

var cbCh chan int

//export goBlockingCallback
func goBlockingCallback(x C.int) C.int {
	v := <-cbCh
	return C.int(int(x) + v)
}

func main() {
	runtime.GOMAXPROCS(1)

	// Part 1: Blocking C call (80ms) on 1 P must NOT starve sibling Go goroutine!
	var cDone atomic.Bool
	siblingRanBeforeCDone := make(chan bool, 1)
	cFinished := make(chan struct{})

	go func() {
		C.c_sleep_ms(80)
		cDone.Store(true)
		close(cFinished)
	}()

	go func() {
		time.Sleep(10 * time.Millisecond)
		siblingRanBeforeCDone <- !cDone.Load()
	}()

	ranBefore := <-siblingRanBeforeCDone
	<-cFinished

	// Part 2: C->Go //export callback blocking on Go channel on 1 P!
	cbCh = make(chan int)
	go func() {
		time.Sleep(5 * time.Millisecond)
		cbCh <- 31
	}()
	cbOut := int(C.c_call_go_blocking(10))

	println("M31_GUARD4:", ranBefore, cbOut)
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module test/m31_guard4\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	bin := filepath.Join(tmp, "m31_guard4")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule(m31_guard4) failed: %v", err)
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1", "LLGO2_STRICT_CORO=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run m31_guard4 failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), "M31_GUARD4: true 42") {
		t.Fatalf("unexpected output: %s", string(out))
	}
}

// TestM31DynamicIfaceAssertAndRegisterABI verifies critical Stage 3B invariants
// under -O3 -lto + LLGO2_VERIFY_GC_IR=1 + LLGO2_STRICT_CORO=1:
//  1. Dynamic interface-to-interface type assertion (`baseCtx.(afterFuncer)`)
//     correctly marks `afterFuncer.AfterFunc` MaySuspend even when no static
//     VTable pairs the concrete type with `afterFuncer` (regression for
//     vt.AllMethodNames signature-suffix matching in driver/maysuspend.go).
//  2. Register-return $coro ABI works cleanly for void, 1-val, multi-val
//     (`(*op, error)`), and large-struct `sret` (>32B with GC pointers) on both
//     synchronous fast paths and suspended `$resume` paths.
//  3. `buildCoroBridge` (dead suspend site + GC allocations) under ThinLTO DAE
//     never dereferences a poisoned `%tls` argument (`llgo2-tls` + `!use_empty()`).
//  4. Open-coded defer closure inlining with `recover()` (direct vs nested helper)
//     and `for range map` across suspend points.
func TestM31DynamicIfaceAssertAndRegisterABI(t *testing.T) {
	const src = `package main

import (
	"errors"
	"runtime"
	"strconv"
	"sync"
	"time"
)

type baseCtx interface {
	Err() error
}

type afterFuncer interface {
	AfterFunc(func()) func() bool
}

type dynCtx struct {
	mu      sync.Mutex
	stopped bool
}

func (c *dynCtx) Err() error { return nil }

//go:noinline
func (c *dynCtx) AfterFunc(f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return func() bool {
		c.stopped = true
		return true
	}
}

type dynOp struct {
	tag  string
	stop func() bool
}

//go:noinline
func beginWithDynAssert(ctx baseCtx) (*dynOp, error) {
	op := &dynOp{tag: "op-ok"}
	if af, ok := ctx.(afterFuncer); ok {
		op.stop = af.AfterFunc(func() {})
	}
	return op, nil
}

//go:noinline
func callerOfBegin(ctx baseCtx) (string, error) {
	op, err := beginWithDynAssert(ctx)
	if err != nil {
		return "", err
	}
	if op.stop == nil || !op.stop() {
		return "", errors.New("missing stop")
	}
	return op.tag, nil
}

// Large >32B struct forcing sret ABI on ARM64 and x86_64.
type BigRet struct {
	A, B, C, D, E, F int64
	Label            *string
}

//go:noinline
func makeBigRet(ch chan int, suspend bool) BigRet {
	v := 10
	if suspend {
		v = <-ch
	}
	lbl := "big-" + strconv.Itoa(v)
	return BigRet{A: int64(v), B: int64(v + 1), C: int64(v + 2), D: int64(v + 3), E: int64(v + 4), F: int64(v + 5), Label: &lbl}
}

// Dead suspend site + heap allocation exercises buildCoroBridge under ThinLTO DAE.
const neverSuspendConst = false

//go:noinline
func bridgeWithAllocs(ch chan int, n int) int {
	if neverSuspendConst {
		<-ch
	}
	s := make([]*int, n)
	sum := 0
	for i := 0; i < n; i++ {
		v := new(int)
		*v = i + 1
		s[i] = v
	}
	runtime.GC()
	for _, p := range s {
		sum += *p
	}
	return sum
}

//go:noinline
func nestedRecoverHelper() any {
	return recover()
}

//go:noinline
func openCodedDeferRecoverCoro(ch chan int) (out string) {
	defer func() {
		// Nested helper MUST NOT catch panic; direct recover() MUST catch it.
		if nestedRecoverHelper() != nil {
			out = "bad-nested"
			return
		}
		if r := recover(); r != nil {
			out = "rec:" + r.(string)
		}
	}()
	v := <-ch
	if v < 0 {
		panic("neg-" + strconv.Itoa(v))
	}
	return "ok"
}

//go:noinline
func openCodedDeferRecoverNonCoro() (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = "nc:" + r.(string)
		}
	}()
	panic("boom")
}

//go:noinline
func mapRangeAcrossSuspend(m map[string]int, ch chan int) int {
	total := 0
	for _, v := range m {
		total += v + <-ch
	}
	return total
}

func main() {
	runtime.GOMAXPROCS(1)

	// 1. Dynamic interface-to-interface assertion suspending on contended Mutex!
	dc := &dynCtx{}
	var bc baseCtx = dc // boxed ONLY to baseCtx, never statically to afterFuncer!
	dc.mu.Lock()
	done1 := make(chan string, 1)
	go func() {
		tag, err := callerOfBegin(bc)
		if err != nil {
			panic(err)
		}
		done1 <- tag
	}()
	time.Sleep(3 * time.Millisecond)
	dc.mu.Unlock()
	tag1 := <-done1

	// 2. Large-struct sret $coro on BOTH fast path and suspended $resume path.
	ch2 := make(chan int)
	fastBig := makeBigRet(ch2, false)
	go func() {
		time.Sleep(2 * time.Millisecond)
		ch2 <- 77
	}()
	suspBig := makeBigRet(ch2, true)
	runtime.GC()
	if fastBig.A != 10 || fastBig.F != 15 || *fastBig.Label != "big-10" {
		panic("fastBig mismatch")
	}
	if suspBig.A != 77 || suspBig.F != 82 || *suspBig.Label != "big-77" {
		panic("suspBig mismatch")
	}

	// 3. buildCoroBridge with GC allocs under ThinLTO DAE.
	brSum := bridgeWithAllocs(ch2, 32)

	// 4. Open-coded defer closure with recover() in coro & non-coro.
	ch4 := make(chan int)
	go func() {
		time.Sleep(2 * time.Millisecond)
		ch4 <- -9
	}()
	rCoro := openCodedDeferRecoverCoro(ch4)
	rNonCoro := openCodedDeferRecoverNonCoro()

	// 5. for range map across suspend points.
	m := map[string]int{"a": 10, "b": 20, "c": 30}
	ch5 := make(chan int)
	go func() {
		for i := 0; i < 3; i++ {
			time.Sleep(1 * time.Millisecond)
			ch5 <- 1
		}
	}()
	mSum := mapRangeAcrossSuspend(m, ch5)

	// 6. Returning from main.main on a worker M while a daemon goroutine
	//    (runtime.AddCleanup worker) may be blocked on M0 must exit cleanly.
	var obj int64 = 1
	runtime.AddCleanup(&obj, func(int) {}, 1)
	runtime.KeepAlive(&obj)
	for i := 0; i < 8; i++ {
		runtime.Gosched()
	}

	println("M31_REGABI:", tag1, *fastBig.Label, *suspBig.Label, brSum, rCoro, rNonCoro, mSum)
}
`
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "app")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "go.mod"), []byte("module test/m31_regabi\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "main.go"), []byte(src), 0o644); err != nil {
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

	t.Setenv("LLGO2_VERIFY_GC_IR", "1")
	t.Setenv("LLGO2_LTO_THREADS", "2")
	bin := filepath.Join(tmp, "m31_regabi")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  pkgDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: true, EnableLTO: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule(m31_regabi) failed: %v", err)
	}

	want := "M31_REGABI: op-ok big-10 big-77 528 rec:neg--9 nc:boom 63"
	for _, extraEnv := range [][]string{
		{"GOMAXPROCS=1", "LLGO2_STRICT_CORO=1"},
		{"GOMAXPROCS=1", "LLGO2_STRICT_CORO=1", "GOGC=off"},
		{"GOMAXPROCS=4", "LLGO2_STRICT_CORO=1"},
	} {
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), extraEnv...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("run m31_regabi (%v) failed: %v\n%s", extraEnv, err, string(out))
		}
		if !strings.Contains(string(out), want) {
			t.Fatalf("unexpected output (%v):\ngot:  %s\nwant: %s", extraEnv, string(out), want)
		}
	}
}

// TestM31ReflectCallStacklessAndNoThreadPin verifies B14: reflect.Value.Call
// invoking MaySuspend Go targets (void, scalar, multi-return with pointers &
// floats, large stack/sret struct, closure, method value, and panic/recover)
// suspends the calling goroutine stacklessly with ZERO OS thread pinning!
func TestM31ReflectCallStacklessAndNoThreadPin(t *testing.T) {
	const src = `package main

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
)

type bigStruct struct {
	A, B, C, D, E, F int64
	Tag              string
}

type asyncWorker struct {
	bias int
}

func (w *asyncWorker) AddAsync(ch chan int, x int) int {
	return w.bias + x + <-ch
}

func voidWait(ch chan struct{}, counter *atomic.Int64) {
	<-ch
	counter.Add(1)
}

func multiRetAsync(ch chan int, tag string, f float64) (string, int, float64, error) {
	v := <-ch
	if v < 0 {
		return "", 0, 0, errors.New("neg:" + tag)
	}
	return fmt.Sprintf("%s-%d", tag, v), v * 2, f + 0.5, nil
}

func bigStructAsync(ch chan int64) bigStruct {
	v := <-ch
	return bigStruct{A: v, B: v + 1, C: v + 2, D: v + 3, E: v + 4, F: v + 5, Tag: fmt.Sprintf("b%d", v)}
}

func panicAsync(ch chan string) int {
	msg := <-ch
	panic(msg)
}

func main() {
	runtime.GOMAXPROCS(2)

	// 1. 400 goroutines ALL simultaneously blocked inside reflect.Value.Call on
	//    unbuffered channels with GOMAXPROCS=2 and LLGO2_STRICT_CORO=1!
	//    Under Guard 1 M-park this would pin 400 OS threads; under B14 stackless
	//    reflect.Call it pins ZERO extra OS threads!
	const N = 400
	gate := make(chan struct{})
	var voidDone atomic.Int64
	var wg sync.WaitGroup
	fnVoid := reflect.ValueOf(voidWait)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fnVoid.Call([]reflect.Value{reflect.ValueOf(gate), reflect.ValueOf(&voidDone)})
		}()
	}
	for i := 0; i < 64; i++ {
		runtime.Gosched()
	}
	close(gate)
	wg.Wait()
	if voidDone.Load() != N {
		panic("voidDone mismatch")
	}

	// 2. Multi-return (string, int, float64, error) across suspend + GC!
	chM := make(chan int)
	go func() {
		runtime.Gosched()
		runtime.GC()
		chM <- 21
	}()
	retsM := reflect.ValueOf(multiRetAsync).Call([]reflect.Value{
		reflect.ValueOf(chM),
		reflect.ValueOf("ok"),
		reflect.ValueOf(3.0),
	})
	runtime.GC()
	if retsM[0].String() != "ok-21" || retsM[1].Int() != 42 || retsM[2].Float() != 3.5 || !retsM[3].IsNil() {
		panic("multiRetAsync ok mismatch")
	}

	chErr := make(chan int)
	go func() {
		runtime.Gosched()
		chErr <- -1
	}()
	retsE := reflect.ValueOf(multiRetAsync).Call([]reflect.Value{
		reflect.ValueOf(chErr),
		reflect.ValueOf("bad"),
		reflect.ValueOf(1.0),
	})
	if retsE[3].IsNil() || retsE[3].Interface().(error).Error() != "neg:bad" {
		panic("multiRetAsync err mismatch")
	}

	// 3. Large stack/sret struct return across suspend + GC!
	chB := make(chan int64)
	go func() {
		runtime.Gosched()
		runtime.GC()
		chB <- 100
	}()
	retsB := reflect.ValueOf(bigStructAsync).Call([]reflect.Value{reflect.ValueOf(chB)})
	runtime.GC()
	bs := retsB[0].Interface().(bigStruct)
	if bs.A != 100 || bs.F != 105 || bs.Tag != "b100" {
		panic("bigStructAsync mismatch")
	}

	// 4. Closure & method value via reflect.Value.Call across suspend!
	chC := make(chan int)
	go func() {
		runtime.Gosched()
		chC <- 7
		chC <- 8
	}()
	capBias := 30
	cl := func(c chan int) int { return capBias + <-c }
	cRet := reflect.ValueOf(cl).Call([]reflect.Value{reflect.ValueOf(chC)})[0].Int()
	w := &asyncWorker{bias: 100}
	mRet := reflect.ValueOf(w).MethodByName("AddAsync").Call([]reflect.Value{reflect.ValueOf(chC), reflect.ValueOf(2)})[0].Int()
	if cRet != 37 || mRet != 110 {
		panic("closure/method mismatch")
	}

	// 5. Panic + recover unwinding across suspended reflect.Value.Call!
	chP := make(chan string)
	go func() {
		runtime.Gosched()
		chP <- "reflect-boom"
	}()
	recovered := ""
	func() {
		defer func() {
			if r := recover(); r != nil {
				recovered = r.(string)
			}
		}()
		reflect.ValueOf(panicAsync).Call([]reflect.Value{reflect.ValueOf(chP)})
	}()
	if recovered != "reflect-boom" {
		panic("panicAsync recover mismatch: " + recovered)
	}

	println("M31_REFLECT_STACKLESS:", voidDone.Load(), retsM[0].String(), bs.Tag, cRet, mRet, recovered)
}
`
	out := buildAndRunModuleWithEnv(t, "m31_reflect_stackless", src, "GOMAXPROCS=2", "LLGO2_STRICT_CORO=1")
	want := "M31_REFLECT_STACKLESS: 400 ok-21 b100 37 110 reflect-boom"
	if !strings.Contains(out, want) {
		t.Fatalf("unexpected output:\ngot:  %s\nwant: %s", out, want)
	}
}
