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

// TestM37CoroDetaintAndGuard1PanicSafety verifies C1 (part 1) & C5:
//   - fmt.Errorf, fmt.Sprintf, fmt.Fprintf(&bytes.Buffer, ...), sync.(*Pool).Get/Put,
//     time.Time.String, and sync.Map.Store/Load do NOT virally taint callers into $coro.
//   - Panicking inside a Guard-1 nosuspend wrapper (e.g. fmt.Sprintf calling a panicking
//     String() method) and recovering in an outer defer NEVER leaks tls.no_suspend_depth
//     (subsequent channel suspension runs cleanly under LLGO2_STRICT_CORO=1).
//   - Even if a custom String() method genuinely blocks on a channel inside fmt.Errorf,
//     Guard-1 M-park + P-handoff completes cleanly without deadlock under GOMAXPROCS=1.
func TestM37CoroDetaintAndGuard1PanicSafety(t *testing.T) {
	src := `package main

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"sync"
	"time"
)

type Resources struct {
	pool sync.Pool
	m    sync.Map
	tbl  map[int]int
}

//go:noinline
func invalid(msg string, id int) error {
	return fmt.Errorf("invalid %s: %d", msg, id)
}

//go:noinline
func validateLayout(x int) error {
	if x < 0 {
		return invalid("layout", x)
	}
	return nil
}

//go:noinline
func (r *Resources) getLocked(id int) (int, error) {
	v, ok := r.tbl[id]
	if !ok {
		return 0, invalid("missing", id)
	}
	return v, nil
}

//go:noinline
func (r *Resources) getPutPool() int {
	v := r.pool.Get()
	if v == nil {
		b := make([]byte, 32)
		r.pool.Put(b)
		return len(b)
	}
	b := v.([]byte)
	r.pool.Put(b)
	return len(b)
}

//go:noinline
func formatInMemory(a, b int) string {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "k=%d,v=%d", a, b)
	return buf.String()
}

//go:noinline
func decodeValidateInstantiate(ctx context.Context, r *Resources, id int) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := validateLayout(id); err != nil {
		return 0, err
	}
	r.m.Store(id, id*3)
	v, err := r.getLocked(id)
	if err != nil {
		return 0, err
	}
	_ = time.Unix(1700000000, 0).String()
	return v, nil
}

type panicStringer struct{}

func (panicStringer) String() string {
	panic("boom-in-stringer")
}

type blockingStringer struct {
	ch chan string
}

func (b blockingStringer) String() string {
	return <-b.ch
}

//go:noinline
func recoverFmtPanic() (got string) {
	defer func() {
		if r := recover(); r != nil {
			got = fmt.Sprintf("recovered:%v", r)
		}
	}()
	// Nested panic inside fmt.Sprintf (which is a Guard-1 nosuspend leaf wrapper)
	// that escapes fmt.(*pp).catchPanic via explicit panic after Sprintf check,
	// AND direct String() panic recovered inside fmt + outer recover test.
	_ = fmt.Sprintf("x=%v", panicStringer{})
	panic("outer-boom")
}

//go:noinline
func testGuard1DirectPanic() (recovered bool) {
	defer func() {
		if recover() != nil {
			recovered = true
		}
	}()
	// Trigger a nil-deref or panic inside sync.Pool.New (Guard-1 wrapper sync.(*Pool).Get!)
	var p sync.Pool
	p.New = func() any {
		panic("pool-new-panic")
	}
	_ = p.Get()
	return false
}

func main() {
	runtime.GOMAXPROCS(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := &Resources{tbl: map[int]int{7: 42}}
	v, err := decodeValidateInstantiate(ctx, r, 7)
	if err != nil || v != 42 {
		panic(fmt.Sprintf("decodeValidateInstantiate mismatch: %d %v", v, err))
	}
	if s := formatInMemory(3, 9); s != "k=3,v=9" {
		panic("formatInMemory mismatch: " + s)
	}
	if n := r.getPutPool(); n != 32 {
		panic("getPutPool mismatch")
	}

	// Verify hot synchronous path does 0 extra heap allocs across 2000 iterations.
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	acc := 0
	for i := 0; i < 2000; i++ {
		if err := validateLayout(i); err != nil {
			panic(err)
		}
		got, err := r.getLocked(7)
		if err != nil {
			panic(err)
		}
		acc += got
	}
	runtime.ReadMemStats(&m1)
	if acc != 2000*42 {
		panic("acc mismatch")
	}
	if m1.Mallocs-m0.Mallocs > 4 {
		panic(fmt.Sprintf("hot non-coro error-checked path allocated: %d", m1.Mallocs-m0.Mallocs))
	}

	// 1. Panic inside Guard-1 wrappers (fmt.Sprintf & sync.Pool.Get) + recover.
	if got := recoverFmtPanic(); got != "recovered:outer-boom" {
		panic("recoverFmtPanic mismatch: " + got)
	}
	if !testGuard1DirectPanic() {
		panic("testGuard1DirectPanic failed to recover")
	}

	// 2. Verify no_suspend_depth did NOT leak: real stackless channel suspend MUST
	//    succeed cleanly under LLGO2_STRICT_CORO=1 and GOMAXPROCS=1!
	ch := make(chan int)
	go func() {
		ch <- 123
	}()
	gotCh := <-ch
	if gotCh != 123 {
		panic("channel suspend after Guard-1 panic failed")
	}

	// 3. Blocking String() inside Guard-1 fmt.Errorf under GOMAXPROCS=1 must not deadlock.
	sch := make(chan string)
	go func() {
		sch <- "unblocked-ok"
	}()
	berr := fmt.Errorf("blk:%v", blockingStringer{ch: sch})
	if berr.Error() != "blk:unblocked-ok" {
		panic("blockingStringer mismatch: " + berr.Error())
	}

	fmt.Printf("m37-detaint-ok acc=%d ch=%d\n", acc, gotCh)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m37detaint\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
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

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	bin := filepath.Join(t.TempDir(), "m37_detaint"+exeSuffix)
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

	// Verify on darwin/linux via nm that de-tainted hot functions are NOT lowered to $coro.
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if nmOut, err := exec.Command("nm", bin).CombinedOutput(); err == nil {
			syms := string(nmOut)
			for _, forbidden := range []string{
				"m37detaint.invalid$coro",
				"m37detaint.validateLayout$coro",
				"m37detaint.(*Resources).getLocked$coro",
				"m37detaint.(*Resources).getPutPool$coro",
				"m37detaint.formatInMemory$coro",
				"m37detaint.decodeValidateInstantiate$coro",
				"fmt.Errorf$coro",
				"fmt.Sprintf$coro",
				"sync.(*Pool).Get$coro",
				"sync.(*Pool).Put$coro",
			} {
				if strings.Contains(syms, forbidden) {
					t.Fatalf("unexpected viral $coro symbol %q in binary", forbidden)
				}
			}
		}
	}

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "LLGO2_STRICT_CORO=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("m37_detaint failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if got != "m37-detaint-ok acc=84000 ch=123" {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("C1/C5 De-taint & Guard-1 Panic Safety PASSED: %s", got)
}

// TestM37EscapeAnalysisAlignment verifies C1 (part 2) escape analysis improvements:
//   1. Non-escaping dynamic-cap make([]uint64, n) / make([]byte, n) / make([]*int64, n)
//      uses a 64B stack buffer (0 heap allocs when cap*elemSz <= 64, clean heap fallback above)
//      and never retains dead pointers across loop iterations.
//   2. Non-escaping append([]uint64(nil), ...) uses a 64B stack buffer (including inside loops).
//   3. Non-escaping closures inside loops allocate 0 heap objects.
//   4. Loop-local allocations stored to a slot and read across multi-block if/else stay on stack.
func TestM37EscapeAnalysisAlignment(t *testing.T) {
	src := `package main

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
)

//go:noinline
func sumSliceU64(s []uint64) uint64 {
	var acc uint64
	for _, v := range s {
		acc += v
	}
	return acc
}

//go:noinline
func sumSliceBytes(b []byte) int {
	acc := 0
	for _, v := range b {
		acc += int(v)
	}
	return acc
}

//go:noinline
func dynMakeU64(n int) uint64 {
	s := make([]uint64, n)
	for i := 0; i < n; i++ {
		s[i] = uint64(i + 1)
	}
	return sumSliceU64(s)
}

//go:noinline
func dynMakeBytes(n int) int {
	b := make([]byte, n)
	for i := 0; i < n; i++ {
		b[i] = byte(i & 0x7f)
	}
	return sumSliceBytes(b)
}

//go:noinline
func loopAppendU64(n int) uint64 {
	var total uint64
	for i := 0; i < n; i++ {
		s := append([]uint64(nil), uint64(i), uint64(i+1), uint64(i+2), uint64(i+3))
		total += sumSliceU64(s)
	}
	return total
}

//go:noinline
func applyNoEsc(fn func(int) int, x int) int {
	return fn(x)
}

//go:noinline
func loopClosureNoEsc(n, base int) int {
	sum := 0
	for i := 0; i < n; i++ {
		k := base + i
		sum += applyNoEsc(func(x int) int {
			return x + k
		}, i)
	}
	return sum
}

type Pair struct {
	A, B int64
}

//go:noinline
func readPairA(p *Pair) int64 { return p.A + 1 }

//go:noinline
func readPairB(p *Pair) int64 { return p.B + 2 }

//go:noinline
func loopMultiBlockSlot(n int) int64 {
	var sum int64
	for i := 0; i < n; i++ {
		p := &Pair{A: int64(i), B: int64(i * 2)}
		if i&1 == 0 {
			sum += readPairA(p)
		} else {
			sum += readPairB(p)
		}
	}
	return sum
}

//go:noinline
func sumPtrSlice(ps []*int64) int64 {
	var s int64
	for _, p := range ps {
		if p != nil {
			s += *p
		}
	}
	return s
}

//go:noinline
func testDynPtrSliceNoRetain(dead *atomic.Int32) int64 {
	var acc int64
	for iter := 0; iter < 4; iter++ {
		n := 4
		if iter > 0 {
			n = 1
		}
		ps := make([]*int64, n)
		if iter == 0 {
			x := new(int64)
			*x = 77
			runtime.SetFinalizer(x, func(*int64) { dead.Add(1) })
			ps[3] = x
		}
		acc += sumPtrSlice(ps)
	}
	for i := 0; i < 12; i++ {
		runtime.GC()
		if dead.Load() > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	return acc
}

func main() {
	const N = 2000

	// Warm up
	_ = dynMakeU64(6)
	_ = dynMakeBytes(48)
	_ = loopAppendU64(10)
	_ = loopClosureNoEsc(10, 5)
	_ = loopMultiBlockSlot(10)

	var m0, m1 runtime.MemStats

	// 1a. Dynamic make([]uint64, n) within 64B stack buffer (n=0..8): 0 heap allocs!
	runtime.ReadMemStats(&m0)
	var uSum uint64
	for i := 0; i < N; i++ {
		uSum += dynMakeU64((i % 8) + 1)
	}
	runtime.ReadMemStats(&m1)
	if m1.Mallocs-m0.Mallocs > 4 {
		panic(fmt.Sprintf("dynMakeU64(<=8) allocated %d times", m1.Mallocs-m0.Mallocs))
	}
	// 1b. Dynamic make([]uint64, 32) above 64B must seamlessly fall back to heap!
	if got := dynMakeU64(32); got != 32*33/2 {
		panic(fmt.Sprintf("dynMakeU64(32) mismatch: %d", got))
	}
	if got := dynMakeU64(0); got != 0 {
		panic(fmt.Sprintf("dynMakeU64(0) mismatch: %d", got))
	}

	// 1c. Dynamic make([]byte, n) within 64B: 0 heap allocs!
	runtime.ReadMemStats(&m0)
	bSum := 0
	for i := 0; i < N; i++ {
		bSum += dynMakeBytes((i % 64) + 1)
	}
	runtime.ReadMemStats(&m1)
	if m1.Mallocs-m0.Mallocs > 4 {
		panic(fmt.Sprintf("dynMakeBytes(<=64) allocated %d times", m1.Mallocs-m0.Mallocs))
	}
	if got := dynMakeBytes(120); got != 119*120/2 {
		panic(fmt.Sprintf("dynMakeBytes(120) mismatch: %d", got))
	}

	// 2. Non-escaping 64B append([]uint64(nil), ...) inside loop: 0 heap allocs!
	runtime.ReadMemStats(&m0)
	aSum := loopAppendU64(N)
	runtime.ReadMemStats(&m1)
	if m1.Mallocs-m0.Mallocs > 4 {
		panic(fmt.Sprintf("loopAppendU64 allocated %d times", m1.Mallocs-m0.Mallocs))
	}

	// 3. Non-escaping closure inside loop: 0 heap allocs!
	runtime.ReadMemStats(&m0)
	cSum := loopClosureNoEsc(N, 7)
	runtime.ReadMemStats(&m1)
	if m1.Mallocs-m0.Mallocs > 4 {
		panic(fmt.Sprintf("loopClosureNoEsc allocated %d times", m1.Mallocs-m0.Mallocs))
	}

	// 4. Multi-block if/else loop-local &Pair{}: 0 heap allocs!
	runtime.ReadMemStats(&m0)
	pSum := loopMultiBlockSlot(N)
	runtime.ReadMemStats(&m1)
	if m1.Mallocs-m0.Mallocs > 4 {
		panic(fmt.Sprintf("loopMultiBlockSlot allocated %d times", m1.Mallocs-m0.Mallocs))
	}

	// 5. Dynamic pointer slice stack buffer clears dead pointers across loop iterations.
	var dead atomic.Int32
	ptrAcc := testDynPtrSliceNoRetain(&dead)
	if ptrAcc != 77 || dead.Load() != 1 {
		panic(fmt.Sprintf("dynPtrSlice GC check failed: acc=%d dead=%d", ptrAcc, dead.Load()))
	}

	// 6. Dynamic-cap stack slice feeding a short-circuit PHI (bug491 regression: exitBBs[bi] = joinBB).
	{
		x := 1
		f := func() int { x = 3; return 2 }
		a, b, c := make([]int, x), f(), make([]int, x)
		if len(a) != 1 || b != 2 || len(c) != 3 {
			panic(fmt.Sprintf("dynMake short-circuit PHI failed: %d %d %d", len(a), b, len(c)))
		}
	}

	fmt.Printf("m37-escape-ok u=%d b=%d a=%d c=%d p=%d\n", uSum, bSum, aSum, cSum, pSum)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m37escape\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	// Also verify -O0 IR emission + LLVM verifier on dynamic-cap FlagStackSlice + short-circuit PHI.
	if be0, err := llvm.New(spec, backend.OptO0, false); err != nil {
		t.Fatal(err)
	} else {
		defer be0.Close()
		if _, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "m37phi",
			GoVersion: "go1.26",
			Target:    spec,
			Sources: []frontend.SourceFile{{
				Name: "p.go",
				Src:  "package m37phi\n\nfunc F(n int) bool {\n\ta := make([]int, n)\n\tb := make([]int, n+1)\n\treturn len(a) != 1 || len(b) != 2\n}\n",
			}},
			Backend: be0,
			Opts:    backend.Options{OptLevel: backend.OptO0, EmitIR: true, EmitObject: false},
		}); err != nil {
			t.Fatalf("CompilePackage(-O0 dynamic stack slice PHI) failed: %v", err)
		}
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	exeSuffix := ""
	if runtime.GOOS == "windows" {
		exeSuffix = ".exe"
	}
	bin := filepath.Join(t.TempDir(), "m37_escape"+exeSuffix)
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
		t.Fatalf("m37_escape failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m37-escape-ok ") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("C1 Escape Analysis Alignment PASSED: %s", got)
}

// TestM37InterpreterLoopNativeAndDirectSiteSave verifies C2:
//   - A large Wasm-style interpreter switch loop with cold fmt.Errorf + cold ctx.Err()
//     compiles as a 100% pure native non-$coro function.
//   - A large Wasm-style interpreter switch loop that DOES have a genuine suspending
//     host-call arm compiles its fast-path $coro body using direct per-site SSA saves
//     (ZERO .spill_* allocas in $coro!) while still suspending and resuming accurately
//     across real channel waits under GOMAXPROCS=1 and GOMAXPROCS=4 with LLGO2_STRICT_CORO=1.
func TestM37InterpreterLoopNativeAndDirectSiteSave(t *testing.T) {
	// 1. IR check for direct per-site SSA save (zero .spill_* allocas in $coro).
	irSrc := `package m37vm

//go:noinline
func RunWithHost(code []byte, ch chan int64) int64 {
	var acc int64 = 1
	var aux int64 = 7
	pc := 0
	for pc < len(code) {
		op := code[pc]
		pc++
		switch op {
		case 0:
			acc += aux
		case 1:
			acc ^= 0x55
		case 2:
			aux += 3
		case 3:
			acc += <-ch
		default:
			acc += int64(op)
		}
	}
	return acc + aux
}
`
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	beIR, err := llvm.New(spec, backend.OptO0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer beIR.Close()
	irRes, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "m37vm",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "vm.go", Src: irSrc}},
		Backend:   beIR,
		Opts:      backend.Options{OptLevel: backend.OptO0, EmitIR: true, EmitObject: false},
	})
	if err != nil {
		t.Fatalf("CompilePackage(m37vm) failed: %v", err)
	}
	foundCoro := false
	foundRescoro := false
	for _, chunk := range strings.Split(irRes.IR, "\ndefine ")[1:] {
		nl := strings.IndexByte(chunk, '\n')
		if nl < 0 {
			continue
		}
		header := chunk[:nl]
		body := chunk
		if end := strings.Index(body, "\n}\n"); end >= 0 {
			body = body[:end+2]
		}
		if strings.Contains(header, "RunWithHost$coro") {
			foundCoro = true
			if strings.Contains(body, ".spill_") {
				t.Fatalf("expected RunWithHost$coro (useDirectSiteSave) to have ZERO .spill_* allocas:\ndefine %s", body)
			}
		}
		if strings.Contains(header, "RunWithHost$rescoro") {
			foundRescoro = true
		}
	}
	if !foundCoro || !foundRescoro {
		t.Fatalf("expected both RunWithHost$coro and RunWithHost$rescoro (foundCoro=%v foundRescoro=%v)", foundCoro, foundRescoro)
	}

	// 2. End-to-end execution of BOTH pure native interpreter loop AND suspending host-call interpreter loop.
	src := `package main

import (
	"context"
	"fmt"
	"runtime"
)

//go:noinline
func runSlotsPure(ctx context.Context, code []byte) (int64, error) {
	var acc int64 = 1
	pc := 0
	for pc < len(code) {
		if pc&255 == 255 {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
		}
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
		case 255:
			return 0, fmt.Errorf("trap at pc=%d acc=%d", pc, acc)
		default:
			acc += int64(op)
		}
	}
	return acc, nil
}

//go:noinline
func runSlotsWithHost(code []byte, ch chan int64) int64 {
	var acc int64 = 1
	var aux int64 = 7
	pc := 0
	for pc < len(code) {
		op := code[pc]
		pc++
		switch op {
		case 0:
			acc += aux
		case 1:
			acc ^= 0x55
		case 2:
			aux += 3
		case 3:
			v := <-ch
			acc += v
			aux += v & 7
		case 4:
			ch <- acc
		default:
			acc += int64(op)
		}
	}
	return acc + aux
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pureCode := make([]byte, 1600)
	for i := range pureCode {
		pureCode[i] = byte(i % 16)
	}
	pureRes, err := runSlotsPure(ctx, pureCode)
	if err != nil || pureRes == 0 {
		panic(fmt.Sprintf("runSlotsPure failed: %d %v", pureRes, err))
	}

	// Exercise real suspension and resumption through direct-SSA splitLoop under GOMAXPROCS=1 and 4.
	hostCode := []byte{0, 2, 1, 3, 0, 2, 4, 3, 1, 0, 3, 2, 4, 0}
	var want int64
	for _, procs := range []int{1, 4} {
		runtime.GOMAXPROCS(procs)
		ch := make(chan int64)
		done := make(chan int64, 1)
		go func() {
			done <- runSlotsWithHost(hostCode, ch)
		}()
		ch <- 100
		mid1 := <-ch
		ch <- 200
		ch <- 300
		mid2 := <-ch
		res := <-done
		if mid1 == 0 || mid2 == 0 {
			panic("unexpected zero mid")
		}
		if procs == 1 {
			want = res
		} else if res != want {
			panic(fmt.Sprintf("GOMAXPROCS=4 res %d != GOMAXPROCS=1 res %d", res, want))
		}
	}
	fmt.Printf("m37-vm-ok pure=%d host=%d\n", pureRes, want)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m37vme2e\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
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
	bin := filepath.Join(t.TempDir(), "m37_vm"+exeSuffix)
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

	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		if nmOut, err := exec.Command("nm", bin).CombinedOutput(); err == nil {
			syms := string(nmOut)
			for _, forbidden := range []string{
				"m37vme2e.runSlotsPure$coro",
				"m37vme2e.runSlotsPure$rescoro",
				"m37vme2e.runSlotsPure$resume",
			} {
				if strings.Contains(syms, forbidden) {
					t.Fatalf("expected pure interpreter loop runSlotsPure to be non-coro, found %q", forbidden)
				}
			}
		}
	}

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "LLGO2_STRICT_CORO=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("m37_vm failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m37-vm-ok ") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("C2 Interpreter Loop Native + Direct-SSA Save PASSED: %s", got)
}
