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

// TestM34NoSelfPtrSuppressesHeapPromotion verifies P0-2 (alloca promotion precision):
//   1. Non-self-pointer mutating methods (`st.Bind`, `st.Validate`) called on a
//      pointer-bearing local struct before a suspend site do NOT heap-promote the
//      local struct (0 mallocs/call on the synchronous fast path).
//   2. Soundness: `strings.Builder` (`abi.NoEscape` self-pointer) and `b.s = b.arr[:]`
//      (embedded array slice self-pointer) ARE still safely heap-promoted when live
//      across a real goroutine suspension!
func TestM34NoSelfPtrSuppressesHeapPromotion(t *testing.T) {
	src := `package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
)

type WorkState struct {
	Ptr   *int64
	Buf   []byte
	Count int64
}

//go:noinline
func (w *WorkState) Bind(p *int64, buf []byte) {
	w.Ptr = p
	w.Buf = buf
	w.Count++
}

var errBadState = errors.New("bad state")

//go:noinline
func (w *WorkState) Validate() error {
	if w.Ptr == nil || len(w.Buf) == 0 {
		return errBadState
	}
	w.Count += int64(w.Buf[0])
	return nil
}

//go:noinline
func coroZeroAllocLocalStruct(ch chan int64, p *int64, buf []byte) (int64, error) {
	var st WorkState
	st.Bind(p, buf)
	err := st.Validate()
	v := <-ch
	if err != nil {
		return 0, err
	}
	return st.Count + *st.Ptr + int64(st.Buf[0]) + v, nil
}

type SelfSliceBuf struct {
	arr [32]byte
	s   []byte
}

//go:noinline
func (b *SelfSliceBuf) InitSelfSlice(tag byte) {
	b.arr[0] = tag
	b.s = b.arr[:]
}

//go:noinline
func coroSelfPointersStaySound(ch chan int) string {
	var sb strings.Builder
	sb.WriteString("hello")

	var ssb SelfSliceBuf
	ssb.InitSelfSlice('A')

	// Real goroutine suspension forces frame materialization on heap.
	n := <-ch

	sb.WriteString("-resumed-")
	sb.WriteByte(byte('0' + n))
	ssb.arr[0] = 'Z'
	if len(ssb.s) != 32 || ssb.s[0] != 'Z' {
		panic("SelfSliceBuf dangling self-pointer after coro suspend/resume!")
	}
	return sb.String()
}

func main() {
	// 1. Verify 0 heap allocations/call on synchronous path of coroZeroAllocLocalStruct.
	ch := make(chan int64, 1)
	var val int64 = 10
	buf := []byte{5, 6, 7, 8}

	// Warm up
	for i := 0; i < 64; i++ {
		ch <- 1
		got, err := coroZeroAllocLocalStruct(ch, &val, buf)
		if err != nil || got != 22 {
			panic("warmup mismatch")
		}
	}

	var ms1, ms2 runtime.MemStats
	runtime.ReadMemStats(&ms1)
	const iters = 2000
	var acc int64
	for i := 0; i < iters; i++ {
		ch <- 1
		got, err := coroZeroAllocLocalStruct(ch, &val, buf)
		if err != nil {
			panic(err)
		}
		acc += got
	}
	runtime.ReadMemStats(&ms2)
	allocs := ms2.Mallocs - ms1.Mallocs
	if allocs > 8 {
		panic(fmt.Sprintf("expected ~0 heap allocs for %d iters, got %d (WorkState was over-promoted!)", iters, allocs))
	}

	// 2. Verify real suspension with strings.Builder & SelfSliceBuf is 100% sound.
	rch := make(chan int)
	var wg sync.WaitGroup
	var out string
	wg.Add(1)
	go func() {
		defer wg.Done()
		out = coroSelfPointersStaySound(rch)
	}()
	rch <- 7
	wg.Wait()
	if out != "hello-resumed-7" {
		panic("unexpected self-ptr output: " + out)
	}
	fmt.Printf("m34-noselfptr-ok acc=%d allocs=%d out=%s\n", acc, allocs, out)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m34noselfptr\n\ngo 1.24\n"), 0o644); err != nil {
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
	bin := filepath.Join(t.TempDir(), "m34_noselfptr"+exeSuffix)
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
		t.Fatalf("m34_noselfptr failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m34-noselfptr-ok acc=44000 ") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("P0-2 NoSelfPtr PASSED: %s", got)
}

// TestM34MaySuspendNarrowingAndLoopSplit verifies P0-2 & P2-2:
//   1. `context.(*cancelCtx).Err()` and `.Done()` do NOT taint callers into `$coro`.
//   2. A static non-empty interface (`SyncCloser`) is NOT polluted by an unrelated
//      suspending concrete type (`BlockingCloser`) boxed only into `any`/`io.Closer`.
//   3. A large interpreter loop (`>16` stmts) checking `ctx.Err()` + `atomic.Bool.Load()`
//      stays 100% native non-coro (zero `$coro` symbol!).
//   4. A large interpreter switch loop (`>600` MIR values) that DOES contain a real
//      suspend site splits cleanly into reducible `$coro` + cold `$rescoro`.
func TestM34MaySuspendNarrowingAndLoopSplit(t *testing.T) {
	src := `package main

import (
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

type BlockingCloser struct {
	ch chan struct{}
}

func (b *BlockingCloser) Close() error {
	<-b.ch
	return nil
}

func (b *BlockingCloser) Tag() int { return 99 }

type SyncCloser interface {
	Close() error
	Tag() int
}

type FastCloser struct {
	closed int64
}

func (f *FastCloser) Close() error {
	f.closed++
	return nil
}

func (f *FastCloser) Tag() int { return 1 }

//go:noinline
func runSyncInterpreter(ctx context.Context, stop *atomic.Bool, sc SyncCloser, ops []byte) (uint64, error) {
	var acc uint64 = 1
	pc := 0
	for {
		if pc >= len(ops) {
			_ = sc.Close()
			return acc, nil
		}
		if pc&63 == 0 {
			if stop.Load() {
				return acc, context.Canceled
			}
			if err := ctx.Err(); err != nil {
				return acc, err
			}
		}
		switch ops[pc] {
		case 0:
			acc += 1
		case 1:
			acc += 3
		case 2:
			acc ^= 0x55
		case 3:
			acc *= 3
		case 4:
			acc += uint64(pc)
		case 5:
			acc ^= uint64(pc << 1)
		case 6:
			acc += 11
		case 7:
			acc -= 2
		case 8:
			acc = (acc << 1) | 1
		case 9:
			acc = (acc >> 1) + 7
		case 10:
			acc += 17
		case 11:
			acc ^= 0xaa
		case 12:
			acc += 23
		case 13:
			acc *= 5
		case 14:
			acc += 31
		default:
			acc ^= 0xff
		}
		pc++
	}
}

//go:noinline
func runLargeHostInterpreter(hostCh chan uint64, ops []byte) uint64 {
	var acc uint64 = 7
	var r0, r1, r2, r3 uint64 = 1, 2, 3, 4
	pc := 0
	for pc < len(ops) {
		switch ops[pc] {
		case 0:
			r0 += acc + 1
		case 1:
			r1 += r0 + 2
		case 2:
			r2 += r1 + 3
		case 3:
			r3 += r2 + 4
		case 4:
			acc += r0 ^ r1
		case 5:
			acc += r1 ^ r2
		case 6:
			acc += r2 ^ r3
		case 7:
			acc += r3 ^ r0
		case 8:
			r0 = (r0 << 1) ^ r2
		case 9:
			r1 = (r1 << 1) ^ r3
		case 10:
			r2 = (r2 >> 1) + r0
		case 11:
			r3 = (r3 >> 1) + r1
		case 12:
			acc = acc*3 + r0
		case 13:
			acc = acc*5 + r1
		case 14:
			acc = acc*7 + r2
		case 15:
			acc = acc*11 + r3
		case 16:
			r0 += r1 + r2
		case 17:
			r1 += r2 + r3
		case 18:
			r2 += r3 + r0
		case 19:
			r3 += r0 + r1
		case 20:
			r0 ^= acc + 13
		case 21:
			r1 ^= acc + 17
		case 22:
			r2 ^= acc + 19
		case 23:
			r3 ^= acc + 23
		case 24:
			acc += r0 * 3
		case 25:
			acc += r1 * 5
		case 26:
			acc += r2 * 7
		case 27:
			acc += r3 * 9
		case 28:
			r0 += 29
			r1 ^= r0
		case 29:
			r2 += 31
			r3 ^= r2
		case 30:
			r0 += 37
			r2 += r0
		case 31:
			r1 += 41
			r3 += r1
		case 32:
			acc ^= (r0 + r1 + r2 + r3)
		case 33:
			r0 = r0*3 + 1
			r1 = r1*3 + 2
		case 34:
			r2 = r2*3 + 3
			r3 = r3*3 + 4
		case 35:
			acc += (r0 ^ r2) + (r1 ^ r3)
		case 36:
			r0 += uint64(pc) * 3
		case 37:
			r1 += uint64(pc) * 5
		case 38:
			r2 += uint64(pc) * 7
		case 39:
			r3 += uint64(pc) * 11
		case 40:
			// Genuine suspend point inside a large switch loop (>600 MIR values).
			acc += <-hostCh
		default:
			acc += r0 + r1 + r2 + r3
		}
		pc++
	}
	return acc + r0 + r1 + r2 + r3
}

func main() {
	// Keep BlockingCloser reachable via io.Closer and any (must NOT pollute SyncCloser!).
	bch := make(chan struct{})
	close(bch)
	var ic io.Closer = &BlockingCloser{ch: bch}
	var boxed any = ic
	_ = boxed
	_ = ic.Close()

	ctx, cancel := context.WithCancel(context.Background())
	var stop atomic.Bool
	fc := &FastCloser{}
	ops := make([]byte, 128)
	for i := range ops {
		ops[i] = byte(i & 15)
	}
	v1, err := runSyncInterpreter(ctx, &stop, fc, ops)
	if err != nil || fc.closed != 1 {
		panic("runSyncInterpreter active failed")
	}

	// Verify canceled context Err() and Done() work accurately under nosuspend wrapper.
	cancel()
	select {
	case <-ctx.Done():
	default:
		panic("ctx.Done not closed after cancel")
	}
	_, err2 := runSyncInterpreter(ctx, &stop, fc, ops)
	if err2 != context.Canceled {
		panic("expected context.Canceled")
	}

	// Verify large host interpreter suspends and resumes cleanly across 2 real host calls.
	hch := make(chan uint64)
	hops := make([]byte, 80)
	for i := range hops {
		hops[i] = byte(i % 40)
	}
	hops[15] = 40
	hops[60] = 40
	var gotHost uint64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		gotHost = runLargeHostInterpreter(hch, hops)
	}()
	hch <- 100
	hch <- 200
	wg.Wait()

	fmt.Printf("m34-narrow-ok v1=%d host=%d closed=%d\n", v1, gotHost, fc.closed)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m34narrow\n\ngo 1.24\n"), 0o644); err != nil {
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
	bin := filepath.Join(t.TempDir(), "m34_narrow"+exeSuffix)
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

	// Verify symbols on Unix/macOS where `nm` is standard:
	//   - runSyncInterpreter must NOT be lowered to $coro!
	//   - runLargeHostInterpreter MUST be loop-split into $rescoro!
	if nmBin, nerr := exec.LookPath("nm"); nerr == nil {
		nmOut, err := exec.Command(nmBin, bin).CombinedOutput()
		if err == nil {
			syms := string(nmOut)
			if strings.Contains(syms, "runSyncInterpreter$coro") {
				t.Fatalf("runSyncInterpreter was unexpectedly lowered to $coro! (ctx.Err / SyncCloser / atomic loop tainted it)")
			}
			if !strings.Contains(syms, "runLargeHostInterpreter$rescoro") {
				t.Fatalf("expected large loop runLargeHostInterpreter to split into $rescoro (reducible hot loop)")
			}
		}
	}

	for _, procs := range []string{"1", "4"} {
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), "GOMAXPROCS="+procs, "LLGO2_STRICT_CORO=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("m34_narrow (GOMAXPROCS=%s) failed: %v\n%s", procs, err, string(out))
		}
		got := strings.TrimSpace(string(out))
		if !strings.HasPrefix(got, "m34-narrow-ok ") || !strings.HasSuffix(got, " closed=1") {
			t.Fatalf("unexpected output (GOMAXPROCS=%s): %q", procs, got)
		}
		t.Logf("P0-2 Narrow+Split (GOMAXPROCS=%s) PASSED: %s", procs, got)
	}
}
