//go:build llgo2_llvm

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
	"github.com/xgo-dev/llgo2/target"
)

func runBoundedTestBinary(t *testing.T, bin string, timeout time.Duration) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(), "GOMEMLIMIT=512MiB")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s failed: err=%v\n%s", filepath.Base(bin), err, string(out))
	}
	return string(out)
}

func TestP3RuntimeOptimizations(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/p3rt\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const src = `package main

import (
	"fmt"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"
)

//go:noinline
func concatStr(a, b string) string { return a + b }

//go:noinline
func runeToStr(r rune) string { return string(r) }

func testStringAndRuneFastPaths() {
	base := "hello-world"
	if s1 := concatStr("", base); s1 != base || unsafe.StringData(s1) != unsafe.StringData(base) {
		panic("empty-left concat did not reuse backing string")
	}
	if s2 := concatStr(base, ""); s2 != base || unsafe.StringData(s2) != unsafe.StringData(base) {
		panic("empty-right concat did not reuse backing string")
	}
	var ms1, ms2 runtime.MemStats
	runtime.ReadMemStats(&ms1)
	var sink string
	for i := 0; i < 1000; i++ {
		sink = runeToStr(rune('A' + (i % 26)))
	}
	runtime.ReadMemStats(&ms2)
	if sink == "" || ms2.Mallocs-ms1.Mallocs > 8 {
		panic(fmt.Sprintf("ASCII string(rune) allocated unexpectedly: delta=%d", ms2.Mallocs-ms1.Mallocs))
	}
	if got := runeToStr('中'); got != "中" {
		panic("non-ASCII runeToStr mismatch: " + got)
	}
}

func testEnvCacheConsistency() {
	const key = "LLGO2_P3_ENV_TEST_KEY"
	if err := os.Setenv(key, "val1"); err != nil {
		panic(err)
	}
	found := false
	for _, kv := range os.Environ() {
		if kv == key+"=val1" {
			found = true
			break
		}
	}
	if !found {
		panic("env cache missed newly set key")
	}
	if err := os.Unsetenv(key); err != nil {
		panic(err)
	}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, key+"=") {
			panic("env cache returned unset key: " + kv)
		}
	}
}

func testGoschedCoroBurstAndRingChan() {
	// Spawn > 1 chunk (512) of short-lived goroutines exercising live_mask + Gosched + ring chan.
	ch := make(chan int, 7)
	var wg sync.WaitGroup
	const N = 512
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			runtime.Gosched()
			ch <- v
		}(i)
	}
	sum := 0
	for i := 0; i < N; i++ {
		sum += <-ch
	}
	wg.Wait()
	want := N * (N - 1) / 2
	if sum != want {
		panic(fmt.Sprintf("ring chan sum=%d want=%d", sum, want))
	}
	runtime.GC()
}

func testBurstScavengeAndFreeOSMemory() {
	// Allocate bursts of both small (64B/256B) and large (64KiB) objects,
	// trigger multiple GC cycles (exercising unlocked madvise, small-span scavenging,
	// and large-cache decay), and run concurrent allocations during FreeOSMemory.
	var keep [][]byte
	for round := 0; round < 4; round++ {
		var tmp [][]byte
		for i := 0; i < 2000; i++ {
			tmp = append(tmp, make([]byte, 256))
		}
		for i := 0; i < 32; i++ {
			b := make([]byte, 64*1024)
			b[0] = byte(round + i)
			tmp = append(tmp, b)
		}
		if round == 0 {
			keep = append(keep, tmp[0], tmp[len(tmp)-1])
		}
		tmp = nil
		runtime.GC()
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 500; i++ {
			b := make([]byte, 128)
			b[0] = byte(i)
		}
	}()
	debug.FreeOSMemory()
	wg.Wait()
	if len(keep) != 2 || len(keep[0]) != 256 || len(keep[1]) != 64*1024 {
		panic("retained slices corrupted across scavenge")
	}
}

func testNoScanMapAndReflect() {
	m := make(map[int]int64, 64)
	for i := 0; i < 256; i++ {
		m[i] = int64(i * 3)
	}
	for i := 0; i < 128; i++ {
		delete(m, i)
	}
	for i := 128; i < 256; i++ {
		if m[i] != int64(i*3) {
			panic("noscan map mismatch")
		}
	}
	type pair struct{ A, B int64 }
	s1 := []pair{{1, 2}, {3, 4}, {5, 6}}
	s2 := make([]pair, 3)
	if n := reflect.Copy(reflect.ValueOf(s2), reflect.ValueOf(s1)); n != 3 || s2[2].B != 6 {
		panic("noscan reflect.Copy mismatch")
	}
}

type deferGuardCtx struct {
	mu1 sync.Mutex
	mu2 sync.Mutex
	rw  sync.RWMutex
	val int64
}

//go:noinline
func (c *deferGuardCtx) addPair(delta int64, doPanic bool) int64 {
	c.mu1.Lock()
	c.mu2.Lock()
	defer c.mu2.Unlock()
	defer c.mu1.Unlock()
	c.val += delta
	if doPanic {
		panic("boom-under-lock")
	}
	return c.val
}

//go:noinline
func (c *deferGuardCtx) readRW() int64 {
	c.rw.RLock()
	defer c.rw.RUnlock()
	return c.val
}

func testDeferMutexNosuspendStress() {
	var ctx deferGuardCtx
	var wg sync.WaitGroup
	const workers = 4
	const iters = 200
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				ctx.addPair(1, false)
				_ = ctx.readRW()
			}
			// Verify DWARF-EH unwind out of a defer-guarded Mutex restores nosuspend depth cleanly.
			func() {
				defer func() {
					if r := recover(); r == nil {
						panic("expected panic under lock")
					}
				}()
				ctx.addPair(0, true)
			}()
		}(w)
	}
	wg.Wait()
	if ctx.val != workers*iters {
		panic(fmt.Sprintf("deferGuardCtx val=%d want=%d", ctx.val, workers*iters))
	}
}

func main() {
	testStringAndRuneFastPaths()
	testEnvCacheConsistency()
	testGoschedCoroBurstAndRingChan()
	testBurstScavengeAndFreeOSMemory()
	testNoScanMapAndReflect()
	testDeferMutexNosuspendStress()
	fmt.Println("P3_RUNTIME_OPT_OK")
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	bin := filepath.Join(t.TempDir(), "p3rt")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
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
		t.Fatalf("BuildModule: %v", err)
	}
	out := runBoundedTestBinary(t, bin, 30*time.Second)
	if !strings.Contains(out, "P3_RUNTIME_OPT_OK") {
		t.Fatalf("p3rt unexpected output:\n%s", out)
	}
}

func TestP3SignalZeroPollingAndDelivery(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGUSR1 netpoll self-pipe test is Unix-specific")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/p3sig\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const src = `package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGUSR1)

	// Let os/signal.loop sit idle parked on kqueue/epoll (0 Hz) and verify
	// negligible CPU usage (no 10 kHz busy polling), then verify rapid delivery.
	time.Sleep(20 * time.Millisecond) // let loop goroutine reach netpoll park
	var r1, r2 syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r1)
	time.Sleep(150 * time.Millisecond)
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &r2)
	cpuUs := (r2.Utime.Sec-r1.Utime.Sec)*1e6 + (int64(r2.Utime.Usec)-int64(r1.Utime.Usec)) +
		(r2.Stime.Sec-r1.Stime.Sec)*1e6 + (int64(r2.Stime.Usec)-int64(r1.Stime.Usec))
	if cpuUs > 40000 { // 40ms ceiling over 150ms wall (0 Hz uses <1ms)
		panic(fmt.Sprintf("os/signal idle burned too much CPU: %d us over 150ms", cpuUs))
	}

	pid := os.Getpid()
	for i := 0; i < 5; i++ {
		if err := syscall.Kill(pid, syscall.SIGUSR1); err != nil {
			panic(err)
		}
		select {
		case s := <-ch:
			if s != syscall.SIGUSR1 {
				panic(fmt.Sprintf("unexpected signal: %v", s))
			}
		case <-time.After(2 * time.Second):
			panic(fmt.Sprintf("timeout waiting for SIGUSR1 #%d", i))
		}
	}
	signal.Stop(ch)
	fmt.Println("P3_SIGNAL_0HZ_OK")
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	bin := filepath.Join(t.TempDir(), "p3sig")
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
		t.Fatalf("BuildModule: %v", err)
	}
	out := runBoundedTestBinary(t, bin, 20*time.Second)
	if !strings.Contains(out, "P3_SIGNAL_0HZ_OK") {
		t.Fatalf("p3sig unexpected output:\n%s", out)
	}
}

func TestP3CgoWrapperAndMutexCodegen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cgo nm symbol check uses POSIX toolchain")
	}
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(modDir, "native"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/p3cgo\n\ngo 1.25\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const nativeSrc = `package native

/*
#include <stdint.h>
typedef struct {
    void *ctx;
    int64_t code;
} trap_t;
__attribute__((noinline))
int64_t p3_enter_trapped(uintptr_t fn, uintptr_t a0, trap_t *out) {
    out->code = (int64_t)(fn + a0);
    return out->code;
}
__attribute__((noinline))
int64_t p3_touch_field(int64_t *p) { return *p + 1; }
*/
import "C"
import "unsafe"

type Trap struct {
	Ctx  unsafe.Pointer
	Code int64
}

type Holder struct {
	X C.int64_t
}

func EnterTrapped(fn, a0 uintptr, out *Trap) int64 {
	return int64(C.p3_enter_trapped(C.uintptr_t(fn), C.uintptr_t(a0), (*C.trap_t)(unsafe.Pointer(out))))
}

func TouchField(h *Holder) int64 {
	return int64(C.p3_touch_field(&h.X))
}
`
	const mainSrc = `package main

import (
	"example.com/p3cgo/native"
	"fmt"
	"os"
	"sync"
)

type Ctx struct {
	mu1 sync.Mutex
	mu2 sync.Mutex
	v   int64
}

//go:noinline
func (c *Ctx) run(a, b uintptr) int64 {
	c.mu1.Lock()
	c.mu2.Lock()
	defer c.mu2.Unlock()
	defer c.mu1.Unlock()
	var tr native.Trap
	r := native.EnterTrapped(a, b, &tr)
	var h native.Holder
	h.X = 7
	r += native.TouchField(&h)
	c.v += r + tr.Code
	return c.v
}

func main() {
	var c Ctx
	n := uintptr(len(os.Args))
	fmt.Printf("P3_CGO_OK=%d\n", c.run(n, n+2))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "native", "adapter.go"), []byte(nativeSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		lto  bool
	}{
		{"O3", false},
		{"O3-ThinLTO", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			be, err := llvm.New(spec, backend.OptO3, false)
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			bin := filepath.Join(t.TempDir(), "p3cgo_"+tc.name)
			if _, err := driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    be,
				Opts:       backend.Options{OptLevel: backend.OptO3, EmitObject: !tc.lto, EmitBitcode: tc.lto, EnableLTO: tc.lto},
				CacheDir:   sharedTestCacheDir(t),
				RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
				OutputPath: bin,
			}); err != nil {
				t.Fatalf("BuildModule(%s): %v", tc.name, err)
			}
			out := runBoundedTestBinary(t, bin, 20*time.Second)
			// len(os.Args)==1 -> a=1, b=3 -> tr.Code=4, r=4+8=12 -> c.v = 12+4 = 16
			if !strings.Contains(out, "P3_CGO_OK=16") {
				t.Fatalf("p3cgo(%s) unexpected output:\n%s", tc.name, out)
			}
			if nmOut, err := exec.Command("nm", bin).CombinedOutput(); err == nil {
				syms := string(nmOut)
				if strings.Contains(syms, "EnterTrapped.func1") || strings.Contains(syms, "TouchField.func1") {
					t.Fatalf("p3cgo(%s) expected cgo wrapper closures to be eliminated/inlined, but found .func1 symbol", tc.name)
				}
			}
		})
	}
}

func TestCrossPkgUncommonMtypODR_ErrorsAs(t *testing.T) {
	// Regression for non-LTO LinkOnceODR coalescing bug:
	// Package a discovers *c.Exception only inside c.Caller.Fail()'s method
	// signature (inMethodSigDepth == 1), while package b calls errors.As(err, &ex).
	// If package a's LinkOnceODR __llgo2_rt.*c.Exception wins coalescing, its
	// abi.Method.Mtyp for Error() string must NOT be stub 0x7fffffff.
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	modDir := t.TempDir()
	for _, sub := range []string{"c", "a", "b"} {
		if err := os.MkdirAll(filepath.Join(modDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/rttiodr\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const cSrc = `package c

type Exception struct {
	Msg string
}

func (e *Exception) Error() string { return e.Msg }
func (e *Exception) Tag() int      { return 42 }
func (e *Exception) Reset()        {}

type OnlyNested struct {
	Code int
}

func (o *OnlyNested) Error() string { return "nested" }
func (o *OnlyNested) Ping()         {}

type Node struct {
	Val int
}

func (n *Node) Next() *Node { return n }

type Caller struct{}

func (c *Caller) Fail() *Exception  { return &Exception{Msg: "boom"} }
func (c *Caller) Nest() *OnlyNested { return &OnlyNested{Code: 7} }
func (c *Caller) Self() *Node       { return &Node{Val: 9} }
`
	const aSrc = `package a

import (
	"reflect"
	"example.com/rttiodr/c"
)

func BoxCaller() any {
	return &c.Caller{}
}

func CheckNestedReflect() {
	errType := reflect.TypeOf((*error)(nil)).Elem()
	ct := reflect.TypeOf(BoxCaller())
	mt, ok := ct.MethodByName("Nest")
	if !ok {
		panic("Nest method not found")
	}
	if !mt.Type.Out(0).Implements(errType) {
		panic("OnlyNested failed Implements(error)")
	}
	nt, ok := ct.MethodByName("Self")
	if !ok {
		panic("Self method not found")
	}
	nodePtrT := nt.Type.Out(0)
	nextM, ok := nodePtrT.MethodByName("Next")
	if !ok || nextM.Type.Out(0) != nodePtrT {
		panic("recursive Node.Next signature mismatch")
	}
}
`
	const bSrc = `package b

import (
	"errors"
	"fmt"
	"reflect"
	"example.com/rttiodr/c"
)

func CheckAs(err error) string {
	var ex *c.Exception
	if !errors.As(err, &ex) {
		panic("errors.As returned false")
	}
	rm, ok := reflect.TypeOf(ex).MethodByName("Reset")
	if !ok || rm.Type.NumIn() != 1 || rm.Type.NumOut() != 0 {
		panic("empty-sig Reset() method type mismatch")
	}
	return ex.Error()
}

func MakeErr() error {
	return fmt.Errorf("wrap: %w", (&c.Caller{}).Fail())
}
`
	const mainSrc = `package main

import (
	"fmt"
	"example.com/rttiodr/a"
	"example.com/rttiodr/b"
)

func main() {
	_ = a.BoxCaller()
	a.CheckNestedReflect()
	got := b.CheckAs(b.MakeErr())
	if got != "boom" {
		panic("unexpected msg: " + got)
	}
	fmt.Println("RTTI_ODR_OK=" + got)
}
`
	files := map[string]string{
		filepath.Join("c", "c.go"): cSrc,
		filepath.Join("a", "a.go"): aSrc,
		filepath.Join("b", "b.go"): bSrc,
		"main.go":                  mainSrc,
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(modDir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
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
			bin := filepath.Join(t.TempDir(), "rttiodr_"+tc.name)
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
				t.Fatalf("BuildModule(%s): %v", tc.name, err)
			}
			out := runBoundedTestBinary(t, bin, 20*time.Second)
			if !strings.Contains(out, "RTTI_ODR_OK=boom") {
				t.Fatalf("rttiodr(%s) unexpected output:\n%s", tc.name, out)
			}
		})
	}
}
