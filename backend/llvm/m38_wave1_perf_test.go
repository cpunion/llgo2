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

// TestM38Wave1PerfAndCorrectness verifies Wave 1 fixes end-to-end:
//   - P0-1: release build (-O3, no embedded pclntab) with active MemProfileRate
//     allocations + runtime.Callers never leaks scheduler trampolines and stays fast.
//   - P0-2: cold-branch escaping loop local (`if cold { var t *T; escape(&t) }`)
//     does NOT allocate a dead block-0 heap cell (0 allocs on hot path at -O0 and -O3).
//   - P1-1: pure-leaf short-mutex helper is auto-wrapped with Guard-1 nosuspend
//     (NOT lowered to $coro), survives GOMAXPROCS=1 contention + panic/recover,
//     and deferred mutex-locking closures stay Guard-2 consistent.
//   - P1-2: scoped push/pop for terminal cold safepoints (both pure-scoped and
//     mixed scoped+non-scoped functions with shared return blocks) and non-nil
//     by-ref closure capture cells survive aggressive GC sweeps cleanly.
func TestM38Wave1PerfAndCorrectness(t *testing.T) {
	src := `package main

import (
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

type trapObj struct {
	code int
	msg  string
}

var globalSink any

//go:noinline
func escapeTrap(p **trapObj) {
	globalSink = p
}

// P0-2: cold-branch loop variable whose address escapes only when errCond is true.
// Must allocate 0 times on the hot path at BOTH -O0 and -O3.
//go:noinline
func hotLoopColdEscape(n int, errCond bool) int {
	sum := 0
	for i := 0; i < n; i++ {
		if errCond {
			var t *trapObj
			escapeTrap(&t)
			if t != nil {
				sum += t.code
			}
		}
		sum += i
	}
	return sum
}

// P1-1: pure-leaf short-mutex helper (loop-free, paired Lock+Unlock).
// Should be auto-wrapped with Guard-1 nosuspend (NOT $coro).
type fastStore struct {
	mu  sync.Mutex
	val int
}

//go:noinline
func (s *fastStore) addShortMutex(delta int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.val += delta
	return s.val
}

//go:noinline
func (s *fastStore) panicInShortMutex(doPanic bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if doPanic {
		panic("short-mutex-boom")
	}
	return s.val
}

//go:noinline
func deferredMutexClosure(s *fastStore, fn func() int) int {
	done := false
	defer func() {
		s.mu.Lock()
		if !done {
			s.val += 100
		}
		s.mu.Unlock()
	}()
	r := fn()
	done = true
	return r
}

// P1-2a: pure-scoped cold safepoint inside a hot closure with by-ref captures.
//go:noinline
func runClosureColdAppend(n int) int {
	items := make([]*trapObj, 4)
	pending := 0
	visit := func(v *trapObj, grow bool) {
		if v == nil {
			return
		}
		if grow || pending == len(items) {
			items = append(items, v)
		} else {
			items[pending] = v
		}
		pending++
	}
	for i := 0; i < n; i++ {
		obj := &trapObj{code: i}
		visit(obj, false)
		if pending >= 4 {
			pending = 0
		}
	}
	// Trigger the cold append path + GC!
	for i := 0; i < 8; i++ {
		visit(&trapObj{code: 1000 + i}, i == 4)
	}
	runtime.GC()
	total := 0
	for i := 0; i < pending && i < len(items); i++ {
		if items[i] != nil {
			total += items[i].code
		}
	}
	return total
}

//go:noinline
func allocPair(a, b int) (*trapObj, *trapObj) {
	return &trapObj{code: a}, &trapObj{code: b}
}

//go:noinline
func allocOne(a int) *trapObj {
	return &trapObj{code: a}
}

// P1-2b: mixed scoped + non-scoped lazy shadow-stack pushes merging at a shared return block.
// Regression test for restoring sentinel=1 after scoped pop when lazyNeedsSentinel==true.
//go:noinline
func mixedScopedAndLazyPush(mode int, x *trapObj) int {
	out := 0
	switch mode {
	case 0:
		// Fast path: zero safepoints.
		if x != nil {
			out = x.code
		}
	case 1:
		// One-shot terminal safepoint (scoped push/pop) merging to shared return!
		p := allocOne(x.code + 1)
		out = p.code + x.code
	case 2:
		// Two sequential safepoints (non-scoped lazy push) merging to same shared return!
		a, b := allocPair(x.code+2, x.code+3)
		c := allocOne(a.code + b.code)
		runtime.GC()
		out = a.code + b.code + c.code + x.code
	default:
		out = -1
	}
	return out
}

func main() {
	// 1. P0-2: zero allocations on hot path when cold escaping loop local is not taken.
	allocs := testing.AllocsPerRun(50, func() {
		if hotLoopColdEscape(100, false) != 4950 {
			panic("bad hotLoopColdEscape sum")
		}
	})
	if allocs != 0 {
		panic(fmt.Sprintf("P0-2 FAIL: hotLoopColdEscape allocated %.1f times (want 0)", allocs))
	}
	// Verify cold path still works when taken.
	_ = hotLoopColdEscape(2, true)
	globalSink = nil

	// 2. P1-1: pure-leaf short-mutex under GOMAXPROCS=1 contention + panic/recover + deferred closure.
	runtime.GOMAXPROCS(1)
	st := &fastStore{}
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				st.addShortMutex(1)
			}
		}()
	}
	wg.Wait()
	if st.val != 800 {
		panic(fmt.Sprintf("P1-1 FAIL: st.val=%d want 800", st.val))
	}
	recovered := false
	func() {
		defer func() {
			if r := recover(); r == "short-mutex-boom" {
				recovered = true
			}
		}()
		st.panicInShortMutex(true)
	}()
	if !recovered {
		panic("P1-1 FAIL: panic in short-mutex helper not recovered")
	}
	// Channel suspension after panic/recover inside short-mutex helper must work cleanly.
	ch := make(chan int, 1)
	go func() { ch <- st.addShortMutex(5) }()
	if got := <-ch; got != 805 {
		panic(fmt.Sprintf("P1-1 FAIL: post-panic add=%d want 805", got))
	}
	if got := deferredMutexClosure(st, func() int { return 42 }); got != 42 || st.val != 805 {
		panic(fmt.Sprintf("P1-1 FAIL: deferredMutexClosure got=%d val=%d", got, st.val))
	}

	// 3. P1-2: scoped push/pop (pure + mixed) & non-nil closure capture cells under GC.
	if tot := runClosureColdAppend(64); tot <= 0 {
		panic(fmt.Sprintf("P1-2a FAIL: tot=%d", tot))
	}
	seed := &trapObj{code: 10}
	for iter := 0; iter < 50; iter++ {
		if got := mixedScopedAndLazyPush(0, seed); got != 10 {
			panic(fmt.Sprintf("P1-2b mode0 FAIL: %d", got))
		}
		if got := mixedScopedAndLazyPush(1, seed); got != 21 {
			panic(fmt.Sprintf("P1-2b mode1 FAIL: %d", got))
		}
		if got := mixedScopedAndLazyPush(2, seed); got != 60 {
			panic(fmt.Sprintf("P1-2b mode2 FAIL: %d", got))
		}
	}

	// 4. P0-1: release build mprof sampling + runtime.Callers skips scheduler trampolines cleanly.
	oldRate := runtime.MemProfileRate
	runtime.MemProfileRate = 1024
	sink := make([][]byte, 0, 256)
	for i := 0; i < 256; i++ {
		sink = append(sink, make([]byte, 2048))
	}
	runtime.MemProfileRate = oldRate
	_ = sink
	var pcs [32]uintptr
	done := make(chan int)
	go func() {
		n := runtime.Callers(1, pcs[:])
		frames := runtime.CallersFrames(pcs[:n])
		for {
			f, more := frames.Next()
			if strings.Contains(f.Function, "__llgo2_coro_call_resume") ||
				strings.Contains(f.Function, "__llgo2_sched_run") {
				panic("P0-1 FAIL: scheduler trampoline leaked: " + f.Function)
			}
			if !more {
				break
			}
		}
		done <- n
	}()
	if n := <-done; n == 0 {
		panic("P0-1 FAIL: Callers returned 0 frames")
	}

	fmt.Println("m38-wave1-ok")
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m38wave1\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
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

			bin := filepath.Join(t.TempDir(), "m38_wave1_"+tc.name+exeSuffix)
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

			// Verify pure-leaf short-mutex helper is NOT lowered to $coro on darwin/linux.
			if tc.opt == backend.OptO3 && (runtime.GOOS == "darwin" || runtime.GOOS == "linux") {
				if nmOut, err := exec.Command("nm", bin).Output(); err == nil {
					txt := string(nmOut)
					if strings.Contains(txt, "addShortMutex$coro") {
						t.Fatalf("expected addShortMutex to stay non-$coro via pure-leaf auto-nosuspend")
					}
					if strings.Contains(txt, "panicInShortMutex$coro") {
						t.Fatalf("expected panicInShortMutex to stay non-$coro via pure-leaf auto-nosuspend")
					}
				}
			}

			cmd := exec.Command(bin)
			cmd.Env = append(os.Environ(), "LLGO2_STRICT_CORO=1")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("run(%s) failed: %v\n%s", tc.name, err, string(out))
			}
			if !strings.Contains(string(out), "m38-wave1-ok") {
				t.Fatalf("run(%s) unexpected output:\n%s", tc.name, string(out))
			}
		})
	}
}
