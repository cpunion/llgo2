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

func TestM42Wave5RaceASanEHStripMineAndSTW(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("eh_lpad_16_ptr_phis_o0", func(t *testing.T) {
		// Regression for LLVM 22 AArch64 -O0 RegAllocFast dropping a PHI reload when
		// >=10 pointer PHIs flow into eh.lpad and the landingpad selector (index 1)
		// is unconsumed. Tests both normal and $coro functions at -O0.
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m42ehlpad\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"fmt"
	"sync"
)

type box struct {
	mu sync.Mutex
	v  int
}

//go:noinline
func mk(x int) *box { return &box{v: x} }

//go:noinline
func mkCoro(x int) *box {
	ch := make(chan int, 1)
	ch <- x
	return &box{v: <-ch}
}

//go:noinline
func doPanic() { panic("sentinel") }

//go:noinline
func runPlain() (out int, rec any) {
	p0 := mk(100)
	p1 := mk(101)
	p2 := mk(102)
	p3 := mk(103)
	p4 := mk(104)
	p5 := mk(105)
	p6 := mk(106)
	p7 := mk(107)
	p8 := mk(108)
	p9 := mk(109)
	p10 := mk(110)
	p11 := mk(111)
	p12 := mk(112)
	p13 := mk(113)
	p14 := mk(114)
	p15 := mk(115)
	defer func() {
		rec = recover()
		out = p0.v + p1.v + p2.v + p3.v + p4.v + p5.v + p6.v + p7.v +
			p8.v + p9.v + p10.v + p11.v + p12.v + p13.v + p14.v + p15.v
	}()
	doPanic()
	return 0, nil
}

//go:noinline
func runCoro() (out int, rec any) {
	p0 := mkCoro(100)
	p1 := mkCoro(101)
	p2 := mkCoro(102)
	p3 := mkCoro(103)
	p4 := mkCoro(104)
	p5 := mkCoro(105)
	p6 := mkCoro(106)
	p7 := mkCoro(107)
	p8 := mkCoro(108)
	p9 := mkCoro(109)
	p10 := mkCoro(110)
	p11 := mkCoro(111)
	p12 := mkCoro(112)
	p13 := mkCoro(113)
	p14 := mkCoro(114)
	p15 := mkCoro(115)
	defer func() {
		rec = recover()
		p9.mu.Lock()
		p9.mu.Unlock()
		p10.mu.Lock()
		p10.mu.Unlock()
		out = p0.v + p1.v + p2.v + p3.v + p4.v + p5.v + p6.v + p7.v +
			p8.v + p9.v + p10.v + p11.v + p12.v + p13.v + p14.v + p15.v
	}()
	doPanic()
	return 0, nil
}

func main() {
	s1, r1 := runPlain()
	s2, r2 := runCoro()
	if s1 != 1720 || r1 != "sentinel" || s2 != 1720 || r2 != "sentinel" {
		panic(fmt.Sprintf("mismatch: plain=(%d,%v) coro=(%d,%v)", s1, r1, s2, r2))
	}
	fmt.Println("M42_EH_LPAD_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "eh_lpad_o0")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(-O0): %v", err)
		}
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M42_EH_LPAD_OK") {
			t.Fatalf("eh_lpad_o0 failed: err=%v\n%s", err, string(out))
		}
	})

	t.Run("stripmining_pure_leaf_and_guard_split_o3", func(t *testing.T) {
		// Verify that countable loops calling acyclic NoNormalSafepoint leaf helpers
		// (including struct composite returns, forward switch, panic default, and
		// guard-split div-by-zero loop bounds like `i < 128/width`) strip OpPreemptCheck
		// and emit zero __llgo2_gc_safepoint calls at -O3.
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m42strip\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"fmt"
	"math"
)

type vec128 struct{ lo, hi uint64 }

func lane(v vec128, width, idx uint) uint64 {
	shift := idx * width
	x := v.lo
	if shift >= 64 {
		x = v.hi
		shift -= 64
	}
	return (x >> shift) & (^uint64(0) >> (64 - width))
}

func put(v vec128, width, idx uint, x uint64) vec128 {
	shift := idx * width
	mask := ^uint64(0) >> (64 - width)
	x &= mask
	if shift >= 64 {
		shift -= 64
		v.hi = v.hi&^(mask<<shift) | x<<shift
	} else {
		v.lo = v.lo&^(mask<<shift) | x<<shift
	}
	return v
}

func scalarOp(op uint32, a, b uint64) uint64 {
	switch op {
	case 1:
		return a + b
	case 2:
		return a * b
	case 3:
		return math.Float64bits(math.Trunc(math.Float64frombits(a)))
	default:
		panic("bad op")
	}
}

//go:noinline
func evalLanes(op uint32, width uint, a, b vec128) (r vec128) {
	for i := uint(0); i < 128/width; i++ {
		x := scalarOp(op, lane(a, width, i), lane(b, width, i))
		r = put(r, width, i, x)
	}
	return r
}

func main() {
	r := evalLanes(1, 32, vec128{lo: 0x0000000200000001, hi: 0x0000000400000003},
		vec128{lo: 0x0000002000000010, hi: 0x0000004000000030})
	if r.lo != 0x0000002200000011 || r.hi != 0x0000004400000033 {
		panic(fmt.Sprintf("bad result: %x %x", r.lo, r.hi))
	}
	fmt.Println("M42_STRIP_LEAF_OK")
}
`
		const irSrc = `package m42stripir

type vec128 struct{ lo, hi uint64 }

func lane(v vec128, width, idx uint) uint64 {
	shift := idx * width
	x := v.lo
	if shift >= 64 {
		x = v.hi
		shift -= 64
	}
	return (x >> shift) & (^uint64(0) >> (64 - width))
}

func put(v vec128, width, idx uint, x uint64) vec128 {
	shift := idx * width
	mask := ^uint64(0) >> (64 - width)
	x &= mask
	if shift >= 64 {
		shift -= 64
		v.hi = v.hi&^(mask<<shift) | x<<shift
	} else {
		v.lo = v.lo&^(mask<<shift) | x<<shift
	}
	return v
}

func scalarOp(op uint32, a, b uint64) uint64 {
	switch op {
	case 1:
		return a + b
	case 2:
		return a * b
	default:
		panic("bad op")
	}
}

//go:noinline
func EvalLanes(op uint32, width uint, a, b vec128) (r vec128) {
	for i := uint(0); i < 128/width; i++ {
		x := scalarOp(op, lane(a, width, i), lane(b, width, i))
		r = put(r, width, i, x)
	}
	return r
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO3, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		irRes, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "m42stripir",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "strip.go", Src: irSrc}},
			Backend:   be,
			Opts:      backend.Options{OptLevel: backend.OptO3, EmitIR: true, EmitObject: false},
		})
		if err != nil {
			t.Fatalf("CompilePackage(-O3): %v", err)
		}
		idx := strings.Index(irRes.IR, `@"m42stripir.EvalLanes"(`)
		if idx < 0 {
			idx = strings.Index(irRes.IR, `@m42stripir.EvalLanes(`)
		}
		if idx < 0 {
			t.Fatalf("missing m42stripir.EvalLanes in emitted IR")
		}
		fnIR := irRes.IR[idx:]
		if end := strings.Index(fnIR, "\n}\n"); end >= 0 {
			fnIR = fnIR[:end]
		}
		if strings.Contains(fnIR, "__llgo2_gc_safepoint") {
			t.Fatalf("expected m42stripir.EvalLanes to strip safepoints for pure-leaf loop, got:\n%s", fnIR)
		}
		bin := filepath.Join(t.TempDir(), "strip_leaf")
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
			t.Fatalf("BuildModule(-O3): %v", err)
		}
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M42_STRIP_LEAF_OK") {
			t.Fatalf("strip_leaf failed: err=%v\n%s", err, string(out))
		}
	})

	t.Run("gc_stw_and_parallel_pool_stress", func(t *testing.T) {
		// Exercises concurrent GC STW futex park/wake, GOMAXPROCS-bounded parallel
		// mark/sweep worker claiming, and syscall P reacquire under bursty 64 KiB allocs.
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m42gcstw\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
	"time"
)

func main() {
	runtime.GOMAXPROCS(4)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		id := w
		go func() {
			defer wg.Done()
			var keep [][]byte
			for i := 0; i < 64; i++ {
				buf := make([]byte, 64*1024)
				buf[0] = byte(id + i)
				buf[len(buf)-1] = byte(i)
				if i%8 == 0 {
					keep = append(keep, buf)
					if len(keep) > 4 {
						keep = keep[1:]
					}
				}
				if i%16 == 0 {
					time.Sleep(100 * time.Microsecond)
				}
			}
			if len(keep) == 0 {
				panic("empty keep")
			}
		}()
	}
	go func() {
		for i := 0; i < 5; i++ {
			runtime.GC()
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	runtime.GC()
	fmt.Println("M42_GC_STW_POOL_OK")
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
		bin := filepath.Join(t.TempDir(), "gc_stw_pool")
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
			t.Fatalf("BuildModule(gc_stw_pool): %v", err)
		}
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M42_GC_STW_POOL_OK") {
			t.Fatalf("gc_stw_pool failed: err=%v\n%s", err, string(out))
		}
	})

	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return
	}

	t.Run("race_runtime_maps_timers_select_and_loop_defer_gc", func(t *testing.T) {
		// Regression for Wave 5 Item 1 + bonus DWARF EH dynamic defer GC write barrier:
		// concurrent makemap_small (randSeedSlow), context.WithTimeout / time.AfterFunc,
		// multi-case select handoff, and >4 loop defers under concurrent GC.
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m42race\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

//go:noinline
func loopDefers(n int, acc *atomic.Int64) {
	for i := 0; i < n; i++ {
		v := int64(i + 1)
		buf := make([]byte, 4096)
		buf[0] = byte(v)
		defer func() {
			acc.Add(v + int64(buf[0]))
		}()
		if i == n/2 {
			runtime.GC()
		}
	}
}

func main() {
	runtime.GOMAXPROCS(4)
	var wg sync.WaitGroup
	var deferSum atomic.Int64

	// 1. Concurrent makemap_small (exercises runtime.randSeedSlow under TSan).
	for g := 0; g < 8; g++ {
		wg.Add(1)
		id := g
		go func() {
			defer wg.Done()
			for i := 0; i < 64; i++ {
				m := make(map[string]int)
				m["a"] = id
				m["b"] = i
				if m["a"]+m["b"] != id+i {
					panic("map mismatch")
				}
			}
		}()
	}

	// 2. context.WithTimeout + time.AfterFunc happens-before across timer thread.
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Millisecond)
				done := make(chan int, 1)
				val := i + 100
				tm := time.AfterFunc(time.Millisecond, func() {
					done <- val
				})
				select {
				case got := <-done:
					if got != val {
						panic("timer val mismatch")
					}
				case <-ctx.Done():
				}
				tm.Stop()
				cancel()
			}
		}()
	}

	// 3. Multi-case select send/recv handoff + loop defers (>4) under concurrent GC.
	ch1 := make(chan int)
	ch2 := make(chan int)
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			if i%2 == 0 {
				ch1 <- i
			} else {
				ch2 <- i
			}
		}
	}()
	go func() {
		defer wg.Done()
		sum := 0
		for i := 0; i < 40; i++ {
			select {
			case v := <-ch1:
				sum += v
			case v := <-ch2:
				sum += v
			}
		}
		if sum != 780 {
			panic(fmt.Sprintf("select sum=%d", sum))
		}
	}()

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loopDefers(12, &deferSum)
		}()
	}

	wg.Wait()
	// Each loopDefers(12) adds sum_{i=1..12} 2*i = 156; 4 goroutines => 624.
	if deferSum.Load() != 624 {
		panic(fmt.Sprintf("deferSum=%d want 624", deferSum.Load()))
	}
	fmt.Println("M42_RACE_ALL_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "race_wave5")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true, Sanitizer: "thread"},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(-race): %v", err)
		}
		out, err := exec.Command(bin).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M42_RACE_ALL_OK") || strings.Contains(string(out), "WARNING: ThreadSanitizer") {
			t.Fatalf("race_wave5 failed: err=%v\n%s", err, string(out))
		}
	})

	t.Run("asan_o0_map_growth_flag_and_eh_lpad", func(t *testing.T) {
		// Regression for Wave 5 Item 2:
		// (a) -O0 -asan Swiss-table map growth & flag.FlagSet parsing (param zero-init hoisting);
		// (b) -O0 -asan 16-pointer-local defer/panic/recover in $coro (RegAllocFast eh.lpad $x1).
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m42asan\n\ngo 1.25\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		const src = `package main

import (
	"flag"
	"fmt"
	"sync"
)

type item struct {
	mu sync.Mutex
	v  int
}

//go:noinline
func mkCoro(x int) *item {
	ch := make(chan int, 1)
	ch <- x
	return &item{v: <-ch}
}

//go:noinline
func trigger() { panic("asan-sentinel") }

//go:noinline
func coroDefer16() (sum int, rec any) {
	p0 := mkCoro(10)
	p1 := mkCoro(11)
	p2 := mkCoro(12)
	p3 := mkCoro(13)
	p4 := mkCoro(14)
	p5 := mkCoro(15)
	p6 := mkCoro(16)
	p7 := mkCoro(17)
	p8 := mkCoro(18)
	p9 := mkCoro(19)
	p10 := mkCoro(20)
	p11 := mkCoro(21)
	p12 := mkCoro(22)
	p13 := mkCoro(23)
	p14 := mkCoro(24)
	p15 := mkCoro(25)
	defer func() {
		rec = recover()
		p9.mu.Lock()
		p9.mu.Unlock()
		sum = p0.v + p1.v + p2.v + p3.v + p4.v + p5.v + p6.v + p7.v +
			p8.v + p9.v + p10.v + p11.v + p12.v + p13.v + p14.v + p15.v
	}()
	trigger()
	return 0, nil
}

func main() {
	for _, n := range []int{5, 9, 30, 100} {
		m := make(map[string]int)
		for i := 0; i < n; i++ {
			k := fmt.Sprintf("key-%03d", i)
			m[k] = i*3 + 1
		}
		if len(m) != n {
			panic(fmt.Sprintf("len=%d want %d", len(m), n))
		}
		for i := 0; i < n; i++ {
			k := fmt.Sprintf("key-%03d", i)
			if m[k] != i*3+1 {
				panic(fmt.Sprintf("m[%s]=%d want %d", k, m[k], i*3+1))
			}
		}
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	cnt := fs.Int("test.count", 1, "count")
	for i := 0; i < 20; i++ {
		fs.String(fmt.Sprintf("f%02d", i), "", "usage")
	}
	if err := fs.Parse([]string{"-test.count=7", "-f15=ok"}); err != nil {
		panic(err)
	}
	if *cnt != 7 {
		panic(fmt.Sprintf("cnt=%d want 7", *cnt))
	}
	sum, rec := coroDefer16()
	if sum != 280 || rec != "asan-sentinel" {
		panic(fmt.Sprintf("coroDefer16=(%d,%v)", sum, rec))
	}
	fmt.Println("M42_ASAN_ALL_OK")
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptO0, false)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()
		bin := filepath.Join(t.TempDir(), "asan_wave5")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptO0, EmitObject: true, Sanitizer: "address"},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: bin,
		}); err != nil {
			t.Fatalf("BuildModule(-asan): %v", err)
		}
		cmd := exec.Command(bin)
		cmd.Env = append(os.Environ(), "ASAN_OPTIONS=detect_leaks=0")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "M42_ASAN_ALL_OK") {
			t.Fatalf("asan_wave5 failed: err=%v\n%s", err, string(out))
		}
	})
}
