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

func TestM47SelectAndChanShardingOpt(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}

	buildAndRun := func(t *testing.T, name, modName, src string, opt backend.OptLevel, lto bool, sanitizer string, extraEnv ...string) string {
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
			Opts:       backend.Options{OptLevel: opt, EmitObject: true, EnableLTO: lto, Sanitizer: sanitizer},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: outBin,
		}); err != nil {
			t.Fatalf("BuildModule(%s, opt=%v, lto=%v, san=%q) failed: %v", name, opt, lto, sanitizer, err)
		}
		cmd := exec.Command(outBin)
		if len(extraEnv) > 0 {
			cmd.Env = append(os.Environ(), extraEnv...)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("Run(%s, opt=%v, lto=%v, san=%q) failed: %v\noutput:\n%s", name, opt, lto, sanitizer, err, string(out))
		}
		return string(out)
	}

	// 1. Short-lived select goroutines must reuse pooled compact 4-case select states
	//    (0 GC bytes for select_state itself) and low-fanout broadcast channels (<16 waiters)
	//    must NOT eagerly allocate a 1 KiB recvq_shards table.
	t.Run("short_lived_select_low_gc_alloc", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
)

func runBatch(rounds int) {
	c1 := make(chan struct{})
	c2 := make(chan int)
	done := make(chan struct{})
	for i := 0; i < rounds; i++ {
		go func(v int) {
			select {
			case <-c1:
			case got := <-c2:
				if got != v {
					panic("mismatch")
				}
			}
			done <- struct{}{}
		}(i)
		c2 <- i
		<-done
	}
}

func runLowFanout(rounds int) {
	idle := make(chan struct{})
	for i := 0; i < rounds; i++ {
		cancel := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(4)
		for j := 0; j < 4; j++ {
			go func() {
				defer wg.Done()
				select {
				case <-cancel:
				case <-idle:
				}
			}()
		}
		runtime.Gosched()
		close(cancel)
		wg.Wait()
	}
}

func main() {
	// Warm up coroutine and select state pools.
	runBatch(64)
	runLowFanout(32)
	runtime.GC()

	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	const n = 2000
	runBatch(n)
	runtime.ReadMemStats(&m1)
	bytesPerSelect := float64(m1.TotalAlloc-m0.TotalAlloc) / float64(n)
	// Before pooling/compaction, each short-lived select goroutine allocated ~2048 B
	// of GC memory for llgo2_select_state alone. Now it should be well under 512 B/op.
	if bytesPerSelect > 512.0 {
		panic(fmt.Sprintf("short-lived select GC alloc too high: %.1f B/op (want <= 512)", bytesPerSelect))
	}

	// Low-fanout (4 waiters < 16 threshold) broadcast channels must not allocate 1 KiB recvq_shards.
	runtime.GC()
	runtime.ReadMemStats(&m0)
	const lfRounds = 400
	runLowFanout(lfRounds)
	runtime.ReadMemStats(&m1)
	bytesPerLowFanout := float64(m1.TotalAlloc-m0.TotalAlloc) / float64(lfRounds)
	// Previously: 4 * 2048 B select_state + 1024 B recvq_shards + chan + wg > 9000 B/round.
	if bytesPerLowFanout > 2048.0 {
		panic(fmt.Sprintf("low-fanout 4-waiter broadcast GC alloc too high: %.1f B/round (want <= 2048)", bytesPerLowFanout))
	}

	fmt.Printf("M47_ALLOC_OK select=%.1f lowfanout=%.1f\n", bytesPerSelect, bytesPerLowFanout)
}
`
		out := buildAndRun(t, "select_alloc_o3", "m47alloc", src, backend.OptO3, false, "")
		if !strings.Contains(out, "M47_ALLOC_OK") {
			t.Fatalf("unexpected output:\n%s", out)
		}
		t.Logf("alloc report: %s", strings.TrimSpace(out))
	})

	// 2. Small (<=4) -> large (>4) select state upgrade, GC pointer scanning of both
	//    inline_elems and overflow elem_bufs while parked, and send-on-closed scrub/recover.
	t.Run("small_to_large_upgrade_gc_and_closed_scrub", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
)

type smallPtr struct {
	tag int
	msg string
}

type bigPayload struct {
	a *smallPtr
	b *smallPtr
	c *smallPtr
	d [4]int64
}

func makeSmall(id int) *smallPtr {
	return &smallPtr{tag: id, msg: fmt.Sprintf("msg-%d", id)}
}

func main() {
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for r := 0; r < 30; r++ {
				// Step A: 2-case select using compact small state with inline pointer send/recv.
				chA := make(chan *smallPtr)
				idleA := make(chan *smallPtr)
				go func(val int) {
					runtime.Gosched()
					if val%3 == 0 {
						runtime.GC()
					}
					got := <-chA
					if got == nil || got.tag != val || got.msg != fmt.Sprintf("msg-%d", val) {
						panic(fmt.Sprintf("small inline GC corruption: %+v", got))
					}
				}(id*1000 + r)
				// Force sender to park in select holding only reference to fresh smallPtr!
				select {
				case chA <- makeSmall(id*1000 + r):
				case <-idleA:
					panic("unexpected idleA")
				}

				// Step B: Upgrade same goroutine from small (cap=4) -> large (cap=16) select
				// with >24B pointer-bearing struct (elem_bufs overflow) under active GC.
				chB := make(chan bigPayload)
				i1 := make(chan int)
				i2 := make(chan int)
				i3 := make(chan int)
				i4 := make(chan int)
				i5 := make(chan int)
				go func(val int) {
					runtime.Gosched()
					runtime.GC()
					bp := <-chB
					if bp.a == nil || bp.b == nil || bp.c == nil ||
						bp.a.tag != val || bp.b.tag != val+1 || bp.c.tag != val+2 ||
						bp.d[3] != int64(val*7) {
						panic(fmt.Sprintf("large overflow GC corruption: %+v", bp))
					}
				}(id*1000 + r)
				select {
				case <-i1:
				case <-i2:
				case <-i3:
				case <-i4:
				case <-i5:
				case chB <- bigPayload{
					a: makeSmall(id*1000 + r),
					b: makeSmall(id*1000 + r + 1),
					c: makeSmall(id*1000 + r + 2),
					d: [4]int64{1, 2, 3, int64((id*1000 + r) * 7)},
				}:
				}

				// Step C: Send on closed channel inside select -> recover, then reuse same G.
				closedCh := make(chan int)
				close(closedCh)
				panicked := false
				func() {
					defer func() {
						if recover() != nil {
							panicked = true
						}
					}()
					select {
					case closedCh <- 1:
					case <-i1:
					}
				}()
				if !panicked {
					panic("expected panic on send to closed channel in select")
				}
			}
		}(g)
	}
	wg.Wait()
	runtime.GC()
	fmt.Println("M47_UPGRADE_GC_OK")
}
`
		for _, tc := range []struct {
			name string
			opt  backend.OptLevel
		}{
			{"o0", backend.OptO0},
			{"o3", backend.OptO3},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := buildAndRun(t, "select_upgrade_"+tc.name, "m47upgrade", src, tc.opt, false, "")
				if !strings.Contains(out, "M47_UPGRADE_GC_OK") {
					t.Fatalf("unexpected output (%s):\n%s", tc.name, out)
				}
			})
		}
	})

	// 3. High-fanout (>=16 waiters) sharded broadcast close stress (tests recvq_shards
	//    promotion at >=16 and Dekker-ordered empty-shard skip in __llgo2_chan_close),
	//    verified both under -O3 and -race (TSan).
	t.Run("sharded_broadcast_close_stress", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
)

func main() {
	const rounds = 60
	const waiters = 32

	for r := 0; r < rounds; r++ {
		broadcast := make(chan struct{})
		alt := make(chan struct{})
		idle := make(chan struct{})
		var ready atomic.Int32
		var woken atomic.Int32
		var wg sync.WaitGroup
		wg.Add(waiters)
		for w := 0; w < waiters; w++ {
			go func(id int) {
				defer wg.Done()
				ready.Add(1)
				if id%5 == 0 {
					// Mix some waiters that can also wake via alt (creates concurrent unlinks
					// on shards while close(broadcast) scans shards).
					select {
					case <-broadcast:
					case <-alt:
					}
				} else {
					select {
					case <-broadcast:
					case <-idle:
					}
				}
				woken.Add(1)
			}(w)
		}
		// Spin/yield until most waiters are racing into or parked in select.
		for ready.Load() < waiters/2 {
			runtime.Gosched()
		}
		if r%2 == 0 {
			close(alt)
			close(broadcast)
		} else {
			close(broadcast)
			close(alt)
		}
		wg.Wait()
		if woken.Load() != waiters {
			panic(fmt.Sprintf("round %d: lost wakeup: %d/%d", r, woken.Load(), waiters))
		}
	}
	fmt.Println("M47_SHARD_CLOSE_OK")
}
`
		out := buildAndRun(t, "shard_close_o3", "m47shard", src, backend.OptO3, false, "")
		if !strings.Contains(out, "M47_SHARD_CLOSE_OK") {
			t.Fatalf("unexpected O3 output:\n%s", out)
		}

		if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
			t.Run("race_o2", func(t *testing.T) {
				out := buildAndRun(t, "shard_close_race", "m47shardrace", src, backend.OptO2, false, "thread")
				if !strings.Contains(out, "M47_SHARD_CLOSE_OK") || strings.Contains(out, "WARNING: ThreadSanitizer") {
					t.Fatalf("unexpected race output:\n%s", out)
				}
			})
		}
	})
}
