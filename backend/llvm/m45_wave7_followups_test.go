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

func TestM45Wave7Followups(t *testing.T) {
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

	// 1. Follow-up #1a: GOMAXPROCS=1 busy-polling async loop preemption + syscall P handoff
	//    (mirrors WASI P3 p3_sockets_tcp_busy_poll's awaitTasksContexts loop).
	t.Run("gomaxprocs1_async_busy_poll_preemption", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"time"
)

type poller struct {
	ch       chan struct{}
	progress bool
	ticks    int64
}

//go:noinline
func (p *poller) step() bool {
	p.ticks++
	// Never actually suspends on the fast path, yet stays MaySuspend via channel send.
	if p.ticks < 0 {
		p.ch <- struct{}{}
	}
	return p.progress
}

//go:noinline
func (p *poller) awaitReady(ready *atomic.Bool) error {
	deadline := time.Now().Add(3 * time.Second)
	for !ready.Load() {
		if !p.step() {
			select {
			case <-p.ch:
			default:
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("starved busy-poll loop after %d ticks", p.ticks)
		}
	}
	return nil
}

func main() {
	runtime.GOMAXPROCS(1)
	for iter := 0; iter < 10; iter++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		var ready atomic.Bool
		errCh := make(chan error, 1)
		go func() {
			c, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				errCh <- err
				ready.Store(true)
				return
			}
			_, _ = c.Write([]byte("ping"))
			_ = c.Close()
			errCh <- nil
		}()
		go func() {
			c, err := ln.Accept()
			if err == nil {
				var buf [8]byte
				_, _ = c.Read(buf[:])
				_ = c.Close()
			}
			_ = ln.Close()
			ready.Store(true)
		}()
		p := &poller{ch: make(chan struct{}, 1)}
		if err := p.awaitReady(&ready); err != nil {
			panic(fmt.Sprintf("iter %d: %v", iter, err))
		}
		if err := <-errCh; err != nil {
			panic(fmt.Sprintf("iter %d dial: %v", iter, err))
		}
	}
	fmt.Println("M45_BUSY_POLL_OK")
}
`
		out := buildAndRun(t, "busy_poll_o3", "m45busypoll", src, backend.OptO3, false, "")
		if !strings.Contains(out, "M45_BUSY_POLL_OK") {
			t.Fatalf("unexpected output:\n%s", out)
		}
	})

	// 2. Follow-up #1b: Soundness regression for __llgo2_yield memory effects in $coro.
	//    Ensures LLVM GVN never folds the post-yield tls->susp_frame check to NULL after
	//    an earlier dominating suspend check, which previously leaked yield_leaf_resume into
	//    a parent $coro expecting a multi-word (*box, error) return via unzeroed .coro.ret!
	t.Run("coro_yield_after_prior_susp_check_multi_return", func(t *testing.T) {
		const src = `package main

import (
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
)

type customErr struct{ code int }

func (e *customErr) Error() string { return fmt.Sprintf("custom-%d", e.code) }

type box struct{ tag int }

type worker struct {
	ch chan struct{}
}

//go:noinline
func (w *worker) prep(n int) error {
	if n < 0 {
		w.ch <- struct{}{}
	}
	return nil
}

//go:noinline
func (w *worker) validateElem(v int) error {
	if v == -999999 {
		w.ch <- struct{}{}
		return &customErr{code: v}
	}
	return nil
}

//go:noinline
func (w *worker) storeLoop(items []int, failAt int) error {
	// Dominating suspend check before the loop proves tls->susp_frame == NULL.
	if err := w.prep(len(items)); err != nil {
		return err
	}
	// Loop with inner suspend site + promoted OpPreemptCheck (__llgo2_yield).
	for i := 0; i < len(items); i++ {
		if err := w.validateElem(items[i]); err != nil {
			return err
		}
		if i == failAt {
			return &customErr{code: i}
		}
	}
	return nil
}

//go:noinline
func (w *worker) storeCodec(b *box, items []int, failAt int) (*box, error) {
	if err := w.storeLoop(items, failAt); err != nil {
		return nil, err
	}
	return b, nil
}

//go:noinline
func (w *worker) resolve(b *box, items []int, failAt int) error {
	out, err := w.storeCodec(b, items, failAt)
	if err != nil {
		var ce *customErr
		if !errors.As(err, &ce) {
			return fmt.Errorf("unexpected non-customErr: %T %v", err, err)
		}
		if ce.code != failAt {
			return fmt.Errorf("wrong customErr code %d want %d", ce.code, failAt)
		}
		return nil
	}
	if out != b {
		return fmt.Errorf("corrupted box pointer")
	}
	return nil
}

func main() {
	runtime.GOMAXPROCS(1)
	var stop atomic.Bool
	done := make(chan struct{})
	// Competing runnable goroutine keeps __llgo2_preempt_flag firing under GOMAXPROCS=1.
	go func() {
		defer close(done)
		var acc int
		for !stop.Load() {
			acc++
			if acc&1023 == 0 {
				runtime.Gosched()
			}
		}
		_ = acc
	}()

	w := &worker{ch: make(chan struct{}, 1)}
	b := &box{tag: 42}
	items := make([]int, 4096)
	for i := range items {
		items[i] = i
	}
	for round := 0; round < 300; round++ {
		failAt := -1
		if round%17 == 0 {
			failAt = round % len(items)
		}
		if err := w.resolve(b, items, failAt); err != nil {
			panic(fmt.Sprintf("round %d: %v", round, err))
		}
	}
	stop.Store(true)
	<-done
	fmt.Println("M45_YIELD_MULTIRET_OK")
}
`
		out := buildAndRun(t, "yield_multiret_o3", "m45yieldret", src, backend.OptO3, false, "")
		if !strings.Contains(out, "M45_YIELD_MULTIRET_OK") {
			t.Fatalf("unexpected output:\n%s", out)
		}
	})

	// 3. Follow-up #2: sync.(*Pool).pin / pinSlow / getSlow under -race (0 TSan warnings).
	t.Run("race_sync_pool_pin_clean", func(t *testing.T) {
		if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
			t.Skip("TSan race tests require darwin/linux")
		}
		const src = `package main

import (
	"fmt"
	"runtime"
	"sync"
)

func main() {
	for iter := 0; iter < 50; iter++ {
		p := &sync.Pool{New: func() any { return make([]byte, 64) }}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < 40; i++ {
					buf := p.Get().([]byte)
					buf[0] = byte(id ^ i)
					p.Put(buf)
					if i == 20 && id == 0 {
						runtime.GC()
					}
				}
			}(g)
		}
		wg.Wait()
	}

	// Also stress sync.RWMutex, sync.Once, sync.Map under -race.
	var rw sync.RWMutex
	var once sync.Once
	var sm sync.Map
	shared := 0
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			once.Do(func() { sm.Store("init", 1) })
			for i := 0; i < 50; i++ {
				if i%5 == 0 {
					rw.Lock()
					shared++
					rw.Unlock()
				} else {
					rw.RLock()
					_ = shared
					rw.RUnlock()
				}
				sm.Store(id, i)
				_, _ = sm.Load(id)
			}
		}(g)
	}
	wg.Wait()
	fmt.Println("M45_RACE_POOL_OK")
}
`
		for _, tc := range []struct {
			name string
			opt  backend.OptLevel
		}{
			{"o0", backend.OptO0},
			{"o2", backend.OptO2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				out := buildAndRun(t, "race_pool_"+tc.name, "m45racepool", src, tc.opt, false, "thread")
				if !strings.Contains(out, "M45_RACE_POOL_OK") || strings.Contains(out, "WARNING: ThreadSanitizer") {
					t.Fatalf("unexpected race output (%s):\n%s", tc.name, out)
				}
			})
		}
	})

	// 4. Follow-up #3: 64 KiB large noscan span warm-page preference & mc->large_cache refill
	//    under concurrent allocation churn, GC, and FreeOSMemory scavenging.
	t.Run("large_64k_warm_mcache_churn_and_gc", func(t *testing.T) {
		const src = `package main

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
)

func main() {
	const workers = 4
	const iters = 250
	const sz = 65536

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			retain := make([][]byte, 8)
			for i := 0; i < iters; i++ {
				buf := make([]byte, sz)
				if buf[0] != 0 || buf[sz/2] != 0 || buf[sz-1] != 0 {
					panic(fmt.Sprintf("worker %d iter %d: non-zero large alloc", id, i))
				}
				mark := byte((id*31 + i) | 1)
				buf[0] = mark
				buf[sz/2] = mark ^ 0x5a
				buf[sz-1] = mark ^ 0xa5
				retain[i%len(retain)] = buf
				if i%40 == 0 && id == 0 {
					runtime.GC()
				}
				if i%120 == 60 && id == 0 {
					debug.FreeOSMemory()
				}
			}
			for j, b := range retain {
				if len(b) != sz {
					panic(fmt.Sprintf("worker %d slot %d bad len %d", id, j, len(b)))
				}
			}
		}(w)
	}
	wg.Wait()
	fmt.Println("M45_LARGE64K_OK")
}
`
		out := buildAndRun(t, "large64k_o3", "m45large64k", src, backend.OptO3, false, "")
		if !strings.Contains(out, "M45_LARGE64K_OK") {
			t.Fatalf("unexpected output:\n%s", out)
		}
	})
}
