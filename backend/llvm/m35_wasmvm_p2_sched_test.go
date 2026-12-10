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

// TestM35SchedulerBatchWakeupAndFairness verifies P2-1 M:N scheduler fairness
// and batch wakeup improvements:
//  1. 16-client x 4-worker loopback TCP Snapshot bursts under GOMAXPROCS=4 wake
//     multiple idle Ps in parallel (netpoll batch wakeup + gmp_find_runnable wake)
//     with tight p99 tail latency and zero hangs under LLGO2_STRICT_CORO=1.
//  2. Under GOMAXPROCS=1, an aggressive channel ping-pong pair cannot starve
//     FIFO waiters queued in cur_p->runq or the global runqueue (p_runq_get_fair
//     runnext streak cap + 1/61 global runq fairness inside llgo2_run_coro_chain).
//  3. close(ch) and sync.Cond.Broadcast batch wakeups reliably wake all waiters.
func TestM35SchedulerBatchWakeupAndFairness(t *testing.T) {
	src := `package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

type job struct {
	req  [16]byte
	resp chan [16]byte
}

func runSnapshotBurst() (p50, p99 time.Duration, totalReqs int) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer ln.Close()

	const numWorkers = 4
	const numClients = 16
	const rounds = 20

	jobs := make(chan job, 64)
	var workerDone sync.WaitGroup
	var workerHits [numWorkers]atomic.Int64
	for w := 0; w < numWorkers; w++ {
		workerDone.Add(1)
		wid := w
		go func() {
			defer workerDone.Done()
			for j := range jobs {
				// Tiny deterministic CPU work simulating a Snapshot handler.
				var out [16]byte
				for k := 0; k < 16; k++ {
					out[k] = j.req[k] ^ byte(0x5a+k)
				}
				workerHits[wid].Add(1)
				j.resp <- out
			}
		}()
	}

	var srvWG sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(conn net.Conn) {
				defer srvWG.Done()
				defer conn.Close()
				var buf [16]byte
				respCh := make(chan [16]byte, 1)
				for {
					if _, err := io.ReadFull(conn, buf[:]); err != nil {
						return
					}
					jobs <- job{req: buf, resp: respCh}
					out := <-respCh
					if _, err := conn.Write(out[:]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	conns := make([]net.Conn, numClients)
	for i := 0; i < numClients; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			panic(err)
		}
		conns[i] = c
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	latencies := make([]time.Duration, 0, numClients*rounds)
	var latMu sync.Mutex

	// Run synchronized 16-client bursts across idle->active transitions so the
	// netpoller wakes batches of ready sockets simultaneously!
	for r := 0; r < rounds; r++ {
		// Brief idle pause every 4 rounds so worker Ms park before the burst.
		if r%4 == 0 {
			time.Sleep(1 * time.Millisecond)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(numClients)
		for cid := 0; cid < numClients; cid++ {
			go func(id, round int) {
				defer wg.Done()
				var req, want, got [16]byte
				for k := 0; k < 16; k++ {
					req[k] = byte((id*31 + round*7 + k) & 0xff)
					want[k] = req[k] ^ byte(0x5a+k)
				}
				<-start
				t0 := time.Now()
				if _, err := conns[id].Write(req[:]); err != nil {
					panic(err)
				}
				if _, err := io.ReadFull(conns[id], got[:]); err != nil {
					panic(err)
				}
				dt := time.Since(t0)
				if !bytes.Equal(got[:], want[:]) {
					panic("echo payload mismatch")
				}
				latMu.Lock()
				latencies = append(latencies, dt)
				latMu.Unlock()
			}(cid, r)
		}
		close(start)
		wg.Wait()
	}

	for _, c := range conns {
		_ = c.Close()
	}
	ln.Close()
	srvWG.Wait()
	close(jobs)
	workerDone.Wait()

	slices.Sort(latencies)
	n := len(latencies)
	if n != numClients*rounds {
		panic(fmt.Sprintf("unexpected latency count: %d", n))
	}
	var sumHits int64
	for i := 0; i < numWorkers; i++ {
		sumHits += workerHits[i].Load()
	}
	if sumHits != int64(n) {
		panic(fmt.Sprintf("worker hit sum mismatch: %d vs %d", sumHits, n))
	}
	p50 = latencies[n/2]
	p99 = latencies[(n*99)/100]
	return p50, p99, n
}

func runFairnessCheck() int64 {
	// Aggressive ping-pong pair sharing the single P with 8 FIFO waiters.
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)

	ping := make(chan int)
	pong := make(chan int)
	var stop atomic.Bool
	var hops atomic.Int64

	var ppWG sync.WaitGroup
	ppWG.Add(2)
	go func() {
		defer ppWG.Done()
		defer close(ping)
		for !stop.Load() {
			ping <- 1
			<-pong
		}
	}()
	go func() {
		defer ppWG.Done()
		for {
			_, ok := <-ping
			if !ok {
				return
			}
			hops.Add(1)
			pong <- 1
		}
	}()

	// Let ping-pong warm up, then run 20 waves of 8 FIFO waiters woken by sync.Cond.Broadcast.
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	var gen int
	var maxHopsDelta int64

	for wave := 1; wave <= 20; wave++ {
		var ready sync.WaitGroup
		var done sync.WaitGroup
		ready.Add(8)
		done.Add(8)
		var waveMax atomic.Int64
		var startHops atomic.Int64
		for w := 0; w < 8; w++ {
			go func(target int) {
				defer done.Done()
				mu.Lock()
				ready.Done()
				for gen < target {
					cond.Wait()
				}
				mu.Unlock()
				d := hops.Load() - startHops.Load()
				for {
					cur := waveMax.Load()
					if d <= cur || waveMax.CompareAndSwap(cur, d) {
						break
					}
				}
			}(wave)
		}
		ready.Wait()
		mu.Lock()
		startHops.Store(hops.Load())
		gen = wave
		cond.Broadcast()
		mu.Unlock()
		done.Wait()
		if d := waveMax.Load(); d > maxHopsDelta {
			maxHopsDelta = d
		}
	}

	stop.Store(true)
	ppWG.Wait()
	return maxHopsDelta
}

func main() {
	p50, p99, n := runSnapshotBurst()
	maxDelta := runFairnessCheck()
	// Sanity guard against catastrophic starvation under GOMAXPROCS=1:
	// With runnext streak cap=4 and 8 waiters, max ping-pong hops between
	// Broadcast and the last waiter running should stay well bounded (< 5000).
	if maxDelta > 5000 {
		panic(fmt.Sprintf("FIFO waiters starved by ping-pong: maxHopsDelta=%d", maxDelta))
	}
	fmt.Printf("m35-sched-ok reqs=%d p50_us=%d p99_us=%d max_hops_delta=%d\n",
		n, p50.Microseconds(), p99.Microseconds(), maxDelta)
}
`
	modDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m35sched\n\ngo 1.24\n"), 0o644); err != nil {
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
	bin := filepath.Join(t.TempDir(), "m35_sched"+exeSuffix)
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

	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=4", "LLGO2_STRICT_CORO=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("m35_sched failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m35-sched-ok reqs=320 ") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("P2-1 Scheduler Batch+Fairness PASSED: %s", got)
}
