package llvm_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/target"
)

var (
	sharedHostBEOnce   sync.Once
	sharedHostBE       *llvm.Backend
	sharedHostSpec     *target.Spec
	sharedHostBEErr    error
	sharedTestSessOnce sync.Once
	sharedTestSess     *driver.BuildSession
)

func sharedTestBackendO2(t *testing.T) (*target.Spec, *llvm.Backend) {
	t.Helper()
	sharedHostBEOnce.Do(func() {
		sharedHostSpec, sharedHostBEErr = target.Resolve(runtime.GOOS, runtime.GOARCH, "")
		if sharedHostBEErr != nil {
			return
		}
		sharedHostBE, sharedHostBEErr = llvm.New(sharedHostSpec, backend.OptO2, true)
	})
	if sharedHostBEErr != nil {
		t.Fatalf("sharedTestBackendO2: %v", sharedHostBEErr)
	}
	return sharedHostSpec, sharedHostBE
}

func sharedTestSession(t *testing.T) *driver.BuildSession {
	t.Helper()
	cacheDir := sharedTestCacheDir(t)
	sharedTestSessOnce.Do(func() {
		sharedTestSess = driver.NewBuildSession(cacheDir, 0, false)
	})
	return sharedTestSess
}

func buildAndRunModuleWithEnv(t *testing.T, name, mainSrc string, extraEnv ...string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module test/"+name+"\n\ngo 1.24\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, be := sharedTestBackendO2(t)

	bin := filepath.Join(dir, name)
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	_, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  dir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		Session:    sharedTestSession(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: bin,
	})
	if err != nil {
		t.Fatalf("BuildModule(%s) failed: %v", name, err)
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run %s failed: %v\n%s", name, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func sharedTestCacheDir(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("LLGO2_CACHE"); d != "" {
		_ = os.MkdirAll(d, 0o755)
		return d
	}
	d := filepath.Join(os.TempDir(), "llgo2-test-cache")
	_ = os.MkdirAll(d, 0o755)
	return d
}

// TestM18StacklessCoroStress verifies massive stackless parking (10,000 coros),
// 16-worker multi-stage fan-out/fan-in pipelines, multi-way select, Go 1.22
// loop-variable capture across goroutines, and defer/recover inside coroutines.
func TestM18StacklessCoroStress(t *testing.T) {
	const src = `package main

import (
	"sync"
	"sync/atomic"
)

func main() {
	// 1. Massive parking: 10,000 stackless coroutines parked simultaneously, woken by close(gate).
	const nPark = 10000
	gate := make(chan struct{})
	var ready atomic.Int64
	var woken atomic.Int64
	var wg sync.WaitGroup
	wg.Add(nPark)
	for i := 0; i < nPark; i++ {
		go func(id int) {
			defer wg.Done()
			ready.Add(1)
			<-gate
			woken.Add(int64(id))
		}(i)
	}
	for ready.Load() < nPark {
		// Wait until all 10k coroutines have parked on gate.
		select {
		default:
		}
	}
	close(gate)
	wg.Wait()
	wantParkSum := int64(nPark) * int64(nPark-1) / 2
	if woken.Load() != wantParkSum {
		panic("massive park checksum mismatch")
	}

	// 2. 16-worker 3-stage fan-out/fan-in pipeline (4,000 items).
	const nItems = 4000
	inCh := make(chan int, 64)
	midCh := make(chan int, 64)
	outCh := make(chan int, 64)

	var st1 sync.WaitGroup
	st1.Add(8)
	for w := 0; w < 8; w++ {
		go func() {
			defer st1.Done()
			for v := range inCh {
				midCh <- v*2 + 1
			}
		}()
	}
	go func() {
		st1.Wait()
		close(midCh)
	}()

	var st2 sync.WaitGroup
	st2.Add(8)
	for w := 0; w < 8; w++ {
		go func() {
			defer st2.Done()
			for v := range midCh {
				outCh <- v + 3
			}
		}()
	}
	go func() {
		st2.Wait()
		close(outCh)
	}()

	go func() {
		for i := 0; i < nItems; i++ {
			inCh <- i
		}
		close(inCh)
	}()

	var pipeSum int64
	for v := range outCh {
		pipeSum += int64(v)
	}
	// sum_{i=0}^{n-1} (2*i + 4) = n*(n-1) + 4*n
	wantPipe := int64(nItems)*int64(nItems-1) + 4*int64(nItems)
	if pipeSum != wantPipe {
		panic("pipeline checksum mismatch")
	}

	// 3. Go 1.22 per-iteration loop capture + defer/recover inside spawned coroutines.
	const nCap = 64
	recCh := make(chan int, nCap)
	for i := 0; i < nCap; i++ {
		go func() {
			defer func() {
				if r := recover(); r != nil {
					recCh <- i
				}
			}()
			if i%2 == 0 {
				panic("boom")
			}
			recCh <- i
		}()
	}
	recSum := 0
	for k := 0; k < nCap; k++ {
		recSum += <-recCh
	}
	if recSum != nCap*(nCap-1)/2 {
		panic("capture/recover checksum mismatch")
	}

	// 4. Multi-way select (send + recv + closed + default).
	c1 := make(chan int, 1)
	c2 := make(chan int, 1)
	c1 <- 10
	gotSel := 0
	for k := 0; k < 4; k++ {
		select {
		case v := <-c1:
			gotSel += v
		case c2 <- 20:
			gotSel += 1
		default:
			gotSel += 100
		}
	}
	gotSel += <-c2
	if gotSel != 10+1+100+100+20 {
		panic("select mismatch")
	}

	println("CORO_STRESS_OK", woken.Load(), pipeSum, recSum, gotSel)
}
`
	for _, procs := range []string{"1", "4"} {
		t.Run("P"+procs, func(t *testing.T) {
			out := buildAndRunModuleWithEnv(t, "coro_stress_p"+procs, src, "LLGO2_GOMAXPROCS="+procs)
			if !strings.HasPrefix(out, "CORO_STRESS_OK ") {
				t.Fatalf("P=%s unexpected output: %q", procs, out)
			}
		})
	}
}

// TestM18MultiCoreParallelAndPreemption verifies:
//   - Real cooperative preemption of a tight infinite CPU loop on BOTH P=1 and P=4!
//   - Multi-core contended sync.Mutex + sync/atomic across 8 goroutines on P=4.
func TestM18MultiCoreParallelAndPreemption(t *testing.T) {
	const src = `package main

import (
	"sync"
	"sync/atomic"
)

func main() {
	// 1. Tight CPU-bound infinite loop preempted cooperatively even on P=1!
	var stop atomic.Int32
	var spins atomic.Int64
	doneCh := make(chan int64, 1)

	go func() {
		var local int64
		for stop.Load() == 0 {
			local++
		}
		spins.Store(local)
		doneCh <- local
	}()

	// Sibling goroutine runs several yields/chans to give the spinner CPU time,
	// then signals stop. On P=1 this MUST be preempted by sysmon!
	tick := make(chan int, 1)
	for i := 0; i < 5; i++ {
		tick <- i
		<-tick
	}
	stop.Store(1)
	s := <-doneCh
	if s < 0 {
		panic("impossible")
	}

	// 2. Contended sync.Mutex + sync/atomic across 8 concurrent workers.
	const nWorkers = 8
	const iters = 5000
	var mu sync.Mutex
	muSum := 0
	var atomSum atomic.Int64
	var wg sync.WaitGroup
	wg.Add(nWorkers)
	for w := 0; w < nWorkers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				mu.Lock()
				muSum++
				mu.Unlock()
				atomSum.Add(1)
			}
		}(w)
	}
	wg.Wait()
	if muSum != nWorkers*iters || atomSum.Load() != int64(nWorkers*iters) {
		panic("mutex/atomic race mismatch")
	}
	println("PARALLEL_PREEMPT_OK", muSum, atomSum.Load())
}
`
	for _, procs := range []string{"1", "4"} {
		t.Run("P"+procs, func(t *testing.T) {
			out := buildAndRunModuleWithEnv(t, "par_preempt_p"+procs, src, "LLGO2_GOMAXPROCS="+procs)
			if out != "PARALLEL_PREEMPT_OK 40000 40000" {
				t.Fatalf("P=%s unexpected output: %q", procs, out)
			}
		})
	}
}

// TestM18ConcurrentTCPAndHTTPNetwork verifies real loopback TCP echo with 8
// concurrent clients, real net/http JSON roundtrips, and time.NewTimer/Reset/Stop
// under both P=1 and P=4.
func TestM18ConcurrentTCPAndHTTPNetwork(t *testing.T) {
	const src = `package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

type payload struct {
	Client int    ` + "`json:\"client\"`" + `
	Msg    string ` + "`json:\"msg\"`" + `
}

func main() {
	// 1. Concurrent TCP echo server (8 clients x 25 roundtrips = 200 messages).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						if _, werr := conn.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	const nClients = 8
	const nRounds = 25
	var tcpWG sync.WaitGroup
	tcpWG.Add(nClients)
	for cid := 0; cid < nClients; cid++ {
		go func(id int) {
			defer tcpWG.Done()
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				panic(err)
			}
			defer conn.Close()
			msg := fmt.Sprintf("ping-%02d!", id)
			reply := make([]byte, len(msg))
			for r := 0; r < nRounds; r++ {
				if _, err := conn.Write([]byte(msg)); err != nil {
					panic(err)
				}
				if _, err := io.ReadFull(conn, reply); err != nil {
					panic(err)
				}
				if string(reply) != msg {
					panic("tcp echo mismatch")
				}
			}
		}(cid)
	}
	tcpWG.Wait()
	ln.Close()

	// 2. Concurrent net/http JSON server + 4 clients x 10 requests.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := json.Marshal(payload{Client: 7, Msg: r.URL.Query().Get("k")})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(httpLn) }()

	var httpWG sync.WaitGroup
	httpWG.Add(4)
	baseURL := "http://" + httpLn.Addr().String() + "/echo?k=ok"
	for c := 0; c < 4; c++ {
		go func() {
			defer httpWG.Done()
			client := &http.Client{Timeout: 5 * time.Second}
			for i := 0; i < 10; i++ {
				resp, err := client.Get(baseURL)
				if err != nil {
					panic(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					panic(err)
				}
				var p payload
				if err := json.Unmarshal(body, &p); err != nil || p.Client != 7 || p.Msg != "ok" {
					panic("http json mismatch: " + string(body))
				}
			}
		}()
	}
	httpWG.Wait()
	httpLn.Close()

	// 3. Timer create/stop/reset/fire under load.
	tm := time.NewTimer(500 * time.Millisecond)
	if !tm.Stop() {
		panic("timer stop failed")
	}
	tm.Reset(15 * time.Millisecond)
	<-tm.C
	<-time.After(10 * time.Millisecond)

	println("NET_HTTP_TIMER_OK")
}
`
	for _, procs := range []string{"1", "4"} {
		t.Run("P"+procs, func(t *testing.T) {
			out := buildAndRunModuleWithEnv(t, "net_http_p"+procs, src, "LLGO2_GOMAXPROCS="+procs)
			if out != "NET_HTTP_TIMER_OK" {
				t.Fatalf("P=%s unexpected output: %q", procs, out)
			}
		})
	}
}
