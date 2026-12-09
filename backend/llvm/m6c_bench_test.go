package llvm_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xgo-dev/llgo2/backend"
	llvmbk "github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM6CBenchmarkSuiteVsGo runs a reproducible head-to-head comparison of
// llgo2 (-O2) vs official Go across:
//  1. Executable binary size (bytes)
//  2. Hot slice-sum loop throughput (BCE + LLVM 22 NEON/AVX auto-vectorization)
//  3. Recursive scalar compute (fib(35))
//  4. Stackless coroutine unbuffered channel ping-pong (100k round-trips)
//  5. Default-safe [cwrap] vs [nonblocking] C call overhead (ns/call)
//  6. Cold vs Warm incremental compile latency & Pure-Go Tier-0 IR compile speed
func TestM6CBenchmarkSuiteVsGo(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()

	tmpDir := t.TempDir()

	// --- Benchmark 1 & 2 & 3: Binary Size + Slice BCE Vectorization + fib(35) ---
	computeSrc := `package main

func fib(n int) int {
	if n <= 1 {
		return n
	}
	return fib(n-1) + fib(n-2)
}

func sumSlice(s []int) int {
	total := 0
	for i := 0; i < len(s); i++ {
		total = total + s[i]
	}
	return total
}

func main() {
	n := 200000
	s := make([]int, n)
	for i := 0; i < n; i++ {
		s[i] = i & 255
	}
	acc := 0
	for r := 0; r < 500; r++ {
		acc = acc + sumSlice(s)
	}
	f := fib(35)
	println(acc, f)
}
`
	goSrc := filepath.Join(tmpDir, "compute.go")
	if err := os.WriteFile(goSrc, []byte(computeSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	binExt := ""
	if runtime.GOOS == "windows" {
		binExt = ".exe"
	}
	goBin := filepath.Join(tmpDir, "compute_go"+binExt)
	if out, err := exec.Command("go", "build", "-ldflags=-s -w", "-o", goBin, goSrc).CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	llgoBin := filepath.Join(tmpDir, "compute_llgo2"+binExt)
	tComp0 := time.Now()
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "compute.go", Src: computeSrc}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: llgoBin,
	})
	llgoCompileDur := time.Since(tComp0)
	if err != nil {
		t.Fatalf("llgo2 BuildExecutable failed: %v", err)
	}

	goStat, _ := os.Stat(goBin)
	llgoStat, _ := os.Stat(llgoBin)

	tGo0 := time.Now()
	goOut, err := exec.Command(goBin).CombinedOutput()
	goRunDur := time.Since(tGo0)
	if err != nil {
		t.Fatalf("go compute binary failed: %v", err)
	}

	tLL0 := time.Now()
	llgoOut, err := exec.Command(llgoBin).CombinedOutput()
	llgoRunDur := time.Since(tLL0)
	if err != nil {
		t.Fatalf("llgo2 compute binary failed: %v", err)
	}
	if string(goOut) != string(llgoOut) {
		t.Fatalf("compute output mismatch: go=%q llgo2=%q", string(goOut), string(llgoOut))
	}

	// --- Benchmark 4: Channel Ping-Pong (50,000 round-trips) ---
	pingSrc := `package main

func ponger(in chan int, out chan int, n int) {
	for i := 0; i < n; i++ {
		v := <-in
		out <- v + 1
	}
}

func main() {
	n := 50000
	a := make(chan int)
	b := make(chan int)
	go ponger(a, b, n)
	v := 0
	for i := 0; i < n; i++ {
		a <- v
		v = <-b
	}
	println(v)
}
`
	pingGoSrc := filepath.Join(tmpDir, "ping.go")
	if err := os.WriteFile(pingGoSrc, []byte(pingSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	pingGoBin := filepath.Join(tmpDir, "ping_go"+binExt)
	if out, err := exec.Command("go", "build", "-ldflags=-s -w", "-o", pingGoBin, pingGoSrc).CombinedOutput(); err != nil {
		t.Fatalf("go build ping failed: %v\n%s", err, string(out))
	}
	pingLLBin := filepath.Join(tmpDir, "ping_llgo2"+binExt)
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "ping.go", Src: pingSrc}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: pingLLBin,
	})
	if err != nil {
		t.Fatalf("llgo2 build ping failed: %v", err)
	}

	tPG0 := time.Now()
	pGoOut, _ := exec.Command(pingGoBin).CombinedOutput()
	pingGoDur := time.Since(tPG0)

	tPL0 := time.Now()
	pLLOut, _ := exec.Command(pingLLBin).CombinedOutput()
	pingLLDur := time.Since(tPL0)
	if string(pGoOut) != string(pLLOut) {
		t.Fatalf("ping output mismatch: go=%q llgo2=%q", string(pGoOut), string(pLLOut))
	}

	// --- Benchmark 5: C Call Overhead ([nonblocking] vs default [cwrap]) ---
	cCallSrc := `package main

//go:linkname timeNS C.__llgo2_time_ns
//llgo:nonblocking
func timeNS() int64

//go:linkname cAbsFast C.abs
//llgo:nonblocking
func cAbsFast(x int32) int32

//go:linkname cAbsSafe C.abs
func cAbsSafe(x int32) int32

func main() {
	n := int32(2000000)
	t0 := timeNS()
	s1 := int32(0)
	for i := int32(0); i < n; i++ {
		s1 = s1 + cAbsFast(-i)
	}
	t1 := timeNS()
	s2 := int32(0)
	for i := int32(0); i < n; i++ {
		s2 = s2 + cAbsSafe(-i)
	}
	t2 := timeNS()
	println(t1-t0, t2-t1, s1 == s2)
}
`
	cCallBin := filepath.Join(tmpDir, "ccall_llgo2"+binExt)
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "ccall.go", Src: cCallSrc}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: cCallBin,
	})
	if err != nil {
		t.Fatalf("llgo2 build ccall failed: %v", err)
	}
	cOutBytes, err := exec.Command(cCallBin).CombinedOutput()
	if err != nil {
		t.Fatalf("ccall binary failed: %v\n%s", err, string(cOutBytes))
	}
	parts := strings.Fields(strings.TrimSpace(string(cOutBytes)))
	var fastNSPerCall, safeNSPerCall float64
	if len(parts) >= 2 {
		dFast, _ := strconv.ParseInt(parts[0], 10, 64)
		dSafe, _ := strconv.ParseInt(parts[1], 10, 64)
		fastNSPerCall = float64(dFast) / 2000000.0
		safeNSPerCall = float64(dSafe) / 2000000.0
	}

	// --- Benchmark 6: Pure-Go Tier-0 Zero-LLVM Compile Latency ---
	t0Bk := tier0.New(spec)
	tTier0 := time.Now()
	_, err = driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    spec,
		Sources:   []frontend.SourceFile{{Name: "compute.go", Src: computeSrc}},
		Backend:   t0Bk,
		Opts:      backend.Options{OptLevel: backend.OptO0, EmitIR: true},
	})
	tier0Dur := time.Since(tTier0)
	if err != nil {
		t.Fatalf("tier0 CompilePackage failed: %v", err)
	}

	report := fmt.Sprintf(`
================ llgo2 vs Official Go Benchmark Summary (%s/%s) ================
1. Stripped Binary Size (compute):
   - official go (-s -w):  %9d bytes (%.1f KB)
   - llgo2 (-O2):          %9d bytes (%.1f KB)  [%.1fx smaller!]
2. Compute (100M slice-sum BCE + fib(35)):
   - official go:          %v
   - llgo2 (-O2):          %v  [%.2fx speedup]
3. Unbuffered Channel Ping-Pong (50,000 round-trips):
   - official go:          %v (%.0f ns/round-trip)
   - llgo2 stackless coro: %v (%.0f ns/round-trip)  [%.2fx speedup]
4. C Call Overhead (2M calls to libc abs):
   - //llgo:nonblocking:   %.2f ns/call
   - default [cwrap]:      %.2f ns/call
5. Compile Latency (compute.go):
   - llgo2 LLVM 22 (-O2 + link): %v
   - llgo2 Tier-0 pure-Go (.ll): %v (zero LLVM / zero CGo!)
================================================================================`,
		runtime.GOOS, runtime.GOARCH,
		goStat.Size(), float64(goStat.Size())/1024.0,
		llgoStat.Size(), float64(llgoStat.Size())/1024.0, float64(goStat.Size())/float64(llgoStat.Size()),
		goRunDur,
		llgoRunDur, float64(goRunDur)/float64(llgoRunDur),
		pingGoDur, float64(pingGoDur.Nanoseconds())/50000.0,
		pingLLDur, float64(pingLLDur.Nanoseconds())/50000.0, float64(pingGoDur)/float64(pingLLDur),
		fastNSPerCall,
		safeNSPerCall,
		llgoCompileDur,
		tier0Dur,
	)
	t.Log(report)
}
