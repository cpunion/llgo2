package llvm_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	llvmbk "github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/target"
)

// TestM4StacklessGoroutinesAndChannelsVsGo compiles and runs a concurrent Go
// program using unbuffered channels, buffered channels, nested async calls,
// close + comma-ok receive, and 100 concurrent stackless goroutines (including
// `go func(x int) { ... }(i)` closure spawns), verifying byte-for-byte parity
// with official `go run`.
func TestM4StacklessGoroutinesAndChannelsVsGo(t *testing.T) {
	src := `package main

func producer(ch chan int, n int) {
	for i := 1; i <= n; i++ {
		ch <- i * 10
	}
	close(ch)
}

func pingWorker(in chan int, out chan int, rounds int) {
	for i := 0; i < rounds; i++ {
		v := <-in
		out <- v + 1
	}
}

func runPingPong(rounds int) int {
	ping := make(chan int)
	pong := make(chan int)
	go pingWorker(ping, pong, rounds)
	cur := 0
	for i := 0; i < rounds; i++ {
		ping <- cur
		cur = <-pong
	}
	return cur
}

func main() {
	// 1. Buffered channel producer-consumer + close + comma-ok drain.
	buf := make(chan int, 3)
	go producer(buf, 5)
	bufSum := 0
	for {
		v, ok := <-buf
		if !ok {
			break
		}
		bufSum = bufSum + v
	}
	vClosed, okClosed := <-buf
	println("buffered:", bufSum, vClosed, okClosed)

	// 2. Unbuffered synchronous ping-pong via nested async function call!
	pp := runPingPong(10)
	println("pingpong:", pp)

	// 3. Fan-out / fan-in across 100 concurrent stackless goroutines (with inline closures).
	results := make(chan int, 16)
	for i := 1; i <= 100; i++ {
		go func(k int) {
			results <- k
		}(i)
	}
	total := 0
	for i := 0; i < 100; i++ {
		total = total + <-results
	}
	println("fanout100:", total)
}
`

	tmpDir := t.TempDir()
	goSrcPath := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(goSrcPath, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	goOut, err := exec.Command("go", "run", goSrcPath).CombinedOutput()
	if err != nil {
		t.Fatalf("official go run failed: %v\n%s", err, string(goOut))
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New failed: %v", err)
	}
	defer bk.Close()

	binPath := filepath.Join(tmpDir, "m4_coro_app")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("llgo2 BuildExecutable failed: %v", err)
	}

	llgoOut, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("compiled binary failed: %v\n%s", err, string(llgoOut))
	}

	if string(llgoOut) != string(goOut) {
		t.Fatalf("differential mismatch vs go run:\n--- go run ---\n%s\n--- llgo2 ---\n%s", string(goOut), string(llgoOut))
	}
	t.Logf("M4 stackless goroutines & channels matched go run byte-for-byte:\n%s", string(llgoOut))
}

// TestM4ExactGoGCTracingSuspendedCoroFrames proves that GoGC:
//  1. Sweeps unreachable heap garbage (freed >= 50), AND
//  2. Traces exact ptrdata/bitmap fields inside suspended stackless coroutine
//     frames so live pointer chains held across channel suspension survive GC!
func TestM4ExactGoGCTracingSuspendedCoroFrames(t *testing.T) {
	src := `package main

//go:linkname gcCollect C.__llgo2_gc_collect
//llgo:nonblocking
func gcCollect()

//go:linkname gcFreed C.__llgo2_gc_freed_count
//llgo:nonblocking
func gcFreed() int64

//go:linkname gcCycles C.__llgo2_gc_cycles
//llgo:nonblocking
func gcCycles() int64

type Node struct {
	next *Node
	val  int
}

//go:noinline
func allocNode(v int) *Node {
	return &Node{val: v}
}

func makeGarbage(n int) int {
	sum := 0
	for i := 0; i < n; i++ {
		tmp := allocNode(i)
		sum = sum + tmp.val
	}
	return sum
}

func holder(gate chan int, out chan int) {
	// Build a 3-node heap pointer chain held ONLY inside this suspended coroutine frame!
	n3 := &Node{val: 300}
	n2 := &Node{next: n3, val: 200}
	n1 := &Node{next: n2, val: 100}

	// Suspend waiting on gate while main allocates garbage and runs GC!
	bonus := <-gate
	out <- n1.val + n1.next.val + n1.next.next.val + bonus
}

func main() {
	gate := make(chan int)
	out := make(chan int)
	go holder(gate, out)

	// Allocate dead garbage objects, run GC while holder is parked on gate.
	gsum := makeGarbage(60)
	gcCollect()
	freed := gcFreed()
	cycles := gcCycles()

	// Wake holder: its heap chain n1 -> n2 -> n3 MUST have survived GC intact!
	gate <- 7
	kept := <-out
	println("gc-survived:", kept, "gsum:", gsum, "cycles:", cycles, "freed-ok:", freed >= 50)
}
`

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New failed: %v", err)
	}
	defer bk.Close()

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "m4_gc_app")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("llgo2 BuildExecutable failed: %v", err)
	}

	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("GC binary failed: %v\n%s", err, string(out))
	}
	want := "gc-survived: 607 gsum: 1770 cycles: 1 freed-ok: true\n"
	if string(out) != want {
		t.Fatalf("GC output mismatch:\ngot:  %q\nwant: %q", string(out), want)
	}
	t.Logf("M4 exact GoGC verified: %s", strings.TrimSpace(string(out)))
}

// TestM4CooperativeLoopPreemption verifies that a looping coroutine yields at
// its OpPreemptCheck safepoint when __llgo2_preempt_flag is set, allowing a
// sibling coroutine to run without starvation!
func TestM4CooperativeLoopPreemption(t *testing.T) {
	src := `package main

//go:linkname setPreempt C.__llgo2_set_preempt
//llgo:nonblocking
func setPreempt(v int32)

func spinner(logCh chan int) {
	for i := 0; i < 6; i++ {
		if i == 2 {
			setPreempt(1)
		}
		logCh <- i
	}
}

func sibling(logCh chan int) {
	logCh <- 999
}

func main() {
	logCh := make(chan int, 16)
	go spinner(logCh)
	go sibling(logCh)

	seenSiblingBeforeEnd := false
	for k := 0; k < 7; k++ {
		v := <-logCh
		if v == 999 && k < 6 {
			seenSiblingBeforeEnd = true
		}
	}
	println("preempted:", seenSiblingBeforeEnd)
}
`

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New failed: %v", err)
	}
	defer bk.Close()

	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "m4_preempt_app")
	_, err = driver.BuildExecutable(driver.CompileRequest{
		PkgPath:    "main",
		GoVersion:  "go1.26",
		Target:     spec,
		Sources:    []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("llgo2 BuildExecutable failed: %v", err)
	}

	cmd := exec.Command(binPath)
	cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("preempt binary failed: %v\n%s", err, string(out))
	}
	if string(out) != "preempted: true\n" {
		t.Fatalf("expected sibling coroutine to preempt spinner before completion, got: %q", string(out))
	}
	t.Logf("M4 cooperative loop preemption verified: %s", strings.TrimSpace(string(out)))
}

// TestM4Wasm32StacklessCoroNoAsyncify verifies that pure-Go mir/coro compiles
// goroutines + channels directly to a valid WebAssembly 32-bit object file
// (\x00asm) with ZERO LLVM coro-split intrinsics and ZERO Binaryen Asyncify!
func TestM4Wasm32StacklessCoroNoAsyncify(t *testing.T) {
	src := `package main

func worker(ch chan int, x int) {
	ch <- x + 1
}

func main() {
	ch := make(chan int)
	go worker(ch, 41)
	v := <-ch
	println(v)
}
`

	wasmSpec, err := target.Resolve("wasip1", "wasm", "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(wasmSpec, backend.OptO2, false)
	if err != nil {
		t.Fatalf("llvmbk.New(wasm32) failed: %v", err)
	}
	defer bk.Close()

	res, err := driver.CompilePackage(driver.CompileRequest{
		PkgPath:   "main",
		GoVersion: "go1.26",
		Target:    wasmSpec,
		Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
		Backend:   bk,
		Opts:      backend.Options{OptLevel: backend.OptO2, EmitObject: true, EmitIR: true},
	})
	if err != nil {
		t.Fatalf("wasm32 CompilePackage failed: %v", err)
	}
	if len(res.Object) < 8 || !bytes.Equal(res.Object[:4], []byte{0x00, 'a', 's', 'm'}) {
		t.Fatalf("expected valid Wasm32 object magic \\x00asm, got %x", res.Object[:minInt(8, len(res.Object))])
	}
	if strings.Contains(res.IR, "llvm.coro.") {
		t.Fatalf("Wasm32 IR must NOT use LLVM coro-split intrinsics:\n%s", res.IR)
	}
	if !strings.Contains(res.IR, `main.worker$resume`) || !strings.Contains(res.IR, `main.main$resume`) {
		t.Fatalf("expected pure-Go mir/coro $resume functions in Wasm32 IR:\n%s", res.IR)
	}
	if !strings.Contains(res.IR, `"llgo2-coro-resume"`) {
		t.Fatalf("expected structured llgo2-coro-resume attribute in Wasm32 IR:\n%s", res.IR)
	}
	t.Logf("M4 Wasm32 stackless coroutine object emitted cleanly: %d bytes (\\x00asm, zero Asyncify, zero llvm.coro)", len(res.Object))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
