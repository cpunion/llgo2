package llvm_test

import (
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

// TestM6AMultiCoreMNSchedulerSysmonAndSync exercises the multi-core M:N
// pthread work-stealing scheduler with LLGO2_GOMAXPROCS=4, background sysmon,
// coroutine-friendly Mutex, WaitGroup, atomics, and channels concurrently.
func TestM6AMultiCoreMNSchedulerSysmonAndSync(t *testing.T) {
	src := `package main

//go:linkname mutexTryLock C.__llgo2_mutex_trylock
//llgo:nonblocking
func mutexTryLock(state *int64) bool

//go:linkname mutexUnlock C.__llgo2_mutex_unlock
//llgo:nonblocking
func mutexUnlock(state *int64)

//go:linkname wgAdd C.__llgo2_wg_add
//llgo:nonblocking
func wgAdd(state *int64, delta int64)

//go:linkname wgIsZero C.__llgo2_wg_is_zero
//llgo:nonblocking
func wgIsZero(state *int64) bool

//go:linkname atomicAdd64 C.__llgo2_atomic_add64
//llgo:nonblocking
func atomicAdd64(p *int64, delta int64) int64

//go:linkname atomicLoad64 C.__llgo2_atomic_load64
//llgo:nonblocking
func atomicLoad64(p *int64) int64

type Mutex struct {
	state int64
}

func (m *Mutex) Lock() {
	yieldCh := make(chan int)
	for !mutexTryLock(&m.state) {
		select {
		case <-yieldCh:
		default:
		}
	}
}

func (m *Mutex) Unlock() {
	mutexUnlock(&m.state)
}

type WaitGroup struct {
	count int64
}

func (w *WaitGroup) Add(n int64) {
	wgAdd(&w.count, n)
}

func (w *WaitGroup) Done() {
	wgAdd(&w.count, -1)
}

func (w *WaitGroup) Wait(tickCh chan int) {
	for !wgIsZero(&w.count) {
		// Cooperative yield via blocking channel or select spin.
		<-tickCh
	}
}

var sharedMu Mutex
var sharedCounter int64
var atomicCounter int64

func worker(id int, iters int, wg *WaitGroup, doneCh chan int) {
	for i := 0; i < iters; i++ {
		sharedMu.Lock()
		sharedCounter = sharedCounter + 1
		sharedMu.Unlock()
		atomicAdd64(&atomicCounter, 1)
	}
	wg.Done()
	doneCh <- id
}

func main() {
	var wg WaitGroup
	numWorkers := 64
	iters := 25
	doneCh := make(chan int, 64)
	wg.Add(int64(numWorkers))
	for i := 0; i < numWorkers; i++ {
		go worker(i, iters, &wg, doneCh)
	}
	idSum := 0
	for i := 0; i < numWorkers; i++ {
		idSum = idSum + <-doneCh
	}
	wg.Wait(doneCh)
	println("mn-4procs:", sharedCounter, atomicLoad64(&atomicCounter), idSum)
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
	binPath := filepath.Join(tmpDir, "m6a_mn_app")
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
	cmd.Env = append(os.Environ(), "LLGO2_GOMAXPROCS=4")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("M:N 4-worker binary failed: %v\n%s", err, string(out))
	}
	// 64 * 25 = 1600, sum(0..63) = 2016
	want := "mn-4procs: 1600 1600 2016\n"
	if string(out) != want {
		t.Fatalf("M:N multi-core output mismatch:\ngot:  %q\nwant: %q", string(out), want)
	}
	t.Logf("M6A multi-core M:N scheduler (LLGO2_GOMAXPROCS=4 + sysmon + Mutex + WaitGroup) verified: %s", strings.TrimSpace(string(out)))
}

// TestM6AGOROOTStdlibCmpAndUnicodeUTF8VsGo compiles and runs real GOROOT
// stdlib packages (`cmp`, `unicode/utf8`, `math/bits`) straight from the host
// Go installation's GOROOT source tree and verifies byte-for-byte parity vs `go run`!
func TestM6AGOROOTStdlibCmpAndUnicodeUTF8VsGo(t *testing.T) {
	modDir := t.TempDir()
	cacheDir := sharedTestCacheDir(t)

	goMod := "module example.com/stdlibdemo\n\ngo 1.26\n"
	mainSrc := `package main

import (
	"cmp"
	"math/bits"
	"unicode/utf8"
)

func main() {
	// 1. Real GOROOT cmp (cross-package generics + string lexicographical comparison).
	println("cmp-int:", cmp.Less(3, 7), cmp.Less(9, 2), cmp.Compare(10, 10), cmp.Compare(2, 8), cmp.Compare(8, 2))
	println("cmp-str:", cmp.Less("apple", "banana"), cmp.Compare("zebra", "ant"), cmp.Compare("go", "go"))
	println("cmp-or:", cmp.Or(0, 0, 42, 99), cmp.Or("", "hello", "world"))

	// 2. Real GOROOT unicode/utf8 (keyed array tables + multi-return rune decoding).
	s := "Hello, 世界!"
	r1, sz1 := utf8.DecodeRuneInString(s)
	r2, sz2 := utf8.DecodeRuneInString("世界")
	println("utf8:", utf8.RuneCountInString(s), utf8.ValidString(s), r1, sz1, r2, sz2, utf8.RuneLen('世'))

	// 3. Real GOROOT math/bits (hardware intrinsics).
	println("bits:", bits.OnesCount64(0xff0f), bits.ReverseBytes64(0x0102030405060708))
}
`

	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	goCmd := exec.Command("go", "run", ".")
	goCmd.Dir = modDir
	goOut, err := goCmd.CombinedOutput()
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

	binPath := filepath.Join(t.TempDir(), "stdlib_app")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   cacheDir,
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("llgo2 BuildModule with GOROOT cmp+utf8+bits failed: %v", err)
	}

	llgoOut, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("compiled binary failed: %v\n%s", err, string(llgoOut))
	}
	if string(llgoOut) != string(goOut) {
		t.Fatalf("differential mismatch vs go run:\n--- go run ---\n%s\n--- llgo2 ---\n%s", string(goOut), string(llgoOut))
	}
	t.Logf("M6A GOROOT stdlib (cmp + unicode/utf8 + math/bits) matched go run byte-for-byte:\n%s", string(llgoOut))
}
