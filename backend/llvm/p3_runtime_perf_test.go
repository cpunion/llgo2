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

func main() {
	testStringAndRuneFastPaths()
	testEnvCacheConsistency()
	testGoschedCoroBurstAndRingChan()
	testBurstScavengeAndFreeOSMemory()
	testNoScanMapAndReflect()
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
	out, err := exec.Command(bin).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "P3_RUNTIME_OPT_OK") {
		t.Fatalf("p3rt failed: err=%v\n%s", err, string(out))
	}
}
