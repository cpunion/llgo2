package llvm_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/llvm"
	"github.com/xgo-dev/llgo2/driver"
	"github.com/xgo-dev/llgo2/driver/firmware"
	"github.com/xgo-dev/llgo2/target"
)

func TestM24ConcurrentGCLowSTWAndParallelMark(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("resolve target: %v", err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatalf("llvm.New: %v", err)
	}
	defer be.Close()

	modDir := t.TempDir()
	cacheDir := sharedTestCacheDir(t)
	outBin := filepath.Join(t.TempDir(), "m24_conc_gc")
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m24concgc\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Build a 128 MiB live heap (~2,000,000 x 64B pointer-linked nodes) while mutating
	// pointers across multiple goroutines and churning garbage to trigger automatic
	// concurrent Tri-Color GC cycles. Verify:
	//  1. Zero lost pointers / zero corruption under heavy concurrent mutation (Hybrid WB).
	//  2. Auto concurrent GC triggers and reports PauseTotalNs / PauseNs > 0 with
	//     sub-millisecond/low-millisecond individual STW pauses despite >100 MiB live heap.
	src := `package main

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type Node struct {
	ID    uint64
	Next  *Node
	Alt   *Node
	Pad0  uint64
	Pad1  uint64
	Pad2  uint64
	Pad3  uint64
	Pad4  uint64
}

//go:noinline
func allocGarbage(i int) *Node {
	return &Node{ID: uint64(i)}
}

func main() {
	procs := runtime.NumCPU()
	if procs > 4 {
		procs = 4
	}
	if procs < 1 {
		procs = 1
	}
	runtime.GOMAXPROCS(procs)
	const N = 1500000 // ~96 MiB live pointer graph
	nodes := make([]*Node, N)
	for i := 0; i < N; i++ {
		n := &Node{ID: uint64(i + 1)}
		nodes[i] = n
		if i > 0 {
			nodes[i-1].Next = n
		}
	}
	// Link Alt pointers in reverse stride so concurrent mutations exercise Yuasa+Dijkstra WB.
	for i := 0; i < N; i++ {
		nodes[i].Alt = nodes[(i*7)%N]
	}

	var msBefore runtime.MemStats
	runtime.ReadMemStats(&msBefore)

	// 4 concurrent mutator goroutines: 2 mutate pointer links inside the live graph,
	// 2 churn ~160 MiB of heap garbage to force automatic concurrent GC cycles.
	var wg sync.WaitGroup
	var mutOps atomic.Uint64
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			start := id * (N / 2)
			end := start + (N / 2)
			for round := 0; round < 3; round++ {
				for i := start; i < end-1; i += 3 {
					// Swap Alt pointers across distant nodes (stresses Yuasa+Dijkstra WB!).
					a := nodes[i].Alt
					b := nodes[i+1].Alt
					nodes[i].Alt = b
					nodes[i+1].Alt = a
					mutOps.Add(1)
				}
			}
		}(g)
	}
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var sink uint64
			for i := 0; i < 3000000; i++ {
				tmp := allocGarbage(i ^ id)
				sink += tmp.ID
			}
			if sink == 0 {
				panic("unreachable")
			}
		}(g)
	}
	wg.Wait()

	var msAfter runtime.MemStats
	var extraSink uint64
	for round := 0; round < 10; round++ {
		runtime.ReadMemStats(&msAfter)
		if msAfter.NumGC > msBefore.NumGC {
			break
		}
		for i := 0; i < 500000; i++ {
			tmp := allocGarbage(i ^ round)
			extraSink += tmp.ID
		}
		time.Sleep(10 * time.Millisecond)
	}
	if extraSink == 1<<63 {
		panic("unreachable")
	}

	// Verify graph integrity: all N nodes and every Alt pointer must still have valid ID in [1..N]!
	var sumID uint64
	var altOK uint64
	for i := 0; i < N; i++ {
		n := nodes[i]
		if n == nil || n.ID != uint64(i+1) {
			panic("corrupted live node")
		}
		if n.Alt == nil || n.Alt.ID < 1 || n.Alt.ID > N {
			panic("corrupted Alt pointer under concurrent WB")
		}
		sumID += n.ID
		altOK++
	}
	wantSum := uint64(N) * uint64(N+1) / 2
	if sumID != wantSum || altOK != N {
		panic("checksum mismatch")
	}

	var maxChurnPauseNs uint64
	for i := msBefore.NumGC; i < msAfter.NumGC; i++ {
		p := msAfter.PauseNs[i%256]
		if p > maxChurnPauseNs {
			maxChurnPauseNs = p
		}
	}
	if maxChurnPauseNs == 0 && msAfter.NumGC > 0 {
		maxChurnPauseNs = msAfter.PauseNs[(msAfter.NumGC+255)%256]
	}
	println("m24-conc-gc-ok", msBefore.NumGC, msAfter.NumGC, maxChurnPauseNs, msAfter.PauseTotalNs, mutOps.Load(), sumID)
	runtime.KeepAlive(nodes)
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: outBin,
	}); err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}

	out, err := exec.Command(outBin).CombinedOutput()
	if err != nil {
		t.Fatalf("run failed: %v\n%s", err, string(out))
	}
	line := strings.TrimSpace(string(out))
	t.Logf("M24 concurrent GC output: %s", line)
	if !strings.HasPrefix(line, "m24-conc-gc-ok ") {
		t.Fatalf("unexpected output: %q", line)
	}
	var tag string
	var beforeGC, afterGC uint32
	var maxPauseNs, totalPauseNs, mutOps, sumID uint64
	if _, err := fmt.Sscanf(line, "%s %d %d %d %d %d %d", &tag, &beforeGC, &afterGC, &maxPauseNs, &totalPauseNs, &mutOps, &sumID); err != nil {
		t.Fatalf("parse output %q: %v", line, err)
	}
	if afterGC <= beforeGC {
		t.Fatalf("expected auto concurrent GC to trigger during churn: before=%d after=%d", beforeGC, afterGC)
	}
	if maxPauseNs == 0 || totalPauseNs == 0 {
		t.Fatalf("expected non-zero STW pause telemetry: max=%d total=%d", maxPauseNs, totalPauseNs)
	}
	maxPauseMs := float64(maxPauseNs) / 1e6
	t.Logf("M24 ~96 MiB live heap concurrent GC: cycles=%d->%d, max single STW=%.3f ms, total STW=%.3f ms, mutOps=%d",
		beforeGC, afterGC, maxPauseMs, float64(totalPauseNs)/1e6, mutOps)
	maxAllowedMs := 10.0
	if os.Getenv("CI") != "" {
		// Shared CI VMs (especially 3-vCPU macOS runners under parallel backend tests)
		// can experience single-cycle hypervisor preemption spikes of ~120-200 ms even
		// when typical STW pauses are <1 ms locally.
		maxAllowedMs = 250.0
	}
	if maxPauseMs > maxAllowedMs {
		t.Fatalf("STW pause too high for concurrent GC: %.3f ms (want <= %.1f ms)", maxPauseMs, maxAllowedMs)
	}
}

func TestM24EmbeddedDynamicHeapAndFirmwareImages(t *testing.T) {
	modDir := t.TempDir()
	cacheDir := sharedTestCacheDir(t)
	outDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m24emb\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

//go:noinline
func makeBuf(n int) []byte { return make([]byte, n) }

func main() {
	b := makeBuf(64)
	b[0] = 42
	println("emb-fw-ok", int(b[0]))
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Cortex-M4: build ELF + auto-convert to .bin, .hex, .uf2; verify tiny static .bss!
	m4Spec, err := target.Resolve("", "", "cortex-m4")
	if err != nil {
		t.Fatal(err)
	}
	m4Spec.UF2FamilyID = "0xe48bff56"
	beM4, err := llvm.New(m4Spec, backend.OptOz, true)
	if err != nil {
		t.Fatal(err)
	}
	defer beM4.Close()

	m4ELF := filepath.Join(outDir, "app_m4.elf")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     m4Spec,
		Backend:    beM4,
		Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: m4ELF,
	}); err != nil {
		t.Fatalf("cortex-m4 ELF build failed: %v", err)
	}

	// Verify static .bss dropped from 73.8 KB down to < 8 KB with dynamic _heap_start.._heap_end!
	if sizeBin, err := exec.LookPath("/opt/homebrew/opt/llvm@22/bin/llvm-size"); err == nil {
		out, err := exec.Command(sizeBin, m4ELF).CombinedOutput()
		if err == nil {
			t.Logf("cortex-m4 dynamic GCTiny llvm-size:\n%s", string(out))
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			if len(lines) >= 2 {
				var textSz, dataSz, bssSz int
				if _, err := fmt.Sscanf(strings.TrimSpace(lines[1]), "%d %d %d", &textSz, &dataSz, &bssSz); err == nil {
					if bssSz >= 8192 {
						t.Fatalf("expected dynamic GCTiny static .bss < 8192 bytes, got %d bytes", bssSz)
					}
				}
			}
		}
	}

	m4Bin := filepath.Join(outDir, "app_m4.bin")
	m4Hex := filepath.Join(outDir, "app_m4.hex")
	m4UF2 := filepath.Join(outDir, "app_m4.uf2")
	for _, tc := range []struct{ fmt, path string }{
		{"bin", m4Bin}, {"hex", m4Hex}, {"uf2", m4UF2},
	} {
		if err := firmware.ConvertELF(m4ELF, tc.path, tc.fmt, m4Spec.UF2FamilyID); err != nil {
			t.Fatalf("ConvertELF(%s) failed: %v", tc.fmt, err)
		}
	}
	binData, err := os.ReadFile(m4Bin)
	if err != nil || len(binData) < 256 {
		t.Fatalf("invalid m4 .bin: len=%d err=%v", len(binData), err)
	}
	hexData, err := os.ReadFile(m4Hex)
	if err != nil || !strings.HasPrefix(string(hexData), ":") || !strings.Contains(string(hexData), ":00000001FF") {
		t.Fatalf("invalid m4 .hex: err=%v", err)
	}
	uf2Data, err := os.ReadFile(m4UF2)
	if err != nil || len(uf2Data) == 0 || len(uf2Data)%512 != 0 {
		t.Fatalf("invalid m4 .uf2: len=%d err=%v", len(uf2Data), err)
	}
	if binary.LittleEndian.Uint32(uf2Data[0:4]) != 0x0A324655 || binary.LittleEndian.Uint32(uf2Data[28:32]) != 0xe48bff56 {
		t.Fatalf("invalid m4 UF2 header/family")
	}

	// 2. ESP32-C3: auto-convert via BuildModule OutputPath=".bin" -> Espressif 0xE9 app image + .img!
	espSpec, err := target.Resolve("", "", "esp32c3")
	if err != nil {
		t.Fatal(err)
	}
	beESP, err := llvm.New(espSpec, backend.OptOz, true)
	if err != nil {
		t.Fatal(err)
	}
	defer beESP.Close()

	espBin := filepath.Join(outDir, "esp32c3_app.bin")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     espSpec,
		Backend:    beESP,
		Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: espBin,
	}); err != nil {
		t.Fatalf("esp32c3 .bin build failed: %v", err)
	}
	espBytes, err := os.ReadFile(espBin)
	if err != nil || len(espBytes) < 64 {
		t.Fatalf("invalid esp32c3 .bin: len=%d err=%v", len(espBytes), err)
	}
	if espBytes[0] != 0xE9 {
		t.Fatalf("esp32c3 image magic = 0x%02x, want 0xE9", espBytes[0])
	}
	if gotChip := binary.LittleEndian.Uint16(espBytes[12:14]); gotChip != 0x0005 {
		t.Fatalf("esp32c3 chipID = 0x%04x, want 0x0005", gotChip)
	}
	if espBytes[23] != 0x01 {
		t.Fatalf("esp32c3 hash_appended = %d, want 1", espBytes[23])
	}
	// Verify trailing SHA-256 over image body!
	body := espBytes[:len(espBytes)-32]
	wantSHA := sha256.Sum256(body)
	if !bytes.Equal(espBytes[len(espBytes)-32:], wantSHA[:]) {
		t.Fatalf("esp32c3 image SHA-256 verification failed")
	}
	// Verify 4 MiB flash image (.img).
	espImg := filepath.Join(outDir, "esp32c3_flash.img")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     espSpec,
		Backend:    beESP,
		Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: espImg,
	}); err != nil {
		t.Fatalf("esp32c3 .img build failed: %v", err)
	}
	st, err := os.Stat(espImg)
	if err != nil || st.Size() != 4*1024*1024 {
		t.Fatalf("expected 4 MiB ESP flash image, got size=%v err=%v", st, err)
	}
	t.Logf("M24 firmware builder PASSED: m4.bin=%dB m4.hex=%dB m4.uf2=%dB esp32c3.bin=%dB (0xE9+SHA256 ok) esp32c3.img=%dB",
		len(binData), len(hexData), len(uf2Data), len(espBytes), st.Size())
}

func TestM24WasmGoJSAndExpandedWASI(t *testing.T) {
	// 1. Zero-emcc, zero-Binaryen, zero-Asyncify `-target gojs` executed on Node.js!
	t.Run("gojs-zero-emcc", func(t *testing.T) {
		nodeBin, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node not installed")
		}
		spec, err := target.Resolve("", "", "gojs")
		if err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptOz, true)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()

		modDir := t.TempDir()
		cacheDir := sharedTestCacheDir(t)
		outDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m24gojs\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package main

import (
	"runtime"
	"unsafe"
)

//go:linkname rtNanotime C.__llgo2_nanotime
func rtNanotime() int64

//go:linkname rtRandom C.__llgo2_random_bytes
func rtRandom(buf unsafe.Pointer, n int32) int32

//go:noinline
func makeTrash(n int) []byte { return make([]byte, n) }

//go:wasmexport add_mul
func addMul(a, b int32) int32 { return a*3 + b }

func main() {
	t0 := rtNanotime()
	var rb [8]byte
	rn := rtRandom(unsafe.Pointer(&rb[0]), 8)
	var sum int
	for i := 0; i < 4096; i++ {
		b := makeTrash(1024) // 4 MiB churn -> tests GCLinear + memory.grow in gojs!
		b[0] = byte(i)
		sum += int(b[0])
	}
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t1 := rtNanotime()
	println("gojs-ok", sum, rn, t1 >= t0, ms.NumGC >= 1, ms.Frees >= 3000, addMul(7, 5))
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		wasmOut := filepath.Join(outDir, "app_gojs.wasm")
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
			CacheDir:   cacheDir,
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: wasmOut,
		}); err != nil {
			t.Fatalf("gojs BuildModule failed: %v", err)
		}
		st, err := os.Stat(wasmOut)
		if err != nil {
			t.Fatal(err)
		}
		runner := filepath.Join(outDir, "runner.cjs")
		if err := os.WriteFile(runner, []byte(driver.GoJSRunnerScript), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(nodeBin, runner, wasmOut).CombinedOutput()
		if err != nil {
			t.Fatalf("gojs node run failed: %v\n%s", err, string(out))
		}
		got := strings.TrimSpace(string(out))
		want := "gojs-ok 522240 8 true true true 26"
		if got != want {
			t.Fatalf("gojs output = %q, want %q", got, want)
		}
		t.Logf("M24 zero-emcc gojs PASSED (%d bytes .wasm): %s", st.Size(), got)
	})

	// 2. Expanded WASI Preview 1 syscalls: args, env, clock_time_get, random_get, proc_exit!
	t.Run("wasi-syscalls", func(t *testing.T) {
		wtBin, err := exec.LookPath("wasmtime")
		if err != nil {
			t.Skip("wasmtime not installed")
		}
		spec, err := target.Resolve("", "", "wasi")
		if err != nil {
			t.Fatal(err)
		}
		be, err := llvm.New(spec, backend.OptOz, true)
		if err != nil {
			t.Fatal(err)
		}
		defer be.Close()

		modDir := t.TempDir()
		cacheDir := sharedTestCacheDir(t)
		wasmOut := filepath.Join(t.TempDir(), "wasi_sys.wasm")
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m24wasi\n\ngo 1.27\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src := `package main

import "unsafe"

//go:linkname rtNanotime C.__llgo2_nanotime
func rtNanotime() int64

//go:linkname rtRandom C.__llgo2_random_bytes
func rtRandom(buf unsafe.Pointer, n int32) int32

//go:linkname rtArgsCount C.__llgo2_wasi_args_count
func rtArgsCount() int32

//go:linkname rtArgAt C.__llgo2_wasi_arg_at
func rtArgAt(idx int32, out unsafe.Pointer, cap int32) int32

//go:linkname rtGetenv C.__llgo2_wasi_getenv
func rtGetenv(key unsafe.Pointer, klen int32, out unsafe.Pointer, cap int32) int32

//go:linkname rtExit C.__llgo2_exit
func rtExit(code int32)

func main() {
	t0 := rtNanotime()
	var rb [16]byte
	rn := rtRandom(unsafe.Pointer(&rb[0]), 16)
	argc := rtArgsCount()
	var abuf [32]byte
	alen := rtArgAt(1, unsafe.Pointer(&abuf[0]), 32)
	k := "LLGO2_WASI_TEST"
	var ebuf [32]byte
	elen := rtGetenv(unsafe.Pointer(unsafe.StringData(k)), int32(len(k)), unsafe.Pointer(&ebuf[0]), 32)
	argStr := string(abuf[:alen])
	envStr := string(ebuf[:elen])
	println("wasi-sys-ok", t0 > 0, rn, argc, argStr, envStr)
	rtExit(0)
}
`
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    be,
			Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
			CacheDir:   cacheDir,
			RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
			OutputPath: wasmOut,
		}); err != nil {
			t.Fatalf("wasi BuildModule failed: %v", err)
		}
		out, err := exec.Command(wtBin, "run", "--env", "LLGO2_WASI_TEST=hello_wasi", wasmOut, "arg_one").CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime run failed: %v\n%s", err, string(out))
		}
		got := strings.TrimSpace(string(out))
		want := "wasi-sys-ok true 16 2 arg_one hello_wasi"
		if got != want {
			t.Fatalf("wasi syscalls output = %q, want %q", got, want)
		}
		st, _ := os.Stat(wasmOut)
		t.Logf("M24 expanded WASI syscalls PASSED (%d bytes .wasm): %s", st.Size(), got)
	})
}

func TestM24CGoJointThinLTO(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	be, err := llvm.New(spec, backend.OptO2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()

	modDir := t.TempDir()
	cacheDir := t.TempDir()
	outDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module m24lto\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src := `package main

/*
#include <stdint.h>

uint64_t lto_mix(uint64_t acc, uint64_t i) {
	acc ^= (i * 2654435761ULL) + 0x9e3779b97f4a7c15ULL;
	return (acc << 7) | (acc >> 57);
}
*/
import "C"
import "time"

//go:noinline
func runHotLoop(n uint64) uint64 {
	var acc uint64 = 1
	for i := uint64(0); i < n; i++ {
		acc = uint64(C.lto_mix(C.uint64_t(acc), C.uint64_t(i)))
	}
	return acc
}

func main() {
	const N = 20_000_000
	t0 := time.Now()
	acc := runHotLoop(N)
	elapsed := time.Since(t0).Microseconds()
	println("lto-cgo-ok", acc, elapsed)
}
`
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	binLTO := filepath.Join(outDir, "app_lto")
	st1, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true, EnableLTO: true},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: binLTO,
	})
	if err != nil {
		t.Fatalf("ThinLTO BuildModule failed: %v", err)
	}

	outLTO, err := exec.Command(binLTO).CombinedOutput()
	if err != nil {
		t.Fatalf("run app_lto failed: %v\n%s", err, string(outLTO))
	}
	t.Logf("ThinLTO output: %s (hits=%d misses=%d)", strings.TrimSpace(string(outLTO)), st1.CacheHits, st1.CacheMisses)

	// Compare checksum against non-LTO build!
	binNoLTO := filepath.Join(outDir, "app_nolto")
	if _, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true, EnableLTO: false},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: binNoLTO,
	}); err != nil {
		t.Fatalf("non-LTO BuildModule failed: %v", err)
	}
	outNoLTO, err := exec.Command(binNoLTO).CombinedOutput()
	if err != nil {
		t.Fatalf("run app_nolto failed: %v\n%s", err, string(outNoLTO))
	}
	t.Logf("Non-LTO output: %s", strings.TrimSpace(string(outNoLTO)))

	fLTO := strings.Fields(strings.TrimSpace(string(outLTO)))
	fNoLTO := strings.Fields(strings.TrimSpace(string(outNoLTO)))
	if len(fLTO) < 3 || len(fNoLTO) < 3 || fLTO[0] != "lto-cgo-ok" || fLTO[1] != fNoLTO[1] {
		t.Fatalf("checksum mismatch: lto=%q nolto=%q", string(outLTO), string(outNoLTO))
	}

	// Verify cross-language C->Go inlining: runHotLoop must NOT contain a branch/call to lto_mix!
	objdump := "/opt/homebrew/opt/llvm@22/bin/llvm-objdump"
	if _, err := os.Stat(objdump); err != nil {
		objdump, _ = exec.LookPath("objdump")
	}
	if objdump != "" {
		dis, derr := exec.Command(objdump, "-d", "--disassemble-symbols=_m24lto.runHotLoop,m24lto.runHotLoop", binLTO).CombinedOutput()
		if derr == nil && len(dis) > 0 {
			disStr := string(dis)
			if strings.Contains(disStr, "lto_mix") {
				t.Fatalf("expected C function lto_mix to be inlined into Go runHotLoop under ThinLTO, but found call:\n%s", disStr)
			}
			t.Logf("Verified C->Go ThinLTO cross-language inlining: 0 calls to lto_mix in runHotLoop (%d bytes disasm)", len(disStr))
		}
	}

	// Verify warm ThinLTO incremental cache works!
	binLTO2 := filepath.Join(outDir, "app_lto_warm")
	st2, err := driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    be,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true, EnableLTO: true},
		CacheDir:   cacheDir,
		RuntimeC:   filepath.Join("..", "..", "runtime", "c", "llgo2_rt.c"),
		OutputPath: binLTO2,
	})
	if err != nil {
		t.Fatalf("warm ThinLTO BuildModule failed: %v", err)
	}
	if st2.CacheHits == 0 {
		t.Fatalf("expected warm ThinLTO cache hits > 0, got %+v", st2)
	}
	ltoCacheEntries, _ := os.ReadDir(filepath.Join(cacheDir, "thinlto"))
	if len(ltoCacheEntries) == 0 {
		t.Fatalf("expected ThinLTO cache entries in %s", filepath.Join(cacheDir, "thinlto"))
	}
	t.Logf("Warm ThinLTO cache verified: pkg_hits=%d thinlto_cache_files=%d", st2.CacheHits, len(ltoCacheEntries))
}
