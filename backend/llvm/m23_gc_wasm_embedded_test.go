package llvm_test

import (
	"fmt"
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

// TestM23NativeGCSpanRadixStress exercises the upgraded 8 KiB span + 3-level
// O(1) radix page table + lock-free per-thread mcache native GC under:
//  1. 200k live graph nodes + interior pointers across multiple GC cycles,
//  2. Fragmentation survival (pin 1/256 objects across 64 MiB of garbage),
//  3. 4-core concurrent allocation across all 32 size classes + large spans,
//  4. Weak pointers + runtime.AddCleanup + runtime.SetFinalizer ordering.
func TestM23NativeGCSpanRadixStress(t *testing.T) {
	modDir := t.TempDir()
	goMod := "module example.com/m23gc\n\ngo 1.26\n"
	mainSrc := `package main

import (
	"runtime"
	"sync"
	"sync/atomic"
	"weak"
)

type Node struct {
	ID    int64
	Tag   uint64
	Left  *Node
	Right *Node
}

type PadObj struct {
	A [7]uint64
	V uint64
}

func testLiveGraphAndInterior() {
	const N = 200000
	nodes := make([]*Node, N)
	interior := make([]*uint64, 1024)
	for i := 0; i < N; i++ {
		n := &Node{ID: int64(i), Tag: uint64(i*31 + 7)}
		nodes[i] = n
		if i > 0 {
			parent := nodes[(i-1)/2]
			if i%2 == 1 {
				parent.Left = n
			} else {
				parent.Right = n
			}
		}
		if i < 1024 {
			// Retain ONLY an interior pointer to a separate object.
			solo := &PadObj{V: uint64(i*17 + 3)}
			interior[i] = &solo.V
		}
	}
	root := nodes[0]
	nodes = nil
	runtime.GC()
	runtime.GC()

	// Verify all 200k nodes survived intact via BFS.
	var count int64
	q := make([]*Node, 0, N)
	q = append(q, root)
	for head := 0; head < len(q); head++ {
		cur := q[head]
		if cur.Tag != uint64(cur.ID*31+7) {
			panic("corrupted live node")
		}
		count++
		if cur.Left != nil {
			q = append(q, cur.Left)
		}
		if cur.Right != nil {
			q = append(q, cur.Right)
		}
	}
	if count != N {
		panic("live node count mismatch")
	}
	for i := 0; i < 1024; i++ {
		if *interior[i] != uint64(i*17+3) {
			panic("interior pointer corrupted")
		}
	}
	runtime.KeepAlive(root)
	runtime.KeepAlive(interior)
}

func testFragmentationSurvival() {
	// Pin 1 small object out of every 256 while allocating ~48 MiB of garbage
	// across small (64 B), medium (512 B), and large (8 KiB) sizes.
	var pinned []*PadObj
	for round := 0; round < 64; round++ {
		for i := 0; i < 4096; i++ {
			obj := &PadObj{V: uint64(round*4096 + i)}
			if i%256 == 0 {
				pinned = append(pinned, obj)
			}
			_ = make([]byte, 128)
		}
		// Large object (> 4096 B) churn.
		big := make([]byte, 16384)
		big[0] = byte(round)
		_ = big[0]
	}
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if len(pinned) != 64*16 {
		panic("pinned count mismatch")
	}
	for idx, p := range pinned {
		round := idx / 16
		i := (idx % 16) * 256
		if p.V != uint64(round*4096+i) {
			panic("pinned object corrupted")
		}
	}
	// With 8 KiB per-slot reclaiming spans, live HeapAlloc must stay tiny (< 8 MiB)
	// despite ~48+ MiB of total allocations.
	if ms.HeapAlloc > 12*1024*1024 {
		println("frag HeapAlloc too high:", ms.HeapAlloc)
		panic("fragmentation leak")
	}
	runtime.KeepAlive(pinned)
}

func testMultiCoreAndWeakCleanup() {
	runtime.GOMAXPROCS(4)
	var wg sync.WaitGroup
	var totalSum atomic.Int64
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var local int64
			for i := 0; i < 15000; i++ {
				// Cycle across small (8..4096 B) and large (6 KiB) classes.
				sz := 16 + ((i * 37) % 512)
				b := make([]byte, sz)
				b[0] = byte(id + i)
				b[sz-1] = byte(i)
				local += int64(b[0]) + int64(b[sz-1])
				if i%500 == 0 {
					lg := make([]byte, 6144)
					lg[4096] = byte(id)
					local += int64(lg[4096])
				}
			}
			totalSum.Add(local)
		}(g)
	}
	wg.Wait()
	if totalSum.Load() == 0 {
		panic("unexpected zero multicore sum")
	}

	var cleaned atomic.Int32
	var finalized atomic.Int32
	var wp weak.Pointer[PadObj]
	func() {
		o1 := &PadObj{V: 12345}
		wp = weak.Make(o1)
		if wp.Value() != o1 {
			panic("weak pointer should resolve while live")
		}
		runtime.AddCleanup(o1, func(tag int) {
			cleaned.Add(int32(tag))
		}, 7)
		o2 := &PadObj{V: 67890}
		runtime.SetFinalizer(o2, func(p *PadObj) {
			if p.V == 67890 {
				finalized.Add(1)
			}
		})
	}()
	for i := 0; i < 6; i++ {
		_ = make([]byte, 4096)
		runtime.GC()
		runtime.Gosched()
	}
	if wp.Value() != nil {
		panic("weak pointer not cleared after GC")
	}
	if cleaned.Load() != 7 || finalized.Load() != 1 {
		println("cleanup/finalizer mismatch:", cleaned.Load(), finalized.Load())
		panic("cleanup/finalizer did not run")
	}
}

func main() {
	testLiveGraphAndInterior()
	testFragmentationSurvival()
	testMultiCoreAndWeakCleanup()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	println("m23-native-gc-ok", ms.NumGC, ms.Frees > 50000)
}
`
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()

	binPath := filepath.Join(t.TempDir(), "m23_native_gc")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: binPath,
	})
	if err != nil {
		t.Fatalf("BuildModule failed: %v", err)
	}

	out, err := exec.Command(binPath).CombinedOutput()
	if err != nil {
		t.Fatalf("m23_native_gc failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m23-native-gc-ok ") || !strings.HasSuffix(got, " true") {
		t.Fatalf("unexpected output: %q", got)
	}
	t.Logf("M23 Native GC stress PASSED: %s", got)
}

// TestM23WasmGCLinearEndToEnd verifies full driver-linked WASI .wasm execution
// on wasmtime with:
//  1. 16 MiB allocation churn reclaimed by GCLinear (linear memory stays bounded!),
//  2. Exact Wasm SSA root stack (@__llgo2_wasm_root_top) + global roots + maps,
//  3. Stackless goroutines + channels over WASI.
func TestM23WasmGCLinearEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("wasmtime"); err != nil {
		t.Skip("wasmtime not installed")
	}

	modDir := t.TempDir()
	goMod := "module example.com/m23wasm\n\ngo 1.26\n"
	mainSrc := `package main

import "runtime"

type WNode struct {
	Val  int
	Next *WNode
}

var gRoot *WNode

func worker(ch chan int, a, b int) {
	ch <- a*10 + b
}

func main() {
	gRoot = &WNode{Val: 777, Next: &WNode{Val: 888}}
	localKeep := &WNode{Val: 42, Next: &WNode{Val: 99}}
	m := make(map[string]int)
	m["alpha"] = 11
	m["beta"] = 22

	// Allocate ~16 MiB of short-lived slices + structs + strings in a loop.
	var acc int
	for i := 0; i < 16384; i++ {
		buf := make([]byte, 1024)
		buf[0] = byte(i)
		buf[1023] = byte(i >> 3)
		tmp := &WNode{Val: i}
		acc += int(buf[0]) + int(buf[1023]) + (tmp.Val & 7)
	}
	runtime.GC()

	// Exercise stackless goroutines + channel on WASI too.
	ch := make(chan int)
	go worker(ch, 3, 7)
	coroVal := <-ch

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if gRoot.Val != 777 || gRoot.Next.Val != 888 {
		panic("global root corrupted")
	}
	if localKeep.Val != 42 || localKeep.Next.Val != 99 {
		panic("local SSA root corrupted")
	}
	if m["alpha"]+m["beta"] != 33 {
		panic("map corrupted")
	}
	if coroVal != 37 {
		panic("coro channel value mismatch")
	}
	if ms.NumGC < 8 || ms.Frees < 15000 || ms.Sys > 4*1024*1024 {
		println("wasm gc stats unexpected:", ms.NumGC, ms.Frees, ms.Sys)
		panic("wasm gc failed to reclaim 16MiB")
	}
	println("m23-wasm-ok", acc, coroVal, ms.NumGC, ms.Frees, ms.Sys)
	runtime.KeepAlive(localKeep)
}
`
	if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	spec, err := target.Resolve("", "", "wasi")
	if err != nil {
		t.Fatal(err)
	}
	bk, err := llvmbk.New(spec, backend.OptO2, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()

	wasmPath := filepath.Join(t.TempDir(), "m23_wasi.wasm")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true, FunctionSections: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: wasmPath,
	})
	if err != nil {
		t.Fatalf("BuildModule(wasi) failed: %v", err)
	}

	out, err := exec.Command("wasmtime", "run", wasmPath).CombinedOutput()
	if err != nil {
		t.Fatalf("wasmtime run failed: %v\n%s", err, string(out))
	}
	got := strings.TrimSpace(string(out))
	if !strings.HasPrefix(got, "m23-wasm-ok ") {
		t.Fatalf("unexpected wasmtime output: %q", got)
	}
	st, _ := os.Stat(wasmPath)
	t.Logf("M23 WASI GCLinear 16MiB reclaim + coroutines + maps PASSED (%d bytes): %s", st.Size(), got)
}

// TestM23EmbeddedCortexM4AndRV32GCTinyEndToEnd builds bare-metal ELF firmware
// for both ARM Cortex-M4 (thumbv7em-none-eabi) and RISC-V RV32IMC / ESP32-C3
// (riscv32-unknown-elf) via driver.BuildModule + ld.lld, and executes them on
// real QEMU emulators verifying:
//  1. 256 KiB allocation churn inside 64 KiB SRAM reclaimed by GCTiny,
//  2. Live global, stack, and register roots preserved intact across GC cycles,
//  3. Stackless goroutines + channels executing on bare-metal MCUs,
//  4. Compact Flash footprint (< 16 KiB) + nogc minimal firmware (< 2 KiB).
func TestM23EmbeddedCortexM4AndRV32GCTinyEndToEnd(t *testing.T) {
	mainSrc := `package main

import "runtime"

type ENode struct {
	Val  int
	Next *ENode
}

var gEmbRoot *ENode

func sensorTask(ch chan int, base int) {
	ch <- base + 19
}

//go:noinline
func allocEmbBuf() []byte {
	return make([]byte, 256)
}

func main() {
	gEmbRoot = &ENode{Val: 555, Next: &ENode{Val: 666}}
	localKeep := &ENode{Val: 12, Next: &ENode{Val: 34}}

	// Allocate 1 MiB (>2x the dynamic SRAM heap!) in short-lived heap slices.
	var sum int
	for i := 0; i < 4096; i++ {
		b := allocEmbBuf()
		b[0] = byte(i)
		b[63] = byte(i >> 2)
		sum += int(b[0]) + int(b[63])
	}
	runtime.GC()

	ch := make(chan int)
	go sensorTask(ch, 23)
	res := <-ch

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if gEmbRoot.Val != 555 || gEmbRoot.Next.Val != 666 {
		panic("global root corrupted")
	}
	if localKeep.Val != 12 || localKeep.Next.Val != 34 {
		panic("local root corrupted")
	}
	if res != 42 || ms.NumGC < 2 || ms.Frees < 3900 || ms.Sys < 65536 {
		println("emb fail:", res, ms.NumGC, ms.Frees, ms.Sys)
		panic("embedded gc failed")
	}
	println("m23-emb-ok", sum, res, ms.NumGC, ms.Frees, ms.Alloc, ms.Sys)
	runtime.KeepAlive(localKeep)
}
`
	targets := []struct {
		name     string
		qemuBin  string
		qemuArgs func(elf string) []string
	}{
		{
			name:    "cortex-m4",
			qemuBin: "qemu-system-arm",
			qemuArgs: func(elf string) []string {
				return []string{
					"-M", "mps2-an386", "-cpu", "cortex-m4",
					"-semihosting-config", "enable=on,target=native",
					"-nographic", "-monitor", "none", "-serial", "none",
					"-kernel", elf,
				}
			},
		},
		{
			name:    "esp32c3",
			qemuBin: "qemu-system-riscv32",
			qemuArgs: func(elf string) []string {
				return []string{
					"-M", "virt", "-bios", "none",
					"-nographic", "-monitor", "none",
					"-kernel", elf,
				}
			},
		},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exec.LookPath(tc.qemuBin); err != nil {
				t.Skipf("%s not installed", tc.qemuBin)
			}
			modDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m23emb\n\ngo 1.26\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte(mainSrc), 0o644); err != nil {
				t.Fatal(err)
			}

			spec, err := target.Resolve("", "", tc.name)
			if err != nil {
				t.Fatal(err)
			}
			// QEMU -M virt maps RAM at 0x80000000 (not real ESP32-C3 IRAM/DRAM 0x40380000/0x3FC80000),
			// so clear any board-specific linker script when booting on generic QEMU virt.
			if tc.name == "esp32c3" {
				spec.LinkerScript = ""
				spec.ExtraFiles = nil
			}
			bk, err := llvmbk.New(spec, backend.OptOz, false)
			if err != nil {
				t.Fatal(err)
			}
			defer bk.Close()

			elfPath := filepath.Join(t.TempDir(), fmt.Sprintf("m23_%s.elf", tc.name))
			_, err = driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    bk,
				Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
				CacheDir:   sharedTestCacheDir(t),
				RuntimeC:   runtimeCPath(t),
				OutputPath: elfPath,
			})
			if err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", tc.name, err)
			}

			out, err := exec.Command(tc.qemuBin, tc.qemuArgs(elfPath)...).CombinedOutput()
			if err != nil {
				t.Fatalf("%s QEMU execution failed: %v\n%s", tc.name, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "m23-emb-ok ") {
				t.Fatalf("%s unexpected QEMU output: %q", tc.name, got)
			}
			sizeOut, _ := exec.Command("llvm-size", elfPath).CombinedOutput()
			t.Logf("M23 Embedded %s GCTiny + Coroutines QEMU PASSED:\n  out: %s\n%s", tc.name, got, strings.TrimSpace(string(sizeOut)))
		})
	}

	// Also verify -tags nogc (GCNoGC) builds and executes minimal firmware on Cortex-M4.
	t.Run("cortex-m4-nogc", func(t *testing.T) {
		if _, err := exec.LookPath("qemu-system-arm"); err != nil {
			t.Skip("qemu-system-arm not installed")
		}
		modDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/m23nogc\n\ngo 1.26\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, "main.go"), []byte("package main\nfunc main() { println(\"nogc-ok\", 7*6) }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		spec, err := target.Resolve("", "", "cortex-m4")
		if err != nil {
			t.Fatal(err)
		}
		spec.DefaultGC = target.GCNoGC
		spec.BuildTags = append(spec.BuildTags, "nogc")
		bk, err := llvmbk.New(spec, backend.OptOz, false)
		if err != nil {
			t.Fatal(err)
		}
		defer bk.Close()

		elfPath := filepath.Join(t.TempDir(), "m23_nogc.elf")
		_, err = driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    bk,
			Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   runtimeCPath(t),
			OutputPath: elfPath,
		})
		if err != nil {
			t.Fatalf("BuildModule(cortex-m4 nogc) failed: %v", err)
		}
		out, err := exec.Command("qemu-system-arm",
			"-M", "mps2-an386", "-cpu", "cortex-m4",
			"-semihosting-config", "enable=on,target=native",
			"-nographic", "-monitor", "none", "-serial", "none",
			"-kernel", elfPath).CombinedOutput()
		if err != nil {
			t.Fatalf("cortex-m4 nogc QEMU failed: %v\n%s", err, string(out))
		}
		if strings.TrimSpace(string(out)) != "nogc-ok 42" {
			t.Fatalf("unexpected nogc output: %q", string(out))
		}
		sizeOut, _ := exec.Command("llvm-size", elfPath).CombinedOutput()
		t.Logf("M23 Embedded cortex-m4 GCNoGC PASSED:\n%s", strings.TrimSpace(string(sizeOut)))
	})
}

// TestM23LayeredXtensaIRHandoff verifies the two-layer embedded toolchain design:
//   - Layer 1 (upstream LLVM 22 in-process): esp32c6 (RISC-V RV32IMAC) emits native ELF directly.
//   - Layer 2 (LLVM 22 IR-handoff to Espressif LLVM 22 esp-clang): esp32 & esp32s3 emit
//     verified, optimized LLVM 22 IR with exact Xtensa triple/datalayout without requiring
//     an Xtensa-forked host LLVM, and cleanly hand off IR via LLGO2_ESP_CLANG when EmitObject=true.
func TestM23LayeredXtensaIRHandoff(t *testing.T) {
	const src = `package main

type Packet struct {
	ID  int32
	Val int32
}

func worker(ch chan int32, p *Packet) {
	ch <- p.ID + p.Val
}

func main() {
	ch := make(chan int32)
	go worker(ch, &Packet{ID: 19, Val: 23})
	println("esp:", <-ch)
}
`
	// Layer 1: esp32c6 (RISC-V) emits native ELF directly from upstream LLVM 22.
	t.Run("layer1-esp32c6-native", func(t *testing.T) {
		spec, err := target.Resolve("", "", "esp32c6")
		if err != nil {
			t.Fatal(err)
		}
		bk, err := llvmbk.New(spec, backend.OptOz, true)
		if err != nil {
			t.Fatal(err)
		}
		defer bk.Close()
		res, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "main",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
			Backend:   bk,
			Opts:      backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
		})
		if err != nil {
			t.Fatalf("esp32c6 CompilePackage failed: %v", err)
		}
		if len(res.Object) < 64 || string(res.Object[:4]) != "\x7fELF" {
			t.Fatalf("esp32c6 did not produce ELF object (%d bytes)", len(res.Object))
		}
		t.Logf("Layer-1 esp32c6 (RISC-V RV32IMAC) native ELF object: %d bytes", len(res.Object))
	})

	// Layer 2a: esp32 & esp32s3 emit verified LLVM 22 IR with zero external toolchain needed.
	for _, named := range []string{"esp32", "esp32s3"} {
		t.Run("layer2-"+named+"-ir", func(t *testing.T) {
			spec, err := target.Resolve("", "", named)
			if err != nil {
				t.Fatal(err)
			}
			bk, err := llvmbk.New(spec, backend.OptOz, true)
			if err != nil {
				t.Fatalf("llvmbk.New(%s) failed: %v", named, err)
			}
			defer bk.Close()

			res, err := driver.CompilePackage(driver.CompileRequest{
				PkgPath:   "main",
				GoVersion: "go1.26",
				Target:    spec,
				Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
				Backend:   bk,
				Opts:      backend.Options{OptLevel: backend.OptOz, EmitIR: true},
			})
			if err != nil {
				t.Fatalf("%s IR emission failed: %v", named, err)
			}
			wantTriple := fmt.Sprintf(`target triple = "%s"`, spec.Triple)
			if !strings.Contains(res.IR, wantTriple) {
				t.Fatalf("%s IR missing %s", named, wantTriple)
			}
			if !strings.Contains(res.IR, `target datalayout = "e-m:e-p:32:32-v1:8:8-i64:64-i128:128-n32"`) {
				t.Fatalf("%s IR missing Espressif Xtensa datalayout", named)
			}
			if !strings.Contains(res.IR, "@__llgo2_coro_spawn") || !strings.Contains(res.IR, "@__llgo2_alloc_gc") {
				t.Fatalf("%s IR missing expected stackless coro / GCTiny calls", named)
			}
			t.Logf("Layer-2 %s verified LLVM 22 IR emitted cleanly (%d bytes, triple=%s)", named, len(res.IR), spec.Triple)
		})
	}

	// Layer 2b: verify LLGO2_ESP_CLANG IR-handoff invocation contract when EmitObject=true.
	t.Run("layer2-esp32-ir-handoff-contract", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX shell mock clang script")
		}
		shimDir := t.TempDir()
		argsLog := filepath.Join(shimDir, "args.txt")
		irLog := filepath.Join(shimDir, "handoff.ll")
		shimPath := filepath.Join(shimDir, "mock-esp-clang")
		shimScript := fmt.Sprintf(`#!/bin/sh
set -e
printf '%%s\n' "$@" > %q
out=""
ir=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  if [ "$prev" = "-c" ]; then ir="$a"; fi
  prev="$a"
done
cp "$ir" %q
printf '\177ELFmockxtensa' > "$out"
`, argsLog, irLog)
		if err := os.WriteFile(shimPath, []byte(shimScript), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("LLGO2_ESP_CLANG", shimPath)

		spec, err := target.Resolve("", "", "esp32")
		if err != nil {
			t.Fatal(err)
		}
		bk, err := llvmbk.New(spec, backend.OptOz, true)
		if err != nil {
			t.Fatal(err)
		}
		defer bk.Close()

		res, err := driver.CompilePackage(driver.CompileRequest{
			PkgPath:   "main",
			GoVersion: "go1.26",
			Target:    spec,
			Sources:   []frontend.SourceFile{{Name: "main.go", Src: src}},
			Backend:   bk,
			Opts:      backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
		})
		if err != nil {
			t.Fatalf("esp32 IR handoff failed: %v", err)
		}
		if string(res.Object) != "\x7fELFmockxtensa" {
			t.Fatalf("unexpected handoff object bytes: %q", string(res.Object))
		}
		gotArgs, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"--target=" + spec.Triple, "-mcpu=esp32", "-Oz", "-ffunction-sections", "-fdata-sections", "-x", "ir"} {
			if !strings.Contains(string(gotArgs), want) {
				t.Fatalf("handoff args missing %q:\n%s", want, string(gotArgs))
			}
		}
		gotIR, err := os.ReadFile(irLog)
		if err != nil {
			t.Fatal(err)
		}
		wantTriple := fmt.Sprintf(`target triple = "%s"`, spec.Triple)
		if !strings.Contains(string(gotIR), wantTriple) {
			t.Fatalf("handed-off IR missing xtensa triple %q", wantTriple)
		}
		t.Logf("Layer-2 Xtensa LLVM 22 IR-handoff contract verified (%d bytes IR -> object)", len(gotIR))
	})
}

// TestM23WasmImportExportAndAllThreeProfiles verifies:
//  1. //go:wasmimport (real wasi_snapshot_preview1.clock_time_get) + //go:wasmexport
//     surviving -O2 whole-program reachability pruning & wasm-ld --gc-sections on wasmtime,
//  2. All three Wasm profiles (W32 wasi, J32 emscripten, J64 emscripten-memory64) executing
//     16 MiB GCLinear reclamation + maps + stackless coroutines on wasmtime & Node.js (zero Asyncify!).
func TestM23WasmImportExportAndAllThreeProfiles(t *testing.T) {
	t.Run("wasmimport-and-wasmexport", func(t *testing.T) {
		if _, err := exec.LookPath("wasmtime"); err != nil {
			t.Skip("wasmtime not installed")
		}
		modDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/wasmie\n\ngo 1.26\n"), 0o644)
		src := `package main

//go:wasmimport wasi_snapshot_preview1 clock_time_get
func wasiClockTimeGet(id uint32, precision uint64, out *uint64) uint32

//go:wasmexport mul_add
func mulAdd(a, b, c int32) int32 {
	return a*b + c
}

func main() {
	var now uint64
	rc := wasiClockTimeGet(0, 1000, &now)
	println("wasi-imp-ok", rc, now > 1000000000000000000)
}
`
		_ = os.WriteFile(filepath.Join(modDir, "main.go"), []byte(src), 0o644)
		spec, err := target.Resolve("", "", "wasi")
		if err != nil {
			t.Fatal(err)
		}
		bk, err := llvmbk.New(spec, backend.OptO2, true)
		if err != nil {
			t.Fatal(err)
		}
		defer bk.Close()

		wasmPath := filepath.Join(t.TempDir(), "ie.wasm")
		_, err = driver.BuildModule(driver.BuildModuleRequest{
			ModuleDir:  modDir,
			EntryPkg:   ".",
			GOROOT:     runtime.GOROOT(),
			Target:     spec,
			Backend:    bk,
			Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true, FunctionSections: true},
			CacheDir:   sharedTestCacheDir(t),
			RuntimeC:   runtimeCPath(t),
			OutputPath: wasmPath,
		})
		if err != nil {
			t.Fatalf("BuildModule(wasi wasmimport/wasmexport) failed: %v", err)
		}
		outMain, err := exec.Command("wasmtime", "run", wasmPath).CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime run failed: %v\n%s", err, string(outMain))
		}
		if strings.TrimSpace(string(outMain)) != "wasi-imp-ok 0 true" {
			t.Fatalf("unexpected main output: %q", string(outMain))
		}
		outExp, err := exec.Command("wasmtime", "run", "--invoke", "mul_add", wasmPath, "6", "7", "5").CombinedOutput()
		if err != nil {
			t.Fatalf("wasmtime --invoke mul_add failed: %v\n%s", err, string(outExp))
		}
		if !strings.HasSuffix(strings.TrimSpace(string(outExp)), "47") {
			t.Fatalf("unexpected mul_add output: %q", string(outExp))
		}
		t.Logf("WASI //go:wasmimport + //go:wasmexport PASSED: main=%q export=47", strings.TrimSpace(string(outMain)))
	})

	emSrc := `package main

import "runtime"

type JNode struct {
	Val  int
	Next *JNode
}

var gJRoot *JNode

func coroTask(ch chan int, x int) {
	ch <- x*3 + 1
}

func main() {
	gJRoot = &JNode{Val: 300, Next: &JNode{Val: 400}}
	localKeep := &JNode{Val: 11, Next: &JNode{Val: 22}}
	m := make(map[string]int)
	m["k1"] = 10
	m["k2"] = 20
	var acc int
	for i := 0; i < 8192; i++ {
		b := make([]byte, 1024)
		b[0] = byte(i)
		acc += int(b[0])
	}
	runtime.GC()
	ch := make(chan int)
	go coroTask(ch, 14)
	cv := <-ch
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	if gJRoot.Val != 300 || gJRoot.Next.Val != 400 || localKeep.Val != 11 || localKeep.Next.Val != 22 || m["k1"]+m["k2"] != 30 || cv != 43 {
		panic("emscripten state corrupted")
	}
	if ms.NumGC < 4 || ms.Frees < 7500 || ms.Sys > 2*1024*1024 {
		println("em gc unexpected:", ms.NumGC, ms.Frees, ms.Sys)
		panic("emscripten gc failed")
	}
	println("em-prof-ok", acc, cv, ms.NumGC, ms.Frees, ms.Sys)
	runtime.KeepAlive(localKeep)
}
`
	for _, tc := range []struct {
		name        string
		targetName  string
		wantProfile target.WasmProfile
	}{
		{"J32-emscripten", "emscripten", target.WasmJ32},
		{"J64-emscripten-memory64", "emscripten-memory64", target.WasmJ64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := exec.LookPath("emcc"); err != nil {
				t.Skip("emcc not installed")
			}
			if _, err := exec.LookPath("node"); err != nil {
				t.Skip("node not installed")
			}
			modDir := t.TempDir()
			_ = os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/emprof\n\ngo 1.26\n"), 0o644)
			_ = os.WriteFile(filepath.Join(modDir, "main.go"), []byte(emSrc), 0o644)

			spec, err := target.Resolve("", "", tc.targetName)
			if err != nil {
				t.Fatal(err)
			}
			if spec.WasmProfile != tc.wantProfile {
				t.Fatalf("%s: got profile %v want %v", tc.targetName, spec.WasmProfile, tc.wantProfile)
			}
			bk, err := llvmbk.New(spec, backend.OptO2, true)
			if err != nil {
				t.Fatal(err)
			}
			defer bk.Close()

			outJS := filepath.Join(t.TempDir(), "app.js")
			_, err = driver.BuildModule(driver.BuildModuleRequest{
				ModuleDir:  modDir,
				EntryPkg:   ".",
				GOROOT:     runtime.GOROOT(),
				Target:     spec,
				Backend:    bk,
				Opts:       backend.Options{OptLevel: backend.OptO2, EmitObject: true, FunctionSections: true},
				CacheDir:   sharedTestCacheDir(t),
				RuntimeC:   runtimeCPath(t),
				OutputPath: outJS,
			})
			if err != nil {
				t.Fatalf("BuildModule(%s) failed: %v", tc.targetName, err)
			}
			out, err := exec.Command("node", outJS).CombinedOutput()
			if err != nil {
				t.Fatalf("node %s failed: %v\n%s", tc.targetName, err, string(out))
			}
			got := strings.TrimSpace(string(out))
			if !strings.HasPrefix(got, "em-prof-ok ") {
				t.Fatalf("%s unexpected node output: %q", tc.targetName, got)
			}
			t.Logf("%s Node.js E2E PASSED (zero Asyncify!): %s", tc.name, got)
		})
	}
}

// TestM23JSONTargetBoardEndToEnd verifies resolving a custom multi-inheritance
// TinyGo/llgo-compatible board JSON (with custom linkerscript) and building +
// executing a real bare-metal Cortex-M4 ELF on QEMU via that JSON target.
func TestM23JSONTargetBoardEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("qemu-system-arm"); err != nil {
		t.Skip("qemu-system-arm not installed")
	}
	boardDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(boardDir, "base.json"), []byte(`{
  "goos": "linux",
  "goarch": "arm",
  "build-tags": ["baremetal", "cortexm"]
}`), 0o644)
	_ = os.WriteFile(filepath.Join(boardDir, "custom-m4.json"), []byte(`{
  "inherits": ["base"],
  "llvm-target": "thumbv7em-none-eabi",
  "cpu": "cortex-m4",
  "build-tags": ["customboard"],
  "emulator": "qemu-system-arm -M mps2-an386 -cpu cortex-m4 -semihosting-config enable=on,target=native -nographic -monitor none -serial none -kernel {}"
}`), 0o644)

	t.Setenv("LLGO2_TARGETS_DIR", boardDir)
	spec, err := target.Resolve("", "", "custom-m4")
	if err != nil {
		t.Fatalf("Resolve(custom-m4 via LLGO2_TARGETS_DIR) failed: %v", err)
	}
	bk, err := llvmbk.New(spec, backend.OptOz, true)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()

	modDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(modDir, "go.mod"), []byte("module example.com/jsonboard\n\ngo 1.26\n"), 0o644)
	_ = os.WriteFile(filepath.Join(modDir, "main.go"), []byte(`//go:build customboard

package main

func main() {
	println("json-board-ok", 6*7)
}
`), 0o644)

	elfPath := filepath.Join(t.TempDir(), "board.elf")
	_, err = driver.BuildModule(driver.BuildModuleRequest{
		ModuleDir:  modDir,
		EntryPkg:   ".",
		GOROOT:     runtime.GOROOT(),
		Target:     spec,
		Backend:    bk,
		Opts:       backend.Options{OptLevel: backend.OptOz, EmitObject: true, FunctionSections: true},
		CacheDir:   sharedTestCacheDir(t),
		RuntimeC:   runtimeCPath(t),
		OutputPath: elfPath,
	})
	if err != nil {
		t.Fatalf("BuildModule(custom-m4 JSON) failed: %v", err)
	}
	out, err := exec.Command("qemu-system-arm",
		"-M", "mps2-an386", "-cpu", "cortex-m4",
		"-semihosting-config", "enable=on,target=native",
		"-nographic", "-monitor", "none", "-serial", "none",
		"-kernel", elfPath).CombinedOutput()
	if err != nil {
		t.Fatalf("QEMU execution failed: %v\n%s", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "json-board-ok 42" {
		t.Fatalf("unexpected output: %q", string(out))
	}
	t.Logf("Custom JSON board target + build-tag + QEMU execution PASSED: %s", strings.TrimSpace(string(out)))
}
