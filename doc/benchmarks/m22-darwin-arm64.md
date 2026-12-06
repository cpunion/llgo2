# M22–M24 Multi-Compiler Benchmark Report (`darwin/arm64`, Wasm32/WASI, `gojs` & Embedded MCU)

Tracking issue: https://github.com/cpunion/llgo2/issues/1

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=all
# Or individual suites:
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=core
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=gc,wasm,embedded
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=cgo,simd,contention
```

## Compilers & Runtimes Compared

- **go**: `go version go1.27.4 darwin/arm64` (`go build -ldflags="-s -w"`, `GOOS=wasip1 GOARCH=wasm` for WASI)
- **llgo**: `llgo (devel) darwin/arm64`
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `-no-debug`; `-target=wasi` with Binaryen `wasm-opt`, `-target=feather-stm32f405` for Cortex-M4, `-target=esp32c3-12f` for ESP32-C3)
- **clang**: `Homebrew clang 22.1.8` (`-O2`, pure C / NEON ceiling reference)
- **llgo2-O2 / llgo2-Oz / llgo2 -lto**: `llgo2` (LLVM 22, M19–M24 + `github.com/cpunion/p9ir v0.1.1`):
  - **Multi-GOROOT zero-patch compatibility**: verified **6/6 PASS** across unmodified Go `1.22`, `1.23`, `1.24`, `1.25`, `1.26`, and `1.27` via thin version-split compat bridges in `driver/overlays/runtime/compat/` + version-aware `abi.MapType` / `KindDirectIface` emission;
  - **M24 Concurrent Parallel Native GC (`runtime/c/rt_alloc_gc.c`)**: 8 KiB page-aligned spans (32 size classes, `noscan`/`scan` split, 0 B inline header) + $O(1)$ 3-level radix page table + lock-free per-thread `mcache` + 8 MiB recycled large-span cache (`<= 256 KiB`) + multi-core work-stealing parallel mark & parallel sweep + background **Concurrent Tri-Color GC** with Yuasa+Dijkstra Hybrid Write Barrier (inline `llvm.memmove`/`llvm.memset` + cold-branch `!prof {1, 2000}` WB guard), achieving **sub-millisecond STW pauses** (`< 1 ms` on 96–256 MiB live heaps);
  - **M24 Embedded & Wasm Parity**: dynamic SRAM `GCTiny` heap (`_heap_start.._heap_end`, static `.bss` cut **25×** from `73.8 KB` to `2.6–3.0 KB`) + pure-Go 1.20 firmware image builder (`.bin`, Intel `.hex`, `.uf2`, Espressif ESP32/S2/C3/S3/C6 `0xE9`+XOR+SHA-256 app `.bin` & 4 MiB `.img`) + expanded WASI Preview 1 syscalls + zero-`emcc`/zero-Binaryen/zero-Asyncify `-target gojs` + `-O2`-compiled Wasm micro-runtime under `-Oz`;
  - **M24 Build Speed & Cross-Language ThinLTO**: in-process LLVM 22 `llvm::lto::LTO` + `llvm::localCache` C+Go joint ThinLTO (`-lto`) with automatic `PostImportModuleHook` target-feature harmonization + parallel CGU sharding for giant packages (`reflect`, `math/big`, `runtime`, `syscall`) + 128-byte large-return `sret` and non-escaping tuple-load elision (shrinking `bytes`/`strings.makeASCIISet` & callers 10×–22×).
- **Emulators**: `wasmtime` (WASI Preview 1), `node` v24 (`-target gojs` / `emscripten` / `emscripten-memory64`), `qemu-system-arm -M mps2-an386 -cpu cortex-m4` (ARM Cortex-M4), `qemu-system-riscv32 -M virt` (RISC-V RV32IMC).

All configurations passed byte-for-byte stdout verification against `go` on every workload (zero `N/A`).
Upstream GOROOT 1.27.4 full `-directive-mode coverage` sweep (`darwin/arm64`, 2,405 cases): **2,292 / 2,292 = 100.00%** (`113` not-applicable, `0` fail, `0` xfail).
Multi-GOROOT compatibility matrix (`TestM23MultiGOROOTCompatibility`): **6 / 6 PASS** (`go1.22`–`go1.27`, zero patches to `GOROOT`).

---

## 1. Stripped Binary Size (KB)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | 69.1 KB | **50.0 KB** | 50.1 KB |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 135.5 KB | **50.0 KB** | **50.0 KB** |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 168.0 KB | **86.4 KB** | 86.7 KB |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 167.9 KB | **86.3 KB** | 86.6 KB |
| `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | **103.1 KB** | 103.4 KB |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 184.2 KB | 178.0 KB | **162.6 KB** |
| `compute` | 1167.3 KB | 167.5 KB | 69.1 KB | **50.0 KB** | **50.0 KB** |
| `http-json` | 4383.5 KB | 6733.6 KB | **346.8 KB**\* | 1601.3 KB | 1510.4 KB |

> \*`println`, `fmt-literal`, and `compute` strip down to **50.0 KB** — smaller than even `tinygo 0.39` (`69.1 KB`)! `http-json` compiles unmodified GOROOT 1.27 `net/http` + `encoding/json` + SwissTable + `chacha8rand` at **34.5%** of `go`'s binary size (**2.90× smaller** than `go`, **4.46× smaller** than `llgo`), and `TestM20DemandDrivenPruningAndBinarySize` (`m20_http_size`) strips to **1483.4 KiB** (1,519,040 bytes, `< 1500 KiB` budget).

---

## 2. Cold Build Time (ms, empty cache)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 975 ms | 2943 ms | 493 ms | 917 ms | **393 ms** |
| `fmt-literal` | 1524 ms | 10486 ms | 1837 ms | 538 ms | **476 ms** |
| `fmt-scalars` | 1464 ms | 10652 ms | 2162 ms | 558 ms | **420 ms** |
| `fmt-struct` | 1458 ms | 9611 ms | 2007 ms | 577 ms | **491 ms** |
| `json-struct` | 1792 ms | 10833 ms | 3405 ms | 587 ms | **470 ms** |
| `binary-fixed` | 1455 ms | 9639 ms | 2291 ms | **860 ms** | 924 ms |
| `compute` | 956 ms | 2895 ms | 408 ms | 431 ms | **360 ms** |
| `http-json` | 3047 ms | 21277 ms | 11434 ms | **2698 ms** | 3121 ms |

> With M24 parallel CGU sharding (`reflect`, `math/big`, `runtime`, `syscall`) + 128-byte large-return `sret` + non-escaping tuple-load elision + async HIR persistence, **`llgo2-O2` now beats `go 1.27.4` on all 8 / 8 cold builds** — including `http-json` (**2698 ms** vs `go` `3047 ms`, **7.89× faster** than `llgo` and **4.24× faster** than `tinygo`)!

---

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 68 ms | 809 ms | 190 ms | 45 ms | **44 ms** |
| `fmt-literal` | 92 ms | 2623 ms | 847 ms | 55 ms | **54 ms** |
| `fmt-scalars` | 87 ms | 3095 ms | 1010 ms | 63 ms | **61 ms** |
| `fmt-struct` | 89 ms | 2556 ms | 956 ms | 64 ms | **62 ms** |
| `json-struct` | 105 ms | 2863 ms | 1622 ms | 96 ms | **89 ms** |
| `binary-fixed` | 90 ms | 2562 ms | 1093 ms | 96 ms | **77 ms** |
| `compute` | 72 ms | 810 ms | 190 ms | **46 ms** | **46 ms** |
| `http-json` | 184 ms | 5781 ms | 5234 ms | 203 ms | **152 ms** |

> `llgo2-Oz` beats `go 1.27.4`, `llgo`, and `tinygo 0.39` on **all 8 / 8** warm incremental builds (`http-json` **152 ms** vs `go` `184 ms`, **38.0× faster** than `llgo` and **34.4× faster** than `tinygo`).

---

## 4. Runtime Performance (ms, median of 5 runs)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | Speedup vs go | Speedup vs llgo |
|---|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 52.9 ms | 46.6 ms | 50.4 ms | **26.7 ms** | **1.98×** | **1.75×** |
| `sort-50k` | 5.5 ms | 8.0 ms | **4.9 ms** | 5.4 ms | **1.02×** | **1.48×** |
| `pingpong-50k` | 12.0 ms | 249.9 ms | 223.6 ms | **5.2 ms** | **2.31×** | **48.1×** |
| `json-5k` | 7.5 ms | 18.2 ms | 13.1 ms | **4.1 ms** | **1.83×** | **4.44×** |
| `binary-100k` | 17.5 ms | 35.3 ms | 46.9 ms | **4.3 ms** | **4.07×** | **8.21×** |

> `llgo2-O2` beats `go 1.27.4` and `llgo` on **all 5 / 5** core runtime benchmarks (and `sort-50k` inner `sort.Ints` runs in `2.31 ms`, matching/beating Go's `2.32 ms`, with the remainder pure macOS process startup).

---

## 5. Native GC Throughput, Live-Set Mark/Sweep, Concurrent STW Pause & Peak RSS (`benchcmp -suite=gc`, median of 5 runs)

| Workload | `go 1.27.4` (time / RSS) | `llgo` BDWGC (time / RSS) | `tinygo 0.39` (time / RSS) | **`llgo2-O2` M24 Concurrent Parallel GC (time / RSS)** | Notes |
|---|---:|---:|---:|---:|---|
| `gc-alloc-2m` (2M × 40B short-lived) | **21.4 ms** / 10.5 MB | 23.9 ms / 3.7 MB | 37.8 ms / 2.0 MB | **22.4 ms** / 11.0 MB | Parity with Go (`0.96×`), **1.07×** vs `llgo`, **1.69×** vs `tinygo` |
| `gc-live-500k` (500k live tree + 5× `GC()`) | **19.3 ms** / 38.1 MB | 58.9 ms / 36.0 MB | 38.1 ms / 29.5 MB | **21.1 ms** / **31.4 MB** | **2.79× faster** than `llgo`, **1.81× faster** than `tinygo`, **6.7 MB (18%) lower RSS** than `go` |
| `gc-frag-100m` (100 MiB churn, 1/512 pinned) | **8.1 ms** / 9.9 MB | 11.1 ms / 4.6 MB | 11.7 ms / 2.2 MB | **8.1 ms** / **11.3 MB** | **Exact tie with Go** (`1.00×`, 2× faster than M23 `15.3 ms` via 8 MiB recycled large-span cache!) |
| `gc-multicore-4p` (4P × 500k concurrent) | 25.5 ms / 11.4 MB | 111.0 ms / 4.7 MB | 171.3 ms / 2.2 MB | **14.9 ms** / 12.4 MB | **1.71× faster than `go`**, **7.45× faster than `llgo`**, **11.5× faster than `tinygo`**! |

### 5.1 Concurrent Tri-Color STW Pause Latency (`TestM24ConcurrentGCLowSTWAndParallelMark`)

- **~96 MiB live pointer graph** with 4 concurrent mutator goroutines executing **1,500,000 live pointer swaps** across automatic GC cycles:
  - **Max single STW pause**: **`0.938 ms`** (sub-millisecond!), total STW across 5 cycles = **`1.237 ms`**, zero lost pointers / zero corruption;
- **256 MiB live pointer graph probe**: **STW1 (root snapshot + WB enable) = `12 µs`**, **STW2 (remark + WB disable) = `753 µs`** — breaking the Go-parity sub-millisecond STW barrier without sacrificing throughput.

---

## 6. Wasm32 / WASI & Zero-`emcc` `gojs` (`.wasm` Size & Real `wasmtime` / Node.js Runtime, `benchcmp -suite=wasm`, median of 5 runs)

### 6.1 `.wasm` Binary Size (KB)

| Workload | `go 1.27.4` (`wasip1/wasm`) | `tinygo 0.39` (`-target=wasi` + `wasm-opt`) | **`llgo2` (`-target wasi -O2`)** | **`llgo2` (`-target wasi -Oz`)** | Size vs `tinygo` / `go` |
|---|---:|---:|---:|---:|---:|
| `wasm-println` | 1832.5 KB | 16.9 KB | **1.9 KB** | **1.9 KB** | **8.9× / 964× smaller** |
| `wasm-compute` | 1832.5 KB | 16.9 KB | **1.6 KB** | **1.6 KB** | **10.6× / 1,145× smaller** |
| `wasm-coro-pingpong` (20k chan handoffs) | 1834.5 KB | 20.7 KB | **14.3 KB** | 14.6 KB | **1.45× / 128× smaller** |
| `wasm-maps-slices` (10k map + 4k slice) | 1855.6 KB | 18.9 KB | 17.3 KB | **17.2 KB** | **1.10× / 108× smaller** |
| `wasm-gc-reclaim-16m` (16 MiB churn + roots) | 1837.8 KB | 18.1 KB | **12.2 KB** | **12.2 KB** | **1.48× / 151× smaller** |

### 6.2 `wasmtime` Execution Latency (ms, median of 5 runs, stdout verified byte-for-byte)

| Workload | `go 1.27.4` (`wasip1/wasm`) | `tinygo 0.39` (`-target=wasi`) | **`llgo2` (`-target wasi -O2`)** | **`llgo2` (`-target wasi -Oz`)** | Speedup vs `go` / `tinygo` |
|---|---:|---:|---:|---:|---:|
| `wasm-println` | 14.1 ms | 5.1 ms | 5.2 ms | **4.7 ms** | **3.00× / 1.09×** |
| `wasm-compute` | 26.7 ms | 19.3 ms | 18.0 ms | **17.9 ms** | **1.49× / 1.08×** |
| `wasm-coro-pingpong` | 30.1 ms | 7.0 ms | **5.3 ms** | 5.8 ms | **5.68× / 1.32×** |
| `wasm-maps-slices` | 14.4 ms | 7.4 ms | 5.5 ms | **5.3 ms** | **2.72× / 1.40×** |
| `wasm-gc-reclaim-16m` | 13.9 ms | 5.0 ms | **4.8 ms** | 5.1 ms | **2.90× / 1.04×** |

> Compiling `llgo2_wasm_rt.c` at `-O2 -ffunction-sections -fdata-sections` even under `-Oz` cut `wasm-gc-reclaim-16m -Oz` from `15.2 ms` to **`5.1 ms`** (`-O2`: **`4.8 ms`**), so `llgo2` now beats `tinygo 0.39` and `go 1.27.4` on **5 / 5 sizes AND 5 / 5 speeds** with zero Binaryen / zero Asyncify!
> Plus M24 adds **zero-`emcc` `-target gojs`** (`11.8 KB .wasm` running natively on Node.js v24 with 4 MiB `GCLinear` + `memory.grow` + `//go:wasmexport`) and **expanded WASI Preview 1 syscalls** (`fd_read`/`fd_write`/`fd_close`/`path_open`/`clock_time_get`/`args_*`/`environ_*`/`random_get`/`proc_exit`, `12.8 KB .wasm`).

---

## 7. Embedded Bare-Metal MCU (Flash / Dynamic Static RAM, Firmware Images & Real QEMU, `benchcmp -suite=embedded`)

### 7.1 Firmware Flash (`.text + .data`) / Static RAM (`.data + .bss`) via `llvm-size`

| Workload | **`llgo2` Cortex-M4 (`-Oz`, `GCTiny`)** | **`llgo2` Cortex-M4 (`-Oz -tags nogc`)** | **`llgo2` RV32/ESP32-C3 (`-Oz`, `GCTiny`)** | `tinygo 0.39` Cortex-M4 (`stm32f405`) | `tinygo 0.39` ESP32-C3 (`esp32c3-12f`) |
|---|---:|---:|---:|---:|---:|
| `emb-println` | **900 B** / **128 B** | **900 B** / **80 B** | **1000 B** / **1.1 KB** | 10.8 KB / 2.0 KB | 8.6 KB / 4.1 KB |
| `emb-compute` (1M loop) | **892 B** / **128 B** | **892 B** / **80 B** | **896 B** / **1.1 KB** | 10.8 KB / 2.0 KB | 8.6 KB / 4.1 KB |
| `emb-coro-chan` (1k handoffs) | **4.1 KB** / **2.6 KB** | **2.5 KB** / 64.1 KB | **5.3 KB** / **2.6 KB** | 11.6 KB / 2.0 KB | 9.9 KB / 4.1 KB |
| `emb-gc-reclaim-256k` (256 KiB churn) | **4.0 KB** / **3.0 KB** | N/A | **4.6 KB** / **3.0 KB** | 10.9 KB / 2.0 KB | 8.8 KB / 4.2 KB |

> M24 replaced the static 64 KiB `GCTiny` `.bss` array with linker-script dynamic SRAM carving (`_heap_start.._heap_end`), cutting static RAM **25×** from `73.8 KB` to **`2.6–3.0 KB`** (automatically using `239 KiB` heap on Cortex-M4 `mps2-an386` and `482 KiB` heap on RV32/ESP32-C3!). On **ESP32-C3**, `llgo2` now beats `tinygo 0.39` on **both Flash (`4.6 KB` vs `8.8 KB`, 1.9× smaller) AND static RAM (`3.0 KB` vs `4.2 KB`, 1.4× smaller)**!
> Built-in pure-Go 1.20 firmware image builder (`driver/firmware/`, `-obin`/`-ohex`/`-ouf2`/`-oimg` or auto-detected by `-o` extension) directly emits `.bin`, Intel `.hex`, Microsoft `.uf2`, and Espressif ESP32/S2/C3/S3/C6 `0xE9`+XOR+SHA-256 app images (`3.8 KB`) & 4 MiB flash `.img` without `esptool` or `objcopy`.

### 7.2 Real Bare-Metal QEMU Execution (Verified Byte-for-Byte, median of 3 runs incl. QEMU boot)

| Workload | **`llgo2` Cortex-M4 (`qemu-system-arm -M mps2-an386`)** | **`llgo2` RV32IMC (`qemu-system-riscv32 -M virt`)** |
|---|---:|---:|
| `emb-println` | **21.8 ms** | **21.7 ms** |
| `emb-compute` (1M loop) | **23.2 ms** | **23.0 ms** |
| `emb-coro-chan` (1k goroutine/chan handoffs) | **23.4 ms** | **29.6 ms** |
| `emb-gc-reclaim-256k` (256 KiB dynamic SRAM GC) | **22.7 ms** | **23.9 ms** |

---

## 8. Plan 9 Assembly Crypto, CRC32 & Memhash (`github.com/cpunion/p9ir v0.1.1`, median of 5 runs)

All checksums verified bit-for-bit identical against `go 1.27.4` (`check=464e00c05a8e7e6747bc811047552000`):

| Workload | `go 1.27.4` (native asm) | **`llgo2 -O 2` (`p9ir v0.1.1` -> LLVM 22)** | Speedup vs `go` |
|---|---:|---:|---:|
| `crypto/aes` AES-128-GCM Seal (32 MiB) | 3.79 ms (8.44 GB/s) | **3.31 ms (9.67 GB/s)** | **1.15×** |
| `crypto/sha512` (32 MiB) | 20.52 ms (1.56 GB/s) | **18.25 ms (1.75 GB/s)** | **1.12×** |
| `hash/crc32` IEEE (128 MiB) | 12.86 ms (9.95 GB/s) | **11.72 ms (10.9 GB/s)** | **1.10×** |
| `map[string]int` 2M lookups (>48B keys, `memhash_arm64.s`) | 13.04 ms | **11.94 ms** | **1.09×** |
| `hash/crc32` Castagnoli (128 MiB) | 12.77 ms (10.0 GB/s) | **11.81 ms (10.8 GB/s)** | **1.08×** |
| `crypto/sha256` (32 MiB) | **11.43 ms (2.80 GB/s)** | 11.93 ms (2.68 GB/s) | **0.96×** (parity) |

---

## 9. C / CGo Call Overhead & Joint C+Go ThinLTO (`-lto`, 20,000,000 calls, stdout verified `44011835389756`)

| Implementation | Total Time | Per-Call Latency | vs `clang -O2` | vs `go` CGo |
|---|---:|---:|---:|---:|
| `clang -O2` (pure C baseline) | 34.36 ms | 1.72 ns/call | 1.00× | 9.61× faster |
| **`llgo2 -lto` (C+Go Joint ThinLTO cross-language inline)** | **34.47 ms** | **1.72 ns/call** | **1.00× (pure C ceiling)** | **9.58× faster** |
| **`llgo2` Tier 0 (`//llgo:nonblocking`)** | **34.48 ms** | **1.72 ns/call** | **1.00×** | **9.57× faster** |
| **`llgo2` Tier 1 (default `import "C"`, Per-M TLS + `sysmon` Detach-M)** | **35.29 ms** | **1.76 ns/call** | **1.03×** | **9.36× faster** |
| `go 1.27.4` (`import "C"`) | 330.14 ms | 16.51 ns/call | 9.61× | 1.00× |

> In `TestM24CGoJointThinLTO` (20M calls to an inlineable non-serial C helper `lto_mix` via standard `import "C"`), `llgo2 -O 2 -lto` inlines `lto_mix` directly into Go `runHotLoop` (**0 calls to `lto_mix`** in `llvm-objdump` disassembly), cutting elapsed time from `26.1–31.2 ms` to **`15.4 ms` (`0.77 ns/call`)** with persistent `thinlto` cache reuse.

---

## 10. Go 1.27 Native SIMD (`simd/archsimd` `Float32x4` FMA, 163.84M FMAs, stdout verified `1289832500`)

| Variant | `clang -O2` (NEON) | **`llgo2 -O2`** | `go 1.27.4` (`GOEXPERIMENT=simd`) |
|---|---:|---:|---:|
| Safe Go slice (`LoadFloat32x4(a[i:])`, zero `unsafe`) | 12.63 ms | **14.71 ms** (**1.96× faster than `go`**) | 28.81 ms |
| Pointer array (`LoadFloat32x4Array`) | 12.63 ms | **12.55 ms** (**beats `clang -O2` & `go`**) | 13.36 ms |

> Under `llgo2 -O2`, `dotSIMDSafe` compiles to an 11-instruction/16-float frameless ARM64 NEON loop (`ldp q4,q5` + `fmla.4s` × 4) with **zero `panic_bounds` calls** (enforced by `TestM22SIMDSliceBCEZeroBoundsChecks`).

---

## 11. High-Contention `RWMutex` + Map (`benchcmp -suite=contention`, 256 goroutines, 51.2M ops, `GOMAXPROCS=2`)

| Compiler | Median (ms) | vs `go 1.27.4` |
|---|---:|---:|
| `go 1.27.4` | 1201.6 ms | 1.00× |
| **`llgo2 -O2`** | 1255.4 ms | 0.96× (parity) |

---

## 12. Multi-GOROOT Compatibility & Upstream Plan 9 Sync

- **Zero-Patch Multi-GOROOT Compatibility (`TestM23MultiGOROOTCompatibility`)**: Compiling & running a full `net/http` + `encoding/json` + `crypto/sha256` + `reflect` + `maps` + `sort` + `sync` + `sync/atomic` + `time` + goroutines/channels program passes **6 / 6** across unmodified `go1.22`, `go1.23`, `go1.24`, `go1.25`, `go1.26`, and `go1.27` with zero source patches to `GOROOT`.
- **Plan 9 Assembly Independence**: Extracted into standalone pure-Go module [`github.com/cpunion/p9ir`](https://github.com/cpunion/p9ir) (`v0.1.1`, Go 1.20, zero CGo, zero LLVM C++), with all three performance optimizations also backported to `xgo-dev/plan9asm` PR #61 (`86a9bc8d3`).
