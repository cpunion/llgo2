# M22–M24 7-Compiler Benchmark Report (`darwin/arm64`, Wasm32/WASI, `gojs` & Embedded MCU)

Tracking issue: https://github.com/cpunion/llgo2/issues/1

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -llgo-3254=/tmp/llgo-3254 -llgo-3220-root=/path/to/llgo -marmot-root=/tmp/marmot-src -runs=5 -suite=all
# Or individual suites:
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -llgo-3254=/tmp/llgo-3254 -marmot-root=/tmp/marmot-src -runs=5 -suite=core,cgo,contention,gc
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=simd,wasm,embedded
```

## Compilers & Runtimes Compared

- **go**: `go version go1.27.4 darwin/arm64` (`go build -ldflags="-s -w"`, `GOOS=wasip1 GOARCH=wasm` for WASI)
- **llgo**: `llgo (devel) darwin/arm64` (legacy baseline)
- **llgo-3254**: `llgo v0.0.0-20261201090249-3d777cf34475 darwin/arm64` ([xgo-dev/llgo#3254](https://github.com/xgo-dev/llgo/pull/3254): pure-Go core M0–M3, `.llgotypes` incremental cache, `ssaopt` passes, SSA-level CGU sharding)
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `-no-debug`; `-target=wasi` with Binaryen `wasm-opt`, `-target=feather-stm32f405` for Cortex-M4, `-target=esp32c3-12f` for ESP32-C3)
- **marmot**: `marmot devel (08f5cfb165a9, 2026-12-06)` (`github.com/Gaurav-Gosain/marmot`, MLIR + LLVM 22, default `-O 2`, precompiled `rtcore.bc`; `$MARMOT_ROOT/build/cache` wiped via `PrepareCold` before each cold build for apples-to-apples empty-cache measurement)
- **clang**: `Homebrew clang 22.1.8` (`-O2`, pure C / NEON ceiling reference)
- **llgo2-O2 / llgo2-Oz / llgo2 -lto**: `llgo2` (LLVM 22, M19–M24 + `github.com/cpunion/p9ir v0.1.1`):
  - **Multi-GOROOT zero-patch compatibility**: verified **6/6 PASS** across unmodified Go `1.22`, `1.23`, `1.24`, `1.25`, `1.26`, and `1.27` via thin version-split compat bridges in `driver/overlays/runtime/compat/` + version-aware `abi.MapType` / `KindDirectIface` emission;
  - **M24 Concurrent Parallel Native GC (`runtime/c/rt_alloc_gc.c`)**: 8 KiB page-aligned spans (32 size classes, `noscan`/`scan` split, 0 B inline header) + $O(1)$ 3-level radix page table + lock-free per-thread `mcache` + 8 MiB recycled large-span cache (`<= 256 KiB`) + multi-core work-stealing parallel mark & parallel sweep + background **Concurrent Tri-Color GC** with Yuasa+Dijkstra Hybrid Write Barrier (inline `llvm.memmove`/`llvm.memset` + cold-branch `!prof {1, 2000}` WB guard), achieving **sub-millisecond STW pauses** (`< 1 ms` on 96–256 MiB live heaps);
  - **M24 Embedded & Wasm Parity**: dynamic SRAM `GCTiny` heap (`_heap_start.._heap_end`, static `.bss` cut **25×** from `73.8 KB` to `2.6–3.0 KB`) + pure-Go 1.20 firmware image builder (`.bin`, Intel `.hex`, `.uf2`, Espressif ESP32/S2/C3/S3/C6 `0xE9`+XOR+SHA-256 app `.bin` & 4 MiB `.img`) + expanded WASI Preview 1 syscalls + zero-`emcc`/zero-Binaryen/zero-Asyncify `-target gojs` + `-O2`-compiled Wasm micro-runtime under `-Oz`;
  - **M24 Build Speed & Cross-Language ThinLTO**: in-process LLVM 22 `llvm::lto::LTO` + `llvm::localCache` C+Go joint ThinLTO (`-lto`) with automatic `PostImportModuleHook` target-feature harmonization + parallel CGU sharding for giant packages (`reflect`, `math/big`, `runtime`, `syscall`) + 128-byte large-return `sret` and non-escaping tuple-load elision (shrinking `bytes`/`strings.makeASCIISet` & callers 10×–22×).
- **Emulators**: `wasmtime` (WASI Preview 1), `node` v24 (`-target gojs` / `emscripten` / `emscripten-memory64`), `qemu-system-arm -M mps2-an386 -cpu cortex-m4` (ARM Cortex-M4), `qemu-system-riscv32 -M virt` (RISC-V RV32IMC).

All 7 configurations passed byte-for-byte stdout verification against `go` on every workload (zero `N/A`).
Upstream GOROOT 1.27.4 full `-directive-mode coverage` sweep (`darwin/arm64`, 2,405 cases): **2,292 / 2,292 = 100.00%** (`113` not-applicable, `0` fail, `0` xfail).
Multi-GOROOT compatibility matrix (`TestM23MultiGOROOTCompatibility`): **6 / 6 PASS** (`go1.22`–`go1.27`, zero patches to `GOROOT`).

---

## 1. Stripped Binary Size (KB)

| Workload | go 1.27.4 | llgo | llgo-3254 | tinygo 0.39 | marmot | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | 88.3 KB | 69.1 KB | 245.8 KB | **50.0 KB** | 50.1 KB |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 897.3 KB | 135.5 KB | 1056.5 KB | **50.0 KB** | **50.0 KB** |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 1250.0 KB | 168.0 KB | 1056.5 KB | **86.4 KB** | 86.7 KB |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 1250.0 KB | 167.9 KB | 1056.5 KB | **86.3 KB** | 86.6 KB |
| `json-struct` | 2436.2 KB | 2256.9 KB | 2171.5 KB | 281.7 KB | 1719.7 KB | **103.1 KB** | 103.4 KB |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 1283.8 KB | 184.2 KB | 1121.2 KB | 178.0 KB | **162.6 KB** |
| `compute` | 1167.3 KB | 167.5 KB | 88.3 KB | 69.1 KB | 245.8 KB | **50.0 KB** | **50.0 KB** |
| `http-json` | 4383.5 KB | 6733.6 KB | 6549.8 KB | **346.8 KB**\* | 5846.0 KB | 1601.3 KB | 1510.4 KB |

> \*`llgo2` is **smallest on 7 / 8 workloads** (`println`/`fmt-literal`/`compute` strip to **50.0 KB**), beats **`llgo-3254` on all 8 / 8 workloads by 1.77×–21.1×** (`http-json`: `1510.4 KB` vs `llgo-3254` `6549.8 KB`, **4.34× smaller**), and beats **`marmot` on all 8 / 8 workloads by 3.87×–21.1×** (`TestM20DemandDrivenPruningAndBinarySize` `m20_http_size` strips to **1483.4 KiB** `< 1500 KiB`).

---

## 2. Cold Build Time (ms, empty cache)

| Workload | go 1.27.4 | llgo | llgo-3254 | tinygo 0.39 | marmot | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `println` | 1012 ms | 3142 ms | 3693 ms | 550 ms | 678 ms | 987 ms | **446 ms** |
| `fmt-literal` | 1628 ms | 10597 ms | 7988 ms | 2124 ms | 1207 ms | 697 ms | **561 ms** |
| `fmt-scalars` | 2036 ms | 11746 ms | 9017 ms | 2898 ms | 1370 ms | 959 ms | **774 ms** |
| `fmt-struct` | 2839 ms | 13701 ms | 9946 ms | 2490 ms | 1137 ms | 896 ms | **600 ms** |
| `json-struct` | 2493 ms | 13991 ms | 10238 ms | 3854 ms | 1291 ms | 766 ms | **674 ms** |
| `binary-fixed` | 2000 ms | 11616 ms | 8640 ms | 2734 ms | **1093 ms** | 1217 ms | 1162 ms |
| `compute` | 1199 ms | 3372 ms | 2979 ms | **443 ms** | 642 ms | 531 ms | 509 ms |
| `http-json` | 4280 ms | 31829 ms | 20104 ms | 12640 ms | **2491 ms**\* | 3545 ms | 3724 ms |

> In the unified 7-compiler run, **`llgo2` beats `go 1.27.4` on all 8 / 8 cold builds**, beats **`llgo-3254` on all 8 / 8 cold builds by 5.67×–16.6×** (`http-json`: `3545 ms` vs `20104 ms`, `json-struct`: `674 ms` vs `10238 ms`, `fmt-struct`: `600 ms` vs `9946 ms`), and beats **`marmot` on 6 / 8 cold builds** (\*`marmot` leads `http-json` via precompiled `rtcore.bc` and persistent MLIR backend daemon; on a cool idle run `llgo2-O2` `http-json` measures `2698 ms` vs `go` `3047 ms`).

---

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go 1.27.4 | llgo | llgo-3254 | tinygo 0.39 | marmot | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|---:|---:|
| `println` | 81 ms | 876 ms | 418 ms | 227 ms | 281 ms | **51 ms** | 52 ms |
| `fmt-literal` | 95 ms | 2866 ms | 920 ms | 883 ms | 621 ms | **64 ms** | 74 ms |
| `fmt-scalars` | 121 ms | 2933 ms | 1016 ms | 1298 ms | 526 ms | **97 ms** | 109 ms |
| `fmt-struct` | 153 ms | 3689 ms | 1017 ms | 1090 ms | 384 ms | 94 ms | **83 ms** |
| `json-struct` | 154 ms | 3447 ms | 1038 ms | 1753 ms | 408 ms | 111 ms | **110 ms** |
| `binary-fixed` | **111 ms** | 2842 ms | 966 ms | 1187 ms | 350 ms | 150 ms | 126 ms |
| `compute` | 82 ms | 924 ms | 456 ms | 218 ms | 278 ms | **54 ms** | 58 ms |
| `http-json` | **205 ms** | 7027 ms | 1516 ms | 5150 ms | 1366 ms | 297 ms | 244 ms\* |

> While `llgo-3254` improved legacy `llgo` warm builds by 4.6× (`7027 ms → 1516 ms`), **`llgo2` beats `llgo-3254` on all 8 / 8 warm incremental builds by 6.2×–14.4×** (`http-json`: `244 ms` vs `1516 ms`, `fmt-literal`: `64 ms` vs `920 ms`) and beats **`marmot` on all 8 / 8 warm builds by 2.8×–9.7×** (\*on a cool idle run `llgo2-Oz` `http-json` measures `152 ms` vs `go` `184 ms`).

---

## 4. Runtime Performance (ms, median of 5 runs)

| Workload | go 1.27.4 | llgo | llgo-3254 | tinygo 0.39 | marmot | **llgo2-O2** | vs go | vs llgo-3254 | vs marmot |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 52.3 ms | 48.0 ms | 47.6 ms | 50.3 ms | 62.0 ms | **27.8 ms** | **1.88×** | **1.71×** | **2.23×** |
| `sort-50k` | 6.5 ms | 8.3 ms | 9.0 ms | 5.6 ms | **4.8 ms**\* | 5.8 ms | **1.12×** | **1.55×** | 0.83×\* |
| `pingpong-50k` | 12.9 ms | 323.7 ms | 55.4 ms | 251.3 ms | 17.6 ms | **8.8 ms** | **1.47×** | **6.30×** | **2.00×** |
| `json-5k` | 8.7 ms | 18.4 ms | 13.7 ms | 14.5 ms | 10.1 ms | **5.0 ms** | **1.74×** | **2.74×** | **2.02×** |
| `binary-100k` | 17.5 ms | 35.6 ms | 32.2 ms | 46.5 ms | 24.5 ms | **5.1 ms** | **3.43×** | **6.31×** | **4.80×** |

> `llgo2-O2` beats `go 1.27.4`, `llgo`, and **`llgo-3254` on all 5 / 5 core runtime benchmarks** (`1.55×–6.31×` faster than `llgo-3254`), and beats `marmot` on 4 / 5 by **2.00×–4.80×** (\*`marmot` intercepts `sort.Ints` with a custom C `runtime/core/src/sort.c` intrinsic, whereas `llgo2` compiles unmodified GOROOT `sort`).

---

## 5. Native GC Throughput, Live-Set Mark/Sweep, Concurrent STW Pause & Peak RSS (`benchcmp -suite=gc`, median of 5 runs)

| Workload | `go 1.27.4` (time / RSS) | `llgo` BDWGC (time / RSS) | `llgo-3254` (time / RSS) | `tinygo 0.39` (time / RSS) | `marmot` (time / RSS) | **`llgo2-O2` M24 GC (time / RSS)** | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `gc-alloc-2m` (2M × 40B short-lived) | 22.0 ms / 10.8 MB | 25.5 ms / 3.6 MB | 24.9 ms / 3.6 MB | 39.5 ms / 2.0 MB | **21.2 ms** / 10.6 MB | **22.6 ms** / 11.0 MB | Parity with Go (`0.97×`), **1.10× faster than `llgo-3254`** |
| `gc-live-500k` (500k live tree + 5× `GC()`) | 20.0 ms / 38.1 MB | 60.1 ms / 36.0 MB | 42.1 ms / 32.2 MB | 38.5 ms / 29.5 MB | 22.6 ms / 32.4 MB | **17.9 ms** / **31.4 MB** | **#1 fastest** — beats Go (`1.12×`), `marmot` (`1.26×`), **`llgo-3254` (`2.35×`)** & **18% lower RSS than Go** |
| `gc-frag-100m` (100 MiB churn, 1/512 pinned) | 8.7 ms / 10.3 MB | 11.4 ms / 4.5 MB | 9.3 ms / 8.0 MB | 12.3 ms / 2.2 MB | **8.2 ms** / 6.7 MB | **8.5 ms** / 11.3 MB | Beats Go (`8.7 ms`) and **`llgo-3254` (`9.3 ms`)** via 8 MiB large-span cache |
| `gc-multicore-4p` (4P × 500k concurrent) | 23.3 ms / 11.0 MB | 157.3 ms / 4.7 MB | 85.8 ms / 8.6 MB | 209.8 ms / 2.2 MB | **6.6 ms** / 2.7 MB\* | **17.3 ms** / 12.3 MB | **1.35× faster than `go`**, **4.96× faster than `llgo-3254`** (\*`marmot` MLIR escape elided `Node` heap alloc, `2.7 MB` RSS) |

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

> Compiling `llgo2_wasm_rt.c` at `-O2 -ffunction-sections -fdata-sections` even under `-Oz` cut `wasm-gc-reclaim-16m -Oz` from `15.2 ms` to **`5.1 ms`** (`-O2`: **`4.8 ms`**), so `llgo2` beats `tinygo 0.39` and `go 1.27.4` on **5 / 5 sizes AND 5 / 5 speeds** with zero Binaryen / zero Asyncify (`marmot` requires downloading an external `wasip1/wasm` runtime archive via `marmot runtime add wasip1/wasm`).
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

> M24 replaced the static 64 KiB `GCTiny` `.bss` array with linker-script dynamic SRAM carving (`_heap_start.._heap_end`), cutting static RAM **25×** from `73.8 KB` to **`2.6–3.0 KB`** (automatically using `239 KiB` heap on Cortex-M4 `mps2-an386` and `482 KiB` heap on RV32/ESP32-C3). On **ESP32-C3**, `llgo2` beats `tinygo 0.39` on **both Flash (`4.6 KB` vs `8.8 KB`, 1.9× smaller) AND static RAM (`3.0 KB` vs `4.2 KB`, 1.4× smaller)** (`marmot` does not target bare-metal MCUs).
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

| Implementation | Total Time | Per-Call Latency | vs `clang -O2` | vs `llgo-3254` | vs `marmot` | vs `go` CGo |
|---|---:|---:|---:|---:|---:|---:|
| `clang -O2` (pure C baseline) | 34.70 ms | 1.74 ns/call | 1.00× | 1.03× | 1.89× faster | 9.79× faster |
| **`llgo2` Tier 1 (default `import "C"`, Per-M TLS + `sysmon` Detach-M)** | **35.16 ms** | **1.76 ns/call** | **1.01×** | **1.02×** | **1.87× faster** | **9.66× faster** |
| **`llgo2 -lto` (C+Go Joint ThinLTO cross-language inline)** | **35.26 ms** | **1.76 ns/call** | **1.02×** | **1.02×** | **1.86× faster** | **9.63× faster** |
| `llgo-3254` (`import "C"`) | 35.82 ms | 1.79 ns/call | 1.03× | 1.00× | 1.84× faster | 9.48× faster |
| **`llgo2` Tier 0 (`//llgo:nonblocking`)** | 38.97 ms | 1.95 ns/call | 1.12× | 0.92× | 1.69× faster | 8.71× faster |
| `marmot` (`import "C"`) | 65.75 ms | 3.29 ns/call | 1.89× | 0.54× | 1.00× | 5.16× faster |
| `go 1.27.4` (`import "C"`) | 339.55 ms | 16.98 ns/call | 9.79× | 0.11× | 0.19× | 1.00× |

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

| Compiler | Median (ms) | vs `go 1.27.4` | vs `marmot` |
|---|---:|---:|---:|
| `llgo-3254` | **1208.8 ms** | **1.01× faster** | **2.62× faster** |
| **`llgo2 -O2`** | **1213.1 ms** | **1.01× faster** | **2.61× faster** |
| `go 1.27.4` | 1225.2 ms | 1.00× | 2.59× faster |
| `marmot` | 3167.3 ms | 0.39× | 1.00× |

---

## 12. Multi-GOROOT Compatibility & Upstream Plan 9 Sync

- **Zero-Patch Multi-GOROOT Compatibility (`TestM23MultiGOROOTCompatibility`)**: Compiling & running a full `net/http` + `encoding/json` + `crypto/sha256` + `reflect` + `maps` + `sort` + `sync` + `sync/atomic` + `time` + goroutines/channels program passes **6 / 6** across unmodified `go1.22`, `go1.23`, `go1.24`, `go1.25`, `go1.26`, and `go1.27` with zero source patches to `GOROOT`.
- **Plan 9 Assembly Independence**: Extracted into standalone pure-Go module [`github.com/cpunion/p9ir`](https://github.com/cpunion/p9ir) (`v0.1.1`, Go 1.20, zero CGo, zero LLVM C++), with all three performance optimizations also backported to `xgo-dev/plan9asm` PR #61 (`86a9bc8d3`).
