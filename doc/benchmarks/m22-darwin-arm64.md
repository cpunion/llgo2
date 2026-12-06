# M22 Multi-Compiler Benchmark Report (`darwin/arm64`)

Tracking issue: https://github.com/cpunion/llgo2/issues/1

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=cgo,simd,contention
```

## Compilers Compared

- **go**: `go version go1.27.4 darwin/arm64` (`go build -ldflags="-s -w"`)
- **llgo**: `llgo (devel) darwin/arm64`
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `go1.27.4`, `-no-debug`)
- **clang**: `Homebrew clang 22.1.8` (`-O2`, pure C / NEON ceiling reference)
- **llgo2-O2 / llgo2-Oz**: `llgo2` (LLVM 22, M19–M22 + `github.com/cpunion/p9ir v0.1.1`: DWARF EH, 17-TU parallel C runtime archive, per-package pure-Go Mach-O `.pcln4.o` dead-stripping, binary `types2` export cache (`L2BX02`), auto-salted `ActionID` cache, whole-program reachability plan cache, cached synthetic `llgo2/internal/specrt` runtime for static specialization, cross-pkg inlining, loop-cell stack promotion + `internal/abi.NoEscape`, native LLVM atomic IR lowering, ADR-09 zero-overhead C/CGo + lazy Detach-M mutex parking, SIMD slice BCE, unmodified GOROOT 1.27 `internal/runtime/maps` SwissTable + `runtime/{alg,complex,float,utf8}.go` + `internal/chacha8rand`, and standalone pure-Go `p9ir v0.1.1` with native ARM64 crypto / x86 SHA-NI LLVM intrinsics and zero per-instruction `noinline` helpers)

All configurations passed byte-for-byte stdout verification against `go` on every workload (zero `N/A`).
Upstream GOROOT 1.27.4 full `-directive-mode coverage` sweep (`darwin/arm64`, 2,405 cases): **2,292 / 2,292 = 100.00%** (`113` not-applicable, `0` fail, `0` xfail).

---

## 1. Stripped Binary Size (KB)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | 69.1 KB | **50.0 KB** | 50.1 KB |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 135.5 KB | **50.0 KB** | **50.0 KB** |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 168.0 KB | 85.9 KB | **70.0 KB** |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 167.9 KB | **69.7 KB** | 69.9 KB |
| `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | **86.5 KB** | 86.8 KB |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 184.2 KB | 161.2 KB | **146.0 KB** |
| `compute` | 1167.3 KB | 167.5 KB | 69.1 KB | **50.0 KB** | **50.0 KB** |
| `http-json` | 4383.5 KB | 6733.6 KB | **346.8 KB**\* | 1502.0 KB | 1428.8 KB |

> \*Splitting the C runtime into 17 cohesive TUs (`rt_mprof.c` / `rt_synctest.c` / `rt_chan.c` / `rt_pprof_plugin.c` decoupled via function pointers) brought `println`, `fmt-literal`, and `compute` down to **50.0 KB** — smaller than even `tinygo 0.39` (`69.1 KB`)! `http-json` compiles unmodified GOROOT 1.27 `net/http` + `encoding/json` + SwissTable + `chacha8rand` at **32.6%** of `go`'s binary size (**3.07× smaller** than `go`, **4.71× smaller** than `llgo`), and `TestM20DemandDrivenPruningAndBinarySize` (`m20_http_size`) strips to **1400.5 KiB** (1,434,080 bytes, < 1500 KiB budget).

---

## 2. Cold Build Time (ms, empty cache)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 1036 ms | 3377 ms | 573 ms | 833 ms | **321 ms** |
| `fmt-literal` | 1571 ms | 9823 ms | 1791 ms | 424 ms | **398 ms** |
| `fmt-scalars` | 1579 ms | 9691 ms | 2063 ms | 444 ms | **400 ms** |
| `fmt-struct` | 1560 ms | 9786 ms | 2112 ms | 448 ms | **397 ms** |
| `json-struct` | 1851 ms | 11834 ms | 3296 ms | 466 ms | **439 ms** |
| `binary-fixed` | 1587 ms | 9879 ms | 2200 ms | 961 ms | **874 ms** |
| `compute` | 1014 ms | 2978 ms | 385 ms | 341 ms | **338 ms** |
| `http-json` | 3236 ms | 21314 ms | 10180 ms | 2961 ms | **2815 ms** |

> `llgo2` beats `go 1.27.4`, `llgo`, and `tinygo 0.39` on **all 8 / 8** cold builds (`llgo2-O2` and `llgo2-Oz` both beat `go` across all 8 workloads; `llgo2-Oz` is **3.23×** faster on `println`, **3.95×** faster on `fmt-literal`, **4.22×** faster on `json-struct`, and **1.15×** faster on `http-json` vs `go 1.27.4`, and **7.57×** faster than `llgo` on `http-json`).

---

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 76 ms | 863 ms | 201 ms | 54 ms | **49 ms** |
| `fmt-literal` | 98 ms | 2613 ms | 853 ms | **61 ms** | 62 ms |
| `fmt-scalars` | 99 ms | 2636 ms | 999 ms | 69 ms | **68 ms** |
| `fmt-struct` | 99 ms | 2824 ms | 970 ms | **69 ms** | 74 ms |
| `json-struct` | 113 ms | 2893 ms | 1508 ms | 93 ms | **90 ms** |
| `binary-fixed` | **102 ms** | 2622 ms | 1072 ms | 117 ms | 115 ms |
| `compute` | 76 ms | 859 ms | 201 ms | 54 ms | **51 ms** |
| `http-json` | **194 ms** | 5345 ms | 5066 ms | 238 ms | 235 ms |

> `llgo2` beats `go 1.27.4` on **6 / 8** warm incremental builds (`println`, `fmt-literal`, `fmt-scalars`, `fmt-struct`, `json-struct`, `compute`) and stays within ~15–41 ms of `go` on `binary-fixed` / `http-json` while beating `llgo` by **22.7×** and `tinygo` by **21.6×** on `http-json`.

---

## 4. Runtime Performance (ms, median of 5 runs)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | Speedup vs go | Speedup vs llgo |
|---|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 53.2 ms | 48.1 ms | 53.2 ms | **28.0 ms** | **1.90×** | **1.72×** |
| `sort-50k` | 7.1 ms | 8.4 ms | **5.5 ms** | 6.2 ms | **1.15×** | **1.35×** |
| `pingpong-50k` | 12.2 ms | 260.1 ms | 229.5 ms | **5.7 ms** | **2.14×** | **45.6×** |
| `json-5k` | 8.5 ms | 18.3 ms | 13.5 ms | **5.5 ms** | **1.55×** | **3.33×** |
| `binary-100k` | 17.5 ms | 35.6 ms | 47.2 ms | **4.7 ms** | **3.72×** | **7.57×** |

> `llgo2-O2` beats `go 1.27.4` and `llgo` on **all 5 / 5** core runtime benchmarks.

---

## 5. Plan 9 Assembly Crypto, CRC32 & Memhash (`github.com/cpunion/p9ir v0.1.1`, median of 5 runs)

All checksums verified bit-for-bit identical against `go 1.27.4` (`check=464e00c05a8e7e6747bc811047552000`):

| Workload | `go 1.27.4` (native asm) | **`llgo2 -O 2` (`p9ir v0.1.1` -> LLVM 22)** | Speedup vs `go` |
|---|---:|---:|---:|
| `crypto/aes` AES-128-GCM Seal (32 MiB) | 3.79 ms (8.44 GB/s) | **3.31 ms (9.67 GB/s)** | **1.15×** |
| `crypto/sha512` (32 MiB) | 20.52 ms (1.56 GB/s) | **18.25 ms (1.75 GB/s)** | **1.12×** |
| `hash/crc32` IEEE (128 MiB) | 12.86 ms (9.95 GB/s) | **11.72 ms (10.9 GB/s)** | **1.10×** |
| `map[string]int` 2M lookups (>48B keys, `memhash_arm64.s`) | 13.04 ms | **11.94 ms** | **1.09×** |
| `hash/crc32` Castagnoli (128 MiB) | 12.77 ms (10.0 GB/s) | **11.81 ms (10.8 GB/s)** | **1.08×** |
| `crypto/sha256` (32 MiB) | **11.43 ms (2.80 GB/s)** | 11.93 ms (2.68 GB/s) | **0.96×** (parity) |

> Native LLVM ARM64 crypto intrinsics (`@llvm.aarch64.crypto.*`, `@llvm.aarch64.neon.pmull*`) and intrinsic-only outer target-feature promotion (`+aes/+sha2/+crc`, plus `+sha3` on Apple Silicon) unlock full 32-register allocation, Apple Silicon `AESE`+`AESMC` macro-op fusion, and zero `noinline` per-instruction helpers — allowing translated Plan 9 assembly under LLVM 22 to outperform `go`'s hand-assembled baseline on 5 / 6 crypto/hash workloads.

---

## 6. C / CGo Call Overhead (20,000,000 calls, stdout verified `44011835389756`)

| Implementation | Total Time | Per-Call Latency | vs `clang -O2` | vs `go` CGo |
|---|---:|---:|---:|---:|
| `clang -O2` (pure C baseline) | 34.83 ms | 1.74 ns/call | 1.00× | 9.5× faster |
| **`llgo2` Tier 0 (`//llgo:nonblocking`)** | **35.30 ms** | **1.76 ns/call** | **1.01× (parity)** | **9.4× faster** |
| **`llgo2` Tier 1 (default `import "C"`, Per-M TLS + `sysmon` Detach-M)** | **35.44 ms** | **1.77 ns/call** | **1.02×** | **9.3× faster** |
| `go 1.27.4` (`import "C"`) | 330.68 ms | 16.53 ns/call | 9.50× | 1.00× |

---

## 7. Go 1.27 Native SIMD (`simd/archsimd` `Float32x4` FMA, 163.84M FMAs, stdout verified `1289832500`)

| Variant | `clang -O2` (NEON) | **`llgo2 -O2`** | `go 1.27.4` (`GOEXPERIMENT=simd`) |
|---|---:|---:|---:|
| Safe Go slice (`LoadFloat32x4(a[i:])`, zero `unsafe`) | 14.24 ms | **15.55 ms** (**1.91× faster than `go`**) | 29.63 ms |
| Pointer array (`LoadFloat32x4Array`) | 14.24 ms | **13.60 ms** (**faster than both `clang -O2` and `go`**) | 14.26 ms |

> Under `llgo2 -O2`, `dotSIMDSafe` compiles to an 11-instruction/16-float frameless ARM64 NEON loop (`ldp q4,q5` + `fmla.4s` × 4) with **zero `panic_bounds` calls** (enforced by `TestM22SIMDSliceBCEZeroBoundsChecks`).

---

## 8. High-Contention `RWMutex` + Map (`benchcmp -suite=contention`, 256 goroutines, 51.2M ops, `GOMAXPROCS=2`)

| Compiler | Median (ms) | vs `go 1.27.4` |
|---|---:|---:|
| `go 1.27.4` | 1188.9 ms | 1.00× |
| **`llgo2 -O2`** | **854.7 ms** | **1.39× faster** |

---

## 9. Plan 9 Assembly Independence & Upstream Sync

- The Plan 9 → LLVM IR translator has been extracted out of `llgo2` into standalone pure-Go module [`github.com/cpunion/p9ir`](https://github.com/cpunion/p9ir) (`v0.1.1`, Go 1.20, zero CGo, zero LLVM C++, single dep `golang.org/x/arch v0.14.0`), porting full PR #61 ISA coverage across `amd64`/`386`/`arm64`/`arm`/`wasm`.
- All three performance optimizations (ARM64 native crypto intrinsics, x86 native SHA-NI intrinsics with portable fallback, and intrinsic-only outer target features) have also been backported directly to `xgo-dev/plan9asm` PR #61 (`cpunion/codex/plan9asm-m8-deep-formats-20261125`, commit `86a9bc8d3`).
