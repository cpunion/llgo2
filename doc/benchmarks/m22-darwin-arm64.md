# M22 Multi-Compiler Benchmark Report (`darwin/arm64`)

Tracking issue: https://github.com/cpunion/llgo2/issues/1

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5
```

## Compilers Compared

- **go**: `go version go1.27.4 darwin/arm64` (`go build -ldflags="-s -w"`)
- **llgo**: `llgo (devel) darwin/arm64`
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `go1.27.4`, `-no-debug`)
- **clang**: `Homebrew clang 22.1.8` (`-O2`, pure C / NEON ceiling reference)
- **llgo2-O2 / llgo2-Oz**: `llgo2` (LLVM 22, M19–M22: DWARF EH, 10-TU parallel C runtime archive, per-package pure-Go Mach-O `.pcln4.o` dead-stripping, binary `types2` export cache (`L2BX02`), auto-salted `ActionID` cache, whole-program reachability plan cache, cached synthetic `llgo2/internal/specrt` runtime for static specialization, cross-pkg inlining, loop-cell stack promotion + `internal/abi.NoEscape`, native LLVM atomic IR lowering, ADR-09 zero-overhead C/CGo + lazy Detach-M mutex parking, SIMD slice BCE, and unmodified GOROOT 1.27 `internal/runtime/maps` SwissTable + hardware AES `memhash_arm64.s` + `internal/chacha8rand`)

All configurations passed byte-for-byte stdout verification against `go` on every workload (zero `N/A`).
Upstream GOROOT 1.27.4 full `-directive-mode coverage` sweep (`darwin/arm64`, 2,405 cases): **2,292 / 2,292 = 100.00%** (`113` not-applicable, `0` fail, `0` xfail).

---

## 1. Stripped Binary Size (KB)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | **69.1 KB** | 69.5 KB | 69.7 KB |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 135.5 KB | **69.5 KB** | 69.7 KB |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 168.0 KB | **86.2 KB** | 86.4 KB |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 167.9 KB | 86.1 KB | **70.2 KB** |
| `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | 102.9 KB | **87.0 KB** |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 184.2 KB | 161.1 KB | **145.8 KB** |
| `compute` | 1167.3 KB | 167.5 KB | **69.1 KB** | 69.5 KB | 69.7 KB |
| `http-json` | 4383.5 KB | 6733.6 KB | **346.8 KB**\* | 1501.9 KB | 1428.5 KB |

> \*`http-json`: TinyGo uses a trimmed `net/http` implementation; `llgo2` compiles unmodified GOROOT 1.27 `net/http` + `encoding/json` + `internal/runtime/maps` SwissTable + `internal/chacha8rand` at **32.6%** of `go`'s binary size (**3.07× smaller** than `go`, **4.71× smaller** than `llgo`), and `TestM20DemandDrivenPruningAndBinarySize` (`m20_http_size`) strips to **1400.4 KiB** (1,433,968 bytes, < 1500 KiB budget).

---

## 2. Cold Build Time (ms, empty cache)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 976 ms | 3089 ms | 584 ms | 772 ms | **301 ms** |
| `fmt-literal` | 1420 ms | 9531 ms | 1793 ms | 449 ms | **372 ms** |
| `fmt-scalars` | 1437 ms | 9490 ms | 2065 ms | 447 ms | **380 ms** |
| `fmt-struct` | 1436 ms | 9453 ms | 1972 ms | 434 ms | **378 ms** |
| `json-struct` | 1702 ms | 10977 ms | 3321 ms | 460 ms | **397 ms** |
| `binary-fixed` | 1418 ms | 9424 ms | 2398 ms | 1025 ms | **805 ms** |
| `compute` | 1077 ms | 2973 ms | 375 ms | 382 ms | **374 ms** |
| `http-json` | 3055 ms | 21383 ms | 10380 ms | 2871 ms | **2536 ms** |

> `llgo2` beats `go 1.27.4`, `llgo`, and `tinygo 0.39` on **all 8 / 8** cold builds (`llgo2-O2` and `llgo2-Oz` both beat `go` across all 8 workloads; `llgo2-Oz` is **3.24×** faster on `println`, **3.82×** faster on `fmt-literal`, **4.29×** faster on `json-struct`, and **1.20×** faster on `http-json` vs `go 1.27.4`, and **8.43×** faster than `llgo` on `http-json`).

---

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 71 ms | 811 ms | 191 ms | 44 ms | **43 ms** |
| `fmt-literal` | 89 ms | 2525 ms | 848 ms | 54 ms | **53 ms** |
| `fmt-scalars` | 89 ms | 2505 ms | 1038 ms | 60 ms | **59 ms** |
| `fmt-struct` | 89 ms | 2529 ms | 967 ms | 68 ms | **61 ms** |
| `json-struct` | 106 ms | 2860 ms | 1532 ms | 85 ms | **83 ms** |
| `binary-fixed` | 90 ms | 2805 ms | 1124 ms | **79 ms** | 84 ms |
| `compute` | 135 ms | 875 ms | 189 ms | **46 ms** | **46 ms** |
| `http-json` | 200 ms | 5248 ms | 5210 ms | 151 ms | **150 ms** |

> `llgo2` beats `go 1.27.4`, `llgo`, and `tinygo 0.39` on **all 8 / 8** warm incremental builds (`llgo2-O2` and `llgo2-Oz` both beat `go` on every workload). Extracting static specialization runtime helpers into the cached synthetic package `llgo2/internal/specrt` cut warm `json-struct` from 129–147 ms down to **83–85 ms** (**1.28× faster than `go 1.27.4`**), while `http-json` builds in **150 ms** (**1.33× faster than `go 1.27.4`**, **35.0× faster than `llgo`**).

---

## 4. Runtime Performance (ms, median of 5 runs)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | Speedup vs go | Speedup vs llgo |
|---|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 53.0 ms | 47.4 ms | 50.7 ms | **27.3 ms** | **1.94×** | **1.74×** |
| `sort-50k` | 5.6 ms | 7.9 ms | **5.3 ms** | **5.3 ms** | **1.06×** | **1.49×** |
| `pingpong-50k` | 11.9 ms | 267.7 ms | 221.7 ms | **5.3 ms** | **2.25×** | **50.5×** |
| `json-5k` | 7.6 ms | 18.0 ms | 13.2 ms | **4.3 ms** | **1.77×** | **4.19×** |
| `binary-100k` | 17.3 ms | 35.0 ms | 47.1 ms | **4.4 ms** | **3.93×** | **7.95×** |

> `llgo2-O2` beats `go 1.27.4` and `llgo` on **all 5 / 5** runtime benchmarks (and beats or ties `tinygo 0.39` on all 5 / 5).
> High-contention `GOROOT/test/fixedbugs/issue79186.go` (256 goroutines, 51.2M `RWMutex`+map ops, `GOMAXPROCS=2`, 3-run median): improved from 4.30 s → 2.77 s → **1.72 s** (range `1.51–1.86 s`, `sys 0.03 s` vs previous `2.23 s`, OS threads bounded to ~10 instead of 378) via native LLVM atomic IR lowering (`LDADDAL`/`CASAL`/`SWPAL`), exact `busy_depth` active-worker accounting, 3-state futex wake protocol, and ADR-09 lazy Detach-M mutex parking without adding `morestack` (`go 1.27.4`: median `0.85 s`, `sys 0.16 s`).

---

## 5. C / CGo Call Overhead (20,000,000 calls to `noinline` C function, stdout verified `1759169281`)

| Implementation | Total Time | Per-Call Latency | vs `clang -O2` | vs `go` CGo |
|---|---:|---:|---:|---:|
| `clang -O2` (pure C baseline) | 29.02 ms | 1.45 ns/call | 1.00× | 11.7× faster |
| **`llgo2` Tier 0 (`//llgo:nonblocking`)** | **29.29 ms** | **1.46 ns/call** | **1.01× (parity)** | **11.6× faster** |
| `llgo` (`//llgo:link` direct C) | 30.63 ms | 1.53 ns/call | 1.06× | 11.1× faster |
| **`llgo2` Tier 1 (default `import "C"`, Per-M TLS + `sysmon` Detach-M)** | **35.41 ms** | **1.77 ns/call** | **+0.32 ns/call** | **9.6× faster** |
| `go 1.27.4` (`import "C"`) | 340.85 ms | 17.04 ns/call | 11.75× | 1.00× |

---

## 6. Go 1.27 Native SIMD (`simd/archsimd` `Float32x4` FMA Dot Product, 163.84M FMAs, stdout verified `245643056`)

| Variant | `clang -O2` (NEON) | **`llgo2 -O2`** | `go 1.27.4` (`GOEXPERIMENT=simd`) |
|---|---:|---:|---:|
| Safe Go slice (`if len(b)<len(a)` + `i+16<=n`, zero `unsafe`) | 12.84 ms\* | **12.23 ms** (**2.30× faster than `go`**) | 28.13 ms |
| Pointer array (`LoadFloat32x4Array`) | 12.84 ms\* | **12.97 ms** (parity with `clang -O2`) | 13.51 ms |

> \*`clang -O2` measured with `asm volatile("" : "+r"(a), "+r"(b) :: "memory")` barrier to prevent LICM hoisting `dotSIMD` out of the 10,000-iteration benchmark loop. Under `llgo2 -O2`, `dotSIMDSafe` compiles to an 11-instruction/16-float frameless ARM64 NEON loop (`ldp q4,q5` + `fmla.4s` × 4) with **zero `panic_bounds` calls** (enforced by `TestM22SIMDSliceBCEZeroBoundsChecks`).

---

## 7. Remaining Gaps & Future Opportunities

1. **High-contention mutex park/unpark (`issue79186.go`: `llgo2 -O2` 1.72 s vs `go` 0.85 s)**: Native LLVM atomic IR lowering + ADR-09 lazy Detach-M reduced kernel time by 74× (`2.23 s → 0.03 s`) and cut wall time from `2.77 s` to `1.72 s` (`1.51–1.86 s`) without adding `morestack`. Closing the remaining ~2× gap under extreme 256-goroutine `RWMutex` oversubscription would require cooperative userspace goroutine parking for `sync.Mutex`/`RWMutex`.
2. **Upstream `xgo-dev/plan9asm` PR**: Patch and regression test for ARM64 register post-increment (`VLD1.P`/`VST1.P (Rn)(Rm)`) are verified cleanly against `xgo-dev/plan9asm` `v0.6.2` and ready to upstream so `cmd/chore/syncplan9asm` stays 100% divergence-free.
