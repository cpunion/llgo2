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
- **llgo2-O2 / llgo2-Oz**: `llgo2` (LLVM 22, M19–M22: DWARF EH, 10-TU parallel C runtime archive, per-package pure-Go Mach-O `.pcln4.o` dead-stripping, binary `types2` export cache (`L2BX02`), whole-program reachability plan cache, cross-pkg inlining, loop-cell stack promotion + `internal/abi.NoEscape`, SIMD slice BCE, ADR-09 zero-overhead C/CGo, and unmodified GOROOT 1.27 `internal/runtime/maps` SwissTable + hardware AES `memhash_arm64.s` + `internal/chacha8rand`)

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
| `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | 102.8 KB | **87.0 KB** |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 184.2 KB | 161.1 KB | **145.9 KB** |
| `compute` | 1167.3 KB | 167.5 KB | **69.1 KB** | 69.5 KB | 69.7 KB |
| `http-json` | 4383.5 KB | 6733.6 KB | **346.8 KB**\* | 1502.5 KB | 1429.0 KB |

> \*`http-json`: TinyGo uses a trimmed `net/http` implementation; `llgo2` compiles unmodified GOROOT 1.27 `net/http` + `encoding/json` + `internal/runtime/maps` SwissTable + `internal/chacha8rand` at **32.6%** of `go`'s binary size (**3.07× smaller** than `go`, **4.71× smaller** than `llgo`), and `TestM20DemandDrivenPruningAndBinarySize` (`m20_http_size`) strips to **1401.0 KiB** (< 1500 KiB budget).

---

## 2. Cold Build Time (ms, empty cache)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 975 ms | 3089 ms | 565 ms | 746 ms | **299 ms** |
| `fmt-literal` | 1427 ms | 9364 ms | 1789 ms | 422 ms | **365 ms** |
| `fmt-scalars` | 1414 ms | 9291 ms | 2035 ms | 428 ms | **358 ms** |
| `fmt-struct` | 1414 ms | 9226 ms | 1947 ms | 434 ms | **376 ms** |
| `json-struct` | 1665 ms | 10362 ms | 3179 ms | 470 ms | **398 ms** |
| `binary-fixed` | 1423 ms | 9322 ms | 2182 ms | 826 ms | **754 ms** |
| `compute` | 951 ms | 2817 ms | 393 ms | 362 ms | **299 ms** |
| `http-json` | 2949 ms | 20568 ms | 10060 ms | 2908 ms | **2621 ms** |

> `llgo2` beats `go 1.27.4`, `llgo`, and `tinygo 0.39` on **all 8 / 8** cold builds (`llgo2-O2` and `llgo2-Oz` both beat `go` across all 8 workloads; `llgo2-Oz` is **3.26×** faster on `println`, **3.91×** faster on `fmt-literal`, **4.18×** faster on `json-struct`, and **1.13×** faster on `http-json` vs `go 1.27.4`, and **7.85×** faster than `llgo` on `http-json`).

---

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 69 ms | 810 ms | 191 ms | 43 ms | **42 ms** |
| `fmt-literal` | 90 ms | 2512 ms | 824 ms | 54 ms | **52 ms** |
| `fmt-scalars` | 98 ms | 2492 ms | 989 ms | **73 ms** | **73 ms** |
| `fmt-struct` | 87 ms | 2484 ms | 938 ms | **65 ms** | **65 ms** |
| `json-struct` | **107 ms** | 2820 ms | 1501 ms | 147 ms | 129 ms |
| `binary-fixed` | **89 ms** | 2541 ms | 1076 ms | 90 ms | 90 ms |
| `compute` | 70 ms | 807 ms | 196 ms | **44 ms** | 49 ms |
| `http-json` | 185 ms | 5215 ms | 4995 ms | 162 ms | **161 ms** |

> With binary `types2` export cache (`L2BX02`), per-package cached Mach-O `.pcln4.o`, and whole-program reachability plan caching, `http-json` warm incremental builds dropped from 337 ms to **161 ms** (**1.15× faster than `go 1.27.4`**, **32.4× faster than `llgo`**).

---

## 4. Runtime Performance (ms, median of 5 runs)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | Speedup vs go | Speedup vs llgo |
|---|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 52.0 ms | 47.9 ms | 50.1 ms | **26.7 ms** | **1.95×** | **1.79×** |
| `sort-50k` | 5.6 ms | 7.6 ms | **4.8 ms** | 5.5 ms | **1.02×** | **1.38×** |
| `pingpong-50k` | 11.7 ms | 255.5 ms | 229.5 ms | **4.9 ms** | **2.39×** | **52.1×** |
| `json-5k` | 7.4 ms | 18.7 ms | 12.9 ms | **4.1 ms** | **1.80×** | **4.56×** |
| `binary-100k` | 16.9 ms | 36.1 ms | 47.3 ms | **3.8 ms** | **4.45×** | **9.50×** |

> `llgo2-O2` beats `go 1.27.4` and `llgo` on **all 5 / 5** runtime benchmarks. Migrating maps to unmodified GOROOT 1.27 `internal/runtime/maps` SwissTable + hardware AES `memhash_arm64.s` + loop-cell stack promotion pushed `json-5k` from 5.4–6.0 ms down to **4.1 ms** (**1.80× faster than `go`**).
> High-contention `GOROOT/test/fixedbugs/issue79186.go` (256 goroutines, 51.2M `RWMutex`+map ops, `GOMAXPROCS=2`): improved from 4.30 s down to **2.77 s** (`go 1.27.4`: 0.82 s; remaining gap is OS-thread mutex wakeup vs Go's userspace M:N goroutine park/handoff).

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

1. **Warm `json-struct` build (`llgo2-Oz` 129 ms / `-O2` 147 ms vs `go` 107 ms)**: Static `encoding/json` specialization re-lowers specialized marshal/unmarshal functions into the entry package on edits; caching specialized IR sub-units can push warm `json-struct` below `go`.
2. **High-contention mutex park/unpark (`issue79186.go`: `llgo2 -O2` 2.77 s vs `go` 0.82 s)**: Under 256-goroutine `RWMutex` contention on `GOMAXPROCS=2`, Go's M:N scheduler performs userspace goroutine handoff whereas `llgo2`'s `sync.Mutex` / `RWMutex` falls back to OS futex sleep/wake on pthread workers. Cooperative coroutine-aware semaphore parking for non-blocking lock waits can close the remaining gap without adding `morestack`.
