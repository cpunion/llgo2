# M22 Multi-Compiler Benchmark Report (`darwin/arm64`)

Tracking issue: https://github.com/cpunion/llgo2/issues/1

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5
```

## Compilers Compared

- **go**: `go version go1.27.4 darwin/arm64` (`go build -ldflags="-s -w"`)
- **llgo**: `llgo (devel) darwin/arm64`
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `go@1.25`, `-no-debug`)
- **clang**: `Homebrew clang 22.1.8` (`-O2`, pure C / NEON ceiling reference)
- **llgo2-O2 / llgo2-Oz**: `llgo2` (LLVM 22, M19–M22: DWARF EH, cross-pkg inlining, SIMD slice BCE, ADR-09 zero-overhead C/CGo, LPT P-core scheduling, scoped inline index, `exportcache` API key fix + async `PutAPI`, release `verifyModule` gating)

All configurations passed byte-for-byte stdout verification against `go` on every workload (zero `N/A`).

---

## 1. Stripped Binary Size (KB)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | 69.1 KB | **49.2 KB** | 49.3 KB |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 135.5 KB | **49.1 KB** | **49.1 KB** |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 168.0 KB | **50.3 KB** | 50.4 KB |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 167.9 KB | **50.2 KB** | 50.3 KB |
| `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | **67.1 KB** | 67.3 KB |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 184.2 KB | **76.6 KB** | 77.1 KB |
| `compute` | 1167.3 KB | 167.5 KB | 69.1 KB | **49.2 KB** | **49.2 KB** |
| `http-json` | 4383.5 KB | 6733.6 KB | **346.8 KB**\* | 1012.3 KB | 987.5 KB |

> \*`http-json`: TinyGo uses a trimmed `net/http` implementation; `llgo2` compiles unmodified GOROOT `net/http` + `encoding/json` at **22.5%** of `go`'s binary size (**4.4× smaller** than `go`, **6.8× smaller** than `llgo`).

---

## 2. Cold Build Time (ms, empty cache)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 905 ms | 2946 ms | **354 ms** | 951 ms | 370 ms |
| `fmt-literal` | 1345 ms | 9079 ms | 1680 ms | 531 ms | **432 ms** |
| `fmt-scalars` | 1356 ms | 9026 ms | 2086 ms | 527 ms | **432 ms** |
| `fmt-struct` | 1410 ms | 9053 ms | 1881 ms | 524 ms | **428 ms** |
| `json-struct` | 1613 ms | 10047 ms | 3125 ms | 552 ms | **463 ms** |
| `binary-fixed` | 1370 ms | 9248 ms | 2119 ms | 553 ms | **461 ms** |
| `compute` | 996 ms | 3141 ms | **363 ms** | 472 ms | 377 ms |
| `http-json` | 2864 ms | 20368 ms | 9888 ms | 1675 ms | **1438 ms** |

---

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | **llgo2-Oz** |
|---|---:|---:|---:|---:|---:|
| `println` | 72 ms | 823 ms | 180 ms | **45 ms** | 51 ms |
| `fmt-literal` | 95 ms | 2496 ms | 802 ms | **68 ms** | **68 ms** |
| `fmt-scalars` | 92 ms | 2465 ms | 962 ms | **84 ms** | 88 ms |
| `fmt-struct` | 95 ms | 2602 ms | 917 ms | 74 ms | **73 ms** |
| `json-struct` | **107 ms** | 2917 ms | 1441 ms | 151 ms | 147 ms |
| `binary-fixed` | **98 ms** | 2444 ms | 1081 ms | 105 ms | 101 ms |
| `compute` | 72 ms | 812 ms | 198 ms | 59 ms | **48 ms** |
| `http-json` | **189 ms** | 5114 ms | 5036 ms | 197 ms | 208 ms |

---

## 4. Runtime Performance (ms, median of 5 runs)

| Workload | go 1.27.4 | llgo | tinygo 0.39 | **llgo2-O2** | Speedup vs go | Speedup vs llgo |
|---|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 51.8 ms | 45.7 ms | 50.1 ms | **26.8 ms** | **1.93×** | **1.71×** |
| `sort-50k` | 5.9 ms | 8.0 ms | **4.9 ms** | 4.9–8.9 ms | ~1.0× | ~1.2× |
| `pingpong-50k` | 12.4 ms | 264.2 ms | 226.7 ms | **3.9–6.7 ms** | **1.9–3.2×** | **39–67×** |
| `json-5k` | 7.0 ms | 19.0 ms | 13.9 ms | **5.4–6.0 ms** | **1.17–1.30×** | **3.2–3.5×** |
| `binary-100k` | 17.6 ms | 35.3 ms | 46.8 ms | **4.1 ms** | **4.29×** | **8.61×** |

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

## 7. Open Performance Opportunities (Tracked in GitHub Performance Issue)

1. **Cold `println` build (`llgo2 -O2` 951 ms vs `tinygo` 354 ms)**: Single-TU `runtime/c/llgo2_rt.c` takes ~407 ms to compile with `clang -O2` on an empty cache. Separating pure helper prototypes in `rt_core.h` from definitions so runtime subsystems compile in parallel without duplicate symbols can cut cold `println` to ~250–300 ms.
2. **Binary `types2` export data (`http-json` warm `spec=68 ms`)**: `exportcache` currently stores body-stripped `.api.go` text stubs; replacing text stub re-parsing with compact binary `types2` export data (like `go` `.a` / `llgo` `frontcache`) can push `http-json` warm builds from ~197 ms to **< 120 ms** (faster than `go 1.27.4`).
3. **Incremental `reach.Analyze` (`http-json` warm `reach=25 ms`)**: Persisting per-package call-graph summaries so unchanged dependency packages skip HIR body walking during warm builds can recover another ~15–20 ms.
4. **Full-suite `backend/llvm` test time**: Already dropped **-20.5%** (`91.8 s → 73.0 s`) from this wave's build-pipeline optimizations.
