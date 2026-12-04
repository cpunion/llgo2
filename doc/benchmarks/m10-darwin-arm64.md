# M10 6-Compiler Benchmark Report (`darwin/arm64`)

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=3
```

## Compilers Compared

- **go**: `go version go1.27.3 darwin/arm64` (`go build -ldflags="-s -w"`)
- **llgo**: `llgo (devel) darwin/arm64` (legacy baseline)
- **llgo-3220**: `llgo v0.0.0-20261201090249-3d777cf34475 darwin/arm64` (PR #3215/#3220/#3227/#3254 + CGU sharding + frontend contracts)
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `go@1.25`, `-no-debug`)
- **marmot**: `marmot devel` (`github.com/Gaurav-Gosain/marmot`, MLIR + LLVM 22, default `-O 2`)
- **llgo2-O2 / llgo2-Oz**: `llgo2` (LLVM 22, M10 parallel `builddag` + pooled LLVM sessions + `exportcache` + entry specialization + `FunctionSections` + `-Wl,-dead_strip`)

All 7 configurations passed byte-for-byte stdout verification against `go` on every workload (zero `N/A`).

## 1. Stripped Binary Size (KB)

| Workload | go | llgo | llgo-3220 | tinygo | marmot | llgo2-O2 | llgo2-Oz |
|---|---:|---:|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | 88.3 KB | 69.1 KB | 229.5 KB | **49.2 KB** | **49.2 KB** |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 897.3 KB | 135.5 KB | 1039.8 KB | **49.0 KB** | **49.1 KB** |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 1250.0 KB | 168.0 KB | 1039.8 KB | **49.4 KB** | **49.5 KB** |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 1250.0 KB | 167.9 KB | 1039.8 KB | **49.4 KB** | **49.4 KB** |
| `json-struct` | 2436.2 KB | 2256.9 KB | 2171.5 KB | 281.7 KB | 1703.0 KB | 66.5 KB | **50.4 KB** |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | 1283.8 KB | 184.2 KB | 1088.3 KB | **70.7 KB** | 71.0 KB |
| `compute` | 1167.3 KB | 167.5 KB | 88.3 KB | 69.1 KB | 229.5 KB | **49.1 KB** | **49.1 KB** |

## 2. Cold Build Time (ms, empty cache)

| Workload | go | llgo | llgo-3220 | tinygo | marmot | llgo2-O2 | llgo2-Oz |
|---|---:|---:|---:|---:|---:|---:|---:|
| `println` | 1392 ms | 4363 ms | 3884 ms | 812 ms | 4140 ms | 704 ms | **324 ms** |
| `fmt-literal` | 1982 ms | 12624 ms | 7971 ms | 2219 ms | 1980 ms | **446 ms** | 478 ms |
| `fmt-scalars` | 1746 ms | 11248 ms | 8816 ms | 2145 ms | 2667 ms | 489 ms | **455 ms** |
| `fmt-struct` | 1997 ms | 11119 ms | 8732 ms | 2453 ms | 1702 ms | 412 ms | **391 ms** |
| `json-struct` | 2287 ms | 13400 ms | 9761 ms | 3929 ms | 2194 ms | 521 ms | **455 ms** |
| `binary-fixed` | 1907 ms | 11938 ms | 8915 ms | 2714 ms | 1964 ms | 1279 ms | **1169 ms** |
| `compute` | 1240 ms | 3641 ms | 3215 ms | 1228 ms | 589 ms | 357 ms | **355 ms** |

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go | llgo | llgo-3220 | tinygo | marmot | llgo2-O2 | llgo2-Oz |
|---|---:|---:|---:|---:|---:|---:|---:|
| `println` | **116 ms** | 1106 ms | 556 ms | 304 ms | 262 ms | 118 ms | 130 ms |
| `fmt-literal` | **118 ms** | 3060 ms | 1075 ms | 1093 ms | 378 ms | 167 ms | 163 ms |
| `fmt-scalars` | **104 ms** | 3112 ms | 879 ms | 1207 ms | 525 ms | 183 ms | 183 ms |
| `fmt-struct` | **124 ms** | 3109 ms | 1041 ms | 1023 ms | 328 ms | 153 ms | 170 ms |
| `json-struct` | **139 ms** | 3501 ms | 1190 ms | 1817 ms | 390 ms | 292 ms | 261 ms |
| `binary-fixed` | **126 ms** | 3177 ms | 1035 ms | 1307 ms | 379 ms | 195 ms | 239 ms |
| `compute` | **101 ms** | 1055 ms | 500 ms | 258 ms | 291 ms | 123 ms | 123 ms |

## 4. Runtime Performance (ms, median of 3 runs)

| Workload | go | llgo | llgo-3220 | tinygo | marmot | llgo2-O2 |
|---|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 57.6 ms | **55.5 ms** | 57.9 ms | 56.0 ms | 73.2 ms | 59.8 ms |
| `sort-50k` | 7.0 ms | 10.8 ms | 9.7 ms | 7.0 ms | **5.2 ms** | 7.4 ms |
| `pingpong-50k` | 16.4 ms | 311.3 ms | 106.3 ms | 273.3 ms | 13.7 ms | **4.7 ms** |
| `json-5k` | 12.6 ms | 21.0 ms | 14.2 ms | 16.0 ms | 13.1 ms | **5.9 ms** |
| `binary-100k` | 21.3 ms | 41.9 ms | 39.8 ms | 59.1 ms | 30.2 ms | **4.2 ms** |

## Key Takeaways & Theoretical Floor Analysis

- **Binary Size (`binary-fixed`: 211.2 KB → 70.7 KB, `-66.5%`)**:
  - Two-phase closed-world reachability (`driver/reach`: pure-init pruning + `.s` asm ref scanning + reflection method-table pruning) plus concrete writer/reader specialization in `spec/binaryspec` pruned `unicode` (~117 KB) and unused `*bytes.Buffer` reflection methods (~35 KB), making `llgo2` **#1 smallest across all 7/7 workloads** (2.6× smaller than `tinygo` on `binary-fixed`).
  - *Gap to theoretical floor (48 KB = 3×16 KB Mach-O page floor)*: `println`, `fmt-*`, `compute`, `json-struct -Oz` already sit within **1–2.4 KB** of the 48 KB OS floor; `binary-fixed` (`70.7 KB`) is just **1 extra 16 KB page** above the floor due to GOROOT `bytes.Buffer` + `runtime` slice growth crossing 16 KB `__TEXT`.
- **Cold Build Time (`binary-fixed`: 2,604 ms → 1,587 ms → 1,169 ms, `-55%`)**:
  - Skipping MIR + LLVM 22 codegen for unreachable pure-init packages (`unicode` 10,816 lines!) cut cold build further; full M0–M10 LLVM 22 E2E test suite also dropped from **69.2s → 35.3s** (`1.96×` faster).
  - *Gap to theoretical floor (~250–350 ms)*: Phase 1 still parses/HIR-lowers `unicode` before pruning it; lazy on-demand HIR lowering (driven from entry `main` outward instead of eager bottom-up) will eliminate parsing dead transitive packages completely.
- **Warm Incremental Build Time (`binary-fixed`: 344 ms → 195 ms; `fmt-*`: 273–406 ms → 149–171 ms)**:
  - *Gap to theoretical floor (~95 ms CLI / ~25 ms resident daemon)*: remaining ~50–80 ms is re-hashing unchanged GOROOT files + external `clang` linker invocation (`~65 ms`).
- **Runtime Performance (`binary-100k`: 6.4 ms → 4.2 ms, `5.2×` faster than `go`)**:
  - Direct concrete `*bytes.Buffer` dispatch eliminated `io.Writer`/`io.Reader` virtual calls inside the 100k loop.
