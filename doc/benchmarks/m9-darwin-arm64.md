# M9 Multi-Compiler Benchmark Report (`darwin/arm64`)

Reproduce anytime via:

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=3
```

## Environment & Compilers

- Platform: `darwin/arm64` (Apple Silicon)
- **go**: `go version go1.27.3 darwin/arm64` (`go build -ldflags="-s -w"`)
- **llgo**: `llgo (devel) darwin/arm64` (`llgo build`, with `lld@22`)
- **tinygo**: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2, `go@1.25`, `tinygo build -no-debug`)
- **llgo2-O2 / llgo2-Oz**: `llgo2` (LLVM 22, `-O 2` / `-O z`, entry specialization + `-Wl,-dead_strip`)
- **marmot**: not installed on host (`benchcmp` auto-detects `marmot` in `PATH` when available)

All binaries produced byte-for-byte identical stdout verified against `go`.

## 1. Stripped Binary Size (KB)

| Workload | go | llgo | tinygo | llgo2-O2 | llgo2-Oz | vs go | vs llgo | vs tinygo |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `println` | 1167.3 KB | 167.5 KB | 69.1 KB | **49.2 KB** | **49.2 KB** | 23.7× smaller | 3.4× smaller | 1.4× smaller |
| `fmt-literal` | 1550.5 KB | 1025.8 KB | 135.5 KB | **49.0 KB** | **49.1 KB** | 31.6× smaller | 20.9× smaller | 2.8× smaller |
| `fmt-scalars` | 1550.5 KB | 1323.2 KB | 168.0 KB | **49.4 KB** | **49.5 KB** | 31.4× smaller | 26.8× smaller | 3.4× smaller |
| `fmt-struct` | 1550.6 KB | 1323.2 KB | 167.9 KB | **49.4 KB** | **49.4 KB** | 31.4× smaller | 26.8× smaller | 3.4× smaller |
| `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | 66.5 KB | **50.4 KB** | 48.3× smaller | 44.8× smaller | 5.6× smaller |
| `binary-fixed` | 1617.9 KB | 1372.9 KB | **184.2 KB** | 211.2 KB | 211.5 KB | 7.7× smaller | 6.5× smaller | 1.15× |
| `compute` | 1167.3 KB | 167.5 KB | 69.1 KB | **49.1 KB** | **49.1 KB** | 23.8× smaller | 3.4× smaller | 1.4× smaller |

*(Note: 48 KB = 3×16 KB pages is the minimum arm64 Mach-O alignment floor on macOS.)*

## 2. Cold Build Time (ms, empty cache)

| Workload | go | llgo | tinygo | llgo2-O2 | llgo2-Oz |
|---|---:|---:|---:|---:|---:|
| `println` | 1265 ms | 4331 ms | 670 ms | 799 ms | **328 ms** |
| `fmt-literal` | 2106 ms | 12769 ms | 2966 ms | 1504 ms | **471 ms** |
| `fmt-scalars` | 1945 ms | 12034 ms | 2545 ms | 563 ms | **523 ms** |
| `fmt-struct` | 1824 ms | 12742 ms | 2652 ms | **559 ms** | 919 ms |
| `json-struct` | 3048 ms | 13883 ms | 4024 ms | 612 ms | **599 ms** |
| `binary-fixed` | **2072 ms** | 13194 ms | 2661 ms | 2604 ms | 2345 ms |
| `compute` | 1353 ms | 3877 ms | 542 ms | 380 ms | **364 ms** |

## 3. Warm Incremental Build Time (ms, single-file edit)

| Workload | go | llgo | tinygo | llgo2-O2 | llgo2-Oz |
|---|---:|---:|---:|---:|---:|
| `println` | **91 ms** | 1018 ms | 239 ms | 114 ms | 116 ms |
| `fmt-literal` | **124 ms** | 2937 ms | 1394 ms | 273 ms | 264 ms |
| `fmt-scalars` | **113 ms** | 2903 ms | 1149 ms | 294 ms | 282 ms |
| `fmt-struct` | **125 ms** | 3480 ms | 1219 ms | 406 ms | 424 ms |
| `json-struct` | **140 ms** | 3905 ms | 1731 ms | 393 ms | 360 ms |
| `binary-fixed` | **116 ms** | 2900 ms | 1444 ms | 344 ms | 353 ms |
| `compute` | **92 ms** | 1043 ms | 229 ms | 115 ms | 219 ms |

## 4. Runtime Performance (ms, median of 3 runs)

| Workload | go | llgo | tinygo | llgo2-O2 | vs go | vs llgo | vs tinygo |
|---|---:|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 89.6 ms | 55.5 ms | 56.9 ms | **54.9 ms** | 1.63× faster | 1.01× | 1.04× |
| `sort-50k` | 6.5 ms | 9.2 ms | **5.8 ms** | **5.8 ms** | 1.12× faster | 1.59× faster | 1.00× |
| `pingpong-50k` | 12.7 ms | 311.3 ms | 295.3 ms | **5.2 ms** | 2.44× faster | 59.9× faster | 56.8× faster |
| `json-5k` | 9.9 ms | 19.8 ms | 16.2 ms | **6.5 ms** | 1.52× faster | 3.05× faster | 2.49× faster |
| `binary-100k` | 21.9 ms | 44.6 ms | 56.6 ms | **5.0 ms** | 4.38× faster | 8.92× faster | 11.3× faster |
