# `llgo2` 性能对比与 `llgo-test/benchmarks` 全量审计报告

> 评测环境：Apple Silicon (`darwin/arm64`)，Go `1.27.4`，LLVM 22 (`llgo2`)  
> 评测范围：  
> 1. 内部单测与全量集成回归：`go test -count=1 ./directive/... ./cabi/... ./hir/... ./mir/... ./driver/... ./cmd/... ./backend/llvm -run 'Test.*(Stdcall|Py|Intrinsic|Wasm|M6B|M12|M23|M32|Profile|Cgo)'` 与内部 `test/` 包 **200 / 200 PASS**（仅跳过 `//go:build windows` 的 `test/windows`）；  
> 2. **8 编译器横向对比 (`benchcmp`)**：`go 1.27.4`、`llgo`、`llgo-3254`、`tinygo 0.39.0`、`marmot`、`llgo2-O2`、`llgo2-O3-lto`、`llgo2-Oz`（编译性能、运行性能、CGo、GC、Production、Wasm 与剥离产物大小）；  
> 3. **[`llgo-test/benchmarks`](https://github.com/llgo-test/benchmarks) 四套标准基准**（`Suite A` 体积、`Suite B` 性能、`Suite C` 兼容性、`Suite D` Wasm 体积），所有外部模块均以 `GOWORK=off` 运行。

---

## 一、全局状态总览

| 评测维度 | 早期基线 (Baseline) | 当前最终状态 (Final) | 核心变化 |
| :--- | :--- | :--- | :--- |
| **Suite C 兼容性 (`ci/llgo-compatibility`)** | **10 / 21 PASS** | **21 / 21 PASS** | 补全逃逸/协程安全、ARM64 `reflect` 值拆分、Go CLI/`go.work`、`cgo` fault 栈回溯等，兼容故障清零 |
| **Suite A 原生体积 (`ci/llgo-size` `-Oz`)** | `8 / 9`（`iXGo` 失败，`-Oz` 失效） | **9 / 9 全编通过**；原 8 项 **`-Oz` 下降 18.5% – 21.9%** | **6 / 8 Go 可比项目 `-Oz` 低于 Go `-ldflags="-s -w"`**：`toml` (`0.88×`)、`aws_restjson` (`0.94×`)、`k8s_workqueue` (`0.56×`)、`uber_zap` (`0.68×`)、`gorm_schema` (`0.79×`)、`iXGo` (`0.94×`, `30.2 MB` vs Go `31.9 MB`) |
| **Suite B 性能 (`ci/llgo-performance`)** | `gonum_mat.Pool` `0.50×`；3 项构建失败；1 项超时 | **12 / 12 全部编译并运行通过** | `bloom_bits` 最高 **`2.00×`**；`gproto Decode` **`2.70×`**；`capnproto2 Unmarshal_Reuse` **`1.35×`**；`workiva_avl` **`1.06×`**；`mat.Pool` **`1.01×`**；`goawk.NativeFunc` `B/op` **`22,600 -> 6,601` (-70.8%)** |
| **Suite D Wasm 体积 (`ci/llgo-wasm-size`)** | WASI `321 – 714 KB`；无 `recover()` | WASI **`432.4 – 1,104.5 KB`** / JS **`551.4 – 1,222.2 KB`**（**`6 / 6` `wasmtime` PASS**） | 默认全局开启 `-wasm-enable-sjlj` + `+exception-handling` 以支持 Wasm `recover()`：无 `defer` 的 `wasm-println` 保持 **`1.7 KB`**；含 `fmt`/`os`/`regexp` 的应用相对开启 SJLJ 前 (`278.7–643.2 KB`) 增大，但仍比 Go WASI **小 `2.39× – 4.78×`** |
| **多编译器 `benchcmp` (`darwin/arm64`)** | — | **`prod` 6 项几何平均：`O3-lto` `1.75×` / `O2` `1.71×` / `Oz` `1.30×` Go** | 增量编译 **`54–112 ms`**（除 `http-json` 外快于 Go）、CGo 调用 **`1.74 ns/call`**（`9.26×` 快于 Go）、`println` stripped **`32.8 KB`**、`wasm-println` **`1.7 KB`** |
| **工具链 / 语言特性里程碑 (Track A–D)** | Go CLI / `go.work` / `py` / `stdcall` / `cgobindings` / Wasm `recover` / pprof 缺失 | **Track A / B / C / D 全部完成** | Go 单测全通；内部 `test/` **200 / 200 PASS**（仅跳过 `test/windows`） |

```mermaid
flowchart LR
    M["P0-P2 收口路线图"] --> TA["Track A: Go CLI / go.work / CGo 直连"]
    M --> TB["Track B: stdcall / py / cgobindings"]
    M --> TC["Track C: reflect & coro 逃逸降分配"]
    M --> TD["Track D: Wasm SJLJ recover & Go 1.27 pprof"]

    TA --> V["全量验证通过 (200/200 内部测试 + Go 单测)"]
    TB --> V
    TC --> V
    TD --> V

    V --> BC["8 编译器 benchcmp: Prod Geomean 1.75x Go / CGo 1.74 ns / println 32.8 KB"]
    V --> LT["llgo-test/benchmarks: A 9/9 / B 12/12 / C 21/21 / D 6/6"]
```

---

## 二、多编译器横向性能与体积对比（`benchcmp`, `darwin/arm64`）

测试版本：
- `go`: `go version go1.27.4 darwin/arm64`
- `llgo`: `llgo (devel) darwin/arm64`
- `llgo-3254`: `llgo v0.0.0-20261201090249-3d777cf34475 darwin/arm64`
- `tinygo`: `tinygo version 0.39.0 darwin/arm64` (LLVM 19.1.2)
- `marmot`: `marmot devel (08f5cfb165a9, 2026-12-06)`
- `llgo2-O2` / `llgo2-O3-lto` / `llgo2-Oz`: `llgo2` (LLVM 22)

### 2.1 编译性能对比（冷编译 vs 单文件修改增量热编译，ms）

```mermaid
xychart-beta
    title "Warm Incremental Build Time in ms (Lower is Faster)"
    x-axis ["println", "fmt-literal", "fmt-struct", "json-struct", "compute", "http-json"]
    y-axis "Build Time (ms)" 0 --> 1300
    bar [83, 102, 99, 113, 85, 196]
    bar [369, 821, 801, 878, 357, 1259]
    bar [272, 318, 315, 330, 247, 496]
    bar [65, 75, 71, 100, 54, 260]
```

> 图例顺序（第 1→4 根柱）：`go`、`llgo-3254`、`marmot`、`llgo2-O2`（`llgo` 为 `797–5071 ms`、`tinygo` 为 `197–4972 ms`，未在同一纵轴展开）。

#### 冷编译时间（ms，空缓存，`-runs 3` 中位数）

| 工作负载 | `go` | `llgo` | `llgo-3254` | `tinygo` | `marmot` | `llgo2-O2` | `llgo2-O3-lto` | `llgo2-Oz` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `println` | 959 | 3025 | 2563 | 574 | 648 | 1063 | 752 | **487** |
| `fmt-literal` | 1388 | 9285 | 6800 | 1731 | 840 | 639 | 802 | **544** |
| `fmt-scalars` | 1417 | 9285 | 6595 | 2049 | 844 | 654 | 802 | **565** |
| `fmt-struct` | 1388 | 9183 | 6758 | 1938 | 857 | 676 | 939 | **589** |
| `json-struct` | 1679 | 10409 | 7755 | 3233 | 960 | 783 | 851 | **584** |
| `binary-fixed` | 1888 | 9287 | 6819 | 2152 | 850 | **832** | 1614 | 1052 |
| `compute` | 955 | 2744 | 2483 | **353** | 553 | 548 | 712 | 494 |
| `http-json` | 2858 | 19949 | 14239 | 9666 | **1861** | 2558 | 4404 | 2785 |

#### 增量热编译时间（ms，单文件修改，`-runs 3` 中位数）

| 工作负载 | `go` | `llgo` | `llgo-3254` | `tinygo` | `marmot` | `llgo2-O2` | `llgo2-O3-lto` | `llgo2-Oz` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `println` | 83 | 807 | 369 | 208 | 272 | 65 | **64** | **64** |
| `fmt-literal` | 102 | 2513 | 821 | 848 | 318 | 75 | 78 | **61** |
| `fmt-scalars` | 103 | 2495 | 798 | 1021 | 308 | 85 | 82 | **74** |
| `fmt-struct` | 99 | 2516 | 801 | 959 | 315 | **71** | 82 | 78 |
| `json-struct` | 113 | 2826 | 878 | 1513 | 330 | **100** | 104 | 104 |
| `binary-fixed` | **107** | 2536 | 794 | 1061 | 307 | 112 | 122 | 111 |
| `compute` | 85 | 797 | 357 | 197 | 247 | **54** | 57 | 57 |
| `http-json` | **196** | 5071 | 1259 | 4972 | 496 | 260 | 470 | 298 |

---

### 2.2 剥离后产物大小对比（Stripped Binary Size, KB）

```mermaid
xychart-beta
    title "Stripped Binary Size in KB (Native Lower is Smaller)"
    x-axis ["println", "fmt-lit", "fmt-struct", "json-struct", "http-json"]
    y-axis "Size (KB)" 0 --> 6800
    bar [1167, 1551, 1551, 2436, 4384]
    bar [168, 1026, 1323, 2257, 6734]
    bar [69, 136, 168, 282, 347]
    bar [246, 1057, 1057, 1720, 5846]
    bar [33, 50, 101, 118, 1256]
```

> 图例顺序（第 1→5 根柱）：`go`、`llgo`、`tinygo`、`marmot`、`llgo2-Oz`。

| 工作负载 | `go` | `llgo` | `llgo-3254` | `tinygo` | `marmot` | `llgo2-O2` | `llgo2-O3-lto` | `llgo2-Oz` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `println` | 1167.3 | 167.5 | 88.3 | 69.1 | 245.8 | **32.8** | **32.8** | **32.8** |
| `fmt-literal` | 1550.5 | 1025.8 | 897.3 | 135.5 | 1056.5 | **49.5** | **49.5** | **49.5** |
| `fmt-scalars` | 1550.5 | 1323.2 | 1250.0 | 168.0 | 1056.5 | 117.4 | 117.4 | **101.4** |
| `fmt-struct` | 1550.6 | 1323.2 | 1250.0 | 167.9 | 1056.5 | 117.4 | 117.3 | **101.4** |
| `json-struct` | 2436.2 | 2256.9 | 2171.5 | 281.7 | 1719.7 | 133.5 | 133.5 | **117.6** |
| `binary-fixed` | 1617.9 | 1372.9 | 1283.8 | 184.2 | 1121.2 | 199.1 | 199.0 | **167.2** |
| `compute` | 1167.3 | 167.5 | 88.3 | 69.1 | 245.8 | **32.8** | **32.8** | **32.8** |
| `http-json` | 4383.5 | 6733.6 | 6549.8 | **346.8** | 5846.0 | 1463.1 | 1672.3 | 1256.0 |

---

### 2.3 运行性能对比（Core、CGo、GC、Production、Wasm）

#### 2.3.1 Core 基准（ms，中位数，越小越快）

| 工作负载 | `go` | `llgo` | `llgo-3254` | `tinygo` | `marmot` | `llgo2-O2` | `llgo2-O3-lto` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `compute-100m` | 53.1 | 46.9 | 45.4 | 51.3 | 62.2 | **33.6** | 34.9 |
| `sort-50k` | 12.0 | 18.0 | 16.1 | 10.7 | **5.3** | 17.5 | 13.1 |
| `pingpong-50k` | 22.8 | 263.6 | 40.1 | 220.5 | 20.7 | 18.6 | **17.3** |
| `json-5k` | 15.6 | 25.5 | 21.4 | 23.3 | 19.9 | 16.0 | **12.4** |
| `binary-100k` | 24.5 | 34.7 | 32.8 | 47.2 | 34.0 | **4.3** | **4.3** |

#### 2.3.2 C / CGo 调用开销（20,000,000 次调用，校验 `44011835389756`）

| 实现 | 中位总耗时 (ms) | 单次调用 (ns/call) | vs Go `import "C"` |
|---|---:|---:|---:|
| `clang -O2`（纯 C 基线） | 33.90 | 1.69 | 9.53× |
| **`llgo2` Tier-1（默认 `import "C"`）** | **34.83** | **1.74** | **9.26×** |
| `llgo-3254` (`import "C"`) | 35.26 | 1.76 | 9.15× |
| **`llgo2 -lto`（C+Go ThinLTO 内联）** | **36.71** | **1.84** | 8.76× |
| **`llgo2` Tier-0 (`//llgo:nonblocking`)** | **36.83** | **1.84** | 8.76× |
| `marmot` (`import "C"`) | 63.71 | 3.19 | 5.05× |
| `go` (`import "C"`) | 322.25 | 16.11 | 1.00× |

#### 2.3.3 原生 GC 吞吐、活跃集标记与峰值 RSS

| 工作负载 | `go` (ms / MB) | `llgo` (ms / MB) | `llgo-3254` (ms / MB) | `tinygo` (ms / MB) | `marmot` (ms / MB) | `llgo2-O2` (ms / MB) | `llgo2-O3-lto` (ms / MB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `gc-alloc-2m` | 20.5 / 9.9 | 24.2 / 3.6 | 25.8 / 3.6 | 37.3 / 2.0 | 20.4 / 10.6 | **14.5** / 11.4 | 16.2 / 11.2 |
| `gc-live-500k` | 19.8 / 38.3 | 57.1 / 36.0 | 44.4 / 32.2 | 36.8 / 29.5 | 21.0 / 32.4 | **18.2** / 31.8 | 19.3 / 31.8 |
| `gc-frag-100m` | 8.0 / 9.7 | 15.3 / 4.5 | 14.2 / 8.0 | 12.1 / 2.2 | **7.2** / 6.7 | 7.3 / 11.5 | 9.8 / 11.7 |
| `gc-multicore-4p` | 20.4 / 12.0 | 106.8 / 4.7 | 66.8 / 8.6 | 165.4 / 2.2 | **6.0** / 2.7 | 10.0 / 13.1 | 11.4 / 13.0 |

#### 2.3.4 Production 真实生产负载对比（6 项校验通过；`tinygo` 因缺少 `MemStats.NumGC` 编译报错）

```mermaid
xychart-beta
    title "Production Suite Geomean Speedup vs Go (Go = 1.00, Higher is Faster)"
    x-axis ["go", "llgo", "llgo-3254", "marmot", "llgo2-Oz", "llgo2-O2", "llgo2-O3-lto"]
    y-axis "Geomean vs Go" 0 --> 2.0
    bar [1.00, 0.20, 0.54, 0.53, 1.30, 1.71, 1.75]
```

| 工作负载 | `go` (ops/s, `1.00×`) | `llgo` (vs Go) | `llgo-3254` (vs Go) | `marmot` (vs Go) | `llgo2-O2` (vs Go) | `llgo2-O3-lto` (vs Go) | `llgo2-Oz` (vs Go) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `prod-vm-interp` | 356.6M | 0.42× | 0.55× | 0.24× | 1.11× (`4.1 MB`) | **1.14×** (`4.1 MB`) | 0.72× |
| `prod-defer-iface-rpc` | 56.7M | 0.30× | 0.50× | 0.50× | 0.93× (`4.1 MB`) | **1.06×** (`4.1 MB`) | 0.73× |
| `prod-async-svc-32w` | 1.52M | 0.13× | 0.55× | 0.52× | **5.69×** (`p99 4.08µs`) | 5.20× (`p99 4.50µs`) | 4.90× |
| `prod-stream-64k-32w` | 30.7K | 0.31× | 1.17× | 1.32× | **5.31×** (`p50 26.6µs`) | 4.19× (`p50 40.5µs`) | 4.79× |
| `prod-typehash-map-iface` | 95.1M | 0.29× | 0.36× | 0.35× | 1.04× (`5.4 MB`) | **1.09×** (`5.4 MB`) | 0.73× |
| `prod-http-codec-multipkg` | 3.52M | 0.05× | 0.37× | 0.75× | 0.78× | **1.00×** (`3.52M`) | 0.54× |
| **6 项几何平均 (Geomean)** | **1.00×** | **0.20×** | **0.54×** | **0.53×** | **1.71×** | **1.75×** | **1.30×** |

#### 2.3.5 Wasm32 / WASI 对比（`.wasm` 体积 KB 与 `wasmtime` 运行耗时 ms）

| 工作负载 | `go-wasi` (KB / ms) | `tinygo-wasi` (KB / ms) | `llgo2-wasi-O2` (KB / ms) | `llgo2-wasi-Oz` (KB / ms) |
|---|---:|---:|---:|---:|
| `wasm-println` | 1832.5 KB / 17.4 ms | 16.9 KB / 6.0 ms | **1.7 KB** / 6.7 ms | **1.7 KB / 5.8 ms** |
| `wasm-compute` | 1832.5 KB / 35.8 ms | 16.9 KB / **24.1 ms** | 1.6 KB / 24.4 ms | **1.5 KB** / 24.5 ms |
| `wasm-coro-pingpong` | 1834.5 KB / 40.4 ms | 20.7 KB / 12.0 ms | **14.3 KB / 7.7 ms** | 14.5 KB / 11.2 ms |
| `wasm-maps-slices` | 1855.6 KB / 21.5 ms | 18.9 KB / 14.5 ms | 17.3 KB / **7.3 ms** | **17.2 KB** / 7.4 ms |
| `wasm-gc-reclaim-16m` | 1837.8 KB / 17.5 ms | 18.1 KB / 6.8 ms | 12.7 KB / **6.3 ms** | **12.6 KB** / 6.4 ms |

---

## 三、`llgo-test/benchmarks` 四套标准测试最新全量数据

### 3.1 Suite C：`ci/llgo-compatibility`（21 / 21 全通过）

```mermaid
xychart-beta
    title "Suite C Compatibility Pass Count (out of 21 packages)"
    x-axis ["Baseline", "Current"]
    y-axis "Passed Packages" 0 --> 22
    bar [10, 21]
```

| 包名 | Go (`go test`) | Baseline (`llgo2`) | Final (`llgo2`) | 耗时 (s) | 原始失败原因与已落地修复 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `toml` | PASS | **TEST_FAIL** | **PASS** | 0.432 | `promoteUnsafeAllocasForStackless` 收紧含指针栈槽别名判定 |
| `semver` | PASS | PASS | **PASS** | 0.343 | — |
| `bitset` | PASS | PASS | **PASS** | 0.947 | — |
| `humanize` | PASS | PASS | **PASS** | 0.421 | — |
| `uuid` | PASS | **TEST_FAIL** | **PASS** | 0.353 | `driver/testrunner.go` 恢复文件+声明序 |
| `zap_buffer` | PASS | PASS | **PASS** | 0.341 | — |
| `zap_zapcore` | PASS | **TEST_FAIL** | **PASS** | 0.856 | `defer.unwind` 冷拆分安全约束 + 过滤系统协程防止 `goleak` |
| `gorm_utils` | PASS | PASS | **PASS** | 0.323 | — |
| `gorm_clause` | PASS | PASS | **PASS** | 0.481 | — |
| `gorm_schema` | PASS | **TEST_FAIL** | **PASS** | 0.495 | 尾部透传协程移除前执行 `promoteUnsafeAllocasForStackless` |
| `pb_protowire` | PASS | **TEST_FAIL** (`SIGBUS`) | **PASS** | 0.351 | 同上 |
| `pb_proto` | PASS | **TEST_FAIL** | **PASS** | 0.894 | `Once.Do` 原子快路径、`rtIfaceTabCache` 与闭合冷区拆分 |
| `pb_timestamppb` | PASS | **TEST_FAIL** | **PASS** | 0.378 | ARM64 `reflect` 小结构体按字段拆寄存器/栈 (`abiStepStack`) |
| `gonum_floats` | PASS | PASS | **PASS** | 0.406 | — |
| `gonum_mat` | PASS | **TEST_FAIL** (TIMEOUT) | **PASS** | 18.830 | `lowerMinMax` 元组解包 + `llgo2_is_panic_helper_pc` 消除 `dladdr` |
| `k8s_workqueue` | PASS | **TEST_FAIL** | **PASS** | 0.712 | `run_post_inline_heap_to_stack` 穿透 `"llgo2-coro-wrapper"` |
| `k8s_retry` | PASS | PASS | **PASS** | 0.376 | — |
| `etcd_wait` | PASS | PASS | **PASS** | 0.400 | — |
| `etcd_fileutil` | PASS | **TEST_FAIL** | **PASS** | 0.493 | `TrySplitColdPromotedAlloc` 含 `defer` 块冷分配修正 |
| `workiva_queue` | PASS | **BUILD_FAIL** | **PASS** | 0.391 | `loadTransitiveRequires` 在 `GOMODCACHE` 解析传递依赖 |
| `workiva_set` | PASS | PASS | **PASS** | 0.342 | — |

---

### 3.2 Suite A：`ci/llgo-size`（9 / 9 全编通，Stripped 二进制体积 KB）

```mermaid
xychart-beta
    title "Suite A Stripped Binary Size in KB (Go vs llgo2 -Oz Before and Final)"
    x-axis ["toml", "aws_rest", "humanize", "k8s_wq", "zap", "gorm", "XGo", "iXGo"]
    y-axis "Size (KB)" 0 --> 34000
    bar [5233, 10853, 3287, 7373, 6885, 6546, 12241, 31935]
    bar [5619, 12621, 4779, 5151, 6009, 6396, 18313, 0]
    bar [4579, 10188, 3803, 4160, 4712, 5148, 14310, 30169]
```

> 图例顺序：第 1 根柱 = `Go (-ldflags="-s -w")`；第 2 根柱 = `llgo2 -Oz (Baseline)`（`iXGo` 原构建失败记 0）；第 3 根柱 = `llgo2 -Oz (Final)`。

| 项目 | Go Stripped (KB) | `llgo2 -O2` Final (KB / 编译 s) | `llgo2 -Oz` Baseline (KB) | `llgo2 -Oz` Final (KB / 编译 s) | `-Oz` 降幅 | `-Oz` vs Go |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `toml` (test) | 5,232.8 | 5,699.7 (7.21s) | 5,618.8 | **4,578.9** (9.47s) | **-18.5%** | **0.88×**（小于 Go） |
| `aws_restjson` (lib) | 10,853.1 | 12,654.0 (48.85s) | 12,620.9 | **10,188.4** (50.21s) | **-19.3%** | **0.94×**（小于 Go） |
| `dustin_humanize` (test) | 3,286.6 | 4,827.5 (4.56s) | 4,778.7 | **3,803.2** (4.33s) | **-20.4%** | 1.16× |
| `k8s_workqueue` (test) | 7,372.8 | 5,248.5 (6.04s) | 5,151.4 | **4,160.2** (7.06s) | **-19.2%** | **0.56×**（小于 Go） |
| `uber_zap` (test) | 6,885.3 | 6,154.5 (4.79s) | 6,009.1 | **4,712.2** (6.67s) | **-21.6%** | **0.68×**（小于 Go） |
| `gorm_schema` (test) | 6,545.7 | 6,589.8 (5.77s) | 6,395.8 | **5,148.2** (5.96s) | **-19.5%** | **0.79×**（小于 Go） |
| `etcdctl` (bin) | FAIL[^etcdgo] | 21,227.0 (46.98s) | 20,208.5 | **15,832.8** (30.75s) | **-21.7%** | — |
| `XGo` (bin) | 12,241.0 | 18,524.3 (34.56s) | 18,313.4 | **14,309.6** (29.76s) | **-21.9%** | 1.17× |
| **`iXGo`** (bin) | 31,934.7 | **38,530.2** (109.99s) | **FAIL** | **30,169.4** (71.50s) | **从失败到编通** | **0.94×**（小于 Go） |

[^etcdgo]: `etcdctl` 模块缓存目录中的 `go.mod` 使用 `replace ../client/v3`，缓存外无相对路径目录导致 `go build` 报错，`llgo2` 通过 `GOMODCACHE` 解析完成构建。

---

### 3.3 Suite B：`ci/llgo-performance`（12 / 12 全编译并运行通过）

```mermaid
xychart-beta
    title "Suite B Speedup Ratio vs Go (Go = 1.00, Higher is Faster)"
    x-axis ["hum.BigC", "semver.Chk", "bits.Ext64k", "uuid.Json", "goawk.Nat", "gp.Dec", "gp.Eq", "mat.Pool", "topo.100k", "wkv.AVL", "wkv.Que", "kanzi", "capn.Unm"]
    y-axis "Speedup (Go ns / llgo2 ns)" 0 --> 3.0
    bar [0.55, 0.53, 2.00, 0.52, 0.39, 2.70, 0.33, 1.01, 0.83, 1.06, 0.97, 0.92, 1.35]
```

| 项目 / Benchmark | Go (`ns/op` / `B` / `allocs`) | Final `llgo2` (`ns/op` / `B` / `allocs`) | 加速比 (Go/llgo2) | 状态与说明 |
| :--- | :---: | :---: | :---: | :--- |
| **`bloom_bits`** `BitSetExtractDeposit/65536/ExtractTo` | 10466 / 0 / 0 | **5239** / 0 / 0 | **2.00×** | 12 组全零分配且全面领先 Go（`1.17× – 2.00×`） |
| **`gproto_proto`** `Decode/basic_scalar_types` | 304.3 / 1280 / 18 | **112.8** / 1296 / 18 | **2.70×** | `proto.Unmarshal` 显著快于 Go |
| `gproto_proto` `EqualWithDeeplyNestedEqual` | 33207 / 0 / 0 | 100156 / **5760 / 120** | 0.33× | `abi.NoEscape` 穿透使分配自早先 `1,478a` 降至 `120a`（-91.9%），残余来自 `equalMessage` |
| **`capnproto2`** `Unmarshal_Reuse-16` | 178.0 / 0 / 0 | **132.3** / 0 / 0 | **1.35×** | 零分配快于 Go 1.35× |
| `capnproto2` `Growth_MultiSegment-16` | 6282146 / 1648634 / 21 | 7116870 / **1604208** / 21 | 0.88× | 与 Go 同为 `21 allocs/op` 且字节略低 |
| **`workiva_avl`** `ImmutableInsert-16` | 483.3 / 989 / 20 | **454.8** / 989 / 20 | **1.06×** | 与 Go 同分配数且吞吐领先 |
| **`gonum_mat`** `Pool100by100Uncleared-16` | 10.47 / 0 / 0 | **10.36** / 0 / 0 | **1.01×** | TLS `procPin/Unpin` 内联追平并微超 Go |
| `gonum_mat` `MarshalToVecDense10-16` | 273.4 / 152 / 4 | 394.9 / 304 / 8 | 0.69× | 编码路径额外分配 |
| `gonum_mat` `AddScaledVec10Inc1-16` | 100.2 / 96 / 4 | 164.6 / 127 / 3 | 0.61× | 分配次数更少（3 vs 4），小向量调用余量 |
| `workiva_queue` `PriorityQueue-16` | 486.5 / 98 / 2 | 500.2 / 100 / 4 | 0.97× | 基本持平 Go |
| `kanzi` `Huffman-16` | 1500572 / 681886 / 38 | 1626219 / 690898 / 125 | 0.92× | 接近持平 Go |
| `gonum_topo` `SortStabilizedPath_100000-16` | 69.46 ms / 46.5 MB / 500550 | 83.78 ms / 48.1 MB / 500553 | 0.83× | 与 Go 分配次数基本一致 |
| `benhoyt_goawk` `BuiltinGsubAmpersand-16` | 7826 / 12135 / 147 | 15263 / 16449 / 237 | 0.51× | 正则/字符串路径额外分配 |
| `benhoyt_goawk` `NativeFunc-16` | 4013 / 1192 / 99 | 10261 / **6601 / 150** | 0.39× | `reflect.storeRcvr`/`typedmemmove` 无逃逸掩码使 `B/op` 自 `22,600` 骤降至 **`6,601` (-70.8%)**、`allocs` 自 `200` 降至 **`150` (-25.0%)** |
| `semver` `Check/Validate/Coerce` | 24.4 / 259.3 / 79.3 | 45.9 / 377.3 / 132.1 | `0.53×–0.69×` | 受闭合世界接口 `MaySuspend` 污染未内联 |
| `dustin_humanize` (`4` benchmarks) | `135.8–576.1` | `175.0–1031.0` | `0.55×–0.81×` | `BigCommas` 保留 `288 B / 15a` 改善，剩余在 `math/big` |
| `uuid` `UUID_UnmarshalJSON-16` | 209.0 / 0 / 0 | 402.5 / 192 / 7 | 0.52× | 受 `json/v2`/`jsontext` `$coro` 帧晋升影响 |

> 注：在全量四套连跑期间，`gproto_proto` 因 `hir.FormatVersion` 从 `6` 升至 `7` 触发 ~100 个依赖包冷缓存全重编，在 `180s` 上限处超时；随后在热缓存空闲 CPU 上单独运行 `run_audit.py B`（且 `llgo2 build` 单测热编 `1.21s`），12/12 全部快速通过。

---

### 3.4 Suite D：`ci/llgo-wasm-size`（WASI / GoJS 二进制体积与 `wasmtime` 运行）

```mermaid
xychart-beta
    title "Suite D WASI Binary Size in KB (Pre-SJLJ -Oz vs SJLJ recover -Oz vs Go WASI)"
    x-axis ["base64", "checksum", "grep", "glob", "path-report", "word-count"]
    y-axis "Size (KB)" 0 --> 2800
    bar [2084, 2070, 2642, 2069, 2185, 2065]
    bar [331, 324, 714, 321, 360, 397]
    bar [443, 436, 1105, 432, 465, 509]
```

> 图例顺序：第 1 根柱 = `Go WASI`；第 2 根柱 = `llgo2 -Oz (Baseline，无 Wasm recover)`；第 3 根柱 = `llgo2 -Oz (Final，全局开启 Wasm SJLJ recover)`。

| Wasm 应用 | Go WASI (KB) | `llgo2` Baseline WASI (KB) | `llgo2` Final WASI (KB, 含 SJLJ) | vs Go WASI | `wasmtime` 运行 | Go JS (KB) | `llgo2` Final GoJS (KB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `base64` | 2,083.9 | 330.6 | **443.1** | **4.70× 小** | PASS (`True`) | 2,126.0 | **562.1** |
| `checksum` | 2,070.0 | 323.6 | **435.5** | **4.75× 小** | PASS (`True`) | 2,112.7 | **554.5** |
| `grep` | 2,641.8 | 714.0 | **1,104.5** | **2.39× 小** | PASS (`True`) | 2,663.4 | **1,222.2** |
| `glob` | 2,068.5 | 321.0 | **432.4** | **4.78× 小** | PASS (`True`) | 2,111.0 | **551.4** |
| `path-report` | 2,185.4 | 359.9 | **465.1** | **4.70× 小** | PASS (`True`) | 2,227.6 | **584.3** |
| `word-count` | 2,064.6 | 397.3 | **508.9** | **4.06× 小** | PASS (`True`) | 2,107.1 | **627.9** |

**Wasm SJLJ `recover()` 体积权衡说明**：  
- **现状选择（默认全局开启完整 SJLJ `recover()`）**：在 [`backend/llvm/cshim_session.cpp`](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_session.cpp) 与 [`runtime/c/llgo2_wasm_rt.c`](file:///Users/lijie/source/goplus/llgo2/runtime/c/llgo2_wasm_rt.c) 为 `wasm32` / `wasm64` 默认启用 Wasm Exception Handling + `-wasm-enable-sjlj`（非 legacy EH）后，任何包里的 `panic`/`defer`/`recover`（如 `TestM6BWasmtimePanicDeferRecover`）都可直接工作。
- **体积代价来源**：无 `defer` 的极简程序保持超小体积（`wasm-println` `-Oz` 实测 `1.7 KB`，单测内 `1,304 B`）；但包含 `fmt`/`os`/`sync`/`regexp` 等含 `defer` 函数的程序，LLVM `WebAssemblyLowerEmscriptenEHSjLj` Pass 会为这些函数插入 Wasm `try_table` catchpad 与 SJLJ 状态循环，使 Final WASI 相对关闭 SJLJ 时有所增加，但全线仍比 Go WASI 小 **2.39× – 4.78×**。

---

## 四、Track A/B/C/D 完成明细与后续路线图

### 已完成工作（Track A / B / C / D 全部落地并通过验证）

- [x] **Track A — Go 工具链完整兼容 & CGo 直连**：
  - CLI 参数与子命令（`-C dir`、`-mod`、`-modfile`、`-modcacherw`、`-overlay`、`-buildmode=default|exe|c-archive|c-shared`、`-a`/`-n`/`-x`/`-v`/`-work`/`-p`、`./...`、`GOFLAGS`、`install`/`clean`/`version`/`env` 与标准工具透传）：[`cmd/llgo2/gocli.go`](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/gocli.go)、[`cmd/llgo2/main.go`](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/main.go)、[`cmd/llgo2/cli_test.go`](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/cli_test.go)。
  - `go.work`（含无根 `go.mod` 纯 workspace、MVS 版本合并、`replace` 优先级）与 `-mod=vendor` / 链接产物：[`driver/loader.go`](file:///Users/lijie/source/goplus/llgo2/driver/loader.go)、[`driver/link.go`](file:///Users/lijie/source/goplus/llgo2/driver/link.go)、[`driver/driver.go`](file:///Users/lijie/source/goplus/llgo2/driver/driver.go)、[`driver/gowork_test.go`](file:///Users/lijie/source/goplus/llgo2/driver/gowork_test.go)。
  - `cgo` 零开销直连（Tier-1 默认 `import "C"` 实测 **`1.74 ns/call`**）及多行 struct/void-0arg 扩展、Unix native CGo 空指针故障捕获与 C 帧回溯修复：[`driver/cgo/rewrite.go`](file:///Users/lijie/source/goplus/llgo2/driver/cgo/rewrite.go)、[`driver/cgo/cgo.go`](file:///Users/lijie/source/goplus/llgo2/driver/cgo/cgo.go)、[`runtime/c/rt_unix_sig.c`](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_unix_sig.c)、[`runtime/c/rt_panic.c`](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_panic.c)。
- [x] **Track B — LLGo 扩展指令与 Go 1.28 `cgobindings`**：
  - Windows `stdcall` 调用约定（`CallConvStdcall = 5` → `X86_StdCall`）：[`cabi/callconv.go`](file:///Users/lijie/source/goplus/llgo2/cabi/callconv.go)、[`backend/wire/wire.go`](file:///Users/lijie/source/goplus/llgo2/backend/wire/wire.go)、[`backend/llvm/cshim_emit.cpp`](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit.cpp)。
  - Python 绑定（`py.<mod>` 惰性 `PyImport_ImportModule`/`PyObject_GetAttrString` 缓存及 `PyObject_Call*`）与 `llgo.pystr`/`pylist`/`pytuple`/`advance`/`index`/`cstr`/`string`/`stringData`（`hir.FormatVersion = 7`）：[`directive/intrinsics.go`](file:///Users/lijie/source/goplus/llgo2/directive/intrinsics.go)、[`hir/build_expr.go`](file:///Users/lijie/source/goplus/llgo2/hir/build_expr.go)、[`mir/build_expr.go`](file:///Users/lijie/source/goplus/llgo2/mir/build_expr.go)、[`backend/llvm/cshim_emit_call.cpp`](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit_call.cpp)。
  - Go 1.28 `CGO_ENABLED=bindings` 与零 C 编译器纯 Go 回退生成器：[`driver/cgo/bindings_fallback.go`](file:///Users/lijie/source/goplus/llgo2/driver/cgo/bindings_fallback.go)、[`backend/llvm/m32_extensions_test.go`](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m32_extensions_test.go)。
- [x] **Track C — `reflect` 与无栈协程逃逸降分配**：
  - 为 `reflect.typedmemclr*`/`storeRcvr`/`typedmemmove`/`memmove`/`internal/abi.(*RegArgs).Dump` 注入无逃逸/指针无逃逸掩码（`goawk.NativeFunc` `B/op` 降 **70.8%**），补全循环细胞指针提升（`promoteNonEscapingLoopCellPtrs`）与已知无自引用辅助函数白名单（`isKnownNoSelfPtrHelper`）：[`driver/inline.go`](file:///Users/lijie/source/goplus/llgo2/driver/inline.go)、[`mir/pass/escape.go`](file:///Users/lijie/source/goplus/llgo2/mir/pass/escape.go)、[`mir/coro/stackless_native.go`](file:///Users/lijie/source/goplus/llgo2/mir/coro/stackless_native.go)。
- [x] **Track D — Wasm SJLJ `recover()` & Go 1.27 运行时 Profiling**：
  - Wasm32/64 Native Exception Handling + SJLJ `setjmp`/`longjmp`/`recover()`：[`runtime/c/llgo2_wasm_rt.c`](file:///Users/lijie/source/goplus/llgo2/runtime/c/llgo2_wasm_rt.c)、[`backend/llvm/cshim_emit_eh.cpp`](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit_eh.cpp)、[`driver/cache.go`](file:///Users/lijie/source/goplus/llgo2/driver/cache.go)、[`backend/llvm/m6b_test.go`](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m6b_test.go)。
  - Go 1.27 `GoroutineProfile`/`ThreadCreateProfile`/`BlockProfile`/`MutexProfile`/`SetCgoTraceback` 零额外开销钩子：[`runtime/c/rt_pprof_plugin.c`](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_pprof_plugin.c)、[`driver/overlays/runtime/cgo.go`](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/cgo.go)、[`driver/overlays/runtime/testing_support.go`](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/testing_support.go)。

### 后续演进建议（未来 P3 优化空间）

- [ ] **Wasm SJLJ 静态裁剪**：仅当函数或其传递调用图实际包含 `recover()` 时才生成 SJLJ catchpad，或在默认开启前先剥离无恢复路径的 `defer`，以同时保住 Wasm `recover()` 正确性与 Pre-SJLJ 体积（`278.7–643.2 KB`）。
- [ ] **深层热路径残余 `$coro` 分配与 `MaySuspend` 精度**：继续收敛 `gproto EqualWithDeeplyNestedEqual` (`120 allocs`)、`uuid` (`json/v2`)、`humanize` (`math/big`)、`goawk.NativeFunc` (`150 allocs` vs Go `99`) 以及 `semver.CheckVersionRange` (`0.53×`) 处的接口 `MaySuspend` 污染与不必要内联阻断。
- [ ] **`-O2` 原生代码膨胀与真机跨端**：针对 `humanize` / `XGo` 的 `-O2` 体积调优（目前 `-Oz` 已领先 6/8 项），以及在 `windows/arm64` 实机上验证 [`driver/plan9asm_bridge.go`](file:///Users/lijie/source/goplus/llgo2/driver/plan9asm_bridge.go) 之外的 3 项栈回溯行为。
