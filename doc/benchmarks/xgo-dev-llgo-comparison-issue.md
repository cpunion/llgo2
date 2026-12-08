# LLGo2 架构与实现分析、多编译器/协程分支数据对照及后续规范路线图

> 本文档整理 `llgo2` 与 **Go Coro (`cpunion/go#321`)**、**LLGo / LLGo Coro (`cpunion/llgo#394`)**、**Marmot (`Gaurav-Gosain/marmot`)** 的架构实现分析与实测数据对照，通过可视化图表呈现核心差异（表格用于精确数值对照），并明确 Go/LLGo 规范边界与后续任务路线图。

---

## 概览：Go vs LLGo vs LLGo2 核心架构差异

- **Go (`cmd/compile`)**：官方纯 Go 一体化编译器（有栈 M:N + StackMap GC）。兼容与编译最快，但 CGo 重（~16 ns）、产物偏大（~1.1–1.8 MB）。
- **LLGo（`llgo-3254` / `llgo#394`）**：`x/tools/ssa` + 逐指令 CGo 调 LLVM。支持 C/Python/MCU，但受限于 SSA 重对象图、BDWGC / LLVM `CoroSplit` / Binaryen Asyncify 导致的编译与体积瓶颈。
- **LLGo2**：**扁平 Arena Go-MIR + 批量 LLVM 22 Shim（1 CGo/包）+ 纯 Go 统一无栈协程**。零补丁复用官方前端与 GOROOT，三端精确 GC，默认 `1.74 ns/call` CGo，Prod 几何平均 **`1.75×` Go**，`println` **32.8 KB** / `wasm-println` **1.7 KB**。

| 架构维度 | Go (`cmd/compile`) | LLGo (`llgo-3254` / `llgo#394`) | LLGo2（核心设计） |
| :--- | :--- | :--- | :--- |
| **前端与 IR** | `syntax`/`types2` → Arena SSA | `go/types` + `x/tools/ssa`（重对象图） | **Unified HIR（懒解码）→ 扁平 Arena Go-MIR**（优化全在纯 Go MIR 完成） |
| **后端隔离** | 纯 Go 自研后端 | `xgo-dev/llvm`（每包数万次 CGo） | **Go 1.20 零依赖根模块**；**1 次 CGo/包** 批量 Shim + 纯 Go `p9ir` 汇编 |
| **协程模型** | 有栈 M:N（`go#321` SSA 无栈探索） | 1:1 栈 / LLVM `CoroSplit`（缺 `try_sync`） | **纯 Go 统一无栈状态机**（`try_sync` + 防饿死抢占，全平台共用） |
| **GC** | 并发三色混合写屏障 + StackMap | 默认 BDWGC / `#394` 活跃栈保守 | **三端精确 GC**：Native **2B Shadow-Stack + 混合写屏障** / Wasm `GCLinear` / MCU `GCTiny` |
| **异常/defer** | 运行时栈展开 / Open-coded | `setjmp`/`longjmp` / 平台 EH | **零开销 Itanium DWARF EH** + Windows 12 指令 SJLJ + **Wasm SJLJ `recover()`** |
| **C 互操作** | `_cgo_runtime_cgocall` (~16.1 ns) | `C.` / `py.` / `stdcall` / ThinLTO | **默认零帧 `import "C"` (`1.74 ns`) + C+Go ThinLTO**；支持 `py`/`stdcall`/`cgobindings` |
| **标准库复用** | 原生全部标准库与 CLI | 部分运行时/标准库定制覆写 | **零 `GOROOT` 补丁**（Go 1.22–1.27）+ 薄 `runtime` overlay + Go CLI / `go.work` |
| **Wasm / MCU** | WASI/JS ~1.8–2.6 MB；无 MCU | Wasm 依赖 Binaryen Asyncify | **零 Asyncify / 零 `emcc`**；`wasm-println` **1.7 KB**；290+ MCU 纯 Go 固件打包 |
| **最新实测** | 基线（`http-json` 4.28 MB） | `llgo-3254`: `http-json` 6.40 MB, Prod `0.54×` | 增量 **`54–260 ms`**，`http-json` **`1.23 MB`**，Prod **`1.75×` Go**，Suite A **6/8 小于 Go** |

---

## 一、四大实现方案架构全景对照

```mermaid
flowchart LR
    subgraph G["Go & Go Coro (cpunion/go#321)"]
        G1["syntax + types2 + Unified IR"] --> G2["Arena SSA + try_sync 无栈协程"]
        G2 --> G3["cmd/compile 后端 + StackMap 并发 GC + cgocall (~17 ns)"]
    end

    subgraph L["LLGo (llgo-3254) & LLGo Coro (cpunion/llgo#394)"]
        L1["go/types + x/tools/ssa"] --> L2["MaySuspend + LLVM CoroSplit (sroa 隐患/缺 try_sync)"]
        L2 --> L3["逐指令 CGo xgo-dev/llvm + BDWGC/GoGC + Binaryen Asyncify"]
    end

    subgraph M["Marmot (Gaurav-Gosain/marmot)"]
        M1["Go AST -> MLIR go Dialect"] --> M2["Tier-0 JIT + C++ MLIR/LLVM 22 + ThinLTO"]
        M2 --> M3["有栈 M:N + 逃逸消除 + 直调 C (~3 ns), 缺 Wasm/MCU/Win"]
    end

    subgraph N["LLGo2 (当前实现)"]
        N1["syntax + types2 -> Unified HIR (懒解码)"] --> N2["扁平 Arena Go-MIR + 纯 Go 无栈协程 (try_sync + 三级抢占)"]
        N2 --> N3["纯 Go p9ir + 批量 LLVM 22 Shim (1 CGo/pkg) + 精确 2B ShadowStack GC / 1.82 ns CGo"]
    end
```

### 架构对照详表

| 架构维度 | Go (`cmd/compile`) & **Go Coro (`cpunion/go#321`)** | **LLGo (`llgo-3254`)** & **LLGo Coro (`cpunion/llgo#394`)** | **Marmot (`Gaurav-Gosain/marmot`)** | **`llgo2`（当前实现）** |
| :--- | :--- | :--- | :--- | :--- |
| **前端与中间表示** | `syntax` + `types2` + Unified IR → 扁平 Arena SSA（显式 `Mem`） | `go/types` + `x/tools/go/ssa`（对象图重，缓存命中跨包内联/泛型需二次重试） | Go AST → MLIR `go` Dialect（高语义 IR）→ LLVM IR | Thin 同步官方 `syntax` + `types2`（`PragmaHandler` 单遍）→ **Unified HIR（懒解码）→ 扁平 Arena Go-MIR** |
| **协程与并发** | 官方有栈 M:N；`go#321` 在 SSA 层实现 4 阶段无栈降级 + `try_sync` | `llgo#394` 包级 `MaySuspend` + **LLVM `CoroSplit`**（`sroa`/`early-cse` 隐患，无 `try_sync`） | 传统有栈 M:N goroutine（C/汇编 runtime） | **纯 Go `mir/coro` 统一无栈状态机**（融合 `#394` `MaySuspend/StaticParam` + `#321` `try_sync`/按需物化 + 局部 `.mapiter`/Box 栈驻留 + 循环拆封顶 `<= 20` + 三级防饿死抢占） |
| **GC 与根扫描** | 并发三色混合写屏障 + 编译期 StackMap | 原版/3254 默认 **BDWGC**；`#394` 混合写屏障并发 `GoGC`（活跃栈保守） | 自研 GC + MLIR 逃逸消除 | **分层精确 GC**：堆/协程帧/全局 100% 精确；**Native 启用精确 2B Shadow-Stack + M:N 并发三色混合写屏障**（`preserve_most` 桩）；Wasm `linear-gc`；MCU 动态 SRAM `GCTiny`/`GCNoGC` |
| **C / CGo 互操作** | `_cgo_runtime_cgocall` 跳板（`~17 ns/call`） | `//llgo:link`/`C.` + ThinLTO 缓存（`~1.79 ns/call`） | 原生栈直调 C（`~2.69–3.29 ns/call`） | **ADR-09 默认零帧 CGo 重写**（**`1.82 ns/call`** 持平 `clang -O2`，Per-M TLS + `sysmon` Detach-M）+ `//llgo:nonblocking` + **进程内 LLVM 22 C+Go 联合 ThinLTO** |
| **后端隔离与汇编** | 纯 Go 紧耦合 `cmd/compile` | `xgo-dev/llvm`（每包数万次 CGo）+ `xgo-dev/plan9asm` | 强依赖 C++ / CMake / MLIR 22 + `rtcore.bc` | **根模块严格 `go 1.20` 零依赖** + **`p9ir` 纯 Go 直译 Plan 9 汇编** + **自研 LLVM 22 C++20 Shim（1 CGo/pkg）** |
| **跨目标覆盖** | Native + `wasip1/js`（~1.8 MB） | Native + Wasm（Binaryen Asyncify）+ MCU | 仅 macOS arm64 / Linux x86-64 | Native + **Wasm 4 Profile（零 Asyncify/零 `emcc`）** + **290+ MCU（动态 SRAM + 纯 Go `.bin/.hex/.uf2/.img` 打包）** |

---

## 二、核心实测数据一目了然

> **口径说明**：图 1–图 3 来自 `doc/benchmarks/m22-darwin-arm64.md` 7 编译器同台实测（`go 1.27.4` / `llgo` / `llgo-3254` / `tinygo 0.39` / `marmot` / `clang` / `llgo2`）；图 4 为 `2026-12-08` 并发 GC 修复后空闲 CPU 实测（`benchcmp` + `wasmvm` 全量四套件）。

### 2.1 剥离后二进制体积对比（KB，越低越好）

```mermaid
xychart-beta
    title "json-struct 剥离后体积 (KB, 越低越小)"
    x-axis ["go 1.27.4", "llgo", "llgo-3254", "marmot", "tinygo 0.39", "llgo2-O2"]
    y-axis "KB" 0 --> 2600
    bar [2436.2, 2256.9, 2171.5, 1719.7, 281.7, 103.1]
```

```mermaid
xychart-beta
    title "http-json 剥离后体积 (KB, 越低越小)"
    x-axis ["llgo", "llgo-3254", "marmot", "go 1.27.4", "llgo2-Oz"]
    y-axis "KB" 0 --> 7000
    bar [6733.6, 6549.8, 5846.0, 4383.5, 1510.4]
```

### 2.2 增量热编译与运行时关键对比（越低越快）

```mermaid
xychart-beta
    title "http-json 单文件改动增量热编译耗时 (ms, 越低越快)"
    x-axis ["llgo", "tinygo 0.39", "llgo-3254", "marmot", "llgo2-Oz", "go 1.27.4"]
    y-axis "ms" 0 --> 7500
    bar [7027, 5150, 1516, 1366, 244, 205]
```

```mermaid
xychart-beta
    title "pingpong-50k 并发调度耗时 (ms, 越低越快)"
    x-axis ["llgo", "tinygo 0.39", "llgo-3254", "marmot", "go 1.27.4", "llgo2-O2"]
    y-axis "ms" 0 --> 340
    bar [323.7, 251.3, 55.4, 17.6, 12.9, 8.8]
```

```mermaid
xychart-beta
    title "gc-live-500k 活堆标记清扫耗时 (ms, 越低越快)"
    x-axis ["llgo BDWGC", "llgo-3254", "tinygo 0.39", "marmot", "go 1.27.4", "llgo2-O2"]
    y-axis "ms" 0 --> 65
    bar [60.1, 42.1, 38.5, 22.6, 20.0, 17.9]
```

```mermaid
xychart-beta
    title "CGo 20M 次单次调用开销 (ns/call, 越低越快)"
    x-axis ["go 1.27.4", "marmot", "llgo-3254", "llgo2 Tier-1", "clang -O2"]
    y-axis "ns/call" 0 --> 18
    bar [16.98, 3.29, 1.79, 1.76, 1.74]
```

### 2.3 最新生产并发套件 & `wasmvm` P3 HTTP 加速比 vs Go（`1.00x` 基线，越高越快，`2026-12-08` 空闲实测）

```mermaid
xychart-beta
    title "llgo2 相对 Go 1.27.4 加速比 (折线为 Go=1.00x 基线, >1 领先 Go)"
    x-axis ["async-32w", "stream-64k", "p3io-64K-32w", "typehash", "vm-interp", "p3io-comp", "p3io-16B-1w", "defer-rpc", "http-codec"]
    y-axis "Speedup vs Go" 0 --> 5.2
    bar [4.82, 1.78, 1.32, 1.27, 1.13, 1.13, 1.06, 0.98, 0.85]
    line [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0]
```

### 2.4 7 编译器全量数值对照表（摘自 `m22-darwin-arm64.md`）

| 基准类别 | Workload | `go 1.27.4` | `llgo` | `llgo-3254` | `tinygo 0.39` | `marmot` | **`llgo2` (M22–M24)** |
|---|---|---:|---:|---:|---:|---:|---:|
| **剥离体积** | `fmt-literal` / `json-struct` | 1550.5 / 2436.2 KB | 1025.8 / 2256.9 KB | 897.3 / 2171.5 KB | 135.5 / 281.7 KB | 1056.5 / 1719.7 KB | **50.0 / 103.1 KB** (`-O2`) |
| **剥离体积** | `http-json` | 4383.5 KB | 6733.6 KB | 6549.8 KB | **346.8 KB** | 5846.0 KB | **1510.4 KB** (`-Oz`, 4.34× 小于 llgo-3254) |
| **冷构建** | `json-struct` / `http-json` | 2493 / 4280 ms | 13991 / 31829 ms | 10238 / 20104 ms | 3854 / 12640 ms | 1291 / **2491 ms** | **674** / 3545 ms (`-Oz`) |
| **增量热编译** | `json-struct` / `http-json` | 154 / **205 ms** | 3447 / 7027 ms | 1038 / 1516 ms | 1753 / 5150 ms | 408 / 1366 ms | **110** / 244 ms (`-Oz`) |
| **核心运行时** | `compute-100m` / `sort-50k` | 52.3 / 6.5 ms | 48.0 / 8.3 ms | 47.6 / 9.0 ms | 50.3 / 5.6 ms | 62.0 / **4.8 ms**\* | **27.8 / 5.8 ms** |
| **核心运行时** | `pingpong-50k` / `json-5k` / `bin-100k` | 12.9 / 8.7 / 17.5 ms | 323.7 / 18.4 / 35.6 ms | 55.4 / 13.7 / 32.2 ms | 251.3 / 14.5 / 46.5 ms | 17.6 / 10.1 / 24.5 ms | **8.8 / 5.0 / 5.1 ms** |
| **Native GC** | `gc-live-500k` (time / RSS) | 20.0 ms / 38.1 MB | 60.1 ms / 36.0 MB | 42.1 ms / 32.2 MB | 38.5 ms / 29.5 MB | 22.6 ms / 32.4 MB | **17.9 ms / 31.4 MB**（96 MiB STW max **0.938 ms**） |
| **Native GC** | `gc-multicore-4p` | 23.3 ms / 11.0 MB | 157.3 ms / 4.7 MB | 85.8 ms / 8.6 MB | 209.8 ms / 2.2 MB | **6.6 ms** / 2.7 MB\* | **17.3 ms** / 12.3 MB |
| **高竞争锁** | `RWMutex` + Map (256G) | 1225.2 ms | — | **1208.8 ms** | — | 3167.3 ms | **1213.1 ms** (`2.61× marmot`) |
| **Wasm32 体积** | `println` / `coro` / `gc-16m` | 1833 / 1835 / 1838 KB | — | — | 16.9 / 20.7 / 18.1 KB | — | **1.9 / 14.3 / 12.2 KB** |
| **Wasm32 速度** | `coro` / `gc-16m` (`wasmtime`) | 30.1 / 13.9 ms | — | — | 7.0 / 5.0 ms | — | **5.3 / 4.8 ms** |
| **嵌入式 MCU** | ESP32-C3 `println` / `gc-256k` | — | — | — | 8.6/4.1 · 8.8/4.2 KB | — | **1.0/1.1 KB · 4.6/3.0 KB** |
| **Plan 9 加密** | `AES-128-GCM` (32 MiB) | 3.79 ms | — | — | — | — | **3.31 ms (9.67 GB/s, 1.15× Go)** |
| **CGo / SIMD** | CGo (ns) / SIMD Slice (ms) | 16.98 ns / 28.81 ms | — | 1.79 ns / — | — | 3.29 ns / — | **1.76 ns / 14.71 ms** |

### 2.5 最新并发 GC 修复后空闲 CPU 实测数值表（`2026-12-08`）

| 套件 | Workload | `go 1.27.4` | `llgo2` | 加速比 / 说明 |
|---|---|---:|---:|---|
| **`core` 5/5** | `compute-100m` / `sort-50k` / `pingpong-50k` / `json-5k` / `binary-100k` | 53.1 / 10.5 / 18.6 / 12.4 / 22.2 ms | **32.8 / 9.7 / 9.6 / 8.3 / 7.7 ms** | 5/5 胜出 Go；`println` 体积 32.8 KB vs 1167.3 KB |
| **`cgo` / `simd`** | 20M CGo / SIMD Slice / Ptr | 16.08 ns / 31.16 ms / **18.24 ms** | **1.82 ns / 19.34 ms** / 18.30 ms | CGo 快 **8.8×**；SIMD 安全切片快 **1.61×** |
| **`gc` 4 项** | `alloc-2m` / `live-500k` / `frag-100m` / `multicore-4p` | 20.6 / 20.1 / **10.5** / 19.0 ms | **14.1 / 19.5** / 12.6 / **13.0 ms** | `gc-live-500k` RSS **31.7 MB** vs Go 38.2 MB |
| **`prod` 6/6** | `vm` / `defer-rpc` / `async-32w` / `stream-64k` / `typehash` / `http-codec` | 1.00× 基线 | **1.13× / 0.98× / 4.82× / 1.78× / 1.27× / 0.85×** | **GEOMEAN 1.47× vs Go**；`async-32w` p99 **3.71 µs** vs 233.7 µs |
| **`wasmvm` 4 套件** | Suite1 Interp / Suite2 Native / Suite3 CLI / Suite4 `p3io` | 1.00× 基线 | **1.00× / 0.98× / 0.90× / 1.08×** | Suite 1 领先 wazero **2.48×**；Suite 4 `native 64K/32w` **1.32× Go**，64K 并发 20/20 压测 0 崩溃 |
| **`wasmvm` 体积** | `embedded` / `p3io` / `wasmvm-cli` | 7.44 / **15.63** / **16.64 MB** | **5.73** / 15.77 / 17.17 MB | `embedded-llgo2` 比 Go 小 23%，CLI 大 3.2% |

> **与 `cpunion/go#321` / `cpunion/llgo#394` 经验对照**：`llgo2` 通过纯 Go `mir/coro` 状态机避开了 `#394` 中 LLVM `CoroSplit`（`sroa`/`early-cse` 缺陷）与 `net/http` **18.13 MiB** 膨胀问题（压至 **1.46 MiB**），并通过 `p9ir` + SwissTable `maps` 消除非 GC 与 Map 差距；同时完整继承 `#321` 的 `try_sync` 零分配快路径与非逃逸栈驻留。

---

## 三、Go 与 LLGo 规范边界与后续任务分类

```mermaid
flowchart LR
    subgraph A["A. 已完整实现 (基线通过)"]
        A1["Go 1.20-1.27 核心语法与标准库"]
        A2["LLGo C/Wasm/MCU 互操作核心"]
        A3["GOROOT 2292/2292 + test/ 198/198 + 符号 180/180"]
    end

    subgraph B["B. 主动去除 (仅旧实现相关, 不引入)"]
        B1["//llgointernal:tls 与 //llgointernal:gls"]
        B2["//llgo:env (MIR 自动维护闭包 .env)"]
        B3["//llgo:skip, //llgo:skipall, LLGoPackage decl/link"]
        B4["40+ 旧私有 llgo.* (atomic*, sigsetjmp, closureEnv 等)"]
    end

    subgraph C["C. 必须支持 (后续路线图)"]
        C1["P0: Go 工具链完整 CLI + go.work + CGo 零回退"]
        C2["P1: py.* + LLGoPackage py.<mod>, stdcall, cgobindings"]
        C3["P2: Profile/Plugin/Win-arm64 Caller/CLI 启动与体积收口"]
    end
```

### 3.1 质量验证基线
- GOROOT 1.27.4：2,292 / 2,292（100%）；多版本 GOROOT 1.22–1.27：6 / 6 PASS（零 GOROOT 补丁）。
- `llgo2 test -O 2`：`test/` **198 / 198 PASS, 0 FAIL**；`check_std_symbols -all`：**180 / 180 PASS**（已升级 `go/ast` 等核心包为真实输入输出检验）。
- Linux ARM64：4 / 4 冒烟 + `TestM30GCCallConvPreserveMost` PASS；Windows ARM64：`TestM30GCCallConvPreserveMost`、`./syncpool`、`./escape` PASS（`./std/runtime` 新增用例全过，原有 3 个 `Caller` 栈回溯待修）。

### 3.2 主动去除项（仅绑定旧 `x/tools/ssa` 与旧运行时实现，不再引入）
1. `//llgointernal:tls`、`//llgointernal:gls` → 已由 runtime overlay + 统一 TLS 机制接管；
2. `//llgo:env` → 前端/HIR/MIR 自动追踪 `HasClosureEnv` 与 2-word 闭包约定；
3. `//llgo:skip`、`//llgo:skipall`、`LLGoPackage = "decl"` / `"link"` → 已由版本化 overlay 与零补丁 GOROOT 复用替代；
4. 旧版强耦合内部实现的 `llgo.*` 私有原语（如 `closureEnv`、`interfaceKindUsed`、`deferData`、`sigsetjmp`/`siglongjmp`、`aesAlloca`、`stackSave`、18 个显式 `atomic*` 等）→ 由 MIR `OpAtomic*`、DWARF EH 与动态 `llvm.*` intrinsics 替代。

---

## 四、后续任务清单

### P0：Go 工具链完整兼容（CLI + `go.work` + CGo 彻底零回退）
- [ ] 在 `cmd/llgo2` 补全全部标准 Go CLI 子命令（`fmt`、`doc`、`mod`、`work`、`fix`、`generate`、`get`、`list`、`vet`、`env`、`install`、`clean`、`version`）及 LLGo 扩展工具（`gdb`/`lldb`/`debug`/`monitor`/`cmptest`/`-ozip`），对照 Go 1.27 CLI 清单建立自动化兼容性测试。
- [ ] 完整支持通用 CLI 语义：`GOFLAGS`、前置 `-C dir`、`-mod`/`-modfile`/`-modcacherw`、`-overlay` JSON、完整 `go.work`（含 `GOWORK`、`go work` 命令行为与跨工作区多模块解析）、`-gcflags`/`-ldflags` 子集校验及 `-buildmode`。
- [ ] 扩展 `driver/cgo/rewrite.go` 覆盖匿名结构体/位域等复杂 `_cgo2.c` 形态，进一步消除 `runtime.cgocall` 回退路径（保留 `driver/overlays/runtime_cgo/cgo.go` 中的 `cgo.Incomplete`/`cgo.Handle` 标准库 API）。

### P1：LLGo 必须支持的规范扩展（`py` / `stdcall` / `cgobindings`）
- [ ] 实现 **Python 绑定全链路**：在 `hir`/`mir`/`backend/llvm` 降级 `PkgPyModule`（`py.<module>`）、`LinkPy`（`py.<attr>`）及 `llgo.pystr`/`pyList`/`pyTuple`，打通动态符号解析与端到端测试。
- [ ] 实现 **Windows `stdcall` 调用约定**：打通 `CallConvStdcall` 从 `hir`/`mir` 到 `cabi` 与 `backend/llvm`（`X86_StdCall`）的全链路支持并补充 Windows 386/arm64 测试。
- [ ] 实现 **Go 1.28 `cgobindings`**：支持 `CGO_ENABLED=bindings` 与 `cgobindings` 构建标签并复用 `OpForeignCall` 安全包裹机制。
- [ ] 评估兼容现有 LLGo 外部 C 绑定库所需的常用 `llgo.*` 辅助原语（如 `advance`/`index`/`allocCStr`/`stringData` 等），按需补充至 `directive/intrinsics.go`。

### P2：Go 运行时完整性、跨端收口与残余性能差距优化
- [ ] 补齐 `GoroutineProfile` / `ThreadCreateProfile` / `BlockProfile` / `MutexProfile` / `SetCgoTraceback` 真实现与 `plugin`（或 `-buildmode=c-shared`/`c-archive`/`plugin`）。
- [ ] 修复 `windows/arm64` 下 `runtime.Caller` 的 3 个原有回溯失败用例，实现 macOS / Linux / Windows ARM64 全平台 `std/runtime` 100% 通过。
- [ ] 推进全仓剩余 `test/std/` `-check-behavior` 未调用引用升级为真实断言校验。
- [ ] 收口最后 4 项与 Go 的微小差距：`wasmvm` CLI 冷启动（`6.93 vs 5.25 ms`）、`wasmvm-cli`/`p3io` 产物体积（`17.17 vs 16.64 MB`）、`Suite 1 function-calls`（`7.65 vs 7.20 ms`）与 `prod-http-codec-multipkg`（`0.85×`，降低 24 allocs/op）。

---

## 五、前期实现深度剖析与演化对照：`llgo coro (#394)` / `go coro (#321)` / `marmot` → `llgo2`

> 本节对照 `llgo2` 之前的三条核心探索路线——[**`cpunion/llgo#394`**](https://github.com/cpunion/llgo/issues/394)（LLGo + LLVM CoroSplit）、[**`cpunion/go#321`**](https://github.com/cpunion/go/issues/321)（Go SSA 无栈协程）、[**`Gaurav-Gosain/marmot`**](https://github.com/Gaurav-Gosain/marmot)（MLIR + LLVM 22），说明各自的突破、实测暴露的瓶颈，以及 `llgo2` 如何取舍并融合三者。

```mermaid
flowchart LR
    subgraph P1["cpunion/llgo#394 (LLGo Coro)"]
        A1["包级 MaySuspend + StaticParam"]
        A2["LLVM CoroSplit (缺 try_sync / sroa 盲区)"]
        A3["GoGC 混合写屏障 (STW 0.13ms) / net/http 18.13 MiB"]
    end

    subgraph P2["cpunion/go#321 (Go Coro)"]
        B1["纯 Go SSA 四阶段降级 (plan/cfg/frame/lower)"]
        B2["try_sync 同步快路径 + 局部提升与帧融合"]
        B3["S2 RPC 分配 -81.74% / MassivePark 0.231x 耗时"]
    end

    subgraph P3["Gaurav-Gosain/marmot (MLIR+LLVM)"]
        C1["MLIR go Dialect (Escape / BCE / 向量化)"]
        C2["Tier-0 直出 + 后台 LLVM (冷编译快)"]
        C3["有栈 M:N (RWMutex 3167ms) / 强依赖 C++ MLIR"]
    end

    subgraph L2["llgo2 (当前融合架构)"]
        D1["Unified HIR -> Arena Go-MIR (纯 Go 1.20 零外部依赖)"]
        D2["纯 Go mir/coro: MaySuspend + try_sync + 三级防饿死抢占"]
        D3["MIR 反射裁剪 (1.45 MiB) + p9ir + 精确 2B ShadowStack GC + 1.82ns CGo"]
    end

    A1 --> D2
    A2 -. "淘汰 LLVM CoroSplit" .-> D2
    A3 -. "裁剪体积 + 补全硬件内联/Map" .-> D3
    B1 --> D2
    B2 --> D2
    C1 -. "借鉴高语义逃逸/BCE, 不引入 C++ MLIR 依赖" .-> D1
```

```mermaid
xychart-beta
    title "HTTP/网络程序剥离体积演化对比 (MiB, 越低越小; 含 net/http 与 http-json 口径)"
    x-axis ["llgo#394 net/http", "llgo-3254 http-json", "marmot http-json", "go1.27.4 http-json", "go1.27.3 net/http", "llgo2-Oz http-json", "llgo2 m20_http_size"]
    y-axis "MiB" 0 --> 19
    bar [18.13, 6.40, 5.71, 4.28, 3.48, 1.47, 1.45]
```

> **图表口径说明**：`llgo#394`（`18.13 MiB`）与 `go 1.27.3`（`3.48 MiB`）出自 `cpunion/llgo#394` 的 `net/http` Stripped 测试；`llgo-3254`（`6549.8 KB = 6.40 MiB`）、`marmot`（`5846.0 KB = 5.71 MiB`）、`go 1.27.4`（`4383.5 KB = 4.28 MiB`）、`llgo2-Oz`（`1510.4 KB = 1.47 MiB`）出自 `m22-darwin-arm64.md` 的 7 编译器同台 `http-json` 测试；`llgo2 m20_http_size`（`1483.4 KiB = 1.45 MiB`）出自 `TestM20DemandDrivenPruningAndBinarySize`。

### 5.1 `cpunion/llgo#394`（LLGo Coro：`llvm-coro-v2-gogc` vs Go 1.27.3，2026-12-04）实现剖析

- **核心机制**：
  - 基于 `x/tools/go/ssa` + LLVM `CoroSplit`（`llvm.coro.*`）构建无栈协程，并通过自底向上包级 `MaySuspend` 两层栈不变量（`Scheduler -> Async* -> Plain*`）保证增量缓存 100% 稳定；
  - 引入 `MaySuspendWithStaticParams`，消除静态高阶函数回调的异步传染（避免纯同步回调被迫升级为协程状态机）；
  - 自研 `corov2` M:N 工作窃取调度器（无锁本地队列、Direct Handoff、kqueue/epoll/IOCP netpoll、批处理定时器堆）+ 混合写屏障并发三色 `GoGC`（堆/协程帧/全局精确扫描，活跃原生栈保守扫描）。
- **实测重大突破**：
  - **并发微基准 22 / 23 胜出 Go 1.27.3**：Channel/Select 快 **3.8×–4.6×**，Handoff 快 **1.6×–2.0×**，`pipeline-16w-P4` 快 **44%**；
  - **低停顿并发 GC**：256 MiB 活堆 STW 仅 **0.13 ms**（Go 0.036 ms），稳态 Churn 探针延迟为 **`0.28–0.68 ms`**（显著优于 Go 的 `4.2–50.4 ms`）；
  - **超低开销 C 调用**：约 `2–3 ns/call`（vs Go cgo `33–57 ns/call`）。
- **暴露的三大核心瓶颈与教训**：
  1. **LLVM `CoroSplit` 脆弱性与同步快路径缺失**：LLVM 22 `sroa` 会引发 `CoroFrame` 逃逸跟踪盲区，`early-cse` 会诱发 Apple Silicon 128-bit SIMD store-to-load 停顿；同时 LLVM `CoroSplit` 位于优化中后端，无法在分配协程帧之前插入 Go 语义级 `try_sync` 同步快路径，且 OSR/EH 边界复杂。
  2. **产物体积严重膨胀**：`hello` 剥离体积 **2.78 MiB**（Go 1.51 MiB），`fmt.Println` **~3.5 MiB**（Go 2.40 MiB），`net/http` 剥离体积高达 **18.13 MiB**（Go 3.48 MiB，**5.21×**；全量 HTTP Client+Server+TLS+JSON+SHA256 为 `13.78 MiB` vs `llgo2` `4.62 MiB`），主因是未裁剪的反射/接口方法表、通用运行时符号与内联写屏障膨胀。
  3. **非 GC 计算与 Map 性能差距**：缺硬件指令内联（`math.Sqrt` 未降至 `fsqrt` 致 `nbody` 慢 **16.7×**，`crypto/sha256` 缺 ARM64 SHA2 指令）与旧式 Map 桶布局（`map-ops` 慢 **2.09×**、RSS 高 **+63%**），拖累 HTTP/RPC 每请求 CPU（`1.09×–1.30×` Go）。

### 5.2 `cpunion/go#321`（Go Coro：`coro/v2-beat-go-20261201` vs 官方 Go，2026-12-04）实现剖析

- **核心机制**：
  - 在 Go SSA 层实现**纯 Go 四阶段无栈降级流水线（`plan → cfg → frame → lower/callable`）**，完全不依赖 LLVM `CoroSplit`；
  - 引入 **`try_sync` / `ordinaryEntry` 同步快路径**：先在原生线程栈执行至首次真正挂起点或抢占点，无阻塞直接同步返回，零协程帧堆分配；
  - 实现**非逃逸局部变量提升 + 协程帧融合（frame fusion，commit `86a80d5a27`）**、分片非阻塞 netpoll 唤醒扇出（PR #305/#309）以及 8B 对齐 task+frame 合并 burst 缓存（PR #304–#310）。
- **实测重大突破**：
  - **分配与 CPU 双赢**：局部提升 + 帧融合落地后，S2 RPC 堆分配暴降 **−81.74%**（`20,188 → 3,679 B/req`），CPU 反超官方 Go（**−2.89%**）；
  - **海量挂起场景代差优势**：`MassivePark100k` 耗时仅为官方 Go 的 **0.231×**（约 4.3× 加速），峰值 RSS 从 `275.60 MiB` 降至 **`37.98 MiB`（−86.2%）**。
- **暴露的权衡与边界**：
  - 全量协程展开（`coro-all`）使服务产物体积增加 **+89.6%**（`18.08 MiB` vs `9.54 MiB`），而精准按需展开（`coro-pkg`）仅增 **+4.1%**（`9.93 MiB`）；
  - 仍受限于官方 Go `cmd/compile` 后端：缺少 LLVM 22 自动向量化与跨语言 ThinLTO、CGo 仍需约 `~17 ns/call`、Wasm 体积约 `~1.8 MB`、无裸机嵌入式 MCU 支持。

### 5.3 `Gaurav-Gosain/marmot`（MLIR `go` Dialect + LLVM 22）实现剖析

- **核心机制**：
  - **Go AST → MLIR `go` Dialect → LLVM 22**：保留高语义 Go IR，直接做 Escape Analysis、BCE、Devirtualization、OpenDefer、循环向量化与自动并行化；
  - **Tier-0 直出机器码 + 后台 Tier-1 LLVM 缓存（`rtcore.bc`）+ `-release` WPO**；采用**传统有栈 M:N goroutine** 与 goroutine 栈直调 C（空 C 调用约 `2.3–3.29 ns`）。
- **实测优势与核心限制**：
  - 冷编译凭借预编译 `rtcore.bc` 与常驻后台达到 `http-json` `2491 ms`；MLIR 逃逸分析使 `gc-multicore-4p` 达到 `6.6 ms / 2.7 MB`；自定义 C `sort.c` 使 `sort-50k` 达 `4.8 ms`；
  - 但强依赖 C++/CMake/MLIR 22（破坏 `go 1.20` 纯 Go 库可嵌入性）、仅支持 macOS arm64 / Linux x86-64（无 Windows、无裸机 MCU、WASI 需外置下载）、有栈协程无法实现万级挂起内存压缩，且高竞争 `RWMutex` 达 `3167.3 ms`（比 `llgo2` `1213.1 ms` 慢 **2.61×**）。

### 5.4 四代实现演化与 `llgo2` 取舍对照表

| 演进维度 | `cpunion/llgo#394`（LLGo Coro） | `cpunion/go#321`（Go Coro） | `Gaurav-Gosain/marmot` | **`llgo2` 最终取舍与落地结果** |
|---|---|---|---|---|
| **无栈协程降级** | LLVM `CoroSplit`（`sroa`/`early-cse` 缺陷、无前置快路径） | 纯 Go SSA 四阶段（`plan→cfg→frame→lower`） | 传统有栈 M:N（无大规模挂起压缩） | **纯 Go `mir/coro`**：保留 `#394` `MaySuspend/StaticParam` + 完整吸收 `#321` 四阶段状态机，一套引擎通吃 Native/Wasm/MCU |
| **同步快路径与栈驻留** | 无 `try_sync`，异步传染需提前建帧 | `try_sync` + 局部提升与帧融合（S2 RPC 分配 **−81.74%**） | 依赖热函数逃逸分析，常规栈切换 | **原生继承 `try_sync` 按需物化** + `.mapiter`/Box 栈驻留 + `$rescoro` 循环拆封顶 `<= 20`；`async-32w` 达 Go **4.82×**、`pingpong-50k` **8.8 ms** |
| **防饿死抢占** | 协程式状态机挂起（长纯计算循环风险） | 协作降级 + netpoll 扇出优化 | 有栈协作/安全点 | **三级防饿死抢占**：Loop Strip-Mining（不破坏 NEON/AVX2 内循环）、`enterC/exitC` + `sysmon` P 接力、异步 timer/SysTick 兜底 |
| **剥离产物体积** | `net/http` **18.13 MiB**（Go 3.48 MiB 的 5.21×） | `coro-all` +89.6% / `coro-pkg` +4.1% | `http-json` 5.71 MiB / `json-struct` 1.68 MiB | **MIR 需求驱动死方法/RTTI 裁剪**：`http-json` **`1510.4 KB`**（`m20_http_size` **`1483.4 KiB`**）、`json-struct` **`103.1 KB`**、Wasm **`1.9–17.2 KB`** |
| **GC 精确性与停顿** | `GoGC`（活跃栈保守），256 MiB STW 0.13 ms | 沿用官方 Go StackMap 并发 GC | 自研 GC + MLIR 逃逸消除（`multicore-4p` 6.6 ms） | **Native 精确 2B ShadowStack + 并发三色混合写屏障**（`preserve_most` 桩）：`gc-live-500k` **17.9 ms / 31.4 MB**（第一），96 MiB max STW **0.938 ms** |
| **非 GC 计算与 Map** | `math.Sqrt` 缺内联慢 16.7×；`map-ops` 慢 2.09× | 受限于官方 `cmd/compile` | MLIR BCE/向量化 + 自定义 `sort.c` | **`p9ir` Plan 9 硬件内联**（AES **9.67 GB/s** 1.15× Go）+ **SwissTable Map** + LLVM 22 NEON（安全切片 `14.71 ms` vs Go `28.81 ms`） |
| **工程依赖与跨端** | 重度 CGo `xgo-dev/llvm` + Binaryen Asyncify | 绑定 Go 编译器源码树 | 强依赖 C++/MLIR 22，缺 Win/MCU | **根模块 `go 1.20` 零依赖** + 批量 LLVM Shim（1 CGo/pkg）+ 零 Asyncify Wasm + **290+ MCU** + Windows/Linux/macOS 全平台 |
