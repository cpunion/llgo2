# LLGo2 总体架构设计方案

> 本文档综合以下四大技术来源，定义 `llgo2` 的整体架构、模块边界、编译流水线、语言版本兼容机制、量化性能与体积目标，以及分阶段交付路线图：
> 1. **[Gaurav-Gosain/marmot](https://github.com/Gaurav-Gosain/marmot)**：高语义 Go IR（MLIR Go Dialect）、开发态 Tier-0 极速直出 + 后台 Tier-1 LLVM、发布态 WPO、零开销原生 C 调用与现代诊断体验。
> 2. **[xgo-dev/llgo#3220](https://github.com/xgo-dev/llgo/pull/3220)**：严格多模块隔离（根 `go 1.20` 零外部依赖核心库）、`go/*` & `x/tools/go/*` 1:1 API 守卫、单一规范 `*types.Context`（消除 `gocvt`）、增量编译侧车缓存与 `ssaopt` 纯 Go 中端思路。
> 3. **Go 官方编译器 (`cmd/compile`)**：正交多阶段流水线、Unified IR 按需懒解码导出格式、基于 `gover` 的逐文件语言版本语义、精确 GC 栈图与混合写屏障、反射方法表死代码裁剪（`deadcode`）、内容寻址 `actionID` 构建缓存。
> 4. **无栈协程前沿研究分支**：
>    - **[cpunion/llgo#394](https://github.com/cpunion/llgo/issues/394)** (`llvm-coro-v2-gogc`)：包级自底向上 `MaySuspend` 两层栈不变量（`Scheduler -> Async* -> Plain*`）+ 自研混合写屏障并发三色 `GoGC`（256 MiB 堆 STW `< 0.13 ms`、Channel/Select 快 Go 3.8–4.6×），同时暴露出 LLVM `CoroSplit` 脆弱性、`net/http` 18.13 MiB 体积膨胀、缺硬件内联与 Map 布局瓶颈。
>    - **[cpunion/go#321](https://github.com/cpunion/go/issues/321)** (`coro/v2-beat-go-20261201`)：Go IR 层四阶段无栈降级（`plan → cfg → frame → lower/callable`）、`try_sync` / `ordinaryEntry` 零帧分配快路径、帧融合与非逃逸局部变量提升（S2 RPC 分配 `-81.7%`、CPU 超越官方 Go `-2.89%`、100k 挂起 RSS `-86.2%`），以及 `coro-pkg` (+4.1%) vs `coro-all` (+89.6%) 的体积权衡。

---

## 1. 核心目标与架构取舍

### 1.1 不变的项目边界
- **定位不变**：`LLGo := Go × C 生态`，以 C ABI 原生互操作扩展 Go/XGo 在游戏、AI/数据科学、WebAssembly 与嵌入式领域的边界。
- **能力范围 100% 保持**：
  - 用户项目 `go.mod` 支持 **`go 1.20` ~ `go 1.28`**，完整兼容 Go 标准库（源码级复用 GOROOT + 最小化运行时与 Overlay）。
  - 完整保留 LLGo 语法与指令扩展：`//go:linkname`（`C.`、`stdcall.`、`py.`、`llgo.`、`llvm.`）、`//llgo:link`、`//llgo:cdecl` / `//llgo:stdcall`、`structs.HostLayout`、`LLGoPackage` / `LLGoFiles`、`c.Str` 等内置指令、经典 `cgo` 与 Go 1.28 `cgobindings`、`//export`、Plan 9 汇编翻译、`//go:wasmimport` / `//go:wasmexport`。
  - 覆盖全部目标平台：**Native**（macOS / Linux / Windows MSVC & MinGW，amd64 / arm64 / 386）、**WebAssembly**（`js/wasm`、`wasip1/wasm`，J32 / J64 / W32 Profile）、**Embedded 裸机/MCU**（290+ target，`-obin/-ohex/-ouf2/-oimg/-ozip`、`-emulator`、烧录与串口 `monitor`）。
- **新增一等架构目标**：
  1. **Compiler-as-a-Library（支持 `go 1.20` 项目导入）**：核心编译器库保持纯 Go、零 CGo、零 LLVM 硬依赖，最低 `go 1.20` 模块可直接 `import` 并编译 `go 1.20`–`go 1.28` 代码。
  2. **纯 Go 高语义中端（Go-MIR）**：将 Marmot 在 C++ MLIR Go Dialect 中实现的 Go 语义优化与 `cpunion/go#321` 的无栈协程降级统一收口到纯 Go MIR 层，彻底摆脱 C++ MLIR 依赖与 LLVM `CoroSplit` 脆弱性。
  3. **开发速度、运行性能、编译体积三者兼得**：开发态极速增量（Unified IR 懒解码 + 可选纯 Go Tier-0 后端 + 后台 Tier-1 LLVM）；发布态超越 Go 的吞吐与体积。

### 1.2 为什么选择「纯 Go MIR + 可插拔后端」而非「C++ MLIR」？

| 维度 | Marmot (C++ MLIR Go Dialect) | 旧 LLGo (Go SSA 直接吐 LLVM IR) | **LLGo2（纯 Go MIR + 可插拔 Tier-0 / LLVM）** |
| :--- | :--- | :--- | :--- |
| **Go 1.20 库可导入性** | 差（强依赖 C++/CMake/MLIR 22） | PR #3220 仅隔离前端，中后端耦合 LLVM | **优（前端+SSA+MIR+优化+Tier-0 全纯 Go 1.20）** |
| **Go 语义优化能力** | 强（Escape/BCE/Devirt/OpenDefer/Loops） | 弱（LLVM 丢失 Go 类型/接口/边界信息） | **强（全部在纯 Go MIR 上实现并可单测验证）** |
| **无栈协程实现** | 无（传统有栈 M:N） | 依赖 LLVM `CoroSplit`（易受 SROA/SIMD 缺陷影响） | **优（Go-MIR 层降级，支持 `try_sync`、帧融合，通吃 Native/Wasm/Embedded/Tier-0）** |
| **跨平台 & 嵌入式** | 仅 macOS ARM64 / Linux x64 | 294+ 目标（Native + Wasm + Embedded） | **全覆盖（LLVM 后端承接全目标；Tier-0 覆盖主力开发机 + Wasm）** |
| **开发态编译速度** | 极快（Tier-0 跳过 LLVM + 后台 Tier-1） | 慢（每次走 LLVM 优化与链接） | **极快（Unified IR 零重解析 + 纯 Go Tier-0 选项 + 细粒度缓存）** |
| **反射/二进制体积** | 极小（`hello` 148 KB） | `net/http` 18.13 MiB（缺方法表裁剪） | **极小（MIR 层 RTA + 反射可达性裁剪 + 按需导出）** |

---

## 2. 多模块划分与 Go 1.20 库兼容性设计

吸取 `xgo-dev/llgo#3220` 的经验并进一步拓展：**不仅前端，整个编译器的中端、优化管线、无栈协程变换、后端抽象接口与纯 Go Tier-0 代码生成器都对 Go 1.20 下游项目开放导入**。

### 2.1 模块拓扑

```text
~/source/goplus/llgo2/
├── go.mod                      # module github.com/xgo-dev/llgo2  (严格 go 1.20，零 CGo，零外部依赖)
├── go.work                     # 协调 . / ./backend/llvm / ./runtime / ./cmd / ./test
│
├── syntax/                     # 自包含纯 Go 1.20 实现的 Go 1.20–1.28 词法/语法解析器（含逐文件版本门控）
├── directive/                  # 纯 Go //go:*, //llgo:*, //export, //cgo 指令解析与语义模型
├── target/                     # 规范目标模型（Triple/ABI/DataLayout/Wasm Profile/Embedded Board Spec）
├── types/                      # 1:1 go/types API 守卫 + Go 1.20–1.28 语义 + LLGo 物理布局/ABI/CallConv/SIMD
│   └── typeutil/               # 1:1 x/tools/go/types/typeutil
├── ssa/                        # 1:1 x/tools/go/ssa 稳定源码级 SSA（面向分析工具与生态兼容）
│   └── ssautil/                # 1:1 x/tools/go/ssa/ssautil
├── callgraph/                  # 1:1 x/tools/go/callgraph
│   └── rta/                    # 1:1 x/tools/go/callgraph/rta（支持闭世界去虚化与反射裁剪）
├── exportdata/                 # Unified IR 风格二进制包导出格式（按需索引：类型、内联体、泛型模板、逃逸/挂起摘要）
│
├── mir/                        # 【核心】纯 Go 语义中端 IR（显式内存令牌、接口、边界、延迟、协程、写屏障原语）
│   ├── builder/                # ssa/ast -> mir 构建器（单一规范 *types.Context，零类型克隆）
│   ├── pass/                   # Escape、Inliner、BCE(Prove)、NilCheck、Devirt、OpenDefer、StringOpt、DeadMethod、Intrinsics
│   ├── coro/                   # 统一无栈协程四阶段降级（MaySuspend/Plan -> CFG -> Frame -> Lower/TrySync）
│   ├── gcpass/                 # 精确帧指针图构建、混合写屏障插入与安全点插入
│   └── verify/                 # MIR SSA/CFG/MemoryToken/Proof 形式化不变量验证器
│
├── backend/                    # 后端抽象接口（纯 Go 1.20）+ 零依赖纯 Go 后端
│   ├── abi/                    # C ABI / stdcall / Go Closure / Wasm32-64 边界降级器（纯 Go）
│   ├── obj/                    # 纯 Go ELF / Mach-O / COFF / Wasm 目标文件写出器 & pclntab 生成器
│   ├── plan9asm/               # 纯 Go Plan 9 汇编 -> MIR 翻译器（支撑标准库汇编复用）
│   ├── tier0/                  # 纯 Go 极速直出机器码后端（ARM64/AMD64/Wasm32，开发态零 LLVM 延迟）
│   └── llvm/                   # 【独立子模块 backend/llvm/go.mod】LLVM 22 后端（CGo 或常驻 worker + 可选 Loop 插件）
│
├── driver/                     # 可作为库调用的编译驱动 API（Session / ActionGraph / Content-Addressed Cache / Diagnostics）
├── runtime/                    # 【独立子模块 runtime/go.mod，go 1.20】模块化运行时（GC/调度器/HAL/stdlib 最小 Overlay）
├── cmd/                        # 【独立子模块 cmd/go.mod，最新 Go 工具链】CLI 入口与工具集
│   ├── llgo/                   # build/run/test/install/env/list/mod/monitor/bind/size/check/explain/mcp
│   └── chore/                  # litgen / mirdump / conformance / bench runner
└── targets/                    # 声明式嵌入式/Wasm 目标配置（兼容现有 294+ 板级描述）
```

### 2.2 Go 1.20 宿主如何编译 Go 1.20–1.28 用户代码？
- 若直接依赖宿主标准库的 `go/parser` 和 `go/types`，当编译器作为库被一个 `go 1.20` 项目导入时，宿主 `go/parser` 无法解析 Go 1.23+ 的泛型类型别名、Go 1.26 `new(expr)` 或 Go 1.27/1.28 新语法。
- **解法**：
  1. 根模块自带纯 Go（严格仅用 Go 1.20 语言子集编写）的 **`syntax/`**（参考 Go 官方 `cmd/compile/internal/syntax` 的轻量高效设计，并提供到 `go/ast` 的可选桥接）和 **`types/`**（延续 PR #3220 路线，内建完整 `go1.20`–`go1.28` 类型规则与 `FileVersions`）。
  2. 新版本 Go 宿主的可选互操作钩子（如 `go/types.Alias`）隔离在 `//go:build go1.22` 等文件中；CI 强制守卫 `GOWORK=off CGO_ENABLED=0 go test ./...` 在 Go 1.20 ~ Go 1.28 矩阵全绿，且根模块零外部 `require`、零 `replace`。
  3. 暴露清晰的分层库 API：
     - **分析层**：`types` / `ssa` / `callgraph` / `exportdata`（1:1 对齐 `go/*` & `x/tools/go/*`）。
     - **编译 SDK 层**：`driver.Compiler` 支持虚拟文件系统（`fs.FS` / `Overlay`）、目标 `target.Spec`、可插拔 `backend.Backend`（`tier0` 或 `llvm`），直接产出目标文件 / Wasm / MIR / 结构化诊断 JSON。

---

## 3. 六阶段编译器流水线

```mermaid
flowchart TD
    A["1. Workspace / Package Discovery\n(ActionGraph + Content-Addressed Cache)"] --> B["2. Version-Aware Frontend\n(syntax + directive + types[go1.20-1.28])\nSingle Canonical *types.Context"]
    B --> C["3. Unified Export Cache\n(.llgounified: Types + Lazy Inline/Generic Bodies\n+ Escape/MaySuspend/Effect Summaries)"]
    C --> D["4. Pure-Go Semantic MIR\n(Builder + SSA + Explicit Mem Token)"]
    D --> E["5. Pure-Go Optimization & Semantic Lowering\n- Escape / Inliner / Devirt / DeadMethod\n- Prove(BCE) / NilCheck / OpenDefer / StringOpt\n- Hardware Intrinsics Recognition\n- Unified Stackless Coro Lowering\n- Precise GC FrameMap / WriteBarrier / Safepoint"]
    E --> F1["6a. Pure-Go Tier-0 Backend\n(Direct ARM64/AMD64/Wasm32 Obj)\nDev Fast Path"]
    E --> F2["6b. LLVM 22 Backend\n(Tier-1 Bg / Release O2-Os / ThinLTO & Full-LTO\nNative + Wasm + 294 Embedded Targets)"]
    F1 --> G["7. Linker & Finalization\n(System LLD/ld + Compact PCLNTab + Firmware Packing)"]
    F2 --> G
```

### 关键阶段契约

1. **内容寻址构建与 Unified Export Cache (`driver/` + `exportdata/`)**
   - 每个包按确定性 `ActionID`（源码摘要、依赖包导出指纹、`target.Spec`、build tags、C depfile、Overlay 补丁哈希）寻址缓存。
   - **彻底消除“先导出再回退源码重试”**：`.llgounified` 采用分节索引（Indexed Sections）：
     - **Section 0**：导出类型与 `//llgo:*` 元数据。
     - **Section 1**：跨包函数摘要（`MaySuspend`、`TrySyncEligible`、`EscapeSummary`、内联代价、反射可达性种子）。
     - **Section 2**：按偏移索引的紧凑序列化 MIR 函数体（仅当调用方决定内联或实例化泛型时按偏移懒加载，未命中零解码）。
2. **单一规范类型上下文 (`*types.Context`)**
   - 继承 PR #3220：全管线共享唯一由 `target.Spec` 初始化的 `*types.Context`，禁止类型图克隆（无 `gocvt`）。Go 闭包 `{code, env}`、原生函数指针 `//llgo:cdecl`/`//llgo:stdcall`、`structs.HostLayout`、Wasm32 宽存储模型统一由 `types.Context.Layout(T)` 给出。
3. **纯 Go 语义中端 MIR (`mir/`)**
   - 显式携带 Go 类型与内存顺序令牌（`Mem`）的 SSA IR，保留 `Alloc`、`MakeInterface`/`ChangeInterface`/`TypeAssert`/`IfaceInvoke`、`SliceIndex`/`SliceSub`（保留原始索引宽度防 Wasm32 截断）、`NilCheck`/`RecvNilCheck`、`DeferPush`/`DeferRun`/`Panic`/`Recover`、`ChanSend`/`ChanRecv`/`Select`/`GoSpawn`、`StringConcat`、`Intrinsic`、`ForeignCall`。
   - **核心中端 Pass**：
     - `InterprocEscape`：包内流敏感 + 跨包摘要逃逸分析。
     - `Inliner & Devirt`：Unified IR 懒加载内联 + 局部类型传播 + Release 闭世界 RTA 去虚化。
     - `DeadMethod & ReflectPrune`：对齐 Go 链接器 `deadcode` 规则，精确追踪 `reflect.Value.MethodByName`/`Method` 与接口转换可达集，消除 `net/http` 方法表与反射表膨胀。
     - `Prove (BCE & NilCheck)`：基于支配树与区间不等式消除冗余检查，`-O0` 下严格保持 Go 求值与 Panic 顺序。
     - `OpenDefer`：非循环静态 `defer` 直接降级为栈上 bitmask 开放编码。
     - `IntrinsicMatch`：将 `math.Sqrt`、`math/bits`、`sync/atomic`、`internal/bytealg`、`crypto/sha256`、`crypto/aes`、`hash/crc32` 识别为目标无关 MIR 内联，供后端直出硬件指令。
   - 每个 Pass 后均可通过 `mir/verify` 验证 SSA 支配性、类型、MemoryToken、消除证明与写屏障完整性。
4. **双层可插拔后端（`backend/tier0` & `backend/llvm`）**
   - **Tier-0（纯 Go 直出）**：开发态绕过 LLVM，直接经线性扫描寄存器分配输出 Mach-O / ELF / Wasm32 目标文件；不支持的复杂指令按函数粒度自动回退到 LLVM。可配合后台空闲核异步运行 Tier-1 LLVM 编译缓存。
   - **Tier-1 / Release（LLVM 22 子模块）**：支持 `-O2`/`-Os`/`-Oz`、带持久化缓存的 ThinLTO 与 `-release` Full-LTO（支持 C+Go 跨语言 LTO）、DWARF 调试信息与全部 294+ 目标。

---

## 4. Go 1.20–1.28 语言版本与标准库兼容策略

### 4.1 逐文件语言版本门控 (`gover`)
按 `go.mod` 的 `go 1.xx` 与文件级 `//go:build go1.xx` 精确控制语言特性（通过统一特征表 `langfeat.Supports(ver, FeatureX)`）：
- `go 1.20`：基础泛型、`unsafe.SliceData`/`String`/`StringData`。
- `go 1.21`：`min`/`max`/`clear` 内建与类型推断增强。
- `go 1.22`：`for` 循环变量每次迭代独立作用域（严格按文件版本生效，不破坏 1.20/1.21 语义）、`range over int`。
- `go 1.23`：`range over func` 迭代器（MIR 层直接展开并与逃逸/协程协同优化）、`structs.HostLayout`。
- `go 1.24`：泛型类型别名（`type A[T any] = ...`）、`weak.Pointer` / `runtime.AddCleanup`。
- `go 1.25–1.28`：新语法特性（如 `new(expr)`、核心类型简化、`cgobindings` 构建标签与绑定模式等）。

### 4.2 标准库源码复用与最小化 Overlay
- 95%+ 纯 Go 标准库直接编译匹配版本的 GOROOT 源码。
- `runtime/overlay/` 仅覆盖与 `gc` 运行时强绑定的极少数包/文件（`runtime`、`internal/runtime/*`、`reflect` 底层、`sync`/`internal/poll` 挂起钩子、`syscall` 平台胶水、`go/types` 目标尺寸补丁），并通过 `//go:build go1.20` ~ `go1.28` 保持薄适配层。
- `backend/plan9asm` 补齐 Go 1.27/1.28 标准库新增指令（如 ARM64 `VUMINV`、AMD64 尾调用等），零改动复用 `crypto/*`、`internal/bytealg`、`math/big` 汇编。

---

## 5. 专题设计索引

前端、无栈协程、内存管理、C 生态集成与多目标平台的详细设计拆分为三份独立专题文档：
- **[前端从零设计方案](frontend.md)**：纯 Go 1.20 自包含实现的 `syntax/`（Go 1.20–1.28）、`directive/`、`target/`、`types/`（单一 `*types.Context`）、`ssa/`（唯一 Go 语义降级真源）、`exportdata/`（Unified IR 分节懒解码）与结构化诊断。
- **[无栈协程与内存管理设计](coro-and-gc.md)**：Go-MIR 统一无栈协程四阶段设计（融合 `llgo#394` 与 `go#321`）+ 模块化四引擎 GC 矩阵 + **全精确 GC vs 混合精确 GC 收益与代价深度对比**。
- **[C 生态集成与多目标平台设计](c-interop-and-targets.md)**：**默认安全包裹（`enterC/exitC`）+ 显式非阻塞快速通道**的 C 集成策略、零开销 `cgo`、Go 1.28 `cgobindings`、Python/JS 互操作，以及 Native / WebAssembly（取代 Asyncify）/ Embedded 架构。

---

## 6. 性能、体积与编译速度量化目标

| 指标 | 当前 `llgo#394` 基线 | Go 1.27.3 基线 | **LLGo2 目标** | 关键技术支撑 |
| :--- | :--- | :--- | :--- | :--- |
| **`hello` (println) Stripped** | 2.78 MiB | 1.51 MiB | **≤ 250 KB** (`-release`) | 运行时按需裁剪 + 反射表消除 + LTO |
| **`fmt.Println` Stripped** | ~3.5 MiB | 2.40 MiB | **≤ 700 KB** (`-release`) | RTA + DeadMethod 裁剪 |
| **`net/http` Stripped** | 18.13 MiB | 3.48 MiB | **≤ 3.5 MiB** (`-release`) | MIR 反射/接口方法表精确裁剪 + 紧凑写屏障桩 |
| **热构建（无改动 / 改 1 行 main）** | 数秒 | 0.15s / 0.67s | **≤ 0.08s / ≤ 0.50s** | Unified IR 懒解码 + ActionID 缓存 + Tier-0 直出 |
| **并发原语 & 大规模挂起** | Channel 快 3.8–4.6× | 1.0× | **≥ 3× 领先，100k Park RSS −85%** | Go-MIR 无栈协程 + `try_sync` + 帧融合 |
| **HTTP/RPC 服务吞吐 (CPU/req)** | 1.09×–1.30× Go | 1.0× | **≤ 0.90× Go** | `try_sync` + SwissTable Map + 硬件内联 + LLVM 向量化 |
| **GC STW 停顿 (256 MiB 活堆)** | 0.13 ms | 0.036 ms | **≤ 0.10 ms** | `gogc` 混合写屏障 + 精确协程帧图 + 后台异步标记 |
| **C 函数调用开销 (空函数)** | ~2–3 ns | 33–57 ns (cgo) | **≤ 2.5 ns** | 原生 C ABI 直调 + C/Go 联合 LTO |

---

## 7. 质量保障与分阶段路线图（M0 → M6）

### 工程验证体系
1. **Go 1.20 根模块 API 与零依赖守卫**：`GOWORK=off CGO_ENABLED=0 go test ./...` 在 Go 1.20–1.28 矩阵全绿；1:1 `go/*` 与 `x/tools/go/*` API 守卫。
2. **Pass 形式化验证**：`-verify-mir` 校验每个中端 Pass 的 SSA/CFG/MemoryToken/Proof 不变量。
3. **Go 差分一致性测试 + Fuzzing**：同一套程序分别用官方 `go`（1.20–1.28）与 `llgo2` 编译运行，比对 stdout/stderr/exit code/panic 行为。
4. **聚焦式 IR FileCheck (`litgen`)** + **多目标矩阵**（Native / Wasm / Embedded QEMU）+ **持续性能/内存/体积看板**。

### 分阶段路线图

| 里程碑 | 范围与交付物 | 独立验收门禁 |
| :--- | :--- | :--- |
| **M0：骨架与 Go 1.20 核心库** | 多模块骨架；`syntax`(1.20–1.28)、`directive`、`target`、`types`(1:1 守卫 + `*types.Context`)、`ssa`、`callgraph/rta`、`exportdata`(Unified IR v1) | Go 1.20 / 1.24 / 1.27 矩阵测试全绿；零 CGo/LLVM 依赖；完整解析与类型检查 Go 1.20–1.28 源码 |
| **M1：纯 Go MIR 与 LLVM 最小闭环** | `mir` 核心数据结构、`mir/builder`、`mir/verify`、C ABI 降级、`backend/llvm`、最小 `runtime` 与 `driver` | 编译运行 `hello`、核心语言特性、`//go:linkname C.*`、`//llgo:cdecl`、`structs.HostLayout`，差分测试通过 |
| **M2：标准库兼容与 C/Python 生态** | GOROOT 源码复用 + 版本化 `runtime/overlay`、`backend/plan9asm`、完整 `cgo` / Go 1.28 `cgobindings` / `LLGoFiles` / `py.`、Unified IR 增量缓存 | 核心标准库（`fmt`/`os`/`io`/`bytes`/`strings`/`encoding/json`/`net/http`/`reflect`/`testing`）与 C/Python 用例通过 |
| **M3：Go 语义优化与体积瘦身** | `InterprocEscape`、`Inliner`、`Devirt`、`DeadMethod/ReflectPrune`、`Prove(BCE)`、`NilCheck`、`OpenDefer`、`IntrinsicMatch` | `hello` < 300 KB、`net/http` < 4 MiB；计算/字符串/加密基准持平或超越 Go |
| **M4：统一无栈协程 + 自研 `gogc`** | `mir/coro` 四阶段（`MaySuspend` + `try_sync` + 帧融合 + 状态机）、`mir/gcpass`、`runtime/sched` + `runtime/mm/gogc` | 并发/网络/GC 基准超越 Go；256 MiB STW < 0.13 ms；支持 `--coro` 与 `--gc` 切换 |
| **M5：WebAssembly & Embedded 全目标** | Wasm J32/J64/W32（Go-MIR 无栈协程，无 Asyncify）+ `linear-gc`；294+ Embedded targets + `tiny-gc` + QEMU/烧录/monitor | Wasm 浏览器/WASI 并发与标准库通过；ESP32/ARM/RISC-V QEMU 固件测试通过 |
| **M6：纯 Go Tier-0 后端与开发者体验** | `backend/tier0`（ARM64/AMD64/Wasm32 直出 + 后台 Tier-1 LLVM）；现代诊断输出（含 agent JSON/fix）、`size`/`bench`/`check`/`bind` | 热构建速度匹配/超越 `go build`；纯 Go 1.20 库在无 LLVM 环境下可直接编译可执行程序 |

---

## 8. 已确认的核心架构决策（ADR）

以下关键架构决策已对齐锁定，作为 M0 起步实施的契约基线：

1. **ADR-01 中端路线**：采用**纯 Go 语义中端（`mir/`）**，不引入 C++ MLIR，保证根库 Go 1.20 零 CGo 可导入性，并将无栈协程降级、逃逸/BCE/去虚化/反射裁剪/写屏障统一收口至纯 Go 层（保留未来可选 LLVM Loop 插件扩展位）。
2. **ADR-02 LLVM 后端形态**：以独立子模块 **`backend/llvm`** 封装 LLVM 22 绑定（根模块零污染），接口抽象保留未来常驻 `llvm-worker` 进程化扩展能力。
3. **ADR-03 GC 精确性策略**：采用**分目标渐进全精确策略**（详见 [coro-and-gc.md](coro-and-gc.md#3-核心权衡分析全精确-gc-vs-混合精确-gc-的收益与代价对比)）：
   - MIR 层统一计算安全点精确指针活性；
   - Wasm (`linear-gc`) 与纯 Go Tier-0 后端默认 **100% 全精确**；
   - LLVM 64 位 Native (`gogc`) 默认采用**堆/协程帧/全局 100% 精确 + `GOMAXPROCS` 条浅活跃原生栈保守**（避免 LLVM Statepoint 负收益），并同步提供 MIR 层 `-gc-root=precise-shadow` 全精确模式支持 32 位目标与实测 A/B 对比。
4. **ADR-04 C 调用安全策略**：采用**默认安全包裹（Default-Safe Wrap）**——所有普通 C / `cgo` / `cgobindings` 调用默认带轻量 `enterC/exitC`（~4–6 ns，不切栈，阻塞超阈值由 `sysmon` 移交 P）；仅编译器白名单叶函数或显式 `//llgo:nonblocking` 走 ~2 ns 无包装直调，并提供 `-check-nonblocking` 调试防错校验。
5. **ADR-05 前端构建策略**：**从零编写纯 Go 1.20 自包含前端**（`syntax/`、`directive/`、`target/`、`types/`、`ssa/`、`exportdata/`），以 `syntax + types → ssa → mir` 作为唯一 Go 语义降级真源，详见 [frontend.md](frontend.md)。
6. **ADR-06 防饿死多级抢占策略**：无栈协程必须保留完整抢占能力（详见 [coro-and-gc.md](coro-and-gc.md#2-防饿死多级抢占机制preemption-architecture)）——对可计数大循环采用 **Loop Strip-Mining（内层纯净向量化，外层按块检查 `g.preempt` 并按需物化帧）**，对无界循环/深递归插入回边抢占检查，C 调用靠 `enterC` + `sysmon` P 移交，Native 辅以信号异步抢占兜底，Wasm/Embedded 分别由时钟与 SysTick ISR 驱动，彻底杜绝纯计算或阻塞导致的协程饿死与 GC STW 卡顿。
