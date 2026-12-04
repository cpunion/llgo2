# LLGo2 总体架构设计方案

> 本文档综合四大技术来源与五大核心工程目标（**Go 标准兼容性、冷/热编译速度、编译后运行性能、高并发与防饿死能力、多平台含低资源平台适配性**），定义 `llgo2` 的整体架构、模块边界、流水线与演进路线：
> 1. **[Gaurav-Gosain/marmot](https://github.com/Gaurav-Gosain/marmot)**：高语义 Go IR、开发态 Tier-0 极速直出 + 后台 Tier-1 LLVM、发布态 WPO、C+Go 联合 LTO、零开销原生 C 调用与现代结构化诊断。
> 2. **[xgo-dev/llgo#3220](https://github.com/xgo-dev/llgo/pull/3220)**：严格多模块隔离（根 `go 1.20` 零外部依赖核心库）、单一规范物理布局上下文（消除 `gocvt`）、增量构建缓存与 GOROOT 源码重用。
> 3. **Go 官方编译器 (`cmd/compile`)**：正交多阶段流水线、**Unified IR 按需懒解码**、**扁平 Arena SSA（显式 `Mem` 令牌）**、`syntax`/`types2` 逐文件版本语义（`go 1.20`–`go 1.28`）、精确 GC 位图与混合写屏障、反射方法表死代码裁剪（`deadcode`）、内容寻址 `ActionID` 缓存。
> 4. **无栈协程前沿研究分支**：
>    - **[cpunion/llgo#394](https://github.com/cpunion/llgo/issues/394)** (`llvm-coro-v2-gogc`)：包级自底向上 `MaySuspend` 两层栈不变量（`Scheduler -> Async* -> Plain*`）+ 自研混合写屏障并发三色 `GoGC`（256 MiB 堆 STW `< 0.13 ms`、Channel/Select 快 Go 3.8–4.6×）。
>    - **[cpunion/go#321](https://github.com/cpunion/go/issues/321)** (`coro/v2-beat-go-20261201`)：Go IR 层无栈降级、`try_sync` / `ordinaryEntry` 零帧分配快路径、帧融合与非逃逸局部变量提升（S2 RPC 分配 `-81.7%`、CPU 超越官方 Go `-2.89%`、100k 挂起 RSS `-86.2%`）。

---

## 1. 五维权衡矩阵与核心架构选择

`llgo2` 的每一项顶层架构选择均围绕五大核心目标进行系统权衡：

| 核心目标 | 关键设计手段 | 解决的痛点 |
| :--- | :--- | :--- |
| **1. Go 标准兼容性（1.20–1.28）** | 上游官方 `syntax` + `types2` **零语义修改同步** + LLGo 元数据外部侧表化；目标侧 **95%+ GOROOT 标准库及 `runtime` 闭环子系统源码直接复用** + `runtimeaudit` 门禁 | 避免重写 25,000 行类型检查器产生规范偏差；消除 Go 升级合并痛苦；保持 `go 1.20` 宿主库导入也能编译 `go 1.28` 源码 |
| **2. 编译速度（冷 + 热）** | **淘汰 `x/tools/go/ssa` 双重 SSA** → `Unified HIR`（按偏移 O(1) 懒解码）→ 扁平 Arena `Go-MIR` → **自研 LLVM C++20 批量 Shim（每包 1 次 CGo）** + 开发态纯 Go **Tier-0** 直出 | 消灭 `x/tools/go/ssa` 堆图与二次转换；消灭 `xgo-dev/llvm` 每包数万次 CGo 开销；热编译亚秒级 |
| **3. 运行性能** | 单一扁平 `Go-MIR` 集中做 Escape / Inliner / Devirt / Prove(BCE) / OpenDefer / Hardware Intrinsics / SwissTable Map + C++20 Shim 原生输出 TBAA / 向量化 / C+Go 联合 LTO | 补齐 `math.Sqrt`/`sha256`/`map`/分配快路径短板，兼顾向量化与 LTO 吞吐 |
| **4. 并发与防饿死能力** | Go-MIR 四阶段统一无栈协程（`MaySuspend` + `try_sync` 零帧快路径 + 帧融合）+ **三级防饿死抢占**（大循环 Strip-Mining 不损向量化 + 无界回边检 + C 调用默认 `enterC` P 移交 + 异步兜底） | 兼得百万级轻协程低内存与高吞吐，且绝不因死循环或阻塞 C 调用饿死协程/卡死 GC |
| **5. 多平台与低资源适配** | 单一不可变 `target.Spec` + `*layout.Context`；Go-MIR 无栈协程取代 Wasm Asyncify 与 MCU 线程栈；MIR 反射/方法表死代码裁剪 + 可选 GCShape 泛型共享 + `-Oz` + 分层 GC（`gogc`/`linear-gc`/`tiny-gc`/`nogc`） | 攻克 `net/http` 体积膨胀（18 MiB → ≤ 3.5 MiB），让 32–256 KB SRAM MCU 与 Wasm32 成为一等公民 |

### 1.1 不变的项目边界（LLGo 能力 100% 保持）
- 定位：`LLGo := Go × C 生态`（C/C++、Python、JS/Wasm、Objective-C/Swift、Embedded）。
- 完整保留全部扩展：`//go:linkname`（`C.`/`stdcall.`/`py.`/`llgo.`/`llvm.`）、`//llgo:link`、`//llgo:cdecl`/`//llgo:stdcall`、`//llgo:nonblocking`、`structs.HostLayout`、`LLGoPackage`/`LLGoFiles`、`c.Str`、经典 `cgo` + Go 1.28 `cgobindings`、`//export`、Plan 9 汇编翻译、`//go:wasmimport`/`//go:wasmexport`。
- 全目标覆盖：Native（Linux / macOS / Windows MSVC & MinGW，amd64 / arm64 / 386）、WebAssembly（`js/wasm` / `wasip1/wasm`，J32 / J64 / W32）、Embedded（290+ MCU/板级配置，`-obin/-ohex/-oimg/-ouf2/-ozip`、`-emulator`、烧录与 `monitor`）。

---

## 2. 多模块划分与 Go 1.20 库兼容性设计

根模块严格锁定 `go 1.20`、**零 CGo、零 LLVM、零外部依赖**，不仅前端，整个 Unified HIR、扁平 Go-MIR、优化与协程/GC 管线、编译驱动以及纯 Go Tier-0 后端均可供 `go 1.20` 项目直接 `import`：

```text
~/source/goplus/llgo2/
├── go.mod                      # module github.com/xgo-dev/llgo2  (严格 go 1.20，零外部依赖、零 CGo)
├── go.work                     # 协调 . / ./backend/llvm / ./runtime / ./cmd / ./test
│
├── internal/gofront/           # 零语义修改同步的官方 Go 1.28 syntax + types2（极薄 Go 1.20 兼容垫片）
├── directive/                  # 纯 Go //go:*, //llgo:*, //llgo:nonblocking, //export 解析与正交校验
├── target/                     # 不可变 target.Spec（Native / Wasm Profile / Embedded Board）
├── layout/                     # 单一规范物理布局引擎（Size/Align/Offsets/PtrBitmap/HostLayout/Wasm32）
├── meta/                       # 外部侧表 FrontMeta（CallConv/LinkSpec/NonBlocking，零侵入类型检查器）
├── hir/                        # Unified HIR + .llgounified 分节按需懒解码二进制格式（类型+摘要+懒函数体）
│
├── mir/                        # 【核心】全编译器唯一的扁平 Arena Go-MIR（ValueID uint32 + 显式 Mem 令牌）
│   ├── builder/                # Unified HIR -> Flat Go-MIR 构建器（支持单态化与低资源 GCShape 共享）
│   ├── pass/                   # Escape / Inliner / Devirt / DeadMethod / Prove(BCE) / OpenDefer / Intrinsics / StripMining
│   ├── coro/                   # 统一无栈协程四阶段降级（MaySuspend/Preempt -> TrySync -> Frame -> Lower）
│   ├── gcpass/                 # 精确安全点活性、混合写屏障裁剪、按目标根扫描（混合/精确 Shadow/StackMap）
│   └── verify/                 # MIR SSA / CFG / MemToken / Proof / WB 形式化验证器
│
├── backend/                    # 纯 Go 1.20 后端抽象接口 + 零 CGo 纯 Go 后端
│   ├── abi/                    # C / stdcall / Closure / Wasm32-64 ABI 降级 + 默认 enterC/exitC 安全包裹
│   ├── obj/                    # 纯 Go ELF / Mach-O / COFF / Wasm 目标文件写出器 & 紧凑 pclntab
│   ├── plan9asm/               # 纯 Go Plan 9 汇编 -> Low-MIR 翻译器（复用 GOROOT 标准库汇编）
│   ├── tier0/                  # 纯 Go 极速直出机器码后端（ARM64/AMD64/Wasm32，原生全精确 StackMap）
│   └── llvm/                   # 【独立子模块 backend/llvm/go.mod】自研 LLVM 22 批量 C++20 Shim（取代 xgo-dev/llvm）
│       ├── wire/               # Low-MIR 零分配二进制编码器（每包 1 次 CGo）
│       └── cshim/              # 极简 C API（~10 函数）+ 现代 RAII C++20 PassBuilder/DIBuilder/LTO
│
├── driver/                     # 可作为库调用的编译驱动 API（Session / ActionGraph 缓存 / 结构化诊断 diag）
├── compat/                     # 可选外围生态桥接（go/ast 桥接、可选只读分析视图，不进入编译器热路径）
├── runtime/                    # 【独立子模块 runtime/go.mod，go 1.20】模块化调度器/GC/HAL + 极小 GOROOT Overlay
├── cmd/                        # 【独立子模块 cmd/go.mod，最新 Go】CLI（build/run/test/install/monitor/bind/size/check/explain）
└── targets/                    # 声明式 290+ 嵌入式/Wasm 目标板配置
```

---

## 3. 核心编译流水线

```mermaid
flowchart TD
    A["1. Workspace & ActionGraph\n(Content-Addressed Cache + GOROOT Overlay)"] --> B["2. Frontend (Zero-Fork Upstream)\nOfficial syntax + types2 (go 1.20–1.28)\n+ Side-Table FrontMeta & *layout.Context"]
    B --> C["3. Unified HIR (.llgounified)\nIndexed Sections: Types + Interproc Summaries\n+ Lazy HIR Inline/Generic Templates"]
    C --> D["4. Flat Arena Go-MIR (Single SSA)\n[]Block / []Value (ValueID uint32) + Mem Token\nOn-Demand Monomorph / GCShape Instantiation"]
    D --> E["5. Pure-Go Middle-End Passes\n- Escape / Inliner / Devirt / DeadMethod & ReflectPrune\n- Prove(BCE & NilCheck) / OpenDefer / Intrinsics\n- Loop Strip-Mining Preemption\n- Unified Stackless Coro (try_sync + Frame Fusion)\n- GC Pass (Exact Liveness + WriteBarrier) & ABI Lower"]
    E --> F1["6a. Pure-Go Tier-0 Backend\nDirect ARM64/AMD64/Wasm32 Obj\n(Dev Fast Path + Exact StackMap)"]
    E --> F2["6b. Self-Owned LLVM 22 Backend\nLow-MIR Binary Batch -> 1 CGo/Pkg -> C++20 Shim\n(TBAA / Vectorize / ThinLTO & C+Go LTO / -Oz / 290+ Targets)"]
    F1 --> G["7. Linker & Packaging\n(LLD/ld + Compact PCLNTab + Firmware Packing)"]
    F2 --> G
```

---

## 4. 专题设计索引

- **[前端、Unified HIR 与扁平 Go-MIR 设计](frontend.md)**：淘汰 `x/tools/go/ssa` 双重 IR、官方 `syntax`/`types2` 零侵入同步 + 外部侧表、GOROOT 极致源码复用、Unified HIR 懒解码格式与扁平 Arena Go-MIR 结构。
- **[自研 LLVM 22 后端封装设计](llvm-backend.md)**：淘汰 `github.com/xgo-dev/llvm` 的原因、每包 1 次 CGo 的二进制 Low-MIR 协议、极简 C API + C++20 RAII Shim（`PassBuilder`/`TBAA`/`ThinLTO`/C+Go LTO/低资源 `-Oz`）与未来 Worker 进程演进。
- **[无栈协程、抢占机制与内存管理设计](coro-and-gc.md)**：Go-MIR 统一无栈协程（融合 `llgo#394` 与 `go#321`）、防饿死三级抢占（Strip-Mining + `enterC` P 移交 + 异步兜底）、模块化四引擎 GC 与全精确 vs 混合精确收益定量对比。
- **[C 生态集成与多目标平台设计](c-interop-and-targets.md)**：默认安全包裹（`enterC/exitC`）+ 显式非阻塞快速通道、零开销 `cgo`、Go 1.28 `cgobindings`、Python/JS 互操作以及 Native / WebAssembly（取代 Asyncify）/ Embedded 架构。

---

## 5. 量化性能、体积与编译速度目标

| 指标 | `llgo#394` 基线 | Go 1.27.3 基线 | **LLGo2 目标** | 关键技术支撑 |
| :--- | :--- | :--- | :--- | :--- |
| **`hello` (println) Stripped** | 2.78 MiB | 1.51 MiB | **≤ 250 KB** (`-release`) | 运行时按需裁剪 + 反射表消除 + `-Oz`/LTO |
| **`fmt.Println` Stripped** | ~3.5 MiB | 2.40 MiB | **≤ 700 KB** (`-release`) | RTA + DeadMethod 裁剪 |
| **`net/http` Stripped** | 18.13 MiB | 3.48 MiB | **≤ 3.5 MiB** (`-release`) | MIR 反射/方法表精确裁剪 + 紧凑写屏障桩 |
| **热构建（无改动 / 改 1 行 main）** | 数秒 | 0.15s / 0.67s | **≤ 0.08s / ≤ 0.45s** | Unified HIR 懒解码 + 1-CGo LLVM Shim / Tier-0 直出 |
| **并发原语 & 大规模挂起** | Channel 快 3.8–4.6× | 1.0× | **≥ 3× 领先，100k Park RSS −85%** | Go-MIR 无栈协程 + `try_sync` + 帧融合 + 三级抢占 |
| **HTTP/RPC 服务吞吐 (CPU/req)** | 1.09×–1.30× Go | 1.0× | **≤ 0.90× Go** | `try_sync` + SwissTable Map + 硬件内联 + LLVM TBAA/向量化 |
| **GC STW 停顿 (256 MiB 活堆)** | 0.13 ms | 0.036 ms | **≤ 0.10 ms** | `gogc` 混合写屏障 + 精确协程帧图 + 后台异步标记 |
| **C 调用开销（默认包裹 / 非阻塞叶）** | ~2–3 ns | 33–57 ns (cgo) | **≤ 5 ns / ≤ 2.5 ns** | 零栈切换 `enterC/exitC` + 白名单/`//llgo:nonblocking` + C+Go LTO |

---

## 6. 分阶段路线图（M0 → M6）

| 里程碑 | 范围与交付物 | 独立验收门禁 |
| :--- | :--- | :--- |
| **M0：骨架、标准库复用前端与 HIR/MIR 基础** | 多模块骨架（根 `go 1.20` 零依赖）；零侵入同步官方 `syntax`+`types2`；`directive`/`target`/`layout`/`meta`；`hir`（Unified HIR 编码/懒解码）；`mir` 扁平 Arena 结构、`mir/builder`、`mir/verify`、`driver/diag` | Go 1.20 / 1.24 / 1.27 宿主机全绿；零外部依赖；Go 1.20–1.28 特性矩阵与 `HIR → MIR → Verify` 往返全绿 |
| **M1：自研 LLVM 22 Shim 与最小闭环** | 实现 `backend/llvm`（`wire` 二进制编码器 + C++20 `libllgo2_llvm` Shim）、`backend/abi`、最小 `runtime` 与 `driver` | 编译运行 `hello`、基础语言特性、`//go:linkname C.*`、`//llgo:cdecl`、`structs.HostLayout`，差分测试通过 |
| **M2：GOROOT 标准库复用与 C/Python 生态** | GOROOT 源码复用 + 最小 `runtime/overlay` + `runtimeaudit`、`backend/plan9asm`、完整 `cgo`/Go 1.28 `cgobindings`/`LLGoFiles`/`py.`、Unified HIR 增量缓存 | 核心标准库（`fmt`/`os`/`io`/`bytes`/`strings`/`encoding/json`/`net/http`/`reflect`/`testing`）与 C/Python 用例通过 |
| **M3：Go-MIR 优化与低资源瘦身** | `InterprocEscape`、`Inliner`、`Devirt`、`DeadMethod/ReflectPrune`、`Prove(BCE)`、`OpenDefer`、`IntrinsicMatch`、TBAA 元数据、GCShape 体积模式 | `hello` ≤ 250 KB、`net/http` ≤ 3.5 MiB；计算/字符串/加密基准持平或超越 Go |
| **M4：统一无栈协程、三级抢占与自研 `gogc`** | `mir/coro` 四阶段 + Strip-Mining 抢占、`mir/gcpass`（混合精确 + `-gc-root=precise-shadow`）、`runtime/sched` + `gogc` + SwissTable Map | 并发/网络/GC 基准超越 Go；`GOMAXPROCS=1` 死循环与阻塞 C 调用无饿死；256 MiB STW ≤ 0.10 ms |
| **M5：WebAssembly & Embedded 全目标** | Wasm J32/J64/W32（Go-MIR 无栈协程，无 Asyncify）+ 全精确 `linear-gc`；290+ Embedded targets + `tiny-gc`/`nogc` + SysTick 抢占 + QEMU/烧录/monitor | Wasm 浏览器/WASI 并发与标准库通过；ESP32/ARM/RISC-V QEMU 固件与 RAM/Flash 指标通过 |
| **M6：纯 Go Tier-0 后端与开发者体验** | `backend/tier0`（ARM64/AMD64/Wasm32 直出 + 原生全精确 StackMap + 后台 Tier-1 LLVM）；现代诊断、`llgo2 fix`/`size`/`bench`/`check`/`bind` | 热构建速度超越 `go build`；纯 Go 1.20 库在无 LLVM 环境下可直接编译可执行程序 |

---

## 7. 已确认的核心架构决策（ADR）

1. **ADR-01 单一扁平 Go-MIR（淘汰 `x/tools/go/ssa` 热路径）**：采用 `Frontend → Unified HIR → Flat Arena Go-MIR`，不引入 C++ MLIR，全编译器仅维护一套扁平索引式 SSA，最大化编译速度、优化表达力与 Go 1.20 库可导入性。
2. **ADR-02 前端路线 B（官方 `syntax`/`types2` 薄同步 + 单遍解析 + 显式语义差异表）与目标标准库极致复用**：
   - 编译器自身直接复用 Go 标准库组件；解析与类型检查采用**路线 B**（同步官方 Go 1.28 `syntax` + `types2` 并配极薄 Go 1.20 垫片，Go 1.20 二进制宿主亦可编译 Go 1.28 源码）。
   - **严格单遍解析**：利用 `syntax.Parse` 原生 `PragmaHandler` 在词法/语法单遍扫描中一次性完成全部 `//go:*`/`//llgo:*`/`//export` 强类型解析并挂载至声明节点，严禁后续阶段重复解析。
   - **LLGo 修改/扩展的 Go 语义全部显式收口**：外部侧表 `FrontMeta` + 单一规范 `*layout.Context`（作为 `types2.Config.Sizes`）+ 集中在单一文件 `llgo_hooks.go` 的最小受审钩子（覆盖 7 项语义差异 D1–D7，详见 [frontend.md](frontend.md#23-llgo-扩展与修改过的-go-语义精确清单audited-semantic-deltas)）。
   - 目标侧 95%+ GOROOT 标准库与 `runtime` 闭环子系统直接源码复用并配 `runtimeaudit` 门禁。
3. **ADR-03 自研 LLVM 22 批量 C++20 Shim（取代 `github.com/xgo-dev/llvm`）**：独立子模块 `backend/llvm` 通过紧凑二进制 Low-MIR 协议实现每包 1 次 CGo 调用，原生使用 LLVM 22 C++ `PassBuilder`/TBAA/LTO/`-Oz`，并预留常驻 worker 进程扩展能力。
4. **ADR-04 分目标渐进全精确 GC**：MIR 层统一计算安全点精确活性；Wasm (`linear-gc`) 与 Tier-0 默认 100% 全精确；LLVM 64 位 Native (`gogc`) 默认堆/协程帧/全局全精确 + 浅活跃工作栈保守（零性能/体积损失），同步提供 MIR `-gc-root=precise-shadow` 全精确模式供 32 位目标与 A/B 对比。
5. **ADR-05 C 调用默认安全包裹（Default-Safe Wrap）**：所有普通 C / `cgo` / `cgobindings` 调用默认带轻量 `enterC/exitC`（~4–6 ns，不切栈，阻塞超时由 `sysmon` 移交 P）；仅编译器白名单叶函数或显式 `//llgo:nonblocking` 走 ~2 ns 无包装直调，并配 `-check-nonblocking` 调试防错守卫。
6. **ADR-06 防饿死三级抢占**：可计数大循环采用 Loop Strip-Mining（内层纯净向量化，外层按块检查 `g.preempt` 并借 `try_sync` 按需物化帧）；无界循环/深递归回边检；C 调用靠 `enterC` P 移交；Native 信号/Wasm 时钟/Embedded SysTick 兜底，彻底杜绝饿死。
