# C 生态集成与多目标平台专题设计

本文档阐述 `llgo2` 如何完整继承 LLGo 的 C/C++/Python/Wasm/Embedded 生态能力，确立**默认安全包裹（Default-Safe Wrap）**的 C 调用契约，并融合 Marmot 的零开销直调、C+Go 联合 LTO 与 Go 1.28 `cgobindings` 新标准。

---

## 1. 统一外部互操作模型（`directive` + `types.CallConv` + MIR `ForeignCall`）

所有外部语言与平台调用在前端统一表示为 `types.CallConv` 与 MIR `ForeignCall` / `ForeignExport`，共享单一目标 ABI 降级器（`backend/abi`）：

| 机制 | 源码语法 | 编译与运行机制 | 特性与性能 |
| :--- | :--- | :--- | :--- |
| **LLGo 原生符号绑定** | `//go:linkname f C.foo` / `stdcall.bar`、`//llgo:link`、`//llgo:cdecl` / `//llgo:stdcall`、`structs.HostLayout`、`LLGoFiles` | 按目标原生 C ABI（System V / AAPCS64 / Win64 / Win32 stdcall / Wasm ILP32-LP64）直接调用，**不切栈** | 普通 C 调用默认带轻量 `enterC/exitC`（~4–6 ns）；叶函数/白名单/`//llgo:nonblocking` 为 **~2 ns 零包装直调**；`-release` 支持 `LLGoFiles`/C bitcode 与 Go MIR 联合 LTO |
| **经典 `cgo` 兼容** | `import "C"`、`#cgo`、`//export` | 保留完整 C 头文件与宏预处理指纹缓存（depfile 追踪传递头文件）；**抛弃官方 `cgocall` 栈切换蹦床**，将 C 函数直接编译为原生 `ForeignCall` | 现有 `cgo` 包零修改构建，调用速度相对官方 Go cgo（33–57 ns）提升 **6×–20×**；`//export` 与带 body 的 `C.`/`stdcall.` 自动生成外来线程/GC 边界守卫 |
| **Go 1.28 `cgobindings`** | `CGO_ENABLED=bindings` 与绑定指令 | 既支持通过 `backend/plan9asm` 兼容标准 trampoline，又可在 MIR 层直接将绑定声明降级为 `ForeignCall`（跳过冗余汇编蹦床） | 原生支持 Go 1.28 无 C 编译器绑定模式 |
| **Python / 内建 / LLVM 内联** | `const LLGoPackage = "py.math"` + `py.*`；`llgo.*`（如 `c.Str`）；`llvm.*` | `py.` 在 MIR 层降级为延迟缓存的 CPython C-API 调用；`llgo.*` / `llvm.*` 映射为编译期常量或受检内联指令 | 100% 兼容 `llpyg`、`github.com/goplus/lib` 与 `llarhub` 生态 |
| **WebAssembly 宿主边界** | `//go:wasmimport`、`//go:wasmexport` | 按 Wasm ABI 降级，并在 Memory32 下执行严格的高 32 位清零与边界检查 | 100% 兼容 Go 标准 Wasm 宿主契约 |

---

## 2. 已确立策略：默认安全包裹（Default-Safe Wrap）与显式快速通道

为防止用户在编写普通 C 绑定或使用第三方 `cgo` 库时因忘记标注阻塞属性而导致同线程协程饿死、GC STW 卡死或死锁，`llgo2` 确立**安全优先、按需放开**的两级 C 调用模型：

### 2.1 两级调用机制

1. **默认路径：轻量 `enterC()` / `exitC()` 安全包裹（约 4–6 ns，零栈切换）**
   - 适用于所有未显式声明为非阻塞的 `C.`、`stdcall.`、`cgo`、`cgobindings` 调用。
   - **执行流程**：
     - 进入 C 前：`enterC()` 以单次轻量原子写将当前工作线程 M 的状态标记为 `mInForeign` 并记录当前栈顶水位（用于 GC 安全扫描），**完全不切换 OS 栈**。
     - 若 C 函数很快返回（绝大多数情况）：`exitC()` 原子恢复 `mRunning`，若未发生 P 剥夺则直接继续执行，全程无锁、无上下文切换。
     - 若 C 函数长时间阻塞（如 `sqlite3_step`、阻塞 I/O、推理计算、C 锁等待）：后台 `sysmon`（阈值如 20 µs）或 STW 发起方自动将 P 从该 M 剥离移交给其他空闲/新工作线程，**既不阻塞其他协程调度，也不阻塞 GC STW**！
     - 返回时若 P 已被剥离：`exitC()` 走慢路径将当前协程重新挂回全局队列并释放多余 M。
2. **零开销直调快路径（约 2 ns，免除 `enterC/exitC`）**
   - 仅在以下两种受控场景启用，确保绝不因用户疏忽导致误用：
     1. **编译器内建白名单（Compiler-Proven Leaf Set）**：标准 C 数学/内存/字符串纯叶函数（`sqrt`/`sin`/`cos`/`memcpy`/`memmove`/`memset`/`memcmp`/`strlen` 等已知绝不阻塞、绝不回调 Go 的符号）。
     2. **显式绑定作者声明**：使用 `//llgo:nonblocking`（或 `//llgo:nosplit`）标注的绑定声明（主要供 `github.com/goplus/lib` 等经过审计的基础库维护者使用）。
   - **调试期防错守卫**：支持 `-check-nonblocking` 调试模式，在开发/CI 测试时监控被标注为 `//llgo:nonblocking` 的调用，一旦发现其阻塞超过阈值（如 1 ms）或意外回调进入 Go 运行时，立即输出清晰诊断告警。

### 2.2 C→Go 回调与指针安全边界
- **C 回调 Go（`//export` 及带函数体的 `//go:linkname f C.foo` / `stdcall.foo`）**：
  - 入口自动检查 TLS 是否已绑定当前运行时工作线程：
    - 若从同一 Go 线程同步回调（如 `qsort` 比较器）：快速重入当前 G 上下文；
    - 若从纯外部 C 线程（如音频/GUI/libuv/Python 线程）回调：自动借用轻量外部线程上下文登记到调度器与 GC 根集合，返回时清理。
- **Go 指针传递给 C**：
  - 配合非移动式 `gogc`/`linear-gc`/`tiny-gc`，对象物理地址永不移动；
  - `enterC()` 记录的栈水位 + `runtime.Pinner` 确保 C 调用期间指针存活不被误回收；
  - 支持可选 `cgocheck` 指针传递规则校验（兼容官方 Go `GODEBUG=cgocheck=1/2`）。

### 2.3 自动化绑定工具
- 在 `cmd/llgo` 集成 `llgo bind`（对齐/兼容 `llcppg` 生态），支持从 C/C++ 头文件自动生成符合 `//go:linkname` + `//llgo:cdecl` + `structs.HostLayout` 规范的 Go 绑定包。

---

## 3. 多目标平台统一架构（`target.Spec`）

所有平台差异集中收敛到单一不可变结构 `target.Spec`，杜绝目标分支散落在前端和各优化 Pass 中。

### 3.1 Native 平台
- **支持矩阵**：Linux (`amd64`/`arm64`)、macOS (`arm64`/`amd64`)、Windows (`amd64`/`arm64`/`386`，同时支持 MSVC 与 MinGW ABI 及 `stdcall.`)。
- **链接与调试**：系统链接器 / LLVM LLD + 持久化 ThinLTO 缓存 + 紧凑嵌入式 `pclntab` + 完整 DWARF 调试信息 + 确定性可复现归档路径。

### 3.2 WebAssembly 平台
继承 LLGo `doc/wasm-proposal.md` 的 **Memory ABI × Host ABI** 正交 Profile 模型：

```text
Shared Go Source & 64-bit Go Data Model (int/uint/uintptr/Go-ptr = 8B)
├── Memory32 (i32 物理地址 + ILP32 C ABI，typed slice/string 加载自动清零高 32 位)
│   ├── J32: JavaScript (GoJS Provider / Emscripten Provider)
│   └── W32: WASI Preview 1 (单线程事件循环 / WASI Threads)
└── Memory64 (i64 物理地址 + LP64 C ABI)
    └── J64: JavaScript (Emscripten Provider)
```

- **核心升级**：全面以 **Go-MIR 无栈协程** 替代 Binaryen Asyncify：
  - 消除全函数 Asyncify 插桩带来的体积翻倍、性能损耗与 DWARF 行号破坏；
  - `//llgo:cdecl` 结构体在 Memory32 上保持 4 字节原生指针布局，与普通 Go 结构体 8 字节存储清晰隔离，由 `*types.Context` 统一描述；
  - 配合 MIR 精确影子根栈与 `linear-gc`，实现 **100% 全精确 Wasm GC**，并通过外层循环安全点支持防卡死时间片抢占。

### 3.3 Embedded 裸机 / MCU 平台
- 完整兼容现有 `targets/` 下的 294+ 板级与芯片配置（ESP32 / ESP32-C3 / RP2040 / STM32 / nRF52 / Cortex-M / RISC-V / AVR 等）。
- 运行时分层：`runtime/hal` 抽象 UART / 时钟 / 中断 / 堆区间，默认组合 **Go-MIR 无栈协程 + `tiny-gc`（或 `nogc`）+ SysTick 中断抢占**，让并发 Go 程序在极小 SRAM 下公平稳定运行。
- 完整工具链体验：`llgo build/run/test/install/monitor`，支持 `-target`、`-obin` / `-ohex` / `-oimg` / `-ouf2` / `-ozip`、`-emulator`（自动缓存校验版 QEMU）、`-port` / `-baudrate` 与串口 panic ELF 符号还原。
