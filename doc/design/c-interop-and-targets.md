# C 生态集成与多目标平台专题设计

本文档阐述 `llgo2` 如何完整继承 LLGo 的 C/C++/Python/Wasm/Embedded 生态能力，并融合 Marmot 的零开销直调、C+Go 联合 LTO 与 Go 1.28 `cgobindings` 新标准。

---

## 1. 统一外部互操作模型（`directive` + `types.CallConv` + MIR `ForeignCall`）

所有外部语言与平台调用在前端统一表示为 `types.CallConv` 与 MIR `ForeignCall` / `ForeignExport`，共享单一目标 ABI 降级器（`backend/abi`）：

| 机制 | 源码语法 | 编译与运行机制 | 特性与性能 |
| :--- | :--- | :--- | :--- |
| **LLGo 原生符号绑定** | `//go:linkname f C.foo` / `stdcall.bar`、`//llgo:link`、`//llgo:cdecl` / `//llgo:stdcall`、`structs.HostLayout`、`LLGoFiles` | 按目标原生 C ABI（System V / AAPCS64 / Win64 / Win32 stdcall / Wasm ILP32-LP64）直出调用 | **~2 ns 零开销原生直调**；`-release` 下支持将 `LLGoFiles`/C bitcode 与 Go MIR 联合 LTO 内联 |
| **经典 `cgo` 兼容** | `import "C"`、`#cgo`、`//export` | 保留完整 C 头文件与宏预处理指纹缓存（depfile 追踪传递头文件）；**抛弃官方 `cgocall` 栈切换蹦床**，将 C 函数直接编译为原生 `ForeignCall` | 现有 `cgo` 包零修改构建，调用性能提升 **15×–25×**；`//export` 与带 body 的 `C.`/`stdcall.` 自动生成外来线程/GC 边界守卫 |
| **Go 1.28 `cgobindings`** | `CGO_ENABLED=bindings` 与绑定指令 | 既支持通过 `backend/plan9asm` 兼容标准 trampoline，又可在 MIR 层直接将绑定声明降级为 `ForeignCall`（跳过冗余汇编蹦床） | 原生支持 Go 1.28 无 C 编译器绑定模式 |
| **Python / 内建 / LLVM 内联** | `const LLGoPackage = "py.math"` + `py.*`；`llgo.*`（如 `c.Str`）；`llvm.*` | `py.` 在 MIR 层降级为延迟缓存的 CPython C-API 调用；`llgo.*` / `llvm.*` 映射为编译期常量或受检内联指令 | 100% 兼容 `llpyg`、`github.com/goplus/lib` 与 `llarhub` 生态 |
| **WebAssembly 宿主边界** | `//go:wasmimport`、`//go:wasmexport` | 按 Wasm ABI 降级，并在 Memory32 下执行严格的高 32 位清零与边界检查 | 100% 兼容 Go 标准 Wasm 宿主契约 |

### 1.1 阻塞 C 调用与无栈协程的协同（开放讨论点）

在 M:N 无栈协程调度下，区分两类 C 调用以兼顾极致性能与调度公平性：
- **快速非阻塞 C 调用**（数学/内存/字符串叶函数、带 `//llgo:nonblocking` 或 `//llgo:nosplit` 标注的函数）：直接在当前 M 的原生栈上零包装直调（**~2 ns**）。
- **可能阻塞或回调 Go 的 C 调用**（如 `sqlite3_step`、阻塞文件/网络库、带回调的 `qsort`）：
  - 调用前执行极轻量 `enterC()`（原子标记 M 进入外部态，不切栈，开销约 3–5 ns）；
  - 若调用时间超过 `sysmon` 阈值（如 20 µs），调度器自动将 P 移交其他工作线程，避免阻塞 C 调用饿死同线程上的其他协程；
  - 从 C 线程回调 Go（`//export` / `C.` 导出函数）时，自动检查并挂载轻量临时 G/线程上下文，保证 GC 根扫描安全。
- **Go 指针传递给 C**：由于默认 `gogc` / `linear-gc` / `tiny-gc` 均为**非移动式 GC**，对象地址在存活期内固定不变；配合活跃栈保守扫描与 `runtime.Pinner`，兼顾 C 互操作简洁性与安全性，并可选开启 `cgocheck` 指针传递校验。

### 1.2 自动化绑定工具
- 在 `cmd/llgo` 集成 `llgo bind`（对接/兼容 `llcppg` 生态），支持从 C/C++ 头文件生成符合 `//go:linkname` + `//llgo:cdecl` + `structs.HostLayout` 的 Go 绑定包。

---

## 2. 多目标平台统一架构（`target.Spec`）

所有平台差异集中收敛到单一不可变结构 `target.Spec`（决定 `*types.Context` 布局、`backend/abi` 规则、默认 GC/调度器、链接器驱动与输出固件格式），杜绝目标分支散落在前端和各优化 Pass 中。

### 2.1 Native 平台
- **支持矩阵**：Linux (`amd64`/`arm64`)、macOS (`arm64`/`amd64`)、Windows (`amd64`/`arm64`/`386`，同时支持 MSVC 与 MinGW ABI 及 `stdcall.`)。
- **链接与调试**：系统链接器 / LLVM LLD + 持久化 ThinLTO 缓存 + 紧凑嵌入式 `pclntab` + 完整 DWARF 调试信息 + 确定性可复现归档路径。

### 2.2 WebAssembly 平台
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
  - `//llgo:cdecl` 结构体在 Memory32 上保持 4 字节原生指针布局，与普通 Go 结构体 8 字节存储清晰隔离，由 `*types.Context` 统一描述。

### 2.3 Embedded 裸机 / MCU 平台
- 完整兼容现有 `targets/` 下的 294+ 板级与芯片配置（ESP32 / ESP32-C3 / RP2040 / STM32 / nRF52 / Cortex-M / RISC-V / AVR 等）。
- 运行时分层：`runtime/hal` 抽象 UART / 时钟 / 中断 / 堆区间，默认组合 **Go-MIR 无栈协程 + `tiny-gc`（或 `nogc`）**，让并发 Go 程序在极小 SRAM 下稳定运行。
- 完整工具链体验：`llgo build/run/test/install/monitor`，支持 `-target`、`-obin` / `-ohex` / `-oimg` / `-ouf2` / `-ozip`、`-emulator`（自动缓存校验版 QEMU）、`-port` / `-baudrate` 与串口 panic ELF 符号还原。
