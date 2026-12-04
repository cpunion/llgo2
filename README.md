# LLGo2

下一代基于纯 Go 语义中端（Go-MIR）与可插拔后端（纯 Go Tier-0 + LLVM 22）的 Go 编译器。

> 状态：**架构设计与初始化阶段**。目标是在完整保留 LLGo 项目目标、语法特性与生态能力的前提下，融合 [Marmot](https://github.com/Gaurav-Gosain/marmot)、[xgo-dev/llgo#3220](https://github.com/xgo-dev/llgo/pull/3220)、Go 官方编译器（`cmd/compile`）以及无栈协程研究分支（[cpunion/llgo#394](https://github.com/cpunion/llgo/issues/394)、[cpunion/go#321](https://github.com/cpunion/go/issues/321)）的核心工程经验，构建设计优良、专业、可作为 Go 1.20 库导入的新一代编译器。

## 核心定位

```text
LLGo2 := Go (1.20–1.28) × C/C++/Python/Wasm/Embedded 生态 × 纯 Go 语义中端 × 可插拔双层后端
```

- **Go 1.20–1.28 源码与标准库兼容**：支持用户项目在 `go.mod` 中设置 `go 1.20` 至 `go 1.28`，按文件版本精确门控语言语义，源码级复用 Go 官方标准库。
- **Compiler-as-a-Library（支持 Go 1.20 导入）**：根模块严格锁定 `go 1.20`、零 CGo、零外部依赖，提供 1:1 对齐 `go/*` 与 `golang.org/x/tools/go/*` 的分析库，以及可嵌入的纯 Go 编译管线（`syntax`、`types`、`ssa`、`mir`、`exportdata`、`backend/tier0`、`driver`）。
- **纯 Go 高语义中端（Go-MIR）**：将逃逸分析、边界/空指针检查消除（Prove/BCE）、接口去虚化、反射方法表裁剪、开放编码 defer、硬件内联识别、统一无栈协程降级与精确 GC 写屏障全部收口到纯 Go MIR 层。
- **双层可插拔后端**：
  - **Tier-0（纯 Go 直出）**：开发态绕过 LLVM 实现极速增量构建，并支持无 LLVM 环境的纯 Go 库编译。
  - **Tier-1 / Release（LLVM 22 子模块）**：支持后台优化、`-O2`/`-Os`、ThinLTO/Full-LTO（含 C+Go 联合优化）与全平台代码生成。
- **全目标覆盖**：
  - **Native**：Linux / macOS / Windows（MSVC & MinGW），`amd64` / `arm64` / `386`。
  - **WebAssembly**：`js/wasm`、`wasip1/wasm`（J32 / J64 / W32 Profile，Go-MIR 无栈协程取代 Binaryen Asyncify）。
  - **Embedded 裸机/MCU**：ESP32、ARM Cortex-M、RISC-V、AVR 等 290+ 目标板，支持固件格式打包、QEMU 仿真、烧录与串口 `monitor`。
- **完整保留 LLGo 互操作能力**：`//go:linkname`（`C.` / `stdcall.` / `py.` / `llgo.` / `llvm.`）、`//llgo:link`、`//llgo:cdecl` / `//llgo:stdcall`、`structs.HostLayout`、`LLGoPackage` / `LLGoFiles`、经典 `cgo` 与 Go 1.28 `cgobindings`、`//export`、Plan 9 汇编翻译、`//go:wasmimport` / `//go:wasmexport`。

## 规划模块布局

```text
llgo2/
├── go.mod                  # 根库：严格 go 1.20，零外部依赖、零 CGo、零 LLVM
├── syntax/                 # 自包含 Go 1.20–1.28 解析器（纯 Go 1.20 实现）
├── directive/              # //go:*, //llgo:*, //export, //cgo 指令解析
├── target/                 # 统一目标规格（Native / Wasm Profile / Embedded Board）
├── types/                  # 1:1 go/types + Go 1.20–1.28 语义 + LLGo 布局/ABI/CallConv
├── ssa/                    # 1:1 x/tools/go/ssa 稳定源码级 SSA
├── callgraph/              # 1:1 x/tools/go/callgraph & rta
├── exportdata/             # Unified IR 按需懒解码二进制导出格式
├── mir/                    # 纯 Go 语义中端 IR、优化 Pass、无栈协程降级与 GC Pass
├── backend/                # 后端接口、C/Wasm ABI 降级、Plan 9 汇编、目标文件写出、Tier-0
│   └── llvm/               # 独立子模块：LLVM 22 后端（CGo 或常驻 worker）
├── driver/                 # 编译驱动库 API、内容寻址 ActionGraph 缓存、结构化诊断
├── runtime/                # 独立子模块（go 1.20）：模块化调度器、GC 与标准库最小 Overlay
├── cmd/                    # 独立子模块：CLI 工具链（build/run/test/install/monitor/bind/size/...）
├── targets/                # 声明式板级与 Wasm 目标配置
└── doc/design/             # 架构与专题设计文档
```

## 设计文档

- [总体架构设计](doc/design/architecture.md)：多模块边界、Go 1.20 库兼容性、六阶段流水线、Go 1.20–1.28 版本兼容、量化目标、M0–M6 路线图与核心 ADR。
- [前端从零设计方案](doc/design/frontend.md)：纯 Go 1.20 自包含 Go 1.20–1.28 `syntax/`、`directive/`、`target/`、`types/`、`ssa/`、`exportdata/`（Unified IR 懒解码）与结构化诊断设计。
- [无栈协程与内存管理设计](doc/design/coro-and-gc.md)：融合 `cpunion/llgo#394` 与 `cpunion/go#321` 的 Go-MIR 统一无栈协程方案、模块化 GC 架构以及全精确 vs 混合精确 GC 收益对比。
- [C 生态集成与多目标平台设计](doc/design/c-interop-and-targets.md)：默认安全包裹的 C 调用模型、零开销 `cgo`、Go 1.28 `cgobindings`、Python/JS 互操作以及 Native / WebAssembly / Embedded 目标契约。
