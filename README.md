# LLGo2

下一代基于 **Unified HIR + 扁平 Arena Go-MIR** 与**可插拔双层后端（纯 Go Tier-0 + 自研 LLVM 22 C++20 Shim）**的 Go 编译器。

> 状态：**规范与架构定稿，进入 M0 实现阶段**。竞品调研、原有实现复盘与研究分支实测对比见 [doc/research/prior-art.md](doc/research/prior-art.md)。

## 核心架构特性

```text
Go Source (go 1.20–1.28)
  -> Official syntax + types2 (零侵入同步 + 外部侧表 FrontMeta / *layout.Context)
  -> Unified HIR (.llgounified 分节按需懒解码)
  -> Flat Arena Go-MIR (全编译器唯一 SSA，显式 Mem 令牌)
  -> Pluggable Backends: Pure-Go Tier-0  |  Self-Owned LLVM 22 C++20 Shim (1 CGo/pkg)
```

- **Go 1.20–1.28 源码兼容 & 最大化标准库重用**：编译器零侵入同步官方 `syntax`/`types2` 并全量复用 Go 标准库组件；目标侧 95%+ GOROOT 标准库与 `runtime` 闭环子系统直接源码复用。
- **Compiler-as-a-Library（支持 Go 1.20 导入）**：根模块严格锁定 `go 1.20`、零外部依赖、零 CGo、零 LLVM，哪怕用 Go 1.20 宿主机导入也能编译 `go 1.20`–`go 1.28` 目标源码。
- **单一扁平 Arena Go-MIR（淘汰 `x/tools/go/ssa` 热路径）**：Escape、Inliner、Devirt、反射/方法表死代码裁剪、Prove(BCE)、OpenDefer、硬件内联、Loop Strip-Mining 抢占、统一无栈协程与 GC 写屏障全部在单一扁平 SSA 上完成。
- **自研 LLVM 22 批量 C++20 Shim（取代 `github.com/xgo-dev/llvm`）**：每包仅 1 次 CGo 传输紧凑 Low-MIR 二进制流，原生解锁 LLVM 22 `PassBuilder`、TBAA、自动向量化、ThinLTO/C+Go 联合 LTO 与低资源 `-Oz` 优化。
- **统一无栈协程 + 三级防饿死抢占 + 默认安全 C 互操作**：一套状态机通吃 Native M:N、WebAssembly（彻底取代 Binaryen Asyncify）与 Embedded MCU（无 OS 线程）；普通 C 调用默认轻量 `enterC/exitC` 包裹防止饿死，白名单/`//llgo:nonblocking` 保持 ~2 ns 零包装直调。
- **完整保留 LLGo 能力范围**：`//go:linkname`（`C.`/`stdcall.`/`py.`/`llgo.`/`llvm.`）、`//llgo:link`、`//llgo:cdecl`/`//llgo:stdcall`、`structs.HostLayout`、`LLGoPackage`/`LLGoFiles`、经典 `cgo` + Go 1.28 `cgobindings`、`//export`、Plan 9 汇编翻译、`//go:wasmimport`/`//go:wasmexport`，覆盖 Native、WebAssembly（J32/J64/W32）与 290+ Embedded 目标。

## 设计文档（`doc/design/`）

- [完整语言与扩展规范](doc/design/language-spec.md)：Go 1.20–1.28 特性矩阵、全部指令（`//go:*`/`//llgo:*`/`//llgointernal:*`/`//export`）、链接命名空间、`LLGoPackage`/`LLGoFiles`、闭包与布局 ABI、全部 `llgo.*` 内建指令与 `llvm.*` 内联清单。
- [总体架构设计](doc/design/architecture.md)：五维权衡矩阵、多模块布局、编译流水线、量化目标、M0–M6 路线图与核心 ADR。
- [前端、Unified HIR 与扁平 Go-MIR 设计](doc/design/frontend.md)：官方 `syntax`/`types2` 薄同步、严格单遍解析、LLGo 语义差异表、GOROOT 极致复用、Unified HIR 懒解码格式与扁平 Arena Go-MIR。
- [自研 LLVM 22 后端封装设计](doc/design/llvm-backend.md)：1-CGo-per-package 二进制 Low-MIR 协议与极简 C++20 RAII Shim 设计。
- [无栈协程、抢占机制与内存管理设计](doc/design/coro-and-gc.md)：自研 Go-MIR 统一无栈协程、三级防饿死抢占（Strip-Mining）、模块化 GC 与全精确 vs 混合精确收益定量对比。
- [C 生态集成与多目标平台设计](doc/design/c-interop-and-targets.md)：默认安全包裹（`enterC/exitC`）的 C 集成契约、零开销 `cgo`、Go 1.28 `cgobindings`、Python/JS 互操作以及 Native / WebAssembly / Embedded 目标架构。

## 调研与背景分析（`doc/research/`）

- [竞品、官方编译器与研究分支调研分析](doc/research/prior-art.md)：Marmot、`xgo-dev/llgo#3220`、Go `cmd/compile`、`cpunion/llgo#394`、`cpunion/go#321` 与 `github.com/xgo-dev/llvm` 的实测复盘与架构启示。
