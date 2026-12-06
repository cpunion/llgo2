# LLGo2

下一代基于 **Unified HIR + 扁平 Arena Go-MIR** 与**可插拔双层后端（纯 Go Tier-0 + 自研 LLVM 22 C++20 Shim）**的 Go 编译器。

> 当前状态：**M22 完成（darwin/arm64 & linux/amd64/arm64 交叉编译 + Wasm32 + Embedded MCU）**。
> - **GOROOT 1.27.4 全量测试集（`-directive-mode coverage`）**：**2,292 / 2,292 = 100.00%**（`0` fail、`0` xfail、`113` not-applicable）
> - **多编译器基准（`darwin/arm64` vs `go 1.27.4` / `llgo` / `tinygo 0.39`）**：8/8 冷编译、5/5 核心运行时、5/6 Plan 9 加密/哈希工作负载与高竞争 `RWMutex`+Map（**1.39×**）全面领先 `go 1.27.4`；`println`/`fmt-literal` 裁剪体积低至 **50.0 KB**（小于 TinyGo `69.1 KB`），未改动 GOROOT `net/http` + `encoding/json` 仅 **1.40 MB**（`go` 的 32.6%）；默认安全 `import "C"` 低至 **1.77 ns/call**（比 `go` CGo 快 **9.3×**）；Go 1.27 `simd/archsimd` 安全切片 FMA 点积比 `go` 快 **1.91×**（指针数组模式 **13.60 ms** 超过 `clang -O2` NEON）。完整数据见 [doc/benchmarks/m22-darwin-arm64.md](doc/benchmarks/m22-darwin-arm64.md)。

## 快速开始

前置依赖：Go 1.27+（或 Go 1.20 导入根模块库）与 LLVM 22（如 macOS `brew install llvm@22`）。

```bash
# 构建 llgo2 CLI（仅 cmd/ 与 backend/llvm/ 依赖 LLVM 22）
(cd cmd && go build -o ../llgo2 ./llgo2)
export LLGO2_ROOT="$PWD"

# 运行 / 编译 / 测试 Go 包或单文件
./llgo2 run -O 2 ./examples/http-json-server
./llgo2 build -O z -o /tmp/app ./examples/http-json-server
./llgo2 test -O 2 ./path/to/pkg

# 跨目标生成目标文件（Wasm32 / Cortex-M4 / ESP32-C3）
./llgo2 obj -target wasi      -O 2 -o /tmp/demo.o ./examples/wasm-coro-maps/main.go
./llgo2 obj -target cortex-m4 -O z -o /tmp/m4.o   ./examples/embedded-mcu-coro/main.go
```

更多完整可运行示例（零开销 CGo、Go 1.27 `simd/archsimd`、Wasm32 无栈协程+Map、原生 `net/http`+JSON、嵌入式 MCU、嵌入 Python 3 C-API）见 [examples/README.md](examples/README.md)。

## 核心架构特性

```text
Go Source (go 1.20–1.28)
  -> Official syntax + types2 (零侵入同步 + 外部侧表 FrontMeta / *layout.Context)
  -> Unified HIR (.llgounified 分节按需懒解码 + 二进制类型导出缓存 L2BX02)
  -> Flat Arena Go-MIR (全编译器唯一 SSA，显式 Mem 令牌)
  -> Pluggable Backends: Pure-Go Tier-0  |  Self-Owned LLVM 22 C++20 Shim (1 CGo/pkg)
```

- **最大化标准库与运行时源码复用**：前端直接同步官方 `syntax` / `types2`；目标侧直接编译未改动的 GOROOT `internal/runtime/maps`（SwissTable）、`runtime/{alg,complex,float,utf8}.go`、`internal/chacha8rand`、`internal/bytealg`、`crypto/*`、`hash/crc32`、`math/big` + Plan 9 汇编（通过独立纯 Go 库 [`github.com/cpunion/p9ir`](https://github.com/cpunion/p9ir) 直译为原生 LLVM 硬件指令/内建函数）、`net/http`、`encoding/json`、`reflect`、`testing/synctest` 等标准库。
- **Compiler-as-a-Library（根模块严格锁定 Go 1.20）**：根 `go.mod` 纯 Go、零 CGo、零 LLVM（仅依赖纯 Go [`github.com/cpunion/p9ir`](https://github.com/cpunion/p9ir)），可被 Go 1.20+ 项目直接导入；LLVM 22 C++20 封装隔离在 `backend/llvm` 与 `cmd/` 子模块。
- **单一扁平 Arena Go-MIR**：逃逸分析、跨包内联、去虚化、静态反射特化（缓存合成包 `llgo2/internal/specrt`）、Prove/SIMD 切片 BCE、OpenDefer、Loop Strip-Mining 抢占、统一无栈协程与原生 LLVM 原子 IR 全部在同一扁平 SSA 上完成。
- **按需裁剪与极速构建**：17 个内聚 C 运行时编译单元并行编译归档（`libllgo2_rt.a`）+ 纯 Go Mach-O/ELF 每包 `.pcln4.o` 死代码剔除 + 自动加盐 `ActionID` 增量缓存 + 全程序可达性分析缓存。
- **ADR-02 / ADR-09 零开销系统级能力**：Darwin/Linux arm64/x86_64 原生 Itanium DWARF EH（零 `setjmp`）；默认 `import "C"` 内联 Per-M TLS 区域合并 + `sysmon` 懒 Detach-M（~1.7 ns/call 且阻塞 C 不饿死 P），`//llgo:nonblocking` 达 ~1.5 ns/call（与 `clang -O2` 持平）。
- **统一无栈协程通吃三端**：同一 Go-MIR 状态机覆盖 Native M:N 调度、WebAssembly（无需 Binaryen Asyncify）与 Cortex-M4 / ESP32-C3 嵌入式 MCU。

## 基准概览（`darwin/arm64`）

| 指标 | Workload | `go 1.27.4` | `llgo` | `tinygo 0.39` | **`llgo2`** |
|---|---|---:|---:|---:|---:|
| **裁剪体积** | `fmt-literal` | 1550.5 KB | 1025.8 KB | 135.5 KB | **50.0 KB** (`-O2`) |
| **裁剪体积** | `json-struct` | 2436.2 KB | 2256.9 KB | 281.7 KB | **86.5 KB** (`-O2`) |
| **裁剪体积** | `http-json` | 4383.5 KB | 6733.6 KB | 346.8 KB\* | **1428.8 KB** (`-Oz`) |
| **冷编译** | `json-struct` | 1851 ms | 11834 ms | 3296 ms | **439 ms** (`-Oz`) |
| **增量热编译** | `json-struct` | 113 ms | 2893 ms | 1508 ms | **90 ms** (`-Oz`) |
| **运行时** | `compute-100m` | 53.2 ms | 48.1 ms | 53.2 ms | **28.0 ms** (`1.90×`) |
| **运行时** | `pingpong-50k` | 12.2 ms | 260.1 ms | 229.5 ms | **5.7 ms** (`2.14×`) |
| **运行时** | `binary-100k` | 17.5 ms | 35.6 ms | 47.2 ms | **4.7 ms** (`3.72×`) |
| **Plan 9 加密** | `AES-128-GCM` (32 MiB) | 3.79 ms | — | — | **3.31 ms** (`1.15×`, 9.67 GB/s) |
| **CGo 开销** | 20M 次调用 | 16.53 ns/call | — | — | **1.77 ns/call** (默认) / **1.76 ns/call** (`nonblocking`) |
| **SIMD FMA** | 163.84M FMAs (安全切片 / 指针) | 29.63 / 14.26 ms | — | — | **15.55 ms** (`1.91×`) / **13.60 ms** |
| **高竞争并发** | 256G `RWMutex`+Map | 1188.9 ms | — | — | **854.7 ms** (`1.39×`) |

复现全部基准（支持 `-suite=core,cgo,simd,contention,all`）：

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=cgo,simd,contention
```

## 验证与测试分层

```bash
# 1. 根模块 Go 1.20 纯 Go / 零 CGo / 零 LLVM 合同检查
GOWORK=off CGO_ENABLED=0 go1.20 list -m all && GOWORK=off CGO_ENABLED=0 go1.20 vet ./... && GOWORK=off CGO_ENABLED=0 go1.20 test -count=1 ./...

# 2. LLVM 22 后端与 CLI 全量测试
go test -count=1 ./backend/llvm ./cmd/llgo2

# 3. 上游 GOROOT 1.27 集成测试与全量 coverage 扫描
cd test && GOWORK=off go test -count=1 -skip '^TestGoRootRunCases$' ./goroot/...
```

## 设计与调研文档

- [doc/benchmarks/m22-darwin-arm64.md](doc/benchmarks/m22-darwin-arm64.md)：M22 多编译器完整实测报告（体积 / 冷热编译 / 运行时 / CGo / SIMD / 高竞争）
- [doc/design/architecture.md](doc/design/architecture.md)：总体架构、模块分层、编译流水线与核心 ADR
- [doc/design/language-spec.md](doc/design/language-spec.md)：Go 1.20–1.28 语言支持与扩展指令规范
- [doc/design/frontend.md](doc/design/frontend.md)：前端同步、Unified HIR 与扁平 Go-MIR 设计
- [doc/design/llvm-backend.md](doc/design/llvm-backend.md)：自研 LLVM 22 批量 C++20 Shim 设计
- [doc/design/coro-and-gc.md](doc/design/coro-and-gc.md)：统一无栈协程、抢占机制与内存管理
- [doc/design/c-interop-and-targets.md](doc/design/c-interop-and-targets.md)：ADR-09 C/CGo 零开销互操作与多目标平台架构
- [doc/design/discussion-log.md](doc/design/discussion-log.md)：开发与架构演进记录
- [doc/research/prior-art.md](doc/research/prior-art.md)：竞品、官方编译器与研究分支调研分析
