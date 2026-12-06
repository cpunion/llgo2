# LLGo2

下一代基于 **Unified HIR + 扁平 Arena Go-MIR** 与**可插拔双层后端（纯 Go Tier-0 + 自研 LLVM 22 C++20 Shim）**的 Go 编译器。

> 当前状态：**M24 完成（并发多核三色混合写屏障 GC 亚毫秒 STW + 动态 SRAM 嵌入式堆/纯 Go 固件打包 + 零 `emcc` `gojs`/WASI 扩展 + 进程内 LLVM 22 C+Go 联合 ThinLTO 与大包并行 CGU 分片）**。
> - **GOROOT 1.27.4 全量测试集（`-directive-mode coverage`）**：**2,292 / 2,292 = 100.00%**（`0` fail、`0` xfail、`113` not-applicable）；**多版本 GOROOT 矩阵（Go 1.22–1.27）**：**6 / 6 PASS**（零 `GOROOT` 源码补丁）。
> - **多编译器与跨端基准（`darwin/arm64` + `wasmtime` + Node.js v24 + `QEMU Cortex-M4/RV32`）**：**8/8 冷编译全胜 `go 1.27.4`**（`http-json` **2698 ms** vs `go` `3047 ms`）、**8/8 增量热编译全胜**（`http-json -Oz` **152 ms** vs `go` `184 ms`）、**5/5 核心运行时全胜**；**Native GC** 支持多核并发三色标记+混合写屏障（96–256 MiB 活堆单次 STW **< 1 ms**，`gc-frag-100m` **8.1 ms** 持平 Go，`gc-multicore-4p` **14.9 ms** 比 `go` 快 **1.71×**、比 `llgo` 快 **7.45×**）；**C+Go 联合 ThinLTO（`-lto`）** 支持跨语言直接内联 C 函数进 Go 热循环（20M 次调用 **1.72 ns/call** 持平 `clang -O2`）；**Wasm32/WASI** **5/5 体积与速度双胜 TinyGo 与 Go**（`1.6–17.2 KB`，`wasm-gc-reclaim-16m` **4.8–5.1 ms**，零 Binaryen/Asyncify）并内置零 `emcc` `-target gojs`（`11.8 KB`）；**嵌入式 MCU** 静态 `.bss` 降至 **80 B–3.0 KB**（`GCTiny` 动态 SRAM 切分，ESP32-C3 Flash **4.6 KB** / RAM **3.0 KB** 双胜 TinyGo）并内置纯 Go `.bin`/`.hex`/`.uf2`/ESP32 `0xE9`+SHA-256 固件打包。完整数据见 [doc/benchmarks/m22-darwin-arm64.md](doc/benchmarks/m22-darwin-arm64.md)。

## 快速开始

前置依赖：Go 1.27+（或 Go 1.20 导入根模块库）与 LLVM 22（如 macOS `brew install llvm@22`）。

```bash
# 构建 llgo2 CLI（仅 cmd/ 与 backend/llvm/ 依赖 LLVM 22）
(cd cmd && go build -o ../llgo2 ./llgo2)
export LLGO2_ROOT="$PWD"

# 运行 / 编译 / 测试 Go 包或单文件（支持 -lto 进程内 LLVM 22 C+Go 联合 ThinLTO）
./llgo2 run -O 2 ./examples/http-json-server
./llgo2 build -O 2 -lto -o /tmp/app_lto ./examples/cgo-zero-overhead
./llgo2 build -O z -o /tmp/app ./examples/http-json-server
./llgo2 test -O 2 ./path/to/pkg

# 跨目标端到端编译、固件打包与仿真运行（Wasm W32/gojs/J32/J64、ARM Cortex-M4、RISC-V ESP32-C3/C6、自定义 JSON 板卡）
./llgo2 build -target wasi                -O z -o /tmp/app.wasm ./examples/wasm-coro-maps/main.go
./llgo2 run   -target gojs                -O z ./examples/wasm-coro-maps/main.go
./llgo2 run   -target emscripten          -O 2 ./examples/wasm-coro-maps/main.go
./llgo2 run   -target emscripten-memory64 -O 2 ./examples/wasm-coro-maps/main.go
./llgo2 build -target cortex-m4           -O z -ouf2 /tmp/fw.uf2 -ohex /tmp/fw.hex ./examples/embedded-mcu-coro/main.go
./llgo2 build -target esp32c3             -O z -o /tmp/app.bin -oimg /tmp/flash.img ./examples/embedded-mcu-coro/main.go
./llgo2 run   -target esp32c3             -O z ./examples/embedded-mcu-coro/main.go
LLGO2_TARGETS_DIR=/path/to/llgo/targets ./llgo2 build -target feather-stm32f405 -O z -o /tmp/fw.elf ./main.go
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
- **按需裁剪与极速构建**：17 个内聚 C 运行时编译单元并行编译归档（`libllgo2_rt.a`）+ 纯 Go Mach-O/ELF 每包 `.pcln4.o` 死代码剔除 + 自动加盐 `ActionID` 增量缓存 + 全程序可达性分析缓存 + 大包并行 CGU 分片（`driver/cgu_shard.go`）+ 128B 大返回值 `sret`/元组加载消除。
- **ADR-02 / ADR-09 零开销系统级能力与 C+Go 联合 ThinLTO**：Darwin/Linux arm64/x86_64 原生 Itanium DWARF EH（零 `setjmp`）；默认 `import "C"` 内联 Per-M TLS 区域合并 + `sysmon` 懒 Detach-M（~1.76 ns/call 且阻塞 C 不饿死 P），`//llgo:nonblocking` 与 `-lto` 进程内 LLVM 22 ThinLTO（`llvm::lto::LTO` + `llvm::localCache`，自动对齐 Go/C 目标特性实现跨语言直接内联）达 `1.72 ns/call`（与 `clang -O2` 持平，比官方 Go CGo 快 `9.6×`）。
- **统一无栈协程 + 三端分层精确 GC + 纯 Go 固件打包与板卡兼容**：同一 Go-MIR 状态机覆盖 Native（8 KiB Span + O(1) 三级基数页表 + 无锁 Per-Thread `mcache` + 8 MiB 大块缓存 + 多核并行并发三色混合写屏障 GC 亚毫秒 STW）、Wasm 四正交 Profile（`wasi` 扩展系统调用 + 零 `emcc`/零 Binaryen `gojs` + `emscripten` + `emscripten-memory64`，支持 `//go:wasmimport`/`//go:wasmexport`、`GCLinear` 精确根栈、零 Asyncify）与嵌入式 MCU（动态 SRAM `GCTiny`/`GCNoGC`、纯 Go `.bin`/`.hex`/`.uf2`/ESP32 `0xE9`+SHA-256 固件打包、兼容 TinyGo/`llgo/targets/*.json` 多继承板卡配置、Layer-1 上游 LLVM 22 + `ld.lld` / Layer-2 Xtensa LLVM 22 IR 交接）。
- **多版本 GOROOT 零补丁兼容（Go 1.22–1.27+）**：通过 `driver/overlays/runtime/compat/` 版本化薄契约桥接与后端版本感知 `abi.MapType` / `KindDirectIface` 生成，无需对 `GOROOT` 打任何源码补丁即可兼容 Go 1.22 至 1.27 全部标准库。

## 基准概览（`darwin/arm64` + `wasmtime` + `QEMU MCU`，含 `llgo#3254` & `marmot 08f5cfb`）

| 指标 | Workload | `go 1.27.4` | `llgo` | `llgo-3254` | `tinygo 0.39` | `marmot` | **`llgo2` (M24)** |
|---|---|---:|---:|---:|---:|---:|---:|
| **裁剪体积** | `fmt-literal` | 1550.5 KB | 1025.8 KB | 897.3 KB | 135.5 KB | 1056.5 KB | **50.0 KB** (`-O2`, 17.9× 小于 llgo-3254) |
| **裁剪体积** | `json-struct` | 2436.2 KB | 2256.9 KB | 2171.5 KB | 281.7 KB | 1719.7 KB | **103.1 KB** (`-O2`, 21.1× 小于 llgo-3254) |
| **裁剪体积** | `http-json` | 4383.5 KB | 6733.6 KB | 6549.8 KB | 346.8 KB\* | 5846.0 KB | **1510.4 KB** (`-Oz`, 4.34× 小于 llgo-3254) |
| **冷构建** | `json-struct` / `http-json` | 2493 / 4280 ms | 13991 / 31829 ms | 10238 / 20104 ms | 3854 / 12640 ms | 1291 / 2491 ms | **674 / 3545 ms** (`5.7–15.2×` 快于 llgo-3254) |
| **增量热编译** | `json-struct` / `http-json` | 154 / 205 ms | 3447 / 7027 ms | 1038 / 1516 ms | 1753 / 5150 ms | 408 / 1366 ms | **110 / 244 ms** (`6.2–9.4×` 快于 llgo-3254) |
| **核心运行时** | `compute-100m` | 52.3 ms | 48.0 ms | 47.6 ms | 50.3 ms | 62.0 ms | **27.8 ms** (`1.71×` llgo-3254 / `2.23×` marmot) |
| **核心运行时** | `pingpong-50k` | 12.9 ms | 323.7 ms | 55.4 ms | 251.3 ms | 17.6 ms | **8.8 ms** (`6.30×` llgo-3254 / `2.00×` marmot) |
| **核心运行时** | `json-5k` / `binary-100k` | 8.7 / 17.5 ms | 18.4 / 35.6 ms | 13.7 / 32.2 ms | 14.5 / 46.5 ms | 10.1 / 24.5 ms | **5.0 / 5.1 ms** (`2.74× / 6.31×` llgo-3254) |
| **Native GC** | `gc-live-500k` (500k+5×GC) | 20.0 ms / 38.1 MB | 60.1 ms / 36.0 MB | 42.1 ms / 32.2 MB | 38.5 ms / 29.5 MB | 22.6 ms / 32.4 MB | **17.9 ms / 31.4 MB** (`2.35×` llgo-3254，亚毫秒 STW) |
| **Native GC** | `gc-multicore-4p` (4P 2M) | 23.3 ms | 157.3 ms | 85.8 ms | 209.8 ms | 6.6 ms\* | **17.3 ms** (`4.96×` llgo-3254 / `1.35×` Go) |
| **高竞争锁** | `RWMutex` + Map (256G) | 1225.2 ms | — | 1208.8 ms | — | 3167.3 ms | **1213.1 ms** (持平 llgo-3254，`2.61×` marmot) |
| **Wasm32 体积** | `wasm-println` / `coro` / `gc-16m` | 1833 / 1835 / 1838 KB | — | — | 16.9 / 20.7 / 18.1 KB | — | **1.9 / 14.3 / 12.2 KB** (零 Asyncify) |
| **Wasm32 运行** | `wasm-coro` / `gc-16m` | 30.1 / 13.9 ms | — | — | 7.0 / 5.0 ms | — | **5.3 / 4.8 ms** (5/5 大小+速度双胜) |
| **嵌入式 Flash/RAM** | Cortex-M4 `println` / `gc-256k` | — | — | — | 10.8/2.0 · 10.9/2.0 KB | — | **900 B/128 B · 4.0/3.0 KB** |
| **嵌入式 Flash/RAM** | ESP32-C3 `println` / `gc-256k` | — | — | — | 8.6/4.1 · 8.8/4.2 KB | — | **1000 B/1.1 KB · 4.6/3.0 KB** (双胜 TinyGo) |
| **Plan 9 加密** | `AES-128-GCM` (32 MiB) | 3.79 ms | — | — | — | — | **3.31 ms** (`1.15×`, 9.67 GB/s) |
| **CGo / ThinLTO** | 20M 次调用 | 16.98 ns/call | — | 1.79 ns/call | — | 3.29 ns/call | **1.76 ns/call** (`-lto`/默认，`1.87×` marmot) |
| **SIMD FMA** | 163.84M FMAs (安全切片 / 指针) | 28.81 / 13.36 ms | — | — | — | — | **14.71 ms** (`1.96×`) / **12.55 ms** (超 `clang`) |

复现全部基准（支持 `-suite=core,gc,wasm,embedded,cgo,simd,contention,all`）：

```bash
cd bench && GOWORK=off go run ./cmd/benchcmp -llgo2-root=.. -runs=5 -suite=all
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
