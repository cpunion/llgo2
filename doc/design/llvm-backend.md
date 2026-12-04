# 自研 LLVM 22 后端封装设计（取代 `github.com/xgo-dev/llvm`）

本文档说明 `llgo2` 放弃 `github.com/xgo-dev/llvm` 逐指令 CGo 绑定，改为在独立子模块 `backend/llvm` 中自研**批量 C++20 Shim（`libllgo2_llvm`）**的架构设计与收益分析。

---

## 1. 为什么要自研封装，淘汰 `github.com/xgo-dev/llvm`？

现有 `github.com/xgo-dev/llvm`（源自 `tinygo.org/x/go-llvm`）直接对 LLVM-C API 做逐函数 CGo 封装，在工程质量、编译速度与能力边界上存在四重硬伤：

1. **逐条指令 CGo 跨越开销巨大（编译速度瓶颈）**：
   - 每生成一条 `Add`、`GEP`、`Load`、`Store`、`Call`、设置一个 `DebugLoc` 或 `Metadata`，都要跨越一次 Go ↔ CGo 边界（约 40–80 ns/次）。编译大型包时单包产生数万至数十万次 CGo 调用，严重拖慢冷编译与热编译速度。
2. **LLVM-C API 残缺且滞后于 LLVM C++ 核心能力**：
   - 新 Pass Manager（`PassBuilder`）、精细化 `TBAA` / `noalias` 别名树、ThinLTO/Full-LTO 内存对象与缓存、自定义 Loop 优化插件、`DIBuilder` 完整调试信息、内存直出目标文件与精准 Target CPU/Feature 探测，在 LLVM-C 中要么缺失要么接口别扭。
3. **内存管理脆弱与跨版本维护痛苦**：
   - 手动管理 `LLVMDisposeMessage` / `LLVMDisposeBuilder` / `LLVMContextDispose` 极易泄漏；Go 侧充斥 `unsafe.Pointer` 与多版本条件编译胶水。
4. **无法平滑演进为常驻 Worker 进程**：
   - 逐条指令 CGo 强耦合在 Go 进程内部，难以与进程隔离/常驻编译守护进程解耦。

---

## 2. `backend/llvm` 新架构：扁平 Low-MIR 批量传输 + 薄 C++20 Shim

```mermaid
flowchart LR
    MIR["Pure-Go Low-MIR\n(Flat Arena []Block / []Value)"] --> Enc["Zero-Alloc Binary Encoder\n(backend/llvm/wire)"]
    Enc -- "1 CGo Call / Package\n(or IPC Shm in Daemon Mode)" --> Shim["C++20 Shim (libllgo2_llvm)\n- ~2000 LOC Modern RAII C++\n- Reusable Thread-Local LLVMContext & TargetMachine"]
    Shim --> IR["Native C++ IRBuilder + DIBuilder\n(TBAA / FastMath / DebugLoc / Sections)"]
    IR --> PM["LLVM 22 C++ PassBuilder\n(-O0 / -O2 / -Os / -Oz / Optional Loop Plugin)"]
    PM --> Out["In-Memory Emit\n(.o Object / .bc Bitcode / .ll IR / ThinLTO Index)"]
```

### 2.1 极简 C 边界头文件（`backend/llvm/cshim/llgo2_llvm.h`）

整个 Go ↔ C++ 边界收敛到**不超过 10 个稳定 C API 函数**，彻底屏蔽 LLVM 内部头文件的易变性：

```c
// 1. 全局初始化与目标探测（按需注册 Native / Wasm / ARM / RISCV / Xtensa / AVR）
void llgo2_llvm_init_targets(void);
int  llgo2_llvm_query_target(const char* triple, const char* cpu, const char* features,
                             llgo2_target_info* out, char** err_out);

// 2. 可复用的线程/Worker 级后端会话（缓存 LLVMContext + TargetMachine + PassInstrumentation）
llgo2_session* llgo2_session_create(const llgo2_session_opts* opts, char** err_out);
void           llgo2_session_destroy(llgo2_session* sess);

// 3. 【核心热路径】单次调用完成整包 Low-MIR -> LLVM IR -> 优化 -> .o / .bc / .ll 产出
int llgo2_compile_unit(llgo2_session* sess,
                       const uint8_t* mir_buf, size_t mir_len,
                       const llgo2_compile_opts* opts,
                       llgo2_compile_result* out, char** err_out);

// 4. LTO / Bitcode 合并（支持 Release 全程序优化及 C bitcode + Go bitcode 联合内联！）
int llgo2_link_lto(llgo2_session* sess,
                   const llgo2_lto_input* inputs, size_t count,
                   const llgo2_lto_opts* opts,
                   llgo2_compile_result* out, char** err_out);

// 5. 统一结果释放（RAII 管理，杜绝泄漏）
void llgo2_result_free(llgo2_compile_result* res);
void llgo2_string_free(char* s);
```

### 2.2 核心工程优势

1. **IR 构建提速 10×–30×（编译速度关键杠杆）**：
   - 每个包只需 **1 次 CGo 调用**，直接传入扁平编码的 `Low-MIR` 字节流；C++20 侧顺序解码并用 `llvm::IRBuilder<>` 直接生成原生 `llvm::Value*`，无任何逐指令 Go↔C 切换开销。
   - Go 侧并发编译 worker 池中，每个 worker 复用同一个 `llgo2_session`（持有一个 `LLVMContext` 和对应目标的 `TargetMachine`），避免反复初始化 TargetMachine。
2. **原生解锁 LLVM 22 全部优化与运行性能特性**：
   - 直接使用 `llvm::PassBuilder` + `LoopAnalysisManager` + `CGSCCAnalysisManager`；
   - 原生构建 **Go 感知 TBAA（Type-Based Alias Analysis）元数据树**（区分堆对象字段、slice header、只读 string 数据、`NoScan` 缓冲区、栈局部变量），大幅提升 LLVM 载荷消除与自动向量化能力；
   - 原生支持 `C bitcode (.bc) + Go bitcode (.bc)` 在 `-release` 模式下的**跨语言联合 LTO 内联**（Marmot 同款能力）；
   - 预留 C++ Pass 插件接口，未来可按需接入 Marmot 风格的循环向量化/并行化 Pass，无需引入完整 MLIR。
3. **低资源平台（Embedded / Wasm）一等支持**：
   - 直接调用 LLVM C++ `TargetOptions` 开启 `FunctionSections = true`、`DataSections = true`、`UniqueSectionNames`、`-Oz`（极致代码尺寸优化）、自定义段名（`__llgo_noptrbss`、嵌入式 `.rodata`/`.flash` 段）、`mergefunc` 与精确软/硬浮点 ABI 配置。
   - 内存直出 `.o` / `.bc`（`llvm::SmallVector<char, 0>`），减少临时磁盘 I/O。
4. **模块隔离与未来常驻 Daemon 平滑演进**：
   - 全部 C++/CGo 代码严格隔离在独立子模块 `backend/llvm/go.mod` 中，**根模块 `github.com/xgo-dev/llgo2` 保持 `go 1.20` 零 CGo 零 LLVM 依赖**。
   - 因为 Go 与 C++ 之间已经采用自包含的二进制 `Low-MIR` 协议，未来若需效仿 Marmot 启用独立常驻 `llgo2-llvm-worker` 进程（隔离内存碎片/跨构建复用），只需在 `backend/llvm` 增加一个 IPC 传输适配器，**上层编译器与 C++ Shim 核心零改动**！
5. **清晰可复现的 LLVM 22 构建集成**：
   - 兼容系统 Homebrew `llvm@22`、官方预编译 LLVM 22.1.x tarball（含 SHA256 校验缓存）与自定义 `LLVM_PREFIX`；提供轻量构建脚本生成静态/动态库供 `backend/llvm` 链接。

---

## 3. 多平台多版本 LLVM 冲突的系统解法（Native / Wasm / Embedded）

历史上同时支持 Native、Emscripten Wasm 与 Espressif ESP32（Xtensa）容易被迫维护多套互不兼容的 LLVM 版本（例如主线 LLVM 22、Emscripten 内置 LLVM、Espressif fork LLVM）。`llgo2` 通过三层架构彻底解决该问题：

1. **主线收敛（消除 90% 版本分裂）**：
   - Native（Linux / macOS / Windows）+ 上游嵌入式（ARM Cortex-M / RISC-V / AVR）+ WASI / GoJS WebAssembly 全部收敛至**单一主线 LLVM 22**；
   - 因 Go-MIR 无栈协程取代了 Emscripten Asyncify，Wasm 不再强绑定 Emscripten 的 LLVM 分支；
   - Emscripten Profile 默认由主线 LLVM 22 直接产出**跨版本 ABI 稳定的 Wasm `.o` 目标文件**（而非版本强敏感的 `.bc` bitcode）交由 `emcc`/`wasm-ld` 链接 JS 胶水。
2. **协议解耦 + 按目标动态路由（插件 / Worker 模式）**：
   - 由于编译器主流程只产出**与 LLVM 版本完全无关的 `backend/wire` Low-MIR 二进制流**，且 `cshim` 边界仅有 ~6–10 个稳定 C 函数：
   - 对于必须使用厂商分支 LLVM 的目标（如 Espressif Xtensa `esp32`），只需用厂商 LLVM 编译一个极薄的独立插件（`dlopen` 动态库或 `llgo2-llvm-worker-<profile>` 进程）；`driver` 根据 `target.Spec` 自动路由同一份 Low-MIR 字节流，**编译器主二进制零重编译、零版本冲突**。
3. **跨版本文本 IR（`.ll`）万能兜底**：
   - 预留纯 Go `Low-MIR → Opaque-Pointer .ll` 发射器，面对任意第三方/旧版厂商 LLVM（LLVM 18–23），可直接输出高度可移植的 LLVM 文本 IR 交由目标工具链 `clang -c` 编译，无需为冷门版本维护 C++ Shim。
