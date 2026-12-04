# LLGo2 前端、Unified HIR 与扁平 Go-MIR 架构设计

> 本文档替代早期沿用 `go/types + x/tools/go/ssa` 的传统设计，确立以 **Go 官方 `cmd/compile`（Unified IR + 扁平 SSA）与 Rust `HIR → MIR`** 为蓝本、同时**最大化重用 Go 标准库源码**的新一代前端与中端架构。

---

## 1. 为什么淘汰 `x/tools/go/ssa`，转向「Unified HIR → 扁平 Arena Go-MIR」？

在综合权衡 **Go 标准兼容性、冷/热编译速度、运行性能、并发能力与低资源平台适配** 五大维度后，`llgo2` 决定**彻底将 `x/tools/go/ssa` 移出编译器热路径**：

| 对比维度 | 传统方案：`go/types → x/tools/go/ssa → MIR` | **LLGo2 新方案：`官方 syntax/types2（侧表）→ Unified HIR → Flat Arena Go-MIR`** |
| :--- | :--- | :--- |
| **IR 数量与转换开销** | 两套 SSA（`x/tools/go/ssa` 堆图 + `MIR`），热路径双重构建与翻译 | **全编译器仅一套 SSA（Flat Arena `Go-MIR`）**，零重复转换 |
| **内存与编译速度** | `x/tools/go/ssa` 为接口装箱堆对象图 + `Referrers` 切片，GC 压力大、局部性差 | `Go-MIR` 采用扁平数组 `[]Value`/`[]Block` + `ValueID(uint32)` 索引，分配与遍历快 5–10× |
| **内存模型与优化能力** | 无显式 `Mem` 令牌，别名、写屏障、BCE、协程拆分表达困难 | 原生显式 `Mem` 令牌 + `TypeID` + `Span`，与 Go `cmd/compile/internal/ssa` 一致 |
| **增量编译与泛型** | 依赖全程序 SSA 构建或“命中导出后退回源码重试” | **Unified HIR 直接身兼二进制缓存与 MIR 输入**，内联体与泛型模板按偏移 O(1) 懒解码 |
| **标准库代码重用** | 重写/深度分叉 `go/types` 导致每次 Go 升级合并困难 | **上游官方 `syntax` + `types2` 零语义修改同步** + LLGo 元数据全外部侧表化 |
| **生态工具兼容** | 原生提供 `x/tools/go/ssa` | 如外部静态分析工具需要，仅作为可选外围适配包，不拖累编译器核心 |

---

## 2. 最大化重用标准库代码的双层策略

### 2.1 编译器自身：标准库零重复造轮子 + 官方前端薄适配同步（路线 B）

1. **100% 直接复用宿主 Go 标准库**：
   - `go/token`、`go/constant`、`go/build/constraint`、`debug/{elf,macho,pe,dwarf}`、`encoding/binary`、`compress/*`、`crypto/sha256`、`io/fs` 等全部直接调用标准库。
2. **解析与类型检查：官方上游 `syntax` + `types2` 薄同步层（`internal/gofront`）**：
   - **绝不手工重写 25,000 行 Go 类型检查器**，直接同步 Go 1.28 官方 BSD-3-Clause 源码 `cmd/compile/internal/syntax` 与 `cmd/compile/internal/types2`：
     - 相比 `go/ast` + `go/types`，官方 `syntax` 内存占用减半、解析快约 2×、原生支持内联 `PragmaHandler`；`types2` 是官方编译器真实使用的类型检查器，原生支持 `go 1.20`–`go 1.28` 全部 `FileVersion` / 泛型 / `Alias` / `range over func` / `new(expr)` 规则。
     - **仅做极薄的 Go 1.20 语法回移垫片**（替换少量 `slices`/`maps`/`cmp` helper），保证整个根模块 `github.com/xgo-dev/llgo2` 严格保持 `go 1.20`、零外部依赖，**哪怕用户使用真正的 Go 1.20 二进制导入 `llgo2` 库，也能 100% 编译 `go 1.20`–`go 1.28` 目标代码**。
     - **最小化可审计钩子纪律**：对 `syntax` 零语法修改（仅使用其原生 `PragmaHandler`）；对 `types2` 仅保留极少数集中在单一文件（`llgo_hooks.go`）的显式语义钩子（见第 2.3 节），其余所有 LLGo 元数据全部放入外部侧表 `meta.FrontMeta`，保证未来同步 Go 1.29/1.30 近乎零冲突！
   - **可选宿主 `go/ast` + `go/types` 桥接**：为已持有标准库 `go/ast` 的 Go 库调用方提供薄适配器直接构造 Unified HIR。

### 2.2 单遍解析契约（严禁多次解析！）

传统前端中，一个源文件往往在构建标签探测、`go/parser`、注释指令扫描（`//go:linkname`/`//llgo:*`）和后端 lowering 中被重复解析 3–4 次。`llgo2` 确立**严格单遍解析（Single-Pass Parse）**：

```text
Source Bytes (1 pass only!)
   └── syntax.Parse(src, pragmaHandler)
          ├── 词法阶段同步解析 //go:build, //go:*, //llgo:*, //export, //line
          ├── pragmaHandler 当场生成强类型 directive.Pragma（零二次字符串解析！）
          ├── syntax 直接将 Pragma 挂载到紧随的 File / FuncDecl / TypeDecl / VarDecl
          └── 产出带 Pragma 的 syntax.File -> 喂给 types2 + FrontMeta -> 产出 Unified HIR
```

- **全管线不变量**：
  - `//go:linkname`、`//llgo:link`、`//llgo:cdecl`、`//llgo:stdcall`、`//llgo:nonblocking`、`//export`、`//go:wasmimport`/`wasmexport`、`//go:embed` **只在 `syntax.Parse` 回调 `pragmaHandler` 时解析一次**，转为强类型结构体。
  - `types2`、`hir`、`mir`、`backend` 任何后续阶段均**严禁重新扫描源码注释或重复解析指令字符串**。
  - `Unified HIR`（`.llgounified`）直接固化解析结果，热编译命中时整个文件零解析。

### 2.3 LLGo 扩展与修改过的 Go 语义精确清单（Audited Semantic Deltas）

为避免隐式规则散落在中后端导致前后端行为不一致，所有 LLGo 相对标准 Go 扩展或修改过的语义**全部集中登记并在前端一次消解**：

| # | 语义差异点 | 与标准 Go 的差异 | 在前端的精确处理位置 |
| :--- | :--- | :--- | :--- |
| **D1** | **物理布局与编译期 `unsafe.Sizeof/Alignof/Offsetof`** | Go 闭包为 2-word `{code, env}`；`//llgo:cdecl`/`//llgo:stdcall` 函数类型为 1-word 原生指针；Wasm32 上普通 Go 槽位 8B 而 `//llgo:cdecl` 结构体为 4B；`structs.HostLayout` 原生对齐；非空结构体末尾零尺寸字段保护填充 | 单一规范 `*layout.Context` 直接作为 `types2.Config.Sizes` 注入；`TypeDecl` 解析时通过最小钩子将 `directive.Pragma` 绑定至类型侧表，使 `const N = unsafe.Sizeof(T{})` 在单遍类型检查中 100% 精确求值 |
| **D2** | **调用约定与回调约束（`//llgo:cdecl` / `//llgo:stdcall`）** | 原生函数指针无闭包环境，**禁止将捕获外部变量的闭包赋值给原生回调类型**；同一声明禁止混用互斥调用约定；`stdcall.` 仅限 Windows 目标 | `types2` 的 `llgo_hooks.go` + `FrontMeta` 在类型检查阶段即报错并给出精确源码 Span |
| **D3** | **C 变参函数语义（`C.` / `//llgo:link` `...`）** | 标准 Go 变参打包为 `[]T` 切片；`C.` 变参采用 **C ABI 默认参数提升**（无切片分配，`float32→float64`、小整数提升），接受任意合法 C 类型实参 | `types2` 识别 `CallConv == CDecl` 变参签名；`HIR` 直接发射 `ForeignCall(VariadicC)`，绝不构造伪 Go 切片 |
| **D4** | **外部符号与变量声明语义（Prefix × Body）** | 无函数体的 `C.`/`stdcall.` 变量为 **extern 外部存储引用**（而非零值定义）；带函数体的 `C.`/`stdcall.` 导出原生 ABI 入口（带外来线程/GC 边界）；`py.` 仅允许无体原型且须配套 `LLGoPackage` | `directive` 单遍解析 + `types2`/`HIR` 正交校验并固化为 `LinkSpec` |
| **D5** | **编译期指令与受检内联（`llgo.*` / `llvm.*`）** | 如 `c.Str("...")`（`llgo.cstr`）并非函数调用，而是编译期 `\0` 结尾 C 字符串常量；`llvm.*` 为受检 LLVM 内联指令 | `HIR` 构建阶段依据 `FrontMeta` 一次性校验常量参数与签名并转为专用 HIR/MIR 节点，中后端不再做字符串匹配 |
| **D6** | **Wasm32 64-bit Go 槽位 vs 32-bit 物理地址边界** | 普通 Go 指针/字符串/切片头占 8B，但物理地址为 `i32`，加载切片/字符串头及 C 边界传入时自动清零高 32 位 | `*layout.Context` 统一建模；`HIR → MIR` 在边界处自动插入显式清零语义 |
| **D7** | **目标程序导入标准库 `go/types`** | 用户程序本身运行 `go/types.SizesFor("llgo", arch)` 时必须与 `llgo2` 布局一致 | 通过 `runtime/overlay/go/types/sizes.go` 提供与 `*layout.Context` 同源的标准 Go 尺寸表 |

### 2.4 目标运行时与标准库：极致复用 GOROOT 源码

继承并深化现有 LLGo `runtime-source-reuse` 架构：
- **95%+ 标准库包**直接原样编译与用户 `go.mod` 匹配版本的 `GOROOT/src` 源码（`fmt`、`net/http`、`encoding/json`、`crypto/*`、`math/*`、`slices`、`maps`、`iter`、`reflect` 上层、`sync` 上层等）。
- **`GOROOT/src/runtime/` 内部闭环子系统同样直接源码复用**：凡不绑定 gc 栈切换/调度汇编的模块（`utf8.go`、`complex.go`、`float.go`、`internal/abi`、Go 1.24+ `internal/runtime/maps` SwissTable 算法核心、`math` 辅助等），通过内存文件级/声明级 Overlay 直接引用 GOROOT 源码，配合 `//line` 保留原始行号。
- **低资源平台按需裁剪**：嵌入式目标支持最小化标准库 Overlay 与可配置反射/fmt 裁剪选项，避免拉入大体积运行时表。
- **自动化 `runtimeaudit` 门禁**：CI 在 Go 1.20–1.28 × 多目标矩阵下自动校验每个运行时符号的归属（`$GOROOT` vs `$LLGO2`）、签名一致性与外部边界完整性。

---

## 3. Unified HIR（`.llgounified`）设计

借鉴 Go 官方 `cmd/compile/internal/noder` 的 Unified IR，直接从 `syntax + types2 + FrontMeta` 生成紧凑、带索引的类型化中间表示 `HIR`，承担双重职责：

```text
+-------------------------------------------------------------------+
| Header: Magic("LL2HIR") | Version | TargetHash | GoVer | ActionID |
+-------------------------------------------------------------------+
| Section Directory (Offset + Length + Checksum)                    |
+-------------------------------------------------------------------+
| Sec 0: String, PosBase & Directive Table (Deduplicated UTF-8)     |
| Sec 1: Canonical Type & Decl Table (Exported + Referenced Types   |
|        + FrontMeta CallConv/LinkSpec/LayoutHash)                  |
| Sec 2: Interproc Function Summary Table (Fixed-stride O(1) index):|
|        - MaySuspend / TrySyncEligible / StaticParamMask           |
|        - EscapeSummary (Param->Ret / Param->Heap / NoEscape)      |
|        - InlineCost / NonBlocking / LoopPreempt / ReflectSeeds    |
|        - BodyOffset (index into Sec 3; 0 if non-exportable)       |
| Sec 3: Lazy Indexed HIR Function Bodies (Compact varint bytecode  |
|        for inlineable functions & generic templates ONLY)         |
+-------------------------------------------------------------------+
```

### 为什么 Unified HIR 对热编译与低资源平台至关重要？
1. **热编译零重解析**：修改 `main` 一行代码时，未变更依赖包只读 `Sec 0 + Sec 1 + Sec 2`（微秒至毫秒级），`Sec 3` 完全不解码；只有真正被内联或泛型实例化的函数才按 `BodyOffset` O(1) 懒解码。
2. **精确捕获全部 Go 语言版本语义**：在 `syntax + types2 → HIR` 这一步一次性消解版本差异：
   - Go 1.20/1.21 vs Go 1.22+ `for` 循环变量作用域语义；
   - Go 1.23 `range over func` 迭代器结构化展开；
   - Go 1.24 泛型类型别名与 Go 1.26 `new(expr)` 规范化；
   - 精确的 Go 表达式求值顺序、复合字面量初始化与方法值包装。
3. **支持双模泛型实例化**：`HIR → MIR` 构建器可按目标策略在**单态化（性能优先，Native 默认）**与 **GCShape 字典共享（体积优先，Embedded/Wasm 低资源平台可选）**之间灵活权衡！

---

## 4. 扁平 Arena Go-MIR（全编译器唯一 SSA IR）设计

参考 Go 官方 `cmd/compile/internal/ssa` 与 Cranelift/QBE，设计极致紧凑、缓存友好的扁平 Arena SSA：

```go
type ValueID uint32
type BlockID uint32
type TypeID  uint32

type Func struct {
    Name    SymID
    Target  *target.Spec
    Blocks  []Block     // 连续内存块，零指针追逐
    Values  []Value     // 扁平 Arena，ValueID 即切片下标
    Args    []ValueID   // 变长参数平铺池（避免每个 Value 单独分配切片！）
    Types   *TypeArena  // 规范化类型与 layout.TypeLayout 缓存
    Spans   []Span      // 紧凑诊断/DWARF 源码区间表
}

type Value struct {
    Op      Op          // 高语义 Go Op + 低阶标量/内存 Op
    Type    TypeID
    AuxInt  int64       // 常量、字段偏移、帧槽索引或内联 ID
    AuxSym  SymID       // 全局符号、方法名、C 符号或类型描述符
    ArgOff  uint32      // 在 Func.Args 中的起始偏移
    ArgLen  uint16      // 参数个数（最后一个内存操作固定携带 Mem ValueID）
    Flags   ValueFlags  // NonNil, InBounds, NoScan, NonBlocking, InLoop 等分析事实
    SpanID  uint32
}
```

### Go-MIR 分层演进（同一数据结构，从高语义平滑降级到低阶机器无关 IR）

1. **High-MIR（刚从 Unified HIR 构建）**：
   - 保留完整 Go 语义操作：`Alloc`、`MakeInterface` / `ChangeInterface` / `TypeAssert` / `IfaceInvoke`、`SliceIndex` / `SliceSub`（保留原始索引宽度防 Wasm32 截断）、`NilCheck` / `RecvNilCheck`、`DeferPush` / `DeferRun` / `Panic` / `Recover`、`ChanSend` / `ChanRecv` / `Select` / `GoSpawn`、`StringConcat`、`Intrinsic`、`ForeignCall`。
2. **中端优化 Pass 管线（全部纯 Go、零 CGo、配 `mir/verify` 不变量验证）**：
   - `Mem2Reg & LocalCSE` → `InterprocEscape` → `Inliner & Devirt` → `DeadMethod & ReflectPrune`（精准裁剪反射/方法表，低资源与 `net/http` 瘦身核心）→ `Prove (BCE & NilCheck)` → `OpenDefer` → `StringOpt & IntrinsicMatch` → `LoopStripMining`（可计数大循环分块剥离抢占，保住内层 SIMD 向量化）→ `CoroLower`（`MaySuspend` + `try_sync` + 帧融合 + 精确指针前缀）→ `GCPass`（混合写屏障 + 精确安全点活性 + 按目标选择根扫描）→ `ABILower`（C/stdcall/Wasm/Closure 降级 + 默认 `enterC/exitC` 包裹）。
3. **Low-MIR（后端输入）**：
   - 全部高语义 Go 操作已降级为标准标量、指针、GEP、Load/Store、原子操作、控制流与原生调用；
   - **可直接序列化为紧凑二进制包喂给自研 LLVM C++20 Shim（每包仅 1 次 CGo 调用）**，或**直接喂给纯 Go `backend/tier0` 直出机器码**！

---

## 5. 前端与诊断体验（`driver/diag`）

- 借鉴 Marmot：每个错误携带稳定错误码（`E0101`…）、多 Span 源码高亮片段、机器可应用修复建议（`[]TextEdit`），支持 `llgo2 explain`、`llgo2 fix`、标准 `file:line:col` 文本与 Coding Agent JSON/MCP 输出。

---

## 6. M0 交付清单与验收门禁

1. **模块骨架**：`go.mod`（严格 `go 1.20`，零外部依赖）、`go.work`、`internal/gofront`（零侵入同步官方 `syntax` + `types2`）、`directive/`、`target/`、`layout/`、`hir/`（Unified HIR + 二进制编码器）、`mir/`（扁平 Arena 数据结构 + `mir/builder` + `mir/verify`）、`driver/diag/`。
2. **版本与依赖门禁**：
   - `GOWORK=off CGO_ENABLED=0 go test ./...` 在 Go 1.20 / 1.24 / 1.27 宿主机全绿；
   - 根模块零外部 `require`、零 CGo、零 `x/tools`。
3. **规范与往返门禁**：
   - Go 1.20–1.28 特性矩阵（1.20 vs 1.22 loopvar、1.23 `range over func` & `HostLayout`、1.24 泛型别名、1.26 `new(expr)`、1.28 `cgobindings`）全通过；
   - `HIR Write → Read → Lazy Body Decode → Flat MIR → mir/verify` 全链路端到端验证通过。
