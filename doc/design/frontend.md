# LLGo2 前端从零设计方案（Go 1.20–1.28 纯 Go 1.20 实现）

本文档定义 `llgo2` 从零构建的纯 Go 前端架构，涵盖 `syntax/`、`directive/`、`target/`、`types/`、`ssa/`、`callgraph/`、`exportdata/` 与 `driver/diag/`。

---

## 1. 设计目标与硬性约束

1. **宿主最低 Go 1.20 可编译、可导入**：
   - 根模块 `github.com/xgo-dev/llgo2` 的 `go.mod` 严格锁定 `go 1.20`，**零外部依赖、零 CGo、零 LLVM、零 `replace`**。
   - 任何 `go 1.20` 项目均可直接 `import` 前端与编译管线，且无需升级自身工具链即可解析、类型检查并编译 `go 1.20`–`go 1.28` 的用户源码。
2. **源码语言版本全覆盖（`go 1.20` ~ `go 1.28`）**：
   - 完全不依赖宿主标准库的 `go/parser` 与 `go/types`（它们无法解析高于宿主版本的新语法），自包含实现 `syntax/` 与 `types/`。
   - 严格按 `go.mod` 模块版本与文件级 `//go:build go1.xx` 实现 `gover` 逐文件语言语义门控。
3. **单一规范语义真源（Single Source of Truth）**：
   - 全编译器共享唯一 `*types.Context`（零 `gocvt` 类型图克隆）。
   - 全编译器共享唯一 AST→SSA 语义降级器（避免维护两套 Go 求值顺序 / 泛型 / `range-over-func` / `defer` 降级逻辑）。
4. **生态 API 兼容与现代诊断体验**：
   - `types`、`types/typeutil`、`ssa`、`ssa/ssautil`、`callgraph`、`callgraph/rta`、`exportdata` 对齐 `go/*` 与 `golang.org/x/tools/go/*` 核心接口，并配备自动化 API 守卫测试。
   - 借鉴 Marmot 的结构化诊断系统：稳定错误码、多区间源码高亮、机器可应用的自动修复建议（`TextEdit`）以及 Agent 友好的 JSON 输出。

---

## 2. 前端数据流与包边界

```mermaid
flowchart LR
    Src["Go Source\n(go 1.20–1.28)\n+ go.mod + Overlays"] --> Syn["syntax/\nLexer + Parser + FileVersion\n+ Directive Attachment"]
    Syn --> Dir["directive/\n//go:* //llgo:* //export\nPrefix × Body Validation"]
    Tgt["target/\nImmutable target.Spec"] --> Ctx["*types.Context\nCanonical Layout / ABI / PtrMap"]
    Syn --> Typ["types/\nClean-Slate Type Checker\n(types2-style + Generics + Alias)"]
    Dir --> Typ
    Ctx --> Typ
    Typ --> SSA["ssa/\nCanonical Go-Semantics SSA\n(Single Truth for EvalOrder/Generics)"]
    SSA --> MIRB["mir/builder\nLinear Lift -> Go-MIR\n(Mem Tokens + High-Level Ops)"]
    Typ --> Exp["exportdata/\nUnified IR (.llgounified)\nTypes + Summaries + Lazy MIR"]
    MIRB --> Exp
```

### 关键架构决策：为什么是 `syntax + types → ssa → mir` 而非双轨构建？
Go 语言的语义细节高度集中于前端降级阶段（副作用求值顺序、`defer` 在循环中的语义、`range over func` 迭代器展开、`select` 求值顺序、泛型实例化、方法值/提升方法包装器、复合字面量寻址与零值初始化）。
- 若 `ssa/` 与 `mir/builder` 分别从 AST 独立降级，将产生双倍维护成本与隐蔽的语义分歧。
- **`llgo2` 采用单一语义真源**：
  1. `ssa/` 作为**唯一 Go 源码语义降级器**，完整负责 Go 语言规范语义，且只产出纯粹的语言事实（`CallKind`、`RecvNilCheck`、`Intrinsic`、`LoopVarVersion`），绝不混入后端优化策略。
  2. `mir/builder` 对 `ssa.Function` 做一次**线性、机械式提升（Linear Lift）**：引入显式内存令牌 `Mem`、绑定 `*types.Context` 物理布局、将语义指令映射为可优化的高阶 MIR 原语（`Alloc`、`SliceIndex`、`IfaceInvoke`、`OpenDefer`、`ForeignCall`、`CoroSuspend`）。
  3. 这样做的好处：① 外部 Go 1.20 静态分析工具调用 `llgo2/ssa` 与编译器实际编译的语义 **100% 一致**；② 每个编译器端到端测试都自动验证 `llgo2/ssa`；③ 增量缓存 `.llgounified` 直接序列化 **Pre-Opt MIR**，热编译命中时同时跳过 `syntax`、`types` 与 `ssa`！

---

## 3. 各核心包详细设计

### 3.1 `syntax/`：自包含 Go 1.20–1.28 词法与语法解析器

参考 Go 官方 `cmd/compile/internal/syntax` 的轻量设计，同时强化位置区间与零重解析能力：

- **紧凑位置编码 (`PosBase` + `Span`)**：
  - 使用紧凑 `Pos`（32-bit 偏移索引 + 文件行表）记录每个节点精确的起止字节区间 `[Start, End)`，支撑 Marmot 风格的多标记源码诊断（主错误区间 + 关联定义/类型不匹配区间）。
- **零重解析注释与指令挂载**：
  - 词法扫描器在扫描注释时同步识别 `//go:`、`//llgo:`、`//export`、`//line`、`/*line`、`// +build`，直接挂载为紧邻声明或文件头部的 `Pragma` 列表，避免后续重新扫描 `ast.CommentMap`。
- **语言版本特征表（`syntax/langver`）**：
  - 每个 `syntax.File` 在解析完头部构建标签后即确定其 `FileVersion`（由 `go.mod` 版本与文件内 `//go:build go1.xx` 共同计算），并通过统一版本门控表控制语法与语义：

| Go 版本 | 前端需精确门控的关键语法与语义特性 |
| :--- | :--- |
| **`go 1.20`** | 基础泛型、`comparable` 约束满足、切片转数组、`unsafe.SliceData`/`String`/`StringData` |
| **`go 1.21`** | 内建 `min`/`max`/`clear`、泛型类型推断改进、包初始化确定性顺序 |
| **`go 1.22`** | **`for` 循环变量每次迭代独立作用域**（严格按文件版本生效，绝不破坏 `go 1.20/1.21` 旧语义！）、`range over int` |
| **`go 1.23`** | **`range over func` 迭代器**、`structs.HostLayout` 布局标记、带类型参数的别名预览 |
| **`go 1.24`** | **泛型类型别名**（`type A[T any] = ...`）、`weak.Pointer` / `runtime.AddCleanup` 标准库语义支持 |
| **`go 1.25`–`1.28`** | 核心类型规则简化、Go 1.26 `new(expr)`、Go 1.28 `cgobindings` 构建标签与绑定语法等，全部通过 `Supports(ver, Feature)` 枚举扩展 |

- **可选 `go/ast` 桥接 (`syntax/astbridge`)**：
  - 仅在外部用户显式传入标准库 `*go/ast.File` 时提供单向适配器；编译器主路径全程使用轻量 `syntax.File`，内存占用与 GC 压力显著低于 `go/ast`。

### 3.2 `directive/`：统一指令与链接模型

将 LLGo 全部扩展指令收口为一个无副作用、可独立单测的解析与验证包：

- **支持清单**：
  - Go 标准指令：`//go:linkname`、`//go:noinline`、`//go:nosplit`、`//go:noescape`、`//go:uintptrescapes`、`//go:embed`、`//go:wasmimport`、`//go:wasmexport`、`//go:cgo_*`、`//go:build`。
  - LLGo 扩展指令：`//llgo:link`（含方法绑定）、`//llgo:cdecl`、`//llgo:stdcall`、`//llgo:nonblocking`（显式声明非阻塞叶 C 函数，跳过默认 `enterC/exitC` 包装）、旧版 `//llgo:type C` / `//llgo:type stdcall`（兼容并产出结构化弃用警告）。
  - 包级常量与导出：`LLGoPackage`、`LLGoFiles`、`//export`。
- **正交校验规则（Prefix × Body）**：
  - `C.<name>`：有函数体 = 导出 C ABI 入口（带外来线程/GC 边界守卫）；仅原型 = 引用外部 C/C++ 符号（默认安全包装，除非命中白名单或标注 `//llgo:nonblocking`）。
  - `stdcall.<name>`：同 `C.`，使用 stdcall ABI；**前端即校验仅 Windows 目标允许**，其他目标直接报错。
  - `py.<name>`：仅允许无函数体原型，且包内必须存在 `const LLGoPackage = "py.<module>"`。
  - `llgo.<name>` / `llvm.<name>`：编译期指令/受检 LLVM 内联，不允许用于变量，在类型检查阶段即校验签名与常量参数约束。
  - 冲突检查：禁止同一声明混用互斥调用约定（如 `//llgo:cdecl` + `//llgo:stdcall`）。

### 3.3 `target/`：单一不可变目标规格

```go
type Spec struct {
    GOOS, GOARCH   string
    Triple         string        // e.g. "arm64-apple-macosx14.0.0", "wasm32-unknown-wasi", "riscv32-unknown-elf"
    PointerSize    int64         // 物理地址宽度: 4 or 8
    GoWordSize     int64         // Go int/uint/uintptr/指针槽位宽度: 4 or 8 (Wasm32 保持 8)
    MaxAlign       int64
    CABI           CABIKind      // SysV, AAPCS64, Win64, Win32, WasmILP32, WasmLP64, EmbeddedEABI
    WasmProfile    WasmProfile   // None, J32, J64, W32
    DefaultGC      GCMode        // GoGC, LinearGC, TinyGC, BDWGC, NoGC
    DefaultSched   SchedMode     // CoroMN, CoroWasm, CoroBaremetal, OSThread
    DefaultCWrap   CWrapMode     // SafeDefault (默认包裹), Unwrapped
    BuildTags      []string
    CPU, Features  string
}
```
`target.Spec` 一旦构造即不可变，并参与 `ActionID` 哈希计算，彻底杜绝编译管线不同阶段对目标宽度/对齐/ABI 理解不一致的问题。

### 3.4 `types/` 与 `types/typeutil/`：从零实现的现代 Go 类型检查器

参考 Go 官方 `cmd/compile/internal/types2` 的清晰结构，用纯 Go 1.20 从零编写，并内建 LLGo 物理布局与 ABI 一等支持：

1. **清晰的分阶段内部结构**：
   - `decl.go` / `resolver.go`：包级声明收集、循环依赖检测、初始化依赖顺序计算（`InitOrder`）。
   - `expr.go` / `stmt.go` / `call.go`：表达式/语句检查、常量折叠（`go/constant`）、泛型实参推断（`unify.go`）。
   - `alias.go`：**一等 `Alias` 类型节点**（即使在 Go 1.20 宿主机上运行也原生保留类型别名与泛型类型别名，不受宿主 `go/types` 限制！）。
   - `version.go`：与 `syntax/langver` 联动的类型检查版本门控。
2. **单一规范 `*types.Context` 与物理布局引擎 (`layout.go`)**：
   - 统一计算每个 Go 类型的 `TypeLayout`：
     - `Size`、`Align`、`FieldOffsets`
     - `PtrBytes`（含指针前缀长度）与精确 `PtrBitmap`（供 `mir/gcpass`、`runtime/abi` 与 `gogc` 直接复用）
     - `HasPointers`（用于 `NoScan` 分配分类与写屏障消除）
     - 完整支持：**2-word Go 闭包 `{codePtr, envPtr}`**、**1-word 原生函数指针 (`//llgo:cdecl`/`//llgo:stdcall`)**、**`structs.HostLayout`**、**Wasm32 上普通 Go 结构体 8B 槽位 vs `//llgo:cdecl` 结构体 4B 物理槽位**、**非空结构体末尾零尺寸字段保护填充**、**`sync/atomic.align64`**。
   - **零 `gocvt`**：下游 `ssa`、`mir`、`abi`、`llvm`、`tier0` 与 DWARF 生成全部直接查询 `ctx.Layout(T)`，绝不克隆或伪造类型图。
3. **一等 LLGo 语义属性**：
   - 直接挂载于 `Signature`（`CallConv`、`VariadicC`、`NonBlocking`、`HasClosureEnv`）、`Func`（`LinkSpec`、`WasmImport`/`WasmExport`、`NoInline`/`NoSplit`/`NoEscape`/`UintptrEscapes`）、`Var`（`LinkSpec`、`Extern`）、`Package`（`LLGoPackage`、`LLGoFiles`）。
4. **1:1 API 守卫**：
   - `types/api_guard_test.go` 与 `types/typeutil/api_guard_test.go` 自动化校验核心导出类型与签名与标准 `go/types`、`x/tools/go/types/typeutil` 对齐，确保第三方 Go 1.20 工具无缝迁移。

### 3.5 `ssa/` 与 `ssa/ssautil/`：规范 Go 语义 SSA 构建器

从零构建、干净解耦的源码级 SSA：
- **精确建模 Go 规范**：
  - 严格按 `FileVersion` 处理 Go 1.22 循环变量捕获（每次迭代独立 `Alloc`）与 Go 1.20/1.21 共享变量语义。
  - 原生降级 Go 1.23 `range over func` 迭代器（记录迭代器结构标记，便于 `mir/pass` 内联并消除闭包开销）。
  - 精确区分显式空指针解引用与隐式方法接收者解引用（`RecvNilCheck` 标记）。
  - 保留 `MakeInterface`、`ChangeInterface`、`TypeAssert`、`Invoke`、`Defer`、`RunDefers`、`Select`、`Send`、`Recv` 等完整 Go 语义指令。
- **泛型策略**：
  - 默认采用**按需单态化（Monomorphization）**以最大化 LLVM / Tier-0 运行性能，同时在 `exportdata/` 中记录泛型模板体；对大量指针/接口实参场景预留 **Shape 共享（GCShape Stenciling）** 优化开关以抑制代码体积膨胀。
- **纯净边界**：不承载任何后端代码生成决策（如 `NoScan`、`StaticBytes` 阈值、写屏障、协程拆分），全部交由 `mir/`。

### 3.6 `exportdata/`：Unified IR 分节懒解码二进制格式（`.llgounified`）

借鉴 Go 官方 `pkgbits` / Unified IR，彻底解决旧方案中“缓存命中导出类型后，因缺内联体或泛型体被迫退回源码重编译”的瓶颈：

```text
+---------------------------------------------------------------+
| Header: Magic("LLGO2UIR") | Version | TargetHash | ActionID   |
+---------------------------------------------------------------+
| Section Directory (Offset + Length + Checksum for each sec)   |
+---------------------------------------------------------------+
| Sec 0: String & PosBase Table (Deduplicated UTF-8 + Paths)    |
+---------------------------------------------------------------+
| Sec 1: Type & Decl Table (Exported/Referenced Types + LLGo    |
|        Directives + CallConv + Layout Fingerprint)            |
+---------------------------------------------------------------+
| Sec 2: Interproc Function Summary Table (Fixed-stride index): |
|        - MaySuspend / TrySyncEligible / StaticParamMasks      |
|        - EscapeSummary (Param->Ret / Param->Heap flow bits)   |
|        - InlineCost / NonBlocking / NoPanic / ReflectSeeds    |
|        - BodyOffset (index into Sec 3, or 0 if not exportable)|
+---------------------------------------------------------------+
| Sec 3: Lazy Pre-Opt MIR Body Pool (Zstd/Varint compact encoding|
|        for inlineable functions & generic templates ONLY)     |
+---------------------------------------------------------------+
```

- **性能特征**：
  - 普通跨包依赖只读 `Sec 0 + Sec 1 + Sec 2`（毫秒级），`Sec 3` 完全不解码。
  - 当调用方决定内联某外部小函数或实例化某外部泛型函数时，按 `BodyOffset` O(1) 定位直接解码单个 MIR 函数体，**零重解析、零二次前端尝试**。

### 3.7 `driver/diag/`：现代结构化诊断引擎（借鉴 Marmot）

- 每条前端/中端错误均具备：
  - **稳定错误码**（如 `E0101` 未定义标识符、`E0204` 不兼容的 `//llgo:stdcall` 目标平台、`E0302` `go 1.20` 文件使用了 `go 1.24` 泛型别名语法），支持 `llgo2 explain E0101`。
  - **多 Span 标注**：主出错区间 + 辅助说明区间（例如“期望类型来自此处”、“先前声明位于此处”）。
  - **机器可应用的 Fix（`[]TextEdit`）**：支持 `llgo2 fix` 自动修复，并在 Coding Agent / MCP 场景输出标准 JSON；非 TTY 终端则退化为标准 `file:line:col: msg` 以兼容 IDE 与现有测试脚本。

---

## 4. 前端 M0 交付清单与验收标准

1. **目录与模块就绪**：`go.mod` (`go 1.20`)、`go.work`、`syntax/`、`directive/`、`target/`、`types/`、`types/typeutil/`、`ssa/`、`ssa/ssautil/`、`callgraph/`、`callgraph/rta/`、`exportdata/`、`driver/diag/`。
2. **版本矩阵门禁**：
   - `GOWORK=off CGO_ENABLED=0 go test ./...` 在 Go 1.20、Go 1.24、Go 1.27 环境下全绿。
   - 零外部依赖校验：`GOWORK=off go list -f '{{join .Deps "\n"}}' ./...` 仅含 Go 标准库与 `github.com/xgo-dev/llgo2/...`。
3. **语义与一致性门禁**：
   - Go 1.20–1.28 特性矩阵测试（含 1.20 vs 1.22 loopvar 差分、1.23 `range over func` & `structs.HostLayout`、1.24 泛型别名、1.26 `new(expr)`、1.28 `cgobindings` 指令）。
   - `types.Context.Layout` 与官方 Go / C ABI / Wasm32 布局对比测试全绿。
   - `exportdata` 往返（Write → Read → Lazy Body Decode）字节确定性与摘要等价性测试全绿。
