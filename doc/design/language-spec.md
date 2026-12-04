# LLGo2 完整语言与扩展规范（Language & Extension Specification）

> 本文档是 `llgo2` 编译器的**权威语言规范契约**。前端解析、类型检查、Unified HIR、扁平 Go-MIR、后端 ABI 与一致性测试套件均必须 100% 满足本文档条款，确保不遗漏任何标准 Go（1.20–1.28）或 LLGo 既有语法、指令、内置原语与 ABI 能力。

---

## 1. Go 语言版本规范（`go 1.20` – `go 1.28`）

用户项目可在 `go.mod` 中声明 `go 1.20` 至 `go 1.28` 任意版本，文件可通过 `//go:build go1.xx` 细化单文件语言版本（`FileVersion`）。

### 1.1 版本语义矩阵

| 版本 | 必须精确门控的语言语法与语义规则 |
| :--- | :--- |
| **`go 1.20`** | 泛型（类型参数、约束推断、`comparable` 满足规则）、切片转定长数组（`[N]T(s)`）、`unsafe.SliceData`/`String`/`StringData`、`for` 循环变量全循环共享（**旧语义必须保留**） |
| **`go 1.21`** | 内建函数 `min`/`max`/`clear`、增强的泛型类型推断（含函数实参与接口推断）、确定性包初始化顺序 |
| **`go 1.22`** | **`for` 循环变量每次迭代独立作用域**（仅对 `FileVersion >= go1.22` 生效）、`range over int`（`for i := range n`） |
| **`go 1.23`** | **`range over func` 迭代器**（`func(yield func(...) bool)`，支持 `break`/`continue`/`return`/`defer`/`panic` 完整语义）、`structs.HostLayout` 布局标记 |
| **`go 1.24`** | **泛型类型别名**（`type A[T any] = ...`）、`weak.Pointer` 与 `runtime.AddCleanup` 标准库语义支持 |
| **`go 1.25`** | 核心类型（Core Types）规范简化与泛型约束规则更新 |
| **`go 1.26`** | `new(expr)` 表达式初始化语法、实验性 `simd/archsimd` 向量类型与内联语义（`GOEXPERIMENT=simd`） |
| **`go 1.27`–`1.28`** | Go 1.27 标准库/运行时接口演进、Go 1.28 `cgobindings`（`CGO_ENABLED=bindings` 与 `cgobindings` 构建标签）及新增语言特性，统一由版本特征表 `langver.Supports(ver, Feature)` 门控 |

### 1.2 编译器自身库兼容性
- 根模块 `github.com/xgo-dev/llgo2` 的 `go.mod` 固定为 `go 1.20`，零外部依赖、零 CGo；
- 即使在 **Go 1.20 宿主机工具链** 下导入 `llgo2` 作为库，依然能够完整解析、类型检查并编译 `go 1.20`–`go 1.28` 的用户代码。

---

## 2. 源码指令规范（单遍解析契约）

所有注释指令**必须在词法/语法单遍扫描阶段（`syntax.Parse` `PragmaHandler`）一次性解析为强类型 `directive.Pragma`** 并挂载到目标声明或文件节点，严禁后续阶段重复扫描源码文本。

### 2.1 词法前缀格式

| 原始注释前缀 | 规范化命名空间 | 说明 |
| :--- | :--- | :--- |
| `//go:<name> [args]` | `go:<name>` | 标准 Go 编译器指令（`//` 与 `go:` 间不可有空格） |
| `//llgo:<name> [args]` 或 `// llgo:<name> [args]` | `llgo:<name>` | LLGo 扩展指令（兼容 `//` 后带单个空格的历史写法） |
| `//llgointernal:<name> [args]` | `llgointernal:<name>` | LLGo 运行时内部指令（严格无空格） |
| `//export <name>` 或 `//export\t<name>` | `export` | cgo/C 导出指令 |

### 2.2 标准 Go 指令完整清单

| 指令 | 作用域 | 语义契约 |
| :--- | :--- | :--- |
| `//go:build <expr>` / `// +build` | 文件 | 构建标签过滤与 `FileVersion` 判定 |
| `//go:linkname <local> [target]` | 包级 `func`/`var` | 符号链接与外部 ABI 绑定（见第 3 节） |
| `//go:noinline` | `func` | 禁止中端与后端内联该函数（不接受参数） |
| `//go:nosplit` | `func` | 禁止插入栈/协程抢占检查点；标记为运行时低层函数（不接受参数） |
| `//go:noescape` | 无体 `func` | 声明指针参数不逃逸到堆或返回值（不接受参数） |
| `//go:uintptrescapes` | `func` | 声明 `uintptr` 参数可能持有从指针转换的存活引用，调用期钉住对象（不接受参数） |
| `//go:nointerface` | 方法 | 禁止通过接口动态分派（不接受参数） |
| `//go:embed <patterns...>` | 包级 `var` | 编译期静态嵌入文件（`string` / `[]byte` / `embed.FS`） |
| `//go:wasmimport <module> <name>` | 无体 `func` | 声明 WebAssembly 宿主导入函数（必须恰好 2 个参数；多条时最后一条生效，即使畸形也报错） |
| `//go:wasmexport <name>` | 有体 `func` | 导出 WebAssembly 模块函数（仅单名称参数） |
| `//go:cgo_*` | 包级（cgo 生成） | cgo 工具生成的链接与符号导入指令 |

### 2.3 LLGo 扩展与内部指令完整清单

| 指令 | 作用域 | 参数与校验规则 | 语义契约 |
| :--- | :--- | :--- | :--- |
| `//llgo:link <LocalOrType.Method> <target>` | `func` / 方法 | 必填 2 段参数；声明必须带占位 Go 函数体（编译时忽略） | 绑定函数或方法到 `C.` / `stdcall.` / `llgo.` / `llvm.` 目标（无需 `import "unsafe"`；方法将接收者作为首个 C 参数） |
| `//llgo:cdecl` | `type` | **不接受参数**；不可与其他调用约定指令冲突 | 声明 C `cdecl` 调用约定的原生函数指针类型（或旧版原生布局结构体） |
| `//llgo:stdcall` | `type` | **不接受参数**；不可与其他调用约定指令冲突 | 声明 Windows `stdcall` 调用约定的原生函数指针类型（仅 386 区分，amd64/arm64 统一原生 ABI） |
| `//llgo:type C` / `//llgo:type stdcall` | `type` | **已弃用兼容写法**（产出结构化弃用警告，提示替换为 `//llgo:cdecl` / `//llgo:stdcall`）；其他 `//llgo:type <other>` 保留忽略 | 等价于 `//llgo:cdecl` / `//llgo:stdcall`；不可与新指令重复并存 |
| `//llgo:nonblocking` | `func` / 方法 | **不接受参数** | **LLGo2 新增**：显式声明外部 C 函数为绝不阻塞且不回调 Go 的纯叶函数，跳过默认 `enterC/exitC` 安全包裹走 ~2 ns 直调（可配 `-check-nonblocking` 调试校验） |
| `//llgo:export <name>` | 有体 `func` | 必填 1 个导出名 | `//go:wasmexport <name>` 的兼容别名 |
| `//llgo:env` | `func` | 无参数 | 强制标记函数入口携带闭包环境参数 |
| `//llgo:skip <names...>` / `//llgo:skipall` | `package` | 符号名列表 / 无参数 | 声明跳过指定或全部 Go 符号的代码生成（供补丁/替代包使用） |
| `//llgointernal:tls` | 包级 `var` | **不接受参数**；不可与 `gls` 冲突 | 声明线程局部存储（Thread-Local Storage）包变量 |
| `//llgointernal:gls` | 包级 `var` | **不接受参数**；不可与 `tls` 冲突 | 声明协程局部存储（Goroutine-Local Storage）包变量 |
| `//llgo:threadlocal` / `//llgo:goroutinelocal` | — | **显式报错拒绝** | 提示迁移至 `//llgointernal:tls` / `//llgointernal:gls` |

---

## 3. 符号链接命名空间规范（Prefix × Body 正交矩阵）

`//go:linkname` 与 `//llgo:link` 的目标字符串由**命名空间前缀**决定 ABI 与语义类别，由**是否带函数体**决定定义/导出或引用：

### 3.1 函数与方法规则

| 命名空间前缀 | 语法形式 | 带函数体（`//go:linkname`） | 仅原型（`//go:linkname`） | `//llgo:link`（必带占位体） |
| :--- | :--- | :--- | :--- | :--- |
| **Go（无扩展前缀）** | `<name>` 或 `<pkgPath>.<name>` | 定义 Go ABI 符号 | 引用外部 Go ABI 符号 | 不支持（仅 `go:linkname`） |
| **`C.`** | `C.<manglingName>` | **导出 C ABI 入口**（自动生成外来线程/GC 边界守卫） | 引用外部 C/C++ 函数（默认带 `enterC/exitC` 安全包裹） | 引用外部 C/C++ 函数或方法（忽略占位体） |
| **`stdcall.`** | `stdcall.<manglingName>` | 导出 `stdcall` 入口（**仅 Windows 允许，非 Windows 报错**） | 引用外部 `stdcall` 函数（非 Windows 报错） | 引用外部 `stdcall` 函数或方法（非 Windows 报错） |
| **`py.`** | `py.<attrName>` | **编译报错拒绝** | 引用 Python 模块函数（包须声明 `const LLGoPackage = "py.<module>"`） | 不支持 |
| **`llgo.`** | `llgo.<op>` | 忽略或按内建展开 | 展开为编译器内置指令（见第 6 节） | 展开为编译器内置指令（忽略占位体） |
| **`llvm.`** | `llvm.<name>[.<overload>]` | — | 展开为受检 LLVM 内联指令（见第 7 节） | 展开为受检 LLVM 内联指令（忽略占位体） |

### 3.2 变量规则

| 声明形式 | 前缀 | 语义与校验规则 |
| :--- | :--- | :--- |
| `//go:linkname V C.<sym>` / `stdcall.<sym>` | `C.` / `stdcall.` | **extern 外部存储引用**；**禁止带 Go 初始化表达式**；若 `V` 为函数类型，则采用 1-word 原生函数指针表示并绑定对应调用约定；`stdcall.` 非 Windows 报错；多次绑定同名符号共享同一外部存储 |
| `//go:linkname V <name>` / `<pkg>.<name>` | 无扩展前缀 | 标准 Go `gc` 合并存储语义：无初始化器仍为零值定义；单非零静态初始化可与零值定义合并；双非零静态初始化报错；函数变量保持 2-word Go 闭包语义 |
| `//go:linkname V llgo.*` / `llvm.*` / `py.*` | `llgo.` / `llvm.` / `py.` | **编译报错拒绝**（不可用于变量） |

---

## 4. 包级元数据常量规范（`LLGoPackage` 与 `LLGoFiles`）

### 4.1 `const LLGoPackage = ...`

| 常量值格式 | 分类 | 语义 |
| :--- | :--- | :--- |
| 未声明 | `PkgNormal` | 普通 Go 包 |
| `"link"` | `PkgLinkIR` | 链接级内部包（按需链接 LLVM IR / 归档） |
| `"link: <flags/libs>"` | `PkgLinkExtern` | 声明外部原生库链接参数（支持白名单 `$(pkg-config ...)` / `$(llvm-config ...)` 命令替换） |
| `"decl"` 或 `"decl: <param>"` | `PkgDeclOnly` | 仅声明包（不生成自身实现代码） |
| `"noinit"` | `PkgNoInit` | 禁用包初始化函数 `init` 生成 |
| `"py.<module>"` | `PkgPyModule` | 绑定至指定 Python 模块名，供包内 `py.<attr>` 符号解析 |
| 其他值（如 `true`） | `PkgLLGo` | 标记为 LLGo 原生绑定包 |

### 4.2 `const LLGoFiles = "[<cflags>:]file1[;file2;...]"`
- 无类型字符串常量，与 Go 文件名后缀及 `//go:build` 自然组合；
- 文件列表以 `;` 分隔，支持 `.c` / `.cpp` / `.cc` / `.m` / `.mm` / `.S` 等原生源文件（推荐置于 `_wrap/` 目录）；
- 可选 `<cflags>:` 前缀允许白名单命令替换（**仅允许 `pkg-config` 与 `llvm-config`**，严禁任意 shell 执行）；
- 所有头文件传递依赖通过 depfile 纳入增量缓存指纹。

---

## 5. 类型布局、闭包 ABI 与 C 变参规范

### 5.1 单一规范类型布局（`*layout.Context`）
以下规则同时作用于编译期 `unsafe.Sizeof` / `Alignof` / `Offsetof`、运行时 `abi.Type` / `reflect` 与 DWARF 调试信息：
1. **Go 函数值 / 闭包（2-word）**：所有普通 Go `func` 类型均为 `{codePtr, envPtr}`（`2 * GoWordSize`）。
   - 普通 Go 函数与 C 函数封装为 `{entry, nil}`；`env == nil` 表示物理入口无 env 参数。
   - 仅捕获零尺寸变量的闭包降级为无 env 入口。
   - 单指针捕获（`*T`、`map`、`chan`、`unsafe.Pointer` 或单变量地址）在支持隐藏寄存器（`nest` / `swiftself`）的原生平台上直接通过 `env` 寄存器传递，无需堆分配包装结构（运行期 `nil` 值用非空哨兵全局地址编码以保持 `env != nil` 不变量）。
   - WebAssembly 及无隐藏寄存器目标采用显式首个 `env` 形参。
2. **原生函数指针（1-word）**：标注 `//llgo:cdecl` 或 `//llgo:stdcall` 的函数类型占 `PointerSize`（Wasm32 为 4B，64 位原生为 8B），**拒绝接收捕获外部状态的 Go 闭包**（必须为直接函数引用）。
3. **`structs.HostLayout`**：
   - 结构体包含 `_ structs.HostLayout`（含别名、自定义标记类型或泛型实例化）时采用宿主原生字段对齐布局；
   - 不改变内部普通 Go `func` 字段的 2-word 闭包表示（原生回调字段须显式使用 `//llgo:cdecl`/`//llgo:stdcall` 类型）；
   - 不向嵌套或外层结构体隐式传递；非空结构体末尾零尺寸字段保留 Go 保护性尾部填充；
   - 仅 `structs.HostLayout` 自身**不缩窄** Wasm32 上普通 Go 字段的 8B 槽位宽度；旧版结构体级 `//llgo:cdecl` / `//llgo:type C` 在 Wasm32 上保持 4B 物理指针槽位布局以兼容既有绑定。
4. **`sync/atomic.align64`**：在 32 位目标上强制 8 字节对齐。
5. **精确指针前缀**：每个类型布局同时计算 `PtrBytes`（含指针前缀字节数）与精确 `PtrBitmap`，供 `gogc`、`linear-gc` 与 `abi.Type` 复用。

### 5.2 C 变参函数语义（`__llgo_va_list`）
- 绑定到 `C.` 的函数或方法声明中，最后一个形参若为变参（约定名为 `__llgo_va_list ...any` 或同类 C 变参形式），采用 **C ABI 变参调用约定**：
  - 不分配 Go `[]any` 切片；
  - 按 C 标准执行默认实参提升（`float32 → float64`、小于 `int32` 的整型提升为 `int32`/`uint32`）；
  - 提升方法包装器（Promoted C Variadic Methods）在托管原生目标上满足标量定参 + 指针接收者契约时允许透传，其余不受支持场景在编译期报明确错误。

---

## 6. 编译器内置指令规范（`llgo.*` 完整清单）

所有绑定到 `llgo.<name>` 的声明在前端 `HIR` 构建阶段一次性识别并校验，中后端统一映射为专用 MIR 节点：

| 类别 | 完整指令清单 | 语义摘要 |
| :--- | :--- | :--- |
| **C 字符串与栈/堆辅助** | `cstr`、`allocCStr`、`allocaCStr`、`allocaCStrs`、`alloca`、`aesAlloca`、`stackSave` | 编译期 `\0` 结尾 C 字符串常量、栈分配、C 字符串数组构造与栈指针保存 |
| **指针与字符串低层原语** | `advance`、`index`、`string`、`stringData`、`boolToUint8`、`noescape`、`keepAlive` | 指针算术、数组/指针下标、零拷贝 Go string 构造/取数据指针、逃逸屏障与 GC 保活 |
| **函数、闭包与运行时元信息** | `funcAddr`、`funcPCABI0`、`closureEnv`、`interfaceKindUsed`、`deferData`、`skip`、`unreachable` | 函数物理地址、闭包环境提取、接口类型使用探测、defer 上下文、空操作与不可达标记 |
| **非局部跳转与内联汇编** | `sigjmpbuf`、`sigsetjmp`、`siglongjmp`、`setjmp`、`longjmp`、`asm`、`syscall` | Panic/Recover/C 异常处理跳转原语、LLVM 内联汇编与系统调用内联 |
| **原子内存操作** | `atomicLoad`、`atomicStore`、`atomicStoreUnordered`、`atomicAddRelaxed`、`atomicCmpXchg`、`atomicCmpXchgOK`、`atomicAddReturnNew`、`atomicXchg`、`atomicAdd`、`atomicSub`、`atomicAnd`、`atomicNand`、`atomicOr`、`atomicXor`、`atomicMax`、`atomicMin`、`atomicUMax`、`atomicUMin` | 直接映射为 MIR/LLVM 原子指令（支持内存序与 RMW） |
| **Python 生态构造原语** | `pystr`、`pyList`、`pyTuple` | 编译期/低开销 CPython 字符串、列表与元组对象构造 |
| **经典 cgo 运行时内联** | `_Cfunc_CString`、`_Cfunc_CBytes`、`_Cfunc_GoString`、`_Cfunc_GoStringN`、`_Cfunc_GoBytes`、`_Cfunc__CMalloc`、`_cgoCheckPointer`、`_cgo_runtime_cgocall` | 经典 `import "C"` 胶水原语（`llgo2` 中直接降级为原生 `ForeignCall` + 默认 `enterC/exitC`） |
| **数值/位转换与向量** | `float32FromBits`、`float32Bits`、`float64FromBits`、`float64Bits`、`umulOverflow`、`simd` | 位重解释、无符号乘法溢出检查与 `simd/archsimd` 向量操作 |

---

## 7. 受检 LLVM 内联规范（`llvm.*` 完整清单）

绑定到 `llvm.<name>`（支持基础名自动推断重载或完整重载名如 `llvm.fshl.i8`）必须为非泛型、非方法、非变参函数，仅允许以下**可移植数学、位运算与内存操作家族**（不支持架构私有内联或裸向量签名）：

- **位运算**：`llvm.abs`、`llvm.bitreverse`、`llvm.bswap`、`llvm.ctlz`、`llvm.cttz`、`llvm.ctpop`、`llvm.fshl`、`llvm.fshr`
- **整数最值、饱和与溢出算术**：`llvm.smax`、`llvm.smin`、`llvm.umax`、`llvm.umin`、`llvm.sadd.sat`、`llvm.uadd.sat`、`llvm.ssub.sat`、`llvm.usub.sat`、`llvm.sshl.sat`、`llvm.ushl.sat`、`llvm.sadd.with.overflow`、`llvm.uadd.with.overflow`、`llvm.ssub.with.overflow`、`llvm.usub.with.overflow`、`llvm.smul.with.overflow`、`llvm.umul.with.overflow`
- **浮点数学、舍入与饱和转换**：`llvm.fabs`、`llvm.sqrt`、`llvm.sin`、`llvm.cos`、`llvm.exp`、`llvm.exp2`、`llvm.log`、`llvm.log2`、`llvm.log10`、`llvm.pow`、`llvm.powi`、`llvm.fma`、`llvm.fmuladd`、`llvm.floor`、`llvm.ceil`、`llvm.trunc`、`llvm.rint`、`llvm.nearbyint`、`llvm.round`、`llvm.roundeven`、`llvm.copysign`、`llvm.minnum`、`llvm.maxnum`、`llvm.minimum`、`llvm.maximum`、`llvm.fptosi.sat`、`llvm.fptoui.sat`
- **内存操作**：`llvm.memcpy`、`llvm.memcpy.inline`、`llvm.memmove`、`llvm.memset`、`llvm.memset.inline`（`.inline` 变体要求长度与 `volatile` 标志均为编译期常量；不插入 Go GC 写屏障）

**`immarg` 校验规则**：凡含必须为编译期常量形参（如 `ctlz` 的 `zeroIsPoison`、`memcpy` 的 `isvolatile`、`.inline` 的 `len`）的内联，每次调用处必须在前端校验实参为编译期常量，且**禁止取其函数值或直接用于 `go`/`defer`**。

---

## 8. `simd/archsimd`、WebAssembly 与 Embedded 语言级契约

1. **SIMD（`simd/archsimd`）**：支持 Go 1.26+ 向量类型与算术/加载/存储/掩码/置换/点积/AES/伽罗瓦仿射等方法族的 MIR 识别与目标硬件多版本化（FMV）降级。
2. **WebAssembly（J32 / J64 / W32）**：
   - Go 源码统一采用 64-bit Go word 模型（`int`/`uint`/`uintptr`/Go 指针 = 8B）；
   - Memory32（J32 / W32）物理地址为 `i32`，类型化加载切片/字符串头及从 C 值传递进入 Go 时自动清零数据指针高 32 位；
   - `//go:wasmimport` / `//go:wasmexport`（及 `//llgo:export`）遵循 Go 标准 Wasm 参数映射（`bool`→`i32`，指针/`uintptr`→`i32`/`i64`，`string`→`(ptr, len)`）。
3. **Embedded 裸机/MCU**：
   - 支持声明式 `-target` 板级配置（约 290+ 目标）、自定义链接脚本、输出格式（`-obin`/`-ohex`/`-oimg`/`-ouf2`/`-ozip`）与 `//llgo:nosplit` 中断安全函数契约。
4. **C 调用安全默认规则**：
   - 所有普通 `C.` / `stdcall.` / `cgo` / `cgobindings` 调用默认带轻量 `enterC/exitC` 安全包裹与 `sysmon` P 移交；仅编译器白名单纯叶函数或显式 `//llgo:nonblocking` 跳过包裹。
