# 竞品、官方编译器与原有研究分支调研分析

> 本文档汇总 `llgo2` 架构设计前期的参考项目剖析、原有实现痛点复盘与前沿研究分支实测数据，与 `doc/design/` 下的正式设计文档清晰隔离。

---

## 1. 参考项目核心设计剖析

### 1.1 [Gaurav-Gosain/marmot](https://github.com/Gaurav-Gosain/marmot)（MLIR + LLVM Go 编译器）
- **核心亮点**：
  - **高语义 Go IR（MLIR `go` Dialect）**：在降级到 LLVM IR 之前保留 Go 语义（分配、索引/边界检查、接口调用、defer、字符串拼接、计数循环），从而高效执行 Escape、BCE、Devirt、OpenDefer、循环向量化与自动并行化。
  - **开发态 / 发布态双轨编译**：开发态采用自研极速直出机器码后端 **Tier-0**（绕过 LLVM，单函数编译比 LLVM -O2 快 10×+）+ 后台空闲核运行 Tier-1 LLVM 编译缓存（空改动重建 0.05s，改 1 行 main 重建 0.59s）；发布态 `-release` 启用全程序优化（WPO），`hello` 仅 148 KB、`fmt.Println` 仅 665 KB，43 个基准几何平均比官方 Go 快 1.6×。
  - **零开销 C 互操作与现代工具链**：C 函数直接在 goroutine 栈上原生直调（空 C 调用 2.3 ns vs Go cgo 33–57 ns），发布态支持 C+Go 联合优化；提供带精确源码 Span、修复建议和 Agent JSON/MCP 的现代诊断系统。
- **不直接照搬的原因**：
  - 强依赖 C++ / CMake / MLIR 22，违背 `llgo2` **Go 1.20 纯 Go 零依赖库可导入**目标；
  - 仅覆盖 macOS arm64 / Linux x86-64，缺乏 Windows、完整 Wasm 与 290+ 嵌入式 MCU 目标；
  - 采用传统有栈 M:N goroutine，未解决大规模挂起内存与低 RAM MCU 并发问题。

### 1.2 [xgo-dev/llgo#3220](https://github.com/xgo-dev/llgo/pull/3220)（原有 LLGo 多模块与纯 Go 前端演进）
- **核心成果（值得继承）**：
  - 确立根模块 `go 1.20` 零外部依赖隔离原则（`GOWORK=off CGO_ENABLED=0` 守卫）与多模块 `go.work` 布局；
  - 确立**单一规范类型布局上下文**，消除历史上的 `gocvt` 类型图克隆；
  - 实践 `GOROOT` 源码级运行时/标准库复用与 `runtimeaudit` 归属审计门禁；
  - 落地 ThinLTO 持久化缓存（85 包增量链接从 8.58s 降至 2.61s）与确定性归档路径。
- **原有实现的历史包袱（重写要彻底解决的痛点）**：
  1. **沿用 `x/tools/go/ssa` 静态分析 IR**：堆指针对象图 GC 压力大、缺少显式 `Mem` 令牌、热路径增加中端时变成双 SSA（`ssa → mir`）；
  2. **缺乏按需懒解码的 Unified IR**：增量导出命中后若需要跨包内联体或泛型模板，不得不触发二次前端从源码重试；
  3. **依赖 `github.com/xgo-dev/llvm`（逐指令 CGo 封装）**：每包产生数万至数十万次 Go↔CGo 跨越，LLVM-C API 残缺（缺 C++ `PassBuilder`/完整 TBAA/内存 LTO）、内存释放脆弱；
  4. **二进制体积与反射表未深度裁剪**，且 Wasm 仍依赖定制 Binaryen Asyncify。

### 1.3 Go 官方编译器 (`cmd/compile`)
- **重点借鉴设计**：
  - **Unified IR（`cmd/compile/internal/noder` + `pkgbits`）**：分节索引的紧凑类型化 IR，既作跨包缓存又作按需懒解码输入（内联与泛型零重试）；
  - **轻量 `syntax` + `types2`**：内存减半、原生 `PragmaHandler` 单遍指令解析、严格 `gover` 逐文件版本门控；
  - **扁平 Arena SSA（`cmd/compile/internal/ssa`）**：`[]Value`/`[]Block` + 显式 `Mem` 令牌 + `prove` (BCE) + 开放编码 defer；
  - **链接器/编译器反射方法表死代码裁剪（`deadcode`）**：官方 `net/http` 仅 3.48 MiB 的核心秘诀。

---

## 2. 两大无栈协程研究分支实测复盘

### 2.1 [cpunion/llgo#394](https://github.com/cpunion/llgo/issues/394)（`llvm-coro-v2-gogc` vs Go 1.27.3，2026-12-04）
- **重大突破**：
  - 自底向上包级 `MaySuspend` 两层栈不变量（`Scheduler -> Async* -> Plain*`），100% 增量缓存不变，且引入 `MaySuspendWithStaticParams` 消除静态高阶函数异步传染；
  - 并发微基准 **22 / 23 胜出 Go**（Channel/Select 快 **3.8×–4.6×**，Handoff 快 1.6×–2.0×，`pipeline-16w-P4` 快 **44%**）；
  - 自研混合写屏障并发三色 `GoGC`：256 MiB 活堆 STW 仅 **0.13 ms**，稳态 Churn 探针延迟远优于 Go（`0.28–0.68 ms` vs `4.2–50.4 ms`）。
- **暴露出的关键瓶颈与教训**：
  1. **LLVM `CoroSplit` 脆弱性**：LLVM 22 的 `sroa` 会触发 `CoroFrame` 逃逸跟踪盲区，`early-cse` 会引发 Apple Silicon 128-bit SIMD store-to-load 停顿；且无法在分配帧之前执行 Go 级同步快路径；
  2. **编译体积膨胀**：`net/http` Stripped 达 **18.13 MiB**（Go 为 3.48 MiB，5.21×），主因是未裁剪的反射/接口方法表、通用运行时符号与内联写屏障；
  3. **非 GC 运行瓶颈**：缺硬件指令内联（`math.Sqrt` 未降至 `fsqrt` 致 `nbody` 慢 16.7×，`crypto/sha256` 缺 ARM64 SHA2）以及 Map 桶布局（`map-ops` 慢 2.09×、RSS 高 63%）。

### 2.2 [cpunion/go#321](https://github.com/cpunion/go/issues/321)（`coro/v2-beat-go-20261201` vs 官方 Go，2026-12-04）
- **重大突破**：
  - **纯 Go IR 四阶段无栈降级**（`plan → cfg → frame → lower/callable`），彻底摆脱 LLVM `CoroSplit`；
  - **`try_sync` / `ordinaryEntry` 同步快路径**：在分配协程帧之前尝试同步完成，避免无阻塞场景堆分配；
  - **非逃逸局部变量提升 + 帧融合**（commit `86a80d5a27`）：S2 RPC 堆分配暴降 **−81.74%**（`20,188 → 3,679 B/req`），CPU 反超官方 Go（**−2.89%**）；
  - **海量挂起内存优势**：`MassivePark100k` 耗时仅官方 Go 的 **0.231×**，峰值 RSS **37.98 vs 275.60 MiB（−86.2%）**。
- **暴露出的关键权衡**：
  - 全量展开（`coro-all`）会使服务体积增长 **+89.6%**（`18.08 MiB` vs `9.54 MiB`），而精准按需展开（`coro-pkg`）仅增 **+4.1%**（`9.93 MiB`）。

---

## 3. 调研结论汇总 → 指导 `llgo2` 架构决策

1. **淘汰 `x/tools/go/ssa` 热路径** → 采用 Go 官方风格的 **`Unified HIR → 扁平 Arena Go-MIR`**。
2. **前端不重造轮子** → 路线 B：薄同步官方 Go 1.28 `syntax` + `types2` + `PragmaHandler` 严格单遍解析 + 外部侧表。
3. **无栈协程自己实现（纯 Go `mir/coro`）** → 融合 `#394` 的 `MaySuspend` 与 `#321` 的 `try_sync`/帧融合，配合三级防饿死抢占，一套状态机通吃 Native / Wasm（干掉 Asyncify）/ Embedded / Tier-0。
4. **淘汰 `github.com/xgo-dev/llvm`** → 自研 `backend/llvm` 批量 C++20 Shim（每包 1 次 CGo），释放 LLVM 22 全部优化能力并大幅加速编译。
5. **从 Day 1 内建体积与性能护城河** → MIR 反射/死方法裁剪、硬件内联、SwissTable Map、默认安全包裹 `enterC/exitC` 与分目标渐进全精确 GC。
