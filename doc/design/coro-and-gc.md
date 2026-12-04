# 无栈协程与内存管理专题设计

本文档详细阐述 `llgo2` 中**统一无栈协程**（融合 [cpunion/llgo#394](https://github.com/cpunion/llgo/issues/394) 与 [cpunion/go#321](https://github.com/cpunion/go/issues/321)）与**模块化内存管理/GC**的协同设计。

---

## 1. 无栈协程：融合两大研究分支的统一 Go-MIR 方案

### 1.1 来自两个研究分支的关键经验

| 维度 | `cpunion/llgo#394` (`llvm-coro-v2-gogc`) | `cpunion/go#321` (`coro/v2-beat-go-20261201`) | **LLGo2 统一设计（`mir/coro`）** |
| :--- | :--- | :--- | :--- |
| **挂起分析** | 自底向上包级 `MaySuspend`，严格维持 `Scheduler -> Async* -> Plain*` 两层调用栈（100% 增量缓存不变） | 包内 `Plan` + `try_sync` + 跨包回调表 | **包级 `MaySuspend` 存入 Unified IR 摘要，100% 缓存不变** |
| **状态机拆分点** | LLVM `coro-split`（踩中 LLVM 22 `sroa` 逃逸盲区、SIMD store-to-load 停顿，且难以做 Go 级快路径优化） | Go IR 四阶段（`plan → cfg → frame → lower`） | **在纯 Go `mir/coro` 完成拆分，LLVM / Tier-0 只看到普通函数** |
| **同步快路径** | 难以在分配协程帧前短路 | `try_sync` / `ordinaryEntry` 在调用栈上直接完成，不分配帧 | **一等支持 `try_sync` 快路径 + 非逃逸局部变量提升 + 帧融合** |
| **GC 帧扫描** | 必须在 `coro-split` 之后才能插入写屏障并识别堆帧 | 帧即标准 Go struct，GC 天然拥有精确指针位图 | **帧本身携带精确 `abi.Type` / `ptrdata` 前缀，零保守扫描协程帧** |
| **跨目标复用** | Wasm 仍需 Asyncify / Fiber；不支持 Tier-0 | 绑定 Go gc 后端 | **一套状态机通吃 Native M:N + Wasm（彻底取代 Binaryen Asyncify）+ Embedded 裸机 + Tier-0** |
| **代码体积** | 反射表 + 写屏障膨胀导致 `net/http` 18.13 MiB | `coro-pkg` +4.1%，`coro-all` +89.6% | **精确 `MaySuspend` 裁剪 + 紧凑分发桩 + MIR 反射/死方法裁剪** |

### 1.2 `mir/coro` 四阶段编译流水线

```mermaid
flowchart LR
    S1["Stage 1: MaySuspend\n(Bottom-up + StaticParam\n+ Unified IR Summary)"] --> S2["Stage 2: TrySync Plan\n(ordinaryEntry + Non-blocking FastPath\nBefore Frame Alloc)"]
    S2 --> S3["Stage 3: Liveness & Frame\n(Backward Liveness + Local Promotion\n+ Frame Fusion + ptrdata Prefix)"]
    S3 --> S4["Stage 4: Lower & Callable\n(F.resume / F.spawn / F wrapper\n+ Compact Dynamic Dispatch)"]
```

1. **Stage 1：精确挂起分析 (`MaySuspend` + `StaticParam`)**
   - 维持严格两层不变量：`Scheduler -> Async* -> Plain*`。
   - 不含 `ChanSend/Recv`、`Select`、`Sync/IO Wait`、`Defer/Recover` 且不调用 `Async` 函数的全部为 `Plain`，**零协程状态机、零额外开销、零体积增长**。
   - 继承 `llgo#394` 的 `MaySuspendWithStaticParams`：高阶函数（如 `sort.Slice`、`slices.SortFunc`、迭代器）绑定静态 `Plain` 回调时特化为 `Plain`，阻断异步传染。
   - 结果写入 `.llgounified` Section 1，保证跨包增量构建完全稳定。

2. **Stage 2：`try_sync` 快路径与 `ordinaryEntry` 规划（吸收 `go#321`）**
   - 对无竞争 `Mutex.Lock`、非阻塞 `Channel`、已就绪 `netpoll` I/O 以及只在尾部可能挂起的函数，在**分配协程帧之前**直接在当前工作线程原生栈执行同步快路径。
   - 命中快路径时：**零堆分配、零调度切换**，解决同步热点退化问题。
   - 仅在实际挂起时按需物化最小协程帧并挂入调度器。

3. **Stage 3：反向活性分析、局部变量提升与帧融合**
   - 仅将**跨越挂起点仍存活**的 SSA 值放入协程帧；挂起点之间的局部缓冲（如 `[4096]byte`）留在原生栈/寄存器，避免 `go#321` 早期出现的帧变量逃逸回归。
   - **帧融合（Frame Fusion）**：静态已知的单层子协程调用将子帧内嵌至父帧槽位，合并多次小分配。
   - **精确指针前缀**：将协程帧中所有含指针字段前移紧凑排列，直接匹配 `GoGC` 的 `ptrdata` 前缀扫描，非指针字段完全跳过。

4. **Stage 4：多目标可插拔调度后端**
   - 编译开关：`--coro=off | pkg | auto | all` 与 `--sched=coro | os-thread`，便于演进期持续 A/B 验证与极端场景回退。
   - **Native (`runtime/sched/mn`)**：M:N 工作窃取调度器，继承 `llgo#394` `corov2` 的 lock-free 本地队列、直接 handoff、kqueue/epoll/IOCP netpoll、批量 timer 堆。
   - **WebAssembly (`runtime/sched/wasm`)**：单线程事件循环调度器（JS Promise / WASI `poll_oneoff` 驱动 `resume`），**彻底移除 Binaryen Asyncify**，并可扩展至 WASI Threads 多 Worker。
   - **Embedded (`runtime/sched/baremetal`)**：无 OS 线程的协作式/中断驱动微调度器，挂起任务仅占数十字节帧内存，适配 32–256 KB SRAM MCU。

---

## 2. 模块化内存管理与垃圾回收架构（`runtime/mm`）

通过统一的编译器/运行时内存接口（分配快路径、`NoScan` 分类、写屏障钩子、安全点、根扫描回调、Finalizer/Cleanup/Weak 支持），按目标平台与构建标签挂载 4 种内存引擎：

| 引擎 | 默认目标 | 扫描模型 | 写屏障 | 核心特性 |
| :--- | :--- | :--- | :--- | :--- |
| **`gogc`** | Native（macOS / Linux / Windows） | **堆对象、协程帧、全局变量全精确位图**；仅活跃工作线程原生栈保守扫描 | 混合写屏障（Yuasa + Dijkstra） | 继承 `llgo#394` 成果：`mcache`/`mcentral`/`mheap` 分级分配、并发三色标记 + 后台异步 GC 协程、256 MiB 活堆 STW `< 0.13 ms` |
| **`linear-gc`** | WebAssembly（J32 / J64 / W32） | 精确堆/协程帧 + 影子根栈 | 单线程无屏障；WASI Threads 轻量屏障 | 纯 Go 零外部 C 依赖，体积 `< 15 KB`，支持 `runtime.AddCleanup` / `weak.Pointer` |
| **`tiny-gc`** | Embedded 裸机 / MCU | 极简非移动 Mark-Sweep（单块 SRAM 池） | 无 | 极低 RAM/Flash 占用，支持静态编译期堆界配置与中断安全点 |
| **`bdwgc` / `nogc`** | 兼容模式 / 实时零 GC 场景 | 保守 / 无回收（可选 Arena） | 无 | 兼容 `-tags nogc` 与 `LLGO_GC=bdwgc` |

### 关键工程优化点

1. **为什么 Native 默认推荐「协程帧精确 + 活跃原生栈保守」？**
   - 在无栈协程模型下，绝大多数挂起 goroutine 根本没有原生栈，只有精确类型化的堆帧；STW 只需扫描 `GOMAXPROCS` 条活跃工作线程的浅原生栈 + 寄存器，实测停顿仅 `0.05–0.13 ms`。
   - 无需引入 LLVM `gc.statepoint`，避免代码体积膨胀、DWARF 退化以及与零开销 C 调用 / Tier-0 后端的冲突。
   - `mir/gcpass` 保留生成完整栈图的扩展接口，未来如需移动式/分代 GC 可平滑演进。
2. **写屏障精准裁剪与体积控制（`mir/gcpass`）**
   - 栈局部写 100% 消除；无指针类型（`NoScan`）写 100% 消除；结合 SCC 循环敏感策略，热循环内按需内联快检，冷路径统一调用共享 out-of-line 写屏障桩，避免代码段膨胀。
3. **SwissTable Map 与 `NoScan` 分配快路径**
   - 直接解决 `llgo#394` 中 `map-ops` 耗时 2.09× 与 RSS +63% 的问题：采用 Go 1.24+ 同源的分组开放寻址 SwissTable 布局，并为 `int`/`string` 键生成特化快路径；无指针小对象直接路由至 `NoScan` span。
