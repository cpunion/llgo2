# 无栈协程、抢占机制与内存管理专题设计

本文档详细阐述 `llgo2` 中**统一无栈协程**（融合 [cpunion/llgo#394](https://github.com/cpunion/llgo/issues/394) 与 [cpunion/go#321](https://github.com/cpunion/go/issues/321)）、**防饿死多级抢占机制**与**模块化内存管理/GC**的协同设计，并重点给出**全精确 GC vs 混合精确 GC 的定量收益与代价对比**。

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
    S1["Stage 1: MaySuspend & Preempt\n(Bottom-up + StaticParam\n+ Loop Preemption Classification)"] --> S2["Stage 2: TrySync Plan\n(ordinaryEntry + Non-blocking FastPath\n+ Lazy Frame Materialization)"]
    S2 --> S3["Stage 3: Liveness & Frame\n(Backward Liveness + Local Promotion\n+ Frame Fusion + ptrdata Prefix)"]
    S3 --> S4["Stage 4: Lower & Callable\n(F.resume / F.spawn / F wrapper\n+ Compact Dynamic Dispatch)"]
```

1. **Stage 1：精确挂起与可抢占分析 (`MaySuspend` + `StaticParam` + `LoopPreempt`)**
   - 维持严格两层不变量：`Scheduler -> Async* -> Plain*`。
   - 不含阻塞原语、不含无界/长循环且不调用 `Async` 函数的全部为 `Plain`，**零协程状态机、零额外开销、零体积增长**。
   - 继承 `llgo#394` 的 `MaySuspendWithStaticParams`：高阶函数（如 `sort.Slice`、`slices.SortFunc`、迭代器）绑定静态 `Plain` 回调时特化为 `Plain`，阻断异步传染。
   - 结果写入 `.llgounified` Section 2，保证跨包增量构建完全稳定。

2. **Stage 2：`try_sync` 快路径与按需物化（吸收 `go#321`）**
   - 对无竞争 `Mutex.Lock`、非阻塞 `Channel`、已就绪 `netpoll` I/O 以及**仅因抢占检查点才可能挂起的计算循环函数**：
     - 在**分配协程帧之前**直接在当前工作线程原生栈执行同步快路径。
     - 未发生阻塞且未被抢占时（99.99% 场景）：**零堆分配、零调度切换**！
     - 仅当真正阻塞或命中 `g.preempt != 0` 时，才按需物化最小协程帧并让出调度器。

3. **Stage 3：反向活性分析、局部变量提升与帧融合**
   - 仅将**跨越挂起/抢占点仍存活**的 SSA 值放入协程帧；挂起点之间的局部缓冲（如 `[4096]byte`）留在原生栈/寄存器，避免 `go#321` 早期出现的帧变量逃逸回归。
   - **帧融合（Frame Fusion）**：静态已知的单层子协程调用将子帧内嵌至父帧槽位，合并多次小分配。
   - **精确指针前缀**：将协程帧中所有含指针字段前移紧凑排列，直接匹配 `GoGC` 的 `ptrdata` 前缀扫描，非指针字段完全跳过。

4. **Stage 4：多目标可插拔调度后端**
   - 编译开关：`--coro=off | pkg | auto | all` 与 `--sched=coro | os-thread`，便于演进期持续 A/B 验证与极端场景回退。
   - **Native (`runtime/sched/mn`)**：M:N 工作窃取调度器，继承 `llgo#394` `corov2` 的 lock-free 本地队列、直接 handoff、kqueue/epoll/IOCP netpoll、批量 timer 堆。
   - **WebAssembly (`runtime/sched/wasm`)**：单线程事件循环调度器（JS Promise / WASI `poll_oneoff` 驱动 `resume`），**彻底移除 Binaryen Asyncify**，并可扩展至 WASI Threads 多 Worker。
   - **Embedded (`runtime/sched/baremetal`)**：无 OS 线程的协作式/中断驱动微调度器，挂起任务仅占数十字节帧内存，适配 32–256 KB SRAM MCU。

---

## 2. 防饿死多级抢占机制（Preemption Architecture）

无栈协程若缺乏抢占能力，纯计算死循环（如 `for {}`）、超大循环、长时 C 调用或 `GOMAXPROCS=1` 环境极易导致其他协程饿死或 GC STW 无限等待。`llgo2` 从编译器与运行时协同设计**三级防饿死抢占体系**，同时确保不破坏热循环的 LLVM SIMD 自动向量化：

### 2.1 一级抢占：循环分块剥离（Loop Strip-Mining）+ 外层安全点（零向量化损失）
- **已知短有界叶循环 / 标注 `//llgo:nosplit` 的运行时内核**（如固定小常量次数循环、`internal/bytealg` 小块扫描）：保持纯 `Plain`，**零抢占检查开销**。
- **可计数大循环（Countable Loops，如 `for i := 0; i < n; i++`）**：
  - `mir/pass` 将内层循环按固定步长分块（Strip-Mining，如每块 `4096` 次迭代）：
    ```go
    // MIR 变换示意：内层块零分支，LLVM 100% 自由向量化；外层仅每 4096 次检查一次抢占标志
    for chunk := 0; chunk < n; chunk += 4096 {
        end := min(chunk+4096, n)
        for i := chunk; i < end; i++ { /* 纯净热循环：NEON / AVX2 全速向量化 */ }
        if unlikely(g.preempt != 0) { coroYield() } // 仅命中抢占时按需物化帧并让出
    }
    ```
  - **收益**：内层循环零分支，完美保持 Marmot 级别的 SIMD 向量化吞吐；外层每微秒级即可响应 `sysmon` 时间片抢占或 GC STW 请求；且借助 `try_sync` 按需物化，未被抢占时**零堆帧分配**。
- **不可计数/无界循环（`for {}`、链表遍历、`for !done`）与深度递归入口**：
  - 在回边或函数序言插入单条预测不跳转检查 `if unlikely(g.preempt != 0) { coroYield() }`。
  - 彻底保证 `for {}` 在 `GOMAXPROCS=1`、Wasm 单线程以及 Embedded 裸机上也**绝不饿死同级协程或阻塞 GC STW**！

### 2.2 二级抢占：C 调用 `enterC/exitC` + `sysmon` P 移交
- 所有普通 C / `cgo` / `cgobindings` 调用默认被轻量 `enterC/exitC` 包裹（详见 [c-interop-and-targets.md](c-interop-and-targets.md)）。
- 一旦 C 调用运行超过 `sysmon` 阈值（如 20 µs），后台监控线程立即将该 M 持有的 P 剥离并移交给其他空闲/新 M，确保外部 C 阻塞或重计算绝不饿死 Go 协程，也不阻塞 GC STW。

### 2.3 三级兜底（Native 异步抢占与 Wasm/Embedded 时钟驱动）
- **Native 平台**：`sysmon` 按时间片（默认 10 ms）或 GC STW 请求原子置位目标 G/P 的 `preempt` 标志；对于极少数未触发协作检查的极端路径（如超大单次叶汇编/第三方 `//llgo:nonblocking` 异常超时），预留基于 OS 信号（Unix `SIGURG` / Windows `SuspendThread`）的异步抢占与 P 剥离兜底。
- **WebAssembly 平台**：通过时间片预算（Host 周期时钟或 Worker 共享原子标志）置位 `g.preempt`，驱动外层循环安全点让出至浏览器事件循环/WASI 调度器，避免页面卡死。
- **Embedded 平台**：由硬件 SysTick / Timer 中断（ISR）原子置位 `g.preempt`，实现无 OS 线程下的确定性多任务时间片轮转。

---

## 3. 模块化内存管理与垃圾回收架构（`runtime/mm`）

通过统一的编译器/运行时内存接口（分配快路径、`NoScan` 分类、写屏障钩子、安全点、根扫描回调、Finalizer/Cleanup/Weak 支持），按目标平台与构建标签挂载 4 种内存引擎：

| 引擎 | 默认目标 | 扫描模型 | 写屏障 | 核心特性 |
| :--- | :--- | :--- | :--- | :--- |
| **`gogc`** | Native（macOS / Linux / Windows） | 堆对象、协程帧、全局变量**100% 精确位图**；原生栈扫描模式可配置（见第 4 节收益对比） | 混合写屏障（Yuasa + Dijkstra） | 继承 `llgo#394` 成果：`mcache`/`mcentral`/`mheap` 分级分配、并发三色标记 + 后台异步 GC 协程、256 MiB 活堆 STW `< 0.13 ms` |
| **`linear-gc`** | WebAssembly（J32 / J64 / W32） | **100% 全精确**（精确堆/协程帧 + 精确影子根槽） | 单线程无屏障；WASI Threads 轻量屏障 | 纯 Go 零外部 C 依赖，体积 `< 15 KB`，支持 `runtime.AddCleanup` / `weak.Pointer` |
| **`tiny-gc`** | Embedded 裸机 / MCU | 极简非移动 Mark-Sweep（精确协程帧 + 极浅单核栈） | 无 | 极低 RAM/Flash 占用，支持静态编译期堆界配置与中断安全点 |
| **`bdwgc` / `nogc`** | 兼容模式 / 实时零 GC 场景 | 保守 / 无回收（可选 Arena） | 无 | 兼容 `-tags nogc` 与 `LLGO_GC=bdwgc` |

---

## 4. 核心权衡分析：全精确 GC vs 混合精确 GC 的收益与代价对比

在 `llgo2` 的**无栈协程 + 非移动 `gogc` + 零开销 C 互操作**架构下，内存根集合分为四类：
1. **堆对象内部指针** → **100% 精确**（由 `*types.Context` 生成精确 `PtrBitmap` + `ptrdata` 前缀）
2. **全局变量 / BSS / Data** → **100% 精确**（`noptrdata`/`noptrbss` 物理分节 + 精确全局指针位图）
3. **所有挂起协程的栈帧（通常占总并发栈状态的 99%+）** → **100% 精确**（`mir/coro` 生成的协程帧本身是带精确 `PtrBitmap` 的堆结构）
4. **当前正在 CPU 上运行的 `GOMAXPROCS` 条工作线程的活跃原生栈**（通常仅 4~16 条、每条仅数 KB 的浅调用栈）→ **唯一存在“精确 vs 保守”分歧的区域**！

### 4.1 四种活跃原生栈扫描方案全面对比

| 评估维度 | 方案 A：**混合精确**（活跃原生栈保守，其余全精确） | 方案 B：**LLVM `gc.statepoint` 全精确**（`.llvm_stackmaps`） | 方案 C：**MIR 显式 Shadow-Stack 全精确**（仅跨安全点含指针函数） | 方案 D：**Tier-0 原生全精确 StackMap**（Go `cmd/compile` 同款） |
| :--- | :--- | :--- | :--- | :--- |
| **误保活风险（False Retention）** | 极低（仅在 `GOMAXPROCS` 条浅活跃栈上；64 位地址空间碰撞概率 `< 10⁻⁹`，退出当前函数即释放；仅 32 位平台略高） | **零**（100% 精确） | **零**（100% 精确） | **零**（100% 精确） |
| **STW 根扫描停顿** | 极低（实测 `< 0.05–0.13 ms`） | 极低（需查 PC→StackMap 表） | 极低（遍历链表极快） | 极低（查紧凑 PC 表） |
| **CPU 运行吞吐影响** | **0%（无损）**，LLVM 标量/SIMD/内联/寄存器分配零受限 | **−5% ~ −15%**（`addrspace(1)` + `RS4GC` 抑制部分 LICM/SROA/向量化并增加寄存器溢出） | **−3% ~ −10%**（函数入口/出口维护根帧链表及安全点前 spill 寄存器指针到栈槽） | **0%**（纯 Go 寄存器分配器原生产出） |
| **编译体积影响** | **0%**（零 StackMap 段开销） | **+10% ~ +25%**（`.llvm_stackmaps` 段 + 更多 spill 指令） | **+5% ~ +12%**（栈槽读写与链表维护指令） | **+3% ~ +6%**（类似 Go 紧凑 `pclntab` stackmap） |
| **内指针（Derived Pointer）处理** | 天然兼容（`gogc` 通过 span 基址查表找对象头） | 复杂（`RewriteStatepointsForGC` 对复杂 GEP / `unsafe.Pointer` / slice 内指针易生大量 base 追踪与边界缺陷） | 简单（MIR 层直接记录 base ptr + derived ptr 关系，不依赖 LLVM `addrspace(1)`） | 简单（MIR/Tier-0 直接记录） |
| **与 C 生态互操作性** | **完美**（原生 C 帧直接保守扫描，无需改变 C ABI 或指针地址空间） | 较差（`addrspace(1)` 与原生 `addrspace(0)` C 指针边界转换繁琐，且 C 帧仍无法精确） | **良好**（仅 Go 函数维护影子根栈，C 帧自然共存） | **良好** |
| **DWARF 调试 & 跨平台成熟度** | **100% 成熟**（支持全部 294+ LLVM 目标） | **中等偏弱**（仅成熟支持 x86-64/ARM64，对 32 位/RISC-V/Xtensa/Wasm 支持不全，易劣化 DWARF） | **100% 跨平台**（纯 MIR 变换，通吃所有 LLVM 目标与 Wasm/Embedded） | 仅限 Tier-0 支持的架构（ARM64/AMD64/Wasm32） |
| **未来支撑移动式 / 分代 GC** | 不可移动活跃栈直接引用的对象（可做非移动或 pin-based 部分移动） | 可移动（需 C 帧钉住） | 可移动（通过影子根槽直接更新指针） | 可移动 |

### 4.2 结论：`llgo2` 采用「分目标渐进全精确」双轨策略

综合收益与代价对比，**不在 LLVM 后端强绑定重型的 LLVM `gc.statepoint`（方案 B）**——在无栈协程架构下，99%+ 协程栈本就是精确堆帧，为了仅剩的几 KB 活跃原生栈去承受 LLVM Statepoint 的 `-5%~15%` 吞吐回退、`+15%` 体积膨胀、内指针/C 地址空间摩擦与嵌入式不兼容，**ROI 明显为负**。

相反，`llgo2` 从架构层面打通全精确能力，并按目标选择 ROI 最高的落地方式：

1. **MIR 层统一计算精确指针活性（Day 1 能力）**：
   - `mir/gcpass` 在所有目标上统一完成安全点精确指针活性分析，产出后端无关的 `SafepointLiveMap`。
2. **分目标最优落地**：
   - **WebAssembly (`linear-gc`)**：**默认 100% 全精确（方案 C：MIR 精简 Shadow-Stack）**。Wasm32 仅 32 位地址空间且无法扫描本地虚拟栈，MIR 精确影子根槽 + 精确协程帧是最优解。
   - **纯 Go Tier-0 后端**：**原生 100% 全精确（方案 D：Go 同款紧凑 StackMap）**，零额外运行指令开销。
   - **LLVM 后端 — 64 位 Native (`gogc`)**：
     - **默认方案 A（混合精确：堆 + 协程帧 + 全局 100% 精确，仅 `GOMAXPROCS` 条浅活跃原生栈保守）**，零吞吐/体积损失、100% DWARF 保真、完美兼容 C 帧。
     - **同步提供 `-gc-root=precise-shadow`（方案 C）全精确模式**：在 MIR 层自动插入精简精确根槽（仅覆盖含跨安全点指针的非叶函数），用于：① 32 位 Native 目标（消除 32 位误保活）；② 真实业务负载的定量 A/B 收益压测；③ 未来演进移动式/分代 GC 时零返工切换。

### 4.3 其他关键 GC 与运行时优化
1. **写屏障精准裁剪与体积控制（`mir/gcpass`）**：栈局部写 100% 消除；`NoScan` 类型写 100% 消除；结合 SCC 循环敏感策略，冷路径统一调用共享 out-of-line 写屏障桩，避免代码段膨胀。
2. **SwissTable Map 与 `NoScan` 分配快路径**：采用 Go 1.24+ 同源的分组开放寻址 SwissTable 布局 + `int`/`string` 键特化快路径，直接消除 `llgo#394` 中 `map-ops` 2.09× 耗时与 +63% RSS 的差距。
