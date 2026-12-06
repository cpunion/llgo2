# llgo2 Engineering Discussion Log

Chronological log of design discussions, benchmark baselines, root-cause findings, and confirmed decisions. Updated continuously so nothing is lost across sessions.

---

## 2026-12-05 — Performance Benchmarks (#321/#394), Dual-Mode I/O, Escape, SIMD, Plan9asm, ABI/Reflect

### Baseline Measurements (`darwin/arm64`, commit `9113615` + `9c5bbda`)
- **Compile speed (`net/http` + `crypto/tls` + `http2` + `mldsa` + `mlkem`, 166–167 pkgs, `-O 2`)**:
  - Cold build: **11.83s–11.99s** (after >1,000× speedup on `crypto/mldsa` from >90s → `<100ms` via >64B `memset`/`memmove`/direct-ptr `memequal`).
  - Warm incremental build: **195ms**.
- **Concurrency & Memory (`llgo2 -O 2` vs `Go 1.27.3`, P=1)**:
  - Wins: `buffered-100k` **0.928ms vs 1.902ms (2.05×)**, `handoff-50k` **1.031ms vs 7.923ms (7.68×)**, `select-50k` **0.459ms vs 2.138ms (4.66×)**, `parallel-4x5M` **5.302ms vs 20.763ms (3.92×)**, `park-10k` Peak RSS **13.27 MiB vs 38.23 MiB (2.88× lower)**.
  - Gaps diagnosed to exact root causes:
    - `park-10k` (139ms) / `spawn-batch-10k` (27ms): $O(N^2)$ singly-linked `g_all_coros` scan + per-spawn `calloc`/`free`.
    - `pipeline-16w` (37.8ms; P=4 stall): `rt_core.h` read `LLGO2_GOMAXPROCS` instead of `GOMAXPROCS`; `__llgo2_coro_run_sync` slept in `nanosleep(50µs)`.
    - `tcp-echo-2k` (34.6ms) / `http-json-200`: `netpoll.go` 1ms `poll(2)` + `Gosched()` loop exhausted 128 threads.
    - `nbody-5M` (527ms vs 162ms) & `spectralnorm-500` (14.9ms vs 8.5ms): `__llgo2_yield` lacked `inaccessiblememonly` + `stripmining.go` rejected nested countable loops (`30M` preemption polls killed register promotion).
    - `binary-trees-15` (192ms vs 82ms): `__llgo2_alloc_gc` called `calloc()` per node instead of TLS bump slabs.
    - `map-str-100k` (22.4ms vs 6.7ms): per-key `malloc` + per-value `calloc` in `rt_map.c`.
    - `sha256-16m` (475.8ms vs 14.4ms): `purego` scalar loop vs ARM64 SHA2 hardware asm (33×).
    - `sort-50k` (6.25ms vs 2.41ms) & `json-5k` (31.7ms vs 2.81ms): missing cross-pkg inlining + BCE + `jsonspec` coverage.
- **Stripped Binary Size (`darwin/arm64`)**:
  - `hello`: **50.0 KiB** vs Go 1,550.5 KiB (31× smaller).
  - `encoding/json`: **50.7 KiB** vs Go 2,436.2 KiB (48× smaller).
  - `net/http` (`ServeMux` only): **4,090.1 KiB** (`-Oz` + full `strip`) vs Go 3,562.9 KiB — caused by `http.DefaultTransport` package-level `init` pulling in `http2`/`tls`/`x509`/`mldsa`/`mlkem` (solvable via unused global init pruning → `<1.5 MiB`).
  - Full HTTP Client+Server+TLS+JSON+SHA256: **4,735.8 KiB (4.62 MiB)** vs Go 6,651.8 KiB (6.50 MiB, 29% smaller) and `llgo#394` 13.78 MiB (3× smaller).

### Key Decisions Confirmed (see `decisions-m19-m22.md` for full specs)
1. **Replace `setjmp` & `pthread` hot paths**: `_setjmp` + open-coded static defer immediately → Itanium DWARF `invoke`/`landingpad` zero-cost EH; atomic spin + OS futex (`__ulock_wait`/`SYS_futex`) replacing hot-path `pthread_mutex`/`pthread_cond`.
2. **Dual-Mode I/O & Scheduler**: Support both Mode 1 (`kqueue`/`epoll` Netpoller + stackless coro / pooled micro-fiber) and Mode 2 (Go-style Detach-M `entersyscall`/`exitsyscall` + `handoffp`), reusing unmodified GOROOT `internal/poll`/`net`/`net/http`.
3. **Escape Analysis Soundness**: Fixed loop-carried allocation aliasing (`computeLoopBlocks`) and 64 KiB / 128 KiB stack promotion caps (`9c5bbda`); next integrate `FlagNoEscape`, cross-pkg escape bitmaps in `exportcache`, slice/iface/closure/string-view promotion.
4. **Instruction-Complete Plan9 Assembly**: Default to real `.s` files (not `purego`/`math_big_pure_go`) via `driver.Plan9Translator` backed by `github.com/xgo-dev/plan9asm` (Phase 1: isolated `plan9asmll` + cache → `CompileLL`; Phase 2: pure-Go `.ll` emitter in-process).
5. **Intrinsics & `llgo.*`**: Dynamic support for ALL LLVM 22 intrinsics via `//go:linkname foo llvm.<any>` (~60 lines C++ in `cshim_emit.cpp`); shrink `llgo.*` to ~11 minimal essential primitives.
6. **SIMD**: First-class `TypeVector` + single `OpSIMD` + MIR-level FMV covering 100% Go 1.27 `simd/archsimd` & `simd` Midway.

### Additional Decisions Confirmed (2026-12-05 — ADR-08 Locked)
7. **Closure ABI = Option 2 (Uniform 1-word `*funcval` + native LLVM `swiftself` / Wasm static thunk)**:
   - `sizeof(func) == ptrSize`, `abi.Type == 48B`, `KindFunc` supports `TFlagDirectIface` (0-alloc `func -> any`), zero wrapper thunks on native for top-level Go functions and `funcval{cfunc_ptr}`.
8. **Zero-`libffi` `reflect.Call`/`MakeFunc` + pure-C `cabi` packer**:
   - No `libffi` anywhere. Compiler-generated `LinkOnceODR` `$rcall_<sig>` / `$rmakefunc_<sig>` thunks handle Go closures, top-level funcs, and `funcval{cfunc_ptr}` uniformly via `swiftself`; tiny pure-C `cabi` register/stack packer handles runtime `reflect.FuncOf` unseen signatures.
9. **Unified `internal/abi` RTTI**: Fix all 5 identified `TypeAssert`/`IfaceConv` traps (full method sig + unexported `PkgPath`, canonical anonymous type keys, typed `*abi.*Type` access, itab cache, single `abi.UncommonType` source of truth).

All ADR-01 through ADR-08 decisions are now approved; proceeding to execute M19–M22.

---

## 2026-12-05 — M19-Wave 1 & Wave 2 Landed (Verified on `darwin/arm64`)

### M19-Wave 1 (`178cbbd`) — Futex/Slab/Coro/Map/Stripmining/Defer
- Standard `GOMAXPROCS` + real `__llgo2_num_cpu()`, 4-byte OS Futex (`__ulock_wait`/`SYS_futex`) + `llgo2_fast_mutex`, 64 KiB TLS bump slabs (`__llgo2_alloc_gc`), $O(1)$ doubly-linked `g_all_coros` + intrusive `g_coro_free` freelist, `_setjmp`/`_longjmp` + 4-slot inline defer stack, contiguous map `vals` slab + chunked `key_arena` + cached 64-bit string hash + `OpMapMake` capacity hint, bottom-up nested loop stripmining + `inaccessiblememonly` on `__llgo2_yield`.
- Key wins vs Go 1.27.3 (`darwin/arm64`):
  - `handoff-50k`: P=1 **0.865ms vs 7.923ms (9.16×)**, P=4 **0.880ms vs 20.628ms (23.4×)**
  - `select-50k`: P=1 **0.466ms vs 2.138ms (4.59×)**, P=4 **0.459ms vs 6.377ms (13.9×)**
  - `buffered-100k`: P=1 **1.393ms vs 1.902ms (1.37×)**, P=4 **1.302ms vs 4.693ms (3.60×)**
  - `parallel-4x5M`: P=1 **5.381ms vs 20.763ms (3.86×)**, P=4 **5.206ms vs 15.159ms (2.91×)**
  - `spectralnorm-500`: **6.012ms vs 8.539ms (1.42×)** (was 14.86ms)
  - `binary-trees-15`: **39.423ms vs 82.329ms (2.09×)** (was 191.96ms)
  - `sort-50k`: **2.309ms vs 2.405ms (beats Go)** (was 6.25ms)
  - `nbody-5M`: **195.2ms** (down 2.71× from 527.5ms); `json-5k`: **5.70ms** (down 5.64× from 31.69ms); `park-10k`: **18.0ms** (down 7.7× from 139.3ms, RSS 13.27 vs 38.23 MiB).

### M19-Wave 2 — Dual-Mode `kqueue`/`epoll` Netpoller + Detach-M + Futex `sync.Cond` + Struct-Key Maps
- Implemented `runtime/c/rt_netpoll.c`: Mode 1 edge-triggered `kqueue`/`epoll` with refcounted `pd` freelist, microsecond futex wait, `pollSetDeadline` TOCTOU recheck; Mode 2 `__llgo2_entersyscall`/`__llgo2_exitsyscall` Detach-M P-handoff + `LLGO2_IO_MODE=auto|netpoll|detach`.
- Replaced `sync.Cond` spin stub with real OS futex `notifyList` directly overlaying Go `sync.notifyList`.
- Added compiler-emitted content-aware struct-key hash/eq helpers (`.llgo2.mkh.<tid>` / `.llgo2.mke.<tid>`) + `__llgo2_map_make_custom` for structs containing `string` fields (fixing `net/http.Transport` Keep-Alive `connectMethodKey` map reuse).
- Network wins vs Go 1.27.3 (`darwin/arm64`):
  - `tcp-echo-2k`: P=1 **18.68–24.97ms** (Go 21.64ms), P=4 **19.94–24.21ms vs Go 62.71ms (2.6×–3.15× faster; down from 550.3ms!)**
  - `http-json-200` (400 Keep-Alive reqs): `kqueue` P=1 **34.69ms**, P=4 **36.57ms** (`detach` P=4 **43.12ms**; previously hung).
- Full Go 1.20 zero-dep gate + full M0–M18 `./backend/llvm` (61.875s) PASS.

### M19-Wave 3a & 3b — Dynamic ALL LLVM 22 Intrinsics, Minimal `llgo.*`, Native Plan9 Hardware Crypto/BigInt Assembly
- **Wave 3a (`74f0f47`)**: Removed `directive/intrinsics.go` whitelist; dynamically resolved ALL LLVM 22 intrinsics (portable + arch-specific `llvm.aarch64.*`/`llvm.x86.*`) via `llvm::Intrinsic::lookupIntrinsicID` + `getIntrinsicSignature` + `getOrInsertDeclaration`; trimmed `llgo.*` to 12 minimal primitives; set `CPU: "apple-m1"` default on `darwin/arm64`.
- **Wave 3b**: Disabled `purego`/`math_big_pure_go` on native asm architectures (`amd64`/`arm64`/`386`/`arm`), using pure-Go in-process `internal/plan9asm` -> LLVM 22 `CompileLL` directly (achieving ADR-04 Phase 2 in-process with zero external deps!).
  - Added startup `internal/cpu.Initialize("")` before package `init()` so hardware feature flags (`HasSHA2`, `HasAES`, `HasCRC32`, `HasSHA512`, `HasSHA3`, `HasPMULL`, `HasATOMICS`) are enabled.
  - Added file-local assembly helper inlining (`inlineLocalAsmHelpers` for `bigmod.addMulVVWx` and `nistec.p256{Sub,Sqr,Mul}Internal<>`).
  - Implemented real LLVM IR lowering for all 29 ARM64 crypto/NEON instructions (`AESE`/`AESD`/`AESMC`/`AESIMC`, `SHA1*`, `SHA256*`, `SHA512*`, `VPMULL`/`VPMULL2`, `VEOR3`/`VBCAX`/`VRAX1`/`VXAR`, `VREV32`/`VREV64`/`VEXT`/`VSHL`/`VUSHR`/`VSRI`/`VDUP`/`VLD1R`/`VLD4R`/`VZIP1`/`VZIP2`/`VTBL`, `FMOVS`).
  - Fixed 6 real `internal/plan9asm` ARM64 lowering bugs: `VLD1.P`/`VST1.P` post-increment & 8B `.D1` mode, `MOVD.P`/`MOV*.W` pre/post-increment, 65-bit `ADCS`/`SBCS` carry/borrow flags, `VADD.D2`, `OpSym` memory load vs `$sym` address, and `RSP`/`SP` stack frame allocation.
  - **Measured `sha256-16m` (`darwin/arm64`)**: **`7.454 ms` vs Go 1.27.3 `11.634 ms` (1.56× FASTER THAN GO!! Down 63.8× from `475.8 ms`!)**
  - **Bit-exact E2E verification (`TestM19Plan9AsmCryptoAndBigIntCorrectness`)**: AES, AES-GCM, SHA-256, SHA-512, SHA-1, MD5, SHA-3, CRC32 (IEEE + Castagnoli), NIST P-256 (`ecdh.P256`), and `math/big` ALL match Go 1.27.3 bit-for-bit.
  - Also discovered that `crypto/elliptic.P256()` hit a generic instantiated RTTI/vtable key collision (`*nistCurve[*P224Point]` vs `*nistCurve[*P256Point]`), directly validating Step 3c (ADR-08 Part 3).

### M19-Wave 3c & 3d — Unified `internal/abi` RTTI, Option 2 1-Word `*funcval` + `swiftself`, Zero-`libffi` `reflect.Call`/`MakeFunc`, & Event-Driven `select` Waitqueue
- **Wave 3c (`191b4ff`, ADR-08 Part 3)**:
  - Fixed generic instantiated type identity (`formatNamedSym` with `TypeArgs` + local scope disambiguator in `hir/build_iface.go`; full `p.Path()` in `hir/build.go`), fixing `*crypto/elliptic.nistCurve[*P224Point]` vs `*nistCurve[*P256Point]` vtable collision.
  - Added full canonical structural identity keys (`typeCanonicalKey` + `makeCanonRTypeSym` + rich `typeDisplayName`) in `backend/llvm/cshim_rtti.cpp`, eliminating `LinkOnceODR` collisions for distinct anonymous structs/tags/funcs/interfaces.
  - Added thread-safe hashed `g_itab_cache` in `runtime/c/rt_iface_panic.c` for O(1) zero-alloc repeated dynamic interface assertions with full canonical method signature + unexported `PkgPath` matching.
  - Replaced hardcoded byte offsets (`56`, `64`, `23`) in `driver/overlays/runtime/reflect.go` with exact typed Go structs (`rtAbiType`, `rtAbiInterfaceType`, `rtAbiMapType`).
  - Verified via `TestM19UnifiedABIRTTIAndIfaceTraps` (including `crypto/elliptic.P256().ScalarBaseMult`).
- **Wave 3d (ADR-08 Parts 1 & 2)**:
  - **Uniform 1-Word `*funcval` + Native `swiftself` Closure ABI (Option 2)**:
    - `unsafe.Sizeof((func())(nil)) == 8` (1-word `*funcval`), `unsafe.Sizeof(abi.Type{}) == 48` (exact Go 1.27 parity), `KindFunc` sets `TFlagDirectIface` (0-alloc `func -> any` boxing + direct value-receiver vtable dispatch for `http.HandlerFunc` / named `map`/`chan`/`func` types).
    - Inline single-allocation `*funcval` env structs (`{ .fn, cap0, ... }`) for capturing closures, bound methods, `range-over-func` yields, and `defer` closures; static `LinkOnceODR` `{ ptr @fn }` constants for zero-capture func values (0 heap alloc).
    - Added `FuncDecl.HasClosureEnv` (wire flag `1<<3`) → LLVM `Attribute::SwiftSelf` on native targets (`X20` on arm64, `R13` on amd64), with `swiftcall`/`swift_context` helpers in `runtime/c/rt_core.h` for `defer`, `SetFinalizer`, `AddCleanup`, `abi.Type.Equal`, and `abi.MapType.Hasher`.
    - Emitted full `abi.FuncType` trailing `[InCount+OutCount]*abi.Type` + `IsVariadic` bit + non-null `abi.Type.GCData` bitmaps in `backend/llvm/cshim_rtti.cpp`.
  - **Zero-`libffi` `reflect.Value.Call`, `reflect.MakeFunc`, `reflect.Value.Method`, `reflect.FuncOf` & `funcval{cfunc_ptr}`**:
    - Implemented `runtime/c/rt_reflectcall.c` (`__llgo2_reflectcall`, `reflect.makeFuncStub`, `reflect.methodValueCall`) passing `*funcval` in `swiftself` (`X20`/`R13`) + native register/stack args + indirect return buffer (`X8`) + `ReturnIsPtr` mirroring.
    - Aligned unmodified GOROOT `reflect.intArgRegs`/`floatArgRegs` (`8/8` on arm64, `6/8` on amd64) and registered `callReflect`/`callMethod` hooks via virtual `llgo2_reflect_init.go` in `driver/loader.go` (zero GOROOT forks).
    - Verified via `TestM19FuncvalSwiftselfAndZeroLibffiReflectCall` (1.10s PASS: 8B func, 48B `abi.Type`, `DirectIface`, capturing closures, bound methods, raw `funcval{cfunc_ptr}` direct + `reflect.Call`, multi-return, slices, variadics, 10-arg stack spill, `reflect.MakeFunc`, and `reflect.FuncOf`).
  - **Event-Driven Multi-Channel `select` Waitqueue + `sysmon` & `main`-exit Fixes**:
    - Embedded 8 zero-alloc `llgo2_select_node` slots per `llgo2_coro` and `select_head` per `llgo2_chan` so blocking `select` (e.g. `net/http.(*persistConn).writeLoop`) parks at 0% CPU instead of busy-spinning `g_rq`.
    - Fixed `sysmon` to spawn replacement M's only when `active_cpu = g_busy_workers - g_detached_m_count < g_gomaxprocs`, and aligned `main.main()` completion exit with Go `runtime.main` (`fflush` + `_exit(0)` when daemon goroutines remain parked in netpoll).
  - **Gate**: Full Go 1.20 zero-dep gate + FULL M0–M19 `./backend/llvm ./cmd/llgo2` suite PASS in **52.565s** (`TestM18ConcurrentTCPAndHTTPNetwork`: P1 0.88s, P4 0.62s)!

### M19-Wave 3e — Futex Scheduler, Per-Channel Mutexes, Chunked Coro Pool, TLS GC Buckets & Full `#321`/`#394` Benchmark
- Replaced global `pthread_mutex_t`/`pthread_cond_t` scheduler & `sync.Pool` pin mutexes with 4-byte `llgo2_fast_mutex` + futex `g_sched_futex` + Go-style spinning-M cap (`g_spinning_workers <= GOMAXPROCS`, skipping kernel `__ulock_wake` when `g_sched_sleeping == 0`).
- Replaced `pthread` semaphore bucket hash table in `__llgo2_sema_acquire`/`__llgo2_sema_release` with direct 4-byte OS futex + Detach-M (`entersyscall`/`exitsyscall`), and wrapped `__llgo2_sleep_ns` with Detach-M + `__llgo2_gosched` with `tls_lq` flush.
- Added per-channel `llgo2_fast_mutex` (`ch->mu` outer, `g_sched_mu` inner), per-thread `tls_lq` + fair batch-steal (`g_rq_len / (2 * GOMAXPROCS)`), lock-free Dekker `(running, pending_wake)` handshake, 256-slot chunked `llgo2_coro` pool (eliminating per-coro `calloc` & global `all_coros` lock), and per-thread `llgo2_tls_gc_bucket` lists (eliminating global `GC_LOCK` per allocation).
- **Full `#321`/`#394` Benchmark Results (`darwin/arm64`, `-O2` vs Go 1.27.3)**:
  - `buffered-100k`: **0.894 ms** (P=1) / **1.299 ms** (P=4) vs Go 2.471 / 2.242 ms (**2.76× / 1.73× faster than Go**)
  - `handoff-50k`: **1.135 ms** (P=1) / **1.180 ms** (P=4) vs Go 8.763 / 9.046 ms (**7.7× faster than Go**)
  - `select-50k` (solo): **0.509 ms** (P=1) / **0.576 ms** (P=4) vs Go 2.437 / 2.957 ms (**4.8×–5.1× faster than Go**)
  - `spawn-batch-10k`: **3.636 ms** (P=1, down 7.6× from 27.57 ms) / **12.704 ms** (P=4)
  - `park-10k`: **6.559 ms** (P=1, down 21.2× from 139.3 ms — **beats Go 7.121 ms**) / **14.647 ms** (P=4)
  - `parallel-4x5M`: **10.456 ms** (P=1, **2.0× faster than Go 20.65 ms**) / **5.256 ms** (P=4, ties Go 5.238 ms)
  - `pipeline-16w`: **5.822 ms** (P=1, down 20× from 116.1 ms) / **28.940 ms** (P=4, down 4.5× from 129.8 ms)
  - `http-json-200`: **8.159 ms** (P=1) / **10.324 ms** (P=4) (down 4.5× from Wave 2 36.57 ms)
  - `spectralnorm-500`: **6.411 ms** vs Go 8.484 ms (**1.32× faster than Go**)
  - `binary-trees-15`: **52.134 ms** vs Go 76.203 ms (**1.46× faster than Go**)
  - `sha256-16m`: **7.314 ms** vs Go 13.168 ms (**1.80× faster than Go, down 65× from 475.8 ms**)
  - `sort-50k`: **2.151 ms** vs Go 2.186 ms (**beats Go**)
  - `json-5k`: **5.967 ms** (down 5.3× from 31.69 ms; next target in M20 cross-pkg inlining & escape analysis)
- **Gate**: Full Go 1.20 zero-dep gate + FULL M0–M19 `./backend/llvm ./cmd/llgo2` suite PASS in **47.523s**. **M19 100% Complete!**

### 2026-12-05 — M20-Wave 1 完成：按需全局初始化裁剪 & 二进制体积骤降 5.2×（ADR-06 Part 4）
- **实现落地**:
  - `driver/reach/reach.go`: 新增跨包 `pureAnalyzer`（分析纯构造/闭包/接口装箱/只读查询）与按语句粒度的 `pkg.init` 三级分类（`initStmtDeferred` / `initStmtPkgLocal` / `initStmtImpure`）。
    - 纯全局变量赋值（含本地与跨包覆写，如 `net/http.DefaultTransport`、`net/http.DefaultClient`、`http2.NoBody = NoBody`）及纯单目标注册器（`crypto.RegisterHash` → `crypto.hashes`、`image.RegisterFormat` → `image.formats`）均延迟到目标全局符号被可达代码读取时才按原序唤醒；若从未读取则写入 `Report.PrunedInitStmts[pkg]` 并彻底裁剪。
    - `crypto/internal/fips140.{CAST,PCT}` 归类为包内局部纯操作（仅当所属加密包本身可达时执行，不再把 60+ 未用 `crypto/*` 包强行拖入 Seed 3）。
    - `runtime`、`internal/cpu` 及所有 Plan 9 `.s` 汇编直接引用的包保持完整 init 与全局可达性，确保 100% 声音性。
  - `driver/driver.go`: 修复 `asmRefs` 不再把 `.s` 包的全部 Go `pf.Imports` 设为 `asmKeepAll`（仅保留 `reach.ExtractAsmPkgRefs` 精确提取的跨包汇编符号）；`hashReachKey` 纳入 `prunedInitStmts`；`buildBackendUnit` 按 `PrunedInitStmts` 过滤 `pkg.init` 语句列表。
  - `driver/reach/reach_test.go` + `backend/llvm/m20_pruning_test.go`: 覆盖按需裁剪、链式全局依赖唤醒、跨包 `init` 覆写唤醒、`_ "crypto/sha256"` 唤醒及 `net/http` stripped 体积门禁（`< 1.5 MiB`）。
- **Stripped 二进制体积实测 (`darwin/arm64`, `-O2` + `strip` vs Go 1.27.3 `-ldflags="-s -w"`)**:
  - `hello`: **49 KiB** vs Go 1.1 MiB (**22.4× 更小**)
  - `json` (`encoding/json.Marshal`): **50 KiB** vs Go 2.4 MiB (**48× 更小**)
  - `http` (`http.NewServeMux`): **4.2 MiB → 826 KiB** (**5.2× 缩减**，比 Go 1.27.3 的 3.5 MiB 小 **4.3×**！)
- **Gate**: Go 1.20 零依赖门禁 + 全量 `./backend/llvm ./cmd/llgo2`（含 `TestM20DemandDrivenPruningAndBinarySize`）全绿通过。

### 2026-12-05 — M20-Wave 2 完成：跨包内联（`available_externally`）、逃逸/BCE 升级、快路径代码生成与 1B-ctrl 紧凑哈希表（ADR-06 Parts 1–3）
- **实现落地**:
  - `driver/inline.go` + `driver/driver.go` + `backend/backend.go` + `backend/wire/wire.go` + `backend/llvm/cshim_emit.cpp`:
    - 构建只读并发安全的 `crossPkgInlineIndex`（Phase 2 一次性预解码，Phase 3 零锁共享）：为每个小函数计算 64 位跨包参数无逃逸位图（`NoEscapeParamMask`，含 `hir.FlagNoEscape`），并将非挂起小函数（`InlineCost <= 65`，排除 `LinkOnceODR` 泛型实例 `[` / `$` 包装器）以 `AvailableExternallyLinkage` 注入调用方 `backend.Unit`（depth=2，自动偏移 `TypeID`/`StrID`），由 LLVM 22 跨包内联并丢弃副本，增量构建保持 7/8 缓存命中。
  - `mir/pass/{escape.go,prove.go,pipeline.go,pass_test.go}`:
    - `escape.go`: 消费 `NoEscapeParamMask` 与内置无逃逸标准库摘要；将非逃逸小常量容量 `OpSliceMake`（≤4 KiB）标记 `FlagStackSlice` 直接降级为栈上 `alloca` + `memset`。
    - `prove.go`: 升级为完整 Cooper-Harvey-Kennedy 支配树 BCE，支持 `make([]T, N)` 已知长度传播、`idx & maskConst` 位掩码上界证明及单写槽不变性守卫。
  - `backend/llvm/cshim_emit.cpp`:
    - `iface == nil` / `iface != nil` 降级为单条 `cbz`/`cbnz` 指针检查（消除全标准库 `if err != nil` 对 `__llgo2_iface_eq` 的函数调用）。
    - `string == ""` / `string == string` 内联 `len` / `ptr` 零调用快路径。
    - `OpSliceAppend` / `OpSliceAppendSlice` 内联 `newLen <= oldCap` 快路径（避免 99% append 调用 `__llgo2_slice_grow` / `__llgo2_slice_append_slice`）。
    - `-O2` 及以上对浮点 `OpAdd`/`OpSub`/`OpMul` 启用 Go 规范兼容的 `allowContract` FMF（触发 ARM64 `fmadd`/`fmsub`）。
  - `runtime/c/rt_map.c` + `driver/overlays/{internal_runtime_maps/maps.go,runtime/{c_links.go,crypto.go,reflect.go}}`:
    - 重构 `llgo2_map` 为 SwissTable 风格 1B `ctrl` 标签数组（`0x00` 空 / `0x7F` 墓碑 / `0x80|(h>>57)` 7-bit top-hash）+ 紧凑 `ikeys`/`skeys` + 连续 `vals` 槽（去 `val_ptr`）、80% 负载因子、128 位 wyhash，并对不可变 Go `string` 键（`key_kind == 1`）零拷贝直存（复合/接口键 `key_kind == 2` 走 `key_arena`）；新增 `__llgo2_map_clone` 消除 Go 侧结构体镜像。
- **性能实测 (`darwin/arm64`, `-O2`, P=1 vs Go 1.27.3)**:
  - `map-str-100k`: `8.814 ms` → **`4.334 ms`** vs Go `6.682 ms` (**提速 2.03×，反超 Go 1.54×！**)
  - `binary-trees-15`: **`44.3–50.4 ms`** vs Go `60.352 ms` (**快于 Go 1.20–1.36×**)
  - `sha256-16m`: **`7.752 ms`** vs Go `11.079 ms` (**快于 Go 1.43×**)
  - `sort-50k`: **`2.245 ms`** vs Go `2.358 ms` (**快于 Go**)
  - `spectralnorm-500`: **`6.7–9.7 ms`** vs Go `9.866 ms` (**快于 Go**)
  - `nbody-5M`: `180.867 ms` → **`169.730 ms`** vs Go `163.490 ms` (差距缩至 3.8%)
  - `json-5k`: `5.698 ms` → **`4.857 ms`** (下降 15%)
  - `http-json-200`: `10.810 ms` → **`9.707 ms`** (P=1) / **`10.266 ms`** (P=4)
- **Gate**: Go 1.20 零依赖门禁 + 全量 M0–M20 `./backend/llvm ./cmd/llgo2`（60.898s）全绿通过。

### 2026-12-05 — M20-Wave 3 完成：原生 Itanium DWARF EH（`invoke`/`landingpad`）+ Open-Coded 静态 Defer（ADR-02，M20 100% 完成！）
- **实现落地**:
  - `runtime/c/{rt_core.h,rt_iface_panic.c}`: 基于标准 `<unwind.h>`（零 `libc++`/`libstdc++` 依赖）实现纯 C Itanium DWARF EH 异常人格函数 `__llgo2_eh_personality`（完整支持 DWARF `.gcc_except_table` LSDA 编码）、`_Unwind_RaiseException` 抛出、`__llgo2_eh_enter_lpad` / `__llgo2_eh_end_catch` / `__llgo2_recover`、以及仅在循环/goto defer 时使用的轻量 4-slot 内联 `__llgo2_eh_{coro_,}defer_{push,pop}`；同时保留 Wasm/Windows 的 `setjmp`/`longjmp` 回退，原生 macOS/Linux 二进制 **0 个 `setjmp`/`longjmp` 符号**！
  - `mir/builder.go`: 将 `useDynDefer` 精确收窄至 `needsDynDefer`（仅循环/goto/`>8` defer 走动态栈），其余 99.5% 函数默认采用 **open-coded 静态 defer**（入口零初始化 `*funcval` 槽，常规返回零运行时 EH 调用且由 LLVM 常量折叠消除激活分支）。
  - `backend/llvm/{cshim_emit.cpp,cshim_types.cpp}` + `driver/cache.go`:
    - 为所有原生 Go 函数启用 `UWTableKind::Async`，并为 C runtime 启用 `-funwind-tables -fexceptions`。
    - 取消原生目标的 `is_giant_setjmp` `optnone` 降级，全量含 `defer` 的标准库函数（`net/http`/`encoding/json`/`crypto/tls`）恢复完整 `-O2` 优化，并解除 `.defer_*` 槽的 `volatile` 限制。
    - 新增 30 行发射后 Call→Invoke IR 转换 Pass，自动将含 `defer` 函数中所有可抛 panic 的调用重写为 `invoke ... unwind label %eh.lpad`（自动覆盖直接/闭包/接口调用、越界/空指针/类型断言/channel/map panic 以及 defer 内嵌套 re-panic！）。
  - `backend/llvm/m20_eh_test.go`: 新增 `TestM20NativeDwarfEHAndOpenCodedDefer` 门禁测试，覆盖条件 open-coded defer、跨 8 层帧展开、defer 内嵌套 re-panic + recover、循环动态 defer + recover，并断言编译产物中 **0 个 `setjmp`/`longjmp` 符号**。
- **实测效果 (`darwin/arm64`, `-O2`)**:
  - 全量 `net/http` + `encoding/json` 基准二进制 **0 个 `setjmp`/`longjmp` 符号**；
  - `http-json-200`: P=1 **`7.926 ms`**（较 Wave 2 的 `9.707 ms` 再降 18%），P=4 **`9.299 ms`**。
- **Gate**: Go 1.20 零依赖门禁 + 全量 M0–M20 `./backend/llvm ./cmd/llgo2`（68.491s）全绿通过。**M20 100% Complete!**

### 2026-12-05 — 讨论与决议：原生 GOROOT `testing` 复用 & ADR-09 零开销 C/CGo 调用
- **原生 `testing` 复用**: 移除 `driver/overlays/testing/`，完全切回未修改 GOROOT `testing` + `testing/internal/testdeps`，补齐 DWARF EH 版 `runtime.Goexit()`，并按 Go 原生规范重写 `driver/testrunner.go`（分离内部测试包与外部 `_test` 包、保留 `.s` 汇编与 `testdata/`）。
- **ADR-09 决议（已批准）**:
  - 区分三类正交语义：`#cgo noescape`（仅逃逸分析，保留 Tier 1）、`#cgo nocallback`（解锁区域合并，保留 Tier 1）、`//llgo:nonblocking` + 纯计算 libc 白名单（Tier 0，0 指令直调）。
  - Tier 1 默认采用 64B 独立缓存行 Per-M TLS 状态字（内联 `store 1` / `store 0 + cbnz slow`，零函数调用、零原子 RMW）+ `sysmon` 10ms 延迟 Detach-M 防止阻塞 C 调用饿死 goroutine，并由 `mir/pass/cwrap.go` 合并块内连续 C 调用为单对 enter/exit。
  - `import "C"` 去掉 `_cgo_frame` 结构体打包与 `_cgo_runtime_cgocall` 跳板，改为原生 C ABI 直调（兼顾 Go 1.28 `cgobindings` 无 `CC` 模式）。
  - 增加指令级反汇编测试门禁，保证 Tier 0 零额外指令、Tier 1 零原子 RMW、连续调用成功合并。

### 2026-12-05 (Session 4): ADR-09 实现完成 & 完整函数体 LLVM IR + 原生反汇编指令级验证通过
- **核心落地**：
  1. `runtime/c/{rt_core.h,rt_coro_chan.c,rt_os_sig.c}`：实现 64B 对齐 Per-M 状态表 `__llgo2_m_states` + TLS 指针 `__llgo2_tls_m_state` + 冷路径 `__llgo2_exitsyscall_slow`；`sysmon` 每 1ms 扫描并对阻塞 C ≥5ms 的 M 惰性 Detach 并唤醒/派生替补 worker；`crosscall2` 支持 C→Go→C 重入安全保存/恢复；修复单核 `sched_worker_loop` 与 `__llgo2_coro_run_sync` 统一走 `__llgo2_coro_call_resume`。
  2. `directive/intrinsics.go` + `mir/mir.go` + `mir/pass/cwrap.go` + `mir/pass/escape.go` + `driver/inline.go`：扩展纯叶子 libc 白名单；新增 `FlagNoEnterC`/`FlagNoExitC` 与基本块内连续 Tier-1 C 调用合并 Pass (`runCWrapCoalesce`)；打通 `//go:noinline`（`backend.FuncDecl.NoInline`）及 `#cgo noescape` / `_C2func_` `_errno` 零堆分配逃逸分析。
  3. `backend/llvm/{cshim_internal.h,cshim_types.cpp,cshim_emit.cpp}`：Tier-1 `OpForeignCall` 生成内联 Per-M TLS enter/exit（零 `__llgo2_enter_c`/`__llgo2_exit_c` 调用、零原子 RMW、冷路径 `!prof` 权重置后、合并区间复用同一 `%m.state`）。
  4. `driver/cgo/{cgo.go,rewrite.go}`：解析 `#cgo noescape` / `#cgo nocallback`；为 `*.cgo2.c` 附加直接 C-ABI 入口 `_llgo2_<cgoSym>`，重写 `_cgo_gotypes.go` 直接 `//go:linkname ... C._llgo2_...`（彻底消除 `_cgo_frame` 打包与 `__llgo2_cgocall` 间接调用；`_C2func_` 通过栈上 `&_errno` 单次调用完成错误捕获）。
- **指令级门禁实测结果 (`backend/llvm/m21_cgo_asm_test.go`, `darwin/arm64`, `-O2`)**：
  - `main.callTier0Allowlist` (`C.abs`)：**2 条 LLVM IR**（`@llvm.abs.i32` + `ret`），**3 条 ARM64 指令**（`cmp`/`cneg`/`ret`）。
  - `main.callTier0Explicit` (`//llgo:nonblocking`)：**2 条 LLVM IR**（`tail call @user_fast` + `ret`），**1 条 ARM64 指令**（`b _user_fast`）。
  - `adr09cgo.CallCgoAbs`（`import "C"` `C.abs`）：**2 条 LLVM IR**，**1 条 ARM64 指令**（`b __llgo2__cgo_*_Cfunc_abs`），零 TLS、零 `_cgo_frame`、零 `__llgo2_cgocall`。
  - `main.callTier1Single` / `adr09cgo.CallCgoAdd`：**精确 11 条 LLVM IR**，0 原子 RMW，0 `__llgo2_enter_c`/`__llgo2_exit_c`/`__llgo2_cgocall`。
  - `main.callTier1Coalesced3`（3 次连续 C 调用）：**精确 15 条 LLVM IR**（3 次 `@c_work` 仅 1 对 TLS enter/exit）。
  - `adr09cgo.CallCgoNoEscape`（`#cgo noescape` + `#cgo nocallback`）：栈 `alloca i32`（0 次 `__llgo2_alloc_gc`）且保留 Tier-1 内联 TLS（验证与 `//llgo:nonblocking` 正交）。
  - `TestADR09SysmonLazyDetachMBlockingC`（`GOMAXPROCS=1`）：C 阻塞 120ms 时并行 Go 协程 **7ms** 完成，验证 `sysmon` 惰性 Detach-M 生效。
- **2026-12-05 — M21-Wave 2a（Go 1.27 标准库 & 语言规范首轮大规模修复）**：
  - 修复未修改 GOROOT Go 1.27.3 标准库实测中暴露的 13 类核心编译器/运行时问题：
    1. dot-import 包级全局变量解析（`hir/build_expr.go`, `hir/build_stmt.go`）；
    2. 包级空白变量初始化 `var _ = expr` 纳入 `pkg.init`（`hir/build.go`）；
    3. 泛型函数值显式实例化 `*syntax.IndexExpr`（`hir/build_expr.go`）；
    4. 泛型单态化局部类型别名深度解别名 `unaliasTypeDeep`（修复 `internal/strconv/ftoa.go` 中 `type F = float32/float64` 冲突）；
    5. 17 位完整浮点常量精度（`mir/build_expr.go`）；
    6. `println` 支持 slice/interface/pointer，以及 nil defer / nil closure panic（`mir/builder.go`, `backend/llvm/cshim_emit.cpp`, `runtime/c/rt_str_slice.c`）；
    7. `OpSliceSub` 完整 Go 规范越界检查 + ARM64 整数除零 / `MIN_INT/-1` 捕获（通过弱符号 `__llgo2_go_panic_div0` 触发 `runtime.Error`）；
    8. 空字符串 `""` (`NULL` data ptr) 与非 nil 空切片 `[]T{}` / 零大小切片 `[]struct{}` (`&g_llgo2_zerobase`) 语义对齐；
    9. `runtime.ReadMemStats` 真实接入总分配统计，使未修改 `testing.AllocsPerRun` 真实可用；
    10. 2-pass 跨函数 `computeHIRNoEscapeMask` 逃逸分析增强（`driver/inline.go`）；
    11. 修复 `-O 2` 下 `emitDynamicLLVMIntrinsic` 对 `math/bits.OnesCount8` 错误选择 `llvm.ctpop.i64` 并符号扩展导致 `OnesCount8(0xff) == 64` 的代码生成缺陷（`backend/llvm/cshim_emit.cpp`）；
    12. `llgo2 test` 增加 `-short` 透传（`cmd/llgo2/main.go`）。
  - 验证门禁：Go 1.20 零依赖门禁（`go list -m all && go vet ./... && go test -count=1 ./...`）全绿，全量 `go test -count=1 ./backend/llvm ./cmd/llgo2`（80.9s）全绿；未修改 GOROOT 20 个核心标准库测试包 `-O 2 -short` 已通过 13/20（剩余 7 个均为 `AllocsPerRun` 零分配优化项）。
- **2026-12-05 — M21-Wave 2b（标准库死锁/崩溃清零、Go 1.22 循环捕获、`reflect` RTTI、零分配优化与三套实测矩阵）**：
  - 根因修复：
    1. `runtime/c/rt_coro_chan.c`：`__llgo2_coro_run_sync` 在多线程模式下不再于当前 C 栈内联执行其他协程（彻底消除 `io.Pipe` 嵌套 `run_sync` 栈反转死锁），同时将 worker pthread 栈提升至 8 MiB（对齐 macOS 主线程）；
    2. `hir/build_stmt.go`：修复 `for range *[N]T`（此前落入 `lowerRangeInt` 导致 `hash/crc32` 死循环），补齐所有 `range` 与多值 `:=` 在循环体内的 `StmtReallocLocal`（修复 Go 1.22 逐迭代循环变量捕获，使 `encoding/base32` 全过）；
    3. `mir/build_expr.go` & `mir/builder.go`：补齐 `len(*[N]T)`、`cap([N]T)`、`cap(*[N]T)`、`len(chan)`、`cap(chan)` 与 `lowerAddr` 对 `&[N]T{}` / `&[]T{}` / `&map{}` 的处理（修复 `io`、`chancap.go`、`encoding/json` 编译器 panic）；
    4. `hir/build_expr.go` & `hir/build_iface.go`：补齐 `types2.MethodExpr` 嵌入提升字段遍历与 thunk（修复 `ddd.go`、`method3.go`）；
    5. `backend/llvm/cshim_rtti.cpp` & `runtime/c/rt_os_sig.c`：填充 `abi.ArrayType.Slice`（修复 `encoding/binary` `reflect.Value.Slice` 崩溃）、对 `UncommonType` 方法按导出优先排序并采用共享规范 `func()` stub 哨兵 `0x7FFFFFFF`（同时保证 `reflect.Type.Method` 不空解引用且 `reflectlite.implements` 指针相等，修复 `crypto/sha256`/`sha512`/`hmac` 与 `errors.As`）；
    6. `mir/pass/escape.go` & `backend/llvm/cshim_emit.cpp` & `runtime/c/rt_str_slice.c`：实现 `OpConvert` 零拷贝 `string([]byte)` 比较/只读视图、`[]byte("const")` 栈拷贝、融合 `append(s, make([]E, n)...)` (`FlagZeroAppend`)、结构体按字段 `==`（跳过 `_` 空白字段与 padding）、以及 slice-to-array/array-ptr 越界 `runtime.Error` 检查；
    7. `driver/overlays/runtime/{runtime.go,sync.go}` & `driver/overlays/internal_runtime_maps/maps.go`：补齐 `__llgo2_go_panic_error`、`internal/synctest.{Run,Wait}`、`maps.Use64BitHash`。
  - 新增回归门禁：[m21_compat_matrix_test.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m21_compat_matrix_test.go)（覆盖全部核心边界场景及 4 个未修改 GOROOT 标准库包 `-O 2 -short` 端到端测试）。
  - 三套真实测试矩阵基线（`-O 2 -short`）：
    - 未修改 GOROOT Go 1.27.3 30 个核心标准库包：**19/30 全过（含全部分配计数测试）**，**30/30 功能测试 100% 全过**（零超时、零崩溃）；
    - `GOROOT/test`（145 个 `// run` 语言规范测试）：**86/145 通过**（较基线 35/60 大幅提升）；
    - `llgo/test/go`（127 个独立编译器边界测试）：**68/127 通过**。
- **2026-12-05 — M22（ADR-07 原生 SIMD `TypeVector` + `OpSIMD` + MIR FMV 全面落地与验证）**：
  - 完整实现 ADR-07 四大核心组件（零外部依赖、保持根模块 Go 1.20 兼容）：
    1. **原生一等向量类型 `TypeVector` 与目标 ABI 对齐**（`layout/simd.go`, `layout/layout.go`, `hir/hir.go`, `hir/codec.go`, `hir/build.go`, `backend/llvm/cshim_types.cpp`）：识别 Go 1.27 `simd/archsimd`、`simd/internal/bridge`（128/256/512-bit 向量与掩码）及 `simd` Midway（`Int8s`..`Float64s`, `Mask8s`..`Mask64s`），直接映射到 LLVM `<N x T>`（`arm64` 16B 对齐上限、`amd64` 16/32/64B 自然对齐、`wasm` 16B、`HasPointers: false`，支持 `structs.HostLayout` 结构体对齐）。
    2. **单一声明式 `OpSIMD`（71 条向量操作）**（`mir/mir.go`, `mir/simd.go`, `mir/build_expr.go`, `backend/llvm/cshim_simd.cpp`, `backend/llvm/cshim_emit.cpp`）：直接将 `simd/archsimd.*`（含内部 `bitSelect`/`broadcast1To*`）与 `simd.*` Midway 算子降级为原生 LLVM 向量指令/内建（`fadd`/`llvm.fma`/`llvm.smax`/`aarch64.neon.pmull64`/`aarch64.neon.tbl1`/`select <N x i1>` 等），并自动启用 `goexperiment.simd`（`driver/loader.go`）；同步修复 `hir/build_iface.go` 中泛型单态化类型参数装箱到 `any` 时未先 `resolveType` 的根因缺陷。
    3. **MIR 级函数多版本化 FMV**（`mir/pass/fmv.go`, `driver/driver.go`, `backend/wire/wire.go`, `backend/llvm/cshim_emit.cpp`）：直接在 Go-MIR CFG 上识别 `archsimd.X86.*()` 特性守卫分支（AVX/AVX2/AVX512/FMA/VAES/VNNI/GFNI/VBMI/VPOPCNTDQ/VPCLMULQDQ/SHA），将守卫子图外提为带 `TargetFeatures` + `NoInline` 的兄弟函数 `<fn>$fmv$<feat>.<n>`（零 LLVM IR 逆向工程）。
    4. **指令级与端到端回归测试**：
       - [m22_simd_test.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m22_simd_test.go)：
         - `TestM22NativeArchSIMDAndNEONCodegen`：验证 LLVM IR（`fadd <4 x float>`、`llvm.fma.v4f32`、`add <4 x i32>`、`icmp slt <4 x i32>`、`select <4 x i1>`）、`otool -tv` ARM64 NEON 真实机器指令（`fadd.4s`、`fmla.4s`、`add.4s`）及 10 项算子实跑结果；
         - `TestM22MIRFunctionMultiVersioningAMD64`：跨目标编译 `linux/amd64` 并验证外提 `fmvdemo.add256$fmv$avx2.1` + `"target-features"="+avx2,+avx"` + `fadd <8 x float>`；
         - `TestM22MidwaySIMD`：验证 `simd` Midway 向量 IR（`add <16 x i8>`、`llvm.smax.v16i8`、`llvm.fma.v4f32`）与实跑正确性。
       - [simd_test.go](file:///Users/lijie/source/goplus/llgo2/layout/simd_test.go) 与 [fmv_test.go](file:///Users/lijie/source/goplus/llgo2/mir/pass/fmv_test.go)（Go 1.20 根模块单测）。
       - **未修改 GOROOT Go 1.27.3 官方 `src/simd` 测试套件实测**：`GOEXPERIMENT=simd llgo2 test -O 2 -short $GOROOT/src/simd` **24/24 全部通过**（`Emulated: false`, `HasHWCLMUL: true`）。
  - 验证门禁：Go 1.20 零依赖门禁全绿，全量 `go test -count=1 ./backend/llvm ./cmd/llgo2`（91.8s）全绿。
- **2026-12-05 — M22-Perf（SIMD 切片内层循环 BCE + 构建管线加速 + M22 竞品基准落盘）**：
  - **SIMD 切片 BCE 与边界检查简化**：
    - `mir/pass/prove.go`：扩展 `runProve` 支持单写局部变量 `n := len(a)`、`idx + K <= len(s)` / `idx <= len(s) - K` headroom 事实、跨切片长度支配（`len(b) >= len(a)`），并打标 `OpSliceSub` 与 `OpSIMD(SIMDLoadSlice / SIMDStoreSlice)` 为 `FlagInBounds`；
    - `backend/llvm/cshim_emit.cpp` & `cshim_simd.cpp`：`OpSliceSub` 对 `s[lo:]`（`hi == len(s)`）合并为单条无符号比较 `icmp ugt lo, hi`（消除冗余 `len <= cap` 检查），`SIMDLoadSlice`/`SIMDStoreSlice` 消费 `FlagInBounds` 并为冷路径添加 `MD_prof(1, 2000)` 权重；
    - 实测 100% 安全 Go 切片代码 `dotSIMDSafe`（零 `unsafe`）在 ARM64 生成 11 指令/16 floats 无栈帧零 `panic_bounds` 的纯 NEON `ldp`+`fmla.4s` 循环：**12.23 ms**（比 `go 1.27.4` 28.13 ms 快 **2.30×**，持平 `clang -O2` 手写 NEON 12.84 ms）；新增反汇编回归门禁 `TestM22SIMDSliceBCEZeroBoundsChecks` 与 Go 1.20 单测 `TestProveSIMDSliceHeadroomBCE`。
  - **构建速度优化（借鉴 `llgo #3220` / `go` / `tinygo` 并基于 `LLGO2_PROFILE` 实测）**：
    - 修复 `driver/specialize.go` 传空 `apiKey = ""` 导致 `exportcache` 碰撞的隐患 + 异步 `PutAPI` + 零 AST `extractImportsFast`；
    - `driver/driver.go` & `driver/inline.go`：缓存命中预查询 + 按需 2-hop 作用域 `buildCrossPkgInlineIndex` + Phase 3 LPT 降序调度 + P-core 并发上限（`min(12, GOMAXPROCS)`）；
    - `backend/llvm/cshim_session.cpp`：Release 对象编译默认跳过冗余 `llvm::verifyModule`（IR 输出与 `LLGO2_VERIFY_IR=1` 仍保持全量校验）；
    - 实测：`http-json` 冷构建 `2116ms → 1675ms`（`-Oz`: `2098ms → 1438ms`，比 `go 1.27.4` 快 **2.0×**、比 `llgo` 快 **14×**），热构建 `332ms → 197ms`（`-40.7%`）；`binary-fixed` 冷构建 `1702ms → 553ms`（**3.1×**），热构建 `176ms → 105ms`；全量 `backend/llvm` 回归套件耗时 `91.8s → 73.0s`（`-20.5%`）。
  - 完整多编译器基准报告已落盘至 [doc/benchmarks/m22-darwin-arm64.md](file:///Users/lijie/source/goplus/llgo2/doc/benchmarks/m22-darwin-arm64.md)（性能跟踪 Issue：`https://github.com/cpunion/llgo2/issues/1`）。
- **2026-12-05 — M22-Compat & GC（内存泄露修复、真实 `abi.Method`/`PtrToThis` 反射、`llgo/test` 全量兼容与 `plan9asm` ARM64 修复）**：
  - **运行时 GC Slab 回收、自动 GC 与无孤儿进程测试**：
    - `runtime/c/{rt_core.h,rt_alloc_gc.c,rt_coro_chan.c,rt_str_slice.c}`：引入 64 KiB GC slab 回收（`__llgo2_gc_freed_slabs`）、大 slice（`>512B`）走 GC 托管、O(log N) 二分标记与安全自动 GC 触发（32 MiB 初始阈值，按需扫描阻塞线程 C 栈且改用内联汇编保存 callee-saved 寄存器，保持 DWARF-EH 二进制零 `_setjmp` 符号）、C 侧弱指针表（`__llgo2_weak_register`/`load`）、零分配 `runtime.ReadMemStats` 标量读取、以及 `__llgo2_sched_ensure_bg` 自动拉起 `sysmon`（修复 `std/net/http` 40 并发自调用弹性线程死锁）；`std/testing` `TestBenchmarkAllocationEvents` 峰值 RSS 从 **14.4 GB 降至 78–81 MB**；
    - `driver/{testrunner.go,testrunner_unix.go,testrunner_other.go,cache.go,native/native.go}`：子进程 `Setpgid` + 信号退出清理 `-pgid` 防止孤儿 `test.bin`，缓存临时文件名引入 PID+原子序号消除并发 rename 竞争。
  - **真实 `abi.Method.Mtyp`/`Ifn`/`Tfn` + `abi.Imethod.Typ` + `*T` `PtrToThis` + `reflect` 完整性**：
    - `hir/{hir.go,codec.go,build.go,build_iface.go}`、`driver/{inline.go,reach/reach.go,driver.go}`、`backend/{backend.go,wire/wire.go,llvm/cshim_*.cpp}`、`runtime/c/{rt_iface_panic.c,rt_os_sig.c}`：补齐 HIR v4 / Wire v7 方法签名表与直接接收者 `Tfn`（含 `simd/archsimd` `$tfn` 包装）、导出结构体字段按需反射 vtable（仅 `UsesReflect` 启用，且批量初始化表 + 延迟 `Mtyp` 刷新使 `m20_http_size` 裁剪后保持 **1456.5 KiB < 1500 KiB**）、`__llgo2_rtype_eq` 慢路径（支持 `reflect.FuncOf`/动态合成类型断言）、`InterfaceType.PkgPath`（修复未导出接口方法 `Implements` 如 `go/ast.Expr`）；解锁 `std/time`、`std/net/rpc`、`std/net/rpc/jsonrpc` 及未修改 GOROOT `src/simd/archsimd/internal/simd_test` **87/87 = 100%**（含 `TestReflectMethod` 与 ARM64 NEON `SIMDShift` 低 8 位有符号位移修复）。
  - **编译器前端/MIR/Plan9ASM 与 Go 规范补齐**：
    - `internal/plan9asm/{preprocess.go,arm64_lower_arith.go,arm64_lower_data.go}`：修复 `#undef`、ARM64 `EXTR` 操作数顺序与 `sh==0`、ARM64 `LDP.W`/`LDPW.W`/`STP.W`/`STPW.W` 前增写回（解锁 `math/big`、`crypto/{ecdh,ecdsa,hpke,dsa,elliptic,rsa}`；核查上游 `xgo-dev/plan9asm` PR #61 `392cec107` 确认上述三项均已覆盖，其中 `.W` 前增写回通过 `curPreInc` + `eval.go:53` 实现，无需追加 PR）；
    - `hir/{build_expr.go,build_stmt.go,build_generics.go,embed.go}`、`directive/directive.go`、`mir/{build_expr.go,builder.go}`、`runtime/c/{rt_str_slice.c,rt_os_sig.c}`、`driver/overlays/runtime/{runtime.go,godebug.go,os_unix.go,frames.go}`：修复泛型函数内局部具名结构体单态化替换（解锁 `std/net` `LookupIP`/`LookupNetIP`）、带引号 `//go:embed` + `embed.FS`、Smith 算法 116 + C99 G.5.1 `complex128` 除法、`[]*T{{...}}` 省略指针字面量、多返回值求值顺序与接口装箱、map 键与 `select` 发送装箱、带标签 `for` 的 `goto`、空接口调用/负长度 `makeslice` 可恢复 panic、`[]byte("") != nil`、含接口数组/结构体短路 `==`、`GODEBUG` 动态通知、`runtime.NumGoroutine`、以及弱符号 `os.executablePath`。
  - **测试矩阵与门禁验证**：
    - 严格 RSS 限制（`--compile-mem-mb 1536 --test-mem-mb 512 --timeout 30`）全量扫 `llgo/test/{std,simd,escape,syncpool}`（186 包）：**168/186 PASS**（`max_total=873 MB`、`max_test=104 MB`、0 OOM），剩余 18 项均为 `//llgo:`/私有符号/`jsonv2`/运行时 profiler-tracer-synctest/Go 1.27 报错文本差异（`std/net` 与官方 Go 1.27.4 行为 100% 一致）；`llgo/test` 顶层标准测试 **35/35 PASS**、`llgo/test/go` 独立标准测试 **72/106 PASS**、GOROOT `simd/archsimd` **87/87 PASS**；
    - 新增回归测试：[arm64_extr_ldp_test.go](file:///Users/lijie/source/goplus/llgo2/internal/plan9asm/arm64_extr_ldp_test.go)、[m22_compat_gc_regressions_test.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m22_compat_gc_regressions_test.go)；Go 1.20 零依赖门禁与全量 `go test -count=1 ./backend/llvm ./cmd/llgo2` 全绿。
- **2026-12-05 — M22-TestSuite（独立 `test/` 子模块迁移与 Go 语言/标准库全量兼容冲刺）**：
  - **独立 `test/` 子模块落地**（保持根 `go.mod` Go 1.20 零外部依赖不变量）：
    - 将 `llgo/test` 的标准 Go 兼容性测试完整迁入独立子模块 [test/go.mod](file:///Users/lijie/source/goplus/llgo2/test/go.mod)（含 `.`、`std/`、`goroot/`、`go/`、`escape/`、`syncpool/`、`cgo/`、`simd/`、`simd/portable/`），剔除已确定废除的 `//llgo:*` 指令及 `llgo` 私有运行时测试；`llgo2 test` 新增 `-c`（仅编译）支持（[driver/testrunner.go](file:///Users/lijie/source/goplus/llgo2/driver/testrunner.go)、[cmd/llgo2/main.go](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/main.go)）。
  - **编译器前端/MIR/LLVM 后端与 C 运行时核心兼容修复**：
    - `hir/{build.go,build_expr.go,build_generics.go,build_iface.go,build_stmt.go}`：修复泛型类型转换 `T(x)` 使用替换后目标类型、按实例化隔离泛型局部具名类型、支持 `//go:nointerface`、补齐接口绑定方法值 nil 检查、`for range string/map` 并行 LHS 求值、`rangefunc` 命名返回值捕获、`defer recover()` 延迟包装 `defer_rec$N`、以及普通单 LHS `=` 快速路径；
    - `mir/{mir.go,builder.go,build_expr.go,pass/prove.go,pass/cwrap.go,pass/escape.go}`：多参 `append` 原子单次扩容 `OpSliceAppend`、保留 `elemSz == 0` 切片溢出检查、`*[N]T` 索引越界检查、`OpUnsafeSlice`/`OpUnsafeString` 内存副作用建模、以及 `prove.go` 单写非逃逸 `OpAlloc` 非空传播与块内 `OpNilCheck` 去重；
    - `backend/llvm/{cshim_types.cpp,cshim_rtti.cpp,cshim_emit.cpp}` & `runtime/c/{rt_str_slice.c,rt_iface_panic.c,rt_os_sig.c,rt_coro_chan.c,rt_alloc_gc.c,rt_map.c,llgo2_wasm_rt.c}`：
      - 实现精确 Go 规范 `interface conversion` 与零参数 `dladdr` 冷路径 `__llgo2_panic_wrap`（零静态字符串膨胀，`m20_http_size` 裁剪后稳定在 **1481.6 KiB < 1500 KiB**）、C 侧兜底 `runtime.errorString`（带 `Error`/`RuntimeError` 方法）、`__llgo2_recover` 跳过已恢复槽位并支持同步协程跳板与 256 层透明包装；
      - 修复 `__llgo2_chan_close` 唤醒阻塞发送者、`__llgo2_type_equal` 指针短路与含接口结构体声明序比较（同时通过 `TestInterfaceStructStringCompareShortCircuits` 与 `fixedbugs/issue8606.go`）、`llgo2_format_go_float` Go 1.26 科学计数法阈值、`SIGPIPE` 忽略、`reflect.mapiterinit`/`mapiternext` 与 `runtime/metrics`、`plugin` overlay；
      - 修复非协程线程（non-coro `main`/`init`/外部线程）调用 `__llgo2_coro_spawn` 时自动拉起后台 worker 并直投 `g_rq`，以及 `__llgo2_gc_collect` 对异步 `AddCleanup` 队列的 20ms 有界排空（零死锁且 100% 确定性通过 `AddCleanup` 回归）。
  - **全量兼容测试矩阵与门禁结果**（`darwin/arm64`，Go 1.27.4，带 RSS 限流与进程组清理）：
    - `test/goroot`（官方 Go 1.27.4 `$GOROOT/test`，`-directive-mode=ci`，4 分片，`-max-rss-mib=1536`）：**1,023 / 1,065 PASS（96.06%）**（较基线 900/1,065 提升 +123 项，`goroot` harness 单测 100% PASS）；
    - `test/std`：**177 / 180 PASS（98.33%）**（仅剩 `std/net` 同宿主 Go 1.27.4 一致的 `IPError`、`std/runtime` `TestCallerLineDirectivesWithSameLine`、`std/testing/synctest`）；
    - `test/.`：**36 / 36 PASS（100%）**；`test/escape`：**23 / 23 PASS（100%）**；`test/syncpool`：**2 / 2 PASS（100%）**；`test/simd` & `test/simd/portable`：**100% PASS**；`test/cgo` 核心互调用例全过；`test/go`（单测隔离 8s 超时）：**295 / 351 PASS（84.0%）**；
    - 强制门禁：Go 1.20 零依赖门禁（`go list -m all && go vet ./... && go test -count=1 ./...`）全绿；全量 `go test -count=1 ./backend/llvm ./cmd/llgo2`（116.3s，含 DWARF-EH 零 `_setjmp`、`m20_http_size = 1481.6 KiB`、`AddCleanup` 5/5）全绿。
- **2026-12-05 — M22-FullCompat（清空 `xfail.yaml`、大幅削减 `notapplicable.yaml`、实现 `testing/synctest` 与 `llgo2 tool compile`，GOROOT 全量 2,288/2,288 适用用例 100% PASS）**：
  - **运行时与 GC 健全性修复**：
    - `runtime/c/rt_core.h`：修复 `llgo2_spill_callee_saved_regs` 在 `-O0` 下未实际读取 callee-saved 寄存器并复制陈旧栈内存的根因缺陷，改为清零后使用真实 ARM64/x86_64 内联汇编保存寄存器（直接通过 `fixedbugs/issue54343.go`）；
    - `runtime/c/{rt_alloc_gc.c,rt_coro_chan.c,rt_os_sig.c,rt_netpoll.c,llgo2_wasm_rt.c}` & `driver/overlays/runtime/{synctest.go,timer.go,os_unix.go,sync.go,runtime.go,c_links.go}`：完整落地 `testing/synctest` 假时钟气泡（bubble）调度器（耐久阻塞追踪、channel/select/sema/sync.Cond 气泡隔离、假时钟 `time.Now`/`Sleep`/`NewTimer`/`NewTicker`/`AfterFunc`），`test/std/testing/synctest` **12/12 PASS（15/15 压测全过）**；
    - `runtime/c/rt_os_sig.c` & `backend/llvm/cshim_rtti.cpp`：修复指令提取缺页（NX 堆地址 `fpc == faddr`）时 DWARF EH 退栈沿 `LR` 恢复（通过 `fixedbugs/issue11656.go`）；在 `__llgo2_dladdr_name` 中按 `__llgo2_main_pkg_prefix` 规范化 `main.` 帧名；将 `init_syms` 移入 `runtime.main` 内执行以保持真实 Go 调用栈（通过 `fixedbugs/issue29919.go`）；修复 `driver/pclntab.go` 在 Linux ELF 下 `.llgo2_pcln` 段标志；
    - `runtime/c/rt_alloc_gc.c` & `runtime/c/rt_coro_chan.c` & `driver/pclntab.go`：补齐 `runtime.MemProfile`、`heapsampling.go`、O(1) finalizer 哈希表 `g_fin_ht`（`finprofiled.go`）、`chanlinear.go` 线性 select 唤醒、Darwin 32 MiB 默认栈（`peano.go`）以及 `pclntab` 行号映射（`test/std/runtime` 100% PASS）。
  - **编译器前端 / HIR / MIR / LLVM 后端与体积优化**：
    - `mir/coro/frame.go` & `hir/build.go`：将 `computeLiveAcrossSuspends` 重写为 O(N) 按变量反向 DFS（零大 map 拷贝，修复 `chan/select5.go` 从 >3m 超时降至 **2.27s**）；限制超大/多 `func init()` 内联，同时保留简单 `init()` 内联供按需全局裁剪；
    - `backend/llvm/{cshim_rtti.cpp,cshim_emit.cpp,cshim_types.cpp,backend.go,llgo2_llvm.h}` & `runtime/c/rt_iface_panic.c`：
      - Mach-O/ELF `LinkOnceODR`/`WeakODR` 元数据全局符号设为 `HiddenVisibility`，`m20_http_size` 裁剪体积从 `1516.9 KiB` 降至 **`1349.9 KiB`（1,382,336 B，低于 1500 KiB 预算 150 KiB）**；
      - 补齐未导出结构体字段与接口方法包路径编码（`\x1f` 分隔）、`StructType.PkgPath` 仅含未导出字段时非空、`rtype_eq_rec` 结构体包路径/标签/嵌入位比对、`__llgo2_panic_type_assert` 区分 `different packages` vs `different scopes`（一举通过 `bug468`, `issue18911`, `issue21120`, `issue47087`, `issue52856`）；
      - 接口方法排序与槽位匹配按 `(Name, PkgPath)`/`fn.Id()`、`collectTypeMethods` 按 `fn.Id()` 去重、`FlagNoInterface` 跨包透传（通过 `interface/embed3.go`, `fixedbugs/issue24693.go`, `fixedbugs/issue30862.go`）；
      - 支持超大返回值（>64 KiB）Go `sret` + `llvm.memmove` 零大聚合加载（`issue15141.go` 从 4.3 GiB OOM 降至 **26ms**）、超大零尺寸数组类型折叠同时保留边界长度（`issue20739.go` **21ms** 且 `for.go`/`bug352.go` 全过）、`hir/build_stmt.go` 常量 `if`/`switch` 死分支消除（`issue9608.go`）、`-gcflags=-d=converthash=qy`（`convert5.go`）、`driver/loader.go` runtime overlay 使用 `stdGoVersion()`（全 8/8 `runindir` PASS）；
    - `cmd/llgo2/tool_compile.go` & `driver/{tool_compile.go,tool_compile_validate.go}` & `frontend/frontend.go` & `layout/layout.go` & `directive/directive.go`：实现完整 `llgo2 tool compile`（支持 `//line` 相对行号、`layout.Context` 溢出返回 `-1`、同行语法错误去重、`-e=0` 10 错误上限、`-lang`/`//go:build` 提示、`-complete`/`-std`、指令位置校验、递归匿名接口/chan/map/栈帧/类型尺寸/`cgo.Incomplete`/`//go:nointerface` 诊断）；
  - **测试配置清理与全量验证结果**（`darwin/arm64`，Go 1.27.4，缓存键 `eh51`）：
    - [test/goroot/xfail.yaml](file:///Users/lijie/source/goplus/llgo2/test/goroot/xfail.yaml)：**彻底清空**（`xfails: []`，`host_skips: []`）；
    - [test/goroot/notapplicable.yaml](file:///Users/lijie/source/goplus/llgo2/test/goroot/notapplicable.yaml)：**移除 18 项已兼容通过用例**（新增 Go 1.27 gc-SSA 专属日志用例 `known_bits.go`，剩余 120 项均为 gc 私有编译诊断 / PC 精确死局部栈图 / 固定栈与链接器私有元数据）；
    - **GOROOT 全量 `-directive-mode=coverage`（2,405 例，9 类指令）**：**2,288 / 2,288 适用用例 100.00% PASS**（`run` 1,057/1,057、`runoutput` 22/22、`buildrun` 1/1、`buildrundir` 2/2、`compile` 528/528、`rundir` 115/115、`runindir` 8/8、`errorcheck` 554/554、`errorcheckandrundir` 1/1；117 `not-applicable`，0 `unexpected-fail`，0 `xfail`，0 `resource-fail`）；
    - **独立 `test/` 子模块（198 包/程序）**：**196 / 198 PASS**（`test/.` 1/1、`test/go` 5/5、`test/simd` 2/2、`test/cgo` 2/2、`test/escape` 1/1、`test/syncpool` 1/1 全部 100% PASS；`test/std` **180 / 181 PASS**，仅 `test/std/net` `TestDialerTypedNetworkMethods/IPError` 与宿主 Go 1.27.4 一致失败；`test/wasm` 4/4 原生 PASS，1 例为 `wasip1` 专属）；
    - **强制门禁**：Go 1.20 零依赖门禁、`go test -count=1 ./backend/llvm ./cmd/llgo2`（120.3s，`m20_http_size = 1349.9 KiB`）及 `test/goroot` 单元门禁（13.1s）全部 100% 通过。
- **2026-12-06 — 清零 `xfail.yaml` 全部 `timeouts` 覆写 + 排查并清理 `notapplicable.yaml` 可支持 `run`/`rundir`/`runindir` 用例（缓存键 `eh56`）**：
  - **`sync.RWMutex` / 信号量 / `GOMAXPROCS` / GC 空闲线程优化（彻底消除 `xfail.yaml` 全部 30 条 `timeouts:` 覆写）**：
    - `runtime/c/{rt_core.h,rt_os_sig.c,rt_coro_chan.c,rt_netpoll.c,rt_alloc_gc.c,llgo2_wasm_rt.c}` & `driver/overlays/runtime/{c_links.go,sync.go}`：
      - 将粗糙的 64 桶全局唤醒信号量重构为 Go 风格 64 桶等待队列 `llgo2_sema_root`（支持 LIFO/FIFO、3 状态无 UAF 唤醒握手、直接 token handoff、无竞争快路径零系统调用、以及 500µs 有界软 `GOMAXPROCS` P-gate）；
      - 新增 `__llgo2_procyield` / `__llgo2_can_spin`，将 `internalSyncDoSpin` 从写入全局 `__llgo2_preempt_flag` 的 `rtYield()` 改为纯 CPU `yield`/`pause`；
      - `__llgo2_entersyscall` 仅在 `g_rq_head != NULL` 时才抢 `SCHED_LOCK` 唤醒后台工作线程，消除线程暴涨与全局锁风暴；
      - 在 `llgo2_m_state` 上维护 `_Atomic uint8_t gc_idle`，Darwin STW GC 跳过休眠工作线程寄存器/栈扫描。
    - 实测收益：`fixedbugs/issue79186.go` 从 `43.5s`（`-O 0`）/ `22.7s`（`-O 2`）降至 **`19.97s`（`-O 0`）/ `3.18s`（`-O 2`，7.1x 加速）**；`rangegen.go` 构建 `16.04s` / 运行 `588ms`（快于宿主 Go 1.27.4）；其余 13 项全部在秒级通过，[test/goroot/xfail.yaml](file:///Users/lijie/source/goplus/llgo2/test/goroot/xfail.yaml) 现已 **100% 为空**（0 `xfails`、0 `host_skips`、0 `flakes`、0 `timeouts`）。
  - **协程帧 / `TypeTuple` / `OpSliceMake` / 栈残留指针泄漏根治（清零 4 项 GC 用例）**：
    - `mir/coro/{frame.go,lower.go,coro_test.go}`：在 channel send/recv 与 async child call 完成后清零 `sp_ch`/`sp_val`/`sp_child`；新增 `computeDeadFrameFieldsAtSuspends` 在挂起点前清零已死非取址指针槽位（并严格跳过被 `defer.unwind` 或取址引用的参数槽位，补单测 `TestComputeDeadFrameFieldsAtSuspends`）；
    - `hir/{build.go,build_iface.go,build_stmt.go}` & `driver/driver.go`：修复 `TypeTuple` 字节偏移与 `HasPointers`/`PtrBytes` 计算；多返回值解包与 `for range ch` 后立即清零合成 `.tuple`/`.ch_tup` 临时槽；
    - `runtime/c/rt_str_slice.c` & `backend/llvm/{cshim_types.cpp,cshim_emit.cpp}`：新增 `__llgo2_slice_make_data` 直接寄存器返回切片数据指针，消除 `OpSliceMake` 的 24B `sret` 栈暂存泄露；
    - `runtime/c/rt_coro_chan.c`：清零出队 channel 缓冲槽、`__llgo2_coro_run_sync` 返回清空 `self.frame`，并在协程 resume 返回后执行 `llgo2_scrub_coro_stack` 清理 512B 栈下残留 spill；
    - 成功清理并全量通过 4 项用例：`fixedbugs/issue15277.go`、`fixedbugs/issue15281.go`（`-O 0/-O 2` 20/20 PASS）、`typeparam/chans.go`（`-O 0/-O 2` 20/20 PASS）、`typeparam/chansimp.go`（`rundir` PASS）。
  - **支持 `GOEXPERIMENT=fieldtrack` + `-ldflags -k` / `-ldflags -X`（清零 `fixedbugs/issue20014.go`）**：
    - 新增 [driver/flags_extra.go](file:///Users/lijie/source/goplus/llgo2/driver/flags_extra.go) 及单测 [driver/flags_extra_test.go](file:///Users/lijie/source/goplus/llgo2/driver/flags_extra_test.go)，在 `cmd/llgo2/main.go`、`driver/driver.go`、`driver/testrunner.go` 接通 `-ldflags -X pkg.var=val` 与 `-ldflags -k=pkg.var`（基于 `reach.Analyze` 全程序可达函数扫描 HIR `ExprField`/`ExprComposite` 中带 `` `go:"track"` `` 标签的结构体字段并注入包初始化）；
    - `fixedbugs/issue20014.go`（`runindir`）在 `-O 0`/`-O 2` 及 `goroot.test`（1.34s）全部通过，从 `notapplicable.yaml` 移除；
    - 确认其余 12 项 `run*` 确属架构/工具链边界并保留在 `notapplicable.yaml`：6 项（`issue27518b`/`issue32477`/`issue46725`/`issue57823`/`stackobj`/`stackobj3`）依赖 PC 精确栈/寄存器活跃图及 gc 栈对象图（违背 ADR-04 混合精确 GC 原生保守扫栈设计）、1 项（`maymorestack.go`）依赖 gc 动态扩栈 `morestack` hook（`llgo2` 采用固定原生栈，不支持 `morestack`）、4 项 `errorcheckandrundir`（`intrinsic`/`closure3`/`linkname`/`issue37837`）的 `.dir` 运行阶段经实测已 4/4 通过但 `errorcheck` 断言 gc `-m`/SSA 日志、1 项（`wasmmemsize.go`）使用 Plan9 Wasm 汇编 `asm_wasm.s` 及 gc 3 MiB 分配器阈值。
  - **全量验证结果（`darwin/arm64`，Go 1.27.4，缓存键 `eh56`）**：
    - **GOROOT 全量 `-directive-mode=coverage`（2,405 例，4 分片全跑 + `issue20014.go`）**：**2,292 / 2,292 适用用例 100.00% PASS**（`runindir` 9/9、`rundir` 116/116、`runoutput` 22/22、`compile` 528/528、`buildrun` 1/1、`buildrundir` 2/2 全部 100%，剩余 113 `not-applicable`，0 `fail`，0 `xfail`）；
    - **强制门禁**：Go 1.20 零依赖门禁、`go test -count=1 ./backend/llvm ./cmd/llgo2`（99.2s，`m20_http_size stripped = 1382448 B / 1350.0 KiB < 1500 KiB`）、`test/goroot` 单元门禁及 `test/std` 并发/IO 包（`./sync`、`./sync/atomic`、`./testing/synctest`、`./runtime`、`./os/exec`、`./net/http`）全部 100% 通过。

- **2026-12-06（Part A 性能冲刺：并行模块化 C Runtime、纯 Go Mach-O pclntab、全程序可达性缓存、二进制 `types2` 导出缓存、高并发互斥锁自旋优化）**：
  - **11-TU 并行 C Runtime 静态归档 (`rt_<hash>.a`)**：拆分 `runtime/c/rt_core.h` -> `rt_core.c` 与 `rt_os_sig.c` -> `rt_os_sig.c` / `rt_rtti_hash.c` / `rt_sig_pcln.c`，`driver/cache.go` 并行编译全部 11 个 `rt_*.c` 并归档（Darwin 显式传 `-mmacosx-version-min=14.0` 消除 27.0 链接警告）；同时保留 `llgo2_rt.c` 单 TU 兼容。冷构建 `println -O2` 从 1568 ms 降至 887 ms（`-Oz` 301 ms，快于 Go 1.27.4 的 966 ms），8/8 冷构建基准全部领先 Go 1.27.4。
  - **每包缓存自包含 `.pcln4.o` + 纯 Go Mach-O 64-bit 目标文件写出 (`driver/pclntab.go`)**：移除串行链接期 `emitPCLNTabAsm + clang -c` 子进程，改为包级并行缓存 `.pcln4.o`；将 `pool_rel` 放入普通段 `__TEXT,__llgo2_pclnd` 的每函数私有原子 `l_pclnd_i` 中，确保 `LIVE_SUPPORT` 段 `__TEXT,__llgo2_pcln` 保持 12B 条目且无跨函数共享重定位目标，实现 100% 精确逐函数 dead-strip（`m20_http_size stripped = 1366.4 KiB < 1500 KiB`）。
  - **惰性 HIR 解码 + 全程序可达性计划缓存 (`driver/reach_cache.go`) + 1-hop 内联索引**：热构建单文件修改跳过 ~90% 缓存包的 `.llgounified` 读取与 `reach.Analyze`，`reach` 阶段降至 ~7 ms。
  - **纯 Go 1.20 二进制 `types2` 导出缓存 (`driver/exportcache/bexport.go`, `L2BX02`)**：无外部依赖序列化 `*types2.Package`（含常量精确值、本地/外部 Named 与 Alias、泛型与 F-bounded 约束、嵌套接口与 unexported 字段/方法），配合 `ensureGenericASTs` 传递闭包按需加载泛型依赖 AST 与冷/热构建 `mapImporter` 单一包实例不变量；热构建 `http-json` 的 `spec` 阶段从 92 ms 降至 6 ms，总热构建从 337 ms 降至 **161 ms**（`-Oz` 157 ms，领先 Go 1.27.4 的 186 ms）。
  - **高并发互斥锁/信号量优化 (`runtime/c/rt_os_sig.c`)**：移除导致锁持有者 500µs 停顿的 `g_p_gate_futex` 节流，修正 `__llgo2_can_spin` (`active <= g_gomaxprocs`) 与自适应短自旋 (`256 / 32`)，`issue79186.go -O2` 从 4.30 s 降至 2.54 s（1.7× 提速）。
  - **验证**：Go 1.20 零依赖门禁、`go test -count=1 ./backend/llvm ./cmd/llgo2`（`m20_http_size = 1366.4 KiB`）、`test/goroot` 单元门禁及 `test/std/{sync,sync/atomic,testing/synctest}` 全部 100% 通过。
- **2026-12-06 — M22-StdlibReuse（运行时复用 GOROOT 标准库：`internal/runtime/maps` SwissTable + 硬件 AES 哈希 + `internal/chacha8rand` + 逃逸/汇编修复）**：
  - **100% 复用未修改 GOROOT 1.27 `internal/runtime/maps` SwissTable**：
    - 删除整份自研 C 哈希表 `runtime/c/rt_map.c`（-709 行）、`driver/overlays/internal_runtime_maps/`（-102 行）、`rt_alloc_gc.c` 专用 `is_map`/`__llgo2_alloc_gc_map`/`llgo2_map_gc_scan`/`llgo2_map_free_contents` 钩子（-54 行）及 `reflect.go`/`c_links.go` 旧 map 桥接（-300+ 行）；
    - 新增 [driver/overlays/runtime/map.go](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/map.go) 实现标准 Go `runtime` 桥接（`zeroVal`、`errNilAssign`、`makemap*`/`mapaccess*`/`mapassign*`/`mapdelete*`/`mapclear`/`mapIter*`、`reflect.map*`、`maps.clone`、惰性 `maps.AlgInit()` 保持无 map 程序完全 dead-strip）；
    - [backend/llvm/cshim_rtti.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_rtti.cpp) 完整生成 Go 1.27 SwissTable `abi.MapType`（规范化 LinkOnceODR `.grp` 组类型描述避免跨 TU 碰撞、`Flags`、及所有正则内存类型的 `abi.TFlagRegularMemory`，使用 `splitQualName` 精确跳过结构体空白字段 `_`）；
    - [backend/llvm/cshim_emit.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit.cpp) / [backend/llvm/cshim_types.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_types.cpp) 将 `OpMap*` 降低到 `runtime.makemap*`/`mapaccess{1,2}_fast{32,64,str}`/`mapassign_fast*`/`mapdelete_fast*`（非 comma-ok 且值 ≤1024B 走无分支 `mapaccess1*`），`OpMapLen` 内联读取偏移 0 的 `used`，无须任何自定义 map GC 钩子（ADR-04 按组 `PtrBytes` 自动扫描/noscan）。
  - **复用硬件 AES 哈希与 `internal/chacha8rand` CSPRNG**：
    - 删除 `runtime/c/rt_rtti_hash.c` 手写 C `__llgo2_type_hash`（-127 行）及 `runtime.go` 手写 FNV1a `runtime.memhash*`，统一通过弱符号 `__llgo2_go_type_hash` 与 `runtime.memhash{,32,64}` 委派未修改 GOROOT `internal/runtime/maps.MemHash{,32,64}`/`StrHash`（含 `memhash_arm64.s` 硬件 AES），确保 map 快慢路径、`reflect.typehash`、`hash/maphash.Comparable`（即使在首次 `make(map)` 前）100% 哈希一致；
    - 新增 [driver/overlays/runtime/rand.go](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/rand.go) 用未修改 GOROOT `internal/chacha8rand`（NEON `chacha8_arm64.s`）与原子自旋锁替换旧非线程安全固定种子 xorshift64 `runtime.rand()`。
  - **迁移过程暴露并根治的 5 个编译器深层 Bug 与优化**：
    1. [mir/builder.go](file:///Users/lijie/source/goplus/llgo2/mir/builder.go)：死代码内嵌套 `StmtLabel`（如 `table_debug.go` `if !debugLog { return }` 后的 `switch`）补标 `TermUnreachable`；对 `internal/runtime/maps` 抑制循环抢占点（匹配 Go `-+` 规则，避免 `m.writing == 1` 期间让出，使 `issue79186.go` 从 3.70 s 降至 2.77 s）；
    2. [mir/pass/escape.go](file:///Users/lijie/source/goplus/llgo2/mir/pass/escape.go) & [driver/inline.go](file:///Users/lijie/source/goplus/llgo2/driver/inline.go)：新增 `promoteNonEscapingLoopCellPtrs` 将循环内非逃逸 Go 1.22 `.cellp` 单元（如 SwissTable `g := t.groups.group(...)`）折叠为单栈 `OpAlloc`，并识别 `internal/abi.NoEscape`（`reflect` `TestMapIndexAndSetMapIndexNoIndirectEntryBox` 降至 0.00 allocs/op，`json-5k` 提速至 **4.1 ms**）；
    3. [internal/plan9asm/arm64_eval.go](file:///Users/lijie/source/goplus/llgo2/internal/plan9asm/arm64_eval.go) & [arm64_lower_vec.go](file:///Users/lijie/source/goplus/llgo2/internal/plan9asm/arm64_lower_vec.go)：修复 ARM64 `VLD1.P`/`VST1.P`/`VLD1R.P` 寄存器后增 `(Rm)(Rn)` 语义（先从 `[Rm]` 加载再 `Rm += Rn`，修复 `memhash_arm64.s` >16B 字符串哈希越界）；
    4. [driver/inline.go](file:///Users/lijie/source/goplus/llgo2/driver/inline.go)：跨包内联类型重映射补齐 `hir.TypeMap.Len`（键 `TypeID` 偏移，修复 `TestM11ClassicCgoFullVsGo`）；
    5. [driver/driver.go](file:///Users/lijie/source/goplus/llgo2/driver/driver.go)：热缓存惰性 HIR 解码纳入 `astSnap` 传递泛型依赖及其调用目标，确保单态化泛型函数（如 `internal/sync.HashTrieMap`）正确解析 `//go:linkname`。
  - **全量验证与基准结果**：
    - Go 1.20 零依赖门禁、`go test -count=1 ./backend/llvm ./cmd/llgo2`（`m20_http_size stripped = 1401.0 KiB < 1500 KiB`）、`test/goroot` 单元门禁、`test/std/{maps,reflect,encoding/json,sync,sync/atomic,testing/synctest,hash/maphash,math/rand/v2,unique,net/http,runtime}` 全部 100% 通过；
    - 全量 4 分片 GOROOT 1.27.4 `-directive-mode coverage` 扫测（2,405 用例）：**2,292 / 2,292 = 100.00%**（113 not-applicable，0 fail，0 xfail）；
    - 全量 `benchcmp -runs=5`（`darwin/arm64` vs `go 1.27.4` / `llgo` / `tinygo 0.39`）：冷构建 **8/8 全面领先 Go**（`println -Oz` 299 ms vs 975 ms，`http-json -Oz` 2621 ms / `-O2` 2908 ms vs 2949 ms）、热构建 **http-json 161 ms vs Go 185 ms**（`llgo` 5215 ms）、运行性能 **5/5 全面领先 Go**（`compute-100m` 26.7 vs 52.0 ms、`sort-50k` 5.5 vs 5.6 ms、`pingpong-50k` 4.9 vs 11.7 ms、`json-5k` 4.1 vs 7.4 ms、`binary-100k` 3.8 vs 16.9 ms）、裁剪体积 **8/8 全面小于 Go**（`http-json -Oz` 1429 KB vs 4383 KB）。更新 [doc/benchmarks/m22-darwin-arm64.md](file:///Users/lijie/source/goplus/llgo2/doc/benchmarks/m22-darwin-arm64.md)。

- **2026-12-06 — 架构收敛、热构建全胜 Go、高竞争锁优化与多目标 M22 对齐**
  - **背景**：完成 M22 全量 GOROOT 复盘与架构体检后，一次性收口 5 类长期维护与性能债：手工缓存盐、隐式 `TypeDesc.Len` 字段复用与分散的编译期 runtime 策略；三个超大文件模块化拆分；高竞争 `RWMutex`/`Mutex` 原子与信号量热路径；静态特化热构建 `json-struct` 落后 Go；以及 Wasm32/Linux/Tier-0 对 M22 ABI 的对齐与 `xgo-dev/plan9asm` 上游补丁准备。
  - **核心变更**：
    1. **缓存自加盐 + 显式 `TypeDesc.Key` + 统一策略表**：`driver/cache.go` 基于可执行文件 SHA-256 指纹自动为 `ActionID` 加盐（淘汰手工 `eh68` 递增）；`hir.TypeDesc` 新增显式 `Key TypeID` 并贯通 `hir`/`backend/wire`/`cshim`；新增 [hir/policy.go](file:///Users/lijie/source/goplus/llgo2/hir/policy.go) 集中托管编译期 runtime/stdlib 特例策略。
    2. **超大文件拆分与回归单测**：按职责将 `hir/build_stmt.go` 拆为 `build_stmt.go` + `build_range.go` + `build_switch.go`，将 `driver/driver.go` 拆为 `driver.go` + `unit_build.go` + `importer.go` + `link.go`，将 `backend/llvm/cshim_emit.cpp` 拆为 `cshim_emit.cpp` + `cshim_emit_call.cpp` + `cshim_emit_cmp.cpp` + `cshim_emit_iface.cpp`；新增 [driver/cache_policy_test.go](file:///Users/lijie/source/goplus/llgo2/driver/cache_policy_test.go)。
    3. **高竞争原子指令与懒 Detach-M 锁优化（严守无 `morestack`）**：`backend/llvm/cshim_emit_call.cpp` 对 64 位目标将 `sync/atomic` 与 `internal/runtime/atomic` 直接降级为原生 LLVM 原子 IR（ARM64 LSE `LDADDAL`/`CASAL`/`SWPAL`）；`runtime/c` 新增每 M `busy_depth` 精确核算活跃工作线程（同时覆盖单核快速循环与多核池，避免非协程 `main` 泄漏 `g_detached_m_count`），并引入 3 状态 futex 唤醒协议与 ADR-09 懒 Detach-M 互斥锁等待。`issue79186.go` 从 `2.77–3.20 s` / `sys 2.23 s` / 378 线程降至中位数 **`1.72 s`**（`1.51–1.86 s`，`sys 0.03 s`，约 10 线程），`TestADR09SysmonLazyDetachMBlockingC` 保持 `fast_ms=7 ms` PASS。
    4. **缓存合成 `llgo2/internal/specrt` 包**：将 `fmtspec`/`jsonspec` 生成的公共格式化/JSON 运行时辅助函数提取为内容寻址缓存的合成包 [internal/specialize/specrun/specrt.go](file:///Users/lijie/source/goplus/llgo2/internal/specialize/specrun/specrt.go)，避免单文件编辑反复重编译辅助代码。`json-struct` 热增量构建从 `129–147 ms` 降至 **`83–85 ms`**（vs `go 1.27.4` `106 ms`），达成 **8/8 热构建、8/8 冷构建、8/8 裁剪体积、5/5 运行性能全面领先 Go 1.27.4**。
    5. **Wasm / Linux / Tier-0 M22 对齐与 `plan9asm` 上游补丁**：`cshim_types.cpp` / `cshim_rtti.cpp` 改用 `wordIntTy()` 与 `DataLayout` 精确对齐 64 位、32 位及 `wasm32-wide-go` 的 `abi.*Type` / `abi.MapType` 布局；`runtime/c/llgo2_wasm_rt.c` 增加弱符号 M22 map/slice/string 支持并在 `wasmtime` 实测通过（`wasm32-word4` 11.1 KB / `wasip1-wasm-word8` 11.4 KB）；新增 `driver.BuildModuleRequest.CompileOnly` 并在 `m17_cross_target_test.go` 验证 6 目标 IR+目标文件生成及 `linux/amd64`、`linux/arm64` 17 包 GOROOT SwissTable+Plan9 汇编交叉编译通过；更新 `backend/tier0` 支持 `OpPhi`/`OpConvert`/`OpMapLen`/`OpFieldAddr`/`OpNilCheck`；整理并通过 `xgo-dev/plan9asm` `v0.6.2` 验证的上游补丁。
  - **验收**：Go 1.20 零依赖门禁、全量 `./backend/llvm ./cmd/llgo2`（`m20_http_size = 1400.4 KiB`）、`test/goroot` 单测、12 个核心 `test/std` 套件、全量 4 分片 2,405 用例 GOROOT 覆盖扫描（**2,292 / 2,292 = 100.00%**，0 FAIL / 0 XFAIL）及独立 `benchcmp -runs=5` 全部通过并同步更新 [doc/benchmarks/m22-darwin-arm64.md](file:///Users/lijie/source/goplus/llgo2/doc/benchmarks/m22-darwin-arm64.md)。

- **2026-12-06 — 运行时深度瘦身（直编 GOROOT `alg/complex/float/utf8`）、17-TU C 运行时拆分、`pclntab`/`cshim_emit` 模块化与 6 示例补齐**
  - **背景**：按“最大化复用 Go 编译器标准库源码、精简臃肿 C/overlay 运行时、补齐工程文档与可运行示例”的目标完成全面瘦身与结构收口。
  - **核心变更**：
    1. **Overlay 清理与动态版本注入**：`driver/overlays/runtime/{reflect.go,runtime.go}` 删除全部手写 `rtAbi*`/`rtImethod`/`rtDecodeAbiName` 镜像结构，直接复用 `internal/abi`；`runtime.Version()` 动态读取真实 `GOROOT/VERSION`；`driver/driver.go` 仅对含泛型声明的包写入 `expStore.PutAPI`。
    2. **直接编译未修改 GOROOT `src/runtime/{alg,complex,float,utf8}.go`**：在 `llgo2RuntimePackage` 直接引入上述 4 个 GOROOT 源文件并通过薄桥接 [driver/overlays/runtime/goroot_bridge.go](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/goroot_bridge.go) 暴露 `__llgo2_complex128_div` / `__llgo2_utf8_next` / `__llgo2_rune_to_str` / `__llgo2_runes_to_str` / `__llgo2_str_to_runes`；删除 `map.go` 手写哈希（-167 行）与 `runtime/c` 手写 UTF-8/复数除法（-178 行）；将切片扩容（`__llgo2_slice_grow` 与 `reflectGrowslice`）升级为 Go 1.27 精确 `nextslicecap`；新增 HIR 级精确检测 `hirUsesRuntimeBuiltins`（仅在 `pkgByPath["runtime"] == nil` 时检查，零导入程序自动按需加载 `runtime` 且特化裁剪基准零退化）。
    3. **17-TU 高内聚 C 运行时拆分与死符号清理**：将 `rt_iface_panic.c`、`rt_sig_pcln.c`、`rt_coro_chan.c`、`rt_alloc_gc.c` 拆分为 `rt_iface.c` + `rt_panic.c` + `rt_panic_sjlj.c`、`rt_pcln.c` + `rt_unix_sig.c` + `rt_pprof_plugin.c`、`rt_coro_sched.c` + `rt_chan.c` + `rt_synctest.c`、`rt_alloc_gc.c` + `rt_mprof.c`（函数指针回调解耦，零 `mprof` 拉取），同步更新 `llgo2_rt.c` 并删除 8 个死导出符号；同步补齐 `runtime/c/llgo2_wasm_rt.c` 的 `__llgo2_coro_run_sync`。
    4. **编译器超大文件拆分**：将 `driver/pclntab.go` 拆为 `pclntab.go` / `pclntab_macho.go` / `pclntab_asm.go`，将 `backend/llvm/cshim_emit.cpp` 抽出 `cshim_emit_container.cpp` 与 `cshim_emit_eh.cpp`。
    5. **README、可运行示例与基准套件扩展**：更新 [README.md](file:///Users/lijie/source/goplus/llgo2/README.md)，新增 `cmd/llgo2` `obj` 子命令与 `CGO_LDFLAGS` 支持，新增 6 个端到端实测通过的 [examples/](file:///Users/lijie/source/goplus/llgo2/examples/README.md) 示例（`cgo-zero-overhead`、`simd-neon-dot`、`wasm-coro-maps`、`http-json-server`、`embedded-mcu-coro`、`python-embed`），并为 `bench/cmd/benchcmp` 新增 `-suite=core,cgo,simd,contention,all`。
  - **验收**：Go 1.20 零依赖门禁、`go test -count=1 ./backend/llvm ./cmd/llgo2`（`m20_http_size = 1400.5 KiB`）、`test/goroot` 单测、12/12 核心 `test/std` 套件、6/6 示例端到端实测、以及全量 4 分片 2,405 用例 GOROOT 覆盖扫描（**2,292 / 2,292 = 100.00%**，0 FAIL / 0 XFAIL）全部通过。

- **2026-12-06（Plan 9 汇编翻译器独立为 `github.com/cpunion/p9ir` + 移植 PR #61 完整指令集 + 三项性能回归优化并回传 PR #61）**：
  - **独立纯 Go 仓库 [`github.com/cpunion/p9ir`](https://github.com/cpunion/p9ir)（`v0.1.1`，commit `692eae5`）**：
    - 从 `xgo-dev/plan9asm` PR #61（`392cec107`）完整移植 `amd64`/`386`/`arm64`/`arm`/`wasm` 全指令集覆盖（含 SVE/SVE2/SVE2.1/SVE2.2/FP8、AVX-512/EVEX/K-mask、x87、raw `WORD`/`BYTE` 解码与 strict 预处理器）；
    - 彻底剥离 `github.com/xgo-dev/llvm`（零 CGo、零 LLVM C++，严格 Go 1.20，仅保留纯 Go `golang.org/x/arch v0.14.0`），通过 Go 1.20 与 Go 1.27.4 全量 10 包测试（含 Apple Silicon 真机 `TestARM64NEONGoAssemblerDifferential` 53/53 向量位精确差分校验）。
  - **分析并修复 PR #61 三处热点执行性能回归（同步回传至 `xgo-dev/plan9asm` PR #61 `cpunion/codex/plan9asm-m8-deep-formats-20261125` commit `86a9bc8d3`，16/16 包全绿）**：
    1. **ARM64 Crypto 原生 LLVM Intrinsics**（`internal/arm64/lower_vec_crypto.go`）：将全部 26 条加密指令（`AESE/AESD/AESMC/AESIMC`、`SHA1*`、`SHA256*`、`SHA512*`、`VEOR3/VBCAX/VRAX1/VXAR`、`VPMULL/VPMULL2`）由固定寄存器 `{v0}..{v3}` 的 `.inst` 内联汇编升级为原生 `@llvm.aarch64.crypto.*` 与 `@llvm.aarch64.neon.pmull.v8i16`/`pmull64`，恢复完整 32 寄存器分配与 Apple Silicon `AESE`+`AESMC` 宏指令融合（仅在非 Apple ARM64 的条件 `+sha3` 路径回退 `.inst`，防止 LLVM ISel 在基线路径自动选用 `eor3`）；
    2. **x86 SHA-NI 原生 LLVM Intrinsics**（`internal/x86/lower_sha.go`）：原生 x86 且启用 `+sha` 时将 7 条 SHA-NI 指令直降为 `@llvm.x86.sha*`，跨架构/无 triple 时保留可移植 FIPS 180-4 软件 IR 回退；
    3. **Intrinsic-Only 外层 Target Features 提升**（`OuterFunctionFeatures`）：保持 `AlwaysExecutedFeatures` 纯 CFG 语义不变，将严格 intrinsic-only 特性（ARM64 `+crc/+aes/+sha2` 及 Apple macOS/Darwin `+sha3`；amd64 `+aes/+sha/+pclmul/+crc32/+rdrnd/+rdseed`）提升至外层函数，消除 `hash/crc32`、`aes/gcm`、`sha256`、`memhash` 等带早退长度检查函数在热循环中每条指令调用 `noinline` 栈溢出 helper 的退化，同时继续严格隔离非 intrinsic 扩展（`+sse4.1/+sse4.2/+ssse3/+avx/+avx512f/+sve`）。
  - **`llgo2` 接入与瘦身**：
    - 删除约 29K 行 vendored `internal/plan9asm/` 与 `cmd/chore/syncplan9asm/`，将轻量 `types2` 桥接迁至 [driver/plan9asm_bridge.go](file:///Users/lijie/source/goplus/llgo2/driver/plan9asm_bridge.go)，根 `go.mod` 直接依赖纯 Go `github.com/cpunion/p9ir v0.1.1`（仍严格 Go 1.20、零 CGo、零 LLVM）。
  - **全量验收与实测基准（`darwin/arm64` 空载 CPU）**：
    - Gate 1（Go 1.20 `CGO_ENABLED=0` `vet + test`）、Gate 2（`./backend/llvm ./cmd/llgo2`，`m20_http_size = 1434080 B / 1400.5 KiB`）、Gate 3（`test/goroot`）、18/18 `test/std`（12 核心 + `crypto/{sha256,sha512,aes,cipher}`、`hash/crc32`、`math/big`）、以及 4 分片 2,405 用例 GOROOT 1.27.4 覆盖扫描（**2,292 / 2,292 = 100.00%**，0 FAIL / 0 XFAIL）全绿；
    - 加密/哈希微基准（位精确校验一致）：`llgo2 -O 2 (p9ir v0.1.1)` 在 **AES-128-GCM**（3.31 vs 3.79 ms，**1.15×**，9.67 GB/s）、**SHA-512**（18.25 vs 20.52 ms，**1.12×**）、**CRC32 IEEE/Castagnoli**（11.72/11.81 vs 12.86/12.77 ms，**1.10×/1.08×**）与 **字符串 Map `memhash_arm64.s`**（11.94 vs 13.04 ms，**1.09×**）上均反超 `go 1.27.4` 原生汇编，**SHA-256**（11.93 vs 11.43 ms）持平（96%）；
    - 多编译器全量基准刷新至 [doc/benchmarks/m22-darwin-arm64.md](file:///Users/lijie/source/goplus/llgo2/doc/benchmarks/m22-darwin-arm64.md)：`println`/`fmt-literal` 体积降至 **50.0 KB**（低于 TinyGo `69.1 KB`），核心运行时 5/5 领先 `go`，CGo `1.76–1.77 ns/call`（9.3–9.4×），SIMD 安全切片 1.91× / 指针数组 13.60 ms 超过 `clang -O2`，高竞争 `RWMutex`+Map 854.7 vs 1188.9 ms（**1.39×**）。

- **2026-12-06 — M23 完成：Multi-GOROOT（Go 1.22–1.27 零补丁）、下一代 Span+Radix GC、Wasm `GCLinear` & 嵌入式 `GCTiny`/`GCNoGC` 端到端闭环与全维度基准**
  - **1. Multi-GOROOT 零源码补丁兼容（Go 1.22–1.27+）**：
    - 在不修改任何 `GOROOT` 源码的前提下，通过 [driver/overlays/runtime/compat/](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/compat/) 版本分流薄契约文件（`abi_go122/123`、`utf8_pre127/go127`、`sync_wg_pre125/go125`、`syscall_pre126`、`timer_go122`、`map_swiss*`、`map_legacy`、`alg_go124_126`）、[driver/loader.go](file:///Users/lijie/source/goplus/llgo2/driver/loader.go) 按小版本精确基线 `goexperiment.*` 标签、以及 [backend/llvm/cshim_rtti.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_rtti.cpp) `goroot_minor` 感知的 3 代 `abi.MapType` 与 `KindDirectIface` 发射，实现单编译器直编 6 个官方 Go 版本；
    - 新增 [backend/llvm/m23_multigoroot_test.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m23_multigoroot_test.go)（`net/http` + `encoding/json` + `crypto/sha256` + `reflect` + `maps` + `sort` + `sync` + `sync/atomic` + `time` + 协程/通道）：**6/6 PASS**（`go1.22`、`go1.23`、`go1.24`、`go1.25`、`go1.26`、`go1.27`）。
  - **2. 下一代 Native GC（[runtime/c/rt_alloc_gc.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_alloc_gc.c)）**：
    - 重构为 8 KiB 页对齐 Span（32 尺寸档 `8..4096B`、`noscan`/`scan` 分桶、0 B 内联对象头）+ $O(1)$ 三级 48-bit 基数页表（彻底消除 STW `qsort` 与 $O(E \log N)$ 二分查找）+ 无锁 Per-Thread `mcache` 与 32 KiB 批核算 + 空 Arena Chunk `munmap` 归还 OS + 外部 `mprof` 哈希表 + Linux/FreeBSD `SIGURG` `ucontext_t` 异步 STW 挂起；
    - 实测（`darwin/arm64` `-runs=5`）：`gc-multicore-4p` **13.6 ms**（比 `go 1.27.4` `19.9 ms` 快 **1.46×**、比 `llgo` `110.1 ms` 快 **8.10×**、比 `tinygo` `162.2 ms` 快 **11.9×**）；`gc-alloc-2m` **20.6 ms** 持平 `go`（`20.5 ms`）；`gc-live-500k` **32.1 ms / 34.6 MB**（比 `llgo` 快 **1.80×**、比 `go` 少 **3.5 MB RSS**）；`gc-frag-100m` 100 MiB 碎片压力下峰值 RSS 稳控 **10.5 MB**。
  - **3. 统一无依赖 Wasm (`GCLinear`) 与嵌入式 (`GCTiny`/`GCNoGC`) 端到端闭环**：
    - [backend/llvm/cshim_emit.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit.cpp) 新增 Wasm 非叶子函数精确 SSA 根栈（`@__llgo2_wasm_root_top`），同步修复 32 位目标 `__llgo2_println_str`/`__llgo2_str_cmp` 长度 `i32→i64` 扩展；
    - [runtime/c/llgo2_wasm_rt.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/llgo2_wasm_rt.c) 升级为三模式无 libc 微运行时：`GCLinear`（动态 `__builtin_wasm_memory_grow` + 4 KiB Span + $O(1)$ 线性页表 + `rt_root_push` C 运行时根保护 + WASI `fd_write`/`_start`）、`GCTiny`（16B 块位图 4.7% 元数据、0 B 内联头、硬件 callee-saved 寄存器+栈扫描、ARM Cortex-M4 向量表/Semihosting 与 RISC-V RV32 `_start`/UART/SiFive Finisher）与 `GCNoGC`（`-tags nogc`），并内建无 libgcc 64 位整数除模/移位与 ARM EABI 辅助函数；
    - [driver/cache.go](file:///Users/lijie/source/goplus/llgo2/driver/cache.go)、[driver/link.go](file:///Users/lijie/source/goplus/llgo2/driver/link.go)、[driver/runtime_overlay.go](file:///Users/lijie/source/goplus/llgo2/driver/runtime_overlay.go)、[cmd/llgo2/main.go](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/main.go) 打通 `llgo2 build/run -target wasi|cortex-m4|esp32c3` 端到端 `wasm-ld` / `ld.lld` 链接、零依赖 `runtime`（`GC()`/`ReadMemStats()`/`KeepAlive()`）与 `wasmtime` / `qemu-system-arm (mps2-an386)` / `qemu-system-riscv32 (virt)` 直接执行；
    - **两层嵌入式工具链落地（对齐 Espressif LLVM 22）**：
      - **Layer 1（默认直出，上游 LLVM 22 + `ld.lld`/`wasm-ld` + 无 libc 微运行时）**：覆盖 ARM Cortex-M（`cortex-m4`）、RISC-V（`esp32c3`、`esp32c6`）与 Wasm（`wasi`），零额外工具链；
      - **Layer 2（可选 Xtensa LLVM 22 IR 交接插件，[backend/llvm/xtensa_handoff.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/xtensa_handoff.go)）**：`esp32` / `esp32s3`（`xtensa-esp32*-elf`）先由上游 LLVM 22 生成并验证优化后的 LLVM 22 IR（`llgo2 ir -target esp32` 零外部依赖），在 `EmitObject`/链接时与同为 LLVM 22 的 Espressif `esp-clang`（`LLGO2_ESP_CLANG` / `~/.espressif/tools/esp-clang`）零版本摩擦交接；若宿主 LLVM 22 本身含 Xtensa 后端则自动进程内直出。
  - **4. 全维度验证与基准刷新**：
    - 新增 [backend/llvm/m23_gc_wasm_embedded_test.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m23_gc_wasm_embedded_test.go) 与 [bench/cmd/benchcmp/suites_gc_wasm_emb.go](file:///Users/lijie/source/goplus/llgo2/bench/cmd/benchcmp/suites_gc_wasm_emb.go)（`-suite=gc,wasm,embedded`）；
    - Gate 1（Go 1.20 `CGO_ENABLED=0` `vet + test`）、Gate 2（全量 `./backend/llvm ./cmd/llgo2 ./target ./driver/...`，`m20_http_size = 1400.4 KiB < 1500 KiB`）、Gate 3（`test/std/runtime` 及核心 stdlib 套件）全部 100% 通过；
    - 空载 CPU 7 套件全量实测更新至 [doc/benchmarks/m22-darwin-arm64.md](file:///Users/lijie/source/goplus/llgo2/doc/benchmarks/m22-darwin-arm64.md) 与 [README.md](file:///Users/lijie/source/goplus/llgo2/README.md)：**8/8 增量热编译全胜 Go**、**Wasm32 体积低至 1.6–10.7 KB（比 TinyGo 小 1.8×–10.6×）**、**Cortex-M4/RV32 Flash 低至 892–1000 B（比 TinyGo 小 8.8×–12.4×，含 GC 仅 3.8–4.6 KB）**。

- **2026-12-06 — 兼容 `llgo/targets/*.json` 目标加载器、`//go:wasmimport`/`//go:wasmexport` 与 Wasm `J32`/`J64`（Emscripten + Memory64）全链路打通**
  - **1. 纯 Go 1.20 TinyGo / `llgo/targets/*.json` 目标加载器（[target/json.go](file:///Users/lijie/source/goplus/llgo2/target/json.go)）**：
    - 支持 `inherits` 多继承递归合并、循环继承检测、相对 `.ld`/`extra-files` 资产解析、`LLGO2_TARGETS_DIR` 目录搜索与直接 `-target /path/to/board.json`；
    - 实测直接加载 `/Users/lijie/source/goplus/llgo/targets/` 下的 `wasi`、`emscripten`、`emscripten-memory64`、`cortex-m4`、`cortex-m-qemu`、`feather-stm32f405`、`esp32c3`、`esp32` **8/8 PASS**（[target/json_test.go](file:///Users/lijie/source/goplus/llgo2/target/json_test.go)），并在 [driver/link.go](file:///Users/lijie/source/goplus/llgo2/driver/link.go) 接入 `spec.LinkerScript`。
  - **2. `//go:wasmimport` 与 `//go:wasmexport` 全链路（`directive` → `hir` → `driver/reach` → `wire` → `backend/llvm`）**：
    - 新增 `directive.LinkWasmImport`、`hir.FlagWasmExport`/`hir.FlagExport`，在 [driver/reach/reach.go](file:///Users/lijie/source/goplus/llgo2/driver/reach/reach.go) 将导出函数纳入全程序可达性根集合，在 [backend/llvm/cshim_emit.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit.cpp) 发射原生 LLVM `"wasm-import-module"` / `"wasm-import-name"` / `"wasm-export-name"` 函数属性；
    - 实测 `wasi_snapshot_preview1.clock_time_get` 导入与 `--invoke mul_add` 导出在 `-O2` + `wasm-ld --gc-sections` + `wasmtime` 上通过。
  - **3. Wasm `J32`（`emscripten`）与 `J64`（`emscripten-memory64`）端到端构建与 Node.js v24 实跑**：
    - [runtime/c/llgo2_wasm_rt.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/llgo2_wasm_rt.c) 支持 `wasm64` `ptrdiff_t`/`size_t` 内存增长、`LLGO2_EMSCRIPTEN` 路径（`write(1, ...)` + `emscripten_notify_memory_growth(0)` 同步 `HEAPU8`/`HEAPU64`）；
    - [driver/cache.go](file:///Users/lijie/source/goplus/llgo2/driver/cache.go)、[driver/link.go](file:///Users/lijie/source/goplus/llgo2/driver/link.go)、[cmd/llgo2/main.go](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/main.go) 接入 `emcc`（`J64` 自动启用 `-m64`，自动注入健康 `EM_NODE_JS`）与 `node` 直接运行，**零 Asyncify** 在 `J32` 与 `J64` Memory64 上跑通 `GCLinear` 堆回收 + Map + 无栈协程。

- **2026-12-06 — M24 完成：竞品差距全维度收口（并发并行三色 GC 亚毫秒 STW、动态 SRAM 嵌入式堆与纯 Go 固件打包、扩展 WASI + 零 `emcc` `gojs`、进程内 LLVM 22 C+Go ThinLTO 与大包并行 CGU 分片）**
  - **1. 补齐对官方 Go 的原生 GC 差距（P0）**：
    - [runtime/c/rt_alloc_gc.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_alloc_gc.c)、[runtime/c/rt_core.h](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_core.h)、[runtime/c/rt_core.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_core.c)、[runtime/c/rt_str_slice.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_str_slice.c)、[runtime/c/rt_chan.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/rt_chan.c)：实现 8 MiB 大跨度复用缓存（`<= 256 KiB`，消除碎片压测反复 `mmap/munmap`）、4 KiB 分块工作窃取并行标记线程池（`min(cpus, 8)`）+ 并行位图清扫、后台并发三色协调线程（STW1 栈根快照 + 并发标记 + STW2 remark）+ Allocate-Black + Yuasa+Dijkstra 混合写屏障（`__llgo2_wb_enabled`）、以及零分配 `runtime.ReadMemStats` 精确 STW 停顿遥测（直接原位写入 `*m`，零堆分配）；
    - [mir/gcpass/gcpass.go](file:///Users/lijie/source/goplus/llgo2/mir/gcpass/gcpass.go)、[mir/pass/escape.go](file:///Users/lijie/source/goplus/llgo2/mir/pass/escape.go)、[backend/llvm/cshim_emit.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit.cpp)、[driver/overlays/runtime/c_links.go](file:///Users/lijie/source/goplus/llgo2/driver/overlays/runtime/c_links.go)：内部实现优先采用 LLVM 原生内建指令（`runtime.llgo2WBEnabled` 内联原子加载 + `llvm.memmove`/`llvm.memset` + `!prof {1, 2000}` 冷分支写屏障守卫，快路径零 C 函数调用），开启 Native `PruneWriteBarriers` 与循环局部栈切片提升（`<= 16 KiB`）；
    - 实测：`TestM24ConcurrentGCLowSTWAndParallelMark`（~96 MiB 活指针图 + 4 协程 150 万次并发指针交换）单次最大 STW 停顿 **`0.938 ms`**（亚毫秒，总 STW `1.237 ms`，零损坏；256 MiB 活堆实测 STW1 `12 µs` / STW2 `753 µs`）；`gc-frag-100m` 从 `15.3 ms` 降至 **`8.1 ms`**（持平 Go `8.1 ms`）、`gc-live-500k` 降至 **`21.1 ms / 31.4 MB`**（比 `llgo` 快 `2.79×`、比 Go 省 18% RSS）、`gc-multicore-4p` **`14.9 ms`**（比 Go 快 `1.71×`、比 `llgo` 快 `7.45×`）。
  - **2. 补齐对 TinyGo 的嵌入式与 Wasm 差距（`machine/hal` 明确延后）**：
    - **动态 SRAM 嵌入式堆 + 纯 Go 1.20 固件打包器**：[driver/link.go](file:///Users/lijie/source/goplus/llgo2/driver/link.go) 将 `.got` 显式放入 `.data` 并在末尾 `.heap (NOLOAD)` 导出 `_heap_start.._heap_end`；[runtime/c/llgo2_wasm_rt.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/llgo2_wasm_rt.c) 改用纯 32 位动态 SRAM 切分，使 `emb-gc-reclaim-256k` 静态 `.bss` 骤降 **25×**（`73.8 KB → 2.6–3.0 KB`，ESP32-C3 在 Flash `4.6 KB` 与静态 RAM `3.0 KB` 双维度反超 TinyGo `8.8 KB / 4.2 KB`）；新增 [driver/firmware/firmware.go](file:///Users/lijie/source/goplus/llgo2/driver/firmware/firmware.go)（纯 Go 1.20 零外部依赖），支持 `.bin`、Intel `.hex`、Microsoft `.uf2`（含 `UF2FamilyID`）及 Espressif ESP32/S2/C3/S3/C6 `0xE9`+XOR+SHA-256 应用镜像与 4 MiB `.img`（[cmd/llgo2/main.go](file:///Users/lijie/source/goplus/llgo2/cmd/llgo2/main.go) 新增 `-obin`/`-ohex`/`-ouf2`/`-oimg` 及 `-o` 扩展名自动识别）；
    - **扩展 WASI 系统调用、零 `emcc` `gojs` 与 Wasm `-Oz` 性能修复**：[runtime/c/llgo2_wasm_rt.c](file:///Users/lijie/source/goplus/llgo2/runtime/c/llgo2_wasm_rt.c) 补齐 WASI Preview 1 `fd_read`/`fd_close`/`path_open`/`clock_time_get`/`args_*`/`environ_*`/`random_get`/`proc_exit`；[target/spec.go](file:///Users/lijie/source/goplus/llgo2/target/spec.go) 与 [driver/gojs_runner.go](file:///Users/lijie/source/goplus/llgo2/driver/gojs_runner.go) 新增零 `emcc`/零 Binaryen/零 Asyncify 的 `-target gojs`（`11.8 KB .wasm`，40 行内嵌 Node.js 宿主驱动）；[driver/cache.go](file:///Users/lijie/source/goplus/llgo2/driver/cache.go) 在 `-Oz` 下保持微运行时 `-O2 -ffunction-sections`，将 `wasm-gc-reclaim-16m -Oz` 从 `15.2 ms` 优化至 **`5.1 ms`**（`-O2` **`4.8 ms`**），实现 **5/5 Wasm 体积与 5/5 `wasmtime` 速度双胜 TinyGo 与 Go**。
  - **3. 补齐对 Marmot 的性能差距（不引入 MLIR / 常驻 daemon）**：
    - **进程内 LLVM 22 C + Go 联合 ThinLTO（`-lto`）**：新增 [backend/llvm/cshim_lto.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_lto.cpp) 调用 `llvm::lto::LTO` + `llvm::localCache`（规避 macOS `ld64.lld` TAPI `.tbd` 限制）并在 `PostImportModuleHook` 自动对齐 Go/Clang 位码的 `target-cpu`/`target-features` 属性；[backend/llvm/cshim_session.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_session.cpp) 采用 `BitcodeWriterPass` 输出带 Summary Index 与 Hash 的 ThinLTO bitcode；[driver/cgo/cgo.go](file:///Users/lijie/source/goplus/llgo2/driver/cgo/cgo.go)、[driver/native/native.go](file:///Users/lijie/source/goplus/llgo2/driver/native/native.go) 与 [driver/driver.go](file:///Users/lijie/source/goplus/llgo2/driver/driver.go) 贯通 `-lto`。实测 `TestM24CGoJointThinLTO` 将 `import "C"` 函数 `lto_mix` 直接跨语言内联进 Go `runHotLoop`（反汇编 0 次调用，`15.4 ms` vs 非 LTO `26.1 ms`），`benchcmp -suite=cgo` 中 `llgo2 -lto` 达 **`1.72 ns/call`**（与 `clang -O2` 纯 C 天花板完全一致）；
    - **大包并行 CGU 分片 + 128B 大返回值 `sret` 与非逃逸元组加载消除**：新增 [driver/cgu_shard.go](file:///Users/lijie/source/goplus/llgo2/driver/cgu_shard.go) 与 [driver/cache.go](file:///Users/lijie/source/goplus/llgo2/driver/cache.go)（`LookupObjs`/`StoreObjs`）将 `>= 220` 本地函数的巨型包（`reflect`、`math/big`、`runtime`、`syscall`）按 LPT 均衡拆分为 2–4 个并行 CGU（同时按需保留 `LinkOnceODR`/`AvailableExternally` 传递闭包）；在 [backend/llvm/cshim_emit.cpp](file:///Users/lijie/source/goplus/llgo2/backend/llvm/cshim_emit.cpp) / `cshim_types.cpp` / `cshim_emit_call.cpp` / `cshim_emit_iface.cpp` 将 Go 大返回值 `sret` 阈值从 64 KiB 降至 128 B 并增加 `OpPackTuple` 直写 `sret` 与非逃逸大元组 `OpLoad` 消除，根治 Go 1.27 `[256]bool` `asciiSet` 引发的 256 路 SROA/SelectionDAG 爆炸（`makeASCIISet` 代码缩小 **22.4×**，`TrimRight`/`IndexAny`/`TrimLeft` 缩小 **10×**，`bytes` 编译提速 **12×**）。最终 `http-json` 冷构建降至 **`2698 ms`**（反超 Go 1.27.4 `3047 ms`，达成 **8/8 冷构建全胜 Go**），且 `m20_http_size` 裁剪体积稳定在 **`1483.4 KiB < 1500 KiB`**。
  - **4. 全量验证门禁与空载 CPU 基准**：
    - 新增 [backend/llvm/m24_gap_closing_test.go](file:///Users/lijie/source/goplus/llgo2/backend/llvm/m24_gap_closing_test.go) 与 [driver/firmware/firmware_test.go](file:///Users/lijie/source/goplus/llgo2/driver/firmware/firmware_test.go)；
    - Gate 1（Go 1.20.14 `GOWORK=off CGO_ENABLED=0` 全纯 Go 模块 `vet + test`）、Gate 2（全量 `./backend/llvm ./cmd/llgo2`，含 `m20_http_size = 1483.4 KiB`、M21、M22、M23 `6/6` 多 GOROOT、M24 全部 4 项端到端测试）、Gate 3（`llgo2 test ./test/std/runtime ./test/std/weak ./test/std/sync`）全部 100% 通过；
    - 完整空载 CPU `-suite=all -runs=5` 实测已刷新至 [doc/benchmarks/m22-darwin-arm64.md](file:///Users/lijie/source/goplus/llgo2/doc/benchmarks/m22-darwin-arm64.md) 与 [README.md](file:///Users/lijie/source/goplus/llgo2/README.md)。
