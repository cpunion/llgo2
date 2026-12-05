# llgo2 Architecture Decisions & Roadmap (M19–M22)

Last updated: 2026-12-05  
Status: ADR-01 through ADR-08 **All Approved**

This document records the authoritative architecture decisions for `llgo2` so they persist across sessions and guide M19–M22 implementation.

---

## Global Invariants (Non-Negotiable)
1. **Root module purity**: `github.com/xgo-dev/llgo2` stays `go 1.20`, zero external dependencies, `CGO_ENABLED=0`, zero `github.com/xgo-dev/llvm`. Verified before every commit via:
   ```bash
   GOWORK=off CGO_ENABLED=0 /opt/homebrew/opt/go@1.20/bin/go list -m all
   GOWORK=off CGO_ENABLED=0 /opt/homebrew/opt/go@1.20/bin/go vet ./...
   GOWORK=off CGO_ENABLED=0 /opt/homebrew/opt/go@1.20/bin/go test -count=1 ./...
   ```
2. **Single LLVM 22 backend**: `backend/llvm` owns a single 6-file C++17 LLVM 22 shim. No second LLVM CGo binding (`github.com/goplus/llvm`, `github.com/xgo-dev/llvm`) may be linked into the `llgo2` process.
3. **Maximize Go GOROOT stdlib reuse**: Compile unmodified GOROOT packages (`internal/abi`, `internal/poll`, `net`, `net/http`, `reflect`, `encoding/json`, `crypto/*`, `math/big`, `internal/runtime/maps`, etc.) wherever possible; shrink `runtime/c/` to the irreducible low-level core (OS/futex/kqueue-epoll, scheduler, GC/allocator, low-level ABI glue).
4. **Target**: Outperform competitors (`Go 1.27.3`, `llgo#394`, `go#321`) across concurrency, I/O, compute, stdlib, memory, binary size, and build speed, AND pass Go language `test/` + GOROOT stdlib test suites.

---

## ADR-01: Build Efficiency & Large Aggregate Lowering (Approved)
- **Context**: Go 1.27 `crypto/mldsa` (`mldsa.PrivateKey` ~100 KiB) and `mlkem` (`[256]uint16/uint32`) triggered >90s `InstCombiner::visitAllocaInst -> visitAllocSite` $O(N^2)$ scalarization when lowered as first-class LLVM aggregate `load`/`store`/`zeroinitializer`.
- **Decision**:
  1. Never emit first-class LLVM aggregate `load`/`store`/`zeroinitializer` for aggregates `> 64 bytes`; lower to `llvm.memset`, `llvm.memmove`, and direct-pointer `__llgo2_memequal` (with `NULL` meaning all-zero check). (Already landed in M18 `9113615`: `crypto/mldsa` dropped >90s → `<100ms`, 167-pkg `net/http` cold build **11.83s**, warm build **195ms**.)
  2. Next (M19/M20): Hoist large-aggregate copy/zero/eq normalization into a clean MIR pass (`lowerLargeAgg`) so `cshim_emit.cpp` remains thin.
  3. Keep package-level parallel DAG compilation; only add MIR-level sharding if a single package exceeds ~5s codegen time.

---

## ADR-02: Replacing `setjmp` & `pthread` Hot-Path Primitives (Approved)
- **Context**:
  - `setjmp` on macOS/BSD invokes `sigprocmask` syscall on every entry and sets LLVM `ReturnsTwice`, disabling `SROA`/`mem2reg` across the entire function.
  - `pthread_mutex_t`/`pthread_cond_t` (~25–40ns, 64B) create heavy contention on scheduler/channel/sync hot paths.
- **Decision**:
  1. **Defer / Panic**:
     - Immediate (M19): Switch `setjmp`/`longjmp` to `_setjmp`/`_longjmp` (no `sigprocmask`) + restore open-coded inline defer fast path for static non-loop, non-coro defers.
     - Target (M19/M20): Switch native targets to **Itanium DWARF zero-cost EH (`invoke`/`landingpad` + `_Unwind_RaiseException`)** — zero normal-path cost and zero `ReturnsTwice` optimizer penalty (keep `_setjmp` / `wasm-eh` fallback for embedded/Wasm).
  2. **Synchronization**:
     - Replace `pthread_mutex`/`pthread_cond` on runtime hot paths with **4-byte atomic spin + OS Futex** (`__ulock_wait`/`__ulock_wake` on macOS, `SYS_futex` on Linux, `WaitOnAddress` on Windows).
  3. **Execution Threads**:
     - Keep OS threads (`M`) bounded to `GOMAXPROCS` (+ on-demand Detach-M only for genuine blocking CGo/disk syscalls). Never bind 1 OS thread per goroutine or per idle network socket.

---

## ADR-03: Dual-Mode Scheduler, Netpoller & High-Perf Runtime Core (Approved)
- **Context**: M18 benchmarks exposed 4 concrete runtime bottlenecks:
  - `coro_unlink_and_free_locked` used an $O(N^2)$ singly-linked scan (`park-10k` 139ms);
  - `rt_core.h` read `LLGO2_GOMAXPROCS` instead of standard `GOMAXPROCS`; `__llgo2_coro_run_sync` used `nanosleep(50µs)`;
  - `__llgo2_alloc_gc` called `calloc()` per object instead of TLS bump/size-class allocator (`binary-trees-15` 192ms);
  - `rt_map.c` used per-key `malloc` + per-value `calloc` (`map-str-100k` 22.4ms);
  - `netpoll.go` used a 1ms `poll(2)` + `Gosched()` loop, causing jitter and exhausting 128 threads under concurrent `net/http`.
- **Decision**:
  1. **Dual-Mode Blocking I/O & Scheduling (Underlying Runtime Supports Both)**:
     - **Mode 1 — Event-Driven Netpoller (`kqueue`/`epoll`)**: Fast path tries non-blocking I/O inline (zero overhead); on `EAGAIN`, registers fd with shared `kqueue`/`epoll` (`EV_CLEAR`/`EPOLLET`) and suspends:
       - Direct stackless `CoroFrame` suspend when inside a lowerable coroutine;
       - Lightweight pooled micro-fiber context switch (16–32 KiB stack pool, ~12-insn ARM64/x86-64 register swap, ~5ns) when inside unmodified deep GOROOT sync call stacks (`http.Server.Serve -> net.Accept -> internal/poll.Read -> runtime.pollWait`), releasing OS thread `M` immediately so C10K+ idle connections use 0 extra OS threads and keep sync hot paths uncolored.
     - **Mode 2 — Go-Style Detach-M (`entersyscall`/`exitsyscall` + `handoffp`)**: For genuine blocking syscalls, CGo calls, disk/pipe I/O, or non-pollable fds — detach `M` from `P` so `P` continues running on another `M`, and reacquire `P` on return.
     - Configurable via `LLGO2_IO_MODE=auto|netpoll|detach` (default `auto`: sockets use Mode 1, CGo/blocking syscalls use Mode 2).
  2. **Coroutine Scheduler Upgrades**:
     - Doubly-linked `g_all_coros` ($O(1)$ unlink) + intrusive `llgo2_coro` & frame freelist;
     - Per-P local lock-free runqueue + work-stealing + futex wakeups;
     - Read standard `GOMAXPROCS` env var & fix `runtime.GOMAXPROCS(0)` / `runtime.NumCPU()`.
  3. **Allocator & GC**:
     - Route small objects (`<= 4 KiB`) in `__llgo2_alloc_gc` through per-thread 64 KiB TLS bump slabs / size classes + O(1) page-header lookup + GOGC pacing (min 4 MiB heap floor, inspired by `llgo/doc/native-gc-pacing.md`).
  4. **Map**:
     - Replace pointer-chasing `rt_map.c` with flat inline-storage SwissTable (or direct reuse of GOROOT `internal/runtime/maps`).
  5. **Loop Preemption & Optimizer**:
     - Mark `__llgo2_yield` with LLVM `inaccessiblememonly` (unlocks register promotion & LICM for `nbody`/`spectralnorm`/`sort`);
     - Extend `mir/pass/stripmining.go` to handle nested countable loops and pure/leaf calls.

---

## ADR-04: Instruction-Complete Plan9 Assembly Integration (Approved)
- **Context**: `purego` + `math_big_pure_go` is 5×–33× slower than hardware assembly on `sha256`, `aes`, `gcm`, `sha512`, `sha3`, `crc32`, `chacha8rand`, `nistec`, `bigmod`, `math/big`, and `internal/bytealg`, and cannot build third-party `.s` packages (`klauspost/compress`, `x/crypto`, `x/sys`). `go tool asm` emits proprietary `goobj` using Go ABI0/`g` register/stack-split and cannot link directly with LLVM/ld.
- **Decision**:
  1. Introduce clean `driver.Plan9Translator` interface (keeping root module zero-dep).
  2. Default to compiling real GOROOT & user Plan9 `.s` files on `amd64`/`arm64`/`386`/`arm` (auto-falling back to `purego` only on targets without asm such as Wasm/embedded).
  3. Back `Plan9Translator` with instruction-complete [`github.com/xgo-dev/plan9asm`](file:///Users/lijie/source/goplus/plan9asm):
     - **Phase 1 (Immediate)**: Out-of-process `plan9asmll` invocation (`.s` → `.ll` text, cached in `llgo2` cache, compiled via `backend/llvm.CompileLL`) — zero dual-LLVM symbol conflict, immediate 100% Go 1.27 stdlib `.s` coverage.
     - **Phase 2 (Optimal)**: Add pure-Go textual `.ll` emitter mode to `plan9asm` (removing `goplus/llvm` CGo dependency) so it runs in-process as an optional sub-module.

---

## ADR-05: Full Dynamic `llvm.*` Intrinsics & Minimal `llgo.*` Builtin Set (Approved)
- **Context**: `directive/intrinsics.go` previously whitelisted only ~25 `llvm.*` intrinsics and carried 60+ legacy `llgo.*` builtins.
- **Decision**:
  1. **All LLVM 22 Intrinsics**: Remove whitelist restriction in `directive/intrinsics.go`. Accept ANY `//go:linkname fn llvm.<name>` (and `//llgo:link`) as `LinkLLVM` → `OpIntrinsic`, resolved dynamically in `backend/llvm/cshim_emit.cpp` via LLVM 22's `Intrinsic::lookupLLVMIntrinsicByName` + `Intrinsic::getIntrinsicInfoTableEntries` + `Intrinsic::getOrInsertDeclaration` (auto-deducing overloaded types and validating `immarg` constants across all architectures: portable, `x86`, `aarch64`, `wasm`, `riscv`, `nvvm`, `amdgcn`).
  2. **Minimal Essential `llgo.*` Set (11 primitives)**:
     - C/FFI interop (7): `llgo.cstr`, `llgo.alloca`, `llgo.allocaCStr`, `llgo.allocaCStrs`, `llgo.funcAddr`, `llgo.funcPCABI0`, `llgo.asm`, `llgo.syscall` (note: `funcAddr`/`funcPCABI0` pair; total 11–12).
     - Compiler semantics (4): `llgo.keepAlive`, `llgo.noescape`, `llgo.unreachable`, `llgo.skip`.
     - Remove redundant `llgo.*` builtins (`float*Bits`, `umulOverflow`, `stackSave`, `aesAlloca`, `simd`, `setjmp`/`longjmp`/`sigsetjmp`/`deferData`, `advance`/`index`/`string`/`stringData`/`boolToUint8`/`interfaceKindUsed`/`closureEnv`, `_Cfunc_*`, `py*`, and route `sync/atomic` + `internal/runtime/atomic` directly to MIR `OpAtomic*`).

---

## ADR-06: Cross-Package Inlining, Escape/BCE & Binary Size Pruning (Approved)
- **Context**: `llgo` achieved strong results via cross-package `available_externally` inlining, `goescape` (`#3012`), `ssaopt` (`bounds`/`iface`/`string_concat`), and closed-link pruning (`#3226`/`#3227`), but spread them across many separate caches and passes.
- **Decision** (cleaner unified architecture in `llgo2`):
  1. **Unified `driver/exportcache`**: Extend a single cached HIR package summary format to carry: (a) type/symbol summaries, (b) compact 8-byte per-function parameter escape bitmaps, and (c) small-function HIR bodies (≤80 MIR nodes) emitted as LLVM `available_externally` on demand.
  2. **Escape Analysis (`mir/pass/escape.go`)**: Already fixed loop-carried aliasing & 64 KiB/128 KiB stack budgets (`9c5bbda`). Next: consume `hir.FlagNoEscape`, cross-pkg escape bitmaps, stack-promote `OpSliceMake` (const cap ≤ 64 KiB), non-escaping `OpMakeInterface`/`.env`/small `OpMapMake`, and zero-copy `string([]byte)`/`[]byte(string)` views.
  3. **MIR Passes**: Extend `prove.go` (dominator range facts, bitmasks, nested induction vars), add `OpStrConcatN` string fusion, fold static interface conv/assert in `devirt.go`.
  4. **Binary Size Pruning (`driver/reach`)**: Add unused package-level global initializer pruning (eliminates `http.DefaultTransport` → `http2`/`tls`/`x509`/`mldsa`/`mlkem` when only `http.NewServeMux()` is used; target `sz_http` `<1.5 MiB`), closed-world internal linkage + `-dead_strip` + `-icf=all`, and compact RTTI emission.

---

## ADR-07: Native `llgo2` SIMD & MIR-Level FMV (Approved)
- **Context**: `llgo`'s SIMD implementation grew to 8,464 lines across 35+ files (`types/simd.go`, `cl/simd*.go`, `llvmgen/simd*.go`, `llvmfmv/*`) due to 3-layer opcode duplication, retrofitting vector alignment onto `go/types`, and post-lowering LLVM IR reverse-engineering for FMV.
- **Decision** (100% requirement coverage in ~1/4 the complexity):
  1. **First-class `TypeVector{Elem, Lanes, IsMask}`** in HIR/MIR/Wire + `structs.HostLayout` + target alignments (`arm64`: 16B cap; `amd64`: 16/32/64B), mapping directly to LLVM `<N x T>` through `layout`/`cabi`/`cshim_types.cpp`.
  2. **Single declarative `OpSIMD(opcode, imm)` MIR op** covering all Go 1.27 `simd/archsimd` (128/256/512 on `amd64`, 128 on `arm64`/`wasm`) and portable `simd` (Midway), lowering directly in `cshim_emit.cpp` to LLVM vector ops, portable vector intrinsics, or arch intrinsics (AES/SHA/GFNI/AVX512/NEON/Wasm).
  3. **MIR-Level FMV (`mir/pass/fmv.go`)**: Detect `archsimd.X86.*()` guards & Midway contracts directly on Go-MIR CFG, outline guarded subgraphs with `TargetFeatures` metadata on `WireFunc` → LLVM `"target-features"` function attribute (zero LLVM IR reverse-engineering).

---

## ADR-08: Zero-`libffi` `reflect.Call`/`MakeFunc`, 1-Word `*funcval` + `swiftself` Closure ABI & Unified `internal/abi` RTTI (Approved)
1. **Zero-`libffi` `reflect.Call` & `reflect.MakeFunc` (including `cfunc ptr` in `funcval`)**:
   - **Zero `libffi` anywhere in `llgo2`** (no optional `libffi` build tag needed).
   - Compiler generates `LinkOnceODR` per-signature reflect thunks (`$rcall_<sig>(fv, argPtrs, retPtrs)` for `reflect.Value.Call`, and `$rmakefunc_<sig>(swiftself fv, a0, ...) -> (r0, ...)` for `reflect.MakeFunc`).
   - Because native targets pass `fv` in LLVM `swiftself` (`X20` on arm64, `R13` on amd64, `S2` on riscv64, `R10` on arm — callee-saved and disjoint from all C ABI argument registers), both normal calls AND `$rcall_<sig>` call `(*fv)(swiftself=fv, args...)` uniformly for Go closures, Go top-level functions, AND raw `cfunc ptr` stored in `funcval` with **zero wrapper thunk, zero runtime branch, and zero `libffi`**.
   - For runtime-synthesized unseen signatures from `reflect.FuncOf`, provide a tiny (~150 LOC) pure-C `cabi`-driven register/stack packer fallback.
   - Ensure single-return C-compatible signatures align with `cabi.Classify` (or adapt struct-taking `cfunc ptr` at C→Go boundary) so struct arguments match native C ABI bit-for-bit.
2. **Closure Representation & `env` Passing (Option 2 — Approved)**:
   - **Uniform 1-word `*funcval` (`struct { fn uintptr; captures... }`) across ALL targets**:
     - `unsafe.Sizeof(func()) == ptrSize` (8B on 64-bit, 4B on 32-bit);
     - `abi.Type == 48B` (exact Go 1.27 parity);
     - `KindFunc` sets `TFlagDirectIface` (zero-alloc `func -> any` boxing).
   - **Calling Convention**:
     - Native (`arm64`/`amd64`/`riscv64`/`arm`): LLVM `swiftself` register carries `fv`; non-capturing Go top-level functions and `funcval{cfunc_ptr}` need zero wrapper thunks.
     - Wasm (`wasm32`/`wasm64`): strict `call_indirect` arity → `funcval.fn` takes leading `(ptr fv, args...)`; non-capturing functions and `cfunc_ptr` emit a 1-line static wrapper only on Wasm.
3. **Fixing 5 `internal/abi` / `TypeAssert` / `IfaceConv` Traps**:
   - **Trap 1**: `__llgo2_iface_assert` must match full canonical method signature `*abi.FuncType` + unexported `PkgPath` (not method names only).
   - **Trap 2**: `cshim_rtti.cpp` must emit full canonical structural identity keys for anonymous structs/funcs/interfaces (fields + unexported `PkgPath` + tags + param/ret types + local type disambiguators) to eliminate `LinkOnceODR` collisions.
   - **Trap 3**: Replace hardcoded byte offsets (`56`, `64`) in `driver/overlays/runtime/reflect.go` with typed `*abi.InterfaceType` / `*abi.MapType` and enforce accurate `TFlagDirectIface`.
   - **Trap 4**: Add hashed `(srcRType, dstIfaceType) -> *vtable` itab cache for zero-alloc repeated dynamic interface conversions.
   - **Trap 5**: Unify `llgo2_rtype_meta` into standard `abi.UncommonType` as the single source of truth for both `reflect` and runtime `TypeAssert`/`IfaceConv`.

---

## ADR-09: Zero-Overhead Direct C / CGo Calling, ~1ns Per-M TLS Enter/Exit & Region Coalescing (Approved 2026-12-05)
- **Context**: `llgo` calls C functions with zero wrapper overhead (`bl _sym`), whereas `llgo2` previously wrapped `C.*` calls in `__llgo2_enter_c()`/`__llgo2_exit_c()` (2 function calls + 2 global atomic RMWs) and routed `import "C"` through `go tool cgo`'s `_cgo_frame` struct-packing trampoline + `__llgo2_cgocall`.
- **Decision**:
  1. **Three-Tier Calling Model with Orthogonal Directives**:
     - **Tier 0 (0 extra instructions — direct `bl _sym`)**: `//llgo:nonblocking` + built-in pure libc allowlist (`strlen`, `strcmp`, `strncmp`, `memcmp`, `memcpy`, `memmove`, `memset`, `memchr`, `abs`, `labs`, `llabs`, `sin`, `cos`, `tan`, `sqrt`, `pow`, `exp`, `log`, `floor`, `ceil`, `fabs`, `atoi`, `strtol`, `strtod`, `malloc`, `calloc`, `realloc`, `free`, etc.).
     - **Tier 1 (~1ns Per-M TLS + `sysmon` Lazy Detach-M — default for all other C/CGo calls)**:
       - 64B-aligned `llgo2_m_state { _Atomic uint64_t in_c_since; _Atomic uint32_t detached; uint32_t in_use; }` table `g_m_states[MAX]` + thread-local `llgo2_m_state* __llgo2_tls_m_state`.
       - Inline LLVM IR enter: `m = load ptr, @__llgo2_tls_m_state; store i64 1, ptr m` (**0 function calls, 0 atomic RMWs, 0 global cache-line bounces**).
       - `sysmon` (10ms tick): CAS `in_c_since: 1 -> 2` on first tick; if still `2` on next tick AND `g_rq_len > 0`, sets `detached = 1`, increments `g_detached_m_count`, and wakes/spawns a replacement M.
       - Inline LLVM IR exit: `store i64 0, ptr m; det = load i32, ptr m+8; if (unlikely(det != 0)) call __llgo2_exitsyscall_slow(m)`.
       - `crosscall2` saves/clears/restores `m->in_c_since` (and re-attaches if detached) for safe C→Go→C re-entrancy.
     - **Orthogonal `#cgo` Directives**:
       - `#cgo noescape foo` → propagates `FlagNoEscape` / `NoEscapeParamMask` (stack allocation), **keeps Tier 1 enter/exit** (a non-escaping function like `read(fd, buf, n)` can still block!).
       - `#cgo nocallback foo` → proves C cannot re-enter Go, enabling safe region coalescing, **keeps Tier 1 enter/exit** (e.g. `sleep(10)` has no callback but blocks M!).
  2. **MIR Region Coalescing (`mir/pass/cwrap.go`)**:
     - Consecutive Tier-1 `OpForeignCall`s in a basic block separated only by pure, non-allocating, non-suspending, non-panicking ops merge into a single outer enter/exit pair (`FlagNoExitC` on earlier call, `FlagNoEnterC` on later call).
  3. **Zero-Packing Direct C-ABI `import "C"` (`driver/cgo`)**:
     - Emit direct C-ABI entry points (`_llgo2_cgo_<hash>_Cfunc_<name>(T0 p0, ...)`) in `*.cgo2.c` and rewrite `_cgo_gotypes.go` to `//go:linkname _Cfunc_<name> C._llgo2_cgo_<hash>_Cfunc_<name>` directly (zero `_cgo_frame` packing, zero `__llgo2_cgocall` indirection; `C2func_*` errno form reads `__llgo2_errno()`).
     - Retain `ModeBindings` readiness for Go 1.28 `go tool cgo -binding` (C-compiler-free bindings).
  4. **Mandatory Instruction-Level Regression Gate (`backend/llvm/m21_cgo_asm_test.go`)**:
     - Disassemble compiled native binaries (`otool -tv` on macOS / `objdump -d` on Linux) and assert:
       - Tier 0: **zero** TLS stores, **zero** `enter_c`/`exit_c` calls, **zero** atomic RMWs.
       - Tier 1: **zero** `enter_c`/`exit_c` calls, **zero** atomic RMWs, inline TLS store + cold branch only.
       - Coalesced 3-call block: **exactly 1** enter/exit pair.
       - `import "C"`: **zero** `__llgo2_cgocall` calls + live `sysmon` Detach-M concurrency test.

---

## Milestone Execution Order
- **M19 (Done)**: Runtime & Scheduler Breakthrough + Plan9asm + Full `llvm.*` & Minimal `llgo.*` + Unified `internal/abi` RTTI & Zero-`libffi` `reflect.Call`/`MakeFunc`
- **M20 (Done)**: Cross-Package Inlining + Escape/BCE Upgrades + Unused Global Init Binary Size Pruning + DWARF EH (`invoke`/`landingpad`)
- **M21 (Done)**: Unmodified GOROOT `testing` + ADR-09 Zero-Overhead Direct C/CGo + Go Language `test/` + `llgo/test` + GOROOT Stdlib Test Matrix Gate
- **M22 (Done)**: First-Class `TypeVector` + `OpSIMD` + MIR FMV (100% Go 1.27 `simd/archsimd` & `simd` Midway — 24/24 unmodified GOROOT `simd` tests PASS at `-O 2`)
