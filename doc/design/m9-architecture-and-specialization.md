# M9 Architecture Decisions: Missing `llgo` Features, Specialization Pipeline, `llvm-coro` vs `go-coro` Lessons & Modularity

## 1. Architecture-Impacting Missing `llgo` Features (Must Lock Down Early)

Not all missing `llgo` features are equal. Leaf stdlib overlays or board JSONs can be added incrementally, whereas the **6 subsystems below constrain IR/ABI/pipeline boundaries** and must be designed into `llgo2`'s architecture upfront:

| Subsystem | Why It Impacts Architecture | `llgo2` Architectural Decision |
| :--- | :--- | :--- |
| **1. Classic `cgo` + `LLGoFiles` + Go 1.28 `cgo -binding`** | Changes package discovery, cache fingerprinting (external C headers/macros invalidate Go constants!), and Plan 9 `.s` trampoline ingestion (`_cgo_gotypes.go` + `_cgo_trampolines.s` in Go 1.28 `CGO_ENABLED=bindings`). | Introduce a dedicated small package `cgoplan/` ahead of `frontend/`: (a) classic `cgo` runs `go tool cgo` + Clang `-MM` depfile fingerprinting keyed into `ActionID`; (b) `LLGoFiles` shares the same per-TU Clang object cache; (c) Go 1.28 `CGO_ENABLED=bindings` captures both rewritten Go files and `_cgo_trampolines.s`, feeding `.s` through `internal/plan9asm` + `llgo2_compile_ll` with scalar/aggregate/errno/indirect-call ABI tests. |
| **2. C ABI (`cabi/`)** | Struct-by-value, HFA (ARM64 float aggregates), SysV AMD64 two-register classification, Windows MSVC vector/byval ABI cannot be bolted onto raw LLVM struct calls. | Dedicated small package `cabi/` transforming C-linked (`CallConvC` / `cgo` / `//export`) signatures at the MIR→LLVM boundary (keeping Go-ABI functions pure LLVM aggregates for optimization). |
| **3. Netpoller Integrated into Stackless Coroutines (`runtime/netpoll`)** | `net`, `net/http`, `crypto/tls` cannot block OS threads in `read`/`accept` without starving M:N coroutines or blowing stack budgets. | Keep `mir/coro` suspension points explicit; wire `internal/poll.runtime_pollWait` to suspend the current stackless coro onto a sharded kqueue/epoll op table and wake via multi-P fanout (directly adopting `go-coro` PR #305/#309 & `llvm-coro-v2` inline FD poll suspend). |
| **4. Entry-Stage Stdlib Specialization (`spec/`)** | Running specialization *after* loading/compiling `fmt`/`reflect`/`encoding/json` wastes compile time and forces fragile whole-program LTO dead-code pruning. | Run modular, type-checked specialization (`spec/fmtspec`, `spec/jsonspec`, `spec/binaryspec`, `spec/reflectspec`) on the entry package **before** stdlib dependency loading/codegen. When 100% of a package's sites are specialized, the heavy stdlib import is dropped completely (zero `reflect`/`os`/`fmt` compilation or linking); any dynamic site falls back cleanly to real unmodified GOROOT stdlib. |
| **5. Allocator & Hybrid GC (`runtime/gc`)** | Current global-mutex `calloc` allocator is the #1 bottleneck in allocation-heavy stdlib workloads (e.g., `encoding/json` 3.6× slower than Go). | Replace global-lock `calloc` with per-P TLS 4 KiB bump/size-class slabs + PTRFREE `AllocAtomicZ` fast path (from `llvm-coro-v2` Wave 35 + `go-coro` burst caches) while preserving `mir/gcpass` exact 64-word bitmaps. |
| **6. Compact `pclntab` + DWARF Split (`pcln/`)** | Needed for `runtime.Callers`, panic stack traces, and debugger fidelity without bloating stripped binaries. | Keep `pcln/` isolated as a post-link/entry-object compact table (embedded/external/none modes like `llgo/cmd/compiler/pclnpost`) + LLVM `DIBuilder` (`-g`). |

---

## 2. Empirical Review of `llgo` & `go-coro` Optimizations (What Worked vs What to Avoid)

| Optimization (Source) | Verdict | Evidence & Adoption in `llgo2` |
| :--- | :---: | :--- |
| **Typed Stdlib Specialization (`llgo` PR #3259: `fmtspecialize`, `jsonspecialize`, `binaryspecialize`)** | **HUGE WIN** | Drops `fmt.Printf` / `json.Marshal` / `binary.Write` binaries from ~1.5 MB to tens of KB by eliminating `reflect` reachability AND speeds up codecs 5–15×. **Adopted cleanly in `llgo2/spec/`**. |
| **Static Constant Globals + Direct Array GEP (`llgo` `staticinit` / `llgo2` M8)** | **HUGE WIN** | Eliminates huge `.init()` store floods and LLVM SROA explosion (`strconv` compile time 147.7s → 1.44s in `llgo2`). **Already implemented**. |
| **Direct LLVM Intrinsics (`llvm.memset`/`memcpy`/`memmove`, inline atomics)** | **HIGH WIN** | Removes opaque C runtime call barriers, unlocking SIMD store lowering and DSE. **Already implemented in M8**. |
| **MIR-level Stackless Coroutines (`llgo2/mir/coro`) vs `llvm.coro` (`llgo/llvm-coro-v2`) vs `go-coro`** | **KEEP `mir/coro` + ADOPT `go-coro`/`corov2` RUNTIME WINS** | `llvm.coro` (`CoroSplit`) fights exact GoGC frame layouts, creates fragile OSR/EH edge cases, and inflates LLVM pass complexity. `llgo2`'s pure-Go `mir/coro` already produces **3.7 KB zero-Asyncify Wasm32** and **2.9–3.4 KB MCU ELFs** with exact GC bitmaps. From `llvm-coro-v2` & `go-coro` PR #304–#310, adopt: **(1) OSR `try_sync` fast wrappers**, **(2) 8B-aligned combined task+frame burst caches**, **(3) per-P PTRFREE 4 KiB slabs**, **(4) sharded nonblocking netpoll wake fanout**, **(5) omit preemption polls on provably bounded small constant loops**, **(6) cold section splitting**. |
| **Escape Analysis / Heap-to-Stack + BCE + Devirt (`llgo/ssaopt`, `llgo/heap2stack`)** | **HIGH WIN** | Eliminates heap allocations for non-escaping closures/structs and slice bounds checks inside loops. **Already wired in `mir/pass/`**; expand with interprocedural noescape summaries. |
| **Single-CGo-Crossing Wire Batch + ActionID Cache (`llgo2`) vs per-instruction CGo (`llgo`)** | **HIGH WIN** | Eliminates FFI chatter and enables parallel per-package LLVM 22 codegen with isolated `LLVMContext`s. |
| **Avoid: Monolithic `build` (319 files) & `cl` (179 files) Packages** | **ANTI-PATTERN** | Huge packages slow compilation, tangle dependencies, and complicate testing. Enforce strict small-package modularity in `llgo2`. |

---

## 3. Package Modularity Rules (`llgo2`)

To keep packages small, cohesive, and easy to maintain:
- Target **< 500–800 LOC per file** and single-responsibility packages.
- New specialization subsystem is split into tiny packages:
  - `spec/` (orchestrator & import pruning)
  - `spec/fmtspec/` (`fmt` literal/scalar/struct specialization)
  - `spec/jsonspec/` (`encoding/json` fixed-shape Marshal/Unmarshal specialization)
  - `spec/binaryspec/` (`encoding/binary` fixed-size Read/Write/Size specialization)
  - `spec/reflectspec/` (static `reflect.TypeOf` constant folding)
- Future large files to split incrementally:
  - `hir/build.go` → `hir/types.go`, `hir/stmts.go`, `hir/exprs.go`, `hir/generics.go`, `hir/iface.go`, `hir/constglobal.go`
  - `backend/llvm/cshim.cpp` → `shim_types.cpp`, `shim_rtti.cpp`, `shim_lower.cpp`, `shim_debug.cpp`, `shim_emit.cpp`
  - `cgoplan/` (classic cgo + `LLGoFiles` + Go 1.28 `cgo -binding`) and `cabi/` kept strictly separate from `driver/` and `hir/`.
