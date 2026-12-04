# M10 Architecture: CABI Foundation, Modular cgo/native, Build-Performance Fixes & Resident Build-Server Readiness

## 1. Performance Bottlenecks Exposed in M9 & Architectural Fixes

Our M9 benchmark immediately exposed three scaling bottlenecks that would compound on larger projects (100+ packages such as `net/http`) if left unaddressed:

1. **Sequential Package Compilation (Cold Build Bottleneck)**
   - *Symptom*: `binary-fixed` (21 packages) took `2,604 ms` cold vs `go`'s `2,072 ms` because `BuildModule` compiled packages sequentially on 1 core and `backend/llvm.Backend` serialized all `CompileUnit` calls under a single `sync.Mutex`.
   - *Fix*:
     - Created modular pure-Go 1.20 package `driver/builddag/` (parallel DAG worker pool with `context.Context` cancellation and fail-fast semantics).
     - Converted `backend/llvm.Backend` to a concurrency-safe pool of independent `llgo2_session` handles (each owning its own `LLVMContext` + `TargetMachine`) so N packages cross into LLVM 22 simultaneously across all CPU cores, while `runtime/c/llgo2_rt.c` compiles concurrently in the background.
2. **O(Total Deps) Warm Re-Parsing & Type-Checking (Warm Build Bottleneck)**
   - *Symptom*: Warm builds of `fmt-*` / `json-struct` / `binary-fixed` took `264–406 ms` vs `go`'s `113–140 ms` because `Loader` re-read/re-parsed every GOROOT `.go` file on disk and `mapImporter` re-ran `types2` over full function bodies of all transitive dependencies on every invocation.
   - *Fix*:
     - Created modular pure-Go 1.20 package `driver/exportcache/` implementing a two-tier (in-memory + disk) cache for both:
       1. Directory scan & extracted import lists (keyed by `(dir, tagFP, dirMtime)`).
       2. Body-stripped Go API stubs (preserving generic bodies & stripping non-generic function bodies + body-only imports, reducing `fmt`/`bytes`/`json` API check cost by ~10×–30×).
3. **Missing Per-Function / Per-Data Sections at `-O2` (Binary Size Bottleneck)**
   - *Symptom*: `cmd/llgo2` only enabled `TargetOptions.FunctionSections`/`DataSections` at `-Os`/`-Oz`, leaving unused functions and large tables (e.g. `unicode` tables inside `bytes`) retained at `-O2`.
   - *Fix*: Enabled `functionSections = (opt > OptO0 && !debugInfo)` so `-Wl,-dead_strip` / `--gc-sections` dead-strips unused functions and globals across all Go packages at `-O2` as well as `-Oz`.

## 2. Foundational `cabi/` & Explicit Calling Convention Separation

Matching `llgo`'s foundation while keeping future Go-ABI evolution open:

- Pure-Go 1.20 package `cabi/` (`callconv.go`, `classify.go`, `aapcs64.go`, `sysv_x64.go`, `win64.go`) is the single source of truth for multi-architecture C ABI classification:
  - **AAPCS64** (Darwin/Linux arm64): HFA up to 4× `f32`/`f64`, `<=16B` GPR coercion, `>16B` indirect/`sret`.
  - **System V AMD64** (Linux/macOS x86_64): 8-byte `INTEGER`/`SSE`/`MEMORY` classification, `>16B` `byval`/`sret`.
  - **Win64 / WinARM64**: power-of-2 `{1,2,4,8}` integer coercion, all other sizes indirect/`sret`.
  - **Wasm32**: single-scalar unwrap, multi-field indirect/`sret`.
- Semantic calling conventions are explicitly distinguished across `backend.FuncDecl` and Low-MIR Wire v5 (`LL2MIR\x00\x05`):
  - `CallConvGo`, `CallConvC`, `CallConvAsync`, `CallConvInternal`, `CallConvIntrinsic`.
- Under default `PolicyUnifiedCABI`, backends lower through `cabi` (matching `llgo`), with `CallConvC` strictly enforcing target C ABI coercion/HFA/`byval`/`sret` against `clang`-compiled C code; switching `CallConvGo` to `PolicySplitGoFast` (e.g. `fastcc` / register ABI) in the future requires zero frontend or HIR changes.

## 3. Modular `driver/native/` & `driver/cgo/` (Classic + Go 1.28 `cgo -binding`)

- `driver/native/`: per-TU Clang/Clang++ compilation for `LLGoFiles` and cgo C wrappers with `-MMD -MF` header depfile parsing and content-addressed `.o` caching (header edits automatically invalidate cached `.o` files).
- `driver/cgo/`: parses `#cgo` (`CFLAGS`, `CPPFLAGS`, `LDFLAGS`, `pkg-config`, OS/arch conditions), supports both classic `go tool cgo` (`_cgo_gotypes.go` + `*.cgo1.go` + `*.cgo2.c`) and Go 1.28 `CGO_ENABLED=bindings` (`go tool cgo -binding` -> `_cgo_gotypes.go` + `_cgo_trampolines.s` fed directly into `internal/plan9asm -> LLVM 22`).

## 4. Resident Build-Server Compatibility Invariants (Future Daemon Readiness)

Although `llgo2` runs one-shot CLI builds today, all packages uphold four strict invariants so a future resident build server (comparable to Rust's daemon/salsa research and Marmot's persistent workers) plugs in with zero refactoring:

1. **Zero mutable package-level global state** across `frontend`, `hir`, `mir`, `spec`, `cabi`, `driver/*`, and `backend/llvm`.
2. **Reusable, concurrency-safe LLVM session pools**: `backend/llvm.Backend` pools `llgo2_session` handles (`LLVMContext` + `TargetMachine`) safely across concurrent builds in one long-lived process.
3. **Two-tier in-memory + disk content-addressed caches**: `exportcache.Store` and `driver.Cache` are keyed purely by content hashes (`ActionID`), allowing an in-memory hot tier to serve repeated requests without disk I/O or LLVM re-initialization.
4. **Explicit request-scoped environment & virtual overlays**: all paths (`ModuleDir`, `GOROOT`, `Overlay`, `CacheDir`, `Target`) and `context.Context` cancellation flow explicitly through `BuildModuleRequest`, never relying on `os.Chdir` or process-wide mutable globals.
