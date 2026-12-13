// Umbrella translation unit for the freestanding Wasm/Embedded C runtime.
// Modularized into focused sub-files while compiling as a single TU for
// whole-runtime inlining and --gc-sections dead-stripping.
#include "wasm_gc.c"
#include "wasm_io_startup.c"
#include "wasm_coro.c"
#include "wasm_rtti_maps.c"
#include "wasm_libc.c"
