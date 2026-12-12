// ============================================================================
// Unified Freestanding Micro-Runtime for llgo2 (Wasm32 / WASI / Embedded MCU)
// Zero libc headers required (`<stdbool.h>`, `<stddef.h>`, `<stdint.h>` only).
//
// GC Profile Selection (compile-time):
//   - LLGO2_GC_NOGC=1    : Zero-overhead bump allocator (hard real-time / tiny)
//   - __wasm__ (default) : GCLinear — dynamic wasm memory.grow + 4 KiB spans +
//                          O(1) flat linear page table + exact Wasm root stack
//   - LLGO2_BAREMETAL=1  : GCTiny — 16-byte block-bitmap mark-sweep (~4.7% RAM
//                          overhead, 0 B inline header, O(1) lookup, hardware
//                          register + C stack scan, OOM-proof mark overflow)
// ============================================================================
#define LLGO2_FREESTANDING 1
#include "rt_abi.h"
#include <stdarg.h>

#if defined(LLGO2_GC_NOGC) && LLGO2_GC_NOGC
#define LLGO2_USE_GC_NOGC   1
#define LLGO2_USE_GC_LINEAR 0
#define LLGO2_USE_GC_TINY   0
#elif defined(__wasm__)
#define LLGO2_USE_GC_NOGC   0
#define LLGO2_USE_GC_LINEAR 1
#define LLGO2_USE_GC_TINY   0
#else
#define LLGO2_USE_GC_NOGC   0
#define LLGO2_USE_GC_LINEAR 0
#define LLGO2_USE_GC_TINY   1
#endif

typedef llgo2_string llgo2_wasm_str;
typedef llgo2_slice  llgo2_wasm_slice;
typedef llgo2_iface  llgo2_wasm_iface;
typedef llgo2_iface  llgo2_wasm_eh_iface;
typedef llgo2_rtype  llgo2_abi_type;

int32_t __llgo2_preempt_flag = 0;
uint8_t __llgo2_zerobase = 0;
const uint64_t __llgo2_staticuint64s[256] = LLGO2_STATIC_UINT64S_INIT;
const uint64_t __llgo2_zero_val64[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

// Exact linked Wasm SSA root frame stack (populated by backend/llvm on wasm targets).
typedef struct llgo2_wasm_root_frame {
    struct llgo2_wasm_root_frame* prev;
    uint32_t                      count;
    void*                         slots[];
} llgo2_wasm_root_frame;

llgo2_wasm_root_frame* __llgo2_wasm_root_top = (llgo2_wasm_root_frame*)0;
static uintptr_t g_rt_stack_top = 0;

typedef struct llgo2_rt_root_frame8 {
    llgo2_wasm_root_frame* prev;
    uint32_t               count;
    void*                  slots[8];
} llgo2_rt_root_frame8;

static inline void rt_root_push(llgo2_rt_root_frame8* f, uint32_t n) {
    f->prev = __llgo2_wasm_root_top;
    f->count = n;
    for (uint32_t i = 0; i < n; i++) f->slots[i] = (void*)0;
    __llgo2_wasm_root_top = (llgo2_wasm_root_frame*)f;
}

static inline void rt_root_pop(llgo2_rt_root_frame8* f) {
    __llgo2_wasm_root_top = f->prev;
}

// Forward declarations for coroutine/channel root tracing & GC entrypoints.
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap);
void  __llgo2_gc_collect(void);
static void rt_trace_coro_chan_roots(void (*mark_fn)(void*));

static void mem_copy(void* dst, const void* src, uint32_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (uint32_t i = 0; i < n; i++) d[i] = s[i];
}

static void mem_zero(void* dst, uint32_t n) {
    uint8_t* d = (uint8_t*)dst;
    for (uint32_t i = 0; i < n; i++) d[i] = 0;
}

// Freestanding compiler intrinsics (LLVM may emit calls to memset/memcpy/memmove at -Oz/-O2).
// Under Emscripten, emcc links its own optimized libc/compiler-rt.
#if !defined(LLGO2_EMSCRIPTEN) || !LLGO2_EMSCRIPTEN
__attribute__((weak)) void* memset(void* dst, int c, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    for (size_t i = 0; i < n; i++) d[i] = (uint8_t)c;
    return dst;
}

__attribute__((weak)) void* memcpy(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

__attribute__((weak)) void* memmove(void* dst, const void* src, size_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    if (d < s) {
        for (size_t i = 0; i < n; i++) d[i] = s[i];
    } else if (d > s) {
        for (size_t i = n; i > 0; i--) d[i - 1] = s[i - 1];
    }
    return dst;
}

// Freestanding 64-bit integer division / modulo & ARM EABI helpers (no libgcc/compiler-rt needed).
__attribute__((used, weak))
uint64_t __llgo2_rt_udivmod64(uint64_t n, uint64_t d, uint64_t* rem_out) {
    if (d == 0) {
        if (rem_out) *rem_out = 0;
        return 0;
    }
    if ((n | d) <= 0xFFFFFFFFULL) {
        uint32_t n32 = (uint32_t)n;
        uint32_t d32 = (uint32_t)d;
        uint32_t q32 = n32 / d32;
        if (rem_out) *rem_out = (uint64_t)(n32 - q32 * d32);
        return (uint64_t)q32;
    }
    uint64_t q = 0, r = 0;
    for (int i = 63; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1ULL);
        if (r >= d) {
            r -= d;
            q |= (1ULL << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
}

__attribute__((used, weak))
int64_t __llgo2_rt_sdivmod64(int64_t n, int64_t d, int64_t* rem_out) {
    uint64_t un = n < 0 ? (uint64_t)(-(n + 1)) + 1ULL : (uint64_t)n;
    uint64_t ud = d < 0 ? (uint64_t)(-(d + 1)) + 1ULL : (uint64_t)d;
    uint64_t ur = 0;
    uint64_t uq = __llgo2_rt_udivmod64(un, ud, &ur);
    if (rem_out) *rem_out = n < 0 ? -(int64_t)ur : (int64_t)ur;
    return ((n < 0) ^ (d < 0)) ? -(int64_t)uq : (int64_t)uq;
}

__attribute__((weak)) uint64_t __udivdi3(uint64_t n, uint64_t d) {
    return __llgo2_rt_udivmod64(n, d, (uint64_t*)0);
}
__attribute__((weak)) uint64_t __umoddi3(uint64_t n, uint64_t d) {
    uint64_t r = 0;
    (void)__llgo2_rt_udivmod64(n, d, &r);
    return r;
}
__attribute__((weak)) int64_t __divdi3(int64_t n, int64_t d) {
    return __llgo2_rt_sdivmod64(n, d, (int64_t*)0);
}
__attribute__((weak)) int64_t __moddi3(int64_t n, int64_t d) {
    int64_t r = 0;
    (void)__llgo2_rt_sdivmod64(n, d, &r);
    return r;
}

typedef union {
    uint64_t u64;
    struct { uint32_t lo; uint32_t hi; } s;
} llgo2_u64_parts;

__attribute__((weak)) uint64_t __ashldi3(uint64_t v, int b) {
    uint32_t sh = (uint32_t)b & 63u;
    if (sh == 0) return v;
    llgo2_u64_parts a, r;
    a.u64 = v;
    if (sh >= 32u) {
        r.s.hi = a.s.lo << (sh - 32u);
        r.s.lo = 0u;
    } else {
        r.s.hi = (a.s.hi << sh) | (a.s.lo >> (32u - sh));
        r.s.lo = a.s.lo << sh;
    }
    return r.u64;
}

__attribute__((weak)) uint64_t __lshrdi3(uint64_t v, int b) {
    uint32_t sh = (uint32_t)b & 63u;
    if (sh == 0) return v;
    llgo2_u64_parts a, r;
    a.u64 = v;
    if (sh >= 32u) {
        r.s.lo = a.s.hi >> (sh - 32u);
        r.s.hi = 0u;
    } else {
        r.s.lo = (a.s.lo >> sh) | (a.s.hi << (32u - sh));
        r.s.hi = a.s.hi >> sh;
    }
    return r.u64;
}

__attribute__((weak)) int64_t __ashrdi3(int64_t v, int b) {
    uint32_t sh = (uint32_t)b & 63u;
    if (sh == 0) return v;
    llgo2_u64_parts a, r;
    a.u64 = (uint64_t)v;
    int32_t shi = (int32_t)a.s.hi;
    if (sh >= 32u) {
        r.s.lo = (uint32_t)(shi >> (sh - 32u));
        r.s.hi = (uint32_t)(shi >> 31);
    } else {
        r.s.lo = (a.s.lo >> sh) | (a.s.hi << (32u - sh));
        r.s.hi = (uint32_t)(shi >> sh);
    }
    return (int64_t)r.u64;
}

#if defined(__SIZEOF_INT128__)
typedef unsigned __int128 llgo2_u128;
typedef __int128 llgo2_i128;

static inline llgo2_u128 llgo2_mul64_to_128(uint64_t x, uint64_t y) {
    uint64_t x0 = (uint32_t)x, x1 = x >> 32;
    uint64_t y0 = (uint32_t)y, y1 = y >> 32;
    uint64_t p00 = x0 * y0;
    uint64_t p01 = x0 * y1;
    uint64_t p10 = x1 * y0;
    uint64_t p11 = x1 * y1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    uint64_t lo = (p00 & 0xFFFFFFFFULL) | (mid << 32);
    uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
    return ((llgo2_u128)hi << 64) | (llgo2_u128)lo;
}

__attribute__((weak)) llgo2_i128 __multi3(llgo2_i128 a, llgo2_i128 b) {
    llgo2_u128 ua = (llgo2_u128)a;
    llgo2_u128 ub = (llgo2_u128)b;
    uint64_t alo = (uint64_t)ua, ahi = (uint64_t)(ua >> 64);
    uint64_t blo = (uint64_t)ub, bhi = (uint64_t)(ub >> 64);
    llgo2_u128 r = llgo2_mul64_to_128(alo, blo);
    uint64_t hi = (uint64_t)(r >> 64) + alo * bhi + ahi * blo;
    return (llgo2_i128)(((llgo2_u128)hi << 64) | (llgo2_u128)(uint64_t)r);
}

static llgo2_u128 llgo2_udivmod128(llgo2_u128 n, llgo2_u128 d, llgo2_u128* rem_out) {
    if (d == 0) {
        if (rem_out) *rem_out = 0;
        return 0;
    }
    if (n < d) {
        if (rem_out) *rem_out = n;
        return 0;
    }
    llgo2_u128 q = 0, r = 0;
    for (int i = 127; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1u);
        if (r >= d) {
            r -= d;
            q |= ((llgo2_u128)1u << i);
        }
    }
    if (rem_out) *rem_out = r;
    return q;
}

__attribute__((weak)) llgo2_u128 __udivti3(llgo2_u128 n, llgo2_u128 d) {
    return llgo2_udivmod128(n, d, (llgo2_u128*)0);
}

__attribute__((weak)) llgo2_u128 __umodti3(llgo2_u128 n, llgo2_u128 d) {
    llgo2_u128 r = 0;
    (void)llgo2_udivmod128(n, d, &r);
    return r;
}

__attribute__((weak)) llgo2_i128 __divti3(llgo2_i128 n, llgo2_i128 d) {
    llgo2_u128 un = n < 0 ? (llgo2_u128)(-(n + 1)) + 1u : (llgo2_u128)n;
    llgo2_u128 ud = d < 0 ? (llgo2_u128)(-(d + 1)) + 1u : (llgo2_u128)d;
    llgo2_u128 uq = llgo2_udivmod128(un, ud, (llgo2_u128*)0);
    return ((n < 0) ^ (d < 0)) ? -(llgo2_i128)uq : (llgo2_i128)uq;
}

__attribute__((weak)) llgo2_i128 __modti3(llgo2_i128 n, llgo2_i128 d) {
    llgo2_u128 un = n < 0 ? (llgo2_u128)(-(n + 1)) + 1u : (llgo2_u128)n;
    llgo2_u128 ud = d < 0 ? (llgo2_u128)(-(d + 1)) + 1u : (llgo2_u128)d;
    llgo2_u128 ur = 0;
    (void)llgo2_udivmod128(un, ud, &ur);
    return n < 0 ? -(llgo2_i128)ur : (llgo2_i128)ur;
}

__attribute__((weak)) llgo2_u128 __ashlti3(llgo2_u128 v, int b) {
    uint32_t sh = (uint32_t)b & 127u;
    if (sh == 0) return v;
    uint64_t lo = (uint64_t)v;
    uint64_t hi = (uint64_t)(v >> 64);
    if (sh >= 64u) {
        return ((llgo2_u128)(lo << (sh - 64u))) << 64;
    }
    uint64_t nhi = (hi << sh) | (lo >> (64u - sh));
    uint64_t nlo = lo << sh;
    return (((llgo2_u128)nhi) << 64) | (llgo2_u128)nlo;
}

__attribute__((weak)) llgo2_u128 __lshrti3(llgo2_u128 v, int b) {
    uint32_t sh = (uint32_t)b & 127u;
    if (sh == 0) return v;
    uint64_t lo = (uint64_t)v;
    uint64_t hi = (uint64_t)(v >> 64);
    if (sh >= 64u) {
        return (llgo2_u128)(hi >> (sh - 64u));
    }
    uint64_t nlo = (lo >> sh) | (hi << (64u - sh));
    uint64_t nhi = hi >> sh;
    return (((llgo2_u128)nhi) << 64) | (llgo2_u128)nlo;
}

__attribute__((weak)) llgo2_i128 __ashrti3(llgo2_i128 v, int b) {
    uint32_t sh = (uint32_t)b & 127u;
    if (sh == 0) return v;
    llgo2_u128 uv = (llgo2_u128)v;
    uint64_t lo = (uint64_t)uv;
    int64_t hi = (int64_t)(uv >> 64);
    if (sh >= 64u) {
        uint64_t nlo = (uint64_t)(hi >> (sh - 64u));
        uint64_t nhi = (uint64_t)(hi >> 63);
        return (llgo2_i128)((((llgo2_u128)nhi) << 64) | (llgo2_u128)nlo);
    }
    uint64_t nlo = (lo >> sh) | (((uint64_t)hi) << (64u - sh));
    uint64_t nhi = (uint64_t)(hi >> sh);
    return (llgo2_i128)((((llgo2_u128)nhi) << 64) | (llgo2_u128)nlo);
}
#endif

__attribute__((weak)) float fmaf(float a, float b, float c) {
    return (float)((double)a * (double)b + (double)c);
}

__attribute__((weak)) double fma(double a, double b, double c) {
    return a * b + c;
}

#if defined(__arm__) && defined(__thumb__)
__attribute__((weak)) uint64_t __aeabi_llsl(uint64_t v, int b) { return __ashldi3(v, b); }
__attribute__((weak)) uint64_t __aeabi_llsr(uint64_t v, int b) { return __lshrdi3(v, b); }
__attribute__((weak)) int64_t  __aeabi_lasr(int64_t v, int b)  { return __ashrdi3(v, b); }
__attribute__((naked, weak)) void __aeabi_uldivmod(void) {
    __asm__ volatile(
        "push {r4, lr}\n"
        "sub sp, sp, #16\n"
        "add r4, sp, #8\n"
        "str r4, [sp, #0]\n"
        "bl __llgo2_rt_udivmod64\n"
        "ldr r2, [sp, #8]\n"
        "ldr r3, [sp, #12]\n"
        "add sp, sp, #16\n"
        "pop {r4, pc}\n"
    );
}
__attribute__((naked, weak)) void __aeabi_ldivmod(void) {
    __asm__ volatile(
        "push {r4, lr}\n"
        "sub sp, sp, #16\n"
        "add r4, sp, #8\n"
        "str r4, [sp, #0]\n"
        "bl __llgo2_rt_sdivmod64\n"
        "ldr r2, [sp, #8]\n"
        "ldr r3, [sp, #12]\n"
        "add sp, sp, #16\n"
        "pop {r4, pc}\n"
    );
}
__attribute__((weak)) void __aeabi_memcpy(void* dst, const void* src, size_t n) {
    (void)memcpy(dst, src, n);
}
__attribute__((weak)) void __aeabi_memcpy4(void* dst, const void* src, size_t n) {
    (void)memcpy(dst, src, n);
}
__attribute__((weak)) void __aeabi_memcpy8(void* dst, const void* src, size_t n) {
    (void)memcpy(dst, src, n);
}
__attribute__((weak)) void __aeabi_memmove(void* dst, const void* src, size_t n) {
    (void)memmove(dst, src, n);
}
__attribute__((weak)) void __aeabi_memmove4(void* dst, const void* src, size_t n) {
    (void)memmove(dst, src, n);
}
__attribute__((weak)) void __aeabi_memset(void* dst, size_t n, int c) {
    (void)memset(dst, c, n);
}
__attribute__((weak)) void __aeabi_memset4(void* dst, size_t n, int c) {
    (void)memset(dst, c, n);
}
__attribute__((weak)) void __aeabi_memclr(void* dst, size_t n) {
    (void)memset(dst, 0, n);
}
__attribute__((weak)) void __aeabi_memclr4(void* dst, size_t n) {
    (void)memset(dst, 0, n);
}
__attribute__((weak)) void __aeabi_memclr8(void* dst, size_t n) {
    (void)memset(dst, 0, n);
}
#endif
#endif // !LLGO2_EMSCRIPTEN

// --- Registered Exact Global Pointer Roots ---

typedef struct {
    void*    addr;
    int64_t  ptrdata;
    uint64_t bitmap;
} llgo2_rt_global;

#ifndef LLGO2_RT_MAX_GLOBALS
#if defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
#define LLGO2_RT_MAX_GLOBALS 64u
#else
#define LLGO2_RT_MAX_GLOBALS 16384u
#endif
#endif
static llgo2_rt_global g_rt_globals[LLGO2_RT_MAX_GLOBALS];
static uint32_t        g_rt_num_globals = 0;

void __llgo2_gc_register_global(void* addr, int64_t ptrdata, uint64_t bitmap) {
    if (!addr || ptrdata <= 0) return;
    if (g_rt_num_globals < LLGO2_RT_MAX_GLOBALS) {
        g_rt_globals[g_rt_num_globals].addr = addr;
        g_rt_globals[g_rt_num_globals].ptrdata = ptrdata;
        g_rt_globals[g_rt_num_globals].bitmap = bitmap;
        g_rt_num_globals++;
    }
}

void __llgo2_gc_register_globals_ptr_batch(void* const* addrs, int64_t n) {
    if (!addrs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_gc_register_global(addrs[i], (int64_t)sizeof(void*), 1ULL);
    }
}

void __llgo2_gc_register_globals_batch(const llgo2_rt_global* entries, int64_t n) {
    if (!entries || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_gc_register_global(entries[i].addr, entries[i].ptrdata, entries[i].bitmap);
    }
}

static uint64_t g_rt_total_mallocs = 0;
static uint64_t g_rt_total_bytes = 0;
static uint64_t g_rt_freed_objs = 0;
static uint64_t g_rt_gc_cycles = 0;
static uint64_t g_rt_live_bytes = 0;
static uint64_t g_rt_heap_sys = 0;
static int32_t  g_rt_gc_percent = 100;

// ============================================================================
// GC Profile 1: LLGO2_GC_NOGC (Hard real-time / zero-GC static bump)
// ============================================================================
#if LLGO2_USE_GC_NOGC

#ifndef LLGO2_NOGC_HEAP_SIZE
#define LLGO2_NOGC_HEAP_SIZE (64u * 1024u)
#endif

static uint8_t  g_nogc_heap[LLGO2_NOGC_HEAP_SIZE] __attribute__((aligned(16)));
static uint32_t g_nogc_off = 0;

static void* rt_raw_alloc(uint32_t n) {
    if (n == 0) n = 1;
    n = (n + 7u) & ~7u;
    if (g_nogc_off + n > (uint32_t)sizeof(g_nogc_heap)) __builtin_trap();
    void* p = &g_nogc_heap[g_nogc_off];
    g_nogc_off += n;
    mem_zero(p, n);
    return p;
}

void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    (void)ptrdata; (void)bitmap;
    if (size == 0) return &__llgo2_zerobase;
    if (size < 0) size = 1;
    g_rt_total_mallocs++;
    g_rt_total_bytes += (uint64_t)size;
    g_rt_live_bytes += (uint64_t)size;
    g_rt_heap_sys = sizeof(g_nogc_heap);
    return rt_raw_alloc((uint32_t)size);
}

void __llgo2_gc_collect(void) { g_rt_gc_cycles++; }
bool __llgo2_gc_is_heap_ptr(void* p) {
    uintptr_t a = (uintptr_t)p;
    return a >= (uintptr_t)&g_nogc_heap[0] && a < (uintptr_t)&g_nogc_heap[g_nogc_off];
}

// ============================================================================
// GC Profile 2: LLGO2_GC_LINEAR (WebAssembly dynamic linear-memory Span GC)
// 4 KiB page-aligned spans + 16 size classes + O(1) flat linear page table +
// exact Wasm shadow root stack + word-level sweep & large-span reuse!
// ============================================================================
#elif LLGO2_USE_GC_LINEAR

#define LIN_SPAN_SHIFT   12u
#define LIN_SPAN_SIZE    (1u << LIN_SPAN_SHIFT) // 4096 B
#define LIN_MAX_SMALL    2048u
#define LIN_NUM_CLASSES  16u
#define LIN_NUM_BINS     (LIN_NUM_CLASSES * 2u)
#define LIN_MAX_SLOTS    (LIN_SPAN_SIZE / 8u)   // 512
#define LIN_MAX_WORDS    (LIN_MAX_SLOTS / 64u)  // 8
#define LIN_WASM_PAGE    65536u
#define LIN_MAX_PAGES    16384u                 // 64 MiB flat O(1) page table (64 KiB)

static const uint16_t k_lin_sizes[LIN_NUM_CLASSES] = {
    8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048
};

typedef struct llgo2_lin_scan_slot {
    uint64_t bitmap;
    uint16_t ptrdata;
    uint16_t _pad[3];
} llgo2_lin_scan_slot;

typedef struct llgo2_lin_span {
    uintptr_t              base;
    struct llgo2_lin_span* all_next;
    struct llgo2_lin_span* bin_next;
    uint32_t               elem_size;
    uint32_t               npages;
    uint32_t               div_magic;
    uint16_t               n_slots;
    uint16_t               n_words;
    uint16_t               scan_word;
    uint8_t                size_class;
    uint8_t                bin;
    uint8_t                is_scan;
    uint8_t                is_large;
    uint8_t                was_swept;
    uint8_t                large_marked;
    uint64_t               last_word_mask;
    uint64_t               cur_free_mask;
    int64_t                large_ptrdata;
    uint64_t               large_bitmap;
    uint8_t*               scan_bm8;   // sc 1..5 (16..64 B): 1 B/slot (<=16 words on 32-bit; 1B covers <=32B, else slots)
    llgo2_lin_scan_slot*   scan_slots; // sc > 3 (48..2048 B)
    uint64_t               alloc_bits[LIN_MAX_WORDS];
    uint64_t               mark_bits[LIN_MAX_WORDS];
} llgo2_lin_span;

typedef struct {
    llgo2_lin_span* span;
    uint32_t        slot;
} lin_wl_item;

static uintptr_t        g_lin_heap_base = 0;
static uintptr_t        g_lin_heap_end = 0;
static uintptr_t        g_lin_page_cur = 0;
static uintptr_t        g_lin_page_end = 0;
static uint8_t*         g_lin_meta_cur = (uint8_t*)0;
static uint8_t*         g_lin_meta_end = (uint8_t*)0;
static llgo2_lin_span** g_lin_pt = (llgo2_lin_span**)0;
static llgo2_lin_span*  g_lin_all_spans = (llgo2_lin_span*)0;
static llgo2_lin_span*  g_lin_partial[LIN_NUM_BINS];
static llgo2_lin_span*  g_lin_free_small = (llgo2_lin_span*)0;
static llgo2_lin_span*  g_lin_free_large = (llgo2_lin_span*)0;
static llgo2_lin_span*  g_lin_span_hdr_free = (llgo2_lin_span*)0;
static lin_wl_item*     g_lin_wl = (lin_wl_item*)0;
static uint32_t         g_lin_wl_cap = 0;
static uint64_t         g_lin_alloc_since_gc = 0;
static uint64_t         g_lin_gc_threshold = 256u * 1024u;
static bool             g_lin_in_gc = false;

#if defined(LLGO2_EMSCRIPTEN) && LLGO2_EMSCRIPTEN
extern void emscripten_notify_memory_growth(size_t idx);
#endif

static uintptr_t lin_grow_wasm_pages(uint32_t wasm_pages) {
    ptrdiff_t prev = __builtin_wasm_memory_grow(0, (ptrdiff_t)wasm_pages);
    if (prev < 0) __builtin_trap();
#if defined(LLGO2_EMSCRIPTEN) && LLGO2_EMSCRIPTEN
    emscripten_notify_memory_growth(0);
#endif
    uintptr_t base = (uintptr_t)((size_t)prev * (size_t)LIN_WASM_PAGE);
    uintptr_t end = base + (uintptr_t)((size_t)wasm_pages * (size_t)LIN_WASM_PAGE);
    if (g_lin_heap_base == 0) g_lin_heap_base = base;
    if (end > g_lin_heap_end) g_lin_heap_end = end;
    g_rt_heap_sys = (uint64_t)(g_lin_heap_end - g_lin_heap_base);
    return base;
}

static uintptr_t lin_alloc_pages(uint32_t npages) {
    uint32_t bytes = npages << LIN_SPAN_SHIFT;
    if (g_lin_page_cur + bytes <= g_lin_page_end) {
        uintptr_t p = g_lin_page_cur;
        g_lin_page_cur += bytes;
        return p;
    }
    uint32_t need_wp = (bytes + LIN_WASM_PAGE - 1u) / LIN_WASM_PAGE;
    if (need_wp < 4u) need_wp = 4u; // 256 KiB growth quantum
    uintptr_t base = lin_grow_wasm_pages(need_wp);
    g_lin_page_cur = base + bytes;
    g_lin_page_end = base + need_wp * LIN_WASM_PAGE;
    return base;
}

static void* lin_meta_alloc(uint32_t n) {
    n = (n + 7u) & ~7u;
    if (g_lin_meta_cur + n <= g_lin_meta_end) {
        void* p = g_lin_meta_cur;
        g_lin_meta_cur += n;
        mem_zero(p, n);
        return p;
    }
    uint32_t np = (n + LIN_SPAN_SIZE - 1u) >> LIN_SPAN_SHIFT;
    if (np < 4u) np = 4u;
    uintptr_t p = lin_alloc_pages(np);
    g_lin_meta_cur = (uint8_t*)p + n;
    g_lin_meta_end = (uint8_t*)p + (np << LIN_SPAN_SHIFT);
    return (void*)p;
}

static void lin_ensure_init(void) {
    if (g_lin_pt) return;
    // Grow initial 4 Wasm pages (256 KiB): 64 KiB page table + 16 KiB worklist + spans.
    uintptr_t base = lin_grow_wasm_pages(4u);
    g_lin_pt = (llgo2_lin_span**)base;
    g_lin_wl_cap = 2048u;
    g_lin_wl = (lin_wl_item*)(base + LIN_MAX_PAGES * sizeof(llgo2_lin_span*));
    uintptr_t used = LIN_MAX_PAGES * sizeof(llgo2_lin_span*) + g_lin_wl_cap * sizeof(lin_wl_item);
    used = (used + LIN_SPAN_SIZE - 1u) & ~(uintptr_t)(LIN_SPAN_SIZE - 1u);
    g_lin_page_cur = base + used;
    g_lin_page_end = base + 4u * LIN_WASM_PAGE;
}

static inline void lin_pt_set(llgo2_lin_span* s, llgo2_lin_span* val) {
    if (s->base < g_lin_heap_base) return;
    uint32_t p0 = (uint32_t)((s->base - g_lin_heap_base) >> LIN_SPAN_SHIFT);
    for (uint32_t k = 0; k < s->npages; k++) {
        if (p0 + k < LIN_MAX_PAGES) g_lin_pt[p0 + k] = val;
    }
}

static inline llgo2_lin_span* lin_span_of(uintptr_t addr) {
    if (!g_lin_pt || addr < g_lin_heap_base || addr >= g_lin_heap_end) return (llgo2_lin_span*)0;
    uint32_t idx = (uint32_t)((addr - g_lin_heap_base) >> LIN_SPAN_SHIFT);
    if (idx >= LIN_MAX_PAGES) return (llgo2_lin_span*)0;
    return g_lin_pt[idx];
}

static inline uint32_t lin_slot_of(const llgo2_lin_span* s, uintptr_t addr) {
    uint32_t off = (uint32_t)(addr - s->base);
    return (uint32_t)(((uint64_t)off * (uint64_t)s->div_magic) >> 32);
}

static uint8_t lin_size_to_class(uint32_t sz) {
    for (uint8_t c = 0; c < LIN_NUM_CLASSES; c++) {
        if (sz <= k_lin_sizes[c]) return c;
    }
    return LIN_NUM_CLASSES - 1u;
}

static llgo2_lin_span* lin_alloc_span_hdr(void) {
    if (g_lin_span_hdr_free) {
        llgo2_lin_span* s = g_lin_span_hdr_free;
        g_lin_span_hdr_free = s->all_next;
        mem_zero(s, sizeof(*s));
        return s;
    }
    return (llgo2_lin_span*)lin_meta_alloc(sizeof(llgo2_lin_span));
}

static llgo2_lin_span* lin_acquire_small_span(uint8_t sc, uint8_t is_scan) {
    uint8_t bin = (uint8_t)(sc * 2u + is_scan);
    if (g_lin_partial[bin]) return g_lin_partial[bin];
    llgo2_lin_span* s;
    bool fresh;
    if (g_lin_free_small) {
        s = g_lin_free_small;
        g_lin_free_small = s->bin_next;
        s->bin_next = (llgo2_lin_span*)0;
        fresh = false;
    } else {
        s = lin_alloc_span_hdr();
        s->base = lin_alloc_pages(1u);
        fresh = true;
    }
    uint32_t es = k_lin_sizes[sc];
    uint16_t ns = (uint16_t)(LIN_SPAN_SIZE / es);
    uint16_t nw = (uint16_t)((ns + 63u) / 64u);
    uint32_t rem = ns & 63u;
    uint64_t lm = (rem == 0) ? ~0ULL : ((1ULL << rem) - 1ULL);
    s->elem_size = es;
    s->npages = 1u;
    s->div_magic = (uint32_t)(((1ULL << 32) + (uint64_t)es - 1ULL) / (uint64_t)es);
    s->n_slots = ns;
    s->n_words = nw;
    s->last_word_mask = lm;
    s->size_class = sc;
    s->bin = bin;
    s->is_scan = is_scan;
    s->is_large = 0;
    s->was_swept = fresh ? 0 : 1;
    s->scan_word = 0;
    s->cur_free_mask = (nw == 1) ? lm : ~0ULL;
    mem_zero(s->alloc_bits, sizeof(s->alloc_bits));
    mem_zero(s->mark_bits, sizeof(s->mark_bits));
    if (is_scan) {
        if (sc >= 1 && sc <= 3) { // 16..32 B (<= 8 words on 32-bit -> 1 byte/slot!)
            if (!s->scan_bm8) s->scan_bm8 = (uint8_t*)lin_meta_alloc(LIN_SPAN_SIZE / 16u);
        } else if (sc >= 4) {     // 48..2048 B (<= 85 slots)
            if (!s->scan_slots) s->scan_slots = (llgo2_lin_scan_slot*)lin_meta_alloc((LIN_SPAN_SIZE / 48u) * sizeof(llgo2_lin_scan_slot));
        }
    }
    s->all_next = g_lin_all_spans;
    g_lin_all_spans = s;
    s->bin_next = g_lin_partial[bin];
    g_lin_partial[bin] = s;
    lin_pt_set(s, s);
    return s;
}

static uint32_t g_lin_wl_len = 0;

static void lin_wl_push(llgo2_lin_span* s, uint32_t slot) {
    if (g_lin_wl_len >= g_lin_wl_cap) {
        uint32_t ncap = g_lin_wl_cap * 2u;
        lin_wl_item* nb = (lin_wl_item*)lin_meta_alloc(ncap * sizeof(lin_wl_item));
        mem_copy(nb, g_lin_wl, g_lin_wl_len * sizeof(lin_wl_item));
        g_lin_wl = nb;
        g_lin_wl_cap = ncap;
    }
    g_lin_wl[g_lin_wl_len].span = s;
    g_lin_wl[g_lin_wl_len].slot = slot;
    g_lin_wl_len++;
}

static void lin_mark_ptr(void* p) {
    uintptr_t addr = (uintptr_t)p;
    llgo2_lin_span* s = lin_span_of(addr);
    if (!s) return;
    if (s->is_large) {
        if (addr >= s->base && addr < s->base + s->elem_size && !s->large_marked) {
            s->large_marked = 1;
            if (s->is_scan) lin_wl_push(s, 0);
        }
        return;
    }
    uint32_t slot = lin_slot_of(s, addr);
    if (slot >= s->n_slots) return;
    uint32_t w = slot >> 6;
    uint64_t b = 1ULL << (slot & 63u);
    if ((s->alloc_bits[w] & b) == 0ULL) return;
    if ((s->mark_bits[w] & b) != 0ULL) return;
    s->mark_bits[w] |= b;
    if (s->is_scan) lin_wl_push(s, slot);
}

static void lin_scan_region(void* base, int64_t ptrdata, uint64_t bitmap) {
    if (!base || ptrdata <= 0) return;
    int64_t psz = (int64_t)sizeof(void*);
    for (int64_t off = 0; off < ptrdata; off += psz) {
        int w = (int)(off / psz);
        if (w >= 64 || ((bitmap >> w) & 1ULL) != 0ULL) {
            void* child = (void*)0;
            mem_copy(&child, (uint8_t*)base + off, sizeof(void*));
            if (child) lin_mark_ptr(child);
        }
    }
}

void __llgo2_gc_collect(void) {
    if (g_lin_in_gc || !g_lin_pt) return;
    g_lin_in_gc = true;
    g_lin_alloc_since_gc = 0;
    g_lin_wl_len = 0;

    // 1. Exact registered globals.
    for (uint32_t i = 0; i < g_rt_num_globals; i++) {
        lin_scan_region(g_rt_globals[i].addr, g_rt_globals[i].ptrdata, g_rt_globals[i].bitmap);
    }
    // 2. Exact Wasm SSA shadow root stack frames (__llgo2_wasm_root_top).
    for (llgo2_wasm_root_frame* rf = __llgo2_wasm_root_top; rf != (llgo2_wasm_root_frame*)0; rf = rf->prev) {
        for (uint32_t i = 0; i < rf->count; i++) {
            if (rf->slots[i]) lin_mark_ptr(rf->slots[i]);
        }
    }
    // 3. Conservative scan of LLVM's linear shadow stack (for address-taken allocas).
    volatile uintptr_t sp_anchor = 0;
    uintptr_t sp_lo = (uintptr_t)&sp_anchor;
    if (g_rt_stack_top > sp_lo && (g_rt_stack_top - sp_lo) <= (1024u * 1024u)) {
        uintptr_t lo = (sp_lo + sizeof(void*) - 1u) & ~(uintptr_t)(sizeof(void*) - 1u);
        uintptr_t hi = g_rt_stack_top & ~(uintptr_t)(sizeof(void*) - 1u);
        for (uintptr_t p = lo; p < hi; p += sizeof(void*)) {
            void* w = (void*)0;
            mem_copy(&w, (const void*)p, sizeof(void*));
            if (w) lin_mark_ptr(w);
        }
    }
    // 4. Coroutine frames & buffered channels.
    rt_trace_coro_chan_roots(lin_mark_ptr);

    // 5. Drain exact heap worklist.
    while (g_lin_wl_len > 0) {
        lin_wl_item it = g_lin_wl[--g_lin_wl_len];
        llgo2_lin_span* s = it.span;
        if (s->is_large) {
            lin_scan_region((void*)s->base, s->large_ptrdata, s->large_bitmap);
            continue;
        }
        uint8_t* obj = (uint8_t*)(s->base + (uintptr_t)it.slot * s->elem_size);
        if (s->size_class == 0) { // 8 B scan -> up to 2 pointers on 32-bit
            lin_scan_region(obj, 8, ~0ULL);
        } else if (s->size_class <= 3 && s->scan_bm8) {
            uint8_t bm = s->scan_bm8[it.slot];
            while (bm) {
                int w = __builtin_ctz((unsigned)bm);
                bm &= (uint8_t)(bm - 1u);
                void* child = (void*)0;
                mem_copy(&child, obj + (uint32_t)w * sizeof(void*), sizeof(void*));
                if (child) lin_mark_ptr(child);
            }
        } else if (s->scan_slots) {
            lin_scan_region(obj, (int64_t)s->scan_slots[it.slot].ptrdata, s->scan_slots[it.slot].bitmap);
        }
    }

    // 6. Fast word-level sweep + instant slot/span/large-span reuse!
    mem_zero(g_lin_partial, sizeof(g_lin_partial));
    uint64_t live_bytes = 0;
    llgo2_lin_span** sp = &g_lin_all_spans;
    while (*sp) {
        llgo2_lin_span* s = *sp;
        s->bin_next = (llgo2_lin_span*)0;
        if (s->is_large) {
            if (!s->large_marked) {
                lin_pt_set(s, (llgo2_lin_span*)0);
                *sp = s->all_next;
                s->all_next = g_lin_free_large;
                g_lin_free_large = s;
                g_rt_freed_objs++;
            } else {
                s->large_marked = 0;
                live_bytes += s->elem_size;
                sp = &s->all_next;
            }
            continue;
        }
        uint32_t live = 0, freed = 0;
        uint16_t first_w = s->n_words;
        uint64_t first_m = 0ULL;
        for (uint16_t w = 0; w < s->n_words; w++) {
            uint64_t a = s->alloc_bits[w];
            uint64_t m = s->mark_bits[w];
            uint64_t d = a & ~m;
            if (d) {
                freed += (uint32_t)__builtin_popcountll(d);
                s->alloc_bits[w] = m;
                s->was_swept = 1;
            }
            s->mark_bits[w] = 0;
            live += (uint32_t)__builtin_popcountll(m);
            if (first_w == s->n_words) {
                uint64_t valid = (w + 1u == s->n_words) ? s->last_word_mask : ~0ULL;
                uint64_t fm = (~m) & valid;
                if (fm != 0ULL) { first_w = w; first_m = fm; }
            }
        }
        g_rt_freed_objs += freed;
        if (live == 0) {
            lin_pt_set(s, (llgo2_lin_span*)0);
            *sp = s->all_next;
            s->all_next = (llgo2_lin_span*)0;
            s->bin_next = g_lin_free_small;
            g_lin_free_small = s;
        } else {
            live_bytes += (uint64_t)live * s->elem_size;
            if (first_w < s->n_words) {
                s->scan_word = first_w;
                s->cur_free_mask = first_m;
                s->bin_next = g_lin_partial[s->bin];
                g_lin_partial[s->bin] = s;
            } else {
                s->scan_word = s->n_words;
                s->cur_free_mask = 0ULL;
            }
            sp = &s->all_next;
        }
    }
    g_rt_live_bytes = live_bytes;
    uint64_t base_t = live_bytes < (256u * 1024u) ? (256u * 1024u) : live_bytes;
    g_lin_gc_threshold = (g_rt_gc_percent < 0) ? ~0ULL : ((base_t / 100u) * (uint64_t)(g_rt_gc_percent > 0 ? g_rt_gc_percent : 10));
    if (g_lin_gc_threshold < 128u * 1024u) g_lin_gc_threshold = 128u * 1024u;
    g_rt_gc_cycles++;
    g_lin_in_gc = false;
}

void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    if (size == 0) return &__llgo2_zerobase;
    if (size < 0) size = 1;
    if (ptrdata > size) ptrdata = size;
    lin_ensure_init();

    if (!g_lin_in_gc && g_rt_gc_percent >= 0 && g_lin_alloc_since_gc + (uint64_t)size >= g_lin_gc_threshold) {
        __llgo2_gc_collect();
    }

    uint8_t is_scan = (ptrdata > 0 && (ptrdata > 64 * (int64_t)sizeof(void*) || bitmap != 0ULL)) ? 1 : 0;
    uint32_t sz = (uint32_t)size;
    g_rt_total_mallocs++;
    g_rt_total_bytes += sz;
    g_lin_alloc_since_gc += sz;

    // Large object (> 2048 B): reuse exact/best-fit freed large span or carve from Wasm linear memory.
    if (sz > LIN_MAX_SMALL) {
        uint32_t npages = (sz + LIN_SPAN_SIZE - 1u) >> LIN_SPAN_SHIFT;
        llgo2_lin_span* s = (llgo2_lin_span*)0;
        llgo2_lin_span** best_pp = (llgo2_lin_span**)0;
        for (llgo2_lin_span** pp = &g_lin_free_large; *pp != (llgo2_lin_span*)0; pp = &(*pp)->all_next) {
            if ((*pp)->npages >= npages && (!best_pp || (*pp)->npages < (*best_pp)->npages)) {
                best_pp = pp;
                if ((*pp)->npages == npages) break;
            }
        }
        if (best_pp) {
            s = *best_pp;
            *best_pp = s->all_next;
            mem_zero((void*)s->base, sz);
        } else {
            s = lin_alloc_span_hdr();
            s->base = lin_alloc_pages(npages);
            s->npages = npages;
        }
        s->elem_size = sz;
        s->n_slots = 1;
        s->is_scan = is_scan;
        s->is_large = 1;
        s->large_marked = 0;
        s->large_ptrdata = is_scan ? ptrdata : 0;
        s->large_bitmap = is_scan ? bitmap : 0;
        s->all_next = g_lin_all_spans;
        g_lin_all_spans = s;
        lin_pt_set(s, s);
        return (void*)s->base;
    }

    uint8_t sc = lin_size_to_class(sz);
    uint8_t bin = (uint8_t)(sc * 2u + is_scan);
    for (;;) {
        llgo2_lin_span* s = lin_acquire_small_span(sc, is_scan);
        uint64_t fm = s->cur_free_mask;
        if (fm == 0ULL) {
            uint16_t w = s->scan_word + 1u;
            while (w < s->n_words) {
                uint64_t valid = (w + 1u == s->n_words) ? s->last_word_mask : ~0ULL;
                uint64_t cand = (~s->alloc_bits[w]) & valid;
                if (cand != 0ULL) { s->scan_word = w; fm = cand; break; }
                w++;
            }
        }
        if (fm != 0ULL) {
            int bit = __builtin_ctzll(fm);
            s->cur_free_mask = fm & (fm - 1u);
            uint16_t w = s->scan_word;
            uint32_t slot = (uint32_t)w * 64u + (uint32_t)bit;
            void* ptr = (void*)(s->base + (uintptr_t)slot * s->elem_size);
            if (s->was_swept) mem_zero(ptr, s->elem_size);
            if (is_scan) {
                if (sc >= 1 && sc <= 3 && s->scan_bm8) {
                    uint8_t bm8 = 0;
                    for (int k = 0; k < 8 && (int64_t)k * (int64_t)sizeof(void*) < ptrdata; k++) {
                        if ((bitmap >> k) & 1ULL) bm8 |= (uint8_t)(1u << k);
                    }
                    s->scan_bm8[slot] = bm8;
                } else if (sc >= 4 && s->scan_slots) {
                    s->scan_slots[slot].bitmap = bitmap;
                    s->scan_slots[slot].ptrdata = (uint16_t)ptrdata;
                }
            }
            s->alloc_bits[w] |= (1ULL << bit);
            return ptr;
        }
        // Span full: pop from partial list and acquire next span.
        g_lin_partial[bin] = s->bin_next;
        s->bin_next = (llgo2_lin_span*)0;
    }
}

bool __llgo2_gc_is_heap_ptr(void* p) {
    uintptr_t addr = (uintptr_t)p;
    llgo2_lin_span* s = lin_span_of(addr);
    if (!s) return false;
    if (s->is_large) return addr >= s->base && addr < s->base + s->elem_size;
    uint32_t slot = lin_slot_of(s, addr);
    return slot < s->n_slots && ((s->alloc_bits[slot >> 6] & (1ULL << (slot & 63u))) != 0ULL);
}

// ============================================================================
// GC Profile 3: LLGO2_GC_TINY (Embedded Dynamic-SRAM 16B Block-Bitmap Mark-Sweep)
// Carves heap + metadata dynamically from linker-provided [_heap_start, _heap_end)
// so static .bss stays ~1-2 KiB and firmware runs on 16 KiB - 512 KiB SRAM MCUs!
// ============================================================================
#else

#define TINY_BLK_SHIFT    4u
#define TINY_BLK_SIZE     (1u << TINY_BLK_SHIFT) // 16 B
#define TINY_STATE_FREE   0u
#define TINY_STATE_HEAD   1u
#define TINY_STATE_CONT   2u
#define TINY_STATE_MARKED 3u

extern uint8_t _heap_start[] __attribute__((weak));
extern uint8_t _heap_end[] __attribute__((weak));
extern uint8_t _heapStart[] __attribute__((weak));
extern uint8_t _heapEnd[] __attribute__((weak));

// Minimal static fallback ONLY when a custom linker script omits _heap_start/_heap_end.
#ifndef LLGO2_TINY_FALLBACK_HEAP_SIZE
#define LLGO2_TINY_FALLBACK_HEAP_SIZE (512u)
#endif
static uint8_t* g_tiny_heap = (uint8_t*)0;
static uint8_t* g_tiny_state = (uint8_t*)0;
static uint8_t* g_tiny_ptrmap = (uint8_t*)0;
static uint32_t g_tiny_nblks = 0;
static uint32_t g_tiny_heap_bytes = 0;
static uint32_t g_tiny_rover = 0;
static bool     g_tiny_in_gc = false;
static bool     g_tiny_inited = false;

static void tiny_ensure_init(void) {
    if (__builtin_expect(g_tiny_inited, 1)) return;
    g_tiny_inited = true;
    uintptr_t h_start = (uintptr_t)_heap_start ? (uintptr_t)_heap_start : (uintptr_t)_heapStart;
    uintptr_t h_end = (uintptr_t)_heap_end ? (uintptr_t)_heap_end : (uintptr_t)_heapEnd;
    if (h_start != 0u && h_end > h_start + 512u) {
        uint32_t avail = (uint32_t)(h_end - h_start);
        // Per 4-block group: 64B payload + 1B state + 2B ptrmap = 67 bytes (pure 32-bit div!).
        uint32_t nblks = (avail / 67u) * 4u;
        uint32_t state_bytes = nblks >> 2;
        uint32_t ptrmap_bytes = nblks >> 1;
        uintptr_t heap_base = (h_start + state_bytes + ptrmap_bytes + 15u) & ~(uintptr_t)15u;
        if (heap_base < h_end) {
            uint32_t fit_blks = (uint32_t)((h_end - heap_base) >> TINY_BLK_SHIFT) & ~3u;
            if (fit_blks < nblks) nblks = fit_blks;
            if (nblks >= 4u) {
                g_tiny_state = (uint8_t*)h_start;
                g_tiny_ptrmap = (uint8_t*)(h_start + state_bytes);
                g_tiny_heap = (uint8_t*)heap_base;
                g_tiny_nblks = nblks;
                g_tiny_heap_bytes = nblks << TINY_BLK_SHIFT;
                mem_zero(g_tiny_state, state_bytes + ptrmap_bytes);
                g_rt_heap_sys = g_tiny_heap_bytes;
                return;
            }
        }
    }
    // Fallback if linker script omitted _heap_start/_heap_end.
    static uint8_t fallback_area[LLGO2_TINY_FALLBACK_HEAP_SIZE] __attribute__((aligned(16)));
    uint32_t nblks = ((uint32_t)sizeof(fallback_area) / 67u) * 4u;
    uint32_t state_bytes = nblks >> 2;
    uint32_t ptrmap_bytes = nblks >> 1;
    uintptr_t base = ((uintptr_t)fallback_area + state_bytes + ptrmap_bytes + 15u) & ~(uintptr_t)15u;
    uint32_t fit = (uint32_t)(((uintptr_t)fallback_area + sizeof(fallback_area) - base) >> TINY_BLK_SHIFT) & ~3u;
    if (fit < nblks) nblks = fit;
    g_tiny_state = fallback_area;
    g_tiny_ptrmap = fallback_area + state_bytes;
    g_tiny_heap = (uint8_t*)base;
    g_tiny_nblks = nblks;
    g_tiny_heap_bytes = nblks << TINY_BLK_SHIFT;
    mem_zero(g_tiny_state, state_bytes + ptrmap_bytes);
    g_rt_heap_sys = g_tiny_heap_bytes;
}

static inline uint8_t tiny_get_state(uint32_t b) {
    return (uint8_t)((g_tiny_state[b >> 2] >> ((b & 3u) * 2u)) & 3u);
}
static inline void tiny_set_state(uint32_t b, uint8_t st) {
    uint32_t shift = (b & 3u) * 2u;
    g_tiny_state[b >> 2] = (uint8_t)((g_tiny_state[b >> 2] & ~(3u << shift)) | ((st & 3u) << shift));
}
static inline uint8_t tiny_get_ptrmap(uint32_t b) {
    return (uint8_t)((g_tiny_ptrmap[b >> 1] >> ((b & 1u) * 4u)) & 0xFu);
}
static inline void tiny_set_ptrmap(uint32_t b, uint8_t pm) {
    uint32_t shift = (b & 1u) * 4u;
    g_tiny_ptrmap[b >> 1] = (uint8_t)((g_tiny_ptrmap[b >> 1] & ~(0xFu << shift)) | ((pm & 0xFu) << shift));
}

#define TINY_WL_CAP 128u
static uint32_t g_tiny_wl[TINY_WL_CAP];
static uint32_t g_tiny_wl_len = 0;
static bool     g_tiny_wl_overflow = false;

static void tiny_mark_ptr(void* p) {
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)g_tiny_heap;
    uintptr_t hi = lo + g_tiny_heap_bytes;
    if (a < lo || a >= hi) return;
    uint32_t blk = (uint32_t)((a - lo) >> TINY_BLK_SHIFT);
    uint8_t st = tiny_get_state(blk);
    if (st == TINY_STATE_FREE) return;
    while (st == TINY_STATE_CONT && blk > 0) {
        blk--;
        st = tiny_get_state(blk);
    }
    if (st != TINY_STATE_HEAD) return;
    tiny_set_state(blk, TINY_STATE_MARKED);
    if (g_tiny_wl_len < TINY_WL_CAP) {
        g_tiny_wl[g_tiny_wl_len++] = blk;
    } else {
        g_tiny_wl_overflow = true;
    }
}

static void tiny_scan_obj_blk(uint32_t head) {
    uint32_t b = head;
    do {
        uint8_t pm = tiny_get_ptrmap(b);
        if (pm) {
            uint8_t* base = g_tiny_heap + ((uintptr_t)b << TINY_BLK_SHIFT);
            for (uint32_t w = 0; w < 4u; w++) {
                if ((pm >> w) & 1u) {
                    void* child = (void*)0;
                    mem_copy(&child, base + w * 4u, sizeof(void*));
                    if (child) tiny_mark_ptr(child);
                }
            }
        }
        b++;
    } while (b < g_tiny_nblks && tiny_get_state(b) == TINY_STATE_CONT);
}

static void tiny_scan_region(void* base, int64_t ptrdata, uint64_t bitmap) {
    if (!base || ptrdata <= 0) return;
    int64_t psz = (int64_t)sizeof(void*);
    for (int64_t off = 0; off < ptrdata; off += psz) {
        int w = (int)(off / psz);
        if (w >= 64 || ((bitmap >> w) & 1ULL) != 0ULL) {
            void* child = (void*)0;
            mem_copy(&child, (uint8_t*)base + off, sizeof(void*));
            if (child) tiny_mark_ptr(child);
        }
    }
}

__attribute__((noinline))
static void tiny_spill_regs_and_scan_stack(void) {
    volatile uintptr_t regs[12];
#if defined(__arm__) && defined(__thumb2__)
    __asm__ volatile(
        "stmia %0, {r4-r11}\n"
        :
        : "r"(regs)
        : "memory");
    for (int i = 0; i < 8; i++) tiny_mark_ptr((void*)regs[i]);
#elif defined(__arm__) && defined(__thumb__)
    // Thumb-1 (Cortex-M0 / M0+, e.g. RP2040 Pico): spill r4-r7 and high r8-r11 via low scratch regs.
    uintptr_t* p = (uintptr_t*)regs;
    __asm__ volatile(
        "stmia %0!, {r4-r7}\n"
        "mov r1, r8;  mov r2, r9;  mov r3, r10\n"
        "stmia %0!, {r1-r3}\n"
        "mov r1, r11; str r1, [%0, #0]\n"
        : "+l"(p)
        :
        : "r1", "r2", "r3", "memory");
    for (int i = 0; i < 8; i++) tiny_mark_ptr((void*)regs[i]);
#elif defined(__riscv) && (__riscv_xlen == 32)
    __asm__ volatile(
        "sw s0, 0(%0); sw s1, 4(%0); sw s2, 8(%0); sw s3, 12(%0)\n"
        "sw s4, 16(%0); sw s5, 20(%0); sw s6, 24(%0); sw s7, 28(%0)\n"
        "sw s8, 32(%0); sw s9, 36(%0); sw s10, 40(%0); sw s11, 44(%0)\n"
        :
        : "r"(regs)
        : "memory");
    for (int i = 0; i < 12; i++) tiny_mark_ptr((void*)regs[i]);
#elif defined(__XTENSA__)
    __asm__ volatile(
        "s32i a12, %0, 0\n"
        "s32i a13, %0, 4\n"
        "s32i a14, %0, 8\n"
        "s32i a15, %0, 12\n"
        :
        : "r"(regs)
        : "memory");
    for (int i = 0; i < 4; i++) tiny_mark_ptr((void*)regs[i]);
#else
    regs[0] = 0;
#endif
    uintptr_t sp_lo = (uintptr_t)&regs[0];
    if (g_rt_stack_top > sp_lo && (g_rt_stack_top - sp_lo) <= (256u * 1024u)) {
        uintptr_t lo = (sp_lo + sizeof(void*) - 1u) & ~(uintptr_t)(sizeof(void*) - 1u);
        uintptr_t hi = g_rt_stack_top & ~(uintptr_t)(sizeof(void*) - 1u);
        for (uintptr_t p = lo; p < hi; p += sizeof(void*)) {
            void* w = (void*)0;
            mem_copy(&w, (const void*)p, sizeof(void*));
            if (w) tiny_mark_ptr(w);
        }
    }
}

void __llgo2_gc_collect(void) {
    tiny_ensure_init();
    if (g_tiny_in_gc) return;
    g_tiny_in_gc = true;
    g_tiny_wl_len = 0;
    g_tiny_wl_overflow = false;

    // 1. Exact globals, hardware registers + C stack, coroutine frames & channels.
    for (uint32_t i = 0; i < g_rt_num_globals; i++) {
        tiny_scan_region(g_rt_globals[i].addr, g_rt_globals[i].ptrdata, g_rt_globals[i].bitmap);
    }
    tiny_spill_regs_and_scan_stack();
    rt_trace_coro_chan_roots(tiny_mark_ptr);

    // 2. Drain worklist (with OOM-proof overflow fallback scan).
    for (;;) {
        while (g_tiny_wl_len > 0) {
            tiny_scan_obj_blk(g_tiny_wl[--g_tiny_wl_len]);
        }
        if (!g_tiny_wl_overflow) break;
        g_tiny_wl_overflow = false;
        for (uint32_t b = 0; b < g_tiny_nblks; b++) {
            if (tiny_get_state(b) == TINY_STATE_MARKED) tiny_scan_obj_blk(b);
        }
    }

    // 3. Linear block-bitmap sweep (instant contiguous reclamation!).
    uint32_t live_blks = 0;
    uint32_t b = 0;
    while (b < g_tiny_nblks) {
        uint8_t st = tiny_get_state(b);
        if (st == TINY_STATE_MARKED) {
            tiny_set_state(b, TINY_STATE_HEAD);
            live_blks++;
            b++;
            while (b < g_tiny_nblks && tiny_get_state(b) == TINY_STATE_CONT) {
                live_blks++;
                b++;
            }
        } else if (st == TINY_STATE_HEAD) {
            g_rt_freed_objs++;
            tiny_set_state(b, TINY_STATE_FREE);
            tiny_set_ptrmap(b, 0);
            b++;
            while (b < g_tiny_nblks && tiny_get_state(b) == TINY_STATE_CONT) {
                tiny_set_state(b, TINY_STATE_FREE);
                tiny_set_ptrmap(b, 0);
                b++;
            }
        } else {
            b++;
        }
    }
    g_tiny_rover = 0;
    g_rt_live_bytes = (uint64_t)live_blks << TINY_BLK_SHIFT;
    g_rt_heap_sys = g_tiny_heap_bytes;
    g_rt_gc_cycles++;
    g_tiny_in_gc = false;
}

static int32_t tiny_find_run(uint32_t need) {
    uint32_t start = g_tiny_rover;
    uint32_t run = 0;
    for (uint32_t b = start; b < g_tiny_nblks; b++) {
        if (tiny_get_state(b) == TINY_STATE_FREE) {
            if (++run == need) return (int32_t)(b + 1u - need);
        } else {
            run = 0;
        }
    }
    run = 0;
    uint32_t limit = start + need < g_tiny_nblks ? start + need : g_tiny_nblks;
    for (uint32_t b = 0; b < limit; b++) {
        if (tiny_get_state(b) == TINY_STATE_FREE) {
            if (++run == need) return (int32_t)(b + 1u - need);
        } else {
            run = 0;
        }
    }
    return -1;
}

void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    if (size == 0) return &__llgo2_zerobase;
    if (size < 0) size = 1;
    if (ptrdata > size) ptrdata = size;
    tiny_ensure_init();
    uint32_t sz = (uint32_t)size;
    uint32_t need = (sz + TINY_BLK_SIZE - 1u) >> TINY_BLK_SHIFT;
    if (need == 0) need = 1;

    int32_t head = tiny_find_run(need);
    if (head < 0) {
        __llgo2_gc_collect();
        head = tiny_find_run(need);
        if (head < 0) __builtin_trap();
    }
    uint32_t h = (uint32_t)head;
    tiny_set_state(h, TINY_STATE_HEAD);
    for (uint32_t k = 1; k < need; k++) tiny_set_state(h + k, TINY_STATE_CONT);
    for (uint32_t k = 0; k < need; k++) {
        uint8_t pm = 0;
        if (ptrdata > 0) {
            for (uint32_t w = 0; w < 4u; w++) {
                uint32_t word_idx = k * 4u + w;
                if ((int64_t)(word_idx * 4u) < ptrdata) {
                    if (word_idx >= 64u || ((bitmap >> word_idx) & 1ULL) != 0ULL) {
                        pm |= (uint8_t)(1u << w);
                    }
                }
            }
        }
        tiny_set_ptrmap(h + k, pm);
    }
    g_tiny_rover = h + need;
    if (g_tiny_rover >= g_tiny_nblks) g_tiny_rover = 0;
    g_rt_total_mallocs++;
    g_rt_total_bytes += sz;
    g_rt_heap_sys = g_tiny_heap_bytes;
    void* ptr = g_tiny_heap + ((uintptr_t)h << TINY_BLK_SHIFT);
    mem_zero(ptr, need << TINY_BLK_SHIFT);
    return ptr;
}

bool __llgo2_gc_is_heap_ptr(void* p) {
    tiny_ensure_init();
    uintptr_t a = (uintptr_t)p;
    uintptr_t lo = (uintptr_t)g_tiny_heap;
    if (a < lo || a >= lo + g_tiny_heap_bytes) return false;
    return tiny_get_state((uint32_t)((a - lo) >> TINY_BLK_SHIFT)) != TINY_STATE_FREE;
}

#endif // GC Profile Selection

// --- MemStats & Runtime Control ---

void* __llgo2_alloc(int64_t size) { return __llgo2_alloc_gc(size, 0, 0); }
void* __llgo2_alloc_gc_noscan_raw(int64_t size) { return __llgo2_alloc_gc(size, 0, 0); }
void* __llgo2_alloc_gc_ext(int64_t size, int64_t ptrdata, const uint8_t* gcdata) {
    uint64_t bm = 0;
    if (ptrdata > 0) {
        if (gcdata) {
            uint64_t nw = (uint64_t)((ptrdata + (int64_t)sizeof(void*) - 1) / (int64_t)sizeof(void*));
            size_t nb = (size_t)((nw + 7u) >> 3);
            if (nb > 8u) nb = 8u;
            for (size_t i = 0; i < nb; i++) bm |= ((uint64_t)gcdata[i]) << (i * 8u);
        } else {
            bm = ~0ULL;
        }
    }
    return __llgo2_alloc_gc(size, ptrdata, bm);
}
void* __llgo2_alloc_gc_typed(const void* elem_rt_raw, int64_t n) {
    if (n <= 0) n = 1;
    const llgo2_rtype* rt = (const llgo2_rtype*)elem_rt_raw;
    if (!rt || rt->size <= 0) return &__llgo2_zerobase;
    int64_t total = (int64_t)rt->size * n;
    if (rt->ptrdata <= 0) return __llgo2_alloc_gc(total, 0, 0);
    return __llgo2_alloc_gc(total, total, ~0ULL);
}
int32_t __llgo2_set_gc_percent(int32_t in) { int32_t o = g_rt_gc_percent; g_rt_gc_percent = in; return o; }
int64_t __llgo2_set_memory_limit(int64_t in) { (void)in; return (int64_t)0x7fffffffffffffffLL; }
void __llgo2_free_os_memory(void) { __llgo2_gc_collect(); }
int64_t __llgo2_atomic_load64(int64_t* p) { return p ? *p : 0; }
int64_t __llgo2_atomic_add64(int64_t* p, int64_t d) { if (!p) return 0; *p += d; return *p; }
bool __llgo2_mutex_trylock(int64_t* state) { if (!state || *state != 0) return false; *state = 1; return true; }
void __llgo2_mutex_unlock(int64_t* state) { if (state) *state = 0; }
int64_t __llgo2_cur_pid(void) { return 0; }
int64_t __llgo2_proc_pin(void) { return 0; }
void __llgo2_proc_unpin(void) {}
uint32_t __llgo2_timer_seq(void) { return 0; }
void __llgo2_timer_wake(void) {}
void __llgo2_timer_wait(uint32_t expected_seq, int64_t wait_ns) { (void)expected_seq; (void)wait_ns; }
void __llgo2_run_init_susp(void) {}
void* __llgo2_coro_alloc_frame(int64_t size, int64_t ptrdata, uint64_t bitmap, void* resume_fn) {
    void* frame = __llgo2_alloc_gc(size, ptrdata, bitmap);
    uint8_t* b = (uint8_t*)frame;
    __builtin_memset(b, 0, 24);
    __builtin_memcpy(b + 8, &resume_fn, sizeof(void*));
    return frame;
}
void __llgo2_coro_scrub(void* frame, int64_t ptrdata) { (void)frame; (void)ptrdata; }
void __llgo2_coro_set_susp_wb(void* frame, int64_t ptrdata) { (void)frame; (void)ptrdata; }
void __llgo2_coro_save_frame(void* frame, const void* local_frame, int64_t nbytes, int64_t ptrdata) {
    (void)ptrdata;
    if (frame && local_frame && nbytes > 0) {
        __builtin_memcpy((uint8_t*)frame + 24, (const uint8_t*)local_frame + 24, (size_t)nbytes);
    }
}
void __llgo2_coro_copy_payload(void* dst, const void* src, int64_t nbytes) {
    if (dst && src && nbytes > 0) {
        __builtin_memcpy((uint8_t*)dst + 24, (const uint8_t*)src + 24, (size_t)nbytes);
    }
}
void __llgo2_coro_nosuspend_enter(void) {}
void __llgo2_coro_nosuspend_exit(void) {}
void* __llgo2_sleep_park_begin(void) { return NULL; }
void __llgo2_sleep_park_commit(void* coro_ptr) { (void)coro_ptr; }
void __llgo2_sleep_wake_coro(void* coro_ptr) { (void)coro_ptr; }
void __llgo2_netpoll_retain(void* ctx) { (void)ctx; }
void __llgo2_netpoll_release(void* ctx) { (void)ctx; }
void __llgo2_netpoll_wake_deadline(void* ctx, int32_t mode) { (void)ctx; (void)mode; }
void __llgo2_gc_register_pool_cleanup(void* fv) { (void)fv; }
int64_t __llgo2_gc_freed_count(void) { return (int64_t)g_rt_freed_objs; }
int64_t __llgo2_gc_cycles(void) { return (int64_t)g_rt_gc_cycles; }
uint64_t __llgo2_memstats_mallocs(void) { return g_rt_total_mallocs; }
uint64_t __llgo2_memstats_frees(void) { return g_rt_freed_objs; }
uint64_t __llgo2_memstats_bytes(void) { return g_rt_total_bytes; }
uint64_t __llgo2_memstats_live_bytes(void) { return g_rt_live_bytes; }
uint64_t __llgo2_memstats_heap_sys(void) { return g_rt_heap_sys; }
void __llgo2_memstats(uint64_t* m, uint64_t* f, uint64_t* b) {
    if (m) *m = g_rt_total_mallocs;
    if (f) *f = g_rt_freed_objs;
    if (b) *b = g_rt_total_bytes;
}
void __llgo2_gc_pause_stats(uint64_t* total_ns, uint64_t* max_ns, uint64_t* last_ns, uint64_t* ring256) {
    if (total_ns) *total_ns = 0;
    if (max_ns) *max_ns = 0;
    if (last_ns) *last_ns = 0;
    if (ring256) {
        for (int i = 0; i < 256; i++) ring256[i] = 0;
    }
}

void __llgo2_rt_init(void) {
    __llgo2_preempt_flag = 0;
    if (g_rt_stack_top == 0) {
        volatile uintptr_t anchor = 0;
        g_rt_stack_top = (uintptr_t)&anchor + 256u;
    }
}
void __llgo2_rt_init_args(int argc, char** argv) { (void)argc; (void)argv; }
uint32_t __llgo2_gc_stw_active = 0;
void __llgo2_gc_safepoint(void) {}
void __llgo2_yield(void) { __llgo2_preempt_flag = 0; }
void __llgo2_enter_c(void) {}
void __llgo2_exit_c(void) {}
void __llgo2_keepalive(void* p) { (void)p; }
__attribute__((weak)) void __llgo2_go_panic_runtime_error(const char* ptr, int64_t len) {
    (void)ptr; (void)len;
}
static void wasm_panic_cstr(const char* msg);
void __llgo2_panic_nil(void) { wasm_panic_cstr("runtime error: invalid memory address or nil pointer dereference"); }
void __llgo2_panic_simd_imm(void) { wasm_panic_cstr("runtime error: out-of-range immediate for simd intrinsic"); }
void __llgo2_panic_div0(void) { wasm_panic_cstr("runtime error: integer divide by zero"); }
void __llgo2_panic_bounds(int64_t idx, int64_t len) { (void)idx; (void)len; wasm_panic_cstr("runtime error: index out of range"); }
void __llgo2_panic_bounds_u(uint64_t idx, uint64_t len) { (void)idx; (void)len; wasm_panic_cstr("runtime error: index out of range"); }
void __llgo2_panic_slice_bounds(int64_t lo, int64_t hi, int64_t maxc, int64_t lim, int64_t flags) {
    (void)lo; (void)hi; (void)maxc; (void)lim; (void)flags;
    wasm_panic_cstr("runtime error: slice bounds out of range");
}
void __llgo2_panic_makeslice(int64_t len, int64_t cap) { (void)len; (void)cap; wasm_panic_cstr("runtime error: makeslice: len/cap out of range"); }
void __llgo2_panic_slice_to_array(int64_t slen, int64_t alen) { (void)slen; (void)alen; wasm_panic_cstr("runtime error: cannot convert slice to array"); }
typedef struct {
    const void* rt;
    const void* methods;
    int64_t     n;
} llgo2_wasm_mr_entry;

static llgo2_wasm_mr_entry* g_wasm_mr = NULL;
static int32_t g_wasm_mr_len = 0;
static int32_t g_wasm_mr_cap = 0;

static void wasm_mr_add(const void* rt, const void* methods, int64_t n) {
    if (!rt || !methods || n == 0) return;
    int64_t an = n < 0 ? -n : n;
    for (int32_t i = 0; i < g_wasm_mr_len; i++) {
        if (g_wasm_mr[i].rt == rt) {
            int64_t cur_an = g_wasm_mr[i].n < 0 ? -g_wasm_mr[i].n : g_wasm_mr[i].n;
            if (an > cur_an) {
                g_wasm_mr[i].methods = methods;
                g_wasm_mr[i].n = n;
            }
            return;
        }
    }
    if (g_wasm_mr_len >= g_wasm_mr_cap) {
        int32_t ncap = g_wasm_mr_cap == 0 ? 64 : g_wasm_mr_cap * 2;
        llgo2_wasm_mr_entry* nb = (llgo2_wasm_mr_entry*)__llgo2_alloc_gc((int64_t)((size_t)ncap * sizeof(llgo2_wasm_mr_entry)), 0, 0);
        if (!nb) return;
        if (g_wasm_mr && g_wasm_mr_len > 0) {
            mem_copy(nb, g_wasm_mr, (uint32_t)((size_t)g_wasm_mr_len * sizeof(llgo2_wasm_mr_entry)));
        }
        g_wasm_mr = nb;
        g_wasm_mr_cap = ncap;
    }
    g_wasm_mr[g_wasm_mr_len++] = (llgo2_wasm_mr_entry){ rt, methods, n };
}

__attribute__((weak)) void __llgo2_rtype_set_methods_batch(const void* const* pairs, const uint16_t* counts, int64_t n) {
    if (!pairs || !counts || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        wasm_mr_add(pairs[i * 2], pairs[i * 2 + 1], (int64_t)counts[i]);
    }
}
static uint64_t g_wasm_rand_state = 0;
uint64_t* __llgo2_tls_rand_state(void) { return &g_wasm_rand_state; }
__attribute__((weak)) void __llgo2_rtype_set_methods(const void* rt, const void* methods, int64_t n) {
    wasm_mr_add(rt, methods, n);
}
int32_t __llgo2_reflect_add_off(void* ptr);

__attribute__((weak)) void __llgo2_rtype_set_ptr_batch(const void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        uint8_t* elem_rt = (uint8_t*)pairs[i * 2];
        void* ptr_rt = (void*)pairs[i * 2 + 1];
        if (!elem_rt || !ptr_rt) continue;
        // abi.Type.PtrToThis sits after {Size_(word), PtrBytes(word), Hash(4), Flags(4), Equal(ptr), GCData(ptr), Str(4)}.
        int32_t* ptt = (int32_t*)(elem_rt + 2u * sizeof(llgo2_word_t) + 2u * sizeof(void*) + 12u);
        if (*ptt == 0) {
            *ptt = __llgo2_reflect_add_off(ptr_rt);
        }
    }
}
__attribute__((weak)) void __llgo2_typelinks_add_batch(const void* const* rts, int64_t n) {
    (void)rts; (void)n;
}
__attribute__((weak)) void __llgo2_rtype_set_type_off_batch(const void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        int32_t* slot = (int32_t*)pairs[i * 2];
        void* target_rt = (void*)pairs[i * 2 + 1];
        if (!slot || !target_rt) continue;
        int32_t cur = *slot;
        if (cur == 0 || cur == 0x7FFFFFFF) {
            *slot = __llgo2_reflect_add_off(target_rt);
        }
    }
}
__attribute__((weak)) void __llgo2_sched_begin_main(void) {}
void __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_creator_gid, uintptr_t* out_creator_pcs3) {
    if (out_gid) *out_gid = 1;
    if (out_creator_gid) *out_creator_gid = 0;
    if (out_creator_pcs3) { out_creator_pcs3[0] = 0; out_creator_pcs3[1] = 0; out_creator_pcs3[2] = 0; }
}
int64_t __llgo2_stack_all_capture(uintptr_t* out, int64_t cap) { (void)out; (void)cap; return 0; }

// ============================================================================
// Freestanding Console Output (__llgo2_println_*) + WASI / Embedded Startup
// ============================================================================

#if defined(__wasm__) && defined(LLGO2_WASI) && LLGO2_WASI
typedef struct { const uint8_t* buf; uint32_t len; } wasi_ciovec_t;
typedef struct { uint8_t* buf; uint32_t len; } wasi_iovec_t;
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern uint32_t __wasi_fd_write(uint32_t fd, const wasi_ciovec_t* iovs, uint32_t iovs_len, uint32_t* nwritten);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_read")))
extern uint32_t __wasi_fd_read(uint32_t fd, const wasi_iovec_t* iovs, uint32_t iovs_len, uint32_t* nread);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_close")))
extern uint32_t __wasi_fd_close(uint32_t fd);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("path_open")))
extern uint32_t __wasi_path_open(uint32_t dirfd, uint32_t dirflags, const char* path, uint32_t path_len,
                                 uint32_t oflags, uint64_t fs_rights_base, uint64_t fs_rights_inh,
                                 uint32_t fdflags, uint32_t* opened_fd);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("clock_time_get")))
extern uint32_t __wasi_clock_time_get(uint32_t clock_id, uint64_t precision, uint64_t* time_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("args_sizes_get")))
extern uint32_t __wasi_args_sizes_get(uint32_t* argc_out, uint32_t* argv_buf_size_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("args_get")))
extern uint32_t __wasi_args_get(char** argv_out, char* argv_buf_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("environ_sizes_get")))
extern uint32_t __wasi_environ_sizes_get(uint32_t* count_out, uint32_t* buf_size_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("environ_get")))
extern uint32_t __wasi_environ_get(char** env_out, char* buf_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("random_get")))
extern uint32_t __wasi_random_get(void* buf, uint32_t buf_len);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void __wasi_proc_exit(uint32_t rval) __attribute__((noreturn));

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    wasi_ciovec_t iov = { (const uint8_t*)p, n };
    uint32_t nw = 0;
    (void)__wasi_fd_write(1u, &iov, 1u, &nw);
}

int64_t __llgo2_nanotime(void) {
    uint64_t t = 0;
    if (__wasi_clock_time_get(1u /* CLOCK_MONOTONIC */, 1ULL, &t) == 0u) return (int64_t)t;
    return 0;
}

int64_t __llgo2_walltime_ns(void) {
    uint64_t t = 0;
    if (__wasi_clock_time_get(0u /* CLOCK_REALTIME */, 1000ULL, &t) == 0u) return (int64_t)t;
    return 0;
}

int32_t __llgo2_wasi_write(int32_t fd, const void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    wasi_ciovec_t iov = { (const uint8_t*)buf, (uint32_t)n };
    uint32_t nw = 0;
    uint32_t rc = __wasi_fd_write((uint32_t)fd, &iov, 1u, &nw);
    return rc == 0u ? (int32_t)nw : -(int32_t)rc;
}

int32_t __llgo2_wasi_read(int32_t fd, void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    wasi_iovec_t iov = { (uint8_t*)buf, (uint32_t)n };
    uint32_t nr = 0;
    uint32_t rc = __wasi_fd_read((uint32_t)fd, &iov, 1u, &nr);
    return rc == 0u ? (int32_t)nr : -(int32_t)rc;
}

int32_t __llgo2_wasi_close(int32_t fd) {
    return (int32_t)__wasi_fd_close((uint32_t)fd);
}

int32_t __llgo2_wasi_open(int32_t dirfd, const char* path, int32_t path_len, uint32_t oflags) {
    if (!path || path_len <= 0) return -1;
    uint32_t fd = 0;
    uint64_t rights = (1ULL << 1) | (1ULL << 2) | (1ULL << 6) | (1ULL << 13); // read|seek|write|path_open
    uint32_t rc = __wasi_path_open((uint32_t)dirfd, 0u, path, (uint32_t)path_len, oflags, rights, rights, 0u, &fd);
    return rc == 0u ? (int32_t)fd : -(int32_t)rc;
}

int32_t __llgo2_random_bytes(void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    return __wasi_random_get(buf, (uint32_t)n) == 0u ? n : -1;
}

int32_t __llgo2_wasi_args_count(void) {
    uint32_t argc = 0, bsz = 0;
    if (__wasi_args_sizes_get(&argc, &bsz) != 0u) return 0;
    return (int32_t)argc;
}

int32_t __llgo2_wasi_arg_at(int32_t idx, char* out, int32_t cap) {
    if (idx < 0 || !out || cap <= 0) return -1;
    uint32_t argc = 0, bsz = 0;
    if (__wasi_args_sizes_get(&argc, &bsz) != 0u || (uint32_t)idx >= argc) return -1;
    char** argv = (char**)__llgo2_alloc_gc((int64_t)((argc + 1u) * sizeof(char*)), 0, 0);
    char* abuf = (char*)__llgo2_alloc_gc((int64_t)(bsz + 1u), 0, 0);
    if (__wasi_args_get(argv, abuf) != 0u) return -1;
    const char* s = argv[idx];
    int32_t len = 0;
    while (s && s[len] && len < cap) {
        out[len] = s[len];
        len++;
    }
    return len;
}

int32_t __llgo2_wasi_getenv(const char* key, int32_t klen, char* out, int32_t cap) {
    if (!key || klen <= 0 || !out || cap <= 0) return -1;
    uint32_t cnt = 0, bsz = 0;
    if (__wasi_environ_sizes_get(&cnt, &bsz) != 0u || cnt == 0u) return -1;
    char** envp = (char**)__llgo2_alloc_gc((int64_t)((cnt + 1u) * sizeof(char*)), 0, 0);
    char* ebuf = (char*)__llgo2_alloc_gc((int64_t)(bsz + 1u), 0, 0);
    if (__wasi_environ_get(envp, ebuf) != 0u) return -1;
    for (uint32_t i = 0; i < cnt; i++) {
        const char* kv = envp[i];
        if (!kv) continue;
        int32_t j = 0;
        while (j < klen && kv[j] == key[j]) j++;
        if (j == klen && kv[j] == '=') {
            const char* val = kv + klen + 1;
            int32_t n = 0;
            while (val[n] && n < cap) {
                out[n] = val[n];
                n++;
            }
            return n;
        }
    }
    return -1;
}

void __llgo2_exit(int32_t code) {
    __wasi_proc_exit((uint32_t)code);
}

extern void __wasm_call_ctors(void);
extern int main(int argc, char** argv) __attribute__((weak));
__attribute__((weak, export_name("_start")))
void _start(void) {
    volatile uintptr_t top_anchor = 0;
    g_rt_stack_top = (uintptr_t)&top_anchor;
    __wasm_call_ctors();
    if (main) (void)main(0, (char**)0);
}

#elif defined(__wasm__) && defined(LLGO2_GOJS) && LLGO2_GOJS
// Zero-emcc, zero-Binaryen, zero-Asyncify native Go-JS host ABI linked purely by wasm-ld!
__attribute__((import_module("gojs"), import_name("write")))
extern void __gojs_write(const uint8_t* ptr, uint32_t len);
__attribute__((import_module("gojs"), import_name("now_ns")))
extern int64_t __gojs_now_ns(void);
__attribute__((import_module("gojs"), import_name("exit")))
extern void __gojs_exit(int32_t code);
__attribute__((import_module("gojs"), import_name("random")))
extern void __gojs_random(void* buf, uint32_t len);

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    __gojs_write((const uint8_t*)p, n);
}

int64_t __llgo2_nanotime(void) { return __gojs_now_ns(); }
int64_t __llgo2_walltime_ns(void) { return __gojs_now_ns(); }
int32_t __llgo2_random_bytes(void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    __gojs_random(buf, (uint32_t)n);
    return n;
}
void __llgo2_exit(int32_t code) {
    __gojs_exit(code);
    __builtin_trap();
}

extern void __wasm_call_ctors(void);
extern int main(int argc, char** argv) __attribute__((weak));
__attribute__((weak, export_name("_start")))
void _start(void) {
    volatile uintptr_t top_anchor = 0;
    g_rt_stack_top = (uintptr_t)&top_anchor;
    __wasm_call_ctors();
    if (main) (void)main(0, (char**)0);
}

#elif defined(__wasm__) && defined(LLGO2_EMSCRIPTEN) && LLGO2_EMSCRIPTEN
extern long write(int fd, const void* buf, size_t count);

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    (void)write(1, p, (size_t)n);
}

#elif defined(__arm__) && defined(__thumb__) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
// Cortex-M4 bare-metal startup + ARM semihosting stdout & clean exit (QEMU mps2-an386 / lm3s6965evb).
extern uint32_t _estack __attribute__((weak));
extern uint32_t _stack_top __attribute__((weak));
extern uint32_t _sidata __attribute__((weak)), _sdata __attribute__((weak)), _edata __attribute__((weak));
extern uint32_t _sbss __attribute__((weak)), _ebss __attribute__((weak));
extern void (*__init_array_start[])(void) __attribute__((weak));
extern void (*__init_array_end[])(void) __attribute__((weak));
extern int main(int argc, char** argv);

static inline int32_t arm_semihost(uint32_t op, void* arg) {
    register uint32_t r0 __asm__("r0") = op;
    register void*    r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt #0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return (int32_t)r0;
}

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    char buf[65];
    while (n > 0) {
        uint32_t k = n > 64u ? 64u : n;
        for (uint32_t i = 0; i < k; i++) buf[i] = p[i];
        buf[k] = 0;
        arm_semihost(0x04u, buf); // SYS_WRITE0
        p += k;
        n -= k;
    }
}

__attribute__((weak)) void Reset_Handler(void) {
    uint32_t* src = &_sidata;
    uint32_t* dst = &_sdata;
    if (src && dst) {
        while (dst < &_edata) *dst++ = *src++;
    }
    if (&_sbss && &_ebss) {
        for (uint32_t* b = &_sbss; b < &_ebss; b++) *b = 0;
    }
    g_rt_stack_top = &_estack ? (uintptr_t)&_estack : (uintptr_t)&_stack_top;
    if (__init_array_start && __init_array_end) {
        for (void (**fn)(void) = __init_array_start; fn < __init_array_end; fn++) {
            if (*fn) (*fn)();
        }
    }
    (void)main(0, (char**)0);
    // ADP_Stopped_ApplicationExit (0x20026) -> QEMU exits with status 0!
    arm_semihost(0x18u, (void*)0x20026u);
    for (;;) __asm__ volatile("wfi");
}

__attribute__((weak)) void Default_Handler(void) {
    arm_semihost(0x18u, (void*)0x20024u);
    for (;;) __asm__ volatile("wfi");
}

__attribute__((section(".isr_vector"), weak, used))
const void* const g_isr_vector[16] = {
    &_estack,
    Reset_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    0, 0, 0, 0,
    Default_Handler, Default_Handler, 0, Default_Handler, Default_Handler
};

#elif defined(__riscv) && (__riscv_xlen == 32) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
// RISC-V RV32 bare-metal startup + QEMU virt 16550 UART + SiFive Test Finisher exit.
extern uint32_t _estack __attribute__((weak));
extern uint32_t _stack_top __attribute__((weak));
extern uint32_t _sbss __attribute__((weak)), _ebss __attribute__((weak));
extern uint32_t __bss_start __attribute__((weak)), _end __attribute__((weak));
extern void (*__init_array_start[])(void) __attribute__((weak));
extern void (*__init_array_end[])(void) __attribute__((weak));
extern int main(int argc, char** argv);

static void rt_console_write(const char* p, uint32_t n) {
    volatile uint8_t* uart = (volatile uint8_t*)0x10000000u;
    for (uint32_t i = 0; i < n; i++) *uart = (uint8_t)p[i];
}

__attribute__((noinline))
void _llgo2_rv32_boot(void) {
    uint32_t* bss_lo = &_sbss ? &_sbss : &__bss_start;
    uint32_t* bss_hi = &_ebss ? &_ebss : &_end;
    if (bss_lo && bss_hi) {
        for (uint32_t* b = bss_lo; b < bss_hi; b++) *b = 0;
    }
    g_rt_stack_top = &_estack ? (uintptr_t)&_estack : (uintptr_t)&_stack_top;
    if (__init_array_start && __init_array_end) {
        for (void (**fn)(void) = __init_array_start; fn < __init_array_end; fn++) {
            if (*fn) (*fn)();
        }
    }
    (void)main(0, (char**)0);
    // QEMU virt SiFive Test Finisher: 0x5555 = clean PASS exit(0).
    *(volatile uint32_t*)0x100000u = 0x5555u;
    for (;;) __asm__ volatile("wfi");
}

__attribute__((section(".text._start"), naked, weak, used))
void _start(void) {
    __asm__ volatile(
        ".option push\n"
        ".option norelax\n"
        ".weak _estack\n"
        ".weak _stack_top\n"
        "la sp, _estack\n"
        "bnez sp, 1f\n"
        "la sp, _stack_top\n"
        "1:\n"
        ".option pop\n"
        "tail _llgo2_rv32_boot\n"
    );
}

#else
static void rt_console_write(const char* p, uint32_t n) { (void)p; (void)n; }
#endif

__attribute__((weak)) void __llgo2_println_str(const char* data, int64_t len) {
    if (data && len > 0) rt_console_write(data, (uint32_t)len);
}
__attribute__((weak)) void __llgo2_println_space(void) { rt_console_write(" ", 1); }
__attribute__((weak)) void __llgo2_println_nl(void) { rt_console_write("\n", 1); }
__attribute__((weak)) void __llgo2_println_bool(bool v) {
    if (v) rt_console_write("true", 4);
    else rt_console_write("false", 5);
}
__attribute__((weak)) void __llgo2_println_uint(uint64_t v) {
    char buf[24];
    int i = 24;
    if (v == 0) { rt_console_write("0", 1); return; }
    while (v > 0) { buf[--i] = (char)('0' + (v % 10u)); v /= 10u; }
    rt_console_write(&buf[i], (uint32_t)(24 - i));
}
__attribute__((weak)) void __llgo2_println_int(int64_t v) {
    if (v < 0) {
        rt_console_write("-", 1);
        __llgo2_println_uint((uint64_t)(-(v + 1)) + 1u);
        return;
    }
    __llgo2_println_uint((uint64_t)v);
}
__attribute__((weak)) void __llgo2_println_ptr(void* p) {
    static const char hex[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0'; buf[1] = 'x';
    uintptr_t v = (uintptr_t)p;
    int pos = 18;
    if (v == 0) { rt_console_write("0x0", 3); return; }
    while (v > 0) { buf[--pos] = hex[v & 0xFu]; v >>= 4; }
    buf[--pos] = 'x'; buf[--pos] = '0';
    rt_console_write(&buf[pos], (uint32_t)(18 - pos));
}
__attribute__((weak)) void __llgo2_println_float(double v) {
    if (v < 0) { rt_console_write("-", 1); v = -v; }
    uint64_t ip = (uint64_t)v;
    __llgo2_println_uint(ip);
    rt_console_write(".", 1);
    uint64_t fp = (uint64_t)((v - (double)ip) * 1000000.0 + 0.5);
    char buf[6];
    for (int i = 5; i >= 0; i--) { buf[i] = (char)('0' + (fp % 10u)); fp /= 10u; }
    rt_console_write(buf, 6);
}
__attribute__((weak)) void __llgo2_println_complex(double re, double im) {
    rt_console_write("(", 1);
    __llgo2_println_float(re);
    if (im >= 0) rt_console_write("+", 1);
    __llgo2_println_float(im);
    rt_console_write("i)", 2);
}
__attribute__((weak)) void __llgo2_println_slice(void* data, int64_t len, int64_t cap) {
    rt_console_write("[", 1); __llgo2_println_int(len);
    rt_console_write("/", 1); __llgo2_println_int(cap);
    rt_console_write("]", 1); __llgo2_println_ptr(data);
}
__attribute__((weak)) void __llgo2_println_iface(void* vtable, void* data) {
    rt_console_write("(", 1); __llgo2_println_ptr(vtable);
    rt_console_write(",", 1); __llgo2_println_ptr(data);
    rt_console_write(")", 1);
}

// ============================================================================
// Stackless Coroutine Scheduler & Channels (GC-traced!)
// ============================================================================

typedef int32_t (*llgo2_resume_fn)(void* frame);

typedef struct llgo2_coro {
    llgo2_resume_fn    resume;
    void*              frame;
    struct llgo2_coro* next;
    struct llgo2_coro* all_next;
    void*              send_src;
    void*              recv_dst;
    bool*              recv_ok;
    uint8_t            handoff_done;
    uint8_t            done;
} llgo2_coro;

typedef struct llgo2_chan {
    int64_t            elem_size;
    int64_t            cap;
    int64_t            count;
    int64_t            head;
    int64_t            tail;
    uint8_t*           buf;
    bool               closed;
    uint8_t            elem_has_ptr;
    llgo2_coro*        sendq_head;
    llgo2_coro*        sendq_tail;
    llgo2_coro*        recvq_head;
    llgo2_coro*        recvq_tail;
    struct llgo2_chan* all_next;
} llgo2_chan;

static llgo2_coro* g_all_coros = (llgo2_coro*)0;
static llgo2_chan* g_all_chans = (llgo2_chan*)0;
static llgo2_coro* g_rq_head = (llgo2_coro*)0;
static llgo2_coro* g_rq_tail = (llgo2_coro*)0;
static llgo2_coro* g_cur_coro = (llgo2_coro*)0;

static void rt_trace_coro_chan_roots(void (*mark_fn)(void*)) {
    if (g_wasm_mr) mark_fn(g_wasm_mr);
    for (llgo2_coro* c = g_all_coros; c != (llgo2_coro*)0; c = c->all_next) {
        if (c->done) continue;
        mark_fn(c);
        if (c->frame) mark_fn(c->frame);
        if (c->send_src) mark_fn(c->send_src);
        if (c->recv_dst) mark_fn(c->recv_dst);
    }
    if (g_cur_coro) {
        mark_fn(g_cur_coro);
        if (g_cur_coro->frame) mark_fn(g_cur_coro->frame);
    }
    for (llgo2_chan* ch = g_all_chans; ch != (llgo2_chan*)0; ch = ch->all_next) {
        if (ch->count > 0 && ch->buf && ch->elem_has_ptr) {
            for (int64_t k = 0; k < ch->count; k++) {
                int64_t idx = (ch->head + k) % ch->cap;
                uint8_t* slot = ch->buf + (uint32_t)(idx * ch->elem_size);
                for (int64_t off = 0; off + (int64_t)sizeof(void*) <= ch->elem_size; off += (int64_t)sizeof(void*)) {
                    void* child = (void*)0;
                    mem_copy(&child, slot + off, sizeof(void*));
                    if (child) mark_fn(child);
                }
            }
        }
    }
}

static void rq_push(llgo2_coro* c) {
    c->next = (llgo2_coro*)0;
    if (g_rq_tail) { g_rq_tail->next = c; g_rq_tail = c; }
    else { g_rq_head = g_rq_tail = c; }
}

static llgo2_coro* rq_pop(void) {
    llgo2_coro* c = g_rq_head;
    if (!c) return (llgo2_coro*)0;
    g_rq_head = c->next;
    if (!g_rq_head) g_rq_tail = (llgo2_coro*)0;
    c->next = (llgo2_coro*)0;
    return c;
}

static void wq_push(llgo2_coro** h, llgo2_coro** t, llgo2_coro* c) {
    c->next = (llgo2_coro*)0;
    if (*t) { (*t)->next = c; *t = c; } else { *h = *t = c; }
}

static llgo2_coro* wq_pop(llgo2_coro** h, llgo2_coro** t) {
    llgo2_coro* c = *h;
    if (!c) return (llgo2_coro*)0;
    *h = c->next;
    if (!*h) *t = (llgo2_coro*)0;
    c->next = (llgo2_coro*)0;
    return c;
}

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    llgo2_coro* c = (llgo2_coro*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_coro), (int64_t)sizeof(llgo2_coro), ~0ULL);
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;
    c->all_next = g_all_coros;
    g_all_coros = c;
    rq_push(c);
}

void __llgo2_coro_requeue_self(void) {
    if (g_cur_coro) rq_push(g_cur_coro);
}

void __llgo2_coro_select_park(void) {
    if (g_cur_coro) rq_push(g_cur_coro);
}

void __llgo2_sched_run(void) {
    while (g_rq_head != (llgo2_coro*)0) {
        llgo2_coro* c = rq_pop();
        g_cur_coro = c;
        int32_t st = c->resume(c->frame);
        if (st == 0) c->done = 1;
        g_cur_coro = (llgo2_coro*)0;
    }
}

void __llgo2_coro_run_sync(void* resume_fn, void* frame) {
    if (!resume_fn) return;
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = frame;
    llgo2_coro* prev = g_cur_coro;
    rf.slots[1] = prev ? prev->frame : (void*)0;
    llgo2_coro self;
    mem_zero(&self, sizeof(self));
    self.resume = (llgo2_resume_fn)resume_fn;
    self.frame = frame;
    rq_push(&self);
    int done = 0;
    while (!done && g_rq_head != (llgo2_coro*)0) {
        llgo2_coro* c = rq_pop();
        g_cur_coro = c;
        int32_t st = c->resume(c->frame);
        if (st == 0) c->done = 1;
        g_cur_coro = (llgo2_coro*)0;
        if (c == &self && st == 0) done = 1;
    }
    g_cur_coro = prev;
    rt_root_pop(&rf);
}

int64_t __llgo2_chan_len(void* chp) { llgo2_chan* ch = (llgo2_chan*)chp; return ch ? ch->count : 0; }
int64_t __llgo2_chan_cap(void* chp) { llgo2_chan* ch = (llgo2_chan*)chp; return ch ? ch->cap : 0; }

void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    if (elem_size <= 0) elem_size = 4;
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 1u);
    llgo2_chan* ch = (llgo2_chan*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_chan), (int64_t)sizeof(llgo2_chan), ~0ULL);
    rf.slots[0] = ch;
    ch->elem_size = elem_size;
    ch->cap = cap;
    ch->elem_has_ptr = elem_has_ptr ? 1u : 0u;
    if (cap > 0) {
        int64_t bsz = cap * elem_size;
        ch->buf = (uint8_t*)__llgo2_alloc_gc(bsz, elem_has_ptr ? bsz : 0, elem_has_ptr ? ~0ULL : 0ULL);
    }
    ch->all_next = g_all_chans;
    g_all_chans = ch;
    rt_root_pop(&rf);
    return ch;
}

bool __llgo2_chan_try_send(void* chp, void* val_ptr) {
    if (g_cur_coro && g_cur_coro->handoff_done) {
        g_cur_coro->handoff_done = 0;
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch || ch->closed) __builtin_trap();
    if (ch->recvq_head) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst && val_ptr) mem_copy(r->recv_dst, val_ptr, (uint32_t)ch->elem_size);
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        rq_push(r);
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        mem_copy(ch->buf + (uint32_t)(ch->tail * ch->elem_size), val_ptr, (uint32_t)ch->elem_size);
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
        return true;
    }
    if (g_cur_coro) {
        g_cur_coro->send_src = val_ptr;
        wq_push(&ch->sendq_head, &ch->sendq_tail, g_cur_coro);
    }
    return false;
}

bool __llgo2_chan_try_recv(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    if (g_cur_coro && g_cur_coro->handoff_done) {
        g_cur_coro->handoff_done = 0;
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    if (ch->cap > 0 && ch->count > 0) {
        mem_copy(out_val_ptr, ch->buf + (uint32_t)(ch->head * ch->elem_size), (uint32_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        if (ch->sendq_head) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            mem_copy(ch->buf + (uint32_t)(ch->tail * ch->elem_size), s->send_src, (uint32_t)ch->elem_size);
            ch->tail = (ch->tail + 1) % ch->cap;
            ch->count++;
            s->handoff_done = 1;
            rq_push(s);
        }
        return true;
    }
    if (ch->sendq_head) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        mem_copy(out_val_ptr, s->send_src, (uint32_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        rq_push(s);
        return true;
    }
    if (ch->closed) {
        mem_zero(out_val_ptr, (uint32_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = false;
        return true;
    }
    if (g_cur_coro) {
        g_cur_coro->recv_dst = out_val_ptr;
        g_cur_coro->recv_ok = out_ok_ptr;
        wq_push(&ch->recvq_head, &ch->recvq_tail, g_cur_coro);
    }
    return false;
}

void __llgo2_chan_close(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch || ch->closed) __builtin_trap();
    ch->closed = true;
    while (ch->recvq_head) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst) mem_zero(r->recv_dst, (uint32_t)ch->elem_size);
        if (r->recv_ok) *r->recv_ok = false;
        r->handoff_done = 1;
        rq_push(r);
    }
}

void __llgo2_unsafe_slice_check(void* ptr, int64_t len, int64_t elem_size, int64_t is_unsigned) {
    if ((!is_unsigned && len < 0) || (!ptr && len != 0)) __builtin_trap();
    (void)elem_size;
}
void __llgo2_unsafe_string_check(void* ptr, int64_t len, int64_t is_unsigned) {
    if ((!is_unsigned && len < 0) || (!ptr && len != 0)) __builtin_trap();
}
void __llgo2_panic_wrap(void) { __builtin_trap(); }
void __llgo2_panic_shift(void) { __builtin_trap(); }

typedef struct llgo2_wasm_defer_entry {
    void* fv;
} llgo2_wasm_defer_entry;

#if defined(__wasm__) && defined(__wasm_exception_handling__)
typedef struct {
    void*    id;
    uint32_t label;
} llgo2_wasm_jmp_buf;

typedef struct {
    void* env;
    int   val;
} llgo2_wasm_lj_arg;

static llgo2_wasm_lj_arg g_wasm_lj_arg;
#ifdef __wasm64__
__asm__(".globl __c_longjmp\n.tagtype __c_longjmp i64\n__c_longjmp:\n");
#else
__asm__(".globl __c_longjmp\n.tagtype __c_longjmp i32\n__c_longjmp:\n");
#endif

void __wasm_setjmp(void* env, uint32_t label, void* id) {
    llgo2_wasm_jmp_buf* jb = (llgo2_wasm_jmp_buf*)env;
    jb->id = id;
    jb->label = label;
}

uint32_t __wasm_setjmp_test(void* env, void* id) {
    llgo2_wasm_jmp_buf* jb = (llgo2_wasm_jmp_buf*)env;
    return (jb->id == id) ? jb->label : 0;
}

__attribute__((noreturn)) void __wasm_longjmp(void* env, int val) {
    g_wasm_lj_arg.env = env;
    g_wasm_lj_arg.val = (val == 0) ? 1 : val;
    __builtin_wasm_throw(1, &g_wasm_lj_arg);
}
#endif

typedef struct llgo2_wasm_panic_frame {
    struct llgo2_wasm_panic_frame* prev;
    llgo2_wasm_eh_iface            val;
    llgo2_wasm_defer_entry*        defers;
    int64_t                        defers_len;
    int64_t                        defers_cap;
    uint8_t                        panicking;
    uint8_t                        recovered;
    uint8_t                        in_defer_drain;
    uint8_t                        is_goexit;
    uint8_t                        in_inline_defer;
    uint8_t                        _pad[3];
    llgo2_wasm_defer_entry         inline_defers[4];
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    llgo2_wasm_jmp_buf             jbuf;
#endif
} llgo2_wasm_panic_frame;

static llgo2_wasm_panic_frame* g_wasm_panic_top = (llgo2_wasm_panic_frame*)0;

static inline void wasm_call_fv0(void* fv) {
    if (!fv) return;
    typedef void (*fn0_t)(void*);
    fn0_t fn = *(fn0_t*)fv;
    if (fn) fn(fv);
}

static void wasm_sjlj_throw(void* rt, void* data, uint8_t is_goexit) {
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    llgo2_wasm_panic_frame* f = g_wasm_panic_top;
    if (f) {
        f->val.vtable = rt;
        f->val.data = data;
        f->panicking = 1;
        f->recovered = 0;
        f->is_goexit = is_goexit;
        f->in_defer_drain = 0;
        f->in_inline_defer = 0;
        __wasm_longjmp(&f->jbuf, 1);
    }
#endif
    (void)is_goexit;
    rt_console_write("panic", 5);
    if (rt && data) {
        const llgo2_abi_type* t = (const llgo2_abi_type*)rt;
        uint8_t k = t->kind & 0x1Fu;
        if (k == 24u || k == 22u || k == 25u) {
            const llgo2_wasm_str* s = (const llgo2_wasm_str*)data;
            if (s->data && s->len > 0 && s->len < 4096) {
                rt_console_write(": ", 2);
                rt_console_write(s->data, (uint32_t)s->len);
            }
        }
    }
    rt_console_write("\n", 1);
#if defined(__arm__) && defined(__thumb__) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
    arm_semihost(0x18u, (void*)0x20024u);
#elif defined(__riscv) && (__riscv_xlen == 32) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
    *(volatile uint32_t*)0x100000u = 0x3333u;
#endif
    __builtin_trap();
}

typedef struct {
    llgo2_word_t size;
    llgo2_word_t ptrdata;
    uint32_t     hash;
    uint8_t      tflag;
    uint8_t      align;
    uint8_t      field_align;
    uint8_t      kind;
    void*        equal;
    uint8_t*     gcdata;
    int32_t      str;
    int32_t      ptr_to_this;
    uint8_t      name_bytes[16];
} llgo2_wasm_string_rtype;

static llgo2_wasm_string_rtype g_wasm_string_rtype = {
    (llgo2_word_t)sizeof(llgo2_wasm_str), (llgo2_word_t)sizeof(void*), 0xE0FF5CB4u, (1u << 5),
    (uint8_t)sizeof(llgo2_word_t), (uint8_t)sizeof(llgo2_word_t), 24,
    NULL, NULL,
    (int32_t)__builtin_offsetof(llgo2_wasm_string_rtype, name_bytes), 0,
    { 0, 6, 's', 't', 'r', 'i', 'n', 'g', 0 }
};

static void wasm_panic_cstr(const char* msg) {
    if (!msg) msg = "runtime error";
    size_t n = 0;
    while (msg[n] != '\0') n++;
    __llgo2_go_panic_runtime_error(msg, (int64_t)n);
    llgo2_wasm_str* s = (llgo2_wasm_str*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_wasm_str), (int64_t)sizeof(void*), 1ULL);
    if (s) {
        s->data = msg;
        s->len = (llgo2_word_t)n;
    }
    wasm_sjlj_throw(&g_wasm_string_rtype, s, 0u);
}

void __llgo2_panic_throw(void* rt, void* data) {
    wasm_sjlj_throw(rt, data, 0u);
}

void __llgo2_panic_type_assert(const char* iface_name, const void* actual_rt_raw, const char* target_name,
                               const char** req_names, const int64_t* req_lens, int64_t num_req,
                               const void* target_rt_raw) {
    (void)iface_name; (void)actual_rt_raw; (void)target_name;
    (void)req_names; (void)req_lens; (void)num_req; (void)target_rt_raw;
    wasm_panic_cstr("interface conversion: invalid type assertion");
}

__attribute__((weak)) void __llgo2_goexit(void) {
    wasm_sjlj_throw(NULL, NULL, 1u);
}

#if (!defined(LLGO2_EMSCRIPTEN) || !LLGO2_EMSCRIPTEN) && !(defined(__wasm__) && defined(__wasm_exception_handling__))
__attribute__((weak)) int setjmp(void* env) {
    (void)env;
    return 0;
}
__attribute__((weak)) void longjmp(void* env, int val) {
    (void)env; (void)val;
    __builtin_trap();
}
#endif

__attribute__((weak)) void* __llgo2_panic_push(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return NULL;
    mem_zero(f, (uint32_t)sizeof(llgo2_wasm_panic_frame));
    f->prev = g_wasm_panic_top;
    g_wasm_panic_top = f;
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

__attribute__((weak)) void* __llgo2_panic_push_resume(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return NULL;
    f->panicking = 0;
    f->recovered = 0;
    f->in_defer_drain = 0;
    f->is_goexit = 0;
    f->in_inline_defer = 0;
    f->prev = g_wasm_panic_top;
    g_wasm_panic_top = f;
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

__attribute__((weak)) void __llgo2_panic_pop(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (f) {
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    if (g_wasm_panic_top == f) {
        g_wasm_panic_top = f->prev;
    }
}

__attribute__((weak)) void __llgo2_panic_finish(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return;
    bool rethrow = (f->panicking && !f->recovered);
    llgo2_wasm_eh_iface v = f->val;
    uint8_t is_goexit = f->is_goexit;
    if (g_wasm_panic_top == f) {
        g_wasm_panic_top = f->prev;
    }
    if (rethrow) {
        wasm_sjlj_throw(v.vtable, v.data, is_goexit);
    }
}

__attribute__((weak)) void __llgo2_defer_push(void* raw_frame, void* fv) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f || !fv) return;
    if (!f->defers) {
        f->defers = f->inline_defers;
        f->defers_cap = 4;
    } else if (f->defers_len >= f->defers_cap) {
        int64_t new_cap = f->defers_cap * 2;
        llgo2_wasm_defer_entry* nd = (llgo2_wasm_defer_entry*)__llgo2_alloc_gc(
            new_cap * (int64_t)sizeof(llgo2_wasm_defer_entry),
            new_cap * (int64_t)sizeof(llgo2_wasm_defer_entry), ~0ULL);
        if (!nd) __builtin_trap();
        mem_copy(nd, f->defers, (uint32_t)(f->defers_len * (int64_t)sizeof(llgo2_wasm_defer_entry)));
        f->defers = nd;
        f->defers_cap = new_cap;
    }
    f->defers[f->defers_len].fv = fv;
    f->defers_len++;
}

__attribute__((weak)) void* __llgo2_defer_pop(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return NULL;
    while (f->defers_len > 0) {
        llgo2_wasm_defer_entry d = f->defers[--f->defers_len];
        if (d.fv) return d.fv;
    }
    f->defers = NULL;
    f->defers_len = 0;
    f->defers_cap = 0;
    return NULL;
}

__attribute__((weak)) void __llgo2_defer_drain(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return;
    while (f->defers_len > 0) {
        llgo2_wasm_defer_entry d = f->defers[--f->defers_len];
        if (!d.fv) continue;
        f->in_defer_drain = 1;
        wasm_call_fv0(d.fv);
        f->in_defer_drain = 0;
    }
    f->defers = NULL;
    f->defers_len = 0;
    f->defers_cap = 0;
}

__attribute__((weak)) void __llgo2_sjlj_set_inline_defer(void* raw_frame, int64_t slot) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (f) f->in_inline_defer = (uint8_t)(slot != 0);
}

__attribute__((weak)) void __llgo2_recover(void* out_raw, void* caller_fp) {
    (void)caller_fp;
    llgo2_wasm_eh_iface* out = (llgo2_wasm_eh_iface*)out_raw;
    if (!out) return;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_wasm_panic_frame* f = g_wasm_panic_top;
    while (f && f->panicking && f->recovered) {
        f = f->prev;
    }
    if (f && f->panicking && !f->recovered && !f->is_goexit && !f->in_inline_defer) {
        f->recovered = 1;
        *out = f->val;
    }
}

__attribute__((weak)) void __llgo2_recover_deferred(void* out, void* defer_rec_fp) {
    (void)defer_rec_fp;
    __llgo2_recover(out, NULL);
}

__attribute__((weak)) void __llgo2_recover_inline(void* out_raw, void* raw_slot) {
    llgo2_wasm_eh_iface* out = (llgo2_wasm_eh_iface*)out_raw;
    if (!out) return;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_slot;
    if (f && f->panicking && !f->recovered && !f->is_goexit) {
        f->recovered = 1;
        *out = f->val;
    }
}

__attribute__((weak)) void* __llgo2_coro_panic_enter(void* frame, void* coro_frame) {
    (void)coro_frame;
    return __llgo2_panic_push(frame);
}
__attribute__((weak)) void __llgo2_coro_panic_suspend(void* frame, void* coro_frame) {
    (void)coro_frame;
    __llgo2_panic_pop(frame);
}

static int wasm_decode_rune(const uint8_t* p, int64_t len, int32_t* out_r) {
    if (!p || len <= 0) { if (out_r) *out_r = 0xFFFD; return 0; }
    uint8_t b0 = p[0];
    if (b0 < 0x80u) { if (out_r) *out_r = (int32_t)b0; return 1; }
    if (b0 < 0xC2u) { if (out_r) *out_r = 0xFFFD; return 1; }
    if (b0 < 0xE0u) {
        if (len < 2 || (p[1] & 0xC0u) != 0x80u) { if (out_r) *out_r = 0xFFFD; return 1; }
        if (out_r) *out_r = ((int32_t)(b0 & 0x1Fu) << 6) | (int32_t)(p[1] & 0x3Fu);
        return 2;
    }
    if (b0 < 0xF0u) {
        if (len < 3 || (p[1] & 0xC0u) != 0x80u || (p[2] & 0xC0u) != 0x80u) {
            if (out_r) *out_r = 0xFFFD; return 1;
        }
        int32_t r = ((int32_t)(b0 & 0x0Fu) << 12) | ((int32_t)(p[1] & 0x3Fu) << 6) | (int32_t)(p[2] & 0x3Fu);
        if (r < 0x800 || (r >= 0xD800 && r <= 0xDFFF)) { if (out_r) *out_r = 0xFFFD; return 1; }
        if (out_r) *out_r = r;
        return 3;
    }
    if (b0 <= 0xF4u) {
        if (len < 4 || (p[1] & 0xC0u) != 0x80u || (p[2] & 0xC0u) != 0x80u || (p[3] & 0xC0u) != 0x80u) {
            if (out_r) *out_r = 0xFFFD; return 1;
        }
        int32_t r = ((int32_t)(b0 & 0x07u) << 18) | ((int32_t)(p[1] & 0x3Fu) << 12) |
                    ((int32_t)(p[2] & 0x3Fu) << 6) | (int32_t)(p[3] & 0x3Fu);
        if (r < 0x10000 || r > 0x10FFFF) { if (out_r) *out_r = 0xFFFD; return 1; }
        if (out_r) *out_r = r;
        return 4;
    }
    if (out_r) *out_r = 0xFFFD;
    return 1;
}

static int wasm_encode_rune(uint8_t* dst, int32_t r) {
    uint32_t u = (uint32_t)r;
    if (u <= 0x7Fu) { dst[0] = (uint8_t)u; return 1; }
    if (u <= 0x7FFu) { dst[0] = (uint8_t)(0xC0u | (u >> 6)); dst[1] = (uint8_t)(0x80u | (u & 0x3Fu)); return 2; }
    if (u > 0x10FFFFu || (u >= 0xD800u && u <= 0xDFFFu)) u = 0xFFFDu;
    if (u <= 0xFFFFu) {
        dst[0] = (uint8_t)(0xE0u | (u >> 12));
        dst[1] = (uint8_t)(0x80u | ((u >> 6) & 0x3Fu));
        dst[2] = (uint8_t)(0x80u | (u & 0x3Fu));
        return 3;
    }
    dst[0] = (uint8_t)(0xF0u | (u >> 18));
    dst[1] = (uint8_t)(0x80u | ((u >> 12) & 0x3Fu));
    dst[2] = (uint8_t)(0x80u | ((u >> 6) & 0x3Fu));
    dst[3] = (uint8_t)(0x80u | (u & 0x3Fu));
    return 4;
}

__attribute__((weak)) int64_t __llgo2_utf8_next(const uint8_t* p, int64_t len, int64_t pos, int32_t* out_rune) {
    if (!p || pos < 0 || pos >= len) {
        if (out_rune) *out_rune = 0xFFFD;
        return len;
    }
    int32_t r = 0;
    int w = wasm_decode_rune(p + pos, len - pos, &r);
    if (out_rune) *out_rune = r;
    return pos + (int64_t)w;
}

__attribute__((weak)) void __llgo2_rune_to_str(llgo2_wasm_str* out, int64_t r) {
    if (!out) return;
    uint8_t tmp[4];
    int32_t rr = (r < 0 || r > 0x10FFFF) ? 0xFFFD : (int32_t)r;
    int n = wasm_encode_rune(tmp, rr);
    char* buf = (char*)__llgo2_alloc_gc((int64_t)n, 0, 0);
    mem_copy(buf, tmp, (uint32_t)n);
    out->data = buf;
    out->len = (llgo2_word_t)n;
}

__attribute__((weak)) void __llgo2_str_to_runes(llgo2_wasm_slice* out, const uint8_t* p, int64_t len) {
    if (!out) return;
    if (!p || len <= 0) {
        out->data = &__llgo2_zerobase; out->len = 0; out->cap = 0; return;
    }
    int64_t n = 0;
    for (int64_t pos = 0; pos < len; ) {
        int32_t r = 0;
        pos += (int64_t)wasm_decode_rune(p + pos, len - pos, &r);
        n++;
    }
    int32_t* buf = (int32_t*)__llgo2_alloc_gc(n * 4, 0, 0);
    int64_t idx = 0;
    for (int64_t pos = 0; pos < len; ) {
        int32_t r = 0;
        pos += (int64_t)wasm_decode_rune(p + pos, len - pos, &r);
        buf[idx++] = r;
    }
    out->data = buf;
    out->len = (llgo2_word_t)n;
    out->cap = (llgo2_word_t)n;
}

__attribute__((weak)) void __llgo2_runes_to_str(llgo2_wasm_str* out, const int32_t* rs, int64_t len) {
    if (!out) return;
    if (!rs || len <= 0) { out->data = ""; out->len = 0; return; }
    uint8_t tmp[4];
    int64_t tot = 0;
    for (int64_t i = 0; i < len; i++) tot += (int64_t)wasm_encode_rune(tmp, rs[i]);
    char* buf = (char*)__llgo2_alloc_gc(tot > 0 ? tot : 1, 0, 0);
    int64_t off = 0;
    for (int64_t i = 0; i < len; i++) off += (int64_t)wasm_encode_rune((uint8_t*)buf + off, rs[i]);
    out->data = buf;
    out->len = (llgo2_word_t)tot;
}

#if !defined(__wasm__) || !defined(LLGO2_WASI) || !LLGO2_WASI
__attribute__((weak)) int32_t __llgo2_wasi_args_count(void) { return 0; }
__attribute__((weak)) int32_t __llgo2_wasi_arg_at(int32_t idx, char* out, int32_t cap) {
    (void)idx; (void)out; (void)cap;
    return -1;
}
#endif
__attribute__((weak)) void __llgo2_make_nozero(llgo2_wasm_slice* out, int64_t n) {
    if (!out) return;
    if (n <= 0) {
        out->data = &__llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    out->data = __llgo2_alloc_gc(n, 0, 0);
    out->len = (llgo2_word_t)n;
    out->cap = (llgo2_word_t)n;
}
__attribute__((weak)) int32_t __llgo2_sysctl_i32(const void* name, int64_t nlen, int32_t* out) {
    (void)name; (void)nlen;
    if (out) *out = 0;
    return -1;
}
__attribute__((weak)) int32_t __llgo2_sysctl_bytes(const void* name, int64_t nlen, void* out, int64_t olen) {
    (void)name; (void)nlen; (void)out; (void)olen;
    return -1;
}
__attribute__((weak)) uint64_t __llgo2_linux_hwcap(void) {
    return 0;
}
__attribute__((weak)) void __llgo2_godebug_env(const char** out_ptr, int64_t* out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
}

typedef struct {
    llgo2_word_t size;
    llgo2_word_t ptrdata;
    uint32_t     hash;
    uint8_t      tflag;
    uint8_t      align;
    uint8_t      field_align;
    uint8_t      kind;
    void*        equal;
    uint8_t*     gcdata;
    int32_t      str;
    int32_t      ptr_to_this;
    uint16_t     in_count;
    uint16_t     out_count;
    uint32_t     pad;
    uint8_t      name_bytes[16];
} llgo2_wasm_stub_func_rtype;

static llgo2_wasm_stub_func_rtype g_wasm_stub_func_rtype = {
    (llgo2_word_t)sizeof(llgo2_word_t), (llgo2_word_t)sizeof(llgo2_word_t), 0x12345678u, (1u << 5),
    (uint8_t)sizeof(llgo2_word_t), (uint8_t)sizeof(llgo2_word_t), 19,
    NULL, NULL,
    (int32_t)__builtin_offsetof(llgo2_wasm_stub_func_rtype, name_bytes), 0,
    0, 0, 0,
    { 0, 6, 'f', 'u', 'n', 'c', '(', ')', 0 }
};

#if defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
#define LLGO2_WASM_REFLECT_OFF_CAP 64
#else
#define LLGO2_WASM_REFLECT_OFF_CAP 8192
#endif
static void* g_wasm_reflect_offs[LLGO2_WASM_REFLECT_OFF_CAP];
static int32_t g_wasm_reflect_off_len = 0;

__attribute__((weak)) int32_t __llgo2_reflect_add_off(void* ptr) {
    if (!ptr) return 0;
    for (int32_t i = 0; i < g_wasm_reflect_off_len; i++) {
        if (g_wasm_reflect_offs[i] == ptr) {
            return (int32_t)(0x40000000u | (uint32_t)i);
        }
    }
    if (g_wasm_reflect_off_len >= LLGO2_WASM_REFLECT_OFF_CAP) return 0;
    int32_t idx = g_wasm_reflect_off_len++;
    g_wasm_reflect_offs[idx] = ptr;
    return (int32_t)(0x40000000u | (uint32_t)idx);
}

__attribute__((weak)) void* __llgo2_reflect_resolve_off(void* base, int32_t off) {
    if (off == 0 || off == -1) return NULL;
    if (off == 0x7FFFFFFF) return (void*)&g_wasm_stub_func_rtype;
    if (off > 0 && ((uint32_t)off & 0x40000000u) != 0) {
        int32_t idx = (int32_t)((uint32_t)off & 0x3FFFFFFFu);
        if (idx >= 0 && idx < g_wasm_reflect_off_len) {
            return g_wasm_reflect_offs[idx];
        }
        return NULL;
    }
    if (!base) return NULL;
    return (void*)((const uint8_t*)base + (intptr_t)off);
}
void __llgo2_mprof_set_rate_ptr(void* ptr) { (void)ptr; }
int64_t __llgo2_mprof_read(void* out_raw, int64_t cap, bool inuse_zero) {
    (void)out_raw; (void)cap; (void)inuse_zero;
    return 0;
}
void __llgo2_sema_acquire_durable(uint32_t* addr) { (void)addr; }
void __llgo2_sema_acquire_ex(uint32_t* addr, bool lifo) { (void)addr; (void)lifo; }
void __llgo2_sema_release_ex(uint32_t* addr, bool handoff) { (void)addr; (void)handoff; }
void __llgo2_procyield(int32_t cycles) { (void)cycles; }
bool __llgo2_can_spin(int64_t i) { (void)i; return false; }
void* __llgo2_synctest_cur_bubble(void) { return (void*)0; }
void* __llgo2_synctest_set_bubble(void* bp) { (void)bp; return (void*)0; }
void __llgo2_synctest_active_add(int32_t delta) { (void)delta; }
void __llgo2_fast_lock_u32(uint32_t* mu) { (void)mu; }
void __llgo2_fast_unlock_u32(uint32_t* mu) { (void)mu; }
void __llgo2_futex_wait_sys(uint32_t* addr, uint32_t expected) { (void)addr; (void)expected; }
void __llgo2_futex_wake_n(uint32_t* addr, int32_t n) { (void)addr; (void)n; }
int64_t __llgo2_get_auxv(uintptr_t* out, int64_t cap) { (void)out; (void)cap; return 0; }
void __llgo2_entersyscall(void) {}
void __llgo2_exitsyscall(void) {}
uintptr_t __llgo2_linux_syscall6(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                 uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t* err_out) {
    (void)trap; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (err_out) *err_out = 38;
    return (uintptr_t)-1;
}
uintptr_t __llgo2_linux_rawsyscall6(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                    uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t* err_out) {
    (void)trap; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (err_out) *err_out = 38;
    return (uintptr_t)-1;
}
uintptr_t __llgo2_linux_raw_vfork_syscall(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                          uintptr_t* err_out) {
    (void)trap; (void)a1; (void)a2; (void)a3;
    if (err_out) *err_out = 38;
    return (uintptr_t)-1;
}

// --- Freestanding weak memory / string / slice helpers (GC-aware!) ---

static bool wasm_mem_eq(const void* a, const void* b, uint32_t n) {
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    for (uint32_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return false;
    }
    return true;
}

__attribute__((weak)) void __llgo2_memclr(void* p, int64_t n) {
    if (!p || n <= 0) return;
    mem_zero(p, (uint32_t)n);
}

__attribute__((weak)) void __llgo2_memmove(void* dst, const void* src, int64_t n) {
    if (!dst || !src || n <= 0 || dst == src) return;
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    uint32_t len = (uint32_t)n;
    if (d < s) {
        for (uint32_t i = 0; i < len; i++) d[i] = s[i];
    } else {
        for (uint32_t i = len; i > 0; i--) d[i - 1] = s[i - 1];
    }
}

__attribute__((weak)) uint8_t __llgo2_memequal(const void* a, const void* b, int64_t n) {
    if (n <= 0 || a == b) return 1;
    if (!a || !b) return 0;
    return wasm_mem_eq(a, b, (uint32_t)n) ? 1 : 0;
}

__attribute__((weak)) bool __llgo2_str_eq(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    if (n1 != n2) return false;
    if (n1 <= 0 || p1 == p2) return true;
    if (!p1 || !p2) return false;
    return wasm_mem_eq(p1, p2, (uint32_t)n1);
}

__attribute__((weak)) int64_t __llgo2_str_cmp(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    int64_t min_n = n1 < n2 ? n1 : n2;
    const uint8_t* a = (const uint8_t*)p1;
    const uint8_t* b = (const uint8_t*)p2;
    for (int64_t i = 0; i < min_n; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    if (n1 < n2) return -1;
    if (n1 > n2) return 1;
    return 0;
}

__attribute__((weak)) void __llgo2_bytes_to_str(llgo2_wasm_str* out, const void* ptr, int64_t len) {
    if (!out) return;
    if (!ptr || len <= 0) {
        out->data = "";
        out->len = 0;
        return;
    }
    char* buf = (char*)__llgo2_alloc_gc(len + 1, 0, 0);
    mem_copy(buf, ptr, (uint32_t)len);
    buf[len] = '\0';
    out->data = buf;
    out->len = (llgo2_word_t)len;
}

__attribute__((weak)) void __llgo2_str_to_bytes(llgo2_wasm_slice* out, const void* ptr, int64_t len) {
    if (!out) return;
    if (!ptr || len <= 0) {
        out->data = &__llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    uint8_t* buf = (uint8_t*)__llgo2_alloc_gc(len, 0, 0);
    mem_copy(buf, ptr, (uint32_t)len);
    out->data = buf;
    out->len = (llgo2_word_t)len;
    out->cap = (llgo2_word_t)len;
}

__attribute__((weak)) void __llgo2_str_concat(llgo2_wasm_str* out, const void* p1, int64_t n1, const void* p2, int64_t n2) {
    if (n1 <= 0) {
        out->data = (const char*)p2;
        out->len = (llgo2_word_t)n2;
        return;
    }
    if (n2 <= 0) {
        out->data = (const char*)p1;
        out->len = (llgo2_word_t)n1;
        return;
    }
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = (void*)p1;
    rf.slots[1] = (void*)p2;
    uint32_t tot = (uint32_t)(n1 + n2);
    char* buf = (char*)__llgo2_alloc_gc((int64_t)tot + 1, 0, 0);
    mem_copy(buf, p1, (uint32_t)n1);
    mem_copy(buf + (uint32_t)n1, p2, (uint32_t)n2);
    buf[tot] = 0;
    rt_root_pop(&rf);
    out->data = buf;
    out->len = (llgo2_word_t)tot;
}

__attribute__((weak)) void* __llgo2_slice_make_data(int64_t elem_size, int64_t len, int64_t cap) {
    if (len < 0 || cap < len) __builtin_trap();
    bool elem_has_ptr = (elem_size > 0);
    if (elem_size < 0) elem_size = -elem_size;
    if (elem_size < (int64_t)sizeof(void*)) elem_has_ptr = false;
    if (elem_size <= 0 || cap == 0) return &__llgo2_zerobase;
    int64_t total = cap * elem_size;
    int64_t ptrdata = elem_has_ptr ? total : 0;
    uint64_t bitmap = elem_has_ptr ? ~0ULL : 0ULL;
    return __llgo2_alloc_gc(total, ptrdata, bitmap);
}

__attribute__((weak)) void* __llgo2_slice_make_data_typed(const void* elem_rt, int64_t elem_size, int64_t len, int64_t cap) {
    (void)elem_rt;
    return __llgo2_slice_make_data(elem_size, len, cap);
}

__attribute__((weak)) void __llgo2_slice_make(llgo2_wasm_slice* out, int64_t elem_size, int64_t len, int64_t cap) {
    out->data = __llgo2_slice_make_data(elem_size, len, cap);
    out->len = (llgo2_word_t)len;
    out->cap = (llgo2_word_t)cap;
}

__attribute__((weak)) void __llgo2_slice_grow(llgo2_wasm_slice* s, int64_t elem_size, int64_t new_len) {
    if (new_len < 0) __builtin_trap();
    bool elem_has_ptr = (elem_size > 0);
    if (elem_size < 0) elem_size = -elem_size;
    if (elem_size < (int64_t)sizeof(void*)) elem_has_ptr = false;
    if (elem_size <= 0) {
        if (!s->data && new_len > 0) s->data = &__llgo2_zerobase;
        s->len = (llgo2_word_t)new_len;
        if (s->cap < new_len) s->cap = (llgo2_word_t)new_len;
        return;
    }
    if (new_len <= (int64_t)s->cap) {
        s->len = (llgo2_word_t)new_len;
        return;
    }
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = s;
    rf.slots[1] = s->data;
    int64_t new_cap = s->cap > 0 ? (int64_t)s->cap * 2 : 4;
    if (new_cap < new_len) new_cap = new_len;
    int64_t total = new_cap * elem_size;
    int64_t ptrdata = elem_has_ptr ? total : 0;
    uint64_t bitmap = elem_has_ptr ? ~0ULL : 0ULL;
    void* nbuf = __llgo2_alloc_gc(total, ptrdata, bitmap);
    if (s->data && s->len > 0) {
        mem_copy(nbuf, s->data, (uint32_t)((int64_t)s->len * elem_size));
    }
    s->data = nbuf;
    s->len = (llgo2_word_t)new_len;
    s->cap = (llgo2_word_t)new_cap;
    rt_root_pop(&rf);
}

__attribute__((weak)) void __llgo2_slice_grow_typed(llgo2_wasm_slice* s, const void* elem_rt, int64_t elem_size, int64_t new_len) {
    (void)elem_rt;
    __llgo2_slice_grow(s, elem_size, new_len);
}

__attribute__((weak)) void __llgo2_slice_append_slice(llgo2_wasm_slice* dst, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    if (!dst || src_len <= 0) return;
    int64_t abs_es = elem_size < 0 ? -elem_size : elem_size;
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = dst;
    rf.slots[1] = (void*)src_ptr;
    int64_t old_len = (int64_t)dst->len;
    int64_t new_len = old_len + src_len;
    __llgo2_slice_grow(dst, elem_size, new_len);
    if (abs_es > 0 && src_ptr) {
        __llgo2_memmove((uint8_t*)dst->data + (uint32_t)(old_len * abs_es), src_ptr, src_len * abs_es);
    }
    rt_root_pop(&rf);
}

__attribute__((weak)) void __llgo2_slice_append_slice_typed(llgo2_wasm_slice* dst, const void* elem_rt, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    (void)elem_rt;
    __llgo2_slice_append_slice(dst, src_ptr, src_len, elem_size);
}

__attribute__((weak)) int64_t __llgo2_copy(void* dst_ptr, int64_t dst_len, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    int64_t n = dst_len < src_len ? dst_len : src_len;
    if (n <= 0 || !dst_ptr || !src_ptr) return 0;
    if (elem_size > 0) __llgo2_memmove(dst_ptr, src_ptr, n * elem_size);
    return n;
}

__attribute__((weak)) void __llgo2_slice_clear(void* ptr, int64_t len, int64_t elem_size) {
    if (!ptr || len <= 0 || elem_size <= 0) return;
    mem_zero(ptr, (uint32_t)(len * elem_size));
}

// --- Freestanding weak Go 1.27 internal/abi.Type & M22 Map runtime (GC-traced!) ---

typedef struct { void* fn; int64_t size; } llgo2_eq_sized_fv;
typedef struct { void* fn; const llgo2_abi_type* rt; } llgo2_rt_fv;

__attribute__((weak)) bool __llgo2_type_equal_str_fv(void* fv, const void* a, const void* b) {
    (void)fv;
    const llgo2_wasm_str* sa = (const llgo2_wasm_str*)a;
    const llgo2_wasm_str* sb = (const llgo2_wasm_str*)b;
    if (sa->len != sb->len) return false;
    if (sa->len <= 0 || sa->data == sb->data) return true;
    return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
}

__attribute__((weak)) bool __llgo2_type_equal_sized_fv(void* fv, const void* a, const void* b) {
    const llgo2_eq_sized_fv* f = (const llgo2_eq_sized_fv*)fv;
    if (!f || f->size <= 0) return true;
    return wasm_mem_eq(a, b, (uint32_t)f->size);
}

__attribute__((weak)) bool __llgo2_type_equal_rt_fv(void* fv, const void* a, const void* b) {
    const llgo2_rt_fv* f = (const llgo2_rt_fv*)fv;
    if (!f || !f->rt) return false;
    if ((f->rt->kind & 0x1Fu) == 24u) return __llgo2_type_equal_str_fv(fv, a, b);
    return wasm_mem_eq(a, b, (uint32_t)f->rt->size);
}

__attribute__((weak)) bool __llgo2_iface_eq(void* va, void* da, void* vb, void* db, int64_t a_empty, int64_t b_empty) {
    if (!va && !vb) return true;
    if (!va || !vb) return false;
    const llgo2_abi_type* ra = a_empty ? (const llgo2_abi_type*)va : ((const llgo2_abi_type* const*)va)[1];
    const llgo2_abi_type* rb = b_empty ? (const llgo2_abi_type*)vb : ((const llgo2_abi_type* const*)vb)[1];
    if (!ra || !rb) return ra == rb;
    if (ra != rb) {
        if (ra->hash32 != rb->hash32 || ra->kind != rb->kind || ra->size != rb->size) return false;
    }
    if (!ra->eq_fv) __builtin_trap();
    if ((ra->tflag & (1u << 5)) != 0) return da == db;
    if (!da || !db) return da == db;
    if (da == db) return true;
    if ((ra->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* sa = (const llgo2_wasm_str*)da;
        const llgo2_wasm_str* sb = (const llgo2_wasm_str*)db;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
    }
    typedef bool (*llgo2_wasm_eq_fn)(void*, const void*, const void*);
    llgo2_wasm_eq_fn fn = *(const llgo2_wasm_eq_fn*)ra->eq_fv;
    if (!fn) return false;
    return fn(ra->eq_fv, da, db);
}

__attribute__((weak)) bool __llgo2_iface_assert(const llgo2_abi_type* rt, void* data,
                                                const char** req_names, const int64_t* req_lens,
                                                int64_t num_req, llgo2_wasm_iface* out) {
    if (!rt) return false;
    if (num_req == 0) {
        out->vtable = (void*)rt;
        out->data = data;
        return true;
    }
    const void* methods = NULL;
    int64_t raw_nm = 0;
    for (int32_t i = 0; i < g_wasm_mr_len; i++) {
        if (g_wasm_mr[i].rt == (const void*)rt) {
            methods = g_wasm_mr[i].methods;
            raw_nm = g_wasm_mr[i].n;
            break;
        }
    }
    if (!methods || raw_nm == 0) {
        const llgo2_rtype_meta* meta = rtype_get_meta(rt);
        if (meta && meta->methods && meta->num_methods != 0) {
            methods = (const void*)meta->methods;
            raw_nm = meta->num_methods;
        }
    }
    if (!methods || raw_nm == 0) return false;
    int64_t nm = llgo2_rmethod_count(raw_nm);
    void** vt = (void**)__llgo2_alloc_gc((int64_t)((size_t)(num_req + 3) * sizeof(void*)), 0, 0);
    if (!vt) return false;
    vt[0] = NULL;
    vt[1] = (void*)rt;
    vt[2] = (void*)(uintptr_t)rt->hash32;
    for (int64_t i = 0; i < num_req; i++) {
        void* found = NULL;
        for (int64_t j = 0; j < nm; j++) {
            const char* rm_name = NULL;
            int64_t rm_len = 0;
            void* rm_fn = NULL;
            llgo2_rmethod_get(methods, raw_nm, j, &rm_name, &rm_len, &rm_fn, NULL);
            if (rm_len == req_lens[i] && rm_name &&
                wasm_mem_eq(rm_name, req_names[i], (uint32_t)req_lens[i])) {
                found = rm_fn;
                break;
            }
        }
        if (!found) return false;
        vt[i + 3] = found;
    }
    out->vtable = vt;
    out->data = data;
    return true;
}

__attribute__((weak)) bool __llgo2_iface_assert_cached(const llgo2_abi_type* rt, void* data,
                                                       const char** req_names, const int64_t* req_lens,
                                                       int64_t num_req, llgo2_wasm_iface* out, void** pic) {
    out->vtable = NULL;
    out->data = NULL;
    bool ok = __llgo2_iface_assert(rt, data, req_names, req_lens, num_req, out);
    if (pic && rt && (uintptr_t)rt > 1u) {
        void* val = ok ? out->vtable : (void*)(uintptr_t)1;
        for (int slot = 0; slot < 2; slot++) {
            if (pic[slot * 2] == (void*)rt) break;
            if (pic[slot * 2] == NULL) {
                pic[slot * 2] = (void*)rt;
                pic[slot * 2 + 1] = val;
                break;
            }
        }
    }
    return ok;
}

__attribute__((weak)) bool __llgo2_type_equal_eface_fv(void* fv, const void* a, const void* b) {
    (void)fv;
    if (a == b) return true;
    if (!a || !b) return false;
    const llgo2_wasm_iface* ia = (const llgo2_wasm_iface*)a;
    const llgo2_wasm_iface* ib = (const llgo2_wasm_iface*)b;
    if (ia->vtable != ib->vtable) return false;
    const llgo2_abi_type* rt = (const llgo2_abi_type*)ia->vtable;
    if (!rt) return true;
    const void* pa = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ia->data : ia->data;
    const void* pb = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ib->data : ib->data;
    if (pa == pb) return true;
    if ((rt->kind & 0x1Fu) == 24u) {
        return __llgo2_type_equal_str_fv(NULL, pa, pb);
    }
    return wasm_mem_eq(pa, pb, (uint32_t)rt->size);
}

static uint32_t wasm_fnv1a(const uint8_t* p, uint32_t n, uint32_t seed) {
    uint32_t h = 2166136261u ^ seed;
    for (uint32_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_mem_fv(void* fv, const void* key, llgo2_uword_t seed) {
    const llgo2_eq_sized_fv* f = (const llgo2_eq_sized_fv*)fv;
    if (!f || f->size <= 0 || !key) return seed;
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)key, (uint32_t)f->size, (uint32_t)seed);
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_eface_fv(void* fv, const void* key, llgo2_uword_t seed) {
    (void)fv;
    if (!key) return seed;
    const llgo2_wasm_iface* ef = (const llgo2_wasm_iface*)key;
    const llgo2_abi_type* rt = (const llgo2_abi_type*)ef->vtable;
    if (!rt) return seed;
    const void* dp = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ef->data : ef->data;
    if ((rt->kind & 0x1Fu) == 24u && dp) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)dp;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)(seed ^ rt->hash32));
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)dp, (uint32_t)rt->size, (uint32_t)(seed ^ rt->hash32));
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_fv(void* fv, const void* key, llgo2_uword_t seed) {
    const llgo2_rt_fv* f = (const llgo2_rt_fv*)fv;
    if (!f || !f->rt || !key) return seed;
    if ((f->rt->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)key;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)seed);
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)key, (uint32_t)f->rt->size, (uint32_t)seed);
}

typedef struct llgo2_wasm_map {
    uint64_t used;
    uint32_t cap;
    uint32_t occupied;
    uint32_t key_size;
    uint32_t val_size;
    uint8_t  key_is_str;
    uint8_t  key_has_ptr;
    uint8_t  val_has_ptr;
    uint8_t* keys;
    uint8_t* vals;
    uint8_t* states;
} llgo2_wasm_map;

typedef struct { llgo2_wasm_map* m; uint32_t idx; } llgo2_wasm_map_iter;
typedef struct { void* ptr; bool ok; } llgo2_map_access2_res;
typedef struct { void* k; void* v; } llgo2_map_iter_res;

static uint8_t g_wasm_zero_val[1024];

static uint32_t wasm_map_key_hash(const llgo2_wasm_map* m, const void* key) {
    if (m->key_is_str) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)key;
        return wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, 0u);
    }
    return wasm_fnv1a((const uint8_t*)key, m->key_size, 0u);
}

static bool wasm_map_key_eq(const llgo2_wasm_map* m, const void* a, const void* b) {
    if (m->key_is_str) {
        const llgo2_wasm_str* sa = (const llgo2_wasm_str*)a;
        const llgo2_wasm_str* sb = (const llgo2_wasm_str*)b;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
    }
    return wasm_mem_eq(a, b, m->key_size);
}

static void wasm_map_init_types(llgo2_wasm_map* m, const llgo2_abi_maptype* mt) {
    if (m->key_size != 0 || !mt) return;
    if (mt->key) {
        m->key_size = (uint32_t)mt->key->size;
        m->key_is_str = ((mt->key->kind & 0x1Fu) == 24u) ? 1u : 0u;
        m->key_has_ptr = (mt->key->ptrdata > 0 || m->key_is_str) ? 1u : 0u;
    }
    if (mt->elem) {
        m->val_size = (uint32_t)mt->elem->size;
        m->val_has_ptr = (mt->elem->ptrdata > 0) ? 1u : 0u;
    }
}

static void wasm_map_rehash(llgo2_wasm_map* m, uint32_t new_cap) {
    if (new_cap < 16u) new_cap = 16u;
    uint32_t p2 = 16u;
    while (p2 < new_cap) p2 <<= 1u;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    int64_t kbytes = (int64_t)(p2 * ks);
    int64_t vbytes = (int64_t)(p2 * vs);

    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 7u);
    rf.slots[0] = m;
    rf.slots[1] = m->keys;
    rf.slots[2] = m->vals;
    rf.slots[3] = m->states;

    uint8_t* nkeys = (uint8_t*)__llgo2_alloc_gc(kbytes, m->key_has_ptr ? kbytes : 0, m->key_has_ptr ? ~0ULL : 0ULL);
    rf.slots[4] = nkeys;
    uint8_t* nvals = (uint8_t*)__llgo2_alloc_gc(vbytes, m->val_has_ptr ? vbytes : 0, m->val_has_ptr ? ~0ULL : 0ULL);
    rf.slots[5] = nvals;
    uint8_t* nstates = (uint8_t*)__llgo2_alloc_gc((int64_t)p2, 0, 0);
    rf.slots[6] = nstates;

    uint32_t old_cap = m->cap;
    uint8_t* okeys = m->keys;
    uint8_t* ovals = m->vals;
    uint8_t* ostates = m->states;

    m->cap = p2;
    m->keys = nkeys;
    m->vals = nvals;
    m->states = nstates;
    m->used = 0;
    m->occupied = 0;

    uint32_t mask = p2 - 1u;
    for (uint32_t i = 0; i < old_cap; i++) {
        if (ostates[i] != 1u) continue;
        const uint8_t* ok = okeys + i * ks;
        uint32_t slot = wasm_map_key_hash(m, ok) & mask;
        while (nstates[slot] == 1u) slot = (slot + 1u) & mask;
        nstates[slot] = 1u;
        if (m->key_size > 0) mem_copy(nkeys + slot * ks, ok, m->key_size);
        if (m->val_size > 0) mem_copy(nvals + slot * vs, ovals + i * vs, m->val_size);
        m->used++;
        m->occupied++;
    }
    rt_root_pop(&rf);
}

static void* wasm_map_lookup_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key, bool* found) {
    *found = false;
    if (!m || m->used == 0 || m->cap == 0) return &g_wasm_zero_val[0];
    wasm_map_init_types(m, mt);
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) return &g_wasm_zero_val[0];
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            *found = true;
            return m->val_size > 0 ? (void*)(m->vals + slot * vs) : (void*)&__llgo2_zerobase;
        }
        slot = (slot + 1u) & mask;
    }
    return &g_wasm_zero_val[0];
}

static void* wasm_map_assign_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key) {
    if (!m) __builtin_trap();
    wasm_map_init_types(m, mt);
    if (m->cap == 0 || (m->occupied + 1u) * 10u >= m->cap * 7u) {
        llgo2_rt_root_frame8 rf;
        rt_root_push(&rf, 3u);
        rf.slots[0] = m;
        rf.slots[1] = (void*)key;
        if (m->key_is_str && key) rf.slots[2] = (void*)((const llgo2_wasm_str*)key)->data;
        uint32_t next_cap = m->cap == 0 ? 16u : (m->used * 2u >= m->cap ? m->cap * 2u : m->cap);
        wasm_map_rehash(m, next_cap);
        rt_root_pop(&rf);
    }
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    int32_t first_tomb = -1;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) {
            uint32_t dst = (first_tomb >= 0) ? (uint32_t)first_tomb : slot;
            if (m->states[dst] == 0u) m->occupied++;
            m->states[dst] = 1u;
            if (m->key_size > 0) mem_copy(m->keys + dst * ks, key, m->key_size);
            if (m->val_size > 0) mem_zero(m->vals + dst * vs, m->val_size);
            m->used++;
            return m->val_size > 0 ? (void*)(m->vals + dst * vs) : (void*)&__llgo2_zerobase;
        }
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            if (m->key_is_str && m->key_size > 0) mem_copy(m->keys + slot * ks, key, m->key_size);
            return m->val_size > 0 ? (void*)(m->vals + slot * vs) : (void*)&__llgo2_zerobase;
        }
        if (st == 2u && first_tomb < 0) first_tomb = (int32_t)slot;
        slot = (slot + 1u) & mask;
    }
    __builtin_trap();
}

static void wasm_map_delete_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key) {
    if (!m || m->used == 0 || m->cap == 0) return;
    wasm_map_init_types(m, mt);
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) return;
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            m->states[slot] = 2u;
            if (m->key_size > 0) mem_zero(m->keys + slot * ks, m->key_size);
            if (m->val_size > 0) mem_zero(m->vals + slot * vs, m->val_size);
            m->used--;
            return;
        }
        slot = (slot + 1u) & mask;
    }
}

static llgo2_wasm_map* wasm_map_alloc(void) {
    return (llgo2_wasm_map*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_wasm_map), (int64_t)sizeof(llgo2_wasm_map), ~0ULL);
}

__attribute__((weak)) void* wasm_makemap_small(void) __asm__("runtime.makemap_small");
__attribute__((weak)) void* wasm_makemap_small(void) { return wasm_map_alloc(); }

__attribute__((weak)) void* wasm_makemap64(const llgo2_abi_maptype* mt, int64_t hint, void* mraw) __asm__("runtime.makemap64");
__attribute__((weak)) void* wasm_makemap64(const llgo2_abi_maptype* mt, int64_t hint, void* mraw) {
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 1u);
    llgo2_wasm_map* m = mraw ? (llgo2_wasm_map*)mraw : wasm_map_alloc();
    rf.slots[0] = m;
    wasm_map_init_types(m, mt);
    if (hint > 0) {
        uint32_t cap = (uint32_t)(hint * 2);
        if (cap < 16u) cap = 16u;
        wasm_map_rehash(m, cap);
    }
    rt_root_pop(&rf);
    return m;
}

__attribute__((weak)) void* wasm_makemap_stack(const llgo2_abi_maptype* mt, int64_t hint, void* mraw, void* grp) __asm__("runtime.makemap_stack");
__attribute__((weak)) void* wasm_makemap_stack(const llgo2_abi_maptype* mt, int64_t hint, void* mraw, void* grp) {
    (void)mraw;
    (void)grp;
    return wasm_makemap64(mt, hint, NULL);
}

__attribute__((weak)) void* wasm_mapaccess1(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapaccess1");
__attribute__((weak)) void* wasm_mapaccess1(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapaccess2");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapaccess1_fast32");
__attribute__((weak)) void* wasm_mapaccess1_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapaccess2_fast32");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapaccess1_fast64");
__attribute__((weak)) void* wasm_mapaccess1_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapaccess2_fast64");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapaccess1_faststr");
__attribute__((weak)) void* wasm_mapaccess1_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &s, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapaccess2_faststr");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &s, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapassign(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapassign");
__attribute__((weak)) void* wasm_mapassign(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    return wasm_map_assign_slot(m, mt, key);
}

__attribute__((weak)) void* wasm_mapassign_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapassign_fast32");
__attribute__((weak)) void* wasm_mapassign_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast32ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) __asm__("runtime.mapassign_fast32ptr");
__attribute__((weak)) void* wasm_mapassign_fast32ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapassign_fast64");
__attribute__((weak)) void* wasm_mapassign_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast64ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) __asm__("runtime.mapassign_fast64ptr");
__attribute__((weak)) void* wasm_mapassign_fast64ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapassign_faststr");
__attribute__((weak)) void* wasm_mapassign_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    return wasm_map_assign_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapdelete");
__attribute__((weak)) void wasm_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    wasm_map_delete_slot(m, mt, key);
}

__attribute__((weak)) void wasm_mapdelete_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapdelete_fast32");
__attribute__((weak)) void wasm_mapdelete_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    wasm_map_delete_slot(m, mt, &key);
}

__attribute__((weak)) void wasm_mapdelete_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapdelete_fast64");
__attribute__((weak)) void wasm_mapdelete_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    wasm_map_delete_slot(m, mt, &key);
}

__attribute__((weak)) void wasm_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapdelete_faststr");
__attribute__((weak)) void wasm_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    wasm_map_delete_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("runtime.mapclear");
__attribute__((weak)) void wasm_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    (void)mt;
    if (!m || m->cap == 0) return;
    mem_zero(m->states, m->cap);
    m->used = 0;
    m->occupied = 0;
}

__attribute__((weak)) void* wasm_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("runtime.llgo2MapIterInit");
__attribute__((weak)) void* wasm_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    llgo2_wasm_map_iter* it = (llgo2_wasm_map_iter*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_wasm_map_iter), (int64_t)sizeof(void*), 1ULL);
    if (m) wasm_map_init_types(m, mt);
    it->m = m;
    it->idx = 0;
    return it;
}

__attribute__((weak)) llgo2_map_iter_res wasm_mapiternext(llgo2_wasm_map_iter* it) __asm__("runtime.llgo2MapIterNext");
__attribute__((weak)) llgo2_map_iter_res wasm_mapiternext(llgo2_wasm_map_iter* it) {
    llgo2_map_iter_res r = { (void*)0, (void*)0 };
    if (!it || !it->m || it->m->cap == 0) return r;
    llgo2_wasm_map* m = it->m;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    while (it->idx < m->cap) {
        uint32_t i = it->idx++;
        if (m->states[i] == 1u) {
            r.k = m->key_size > 0 ? (void*)(m->keys + i * ks) : (void*)&__llgo2_zerobase;
            r.v = m->val_size > 0 ? (void*)(m->vals + i * vs) : (void*)&__llgo2_zerobase;
            return r;
        }
    }
    return r;
}

__attribute__((weak)) uint8_t wasm_runtime_zero_val[1024] __asm__("runtime.zeroVal");

typedef struct {
    void*           key;
    void*           elem;
    const void*     typ;
    llgo2_wasm_map* m;
    uint32_t        idx;
} llgo2_wasm_reflect_map_iter;

__attribute__((weak)) llgo2_word_t wasm_reflect_maplen(llgo2_wasm_map* m) __asm__("reflect.maplen");
__attribute__((weak)) llgo2_word_t wasm_reflect_maplen(llgo2_wasm_map* m) {
    return m ? (llgo2_word_t)m->used : 0;
}

__attribute__((weak)) llgo2_word_t wasm_reflectlite_maplen(llgo2_wasm_map* m) __asm__("internal/reflectlite.maplen");
__attribute__((weak)) llgo2_word_t wasm_reflectlite_maplen(llgo2_wasm_map* m) {
    return m ? (llgo2_word_t)m->used : 0;
}

__attribute__((weak)) void* wasm_reflect_makemap(const llgo2_abi_maptype* mt, llgo2_word_t cap) __asm__("reflect.makemap");
__attribute__((weak)) void* wasm_reflect_makemap(const llgo2_abi_maptype* mt, llgo2_word_t cap) {
    return wasm_makemap64(mt, (int64_t)cap, NULL);
}

__attribute__((weak)) void* wasm_reflect_mapaccess(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("reflect.mapaccess");
__attribute__((weak)) void* wasm_reflect_mapaccess(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    bool ok = false;
    void* p = wasm_map_lookup_slot(m, mt, key, &ok);
    return ok ? p : NULL;
}

__attribute__((weak)) void* wasm_reflect_mapaccess_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("reflect.mapaccess_faststr");
__attribute__((weak)) void* wasm_reflect_mapaccess_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    bool ok = false;
    void* p = wasm_map_lookup_slot(m, mt, &s, &ok);
    return ok ? p : NULL;
}

__attribute__((weak)) void wasm_reflect_mapassign0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key, const void* elem) __asm__("reflect.mapassign0");
__attribute__((weak)) void wasm_reflect_mapassign0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key, const void* elem) {
    void* p = wasm_map_assign_slot(m, mt, key);
    if (p && elem && mt && mt->elem && mt->elem->size > 0) {
        mem_copy(p, elem, (uint32_t)mt->elem->size);
    }
}

__attribute__((weak)) void wasm_reflect_mapassign_faststr0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len, const void* elem) __asm__("reflect.mapassign_faststr0");
__attribute__((weak)) void wasm_reflect_mapassign_faststr0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len, const void* elem) {
    llgo2_wasm_str s = { data, len };
    void* p = wasm_map_assign_slot(m, mt, &s);
    if (p && elem && mt && mt->elem && mt->elem->size > 0) {
        mem_copy(p, elem, (uint32_t)mt->elem->size);
    }
}

__attribute__((weak)) void wasm_reflect_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("reflect.mapdelete");
__attribute__((weak)) void wasm_reflect_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    wasm_map_delete_slot(m, mt, key);
}

__attribute__((weak)) void wasm_reflect_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("reflect.mapdelete_faststr");
__attribute__((weak)) void wasm_reflect_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    wasm_map_delete_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_reflect_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("reflect.mapclear");
__attribute__((weak)) void wasm_reflect_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    wasm_mapclear(mt, m);
}

__attribute__((weak)) llgo2_wasm_iface wasm_maps_clone(llgo2_wasm_iface in) __asm__("maps.clone");
__attribute__((weak)) llgo2_wasm_iface wasm_maps_clone(llgo2_wasm_iface in) {
    if (!in.data) return in;
    const llgo2_wasm_map* src = (const llgo2_wasm_map*)in.data;
    llgo2_wasm_map* dst = wasm_map_alloc();
    dst->key_size = src->key_size;
    dst->val_size = src->val_size;
    dst->key_is_str = src->key_is_str;
    dst->key_has_ptr = src->key_has_ptr;
    dst->val_has_ptr = src->val_has_ptr;
    if (src->cap > 0 && src->used > 0) {
        wasm_map_rehash(dst, src->cap);
        uint32_t ks = src->key_size > 0 ? src->key_size : 1u;
        uint32_t vs = src->val_size > 0 ? src->val_size : 1u;
        for (uint32_t i = 0; i < src->cap; i++) {
            if (src->states[i] == 1u) {
                void* vp = wasm_map_assign_slot(dst, NULL, src->keys + i * ks);
                if (vp && src->val_size > 0) {
                    mem_copy(vp, src->vals + i * vs, src->val_size);
                }
            }
        }
    }
    llgo2_wasm_iface out = { in.vtable, dst };
    return out;
}

__attribute__((weak)) void wasm_reflect_mapiternext(llgo2_wasm_reflect_map_iter* it) __asm__("reflect.mapiternext");
__attribute__((weak)) void wasm_reflect_mapiternext(llgo2_wasm_reflect_map_iter* it) {
    if (!it) return;
    it->key = NULL;
    it->elem = NULL;
    if (!it->m || it->m->cap == 0) return;
    llgo2_wasm_map* m = it->m;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    while (it->idx < m->cap) {
        uint32_t i = it->idx++;
        if (m->states[i] == 1u) {
            it->key = m->key_size > 0 ? (void*)(m->keys + i * ks) : (void*)&__llgo2_zerobase;
            it->elem = m->val_size > 0 ? (void*)(m->vals + i * vs) : (void*)&__llgo2_zerobase;
            return;
        }
    }
}

__attribute__((weak)) void wasm_reflect_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, llgo2_wasm_reflect_map_iter* it) __asm__("reflect.mapiterinit");
__attribute__((weak)) void wasm_reflect_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, llgo2_wasm_reflect_map_iter* it) {
    if (!it) return;
    if (m) wasm_map_init_types(m, mt);
    it->key = NULL;
    it->elem = NULL;
    it->typ = mt;
    it->m = m;
    it->idx = 0;
    wasm_reflect_mapiternext(it);
}

__attribute__((weak)) bool __llgo2_chan_try_send_nb(void* chp, void* val_ptr) {
    return __llgo2_chan_try_send(chp, val_ptr);
}

__attribute__((weak)) bool __llgo2_chan_try_recv_nb(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    return __llgo2_chan_try_recv(chp, out_val_ptr, out_ok_ptr);
}

__attribute__((weak)) void __llgo2_register_reflect_hooks(void* a, void* b) {
    (void)a; (void)b;
}

__attribute__((weak)) llgo2_uword_t wasm_reflect_typehash(const llgo2_abi_type* t, const void* p, llgo2_uword_t h) __asm__("reflect.typehash");
__attribute__((weak)) llgo2_uword_t wasm_reflect_typehash(const llgo2_abi_type* t, const void* p, llgo2_uword_t h) {
    if (!t || !p || t->size == 0) return h;
    if ((t->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)p;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)h);
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)p, (uint32_t)t->size, (uint32_t)h);
}

__attribute__((weak)) void wasm_reflect_makeFuncStub(void) __asm__("reflect.makeFuncStub");
__attribute__((weak)) void wasm_reflect_makeFuncStub(void) {}

__attribute__((weak)) void wasm_reflect_methodValueCall(void) __asm__("reflect.methodValueCall");
__attribute__((weak)) void wasm_reflect_methodValueCall(void) {}

__attribute__((weak)) void wasm_runtime_reflectcall(void* t, void* fn, void* args, uint32_t framesize, uint32_t retoffset, uint32_t regsize, void* regargs) __asm__("runtime.reflectcall");
__attribute__((weak)) void wasm_runtime_reflectcall(void* t, void* fn, void* args, uint32_t framesize, uint32_t retoffset, uint32_t regsize, void* regargs) {
    (void)t; (void)fn; (void)args; (void)framesize; (void)retoffset; (void)regsize; (void)regargs;
}

// ============================================================================
// Weak Freestanding C Standard Library Shims (WASI / Embedded C-FFI Support)
// Marked __attribute__((weak)) so any real libc (wasi-libc / newlib) overrides
// them seamlessly, and --gc-sections strips them completely when unused (0 B).
// ============================================================================
#if !(defined(__wasm__) && defined(LLGO2_EMSCRIPTEN) && LLGO2_EMSCRIPTEN)

typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
    int    to_console;
} llgo2_fmt_sink;

static void fmt_sink_putc(llgo2_fmt_sink* s, char ch) {
    if (s->to_console) {
        rt_console_write(&ch, 1u);
        s->len++;
        return;
    }
    if (s->buf && s->cap > 0u && s->len + 1u < s->cap) {
        s->buf[s->len] = ch;
    }
    s->len++;
}

static void fmt_sink_write(llgo2_fmt_sink* s, const char* p, size_t n) {
    if (s->to_console) {
        if (n > 0u) rt_console_write(p, (uint32_t)n);
        s->len += n;
        return;
    }
    for (size_t i = 0; i < n; i++) {
        fmt_sink_putc(s, p[i]);
    }
}

static void fmt_sink_uint(llgo2_fmt_sink* s, uint64_t v, unsigned base, int upper, int width, char pad) {
    char tmp[32];
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int n = 0;
    if (v == 0u) {
        tmp[n++] = '0';
    } else {
        while (v > 0u && n < (int)sizeof(tmp)) {
            tmp[n++] = digits[v % base];
            v /= base;
        }
    }
    for (int i = n; i < width; i++) fmt_sink_putc(s, pad);
    for (int i = n - 1; i >= 0; i--) fmt_sink_putc(s, tmp[i]);
}

static int llgo2_vformat_sink(llgo2_fmt_sink* s, const char* fmt, va_list ap) {
    if (!fmt) return 0;
    for (const char* p = fmt; *p; p++) {
        if (*p != '%') {
            fmt_sink_putc(s, *p);
            continue;
        }
        p++;
        if (*p == '\0') break;
        if (*p == '%') {
            fmt_sink_putc(s, '%');
            continue;
        }
        char pad = ' ';
        int width = 0;
        if (*p == '0') { pad = '0'; p++; }
        while (*p >= '0' && *p <= '9') {
            width = width * 10 + (*p - '0');
            p++;
        }
        if (*p == '.') {
            p++;
            while (*p >= '0' && *p <= '9') p++;
        }
        int len_mod = 0; // 1 = l, 2 = ll, 3 = z
        if (*p == 'l') {
            len_mod = 1; p++;
            if (*p == 'l') { len_mod = 2; p++; }
        } else if (*p == 'z') {
            len_mod = 3; p++;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        }
        switch (*p) {
        case 'd':
        case 'i': {
            int64_t val = 0;
            if (len_mod == 2) val = (int64_t)va_arg(ap, long long);
            else if (len_mod == 1) val = (int64_t)va_arg(ap, long);
            else if (len_mod == 3) val = (int64_t)va_arg(ap, ptrdiff_t);
            else val = (int64_t)va_arg(ap, int);
            uint64_t uv = 0;
            if (val < 0) {
                fmt_sink_putc(s, '-');
                uv = (uint64_t)(-(val + 1)) + 1ULL;
                if (width > 0) width--;
            } else {
                uv = (uint64_t)val;
            }
            fmt_sink_uint(s, uv, 10u, 0, width, pad);
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        case 'o': {
            uint64_t uv = 0;
            if (len_mod == 2) uv = (uint64_t)va_arg(ap, unsigned long long);
            else if (len_mod == 1) uv = (uint64_t)va_arg(ap, unsigned long);
            else if (len_mod == 3) uv = (uint64_t)va_arg(ap, size_t);
            else uv = (uint64_t)va_arg(ap, unsigned int);
            unsigned base = (*p == 'o') ? 8u : ((*p == 'u') ? 10u : 16u);
            fmt_sink_uint(s, uv, base, (*p == 'X'), width, pad);
            break;
        }
        case 'p': {
            uintptr_t pv = (uintptr_t)va_arg(ap, void*);
            fmt_sink_write(s, "0x", 2u);
            fmt_sink_uint(s, (uint64_t)pv, 16u, 0, 0, '0');
            break;
        }
        case 's': {
            const char* str = va_arg(ap, const char*);
            if (!str) str = "(null)";
            size_t n = 0;
            while (str[n]) n++;
            fmt_sink_write(s, str, n);
            break;
        }
        case 'c': {
            char ch = (char)va_arg(ap, int);
            fmt_sink_putc(s, ch);
            break;
        }
        case 'f':
        case 'g':
        case 'e': {
            double dv = va_arg(ap, double);
            if (dv < 0.0) { fmt_sink_putc(s, '-'); dv = -dv; }
            uint64_t ip = (uint64_t)dv;
            double frac = dv - (double)ip;
            fmt_sink_uint(s, ip, 10u, 0, 0, '0');
            fmt_sink_putc(s, '.');
            uint64_t fp = (uint64_t)(frac * 1000000.0 + 0.5);
            if (fp >= 1000000u) fp = 999999u;
            fmt_sink_uint(s, fp, 10u, 0, 6, '0');
            break;
        }
        default:
            fmt_sink_putc(s, '%');
            fmt_sink_putc(s, *p);
            break;
        }
    }
    if (!s->to_console && s->buf && s->cap > 0u) {
        size_t term = s->len < s->cap ? s->len : (s->cap - 1u);
        s->buf[term] = '\0';
    }
    return (int)s->len;
}

__attribute__((weak)) int vprintf(const char* fmt, va_list ap) {
    llgo2_fmt_sink s = { (char*)0, 0u, 0u, 1 };
    return llgo2_vformat_sink(&s, fmt, ap);
}

__attribute__((weak)) int printf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((weak)) int fprintf(void* stream, const char* fmt, ...) {
    (void)stream;
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((weak)) int vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap) {
    llgo2_fmt_sink s = { buf, cap, 0u, 0 };
    return llgo2_vformat_sink(&s, fmt, ap);
}

__attribute__((weak)) int snprintf(char* buf, size_t cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((weak)) int putchar(int c) {
    char ch = (char)c;
    rt_console_write(&ch, 1u);
    return (unsigned char)ch;
}

__attribute__((weak)) int puts(const char* s) {
    if (!s) s = "(null)";
    size_t n = 0;
    while (s[n]) n++;
    if (n > 0u) rt_console_write(s, (uint32_t)n);
    char nl = '\n';
    rt_console_write(&nl, 1u);
    return (int)(n + 1u);
}

__attribute__((weak)) size_t strlen(const char* s) {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) n++;
    return n;
}

__attribute__((weak)) int strcmp(const char* a, const char* b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__attribute__((weak)) int strncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    return 0;
}

__attribute__((weak)) void* malloc(size_t size) {
    if (size == 0u) size = 1u;
    return __llgo2_alloc((int64_t)size);
}

__attribute__((weak)) void* calloc(size_t nmemb, size_t size) {
    size_t total = nmemb * size;
    if (total == 0u) total = 1u;
    return __llgo2_alloc((int64_t)total);
}

__attribute__((weak)) void* realloc(void* ptr, size_t size) {
    if (!ptr) return malloc(size);
    if (size == 0u) return (void*)0;
    void* nptr = __llgo2_alloc((int64_t)size);
    if (nptr) mem_copy(nptr, ptr, size);
    return nptr;
}

__attribute__((weak)) void free(void* ptr) {
    (void)ptr;
}

__attribute__((weak)) void exit(int status) {
#if (defined(__wasm__) && defined(LLGO2_WASI) && LLGO2_WASI) || (defined(__wasm__) && defined(LLGO2_GOJS) && LLGO2_GOJS)
    __llgo2_exit((int32_t)status);
#else
    (void)status;
#endif
    for (;;) {
        __builtin_trap();
    }
}

#endif // !LLGO2_EMSCRIPTEN
