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

