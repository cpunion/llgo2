// Core runtime globals, Per-M TLS state, and lightweight primitives.
// Kept minimal so small programs link without pulling in optional subsystems
// (map, netpoll, reflectcall, synctest, pclntab) from libllgo2_rt.a.

#if defined(LLGO2_ASAN) && LLGO2_ASAN
// Disable LeakSanitizer by default under -asan: Go runtime arenas and pooled
// dstack chunks are intentionally retained until process exit.
LLGO2_VIS_DEFAULT const char* __asan_default_options(void) {
    return "detect_leaks=0";
}
#endif

#if defined(_WIN32)
#include <fcntl.h>
#include <math.h>
#if defined(__MINGW32__)
// LLVM emits `_fltused` and `__chkstk` on x86_64-pc-windows-msvc objects;
// MinGW UCRT does not export those MSVC CRT symbols, so provide them here
// for windows/amd64 clang64 links.
int _fltused = 1;
#if defined(__x86_64__)
__asm__(
    ".text\n"
    ".globl __chkstk\n"
    ".def __chkstk; .scl 2; .type 32; .endef\n"
    "__chkstk:\n"
    "  pushq %rcx\n"
    "  pushq %rax\n"
    "  cmpq $0x1000, %rax\n"
    "  leaq 24(%rsp), %rcx\n"
    "  jb 2f\n"
    "1:\n"
    "  subq $0x1000, %rcx\n"
    "  orq $0, (%rcx)\n"
    "  subq $0x1000, %rax\n"
    "  cmpq $0x1000, %rax\n"
    "  ja 1b\n"
    "2:\n"
    "  subq %rax, %rcx\n"
    "  orq $0, (%rcx)\n"
    "  popq %rax\n"
    "  popq %rcx\n"
    "  retq\n"
);
#endif
#endif
// Windows UCRT does not export C23 roundevenf/roundeven (referenced by LLVM
// lowering of simd/archsimd Float32x*.Round / Float64x*.Round).
__attribute__((weak)) float roundevenf(float x) {
    if (!isfinite(x)) return x;
    float ax = fabsf(x);
    if (ax >= 8388608.0f) return x;
    float t = truncf(ax);
    float d = ax - t;
    if (d > 0.5f || (d == 0.5f && fmodf(t, 2.0f) != 0.0f)) {
        t += 1.0f;
    }
    return copysignf(t, x);
}
__attribute__((weak)) double roundeven(double x) {
    if (!isfinite(x)) return x;
    double ax = fabs(x);
    if (ax >= 4503599627370496.0) return x;
    double t = trunc(ax);
    double d = ax - t;
    if (d > 0.5 || (d == 0.5 && fmod(t, 2.0) != 0.0)) {
        t += 1.0;
    }
    return copysign(t, x);
}
#endif

// Cooperative preemption, write-barrier, and GC STW flags.
// Keep all three read-mostly flags together on their own 128-byte cache line (matching
// Apple Silicon L1/L2 line size and covering 64-byte x86_64/ARM64 lines), isolated
// from frequently-mutated counters like g_detached_m_count / __llgo2_sysmon_tick_count
// / g_idle_p_count so cross-core atomic updates never bounce hot loop or WB checks.
_Alignas(128) _Atomic int32_t __llgo2_preempt_flag = 0;
_Atomic uint32_t __llgo2_wb_enabled = 0;
_Atomic uint32_t __llgo2_gc_stw_active = 0;

// Static read-only tables for zero-allocation interface boxing (bool, uint8,
// small integers 0..255, and compile-time zero values <= 64 bytes).
const uint64_t __llgo2_staticuint64s[256] = LLGO2_STATIC_UINT64S_INIT;
const uint64_t __llgo2_zero_val64[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Alignas(128) _Atomic int64_t __llgo2_cwrap_count = 0;
_Atomic int64_t __llgo2_in_c_count = 0;
_Atomic int64_t __llgo2_sysmon_tick_count = 0;

LLGO2_RT_DEF _Atomic int64_t  g_detached_m_count = 0;
LLGO2_RT_DEF _Atomic int64_t  g_gc_parked_threads = 0;
LLGO2_RT_DEF _Atomic uint32_t g_gc_active_atomic = 0;
LLGO2_RT_DEF int64_t          g_gomaxprocs = 1;
LLGO2_RT_DEF _Atomic uint32_t g_pin_use_locks = 0;

llgo2_m_state __llgo2_m0_state;
llgo2_m_state* __llgo2_m_states_extra = NULL;
LLGO2_RT_DEF _Atomic int32_t  g_m_states_hi = 1;
LLGO2_RT_DEF _Atomic uint32_t g_m_states_spin = 0;
LLGO2_TLS llgo2_m_state* __llgo2_tls_m_state = &__llgo2_m0_state;

LLGO2_RT_DEF _Atomic uint64_t g_llgo2_total_mallocs = 0;
LLGO2_RT_DEF _Atomic uint64_t g_llgo2_total_alloc_bytes = 0;
LLGO2_TLS void*                 __llgo2_tls_mc = NULL;
LLGO2_TLS llgo2_tls_state       __llgo2_tls = { .cur_m = &__llgo2_m0_state };
LLGO2_RT_DEF int64_t*         g_mprof_rate_ptr = NULL;
LLGO2_RT_DEF LLGO2_TLS uint8_t tls_in_mprof = 0;
LLGO2_RT_DEF int64_t          (*g_mprof_next_sample_fn)(int64_t rate) = NULL;
LLGO2_RT_DEF uint32_t         (*g_mprof_record_alloc_fn)(int64_t prof_sz) = NULL;
LLGO2_RT_DEF void             (*g_mprof_record_free_stw_fn)(uint32_t bid) = NULL;

// Shared scheduler / synctest / coroutine state (zero-initialized BSS so
// small single-threaded programs never pull rt_coro_sched.o from rt.a).
LLGO2_RT_DEF _Atomic int32_t g_synctest_active = 0;
LLGO2_RT_DEF LLGO2_TLS llgo2_synctest_bubble* tls_cur_bubble = NULL;
LLGO2_RT_DEF LLGO2_TLS int32_t tls_spawn_system = 0;
LLGO2_RT_DEF LLGO2_TLS llgo2_coro* tls_cur_coro = NULL;
LLGO2_RT_DEF _Atomic int64_t g_total_coros = 0;
LLGO2_RT_DEF _Atomic bool    g_sched_done = false;
LLGO2_RT_DEF bool            g_multi_core = false;
LLGO2_RT_DEF llgo2_coro_chunk* g_coro_chunks = NULL;
LLGO2_RT_DEF llgo2_fast_mutex  g_coro_pool_mu = { 0 };
LLGO2_RT_DEF _Atomic bool g_main_is_coro = false;

LLGO2_RT_DEF llgo2_p*         g_ps = NULL;
LLGO2_RT_DEF llgo2_coro       g_main_coro;
LLGO2_RT_DEF _Atomic uint32_t g_gmp_active = 0;
LLGO2_RT_DEF _Atomic uint8_t  g_legacy_select_ever_used = 0;
LLGO2_RT_DEF _Atomic int64_t  __llgo2_pprof_block_rate = 0;
LLGO2_RT_DEF _Atomic int32_t  __llgo2_pprof_mutex_rate = 0;
LLGO2_RT_DEF _Atomic uint64_t __llgo2_pprof_thread_creates = 0;
LLGO2_RT_DEF int64_t (*volatile __llgo2_pprof_backtrace_fn)(uintptr_t* buf, int64_t cap) = NULL;
LLGO2_RT_DEF void    (*volatile __llgo2_pprof_block_stk_fn)(int64_t cycles, const uintptr_t* stk, int32_t nstk) = NULL;
LLGO2_RT_DEF void    (*volatile __llgo2_pprof_mutex_stk_fn)(int64_t cycles, const uintptr_t* stk, int32_t nstk) = NULL;
LLGO2_RT_DEF void    (*volatile __llgo2_pprof_thread_fn)(void) = NULL;
LLGO2_RT_DEF void* __llgo2_cgo_traceback_fn = NULL;
LLGO2_RT_DEF void* __llgo2_cgo_context_fn = NULL;
LLGO2_RT_DEF void* __llgo2_cgo_symbolizer_fn = NULL;
volatile int32_t __llgo2_c_fence_enabled = 0;
volatile uint32_t __llgo2_c_fence_safe_token = 1u;
LLGO2_RT_DEF void* __llgo2_cgo_cb_tramp_fv = NULL;
LLGO2_RT_DEF void (*__llgo2_c_fence_longjmp_fn)(void* jb) = NULL;
LLGO2_RT_DEF void (*__llgo2_c_fence_call_fn)(void (*tramp)(void*), void* args) = NULL;
LLGO2_RT_DEF int32_t (*__llgo2_c_fence_probe_target_fn)(void* target_fn) = NULL;
LLGO2_RT_DEF uintptr_t __llgo2_sigpanic_trampoline_pc = 0;
LLGO2_RT_DEF _Atomic uintptr_t g_gc_stw_owner_tls = 0;

int32_t __llgo2_c_fence_check_site(uint32_t* site, void* target_fn) {
    if (!site) return 0;
    uint32_t tok = __atomic_load_n(&__llgo2_c_fence_safe_token, __ATOMIC_ACQUIRE);
    uint32_t st = __atomic_load_n(site, __ATOMIC_RELAXED);
    if (__builtin_expect(st == tok, 1)) return 0;
    if (st == tok + 1u) return 1;
    int32_t (*probe)(void*) = __llgo2_c_fence_probe_target_fn;
    if (__builtin_expect(probe == NULL, 1)) {
        __atomic_store_n(site, tok, __ATOMIC_RELEASE);
        return 0;
    }
    int32_t need = probe(target_fn);
    __atomic_store_n(site, need ? (tok + 1u) : tok, __ATOMIC_RELEASE);
    return need;
}

int32_t __llgo2_c_fence_probe_addr(void* target_fn) {
    int32_t (*probe)(void*) = __llgo2_c_fence_probe_target_fn;
    return probe ? probe(target_fn) : 0;
}

void __llgo2_c_fence_call(void (*tramp)(void*), void* args) {
    if (!tramp) return;
    if (__builtin_expect(__llgo2_c_fence_call_fn != NULL, 1)) {
        __llgo2_c_fence_call_fn(tramp, args);
    } else {
        tramp(args);
    }
}

void __llgo2_set_cgo_cb_tramp(void* fv) {
    __llgo2_cgo_cb_tramp_fv = fv;
}

void __llgo2_call_cgo_exp(void* fn, void* a) {
    if (fn) {
        ((void (*)(void*))fn)(a);
    }
}

LLGO2_GC_MOST_CC void __llgo2_gc_safepoint(void) {
#if LLGO2_HAS_PTHREAD
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
    }
#endif
}

LLGO2_RT_DEF LLGO2_COLD_SIZE LLGO2_GC_MOST_CC void llgo2_gc_wait_stw_done(void) {
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_owner_tls, memory_order_relaxed) == (uintptr_t)&__llgo2_tls, 0)) {
        return;
    }
    LLGO2_TSAN_RELEASE(&g_gc_stw_active);
    llgo2_m_state* m = __llgo2_cur_m();
    llgo2_m_enter_gc_idle(m);
    while (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
        llgo2_futex_wait(&g_gc_stw_active, 1u);
    }
    if (m) {
        uint32_t prev = atomic_fetch_sub_explicit(&m->gc_idle, 1u, memory_order_seq_cst);
        if (prev == 1u) {
            while (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_seq_cst) != 0u, 0)) {
                llgo2_m_enter_gc_idle(m);
                while (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
                    llgo2_futex_wait(&g_gc_stw_active, 1u);
                }
                atomic_fetch_sub_explicit(&m->gc_idle, 1u, memory_order_seq_cst);
            }
        }
    }
    LLGO2_TSAN_ACQUIRE(&g_gc_stw_active);
}

// Unified TLS accessor + precise shadow-stack push/pop/top/restore helpers.
// Because Stage 3B pure M:N stackless frames NEVER migrate OS threads mid-frame,
// returning `&__llgo2_tls.gc_frame` lets callers emit 1 inline store for gc_pop
// (eliminating 100% of __llgo2_gc_pop calls and 50% of macOS _tlv_get_addr calls!).
LLGO2_GC_CC
llgo2_tls_state* __llgo2_tls_ptr(void) {
    return &__llgo2_tls;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push(llgo2_gc_frame* f) {
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push1(llgo2_gc_frame* f) {
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = 1u;
    f->nranges = 0u;
    ((void**)((uint8_t*)f + sizeof(llgo2_gc_frame)))[0] = NULL;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push2(llgo2_gc_frame* f) {
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = 2u;
    f->nranges = 0u;
    void** s = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
    s[0] = NULL; s[1] = NULL;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push3(llgo2_gc_frame* f) {
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = 3u;
    f->nranges = 0u;
    void** s = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
    s[0] = NULL; s[1] = NULL; s[2] = NULL;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push4(llgo2_gc_frame* f) {
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = 4u;
    f->nranges = 0u;
    void** s = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
    s[0] = NULL; s[1] = NULL; s[2] = NULL; s[3] = NULL;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
#if defined(__clang__)
__attribute__((no_builtin))
#endif
llgo2_gc_frame** __llgo2_gc_push_r1(llgo2_gc_frame* f, uint64_t k_pd, void* base, uint64_t bm) {
    uint32_t k = (uint32_t)(k_pd & 0xFFFFFFFFu);
    uint64_t pd = (uint64_t)(k_pd >> 32);
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = k;
    f->nranges = 1u;
    void** s = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
    if (k == 1u) {
        s[0] = NULL;
    } else if (k == 2u) {
        s[0] = NULL; s[1] = NULL;
    } else if (k == 3u) {
        s[0] = NULL; s[1] = NULL; s[2] = NULL;
    } else if (k == 4u) {
        s[0] = NULL; s[1] = NULL; s[2] = NULL; s[3] = NULL;
    } else if (k > 4u) {
        for (uint32_t i = 0; i < k; i++) {
            s[i] = NULL;
        }
    }
    llgo2_gc_range_root* rg = (llgo2_gc_range_root*)(s + k);
    rg->base = base;
    rg->ptrdata = pd;
    rg->bitmap = bm;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
#if defined(__clang__)
__attribute__((no_builtin))
#endif
llgo2_gc_frame** __llgo2_gc_push_kr(llgo2_gc_frame* f, uint64_t kr) {
    uint32_t k = (uint32_t)(kr & 0xFFFFFFFFu);
    uint32_t r = (uint32_t)(kr >> 32);
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = k;
    f->nranges = r;
    void** s = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
    if (k <= 4u) {
        if (k >= 1u) s[0] = NULL;
        if (k >= 2u) s[1] = NULL;
        if (k >= 3u) s[2] = NULL;
        if (k >= 4u) s[3] = NULL;
    } else {
        for (uint32_t i = 0; i < k; i++) {
            s[i] = NULL;
        }
    }
    *slot = f;
    return slot;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push_nz(llgo2_gc_frame* f, uint64_t kr) {
    uint32_t k = (uint32_t)(kr & 0xFFFFFFFFu);
    uint32_t r = (uint32_t)(kr >> 32);
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = k;
    f->nranges = r;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
llgo2_gc_frame** __llgo2_gc_push_nz_r1(llgo2_gc_frame* f, uint64_t k_pd, void* base, uint64_t bm) {
    uint32_t k = (uint32_t)(k_pd & 0xFFFFFFFFu);
    uint64_t pd = (uint64_t)(k_pd >> 32);
    llgo2_gc_frame** slot = &__llgo2_tls.gc_frame;
    f->prev = *slot;
    f->nslots = k;
    f->nranges = 1u;
    void** s = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
    llgo2_gc_range_root* rg = (llgo2_gc_range_root*)(s + k);
    rg->base = base;
    rg->ptrdata = pd;
    rg->bitmap = bm;
    *slot = f;
    return slot;
}

LLGO2_GC_CC
void __llgo2_gc_pop(llgo2_gc_frame* f) {
    __llgo2_tls.gc_frame = f->prev;
}

LLGO2_GC_CC
llgo2_gc_frame* __llgo2_gc_top(void) {
    return __llgo2_tls.gc_frame;
}

LLGO2_GC_CC
void __llgo2_gc_set_top(llgo2_gc_frame* f) {
    __llgo2_tls.gc_frame = f;
}

// Stackless coroutine frame header & TLS unwind helpers (inlined directly into
// 1-2 instructions by LLVM cshim_emit_call.cpp; C fallbacks for Tier-0 / C callers).
void __llgo2_coro_init_hdr(void* frame, void* resume_fn) {
    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)frame;
    h->child = NULL;
    h->resume_fn = (llgo2_coro_resume_fn)resume_fn;
    h->state = 0;
    h->flags = 0;
}

void __llgo2_coro_scrub(void* frame, int64_t ptrdata) {
    if (!frame) return;
    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)frame;
    llgo2_coro_frame_hdr* completed_child = h->child;
    if ((h->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
        llgo2_cframe_hdr* ch = (llgo2_cframe_hdr*)((uint8_t*)frame - sizeof(llgo2_cframe_hdr));
        ch->bitmap = 0u;
        h->child = NULL;
        if (ptrdata > (int64_t)sizeof(llgo2_coro_frame_hdr)) {
            void* p = (uint8_t*)frame + sizeof(llgo2_coro_frame_hdr);
            int64_t n = ptrdata - (int64_t)sizeof(llgo2_coro_frame_hdr);
            memset(p, 0, (size_t)n);
        }
        if (completed_child != NULL && (completed_child->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
            llgo2_cframe_free(completed_child);
        }
        return;
    }
    if (completed_child != NULL) {
        llgo2_wb_ptr((void**)&h->child, NULL);
        h->child = NULL;
    }
    if (ptrdata > (int64_t)sizeof(llgo2_coro_frame_hdr)) {
        void* p = (uint8_t*)frame + sizeof(llgo2_coro_frame_hdr);
        int64_t n = ptrdata - (int64_t)sizeof(llgo2_coro_frame_hdr);
        llgo2_wb_range(p, n);
        memset(p, 0, (size_t)n);
    }
    if (completed_child != NULL && (completed_child->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
        llgo2_cframe_free(completed_child);
    }
}

void* __llgo2_coro_get_susp(void) {
    return (void*)__llgo2_tls.susp_frame;
}

void* __llgo2_coro_take_susp(void) {
    void* f = (void*)__llgo2_tls.susp_frame;
    if (__builtin_expect(f != NULL, 0)) {
        __llgo2_tls.susp_frame = NULL;
    }
    return f;
}

void __llgo2_coro_set_susp(void* frame) {
    __llgo2_tls.susp_frame = (llgo2_coro_frame_hdr*)frame;
}

typedef struct llgo2_reflect_await_frame {
    llgo2_coro_frame_hdr hdr;     // +0: child (GC ptr bit 0), resume_fn, state, flags
    void*                ret_buf; // GC-traced pointer to caller's flat Go return buffer
} llgo2_reflect_await_frame;

static int32_t llgo2_reflect_await_resume(void* frame_ptr, void* unused_ret_out) {
    (void)unused_ret_out;
    llgo2_reflect_await_frame* f = (llgo2_reflect_await_frame*)frame_ptr;
    int32_t st = __llgo2_coro_resume_child(f->hdr.child, f->ret_buf);
    if (st == 1) {
        return 1;
    }
    f->hdr.child = NULL;
    return st;
}

void __llgo2_coro_await_child(void* child, void* ret_buf) {
    if (!child) return;
    if (!ret_buf) {
        __llgo2_tls.susp_frame = (llgo2_coro_frame_hdr*)child;
        return;
    }
    uint64_t bmp = (1ULL << 0) | (1ULL << (offsetof(llgo2_reflect_await_frame, ret_buf) / sizeof(void*)));
    llgo2_reflect_await_frame* f = (llgo2_reflect_await_frame*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_reflect_await_frame),
        (int64_t)sizeof(llgo2_reflect_await_frame),
        bmp);
    f->hdr.child = (llgo2_coro_frame_hdr*)child;
    f->hdr.resume_fn = llgo2_reflect_await_resume;
    f->hdr.state = 1;
    f->hdr.flags = 0;
    f->ret_buf = ret_buf;
    __llgo2_tls.susp_frame = &f->hdr;
}

void __llgo2_coro_set_susp_wb(void* frame, int64_t ptrdata) {
    if (frame) {
        llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)frame;
        if ((h->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
            llgo2_cframe_hdr* ch = (llgo2_cframe_hdr*)((uint8_t*)frame - sizeof(llgo2_cframe_hdr));
            ch->bitmap = ch->saved_bm;
        } else if (ptrdata > 0) {
            llgo2_wb_range(frame, ptrdata);
        }
    }
    __llgo2_tls.susp_frame = (llgo2_coro_frame_hdr*)frame;
}

void __llgo2_coro_save_frame(void* frame, const void* local_frame, int64_t nbytes, int64_t ptrdata) {
    if (frame && local_frame && nbytes > 0) {
        memcpy((uint8_t*)frame + sizeof(llgo2_coro_frame_hdr),
               (const uint8_t*)local_frame + sizeof(llgo2_coro_frame_hdr),
               (size_t)nbytes);
    }
    if (frame) {
        llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)frame;
        if ((h->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
            llgo2_cframe_hdr* ch = (llgo2_cframe_hdr*)((uint8_t*)frame - sizeof(llgo2_cframe_hdr));
            ch->bitmap = ch->saved_bm;
        } else if (ptrdata > 0) {
            llgo2_wb_range(frame, ptrdata);
        }
    }
    __llgo2_tls.susp_frame = (llgo2_coro_frame_hdr*)frame;
}

void __llgo2_coro_copy_payload(void* dst, const void* src, int64_t nbytes) {
    if (dst && src && nbytes > 0) {
        memcpy((uint8_t*)dst + sizeof(llgo2_coro_frame_hdr),
               (const uint8_t*)src + sizeof(llgo2_coro_frame_hdr),
               (size_t)nbytes);
    }
}

void __llgo2_coro_nosuspend_enter(void) {
    __llgo2_tls.no_suspend_depth++;
    __llgo2_tls.no_suspend_expected++;
}

void __llgo2_coro_nosuspend_exit(void) {
    if (__llgo2_tls.no_suspend_depth > 0) __llgo2_tls.no_suspend_depth--;
    if (__llgo2_tls.no_suspend_expected > 0) __llgo2_tls.no_suspend_expected--;
}

// --- Per-G Lightweight LIFO Data Side-Stack (llgo2_dstack) ---
// Fast path (inline bump-pointer push/pop in cshim_emit_call.cpp) handles >99.9%
// of allocations in ~8 instructions with zero GC heap pressure; slow path handles
// lazy initial 4 KiB chunk acquisition, overflow chunks, and panic unwinding.

#define LLGO2_DSTACK_STD_BYTES 4096u
#define LLGO2_DSTACK_POOL_MAX  64

static llgo2_fast_mutex    g_dstack_pool_mu = { 0 };
static llgo2_dstack_chunk* g_dstack_pool_head = NULL;
static int32_t             g_dstack_pool_count = 0;

static llgo2_dstack_chunk* dstack_alloc_chunk(size_t min_payload) {
    size_t hdr_aligned = (sizeof(llgo2_dstack_chunk) + 15u) & ~(size_t)15u;
    bool use_std = (hdr_aligned + min_payload <= LLGO2_DSTACK_STD_BYTES);
    if (use_std) {
        llgo2_fast_lock(&g_dstack_pool_mu);
        llgo2_dstack_chunk* ch = g_dstack_pool_head;
        if (ch != NULL) {
            g_dstack_pool_head = ch->next;
            g_dstack_pool_count--;
            llgo2_fast_unlock(&g_dstack_pool_mu);
            ch->prev = NULL;
            ch->next = NULL;
            ch->saved_sp = ch->base;
            ch->saved_top = NULL;
            LLGO2_TSAN_ACQUIRE(ch);
            return ch;
        }
        llgo2_fast_unlock(&g_dstack_pool_mu);
    }
    size_t total = use_std ? (size_t)LLGO2_DSTACK_STD_BYTES : (hdr_aligned + min_payload);
    uint8_t* raw = (uint8_t*)malloc(total);
    if (!raw) {
        fprintf(stderr, "llgo2: out of memory allocating dstack chunk (%zu bytes)\n", total);
        abort();
    }
    llgo2_dstack_chunk* ch = (llgo2_dstack_chunk*)raw;
    ch->prev = NULL;
    ch->next = NULL;
    ch->base = raw + hdr_aligned;
    ch->end = raw + total;
    ch->saved_sp = ch->base;
    ch->saved_top = NULL;
    ch->is_std = use_std ? 1u : 0u;
    ch->_pad = 0u;
    return ch;
}

static void dstack_free_one_chunk(llgo2_dstack_chunk* ch) {
    if (!ch) return;
    if (ch->is_std) {
        llgo2_fast_lock(&g_dstack_pool_mu);
        if (g_dstack_pool_count < LLGO2_DSTACK_POOL_MAX) {
            ch->prev = NULL;
            ch->next = g_dstack_pool_head;
            ch->saved_sp = ch->base;
            ch->saved_top = NULL;
            LLGO2_TSAN_RELEASE(ch);
            g_dstack_pool_head = ch;
            g_dstack_pool_count++;
            llgo2_fast_unlock(&g_dstack_pool_mu);
            return;
        }
        llgo2_fast_unlock(&g_dstack_pool_mu);
    }
    free(ch);
}

static void dstack_release_forward_chain(llgo2_dstack_chunk* ch) {
    while (ch) {
        llgo2_dstack_chunk* nxt = ch->next;
        dstack_free_one_chunk(ch);
        ch = nxt;
    }
}

LLGO2_RT_DEF void llgo2_dstack_release_all(llgo2_dstack_chunk* cur) {
    if (!cur) return;
    dstack_release_forward_chain(cur->next);
    cur->next = NULL;
    while (cur) {
        llgo2_dstack_chunk* prv = cur->prev;
        dstack_free_one_chunk(cur);
        cur = prv;
    }
}

void* __llgo2_dstack_push_slow(llgo2_tls_state* tls, uint64_t payload_bytes, uint64_t bitmap) {
    if (!tls) tls = &__llgo2_tls;
    uint64_t pay_aligned = (payload_bytes + 7u) & ~(uint64_t)7u;
    uint64_t total_aligned = (sizeof(llgo2_dstack_frame) + pay_aligned + 15u) & ~(uint64_t)15u;
    llgo2_dstack_chunk* old_ch = tls->dstack_cur;
    if (old_ch != NULL) {
        old_ch->saved_sp = tls->dstack_sp;
    }
    llgo2_dstack_chunk* nc = NULL;
    if (old_ch != NULL && old_ch->next != NULL &&
        (uint64_t)(old_ch->next->end - old_ch->next->base) >= total_aligned) {
        nc = old_ch->next;
        nc->saved_sp = nc->base;
        nc->saved_top = NULL;
    } else {
        if (old_ch != NULL && old_ch->next != NULL) {
            dstack_release_forward_chain(old_ch->next);
            old_ch->next = NULL;
        }
        nc = dstack_alloc_chunk((size_t)total_aligned);
        nc->prev = old_ch;
        if (old_ch != NULL) {
            old_ch->next = nc;
        }
    }
    tls->dstack_cur = nc;
    tls->dstack_end = nc->end;
    llgo2_dstack_frame* frame = (llgo2_dstack_frame*)nc->base;
    frame->prev = tls->dstack_top;
    frame->bitmap = bitmap;
    frame->nwords = (uint32_t)(pay_aligned >> 3);
    // Only mark chunk crossing if there is an older chunk to return to; the very
    // first chunk stays attached to the goroutine so root pops hit the inline fast path.
    frame->chunk_mark = (old_ch != NULL) ? 1u : 0u;
    frame->_reserved = 0u;
    if (pay_aligned > 0) {
        memset((uint8_t*)frame + sizeof(llgo2_dstack_frame), 0, (size_t)pay_aligned);
    }
    tls->dstack_sp = nc->base + total_aligned;
    tls->dstack_top = frame;
    return (void*)frame;
}

void __llgo2_dstack_pop_slow(llgo2_tls_state* tls, llgo2_dstack_frame* frame) {
    if (!tls) tls = &__llgo2_tls;
    if (!frame) return;
    tls->dstack_top = frame->prev;
    llgo2_dstack_chunk* nc = tls->dstack_cur;
    if (nc != NULL && nc->prev != NULL) {
        llgo2_dstack_chunk* prv = nc->prev;
        // Keep 1 lookahead chunk (nc) attached to prv->next to avoid malloc/free
        // thrashing across a 4 KiB boundary, and release any deeper cached chunks.
        if (nc->next != NULL) {
            dstack_release_forward_chain(nc->next);
            nc->next = NULL;
        }
        nc->saved_sp = nc->base;
        nc->saved_top = NULL;
        tls->dstack_cur = prv;
        tls->dstack_sp = prv->saved_sp;
        tls->dstack_end = prv->end;
    } else if (nc != NULL) {
        tls->dstack_sp = nc->base;
        tls->dstack_end = nc->end;
    } else {
        tls->dstack_sp = NULL;
        tls->dstack_end = NULL;
    }
}

void __llgo2_dstack_unwind_to(llgo2_dstack_frame* target) {
    llgo2_tls_state* tls = &__llgo2_tls;
    llgo2_dstack_frame* cur = tls->dstack_top;
    if (__builtin_expect(cur == target, 1)) return;
    // Defensive check: ensure target is NULL or an ancestor of cur before unwinding.
    if (target != NULL) {
        llgo2_dstack_frame* probe = cur;
        bool found = false;
        while (probe != NULL) {
            if (probe == target) {
                found = true;
                break;
            }
            probe = probe->prev;
        }
        if (!found) return;
    }
    while (cur != NULL && cur != target) {
        llgo2_dstack_frame* prev = cur->prev;
        if (cur->chunk_mark != 0u) {
            __llgo2_dstack_pop_slow(tls, cur);
        } else {
            tls->dstack_top = prev;
            tls->dstack_sp = (uint8_t*)cur;
        }
        cur = tls->dstack_top;
    }
}

// --- Per-G LIFO-Rewind Coroutine Suspension Frame Arena (llgo2_cframe) ---
// Allocates <=512B stackless coroutine suspension frames from a tiny per-G bump
// chunk (512B initial, 2048B overflow), globally pooled like dstack_chunk.
// Eliminates GC heap allocations and write barriers on every goroutine suspend/resume.

#define LLGO2_CFRAME_INIT_BYTES 512u
#define LLGO2_CFRAME_OVF_BYTES  2048u
#define LLGO2_CFRAME_POOL_MAX   256

static llgo2_fast_mutex    g_cframe_pool_mu = { 0 };
static llgo2_cframe_chunk* g_cframe_init_pool = NULL;
static int32_t             g_cframe_init_count = 0;
static llgo2_cframe_chunk* g_cframe_ovf_pool = NULL;
static int32_t             g_cframe_ovf_count = 0;

static llgo2_cframe_chunk* cframe_alloc_chunk(size_t min_payload, bool prefer_init) {
    size_t hdr_aligned = (sizeof(llgo2_cframe_chunk) + 15u) & ~(size_t)15u;
    uint32_t kind = 0u;
    size_t total = hdr_aligned + min_payload;
    if (prefer_init && total <= LLGO2_CFRAME_INIT_BYTES) {
        kind = 1u;
        total = LLGO2_CFRAME_INIT_BYTES;
    } else if (total <= LLGO2_CFRAME_OVF_BYTES) {
        kind = 2u;
        total = LLGO2_CFRAME_OVF_BYTES;
    }
    if (kind != 0u) {
        llgo2_fast_lock(&g_cframe_pool_mu);
        llgo2_cframe_chunk** head = (kind == 1u) ? &g_cframe_init_pool : &g_cframe_ovf_pool;
        int32_t* cnt = (kind == 1u) ? &g_cframe_init_count : &g_cframe_ovf_count;
        llgo2_cframe_chunk* ch = *head;
        if (ch != NULL) {
            *head = ch->next;
            (*cnt)--;
            llgo2_fast_unlock(&g_cframe_pool_mu);
            ch->prev = NULL;
            ch->next = NULL;
            ch->saved_sp = ch->base;
            ch->saved_top = NULL;
            LLGO2_TSAN_ACQUIRE(ch);
            return ch;
        }
        llgo2_fast_unlock(&g_cframe_pool_mu);
    }
    uint8_t* raw = (uint8_t*)malloc(total);
    if (!raw) {
        fprintf(stderr, "llgo2: out of memory allocating cframe chunk (%zu bytes)\n", total);
        abort();
    }
    llgo2_cframe_chunk* ch = (llgo2_cframe_chunk*)raw;
    ch->prev = NULL;
    ch->next = NULL;
    ch->base = raw + hdr_aligned;
    ch->end = raw + total;
    ch->saved_sp = ch->base;
    ch->saved_top = NULL;
    ch->pool_kind = kind;
    ch->_pad = 0u;
    return ch;
}

static void cframe_free_one_chunk(llgo2_cframe_chunk* ch) {
    if (!ch) return;
    if (ch->pool_kind == 1u || ch->pool_kind == 2u) {
        llgo2_fast_lock(&g_cframe_pool_mu);
        llgo2_cframe_chunk** head = (ch->pool_kind == 1u) ? &g_cframe_init_pool : &g_cframe_ovf_pool;
        int32_t* cnt = (ch->pool_kind == 1u) ? &g_cframe_init_count : &g_cframe_ovf_count;
        if (*cnt < LLGO2_CFRAME_POOL_MAX) {
            ch->prev = NULL;
            ch->next = *head;
            ch->saved_sp = ch->base;
            ch->saved_top = NULL;
            LLGO2_TSAN_RELEASE(ch);
            *head = ch;
            (*cnt)++;
            llgo2_fast_unlock(&g_cframe_pool_mu);
            return;
        }
        llgo2_fast_unlock(&g_cframe_pool_mu);
    }
    free(ch);
}

static void cframe_release_forward_chain(llgo2_cframe_chunk* ch) {
    while (ch) {
        llgo2_cframe_chunk* nxt = ch->next;
        cframe_free_one_chunk(ch);
        ch = nxt;
    }
}

LLGO2_RT_DEF void llgo2_cframe_release_all(llgo2_cframe_chunk* cur) {
    if (!cur) return;
    cframe_release_forward_chain(cur->next);
    cur->next = NULL;
    while (cur) {
        llgo2_cframe_chunk* prv = cur->prev;
        cframe_free_one_chunk(cur);
        cur = prv;
    }
}

// --- Pooled Compact Select State (4-case small vs 16-case large, per-M TLS + capped global) ---

typedef struct llgo2_select_state_small {
    llgo2_select_state hdr;
    llgo2_chan*        chs[LLGO2_SELECT_SMALL_CASES];
    void*              elem_bufs[LLGO2_SELECT_SMALL_CASES];
    void*              inline_elems[LLGO2_SELECT_SMALL_CASES][3];
    bool               oks[LLGO2_SELECT_SMALL_CASES];
    llgo2_sudog        sgs[LLGO2_SELECT_SMALL_CASES];
} llgo2_select_state_small;

typedef struct llgo2_select_state_large {
    llgo2_select_state hdr;
    llgo2_chan*        chs[LLGO2_SELECT_MAX_CASES];
    void*              elem_bufs[LLGO2_SELECT_MAX_CASES];
    void*              inline_elems[4][3];
    bool               oks[LLGO2_SELECT_MAX_CASES];
    llgo2_sudog        sgs[LLGO2_SELECT_MAX_CASES];
} llgo2_select_state_large;

#define LLGO2_SEL_TLS_SMALL_CAP    16
#define LLGO2_SEL_GLOBAL_SMALL_MAX 64
#define LLGO2_SEL_GLOBAL_LARGE_MAX 16

static llgo2_fast_mutex    g_sel_pool_mu = { 0 };
static llgo2_select_state* g_sel_small_pool = NULL;
static int32_t             g_sel_small_count = 0;
static llgo2_select_state* g_sel_large_pool = NULL;
static int32_t             g_sel_large_count = 0;

static LLGO2_TLS llgo2_select_state* tls_sel_small_free = NULL;
static LLGO2_TLS int32_t             tls_sel_small_free_n = 0;

static inline llgo2_select_state* sel_init_small(llgo2_select_state_small* s) {
    s->hdr.next = NULL;
    s->hdr.chs = s->chs;
    s->hdr.elem_bufs = s->elem_bufs;
    s->hdr.inline_elems = s->inline_elems;
    s->hdr.oks = s->oks;
    s->hdr.sgs = s->sgs;
    s->hdr.ncases = 0;
    s->hdr.winner = -1;
    s->hdr.cap_cases = LLGO2_SELECT_SMALL_CASES;
    s->hdr.use_locks = 0;
    return &s->hdr;
}

static inline llgo2_select_state* sel_init_large(llgo2_select_state_large* l) {
    l->hdr.next = NULL;
    l->hdr.chs = l->chs;
    l->hdr.elem_bufs = l->elem_bufs;
    l->hdr.inline_elems = l->inline_elems;
    l->hdr.oks = l->oks;
    l->hdr.sgs = l->sgs;
    l->hdr.ncases = 0;
    l->hdr.winner = -1;
    l->hdr.cap_cases = LLGO2_SELECT_MAX_CASES;
    l->hdr.use_locks = 0;
    return &l->hdr;
}

LLGO2_RT_DEF llgo2_select_state* llgo2_select_state_try_pop_small(void) {
    llgo2_select_state* st = tls_sel_small_free;
    if (__builtin_expect(st != NULL, 1)) {
        tls_sel_small_free = st->next;
        tls_sel_small_free_n--;
        st->next = NULL;
        return st;
    }
    return NULL;
}

LLGO2_RT_DEF llgo2_select_state* llgo2_select_state_alloc(int64_t ncases) {
    if (ncases <= LLGO2_SELECT_SMALL_CASES) {
        llgo2_select_state* st = llgo2_select_state_try_pop_small();
        if (st != NULL) return st;

        llgo2_fast_lock(&g_sel_pool_mu);
        if (g_sel_small_pool != NULL) {
            st = g_sel_small_pool;
            g_sel_small_pool = st->next;
            g_sel_small_count--;
            st->next = NULL;
            // Batch-refill up to 7 more small states into per-M TLS freelist.
            for (int i = 0; i < 7 && g_sel_small_pool != NULL && tls_sel_small_free_n < LLGO2_SEL_TLS_SMALL_CAP; i++) {
                llgo2_select_state* x = g_sel_small_pool;
                g_sel_small_pool = x->next;
                g_sel_small_count--;
                LLGO2_TSAN_ACQUIRE(x);
                x->next = tls_sel_small_free;
                tls_sel_small_free = x;
                tls_sel_small_free_n++;
            }
            llgo2_fast_unlock(&g_sel_pool_mu);
            LLGO2_TSAN_ACQUIRE(st);
            return st;
        }
        llgo2_fast_unlock(&g_sel_pool_mu);

        llgo2_select_state_small* s = (llgo2_select_state_small*)calloc(1, sizeof(llgo2_select_state_small));
        if (!s) {
            fprintf(stderr, "fatal error: out of memory allocating small select state\n");
            abort();
        }
        return sel_init_small(s);
    }

    llgo2_fast_lock(&g_sel_pool_mu);
    if (g_sel_large_pool != NULL) {
        llgo2_select_state* st = g_sel_large_pool;
        g_sel_large_pool = st->next;
        g_sel_large_count--;
        st->next = NULL;
        llgo2_fast_unlock(&g_sel_pool_mu);
        LLGO2_TSAN_ACQUIRE(st);
        return st;
    }
    llgo2_fast_unlock(&g_sel_pool_mu);

    llgo2_select_state_large* l = (llgo2_select_state_large*)calloc(1, sizeof(llgo2_select_state_large));
    if (!l) {
        fprintf(stderr, "fatal error: out of memory allocating large select state\n");
        abort();
    }
    return sel_init_large(l);
}

LLGO2_RT_DEF void llgo2_select_state_release(llgo2_select_state* st) {
    if (!st) return;
    int64_t nc = st->ncases;
    if (__builtin_expect(nc > 0, 0)) {
        if (nc > (int64_t)st->cap_cases) nc = (int64_t)st->cap_cases;
        for (int64_t i = 0; i < nc; i++) {
            st->chs[i] = NULL;
            st->elem_bufs[i] = NULL;
        }
        int64_t ninl = nc < 4 ? nc : 4;
        memset(st->inline_elems, 0, (size_t)ninl * sizeof(st->inline_elems[0]));
        st->ncases = 0;
    }
    st->winner = -1;

    if (st->cap_cases == LLGO2_SELECT_SMALL_CASES) {
        st->next = tls_sel_small_free;
        tls_sel_small_free = st;
        tls_sel_small_free_n++;
        if (__builtin_expect(tls_sel_small_free_n > LLGO2_SEL_TLS_SMALL_CAP, 0)) {
            // Spill half (8 entries) to capped global pool so other Ms reuse them.
            llgo2_select_state* spill[8];
            int nspill = 0;
            while (nspill < 8 && tls_sel_small_free != NULL) {
                llgo2_select_state* x = tls_sel_small_free;
                tls_sel_small_free = x->next;
                tls_sel_small_free_n--;
                x->next = NULL;
                spill[nspill++] = x;
            }
            llgo2_select_state* to_free[8];
            int nfree = 0;
            llgo2_fast_lock(&g_sel_pool_mu);
            for (int i = 0; i < nspill; i++) {
                if (g_sel_small_count < LLGO2_SEL_GLOBAL_SMALL_MAX) {
                    LLGO2_TSAN_RELEASE(spill[i]);
                    spill[i]->next = g_sel_small_pool;
                    g_sel_small_pool = spill[i];
                    g_sel_small_count++;
                } else {
                    to_free[nfree++] = spill[i];
                }
            }
            llgo2_fast_unlock(&g_sel_pool_mu);
            for (int i = 0; i < nfree; i++) {
                free(to_free[i]);
            }
        }
        return;
    }

    llgo2_fast_lock(&g_sel_pool_mu);
    if (g_sel_large_count < LLGO2_SEL_GLOBAL_LARGE_MAX) {
        LLGO2_TSAN_RELEASE(st);
        st->next = g_sel_large_pool;
        g_sel_large_pool = st;
        g_sel_large_count++;
        llgo2_fast_unlock(&g_sel_pool_mu);
        return;
    }
    llgo2_fast_unlock(&g_sel_pool_mu);
    free(st);
}

static void cframe_pop_chunk_slow(llgo2_tls_state* tls, llgo2_cframe_hdr* top) {
    tls->cframe_top = top->prev;
    llgo2_cframe_chunk* nc = tls->cframe_cur;
    if (nc != NULL && nc->prev != NULL) {
        llgo2_cframe_chunk* prv = nc->prev;
        if (nc->next != NULL) {
            cframe_release_forward_chain(nc->next);
            nc->next = NULL;
        }
        nc->saved_sp = nc->base;
        nc->saved_top = NULL;
        tls->cframe_cur = prv;
        tls->cframe_sp = prv->saved_sp;
        tls->cframe_end = prv->end;
    } else if (nc != NULL) {
        tls->cframe_sp = nc->base;
        tls->cframe_end = nc->end;
    } else {
        tls->cframe_sp = NULL;
        tls->cframe_end = NULL;
    }
}

void* __llgo2_coro_alloc_frame(int64_t size, int64_t ptrdata, uint64_t bitmap, void* resume_fn) {
    llgo2_tls_state* tls = &__llgo2_tls;
    if (__builtin_expect(size > 0 && size <= 512 && ptrdata <= 512 && tls->cur_coro != NULL, 1)) {
        uint64_t pay_aligned = ((uint64_t)size + 7u) & ~(uint64_t)7u;
        uint64_t total_aligned = (sizeof(llgo2_cframe_hdr) + pay_aligned + 15u) & ~(uint64_t)15u;
        llgo2_cframe_hdr* ch = NULL;
        uint16_t chunk_flag = 0u;
        if (__builtin_expect(tls->cframe_sp != NULL &&
                             (uint64_t)(tls->cframe_end - tls->cframe_sp) >= total_aligned, 1)) {
            ch = (llgo2_cframe_hdr*)tls->cframe_sp;
            tls->cframe_sp += total_aligned;
        } else {
            llgo2_cframe_chunk* old_ch = tls->cframe_cur;
            if (old_ch != NULL) {
                old_ch->saved_sp = tls->cframe_sp;
            }
            llgo2_cframe_chunk* nc = NULL;
            if (old_ch != NULL && old_ch->next != NULL &&
                (uint64_t)(old_ch->next->end - old_ch->next->base) >= total_aligned) {
                nc = old_ch->next;
                nc->saved_sp = nc->base;
                nc->saved_top = NULL;
            } else {
                if (old_ch != NULL && old_ch->next != NULL) {
                    cframe_release_forward_chain(old_ch->next);
                    old_ch->next = NULL;
                }
                nc = cframe_alloc_chunk((size_t)total_aligned, old_ch == NULL);
                nc->prev = old_ch;
                if (old_ch != NULL) {
                    old_ch->next = nc;
                }
            }
            tls->cframe_cur = nc;
            tls->cframe_end = nc->end;
            ch = (llgo2_cframe_hdr*)nc->base;
            tls->cframe_sp = nc->base + total_aligned;
            chunk_flag = (old_ch != NULL) ? 2u : 0u;
        }
        ch->prev = tls->cframe_top;
        ch->bitmap = bitmap;
        ch->saved_bm = bitmap;
        ch->nwords = (uint32_t)(pay_aligned >> 3);
        ch->flags = chunk_flag;
        ch->_pad = 0u;
        tls->cframe_top = ch;
        uint8_t* payload = (uint8_t*)ch + sizeof(llgo2_cframe_hdr);
        memset(payload, 0, (size_t)size);
        llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)payload;
        h->child = NULL;
        h->resume_fn = (llgo2_coro_resume_fn)resume_fn;
        h->state = 0;
        h->flags = LLGO2_CORO_FLAG_CFRAME;
        return (void*)payload;
    }
    void* frame = __llgo2_alloc_gc(size, ptrdata, bitmap);
    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)frame;
    h->child = NULL;
    h->resume_fn = (llgo2_coro_resume_fn)resume_fn;
    h->state = 0;
    h->flags = 0u;
    return frame;
}

LLGO2_RT_DEF void llgo2_cframe_free(void* frame) {
    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)frame;
    while (h != NULL && (h->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
        llgo2_coro_frame_hdr* child = h->child;
        h->child = NULL;
        llgo2_cframe_hdr* ch = (llgo2_cframe_hdr*)((uint8_t*)h - sizeof(llgo2_cframe_hdr));
        ch->bitmap = 0u;
        ch->flags |= 1u;
        h = child;
    }
    llgo2_tls_state* tls = &__llgo2_tls;
    while (tls->cframe_top != NULL && (tls->cframe_top->flags & 1u) != 0u) {
        llgo2_cframe_hdr* top = tls->cframe_top;
        if ((top->flags & 2u) != 0u) {
            cframe_pop_chunk_slow(tls, top);
        } else {
            tls->cframe_top = top->prev;
            tls->cframe_sp = (uint8_t*)top;
        }
    }
}

int32_t __llgo2_coro_resume_child(void* child, void* ret_out) {
    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)child;
    int32_t st = h->resume_fn(child, ret_out);
    if (st == 0 && (h->flags & LLGO2_CORO_FLAG_CFRAME) != 0u) {
        llgo2_cframe_free(child);
    }
    return st;
}
LLGO2_RT_DEF _Atomic int32_t  g_idle_p_count = 0;
LLGO2_RT_DEF _Atomic int32_t  g_spinning_m_count = 0;
LLGO2_RT_DEF _Atomic uint32_t g_m_park_futex = 0;
LLGO2_RT_DEF _Atomic int32_t  g_select_spinners = 0;
LLGO2_RT_DEF llgo2_fast_mutex g_select_mu = { 0 };
LLGO2_RT_DEF llgo2_fast_mutex g_rq_mu = { 0 };

#if LLGO2_HAS_OS
LLGO2_RT_DEF llgo2_fast_mutex g_gc_mu = { 0 };
LLGO2_RT_DEF llgo2_fast_mutex g_sched_mu = { 0 };
#endif

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
LLGO2_RT_DEF LLGO2_TLS llgo2_eh_catch_slot* tls_eh_catch_top = NULL;
#endif

// No-inline TLS accessors prevent Clang -O2 from caching a pre-switch TLS pointer
// across a stackful goroutine context switch that may resume on a different OS thread.
__attribute__((noinline))
LLGO2_RT_DEF llgo2_coro* __llgo2_cur_g(void) {
    return tls_cur_coro;
}

__attribute__((noinline))
LLGO2_RT_DEF llgo2_m_state* __llgo2_cur_m(void) {
    return __llgo2_tls_m_state;
}

void __llgo2_exitsyscall_slow(void* raw_m) {
    llgo2_m_state* m = (llgo2_m_state*)raw_m;
    if (!m) return;
#if LLGO2_HAS_WINDOWS
    DWORD saved_err = GetLastError();
#elif LLGO2_HAS_PTHREAD
    int saved_errno = errno;
#endif
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
    }
    uint32_t prev = atomic_fetch_and_explicit(&m->detached, ~(LLGO2_DETACH_SYSMON | LLGO2_DETACH_GC_STW), memory_order_acq_rel);
    if ((prev & LLGO2_DETACH_SYSMON) != 0u) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_seq_cst) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
    }
#if LLGO2_HAS_GMP
    if (atomic_load_explicit(&g_gmp_active, memory_order_acquire) != 0 &&
        atomic_load_explicit(&m->cur_p, memory_order_acquire) == NULL) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_p_reacquire_from_syscall)
#endif
            llgo2_p_reacquire_from_syscall(m);
    }
#endif
#if LLGO2_HAS_WINDOWS
    SetLastError(saved_err);
#elif LLGO2_HAS_PTHREAD
    errno = saved_errno;
#endif
}

void __llgo2_rt_init(void) {
#if defined(_WIN32)
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
#endif
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.in_c_since, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.detached, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.cur_coro, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.parked_fp, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.parked_resume_pc, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.gc_idle, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m0_state.in_use, 1u, memory_order_relaxed);
    __llgo2_m0_state.tls_state = &__llgo2_tls;
    __llgo2_m0_state.gc_frame_slot = &__llgo2_tls.gc_frame;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    __llgo2_m0_state.eh_catch_slot = (void**)&tls_eh_catch_top;
#else
    __llgo2_m0_state.eh_catch_slot = &__llgo2_tls.eh_catch_top;
#endif
    __llgo2_m0_state.gc_stack_hi = llgo2_current_stack_top();
    __llgo2_m0_state.is_m0 = 1;
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    __llgo2_m0_state.mach_thread = mach_thread_self();
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    __llgo2_m0_state.pthread_id = pthread_self();
#elif LLGO2_HAS_WINDOWS
    {
        HANDLE cur_h = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                        &cur_h, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                        FALSE, 0);
        __llgo2_m0_state.win_thread = cur_h;
    }
#endif
    __llgo2_tls_m_state = &__llgo2_m0_state;
    __llgo2_tls.cur_m = &__llgo2_m0_state;
#if LLGO2_HAS_OS
    int64_t def_procs = __llgo2_num_cpu();
    if (def_procs < 1) def_procs = 1;
    if (def_procs > LLGO2_MAX_P) def_procs = LLGO2_MAX_P;
    g_gomaxprocs = def_procs;
    const char* env = getenv("GOMAXPROCS");
    if (!env || !env[0]) {
        env = getenv("LLGO2_GOMAXPROCS");
    }
    if (env && env[0]) {
        int64_t n = strtoll(env, NULL, 10);
        if (n >= 1 && n <= LLGO2_MAX_P) {
            g_gomaxprocs = n;
        }
    }
#endif
#if LLGO2_HAS_GMP
    // g_ps is lazily allocated in llgo2_gmp_init_once() on first concurrency use.
    g_main_coro.is_main = 1;
    g_main_coro.gid = 1;
    atomic_store_explicit(&g_main_coro.g_state, LLGO2_G_RUNNING, memory_order_relaxed);
    tls_cur_coro = &g_main_coro;
    __llgo2_tls.cur_coro = &g_main_coro;
#endif
}

void __llgo2_rt_exit_main(void) {
    extern void __llgo2_timer_wake(void);
    __llgo2_timer_wake();
}

int64_t __llgo2_num_cpu(void) {
#if LLGO2_HAS_WINDOWS
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors >= 1 ? (int64_t)si.dwNumberOfProcessors : 1;
#elif LLGO2_HAS_PTHREAD
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n >= 1 ? (int64_t)n : 1;
#else
    return 1;
#endif
}

void __llgo2_enter_c(void) {
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
}

void __llgo2_exit_c(void) {
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
        atomic_store_explicit(&m->cur_coro, 0u, memory_order_relaxed);
        atomic_store_explicit(&m->parked_fp, 0u, memory_order_relaxed);
        atomic_store_explicit(&m->parked_resume_pc, 0u, memory_order_relaxed);
        atomic_store_explicit(&m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            __llgo2_exitsyscall_slow(m);
        }
    }
}

int64_t __llgo2_set_gomaxprocs(int64_t n) {
    int64_t prev = __atomic_load_n(&g_gomaxprocs, __ATOMIC_ACQUIRE);
    if (n <= 0) {
        // Preserve Go's invariant that GOMAXPROCS(0) >= pid+1 while an M is
        // pinned (e.g. inside sync.(*Pool).pinSlow) even if another goroutine
        // concurrently shrinks GOMAXPROCS (e.g. `go test -cpu 1,2`).
        llgo2_m_state* m = __llgo2_tls_m_state;
        if (m != NULL && m->pin_depth > 0 && prev <= (int64_t)m->pin_pid) {
            return (int64_t)m->pin_pid + 1;
        }
        return prev;
    }
    if (n >= 1 && n <= LLGO2_MAX_P) {
        if (n < prev) {
            atomic_store_explicit(&g_pin_use_locks, 1u, memory_order_release);
        }
        __atomic_store_n(&g_gomaxprocs, n, __ATOMIC_RELEASE);
#if LLGO2_HAS_GMP
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_gmp_on_set_gomaxprocs)
#endif
            llgo2_gmp_on_set_gomaxprocs(prev, n);
#endif
    }
    return prev;
}

int64_t __llgo2_time_ns(void) {
#if LLGO2_HAS_WINDOWS
    static _Atomic int64_t g_qpf = 0;
    int64_t freq = atomic_load_explicit(&g_qpf, memory_order_relaxed);
    if (__builtin_expect(freq == 0, 0)) {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        freq = f.QuadPart > 0 ? (int64_t)f.QuadPart : 10000000LL;
        atomic_store_explicit(&g_qpf, freq, memory_order_relaxed);
    }
    LARGE_INTEGER cnt;
    QueryPerformanceCounter(&cnt);
    int64_t q = (int64_t)cnt.QuadPart;
#if defined(__SIZEOF_INT128__)
    return (int64_t)(((__int128)q * (__int128)1000000000LL) / (__int128)freq);
#else
    return (q / freq) * 1000000000LL + ((q % freq) * 1000000000LL) / freq;
#endif
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
    return (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#elif LLGO2_HAS_PTHREAD
    struct timespec ts;
    clock_gettime(LLGO2_CLOCK_MONO, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#else
    return 0;
#endif
}

bool __llgo2_mutex_trylock(int64_t* state) {
    int64_t expected = 0;
    if (atomic_compare_exchange_strong((_Atomic int64_t*)state, &expected, 1)) {
        LLGO2_TSAN_ACQUIRE(state);
        return true;
    }
    return false;
}

void __llgo2_mutex_unlock(int64_t* state) {
    LLGO2_TSAN_RELEASE(state);
    atomic_store((_Atomic int64_t*)state, 0);
}

void __llgo2_wg_add(int64_t* state, int64_t delta) {
    LLGO2_TSAN_RELEASE(state);
    atomic_fetch_add((_Atomic int64_t*)state, delta);
}

bool __llgo2_wg_is_zero(int64_t* state) {
    if (atomic_load((_Atomic int64_t*)state) <= 0) {
        LLGO2_TSAN_ACQUIRE(state);
        return true;
    }
    return false;
}

int64_t __llgo2_atomic_add64(int64_t* p, int64_t delta) {
    LLGO2_TSAN_RELEASE(p);
    int64_t r = atomic_fetch_add((_Atomic int64_t*)p, delta) + delta;
    LLGO2_TSAN_ACQUIRE(p);
    return r;
}

int64_t __llgo2_atomic_load64(int64_t* p) {
    int64_t r = atomic_load((_Atomic int64_t*)p);
    LLGO2_TSAN_ACQUIRE(p);
    return r;
}

void* __llgo2_alloc(int64_t size) {
    return __llgo2_alloc_gc(size, 0, 0);
}

uint64_t* __llgo2_tls_rand_state(void) {
    return &__llgo2_tls.rand_state;
}

// Minimal C primitives backing Go-implemented runtime/synctest (rt_synctest.c migrated to Go).
void* __llgo2_synctest_cur_bubble(void) {
    return (void*)tls_cur_bubble;
}

void* __llgo2_synctest_set_bubble(void* bp) {
    llgo2_synctest_bubble* prev = tls_cur_bubble;
    tls_cur_bubble = (llgo2_synctest_bubble*)bp;
    return (void*)prev;
}

int32_t __llgo2_coro_set_spawn_system(int32_t v) {
    int32_t prev = tls_spawn_system;
    tls_spawn_system = v;
    return prev;
}

void __llgo2_synctest_active_add(int32_t delta) {
    atomic_fetch_add_explicit(&g_synctest_active, delta, memory_order_acq_rel);
}

void __llgo2_fast_lock_u32(uint32_t* mu) {
    llgo2_fast_lock((llgo2_fast_mutex*)mu);
}

void __llgo2_fast_unlock_u32(uint32_t* mu) {
    llgo2_fast_unlock((llgo2_fast_mutex*)mu);
}

void __llgo2_futex_wait_sys(uint32_t* addr, uint32_t expected) {
    __llgo2_entersyscall();
    llgo2_futex_wait((_Atomic uint32_t*)addr, expected);
    __llgo2_exitsyscall();
}

void __llgo2_futex_wake_n(uint32_t* addr, int32_t n) {
    llgo2_futex_wake((_Atomic uint32_t*)addr, n);
}

int64_t __llgo2_get_auxv(uintptr_t* out, int64_t cap) {
    if (!out || cap <= 0) return 0;
#if defined(__linux__) && LLGO2_HAS_PTHREAD
    int fd = open("/proc/self/auxv", O_RDONLY);
    if (fd < 0) return 0;
    size_t max_bytes = (size_t)cap * sizeof(uintptr_t);
    size_t total = 0;
    while (total < max_bytes) {
        ssize_t n = read(fd, (char*)out + total, max_bytes - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
    int64_t words = (int64_t)(total / sizeof(uintptr_t));
    words &= ~1LL;
    if (words >= 2 && out[words - 2] == 0 && out[words - 1] == 0) {
        words -= 2;
    }
    return words;
#else
    (void)out;
    (void)cap;
    return 0;
#endif
}
