#ifndef LLGO2_RT_CORE_H
#define LLGO2_RT_CORE_H

#include "rt_platform.h"
#include "rt_sched_types.h"

// --- Shared Core Globals (defined in rt_core.c) ---

extern _Atomic int32_t __llgo2_preempt_flag;
extern _Atomic int64_t __llgo2_cwrap_count;
extern _Atomic int64_t __llgo2_in_c_count;
extern _Atomic int64_t __llgo2_sysmon_tick_count;
extern llgo2_m_state __llgo2_m0_state;
extern llgo2_m_state* __llgo2_m_states_extra;
extern LLGO2_TLS llgo2_m_state* __llgo2_tls_m_state;

static inline llgo2_m_state* llgo2_m_state_at(int32_t i) {
    if (i == 0) return &__llgo2_m0_state;
    llgo2_m_state* ext = __atomic_load_n(&__llgo2_m_states_extra, __ATOMIC_ACQUIRE);
    return (ext && i > 0 && i < LLGO2_MAX_M_STATES) ? &ext[i - 1] : NULL;
}

LLGO2_RT_EXT _Atomic int64_t  g_detached_m_count;
LLGO2_RT_EXT _Atomic int64_t  g_gc_parked_threads;
LLGO2_RT_EXT _Atomic uint32_t g_gc_active_atomic;
LLGO2_RT_EXT int64_t          g_gomaxprocs;
LLGO2_RT_EXT _Atomic uint32_t g_pin_use_locks;
LLGO2_RT_EXT _Atomic int32_t  g_m_states_hi;
LLGO2_RT_EXT _Atomic uint32_t g_m_states_spin;
LLGO2_RT_EXT _Atomic uint64_t g_llgo2_total_mallocs;
LLGO2_RT_EXT _Atomic uint64_t g_llgo2_total_alloc_bytes;
#if defined(__clang__) || defined(__GNUC__)
#define LLGO2_NOINLINE __attribute__((noinline))
#else
#define LLGO2_NOINLINE
#endif
#ifdef __clang__
#define LLGO2_COLD_SIZE __attribute__((cold, minsize))
#if __has_attribute(nomerge)
#define LLGO2_PANIC_FN __attribute__((noinline, cold, minsize, nomerge))
#else
#define LLGO2_PANIC_FN __attribute__((noinline, cold, minsize))
#endif
#else
#define LLGO2_COLD_SIZE __attribute__((cold))
#define LLGO2_PANIC_FN LLGO2_NOINLINE LLGO2_COLD_SIZE
#endif
#if defined(__APPLE__)
#define LLGO2_SCHED_TRAMP __attribute__((section("__TEXT,__llgo2_tramp,regular,pure_instructions"), noinline))
#elif defined(__linux__)
#define LLGO2_SCHED_TRAMP __attribute__((section("llgo2_tramp"), noinline))
#else
#define LLGO2_SCHED_TRAMP LLGO2_NOINLINE
#endif

extern LLGO2_TLS void*          __llgo2_tls_mc;
LLGO2_RT_EXT int64_t*         g_mprof_rate_ptr;
LLGO2_RT_EXT LLGO2_TLS uint8_t tls_in_mprof;
LLGO2_RT_EXT int64_t          (*g_mprof_next_sample_fn)(int64_t rate);
LLGO2_RT_EXT uint32_t         (*g_mprof_record_alloc_fn)(int64_t prof_sz);
LLGO2_RT_EXT void             (*g_mprof_record_free_stw_fn)(uint32_t bid);

LLGO2_RT_EXT _Atomic int32_t g_synctest_active;
LLGO2_RT_EXT LLGO2_TLS llgo2_synctest_bubble* tls_cur_bubble;
LLGO2_RT_EXT LLGO2_TLS int32_t tls_spawn_system;
LLGO2_RT_EXT LLGO2_TLS llgo2_coro* tls_cur_coro;
LLGO2_RT_EXT _Atomic int64_t g_total_coros;
LLGO2_RT_EXT int64_t llgo2_total_coros(void);
LLGO2_RT_EXT _Atomic bool    g_sched_done;
LLGO2_RT_EXT bool            g_multi_core;
LLGO2_RT_EXT llgo2_coro_chunk* g_coro_chunks;
LLGO2_RT_EXT llgo2_fast_mutex  g_coro_pool_mu;
LLGO2_RT_EXT _Atomic bool g_main_is_coro;
LLGO2_RT_EXT uint8_t      g_sigpipe_inherited_ign;

// Per-P GMP scheduler globals (lazily allocated on first concurrency use -> <1 KiB BSS).
LLGO2_RT_EXT llgo2_p*         g_ps;
LLGO2_RT_EXT llgo2_coro       g_main_coro;
LLGO2_RT_EXT _Atomic uint32_t g_gmp_active;
extern _Atomic uint32_t __llgo2_gc_stw_active;
#define g_gc_stw_active __llgo2_gc_stw_active
LLGO2_RT_EXT _Atomic uintptr_t g_gc_stw_owner_tls;
#ifndef LLGO2_GC_CC
#if defined(__clang__) && !defined(__wasm__) && (defined(__aarch64__) || defined(__x86_64__))
#define LLGO2_GC_CC __attribute__((noinline, preserve_all))
#else
#define LLGO2_GC_CC __attribute__((noinline))
#endif
#endif

#ifndef LLGO2_GC_MOST_CC
#if defined(__clang__) && !defined(__wasm__) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
#define LLGO2_GC_MOST_CC __attribute__((noinline, preserve_most))
#else
#define LLGO2_GC_MOST_CC __attribute__((noinline))
#endif
#endif

LLGO2_RT_EXT LLGO2_GC_MOST_CC void llgo2_gc_wait_stw_done(void);
LLGO2_GC_MOST_CC void __llgo2_gc_safepoint(void);
LLGO2_RT_EXT _Atomic int32_t  g_idle_p_count;
LLGO2_RT_EXT _Atomic int32_t  g_spinning_m_count;
LLGO2_RT_EXT _Atomic uint32_t g_m_park_futex;
LLGO2_RT_EXT _Atomic int32_t  g_select_spinners;
LLGO2_RT_EXT llgo2_fast_mutex g_select_mu;
LLGO2_RT_EXT llgo2_fast_mutex g_rq_mu;

#if LLGO2_HAS_OS
LLGO2_RT_EXT llgo2_fast_mutex g_gc_mu;
LLGO2_RT_EXT llgo2_fast_mutex g_sched_mu;
#define GC_LOCK()      do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_gc_mu); } while (0)
#define GC_UNLOCK()    do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_gc_mu); } while (0)
#define SCHED_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_sched_mu); } while (0)
#define SCHED_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_sched_mu); } while (0)
#else
#define GC_LOCK()      ((void)0)
#define GC_UNLOCK()    ((void)0)
#define SCHED_LOCK()   ((void)0)
#define SCHED_UNLOCK() ((void)0)
#endif

// --- Inline Stack / Per-M / Bump Alloc Helpers ---

static inline uintptr_t llgo2_current_stack_top(void) {
#if LLGO2_HAS_WINDOWS
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    return (uintptr_t)hi;
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
    return (uintptr_t)pthread_get_stackaddr_np(pthread_self());
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    pthread_attr_t attr;
    uintptr_t hi = 0;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        void* sbase = NULL;
        size_t ssz = 0;
        if (pthread_attr_getstack(&attr, &sbase, &ssz) == 0) {
            hi = (uintptr_t)sbase + ssz;
        }
        pthread_attr_destroy(&attr);
    }
    return hi;
#else
    return 0;
#endif
}

static inline void llgo2_m_states_lock(void) {
    while (atomic_exchange_explicit(&g_m_states_spin, 1u, memory_order_acquire) != 0u) {
        llgo2_cpu_pause();
    }
}

static inline void llgo2_m_states_unlock(void) {
    atomic_store_explicit(&g_m_states_spin, 0u, memory_order_release);
}

static inline void llgo2_m_enter_gc_idle(llgo2_m_state* m) {
    if (!m) return;
    if (atomic_load_explicit(&m->gc_idle, memory_order_relaxed) == 0u) {
        m->idle_gc_frame = __llgo2_tls.gc_frame;
        LLGO2_TSAN_RELEASE(&g_gc_stw_active);
    }
    atomic_fetch_add_explicit(&m->gc_idle, 1u, memory_order_seq_cst);
}

static inline void llgo2_m_exit_gc_idle(llgo2_m_state* m) {
    if (!m) return;
    uint32_t prev = atomic_fetch_sub_explicit(&m->gc_idle, 1u, memory_order_seq_cst);
    if (prev == 1u) {
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_seq_cst) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
        LLGO2_TSAN_ACQUIRE(&g_gc_stw_active);
    }
}

static inline llgo2_m_state* llgo2_m_state_claim(void) {
    llgo2_m_states_lock();
    llgo2_m_state* ext = __atomic_load_n(&__llgo2_m_states_extra, __ATOMIC_RELAXED);
    if (!ext) {
        ext = (llgo2_m_state*)calloc(LLGO2_MAX_M_STATES - 1, sizeof(llgo2_m_state));
        if (ext) {
            __atomic_store_n(&__llgo2_m_states_extra, ext, __ATOMIC_RELEASE);
        }
    }
    if (ext) {
        for (int32_t i = 1; i < LLGO2_MAX_M_STATES; i++) {
            llgo2_m_state* slot = &ext[i - 1];
            uint32_t exp = 0;
            if (atomic_compare_exchange_strong_explicit(
                    &slot->in_use, &exp, 1u,
                    memory_order_acq_rel, memory_order_relaxed)) {
                atomic_store_explicit(&slot->in_c_since, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->detached, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->cur_coro, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->parked_fp, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->parked_resume_pc, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
                atomic_store_explicit(&slot->gc_idle, 0u, memory_order_relaxed);
                slot->tls_state = &__llgo2_tls;
                slot->gc_frame_slot = &__llgo2_tls.gc_frame;
                slot->idle_gc_frame = NULL;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
                slot->eh_catch_slot = (void**)&tls_eh_catch_top;
#else
                slot->eh_catch_slot = &__llgo2_tls.eh_catch_top;
#endif
                slot->gc_stack_hi = llgo2_current_stack_top();
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
                slot->mach_thread = mach_thread_self();
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
                slot->pthread_id = pthread_self();
#elif LLGO2_HAS_WINDOWS
                {
                    HANDLE cur_h = NULL;
                    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                                    &cur_h, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                    FALSE, 0);
                    slot->win_thread = cur_h;
                }
#endif
                int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_relaxed);
                while (i + 1 > hi && !atomic_compare_exchange_weak_explicit(
                        &g_m_states_hi, &hi, i + 1, memory_order_release, memory_order_relaxed)) {}
                llgo2_m_states_unlock();
                __llgo2_tls_m_state = slot;
                __llgo2_tls.cur_m = slot;
                if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
                    llgo2_gc_wait_stw_done();
                }
                return slot;
            }
        }
    }
    llgo2_m_states_unlock();
    __llgo2_tls_m_state = &__llgo2_m0_state;
    __llgo2_tls.cur_m = &__llgo2_m0_state;
    return &__llgo2_m0_state;
}

static inline void llgo2_m_state_release(llgo2_m_state* m) {
    if (!m || m == &__llgo2_m0_state) return;
    llgo2_m_states_lock();
    atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->cur_coro, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->parked_fp, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->parked_resume_pc, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    atomic_store_explicit(&m->gc_idle, 0u, memory_order_relaxed);
    m->tls_state = NULL;
    m->gc_frame_slot = NULL;
    m->idle_gc_frame = NULL;
    m->eh_catch_slot = NULL;
    uint32_t prev_det = atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel);
    if ((prev_det & LLGO2_DETACH_SYSMON) != 0u) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    mach_port_t mt = m->mach_thread;
    m->mach_thread = MACH_PORT_NULL;
    if (mt != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), mt);
    }
#elif LLGO2_HAS_WINDOWS
    HANDLE wt = m->win_thread;
    m->win_thread = NULL;
    if (wt != NULL) {
        CloseHandle(wt);
    }
#endif
    atomic_store_explicit(&m->in_use, 0u, memory_order_release);
    llgo2_m_states_unlock();
}

static inline void llgo2_record_alloc(size_t n) {
    atomic_fetch_add_explicit(&g_llgo2_total_mallocs, 1u, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, (uint64_t)n, memory_order_relaxed);
}

// --- Cross-Unit Function Prototypes ---

extern uint8_t __llgo2_zerobase;
extern const uint64_t __llgo2_staticuint64s[256];
extern const uint64_t __llgo2_zero_val64[8];
#define g_llgo2_zerobase __llgo2_zerobase

void  __llgo2_rt_init(void);
void  __llgo2_exitsyscall_slow(void* raw_m);
int64_t __llgo2_num_cpu(void);
void  __llgo2_enter_c(void);
void  __llgo2_exit_c(void);
int64_t __llgo2_set_gomaxprocs(int64_t n);
int64_t __llgo2_time_ns(void);
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap);
void* __llgo2_alloc_gc_ext(int64_t size, int64_t ptrdata, const uint8_t* gcdata);
void* __llgo2_alloc_gc_typed(const void* elem_rt, int64_t count);
void* __llgo2_alloc_gc_noscan_raw(int64_t size);
void* __llgo2_alloc_gc_noscan_raw_ex(int64_t size, bool* out_zeroed);
void* __llgo2_alloc_tlab_slow(int64_t size, int64_t ptrdata, uint64_t bitmap);
size_t __llgo2_gc_roundupsize(size_t size);
void* __llgo2_alloc(int64_t size);
void  __llgo2_gc_collect(void);

LLGO2_GC_CC llgo2_tls_state* __llgo2_tls_ptr(void);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push1(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push2(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push3(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push4(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_r1(llgo2_gc_frame* f, uint64_t k_pd, void* base, uint64_t bm);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_kr(llgo2_gc_frame* f, uint64_t kr);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_nz(llgo2_gc_frame* f, uint64_t kr);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_nz_r1(llgo2_gc_frame* f, uint64_t k_pd, void* base, uint64_t bm);
LLGO2_GC_CC void  __llgo2_gc_pop(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame* __llgo2_gc_top(void);
LLGO2_GC_CC void  __llgo2_gc_set_top(llgo2_gc_frame* f);
void  __llgo2_yield(void);
void  __llgo2_g_spawn(void* entry_fn, void* arg_ptr);
void  __llgo2_run_init_susp(void);
void* __llgo2_coro_alloc_frame(int64_t size, int64_t ptrdata, uint64_t bitmap, void* resume_fn);
LLGO2_RT_EXT void llgo2_cframe_free(void* frame);
LLGO2_RT_EXT void llgo2_cframe_release_all(llgo2_cframe_chunk* cur);
LLGO2_RT_EXT llgo2_select_state* llgo2_select_state_try_pop_small(void);
LLGO2_RT_EXT llgo2_select_state* llgo2_select_state_alloc(int64_t ncases);
LLGO2_RT_EXT void llgo2_select_state_release(llgo2_select_state* st);
void  __llgo2_coro_init_hdr(void* frame, void* resume_fn);
void  __llgo2_coro_scrub(void* frame, int64_t ptrdata);
void  __llgo2_coro_set_susp_wb(void* frame, int64_t ptrdata);
void  __llgo2_coro_save_frame(void* frame, const void* local_frame, int64_t nbytes, int64_t ptrdata);
void  __llgo2_coro_copy_payload(void* dst, const void* src, int64_t nbytes);
void  __llgo2_coro_nosuspend_enter(void);
void  __llgo2_coro_nosuspend_exit(void);
void* __llgo2_dstack_push_slow(llgo2_tls_state* tls, uint64_t payload_bytes, uint64_t bitmap);
void  __llgo2_dstack_pop_slow(llgo2_tls_state* tls, llgo2_dstack_frame* frame);
void  __llgo2_dstack_unwind_to(llgo2_dstack_frame* target);
LLGO2_RT_EXT void llgo2_dstack_release_all(llgo2_dstack_chunk* cur);
LLGO2_RT_EXT void llgo2_coro_park_on_m_fallback(llgo2_coro* cur, void* ret_out);
void* __llgo2_coro_get_susp(void);
void* __llgo2_coro_take_susp(void);
void  __llgo2_coro_set_susp(void* frame);
void  __llgo2_coro_await_child(void* child, void* ret_buf);
int32_t __llgo2_coro_resume_child(void* child, void* ret_out);
int32_t __llgo2_coro_select_resume(void* child, int64_t* out_chosen, void** case_ptrs, int64_t ncases, uint64_t is_send_mask);
void* __llgo2_eh_dyn_defer_save(void* list);
void  __llgo2_eh_dyn_defer_restore(void* list, void* saved);
void* __llgo2_sleep_park_begin(void);
void  __llgo2_sleep_park_commit(void* coro_ptr);
void  __llgo2_sleep_wake_coro(void* coro_ptr);
void* __llgo2_netpoll_open_ex(uintptr_t fd, int32_t* out_errno);
void  __llgo2_netpoll_wait_canceled(void* ctx, int32_t mode);
void  __llgo2_netpoll_retain(void* ctx);
void  __llgo2_netpoll_release(void* ctx);
void  __llgo2_netpoll_wake_deadline(void* ctx, int32_t mode);
void  __llgo2_gc_register_pool_cleanup(void* fv);
intptr_t __llgo2_netpoll_wait(void* ctx, int32_t mode);
void  __llgo2_rt_exit_main(void);
void  __llgo2_exit_fast(int32_t code);
void  __llgo2_chan_send_blocking(void* chp, void* val_ptr);
void  __llgo2_chan_recv_blocking(void* chp, void* out_val_ptr, bool* out_ok_ptr);
int64_t __llgo2_selectgo(llgo2_select_case* cases, int64_t ncases, bool has_default);
void  __llgo2_coro_select_park_blocking(void);
uint64_t* __llgo2_tls_rand_state(void);
void  __llgo2_entersyscall(void);
void  __llgo2_exitsyscall(void);
void  __llgo2_sched_ensure_bg(void);
void  __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_cgid, uintptr_t out_cpcs[3]);

LLGO2_RT_EXT _Atomic uint8_t g_legacy_select_ever_used;

LLGO2_RT_EXT _Atomic int64_t  __llgo2_pprof_block_rate;
LLGO2_RT_EXT _Atomic int32_t  __llgo2_pprof_mutex_rate;
LLGO2_RT_EXT int64_t (*volatile __llgo2_pprof_backtrace_fn)(uintptr_t* buf, int64_t cap);
LLGO2_RT_EXT void    (*volatile __llgo2_pprof_block_stk_fn)(int64_t cycles, const uintptr_t* stk, int32_t nstk);
LLGO2_RT_EXT void    (*volatile __llgo2_pprof_mutex_stk_fn)(int64_t cycles, const uintptr_t* stk, int32_t nstk);
LLGO2_RT_EXT void* __llgo2_cgo_traceback_fn;
LLGO2_RT_EXT void* __llgo2_cgo_context_fn;
LLGO2_RT_EXT void* __llgo2_cgo_symbolizer_fn;
LLGO2_RT_EXT uintptr_t __llgo2_sigpanic_trampoline_pc;
LLGO2_RT_EXT int64_t __llgo2_nanotime(void);

static inline void llgo2_prof_coro_park(llgo2_coro* c, uint8_t kind) {
    if (!c) return;
    bool enabled = (kind == 2u)
        ? (atomic_load_explicit(&__llgo2_pprof_mutex_rate, memory_order_relaxed) > 0)
        : (atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed) > 0);
    if (__builtin_expect(!enabled, 1)) {
        llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_relaxed);
        if (__builtin_expect(p != NULL, 0)) {
            atomic_store_explicit(&p->wait_t0, 0, memory_order_relaxed);
            p->wait_kind = 0;
        }
        return;
    }
    llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_acquire);
    if (__builtin_expect(!p, 0)) {
        p = (llgo2_coro_prof*)calloc(1, sizeof(llgo2_coro_prof));
        if (!p) return;
        atomic_store_explicit(&c->prof, p, memory_order_release);
    }
    int64_t (*bt)(uintptr_t*, int64_t) = __llgo2_pprof_backtrace_fn;
    p->nstk = bt ? (int32_t)bt(p->stk, 16) : 0;
    p->wait_kind = kind;
    int64_t now = __llgo2_nanotime();
    if (now == 0) now = 1;
    atomic_store_explicit(&p->wait_t0, now, memory_order_release);
}

static inline void llgo2_prof_coro_wake(llgo2_coro* c) {
    if (!c) return;
    llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_acquire);
    if (__builtin_expect(!p, 1)) return;
    int64_t t0 = atomic_load_explicit(&p->wait_t0, memory_order_relaxed);
    if (__builtin_expect(t0 == 0, 1)) return;
    t0 = atomic_exchange_explicit(&p->wait_t0, 0, memory_order_acq_rel);
    if (t0 == 0) return;
    uint8_t kind = p->wait_kind;
    p->wait_kind = 0;
    int64_t dt = __llgo2_nanotime() - t0;
    if (dt < 1) dt = 1;
    if (kind == 2u) {
        void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_mutex_stk_fn;
        if (fn) fn(dt, p->stk, p->nstk);
    } else if (kind == 1u) {
        void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_block_stk_fn;
        if (fn) fn(dt, p->stk, p->nstk);
    }
}
LLGO2_RT_EXT llgo2_coro* __llgo2_cur_g(void);
LLGO2_RT_EXT llgo2_m_state* __llgo2_cur_m(void);
#ifdef LLGO2_RT_SINGLE_TU
LLGO2_RT_EXT void llgo2_goready(llgo2_coro* g);
LLGO2_RT_EXT bool llgo2_goready_nowake(llgo2_coro* g);
LLGO2_RT_EXT void llgo2_gmp_wakep_n(int32_t count);
LLGO2_RT_EXT void llgo2_gmp_init_ext(void);
LLGO2_RT_EXT void llgo2_p_release_for_syscall(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_p_reacquire_from_syscall(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_gmp_on_set_gomaxprocs(int64_t prev, int64_t n);
#else
LLGO2_RT_WEAK_EXT void llgo2_goready(llgo2_coro* g);
LLGO2_RT_WEAK_EXT bool llgo2_goready_nowake(llgo2_coro* g);
LLGO2_RT_WEAK_EXT void llgo2_gmp_wakep_n(int32_t count);
LLGO2_RT_WEAK_EXT void llgo2_gmp_init_ext(void);
LLGO2_RT_WEAK_EXT void llgo2_p_release_for_syscall(llgo2_m_state* m);
LLGO2_RT_WEAK_EXT void llgo2_p_reacquire_from_syscall(llgo2_m_state* m);
LLGO2_RT_WEAK_EXT void llgo2_gmp_on_set_gomaxprocs(int64_t prev, int64_t n);
#endif
bool  __llgo2_iface_eq(void* va, void* da, void* vb, void* db, int64_t a_empty, int64_t b_empty);
bool LLGO2_SWIFTCALL __llgo2_type_equal_sized_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b);
bool LLGO2_SWIFTCALL __llgo2_type_equal_str_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b);

static inline bool llgo2_fast_memeq(const void* a, const void* b, int64_t sz) {
    if (sz <= 0 || a == b) return true;
    if (!a || !b) return false;
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    if (__builtin_expect(sz == 8, 0)) {
        uint64_t va, vb;
        memcpy(&va, pa, 8);
        memcpy(&vb, pb, 8);
        return va == vb;
    }
    if (__builtin_expect(sz <= 16, 0)) {
        if (sz >= 8) {
            uint64_t a0, b0, a1, b1;
            memcpy(&a0, pa, 8);
            memcpy(&b0, pb, 8);
            memcpy(&a1, pa + sz - 8, 8);
            memcpy(&b1, pb + sz - 8, 8);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        if (sz >= 4) {
            uint32_t a0, b0, a1, b1;
            memcpy(&a0, pa, 4);
            memcpy(&b0, pb, 4);
            memcpy(&a1, pa + sz - 4, 4);
            memcpy(&b1, pb + sz - 4, 4);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        return memcmp(pa, pb, (size_t)sz) == 0;
    }
    if (__builtin_expect(sz <= 32, 1)) {
        uint64_t a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa, 8);
        memcpy(&b0, pb, 8);
        memcpy(&a1, pa + 8, 8);
        memcpy(&b1, pb + 8, 8);
        memcpy(&a2, pa + sz - 16, 8);
        memcpy(&b2, pb + sz - 16, 8);
        memcpy(&a3, pa + sz - 8, 8);
        memcpy(&b3, pb + sz - 8, 8);
        return ((a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2) | (a3 ^ b3)) == 0;
    }
    return memcmp(pa, pb, (size_t)sz) == 0;
}
void  __llgo2_gopanic_marker(void);
void  __llgo2_panic_throw(void* vtable, void* data);
int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out);
LLGO2_RT_EXT bool llgo2_is_panic_helper_pc(uintptr_t raw_pc);
LLGO2_RT_EXT bool llgo2_is_transparent_wrapper_pc(void* pc);
LLGO2_RT_EXT bool llgo2_is_coro_sync_trampoline(void* child_ret_pc, void* parent_ret_pc);
#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH
LLGO2_RT_EXT void* llgo2_sjlj_panic_head(void);
LLGO2_RT_EXT bool llgo2_sjlj_panic_snap_match(void** cursor, uintptr_t next_fp, const uintptr_t** out_pcs, const uintptr_t** out_fps, int64_t* out_len, bool* out_inlined, uintptr_t* out_dfp);
#endif
void  __llgo2_coro_pool_lock(void);
void  __llgo2_coro_pool_unlock(void);
int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out);
int64_t __llgo2_pc_inl_count(uintptr_t pc);
int64_t __llgo2_pc_inl_frame(uintptr_t pc, int64_t idx, char* func_out, int64_t func_cap, int64_t* func_len_out, char* file_out, int64_t file_cap, int64_t* line_out);
int32_t __llgo2_reflect_add_off(void* ptr);
void* __llgo2_reflect_resolve_off(void* base, int32_t off);
void  __llgo2_rtti_materialize(void);
LLGO2_RT_EXT _Atomic uint8_t g_rtti_lazy_dirty;
static inline void llgo2_ensure_rtti_materialized(void) {
    if (__builtin_expect(atomic_load_explicit(&g_rtti_lazy_dirty, memory_order_acquire) != 0u, 0)) {
        __llgo2_rtti_materialize();
    }
}

#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH
#ifdef LLGO2_RT_SINGLE_TU
LLGO2_RT_EXT int32_t llgo2_sjlj_run_coro_step(llgo2_coro* c, bool is_entry);
LLGO2_RT_EXT void __llgo2_sjlj_panic_gc_mark(void* top, void* wl_ptr, void (*mark_fn)(void*, void*));
#else
LLGO2_RT_WEAK_EXT int32_t llgo2_sjlj_run_coro_step(llgo2_coro* c, bool is_entry);
LLGO2_RT_WEAK_EXT void __llgo2_sjlj_panic_gc_mark(void* top, void* wl_ptr, void (*mark_fn)(void*, void*));
#endif
#endif
LLGO2_RT_EXT void llgo2_panic_abort(void* vtable, void* data);
LLGO2_RT_EXT void llgo2_panic_abort_ex(void* vtable, void* data, const uintptr_t* snap_pcs, int64_t snap_len);
LLGO2_RT_EXT llgo2_coro_defer_slot* g_coro_defers;
LLGO2_RT_EXT size_t                 g_coro_defers_cap;
LLGO2_RT_EXT size_t                 g_coro_defers_len;
LLGO2_RT_EXT size_t                 g_coro_defers_used;
#if LLGO2_HAS_OS
LLGO2_RT_EXT llgo2_fast_mutex       g_coro_defers_mu;
#define CORO_DEFERS_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_coro_defers_mu); } while (0)
#define CORO_DEFERS_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_coro_defers_mu); } while (0)
#else
#define CORO_DEFERS_LOCK()   ((void)0)
#define CORO_DEFERS_UNLOCK() ((void)0)
#endif
LLGO2_RT_EXT void coro_defers_grow_locked(void);
LLGO2_RT_EXT llgo2_coro_defer_slot* llgo2_coro_defer_find_locked(void* coro_frame);
LLGO2_RT_EXT llgo2_coro_defer_slot* llgo2_coro_defer_get_or_insert_locked(void* coro_frame);
LLGO2_RT_EXT void llgo2_coro_defer_tombstone_locked(llgo2_coro_defer_slot* slot);
LLGO2_RT_EXT void  llgo2_dyn_defer_push_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, llgo2_defer_entry* inline_buf, void* fv);
LLGO2_RT_EXT void* llgo2_dyn_defer_pop_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, llgo2_defer_entry* inline_buf);
LLGO2_RT_EXT void* llgo2_dyn_defer_save_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, llgo2_defer_entry* inline_buf);
LLGO2_RT_EXT void  llgo2_dyn_defer_restore_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, void* saved);
LLGO2_RT_EXT void  llgo2_dyn_defer_clear_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap);
LLGO2_RT_EXT void llgo2_capture_panic_snap_raw(bool check_fault_tramp, uintptr_t** out_pcs, uintptr_t** out_fps, int64_t* out_len);
LLGO2_RT_EXT bool llgo2_clone_panic_snap(const uintptr_t* src_pcs, const uintptr_t* src_fps, int64_t len, uintptr_t** out_pcs, uintptr_t** out_fps, int64_t* out_len);
LLGO2_RT_EXT bool llgo2_fp_is_direct_defer(void* caller_fp, void* self_pc, void* defer_fp, void* drain_fp);
LLGO2_RT_EXT void llgo2_goexit_main_deadlock(void) __attribute__((noreturn));
LLGO2_RT_EXT void panic_throw_cstr(const char* msg);
LLGO2_RT_EXT void panic_throw_c_runtime_error(const char* msg);
LLGO2_RT_EXT void panic_throw_runtime_error(const char* msg);
LLGO2_RT_EXT void llgo2_format_go_float(double v, char* out, size_t out_sz, bool force_sign);
LLGO2_RT_EXT void coro_wake(llgo2_coro* c);
LLGO2_RT_EXT int64_t llgo2_walk_fp_pairs(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi, uintptr_t* pcs, uintptr_t* fps, int64_t cap);
LLGO2_RT_EXT int64_t llgo2_walk_fp_spliced(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi, uintptr_t* buf, int64_t cap);
LLGO2_RT_EXT void llgo2_pcln_ensure_init(void);
LLGO2_RT_EXT int  llgo2_pcln_classify_pc(uintptr_t raw_pc);
LLGO2_RT_EXT const char* llgo2_ext_pcln_lookup_name(uintptr_t pc, uintptr_t* entry_out);
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
typedef struct llgo2_c_fence {
    jmp_buf               jb;
    struct llgo2_c_fence* prev;
    llgo2_gc_frame*       saved_gc_frame;
    llgo2_dstack_frame*   saved_dstack_top;
    llgo2_eh_catch_slot*  saved_eh_catch_top;
    llgo2_m_state*        saved_m_state;
    uintptr_t             saved_fp;
    uintptr_t             callback_fp;
    int32_t               saved_ns_depth;
    int32_t               saved_ns_expected;
    void*                 pending_ex;
} llgo2_c_fence;
LLGO2_RT_EXT llgo2_c_fence* llgo2_c_fence_head(void);
LLGO2_RT_EXT void llgo2_c_fence_auto_probe(void);
LLGO2_RT_EXT int32_t llgo2_c_fence_probe_target(void* target_fn);
LLGO2_RT_EXT void llgo2_eh_throw_fault(void* vtable, void* data);
LLGO2_RT_EXT void llgo2_eh_ensure_snap_trimmed(llgo2_eh_exception* ex);
#endif
extern volatile int32_t __llgo2_c_fence_enabled;
extern volatile uint32_t __llgo2_c_fence_safe_token;
LLGO2_RT_EXT void* __llgo2_cgo_cb_tramp_fv;
LLGO2_RT_EXT void (*__llgo2_c_fence_longjmp_fn)(void* jb);
LLGO2_RT_EXT void (*__llgo2_c_fence_call_fn)(void (*tramp)(void*), void* args);
LLGO2_RT_EXT int32_t (*__llgo2_c_fence_probe_target_fn)(void* target_fn);
void __llgo2_c_fence_enable(void);
int32_t __llgo2_c_fence_check_site(uint32_t* site, void* target_fn);
int32_t __llgo2_c_fence_probe_addr(void* target_fn);
void __llgo2_set_cgo_cb_tramp(void* fv);
void __llgo2_call_cgo_exp(void* fn, void* a);
void __llgo2_c_fence_push(void* raw_fence, void (*lj)(void*), void* caller_fp);
void __llgo2_c_fence_pop(void* raw_fence);
void __llgo2_c_fence_rethrow(void* raw_fence) __attribute__((noreturn));
void __llgo2_c_fence_intercept_if_panicking(void);
void __llgo2_c_fence_call(void (*tramp)(void*), void* args);
void __llgo2_c_cb_enter(void* raw_state);
void __llgo2_c_cb_exit(void* raw_state);
void __llgo2_c_cb_unwind(void* raw_state);
#if defined(_WIN32) && defined(__x86_64__)
LLGO2_RT_EXT int64_t llgo2_win64_walk_frames(uintptr_t* pcs, uintptr_t* fps, int64_t cap);
#if defined(__clang__)
LLGO2_RT_EXT __attribute__((not_tail_called)) int64_t llgo2_win64_walk_spliced(uintptr_t* buf, int64_t cap, int64_t skip_top);
#else
LLGO2_RT_EXT int64_t llgo2_win64_walk_spliced(uintptr_t* buf, int64_t cap, int64_t skip_top);
#endif
#endif
#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
LLGO2_RT_EXT const char* llgo2_pe_symtab_lookup(uintptr_t pc, uintptr_t* entry_out);
#endif
#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
extern const char __ehdr_start[] __attribute__((weak, visibility("hidden")));
#endif


#include "rt_sched_inline.h"

#endif // LLGO2_RT_CORE_H
