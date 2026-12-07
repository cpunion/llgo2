// Core runtime globals, Per-M TLS state, and lightweight primitives.
// Kept minimal so small programs link without pulling in optional subsystems
// (map, netpoll, reflectcall, synctest, pclntab) from libllgo2_rt.a.

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

// Static read-only tables for zero-allocation interface boxing (bool, uint8,
// small integers 0..255, and compile-time zero values <= 64 bytes).
const uint64_t __llgo2_staticuint64s[256] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127,
    128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
    144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
    160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175,
    176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191,
    192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207,
    208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223,
    224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
    240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255,
};
const uint64_t __llgo2_zero_val64[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };

// Concurrent tri-color hybrid write-barrier enable flag (0 = idle, 1 = concurrent mark active).
_Atomic uint32_t __llgo2_wb_enabled = 0;

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Atomic int64_t __llgo2_cwrap_count = 0;
_Atomic int64_t __llgo2_in_c_count = 0;
_Atomic int64_t __llgo2_sysmon_tick_count = 0;

LLGO2_RT_DEF _Atomic int64_t  g_detached_m_count = 0;
LLGO2_RT_DEF _Atomic int64_t  g_gc_parked_threads = 0;
LLGO2_RT_DEF _Atomic uint32_t g_gc_active_atomic = 0;
LLGO2_RT_DEF int64_t          g_gomaxprocs = 1;

llgo2_m_state __llgo2_m_states[LLGO2_MAX_M_STATES];
LLGO2_RT_DEF _Atomic int32_t  g_m_states_hi = 1;
LLGO2_RT_DEF _Atomic uint32_t g_m_states_spin = 0;
LLGO2_TLS llgo2_m_state* __llgo2_tls_m_state = &__llgo2_m_states[0];

LLGO2_RT_DEF _Atomic uint64_t g_llgo2_total_mallocs = 0;
LLGO2_RT_DEF _Atomic uint64_t g_llgo2_total_alloc_bytes = 0;
LLGO2_TLS void*                 __llgo2_tls_mc = NULL;
LLGO2_RT_DEF int64_t*         g_mprof_rate_ptr = NULL;
LLGO2_RT_DEF LLGO2_TLS uint8_t tls_in_mprof = 0;
LLGO2_RT_DEF int64_t          (*g_mprof_next_sample_fn)(int64_t rate) = NULL;
LLGO2_RT_DEF uint32_t         (*g_mprof_record_alloc_fn)(int64_t prof_sz) = NULL;
LLGO2_RT_DEF void             (*g_mprof_record_free_stw_fn)(uint32_t bid) = NULL;

// Shared scheduler / synctest / coroutine state (zero-initialized BSS so
// small single-threaded programs never pull rt_coro_sched.o from rt.a).
LLGO2_RT_DEF _Atomic int32_t g_synctest_active = 0;
LLGO2_RT_DEF LLGO2_TLS llgo2_synctest_bubble* tls_cur_bubble = NULL;
LLGO2_RT_DEF llgo2_coro* g_all_coros = NULL;
LLGO2_RT_DEF llgo2_coro* g_rq_head = NULL;
LLGO2_RT_DEF llgo2_coro* g_rq_tail = NULL;
LLGO2_RT_DEF LLGO2_TLS llgo2_coro* tls_cur_coro = NULL;
LLGO2_RT_DEF llgo2_chan* g_all_chans = NULL;
LLGO2_RT_DEF _Atomic int64_t g_total_coros = 0;
LLGO2_RT_DEF _Atomic int64_t g_busy_workers = 0;
LLGO2_RT_DEF _Atomic bool    g_sched_done = false;
LLGO2_RT_DEF bool            g_multi_core = false;
LLGO2_RT_DEF llgo2_coro_chunk* g_coro_chunks = NULL;
LLGO2_RT_DEF llgo2_fast_mutex  g_coro_pool_mu = { 0 };
LLGO2_RT_DEF _Atomic bool g_bg_workers_started = false;
LLGO2_RT_DEF _Atomic bool g_main_is_coro = false;

LLGO2_RT_DEF llgo2_p          g_ps[LLGO2_MAX_P];
LLGO2_RT_DEF llgo2_coro       g_main_coro;
LLGO2_RT_DEF _Atomic uint32_t g_gmp_active = 0;
LLGO2_RT_DEF _Atomic uint8_t  g_legacy_select_ever_used = 0;
LLGO2_RT_DEF _Atomic uint32_t g_gc_stw_active = 0;

LLGO2_RT_DEF LLGO2_COLD_SIZE __attribute__((noinline)) void llgo2_gc_wait_stw_done(void) {
    while (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
        llgo2_futex_wait(&g_gc_stw_active, 1u);
    }
}
LLGO2_RT_DEF _Atomic int32_t  g_idle_p_count = 0;
LLGO2_RT_DEF _Atomic int32_t  g_spinning_m_count = 0;
LLGO2_RT_DEF _Atomic uint32_t g_m_park_futex = 0;
LLGO2_RT_DEF _Atomic int32_t  g_m_park_waiters = 0;
LLGO2_RT_DEF _Atomic int32_t  g_select_spinners = 0;
LLGO2_RT_DEF llgo2_fast_mutex g_select_mu = { 0 };
LLGO2_RT_DEF llgo2_fast_mutex g_rq_mu = { 0 };

#if LLGO2_HAS_PTHREAD
LLGO2_RT_DEF llgo2_fast_mutex g_gc_mu = { 0 };
LLGO2_RT_DEF llgo2_fast_mutex g_sched_mu = { 0 };
LLGO2_RT_DEF _Atomic uint32_t g_sched_futex = 0;
LLGO2_RT_DEF _Atomic int64_t  g_sched_waiters_atomic = 0;
LLGO2_RT_DEF _Atomic int64_t  g_sched_sleeping = 0;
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
    if (atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel) != 0) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
#if LLGO2_HAS_STACKFUL
    if (atomic_load_explicit(&g_gmp_active, memory_order_acquire) != 0 &&
        atomic_load_explicit(&m->cur_p, memory_order_acquire) == NULL) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_p_reacquire_from_syscall)
#endif
            llgo2_p_reacquire_from_syscall(m);
    }
#endif
}

void __llgo2_rt_init(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].in_c_since, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].detached, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].cur_coro, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].parked_fp, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].parked_resume_pc, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].gc_idle, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].busy_depth, 0, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].in_use, 1u, memory_order_relaxed);
    __llgo2_m_states[0].gc_stack_hi = llgo2_current_stack_top();
    __llgo2_m_states[0].is_m0 = 1;
    atomic_store_explicit(&__llgo2_m_states[0].in_switch, 0u, memory_order_relaxed);
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    __llgo2_m_states[0].mach_thread = mach_thread_self();
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    __llgo2_m_states[0].pthread_id = pthread_self();
    atomic_store_explicit(&__llgo2_m_states[0].stw_state, 0u, memory_order_relaxed);
    __llgo2_m_states[0].stw_sp = 0;
    __llgo2_m_states[0].stw_nregs = 0;
#endif
    __llgo2_tls_m_state = &__llgo2_m_states[0];
#if LLGO2_HAS_PTHREAD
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
#if LLGO2_HAS_STACKFUL
    for (int32_t i = 0; i < LLGO2_MAX_P; i++) {
        g_ps[i].id = i;
        g_ps[i].rng_state = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(i + 1) * 0xbf58476d1ce4e5b9ULL);
        atomic_store_explicit(&g_ps[i].status, LLGO2_P_IDLE, memory_order_relaxed);
        atomic_store_explicit(&g_ps[i].runq_head, 0u, memory_order_relaxed);
        atomic_store_explicit(&g_ps[i].runq_tail, 0u, memory_order_relaxed);
        atomic_store_explicit(&g_ps[i].runnext, (llgo2_coro*)NULL, memory_order_relaxed);
    }
    atomic_store_explicit(&g_ps[0].status, LLGO2_P_RUNNING, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].cur_p, &g_ps[0], memory_order_relaxed);
    __llgo2_m_states[0].old_p = &g_ps[0];
    atomic_store_explicit(&g_idle_p_count, (int32_t)(g_gomaxprocs - 1), memory_order_relaxed);

    uintptr_t mhi = __llgo2_m_states[0].gc_stack_hi;
    g_main_coro.stack_hi = mhi;
    g_main_coro.stack_lo = (mhi > (8u * 1024u * 1024u)) ? (mhi - (8u * 1024u * 1024u)) : 0;
    g_main_coro.is_main = 1;
    g_main_coro.is_stackful = 1;
    g_main_coro.gid = 1;
    atomic_store_explicit(&g_main_coro.g_state, LLGO2_G_RUNNING, memory_order_relaxed);
    tls_cur_coro = &g_main_coro;
#endif
}

void __llgo2_rt_exit_main(void) {
    extern void __llgo2_timer_wake(void);
    __llgo2_timer_wake();
#if LLGO2_HAS_STACKFUL
    // If main() resumed and completed on a worker M rather than OS thread 0 (M0),
    // exit cleanly via exit(0) (flushing stdio/atexit) instead of returning into
    // M0's dyld start frame on a worker pthread.
    if (__llgo2_tls_m_state != &__llgo2_m_states[0]) {
        fflush(NULL);
        exit(0);
    }
#endif
}

int64_t __llgo2_num_cpu(void) {
#if LLGO2_HAS_PTHREAD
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
    int64_t prev = g_gomaxprocs;
    if (n >= 1 && n <= LLGO2_MAX_P) {
        g_gomaxprocs = n;
#if LLGO2_HAS_STACKFUL
        int32_t idle = 0;
        for (int32_t i = 0; i < (int32_t)n; i++) {
            if (atomic_load_explicit(&g_ps[i].status, memory_order_acquire) == LLGO2_P_IDLE) {
                idle++;
            }
        }
        atomic_store_explicit(&g_idle_p_count, idle, memory_order_release);
#endif
    }
    return prev;
}

int64_t __llgo2_time_ns(void) {
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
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
    return atomic_compare_exchange_strong((_Atomic int64_t*)state, &expected, 1);
}

void __llgo2_mutex_unlock(int64_t* state) {
    atomic_store((_Atomic int64_t*)state, 0);
}

void __llgo2_wg_add(int64_t* state, int64_t delta) {
    atomic_fetch_add((_Atomic int64_t*)state, delta);
}

bool __llgo2_wg_is_zero(int64_t* state) {
    return atomic_load((_Atomic int64_t*)state) <= 0;
}

int64_t __llgo2_atomic_add64(int64_t* p, int64_t delta) {
    return atomic_fetch_add((_Atomic int64_t*)p, delta) + delta;
}

int64_t __llgo2_atomic_load64(int64_t* p) {
    return atomic_load((_Atomic int64_t*)p);
}

void* __llgo2_alloc(int64_t size) {
    return __llgo2_alloc_gc(size, 0, 0);
}

static LLGO2_TLS uint64_t tls_llgo2_rand_state = 0;

uint64_t* __llgo2_tls_rand_state(void) {
    return &tls_llgo2_rand_state;
}
