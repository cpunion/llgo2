// Core runtime globals, Per-M TLS state, and lightweight primitives.
// Kept minimal so small programs link without pulling in optional subsystems
// (map, netpoll, reflectcall, synctest, pclntab) from libllgo2_rt.a.

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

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
LLGO2_RT_DEF LLGO2_TLS uint8_t* tls_bump_cur = NULL;
LLGO2_RT_DEF LLGO2_TLS uint8_t* tls_bump_end = NULL;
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

void __llgo2_exitsyscall_slow(void* raw_m) {
    llgo2_m_state* m = (llgo2_m_state*)raw_m;
    if (!m) return;
    if (atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel) != 0) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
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
    const char* env = getenv("GOMAXPROCS");
    if (!env || !env[0]) {
        env = getenv("LLGO2_GOMAXPROCS");
    }
    if (env && env[0]) {
        int64_t n = strtoll(env, NULL, 10);
        if (n >= 1 && n <= 64) {
            g_gomaxprocs = n;
        }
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
    if (n >= 1 && n <= 64) {
        g_gomaxprocs = n;
    }
    return prev;
}

int64_t __llgo2_time_ns(void) {
#if LLGO2_HAS_PTHREAD
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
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
