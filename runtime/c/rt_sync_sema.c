// Runtime memory/sysctl/atomic bridges, gosched, semaphores, and P pinning.

// --- Runtime bridges for GOROOT stdlib / Plan 9 assembly ---

bool __llgo2_memequal(const void* a, const void* b, int64_t size) {
    if (size <= 0 || a == b) return true;
    if (!a || !b) {
        const uint8_t* p = (const uint8_t*)(a ? a : b);
        int64_t i = 0;
        for (; i + 8 <= size; i += 8) {
            uint64_t w;
            memcpy(&w, p + i, 8);
            if (w != 0) return false;
        }
        for (; i < size; i++) {
            if (p[i] != 0) return false;
        }
        return true;
    }
    return memcmp(a, b, (size_t)size) == 0;
}

void __llgo2_memmove(void* dst, const void* src, int64_t size) {
    if (size > 0 && dst && src) {
        if (size >= (int64_t)sizeof(void*)) llgo2_wb_range(dst, size);
        memmove(dst, src, (size_t)size);
        if (size >= (int64_t)sizeof(void*)) llgo2_wb_range(dst, size);
    }
}

int32_t __llgo2_sysctl_i32(const char* name, int64_t nlen, int32_t* out_val) {
    if (out_val) *out_val = 0;
#ifdef __APPLE__
    if (!name || nlen <= 0) return -1;
    char buf[128];
    size_t copy_len = (size_t)nlen;
    if (copy_len >= sizeof(buf)) copy_len = sizeof(buf) - 1;
    memcpy(buf, name, copy_len);
    buf[copy_len] = '\0';
    int32_t v = 0;
    size_t vsz = sizeof(v);
    if (sysctlbyname(buf, &v, &vsz, NULL, 0) != 0) return -1;
    if (out_val) *out_val = v;
    return 0;
#else
    (void)name; (void)nlen;
    return -1;
#endif
}

int32_t __llgo2_sysctl_bytes(const char* name, int64_t nlen, void* out, int64_t out_len) {
#ifdef __APPLE__
    if (!name || nlen <= 0 || !out || out_len <= 0) return -1;
    char buf[128];
    size_t copy_len = (size_t)nlen;
    if (copy_len >= sizeof(buf)) copy_len = sizeof(buf) - 1;
    memcpy(buf, name, copy_len);
    buf[copy_len] = '\0';
    size_t osz = (size_t)out_len;
    if (sysctlbyname(buf, out, &osz, NULL, 0) != 0) return -1;
    return 0;
#else
    (void)name; (void)nlen; (void)out; (void)out_len;
    return -1;
#endif
}

uint64_t __llgo2_linux_hwcap(void) {
#if defined(__linux__) && (defined(__aarch64__) || defined(__arm64__))
    return (uint64_t)getauxval(AT_HWCAP);
#else
    return 0;
#endif
}

void __llgo2_godebug_env(const char** out_ptr, int64_t* out_len) {
    const char* s = getenv("GODEBUG");
    if (s && s[0]) {
        if (out_ptr) *out_ptr = s;
        if (out_len) *out_len = (int64_t)strlen(s);
    } else {
        if (out_ptr) *out_ptr = NULL;
        if (out_len) *out_len = 0;
    }
}

// --- Real C11 atomic & multi-core pthread semaphore hooks for GOROOT sync/atomic & sync ---

bool __llgo2_atomic_cas_ptr(void** addr, void* old_val, void* new_val) {
    llgo2_wb_ptr(addr, new_val);
    LLGO2_TSAN_RELEASE(addr);
    if (__atomic_compare_exchange_n(addr, &old_val, new_val, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        LLGO2_TSAN_ACQUIRE(addr);
        return true;
    }
    return false;
}

void __llgo2_atomic_store_ptr(void** addr, void* val) {
    llgo2_wb_ptr(addr, val);
    LLGO2_TSAN_RELEASE(addr);
    __atomic_store_n(addr, val, __ATOMIC_SEQ_CST);
}

void* __llgo2_atomic_swap_ptr(void** addr, void* new_val) {
    llgo2_wb_ptr(addr, new_val);
    LLGO2_TSAN_RELEASE(addr);
    void* prev = __atomic_exchange_n(addr, new_val, __ATOMIC_SEQ_CST);
    LLGO2_TSAN_ACQUIRE(addr);
    return prev;
}

int64_t __llgo2_nanotime(void) {
    return __llgo2_time_ns();
}

static int32_t gosched_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame; (void)ret_out;
    return 0;
}

int32_t __llgo2_gosched(void) {
#if LLGO2_HAS_OS
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
    }
#endif
#if LLGO2_HAS_GMP
    llgo2_coro* cur = tls_cur_coro;
    llgo2_m_state* my_m = __llgo2_tls_m_state;
    if (cur != NULL && (!my_m || my_m->pin_depth == 0) &&
        __llgo2_tls.no_suspend_depth == 0 &&
        atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
        cur->requeue_tail = 1;
        coro_set_leaf_frame(cur, gosched_leaf_resume);
        atomic_store_explicit(&cur->g_state, LLGO2_G_WOKEN, memory_order_release);
        return 0;
    }
#endif
#if LLGO2_HAS_OS
    __llgo2_entersyscall();
    llgo2_os_yield();
    __llgo2_exitsyscall();
#endif
    return 0;
}

typedef struct __attribute__((aligned(64))) {
    llgo2_fast_mutex   mu;
    _Atomic int32_t    nwait;
    llgo2_sema_waiter* head;
    llgo2_sema_waiter* tail;
} llgo2_sema_root;

static inline void sema_enqueue_waiter_locked(llgo2_sema_root* root, llgo2_sema_waiter* w, bool lifo) {
    if (lifo) {
        w->next = root->head;
        if (root->head) root->head->prev = w;
        else root->tail = w;
        root->head = w;
    } else {
        w->prev = root->tail;
        if (root->tail) root->tail->next = w;
        else root->head = w;
        root->tail = w;
    }
}

static llgo2_sema_root g_sema_roots[64];

static void llgo2_sema_acquire_impl(uint32_t* addr, bool lifo, bool lazy_detach);

static int32_t sema_acquire_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame; (void)ret_out;
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return 0;
    uint32_t* addr = cur->leaf_sema.addr;
    bool lifo = (cur->leaf_arg1 != 0u);
    bool lazy_detach = (cur->leaf_arg2 != 0u);
    if (cur->leaf_sema.handed_off) {
        cur->leaf_sema.handed_off = 0;
        cur->leaf_sema.addr = NULL;
        return 0;
    }
    __llgo2_tls.susp_frame = NULL;
    llgo2_sema_acquire_impl(addr, lifo, lazy_detach);
    if (__llgo2_tls.susp_frame != NULL) {
        __llgo2_tls.susp_frame = NULL;
        return 1;
    }
    cur->leaf_sema.addr = NULL;
    return 0;
}

static inline bool llgo2_can_semacquire(uint32_t* addr) {
    for (;;) {
        uint32_t cur = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
        if (cur == 0) return false;
        if (__atomic_compare_exchange_n(addr, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            LLGO2_TSAN_ACQUIRE(addr);
            return true;
        }
    }
}

void __llgo2_procyield(int32_t cycles) {
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    // On Apple Silicon, `isb` takes ~12-15ns (similar to 3x x86 PAUSE), so
    // scale down Go's 30-cycle procyield budget to ~100ns per doSpin call.
    int32_t n = (cycles + 3) >> 2;
    for (int32_t i = 0; i < n; i++) {
        llgo2_cpu_pause();
    }
#else
    for (int32_t i = 0; i < cycles; i++) {
        llgo2_cpu_pause();
    }
#endif
}

bool __llgo2_can_spin(int64_t i) {
    if (i >= 4 || g_gomaxprocs <= 1) return false;
    return (atomic_load_explicit(&g_idle_p_count, memory_order_relaxed) +
            atomic_load_explicit(&g_spinning_m_count, memory_order_relaxed)) < (g_gomaxprocs - 1);
}

static void llgo2_sema_acquire_impl(uint32_t* addr, bool lifo, bool lazy_detach) {
    if (!addr) return;
    if (__builtin_expect(llgo2_can_semacquire(addr), 1)) {
        return;
    }
#if LLGO2_HAS_OS
    bool prof_enabled = lazy_detach
        ? (__builtin_expect(atomic_load_explicit(&__llgo2_pprof_mutex_rate, memory_order_relaxed) > 0, 0))
        : (__builtin_expect(atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed) > 0, 0));
    int64_t prof_t0 = prof_enabled ? __llgo2_nanotime() : 0;
    // Brief bounded spin before taking root->mu avoids semaphore queue lock
    // traffic for sub-microsecond RWMutex/Mutex critical sections (~250ns on
    // Apple Silicon ISB), while keeping MESI reads low.
    if (g_gomaxprocs > 1 && lazy_detach) {
        for (int spin = 0; spin < 24; spin++) {
            llgo2_cpu_pause();
            if (__atomic_load_n(addr, __ATOMIC_ACQUIRE) > 0) {
                if (llgo2_can_semacquire(addr)) {
                    if (prof_t0 != 0) {
                        int64_t dt = __llgo2_nanotime() - prof_t0;
                        if (dt < 1) dt = 1;
                        void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_mutex_stk_fn;
                        if (fn) fn(dt, NULL, 0);
                    }
                    return;
                }
            }
        }
    }
    llgo2_sema_root* root = &g_sema_roots[(((uintptr_t)addr) >> 3) & 63u];
    for (;;) {
        llgo2_sema_waiter w;
        w.next = NULL;
        w.prev = NULL;
        w.addr = addr;
        w.coro = NULL;
        // 3-state wake protocol: 0 = queued, 2 = sleeping in futex,
        // 1 = waker claimed & waking, 3 = waker finished touching w.
        atomic_store_explicit(&w.wake_word, 0u, memory_order_relaxed);
        w.handed_off = 0;

        llgo2_fast_lock(&root->mu);
        atomic_fetch_add_explicit(&root->nwait, 1, memory_order_seq_cst);
        if (llgo2_can_semacquire(addr)) {
            atomic_fetch_sub_explicit(&root->nwait, 1, memory_order_release);
            llgo2_fast_unlock(&root->mu);
            if (prof_t0 != 0) {
                int64_t dt = __llgo2_nanotime() - prof_t0;
                if (dt < 1) dt = 1;
                if (lazy_detach) {
                    void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_mutex_stk_fn;
                    if (fn) fn(dt, NULL, 0);
                } else {
                    void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_block_stk_fn;
                    if (fn) fn(dt, NULL, 0);
                }
            }
            return;
        }
#if LLGO2_HAS_GMP
        llgo2_coro* cur_g = tls_cur_coro;
        bool use_g_park = (cur_g != NULL && __llgo2_tls.no_suspend_depth == 0 &&
                           atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u);
        if (use_g_park) {
            llgo2_sema_waiter* gw = &cur_g->leaf_sema;
            gw->next = NULL;
            gw->prev = NULL;
            gw->addr = addr;
            gw->coro = cur_g;
            atomic_store_explicit(&gw->wake_word, 0u, memory_order_relaxed);
            gw->handed_off = 0;
            cur_g->leaf_arg1 = lifo ? 1u : 0u;
            cur_g->leaf_arg2 = lazy_detach ? 1u : 0u;
            sema_enqueue_waiter_locked(root, gw, lifo);
            coro_set_leaf_frame(cur_g, sema_acquire_leaf_resume);
            atomic_store_explicit(&cur_g->wait_reason, LLGO2_WAIT_SEMACQUIRE, memory_order_release);
            if (__builtin_expect(prof_enabled, 0)) {
                llgo2_prof_coro_park(cur_g, lazy_detach ? 2u : 1u);
            }
            atomic_store_explicit(&cur_g->g_state, LLGO2_G_PARKING, memory_order_release);
            llgo2_fast_unlock(&root->mu);
            return;
        }
#endif
        sema_enqueue_waiter_locked(root, &w, lifo);
        llgo2_fast_unlock(&root->mu);

        // Spin briefly on our stack-private wake_word (disjoint cache line from
        // *addr / RWMutex / Mutex!) so short critical sections hand off in L1
        // without MESI contention on *addr AND without kernel futex syscalls.
        if (g_gomaxprocs > 1 && lazy_detach) {
            for (int spin = 0; spin < 64; spin++) {
                if (atomic_load_explicit(&w.wake_word, memory_order_acquire) != 0u) {
                    goto finish_wait;
                }
                llgo2_cpu_pause();
            }
        }

        uint32_t expected = 0u;
        if (atomic_compare_exchange_strong_explicit(&w.wake_word, &expected, 2u,
                memory_order_acq_rel, memory_order_acquire)) {
            llgo2_m_state* my_m = __llgo2_cur_m();
            if (my_m) {
                if (!my_m->gc_stack_hi) my_m->gc_stack_hi = llgo2_current_stack_top();
                atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_SEMACQUIRE, memory_order_release);
                atomic_store_explicit(&my_m->parked_fp, (uintptr_t)__builtin_frame_address(0), memory_order_release);
            }

            // For mutex/rwmutex semaphores under multi-core GOMAXPROCS, use
            // ADR-09 lazy detach-M so microsecond lock waits stay strictly
            // bounded to GOMAXPROCS worker threads (avoiding 256-thread futex
            // & starvation-mode storms), while sysmon still detaches any thread
            // continuously blocked for >= 5ms with queued g_rq work (deadlock-free).
            bool use_lazy = lazy_detach && my_m != NULL &&
                            atomic_load_explicit(&my_m->cur_p, memory_order_relaxed) != NULL &&
                            g_gomaxprocs > 1;
            if (use_lazy) {
                llgo2_m_enter_gc_idle(my_m);
                atomic_store_explicit(&my_m->in_c_since, 1u, memory_order_relaxed);
            } else {
                __llgo2_entersyscall();
            }
            while (atomic_load_explicit(&w.wake_word, memory_order_acquire) == 2u) {
                llgo2_futex_wait(&w.wake_word, 2u);
            }
            if (use_lazy) {
                atomic_store_explicit(&my_m->in_c_since, 0u, memory_order_seq_cst);
                llgo2_m_exit_gc_idle(my_m);
                if (__builtin_expect(atomic_load_explicit(&my_m->detached, memory_order_seq_cst) != 0, 0)) {
                    __llgo2_exitsyscall_slow(my_m);
                }
            } else {
                __llgo2_exitsyscall();
            }

            if (my_m) {
                atomic_store_explicit(&my_m->parked_fp, 0u, memory_order_release);
                atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
            }
        }
finish_wait:
        while (atomic_load_explicit(&w.wake_word, memory_order_acquire) != 3u) {
            llgo2_cpu_pause();
        }
        if (w.handed_off || llgo2_can_semacquire(addr)) {
            if (w.handed_off) {
                LLGO2_TSAN_ACQUIRE(addr);
            }
            if (prof_t0 != 0) {
                int64_t dt = __llgo2_nanotime() - prof_t0;
                if (dt < 1) dt = 1;
                if (lazy_detach) {
                    void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_mutex_stk_fn;
                    if (fn) fn(dt, NULL, 0);
                } else {
                    void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_block_stk_fn;
                    if (fn) fn(dt, NULL, 0);
                }
            }
            return;
        }
    }
#else
    (void)lifo;
    (void)lazy_detach;
    for (;;) {
        if (llgo2_can_semacquire(addr)) return;
        if (sema_try_help_coro()) {
            continue;
        }
        __llgo2_yield();
    }
#endif
}

void __llgo2_sema_acquire_ex(uint32_t* addr, bool lifo) {
    llgo2_sema_acquire_impl(addr, lifo, true);
}

void __llgo2_sema_acquire(uint32_t* addr) {
    llgo2_sema_acquire_impl(addr, false, false);
}

typedef struct llgo2_synctest_sema_waiter {
    struct llgo2_synctest_sema_waiter* next;
    uint32_t*                          addr;
    llgo2_synctest_bubble*             bubble;
    _Atomic uint32_t                   wake_word;
} llgo2_synctest_sema_waiter;

static llgo2_fast_mutex g_synctest_sema_mu = { 0 };
static llgo2_synctest_sema_waiter* g_synctest_sema_head = NULL;

void __llgo2_sema_acquire_durable(uint32_t* addr) {
    if (!addr) return;
    llgo2_synctest_bubble* b = tls_cur_bubble;
    if (!b) {
        __llgo2_sema_acquire(addr);
        return;
    }
    for (;;) {
        uint32_t cur = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
        if (cur > 0) {
            if (__atomic_compare_exchange_n(addr, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
            continue;
        }
        break;
    }
    llgo2_synctest_sema_waiter w;
    w.addr = addr;
    w.bubble = b;
    atomic_store_explicit(&w.wake_word, 2u, memory_order_relaxed);
    llgo2_fast_lock(&g_synctest_sema_mu);
    for (;;) {
        uint32_t cur = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
        if (cur > 0) {
            if (__atomic_compare_exchange_n(addr, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                llgo2_fast_unlock(&g_synctest_sema_mu);
                return;
            }
            continue;
        }
        break;
    }
    w.next = g_synctest_sema_head;
    g_synctest_sema_head = &w;
    llgo2_fast_lock(&b->mu);
    b->running--;
    synctest_signal_idle_locked(b);
    llgo2_fast_unlock(&b->mu);
    llgo2_fast_unlock(&g_synctest_sema_mu);

    __llgo2_entersyscall();
    while (atomic_load_explicit(&w.wake_word, memory_order_acquire) == 2u) {
        llgo2_futex_wait(&w.wake_word, 2u);
    }
    __llgo2_exitsyscall();
}

void __llgo2_sema_release_ex(uint32_t* addr, bool handoff) {
    (void)handoff;
    if (!addr) return;
    if (__builtin_expect(atomic_load_explicit(&g_synctest_active, memory_order_relaxed) != 0, 0)) {
        llgo2_fast_lock(&g_synctest_sema_mu);
        llgo2_synctest_sema_waiter** pp = &g_synctest_sema_head;
        while (*pp != NULL) {
            llgo2_synctest_sema_waiter* w = *pp;
            if (w->addr == addr) {
                *pp = w->next;
                llgo2_synctest_bubble* b = w->bubble;
                llgo2_fast_lock(&b->mu);
                b->running++;
                llgo2_fast_unlock(&b->mu);
                atomic_store_explicit(&w->wake_word, 1u, memory_order_release);
                llgo2_futex_wake(&w->wake_word, 1);
                llgo2_fast_unlock(&g_synctest_sema_mu);
                return;
            }
            pp = &w->next;
        }
        llgo2_fast_unlock(&g_synctest_sema_mu);
    }
    LLGO2_TSAN_RELEASE(addr);
    __atomic_fetch_add(addr, 1, __ATOMIC_SEQ_CST);
#if LLGO2_HAS_OS
    llgo2_sema_root* root = &g_sema_roots[(((uintptr_t)addr) >> 3) & 63u];
    if (__builtin_expect(atomic_load_explicit(&root->nwait, memory_order_seq_cst) == 0, 1)) {
        return;
    }
    llgo2_fast_lock(&root->mu);
    if (atomic_load_explicit(&root->nwait, memory_order_relaxed) == 0) {
        llgo2_fast_unlock(&root->mu);
        return;
    }
    llgo2_sema_waiter* w = NULL;
    for (llgo2_sema_waiter* cur = root->head; cur != NULL; cur = cur->next) {
        if (cur->addr == addr) {
            w = cur;
            break;
        }
    }
    if (!w) {
        llgo2_fast_unlock(&root->mu);
        return;
    }
    if (!llgo2_can_semacquire(addr)) {
        llgo2_fast_unlock(&root->mu);
        return;
    }
    if (w->prev) w->prev->next = w->next;
    else root->head = w->next;
    if (w->next) w->next->prev = w->prev;
    else root->tail = w->prev;
    w->next = NULL;
    w->prev = NULL;
    atomic_fetch_sub_explicit(&root->nwait, 1, memory_order_release);
    w->handed_off = 1;
    llgo2_coro* wake_g = w->coro;
    llgo2_fast_unlock(&root->mu);
#if LLGO2_HAS_GMP
    if (wake_g != NULL) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_goready)
#endif
            llgo2_goready(wake_g);
        return;
    }
#endif
    uint32_t prev = atomic_exchange_explicit(&w->wake_word, 1u, memory_order_acq_rel);
    if (prev == 2u) {
        llgo2_futex_wake(&w->wake_word, 1);
    }
    atomic_store_explicit(&w->wake_word, 3u, memory_order_release);
#endif
}

void __llgo2_sema_release(uint32_t* addr) {
    __llgo2_sema_release_ex(addr, false);
}

// Per-P mutual exclusion for sync.Pool's runtime_procPin / runtime_procUnpin.
// Fast path in GMP mode: current M exclusively owns cur_p (0 atomics, 0 mutexes!).
// Fallback for non-GMP / detached threads: sharded 4-byte llgo2_fast_mutex.
#if LLGO2_HAS_OS
static llgo2_fast_mutex g_pin_mu[64];
static _Atomic int64_t g_pin_tid_seq = 0;
static LLGO2_TLS int64_t tls_pin_tid = -1;
#endif

int64_t __llgo2_cur_pid(void) {
#if LLGO2_HAS_OS
    int64_t np = __atomic_load_n(&g_gomaxprocs, __ATOMIC_ACQUIRE);
    if (np < 1) np = 1;
    if (np > 64) np = 64;
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        llgo2_p* p = atomic_load_explicit(&m->cur_p, memory_order_relaxed);
        if (__builtin_expect(p != NULL, 1)) {
            int32_t id = p->id;
            return (id < np) ? (int64_t)id : (int64_t)(id % np);
        }
    }
    int64_t tid = tls_pin_tid;
    if (tid < 0) {
        tid = atomic_fetch_add_explicit(&g_pin_tid_seq, 1, memory_order_relaxed);
        tls_pin_tid = tid;
    }
    return tid % np;
#else
    return 0;
#endif
}

int64_t __llgo2_proc_pin(void) {
#if LLGO2_HAS_OS
    llgo2_m_state* m = __llgo2_tls_m_state;
    int64_t np = __atomic_load_n(&g_gomaxprocs, __ATOMIC_ACQUIRE);
    if (np < 1) np = 1;
    if (np > 64) np = 64;
    if (__builtin_expect(m != NULL, 1)) {
        if (m->pin_depth > 0) {
            m->pin_depth++;
            return (int64_t)m->pin_pid;
        }
        llgo2_p* p = atomic_load_explicit(&m->cur_p, memory_order_relaxed);
        if (__builtin_expect(p != NULL && p->id < np &&
            atomic_load_explicit(&g_pin_use_locks, memory_order_acquire) == 0u, 1)) {
            int32_t pid = p->id;
            m->pin_pid = pid;
            m->pin_depth = 1;
            m->pin_locked = 0;
            return (int64_t)pid;
        }
    }
    if (tls_pin_tid < 0) {
        tls_pin_tid = atomic_fetch_add_explicit(&g_pin_tid_seq, 1, memory_order_relaxed);
    }
    int32_t pid = (int32_t)(tls_pin_tid % np);
    llgo2_fast_lock(&g_pin_mu[pid]);
    LLGO2_TSAN_ACQUIRE(&g_pin_mu[pid]);
    if (m) {
        m->pin_pid = pid;
        m->pin_depth = 1;
        m->pin_locked = 1;
    }
    return (int64_t)pid;
#else
    return 0;
#endif
}

void __llgo2_proc_unpin(void) {
#if LLGO2_HAS_OS
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m == NULL || m->pin_depth <= 0, 0)) return;
    m->pin_depth--;
    if (m->pin_depth == 0 && __builtin_expect(m->pin_locked != 0, 0)) {
        m->pin_locked = 0;
        LLGO2_TSAN_RELEASE(&g_pin_mu[m->pin_pid]);
        llgo2_fast_unlock(&g_pin_mu[m->pin_pid]);
    }
#endif
}

// --- OS / Syscall / Time / Args / Env runtime hooks for real GOROOT syscall, time, os ---

