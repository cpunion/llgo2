// Dynamic plugin loader (dlopen/dlsym) and async-signal-safe SIGPROF CPU profiler.

// --- Dynamic plugin loader helpers (dlopen / dlsym) ---

void* __llgo2_dlopen(const char* path, int64_t path_len, char* errbuf, int64_t errcap, int64_t* out_errlen) {
    if (out_errlen) *out_errlen = 0;
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    if (!path || path_len <= 0) {
        const char* msg = "empty plugin path";
        int64_t n = (int64_t)strlen(msg);
        if (errbuf && errcap > 0) {
            if (n > errcap) n = errcap;
            memcpy(errbuf, msg, (size_t)n);
            if (out_errlen) *out_errlen = n;
        }
        return NULL;
    }
    char* p = (char*)malloc((size_t)path_len + 1);
    if (!p) return NULL;
    memcpy(p, path, (size_t)path_len);
    p[path_len] = '\0';
    void* h = dlopen(p, RTLD_NOW | RTLD_GLOBAL);
    free(p);
    if (!h) {
        const char* err = dlerror();
        if (!err) err = "dlopen failed";
        int64_t n = (int64_t)strlen(err);
        if (errbuf && errcap > 0) {
            if (n > errcap) n = errcap;
            memcpy(errbuf, err, (size_t)n);
            if (out_errlen) *out_errlen = n;
        }
    }
    return h;
#else
    (void)path; (void)path_len;
    const char* msg = "plugin: not implemented";
    int64_t n = (int64_t)strlen(msg);
    if (errbuf && errcap > 0) {
        if (n > errcap) n = errcap;
        memcpy(errbuf, msg, (size_t)n);
        if (out_errlen) *out_errlen = n;
    }
    return NULL;
#endif
}

void* __llgo2_dlsym(void* h, const char* name, int64_t name_len, char* errbuf, int64_t errcap, int64_t* out_errlen) {
    if (out_errlen) *out_errlen = 0;
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    if (!h || !name || name_len <= 0) return NULL;
    char* s = (char*)malloc((size_t)name_len + 1);
    if (!s) return NULL;
    memcpy(s, name, (size_t)name_len);
    s[name_len] = '\0';
    void* sym = dlsym(h, s);
    free(s);
    if (!sym) {
        const char* err = dlerror();
        if (!err) err = "symbol not found";
        int64_t n = (int64_t)strlen(err);
        if (errbuf && errcap > 0) {
            if (n > errcap) n = errcap;
            memcpy(errbuf, err, (size_t)n);
            if (out_errlen) *out_errlen = n;
        }
    }
    return sym;
#else
    (void)h; (void)name; (void)name_len; (void)errbuf; (void)errcap;
    return NULL;
#endif
}

// --- Async-signal-safe SIGPROF (ITIMER_PROF) / Windows sampler CPU profiler ---

#if (LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))) || LLGO2_HAS_WINDOWS
#define LLGO2_PPROF_RING_CAP 4096
#define LLGO2_PPROF_MAX_FRAMES 8

typedef struct {
    uint32_t depth;
    uintptr_t pcs[LLGO2_PPROF_MAX_FRAMES];
} llgo2_pprof_sample;

static llgo2_pprof_sample* g_pprof_ring = NULL;
static _Atomic uint32_t g_pprof_head = 0;
static _Atomic uint32_t g_pprof_tail = 0;
static _Atomic int32_t g_pprof_active = 0;
static _Atomic int32_t g_pprof_hdr_pending = 0;
static _Atomic int32_t g_pprof_eof_pending = 0;
static _Atomic int64_t g_pprof_hz = 100;
static LLGO2_TLS void* tls_pprof_label = NULL;
#endif

#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
static void llgo2_sigprof_handler(int sig, siginfo_t* info, void* uctx) {
    (void)sig;
    (void)info;
    if (!atomic_load_explicit(&g_pprof_active, memory_order_acquire)) return;
    uintptr_t pc = 0, fp = 0, lr = 0;
#if defined(__APPLE__) && defined(__aarch64__)
    ucontext_t* uc = (ucontext_t*)uctx;
    if (uc && uc->uc_mcontext) {
        pc = (uintptr_t)uc->uc_mcontext->__ss.__pc;
        fp = (uintptr_t)uc->uc_mcontext->__ss.__fp;
        lr = (uintptr_t)uc->uc_mcontext->__ss.__lr;
    }
#elif defined(__APPLE__) && defined(__x86_64__)
    ucontext_t* uc = (ucontext_t*)uctx;
    if (uc && uc->uc_mcontext) {
        pc = (uintptr_t)uc->uc_mcontext->__ss.__rip;
        fp = (uintptr_t)uc->uc_mcontext->__ss.__rbp;
    }
#elif defined(__linux__) && defined(__aarch64__)
    ucontext_t* uc = (ucontext_t*)uctx;
    if (uc) {
        pc = (uintptr_t)uc->uc_mcontext.pc;
        fp = (uintptr_t)uc->uc_mcontext.regs[29];
        lr = (uintptr_t)uc->uc_mcontext.regs[30];
    }
#elif defined(__linux__) && defined(__x86_64__)
    ucontext_t* uc = (ucontext_t*)uctx;
    if (uc) {
        pc = (uintptr_t)uc->uc_mcontext.gregs[16]; // REG_RIP
        fp = (uintptr_t)uc->uc_mcontext.gregs[10]; // REG_RBP
    }
#else
    (void)uctx;
#endif
    if (pc == 0 || !g_pprof_ring) return;
    uint32_t tail = atomic_load_explicit(&g_pprof_tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&g_pprof_head, memory_order_acquire);
    if ((tail - head) >= LLGO2_PPROF_RING_CAP - 1) return;
    llgo2_pprof_sample* s = &g_pprof_ring[tail & (LLGO2_PPROF_RING_CAP - 1)];
    uint32_t d = 0;
    s->pcs[d++] = pc + 1; // Go runtime/pprof subtracts 1 from each PC when symbolizing
    if (lr != 0 && d < LLGO2_PPROF_MAX_FRAMES) {
        s->pcs[d++] = lr;
    }
    uintptr_t cur_fp = fp;
    uintptr_t base_fp = fp;
    while (d < LLGO2_PPROF_MAX_FRAMES && cur_fp != 0 && (cur_fp & 15) == 0 &&
           cur_fp >= base_fp && (cur_fp - base_fp) < (512u * 1024u)) {
        uintptr_t* frame = (uintptr_t*)cur_fp;
        uintptr_t next_fp = frame[0];
        uintptr_t ret_pc = frame[1];
        if (ret_pc == 0 || next_fp <= cur_fp || (next_fp - cur_fp) > (256u * 1024u)) break;
        if (d == 0 || s->pcs[d - 1] != ret_pc) {
            s->pcs[d++] = ret_pc;
        }
        cur_fp = next_fp;
    }
    s->depth = d;
    atomic_store_explicit(&g_pprof_tail, tail + 1, memory_order_release);
}
#elif LLGO2_HAS_WINDOWS
static HANDLE g_win_pprof_thread = NULL;

static DWORD WINAPI llgo2_win_pprof_sampler(LPVOID arg) {
    (void)arg;
    HANDLE proc = GetCurrentProcess();
    while (atomic_load_explicit(&g_pprof_active, memory_order_acquire)) {
        int64_t hz = atomic_load_explicit(&g_pprof_hz, memory_order_relaxed);
        DWORD sleep_ms = (hz > 0) ? (DWORD)(1000 / hz) : 10u;
        if (sleep_ms < 1u) sleep_ms = 1u;
        Sleep(sleep_ms);
        if (!atomic_load_explicit(&g_pprof_active, memory_order_acquire)) break;

        HANDLE targets[64];
        int ntargets = 0;
        llgo2_m_states_lock();
        int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        for (int32_t i = 0; i < m_hi && ntargets < 64; i++) {
            llgo2_m_state* m = llgo2_m_state_at(i);
            if (!m || !atomic_load_explicit(&m->in_use, memory_order_acquire)) continue;
            if (!m->win_thread) continue;
            if (atomic_load_explicit(&m->gc_idle, memory_order_relaxed) != 0u) continue;
            if (atomic_load_explicit(&m->wait_reason, memory_order_relaxed) != LLGO2_WAIT_RUNNING) continue;
            HANDLE dup = NULL;
            if (DuplicateHandle(proc, m->win_thread, proc, &dup,
                                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, 0) && dup) {
                targets[ntargets++] = dup;
            }
        }
        llgo2_m_states_unlock();

        for (int i = 0; i < ntargets; i++) {
            HANDLE h = targets[i];
            uintptr_t pc = 0, lr = 0;
            BOOL ok = FALSE;
            if (SuspendThread(h) != (DWORD)-1) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_CONTROL;
                ok = GetThreadContext(h, &ctx);
                ResumeThread(h);
                if (ok) {
#if defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
                    pc = (uintptr_t)ctx.Pc;
                    lr = (uintptr_t)ctx.Lr;
#elif defined(_M_X64) || defined(__x86_64__)
                    pc = (uintptr_t)ctx.Rip;
#endif
                }
            }
            CloseHandle(h);
            if (ok && pc != 0 && g_pprof_ring) {
                uint32_t tail = atomic_load_explicit(&g_pprof_tail, memory_order_relaxed);
                uint32_t head = atomic_load_explicit(&g_pprof_head, memory_order_acquire);
                if ((tail - head) < LLGO2_PPROF_RING_CAP - 1) {
                    llgo2_pprof_sample* s = &g_pprof_ring[tail & (LLGO2_PPROF_RING_CAP - 1)];
                    uint32_t d = 0;
                    s->pcs[d++] = pc + 1;
                    if (lr != 0 && d < LLGO2_PPROF_MAX_FRAMES) {
                        s->pcs[d++] = lr;
                    }
                    s->depth = d;
                    atomic_store_explicit(&g_pprof_tail, tail + 1, memory_order_release);
                }
            }
        }
    }
    return 0;
}
#endif

void __llgo2_pprof_set_cpu_rate(int64_t hz) {
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    if (hz > 0) {
        if (hz > 1000) hz = 1000;
        if (!g_pprof_ring) {
            g_pprof_ring = (llgo2_pprof_sample*)calloc(LLGO2_PPROF_RING_CAP, sizeof(llgo2_pprof_sample));
            if (!g_pprof_ring) return;
        }
        atomic_store_explicit(&g_pprof_active, 0, memory_order_release);
        atomic_store_explicit(&g_pprof_head, 0, memory_order_release);
        atomic_store_explicit(&g_pprof_tail, 0, memory_order_release);
        atomic_store_explicit(&g_pprof_hz, hz, memory_order_release);
        atomic_store_explicit(&g_pprof_hdr_pending, 1, memory_order_release);
        atomic_store_explicit(&g_pprof_eof_pending, 0, memory_order_release);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = llgo2_sigprof_handler;
        sa.sa_flags = SA_SIGINFO | SA_RESTART;
        sigaction(SIGPROF, &sa, NULL);
        atomic_store_explicit(&g_pprof_active, 1, memory_order_release);
        struct itimerval it;
        memset(&it, 0, sizeof(it));
        int64_t usec = 1000000LL / hz;
        if (usec < 1000) usec = 1000;
        it.it_interval.tv_sec = usec / 1000000LL;
        it.it_interval.tv_usec = (suseconds_t)(usec % 1000000LL);
        it.it_value = it.it_interval;
        setitimer(ITIMER_PROF, &it, NULL);
    } else {
        struct itimerval it;
        memset(&it, 0, sizeof(it));
        setitimer(ITIMER_PROF, &it, NULL);
        atomic_store_explicit(&g_pprof_active, 0, memory_order_release);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_IGN;
        sigaction(SIGPROF, &sa, NULL);
        atomic_store_explicit(&g_pprof_eof_pending, 1, memory_order_release);
    }
#elif LLGO2_HAS_WINDOWS
    if (hz > 0) {
        if (hz > 1000) hz = 1000;
        if (g_win_pprof_thread != NULL) {
            atomic_store_explicit(&g_pprof_active, 0, memory_order_release);
            WaitForSingleObject(g_win_pprof_thread, 5000);
            CloseHandle(g_win_pprof_thread);
            g_win_pprof_thread = NULL;
        }
        if (!g_pprof_ring) {
            g_pprof_ring = (llgo2_pprof_sample*)calloc(LLGO2_PPROF_RING_CAP, sizeof(llgo2_pprof_sample));
            if (!g_pprof_ring) return;
        }
        atomic_store_explicit(&g_pprof_head, 0, memory_order_release);
        atomic_store_explicit(&g_pprof_tail, 0, memory_order_release);
        atomic_store_explicit(&g_pprof_hz, hz, memory_order_release);
        atomic_store_explicit(&g_pprof_hdr_pending, 1, memory_order_release);
        atomic_store_explicit(&g_pprof_eof_pending, 0, memory_order_release);
        atomic_store_explicit(&g_pprof_active, 1, memory_order_release);
        g_win_pprof_thread = CreateThread(NULL, 0, llgo2_win_pprof_sampler, NULL, 0, NULL);
    } else {
        atomic_store_explicit(&g_pprof_active, 0, memory_order_release);
        if (g_win_pprof_thread != NULL) {
            WaitForSingleObject(g_win_pprof_thread, 5000);
            CloseHandle(g_win_pprof_thread);
            g_win_pprof_thread = NULL;
        }
        atomic_store_explicit(&g_pprof_eof_pending, 1, memory_order_release);
    }
#else
    (void)hz;
#endif
}

int64_t __llgo2_pprof_read_cpu(uint64_t* out_data, int64_t cap, int64_t* out_nrecs, int32_t* out_eof) {
    if (out_nrecs) *out_nrecs = 0;
    if (out_eof) *out_eof = 1;
#if (LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))) || LLGO2_HAS_WINDOWS
    int64_t pos = 0;
    int64_t nrecs = 0;
    if (atomic_exchange_explicit(&g_pprof_hdr_pending, 0, memory_order_acq_rel) != 0) {
        if (out_data && cap >= 3) {
            int64_t hz = atomic_load_explicit(&g_pprof_hz, memory_order_acquire);
            if (hz <= 0) hz = 100;
            out_data[pos++] = 3;
            out_data[pos++] = 0;
            out_data[pos++] = (uint64_t)hz;
            nrecs++;
        }
    }
    uint32_t head = atomic_load_explicit(&g_pprof_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&g_pprof_tail, memory_order_acquire);
    while (g_pprof_ring && head != tail) {
        llgo2_pprof_sample* s = &g_pprof_ring[head & (LLGO2_PPROF_RING_CAP - 1)];
        uint32_t d = s->depth;
        if (d > LLGO2_PPROF_MAX_FRAMES) d = LLGO2_PPROF_MAX_FRAMES;
        if (d == 0) {
            head++;
            continue;
        }
        int64_t need = 3 + (int64_t)d;
        if (!out_data || pos + need > cap) break;
        out_data[pos++] = (uint64_t)need;
        out_data[pos++] = 0; // timestamp
        out_data[pos++] = 1; // count
        for (uint32_t i = 0; i < d; i++) {
            out_data[pos++] = (uint64_t)s->pcs[i];
        }
        nrecs++;
        head++;
    }
    atomic_store_explicit(&g_pprof_head, head, memory_order_release);
    if (out_nrecs) *out_nrecs = nrecs;
    int32_t eof = (atomic_load_explicit(&g_pprof_eof_pending, memory_order_acquire) != 0 && head == tail) ? 1 : 0;
    if (out_eof) *out_eof = eof;
    return pos;
#else
    (void)out_data; (void)cap;
    return 0;
#endif
}

void __llgo2_pprof_set_label(void* p) {
#if (LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))) || LLGO2_HAS_WINDOWS
    tls_pprof_label = p;
    if (tls_cur_coro) {
        tls_cur_coro->prof_label = p;
    }
#else
    (void)p;
#endif
}

void* __llgo2_pprof_get_label(void) {
#if (LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))) || LLGO2_HAS_WINDOWS
    return tls_pprof_label;
#else
    return NULL;
#endif
}

// --- Goroutine / Block / Mutex / ThreadCreate / CgoTraceback profiling ---

extern int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap);

#define LLGO2_PPROF_PROF_FRAMES 16
#define LLGO2_PPROF_BUCKETS     256
#define LLGO2_PPROF_THREADS_CAP 128

typedef struct {
    int64_t   count;
    int64_t   cycles;
    int32_t   nstk;
    uint64_t  hash;
    uintptr_t stk[LLGO2_PPROF_PROF_FRAMES];
} llgo2_pprof_block_bucket;

typedef struct {
    llgo2_fast_mutex         mu;
    int32_t                  used;
    _Atomic uint64_t         seq;
    llgo2_pprof_block_bucket buckets[LLGO2_PPROF_BUCKETS];
} llgo2_pprof_table;

static llgo2_pprof_table g_pprof_block_tbl = {0};
static llgo2_pprof_table g_pprof_mutex_tbl = {0};

typedef struct {
    int32_t   nstk;
    uintptr_t stk[LLGO2_PPROF_PROF_FRAMES];
} llgo2_pprof_thread_rec;

static llgo2_fast_mutex       g_pprof_thread_mu = { 0 };
static int32_t                g_pprof_thread_count = 0;
static llgo2_pprof_thread_rec g_pprof_threads[LLGO2_PPROF_THREADS_CAP];

static void llgo2_pprof_record_table(llgo2_pprof_table* tbl, int64_t cycles, const uintptr_t* stk_in, int32_t nstk_in) {
    if (!tbl || cycles <= 0) return;
    uintptr_t local_stk[LLGO2_PPROF_PROF_FRAMES];
    const uintptr_t* stk = stk_in;
    int32_t nstk = nstk_in;
    if (!stk || nstk <= 0) {
        int64_t n = __llgo2_backtrace(local_stk, LLGO2_PPROF_PROF_FRAMES);
        nstk = (int32_t)n;
        stk = local_stk;
    }
    if (nstk > LLGO2_PPROF_PROF_FRAMES) nstk = LLGO2_PPROF_PROF_FRAMES;
    if (nstk == 0) {
        local_stk[0] = (uintptr_t)&llgo2_pprof_record_table;
        stk = local_stk;
        nstk = 1;
    }
    uint64_t h = 0x9e3779b97f4a7c15ULL;
    for (int32_t i = 0; i < nstk; i++) {
        h ^= (uint64_t)stk[i] + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    llgo2_fast_lock(&tbl->mu);
    for (int32_t i = 0; i < tbl->used; i++) {
        if (tbl->buckets[i].hash == h && tbl->buckets[i].nstk == nstk) {
            bool same = true;
            for (int32_t j = 0; j < nstk; j++) {
                if (tbl->buckets[i].stk[j] != stk[j]) {
                    same = false;
                    break;
                }
            }
            if (same) {
                tbl->buckets[i].count++;
                tbl->buckets[i].cycles += cycles;
                llgo2_fast_unlock(&tbl->mu);
                return;
            }
        }
    }
    int32_t slot = tbl->used;
    if (slot < LLGO2_PPROF_BUCKETS) {
        tbl->used++;
    } else {
        slot = (int32_t)(h & (LLGO2_PPROF_BUCKETS - 1));
    }
    llgo2_pprof_block_bucket* b = &tbl->buckets[slot];
    b->count = 1;
    b->cycles = cycles;
    b->nstk = nstk;
    b->hash = h;
    for (int32_t j = 0; j < nstk; j++) {
        b->stk[j] = stk[j];
    }
    llgo2_fast_unlock(&tbl->mu);
}

static void llgo2_pprof_block_cb(int64_t cycles, const uintptr_t* stk, int32_t nstk) {
    int64_t rate = atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed);
    if (rate <= 0) return;
    if (rate > 1 && cycles < rate) {
        uint64_t seq = atomic_fetch_add_explicit(&g_pprof_block_tbl.seq, 1u, memory_order_relaxed);
        if ((seq % (uint64_t)rate) != 0) return;
        cycles = rate;
    }
    llgo2_pprof_record_table(&g_pprof_block_tbl, cycles, stk, nstk);
}

static void llgo2_pprof_mutex_cb(int64_t cycles, const uintptr_t* stk, int32_t nstk) {
    int32_t rate = atomic_load_explicit(&__llgo2_pprof_mutex_rate, memory_order_relaxed);
    if (rate <= 0) return;
    if (rate > 1) {
        uint64_t seq = atomic_fetch_add_explicit(&g_pprof_mutex_tbl.seq, 1u, memory_order_relaxed);
        if ((seq % (uint64_t)rate) != 0) return;
        cycles *= (int64_t)rate;
    }
    llgo2_pprof_record_table(&g_pprof_mutex_tbl, cycles, stk, nstk);
}

void __llgo2_pprof_record_thread_create(void) {
    llgo2_fast_lock(&g_pprof_thread_mu);
    if (g_pprof_thread_count < LLGO2_PPROF_THREADS_CAP) {
        llgo2_pprof_thread_rec* rec = &g_pprof_threads[g_pprof_thread_count++];
        int64_t n = __llgo2_backtrace(rec->stk, LLGO2_PPROF_PROF_FRAMES);
        if (n <= 0) {
            rec->stk[0] = (uintptr_t)&__llgo2_pprof_record_thread_create;
            n = 1;
        }
        rec->nstk = (int32_t)n;
    }
    llgo2_fast_unlock(&g_pprof_thread_mu);
}

void __llgo2_pprof_set_block_rate(int64_t rate) {
    __llgo2_pprof_backtrace_fn = __llgo2_backtrace;
    __llgo2_pprof_block_stk_fn = llgo2_pprof_block_cb;
    if (rate <= 0) {
        atomic_store_explicit(&__llgo2_pprof_block_rate, 0, memory_order_release);
        llgo2_fast_lock(&g_pprof_block_tbl.mu);
        g_pprof_block_tbl.used = 0;
        llgo2_fast_unlock(&g_pprof_block_tbl.mu);
        return;
    }
    atomic_store_explicit(&__llgo2_pprof_block_rate, rate, memory_order_release);
}

int32_t __llgo2_pprof_set_mutex_fraction(int32_t rate) {
    __llgo2_pprof_backtrace_fn = __llgo2_backtrace;
    __llgo2_pprof_mutex_stk_fn = llgo2_pprof_mutex_cb;
    if (rate < 0) {
        return atomic_load_explicit(&__llgo2_pprof_mutex_rate, memory_order_acquire);
    }
    int32_t prev = atomic_exchange_explicit(&__llgo2_pprof_mutex_rate, rate, memory_order_acq_rel);
    if (rate == 0) {
        llgo2_fast_lock(&g_pprof_mutex_tbl.mu);
        g_pprof_mutex_tbl.used = 0;
        llgo2_fast_unlock(&g_pprof_mutex_tbl.mu);
    }
    return prev;
}

static int64_t llgo2_pprof_read_table(llgo2_pprof_table* tbl, int64_t* out_counts, int64_t* out_cycles,
                                      uintptr_t* out_pcs, int64_t* out_depths, int64_t max_recs, int64_t max_frames) {
    llgo2_fast_lock(&tbl->mu);
    int64_t total = (int64_t)tbl->used;
    if (out_counts && out_cycles && out_pcs && out_depths && max_recs >= total) {
        int64_t capf = max_frames < LLGO2_PPROF_PROF_FRAMES ? max_frames : LLGO2_PPROF_PROF_FRAMES;
        for (int64_t i = 0; i < total; i++) {
            const llgo2_pprof_block_bucket* b = &tbl->buckets[i];
            out_counts[i] = b->count;
            out_cycles[i] = b->cycles;
            int64_t d = (int64_t)b->nstk;
            if (d > capf) d = capf;
            out_depths[i] = d;
            for (int64_t j = 0; j < d; j++) {
                out_pcs[i * max_frames + j] = b->stk[j];
            }
        }
    }
    llgo2_fast_unlock(&tbl->mu);
    return total;
}

int64_t __llgo2_pprof_read_block(int64_t* out_counts, int64_t* out_cycles,
                                 uintptr_t* out_pcs, int64_t* out_depths, int64_t max_recs, int64_t max_frames) {
    return llgo2_pprof_read_table(&g_pprof_block_tbl, out_counts, out_cycles, out_pcs, out_depths, max_recs, max_frames);
}

int64_t __llgo2_pprof_read_mutex(int64_t* out_counts, int64_t* out_cycles,
                                 uintptr_t* out_pcs, int64_t* out_depths, int64_t max_recs, int64_t max_frames) {
    return llgo2_pprof_read_table(&g_pprof_mutex_tbl, out_counts, out_cycles, out_pcs, out_depths, max_recs, max_frames);
}

int64_t __llgo2_pprof_read_thread_create(uintptr_t* out_pcs, int64_t* out_depths, int64_t max_recs, int64_t max_frames) {
    __llgo2_pprof_backtrace_fn = __llgo2_backtrace;
    __llgo2_pprof_thread_fn = __llgo2_pprof_record_thread_create;
    llgo2_fast_lock(&g_pprof_thread_mu);
    if (g_pprof_thread_count == 0) {
        // Ensure initial M0 OS thread is represented.
        llgo2_pprof_thread_rec* rec = &g_pprof_threads[g_pprof_thread_count++];
        int64_t n = __llgo2_backtrace(rec->stk, LLGO2_PPROF_PROF_FRAMES);
        if (n <= 0) {
            rec->stk[0] = (uintptr_t)&__llgo2_pprof_read_thread_create;
            n = 1;
        }
        rec->nstk = (int32_t)n;
    }
    uint64_t spawned = atomic_load_explicit(&__llgo2_pprof_thread_creates, memory_order_relaxed);
    int64_t total = (int64_t)g_pprof_thread_count;
    if ((int64_t)spawned + 1 > total && total < LLGO2_PPROF_THREADS_CAP) {
        int64_t need = (int64_t)spawned + 1;
        if (need > LLGO2_PPROF_THREADS_CAP) need = LLGO2_PPROF_THREADS_CAP;
        while (g_pprof_thread_count < need) {
            g_pprof_threads[g_pprof_thread_count++] = g_pprof_threads[0];
        }
        total = (int64_t)g_pprof_thread_count;
    }
    if (out_pcs && out_depths && max_recs >= total) {
        int64_t capf = max_frames < LLGO2_PPROF_PROF_FRAMES ? max_frames : LLGO2_PPROF_PROF_FRAMES;
        for (int64_t i = 0; i < total; i++) {
            int64_t d = (int64_t)g_pprof_threads[i].nstk;
            if (d > capf) d = capf;
            out_depths[i] = d;
            for (int64_t j = 0; j < d; j++) {
                out_pcs[i * max_frames + j] = g_pprof_threads[i].stk[j];
            }
        }
    }
    llgo2_fast_unlock(&g_pprof_thread_mu);
    return total;
}

static void pprof_emit_goroutine_slot(uintptr_t* out_pcs, int64_t* out_depths, void** out_labels,
                                      int64_t max_g, int64_t max_frames, int64_t* total,
                                      const uintptr_t* pcs, int64_t n, uintptr_t fallback_pc, void* label) {
    int64_t idx = (*total)++;
    if (!out_pcs || !out_depths || idx >= max_g) return;
    int64_t d = n;
    if (d > max_frames) d = max_frames;
    if (d <= 0) {
        out_pcs[idx * max_frames] = fallback_pc;
        d = 1;
    } else {
        for (int64_t j = 0; j < d; j++) {
            out_pcs[idx * max_frames + j] = pcs[j];
        }
    }
    out_depths[idx] = d;
    if (out_labels) out_labels[idx] = label;
}

static void pprof_emit_coro_slot(llgo2_coro* c, llgo2_coro* cur,
                                 const uintptr_t* cur_stk, int64_t cur_n,
                                 uintptr_t* out_pcs, int64_t* out_depths, void** out_labels,
                                 int64_t max_g, int64_t max_frames, int64_t* total) {
    if (c == cur) {
        pprof_emit_goroutine_slot(out_pcs, out_depths, out_labels, max_g, max_frames, total,
                                  cur_stk, cur_n, cur_stk[0], __llgo2_pprof_get_label());
        return;
    }
    llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_acquire);
    if (p && p->nstk > 0) {
        pprof_emit_goroutine_slot(out_pcs, out_depths, out_labels, max_g, max_frames, total,
                                  p->stk, p->nstk, cur_stk[0], c->prof_label);
        return;
    }
    uintptr_t fb[4];
    int64_t fn = 0;
    if (c->frame && ((llgo2_coro_frame_hdr*)c->frame)->resume_fn) {
        fb[fn++] = (uintptr_t)((llgo2_coro_frame_hdr*)c->frame)->resume_fn;
    }
    if (c->creator_pc) fb[fn++] = c->creator_pc;
    if (fn == 0) fb[fn++] = (uintptr_t)c->entry_fn;
    pprof_emit_goroutine_slot(out_pcs, out_depths, out_labels, max_g, max_frames, total,
                              fb, fn, cur_stk[0], c->prof_label);
}

int64_t __llgo2_pprof_goroutines(uintptr_t* out_pcs, int64_t* out_depths, void** out_labels, int64_t max_g, int64_t max_frames) {
    __llgo2_pprof_backtrace_fn = __llgo2_backtrace;
    uintptr_t cur_stk[LLGO2_PPROF_PROF_FRAMES];
    int64_t cur_n = __llgo2_backtrace(cur_stk, LLGO2_PPROF_PROF_FRAMES);
    if (cur_n <= 0) {
        cur_stk[0] = (uintptr_t)&__llgo2_pprof_goroutines;
        cur_n = 1;
    }

    int64_t total = 0;
    llgo2_coro* cur = tls_cur_coro;
    if (!atomic_load_explicit(&g_main_is_coro, memory_order_acquire) || cur == NULL) {
        pprof_emit_goroutine_slot(out_pcs, out_depths, out_labels, max_g, max_frames, &total,
                                  cur_stk, cur_n, cur_stk[0], __llgo2_pprof_get_label());
    }
    if (!g_main_coro.done && g_main_coro.entry_fn != NULL) {
        pprof_emit_coro_slot(&g_main_coro, cur, cur_stk, cur_n,
                             out_pcs, out_depths, out_labels, max_g, max_frames, &total);
    }
    llgo2_fast_lock(&g_coro_pool_mu);
    for (llgo2_coro_chunk* ch = g_coro_chunks; ch != NULL; ch = ch->next) {
        for (int i = 0; i < LLGO2_CORO_CHUNK_CAP; i++) {
            llgo2_coro* c = &ch->slots[i];
            if (c->done || c->entry_fn == NULL) continue;
            uint32_t gst = atomic_load_explicit(&c->g_state, memory_order_acquire);
            if (gst == LLGO2_G_DEAD || gst == LLGO2_G_IDLE) continue;
            pprof_emit_coro_slot(c, cur, cur_stk, cur_n,
                                 out_pcs, out_depths, out_labels, max_g, max_frames, &total);
        }
    }
    llgo2_fast_unlock(&g_coro_pool_mu);
    if (total == 0) {
        pprof_emit_goroutine_slot(out_pcs, out_depths, out_labels, max_g, max_frames, &total,
                                  cur_stk, cur_n, cur_stk[0], __llgo2_pprof_get_label());
    }
    return total;
}

void __llgo2_set_cgo_traceback(int32_t version, void* traceback, void* context, void* symbolizer) {
    (void)version;
    __llgo2_cgo_traceback_fn = traceback;
    __llgo2_cgo_context_fn = context;
    __llgo2_cgo_symbolizer_fn = symbolizer;
}

