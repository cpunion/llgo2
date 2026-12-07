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

// --- Async-signal-safe SIGPROF (ITIMER_PROF) CPU profiler ---

#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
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
#else
    (void)hz;
#endif
}

int64_t __llgo2_pprof_read_cpu(uint64_t* out_data, int64_t cap, int64_t* out_nrecs, int32_t* out_eof) {
    if (out_nrecs) *out_nrecs = 0;
    if (out_eof) *out_eof = 1;
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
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
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    tls_pprof_label = p;
#else
    (void)p;
#endif
}

void* __llgo2_pprof_get_label(void) {
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    return tls_pprof_label;
#else
    return NULL;
#endif
}

