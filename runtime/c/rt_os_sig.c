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
    if (size > 0 && dst && src) memmove(dst, src, (size_t)size);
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

void __llgo2_make_nozero(llgo2_slice* out, int64_t n) {
    if (n < 0) n = 0;
    out->data = (n > 0) ? __llgo2_alloc_gc(n, 0, 0) : NULL;
    out->len = n;
    out->cap = n;
}

void __llgo2_bytes_to_str(llgo2_string* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = "";
        out->len = 0;
        return;
    }
    char* buf = (char*)llgo2_tls_bump_alloc((size_t)(len + 1));
    memcpy(buf, ptr, (size_t)len);
    buf[len] = '\0';
    out->data = buf;
    out->len = len;
}

void __llgo2_str_to_bytes(llgo2_slice* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = &g_llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    char* buf = (char*)__llgo2_alloc_gc(len, 0, 0);
    memcpy(buf, ptr, (size_t)len);
    out->data = buf;
    out->len = len;
    out->cap = len;
}

static int64_t utf8_encode_rune(uint8_t out[4], int64_t r) {
    if (r < 0 || r > 0x10FFFF || (r >= 0xD800 && r <= 0xDFFF)) {
        r = 0xFFFD;
    }
    if (r < 0x80) {
        out[0] = (uint8_t)r;
        return 1;
    }
    if (r < 0x800) {
        out[0] = (uint8_t)(0xC0 | (r >> 6));
        out[1] = (uint8_t)(0x80 | (r & 0x3F));
        return 2;
    }
    if (r < 0x10000) {
        out[0] = (uint8_t)(0xE0 | (r >> 12));
        out[1] = (uint8_t)(0x80 | ((r >> 6) & 0x3F));
        out[2] = (uint8_t)(0x80 | (r & 0x3F));
        return 3;
    }
    out[0] = (uint8_t)(0xF0 | (r >> 18));
    out[1] = (uint8_t)(0x80 | ((r >> 12) & 0x3F));
    out[2] = (uint8_t)(0x80 | ((r >> 6) & 0x3F));
    out[3] = (uint8_t)(0x80 | (r & 0x3F));
    return 4;
}

void __llgo2_rune_to_str(llgo2_string* out, int64_t r) {
    uint8_t tmp[4];
    int64_t n = utf8_encode_rune(tmp, r);
    char* buf = (char*)__llgo2_alloc_gc(n + 1, 0, 0);
    memcpy(buf, tmp, (size_t)n);
    buf[n] = '\0';
    out->data = buf;
    out->len = n;
}

void __llgo2_runes_to_str(llgo2_string* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = NULL;
        out->len = 0;
        return;
    }
    const int32_t* runes = (const int32_t*)ptr;
    int64_t total = 0;
    uint8_t tmp[4];
    for (int64_t i = 0; i < len; i++) {
        total += utf8_encode_rune(tmp, runes[i]);
    }
    char* buf = (char*)__llgo2_alloc_gc(total + 1, 0, 0);
    int64_t pos = 0;
    for (int64_t i = 0; i < len; i++) {
        int64_t n = utf8_encode_rune(tmp, runes[i]);
        memcpy(buf + pos, tmp, (size_t)n);
        pos += n;
    }
    buf[total] = '\0';
    out->data = buf;
    out->len = total;
}

void __llgo2_str_to_runes(llgo2_slice* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = &__llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    const uint8_t* s = (const uint8_t*)ptr;
    int32_t* buf = (int32_t*)__llgo2_alloc_gc(len * (int64_t)sizeof(int32_t), 0, 0);
    int64_t count = 0;
    int64_t i = 0;
    while (i < len) {
        uint8_t b0 = s[i];
        int32_t r = 0xFFFD;
        int64_t step = 1;
        if (b0 < 0x80) {
            r = b0;
        } else if ((b0 & 0xE0) == 0xC0 && i + 1 < len && (s[i+1] & 0xC0) == 0x80) {
            int32_t v = ((b0 & 0x1F) << 6) | (s[i+1] & 0x3F);
            if (v >= 0x80) { r = v; step = 2; }
        } else if ((b0 & 0xF0) == 0xE0 && i + 2 < len && (s[i+1] & 0xC0) == 0x80 && (s[i+2] & 0xC0) == 0x80) {
            int32_t v = ((b0 & 0x0F) << 12) | ((s[i+1] & 0x3F) << 6) | (s[i+2] & 0x3F);
            if (v >= 0x800 && !(v >= 0xD800 && v <= 0xDFFF)) { r = v; step = 3; }
        } else if ((b0 & 0xF8) == 0xF0 && i + 3 < len && (s[i+1] & 0xC0) == 0x80 && (s[i+2] & 0xC0) == 0x80 && (s[i+3] & 0xC0) == 0x80) {
            int32_t v = ((b0 & 0x07) << 18) | ((s[i+1] & 0x3F) << 12) | ((s[i+2] & 0x3F) << 6) | (s[i+3] & 0x3F);
            if (v >= 0x10000 && v <= 0x10FFFF) { r = v; step = 4; }
        }
        buf[count++] = r;
        i += step;
    }
    out->data = buf;
    out->len = count;
    out->cap = len;
}

void __llgo2_println_complex(double re, double im) {
    char rbuf[64], ibuf[64];
    llgo2_format_go_float(re, rbuf, sizeof(rbuf), false);
    llgo2_format_go_float(im, ibuf, sizeof(ibuf), true);
    fprintf(stderr, "(%s%si)", rbuf, ibuf);
}

// --- Real C11 atomic & multi-core pthread semaphore hooks for GOROOT sync/atomic & sync ---

bool __llgo2_atomic_cas_ptr(void** addr, void* old_val, void* new_val) {
    return __atomic_compare_exchange_n(addr, &old_val, new_val, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

void __llgo2_atomic_store_ptr(void** addr, void* val) {
    __atomic_store_n(addr, val, __ATOMIC_SEQ_CST);
}

void* __llgo2_atomic_swap_ptr(void** addr, void* new_val) {
    return __atomic_exchange_n(addr, new_val, __ATOMIC_SEQ_CST);
}

int64_t __llgo2_nanotime(void) {
#if LLGO2_HAS_PTHREAD
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#else
    return 0;
#endif
}

#if LLGO2_HAS_PTHREAD
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
} llgo2_sema_bucket;

static llgo2_sema_bucket g_sema_buckets[64];
static pthread_once_t g_sema_once = PTHREAD_ONCE_INIT;

static void sema_init_all(void) {
    for (int i = 0; i < 64; i++) {
        pthread_mutex_init(&g_sema_buckets[i].mu, NULL);
        pthread_cond_init(&g_sema_buckets[i].cv, NULL);
    }
}

static llgo2_sema_bucket* sema_bucket_for(uint32_t* addr) {
    pthread_once(&g_sema_once, sema_init_all);
    size_t idx = (((uintptr_t)addr) >> 3) & 63;
    return &g_sema_buckets[idx];
}
#endif

static bool sema_try_help_coro(void) {
    SCHED_LOCK();
    llgo2_coro* c = rq_pop_locked();
    if (!c) {
        SCHED_UNLOCK();
        return false;
    }
    c->running = 1;
    c->pending_wake = 0;
    g_busy_workers++;
    SCHED_UNLOCK();

    llgo2_coro* saved = tls_cur_coro;
    tls_cur_coro = c;
    int32_t status = c->resume(c->frame);
    tls_cur_coro = saved;

    SCHED_LOCK();
    c->running = 0;
    g_busy_workers--;
    if (status == 0) {
        c->done = 1;
        coro_unlink_and_free_locked(c);
        if (g_total_coros == 0) {
            g_sched_done = true;
            SCHED_BCAST();
        }
    } else if (c->pending_wake) {
        c->pending_wake = 0;
        rq_push_locked(c);
    }
    SCHED_UNLOCK();
    return true;
}

static __thread int32_t tls_gosched_depth = 0;

int32_t __llgo2_gosched(void) {
    __llgo2_tls_lq_flush();
#if LLGO2_HAS_PTHREAD
    if (atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
        sched_yield();
        return 0;
    }
#endif
    if (tls_gosched_depth >= 8) return 0;
    tls_gosched_depth++;
    bool ran = sema_try_help_coro();
    tls_gosched_depth--;
    return ran ? 1 : 0;
}

void __llgo2_sema_acquire(uint32_t* addr) {
    if (!addr) return;
    for (;;) {
        uint32_t cur = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
        if (cur > 0) {
            if (__atomic_compare_exchange_n(addr, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
            continue;
        }
#if LLGO2_HAS_PTHREAD
        // Spin briefly before parking on direct 4-byte OS futex + Detach-M handoff.
        for (int spin = 0; spin < 32; spin++) {
            if (__atomic_load_n(addr, __ATOMIC_ACQUIRE) > 0) break;
            llgo2_cpu_pause();
        }
        if (__atomic_load_n(addr, __ATOMIC_ACQUIRE) > 0) continue;
        __llgo2_entersyscall();
        while (__atomic_load_n(addr, __ATOMIC_ACQUIRE) == 0) {
            llgo2_futex_wait((_Atomic uint32_t*)addr, 0u);
        }
        __llgo2_exitsyscall();
#else
        if (sema_try_help_coro()) {
            continue;
        }
        __llgo2_yield();
#endif
    }
}

void __llgo2_sema_release(uint32_t* addr) {
    if (!addr) return;
    __atomic_fetch_add(addr, 1, __ATOMIC_RELEASE);
#if LLGO2_HAS_PTHREAD
    llgo2_futex_wake((_Atomic uint32_t*)addr, 1);
#endif
}

// Per-P mutual exclusion for sync.Pool's runtime_procPin / runtime_procUnpin.
// Uses zero-init 4-byte llgo2_fast_mutex (no pthread_once, no pthread_mutex).
#if LLGO2_HAS_PTHREAD
static llgo2_fast_mutex g_pin_mu[64];
static _Atomic int64_t g_pin_tid_seq = 0;
static LLGO2_TLS int64_t tls_pin_tid = -1;
static LLGO2_TLS int32_t tls_pin_pid = 0;
static LLGO2_TLS int32_t tls_pin_depth = 0;
#endif

int64_t __llgo2_proc_pin(void) {
#if LLGO2_HAS_PTHREAD
    if (tls_pin_depth > 0) {
        tls_pin_depth++;
        return (int64_t)tls_pin_pid;
    }
    if (tls_pin_tid < 0) {
        tls_pin_tid = atomic_fetch_add_explicit(&g_pin_tid_seq, 1, memory_order_relaxed);
    }
    int64_t np = g_gomaxprocs;
    if (np < 1) np = 1;
    if (np > 64) np = 64;
    int32_t pid = (int32_t)(tls_pin_tid % np);
    llgo2_fast_lock(&g_pin_mu[pid]);
    tls_pin_pid = pid;
    tls_pin_depth = 1;
    return (int64_t)pid;
#else
    return 0;
#endif
}

void __llgo2_proc_unpin(void) {
#if LLGO2_HAS_PTHREAD
    if (tls_pin_depth <= 0) return;
    tls_pin_depth--;
    if (tls_pin_depth == 0) {
        llgo2_fast_unlock(&g_pin_mu[tls_pin_pid]);
    }
#endif
}

// --- OS / Syscall / Time / Args / Env runtime hooks for real GOROOT syscall, time, os ---

int32_t cliteErrno(void) {
#if LLGO2_HAS_PTHREAD
    return (int32_t)errno;
#else
    return 0;
#endif
}

uintptr_t __llgo2_darwin_syscalln(uintptr_t fn, const uintptr_t* args, int64_t n, uintptr_t* out_r1, uintptr_t* out_r2) {
    uintptr_t r1 = 0, r2 = 0;
    uintptr_t a[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (args && n > 0) {
        int64_t k = n > 9 ? 9 : n;
        for (int64_t i = 0; i < k; i++) a[i] = args[i];
    }
#if defined(__APPLE__) && defined(__aarch64__)
    // Matches Go's runtime/sys_darwin_arm64.s syscallN_trampoline:
    // passes a[0..7] in x0..x7 AND mirrors Darwin vararg slots (a[2] for n==3,
    // a[3] for n==4 or n==6, a[8] for n==9) on the stack at [sp] for open/openat/fcntl/ioctl.
    register uintptr_t x0 __asm__("x0") = a[0];
    register uintptr_t x1 __asm__("x1") = a[1];
    register uintptr_t x2 __asm__("x2") = a[2];
    register uintptr_t x3 __asm__("x3") = a[3];
    register uintptr_t x4 __asm__("x4") = a[4];
    register uintptr_t x5 __asm__("x5") = a[5];
    register uintptr_t x6 __asm__("x6") = a[6];
    register uintptr_t x7 __asm__("x7") = a[7];
    uintptr_t stack_arg = 0;
    if (n == 3) stack_arg = a[2];
    else if (n == 4 || n == 6) stack_arg = a[3];
    else if (n >= 9) stack_arg = a[8];
    register uintptr_t x9 __asm__("x9") = fn;
    register uintptr_t x10 __asm__("x10") = stack_arg;
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x10, [sp]\n\t"
        "blr x9\n\t"
        "add sp, sp, #16\n\t"
        : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7), "+r"(x9), "+r"(x10)
        :
        : "x8", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "memory", "cc"
    );
    r1 = x0;
    r2 = x1;
    if (out_r1) *out_r1 = r1;
    if (out_r2) *out_r2 = r2;
    return (uintptr_t)errno;
#elif LLGO2_HAS_PTHREAD
    typedef uintptr_t (*fn9_t)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    r1 = ((fn9_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
    if (out_r1) *out_r1 = r1;
    if (out_r2) *out_r2 = r2;
    return (uintptr_t)errno;
#else
    (void)fn; (void)a;
    if (out_r1) *out_r1 = 0;
    if (out_r2) *out_r2 = 0;
    return 0;
#endif
}

void __llgo2_realtime_now(int64_t* out_sec, int32_t* out_nsec, int64_t* out_mono) {
#if LLGO2_HAS_PTHREAD
    struct timespec rt, mt;
    clock_gettime(CLOCK_REALTIME, &rt);
    clock_gettime(CLOCK_MONOTONIC, &mt);
    if (out_sec) *out_sec = (int64_t)rt.tv_sec;
    if (out_nsec) *out_nsec = (int32_t)rt.tv_nsec;
    if (out_mono) *out_mono = (int64_t)mt.tv_sec * 1000000000LL + (int64_t)mt.tv_nsec;
#else
    if (out_sec) *out_sec = 0;
    if (out_nsec) *out_nsec = 0;
    if (out_mono) *out_mono = 0;
#endif
}

void __llgo2_sleep_ns(int64_t ns) {
    if (ns <= 0) return;
#if LLGO2_HAS_PTHREAD
    struct timespec req;
    req.tv_sec = ns / 1000000000LL;
    req.tv_nsec = ns % 1000000000LL;
    __llgo2_entersyscall();
    nanosleep(&req, NULL);
    __llgo2_exitsyscall();
#endif
}

static int g_argc = 0;
static char** g_argv = NULL;

#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
static void llgo2_crash_handler(int sig) {
    void* bt[64];
    int n = backtrace(bt, 64);
    fprintf(stderr, "\n=== llgo2 crash signal %d ===\n", sig);
    backtrace_symbols_fd(bt, n, 2);
    _exit(128 + sig);
}
#endif

int64_t __llgo2_executable_path(char* buf, int64_t cap);

// Weak alias to Go stdlib `os.executablePath`: if package `os` is linked, its
// strong definition wins and __llgo2_rt_init_args populates it before os.init();
// if package `os` is NOT linked, this weak symbol resolves cleanly with zero
// undefined-symbol errors.
#if defined(__APPLE__)
__attribute__((weak)) llgo2_string llgo2_os_executable_path __asm__("_os.executablePath") = { NULL, 0 };
#else
__attribute__((weak)) llgo2_string llgo2_os_executable_path __asm__("os.executablePath") = { NULL, 0 };
#endif
static char g_llgo2_exec_path_buf[4096];

void __llgo2_rt_init_args(int32_t argc, char** argv) {
    g_argc = argc;
    g_argv = argv;
    int64_t ep_len = __llgo2_executable_path(g_llgo2_exec_path_buf, (int64_t)sizeof(g_llgo2_exec_path_buf));
    if (ep_len > 0) {
        llgo2_os_executable_path.data = g_llgo2_exec_path_buf;
        llgo2_os_executable_path.len = ep_len;
    }
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    signal(SIGPIPE, SIG_IGN);
    if (getenv("LLGO2_TRACE_CRASH") != NULL) {
        signal(SIGSEGV, llgo2_crash_handler);
        signal(SIGBUS, llgo2_crash_handler);
    }
#endif
}

int64_t __llgo2_arg_count(void) {
    return (int64_t)g_argc;
}

const char* __llgo2_arg_ptr(int64_t idx, int64_t* out_len) {
    if (idx < 0 || idx >= g_argc || !g_argv || !g_argv[idx]) {
        if (out_len) *out_len = 0;
        return "";
    }
    if (out_len) *out_len = (int64_t)strlen(g_argv[idx]);
    return g_argv[idx];
}

int64_t __llgo2_env_count(void) {
#if LLGO2_HAS_PTHREAD
    if (!environ) return 0;
    int64_t n = 0;
    while (environ[n]) n++;
    return n;
#else
    return 0;
#endif
}

const char* __llgo2_env_ptr(int64_t idx, int64_t* out_len) {
#if LLGO2_HAS_PTHREAD
    if (!environ || idx < 0) {
        if (out_len) *out_len = 0;
        return "";
    }
    int64_t n = 0;
    while (environ[n]) {
        if (n == idx) {
            if (out_len) *out_len = (int64_t)strlen(environ[n]);
            return environ[n];
        }
        n++;
    }
#else
    (void)idx;
#endif
    if (out_len) *out_len = 0;
    return "";
}

void __llgo2_setenv(const char* k, int64_t klen, const char* v, int64_t vlen) {
#if LLGO2_HAS_PTHREAD
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    char* vs = (char*)malloc((size_t)vlen + 1);
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    if (v && vlen > 0) memcpy(vs, v, (size_t)vlen);
    vs[vlen] = '\0';
    setenv(ks, vs, 1);
    free(ks);
    free(vs);
#else
    (void)k; (void)klen; (void)v; (void)vlen;
#endif
}

void __llgo2_unsetenv(const char* k, int64_t klen) {
#if LLGO2_HAS_PTHREAD
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    unsetenv(ks);
    free(ks);
#else
    (void)k; (void)klen;
#endif
}

void __llgo2_exit(int32_t code) {
    exit(code);
}

void __llgo2_memclr(void* ptr, int64_t size) {
    if (ptr && size > 0) memset(ptr, 0, (size_t)size);
}

int64_t __llgo2_getpagesize(void) {
#if LLGO2_HAS_PTHREAD
    return (int64_t)getpagesize();
#else
    return 4096;
#endif
}

int64_t __llgo2_executable_path(char* buf, int64_t cap) {
    if (!buf || cap <= 1) return 0;
#ifdef __APPLE__
    uint32_t sz = (uint32_t)cap;
    if (_NSGetExecutablePath(buf, &sz) == 0) {
        return (int64_t)strlen(buf);
    }
    return 0;
#elif defined(__linux__)
    ssize_t n = readlink("/proc/self/exe", buf, (size_t)(cap - 1));
    if (n > 0) {
        buf[n] = '\0';
        return (int64_t)n;
    }
    return 0;
#else
    return 0;
#endif
}

int32_t __llgo2_fcntl(int32_t fd, int32_t cmd, int32_t arg, int32_t* out_errno) {
#if LLGO2_HAS_PTHREAD
    errno = 0;
    int r = fcntl(fd, cmd, arg);
    if (out_errno) *out_errno = (r < 0) ? (int32_t)errno : 0;
    return (int32_t)r;
#else
    (void)fd; (void)cmd; (void)arg;
    if (out_errno) *out_errno = 0;
    return 0;
#endif
}

int64_t __llgo2_cstr_len(const char* p) {
    return p ? (int64_t)strlen(p) : 0;
}

// Dynamic reflect offset registry (for reflect.addReflectOff / resolveNameOff / resolveTypeOff).
static void** g_reflect_offs = NULL;
static int32_t g_reflect_off_len = 0;
static int32_t g_reflect_off_cap = 0;
#if LLGO2_HAS_PTHREAD
static pthread_mutex_t g_reflect_off_mu = PTHREAD_MUTEX_INITIALIZER;
#endif

int32_t __llgo2_reflect_add_off(void* ptr) {
#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_reflect_off_mu);
#endif
    if (g_reflect_off_len >= g_reflect_off_cap) {
        int32_t ncap = g_reflect_off_cap ? g_reflect_off_cap * 2 : 256;
        g_reflect_offs = (void**)realloc(g_reflect_offs, (size_t)ncap * sizeof(void*));
        g_reflect_off_cap = ncap;
    }
    int32_t idx = g_reflect_off_len++;
    g_reflect_offs[idx] = ptr;
#if LLGO2_HAS_PTHREAD
    pthread_mutex_unlock(&g_reflect_off_mu);
#endif
    return (int32_t)(0x40000000u | (uint32_t)idx);
}

// Shared canonical abi.FuncType ("func()") returned for sentinel TypeOff 0x7FFFFFFF
// so reflectlite.implements (Imethod.Typ == Method.Mtyp) matches pointer-identically
// AND reflect.(*rtype).Method never dereferences NULL+0x30.
static struct {
    uintptr_t size;
    uintptr_t ptrdata;
    uint32_t  hash;
    uint8_t   tflag;
    uint8_t   align;
    uint8_t   field_align;
    uint8_t   kind;
    void*     equal;
    uint8_t*  gcdata;
    int32_t   str;
    int32_t   ptr_to_this;
    uint16_t  in_count;
    uint16_t  out_count;
    uint32_t  pad;
    uint8_t   name_bytes[16];
} g_llgo2_stub_func_rtype = {
    8, 8, 0x12345678u, (1u << 5), 8, 8, 19, NULL, NULL, 56, 0,
    0, 0, 0,
    { 0, 6, 'f', 'u', 'n', 'c', '(', ')', 0 }
};

void __llgo2_rtype_set_ptr(void* elem_rt, void* ptr_rt) {
    if (!elem_rt || !ptr_rt) return;
    llgo2_rtype* rt = (llgo2_rtype*)elem_rt;
    if (rt->ptr_to_this == 0) {
        rt->ptr_to_this = __llgo2_reflect_add_off(ptr_rt);
    }
}

void __llgo2_rtype_set_type_off(int32_t* slot, void* target_rt) {
    if (!slot || !target_rt) return;
    int32_t cur = *slot;
    if (cur == 0 || cur == 0x7FFFFFFF) {
        *slot = __llgo2_reflect_add_off(target_rt);
    }
}

void __llgo2_rtype_set_ptr_batch(void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_rtype_set_ptr(pairs[i * 2], pairs[i * 2 + 1]);
    }
}

void __llgo2_rtype_set_type_off_batch(void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_rtype_set_type_off((int32_t*)pairs[i * 2], pairs[i * 2 + 1]);
    }
}

void* __llgo2_reflect_resolve_off(void* base, int32_t off) {
    if (off == 0) return NULL;
    if (off == 0x7FFFFFFF) return (void*)&g_llgo2_stub_func_rtype;
    if (((uint32_t)off & 0x40000000u) != 0) {
        int32_t idx = (int32_t)((uint32_t)off & 0x3FFFFFFFu);
#if LLGO2_HAS_PTHREAD
        pthread_mutex_lock(&g_reflect_off_mu);
#endif
        void* res = (idx >= 0 && idx < g_reflect_off_len) ? g_reflect_offs[idx] : NULL;
#if LLGO2_HAS_PTHREAD
        pthread_mutex_unlock(&g_reflect_off_mu);
#endif
        return res;
    }
    if (!base || off < 0) return NULL;
    return (void*)((char*)base + off);
}

uintptr_t __llgo2_type_hash(const void* t_ptr, const void* p, uintptr_t seed) {
    const llgo2_rtype* rt = (const llgo2_rtype*)t_ptr;
    if (!rt || !p) return seed;
    uint8_t k = rt->kind & 0x1Fu;
    if (k == 20) { // Go abi.Interface (any or non-empty interface)
        const llgo2_iface* iv = (const llgo2_iface*)p;
        if (!iv->vtable) return seed ^ 0x9e3779b97f4a7c15ULL;
        const llgo2_rtype* dyn = (const llgo2_rtype*)iv->vtable;
        // For non-empty interfaces, vtable[0] is *llgo2_rtype (check if rtype_get_meta matches).
        if (!rtype_get_meta(dyn)) {
            const llgo2_rtype* maybe = *(const llgo2_rtype* const*)iv->vtable;
            if (maybe && rtype_get_meta(maybe)) dyn = maybe;
        }
        uint64_t h = (uint64_t)seed ^ (uint64_t)dyn->hash32;
        if ((dyn->tflag & (1u << 5)) != 0) {
            // DirectIface (pointer/map/chan): hash pointer value directly.
            uintptr_t pv = (uintptr_t)iv->data;
            return __llgo2_type_hash(dyn, &pv, (uintptr_t)h);
        }
        return __llgo2_type_hash(dyn, iv->data, (uintptr_t)h);
    }
    static _Atomic uint64_t g_nan_hash_ctr = 0x517cc1b727220a95ULL;
    if (k == 13) { // float32
        float f = 0.0f;
        memcpy(&f, p, 4);
        if (f != f) {
            uint64_t c = atomic_fetch_add_explicit(&g_nan_hash_ctr, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
            return (uintptr_t)llgo2_wymix((uint64_t)seed ^ c, 0xe7037ed1a0b428dbULL);
        }
        if (f == 0.0f) f = 0.0f;
        uint32_t bits = 0;
        memcpy(&bits, &f, 4);
        return (uintptr_t)llgo2_wymix((uint64_t)seed ^ (uint64_t)bits, 0xa0761d6478bd642fULL);
    }
    if (k == 14) { // float64
        double d = 0.0;
        memcpy(&d, p, 8);
        if (d != d) {
            uint64_t c = atomic_fetch_add_explicit(&g_nan_hash_ctr, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
            return (uintptr_t)llgo2_wymix((uint64_t)seed ^ c, 0xe7037ed1a0b428dbULL);
        }
        if (d == 0.0) d = 0.0;
        uint64_t bits = 0;
        memcpy(&bits, &d, 8);
        return (uintptr_t)llgo2_wymix((uint64_t)seed ^ bits, 0xa0761d6478bd642fULL);
    }
    if (k == 15) { // complex64
        float re = 0.0f, im = 0.0f;
        memcpy(&re, p, 4);
        memcpy(&im, (const char*)p + 4, 4);
        uintptr_t h1 = __llgo2_type_hash(&(llgo2_rtype){.size = 4, .kind = 13}, &re, seed);
        return __llgo2_type_hash(&(llgo2_rtype){.size = 4, .kind = 13}, &im, h1);
    }
    if (k == 16) { // complex128
        double re = 0.0, im = 0.0;
        memcpy(&re, p, 8);
        memcpy(&im, (const char*)p + 8, 8);
        uintptr_t h1 = __llgo2_type_hash(&(llgo2_rtype){.size = 8, .kind = 14}, &re, seed);
        return __llgo2_type_hash(&(llgo2_rtype){.size = 8, .kind = 14}, &im, h1);
    }
    if (k == 17) { // array: { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; }
        typedef struct { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; } llgo2_array_rtype;
        const llgo2_array_rtype* at = (const llgo2_array_rtype*)rt;
        if (at->elem && at->len > 0) {
            uintptr_t h = seed;
            for (uintptr_t i = 0; i < at->len; i++) {
                h = __llgo2_type_hash((void*)at->elem, (const uint8_t*)p + i * (size_t)at->elem->size, h);
            }
            return h;
        }
        return seed;
    }
    if (k == 25) { // struct: { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sfield* fields; int64_t len; int64_t cap; }
        typedef struct { const uint8_t* name; const llgo2_rtype* typ; uintptr_t offset; } llgo2_sfield_abi;
        typedef struct { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sfield_abi* fields; int64_t len; int64_t cap; } llgo2_struct_rtype;
        const llgo2_struct_rtype* st = (const llgo2_struct_rtype*)rt;
        uintptr_t h = seed;
        for (int64_t i = 0; i < st->len; i++) {
            const llgo2_sfield_abi* f = &st->fields[i];
            if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
            if (f->typ) {
                h = __llgo2_type_hash((void*)f->typ, (const uint8_t*)p + f->offset, h);
            }
        }
        return h;
    }
    const uint8_t* bytes = (const uint8_t*)p;
    int64_t len = rt->size;
    if (k == 24) { // string
        const llgo2_string* s = (const llgo2_string*)p;
        bytes = (const uint8_t*)s->data;
        len = s->len;
    }
    uint64_t h = (uint64_t)seed ^ 14695981039346656037ULL;
    for (int64_t i = 0; i < len; i++) {
        h ^= bytes[i];
        h *= 1099511628211ULL;
    }
    return (uintptr_t)h;
}

bool __llgo2_type_equal(const void* t, const void* a, const void* b) {
    if (!t || !a || !b) return a == b;
    const llgo2_rtype* rt = (const llgo2_rtype*)t;
    uint8_t k = rt->kind & 0x1f;
    if (k == 13) { // float32
        float fa = 0.0f, fb = 0.0f;
        memcpy(&fa, a, 4); memcpy(&fb, b, 4);
        return fa == fb;
    }
    if (k == 14) { // float64
        double da = 0.0, db = 0.0;
        memcpy(&da, a, 8); memcpy(&db, b, 8);
        return da == db;
    }
    if (k == 15) { // complex64
        float ra = 0.0f, ia = 0.0f, rb = 0.0f, ib = 0.0f;
        memcpy(&ra, a, 4); memcpy(&ia, (const char*)a + 4, 4);
        memcpy(&rb, b, 4); memcpy(&ib, (const char*)b + 4, 4);
        return ra == rb && ia == ib;
    }
    if (k == 16) { // complex128
        double ra = 0.0, ia = 0.0, rb = 0.0, ib = 0.0;
        memcpy(&ra, a, 8); memcpy(&ia, (const char*)a + 8, 8);
        memcpy(&rb, b, 8); memcpy(&ib, (const char*)b + 8, 8);
        return ra == rb && ia == ib;
    }
    if (k == 24) { // string
        const llgo2_string* sa = (const llgo2_string*)a;
        const llgo2_string* sb = (const llgo2_string*)b;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return memcmp(sa->data, sb->data, (size_t)sa->len) == 0;
    }
    if (k == 20) { // interface
        const llgo2_iface* ia = (const llgo2_iface*)a;
        const llgo2_iface* ib = (const llgo2_iface*)b;
        return __llgo2_iface_eq(ia->vtable, ia->data, ib->vtable, ib->data, 1, 1);
    }
    if (k == 17) { // array
        typedef struct { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; } llgo2_array_rtype;
        const llgo2_array_rtype* at = (const llgo2_array_rtype*)rt;
        if (!at->elem) return true;
        for (uintptr_t i = 0; i < at->len; i++) {
            if (!__llgo2_type_equal(at->elem,
                                    (const uint8_t*)a + i * (size_t)at->elem->size,
                                    (const uint8_t*)b + i * (size_t)at->elem->size)) {
                return false;
            }
        }
        return true;
    }
    if (k == 25) { // struct
        typedef struct { const uint8_t* name; const llgo2_rtype* typ; uintptr_t offset; } llgo2_sfield_abi;
        typedef struct { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sfield_abi* fields; int64_t len; int64_t cap; } llgo2_struct_rtype;
        const llgo2_struct_rtype* st = (const llgo2_struct_rtype*)rt;
        bool has_iface = false;
        for (int64_t i = 0; i < st->len; i++) {
            const llgo2_sfield_abi* f = &st->fields[i];
            if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
            if (f->typ && (f->typ->kind & 0x1f) == 20) {
                has_iface = true;
                break;
            }
        }
        if (!has_iface) {
            // Pass 1 (Go runtime): when no interface field can panic earlier in declaration order,
            // check scalar fields and string lengths first so differing scalars/lengths short-circuit
            // without dereferencing string payloads.
            for (int64_t i = 0; i < st->len; i++) {
                const llgo2_sfield_abi* f = &st->fields[i];
                if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
                if (!f->typ) continue;
                uint8_t fk = f->typ->kind & 0x1f;
                if (fk == 24) {
                    const llgo2_string* sa = (const llgo2_string*)((const uint8_t*)a + f->offset);
                    const llgo2_string* sb = (const llgo2_string*)((const uint8_t*)b + f->offset);
                    if (sa->len != sb->len) return false;
                } else if (fk != 17 && fk != 25) {
                    if (!__llgo2_type_equal(f->typ,
                                            (const uint8_t*)a + f->offset,
                                            (const uint8_t*)b + f->offset)) {
                        return false;
                    }
                }
            }
            for (int64_t i = 0; i < st->len; i++) {
                const llgo2_sfield_abi* f = &st->fields[i];
                if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
                if (!f->typ) continue;
                uint8_t fk = f->typ->kind & 0x1f;
                if (fk == 24 || fk == 17 || fk == 25) {
                    if (!__llgo2_type_equal(f->typ,
                                            (const uint8_t*)a + f->offset,
                                            (const uint8_t*)b + f->offset)) {
                        return false;
                    }
                }
            }
            return true;
        }
        for (int64_t i = 0; i < st->len; i++) {
            const llgo2_sfield_abi* f = &st->fields[i];
            if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
            if (f->typ && !__llgo2_type_equal(f->typ,
                                              (const uint8_t*)a + f->offset,
                                              (const uint8_t*)b + f->offset)) {
                return false;
            }
        }
        return true;
    }
    if (rt->size <= 0) return true;
    return memcmp(a, b, (size_t)rt->size) == 0;
}

bool LLGO2_SWIFTCALL __llgo2_type_equal_rt_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b) {
    void* rt = fv ? ((void* const*)fv)[1] : NULL;
    return __llgo2_type_equal(rt, a, b);
}

uintptr_t LLGO2_SWIFTCALL __llgo2_map_hasher_fv(void* LLGO2_SWIFTSELF fv, const void* key_ptr, uintptr_t seed) {
    void* key_rt = fv ? ((void* const*)fv)[1] : NULL;
    return __llgo2_type_hash(key_rt, key_ptr, seed);
}

uint64_t __llgo2_iface_key_hash(const void* p) {
    if (!p) return 0;
    const llgo2_iface* iv = (const llgo2_iface*)p;
    if (!iv->vtable) return 0x9e3779b97f4a7c15ULL;
    const llgo2_rtype* dyn = (const llgo2_rtype*)iv->vtable;
    if (!rtype_get_meta(dyn)) {
        const llgo2_rtype* maybe = *(const llgo2_rtype* const*)iv->vtable;
        if (maybe && rtype_get_meta(maybe)) dyn = maybe;
    }
    if (!dyn) return 0x9e3779b97f4a7c15ULL;
    if (!dyn->eq_fv) {
        const llgo2_rtype_meta* m = rtype_get_meta(dyn);
        char msg[256];
        if (m && m->name && m->name_len > 0) {
            snprintf(msg, sizeof(msg), "runtime error: hash of unhashable type %.*s", (int)m->name_len, m->name);
        } else {
            snprintf(msg, sizeof(msg), "runtime error: hash of unhashable type");
        }
        panic_throw_runtime_error(msg);
    }
    uint64_t h = (uint64_t)dyn->hash32 ^ ((uint64_t)dyn->kind << 32) ^ ((uint64_t)dyn->size << 40);
    if ((dyn->tflag & (1u << 5)) != 0) {
        uintptr_t pv = (uintptr_t)iv->data;
        return (uint64_t)__llgo2_type_hash(dyn, &pv, (uintptr_t)h);
    }
    return (uint64_t)__llgo2_type_hash(dyn, iv->data, (uintptr_t)h);
}

bool __llgo2_iface_key_eq(const void* a, const void* b) {
    if (!a || !b) return a == b;
    const llgo2_iface* ia = (const llgo2_iface*)a;
    const llgo2_iface* ib = (const llgo2_iface*)b;
    return __llgo2_iface_eq(ia->vtable, ia->data, ib->vtable, ib->data, 1, 1);
}

/* ==================== CGo Runtime Bridge ==================== */

char* _cgo_topofstack(void) {
    return NULL;
}

size_t _cgo_wait_runtime_init_done(void) {
    return 0;
}

void _cgo_release_context(size_t ctxt) {
    (void)ctxt;
}

void crosscall2(void (*fn)(void*), void* a, int n, size_t ctxt) {
    (void)n;
    (void)ctxt;
    if (!fn) return;
    llgo2_m_state* m = __llgo2_tls_m_state;
    uint64_t saved_in_c = 0;
    if (m) {
        saved_in_c = atomic_exchange_explicit(&m->in_c_since, 0u, memory_order_acq_rel);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            __llgo2_exitsyscall_slow(m);
        }
    } else {
        __llgo2_tls_m_state = &__llgo2_m_states[0];
    }
    fn(a);
    if (m && saved_in_c != 0) {
        atomic_store_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
}

int32_t __llgo2_cgocall(void* fn, uintptr_t arg) {
    if (!fn) return 0;
    typedef int32_t (*cgo_fn_t)(void*);
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
    int32_t rc = ((cgo_fn_t)fn)((void*)arg);
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            __llgo2_exitsyscall_slow(m);
        }
    }
    return rc;
}

/* ==================== Stack Introspection & POSIX Signals ==================== */

int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap) {
    if (!buf || cap <= 0) return 0;
#if defined(__APPLE__) || defined(__linux__)
    int n = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    return n > 0 ? (int64_t)n : 0;
#else
    return 0;
#endif
}

int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out) {
    if (entry_out) *entry_out = 0;
    if (!pc || !out || cap <= 0) return 0;
#if defined(__APPLE__) || defined(__linux__)
    Dl_info info;
    if (dladdr((const void*)pc, &info) != 0) {
        if (entry_out) *entry_out = (uintptr_t)info.dli_saddr;
        const char* s = info.dli_sname ? info.dli_sname : info.dli_fname;
        if (s) {
            size_t n = strlen(s);
            if ((int64_t)n >= cap) n = (size_t)(cap - 1);
            memcpy(out, s, n);
            out[n] = '\0';
            return (int64_t)n;
        }
    }
#endif
    return 0;
}

#if LLGO2_HAS_PTHREAD
static int g_sig_pipe[2] = { -1, -1 };
static pthread_mutex_t g_sig_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_sig_ignored[65];
static _Atomic uint8_t g_sig_enabled[65];
static _Atomic int32_t g_sig_in_handler = 0;
static _Atomic int64_t g_sig_idle_req = 0;
static _Atomic int64_t g_sig_idle_done = 0;
static _Atomic int32_t g_sig_loop_started = 0;

static void llgo2_sig_handler(int sig) {
    atomic_fetch_add_explicit(&g_sig_in_handler, 1, memory_order_acq_rel);
    if (sig > 0 && sig < 65) {
        if (!atomic_load_explicit(&g_sig_enabled[sig], memory_order_acquire)) {
            // Signal was already disabled (SIG_DFL installed) while the kernel
            // was still entering this trampoline; re-raise so default action runs.
            atomic_fetch_sub_explicit(&g_sig_in_handler, 1, memory_order_release);
            kill(getpid(), sig);
            return;
        }
        if (g_sig_pipe[1] >= 0) {
            uint8_t b = (uint8_t)sig;
            ssize_t r = write(g_sig_pipe[1], &b, 1);
            (void)r;
        }
    }
    atomic_fetch_sub_explicit(&g_sig_in_handler, 1, memory_order_release);
}

static void sig_ensure_pipe_locked(void) {
    if (g_sig_pipe[0] >= 0) return;
    if (pipe(g_sig_pipe) == 0) {
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(g_sig_pipe[i], F_GETFL, 0);
            if (fl >= 0) fcntl(g_sig_pipe[i], F_SETFL, fl | O_NONBLOCK);
            int fdfl = fcntl(g_sig_pipe[i], F_GETFD, 0);
            if (fdfl >= 0) fcntl(g_sig_pipe[i], F_SETFD, fdfl | FD_CLOEXEC);
        }
    }
}
#endif

void __llgo2_sig_enable(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    sig_ensure_pipe_locked();
    g_sig_ignored[sig] = 0;
    atomic_store_explicit(&g_sig_enabled[sig], 1, memory_order_release);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = llgo2_sig_handler;
    sa.sa_flags = SA_RESTART;
    sigaction((int)sig, &sa, NULL);
    pthread_mutex_unlock(&g_sig_mu);
#else
    (void)sig;
#endif
}

void __llgo2_sig_disable(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    g_sig_ignored[sig] = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigaction((int)sig, &sa, NULL);
    atomic_store_explicit(&g_sig_enabled[sig], 0, memory_order_release);
    pthread_mutex_unlock(&g_sig_mu);
#else
    (void)sig;
#endif
}

void __llgo2_sig_ignore(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    g_sig_ignored[sig] = 1;
    atomic_store_explicit(&g_sig_enabled[sig], 0, memory_order_release);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigaction((int)sig, &sa, NULL);
    pthread_mutex_unlock(&g_sig_mu);
#else
    (void)sig;
#endif
}

int32_t __llgo2_sig_ignored(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return 0;
    pthread_mutex_lock(&g_sig_mu);
    int32_t res = g_sig_ignored[sig] ? 1 : 0;
    if (!res) {
        struct sigaction old;
        if (sigaction((int)sig, NULL, &old) == 0 && old.sa_handler == SIG_IGN) {
            res = 1;
        }
    }
    pthread_mutex_unlock(&g_sig_mu);
    return res;
#else
    (void)sig;
    return 0;
#endif
}

uint32_t __llgo2_sig_try_recv(void) {
#if LLGO2_HAS_PTHREAD
    atomic_store_explicit(&g_sig_loop_started, 1, memory_order_release);
    if (g_sig_pipe[0] < 0) return 0;
    for (;;) {
        uint8_t b = 0;
        ssize_t n = read(g_sig_pipe[0], &b, 1);
        if (n != 1) return 0;
        if (b == 0) {
            // FIFO idle barrier reached: every prior signal was fully processed by os/signal.loop!
            atomic_fetch_add_explicit(&g_sig_idle_done, 1, memory_order_release);
            continue;
        }
        return (uint32_t)b;
    }
#endif
    return 0;
}

int64_t __llgo2_sig_idle_push(void) {
#if LLGO2_HAS_PTHREAD
    if (g_sig_pipe[1] < 0) return 0;
    // Wait for any in-flight OS signal handler to finish writing to the pipe.
    while (atomic_load_explicit(&g_sig_in_handler, memory_order_acquire) > 0) {
        sched_yield();
    }
    pthread_mutex_lock(&g_sig_mu);
    uint8_t zero = 0;
    int64_t gen = atomic_fetch_add_explicit(&g_sig_idle_req, 1, memory_order_acq_rel) + 1;
    ssize_t r = write(g_sig_pipe[1], &zero, 1);
    pthread_mutex_unlock(&g_sig_mu);
    if (r != 1) {
        atomic_fetch_add_explicit(&g_sig_idle_done, 1, memory_order_release);
    }
    return gen;
#else
    return 0;
#endif
}

int32_t __llgo2_sig_idle_reached(int64_t gen) {
#if LLGO2_HAS_PTHREAD
    if (gen <= 0) return 1;
    return atomic_load_explicit(&g_sig_idle_done, memory_order_acquire) >= gen ? 1 : 0;
#else
    (void)gen;
    return 1;
#endif
}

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

static llgo2_pprof_sample g_pprof_ring[LLGO2_PPROF_RING_CAP];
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
    if (pc == 0) return;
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
    while (head != tail) {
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

static LLGO2_TLS uint8_t tls_panic_on_fault = 0;

int32_t __llgo2_set_panic_on_fault(int32_t v) {
    int32_t old;
    if (tls_cur_coro) {
        old = tls_cur_coro->panic_on_fault ? 1 : 0;
        tls_cur_coro->panic_on_fault = v ? 1 : 0;
    } else {
        old = tls_panic_on_fault ? 1 : 0;
        tls_panic_on_fault = v ? 1 : 0;
    }
    return old;
}
