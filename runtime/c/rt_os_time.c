// OS syscalls, clocks/timers, crash handlers, argv/env, and process exit.

int32_t cliteErrno(void) {
#if LLGO2_HAS_OS
    return (int32_t)errno;
#else
    return 0;
#endif
}

uintptr_t __llgo2_win_syscalln(uintptr_t fn, const uintptr_t* args, int64_t n, uintptr_t* out_r1, uintptr_t* out_r2) {
#if LLGO2_HAS_WINDOWS
    uintptr_t a[18] = {0};
    if (args && n > 0) {
        int64_t k = n > 18 ? 18 : n;
        for (int64_t i = 0; i < k; i++) a[i] = args[i];
    }
    typedef uintptr_t (*win_fn18_t)(
        uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t,
        uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t,
        uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    __llgo2_entersyscall();
    uintptr_t r1 = ((win_fn18_t)fn)(
        a[0], a[1], a[2], a[3], a[4], a[5],
        a[6], a[7], a[8], a[9], a[10], a[11],
        a[12], a[13], a[14], a[15], a[16], a[17]);
    DWORD err = GetLastError();
    __llgo2_exitsyscall();
    if (out_r1) *out_r1 = r1;
    if (out_r2) *out_r2 = 0;
    return (uintptr_t)err;
#else
    (void)fn; (void)args; (void)n;
    if (out_r1) *out_r1 = 0;
    if (out_r2) *out_r2 = 0;
    return 0;
#endif
}

void* __llgo2_win_loadlibraryexw_addr(void) {
#if LLGO2_HAS_WINDOWS
    return (void*)(uintptr_t)&LoadLibraryExW;
#else
    return NULL;
#endif
}

void* __llgo2_win_getprocaddress_addr(void) {
#if LLGO2_HAS_WINDOWS
    return (void*)(uintptr_t)&GetProcAddress;
#else
    return NULL;
#endif
}

int64_t __llgo2_win_qpc(void) {
#if LLGO2_HAS_WINDOWS
    LARGE_INTEGER cnt;
    QueryPerformanceCounter(&cnt);
    return (int64_t)cnt.QuadPart;
#else
    return 0;
#endif
}

int64_t __llgo2_win_qpf(void) {
#if LLGO2_HAS_WINDOWS
    LARGE_INTEGER freq;
    QueryPerformanceFrequency(&freq);
    return (int64_t)freq.QuadPart;
#else
    return 0;
#endif
}

int32_t __llgo2_win_is_proc_feature(uint32_t feature) {
#if LLGO2_HAS_WINDOWS
    return IsProcessorFeaturePresent((DWORD)feature) ? 1 : 0;
#else
    (void)feature;
    return 0;
#endif
}

int64_t __llgo2_win_get_system_dir(char* buf, int64_t cap) {
#if LLGO2_HAS_WINDOWS
    if (!buf || cap <= 1) return 0;
    WCHAR wbuf[512];
    UINT n = GetSystemDirectoryW(wbuf, 512);
    if (n == 0 || n >= 512) return 0;
    int ulen = WideCharToMultiByte(CP_UTF8, 0, wbuf, (int)n, buf, (int)(cap - 1), NULL, NULL);
    if (ulen <= 0) return 0;
    buf[ulen] = '\0';
    return (int64_t)ulen;
#else
    (void)buf; (void)cap;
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

uintptr_t __llgo2_darwin_rawsyscalln(uintptr_t fn, const uintptr_t* args, int64_t n, uintptr_t* out_r1, uintptr_t* out_r2) {
    return __llgo2_darwin_syscalln(fn, args, n, out_r1, out_r2);
}

#if defined(__linux__)
#ifndef CLONE_VM
#define CLONE_VM 0x00000100u
#endif
#ifndef CLONE_VFORK
#define CLONE_VFORK 0x00004000u
#endif
#endif

uintptr_t __llgo2_linux_syscall6(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                 uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t* err_out) {
#if defined(__linux__)
    long r = syscall((long)trap, a1, a2, a3, a4, a5, a6);
    if (r < 0) {
        if (err_out) *err_out = (uintptr_t)errno;
        return (uintptr_t)-1;
    }
    if (err_out) *err_out = 0;
    return (uintptr_t)r;
#else
    (void)trap; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (err_out) *err_out = 38; // ENOSYS
    return (uintptr_t)-1;
#endif
}

uintptr_t __llgo2_linux_rawsyscall6(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                    uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t* err_out) {
    return __llgo2_linux_syscall6(trap, a1, a2, a3, a4, a5, a6, err_out);
}

uintptr_t __llgo2_linux_raw_vfork_syscall(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                          uintptr_t* err_out) {
#if defined(__linux__)
    // Clear CLONE_VM|CLONE_VFORK when invoked via a C wrapper so the child gets
    // a copy-on-write stack instead of sharing the parent's LLVM/C frame before execve.
    if (trap == (uintptr_t)SYS_clone && a2 == 0) {
        a1 &= ~(uintptr_t)(CLONE_VM | CLONE_VFORK);
    }
#ifdef SYS_clone3
    uint64_t clone3_buf[32];
    if (trap == (uintptr_t)SYS_clone3 && a1 != 0 && a2 >= sizeof(uint64_t) && a2 <= sizeof(clone3_buf)) {
        memcpy(clone3_buf, (const void*)a1, (size_t)a2);
        clone3_buf[0] &= ~(uint64_t)(CLONE_VM | CLONE_VFORK);
        a1 = (uintptr_t)clone3_buf;
    }
#endif
    long r = syscall((long)trap, a1, a2, a3);
    if (r == 0) {
        // In the forked child! Callers like syscall.doCheckClonePidfd invoke
        // rawVforkSyscall directly without runtime_BeforeFork/AfterForkInChild,
        // so the child can inherit g_gc_stw_active==1 or __llgo2_preempt_flag==1
        // from a concurrent GC STW in the parent and hang forever waiting on a
        // GC thread that no longer exists. Clear child GC/scheduler state right
        // here before returning to Go code!
#ifdef LLGO2_RT_SINGLE_TU
        extern void __llgo2_gc_after_fork_child(void);
        __llgo2_gc_after_fork_child();
#else
        extern void __llgo2_gc_after_fork_child(void) __attribute__((weak));
        if (__llgo2_gc_after_fork_child) {
            __llgo2_gc_after_fork_child();
        } else {
            if (__llgo2_tls.no_suspend_depth == 0) __llgo2_tls.no_suspend_depth = 1;
            if (__llgo2_tls.no_suspend_expected == 0) __llgo2_tls.no_suspend_expected = 1;
            atomic_store_explicit(&g_gmp_active, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
            atomic_store_explicit(&g_gc_stw_active, 0u, memory_order_relaxed);
        }
#endif
    }
    if (r < 0) {
        if (err_out) *err_out = (uintptr_t)errno;
        return (uintptr_t)-1;
    }
    if (err_out) *err_out = 0;
    return (uintptr_t)r;
#else
    (void)trap; (void)a1; (void)a2; (void)a3;
    if (err_out) *err_out = 38; // ENOSYS
    return (uintptr_t)-1;
#endif
}

void __llgo2_realtime_now(int64_t* out_sec, int32_t* out_nsec, int64_t* out_mono) {
#if LLGO2_HAS_WINDOWS
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t100ns = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    const uint64_t kEpochDiff = 116444736000000000ULL;
    uint64_t unix100ns = (t100ns >= kEpochDiff) ? (t100ns - kEpochDiff) : 0ULL;
    if (out_sec) *out_sec = (int64_t)(unix100ns / 10000000ULL);
    if (out_nsec) *out_nsec = (int32_t)((unix100ns % 10000000ULL) * 100ULL);
    if (out_mono) *out_mono = __llgo2_time_ns();
#elif LLGO2_HAS_PTHREAD
    struct timespec rt, mt;
    clock_gettime(CLOCK_REALTIME, &rt);
    clock_gettime(LLGO2_CLOCK_MONO, &mt);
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
#if LLGO2_HAS_WINDOWS
    llgo2_m_state* my_m = __llgo2_cur_m();
    if (my_m) {
        if (!my_m->gc_stack_hi) my_m->gc_stack_hi = llgo2_current_stack_top();
        atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_SLEEP, memory_order_release);
        atomic_store_explicit(&my_m->parked_fp, (uintptr_t)__builtin_frame_address(0), memory_order_release);
    }
    __llgo2_entersyscall();
    HANDLE h = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    if (h != NULL) {
        LARGE_INTEGER due;
        int64_t ticks = (ns + 99LL) / 100LL;
        if (ticks < 1) ticks = 1;
        due.QuadPart = -ticks;
        if (SetWaitableTimer(h, &due, 0, NULL, NULL, FALSE)) {
            WaitForSingleObject(h, INFINITE);
        }
        CloseHandle(h);
    } else {
        DWORD ms = (DWORD)((ns + 999999LL) / 1000000LL);
        Sleep(ms > 0 ? ms : 1u);
    }
    __llgo2_exitsyscall();
    my_m = __llgo2_cur_m();
    if (my_m) {
        atomic_store_explicit(&my_m->parked_fp, 0u, memory_order_release);
        atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
    }
#elif LLGO2_HAS_PTHREAD
    struct timespec req;
    req.tv_sec = ns / 1000000000LL;
    req.tv_nsec = ns % 1000000000LL;
    llgo2_m_state* my_m = __llgo2_cur_m();
    if (my_m) {
        if (!my_m->gc_stack_hi) my_m->gc_stack_hi = llgo2_current_stack_top();
        atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_SLEEP, memory_order_release);
        atomic_store_explicit(&my_m->parked_fp, (uintptr_t)__builtin_frame_address(0), memory_order_release);
    }
    __llgo2_entersyscall();
    nanosleep(&req, NULL);
    __llgo2_exitsyscall();
    my_m = __llgo2_cur_m();
    if (my_m) {
        atomic_store_explicit(&my_m->parked_fp, 0u, memory_order_release);
        atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
    }
#endif
}

// --- Event-Driven Zero-Polling Timer Futex Wait/Wake ---
static _Atomic uint32_t g_timer_wake_seq = 0;

uint32_t __llgo2_timer_seq(void) {
    return atomic_load_explicit(&g_timer_wake_seq, memory_order_seq_cst);
}

void __llgo2_timer_wake(void) {
    atomic_fetch_add_explicit(&g_timer_wake_seq, 1u, memory_order_seq_cst);
#if LLGO2_HAS_OS
    llgo2_futex_wake(&g_timer_wake_seq, 1);
#endif
}

void __llgo2_timer_wait(uint32_t expected_seq, int64_t wait_ns) {
#if LLGO2_HAS_OS
    if (atomic_load_explicit(&g_timer_wake_seq, memory_order_seq_cst) != expected_seq) return;
    llgo2_m_state* my_m = __llgo2_cur_m();
    if (my_m) {
        if (!my_m->gc_stack_hi) my_m->gc_stack_hi = llgo2_current_stack_top();
        atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_SLEEP, memory_order_release);
        atomic_store_explicit(&my_m->parked_fp, (uintptr_t)__builtin_frame_address(0), memory_order_release);
    }
    __llgo2_entersyscall();
    if (wait_ns < 0) {
        llgo2_futex_wait(&g_timer_wake_seq, expected_seq);
    } else if (wait_ns > 0) {
        llgo2_futex_wait_timeout(&g_timer_wake_seq, expected_seq, wait_ns);
    }
    __llgo2_exitsyscall();
    my_m = __llgo2_cur_m();
    if (my_m) {
        atomic_store_explicit(&my_m->parked_fp, 0u, memory_order_release);
        atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
    }
#else
    (void)expected_seq; (void)wait_ns;
#endif
}

static int g_argc = 0;
static char** g_argv = NULL;

#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
static void llgo2_crash_handler(int sig) {
    fprintf(stderr, "\n=== llgo2 crash signal %d ===\n", sig);
#if LLGO2_HAS_EXECINFO
    void* bt[64];
    int n = backtrace(bt, 64);
    backtrace_symbols_fd(bt, n, 2);
#endif
    _exit(128 + sig);
}
#endif

int64_t __llgo2_executable_path(char* buf, int64_t cap);

// Weak alias to Go stdlib `os.executablePath`: if package `os` is linked, its
// strong definition wins and __llgo2_rt_init_args populates it before os.init();
// if package `os` is NOT linked, this weak symbol resolves cleanly with zero
// undefined-symbol errors.
#if defined(__APPLE__)
__attribute__((weak, visibility("default"))) llgo2_string llgo2_os_executable_path __asm__("_os.executablePath") = { NULL, 0 };
#elif defined(_WIN32)
__attribute__((weak)) llgo2_string llgo2_os_executable_path __asm__("os.executablePath") = { NULL, 0 };
#else
__attribute__((weak, visibility("default"))) llgo2_string llgo2_os_executable_path __asm__("os.executablePath") = { NULL, 0 };
#endif

LLGO2_RT_DEF uint8_t g_sigpipe_inherited_ign = 0;
static char g_llgo2_exec_path_buf[4096];

#if LLGO2_HAS_WINDOWS
extern int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out);

static LONG WINAPI llgo2_win_unhandled_exc(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    uintptr_t pc = 0, sp = 0, lr = 0;
    uintptr_t x0 = 0, x1 = 0, x2 = 0, x3 = 0;
    if (ep->ContextRecord) {
#if defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
        pc = (uintptr_t)ep->ContextRecord->Pc;
        sp = (uintptr_t)ep->ContextRecord->Sp;
        lr = (uintptr_t)ep->ContextRecord->Lr;
        x0 = (uintptr_t)ep->ContextRecord->X[0];
        x1 = (uintptr_t)ep->ContextRecord->X[1];
        x2 = (uintptr_t)ep->ContextRecord->X[2];
        x3 = (uintptr_t)ep->ContextRecord->X[3];
#elif defined(_M_X64) || defined(__x86_64__)
        pc = (uintptr_t)ep->ContextRecord->Rip;
        sp = (uintptr_t)ep->ContextRecord->Rsp;
#endif
    }
    uintptr_t faddr = 0;
    if (ep->ExceptionRecord->NumberParameters >= 2) {
        faddr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    }
    char sym[256];
    sym[0] = '\0';
    uintptr_t ent = 0;
    if (pc != 0) {
        __llgo2_dladdr_name(pc, sym, (int64_t)sizeof(sym), &ent);
    }
    char lrsym[256];
    lrsym[0] = '\0';
    uintptr_t lrent = 0;
    if (lr != 0) {
        __llgo2_dladdr_name(lr, lrsym, (int64_t)sizeof(lrsym), &lrent);
    }
    fprintf(stderr, "llgo2 win32 exception code=0x%08lx pc=0x%llx sp=0x%llx lr=0x%llx addr=0x%llx sym=%s+0x%llx lrsym=%s+0x%llx x0=0x%llx x1=0x%llx x2=0x%llx x3=0x%llx\n",
            (unsigned long)code,
            (unsigned long long)pc, (unsigned long long)sp, (unsigned long long)lr,
            (unsigned long long)faddr,
            sym[0] ? sym : "<unknown>",
            ent ? (unsigned long long)(pc - ent) : 0ULL,
            lrsym[0] ? lrsym : "<unknown>",
            (lrent && lr >= lrent) ? (unsigned long long)(lr - lrent) : 0ULL,
            (unsigned long long)x0, (unsigned long long)x1,
            (unsigned long long)x2, (unsigned long long)x3);
    fflush(stderr);
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

void __llgo2_rt_init_args(int32_t argc, char** argv) {
    g_argc = argc;
    g_argv = argv;
#if LLGO2_HAS_WINDOWS
    SetUnhandledExceptionFilter(llgo2_win_unhandled_exc);
#endif
    int64_t ep_len = __llgo2_executable_path(g_llgo2_exec_path_buf, (int64_t)sizeof(g_llgo2_exec_path_buf));
    if (ep_len > 0) {
        g_llgo2_exec_path_buf[ep_len] = '\0';
        llgo2_os_executable_path.data = g_llgo2_exec_path_buf;
        llgo2_os_executable_path.len = ep_len;
    }
#if LLGO2_HAS_PTHREAD && (defined(__APPLE__) || defined(__linux__))
    {
        struct sigaction old_pipe;
        if (sigaction(SIGPIPE, NULL, &old_pipe) == 0 && old_pipe.sa_handler == SIG_IGN) {
            g_sigpipe_inherited_ign = 1;
        }
        signal(SIGPIPE, SIG_IGN);
    }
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

static _Atomic(char**) g_env_cached_ptr = NULL;
static _Atomic int64_t g_env_cached_count = 0;

static inline void llgo2_env_cache_invalidate(void) {
    atomic_store_explicit(&g_env_cached_ptr, (char**)NULL, memory_order_release);
    atomic_store_explicit(&g_env_cached_count, 0, memory_order_release);
}

int64_t __llgo2_env_count(void) {
#if LLGO2_HAS_WINDOWS
    char** ep = _environ;
#elif LLGO2_HAS_PTHREAD
    char** ep = environ;
#else
    char** ep = NULL;
#endif
    if (!ep) return 0;
    int64_t n = 0;
    while (ep[n]) n++;
    atomic_store_explicit(&g_env_cached_count, n, memory_order_relaxed);
    atomic_store_explicit(&g_env_cached_ptr, ep, memory_order_release);
    return n;
}

const char* __llgo2_env_ptr(int64_t idx, int64_t* out_len) {
#if LLGO2_HAS_WINDOWS
    char** ep = _environ;
#elif LLGO2_HAS_PTHREAD
    char** ep = environ;
#else
    char** ep = NULL;
    (void)idx;
#endif
    if (!ep || idx < 0) {
        if (out_len) *out_len = 0;
        return "";
    }
    char** cep = atomic_load_explicit(&g_env_cached_ptr, memory_order_acquire);
    int64_t cn = atomic_load_explicit(&g_env_cached_count, memory_order_relaxed);
    if (ep != cep || idx >= cn) {
        int64_t n = 0;
        while (ep[n]) n++;
        atomic_store_explicit(&g_env_cached_count, n, memory_order_relaxed);
        atomic_store_explicit(&g_env_cached_ptr, ep, memory_order_release);
        cn = n;
    }
    if (idx < cn && ep[idx] != NULL) {
        if (out_len) *out_len = (int64_t)strlen(ep[idx]);
        return ep[idx];
    }
    if (out_len) *out_len = 0;
    return "";
}

void __llgo2_setenv(const char* k, int64_t klen, const char* v, int64_t vlen) {
#if LLGO2_HAS_WINDOWS
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    char* vs = (char*)malloc((size_t)vlen + 1);
    if (!ks || !vs) { free(ks); free(vs); return; }
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    if (v && vlen > 0) memcpy(vs, v, (size_t)vlen);
    vs[vlen] = '\0';
    _putenv_s(ks, vs);
    free(ks);
    free(vs);
#elif LLGO2_HAS_PTHREAD
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    char* vs = (char*)malloc((size_t)vlen + 1);
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    if (v && vlen > 0) memcpy(vs, v, (size_t)vlen);
    vs[vlen] = '\0';
    setenv(ks, vs, 1);
    llgo2_env_cache_invalidate();
    free(ks);
    free(vs);
#else
    (void)k; (void)klen; (void)v; (void)vlen;
#endif
}

void __llgo2_unsetenv(const char* k, int64_t klen) {
#if LLGO2_HAS_WINDOWS
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    if (!ks) return;
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    _putenv_s(ks, "");
    free(ks);
#elif LLGO2_HAS_PTHREAD
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    unsetenv(ks);
    llgo2_env_cache_invalidate();
    free(ks);
#else
    (void)k; (void)klen;
#endif
}

void __llgo2_exit(int32_t code) {
#if LLGO2_HAS_WINDOWS
    fflush(stdout);
    fflush(stderr);
    TerminateProcess(GetCurrentProcess(), (UINT)code);
#endif
    exit(code);
}

void __llgo2_exit_fast(int32_t code) {
#if (defined(__APPLE__) || defined(__linux__)) && LLGO2_HAS_PTHREAD
    fflush(stdout);
    fflush(stderr);
    _exit(code);
#elif LLGO2_HAS_WINDOWS
    fflush(stdout);
    fflush(stderr);
    TerminateProcess(GetCurrentProcess(), (UINT)code);
#else
    exit(code);
#endif
}

void __llgo2_memclr(void* ptr, int64_t size) {
    if (ptr && size > 0) {
        if (size >= (int64_t)sizeof(void*)) llgo2_wb_range(ptr, size);
        memset(ptr, 0, (size_t)size);
    }
}

int64_t __llgo2_getpagesize(void) {
#if LLGO2_HAS_WINDOWS
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwPageSize > 0 ? (int64_t)si.dwPageSize : 4096;
#elif LLGO2_HAS_PTHREAD
    return (int64_t)getpagesize();
#else
    return 4096;
#endif
}

int64_t __llgo2_executable_path(char* buf, int64_t cap) {
    if (!buf || cap <= 1) return 0;
#if LLGO2_HAS_WINDOWS
    WCHAR wbuf[1024];
    DWORD n = GetModuleFileNameW(NULL, wbuf, 1024);
    if (n == 0 || n >= 1024) return 0;
    int ulen = WideCharToMultiByte(CP_UTF8, 0, wbuf, (int)n, buf, (int)(cap - 1), NULL, NULL);
    if (ulen <= 0) return 0;
    buf[ulen] = '\0';
    return (int64_t)ulen;
#elif defined(__APPLE__)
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

