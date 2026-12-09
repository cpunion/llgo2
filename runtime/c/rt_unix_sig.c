// POSIX signal delivery pipe (os/signal) and synchronous fault sigpanic trampoline.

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
#elif LLGO2_HAS_WINDOWS
#define LLGO2_WIN_SIG_RING_CAP 64u
static llgo2_fast_mutex g_win_sig_mu;
static uint8_t g_win_sig_ring[LLGO2_WIN_SIG_RING_CAP];
static uint32_t g_win_sig_head = 0;
static uint32_t g_win_sig_tail = 0;
static uint8_t g_win_sig_ignored[65];
static _Atomic uint8_t g_win_sig_enabled[65];
static _Atomic int32_t g_win_ctrl_installed = 0;
static _Atomic int64_t g_win_sig_idle_req = 0;
static _Atomic int64_t g_win_sig_idle_done = 0;

static void win_sig_push_locked(uint8_t b) {
    if ((g_win_sig_tail - g_win_sig_head) < LLGO2_WIN_SIG_RING_CAP) {
        g_win_sig_ring[g_win_sig_tail & (LLGO2_WIN_SIG_RING_CAP - 1u)] = b;
        g_win_sig_tail++;
    }
}

static BOOL WINAPI llgo2_win_ctrl_handler(DWORD ctrl_type) {
    uint32_t sig = 0;
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) {
        sig = 2u; // syscall.SIGINT (os.Interrupt)
    } else if (ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_LOGOFF_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        sig = 15u; // syscall.SIGTERM
    } else {
        return FALSE;
    }
    if (!atomic_load_explicit(&g_win_sig_enabled[sig], memory_order_acquire)) {
        // Match Go's Windows runtime: when no notification channel wants the
        // console event (including after Ignore/Stop/Reset), return FALSE so
        // Windows applies its default process termination behavior.
        return FALSE;
    }
    llgo2_fast_lock(&g_win_sig_mu);
    win_sig_push_locked((uint8_t)sig);
    llgo2_fast_unlock(&g_win_sig_mu);
    return TRUE;
}

static void win_sig_ensure_handler(void) {
    if (atomic_exchange_explicit(&g_win_ctrl_installed, 1, memory_order_acq_rel) == 0) {
        SetConsoleCtrlHandler(llgo2_win_ctrl_handler, TRUE);
    }
}
#endif

void __llgo2_sig_enable(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    sig_ensure_pipe_locked();
    g_sig_ignored[sig] = 0;
    if (sig == (uint32_t)SIGPIPE) g_sigpipe_inherited_ign = 0;
    atomic_store_explicit(&g_sig_enabled[sig], 1, memory_order_release);
    if (sig != (uint32_t)SIGPIPE) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = llgo2_sig_handler;
        sa.sa_flags = SA_RESTART;
        sigaction((int)sig, &sa, NULL);
    }
    pthread_mutex_unlock(&g_sig_mu);
#elif LLGO2_HAS_WINDOWS
    if (sig == 0 || sig >= 65) return;
    win_sig_ensure_handler();
    llgo2_fast_lock(&g_win_sig_mu);
    g_win_sig_ignored[sig] = 0;
    atomic_store_explicit(&g_win_sig_enabled[sig], 1, memory_order_release);
    llgo2_fast_unlock(&g_win_sig_mu);
#else
    (void)sig;
#endif
}

void __llgo2_sig_disable(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    g_sig_ignored[sig] = 0;
    if (sig == (uint32_t)SIGPIPE) {
        // Keep OS SIGPIPE ignored so non-stdio broken pipes still return EPIPE;
        // os.sigpipe() handles stdout/stderr broken pipe termination.
        g_sigpipe_inherited_ign = 0;
    } else {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigaction((int)sig, &sa, NULL);
    }
    atomic_store_explicit(&g_sig_enabled[sig], 0, memory_order_release);
    pthread_mutex_unlock(&g_sig_mu);
#elif LLGO2_HAS_WINDOWS
    if (sig == 0 || sig >= 65) return;
    llgo2_fast_lock(&g_win_sig_mu);
    g_win_sig_ignored[sig] = 0;
    atomic_store_explicit(&g_win_sig_enabled[sig], 0, memory_order_release);
    llgo2_fast_unlock(&g_win_sig_mu);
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
#elif LLGO2_HAS_WINDOWS
    if (sig == 0 || sig >= 65) return;
    llgo2_fast_lock(&g_win_sig_mu);
    g_win_sig_ignored[sig] = 1;
    atomic_store_explicit(&g_win_sig_enabled[sig], 0, memory_order_release);
    llgo2_fast_unlock(&g_win_sig_mu);
#else
    (void)sig;
#endif
}

int32_t __llgo2_sig_ignored(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return 0;
    pthread_mutex_lock(&g_sig_mu);
    int32_t res = g_sig_ignored[sig] ? 1 : 0;
    if (sig == (uint32_t)SIGPIPE) {
        if (!res && g_sigpipe_inherited_ign) res = 1;
    } else if (!res) {
        struct sigaction old;
        if (sigaction((int)sig, NULL, &old) == 0 && old.sa_handler == SIG_IGN) {
            res = 1;
        }
    }
    pthread_mutex_unlock(&g_sig_mu);
    return res;
#elif LLGO2_HAS_WINDOWS
    if (sig == 0 || sig >= 65) return 0;
    llgo2_fast_lock(&g_win_sig_mu);
    int32_t res = g_win_sig_ignored[sig] ? 1 : 0;
    llgo2_fast_unlock(&g_win_sig_mu);
    return res;
#else
    (void)sig;
    return 0;
#endif
}

void __llgo2_raise_sigpipe(void) {
#if LLGO2_HAS_PTHREAD
    if (atomic_load_explicit(&g_sig_enabled[SIGPIPE], memory_order_acquire)) {
        llgo2_sig_handler(SIGPIPE);
        return;
    }
    if (g_sig_ignored[SIGPIPE] || g_sigpipe_inherited_ign) {
        return;
    }
    signal(SIGPIPE, SIG_DFL);
    raise(SIGPIPE);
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
#elif LLGO2_HAS_WINDOWS
    llgo2_fast_lock(&g_win_sig_mu);
    while (g_win_sig_head != g_win_sig_tail) {
        uint8_t b = g_win_sig_ring[g_win_sig_head & (LLGO2_WIN_SIG_RING_CAP - 1u)];
        g_win_sig_head++;
        if (b == 0) {
            atomic_fetch_add_explicit(&g_win_sig_idle_done, 1, memory_order_release);
            continue;
        }
        llgo2_fast_unlock(&g_win_sig_mu);
        return (uint32_t)b;
    }
    llgo2_fast_unlock(&g_win_sig_mu);
    return 0;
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
#elif LLGO2_HAS_WINDOWS
    if (!atomic_load_explicit(&g_win_ctrl_installed, memory_order_acquire)) return 0;
    llgo2_fast_lock(&g_win_sig_mu);
    int64_t gen = atomic_fetch_add_explicit(&g_win_sig_idle_req, 1, memory_order_acq_rel) + 1;
    if ((g_win_sig_tail - g_win_sig_head) < LLGO2_WIN_SIG_RING_CAP) {
        win_sig_push_locked(0);
    } else {
        atomic_fetch_add_explicit(&g_win_sig_idle_done, 1, memory_order_release);
    }
    llgo2_fast_unlock(&g_win_sig_mu);
    return gen;
#else
    return 0;
#endif
}

int32_t __llgo2_sig_idle_reached(int64_t gen) {
#if LLGO2_HAS_PTHREAD
    if (gen <= 0) return 1;
    return atomic_load_explicit(&g_sig_idle_done, memory_order_acquire) >= gen ? 1 : 0;
#elif LLGO2_HAS_WINDOWS
    if (gen <= 0) return 1;
    return atomic_load_explicit(&g_win_sig_idle_done, memory_order_acquire) >= gen ? 1 : 0;
#else
    (void)gen;
    return 1;
#endif
}


static LLGO2_TLS uint8_t tls_panic_on_fault = 0;
static LLGO2_TLS uintptr_t tls_fault_addr = 0;

#if LLGO2_HAS_PTHREAD && defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH && (defined(__APPLE__) || defined(__linux__))
extern void __llgo2_panic_fault(uintptr_t fault_addr);

__attribute__((noinline, used))
void __llgo2_sigpanic_throw(void) {
    __llgo2_panic_fault(tls_fault_addr);
}

#if defined(__aarch64__) || defined(__arm64__)
extern void __llgo2_sigpanic_trampoline(void);
__asm__(
    ".text\n"
    ".p2align 2\n"
#ifdef __APPLE__
    ".globl ___llgo2_sigpanic_trampoline\n"
    "___llgo2_sigpanic_trampoline:\n"
    "  .cfi_startproc\n"
    "  .cfi_def_cfa x29, 16\n"
    "  .cfi_offset x30, -8\n"
    "  .cfi_offset x29, -16\n"
    "  bl ___llgo2_sigpanic_throw\n"
    "  brk #1\n"
    "  .cfi_endproc\n"
#else
    ".type __llgo2_sigpanic_trampoline, %function\n"
    ".globl __llgo2_sigpanic_trampoline\n"
    "__llgo2_sigpanic_trampoline:\n"
    "  .cfi_startproc\n"
    "  .cfi_signal_frame\n"
    "  .cfi_return_column 16\n"
    "  .cfi_def_cfa x29, 32\n"
    "  .cfi_offset x29, -32\n"
    "  .cfi_offset x16, -24\n"
    "  .cfi_offset x30, -16\n"
    "  bl __llgo2_sigpanic_throw\n"
    "  brk #1\n"
    "  .cfi_endproc\n"
    ".size __llgo2_sigpanic_trampoline, .-__llgo2_sigpanic_trampoline\n"
#endif
);
#elif defined(__x86_64__)
extern void __llgo2_sigpanic_trampoline(void);
__asm__(
    ".text\n"
    ".p2align 4\n"
#ifdef __APPLE__
    ".globl ___llgo2_sigpanic_trampoline\n"
    "___llgo2_sigpanic_trampoline:\n"
    "  .cfi_startproc\n"
    "  .cfi_def_cfa %rsp, 8\n"
    "  pushq %rbp\n"
    "  .cfi_def_cfa_offset 16\n"
    "  .cfi_offset %rbp, -16\n"
    "  movq %rsp, %rbp\n"
    "  .cfi_def_cfa_register %rbp\n"
    "  andq $-16, %rsp\n"
    "  callq ___llgo2_sigpanic_throw\n"
    "  ud2\n"
    "  .cfi_endproc\n"
#else
    ".type __llgo2_sigpanic_trampoline, %function\n"
    ".globl __llgo2_sigpanic_trampoline\n"
    "__llgo2_sigpanic_trampoline:\n"
    "  .cfi_startproc\n"
    "  .cfi_def_cfa %rsp, 8\n"
    "  pushq %rbp\n"
    "  .cfi_def_cfa_offset 16\n"
    "  .cfi_offset %rbp, -16\n"
    "  movq %rsp, %rbp\n"
    "  .cfi_def_cfa_register %rbp\n"
    "  andq $-16, %rsp\n"
    "  callq __llgo2_sigpanic_throw\n"
    "  ud2\n"
    "  .cfi_endproc\n"
    ".size __llgo2_sigpanic_trampoline, .-__llgo2_sigpanic_trampoline\n"
#endif
);
#endif

static _Atomic int32_t g_fault_handler_installed = 0;

static void llgo2_fault_sigaction(int sig, siginfo_t* si, void* uap) {
    uintptr_t faddr = (uintptr_t)(si ? si->si_addr : NULL);
    bool pof = tls_cur_coro ? (tls_cur_coro->panic_on_fault != 0) : (tls_panic_on_fault != 0);
    if (!pof && faddr >= 0x1000u) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    tls_fault_addr = faddr;
    ucontext_t* uc = (ucontext_t*)uap;
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    uintptr_t fpc = (uintptr_t)uc->uc_mcontext->__ss.__pc;
    uintptr_t orig_sp = (uintptr_t)uc->uc_mcontext->__ss.__sp;
    uintptr_t new_sp = (orig_sp - 16u) & ~(uintptr_t)15u;
    ((uintptr_t*)new_sp)[0] = (uintptr_t)uc->uc_mcontext->__ss.__fp;
    // On an instruction-fetch fault (jumping to NX/invalid PC), fpc has no .eh_frame;
    // unwind directly to the caller's LR so DWARF EH catches it in recover().
    ((uintptr_t*)new_sp)[1] = (fpc == faddr) ? (uintptr_t)uc->uc_mcontext->__ss.__lr : (fpc + 4u);
    uc->uc_mcontext->__ss.__sp = new_sp;
    uc->uc_mcontext->__ss.__fp = new_sp;
    uc->uc_mcontext->__ss.__pc = (uintptr_t)__llgo2_sigpanic_trampoline;
#elif defined(__linux__) && defined(__aarch64__)
    uintptr_t fpc = (uintptr_t)uc->uc_mcontext.pc;
    uintptr_t orig_sp = (uintptr_t)uc->uc_mcontext.sp;
    uintptr_t new_sp = (orig_sp - 32u) & ~(uintptr_t)15u;
    ((uintptr_t*)new_sp)[0] = (uintptr_t)uc->uc_mcontext.regs[29];
    ((uintptr_t*)new_sp)[1] = (fpc == faddr) ? (uintptr_t)uc->uc_mcontext.regs[30] : (fpc + 4u);
    ((uintptr_t*)new_sp)[2] = (uintptr_t)uc->uc_mcontext.regs[30];
    ((uintptr_t*)new_sp)[3] = 0;
    uc->uc_mcontext.sp = new_sp;
    uc->uc_mcontext.regs[29] = new_sp;
    uc->uc_mcontext.pc = (uintptr_t)__llgo2_sigpanic_trampoline;
#elif defined(__APPLE__) && defined(__x86_64__)
    uintptr_t fpc = (uintptr_t)uc->uc_mcontext->__ss.__rip;
    if (fpc != faddr) {
        uintptr_t new_sp = ((uintptr_t)uc->uc_mcontext->__ss.__rsp - 8u);
        *(uintptr_t*)new_sp = fpc + 1u;
        uc->uc_mcontext->__ss.__rsp = new_sp;
    }
    uc->uc_mcontext->__ss.__rip = (uintptr_t)__llgo2_sigpanic_trampoline;
#elif defined(__linux__) && defined(__x86_64__)
    uintptr_t fpc = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
    if (fpc != faddr) {
        uintptr_t new_sp = ((uintptr_t)uc->uc_mcontext.gregs[REG_RSP] - 8u);
        *(uintptr_t*)new_sp = fpc + 1u;
        uc->uc_mcontext.gregs[REG_RSP] = (greg_t)new_sp;
    }
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)__llgo2_sigpanic_trampoline;
#endif
}

static void llgo2_install_fault_handlers(void) {
    __llgo2_sigpanic_trampoline_pc = (uintptr_t)&__llgo2_sigpanic_trampoline;
    if (atomic_exchange_explicit(&g_fault_handler_installed, 1, memory_order_acq_rel) == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = llgo2_fault_sigaction;
        sa.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
    }
}

void __llgo2_install_fault_handlers(void) {
    llgo2_install_fault_handlers();
}

__attribute__((constructor)) static void llgo2_fault_ctor(void) {
    llgo2_install_fault_handlers();
}
#elif LLGO2_HAS_WINDOWS
extern void __llgo2_panic_fault(uintptr_t fault_addr);

__attribute__((noinline, used))
void __llgo2_win_sigpanic_trampoline(void) {
    __llgo2_panic_fault(tls_fault_addr);
}

static LONG WINAPI llgo2_win_veh(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION && code != EXCEPTION_IN_PAGE_ERROR) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    uintptr_t faddr = 0;
    if (ep->ExceptionRecord->NumberParameters >= 2) {
        faddr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
    }
    bool pof = tls_cur_coro ? (tls_cur_coro->panic_on_fault != 0) : (tls_panic_on_fault != 0);
    if (!pof && faddr >= 0x1000u) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    tls_fault_addr = faddr;
#if defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
    uintptr_t fpc = (uintptr_t)ep->ContextRecord->Pc;
    uintptr_t orig_sp = (uintptr_t)ep->ContextRecord->Sp;
    uintptr_t orig_fp = (uintptr_t)ep->ContextRecord->X[29];
    uintptr_t orig_lr = (uintptr_t)ep->ContextRecord->Lr;
    uintptr_t new_sp = (orig_sp - 16u) & ~(uintptr_t)15u;
    ((uintptr_t*)new_sp)[0] = orig_fp;
    ((uintptr_t*)new_sp)[1] = orig_lr;
    ep->ContextRecord->Sp = (DWORD64)new_sp;
    ep->ContextRecord->X[29] = (DWORD64)new_sp;
    ep->ContextRecord->Lr = (DWORD64)((fpc == faddr) ? orig_lr : (fpc + 4u));
    ep->ContextRecord->Pc = (DWORD64)(uintptr_t)&__llgo2_win_sigpanic_trampoline;
    return EXCEPTION_CONTINUE_EXECUTION;
#elif defined(_M_X64) || defined(__x86_64__)
    uintptr_t fpc = (uintptr_t)ep->ContextRecord->Rip;
    if (fpc != faddr) {
        uintptr_t new_sp = (uintptr_t)ep->ContextRecord->Rsp - 8u;
        *(uintptr_t*)new_sp = fpc + 1u;
        ep->ContextRecord->Rsp = (DWORD64)new_sp;
    }
    ep->ContextRecord->Rip = (DWORD64)(uintptr_t)&__llgo2_win_sigpanic_trampoline;
    return EXCEPTION_CONTINUE_EXECUTION;
#else
    return EXCEPTION_CONTINUE_SEARCH;
#endif
}

static _Atomic int32_t g_win_fault_handler_installed = 0;

static void llgo2_install_fault_handlers(void) {
    __llgo2_sigpanic_trampoline_pc = (uintptr_t)&__llgo2_win_sigpanic_trampoline;
    if (atomic_exchange_explicit(&g_win_fault_handler_installed, 1, memory_order_acq_rel) == 0) {
        AddVectoredExceptionHandler(1, llgo2_win_veh);
    }
}

void __llgo2_install_fault_handlers(void) {
    llgo2_install_fault_handlers();
}

__attribute__((constructor)) static void llgo2_fault_ctor(void) {
    llgo2_install_fault_handlers();
}
#endif

int32_t __llgo2_set_panic_on_fault(int32_t v) {
#if (LLGO2_HAS_PTHREAD && defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH && (defined(__APPLE__) || defined(__linux__))) || LLGO2_HAS_WINDOWS
    if (v) {
        llgo2_install_fault_handlers();
    }
#endif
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
