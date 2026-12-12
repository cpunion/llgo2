// CGo call trampoline, stack unwinding, Mach-O/ELF pclntab lookup, and dladdr.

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
        __llgo2_tls_m_state = &__llgo2_m0_state;
        __llgo2_tls.cur_m = &__llgo2_m0_state;
    }
    __llgo2_coro_nosuspend_enter();
    fn(a);
    __llgo2_coro_nosuspend_exit();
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

static int  llgo2_pcln_classify_pc(uintptr_t raw_pc);
static void pcln_ensure_init(void);
extern int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out);

#if defined(__APPLE__)
// Dedicated executable section containing all scheduler trampoline functions
// (both C runtime trampolines and LLVM-emitted DWARF-EH resume wrappers).
// Checking [start, end) is O(1), lock-free, and never touches dyld::dladdr even
// in release builds that omit embedded pclntab.
static LLGO2_SCHED_TRAMP __attribute__((used)) void llgo2_tramp_sect_anchor(void) {}
extern const char llgo2_tramp_sect_start[] __asm("section$start$__TEXT$__llgo2_tramp");
extern const char llgo2_tramp_sect_end[]   __asm("section$end$__TEXT$__llgo2_tramp");

static inline bool llgo2_is_sched_tramp_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
    uintptr_t pc = raw_pc - 1u;
    uintptr_t lo = (uintptr_t)llgo2_tramp_sect_start;
    uintptr_t hi = (uintptr_t)llgo2_tramp_sect_end;
    return lo < hi && pc >= lo && pc < hi;
}
#elif defined(__linux__)
static LLGO2_SCHED_TRAMP __attribute__((used)) void llgo2_tramp_sect_anchor(void) {}
extern const char __start_llgo2_tramp[] __attribute__((weak));
extern const char __stop_llgo2_tramp[]  __attribute__((weak));

static inline bool llgo2_is_sched_tramp_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
    uintptr_t pc = raw_pc - 1u;
    uintptr_t lo = (uintptr_t)__start_llgo2_tramp;
    uintptr_t hi = (uintptr_t)__stop_llgo2_tramp;
    return lo != 0 && lo < hi && pc >= lo && pc < hi;
}
#else
static bool llgo2_is_sched_tramp_name(const char* s) {
    if (!s || !s[0]) return false;
    if (strcmp(s, "__llgo2_coro_call_resume") == 0 || strcmp(s, "___llgo2_coro_call_resume") == 0 ||
        strcmp(s, "__llgo2_coro_call_resume2") == 0 || strcmp(s, "___llgo2_coro_call_resume2") == 0 ||
        strcmp(s, "__llgo2_sched_run") == 0 || strcmp(s, "___llgo2_sched_run") == 0) {
        return true;
    }
    if (s[0] == '_') s++;
    return strcmp(s, "llgo2_m_schedule_loop") == 0 ||
           strcmp(s, "llgo2_run_coro_chain") == 0 ||
           strcmp(s, "llgo2_sjlj_run_coro_step") == 0 ||
           strcmp(s, "llgo2_win_thread_tramp") == 0 ||
           strcmp(s, "worker_exec_coro") == 0 ||
           strcmp(s, "gmp_worker_entry") == 0 ||
           strcmp(s, "bg_worker_entry") == 0;
}

typedef struct {
    uintptr_t pc;
    uint8_t   is_tramp;
} llgo2_tramp_cache_ent;

static llgo2_tramp_cache_ent g_tramp_cache[256];
static _Atomic uint32_t      g_tramp_cache_lock = 0;

static bool llgo2_is_sched_tramp_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
    uint32_t slot = (uint32_t)(((raw_pc >> 2) * 2654435761u) & 255u);
    if (atomic_exchange_explicit(&g_tramp_cache_lock, 1u, memory_order_acquire) == 0u) {
        if (g_tramp_cache[slot].pc == raw_pc) {
            bool res = g_tramp_cache[slot].is_tramp != 0;
            atomic_store_explicit(&g_tramp_cache_lock, 0u, memory_order_release);
            return res;
        }
        atomic_store_explicit(&g_tramp_cache_lock, 0u, memory_order_release);
    }
    char nbuf[128];
    uintptr_t ent = 0;
    int64_t nl = __llgo2_dladdr_name(raw_pc - 1u, nbuf, (int64_t)sizeof(nbuf), &ent);
    bool res = (nl > 0 && llgo2_is_sched_tramp_name(nbuf));
    if (atomic_exchange_explicit(&g_tramp_cache_lock, 1u, memory_order_acquire) == 0u) {
        g_tramp_cache[slot].pc = raw_pc;
        g_tramp_cache[slot].is_tramp = res ? 1u : 0u;
        atomic_store_explicit(&g_tramp_cache_lock, 0u, memory_order_release);
    }
    return res;
}
#endif

LLGO2_RT_DEF int64_t llgo2_walk_fp_pairs(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi,
                                   uintptr_t* pcs, uintptr_t* fps, int64_t cap) {
    int64_t n = 0;
    uintptr_t prev_fp = 0;
    while (n < cap && fp != 0) {
        if ((fp & 7u) != 0) break;
        if (stack_lo != 0 && fp < stack_lo) break;
        if (stack_hi != 0 && fp + 16u > stack_hi) break;
        if (prev_fp != 0 && fp <= prev_fp) break;
        uintptr_t pair[2];
        memcpy(pair, (const void*)fp, sizeof(pair));
        uintptr_t next_fp = pair[0];
        uintptr_t ret_pc = pair[1];
#if defined(__aarch64__) || defined(__arm64__)
        ret_pc &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
#endif
        if (ret_pc == 0) break;
        pcs[n] = ret_pc;
        if (fps) fps[n] = next_fp;
        n++;
        prev_fp = fp;
        fp = next_fp;
    }
    return n;
}

#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
static const char* pe_symtab_lookup(uintptr_t pc, uintptr_t* entry_out);

static bool llgo2_win_str_ends_with(const char* s, size_t slen, const char* suf, size_t suflen) {
    return slen >= suflen && memcmp(s + slen - suflen, suf, suflen) == 0;
}

static bool llgo2_win_is_skippable_sym(uintptr_t raw_pc) {
    uintptr_t ent = 0;
    const char* nm = pe_symtab_lookup(raw_pc - 1u, &ent);
    if (!nm || !nm[0]) return false;
    size_t len = strlen(nm);
    if (strcmp(nm, "llgo2_sjlj_run_coro_step") == 0) return true;
    if (llgo2_win_str_ends_with(nm, len, "$gentry", 7) ||
        llgo2_win_str_ends_with(nm, len, "$gspawn", 7) ||
        llgo2_win_str_ends_with(nm, len, "$thunk", 6) ||
        llgo2_win_str_ends_with(nm, len, "$bound", 6) ||
        llgo2_win_str_ends_with(nm, len, "$iface", 6) ||
        llgo2_win_str_ends_with(nm, len, "$tfn", 4) ||
        strstr(nm, ".defer$") != NULL) {
        return true;
    }
    return false;
}
#endif

static inline bool llgo2_is_skippable_rt_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
#if defined(__APPLE__) || defined(__linux__)
    // O(1) lock-free section-range check catches all scheduler trampolines first,
    // before pclntab lookup and with zero dladdr() overhead in release builds.
    if (llgo2_is_sched_tramp_pc(raw_pc)) return true;
#endif
    int cls = llgo2_pcln_classify_pc(raw_pc);
    if (cls > 0) return true;
#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
    if (llgo2_win_is_skippable_sym(raw_pc)) return true;
#endif
    // Fast path: PCs inside pclntab are Go functions (never C scheduler trampolines),
    // completely bypassing dladdr() during runtime.Callers / testing.T.Helper()!
    if (cls == 0) return false;
#if !defined(__APPLE__) && !defined(__linux__)
    return llgo2_is_sched_tramp_pc(raw_pc);
#else
    return false;
#endif
}

static int64_t pcln_splice_panic_snap(uintptr_t* buf, int64_t n, int64_t cap,
                                      uintptr_t dfp, uintptr_t ret_pc, bool inlined_defer, bool suppress_ret_on_inexact,
                                      const uintptr_t* snap_pcs, const uintptr_t* snap_fps, int64_t snap_len) {
    if (inlined_defer && n < cap && !llgo2_is_skippable_rt_pc(ret_pc)) {
        buf[n++] = ret_pc;
    }
    if (n < cap) buf[n++] = (uintptr_t)&__llgo2_gopanic_marker + 1u;
    int64_t cut = -1;
    bool exact = false;
    for (int64_t k = 0; k < snap_len; k++) {
        if (snap_fps[k] == dfp) {
            cut = k;
            exact = true;
            break;
        }
        if (snap_fps[k] > dfp) {
            cut = k - 1;
            break;
        }
    }
    if (!exact && cut < 0 && snap_fps[snap_len - 1] < dfp) {
        cut = snap_len - 1;
    }
    for (int64_t k = 0; k <= cut && n < cap; k++) {
        if (!llgo2_is_skippable_rt_pc(snap_pcs[k])) {
            buf[n++] = snap_pcs[k];
        }
    }
    if (!exact && !suppress_ret_on_inexact && n < cap && !llgo2_is_skippable_rt_pc(ret_pc)) {
        buf[n++] = ret_pc;
    }
    return n;
}

static int64_t llgo2_walk_fp_spliced(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi,
                                     uintptr_t* buf, int64_t cap) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    llgo2_eh_catch_slot* cs = tls_eh_catch_top;
#elif defined(_WIN32)
    void* cs = llgo2_sjlj_panic_head();
#endif
    int64_t n = 0;
    uintptr_t prev_fp = 0;
    while (n < cap && fp != 0) {
        if ((fp & 7u) != 0) break;
        if (stack_lo != 0 && fp < stack_lo) break;
        if (stack_hi != 0 && fp + 16u > stack_hi) break;
        if (prev_fp != 0 && fp <= prev_fp) break;
        uintptr_t pair[2];
        memcpy(pair, (const void*)fp, sizeof(pair));
        uintptr_t next_fp = pair[0];
        uintptr_t ret_pc = pair[1];
#if defined(__aarch64__) || defined(__arm64__)
        ret_pc &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
#endif
        if (ret_pc == 0) break;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        while (cs && (!cs->active || !cs->defer_fp || (((uintptr_t)cs->defer_fp) & ~(uintptr_t)1u) < next_fp)) {
            cs = cs->prev;
        }
        uintptr_t cs_raw_dfp = (cs && cs->active) ? (uintptr_t)cs->defer_fp : 0u;
        uintptr_t dfp = cs_raw_dfp & ~(uintptr_t)1u;
        bool inlined_defer = (cs_raw_dfp & 1u) != 0u;
        if (cs && cs->active && dfp != 0u && next_fp == dfp &&
            cs->ex && cs->ex->snap_pcs && cs->ex->snap_len > 0) {
            n = pcln_splice_panic_snap(buf, n, cap, dfp, ret_pc, inlined_defer, false,
                                       cs->ex->snap_pcs, cs->ex->snap_fps, cs->ex->snap_len);
            cs = cs->prev;
            prev_fp = fp;
            fp = next_fp;
            continue;
        }
#elif defined(_WIN32)
        const uintptr_t* snap_pcs = NULL;
        const uintptr_t* snap_fps = NULL;
        int64_t snap_len = 0;
        bool inlined_defer = false;
        uintptr_t dfp = 0;
        if (cs && llgo2_sjlj_panic_snap_match(&cs, next_fp, &snap_pcs, &snap_fps, &snap_len, &inlined_defer, &dfp)) {
            if (dfp == 0u) dfp = next_fp;
            bool via_drain = (dfp != next_fp);
            n = pcln_splice_panic_snap(buf, n, cap, dfp, ret_pc, inlined_defer, via_drain,
                                       snap_pcs, snap_fps, snap_len);
            if (via_drain && dfp > next_fp) {
                prev_fp = next_fp;
                fp = dfp;
            } else {
                prev_fp = fp;
                fp = next_fp;
            }
            continue;
        }
#endif
        if (!llgo2_is_skippable_rt_pc(ret_pc)) {
            buf[n++] = ret_pc;
        }
        prev_fp = fp;
        fp = next_fp;
    }
    return n;
}

#if defined(_WIN32) && defined(__x86_64__)
// Win64 x86-64 SEH ABI sets RBP to an arbitrary frame offset (UWOP_SET_FPREG)
// rather than chaining [saved_rbp, ret_pc]. Unwind canonically via .pdata/.xdata:
// entry i records (pcs[i] = PC in frame i, fps[i] = canonical frame_id of frame i,
// i.e. RSP right after unwinding frame i). Frame 0 is the immediate caller of
// llgo2_win64_walk_frames.
__attribute__((noinline))
LLGO2_RT_DEF int64_t llgo2_win64_walk_frames(uintptr_t* pcs, uintptr_t* fps, int64_t cap) {
    if (!pcs || cap <= 0) return 0;
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    RtlCaptureContext(&ctx);
    uintptr_t stack_lo = 0, stack_hi = 0;
    {
        ULONG_PTR lo = 0, hi = 0;
        GetCurrentThreadStackLimits(&lo, &hi);
        stack_lo = (uintptr_t)lo;
        stack_hi = (uintptr_t)hi;
    }
    uintptr_t prev_pc = 0;
    uintptr_t prev_sp = 0;
    int64_t n = 0;
    int64_t max_steps = cap + 64;
    if (max_steps < 8192) max_steps = 8192;
    for (int64_t step = 0; step < max_steps && n < cap; step++) {
        uintptr_t sp = (uintptr_t)ctx.Rsp;
        if (sp == 0 || (sp & 7u) != 0) break;
        if (stack_lo != 0 && sp < stack_lo) break;
        if (stack_hi != 0 && sp + 8u > stack_hi) break;
        if (ctx.Rip < 0x10000u) break;
        DWORD64 lookup_rip = (step > 0 && ctx.Rip > 0) ? (ctx.Rip - 1u) : ctx.Rip;
        DWORD64 image_base = 0;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(lookup_rip, &image_base, NULL);
        if (rf) {
            PVOID handler_data = NULL;
            DWORD64 establisher_frame = 0;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, lookup_rip, rf, &ctx,
                             &handler_data, &establisher_frame, NULL);
        } else {
            uintptr_t ret_pc = 0;
            memcpy(&ret_pc, (const void*)sp, sizeof(ret_pc));
            ctx.Rip = (DWORD64)ret_pc;
            ctx.Rsp = (DWORD64)(sp + 8u);
        }
        if (step > 0 && prev_pc != 0) {
            pcs[n] = prev_pc;
            if (fps) fps[n] = (uintptr_t)ctx.Rsp;
            n++;
        }
        if (ctx.Rip < 0x10000u) break;
        if (prev_sp != 0 && (uintptr_t)ctx.Rsp < prev_sp) break;
        if (prev_sp != 0 && (uintptr_t)ctx.Rsp == prev_sp && (uintptr_t)ctx.Rip == prev_pc) break;
        if (stack_hi != 0 && (uintptr_t)ctx.Rsp > stack_hi) break;
        prev_sp = (uintptr_t)ctx.Rsp;
        prev_pc = (uintptr_t)ctx.Rip;
    }
    return n;
}
__attribute__((noinline))
static int64_t llgo2_win64_walk_spliced(uintptr_t* buf, int64_t cap, int64_t skip_top) {
    if (!buf || cap <= 0) return 0;
    int64_t raw_cap = cap + skip_top + 16;
    if (raw_cap < 32) raw_cap = 32;
    if (raw_cap > 16384) raw_cap = 16384;
    uintptr_t stack_pcs[256];
    uintptr_t stack_fps[256];
    uintptr_t* raw_pcs = stack_pcs;
    uintptr_t* raw_fps = stack_fps;
    if (raw_cap > 256) {
        raw_pcs = (uintptr_t*)malloc((size_t)raw_cap * sizeof(uintptr_t));
        raw_fps = (uintptr_t*)malloc((size_t)raw_cap * sizeof(uintptr_t));
        if (!raw_pcs || !raw_fps) {
            free(raw_pcs);
            free(raw_fps);
            raw_pcs = stack_pcs;
            raw_fps = stack_fps;
            raw_cap = 256;
        }
    }
    int64_t wn = llgo2_win64_walk_frames(raw_pcs, raw_fps, raw_cap);
    void* cs = llgo2_sjlj_panic_head();
    int64_t n = 0;
    // raw_pcs[0] is inside llgo2_win64_walk_spliced itself; start at 1 + skip_top.
    for (int64_t i = 1 + skip_top; i < wn && n < cap; i++) {
        uintptr_t ret_pc = raw_pcs[i];
        uintptr_t next_fp = raw_fps[i];
        const uintptr_t* snap_pcs = NULL;
        const uintptr_t* snap_fps = NULL;
        int64_t snap_len = 0;
        bool inlined_defer = false;
        uintptr_t dfp = 0;
        if (cs && llgo2_sjlj_panic_snap_match(&cs, next_fp, &snap_pcs, &snap_fps, &snap_len, &inlined_defer, &dfp)) {
            if (dfp == 0u) dfp = next_fp;
            bool via_drain = (dfp != next_fp);
            n = pcln_splice_panic_snap(buf, n, cap, dfp, ret_pc, inlined_defer, via_drain,
                                       snap_pcs, snap_fps, snap_len);
            if (via_drain && dfp > next_fp) {
                while (i + 1 < wn && raw_fps[i + 1] <= dfp) {
                    i++;
                }
            }
            continue;
        }
        if (ret_pc != 0 && !llgo2_is_skippable_rt_pc(ret_pc)) {
            buf[n++] = ret_pc;
        }
    }
    if (raw_pcs != stack_pcs) {
        free(raw_pcs);
        free(raw_fps);
    }
    return n;
}
#endif

// Raw zero-filtering backtrace for allocation profiling (mprof): walks the
// native frame-pointer / Win64 SEH chain directly with zero pclntab/dladdr/
// trampoline-filtering overhead, eliminating dyld::dladdr storms in release builds.
__attribute__((noinline))
int64_t __llgo2_backtrace_raw(uintptr_t* buf, int64_t cap) {
    if (!buf || cap <= 0) return 0;
#if defined(_WIN32) && defined(__x86_64__)
    uintptr_t tmp[64];
    int64_t want = cap + 1;
    if (want > 64) want = 64;
    int64_t n = llgo2_win64_walk_frames(tmp, NULL, want);
    if (n <= 1) return 0;
    int64_t kept = n - 1;
    if (kept > cap) kept = cap;
    memcpy(buf, tmp + 1, (size_t)kept * sizeof(uintptr_t));
    return kept;
#elif (defined(__APPLE__) || defined(__linux__) || defined(_WIN32)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t stack_hi = llgo2_current_stack_top();
    uintptr_t stack_lo = fp;
    if (stack_hi <= stack_lo || (stack_hi - stack_lo) > (64u * 1024u * 1024u)) {
        stack_hi = 0;
    }
    return llgo2_walk_fp_pairs(fp, stack_lo, stack_hi, buf, NULL, cap);
#elif defined(__APPLE__) || defined(__linux__)
    int bn = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    return bn > 0 ? (int64_t)bn : 0;
#else
    return 0;
#endif
}

__attribute__((noinline))
int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap) {
    if (!buf || cap <= 0) return 0;
    // Ensure pcln table is initialized once outside STW so wrapper/trampoline filtering is O(log N) lock-free.
    pcln_ensure_init();
#if defined(_WIN32) && defined(__x86_64__)
    return llgo2_win64_walk_spliced(buf, cap, 1);
#elif (defined(__APPLE__) || defined(__linux__) || defined(_WIN32)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t stack_hi = llgo2_current_stack_top();
    uintptr_t stack_lo = fp;
    if (stack_hi <= stack_lo || (stack_hi - stack_lo) > (64u * 1024u * 1024u)) {
        stack_hi = 0;
    }
    int64_t n = llgo2_walk_fp_spliced(fp, stack_lo, stack_hi, buf, cap);
    if (n > 0) return n;
#if defined(_WIN32)
    USHORT wn = RtlCaptureStackBackTrace(0, (ULONG)(cap > 128 ? 128 : cap), (PVOID*)buf, NULL);
    int64_t fn = (int64_t)wn;
#else
    int bn = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    int64_t fn = bn > 0 ? (int64_t)bn : 0;
#endif
    int64_t kept = 0;
    for (int64_t i = 0; i < fn; i++) {
        if (buf[i] != 0 && !llgo2_is_skippable_rt_pc(buf[i])) buf[kept++] = buf[i];
    }
    return kept;
#elif defined(__APPLE__) || defined(__linux__)
    int bn = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    int64_t fn = bn > 0 ? (int64_t)bn : 0;
    int64_t kept = 0;
    for (int64_t i = 0; i < fn; i++) {
        if (buf[i] != 0 && !llgo2_is_skippable_rt_pc(buf[i])) buf[kept++] = buf[i];
    }
    return kept;
#else
    return 0;
#endif
}

#if LLGO2_HAS_OS
static llgo2_os_mutex_t g_stackall_mu = LLGO2_OS_MUTEX_INIT;
#endif

static int64_t stackall_walk_regs(uintptr_t pc, uintptr_t lr, uintptr_t fp, uintptr_t sp,
                                  uintptr_t thi, uintptr_t* out_pcs, int64_t max_pcs) {
    int64_t npc = 0;
    if (pc != 0 && npc < max_pcs) out_pcs[npc++] = pc + 1u;
#if defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
    // If suspended inside a leaf function, x30 (LR) holds the immediate caller PC
    // and has not been pushed to [fp+8] yet.
    if (lr != 0 && fp != 0 && (fp & 7u) == 0 && sp != 0 && fp >= sp && thi > fp + 16u &&
        (thi - sp) <= (16u * 1024u * 1024u)) {
        uintptr_t saved_lr = 0;
        memcpy(&saved_lr, (const void*)(fp + 8u), sizeof(saved_lr));
        saved_lr &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
        if (saved_lr != lr && npc < max_pcs) {
            out_pcs[npc++] = lr;
        }
    }
#else
    (void)lr;
#endif
    if (fp != 0 && sp != 0 && thi > sp && (thi - sp) <= (16u * 1024u * 1024u) && npc < max_pcs) {
        npc += llgo2_walk_fp_pairs(fp, sp, thi, out_pcs + npc, NULL, max_pcs - npc);
    }
    return npc;
}

static inline void stackall_emit_record(uintptr_t* out, int64_t cap, int64_t* pos, bool* overflow,
                                        uint64_t gid, uint8_t wr, uint64_t cgid, uintptr_t cpc0,
                                        const uintptr_t* pcs, int64_t npc, bool reverse) {
    int64_t p = *pos;
    if (!*overflow && p + 7 + npc <= cap) {
        out[p + 0] = (uintptr_t)gid;
        out[p + 1] = (uintptr_t)wr;
        out[p + 2] = (uintptr_t)cgid;
        out[p + 3] = cpc0;
        out[p + 4] = 0;
        out[p + 5] = 0;
        out[p + 6] = (uintptr_t)npc;
        if (reverse) {
            for (int64_t ci = 0; ci < npc; ci++) {
                out[p + 7 + ci] = pcs[npc - 1 - ci];
            }
        } else if (npc > 0) {
            memcpy(out + p + 7, pcs, (size_t)npc * sizeof(uintptr_t));
        }
    } else {
        *overflow = true;
    }
    *pos = p + 7 + npc;
}

static inline int64_t stackall_walk_parked(uintptr_t pfp, uintptr_t prpc, uintptr_t thi,
                                           uintptr_t* tmp_pcs, int64_t max_pcs) {
    if (pfp == 0 || thi <= pfp || (thi - pfp) > (16u * 1024u * 1024u)) return 0;
    int64_t npc = 0;
    if (prpc != 0 && npc < max_pcs) tmp_pcs[npc++] = prpc;
    npc += llgo2_walk_fp_pairs(pfp, pfp, thi, tmp_pcs + npc, NULL, max_pcs - npc);
    return npc;
}

#if defined(__linux__) && LLGO2_HAS_PTHREAD
static _Atomic uint32_t g_linux_sa_done = 2u;
static uintptr_t        g_linux_sa_hi = 0;
static int64_t          g_linux_sa_npc = 0;
static uintptr_t        g_linux_sa_pcs[1024];
static llgo2_os_once_t  g_linux_sa_once = LLGO2_OS_ONCE_INIT;

static inline int llgo2_linux_stackall_sig(void) {
#if defined(SIGRTMIN) && defined(SIGRTMAX)
    int sig = SIGRTMIN + 2;
    if (sig <= SIGRTMAX) return sig;
#endif
    return SIGUSR2;
}

static void llgo2_linux_stackall_handler(int sig, siginfo_t* info, void* uctx) {
    (void)sig;
    (void)info;
    uint32_t expected = 0u;
    if (!atomic_compare_exchange_strong_explicit(
            &g_linux_sa_done, &expected, 3u,
            memory_order_acq_rel, memory_order_acquire)) {
        return;
    }
    int64_t npc = 0;
    uintptr_t thi = g_linux_sa_hi;
    ucontext_t* uc = (ucontext_t*)uctx;
    if (uc) {
#if defined(__aarch64__)
        npc = stackall_walk_regs((uintptr_t)uc->uc_mcontext.pc,
                                 (uintptr_t)uc->uc_mcontext.regs[30],
                                 (uintptr_t)uc->uc_mcontext.regs[29],
                                 (uintptr_t)uc->uc_mcontext.sp,
                                 thi, g_linux_sa_pcs, 1024);
#elif defined(__x86_64__)
        npc = stackall_walk_regs((uintptr_t)uc->uc_mcontext.gregs[REG_RIP], 0,
                                 (uintptr_t)uc->uc_mcontext.gregs[REG_RBP],
                                 (uintptr_t)uc->uc_mcontext.gregs[REG_RSP],
                                 thi, g_linux_sa_pcs, 1024);
#endif
    }
    g_linux_sa_npc = npc;
    atomic_store_explicit(&g_linux_sa_done, 1u, memory_order_release);
}

static void llgo2_linux_stackall_init_once(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = llgo2_linux_stackall_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigfillset(&sa.sa_mask);
    sigaction(llgo2_linux_stackall_sig(), &sa, NULL);
}
#endif

static inline bool stackall_seen_gid(const uint64_t* seen, int64_t nseen, uint64_t gid) {
    for (int64_t i = 0; i < nseen; i++) {
        if (seen[i] == gid) return true;
    }
    return false;
}

// Captures all goroutine stacks (calling goroutine, other running/parked OS M threads,
// and parked stackless coroutines) into a flat uintptr_t record buffer:
//   [gid, state_code, creator_gid, creator_pc0, creator_pc1, creator_pc2, npc, pc0..pc_{npc-1}]
// Zero malloc/dladdr/stdio calls occur while threads are suspended (deadlock-free!).
// Returns total words written (>= 0), or -needed_words if out[0..cap) was too small.
__attribute__((noinline))
int64_t __llgo2_stack_all_capture(uintptr_t* out, int64_t cap) {
    if (!out || cap < 16) return -1024;
    // Initialize pclntab once outside STW so wrapper skipping is safe and lock-free.
    {
        uintptr_t dummy_ent = 0;
        int64_t dummy_ln = 0;
        char dummy_f[8];
        (void)__llgo2_pc_file_line((uintptr_t)&__llgo2_stack_all_capture, dummy_f, 8, &dummy_ln, &dummy_ent);
    }
    int64_t pos = 0;
    bool overflow = false;
    uint64_t seen_gids[1024];
    int64_t n_seen = 0;

    // 1. Calling goroutine first (uses panic-spliced walk; skip 1 frame for __llgo2_stack_all_capture -> Stack).
    {
        uint64_t gid = 1, cgid = 0;
        uintptr_t cpcs[3] = {0, 0, 0};
        __llgo2_cur_goroutine_info(&gid, &cgid, cpcs);
        if (n_seen < 1024) seen_gids[n_seen++] = gid;
        int64_t hdr_pos = pos;
        pos += 7;
        int64_t npc = 0;
#if defined(_WIN32) && defined(__x86_64__)
        if (pos < cap) {
            int64_t max_f = cap - pos;
            if (max_f > 2048) max_f = 2048;
            npc = llgo2_win64_walk_spliced(out + pos, max_f, 1);
            // Drop first frame (runtime.Stack itself) so output starts at Stack's caller.
            if (npc > 1) {
                memmove(out + pos, out + pos + 1, (size_t)(npc - 1) * sizeof(uintptr_t));
                npc--;
            }
        } else {
            overflow = true;
        }
#elif (defined(__APPLE__) || defined(__linux__) || defined(_WIN32)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
        uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t shi = llgo2_current_stack_top();
        if (shi <= fp || (shi - fp) > (64u * 1024u * 1024u)) shi = 0;
        if (pos < cap) {
            int64_t max_f = cap - pos;
            if (max_f > 2048) max_f = 2048;
            npc = llgo2_walk_fp_spliced(fp, fp, shi, out + pos, max_f);
            // Drop first frame (runtime.Stack itself) so output starts at Stack's caller.
            if (npc > 1) {
                memmove(out + pos, out + pos + 1, (size_t)(npc - 1) * sizeof(uintptr_t));
                npc--;
            }
        } else {
            overflow = true;
        }
#endif
        if (!overflow && hdr_pos + 7 + npc <= cap) {
            out[hdr_pos + 0] = (uintptr_t)gid;
            out[hdr_pos + 1] = (uintptr_t)LLGO2_WAIT_RUNNING;
            out[hdr_pos + 2] = (uintptr_t)cgid;
            out[hdr_pos + 3] = cpcs[0];
            out[hdr_pos + 4] = cpcs[1];
            out[hdr_pos + 5] = cpcs[2];
            out[hdr_pos + 6] = (uintptr_t)npc;
            pos = hdr_pos + 7 + npc;
        } else {
            overflow = true;
            pos = hdr_pos + 7 + npc;
        }
    }

#if LLGO2_HAS_OS
    llgo2_os_mutex_lock(&g_stackall_mu);
    // Obey the exact same global lock order as GC (g_gc_mu -> coro_pool -> m_states).
    llgo2_fast_lock(&g_gc_mu);
    __llgo2_coro_pool_lock();
    llgo2_m_states_lock();

    bool main_is_coro = atomic_load_explicit(&g_main_is_coro, memory_order_acquire);
    llgo2_m_state* self_m = __llgo2_tls_m_state;
    int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
#if defined(__APPLE__)
    mach_port_t self_mt = mach_thread_self();
    mach_port_t susp_mt[LLGO2_MAX_M_STATES];
    int32_t     susp_idx[LLGO2_MAX_M_STATES];
    int32_t     n_susp = 0;
    for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m || m == self_m) continue;
        if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0) continue;
        mach_port_t mt = m->mach_thread;
        if (mt == MACH_PORT_NULL || mt == self_mt) continue;
        if (thread_suspend(mt) == KERN_SUCCESS) {
            susp_mt[n_susp] = mt;
            susp_idx[n_susp] = i;
            n_susp++;
        }
    }
    for (int32_t k = 0; k < n_susp; k++) {
        int32_t i = susp_idx[k];
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m) continue;
        llgo2_coro* c = (llgo2_coro*)atomic_load_explicit(&m->cur_coro, memory_order_acquire);
        if (!c && (i > 0 || main_is_coro)) {
            continue; // Idle background worker thread
        }
        uint64_t gid = (c && c->gid != 0) ? c->gid : 1ULL;
        if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
        if (n_seen < 1024) seen_gids[n_seen++] = gid;
        uint64_t cgid = c ? c->creator_gid : 0ULL;
        uintptr_t cpcs[3] = {
            c ? c->creator_pc : 0,
            0,
            0,
        };
        uint8_t wr = atomic_load_explicit(&m->wait_reason, memory_order_acquire);
        uintptr_t pfp = atomic_load_explicit(&m->parked_fp, memory_order_acquire);
        uintptr_t prpc = atomic_load_explicit(&m->parked_resume_pc, memory_order_acquire);
        uintptr_t thi = m->gc_stack_hi;

        uintptr_t tmp_pcs[1024];
        int64_t npc = stackall_walk_parked(pfp, prpc, thi, tmp_pcs, 1024);
        if (npc == 0) {
#if defined(__aarch64__) || defined(__arm64__)
            arm_thread_state64_t ts;
            mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(susp_mt[k], ARM_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                npc = stackall_walk_regs(((uintptr_t)ts.__pc) & (uintptr_t)0x0000FFFFFFFFFFFFULL,
                                         ((uintptr_t)ts.__lr) & (uintptr_t)0x0000FFFFFFFFFFFFULL,
                                         (uintptr_t)ts.__fp, (uintptr_t)ts.__sp, thi, tmp_pcs, 1024);
            }
#elif defined(__x86_64__)
            x86_thread_state64_t ts;
            mach_msg_type_number_t cnt = x86_THREAD_STATE64_COUNT;
            if (thread_get_state(susp_mt[k], x86_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                npc = stackall_walk_regs((uintptr_t)ts.__rip, 0, (uintptr_t)ts.__rbp, (uintptr_t)ts.__rsp,
                                         thi, tmp_pcs, 1024);
            }
#endif
        }
        if (npc > 0) {
            stackall_emit_record(out, cap, &pos, &overflow, gid, wr, cgid, cpcs[0], tmp_pcs, npc, false);
        }
    }
    for (int32_t k = 0; k < n_susp; k++) {
        thread_resume(susp_mt[k]);
    }
    mach_port_deallocate(mach_task_self(), self_mt);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    llgo2_os_once(&g_linux_sa_once, llgo2_linux_stackall_init_once);
    int sa_sig = llgo2_linux_stackall_sig();
    for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m || m == self_m) continue;
        if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0) continue;
        llgo2_coro* c = (llgo2_coro*)atomic_load_explicit(&m->cur_coro, memory_order_acquire);
        if (!c && (i > 0 || main_is_coro)) continue;
        uint64_t gid = (c && c->gid != 0) ? c->gid : 1ULL;
        if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
        if (n_seen < 1024) seen_gids[n_seen++] = gid;
        uint64_t cgid = c ? c->creator_gid : 0ULL;
        uint8_t wr = atomic_load_explicit(&m->wait_reason, memory_order_acquire);
        uintptr_t pfp = atomic_load_explicit(&m->parked_fp, memory_order_acquire);
        uintptr_t prpc = atomic_load_explicit(&m->parked_resume_pc, memory_order_acquire);
        uintptr_t thi = m->gc_stack_hi;
        uintptr_t tmp_pcs[1024];
        int64_t npc = stackall_walk_parked(pfp, prpc, thi, tmp_pcs, 1024);
        if (npc == 0 && m->pthread_id != (pthread_t)0) {
            g_linux_sa_hi = thi;
            g_linux_sa_npc = 0;
            atomic_store_explicit(&g_linux_sa_done, 0u, memory_order_release);
            if (pthread_kill(m->pthread_id, sa_sig) == 0) {
                for (int spin = 0; spin < 200; spin++) {
                    uint32_t st = atomic_load_explicit(&g_linux_sa_done, memory_order_acquire);
                    if (st == 1u) break;
                    if (spin < 32) {
                        sched_yield();
                    } else {
                        struct timespec ts = {0, 50000}; // 50us (up to ~8ms total)
                        nanosleep(&ts, NULL);
                    }
                }
                uint32_t exp0 = 0u;
                atomic_compare_exchange_strong_explicit(
                    &g_linux_sa_done, &exp0, 2u,
                    memory_order_acq_rel, memory_order_acquire);
                while (atomic_load_explicit(&g_linux_sa_done, memory_order_acquire) == 3u) {
                    llgo2_cpu_pause();
                }
                if (atomic_load_explicit(&g_linux_sa_done, memory_order_acquire) == 1u) {
                    npc = g_linux_sa_npc;
                    if (npc > 0 && npc <= 1024) {
                        memcpy(tmp_pcs, g_linux_sa_pcs, (size_t)npc * sizeof(uintptr_t));
                    } else {
                        npc = 0;
                    }
                }
            }
            atomic_store_explicit(&g_linux_sa_done, 2u, memory_order_release);
        }
        if (npc > 0) {
            stackall_emit_record(out, cap, &pos, &overflow, gid, wr, cgid, c ? c->creator_pc : 0, tmp_pcs, npc, false);
        }
    }
#elif LLGO2_HAS_WINDOWS
    DWORD   self_tid = GetCurrentThreadId();
    HANDLE  susp_h[LLGO2_MAX_M_STATES];
    int32_t susp_idx[LLGO2_MAX_M_STATES];
    int32_t n_susp = 0;
    for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m || m == self_m) continue;
        if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0) continue;
        HANDLE wt = m->win_thread;
        if (!wt || GetThreadId(wt) == self_tid) continue;
        if (SuspendThread(wt) != (DWORD)-1) {
            susp_h[n_susp] = wt;
            susp_idx[n_susp] = i;
            n_susp++;
        }
    }
    for (int32_t k = 0; k < n_susp; k++) {
        int32_t i = susp_idx[k];
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m) continue;
        llgo2_coro* c = (llgo2_coro*)atomic_load_explicit(&m->cur_coro, memory_order_acquire);
        if (!c && (i > 0 || main_is_coro)) {
            continue; // Idle background worker thread
        }
        uint64_t gid = (c && c->gid != 0) ? c->gid : 1ULL;
        if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
        if (n_seen < 1024) seen_gids[n_seen++] = gid;
        uint64_t cgid = c ? c->creator_gid : 0ULL;
        uintptr_t cpcs[3] = {
            c ? c->creator_pc : 0,
            0,
            0,
        };
        uint8_t wr = atomic_load_explicit(&m->wait_reason, memory_order_acquire);
        uintptr_t pfp = atomic_load_explicit(&m->parked_fp, memory_order_acquire);
        uintptr_t prpc = atomic_load_explicit(&m->parked_resume_pc, memory_order_acquire);
        uintptr_t thi = m->gc_stack_hi;

        uintptr_t tmp_pcs[1024];
        int64_t npc = stackall_walk_parked(pfp, prpc, thi, tmp_pcs, 1024);
        if (npc == 0) {
            __attribute__((aligned(16))) CONTEXT ctx;
            memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            if (GetThreadContext(susp_h[k], &ctx)) {
#if defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
                npc = stackall_walk_regs(((uintptr_t)ctx.Pc) & (uintptr_t)0x0000FFFFFFFFFFFFULL,
                                         ((uintptr_t)ctx.Lr) & (uintptr_t)0x0000FFFFFFFFFFFFULL,
                                         (uintptr_t)ctx.Fp, (uintptr_t)ctx.Sp, thi, tmp_pcs, 1024);
#elif defined(_M_X64) || defined(__x86_64__)
                npc = stackall_walk_regs((uintptr_t)ctx.Rip, 0, (uintptr_t)ctx.Rbp, (uintptr_t)ctx.Rsp,
                                         thi, tmp_pcs, 1024);
#endif
            }
        }
        if (npc > 0) {
            stackall_emit_record(out, cap, &pos, &overflow, gid, wr, cgid, cpcs[0], tmp_pcs, npc, false);
        }
    }
    for (int32_t k = 0; k < n_susp; k++) {
        ResumeThread(susp_h[k]);
    }
#else
    // Non-Darwin/Linux/Windows fallback: walk parked M threads via parked_fp.
    for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m || m == self_m) continue;
        if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0) continue;
        uintptr_t pfp = atomic_load_explicit(&m->parked_fp, memory_order_acquire);
        uintptr_t prpc = atomic_load_explicit(&m->parked_resume_pc, memory_order_acquire);
        uintptr_t thi = m->gc_stack_hi;
        if (pfp == 0 || thi <= pfp || (thi - pfp) > (16u * 1024u * 1024u)) continue;
        llgo2_coro* c = (llgo2_coro*)atomic_load_explicit(&m->cur_coro, memory_order_acquire);
        if (!c && (i > 0 || main_is_coro)) continue;
        uint64_t gid = (c && c->gid != 0) ? c->gid : 1ULL;
        if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
        if (n_seen < 1024) seen_gids[n_seen++] = gid;
        uint64_t cgid = c ? c->creator_gid : 0ULL;
        uint8_t wr = atomic_load_explicit(&m->wait_reason, memory_order_acquire);
        uintptr_t tmp_pcs[1024];
        int64_t npc = stackall_walk_parked(pfp, prpc, thi, tmp_pcs, 1024);
        if (npc > 0) {
            stackall_emit_record(out, cap, &pos, &overflow, gid, wr, cgid, c ? c->creator_pc : 0, tmp_pcs, npc, false);
        }
    }
#endif

    // 3. Parked / runnable stackless coroutines (&g_main_coro + g_coro_chunks, not currently on any OS thread).
    llgo2_coro* main_c = (!g_main_coro.done && (g_main_coro.entry_fn || g_main_coro.frame)) ? &g_main_coro : NULL;
    for (int phase = 0; phase < 2; phase++) {
        llgo2_coro_chunk* ch = (phase == 0) ? NULL : g_coro_chunks;
        for (;;) {
            int limit = (phase == 0) ? (main_c ? 1 : 0) : (ch ? LLGO2_CORO_CHUNK_CAP : 0);
            if (limit == 0) break;
            for (int i = 0; i < limit; i++) {
                llgo2_coro* c = (phase == 0) ? main_c : &ch->slots[i];
                if (c->done) continue;
                if (!c->entry_fn && !c->frame) continue;
                uint32_t gst = atomic_load_explicit(&c->g_state, memory_order_acquire);
                if (gst == LLGO2_G_RUNNING || gst == LLGO2_G_DEAD || gst == LLGO2_G_IDLE) continue;
                uint64_t gid = c->gid != 0 ? c->gid : 1ULL;
                if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
                if (n_seen < 1024) seen_gids[n_seen++] = gid;
                uint8_t wr = atomic_load_explicit(&c->wait_reason, memory_order_acquire);
                if (wr == LLGO2_WAIT_RUNNING) wr = LLGO2_WAIT_RUNNABLE;
                // Walk the full suspended stackless coroutine chain (outer -> ... -> inner),
                // then emit PCs inner-to-outer (Go traceback order: deepest frame first).
                uintptr_t chain_pcs[1024];
                int64_t nchain = 0;
                if (c->frame) {
                    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)c->frame;
                    while (h && h != &c->leaf_frame && nchain < 1024) {
                        if (h->resume_fn) {
                            chain_pcs[nchain++] = (uintptr_t)h->resume_fn + 1u;
                        }
                        llgo2_coro_frame_hdr* next = h->child;
                        if (next == h) break;
                        h = next;
                    }
                }
                if (nchain == 0 && c->entry_fn) {
                    chain_pcs[nchain++] = (uintptr_t)c->entry_fn + 1u;
                }
                if (nchain == 0) continue;
                stackall_emit_record(out, cap, &pos, &overflow, gid, wr, c->creator_gid, c->creator_pc,
                                     chain_pcs, nchain, true);
            }
            if (phase == 0) break;
            ch = ch->next;
        }
    }

    llgo2_m_states_unlock();
    __llgo2_coro_pool_unlock();
    llgo2_fast_unlock(&g_gc_mu);
    llgo2_os_mutex_unlock(&g_stackall_mu);
#endif

    return overflow ? -pos : pos;
}

typedef struct {
    int32_t  fn_rel;
    uint32_t fn_size;
    int32_t  data_rel;
} llgo2_pcln_disk_ent;

typedef struct {
    uintptr_t      start;
    uintptr_t      end;
    const uint8_t* stream;     // NULL when is_inline != 0
    uint32_t       inline_val; // (fileIdx<<19) | line
    uint16_t       pool_idx;   // index into g_pcln_pools[]
    uint8_t        is_wrapper; // bit 30 of fn_size ($iface/$tfn/$bound/$thunk/coro trampoline)
} llgo2_pcln_entry;

typedef struct {
    uint8_t     has_prefix;
    const char* str;
} llgo2_pcln_dir;

typedef struct {
    uint32_t    dir_idx;
    const char* base;
} llgo2_pcln_file;

typedef struct {
    const uint8_t*   raw;
    const char*      prefix;
    uint32_t         prefix_len;
    llgo2_pcln_dir*  dirs;
    uint32_t         ndirs;
    llgo2_pcln_file* files;
    uint32_t         nfiles;
} llgo2_pcln_pool;

#if defined(__linux__)
extern const llgo2_pcln_disk_ent __start_llgo2_pcln[] __attribute__((weak));
extern const llgo2_pcln_disk_ent __stop_llgo2_pcln[] __attribute__((weak));
#endif

static llgo2_pcln_entry* g_pcln_entries = NULL;
static size_t            g_pcln_len = 0;
static llgo2_pcln_pool*  g_pcln_pools = NULL;
static uint32_t          g_pcln_npools = 0;
static uint32_t          g_pcln_pools_cap = 0;

// External native `.pcln` sidecar ("LLGO2EP1") loaded lazily when embedded pclntab
// is absent (`-pclntab=external`), giving lean release binaries full O(log N)
// symbol + file:line resolution for runtime.Caller / pprof without binary bloat.
typedef struct {
    uintptr_t   start;
    uintptr_t   end;
    const char* name;
    uint32_t    rows_start;
    uint32_t    nrows;
    uint8_t     is_wrapper;
} llgo2_ext_pcln_entry;

typedef struct {
    uint32_t rel_pc;
    uint32_t file_idx;
    uint32_t line;
} llgo2_ext_pcln_row;

static uint8_t*              g_ext_pcln_buf = NULL;
static llgo2_ext_pcln_entry* g_ext_pcln_entries = NULL;
static size_t                g_ext_pcln_len = 0;
static const uint32_t*       g_ext_pcln_file_offs = NULL;
static uint32_t              g_ext_pcln_nfiles = 0;
static const llgo2_ext_pcln_row* g_ext_pcln_rows = NULL;
static uint32_t              g_ext_pcln_nrows = 0;
static const char*           g_ext_pcln_strtab = NULL;
static uint32_t              g_ext_pcln_strtab_len = 0;

#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
extern const char __ehdr_start[] __attribute__((weak, visibility("hidden")));
#endif

static void pcln_try_load_external(void) {
#if (defined(__APPLE__) || defined(__linux__)) && UINTPTR_MAX > 0xFFFFFFFFu
    char path_buf[1024];
    const char* sidecar = getenv("LLGO2_PCLN_PATH");
    if (!sidecar || !sidecar[0]) {
        extern int64_t __llgo2_executable_path(char* buf, int64_t cap);
        int64_t elen = __llgo2_executable_path(path_buf, (int64_t)(sizeof(path_buf) - 6));
        if (elen <= 0 || elen >= (int64_t)(sizeof(path_buf) - 6)) return;
        memcpy(path_buf + elen, ".pcln", 6);
        sidecar = path_buf;
    }
    int fd = open(sidecar, O_RDONLY);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 28 || st.st_size > (off_t)(256 * 1024 * 1024)) {
        close(fd);
        return;
    }
    size_t fsz = (size_t)st.st_size;
    uint8_t* buf = (uint8_t*)malloc(fsz);
    if (!buf) {
        close(fd);
        return;
    }
    size_t got = 0;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, fsz - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != fsz || memcmp(buf, "LLGO2EP1", 8) != 0) {
        free(buf);
        return;
    }
    uint32_t hdr_flags = 0, nentries = 0, nfiles = 0, nrows = 0, strtab_len = 0;
    memcpy(&hdr_flags, buf + 8, 4);
    memcpy(&nentries, buf + 12, 4);
    memcpy(&nfiles, buf + 16, 4);
    memcpy(&nrows, buf + 20, 4);
    memcpy(&strtab_len, buf + 24, 4);
    size_t need = 28u + (size_t)nentries * 24u + (size_t)nfiles * 4u + (size_t)nrows * 12u + (size_t)strtab_len;
    if (need > fsz || strtab_len == 0 || buf[fsz - 1] != '\0' || nentries == 0) {
        free(buf);
        return;
    }
    uintptr_t base = 0;
#if defined(__APPLE__)
    (void)hdr_flags;
    base = (uintptr_t)&_mh_execute_header;
#elif defined(__linux__)
    base = (hdr_flags & 1u) ? (uintptr_t)__ehdr_start : 0u;
#endif
    llgo2_ext_pcln_entry* arr = (llgo2_ext_pcln_entry*)malloc((size_t)nentries * sizeof(llgo2_ext_pcln_entry));
    if (!arr) {
        free(buf);
        return;
    }
    const uint8_t* ent_p = buf + 28u;
    const uint32_t* foffs = (const uint32_t*)(ent_p + (size_t)nentries * 24u);
    const llgo2_ext_pcln_row* rows_p = (const llgo2_ext_pcln_row*)((const uint8_t*)foffs + (size_t)nfiles * 4u);
    const char* strtab = (const char*)((const uint8_t*)rows_p + (size_t)nrows * 12u);
    size_t out_n = 0;
    for (uint32_t i = 0; i < nentries; i++) {
        uint64_t rva = 0;
        uint32_t sf = 0, name_off = 0, rstart = 0, nr = 0;
        memcpy(&rva, ent_p + (size_t)i * 24u + 0u, 8);
        memcpy(&sf, ent_p + (size_t)i * 24u + 8u, 4);
        memcpy(&name_off, ent_p + (size_t)i * 24u + 12u, 4);
        memcpy(&rstart, ent_p + (size_t)i * 24u + 16u, 4);
        memcpy(&nr, ent_p + (size_t)i * 24u + 20u, 4);
        uint32_t fsz_ent = sf & 0x3FFFFFFFu;
        if (fsz_ent == 0 || name_off >= strtab_len) continue;
        if (rstart > nrows || nr > nrows - rstart) { rstart = 0; nr = 0; }
        arr[out_n].start = base + (uintptr_t)rva;
        arr[out_n].end = arr[out_n].start + (uintptr_t)fsz_ent;
        arr[out_n].name = strtab + name_off;
        arr[out_n].rows_start = rstart;
        arr[out_n].nrows = nr;
        arr[out_n].is_wrapper = (sf & 0x40000000u) != 0 ? 1u : 0u;
        out_n++;
    }
    g_ext_pcln_buf = buf;
    g_ext_pcln_file_offs = foffs;
    g_ext_pcln_nfiles = nfiles;
    g_ext_pcln_rows = rows_p;
    g_ext_pcln_nrows = nrows;
    g_ext_pcln_strtab = strtab;
    g_ext_pcln_strtab_len = strtab_len;
    g_ext_pcln_entries = arr;
    g_ext_pcln_len = out_n;
#endif
}

static inline const llgo2_ext_pcln_entry* ext_pcln_find_entry(uintptr_t pc) {
    if (!g_ext_pcln_entries || g_ext_pcln_len == 0) return NULL;
    size_t lo = 0, hi = g_ext_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_ext_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_ext_pcln_entry* e = &g_ext_pcln_entries[lo - 1];
    return (pc >= e->start && pc < e->end) ? e : NULL;
}
#if LLGO2_HAS_OS
static llgo2_os_once_t   g_pcln_once = LLGO2_OS_ONCE_INIT;
#else
static bool              g_pcln_inited = false;
#endif

static int pcln_cmp_entry(const void* a, const void* b) {
    uintptr_t sa = ((const llgo2_pcln_entry*)a)->start;
    uintptr_t sb = ((const llgo2_pcln_entry*)b)->start;
    return (sa > sb) - (sa < sb);
}

static uint16_t pcln_intern_pool(const uint8_t* raw) {
    if (!raw) return 0xFFFFu;
    if (g_pcln_npools > 0 && g_pcln_pools[g_pcln_npools - 1].raw == raw) {
        return (uint16_t)(g_pcln_npools - 1);
    }
    for (uint32_t i = 0; i < g_pcln_npools; i++) {
        if (g_pcln_pools[i].raw == raw) return (uint16_t)i;
    }
    if (g_pcln_npools >= 65534u) return 0xFFFFu;
    if (g_pcln_npools >= g_pcln_pools_cap) {
        uint32_t nc = g_pcln_pools_cap ? g_pcln_pools_cap * 2u : 16u;
        llgo2_pcln_pool* np = (llgo2_pcln_pool*)realloc(g_pcln_pools, (size_t)nc * sizeof(llgo2_pcln_pool));
        if (!np) return 0xFFFFu;
        g_pcln_pools = np;
        g_pcln_pools_cap = nc;
    }
    llgo2_pcln_pool* pool = &g_pcln_pools[g_pcln_npools];
    memset(pool, 0, sizeof(*pool));
    pool->raw = raw;
    const uint8_t* fp = raw;
    uint32_t pfx_len = 0;
    memcpy(&pfx_len, fp, 4); fp += 4;
    pool->prefix = (const char*)fp;
    pool->prefix_len = pfx_len;
    fp += pfx_len;
    uint32_t ndirs = 0;
    memcpy(&ndirs, fp, 4); fp += 4;
    if (ndirs > 0) {
        pool->dirs = (llgo2_pcln_dir*)malloc(ndirs * sizeof(llgo2_pcln_dir));
        if (pool->dirs) {
            for (uint32_t i = 0; i < ndirs; i++) {
                pool->dirs[i].has_prefix = *fp++;
                pool->dirs[i].str = (const char*)fp;
                fp += strlen((const char*)fp) + 1;
            }
            pool->ndirs = ndirs;
        }
    }
    uint32_t nfiles = 0;
    memcpy(&nfiles, fp, 4); fp += 4;
    if (nfiles > 0) {
        pool->files = (llgo2_pcln_file*)malloc(nfiles * sizeof(llgo2_pcln_file));
        if (pool->files) {
            for (uint32_t i = 0; i < nfiles; i++) {
                pool->files[i].dir_idx = (uint32_t)llgo2_read_uleb128(&fp);
                pool->files[i].base = (const char*)fp;
                fp += strlen((const char*)fp) + 1;
            }
            pool->nfiles = nfiles;
        }
    }
    return (uint16_t)(g_pcln_npools++);
}

static void pcln_init_once(void) {
    const llgo2_pcln_disk_ent* disk = NULL;
    size_t count = 0;
#if defined(__APPLE__)
    unsigned long sz = 0;
    const uint8_t* sec = getsectiondata(&_mh_execute_header, "__TEXT", "__llgo2_pcln", &sz);
    if (sec && sz >= sizeof(llgo2_pcln_disk_ent)) {
        disk = (const llgo2_pcln_disk_ent*)sec;
        count = (size_t)sz / sizeof(llgo2_pcln_disk_ent);
    }
#elif defined(__linux__)
    if (__start_llgo2_pcln && __stop_llgo2_pcln && __stop_llgo2_pcln > __start_llgo2_pcln) {
        disk = __start_llgo2_pcln;
        count = (size_t)(__stop_llgo2_pcln - __start_llgo2_pcln);
    }
#elif defined(_WIN32)
    HMODULE mod = GetModuleHandleW(NULL);
    if (mod) {
        const uint8_t* base = (const uint8_t*)mod;
        const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                    if (memcmp(secs[i].Name, ".llgo2pn", 8) == 0) {
                        DWORD vsz = secs[i].Misc.VirtualSize ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
                        if (vsz >= sizeof(llgo2_pcln_disk_ent)) {
                            disk = (const llgo2_pcln_disk_ent*)(base + secs[i].VirtualAddress);
                            count = (size_t)vsz / sizeof(llgo2_pcln_disk_ent);
                        }
                        break;
                    }
                }
            }
        }
    }
#endif
    if (!disk || count == 0) {
        pcln_try_load_external();
        return;
    }

    llgo2_pcln_entry* arr = (llgo2_pcln_entry*)malloc(count * sizeof(llgo2_pcln_entry));
    if (!arr) return;
    size_t out_n = 0;
    for (size_t i = 0; i < count; i++) {
        uintptr_t start = (uintptr_t)&disk[i].fn_rel + (intptr_t)disk[i].fn_rel;
        uint32_t raw_sz = disk[i].fn_size;
        uint32_t fsz = raw_sz & 0x3FFFFFFFu;
        if (fsz == 0) continue;
        const uint8_t* data_ptr = (const uint8_t*)((uintptr_t)&disk[i].data_rel + (intptr_t)disk[i].data_rel);
        int32_t pool_rel = 0;
        memcpy(&pool_rel, data_ptr, sizeof(pool_rel));
        const uint8_t* pool_ptr = (pool_rel != 0) ? (data_ptr + (intptr_t)pool_rel) : NULL;
        arr[out_n].start = start;
        arr[out_n].end = start + (uintptr_t)fsz;
        arr[out_n].pool_idx = pcln_intern_pool(pool_ptr);
        arr[out_n].is_wrapper = (raw_sz & 0x40000000u) != 0 ? 1u : 0u;
        if ((raw_sz & 0x80000000u) != 0) {
            uint32_t iv = 0;
            memcpy(&iv, data_ptr + 4, sizeof(iv));
            arr[out_n].stream = NULL;
            arr[out_n].inline_val = iv;
        } else {
            arr[out_n].stream = data_ptr + 4;
            arr[out_n].inline_val = 0;
        }
        out_n++;
    }
    if (out_n > 1) {
        qsort(arr, out_n, sizeof(llgo2_pcln_entry), pcln_cmp_entry);
    }
    g_pcln_entries = arr;
    g_pcln_len = out_n;
}

static int64_t pcln_format_file(uint16_t pool_idx, uint32_t file_idx, char* out, int64_t cap) {
    if (!out || cap <= 0 || file_idx == 0 || pool_idx >= g_pcln_npools) return 0;
    const llgo2_pcln_pool* pool = &g_pcln_pools[pool_idx];
    if (file_idx >= pool->nfiles) return 0;
    const llgo2_pcln_file* fe = &pool->files[file_idx];
    int64_t pos = 0;
    int64_t max_w = cap - 1;
    if (fe->dir_idx > 0 && fe->dir_idx < pool->ndirs) {
        const llgo2_pcln_dir* de = &pool->dirs[fe->dir_idx];
        if (de->has_prefix && pool->prefix_len > 0) {
            int64_t n = (int64_t)pool->prefix_len;
            if (pos + n > max_w) n = max_w - pos;
            if (n > 0) { memcpy(out + pos, pool->prefix, (size_t)n); pos += n; }
        }
        size_t slen = strlen(de->str);
        int64_t n = (int64_t)slen;
        if (pos + n > max_w) n = max_w - pos;
        if (n > 0) { memcpy(out + pos, de->str, (size_t)n); pos += n; }
        if (pos > 0 && out[pos - 1] != '/' && pos < max_w) {
            out[pos++] = '/';
        }
    }
    size_t blen = strlen(fe->base);
    int64_t bn = (int64_t)blen;
    if (pos + bn > max_w) bn = max_w - pos;
    if (bn > 0) { memcpy(out + pos, fe->base, (size_t)bn); pos += bn; }
    out[pos] = '\0';
    return pos;
}

#if defined(__aarch64__) || defined(__arm64__)
#define LLGO2_PCLN_PC_SHIFT 2u
#else
#define LLGO2_PCLN_PC_SHIFT 0u
#endif

static inline const llgo2_pcln_entry* pcln_find_entry(uintptr_t pc) {
    if (!g_pcln_entries || g_pcln_len == 0) return NULL;
    size_t lo = 0, hi = g_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_pcln_entry* e = &g_pcln_entries[lo - 1];
    return (pc >= e->start && pc < e->end) ? e : NULL;
}

static int llgo2_pcln_classify_pc(uintptr_t raw_pc) {
    if (!raw_pc) return -1;
    const llgo2_pcln_entry* e = pcln_find_entry(raw_pc - 1u);
    if (e) return e->is_wrapper != 0 ? 1 : 0;
    const llgo2_ext_pcln_entry* ee = ext_pcln_find_entry(raw_pc - 1u);
    if (ee) return ee->is_wrapper != 0 ? 1 : 0;
    return -1;
}

static inline void pcln_ensure_init(void) {
#if LLGO2_HAS_OS
    llgo2_os_once(&g_pcln_once, pcln_init_once);
#else
    if (!g_pcln_inited) { g_pcln_inited = true; pcln_init_once(); }
#endif
}

bool __llgo2_pcln_has_entries(void) {
    pcln_ensure_init();
    return (g_pcln_entries != NULL && g_pcln_len > 0) ||
           (g_ext_pcln_entries != NULL && g_ext_pcln_len > 0);
}

bool __llgo2_pcln_contains_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
    pcln_ensure_init();
    return pcln_find_entry(raw_pc - 1u) != NULL || ext_pcln_find_entry(raw_pc - 1u) != NULL;
}

LLGO2_COLD_SIZE int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out) {
    if (line_out) *line_out = 0;
    if (entry_out) *entry_out = 0;
    if (!pc) return 0;
    pcln_ensure_init();
    const llgo2_pcln_entry* e = pcln_find_entry(pc);
    if (!e) {
        const llgo2_ext_pcln_entry* ee = ext_pcln_find_entry(pc);
        if (!ee) return 0;
        if (entry_out) *entry_out = ee->start;
        if (ee->nrows == 0) return 0;
        uint32_t rel = (uint32_t)(pc - ee->start);
        uint32_t lo = 0, hi = ee->nrows;
        const llgo2_ext_pcln_row* rows = g_ext_pcln_rows + ee->rows_start;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (rows[mid].rel_pc <= rel) lo = mid + 1;
            else hi = mid;
        }
        const llgo2_ext_pcln_row* r = &rows[lo > 0 ? lo - 1 : 0];
        if (line_out) *line_out = (int64_t)r->line;
        if (r->file_idx == 0 || r->file_idx >= g_ext_pcln_nfiles || !file_out || file_cap <= 0) {
            return 0;
        }
        uint32_t foff = g_ext_pcln_file_offs[r->file_idx];
        if (foff >= g_ext_pcln_strtab_len) return 0;
        const char* fstr = g_ext_pcln_strtab + foff;
        size_t flen = strlen(fstr);
        int64_t n = (int64_t)flen;
        if (n >= file_cap) n = file_cap - 1;
        memcpy(file_out, fstr, (size_t)n);
        file_out[n] = '\0';
        return n;
    }

    uint32_t cur_file_idx = 0;
    int64_t cur_line = 0;
    if (!e->stream) {
        cur_file_idx = e->inline_val >> 19;
        cur_line = (int64_t)(e->inline_val & 0x7FFFFu);
    } else {
        const uint8_t* p = e->stream;
        cur_file_idx = (uint32_t)llgo2_read_uleb128(&p);
        cur_line = (int64_t)llgo2_read_uleb128(&p);
        uintptr_t cur_pc = e->start;
        uint32_t pending_file_idx = cur_file_idx;
        for (;;) {
            uint8_t b = *p++;
            if (b == 0) break;
            if (b == 1) {
                pending_file_idx = (uint32_t)llgo2_read_uleb128(&p);
                continue;
            }
            uint64_t pc_steps = 0;
            int64_t line_delta = 0;
            if (b >= 0x20u) {
                uint32_t v = (uint32_t)(b - 0x20u);
                pc_steps = (uint64_t)((v >> 4) + 1u);
                line_delta = (int64_t)(v & 15u) - 4;
            } else if (b == 0x1Fu) {
                pc_steps = llgo2_read_uleb128(&p);
                line_delta = llgo2_read_sleb128(&p);
            } else {
                pc_steps = (uint64_t)(b - 1u);
                line_delta = llgo2_read_sleb128(&p);
            }
            uintptr_t next_pc = cur_pc + (uintptr_t)(pc_steps << LLGO2_PCLN_PC_SHIFT);
            if (next_pc > pc) break;
            cur_pc = next_pc;
            cur_file_idx = pending_file_idx;
            cur_line += line_delta;
        }
    }

    if (line_out) *line_out = cur_line;
    if (entry_out) *entry_out = e->start;
    return pcln_format_file(e->pool_idx, cur_file_idx, file_out, file_cap);
}

__attribute__((weak)) LLGO2_VIS_DEFAULT const char* const __llgo2_main_pkg_prefix = NULL;

#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
typedef struct {
    uintptr_t   start;
    const char* name;
} llgo2_pe_sym_ent;

static llgo2_pe_sym_ent* g_pe_syms = NULL;
static size_t            g_pe_syms_len = 0;
static char*             g_pe_strtab = NULL;
static llgo2_os_once_t   g_pe_syms_once = LLGO2_OS_ONCE_INIT;

static int pe_sym_cmp(const void* a, const void* b) {
    uintptr_t sa = ((const llgo2_pe_sym_ent*)a)->start;
    uintptr_t sb = ((const llgo2_pe_sym_ent*)b)->start;
    return (sa > sb) - (sa < sb);
}

static void pe_syms_init_once(void) {
    HMODULE mod = GetModuleHandleW(NULL);
    if (!mod) return;
    uintptr_t base = (uintptr_t)mod;
    WCHAR path[1024];
    DWORD plen = GetModuleFileNameW(mod, path, 1024);
    if (plen == 0 || plen >= 1024) return;
    FILE* fp = _wfopen(path, L"rb");
    if (!fp) return;
    IMAGE_DOS_HEADER dos;
    if (fread(&dos, 1, sizeof(dos), fp) != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        fclose(fp);
        return;
    }
    if (fseek(fp, dos.e_lfanew, SEEK_SET) != 0) { fclose(fp); return; }
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh;
    if (fread(&sig, 1, sizeof(sig), fp) != sizeof(sig) || sig != IMAGE_NT_SIGNATURE ||
        fread(&fh, 1, sizeof(fh), fp) != sizeof(fh)) {
        fclose(fp);
        return;
    }
    if (fh.PointerToSymbolTable == 0 || fh.NumberOfSymbols == 0) {
        fclose(fp);
        return;
    }
    if (fseek(fp, (long)fh.SizeOfOptionalHeader, SEEK_CUR) != 0) { fclose(fp); return; }
    IMAGE_SECTION_HEADER* secs = (IMAGE_SECTION_HEADER*)malloc(fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));
    if (!secs || fread(secs, sizeof(IMAGE_SECTION_HEADER), fh.NumberOfSections, fp) != fh.NumberOfSections) {
        free(secs);
        fclose(fp);
        return;
    }
    size_t sym_bytes = (size_t)fh.NumberOfSymbols * sizeof(IMAGE_SYMBOL);
    IMAGE_SYMBOL* syms = (IMAGE_SYMBOL*)malloc(sym_bytes);
    if (!syms || fseek(fp, (long)fh.PointerToSymbolTable, SEEK_SET) != 0 ||
        fread(syms, 1, sym_bytes, fp) != sym_bytes) {
        free(syms);
        free(secs);
        fclose(fp);
        return;
    }
    DWORD str_sz = 0;
    if (fread(&str_sz, 1, sizeof(str_sz), fp) != sizeof(str_sz) || str_sz < 4) {
        free(syms);
        free(secs);
        fclose(fp);
        return;
    }
    char* strtab = (char*)malloc((size_t)str_sz + 1u);
    if (!strtab) { free(syms); free(secs); fclose(fp); return; }
    memset(strtab, 0, 4);
    if (str_sz > 4 && fread(strtab + 4, 1, (size_t)(str_sz - 4), fp) != (size_t)(str_sz - 4)) {
        free(strtab); free(syms); free(secs); fclose(fp); return;
    }
    strtab[str_sz] = '\0';
    fclose(fp);

    size_t count = 0;
    for (DWORD i = 0; i < fh.NumberOfSymbols; i++) {
        const IMAGE_SYMBOL* s = &syms[i];
        if (s->SectionNumber > 0 && s->SectionNumber <= (SHORT)fh.NumberOfSections &&
            (s->StorageClass == IMAGE_SYM_CLASS_EXTERNAL || s->StorageClass == IMAGE_SYM_CLASS_STATIC) &&
            (secs[s->SectionNumber - 1].Characteristics & IMAGE_SCN_CNT_CODE) != 0) {
            count++;
        }
        i += s->NumberOfAuxSymbols;
    }
    if (count > 0) {
        // Reserve extra space at end of strtab for short (<=8B) inline COFF names.
        char* full_str = (char*)realloc(strtab, (size_t)str_sz + 1u + count * 10u);
        if (full_str) {
            strtab = full_str;
            size_t short_pos = (size_t)str_sz + 1u;
            llgo2_pe_sym_ent* arr = (llgo2_pe_sym_ent*)malloc(count * sizeof(llgo2_pe_sym_ent));
            if (arr) {
                size_t k = 0;
                for (DWORD i = 0; i < fh.NumberOfSymbols; i++) {
                    const IMAGE_SYMBOL* s = &syms[i];
                    if (s->SectionNumber > 0 && s->SectionNumber <= (SHORT)fh.NumberOfSections &&
                        (s->StorageClass == IMAGE_SYM_CLASS_EXTERNAL || s->StorageClass == IMAGE_SYM_CLASS_STATIC) &&
                        (secs[s->SectionNumber - 1].Characteristics & IMAGE_SCN_CNT_CODE) != 0) {
                        const char* nm = NULL;
                        if (s->N.Name.Short == 0) {
                            DWORD off = s->N.Name.Long;
                            if (off >= 4 && off < str_sz) nm = strtab + off;
                        } else {
                            char* dst = strtab + short_pos;
                            memcpy(dst, s->N.ShortName, 8);
                            dst[8] = '\0';
                            short_pos += 9;
                            nm = dst;
                        }
                        if (nm && nm[0] && nm[0] != '.') {
                            arr[k].start = base + (uintptr_t)secs[s->SectionNumber - 1].VirtualAddress + (uintptr_t)s->Value;
                            arr[k].name = nm;
                            k++;
                        }
                    }
                    i += s->NumberOfAuxSymbols;
                }
                qsort(arr, k, sizeof(llgo2_pe_sym_ent), pe_sym_cmp);
                g_pe_strtab = strtab;
                g_pe_syms = arr;
                g_pe_syms_len = k;
                strtab = NULL;
            }
        }
    }
    free(strtab);
    free(syms);
    free(secs);
}

static const char* pe_symtab_lookup(uintptr_t pc, uintptr_t* entry_out) {
    llgo2_os_once(&g_pe_syms_once, pe_syms_init_once);
    if (!g_pe_syms || g_pe_syms_len == 0) return NULL;
    size_t lo = 0, hi = g_pe_syms_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pe_syms[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_pe_sym_ent* e = &g_pe_syms[lo - 1];
    if (pc >= e->start && (pc - e->start) < (16u * 1024u * 1024u)) {
        if (entry_out) *entry_out = e->start;
        return e->name;
    }
    return NULL;
}
#endif

#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
typedef struct {
    uintptr_t   start;
    uintptr_t   end;
    const char* name;
} llgo2_elf_sym_ent;

static llgo2_elf_sym_ent* g_elf_syms = NULL;
static size_t             g_elf_syms_len = 0;
static char*              g_elf_strtab = NULL;
static llgo2_os_once_t    g_elf_syms_once = LLGO2_OS_ONCE_INIT;

static int elf_sym_cmp(const void* a, const void* b) {
    uintptr_t sa = ((const llgo2_elf_sym_ent*)a)->start;
    uintptr_t sb = ((const llgo2_elf_sym_ent*)b)->start;
    return (sa > sb) - (sa < sb);
}

static void elf_syms_init_once(void) {
    uintptr_t fbase = (uintptr_t)__ehdr_start;
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0) return;
    Elf64_Ehdr ehdr;
    if (pread(fd, &ehdr, sizeof(ehdr), 0) != (ssize_t)sizeof(ehdr) ||
        memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_shoff == 0 || ehdr.e_shnum == 0 || ehdr.e_shentsize != sizeof(Elf64_Shdr)) {
        close(fd);
        return;
    }
    if (ehdr.e_type == ET_DYN && fbase == 0u) {
        close(fd);
        return;
    }
    uintptr_t bias = (ehdr.e_type == ET_DYN) ? fbase : 0u;
    size_t sh_bytes = (size_t)ehdr.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr* shdrs = (Elf64_Shdr*)malloc(sh_bytes);
    if (!shdrs) { close(fd); return; }
    if (pread(fd, shdrs, sh_bytes, (off_t)ehdr.e_shoff) != (ssize_t)sh_bytes) {
        free(shdrs);
        close(fd);
        return;
    }
    int sym_idx = -1;
    for (uint16_t i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB) { sym_idx = (int)i; break; }
    }
    if (sym_idx < 0 || shdrs[sym_idx].sh_link >= ehdr.e_shnum ||
        shdrs[sym_idx].sh_entsize != sizeof(Elf64_Sym)) {
        free(shdrs);
        close(fd);
        return;
    }
    const Elf64_Shdr* sym_sh = &shdrs[sym_idx];
    const Elf64_Shdr* str_sh = &shdrs[sym_sh->sh_link];
    char* strtab = (char*)malloc((size_t)str_sh->sh_size + 1u);
    Elf64_Sym* syms = (Elf64_Sym*)malloc((size_t)sym_sh->sh_size);
    if (!strtab || !syms ||
        pread(fd, strtab, (size_t)str_sh->sh_size, (off_t)str_sh->sh_offset) != (ssize_t)str_sh->sh_size ||
        pread(fd, syms, (size_t)sym_sh->sh_size, (off_t)sym_sh->sh_offset) != (ssize_t)sym_sh->sh_size) {
        free(strtab);
        free(syms);
        free(shdrs);
        close(fd);
        return;
    }
    strtab[str_sh->sh_size] = '\0';
    size_t nsyms = (size_t)(sym_sh->sh_size / sizeof(Elf64_Sym));
    size_t count = 0;
    for (size_t i = 0; i < nsyms; i++) {
        if (ELF64_ST_TYPE(syms[i].st_info) == STT_FUNC &&
            syms[i].st_shndx != SHN_UNDEF &&
            syms[i].st_size > 0 &&
            syms[i].st_name > 0 && syms[i].st_name < str_sh->sh_size) {
            count++;
        }
    }
    if (count > 0) {
        llgo2_elf_sym_ent* arr = (llgo2_elf_sym_ent*)malloc(count * sizeof(llgo2_elf_sym_ent));
        if (arr) {
            size_t k = 0;
            for (size_t i = 0; i < nsyms; i++) {
                if (ELF64_ST_TYPE(syms[i].st_info) == STT_FUNC &&
                    syms[i].st_shndx != SHN_UNDEF &&
                    syms[i].st_size > 0 &&
                    syms[i].st_name > 0 && syms[i].st_name < str_sh->sh_size) {
                    uintptr_t st = bias + (uintptr_t)syms[i].st_value;
                    arr[k].start = st;
                    arr[k].end = st + (uintptr_t)syms[i].st_size;
                    arr[k].name = strtab + syms[i].st_name;
                    k++;
                }
            }
            qsort(arr, k, sizeof(llgo2_elf_sym_ent), elf_sym_cmp);
            g_elf_strtab = strtab;
            g_elf_syms = arr;
            g_elf_syms_len = k;
            strtab = NULL;
        }
    }
    free(strtab);
    free(syms);
    free(shdrs);
    close(fd);
}

static const char* elf_symtab_lookup(uintptr_t pc, uintptr_t* entry_out) {
    llgo2_os_once(&g_elf_syms_once, elf_syms_init_once);
    if (!g_elf_syms || g_elf_syms_len == 0) return NULL;
    size_t lo = 0, hi = g_elf_syms_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_elf_syms[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_elf_sym_ent* e = &g_elf_syms[lo - 1];
    if (pc >= e->start && pc < e->end) {
        if (entry_out) *entry_out = e->start;
        return e->name;
    }
    return NULL;
}
#endif

typedef struct {
    uintptr_t pc;
    uintptr_t entry;
    int16_t   len; // -1 = cached miss, >= 0 = cached name length
    char      name[256];
} llgo2_dladdr_cache_ent;

static llgo2_dladdr_cache_ent* g_dladdr_cache = NULL;
static _Atomic uint32_t        g_dladdr_cache_lock = 0;

int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out) {
    if (entry_out) *entry_out = 0;
    if (!pc || !out || cap <= 0) return 0;
    // Direct check for __llgo2_gopanic_marker so runtime.Caller / FuncForPC work
    // reliably with -fvisibility=hidden and stripped binaries (no dladdr dependency).
    uintptr_t gp_pc = (uintptr_t)&__llgo2_gopanic_marker;
    if (pc >= gp_pc && pc < gp_pc + 16u) {
        if (entry_out) *entry_out = gp_pc;
        static const char k_gp[] = "__llgo2_gopanic_marker";
        size_t n = sizeof(k_gp) - 1u;
        if ((int64_t)n >= cap) n = (size_t)(cap - 1);
        memcpy(out, k_gp, n);
        out[n] = '\0';
        return (int64_t)n;
    }
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    uint32_t cslot = (uint32_t)(((pc >> 2) * 2654435761u) & 511u);
    if (atomic_exchange_explicit(&g_dladdr_cache_lock, 1u, memory_order_acquire) == 0u) {
        if (g_dladdr_cache && g_dladdr_cache[cslot].pc == pc) {
            llgo2_dladdr_cache_ent* ce = &g_dladdr_cache[cslot];
            if (ce->len < 0) {
                atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
                return 0;
            }
            if (entry_out) *entry_out = ce->entry;
            int64_t n = (int64_t)ce->len;
            if (n >= cap) n = cap - 1;
            memcpy(out, ce->name, (size_t)n);
            out[n] = '\0';
            atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
            return n;
        }
        atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
    }
    const char* s = NULL;
    uintptr_t resolved_entry = 0;
    pcln_ensure_init();
    if (g_ext_pcln_entries && g_ext_pcln_len > 0) {
        const llgo2_ext_pcln_entry* ee = ext_pcln_find_entry(pc);
        if (ee && ee->name && ee->name[0]) {
            resolved_entry = ee->start;
            s = ee->name;
        }
    }
#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
    if (!s) s = pe_symtab_lookup(pc, &resolved_entry);
#else
    if (!s) {
        Dl_info info;
        memset(&info, 0, sizeof(info));
        bool has_dl = (dladdr((const void*)pc, &info) != 0);
        if (has_dl && info.dli_sname) {
            resolved_entry = (uintptr_t)info.dli_saddr;
            s = info.dli_sname;
        }
#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
        if (!s) {
            s = elf_symtab_lookup(pc, &resolved_entry);
        }
#endif
        if (!s && has_dl) {
            resolved_entry = (uintptr_t)info.dli_saddr;
            s = info.dli_fname;
        }
    }
#endif
    if (entry_out) *entry_out = resolved_entry;
    if (s) {
        char full_buf[256];
        const char* src = s;
        size_t full_len = 0;
        const char* mp = __llgo2_main_pkg_prefix;
        if (mp && mp[0]) {
            size_t mplen = strlen(mp);
            if (strncmp(s, mp, mplen) == 0) {
                const char* rest = s + mplen;
                size_t rlen = strlen(rest);
                full_len = 5u + rlen;
                if (full_len < sizeof(full_buf)) {
                    memcpy(full_buf, "main.", 5);
                    memcpy(full_buf + 5, rest, rlen);
                    full_buf[full_len] = '\0';
                    src = full_buf;
                } else {
                    int64_t n = (int64_t)full_len;
                    if (n >= cap) n = cap - 1;
                    if (n >= 5) {
                        memcpy(out, "main.", 5);
                        memcpy(out + 5, rest, (size_t)(n - 5));
                    } else {
                        memcpy(out, "main.", (size_t)n);
                    }
                    out[n] = '\0';
                    return n;
                }
            }
        }
        if (full_len == 0) full_len = strlen(src);
        if (full_len < sizeof(full_buf) &&
            atomic_exchange_explicit(&g_dladdr_cache_lock, 1u, memory_order_acquire) == 0u) {
            if (!g_dladdr_cache) {
                g_dladdr_cache = (llgo2_dladdr_cache_ent*)calloc(512, sizeof(llgo2_dladdr_cache_ent));
            }
            if (g_dladdr_cache) {
                llgo2_dladdr_cache_ent* ce = &g_dladdr_cache[cslot];
                ce->pc = pc;
                ce->entry = resolved_entry;
                ce->len = (int16_t)full_len;
                memcpy(ce->name, src, full_len);
                ce->name[full_len] = '\0';
            }
            atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
        }
        int64_t n = (int64_t)full_len;
        if (n >= cap) n = cap - 1;
        memcpy(out, src, (size_t)n);
        out[n] = '\0';
        return n;
    }
    if (atomic_exchange_explicit(&g_dladdr_cache_lock, 1u, memory_order_acquire) == 0u) {
        if (!g_dladdr_cache) {
            g_dladdr_cache = (llgo2_dladdr_cache_ent*)calloc(512, sizeof(llgo2_dladdr_cache_ent));
        }
        if (g_dladdr_cache) {
            g_dladdr_cache[cslot].pc = pc;
            g_dladdr_cache[cslot].entry = 0;
            g_dladdr_cache[cslot].len = -1;
        }
        atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
    }
#endif
    return 0;
}
