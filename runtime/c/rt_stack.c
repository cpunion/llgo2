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

LLGO2_SCHED_TRAMP void crosscall2(void (*fn)(void*), void* a, int n, size_t ctxt) {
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
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    llgo2_c_fence* fence = llgo2_c_fence_head();
    uintptr_t prev_cb_fp = 0;
    if (fence) {
        prev_cb_fp = fence->callback_fp;
        fence->callback_fp = (uintptr_t)__builtin_frame_address(0);
    }
#endif
    void* tramp_fv = __llgo2_cgo_cb_tramp_fv;
    if (__builtin_expect(tramp_fv != NULL && __llgo2_c_fence_enabled != 0, 0)) {
        void* code = *(void**)tramp_fv;
        typedef void (*fv2_t)(void* LLGO2_SWIFTSELF, void*, void*) LLGO2_SWIFTCALL;
        ((fv2_t)code)(tramp_fv, (void*)fn, a);
    } else {
        fn(a);
    }
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    if (fence) {
        fence->callback_fp = prev_cb_fp;
    }
#endif
    __llgo2_coro_nosuspend_exit();
    if (m && saved_in_c != 0) {
        atomic_store_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
}

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
static inline void llgo2_cgocall_fence_cleanup(llgo2_c_fence** fp) {
    if (*fp) __llgo2_c_fence_pop(*fp);
}
static void llgo2_cgocall_do_longjmp(void* jb) {
#ifdef __APPLE__
    _longjmp(*(jmp_buf*)jb, 1);
#else
    longjmp(*(jmp_buf*)jb, 1);
#endif
}

static __attribute__((noinline, cold)) void llgo2_c_fence_call_sjlj(void (*tramp)(void*), void* args) {
    llgo2_m_state* m = __llgo2_tls_m_state;
    uint64_t saved_in_c = 0;
    if (__builtin_expect(m != NULL, 1)) {
        saved_in_c = atomic_exchange_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
    llgo2_c_fence fence;
    llgo2_c_fence* fp __attribute__((cleanup(llgo2_cgocall_fence_cleanup))) = &fence;
    __llgo2_c_fence_push(&fence, llgo2_cgocall_do_longjmp, __builtin_frame_address(0));
#ifdef __APPLE__
    if (__builtin_expect(_setjmp(fence.jb) == 0, 1)) {
#else
    if (__builtin_expect(setjmp(fence.jb) == 0, 1)) {
#endif
        tramp(args);
        fp = NULL;
        __llgo2_c_fence_pop(&fence);
    } else {
        fp = NULL;
        __llgo2_c_fence_rethrow(&fence);
    }
    if (__builtin_expect(m != NULL, 1) && saved_in_c == 0) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            __llgo2_exitsyscall_slow(m);
        }
    }
}
#endif

void __llgo2_c_fence_enable(void) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    __llgo2_c_fence_call_fn = llgo2_c_fence_call_sjlj;
    llgo2_c_fence_auto_probe();
#endif
}

void __llgo2_c_fence_call(void (*tramp)(void*), void* args) {
    if (!tramp) return;
    if (__builtin_expect(__llgo2_c_fence_call_fn != NULL, 1)) {
        __llgo2_c_fence_call_fn(tramp, args);
    } else {
        tramp(args);
    }
}

typedef struct {
    llgo2_m_state* m;
    uint64_t       saved_in_c;
    uintptr_t      prev_cb_fp;
    void*          fence;
} llgo2_c_cb_state;

__attribute__((noinline))
void __llgo2_c_cb_enter(void* raw_state) {
    llgo2_c_cb_state* st = (llgo2_c_cb_state*)raw_state;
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
    if (st) {
        st->m = m;
        st->saved_in_c = saved_in_c;
        st->prev_cb_fp = 0;
        st->fence = NULL;
    }
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    llgo2_c_fence* fence = llgo2_c_fence_head();
    if (fence) {
        uintptr_t my_fp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t cb_fp = (my_fp != 0 && (my_fp & 7u) == 0) ? ((const uintptr_t*)my_fp)[0] : 0;
        if (st) {
            st->prev_cb_fp = fence->callback_fp;
            st->fence = (void*)fence;
        }
        fence->callback_fp = cb_fp;
    }
#endif
}

void __llgo2_c_cb_exit(void* raw_state) {
    llgo2_c_cb_state* st = (llgo2_c_cb_state*)raw_state;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    if (st && st->fence) {
        ((llgo2_c_fence*)st->fence)->callback_fp = st->prev_cb_fp;
    }
#endif
    __llgo2_coro_nosuspend_exit();
    if (st && st->m && st->saved_in_c != 0) {
        atomic_store_explicit(&st->m->in_c_since, 1u, memory_order_relaxed);
    }
}

void __llgo2_c_cb_unwind(void* raw_state) {
    llgo2_c_cb_state* st = (llgo2_c_cb_state*)raw_state;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    if (st && st->fence) {
        ((llgo2_c_fence*)st->fence)->callback_fp = st->prev_cb_fp;
    }
    __llgo2_c_fence_intercept_if_panicking();
#endif
    __llgo2_coro_nosuspend_exit();
    if (st && st->m && st->saved_in_c != 0) {
        atomic_store_explicit(&st->m->in_c_since, 1u, memory_order_relaxed);
    }
}

int32_t __llgo2_cgocall(void* fn, uintptr_t arg) {
    if (!fn) return 0;
    typedef int32_t (*cgo_fn_t)(void*);
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
    int32_t rc = 0;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    if (__builtin_expect(__llgo2_c_fence_enabled != 0, 0)) {
        llgo2_c_fence fence;
        llgo2_c_fence* fp __attribute__((cleanup(llgo2_cgocall_fence_cleanup))) = &fence;
        __llgo2_c_fence_push(&fence, llgo2_cgocall_do_longjmp, __builtin_frame_address(0));
#ifdef __APPLE__
        if (__builtin_expect(_setjmp(fence.jb) == 0, 1)) {
#else
        if (__builtin_expect(setjmp(fence.jb) == 0, 1)) {
#endif
            rc = ((cgo_fn_t)fn)((void*)arg);
            fp = NULL;
            __llgo2_c_fence_pop(&fence);
        } else {
            fp = NULL;
            __llgo2_c_fence_rethrow(&fence);
        }
    } else {
        rc = ((cgo_fn_t)fn)((void*)arg);
    }
#else
    rc = ((cgo_fn_t)fn)((void*)arg);
#endif
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            __llgo2_exitsyscall_slow(m);
        }
    }
    return rc;
}

/* ==================== Stack Introspection & POSIX Signals ==================== */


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

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
static inline uintptr_t llgo2_c_fence_bridge_fp(uintptr_t cur_fp, uintptr_t stack_hi, bool exact_only) {
    llgo2_c_fence* f = llgo2_c_fence_head();
    while (f) {
        if (exact_only) {
            if (f->callback_fp == cur_fp && f->saved_fp > cur_fp &&
                (stack_hi == 0 || f->saved_fp + 16u <= stack_hi)) {
                return f->saved_fp;
            }
        } else {
            if (f->saved_fp > cur_fp && (stack_hi == 0 || f->saved_fp + 16u <= stack_hi)) {
                return f->saved_fp;
            }
        }
        f = f->prev;
    }
    return 0;
}
#endif

LLGO2_RT_DEF int64_t llgo2_walk_fp_pairs(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi,
                                   uintptr_t* pcs, uintptr_t* fps, int64_t cap) {
    int64_t n = 0;
    uintptr_t prev_fp = 0;
    while (n < cap && fp != 0) {
        if ((fp & 7u) != 0 || (stack_lo != 0 && fp < stack_lo) ||
            (stack_hi != 0 && fp + 16u > stack_hi) || (prev_fp != 0 && fp <= prev_fp)) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
            if (prev_fp != 0) {
                uintptr_t bridged = llgo2_c_fence_bridge_fp(prev_fp, stack_hi, false);
                if (bridged != 0) {
                    fp = bridged;
                    continue;
                }
            }
#endif
            break;
        }
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        {
            uintptr_t bridged = llgo2_c_fence_bridge_fp(fp, stack_hi, true);
            if (bridged != 0) {
                prev_fp = fp;
                fp = bridged;
                continue;
            }
        }
#endif
        uintptr_t pair[2];
        memcpy(pair, (const void*)fp, sizeof(pair));
        uintptr_t next_fp = pair[0];
        uintptr_t ret_pc = pair[1];
#if defined(__aarch64__) || defined(__arm64__)
        ret_pc &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
#endif
        if (ret_pc == 0) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
            uintptr_t bridged = llgo2_c_fence_bridge_fp(fp, stack_hi, false);
            if (bridged != 0) {
                prev_fp = fp;
                fp = bridged;
                continue;
            }
#endif
            break;
        }
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        if (next_fp != 0) {
            uintptr_t bridged = llgo2_c_fence_bridge_fp(next_fp, stack_hi, true);
            if (bridged != 0) {
                prev_fp = next_fp;
                fp = bridged;
                continue;
            }
        }
#endif
        pcs[n] = ret_pc;
        if (fps) fps[n] = next_fp;
        n++;
        prev_fp = fp;
        fp = next_fp;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        if (fp == 0) {
            fp = llgo2_c_fence_bridge_fp(prev_fp, stack_hi, false);
        }
#endif
    }
    return n;
}

#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu

static bool llgo2_win_str_ends_with(const char* s, size_t slen, const char* suf, size_t suflen) {
    return slen >= suflen && memcmp(s + slen - suflen, suf, suflen) == 0;
}

static bool llgo2_win_is_skippable_sym(uintptr_t raw_pc) {
    uintptr_t ent = 0;
    const char* nm = llgo2_pe_symtab_lookup(raw_pc - 1u, &ent);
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
    if (__llgo2_pcln_has_entries() && llgo2_is_transparent_wrapper_pc((void*)(raw_pc - 1u))) {
        return true;
    }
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

LLGO2_RT_DEF int64_t llgo2_walk_fp_spliced(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi,
                                     uintptr_t* buf, int64_t cap) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    llgo2_eh_catch_slot* cs = tls_eh_catch_top;
#elif defined(_WIN32)
    void* cs = llgo2_sjlj_panic_head();
#endif
    int64_t n = 0;
    uintptr_t prev_fp = 0;
    while (n < cap && fp != 0) {
        if ((fp & 7u) != 0 || (stack_lo != 0 && fp < stack_lo) ||
            (stack_hi != 0 && fp + 16u > stack_hi) || (prev_fp != 0 && fp <= prev_fp)) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
            if (prev_fp != 0) {
                uintptr_t bridged = llgo2_c_fence_bridge_fp(prev_fp, stack_hi, false);
                if (bridged != 0) {
                    fp = bridged;
                    continue;
                }
            }
#endif
            break;
        }
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        {
            uintptr_t bridged = llgo2_c_fence_bridge_fp(fp, stack_hi, true);
            if (bridged != 0) {
                prev_fp = fp;
                fp = bridged;
                continue;
            }
        }
#endif
        uintptr_t pair[2];
        memcpy(pair, (const void*)fp, sizeof(pair));
        uintptr_t next_fp = pair[0];
        uintptr_t ret_pc = pair[1];
#if defined(__aarch64__) || defined(__arm64__)
        ret_pc &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
#endif
        if (ret_pc == 0) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
            uintptr_t bridged = llgo2_c_fence_bridge_fp(fp, stack_hi, false);
            if (bridged != 0) {
                prev_fp = fp;
                fp = bridged;
                continue;
            }
#endif
            break;
        }
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        if (next_fp != 0) {
            uintptr_t bridged = llgo2_c_fence_bridge_fp(next_fp, stack_hi, true);
            if (bridged != 0) {
                prev_fp = next_fp;
                fp = bridged;
                continue;
            }
        }
#endif
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        while (cs && (!cs->active || !cs->defer_fp || (((uintptr_t)cs->defer_fp) & ~(uintptr_t)1u) < next_fp)) {
            cs = cs->prev;
        }
        uintptr_t cs_raw_dfp = (cs && cs->active) ? (uintptr_t)cs->defer_fp : 0u;
        uintptr_t dfp = cs_raw_dfp & ~(uintptr_t)1u;
        bool inlined_defer = (cs_raw_dfp & 1u) != 0u;
        if (cs && cs->active && dfp != 0u && next_fp == dfp &&
            cs->ex && cs->ex->snap_pcs && cs->ex->snap_len > 0) {
            llgo2_eh_ensure_snap_trimmed(cs->ex);
            if (cs->ex->snap_len > 0) {
                n = pcln_splice_panic_snap(buf, n, cap, dfp, ret_pc, inlined_defer, false,
                                           cs->ex->snap_pcs, cs->ex->snap_fps, cs->ex->snap_len);
                cs = cs->prev;
                prev_fp = fp;
                fp = next_fp;
                continue;
            }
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
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        if (fp == 0) {
            fp = llgo2_c_fence_bridge_fp(prev_fp, stack_hi, false);
        }
#endif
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
#if defined(__clang__)
__attribute__((noinline, not_tail_called))
#else
__attribute__((noinline))
#endif
LLGO2_RT_DEF int64_t llgo2_win64_walk_spliced(uintptr_t* buf, int64_t cap, int64_t skip_top) {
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
#elif LLGO2_HAS_EXECINFO
    int bn = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    return bn > 0 ? (int64_t)bn : 0;
#else
    return 0;
#endif
}

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
// Overridden to 1 by backends whose prologue omits frame-pointer chaining (e.g. Kova 1.3.4).
__attribute__((weak)) int __llgo2_use_dwarf_bt = 0;

typedef struct {
    uintptr_t* buf;
    int64_t cap;
    int64_t n;
    int64_t skip;
    bool filter;
} llgo2_uw_bt_ctx;

static _Unwind_Reason_Code llgo2_uw_bt_cb(struct _Unwind_Context* ctx, void* arg) {
    llgo2_uw_bt_ctx* st = (llgo2_uw_bt_ctx*)arg;
    if (st->skip > 0) {
        st->skip--;
        return _URC_NO_REASON;
    }
    uintptr_t ip = _Unwind_GetIP(ctx);
    if (ip == 0) return _URC_END_OF_STACK;
    if (st->n >= st->cap) return _URC_END_OF_STACK;
    if (!st->filter || !llgo2_is_skippable_rt_pc(ip)) {
        st->buf[st->n++] = ip;
    }
    return (st->n >= st->cap) ? _URC_END_OF_STACK : _URC_NO_REASON;
}
#endif

__attribute__((noinline))
int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap) {
    if (!buf || cap <= 0) return 0;
    // Ensure pcln table is initialized once outside STW so wrapper/trampoline filtering is O(log N) lock-free.
    llgo2_pcln_ensure_init();
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    if (__builtin_expect(__llgo2_use_dwarf_bt != 0, 0)) {
        llgo2_uw_bt_ctx st = { buf, cap, 0, 1, true };
        _Unwind_Backtrace(llgo2_uw_bt_cb, &st);
        if (st.n > 0) return st.n;
    }
#endif
#if defined(_WIN32) && defined(__x86_64__)
    // Prevent sibling tail-call optimization so __llgo2_backtrace stays on the
    // Win64 SEH stack for skip_top=1.
    int64_t n = llgo2_win64_walk_spliced(buf, cap, 1);
    __asm__ volatile("" : "+r"(n) :: "memory");
    return n;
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
#elif LLGO2_HAS_EXECINFO
    int bn = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    int64_t fn = bn > 0 ? (int64_t)bn : 0;
#else
    int64_t fn = 0;
#endif
    int64_t kept = 0;
    for (int64_t i = 0; i < fn; i++) {
        if (buf[i] != 0 && !llgo2_is_skippable_rt_pc(buf[i])) buf[kept++] = buf[i];
    }
    return kept;
#elif LLGO2_HAS_EXECINFO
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
