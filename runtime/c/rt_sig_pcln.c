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

static bool llgo2_pcln_is_wrapper_pc(uintptr_t raw_pc);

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

static inline bool llgo2_is_skippable_rt_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
    uintptr_t rs = (uintptr_t)&__llgo2_coro_run_sync;
    if (raw_pc > rs && raw_pc < rs + 4096u) return true;
    return llgo2_pcln_is_wrapper_pc(raw_pc);
}

static int64_t llgo2_walk_fp_spliced(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi,
                                     uintptr_t* buf, int64_t cap) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    llgo2_eh_catch_slot* cs = tls_eh_catch_top;
#else
    void* cs = NULL;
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
        while (cs && (!cs->active || !cs->defer_fp || (uintptr_t)cs->defer_fp < next_fp)) {
            cs = cs->prev;
        }
        if (cs && cs->active && cs->defer_fp && next_fp == (uintptr_t)cs->defer_fp &&
            cs->ex && cs->ex->snap_pcs && cs->ex->snap_len > 0) {
            if (n < cap) buf[n++] = (uintptr_t)&__llgo2_gopanic_marker + 1u;
            uintptr_t dfp = (uintptr_t)cs->defer_fp;
            int64_t cut = -1;
            bool exact = false;
            for (int64_t k = 0; k < cs->ex->snap_len; k++) {
                if (cs->ex->snap_fps[k] == dfp) {
                    cut = k;
                    exact = true;
                    break;
                }
                if (cs->ex->snap_fps[k] > dfp) {
                    cut = k - 1;
                    break;
                }
            }
            if (!exact && cut < 0 && cs->ex->snap_fps[cs->ex->snap_len - 1] < dfp) {
                cut = cs->ex->snap_len - 1;
            }
            for (int64_t k = 0; k <= cut && n < cap; k++) {
                if (!llgo2_is_skippable_rt_pc(cs->ex->snap_pcs[k])) {
                    buf[n++] = cs->ex->snap_pcs[k];
                }
            }
            if (!exact && n < cap && !llgo2_is_skippable_rt_pc(ret_pc)) {
                buf[n++] = ret_pc;
            }
            cs = cs->prev;
            prev_fp = fp;
            fp = next_fp;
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

__attribute__((noinline))
int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap) {
    if (!buf || cap <= 0) return 0;
    // Ensure pcln table is initialized once outside STW so wrapper-frame skipping is O(log N) lock-free.
    {
        uintptr_t dummy_ent = 0;
        int64_t dummy_ln = 0;
        char dummy_f[8];
        (void)__llgo2_pc_file_line((uintptr_t)&__llgo2_backtrace, dummy_f, 8, &dummy_ln, &dummy_ent);
    }
#if (defined(__APPLE__) || defined(__linux__)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t stack_hi = llgo2_current_stack_top();
    uintptr_t stack_lo = fp;
    if (stack_hi <= stack_lo || (stack_hi - stack_lo) > (64u * 1024u * 1024u)) {
        stack_hi = 0;
    }
    int64_t n = llgo2_walk_fp_spliced(fp, stack_lo, stack_hi, buf, cap);
    if (n > 0) return n;
    int bn = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    return bn > 0 ? (int64_t)bn : 0;
#elif defined(__APPLE__) || defined(__linux__)
    int n = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    return n > 0 ? (int64_t)n : 0;
#else
    return 0;
#endif
}

#if LLGO2_HAS_PTHREAD
static pthread_mutex_t g_stackall_mu = PTHREAD_MUTEX_INITIALIZER;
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
#if (defined(__APPLE__) || defined(__linux__)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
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

#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_stackall_mu);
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
        llgo2_m_state* m = &__llgo2_m_states[i];
        if (m == self_m) continue;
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
        llgo2_m_state* m = &__llgo2_m_states[i];
        llgo2_coro* c = (llgo2_coro*)atomic_load_explicit(&m->cur_coro, memory_order_acquire);
        if (!c && (i > 0 || main_is_coro)) {
            continue; // Idle background worker thread
        }
        uint64_t gid = (c && c->gid != 0) ? c->gid : 1ULL;
        if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
        if (n_seen < 1024) seen_gids[n_seen++] = gid;
        uint64_t cgid = c ? c->creator_gid : 0ULL;
        uintptr_t cpcs[3] = {
            c ? c->creator_pcs[0] : 0,
            c ? c->creator_pcs[1] : 0,
            c ? c->creator_pcs[2] : 0,
        };
        uint8_t wr = atomic_load_explicit(&m->wait_reason, memory_order_acquire);
        uintptr_t pfp = atomic_load_explicit(&m->parked_fp, memory_order_acquire);
        uintptr_t prpc = atomic_load_explicit(&m->parked_resume_pc, memory_order_acquire);
        uintptr_t thi = m->gc_stack_hi;

        uintptr_t tmp_pcs[1024];
        int64_t npc = 0;
        if (pfp != 0 && thi > pfp && (thi - pfp) <= (16u * 1024u * 1024u)) {
            if (prpc != 0) tmp_pcs[npc++] = prpc;
            npc += llgo2_walk_fp_pairs(pfp, pfp, thi, tmp_pcs + npc, NULL, 1024 - npc);
        } else {
#if defined(__aarch64__) || defined(__arm64__)
            arm_thread_state64_t ts;
            mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(susp_mt[k], ARM_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                uintptr_t pc = ((uintptr_t)ts.__pc) & (uintptr_t)0x0000FFFFFFFFFFFFULL;
                uintptr_t lr = ((uintptr_t)ts.__lr) & (uintptr_t)0x0000FFFFFFFFFFFFULL;
                uintptr_t fp = (uintptr_t)ts.__fp;
                uintptr_t sp = (uintptr_t)ts.__sp;
                if (pc != 0) tmp_pcs[npc++] = pc + 1u;
                // If suspended inside a leaf function (e.g. sync/atomic.LoadInt32), x30 (LR)
                // holds the immediate caller PC and has not been pushed to [fp+8] yet.
                if (lr != 0 && fp != 0 && (fp & 7u) == 0 && sp != 0 && fp >= sp && thi > fp + 16u &&
                    (thi - sp) <= (16u * 1024u * 1024u)) {
                    uintptr_t saved_lr = 0;
                    memcpy(&saved_lr, (const void*)(fp + 8u), sizeof(saved_lr));
                    saved_lr &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
                    if (saved_lr != lr && npc < 1024) {
                        tmp_pcs[npc++] = lr;
                    }
                }
                if (fp != 0 && sp != 0 && thi > sp && (thi - sp) <= (16u * 1024u * 1024u)) {
                    npc += llgo2_walk_fp_pairs(fp, sp, thi, tmp_pcs + npc, NULL, 1024 - npc);
                }
            }
#elif defined(__x86_64__)
            x86_thread_state64_t ts;
            mach_msg_type_number_t cnt = x86_THREAD_STATE64_COUNT;
            if (thread_get_state(susp_mt[k], x86_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                uintptr_t pc = (uintptr_t)ts.__rip;
                uintptr_t fp = (uintptr_t)ts.__rbp;
                uintptr_t sp = (uintptr_t)ts.__rsp;
                if (pc != 0) tmp_pcs[npc++] = pc + 1u;
                if (fp != 0 && sp != 0 && thi > sp && (thi - sp) <= (16u * 1024u * 1024u)) {
                    npc += llgo2_walk_fp_pairs(fp, sp, thi, tmp_pcs + npc, NULL, 1024 - npc);
                }
            }
#endif
        }
        if (npc > 0) {
            if (!overflow && pos + 7 + npc <= cap) {
                out[pos + 0] = (uintptr_t)gid;
                out[pos + 1] = (uintptr_t)wr;
                out[pos + 2] = (uintptr_t)cgid;
                out[pos + 3] = cpcs[0];
                out[pos + 4] = cpcs[1];
                out[pos + 5] = cpcs[2];
                out[pos + 6] = (uintptr_t)npc;
                memcpy(out + pos + 7, tmp_pcs, (size_t)npc * sizeof(uintptr_t));
            } else {
                overflow = true;
            }
            pos += 7 + npc;
        }
    }
    for (int32_t k = 0; k < n_susp; k++) {
        thread_resume(susp_mt[k]);
    }
    mach_port_deallocate(mach_task_self(), self_mt);
#else
    // Non-Darwin fallback: walk parked M threads via parked_fp.
    for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
        llgo2_m_state* m = &__llgo2_m_states[i];
        if (m == self_m) continue;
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
        int64_t npc = 0;
        if (prpc != 0) tmp_pcs[npc++] = prpc;
        npc += llgo2_walk_fp_pairs(pfp, pfp, thi, tmp_pcs + npc, NULL, 1024 - npc);
        if (npc > 0) {
            if (!overflow && pos + 7 + npc <= cap) {
                out[pos + 0] = (uintptr_t)gid;
                out[pos + 1] = (uintptr_t)wr;
                out[pos + 2] = (uintptr_t)cgid;
                out[pos + 3] = c ? c->creator_pcs[0] : 0;
                out[pos + 4] = c ? c->creator_pcs[1] : 0;
                out[pos + 5] = c ? c->creator_pcs[2] : 0;
                out[pos + 6] = (uintptr_t)npc;
                memcpy(out + pos + 7, tmp_pcs, (size_t)npc * sizeof(uintptr_t));
            } else {
                overflow = true;
            }
            pos += 7 + npc;
        }
    }
#endif

    // 3. Parked / runnable stackless coroutines in g_coro_chunks (not currently on any OS thread).
    for (llgo2_coro_chunk* ch = g_coro_chunks; ch != NULL; ch = ch->next) {
        for (int i = 0; i < LLGO2_CORO_CHUNK_CAP; i++) {
            llgo2_coro* c = &ch->slots[i];
            if (c->done || !c->resume) continue;
            if (atomic_load_explicit(&c->running, memory_order_acquire) != 0) continue;
            uint64_t gid = c->gid != 0 ? c->gid : 1ULL;
            if (stackall_seen_gid(seen_gids, n_seen, gid)) continue;
            if (n_seen < 1024) seen_gids[n_seen++] = gid;
            uint8_t wr = atomic_load_explicit(&c->wait_reason, memory_order_acquire);
            if (wr == LLGO2_WAIT_RUNNING) wr = LLGO2_WAIT_RUNNABLE;
            if (!overflow && pos + 8 <= cap) {
                out[pos + 0] = (uintptr_t)gid;
                out[pos + 1] = (uintptr_t)wr;
                out[pos + 2] = (uintptr_t)c->creator_gid;
                out[pos + 3] = c->creator_pcs[0];
                out[pos + 4] = c->creator_pcs[1];
                out[pos + 5] = c->creator_pcs[2];
                out[pos + 6] = 1u;
                out[pos + 7] = c->wait_pc ? c->wait_pc : ((uintptr_t)c->resume + 1u);
            } else {
                overflow = true;
            }
            pos += 8;
        }
    }

    llgo2_m_states_unlock();
    __llgo2_coro_pool_unlock();
    llgo2_fast_unlock(&g_gc_mu);
    pthread_mutex_unlock(&g_stackall_mu);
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
#if LLGO2_HAS_PTHREAD
static pthread_once_t    g_pcln_once = PTHREAD_ONCE_INIT;
#else
static bool              g_pcln_inited = false;
#endif

static uint64_t pcln_read_uleb(const uint8_t** pp) {
    const uint8_t* p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; i++) {
        uint8_t b = *p++;
        v |= (uint64_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    *pp = p;
    return v;
}

static int64_t pcln_read_sleb(const uint8_t** pp) {
    const uint8_t* p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    for (int i = 0; i < 10; i++) {
        b = *p++;
        v |= (uint64_t)(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) break;
    }
    if (shift < 64 && (b & 0x40u) != 0) {
        v |= (~0ULL << shift);
    }
    *pp = p;
    return (int64_t)v;
}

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
                pool->files[i].dir_idx = (uint32_t)pcln_read_uleb(&fp);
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
#endif
    if (!disk || count == 0) return;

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

static bool llgo2_pcln_is_wrapper_pc(uintptr_t raw_pc) {
    if (!raw_pc || !g_pcln_entries || g_pcln_len == 0) return false;
    uintptr_t pc = raw_pc - 1u;
    size_t lo = 0, hi = g_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return false;
    const llgo2_pcln_entry* e = &g_pcln_entries[lo - 1];
    return pc >= e->start && pc < e->end && e->is_wrapper != 0;
}

bool __llgo2_pcln_contains_pc(uintptr_t raw_pc) {
    if (!raw_pc || !g_pcln_entries || g_pcln_len == 0) return false;
    uintptr_t pc = raw_pc - 1u;
    size_t lo = 0, hi = g_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return false;
    const llgo2_pcln_entry* e = &g_pcln_entries[lo - 1];
    return pc >= e->start && pc < e->end;
}

int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out) {
    if (line_out) *line_out = 0;
    if (entry_out) *entry_out = 0;
    if (!pc) return 0;
#if LLGO2_HAS_PTHREAD
    pthread_once(&g_pcln_once, pcln_init_once);
#else
    if (!g_pcln_inited) { g_pcln_inited = true; pcln_init_once(); }
#endif
    if (!g_pcln_entries || g_pcln_len == 0) return 0;
    size_t lo = 0, hi = g_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return 0;
    const llgo2_pcln_entry* e = &g_pcln_entries[lo - 1];
    if (pc < e->start || pc >= e->end) return 0;

    uint32_t cur_file_idx = 0;
    int64_t cur_line = 0;
    if (!e->stream) {
        cur_file_idx = e->inline_val >> 19;
        cur_line = (int64_t)(e->inline_val & 0x7FFFFu);
    } else {
        const uint8_t* p = e->stream;
        cur_file_idx = (uint32_t)pcln_read_uleb(&p);
        cur_line = (int64_t)pcln_read_uleb(&p);
        uintptr_t cur_pc = e->start;
        uint32_t pending_file_idx = cur_file_idx;
        for (;;) {
            uint8_t b = *p++;
            if (b == 0) break;
            if (b == 1) {
                pending_file_idx = (uint32_t)pcln_read_uleb(&p);
                continue;
            }
            uint64_t pc_steps = 0;
            int64_t line_delta = 0;
            if (b >= 0x20u) {
                uint32_t v = (uint32_t)(b - 0x20u);
                pc_steps = (uint64_t)((v >> 4) + 1u);
                line_delta = (int64_t)(v & 15u) - 4;
            } else if (b == 0x1Fu) {
                pc_steps = pcln_read_uleb(&p);
                line_delta = pcln_read_sleb(&p);
            } else {
                pc_steps = (uint64_t)(b - 1u);
                line_delta = pcln_read_sleb(&p);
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

__attribute__((weak)) const char* const __llgo2_main_pkg_prefix = NULL;

int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out) {
    if (entry_out) *entry_out = 0;
    if (!pc || !out || cap <= 0) return 0;
#if defined(__APPLE__) || defined(__linux__)
    Dl_info info;
    if (dladdr((const void*)pc, &info) != 0) {
        if (entry_out) *entry_out = (uintptr_t)info.dli_saddr;
        const char* s = info.dli_sname ? info.dli_sname : info.dli_fname;
        if (s) {
            const char* mp = __llgo2_main_pkg_prefix;
            if (mp && mp[0]) {
                size_t mplen = strlen(mp);
                if (strncmp(s, mp, mplen) == 0) {
                    const char* rest = s + mplen;
                    size_t rlen = strlen(rest);
                    size_t n = 5 + rlen;
                    if ((int64_t)n >= cap) n = (size_t)(cap - 1);
                    if (n >= 5) {
                        memcpy(out, "main.", 5);
                        memcpy(out + 5, rest, n - 5);
                    } else {
                        memcpy(out, "main.", n);
                    }
                    out[n] = '\0';
                    return (int64_t)n;
                }
            }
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
#else
    ".globl __llgo2_sigpanic_trampoline\n"
    "__llgo2_sigpanic_trampoline:\n"
#endif
    "  .cfi_startproc\n"
    "  .cfi_def_cfa x29, 16\n"
    "  .cfi_offset x30, -8\n"
    "  .cfi_offset x29, -16\n"
#ifdef __APPLE__
    "  bl ___llgo2_sigpanic_throw\n"
#else
    "  bl __llgo2_sigpanic_throw\n"
#endif
    "  brk #1\n"
    "  .cfi_endproc\n"
);
#elif defined(__x86_64__)
extern void __llgo2_sigpanic_trampoline(void);
__asm__(
    ".text\n"
    ".p2align 4\n"
#ifdef __APPLE__
    ".globl ___llgo2_sigpanic_trampoline\n"
    "___llgo2_sigpanic_trampoline:\n"
#else
    ".globl __llgo2_sigpanic_trampoline\n"
    "__llgo2_sigpanic_trampoline:\n"
#endif
    "  .cfi_startproc\n"
    "  .cfi_def_cfa %rsp, 8\n"
#ifdef __APPLE__
    "  callq ___llgo2_sigpanic_throw\n"
#else
    "  callq __llgo2_sigpanic_throw\n"
#endif
    "  ud2\n"
    "  .cfi_endproc\n"
);
#endif

static _Atomic int32_t g_fault_handler_installed = 0;

static void llgo2_fault_sigaction(int sig, siginfo_t* si, void* uap) {
    bool pof = tls_cur_coro ? (tls_cur_coro->panic_on_fault != 0) : (tls_panic_on_fault != 0);
    if (!pof) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    uintptr_t faddr = (uintptr_t)(si ? si->si_addr : NULL);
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
    uintptr_t new_sp = (orig_sp - 16u) & ~(uintptr_t)15u;
    ((uintptr_t*)new_sp)[0] = (uintptr_t)uc->uc_mcontext.regs[29];
    ((uintptr_t*)new_sp)[1] = (fpc == faddr) ? (uintptr_t)uc->uc_mcontext.regs[30] : (fpc + 4u);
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
    if (atomic_exchange_explicit(&g_fault_handler_installed, 1, memory_order_acq_rel) == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = llgo2_fault_sigaction;
        sa.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigaction(SIGSEGV, &sa, NULL);
        sigaction(SIGBUS, &sa, NULL);
    }
}
#endif

int32_t __llgo2_set_panic_on_fault(int32_t v) {
#if LLGO2_HAS_PTHREAD && defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH && (defined(__APPLE__) || defined(__linux__))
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
