// All-goroutine / all-thread stack capture for runtime.Stack(buf, true).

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
        if (c && c->is_system) continue;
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
        if (c && c->is_system) continue;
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
        if (c && c->is_system) continue;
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
        if (c && c->is_system) continue;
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
                if (c->done || c->is_system) continue;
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

