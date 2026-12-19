// --- Cooperative Safepoint STW & Precise Root Scan Helpers ---

static llgo2_finalizer* g_gc_ready_buf = NULL;
static size_t           g_gc_ready_cap_bytes = 0;

typedef struct llgo2_fin_inflight {
    struct llgo2_fin_inflight* next;
    llgo2_finalizer*           arr;
    int64_t                    len;
} llgo2_fin_inflight;

static llgo2_fin_inflight* g_gc_fin_inflight = NULL;

static bool gc_any_mcache_in_alloc(void) {
    for (llgo2_tls_mcache* mc = __atomic_load_n(&g_gc_mcaches, __ATOMIC_ACQUIRE); mc != NULL; mc = mc->next) {
        if (atomic_load_explicit(&mc->in_alloc, memory_order_acquire) != 0u) return true;
    }
    return false;
}

typedef struct {
    uint64_t t_start_ns;
    int32_t  n_c_marked;
    int32_t  c_marked[LLGO2_MAX_M_STATES];
} gc_stw_state;

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_stw_enter(gc_stw_state* st, bool caller_is_mutator) {
    memset(st, 0, sizeof(*st));
    extern void __llgo2_coro_pool_lock(void);
    extern void __llgo2_coro_pool_unlock(void);
    st->t_start_ns = gc_now_ns();

    // Serialize with any in-flight BeforeFork..AfterFork BEFORE publishing
    // g_gc_stw_active = 1 so no thread holding gc_hard_lock() across fork()
    // can ever overlap with STW (eliminates AB-BA fork vs GC STW deadlock).
#if LLGO2_HAS_PTHREAD
    atomic_fetch_or_explicit(&g_gc_fork_state, LLGO2_FORK_STW_WANT, memory_order_acq_rel);
    for (;;) {
        uint32_t fst = atomic_load_explicit(&g_gc_fork_state, memory_order_acquire);
        if (fst == LLGO2_FORK_STW_WANT) break;
        llgo2_futex_wait_timeout(&g_gc_fork_state, fst, 1000000LL);
    }
#endif

    // Deadlock-free Cooperative Safepoint STW:
    // Publish g_gc_stw_active = 1 and __llgo2_preempt_flag = 1 BEFORE acquiring
    // any runtime locks (g_gc_mu / g_sched_mu / g_cleanup_mu / g_coro_pool_mu /
    // g_m_states_spin) so no mutator holding or waiting on a runtime lock can
    // deadlock with GC.
    atomic_store_explicit(&g_gc_stw_active, 1u, memory_order_seq_cst);
    atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_seq_cst);

#if LLGO2_HAS_OS
    llgo2_m_state* self_m = caller_is_mutator ? __llgo2_cur_m() : NULL;
    uint64_t c_mark_time[LLGO2_MAX_M_STATES];
    uint8_t  c_is_marked[LLGO2_MAX_M_STATES];
    memset(c_mark_time, 0, sizeof(c_mark_time));
    memset(c_is_marked, 0, sizeof(c_is_marked));

    for (int attempt = 0; ; attempt++) {
        // Re-assert preempt flag in case a mutator raced clearing it before seeing g_gc_stw_active.
        atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);
        int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        if (m_hi > LLGO2_MAX_M_STATES) m_hi = LLGO2_MAX_M_STATES;
        bool all_safe = true;
        bool any_c_draining = false;
        uint64_t now_ns = 0;

        for (int32_t i = 0; i < m_hi; i++) {
            llgo2_m_state* m = llgo2_m_state_at(i);
            if (!m || m == self_m) continue;
            if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0u) continue;
            if (atomic_load_explicit(&m->gc_idle, memory_order_seq_cst) != 0u) continue;
            if (atomic_load_explicit(&m->in_c_since, memory_order_acquire) != 0u) {
                // Asymmetric store-buffer barrier for Tier-1 inline C calls:
                // Set LLGO2_DETACH_GC_STW in m->detached so any future emitExitC traps into
                // __llgo2_exitsyscall_slow -> llgo2_gc_wait_stw_done(), wait >= 2 us for any
                // in-flight emitExitC store buffer to drain, then re-verify in_c_since != 0.
                if (now_ns == 0) now_ns = gc_now_ns();
                if (!c_is_marked[i]) {
                    atomic_fetch_or_explicit(&m->detached, LLGO2_DETACH_GC_STW, memory_order_seq_cst);
                    st->c_marked[st->n_c_marked++] = i;
                    c_is_marked[i] = 1;
                    c_mark_time[i] = now_ns ? now_ns : 1u;
                    all_safe = false;
                    any_c_draining = true;
                } else if (c_mark_time[i] == 0u) {
                    c_mark_time[i] = now_ns ? now_ns : 1u;
                    all_safe = false;
                    any_c_draining = true;
                } else if (now_ns - c_mark_time[i] < 2000u) {
                    all_safe = false;
                    any_c_draining = true;
                }
                continue;
            }
            if (c_mark_time[i] != 0u) {
                c_mark_time[i] = 0u;
            }
            all_safe = false;
        }

        if (all_safe) {
            bool busy = gc_any_mcache_in_alloc() ||
                        (atomic_load_explicit(&g_mprof_ht_mu.state, memory_order_acquire) != 0u) ||
                        (atomic_load_explicit(&g_gc_work_mu.state, memory_order_acquire) != 0u) ||
                        (atomic_load_explicit(&g_gc_empty_mu.state, memory_order_acquire) != 0u);
            if (!busy) {
                // Acquire runtime locks in strict canonical order now that all Ms are parked.
                gc_hard_lock();
                SCHED_LOCK();
                llgo2_os_mutex_lock(&g_cleanup_mu);
                __llgo2_coro_pool_lock();
                llgo2_m_states_lock();

                // Re-verify no brand-new M snuck in right before llgo2_m_states_lock().
                int32_t m_hi2 = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
                if (m_hi2 > LLGO2_MAX_M_STATES) m_hi2 = LLGO2_MAX_M_STATES;
                bool still_safe = !gc_any_mcache_in_alloc() &&
                                  (atomic_load_explicit(&g_mprof_ht_mu.state, memory_order_acquire) == 0u) &&
                                  (atomic_load_explicit(&g_gc_work_mu.state, memory_order_acquire) == 0u) &&
                                  (atomic_load_explicit(&g_gc_empty_mu.state, memory_order_acquire) == 0u);
                for (int32_t i = 0; still_safe && i < m_hi2; i++) {
                    llgo2_m_state* m = llgo2_m_state_at(i);
                    if (!m || m == self_m) continue;
                    if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0u) continue;
                    if (atomic_load_explicit(&m->gc_idle, memory_order_seq_cst) != 0u) continue;
                    if (c_is_marked[i] && c_mark_time[i] != 0u &&
                        atomic_load_explicit(&m->in_c_since, memory_order_acquire) != 0u) {
                        continue;
                    }
                    still_safe = false;
                }
                if (still_safe) {
                    atomic_store_explicit(&g_gc_stw_owner_tls, (uintptr_t)&__llgo2_tls, memory_order_relaxed);
                    LLGO2_TSAN_ACQUIRE(&g_gc_stw_active);
                    break;
                }

                llgo2_m_states_unlock();
                __llgo2_coro_pool_unlock();
                llgo2_os_mutex_unlock(&g_cleanup_mu);
                SCHED_UNLOCK();
                gc_hard_unlock();
            }
        }
        if (attempt < 1024 || (any_c_draining && attempt < 2048)) {
            llgo2_cpu_pause();
        } else {
            llgo2_os_yield();
        }
    }
#else
    (void)caller_is_mutator;
    gc_hard_lock();
    SCHED_LOCK();
    __llgo2_coro_pool_lock();
    llgo2_m_states_lock();
    atomic_store_explicit(&g_gc_stw_owner_tls, (uintptr_t)&__llgo2_tls, memory_order_relaxed);
#endif
}

static LLGO2_COLD_SIZE __attribute__((noinline)) uint64_t gc_stw_leave_keep_hard_lock(gc_stw_state* st, bool rebuild_fin_ht) {
    extern void __llgo2_coro_pool_unlock(void);
    for (int32_t k = 0; k < st->n_c_marked; k++) {
        llgo2_m_state* m = llgo2_m_state_at(st->c_marked[k]);
        if (m) atomic_fetch_and_explicit(&m->detached, ~LLGO2_DETACH_GC_STW, memory_order_release);
    }
    // Leave __llgo2_preempt_flag set so cooperative coro loops returning from
    // runtime.GC() still observe pending sysmon preemption ticks (__llgo2_yield
    // clears __llgo2_preempt_flag on the next poll).
    atomic_store_explicit(&g_gc_stw_owner_tls, 0u, memory_order_relaxed);
    LLGO2_TSAN_RELEASE(&g_gc_stw_active);
    atomic_store_explicit(&g_gc_stw_active, 0u, memory_order_release);
#if LLGO2_HAS_PTHREAD
    atomic_fetch_and_explicit(&g_gc_fork_state, ~LLGO2_FORK_STW_WANT, memory_order_release);
    llgo2_futex_wake(&g_gc_fork_state, 256);
#endif
    llgo2_futex_wake(&g_gc_stw_active, 256);
    uint64_t elapsed = gc_now_ns() - st->t_start_ns;
    llgo2_m_states_unlock();
    if (rebuild_fin_ht && g_fin_ht_cap > 0) fin_ht_rebuild_locked();
    __llgo2_coro_pool_unlock();
#if LLGO2_HAS_OS
    llgo2_os_mutex_unlock(&g_cleanup_mu);
#endif
    SCHED_UNLOCK();
    return elapsed;
}

static inline void gc_scan_dstack_frames(gc_mark_ctx* mc, llgo2_dstack_frame* top) {
    for (llgo2_dstack_frame* f = top; f != NULL; f = f->prev) {
        uint64_t bm = f->bitmap;
        if (bm == 0u) continue;
        void** words = (void**)((uint8_t*)f + sizeof(llgo2_dstack_frame));
        while (bm != 0u) {
            unsigned bit = (unsigned)__builtin_ctzll(bm);
            bm &= bm - 1u;
            void* p = words[bit];
            if (p) gc_mark_ptr_fast(mc, p, NULL);
        }
    }
}

static inline void gc_scan_cframe_frames(gc_mark_ctx* mc, llgo2_cframe_hdr* top) {
    for (llgo2_cframe_hdr* f = top; f != NULL; f = f->prev) {
        uint64_t bm = f->bitmap;
        if (bm == 0u) continue;
        void** words = (void**)((uint8_t*)f + sizeof(llgo2_cframe_hdr));
        while (bm != 0u) {
            unsigned bit = (unsigned)__builtin_ctzll(bm);
            bm &= bm - 1u;
            void* p = words[bit];
            if (p) gc_mark_ptr_fast(mc, p, NULL);
        }
    }
}

static __attribute__((noinline)) void gc_scan_all_roots_stw(gc_mark_ctx* mc, bool caller_is_mutator) {
    // 1. Exact global pointer roots (materialize lazy pkg_ctor batches on first GC).
    if (__builtin_expect(g_gc_global_batches_len != 0, 0)) {
        gc_materialize_global_batches();
    }
    for (int64_t i = 0; i < g_gc_num_globals; i++) {
        gc_scan_region_exact(mc, g_gc_globals[i].addr, g_gc_globals[i].ptrdata, g_gc_globals[i].bitmap, NULL);
    }

    // 1b. Exact 2B shadow-stack frames & EH catch chains across all live Ms (zero conservative scanning!).
#if LLGO2_HAS_OS
    llgo2_m_state* self_m = caller_is_mutator ? __llgo2_cur_m() : NULL;
    int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
    if (m_hi > LLGO2_MAX_M_STATES) m_hi = LLGO2_MAX_M_STATES;
    for (int32_t i = 0; i < m_hi; i++) {
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m || atomic_load_explicit(&m->in_use, memory_order_acquire) == 0u) continue;
        if (m->gc_frame_slot != NULL) {
            llgo2_gc_frame* top = (atomic_load_explicit(&m->gc_idle, memory_order_acquire) != 0u)
                                  ? m->idle_gc_frame
                                  : *m->gc_frame_slot;
            if (top != NULL) gc_scan_shadow_frames(mc, top);
        }
        if (m->tls_state != NULL) {
            if (m->tls_state->susp_frame != NULL) {
                gc_mark_ptr(mc, (void*)m->tls_state->susp_frame);
            }
            if (m->tls_state->dstack_top != NULL) {
                gc_scan_dstack_frames(mc, m->tls_state->dstack_top);
            }
            if (m->tls_state->cframe_top != NULL) {
                gc_scan_cframe_frames(mc, m->tls_state->cframe_top);
            }
        }
        if (m->eh_catch_slot != NULL) {
            void* eh_top = *m->eh_catch_slot;
            if (eh_top != NULL) gc_scan_eh_catch_chain(mc, eh_top);
        }
    }
    // Also cover a calling mutator thread that didn't claim a dedicated M slot (fallback to M0).
    if (caller_is_mutator && (self_m == NULL || self_m->gc_frame_slot != &__llgo2_tls.gc_frame)) {
        if (__llgo2_tls.gc_frame != NULL) gc_scan_shadow_frames(mc, __llgo2_tls.gc_frame);
        if (__llgo2_tls.susp_frame != NULL) gc_mark_ptr(mc, (void*)__llgo2_tls.susp_frame);
        if (__llgo2_tls.dstack_top != NULL) gc_scan_dstack_frames(mc, __llgo2_tls.dstack_top);
        if (__llgo2_tls.cframe_top != NULL) gc_scan_cframe_frames(mc, __llgo2_tls.cframe_top);
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        if (tls_eh_catch_top != NULL) gc_scan_eh_catch_chain(mc, (void*)tls_eh_catch_top);
#else
        if (__llgo2_tls.eh_catch_top != NULL) gc_scan_eh_catch_chain(mc, __llgo2_tls.eh_catch_top);
#endif
    }
#else
    (void)caller_is_mutator;
    if (__llgo2_tls.gc_frame != NULL) gc_scan_shadow_frames(mc, __llgo2_tls.gc_frame);
    if (__llgo2_tls.susp_frame != NULL) gc_mark_ptr(mc, (void*)__llgo2_tls.susp_frame);
    if (__llgo2_tls.dstack_top != NULL) gc_scan_dstack_frames(mc, __llgo2_tls.dstack_top);
    if (__llgo2_tls.cframe_top != NULL) gc_scan_cframe_frames(mc, __llgo2_tls.cframe_top);
    if (__llgo2_tls.eh_catch_top != NULL) gc_scan_eh_catch_chain(mc, __llgo2_tls.eh_catch_top);
#endif

    // 2. Exact stackless coroutine frames + parked/runnable goroutine shadow frames + saved defers.
    extern void __llgo2_coro_gc_mark_tls(void* wl_ptr,
                                         void (*mark_fn)(void*, void*),
                                         void (*scan_frames_fn)(void*, llgo2_gc_frame*),
                                         void (*scan_eh_fn)(void*, void*));
    __llgo2_coro_gc_mark_tls(mc,
                             (void (*)(void*, void*))gc_mark_ptr,
                             (void (*)(void*, llgo2_gc_frame*))gc_scan_shadow_frames,
                             (void (*)(void*, void*))gc_scan_eh_catch_chain);
    extern void __llgo2_coro_defers_gc_mark(void* wl_ptr, void (*mark_fn)(void*, void*));
    __llgo2_coro_defers_gc_mark(mc, (void (*)(void*, void*))gc_mark_ptr);

    // 3b. Registered finalizer/cleanup closures (NOT the watched objects) + in-flight ready finalizers.
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active) {
            if (g_finalizers[i].fv) gc_mark_ptr(mc, g_finalizers[i].fv);
            if (g_finalizers[i].iface_tab) gc_mark_ptr(mc, g_finalizers[i].iface_tab);
        }
    }
    for (llgo2_fin_inflight* inf = g_gc_fin_inflight; inf != NULL; inf = inf->next) {
        for (int64_t i = 0; i < inf->len; i++) {
            if (inf->arr[i].fv) gc_mark_ptr(mc, inf->arr[i].fv);
            if (inf->arr[i].iface_tab) gc_mark_ptr(mc, inf->arr[i].iface_tab);
            if (!inf->arr[i].is_zero_arg && inf->arr[i].obj) gc_mark_ptr(mc, inf->arr[i].obj);
        }
    }
#if LLGO2_HAS_OS
    for (int64_t i = g_cleanup_q_head; i < g_cleanup_q_tail; i++) {
        const llgo2_finalizer* qf = &g_cleanup_q[i % g_cleanup_q_cap];
        if (qf->fv) gc_mark_ptr(mc, qf->fv);
        if (qf->iface_tab) gc_mark_ptr(mc, qf->iface_tab);
        if (!qf->is_zero_arg && qf->obj) gc_mark_ptr(mc, qf->obj);
    }
    if (g_cleanup_in_flight > 0) {
        if (g_cleanup_cur.fv) gc_mark_ptr(mc, g_cleanup_cur.fv);
        if (g_cleanup_cur.iface_tab) gc_mark_ptr(mc, g_cleanup_cur.iface_tab);
        if (!g_cleanup_cur.is_zero_arg && g_cleanup_cur.obj) gc_mark_ptr(mc, g_cleanup_cur.obj);
    }
#endif
}

// --- Full GC Cycle: Concurrent Tri-Color (Auto) or Synchronous Parallel (runtime.GC) ---

static inline void gc_flush_mcache_stats_stw(llgo2_tls_mcache* mc) {
    gc_flush_mcache_tlab_stw(mc);
    uint64_t cnt = atomic_exchange_explicit(&mc->pending_allocs, 0u, memory_order_relaxed);
    uint64_t bytes = atomic_exchange_explicit(&mc->pending_bytes, 0u, memory_order_relaxed);
    mc->since_flush_bytes = 0;
    if (cnt > 0) atomic_fetch_add_explicit(&g_llgo2_total_mallocs, cnt, memory_order_relaxed);
    if (bytes > 0) atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, bytes, memory_order_relaxed);
}

static void gc_madvise_free_bytes(void* p, size_t bytes) {
    if (!p || bytes == 0) return;
#if LLGO2_HAS_WINDOWS
    VirtualAlloc(p, bytes, MEM_RESET, PAGE_READWRITE);
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
    madvise(p, bytes, MADV_FREE_REUSABLE);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    madvise(p, bytes, MADV_DONTNEED);
#endif
}

static llgo2_gc_chunk* gc_reap_empty_chunks_locked(void) {
    llgo2_gc_chunk* dead_chunks = NULL;
    llgo2_gc_chunk** cp = &g_gc_chunks;
    while (*cp != NULL) {
        llgo2_gc_chunk* ch = *cp;
        if (ch != g_gc_cur_chunk && ch->live_spans == 0 && ch->bump_off >= ch->size) {
            llgo2_gc_span** fp = &g_gc_free_spans;
            while (*fp != NULL) {
                if ((*fp)->chunk == ch) {
                    llgo2_gc_span* ds = *fp;
                    *fp = ds->bin_next;
                    g_gc_free_span_count--;
                    gc_free_span_struct_locked(ds);
                } else {
                    fp = &(*fp)->bin_next;
                }
            }
            *cp = ch->next;
            ch->next = dead_chunks;
            dead_chunks = ch;
            atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)ch->size, memory_order_relaxed);
        } else {
            cp = &ch->next;
        }
    }
    return dead_chunks;
}

typedef struct {
    llgo2_page_chunk* pch;
    uint16_t          start;
    uint16_t          len;
} gc_scav_page_run;

// Perform OS madvise reclamation on pre-reserved page runs and detached idle
// small spans OUTSIDE gc_hard_lock(), then briefly re-acquire gc_hard_lock()
// to publish free/scavenged bitmaps and return the small spans to g_gc_free_spans.
static void gc_madvise_and_return_scavenged(const gc_scav_page_run* runs, size_t n_runs,
                                            llgo2_gc_span* scav_small) {
    if (n_runs == 0 && scav_small == NULL) return;
    for (size_t i = 0; i < n_runs; i++) {
        void* adv_ptr = (void*)(runs[i].pch->base + ((size_t)runs[i].start << LLGO2_SPAN_SHIFT));
        size_t adv_bytes = (size_t)runs[i].len << LLGO2_SPAN_SHIFT;
        gc_madvise_free_bytes(adv_ptr, adv_bytes);
    }
    for (llgo2_gc_span* s = scav_small; s != NULL; s = s->bin_next) {
        gc_madvise_free_bytes((void*)s->base, LLGO2_SPAN_SIZE);
    }
    gc_hard_lock();
    for (size_t i = 0; i < n_runs; i++) {
        llgo2_page_chunk* pch = runs[i].pch;
        uint32_t end = (uint32_t)runs[i].start + (uint32_t)runs[i].len;
        for (uint32_t q = runs[i].start; q < end; q++) {
            uint64_t bit = 1ULL << (q & 63u);
            pch->free_bits[q >> 6] |= bit;
            pch->scavenged_bits[q >> 6] |= bit;
#if defined(__linux__) && LLGO2_HAS_PTHREAD
            pch->zero_bits[q >> 6] |= bit;
#endif
        }
        pch->free_pages += runs[i].len;
        g_page_free_pages += runs[i].len;
    }
    while (scav_small != NULL) {
        llgo2_gc_span* s = scav_small;
        scav_small = s->bin_next;
        s->scavenged = 1;
        if (s->chunk && s->chunk->live_spans > 0) s->chunk->live_spans--;
        s->bin_next = g_gc_free_spans;
        g_gc_free_spans = s;
        g_gc_free_span_count++;
    }
    gc_hard_unlock();
}

static void gc_release_dead_os_lists(llgo2_gc_span* dead_large, llgo2_page_chunk* dead_pchunks, llgo2_gc_chunk* dead_chunks) {
    while (dead_large != NULL) {
        llgo2_gc_span* s = dead_large;
        dead_large = s->all_next;
        gc_mmap_free_bytes((void*)s->base, s->npages << LLGO2_SPAN_SHIFT);
        gc_hard_lock();
        gc_free_span_struct_locked(s);
        gc_hard_unlock();
    }
    while (dead_pchunks != NULL) {
        llgo2_page_chunk* pch = dead_pchunks;
        dead_pchunks = pch->next;
        gc_mmap_free_bytes(pch->raw_base, pch->raw_size);
        free(pch);
    }
    while (dead_chunks != NULL) {
        llgo2_gc_chunk* ch = dead_chunks;
        dead_chunks = ch->next;
        gc_mmap_free_bytes((void*)ch->base, ch->size);
        free(ch);
    }
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_collect_cycle(bool concurrent, bool caller_is_mutator) {
#if LLGO2_HAS_OS
    // Mark calling mutator gc_idle while waiting on g_gc_cycle_mu so an in-progress
    // STW by another thread can park us without deadlocking on g_gc_cycle_mu!
    llgo2_m_state* cycle_m = caller_is_mutator ? __llgo2_cur_m() : NULL;
    if (cycle_m) llgo2_m_enter_gc_idle(cycle_m);
    llgo2_os_mutex_lock(&g_gc_cycle_mu);
    if (cycle_m) atomic_fetch_sub_explicit(&cycle_m->gc_idle, 1u, memory_order_seq_cst);
    // Lazily spawn parallel mark/sweep helpers once heap grows past 512 KiB (64 spans).
    if (g_gc_span_count >= 64u) {
        gc_ensure_workers_started();
    }
#else
    concurrent = false;
#endif
    atomic_store_explicit(&g_gc_active_atomic, 1u, memory_order_release);
    atomic_store_explicit(&g_gc_in_progress, 1u, memory_order_release);
    atomic_store_explicit(&g_gc_alloc_since_gc, 0, memory_order_relaxed);

    gc_stw_state stw;
    uint64_t stw1_ns = 0;

#if LLGO2_HAS_OS
    if (concurrent) {
        // ======================= STW 1: Mark Setup & Root Scan =======================
        gc_stw_enter(&stw, false);
        gc_run_pool_cleanup_stw();
        for (llgo2_tls_mcache* mc = g_gc_mcaches; mc != NULL; mc = mc->next) {
            gc_flush_mcache_stats_stw(mc);
            mc->wb_len = 0;
        }
        uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_acquire);
        uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_acquire);
        size_t stw1_spans = g_gc_span_count;
        bool has_heap = (stw1_spans > 0 && min_a < max_a);
        if (has_heap) {
            atomic_store_explicit(&__llgo2_wb_enabled, 1u, memory_order_release);
            atomic_store_explicit(&g_gc_alloc_black, 1u, memory_order_release);
            gc_mark_ctx root_mc = { NULL, NULL, min_a, max_a, false, false, false, NULL };
            gc_scan_all_roots_stw(&root_mc, false);
            gc_mctx_flush(&root_mc);
        }
        stw1_ns = gc_stw_leave_keep_hard_lock(&stw, false);
        gc_hard_unlock(); // Mutators resume immediately with full allocation & WB!

        if (has_heap) {
            // ================= Concurrent Parallel Mark (0 ms STW!) ==================
            int max_h = gc_max_helpers_for_gomaxprocs();
            int conc_helpers = max_h > 1 ? (max_h / 2) : max_h;
            gc_run_parallel_mark(min_a, max_a, conc_helpers, stw1_spans, true);
        }
    }
#endif

    // =================== STW (Full Sync Mark OR STW2 Termination) ====================
    gc_stw_enter(&stw, caller_is_mutator);
    if (!concurrent) {
        gc_run_pool_cleanup_stw();
    }

    // Flush per-thread accounting, drain per-thread WB buffers (STW2), and detach active spans.
    uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_acquire);
    uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_acquire);
    bool has_heap = (g_gc_span_count > 0 && min_a < max_a);

    gc_mark_ctx root_mc = { NULL, NULL, min_a, max_a, false, false, false, NULL };
    for (llgo2_tls_mcache* mc = g_gc_mcaches; mc != NULL; mc = mc->next) {
        gc_flush_mcache_stats_stw(mc);
        if (concurrent && has_heap && mc->wb_len > 0) {
            uint32_t wn = mc->wb_len;
            if (wn > LLGO2_WB_BUF_CAP) wn = LLGO2_WB_BUF_CAP;
            for (uint32_t i = 0; i < wn; i++) {
                gc_mark_ptr(&root_mc, mc->wb_buf[i]);
            }
            mc->wb_len = 0;
        }
        if (mc->wb_wbuf != NULL) {
            gc_wbuf* wb = (gc_wbuf*)mc->wb_wbuf;
            mc->wb_wbuf = NULL;
            if (concurrent && has_heap && wb->len > 0) gc_wbuf_push_full(wb);
            else gc_wbuf_put_empty(wb);
        }
        for (uint32_t b = 0; b < LLGO2_NUM_BINS; b++) {
            if (mc->active[b]) {
                mc->active[b]->in_mcache = 0;
                mc->active[b] = NULL;
            }
            llgo2_gc_span* rs = mc->bin_reserve[b];
            mc->bin_reserve[b] = NULL;
            while (rs) {
                llgo2_gc_span* nxt = rs->bin_next;
                rs->bin_next = NULL;
                rs->in_mcache = 0;
                rs = nxt;
            }
        }
        for (uint32_t p = 0; p <= LLGO2_MCACHE_LARGE_MAX_PGS; p++) {
            mc->large_cache[p] = NULL;
        }
    }

    if (has_heap) {
        // Scan roots (for sync mode: full root scan; for concurrent STW2: fast <30 us safety rescan).
        gc_scan_all_roots_stw(&root_mc, caller_is_mutator);
        gc_mctx_flush(&root_mc);

        // Drain worklist (parallel only for sync GC or large residual STW2 to avoid
        // waking sleeping helper threads for tiny residual work under contention).
#if LLGO2_HAS_OS
        if (!concurrent || atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire) >= 32u) {
            gc_run_parallel_mark(min_a, max_a, gc_max_helpers_for_gomaxprocs(), g_gc_span_count, false);
        } else {
            gc_worker_drain_loop(min_a, max_a, false, false);
        }
#else
        gc_worker_drain_loop(min_a, max_a, false, false);
#endif

        // 4a. Go finalizer dependency ordering (A -> B: mark B so finalA runs before finalB).
        if (g_fin_len > 0) {
            bool marked_any = false;
            for (int64_t i = 0; i < g_fin_len; i++) {
                if (!g_finalizers[i].active || g_finalizers[i].is_zero_arg) continue;
                llgo2_gc_span* fs = NULL;
                uint32_t fslot = 0;
                if (gc_obj_resolve((uintptr_t)g_finalizers[i].obj, &fs, &fslot) && !gc_obj_is_marked(fs, fslot)) {
                    if (fs->is_scan) {
                        gc_scan_span_obj(&root_mc, fs, fslot);
                        marked_any = true;
                    }
                }
            }
            if (marked_any) {
                gc_mctx_flush(&root_mc);
                gc_worker_drain_loop(min_a, max_a, false, false);
            }
        }

        // 4b. Clear weak pointers targeting unmarked objects in O(1) per entry.
        for (int64_t i = 0; i < g_weak_len; i++) {
            if (g_weak_entries[i].active && g_weak_entries[i].span != NULL &&
                !gc_obj_is_marked(g_weak_entries[i].span, g_weak_entries[i].slot)) {
                atomic_store_explicit(g_weak_entries[i].cell, NULL, memory_order_release);
                g_weak_entries[i].active = 0;
            }
        }
        if (g_weak_len > 64) {
            int64_t w = 0;
            for (int64_t i = 0; i < g_weak_len; i++) {
                if (g_weak_entries[i].active) g_weak_entries[w++] = g_weak_entries[i];
            }
            g_weak_len = w;
        }
    }

    // Turn off concurrent WB & alloc-black before sweeping.
    if (concurrent) {
        atomic_store_explicit(&__llgo2_wb_enabled, 0u, memory_order_release);
        atomic_store_explicit(&g_gc_alloc_black, 0u, memory_order_release);
    }

    // 5a. Detach ready finalizers/cleanups in O(F) and keep finalized objects alive this cycle.
    if (g_fin_len > 0) {
        size_t need_ready = (size_t)g_fin_len * sizeof(llgo2_finalizer);
        if (need_ready > g_gc_ready_cap_bytes) {
            size_t alloc_bytes = need_ready < 4096u ? 4096u : need_ready * 2u;
            llgo2_finalizer* nb = (llgo2_finalizer*)gc_mmap_alloc_bytes(alloc_bytes);
            if (nb) {
                gc_mmap_free_bytes(g_gc_ready_buf, g_gc_ready_cap_bytes);
                g_gc_ready_buf = nb;
                g_gc_ready_cap_bytes = alloc_bytes;
            }
        }
    }
    int64_t ready_len = 0;
    int64_t ready_cap = (int64_t)(g_gc_ready_cap_bytes / sizeof(llgo2_finalizer));
    bool fin_compacted_need_ht = false;
    if (g_fin_len > 0 && has_heap) {
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (!g_finalizers[i].active) continue;
            llgo2_gc_span* fs = NULL;
            uint32_t fslot = 0;
            if (!gc_obj_resolve((uintptr_t)g_finalizers[i].obj, &fs, &fslot)) continue;
            if (!gc_obj_is_marked(fs, fslot)) {
                if (g_gc_ready_buf && ready_len < ready_cap) {
                    g_gc_ready_buf[ready_len++] = g_finalizers[i];
                }
                g_finalizers[i].active = 0;
                fin_compacted_need_ht = true;
                if (!g_finalizers[i].is_zero_arg) {
                    gc_obj_set_marked(fs, fslot);
                }
            }
        }
    }

    // 5b. Parallel word-level bitmap sweep across g_gc_spans + fast compaction.
    memset(g_gc_partial_spans, 0, sizeof(g_gc_partial_spans));
#if LLGO2_HAS_OS
    gc_run_parallel_sweep(g_gc_span_count);
#else
    gc_worker_sweep_loop(g_gc_span_count);
#endif

    int64_t live_bytes = 0;
    llgo2_gc_span* dead_large_spans = NULL;
    llgo2_gc_span* empty_small_spans = NULL;
    size_t write_idx = 0;
    for (size_t i = 0; i < g_gc_span_count; i++) {
        llgo2_gc_span* s = g_gc_spans[i];
        s->bin_next = NULL;
        if (s->is_large) {
            if (!s->large_marked || s->large_in_cache) {
                bool was_cached = (s->large_in_cache != 0);
                s->large_in_cache = 0;
                s->large_marked = 0;
                if (!was_cached) {
                    if (s->mprof_cnt > 0) {
                        (void)gc_mprof_free_stw((void*)s->base);
                        s->mprof_cnt = 0;
                    }
                    g_gc_freed_objs++;
                }
                gc_radix_unregister_span_locked(s);
                size_t map_bytes = s->npages << LLGO2_SPAN_SHIFT;
                if (s->npages <= LLGO2_LARGE_CACHE_MAX_PGS &&
                    g_gc_large_cache_bytes + map_bytes <= LLGO2_LARGE_CACHE_MAX_BYTES) {
                    s->idle_cycles = 0;
                    s->all_next = g_gc_large_cache[s->npages];
                    g_gc_large_cache[s->npages] = s;
                    g_gc_large_cache_bytes += map_bytes;
                } else if (s->page_chunk != NULL) {
                    // Return to coalescing 4 MiB page pool (zero munmap, instant multi-size reuse!).
                    gc_page_free_locked(s->page_chunk, s->page_idx, s->npages);
                    gc_free_span_struct_locked(s);
                } else {
                    s->all_next = dead_large_spans;
                    dead_large_spans = s;
                    atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
                }
            } else {
                s->large_marked = 0;
                live_bytes += (int64_t)s->elem_size;
                g_gc_spans[write_idx++] = s;
            }
            continue;
        }
        g_gc_freed_objs += (int64_t)s->sweep_freed;
        if (s->live_count == 0) {
            gc_radix_unregister_span_locked(s);
            s->all_next = empty_small_spans;
            empty_small_spans = s;
        } else {
            live_bytes += (int64_t)s->live_count * (int64_t)s->elem_size;
            if (s->scan_word < s->n_words) {
                s->bin_next = g_gc_partial_spans[s->bin];
                g_gc_partial_spans[s->bin] = s;
            }
            g_gc_spans[write_idx++] = s;
        }
    }
    g_gc_span_count = write_idx;

    int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_relaxed);
    atomic_store_explicit(&g_gc_live_bytes_atomic, live_bytes, memory_order_relaxed);
    atomic_store_explicit(&g_gc_next_threshold, gc_compute_threshold(live_bytes, pct), memory_order_release);

    if (g_fin_len > 32) {
        int64_t w = 0;
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (g_finalizers[i].active) g_finalizers[w++] = g_finalizers[i];
        }
        if (w != g_fin_len) fin_compacted_need_ht = true;
        g_fin_len = w;
    }
    uint64_t cycle_num = (uint64_t)atomic_fetch_add_explicit(&g_gc_cycles, 1, memory_order_release) + 1u;

    uint64_t stw2_ns = gc_stw_leave_keep_hard_lock(&stw, fin_compacted_need_ht);
    gc_record_cycle_pause(cycle_num, stw1_ns, stw2_ns);

    // Recycle empty small spans into free pool; release large scan_slots buffers
    // once free pool headroom is filled so idle spans do not pin C heap metadata.
    while (empty_small_spans != NULL) {
        llgo2_gc_span* s = empty_small_spans;
        empty_small_spans = s->all_next;
        s->all_next = NULL;
        s->mprof_cnt = 0;
        s->scavenged = 0;
        s->idle_cycles = 0;
        if (s->scan_slots && g_gc_free_span_count >= 64u) {
            free(s->scan_slots);
            s->scan_slots = NULL;
            s->scan_slots_cap = 0;
        }
        if (s->chunk && s->chunk->live_spans > 0) s->chunk->live_spans--;
        s->bin_next = g_gc_free_spans;
        g_gc_free_spans = s;
        g_gc_free_span_count++;
    }
    llgo2_gc_chunk* dead_chunks = (g_gc_free_span_count > 64u) ? gc_reap_empty_chunks_locked() : NULL;

    // Decay idle cached large spans (unused for >= 3 consecutive GC cycles) back
    // to the coalescing page pool so burst large buffers don't pin RSS forever.
    if (g_gc_large_cache_bytes > 0) {
        for (size_t np = 1; np <= LLGO2_LARGE_CACHE_MAX_PGS; np++) {
            llgo2_gc_span** lp = &g_gc_large_cache[np];
            while (*lp != NULL) {
                llgo2_gc_span* ls = *lp;
                if (ls->idle_cycles < 255u) ls->idle_cycles++;
                if (ls->idle_cycles >= 3u) {
                    *lp = ls->all_next;
                    ls->all_next = NULL;
                    size_t map_bytes = ls->npages << LLGO2_SPAN_SHIFT;
                    if (g_gc_large_cache_bytes >= map_bytes) g_gc_large_cache_bytes -= map_bytes;
                    else g_gc_large_cache_bytes = 0;
                    if (ls->page_chunk != NULL) {
                        gc_page_free_locked(ls->page_chunk, ls->page_idx, ls->npages);
                        gc_free_span_struct_locked(ls);
                    } else {
                        ls->all_next = dead_large_spans;
                        dead_large_spans = ls;
                        atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
                    }
                    continue;
                }
                lp = &ls->all_next;
            }
        }
    }

    // Reserve idle free small spans inside partially empty 2 MiB chunks for
    // unlocked OS madvise scavenging (avoiding permanent RSS pinning on bursts).
    llgo2_page_chunk* dead_pchunks = NULL;
    llgo2_gc_span* scav_small_spans = NULL;
    gc_scav_page_run scav_page_runs[64];
    size_t n_scav_page_runs = 0;
    {
        int64_t mem_lim = atomic_load_explicit(&g_gc_mem_limit, memory_order_relaxed);
        bool has_mem_lim = (mem_lim > 0 && mem_lim < INT64_MAX);
        size_t keep_free_spans = has_mem_lim ? 16u : 64u;
        size_t small_scav_budget = (g_gc_free_span_count > keep_free_spans) ? (g_gc_free_span_count - keep_free_spans) : 0u;
        if (small_scav_budget > 128u) small_scav_budget = 128u;
        llgo2_gc_span** fp = &g_gc_free_spans;
        while (*fp != NULL) {
            llgo2_gc_span* s = *fp;
            if (!s->scavenged) {
                if (s->idle_cycles < 255u) s->idle_cycles++;
                if (small_scav_budget > 0 && s->idle_cycles >= 2u && s->chunk != NULL) {
                    *fp = s->bin_next;
                    g_gc_free_span_count--;
                    // Pin parent chunk while madvise runs outside gc_hard_lock().
                    s->chunk->live_spans++;
                    if (s->scan_slots) { free(s->scan_slots); s->scan_slots = NULL; s->scan_slots_cap = 0; }
                    s->bin_next = scav_small_spans;
                    scav_small_spans = s;
                    small_scav_budget--;
                    continue;
                }
            }
            fp = &s->bin_next;
        }

        // Scavenge completely empty 4 MiB coalescing page chunks beyond warm working-set headroom,
        // and reserve large contiguous free runs in partial chunks for unlocked madvise.
        size_t keep_free_pgs = (live_bytes > 0) ? ((size_t)live_bytes >> (LLGO2_SPAN_SHIFT + 1u)) : 0u;
        if (keep_free_pgs < 768u) keep_free_pgs = 768u;   // >= 6 MiB warm headroom (compact RSS, low page-fault churn)
        if (keep_free_pgs > 1536u) keep_free_pgs = 1536u; // <= 12 MiB cap
        if (has_mem_lim) {
            keep_free_pgs = 256u; // 2 MiB under explicit GOMEMLIMIT
        }
        size_t min_scav_run = has_mem_lim ? 16u : 128u; // 128 KiB under GOMEMLIMIT, 1 MiB default (preserves warm 64K spans)
        size_t scav_budget_pgs = (g_page_free_pages > keep_free_pgs) ? (g_page_free_pages - keep_free_pgs) : 0u;
        llgo2_page_chunk** pp = &g_page_chunks;
        while (*pp != NULL) {
            llgo2_page_chunk* pch = *pp;
            if (pch->free_pages == pch->total_pages) {
                pch->idle_cycles++;
                if (g_page_free_pages > keep_free_pgs &&
                    (pch->idle_cycles >= 1u || g_page_free_pages > keep_free_pgs * 2u)) {
                    *pp = pch->next;
                    pch->next = dead_pchunks;
                    dead_pchunks = pch;
                    g_page_free_pages -= pch->free_pages;
                    if (scav_budget_pgs >= pch->free_pages) scav_budget_pgs -= pch->free_pages;
                    else scav_budget_pgs = 0u;
                    atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)pch->raw_size, memory_order_relaxed);
                    continue;
                }
            } else {
                pch->idle_cycles = 0;
                if (scav_budget_pgs >= min_scav_run && pch->free_pages >= min_scav_run && n_scav_page_runs < 64u) {
                    uint32_t run_start = 0, run_len = 0;
                    for (uint32_t p = 0; p <= pch->total_pages; p++) {
                        bool avail = false;
                        if (p < pch->total_pages) {
                            uint32_t w = p >> 6, b = p & 63u;
                            uint64_t bit = 1ULL << b;
                            avail = ((pch->free_bits[w] & bit) != 0ULL) && ((pch->scavenged_bits[w] & bit) == 0ULL);
                        }
                        if (avail) {
                            if (run_len == 0) run_start = p;
                            run_len++;
                        } else {
                            if (run_len >= min_scav_run && n_scav_page_runs < 64u) {
                                // Reserve run (clear free_bits) so unlocked madvise cannot race with allocation.
                                for (uint32_t q = run_start; q < run_start + run_len; q++) {
                                    pch->free_bits[q >> 6] &= ~(1ULL << (q & 63u));
                                }
                                pch->free_pages -= (uint16_t)run_len;
                                g_page_free_pages -= run_len;
                                scav_page_runs[n_scav_page_runs++] = (gc_scav_page_run){
                                    pch, (uint16_t)run_start, (uint16_t)run_len
                                };
                                if (scav_budget_pgs >= run_len) scav_budget_pgs -= run_len;
                                else scav_budget_pgs = 0u;
                                if (scav_budget_pgs < min_scav_run || n_scav_page_runs >= 64u) break;
                            }
                            run_len = 0;
                        }
                    }
                }
            }
            pp = &pch->next;
        }
    }

    llgo2_finalizer* ready = NULL;
    llgo2_fin_inflight inflight = { NULL, NULL, 0 };
    if (ready_len > 0 && g_gc_ready_buf) {
        ready = (llgo2_finalizer*)malloc((size_t)ready_len * sizeof(llgo2_finalizer));
        if (ready) {
            memcpy(ready, g_gc_ready_buf, (size_t)ready_len * sizeof(llgo2_finalizer));
            inflight.arr = ready;
            inflight.len = ready_len;
            inflight.next = g_gc_fin_inflight;
            g_gc_fin_inflight = &inflight;
        } else {
            ready_len = 0;
        }
    }

    atomic_store_explicit(&g_gc_in_progress, 0u, memory_order_release);
    atomic_store_explicit(&g_gc_active_atomic, 0u, memory_order_release);
    gc_hard_unlock();

    // Enqueue ready finalizers/cleanups onto the dedicated Go worker goroutine
    // while still holding g_gc_cycle_mu (canonical lock order: g_gc_cycle_mu -> g_cleanup_mu,
    // serialized against STW so no paused mutator can ever hold g_cleanup_mu).
    // This guarantees background GC (gc_bg_thread_main, where __llgo2_tls_m_state == NULL)
    // never executes arbitrary Go finalizer code directly on the GC thread.
    bool enqueued_cleanup = false;
    int64_t inline_len = 0;
    for (int64_t i = 0; i < ready_len; i++) {
        if (llgo2_cleanup_enqueue(&ready[i])) {
            enqueued_cleanup = true;
        } else {
            ready[inline_len++] = ready[i];
        }
    }
    if (ready != NULL && inline_len == 0) {
        gc_hard_lock();
        llgo2_fin_inflight** pp = &g_gc_fin_inflight;
        while (*pp != NULL) {
            if (*pp == &inflight) { *pp = inflight.next; break; }
            pp = &(*pp)->next;
        }
        gc_hard_unlock();
        free(ready);
        ready = NULL;
    } else if (ready != NULL) {
        inflight.len = inline_len;
    }

#if LLGO2_HAS_OS
    llgo2_os_mutex_unlock(&g_gc_cycle_mu);
#endif

    // 5c. Return oversized dead large spans, empty chunks, and scavenged runs to OS outside all locks.
    gc_madvise_and_return_scavenged(scav_page_runs, n_scav_page_runs, scav_small_spans);
    gc_release_dead_os_lists(dead_large_spans, dead_pchunks, dead_chunks);

    // 6. Execute any non-enqueued finalizers/cleanups (freestanding / no-worker fallback only;
    //    never execute Go code on gc_bg_thread_main where caller_is_mutator == false).
    if (inline_len > 0 && caller_is_mutator) {
        llgo2_synctest_bubble* saved_fin_bubble = tls_cur_bubble;
        tls_cur_bubble = NULL;
        for (int64_t i = 0; i < inline_len; i++) {
            if (ready[i].is_zero_arg) {
                llgo2_call_fv0(ready[i].fv);
            } else if (ready[i].iface_tab != NULL) {
                __llgo2_call_finalizer(ready[i].fv, (uintptr_t)ready[i].iface_tab, (uintptr_t)ready[i].obj, ready[i].ret_size);
            } else if (ready[i].ret_size > 0) {
                __llgo2_call_finalizer(ready[i].fv, (uintptr_t)ready[i].obj, 0, ready[i].ret_size);
            } else {
                llgo2_call_fv1(ready[i].fv, ready[i].obj);
            }
        }
        tls_cur_bubble = saved_fin_bubble;
    }
    if (ready != NULL) {
        gc_hard_lock();
        llgo2_fin_inflight** pp = &g_gc_fin_inflight;
        while (*pp != NULL) {
            if (*pp == &inflight) { *pp = inflight.next; break; }
            pp = &(*pp)->next;
        }
        gc_hard_unlock();
        free(ready);
    }
#if LLGO2_HAS_OS
    if (enqueued_cleanup && caller_is_mutator) {
        __llgo2_entersyscall();
        llgo2_os_mutex_lock(&g_cleanup_mu);
        if (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
            uint64_t deadline = gc_now_ns() + 20000000ULL;
            while (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
                uint64_t now = gc_now_ns();
                if (now >= deadline) break;
                uint32_t ms = (uint32_t)((deadline - now + 999999ULL) / 1000000ULL);
                if (ms < 1u) ms = 1u;
                if (!llgo2_os_cond_timedwait_ms(&g_cleanup_empty_cv, &g_cleanup_mu, ms)) break;
            }
        }
        llgo2_os_mutex_unlock(&g_cleanup_mu);
        __llgo2_exitsyscall();
    }
#endif
}

static void gc_trigger_auto_gc(void) {
    int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_acquire);
    if (pct < 0) return;
#if LLGO2_HAS_OS
    // Use background concurrent Tri-Color GC when live set >= 4 MiB, heap >= 8 MiB
    // (1024 spans), or HeapSys >= 16 MiB so large-heap mutators only experience
    // sub-millisecond STW1 + STW2 pauses; small mostly-dead heaps and GOGC=0 collect inline.
    if (pct > 0 && g_gc_conc_mode != 0 &&
        (atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed) >= (4LL * 1024 * 1024) ||
         atomic_load_explicit(&g_gc_heap_sys_atomic, memory_order_relaxed) >= (16LL * 1024 * 1024) ||
         g_gc_span_count >= 1024u)) {
        gc_ensure_bg_started();
        if (__atomic_load_n(&g_gc_bg_started, __ATOMIC_ACQUIRE)) {
            llgo2_os_mutex_lock(&g_gc_bg_mu);
            if (atomic_load_explicit(&g_gc_percent, memory_order_acquire) >= 0) {
                g_gc_bg_requested = true;
                llgo2_os_cond_signal(&g_gc_bg_cv);
            }
            llgo2_os_mutex_unlock(&g_gc_bg_mu);
            return;
        }
    }
#endif
    __llgo2_gc_collect();
}

void __llgo2_gc_collect(void) {
    gc_collect_cycle(false, true);
}

int64_t __llgo2_gc_freed_count(void) { return g_gc_freed_objs; }
int64_t __llgo2_gc_cycles(void) { return atomic_load_explicit(&g_gc_cycles, memory_order_acquire); }

bool __llgo2_gc_is_heap_ptr(void* p) {
    if (!p) return false;
    gc_hard_lock();
    llgo2_gc_span* s = NULL;
    uint32_t slot = 0;
    bool found = gc_obj_resolve((uintptr_t)p, &s, &slot);
    gc_hard_unlock();
    return found;
}

void __llgo2_set_preempt(int32_t v) {
    atomic_store_explicit(&__llgo2_preempt_flag, v, memory_order_relaxed);
}

LLGO2_COLD_SIZE void __llgo2_free_os_memory(void) {
    __llgo2_gc_collect();
    llgo2_gc_span* dead_large = NULL;
    llgo2_page_chunk* dead_pchunks = NULL;
    llgo2_gc_chunk* dead_chunks = NULL;
    llgo2_gc_span* scav_small = NULL;
    gc_scav_page_run scav_runs[256];
    size_t n_scav_runs = 0;
    gc_hard_lock();
    // 1. Evict all cached large spans back to page pool or direct unmap.
    for (size_t np = 1; np <= LLGO2_LARGE_CACHE_MAX_PGS; np++) {
        llgo2_gc_span* s = g_gc_large_cache[np];
        g_gc_large_cache[np] = NULL;
        while (s != NULL) {
            llgo2_gc_span* next = s->all_next;
            s->all_next = NULL;
            size_t map_bytes = s->npages << LLGO2_SPAN_SHIFT;
            if (g_gc_large_cache_bytes >= map_bytes) g_gc_large_cache_bytes -= map_bytes;
            else g_gc_large_cache_bytes = 0;
            if (s->page_chunk != NULL) {
                gc_page_free_locked(s->page_chunk, s->page_idx, s->npages);
                gc_free_span_struct_locked(s);
            } else {
                s->all_next = dead_large;
                dead_large = s;
                atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
            }
            s = next;
        }
    }
    // 2. Unmap all completely empty coalescing page chunks; reserve partial free runs for unlocked madvise.
    llgo2_page_chunk** pp = &g_page_chunks;
    while (*pp != NULL) {
        llgo2_page_chunk* pch = *pp;
        if (pch->free_pages == pch->total_pages) {
            *pp = pch->next;
            pch->next = dead_pchunks;
            dead_pchunks = pch;
            g_page_free_pages -= pch->free_pages;
            atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)pch->raw_size, memory_order_relaxed);
            continue;
        }
        uint32_t run_start = 0, run_len = 0;
        for (uint32_t p = 0; p <= pch->total_pages; p++) {
            bool avail = false;
            if (p < pch->total_pages) {
                uint32_t w = p >> 6, b = p & 63u;
                uint64_t bit = 1ULL << b;
                avail = ((pch->free_bits[w] & bit) != 0ULL) && ((pch->scavenged_bits[w] & bit) == 0ULL);
            }
            if (avail) {
                if (run_len == 0) run_start = p;
                run_len++;
            } else {
                if (run_len >= 8u && n_scav_runs < 256u) {
                    for (uint32_t q = run_start; q < run_start + run_len; q++) {
                        pch->free_bits[q >> 6] &= ~(1ULL << (q & 63u));
                    }
                    pch->free_pages -= (uint16_t)run_len;
                    g_page_free_pages -= run_len;
                    scav_runs[n_scav_runs++] = (gc_scav_page_run){
                        pch, (uint16_t)run_start, (uint16_t)run_len
                    };
                }
                run_len = 0;
            }
        }
        pp = &pch->next;
    }
    // 3. Unmap completely empty small-span chunks; reserve remaining free small spans for unlocked madvise.
    dead_chunks = gc_reap_empty_chunks_locked();
    {
        llgo2_gc_span** fp = &g_gc_free_spans;
        while (*fp != NULL) {
            llgo2_gc_span* s = *fp;
            if (!s->scavenged && s->chunk != NULL) {
                *fp = s->bin_next;
                g_gc_free_span_count--;
                s->chunk->live_spans++;
                if (s->scan_slots) { free(s->scan_slots); s->scan_slots = NULL; s->scan_slots_cap = 0; }
                s->bin_next = scav_small;
                scav_small = s;
                continue;
            }
            fp = &s->bin_next;
        }
    }
    gc_hard_unlock();
    gc_madvise_and_return_scavenged(scav_runs, n_scav_runs, scav_small);
    gc_release_dead_os_lists(dead_large, dead_pchunks, dead_chunks);
}

// M28/P0-1: Fork-safety hooks wired to syscall.runtime_{BeforeFork,AfterFork,AfterForkInChild}.
// Atomically serialize fork against GC STW via g_gc_fork_state BEFORE acquiring
// gc_hard_lock(), guaranteeing zero AB-BA overlap between fork() and STW.
LLGO2_COLD_SIZE void __llgo2_gc_before_fork(void) {
#if LLGO2_HAS_PTHREAD
    for (;;) {
        uint32_t fst = atomic_load_explicit(&g_gc_fork_state, memory_order_acquire);
        if ((fst & LLGO2_FORK_STW_WANT) != 0u ||
            atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
            if (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
                llgo2_gc_wait_stw_done();
            } else {
                llgo2_m_state* m = __llgo2_cur_m();
                llgo2_m_enter_gc_idle(m);
                llgo2_futex_wait_timeout(&g_gc_fork_state, fst, 1000000LL);
                llgo2_m_exit_gc_idle(m);
            }
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(
                &g_gc_fork_state, &fst, fst + 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }
    gc_hard_lock();
    // Prevent coroutine suspension / __llgo2_yield() between BeforeFork and
    // AfterFork (both in the parent holding gc_hard_lock and in the forked child
    // before execve where parent scheduler threads/locks no longer exist!).
    __llgo2_tls.no_suspend_depth++;
    __llgo2_tls.no_suspend_expected++;
#endif
}

LLGO2_COLD_SIZE void __llgo2_gc_after_fork(void) {
#if LLGO2_HAS_PTHREAD
    gc_hard_unlock();
    uint32_t prev = atomic_fetch_sub_explicit(&g_gc_fork_state, 1u, memory_order_acq_rel);
    if ((prev & ~LLGO2_FORK_STW_WANT) == 1u) {
        llgo2_futex_wake(&g_gc_fork_state, 256);
    }
    if (__llgo2_tls.no_suspend_depth > 0) __llgo2_tls.no_suspend_depth--;
    if (__llgo2_tls.no_suspend_expected > 0) __llgo2_tls.no_suspend_expected--;
#endif
}

LLGO2_COLD_SIZE void __llgo2_gc_after_fork_child(void) {
#if LLGO2_HAS_PTHREAD
    // Forked child has only the single calling OS thread before execve():
    // keep no_suspend_depth >= 1 and disable GMP/preemption so loop backedges
    // inside forkAndExecInChild($coro) never suspend or touch parent locks.
    if (__llgo2_tls.no_suspend_depth == 0) __llgo2_tls.no_suspend_depth = 1;
    if (__llgo2_tls.no_suspend_expected == 0) __llgo2_tls.no_suspend_expected = 1;
    atomic_store_explicit(&g_gmp_active, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
    atomic_store_explicit(&g_gc_fork_state, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_stw_active, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_in_progress, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_wb_enabled, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_alloc_black, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_percent, -1, memory_order_relaxed);
    atomic_store_explicit(&g_gc_mu.state, 0u, memory_order_relaxed);
    for (uint32_t i = 0; i < LLGO2_NUM_BINS; i++) {
        atomic_store_explicit(&g_bin_locks[i].mu.state, 0u, memory_order_relaxed);
    }
#endif
}
