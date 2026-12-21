// --- Multi-Core M:N Stackless Coroutine Pool, Per-P GMP Scheduler & sysmon ---

void __llgo2_entersyscall(void);
void __llgo2_exitsyscall(void);

static llgo2_coro*       g_coro_free = NULL;

// Per-thread coro freelist (L1-cache local, zero global locks!).
static LLGO2_TLS llgo2_coro* tls_coro_free = NULL;
static LLGO2_TLS llgo2_coro* tls_coro_free_tail = NULL;
static LLGO2_TLS int32_t     tls_coro_free_n = 0;

void __llgo2_coro_pool_lock(void) {
    llgo2_fast_lock(&g_coro_pool_mu);
}

void __llgo2_coro_pool_unlock(void) {
    llgo2_fast_unlock(&g_coro_pool_mu);
}

static inline void coro_mark_one(llgo2_coro* c, void* wl_ptr, void (*mark_fn)(void*, void*)) {
    if (c->frame) mark_fn(wl_ptr, c->frame);
    if (c->arg_ptr) mark_fn(wl_ptr, c->arg_ptr);
    if (c->leaf_arg0) mark_fn(wl_ptr, c->leaf_arg0);
    if (c->leaf_heap_buf) mark_fn(wl_ptr, c->leaf_heap_buf);
    if (c->cached_sel_state) {
        llgo2_select_state* st = (llgo2_select_state*)c->cached_sel_state;
        int64_t nc = st->ncases;
        if (nc > 0) {
            if (nc > (int64_t)st->cap_cases) nc = (int64_t)st->cap_cases;
            for (int64_t k = 0; k < nc; k++) {
                if (st->chs[k]) mark_fn(wl_ptr, st->chs[k]);
                void* eb = st->elem_bufs[k];
                if (eb && !(k < 4 && eb == (void*)&st->inline_elems[k][0])) {
                    mark_fn(wl_ptr, eb);
                }
            }
            int64_t ninl = nc < 4 ? nc : 4;
            for (int64_t k = 0; k < ninl; k++) {
                for (int w = 0; w < 3; w++) {
                    if (st->inline_elems[k][w]) mark_fn(wl_ptr, st->inline_elems[k][w]);
                }
            }
        }
    }
    if (c->leaf_has_ptr) {
        for (int k = 0; k < 4; k++) {
            void* p = (void*)(uintptr_t)c->leaf_buf[k];
            if (p) mark_fn(wl_ptr, p);
        }
    }
    if (c->dstack_cur && c->dstack_cur->saved_top) {
        for (llgo2_dstack_frame* f = c->dstack_cur->saved_top; f != NULL; f = f->prev) {
            uint64_t bm = f->bitmap;
            if (bm == 0u) continue;
            void** words = (void**)((uint8_t*)f + sizeof(llgo2_dstack_frame));
            while (bm != 0u) {
                unsigned bit = (unsigned)__builtin_ctzll(bm);
                bm &= bm - 1u;
                void* p = words[bit];
                if (p) mark_fn(wl_ptr, p);
            }
        }
    }
    if (c->cframe_cur && c->cframe_cur->saved_top) {
        for (llgo2_cframe_hdr* f = c->cframe_cur->saved_top; f != NULL; f = f->prev) {
            uint64_t bm = f->bitmap;
            if (bm == 0u) continue;
            void** words = (void**)((uint8_t*)f + sizeof(llgo2_cframe_hdr));
            while (bm != 0u) {
                unsigned bit = (unsigned)__builtin_ctzll(bm);
                bm &= bm - 1u;
                void* p = words[bit];
                if (p) mark_fn(wl_ptr, p);
            }
        }
    }
}

static inline llgo2_coro_chunk* coro_chunk_of(llgo2_coro* c) {
    return (llgo2_coro_chunk*)((uint8_t*)(c - (size_t)c->chunk_slot) - offsetof(llgo2_coro_chunk, slots));
}

void __llgo2_coro_gc_mark_tls(void* wl_ptr,
                              void (*mark_fn)(void*, void*),
                              void (*scan_frames_fn)(void*, llgo2_gc_frame*),
                              void (*scan_eh_fn)(void*, void*)) {
    (void)scan_frames_fn;
    (void)scan_eh_fn;
    if (!g_main_coro.done) {
        coro_mark_one(&g_main_coro, wl_ptr, mark_fn);
    }
    for (llgo2_coro_chunk* ch = g_coro_chunks; ch != NULL; ch = ch->next) {
        for (int w = 0; w < LLGO2_CORO_CHUNK_CAP / 64; w++) {
            uint64_t m = atomic_load_explicit(&ch->live_mask[w], memory_order_acquire);
            while (m != 0ULL) {
                int bit = __builtin_ctzll(m);
                m &= m - 1ULL;
                llgo2_coro* c = &ch->slots[(w << 6) + bit];
                if (!c->done) {
                    coro_mark_one(c, wl_ptr, mark_fn);
                }
            }
        }
    }
}

static llgo2_coro* coro_alloc_slow(void) {
    llgo2_fast_lock(&g_coro_pool_mu);
    if (!g_coro_free) {
        llgo2_coro_chunk* ch = (llgo2_coro_chunk*)calloc(1, sizeof(llgo2_coro_chunk));
        ch->next = g_coro_chunks;
        g_coro_chunks = ch;
        for (int i = 0; i < LLGO2_CORO_CHUNK_CAP; i++) {
            ch->slots[i].done = 1;
            ch->slots[i].chunk_slot = (uint8_t)i;
            ch->slots[i].next = (i + 1 < LLGO2_CORO_CHUNK_CAP) ? &ch->slots[i + 1] : NULL;
        }
        g_coro_free = &ch->slots[0];
    }
    // Batch-pop up to 32 coros from g_coro_free into tls_coro_free!
    llgo2_coro* first = g_coro_free;
    g_coro_free = first->next;
    first->next = NULL;
    for (int i = 0; i < 31 && g_coro_free != NULL; i++) {
        llgo2_coro* c = g_coro_free;
        g_coro_free = c->next;
        c->next = tls_coro_free;
        if (!tls_coro_free) tls_coro_free_tail = c;
        tls_coro_free = c;
        tls_coro_free_n++;
    }
    llgo2_fast_unlock(&g_coro_pool_mu);
    return first;
}

static inline void coro_recycle_one(llgo2_coro* target) {
    target->entry_fn = NULL;
    target->arg_ptr = NULL;
    target->frame = NULL;
    target->leaf_arg0 = NULL;
    target->leaf_heap_buf = NULL;
    if (target->cached_sel_state) {
        llgo2_select_state_release((llgo2_select_state*)target->cached_sel_state);
        target->cached_sel_state = NULL;
    }
    if (target->dstack_cur) {
        llgo2_dstack_release_all(target->dstack_cur);
        target->dstack_cur = NULL;
    }
    if (target->cframe_cur) {
        llgo2_cframe_release_all(target->cframe_cur);
        target->cframe_cur = NULL;
    }
    target->leaf_has_ptr = 0;
    atomic_store_explicit(&target->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    target->done = 1;
    if (!target->is_main) {
        llgo2_coro_chunk* ch = coro_chunk_of(target);
        atomic_fetch_and_explicit(
            &ch->live_mask[target->chunk_slot >> 6],
            ~(1ULL << (target->chunk_slot & 63u)),
            memory_order_release);
    }
    target->next = tls_coro_free;
    if (!tls_coro_free) tls_coro_free_tail = target;
    tls_coro_free = target;
    tls_coro_free_n++;
    if (__builtin_expect(tls_coro_free_n >= 64, 0)) {
        // Return half (32 coros) to global pool in O(1) so spawning threads reuse them!
        llgo2_coro* split_head = tls_coro_free;
        llgo2_coro* cur = split_head;
        for (int i = 1; i < 32; i++) cur = cur->next;
        tls_coro_free = cur->next;
        if (!tls_coro_free) tls_coro_free_tail = NULL;
        tls_coro_free_n -= 32;
        llgo2_fast_lock(&g_coro_pool_mu);
        cur->next = g_coro_free;
        g_coro_free = split_head;
        llgo2_fast_unlock(&g_coro_pool_mu);
    }
}

LLGO2_RT_DEF void coro_wake(llgo2_coro* c) {
    if (c) llgo2_goready(c);
}

static bool g_next_spawn_is_main = false;
static _Atomic uint64_t g_next_gid = 2;

void __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_creator_gid, uintptr_t* out_creator_pcs3) {
    llgo2_coro* r = tls_cur_coro;
    if (out_gid) *out_gid = (r && r->gid != 0) ? r->gid : 1ULL;
    if (out_creator_gid) *out_creator_gid = r ? r->creator_gid : 0ULL;
    if (out_creator_pcs3) {
        out_creator_pcs3[0] = r ? r->creator_pc : 0;
        out_creator_pcs3[1] = 0;
        out_creator_pcs3[2] = 0;
    }
}

void __llgo2_sched_begin_main(void) {
    SCHED_LOCK();
    g_next_spawn_is_main = true;
    atomic_store_explicit(&g_main_is_coro, true, memory_order_release);
    SCHED_UNLOCK();
}

LLGO2_RT_DEF int64_t llgo2_total_coros(void) {
    int64_t n = atomic_load_explicit(&g_total_coros, memory_order_acquire);
#if LLGO2_HAS_GMP
    llgo2_p* ps = g_ps;
    if (ps) {
        for (int32_t i = 0; i < LLGO2_MAX_P; i++) {
            n += atomic_load_explicit(&ps[i].coro_delta, memory_order_acquire);
        }
    }
#endif
    return n;
}

int64_t __llgo2_num_goroutine(void) {
    int64_t n = llgo2_total_coros();
    if (!atomic_load_explicit(&g_main_is_coro, memory_order_acquire)) {
        n += 1;
    }
    return n < 1 ? 1 : n;
}

int32_t __llgo2_sched_done(void) {
    return atomic_load_explicit(&g_sched_done, memory_order_acquire) ? 1 : 0;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void select_wake_batch_gmp(llgo2_coro** batch, int n_batch) {
    int n_wakep = 0;
    for (int i = 0; i < n_batch; i++) {
        llgo2_coro* c = batch[i];
        llgo2_fast_lock(&c->select_park_mu);
        llgo2_fast_unlock(&c->select_park_mu);
        if (llgo2_goready_nowake(c)) {
            n_wakep++;
        }
        atomic_fetch_sub_explicit(&c->select_in_flight, 1u, memory_order_release);
    }
    if (n_wakep > 0) {
        llgo2_gmp_wakep_n(n_wakep);
    }
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void select_drain_list(
    llgo2_fast_mutex* mu, llgo2_select_node** head,
    uint32_t* send_count, bool senders_only, llgo2_coro** batch, int* n_batch) {
    if (senders_only) {
        if (__atomic_load_n(send_count, __ATOMIC_ACQUIRE) == 0u) return;
    } else if (__atomic_load_n(head, __ATOMIC_ACQUIRE) == NULL) {
        return;
    }
    llgo2_fast_lock(mu);
    llgo2_select_node* n = *head;
    while (n != NULL) {
        llgo2_select_node* next = n->next;
        if (!senders_only || n->is_send) {
            if (n->prev) n->prev->next = n->next;
            else if (*head == n) *head = n->next;
            if (n->next) n->next->prev = n->prev;
            n->prev = NULL;
            n->next = NULL;
            if (n->is_send && *send_count > 0) (*send_count)--;
            bool flush = false;
            llgo2_coro* c = n->coro;
            if (c && atomic_exchange_explicit(&c->select_done, 1u, memory_order_acq_rel) == 0u) {
                atomic_fetch_add_explicit(&c->select_in_flight, 1u, memory_order_acq_rel);
                batch[(*n_batch)++] = c;
                if (*n_batch == 32) flush = true;
            }
            __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
            if (flush) {
                llgo2_fast_unlock(mu);
                select_wake_batch_gmp(batch, *n_batch);
                *n_batch = 0;
                llgo2_fast_lock(mu);
                next = *head;
            }
        }
        n = next;
    }
    if (!senders_only) *send_count = 0;
    llgo2_fast_unlock(mu);
}

static LLGO2_COLD_SIZE void select_wake_ch_impl(llgo2_chan* ch, bool senders_only) {
    atomic_thread_fence(memory_order_seq_cst);
    _Atomic uint8_t* flag = senders_only ? &ch->has_select_send_waiters : &ch->has_select_waiters;
    if (__builtin_expect(atomic_load_explicit(flag, memory_order_acquire) != 0, 0)) {
        atomic_store_explicit(flag, 0u, memory_order_seq_cst);
        if (!senders_only) {
            atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_seq_cst);
        }
        llgo2_coro* batch[32];
        int n_batch = 0;
        select_drain_list(&ch->sel_mu, &ch->select_head, &ch->select_send_count, senders_only, batch, &n_batch);
        llgo2_select_shard* shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        if (shards != NULL) {
            for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                select_drain_list(&shards[k].mu, &shards[k].head, &shards[k].send_count, senders_only, batch, &n_batch);
            }
        }
        if (n_batch > 0) {
            select_wake_batch_gmp(batch, n_batch);
        }
    }
}

LLGO2_RT_DEF LLGO2_COLD_SIZE __attribute__((noinline)) void llgo2_select_wake_ch_slow(llgo2_chan* ch) {
    select_wake_ch_impl(ch, false);
}

LLGO2_RT_DEF LLGO2_COLD_SIZE __attribute__((noinline)) void llgo2_select_wake_ch_senders_slow(llgo2_chan* ch) {
    select_wake_ch_impl(ch, true);
}

static bool select_watch_is_ready(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!ch) return false;
    if (__atomic_load_n(&ch->closed, __ATOMIC_ACQUIRE)) {
        return true;
    }
    if (!is_send) {
        return __atomic_load_n(&ch->has_handoff, __ATOMIC_ACQUIRE) ||
               (ch->cap > 0 && __atomic_load_n(&ch->count, __ATOMIC_ACQUIRE) > 0) ||
               __atomic_load_n(&ch->sendq_head, __ATOMIC_ACQUIRE) != NULL;
    }
    if ((ch->cap > 0 && __atomic_load_n(&ch->count, __ATOMIC_ACQUIRE) < ch->cap) ||
        __atomic_load_n(&ch->recvq_head, __ATOMIC_ACQUIRE) != NULL) {
        return true;
    }
    if (ch->cap == 0) {
        void* tag = __atomic_load_n(&ch->select_recv_tag, __ATOMIC_ACQUIRE);
        if (tag != NULL && tag != (void*)c && !__atomic_load_n(&ch->has_handoff, __ATOMIC_ACQUIRE)) {
            return true;
        }
    }
    return false;
}

static int32_t yield_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    return 0;
}

static _Atomic int32_t g_gmp_rq_len;
static _Atomic int32_t g_p_waiters = 0;
static _Atomic uint32_t g_p_idle_seq = 0;
static _Atomic uint32_t g_p_waiters_seq = 0;
static inline bool p_has_work(llgo2_p* p);

void __llgo2_yield(void) {
#if LLGO2_HAS_OS
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
        return;
    }
#endif
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
    llgo2_coro* cur = tls_cur_coro;
    llgo2_m_state* my_m = __llgo2_tls_m_state;
    if (cur != NULL && my_m != NULL && my_m->pin_depth == 0 &&
        __llgo2_tls.no_suspend_depth == 0 &&
        atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
        llgo2_p* cur_p = atomic_load_explicit(&my_m->cur_p, memory_order_acquire);
        bool has_other = (cur_p && p_has_work(cur_p)) ||
                         (atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) > 0) ||
                         (atomic_load_explicit(&g_p_waiters, memory_order_acquire) > 0) ||
                         (cur_p && cur_p->id >= g_gomaxprocs);
        if (has_other) {
            cur->requeue_tail = 1;
            coro_set_leaf_frame(cur, yield_leaf_resume);
            atomic_store_explicit(&cur->g_state, LLGO2_G_WOKEN, memory_order_release);
            return;
        }
    }
    if (tls_cur_coro) {
        tls_cur_coro->select_n = 0;
        tls_cur_coro->select_overflow = 0;
    }
}

// Weak fallbacks overridden by LLVM DWARF-EH landingpad wrappers on native.
__attribute__((weak, visibility("default"))) LLGO2_SCHED_TRAMP
int32_t __llgo2_coro_call_resume(int32_t (*resume_fn)(void*), void* frame) {
    return resume_fn(frame);
}

__attribute__((weak)) LLGO2_VIS_DEFAULT LLGO2_SCHED_TRAMP
int32_t __llgo2_coro_call_resume2(llgo2_coro_resume_fn resume_fn, void* frame, void* ret_out) {
    return resume_fn(frame, ret_out);
}

#if LLGO2_HAS_OS
static _Atomic bool g_bg_sysmon_started = false;
static _Atomic bool g_sysmon_stop = false;
static llgo2_os_mutex_t g_sysmon_mu = LLGO2_OS_MUTEX_INIT;
static llgo2_os_cond_t  g_sysmon_cv = LLGO2_OS_COND_INIT;
LLGO2_RT_EXT void llgo2_gmp_sysmon_retake(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_gmp_sysmon_kick_idle(void);

static void* sysmon_pthread_entry(void* arg);

static void llgo2_sysmon_ensure_started(void) {
    if (__builtin_expect(atomic_load_explicit(&g_bg_sysmon_started, memory_order_acquire), 1)) {
        return;
    }
    if (!atomic_exchange_explicit(&g_bg_sysmon_started, true, memory_order_acq_rel)) {
        (void)llgo2_os_thread_spawn(sysmon_pthread_entry, NULL, 0);
    }
}

void __llgo2_sched_ensure_bg(void) {
    llgo2_gmp_init_ext();
    llgo2_sysmon_ensure_started();
}

static void* sysmon_pthread_entry(void* arg) {
    (void)arg;
    __llgo2_tls_m_state = NULL;
    llgo2_os_mutex_lock(&g_sysmon_mu);
    int64_t start_ns = __llgo2_nanotime();
    uint64_t elapsed_ms = 0;
    uint64_t last_preempt_ms = 0;
    uint32_t wait_ms = 2u;
    while (!atomic_load_explicit(&g_sysmon_stop, memory_order_acquire) &&
           !atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
        llgo2_os_cond_timedwait_ms(&g_sysmon_cv, &g_sysmon_mu, wait_ms);
        if (atomic_load_explicit(&g_sysmon_stop, memory_order_acquire) ||
            atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
            break;
        }
        elapsed_ms += wait_ms;
        int64_t now_ns = __llgo2_nanotime();
        if (now_ns > start_ns) {
            uint64_t real_ms = (uint64_t)((now_ns - start_ns) / 1000000LL);
            if (real_ms > elapsed_ms) {
                elapsed_ms = real_ms;
            }
        }
        atomic_fetch_add_explicit(&__llgo2_sysmon_tick_count, 1, memory_order_relaxed);
        // 10 ms cooperative preemption quantum (matching Go's sysmon forcePreemptNS).
        if (elapsed_ms - last_preempt_ms >= 10u) {
            last_preempt_ms = elapsed_ms;
            atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);
        }

        // ADR-09: Lazy Detach-M scan across live Per-M states.
        bool any_active_c = false;
        int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        if (hi > LLGO2_MAX_M_STATES) hi = LLGO2_MAX_M_STATES;
        if (atomic_load_explicit(&g_gmp_active, memory_order_acquire) != 0) {
            if (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
                wait_ms = 2u;
                continue;
            }
            for (int32_t i = 0; i < hi; i++) {
                llgo2_m_state* m = llgo2_m_state_at(i);
                if (!m || atomic_load_explicit(&m->in_use, memory_order_relaxed) == 0) continue;
                uint64_t st = atomic_load_explicit(&m->in_c_since, memory_order_relaxed);
                if (st == 0) {
                    if (__builtin_expect((atomic_load_explicit(&m->detached, memory_order_relaxed) & LLGO2_DETACH_SYSMON) != 0u, 0)) {
                        uint32_t prev = atomic_fetch_and_explicit(&m->detached, ~LLGO2_DETACH_SYSMON, memory_order_acq_rel);
                        if ((prev & LLGO2_DETACH_SYSMON) != 0u) {
                            atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
                        }
                    }
                    continue;
                }
                any_active_c = true;
                if (st == 1) {
                    uint64_t stamp = elapsed_ms + 2u;
                    atomic_compare_exchange_strong_explicit(
                        &m->in_c_since, &st, stamp, memory_order_relaxed, memory_order_relaxed);
                    continue;
                }
                if ((atomic_load_explicit(&m->detached, memory_order_relaxed) & LLGO2_DETACH_SYSMON) == 0u &&
                    atomic_load_explicit(&m->cur_p, memory_order_acquire) != NULL &&
                    (elapsed_ms + 2u >= st) && ((elapsed_ms + 2u - st) >= 5u)) {
                    llgo2_gmp_sysmon_retake(m);
                }
            }
            llgo2_gmp_sysmon_kick_idle();
        }
        bool has_runnable = atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) > 0;
        if (any_active_c || has_runnable) {
            wait_ms = 2u;
        } else if (wait_ms < 10u) {
            wait_ms *= 2u;
            if (wait_ms > 10u) wait_ms = 10u;
        }
    }
    llgo2_os_mutex_unlock(&g_sysmon_mu);
    atomic_store_explicit(&g_bg_sysmon_started, false, memory_order_release);
    return NULL;
}
#else
static inline void llgo2_sysmon_ensure_started(void) {}
void __llgo2_sched_ensure_bg(void) {}
#endif

static void llgo2_gmp_init_once(void);
static LLGO2_SCHED_TRAMP void llgo2_m_schedule_loop(bool stop_on_init);

static _Atomic bool g_main_sched_started = false;

LLGO2_SCHED_TRAMP
void __llgo2_sched_run(void) {
    llgo2_gmp_init_once();
    atomic_store_explicit(&g_sched_done, false, memory_order_release);
    atomic_store_explicit(&g_main_sched_started, true, memory_order_release);
    llgo2_m_schedule_loop(false);
}

// ============================================================================
// Stage 3B (1A): Pure M:N Stackless Coroutines + Lock-Free Per-P GMP Scheduler
//   - ZERO per-goroutine mmap stacks, ZERO context-switch assembly!
//   - All Go & C code executes directly on M's OS stack (zero C-call overhead).
//   - Uniform 24-byte llgo2_coro_frame_hdr + lock-free PARKING->WAITING/WOKEN.
// ============================================================================

#if LLGO2_HAS_GMP

#ifdef LLGO2_RT_SINGLE_TU
extern void __llgo2_timer_wake(void);
#else
extern void __llgo2_timer_wake(void) __attribute__((weak));
#endif

// --- Global Overflow Runqueue (dedicated g_rq_mu, untouched in common Per-P path) ---
static llgo2_coro*      g_gmp_rq_head = NULL;
static llgo2_coro*      g_gmp_rq_tail = NULL;
static _Atomic int32_t  g_gmp_rq_len = 0;
static _Atomic int32_t  g_gmp_workers_total = 0;
static _Atomic bool     g_init_susp_done = false;
static _Atomic uint32_t g_init_susp_futex = 0;

static void gmp_global_push(llgo2_coro* g) {
    g->next = NULL;
    llgo2_fast_lock(&g_rq_mu);
    if (g_gmp_rq_tail) {
        g_gmp_rq_tail->next = g;
        g_gmp_rq_tail = g;
    } else {
        g_gmp_rq_head = g_gmp_rq_tail = g;
    }
    atomic_fetch_add_explicit(&g_gmp_rq_len, 1, memory_order_release);
    llgo2_fast_unlock(&g_rq_mu);
}

static void gmp_global_push_batch(llgo2_coro* head, llgo2_coro* tail, int32_t n) {
    if (!head || n <= 0) return;
    tail->next = NULL;
    llgo2_fast_lock(&g_rq_mu);
    if (g_gmp_rq_tail) {
        g_gmp_rq_tail->next = head;
        g_gmp_rq_tail = tail;
    } else {
        g_gmp_rq_head = head;
        g_gmp_rq_tail = tail;
    }
    atomic_fetch_add_explicit(&g_gmp_rq_len, n, memory_order_release);
    llgo2_fast_unlock(&g_rq_mu);
}

static llgo2_coro* gmp_global_pop_batch(llgo2_p* p, int32_t max_n) {
    if (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) == 0) return NULL;
    llgo2_fast_lock(&g_rq_mu);
    llgo2_coro* first = g_gmp_rq_head;
    if (!first) {
        llgo2_fast_unlock(&g_rq_mu);
        return NULL;
    }
    g_gmp_rq_head = first->next;
    if (!g_gmp_rq_head) g_gmp_rq_tail = NULL;
    first->next = NULL;
    int32_t rem = atomic_fetch_sub_explicit(&g_gmp_rq_len, 1, memory_order_acq_rel) - 1;

    int32_t nprocs = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    int32_t take = rem / nprocs;
    if (take > max_n - 1) take = max_n - 1;
    if (take > LLGO2_P_RUNQ_CAP / 2) take = LLGO2_P_RUNQ_CAP / 2;

    llgo2_coro* extra[LLGO2_P_RUNQ_CAP / 2];
    int32_t n_extra = 0;
    if (p) {
        while (n_extra < take && g_gmp_rq_head != NULL) {
            llgo2_coro* c = g_gmp_rq_head;
            g_gmp_rq_head = c->next;
            if (!g_gmp_rq_head) g_gmp_rq_tail = NULL;
            c->next = NULL;
            atomic_fetch_sub_explicit(&g_gmp_rq_len, 1, memory_order_relaxed);
            extra[n_extra++] = c;
        }
    }
    llgo2_fast_unlock(&g_rq_mu);

    if (p && n_extra > 0) {
        uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
        uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
        for (int32_t i = 0; i < n_extra; i++) {
            if ((uint32_t)(t - h) < LLGO2_P_RUNQ_CAP) {
                p->runq[t & LLGO2_P_RUNQ_MASK] = extra[i];
                t++;
            } else {
                gmp_global_push(extra[i]);
            }
        }
        atomic_store_explicit(&p->runq_tail, t, memory_order_release);
    }
    return first;
}

// --- Lock-Free Per-P Ring Buffer & Work-Stealing ---
// g_active_p_mask tracks active (non-idle) Ps and is updated ONLY in p_acquire_idle /
// p_release_idle (matching Go's sched.idlepMask) — zero global atomic writes on
// p_runq_put / p_runq_get so per-P handoffs stay 100% L1-local!
static _Atomic uint64_t g_active_p_mask = 0;

static inline int32_t gmp_num_procs(void) {
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    return np > LLGO2_MAX_P ? LLGO2_MAX_P : np;
}

static inline bool p_has_work(llgo2_p* p) {
    if (!p) return false;
    if (atomic_load_explicit(&p->runnext, memory_order_acquire) != NULL) return true;
    uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
    uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_acquire);
    return t != h;
}

static bool gmp_any_work_exists(void) {
    if (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0) return true;
    int32_t np = gmp_num_procs();
    for (int32_t i = 0; i < np; i++) {
        if (p_has_work(&g_ps[i])) return true;
    }
    return false;
}

static bool gmp_any_idle_p_has_work(void) {
    uint64_t am = atomic_load_explicit(&g_active_p_mask, memory_order_acquire);
    int32_t np = gmp_num_procs();
    while (am != 0ULL) {
        int32_t i = (int32_t)__builtin_ctzll(am);
        am &= am - 1ULL;
        if (i >= np) break;
        llgo2_p* p = &g_ps[i];
        if (atomic_load_explicit(&p->status, memory_order_acquire) == LLGO2_P_IDLE && p_has_work(p)) {
            return true;
        }
    }
    return false;
}

static bool gmp_any_stealable_work_exists(void) {
    if (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0) return true;
    uint64_t am = atomic_load_explicit(&g_active_p_mask, memory_order_acquire);
    int32_t np = gmp_num_procs();
    while (am != 0ULL) {
        int32_t i = (int32_t)__builtin_ctzll(am);
        am &= am - 1ULL;
        if (i >= np) break;
        llgo2_p* p = &g_ps[i];
        uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
        uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_acquire);
        if (t != h) return true;
        if (p->direct_handoffs < 2u && atomic_load_explicit(&p->runnext, memory_order_acquire) != NULL) {
            return true;
        }
    }
    return false;
}

// Returns true if g was placed into an empty runnext while p->runq was also empty
// (single-waiter handoff candidate).
static bool p_runq_put(llgo2_p* p, llgo2_coro* g, bool next) {
    if (!p || p->id >= g_gomaxprocs) {
        gmp_global_push(g);
        return false;
    }
    if (next) {
        llgo2_coro* old = atomic_exchange_explicit(&p->runnext, g, memory_order_acq_rel);
        if (!old) {
            uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
            uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
            return t == h;
        }
        g = old;
    }
    for (;;) {
        uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
        uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
        if ((uint32_t)(t - h) < LLGO2_P_RUNQ_CAP) {
            p->runq[t & LLGO2_P_RUNQ_MASK] = g;
            atomic_store_explicit(&p->runq_tail, t + 1u, memory_order_release);
            return false;
        }
        // Slow path: runq full -> move half (128 items) + g to global overflow queue!
        uint32_t n = (uint32_t)(t - h) / 2u;
        if (n == 0) n = 1;
        llgo2_coro* batch[LLGO2_P_RUNQ_CAP / 2 + 1];
        for (uint32_t i = 0; i < n; i++) {
            batch[i] = p->runq[(h + i) & LLGO2_P_RUNQ_MASK];
        }
        if (atomic_compare_exchange_strong_explicit(
                &p->runq_head, &h, h + n, memory_order_acq_rel, memory_order_relaxed)) {
            batch[n] = g;
            for (uint32_t i = 0; i < n; i++) {
                batch[i]->next = batch[i + 1];
            }
            batch[n]->next = NULL;
            gmp_global_push_batch(batch[0], batch[n], (int32_t)(n + 1u));
            return false;
        }
    }
}

static llgo2_coro* p_runq_get(llgo2_p* p) {
    if (!p) return NULL;
    llgo2_coro* rn = atomic_load_explicit(&p->runnext, memory_order_acquire);
    if (rn != NULL) {
        if (atomic_compare_exchange_strong_explicit(
                &p->runnext, &rn, (llgo2_coro*)NULL, memory_order_acq_rel, memory_order_relaxed)) {
            return rn;
        }
    }
    for (;;) {
        uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
        uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
        if (t == h) return NULL;
        llgo2_coro* g = p->runq[h & LLGO2_P_RUNQ_MASK];
        if (atomic_compare_exchange_strong_explicit(
                &p->runq_head, &h, h + 1u, memory_order_acq_rel, memory_order_relaxed)) {
            return g;
        }
    }
}

// Fair local runq pop for handoff chains: keeps L1-hot runnext for uncontended
// ping-pong (t == h resets streak to 0), but caps consecutive LIFO runnext hops
// at 4 while FIFO waiters sit in p->runq so high-concurrency bursts cannot starve
// queued requests into a long p99 tail.
static llgo2_coro* p_runq_get_fair(llgo2_p* p, int32_t* runnext_streak) {
    if (!p) return NULL;
    uint32_t h0 = atomic_load_explicit(&p->runq_head, memory_order_acquire);
    uint32_t t0 = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
    bool has_fifo = (t0 != h0);
    if (has_fifo && runnext_streak && *runnext_streak >= 4) {
        for (;;) {
            uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
            uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
            if (t == h) break;
            llgo2_coro* g = p->runq[h & LLGO2_P_RUNQ_MASK];
            if (atomic_compare_exchange_strong_explicit(
                    &p->runq_head, &h, h + 1u, memory_order_acq_rel, memory_order_relaxed)) {
                *runnext_streak = 0;
                return g;
            }
        }
    }
    llgo2_coro* rn = atomic_load_explicit(&p->runnext, memory_order_acquire);
    if (rn != NULL) {
        if (atomic_compare_exchange_strong_explicit(
                &p->runnext, &rn, (llgo2_coro*)NULL, memory_order_acq_rel, memory_order_relaxed)) {
            if (runnext_streak) {
                if (has_fifo) (*runnext_streak)++;
                else *runnext_streak = 0;
            }
            return rn;
        }
    }
    if (runnext_streak) *runnext_streak = 0;
    for (;;) {
        uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
        uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_relaxed);
        if (t == h) return NULL;
        llgo2_coro* g = p->runq[h & LLGO2_P_RUNQ_MASK];
        if (atomic_compare_exchange_strong_explicit(
                &p->runq_head, &h, h + 1u, memory_order_acq_rel, memory_order_relaxed)) {
            return g;
        }
    }
}

static __attribute__((noinline)) llgo2_coro* p_runq_steal(llgo2_p* dst, llgo2_p* victim, bool steal_runnext) {
    if (!victim || victim == dst) return NULL;
    for (int tries = 0; tries < 4; tries++) {
        uint32_t h = atomic_load_explicit(&victim->runq_head, memory_order_acquire);
        uint32_t t = atomic_load_explicit(&victim->runq_tail, memory_order_acquire);
        uint32_t n = (uint32_t)(t - h);
        if (n == 0) break;
        n = n - n / 2u; // steal half (at least 1)
        if (n > LLGO2_P_RUNQ_CAP / 2u) n = LLGO2_P_RUNQ_CAP / 2u;
        llgo2_coro* tmp[LLGO2_P_RUNQ_CAP / 2];
        for (uint32_t i = 0; i < n; i++) {
            tmp[i] = victim->runq[(h + i) & LLGO2_P_RUNQ_MASK];
        }
        if (atomic_compare_exchange_strong_explicit(
                &victim->runq_head, &h, h + n, memory_order_acq_rel, memory_order_relaxed)) {
            llgo2_coro* ret = tmp[n - 1u];
            if (n > 1u && dst) {
                uint32_t dt = atomic_load_explicit(&dst->runq_tail, memory_order_relaxed);
                uint32_t dh = atomic_load_explicit(&dst->runq_head, memory_order_acquire);
                for (uint32_t i = 0; i < n - 1u; i++) {
                    if ((uint32_t)(dt - dh) < LLGO2_P_RUNQ_CAP) {
                        dst->runq[dt & LLGO2_P_RUNQ_MASK] = tmp[i];
                        dt++;
                    } else {
                        gmp_global_push(tmp[i]);
                    }
                }
                atomic_store_explicit(&dst->runq_tail, dt, memory_order_release);
            }
            return ret;
        }
    }
    if (steal_runnext) {
        llgo2_coro* rn = atomic_load_explicit(&victim->runnext, memory_order_acquire);
        if (rn != NULL) {
            if (atomic_compare_exchange_strong_explicit(
                    &victim->runnext, &rn, (llgo2_coro*)NULL, memory_order_acq_rel, memory_order_relaxed)) {
                victim->direct_handoffs = 0;
                return rn;
            }
        }
    }
    return NULL;
}

static inline uint64_t p_xorshift64(llgo2_p* p) {
    uint64_t x = p->rng_state;
    if (x == 0) x = 0x9e3779b97f4a7c15ULL;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    p->rng_state = x;
    return x;
}

static llgo2_p g_ps_storage[LLGO2_MAX_P];

static inline llgo2_p* p_try_acquire_slot(int32_t idx) {
    llgo2_p* p = &g_ps_storage[idx];
    uint32_t exp = LLGO2_P_IDLE;
    if (atomic_compare_exchange_strong_explicit(
            &p->status, &exp, LLGO2_P_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
        if (__builtin_expect(p->rng_state == 0ULL, 0)) {
            p->id = idx;
            p->rng_state = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(idx + 1) * 0xbf58476d1ce4e5b9ULL);
        }
        atomic_fetch_sub_explicit(&g_idle_p_count, 1, memory_order_relaxed);
        atomic_fetch_or_explicit(&g_active_p_mask, 1ULL << (uint32_t)idx, memory_order_release);
        LLGO2_TSAN_ACQUIRE(p);
        return p;
    }
    return NULL;
}

static llgo2_p* p_acquire_idle(llgo2_p* prefer) {
    int32_t np = gmp_num_procs();
    // 1. Prefer an idle P that already holds local runnable work (e.g. handed off
    //    from a blocking syscall/netpoll) so work resumes immediately in L1 with
    //    zero stealing and never strands on an idle P.
    if (prefer && prefer->id < np && p_has_work(prefer)) {
        llgo2_p* got = p_try_acquire_slot(prefer->id);
        if (got) return got;
    }
    uint64_t wm = atomic_load_explicit(&g_active_p_mask, memory_order_acquire);
    while (wm != 0ULL) {
        int32_t i = (int32_t)__builtin_ctzll(wm);
        wm &= wm - 1ULL;
        if (i >= np) break;
        llgo2_p* cand = &g_ps[i];
        if (atomic_load_explicit(&cand->status, memory_order_acquire) == LLGO2_P_IDLE && p_has_work(cand)) {
            llgo2_p* got = p_try_acquire_slot(i);
            if (got) return got;
        }
    }
    // 2. Otherwise prefer our previous P for cache affinity, then any idle P.
    if (prefer && prefer->id < np) {
        llgo2_p* got = p_try_acquire_slot(prefer->id);
        if (got) return got;
    }
    for (int32_t i = 0; i < np; i++) {
        llgo2_p* got = p_try_acquire_slot(i);
        if (got) return got;
    }
    return NULL;
}

static inline void gmp_wakep(void);

static void p_release_common(llgo2_m_state* m, llgo2_p* p, bool clear_handoffs, bool wake_on_any_work) {
    m->old_p = p;
    int32_t np = gmp_num_procs();
    bool drained = false;
    if (p->id >= np) {
        llgo2_coro* stranded;
        while ((stranded = p_runq_get(p)) != NULL) {
            gmp_global_push(stranded);
            drained = true;
        }
    }
    bool p_work = p_has_work(p);
    if (p_work) {
        if (clear_handoffs) p->direct_handoffs = 0;
    } else {
        atomic_fetch_and_explicit(&g_active_p_mask, ~(1ULL << (uint32_t)p->id), memory_order_release);
    }
    LLGO2_TSAN_RELEASE(p);
    atomic_store_explicit(&p->status, LLGO2_P_IDLE, memory_order_release);
    if (p->id < np) {
        atomic_fetch_add_explicit(&g_idle_p_count, 1, memory_order_seq_cst);
        if (__builtin_expect(atomic_load_explicit(&g_p_waiters, memory_order_relaxed) > 0, 0)) {
            atomic_fetch_add_explicit(&g_p_idle_seq, 1u, memory_order_release);
            llgo2_futex_wake(&g_p_idle_seq, 1);
        }
    }
    if (drained || (wake_on_any_work && (p_work || atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0))) {
        gmp_wakep();
    }
}

static void p_release_idle(llgo2_m_state* m) {
    llgo2_p* p = atomic_exchange_explicit(&m->cur_p, (llgo2_p*)NULL, memory_order_acq_rel);
    if (p) p_release_common(m, p, false, false);
}

static LLGO2_SCHED_TRAMP void* gmp_worker_entry(void* arg);

static _Atomic int32_t g_gmp_spawning_ms = 0;
static _Atomic int32_t g_syscall_p_count = 0;

static void gmp_spawn_worker_m(void) {
    llgo2_sysmon_ensure_started();
    // Cap worker Ms to GOMAXPROCS + detached/syscall Ms AND in-flight spawns <= idle Ps.
    int32_t np = gmp_num_procs();
    int32_t max_workers = np + atomic_load_explicit(&g_detached_m_count, memory_order_relaxed) +
                          atomic_load_explicit(&g_syscall_p_count, memory_order_relaxed);
    if (max_workers < 1) max_workers = 1;
    if (max_workers > 512) max_workers = 512;
    if (atomic_load_explicit(&g_gmp_workers_total, memory_order_relaxed) >= max_workers) return;
    int32_t sp = atomic_load_explicit(&g_gmp_spawning_ms, memory_order_acquire);
    for (;;) {
        int32_t idle = atomic_load_explicit(&g_idle_p_count, memory_order_acquire);
        if (idle <= 0 || sp >= idle) return;
        if (atomic_compare_exchange_weak_explicit(
                &g_gmp_spawning_ms, &sp, sp + 1, memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }
    int32_t cur = atomic_load_explicit(&g_gmp_workers_total, memory_order_relaxed);
    while (cur < max_workers) {
        if (atomic_compare_exchange_weak_explicit(
                &g_gmp_workers_total, &cur, cur + 1, memory_order_acq_rel, memory_order_relaxed)) {
            // Go & C execute natively on M's OS stack (only ~GOMAXPROCS Ms exist; 0 per-G stacks!).
            if (!llgo2_os_thread_spawn(gmp_worker_entry, NULL, 8u * 1024u * 1024u)) {
                atomic_fetch_sub_explicit(&g_gmp_workers_total, 1, memory_order_relaxed);
                atomic_fetch_sub_explicit(&g_gmp_spawning_ms, 1, memory_order_release);
            }
            return;
        }
    }
    atomic_fetch_sub_explicit(&g_gmp_spawning_ms, 1, memory_order_release);
}

// Packed atomic park state:
//   high 32 bits: waiters (Ms currently in the park protocol)
//   low  32 bits: tokens  (in-flight wakeups issued to parked waiters; invariant: tokens <= waiters)
// Packing waiters + tokens in one 64-bit atomic eliminates the stale wake_pending
// latch deadlock when a waking M exits park concurrently with gmp_wakep().
static _Atomic uint64_t g_m_park_state = 0;

static inline void m_park_enter(void) {
    atomic_fetch_add_explicit(&g_m_park_state, 1ULL << 32, memory_order_seq_cst);
}

static inline void m_park_exit(void) {
    uint64_t st = atomic_load_explicit(&g_m_park_state, memory_order_relaxed);
    for (;;) {
        uint32_t w = (uint32_t)(st >> 32);
        uint32_t tok = (uint32_t)st;
        uint32_t nw = (w > 0u) ? (w - 1u) : 0u;
        uint32_t ntok = (tok > 0u) ? (tok - 1u) : 0u;
        if (ntok > nw) ntok = nw;
        uint64_t nst = ((uint64_t)nw << 32) | (uint64_t)ntok;
        if (atomic_compare_exchange_weak_explicit(
                &g_m_park_state, &st, nst, memory_order_acq_rel, memory_order_relaxed)) {
            return;
        }
    }
}

static inline void gmp_wakep_want(int32_t want_tokens) {
    // Full Dekker barrier against p_release_idle() + runqueue recheck in llgo2_m_schedule_loop
    // so a work push cannot reorder past the idle_p / spinning / park_state loads on ARM64.
    atomic_thread_fence(memory_order_seq_cst);
    int32_t idle = atomic_load_explicit(&g_idle_p_count, memory_order_acquire);
    if (idle <= 0) return;
    int32_t spinning = atomic_load_explicit(&g_spinning_m_count, memory_order_acquire);
    if (want_tokens <= 1 && spinning > 0) return;
    int32_t cap = idle - spinning;
    if (cap <= 0) return;
    int32_t target = (want_tokens < cap) ? want_tokens : cap;
    if (target < 1) target = 1;

    uint64_t st = atomic_load_explicit(&g_m_park_state, memory_order_seq_cst);
    for (;;) {
        uint32_t w = (uint32_t)(st >> 32);
        uint32_t tok = (uint32_t)st;
        if ((int32_t)tok >= target) return;
        if (w <= tok) {
            // All currently parked Ms already have wakes in flight; spawn a new M if under cap.
            gmp_spawn_worker_m();
            return;
        }
        uint64_t nst = ((uint64_t)w << 32) | (uint64_t)(tok + 1u);
        if (atomic_compare_exchange_weak_explicit(
                &g_m_park_state, &st, nst, memory_order_acq_rel, memory_order_acquire)) {
            atomic_fetch_add_explicit(&g_m_park_futex, 1u, memory_order_release);
            llgo2_futex_wake(&g_m_park_futex, 1);
            return;
        }
    }
}

static inline void gmp_wakep(void) {
    gmp_wakep_want(1);
}

static void gmp_wakep_n(int32_t count) {
    if (count <= 0) return;
    if (count == 1) {
        gmp_wakep_want(1);
        return;
    }
    atomic_thread_fence(memory_order_seq_cst);
    int32_t idle = atomic_load_explicit(&g_idle_p_count, memory_order_acquire);
    if (idle <= 0) return;
    int32_t spinning = atomic_load_explicit(&g_spinning_m_count, memory_order_acquire);
    int32_t need = count - spinning;
    if (need <= 0) return;
    if (need > idle) need = idle;

    int32_t wake_n = 0;
    int32_t spawn_n = 0;
    uint64_t st = atomic_load_explicit(&g_m_park_state, memory_order_seq_cst);
    for (;;) {
        uint32_t w = (uint32_t)(st >> 32);
        uint32_t tok = (uint32_t)st;
        int32_t want = need - (int32_t)tok;
        if (want <= 0) return;
        int32_t avail = (w > tok) ? (int32_t)(w - tok) : 0;
        wake_n = (want < avail) ? want : avail;
        spawn_n = want - wake_n;
        if (wake_n <= 0) break;
        uint64_t nst = ((uint64_t)w << 32) | (uint64_t)(tok + (uint32_t)wake_n);
        if (atomic_compare_exchange_weak_explicit(
                &g_m_park_state, &st, nst, memory_order_acq_rel, memory_order_acquire)) {
            break;
        }
    }
    if (wake_n > 0) {
        atomic_fetch_add_explicit(&g_m_park_futex, 1u, memory_order_release);
#if defined(__linux__)
        llgo2_futex_wake(&g_m_park_futex, wake_n);
#else
        if (wake_n == 1) {
            llgo2_futex_wake(&g_m_park_futex, 1);
        } else {
            for (int32_t i = 0; i < wake_n; i++) {
                llgo2_futex_wake(&g_m_park_futex, 1);
            }
        }
#endif
    }
    if (spawn_n > 0) {
        if (spawn_n > LLGO2_MAX_P) spawn_n = LLGO2_MAX_P;
        for (int32_t i = 0; i < spawn_n; i++) {
            gmp_spawn_worker_m();
        }
    }
}

static void llgo2_gmp_init_once(void) {
    if (__builtin_expect(atomic_load_explicit(&g_gmp_active, memory_order_acquire) != 0, 1)) {
        return;
    }
    llgo2_fast_lock(&g_sched_mu);
    if (atomic_load_explicit(&g_gmp_active, memory_order_acquire) == 0u) {
        if (!g_ps) {
            llgo2_p* ps = g_ps_storage;
            // Only initialize ps[0] upfront; ps[1..N-1] stay demand-zeroed in BSS and are
            // initialized lazily on first acquisition in p_try_acquire_slot -> 0 calloc/page-faults
            // for short-lived CLI processes.
            ps[0].id = 0;
            ps[0].rng_state = 0x9e3779b97f4a7c15ULL ^ 0xbf58476d1ce4e5b9ULL;
            atomic_store_explicit(&ps[0].status, LLGO2_P_RUNNING, memory_order_relaxed);
            g_ps = ps;
            atomic_store_explicit(&__llgo2_m0_state.cur_p, &ps[0], memory_order_release);
            __llgo2_m0_state.old_p = &ps[0];
            atomic_store_explicit(&g_idle_p_count, (int32_t)(g_gomaxprocs - 1), memory_order_release);
        }
        g_multi_core = true;
        atomic_store_explicit(&g_gmp_active, 1u, memory_order_release);
    }
    llgo2_fast_unlock(&g_sched_mu);
}

LLGO2_RT_DEF void llgo2_gmp_init_ext(void) {
    llgo2_gmp_init_once();
}

static void llgo2_gmp_wake_all(void) {
    atomic_fetch_and_explicit(&g_m_park_state, 0xFFFFFFFF00000000ULL, memory_order_release);
    atomic_fetch_add_explicit(&g_m_park_futex, 1u, memory_order_release);
    llgo2_futex_wake(&g_m_park_futex, 1024);
    if (atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
#ifndef LLGO2_RT_SINGLE_TU
        if (__llgo2_timer_wake)
#endif
            __llgo2_timer_wake();
    }
}

// --- Pure Stackless Coroutine Execution Loop (Direct on M's Native OS Stack!) ---
static LLGO2_SCHED_TRAMP void llgo2_run_coro_chain(llgo2_m_state* my_m, llgo2_p* cur_p, llgo2_coro* g, bool stop_on_init) {
    int32_t handoff_budget = 64;
    int32_t runnext_streak = 0;
    while (g != NULL) {
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
        if (__builtin_expect(atomic_load_explicit(&g_sched_done, memory_order_acquire), 0)) {
            return;
        }
        if (stop_on_init && __builtin_expect(atomic_load_explicit(&g_init_susp_done, memory_order_acquire), 0)) {
            if (cur_p) p_runq_put(cur_p, g, false);
            else gmp_global_push(g);
            return;
        }
    resume_same:
        atomic_store_explicit(&g->g_state, LLGO2_G_RUNNING, memory_order_release);
        atomic_store_explicit(&g->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
        LLGO2_TSAN_ACQUIRE(g);
        g->requeue_tail = 0;

        tls_cur_coro = g;
        __llgo2_tls.cur_coro = g;
        __llgo2_tls.susp_frame = NULL;
        atomic_store_explicit(&my_m->cur_coro, (uintptr_t)g, memory_order_release);
        llgo2_synctest_bubble* prev_b = tls_cur_bubble;
        tls_cur_bubble = g->bubble;

        llgo2_gc_frame* saved_gc = __llgo2_tls.gc_frame;
        __llgo2_tls.gc_frame = NULL;

        uint8_t*            saved_ds_sp  = __llgo2_tls.dstack_sp;
        uint8_t*            saved_ds_end = __llgo2_tls.dstack_end;
        llgo2_dstack_frame* saved_ds_top = __llgo2_tls.dstack_top;
        llgo2_dstack_chunk* saved_ds_cur = __llgo2_tls.dstack_cur;
        llgo2_dstack_chunk* g_dc = g->dstack_cur;
        if (__builtin_expect(g_dc != NULL, 0)) {
            __llgo2_tls.dstack_cur = g_dc;
            __llgo2_tls.dstack_sp  = g_dc->saved_sp;
            __llgo2_tls.dstack_end = g_dc->end;
            __llgo2_tls.dstack_top = g_dc->saved_top;
            g_dc->saved_top = NULL;
        } else {
            __llgo2_tls.dstack_cur = NULL;
            __llgo2_tls.dstack_sp  = NULL;
            __llgo2_tls.dstack_end = NULL;
            __llgo2_tls.dstack_top = NULL;
        }
        uint8_t*            saved_cf_sp  = __llgo2_tls.cframe_sp;
        uint8_t*            saved_cf_end = __llgo2_tls.cframe_end;
        llgo2_cframe_hdr*   saved_cf_top = __llgo2_tls.cframe_top;
        llgo2_cframe_chunk* saved_cf_cur = __llgo2_tls.cframe_cur;
        llgo2_cframe_chunk* g_cc = g->cframe_cur;
        if (__builtin_expect(g_cc != NULL, 0)) {
            __llgo2_tls.cframe_cur = g_cc;
            __llgo2_tls.cframe_sp  = g_cc->saved_sp;
            __llgo2_tls.cframe_end = g_cc->end;
            __llgo2_tls.cframe_top = g_cc->saved_top;
            g_cc->saved_top = NULL;
        } else {
            __llgo2_tls.cframe_cur = NULL;
            __llgo2_tls.cframe_sp  = NULL;
            __llgo2_tls.cframe_end = NULL;
            __llgo2_tls.cframe_top = NULL;
        }

        int32_t st;
        if (g->frame == NULL) {
#if (!defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH) && LLGO2_HAS_OS
#ifndef LLGO2_RT_SINGLE_TU
            if (llgo2_sjlj_run_coro_step)
#endif
                st = llgo2_sjlj_run_coro_step(g, true);
#ifndef LLGO2_RT_SINGLE_TU
            else
                st = __llgo2_coro_call_resume((llgo2_resume_fn)g->entry_fn, g->arg_ptr);
#endif
#else
            st = __llgo2_coro_call_resume((llgo2_resume_fn)g->entry_fn, g->arg_ptr);
#endif
            if (st != 0) {
                g->frame = (void*)__llgo2_tls.susp_frame;
                __llgo2_tls.susp_frame = NULL;
                g->arg_ptr = NULL;
                if (g->frame == NULL) {
                    st = 0;
                }
            }
        } else {
            llgo2_coro_frame_hdr* hdr = (llgo2_coro_frame_hdr*)g->frame;
            (void)hdr;
#if (!defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH) && LLGO2_HAS_OS
#ifndef LLGO2_RT_SINGLE_TU
            if (llgo2_sjlj_run_coro_step)
#endif
                st = llgo2_sjlj_run_coro_step(g, false);
#ifndef LLGO2_RT_SINGLE_TU
            else
                st = __llgo2_coro_call_resume2(hdr->resume_fn, g->frame, NULL);
#endif
#else
            st = __llgo2_coro_call_resume2(hdr->resume_fn, g->frame, NULL);
#endif
            __llgo2_tls.susp_frame = NULL;
        }

        llgo2_dstack_chunk* out_dc = __llgo2_tls.dstack_cur;
        g->dstack_cur = out_dc;
        if (__builtin_expect(out_dc != NULL, 0)) {
            out_dc->saved_sp  = __llgo2_tls.dstack_sp;
            out_dc->saved_top = __llgo2_tls.dstack_top;
        }
        __llgo2_tls.dstack_sp  = saved_ds_sp;
        __llgo2_tls.dstack_end = saved_ds_end;
        __llgo2_tls.dstack_top = saved_ds_top;
        __llgo2_tls.dstack_cur = saved_ds_cur;

        llgo2_cframe_chunk* out_cc = __llgo2_tls.cframe_cur;
        g->cframe_cur = out_cc;
        if (__builtin_expect(out_cc != NULL, 0)) {
            out_cc->saved_sp  = __llgo2_tls.cframe_sp;
            out_cc->saved_top = __llgo2_tls.cframe_top;
        }
        __llgo2_tls.cframe_sp  = saved_cf_sp;
        __llgo2_tls.cframe_end = saved_cf_end;
        __llgo2_tls.cframe_top = saved_cf_top;
        __llgo2_tls.cframe_cur = saved_cf_cur;
        LLGO2_TSAN_RELEASE(g);

        __llgo2_tls.gc_frame = saved_gc;
        tls_cur_bubble = prev_b;
        tls_cur_coro = NULL;
        __llgo2_tls.cur_coro = NULL;
        atomic_store_explicit(&my_m->cur_coro, 0u, memory_order_release);

        cur_p = atomic_load_explicit(&my_m->cur_p, memory_order_acquire);

        if (st == 0) {
            uint8_t main_kind = g->is_main;
            g->frame = NULL;
            g->arg_ptr = NULL;
            g->leaf_arg0 = NULL;
            g->leaf_heap_buf = NULL;
            if (g->cached_sel_state) {
                llgo2_select_state_release((llgo2_select_state*)g->cached_sel_state);
                g->cached_sel_state = NULL;
            }
            if (g->dstack_cur) {
                llgo2_dstack_release_all(g->dstack_cur);
                g->dstack_cur = NULL;
            }
            if (g->cframe_cur) {
                llgo2_cframe_release_all(g->cframe_cur);
                g->cframe_cur = NULL;
            }
            g->leaf_has_ptr = 0;
            if (main_kind == 2) {
                atomic_store_explicit(&g->g_state, LLGO2_G_IDLE, memory_order_release);
                atomic_store_explicit(&g_init_susp_done, true, memory_order_release);
                atomic_fetch_add_explicit(&g_init_susp_futex, 1u, memory_order_release);
                llgo2_futex_wake(&g_init_susp_futex, 1);
                llgo2_gmp_wake_all();
                if (stop_on_init) return;
            } else if (main_kind == 1) {
                g->done = 1;
                atomic_store_explicit(&g->g_state, LLGO2_G_DEAD, memory_order_release);
                synctest_coro_finish(g);
                if (cur_p) {
                    atomic_store_explicit(&cur_p->coro_delta,
                        atomic_load_explicit(&cur_p->coro_delta, memory_order_relaxed) - 1,
                        memory_order_release);
                } else {
                    atomic_fetch_sub_explicit(&g_total_coros, 1, memory_order_acq_rel);
                }
                if (!my_m || !my_m->is_m0) {
                    // Go spec: returning from main.main exits the process immediately
                    // without waiting for daemon/background goroutines (which may
                    // currently own M0 inside a blocking C/syscall wait such as
                    // __llgo2_cleanup_dequeue, timer, net.Accept, or select{}).
                    // Use fast OS process termination (matching __llgo2_exit_fast) rather
                    // than CRT exit(0), which runs DLL_PROCESS_DETACH / atexit teardown
                    // while background worker/GC threads are still active on Windows.
                    fflush(stdout);
                    fflush(stderr);
#if LLGO2_HAS_WINDOWS
                    TerminateProcess(GetCurrentProcess(), 0);
#elif LLGO2_HAS_PTHREAD
                    _exit(0);
#else
                    exit(0);
#endif
                }
                atomic_store_explicit(&g_sched_done, true, memory_order_release);
                llgo2_gmp_wake_all();
                return;
            } else {
                if (__builtin_expect(g->select_n > 0, 0)) {
                    select_unlink_coro_per_chan(g);
                }
                g->done = 1;
                atomic_store_explicit(&g->g_state, LLGO2_G_DEAD, memory_order_release);
                synctest_coro_finish(g);
                if (!g->is_system) {
                    if (cur_p) {
                        atomic_store_explicit(&cur_p->coro_delta,
                            atomic_load_explicit(&cur_p->coro_delta, memory_order_relaxed) - 1,
                            memory_order_release);
                    } else {
                        atomic_fetch_sub_explicit(&g_total_coros, 1, memory_order_acq_rel);
                    }
                }
                atomic_store_explicit(&g->g_state, LLGO2_G_IDLE, memory_order_release);
                coro_recycle_one(g);
            }
        } else {
            uint32_t expected = LLGO2_G_PARKING;
            if (!atomic_compare_exchange_strong_explicit(
                    &g->g_state, &expected, LLGO2_G_WAITING,
                    memory_order_acq_rel, memory_order_acquire)) {
                if (expected == LLGO2_G_WOKEN) {
                    if (g->requeue_tail) {
                        g->requeue_tail = 0;
                        atomic_store_explicit(&g->g_state, LLGO2_G_RUNNABLE, memory_order_release);
                        gmp_global_push(g);
                        gmp_wakep();
                    } else {
                        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
                            llgo2_gc_wait_stw_done();
                        }
                        goto resume_same;
                    }
                }
            }
        }

        if (__builtin_expect(atomic_load_explicit(&g_sched_done, memory_order_acquire), 0)) {
            return;
        }
        if (stop_on_init && __builtin_expect(atomic_load_explicit(&g_init_susp_done, memory_order_acquire), 0)) {
            return;
        }
        if (--handoff_budget <= 0 || !cur_p ||
            __builtin_expect(atomic_load_explicit(&g_p_waiters, memory_order_relaxed) > 0, 0) ||
            __builtin_expect(cur_p->id >= g_gomaxprocs, 0)) {
            return;
        }
        llgo2_coro* next_g = NULL;
        // Enforce 1/61 global runq fairness even during long local handoff chains.
        if (__builtin_expect((++cur_p->sched_tick % 61u) == 0u, 0)) {
            next_g = gmp_global_pop_batch(cur_p, 1);
            if (next_g) {
                runnext_streak = 0;
                int32_t rem_g = atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed);
                if (rem_g > 0) {
                    gmp_wakep_n(rem_g);
                }
            }
        }
        if (!next_g) {
            next_g = p_runq_get_fair(cur_p, &runnext_streak);
        }
        if (next_g) {
            if (cur_p->direct_handoffs < 64u) cur_p->direct_handoffs++;
            g = next_g;
            continue;
        }
        cur_p->direct_handoffs = 0;
        return;
    }
}

static inline llgo2_coro* gmp_steal_active(llgo2_p* cur_p, bool record_rn, llgo2_coro** seen_rn, int32_t* seen_vid) {
    int32_t np = gmp_num_procs();
    uint64_t mask = atomic_load_explicit(&g_active_p_mask, memory_order_acquire) | 1ULL;
    mask &= ~(1ULL << (uint32_t)cur_p->id);
    if (mask == 0ULL) return NULL;
    uint32_t rot = (uint32_t)(p_xorshift64(cur_p) & 63u);
    uint64_t rmask = (rot == 0u) ? mask : ((mask >> rot) | (mask << (64u - rot)));
    while (rmask != 0ULL) {
        uint32_t bit = (uint32_t)__builtin_ctzll(rmask);
        rmask &= rmask - 1ULL;
        int32_t vid = (int32_t)((bit + rot) & 63u);
        if (vid >= np || vid == cur_p->id) continue;
        llgo2_p* victim = &g_ps[vid];
        // Steal from victim's runq (>=2 Gs) immediately; also steal runnext immediately
        // if victim is IDLE (no active M running on victim to perform an L1 handoff).
        bool steal_rn = (atomic_load_explicit(&victim->status, memory_order_acquire) == LLGO2_P_IDLE);
        llgo2_coro* g = p_runq_steal(cur_p, victim, steal_rn);
        if (g) return g;
        if (record_rn && seen_rn && *seen_rn == NULL) {
            llgo2_coro* rn = atomic_load_explicit(&victim->runnext, memory_order_acquire);
            if (rn != NULL) {
                *seen_rn = rn;
                *seen_vid = vid;
            }
        }
    }
    return NULL;
}

static llgo2_coro* gmp_find_runnable(llgo2_m_state* my_m, llgo2_p* cur_p, bool* out_was_spinning) {
    llgo2_coro* g = NULL;
    if (out_was_spinning) *out_was_spinning = false;
    // 1/61 fairness check on global overflow runq (matching Go's runtime/proc.go).
    if (++cur_p->sched_tick % 61u == 0u) {
        g = gmp_global_pop_batch(cur_p, 1);
        if (g) return g;
    }
    // 1. Lock-free Per-P local runnext / runq.
    g = p_runq_get(cur_p);
    if (g) return g;

    // 2. Global overflow runq batch pop.
    g = gmp_global_pop_batch(cur_p, 16);
    if (g) {
        int32_t rem_g = atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed);
        if (rem_g > 0 || p_has_work(cur_p)) {
            gmp_wakep_n(rem_g > 1 ? rem_g : 1);
        }
        return g;
    }

    // 3. Work-Stealing across active Ps only (skips idle Ps via g_active_p_mask).
    int32_t np = gmp_num_procs();
    llgo2_coro* seen_rn = NULL;
    int32_t seen_vid = -1;
    if (np > 1) {
        for (int pass = 0; pass < 3; pass++) {
            g = gmp_steal_active(cur_p, pass == 2, &seen_rn, &seen_vid);
            if (g) {
                if (p_has_work(cur_p)) gmp_wakep();
                return g;
            }
        }
    }

    // 4. Bounded adaptive spinning (at most 2 spinning Ms at a time).
    int32_t max_spin = (np <= 2) ? (np - 1) : 2;
    if (max_spin > 0) {
        int32_t cur_sp = atomic_load_explicit(&g_spinning_m_count, memory_order_relaxed);
        if (cur_sp < max_spin &&
            atomic_compare_exchange_strong_explicit(
                &g_spinning_m_count, &cur_sp, cur_sp + 1, memory_order_acq_rel, memory_order_relaxed)) {
            if (out_was_spinning) *out_was_spinning = true;
            for (int spin = 0; spin < 48; spin++) {
                if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
                    break;
                }
                llgo2_cpu_pause();
                if (atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) > 0) {
                    g = gmp_global_pop_batch(cur_p, 8);
                    if (g) {
                        atomic_fetch_sub_explicit(&g_spinning_m_count, 1, memory_order_release);
                        gmp_wakep();
                        return g;
                    }
                }
                if ((spin & 15) == 15) {
                    g = gmp_steal_active(cur_p, true, &seen_rn, &seen_vid);
                    if (g) {
                        atomic_fetch_sub_explicit(&g_spinning_m_count, 1, memory_order_release);
                        if (p_has_work(cur_p) || atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) > 0) {
                            gmp_wakep();
                        }
                        return g;
                    }
                    // If the exact same runnext G sat unconsumed across the spin window,
                    // steal it (at spin>=15 when direct_handoffs==0, or at spin==47 even
                    // if direct_handoffs>0 — ensures CPU-bound Gs never starve runnext
                    // while 50ns synchronous ping-pong pairs always hand off in L1!).
                    if (seen_rn != NULL && seen_vid >= 0 && seen_vid < np) {
                        llgo2_p* victim = &g_ps[seen_vid];
                        if (spin == 47 || victim->direct_handoffs == 0u) {
                            llgo2_coro* exp = seen_rn;
                            if (atomic_load_explicit(&victim->runnext, memory_order_acquire) == exp &&
                                atomic_compare_exchange_strong_explicit(
                                    &victim->runnext, &exp, (llgo2_coro*)NULL,
                                    memory_order_acq_rel, memory_order_relaxed)) {
                                victim->direct_handoffs = 0;
                                atomic_fetch_sub_explicit(&g_spinning_m_count, 1, memory_order_release);
                                return exp;
                            }
                            seen_rn = NULL;
                            seen_vid = -1;
                        }
                    }
                }
            }
            atomic_fetch_sub_explicit(&g_spinning_m_count, 1, memory_order_release);
        }
    }
    (void)my_m;
    return NULL;
}

static LLGO2_SCHED_TRAMP void llgo2_m_schedule_loop(bool stop_on_init) {
    bool rechecked = false;
    bool woken_from_park = false;
    for (;;) {
        if (__builtin_expect(atomic_load_explicit(&g_sched_done, memory_order_acquire), 0)) {
            return;
        }
        if (stop_on_init && __builtin_expect(atomic_load_explicit(&g_init_susp_done, memory_order_acquire), 0)) {
            return;
        }
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
        llgo2_m_state* my_m = __llgo2_cur_m();
        llgo2_p* cur_p = atomic_load_explicit(&my_m->cur_p, memory_order_acquire);
        if (cur_p && __builtin_expect(cur_p->id >= g_gomaxprocs, 0)) {
            p_release_idle(my_m);
            cur_p = NULL;
        }
        if (cur_p && __builtin_expect(atomic_load_explicit(&g_p_waiters, memory_order_acquire) > 0, 0)) {
            uint32_t wseq = atomic_load_explicit(&g_p_waiters_seq, memory_order_acquire);
            p_release_idle(my_m);
            // Wait briefly for the waking syscall M to claim the released P instead of
            // immediately re-acquiring it after a 200ns sched_yield() before ulock/futex wakes.
            if (atomic_load_explicit(&g_p_waiters, memory_order_acquire) > 0 &&
                atomic_load_explicit(&g_idle_p_count, memory_order_acquire) > 0 &&
                !atomic_load_explicit(&g_sched_done, memory_order_acquire) &&
                atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) == 0u) {
                llgo2_m_enter_gc_idle(my_m);
                llgo2_futex_wait_timeout(&g_p_waiters_seq, wseq, 250000LL);
                llgo2_m_exit_gc_idle(my_m);
            } else {
                llgo2_os_yield();
            }
            continue;
        }
        if (!cur_p) {
            cur_p = p_acquire_idle(my_m->old_p);
            if (cur_p) {
                atomic_store_explicit(&my_m->cur_p, cur_p, memory_order_release);
            }
        }
        bool was_spinning = false;
        if (cur_p) {
            llgo2_coro* next_g = gmp_find_runnable(my_m, cur_p, &was_spinning);
            (void)was_spinning;
            if (next_g) {
                rechecked = false;
                if (woken_from_park) {
                    woken_from_park = false;
                    if (p_has_work(cur_p) || atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) > 0 ||
                        gmp_any_idle_p_has_work()) {
                        gmp_wakep();
                    }
                }
                llgo2_run_coro_chain(my_m, cur_p, next_g, stop_on_init);
                continue;
            }
            woken_from_park = false;
            p_release_idle(my_m);
            atomic_thread_fence(memory_order_seq_cst);
            bool need_recheck = (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0) ||
                (!rechecked &&
                 atomic_load_explicit(&g_spinning_m_count, memory_order_acquire) == 0 &&
                 gmp_any_stealable_work_exists());
            if (need_recheck) {
                cur_p = p_acquire_idle(my_m->old_p);
                if (cur_p) {
                    rechecked = true;
                    atomic_store_explicit(&my_m->cur_p, cur_p, memory_order_release);
                    continue;
                }
            }
        }
        rechecked = false;
        if (__builtin_expect(atomic_load_explicit(&g_sched_done, memory_order_acquire), 0)) {
            return;
        }
        if (stop_on_init && __builtin_expect(atomic_load_explicit(&g_init_susp_done, memory_order_acquire), 0)) {
            return;
        }
        if (!stop_on_init &&
            atomic_load_explicit(&g_main_sched_started, memory_order_acquire) &&
            atomic_load_explicit(&g_idle_p_count, memory_order_seq_cst) >= gmp_num_procs() &&
            llgo2_total_coros() <= 0) {
            atomic_store_explicit(&g_sched_done, true, memory_order_release);
            llgo2_gmp_wake_all();
            return;
        }
        uint32_t seq = atomic_load_explicit(&g_m_park_futex, memory_order_acquire);
        m_park_enter();
        llgo2_m_enter_gc_idle(my_m);
        if (atomic_load_explicit(&g_sched_done, memory_order_acquire) ||
            (stop_on_init && atomic_load_explicit(&g_init_susp_done, memory_order_acquire))) {
            llgo2_m_exit_gc_idle(my_m);
            m_park_exit();
            return;
        }
        if (atomic_load_explicit(&g_idle_p_count, memory_order_seq_cst) > 0 &&
            (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0 ||
             gmp_any_idle_p_has_work() ||
             (atomic_load_explicit(&g_spinning_m_count, memory_order_acquire) == 0 &&
              gmp_any_stealable_work_exists()))) {
            woken_from_park = true;
            llgo2_m_exit_gc_idle(my_m);
            m_park_exit();
            continue;
        }
        if (atomic_load_explicit(&g_m_park_futex, memory_order_seq_cst) == seq) {
            llgo2_futex_wait(&g_m_park_futex, seq);
        }
        woken_from_park = true;
        llgo2_m_exit_gc_idle(my_m);
        m_park_exit();
    }
}

static LLGO2_SCHED_TRAMP void* gmp_worker_entry(void* arg) {
    (void)arg;
    llgo2_m_state* my_m = llgo2_m_state_claim();
    tls_cur_coro = NULL;
    __llgo2_tls.cur_coro = NULL;
    llgo2_p* init_p = p_acquire_idle(NULL);
    if (init_p) {
        atomic_store_explicit(&my_m->cur_p, init_p, memory_order_release);
    }
    atomic_fetch_sub_explicit(&g_gmp_spawning_ms, 1, memory_order_release);
    llgo2_m_schedule_loop(false);
    p_release_idle(my_m);
    llgo2_m_state_release(my_m);
    atomic_fetch_sub_explicit(&g_gmp_workers_total, 1, memory_order_release);
    return NULL;
}

LLGO2_RT_DEF bool llgo2_goready_nowake(llgo2_coro* g) {
    if (!g) return false;
    LLGO2_TSAN_RELEASE(g);
    llgo2_prof_coro_wake(g);
    synctest_coro_unmark_durable(g);
    if (__builtin_expect(__atomic_load_n(&g->park_on_m, __ATOMIC_ACQUIRE) != 0u, 0)) {
        // Guard 1: goroutine is parked synchronously on an M (no_suspend_depth > 0);
        // wake its M futex directly instead of pushing it onto a P runqueue!
        for (;;) {
            uint32_t st = atomic_load_explicit(&g->g_state, memory_order_acquire);
            if (st != LLGO2_G_PARKING && st != LLGO2_G_WAITING) {
                return false;
            }
            if (atomic_compare_exchange_weak_explicit(
                    &g->g_state, &st, LLGO2_G_WOKEN, memory_order_acq_rel, memory_order_relaxed)) {
                atomic_fetch_add_explicit(&g->m_park_futex, 1u, memory_order_release);
                llgo2_futex_wake(&g->m_park_futex, 1);
                return false;
            }
        }
    }
    for (;;) {
        uint32_t st = atomic_load_explicit(&g->g_state, memory_order_acquire);
        if (st == LLGO2_G_PARKING) {
            // Lock-free wake-during-unwind: stamp WOKEN so owning M resumes directly in L1!
            if (atomic_compare_exchange_weak_explicit(
                    &g->g_state, &st, LLGO2_G_WOKEN, memory_order_acq_rel, memory_order_relaxed)) {
                return false;
            }
            continue;
        }
        if (st != LLGO2_G_WAITING) {
            return false;
        }
        if (atomic_compare_exchange_weak_explicit(
                &g->g_state, &st, LLGO2_G_RUNNABLE, memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }
    llgo2_m_state* my_m = __llgo2_cur_m();
    llgo2_p* cur_p = my_m ? atomic_load_explicit(&my_m->cur_p, memory_order_acquire) : NULL;
    bool solo_runnext = false;
    if (cur_p) {
        solo_runnext = p_runq_put(cur_p, g, true);
    } else {
        gmp_global_push(g);
    }
    if (solo_runnext && cur_p->direct_handoffs >= 1u &&
        atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) == 0) {
        return false;
    }
    if (!solo_runnext && cur_p) {
        cur_p->direct_handoffs = 0;
    }
    return true;
}

LLGO2_RT_DEF void llgo2_gmp_wakep_n(int32_t count) {
    gmp_wakep_n(count);
}

LLGO2_RT_DEF void llgo2_goready(llgo2_coro* g) {
    if (llgo2_goready_nowake(g)) {
        gmp_wakep();
    }
}

void __llgo2_g_spawn(void* entry_fn, void* arg_ptr) {
    llgo2_gmp_init_once();
    bool is_main = false;
    if (__builtin_expect(g_next_spawn_is_main, 0)) {
        SCHED_LOCK();
        if (g_next_spawn_is_main) {
            is_main = true;
            g_next_spawn_is_main = false;
        }
        SCHED_UNLOCK();
    }

    llgo2_coro* c;
    if (__builtin_expect(is_main, 0)) {
        c = &g_main_coro;
    } else {
        c = tls_coro_free;
        if (__builtin_expect(c != NULL, 1)) {
            tls_coro_free = c->next;
            tls_coro_free_n--;
            if (!tls_coro_free) tls_coro_free_tail = NULL;
        } else {
            c = coro_alloc_slow();
        }
    }

    llgo2_m_state* my_m = __llgo2_cur_m();
    llgo2_p* cur_p = my_m ? atomic_load_explicit(&my_m->cur_p, memory_order_acquire) : NULL;

    c->entry_fn = (llgo2_coro_entry_fn)entry_fn;
    c->arg_ptr = arg_ptr;
    c->frame = NULL;
    c->next = NULL;
    c->leaf_arg0 = NULL;
    c->leaf_heap_buf = NULL;
    c->cached_sel_state = NULL;
    c->dstack_cur = NULL;
    c->cframe_cur = NULL;
    c->leaf_arg1 = 0;
    c->leaf_arg2 = 0;
    c->leaf_has_ptr = 0;
    c->leaf_ok = 0;
    c->requeue_tail = 0;
    c->inline_sg.handoff_done = 0;
    c->is_main = is_main ? 1 : 0;
    c->is_system = (!is_main && tls_spawn_system != 0) ? 1 : 0;
    c->handoff_done = 0;
    if (!is_main) {
        llgo2_coro_chunk* ch = coro_chunk_of(c);
        atomic_fetch_or_explicit(
            &ch->live_mask[c->chunk_slot >> 6],
            1ULL << (c->chunk_slot & 63u),
            memory_order_release);
    }
    c->done = 0;
    c->select_n = 0;
    c->select_overflow = 0;
    c->select_park_mu.state = 0;
    atomic_store_explicit(&c->select_done, 0u, memory_order_relaxed);
    atomic_store_explicit(&c->select_in_flight, 0u, memory_order_relaxed);
    c->panic_on_fault = 0;
    c->prof_label = NULL;
    {
        llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_relaxed);
        if (__builtin_expect(p != NULL, 0)) {
            atomic_store_explicit(&p->wait_t0, 0, memory_order_relaxed);
            p->wait_kind = 0;
            p->nstk = 0;
        }
    }
    atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_RUNNABLE, memory_order_relaxed);
    if (is_main) {
        c->gid = 1ULL;
        c->creator_gid = 0ULL;
        c->creator_pc = 0;
    } else {
        if (__builtin_expect(cur_p != NULL, 1)) {
            if (__builtin_expect(cur_p->goidcache >= cur_p->goidcacheend, 0)) {
                cur_p->goidcache = atomic_fetch_add_explicit(&g_next_gid, 16ULL, memory_order_relaxed);
                cur_p->goidcacheend = cur_p->goidcache + 16ULL;
            }
            c->gid = cur_p->goidcache++;
        } else {
            c->gid = atomic_fetch_add_explicit(&g_next_gid, 1ULL, memory_order_relaxed);
        }
        llgo2_coro* parent = __llgo2_cur_g();
        c->creator_gid = (parent && parent->gid != 0) ? parent->gid : 1ULL;
        c->creator_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
    }
    c->bubble = tls_cur_bubble;
    atomic_store_explicit(&c->durably_blocked, 0u, memory_order_relaxed);
    if (__builtin_expect(c->bubble != NULL, 0)) {
        llgo2_synctest_bubble* b = c->bubble;
        llgo2_fast_lock(&b->mu);
        b->total++;
        b->running++;
        llgo2_fast_unlock(&b->mu);
    }

    LLGO2_TSAN_RELEASE(c);
    atomic_store_explicit(&c->g_state, LLGO2_G_RUNNABLE, memory_order_release);
    if (cur_p) {
        if (!c->is_system) {
            atomic_store_explicit(&cur_p->coro_delta,
                atomic_load_explicit(&cur_p->coro_delta, memory_order_relaxed) + 1,
                memory_order_release);
        }
        cur_p->direct_handoffs = 0;
        p_runq_put(cur_p, c, true);
    } else {
        if (!c->is_system) {
            atomic_fetch_add_explicit(&g_total_coros, 1, memory_order_acq_rel);
        }
        gmp_global_push(c);
    }
    if (!is_main) {
        llgo2_sysmon_ensure_started();
        gmp_wakep();
    }
}

void __llgo2_run_init_susp(void) {
    if (__builtin_expect(__llgo2_tls.susp_frame == NULL, 1)) {
        return;
    }
    llgo2_gmp_init_once();
    llgo2_sysmon_ensure_started();
    llgo2_coro* c = &g_main_coro;
    c->frame = (void*)__llgo2_tls.susp_frame;
    __llgo2_tls.susp_frame = NULL;
    {
        llgo2_dstack_chunk* init_dc = __llgo2_tls.dstack_cur;
        c->dstack_cur = init_dc;
        if (init_dc != NULL) {
            init_dc->saved_sp  = __llgo2_tls.dstack_sp;
            init_dc->saved_top = __llgo2_tls.dstack_top;
        }
        __llgo2_tls.dstack_cur = NULL;
        __llgo2_tls.dstack_sp  = NULL;
        __llgo2_tls.dstack_end = NULL;
        __llgo2_tls.dstack_top = NULL;

        llgo2_cframe_chunk* init_cc = __llgo2_tls.cframe_cur;
        c->cframe_cur = init_cc;
        if (init_cc != NULL) {
            init_cc->saved_sp  = __llgo2_tls.cframe_sp;
            init_cc->saved_top = __llgo2_tls.cframe_top;
        }
        __llgo2_tls.cframe_cur = NULL;
        __llgo2_tls.cframe_sp  = NULL;
        __llgo2_tls.cframe_end = NULL;
        __llgo2_tls.cframe_top = NULL;
    }
    c->entry_fn = NULL;
    c->arg_ptr = NULL;
    c->done = 0;
    c->is_main = 2; // init() mode: exit temporary schedule loop when st == 0
    atomic_store_explicit(&g_init_susp_done, false, memory_order_release);

    uint32_t exp = LLGO2_G_PARKING;
    if (!atomic_compare_exchange_strong_explicit(
            &c->g_state, &exp, LLGO2_G_WAITING, memory_order_acq_rel, memory_order_acquire)) {
        if (exp == LLGO2_G_WOKEN) {
            LLGO2_TSAN_RELEASE(c);
            atomic_store_explicit(&c->g_state, LLGO2_G_RUNNABLE, memory_order_release);
            llgo2_m_state* my_m = __llgo2_cur_m();
            llgo2_p* cur_p = my_m ? atomic_load_explicit(&my_m->cur_p, memory_order_acquire) : NULL;
            if (cur_p) p_runq_put(cur_p, c, true);
            else gmp_global_push(c);
        }
    }
    // Detach M0's P (waking/spawning a worker M to drive init() + spawned goroutines)
    // and wait on g_init_susp_futex so M0 is NEVER hijacked by infinite daemon goroutines
    // (e.g. runTimerManager, ensureCleanupWorker) spawned during package init()!
    tls_cur_coro = NULL;
    __llgo2_tls.cur_coro = NULL;
    __llgo2_entersyscall();
    gmp_wakep();
    for (;;) {
        uint32_t seq = atomic_load_explicit(&g_init_susp_futex, memory_order_acquire);
        if (atomic_load_explicit(&g_init_susp_done, memory_order_acquire)) {
            break;
        }
        llgo2_futex_wait(&g_init_susp_futex, seq);
    }
    __llgo2_exitsyscall();

    c->is_main = 1;
    atomic_store_explicit(&c->g_state, LLGO2_G_RUNNING, memory_order_release);
    tls_cur_coro = c;
    __llgo2_tls.cur_coro = c;
}

static int32_t sleep_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    return 0;
}

LLGO2_RT_DEF LLGO2_COLD_SIZE __attribute__((noinline))
void llgo2_coro_park_on_m_fallback(llgo2_coro* cur, void* ret_out) {
    if (!cur) return;
#if LLGO2_HAS_OS
    static int strict_checked = 0;
    static bool strict_coro = false;
    if (__builtin_expect(!strict_checked, 0)) {
        const char* ev = getenv("LLGO2_STRICT_CORO");
        strict_coro = (ev != NULL && ev[0] == '1');
        strict_checked = 1;
    }
    if (__builtin_expect(strict_coro && __llgo2_tls.no_suspend_expected == 0, 0)) {
        fprintf(stderr, "llgo2 Guard 1 (LLGO2_STRICT_CORO=1): unexpected M-park fallback (no_suspend_depth=%d)\n",
                __llgo2_tls.no_suspend_depth);
        abort();
    }
    uint32_t exp = LLGO2_G_PARKING;
    if (atomic_compare_exchange_strong_explicit(
            &cur->g_state, &exp, LLGO2_G_WAITING, memory_order_acq_rel, memory_order_acquire)) {
        __llgo2_entersyscall();
        for (;;) {
            uint32_t seq = atomic_load_explicit(&cur->m_park_futex, memory_order_acquire);
            if (atomic_load_explicit(&cur->g_state, memory_order_acquire) != LLGO2_G_WAITING) {
                break;
            }
            llgo2_futex_wait(&cur->m_park_futex, seq);
        }
        __llgo2_exitsyscall();
    }
#endif
    __atomic_store_n(&cur->park_on_m, 0u, __ATOMIC_RELEASE);
    LLGO2_TSAN_ACQUIRE(cur);
    atomic_store_explicit(&cur->g_state, LLGO2_G_RUNNING, memory_order_release);
    atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    if (cur->leaf_frame.resume_fn) {
        (void)cur->leaf_frame.resume_fn(&cur->leaf_frame, ret_out);
    }
}

void* __llgo2_sleep_park_begin(void) {
    if (__builtin_expect(__llgo2_tls.no_suspend_depth > 0, 0)) {
        return NULL;
    }
    llgo2_gmp_init_once();
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return NULL;
    coro_init_leaf_frame(cur, sleep_leaf_resume);
    atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_SLEEP, memory_order_release);
    atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
    return (void*)cur;
}

void __llgo2_sleep_park_commit(void* coro_ptr) {
    llgo2_coro* cur = (llgo2_coro*)coro_ptr;
    if (!cur) return;
    uint32_t exp = LLGO2_G_WOKEN;
    if (atomic_compare_exchange_strong_explicit(
            &cur->g_state, &exp, LLGO2_G_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
        return;
    }
    __llgo2_tls.susp_frame = &cur->leaf_frame;
}

void __llgo2_sleep_wake_coro(void* coro_ptr) {
    llgo2_coro* c = (llgo2_coro*)coro_ptr;
    if (c) llgo2_goready(c);
}

static int32_t select_park_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    llgo2_coro* cur = tls_cur_coro;
    if (cur) select_unlink_coro_per_chan(cur);
    return 0;
}

static int32_t select_forever_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    llgo2_coro* cur = tls_cur_coro;
    if (cur) atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
    return 1;
}

// Legacy 2-phase select park fallback (stackless M:N leaf park).
LLGO2_COLD_SIZE
void __llgo2_coro_select_park_blocking(void) {
    llgo2_gmp_init_once();
    if (atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) == 0u) {
        atomic_store_explicit(&g_legacy_select_ever_used, 1u, memory_order_seq_cst);
    }
    llgo2_coro* c = __llgo2_cur_g();
    if (!c) return;
    if (c->select_n == 0 && !c->select_overflow) {
        if (__builtin_expect(c->bubble != NULL, 0)) {
            synctest_coro_mark_durable(c);
        }
        coro_init_leaf_frame(c, select_forever_leaf_resume);
        atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_SELECT, memory_order_release);
        if (__builtin_expect(__llgo2_tls.no_suspend_depth > 0, 0)) {
            __atomic_store_n(&c->park_on_m, 1u, __ATOMIC_RELEASE);
            atomic_store_explicit(&c->g_state, LLGO2_G_PARKING, memory_order_release);
            llgo2_coro_park_on_m_fallback(c, NULL);
            return;
        }
        atomic_store_explicit(&c->g_state, LLGO2_G_PARKING, memory_order_release);
        __llgo2_tls.susp_frame = &c->leaf_frame;
        return;
    }
    if (c->select_overflow || !c->select_nodes) {
        c->select_n = 0;
        c->select_overflow = 0;
        if (__builtin_expect(__llgo2_tls.no_suspend_depth > 0, 0)) {
            llgo2_os_yield();
            return;
        }
        c->requeue_tail = 1;
        coro_set_leaf_frame(c, yield_leaf_resume);
        atomic_store_explicit(&c->g_state, LLGO2_G_WOKEN, memory_order_release);
        return;
    }
    llgo2_m_state* my_m = __llgo2_cur_m();
    llgo2_p* cur_p = my_m ? atomic_load_explicit(&my_m->cur_p, memory_order_acquire) : NULL;
    if (g_gomaxprocs > 1 && cur_p && !p_has_work(cur_p) &&
        atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed) == 0) {
        bool ready_fast = false;
        for (int iter = 0; iter < 16; iter++) {
            llgo2_cpu_pause();
            for (uint8_t i = 0; i < c->select_n; i++) {
                llgo2_chan* ch = c->select_nodes[i].ch;
                uint8_t is_send = c->select_nodes[i].is_send;
                if (!ch) continue;
                bool r = ch->closed ||
                         (!is_send ? (ch->has_handoff || (ch->cap > 0 && ch->count > 0) || ch->sendq_head != NULL)
                                   : ((ch->cap > 0 && ch->count < ch->cap) || ch->recvq_head != NULL ||
                                      (ch->cap == 0 && ch->select_recv_tag != NULL && ch->select_recv_tag != (void*)c)));
                if (r) {
                    ready_fast = true;
                    break;
                }
            }
            if (ready_fast || p_has_work(cur_p)) break;
        }
        if (ready_fast) {
            c->select_n = 0;
            c->select_overflow = 0;
            return;
        }
    }

    atomic_store_explicit(&c->select_done, 0u, memory_order_release);
    uint32_t pid_shard = cur_p ? ((uint32_t)cur_p->id & (LLGO2_SELECT_SHARDS - 1u)) : 0u;
    for (uint8_t i = 0; i < c->select_n; i++) {
        llgo2_select_node* n = &c->select_nodes[i];
        llgo2_chan* ch = n->ch;
        if (!ch) continue;
        llgo2_select_shard* shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        if (shards == NULL && atomic_load_explicit(&ch->has_select_waiters, memory_order_relaxed) != 0u) {
            llgo2_select_shard* new_shards = (llgo2_select_shard*)__llgo2_alloc(
                (int64_t)(LLGO2_SELECT_SHARDS * sizeof(llgo2_select_shard)));
            if (new_shards) {
                llgo2_wb_ptr((void**)&ch->sel_shards, new_shards);
                llgo2_select_shard* expect = NULL;
                if (__atomic_compare_exchange_n(&ch->sel_shards, &expect, new_shards, false,
                        __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
                    shards = new_shards;
                } else {
                    shards = expect;
                }
            }
        }
        llgo2_select_shard* sh = shards ? &shards[pid_shard] : NULL;
        n->shard = sh;
        llgo2_fast_mutex* lmu = sh ? &sh->mu : &ch->sel_mu;
        llgo2_select_node** lhead = sh ? &sh->head : &ch->select_head;
        uint32_t* lsc = sh ? &sh->send_count : &ch->select_send_count;
        llgo2_fast_lock(lmu);
        n->prev = NULL;
        n->next = *lhead;
        if (*lhead) (*lhead)->prev = n;
        __atomic_store_n(lhead, n, __ATOMIC_RELEASE);
        __atomic_store_n(&n->linked, 1u, __ATOMIC_RELEASE);
        if (n->is_send) {
            __atomic_store_n(lsc, *lsc + 1u, __ATOMIC_RELEASE);
        }
        llgo2_fast_unlock(lmu);
        if (atomic_load_explicit(&ch->has_select_waiters, memory_order_seq_cst) == 0u) {
            atomic_store_explicit(&ch->has_select_waiters, 1u, memory_order_seq_cst);
        }
        if (n->is_send && atomic_load_explicit(&ch->has_select_send_waiters, memory_order_seq_cst) == 0u) {
            atomic_store_explicit(&ch->has_select_send_waiters, 1u, memory_order_seq_cst);
        }
        if (!n->is_send && ch->cap == 0) {
            llgo2_fast_lock(&ch->mu);
            if (!ch->closed) {
                void* prev_tag = ch->select_recv_tag;
                void* new_tag = (prev_tag == NULL || prev_tag == (void*)c) ? (void*)c : LLGO2_SELECT_RECV_MULTI;
                if (new_tag != prev_tag) {
                    __atomic_store_n(&ch->select_recv_tag, new_tag, __ATOMIC_RELEASE);
                }
            }
            llgo2_fast_unlock(&ch->mu);
            select_wake_ch_senders_if_needed(ch);
        }
    }
    atomic_thread_fence(memory_order_seq_cst);
    bool any_ready = false;
    for (uint8_t i = 0; i < c->select_n; i++) {
        if (select_watch_is_ready(c, c->select_nodes[i].ch, c->select_nodes[i].is_send)) {
            any_ready = true;
            break;
        }
    }
    llgo2_fast_lock(&c->select_park_mu);
    if (any_ready || atomic_load_explicit(&c->select_done, memory_order_acquire) != 0u) {
        atomic_store_explicit(&c->select_done, 1u, memory_order_release);
        llgo2_fast_unlock(&c->select_park_mu);
        select_unlink_coro_per_chan(c);
        return;
    }
    if (__builtin_expect(c->bubble != NULL, 0)) {
        bool all_bubbled = true;
        for (uint8_t i = 0; i < c->select_n; i++) {
            llgo2_chan* wch = c->select_nodes[i].ch;
            if (wch != NULL && wch->bubble != c->bubble) {
                all_bubbled = false;
                break;
            }
        }
        if (all_bubbled) synctest_coro_mark_durable(c);
    }
    coro_init_leaf_frame(c, select_park_leaf_resume);
    atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_SELECT, memory_order_release);
    bool park_m = (__llgo2_tls.no_suspend_depth > 0);
    if (__builtin_expect(park_m, 0)) {
        __atomic_store_n(&c->park_on_m, 1u, __ATOMIC_RELEASE);
    }
    atomic_store_explicit(&c->g_state, LLGO2_G_PARKING, memory_order_release);
    llgo2_fast_unlock(&c->select_park_mu);
    if (__builtin_expect(park_m, 0)) {
        llgo2_coro_park_on_m_fallback(c, NULL);
        return;
    }
    __llgo2_tls.susp_frame = &c->leaf_frame;
}

LLGO2_RT_DEF void llgo2_p_release_for_syscall(llgo2_m_state* m) {
    if (!m) return;
    llgo2_p* p = atomic_exchange_explicit(&m->cur_p, (llgo2_p*)NULL, memory_order_acq_rel);
    if (p) {
        m->in_syscall_p = 1;
        atomic_fetch_add_explicit(&g_syscall_p_count, 1, memory_order_acq_rel);
        p_release_common(m, p, true, true);
    }
}

LLGO2_RT_DEF void llgo2_p_reacquire_from_syscall(llgo2_m_state* m) {
    if (!m) return;
    if (m->in_syscall_p) {
        m->in_syscall_p = 0;
        atomic_fetch_sub_explicit(&g_syscall_p_count, 1, memory_order_release);
    }
    if (atomic_load_explicit(&m->cur_p, memory_order_acquire) != NULL) return;
    llgo2_p* p = p_acquire_idle(m->old_p);
    if (p) {
        atomic_store_explicit(&m->cur_p, p, memory_order_release);
        return;
    }
    atomic_fetch_add_explicit(&g_p_waiters, 1, memory_order_seq_cst);
    for (int spins = 0; ; spins++) {
        uint32_t seq = atomic_load_explicit(&g_p_idle_seq, memory_order_acquire);
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
        if (__builtin_expect(atomic_load_explicit(&g_sched_done, memory_order_acquire), 0)) {
            atomic_fetch_sub_explicit(&g_p_waiters, 1, memory_order_release);
            atomic_fetch_add_explicit(&g_p_waiters_seq, 1u, memory_order_release);
            llgo2_futex_wake(&g_p_waiters_seq, 2);
            return;
        }
        p = p_acquire_idle(m->old_p);
        if (p) {
            atomic_fetch_sub_explicit(&g_p_waiters, 1, memory_order_release);
            atomic_fetch_add_explicit(&g_p_waiters_seq, 1u, memory_order_release);
            llgo2_futex_wake(&g_p_waiters_seq, 2);
            atomic_store_explicit(&m->cur_p, p, memory_order_release);
            return;
        }
        if (spins < 16) {
            llgo2_cpu_pause();
        } else {
            llgo2_m_enter_gc_idle(m);
            llgo2_futex_wait_timeout(&g_p_idle_seq, seq, 250000LL);
            llgo2_m_exit_gc_idle(m);
        }
    }
}

LLGO2_RT_DEF void llgo2_gmp_sysmon_retake(llgo2_m_state* m) {
    llgo2_p* p = atomic_load_explicit(&m->cur_p, memory_order_acquire);
    if (!p) return;
    if (atomic_compare_exchange_strong_explicit(
            &m->cur_p, &p, (llgo2_p*)NULL, memory_order_acq_rel, memory_order_relaxed)) {
        atomic_fetch_or_explicit(&m->detached, LLGO2_DETACH_SYSMON, memory_order_release);
        atomic_fetch_add_explicit(&g_detached_m_count, 1, memory_order_relaxed);
        p_release_common(m, p, true, true);
    }
}

LLGO2_RT_DEF void llgo2_gmp_on_set_gomaxprocs(int64_t prev, int64_t n) {
    if (g_ps == NULL) return;
    bool drained = false;
    if (n < prev) {
        int32_t hi = (int32_t)prev;
        if (hi > LLGO2_MAX_P) hi = LLGO2_MAX_P;
        for (int32_t i = (int32_t)n; i < hi; i++) {
            uint32_t st = LLGO2_P_IDLE;
            if (atomic_compare_exchange_strong_explicit(
                    &g_ps[i].status, &st, LLGO2_P_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
                llgo2_coro* stranded;
                while ((stranded = p_runq_get(&g_ps[i])) != NULL) {
                    gmp_global_push(stranded);
                    drained = true;
                }
                atomic_fetch_and_explicit(&g_active_p_mask, ~(1ULL << (uint32_t)i), memory_order_release);
                atomic_store_explicit(&g_ps[i].status, LLGO2_P_IDLE, memory_order_release);
            }
        }
    }
    int32_t idle = 0;
    for (int32_t i = 0; i < (int32_t)n; i++) {
        if (atomic_load_explicit(&g_ps[i].status, memory_order_acquire) == LLGO2_P_IDLE) {
            idle++;
        }
    }
    atomic_store_explicit(&g_idle_p_count, idle, memory_order_release);
    if (drained || (n > prev && gmp_any_work_exists())) {
        gmp_wakep();
    }
}

LLGO2_RT_DEF void llgo2_gmp_sysmon_kick_idle(void) {
    if (atomic_load_explicit(&g_idle_p_count, memory_order_acquire) <= 0) return;
    if (gmp_any_work_exists()) {
        int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
        if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
        for (int32_t i = 0; i < np; i++) {
            g_ps[i].direct_handoffs = 0;
        }
        atomic_fetch_and_explicit(&g_m_park_state, 0xFFFFFFFF00000000ULL, memory_order_release);
        int32_t rem_g = atomic_load_explicit(&g_gmp_rq_len, memory_order_relaxed);
        gmp_wakep_n(rem_g > 1 ? rem_g : 1);
    }
}

#else // !LLGO2_HAS_GMP

LLGO2_RT_DEF void llgo2_gmp_wakep_n(int32_t count) { (void)count; }

void __llgo2_run_init_susp(void) {}
void* __llgo2_sleep_park_begin(void) { return NULL; }
void __llgo2_sleep_park_commit(void* coro_ptr) { (void)coro_ptr; }
void __llgo2_sleep_wake_coro(void* coro_ptr) { (void)coro_ptr; }

#endif // LLGO2_HAS_GMP

