// --- Multi-Core M:N Stackless Coroutine Runqueue, Per-P Local Queues, Per-Channel Locks & sysmon ---

void __llgo2_entersyscall(void);
void __llgo2_exitsyscall(void);

static int64_t g_sched_waiters = 0;
static int64_t g_rq_len = 0;

static llgo2_coro*       g_coro_free = NULL;
static _Atomic int32_t   g_spinning_workers = 0;

// Per-thread local runqueue & coro freelist (L1-cache local, zero global locks!).
static LLGO2_TLS llgo2_coro* tls_lq_head = NULL;
static LLGO2_TLS llgo2_coro* tls_lq_tail = NULL;
static LLGO2_TLS int32_t     tls_lq_len = 0;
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
    if (c->cached_sel_state) mark_fn(wl_ptr, c->cached_sel_state);
    if (c->leaf_has_ptr) {
        for (int k = 0; k < 4; k++) {
            void* p = (void*)(uintptr_t)c->leaf_buf[k];
            if (p) mark_fn(wl_ptr, p);
        }
    }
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
        for (int i = 0; i < LLGO2_CORO_CHUNK_CAP; i++) {
            llgo2_coro* c = &ch->slots[i];
            if (!c->done) {
                coro_mark_one(c, wl_ptr, mark_fn);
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
    target->resume = NULL;
    target->leaf_arg0 = NULL;
    target->leaf_heap_buf = NULL;
    target->cached_sel_state = NULL;
    target->leaf_has_ptr = 0;
    atomic_store_explicit(&target->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    target->done = 1;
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

static inline void tls_lq_push(llgo2_coro* c) {
    c->next = NULL;
    if (tls_lq_tail) {
        tls_lq_tail->next = c;
        tls_lq_tail = c;
    } else {
        tls_lq_head = tls_lq_tail = c;
    }
    tls_lq_len++;
}

static inline llgo2_coro* tls_lq_pop(void) {
    llgo2_coro* c = tls_lq_head;
    if (!c) return NULL;
    tls_lq_head = c->next;
    if (!tls_lq_head) tls_lq_tail = NULL;
    c->next = NULL;
    tls_lq_len--;
    return c;
}

static void rq_push_batch_locked(llgo2_coro* head, llgo2_coro* tail, int32_t count) {
    if (!head) return;
    tail->next = NULL;
    if (g_rq_tail) {
        g_rq_tail->next = head;
        g_rq_tail = tail;
    } else {
        g_rq_head = head;
        g_rq_tail = tail;
    }
    g_rq_len += count;
    SCHED_SIGNAL();
}

static void rq_push_front_batch_locked(llgo2_coro* head, llgo2_coro* tail, int32_t count) {
    if (!head || !tail || count <= 0) return;
    tail->next = g_rq_head;
    g_rq_head = head;
    if (!g_rq_tail) g_rq_tail = tail;
    g_rq_len += count;
    if (count == 1) {
        SCHED_SIGNAL();
    } else {
        SCHED_BCAST();
    }
}

void __llgo2_tls_lq_flush(void) {
    if (!tls_lq_head) return;
    llgo2_coro* h = tls_lq_head;
    llgo2_coro* t = tls_lq_tail;
    int32_t n = tls_lq_len;
    tls_lq_head = tls_lq_tail = NULL;
    tls_lq_len = 0;
    SCHED_LOCK();
    rq_push_front_batch_locked(h, t, n);
    SCHED_UNLOCK();
}


// Wake/enqueue coroutine c using lock-free Dekker handshake on (running, pending_wake):
// guarantees c is enqueued at most once and never lost even when workers drain tls_lq lock-free.
LLGO2_RT_DEF void coro_wake(llgo2_coro* c) {
    if (!c) return;
#if LLGO2_HAS_GMP
    if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
        llgo2_goready(c);
        return;
    }
#endif
    synctest_coro_unmark_durable(c);
    if (c->is_sync_waiter) {
        atomic_store_explicit(&c->pending_wake, 1u, memory_order_seq_cst);
        if (atomic_exchange_explicit(&c->wake_word, 1u, memory_order_acq_rel) == 2u) {
            llgo2_futex_wake(&c->wake_word, 1);
        }
        return;
    }
    atomic_store_explicit(&c->pending_wake, 1u, memory_order_seq_cst);
    if (atomic_load_explicit(&c->running, memory_order_seq_cst) != 0) {
        // Owning worker will observe pending_wake == 1 after clearing running = 0.
        return;
    }
    if (atomic_exchange_explicit(&c->pending_wake, 0u, memory_order_acq_rel) == 0) {
        // Owning worker already claimed the wakeup.
        return;
    }
    // Enqueue onto local queue when running on a worker with room, or global g_rq.
    if (tls_cur_coro != NULL && tls_lq_len < 32 &&
        (!g_multi_core || atomic_load_explicit(&g_sched_waiters_atomic, memory_order_relaxed) == 0)) {
        tls_lq_push(c);
        return;
    }
    SCHED_LOCK();
    c->next = NULL;
    if (g_rq_tail) {
        g_rq_tail->next = c;
        g_rq_tail = c;
    } else {
        g_rq_head = g_rq_tail = c;
    }
    g_rq_len++;
    SCHED_SIGNAL();
    SCHED_UNLOCK();
}

// Legacy helper called while SCHED_LOCK() is already held.
LLGO2_RT_DEF void rq_push_locked(llgo2_coro* c) {
    if (!c) return;
    synctest_coro_unmark_durable(c);
    if (c->is_sync_waiter) {
        atomic_store_explicit(&c->pending_wake, 1u, memory_order_seq_cst);
        if (atomic_exchange_explicit(&c->wake_word, 1u, memory_order_acq_rel) == 2u) {
            llgo2_futex_wake(&c->wake_word, 1);
        }
        return;
    }
    atomic_store_explicit(&c->pending_wake, 1u, memory_order_seq_cst);
    if (atomic_load_explicit(&c->running, memory_order_seq_cst) != 0) {
        return;
    }
    if (atomic_exchange_explicit(&c->pending_wake, 0u, memory_order_acq_rel) == 0) {
        return;
    }
    c->next = NULL;
    if (g_rq_tail) {
        g_rq_tail->next = c;
        g_rq_tail = c;
    } else {
        g_rq_head = g_rq_tail = c;
    }
    g_rq_len++;
    SCHED_SIGNAL();
}

LLGO2_RT_DEF llgo2_coro* rq_pop_locked(void) {
    llgo2_coro* c = g_rq_head;
    if (!c) return NULL;
    g_rq_head = c->next;
    if (!g_rq_head) g_rq_tail = NULL;
    c->next = NULL;
    if (g_rq_len > 0) g_rq_len--;
    return c;
}

// Fair batch-pop: takes at most g_rq_len / (2 * GOMAXPROCS) clamped to [1, max_n]
// so small parallel bursts (e.g. parallel-4x5M) distribute 1-per-core while
// large batches (spawn-batch-10k) amortize lock acquisitions 16x!
static llgo2_coro* rq_pop_batch_to_tls_locked(int32_t max_n) {
    llgo2_coro* first = rq_pop_locked();
    if (!first) return NULL;
    int64_t np = g_gomaxprocs > 1 ? g_gomaxprocs : 1;
    int32_t take = (int32_t)(g_rq_len / (np * 2));
    if (take > max_n - 1) take = max_n - 1;
    for (int32_t i = 0; i < take && g_rq_head != NULL; i++) {
        llgo2_coro* c = rq_pop_locked();
        tls_lq_push(c);
    }
    return first;
}


static bool g_next_spawn_is_main = false;
static _Atomic uint64_t g_next_gid = 2;

static inline llgo2_coro* llgo2_root_coro(llgo2_coro* c) {
    while (c && c->is_sync_waiter && c->sync_prev) {
        c = c->sync_prev;
    }
    return c;
}

void __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_creator_gid, uintptr_t* out_creator_pcs3) {
    llgo2_coro* r = llgo2_root_coro(tls_cur_coro);
    if (out_gid) *out_gid = (r && r->gid != 0) ? r->gid : 1ULL;
    if (out_creator_gid) *out_creator_gid = r ? r->creator_gid : 0ULL;
    if (out_creator_pcs3) {
        if (r) {
            out_creator_pcs3[0] = r->creator_pcs[0];
            out_creator_pcs3[1] = r->creator_pcs[1];
            out_creator_pcs3[2] = r->creator_pcs[2];
        } else {
            out_creator_pcs3[0] = 0;
            out_creator_pcs3[1] = 0;
            out_creator_pcs3[2] = 0;
        }
    }
}

void __llgo2_sched_begin_main(void) {
    SCHED_LOCK();
    g_next_spawn_is_main = true;
    atomic_store_explicit(&g_main_is_coro, true, memory_order_release);
    SCHED_UNLOCK();
}

int64_t __llgo2_num_goroutine(void) {
    int64_t n = atomic_load_explicit(&g_total_coros, memory_order_acquire);
    if (!atomic_load_explicit(&g_main_is_coro, memory_order_acquire)) {
        n += 1;
    }
    return n < 1 ? 1 : n;
}

int32_t __llgo2_sched_done(void) {
    return atomic_load_explicit(&g_sched_done, memory_order_acquire) ? 1 : 0;
}

LLGO2_RT_DEF void select_unlink_coro_locked(llgo2_coro* c) {
    if (!c || !c->select_nodes) return;
    for (uint8_t i = 0; i < c->select_n; i++) {
        llgo2_select_node* n = &c->select_nodes[i];
        if (!n->linked) continue;
        llgo2_chan* ch = n->ch;
        if (n->prev) {
            n->prev->next = n->next;
        } else if (ch && ch->select_head == n) {
            ch->select_head = n->next;
        }
        if (n->next) {
            n->next->prev = n->prev;
        }
        if (n->is_send && ch && ch->select_send_count > 0) {
            ch->select_send_count--;
            if (ch->select_send_count == 0) {
                atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_release);
            }
        }
        if (ch && ch->select_head == NULL) {
            atomic_store_explicit(&ch->has_select_waiters, 0u, memory_order_release);
        }
        n->prev = NULL;
        n->next = NULL;
        n->linked = 0;
    }
    c->select_n = 0;
    c->select_overflow = 0;
}

LLGO2_RT_DEF void select_wake_ch_locked(llgo2_chan* ch) {
    if (!ch) return;
    while (ch->select_head != NULL) {
        llgo2_coro* c = ch->select_head->coro;
        select_unlink_coro_locked(c);
        if (c) {
            rq_push_locked(c);
        }
    }
    atomic_store_explicit(&ch->has_select_waiters, 0u, memory_order_release);
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void select_wake_batch_stackful(llgo2_coro** batch, int n_batch) {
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
    for (int i = 0; i < n_wakep; i++) {
        llgo2_gmp_wakep_ext();
    }
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void select_drain_list_all(
    llgo2_fast_mutex* mu, llgo2_select_node** head,
    uint32_t* send_count, llgo2_coro** batch, int* n_batch) {
    if (__atomic_load_n(head, __ATOMIC_ACQUIRE) == NULL) return;
    llgo2_fast_lock(mu);
    while (*head != NULL) {
        llgo2_select_node* n = *head;
        *head = n->next;
        if (*head) (*head)->prev = NULL;
        n->prev = NULL;
        n->next = NULL;
        if (n->is_send && *send_count > 0) {
            (*send_count)--;
        }
        bool flush = false;
        llgo2_coro* c = n->coro;
        if (c) {
#if LLGO2_HAS_GMP
            if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
                if (atomic_exchange_explicit(&c->select_done, 1u, memory_order_acq_rel) == 0u) {
                    atomic_fetch_add_explicit(&c->select_in_flight, 1u, memory_order_acq_rel);
                    batch[(*n_batch)++] = c;
                    if (*n_batch == 32) flush = true;
                }
            } else
#endif
            {
                SCHED_LOCK();
                rq_push_locked(c);
                SCHED_UNLOCK();
            }
        }
        __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
        if (flush) {
            llgo2_fast_unlock(mu);
            select_wake_batch_stackful(batch, *n_batch);
            *n_batch = 0;
            llgo2_fast_lock(mu);
        }
    }
    *send_count = 0;
    llgo2_fast_unlock(mu);
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void select_drain_list_senders(
    llgo2_fast_mutex* mu, llgo2_select_node** head,
    uint32_t* send_count, llgo2_coro** batch, int* n_batch) {
    if (__atomic_load_n(send_count, __ATOMIC_ACQUIRE) == 0u) return;
    llgo2_fast_lock(mu);
    llgo2_select_node* n = *head;
    while (n != NULL) {
        llgo2_select_node* next = n->next;
        if (n->is_send) {
            if (n->prev) n->prev->next = n->next;
            else if (*head == n) *head = n->next;
            if (n->next) n->next->prev = n->prev;
            n->prev = NULL;
            n->next = NULL;
            if (*send_count > 0) (*send_count)--;
            bool flush = false;
            llgo2_coro* c = n->coro;
            if (c) {
#if LLGO2_HAS_GMP
                if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
                    if (atomic_exchange_explicit(&c->select_done, 1u, memory_order_acq_rel) == 0u) {
                        atomic_fetch_add_explicit(&c->select_in_flight, 1u, memory_order_acq_rel);
                        batch[(*n_batch)++] = c;
                        if (*n_batch == 32) flush = true;
                    }
                } else
#endif
                {
                    SCHED_LOCK();
                    rq_push_locked(c);
                    SCHED_UNLOCK();
                }
            }
            __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
            if (flush) {
                llgo2_fast_unlock(mu);
                select_wake_batch_stackful(batch, *n_batch);
                *n_batch = 0;
                llgo2_fast_lock(mu);
                next = *head;
            }
        }
        n = next;
    }
    llgo2_fast_unlock(mu);
}

LLGO2_RT_DEF LLGO2_COLD_SIZE __attribute__((noinline)) void llgo2_select_wake_ch_slow(llgo2_chan* ch) {
    atomic_thread_fence(memory_order_seq_cst);
    if (__builtin_expect(atomic_load_explicit(&ch->has_select_waiters, memory_order_acquire) != 0, 0)) {
        atomic_store_explicit(&ch->has_select_waiters, 0u, memory_order_seq_cst);
        atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_seq_cst);
        llgo2_coro* batch[32];
        int n_batch = 0;
        select_drain_list_all(&ch->sel_mu, &ch->select_head, &ch->select_send_count, batch, &n_batch);
        llgo2_select_shard* shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        if (shards == NULL) {
            shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        }
        if (shards != NULL) {
            for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                select_drain_list_all(&shards[k].mu, &shards[k].head, &shards[k].send_count, batch, &n_batch);
            }
        }
        if (n_batch > 0) {
            select_wake_batch_stackful(batch, n_batch);
        }
    }
}

LLGO2_RT_DEF LLGO2_COLD_SIZE __attribute__((noinline)) void llgo2_select_wake_ch_senders_slow(llgo2_chan* ch) {
    atomic_thread_fence(memory_order_seq_cst);
    if (__builtin_expect(atomic_load_explicit(&ch->has_select_send_waiters, memory_order_acquire) != 0, 0)) {
        atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_seq_cst);
        llgo2_coro* batch[32];
        int n_batch = 0;
        select_drain_list_senders(&ch->sel_mu, &ch->select_head, &ch->select_send_count, batch, &n_batch);
        llgo2_select_shard* shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        if (shards == NULL) {
            shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        }
        if (shards != NULL) {
            for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                select_drain_list_senders(&shards[k].mu, &shards[k].head, &shards[k].send_count, batch, &n_batch);
            }
        }
        if (n_batch > 0) {
            select_wake_batch_stackful(batch, n_batch);
        }
    }
}


static bool select_watch_is_ready(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!ch) return false;
    // Lock-free Dekker double-check (caller issued seq_cst fence after linking & setting
    // has_select_waiters = 1; channel mutators issue seq_cst fence before reading
    // has_select_waiters in select_wake_ch_if_needed). Eliminates ch->mu contention!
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

static void coro_finish_and_recycle(llgo2_coro* target) {
    if (__builtin_expect(target->select_n > 0, 0)) {
        SCHED_LOCK();
        select_unlink_coro_locked(target);
        SCHED_UNLOCK();
    }
    synctest_coro_finish(target);
    atomic_fetch_sub_explicit(&g_total_coros, 1, memory_order_acq_rel);
    coro_recycle_one(target);
}

// Legacy alias kept for rt_os_sig.c sema_try_help_coro (called while SCHED_LOCK held).
LLGO2_RT_DEF void coro_unlink_and_free_locked(llgo2_coro* target) {
    if (target->select_n > 0) {
        select_unlink_coro_locked(target);
    }
    synctest_coro_finish(target);
    atomic_fetch_sub_explicit(&g_total_coros, 1, memory_order_acq_rel);
    coro_recycle_one(target);
}

void __llgo2_sched_ensure_bg(void);

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    llgo2_coro* c = tls_coro_free;
    if (__builtin_expect(c != NULL, 1)) {
        tls_coro_free = c->next;
        if (!tls_coro_free) tls_coro_free_tail = NULL;
        tls_coro_free_n--;
    } else {
        c = coro_alloc_slow();
    }
    memset(c, 0, offsetof(llgo2_coro, select_nodes));
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;

    bool is_main = false;
    if (__builtin_expect(g_next_spawn_is_main, 0)) {
        SCHED_LOCK();
        if (g_next_spawn_is_main) {
            is_main = true;
            g_next_spawn_is_main = false;
        }
        SCHED_UNLOCK();
    }
    c->is_main = is_main ? 1 : 0;
    if (is_main) {
        c->gid = 1ULL;
        c->creator_gid = 0ULL;
    } else {
        c->gid = atomic_fetch_add_explicit(&g_next_gid, 1ULL, memory_order_relaxed);
        llgo2_coro* parent = llgo2_root_coro(tls_cur_coro);
        c->creator_gid = (parent && parent->gid != 0) ? parent->gid : 1ULL;
#if (defined(__APPLE__) || defined(__linux__)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
        uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t stack_hi = __llgo2_tls_m_state ? __llgo2_tls_m_state->gc_stack_hi : 0;
        uintptr_t prev_fp = 0;
        for (int k = 0; k < 3 && fp != 0; k++) {
            if ((fp & 7u) != 0) break;
            if (stack_hi != 0 && fp + 16u > stack_hi) break;
            if (prev_fp != 0 && fp <= prev_fp) break;
            uintptr_t pair[2];
            memcpy(pair, (const void*)fp, sizeof(pair));
            uintptr_t rpc = pair[1];
#if defined(__aarch64__) || defined(__arm64__)
            rpc &= (uintptr_t)0x0000FFFFFFFFFFFFULL;
#endif
            if (rpc == 0) break;
            c->creator_pcs[k] = rpc;
            prev_fp = fp;
            fp = pair[0];
        }
#endif
    }
    atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_RUNNABLE, memory_order_relaxed);
    if (__builtin_expect(tls_cur_bubble != NULL, 0)) {
        llgo2_synctest_bubble* b = tls_cur_bubble;
        c->bubble = b;
        atomic_store_explicit(&c->durably_blocked, 0u, memory_order_relaxed);
        llgo2_fast_lock(&b->mu);
        b->total++;
        b->running++;
        llgo2_fast_unlock(&b->mu);
    }

    atomic_fetch_add_explicit(&g_total_coros, 1, memory_order_acq_rel);

    if (__builtin_expect(is_main, 0)) {
        SCHED_LOCK();
        if (tls_cur_coro != NULL) {
            rq_push_front_batch_locked(c, c, 1);
        } else {
            rq_push_batch_locked(c, c, 1);
        }
        SCHED_UNLOCK();
        return;
    }

    // Spawning from a non-coro thread (e.g. non-coro main, package init, or foreign thread)
    // or inside a synctest bubble: ensure background workers exist so the goroutine actually runs,
    // and push directly to g_rq rather than stranding it in a non-worker thread's tls_lq.
    if (__builtin_expect(tls_cur_coro == NULL || tls_cur_coro->is_sync_waiter || c->bubble != NULL, 0)) {
#if LLGO2_HAS_PTHREAD
        if (!g_multi_core && (c->bubble != NULL || !atomic_load_explicit(&g_main_is_coro, memory_order_acquire))) {
            __llgo2_sched_ensure_bg();
        }
#endif
        SCHED_LOCK();
        if (tls_cur_coro != NULL) {
            rq_push_front_batch_locked(c, c, 1);
        } else {
            rq_push_batch_locked(c, c, 1);
        }
        SCHED_UNLOCK();
        return;
    }

    // On single-core (!g_multi_core), keep FIFO fairness in g_rq so preempted
    // spin-loops never starve sibling coroutines; on multi-core, batch 16 at a time in tls_lq!
    if (!g_multi_core) {
        c->next = NULL;
        if (g_rq_tail) {
            g_rq_tail->next = c;
            g_rq_tail = c;
        } else {
            g_rq_head = g_rq_tail = c;
        }
        g_rq_len++;
        return;
    }
    // If idle peer cores are waiting, hand off immediately to g_rq (zero latency for
    // 1-to-1 channels, select, and parallel-4x5M); otherwise batch 16 at a time in tls_lq!
    if (atomic_load_explicit(&g_sched_waiters_atomic, memory_order_relaxed) > 0 &&
        (g_busy_workers - atomic_load_explicit(&g_detached_m_count, memory_order_relaxed)) < g_gomaxprocs) {
        tls_lq_push(c);
        llgo2_coro* h = tls_lq_head;
        llgo2_coro* t = tls_lq_tail;
        int32_t n = tls_lq_len;
        tls_lq_head = tls_lq_tail = NULL;
        tls_lq_len = 0;
        SCHED_LOCK();
        rq_push_front_batch_locked(h, t, n);
        SCHED_UNLOCK();
        return;
    }

    tls_lq_push(c);
    if (__builtin_expect(tls_lq_len >= 16, 0)) {
        llgo2_coro* h = tls_lq_head;
        llgo2_coro* t = tls_lq_tail;
        int32_t n = tls_lq_len;
        tls_lq_head = tls_lq_tail = NULL;
        tls_lq_len = 0;
        SCHED_LOCK();
        rq_push_front_batch_locked(h, t, n);
        SCHED_UNLOCK();
    }
}

static int32_t yield_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    return 0;
}

#if LLGO2_HAS_GMP
static _Atomic int32_t g_gmp_rq_len;
static _Atomic int32_t g_p_waiters = 0;
static inline bool p_has_work(llgo2_p* p);
#endif

void __llgo2_yield(void) {
#if LLGO2_HAS_PTHREAD
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
        return;
    }
#endif
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
#if LLGO2_HAS_GMP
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
            cur->leaf_frame.child = NULL;
            cur->leaf_frame.resume_fn = yield_leaf_resume;
            cur->leaf_frame.state = 1;
            cur->leaf_frame.flags = 0;
            atomic_store_explicit(&cur->g_state, LLGO2_G_WOKEN, memory_order_release);
            __llgo2_tls.susp_frame = &cur->leaf_frame;
            return;
        }
    }
#endif
    if (tls_cur_coro) {
        tls_cur_coro->select_n = 0;
        tls_cur_coro->select_overflow = 0;
    }
}

void __llgo2_coro_requeue_self(void) {
    llgo2_coro* c = tls_cur_coro;
    if (!c) return;
    if (c->select_n > 0 && !c->select_overflow) {
        SCHED_LOCK();
        // First link all watched channels & mark has_select_waiters = 1 so any concurrent
        // channel operation on another core MUST wake us after our double-check!
        for (uint8_t i = 0; i < c->select_n; i++) {
            llgo2_select_node* n = &c->select_nodes[i];
            llgo2_chan* ch = n->ch;
            n->prev = NULL;
            n->next = ch->select_head;
            if (ch->select_head) {
                ch->select_head->prev = n;
            }
            ch->select_head = n;
            n->linked = 1;
            atomic_store_explicit(&ch->has_select_waiters, 1u, memory_order_seq_cst);
            if (n->is_send) {
                ch->select_send_count++;
                atomic_store_explicit(&ch->has_select_send_waiters, 1u, memory_order_seq_cst);
            }
        }
        // Race-free double-check after publishing has_select_waiters = 1.
        atomic_thread_fence(memory_order_seq_cst);
        bool any_ready = false;
        for (uint8_t i = 0; i < c->select_n; i++) {
            if (select_watch_is_ready(c, c->select_nodes[i].ch, c->select_nodes[i].is_send)) {
                any_ready = true;
                break;
            }
        }
        if (!any_ready) {
            atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_SELECT, memory_order_release);
            if (__builtin_expect(c->bubble != NULL, 0)) {
                bool all_bubbled = true;
                for (uint8_t i = 0; i < c->select_n; i++) {
                    llgo2_chan* wch = c->select_nodes[i].ch;
                    if (wch != NULL && wch->bubble != c->bubble) {
                        all_bubbled = false;
                        break;
                    }
                }
                if (all_bubbled) {
                    synctest_coro_mark_durable(c);
                }
            }
            SCHED_UNLOCK();
            return;
        }
        select_unlink_coro_locked(c);
        SCHED_UNLOCK();
    } else {
        c->select_n = 0;
        c->select_overflow = 0;
    }
    if (c->is_sync_waiter) {
        atomic_store_explicit(&c->pending_wake, 1u, memory_order_seq_cst);
#if LLGO2_HAS_PTHREAD
        sched_yield();
#endif
        return;
    }
    coro_wake(c);
}

void __llgo2_coro_select_park(void) {
    llgo2_coro* c = tls_cur_coro;
    if (!c) return;
    // Empty `select {}` or all-nil-channel `select { case <-nilch: }` blocks forever (0% CPU).
    if (c->select_n == 0 && !c->select_overflow) {
        atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_SELECT, memory_order_release);
        if (__builtin_expect(c->bubble != NULL, 0)) {
            synctest_coro_mark_durable(c);
        }
        return;
    }
    __llgo2_coro_requeue_self();
}

void __llgo2_sched_ensure_bg(void);
void __llgo2_sched_wake_one_on_detach(void);

// Weak fallback for Tier-0/Wasm; overridden by LLVM DWARF-EH landingpad wrapper on native.
__attribute__((weak))
int32_t __llgo2_coro_call_resume(int32_t (*resume_fn)(void*), void* frame) {
    return resume_fn(frame);
}

__attribute__((weak))
int32_t __llgo2_coro_call_resume2(llgo2_coro_resume_fn resume_fn, void* frame, void* ret_out) {
    return resume_fn(frame, ret_out);
}

void __llgo2_coro_unwind_sync_below(void* fp) {
    if (!fp) return;
    while (tls_cur_coro && tls_cur_coro->is_sync_waiter && (uintptr_t)tls_cur_coro < (uintptr_t)fp) {
        if (tls_cur_coro->select_n > 0) {
            SCHED_LOCK();
            select_unlink_coro_locked(tls_cur_coro);
            SCHED_UNLOCK();
        }
        synctest_coro_unmark_durable(tls_cur_coro);
        tls_cur_coro = tls_cur_coro->sync_prev;
    }
}

// Clear stale stack spills left below SP by a suspended/exited coroutine $resume
// frame so a subsequent resume at the same SP never inherits dead pointer words.
static __attribute__((noinline)) void llgo2_scrub_coro_stack(void) {
    volatile uint64_t z[64];
    for (int i = 0; i < 64; i++) z[i] = 0;
}

LLGO2_COLD_SIZE
void __llgo2_coro_run_sync(void* resume_fn, void* frame) {
    if (!resume_fn) return;
    llgo2_resume_fn fn = (llgo2_resume_fn)resume_fn;
    llgo2_coro* prev = tls_cur_coro;
    llgo2_coro self;
    memset(&self, 0, offsetof(llgo2_coro, select_nodes));
    self.resume = fn;
    self.frame = frame;
    self.sync_prev = prev;
    self.bubble = tls_cur_bubble;
    {
        llgo2_coro* root = llgo2_root_coro(prev);
        self.gid = (root && root->gid != 0) ? root->gid : 1ULL;
        self.creator_gid = root ? root->creator_gid : 0ULL;
        if (root) {
            memcpy(self.creator_pcs, root->creator_pcs, sizeof(self.creator_pcs));
            self.panic_on_fault = root->panic_on_fault;
        }
    }
    atomic_store_explicit(&self.running, 1u, memory_order_relaxed);
    self.is_sync_waiter = 1;
    for (;;) {
        atomic_store_explicit(&self.pending_wake, 0u, memory_order_relaxed);
        atomic_store_explicit(&self.wake_word, 0u, memory_order_relaxed);
        atomic_store_explicit(&self.wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
        self.select_n = 0;
        self.select_overflow = 0;
        tls_cur_coro = &self;
        llgo2_gc_frame* saved_gc = __llgo2_tls_gc_frame;
        int32_t st = fn(frame);
        __llgo2_tls_gc_frame = saved_gc;
        tls_cur_coro = prev;
        if (st == 0) {
            self.frame = NULL;
            __llgo2_tls_lq_flush();
            return;
        }
        llgo2_scrub_coro_stack();

#if LLGO2_HAS_PTHREAD
        __llgo2_tls_lq_flush();
        if (!g_multi_core) {
            __llgo2_sched_ensure_bg();
        }
        for (;;) {
            if (atomic_load_explicit(&self.pending_wake, memory_order_acquire) != 0) {
                break;
            }
            __llgo2_tls_lq_flush();
            // Wake any sleeping bg_worker if runnable coros exist so they run on their own OS stacks
            // (never execute `other` inline on `self`'s C stack, which causes nested run_sync stack-inversion deadlocks!).
            if (g_rq_head != NULL) {
                __llgo2_sched_wake_one_on_detach();
            }
            // Brief user-space spin before detaching M & entering kernel futex
            // (skip spin on GOMAXPROCS==1 when work is queued so bg_worker can run immediately).
            bool woke_fast = false;
            if (g_gomaxprocs > 1 || g_rq_head == NULL) {
                for (int spin = 0; spin < 256; spin++) {
                    if (atomic_load_explicit(&self.pending_wake, memory_order_acquire) != 0) {
                        woke_fast = true;
                        break;
                    }
                    llgo2_cpu_pause();
                }
            }
            if (woke_fast) break;
            // Arm wake_word = 2 BEFORE re-checking pending_wake so coro_wake cannot miss us!
            atomic_store_explicit(&self.wake_word, 2u, memory_order_seq_cst);
            if (atomic_load_explicit(&self.pending_wake, memory_order_seq_cst) != 0) {
                atomic_store_explicit(&self.wake_word, 0u, memory_order_relaxed);
                break;
            }
            llgo2_m_state* my_m = __llgo2_tls_m_state;
            if (my_m) {
                uint8_t wr = atomic_load_explicit(&self.wait_reason, memory_order_acquire);
                if (wr == LLGO2_WAIT_RUNNING) wr = LLGO2_WAIT_CHAN_RECV;
                uintptr_t wpc = (uintptr_t)resume_fn + 1u;
                my_m->gc_stack_hi = llgo2_current_stack_top();
                atomic_store_explicit(&my_m->wait_reason, wr, memory_order_release);
                atomic_store_explicit(&my_m->parked_resume_pc, wpc, memory_order_release);
                atomic_store_explicit(&my_m->parked_fp, (uintptr_t)__builtin_frame_address(0), memory_order_release);
                atomic_fetch_add_explicit(&g_gc_parked_threads, 1, memory_order_release);
            }
            __llgo2_entersyscall();
            if (atomic_load_explicit(&self.wake_word, memory_order_acquire) == 2u) {
                llgo2_futex_wait(&self.wake_word, 2u);
            }
            __llgo2_exitsyscall();
            if (my_m) {
                atomic_fetch_sub_explicit(&g_gc_parked_threads, 1, memory_order_acq_rel);
                atomic_store_explicit(&my_m->parked_fp, 0u, memory_order_release);
                atomic_store_explicit(&my_m->parked_resume_pc, 0u, memory_order_release);
                atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
            }
        }
#else
        for (;;) {
            if (atomic_load_explicit(&self.pending_wake, memory_order_acquire) != 0) {
                break;
            }
            llgo2_coro* other = tls_lq_pop();
            if (!other) {
                SCHED_LOCK();
                other = rq_pop_locked();
                SCHED_UNLOCK();
            }
            if (!other) break;
            atomic_store_explicit(&other->running, 1u, memory_order_release);
            atomic_store_explicit(&other->pending_wake, 0u, memory_order_release);
            other->select_n = 0;
            other->select_overflow = 0;

            llgo2_synctest_bubble* prev_b = tls_cur_bubble;
            tls_cur_bubble = other->bubble;
            tls_cur_coro = other;
            int32_t ost = __llgo2_coro_call_resume(other->resume, other->frame);
            tls_cur_coro = prev;
            tls_cur_bubble = prev_b;

            atomic_store_explicit(&other->running, 0u, memory_order_seq_cst);
            if (ost == 0) {
                other->done = 1;
                coro_finish_and_recycle(other);
            } else if (atomic_exchange_explicit(&other->pending_wake, 0u, memory_order_acq_rel) != 0) {
                tls_lq_push(other);
            }
        }
#endif
    }
}

#if LLGO2_HAS_PTHREAD
static inline void sched_futex_park_locked(void) {
    uint32_t seq = atomic_load_explicit(&g_sched_futex, memory_order_acquire);
    g_sched_waiters++;
    atomic_fetch_add_explicit(&g_sched_waiters_atomic, 1, memory_order_acq_rel);
    SCHED_UNLOCK();
    // Cap spinning M's to GOMAXPROCS so extra bg_workers sleep immediately without
    // burning CPU or thrashing cache lines across cores!
    int32_t cur_spin = atomic_load_explicit(&g_spinning_workers, memory_order_relaxed);
    if (cur_spin < (int32_t)g_gomaxprocs &&
        atomic_compare_exchange_strong_explicit(&g_spinning_workers, &cur_spin, cur_spin + 1,
            memory_order_acquire, memory_order_relaxed)) {
        for (int spin = 0; spin < 256; spin++) {
            if (atomic_load_explicit(&g_sched_futex, memory_order_acquire) != seq) {
                atomic_fetch_sub_explicit(&g_spinning_workers, 1, memory_order_release);
                goto done_wait;
            }
            llgo2_cpu_pause();
        }
        atomic_fetch_sub_explicit(&g_spinning_workers, 1, memory_order_release);
    }
    atomic_fetch_add_explicit(&g_sched_sleeping, 1, memory_order_seq_cst);
    llgo2_m_state* park_m = __llgo2_cur_m();
    llgo2_m_enter_gc_idle(park_m);
    if (atomic_load_explicit(&g_sched_futex, memory_order_seq_cst) == seq) {
        llgo2_futex_wait(&g_sched_futex, seq);
    }
    llgo2_m_exit_gc_idle(park_m);
    atomic_fetch_sub_explicit(&g_sched_sleeping, 1, memory_order_acq_rel);
done_wait:
    atomic_fetch_sub_explicit(&g_sched_waiters_atomic, 1, memory_order_acq_rel);
    SCHED_LOCK();
    g_sched_waiters--;
}

void __llgo2_sched_wake_one_on_detach(void) {
    if (!g_multi_core) return;
    if (atomic_load_explicit(&g_sched_waiters_atomic, memory_order_acquire) > 0) {
        atomic_fetch_add_explicit(&g_sched_futex, 1u, memory_order_release);
        if (atomic_load_explicit(&g_sched_sleeping, memory_order_acquire) > 0) {
            llgo2_futex_wake(&g_sched_futex, 1);
        }
    }
}
#endif

// Run a coroutine and handle Dekker completion/requeue without holding SCHED_LOCK!
static inline void worker_exec_coro(llgo2_coro* c, bool is_bg_worker) {
    atomic_store_explicit(&c->running, 1u, memory_order_release);
    atomic_store_explicit(&c->pending_wake, 0u, memory_order_release);
    atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
    c->select_n = 0;
    c->select_overflow = 0;

    llgo2_m_state* my_m = __llgo2_tls_m_state;
    if (my_m) atomic_store_explicit(&my_m->cur_coro, (uintptr_t)c, memory_order_release);
    llgo2_synctest_bubble* prev_b = tls_cur_bubble;
    tls_cur_bubble = c->bubble;
    tls_cur_coro = c;
    llgo2_gc_frame* saved_gc = __llgo2_tls_gc_frame;
    int32_t status = __llgo2_coro_call_resume(c->resume, c->frame);
    __llgo2_tls_gc_frame = saved_gc;
    llgo2_scrub_coro_stack();
    tls_cur_coro = NULL;
    tls_cur_bubble = prev_b;
    if (my_m) atomic_store_explicit(&my_m->cur_coro, 0u, memory_order_release);

    atomic_store_explicit(&c->running, 0u, memory_order_seq_cst);
    if (__builtin_expect(status == 0, 0)) {
        bool was_main = (c->is_main != 0);
        c->done = 1;
        coro_finish_and_recycle(c);
        int64_t rem = atomic_load_explicit(&g_total_coros, memory_order_acquire);
        if (was_main || (!is_bg_worker && rem == 0)) {
            SCHED_LOCK();
            atomic_store_explicit(&g_sched_done, true, memory_order_release);
            SCHED_BCAST();
#if LLGO2_HAS_PTHREAD
            if (was_main && (rem > 0 || g_busy_workers > 1)) {
                SCHED_UNLOCK();
                fflush(stdout);
                fflush(stderr);
                _exit(0);
            }
#endif
            SCHED_UNLOCK();
        }
    } else if (atomic_exchange_explicit(&c->pending_wake, 0u, memory_order_acq_rel) != 0) {
        tls_lq_push(c);
    }
}

#if !LLGO2_HAS_GMP
static LLGO2_COLD_SIZE void sched_worker_loop(void) {
    // Fast-path single-core trampoline loop (zero locks, zero syscalls).
    if (!atomic_load_explicit(&g_sched_done, memory_order_relaxed) && !g_multi_core) {
        g_busy_workers++;
        if (__llgo2_tls_m_state) {
            atomic_fetch_add_explicit(&__llgo2_tls_m_state->busy_depth, 1, memory_order_release);
        }
        while (!atomic_load_explicit(&g_sched_done, memory_order_relaxed) && !g_multi_core) {
            llgo2_coro* c = tls_lq_pop();
            if (!c) {
                c = g_rq_head;
                if (__builtin_expect(!c, 0)) {
                    atomic_store_explicit(&g_sched_done, true, memory_order_release);
                    break;
                }
                g_rq_head = c->next;
                if (!g_rq_head) g_rq_tail = NULL;
                c->next = NULL;
                if (g_rq_len > 0) g_rq_len--;
            }
            atomic_store_explicit(&c->running, 1u, memory_order_relaxed);
            atomic_store_explicit(&c->pending_wake, 0u, memory_order_relaxed);
            atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
            c->select_n = 0;
            c->select_overflow = 0;

            llgo2_m_state* my_m = __llgo2_tls_m_state;
            if (my_m) atomic_store_explicit(&my_m->cur_coro, (uintptr_t)c, memory_order_release);
            llgo2_synctest_bubble* prev_b = tls_cur_bubble;
            tls_cur_bubble = c->bubble;
            tls_cur_coro = c;
            llgo2_gc_frame* saved_gc = __llgo2_tls_gc_frame;
            int32_t status = __llgo2_coro_call_resume(c->resume, c->frame);
            __llgo2_tls_gc_frame = saved_gc;
            llgo2_scrub_coro_stack();
            tls_cur_coro = NULL;
            tls_cur_bubble = prev_b;
            if (my_m) atomic_store_explicit(&my_m->cur_coro, 0u, memory_order_release);

            atomic_store_explicit(&c->running, 0u, memory_order_relaxed);
            if (__builtin_expect(status == 0, 0)) {
                bool was_main = (c->is_main != 0);
                c->done = 1;
                coro_finish_and_recycle(c);
                if (was_main || atomic_load_explicit(&g_total_coros, memory_order_relaxed) == 0) {
                    atomic_store_explicit(&g_sched_done, true, memory_order_release);
                    if (g_multi_core) {
                        SCHED_LOCK();
                        SCHED_BCAST();
                        SCHED_UNLOCK();
                    }
                    break;
                }
            } else if (__builtin_expect(atomic_exchange_explicit(&c->pending_wake, 0u, memory_order_relaxed) != 0, 0)) {
                // Push to FIFO tail of g_rq so preempted loops fairly yield to siblings!
                if (g_multi_core) {
                    SCHED_LOCK();
                    c->next = NULL;
                    if (g_rq_tail) {
                        g_rq_tail->next = c;
                        g_rq_tail = c;
                    } else {
                        g_rq_head = g_rq_tail = c;
                    }
                    g_rq_len++;
                    SCHED_SIGNAL();
                    SCHED_UNLOCK();
                } else {
                    c->next = NULL;
                    if (g_rq_tail) {
                        g_rq_tail->next = c;
                        g_rq_tail = c;
                    } else {
                        g_rq_head = g_rq_tail = c;
                    }
                    g_rq_len++;
                }
            } else if (__builtin_expect(tls_lq_head == NULL && g_rq_head == NULL && !g_multi_core, 0)) {
                atomic_store_explicit(&g_sched_done, true, memory_order_release);
                break;
            }
        }
        if (g_multi_core) {
            SCHED_LOCK();
            if (__llgo2_tls_m_state) {
                atomic_fetch_sub_explicit(&__llgo2_tls_m_state->busy_depth, 1, memory_order_release);
            }
            g_busy_workers--;
            SCHED_BCAST();
            SCHED_UNLOCK();
        } else {
            if (__llgo2_tls_m_state) {
                atomic_fetch_sub_explicit(&__llgo2_tls_m_state->busy_depth, 1, memory_order_release);
            }
            g_busy_workers--;
        }
        if (atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
            return;
        }
    }
    for (;;) {
        SCHED_LOCK();
        for (;;) {
            if (atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
                SCHED_UNLOCK();
                return;
            }
            if (tls_lq_head != NULL) {
                break;
            }
            if (g_rq_head == NULL) {
                if (g_busy_workers == 0 || atomic_load_explicit(&g_total_coros, memory_order_acquire) == 0) {
                    atomic_store_explicit(&g_sched_done, true, memory_order_release);
                    SCHED_BCAST();
                    SCHED_UNLOCK();
                    return;
                }
            } else {
                int64_t detached = atomic_load_explicit(&g_detached_m_count, memory_order_relaxed);
                int64_t active_cpu = g_busy_workers - detached;
                if (active_cpu < g_gomaxprocs) {
                    break;
                }
            }
#if LLGO2_HAS_PTHREAD
            sched_futex_park_locked();
#else
            SCHED_UNLOCK();
            return;
#endif
        }
        llgo2_coro* c = tls_lq_pop();
        if (!c) {
            c = rq_pop_batch_to_tls_locked(16);
        }
        if (!c) {
            SCHED_UNLOCK();
            continue;
        }
        g_busy_workers++;
        if (__llgo2_tls_m_state) {
            atomic_fetch_add_explicit(&__llgo2_tls_m_state->busy_depth, 1, memory_order_release);
        }
        SCHED_UNLOCK();

        // Drain the entire local batch lock-free before acquiring SCHED_LOCK again!
        int32_t budget = 64;
        while (c != NULL) {
            worker_exec_coro(c, false);
            if (atomic_load_explicit(&g_sched_done, memory_order_relaxed)) {
                __llgo2_tls_lq_flush();
                break;
            }
            if (--budget <= 0) {
                break;
            }
            c = tls_lq_pop();
        }

        SCHED_LOCK();
        if (__llgo2_tls_m_state) {
            atomic_fetch_sub_explicit(&__llgo2_tls_m_state->busy_depth, 1, memory_order_release);
        }
        g_busy_workers--;
        if (tls_lq_head != NULL) {
            // Flush leftover local coros to g_rq tail for FIFO fairness across all workers.
            llgo2_coro* h = tls_lq_head;
            llgo2_coro* t = tls_lq_tail;
            int32_t n = tls_lq_len;
            tls_lq_head = tls_lq_tail = NULL;
            tls_lq_len = 0;
            rq_push_batch_locked(h, t, n);
        }
        if (tls_lq_head == NULL && g_rq_head == NULL && g_busy_workers == 0) {
            atomic_store_explicit(&g_sched_done, true, memory_order_release);
            SCHED_BCAST();
        }
        SCHED_UNLOCK();
    }
}
#endif /* !LLGO2_HAS_GMP */

#if LLGO2_HAS_PTHREAD
#if !LLGO2_HAS_GMP
static int64_t g_bg_workers_total = 0;
static int64_t g_bg_workers_idle = 0;

static LLGO2_COLD_SIZE void* bg_worker_entry(void* arg) {
    (void)arg;
    llgo2_m_state* my_m = llgo2_m_state_claim();
    for (;;) {
        SCHED_LOCK();
        g_bg_workers_idle++;
        for (;;) {
            if (atomic_load_explicit(&g_sched_done, memory_order_acquire) && g_rq_head == NULL && tls_lq_head == NULL) {
                g_bg_workers_idle--;
                g_bg_workers_total--;
                SCHED_UNLOCK();
                llgo2_m_state_release(my_m);
                return NULL;
            }
            if (tls_lq_head != NULL) {
                break;
            }
            if (g_rq_head != NULL) {
                int64_t detached = atomic_load_explicit(&g_detached_m_count, memory_order_relaxed);
                int64_t active_cpu = g_busy_workers - detached;
                if (active_cpu < g_gomaxprocs) {
                    break;
                }
            }
            sched_futex_park_locked();
        }
        g_bg_workers_idle--;
        llgo2_coro* c = tls_lq_pop();
        if (!c) {
            c = rq_pop_batch_to_tls_locked(16);
        }
        if (!c) {
            SCHED_UNLOCK();
            continue;
        }
        g_busy_workers++;
        if (my_m) {
            atomic_fetch_add_explicit(&my_m->busy_depth, 1, memory_order_release);
        }
        SCHED_UNLOCK();

        int32_t budget = 64;
        while (c != NULL) {
            worker_exec_coro(c, true);
            if (atomic_load_explicit(&g_sched_done, memory_order_relaxed)) {
                __llgo2_tls_lq_flush();
                break;
            }
            if (--budget <= 0) {
                break;
            }
            c = tls_lq_pop();
        }

        SCHED_LOCK();
        if (my_m) {
            atomic_fetch_sub_explicit(&my_m->busy_depth, 1, memory_order_release);
        }
        g_busy_workers--;
        if (tls_lq_head != NULL) {
            llgo2_coro* h = tls_lq_head;
            llgo2_coro* t = tls_lq_tail;
            int32_t n = tls_lq_len;
            tls_lq_head = tls_lq_tail = NULL;
            tls_lq_len = 0;
            rq_push_batch_locked(h, t, n);
        }
        SCHED_UNLOCK();
    }
    return NULL;
}

static void sched_spawn_bg_locked(int count) {
    pthread_attr_t attr;
    bool has_attr = (pthread_attr_init(&attr) == 0);
    if (has_attr) {
        pthread_attr_setstacksize(&attr, 4 * 1024 * 1024);
    }
    for (int i = 0; i < count && g_bg_workers_total < 512; i++) {
        pthread_t tid;
        if (pthread_create(&tid, has_attr ? &attr : NULL, bg_worker_entry, NULL) == 0) {
            pthread_detach(tid);
            g_bg_workers_total++;
        }
    }
    if (has_attr) {
        pthread_attr_destroy(&attr);
    }
}
#endif /* !LLGO2_HAS_GMP */

static _Atomic bool g_bg_sysmon_started = false;
static void* sysmon_pthread_entry(void* arg);

void __llgo2_sched_ensure_bg(void) {
#if LLGO2_HAS_GMP
    llgo2_gmp_init_ext();
    return;
#else
    if (!atomic_exchange_explicit(&g_bg_workers_started, true, memory_order_acq_rel)) {
        g_multi_core = true;
        SCHED_LOCK();
        sched_spawn_bg_locked(8);
        SCHED_UNLOCK();
        if (!atomic_exchange_explicit(&g_bg_sysmon_started, true, memory_order_acq_rel)) {
            pthread_t sm;
            if (pthread_create(&sm, NULL, sysmon_pthread_entry, NULL) == 0) {
                pthread_detach(sm);
            }
        }
        return;
    }
    SCHED_LOCK();
    if (g_bg_workers_idle <= 1 && g_bg_workers_total < 512) {
        sched_spawn_bg_locked(4);
    }
    SCHED_UNLOCK();
#endif
}

#if !LLGO2_HAS_GMP
static void* sched_pthread_entry(void* arg) {
    (void)arg;
    llgo2_m_state* my_m = llgo2_m_state_claim();
    sched_worker_loop();
    llgo2_m_state_release(my_m);
    return NULL;
}
#endif

static _Atomic bool    g_sysmon_stop = false;
static pthread_mutex_t g_sysmon_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sysmon_cv = PTHREAD_COND_INITIALIZER;
#if LLGO2_HAS_GMP
LLGO2_RT_EXT void llgo2_gmp_sysmon_retake(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_gmp_sysmon_kick_idle(void);
#endif

static void* sysmon_pthread_entry(void* arg) {
    (void)arg;
    __llgo2_tls_m_state = NULL;
    pthread_mutex_lock(&g_sysmon_mu);
    uint64_t tick = 0;
    while (!atomic_load_explicit(&g_sysmon_stop, memory_order_acquire) &&
           !atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 1000000; // 1 ms cooperative preemption & C-blocking retake tick
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&g_sysmon_cv, &g_sysmon_mu, &ts);
        if (atomic_load_explicit(&g_sysmon_stop, memory_order_acquire) ||
            atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
            break;
        }
        tick++;
        atomic_fetch_add_explicit(&__llgo2_sysmon_tick_count, 1, memory_order_relaxed);
        atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);

        // ADR-09: Lazy Detach-M scan across live Per-M states.
        // Zero lock overhead when no M is blocked in C for >= 5ms.
        int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        if (hi > LLGO2_MAX_M_STATES) hi = LLGO2_MAX_M_STATES;
#if LLGO2_HAS_GMP
        if (atomic_load_explicit(&g_gmp_active, memory_order_acquire) != 0) {
            if (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
                continue;
            }
            for (int32_t i = 0; i < hi; i++) {
                llgo2_m_state* m = &__llgo2_m_states[i];
                if (atomic_load_explicit(&m->in_use, memory_order_relaxed) == 0) continue;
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
                if (st == 1) {
                    uint64_t stamp = tick + 2;
                    atomic_compare_exchange_strong_explicit(
                        &m->in_c_since, &st, stamp, memory_order_relaxed, memory_order_relaxed);
                    continue;
                }
                if ((atomic_load_explicit(&m->detached, memory_order_relaxed) & LLGO2_DETACH_SYSMON) == 0u &&
                    atomic_load_explicit(&m->cur_p, memory_order_acquire) != NULL &&
                    (tick + 2 >= st) && ((tick + 2 - st) >= 5)) {
                    llgo2_gmp_sysmon_retake(m);
                }
            }
            llgo2_gmp_sysmon_kick_idle();
        }
#else
        for (int32_t i = 0; i < hi; i++) {
            llgo2_m_state* m = &__llgo2_m_states[i];
            if (atomic_load_explicit(&m->in_use, memory_order_relaxed) == 0) {
                continue;
            }
            uint64_t st = atomic_load_explicit(&m->in_c_since, memory_order_relaxed);
            if (st == 0) {
                // Reclaim rare weakly-ordered ARM64 exit straggler so g_detached_m_count never leaks.
                if (__builtin_expect((atomic_load_explicit(&m->detached, memory_order_relaxed) & LLGO2_DETACH_SYSMON) != 0u, 0)) {
                    uint32_t prev = atomic_fetch_and_explicit(&m->detached, ~LLGO2_DETACH_SYSMON, memory_order_acq_rel);
                    if ((prev & LLGO2_DETACH_SYSMON) != 0u) {
                        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
                    }
                }
                continue;
            }
            if (st == 1) {
                uint64_t stamp = tick + 2;
                atomic_compare_exchange_strong_explicit(
                    &m->in_c_since, &st, stamp, memory_order_relaxed, memory_order_relaxed);
                continue;
            }
            // st >= 2: M has been in C since tick (st - 2). Detach after >= 5ms if work is queued.
            // Only detach threads actively counted in g_busy_workers (busy_depth > 0);
            // non-worker threads (e.g. non-coro main waiting on WaitGroup) are already
            // outside g_busy_workers and must not inflate g_detached_m_count.
            if (atomic_load_explicit(&m->busy_depth, memory_order_acquire) > 0 &&
                (atomic_load_explicit(&m->detached, memory_order_relaxed) & LLGO2_DETACH_SYSMON) == 0u &&
                (tick + 2 >= st) && ((tick + 2 - st) >= 5)) {
                SCHED_LOCK();
                if (atomic_load_explicit(&m->busy_depth, memory_order_acquire) > 0 &&
                    atomic_load_explicit(&m->in_c_since, memory_order_acquire) == st &&
                    (atomic_load_explicit(&m->detached, memory_order_relaxed) & LLGO2_DETACH_SYSMON) == 0u &&
                    g_rq_head != NULL) {
                    atomic_fetch_or_explicit(&m->detached, LLGO2_DETACH_SYSMON, memory_order_release);
                    atomic_fetch_add_explicit(&g_detached_m_count, 1, memory_order_relaxed);
                    if (!atomic_exchange_explicit(&g_bg_workers_started, true, memory_order_acq_rel)) {
                        g_multi_core = true;
                        sched_spawn_bg_locked(4);
                    } else if (g_bg_workers_idle == 0 && g_bg_workers_total < 512) {
                        sched_spawn_bg_locked(2);
                    }
                    SCHED_BCAST();
                }
                SCHED_UNLOCK();
            }
        }

        if (atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
            SCHED_LOCK();
            int64_t detached = atomic_load_explicit(&g_detached_m_count, memory_order_relaxed);
            int64_t active_cpu = g_busy_workers - detached;
            if (g_rq_head != NULL && g_bg_workers_idle == 0 &&
                active_cpu < g_gomaxprocs && g_bg_workers_total < 512) {
                sched_spawn_bg_locked(2);
            }
            SCHED_UNLOCK();
        }
#endif /* LLGO2_HAS_GMP */
    }
    pthread_mutex_unlock(&g_sysmon_mu);
    return NULL;
}

static void sysmon_stop_and_join(pthread_t tid) {
    pthread_mutex_lock(&g_sysmon_mu);
    atomic_store_explicit(&g_sysmon_stop, true, memory_order_release);
    pthread_cond_signal(&g_sysmon_cv);
    pthread_mutex_unlock(&g_sysmon_mu);
    pthread_join(tid, NULL);
}
#endif

#if LLGO2_HAS_GMP
static void llgo2_gmp_init_once(void);
static void llgo2_m_schedule_loop(bool stop_on_init);
#endif

void __llgo2_sched_run(void) {
#if LLGO2_HAS_GMP
    llgo2_gmp_init_once();
    atomic_store_explicit(&g_sched_done, false, memory_order_release);
    llgo2_m_schedule_loop(false);
    return;
#elif LLGO2_HAS_PTHREAD
    int64_t nprocs = g_gomaxprocs;
    pthread_t sysmon_tid;
    bool has_sysmon = false;
    if (!atomic_load_explicit(&g_bg_sysmon_started, memory_order_acquire)) {
        atomic_store_explicit(&g_sysmon_stop, false, memory_order_release);
        has_sysmon = (pthread_create(&sysmon_tid, NULL, sysmon_pthread_entry, NULL) == 0);
    }
    if (nprocs > 1) {
        g_multi_core = true;
        __llgo2_tls_lq_flush();
        SCHED_LOCK();
        atomic_store_explicit(&g_sched_done, false, memory_order_release);
        SCHED_UNLOCK();
        int64_t nExtra = nprocs - 1;
        if (nExtra > 63) nExtra = 63;
        pthread_t workers[64];
        int64_t started = 0;
        pthread_attr_t wattr;
        bool has_wattr = (pthread_attr_init(&wattr) == 0);
        if (has_wattr) {
            pthread_attr_setstacksize(&wattr, 8 * 1024 * 1024);
        }
        for (int64_t i = 0; i < nExtra; i++) {
            if (pthread_create(&workers[started], has_wattr ? &wattr : NULL, sched_pthread_entry, NULL) == 0) {
                started++;
            }
        }
        if (has_wattr) {
            pthread_attr_destroy(&wattr);
        }
        sched_worker_loop();
        for (int64_t i = 0; i < started; i++) {
            pthread_join(workers[i], NULL);
        }
        if (has_sysmon) {
            sysmon_stop_and_join(sysmon_tid);
        }
        if (!atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
            g_multi_core = false;
        }
        return;
    }
    if (!atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
        g_multi_core = false;
    }
    atomic_store_explicit(&g_sched_done, false, memory_order_release);
    sched_worker_loop();
    if (has_sysmon) {
        sysmon_stop_and_join(sysmon_tid);
    }
    return;
#else
    g_multi_core = false;
    atomic_store_explicit(&g_sched_done, false, memory_order_release);
    sched_worker_loop();
#endif
}

#if !LLGO2_HAS_PTHREAD
void __llgo2_sched_ensure_bg(void) {}
#endif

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

static inline bool p_has_work(llgo2_p* p) {
    if (!p) return false;
    if (atomic_load_explicit(&p->runnext, memory_order_acquire) != NULL) return true;
    uint32_t h = atomic_load_explicit(&p->runq_head, memory_order_acquire);
    uint32_t t = atomic_load_explicit(&p->runq_tail, memory_order_acquire);
    return t != h;
}

static bool gmp_any_work_exists(void) {
    if (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0) return true;
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
    for (int32_t i = 0; i < np; i++) {
        if (p_has_work(&g_ps[i])) return true;
    }
    return false;
}

static bool gmp_any_idle_p_has_work(void) {
    uint64_t am = atomic_load_explicit(&g_active_p_mask, memory_order_acquire);
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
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
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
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
    if (!p) {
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

static llgo2_p* p_acquire_idle(llgo2_p* prefer) {
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
    // 1. Prefer an idle P that already holds local runnable work (e.g. handed off
    //    from a blocking syscall/netpoll) so work resumes immediately in L1 with
    //    zero stealing and never strands on an idle P.
    if (prefer && prefer->id < np && p_has_work(prefer)) {
        uint32_t exp = LLGO2_P_IDLE;
        if (atomic_compare_exchange_strong_explicit(
                &prefer->status, &exp, LLGO2_P_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
            atomic_fetch_sub_explicit(&g_idle_p_count, 1, memory_order_relaxed);
            atomic_fetch_or_explicit(&g_active_p_mask, 1ULL << (uint32_t)prefer->id, memory_order_release);
            return prefer;
        }
    }
    uint64_t wm = atomic_load_explicit(&g_active_p_mask, memory_order_acquire);
    while (wm != 0ULL) {
        int32_t i = (int32_t)__builtin_ctzll(wm);
        wm &= wm - 1ULL;
        if (i >= np) break;
        llgo2_p* cand = &g_ps[i];
        if (atomic_load_explicit(&cand->status, memory_order_acquire) == LLGO2_P_IDLE && p_has_work(cand)) {
            uint32_t exp = LLGO2_P_IDLE;
            if (atomic_compare_exchange_strong_explicit(
                    &cand->status, &exp, LLGO2_P_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
                atomic_fetch_sub_explicit(&g_idle_p_count, 1, memory_order_relaxed);
                atomic_fetch_or_explicit(&g_active_p_mask, 1ULL << (uint32_t)i, memory_order_release);
                return cand;
            }
        }
    }
    // 2. Otherwise prefer our previous P for cache affinity, then any idle P.
    if (prefer && prefer->id < np) {
        uint32_t exp = LLGO2_P_IDLE;
        if (atomic_compare_exchange_strong_explicit(
                &prefer->status, &exp, LLGO2_P_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
            atomic_fetch_sub_explicit(&g_idle_p_count, 1, memory_order_relaxed);
            atomic_fetch_or_explicit(&g_active_p_mask, 1ULL << (uint32_t)prefer->id, memory_order_release);
            return prefer;
        }
    }
    for (int32_t i = 0; i < np; i++) {
        uint32_t exp = LLGO2_P_IDLE;
        if (atomic_compare_exchange_strong_explicit(
                &g_ps[i].status, &exp, LLGO2_P_RUNNING, memory_order_acq_rel, memory_order_relaxed)) {
            atomic_fetch_sub_explicit(&g_idle_p_count, 1, memory_order_relaxed);
            atomic_fetch_or_explicit(&g_active_p_mask, 1ULL << (uint32_t)i, memory_order_release);
            return &g_ps[i];
        }
    }
    return NULL;
}

static void p_release_idle(llgo2_m_state* m) {
    llgo2_p* p = atomic_exchange_explicit(&m->cur_p, (llgo2_p*)NULL, memory_order_acq_rel);
    if (p) {
        m->old_p = p;
        int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
        if (p->id >= np) {
            llgo2_coro* stranded;
            while ((stranded = p_runq_get(p)) != NULL) {
                gmp_global_push(stranded);
            }
        }
        if (!p_has_work(p)) {
            atomic_fetch_and_explicit(&g_active_p_mask, ~(1ULL << (uint32_t)p->id), memory_order_release);
        }
        atomic_store_explicit(&p->status, LLGO2_P_IDLE, memory_order_release);
        if (p->id < np) {
            atomic_fetch_add_explicit(&g_idle_p_count, 1, memory_order_seq_cst);
        }
    }
}

static void* gmp_worker_entry(void* arg);

static _Atomic int32_t g_gmp_spawning_ms = 0;
static _Atomic int32_t g_syscall_p_count = 0;

static void gmp_spawn_worker_m(void) {
    // Cap worker Ms to GOMAXPROCS + detached/syscall Ms AND in-flight spawns <= idle Ps.
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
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
            pthread_attr_t attr;
            bool has_attr = (pthread_attr_init(&attr) == 0);
            if (has_attr) {
                // Go & C execute natively on M's OS stack (only ~GOMAXPROCS Ms exist; 0 per-G stacks!).
                pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
            }
            pthread_t tid;
            if (pthread_create(&tid, has_attr ? &attr : NULL, gmp_worker_entry, NULL) == 0) {
                pthread_detach(tid);
            } else {
                atomic_fetch_sub_explicit(&g_gmp_workers_total, 1, memory_order_relaxed);
                atomic_fetch_sub_explicit(&g_gmp_spawning_ms, 1, memory_order_release);
            }
            if (has_attr) pthread_attr_destroy(&attr);
            return;
        }
    }
    atomic_fetch_sub_explicit(&g_gmp_spawning_ms, 1, memory_order_release);
}

static _Atomic uint32_t g_wake_pending = 0;

static inline void gmp_wakep(void) {
    if (atomic_load_explicit(&g_idle_p_count, memory_order_acquire) <= 0) return;
    if (atomic_load_explicit(&g_spinning_m_count, memory_order_acquire) > 0) return;
    if (atomic_load_explicit(&g_wake_pending, memory_order_relaxed) != 0u) return;
    if (atomic_exchange_explicit(&g_wake_pending, 1u, memory_order_acq_rel) != 0u) return;
    if (atomic_load_explicit(&g_m_park_waiters, memory_order_seq_cst) > 0) {
        atomic_fetch_add_explicit(&g_m_park_futex, 1u, memory_order_release);
        llgo2_futex_wake(&g_m_park_futex, 1);
        return;
    }
    atomic_store_explicit(&g_wake_pending, 0u, memory_order_release);
    // No parked worker M available: spawn a new worker M on demand (up to GOMAXPROCS + detached).
    gmp_spawn_worker_m();
}

static void llgo2_gmp_init_once(void) {
    if (__builtin_expect(atomic_load_explicit(&g_gmp_active, memory_order_acquire) != 0, 1)) {
        return;
    }
    if (atomic_exchange_explicit(&g_gmp_active, 1u, memory_order_acq_rel) == 0u) {
        g_multi_core = true;
        if (!atomic_exchange_explicit(&g_bg_sysmon_started, true, memory_order_acq_rel)) {
            pthread_t sm;
            if (pthread_create(&sm, NULL, sysmon_pthread_entry, NULL) == 0) {
                pthread_detach(sm);
            }
        }
    }
}

LLGO2_RT_DEF void llgo2_gmp_init_ext(void) {
    llgo2_gmp_init_once();
}

static void llgo2_gmp_wake_all(void) {
    atomic_store_explicit(&g_wake_pending, 0u, memory_order_release);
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
static void llgo2_run_coro_chain(llgo2_m_state* my_m, llgo2_p* cur_p, llgo2_coro* g, bool stop_on_init) {
    int32_t handoff_budget = 64;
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
        g->requeue_tail = 0;

        tls_cur_coro = g;
        __llgo2_tls.cur_coro = g;
        __llgo2_tls.susp_frame = NULL;
        atomic_store_explicit(&my_m->cur_coro, (uintptr_t)g, memory_order_release);
        llgo2_synctest_bubble* prev_b = tls_cur_bubble;
        tls_cur_bubble = g->bubble;
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_set_tls_panic_on_fault)
#endif
            llgo2_set_tls_panic_on_fault(g->panic_on_fault);

        llgo2_gc_frame* saved_gc = __llgo2_tls.gc_frame;
        __llgo2_tls.gc_frame = NULL;

        int32_t st;
        if (g->frame == NULL) {
            st = __llgo2_coro_call_resume((llgo2_resume_fn)g->entry_fn, g->arg_ptr);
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
            st = __llgo2_coro_call_resume2(hdr->resume_fn, g->frame, NULL);
            __llgo2_tls.susp_frame = NULL;
        }

        __llgo2_tls.gc_frame = saved_gc;
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_get_tls_panic_on_fault)
#endif
            g->panic_on_fault = llgo2_get_tls_panic_on_fault();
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
            g->cached_sel_state = NULL;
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
                atomic_fetch_sub_explicit(&g_total_coros, 1, memory_order_acq_rel);
                if (!my_m || !my_m->is_m0) {
                    // Go spec: returning from main.main exits the process immediately
                    // without waiting for daemon/background goroutines (which may
                    // currently own M0 inside a blocking C/syscall wait such as
                    // __llgo2_cleanup_dequeue, timer, net.Accept, or select{}).
                    fflush(stdout);
                    fflush(stderr);
                    exit(0);
                }
                atomic_store_explicit(&g_sched_done, true, memory_order_release);
                llgo2_gmp_wake_all();
                return;
            } else {
                if (__builtin_expect(g->select_n > 0, 0)) {
                    select_unlink_coro_per_chan(g);
                }
                atomic_store_explicit(&g->g_state, LLGO2_G_DEAD, memory_order_release);
                synctest_coro_finish(g);
                atomic_fetch_sub_explicit(&g_total_coros, 1, memory_order_acq_rel);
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
        llgo2_coro* next_g = p_runq_get(cur_p);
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
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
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
    if (g) return g;

    // 3. Work-Stealing across active Ps only (skips idle Ps via g_active_p_mask).
    int32_t np = (int32_t)(g_gomaxprocs > 1 ? g_gomaxprocs : 1);
    if (np > LLGO2_MAX_P) np = LLGO2_MAX_P;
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

static void llgo2_m_schedule_loop(bool stop_on_init) {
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
            p_release_idle(my_m);
            sched_yield();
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
                (!rechecked && was_spinning &&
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
        if (!stop_on_init && atomic_load_explicit(&g_total_coros, memory_order_acquire) == 0) {
            atomic_store_explicit(&g_sched_done, true, memory_order_release);
            llgo2_gmp_wake_all();
            return;
        }
        uint32_t seq = atomic_load_explicit(&g_m_park_futex, memory_order_acquire);
        atomic_fetch_add_explicit(&g_m_park_waiters, 1, memory_order_seq_cst);
        llgo2_m_enter_gc_idle(my_m);
        if (atomic_load_explicit(&g_sched_done, memory_order_acquire) ||
            (stop_on_init && atomic_load_explicit(&g_init_susp_done, memory_order_acquire))) {
            llgo2_m_exit_gc_idle(my_m);
            atomic_fetch_sub_explicit(&g_m_park_waiters, 1, memory_order_acq_rel);
            return;
        }
        if (atomic_load_explicit(&g_idle_p_count, memory_order_seq_cst) > 0 &&
            (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0 ||
             gmp_any_idle_p_has_work())) {
            llgo2_m_exit_gc_idle(my_m);
            atomic_fetch_sub_explicit(&g_m_park_waiters, 1, memory_order_acq_rel);
            continue;
        }
        if (atomic_load_explicit(&g_m_park_futex, memory_order_seq_cst) == seq) {
            llgo2_futex_wait(&g_m_park_futex, seq);
        }
        atomic_store_explicit(&g_wake_pending, 0u, memory_order_release);
        woken_from_park = true;
        llgo2_m_exit_gc_idle(my_m);
        atomic_fetch_sub_explicit(&g_m_park_waiters, 1, memory_order_acq_rel);
    }
}

static void* gmp_worker_entry(void* arg) {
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
    return NULL;
}

LLGO2_RT_DEF bool llgo2_goready_nowake(llgo2_coro* g) {
    if (!g) return false;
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

LLGO2_RT_DEF void llgo2_gmp_wakep_ext(void) {
    gmp_wakep();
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
    c->resume = NULL;
    c->frame = NULL;
    c->next = NULL;
    c->sync_prev = NULL;
    c->leaf_arg0 = NULL;
    c->leaf_heap_buf = NULL;
    c->cached_sel_state = NULL;
    c->leaf_arg1 = 0;
    c->leaf_arg2 = 0;
    c->leaf_has_ptr = 0;
    c->leaf_ok = 0;
    c->requeue_tail = 0;
    c->inline_sg.handoff_done = 0;
    c->leaf_sema.addr = NULL;
    c->leaf_sema.coro = NULL;
    c->leaf_notify_lp = NULL;
    c->leaf_notify_next = NULL;
    c->is_main = is_main ? 1 : 0;
    c->is_sync_waiter = 0;
    c->handoff_done = 0;
    c->done = 0;
    c->select_n = 0;
    c->select_overflow = 0;
    c->select_park_mu.state = 0;
    atomic_store_explicit(&c->select_done, 0u, memory_order_relaxed);
    atomic_store_explicit(&c->select_in_flight, 0u, memory_order_relaxed);
    c->panic_on_fault = 0;
    atomic_store_explicit(&c->wait_reason, LLGO2_WAIT_RUNNABLE, memory_order_relaxed);
    if (is_main) {
        c->gid = 1ULL;
        c->creator_gid = 0ULL;
        c->creator_pcs[0] = 0;
        c->creator_pcs[1] = 0;
        c->creator_pcs[2] = 0;
    } else {
        c->gid = atomic_fetch_add_explicit(&g_next_gid, 1ULL, memory_order_relaxed);
        llgo2_coro* parent = __llgo2_cur_g();
        c->creator_gid = (parent && parent->gid != 0) ? parent->gid : 1ULL;
        c->creator_pcs[0] = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        c->creator_pcs[1] = 0;
        c->creator_pcs[2] = 0;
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

    atomic_store_explicit(&c->g_state, LLGO2_G_RUNNABLE, memory_order_release);
    atomic_fetch_add_explicit(&g_total_coros, 1, memory_order_acq_rel);

    if (cur_p) {
        cur_p->direct_handoffs = 0;
        p_runq_put(cur_p, c, true);
    } else {
        gmp_global_push(c);
    }
    if (!is_main) {
        gmp_wakep();
    }
}

void __llgo2_run_init_susp(void) {
    if (__builtin_expect(__llgo2_tls.susp_frame == NULL, 1)) {
        return;
    }
    llgo2_gmp_init_once();
    llgo2_coro* c = &g_main_coro;
    c->frame = (void*)__llgo2_tls.susp_frame;
    __llgo2_tls.susp_frame = NULL;
    c->entry_fn = NULL;
    c->arg_ptr = NULL;
    c->done = 0;
    c->is_main = 2; // init() mode: exit temporary schedule loop when st == 0
    atomic_store_explicit(&g_init_susp_done, false, memory_order_release);

    uint32_t exp = LLGO2_G_PARKING;
    if (!atomic_compare_exchange_strong_explicit(
            &c->g_state, &exp, LLGO2_G_WAITING, memory_order_acq_rel, memory_order_acquire)) {
        if (exp == LLGO2_G_WOKEN) {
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
#if LLGO2_HAS_PTHREAD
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
    cur->leaf_frame.child = NULL;
    cur->leaf_frame.resume_fn = sleep_leaf_resume;
    cur->leaf_frame.state = 1;
    cur->leaf_frame.flags = 0;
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
        c->leaf_frame.child = NULL;
        c->leaf_frame.resume_fn = select_forever_leaf_resume;
        c->leaf_frame.state = 1;
        c->leaf_frame.flags = 0;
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
            sched_yield();
            return;
        }
        c->requeue_tail = 1;
        c->leaf_frame.child = NULL;
        c->leaf_frame.resume_fn = yield_leaf_resume;
        c->leaf_frame.state = 1;
        c->leaf_frame.flags = 0;
        atomic_store_explicit(&c->g_state, LLGO2_G_WOKEN, memory_order_release);
        __llgo2_tls.susp_frame = &c->leaf_frame;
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
        if (shards != NULL) {
            llgo2_select_shard* sh = &shards[pid_shard];
            n->shard = sh;
            llgo2_fast_lock(&sh->mu);
            n->prev = NULL;
            n->next = sh->head;
            if (sh->head) sh->head->prev = n;
            __atomic_store_n(&sh->head, n, __ATOMIC_RELEASE);
            __atomic_store_n(&n->linked, 1u, __ATOMIC_RELEASE);
            if (n->is_send) {
                __atomic_store_n(&sh->send_count, sh->send_count + 1u, __ATOMIC_RELEASE);
            }
            llgo2_fast_unlock(&sh->mu);
            if (atomic_load_explicit(&ch->has_select_waiters, memory_order_seq_cst) == 0u) {
                atomic_store_explicit(&ch->has_select_waiters, 1u, memory_order_seq_cst);
            }
            if (n->is_send && atomic_load_explicit(&ch->has_select_send_waiters, memory_order_seq_cst) == 0u) {
                atomic_store_explicit(&ch->has_select_send_waiters, 1u, memory_order_seq_cst);
            }
        } else {
            n->shard = NULL;
            llgo2_fast_lock(&ch->sel_mu);
            n->prev = NULL;
            n->next = ch->select_head;
            if (ch->select_head) ch->select_head->prev = n;
            __atomic_store_n(&ch->select_head, n, __ATOMIC_RELEASE);
            __atomic_store_n(&n->linked, 1u, __ATOMIC_RELEASE);
            if (n->is_send) {
                __atomic_store_n(&ch->select_send_count, ch->select_send_count + 1u, __ATOMIC_RELEASE);
            }
            llgo2_fast_unlock(&ch->sel_mu);
            if (atomic_load_explicit(&ch->has_select_waiters, memory_order_seq_cst) == 0u) {
                atomic_store_explicit(&ch->has_select_waiters, 1u, memory_order_seq_cst);
            }
            if (n->is_send && atomic_load_explicit(&ch->has_select_send_waiters, memory_order_seq_cst) == 0u) {
                atomic_store_explicit(&ch->has_select_send_waiters, 1u, memory_order_seq_cst);
            }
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
    c->leaf_frame.child = NULL;
    c->leaf_frame.resume_fn = select_park_leaf_resume;
    c->leaf_frame.state = 1;
    c->leaf_frame.flags = 0;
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
        m->old_p = p;
        m->in_syscall_p = 1;
        atomic_fetch_add_explicit(&g_syscall_p_count, 1, memory_order_acq_rel);
        bool has_work = p_has_work(p);
        if (has_work) {
            p->direct_handoffs = 0;
        } else {
            atomic_fetch_and_explicit(&g_active_p_mask, ~(1ULL << (uint32_t)p->id), memory_order_release);
        }
        atomic_store_explicit(&p->status, LLGO2_P_IDLE, memory_order_release);
        atomic_fetch_add_explicit(&g_idle_p_count, 1, memory_order_seq_cst);
        if (has_work || atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0) {
            gmp_wakep();
        }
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
    for (;;) {
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
        if (__builtin_expect(atomic_load_explicit(&g_sched_done, memory_order_acquire), 0)) {
            atomic_fetch_sub_explicit(&g_p_waiters, 1, memory_order_release);
            return;
        }
        p = p_acquire_idle(m->old_p);
        if (p) {
            atomic_fetch_sub_explicit(&g_p_waiters, 1, memory_order_release);
            atomic_store_explicit(&m->cur_p, p, memory_order_release);
            return;
        }
        sched_yield();
    }
}

LLGO2_RT_DEF void llgo2_gmp_sysmon_retake(llgo2_m_state* m) {
    llgo2_p* p = atomic_load_explicit(&m->cur_p, memory_order_acquire);
    if (!p) return;
    if (atomic_compare_exchange_strong_explicit(
            &m->cur_p, &p, (llgo2_p*)NULL, memory_order_acq_rel, memory_order_relaxed)) {
        m->old_p = p;
        atomic_fetch_or_explicit(&m->detached, LLGO2_DETACH_SYSMON, memory_order_release);
        atomic_fetch_add_explicit(&g_detached_m_count, 1, memory_order_relaxed);
        bool has_work = p_has_work(p) || (atomic_load_explicit(&g_gmp_rq_len, memory_order_acquire) > 0);
        if (p_has_work(p)) {
            p->direct_handoffs = 0;
        } else {
            atomic_fetch_and_explicit(&g_active_p_mask, ~(1ULL << (uint32_t)p->id), memory_order_release);
        }
        atomic_store_explicit(&p->status, LLGO2_P_IDLE, memory_order_release);
        atomic_fetch_add_explicit(&g_idle_p_count, 1, memory_order_seq_cst);
        if (has_work) {
            gmp_wakep();
        }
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
        atomic_store_explicit(&g_wake_pending, 0u, memory_order_release);
        gmp_wakep();
    }
}

#else // !LLGO2_HAS_GMP

void __llgo2_run_init_susp(void) {}
void* __llgo2_sleep_park_begin(void) { return NULL; }
void __llgo2_sleep_park_commit(void* coro_ptr) { (void)coro_ptr; }
void __llgo2_sleep_wake_coro(void* coro_ptr) { (void)coro_ptr; }

#endif // LLGO2_HAS_GMP

