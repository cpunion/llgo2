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

void __llgo2_coro_gc_mark_tls(void* wl_ptr, void (*mark_fn)(void*, void*)) {
    for (llgo2_coro_chunk* ch = g_coro_chunks; ch != NULL; ch = ch->next) {
        for (int i = 0; i < LLGO2_CORO_CHUNK_CAP; i++) {
            llgo2_coro* c = &ch->slots[i];
            if (!c->done && c->frame) {
                mark_fn(wl_ptr, c->frame);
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
    target->frame = NULL;
    target->resume = NULL;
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
    if (!c) return;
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


static bool select_watch_is_ready(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!ch) return false;
    if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&ch->mu);
    bool ready = false;
    if (ch->closed) {
        ready = true;
    } else if (!is_send) {
        ready = ch->has_handoff || (ch->cap > 0 && ch->count > 0) || ch->sendq_head != NULL;
    } else {
        ready = (ch->cap > 0 && ch->count < ch->cap) || ch->recvq_head != NULL ||
                (ch->cap == 0 && ch->select_recv_tag != NULL && ch->select_recv_tag != (void*)c && !ch->has_handoff);
    }
    if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&ch->mu);
    return ready;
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

void __llgo2_yield(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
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
        bool any_ready = false;
        for (uint8_t i = 0; i < c->select_n; i++) {
            if (select_watch_is_ready(c, c->select_nodes[i].ch, c->select_nodes[i].is_send)) {
                any_ready = true;
                break;
            }
        }
        if (!any_ready) {
            c->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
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
        c->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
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
        self.wait_pc = 0;
        self.select_n = 0;
        self.select_overflow = 0;
        tls_cur_coro = &self;
        int32_t st = fn(frame);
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
            volatile uintptr_t sync_regs[16];
            llgo2_spill_callee_saved_regs(sync_regs);
            llgo2_m_state* my_m = __llgo2_tls_m_state;
            if (my_m) {
                uint8_t wr = atomic_load_explicit(&self.wait_reason, memory_order_acquire);
                if (wr == LLGO2_WAIT_RUNNING) wr = LLGO2_WAIT_CHAN_RECV;
                uintptr_t wpc = self.wait_pc ? self.wait_pc : ((uintptr_t)resume_fn + 1u);
                my_m->gc_stack_hi = llgo2_current_stack_top();
                atomic_store_explicit(&my_m->wait_reason, wr, memory_order_release);
                atomic_store_explicit(&my_m->parked_resume_pc, wpc, memory_order_release);
                atomic_store_explicit(&my_m->parked_fp, (uintptr_t)__builtin_frame_address(0), memory_order_release);
                atomic_store_explicit(&my_m->gc_parked_sp, (uintptr_t)&sync_regs[0], memory_order_release);
                atomic_fetch_add_explicit(&g_gc_parked_threads, 1, memory_order_release);
            }
            __llgo2_entersyscall();
            if (atomic_load_explicit(&self.wake_word, memory_order_acquire) == 2u) {
                llgo2_futex_wait(&self.wake_word, 2u);
            }
            __llgo2_exitsyscall();
            if (my_m) {
                atomic_fetch_sub_explicit(&g_gc_parked_threads, 1, memory_order_acq_rel);
                atomic_store_explicit(&my_m->gc_parked_sp, 0u, memory_order_release);
                atomic_store_explicit(&my_m->parked_fp, 0u, memory_order_release);
                atomic_store_explicit(&my_m->parked_resume_pc, 0u, memory_order_release);
                atomic_store_explicit(&my_m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_release);
                if (__builtin_expect(atomic_load_explicit(&g_gc_active_atomic, memory_order_acquire) != 0, 0)) {
                    llgo2_fast_lock(&g_gc_mu);
                    llgo2_fast_unlock(&g_gc_mu);
                }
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
    if (atomic_load_explicit(&g_sched_futex, memory_order_seq_cst) == seq) {
        llgo2_futex_wait(&g_sched_futex, seq);
    }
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
    int32_t status = __llgo2_coro_call_resume(c->resume, c->frame);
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

static void sched_worker_loop(void) {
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
            int32_t status = __llgo2_coro_call_resume(c->resume, c->frame);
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

#if LLGO2_HAS_PTHREAD
static int64_t g_bg_workers_total = 0;
static int64_t g_bg_workers_idle = 0;

static void* bg_worker_entry(void* arg) {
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
            if (my_m) atomic_store_explicit(&my_m->gc_idle, 1u, memory_order_release);
            sched_futex_park_locked();
            if (my_m) atomic_store_explicit(&my_m->gc_idle, 0u, memory_order_release);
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

static _Atomic bool g_bg_sysmon_started = false;
static void* sysmon_pthread_entry(void* arg);

void __llgo2_sched_ensure_bg(void) {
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
}

static void* sched_pthread_entry(void* arg) {
    (void)arg;
    llgo2_m_state* my_m = llgo2_m_state_claim();
    sched_worker_loop();
    llgo2_m_state_release(my_m);
    return NULL;
}

static _Atomic bool    g_sysmon_stop = false;
static pthread_mutex_t g_sysmon_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sysmon_cv = PTHREAD_COND_INITIALIZER;

static void* sysmon_pthread_entry(void* arg) {
    (void)arg;
    pthread_mutex_lock(&g_sysmon_mu);
    uint64_t tick = 0;
    while (!atomic_load_explicit(&g_sysmon_stop, memory_order_acquire)) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 1000000; // 1 ms cooperative preemption & C-blocking retake tick
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&g_sysmon_cv, &g_sysmon_mu, &ts);
        if (atomic_load_explicit(&g_sysmon_stop, memory_order_acquire)) {
            break;
        }
        tick++;
        atomic_fetch_add_explicit(&__llgo2_sysmon_tick_count, 1, memory_order_relaxed);
        atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);

        // ADR-09: Lazy Detach-M scan across live Per-M states.
        // Zero lock overhead when no M is blocked in C for >= 5ms.
        int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        if (hi > LLGO2_MAX_M_STATES) hi = LLGO2_MAX_M_STATES;
        for (int32_t i = 0; i < hi; i++) {
            llgo2_m_state* m = &__llgo2_m_states[i];
            if (atomic_load_explicit(&m->in_use, memory_order_relaxed) == 0) {
                continue;
            }
            uint64_t st = atomic_load_explicit(&m->in_c_since, memory_order_relaxed);
            if (st == 0) {
                // Reclaim rare weakly-ordered ARM64 exit straggler so g_detached_m_count never leaks.
                if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
                    if (atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel) != 0) {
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
                atomic_load_explicit(&m->detached, memory_order_relaxed) == 0 &&
                (tick + 2 >= st) && ((tick + 2 - st) >= 5)) {
                SCHED_LOCK();
                if (atomic_load_explicit(&m->busy_depth, memory_order_acquire) > 0 &&
                    atomic_load_explicit(&m->in_c_since, memory_order_acquire) == st &&
                    atomic_load_explicit(&m->detached, memory_order_relaxed) == 0 &&
                    g_rq_head != NULL) {
                    atomic_store_explicit(&m->detached, 1u, memory_order_release);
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

void __llgo2_sched_run(void) {
#if LLGO2_HAS_PTHREAD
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

