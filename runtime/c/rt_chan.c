// Thread-safe per-channel mutex stackful channel operations & 1-phase sudog selectgo.

void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    if (elem_size < 0) elem_size = 0;
    if (cap < 0 || (elem_size > 0 && cap > (((int64_t)1 << 48) / elem_size)) || cap > ((int64_t)1 << 48)) {
        panic_throw_runtime_error("makechan: size out of range");
    }
    // Allocate channel header on the GC heap with exact ptrdata-prefix covering
    // only {buf, handoff_buf, sel_shards, recvq_shards} (4 pointer words, bitmap = 15):
    // zero global lock, zero memory leak for short-lived channels (context.Done, io.Pipe, HTTP).
    llgo2_chan* ch = (llgo2_chan*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_chan),
        (int64_t)(4u * sizeof(void*)),
        15ULL);
    ch->elem_size = elem_size;
    ch->cap = cap;
    ch->elem_has_ptr = elem_has_ptr != 0;
    ch->bubble = __builtin_expect(atomic_load_explicit(&g_synctest_active, memory_order_relaxed) != 0, 0)
        ? tls_cur_bubble : NULL;
    if (cap > 0 && elem_size > 0) {
        LLGO2_GC_ROOT1(ch);
        int64_t buf_sz = cap * elem_size;
        uint8_t* b;
        if (ch->elem_has_ptr) {
            b = (uint8_t*)__llgo2_alloc_gc(buf_sz, buf_sz, ~0ULL);
        } else {
            b = (uint8_t*)__llgo2_alloc(buf_sz);
        }
        llgo2_wb_ptr((void**)&ch->buf, b);
        ch->buf = b;
        LLGO2_GC_UNROOT1();
    }
    return ch;
}

static void chan_ensure_handoff_buf_unlocked(llgo2_chan* ch) {
    if (!ch || ch->elem_size <= 0 || __atomic_load_n(&ch->handoff_buf, __ATOMIC_ACQUIRE) != NULL) {
        return;
    }
    uint8_t* hb = ch->elem_has_ptr
        ? (uint8_t*)__llgo2_alloc_gc(ch->elem_size, ch->elem_size, ~0ULL)
        : (uint8_t*)__llgo2_alloc(ch->elem_size);
    if (!hb) return;
    llgo2_wb_ptr((void**)&ch->handoff_buf, hb);
    uint8_t* exp = NULL;
    (void)__atomic_compare_exchange_n(&ch->handoff_buf, &exp, hb, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE);
}

static __attribute__((noinline)) void llgo2_chan_copy_slow(void* dst, const void* src, int64_t elem_size, bool elem_has_ptr) {
    bool wb = elem_has_ptr && elem_size >= (int64_t)sizeof(void*) &&
              __builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) != 0u, 0);
    if (__builtin_expect(wb, 0)) llgo2_wb_range(dst, elem_size);
    memcpy(dst, src, (size_t)elem_size);
    if (__builtin_expect(wb, 0)) llgo2_wb_range(dst, elem_size);
}

static inline void llgo2_chan_copy(void* dst, const void* src, int64_t elem_size, bool elem_has_ptr) {
    if (__builtin_expect(elem_size == 8, 1)) {
        if (elem_has_ptr && __builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) != 0u, 0)) {
            void* nv = NULL;
            memcpy(&nv, src, 8);
            llgo2_wb_ptr((void**)dst, nv);
        }
        uint64_t v;
        memcpy(&v, src, 8);
        memcpy(dst, &v, 8);
    } else if (elem_size > 0) {
        llgo2_chan_copy_slow(dst, src, elem_size, elem_has_ptr);
    }
}

static inline void chan_lock(llgo2_chan* ch) {
    if (__builtin_expect(g_multi_core, 1)) {
        llgo2_fast_lock(&ch->mu);
    }
    LLGO2_TSAN_ACQUIRE(ch);
}

static inline void chan_unlock(llgo2_chan* ch) {
    LLGO2_TSAN_RELEASE(ch);
    if (__builtin_expect(g_multi_core, 1)) {
        llgo2_fast_unlock(&ch->mu);
    }
}

static __attribute__((noinline, cold)) void chan_check_bubble_slow(llgo2_chan* ch, const char* msg) {
    if (ch->bubble != tls_cur_bubble) {
        panic_throw_cstr(msg);
    }
}

static inline llgo2_coro* chan_deliver_to_recv_sudog(llgo2_chan* ch, llgo2_sudog* r, const void* val_ptr) {
    if (ch->elem_size > 0 && r->elem && val_ptr) {
        llgo2_chan_copy(r->elem, val_ptr, ch->elem_size, ch->elem_has_ptr);
    }
    if (r->recv_ok) *r->recv_ok = true;
    if (r->select_winner) __atomic_store_n(r->select_winner, r->case_idx, __ATOMIC_RELEASE);
    r->handoff_done = 1;
    llgo2_coro* rg = r->g;
    if (rg && r == &rg->inline_sg) rg->handoff_done = 1;
    return rg;
}

static inline llgo2_coro* chan_take_from_send_sudog(llgo2_chan* ch, llgo2_sudog* s, void* out_val_ptr, bool* out_ok_ptr) {
    if (ch->elem_size > 0 && out_val_ptr && s->elem) {
        llgo2_chan_copy(out_val_ptr, s->elem, ch->elem_size, ch->elem_has_ptr);
    }
    if (out_ok_ptr) *out_ok_ptr = true;
    if (s->select_winner) __atomic_store_n(s->select_winner, s->case_idx, __ATOMIC_RELEASE);
    s->handoff_done = 1;
    llgo2_coro* sg = s->g;
    if (sg && s == &sg->inline_sg) sg->handoff_done = 1;
    return sg;
}

static inline llgo2_coro* chan_buf_push_from_send_sudog(llgo2_chan* ch, llgo2_sudog* s) {
    if (ch->elem_size > 0 && ch->buf && s->elem) {
        llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), s->elem, ch->elem_size, ch->elem_has_ptr);
    }
    int64_t next_tail = ch->tail + 1;
    if (next_tail == ch->cap) next_tail = 0;
    ch->tail = next_tail;
    if (s->select_winner) __atomic_store_n(s->select_winner, s->case_idx, __ATOMIC_RELEASE);
    s->handoff_done = 1;
    llgo2_coro* sg = s->g;
    if (sg && s == &sg->inline_sg) sg->handoff_done = 1;
    return sg;
}

static __attribute__((cold, noinline)) llgo2_coro* chan_pop_sharded_recv(llgo2_chan* ch) {
    llgo2_sudog_shard* shards = __atomic_load_n(&ch->recvq_shards, __ATOMIC_ACQUIRE);
    if (!shards) return NULL;
    for (int i = 0; i < LLGO2_SELECT_SHARDS; i++) {
        if (__atomic_load_n(&shards[i].head, __ATOMIC_ACQUIRE) == NULL) continue;
        llgo2_fast_lock(&shards[i].mu);
        llgo2_sudog* r = sudog_pop_valid(&shards[i].head, &shards[i].tail);
        if (r != NULL) {
            llgo2_coro* rg = chan_deliver_to_recv_sudog(ch, r, NULL);
            llgo2_fast_unlock(&shards[i].mu);
            return rg;
        }
        llgo2_fast_unlock(&shards[i].mu);
    }
    return NULL;
}

// --- Pure M:N Stackless Leaf Suspend/Resume for Blocking Channels & Select ---

static int32_t block_forever_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    llgo2_coro* cur = tls_cur_coro;
    if (cur) {
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
    }
    return 1;
}

static inline void chan_leaf_clear(llgo2_coro* cur) {
    cur->leaf_arg0 = NULL;
    cur->leaf_heap_buf = NULL;
    if (cur->leaf_has_ptr) {
        cur->leaf_has_ptr = 0;
        memset(cur->leaf_buf, 0, sizeof(cur->leaf_buf));
    }
}

static inline void chan_sudog_init(llgo2_sudog* sg, llgo2_coro* cur, llgo2_chan* ch,
                                   void* elem, bool* recv_ok, uint8_t is_send) {
    sg->g = cur;
    sg->ch = ch;
    sg->shard = NULL;
    sg->elem = elem;
    sg->recv_ok = recv_ok;
    sg->prev = NULL;
    sg->next = NULL;
    sg->select_done = NULL;
    sg->select_winner = NULL;
    sg->case_idx = 0;
    sg->is_send = is_send;
    sg->in_queue = 0;
    sg->handoff_done = 0;
    sg->is_closed_wake = 0;
}

static inline void chan_recvq_push(llgo2_chan* ch, llgo2_sudog* sg) {
    sudog_push(&ch->recvq_head, &ch->recvq_tail, sg);
    uint32_t n = atomic_load_explicit(&ch->recvq_len, memory_order_relaxed);
    atomic_store_explicit(&ch->recvq_len, n + 1u, memory_order_relaxed);
}

static inline void chan_recvq_unlink(llgo2_chan* ch, llgo2_sudog* sg) {
    bool was_in = (sg->in_queue != 0);
    sudog_unlink(&ch->recvq_head, &ch->recvq_tail, sg);
    if (was_in) {
        uint32_t n = atomic_load_explicit(&ch->recvq_len, memory_order_relaxed);
        atomic_store_explicit(&ch->recvq_len, (ch->recvq_head == NULL || n == 0u) ? 0u : (n - 1u), memory_order_relaxed);
    }
}

static inline llgo2_sudog* chan_recvq_pop_valid(llgo2_chan* ch) {
    uint32_t popped = 0u;
    while (ch->recvq_head != NULL) {
        llgo2_sudog* sg = ch->recvq_head;
        llgo2_sudog* nxt = sg->next;
        __atomic_store_n(&ch->recvq_head, nxt, __ATOMIC_RELEASE);
        if (nxt) {
            nxt->prev = NULL;
        } else {
            ch->recvq_tail = NULL;
        }
        sg->prev = NULL;
        sg->next = NULL;
        sg->in_queue = 0;
        popped++;
        if (sg->select_done != NULL) {
            uint32_t expected = 0u;
            if (!atomic_compare_exchange_strong_explicit(
                    sg->select_done, &expected, 1u,
                    memory_order_acq_rel, memory_order_acquire)) {
                continue;
            }
        }
        uint32_t n = atomic_load_explicit(&ch->recvq_len, memory_order_relaxed);
        atomic_store_explicit(&ch->recvq_len, (ch->recvq_head == NULL || n <= popped) ? 0u : (n - popped), memory_order_relaxed);
        return sg;
    }
    if (popped > 0u) {
        atomic_store_explicit(&ch->recvq_len, 0u, memory_order_relaxed);
    }
    return NULL;
}

// Locked non-blocking send attempt under ch->mu.
// Returns: 1 = completed, 0 = not ready, -1 = closed, -2 = needs unlocked handoff_buf alloc.
static inline int chan_try_send_locked(
    llgo2_chan* ch, void* val_ptr, void* self_tag, bool allow_handoff,
    llgo2_coro** peer_to_wake, bool* notify_sel) {
    *peer_to_wake = NULL;
    *notify_sel = false;
    if (ch->closed) return -1;
    llgo2_sudog* r = chan_recvq_pop_valid(ch);
    if (r != NULL) {
        *peer_to_wake = chan_deliver_to_recv_sudog(ch, r, val_ptr);
        return 1;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        if (ch->elem_size > 0 && ch->buf && val_ptr) {
            llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, ch->elem_size, ch->elem_has_ptr);
        }
        int64_t next_tail = ch->tail + 1;
        if (next_tail == ch->cap) next_tail = 0;
        ch->tail = next_tail;
        __atomic_store_n(&ch->count, ch->count + 1, __ATOMIC_RELEASE);
        *notify_sel = true;
        return 1;
    }
    if (allow_handoff && __builtin_expect(ch->cap == 0 && ch->select_recv_tag != NULL &&
                         ch->select_recv_tag != self_tag && !ch->has_handoff, 0)) {
        if (ch->elem_size > 0) {
            uint8_t* hb = __atomic_load_n(&ch->handoff_buf, __ATOMIC_ACQUIRE);
            if (!hb) return -2;
            if (val_ptr) {
                llgo2_chan_copy(hb, val_ptr, ch->elem_size, ch->elem_has_ptr);
            }
        }
        __atomic_store_n(&ch->has_handoff, true, __ATOMIC_RELEASE);
        __atomic_store_n(&ch->select_recv_tag, (void*)NULL, __ATOMIC_RELEASE);
        *notify_sel = true;
        return 1;
    }
    return 0;
}

// Locked non-blocking recv attempt under ch->mu.
// Returns: 1 = completed (value or closed-zero), 0 = not ready.
static inline int chan_try_recv_locked(
    llgo2_chan* ch, void* out_val, bool* out_ok, bool clear_sel_tag_on_closed,
    llgo2_coro** peer_to_wake, bool* notify_sel) {
    *peer_to_wake = NULL;
    *notify_sel = false;
    if (__builtin_expect(ch->has_handoff, 0)) {
        if (ch->elem_size > 0 && out_val && ch->handoff_buf) {
            llgo2_chan_copy(out_val, ch->handoff_buf, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && ch->handoff_buf) {
            memset(ch->handoff_buf, 0, (size_t)ch->elem_size);
        }
        if (out_ok) *out_ok = true;
        __atomic_store_n(&ch->has_handoff, false, __ATOMIC_RELEASE);
        return 1;
    }
    if (ch->cap > 0 && ch->count > 0) {
        uint8_t* slot = ch->buf ? (ch->buf + (size_t)(ch->head * ch->elem_size)) : NULL;
        if (ch->elem_size > 0 && out_val && slot) {
            llgo2_chan_copy(out_val, slot, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && slot) {
            memset(slot, 0, (size_t)ch->elem_size);
        }
        if (out_ok) *out_ok = true;
        int64_t next_head = ch->head + 1;
        if (next_head == ch->cap) next_head = 0;
        ch->head = next_head;
        int64_t new_cnt = ch->count - 1;
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (s != NULL) {
            *peer_to_wake = chan_buf_push_from_send_sudog(ch, s);
            new_cnt++;
        } else {
            *notify_sel = true;
        }
        __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
        return 1;
    }
    llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
    if (s != NULL) {
        *peer_to_wake = chan_take_from_send_sudog(ch, s, out_val, out_ok);
        return 1;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val) {
            memset(out_val, 0, (size_t)ch->elem_size);
        }
        if (out_ok) *out_ok = false;
        if (clear_sel_tag_on_closed) {
            __atomic_store_n(&ch->select_recv_tag, (void*)NULL, __ATOMIC_RELEASE);
        }
        return 1;
    }
    return 0;
}

static inline void chan_park_forever(uint8_t wait_reason) {
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return;
    if (cur->bubble) synctest_coro_mark_durable(cur);
    atomic_store_explicit(&cur->wait_reason, wait_reason, memory_order_release);
    coro_init_leaf_frame(cur, block_forever_leaf_resume);
    if (__builtin_expect(__llgo2_tls.no_suspend_depth > 0, 0)) {
        __atomic_store_n(&cur->park_on_m, 1u, __ATOMIC_RELEASE);
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        llgo2_coro_park_on_m_fallback(cur, NULL);
        return;
    }
    atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
    __llgo2_tls.susp_frame = &cur->leaf_frame;
}

static int32_t chan_send_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    (void)ret_out;
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return 0;
    if (cur->inline_sg.handoff_done) {
        cur->inline_sg.handoff_done = 0;
        cur->handoff_done = 0;
        chan_leaf_clear(cur);
        return 0;
    }
    // Woken by close(ch) or spurious wake: retry send using saved payload buffer.
    void* chp = cur->leaf_arg0;
    void* src = cur->leaf_heap_buf ? cur->leaf_heap_buf : (void*)cur->leaf_buf;
    __llgo2_tls.susp_frame = NULL;
    __llgo2_chan_send_blocking(chp, src);
    if (__llgo2_tls.susp_frame != NULL) {
        __llgo2_tls.susp_frame = NULL;
        return 1;
    }
    chan_leaf_clear(cur);
    return 0;
}

// Slow path for blocking channel send (parking, sharded zero-size recvq, large elems, closed panic).
static __attribute__((noinline, cold)) void chan_send_blocking_slow(llgo2_chan* ch, void* val_ptr) {
    void* prealloc_buf = NULL;
    for (;;) {
        chan_lock(ch);
        llgo2_coro* peer = NULL;
        bool notify_sel = false;
        int rc = chan_try_send_locked(ch, val_ptr, NULL, false, &peer, &notify_sel);
        if (rc != 0) {
            chan_unlock(ch);
            if (rc == -1) panic_throw_cstr("send on closed channel");
            if (peer) coro_wake(peer);
            else if (notify_sel) select_wake_ch_if_needed(ch);
            return;
        }
        if (__builtin_expect(ch->cap == 0 && ch->elem_size == 0 &&
                             __atomic_load_n(&ch->recvq_shards, __ATOMIC_ACQUIRE) != NULL, 0)) {
            chan_unlock(ch);
            llgo2_coro* rg = chan_pop_sharded_recv(ch);
            if (rg != NULL) {
                coro_wake(rg);
                return;
            }
            chan_lock(ch);
            rc = chan_try_send_locked(ch, val_ptr, NULL, false, &peer, &notify_sel);
            if (rc != 0) {
                chan_unlock(ch);
                if (rc == -1) panic_throw_cstr("send on closed channel");
                if (peer) coro_wake(peer);
                else if (notify_sel) select_wake_ch_if_needed(ch);
                return;
            }
        }
        // Slow path: park stackless coroutine using inline cur->inline_sg & leaf_buf!
        if (ch->elem_size > (int64_t)sizeof(((llgo2_coro*)0)->leaf_buf) && prealloc_buf == NULL) {
            chan_unlock(ch);
            prealloc_buf = ch->elem_has_ptr
                ? __llgo2_alloc_gc(ch->elem_size, ch->elem_size, ~0ULL)
                : __llgo2_alloc(ch->elem_size);
            continue;
        }
        llgo2_coro* cur = tls_cur_coro;
        void* elem_dst = NULL;
        if (ch->elem_size > 0 && val_ptr) {
            if (prealloc_buf != NULL) {
                elem_dst = prealloc_buf;
                cur->leaf_heap_buf = prealloc_buf;
                llgo2_chan_copy(elem_dst, val_ptr, ch->elem_size, ch->elem_has_ptr);
            } else {
                elem_dst = (void*)cur->leaf_buf;
                cur->leaf_heap_buf = NULL;
                memcpy(elem_dst, val_ptr, (size_t)ch->elem_size);
            }
        } else {
            cur->leaf_heap_buf = NULL;
        }
        cur->leaf_arg0 = ch;
        cur->leaf_arg1 = (uint64_t)ch->elem_size;
        cur->leaf_has_ptr = ch->elem_has_ptr ? 1u : 0u;
        llgo2_sudog* sg = &cur->inline_sg;
        chan_sudog_init(sg, cur, ch, elem_dst, NULL, 1);
        cur->handoff_done = 0;
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_CHAN_SEND, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == cur->bubble, 0)) {
            synctest_coro_mark_durable(cur);
        }
        coro_init_leaf_frame(cur, chan_send_leaf_resume);
        bool park_m = (__llgo2_tls.no_suspend_depth > 0);
        if (__builtin_expect(park_m, 0)) {
            __atomic_store_n(&cur->park_on_m, 1u, __ATOMIC_RELEASE);
        }
        if (__builtin_expect(atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed) > 0, 0)) {
            llgo2_prof_coro_park(cur, 1u);
        }
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        sudog_push(&ch->sendq_head, &ch->sendq_tail, sg);
        chan_unlock(ch);
        select_wake_ch_if_needed(ch);
        if (__builtin_expect(park_m, 0)) {
            llgo2_coro_park_on_m_fallback(cur, NULL);
            return;
        }
        __llgo2_tls.susp_frame = &cur->leaf_frame;
        return;
    }
}

// Pure M:N stackless blocking channel send (`ch <- val`):
//   - Hot path kept tiny with zero TLS lookups and minimal register pressure:
//     inline fast lock -> buffered enqueue or direct receiver handoff -> inline unlock.
void __llgo2_chan_send_blocking(void* chp, void* val_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (__builtin_expect(!ch, 0)) {
        chan_park_forever(LLGO2_WAIT_CHAN_SEND);
        return;
    }
    if (__builtin_expect(ch->bubble != NULL, 0)) {
        chan_check_bubble_slow(ch, "synctest: send on channel created in another bubble");
    }
    chan_lock(ch);
    if (__builtin_expect(!ch->closed && ch->recvq_head == NULL && ch->cap > 0 && ch->count < ch->cap, 1)) {
        int64_t esz = ch->elem_size;
        int64_t t = ch->tail;
        if (__builtin_expect(esz == 8 && !ch->elem_has_ptr && val_ptr != NULL, 1)) {
            uint64_t v;
            memcpy(&v, val_ptr, 8);
            memcpy(ch->buf + ((size_t)t << 3), &v, 8);
        } else if (esz > 0 && ch->buf && val_ptr) {
            llgo2_chan_copy(ch->buf + (size_t)(t * esz), val_ptr, esz, ch->elem_has_ptr);
        }
        int64_t next_tail = t + 1;
        if (next_tail == ch->cap) next_tail = 0;
        ch->tail = next_tail;
        __atomic_store_n(&ch->count, ch->count + 1, __ATOMIC_RELEASE);
        chan_unlock(ch);
        select_wake_ch_if_needed(ch);
        return;
    }
    if (__builtin_expect(!ch->closed && ch->recvq_head != NULL, 1)) {
        llgo2_sudog* r = chan_recvq_pop_valid(ch);
        if (__builtin_expect(r != NULL, 1)) {
            llgo2_coro* peer = chan_deliver_to_recv_sudog(ch, r, val_ptr);
            chan_unlock(ch);
            if (peer) coro_wake(peer);
            return;
        }
    }
    chan_unlock(ch);
    chan_send_blocking_slow(ch, val_ptr);
}

static int32_t chan_recv_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return 0;
    llgo2_chan* ch = (llgo2_chan*)cur->leaf_arg0;
    int64_t esz = (int64_t)cur->leaf_arg1;
    bool want_ok = (cur->leaf_arg2 != 0u);
    void* val_dst = ret_out;
    bool* ok_dst = (want_ok && ret_out) ? (bool*)((uint8_t*)ret_out + esz) : NULL;
    if (cur->inline_sg.handoff_done) {
        void* src = cur->leaf_heap_buf ? cur->leaf_heap_buf : (void*)cur->leaf_buf;
        if (esz > 0 && val_dst) {
            memcpy(val_dst, src, (size_t)esz);
        }
        if (ok_dst) {
            *ok_dst = (cur->leaf_ok != 0u);
        }
        cur->inline_sg.handoff_done = 0;
        cur->handoff_done = 0;
        chan_leaf_clear(cur);
        return 0;
    }
    // Woken by close(ch) or spurious wake: retry recv directly into ret_out!
    __llgo2_tls.susp_frame = NULL;
    __llgo2_chan_recv_blocking(ch, val_dst, ok_dst);
    if (__llgo2_tls.susp_frame != NULL) {
        __llgo2_tls.susp_frame = NULL;
        return 1;
    }
    chan_leaf_clear(cur);
    return 0;
}

// Slow path for blocking channel recv (parking, closed channel, large elems, handoff).
static __attribute__((noinline, cold)) void chan_recv_blocking_slow(llgo2_chan* ch, void* out_val_ptr, bool* out_ok_ptr) {
    void* prealloc_buf = NULL;
    for (;;) {
        chan_lock(ch);
        llgo2_coro* peer = NULL;
        bool notify_sel = false;
        if (chan_try_recv_locked(ch, out_val_ptr, out_ok_ptr, false, &peer, &notify_sel)) {
            chan_unlock(ch);
            if (peer) coro_wake(peer);
            else if (notify_sel) select_wake_ch_if_needed(ch);
            return;
        }
        if (ch->elem_size > (int64_t)sizeof(((llgo2_coro*)0)->leaf_buf) && prealloc_buf == NULL) {
            chan_unlock(ch);
            prealloc_buf = ch->elem_has_ptr
                ? __llgo2_alloc_gc(ch->elem_size, ch->elem_size, ~0ULL)
                : __llgo2_alloc(ch->elem_size);
            continue;
        }
        llgo2_coro* cur = tls_cur_coro;
        void* elem_dst = NULL;
        if (ch->elem_size > 0) {
            if (prealloc_buf != NULL) {
                elem_dst = prealloc_buf;
                cur->leaf_heap_buf = prealloc_buf;
            } else {
                memset(cur->leaf_buf, 0, sizeof(cur->leaf_buf));
                elem_dst = (void*)cur->leaf_buf;
                cur->leaf_heap_buf = NULL;
            }
        } else {
            cur->leaf_heap_buf = NULL;
        }
        cur->leaf_ok = 0;
        cur->leaf_arg0 = ch;
        cur->leaf_arg1 = (uint64_t)ch->elem_size;
        cur->leaf_arg2 = (out_ok_ptr != NULL) ? 1u : 0u;
        cur->leaf_has_ptr = ch->elem_has_ptr ? 1u : 0u;
        llgo2_sudog* sg = &cur->inline_sg;
        chan_sudog_init(sg, cur, ch, elem_dst, (bool*)&cur->leaf_ok, 0);
        cur->handoff_done = 0;
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_CHAN_RECV, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == cur->bubble, 0)) {
            synctest_coro_mark_durable(cur);
        }
        coro_init_leaf_frame(cur, chan_recv_leaf_resume);
        bool park_m = (__llgo2_tls.no_suspend_depth > 0);
        if (__builtin_expect(park_m, 0)) {
            __atomic_store_n(&cur->park_on_m, 1u, __ATOMIC_RELEASE);
        }
        if (__builtin_expect(atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed) > 0, 0)) {
            llgo2_prof_coro_park(cur, 1u);
        }
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        chan_recvq_push(ch, sg);
        chan_unlock(ch);
        select_wake_ch_if_needed(ch);
        if (__builtin_expect(park_m, 0)) {
            uint8_t stack_ret[64];
            size_t need = (size_t)ch->elem_size + 8u;
            uint8_t* ret_buf = (need <= sizeof(stack_ret)) ? stack_ret : (uint8_t*)malloc(need);
            if (ret_buf) memset(ret_buf, 0, need);
            llgo2_coro_park_on_m_fallback(cur, ret_buf);
            if (ret_buf) {
                if (ch->elem_size > 0 && out_val_ptr) {
                    memcpy(out_val_ptr, ret_buf, (size_t)ch->elem_size);
                }
                if (out_ok_ptr) {
                    *out_ok_ptr = (ret_buf[ch->elem_size] != 0u);
                }
                if (ret_buf != stack_ret) free(ret_buf);
            }
            return;
        }
        __llgo2_tls.susp_frame = &cur->leaf_frame;
        return;
    }
}

// Pure M:N stackless blocking channel recv (`<-ch` / `v, ok := <-ch`):
//   - Hot path kept tiny with zero TLS lookups and minimal register pressure:
//     inline fast lock -> buffered dequeue or direct sender handoff -> inline unlock.
void __llgo2_chan_recv_blocking(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (__builtin_expect(!ch, 0)) {
        chan_park_forever(LLGO2_WAIT_CHAN_RECV);
        return;
    }
    if (__builtin_expect(ch->bubble != NULL, 0)) {
        chan_check_bubble_slow(ch, "synctest: receive on channel created in another bubble");
    }
    chan_lock(ch);
    if (__builtin_expect(!ch->has_handoff && ch->cap > 0 && ch->count > 0, 1)) {
        int64_t esz = ch->elem_size;
        int64_t h = ch->head;
        if (__builtin_expect(esz == 8 && !ch->elem_has_ptr && out_val_ptr != NULL, 1)) {
            uint64_t v;
            memcpy(&v, ch->buf + ((size_t)h << 3), 8);
            memcpy(out_val_ptr, &v, 8);
        } else if (esz > 0 && ch->buf) {
            uint8_t* slot = ch->buf + (size_t)(h * esz);
            if (out_val_ptr) llgo2_chan_copy(out_val_ptr, slot, esz, ch->elem_has_ptr);
            if (ch->elem_has_ptr) memset(slot, 0, (size_t)esz);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        int64_t next_head = h + 1;
        if (next_head == ch->cap) next_head = 0;
        ch->head = next_head;
        int64_t new_cnt = ch->count - 1;
        llgo2_coro* peer = NULL;
        if (__builtin_expect(ch->sendq_head != NULL, 0)) {
            llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
            if (s != NULL) {
                peer = chan_buf_push_from_send_sudog(ch, s);
                new_cnt++;
            }
        }
        __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
        chan_unlock(ch);
        if (__builtin_expect(peer != NULL, 0)) {
            coro_wake(peer);
        } else {
            select_wake_ch_if_needed(ch);
        }
        return;
    }
    if (__builtin_expect(!ch->has_handoff && ch->cap == 0 && ch->sendq_head != NULL, 1)) {
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (__builtin_expect(s != NULL, 1)) {
            llgo2_coro* peer = chan_take_from_send_sudog(ch, s, out_val_ptr, out_ok_ptr);
            chan_unlock(ch);
            if (peer) coro_wake(peer);
            return;
        }
    }
    chan_unlock(ch);
    chan_recv_blocking_slow(ch, out_val_ptr, out_ok_ptr);
}

// Helper for trying a single select case while holding ch->mu.
// Returns: 1 = completed (peer_to_wake optionally set), 0 = not ready, -1 = send on closed, -2 = need handoff_buf.
static __attribute__((noinline)) int select_try_case_locked(
    llgo2_chan* ch, const llgo2_select_case* sc, void* self_tag,
    llgo2_coro** peer_to_wake, bool* notify_legacy_sel) {
    if (sc->is_send) {
        return chan_try_send_locked(ch, sc->elem, self_tag, true, peer_to_wake, notify_legacy_sel);
    }
    return chan_try_recv_locked(ch, sc->elem, sc->recv_ok, false, peer_to_wake, notify_legacy_sel);
}

static inline void select_scrub_state(llgo2_select_state* st, int64_t ncases) {
    for (int64_t i = 0; i < ncases; i++) {
        st->chs[i] = NULL;
        st->elem_bufs[i] = NULL;
    }
    int64_t n_inl = ncases < 4 ? ncases : 4;
    if (n_inl > 0) {
        memset(st->inline_elems, 0, (size_t)n_inl * sizeof(st->inline_elems[0]));
    }
    __atomic_store_n(&st->ncases, 0, __ATOMIC_RELEASE);
}

static inline void select_unlock_mus(llgo2_fast_mutex** lock_mus, uint8_t nmus, bool use_locks) {
    if (!use_locks) return;
    for (int j = (int)nmus - 1; j >= 0; j--) {
        llgo2_fast_unlock(lock_mus[j]);
    }
}

static int32_t selectgo_leaf_resume(void* leaf_frame, void* ret_out) {
    // Fallback 2-arg entry (should normally be driven via __llgo2_coro_select_resume).
    return __llgo2_coro_select_resume(leaf_frame, (int64_t*)ret_out, NULL, 0, 0);
}

int32_t __llgo2_coro_select_resume(void* child, int64_t* out_chosen, void** case_ptrs, int64_t ncases_hint, uint64_t is_send_mask) {
    (void)child;
    (void)ncases_hint;
    (void)is_send_mask;
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return 0;
    llgo2_select_state* st = (llgo2_select_state*)cur->leaf_arg0;
    if (!st) {
        // Blocked forever (empty select or all-nil channels).
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        return 1;
    }
    int64_t ncases = st->ncases;
    int64_t winner = __atomic_load_n(&st->winner, __ATOMIC_ACQUIRE);
    if (winner < 0) {
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        return 1;
    }
    bool use_locks = st->use_locks;

    // Unlink any remaining losing sudogs (sharded cases lock ONLY their per-P shard!).
    for (int64_t i = 0; i < ncases; i++) {
        llgo2_chan* ch = st->chs[i];
        if (!ch) continue;
        if (i == winner && !__atomic_load_n(&st->sgs[i].in_queue, __ATOMIC_ACQUIRE)) {
            continue;
        }
        if (st->sgs[i].shard != NULL) {
            llgo2_sudog_shard* sh = st->sgs[i].shard;
            if (use_locks) llgo2_fast_lock(&sh->mu);
            if (st->sgs[i].in_queue) {
                sudog_unlink(&sh->head, &sh->tail, &st->sgs[i]);
            }
            if (use_locks) llgo2_fast_unlock(&sh->mu);
        } else {
            chan_lock(ch);
            if (st->sgs[i].in_queue) {
                if (st->sgs[i].is_send) {
                    sudog_unlink(&ch->sendq_head, &ch->sendq_tail, &st->sgs[i]);
                } else {
                    chan_recvq_unlink(ch, &st->sgs[i]);
                }
            }
            chan_unlock(ch);
        }
    }

    if (winner >= 0 && winner < ncases && st->chs[winner]) {
        LLGO2_TSAN_ACQUIRE(st->chs[winner]);
    }
    bool closed_wake = (winner >= 0 && winner < ncases && st->sgs[winner].is_closed_wake);
    if (!closed_wake && winner >= 0 && winner < ncases && !st->sgs[winner].is_send && case_ptrs != NULL) {
        llgo2_chan* wch = st->chs[winner];
        void* dst_elem = case_ptrs[3 * winner + 1];
        bool* dst_ok = (bool*)case_ptrs[3 * winner + 2];
        if (wch && wch->elem_size > 0 && dst_elem && st->elem_bufs[winner]) {
            memcpy(dst_elem, st->elem_bufs[winner], (size_t)wch->elem_size);
        }
        if (dst_ok) {
            *dst_ok = st->oks[winner];
        }
    }
    // Scrub pointers when result has already been copied (case_ptrs != NULL)
    // or when unwinding via send-on-closed panic before park_m returns.
    if (case_ptrs != NULL || closed_wake) {
        select_scrub_state(st, ncases);
    }
    cur->leaf_arg0 = NULL;
    if (closed_wake) {
        panic_throw_cstr("send on closed channel");
    }
    if (out_chosen) {
        *out_chosen = winner;
    }
    return 0;
}

// 1-Phase Direct-Handoff stackless `selectgo` (exact Go runtime/select.go semantics):
//   - Lock-free single-channel fast path (0 heap alloc on uncontested ready cases)
//   - Address-sorted deadlock-free sellock across distinct channels
//   - Only when ALL cases block: allocates GC-traced llgo2_select_state, parks via leaf_frame
int64_t __llgo2_selectgo(llgo2_select_case* cases, int64_t ncases, bool has_default) {
    if (ncases <= 0) {
        if (has_default) return -1;
        chan_park_forever(LLGO2_WAIT_SELECT);
        return -1;
    }

    llgo2_tls_state* tls = &__llgo2_tls;
    llgo2_coro* cur = tls->cur_coro;
    void* self_tag = cur ? (void*)cur : (void*)(uintptr_t)1;

    // Validate synctest bubbles upfront (skipped in 1 branch when no synctest bubble is active).
    if (__builtin_expect(atomic_load_explicit(&g_synctest_active, memory_order_relaxed) != 0, 0)) {
        llgo2_synctest_bubble* my_bubble = tls_cur_bubble;
        for (int64_t i = 0; i < ncases; i++) {
            llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
            if (__builtin_expect(ch != NULL && ch->bubble != NULL && ch->bubble != my_bubble, 0)) {
                if (cases[i].is_send) {
                    panic_throw_cstr("synctest: send on channel created in another bubble");
                }
                panic_throw_cstr("synctest: receive on channel created in another bubble");
            }
        }
    }

    // Pseudo-random poll order (Go spec fairness when multiple cases are ready).
    uint64_t rx = tls->rand_state;
    if (__builtin_expect(rx == 0ULL, 0)) {
        rx = ((uint64_t)(uintptr_t)&cases ^ 0x9e3779b97f4a7c15ULL) | 1ULL;
    }
    rx ^= rx << 13;
    rx ^= rx >> 7;
    rx ^= rx << 17;
    tls->rand_state = rx;
    int64_t start = (ncases == 1) ? 0 : ((ncases == 2) ? (int64_t)(rx & 1ULL) : (int64_t)(rx % (uint64_t)ncases));

    // Pass 1: Lock-free probe -> single-channel fast path (0 heap alloc!).
    for (int64_t k = 0; k < ncases; k++) {
        int64_t idx = start + k;
        if (idx >= ncases) idx -= ncases;
        llgo2_chan* ch = (llgo2_chan*)cases[idx].ch;
        if (!ch) continue;
        bool hint = false;
        if (cases[idx].is_send) {
            hint = __atomic_load_n(&ch->closed, __ATOMIC_ACQUIRE) ||
                   __atomic_load_n(&ch->recvq_head, __ATOMIC_ACQUIRE) != NULL ||
                   (ch->cap > 0 && __atomic_load_n(&ch->count, __ATOMIC_ACQUIRE) < ch->cap) ||
                   (ch->cap == 0 && __atomic_load_n(&ch->select_recv_tag, __ATOMIC_ACQUIRE) != NULL &&
                    !__atomic_load_n(&ch->has_handoff, __ATOMIC_ACQUIRE));
        } else {
            hint = __atomic_load_n(&ch->closed, __ATOMIC_ACQUIRE) ||
                   __atomic_load_n(&ch->has_handoff, __ATOMIC_ACQUIRE) ||
                   (ch->cap > 0 && __atomic_load_n(&ch->count, __ATOMIC_ACQUIRE) > 0) ||
                   __atomic_load_n(&ch->sendq_head, __ATOMIC_ACQUIRE) != NULL;
        }
        if (!hint) continue;
        chan_lock(ch);
        llgo2_coro* peer = NULL;
        bool notify_sel = false;
        int rc = select_try_case_locked(ch, &cases[idx], self_tag, &peer, &notify_sel);
        chan_unlock(ch);
        if (rc == 1) {
            if (peer) coro_wake(peer);
            else if (notify_sel) select_wake_ch_if_needed(ch);
            return idx;
        }
        if (rc == -1) {
            panic_throw_cstr("send on closed channel");
        }
    }

    if (has_default) {
        return -1;
    }

    // Pass 2: Sharded broadcast recvq promotion + ascending-address lock dedup (deadlock-free sellock).
    llgo2_m_state* my_m = tls->cur_m;
    llgo2_p* my_p = my_m ? atomic_load_explicit(&my_m->cur_p, memory_order_relaxed) : NULL;
    uint32_t pid_shard = my_p ? ((uint32_t)my_p->id & (LLGO2_SELECT_SHARDS - 1u)) : 0u;
    bool allow_sharded = true;
    llgo2_select_state* sel_state = NULL;

retry_lock_pass: ;
    llgo2_sudog_shard* case_shard[LLGO2_SELECT_MAX_CASES];
    llgo2_fast_mutex* lock_mus[LLGO2_SELECT_MAX_CASES];
    uint8_t nmus = 0;
    bool any_ch = false;
    bool any_send = false;
    bool any_sharded = false;

    for (int64_t i = 0; i < ncases; i++) {
        case_shard[i] = NULL;
        llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
        if (!ch) continue;
        any_ch = true;
        if (cases[i].is_send) any_send = true;
        llgo2_fast_mutex* mu = &ch->mu;
        if (allow_sharded && !cases[i].is_send && ch->cap == 0 && ch->elem_size == 0 &&
            __atomic_load_n(&ch->sendq_head, __ATOMIC_ACQUIRE) == NULL) {
            bool has_send_same = false;
            for (int64_t j = 0; j < ncases; j++) {
                if (cases[j].is_send && cases[j].ch == cases[i].ch) {
                    has_send_same = true;
                    break;
                }
            }
            if (!has_send_same) {
                llgo2_sudog_shard* shards = __atomic_load_n(&ch->recvq_shards, __ATOMIC_ACQUIRE);
                if (!shards && !__atomic_load_n(&ch->closed, __ATOMIC_ACQUIRE) &&
                    atomic_load_explicit(&ch->recvq_len, memory_order_relaxed) >= LLGO2_RECVQ_SHARD_THRESHOLD) {
                    llgo2_sudog_shard* ns = (llgo2_sudog_shard*)__llgo2_alloc(
                        (int64_t)(LLGO2_SELECT_SHARDS * sizeof(llgo2_sudog_shard)));
                    if (ns) {
                        llgo2_wb_ptr((void**)&ch->recvq_shards, ns);
                        llgo2_sudog_shard* exp = NULL;
                        if (__atomic_compare_exchange_n(&ch->recvq_shards, &exp, ns, false,
                                __ATOMIC_SEQ_CST, __ATOMIC_ACQUIRE)) {
                            shards = ns;
                        } else {
                            shards = exp;
                        }
                    }
                }
                if (shards != NULL) {
                    case_shard[i] = &shards[pid_shard];
                    mu = &case_shard[i]->mu;
                    any_sharded = true;
                }
            }
        }
        if (nmus == 0) {
            lock_mus[0] = mu;
            nmus = 1;
        } else if (nmus == 1) {
            if (lock_mus[0] != mu) {
                if ((uintptr_t)mu < (uintptr_t)lock_mus[0]) {
                    lock_mus[1] = lock_mus[0];
                    lock_mus[0] = mu;
                } else {
                    lock_mus[1] = mu;
                }
                nmus = 2;
            }
        } else {
            bool dup = false;
            uint8_t pos = nmus;
            for (uint8_t j = 0; j < nmus; j++) {
                if (lock_mus[j] == mu) {
                    dup = true;
                    break;
                }
                if ((uintptr_t)mu < (uintptr_t)lock_mus[j]) {
                    pos = j;
                    break;
                }
            }
            if (!dup && nmus < LLGO2_SELECT_MAX_CASES) {
                for (uint8_t j = nmus; j > pos; j--) {
                    lock_mus[j] = lock_mus[j - 1];
                }
                lock_mus[pos] = mu;
                nmus++;
            }
        }
    }

    if (!any_ch) {
        chan_park_forever(LLGO2_WAIT_SELECT);
        return -1;
    }

    bool use_locks = g_multi_core || atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u;
    if (use_locks) {
        for (uint8_t i = 0; i < nmus; i++) {
            llgo2_fast_lock(lock_mus[i]);
        }
        // Full fence pairs with __llgo2_chan_close's seq_cst closed-store +
        // mu.state==0 empty-shard skip (Dekker total order, zero lost wakeups).
        if (any_sharded) {
            atomic_thread_fence(memory_order_seq_cst);
        }
    }

    // Re-poll all cases under locks in pseudo-random order.
    for (int64_t k = 0; k < ncases; k++) {
        int64_t idx = start + k;
        if (idx >= ncases) idx -= ncases;
        llgo2_chan* ch = (llgo2_chan*)cases[idx].ch;
        if (!ch) continue;
        if (case_shard[idx] != NULL) {
            if (__atomic_load_n(&ch->closed, __ATOMIC_SEQ_CST)) {
                LLGO2_TSAN_ACQUIRE(ch);
                select_unlock_mus(lock_mus, nmus, use_locks);
                if (sel_state != NULL) select_scrub_state(sel_state, ncases);
                if (cases[idx].recv_ok) *cases[idx].recv_ok = false;
                return idx;
            }
            if (__builtin_expect(__atomic_load_n(&ch->sendq_head, __ATOMIC_ACQUIRE) != NULL, 0)) {
                select_unlock_mus(lock_mus, nmus, use_locks);
                allow_sharded = false;
                goto retry_lock_pass;
            }
            continue;
        }
        llgo2_coro* peer = NULL;
        bool notify_sel = false;
        int rc = select_try_case_locked(ch, &cases[idx], self_tag, &peer, &notify_sel);
        if (rc == -2) {
            select_unlock_mus(lock_mus, nmus, use_locks);
            chan_ensure_handoff_buf_unlocked(ch);
            goto retry_lock_pass;
        }
        if (rc != 0) {
            if (rc == 1) {
                LLGO2_TSAN_ACQUIRE(ch);
                LLGO2_TSAN_RELEASE(ch);
            }
            select_unlock_mus(lock_mus, nmus, use_locks);
            if (sel_state != NULL) select_scrub_state(sel_state, ncases);
            if (rc == -1) {
                panic_throw_cstr("send on closed channel");
            }
            if (peer) coro_wake(peer);
            else if (notify_sel) select_wake_ch_if_needed(ch);
            return idx;
        }
    }

    // Handle rare send on a sharded zero-sized channel where a receiver is waiting on a shard.
    if (any_send) {
        for (int64_t k = 0; k < ncases; k++) {
            int64_t idx = start + k;
            if (idx >= ncases) idx -= ncases;
            if (!cases[idx].is_send) continue;
            llgo2_chan* ch = (llgo2_chan*)cases[idx].ch;
            if (ch && ch->cap == 0 && ch->elem_size == 0 &&
                __atomic_load_n(&ch->recvq_shards, __ATOMIC_ACQUIRE) != NULL) {
                LLGO2_TSAN_RELEASE(ch);
                select_unlock_mus(lock_mus, nmus, use_locks);
                llgo2_coro* rg = chan_pop_sharded_recv(ch);
                if (rg != NULL) {
                    if (sel_state != NULL) select_scrub_state(sel_state, ncases);
                    coro_wake(rg);
                    return idx;
                }
                allow_sharded = false;
                goto retry_lock_pass;
            }
        }
    }

    // Pass 3: Reuse per-G cached (or per-M TLS pooled small) llgo2_select_state!
    if (sel_state == NULL) {
        llgo2_select_state* cached = (llgo2_select_state*)cur->cached_sel_state;
        bool need_heap_elem = false;
        for (int64_t i = 0; i < ncases; i++) {
            llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
            if (ch && ch->elem_size > 0 && (i >= 4 || ch->elem_size > (int64_t)sizeof(cached->inline_elems[0]))) {
                need_heap_elem = true;
                break;
            }
        }
        if (cached == NULL && ncases <= LLGO2_SELECT_SMALL_CASES && !need_heap_elem) {
            cached = llgo2_select_state_try_pop_small();
            if (cached != NULL) {
                cur->cached_sel_state = cached;
            }
        }
        if (cached != NULL && (int64_t)cached->cap_cases >= ncases && !need_heap_elem) {
            // Fast zero-alloc reuse right under held locks (0 GC alloc, 0 lock re-entry!).
            sel_state = cached;
            sel_state->winner = -1;
            __atomic_store_n(&sel_state->ncases, ncases, __ATOMIC_RELEASE);
            for (int64_t i = 0; i < ncases; i++) {
                llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
                llgo2_wb_ptr((void**)&sel_state->chs[i], ch);
                sel_state->chs[i] = ch;
                if (ch && ch->elem_size > 0) {
                    void* eb = (void*)&sel_state->inline_elems[i][0];
                    if (cases[i].is_send && cases[i].elem) {
                        llgo2_chan_copy(eb, cases[i].elem, ch->elem_size, ch->elem_has_ptr);
                    }
                    sel_state->elem_bufs[i] = eb;
                } else {
                    sel_state->elem_bufs[i] = NULL;
                }
            }
        } else {
            select_unlock_mus(lock_mus, nmus, use_locks);
            if (cached != NULL && (int64_t)cached->cap_cases < ncases) {
                cur->cached_sel_state = NULL;
                llgo2_select_state_release(cached);
                cached = NULL;
            }
            sel_state = cached;
            if (sel_state == NULL) {
                sel_state = llgo2_select_state_alloc(ncases);
                cur->cached_sel_state = sel_state;
            }
            sel_state->winner = -1;
            __atomic_store_n(&sel_state->ncases, ncases, __ATOMIC_RELEASE);
            for (int64_t i = 0; i < ncases; i++) {
                llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
                llgo2_wb_ptr((void**)&sel_state->chs[i], ch);
                sel_state->chs[i] = ch;
                if (ch && ch->elem_size > 0) {
                    void* eb;
                    if (i < 4 && ch->elem_size <= (int64_t)sizeof(sel_state->inline_elems[0])) {
                        eb = (void*)&sel_state->inline_elems[i][0];
                    } else {
                        eb = ch->elem_has_ptr
                            ? __llgo2_alloc_gc(ch->elem_size, ch->elem_size, ~0ULL)
                            : __llgo2_alloc(ch->elem_size);
                    }
                    if (cases[i].is_send && cases[i].elem) {
                        llgo2_chan_copy(eb, cases[i].elem, ch->elem_size, ch->elem_has_ptr);
                    }
                    llgo2_wb_ptr((void**)&sel_state->elem_bufs[i], eb);
                    sel_state->elem_bufs[i] = eb;
                } else {
                    sel_state->elem_bufs[i] = NULL;
                }
            }
            goto retry_lock_pass;
        }
    }

    // Enqueue heap sudogs on each channel (or per-P shard) & park stackless coroutine!
    sel_state->use_locks = use_locks;
    sel_state->winner = -1;
    atomic_store_explicit(&cur->select_done, 0u, memory_order_relaxed);
    for (int64_t i = 0; i < ncases; i++) {
        llgo2_chan* ch = sel_state->chs[i];
        llgo2_sudog* sg = &sel_state->sgs[i];
        chan_sudog_init(sg, cur, ch, sel_state->elem_bufs[i],
                        cases[i].is_send ? NULL : &sel_state->oks[i], (uint8_t)cases[i].is_send);
        if (!ch) continue;
        sg->select_done = &cur->select_done;
        sg->select_winner = &sel_state->winner;
        sg->case_idx = i;
        if (case_shard[i] != NULL) {
            sg->shard = case_shard[i];
            sudog_push(&case_shard[i]->head, &case_shard[i]->tail, sg);
        } else if (cases[i].is_send) {
            sudog_push(&ch->sendq_head, &ch->sendq_tail, sg);
        } else {
            chan_recvq_push(ch, sg);
        }
    }

    if (__builtin_expect(cur->bubble != NULL, 0)) {
        bool all_bubbled = true;
        for (int64_t i = 0; i < ncases; i++) {
            llgo2_chan* ch = sel_state->chs[i];
            if (ch != NULL && ch->bubble != cur->bubble) {
                all_bubbled = false;
                break;
            }
        }
        if (all_bubbled) synctest_coro_mark_durable(cur);
    }

    cur->leaf_arg0 = sel_state;
    coro_init_leaf_frame(cur, selectgo_leaf_resume);
    atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_SELECT, memory_order_release);
    bool park_m = (tls->no_suspend_depth > 0);
    if (__builtin_expect(park_m, 0)) {
        __atomic_store_n(&cur->park_on_m, 1u, __ATOMIC_RELEASE);
    }
    if (__builtin_expect(atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed) > 0, 0)) {
        llgo2_prof_coro_park(cur, 1u);
    }
    atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
    select_unlock_mus(lock_mus, nmus, use_locks);
    if (__builtin_expect(park_m, 0)) {
        int64_t winner = -1;
        llgo2_coro_park_on_m_fallback(cur, &winner);
        if (winner >= 0 && winner < ncases && !cases[winner].is_send) {
            llgo2_chan* wch = sel_state->chs[winner];
            if (wch && wch->elem_size > 0 && cases[winner].elem && sel_state->elem_bufs[winner]) {
                llgo2_chan_copy(cases[winner].elem, sel_state->elem_bufs[winner], wch->elem_size, wch->elem_has_ptr);
            }
            if (cases[winner].recv_ok) {
                *cases[winner].recv_ok = sel_state->oks[winner];
            }
        }
        select_scrub_state(sel_state, ncases);
        return winner;
    }
    tls->susp_frame = &cur->leaf_frame;
    return -1;
}

int64_t __llgo2_chan_len(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return 0;
    chan_lock(ch);
    int64_t n = ch->count;
    chan_unlock(ch);
    return n;
}

int64_t __llgo2_chan_cap(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return 0;
    return ch->cap;
}

static inline void chan_close_drain_recvq_batch(
    llgo2_sudog** head, llgo2_sudog** tail, int64_t elem_size, llgo2_coro** to_wake, int* nw) {
    while (*nw < 64) {
        llgo2_sudog* r = sudog_pop_valid(head, tail);
        if (!r) break;
        if (elem_size > 0 && r->elem) {
            memset(r->elem, 0, (size_t)elem_size);
        }
        if (r->recv_ok) *r->recv_ok = false;
        if (r->select_winner) __atomic_store_n(r->select_winner, r->case_idx, __ATOMIC_RELEASE);
        r->handoff_done = 1;
        llgo2_coro* rg = r->g;
        if (rg && r == &rg->inline_sg) rg->handoff_done = 1;
        if (rg) to_wake[(*nw)++] = rg;
    }
}

static inline void chan_wake_batch(llgo2_coro** to_wake, int nw) {
    if (nw <= 0) return;
    if (nw == 1) {
        coro_wake(to_wake[0]);
        return;
    }
    int32_t n_wake = 0;
    for (int i = 0; i < nw; i++) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_goready_nowake) {
            if (llgo2_goready_nowake(to_wake[i])) n_wake++;
        } else {
            coro_wake(to_wake[i]);
        }
#else
        if (llgo2_goready_nowake(to_wake[i])) n_wake++;
#endif
    }
    if (n_wake > 0) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_gmp_wakep_n)
#endif
            llgo2_gmp_wakep_n(n_wake);
    }
}

void __llgo2_chan_close(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        panic_throw_cstr("close of nil channel");
    }
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: close of channel created in another bubble");
    }
    chan_lock(ch);
    if (ch->closed) {
        chan_unlock(ch);
        panic_throw_cstr("close of closed channel");
    }
    __atomic_store_n(&ch->closed, true, __ATOMIC_SEQ_CST);

    // Drain all recvq & sendq sudogs in batches while holding ch->mu (never dereference
    // stack sudogs after unlocking ch->mu!).
    llgo2_coro* to_wake[64];
    for (;;) {
        int nw = 0;
        chan_close_drain_recvq_batch(&ch->recvq_head, &ch->recvq_tail, ch->elem_size, to_wake, &nw);
        if (ch->recvq_head == NULL) {
            atomic_store_explicit(&ch->recvq_len, 0u, memory_order_relaxed);
        }
        while (nw < 64) {
            llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
            if (!s) break;
            s->is_closed_wake = 1;
            if (s->select_winner) __atomic_store_n(s->select_winner, s->case_idx, __ATOMIC_RELEASE);
            llgo2_coro* sg = s->g;
            if (sg) to_wake[nw++] = sg;
        }
        bool more = (ch->recvq_head != NULL || ch->sendq_head != NULL);
        chan_unlock(ch);
        chan_wake_batch(to_wake, nw);
        if (!more) break;
        chan_lock(ch);
    }
    // Also drain any sharded recvq waiters on broadcast/cancel channels (zero nested locks!).
    llgo2_sudog_shard* rshards = __atomic_load_n(&ch->recvq_shards, __ATOMIC_SEQ_CST);
    if (rshards != NULL) {
        for (int si = 0; si < LLGO2_SELECT_SHARDS; si++) {
            if (atomic_load_explicit(&rshards[si].mu.state, memory_order_seq_cst) == 0u &&
                __atomic_load_n(&rshards[si].head, __ATOMIC_ACQUIRE) == NULL) {
                continue;
            }
            for (;;) {
                int nw = 0;
                llgo2_fast_lock(&rshards[si].mu);
                chan_close_drain_recvq_batch(&rshards[si].head, &rshards[si].tail, 0, to_wake, &nw);
                bool more = (rshards[si].head != NULL);
                llgo2_fast_unlock(&rshards[si].mu);
                chan_wake_batch(to_wake, nw);
                if (!more) break;
            }
        }
    }
    select_wake_ch_if_needed(ch);
}

// Non-blocking channel try-send/try-recv for Go `select` with `default:` (or >16-case fallback).
LLGO2_COLD_SIZE bool __llgo2_chan_try_send_nb(void* chp, void* val_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: send on channel created in another bubble");
    }
    void* self_tag = tls_cur_coro ? (void*)tls_cur_coro : (void*)(uintptr_t)1;
    if (__builtin_expect(!__atomic_load_n(&ch->closed, __ATOMIC_ACQUIRE) &&
                         __atomic_load_n(&ch->recvq_head, __ATOMIC_ACQUIRE) == NULL, 1)) {
        if (ch->cap > 0) {
            if (__atomic_load_n(&ch->count, __ATOMIC_ACQUIRE) >= ch->cap) {
                select_record_watch(tls_cur_coro, ch, 1);
                return false;
            }
        } else {
            void* tag = __atomic_load_n(&ch->select_recv_tag, __ATOMIC_ACQUIRE);
            if (tag == NULL || tag == self_tag || __atomic_load_n(&ch->has_handoff, __ATOMIC_ACQUIRE)) {
                select_record_watch(tls_cur_coro, ch, 1);
                return false;
            }
        }
    }
retry_send_nb:
    chan_lock(ch);
    llgo2_coro* peer = NULL;
    bool notify_sel = false;
    int rc = chan_try_send_locked(ch, val_ptr, self_tag, true, &peer, &notify_sel);
    chan_unlock(ch);
    if (rc == -2) {
        chan_ensure_handoff_buf_unlocked(ch);
        goto retry_send_nb;
    }
    if (rc == -1) {
        panic_throw_cstr("send on closed channel");
    }
    if (rc == 1) {
        if (peer) coro_wake(peer);
        else if (notify_sel) select_wake_ch_if_needed(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    select_record_watch(tls_cur_coro, ch, 1);
    return false;
}

LLGO2_COLD_SIZE bool __llgo2_chan_try_recv_nb(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: receive on channel created in another bubble");
    }
    void* self_tag = tls_cur_coro ? (void*)tls_cur_coro : (void*)(uintptr_t)1;
    if (__builtin_expect(!__atomic_load_n(&ch->closed, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&ch->has_handoff, __ATOMIC_ACQUIRE), 1)) {
        if (ch->cap > 0) {
            if (__atomic_load_n(&ch->count, __ATOMIC_ACQUIRE) == 0) {
                select_record_watch(tls_cur_coro, ch, 0);
                return false;
            }
        } else if (__atomic_load_n(&ch->sendq_head, __ATOMIC_ACQUIRE) == NULL &&
                   atomic_load_explicit(&ch->has_select_send_waiters, memory_order_acquire) == 0u) {
            void* tag = __atomic_load_n(&ch->select_recv_tag, __ATOMIC_ACQUIRE);
            if (tag == self_tag || tag == LLGO2_SELECT_RECV_MULTI ||
                atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) == 0u) {
                select_record_watch(tls_cur_coro, ch, 0);
                return false;
            }
        }
    }
    chan_lock(ch);
    llgo2_coro* peer = NULL;
    bool notify_sel = false;
    if (chan_try_recv_locked(ch, out_val_ptr, out_ok_ptr, true, &peer, &notify_sel)) {
        chan_unlock(ch);
        if (peer) coro_wake(peer);
        else if (notify_sel) select_wake_ch_if_needed(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    bool notify_senders = false;
    if (ch->cap == 0 && atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) != 0u) {
        void* prev_tag = ch->select_recv_tag;
        void* new_tag = (prev_tag == NULL || prev_tag == self_tag) ? self_tag : LLGO2_SELECT_RECV_MULTI;
        if (new_tag != prev_tag) {
            __atomic_store_n(&ch->select_recv_tag, new_tag, __ATOMIC_RELEASE);
        }
        notify_senders = true;
    }
    chan_unlock(ch);
    if (notify_senders) {
        select_wake_ch_senders_if_needed(ch);
    }
    select_record_watch(tls_cur_coro, ch, 0);
    return false;
}

// Pure non-blocking channel try-recv for reflect.Value.TryRecv (never sets select_recv_tag).
LLGO2_COLD_SIZE bool __llgo2_chan_try_recv_poll(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    chan_lock(ch);
    llgo2_coro* peer = NULL;
    bool notify_sel = false;
    int ok = chan_try_recv_locked(ch, out_val_ptr, out_ok_ptr, false, &peer, &notify_sel);
    chan_unlock(ch);
    if (ok) {
        if (peer) coro_wake(peer);
        else if (notify_sel) select_wake_ch_if_needed(ch);
        return true;
    }
    return false;
}
