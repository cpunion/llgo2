// Thread-safe per-channel mutex stackless channel operations.


void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    if (elem_size < 0) elem_size = 0;
    if (cap < 0 || (elem_size > 0 && cap > (((int64_t)1 << 48) / elem_size)) || cap > ((int64_t)1 << 48)) {
        panic_throw_runtime_error("makechan: size out of range");
    }
    // Allocate channel header on the GC heap with exact ptrdata-prefix covering
    // only {buf, handoff_buf, sel_shards} (3 pointer words, bitmap = 7): zero global lock,
    // zero memory leak for short-lived channels (context.Done, io.Pipe, HTTP).
    llgo2_chan* ch = (llgo2_chan*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_chan),
        (int64_t)(3u * sizeof(void*)),
        7ULL);
    ch->elem_size = elem_size;
    ch->cap = cap;
    ch->elem_has_ptr = elem_has_ptr != 0;
    ch->bubble = tls_cur_bubble;
    if (cap > 0 && elem_size > 0) {
        int64_t buf_sz = cap * elem_size;
        if (ch->elem_has_ptr) {
            ch->buf = (uint8_t*)__llgo2_alloc_gc(buf_sz, buf_sz, ~0ULL);
        } else {
            ch->buf = (uint8_t*)__llgo2_alloc(buf_sz);
        }
    }
    return ch;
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
    } else if (elem_size == 4) {
        uint32_t v;
        memcpy(&v, src, 4);
        memcpy(dst, &v, 4);
    } else if (elem_size == 1) {
        *(uint8_t*)dst = *(const uint8_t*)src;
    } else if (elem_size > 0) {
        if (elem_has_ptr && elem_size >= (int64_t)sizeof(void*)) llgo2_wb_range(dst, elem_size);
        memcpy(dst, src, (size_t)elem_size);
        if (elem_has_ptr && elem_size >= (int64_t)sizeof(void*)) llgo2_wb_range(dst, elem_size);
    }
}

static inline void chan_lock(llgo2_chan* ch) {
    if (__builtin_expect(g_multi_core || atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u, 1)) {
        llgo2_fast_lock(&ch->mu);
    }
}

static inline void chan_unlock(llgo2_chan* ch) {
    if (__builtin_expect(g_multi_core || atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u, 1)) {
        llgo2_fast_unlock(&ch->mu);
    }
}

// Native M:N stackful blocking channel send (`ch <- val`): zero heap allocation,
// lock-free Per-P runnext handoff on wake, race-free park holding ch->mu across switch.
void __llgo2_chan_send_blocking(void* chp, void* val_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        llgo2_coro* cur = tls_cur_coro;
        if (cur && cur->bubble) synctest_coro_mark_durable(cur);
        llgo2_gopark_unlock(NULL, LLGO2_WAIT_CHAN_SEND);
        return;
    }
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: send on channel created in another bubble");
    }
    for (;;) {
        chan_lock(ch);
        if (ch->closed) {
            chan_unlock(ch);
            panic_throw_cstr("send on closed channel");
        }
        if (ch->recvq_head != NULL) {
            llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
            if (ch->elem_size > 0 && r->recv_dst && val_ptr) {
                llgo2_chan_copy(r->recv_dst, val_ptr, ch->elem_size, ch->elem_has_ptr);
            }
            if (r->recv_ok) *r->recv_ok = true;
            r->handoff_done = 1;
            chan_unlock(ch);
            coro_wake(r);
            return;
        }
        if (ch->cap > 0 && ch->count < ch->cap) {
            if (ch->elem_size > 0 && ch->buf && val_ptr) {
                llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, ch->elem_size, ch->elem_has_ptr);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            __atomic_store_n(&ch->count, ch->count + 1, __ATOMIC_RELEASE);
            chan_unlock(ch);
            select_wake_ch_if_needed(ch);
            return;
        }
        // Slow path: enqueue cur_g on ch->sendq and atomically park while holding ch->mu.
        llgo2_coro* cur = tls_cur_coro;
        cur->send_src = val_ptr;
        cur->handoff_done = 0;
        cur->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_CHAN_SEND, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == cur->bubble, 0)) {
            synctest_coro_mark_durable(cur);
        }
        wq_push(&ch->sendq_head, &ch->sendq_tail, cur);
        llgo2_gopark_unlock_chan(&ch->mu, ch, LLGO2_WAIT_CHAN_SEND);
        cur = __llgo2_cur_g();
        cur->send_src = NULL;
        if (cur->handoff_done) {
            cur->handoff_done = 0;
            return;
        }
        // Woken by close(ch) without handoff: loop back to observe ch->closed and panic.
    }
}

// Native M:N stackful blocking channel recv (`<-ch` / `v, ok := <-ch`): zero heap allocation.
void __llgo2_chan_recv_blocking(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        llgo2_coro* cur = tls_cur_coro;
        if (cur && cur->bubble) synctest_coro_mark_durable(cur);
        llgo2_gopark_unlock(NULL, LLGO2_WAIT_CHAN_RECV);
        return;
    }
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: receive on channel created in another bubble");
    }
    for (;;) {
        chan_lock(ch);
        if (ch->has_handoff) {
            if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
                llgo2_chan_copy(out_val_ptr, ch->handoff_buf, ch->elem_size, ch->elem_has_ptr);
            }
            if (ch->elem_has_ptr && ch->elem_size > 0 && ch->handoff_buf) {
                memset(ch->handoff_buf, 0, (size_t)ch->elem_size);
            }
            if (out_ok_ptr) *out_ok_ptr = true;
            __atomic_store_n(&ch->has_handoff, false, __ATOMIC_RELEASE);
            chan_unlock(ch);
            return;
        }
        if (ch->cap > 0 && ch->count > 0) {
            uint8_t* slot = ch->buf ? (ch->buf + (size_t)(ch->head * ch->elem_size)) : NULL;
            if (ch->elem_size > 0 && out_val_ptr && slot) {
                llgo2_chan_copy(out_val_ptr, slot, ch->elem_size, ch->elem_has_ptr);
            }
            if (ch->elem_has_ptr && ch->elem_size > 0 && slot) {
                memset(slot, 0, (size_t)ch->elem_size);
            }
            if (out_ok_ptr) *out_ok_ptr = true;
            ch->head = (ch->head + 1) % ch->cap;
            int64_t new_cnt = ch->count - 1;
            llgo2_coro* wake_sender = NULL;
            if (ch->sendq_head != NULL) {
                wake_sender = wq_pop(&ch->sendq_head, &ch->sendq_tail);
                if (ch->elem_size > 0 && ch->buf && wake_sender->send_src) {
                    llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), wake_sender->send_src, ch->elem_size, ch->elem_has_ptr);
                }
                ch->tail = (ch->tail + 1) % ch->cap;
                new_cnt++;
                wake_sender->handoff_done = 1;
            }
            __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
            chan_unlock(ch);
            if (wake_sender) {
                coro_wake(wake_sender);
            } else {
                select_wake_ch_if_needed(ch);
            }
            return;
        }
        if (ch->sendq_head != NULL) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            if (ch->elem_size > 0 && out_val_ptr && s->send_src) {
                llgo2_chan_copy(out_val_ptr, s->send_src, ch->elem_size, ch->elem_has_ptr);
            }
            if (out_ok_ptr) *out_ok_ptr = true;
            s->handoff_done = 1;
            chan_unlock(ch);
            coro_wake(s);
            return;
        }
        if (ch->closed) {
            if (ch->elem_size > 0 && out_val_ptr) {
                memset(out_val_ptr, 0, (size_t)ch->elem_size);
            }
            if (out_ok_ptr) *out_ok_ptr = false;
            chan_unlock(ch);
            return;
        }
        llgo2_coro* cur = tls_cur_coro;
        cur->recv_dst = out_val_ptr;
        cur->recv_ok = out_ok_ptr;
        cur->handoff_done = 0;
        cur->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_CHAN_RECV, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == cur->bubble, 0)) {
            synctest_coro_mark_durable(cur);
        }
        wq_push(&ch->recvq_head, &ch->recvq_tail, cur);
        llgo2_gopark_unlock_chan(&ch->mu, ch, LLGO2_WAIT_CHAN_RECV);
        cur = __llgo2_cur_g();
        cur->recv_dst = NULL;
        cur->recv_ok = NULL;
        if (cur->handoff_done) {
            cur->handoff_done = 0;
            return;
        }
    }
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

bool __llgo2_chan_try_send(void* chp, void* val_ptr) {
    if (tls_cur_coro && tls_cur_coro->handoff_done) {
        tls_cur_coro->handoff_done = 0;
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        if (tls_cur_coro && tls_cur_coro->bubble) synctest_coro_mark_durable(tls_cur_coro);
        return false;
    }
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: send on channel created in another bubble");
    }
    chan_lock(ch);
    if (ch->closed) {
        chan_unlock(ch);
        panic_throw_cstr("send on closed channel");
    }
    if (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (ch->elem_size > 0 && r->recv_dst && val_ptr) {
            llgo2_chan_copy(r->recv_dst, val_ptr, ch->elem_size, ch->elem_has_ptr);
        }
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        chan_unlock(ch);
        coro_wake(r);
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        if (ch->elem_size > 0 && ch->buf && val_ptr) {
            llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, ch->elem_size, ch->elem_has_ptr);
        }
        ch->tail = (ch->tail + 1) % ch->cap;
        __atomic_store_n(&ch->count, ch->count + 1, __ATOMIC_RELEASE);
        chan_unlock(ch);
        select_wake_ch_if_needed(ch);
        return true;
    }
    if (tls_cur_coro) {
        tls_cur_coro->send_src = val_ptr;
        tls_cur_coro->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&tls_cur_coro->wait_reason, LLGO2_WAIT_CHAN_SEND, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == tls_cur_coro->bubble, 0)) {
            synctest_coro_mark_durable(tls_cur_coro);
        }
        wq_push(&ch->sendq_head, &ch->sendq_tail, tls_cur_coro);
    }
    chan_unlock(ch);
    select_wake_ch_if_needed(ch);
    return false;
}

bool __llgo2_chan_try_recv(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    if (tls_cur_coro && tls_cur_coro->handoff_done) {
        tls_cur_coro->handoff_done = 0;
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        if (tls_cur_coro && tls_cur_coro->bubble) synctest_coro_mark_durable(tls_cur_coro);
        return false;
    }
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: receive on channel created in another bubble");
    }
    chan_lock(ch);
    if (ch->has_handoff) {
        if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
            llgo2_chan_copy(out_val_ptr, ch->handoff_buf, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && ch->handoff_buf) {
            memset(ch->handoff_buf, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        __atomic_store_n(&ch->has_handoff, false, __ATOMIC_RELEASE);
        chan_unlock(ch);
        return true;
    }
    if (ch->cap > 0 && ch->count > 0) {
        uint8_t* slot = ch->buf ? (ch->buf + (size_t)(ch->head * ch->elem_size)) : NULL;
        if (ch->elem_size > 0 && out_val_ptr && slot) {
            llgo2_chan_copy(out_val_ptr, slot, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && slot) {
            memset(slot, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        int64_t new_cnt = ch->count - 1;
        llgo2_coro* wake_sender = NULL;
        if (ch->sendq_head != NULL) {
            wake_sender = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            if (ch->elem_size > 0 && ch->buf && wake_sender->send_src) {
                llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), wake_sender->send_src, ch->elem_size, ch->elem_has_ptr);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            new_cnt++;
            wake_sender->handoff_done = 1;
        }
        __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
        chan_unlock(ch);
        if (wake_sender) {
            coro_wake(wake_sender);
        } else {
            select_wake_ch_if_needed(ch);
        }
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        if (ch->elem_size > 0 && out_val_ptr && s->send_src) {
            llgo2_chan_copy(out_val_ptr, s->send_src, ch->elem_size, ch->elem_has_ptr);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        chan_unlock(ch);
        coro_wake(s);
        return true;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val_ptr) {
            memset(out_val_ptr, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = false;
        chan_unlock(ch);
        return true;
    }
    if (tls_cur_coro) {
        tls_cur_coro->recv_dst = out_val_ptr;
        tls_cur_coro->recv_ok = out_ok_ptr;
        tls_cur_coro->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&tls_cur_coro->wait_reason, LLGO2_WAIT_CHAN_RECV, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == tls_cur_coro->bubble, 0)) {
            synctest_coro_mark_durable(tls_cur_coro);
        }
        wq_push(&ch->recvq_head, &ch->recvq_tail, tls_cur_coro);
    }
    chan_unlock(ch);
    select_wake_ch_if_needed(ch);
    return false;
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
    __atomic_store_n(&ch->closed, true, __ATOMIC_RELEASE);
    // Detach entire recvq and sendq in O(1) under ch->mu, then wake waiters in batch!
    llgo2_coro* waiters = ch->recvq_head;
    ch->recvq_tail = NULL;
    __atomic_store_n(&ch->recvq_head, (llgo2_coro*)NULL, __ATOMIC_RELEASE);
    for (llgo2_coro* r = waiters; r != NULL; r = r->next) {
        if (ch->elem_size > 0 && r->recv_dst) {
            memset(r->recv_dst, 0, (size_t)ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = false;
        r->handoff_done = 1;
    }
    llgo2_coro* senders = ch->sendq_head;
    ch->sendq_tail = NULL;
    __atomic_store_n(&ch->sendq_head, (llgo2_coro*)NULL, __ATOMIC_RELEASE);
    chan_unlock(ch);

    while (waiters) {
        llgo2_coro* next = waiters->next;
        waiters->next = NULL;
        coro_wake(waiters);
        waiters = next;
    }
    while (senders) {
        llgo2_coro* next = senders->next;
        senders->next = NULL;
        coro_wake(senders);
        senders = next;
    }
    select_wake_ch_if_needed(ch);
}

// Non-blocking channel try-send/try-recv for Go `select` (never parks tls_cur_coro).
bool __llgo2_chan_try_send_nb(void* chp, void* val_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: send on channel created in another bubble");
    }
    void* self_tag = tls_cur_coro ? (void*)tls_cur_coro : (void*)(uintptr_t)1;
    // Lock-free fast path for non-blocking send in select (matches Go runtime/chan.go).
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
    chan_lock(ch);
    if (ch->closed) {
        chan_unlock(ch);
        panic_throw_cstr("send on closed channel");
    }
    if (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (ch->elem_size > 0 && r->recv_dst && val_ptr) {
            llgo2_chan_copy(r->recv_dst, val_ptr, ch->elem_size, ch->elem_has_ptr);
        }
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        chan_unlock(ch);
        coro_wake(r);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        if (ch->elem_size > 0 && ch->buf && val_ptr) {
            llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, ch->elem_size, ch->elem_has_ptr);
        }
        ch->tail = (ch->tail + 1) % ch->cap;
        __atomic_store_n(&ch->count, ch->count + 1, __ATOMIC_RELEASE);
        chan_unlock(ch);
        select_wake_ch_if_needed(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    if (ch->cap == 0 && ch->select_recv_tag != NULL && ch->select_recv_tag != self_tag && !ch->has_handoff) {
        if (ch->elem_size > 0) {
            if (!ch->handoff_buf) {
                uint8_t* hb = ch->elem_has_ptr
                    ? (uint8_t*)__llgo2_alloc_gc(ch->elem_size, ch->elem_size, ~0ULL)
                    : (uint8_t*)__llgo2_alloc(ch->elem_size);
                llgo2_wb_ptr((void**)&ch->handoff_buf, hb);
                ch->handoff_buf = hb;
            }
            if (val_ptr) {
                llgo2_chan_copy(ch->handoff_buf, val_ptr, ch->elem_size, ch->elem_has_ptr);
            }
        }
        __atomic_store_n(&ch->has_handoff, true, __ATOMIC_RELEASE);
        __atomic_store_n(&ch->select_recv_tag, (void*)NULL, __ATOMIC_RELEASE);
        chan_unlock(ch);
        select_wake_ch_if_needed(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    chan_unlock(ch);
    select_record_watch(tls_cur_coro, ch, 1);
    return false;
}

bool __llgo2_chan_try_recv_nb(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    if (__builtin_expect(ch->bubble != NULL && ch->bubble != tls_cur_bubble, 0)) {
        panic_throw_cstr("synctest: receive on channel created in another bubble");
    }
    void* self_tag = tls_cur_coro ? (void*)tls_cur_coro : (void*)(uintptr_t)1;
    // Lock-free fast path for non-blocking recv in select (matches Go runtime/chan.go):
    // eliminates ch->mu lock & cacheline contention across 32+ workers polling shared
    // stop / ctx.Done() / io.Pipe p.done channels.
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
            if (tag == self_tag || tag == LLGO2_SELECT_RECV_MULTI) {
                select_record_watch(tls_cur_coro, ch, 0);
                return false;
            }
        }
    }
    chan_lock(ch);
    if (ch->has_handoff) {
        if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
            llgo2_chan_copy(out_val_ptr, ch->handoff_buf, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && ch->handoff_buf) {
            memset(ch->handoff_buf, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        __atomic_store_n(&ch->has_handoff, false, __ATOMIC_RELEASE);
        chan_unlock(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    if (ch->cap > 0 && ch->count > 0) {
        uint8_t* slot = ch->buf ? (ch->buf + (size_t)(ch->head * ch->elem_size)) : NULL;
        if (ch->elem_size > 0 && out_val_ptr && slot) {
            llgo2_chan_copy(out_val_ptr, slot, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && slot) {
            memset(slot, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        int64_t new_cnt = ch->count - 1;
        llgo2_coro* wake_sender = NULL;
        if (ch->sendq_head != NULL) {
            wake_sender = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            if (ch->elem_size > 0 && ch->buf && wake_sender->send_src) {
                llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), wake_sender->send_src, ch->elem_size, ch->elem_has_ptr);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            new_cnt++;
            wake_sender->handoff_done = 1;
        }
        __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
        chan_unlock(ch);
        if (wake_sender) {
            coro_wake(wake_sender);
        } else {
            select_wake_ch_if_needed(ch);
        }
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        if (ch->elem_size > 0 && out_val_ptr && s->send_src) {
            llgo2_chan_copy(out_val_ptr, s->send_src, ch->elem_size, ch->elem_has_ptr);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        chan_unlock(ch);
        coro_wake(s);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val_ptr) {
            memset(out_val_ptr, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = false;
        __atomic_store_n(&ch->select_recv_tag, (void*)NULL, __ATOMIC_RELEASE);
        chan_unlock(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        return true;
    }
    bool notify_sel = false;
    if (ch->cap == 0) {
        void* prev_tag = ch->select_recv_tag;
        void* new_tag = (prev_tag == NULL || prev_tag == self_tag) ? self_tag : LLGO2_SELECT_RECV_MULTI;
        if (new_tag != prev_tag) {
            __atomic_store_n(&ch->select_recv_tag, new_tag, __ATOMIC_RELEASE);
        }
        notify_sel = true;
    }
    chan_unlock(ch);
    if (notify_sel) {
        select_wake_ch_senders_if_needed(ch);
    }
    select_record_watch(tls_cur_coro, ch, 0);
    return false;
}

// Pure non-blocking channel try-recv for reflect.Value.TryRecv (never sets select_recv_tag).
bool __llgo2_chan_try_recv_poll(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    chan_lock(ch);
    if (ch->has_handoff) {
        if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
            llgo2_chan_copy(out_val_ptr, ch->handoff_buf, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && ch->handoff_buf) {
            memset(ch->handoff_buf, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        __atomic_store_n(&ch->has_handoff, false, __ATOMIC_RELEASE);
        chan_unlock(ch);
        return true;
    }
    if (ch->cap > 0 && ch->count > 0) {
        uint8_t* slot = ch->buf ? (ch->buf + (size_t)(ch->head * ch->elem_size)) : NULL;
        if (ch->elem_size > 0 && out_val_ptr && slot) {
            llgo2_chan_copy(out_val_ptr, slot, ch->elem_size, ch->elem_has_ptr);
        }
        if (ch->elem_has_ptr && ch->elem_size > 0 && slot) {
            memset(slot, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        int64_t new_cnt = ch->count - 1;
        llgo2_coro* wake_sender = NULL;
        if (ch->sendq_head != NULL) {
            wake_sender = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            if (ch->elem_size > 0 && ch->buf && wake_sender->send_src) {
                llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), wake_sender->send_src, ch->elem_size, ch->elem_has_ptr);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            new_cnt++;
            wake_sender->handoff_done = 1;
        }
        __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
        chan_unlock(ch);
        if (wake_sender) {
            coro_wake(wake_sender);
        } else {
            select_wake_ch_if_needed(ch);
        }
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        if (ch->elem_size > 0 && out_val_ptr && s->send_src) {
            llgo2_chan_copy(out_val_ptr, s->send_src, ch->elem_size, ch->elem_has_ptr);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        chan_unlock(ch);
        coro_wake(s);
        return true;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val_ptr) {
            memset(out_val_ptr, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = false;
        chan_unlock(ch);
        return true;
    }
    chan_unlock(ch);
    return false;
}

