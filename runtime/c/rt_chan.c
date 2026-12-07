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
    ch->bubble = tls_cur_bubble;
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
    if (__builtin_expect(g_multi_core || atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u, 1)) {
        llgo2_fast_lock(&ch->mu);
    }
}

static inline void chan_unlock(llgo2_chan* ch) {
    if (__builtin_expect(g_multi_core || atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u, 1)) {
        llgo2_fast_unlock(&ch->mu);
    }
}

static inline llgo2_coro* chan_deliver_to_recv_sudog(llgo2_chan* ch, llgo2_sudog* r, const void* val_ptr) {
    if (ch->elem_size > 0 && r->elem && val_ptr) {
        llgo2_chan_copy(r->elem, val_ptr, ch->elem_size, ch->elem_has_ptr);
    }
    if (r->recv_ok) *r->recv_ok = true;
    if (r->select_winner) *r->select_winner = r->case_idx;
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
    if (s->select_winner) *s->select_winner = s->case_idx;
    s->handoff_done = 1;
    llgo2_coro* sg = s->g;
    if (sg && s == &sg->inline_sg) sg->handoff_done = 1;
    return sg;
}

static inline llgo2_coro* chan_buf_push_from_send_sudog(llgo2_chan* ch, llgo2_sudog* s) {
    if (ch->elem_size > 0 && ch->buf && s->elem) {
        llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), s->elem, ch->elem_size, ch->elem_has_ptr);
    }
    ch->tail = (ch->tail + 1) % ch->cap;
    if (s->select_winner) *s->select_winner = s->case_idx;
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

// Native M:N stackful blocking channel send (`ch <- val`): zero heap allocation,
// direct sudog handoff into waiting receiver (or selectgo), race-free park holding ch->mu.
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
        llgo2_sudog* r = sudog_pop_valid(&ch->recvq_head, &ch->recvq_tail);
        if (r != NULL) {
            llgo2_coro* rg = chan_deliver_to_recv_sudog(ch, r, val_ptr);
            chan_unlock(ch);
            coro_wake(rg);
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
            if (ch->closed) {
                chan_unlock(ch);
                panic_throw_cstr("send on closed channel");
            }
            r = sudog_pop_valid(&ch->recvq_head, &ch->recvq_tail);
            if (r != NULL) {
                llgo2_coro* rg2 = chan_deliver_to_recv_sudog(ch, r, val_ptr);
                chan_unlock(ch);
                coro_wake(rg2);
                return;
            }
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
        // Slow path: enqueue stack sudog on ch->sendq and atomically park while holding ch->mu.
        llgo2_coro* cur = tls_cur_coro;
        llgo2_sudog sg;
        sg.g = cur;
        sg.ch = ch;
        sg.shard = NULL;
        sg.elem = val_ptr;
        sg.recv_ok = NULL;
        sg.prev = NULL;
        sg.next = NULL;
        sg.select_done = NULL;
        sg.select_winner = NULL;
        sg.case_idx = 0;
        sg.is_send = 1;
        sg.in_queue = 0;
        sg.handoff_done = 0;
        sg.is_closed_wake = 0;
        cur->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_CHAN_SEND, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == cur->bubble, 0)) {
            synctest_coro_mark_durable(cur);
        }
        sudog_push(&ch->sendq_head, &ch->sendq_tail, &sg);
        llgo2_gopark_unlock_chan(&ch->mu, ch, LLGO2_WAIT_CHAN_SEND);
        if (sg.handoff_done) {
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
        if (__builtin_expect(ch->has_handoff, 0)) {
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
            llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
            if (s != NULL) {
                wake_sender = chan_buf_push_from_send_sudog(ch, s);
                new_cnt++;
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
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (s != NULL) {
            llgo2_coro* sg = chan_take_from_send_sudog(ch, s, out_val_ptr, out_ok_ptr);
            chan_unlock(ch);
            coro_wake(sg);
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
        llgo2_sudog sg;
        sg.g = cur;
        sg.ch = ch;
        sg.shard = NULL;
        sg.elem = out_val_ptr;
        sg.recv_ok = out_ok_ptr;
        sg.prev = NULL;
        sg.next = NULL;
        sg.select_done = NULL;
        sg.select_winner = NULL;
        sg.case_idx = 0;
        sg.is_send = 0;
        sg.in_queue = 0;
        sg.handoff_done = 0;
        sg.is_closed_wake = 0;
        cur->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_CHAN_RECV, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == cur->bubble, 0)) {
            synctest_coro_mark_durable(cur);
        }
        sudog_push(&ch->recvq_head, &ch->recvq_tail, &sg);
        llgo2_gopark_unlock_chan(&ch->mu, ch, LLGO2_WAIT_CHAN_RECV);
        if (sg.handoff_done) {
            return;
        }
    }
}

// Helper for trying a single select case while holding ch->mu.
// Returns: 1 = completed (peer_to_wake optionally set), 0 = not ready, -1 = send on closed (panic after unlock).
static __attribute__((noinline)) int select_try_case_locked(
    llgo2_chan* ch, const llgo2_select_case* sc, void* self_tag,
    llgo2_coro** peer_to_wake, bool* notify_legacy_sel) {
    *peer_to_wake = NULL;
    *notify_legacy_sel = false;
    if (sc->is_send) {
        if (ch->closed) return -1;
        llgo2_sudog* r = sudog_pop_valid(&ch->recvq_head, &ch->recvq_tail);
        if (r != NULL) {
            *peer_to_wake = chan_deliver_to_recv_sudog(ch, r, sc->elem);
            return 1;
        }
        if (ch->cap > 0 && ch->count < ch->cap) {
            if (ch->elem_size > 0 && ch->buf && sc->elem) {
                llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), sc->elem, ch->elem_size, ch->elem_has_ptr);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            __atomic_store_n(&ch->count, ch->count + 1, __ATOMIC_RELEASE);
            *notify_legacy_sel = true;
            return 1;
        }
        if (__builtin_expect(ch->cap == 0 && ch->select_recv_tag != NULL &&
                             ch->select_recv_tag != self_tag && !ch->has_handoff, 0)) {
            if (ch->elem_size > 0) {
                uint8_t* hb = __atomic_load_n(&ch->handoff_buf, __ATOMIC_ACQUIRE);
                if (!hb) return -2; // Needs unlocked handoff_buf allocation
                if (sc->elem) {
                    llgo2_chan_copy(hb, sc->elem, ch->elem_size, ch->elem_has_ptr);
                }
            }
            __atomic_store_n(&ch->has_handoff, true, __ATOMIC_RELEASE);
            __atomic_store_n(&ch->select_recv_tag, (void*)NULL, __ATOMIC_RELEASE);
            *notify_legacy_sel = true;
            return 1;
        }
        return 0;
    } else {
        if (__builtin_expect(ch->has_handoff, 0)) {
            if (ch->elem_size > 0 && sc->elem && ch->handoff_buf) {
                llgo2_chan_copy(sc->elem, ch->handoff_buf, ch->elem_size, ch->elem_has_ptr);
            }
            if (ch->elem_has_ptr && ch->elem_size > 0 && ch->handoff_buf) {
                memset(ch->handoff_buf, 0, (size_t)ch->elem_size);
            }
            if (sc->recv_ok) *sc->recv_ok = true;
            __atomic_store_n(&ch->has_handoff, false, __ATOMIC_RELEASE);
            return 1;
        }
        if (ch->cap > 0 && ch->count > 0) {
            uint8_t* slot = ch->buf ? (ch->buf + (size_t)(ch->head * ch->elem_size)) : NULL;
            if (ch->elem_size > 0 && sc->elem && slot) {
                llgo2_chan_copy(sc->elem, slot, ch->elem_size, ch->elem_has_ptr);
            }
            if (ch->elem_has_ptr && ch->elem_size > 0 && slot) {
                memset(slot, 0, (size_t)ch->elem_size);
            }
            if (sc->recv_ok) *sc->recv_ok = true;
            ch->head = (ch->head + 1) % ch->cap;
            int64_t new_cnt = ch->count - 1;
            llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
            if (s != NULL) {
                *peer_to_wake = chan_buf_push_from_send_sudog(ch, s);
                new_cnt++;
            } else {
                *notify_legacy_sel = true;
            }
            __atomic_store_n(&ch->count, new_cnt, __ATOMIC_RELEASE);
            return 1;
        }
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (s != NULL) {
            *peer_to_wake = chan_take_from_send_sudog(ch, s, sc->elem, sc->recv_ok);
            return 1;
        }
        if (ch->closed) {
            if (ch->elem_size > 0 && sc->elem) {
                memset(sc->elem, 0, (size_t)ch->elem_size);
            }
            if (sc->recv_ok) *sc->recv_ok = false;
            return 1;
        }
        return 0;
    }
}

// 1-Phase Direct-Handoff `selectgo` (exact Go runtime/select.go semantics):
//   - Lock-free single-channel fast path (zero extra locks on uncontested ready cases)
//   - Address-sorted deadlock-free sellock across distinct channels
//   - Stack-allocated llgo2_sudog nodes pushed directly onto ch->sendq/ch->recvq
//   - Direct peer-to-peer copy into winner's stack elem (0 handoff_buf, 0 2nd poll!)
int64_t __llgo2_selectgo(llgo2_select_case* cases, int64_t ncases, bool has_default) {
    if (ncases <= 0) {
        if (has_default) return -1;
        llgo2_coro* cur = tls_cur_coro;
        if (cur && cur->bubble) synctest_coro_mark_durable(cur);
        llgo2_gopark_unlock(NULL, LLGO2_WAIT_SELECT);
        return -1;
    }
    if (ncases == 1 && !has_default) {
        if (cases[0].is_send) {
            __llgo2_chan_send_blocking(cases[0].ch, cases[0].elem);
        } else {
            __llgo2_chan_recv_blocking(cases[0].ch, cases[0].elem, cases[0].recv_ok);
        }
        return 0;
    }

    llgo2_coro* cur = tls_cur_coro;
    void* self_tag = cur ? (void*)cur : (void*)(uintptr_t)1;

    // Validate synctest bubbles upfront.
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

    // Pseudo-random poll order (Go spec fairness when multiple cases are ready).
    uint64_t* rs = __llgo2_tls_rand_state();
    uint64_t rx = *rs;
    if (__builtin_expect(rx == 0ULL, 0)) {
        rx = ((uint64_t)(uintptr_t)&cases ^ 0x9e3779b97f4a7c15ULL) | 1ULL;
    }
    rx ^= rx << 13;
    rx ^= rx >> 7;
    rx ^= rx << 17;
    *rs = rx;
    int64_t start = (ncases == 2) ? (int64_t)(rx & 1ULL) : (int64_t)(rx % (uint64_t)ncases);

    // Pass 1: Lock-free probe -> single-channel fast path (never locks unrelated channels like p.done!).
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
    // Multi-waiter zero-sized cancel/stop channels (e.g. `stop` / `ctx.Done()`) lazily promote
    // to 16 cache-line-aligned per-P recvq shards so 32+ workers NEVER contend on one ch->mu!
    llgo2_m_state* my_m = __llgo2_tls_m_state;
    llgo2_p* my_p = my_m ? atomic_load_explicit(&my_m->cur_p, memory_order_relaxed) : NULL;
    uint32_t pid_shard = my_p ? ((uint32_t)my_p->id & (LLGO2_SELECT_SHARDS - 1u)) : 0u;
    bool allow_sharded = true;

retry_lock_pass: ;
    llgo2_sudog_shard* case_shard[LLGO2_SELECT_MAX_CASES];
    llgo2_fast_mutex* lock_mus[LLGO2_SELECT_MAX_CASES];
    uint8_t nmus = 0;
    bool any_ch = false;

    for (int64_t i = 0; i < ncases; i++) {
        case_shard[i] = NULL;
        llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
        if (!ch) continue;
        any_ch = true;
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
                    __atomic_load_n(&ch->recvq_head, __ATOMIC_ACQUIRE) != NULL) {
                    llgo2_sudog_shard* ns = (llgo2_sudog_shard*)__llgo2_alloc(
                        (int64_t)(LLGO2_SELECT_SHARDS * sizeof(llgo2_sudog_shard)));
                    if (ns) {
                        llgo2_wb_ptr((void**)&ch->recvq_shards, ns);
                        llgo2_sudog_shard* exp = NULL;
                        if (__atomic_compare_exchange_n(&ch->recvq_shards, &exp, ns, false,
                                __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
                            shards = ns;
                        } else {
                            shards = exp;
                        }
                    }
                }
                if (shards != NULL) {
                    case_shard[i] = &shards[pid_shard];
                    mu = &case_shard[i]->mu;
                }
            }
        }
        // Insertion sort + dedup lock_mus by ascending address (deadlock-free across ch->mu & shard->mu!).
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

    if (!any_ch) {
        if (cur && cur->bubble) synctest_coro_mark_durable(cur);
        llgo2_gopark_unlock(NULL, LLGO2_WAIT_SELECT);
        return -1;
    }

    bool use_locks = g_multi_core || atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u;
    if (use_locks) {
        for (uint8_t i = 0; i < nmus; i++) {
            llgo2_fast_lock(lock_mus[i]);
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
                if (use_locks) {
                    for (int j = (int)nmus - 1; j >= 0; j--) llgo2_fast_unlock(lock_mus[j]);
                }
                if (cases[idx].recv_ok) *cases[idx].recv_ok = false;
                return idx;
            }
            if (__builtin_expect(__atomic_load_n(&ch->sendq_head, __ATOMIC_ACQUIRE) != NULL, 0)) {
                if (use_locks) {
                    for (int j = (int)nmus - 1; j >= 0; j--) llgo2_fast_unlock(lock_mus[j]);
                }
                allow_sharded = false;
                goto retry_lock_pass;
            }
            continue;
        }
        llgo2_coro* peer = NULL;
        bool notify_sel = false;
        int rc = select_try_case_locked(ch, &cases[idx], self_tag, &peer, &notify_sel);
        if (rc == -2) {
            if (use_locks) {
                for (int j = (int)nmus - 1; j >= 0; j--) llgo2_fast_unlock(lock_mus[j]);
            }
            chan_ensure_handoff_buf_unlocked(ch);
            goto retry_lock_pass;
        }
        if (rc != 0) {
            if (use_locks) {
                for (int j = (int)nmus - 1; j >= 0; j--) llgo2_fast_unlock(lock_mus[j]);
            }
            if (rc == -1) {
                panic_throw_cstr("send on closed channel");
            }
            if (peer) coro_wake(peer);
            else if (notify_sel) select_wake_ch_if_needed(ch);
            return idx;
        }
    }

    // Also handle rare send on a sharded zero-sized channel where a receiver is waiting on a shard.
    for (int64_t k = 0; k < ncases; k++) {
        int64_t idx = start + k;
        if (idx >= ncases) idx -= ncases;
        if (!cases[idx].is_send) continue;
        llgo2_chan* ch = (llgo2_chan*)cases[idx].ch;
        if (ch && ch->cap == 0 && ch->elem_size == 0 &&
            __atomic_load_n(&ch->recvq_shards, __ATOMIC_ACQUIRE) != NULL) {
            if (use_locks) {
                for (int j = (int)nmus - 1; j >= 0; j--) llgo2_fast_unlock(lock_mus[j]);
            }
            llgo2_coro* rg = chan_pop_sharded_recv(ch);
            if (rg != NULL) {
                coro_wake(rg);
                return idx;
            }
            allow_sharded = false;
            goto retry_lock_pass;
        }
    }

    // Pass 3: Enqueue stack llgo2_sudog nodes directly onto each channel (or per-P shard)!
    llgo2_sudog sgs[LLGO2_SELECT_MAX_CASES];
    int64_t winner = -1;
    atomic_store_explicit(&cur->select_done, 0u, memory_order_relaxed);
    cur->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
    for (int64_t i = 0; i < ncases; i++) {
        llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
        sgs[i].in_queue = 0;
        sgs[i].handoff_done = 0;
        sgs[i].is_closed_wake = 0;
        sgs[i].shard = NULL;
        if (!ch) continue;
        sgs[i].g = cur;
        sgs[i].ch = ch;
        sgs[i].elem = cases[i].elem;
        sgs[i].recv_ok = cases[i].recv_ok;
        sgs[i].prev = NULL;
        sgs[i].next = NULL;
        sgs[i].select_done = &cur->select_done;
        sgs[i].select_winner = &winner;
        sgs[i].case_idx = i;
        sgs[i].is_send = (uint8_t)cases[i].is_send;
        if (case_shard[i] != NULL) {
            sgs[i].shard = case_shard[i];
            sudog_push(&case_shard[i]->head, &case_shard[i]->tail, &sgs[i]);
        } else if (cases[i].is_send) {
            sudog_push(&ch->sendq_head, &ch->sendq_tail, &sgs[i]);
        } else {
            sudog_push(&ch->recvq_head, &ch->recvq_tail, &sgs[i]);
        }
    }

    if (__builtin_expect(cur->bubble != NULL, 0)) {
        bool all_bubbled = true;
        for (int64_t i = 0; i < ncases; i++) {
            llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
            if (ch != NULL && ch->bubble != cur->bubble) {
                all_bubbled = false;
                break;
            }
        }
        if (all_bubbled) synctest_coro_mark_durable(cur);
    }

    llgo2_gopark_unlock_multi(use_locks ? lock_mus : NULL, use_locks ? nmus : 0, LLGO2_WAIT_SELECT);

    // Pass 4: Woken up! Payload is ALREADY delivered to cases[winner].elem.
    // Unlink any remaining losing sudogs (sharded cases lock ONLY their per-P shard!).
    for (int64_t i = 0; i < ncases; i++) {
        llgo2_chan* ch = (llgo2_chan*)cases[i].ch;
        if (!ch) continue;
        if (i == winner && !__atomic_load_n(&sgs[i].in_queue, __ATOMIC_ACQUIRE)) {
            continue;
        }
        if (sgs[i].shard != NULL) {
            llgo2_sudog_shard* sh = sgs[i].shard;
            if (use_locks) llgo2_fast_lock(&sh->mu);
            if (sgs[i].in_queue) {
                sudog_unlink(&sh->head, &sh->tail, &sgs[i]);
            }
            if (use_locks) llgo2_fast_unlock(&sh->mu);
        } else {
            chan_lock(ch);
            if (sgs[i].in_queue) {
                if (sgs[i].is_send) {
                    sudog_unlink(&ch->sendq_head, &ch->sendq_tail, &sgs[i]);
                } else {
                    sudog_unlink(&ch->recvq_head, &ch->recvq_tail, &sgs[i]);
                }
            }
            chan_unlock(ch);
        }
    }

    if (winner >= 0 && winner < ncases && sgs[winner].is_closed_wake) {
        panic_throw_cstr("send on closed channel");
    }
    return winner;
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

LLGO2_COLD_SIZE bool __llgo2_chan_try_send(void* chp, void* val_ptr) {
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
    llgo2_sudog* r = sudog_pop_valid(&ch->recvq_head, &ch->recvq_tail);
    if (r != NULL) {
        llgo2_coro* rg = chan_deliver_to_recv_sudog(ch, r, val_ptr);
        chan_unlock(ch);
        coro_wake(rg);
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
        llgo2_sudog* sg = &tls_cur_coro->inline_sg;
        sg->g = tls_cur_coro;
        sg->ch = ch;
        sg->elem = val_ptr;
        sg->recv_ok = NULL;
        sg->select_done = NULL;
        sg->select_winner = NULL;
        sg->case_idx = 0;
        sg->is_send = 1;
        sg->handoff_done = 0;
        sg->is_closed_wake = 0;
        tls_cur_coro->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&tls_cur_coro->wait_reason, LLGO2_WAIT_CHAN_SEND, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == tls_cur_coro->bubble, 0)) {
            synctest_coro_mark_durable(tls_cur_coro);
        }
        sudog_push(&ch->sendq_head, &ch->sendq_tail, sg);
    }
    chan_unlock(ch);
    select_wake_ch_if_needed(ch);
    return false;
}

LLGO2_COLD_SIZE bool __llgo2_chan_try_recv(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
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
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (s != NULL) {
            wake_sender = chan_buf_push_from_send_sudog(ch, s);
            new_cnt++;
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
    llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
    if (s != NULL) {
        llgo2_coro* sg = chan_take_from_send_sudog(ch, s, out_val_ptr, out_ok_ptr);
        chan_unlock(ch);
        coro_wake(sg);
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
        llgo2_sudog* sg = &tls_cur_coro->inline_sg;
        sg->g = tls_cur_coro;
        sg->ch = ch;
        sg->elem = out_val_ptr;
        sg->recv_ok = out_ok_ptr;
        sg->select_done = NULL;
        sg->select_winner = NULL;
        sg->case_idx = 0;
        sg->is_send = 0;
        sg->handoff_done = 0;
        sg->is_closed_wake = 0;
        tls_cur_coro->wait_pc = llgo2_strip_pac((uintptr_t)__builtin_return_address(0));
        atomic_store_explicit(&tls_cur_coro->wait_reason, LLGO2_WAIT_CHAN_RECV, memory_order_release);
        if (__builtin_expect(ch->bubble != NULL && ch->bubble == tls_cur_coro->bubble, 0)) {
            synctest_coro_mark_durable(tls_cur_coro);
        }
        sudog_push(&ch->recvq_head, &ch->recvq_tail, sg);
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
    __atomic_store_n(&ch->closed, true, __ATOMIC_SEQ_CST);

    // Drain all recvq & sendq sudogs in batches while holding ch->mu (never dereference
    // stack sudogs after unlocking ch->mu!).
    llgo2_coro* to_wake[64];
    for (;;) {
        int nw = 0;
        while (nw < 64) {
            llgo2_sudog* r = sudog_pop_valid(&ch->recvq_head, &ch->recvq_tail);
            if (!r) break;
            if (ch->elem_size > 0 && r->elem) {
                memset(r->elem, 0, (size_t)ch->elem_size);
            }
            if (r->recv_ok) *r->recv_ok = false;
            if (r->select_winner) *r->select_winner = r->case_idx;
            r->handoff_done = 1;
            llgo2_coro* rg = r->g;
            if (rg && r == &rg->inline_sg) rg->handoff_done = 1;
            if (rg) to_wake[nw++] = rg;
        }
        while (nw < 64) {
            llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
            if (!s) break;
            s->is_closed_wake = 1;
            if (s->select_winner) *s->select_winner = s->case_idx;
            llgo2_coro* sg = s->g;
            if (sg) to_wake[nw++] = sg;
        }
        bool more = (ch->recvq_head != NULL || ch->sendq_head != NULL);
        chan_unlock(ch);
        for (int i = 0; i < nw; i++) {
            coro_wake(to_wake[i]);
        }
        if (!more) break;
        chan_lock(ch);
    }
    // Also drain any sharded recvq waiters on broadcast/cancel channels (zero nested locks!).
    llgo2_sudog_shard* rshards = __atomic_load_n(&ch->recvq_shards, __ATOMIC_ACQUIRE);
    if (rshards != NULL) {
        for (int si = 0; si < LLGO2_SELECT_SHARDS; si++) {
            for (;;) {
                int nw = 0;
                llgo2_fast_lock(&rshards[si].mu);
                while (nw < 64) {
                    llgo2_sudog* r = sudog_pop_valid(&rshards[si].head, &rshards[si].tail);
                    if (!r) break;
                    if (r->recv_ok) *r->recv_ok = false;
                    if (r->select_winner) *r->select_winner = r->case_idx;
                    r->handoff_done = 1;
                    llgo2_coro* rg = r->g;
                    if (rg && r == &rg->inline_sg) rg->handoff_done = 1;
                    if (rg) to_wake[nw++] = rg;
                }
                bool more = (rshards[si].head != NULL);
                llgo2_fast_unlock(&rshards[si].mu);
                for (int i = 0; i < nw; i++) {
                    coro_wake(to_wake[i]);
                }
                if (!more) break;
            }
        }
    }
    select_wake_ch_if_needed(ch);
}

#ifdef __clang__
#define LLGO2_CHAN_COLD __attribute__((cold, minsize))
#else
#define LLGO2_CHAN_COLD __attribute__((cold))
#endif

// Non-blocking channel try-send/try-recv for Go `select` with `default:` (or >16-case fallback).
LLGO2_CHAN_COLD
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
    if (ch->closed) {
        chan_unlock(ch);
        panic_throw_cstr("send on closed channel");
    }
    llgo2_sudog* r = sudog_pop_valid(&ch->recvq_head, &ch->recvq_tail);
    if (r != NULL) {
        llgo2_coro* rg = chan_deliver_to_recv_sudog(ch, r, val_ptr);
        chan_unlock(ch);
        coro_wake(rg);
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
            uint8_t* hb = __atomic_load_n(&ch->handoff_buf, __ATOMIC_ACQUIRE);
            if (!hb) {
                chan_unlock(ch);
                chan_ensure_handoff_buf_unlocked(ch);
                goto retry_send_nb;
            }
            if (val_ptr) {
                llgo2_chan_copy(hb, val_ptr, ch->elem_size, ch->elem_has_ptr);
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

LLGO2_CHAN_COLD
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
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (s != NULL) {
            wake_sender = chan_buf_push_from_send_sudog(ch, s);
            new_cnt++;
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
    llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
    if (s != NULL) {
        llgo2_coro* sg = chan_take_from_send_sudog(ch, s, out_val_ptr, out_ok_ptr);
        chan_unlock(ch);
        coro_wake(sg);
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
    if (ch->cap == 0 && atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) != 0u) {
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
LLGO2_CHAN_COLD
LLGO2_COLD_SIZE bool __llgo2_chan_try_recv_poll(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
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
        llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
        if (s != NULL) {
            wake_sender = chan_buf_push_from_send_sudog(ch, s);
            new_cnt++;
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
    llgo2_sudog* s = sudog_pop_valid(&ch->sendq_head, &ch->sendq_tail);
    if (s != NULL) {
        llgo2_coro* sg = chan_take_from_send_sudog(ch, s, out_val_ptr, out_ok_ptr);
        chan_unlock(ch);
        coro_wake(sg);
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
