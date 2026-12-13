#ifndef LLGO2_RT_SCHED_INLINE_H
#define LLGO2_RT_SCHED_INLINE_H

// --- Shared Inline Queue / Synctest / Select Helpers ---

static inline void sudog_push(llgo2_sudog** head, llgo2_sudog** tail, llgo2_sudog* sg) {
    sg->next = NULL;
    sg->prev = *tail;
    sg->in_queue = 1;
    if (*tail) {
        (*tail)->next = sg;
        *tail = sg;
    } else {
        *tail = sg;
        __atomic_store_n(head, sg, __ATOMIC_RELEASE);
    }
}

static inline void sudog_unlink(llgo2_sudog** head, llgo2_sudog** tail, llgo2_sudog* sg) {
    if (!sg->in_queue) return;
    if (sg->prev) {
        sg->prev->next = sg->next;
    } else if (*head == sg) {
        __atomic_store_n(head, sg->next, __ATOMIC_RELEASE);
    }
    if (sg->next) {
        sg->next->prev = sg->prev;
    } else if (*tail == sg) {
        *tail = sg->prev;
    }
    sg->prev = NULL;
    sg->next = NULL;
    sg->in_queue = 0;
}

static inline llgo2_sudog* sudog_pop_valid(llgo2_sudog** head, llgo2_sudog** tail) {
    while (*head != NULL) {
        llgo2_sudog* sg = *head;
        llgo2_sudog* nxt = sg->next;
        __atomic_store_n(head, nxt, __ATOMIC_RELEASE);
        if (nxt) {
            nxt->prev = NULL;
        } else {
            *tail = NULL;
        }
        sg->prev = NULL;
        sg->next = NULL;
        sg->in_queue = 0;
        if (sg->select_done != NULL) {
            uint32_t expected = 0u;
            if (!atomic_compare_exchange_strong_explicit(
                    sg->select_done, &expected, 1u,
                    memory_order_acq_rel, memory_order_acquire)) {
                // Another channel already won this select; skip stale waiter.
                continue;
            }
        }
        return sg;
    }
    return NULL;
}

static inline void synctest_signal_idle_locked(llgo2_synctest_bubble* b) {
    if (b->running == 0) {
        atomic_fetch_add_explicit(&b->wake_seq, 1u, memory_order_release);
        llgo2_futex_wake(&b->wake_seq, 2);
    }
}

static inline void synctest_coro_mark_durable(llgo2_coro* c) {
    if (!c) return;
    llgo2_synctest_bubble* b = c->bubble;
    if (__builtin_expect(b == NULL, 1)) return;
    uint8_t exp = 0;
    if (atomic_compare_exchange_strong_explicit(&c->durably_blocked, &exp, 1u,
            memory_order_acq_rel, memory_order_relaxed)) {
        llgo2_fast_lock(&b->mu);
        b->running--;
        synctest_signal_idle_locked(b);
        llgo2_fast_unlock(&b->mu);
    }
}

static inline void synctest_coro_unmark_durable(llgo2_coro* c) {
    if (!c) return;
    llgo2_synctest_bubble* b = c->bubble;
    if (__builtin_expect(b == NULL, 1)) return;
    if (atomic_exchange_explicit(&c->durably_blocked, 0u, memory_order_acq_rel) != 0) {
        llgo2_fast_lock(&b->mu);
        b->running++;
        llgo2_fast_unlock(&b->mu);
    }
}

static inline void synctest_coro_finish(llgo2_coro* target) {
    if (!target) return;
    llgo2_synctest_bubble* b = target->bubble;
    if (__builtin_expect(b == NULL, 1)) return;
    uint8_t was_dur = atomic_exchange_explicit(&target->durably_blocked, 0u, memory_order_acq_rel);
    target->bubble = NULL;
    llgo2_fast_lock(&b->mu);
    if (!was_dur) b->running--;
    b->total--;
    synctest_signal_idle_locked(b);
    llgo2_fast_unlock(&b->mu);
}

static inline void select_unlink_coro_per_chan(llgo2_coro* c) {
    if (!c || !c->select_nodes) return;
    atomic_store_explicit(&c->select_done, 1u, memory_order_release);
    for (uint8_t i = 0; i < c->select_n; i++) {
        llgo2_select_node* n = &c->select_nodes[i];
        llgo2_chan* ch = n->ch;
        if (!ch) continue;
        if (__atomic_load_n(&n->linked, __ATOMIC_ACQUIRE) != 0u) {
            llgo2_select_shard* sh = n->shard;
            if (sh != NULL) {
                llgo2_fast_lock(&sh->mu);
                if (n->linked) {
                    if (n->prev) {
                        n->prev->next = n->next;
                    } else if (sh->head == n) {
                        sh->head = n->next;
                    }
                    if (n->next) {
                        n->next->prev = n->prev;
                    }
                    n->prev = NULL;
                    n->next = NULL;
                    if (n->is_send && sh->send_count > 0) {
                        sh->send_count--;
                    }
                    __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
                }
                llgo2_fast_unlock(&sh->mu);
            } else {
                llgo2_fast_lock(&ch->sel_mu);
                if (n->linked) {
                    if (n->prev) {
                        n->prev->next = n->next;
                    } else if (ch->select_head == n) {
                        ch->select_head = n->next;
                    }
                    if (n->next) {
                        n->next->prev = n->prev;
                    }
                    n->prev = NULL;
                    n->next = NULL;
                    if (n->is_send && ch->select_send_count > 0) {
                        ch->select_send_count--;
                        if (ch->select_send_count == 0 &&
                            __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE) == NULL) {
                            atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_release);
                        }
                    }
                    if (ch->select_head == NULL &&
                        __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE) == NULL) {
                        atomic_store_explicit(&ch->has_select_waiters, 0u, memory_order_release);
                    }
                    __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
                }
                llgo2_fast_unlock(&ch->sel_mu);
            }
        }
    }
    while (atomic_load_explicit(&c->select_in_flight, memory_order_acquire) != 0u) {
        llgo2_cpu_pause();
    }
    c->select_n = 0;
    c->select_overflow = 0;
}

LLGO2_RT_EXT void llgo2_select_wake_ch_slow(llgo2_chan* ch);
LLGO2_RT_EXT void llgo2_select_wake_ch_senders_slow(llgo2_chan* ch);

static inline void select_wake_ch_if_needed(llgo2_chan* ch) {
    if (__builtin_expect(atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) == 0u, 1)) {
        return;
    }
    llgo2_select_wake_ch_slow(ch);
}

static inline void select_wake_ch_senders_if_needed(llgo2_chan* ch) {
    if (__builtin_expect(atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) == 0u, 1)) {
        return;
    }
    llgo2_select_wake_ch_senders_slow(ch);
}

static inline void select_record_watch(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!c || !ch || c->select_overflow) return;
    if (!c->select_nodes) {
        c->select_nodes = (llgo2_select_node*)calloc(LLGO2_SELECT_MAX_WATCH, sizeof(llgo2_select_node));
        if (!c->select_nodes) { c->select_overflow = 1; return; }
    }
    for (uint8_t i = 0; i < c->select_n; i++) {
        if (c->select_nodes[i].ch == ch && c->select_nodes[i].is_send == is_send) {
            return;
        }
    }
    if (c->select_n >= LLGO2_SELECT_MAX_WATCH) {
        c->select_overflow = 1;
        return;
    }
    llgo2_select_node* n = &c->select_nodes[c->select_n++];
    n->coro = c;
    n->ch = ch;
    n->prev = NULL;
    n->next = NULL;
    n->is_send = is_send;
    n->linked = 0;
}

// Weak cross-unit hooks so small programs don't pull optional subsystems from rt.a.
extern _Atomic uint32_t __llgo2_wb_enabled;
#if defined(LLGO2_RT_SINGLE_TU) || defined(_WIN32)
extern bool __llgo2_pcln_contains_pc(uintptr_t raw_pc);
extern bool __llgo2_pcln_has_entries(void);
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr(void** slot, void* new_val);
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr_tls(void* tls_raw, void** slot, void* new_val);
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_range(void* base, int64_t bytes);
#else
extern bool __llgo2_pcln_contains_pc(uintptr_t raw_pc) __attribute__((weak));
extern bool __llgo2_pcln_has_entries(void) __attribute__((weak));
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr(void** slot, void* new_val) __attribute__((weak));
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr_tls(void* tls_raw, void** slot, void* new_val) __attribute__((weak));
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_range(void* base, int64_t bytes) __attribute__((weak));
#endif

static inline void llgo2_wb_ptr(void** slot, void* new_val) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) != 0u, 0)) {
#ifndef LLGO2_RT_SINGLE_TU
        if (__llgo2_gc_wb_ptr)
#endif
            __llgo2_gc_wb_ptr(slot, new_val);
    }
}

static inline void llgo2_wb_range(void* base, int64_t bytes) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) != 0u, 0)) {
#ifndef LLGO2_RT_SINGLE_TU
        if (__llgo2_gc_wb_range)
#endif
            __llgo2_gc_wb_range(base, bytes);
    }
}

void __llgo2_gc_pause_stats(uint64_t* total_ns, uint64_t* max_ns, uint64_t* last_ns, uint64_t* ring256);


#endif // LLGO2_RT_SCHED_INLINE_H
