// --- testing/synctest Bubble Runtime Primitives ---

void* __llgo2_synctest_cur_bubble(void) {
    return (void*)tls_cur_bubble;
}

void* __llgo2_synctest_set_bubble(void* bp) {
    llgo2_synctest_bubble* prev = tls_cur_bubble;
    tls_cur_bubble = (llgo2_synctest_bubble*)bp;
    return (void*)prev;
}

void* __llgo2_synctest_bubble_new(void) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)calloc(1, sizeof(llgo2_synctest_bubble));
    if (!b) return NULL;
    // Initial fake clock: 2000-01-01 00:00:00 UTC (Unix 946684800s).
    b->now_ns = 946684800LL * 1000000000LL;
    atomic_fetch_add_explicit(&g_synctest_active, 1, memory_order_acq_rel);
    return (void*)b;
}

void __llgo2_synctest_bubble_free(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return;
    atomic_fetch_sub_explicit(&g_synctest_active, 1, memory_order_acq_rel);
    free(b);
}

int64_t __llgo2_synctest_now(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    llgo2_fast_lock(&b->mu);
    int64_t ns = b->now_ns;
    llgo2_fast_unlock(&b->mu);
    return ns;
}

void __llgo2_synctest_advance_now(void* bp, int64_t next_ns) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return;
    llgo2_fast_lock(&b->mu);
    if (next_ns > b->now_ns) {
        b->now_ns = next_ns;
    }
    llgo2_fast_unlock(&b->mu);
}

void __llgo2_synctest_mark_root_done(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return;
    llgo2_fast_lock(&b->mu);
    b->root_done = 1;
    llgo2_fast_unlock(&b->mu);
}

int32_t __llgo2_synctest_root_done(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 1;
    llgo2_fast_lock(&b->mu);
    int32_t d = b->root_done ? 1 : 0;
    llgo2_fast_unlock(&b->mu);
    return d;
}

int64_t __llgo2_synctest_total(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    llgo2_fast_lock(&b->mu);
    int64_t n = b->total;
    llgo2_fast_unlock(&b->mu);
    return n;
}

int64_t __llgo2_synctest_running(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    llgo2_fast_lock(&b->mu);
    int64_t n = b->running;
    llgo2_fast_unlock(&b->mu);
    return n;
}

void __llgo2_synctest_acquire(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return;
    llgo2_fast_lock(&b->mu);
    b->active_refs++;
    b->running++;
    llgo2_fast_unlock(&b->mu);
}

void __llgo2_synctest_release(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return;
    llgo2_fast_lock(&b->mu);
    if (b->active_refs > 0) {
        b->active_refs--;
        b->running--;
        synctest_signal_idle_locked(b);
    }
    llgo2_fast_unlock(&b->mu);
}

int32_t __llgo2_synctest_wait_idle(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    for (;;) {
        llgo2_fast_lock(&b->mu);
        if (b->running == 0) {
            int32_t res = (b->total == 0) ? 0 : 1;
            llgo2_fast_unlock(&b->mu);
            return res;
        }
        uint32_t seq = atomic_load_explicit(&b->wake_seq, memory_order_acquire);
        llgo2_fast_unlock(&b->mu);
        __llgo2_entersyscall();
        llgo2_futex_wait(&b->wake_seq, seq);
        __llgo2_exitsyscall();
    }
}

int32_t __llgo2_synctest_wait(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return -1;
    llgo2_fast_lock(&b->mu);
    if (b->waiter_count != 0) {
        llgo2_fast_unlock(&b->mu);
        return -2;
    }
    b->waiter_count = 1;
    atomic_store_explicit(&b->waiter_wake, 2u, memory_order_release);
    b->running--;
    synctest_signal_idle_locked(b);
    llgo2_fast_unlock(&b->mu);

    __llgo2_entersyscall();
    while (atomic_load_explicit(&b->waiter_wake, memory_order_acquire) == 2u) {
        llgo2_futex_wait(&b->waiter_wake, 2u);
    }
    __llgo2_exitsyscall();
    return 0;
}

int32_t __llgo2_synctest_try_wake_waiter(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    llgo2_fast_lock(&b->mu);
    if (b->waiter_count > 0) {
        b->waiter_count = 0;
        b->running++;
        atomic_store_explicit(&b->waiter_wake, 1u, memory_order_release);
        llgo2_futex_wake(&b->waiter_wake, 1);
        llgo2_fast_unlock(&b->mu);
        return 1;
    }
    llgo2_fast_unlock(&b->mu);
    return 0;
}

void __llgo2_synctest_sleep(void* bp, int64_t ns) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b || ns <= 0) return;
    llgo2_synctest_sleep s;
    atomic_store_explicit(&s.wake_word, 2u, memory_order_relaxed);
    llgo2_fast_lock(&b->mu);
    int64_t when = b->now_ns + ns;
    if (when < b->now_ns) when = INT64_MAX;
    s.when = when;
    s.next = b->sleeps;
    b->sleeps = &s;
    b->running--;
    synctest_signal_idle_locked(b);
    llgo2_fast_unlock(&b->mu);

    __llgo2_entersyscall();
    while (atomic_load_explicit(&s.wake_word, memory_order_acquire) == 2u) {
        llgo2_futex_wait(&s.wake_word, 2u);
    }
    __llgo2_exitsyscall();
}

int64_t __llgo2_synctest_next_sleep(void* bp) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    llgo2_fast_lock(&b->mu);
    int64_t best = 0;
    for (llgo2_synctest_sleep* s = b->sleeps; s != NULL; s = s->next) {
        if (best == 0 || s->when < best) best = s->when;
    }
    llgo2_fast_unlock(&b->mu);
    return best;
}

int32_t __llgo2_synctest_fire_sleeps(void* bp, int64_t now) {
    llgo2_synctest_bubble* b = (llgo2_synctest_bubble*)bp;
    if (!b) return 0;
    llgo2_synctest_sleep* ready = NULL;
    int32_t count = 0;
    llgo2_fast_lock(&b->mu);
    llgo2_synctest_sleep** pp = &b->sleeps;
    while (*pp != NULL) {
        llgo2_synctest_sleep* s = *pp;
        if (s->when <= now) {
            *pp = s->next;
            s->next = ready;
            ready = s;
            b->running++;
            count++;
        } else {
            pp = &s->next;
        }
    }
    llgo2_fast_unlock(&b->mu);
    while (ready != NULL) {
        llgo2_synctest_sleep* next = ready->next;
        atomic_store_explicit(&ready->wake_word, 1u, memory_order_release);
        llgo2_futex_wake(&ready->wake_word, 1);
        ready = next;
    }
    return count;
}
