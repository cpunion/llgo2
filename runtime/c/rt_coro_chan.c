// --- Multi-Core M:N Stackless Coroutine Runqueue, Work-Stealing & sysmon ---

void __llgo2_entersyscall(void);
void __llgo2_exitsyscall(void);

static int64_t g_sched_waiters = 0;

static void rq_push_locked(llgo2_coro* c) {
    if (c->running) {
        // Defer enqueue until the owning OS worker finishes returning from resume().
        c->pending_wake = 1;
        if (c->is_sync_waiter) {
            if (atomic_exchange_explicit(&c->wake_word, 1u, memory_order_acq_rel) == 2u) {
                llgo2_futex_wake(&c->wake_word, 1);
            }
        }
        return;
    }
    c->next = NULL;
    if (g_rq_tail) {
        g_rq_tail->next = c;
        g_rq_tail = c;
    } else {
        g_rq_head = g_rq_tail = c;
    }
    if (g_sched_waiters > 0) {
        SCHED_SIGNAL();
    }
}

static llgo2_coro* rq_pop_locked(void) {
    llgo2_coro* c = g_rq_head;
    if (!c) return NULL;
    g_rq_head = c->next;
    if (!g_rq_head) g_rq_tail = NULL;
    c->next = NULL;
    return c;
}

static void wq_push(llgo2_coro** head, llgo2_coro** tail, llgo2_coro* c) {
    c->next = NULL;
    if (*tail) {
        (*tail)->next = c;
        *tail = c;
    } else {
        *head = *tail = c;
    }
}

static llgo2_coro* wq_pop(llgo2_coro** head, llgo2_coro** tail) {
    llgo2_coro* c = *head;
    if (!c) return NULL;
    *head = c->next;
    if (!*head) *tail = NULL;
    c->next = NULL;
    return c;
}

static bool g_next_spawn_is_main = false;

void __llgo2_sched_begin_main(void) {
    SCHED_LOCK();
    g_next_spawn_is_main = true;
    SCHED_UNLOCK();
}

int32_t __llgo2_sched_done(void) {
    return g_sched_done ? 1 : 0;
}

static llgo2_coro* g_coro_free = NULL;

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    SCHED_LOCK();
    llgo2_coro* c = g_coro_free;
    if (c) {
        g_coro_free = c->next;
        memset(c, 0, sizeof(llgo2_coro));
    } else {
        c = (llgo2_coro*)calloc(1, sizeof(llgo2_coro));
    }
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;
    if (g_next_spawn_is_main) {
        c->is_main = 1;
        g_next_spawn_is_main = false;
    }
    c->all_prev = NULL;
    c->all_next = g_all_coros;
    if (g_all_coros) {
        g_all_coros->all_prev = c;
    }
    g_all_coros = c;
    g_total_coros++;
    rq_push_locked(c);
    SCHED_UNLOCK();
}

static void select_unlink_coro_locked(llgo2_coro* c) {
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
        n->prev = NULL;
        n->next = NULL;
        n->linked = 0;
    }
    c->select_n = 0;
    c->select_overflow = 0;
}

static void select_wake_ch_locked(llgo2_chan* ch) {
    if (!ch) return;
    while (ch->select_head != NULL) {
        llgo2_coro* c = ch->select_head->coro;
        select_unlink_coro_locked(c);
        if (c) {
            rq_push_locked(c);
        }
    }
}

static inline void select_record_watch_locked(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!c || !ch || c->select_overflow) return;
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

static bool select_watch_is_ready_locked(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!ch) return false;
    if (ch->closed) return true;
    if (!is_send) {
        return ch->has_handoff || (ch->cap > 0 && ch->count > 0) || ch->sendq_head != NULL;
    }
    return (ch->cap > 0 && ch->count < ch->cap) || ch->recvq_head != NULL ||
           (ch->cap == 0 && ch->select_recv_tag != NULL && ch->select_recv_tag != (void*)c && !ch->has_handoff);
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
    SCHED_LOCK();
    if (c->select_n > 0 && !c->select_overflow) {
        bool any_ready = false;
        for (uint8_t i = 0; i < c->select_n; i++) {
            if (select_watch_is_ready_locked(c, c->select_nodes[i].ch, c->select_nodes[i].is_send)) {
                any_ready = true;
                break;
            }
        }
        if (!any_ready) {
            // Event-driven select park: attach to every watched channel's select_head
            // and sleep with 0% CPU until any channel transitions to ready!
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
            }
            SCHED_UNLOCK();
            return;
        }
        c->select_n = 0;
        c->select_overflow = 0;
    } else {
        c->select_n = 0;
        c->select_overflow = 0;
    }
    if (c->is_sync_waiter) {
        c->pending_wake = 1;
        SCHED_UNLOCK();
#if LLGO2_HAS_PTHREAD
        sched_yield();
#endif
        return;
    }
    rq_push_locked(c);
    SCHED_UNLOCK();
}

static _Atomic bool g_bg_workers_started = false;

static void coro_unlink_and_free_locked(llgo2_coro* target) {
    if (target->select_n > 0) {
        select_unlink_coro_locked(target);
    }
    if (target->all_prev) {
        target->all_prev->all_next = target->all_next;
    } else if (g_all_coros == target) {
        g_all_coros = target->all_next;
    }
    if (target->all_next) {
        target->all_next->all_prev = target->all_prev;
    }
    target->all_prev = NULL;
    target->all_next = NULL;
    g_total_coros--;
    target->next = g_coro_free;
    g_coro_free = target;
}

void __llgo2_sched_ensure_bg(void);

void __llgo2_coro_run_sync(void* resume_fn, void* frame) {
    if (!resume_fn) return;
    llgo2_resume_fn fn = (llgo2_resume_fn)resume_fn;
    llgo2_coro* prev = tls_cur_coro;
    llgo2_coro self;
    memset(&self, 0, sizeof(self));
    self.resume = fn;
    self.frame = frame;
    self.running = 1;
    self.is_sync_waiter = 1;
    for (;;) {
        self.pending_wake = 0;
        atomic_store_explicit(&self.wake_word, 0u, memory_order_relaxed);
        tls_cur_coro = &self;
        int32_t st = fn(frame);
        tls_cur_coro = prev;
        if (st == 0) return;

        // Fast path: 1-on-1 single-core ping-pong/buffered channel (<= 1 sibling
        // coroutine and no bg workers) pumps in-thread with zero locks & zero syscalls.
        // Multi-goroutine workloads (g_total_coros > 2 or bg workers active) hand off
        // to bg workers and park self cleanly on its futex to avoid C-stack inversion.
        if (g_total_coros > 2 && !g_multi_core) {
            __llgo2_sched_ensure_bg();
        }
        for (;;) {
            SCHED_LOCK();
            int woken = self.pending_wake;
            if (woken) {
                SCHED_UNLOCK();
                break;
            }
            if (!g_multi_core && !atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
                llgo2_coro* other = rq_pop_locked();
                if (other) {
                    other->running = 1;
                    other->pending_wake = 0;
                    g_busy_workers++;
                    SCHED_UNLOCK();

                    tls_cur_coro = other;
                    int32_t ost = other->resume(other->frame);
                    tls_cur_coro = prev;

                    SCHED_LOCK();
                    other->running = 0;
                    g_busy_workers--;
                    if (ost == 0) {
                        other->done = 1;
                        coro_unlink_and_free_locked(other);
                    } else if (other->pending_wake) {
                        other->pending_wake = 0;
                        rq_push_locked(other);
                    }
                    woken = self.pending_wake;
                    SCHED_UNLOCK();
                    if (woken) break;
                    continue;
                }
            }
            // Mark wake_word = 2 (sleeping) under SCHED_LOCK so rq_push_locked
            // cannot miss waking us, and detach M so runnable coros (e.g. HTTP
            // readLoop) never starve when all current bg workers are waiting.
            atomic_store_explicit(&self.wake_word, 2u, memory_order_release);
            SCHED_UNLOCK();
            __llgo2_entersyscall();
            if (atomic_load_explicit(&self.wake_word, memory_order_acquire) == 2u) {
                llgo2_futex_wait(&self.wake_word, 2u);
            }
            __llgo2_exitsyscall();
        }
    }
}

static void sched_worker_loop(void) {
    // Fast-path single-core coroutine trampoline loop: zero locks, zero condvars,
    // zero busy-worker accounting. Exits seamlessly into the multi-core loop if
    // g_multi_core is enabled dynamically (e.g. via __llgo2_sched_ensure_bg).
    while (!g_sched_done && !g_multi_core) {
        llgo2_coro* c = g_rq_head;
        if (__builtin_expect(!c, 0)) {
            g_sched_done = true;
            return;
        }
        g_rq_head = c->next;
        if (!g_rq_head) g_rq_tail = NULL;
        c->next = NULL;
        c->running = 1;
        c->pending_wake = 0;
        c->select_n = 0;
        c->select_overflow = 0;

        tls_cur_coro = c;
        int32_t status = c->resume(c->frame);
        tls_cur_coro = NULL;

        c->running = 0;
        if (__builtin_expect(status == 0, 0)) {
            bool was_main = (c->is_main != 0);
            c->done = 1;
            coro_unlink_and_free_locked(c);
            if (was_main || g_total_coros == 0) {
                g_sched_done = true;
                return;
            }
        } else if (__builtin_expect(c->pending_wake, 0)) {
            c->pending_wake = 0;
            rq_push_locked(c);
        } else if (__builtin_expect(g_rq_head == NULL && !g_multi_core, 0)) {
            g_sched_done = true;
            return;
        }
    }
    for (;;) {
        SCHED_LOCK();
        if (g_sched_done) {
            SCHED_UNLOCK();
            return;
        }
        while (g_rq_head == NULL) {
            if (g_busy_workers == 0 || g_total_coros == 0 || g_sched_done) {
                g_sched_done = true;
                SCHED_BCAST();
                SCHED_UNLOCK();
                return;
            }
#if LLGO2_HAS_PTHREAD
            g_sched_waiters++;
            pthread_cond_wait(&g_sched_cv, &g_sched_mu);
            g_sched_waiters--;
#else
            SCHED_UNLOCK();
            return;
#endif
        }
        llgo2_coro* c = rq_pop_locked();
        c->running = 1;
        c->pending_wake = 0;
        c->select_n = 0;
        c->select_overflow = 0;
        g_busy_workers++;
        SCHED_UNLOCK();

        tls_cur_coro = c;
        int32_t status = c->resume(c->frame);
        tls_cur_coro = NULL;

        SCHED_LOCK();
        c->running = 0;
        g_busy_workers--;
        if (status == 0) {
            bool was_main = (c->is_main != 0);
            c->done = 1;
            coro_unlink_and_free_locked(c);
            if (was_main || g_total_coros == 0) {
                g_sched_done = true;
                SCHED_BCAST();
#if LLGO2_HAS_PTHREAD
                if (was_main && (g_total_coros > 0 || g_busy_workers > 0)) {
                    SCHED_UNLOCK();
                    fflush(stdout);
                    fflush(stderr);
                    _exit(0);
                }
#endif
            }
        } else if (c->pending_wake) {
            c->pending_wake = 0;
            rq_push_locked(c);
        } else if (g_rq_head == NULL && g_busy_workers == 0) {
            g_sched_done = true;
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
    for (;;) {
        SCHED_LOCK();
        g_bg_workers_idle++;
        g_sched_waiters++;
        while (g_rq_head == NULL && !g_sched_done) {
            pthread_cond_wait(&g_sched_cv, &g_sched_mu);
        }
        g_sched_waiters--;
        g_bg_workers_idle--;
        if (g_sched_done && g_rq_head == NULL) {
            g_bg_workers_total--;
            SCHED_UNLOCK();
            return NULL;
        }
        llgo2_coro* c = rq_pop_locked();
        if (!c) {
            SCHED_UNLOCK();
            continue;
        }
        c->running = 1;
        c->pending_wake = 0;
        c->select_n = 0;
        c->select_overflow = 0;
        g_busy_workers++;
        SCHED_UNLOCK();

        tls_cur_coro = c;
        int32_t status = c->resume(c->frame);
        tls_cur_coro = NULL;

        SCHED_LOCK();
        c->running = 0;
        g_busy_workers--;
        if (status == 0) {
            bool was_main = (c->is_main != 0);
            c->done = 1;
            coro_unlink_and_free_locked(c);
            if (was_main) {
                g_sched_done = true;
                SCHED_BCAST();
#if LLGO2_HAS_PTHREAD
                if (g_total_coros > 0 || g_busy_workers > 0) {
                    SCHED_UNLOCK();
                    fflush(stdout);
                    fflush(stderr);
                    _exit(0);
                }
#endif
            }
        } else if (c->pending_wake) {
            c->pending_wake = 0;
            rq_push_locked(c);
        }
        SCHED_UNLOCK();
    }
    return NULL;
}

static void sched_spawn_bg_locked(int count) {
    for (int i = 0; i < count && g_bg_workers_total < 1024; i++) {
        pthread_t tid;
        if (pthread_create(&tid, NULL, bg_worker_entry, NULL) == 0) {
            pthread_detach(tid);
            g_bg_workers_total++;
        }
    }
}

void __llgo2_sched_ensure_bg(void) {
    if (!atomic_exchange_explicit(&g_bg_workers_started, true, memory_order_acq_rel)) {
        g_multi_core = true;
        SCHED_LOCK();
        sched_spawn_bg_locked(8);
        SCHED_UNLOCK();
        return;
    }
    // Dynamically grow OS helper pool when all existing helpers are occupied in
    // blocking syscalls / poll(2) / semaphores while runnable coros wait in g_rq.
    SCHED_LOCK();
    if (g_bg_workers_idle <= 1 && g_bg_workers_total < 1024) {
        sched_spawn_bg_locked(4);
    }
    SCHED_UNLOCK();
}

static void* sched_pthread_entry(void* arg) {
    (void)arg;
    sched_worker_loop();
    return NULL;
}

static _Atomic bool    g_sysmon_stop = false;
static pthread_mutex_t g_sysmon_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sysmon_cv = PTHREAD_COND_INITIALIZER;

static void* sysmon_pthread_entry(void* arg) {
    (void)arg;
    pthread_mutex_lock(&g_sysmon_mu);
    while (!atomic_load_explicit(&g_sysmon_stop, memory_order_acquire)) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 1000000; // 1 ms cooperative preemption tick
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&g_sysmon_cv, &g_sysmon_mu, &ts);
        if (atomic_load_explicit(&g_sysmon_stop, memory_order_acquire)) {
            break;
        }
        atomic_fetch_add_explicit(&__llgo2_sysmon_tick_count, 1, memory_order_relaxed);
        // Trigger cooperative preemption tick so tight loops never starve siblings
        // on either P=1 or P>1.
        atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);
        // Retake/grow OS helper pool ONLY when blocking syscalls / netpoll
        // (g_detached_m_count) reduced active CPU workers below g_gomaxprocs
        // while runnable coroutines remain queued.
        if (atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
            SCHED_LOCK();
            int64_t detached = atomic_load_explicit(&g_detached_m_count, memory_order_relaxed);
            int64_t active_cpu = g_busy_workers - detached;
            if (g_rq_head != NULL && g_bg_workers_idle == 0 &&
                active_cpu < g_gomaxprocs && g_bg_workers_total < 256) {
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
    atomic_store_explicit(&g_sysmon_stop, false, memory_order_release);
    bool has_sysmon = (pthread_create(&sysmon_tid, NULL, sysmon_pthread_entry, NULL) == 0);
    if (nprocs > 1) {
        g_multi_core = true;
        SCHED_LOCK();
        g_sched_done = false;
        SCHED_UNLOCK();
        int64_t nExtra = nprocs - 1;
        if (nExtra > 63) nExtra = 63;
        pthread_t workers[64];
        int64_t started = 0;
        for (int64_t i = 0; i < nExtra; i++) {
            if (pthread_create(&workers[started], NULL, sched_pthread_entry, NULL) == 0) {
                started++;
            }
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
    g_sched_done = false;
    sched_worker_loop();
    if (has_sysmon) {
        sysmon_stop_and_join(sysmon_tid);
    }
    return;
#else
    g_multi_core = false;
    g_sched_done = false;
    sched_worker_loop();
#endif
}

#if !LLGO2_HAS_PTHREAD
void __llgo2_sched_ensure_bg(void) {}
#endif

// --- Thread-Safe Stackless Channel Implementation (Unbuffered + Buffered + Close) ---

// Forward declaration for recoverable runtime panics (e.g. send on closed channel).
void __llgo2_panic_throw(void* vtable, void* data);

static void panic_throw_cstr(const char* msg) {
    static const struct {
        uint64_t magic;
        int64_t  hash;
        const char* name;
        int64_t  name_len;
        const void* methods;
        int64_t  num_methods;
        // llgo2_rtype (Go 1.27 abi.Type, 48 bytes)
        uintptr_t size;
        uintptr_t ptrdata;
        uint32_t  hash32;
        uint8_t   tflag;
        uint8_t   align;
        uint8_t   field_align;
        uint8_t   kind;
        void*     eq_fv;
        void*     gcdata;
        int32_t   str_off;
        int32_t   ptr_to_this;
    } str_rtype = {
        0x4C4C474F32525459ULL, 0, "string", 6, NULL, 0,
        16, 8, 0, 4, 8, 8, 24, NULL, NULL, 0, 0
    };
    llgo2_string* s = (llgo2_string*)__llgo2_alloc_gc(sizeof(llgo2_string), 1, 0);
    size_t n = strlen(msg);
    char* copy = (char*)__llgo2_alloc_gc((int64_t)n + 1, 0, 0);
    memcpy(copy, msg, n + 1);
    s->data = copy;
    s->len = (int64_t)n;
    __llgo2_panic_throw((void*)&str_rtype.size, s);
}

void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    if (elem_size < 0) elem_size = 0;
    if (cap < 0) {
        fprintf(stderr, "panic: makechan: size out of range\n");
        abort();
    }
    llgo2_chan* ch = (llgo2_chan*)calloc(1, sizeof(llgo2_chan));
    ch->elem_size = elem_size;
    ch->cap = cap;
    ch->elem_has_ptr = elem_has_ptr != 0;
    if (cap > 0 && elem_size > 0) {
        ch->buf = (uint8_t*)calloc((size_t)cap, (size_t)elem_size);
    }
    SCHED_LOCK();
    ch->all_next = g_all_chans;
    g_all_chans = ch;
    SCHED_UNLOCK();
    return ch;
}

static inline void llgo2_chan_copy(void* dst, const void* src, int64_t elem_size) {
    if (__builtin_expect(elem_size == 8, 1)) {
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
        memcpy(dst, src, (size_t)elem_size);
    }
}

bool __llgo2_chan_try_send(void* chp, void* val_ptr) {
    SCHED_LOCK();
    if (tls_cur_coro && tls_cur_coro->handoff_done) {
        tls_cur_coro->handoff_done = 0;
        SCHED_UNLOCK();
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        SCHED_UNLOCK();
        return false;
    }
    if (ch->closed) {
        SCHED_UNLOCK();
        panic_throw_cstr("send on closed channel");
    }
    if (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (ch->elem_size > 0 && r->recv_dst && val_ptr) {
            llgo2_chan_copy(r->recv_dst, val_ptr, ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        rq_push_locked(r);
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        if (ch->elem_size > 0 && ch->buf && val_ptr) {
            llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, ch->elem_size);
        }
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
        select_wake_ch_locked(ch);
        SCHED_UNLOCK();
        return true;
    }
    if (tls_cur_coro) {
        tls_cur_coro->send_src = val_ptr;
        wq_push(&ch->sendq_head, &ch->sendq_tail, tls_cur_coro);
        select_wake_ch_locked(ch);
    }
    SCHED_UNLOCK();
    return false;
}

bool __llgo2_chan_try_recv(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    SCHED_LOCK();
    if (tls_cur_coro && tls_cur_coro->handoff_done) {
        tls_cur_coro->handoff_done = 0;
        SCHED_UNLOCK();
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        SCHED_UNLOCK();
        return false;
    }
    if (ch->has_handoff) {
        if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
            llgo2_chan_copy(out_val_ptr, ch->handoff_buf, ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->has_handoff = false;
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count > 0) {
        if (ch->elem_size > 0 && out_val_ptr && ch->buf) {
            llgo2_chan_copy(out_val_ptr, ch->buf + (size_t)(ch->head * ch->elem_size), ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        if (ch->sendq_head != NULL) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            if (ch->elem_size > 0 && ch->buf && s->send_src) {
                llgo2_chan_copy(ch->buf + (size_t)(ch->tail * ch->elem_size), s->send_src, ch->elem_size);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            ch->count++;
            s->handoff_done = 1;
            rq_push_locked(s);
        } else {
            select_wake_ch_locked(ch);
        }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        if (ch->elem_size > 0 && out_val_ptr && s->send_src) {
            llgo2_chan_copy(out_val_ptr, s->send_src, ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        rq_push_locked(s);
        SCHED_UNLOCK();
        return true;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val_ptr) {
            memset(out_val_ptr, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = false;
        SCHED_UNLOCK();
        return true;
    }
    if (tls_cur_coro) {
        tls_cur_coro->recv_dst = out_val_ptr;
        tls_cur_coro->recv_ok = out_ok_ptr;
        wq_push(&ch->recvq_head, &ch->recvq_tail, tls_cur_coro);
        select_wake_ch_locked(ch);
    }
    SCHED_UNLOCK();
    return false;
}

void __llgo2_chan_close(void* chp) {
    SCHED_LOCK();
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch || ch->closed) {
        SCHED_UNLOCK();
        panic_throw_cstr(ch ? "close of closed channel" : "close of nil channel");
    }
    ch->closed = true;
    while (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (ch->elem_size > 0 && r->recv_dst) {
            memset(r->recv_dst, 0, (size_t)ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = false;
        r->handoff_done = 1;
        rq_push_locked(r);
    }
    select_wake_ch_locked(ch);
    SCHED_UNLOCK();
}

// Non-blocking channel try-send/try-recv for Go `select` (never parks tls_cur_coro).
bool __llgo2_chan_try_send_nb(void* chp, void* val_ptr) {
    SCHED_LOCK();
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        SCHED_UNLOCK();
        return false;
    }
    if (ch->closed) {
        SCHED_UNLOCK();
        panic_throw_cstr("send on closed channel");
    }
    if (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (ch->elem_size > 0 && r->recv_dst && val_ptr) {
            memcpy(r->recv_dst, val_ptr, (size_t)ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        rq_push_locked(r);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        if (ch->elem_size > 0 && ch->buf && val_ptr) {
            memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, (size_t)ch->elem_size);
        }
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
        select_wake_ch_locked(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap == 0 && ch->select_recv_tag != NULL && ch->select_recv_tag != (void*)tls_cur_coro && !ch->has_handoff) {
        if (ch->elem_size > 0) {
            if (!ch->handoff_buf) {
                ch->handoff_buf = (uint8_t*)calloc(1, (size_t)ch->elem_size);
            }
            if (val_ptr) {
                memcpy(ch->handoff_buf, val_ptr, (size_t)ch->elem_size);
            }
        }
        ch->has_handoff = true;
        ch->select_recv_tag = NULL;
        select_wake_ch_locked(ch);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    select_record_watch_locked(tls_cur_coro, ch, 1);
    SCHED_UNLOCK();
    return false;
}

bool __llgo2_chan_try_recv_nb(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    SCHED_LOCK();
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) {
        SCHED_UNLOCK();
        return false;
    }
    if (ch->has_handoff) {
        if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
            memcpy(out_val_ptr, ch->handoff_buf, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->has_handoff = false;
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count > 0) {
        if (ch->elem_size > 0 && out_val_ptr && ch->buf) {
            memcpy(out_val_ptr, ch->buf + (size_t)(ch->head * ch->elem_size), (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        if (ch->sendq_head != NULL) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            if (ch->elem_size > 0 && ch->buf && s->send_src) {
                memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), s->send_src, (size_t)ch->elem_size);
            }
            ch->tail = (ch->tail + 1) % ch->cap;
            ch->count++;
            s->handoff_done = 1;
            rq_push_locked(s);
        } else {
            select_wake_ch_locked(ch);
        }
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        if (ch->elem_size > 0 && out_val_ptr && s->send_src) {
            memcpy(out_val_ptr, s->send_src, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        rq_push_locked(s);
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val_ptr) {
            memset(out_val_ptr, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = false;
        ch->select_recv_tag = NULL;
        if (tls_cur_coro) { tls_cur_coro->select_n = 0; tls_cur_coro->select_overflow = 0; }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap == 0) {
        ch->select_recv_tag = tls_cur_coro ? (void*)tls_cur_coro : (void*)(uintptr_t)1;
        select_wake_ch_locked(ch);
    }
    select_record_watch_locked(tls_cur_coro, ch, 0);
    SCHED_UNLOCK();
    return false;
}

