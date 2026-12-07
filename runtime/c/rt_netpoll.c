// Dual-Mode I/O & Scheduling Runtime:
//   Mode 1: Event-Driven kqueue (Darwin/BSD) / epoll (Linux) Netpoller with
//           edge-triggered EV_CLEAR/EPOLLET + timed OS futex wakeups (microsecond latency,
//           zero 1ms poll(2) loop, instant pollUnblock/pollClose wakeup).
//   Mode 2: Go-style Detach-M (entersyscall/exitsyscall P-handoff) for blocking
//           syscalls, CGo, non-pollable fds, and optional LLGO2_IO_MODE=detach.

#if LLGO2_HAS_PTHREAD
#include <poll.h>
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/event.h>
#define LLGO2_NETPOLL_KQUEUE 1
#elif defined(__linux__)
#include <sys/epoll.h>
#define LLGO2_NETPOLL_EPOLL 1
#endif
#endif

// --- Mode 2: Go-style Detach-M (entersyscall / exitsyscall P-handoff) ---
// g_detached_m_count is declared in rt_core.h so sysmon can distinguish
// syscall-blocked workers from CPU-busy workers.

void __llgo2_entersyscall(void) {
    llgo2_m_state* my_m = __llgo2_cur_m();
    llgo2_m_enter_gc_idle(my_m);
#if LLGO2_HAS_STACKFUL
    if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0 && my_m) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_p_release_for_syscall)
#endif
            llgo2_p_release_for_syscall(my_m);
        return;
    }
#endif
    extern void __llgo2_tls_lq_flush(void);
    __llgo2_tls_lq_flush();
    if (my_m && atomic_load_explicit(&my_m->busy_depth, memory_order_relaxed) > 0) {
        atomic_fetch_add_explicit(&g_detached_m_count, 1, memory_order_acq_rel);
    }
#if LLGO2_HAS_PTHREAD
    if (__builtin_expect(__atomic_load_n(&g_rq_head, __ATOMIC_ACQUIRE) != NULL, 0)) {
        __llgo2_sched_ensure_bg();
        __llgo2_sched_wake_one_on_detach();
    }
#endif
}

void __llgo2_exitsyscall(void) {
    llgo2_m_state* my_m = __llgo2_cur_m();
    llgo2_m_exit_gc_idle(my_m);
#if LLGO2_HAS_STACKFUL
    if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0 && my_m) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_p_reacquire_from_syscall)
#endif
            llgo2_p_reacquire_from_syscall(my_m);
        return;
    }
#endif
    if (my_m && atomic_load_explicit(&my_m->busy_depth, memory_order_relaxed) > 0) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_acq_rel);
    }
}

// --- OS Futex sync.Cond notifyList (directly overlays Go sync.notifyList {wait, notify}) ---
typedef struct {
    _Atomic uint32_t wait;
    _Atomic uint32_t notify;
} llgo2_notify_list;

typedef struct llgo2_synctest_notify_waiter {
    struct llgo2_synctest_notify_waiter* next;
    void*                                lp;
    uint32_t                             ticket;
    llgo2_synctest_bubble*               bubble;
    _Atomic uint32_t                     wake_word;
} llgo2_synctest_notify_waiter;

static llgo2_fast_mutex g_synctest_notify_mu = { 0 };
static llgo2_synctest_notify_waiter* g_synctest_notify_head = NULL;

uint32_t __llgo2_notify_add(void* lp) {
    if (!lp) return 0;
    llgo2_notify_list* l = (llgo2_notify_list*)lp;
    return atomic_fetch_add_explicit(&l->wait, 1u, memory_order_acq_rel);
}

void __llgo2_notify_wait(void* lp, uint32_t ticket) {
    if (!lp) return;
    llgo2_notify_list* l = (llgo2_notify_list*)lp;
    llgo2_synctest_bubble* b = tls_cur_bubble;
    if (__builtin_expect(b != NULL, 0)) {
        llgo2_synctest_notify_waiter w;
        w.lp = lp;
        w.ticket = ticket;
        w.bubble = b;
        atomic_store_explicit(&w.wake_word, 2u, memory_order_relaxed);
        llgo2_fast_lock(&g_synctest_notify_mu);
        uint32_t n = atomic_load_explicit(&l->notify, memory_order_acquire);
        if ((int32_t)(ticket - n) < 0) {
            llgo2_fast_unlock(&g_synctest_notify_mu);
            return;
        }
        w.next = g_synctest_notify_head;
        g_synctest_notify_head = &w;
        llgo2_fast_lock(&b->mu);
        b->running--;
        synctest_signal_idle_locked(b);
        llgo2_fast_unlock(&b->mu);
        llgo2_fast_unlock(&g_synctest_notify_mu);

        __llgo2_entersyscall();
        while (atomic_load_explicit(&w.wake_word, memory_order_acquire) == 2u) {
            llgo2_futex_wait(&w.wake_word, 2u);
        }
        __llgo2_exitsyscall();
        return;
    }
    __llgo2_entersyscall();
    for (;;) {
        uint32_t n = atomic_load_explicit(&l->notify, memory_order_acquire);
        if ((int32_t)(ticket - n) < 0) {
            break;
        }
        llgo2_futex_wait(&l->notify, n);
    }
    __llgo2_exitsyscall();
}

void __llgo2_notify_all(void* lp) {
    if (!lp) return;
    llgo2_notify_list* l = (llgo2_notify_list*)lp;
    if (__builtin_expect(atomic_load_explicit(&g_synctest_active, memory_order_relaxed) != 0, 0)) {
        llgo2_synctest_notify_waiter* woken = NULL;
        bool bad_bubble = false;
        llgo2_fast_lock(&g_synctest_notify_mu);
        uint32_t w = atomic_load_explicit(&l->wait, memory_order_acquire);
        uint32_t n = atomic_load_explicit(&l->notify, memory_order_relaxed);
        if (n != w) {
            atomic_store_explicit(&l->notify, w, memory_order_release);
            llgo2_synctest_notify_waiter** pp = &g_synctest_notify_head;
            while (*pp != NULL) {
                llgo2_synctest_notify_waiter* node = *pp;
                if (node->lp == lp && (int32_t)(node->ticket - w) < 0) {
                    *pp = node->next;
                    if (node->bubble != tls_cur_bubble) bad_bubble = true;
                    llgo2_fast_lock(&node->bubble->mu);
                    node->bubble->running++;
                    llgo2_fast_unlock(&node->bubble->mu);
                    node->next = woken;
                    woken = node;
                } else {
                    pp = &node->next;
                }
            }
        }
        llgo2_fast_unlock(&g_synctest_notify_mu);
        while (woken != NULL) {
            llgo2_synctest_notify_waiter* next = woken->next;
            atomic_store_explicit(&woken->wake_word, 1u, memory_order_release);
            llgo2_futex_wake(&woken->wake_word, 1);
            woken = next;
        }
        if (n != w) {
            llgo2_futex_wake(&l->notify, 2);
        }
        if (bad_bubble) {
            panic_throw_cstr("synctest: Cond.Broadcast called from outside bubble");
        }
        return;
    }
    uint32_t w = atomic_load_explicit(&l->wait, memory_order_acquire);
    uint32_t n = atomic_load_explicit(&l->notify, memory_order_relaxed);
    if (n != w) {
        atomic_store_explicit(&l->notify, w, memory_order_release);
        llgo2_futex_wake(&l->notify, 2);
    }
}

void __llgo2_notify_one(void* lp) {
    if (!lp) return;
    llgo2_notify_list* l = (llgo2_notify_list*)lp;
    if (__builtin_expect(atomic_load_explicit(&g_synctest_active, memory_order_relaxed) != 0, 0)) {
        llgo2_synctest_notify_waiter* woken = NULL;
        bool bad_bubble = false;
        bool advanced = false;
        llgo2_fast_lock(&g_synctest_notify_mu);
        for (;;) {
            uint32_t w = atomic_load_explicit(&l->wait, memory_order_acquire);
            uint32_t n = atomic_load_explicit(&l->notify, memory_order_acquire);
            if ((int32_t)(w - n) <= 0) break;
            uint32_t next_n = n + 1u;
            if (atomic_compare_exchange_weak_explicit(&l->notify, &n, next_n, memory_order_acq_rel, memory_order_relaxed)) {
                advanced = true;
                llgo2_synctest_notify_waiter** pp = &g_synctest_notify_head;
                while (*pp != NULL) {
                    llgo2_synctest_notify_waiter* node = *pp;
                    if (node->lp == lp && (int32_t)(node->ticket - next_n) < 0) {
                        *pp = node->next;
                        if (node->bubble != tls_cur_bubble) bad_bubble = true;
                        llgo2_fast_lock(&node->bubble->mu);
                        node->bubble->running++;
                        llgo2_fast_unlock(&node->bubble->mu);
                        node->next = woken;
                        woken = node;
                    } else {
                        pp = &node->next;
                    }
                }
                break;
            }
        }
        llgo2_fast_unlock(&g_synctest_notify_mu);
        while (woken != NULL) {
            llgo2_synctest_notify_waiter* next = woken->next;
            atomic_store_explicit(&woken->wake_word, 1u, memory_order_release);
            llgo2_futex_wake(&woken->wake_word, 1);
            woken = next;
        }
        if (advanced) {
            llgo2_futex_wake(&l->notify, 2);
        }
        if (bad_bubble) {
            panic_throw_cstr("synctest: Cond.Signal called from outside bubble");
        }
        return;
    }
    for (;;) {
        uint32_t w = atomic_load_explicit(&l->wait, memory_order_acquire);
        uint32_t n = atomic_load_explicit(&l->notify, memory_order_acquire);
        if ((int32_t)(w - n) <= 0) return;
        if (atomic_compare_exchange_weak_explicit(&l->notify, &n, n + 1u, memory_order_acq_rel, memory_order_relaxed)) {
            llgo2_futex_wake(&l->notify, 2);
            return;
        }
    }
}

// --- Mode 1: Shared kqueue / epoll Event-Driven Netpoller ---

#define LLGO2_POLL_NO_ERROR    0
#define LLGO2_POLL_ERR_CLOSING 1
#define LLGO2_POLL_ERR_TIMEOUT 2

typedef struct llgo2_poll_desc {
    struct llgo2_poll_desc* free_next;
    int32_t          fd;
    uint8_t          use_fallback_poll;
    uint8_t          _pad[3];
    _Atomic int32_t  refcnt;  // 1 while open + 1 per active pollWait; recycled only at 0
    _Atomic int32_t  closing;
    _Atomic int64_t  rd; // read deadline (monotonic ns): 0=none, <0=expired
    _Atomic int64_t  wd; // write deadline (monotonic ns): 0=none, <0=expired
    _Atomic uint32_t rg; // 0=idle, 1=ready(edge arrived), 2=waiting on futex
    _Atomic uint32_t wg; // 0=idle, 1=ready(edge arrived), 2=waiting on futex
} llgo2_poll_desc;

#if LLGO2_HAS_PTHREAD
static llgo2_fast_mutex g_pd_mu = { 0 };
static llgo2_poll_desc* g_pd_free = NULL;

static _Atomic int32_t  g_netpoll_inited = 0; // 0=uninit, 1=initing, 2=ready, -1=detach-only
static int              g_netpoll_fd = -1;

static inline void pd_wake_slot(_Atomic uint32_t* slot) {
    if (atomic_exchange_explicit(slot, 1u, memory_order_acq_rel) == 2u) {
        llgo2_futex_wake(slot, 2);
    }
}

#if defined(LLGO2_NETPOLL_KQUEUE) || defined(LLGO2_NETPOLL_EPOLL)
static void* netpoll_loop_entry(void* arg) {
    (void)arg;
    __llgo2_tls_m_state = NULL;
    for (;;) {
#if defined(LLGO2_NETPOLL_KQUEUE)
        struct kevent evs[64];
        int n = kevent(g_netpoll_fd, NULL, 0, evs, 64, NULL);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            llgo2_poll_desc* pd = (llgo2_poll_desc*)evs[i].udata;
            if (!pd) continue;
            if (evs[i].filter == EVFILT_READ) {
                pd_wake_slot(&pd->rg);
            } else if (evs[i].filter == EVFILT_WRITE) {
                pd_wake_slot(&pd->wg);
            }
            if (evs[i].flags & (EV_EOF | EV_ERROR)) {
                pd_wake_slot(&pd->rg);
                pd_wake_slot(&pd->wg);
            }
        }
#elif defined(LLGO2_NETPOLL_EPOLL)
        struct epoll_event evs[64];
        int n = epoll_wait(g_netpoll_fd, evs, 64, -1);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < n; i++) {
            llgo2_poll_desc* pd = (llgo2_poll_desc*)evs[i].data.ptr;
            if (!pd) continue;
            uint32_t m = evs[i].events;
            if (m & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR)) {
                pd_wake_slot(&pd->rg);
            }
            if (m & (EPOLLOUT | EPOLLHUP | EPOLLERR)) {
                pd_wake_slot(&pd->wg);
            }
        }
#endif
    }
    return NULL;
}
#endif

static void netpoll_ensure_init(void) {
    int32_t st = atomic_load_explicit(&g_netpoll_inited, memory_order_acquire);
    if (__builtin_expect(st == 2 || st == -1, 1)) return;
    int32_t exp = 0;
    if (!atomic_compare_exchange_strong_explicit(&g_netpoll_inited, &exp, 1, memory_order_acq_rel, memory_order_acquire)) {
        while (atomic_load_explicit(&g_netpoll_inited, memory_order_acquire) == 1) {
            llgo2_cpu_pause();
        }
        return;
    }
    const char* mode = getenv("LLGO2_IO_MODE");
    if (mode && strcmp(mode, "detach") == 0) {
        atomic_store_explicit(&g_netpoll_inited, -1, memory_order_release);
        return;
    }
#if defined(LLGO2_NETPOLL_KQUEUE)
    int kq = kqueue();
    if (kq >= 0) {
        fcntl(kq, F_SETFD, FD_CLOEXEC);
        g_netpoll_fd = kq;
        pthread_t tid;
        if (pthread_create(&tid, NULL, netpoll_loop_entry, NULL) == 0) {
            pthread_detach(tid);
            atomic_store_explicit(&g_netpoll_inited, 2, memory_order_release);
            return;
        }
        close(kq);
        g_netpoll_fd = -1;
    }
#elif defined(LLGO2_NETPOLL_EPOLL)
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep >= 0) {
        g_netpoll_fd = ep;
        pthread_t tid;
        if (pthread_create(&tid, NULL, netpoll_loop_entry, NULL) == 0) {
            pthread_detach(tid);
            atomic_store_explicit(&g_netpoll_inited, 2, memory_order_release);
            return;
        }
        close(ep);
        g_netpoll_fd = -1;
    }
#endif
    atomic_store_explicit(&g_netpoll_inited, -1, memory_order_release);
}

static llgo2_poll_desc* pd_alloc(int32_t fd) {
    llgo2_fast_lock(&g_pd_mu);
    llgo2_poll_desc* pd = g_pd_free;
    if (pd) {
        g_pd_free = pd->free_next;
    }
    llgo2_fast_unlock(&g_pd_mu);
    if (!pd) {
        pd = (llgo2_poll_desc*)calloc(1, sizeof(llgo2_poll_desc));
    }
    pd->free_next = NULL;
    pd->fd = fd;
    pd->use_fallback_poll = 0;
    atomic_store_explicit(&pd->refcnt, 1, memory_order_relaxed);
    atomic_store_explicit(&pd->closing, 0, memory_order_relaxed);
    atomic_store_explicit(&pd->rd, 0, memory_order_relaxed);
    atomic_store_explicit(&pd->wd, 0, memory_order_relaxed);
    atomic_store_explicit(&pd->rg, 0u, memory_order_relaxed);
    atomic_store_explicit(&pd->wg, 0u, memory_order_relaxed);
    return pd;
}

static inline void pd_release(llgo2_poll_desc* pd) {
    if (atomic_fetch_sub_explicit(&pd->refcnt, 1, memory_order_acq_rel) == 1) {
        llgo2_fast_lock(&g_pd_mu);
        pd->free_next = g_pd_free;
        g_pd_free = pd;
        llgo2_fast_unlock(&g_pd_mu);
    }
}

LLGO2_COLD_SIZE void* __llgo2_netpoll_open(int32_t fd) {
    netpoll_ensure_init();
    __llgo2_sched_ensure_bg();
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    llgo2_poll_desc* pd = pd_alloc(fd);
    if (atomic_load_explicit(&g_netpoll_inited, memory_order_acquire) != 2) {
        pd->use_fallback_poll = 1;
        return pd;
    }
#if defined(LLGO2_NETPOLL_KQUEUE)
    struct kevent evs[2];
    EV_SET(&evs[0], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_CLEAR | EV_RECEIPT, 0, 0, pd);
    EV_SET(&evs[1], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_CLEAR | EV_RECEIPT, 0, 0, pd);
    int rc = kevent(g_netpoll_fd, evs, 2, evs, 2, NULL);
    if (rc < 0 || ((evs[0].flags & EV_ERROR) && evs[0].data != 0 &&
                   (evs[1].flags & EV_ERROR) && evs[1].data != 0)) {
        pd->use_fallback_poll = 1;
    }
#elif defined(LLGO2_NETPOLL_EPOLL)
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
    ev.data.ptr = pd;
    if (epoll_ctl(g_netpoll_fd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        pd->use_fallback_poll = 1;
    }
#else
    pd->use_fallback_poll = 1;
#endif
    return pd;
}

void __llgo2_netpoll_unblock(void* ctx) {
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_store_explicit(&pd->closing, 1, memory_order_release);
    pd_wake_slot(&pd->rg);
    pd_wake_slot(&pd->wg);
}

void __llgo2_netpoll_close(void* ctx) {
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_store_explicit(&pd->closing, 1, memory_order_release);
    if (!pd->use_fallback_poll && atomic_load_explicit(&g_netpoll_inited, memory_order_acquire) == 2) {
#if defined(LLGO2_NETPOLL_KQUEUE)
        struct kevent evs[2];
        EV_SET(&evs[0], (uintptr_t)pd->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        EV_SET(&evs[1], (uintptr_t)pd->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        kevent(g_netpoll_fd, evs, 2, NULL, 0, NULL);
#elif defined(LLGO2_NETPOLL_EPOLL)
        epoll_ctl(g_netpoll_fd, EPOLL_CTL_DEL, pd->fd, NULL);
#endif
    }
    pd_wake_slot(&pd->rg);
    pd_wake_slot(&pd->wg);
    // Recycle pd only once open ref + all active pollWait callers have exited.
    pd_release(pd);
}

int32_t __llgo2_netpoll_reset(void* ctx, int32_t mode) {
    if (!ctx) return LLGO2_POLL_ERR_CLOSING;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
        return LLGO2_POLL_ERR_CLOSING;
    }
    if (mode == 'r' && atomic_load_explicit(&pd->rd, memory_order_acquire) < 0) {
        return LLGO2_POLL_ERR_TIMEOUT;
    }
    if (mode == 'w' && atomic_load_explicit(&pd->wd, memory_order_acquire) < 0) {
        return LLGO2_POLL_ERR_TIMEOUT;
    }
    return LLGO2_POLL_NO_ERROR;
}

void __llgo2_netpoll_set_deadline(void* ctx, int64_t d, int32_t mode) {
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    int64_t deadline = 0;
    if (d > 0) {
        deadline = __llgo2_time_ns() + d;
        if (deadline <= 0) deadline = INT64_MAX;
    } else if (d < 0) {
        deadline = -1;
    }
    if (mode == 'r' || mode == ('r' + 'w')) {
        atomic_store_explicit(&pd->rd, deadline, memory_order_release);
        if (deadline != 0) pd_wake_slot(&pd->rg);
    }
    if (mode == 'w' || mode == ('r' + 'w')) {
        atomic_store_explicit(&pd->wd, deadline, memory_order_release);
        if (deadline != 0) pd_wake_slot(&pd->wg);
    }
}

static int32_t netpoll_wait_fallback(llgo2_poll_desc* pd, int32_t mode) {
    short ev = (mode == 'w') ? POLLOUT : POLLIN;
    __llgo2_entersyscall();
    for (;;) {
        if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0 || g_sched_done) {
            __llgo2_exitsyscall();
            return LLGO2_POLL_ERR_CLOSING;
        }
        int64_t dl = (mode == 'w')
            ? atomic_load_explicit(&pd->wd, memory_order_acquire)
            : atomic_load_explicit(&pd->rd, memory_order_acquire);
        if (dl < 0) {
            __llgo2_exitsyscall();
            return LLGO2_POLL_ERR_TIMEOUT;
        }
        int timeout_ms = 5;
        if (dl > 0) {
            int64_t rem = dl - __llgo2_time_ns();
            if (rem <= 0) {
                __llgo2_exitsyscall();
                return LLGO2_POLL_ERR_TIMEOUT;
            }
            int64_t ms = (rem + 999999) / 1000000;
            if (ms < 1) ms = 1;
            if (ms < timeout_ms) timeout_ms = (int)ms;
        }
        struct pollfd pfd = { pd->fd, ev, 0 };
        int n = poll(&pfd, 1, timeout_ms);
        if (n > 0) {
            if (pfd.revents & POLLNVAL) {
                __llgo2_exitsyscall();
                return LLGO2_POLL_ERR_CLOSING;
            }
            if (pfd.revents & (ev | POLLERR | POLLHUP)) {
                __llgo2_exitsyscall();
                return LLGO2_POLL_NO_ERROR;
            }
        }
    }
}

int32_t __llgo2_netpoll_wait(void* ctx, int32_t mode) {
    if (!ctx) return LLGO2_POLL_ERR_CLOSING;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_fetch_add_explicit(&pd->refcnt, 1, memory_order_acquire);
    if (pd->use_fallback_poll) {
        int32_t rc = netpoll_wait_fallback(pd, mode);
        pd_release(pd);
        return rc;
    }
    _Atomic uint32_t* slot = (mode == 'w') ? &pd->wg : &pd->rg;
    _Atomic int64_t* dlp = (mode == 'w') ? &pd->wd : &pd->rd;

    // Fast path: check closing/deadline first, then edge-triggered readiness!
    if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
        pd_release(pd);
        return LLGO2_POLL_ERR_CLOSING;
    }
    {
        int64_t dl0 = atomic_load_explicit(dlp, memory_order_acquire);
        if (dl0 < 0 || (dl0 > 0 && __llgo2_time_ns() >= dl0)) {
            pd_release(pd);
            return LLGO2_POLL_ERR_TIMEOUT;
        }
    }
    uint32_t cur = atomic_load_explicit(slot, memory_order_acquire);
    if (cur == 1u) {
        if (atomic_compare_exchange_strong_explicit(slot, &cur, 0u, memory_order_acq_rel, memory_order_relaxed)) {
            int32_t rc = LLGO2_POLL_NO_ERROR;
            if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
                rc = LLGO2_POLL_ERR_CLOSING;
            } else {
                int64_t dl = atomic_load_explicit(dlp, memory_order_acquire);
                if (dl < 0 || (dl > 0 && __llgo2_time_ns() >= dl)) rc = LLGO2_POLL_ERR_TIMEOUT;
            }
            pd_release(pd);
            return rc;
        }
    }

    __llgo2_entersyscall();
    int32_t res = LLGO2_POLL_NO_ERROR;
    for (;;) {
        if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0 || g_sched_done) {
            res = LLGO2_POLL_ERR_CLOSING;
            break;
        }
        int64_t dl = atomic_load_explicit(dlp, memory_order_acquire);
        if (dl < 0) {
            res = LLGO2_POLL_ERR_TIMEOUT;
            break;
        }
        int64_t wait_ns = 0; // infinite until kevent/epoll or unblock/deadline wakes futex
        if (dl > 0) {
            wait_ns = dl - __llgo2_time_ns();
            if (wait_ns <= 0) {
                res = LLGO2_POLL_ERR_TIMEOUT;
                break;
            }
        }
        uint32_t exp = 0u;
        if (atomic_compare_exchange_strong_explicit(slot, &exp, 2u, memory_order_acq_rel, memory_order_acquire)) {
            // Re-check BOTH closing AND deadline after publishing waiting state (2)
            // so concurrent pollUnblock / pollSetDeadline cannot be missed!
            if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
                atomic_store_explicit(slot, 0u, memory_order_release);
                res = LLGO2_POLL_ERR_CLOSING;
                break;
            }
            int64_t dlChk = atomic_load_explicit(dlp, memory_order_acquire);
            if (dlChk < 0 || (dlChk > 0 && __llgo2_time_ns() >= dlChk)) {
                atomic_store_explicit(slot, 0u, memory_order_release);
                res = LLGO2_POLL_ERR_TIMEOUT;
                break;
            }
            llgo2_futex_wait_timeout(slot, 2u, wait_ns);
            uint32_t after = atomic_exchange_explicit(slot, 0u, memory_order_acq_rel);
            if (after == 1u) {
                if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
                    res = LLGO2_POLL_ERR_CLOSING;
                } else {
                    int64_t dl2 = atomic_load_explicit(dlp, memory_order_acquire);
                    if (dl2 < 0 || (dl2 > 0 && __llgo2_time_ns() >= dl2)) {
                        res = LLGO2_POLL_ERR_TIMEOUT;
                    } else {
                        res = LLGO2_POLL_NO_ERROR;
                    }
                }
                break;
            }
            continue;
        }
        if (exp == 1u) {
            if (atomic_compare_exchange_strong_explicit(slot, &exp, 0u, memory_order_acq_rel, memory_order_relaxed)) {
                if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
                    res = LLGO2_POLL_ERR_CLOSING;
                } else {
                    int64_t dl2 = atomic_load_explicit(dlp, memory_order_acquire);
                    if (dl2 < 0 || (dl2 > 0 && __llgo2_time_ns() >= dl2)) {
                        res = LLGO2_POLL_ERR_TIMEOUT;
                    } else {
                        res = LLGO2_POLL_NO_ERROR;
                    }
                }
                break;
            }
        } else {
            llgo2_futex_wait_timeout(slot, exp, wait_ns > 0 && wait_ns < 1000000 ? wait_ns : 1000000);
        }
    }
    __llgo2_exitsyscall();
    pd_release(pd);
    return res;
}
#else
LLGO2_COLD_SIZE void* __llgo2_netpoll_open(int32_t fd) { (void)fd; return NULL; }
void __llgo2_netpoll_unblock(void* ctx) { (void)ctx; }
void __llgo2_netpoll_close(void* ctx) { (void)ctx; }
int32_t __llgo2_netpoll_reset(void* ctx, int32_t mode) { (void)ctx; (void)mode; return LLGO2_POLL_ERR_CLOSING; }
void __llgo2_netpoll_set_deadline(void* ctx, int64_t d, int32_t mode) { (void)ctx; (void)d; (void)mode; }
int32_t __llgo2_netpoll_wait(void* ctx, int32_t mode) { (void)ctx; (void)mode; return LLGO2_POLL_ERR_CLOSING; }
#endif
