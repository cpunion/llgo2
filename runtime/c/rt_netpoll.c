// Dual-Mode I/O & Scheduling Runtime:
//   Mode 1: Event-Driven kqueue (Darwin/BSD) / epoll (Linux) Netpoller with
//           edge-triggered EV_CLEAR/EPOLLET + timed OS futex wakeups (microsecond latency,
//           zero 1ms poll(2) loop, instant pollUnblock/pollClose wakeup).
//   Mode 2: Go-style Detach-M (entersyscall/exitsyscall P-handoff) for blocking
//           syscalls, CGo, non-pollable fds, and optional LLGO2_IO_MODE=detach.

#if LLGO2_HAS_WINDOWS
#define LLGO2_NETPOLL_IOCP 1
#elif LLGO2_HAS_PTHREAD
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
#if LLGO2_HAS_GMP
    if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0 && my_m) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_p_release_for_syscall)
#endif
            llgo2_p_release_for_syscall(my_m);
    }
#endif
}

void __llgo2_exitsyscall(void) {
    llgo2_m_state* my_m = __llgo2_cur_m();
    llgo2_m_exit_gc_idle(my_m);
#if LLGO2_HAS_GMP
    if (atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0 && my_m) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_p_reacquire_from_syscall)
#endif
            llgo2_p_reacquire_from_syscall(my_m);
    }
#endif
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
static llgo2_fast_mutex g_notify_coro_mu = { 0 };
static llgo2_coro*      g_notify_coro_head = NULL;

uint32_t __llgo2_notify_add(void* lp) {
    if (!lp) return 0;
    llgo2_notify_list* l = (llgo2_notify_list*)lp;
    return atomic_fetch_add_explicit(&l->wait, 1u, memory_order_acq_rel);
}

void __llgo2_notify_wait(void* lp, uint32_t ticket);

static int32_t notify_wait_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame; (void)ret_out;
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return 0;
    void* lp = cur->leaf_notify_lp;
    uint32_t ticket = cur->leaf_notify_ticket;
    if (!lp) return 0;
    llgo2_notify_list* l = (llgo2_notify_list*)lp;
    uint32_t n = atomic_load_explicit(&l->notify, memory_order_acquire);
    if ((int32_t)(ticket - n) < 0) {
        cur->leaf_notify_lp = NULL;
        return 0;
    }
    __llgo2_tls.susp_frame = NULL;
    __llgo2_notify_wait(lp, ticket);
    if (__llgo2_tls.susp_frame != NULL) {
        __llgo2_tls.susp_frame = NULL;
        return 1;
    }
    cur->leaf_notify_lp = NULL;
    return 0;
}

static void notify_wake_coros_locked(void* lp, uint32_t notify_val) {
    llgo2_coro* woken = NULL;
    llgo2_coro** pp = &g_notify_coro_head;
    while (*pp != NULL) {
        llgo2_coro* c = *pp;
        if (c->leaf_notify_lp == lp && (int32_t)(c->leaf_notify_ticket - notify_val) < 0) {
            *pp = c->leaf_notify_next;
            c->leaf_notify_next = woken;
            woken = c;
        } else {
            pp = &c->leaf_notify_next;
        }
    }
    llgo2_fast_unlock(&g_notify_coro_mu);
    while (woken != NULL) {
        llgo2_coro* next = woken->leaf_notify_next;
        woken->leaf_notify_next = NULL;
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_goready)
#endif
            llgo2_goready(woken);
        woken = next;
    }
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
    if ((int32_t)(ticket - atomic_load_explicit(&l->notify, memory_order_acquire)) < 0) {
        return;
    }
#if LLGO2_HAS_GMP
    llgo2_coro* cur = tls_cur_coro;
    if (cur != NULL && __llgo2_tls.no_suspend_depth == 0 &&
        atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
        llgo2_fast_lock(&g_notify_coro_mu);
        if ((int32_t)(ticket - atomic_load_explicit(&l->notify, memory_order_acquire)) < 0) {
            llgo2_fast_unlock(&g_notify_coro_mu);
            return;
        }
        cur->leaf_notify_lp = lp;
        cur->leaf_notify_ticket = ticket;
        cur->leaf_notify_next = g_notify_coro_head;
        g_notify_coro_head = cur;
        cur->leaf_frame.child = NULL;
        cur->leaf_frame.resume_fn = notify_wait_leaf_resume;
        cur->leaf_frame.state = 1;
        cur->leaf_frame.flags = 0;
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_SEMACQUIRE, memory_order_release);
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        llgo2_fast_unlock(&g_notify_coro_mu);
        __llgo2_tls.susp_frame = &cur->leaf_frame;
        return;
    }
#endif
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
        if (__atomic_load_n(&g_notify_coro_head, __ATOMIC_ACQUIRE) != NULL) {
            llgo2_fast_lock(&g_notify_coro_mu);
            notify_wake_coros_locked(lp, w);
        }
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
        uint32_t next_n = n + 1u;
        if (atomic_compare_exchange_weak_explicit(&l->notify, &n, next_n, memory_order_acq_rel, memory_order_relaxed)) {
            if (__atomic_load_n(&g_notify_coro_head, __ATOMIC_ACQUIRE) != NULL) {
                llgo2_fast_lock(&g_notify_coro_mu);
                notify_wake_coros_locked(lp, next_n);
            }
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
    uintptr_t        fd;
    uint8_t          use_fallback_poll;
    uint8_t          _pad[7];
    _Atomic int32_t  refcnt;  // 1 while open + 1 per active pollWait; recycled only at 0
    _Atomic int32_t  closing;
    _Atomic int64_t    rd; // read deadline (monotonic ns): 0=none, <0=expired
    _Atomic int64_t    wd; // write deadline (monotonic ns): 0=none, <0=expired
    _Atomic uintptr_t  rg; // 0=idle, 1=ready(edge/IOCP), 2=futex, >2=parked llgo2_coro*
    _Atomic uintptr_t  wg; // 0=idle, 1=ready(edge/IOCP), 2=futex, >2=parked llgo2_coro*
} llgo2_poll_desc;

#if LLGO2_HAS_OS
static llgo2_fast_mutex g_pd_mu = { 0 };
static llgo2_poll_desc* g_pd_free = NULL;

static _Atomic int32_t  g_netpoll_inited = 0; // 0=uninit, 1=initing, 2=ready, -1=detach-only
#if defined(LLGO2_NETPOLL_IOCP)
static HANDLE           g_netpoll_iocp = NULL;
// Matches Go internal/poll.operation prefix on 64-bit Windows:
//   OVERLAPPED (32B) + runtimeCtx (uintptr, +32) + mode (int32, +40)
typedef struct llgo2_win_poll_op {
    OVERLAPPED ov;
    void*      runtime_ctx;
    int32_t    mode;
} llgo2_win_poll_op;
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(sizeof(OVERLAPPED) == 32, "Windows OVERLAPPED size");
_Static_assert(offsetof(llgo2_win_poll_op, runtime_ctx) == 32, "win_poll_op.runtime_ctx offset");
_Static_assert(offsetof(llgo2_win_poll_op, mode) == 40, "win_poll_op.mode offset");
#endif
#else
static int              g_netpoll_fd = -1;
#endif

static inline void pd_wake_slot(_Atomic uintptr_t* slot) {
    uintptr_t old = atomic_exchange_explicit(slot, (uintptr_t)1u, memory_order_acq_rel);
    if (old > (uintptr_t)2u) {
#ifndef LLGO2_RT_SINGLE_TU
        if (llgo2_goready)
#endif
            llgo2_goready((llgo2_coro*)old);
    } else if (old == (uintptr_t)2u) {
        llgo2_futex_wake((_Atomic uint32_t*)slot, 2);
    }
}

// Wake waiter due to close/deadline without fabricating a real I/O completion token (1).
static inline void pd_wake_slot_err(_Atomic uintptr_t* slot) {
    uintptr_t cur = atomic_load_explicit(slot, memory_order_acquire);
    while (cur >= (uintptr_t)2u) {
        if (atomic_compare_exchange_weak_explicit(slot, &cur, (uintptr_t)0u, memory_order_acq_rel, memory_order_acquire)) {
            if (cur > (uintptr_t)2u) {
#ifndef LLGO2_RT_SINGLE_TU
                if (llgo2_goready)
#endif
                    llgo2_goready((llgo2_coro*)cur);
            } else {
                llgo2_futex_wake((_Atomic uint32_t*)slot, 2);
            }
            return;
        }
    }
}

#if defined(LLGO2_NETPOLL_KQUEUE) || defined(LLGO2_NETPOLL_EPOLL) || defined(LLGO2_NETPOLL_IOCP)
static void* netpoll_loop_entry(void* arg) {
    (void)arg;
    __llgo2_tls_m_state = NULL;
    for (;;) {
#if defined(LLGO2_NETPOLL_IOCP)
        OVERLAPPED_ENTRY evs[64];
        ULONG n = 0;
        if (!GetQueuedCompletionStatusEx(g_netpoll_iocp, evs, 64, &n, INFINITE, FALSE)) {
            DWORD err = GetLastError();
            if (err == WAIT_TIMEOUT || err == WAIT_IO_COMPLETION) continue;
            break;
        }
        for (ULONG i = 0; i < n; i++) {
            llgo2_poll_desc* pd = (llgo2_poll_desc*)(uintptr_t)evs[i].lpCompletionKey;
            llgo2_win_poll_op* op = (llgo2_win_poll_op*)evs[i].lpOverlapped;
            if (!pd || !op || op->runtime_ctx != (void*)pd) continue;
            if (op->mode == 'w') {
                pd_wake_slot(&pd->wg);
            } else if (op->mode == 'r') {
                pd_wake_slot(&pd->rg);
            }
        }
#elif defined(LLGO2_NETPOLL_KQUEUE)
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
#if defined(LLGO2_NETPOLL_IOCP)
    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (iocp != NULL) {
        g_netpoll_iocp = iocp;
        if (llgo2_os_thread_spawn(netpoll_loop_entry, NULL, 0)) {
            atomic_store_explicit(&g_netpoll_inited, 2, memory_order_release);
            return;
        }
        CloseHandle(iocp);
        g_netpoll_iocp = NULL;
    }
#elif defined(LLGO2_NETPOLL_KQUEUE)
    int kq = kqueue();
    if (kq >= 0) {
        fcntl(kq, F_SETFD, FD_CLOEXEC);
        g_netpoll_fd = kq;
        if (llgo2_os_thread_spawn(netpoll_loop_entry, NULL, 0)) {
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
        if (llgo2_os_thread_spawn(netpoll_loop_entry, NULL, 0)) {
            atomic_store_explicit(&g_netpoll_inited, 2, memory_order_release);
            return;
        }
        close(ep);
        g_netpoll_fd = -1;
    }
#endif
    atomic_store_explicit(&g_netpoll_inited, -1, memory_order_release);
}

static llgo2_poll_desc* pd_alloc(uintptr_t fd) {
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

LLGO2_COLD_SIZE void* __llgo2_netpoll_open_ex(uintptr_t fd, int32_t* out_errno) {
    if (out_errno) *out_errno = 0;
    netpoll_ensure_init();
    __llgo2_sched_ensure_bg();
#if defined(LLGO2_NETPOLL_IOCP)
    if (atomic_load_explicit(&g_netpoll_inited, memory_order_acquire) != 2 || g_netpoll_iocp == NULL) {
        if (out_errno) *out_errno = (int32_t)ERROR_INVALID_HANDLE;
        return NULL;
    }
    llgo2_poll_desc* pd = pd_alloc(fd);
    if (CreateIoCompletionPort((HANDLE)fd, g_netpoll_iocp, (ULONG_PTR)pd, 0) == NULL) {
        if (out_errno) *out_errno = (int32_t)GetLastError();
        pd_release(pd);
        return NULL;
    }
    return pd;
#else
    int ifd = (int)fd;
    int flags = fcntl(ifd, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
        fcntl(ifd, F_SETFL, flags | O_NONBLOCK);
    }
    llgo2_poll_desc* pd = pd_alloc(fd);
    if (atomic_load_explicit(&g_netpoll_inited, memory_order_acquire) != 2) {
        pd->use_fallback_poll = 1;
        return pd;
    }
#if defined(LLGO2_NETPOLL_KQUEUE)
    struct kevent evs[2];
    EV_SET(&evs[0], fd, EVFILT_READ, EV_ADD | EV_CLEAR | EV_RECEIPT, 0, 0, pd);
    EV_SET(&evs[1], fd, EVFILT_WRITE, EV_ADD | EV_CLEAR | EV_RECEIPT, 0, 0, pd);
    int rc = kevent(g_netpoll_fd, evs, 2, evs, 2, NULL);
    if (rc < 0 || ((evs[0].flags & EV_ERROR) && evs[0].data != 0 &&
                   (evs[1].flags & EV_ERROR) && evs[1].data != 0)) {
        pd->use_fallback_poll = 1;
    }
#elif defined(LLGO2_NETPOLL_EPOLL)
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
    ev.data.ptr = pd;
    if (epoll_ctl(g_netpoll_fd, EPOLL_CTL_ADD, ifd, &ev) != 0) {
        int err = errno;
        if (err == EPERM) {
            if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
                fcntl(ifd, F_SETFL, flags);
            }
            if (out_errno) *out_errno = err;
            pd_release(pd);
            return NULL;
        }
        pd->use_fallback_poll = 1;
    }
#else
    pd->use_fallback_poll = 1;
#endif
    return pd;
#endif
}

LLGO2_COLD_SIZE void* __llgo2_netpoll_open(int32_t fd) {
    int32_t err = 0;
    return __llgo2_netpoll_open_ex((uintptr_t)(intptr_t)fd, &err);
}

void __llgo2_netpoll_unblock(void* ctx) {
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_store_explicit(&pd->closing, 1, memory_order_release);
    pd_wake_slot_err(&pd->rg);
    pd_wake_slot_err(&pd->wg);
}

void __llgo2_netpoll_close(void* ctx) {
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_store_explicit(&pd->closing, 1, memory_order_release);
    if (!pd->use_fallback_poll && atomic_load_explicit(&g_netpoll_inited, memory_order_acquire) == 2) {
#if defined(LLGO2_NETPOLL_KQUEUE)
        struct kevent evs[2];
        EV_SET(&evs[0], pd->fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        EV_SET(&evs[1], pd->fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        kevent(g_netpoll_fd, evs, 2, NULL, 0, NULL);
#elif defined(LLGO2_NETPOLL_EPOLL)
        epoll_ctl(g_netpoll_fd, EPOLL_CTL_DEL, (int)pd->fd, NULL);
#endif
    }
    pd_wake_slot_err(&pd->rg);
    pd_wake_slot_err(&pd->wg);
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
        atomic_fetch_add_explicit(&pd->refcnt, 1, memory_order_acquire);
    } else if (d < 0) {
        deadline = -1;
    }
    if (mode == 'r' || mode == ('r' + 'w')) {
        atomic_store_explicit(&pd->rd, deadline, memory_order_release);
        if (deadline < 0) pd_wake_slot_err(&pd->rg);
    }
    if (mode == 'w' || mode == ('r' + 'w')) {
        atomic_store_explicit(&pd->wd, deadline, memory_order_release);
        if (deadline < 0) pd_wake_slot_err(&pd->wg);
    }
}

void __llgo2_netpoll_wake_deadline(void* ctx, int32_t mode) {
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    if (atomic_load_explicit(&pd->closing, memory_order_acquire) == 0) {
        int64_t now = __llgo2_time_ns();
        if (mode == 'r' || mode == ('r' + 'w')) {
            int64_t rd = atomic_load_explicit(&pd->rd, memory_order_acquire);
            if (rd < 0 || (rd > 0 && now >= rd)) pd_wake_slot_err(&pd->rg);
        }
        if (mode == 'w' || mode == ('r' + 'w')) {
            int64_t wd = atomic_load_explicit(&pd->wd, memory_order_acquire);
            if (wd < 0 || (wd > 0 && now >= wd)) pd_wake_slot_err(&pd->wg);
        }
    }
    pd_release(pd);
}

static int32_t netpoll_wait_fallback(llgo2_poll_desc* pd, int32_t mode) {
#if LLGO2_HAS_PTHREAD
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
        struct pollfd pfd = { (int)pd->fd, ev, 0 };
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
#else
    (void)pd; (void)mode;
    return LLGO2_POLL_ERR_CLOSING;
#endif
}

static int32_t netpoll_wait_coro_step(llgo2_poll_desc* pd, int32_t mode, bool* out_parked) {
    *out_parked = false;
    _Atomic uintptr_t* slot = (mode == 'w') ? &pd->wg : &pd->rg;
    _Atomic int64_t* dlp = (mode == 'w') ? &pd->wd : &pd->rd;
    llgo2_coro* cur = tls_cur_coro;
    for (;;) {
        if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0 || g_sched_done) {
            return LLGO2_POLL_ERR_CLOSING;
        }
        int64_t dl = atomic_load_explicit(dlp, memory_order_acquire);
        if (dl < 0 || (dl > 0 && __llgo2_time_ns() >= dl)) {
            return LLGO2_POLL_ERR_TIMEOUT;
        }
        uintptr_t cur_v = atomic_load_explicit(slot, memory_order_acquire);
        if (cur_v == (uintptr_t)1u) {
            if (atomic_compare_exchange_strong_explicit(slot, &cur_v, (uintptr_t)0u, memory_order_acq_rel, memory_order_relaxed)) {
#if defined(LLGO2_NETPOLL_IOCP)
                // On Windows IOCP, token 1 corresponds 1-to-1 to a completed OVERLAPPED I/O.
                // Once consumed, returning an error would cause internal/poll/fd_windows.go
                // to invoke runtime_pollWaitCanceled and block forever for a second packet.
                return LLGO2_POLL_NO_ERROR;
#else
                if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) return LLGO2_POLL_ERR_CLOSING;
                int64_t dl2 = atomic_load_explicit(dlp, memory_order_acquire);
                if (dl2 < 0 || (dl2 > 0 && __llgo2_time_ns() >= dl2)) return LLGO2_POLL_ERR_TIMEOUT;
                return LLGO2_POLL_NO_ERROR;
#endif
            }
            continue;
        }
        // Park stackless coroutine directly in slot (ZERO OS thread blocked!).
        cur->leaf_arg0 = pd;
        cur->leaf_arg1 = (uint64_t)(uint32_t)mode;
        atomic_store_explicit(&cur->wait_reason, LLGO2_WAIT_NETPOLL, memory_order_release);
        atomic_store_explicit(&cur->g_state, LLGO2_G_PARKING, memory_order_release);
        uintptr_t exp = (uintptr_t)0u;
        if (atomic_compare_exchange_strong_explicit(slot, &exp, (uintptr_t)cur, memory_order_acq_rel, memory_order_acquire)) {
            bool closed_now = (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0);
            int64_t dl_chk = atomic_load_explicit(dlp, memory_order_acquire);
            bool expired_now = (dl_chk < 0 || (dl_chk > 0 && __llgo2_time_ns() >= dl_chk));
            if (closed_now || expired_now) {
                uintptr_t me = (uintptr_t)cur;
                if (atomic_compare_exchange_strong_explicit(slot, &me, (uintptr_t)0u, memory_order_acq_rel, memory_order_acquire)) {
                    atomic_store_explicit(&cur->g_state, LLGO2_G_RUNNING, memory_order_release);
                    cur->leaf_arg0 = NULL;
                    return closed_now ? LLGO2_POLL_ERR_CLOSING : LLGO2_POLL_ERR_TIMEOUT;
                }
            }
            *out_parked = true;
            return LLGO2_POLL_NO_ERROR;
        }
        atomic_store_explicit(&cur->g_state, LLGO2_G_RUNNING, memory_order_release);
    }
}

static int32_t netpoll_wait_leaf_resume(void* leaf_frame, void* ret_out) {
    (void)leaf_frame;
    llgo2_coro* cur = tls_cur_coro;
    if (!cur) return 0;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)cur->leaf_arg0;
    int32_t mode = (int32_t)(uint32_t)cur->leaf_arg1;
    if (!pd) {
        if (ret_out) *(intptr_t*)ret_out = (intptr_t)LLGO2_POLL_ERR_CLOSING;
        return 0;
    }
    bool parked = false;
    int32_t rc = netpoll_wait_coro_step(pd, mode, &parked);
    if (parked) {
        return 1;
    }
    cur->leaf_arg0 = NULL;
    pd_release(pd);
    if (ret_out) *(intptr_t*)ret_out = (intptr_t)rc;
    return 0;
}

intptr_t __llgo2_netpoll_wait(void* ctx, int32_t mode) {
    if (!ctx) return LLGO2_POLL_ERR_CLOSING;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_fetch_add_explicit(&pd->refcnt, 1, memory_order_acquire);
    if (pd->use_fallback_poll) {
        int32_t rc = netpoll_wait_fallback(pd, mode);
        pd_release(pd);
        return rc;
    }
    _Atomic uintptr_t* slot = (mode == 'w') ? &pd->wg : &pd->rg;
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
    uintptr_t cur_v = atomic_load_explicit(slot, memory_order_acquire);
    if (cur_v == (uintptr_t)1u) {
        if (atomic_compare_exchange_strong_explicit(slot, &cur_v, (uintptr_t)0u, memory_order_acq_rel, memory_order_relaxed)) {
#if defined(LLGO2_NETPOLL_IOCP)
            pd_release(pd);
            return LLGO2_POLL_NO_ERROR;
#else
            int32_t rc = LLGO2_POLL_NO_ERROR;
            if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
                rc = LLGO2_POLL_ERR_CLOSING;
            } else {
                int64_t dl = atomic_load_explicit(dlp, memory_order_acquire);
                if (dl < 0 || (dl > 0 && __llgo2_time_ns() >= dl)) rc = LLGO2_POLL_ERR_TIMEOUT;
            }
            pd_release(pd);
            return rc;
#endif
        }
    }

#if LLGO2_HAS_GMP
    llgo2_coro* cur_g = tls_cur_coro;
    if (cur_g != NULL && __llgo2_tls.no_suspend_depth == 0 &&
        atomic_load_explicit(&g_gmp_active, memory_order_relaxed) != 0u) {
        bool parked = false;
        int32_t rc = netpoll_wait_coro_step(pd, mode, &parked);
        if (parked) {
            cur_g->leaf_frame.child = NULL;
            cur_g->leaf_frame.resume_fn = netpoll_wait_leaf_resume;
            cur_g->leaf_frame.state = 1;
            cur_g->leaf_frame.flags = 0;
            __llgo2_tls.susp_frame = &cur_g->leaf_frame;
            return 0;
        }
        cur_g->leaf_arg0 = NULL;
        pd_release(pd);
        return rc;
    }
#endif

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
        int64_t wait_ns = 0;
        if (dl > 0) {
            wait_ns = dl - __llgo2_time_ns();
            if (wait_ns <= 0) {
                res = LLGO2_POLL_ERR_TIMEOUT;
                break;
            }
        }
        uintptr_t exp = (uintptr_t)0u;
        if (atomic_compare_exchange_strong_explicit(slot, &exp, (uintptr_t)2u, memory_order_acq_rel, memory_order_acquire)) {
            if (atomic_load_explicit(&pd->closing, memory_order_acquire) != 0) {
                atomic_store_explicit(slot, (uintptr_t)0u, memory_order_release);
                res = LLGO2_POLL_ERR_CLOSING;
                break;
            }
            int64_t dlChk = atomic_load_explicit(dlp, memory_order_acquire);
            if (dlChk < 0 || (dlChk > 0 && __llgo2_time_ns() >= dlChk)) {
                atomic_store_explicit(slot, (uintptr_t)0u, memory_order_release);
                res = LLGO2_POLL_ERR_TIMEOUT;
                break;
            }
            llgo2_futex_wait_timeout((_Atomic uint32_t*)slot, 2u, wait_ns);
            uintptr_t after = atomic_exchange_explicit(slot, (uintptr_t)0u, memory_order_acq_rel);
            if (after == (uintptr_t)1u) {
#if defined(LLGO2_NETPOLL_IOCP)
                res = LLGO2_POLL_NO_ERROR;
#else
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
#endif
                break;
            }
            continue;
        }
        if (exp == (uintptr_t)1u) {
            if (atomic_compare_exchange_strong_explicit(slot, &exp, (uintptr_t)0u, memory_order_acq_rel, memory_order_relaxed)) {
#if defined(LLGO2_NETPOLL_IOCP)
                res = LLGO2_POLL_NO_ERROR;
#else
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
#endif
                break;
            }
        } else {
            llgo2_futex_wait_timeout((_Atomic uint32_t*)slot, (uint32_t)exp, wait_ns > 0 && wait_ns < 1000000 ? wait_ns : 1000000);
        }
    }
    __llgo2_exitsyscall();
    pd_release(pd);
    return res;
}

void __llgo2_netpoll_wait_canceled(void* ctx, int32_t mode) {
#if defined(LLGO2_NETPOLL_IOCP)
    if (!ctx) return;
    llgo2_poll_desc* pd = (llgo2_poll_desc*)ctx;
    atomic_fetch_add_explicit(&pd->refcnt, 1, memory_order_acquire);
    _Atomic uintptr_t* slot = (mode == 'w') ? &pd->wg : &pd->rg;
    __llgo2_entersyscall();
    for (;;) {
        uintptr_t cur = atomic_load_explicit(slot, memory_order_acquire);
        if (cur == (uintptr_t)1u) {
            if (atomic_compare_exchange_strong_explicit(slot, &cur, (uintptr_t)0u, memory_order_acq_rel, memory_order_relaxed)) {
                break;
            }
            continue;
        }
        uintptr_t exp = (uintptr_t)0u;
        if (atomic_compare_exchange_strong_explicit(slot, &exp, (uintptr_t)2u, memory_order_acq_rel, memory_order_acquire)) {
            llgo2_futex_wait((_Atomic uint32_t*)slot, 2u);
            uintptr_t after = atomic_exchange_explicit(slot, (uintptr_t)0u, memory_order_acq_rel);
            if (after == (uintptr_t)1u) break;
        } else if (exp != (uintptr_t)1u) {
            llgo2_futex_wait_timeout((_Atomic uint32_t*)slot, (uint32_t)exp, 1000000);
        }
    }
    __llgo2_exitsyscall();
    pd_release(pd);
#else
    (void)ctx; (void)mode;
#endif
}
#else
LLGO2_COLD_SIZE void* __llgo2_netpoll_open_ex(uintptr_t fd, int32_t* out_errno) { (void)fd; if (out_errno) *out_errno = 0; return NULL; }
LLGO2_COLD_SIZE void* __llgo2_netpoll_open(int32_t fd) { (void)fd; return NULL; }
void __llgo2_netpoll_unblock(void* ctx) { (void)ctx; }
void __llgo2_netpoll_close(void* ctx) { (void)ctx; }
int32_t __llgo2_netpoll_reset(void* ctx, int32_t mode) { (void)ctx; (void)mode; return LLGO2_POLL_ERR_CLOSING; }
void __llgo2_netpoll_set_deadline(void* ctx, int64_t d, int32_t mode) { (void)ctx; (void)d; (void)mode; }
void __llgo2_netpoll_wake_deadline(void* ctx, int32_t mode) { (void)ctx; (void)mode; }
intptr_t __llgo2_netpoll_wait(void* ctx, int32_t mode) { (void)ctx; (void)mode; return LLGO2_POLL_ERR_CLOSING; }
void __llgo2_netpoll_wait_canceled(void* ctx, int32_t mode) { (void)ctx; (void)mode; }
#endif
