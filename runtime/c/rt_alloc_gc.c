// ============================================================================
// M4: Precise Mark-Sweep GoGC + Stackless Coroutine Scheduler + Channels
// ============================================================================

typedef int32_t (*llgo2_resume_fn)(void* frame);

struct llgo2_coro;
struct llgo2_chan;

#define LLGO2_SELECT_MAX_WATCH 8

typedef struct llgo2_select_node {
    struct llgo2_coro*        coro;
    struct llgo2_chan*        ch;
    struct llgo2_select_node* prev;
    struct llgo2_select_node* next;
    uint8_t                   is_send;
    uint8_t                   linked;
} llgo2_select_node;

typedef struct llgo2_coro {
    llgo2_resume_fn    resume;
    void*              frame;
    struct llgo2_coro* next;
    void*              send_src;
    void*              recv_dst;
    bool*              recv_ok;
    _Atomic uint32_t   wake_word;    // Futex word for __llgo2_coro_run_sync instant wakeup
    uint8_t            handoff_done;
    uint8_t            done;
    _Atomic uint8_t    running;      // True while an OS worker is inside resume(frame)
    _Atomic uint8_t    pending_wake; // Dekker handshake: woken/requeued before resume() returned
    uint8_t            is_main;      // True for Go main.main coroutine (return exits sched)
    uint8_t            is_sync_waiter; // Stack-allocated self in __llgo2_coro_run_sync
    uint8_t            select_n;
    uint8_t            select_overflow;
    llgo2_select_node  select_nodes[LLGO2_SELECT_MAX_WATCH];
} llgo2_coro;

typedef struct llgo2_chan {
    llgo2_fast_mutex   mu;
    _Atomic uint8_t    has_select_waiters;
    int64_t            elem_size;
    int64_t            cap;
    int64_t            count;
    int64_t            head;
    int64_t            tail;
    uint8_t*           buf;
    bool               elem_has_ptr;
    bool               closed;
    llgo2_coro*        sendq_head;
    llgo2_coro*        sendq_tail;
    llgo2_coro*        recvq_head;
    llgo2_coro*        recvq_tail;
    uint8_t*           handoff_buf;
    bool               has_handoff;
    void*              select_recv_tag;
    llgo2_select_node* select_head;
    struct llgo2_chan* all_next;
} llgo2_chan;

typedef struct llgo2_gc_hdr {
    struct llgo2_gc_hdr* next;
    int64_t              size;
    int64_t              ptrdata;
    uint64_t             bitmap;
    uint8_t              marked;
    uint8_t              from_slab;
    uint8_t              _pad[6];
} llgo2_gc_hdr;

typedef struct llgo2_gc_global {
    void*    addr;
    int64_t  ptrdata;
    uint64_t bitmap;
} llgo2_gc_global;

static llgo2_gc_hdr*   g_gc_all_objs = NULL;
static int64_t         g_gc_live_objs = 0;
static int64_t         g_gc_freed_objs = 0;
static int64_t         g_gc_cycles = 0;
static llgo2_gc_global g_gc_globals[1024];
static int64_t         g_gc_num_globals = 0;

static llgo2_coro*        g_all_coros = NULL;
static llgo2_coro*        g_rq_head = NULL;
static llgo2_coro*        g_rq_tail = NULL;
static LLGO2_TLS llgo2_coro* tls_cur_coro = NULL;
static llgo2_chan*        g_all_chans = NULL;
static _Atomic int64_t    g_total_coros = 0;
static int64_t            g_busy_workers = 0;
static _Atomic bool       g_sched_done = false;
static bool               g_multi_core = false;

#if LLGO2_HAS_PTHREAD
static llgo2_fast_mutex g_gc_mu = { 0 };
static llgo2_fast_mutex g_sched_mu = { 0 };
static _Atomic uint32_t g_sched_futex = 0;
static _Atomic int64_t  g_sched_waiters_atomic = 0;
static _Atomic int64_t  g_sched_sleeping = 0;
#define GC_LOCK()      do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_gc_mu); } while (0)
#define GC_UNLOCK()    do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_gc_mu); } while (0)
#define SCHED_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_sched_mu); } while (0)
#define SCHED_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_sched_mu); } while (0)
static inline void sched_signal_locked(void) {
    if (!g_multi_core) return;
    if (atomic_load_explicit(&g_sched_waiters_atomic, memory_order_acquire) > 0) {
        int64_t detached = atomic_load_explicit(&g_detached_m_count, memory_order_relaxed);
        int64_t active_cpu = g_busy_workers - detached;
        if (active_cpu < g_gomaxprocs) {
            atomic_fetch_add_explicit(&g_sched_futex, 1u, memory_order_release);
            if (atomic_load_explicit(&g_sched_sleeping, memory_order_acquire) > 0) {
                llgo2_futex_wake(&g_sched_futex, 1);
            }
        }
    }
}
static inline void sched_bcast_locked(void) {
    if (!g_multi_core) return;
    atomic_fetch_add_explicit(&g_sched_futex, 1u, memory_order_release);
    if (atomic_load_explicit(&g_sched_sleeping, memory_order_acquire) > 0) {
        llgo2_futex_wake(&g_sched_futex, 1024);
    }
}
#define SCHED_SIGNAL() sched_signal_locked()
#define SCHED_BCAST()  sched_bcast_locked()
#else
#define GC_LOCK()      ((void)0)
#define GC_UNLOCK()    ((void)0)
#define SCHED_LOCK()   ((void)0)
#define SCHED_UNLOCK() ((void)0)
#define SCHED_SIGNAL() ((void)0)
#define SCHED_BCAST()  ((void)0)
#endif

// Per-thread 64 KiB TLS bump slab + thread-local GC object list:
// eliminates global GC_LOCK() contention on every allocation!
typedef struct llgo2_tls_gc_bucket {
    struct llgo2_tls_gc_bucket* next_bucket;
    llgo2_fast_mutex            mu;
    llgo2_gc_hdr*               head;
    llgo2_gc_hdr*               tail;
    int64_t                     count;
} llgo2_tls_gc_bucket;

static llgo2_tls_gc_bucket*     g_gc_tls_buckets = NULL;
static LLGO2_TLS llgo2_tls_gc_bucket* tls_gc_bucket = NULL;
static LLGO2_TLS uint8_t*       tls_gc_cur = NULL;
static LLGO2_TLS uint8_t*       tls_gc_end = NULL;

static llgo2_tls_gc_bucket* gc_get_tls_bucket(void) {
    llgo2_tls_gc_bucket* b = tls_gc_bucket;
    if (__builtin_expect(b != NULL, 1)) return b;
    b = (llgo2_tls_gc_bucket*)calloc(1, sizeof(llgo2_tls_gc_bucket));
    tls_gc_bucket = b;
    llgo2_fast_lock(&g_gc_mu);
    b->next_bucket = g_gc_tls_buckets;
    g_gc_tls_buckets = b;
    llgo2_fast_unlock(&g_gc_mu);
    return b;
}

static void gc_flush_all_tls_buckets_locked(void) {
    for (llgo2_tls_gc_bucket* b = g_gc_tls_buckets; b != NULL; b = b->next_bucket) {
        llgo2_fast_lock(&b->mu);
        if (b->head) {
            b->tail->next = g_gc_all_objs;
            g_gc_all_objs = b->head;
            g_gc_live_objs += b->count;
            b->head = NULL;
            b->tail = NULL;
            b->count = 0;
        }
        llgo2_fast_unlock(&b->mu);
    }
}

void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    if (size <= 0) size = 1;
    llgo2_record_alloc((size_t)size);
    size_t total = (sizeof(llgo2_gc_hdr) + (size_t)size + 7u) & ~7u;
    llgo2_gc_hdr* hdr = NULL;
    uint8_t from_slab = 0;
    if (__builtin_expect(total <= 2048, 1)) {
        if (__builtin_expect(tls_gc_cur != NULL && (size_t)(tls_gc_end - tls_gc_cur) >= total, 1)) {
            hdr = (llgo2_gc_hdr*)tls_gc_cur;
            tls_gc_cur += total;
            from_slab = 1;
        } else {
            uint8_t* slab = (uint8_t*)calloc(1, LLGO2_TLS_SLAB_SIZE);
            if (slab) {
                hdr = (llgo2_gc_hdr*)slab;
                tls_gc_cur = slab + total;
                tls_gc_end = slab + LLGO2_TLS_SLAB_SIZE;
                from_slab = 1;
            }
        }
    }
    if (!hdr) {
        hdr = (llgo2_gc_hdr*)calloc(1, sizeof(llgo2_gc_hdr) + (size_t)size);
        if (!hdr) {
            fprintf(stderr, "fatal error: out of memory allocating %lld bytes\n", (long long)size);
            abort();
        }
    }
    hdr->size = size;
    hdr->ptrdata = ptrdata;
    hdr->bitmap = bitmap;
    hdr->marked = 0;
    hdr->from_slab = from_slab;
    llgo2_tls_gc_bucket* b = gc_get_tls_bucket();
    if (__builtin_expect(g_multi_core, 0)) {
        llgo2_fast_lock(&b->mu);
        hdr->next = b->head;
        b->head = hdr;
        if (!b->tail) b->tail = hdr;
        b->count++;
        llgo2_fast_unlock(&b->mu);
    } else {
        hdr->next = b->head;
        b->head = hdr;
        if (!b->tail) b->tail = hdr;
        b->count++;
    }
    return (void*)(hdr + 1);
}

void __llgo2_memstats(uint64_t* mallocs, uint64_t* frees, uint64_t* total_bytes) {
    if (mallocs) *mallocs = atomic_load_explicit(&g_llgo2_total_mallocs, memory_order_relaxed);
    if (frees) *frees = (uint64_t)g_gc_freed_objs;
    if (total_bytes) *total_bytes = atomic_load_explicit(&g_llgo2_total_alloc_bytes, memory_order_relaxed);
}

void __llgo2_gc_register_global(void* addr, int64_t ptrdata, uint64_t bitmap) {
    if (!addr || ptrdata <= 0 || g_gc_num_globals >= 1024) return;
    g_gc_globals[g_gc_num_globals].addr = addr;
    g_gc_globals[g_gc_num_globals].ptrdata = ptrdata;
    g_gc_globals[g_gc_num_globals].bitmap = bitmap;
    g_gc_num_globals++;
}

typedef struct {
    llgo2_gc_hdr** data;
    size_t         len;
    size_t         cap;
} gc_worklist;

static void gc_wl_push(gc_worklist* wl, llgo2_gc_hdr* hdr) {
    if (wl->len >= wl->cap) {
        size_t nc = wl->cap ? wl->cap * 2 : 64;
        wl->data = (llgo2_gc_hdr**)realloc(wl->data, nc * sizeof(llgo2_gc_hdr*));
        wl->cap = nc;
    }
    wl->data[wl->len++] = hdr;
}

static void gc_mark_ptr(gc_worklist* wl, void* p) {
    if (!p) return;
    uintptr_t addr = (uintptr_t)p;
    for (llgo2_gc_hdr* h = g_gc_all_objs; h != NULL; h = h->next) {
        uintptr_t start = (uintptr_t)(h + 1);
        uintptr_t end = start + (uintptr_t)h->size;
        if (addr >= start && addr < end) {
            if (!h->marked) {
                h->marked = 1;
                gc_wl_push(wl, h);
            }
            return;
        }
    }
}

static void gc_scan_region_exact(gc_worklist* wl, void* base, int64_t ptrdata, uint64_t bitmap) {
    if (!base || ptrdata <= 0) return;
    int64_t ptr_sz = (int64_t)sizeof(void*);
    for (int64_t off = 0; off < ptrdata; off += ptr_sz) {
        int word = (int)(off / ptr_sz);
        if (word >= 64 || ((bitmap >> word) & 1ULL) != 0) {
            void* child = NULL;
            memcpy(&child, (uint8_t*)base + off, sizeof(void*));
            if (child) {
                gc_mark_ptr(wl, child);
            }
        }
    }
}

typedef struct llgo2_finalizer {
    void* obj;
    void* fv;
    uint64_t id;
    int is_zero_arg;
    int active;
} llgo2_finalizer;

static llgo2_finalizer* g_finalizers = NULL;
static int64_t g_fin_len = 0;
static int64_t g_fin_cap = 0;
static uint64_t g_fin_next_id = 1;

void __llgo2_set_finalizer(void* obj, void* fv) {
    if (!obj) return;
    GC_LOCK();
    // Clear existing SetFinalizer entry on obj if present.
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && !g_finalizers[i].is_zero_arg && g_finalizers[i].obj == obj) {
            if (!fv) {
                g_finalizers[i].active = 0;
            } else {
                g_finalizers[i].fv = fv;
            }
            GC_UNLOCK();
            return;
        }
    }
    if (!fv) {
        GC_UNLOCK();
        return;
    }
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fv, g_fin_next_id++, 0, 1 };
    GC_UNLOCK();
}

uint64_t __llgo2_add_cleanup(void* obj, void* fv) {
    if (!obj || !fv) return 0;
    GC_LOCK();
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    uint64_t id = g_fin_next_id++;
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fv, id, 1, 1 };
    GC_UNLOCK();
    return id;
}

void __llgo2_stop_cleanup(uint64_t id) {
    if (id == 0) return;
    GC_LOCK();
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && g_finalizers[i].id == id) {
            g_finalizers[i].active = 0;
            break;
        }
    }
    GC_UNLOCK();
}

void __llgo2_gc_collect(void) {
    GC_LOCK();
    gc_flush_all_tls_buckets_locked();
    SCHED_LOCK();
    gc_worklist wl = { NULL, 0, 0 };

    // 1. Exact global pointer roots.
    for (int64_t i = 0; i < g_gc_num_globals; i++) {
        gc_scan_region_exact(&wl, g_gc_globals[i].addr, g_gc_globals[i].ptrdata, g_gc_globals[i].bitmap);
    }

    // 2. Exact stackless coroutine frames (active, queued, and channel-parked).
    extern void __llgo2_coro_gc_mark_tls(void* wl_ptr, void (*mark_fn)(void*, void*));
    __llgo2_coro_gc_mark_tls(&wl, (void (*)(void*, void*))gc_mark_ptr);

    // 3. Buffered channel elements containing pointers.
    for (llgo2_chan* ch = g_all_chans; ch != NULL; ch = ch->all_next) {
        if (ch->elem_has_ptr && ch->buf && ch->count > 0) {
            for (int64_t k = 0; k < ch->count; k++) {
                int64_t idx = (ch->head + k) % ch->cap;
                uint8_t* slot = ch->buf + (size_t)(idx * ch->elem_size);
                for (int64_t off = 0; off + (int64_t)sizeof(void*) <= ch->elem_size; off += (int64_t)sizeof(void*)) {
                    void* child = NULL;
                    memcpy(&child, slot + off, sizeof(void*));
                    if (child) gc_mark_ptr(&wl, child);
                }
            }
        }
    }

    // 3b. Mark registered finalizer/cleanup closure environments (NOT the watched objs!).
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && g_finalizers[i].fv) {
            gc_mark_ptr(&wl, g_finalizers[i].fv);
        }
    }

    // 4. Drain worklist using exact ptrdata + bitmap on every heap object & coro frame!
    while (wl.len > 0) {
        llgo2_gc_hdr* h = wl.data[--wl.len];
        if (h->ptrdata > 0) {
            gc_scan_region_exact(&wl, (void*)(h + 1), h->ptrdata, h->bitmap);
        }
    }
    free(wl.data);

    // 5. Sweep unmarked heap objects, detaching any ready finalizers/cleanups.
    llgo2_finalizer* ready = NULL;
    int64_t ready_len = 0, ready_cap = 0;
    llgo2_gc_hdr** pp = &g_gc_all_objs;
    while (*pp != NULL) {
        llgo2_gc_hdr* h = *pp;
        if (!h->marked) {
            void* obj = (void*)(h + 1);
            int keep_alive = 0;
            for (int64_t i = 0; i < g_fin_len; i++) {
                if (g_finalizers[i].active && g_finalizers[i].obj == obj) {
                    if (ready_len == ready_cap) {
                        int64_t nc = ready_cap == 0 ? 8 : ready_cap * 2;
                        ready = (llgo2_finalizer*)realloc(ready, (size_t)nc * sizeof(llgo2_finalizer));
                        ready_cap = nc;
                    }
                    ready[ready_len++] = g_finalizers[i];
                    g_finalizers[i].active = 0;
                    if (!g_finalizers[i].is_zero_arg) {
                        keep_alive = 1;
                    }
                }
            }
            if (keep_alive) {
                h->marked = 0;
                pp = &h->next;
            } else {
                *pp = h->next;
                if (!h->from_slab) {
                    free(h);
                }
                g_gc_live_objs--;
                g_gc_freed_objs++;
            }
        } else {
            h->marked = 0;
            pp = &h->next;
        }
    }
    // Compact inactive finalizers if array grew large.
    if (g_fin_len > 32) {
        int64_t w = 0;
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (g_finalizers[i].active) g_finalizers[w++] = g_finalizers[i];
        }
        g_fin_len = w;
    }
    g_gc_cycles++;
    SCHED_UNLOCK();
    GC_UNLOCK();

    // 6. Execute ready finalizers/cleanups outside GC/scheduler locks.
    for (int64_t i = 0; i < ready_len; i++) {
        if (ready[i].is_zero_arg) {
            llgo2_call_fv0(ready[i].fv);
        } else {
            llgo2_call_fv1(ready[i].fv, ready[i].obj);
        }
    }
    free(ready);
}

int64_t __llgo2_gc_live_count(void) {
    GC_LOCK();
    gc_flush_all_tls_buckets_locked();
    int64_t n = g_gc_live_objs;
    GC_UNLOCK();
    return n;
}
int64_t __llgo2_gc_freed_count(void) { return g_gc_freed_objs; }
int64_t __llgo2_gc_cycles(void) { return g_gc_cycles; }

void __llgo2_set_preempt(int32_t v) {
    atomic_store_explicit(&__llgo2_preempt_flag, v, memory_order_relaxed);
}

