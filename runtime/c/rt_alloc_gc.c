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
    uint8_t            panic_on_fault;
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

typedef struct llgo2_gc_slab {
    struct llgo2_gc_slab* next;
    int32_t               live_count;
    _Atomic uint8_t       closed;
    uint8_t               can_free;
    uint8_t               _pad[18];
} llgo2_gc_slab;

#define LLGO2_GC_SLAB_HDR_SIZE ((sizeof(llgo2_gc_slab) + 15u) & ~15u)

typedef struct llgo2_gc_hdr {
    struct llgo2_gc_hdr* next;
    int64_t              size;
    int64_t              ptrdata;
    uint64_t             bitmap;
    uint32_t             slab_off;
    uint8_t              marked;
    uint8_t              from_slab;
    uint8_t              _pad[10]; // Total 48 bytes (16-byte aligned payload for SIMD vectors)
} llgo2_gc_hdr;

typedef struct llgo2_gc_global {
    void*    addr;
    int64_t  ptrdata;
    uint64_t bitmap;
} llgo2_gc_global;

static llgo2_gc_hdr*   g_gc_all_objs = NULL;
static llgo2_gc_slab*  g_gc_slabs = NULL;
static int64_t         g_gc_live_objs = 0;
static int64_t         g_gc_freed_objs = 0;
static int64_t         g_gc_live_slabs = 0;
static int64_t         g_gc_freed_slabs = 0;
static int64_t         g_gc_cycles = 0;
static int64_t         g_gc_alloc_since_gc = 0;
static int64_t         g_gc_next_threshold = 32 * 1024 * 1024;
static bool            g_gc_in_progress = false;
void __llgo2_gc_collect(void);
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
static LLGO2_TLS llgo2_gc_slab* tls_gc_slab = NULL;
static LLGO2_TLS uint8_t*       tls_gc_cur = NULL;
static LLGO2_TLS uint8_t*       tls_gc_end = NULL;

static inline void gc_hard_lock(void) {
#if LLGO2_HAS_PTHREAD
    llgo2_fast_lock(&g_gc_mu);
#endif
}

static inline void gc_hard_unlock(void) {
#if LLGO2_HAS_PTHREAD
    llgo2_fast_unlock(&g_gc_mu);
#endif
}

static llgo2_tls_gc_bucket* gc_get_tls_bucket(void) {
    llgo2_tls_gc_bucket* b = tls_gc_bucket;
    if (__builtin_expect(b != NULL, 1)) return b;
    b = (llgo2_tls_gc_bucket*)calloc(1, sizeof(llgo2_tls_gc_bucket));
    tls_gc_bucket = b;
    gc_hard_lock();
    b->next_bucket = g_gc_tls_buckets;
    g_gc_tls_buckets = b;
    gc_hard_unlock();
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
    if (size == 0) return &__llgo2_zerobase;
    if (size < 0) size = 1;
    if (__builtin_expect(!g_gc_in_progress, 1)) {
        g_gc_alloc_since_gc += size;
        if (__builtin_expect(g_gc_alloc_since_gc >= g_gc_next_threshold, 0)) {
            bool safe = !g_multi_core;
            if (!safe) {
                SCHED_LOCK();
                int64_t active = g_busy_workers - atomic_load_explicit(&g_gc_parked_threads, memory_order_acquire);
                safe = (active <= 1);
                SCHED_UNLOCK();
            }
            if (safe) {
                g_gc_alloc_since_gc = 0;
                __llgo2_gc_collect();
            } else {
                // Defer check slightly while multiple OS workers are actively running.
                g_gc_alloc_since_gc = g_gc_next_threshold - (4 * 1024 * 1024);
            }
        }
    }
    llgo2_record_alloc((size_t)size);
    size_t total = (sizeof(llgo2_gc_hdr) + (size_t)size + 15u) & ~15u;
    llgo2_gc_hdr* hdr = NULL;
    uint32_t slab_off = 0;
    uint8_t from_slab = 0;
    if (__builtin_expect(total <= 2048, 1)) {
        if (__builtin_expect(tls_gc_cur != NULL && (size_t)(tls_gc_end - tls_gc_cur) >= total, 1)) {
            hdr = (llgo2_gc_hdr*)tls_gc_cur;
            slab_off = (uint32_t)((uint8_t*)hdr - (uint8_t*)tls_gc_slab);
            tls_gc_cur += total;
            from_slab = 1;
        } else {
            if (tls_gc_slab != NULL) {
                atomic_store_explicit(&tls_gc_slab->closed, 1u, memory_order_release);
            }
            uint8_t* raw = (uint8_t*)calloc(1, LLGO2_TLS_SLAB_SIZE);
            if (raw) {
                llgo2_gc_slab* slab = (llgo2_gc_slab*)raw;
                gc_hard_lock();
                slab->next = g_gc_slabs;
                g_gc_slabs = slab;
                g_gc_live_slabs++;
                gc_hard_unlock();
                tls_gc_slab = slab;
                hdr = (llgo2_gc_hdr*)(raw + LLGO2_GC_SLAB_HDR_SIZE);
                slab_off = (uint32_t)LLGO2_GC_SLAB_HDR_SIZE;
                tls_gc_cur = raw + LLGO2_GC_SLAB_HDR_SIZE + total;
                tls_gc_end = raw + LLGO2_TLS_SLAB_SIZE;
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
    hdr->slab_off = slab_off;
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
uint64_t __llgo2_memstats_mallocs(void) { return atomic_load_explicit(&g_llgo2_total_mallocs, memory_order_relaxed); }
uint64_t __llgo2_memstats_frees(void) { return (uint64_t)g_gc_freed_objs; }
uint64_t __llgo2_memstats_bytes(void) { return atomic_load_explicit(&g_llgo2_total_alloc_bytes, memory_order_relaxed); }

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
    llgo2_gc_hdr** sorted;
    size_t         sorted_len;
    uintptr_t      min_addr;
    uintptr_t      max_addr;
} gc_worklist;

static int gc_cmp_hdr_ptr(const void* a, const void* b) {
    uintptr_t pa = (uintptr_t)(*(llgo2_gc_hdr* const*)a);
    uintptr_t pb = (uintptr_t)(*(llgo2_gc_hdr* const*)b);
    return (pa > pb) - (pa < pb);
}

static void gc_wl_push(gc_worklist* wl, llgo2_gc_hdr* hdr) {
    if (wl->len >= wl->cap) {
        size_t nc = wl->cap ? wl->cap * 2 : 64;
        wl->data = (llgo2_gc_hdr**)realloc(wl->data, nc * sizeof(llgo2_gc_hdr*));
        wl->cap = nc;
    }
    wl->data[wl->len++] = hdr;
}

static llgo2_gc_hdr* gc_find_hdr_sorted(const gc_worklist* wl, uintptr_t addr) {
    if (wl->sorted_len == 0 || addr < wl->min_addr || addr >= wl->max_addr) return NULL;
    if (wl->sorted != NULL) {
        size_t lo = 0, hi = wl->sorted_len;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            uintptr_t start = (uintptr_t)(wl->sorted[mid] + 1);
            if (start <= addr) lo = mid + 1;
            else hi = mid;
        }
        if (lo == 0) return NULL;
        llgo2_gc_hdr* h = wl->sorted[lo - 1];
        uintptr_t start = (uintptr_t)(h + 1);
        if (addr >= start && addr < start + (uintptr_t)h->size) return h;
        return NULL;
    }
    for (llgo2_gc_hdr* h = g_gc_all_objs; h != NULL; h = h->next) {
        uintptr_t start = (uintptr_t)(h + 1);
        if (addr >= start && addr < start + (uintptr_t)h->size) return h;
    }
    return NULL;
}

static void gc_mark_ptr(gc_worklist* wl, void* p) {
    if (!p) return;
    llgo2_gc_hdr* h = gc_find_hdr_sorted(wl, (uintptr_t)p);
    if (h && !h->marked) {
        h->marked = 1;
        gc_wl_push(wl, h);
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

static void gc_scan_conservative_range(gc_worklist* wl, uintptr_t lo, uintptr_t hi) {
    size_t step = sizeof(void*);
    lo = (lo + step - 1) & ~(step - 1);
    hi = hi & ~(step - 1);
    for (uintptr_t p = lo; p < hi; p += step) {
        void* word = NULL;
        memcpy(&word, (const void*)p, sizeof(void*));
        uintptr_t addr = (uintptr_t)word;
        if (addr >= wl->min_addr && addr < wl->max_addr) {
            gc_mark_ptr(wl, word);
        }
    }
}

typedef struct llgo2_weak_entry {
    void*           obj;
    llgo2_gc_hdr*   hdr;
    _Atomic(void*)* cell;
    int             active;
} llgo2_weak_entry;

static llgo2_weak_entry* g_weak_entries = NULL;
static int64_t g_weak_len = 0;
static int64_t g_weak_cap = 0;

void* __llgo2_weak_register(void* p) {
    if (!p) return NULL;
    gc_hard_lock();
    for (int64_t i = 0; i < g_weak_len; i++) {
        if (g_weak_entries[i].active && g_weak_entries[i].obj == p) {
            void* cell = (void*)g_weak_entries[i].cell;
            gc_hard_unlock();
            return cell;
        }
    }
    gc_flush_all_tls_buckets_locked();
    uintptr_t addr = (uintptr_t)p;
    llgo2_gc_hdr* owner = NULL;
    for (llgo2_gc_hdr* h = g_gc_all_objs; h != NULL; h = h->next) {
        uintptr_t start = (uintptr_t)(h + 1);
        if (addr >= start && addr < start + (uintptr_t)h->size) {
            owner = h;
            break;
        }
    }
    _Atomic(void*)* cell = (_Atomic(void*)*)calloc(1, sizeof(_Atomic(void*)));
    if (!cell) {
        gc_hard_unlock();
        return NULL;
    }
    atomic_store_explicit(cell, p, memory_order_release);
    if (g_weak_len == g_weak_cap) {
        int64_t nc = g_weak_cap == 0 ? 16 : g_weak_cap * 2;
        g_weak_entries = (llgo2_weak_entry*)realloc(g_weak_entries, (size_t)nc * sizeof(llgo2_weak_entry));
        g_weak_cap = nc;
    }
    g_weak_entries[g_weak_len++] = (llgo2_weak_entry){ p, owner, cell, 1 };
    gc_hard_unlock();
    return (void*)cell;
}

void* __llgo2_weak_load(void* u) {
    if (!u) return NULL;
    return atomic_load_explicit((_Atomic(void*)*)u, memory_order_acquire);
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

static _Atomic int32_t g_cleanup_worker_active = 0;

uint64_t __llgo2_add_cleanup(void* obj, void* fv) {
    if (!obj || !fv) return 0;
#if LLGO2_HAS_PTHREAD
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
#endif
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

// Async background cleanup queue (so runtime.AddCleanup never blocks GC collector).
extern void __llgo2_entersyscall(void);
extern void __llgo2_exitsyscall(void);
#if LLGO2_HAS_PTHREAD
static pthread_mutex_t g_cleanup_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_cleanup_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t  g_cleanup_empty_cv = PTHREAD_COND_INITIALIZER;
#endif
static void** g_cleanup_q = NULL;
static int64_t g_cleanup_q_head = 0;
static int64_t g_cleanup_q_tail = 0;
static int64_t g_cleanup_q_cap = 0;
static int32_t g_cleanup_in_flight = 0;

static bool llgo2_cleanup_enqueue(void* fv) {
    if (!fv || !atomic_load_explicit(&g_cleanup_worker_active, memory_order_acquire)) {
        return false;
    }
#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_cleanup_mu);
    int64_t count = g_cleanup_q_tail - g_cleanup_q_head;
    if (count >= g_cleanup_q_cap) {
        int64_t ncap = g_cleanup_q_cap == 0 ? 32 : g_cleanup_q_cap * 2;
        void** nq = (void**)malloc((size_t)ncap * sizeof(void*));
        if (nq) {
            for (int64_t i = 0; i < count; i++) {
                nq[i] = g_cleanup_q[(g_cleanup_q_head + i) % g_cleanup_q_cap];
            }
            free(g_cleanup_q);
            g_cleanup_q = nq;
            g_cleanup_q_head = 0;
            g_cleanup_q_tail = count;
            g_cleanup_q_cap = ncap;
        }
    }
    if (g_cleanup_q && (g_cleanup_q_tail - g_cleanup_q_head) < g_cleanup_q_cap) {
        g_cleanup_q[g_cleanup_q_tail % g_cleanup_q_cap] = fv;
        g_cleanup_q_tail++;
        pthread_cond_signal(&g_cleanup_cv);
        pthread_mutex_unlock(&g_cleanup_mu);
        return true;
    }
    pthread_mutex_unlock(&g_cleanup_mu);
#endif
    return false;
}

void* __llgo2_cleanup_dequeue(void) {
#if LLGO2_HAS_PTHREAD
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
    __llgo2_entersyscall();
    pthread_mutex_lock(&g_cleanup_mu);
    while (g_cleanup_q_head == g_cleanup_q_tail) {
        pthread_cond_wait(&g_cleanup_cv, &g_cleanup_mu);
    }
    void* fv = g_cleanup_q[g_cleanup_q_head % g_cleanup_q_cap];
    g_cleanup_q_head++;
    g_cleanup_in_flight++;
    pthread_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();
    return fv;
#else
    return NULL;
#endif
}

void __llgo2_cleanup_done(void) {
#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_cleanup_mu);
    if (g_cleanup_in_flight > 0) g_cleanup_in_flight--;
    if (g_cleanup_q_head == g_cleanup_q_tail && g_cleanup_in_flight == 0) {
        pthread_cond_broadcast(&g_cleanup_empty_cv);
    }
    pthread_mutex_unlock(&g_cleanup_mu);
#endif
}

void __llgo2_cleanup_wait_empty(void) {
#if LLGO2_HAS_PTHREAD
    if (!atomic_load_explicit(&g_cleanup_worker_active, memory_order_acquire)) return;
    __llgo2_entersyscall();
    pthread_mutex_lock(&g_cleanup_mu);
    while (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
        pthread_cond_wait(&g_cleanup_empty_cv, &g_cleanup_mu);
    }
    pthread_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();
#endif
}

void __llgo2_call_fv0(void* fv) {
    llgo2_call_fv0(fv);
}

void __llgo2_gc_collect(void) {
#if LLGO2_HAS_PTHREAD
    volatile uintptr_t saved_regs[16];
    llgo2_spill_callee_saved_regs(saved_regs);
#endif
    gc_hard_lock();
    atomic_store_explicit(&g_gc_active_atomic, 1u, memory_order_release);
    g_gc_in_progress = true;
    g_gc_alloc_since_gc = 0;
    // Snapshot closed slabs BEFORE flushing TLS buckets so every object from a
    // can_free slab is guaranteed to be flushed into g_gc_all_objs.
    for (llgo2_gc_slab* s = g_gc_slabs; s != NULL; s = s->next) {
        s->live_count = 0;
        s->can_free = atomic_load_explicit(&s->closed, memory_order_acquire);
    }
    gc_flush_all_tls_buckets_locked();
    SCHED_LOCK();
    gc_worklist wl = { NULL, 0, 0, NULL, 0, ~(uintptr_t)0, 0 };

    // Build sorted address index of all heap objects for O(log N) marking.
    size_t obj_count = 0;
    for (llgo2_gc_hdr* h = g_gc_all_objs; h != NULL; h = h->next) {
        uintptr_t start = (uintptr_t)(h + 1);
        uintptr_t end = start + (uintptr_t)h->size;
        if (start < wl.min_addr) wl.min_addr = start;
        if (end > wl.max_addr) wl.max_addr = end;
        obj_count++;
    }
    wl.sorted_len = obj_count;
    if (obj_count > 0) {
        wl.sorted = (llgo2_gc_hdr**)malloc(obj_count * sizeof(llgo2_gc_hdr*));
        if (wl.sorted) {
            size_t idx = 0;
            for (llgo2_gc_hdr* h = g_gc_all_objs; h != NULL; h = h->next) {
                wl.sorted[idx++] = h;
            }
            qsort(wl.sorted, obj_count, sizeof(llgo2_gc_hdr*), gc_cmp_hdr_ptr);
        }
    }

    // 1. Exact global pointer roots.
    for (int64_t i = 0; i < g_gc_num_globals; i++) {
        gc_scan_region_exact(&wl, g_gc_globals[i].addr, g_gc_globals[i].ptrdata, g_gc_globals[i].bitmap);
    }

    // 1b. Conservative scan of calling thread's C stack + spilled registers so
    // live local variables held across runtime.GC() are never prematurely freed.
#if LLGO2_HAS_PTHREAD
    if (obj_count > 0) {
        gc_scan_conservative_range(&wl, (uintptr_t)&saved_regs, (uintptr_t)&saved_regs + sizeof(saved_regs));
        uintptr_t stack_lo = (uintptr_t)&saved_regs;
        uintptr_t stack_hi = llgo2_current_stack_top();
        if (stack_hi > stack_lo && (stack_hi - stack_lo) <= (16u * 1024u * 1024u)) {
            gc_scan_conservative_range(&wl, stack_lo, stack_hi);
        }
        // Also scan any OS threads currently parked in __llgo2_coro_run_sync.
        int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
            if (atomic_load_explicit(&__llgo2_m_states[i].in_use, memory_order_acquire) == 0) continue;
            uintptr_t psp = atomic_load_explicit(&__llgo2_m_states[i].gc_parked_sp, memory_order_acquire);
            uintptr_t phi = __llgo2_m_states[i].gc_stack_hi;
            if (psp != 0 && phi > psp && (phi - psp) <= (16u * 1024u * 1024u)) {
                gc_scan_conservative_range(&wl, psp, phi);
            }
        }
    }
#endif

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
#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_cleanup_mu);
    for (int64_t i = g_cleanup_q_head; i < g_cleanup_q_tail; i++) {
        if (g_cleanup_q[i % g_cleanup_q_cap]) {
            gc_mark_ptr(&wl, g_cleanup_q[i % g_cleanup_q_cap]);
        }
    }
    pthread_mutex_unlock(&g_cleanup_mu);
#endif

    // 4. Drain worklist using exact ptrdata + bitmap on every heap object & coro frame!
    while (wl.len > 0) {
        llgo2_gc_hdr* h = wl.data[--wl.len];
        if (h->ptrdata > 0) {
            gc_scan_region_exact(&wl, (void*)(h + 1), h->ptrdata, h->bitmap);
        }
    }
    free(wl.sorted);
    free(wl.data);

    // 4b. Clear weak pointers targeting unreachable objects before sweeping.
    for (int64_t i = 0; i < g_weak_len; i++) {
        if (g_weak_entries[i].active && g_weak_entries[i].hdr != NULL && !g_weak_entries[i].hdr->marked) {
            atomic_store_explicit(g_weak_entries[i].cell, NULL, memory_order_release);
            g_weak_entries[i].active = 0;
        }
    }
    if (g_weak_len > 64) {
        int64_t w = 0;
        for (int64_t i = 0; i < g_weak_len; i++) {
            if (g_weak_entries[i].active) g_weak_entries[w++] = g_weak_entries[i];
        }
        g_weak_len = w;
    }

    // 5. Sweep unmarked heap objects, detaching any ready finalizers/cleanups.
    llgo2_finalizer* ready = NULL;
    int64_t ready_len = 0, ready_cap = 0;
    int64_t live_bytes = 0;
    llgo2_gc_hdr** pp = &g_gc_all_objs;
    while (*pp != NULL) {
        llgo2_gc_hdr* h = *pp;
        if (!h->marked) {
            uintptr_t start = (uintptr_t)(h + 1);
            uintptr_t end = start + (uintptr_t)h->size;
            int keep_alive = 0;
            for (int64_t i = 0; i < g_fin_len; i++) {
                uintptr_t fobj = (uintptr_t)g_finalizers[i].obj;
                if (g_finalizers[i].active && fobj >= start && fobj < end) {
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
                live_bytes += h->size;
                if (h->from_slab) {
                    llgo2_gc_slab* slab = (llgo2_gc_slab*)((uint8_t*)h - h->slab_off);
                    slab->live_count++;
                }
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
            live_bytes += h->size;
            if (h->from_slab) {
                llgo2_gc_slab* slab = (llgo2_gc_slab*)((uint8_t*)h - h->slab_off);
                slab->live_count++;
            }
            pp = &h->next;
        }
    }

    int64_t next_thresh = live_bytes * 2;
    if (next_thresh < 32 * 1024 * 1024) next_thresh = 32 * 1024 * 1024;
    g_gc_next_threshold = next_thresh;

    // 5b. Reclaim completely empty closed 64 KiB GC slabs back to OS allocator.
    llgo2_gc_slab** sp = &g_gc_slabs;
    while (*sp != NULL) {
        llgo2_gc_slab* s = *sp;
        if (s->can_free && s->live_count == 0) {
            *sp = s->next;
            free(s);
            g_gc_live_slabs--;
            g_gc_freed_slabs++;
        } else {
            sp = &s->next;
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
    g_gc_in_progress = false;
    atomic_store_explicit(&g_gc_active_atomic, 0u, memory_order_release);
    gc_hard_unlock();

    // 6. Execute ready finalizers/cleanups outside GC/scheduler locks.
    // Cleanups (is_zero_arg) are dispatched asynchronously to the background cleanup
    // worker goroutine so user cleanups never block the collecting goroutine.
    bool enqueued_cleanup = false;
    for (int64_t i = 0; i < ready_len; i++) {
        if (ready[i].is_zero_arg && llgo2_cleanup_enqueue(ready[i].fv)) {
            enqueued_cleanup = true;
            continue;
        }
        if (ready[i].is_zero_arg) {
            llgo2_call_fv0(ready[i].fv);
        } else {
            llgo2_call_fv1(ready[i].fv, ready[i].obj);
        }
    }
    free(ready);
#if LLGO2_HAS_PTHREAD
    if (enqueued_cleanup) {
        // Give the background cleanup worker a brief bounded window (20ms) to drain
        // non-blocking cleanups before runtime.GC() returns, while never deadlocking
        // if a cleanup blocks waiting on the goroutine that called runtime.GC().
        __llgo2_entersyscall();
        pthread_mutex_lock(&g_cleanup_mu);
        if (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 20000000L; // 20ms
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            while (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
                if (pthread_cond_timedwait(&g_cleanup_empty_cv, &g_cleanup_mu, &ts) == ETIMEDOUT) {
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_cleanup_mu);
        __llgo2_exitsyscall();
    }
#endif
}

int64_t __llgo2_gc_live_count(void) {
    gc_hard_lock();
    gc_flush_all_tls_buckets_locked();
    int64_t n = g_gc_live_objs;
    gc_hard_unlock();
    return n;
}
int64_t __llgo2_gc_freed_count(void) { return g_gc_freed_objs; }
int64_t __llgo2_gc_live_slabs(void) { return g_gc_live_slabs; }
int64_t __llgo2_gc_freed_slabs(void) { return g_gc_freed_slabs; }
int64_t __llgo2_gc_cycles(void) { return g_gc_cycles; }

void __llgo2_set_preempt(int32_t v) {
    atomic_store_explicit(&__llgo2_preempt_flag, v, memory_order_relaxed);
}

