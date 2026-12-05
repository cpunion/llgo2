// ============================================================================
// M4: Precise Mark-Sweep GoGC + Stackless Coroutine Scheduler + Channels
// ============================================================================

typedef int32_t (*llgo2_resume_fn)(void* frame);

struct llgo2_coro;
struct llgo2_chan;
struct llgo2_synctest_bubble;

typedef struct llgo2_synctest_sleep {
    struct llgo2_synctest_sleep* next;
    int64_t                      when;
    _Atomic uint32_t             wake_word;
} llgo2_synctest_sleep;

typedef struct llgo2_synctest_bubble {
    llgo2_fast_mutex       mu;
    _Atomic uint32_t       wake_seq;
    int64_t                now_ns;
    int64_t                total;
    int64_t                running;
    int64_t                active_refs;
    int64_t                waiter_count;
    _Atomic uint32_t       waiter_wake;
    uint8_t                root_done;
    llgo2_synctest_sleep*  sleeps;
} llgo2_synctest_bubble;

static _Atomic int32_t g_synctest_active = 0;
static LLGO2_TLS llgo2_synctest_bubble* tls_cur_bubble = NULL;

#define LLGO2_SELECT_MAX_WATCH 32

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
    struct llgo2_coro* sync_prev;    // Saved tls_cur_coro for __llgo2_coro_run_sync DWARF unwind cleanup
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
    _Atomic uint8_t    wait_reason;
    uintptr_t          wait_pc;
    uint64_t           gid;
    uint64_t           creator_gid;
    uintptr_t          creator_pcs[3];
    llgo2_synctest_bubble* bubble;
    _Atomic uint8_t    durably_blocked;
    llgo2_select_node  select_nodes[LLGO2_SELECT_MAX_WATCH];
} llgo2_coro;

typedef struct llgo2_chan {
    llgo2_fast_mutex   mu;
    _Atomic uint8_t    has_select_waiters;
    _Atomic uint8_t    has_select_send_waiters;
    uint32_t           select_send_count;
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
    llgo2_synctest_bubble* bubble;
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
    uint32_t             mprof_bucket; // 0 = unsampled, 1..N = 1-based MemProfile bucket ID
    uint8_t              marked;
    uint8_t              from_slab;
    uint8_t              is_map;
    uint8_t              _pad[5]; // Total 48 bytes (16-byte aligned payload for SIMD vectors)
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
static _Atomic int64_t g_gc_alloc_since_gc = 0;
static _Atomic int64_t g_gc_next_threshold = 8 * 1024 * 1024;
static _Atomic int32_t g_gc_percent = 100;
static _Atomic int64_t g_gc_live_bytes_atomic = 0;
static _Atomic int64_t g_gc_heap_sys_atomic = 0;
static bool            g_gc_in_progress = false;
void __llgo2_gc_collect(void);
static llgo2_gc_global* g_gc_globals = NULL;
static int64_t          g_gc_num_globals = 0;
static int64_t          g_gc_cap_globals = 0;

// --- Poisson Heap Allocation Profiler (runtime.MemProfile / runtime/pprof) ---
extern int64_t __llgo2_nanotime(void);
extern int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap);
extern bool    __llgo2_pcln_contains_pc(uintptr_t raw_pc);

#define LLGO2_MPROF_MAX_STK    32
#define LLGO2_MPROF_HASH_SIZE  4096
#define LLGO2_MPROF_CHUNK_BITS 10
#define LLGO2_MPROF_CHUNK_SIZE (1u << LLGO2_MPROF_CHUNK_BITS)
#define LLGO2_MPROF_MAX_CHUNKS 1024

typedef struct llgo2_mprof_bucket {
    struct llgo2_mprof_bucket* hash_next;
    uint32_t         id;         // 1-based stable bucket ID
    int32_t          nstk;
    uint64_t         hash;
    int64_t          size;       // object size (16 for tiny <=16B noscan, else exact)
    _Atomic int64_t  alloc_objs;
    _Atomic int64_t  free_objs;
    uintptr_t        stk[LLGO2_MPROF_MAX_STK];
} llgo2_mprof_bucket;

typedef struct llgo2_mprof_crecord {
    int64_t   size;
    int64_t   alloc_objs;
    int64_t   free_objs;
    int64_t   nstk;
    uintptr_t stk[LLGO2_MPROF_MAX_STK];
} llgo2_mprof_crecord;

static int64_t*            g_mprof_rate_ptr = NULL;
static llgo2_fast_mutex    g_mprof_mu = {0};
static llgo2_mprof_bucket* g_mprof_hash[LLGO2_MPROF_HASH_SIZE];
static llgo2_mprof_bucket* g_mprof_chunks[LLGO2_MPROF_MAX_CHUNKS];
static _Atomic uint32_t    g_mprof_count = 0;

static __thread int64_t  tls_mprof_next_sample = 0;
static __thread int64_t  tls_mprof_last_rate = 0;
static __thread uint64_t tls_mprof_rng = 0;
static __thread uint8_t  tls_in_mprof = 0;

void __llgo2_mprof_set_rate_ptr(void* ptr) {
    g_mprof_rate_ptr = (int64_t*)ptr;
}

static inline int64_t llgo2_mprof_next_sample(int64_t rate) {
    if (rate <= 0) return INT64_MAX;
    if (rate == 1) return 0;
    uint64_t x = tls_mprof_rng;
    if (__builtin_expect(x == 0, 0)) {
        x = (uint64_t)__llgo2_nanotime() ^ ((uintptr_t)&x * 0x9e3779b97f4a7c15ULL);
        if (x == 0) x = 0x517cc1b727220a95ULL;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    tls_mprof_rng = x;
    uint64_t r = x * 0x2545F4914F6CDD1DULL;
    // Uniform u in (0, 1] using 53 mantissa bits -> exact Exp(mean=rate).
    double u = (double)((r >> 11) + 1ULL) / (double)((1ULL << 53) + 1ULL);
    int64_t d = (int64_t)(-log(u) * (double)rate) + 1;
    if (d < 1) d = 1;
    return d;
}

static __attribute__((noinline)) uint32_t llgo2_mprof_record_alloc(int64_t prof_sz) {
    tls_in_mprof = 1;
    uintptr_t raw[LLGO2_MPROF_MAX_STK + 8];
    int64_t nraw = __llgo2_backtrace(raw, LLGO2_MPROF_MAX_STK + 8);
    int64_t start = 0;
    while (start < nraw && start < 6 && !__llgo2_pcln_contains_pc(raw[start])) {
        start++;
    }
    if (start >= nraw && nraw > 2) {
        start = 2; // Fallback when binary has no pclntab
    }
    int32_t nstk = (int32_t)(nraw - start);
    if (nstk < 0) nstk = 0;
    if (nstk > LLGO2_MPROF_MAX_STK) nstk = LLGO2_MPROF_MAX_STK;
    uintptr_t stk[LLGO2_MPROF_MAX_STK];
    uint64_t h = (uint64_t)prof_sz * 0x9e3779b97f4a7c15ULL;
    for (int32_t i = 0; i < nstk; i++) {
        stk[i] = raw[start + i];
        h ^= stk[i] + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }

    uint32_t hidx = (uint32_t)(h & (LLGO2_MPROF_HASH_SIZE - 1));
    llgo2_fast_lock(&g_mprof_mu);
    llgo2_mprof_bucket* found = NULL;
    for (llgo2_mprof_bucket* b = g_mprof_hash[hidx]; b != NULL; b = b->hash_next) {
        if (b->hash == h && b->size == prof_sz && b->nstk == nstk &&
            (nstk == 0 || memcmp(b->stk, stk, (size_t)nstk * sizeof(uintptr_t)) == 0)) {
            found = b;
            break;
        }
    }
    if (!found) {
        uint32_t idx = atomic_load_explicit(&g_mprof_count, memory_order_relaxed);
        uint32_t ci = idx >> LLGO2_MPROF_CHUNK_BITS;
        uint32_t co = idx & (LLGO2_MPROF_CHUNK_SIZE - 1);
        if (ci < LLGO2_MPROF_MAX_CHUNKS) {
            if (!g_mprof_chunks[ci]) {
                g_mprof_chunks[ci] = (llgo2_mprof_bucket*)calloc(LLGO2_MPROF_CHUNK_SIZE, sizeof(llgo2_mprof_bucket));
            }
            if (g_mprof_chunks[ci]) {
                found = &g_mprof_chunks[ci][co];
                found->id = idx + 1;
                found->nstk = nstk;
                found->hash = h;
                found->size = prof_sz;
                atomic_store_explicit(&found->alloc_objs, 0, memory_order_relaxed);
                atomic_store_explicit(&found->free_objs, 0, memory_order_relaxed);
                if (nstk > 0) memcpy(found->stk, stk, (size_t)nstk * sizeof(uintptr_t));
                found->hash_next = g_mprof_hash[hidx];
                g_mprof_hash[hidx] = found;
                atomic_store_explicit(&g_mprof_count, idx + 1, memory_order_release);
            }
        }
    }
    uint32_t bid = 0;
    if (found) {
        atomic_fetch_add_explicit(&found->alloc_objs, 1, memory_order_relaxed);
        bid = found->id;
    }
    llgo2_fast_unlock(&g_mprof_mu);
    tls_in_mprof = 0;
    return bid;
}

static inline void llgo2_mprof_record_free_stw(uint32_t bid) {
    if (bid == 0) return;
    uint32_t idx = bid - 1;
    uint32_t ci = idx >> LLGO2_MPROF_CHUNK_BITS;
    uint32_t co = idx & (LLGO2_MPROF_CHUNK_SIZE - 1);
    if (ci < LLGO2_MPROF_MAX_CHUNKS && g_mprof_chunks[ci]) {
        atomic_fetch_add_explicit(&g_mprof_chunks[ci][co].free_objs, 1, memory_order_relaxed);
    }
}

int64_t __llgo2_mprof_read(void* out_raw, int64_t cap, bool inuse_zero) {
    uint32_t total = atomic_load_explicit(&g_mprof_count, memory_order_acquire);
    llgo2_mprof_crecord* out = (llgo2_mprof_crecord*)out_raw;
    int64_t matched = 0;
    for (uint32_t idx = 0; idx < total; idx++) {
        uint32_t ci = idx >> LLGO2_MPROF_CHUNK_BITS;
        uint32_t co = idx & (LLGO2_MPROF_CHUNK_SIZE - 1);
        llgo2_mprof_bucket* b = &g_mprof_chunks[ci][co];
        int64_t ao = atomic_load_explicit(&b->alloc_objs, memory_order_relaxed);
        int64_t fo = atomic_load_explicit(&b->free_objs, memory_order_relaxed);
        if (ao == 0) continue;
        if (!inuse_zero && ao <= fo) continue;
        if (out && matched < cap) {
            out[matched].size = b->size;
            out[matched].alloc_objs = ao;
            out[matched].free_objs = fo;
            out[matched].nstk = b->nstk;
            for (int32_t k = 0; k < b->nstk; k++) out[matched].stk[k] = b->stk[k];
            for (int32_t k = b->nstk; k < LLGO2_MPROF_MAX_STK; k++) out[matched].stk[k] = 0;
        }
        matched++;
    }
    return matched;
}

static inline int64_t gc_compute_threshold(int64_t live_bytes, int32_t pct) {
    if (pct < 0) return INT64_MAX;
    if (pct == 0) return 512 * 1024;
    int64_t base = live_bytes < (4 * 1024 * 1024) ? (4 * 1024 * 1024) : live_bytes;
    if (pct > 1000000) return INT64_MAX / 2;
    int64_t t = (base / 100) * (int64_t)pct;
    if (t < 4 * 1024 * 1024) t = 4 * 1024 * 1024;
    return t;
}

int32_t __llgo2_set_gc_percent(int32_t in) {
    int32_t old = atomic_exchange_explicit(&g_gc_percent, in, memory_order_acq_rel);
    int64_t live = atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed);
    int64_t thresh = gc_compute_threshold(live, in);
    atomic_store_explicit(&g_gc_next_threshold, thresh, memory_order_release);
    return old;
}

uint64_t __llgo2_memstats_live_bytes(void) {
    int64_t live = atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed);
    int64_t since = atomic_load_explicit(&g_gc_alloc_since_gc, memory_order_relaxed);
    if (live < 0) live = 0;
    if (since < 0) since = 0;
    return (uint64_t)(live + since);
}

uint64_t __llgo2_memstats_heap_sys(void) {
    int64_t sys = atomic_load_explicit(&g_gc_heap_sys_atomic, memory_order_relaxed);
    uint64_t cur = __llgo2_memstats_live_bytes();
    return (sys > 0 && (uint64_t)sys > cur) ? (uint64_t)sys : cur;
}

static llgo2_coro*        g_all_coros = NULL;
static llgo2_coro*        g_rq_head = NULL;
static llgo2_coro*        g_rq_tail = NULL;
static LLGO2_TLS llgo2_coro* tls_cur_coro = NULL;
static llgo2_chan*        g_all_chans = NULL;
static _Atomic int64_t    g_total_coros = 0;
static _Atomic int64_t    g_busy_workers = 0;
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
        int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_relaxed);
        int64_t since = atomic_fetch_add_explicit(&g_gc_alloc_since_gc, size, memory_order_relaxed) + size;
        int64_t thresh = atomic_load_explicit(&g_gc_next_threshold, memory_order_relaxed);
        if (__builtin_expect(pct >= 0 && since >= thresh, 0)) {
            atomic_store_explicit(&g_gc_alloc_since_gc, 0, memory_order_relaxed);
            __llgo2_gc_collect();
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
    hdr->mprof_bucket = 0;
    hdr->marked = 0;
    hdr->from_slab = from_slab;
    hdr->is_map = 0;
    int64_t* rate_ptr = g_mprof_rate_ptr;
    if (__builtin_expect(rate_ptr != NULL && !tls_in_mprof && !g_gc_in_progress, 1)) {
        int64_t rate = __atomic_load_n(rate_ptr, __ATOMIC_RELAXED);
        if (__builtin_expect(rate > 0, 1)) {
            int64_t prof_sz = (size <= 16 && ptrdata == 0) ? 16 : size;
            if (__builtin_expect(rate != tls_mprof_last_rate, 0)) {
                tls_mprof_last_rate = rate;
                tls_mprof_next_sample = llgo2_mprof_next_sample(rate);
            }
            tls_mprof_next_sample -= prof_sz;
            if (__builtin_expect(tls_mprof_next_sample < 0, 0)) {
                tls_mprof_next_sample = llgo2_mprof_next_sample(rate);
                hdr->mprof_bucket = llgo2_mprof_record_alloc(prof_sz);
            }
        }
    }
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

void* __llgo2_alloc_gc_map(int64_t size) {
    if (size <= 0) size = 1;
    llgo2_record_alloc((size_t)size);
    llgo2_gc_hdr* hdr = (llgo2_gc_hdr*)calloc(1, sizeof(llgo2_gc_hdr) + (size_t)size);
    if (!hdr) {
        fprintf(stderr, "fatal error: out of memory allocating map (%lld bytes)\n", (long long)size);
        abort();
    }
    hdr->size = size;
    hdr->ptrdata = 0;
    hdr->bitmap = 0;
    hdr->slab_off = 0;
    hdr->mprof_bucket = 0;
    hdr->marked = 0;
    hdr->from_slab = 0;
    hdr->is_map = 1;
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
    if (!addr || ptrdata <= 0) return;
    if (g_gc_num_globals >= g_gc_cap_globals) {
        int64_t ncap = g_gc_cap_globals == 0 ? 1024 : g_gc_cap_globals * 2;
        llgo2_gc_global* ng = (llgo2_gc_global*)realloc(g_gc_globals, (size_t)ncap * sizeof(llgo2_gc_global));
        if (!ng) return;
        g_gc_globals = ng;
        g_gc_cap_globals = ncap;
    }
    g_gc_globals[g_gc_num_globals].addr = addr;
    g_gc_globals[g_gc_num_globals].ptrdata = ptrdata;
    g_gc_globals[g_gc_num_globals].bitmap = bitmap;
    g_gc_num_globals++;
}

void __llgo2_gc_register_globals_ptr_batch(void* const* addrs, int64_t n) {
    if (!addrs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_gc_register_global(addrs[i], (int64_t)sizeof(void*), 1ULL);
    }
}

void __llgo2_gc_register_globals_batch(const llgo2_gc_global* entries, int64_t n) {
    if (!entries || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_gc_register_global(entries[i].addr, entries[i].ptrdata, entries[i].bitmap);
    }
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
    void*    obj;
    void*    fv;
    void*    iface_tab;
    int64_t  ret_size;
    uint64_t id;
    uint8_t  is_zero_arg;
    uint8_t  active;
} llgo2_finalizer;

static llgo2_finalizer* g_finalizers = NULL;
static int64_t g_fin_len = 0;
static int64_t g_fin_cap = 0;
static uint64_t g_fin_next_id = 1;

// Open-addressed hash table mapping obj -> (index+1) in g_finalizers for O(1) SetFinalizer lookup.
typedef struct {
    void*   obj;
    int64_t slot; // 1-based index into g_finalizers, 0 = empty, -1 = tombstone
} llgo2_fin_ht_entry;
static llgo2_fin_ht_entry* g_fin_ht = NULL;
static size_t g_fin_ht_cap = 0;
static size_t g_fin_ht_used = 0;

static inline size_t fin_ptr_hash(void* p) {
    uintptr_t x = (uintptr_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return (size_t)x;
}

static void fin_ht_rebuild_locked(void) {
    size_t ncap = 64;
    while (ncap < (size_t)g_fin_len * 4u) ncap <<= 1;
    llgo2_fin_ht_entry* nt = (llgo2_fin_ht_entry*)calloc(ncap, sizeof(llgo2_fin_ht_entry));
    if (!nt) return;
    size_t mask = ncap - 1;
    size_t used = 0;
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (!g_finalizers[i].active || g_finalizers[i].is_zero_arg) continue;
        size_t idx = fin_ptr_hash(g_finalizers[i].obj) & mask;
        while (nt[idx].slot > 0) idx = (idx + 1) & mask;
        nt[idx].obj = g_finalizers[i].obj;
        nt[idx].slot = i + 1;
        used++;
    }
    free(g_fin_ht);
    g_fin_ht = nt;
    g_fin_ht_cap = ncap;
    g_fin_ht_used = used;
}

static int64_t fin_ht_find_locked(void* obj) {
    if (g_fin_ht_cap == 0) return -1;
    size_t mask = g_fin_ht_cap - 1;
    size_t idx = fin_ptr_hash(obj) & mask;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) return -1;
        if (s > 0 && g_fin_ht[idx].obj == obj) {
            int64_t fi = s - 1;
            if (fi < g_fin_len && g_finalizers[fi].active && !g_finalizers[fi].is_zero_arg && g_finalizers[fi].obj == obj) {
                return fi;
            }
            return -1;
        }
        idx = (idx + 1) & mask;
    }
    return -1;
}

static void fin_ht_insert_locked(void* obj, int64_t fi) {
    if (g_fin_ht_cap == 0 || (g_fin_ht_used + 1) * 2 >= g_fin_ht_cap) {
        fin_ht_rebuild_locked();
        return;
    }
    size_t mask = g_fin_ht_cap - 1;
    size_t idx = fin_ptr_hash(obj) & mask;
    size_t first_tomb = (size_t)-1;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) {
            size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
            g_fin_ht[dst].obj = obj;
            g_fin_ht[dst].slot = fi + 1;
            if (first_tomb == (size_t)-1) g_fin_ht_used++;
            return;
        }
        if (s < 0 && first_tomb == (size_t)-1) {
            first_tomb = idx;
        } else if (s > 0 && g_fin_ht[idx].obj == obj) {
            g_fin_ht[idx].slot = fi + 1;
            return;
        }
        idx = (idx + 1) & mask;
    }
    fin_ht_rebuild_locked();
}

static void fin_ht_remove_locked(void* obj) {
    if (g_fin_ht_cap == 0) return;
    size_t mask = g_fin_ht_cap - 1;
    size_t idx = fin_ptr_hash(obj) & mask;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) return;
        if (s > 0 && g_fin_ht[idx].obj == obj) {
            g_fin_ht[idx].slot = -1;
            g_fin_ht[idx].obj = NULL;
            return;
        }
        idx = (idx + 1) & mask;
    }
}

void __llgo2_set_finalizer_ex(void* obj, void* fv, void* iface_tab, int64_t ret_size) {
    if (!obj) return;
    gc_hard_lock();
    // O(1) lookup of existing SetFinalizer entry on obj.
    int64_t existing = fin_ht_find_locked(obj);
    if (existing >= 0) {
        if (!fv) {
            g_finalizers[existing].active = 0;
            fin_ht_remove_locked(obj);
        } else {
            g_finalizers[existing].fv = fv;
            g_finalizers[existing].iface_tab = iface_tab;
            g_finalizers[existing].ret_size = ret_size;
        }
        gc_hard_unlock();
        return;
    }
    if (!fv) {
        gc_hard_unlock();
        return;
    }
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    int64_t fi = g_fin_len++;
    g_finalizers[fi] = (llgo2_finalizer){ obj, fv, iface_tab, ret_size, g_fin_next_id++, 0, 1 };
    fin_ht_insert_locked(obj, fi);
    gc_hard_unlock();
}

void __llgo2_set_finalizer(void* obj, void* fv) {
    __llgo2_set_finalizer_ex(obj, fv, NULL, 0);
}

static _Atomic int32_t g_cleanup_worker_active = 0;

uint64_t __llgo2_add_cleanup(void* obj, void* fv) {
    if (!obj || !fv) return 0;
#if LLGO2_HAS_PTHREAD
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
#endif
    gc_hard_lock();
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    uint64_t id = g_fin_next_id++;
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fv, NULL, 0, id, 1, 1 };
    gc_hard_unlock();
    return id;
}

void __llgo2_stop_cleanup(uint64_t id) {
    if (id == 0) return;
    gc_hard_lock();
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && g_finalizers[i].id == id) {
            g_finalizers[i].active = 0;
            break;
        }
    }
    gc_hard_unlock();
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

// Lightweight standalone finalizer invoker (zero dependency on rt_reflectcall.c
// so non-reflect binaries like m20_http stay tiny!) supporting 1-2 arg words
// (pointer or 2-word interface) and arbitrary sret return buffers.
void __llgo2_call_finalizer(void* fv, uintptr_t arg0, uintptr_t arg1, int64_t ret_size) {
    if (!fv) return;
    void* code = *(void**)fv;
    if (!code) return;
    uint8_t stack_ret[256];
    void* ret_buf = stack_ret;
    bool heap_ret = false;
    if (ret_size > (int64_t)sizeof(stack_ret)) {
        ret_buf = calloc(1, (size_t)ret_size);
        if (!ret_buf) return;
        heap_ret = true;
    } else if (ret_size > 0) {
        memset(stack_ret, 0, (size_t)ret_size);
    }
#if defined(__aarch64__) || defined(__arm64__)
    register void*     r_fv   __asm__("x20") = fv;
    register uintptr_t r_a0   __asm__("x0")  = arg0;
    register uintptr_t r_a1   __asm__("x1")  = arg1;
    register void*     r_sret __asm__("x8")  = ret_buf;
    register void*     r_fn   __asm__("x9")  = code;
    __asm__ volatile(
        "blr %[fn]\n"
        : "+r"(r_a0), "+r"(r_a1), "+r"(r_fv), "+r"(r_sret), [fn] "+r"(r_fn)
        :
        : "x2", "x3", "x4", "x5", "x6", "x7", "x10", "x11", "x12", "x13",
          "x14", "x15", "x16", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
          "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
          "cc", "memory");
#elif defined(__x86_64__)
    if (ret_size > 16) {
        typedef void (*fin_sret_t)(void* LLGO2_SWIFTSELF, void*, uintptr_t, uintptr_t) LLGO2_SWIFTCALL;
        ((fin_sret_t)code)(fv, ret_buf, arg0, arg1);
    } else {
        typedef void (*fin_reg_t)(void* LLGO2_SWIFTSELF, uintptr_t, uintptr_t) LLGO2_SWIFTCALL;
        ((fin_reg_t)code)(fv, arg0, arg1);
    }
#else
    (void)arg1;
    llgo2_call_fv1(fv, (void*)arg0);
#endif
    if (heap_ret) {
        free(ret_buf);
    }
}

static void* gc_mmap_alloc_bytes(size_t bytes) {
#if (defined(__APPLE__) || defined(__linux__)) && LLGO2_HAS_PTHREAD
    size_t sz = (bytes + 4095u) & ~(size_t)4095u;
    if (sz == 0) sz = 4096u;
    void* p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
#else
    return malloc(bytes > 0 ? bytes : 16);
#endif
}

static void gc_mmap_free_bytes(void* p, size_t bytes) {
    if (!p) return;
#if (defined(__APPLE__) || defined(__linux__)) && LLGO2_HAS_PTHREAD
    size_t sz = (bytes + 4095u) & ~(size_t)4095u;
    if (sz == 0) sz = 4096u;
    munmap(p, sz);
#else
    (void)bytes;
    free(p);
#endif
}

static llgo2_gc_hdr**   g_gc_sorted_buf = NULL;
static size_t           g_gc_sorted_cap_bytes = 0;
static llgo2_gc_hdr**   g_gc_wl_buf = NULL;
static size_t           g_gc_wl_cap_bytes = 0;
static llgo2_finalizer* g_gc_ready_buf = NULL;
static size_t           g_gc_ready_cap_bytes = 0;

static void gc_drain_worklist(gc_worklist* wl) {
    while (wl->len > 0) {
        llgo2_gc_hdr* h = wl->data[--wl->len];
        if (h->is_map) {
            llgo2_map_gc_scan((llgo2_map*)(h + 1), wl, (void (*)(void*, void*))gc_mark_ptr);
        } else if (h->ptrdata > 0) {
            gc_scan_region_exact(wl, (void*)(h + 1), h->ptrdata, h->bitmap);
        }
    }
}

void __llgo2_gc_collect(void) {
#if LLGO2_HAS_PTHREAD
    volatile uintptr_t saved_regs[16];
    llgo2_spill_callee_saved_regs(saved_regs);
#endif
    gc_hard_lock();
    atomic_store_explicit(&g_gc_active_atomic, 1u, memory_order_release);
    g_gc_in_progress = true;
    atomic_store_explicit(&g_gc_alloc_since_gc, 0, memory_order_relaxed);

    // Strict lock order: g_gc_mu -> g_sched_mu -> g_cleanup_mu -> g_coro_pool_mu -> g_m_states_spin.
    extern void __llgo2_coro_pool_lock(void);
    extern void __llgo2_coro_pool_unlock(void);
    SCHED_LOCK();
#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_cleanup_mu);
#endif
    __llgo2_coro_pool_lock();
    llgo2_m_states_lock();

#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    // True Stop-The-World: freeze all other active Go M threads before touching
    // TLS buckets, heap objects, or scanning registers+stacks. Zero malloc/free
    // calls occur between thread_suspend and thread_resume (deadlock-free!).
    // Static storage (guarded by g_gc_mu) avoids putting 3 KiB of uninitialized
    // stack arrays on the collector's stack frame.
    mach_port_t self_mt = mach_thread_self();
    static mach_port_t suspended[LLGO2_MAX_M_STATES];
    static uintptr_t   suspended_hi[LLGO2_MAX_M_STATES];
    int32_t     n_susp = 0;
    for (int attempt = 0; attempt < 64; attempt++) {
        n_susp = 0;
        int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
            if (atomic_load_explicit(&__llgo2_m_states[i].in_use, memory_order_acquire) == 0) continue;
            if (atomic_load_explicit(&__llgo2_m_states[i].gc_idle, memory_order_acquire) != 0) continue;
            mach_port_t mt = __llgo2_m_states[i].mach_thread;
            if (mt == MACH_PORT_NULL || mt == self_mt) continue;
            if (thread_suspend(mt) == KERN_SUCCESS) {
                suspended[n_susp] = mt;
                suspended_hi[n_susp] = __llgo2_m_states[i].gc_stack_hi;
                n_susp++;
            }
        }
        bool bucket_busy = false;
        for (llgo2_tls_gc_bucket* b = g_gc_tls_buckets; b != NULL; b = b->next_bucket) {
            if (atomic_load_explicit(&b->mu.state, memory_order_acquire) != 0) {
                bucket_busy = true;
                break;
            }
        }
        if (!bucket_busy) break;
        for (int32_t k = 0; k < n_susp; k++) {
            thread_resume(suspended[k]);
        }
        n_susp = 0;
        sched_yield();
    }
#endif

    // Snapshot closed slabs BEFORE flushing TLS buckets so every object from a
    // can_free slab is guaranteed to be flushed into g_gc_all_objs.
    for (llgo2_gc_slab* s = g_gc_slabs; s != NULL; s = s->next) {
        s->live_count = 0;
        s->can_free = atomic_load_explicit(&s->closed, memory_order_acquire);
    }
    gc_flush_all_tls_buckets_locked();
    gc_worklist wl = { NULL, 0, 0, NULL, 0, ~(uintptr_t)0, 0 };

    // Build sorted address index of all heap objects for O(log N) marking
    // using mmap-backed persistent scratch buffers (zero libc malloc during STW!).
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
        size_t need_bytes = obj_count * sizeof(llgo2_gc_hdr*);
        if (need_bytes > g_gc_sorted_cap_bytes) {
            size_t alloc_bytes = need_bytes < 65536u ? 65536u : need_bytes * 2u;
            llgo2_gc_hdr** nb = (llgo2_gc_hdr**)gc_mmap_alloc_bytes(alloc_bytes);
            if (nb) {
                gc_mmap_free_bytes(g_gc_sorted_buf, g_gc_sorted_cap_bytes);
                g_gc_sorted_buf = nb;
                g_gc_sorted_cap_bytes = alloc_bytes;
            }
        }
        if (need_bytes > g_gc_wl_cap_bytes) {
            size_t alloc_bytes = need_bytes < 65536u ? 65536u : need_bytes * 2u;
            llgo2_gc_hdr** nb = (llgo2_gc_hdr**)gc_mmap_alloc_bytes(alloc_bytes);
            if (nb) {
                gc_mmap_free_bytes(g_gc_wl_buf, g_gc_wl_cap_bytes);
                g_gc_wl_buf = nb;
                g_gc_wl_cap_bytes = alloc_bytes;
            }
        }
        wl.sorted = g_gc_sorted_buf;
        wl.data = g_gc_wl_buf;
        wl.cap = g_gc_wl_cap_bytes / sizeof(llgo2_gc_hdr*);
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

    // 1b. Conservative scan of calling thread's C stack + spilled registers AND
    // every suspended OS thread's live registers + C stack!
#if LLGO2_HAS_PTHREAD
    if (obj_count > 0) {
        gc_scan_conservative_range(&wl, (uintptr_t)&saved_regs, (uintptr_t)&saved_regs + sizeof(saved_regs));
#if defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__)
        // Start scanning at caller's stack frame (above __llgo2_gc_collect's own C frame)
        // so stale stack slots from prior returned calls inside our frame never pin dead objects.
        uintptr_t stack_lo = (uintptr_t)__builtin_frame_address(0) + 2u * sizeof(uintptr_t);
#else
        uintptr_t stack_lo = (uintptr_t)&saved_regs;
#endif
        uintptr_t stack_hi = llgo2_current_stack_top();
        if (stack_hi > stack_lo && (stack_hi - stack_lo) <= (32u * 1024u * 1024u)) {
            gc_scan_conservative_range(&wl, stack_lo, stack_hi);
        }
#if defined(__APPLE__)
        for (int32_t k = 0; k < n_susp; k++) {
#if defined(__aarch64__) || defined(__arm64__)
            arm_thread_state64_t ts;
            mach_msg_type_number_t cnt = ARM_THREAD_STATE64_COUNT;
            if (thread_get_state(suspended[k], ARM_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                for (int r = 0; r < 29; r++) {
                    uintptr_t rv = (uintptr_t)ts.__x[r];
                    if (rv >= wl.min_addr && rv < wl.max_addr) gc_mark_ptr(&wl, (void*)rv);
                }
                uintptr_t fpv = (uintptr_t)ts.__fp;
                if (fpv >= wl.min_addr && fpv < wl.max_addr) gc_mark_ptr(&wl, (void*)fpv);
                uintptr_t tsp = (uintptr_t)ts.__sp;
                uintptr_t thi = suspended_hi[k];
                if (tsp != 0 && thi > tsp && (thi - tsp) <= (16u * 1024u * 1024u)) {
                    gc_scan_conservative_range(&wl, tsp, thi);
                }
            }
#elif defined(__x86_64__)
            x86_thread_state64_t ts;
            mach_msg_type_number_t cnt = x86_THREAD_STATE64_COUNT;
            if (thread_get_state(suspended[k], x86_THREAD_STATE64, (thread_state_t)&ts, &cnt) == KERN_SUCCESS) {
                uintptr_t regs[15] = {
                    ts.__rax, ts.__rbx, ts.__rcx, ts.__rdx, ts.__rdi, ts.__rsi, ts.__rbp,
                    ts.__r8, ts.__r9, ts.__r10, ts.__r11, ts.__r12, ts.__r13, ts.__r14, ts.__r15
                };
                for (int r = 0; r < 15; r++) {
                    if (regs[r] >= wl.min_addr && regs[r] < wl.max_addr) gc_mark_ptr(&wl, (void*)regs[r]);
                }
                uintptr_t tsp = (uintptr_t)ts.__rsp;
                uintptr_t thi = suspended_hi[k];
                if (tsp != 0 && thi > tsp && (thi - tsp) <= (16u * 1024u * 1024u)) {
                    gc_scan_conservative_range(&wl, tsp, thi);
                }
            }
#endif
        }
#else
        // Non-Darwin fallback: scan OS threads parked in __llgo2_coro_run_sync.
        int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        for (int32_t i = 0; i < m_hi && i < LLGO2_MAX_M_STATES; i++) {
            if (atomic_load_explicit(&__llgo2_m_states[i].in_use, memory_order_acquire) == 0) continue;
            uintptr_t psp = atomic_load_explicit(&__llgo2_m_states[i].gc_parked_sp, memory_order_acquire);
            uintptr_t phi = __llgo2_m_states[i].gc_stack_hi;
            if (psp != 0 && phi > psp && (phi - psp) <= (16u * 1024u * 1024u)) {
                gc_scan_conservative_range(&wl, psp, phi);
            }
        }
#endif
    }
#endif

    // 2. Exact stackless coroutine frames (active, queued, and channel-parked) + saved coro defers.
    extern void __llgo2_coro_gc_mark_tls(void* wl_ptr, void (*mark_fn)(void*, void*));
    __llgo2_coro_gc_mark_tls(&wl, (void (*)(void*, void*))gc_mark_ptr);
    extern void __llgo2_coro_defers_gc_mark(void* wl_ptr, void (*mark_fn)(void*, void*));
    __llgo2_coro_defers_gc_mark(&wl, (void (*)(void*, void*))gc_mark_ptr);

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

    // 3b. Mark registered finalizer/cleanup closure environments and interface vtables (NOT the watched objs!).
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active) {
            if (g_finalizers[i].fv) gc_mark_ptr(&wl, g_finalizers[i].fv);
            if (g_finalizers[i].iface_tab) gc_mark_ptr(&wl, g_finalizers[i].iface_tab);
        }
    }
#if LLGO2_HAS_PTHREAD
    for (int64_t i = g_cleanup_q_head; i < g_cleanup_q_tail; i++) {
        if (g_cleanup_q[i % g_cleanup_q_cap]) {
            gc_mark_ptr(&wl, g_cleanup_q[i % g_cleanup_q_cap]);
        }
    }
#endif

    // 4. Drain worklist using exact ptrdata + bitmap + map scanner!
    gc_drain_worklist(&wl);

    // 4a. Go finalizer dependency ordering: mark everything strictly reachable
    // from unreachable finalized objects so if A -> B both have finalizers,
    // B stays marked this cycle and finalA runs before finalB.
    if (g_fin_len > 0 && wl.sorted_len > 0) {
        bool marked_any = false;
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (!g_finalizers[i].active || g_finalizers[i].is_zero_arg) continue;
            llgo2_gc_hdr* fh = gc_find_hdr_sorted(&wl, (uintptr_t)g_finalizers[i].obj);
            if (fh && !fh->marked) {
                if (fh->is_map) {
                    llgo2_map_gc_scan((llgo2_map*)(fh + 1), &wl, (void (*)(void*, void*))gc_mark_ptr);
                    marked_any = true;
                } else if (fh->ptrdata > 0) {
                    gc_scan_region_exact(&wl, (void*)(fh + 1), fh->ptrdata, fh->bitmap);
                    marked_any = true;
                }
            }
        }
        if (marked_any) {
            gc_drain_worklist(&wl);
        }
    }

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

    // 5. Sweep unmarked heap objects, detaching ready finalizers into mmap buffer
    // and unlinking dead objects/slabs without calling libc free() while STW!
    if (g_fin_len > 0) {
        size_t need_ready = (size_t)g_fin_len * sizeof(llgo2_finalizer);
        if (need_ready > g_gc_ready_cap_bytes) {
            size_t alloc_bytes = need_ready < 4096u ? 4096u : need_ready * 2u;
            llgo2_finalizer* nb = (llgo2_finalizer*)gc_mmap_alloc_bytes(alloc_bytes);
            if (nb) {
                gc_mmap_free_bytes(g_gc_ready_buf, g_gc_ready_cap_bytes);
                g_gc_ready_buf = nb;
                g_gc_ready_cap_bytes = alloc_bytes;
            }
        }
    }
    int64_t ready_len = 0;
    int64_t ready_cap = (int64_t)(g_gc_ready_cap_bytes / sizeof(llgo2_finalizer));
    // O(F log N) finalizer detachment pass (replaces O(N * F) scan inside sweep).
    bool fin_compacted_need_ht = false;
    if (g_fin_len > 0 && wl.sorted_len > 0) {
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (!g_finalizers[i].active) continue;
            llgo2_gc_hdr* fh = gc_find_hdr_sorted(&wl, (uintptr_t)g_finalizers[i].obj);
            if (!fh) {
                // Target object no longer on heap (or non-GC address): drop entry.
                continue;
            }
            if (!fh->marked) {
                if (g_gc_ready_buf && ready_len < ready_cap) {
                    g_gc_ready_buf[ready_len++] = g_finalizers[i];
                }
                g_finalizers[i].active = 0;
                fin_compacted_need_ht = true;
                if (!g_finalizers[i].is_zero_arg) {
                    // Mark with 2 = keep alive for finalizer resurrection this cycle.
                    fh->marked = 2;
                }
            }
        }
    }
    int64_t live_bytes = 0;
    llgo2_gc_hdr* dead_objs = NULL;
    llgo2_gc_hdr** pp = &g_gc_all_objs;
    while (*pp != NULL) {
        llgo2_gc_hdr* h = *pp;
        if (!h->marked) {
            if (h->mprof_bucket != 0) {
                llgo2_mprof_record_free_stw(h->mprof_bucket);
            }
            *pp = h->next;
            if (!h->from_slab) {
                h->next = dead_objs;
                dead_objs = h;
            }
            g_gc_live_objs--;
            g_gc_freed_objs++;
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

    int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_relaxed);
    atomic_store_explicit(&g_gc_live_bytes_atomic, live_bytes, memory_order_relaxed);
    int64_t prev_sys = atomic_load_explicit(&g_gc_heap_sys_atomic, memory_order_relaxed);
    int64_t cur_sys = live_bytes + g_gc_live_slabs * (int64_t)LLGO2_TLS_SLAB_SIZE;
    if (cur_sys > prev_sys) {
        atomic_store_explicit(&g_gc_heap_sys_atomic, cur_sys, memory_order_relaxed);
    }
    atomic_store_explicit(&g_gc_next_threshold, gc_compute_threshold(live_bytes, pct), memory_order_release);

    // 5b. Unlink completely empty closed 64 KiB GC slabs (freed after STW resume).
    llgo2_gc_slab* dead_slabs = NULL;
    llgo2_gc_slab** sp = &g_gc_slabs;
    while (*sp != NULL) {
        llgo2_gc_slab* s = *sp;
        if (s->can_free && s->live_count == 0) {
            *sp = s->next;
            s->next = dead_slabs;
            dead_slabs = s;
            g_gc_live_slabs--;
            g_gc_freed_slabs++;
        } else {
            sp = &s->next;
        }
    }

    // Compact inactive finalizers if array grew large (rebuild hash table after STW resume).
    if (g_fin_len > 32) {
        int64_t w = 0;
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (g_finalizers[i].active) g_finalizers[w++] = g_finalizers[i];
        }
        if (w != g_fin_len) fin_compacted_need_ht = true;
        g_fin_len = w;
    }
    g_gc_cycles++;

#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    for (int32_t k = 0; k < n_susp; k++) {
        thread_resume(suspended[k]);
    }
#endif
    llgo2_m_states_unlock();
    if (fin_compacted_need_ht && g_fin_ht_cap > 0) {
        fin_ht_rebuild_locked();
    }
    __llgo2_coro_pool_unlock();
#if LLGO2_HAS_PTHREAD
    pthread_mutex_unlock(&g_cleanup_mu);
#endif
    SCHED_UNLOCK();

    // Copy ready finalizers before releasing g_gc_mu so concurrent GC cycles
    // cannot overwrite g_gc_ready_buf while we execute finalizers below.
    llgo2_finalizer* ready = NULL;
    if (ready_len > 0 && g_gc_ready_buf) {
        ready = (llgo2_finalizer*)malloc((size_t)ready_len * sizeof(llgo2_finalizer));
        if (ready) {
            memcpy(ready, g_gc_ready_buf, (size_t)ready_len * sizeof(llgo2_finalizer));
        } else {
            ready_len = 0;
        }
    }

    g_gc_in_progress = false;
    atomic_store_explicit(&g_gc_active_atomic, 0u, memory_order_release);
    gc_hard_unlock();

#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    mach_port_deallocate(mach_task_self(), self_mt);
#endif

    // 5c. Return dead heap objects (and dead maps' internal buffers) & slabs to libc.
    while (dead_objs != NULL) {
        llgo2_gc_hdr* next = dead_objs->next;
        if (dead_objs->is_map) {
            llgo2_map_free_contents((llgo2_map*)(dead_objs + 1));
        }
        free(dead_objs);
        dead_objs = next;
    }
    while (dead_slabs != NULL) {
        llgo2_gc_slab* next = dead_slabs->next;
        free(dead_slabs);
        dead_slabs = next;
    }

    // 6. Execute ready finalizers/cleanups outside GC/scheduler locks and outside any synctest bubble.
    // Cleanups (is_zero_arg) are dispatched asynchronously to the background cleanup
    // worker goroutine so user cleanups never block the collecting goroutine.
    llgo2_synctest_bubble* saved_fin_bubble = tls_cur_bubble;
    tls_cur_bubble = NULL;
    bool enqueued_cleanup = false;
    for (int64_t i = 0; i < ready_len; i++) {
        if (ready[i].is_zero_arg && llgo2_cleanup_enqueue(ready[i].fv)) {
            enqueued_cleanup = true;
            continue;
        }
        if (ready[i].is_zero_arg) {
            llgo2_call_fv0(ready[i].fv);
        } else if (ready[i].iface_tab != NULL) {
            __llgo2_call_finalizer(ready[i].fv, (uintptr_t)ready[i].iface_tab, (uintptr_t)ready[i].obj, ready[i].ret_size);
        } else if (ready[i].ret_size > 0) {
            __llgo2_call_finalizer(ready[i].fv, (uintptr_t)ready[i].obj, 0, ready[i].ret_size);
        } else {
            llgo2_call_fv1(ready[i].fv, ready[i].obj);
        }
    }
    tls_cur_bubble = saved_fin_bubble;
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
    if (g_multi_core && g_gomaxprocs <= 1 && g_rq_head != NULL) {
        // Under GOMAXPROCS(1), release the CPU token until a parked worker actually
        // dequeues from g_rq (bounded to ~1ms) so a tight `for { runtime.GC() }` loop
        // does not starve sibling goroutines.
        void* snap = (void*)g_rq_head;
        __llgo2_entersyscall();
        for (int tries = 0; tries < 20 && (void*)g_rq_head == snap; tries++) {
            sched_yield();
            if ((void*)g_rq_head == snap) usleep(50);
        }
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

bool __llgo2_gc_is_heap_ptr(void* p) {
    if (!p) return false;
    uintptr_t addr = (uintptr_t)p;
    gc_hard_lock();
    gc_flush_all_tls_buckets_locked();
    bool found = false;
    for (llgo2_gc_hdr* h = g_gc_all_objs; h != NULL; h = h->next) {
        uintptr_t start = (uintptr_t)(h + 1);
        if (addr >= start && addr < start + (uintptr_t)h->size) {
            found = true;
            break;
        }
    }
    gc_hard_unlock();
    return found;
}

void __llgo2_set_preempt(int32_t v) {
    atomic_store_explicit(&__llgo2_preempt_flag, v, memory_order_relaxed);
}

