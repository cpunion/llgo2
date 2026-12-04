#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(__wasm__) && !defined(LLGO2_BAREMETAL)
#define LLGO2_HAS_PTHREAD 1
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#define LLGO2_TLS _Thread_local
#else
#define LLGO2_HAS_PTHREAD 0
#define LLGO2_TLS
#endif

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Atomic int64_t __llgo2_cwrap_count = 0;
_Atomic int64_t __llgo2_in_c_count = 0;
_Atomic int64_t __llgo2_sysmon_tick_count = 0;
static int64_t  g_gomaxprocs = 1;

void __llgo2_rt_init(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
#if LLGO2_HAS_PTHREAD
    const char* env = getenv("LLGO2_GOMAXPROCS");
    if (env && env[0]) {
        int64_t n = strtoll(env, NULL, 10);
        if (n >= 1 && n <= 64) {
            g_gomaxprocs = n;
        }
    }
#endif
}

void __llgo2_yield(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
}

void __llgo2_enter_c(void) {
    atomic_fetch_add_explicit(&__llgo2_cwrap_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&__llgo2_in_c_count, 1, memory_order_relaxed);
}

void __llgo2_exit_c(void) {
    atomic_fetch_sub_explicit(&__llgo2_in_c_count, 1, memory_order_relaxed);
}

int64_t __llgo2_cwrap_get(void) {
    return atomic_load_explicit(&__llgo2_cwrap_count, memory_order_relaxed);
}

int64_t __llgo2_set_gomaxprocs(int64_t n) {
    int64_t prev = g_gomaxprocs;
    if (n >= 1 && n <= 64) {
        g_gomaxprocs = n;
    }
    return prev;
}

int64_t __llgo2_sysmon_ticks(void) {
    return atomic_load_explicit(&__llgo2_sysmon_tick_count, memory_order_relaxed);
}

int64_t __llgo2_time_ns(void) {
#if LLGO2_HAS_PTHREAD
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#else
    return 0;
#endif
}

// Coroutine-friendly non-blocking mutex, WaitGroup, and atomic primitives.
bool __llgo2_mutex_trylock(int64_t* state) {
    int64_t expected = 0;
    return atomic_compare_exchange_strong((_Atomic int64_t*)state, &expected, 1);
}

void __llgo2_mutex_unlock(int64_t* state) {
    atomic_store((_Atomic int64_t*)state, 0);
}

void __llgo2_wg_add(int64_t* state, int64_t delta) {
    atomic_fetch_add((_Atomic int64_t*)state, delta);
}

bool __llgo2_wg_is_zero(int64_t* state) {
    return atomic_load((_Atomic int64_t*)state) <= 0;
}

int64_t __llgo2_atomic_add64(int64_t* p, int64_t delta) {
    return atomic_fetch_add((_Atomic int64_t*)p, delta) + delta;
}

int64_t __llgo2_atomic_load64(int64_t* p) {
    return atomic_load((_Atomic int64_t*)p);
}

// Forward declarations for M4 Precise GoGC allocator.
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap);

// Zero-initialized heap allocation (delegates to M4 exact GoGC allocator).
void* __llgo2_alloc(int64_t size) {
    return __llgo2_alloc_gc(size, 0, 0);
}

typedef struct {
    const char* data;
    int64_t     len;
} llgo2_string;

llgo2_string __llgo2_str_concat(const char* a_ptr, int64_t a_len,
                                const char* b_ptr, int64_t b_len) {
    int64_t total = a_len + b_len;
    char* buf = (char*)malloc((size_t)(total + 1));
    if (a_len > 0 && a_ptr) {
        memcpy(buf, a_ptr, (size_t)a_len);
    }
    if (b_len > 0 && b_ptr) {
        memcpy(buf + a_len, b_ptr, (size_t)b_len);
    }
    buf[total] = '\0';
    llgo2_string out = { buf, total };
    return out;
}

bool __llgo2_str_eq(const char* a_ptr, int64_t a_len,
                    const char* b_ptr, int64_t b_len) {
    if (a_len != b_len) {
        return false;
    }
    if (a_len == 0) {
        return true;
    }
    return memcmp(a_ptr, b_ptr, (size_t)a_len) == 0;
}

int64_t __llgo2_str_cmp(const char* a_ptr, int64_t a_len,
                        const char* b_ptr, int64_t b_len) {
    int64_t min_len = a_len < b_len ? a_len : b_len;
    if (min_len > 0) {
        int c = memcmp(a_ptr, b_ptr, (size_t)min_len);
        if (c < 0) return -1;
        if (c > 0) return 1;
    }
    if (a_len < b_len) return -1;
    if (a_len > b_len) return 1;
    return 0;
}

// Decodes one UTF-8 rune at byte offset pos; stores rune in *out_rune and returns next byte offset.
int64_t __llgo2_utf8_next(const char* s, int64_t len, int64_t pos, int32_t* out_rune) {
    if (!s || pos < 0 || pos >= len) {
        if (out_rune) *out_rune = 0xFFFD;
        return len;
    }
    uint8_t b0 = (uint8_t)s[pos];
    if (b0 < 0x80) {
        if (out_rune) *out_rune = (int32_t)b0;
        return pos + 1;
    }
    if ((b0 & 0xE0) == 0xC0 && pos + 1 < len) {
        uint8_t b1 = (uint8_t)s[pos + 1];
        if ((b1 & 0xC0) == 0x80) {
            int32_t r = ((int32_t)(b0 & 0x1F) << 6) | (int32_t)(b1 & 0x3F);
            if (r >= 0x80) {
                if (out_rune) *out_rune = r;
                return pos + 2;
            }
        }
    } else if ((b0 & 0xF0) == 0xE0 && pos + 2 < len) {
        uint8_t b1 = (uint8_t)s[pos + 1];
        uint8_t b2 = (uint8_t)s[pos + 2];
        if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80) {
            int32_t r = ((int32_t)(b0 & 0x0F) << 12) | ((int32_t)(b1 & 0x3F) << 6) | (int32_t)(b2 & 0x3F);
            if (r >= 0x800 && (r < 0xD800 || r > 0xDFFF)) {
                if (out_rune) *out_rune = r;
                return pos + 3;
            }
        }
    } else if ((b0 & 0xF8) == 0xF0 && pos + 3 < len) {
        uint8_t b1 = (uint8_t)s[pos + 1];
        uint8_t b2 = (uint8_t)s[pos + 2];
        uint8_t b3 = (uint8_t)s[pos + 3];
        if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
            int32_t r = ((int32_t)(b0 & 0x07) << 18) | ((int32_t)(b1 & 0x3F) << 12) |
                        ((int32_t)(b2 & 0x3F) << 6) | (int32_t)(b3 & 0x3F);
            if (r >= 0x10000 && r <= 0x10FFFF) {
                if (out_rune) *out_rune = r;
                return pos + 4;
            }
        }
    }
    if (out_rune) *out_rune = 0xFFFD;
    return pos + 1;
}

void __llgo2_panic_bounds(int64_t idx, int64_t len) {
    fprintf(stderr, "panic: runtime error: index out of range [%lld] with length %lld\n",
            (long long)idx, (long long)len);
    abort();
}

void __llgo2_panic_nil(void) {
    fprintf(stderr, "panic: runtime error: invalid memory address or nil pointer dereference\n");
    abort();
}

void __llgo2_println_int(int64_t v) {
    fprintf(stderr, "%" PRId64, v);
}

void __llgo2_println_uint(uint64_t v) {
    fprintf(stderr, "%" PRIu64, v);
}

void __llgo2_println_bool(bool v) {
    fputs(v ? "true" : "false", stderr);
}

void __llgo2_println_float(double v) {
    fprintf(stderr, "%g", v);
}

void __llgo2_println_str(const char* data, int64_t len) {
    if (data && len > 0) {
        fwrite(data, 1, (size_t)len, stderr);
    }
}

void __llgo2_println_space(void) {
    fputc(' ', stderr);
}

void __llgo2_println_nl(void) {
    fputc('\n', stderr);
}

// --- M3 Slice Runtime Helpers ({ ptr, i64 len, i64 cap }) ---

typedef struct {
    void*   data;
    int64_t len;
    int64_t cap;
} llgo2_slice;

void __llgo2_slice_make(llgo2_slice* out, int64_t elem_size, int64_t len, int64_t cap) {
    if (len < 0 || cap < len) {
        fprintf(stderr, "panic: runtime error: makeslice: len/cap out of range (%lld, %lld)\n",
                (long long)len, (long long)cap);
        abort();
    }
    if (elem_size <= 0) elem_size = 1;
    void* data = NULL;
    if (cap > 0) {
        data = calloc((size_t)cap, (size_t)elem_size);
    }
    out->data = data;
    out->len = len;
    out->cap = cap;
}

void __llgo2_slice_grow(llgo2_slice* s, int64_t elem_size, int64_t new_len) {
    if (elem_size <= 0) elem_size = 1;
    if (new_len <= s->cap) {
        s->len = new_len;
        return;
    }
    int64_t new_cap = s->cap > 0 ? s->cap * 2 : 4;
    if (new_cap < new_len) {
        new_cap = new_len;
    }
    void* next = calloc((size_t)new_cap, (size_t)elem_size);
    if (s->data && s->len > 0) {
        memcpy(next, s->data, (size_t)(s->len * elem_size));
    }
    s->data = next;
    s->len = new_len;
    s->cap = new_cap;
}

// --- M3 Open-Addressing Runtime Map Helpers (int64 & string keys, arbitrary value size) ---

typedef struct {
    uint8_t     state; // 0 = empty, 1 = occupied, 2 = tombstone
    int64_t     ikey;
    const char* skey_ptr;
    int64_t     skey_len;
    void*       val_ptr;
} llgo2_map_entry;

typedef struct {
    int64_t          key_kind; // 0 = int64, 1 = string
    int64_t          val_size;
    int64_t          len;
    int64_t          cap;
    llgo2_map_entry* entries;
} llgo2_map;

static uint64_t hash_i64(int64_t k) {
    uint64_t x = (uint64_t)k;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static uint64_t hash_str(const char* p, int64_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (int64_t i = 0; i < n; i++) {
        h ^= (uint8_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

void* __llgo2_map_make(int64_t key_kind, int64_t val_size) {
    if (val_size <= 0) val_size = 8;
    llgo2_map* m = (llgo2_map*)calloc(1, sizeof(llgo2_map));
    m->key_kind = key_kind;
    m->val_size = val_size;
    m->cap = 16;
    m->entries = (llgo2_map_entry*)calloc((size_t)m->cap, sizeof(llgo2_map_entry));
    return m;
}

static void llgo2_map_rehash(llgo2_map* m) {
    int64_t old_cap = m->cap;
    llgo2_map_entry* old = m->entries;
    int64_t new_cap = old_cap * 2;
    llgo2_map_entry* ne = (llgo2_map_entry*)calloc((size_t)new_cap, sizeof(llgo2_map_entry));
    uint64_t mask = (uint64_t)(new_cap - 1);
    for (int64_t i = 0; i < old_cap; i++) {
        if (old[i].state != 1) continue;
        uint64_t h = (m->key_kind == 0)
            ? hash_i64(old[i].ikey)
            : hash_str(old[i].skey_ptr, old[i].skey_len);
        uint64_t slot = h & mask;
        while (ne[slot].state == 1) {
            slot = (slot + 1) & mask;
        }
        ne[slot] = old[i];
    }
    free(old);
    m->entries = ne;
    m->cap = new_cap;
}

void* __llgo2_map_set_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) {
        fprintf(stderr, "panic: assignment to entry in nil map\n");
        abort();
    }
    if ((m->len + 1) * 2 >= m->cap) {
        llgo2_map_rehash(m);
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_i64(key) & mask;
    int64_t first_tomb = -1;
    for (;;) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            llgo2_map_entry* de = &m->entries[dst];
            de->state = 1;
            de->ikey = key;
            if (!de->val_ptr) de->val_ptr = calloc(1, (size_t)m->val_size);
            m->len++;
            return de->val_ptr;
        }
        if (e->state == 1 && e->ikey == key) {
            return e->val_ptr;
        }
        if (e->state == 2 && first_tomb < 0) {
            first_tomb = (int64_t)slot;
        }
        slot = (slot + 1) & mask;
    }
}

void* __llgo2_map_get_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return NULL;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_i64(key) & mask;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) return NULL;
        if (e->state == 1 && e->ikey == key) return e->val_ptr;
        slot = (slot + 1) & mask;
    }
    return NULL;
}

void __llgo2_map_del_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_i64(key) & mask;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) return;
        if (e->state == 1 && e->ikey == key) {
            e->state = 2;
            m->len--;
            return;
        }
        slot = (slot + 1) & mask;
    }
}

void* __llgo2_map_set_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) {
        fprintf(stderr, "panic: assignment to entry in nil map\n");
        abort();
    }
    if ((m->len + 1) * 2 >= m->cap) {
        llgo2_map_rehash(m);
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_str(kptr, klen) & mask;
    int64_t first_tomb = -1;
    for (;;) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            llgo2_map_entry* de = &m->entries[dst];
            de->state = 1;
            char* copy = (char*)malloc((size_t)(klen + 1));
            if (klen > 0 && kptr) memcpy(copy, kptr, (size_t)klen);
            copy[klen] = '\0';
            de->skey_ptr = copy;
            de->skey_len = klen;
            if (!de->val_ptr) de->val_ptr = calloc(1, (size_t)m->val_size);
            m->len++;
            return de->val_ptr;
        }
        if (e->state == 1 && e->skey_len == klen &&
            (klen == 0 || memcmp(e->skey_ptr, kptr, (size_t)klen) == 0)) {
            return e->val_ptr;
        }
        if (e->state == 2 && first_tomb < 0) {
            first_tomb = (int64_t)slot;
        }
        slot = (slot + 1) & mask;
    }
}

void* __llgo2_map_get_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return NULL;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_str(kptr, klen) & mask;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) return NULL;
        if (e->state == 1 && e->skey_len == klen &&
            (klen == 0 || memcmp(e->skey_ptr, kptr, (size_t)klen) == 0)) {
            return e->val_ptr;
        }
        slot = (slot + 1) & mask;
    }
    return NULL;
}

void __llgo2_map_del_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_str(kptr, klen) & mask;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) return;
        if (e->state == 1 && e->skey_len == klen &&
            (klen == 0 || memcmp(e->skey_ptr, kptr, (size_t)klen) == 0)) {
            e->state = 2;
            m->len--;
            return;
        }
        slot = (slot + 1) & mask;
    }
}

int64_t __llgo2_map_len(void* mp) {
    llgo2_map* m = (llgo2_map*)mp;
    return m ? m->len : 0;
}

// ============================================================================
// M4: Precise Mark-Sweep GoGC + Stackless Coroutine Scheduler + Channels
// ============================================================================

typedef int32_t (*llgo2_resume_fn)(void* frame);

typedef struct llgo2_coro {
    llgo2_resume_fn    resume;
    void*              frame;
    struct llgo2_coro* next;
    struct llgo2_coro* all_next;
    void*              send_src;
    void*              recv_dst;
    bool*              recv_ok;
    uint8_t            handoff_done;
    uint8_t            done;
    uint8_t            running;      // True while an OS worker is inside resume(frame)
    uint8_t            pending_wake; // Set if woken/requeued before resume() returned
} llgo2_coro;

typedef struct llgo2_chan {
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
    struct llgo2_chan* all_next;
} llgo2_chan;

typedef struct llgo2_gc_hdr {
    struct llgo2_gc_hdr* next;
    int64_t              size;
    int64_t              ptrdata;
    uint64_t             bitmap;
    uint8_t              marked;
    uint8_t              _pad[7];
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
static int64_t            g_total_coros = 0;
static int64_t            g_busy_workers = 0;
static bool               g_sched_done = false;
static bool               g_multi_core = false;

#if LLGO2_HAS_PTHREAD
static pthread_mutex_t g_gc_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_sched_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_sched_cv = PTHREAD_COND_INITIALIZER;
#define GC_LOCK()      do { if (g_multi_core) pthread_mutex_lock(&g_gc_mu); } while (0)
#define GC_UNLOCK()    do { if (g_multi_core) pthread_mutex_unlock(&g_gc_mu); } while (0)
#define SCHED_LOCK()   do { if (g_multi_core) pthread_mutex_lock(&g_sched_mu); } while (0)
#define SCHED_UNLOCK() do { if (g_multi_core) pthread_mutex_unlock(&g_sched_mu); } while (0)
#define SCHED_SIGNAL() do { if (g_multi_core) pthread_cond_signal(&g_sched_cv); } while (0)
#define SCHED_BCAST()  do { if (g_multi_core) pthread_cond_broadcast(&g_sched_cv); } while (0)
#else
#define GC_LOCK()      ((void)0)
#define GC_UNLOCK()    ((void)0)
#define SCHED_LOCK()   ((void)0)
#define SCHED_UNLOCK() ((void)0)
#define SCHED_SIGNAL() ((void)0)
#define SCHED_BCAST()  ((void)0)
#endif

void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    if (size <= 0) size = 1;
    llgo2_gc_hdr* hdr = (llgo2_gc_hdr*)calloc(1, sizeof(llgo2_gc_hdr) + (size_t)size);
    if (!hdr) {
        fprintf(stderr, "fatal error: out of memory allocating %lld bytes\n", (long long)size);
        abort();
    }
    hdr->size = size;
    hdr->ptrdata = ptrdata;
    hdr->bitmap = bitmap;
    hdr->marked = 0;
    GC_LOCK();
    hdr->next = g_gc_all_objs;
    g_gc_all_objs = hdr;
    g_gc_live_objs++;
    GC_UNLOCK();
    return (void*)(hdr + 1);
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

void __llgo2_gc_collect(void) {
    GC_LOCK();
    SCHED_LOCK();
    gc_worklist wl = { NULL, 0, 0 };

    // 1. Exact global pointer roots.
    for (int64_t i = 0; i < g_gc_num_globals; i++) {
        gc_scan_region_exact(&wl, g_gc_globals[i].addr, g_gc_globals[i].ptrdata, g_gc_globals[i].bitmap);
    }

    // 2. Exact stackless coroutine frames (active, queued, and channel-parked).
    for (llgo2_coro* c = g_all_coros; c != NULL; c = c->all_next) {
        if (!c->done && c->frame) {
            gc_mark_ptr(&wl, c->frame);
        }
    }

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

    // 4. Drain worklist using exact ptrdata + bitmap on every heap object & coro frame!
    while (wl.len > 0) {
        llgo2_gc_hdr* h = wl.data[--wl.len];
        if (h->ptrdata > 0) {
            gc_scan_region_exact(&wl, (void*)(h + 1), h->ptrdata, h->bitmap);
        }
    }
    free(wl.data);

    // 5. Sweep unmarked heap objects.
    llgo2_gc_hdr** pp = &g_gc_all_objs;
    while (*pp != NULL) {
        llgo2_gc_hdr* h = *pp;
        if (!h->marked) {
            *pp = h->next;
            free(h);
            g_gc_live_objs--;
            g_gc_freed_objs++;
        } else {
            h->marked = 0;
            pp = &h->next;
        }
    }
    g_gc_cycles++;
    SCHED_UNLOCK();
    GC_UNLOCK();
}

int64_t __llgo2_gc_live_count(void) { return g_gc_live_objs; }
int64_t __llgo2_gc_freed_count(void) { return g_gc_freed_objs; }
int64_t __llgo2_gc_cycles(void) { return g_gc_cycles; }

void __llgo2_set_preempt(int32_t v) {
    atomic_store_explicit(&__llgo2_preempt_flag, v, memory_order_relaxed);
}

// --- Multi-Core M:N Stackless Coroutine Runqueue, Work-Stealing & sysmon ---

static void rq_push_locked(llgo2_coro* c) {
    if (c->running) {
        // Defer enqueue until the owning OS worker finishes returning from resume().
        c->pending_wake = 1;
        return;
    }
    c->next = NULL;
    if (g_rq_tail) {
        g_rq_tail->next = c;
        g_rq_tail = c;
    } else {
        g_rq_head = g_rq_tail = c;
    }
    SCHED_SIGNAL();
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

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    llgo2_coro* c = (llgo2_coro*)calloc(1, sizeof(llgo2_coro));
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;
    SCHED_LOCK();
    c->all_next = g_all_coros;
    g_all_coros = c;
    g_total_coros++;
    rq_push_locked(c);
    SCHED_UNLOCK();
}

void __llgo2_coro_requeue_self(void) {
    if (tls_cur_coro) {
        SCHED_LOCK();
        rq_push_locked(tls_cur_coro);
        SCHED_UNLOCK();
    }
}

static void coro_unlink_and_free_locked(llgo2_coro* target) {
    llgo2_coro** pp = &g_all_coros;
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->all_next;
            break;
        }
        pp = &(*pp)->all_next;
    }
    g_total_coros--;
    free(target);
}

static void sched_worker_loop(void) {
    for (;;) {
        SCHED_LOCK();
        while (g_rq_head == NULL) {
            if (g_busy_workers == 0 || g_total_coros == 0 || g_sched_done) {
                g_sched_done = true;
                SCHED_BCAST();
                SCHED_UNLOCK();
                return;
            }
#if LLGO2_HAS_PTHREAD
            pthread_cond_wait(&g_sched_cv, &g_sched_mu);
#else
            SCHED_UNLOCK();
            return;
#endif
        }
        llgo2_coro* c = rq_pop_locked();
        c->running = 1;
        c->pending_wake = 0;
        g_busy_workers++;
        SCHED_UNLOCK();

        tls_cur_coro = c;
        int32_t status = c->resume(c->frame);
        tls_cur_coro = NULL;

        SCHED_LOCK();
        c->running = 0;
        g_busy_workers--;
        if (status == 0) {
            c->done = 1;
            coro_unlink_and_free_locked(c);
            if (g_total_coros == 0) {
                g_sched_done = true;
                SCHED_BCAST();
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
static void* sched_pthread_entry(void* arg) {
    (void)arg;
    sched_worker_loop();
    return NULL;
}

static _Atomic bool g_sysmon_stop = false;

static void* sysmon_pthread_entry(void* arg) {
    (void)arg;
    struct timespec ts = { 0, 1000000 }; // 1 ms tick
    while (!atomic_load_explicit(&g_sysmon_stop, memory_order_relaxed)) {
        nanosleep(&ts, NULL);
        atomic_fetch_add_explicit(&__llgo2_sysmon_tick_count, 1, memory_order_relaxed);
        // Trigger cooperative preemption tick so tight loops never starve siblings.
        atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);
    }
    return NULL;
}
#endif

void __llgo2_sched_run(void) {
#if LLGO2_HAS_PTHREAD
    int64_t nprocs = g_gomaxprocs;
    if (nprocs > 1) {
        g_multi_core = true;
        SCHED_LOCK();
        g_sched_done = false;
        SCHED_UNLOCK();
        int64_t nExtra = nprocs - 1;
        if (nExtra > 63) nExtra = 63;
        pthread_t workers[64];
        pthread_t sysmon_tid;
        atomic_store_explicit(&g_sysmon_stop, false, memory_order_relaxed);
        bool has_sysmon = (pthread_create(&sysmon_tid, NULL, sysmon_pthread_entry, NULL) == 0);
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
            atomic_store_explicit(&g_sysmon_stop, true, memory_order_relaxed);
            pthread_join(sysmon_tid, NULL);
        }
        g_multi_core = false;
        return;
    }
#endif
    g_multi_core = false;
    g_sched_done = false;
    sched_worker_loop();
}

// --- Thread-Safe Stackless Channel Implementation (Unbuffered + Buffered + Close) ---

void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    if (elem_size <= 0) elem_size = 8;
    if (cap < 0) {
        fprintf(stderr, "panic: makechan: size out of range\n");
        abort();
    }
    llgo2_chan* ch = (llgo2_chan*)calloc(1, sizeof(llgo2_chan));
    ch->elem_size = elem_size;
    ch->cap = cap;
    ch->elem_has_ptr = elem_has_ptr != 0;
    if (cap > 0) {
        ch->buf = (uint8_t*)calloc((size_t)cap, (size_t)elem_size);
    }
    SCHED_LOCK();
    ch->all_next = g_all_chans;
    g_all_chans = ch;
    SCHED_UNLOCK();
    return ch;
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
        fprintf(stderr, "panic: send on closed channel\n");
        abort();
    }
    if (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst && val_ptr) {
            memcpy(r->recv_dst, val_ptr, (size_t)ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        rq_push_locked(r);
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, (size_t)ch->elem_size);
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
        SCHED_UNLOCK();
        return true;
    }
    if (tls_cur_coro) {
        tls_cur_coro->send_src = val_ptr;
        wq_push(&ch->sendq_head, &ch->sendq_tail, tls_cur_coro);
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
    if (ch->cap > 0 && ch->count > 0) {
        memcpy(out_val_ptr, ch->buf + (size_t)(ch->head * ch->elem_size), (size_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        if (ch->sendq_head != NULL) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), s->send_src, (size_t)ch->elem_size);
            ch->tail = (ch->tail + 1) % ch->cap;
            ch->count++;
            s->handoff_done = 1;
            rq_push_locked(s);
        }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        memcpy(out_val_ptr, s->send_src, (size_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        rq_push_locked(s);
        SCHED_UNLOCK();
        return true;
    }
    if (ch->closed) {
        memset(out_val_ptr, 0, (size_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = false;
        SCHED_UNLOCK();
        return true;
    }
    if (tls_cur_coro) {
        tls_cur_coro->recv_dst = out_val_ptr;
        tls_cur_coro->recv_ok = out_ok_ptr;
        wq_push(&ch->recvq_head, &ch->recvq_tail, tls_cur_coro);
    }
    SCHED_UNLOCK();
    return false;
}

void __llgo2_chan_close(void* chp) {
    SCHED_LOCK();
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch || ch->closed) {
        SCHED_UNLOCK();
        fprintf(stderr, "panic: close of nil or closed channel\n");
        abort();
    }
    ch->closed = true;
    while (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst) {
            memset(r->recv_dst, 0, (size_t)ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = false;
        r->handoff_done = 1;
        rq_push_locked(r);
    }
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
        fprintf(stderr, "panic: send on closed channel\n");
        abort();
    }
    if (ch->recvq_head != NULL) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst && val_ptr) {
            memcpy(r->recv_dst, val_ptr, (size_t)ch->elem_size);
        }
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        rq_push_locked(r);
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, (size_t)ch->elem_size);
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
        SCHED_UNLOCK();
        return true;
    }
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
    if (ch->cap > 0 && ch->count > 0) {
        memcpy(out_val_ptr, ch->buf + (size_t)(ch->head * ch->elem_size), (size_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        if (ch->sendq_head != NULL) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), s->send_src, (size_t)ch->elem_size);
            ch->tail = (ch->tail + 1) % ch->cap;
            ch->count++;
            s->handoff_done = 1;
            rq_push_locked(s);
        }
        SCHED_UNLOCK();
        return true;
    }
    if (ch->sendq_head != NULL) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        memcpy(out_val_ptr, s->send_src, (size_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        rq_push_locked(s);
        SCHED_UNLOCK();
        return true;
    }
    if (ch->closed) {
        memset(out_val_ptr, 0, (size_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = false;
        SCHED_UNLOCK();
        return true;
    }
    SCHED_UNLOCK();
    return false;
}
