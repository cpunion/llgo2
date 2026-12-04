#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(__wasm__) && !defined(LLGO2_BAREMETAL)
#define LLGO2_HAS_PTHREAD 1
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__) || defined(__linux__)
#include <dlfcn.h>
#include <execinfo.h>
#endif
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
extern char** environ;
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

// Per-thread 64 KiB bump-pointer slab for small immutable strings & slice
// backing buffers (<= 512 B): 2-instruction fast path with zero lock and zero
// per-object malloc/calloc overhead.
#define LLGO2_TLS_SLAB_SIZE (64 * 1024)
static LLGO2_TLS uint8_t* tls_bump_cur = NULL;
static LLGO2_TLS uint8_t* tls_bump_end = NULL;

static inline void* llgo2_tls_bump_alloc(size_t n) {
    if (n <= 512) {
        size_t aligned = (n + 7u) & ~7u;
        if (aligned == 0) aligned = 8;
        if (__builtin_expect(tls_bump_cur != NULL && (size_t)(tls_bump_end - tls_bump_cur) >= aligned, 1)) {
            uint8_t* p = tls_bump_cur;
            tls_bump_cur = p + aligned;
            return p;
        }
        uint8_t* slab = (uint8_t*)calloc(1, LLGO2_TLS_SLAB_SIZE);
        if (slab) {
            tls_bump_cur = slab + aligned;
            tls_bump_end = slab + LLGO2_TLS_SLAB_SIZE;
            return slab;
        }
    }
    return calloc(1, n ? n : 1);
}

typedef struct {
    const char* data;
    int64_t     len;
} llgo2_string;

llgo2_string __llgo2_str_concat(const char* a_ptr, int64_t a_len,
                                const char* b_ptr, int64_t b_len) {
    int64_t total = a_len + b_len;
    char* buf = (char*)llgo2_tls_bump_alloc((size_t)(total + 1));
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

static void panic_throw_cstr(const char* msg);

void __llgo2_panic_bounds(int64_t idx, int64_t len) {
    char buf[128];
    snprintf(buf, sizeof(buf), "runtime error: index out of range [%lld] with length %lld",
             (long long)idx, (long long)len);
    panic_throw_cstr(buf);
}

void __llgo2_panic_nil(void) {
    panic_throw_cstr("runtime error: invalid memory address or nil pointer dereference");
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
        size_t total = (size_t)cap * (size_t)elem_size;
        if (total <= 512) {
            data = llgo2_tls_bump_alloc(total);
        } else {
            data = calloc((size_t)cap, (size_t)elem_size);
        }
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
    size_t total = (size_t)new_cap * (size_t)elem_size;
    void* next = total <= 512 ? llgo2_tls_bump_alloc(total) : calloc((size_t)new_cap, (size_t)elem_size);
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
        panic_throw_cstr("assignment to entry in nil map");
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
        panic_throw_cstr("assignment to entry in nil map");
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
    uint8_t            is_main;      // True for Go main.main coroutine (return exits sched)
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
    uint8_t*           handoff_buf;
    bool               has_handoff;
    void*              select_recv_tag;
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
#define GC_LOCK()      do { if (__builtin_expect(g_multi_core, 0)) pthread_mutex_lock(&g_gc_mu); } while (0)
#define GC_UNLOCK()    do { if (__builtin_expect(g_multi_core, 0)) pthread_mutex_unlock(&g_gc_mu); } while (0)
#define SCHED_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) pthread_mutex_lock(&g_sched_mu); } while (0)
#define SCHED_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) pthread_mutex_unlock(&g_sched_mu); } while (0)
#define SCHED_SIGNAL() do { if (__builtin_expect(g_multi_core, 0)) pthread_cond_signal(&g_sched_cv); } while (0)
#define SCHED_BCAST()  do { if (__builtin_expect(g_multi_core, 0)) pthread_cond_broadcast(&g_sched_cv); } while (0)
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

typedef struct llgo2_finalizer {
    void* obj;
    void* fn_ptr;
    void* env_ptr;
    uint64_t id;
    int is_zero_arg;
    int active;
} llgo2_finalizer;

static llgo2_finalizer* g_finalizers = NULL;
static int64_t g_fin_len = 0;
static int64_t g_fin_cap = 0;
static uint64_t g_fin_next_id = 1;

void __llgo2_set_finalizer(void* obj, void* fn_ptr, void* env_ptr) {
    if (!obj) return;
    GC_LOCK();
    // Clear existing SetFinalizer entry on obj if present.
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && !g_finalizers[i].is_zero_arg && g_finalizers[i].obj == obj) {
            if (!fn_ptr) {
                g_finalizers[i].active = 0;
            } else {
                g_finalizers[i].fn_ptr = fn_ptr;
                g_finalizers[i].env_ptr = env_ptr;
            }
            GC_UNLOCK();
            return;
        }
    }
    if (!fn_ptr) {
        GC_UNLOCK();
        return;
    }
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fn_ptr, env_ptr, g_fin_next_id++, 0, 1 };
    GC_UNLOCK();
}

uint64_t __llgo2_add_cleanup(void* obj, void* fn_ptr, void* env_ptr) {
    if (!obj || !fn_ptr) return 0;
    GC_LOCK();
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    uint64_t id = g_fin_next_id++;
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fn_ptr, env_ptr, id, 1, 1 };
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

    // 3b. Mark registered finalizer/cleanup closure environments (NOT the watched objs!).
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && g_finalizers[i].env_ptr) {
            gc_mark_ptr(&wl, g_finalizers[i].env_ptr);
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
                free(h);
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
            ((void (*)(void*))ready[i].fn_ptr)(ready[i].env_ptr);
        } else {
            ((void (*)(void*, void*))ready[i].fn_ptr)(ready[i].env_ptr, ready[i].obj);
        }
    }
    free(ready);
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

static bool g_next_spawn_is_main = false;

void __llgo2_sched_begin_main(void) {
    SCHED_LOCK();
    g_next_spawn_is_main = true;
    SCHED_UNLOCK();
}

int32_t __llgo2_sched_done(void) {
    return g_sched_done ? 1 : 0;
}

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    llgo2_coro* c = (llgo2_coro*)calloc(1, sizeof(llgo2_coro));
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;
    SCHED_LOCK();
    if (g_next_spawn_is_main) {
        c->is_main = 1;
        g_next_spawn_is_main = false;
    }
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

static _Atomic bool g_bg_workers_started = false;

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

void __llgo2_coro_run_sync(void* resume_fn, void* frame) {
    if (!resume_fn) return;
    llgo2_resume_fn fn = (llgo2_resume_fn)resume_fn;
    llgo2_coro* prev = tls_cur_coro;
    llgo2_coro self;
    memset(&self, 0, sizeof(self));
    self.resume = fn;
    self.frame = frame;
    self.running = 1;
    for (;;) {
        self.pending_wake = 0;
        tls_cur_coro = &self;
        int32_t st = fn(frame);
        tls_cur_coro = prev;
        if (st == 0) return;

        // Pump runnable coroutines until self is woken (pending_wake != 0).
        // Because self.running == 1, rq_push_locked(&self) never enqueues the
        // stack-allocated self onto the global runqueue; it sets pending_wake.
        for (;;) {
            SCHED_LOCK();
            int woken = self.pending_wake;
            if (woken) {
                SCHED_UNLOCK();
                break;
            }
            if (!atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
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
            SCHED_UNLOCK();
#if LLGO2_HAS_PTHREAD
            struct timespec ts = { 0, 50000 };
            nanosleep(&ts, NULL);
#endif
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
            bool was_main = (c->is_main != 0);
            c->done = 1;
            coro_unlink_and_free_locked(c);
            if (was_main || g_total_coros == 0) {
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
static void* bg_worker_entry(void* arg) {
    (void)arg;
    for (;;) {
        SCHED_LOCK();
        while (g_rq_head == NULL && !g_sched_done) {
            pthread_cond_wait(&g_sched_cv, &g_sched_mu);
        }
        if (g_sched_done && g_rq_head == NULL) {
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
            }
        } else if (c->pending_wake) {
            c->pending_wake = 0;
            rq_push_locked(c);
        }
        SCHED_UNLOCK();
    }
    return NULL;
}

void __llgo2_sched_ensure_bg(void) {
    if (atomic_exchange_explicit(&g_bg_workers_started, true, memory_order_acq_rel)) {
        return;
    }
    g_multi_core = true;
    int nworkers = 8;
    for (int i = 0; i < nworkers; i++) {
        pthread_t tid;
        if (pthread_create(&tid, NULL, bg_worker_entry, NULL) == 0) {
            pthread_detach(tid);
        }
    }
}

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
        if (!atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
            g_multi_core = false;
        }
        return;
    }
#endif
    if (!atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
        g_multi_core = false;
    }
    g_sched_done = false;
    sched_worker_loop();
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
        // llgo2_rtype (Go 1.27 abi.Type)
        uintptr_t size;
        uintptr_t ptrdata;
        uint32_t  hash32;
        uint8_t   tflag;
        uint8_t   align;
        uint8_t   field_align;
        uint8_t   kind;
        void*     eq_fn;
        void*     eq_env;
        void*     gcdata;
        int32_t   str_off;
        int32_t   ptr_to_this;
    } str_rtype = {
        0x4C4C474F32525459ULL, 0, "string", 6, NULL, 0,
        16, 8, 0, 4, 8, 8, 24, NULL, NULL, NULL, 0, 0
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
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        if (ch->elem_size > 0 && ch->buf && val_ptr) {
            memcpy(ch->buf + (size_t)(ch->tail * ch->elem_size), val_ptr, (size_t)ch->elem_size);
        }
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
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
    if (ch->has_handoff) {
        if (ch->elem_size > 0 && out_val_ptr && ch->handoff_buf) {
            memcpy(out_val_ptr, ch->handoff_buf, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->has_handoff = false;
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
        }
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
        SCHED_UNLOCK();
        return true;
    }
    if (ch->closed) {
        if (ch->elem_size > 0 && out_val_ptr) {
            memset(out_val_ptr, 0, (size_t)ch->elem_size);
        }
        if (out_ok_ptr) *out_ok_ptr = false;
        ch->select_recv_tag = NULL;
        SCHED_UNLOCK();
        return true;
    }
    if (ch->cap == 0) {
        ch->select_recv_tag = tls_cur_coro ? (void*)tls_cur_coro : (void*)(uintptr_t)1;
    }
    SCHED_UNLOCK();
    return false;
}

// ============================================================================
// M7: copy, clear, append-spread, map iterators, panic/recover, & RTTI helpers
// ============================================================================

void __llgo2_slice_append_slice(llgo2_slice* dst, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    if (!dst || src_len <= 0 || !src_ptr) return;
    if (elem_size <= 0) elem_size = 1;
    int64_t old_len = dst->len;
    int64_t new_len = old_len + src_len;
    __llgo2_slice_grow(dst, elem_size, new_len);
    memcpy((uint8_t*)dst->data + (size_t)(old_len * elem_size), src_ptr, (size_t)(src_len * elem_size));
}

int64_t __llgo2_copy(void* dst_ptr, int64_t dst_len, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    int64_t n = dst_len < src_len ? dst_len : src_len;
    if (n <= 0 || !dst_ptr || !src_ptr) return 0;
    if (elem_size <= 0) elem_size = 1;
    memmove(dst_ptr, src_ptr, (size_t)(n * elem_size));
    return n;
}

void __llgo2_slice_clear(void* ptr, int64_t len, int64_t elem_size) {
    if (!ptr || len <= 0) return;
    if (elem_size <= 0) elem_size = 1;
    memset(ptr, 0, (size_t)(len * elem_size));
}

void __llgo2_map_clear(void* mp) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || !m->entries) return;
    for (int64_t i = 0; i < m->cap; i++) {
        m->entries[i].state = 0;
    }
    m->len = 0;
}

typedef struct {
    llgo2_map* m;
    int64_t    idx;
} llgo2_map_iter;

void* __llgo2_map_iter_init(void* mp) {
    llgo2_map_iter* it = (llgo2_map_iter*)calloc(1, sizeof(llgo2_map_iter));
    it->m = (llgo2_map*)mp;
    it->idx = 0;
    return it;
}

bool __llgo2_map_iter_next_int(void* itp, int64_t* out_key, void* out_val, int64_t val_size) {
    llgo2_map_iter* it = (llgo2_map_iter*)itp;
    if (!it || !it->m) return false;
    while (it->idx < it->m->cap) {
        llgo2_map_entry* e = &it->m->entries[it->idx++];
        if (e->state == 1) {
            if (out_key) *out_key = e->ikey;
            if (out_val && e->val_ptr && val_size > 0) memcpy(out_val, e->val_ptr, (size_t)val_size);
            return true;
        }
    }
    return false;
}

bool __llgo2_map_iter_next_str(void* itp, llgo2_string* out_key, void* out_val, int64_t val_size) {
    llgo2_map_iter* it = (llgo2_map_iter*)itp;
    if (!it || !it->m) return false;
    while (it->idx < it->m->cap) {
        llgo2_map_entry* e = &it->m->entries[it->idx++];
        if (e->state == 1) {
            if (out_key) {
                out_key->data = e->skey_ptr;
                out_key->len = e->skey_len;
            }
            if (out_val && e->val_ptr && val_size > 0) memcpy(out_val, e->val_ptr, (size_t)val_size);
            return true;
        }
    }
    return false;
}

// --- Unified RTTI (Go 1.27 internal/abi.*Type + 48-byte llgo2_rtype_meta prefix) ---

#define LLGO2_RTYPE_MAGIC 0x4C4C474F32525459ULL

typedef struct {
    const char* name;
    int64_t     name_len;
    void*       fn;
} llgo2_rmethod;

typedef struct {
    uint64_t             magic;
    int64_t              hash;
    const char*          name;
    int64_t              name_len;
    const llgo2_rmethod* methods;
    int64_t              num_methods;
} llgo2_rtype_meta;

typedef struct llgo2_rtype {
    int64_t  size;        // 0:  abi.Type.Size_
    int64_t  ptrdata;     // 8:  abi.Type.PtrBytes
    uint32_t hash32;      // 16: abi.Type.Hash
    uint8_t  tflag;       // 20: abi.Type.TFlag
    uint8_t  align;       // 21: abi.Type.Align_
    uint8_t  field_align; // 22: abi.Type.FieldAlign_
    uint8_t  kind;        // 23: abi.Type.Kind_ (low 5 bits = Go abi.Kind)
    void*    eq_fn;       // 24: abi.Type.Equal.code
    void*    eq_env;      // 32: abi.Type.Equal.env
    void*    gcdata;      // 40: abi.Type.GCData
    int32_t  str_off;     // 48: abi.Type.Str
    int32_t  ptr_to_this; // 52: abi.Type.PtrToThis
} llgo2_rtype;

static inline const llgo2_rtype_meta* rtype_get_meta(const llgo2_rtype* rt) {
    if (!rt) return NULL;
    const llgo2_rtype_meta* m = ((const llgo2_rtype_meta*)rt) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return NULL;
    return m;
}

void __llgo2_rtype_set_methods(void* rt_ptr, const llgo2_rmethod* methods, int64_t num_methods) {
    if (!rt_ptr || !methods || num_methods <= 0) return;
    llgo2_rtype_meta* m = ((llgo2_rtype_meta*)rt_ptr) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return;
    if (num_methods > m->num_methods) {
        m->methods = methods;
        m->num_methods = num_methods;
    }
}

typedef struct {
    void* vtable;
    void* data;
} llgo2_iface;

bool __llgo2_type_equal_sized(void* env_size, const void* a, const void* b) {
    int64_t sz = (int64_t)(intptr_t)env_size;
    if (sz <= 0 || a == b) return true;
    if (!a || !b) return false;
    return memcmp(a, b, (size_t)sz) == 0;
}

bool __llgo2_type_equal_str(void* env, const void* a, const void* b) {
    (void)env;
    if (a == b) return true;
    if (!a || !b) return false;
    const llgo2_string* sa = (const llgo2_string*)a;
    const llgo2_string* sb = (const llgo2_string*)b;
    if (sa->len != sb->len) return false;
    if (sa->len <= 0) return true;
    return memcmp(sa->data, sb->data, (size_t)sa->len) == 0;
}

bool __llgo2_iface_eq(void* va, void* da, void* vb, void* db, int64_t a_empty, int64_t b_empty) {
    if (!va && !vb) return true;
    if (!va || !vb) return false;
    const llgo2_rtype* ra = a_empty ? (const llgo2_rtype*)va : *(const llgo2_rtype* const*)va;
    const llgo2_rtype* rb = b_empty ? (const llgo2_rtype*)vb : *(const llgo2_rtype* const*)vb;
    // Defensive unwrap in case an empty interface still holds a non-empty vtable pointer.
    if (ra && !rtype_get_meta(ra)) {
        const llgo2_rtype* maybe = *(const llgo2_rtype* const*)va;
        if (maybe && rtype_get_meta(maybe)) ra = maybe;
    }
    if (rb && !rtype_get_meta(rb)) {
        const llgo2_rtype* maybe = *(const llgo2_rtype* const*)vb;
        if (maybe && rtype_get_meta(maybe)) rb = maybe;
    }
    if (!ra || !rb) return ra == rb;
    if (ra != rb) {
        if (ra->hash32 != rb->hash32 || ra->kind != rb->kind || ra->size != rb->size) {
            return false;
        }
    }
    if ((ra->tflag & (1u << 5)) != 0) { // abi.TFlagDirectIface
        return da == db;
    }
    if (da == db) return true;
    if (!da || !db) return false;
    if (ra->eq_fn) {
        typedef bool (*eq_fn_t)(void*, const void*, const void*);
        return ((eq_fn_t)ra->eq_fn)(ra->eq_env, da, db);
    }
    return false;
}

bool __llgo2_iface_assert(const llgo2_rtype* rt, void* data, const char** req_names, const int64_t* req_lens, int64_t num_req, llgo2_iface* out) {
    if (!rt) return false;
    if (num_req == 0) {
        out->vtable = (void*)rt;
        out->data = data;
        return true;
    }
    const llgo2_rtype_meta* meta = rtype_get_meta(rt);
    if (!meta) return false;
    void** vt = (void**)calloc((size_t)(num_req + 1), sizeof(void*));
    vt[0] = (void*)rt;
    for (int64_t i = 0; i < num_req; i++) {
        void* found = NULL;
        for (int64_t j = 0; j < meta->num_methods; j++) {
            if (meta->methods[j].name_len == req_lens[i] &&
                memcmp(meta->methods[j].name, req_names[i], (size_t)req_lens[i]) == 0) {
                found = meta->methods[j].fn;
                break;
            }
        }
        if (!found) {
            free(vt);
            return false;
        }
        vt[i + 1] = found;
    }
    out->vtable = vt;
    out->data = data;
    return true;
}

int64_t __llgo2_rtype_kind(void* vtable) {
    if (!vtable) return 0;
    llgo2_rtype* rt = (llgo2_rtype*)vtable;
    return (int64_t)(rt->kind & 0x1Fu);
}

int64_t __llgo2_rtype_size(void* vtable) {
    if (!vtable) return 0;
    llgo2_rtype* rt = (llgo2_rtype*)vtable;
    return rt->size;
}

llgo2_string __llgo2_rtype_name(void* vtable) {
    llgo2_string empty = { "", 0 };
    if (!vtable) return empty;
    const llgo2_rtype_meta* meta = rtype_get_meta((const llgo2_rtype*)vtable);
    if (!meta || !meta->name) return empty;
    llgo2_string out = { meta->name, meta->name_len };
    return out;
}

// --- Real panic / recover unwinding with setjmp/longjmp defer frames ---

typedef struct {
    void* code;
    void* env;
} llgo2_defer_entry;

typedef struct llgo2_panic_frame {
    struct llgo2_panic_frame* prev;
    llgo2_iface               val;
    llgo2_defer_entry*        defers;
    int64_t                   defers_len;
    int64_t                   defers_cap;
    uint8_t                   panicking;
    uint8_t                   recovered;
    uint8_t                   in_defer_drain;
    uint8_t                   _pad[5];
#if LLGO2_HAS_PTHREAD
    jmp_buf                   jbuf;
    jmp_buf                   drain_jbuf;
#endif
} llgo2_panic_frame;

static LLGO2_TLS llgo2_panic_frame* tls_panic_top = NULL;

void* __llgo2_panic_push(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
    f->prev = tls_panic_top;
    tls_panic_top = f;
#if LLGO2_HAS_PTHREAD
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

void __llgo2_defer_push(void* raw_frame, void* code, void* env) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f || !code) return;
    if (f->defers_len >= f->defers_cap) {
        int64_t new_cap = f->defers_cap == 0 ? 8 : f->defers_cap * 2;
        llgo2_defer_entry* nd = (llgo2_defer_entry*)realloc(f->defers, (size_t)new_cap * sizeof(llgo2_defer_entry));
        if (!nd) {
            fprintf(stderr, "fatal error: out of memory growing defer stack\n");
            abort();
        }
        f->defers = nd;
        f->defers_cap = new_cap;
    }
    f->defers[f->defers_len].code = code;
    f->defers[f->defers_len].env = env;
    f->defers_len++;
}

void __llgo2_defer_drain(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
    while (f->defers_len > 0) {
        llgo2_defer_entry d = f->defers[--f->defers_len];
        if (!d.code) continue;
        f->in_defer_drain = 1;
#if LLGO2_HAS_PTHREAD
        if (setjmp(f->drain_jbuf) == 0) {
            typedef void (*defer_fn_t)(void*);
            ((defer_fn_t)d.code)(d.env);
        }
#else
        typedef void (*defer_fn_t)(void*);
        ((defer_fn_t)d.code)(d.env);
#endif
        f->in_defer_drain = 0;
    }
    if (f->defers) {
        free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
}

void __llgo2_panic_pop(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (f && f->defers) {
        free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
}

void __llgo2_panic_throw(void* vtable, void* data) {
#ifdef __APPLE__
    if (getenv("LLGO2_TRACE_PANIC")) {
        void* frames[32];
        int nf = backtrace(frames, 32);
        backtrace_symbols_fd(frames, nf, 2);
    }
#endif
    // Skip past frames that are already unwinding (a defer outside drain_jbuf
    // called panic(r)), but STOP at any frame currently inside __llgo2_defer_drain
    // so remaining defers in that frame still execute!
    while (tls_panic_top && tls_panic_top->panicking && !tls_panic_top->in_defer_drain) {
        tls_panic_top = tls_panic_top->prev;
    }
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->in_defer_drain) {
        f->val.vtable = vtable;
        f->val.data = data;
        f->panicking = 1;
        f->recovered = 0;
#if LLGO2_HAS_PTHREAD
        longjmp(f->drain_jbuf, 1);
#else
        fprintf(stderr, "panic: uncaught runtime panic in defer\n");
        abort();
#endif
    }
    if (!f) {
        if (vtable && data) {
#ifdef __APPLE__
            if (getenv("LLGO2_TRACE_PANIC")) {
                void* frames[32];
                int nf = backtrace(frames, 32);
                backtrace_symbols_fd(frames, nf, 2);
            }
#endif
            llgo2_rtype* rt = (llgo2_rtype*)vtable;
            if ((rt->kind & 0x1Fu) == 24) { // Go abi.String
                llgo2_string* s = (llgo2_string*)data;
                fprintf(stderr, "panic: %.*s\n", (int)s->len, s->data ? s->data : "");
                abort();
            } else {
                const llgo2_rtype_meta* meta = rtype_get_meta(rt);
                if (meta && meta->name) {
                    fprintf(stderr, "panic: (%.*s)\n", (int)meta->name_len, meta->name);
                    abort();
                }
            }
        }
        fprintf(stderr, "panic: uncaught runtime panic\n");
        abort();
    }
    f->val.vtable = vtable;
    f->val.data = data;
    f->panicking = 1;
    f->recovered = 0;
#if LLGO2_HAS_PTHREAD
    longjmp(f->jbuf, 1);
#else
    fprintf(stderr, "panic: uncaught runtime panic\n");
    abort();
#endif
}

void __llgo2_panic_finish(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    bool rethrow = (f->panicking && !f->recovered);
    llgo2_iface v = f->val;
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
    if (rethrow) {
        __llgo2_panic_throw(v.vtable, v.data);
    }
}

void __llgo2_recover(llgo2_iface* out) {
    out->vtable = NULL;
    out->data = NULL;
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->panicking && !f->recovered) {
        f->recovered = 1;
        *out = f->val;
    }
}

// --- Runtime bridges for GOROOT stdlib / Plan 9 assembly ---

bool __llgo2_memequal(const void* a, const void* b, int64_t size) {
    if (size <= 0 || a == b) return true;
    return memcmp(a, b, (size_t)size) == 0;
}

void __llgo2_memmove(void* dst, const void* src, int64_t size) {
    if (size > 0 && dst && src) memmove(dst, src, (size_t)size);
}

int32_t __llgo2_sysctl_i32(const char* name, int64_t nlen, int32_t* out_val) {
    if (out_val) *out_val = 0;
#ifdef __APPLE__
    if (!name || nlen <= 0) return -1;
    char buf[128];
    size_t copy_len = (size_t)nlen;
    if (copy_len >= sizeof(buf)) copy_len = sizeof(buf) - 1;
    memcpy(buf, name, copy_len);
    buf[copy_len] = '\0';
    int32_t v = 0;
    size_t vsz = sizeof(v);
    if (sysctlbyname(buf, &v, &vsz, NULL, 0) != 0) return -1;
    if (out_val) *out_val = v;
    return 0;
#else
    (void)name; (void)nlen;
    return -1;
#endif
}

int32_t __llgo2_sysctl_bytes(const char* name, int64_t nlen, void* out, int64_t out_len) {
#ifdef __APPLE__
    if (!name || nlen <= 0 || !out || out_len <= 0) return -1;
    char buf[128];
    size_t copy_len = (size_t)nlen;
    if (copy_len >= sizeof(buf)) copy_len = sizeof(buf) - 1;
    memcpy(buf, name, copy_len);
    buf[copy_len] = '\0';
    size_t osz = (size_t)out_len;
    if (sysctlbyname(buf, out, &osz, NULL, 0) != 0) return -1;
    return 0;
#else
    (void)name; (void)nlen; (void)out; (void)out_len;
    return -1;
#endif
}

void __llgo2_make_nozero(llgo2_slice* out, int64_t n) {
    if (n < 0) n = 0;
    out->data = (n > 0) ? __llgo2_alloc_gc(n, 0, 0) : NULL;
    out->len = n;
    out->cap = n;
}

void __llgo2_bytes_to_str(llgo2_string* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = "";
        out->len = 0;
        return;
    }
    char* buf = (char*)llgo2_tls_bump_alloc((size_t)(len + 1));
    memcpy(buf, ptr, (size_t)len);
    buf[len] = '\0';
    out->data = buf;
    out->len = len;
}

void __llgo2_str_to_bytes(llgo2_slice* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = NULL;
        out->len = 0;
        out->cap = 0;
        return;
    }
    char* buf = (char*)__llgo2_alloc_gc(len, 0, 0);
    memcpy(buf, ptr, (size_t)len);
    out->data = buf;
    out->len = len;
    out->cap = len;
}

static int64_t utf8_encode_rune(uint8_t out[4], int64_t r) {
    if (r < 0 || r > 0x10FFFF || (r >= 0xD800 && r <= 0xDFFF)) {
        r = 0xFFFD;
    }
    if (r < 0x80) {
        out[0] = (uint8_t)r;
        return 1;
    }
    if (r < 0x800) {
        out[0] = (uint8_t)(0xC0 | (r >> 6));
        out[1] = (uint8_t)(0x80 | (r & 0x3F));
        return 2;
    }
    if (r < 0x10000) {
        out[0] = (uint8_t)(0xE0 | (r >> 12));
        out[1] = (uint8_t)(0x80 | ((r >> 6) & 0x3F));
        out[2] = (uint8_t)(0x80 | (r & 0x3F));
        return 3;
    }
    out[0] = (uint8_t)(0xF0 | (r >> 18));
    out[1] = (uint8_t)(0x80 | ((r >> 12) & 0x3F));
    out[2] = (uint8_t)(0x80 | ((r >> 6) & 0x3F));
    out[3] = (uint8_t)(0x80 | (r & 0x3F));
    return 4;
}

void __llgo2_rune_to_str(llgo2_string* out, int64_t r) {
    uint8_t tmp[4];
    int64_t n = utf8_encode_rune(tmp, r);
    char* buf = (char*)__llgo2_alloc_gc(n + 1, 0, 0);
    memcpy(buf, tmp, (size_t)n);
    buf[n] = '\0';
    out->data = buf;
    out->len = n;
}

void __llgo2_runes_to_str(llgo2_string* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = NULL;
        out->len = 0;
        return;
    }
    const int32_t* runes = (const int32_t*)ptr;
    int64_t total = 0;
    uint8_t tmp[4];
    for (int64_t i = 0; i < len; i++) {
        total += utf8_encode_rune(tmp, runes[i]);
    }
    char* buf = (char*)__llgo2_alloc_gc(total + 1, 0, 0);
    int64_t pos = 0;
    for (int64_t i = 0; i < len; i++) {
        int64_t n = utf8_encode_rune(tmp, runes[i]);
        memcpy(buf + pos, tmp, (size_t)n);
        pos += n;
    }
    buf[total] = '\0';
    out->data = buf;
    out->len = total;
}

void __llgo2_str_to_runes(llgo2_slice* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = NULL;
        out->len = 0;
        out->cap = 0;
        return;
    }
    const uint8_t* s = (const uint8_t*)ptr;
    int32_t* buf = (int32_t*)__llgo2_alloc_gc(len * (int64_t)sizeof(int32_t), 0, 0);
    int64_t count = 0;
    int64_t i = 0;
    while (i < len) {
        uint8_t b0 = s[i];
        int32_t r = 0xFFFD;
        int64_t step = 1;
        if (b0 < 0x80) {
            r = b0;
        } else if ((b0 & 0xE0) == 0xC0 && i + 1 < len && (s[i+1] & 0xC0) == 0x80) {
            int32_t v = ((b0 & 0x1F) << 6) | (s[i+1] & 0x3F);
            if (v >= 0x80) { r = v; step = 2; }
        } else if ((b0 & 0xF0) == 0xE0 && i + 2 < len && (s[i+1] & 0xC0) == 0x80 && (s[i+2] & 0xC0) == 0x80) {
            int32_t v = ((b0 & 0x0F) << 12) | ((s[i+1] & 0x3F) << 6) | (s[i+2] & 0x3F);
            if (v >= 0x800 && !(v >= 0xD800 && v <= 0xDFFF)) { r = v; step = 3; }
        } else if ((b0 & 0xF8) == 0xF0 && i + 3 < len && (s[i+1] & 0xC0) == 0x80 && (s[i+2] & 0xC0) == 0x80 && (s[i+3] & 0xC0) == 0x80) {
            int32_t v = ((b0 & 0x07) << 18) | ((s[i+1] & 0x3F) << 12) | ((s[i+2] & 0x3F) << 6) | (s[i+3] & 0x3F);
            if (v >= 0x10000 && v <= 0x10FFFF) { r = v; step = 4; }
        }
        buf[count++] = r;
        i += step;
    }
    out->data = buf;
    out->len = count;
    out->cap = len;
}

void __llgo2_println_complex(double re, double im) {
    fprintf(stderr, "(%+e%+ei)", re, im);
}

// --- Real C11 atomic & multi-core pthread semaphore hooks for GOROOT sync/atomic & sync ---

bool __llgo2_atomic_cas_ptr(void** addr, void* old_val, void* new_val) {
    return __atomic_compare_exchange_n(addr, &old_val, new_val, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

void __llgo2_atomic_store_ptr(void** addr, void* val) {
    __atomic_store_n(addr, val, __ATOMIC_SEQ_CST);
}

void* __llgo2_atomic_swap_ptr(void** addr, void* new_val) {
    return __atomic_exchange_n(addr, new_val, __ATOMIC_SEQ_CST);
}

int64_t __llgo2_nanotime(void) {
#if LLGO2_HAS_PTHREAD
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#else
    return 0;
#endif
}

#if LLGO2_HAS_PTHREAD
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
} llgo2_sema_bucket;

static llgo2_sema_bucket g_sema_buckets[64];
static pthread_once_t g_sema_once = PTHREAD_ONCE_INIT;

static void sema_init_all(void) {
    for (int i = 0; i < 64; i++) {
        pthread_mutex_init(&g_sema_buckets[i].mu, NULL);
        pthread_cond_init(&g_sema_buckets[i].cv, NULL);
    }
}

static llgo2_sema_bucket* sema_bucket_for(uint32_t* addr) {
    pthread_once(&g_sema_once, sema_init_all);
    size_t idx = (((uintptr_t)addr) >> 3) & 63;
    return &g_sema_buckets[idx];
}
#endif

static bool sema_try_help_coro(void) {
    SCHED_LOCK();
    llgo2_coro* c = rq_pop_locked();
    if (!c) {
        SCHED_UNLOCK();
        return false;
    }
    c->running = 1;
    c->pending_wake = 0;
    g_busy_workers++;
    SCHED_UNLOCK();

    llgo2_coro* saved = tls_cur_coro;
    tls_cur_coro = c;
    int32_t status = c->resume(c->frame);
    tls_cur_coro = saved;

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
    }
    SCHED_UNLOCK();
    return true;
}

static __thread int32_t tls_gosched_depth = 0;

int32_t __llgo2_gosched(void) {
#if LLGO2_HAS_PTHREAD
    if (atomic_load_explicit(&g_bg_workers_started, memory_order_acquire)) {
        sched_yield();
        return 0;
    }
#endif
    if (tls_gosched_depth >= 8) return 0;
    tls_gosched_depth++;
    bool ran = sema_try_help_coro();
    tls_gosched_depth--;
    return ran ? 1 : 0;
}

void __llgo2_sema_acquire(uint32_t* addr) {
    if (!addr) return;
    for (;;) {
        uint32_t cur = __atomic_load_n(addr, __ATOMIC_ACQUIRE);
        if (cur > 0) {
            if (__atomic_compare_exchange_n(addr, &cur, cur - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                return;
            }
            continue;
        }
        // Help run ready coroutines so single-core & oversubscribed M:N never deadlocks.
        if (sema_try_help_coro()) {
            continue;
        }
#if LLGO2_HAS_PTHREAD
        llgo2_sema_bucket* b = sema_bucket_for(addr);
        pthread_mutex_lock(&b->mu);
        if (__atomic_load_n(addr, __ATOMIC_ACQUIRE) == 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 1000000L; // 1ms max wait so we re-check runnable coros
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec += 1;
                ts.tv_nsec -= 1000000000L;
            }
            pthread_cond_timedwait(&b->cv, &b->mu, &ts);
        }
        pthread_mutex_unlock(&b->mu);
#else
        __llgo2_yield();
#endif
    }
}

void __llgo2_sema_release(uint32_t* addr) {
    if (!addr) return;
#if LLGO2_HAS_PTHREAD
    llgo2_sema_bucket* b = sema_bucket_for(addr);
    pthread_mutex_lock(&b->mu);
    __atomic_fetch_add(addr, 1, __ATOMIC_RELEASE);
    pthread_cond_broadcast(&b->cv);
    pthread_mutex_unlock(&b->mu);
#else
    __atomic_fetch_add(addr, 1, __ATOMIC_RELEASE);
#endif
}

// --- OS / Syscall / Time / Args / Env runtime hooks for real GOROOT syscall, time, os ---

int32_t cliteErrno(void) {
#if LLGO2_HAS_PTHREAD
    return (int32_t)errno;
#else
    return 0;
#endif
}

uintptr_t __llgo2_darwin_syscalln(uintptr_t fn, const uintptr_t* args, int64_t n, uintptr_t* out_r1, uintptr_t* out_r2) {
    uintptr_t r1 = 0, r2 = 0;
    uintptr_t a[9] = {0, 0, 0, 0, 0, 0, 0, 0, 0};
    if (args && n > 0) {
        int64_t k = n > 9 ? 9 : n;
        for (int64_t i = 0; i < k; i++) a[i] = args[i];
    }
#if defined(__APPLE__) && defined(__aarch64__)
    // Matches Go's runtime/sys_darwin_arm64.s syscallN_trampoline:
    // passes a[0..7] in x0..x7 AND mirrors Darwin vararg slots (a[2] for n==3,
    // a[3] for n==4 or n==6, a[8] for n==9) on the stack at [sp] for open/openat/fcntl/ioctl.
    register uintptr_t x0 __asm__("x0") = a[0];
    register uintptr_t x1 __asm__("x1") = a[1];
    register uintptr_t x2 __asm__("x2") = a[2];
    register uintptr_t x3 __asm__("x3") = a[3];
    register uintptr_t x4 __asm__("x4") = a[4];
    register uintptr_t x5 __asm__("x5") = a[5];
    register uintptr_t x6 __asm__("x6") = a[6];
    register uintptr_t x7 __asm__("x7") = a[7];
    uintptr_t stack_arg = 0;
    if (n == 3) stack_arg = a[2];
    else if (n == 4 || n == 6) stack_arg = a[3];
    else if (n >= 9) stack_arg = a[8];
    register uintptr_t x9 __asm__("x9") = fn;
    register uintptr_t x10 __asm__("x10") = stack_arg;
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x10, [sp]\n\t"
        "blr x9\n\t"
        "add sp, sp, #16\n\t"
        : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7), "+r"(x9), "+r"(x10)
        :
        : "x8", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x30", "memory", "cc"
    );
    r1 = x0;
    r2 = x1;
    if (out_r1) *out_r1 = r1;
    if (out_r2) *out_r2 = r2;
    return (uintptr_t)errno;
#elif LLGO2_HAS_PTHREAD
    typedef uintptr_t (*fn9_t)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
    r1 = ((fn9_t)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
    if (out_r1) *out_r1 = r1;
    if (out_r2) *out_r2 = r2;
    return (uintptr_t)errno;
#else
    (void)fn; (void)a;
    if (out_r1) *out_r1 = 0;
    if (out_r2) *out_r2 = 0;
    return 0;
#endif
}

void __llgo2_realtime_now(int64_t* out_sec, int32_t* out_nsec, int64_t* out_mono) {
#if LLGO2_HAS_PTHREAD
    struct timespec rt, mt;
    clock_gettime(CLOCK_REALTIME, &rt);
    clock_gettime(CLOCK_MONOTONIC, &mt);
    if (out_sec) *out_sec = (int64_t)rt.tv_sec;
    if (out_nsec) *out_nsec = (int32_t)rt.tv_nsec;
    if (out_mono) *out_mono = (int64_t)mt.tv_sec * 1000000000LL + (int64_t)mt.tv_nsec;
#else
    if (out_sec) *out_sec = 0;
    if (out_nsec) *out_nsec = 0;
    if (out_mono) *out_mono = 0;
#endif
}

void __llgo2_sleep_ns(int64_t ns) {
    if (ns <= 0) return;
#if LLGO2_HAS_PTHREAD
    struct timespec req;
    req.tv_sec = ns / 1000000000LL;
    req.tv_nsec = ns % 1000000000LL;
    nanosleep(&req, NULL);
#endif
}

static int g_argc = 0;
static char** g_argv = NULL;

void __llgo2_rt_init_args(int32_t argc, char** argv) {
    g_argc = argc;
    g_argv = argv;
}

int64_t __llgo2_arg_count(void) {
    return (int64_t)g_argc;
}

const char* __llgo2_arg_ptr(int64_t idx, int64_t* out_len) {
    if (idx < 0 || idx >= g_argc || !g_argv || !g_argv[idx]) {
        if (out_len) *out_len = 0;
        return "";
    }
    if (out_len) *out_len = (int64_t)strlen(g_argv[idx]);
    return g_argv[idx];
}

int64_t __llgo2_env_count(void) {
#if LLGO2_HAS_PTHREAD
    if (!environ) return 0;
    int64_t n = 0;
    while (environ[n]) n++;
    return n;
#else
    return 0;
#endif
}

const char* __llgo2_env_ptr(int64_t idx, int64_t* out_len) {
#if LLGO2_HAS_PTHREAD
    if (!environ || idx < 0) {
        if (out_len) *out_len = 0;
        return "";
    }
    int64_t n = 0;
    while (environ[n]) {
        if (n == idx) {
            if (out_len) *out_len = (int64_t)strlen(environ[n]);
            return environ[n];
        }
        n++;
    }
#else
    (void)idx;
#endif
    if (out_len) *out_len = 0;
    return "";
}

void __llgo2_setenv(const char* k, int64_t klen, const char* v, int64_t vlen) {
#if LLGO2_HAS_PTHREAD
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    char* vs = (char*)malloc((size_t)vlen + 1);
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    if (v && vlen > 0) memcpy(vs, v, (size_t)vlen);
    vs[vlen] = '\0';
    setenv(ks, vs, 1);
    free(ks);
    free(vs);
#else
    (void)k; (void)klen; (void)v; (void)vlen;
#endif
}

void __llgo2_unsetenv(const char* k, int64_t klen) {
#if LLGO2_HAS_PTHREAD
    if (!k || klen <= 0) return;
    char* ks = (char*)malloc((size_t)klen + 1);
    memcpy(ks, k, (size_t)klen);
    ks[klen] = '\0';
    unsetenv(ks);
    free(ks);
#else
    (void)k; (void)klen;
#endif
}

void __llgo2_exit(int32_t code) {
    exit(code);
}

void __llgo2_memclr(void* ptr, int64_t size) {
    if (ptr && size > 0) memset(ptr, 0, (size_t)size);
}

int64_t __llgo2_getpagesize(void) {
#if LLGO2_HAS_PTHREAD
    return (int64_t)getpagesize();
#else
    return 4096;
#endif
}

int32_t __llgo2_fcntl(int32_t fd, int32_t cmd, int32_t arg, int32_t* out_errno) {
#if LLGO2_HAS_PTHREAD
    errno = 0;
    int r = fcntl(fd, cmd, arg);
    if (out_errno) *out_errno = (r < 0) ? (int32_t)errno : 0;
    return (int32_t)r;
#else
    (void)fd; (void)cmd; (void)arg;
    if (out_errno) *out_errno = 0;
    return 0;
#endif
}

int64_t __llgo2_cstr_len(const char* p) {
    return p ? (int64_t)strlen(p) : 0;
}

// Dynamic reflect offset registry (for reflect.addReflectOff / resolveNameOff / resolveTypeOff).
static void** g_reflect_offs = NULL;
static int32_t g_reflect_off_len = 0;
static int32_t g_reflect_off_cap = 0;
#if LLGO2_HAS_PTHREAD
static pthread_mutex_t g_reflect_off_mu = PTHREAD_MUTEX_INITIALIZER;
#endif

int32_t __llgo2_reflect_add_off(void* ptr) {
#if LLGO2_HAS_PTHREAD
    pthread_mutex_lock(&g_reflect_off_mu);
#endif
    if (g_reflect_off_len >= g_reflect_off_cap) {
        int32_t ncap = g_reflect_off_cap ? g_reflect_off_cap * 2 : 256;
        g_reflect_offs = (void**)realloc(g_reflect_offs, (size_t)ncap * sizeof(void*));
        g_reflect_off_cap = ncap;
    }
    int32_t idx = g_reflect_off_len++;
    g_reflect_offs[idx] = ptr;
#if LLGO2_HAS_PTHREAD
    pthread_mutex_unlock(&g_reflect_off_mu);
#endif
    return (int32_t)(0x40000000u | (uint32_t)idx);
}

void* __llgo2_reflect_resolve_off(void* base, int32_t off) {
    if (off == 0) return NULL;
    if (((uint32_t)off & 0x40000000u) != 0) {
        int32_t idx = (int32_t)((uint32_t)off & 0x3FFFFFFFu);
#if LLGO2_HAS_PTHREAD
        pthread_mutex_lock(&g_reflect_off_mu);
#endif
        void* res = (idx >= 0 && idx < g_reflect_off_len) ? g_reflect_offs[idx] : NULL;
#if LLGO2_HAS_PTHREAD
        pthread_mutex_unlock(&g_reflect_off_mu);
#endif
        return res;
    }
    if (!base || off < 0) return NULL;
    return (void*)((char*)base + off);
}

uintptr_t __llgo2_type_hash(const void* t_ptr, const void* p, uintptr_t seed) {
    const llgo2_rtype* rt = (const llgo2_rtype*)t_ptr;
    if (!rt || !p) return seed;
    uint8_t k = rt->kind & 0x1Fu;
    if (k == 20) { // Go abi.Interface (any or non-empty interface)
        const llgo2_iface* iv = (const llgo2_iface*)p;
        if (!iv->vtable) return seed ^ 0x9e3779b97f4a7c15ULL;
        const llgo2_rtype* dyn = (const llgo2_rtype*)iv->vtable;
        // For non-empty interfaces, vtable[0] is *llgo2_rtype (check if rtype_get_meta matches).
        if (!rtype_get_meta(dyn)) {
            const llgo2_rtype* maybe = *(const llgo2_rtype* const*)iv->vtable;
            if (maybe && rtype_get_meta(maybe)) dyn = maybe;
        }
        uint64_t h = (uint64_t)seed ^ (uint64_t)dyn->hash32;
        if ((dyn->tflag & (1u << 5)) != 0) {
            // DirectIface (pointer/map/chan): hash pointer value directly.
            uintptr_t pv = (uintptr_t)iv->data;
            return __llgo2_type_hash(dyn, &pv, (uintptr_t)h);
        }
        return __llgo2_type_hash(dyn, iv->data, (uintptr_t)h);
    }
    const uint8_t* bytes = (const uint8_t*)p;
    int64_t len = rt->size;
    if (k == 24) { // string
        const llgo2_string* s = (const llgo2_string*)p;
        bytes = (const uint8_t*)s->data;
        len = s->len;
    }
    uint64_t h = (uint64_t)seed ^ 14695981039346656037ULL;
    for (int64_t i = 0; i < len; i++) {
        h ^= bytes[i];
        h *= 1099511628211ULL;
    }
    return (uintptr_t)h;
}

uintptr_t __llgo2_map_hasher(void* key_rt, const void* key_ptr, uintptr_t seed) {
    return __llgo2_type_hash(key_rt, key_ptr, seed);
}

/* ==================== CGo Runtime Bridge ==================== */

char* _cgo_topofstack(void) {
    return NULL;
}

size_t _cgo_wait_runtime_init_done(void) {
    return 0;
}

void _cgo_release_context(size_t ctxt) {
    (void)ctxt;
}

void crosscall2(void (*fn)(void*), void* a, int n, size_t ctxt) {
    (void)n;
    (void)ctxt;
    if (fn) {
        fn(a);
    }
}

int32_t __llgo2_cgocall(void* fn, uintptr_t arg) {
    if (!fn) return 0;
    typedef int32_t (*cgo_fn_t)(void*);
    __llgo2_enter_c();
    int32_t rc = ((cgo_fn_t)fn)((void*)arg);
    __llgo2_exit_c();
    return rc;
}

/* ==================== Stack Introspection & POSIX Signals ==================== */

int64_t __llgo2_backtrace(uintptr_t* buf, int64_t cap) {
    if (!buf || cap <= 0) return 0;
#if defined(__APPLE__) || defined(__linux__)
    int n = backtrace((void**)buf, (int)(cap > 128 ? 128 : cap));
    return n > 0 ? (int64_t)n : 0;
#else
    return 0;
#endif
}

int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out) {
    if (entry_out) *entry_out = 0;
    if (!pc || !out || cap <= 0) return 0;
#if defined(__APPLE__) || defined(__linux__)
    Dl_info info;
    if (dladdr((const void*)pc, &info) != 0) {
        if (entry_out) *entry_out = (uintptr_t)info.dli_saddr;
        const char* s = info.dli_sname ? info.dli_sname : info.dli_fname;
        if (s) {
            size_t n = strlen(s);
            if ((int64_t)n >= cap) n = (size_t)(cap - 1);
            memcpy(out, s, n);
            out[n] = '\0';
            return (int64_t)n;
        }
    }
#endif
    return 0;
}

#if LLGO2_HAS_PTHREAD
static int g_sig_pipe[2] = { -1, -1 };
static pthread_mutex_t g_sig_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_sig_ignored[65];
static _Atomic uint8_t g_sig_enabled[65];
static _Atomic int32_t g_sig_in_handler = 0;
static _Atomic int64_t g_sig_idle_req = 0;
static _Atomic int64_t g_sig_idle_done = 0;
static _Atomic int32_t g_sig_loop_started = 0;

static void llgo2_sig_handler(int sig) {
    atomic_fetch_add_explicit(&g_sig_in_handler, 1, memory_order_acq_rel);
    if (sig > 0 && sig < 65) {
        if (!atomic_load_explicit(&g_sig_enabled[sig], memory_order_acquire)) {
            // Signal was already disabled (SIG_DFL installed) while the kernel
            // was still entering this trampoline; re-raise so default action runs.
            atomic_fetch_sub_explicit(&g_sig_in_handler, 1, memory_order_release);
            kill(getpid(), sig);
            return;
        }
        if (g_sig_pipe[1] >= 0) {
            uint8_t b = (uint8_t)sig;
            ssize_t r = write(g_sig_pipe[1], &b, 1);
            (void)r;
        }
    }
    atomic_fetch_sub_explicit(&g_sig_in_handler, 1, memory_order_release);
}

static void sig_ensure_pipe_locked(void) {
    if (g_sig_pipe[0] >= 0) return;
    if (pipe(g_sig_pipe) == 0) {
        for (int i = 0; i < 2; i++) {
            int fl = fcntl(g_sig_pipe[i], F_GETFL, 0);
            if (fl >= 0) fcntl(g_sig_pipe[i], F_SETFL, fl | O_NONBLOCK);
            int fdfl = fcntl(g_sig_pipe[i], F_GETFD, 0);
            if (fdfl >= 0) fcntl(g_sig_pipe[i], F_SETFD, fdfl | FD_CLOEXEC);
        }
    }
}
#endif

void __llgo2_sig_enable(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    sig_ensure_pipe_locked();
    g_sig_ignored[sig] = 0;
    atomic_store_explicit(&g_sig_enabled[sig], 1, memory_order_release);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = llgo2_sig_handler;
    sa.sa_flags = SA_RESTART;
    sigaction((int)sig, &sa, NULL);
    pthread_mutex_unlock(&g_sig_mu);
#else
    (void)sig;
#endif
}

void __llgo2_sig_disable(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    g_sig_ignored[sig] = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigaction((int)sig, &sa, NULL);
    atomic_store_explicit(&g_sig_enabled[sig], 0, memory_order_release);
    pthread_mutex_unlock(&g_sig_mu);
#else
    (void)sig;
#endif
}

void __llgo2_sig_ignore(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return;
    pthread_mutex_lock(&g_sig_mu);
    g_sig_ignored[sig] = 1;
    atomic_store_explicit(&g_sig_enabled[sig], 0, memory_order_release);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigaction((int)sig, &sa, NULL);
    pthread_mutex_unlock(&g_sig_mu);
#else
    (void)sig;
#endif
}

int32_t __llgo2_sig_ignored(uint32_t sig) {
#if LLGO2_HAS_PTHREAD
    if (sig == 0 || sig >= 65) return 0;
    pthread_mutex_lock(&g_sig_mu);
    int32_t res = g_sig_ignored[sig] ? 1 : 0;
    if (!res) {
        struct sigaction old;
        if (sigaction((int)sig, NULL, &old) == 0 && old.sa_handler == SIG_IGN) {
            res = 1;
        }
    }
    pthread_mutex_unlock(&g_sig_mu);
    return res;
#else
    (void)sig;
    return 0;
#endif
}

uint32_t __llgo2_sig_try_recv(void) {
#if LLGO2_HAS_PTHREAD
    atomic_store_explicit(&g_sig_loop_started, 1, memory_order_release);
    if (g_sig_pipe[0] < 0) return 0;
    for (;;) {
        uint8_t b = 0;
        ssize_t n = read(g_sig_pipe[0], &b, 1);
        if (n != 1) return 0;
        if (b == 0) {
            // FIFO idle barrier reached: every prior signal was fully processed by os/signal.loop!
            atomic_fetch_add_explicit(&g_sig_idle_done, 1, memory_order_release);
            continue;
        }
        return (uint32_t)b;
    }
#endif
    return 0;
}

int64_t __llgo2_sig_idle_push(void) {
#if LLGO2_HAS_PTHREAD
    if (g_sig_pipe[1] < 0) return 0;
    // Wait for any in-flight OS signal handler to finish writing to the pipe.
    while (atomic_load_explicit(&g_sig_in_handler, memory_order_acquire) > 0) {
        sched_yield();
    }
    pthread_mutex_lock(&g_sig_mu);
    uint8_t zero = 0;
    int64_t gen = atomic_fetch_add_explicit(&g_sig_idle_req, 1, memory_order_acq_rel) + 1;
    ssize_t r = write(g_sig_pipe[1], &zero, 1);
    pthread_mutex_unlock(&g_sig_mu);
    if (r != 1) {
        atomic_fetch_add_explicit(&g_sig_idle_done, 1, memory_order_release);
    }
    return gen;
#else
    return 0;
#endif
}

int32_t __llgo2_sig_idle_reached(int64_t gen) {
#if LLGO2_HAS_PTHREAD
    if (gen <= 0) return 1;
    return atomic_load_explicit(&g_sig_idle_done, memory_order_acquire) >= gen ? 1 : 0;
#else
    (void)gen;
    return 1;
#endif
}
