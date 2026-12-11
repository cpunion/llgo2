// Poisson heap allocation profiler (runtime.MemProfile / runtime/pprof).
// Linked on demand only when runtime calls __llgo2_mprof_set_rate_ptr.

extern int64_t __llgo2_nanotime(void);
extern int64_t __llgo2_backtrace_raw(uintptr_t* buf, int64_t cap);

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

static llgo2_fast_mutex     g_mprof_mu = {0};
static llgo2_mprof_bucket** g_mprof_hash = NULL;
static llgo2_mprof_bucket** g_mprof_chunks = NULL;
static _Atomic uint32_t     g_mprof_count = 0;

static LLGO2_TLS uint64_t tls_mprof_rng = 0;

// Pure IEEE-754 -ln(u) for u in (0, 1] (zero libm dependency, < 1e-9 error).
static double llgo2_mprof_neg_log(double u) {
    uint64_t bits = 0;
    memcpy(&bits, &u, sizeof(bits));
    int32_t e = (int32_t)((bits >> 52) & 0x7FFu) - 1023;
    uint64_t mbits = (bits & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
    if (mbits >= 0x3FF6A09E667F3BCDULL) { // sqrt(2)
        mbits -= (1ULL << 52);
        e += 1;
    }
    double m = 0.0;
    memcpy(&m, &mbits, sizeof(m));
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double ln_m = 2.0 * t * (1.0 + t2 * (1.0 / 3.0 + t2 * (1.0 / 5.0 + t2 * (1.0 / 7.0 + t2 * (1.0 / 9.0)))));
    return -(e * 0.69314718055994530942 + ln_m);
}

static int64_t llgo2_mprof_next_sample(int64_t rate) {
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
    int64_t d = (int64_t)(llgo2_mprof_neg_log(u) * (double)rate) + 1;
    if (d < 1) d = 1;
    return d;
}

// Avoid libc memcmp/memcpy on internal mprof chunk memory so TSan's libc
// interceptors never falsely report a data race against another thread's
// calloc of g_mprof_chunks[ci] (g_mprof_mu deliberately omits TSan sync edges
// so sampling never injects false happens-before edges between user goroutines).
static inline bool mprof_stk_eq(const uintptr_t* a, const uintptr_t* b, int32_t n) {
    for (int32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return false;
    }
    return true;
}

static inline void mprof_stk_copy(uintptr_t* dst, const uintptr_t* src, int32_t n) {
    volatile uintptr_t* vdst = (volatile uintptr_t*)dst;
    for (int32_t i = 0; i < n; i++) {
        vdst[i] = src[i];
    }
}

static __attribute__((noinline)) uint32_t llgo2_mprof_record_alloc(int64_t prof_sz) {
    tls_in_mprof = 1;
    uintptr_t raw[LLGO2_MPROF_MAX_STK + 8];
    int64_t nraw = __llgo2_backtrace_raw(raw, LLGO2_MPROF_MAX_STK + 8);
    int64_t start = 0;
    bool (*pcln_has)(uintptr_t) = __llgo2_pcln_contains_pc;
    if (pcln_has != NULL) {
        while (start < nraw && start < 6 && !pcln_has(raw[start])) {
            start++;
        }
        // When binary has no embedded pclntab (release builds), pcln_has returns
        // false for every frame; fall back to skipping the 2 C allocator frames.
        if (start >= nraw || (start == 6 && !pcln_has(raw[start]))) {
            start = (nraw > 2) ? 2 : 0;
        }
    } else if (nraw > 2) {
        start = 2;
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
    if (!g_mprof_hash) {
        g_mprof_hash = (llgo2_mprof_bucket**)calloc(LLGO2_MPROF_HASH_SIZE, sizeof(llgo2_mprof_bucket*));
    }
    if (!g_mprof_chunks) {
        g_mprof_chunks = (llgo2_mprof_bucket**)calloc(LLGO2_MPROF_MAX_CHUNKS, sizeof(llgo2_mprof_bucket*));
    }
    if (!g_mprof_hash || !g_mprof_chunks) {
        llgo2_fast_unlock(&g_mprof_mu);
        tls_in_mprof = 0;
        return 0;
    }
    llgo2_mprof_bucket* found = NULL;
    for (llgo2_mprof_bucket* b = g_mprof_hash[hidx]; b != NULL; b = b->hash_next) {
        if (b->hash == h && b->size == prof_sz && b->nstk == nstk &&
            (nstk == 0 || mprof_stk_eq(b->stk, stk, nstk))) {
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
                if (nstk > 0) mprof_stk_copy(found->stk, stk, nstk);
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

static void llgo2_mprof_record_free_stw(uint32_t bid) {
    if (bid == 0) return;
    uint32_t idx = bid - 1;
    uint32_t ci = idx >> LLGO2_MPROF_CHUNK_BITS;
    uint32_t co = idx & (LLGO2_MPROF_CHUNK_SIZE - 1);
    if (ci < LLGO2_MPROF_MAX_CHUNKS && g_mprof_chunks && g_mprof_chunks[ci]) {
        atomic_fetch_add_explicit(&g_mprof_chunks[ci][co].free_objs, 1, memory_order_relaxed);
    }
}

void __llgo2_mprof_set_rate_ptr(void* ptr) {
    g_mprof_next_sample_fn = llgo2_mprof_next_sample;
    g_mprof_record_alloc_fn = llgo2_mprof_record_alloc;
    g_mprof_record_free_stw_fn = llgo2_mprof_record_free_stw;
    g_mprof_rate_ptr = (int64_t*)ptr;
}

int64_t __llgo2_mprof_read(void* out_raw, int64_t cap, bool inuse_zero) {
    uint32_t total = atomic_load_explicit(&g_mprof_count, memory_order_acquire);
    llgo2_mprof_crecord* out = (llgo2_mprof_crecord*)out_raw;
    int64_t matched = 0;
    if (!g_mprof_chunks) return 0;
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
