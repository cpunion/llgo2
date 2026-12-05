// Compact SwissTable-style open-addressing runtime map & iterator helpers.
//
// Layout per map:
//   - ctrl[cap]: 1-byte control tag per slot (0x00 = empty, 0x7F = tombstone,
//                0x80 | (h >> 57) = occupied + 7-bit top-hash tag).
//                64 slots fit in one L1 cache line so probes filter 99.2% of
//                non-matching slots without touching key or value memory.
//   - ikeys[cap] (int64 maps, 8B/slot) OR skeys[cap] (string/custom maps, 16B/slot).
//   - vals[cap * val_size]: contiguous value slab (zero val_ptr indirection!).
//   - Go strings are immutable, so regular string maps store kptr directly with
//     zero strdup/arena copy; custom struct-key maps copy stack keys into key_arena.

typedef struct {
    const char* ptr;
    int64_t     len;
} llgo2_map_skey;

typedef struct llgo2_map_arena {
    struct llgo2_map_arena* next;
    size_t used;
    size_t cap;
    uint8_t data[];
} llgo2_map_arena;

typedef uint64_t (*llgo2_key_hash_fn)(const void* key);
typedef bool     (*llgo2_key_eq_fn)(const void* a, const void* b);

typedef struct {
    int64_t           key_kind; // 0 = int64, 1 = string/bytes
    int64_t           val_size;
    int64_t           len;
    int64_t           cap;
    int64_t           used;     // occupied + tombstones
    uint8_t*          ctrl;     // 1 byte per slot
    int64_t*          ikeys;    // non-NULL iff key_kind == 0
    llgo2_map_skey*   skeys;    // non-NULL iff key_kind != 0
    uint8_t*          vals;     // contiguous value slab (cap * val_size)
    llgo2_map_arena*  key_arena;
    llgo2_key_hash_fn key_hash;  // optional custom struct/composite key hash
    llgo2_key_eq_fn   key_eq;    // optional custom struct/composite key eq
    const void*       key_rtype; // optional Go abi.Type for reflect.MakeMap composite keys
    uint64_t          seed;      // per-map random hash seed (prevents adversarial O(N^2) collisions)
} llgo2_map;

extern uintptr_t __llgo2_type_hash(const void* t_ptr, const void* p, uintptr_t seed);
extern bool      __llgo2_type_equal(const void* t, const void* a, const void* b);
void*            __llgo2_alloc_gc_map(int64_t size);

static _Atomic uint64_t g_llgo2_map_seed_ctr = 0x243f6a8885a308d3ULL;
static inline uint64_t llgo2_next_map_seed(void) {
    uint64_t x = atomic_fetch_add_explicit(&g_llgo2_map_seed_ctr, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
    x ^= (uint64_t)(uintptr_t)&x;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

#define LLGO2_CTRL_EMPTY ((uint8_t)0x00)
#define LLGO2_CTRL_TOMB  ((uint8_t)0x7F)

static inline uint8_t llgo2_ctrl_tag(uint64_t h) {
    return (uint8_t)(0x80u | (h >> 57));
}

static inline char* map_arena_strdup(llgo2_map* m, const char* kptr, int64_t klen) {
    size_t need = ((size_t)klen + 1u + 7u) & ~7u;
    llgo2_map_arena* a = m->key_arena;
    if (!a || a->used + need > a->cap) {
        size_t cap = need > 4096u ? need * 2u : 4096u;
        llgo2_map_arena* na = (llgo2_map_arena*)malloc(sizeof(llgo2_map_arena) + cap);
        na->next = a;
        na->used = 0;
        na->cap = cap;
        m->key_arena = na;
        a = na;
    }
    char* copy = (char*)(a->data + a->used);
    a->used += need;
    if (klen > 0 && kptr) memcpy(copy, kptr, (size_t)klen);
    copy[klen] = '\0';
    return copy;
}

static inline uint64_t llgo2_wymix(uint64_t a, uint64_t b) {
#if defined(__SIZEOF_INT128__)
    __uint128_t r = (__uint128_t)a * (__uint128_t)b;
    return (uint64_t)r ^ (uint64_t)(r >> 64);
#else
    uint64_t x = a ^ b;
    x *= 0xbf58476d1ce4e5b9ULL;
    return x ^ (x >> 31);
#endif
}

static inline uint64_t hash_i64(int64_t k) {
    return llgo2_wymix((uint64_t)k ^ 0xa0761d6478bd642fULL, 0xe7037ed1a0b428dbULL);
}

static inline uint64_t hash_str(const char* p, int64_t n) {
    const uint64_t s0 = 0xa0761d6478bd642fULL;
    const uint64_t s1 = 0xe7037ed1a0b428dbULL;
    const uint64_t s2 = 0x8ebc6af09c88c6e3ULL;
    uint64_t len = (uint64_t)n;
    if (len == 0) {
        return llgo2_wymix(s0, s1);
    }
    if (len <= 16) {
        uint64_t a = 0, b = 0;
        if (len >= 8) {
            memcpy(&a, p, 8);
            memcpy(&b, p + len - 8, 8);
        } else if (len >= 4) {
            uint32_t lo, hi;
            memcpy(&lo, p, 4);
            memcpy(&hi, p + len - 4, 4);
            a = lo;
            b = hi;
        } else {
            a = ((uint64_t)(uint8_t)p[0] << 16) | ((uint64_t)(uint8_t)p[len >> 1] << 8) | (uint64_t)(uint8_t)p[len - 1];
        }
        return llgo2_wymix(a ^ s1, b ^ (s0 ^ len));
    }
    uint64_t seed = s0 ^ len;
    int64_t i = 0;
    while (i + 16 <= n) {
        uint64_t w0, w1;
        memcpy(&w0, p + i, 8);
        memcpy(&w1, p + i + 8, 8);
        seed = llgo2_wymix(w0 ^ s1, w1 ^ seed);
        i += 16;
    }
    uint64_t t0, t1;
    memcpy(&t0, p + n - 16, 8);
    memcpy(&t1, p + n - 8, 8);
    return llgo2_wymix(t0 ^ s2, t1 ^ seed);
}

uint64_t __llgo2_hash_bytes(const char* p, int64_t n) {
    return hash_str(p, n);
}

static _Atomic uint64_t g_llgo2_nan_salt = 0x9e3779b97f4a7c15ULL;

static inline uint64_t llgo2_next_nan_hash(void) {
    uint64_t s = atomic_fetch_add_explicit(&g_llgo2_nan_salt, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
    return llgo2_wymix(s, 0xbf58476d1ce4e5b9ULL);
}

uint64_t __llgo2_f32_key_hash(const void* key) {
    float f = 0.0f;
    memcpy(&f, key, sizeof(f));
    if (f == 0.0f) return hash_i64(0);
    if (isnan(f)) return llgo2_next_nan_hash();
    uint32_t bits = 0;
    memcpy(&bits, &f, sizeof(bits));
    return hash_i64((int64_t)bits);
}

bool __llgo2_f32_key_eq(const void* a, const void* b) {
    float fa = 0.0f, fb = 0.0f;
    memcpy(&fa, a, sizeof(fa));
    memcpy(&fb, b, sizeof(fb));
    return fa == fb;
}

uint64_t __llgo2_f64_key_hash(const void* key) {
    double f = 0.0;
    memcpy(&f, key, sizeof(f));
    if (f == 0.0) return hash_i64(0);
    if (isnan(f)) return llgo2_next_nan_hash();
    uint64_t bits = 0;
    memcpy(&bits, &f, sizeof(bits));
    return hash_i64((int64_t)bits);
}

bool __llgo2_f64_key_eq(const void* a, const void* b) {
    double fa = 0.0, fb = 0.0;
    memcpy(&fa, a, sizeof(fa));
    memcpy(&fb, b, sizeof(fb));
    return fa == fb;
}

uint64_t __llgo2_c64_key_hash(const void* key) {
    float re = 0.0f, im = 0.0f;
    memcpy(&re, key, sizeof(re));
    memcpy(&im, (const char*)key + sizeof(re), sizeof(im));
    if (isnan(re) || isnan(im)) return llgo2_next_nan_hash();
    uint32_t rb = 0, ib = 0;
    if (re != 0.0f) memcpy(&rb, &re, sizeof(rb));
    if (im != 0.0f) memcpy(&ib, &im, sizeof(ib));
    return llgo2_wymix(hash_i64((int64_t)rb), hash_i64((int64_t)ib));
}

bool __llgo2_c64_key_eq(const void* a, const void* b) {
    float ar = 0.0f, ai = 0.0f, br = 0.0f, bi = 0.0f;
    memcpy(&ar, a, sizeof(ar));
    memcpy(&ai, (const char*)a + sizeof(ar), sizeof(ai));
    memcpy(&br, b, sizeof(br));
    memcpy(&bi, (const char*)b + sizeof(br), sizeof(bi));
    return ar == br && ai == bi;
}

uint64_t __llgo2_c128_key_hash(const void* key) {
    double re = 0.0, im = 0.0;
    memcpy(&re, key, sizeof(re));
    memcpy(&im, (const char*)key + sizeof(re), sizeof(im));
    if (isnan(re) || isnan(im)) return llgo2_next_nan_hash();
    uint64_t rb = 0, ib = 0;
    if (re != 0.0) memcpy(&rb, &re, sizeof(rb));
    if (im != 0.0) memcpy(&ib, &im, sizeof(ib));
    return llgo2_wymix(hash_i64((int64_t)rb), hash_i64((int64_t)ib));
}

bool __llgo2_c128_key_eq(const void* a, const void* b) {
    double ar = 0.0, ai = 0.0, br = 0.0, bi = 0.0;
    memcpy(&ar, a, sizeof(ar));
    memcpy(&ai, (const char*)a + sizeof(ar), sizeof(ai));
    memcpy(&br, b, sizeof(br));
    memcpy(&bi, (const char*)b + sizeof(br), sizeof(bi));
    return ar == br && ai == bi;
}

static inline bool map_str_eq_fast(const char* a, const char* b, int64_t len) {
    if (a == b || len == 0) return true;
    if (len <= 16) {
        if (len >= 8) {
            uint64_t a0, b0, a1, b1;
            memcpy(&a0, a, 8);
            memcpy(&b0, b, 8);
            memcpy(&a1, a + len - 8, 8);
            memcpy(&b1, b + len - 8, 8);
            return a0 == b0 && a1 == b1;
        }
        if (len >= 4) {
            uint32_t a0, b0, a1, b1;
            memcpy(&a0, a, 4);
            memcpy(&b0, b, 4);
            memcpy(&a1, a + len - 4, 4);
            memcpy(&b1, b + len - 4, 4);
            return a0 == b0 && a1 == b1;
        }
    }
    return memcmp(a, b, (size_t)len) == 0;
}

static inline uint64_t map_hash_i64(const llgo2_map* m, int64_t k) {
    return llgo2_wymix((uint64_t)k ^ (0xa0761d6478bd642fULL ^ m->seed), 0xe7037ed1a0b428dbULL);
}

static inline uint64_t map_hash_skey(const llgo2_map* m, const char* kptr, int64_t klen) {
    if (m->key_hash) return llgo2_wymix(m->key_hash(kptr) ^ m->seed, 0xe7037ed1a0b428dbULL);
    if (m->key_rtype) return (uint64_t)__llgo2_type_hash(m->key_rtype, kptr, (uintptr_t)m->seed);
    return llgo2_wymix(hash_str(kptr, klen) ^ m->seed, 0xe7037ed1a0b428dbULL);
}

static inline bool map_eq_skey(const llgo2_map* m, const llgo2_map_skey* sk, const char* kptr, int64_t klen) {
    if (m->key_eq) return m->key_eq(sk->ptr, kptr);
    if (m->key_rtype) return __llgo2_type_equal(m->key_rtype, sk->ptr, kptr);
    return sk->len == klen && map_str_eq_fast(sk->ptr, kptr, klen);
}

void* __llgo2_map_make_hint(int64_t key_kind, int64_t val_size, int64_t hint) {
    if (val_size <= 0) val_size = 8;
    int64_t cap = 8;
    if (hint > 6) {
        // 80% max load factor: cap >= hint * 5 / 4 + 2 (so 100k fits in 131072 with 0 rehashes).
        int64_t want = (hint * 5) / 4 + 2;
        if (want > (1LL << 28)) want = (1LL << 28);
        while (cap < want) cap <<= 1;
    }
    llgo2_map* m = (llgo2_map*)__llgo2_alloc_gc_map((int64_t)sizeof(llgo2_map));
    m->key_kind = key_kind;
    m->val_size = val_size;
    m->cap = cap;
    m->seed = llgo2_next_map_seed();
    m->ctrl = (uint8_t*)calloc((size_t)cap, 1);
    if (key_kind == 0) {
        m->ikeys = (int64_t*)malloc((size_t)cap * sizeof(int64_t));
    } else {
        m->skeys = (llgo2_map_skey*)malloc((size_t)cap * sizeof(llgo2_map_skey));
    }
    m->vals = (uint8_t*)calloc((size_t)cap, (size_t)val_size);
    return m;
}

void* __llgo2_map_make_custom(int64_t val_size, int64_t hint, void* hash_fn, void* eq_fn) {
    llgo2_map* m = (llgo2_map*)__llgo2_map_make_hint(2, val_size, hint);
    m->key_hash = (llgo2_key_hash_fn)hash_fn;
    m->key_eq = (llgo2_key_eq_fn)eq_fn;
    return m;
}

void* __llgo2_map_make_rtype(const void* key_rtype, int64_t val_size) {
    llgo2_map* m = (llgo2_map*)__llgo2_map_make_hint(2, val_size, 0);
    m->key_rtype = key_rtype;
    return m;
}

void* __llgo2_map_make(int64_t key_kind, int64_t val_size) {
    return __llgo2_map_make_hint(key_kind, val_size, 0);
}

static void llgo2_map_rehash(llgo2_map* m) {
    int64_t old_cap = m->cap;
    uint8_t* old_ctrl = m->ctrl;
    uint8_t* old_vals = m->vals;
    size_t vsz = (size_t)m->val_size;

    // Grow only when live occupancy is high; otherwise compact tombstones at same cap.
    int64_t new_cap = ((m->len + 1) * 5 >= old_cap * 4) ? (old_cap * 2) : old_cap;
    uint8_t* nctrl = (uint8_t*)calloc((size_t)new_cap, 1);
    uint8_t* nvals = (uint8_t*)calloc((size_t)new_cap, vsz);
    uint64_t mask = (uint64_t)(new_cap - 1);

    if (m->key_kind == 0) {
        int64_t* old_k = m->ikeys;
        int64_t* nk = (int64_t*)malloc((size_t)new_cap * sizeof(int64_t));
        for (int64_t i = 0; i < old_cap; i++) {
            if ((old_ctrl[i] & 0x80u) == 0) continue;
            int64_t key = old_k[i];
            uint64_t h = map_hash_i64(m, key);
            uint64_t slot = h & mask;
            while (nctrl[slot] != LLGO2_CTRL_EMPTY) {
                slot = (slot + 1) & mask;
            }
            nctrl[slot] = llgo2_ctrl_tag(h);
            nk[slot] = key;
            memcpy(nvals + (size_t)slot * vsz, old_vals + (size_t)i * vsz, vsz);
        }
        free(old_k);
        m->ikeys = nk;
    } else {
        llgo2_map_skey* old_k = m->skeys;
        llgo2_map_skey* nk = (llgo2_map_skey*)malloc((size_t)new_cap * sizeof(llgo2_map_skey));
        for (int64_t i = 0; i < old_cap; i++) {
            if ((old_ctrl[i] & 0x80u) == 0) continue;
            llgo2_map_skey k = old_k[i];
            uint64_t h = map_hash_skey(m, k.ptr, k.len);
            uint64_t slot = h & mask;
            while (nctrl[slot] != LLGO2_CTRL_EMPTY) {
                slot = (slot + 1) & mask;
            }
            nctrl[slot] = llgo2_ctrl_tag(h);
            nk[slot] = k;
            memcpy(nvals + (size_t)slot * vsz, old_vals + (size_t)i * vsz, vsz);
        }
        free(old_k);
        m->skeys = nk;
    }
    free(old_ctrl);
    free(old_vals);
    m->ctrl = nctrl;
    m->vals = nvals;
    m->cap = new_cap;
    m->used = m->len;
}

void* __llgo2_map_set_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) {
        panic_throw_cstr("assignment to entry in nil map");
    }
    if ((m->used + 1) * 5 >= m->cap * 4) {
        llgo2_map_rehash(m);
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = map_hash_i64(m, key);
    uint8_t tag = llgo2_ctrl_tag(h);
    uint64_t slot = h & mask;
    int64_t first_tomb = -1;
    uint8_t* ctrl = m->ctrl;
    int64_t* ikeys = m->ikeys;
    for (;;) {
        uint8_t c = ctrl[slot];
        if (c == tag && ikeys[slot] == key) {
            return m->vals + (size_t)slot * (size_t)m->val_size;
        }
        if (c == LLGO2_CTRL_EMPTY) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            uint8_t* vp = m->vals + (size_t)dst * (size_t)m->val_size;
            if (ctrl[dst] == LLGO2_CTRL_EMPTY) {
                m->used++;
            } else {
                memset(vp, 0, (size_t)m->val_size);
            }
            ctrl[dst] = tag;
            ikeys[dst] = key;
            m->len++;
            return vp;
        }
        if (c == LLGO2_CTRL_TOMB && first_tomb < 0) {
            first_tomb = (int64_t)slot;
        }
        slot = (slot + 1) & mask;
    }
}

void* __llgo2_map_get_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return NULL;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = map_hash_i64(m, key);
    uint8_t tag = llgo2_ctrl_tag(h);
    uint64_t slot = h & mask;
    uint8_t* ctrl = m->ctrl;
    int64_t* ikeys = m->ikeys;
    for (;;) {
        uint8_t c = ctrl[slot];
        if (c == tag && ikeys[slot] == key) {
            return m->vals + (size_t)slot * (size_t)m->val_size;
        }
        if (c == LLGO2_CTRL_EMPTY) return NULL;
        slot = (slot + 1) & mask;
    }
}

void __llgo2_map_del_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = map_hash_i64(m, key);
    uint8_t tag = llgo2_ctrl_tag(h);
    uint64_t slot = h & mask;
    uint8_t* ctrl = m->ctrl;
    int64_t* ikeys = m->ikeys;
    for (;;) {
        uint8_t c = ctrl[slot];
        if (c == tag && ikeys[slot] == key) {
            ctrl[slot] = LLGO2_CTRL_TOMB;
            m->len--;
            return;
        }
        if (c == LLGO2_CTRL_EMPTY) return;
        slot = (slot + 1) & mask;
    }
}

void* __llgo2_map_set_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) {
        panic_throw_cstr("assignment to entry in nil map");
    }
    if ((m->used + 1) * 5 >= m->cap * 4) {
        llgo2_map_rehash(m);
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = map_hash_skey(m, kptr, klen);
    uint8_t tag = llgo2_ctrl_tag(h);
    uint64_t slot = h & mask;
    int64_t first_tomb = -1;
    uint8_t* ctrl = m->ctrl;
    llgo2_map_skey* skeys = m->skeys;
    for (;;) {
        uint8_t c = ctrl[slot];
        if (c == tag) {
            llgo2_map_skey* sk = &skeys[slot];
            if (map_eq_skey(m, sk, kptr, klen)) {
                return m->vals + (size_t)slot * (size_t)m->val_size;
            }
        }
        if (c == LLGO2_CTRL_EMPTY) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            uint8_t* vp = m->vals + (size_t)dst * (size_t)m->val_size;
            if (ctrl[dst] == LLGO2_CTRL_EMPTY) {
                m->used++;
            } else {
                memset(vp, 0, (size_t)m->val_size);
            }
            ctrl[dst] = tag;
            // Regular Go strings (key_kind == 1) are immutable; composite/iface/custom
            // keys (key_kind == 2 or kh/rtype != NULL) may point to stack slots and must copy.
            skeys[dst].ptr = (m->key_kind != 1 || m->key_hash || m->key_rtype) ? map_arena_strdup(m, kptr, klen) : kptr;
            skeys[dst].len = klen;
            m->len++;
            return vp;
        }
        if (c == LLGO2_CTRL_TOMB && first_tomb < 0) {
            first_tomb = (int64_t)slot;
        }
        slot = (slot + 1) & mask;
    }
}

void* __llgo2_map_get_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) return NULL;
    if (m->len == 0) {
        if (m->key_hash || m->key_rtype) (void)map_hash_skey(m, kptr, klen);
        return NULL;
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = map_hash_skey(m, kptr, klen);
    uint8_t tag = llgo2_ctrl_tag(h);
    uint64_t slot = h & mask;
    uint8_t* ctrl = m->ctrl;
    llgo2_map_skey* skeys = m->skeys;
    for (;;) {
        uint8_t c = ctrl[slot];
        if (c == tag) {
            llgo2_map_skey* sk = &skeys[slot];
            if (map_eq_skey(m, sk, kptr, klen)) {
                return m->vals + (size_t)slot * (size_t)m->val_size;
            }
        }
        if (c == LLGO2_CTRL_EMPTY) return NULL;
        slot = (slot + 1) & mask;
    }
}

void __llgo2_map_del_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) return;
    if (m->len == 0) {
        if (m->key_hash || m->key_rtype) (void)map_hash_skey(m, kptr, klen);
        return;
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = map_hash_skey(m, kptr, klen);
    uint8_t tag = llgo2_ctrl_tag(h);
    uint64_t slot = h & mask;
    uint8_t* ctrl = m->ctrl;
    llgo2_map_skey* skeys = m->skeys;
    for (;;) {
        uint8_t c = ctrl[slot];
        if (c == tag) {
            llgo2_map_skey* sk = &skeys[slot];
            if (map_eq_skey(m, sk, kptr, klen)) {
                ctrl[slot] = LLGO2_CTRL_TOMB;
                m->len--;
                return;
            }
        }
        if (c == LLGO2_CTRL_EMPTY) return;
        slot = (slot + 1) & mask;
    }
}

int64_t __llgo2_map_len(void* mp) {
    llgo2_map* m = (llgo2_map*)mp;
    return m ? m->len : 0;
}

void __llgo2_map_clear(void* mp) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || !m->ctrl) return;
    memset(m->ctrl, 0, (size_t)m->cap);
    if (m->vals) {
        memset(m->vals, 0, (size_t)m->cap * (size_t)m->val_size);
    }
    m->len = 0;
    m->used = 0;
}

void* __llgo2_map_clone(void* mp) {
    llgo2_map* src = (llgo2_map*)mp;
    if (!src) return NULL;
    llgo2_map* dst = (llgo2_map*)__llgo2_alloc_gc_map((int64_t)sizeof(llgo2_map));
    dst->key_kind = src->key_kind;
    dst->val_size = src->val_size;
    dst->len = src->len;
    dst->cap = src->cap > 0 ? src->cap : 8;
    dst->used = src->used;
    dst->key_hash = src->key_hash;
    dst->key_eq = src->key_eq;
    dst->key_rtype = src->key_rtype;
    dst->seed = src->seed;
    dst->ctrl = (uint8_t*)calloc((size_t)dst->cap, 1);
    dst->vals = (uint8_t*)calloc((size_t)dst->cap, (size_t)dst->val_size);
    if (src->ctrl && src->cap > 0) {
        memcpy(dst->ctrl, src->ctrl, (size_t)src->cap);
    }
    if (src->vals && src->cap > 0) {
        memcpy(dst->vals, src->vals, (size_t)src->cap * (size_t)src->val_size);
    }
    if (dst->key_kind == 0) {
        dst->ikeys = (int64_t*)malloc((size_t)dst->cap * sizeof(int64_t));
        if (src->ikeys && src->cap > 0) {
            memcpy(dst->ikeys, src->ikeys, (size_t)src->cap * sizeof(int64_t));
        }
    } else {
        dst->skeys = (llgo2_map_skey*)malloc((size_t)dst->cap * sizeof(llgo2_map_skey));
        if (src->skeys && src->cap > 0) {
            memcpy(dst->skeys, src->skeys, (size_t)src->cap * sizeof(llgo2_map_skey));
            if (dst->key_kind != 1 || dst->key_hash != NULL) {
                for (int64_t i = 0; i < src->cap; i++) {
                    if ((dst->ctrl[i] & 0x80u) != 0 && dst->skeys[i].ptr) {
                        dst->skeys[i].ptr = map_arena_strdup(dst, dst->skeys[i].ptr, dst->skeys[i].len);
                    }
                }
            }
        }
    }
    return dst;
}

typedef struct {
    llgo2_map* m;
    int64_t    start;
    int64_t    step;
} llgo2_map_iter;

static _Atomic uint64_t g_llgo2_map_iter_rng = 0x517cc1b727220a95ULL;

void* __llgo2_map_iter_init(void* mp) {
    llgo2_map_iter* it = (llgo2_map_iter*)llgo2_tls_bump_alloc(sizeof(llgo2_map_iter));
    llgo2_map* m = (llgo2_map*)mp;
    it->m = m;
    it->step = 0;
    if (m && m->cap > 0) {
        uint64_t r = atomic_fetch_add_explicit(&g_llgo2_map_iter_rng, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
        r = llgo2_wymix(r ^ m->seed, 0xbf58476d1ce4e5b9ULL);
        it->start = (int64_t)(r & (uint64_t)(m->cap - 1));
    } else {
        it->start = 0;
    }
    return it;
}

bool __llgo2_map_iter_next_int(void* itp, int64_t* out_key, void* out_val, int64_t val_size) {
    llgo2_map_iter* it = (llgo2_map_iter*)itp;
    if (!it || !it->m) return false;
    llgo2_map* m = it->m;
    int64_t cap = m->cap;
    if (cap <= 0) return false;
    int64_t mask = cap - 1;
    while (it->step < cap) {
        int64_t slot = (it->start + it->step++) & mask;
        if ((m->ctrl[slot] & 0x80u) != 0) {
            if (out_key) *out_key = m->ikeys[slot];
            if (out_val && val_size > 0) {
                memcpy(out_val, m->vals + (size_t)slot * (size_t)m->val_size, (size_t)val_size);
            }
            return true;
        }
    }
    return false;
}

bool __llgo2_map_iter_next_str(void* itp, llgo2_string* out_key, void* out_val, int64_t val_size) {
    llgo2_map_iter* it = (llgo2_map_iter*)itp;
    if (!it || !it->m) return false;
    llgo2_map* m = it->m;
    int64_t cap = m->cap;
    if (cap <= 0) return false;
    int64_t mask = cap - 1;
    while (it->step < cap) {
        int64_t slot = (it->start + it->step++) & mask;
        if ((m->ctrl[slot] & 0x80u) != 0) {
            if (out_key) {
                out_key->data = m->skeys[slot].ptr;
                out_key->len = m->skeys[slot].len;
            }
            if (out_val && val_size > 0) {
                memcpy(out_val, m->vals + (size_t)slot * (size_t)m->val_size, (size_t)val_size);
            }
            return true;
        }
    }
    return false;
}

static void llgo2_map_gc_scan(llgo2_map* m, void* wl_ptr, void (*mark_fn)(void*, void*)) {
    if (!m || !m->ctrl || m->cap <= 0 || m->len <= 0) return;
    int64_t cap = m->cap;
    int64_t vsz = m->val_size;
    uint8_t* ctrl = m->ctrl;
    uint8_t* vals = m->vals;
    llgo2_map_skey* skeys = m->skeys;
    int64_t ptr_sz = (int64_t)sizeof(void*);
    for (int64_t i = 0; i < cap; i++) {
        if ((ctrl[i] & 0x80u) == 0) continue;
        if (vals && vsz >= ptr_sz) {
            uint8_t* vp = vals + (size_t)i * (size_t)vsz;
            for (int64_t off = 0; off + ptr_sz <= vsz; off += ptr_sz) {
                void* p = NULL;
                memcpy(&p, vp + off, sizeof(void*));
                if (p) mark_fn(wl_ptr, p);
            }
        }
        if (m->key_kind != 0 && skeys) {
            const char* kp = skeys[i].ptr;
            int64_t klen = skeys[i].len;
            if (kp) {
                if (m->key_kind == 1 && !m->key_hash && !m->key_rtype) {
                    mark_fn(wl_ptr, (void*)kp);
                } else if (klen >= ptr_sz) {
                    for (int64_t off = 0; off + ptr_sz <= klen; off += ptr_sz) {
                        void* p = NULL;
                        memcpy(&p, kp + off, sizeof(void*));
                        if (p) mark_fn(wl_ptr, p);
                    }
                }
            }
        } else if (m->key_kind == 0 && m->ikeys) {
            void* kp = (void*)(uintptr_t)m->ikeys[i];
            if (kp) mark_fn(wl_ptr, kp);
        }
    }
}

static void llgo2_map_free_contents(llgo2_map* m) {
    if (!m) return;
    free(m->ctrl);
    free(m->ikeys);
    free(m->skeys);
    free(m->vals);
    llgo2_map_arena* a = m->key_arena;
    while (a) {
        llgo2_map_arena* next = a->next;
        free(a);
        a = next;
    }
    m->ctrl = NULL;
    m->ikeys = NULL;
    m->skeys = NULL;
    m->vals = NULL;
    m->key_arena = NULL;
}
