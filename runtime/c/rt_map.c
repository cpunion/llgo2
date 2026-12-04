// Open-addressing runtime map & iterator helpers.

// --- M3 Open-Addressing Runtime Map Helpers (int64 & string keys, arbitrary value size) ---

typedef struct {
    uint8_t     state; // 0 = empty, 1 = occupied, 2 = tombstone
    int64_t     ikey;
    const char* skey_ptr;
    int64_t     skey_len;
    void*       val_ptr;
} llgo2_map_entry;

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
    llgo2_map_entry*  entries;
    int64_t           used; // occupied + tombstones (triggers rehash/compaction)
    uint8_t*          vals; // contiguous value slab (cap * val_size)
    llgo2_map_arena*  key_arena;
    llgo2_key_hash_fn key_hash; // optional custom struct/composite key hash
    llgo2_key_eq_fn   key_eq;   // optional custom struct/composite key eq
} llgo2_map;

static inline char* map_arena_strdup(llgo2_map* m, const char* kptr, int64_t klen) {
    size_t need = (size_t)klen + 1u;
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

static inline uint64_t hash_i64(int64_t k) {
    uint64_t x = (uint64_t)k;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static inline uint64_t hash_str(const char* p, int64_t n) {
    uint64_t h = 0x9e3779b97f4a7c15ULL ^ (uint64_t)n;
    int64_t i = 0;
    while (i + 8 <= n) {
        uint64_t w;
        memcpy(&w, p + i, 8);
        h ^= w;
        h *= 0xbf58476d1ce4e5b9ULL;
        h ^= h >> 27;
        i += 8;
    }
    if (i < n) {
        uint64_t tail = 0;
        memcpy(&tail, p + i, (size_t)(n - i));
        h ^= tail;
        h *= 0x94d049bb133111ebULL;
        h ^= h >> 31;
    }
    return h;
}

uint64_t __llgo2_hash_bytes(const char* p, int64_t n) {
    return hash_str(p, n);
}

void* __llgo2_map_make_hint(int64_t key_kind, int64_t val_size, int64_t hint) {
    if (val_size <= 0) val_size = 8;
    int64_t cap = 16;
    if (hint > 8) {
        int64_t want = hint * 2;
        if (want > (1LL << 28)) want = (1LL << 28);
        while (cap < want) cap <<= 1;
    }
    llgo2_map* m = (llgo2_map*)calloc(1, sizeof(llgo2_map));
    m->key_kind = key_kind;
    m->val_size = val_size;
    m->cap = cap;
    m->entries = (llgo2_map_entry*)calloc((size_t)m->cap, sizeof(llgo2_map_entry));
    m->vals = (uint8_t*)calloc((size_t)m->cap, (size_t)m->val_size);
    return m;
}

void* __llgo2_map_make_custom(int64_t val_size, int64_t hint, void* hash_fn, void* eq_fn) {
    llgo2_map* m = (llgo2_map*)__llgo2_map_make_hint(1, val_size, hint);
    m->key_hash = (llgo2_key_hash_fn)hash_fn;
    m->key_eq = (llgo2_key_eq_fn)eq_fn;
    return m;
}

void* __llgo2_map_make(int64_t key_kind, int64_t val_size) {
    return __llgo2_map_make_hint(key_kind, val_size, 0);
}

static void llgo2_map_rehash(llgo2_map* m) {
    int64_t old_cap = m->cap;
    llgo2_map_entry* old = m->entries;
    uint8_t* old_vals = m->vals;
    // Grow only when live occupancy is high; otherwise compact tombstones in-place at same cap.
    int64_t new_cap = ((m->len + 1) * 2 >= old_cap) ? (old_cap * 2) : old_cap;
    llgo2_map_entry* ne = (llgo2_map_entry*)calloc((size_t)new_cap, sizeof(llgo2_map_entry));
    uint8_t* nv = (uint8_t*)calloc((size_t)new_cap, (size_t)m->val_size);
    uint64_t mask = (uint64_t)(new_cap - 1);
    for (int64_t i = 0; i < old_cap; i++) {
        if (old[i].state != 1) continue;
        // For string/bytes keys, cached 64-bit hash lives in old[i].ikey (0 extra bytes!).
        uint64_t h = (m->key_kind == 0)
            ? hash_i64(old[i].ikey)
            : (uint64_t)old[i].ikey;
        uint64_t slot = h & mask;
        while (ne[slot].state == 1) {
            slot = (slot + 1) & mask;
        }
        ne[slot] = old[i];
        void* dst_val = nv + (size_t)slot * (size_t)m->val_size;
        if (old[i].val_ptr) {
            memcpy(dst_val, old[i].val_ptr, (size_t)m->val_size);
        }
        ne[slot].val_ptr = dst_val;
    }
    free(old);
    free(old_vals);
    m->entries = ne;
    m->vals = nv;
    m->cap = new_cap;
    m->used = m->len;
}

void* __llgo2_map_set_int(void* mp, int64_t key) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m) {
        panic_throw_cstr("assignment to entry in nil map");
    }
    if ((m->used + 1) * 2 >= m->cap) {
        llgo2_map_rehash(m);
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t slot = hash_i64(key) & mask;
    int64_t first_tomb = -1;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            llgo2_map_entry* de = &m->entries[dst];
            if (de->state == 0) m->used++;
            de->state = 1;
            de->ikey = key;
            if (!de->val_ptr) {
                de->val_ptr = m->vals ? (m->vals + (size_t)dst * (size_t)m->val_size) : calloc(1, (size_t)m->val_size);
            } else {
                memset(de->val_ptr, 0, (size_t)m->val_size);
            }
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
    llgo2_map_rehash(m);
    return __llgo2_map_set_int(mp, key);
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
    if ((m->used + 1) * 2 >= m->cap) {
        llgo2_map_rehash(m);
    }
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = m->key_hash ? m->key_hash(kptr) : hash_str(kptr, klen);
    uint64_t slot = h & mask;
    int64_t first_tomb = -1;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            llgo2_map_entry* de = &m->entries[dst];
            if (de->state == 0) m->used++;
            de->state = 1;
            de->ikey = (int64_t)h;
            de->skey_ptr = map_arena_strdup(m, kptr, klen);
            de->skey_len = klen;
            if (!de->val_ptr) {
                de->val_ptr = m->vals ? (m->vals + (size_t)dst * (size_t)m->val_size) : calloc(1, (size_t)m->val_size);
            } else {
                memset(de->val_ptr, 0, (size_t)m->val_size);
            }
            m->len++;
            return de->val_ptr;
        }
        if (e->state == 1 && (uint64_t)e->ikey == h &&
            (m->key_eq ? m->key_eq(e->skey_ptr, kptr)
                       : (e->skey_len == klen && (klen == 0 || memcmp(e->skey_ptr, kptr, (size_t)klen) == 0)))) {
            return e->val_ptr;
        }
        if (e->state == 2 && first_tomb < 0) {
            first_tomb = (int64_t)slot;
        }
        slot = (slot + 1) & mask;
    }
    llgo2_map_rehash(m);
    return __llgo2_map_set_str(mp, kptr, klen);
}

void* __llgo2_map_get_str(void* mp, const char* kptr, int64_t klen) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || m->len == 0) return NULL;
    uint64_t mask = (uint64_t)(m->cap - 1);
    uint64_t h = m->key_hash ? m->key_hash(kptr) : hash_str(kptr, klen);
    uint64_t slot = h & mask;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) return NULL;
        if (e->state == 1 && (uint64_t)e->ikey == h &&
            (m->key_eq ? m->key_eq(e->skey_ptr, kptr)
                       : (e->skey_len == klen && (klen == 0 || memcmp(e->skey_ptr, kptr, (size_t)klen) == 0)))) {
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
    uint64_t h = m->key_hash ? m->key_hash(kptr) : hash_str(kptr, klen);
    uint64_t slot = h & mask;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) return;
        if (e->state == 1 && (uint64_t)e->ikey == h &&
            (m->key_eq ? m->key_eq(e->skey_ptr, kptr)
                       : (e->skey_len == klen && (klen == 0 || memcmp(e->skey_ptr, kptr, (size_t)klen) == 0)))) {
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


void __llgo2_map_clear(void* mp) {
    llgo2_map* m = (llgo2_map*)mp;
    if (!m || !m->entries) return;
    for (int64_t i = 0; i < m->cap; i++) {
        m->entries[i].state = 0;
    }
    m->len = 0;
    m->used = 0;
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

