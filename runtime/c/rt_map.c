// Open-addressing runtime map & iterator helpers.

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
    int64_t          used; // occupied + tombstones (triggers rehash/compaction)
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
    // Grow only when live occupancy is high; otherwise compact tombstones in-place at same cap.
    int64_t new_cap = ((m->len + 1) * 2 >= old_cap) ? (old_cap * 2) : old_cap;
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
    uint64_t slot = hash_str(kptr, klen) & mask;
    int64_t first_tomb = -1;
    for (int64_t probe = 0; probe < m->cap; probe++) {
        llgo2_map_entry* e = &m->entries[slot];
        if (e->state == 0) {
            int64_t dst = (first_tomb >= 0) ? first_tomb : (int64_t)slot;
            llgo2_map_entry* de = &m->entries[dst];
            if (de->state == 0) m->used++;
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
    llgo2_map_rehash(m);
    return __llgo2_map_set_str(mp, kptr, klen);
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

