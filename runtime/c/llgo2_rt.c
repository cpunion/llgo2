#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Atomic int64_t __llgo2_cwrap_count = 0;

void __llgo2_rt_init(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
}

void __llgo2_yield(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
}

void __llgo2_enter_c(void) {
    atomic_fetch_add_explicit(&__llgo2_cwrap_count, 1, memory_order_relaxed);
}

void __llgo2_exit_c(void) {
}

// Zero-initialized heap allocation (M1/M2 baseline; M4 swaps to GoGC mcache/mheap).
void* __llgo2_alloc(int64_t size) {
    if (size <= 0) {
        size = 1;
    }
    return calloc(1, (size_t)size);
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
