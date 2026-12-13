// --- Freestanding weak memory / string / slice helpers (GC-aware!) ---

static bool wasm_mem_eq(const void* a, const void* b, uint32_t n) {
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    for (uint32_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return false;
    }
    return true;
}

__attribute__((weak)) void __llgo2_memclr(void* p, int64_t n) {
    if (!p || n <= 0) return;
    mem_zero(p, (uint32_t)n);
}

__attribute__((weak)) void __llgo2_memmove(void* dst, const void* src, int64_t n) {
    if (!dst || !src || n <= 0 || dst == src) return;
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    uint32_t len = (uint32_t)n;
    if (d < s) {
        for (uint32_t i = 0; i < len; i++) d[i] = s[i];
    } else {
        for (uint32_t i = len; i > 0; i--) d[i - 1] = s[i - 1];
    }
}

__attribute__((weak)) uint8_t __llgo2_memequal(const void* a, const void* b, int64_t n) {
    if (n <= 0 || a == b) return 1;
    if (!a || !b) return 0;
    return wasm_mem_eq(a, b, (uint32_t)n) ? 1 : 0;
}

__attribute__((weak)) bool __llgo2_str_eq(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    if (n1 != n2) return false;
    if (n1 <= 0 || p1 == p2) return true;
    if (!p1 || !p2) return false;
    return wasm_mem_eq(p1, p2, (uint32_t)n1);
}

__attribute__((weak)) int64_t __llgo2_str_cmp(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    int64_t min_n = n1 < n2 ? n1 : n2;
    const uint8_t* a = (const uint8_t*)p1;
    const uint8_t* b = (const uint8_t*)p2;
    for (int64_t i = 0; i < min_n; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    if (n1 < n2) return -1;
    if (n1 > n2) return 1;
    return 0;
}

__attribute__((weak)) void __llgo2_bytes_to_str(llgo2_wasm_str* out, const void* ptr, int64_t len) {
    if (!out) return;
    if (!ptr || len <= 0) {
        out->data = "";
        out->len = 0;
        return;
    }
    char* buf = (char*)__llgo2_alloc_gc(len + 1, 0, 0);
    mem_copy(buf, ptr, (uint32_t)len);
    buf[len] = '\0';
    out->data = buf;
    out->len = (llgo2_word_t)len;
}

__attribute__((weak)) void __llgo2_str_to_bytes(llgo2_wasm_slice* out, const void* ptr, int64_t len) {
    if (!out) return;
    if (!ptr || len <= 0) {
        out->data = &__llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    uint8_t* buf = (uint8_t*)__llgo2_alloc_gc(len, 0, 0);
    mem_copy(buf, ptr, (uint32_t)len);
    out->data = buf;
    out->len = (llgo2_word_t)len;
    out->cap = (llgo2_word_t)len;
}

__attribute__((weak)) void __llgo2_str_concat(llgo2_wasm_str* out, const void* p1, int64_t n1, const void* p2, int64_t n2) {
    if (n1 <= 0) {
        out->data = (const char*)p2;
        out->len = (llgo2_word_t)n2;
        return;
    }
    if (n2 <= 0) {
        out->data = (const char*)p1;
        out->len = (llgo2_word_t)n1;
        return;
    }
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = (void*)p1;
    rf.slots[1] = (void*)p2;
    uint32_t tot = (uint32_t)(n1 + n2);
    char* buf = (char*)__llgo2_alloc_gc((int64_t)tot + 1, 0, 0);
    mem_copy(buf, p1, (uint32_t)n1);
    mem_copy(buf + (uint32_t)n1, p2, (uint32_t)n2);
    buf[tot] = 0;
    rt_root_pop(&rf);
    out->data = buf;
    out->len = (llgo2_word_t)tot;
}

__attribute__((weak)) void* __llgo2_slice_make_data(int64_t elem_size, int64_t len, int64_t cap) {
    if (len < 0 || cap < len) __builtin_trap();
    bool elem_has_ptr = (elem_size > 0);
    if (elem_size < 0) elem_size = -elem_size;
    if (elem_size < (int64_t)sizeof(void*)) elem_has_ptr = false;
    if (elem_size <= 0 || cap == 0) return &__llgo2_zerobase;
    int64_t total = cap * elem_size;
    int64_t ptrdata = elem_has_ptr ? total : 0;
    uint64_t bitmap = elem_has_ptr ? ~0ULL : 0ULL;
    return __llgo2_alloc_gc(total, ptrdata, bitmap);
}

__attribute__((weak)) void* __llgo2_slice_make_data_typed(const void* elem_rt, int64_t elem_size, int64_t len, int64_t cap) {
    (void)elem_rt;
    return __llgo2_slice_make_data(elem_size, len, cap);
}

__attribute__((weak)) void __llgo2_slice_make(llgo2_wasm_slice* out, int64_t elem_size, int64_t len, int64_t cap) {
    out->data = __llgo2_slice_make_data(elem_size, len, cap);
    out->len = (llgo2_word_t)len;
    out->cap = (llgo2_word_t)cap;
}

__attribute__((weak)) void __llgo2_slice_grow(llgo2_wasm_slice* s, int64_t elem_size, int64_t new_len) {
    if (new_len < 0) __builtin_trap();
    bool elem_has_ptr = (elem_size > 0);
    if (elem_size < 0) elem_size = -elem_size;
    if (elem_size < (int64_t)sizeof(void*)) elem_has_ptr = false;
    if (elem_size <= 0) {
        if (!s->data && new_len > 0) s->data = &__llgo2_zerobase;
        s->len = (llgo2_word_t)new_len;
        if (s->cap < new_len) s->cap = (llgo2_word_t)new_len;
        return;
    }
    if (new_len <= (int64_t)s->cap) {
        s->len = (llgo2_word_t)new_len;
        return;
    }
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = s;
    rf.slots[1] = s->data;
    int64_t new_cap = s->cap > 0 ? (int64_t)s->cap * 2 : 4;
    if (new_cap < new_len) new_cap = new_len;
    int64_t total = new_cap * elem_size;
    int64_t ptrdata = elem_has_ptr ? total : 0;
    uint64_t bitmap = elem_has_ptr ? ~0ULL : 0ULL;
    void* nbuf = __llgo2_alloc_gc(total, ptrdata, bitmap);
    if (s->data && s->len > 0) {
        mem_copy(nbuf, s->data, (uint32_t)((int64_t)s->len * elem_size));
    }
    s->data = nbuf;
    s->len = (llgo2_word_t)new_len;
    s->cap = (llgo2_word_t)new_cap;
    rt_root_pop(&rf);
}

__attribute__((weak)) void __llgo2_slice_grow_typed(llgo2_wasm_slice* s, const void* elem_rt, int64_t elem_size, int64_t new_len) {
    (void)elem_rt;
    __llgo2_slice_grow(s, elem_size, new_len);
}

__attribute__((weak)) void __llgo2_slice_append_slice(llgo2_wasm_slice* dst, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    if (!dst || src_len <= 0) return;
    int64_t abs_es = elem_size < 0 ? -elem_size : elem_size;
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = dst;
    rf.slots[1] = (void*)src_ptr;
    int64_t old_len = (int64_t)dst->len;
    int64_t new_len = old_len + src_len;
    __llgo2_slice_grow(dst, elem_size, new_len);
    if (abs_es > 0 && src_ptr) {
        __llgo2_memmove((uint8_t*)dst->data + (uint32_t)(old_len * abs_es), src_ptr, src_len * abs_es);
    }
    rt_root_pop(&rf);
}

__attribute__((weak)) void __llgo2_slice_append_slice_typed(llgo2_wasm_slice* dst, const void* elem_rt, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    (void)elem_rt;
    __llgo2_slice_append_slice(dst, src_ptr, src_len, elem_size);
}

__attribute__((weak)) int64_t __llgo2_copy(void* dst_ptr, int64_t dst_len, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    int64_t n = dst_len < src_len ? dst_len : src_len;
    if (n <= 0 || !dst_ptr || !src_ptr) return 0;
    if (elem_size > 0) __llgo2_memmove(dst_ptr, src_ptr, n * elem_size);
    return n;
}

__attribute__((weak)) void __llgo2_slice_clear(void* ptr, int64_t len, int64_t elem_size) {
    if (!ptr || len <= 0 || elem_size <= 0) return;
    mem_zero(ptr, (uint32_t)(len * elem_size));
}

// --- Freestanding weak Go 1.27 internal/abi.Type & M22 Map runtime (GC-traced!) ---

typedef struct { void* fn; int64_t size; } llgo2_eq_sized_fv;
typedef struct { void* fn; const llgo2_abi_type* rt; } llgo2_rt_fv;

__attribute__((weak)) bool __llgo2_type_equal_str_fv(void* fv, const void* a, const void* b) {
    (void)fv;
    const llgo2_wasm_str* sa = (const llgo2_wasm_str*)a;
    const llgo2_wasm_str* sb = (const llgo2_wasm_str*)b;
    if (sa->len != sb->len) return false;
    if (sa->len <= 0 || sa->data == sb->data) return true;
    return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
}

__attribute__((weak)) bool __llgo2_type_equal_sized_fv(void* fv, const void* a, const void* b) {
    const llgo2_eq_sized_fv* f = (const llgo2_eq_sized_fv*)fv;
    if (!f || f->size <= 0) return true;
    return wasm_mem_eq(a, b, (uint32_t)f->size);
}

__attribute__((weak)) bool __llgo2_type_equal_rt_fv(void* fv, const void* a, const void* b) {
    const llgo2_rt_fv* f = (const llgo2_rt_fv*)fv;
    if (!f || !f->rt) return false;
    if ((f->rt->kind & 0x1Fu) == 24u) return __llgo2_type_equal_str_fv(fv, a, b);
    return wasm_mem_eq(a, b, (uint32_t)f->rt->size);
}

__attribute__((weak)) bool __llgo2_iface_eq(void* va, void* da, void* vb, void* db, int64_t a_empty, int64_t b_empty) {
    if (!va && !vb) return true;
    if (!va || !vb) return false;
    const llgo2_abi_type* ra = a_empty ? (const llgo2_abi_type*)va : ((const llgo2_abi_type* const*)va)[1];
    const llgo2_abi_type* rb = b_empty ? (const llgo2_abi_type*)vb : ((const llgo2_abi_type* const*)vb)[1];
    if (!ra || !rb) return ra == rb;
    if (ra != rb) {
        if (ra->hash32 != rb->hash32 || ra->kind != rb->kind || ra->size != rb->size) return false;
    }
    if (!ra->eq_fv) __builtin_trap();
    if ((ra->tflag & (1u << 5)) != 0) return da == db;
    if (!da || !db) return da == db;
    if (da == db) return true;
    if ((ra->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* sa = (const llgo2_wasm_str*)da;
        const llgo2_wasm_str* sb = (const llgo2_wasm_str*)db;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
    }
    typedef bool (*llgo2_wasm_eq_fn)(void*, const void*, const void*);
    llgo2_wasm_eq_fn fn = *(const llgo2_wasm_eq_fn*)ra->eq_fv;
    if (!fn) return false;
    return fn(ra->eq_fv, da, db);
}

__attribute__((weak)) bool __llgo2_iface_assert(const llgo2_abi_type* rt, void* data,
                                                const char** req_names, const int64_t* req_lens,
                                                int64_t num_req, llgo2_wasm_iface* out) {
    if (!rt) return false;
    if (num_req == 0) {
        out->vtable = (void*)rt;
        out->data = data;
        return true;
    }
    const void* methods = NULL;
    int64_t raw_nm = 0;
    for (int32_t i = 0; i < g_wasm_mr_len; i++) {
        if (g_wasm_mr[i].rt == (const void*)rt) {
            methods = g_wasm_mr[i].methods;
            raw_nm = g_wasm_mr[i].n;
            break;
        }
    }
    if (!methods || raw_nm == 0) {
        const llgo2_rtype_meta* meta = rtype_get_meta(rt);
        if (meta && meta->methods && meta->num_methods != 0) {
            methods = (const void*)meta->methods;
            raw_nm = meta->num_methods;
        }
    }
    if (!methods || raw_nm == 0) return false;
    int64_t nm = llgo2_rmethod_count(raw_nm);
    void** vt = (void**)__llgo2_alloc_gc((int64_t)((size_t)(num_req + 3) * sizeof(void*)), 0, 0);
    if (!vt) return false;
    vt[0] = NULL;
    vt[1] = (void*)rt;
    vt[2] = (void*)(uintptr_t)rt->hash32;
    for (int64_t i = 0; i < num_req; i++) {
        void* found = NULL;
        for (int64_t j = 0; j < nm; j++) {
            const char* rm_name = NULL;
            int64_t rm_len = 0;
            void* rm_fn = NULL;
            llgo2_rmethod_get(methods, raw_nm, j, &rm_name, &rm_len, &rm_fn, NULL);
            if (rm_len == req_lens[i] && rm_name &&
                wasm_mem_eq(rm_name, req_names[i], (uint32_t)req_lens[i])) {
                found = rm_fn;
                break;
            }
        }
        if (!found) return false;
        vt[i + 3] = found;
    }
    out->vtable = vt;
    out->data = data;
    return true;
}

__attribute__((weak)) bool __llgo2_iface_assert_cached(const llgo2_abi_type* rt, void* data,
                                                       const char** req_names, const int64_t* req_lens,
                                                       int64_t num_req, llgo2_wasm_iface* out, void** pic) {
    out->vtable = NULL;
    out->data = NULL;
    bool ok = __llgo2_iface_assert(rt, data, req_names, req_lens, num_req, out);
    if (pic && rt && (uintptr_t)rt > 1u) {
        void* val = ok ? out->vtable : (void*)(uintptr_t)1;
        for (int slot = 0; slot < 2; slot++) {
            if (pic[slot * 2] == (void*)rt) break;
            if (pic[slot * 2] == NULL) {
                pic[slot * 2] = (void*)rt;
                pic[slot * 2 + 1] = val;
                break;
            }
        }
    }
    return ok;
}

__attribute__((weak)) bool __llgo2_type_equal_eface_fv(void* fv, const void* a, const void* b) {
    (void)fv;
    if (a == b) return true;
    if (!a || !b) return false;
    const llgo2_wasm_iface* ia = (const llgo2_wasm_iface*)a;
    const llgo2_wasm_iface* ib = (const llgo2_wasm_iface*)b;
    if (ia->vtable != ib->vtable) return false;
    const llgo2_abi_type* rt = (const llgo2_abi_type*)ia->vtable;
    if (!rt) return true;
    const void* pa = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ia->data : ia->data;
    const void* pb = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ib->data : ib->data;
    if (pa == pb) return true;
    if ((rt->kind & 0x1Fu) == 24u) {
        return __llgo2_type_equal_str_fv(NULL, pa, pb);
    }
    return wasm_mem_eq(pa, pb, (uint32_t)rt->size);
}

static uint32_t wasm_fnv1a(const uint8_t* p, uint32_t n, uint32_t seed) {
    uint32_t h = 2166136261u ^ seed;
    for (uint32_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_mem_fv(void* fv, const void* key, llgo2_uword_t seed) {
    const llgo2_eq_sized_fv* f = (const llgo2_eq_sized_fv*)fv;
    if (!f || f->size <= 0 || !key) return seed;
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)key, (uint32_t)f->size, (uint32_t)seed);
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_eface_fv(void* fv, const void* key, llgo2_uword_t seed) {
    (void)fv;
    if (!key) return seed;
    const llgo2_wasm_iface* ef = (const llgo2_wasm_iface*)key;
    const llgo2_abi_type* rt = (const llgo2_abi_type*)ef->vtable;
    if (!rt) return seed;
    const void* dp = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ef->data : ef->data;
    if ((rt->kind & 0x1Fu) == 24u && dp) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)dp;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)(seed ^ rt->hash32));
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)dp, (uint32_t)rt->size, (uint32_t)(seed ^ rt->hash32));
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_fv(void* fv, const void* key, llgo2_uword_t seed) {
    const llgo2_rt_fv* f = (const llgo2_rt_fv*)fv;
    if (!f || !f->rt || !key) return seed;
    if ((f->rt->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)key;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)seed);
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)key, (uint32_t)f->rt->size, (uint32_t)seed);
}

typedef struct llgo2_wasm_map {
    uint64_t used;
    uint32_t cap;
    uint32_t occupied;
    uint32_t key_size;
    uint32_t val_size;
    uint8_t  key_is_str;
    uint8_t  key_has_ptr;
    uint8_t  val_has_ptr;
    uint8_t* keys;
    uint8_t* vals;
    uint8_t* states;
} llgo2_wasm_map;

typedef struct { llgo2_wasm_map* m; uint32_t idx; } llgo2_wasm_map_iter;
typedef struct { void* ptr; bool ok; } llgo2_map_access2_res;
typedef struct { void* k; void* v; } llgo2_map_iter_res;

static uint8_t g_wasm_zero_val[1024];

static uint32_t wasm_map_key_hash(const llgo2_wasm_map* m, const void* key) {
    if (m->key_is_str) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)key;
        return wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, 0u);
    }
    return wasm_fnv1a((const uint8_t*)key, m->key_size, 0u);
}

static bool wasm_map_key_eq(const llgo2_wasm_map* m, const void* a, const void* b) {
    if (m->key_is_str) {
        const llgo2_wasm_str* sa = (const llgo2_wasm_str*)a;
        const llgo2_wasm_str* sb = (const llgo2_wasm_str*)b;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
    }
    return wasm_mem_eq(a, b, m->key_size);
}

static void wasm_map_init_types(llgo2_wasm_map* m, const llgo2_abi_maptype* mt) {
    if (m->key_size != 0 || !mt) return;
    if (mt->key) {
        m->key_size = (uint32_t)mt->key->size;
        m->key_is_str = ((mt->key->kind & 0x1Fu) == 24u) ? 1u : 0u;
        m->key_has_ptr = (mt->key->ptrdata > 0 || m->key_is_str) ? 1u : 0u;
    }
    if (mt->elem) {
        m->val_size = (uint32_t)mt->elem->size;
        m->val_has_ptr = (mt->elem->ptrdata > 0) ? 1u : 0u;
    }
}

static void wasm_map_rehash(llgo2_wasm_map* m, uint32_t new_cap) {
    if (new_cap < 16u) new_cap = 16u;
    uint32_t p2 = 16u;
    while (p2 < new_cap) p2 <<= 1u;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    int64_t kbytes = (int64_t)(p2 * ks);
    int64_t vbytes = (int64_t)(p2 * vs);

    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 7u);
    rf.slots[0] = m;
    rf.slots[1] = m->keys;
    rf.slots[2] = m->vals;
    rf.slots[3] = m->states;

    uint8_t* nkeys = (uint8_t*)__llgo2_alloc_gc(kbytes, m->key_has_ptr ? kbytes : 0, m->key_has_ptr ? ~0ULL : 0ULL);
    rf.slots[4] = nkeys;
    uint8_t* nvals = (uint8_t*)__llgo2_alloc_gc(vbytes, m->val_has_ptr ? vbytes : 0, m->val_has_ptr ? ~0ULL : 0ULL);
    rf.slots[5] = nvals;
    uint8_t* nstates = (uint8_t*)__llgo2_alloc_gc((int64_t)p2, 0, 0);
    rf.slots[6] = nstates;

    uint32_t old_cap = m->cap;
    uint8_t* okeys = m->keys;
    uint8_t* ovals = m->vals;
    uint8_t* ostates = m->states;

    m->cap = p2;
    m->keys = nkeys;
    m->vals = nvals;
    m->states = nstates;
    m->used = 0;
    m->occupied = 0;

    uint32_t mask = p2 - 1u;
    for (uint32_t i = 0; i < old_cap; i++) {
        if (ostates[i] != 1u) continue;
        const uint8_t* ok = okeys + i * ks;
        uint32_t slot = wasm_map_key_hash(m, ok) & mask;
        while (nstates[slot] == 1u) slot = (slot + 1u) & mask;
        nstates[slot] = 1u;
        if (m->key_size > 0) mem_copy(nkeys + slot * ks, ok, m->key_size);
        if (m->val_size > 0) mem_copy(nvals + slot * vs, ovals + i * vs, m->val_size);
        m->used++;
        m->occupied++;
    }
    rt_root_pop(&rf);
}

static void* wasm_map_lookup_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key, bool* found) {
    *found = false;
    if (!m || m->used == 0 || m->cap == 0) return &g_wasm_zero_val[0];
    wasm_map_init_types(m, mt);
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) return &g_wasm_zero_val[0];
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            *found = true;
            return m->val_size > 0 ? (void*)(m->vals + slot * vs) : (void*)&__llgo2_zerobase;
        }
        slot = (slot + 1u) & mask;
    }
    return &g_wasm_zero_val[0];
}

static void* wasm_map_assign_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key) {
    if (!m) __builtin_trap();
    wasm_map_init_types(m, mt);
    if (m->cap == 0 || (m->occupied + 1u) * 10u >= m->cap * 7u) {
        llgo2_rt_root_frame8 rf;
        rt_root_push(&rf, 3u);
        rf.slots[0] = m;
        rf.slots[1] = (void*)key;
        if (m->key_is_str && key) rf.slots[2] = (void*)((const llgo2_wasm_str*)key)->data;
        uint32_t next_cap = m->cap == 0 ? 16u : (m->used * 2u >= m->cap ? m->cap * 2u : m->cap);
        wasm_map_rehash(m, next_cap);
        rt_root_pop(&rf);
    }
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    int32_t first_tomb = -1;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) {
            uint32_t dst = (first_tomb >= 0) ? (uint32_t)first_tomb : slot;
            if (m->states[dst] == 0u) m->occupied++;
            m->states[dst] = 1u;
            if (m->key_size > 0) mem_copy(m->keys + dst * ks, key, m->key_size);
            if (m->val_size > 0) mem_zero(m->vals + dst * vs, m->val_size);
            m->used++;
            return m->val_size > 0 ? (void*)(m->vals + dst * vs) : (void*)&__llgo2_zerobase;
        }
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            if (m->key_is_str && m->key_size > 0) mem_copy(m->keys + slot * ks, key, m->key_size);
            return m->val_size > 0 ? (void*)(m->vals + slot * vs) : (void*)&__llgo2_zerobase;
        }
        if (st == 2u && first_tomb < 0) first_tomb = (int32_t)slot;
        slot = (slot + 1u) & mask;
    }
    __builtin_trap();
}

static void wasm_map_delete_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key) {
    if (!m || m->used == 0 || m->cap == 0) return;
    wasm_map_init_types(m, mt);
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) return;
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            m->states[slot] = 2u;
            if (m->key_size > 0) mem_zero(m->keys + slot * ks, m->key_size);
            if (m->val_size > 0) mem_zero(m->vals + slot * vs, m->val_size);
            m->used--;
            return;
        }
        slot = (slot + 1u) & mask;
    }
}

static llgo2_wasm_map* wasm_map_alloc(void) {
    return (llgo2_wasm_map*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_wasm_map), (int64_t)sizeof(llgo2_wasm_map), ~0ULL);
}

__attribute__((weak)) void* wasm_makemap_small(void) __asm__("runtime.makemap_small");
__attribute__((weak)) void* wasm_makemap_small(void) { return wasm_map_alloc(); }

__attribute__((weak)) void* wasm_makemap64(const llgo2_abi_maptype* mt, int64_t hint, void* mraw) __asm__("runtime.makemap64");
__attribute__((weak)) void* wasm_makemap64(const llgo2_abi_maptype* mt, int64_t hint, void* mraw) {
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 1u);
    llgo2_wasm_map* m = mraw ? (llgo2_wasm_map*)mraw : wasm_map_alloc();
    rf.slots[0] = m;
    wasm_map_init_types(m, mt);
    if (hint > 0) {
        uint32_t cap = (uint32_t)(hint * 2);
        if (cap < 16u) cap = 16u;
        wasm_map_rehash(m, cap);
    }
    rt_root_pop(&rf);
    return m;
}

__attribute__((weak)) void* wasm_makemap_stack(const llgo2_abi_maptype* mt, int64_t hint, void* mraw, void* grp) __asm__("runtime.makemap_stack");
__attribute__((weak)) void* wasm_makemap_stack(const llgo2_abi_maptype* mt, int64_t hint, void* mraw, void* grp) {
    (void)mraw;
    (void)grp;
    return wasm_makemap64(mt, hint, NULL);
}

__attribute__((weak)) void* wasm_mapaccess1(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapaccess1");
__attribute__((weak)) void* wasm_mapaccess1(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapaccess2");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapaccess1_fast32");
__attribute__((weak)) void* wasm_mapaccess1_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapaccess2_fast32");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapaccess1_fast64");
__attribute__((weak)) void* wasm_mapaccess1_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapaccess2_fast64");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapaccess1_faststr");
__attribute__((weak)) void* wasm_mapaccess1_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &s, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapaccess2_faststr");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &s, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapassign(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapassign");
__attribute__((weak)) void* wasm_mapassign(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    return wasm_map_assign_slot(m, mt, key);
}

__attribute__((weak)) void* wasm_mapassign_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapassign_fast32");
__attribute__((weak)) void* wasm_mapassign_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast32ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) __asm__("runtime.mapassign_fast32ptr");
__attribute__((weak)) void* wasm_mapassign_fast32ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapassign_fast64");
__attribute__((weak)) void* wasm_mapassign_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast64ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) __asm__("runtime.mapassign_fast64ptr");
__attribute__((weak)) void* wasm_mapassign_fast64ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapassign_faststr");
__attribute__((weak)) void* wasm_mapassign_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    return wasm_map_assign_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapdelete");
__attribute__((weak)) void wasm_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    wasm_map_delete_slot(m, mt, key);
}

__attribute__((weak)) void wasm_mapdelete_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapdelete_fast32");
__attribute__((weak)) void wasm_mapdelete_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    wasm_map_delete_slot(m, mt, &key);
}

__attribute__((weak)) void wasm_mapdelete_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapdelete_fast64");
__attribute__((weak)) void wasm_mapdelete_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    wasm_map_delete_slot(m, mt, &key);
}

__attribute__((weak)) void wasm_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapdelete_faststr");
__attribute__((weak)) void wasm_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    wasm_map_delete_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("runtime.mapclear");
__attribute__((weak)) void wasm_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    (void)mt;
    if (!m || m->cap == 0) return;
    mem_zero(m->states, m->cap);
    m->used = 0;
    m->occupied = 0;
}

__attribute__((weak)) void* wasm_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("runtime.llgo2MapIterInit");
__attribute__((weak)) void* wasm_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    llgo2_wasm_map_iter* it = (llgo2_wasm_map_iter*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_wasm_map_iter), (int64_t)sizeof(void*), 1ULL);
    if (m) wasm_map_init_types(m, mt);
    it->m = m;
    it->idx = 0;
    return it;
}

__attribute__((weak)) llgo2_map_iter_res wasm_mapiternext(llgo2_wasm_map_iter* it) __asm__("runtime.llgo2MapIterNext");
__attribute__((weak)) llgo2_map_iter_res wasm_mapiternext(llgo2_wasm_map_iter* it) {
    llgo2_map_iter_res r = { (void*)0, (void*)0 };
    if (!it || !it->m || it->m->cap == 0) return r;
    llgo2_wasm_map* m = it->m;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    while (it->idx < m->cap) {
        uint32_t i = it->idx++;
        if (m->states[i] == 1u) {
            r.k = m->key_size > 0 ? (void*)(m->keys + i * ks) : (void*)&__llgo2_zerobase;
            r.v = m->val_size > 0 ? (void*)(m->vals + i * vs) : (void*)&__llgo2_zerobase;
            return r;
        }
    }
    return r;
}

__attribute__((weak)) uint8_t wasm_runtime_zero_val[1024] __asm__("runtime.zeroVal");

typedef struct {
    void*           key;
    void*           elem;
    const void*     typ;
    llgo2_wasm_map* m;
    uint32_t        idx;
} llgo2_wasm_reflect_map_iter;

__attribute__((weak)) llgo2_word_t wasm_reflect_maplen(llgo2_wasm_map* m) __asm__("reflect.maplen");
__attribute__((weak)) llgo2_word_t wasm_reflect_maplen(llgo2_wasm_map* m) {
    return m ? (llgo2_word_t)m->used : 0;
}

__attribute__((weak)) llgo2_word_t wasm_reflectlite_maplen(llgo2_wasm_map* m) __asm__("internal/reflectlite.maplen");
__attribute__((weak)) llgo2_word_t wasm_reflectlite_maplen(llgo2_wasm_map* m) {
    return m ? (llgo2_word_t)m->used : 0;
}

__attribute__((weak)) void* wasm_reflect_makemap(const llgo2_abi_maptype* mt, llgo2_word_t cap) __asm__("reflect.makemap");
__attribute__((weak)) void* wasm_reflect_makemap(const llgo2_abi_maptype* mt, llgo2_word_t cap) {
    return wasm_makemap64(mt, (int64_t)cap, NULL);
}

__attribute__((weak)) void* wasm_reflect_mapaccess(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("reflect.mapaccess");
__attribute__((weak)) void* wasm_reflect_mapaccess(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    bool ok = false;
    void* p = wasm_map_lookup_slot(m, mt, key, &ok);
    return ok ? p : NULL;
}

__attribute__((weak)) void* wasm_reflect_mapaccess_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("reflect.mapaccess_faststr");
__attribute__((weak)) void* wasm_reflect_mapaccess_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    bool ok = false;
    void* p = wasm_map_lookup_slot(m, mt, &s, &ok);
    return ok ? p : NULL;
}

__attribute__((weak)) void wasm_reflect_mapassign0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key, const void* elem) __asm__("reflect.mapassign0");
__attribute__((weak)) void wasm_reflect_mapassign0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key, const void* elem) {
    void* p = wasm_map_assign_slot(m, mt, key);
    if (p && elem && mt && mt->elem && mt->elem->size > 0) {
        mem_copy(p, elem, (uint32_t)mt->elem->size);
    }
}

__attribute__((weak)) void wasm_reflect_mapassign_faststr0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len, const void* elem) __asm__("reflect.mapassign_faststr0");
__attribute__((weak)) void wasm_reflect_mapassign_faststr0(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len, const void* elem) {
    llgo2_wasm_str s = { data, len };
    void* p = wasm_map_assign_slot(m, mt, &s);
    if (p && elem && mt && mt->elem && mt->elem->size > 0) {
        mem_copy(p, elem, (uint32_t)mt->elem->size);
    }
}

__attribute__((weak)) void wasm_reflect_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("reflect.mapdelete");
__attribute__((weak)) void wasm_reflect_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    wasm_map_delete_slot(m, mt, key);
}

__attribute__((weak)) void wasm_reflect_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("reflect.mapdelete_faststr");
__attribute__((weak)) void wasm_reflect_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    wasm_map_delete_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_reflect_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("reflect.mapclear");
__attribute__((weak)) void wasm_reflect_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    wasm_mapclear(mt, m);
}

__attribute__((weak)) llgo2_wasm_iface wasm_maps_clone(llgo2_wasm_iface in) __asm__("maps.clone");
__attribute__((weak)) llgo2_wasm_iface wasm_maps_clone(llgo2_wasm_iface in) {
    if (!in.data) return in;
    const llgo2_wasm_map* src = (const llgo2_wasm_map*)in.data;
    llgo2_wasm_map* dst = wasm_map_alloc();
    dst->key_size = src->key_size;
    dst->val_size = src->val_size;
    dst->key_is_str = src->key_is_str;
    dst->key_has_ptr = src->key_has_ptr;
    dst->val_has_ptr = src->val_has_ptr;
    if (src->cap > 0 && src->used > 0) {
        wasm_map_rehash(dst, src->cap);
        uint32_t ks = src->key_size > 0 ? src->key_size : 1u;
        uint32_t vs = src->val_size > 0 ? src->val_size : 1u;
        for (uint32_t i = 0; i < src->cap; i++) {
            if (src->states[i] == 1u) {
                void* vp = wasm_map_assign_slot(dst, NULL, src->keys + i * ks);
                if (vp && src->val_size > 0) {
                    mem_copy(vp, src->vals + i * vs, src->val_size);
                }
            }
        }
    }
    llgo2_wasm_iface out = { in.vtable, dst };
    return out;
}

__attribute__((weak)) void wasm_reflect_mapiternext(llgo2_wasm_reflect_map_iter* it) __asm__("reflect.mapiternext");
__attribute__((weak)) void wasm_reflect_mapiternext(llgo2_wasm_reflect_map_iter* it) {
    if (!it) return;
    it->key = NULL;
    it->elem = NULL;
    if (!it->m || it->m->cap == 0) return;
    llgo2_wasm_map* m = it->m;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    while (it->idx < m->cap) {
        uint32_t i = it->idx++;
        if (m->states[i] == 1u) {
            it->key = m->key_size > 0 ? (void*)(m->keys + i * ks) : (void*)&__llgo2_zerobase;
            it->elem = m->val_size > 0 ? (void*)(m->vals + i * vs) : (void*)&__llgo2_zerobase;
            return;
        }
    }
}

__attribute__((weak)) void wasm_reflect_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, llgo2_wasm_reflect_map_iter* it) __asm__("reflect.mapiterinit");
__attribute__((weak)) void wasm_reflect_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, llgo2_wasm_reflect_map_iter* it) {
    if (!it) return;
    if (m) wasm_map_init_types(m, mt);
    it->key = NULL;
    it->elem = NULL;
    it->typ = mt;
    it->m = m;
    it->idx = 0;
    wasm_reflect_mapiternext(it);
}

__attribute__((weak)) bool __llgo2_chan_try_send_nb(void* chp, void* val_ptr) {
    return __llgo2_chan_try_send(chp, val_ptr);
}

__attribute__((weak)) bool __llgo2_chan_try_recv_nb(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    return __llgo2_chan_try_recv(chp, out_val_ptr, out_ok_ptr);
}

__attribute__((weak)) void __llgo2_register_reflect_hooks(void* a, void* b) {
    (void)a; (void)b;
}

__attribute__((weak)) llgo2_uword_t wasm_reflect_typehash(const llgo2_abi_type* t, const void* p, llgo2_uword_t h) __asm__("reflect.typehash");
__attribute__((weak)) llgo2_uword_t wasm_reflect_typehash(const llgo2_abi_type* t, const void* p, llgo2_uword_t h) {
    if (!t || !p || t->size == 0) return h;
    if ((t->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)p;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)h);
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)p, (uint32_t)t->size, (uint32_t)h);
}

__attribute__((weak)) void wasm_reflect_makeFuncStub(void) __asm__("reflect.makeFuncStub");
__attribute__((weak)) void wasm_reflect_makeFuncStub(void) {}

__attribute__((weak)) void wasm_reflect_methodValueCall(void) __asm__("reflect.methodValueCall");
__attribute__((weak)) void wasm_reflect_methodValueCall(void) {}

__attribute__((weak)) void wasm_runtime_reflectcall(void* t, void* fn, void* args, uint32_t framesize, uint32_t retoffset, uint32_t regsize, void* regargs) __asm__("runtime.reflectcall");
__attribute__((weak)) void wasm_runtime_reflectcall(void* t, void* fn, void* args, uint32_t framesize, uint32_t retoffset, uint32_t regsize, void* regargs) {
    (void)t; (void)fn; (void)args; (void)framesize; (void)retoffset; (void)regsize; (void)regargs;
}

