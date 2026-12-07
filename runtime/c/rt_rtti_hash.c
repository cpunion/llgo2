// Dynamic reflect offset registry, typelinks, and runtime type hash/equality.

// Dynamic reflect offset registry (for reflect.addReflectOff / resolveNameOff / resolveTypeOff).
// Chunked append-only table: writers allocate immutable 4096-entry chunks under mutex
// and publish with release semantics; readers resolve in 3 instructions completely lock-free!
#define LLGO2_REFLECT_OFF_CHUNK_SHIFT 12u
#define LLGO2_REFLECT_OFF_CHUNK_SIZE  (1u << LLGO2_REFLECT_OFF_CHUNK_SHIFT)
#define LLGO2_REFLECT_OFF_MAX_CHUNKS  1024u
static void***         g_reflect_off_chunks = NULL;
static _Atomic int32_t g_reflect_off_len = 0;
#if LLGO2_HAS_PTHREAD
static llgo2_fast_mutex g_reflect_off_mu = { 0 };
#endif

int32_t __llgo2_reflect_add_off(void* ptr) {
#if LLGO2_HAS_PTHREAD
    llgo2_fast_lock(&g_reflect_off_mu);
#endif
    int32_t idx = atomic_load_explicit(&g_reflect_off_len, memory_order_relaxed);
    uint32_t ci = (uint32_t)idx >> LLGO2_REFLECT_OFF_CHUNK_SHIFT;
    uint32_t sub = (uint32_t)idx & (LLGO2_REFLECT_OFF_CHUNK_SIZE - 1u);
    if (ci >= LLGO2_REFLECT_OFF_MAX_CHUNKS) {
#if LLGO2_HAS_PTHREAD
        llgo2_fast_unlock(&g_reflect_off_mu);
#endif
        return 0;
    }
    void*** chunks = __atomic_load_n(&g_reflect_off_chunks, __ATOMIC_RELAXED);
    if (!chunks) {
        chunks = (void***)calloc(LLGO2_REFLECT_OFF_MAX_CHUNKS, sizeof(void**));
        if (!chunks) {
#if LLGO2_HAS_PTHREAD
            llgo2_fast_unlock(&g_reflect_off_mu);
#endif
            return 0;
        }
        __atomic_store_n(&g_reflect_off_chunks, chunks, __ATOMIC_RELEASE);
    }
    void** chunk = chunks[ci];
    if (!chunk) {
        chunk = (void**)calloc(LLGO2_REFLECT_OFF_CHUNK_SIZE, sizeof(void*));
        if (!chunk) {
#if LLGO2_HAS_PTHREAD
            llgo2_fast_unlock(&g_reflect_off_mu);
#endif
            return 0;
        }
        __atomic_store_n(&chunks[ci], chunk, __ATOMIC_RELEASE);
    }
    chunk[sub] = ptr;
    atomic_store_explicit(&g_reflect_off_len, idx + 1, memory_order_release);
#if LLGO2_HAS_PTHREAD
    llgo2_fast_unlock(&g_reflect_off_mu);
#endif
    return (int32_t)(0x40000000u | (uint32_t)idx);
}

// Shared canonical abi.FuncType ("func()") returned for sentinel TypeOff 0x7FFFFFFF
// so reflectlite.implements (Imethod.Typ == Method.Mtyp) matches pointer-identically
// AND reflect.(*rtype).Method never dereferences NULL+0x30.
static struct {
    uintptr_t size;
    uintptr_t ptrdata;
    uint32_t  hash;
    uint8_t   tflag;
    uint8_t   align;
    uint8_t   field_align;
    uint8_t   kind;
    void*     equal;
    uint8_t*  gcdata;
    int32_t   str;
    int32_t   ptr_to_this;
    uint16_t  in_count;
    uint16_t  out_count;
    uint32_t  pad;
    uint8_t   name_bytes[16];
} g_llgo2_stub_func_rtype = {
    8, 8, 0x12345678u, (1u << 5), 8, 8, 19, NULL, NULL, 56, 0,
    0, 0, 0,
    { 0, 6, 'f', 'u', 'n', 'c', '(', ')', 0 }
};

static void**  g_typelinks = NULL;
static int64_t g_typelinks_len = 0;
static int64_t g_typelinks_cap = 0;

static void llgo2_typelinks_add(void* rt) {
    if (!rt) return;
    for (int64_t i = 0; i < g_typelinks_len; i++) {
        if (g_typelinks[i] == rt) return;
    }
    if (g_typelinks_len >= g_typelinks_cap) {
        int64_t nc = g_typelinks_cap == 0 ? 64 : g_typelinks_cap * 2;
        void** np = (void**)realloc(g_typelinks, (size_t)nc * sizeof(void*));
        if (!np) return;
        g_typelinks = np;
        g_typelinks_cap = nc;
    }
    g_typelinks[g_typelinks_len++] = rt;
}

int64_t __llgo2_typelinks_count(void) {
    return g_typelinks_len;
}

void* __llgo2_typelinks_get(int64_t idx) {
    if (idx < 0 || idx >= g_typelinks_len || !g_typelinks) return NULL;
    return g_typelinks[idx];
}

void __llgo2_typelinks_add_batch(void* const* rts, int64_t n) {
    if (!rts || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        llgo2_typelinks_add(rts[i]);
    }
}

void __llgo2_rtype_set_ptr(void* elem_rt, void* ptr_rt) {
    if (!elem_rt || !ptr_rt) return;
    llgo2_rtype* rt = (llgo2_rtype*)elem_rt;
    if (rt->ptr_to_this == 0) {
        rt->ptr_to_this = __llgo2_reflect_add_off(ptr_rt);
    }
    llgo2_typelinks_add(elem_rt);
    llgo2_typelinks_add(ptr_rt);
}

void __llgo2_rtype_set_type_off(int32_t* slot, void* target_rt) {
    if (!slot || !target_rt) return;
    int32_t cur = *slot;
    if (cur == 0 || cur == 0x7FFFFFFF) {
        *slot = __llgo2_reflect_add_off(target_rt);
    }
}

void __llgo2_rtype_set_ptr_batch(void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_rtype_set_ptr(pairs[i * 2], pairs[i * 2 + 1]);
    }
}

void __llgo2_rtype_set_type_off_batch(void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_rtype_set_type_off((int32_t*)pairs[i * 2], pairs[i * 2 + 1]);
    }
}

void* __llgo2_reflect_resolve_off(void* base, int32_t off) {
    if (off == 0) return NULL;
    if (off == 0x7FFFFFFF) return (void*)&g_llgo2_stub_func_rtype;
    if (((uint32_t)off & 0x40000000u) != 0) {
        int32_t idx = (int32_t)((uint32_t)off & 0x3FFFFFFFu);
        if (idx < 0 || idx >= atomic_load_explicit(&g_reflect_off_len, memory_order_acquire)) {
            return NULL;
        }
        void*** chunks = __atomic_load_n(&g_reflect_off_chunks, __ATOMIC_ACQUIRE);
        if (!chunks) return NULL;
        void** chunk = __atomic_load_n(
            &chunks[(uint32_t)idx >> LLGO2_REFLECT_OFF_CHUNK_SHIFT],
            __ATOMIC_ACQUIRE);
        return chunk ? chunk[(uint32_t)idx & (LLGO2_REFLECT_OFF_CHUNK_SIZE - 1u)] : NULL;
    }
    if (!base || off < 0) return NULL;
    return (void*)((char*)base + off);
}

bool __llgo2_type_equal(const void* t, const void* a, const void* b) {
    if (!t || !a || !b) return a == b;
    const llgo2_rtype* rt = (const llgo2_rtype*)t;
    if (rt->eq_fv && *(void* const*)rt->eq_fv == (void*)&__llgo2_type_equal_sized_fv) {
        return llgo2_fast_memeq(a, b, ((const int64_t*)rt->eq_fv)[1]);
    }
    uint8_t k = rt->kind & 0x1f;
    if (k == 13) { // float32
        float fa = 0.0f, fb = 0.0f;
        memcpy(&fa, a, 4); memcpy(&fb, b, 4);
        return fa == fb;
    }
    if (k == 14) { // float64
        double da = 0.0, db = 0.0;
        memcpy(&da, a, 8); memcpy(&db, b, 8);
        return da == db;
    }
    if (k == 15) { // complex64
        float ra = 0.0f, ia = 0.0f, rb = 0.0f, ib = 0.0f;
        memcpy(&ra, a, 4); memcpy(&ia, (const char*)a + 4, 4);
        memcpy(&rb, b, 4); memcpy(&ib, (const char*)b + 4, 4);
        return ra == rb && ia == ib;
    }
    if (k == 16) { // complex128
        double ra = 0.0, ia = 0.0, rb = 0.0, ib = 0.0;
        memcpy(&ra, a, 8); memcpy(&ia, (const char*)a + 8, 8);
        memcpy(&rb, b, 8); memcpy(&ib, (const char*)b + 8, 8);
        return ra == rb && ia == ib;
    }
    if (k == 24) { // string
        const llgo2_string* sa = (const llgo2_string*)a;
        const llgo2_string* sb = (const llgo2_string*)b;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return memcmp(sa->data, sb->data, (size_t)sa->len) == 0;
    }
    if (k == 20) { // interface
        const llgo2_iface* ia = (const llgo2_iface*)a;
        const llgo2_iface* ib = (const llgo2_iface*)b;
        return __llgo2_iface_eq(ia->vtable, ia->data, ib->vtable, ib->data, 1, 1);
    }
    if (k == 17) { // array
        typedef struct { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; } llgo2_array_rtype;
        const llgo2_array_rtype* at = (const llgo2_array_rtype*)rt;
        if (!at->elem) return true;
        for (uintptr_t i = 0; i < at->len; i++) {
            if (!__llgo2_type_equal(at->elem,
                                    (const uint8_t*)a + i * (size_t)at->elem->size,
                                    (const uint8_t*)b + i * (size_t)at->elem->size)) {
                return false;
            }
        }
        return true;
    }
    if (k == 25) { // struct
        typedef struct { const uint8_t* name; const llgo2_rtype* typ; uintptr_t offset; } llgo2_sfield_abi;
        typedef struct { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sfield_abi* fields; int64_t len; int64_t cap; } llgo2_struct_rtype;
        const llgo2_struct_rtype* st = (const llgo2_struct_rtype*)rt;
        bool has_iface = false;
        for (int64_t i = 0; i < st->len; i++) {
            const llgo2_sfield_abi* f = &st->fields[i];
            if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
            if (f->typ && (f->typ->kind & 0x1f) == 20) {
                has_iface = true;
                break;
            }
        }
        if (!has_iface) {
            // Pass 1 (Go runtime): when no interface field can panic earlier in declaration order,
            // check scalar fields and string lengths first so differing scalars/lengths short-circuit
            // without dereferencing string payloads.
            for (int64_t i = 0; i < st->len; i++) {
                const llgo2_sfield_abi* f = &st->fields[i];
                if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
                if (!f->typ) continue;
                uint8_t fk = f->typ->kind & 0x1f;
                if (fk == 24) {
                    const llgo2_string* sa = (const llgo2_string*)((const uint8_t*)a + f->offset);
                    const llgo2_string* sb = (const llgo2_string*)((const uint8_t*)b + f->offset);
                    if (sa->len != sb->len) return false;
                } else if (fk != 17 && fk != 25) {
                    if (!__llgo2_type_equal(f->typ,
                                            (const uint8_t*)a + f->offset,
                                            (const uint8_t*)b + f->offset)) {
                        return false;
                    }
                }
            }
            for (int64_t i = 0; i < st->len; i++) {
                const llgo2_sfield_abi* f = &st->fields[i];
                if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
                if (!f->typ) continue;
                uint8_t fk = f->typ->kind & 0x1f;
                if (fk == 24 || fk == 17 || fk == 25) {
                    if (!__llgo2_type_equal(f->typ,
                                            (const uint8_t*)a + f->offset,
                                            (const uint8_t*)b + f->offset)) {
                        return false;
                    }
                }
            }
            return true;
        }
        for (int64_t i = 0; i < st->len; i++) {
            const llgo2_sfield_abi* f = &st->fields[i];
            if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
            if (f->typ && !__llgo2_type_equal(f->typ,
                                              (const uint8_t*)a + f->offset,
                                              (const uint8_t*)b + f->offset)) {
                return false;
            }
        }
        return true;
    }
    if (rt->size <= 0) return true;
    return memcmp(a, b, (size_t)rt->size) == 0;
}

bool LLGO2_SWIFTCALL __llgo2_type_equal_rt_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b) {
    void* rt = fv ? ((void* const*)fv)[1] : NULL;
    return __llgo2_type_equal(rt, a, b);
}

// Weak Go-side typehash bridge overridden by runtime.llgo2GoTypeHash using
// unmodified GOROOT internal/runtime/maps.MemHash{,32,64}/StrHash (hardware AES).
// Keeps non-map binaries 100% dead-stripped while ensuring both maps and
// hash/maphash.Comparable use identical stdlib hashing even before any makemap.
uintptr_t __attribute__((weak, visibility("default"))) __llgo2_go_type_hash(const void* t, const void* p, uintptr_t seed) {
    (void)t;
    (void)p;
    return seed;
}

static inline uintptr_t llgo2_fast_memhash(const void* ptr, size_t len, uintptr_t seed) {
    const uint8_t* p = (const uint8_t*)ptr;
    const uint64_t k0 = 0xa0761d6478bd642fULL;
    const uint64_t k1 = 0xe7037ed1a0b428dbULL;
    const uint64_t k2 = 0x8ebc6af09c88c6e3ULL;
    uint64_t s = (uint64_t)seed ^ k0;
    uint64_t a = 0, b = 0;
    if (__builtin_expect(len <= 16u, 1)) {
        if (len >= 8u) {
            memcpy(&a, p, 8);
            memcpy(&b, p + len - 8u, 8);
        } else if (len >= 4u) {
            uint32_t a32, b32;
            memcpy(&a32, p, 4);
            memcpy(&b32, p + len - 4u, 4);
            a = a32;
            b = b32;
        } else if (len > 0u) {
            a = ((uint64_t)p[0] << 16) | ((uint64_t)p[len >> 1] << 8) | (uint64_t)p[len - 1u];
        }
    } else if (__builtin_expect(len <= 32u, 1)) {
        uint64_t w0, w1, w2, w3;
        memcpy(&w0, p, 8);
        memcpy(&w1, p + 8, 8);
        memcpy(&w2, p + len - 16u, 8);
        memcpy(&w3, p + len - 8u, 8);
        s = llgo2_wymix(w0 ^ k1, w1 ^ s);
        a = w2;
        b = w3;
    } else {
        size_t rem = len;
        while (rem > 16u) {
            uint64_t w0, w1;
            memcpy(&w0, p, 8);
            memcpy(&w1, p + 8, 8);
            s = llgo2_wymix(w0 ^ k1, w1 ^ s);
            p += 16;
            rem -= 16;
        }
        memcpy(&a, p + rem - 16u, 8);
        memcpy(&b, p + rem - 8u, 8);
    }
    return (uintptr_t)llgo2_wymix(a ^ k1, b ^ s ^ (uint64_t)len ^ k2);
}

uintptr_t __llgo2_memhash(const void* ptr, int64_t len, uintptr_t seed) {
    if (__builtin_expect(len <= 0 || !ptr, 0)) return seed;
    return llgo2_fast_memhash(ptr, (size_t)len, seed);
}

uintptr_t LLGO2_SWIFTCALL __llgo2_map_hasher_fv(void* LLGO2_SWIFTSELF fv, const void* key_ptr, uintptr_t seed) {
    void* key_rt = fv ? ((void* const*)fv)[1] : NULL;
    return __llgo2_go_type_hash(key_rt, key_ptr, seed);
}

uintptr_t LLGO2_SWIFTCALL __llgo2_map_hasher_mem_fv(void* LLGO2_SWIFTSELF fv, const void* key_ptr, uintptr_t seed) {
    int64_t sz = fv ? ((const int64_t*)fv)[1] : 0;
    if (__builtin_expect(sz <= 0 || !key_ptr, 0)) return seed;
    return llgo2_fast_memhash(key_ptr, (size_t)sz, seed);
}

uintptr_t LLGO2_SWIFTCALL __llgo2_map_hasher_eface_fv(void* LLGO2_SWIFTSELF fv, const void* key_ptr, uintptr_t seed) {
    (void)fv;
    if (__builtin_expect(!key_ptr, 0)) return seed;
    const llgo2_iface* ef = (const llgo2_iface*)key_ptr;
    const llgo2_rtype* rt = (const llgo2_rtype*)ef->vtable;
    if (!rt) return seed;
    if (__builtin_expect(rt->eq_fv != NULL, 1)) {
        void* eq_fn = *(void* const*)rt->eq_fv;
        if (__builtin_expect(eq_fn == (void*)&__llgo2_type_equal_sized_fv, 1)) {
            int64_t sz = ((const int64_t*)rt->eq_fv)[1];
            const void* dp = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ef->data : ef->data;
            return llgo2_fast_memhash(dp, (size_t)(sz > 0 ? sz : 0), seed ^ (uintptr_t)rt->hash32);
        }
        if (eq_fn == (void*)&__llgo2_type_equal_str_fv) {
            const llgo2_string* sa = (const llgo2_string*)ef->data;
            if (!sa || sa->len <= 0) return seed ^ (uintptr_t)rt->hash32;
            return llgo2_fast_memhash(sa->data, (size_t)sa->len, seed ^ (uintptr_t)rt->hash32);
        }
    }
    const void* dp = ((rt->tflag & (1u << 5)) != 0) ? (const void*)&ef->data : ef->data;
    return __llgo2_go_type_hash(rt, dp, seed ^ (uintptr_t)rt->hash32);
}

