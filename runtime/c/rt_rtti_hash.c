// Dynamic reflect offset registry, typelinks, and runtime type hash/equality.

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

bool __llgo2_type_equal(const void* t, const void* a, const void* b) {
    if (!t || !a || !b) return a == b;
    const llgo2_rtype* rt = (const llgo2_rtype*)t;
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
uintptr_t __attribute__((weak)) __llgo2_go_type_hash(const void* t, const void* p, uintptr_t seed) {
    (void)t;
    (void)p;
    return seed;
}

uintptr_t LLGO2_SWIFTCALL __llgo2_map_hasher_fv(void* LLGO2_SWIFTSELF fv, const void* key_ptr, uintptr_t seed) {
    void* key_rt = fv ? ((void* const*)fv)[1] : NULL;
    return __llgo2_go_type_hash(key_rt, key_ptr, seed);
}

