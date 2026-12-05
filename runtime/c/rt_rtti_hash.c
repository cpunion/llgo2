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

uintptr_t __llgo2_type_hash(const void* t_ptr, const void* p, uintptr_t seed) {
    const llgo2_rtype* rt = (const llgo2_rtype*)t_ptr;
    if (!rt || !p) return seed;
    uint8_t k = rt->kind & 0x1Fu;
    if (k == 20) { // Go abi.Interface (any or non-empty interface)
        const llgo2_iface* iv = (const llgo2_iface*)p;
        if (!iv->vtable) return seed ^ 0x9e3779b97f4a7c15ULL;
        const llgo2_rtype* dyn = (const llgo2_rtype*)iv->vtable;
        // For non-empty interfaces, iv->vtable is an abi.ITab ([Inter, Type, Hash, Fun...]).
        // On 64-bit, offset 20..23 is zero padding so align==0 && (kind&0x1f)==0.
        if ((dyn->kind & 0x1Fu) == 0 && dyn->align == 0) {
            const llgo2_rtype* maybe = ((const llgo2_rtype* const*)iv->vtable)[1];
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
    static _Atomic uint64_t g_nan_hash_ctr = 0x517cc1b727220a95ULL;
    if (k == 13) { // float32
        float f = 0.0f;
        memcpy(&f, p, 4);
        if (f != f) {
            uint64_t c = atomic_fetch_add_explicit(&g_nan_hash_ctr, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
            return (uintptr_t)llgo2_wymix((uint64_t)seed ^ c, 0xe7037ed1a0b428dbULL);
        }
        if (f == 0.0f) f = 0.0f;
        uint32_t bits = 0;
        memcpy(&bits, &f, 4);
        return (uintptr_t)llgo2_wymix((uint64_t)seed ^ (uint64_t)bits, 0xa0761d6478bd642fULL);
    }
    if (k == 14) { // float64
        double d = 0.0;
        memcpy(&d, p, 8);
        if (d != d) {
            uint64_t c = atomic_fetch_add_explicit(&g_nan_hash_ctr, 0x9e3779b97f4a7c15ULL, memory_order_relaxed);
            return (uintptr_t)llgo2_wymix((uint64_t)seed ^ c, 0xe7037ed1a0b428dbULL);
        }
        if (d == 0.0) d = 0.0;
        uint64_t bits = 0;
        memcpy(&bits, &d, 8);
        return (uintptr_t)llgo2_wymix((uint64_t)seed ^ bits, 0xa0761d6478bd642fULL);
    }
    if (k == 15) { // complex64
        float re = 0.0f, im = 0.0f;
        memcpy(&re, p, 4);
        memcpy(&im, (const char*)p + 4, 4);
        uintptr_t h1 = __llgo2_type_hash(&(llgo2_rtype){.size = 4, .kind = 13}, &re, seed);
        return __llgo2_type_hash(&(llgo2_rtype){.size = 4, .kind = 13}, &im, h1);
    }
    if (k == 16) { // complex128
        double re = 0.0, im = 0.0;
        memcpy(&re, p, 8);
        memcpy(&im, (const char*)p + 8, 8);
        uintptr_t h1 = __llgo2_type_hash(&(llgo2_rtype){.size = 8, .kind = 14}, &re, seed);
        return __llgo2_type_hash(&(llgo2_rtype){.size = 8, .kind = 14}, &im, h1);
    }
    if (k == 17) { // array: { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; }
        typedef struct { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; } llgo2_array_rtype;
        const llgo2_array_rtype* at = (const llgo2_array_rtype*)rt;
        if (at->elem && at->len > 0) {
            uintptr_t h = seed;
            for (uintptr_t i = 0; i < at->len; i++) {
                h = __llgo2_type_hash((void*)at->elem, (const uint8_t*)p + i * (size_t)at->elem->size, h);
            }
            return h;
        }
        return seed;
    }
    if (k == 25) { // struct: { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sfield* fields; int64_t len; int64_t cap; }
        typedef struct { const uint8_t* name; const llgo2_rtype* typ; uintptr_t offset; } llgo2_sfield_abi;
        typedef struct { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sfield_abi* fields; int64_t len; int64_t cap; } llgo2_struct_rtype;
        const llgo2_struct_rtype* st = (const llgo2_struct_rtype*)rt;
        uintptr_t h = seed;
        for (int64_t i = 0; i < st->len; i++) {
            const llgo2_sfield_abi* f = &st->fields[i];
            if (f->name && f->name[1] == 1 && f->name[2] == '_') continue;
            if (f->typ) {
                h = __llgo2_type_hash((void*)f->typ, (const uint8_t*)p + f->offset, h);
            }
        }
        return h;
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

uintptr_t LLGO2_SWIFTCALL __llgo2_map_hasher_fv(void* LLGO2_SWIFTSELF fv, const void* key_ptr, uintptr_t seed) {
    void* key_rt = fv ? ((void* const*)fv)[1] : NULL;
    return __llgo2_type_hash(key_rt, key_ptr, seed);
}

uint64_t __llgo2_iface_key_hash(const void* p) {
    if (!p) return 0;
    const llgo2_iface* iv = (const llgo2_iface*)p;
    if (!iv->vtable) return 0x9e3779b97f4a7c15ULL;
    const llgo2_rtype* dyn = (const llgo2_rtype*)iv->vtable;
    if ((dyn->kind & 0x1Fu) == 0 && dyn->align == 0) {
        const llgo2_rtype* maybe = ((const llgo2_rtype* const*)iv->vtable)[1];
        if (maybe && rtype_get_meta(maybe)) dyn = maybe;
    }
    if (!dyn) return 0x9e3779b97f4a7c15ULL;
    if (!dyn->eq_fv) {
        const llgo2_rtype_meta* m = rtype_get_meta(dyn);
        char msg[256];
        if (m && m->name && m->name_len > 0) {
            snprintf(msg, sizeof(msg), "runtime error: hash of unhashable type %.*s", (int)m->name_len, m->name);
        } else {
            snprintf(msg, sizeof(msg), "runtime error: hash of unhashable type");
        }
        panic_throw_runtime_error(msg);
    }
    uint64_t h = (uint64_t)dyn->hash32 ^ ((uint64_t)dyn->kind << 32) ^ ((uint64_t)dyn->size << 40);
    if ((dyn->tflag & (1u << 5)) != 0) {
        uintptr_t pv = (uintptr_t)iv->data;
        return (uint64_t)__llgo2_type_hash(dyn, &pv, (uintptr_t)h);
    }
    return (uint64_t)__llgo2_type_hash(dyn, iv->data, (uintptr_t)h);
}

bool __llgo2_iface_key_eq(const void* a, const void* b) {
    if (!a || !b) return a == b;
    const llgo2_iface* ia = (const llgo2_iface*)a;
    const llgo2_iface* ib = (const llgo2_iface*)b;
    return __llgo2_iface_eq(ia->vtable, ia->data, ib->vtable, ib->data, 1, 1);
}

