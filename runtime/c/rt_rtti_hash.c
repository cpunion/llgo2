// Dynamic reflect offset registry, typelinks, and runtime type hash/equality.

// Dynamic reflect offset registry (for reflect.addReflectOff / resolveNameOff / resolveTypeOff).
// Chunked append-only table: writers allocate immutable 4096-entry chunks under mutex
// and publish with release semantics; readers resolve in 3 instructions completely lock-free!
#define LLGO2_REFLECT_OFF_CHUNK_SHIFT 12u
#define LLGO2_REFLECT_OFF_CHUNK_SIZE  (1u << LLGO2_REFLECT_OFF_CHUNK_SHIFT)
#define LLGO2_REFLECT_OFF_MAX_CHUNKS  1024u
static void***         g_reflect_off_chunks = NULL;
static _Atomic int32_t g_reflect_off_len = 0;
#if LLGO2_HAS_OS
static llgo2_fast_mutex g_reflect_off_mu = { 0 };
#endif

static int32_t llgo2_reflect_add_off_locked(void* ptr) {
    int32_t idx = atomic_load_explicit(&g_reflect_off_len, memory_order_relaxed);
    uint32_t ci = (uint32_t)idx >> LLGO2_REFLECT_OFF_CHUNK_SHIFT;
    uint32_t sub = (uint32_t)idx & (LLGO2_REFLECT_OFF_CHUNK_SIZE - 1u);
    if (ci >= LLGO2_REFLECT_OFF_MAX_CHUNKS) {
        return 0;
    }
    void*** chunks = __atomic_load_n(&g_reflect_off_chunks, __ATOMIC_RELAXED);
    if (!chunks) {
        chunks = (void***)calloc(LLGO2_REFLECT_OFF_MAX_CHUNKS, sizeof(void**));
        if (!chunks) {
            return 0;
        }
        __atomic_store_n(&g_reflect_off_chunks, chunks, __ATOMIC_RELEASE);
    }
    void** chunk = chunks[ci];
    if (!chunk) {
        chunk = (void**)calloc(LLGO2_REFLECT_OFF_CHUNK_SIZE, sizeof(void*));
        if (!chunk) {
            return 0;
        }
        __atomic_store_n(&chunks[ci], chunk, __ATOMIC_RELEASE);
    }
    chunk[sub] = ptr;
    atomic_store_explicit(&g_reflect_off_len, idx + 1, memory_order_release);
    return (int32_t)(0x40000000u | (uint32_t)idx);
}

int32_t __llgo2_reflect_add_off(void* ptr) {
#if LLGO2_HAS_OS
    llgo2_fast_lock(&g_reflect_off_mu);
#endif
    int32_t res = llgo2_reflect_add_off_locked(ptr);
#if LLGO2_HAS_OS
    llgo2_fast_unlock(&g_reflect_off_mu);
#endif
    return res;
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

typedef struct {
    const void* base;
    int64_t     n;
    uint8_t     is_rel;
} llgo2_typelink_batch;

static llgo2_typelink_batch g_typelink_batches_inline[512];
static llgo2_typelink_batch* g_typelink_batches = g_typelink_batches_inline;
static int64_t g_typelink_batches_len = 0;
static int64_t g_typelink_batches_cap = 512;
static int64_t g_typelink_batches_total = 0;
static void**  g_typelinks = NULL;
static int64_t g_typelinks_len = 0;
static int64_t g_typelinks_cap = 0;
static uint8_t g_typelinks_dirty = 0;

static llgo2_typelink_batch g_rtti_ptr_batches_inline[512];
static llgo2_typelink_batch* g_rtti_ptr_batches = g_rtti_ptr_batches_inline;
static int64_t g_rtti_ptr_batches_len = 0;
static int64_t g_rtti_ptr_batches_cap = 512;

typedef struct {
    const void* a;
    const void* b;
    int64_t     n;
    uint8_t     kind; // 0=single, 1=batch, 2=batch_rel
} llgo2_rtti_method_batch;

static llgo2_rtti_method_batch g_rtti_method_batches_inline[512];
static llgo2_rtti_method_batch* g_rtti_method_batches = g_rtti_method_batches_inline;
static int64_t g_rtti_method_batches_len = 0;
static int64_t g_rtti_method_batches_cap = 512;

LLGO2_RT_DEF _Atomic uint8_t g_rtti_lazy_dirty = 0;
#if LLGO2_HAS_OS
static llgo2_fast_mutex g_rtti_lazy_mu = { 0 };
#endif

static void llgo2_typelinks_record_batch_ex(const void* base, int64_t n, uint8_t is_rel) {
    if (!base || n <= 0) return;
    if (g_typelink_batches_len >= g_typelink_batches_cap) {
        int64_t nc = g_typelink_batches_cap * 2;
        llgo2_typelink_batch* np = (llgo2_typelink_batch*)malloc(
            (size_t)nc * sizeof(llgo2_typelink_batch));
        if (!np) return;
        memcpy(np, g_typelink_batches, (size_t)g_typelink_batches_len * sizeof(llgo2_typelink_batch));
        if (g_typelink_batches != g_typelink_batches_inline) {
            free(g_typelink_batches);
        }
        g_typelink_batches = np;
        g_typelink_batches_cap = nc;
    }
    g_typelink_batches[g_typelink_batches_len].base = base;
    g_typelink_batches[g_typelink_batches_len].n = n;
    g_typelink_batches[g_typelink_batches_len].is_rel = is_rel;
    g_typelink_batches_len++;
    g_typelink_batches_total += n;
    g_typelinks_dirty = 1;
}

static void llgo2_rtti_record_ptr_batch(const void* base, int64_t n, uint8_t is_rel) {
    if (!base || n <= 0) return;
    if (g_rtti_ptr_batches_len >= g_rtti_ptr_batches_cap) {
        int64_t nc = g_rtti_ptr_batches_cap * 2;
        llgo2_typelink_batch* np = (llgo2_typelink_batch*)malloc(
            (size_t)nc * sizeof(llgo2_typelink_batch));
        if (!np) return;
        memcpy(np, g_rtti_ptr_batches, (size_t)g_rtti_ptr_batches_len * sizeof(llgo2_typelink_batch));
        if (g_rtti_ptr_batches != g_rtti_ptr_batches_inline) {
            free(g_rtti_ptr_batches);
        }
        g_rtti_ptr_batches = np;
        g_rtti_ptr_batches_cap = nc;
    }
    g_rtti_ptr_batches[g_rtti_ptr_batches_len].base = base;
    g_rtti_ptr_batches[g_rtti_ptr_batches_len].n = n;
    g_rtti_ptr_batches[g_rtti_ptr_batches_len].is_rel = is_rel;
    g_rtti_ptr_batches_len++;
    atomic_store_explicit(&g_rtti_lazy_dirty, 1u, memory_order_release);
}

static void llgo2_typelinks_record_batch(void* const* rts, int64_t n) {
    llgo2_typelinks_record_batch_ex((const void*)rts, n, 0);
}

static void llgo2_typelinks_materialize(void) {
    if (!g_typelinks_dirty) return;
    g_typelinks_dirty = 0;
    int64_t est = g_typelinks_len + g_typelink_batches_total;
    if (est <= 0) return;
    size_t hcap = 64u;
    while (hcap < (size_t)est * 2u) hcap <<= 1;
    void** htab = (void**)calloc(hcap, sizeof(void*));
    if (!htab) return;
    size_t hmask = hcap - 1u;
    if (g_typelinks_cap < est) {
        void** np = (void**)realloc(g_typelinks, (size_t)est * sizeof(void*));
        if (!np) { free(htab); return; }
        g_typelinks = np;
        g_typelinks_cap = est;
    }
    // Seed hash set with any existing materialized entries.
    for (int64_t i = 0; i < g_typelinks_len; i++) {
        uintptr_t p = (uintptr_t)g_typelinks[i];
        size_t s = ((p >> 4) ^ (p >> 17)) & hmask;
        while (htab[s] != NULL && htab[s] != g_typelinks[i]) s = (s + 1u) & hmask;
        htab[s] = g_typelinks[i];
    }
    for (int64_t b = 0; b < g_typelink_batches_len; b++) {
        const void* base = g_typelink_batches[b].base;
        int64_t n = g_typelink_batches[b].n;
        uint8_t is_rel = g_typelink_batches[b].is_rel;
        for (int64_t i = 0; i < n; i++) {
            void* rt = is_rel
                ? llgo2_rel_ptr(base, ((const int32_t*)base)[i])
                : ((void* const*)base)[i];
            if (!rt) continue;
            uintptr_t p = (uintptr_t)rt;
            size_t s = ((p >> 4) ^ (p >> 17)) & hmask;
            while (htab[s] != NULL) {
                if (htab[s] == rt) goto next_rt;
                s = (s + 1u) & hmask;
            }
            htab[s] = rt;
            g_typelinks[g_typelinks_len++] = rt;
        next_rt:;
        }
    }
    g_typelink_batches_len = 0;
    g_typelink_batches_total = 0;
    free(htab);
}

static void llgo2_typelinks_add(void* rt) {
    if (!rt) return;
    if (g_typelinks_dirty) llgo2_typelinks_materialize();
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
    llgo2_ensure_rtti_materialized();
    if (g_typelinks_dirty) llgo2_typelinks_materialize();
    return g_typelinks_len;
}

void* __llgo2_typelinks_get(int64_t idx) {
    llgo2_ensure_rtti_materialized();
    if (g_typelinks_dirty) llgo2_typelinks_materialize();
    if (idx < 0 || idx >= g_typelinks_len || !g_typelinks) return NULL;
    return g_typelinks[idx];
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_typelinks_add_batch(void* const* rts, int64_t n) {
    llgo2_typelinks_record_batch(rts, n);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_typelinks_add_batch_rel(const int32_t* offs, int64_t n) {
    llgo2_typelinks_record_batch_ex((const void*)offs, n, 1);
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

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_ptr_batch(void* const* pairs, int64_t n) {
    llgo2_rtti_record_ptr_batch((const void*)pairs, n, 0);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_type_off_batch(void* const* pairs, int64_t n) {
    if (!pairs || n <= 0) return;
#if LLGO2_HAS_OS
    llgo2_fast_lock(&g_reflect_off_mu);
#endif
    for (int64_t i = 0; i < n; i++) {
        int32_t* slot = (int32_t*)pairs[i * 2];
        void* target_rt = pairs[i * 2 + 1];
        if (!slot || !target_rt) continue;
        int32_t cur = *slot;
        if (cur == 0 || cur == 0x7FFFFFFF) {
            *slot = llgo2_reflect_add_off_locked(target_rt);
        }
    }
#if LLGO2_HAS_OS
    llgo2_fast_unlock(&g_reflect_off_mu);
#endif
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_ptr_batch_rel(const int32_t* offs, int64_t n) {
    llgo2_rtti_record_ptr_batch((const void*)offs, n, 1);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_type_off_batch_rel(const int32_t* offs, int64_t n) {
    if (!offs || n <= 0) return;
#if LLGO2_HAS_OS
    llgo2_fast_lock(&g_reflect_off_mu);
#endif
    for (int64_t i = 0; i < n; i++) {
        int32_t* slot = (int32_t*)llgo2_rel_ptr(offs, offs[i * 2]);
        void* target_rt = llgo2_rel_ptr(offs, offs[i * 2 + 1]);
        if (!slot || !target_rt) continue;
        int32_t cur = *slot;
        if (cur == 0 || cur == 0x7FFFFFFF) {
            *slot = llgo2_reflect_add_off_locked(target_rt);
        }
    }
#if LLGO2_HAS_OS
    llgo2_fast_unlock(&g_reflect_off_mu);
#endif
}

static void llgo2_rtti_record_method_batch(const void* a, const void* b, int64_t n, uint8_t kind) {
    if (!a || !b || n == 0) return;
    if (g_rtti_method_batches_len >= g_rtti_method_batches_cap) {
        int64_t nc = g_rtti_method_batches_cap * 2;
        llgo2_rtti_method_batch* np = (llgo2_rtti_method_batch*)malloc(
            (size_t)nc * sizeof(llgo2_rtti_method_batch));
        if (!np) return;
        memcpy(np, g_rtti_method_batches, (size_t)g_rtti_method_batches_len * sizeof(llgo2_rtti_method_batch));
        if (g_rtti_method_batches != g_rtti_method_batches_inline) {
            free(g_rtti_method_batches);
        }
        g_rtti_method_batches = np;
        g_rtti_method_batches_cap = nc;
    }
    g_rtti_method_batches[g_rtti_method_batches_len].a = a;
    g_rtti_method_batches[g_rtti_method_batches_len].b = b;
    g_rtti_method_batches[g_rtti_method_batches_len].n = n;
    g_rtti_method_batches[g_rtti_method_batches_len].kind = kind;
    g_rtti_method_batches_len++;
    atomic_store_explicit(&g_rtti_lazy_dirty, 1u, memory_order_release);
}

static LLGO2_COLD_SIZE void llgo2_rtype_apply_methods(void* rt_ptr, const void* methods, int64_t num_methods) {
    int64_t n_abs = llgo2_rmethod_count(num_methods);
    if (!rt_ptr || !methods || n_abs <= 0) return;
    llgo2_rtype_meta* m = ((llgo2_rtype_meta*)rt_ptr) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return;
    if (n_abs > llgo2_rmethod_count(m->num_methods)) {
        m->methods = (const llgo2_rmethod*)methods;
        m->num_methods = num_methods;
    }
    llgo2_rtype* rt = (llgo2_rtype*)rt_ptr;
    llgo2_abi_uncommon* ut = rtype_get_uncommon(rt);
    if (!ut || ut->mcount == 0 || ut->moff == 0) return;
    llgo2_abi_method* ams = (llgo2_abi_method*)((uint8_t*)ut + ut->moff);
    for (uint16_t i = 0; i < ut->mcount; i++) {
        if (ams[i].ifn != 0 && ams[i].tfn != 0) continue;
        const uint8_t* np = (const uint8_t*)__llgo2_reflect_resolve_off(rt, ams[i].name);
        size_t mlen = 0;
        const char* mname = rtype_decode_abi_name(np, &mlen);
        if (!mname || mlen == 0) continue;
        for (int64_t step = 0; step < n_abs; step++) {
            int64_t j = ((int64_t)i + step) % n_abs;
            const char* rm_name = NULL;
            int64_t rm_len = 0;
            void* rm_fn = NULL;
            void* rm_tfn = NULL;
            llgo2_rmethod_get(methods, num_methods, j, &rm_name, &rm_len, &rm_fn, &rm_tfn);
            if (!rm_name || rm_len <= 0) continue;
            size_t base_len = (size_t)rm_len;
            for (size_t k = 0; k < base_len; k++) {
                if (rm_name[k] == '(') { base_len = k; break; }
            }
            const char* cmp_ptr = rm_name;
            size_t cmp_len = base_len;
            if (cmp_len != mlen || memcmp(cmp_ptr, mname, mlen) != 0) {
                const char* last_dot = NULL;
                for (size_t k = 0; k < base_len; k++) {
                    if (rm_name[k] == '.') last_dot = rm_name + k;
                }
                if (!last_dot) continue;
                cmp_ptr = last_dot + 1;
                cmp_len = base_len - (size_t)(cmp_ptr - rm_name);
                if (cmp_len != mlen || memcmp(cmp_ptr, mname, mlen) != 0) continue;
            }
            if (ams[i].ifn == 0 && rm_fn) {
                intptr_t d = (const char*)rm_fn - (const char*)rt;
                ams[i].ifn = (d != 0 && d > -0x40000000L && d < 0x40000000L)
                    ? (int32_t)d : __llgo2_reflect_add_off(rm_fn);
            }
            void* tfn_ptr = rm_tfn ? rm_tfn : rm_fn;
            if (ams[i].tfn == 0 && tfn_ptr) {
                intptr_t d = (const char*)tfn_ptr - (const char*)rt;
                ams[i].tfn = (d != 0 && d > -0x40000000L && d < 0x40000000L)
                    ? (int32_t)d : __llgo2_reflect_add_off(tfn_ptr);
            }
            break;
        }
    }
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_methods(void* rt_ptr, const void* methods, int64_t num_methods) {
    llgo2_rtti_record_method_batch(rt_ptr, methods, num_methods, 0);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_methods_batch(const void* const* pairs, const uint16_t* counts, int64_t n) {
    if (n > 0) llgo2_rtti_record_method_batch((const void*)pairs, (const void*)counts, n, 1);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtype_set_methods_batch_rel(const int32_t* offs, const uint16_t* counts, int64_t n) {
    if (n > 0) llgo2_rtti_record_method_batch((const void*)offs, (const void*)counts, n, 2);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE
void __llgo2_rtti_materialize(void) {
    if (atomic_load_explicit(&g_rtti_lazy_dirty, memory_order_acquire) == 0u) return;
#if LLGO2_HAS_OS
    llgo2_fast_lock(&g_rtti_lazy_mu);
#endif
    if (atomic_load_explicit(&g_rtti_lazy_dirty, memory_order_relaxed) != 0u) {
        for (int64_t b = 0; b < g_rtti_ptr_batches_len; b++) {
            const void* base = g_rtti_ptr_batches[b].base;
            int64_t n = g_rtti_ptr_batches[b].n;
            uint8_t is_rel = g_rtti_ptr_batches[b].is_rel;
            if (is_rel) {
                const int32_t* offs = (const int32_t*)base;
                for (int64_t i = 0; i < n; i++) {
                    void* elem_rt = llgo2_rel_ptr(offs, offs[i * 2]);
                    void* ptr_rt = llgo2_rel_ptr(offs, offs[i * 2 + 1]);
                    if (!elem_rt || !ptr_rt) continue;
                    llgo2_rtype* rt = (llgo2_rtype*)elem_rt;
                    if (rt->ptr_to_this == 0) {
                        intptr_t delta = (const char*)ptr_rt - (const char*)elem_rt;
                        if (delta != 0 && delta > -0x40000000L && delta < 0x40000000L) {
                            rt->ptr_to_this = (int32_t)delta;
                        } else {
                            rt->ptr_to_this = __llgo2_reflect_add_off(ptr_rt);
                        }
                    }
                }
            } else {
                void* const* pairs = (void* const*)base;
#if LLGO2_HAS_OS
                llgo2_fast_lock(&g_reflect_off_mu);
#endif
                for (int64_t i = 0; i < n; i++) {
                    void* elem_rt = pairs[i * 2];
                    void* ptr_rt = pairs[i * 2 + 1];
                    if (!elem_rt || !ptr_rt) continue;
                    llgo2_rtype* rt = (llgo2_rtype*)elem_rt;
                    if (rt->ptr_to_this == 0) {
                        rt->ptr_to_this = llgo2_reflect_add_off_locked(ptr_rt);
                    }
                }
#if LLGO2_HAS_OS
                llgo2_fast_unlock(&g_reflect_off_mu);
#endif
            }
            llgo2_typelinks_record_batch_ex(base, n * 2, is_rel);
        }
        g_rtti_ptr_batches_len = 0;
        for (int64_t b = 0; b < g_rtti_method_batches_len; b++) {
            const void* a = g_rtti_method_batches[b].a;
            const void* aux = g_rtti_method_batches[b].b;
            int64_t n = g_rtti_method_batches[b].n;
            uint8_t kind = g_rtti_method_batches[b].kind;
            if (kind == 0) {
                llgo2_rtype_apply_methods((void*)a, aux, n);
            } else if (kind == 1) {
                const void* const* pairs = (const void* const*)a;
                const uint16_t* counts = (const uint16_t*)aux;
                for (int64_t i = 0; i < n; i++) {
                    llgo2_rtype_apply_methods((void*)pairs[2 * i], pairs[2 * i + 1], (int64_t)counts[i]);
                }
            } else if (kind == 2) {
                const int32_t* offs = (const int32_t*)a;
                const uint16_t* counts = (const uint16_t*)aux;
                for (int64_t i = 0; i < n; i++) {
                    void* rt = llgo2_rel_ptr(offs, offs[2 * i]);
                    const void* ms = llgo2_rel_ptr(offs, offs[2 * i + 1]);
                    llgo2_rtype_apply_methods(rt, ms, -(int64_t)counts[i]);
                }
            }
        }
        g_rtti_method_batches_len = 0;
        atomic_store_explicit(&g_rtti_lazy_dirty, 0u, memory_order_release);
    }
#if LLGO2_HAS_OS
    llgo2_fast_unlock(&g_rtti_lazy_mu);
#endif
}

void* __llgo2_reflect_resolve_off(void* base, int32_t off) {
    if (off == 0) return NULL;
    if (off == 0x7FFFFFFF) return (void*)&g_llgo2_stub_func_rtype;
    if (off > 0 && ((uint32_t)off & 0x40000000u) != 0) {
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
    if (!base) return NULL;
    return (void*)((char*)base + (intptr_t)off);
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

