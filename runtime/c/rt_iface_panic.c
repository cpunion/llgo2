// --- Unified RTTI (Go 1.27 internal/abi.*Type + 48-byte llgo2_rtype_meta prefix) ---

#define LLGO2_RTYPE_MAGIC 0x4C4C474F32525459ULL

typedef struct {
    const char* name;
    int64_t     name_len;
    void*       fn;
    void*       tfn;
} llgo2_rmethod;

typedef struct {
    uint64_t             magic;
    int64_t              hash;
    const char*          name;
    int64_t              name_len;
    const llgo2_rmethod* methods;
    int64_t              num_methods;
} llgo2_rtype_meta;

typedef struct llgo2_rtype {
    int64_t  size;        // 0:  abi.Type.Size_
    int64_t  ptrdata;     // 8:  abi.Type.PtrBytes
    uint32_t hash32;      // 16: abi.Type.Hash
    uint8_t  tflag;       // 20: abi.Type.TFlag
    uint8_t  align;       // 21: abi.Type.Align_
    uint8_t  field_align; // 22: abi.Type.FieldAlign_
    uint8_t  kind;        // 23: abi.Type.Kind_ (low 5 bits = Go abi.Kind)
    void*    eq_fv;       // 24: abi.Type.Equal (*funcval, 1 word)
    void*    gcdata;      // 32: abi.Type.GCData
    int32_t  str_off;     // 40: abi.Type.Str
    int32_t  ptr_to_this; // 44: abi.Type.PtrToThis
} llgo2_rtype;

typedef struct {
    int32_t  pkg_path;
    uint16_t mcount;
    uint16_t xcount;
    uint32_t moff;
    uint32_t pad;
} llgo2_abi_uncommon;

typedef struct {
    int32_t name;
    int32_t mtyp;
    int32_t ifn;
    int32_t tfn;
} llgo2_abi_method;

extern int32_t __llgo2_reflect_add_off(void* ptr);
extern void* __llgo2_reflect_resolve_off(void* base, int32_t off);

static inline const llgo2_rtype_meta* rtype_get_meta(const llgo2_rtype* rt) {
    if (!rt) return NULL;
    const llgo2_rtype_meta* m = ((const llgo2_rtype_meta*)rt) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return NULL;
    return m;
}

static inline llgo2_abi_uncommon* rtype_get_uncommon(llgo2_rtype* rt) {
    if (!rt || (rt->tflag & 1u) == 0) return NULL;
    size_t off = 48;
    switch (rt->kind & 0x1Fu) {
        case 17: off = 72; break;  // Array
        case 18: off = 64; break;  // Chan
        case 19: off = 56; break;  // Func
        case 20: off = 80; break;  // Interface
        case 21: off = 136; break; // Map
        case 22: off = 56; break;  // Pointer
        case 23: off = 56; break;  // Slice
        case 25: off = 80; break;  // Struct
        default: off = 48; break;
    }
    return (llgo2_abi_uncommon*)((uint8_t*)rt + off);
}

static const char* rtype_decode_abi_name(const uint8_t* p, size_t* out_len) {
    if (!p) { *out_len = 0; return NULL; }
    size_t n = 0;
    unsigned shift = 0;
    size_t idx = 1;
    while (idx < 10) {
        uint8_t c = p[idx++];
        n |= (size_t)(c & 0x7Fu) << shift;
        if ((c & 0x80u) == 0) break;
        shift += 7;
    }
    *out_len = n;
    return (const char*)(p + idx);
}

void __llgo2_rtype_set_methods(void* rt_ptr, const llgo2_rmethod* methods, int64_t num_methods) {
    if (!rt_ptr || !methods || num_methods <= 0) return;
    llgo2_rtype_meta* m = ((llgo2_rtype_meta*)rt_ptr) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return;
    if (num_methods > m->num_methods) {
        m->methods = methods;
        m->num_methods = num_methods;
    }
    // Populate abi.UncommonType.Methods[i].Ifn and .Tfn so reflect.Type.Method(i).Func
    // and reflect.Value.Method(i).Call invoke the real compiled methods.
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
        for (int64_t j = 0; j < num_methods; j++) {
            const llgo2_rmethod* rm = &methods[j];
            if (!rm->name || rm->name_len <= 0) continue;
            // rm->name is "Name(params)(results)" or "pkg/path.name(params)(results)".
            size_t base_len = (size_t)rm->name_len;
            for (size_t k = 0; k < base_len; k++) {
                if (rm->name[k] == '(') { base_len = k; break; }
            }
            const char* cmp_ptr = rm->name;
            size_t cmp_len = base_len;
            if (cmp_len != mlen || memcmp(cmp_ptr, mname, mlen) != 0) {
                // Also match unqualified suffix after last '.' for unexported methods.
                const char* last_dot = NULL;
                for (size_t k = 0; k < base_len; k++) {
                    if (rm->name[k] == '.') last_dot = rm->name + k;
                }
                if (!last_dot) continue;
                cmp_ptr = last_dot + 1;
                cmp_len = base_len - (size_t)(cmp_ptr - rm->name);
                if (cmp_len != mlen || memcmp(cmp_ptr, mname, mlen) != 0) continue;
            }
            if (ams[i].ifn == 0 && rm->fn) {
                ams[i].ifn = __llgo2_reflect_add_off(rm->fn);
            }
            void* tfn_ptr = rm->tfn ? rm->tfn : rm->fn;
            if (ams[i].tfn == 0 && tfn_ptr) {
                ams[i].tfn = __llgo2_reflect_add_off(tfn_ptr);
            }
            break;
        }
    }
}

void __llgo2_rtype_set_methods_batch(const void* const* pairs, const uint16_t* counts, int64_t n) {
    if (!pairs || !counts || n <= 0) return;
    for (int64_t i = 0; i < n; i++) {
        __llgo2_rtype_set_methods((void*)pairs[2 * i], (const llgo2_rmethod*)pairs[2 * i + 1], (int64_t)counts[i]);
    }
}

typedef struct {
    void* vtable;
    void* data;
} llgo2_iface;

bool LLGO2_SWIFTCALL __llgo2_type_equal_sized_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b) {
    int64_t sz = fv ? ((const int64_t*)fv)[1] : 0;
    if (sz <= 0 || a == b) return true;
    if (!a || !b) return false;
    return memcmp(a, b, (size_t)sz) == 0;
}

bool LLGO2_SWIFTCALL __llgo2_type_equal_str_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b) {
    (void)fv;
    if (a == b) return true;
    if (!a || !b) return false;
    const llgo2_string* sa = (const llgo2_string*)a;
    const llgo2_string* sb = (const llgo2_string*)b;
    if (sa->len != sb->len) return false;
    if (sa->len <= 0) return true;
    return memcmp(sa->data, sb->data, (size_t)sa->len) == 0;
}

bool __llgo2_iface_eq(void* va, void* da, void* vb, void* db, int64_t a_empty, int64_t b_empty) {
    if (!va && !vb) return true;
    if (!va || !vb) return false;
    const llgo2_rtype* ra = a_empty ? (const llgo2_rtype*)va : ((const llgo2_rtype* const*)va)[1];
    const llgo2_rtype* rb = b_empty ? (const llgo2_rtype*)vb : ((const llgo2_rtype* const*)vb)[1];
    // Defensive unwrap ONLY when ra is an abi.ITab passed with a_empty=1 (e.g. generic struct/array eq).
    // In abi.ITab on 64-bit, offset 20..23 is zero padding so align==0 && (kind&0x1f)==0,
    // whereas every valid abi.Type has align>=1 and (kind&0x1f) in 1..26.
    if (ra && (ra->kind & 0x1f) == 0 && ra->align == 0) {
        uintptr_t fw = ((const uintptr_t*)va)[1];
        if (fw >= 0x10000 && (fw & 7) == 0) {
            const llgo2_rtype* maybe = (const llgo2_rtype*)fw;
            if (rtype_get_meta(maybe)) ra = maybe;
        }
    }
    if (rb && (rb->kind & 0x1f) == 0 && rb->align == 0) {
        uintptr_t fw = ((const uintptr_t*)vb)[1];
        if (fw >= 0x10000 && (fw & 7) == 0) {
            const llgo2_rtype* maybe = (const llgo2_rtype*)fw;
            if (rtype_get_meta(maybe)) rb = maybe;
        }
    }
    if (!ra || !rb) return ra == rb;
    if (ra != rb) {
        if (ra->hash32 != rb->hash32 || ra->kind != rb->kind || ra->size != rb->size) {
            return false;
        }
    }
    if (!ra->eq_fv) {
        const llgo2_rtype_meta* m = rtype_get_meta(ra);
        char msg[256];
        if (m && m->name && m->name_len > 0) {
            snprintf(msg, sizeof(msg), "runtime error: comparing uncomparable type %.*s", (int)m->name_len, m->name);
        } else {
            snprintf(msg, sizeof(msg), "runtime error: comparing uncomparable type");
        }
        panic_throw_runtime_error(msg);
    }
    if ((ra->tflag & (1u << 5)) != 0) { // abi.TFlagDirectIface
        return da == db;
    }
    if (da == db) return true;
    if (!da || !db) return false;
    return llgo2_call_eq_fv(ra->eq_fv, da, db);
}

// ADR-08 Trap 4: Hashed (srcRType, dstMethodKeys) -> *vtable itab cache for
// O(1) zero-allocation repeated dynamic interface assertions & conversions.
typedef struct {
    const llgo2_rtype* rt;
    uint64_t           req_hash;
    int64_t            num_req;
    const char**       req_names; // exact static array pointer (or NULL for dynamic)
    void**             vtable;    // cached immutable vtable (NULL = negative cache)
    uint8_t            valid;
} llgo2_itab_entry;

static llgo2_itab_entry* g_itab_cache = NULL;
static size_t            g_itab_cap = 0;
static size_t            g_itab_len = 0;
static llgo2_fast_mutex  g_itab_mu = {0};

static inline uint64_t itab_hash_req(const llgo2_rtype* rt, const char** req_names, const int64_t* req_lens, int64_t num_req) {
    uint64_t h = ((uint64_t)(uintptr_t)rt) * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)num_req * 0xbf58476d1ce4e5b9ULL;
    for (int64_t i = 0; i < num_req; i++) {
        uint64_t mh = 14695981039346656037ULL;
        const unsigned char* p = (const unsigned char*)req_names[i];
        for (int64_t k = 0; k < req_lens[i]; k++) {
            mh ^= p[k];
            mh *= 1099511628211ULL;
        }
        h = (h * 1099511628211ULL) ^ mh;
    }
    h ^= h >> 33;
    return h;
}

static void itab_cache_grow_locked(void) {
    size_t ncap = g_itab_cap == 0 ? 128 : (g_itab_cap * 2);
    llgo2_itab_entry* nt = (llgo2_itab_entry*)calloc(ncap, sizeof(llgo2_itab_entry));
    if (!nt) return;
    size_t mask = ncap - 1;
    for (size_t i = 0; i < g_itab_cap; i++) {
        if (g_itab_cache[i].valid) {
            size_t idx = (size_t)g_itab_cache[i].req_hash & mask;
            while (nt[idx].valid) idx = (idx + 1) & mask;
            nt[idx] = g_itab_cache[i];
        }
    }
    free(g_itab_cache);
    g_itab_cache = nt;
    g_itab_cap = ncap;
}

bool __llgo2_iface_assert(const llgo2_rtype* rt, void* data, const char** req_names, const int64_t* req_lens, int64_t num_req, llgo2_iface* out) {
    if (!rt) return false;
    if (num_req == 0) {
        out->vtable = (void*)rt;
        out->data = data;
        return true;
    }
    const llgo2_rtype_meta* meta = rtype_get_meta(rt);
    if (!meta) return false;

    uint64_t h = itab_hash_req(rt, req_names, req_lens, num_req);

    // Fast path: O(1) lookup in hashed itab cache (zero heap allocations).
    llgo2_fast_lock(&g_itab_mu);
    if (g_itab_cap > 0) {
        size_t mask = g_itab_cap - 1;
        size_t idx = (size_t)h & mask;
        for (size_t probe = 0; probe < g_itab_cap; probe++) {
            llgo2_itab_entry* e = &g_itab_cache[idx];
            if (!e->valid) break;
            if (e->rt == rt && e->req_hash == h && e->num_req == num_req && e->req_names == req_names) {
                void** cached = e->vtable;
                llgo2_fast_unlock(&g_itab_mu);
                if (!cached) return false;
                out->vtable = cached;
                out->data = data;
                return true;
            }
            idx = (idx + 1) & mask;
        }
    }
    llgo2_fast_unlock(&g_itab_mu);

    // Miss: match full canonical method keys (including unexported pkgPath + signature).
    // Layout matches Go internal/abi.ITab: [Inter, Type, Hash, Fun[0], ...].
    void** vt = (void**)calloc((size_t)(num_req + 3), sizeof(void*));
    vt[0] = NULL;
    vt[1] = (void*)rt;
    vt[2] = (void*)(uintptr_t)rt->hash32;
    for (int64_t i = 0; i < num_req; i++) {
        void* found = NULL;
        for (int64_t j = 0; j < meta->num_methods; j++) {
            if (meta->methods[j].name_len == req_lens[i] &&
                memcmp(meta->methods[j].name, req_names[i], (size_t)req_lens[i]) == 0) {
                found = meta->methods[j].fn;
                break;
            }
        }
        if (!found) {
            free(vt);
            return false;
        }
        vt[i + 3] = found;
    }

    // Store immutable vtable in itab cache (permanent for program lifetime).
    llgo2_fast_lock(&g_itab_mu);
    if ((g_itab_len + 1) * 2 >= g_itab_cap) {
        itab_cache_grow_locked();
    }
    if (g_itab_cap > 0) {
        size_t mask = g_itab_cap - 1;
        size_t idx = (size_t)h & mask;
        bool inserted = false;
        for (size_t probe = 0; probe < g_itab_cap; probe++) {
            llgo2_itab_entry* e = &g_itab_cache[idx];
            if (!e->valid) {
                e->rt = rt;
                e->req_hash = h;
                e->num_req = num_req;
                e->req_names = req_names;
                e->vtable = vt;
                e->valid = 1;
                g_itab_len++;
                inserted = true;
                break;
            }
            if (e->rt == rt && e->req_hash == h && e->num_req == num_req && e->req_names == req_names) {
                void** existing = e->vtable;
                llgo2_fast_unlock(&g_itab_mu);
                free(vt);
                out->vtable = existing;
                out->data = data;
                return true;
            }
            idx = (idx + 1) & mask;
        }
        (void)inserted;
    }
    llgo2_fast_unlock(&g_itab_mu);

    out->vtable = vt;
    out->data = data;
    return true;
}

int64_t __llgo2_rtype_kind(void* vtable) {
    if (!vtable) return 0;
    llgo2_rtype* rt = (llgo2_rtype*)vtable;
    return (int64_t)(rt->kind & 0x1Fu);
}

static bool rtype_eq_rec(const llgo2_rtype* a, const llgo2_rtype* b, int depth) {
    if (a == b) return true;
    if (!a || !b || depth > 16) return false;
    uint8_t ka = a->kind & 0x1Fu;
    uint8_t kb = b->kind & 0x1Fu;
    if (ka != kb || a->size != b->size) return false;
    bool aNamed = (a->tflag & (1u << 2)) != 0;
    bool bNamed = (b->tflag & (1u << 2)) != 0;
    if (aNamed != bNamed) return false;
    if (aNamed) {
        if (a == b) return true;
        if (a->hash32 != b->hash32) return false;
        const llgo2_rtype_meta* ma = rtype_get_meta(a);
        const llgo2_rtype_meta* mb = rtype_get_meta(b);
        if (ma && mb) return ma->hash == mb->hash;
        return true;
    }
    switch (ka) {
        case 19: { // abi.Func
            typedef struct { llgo2_rtype base; uint16_t in_count; uint16_t out_count; uint32_t pad; } llgo2_func_rtype;
            const llgo2_func_rtype* fa = (const llgo2_func_rtype*)a;
            const llgo2_func_rtype* fb = (const llgo2_func_rtype*)b;
            if (fa->in_count != fb->in_count || fa->out_count != fb->out_count) return false;
            size_t total = (size_t)fa->in_count + (size_t)(fa->out_count & 0x7FFFu);
            size_t offA = 56 + ((a->tflag & 1u) ? 16 : 0);
            size_t offB = 56 + ((b->tflag & 1u) ? 16 : 0);
            const llgo2_rtype* const* pa = (const llgo2_rtype* const*)((const uint8_t*)a + offA);
            const llgo2_rtype* const* pb = (const llgo2_rtype* const*)((const uint8_t*)b + offB);
            for (size_t i = 0; i < total; i++) {
                if (!rtype_eq_rec(pa[i], pb[i], depth + 1)) return false;
            }
            return true;
        }
        case 22: // abi.Pointer
        case 23: { // abi.Slice
            const llgo2_rtype* ea = *(const llgo2_rtype* const*)((const uint8_t*)a + 48);
            const llgo2_rtype* eb = *(const llgo2_rtype* const*)((const uint8_t*)b + 48);
            return rtype_eq_rec(ea, eb, depth + 1);
        }
        case 17: { // abi.Array
            typedef struct { llgo2_rtype base; const llgo2_rtype* elem; const llgo2_rtype* slice; uintptr_t len; } llgo2_arr_rtype;
            const llgo2_arr_rtype* aa = (const llgo2_arr_rtype*)a;
            const llgo2_arr_rtype* ab = (const llgo2_arr_rtype*)b;
            return aa->len == ab->len && rtype_eq_rec(aa->elem, ab->elem, depth + 1);
        }
        case 18: { // abi.Chan
            typedef struct { llgo2_rtype base; const llgo2_rtype* elem; uintptr_t dir; } llgo2_ch_rtype;
            const llgo2_ch_rtype* ca = (const llgo2_ch_rtype*)a;
            const llgo2_ch_rtype* cb = (const llgo2_ch_rtype*)b;
            return ca->dir == cb->dir && rtype_eq_rec(ca->elem, cb->elem, depth + 1);
        }
        case 21: { // abi.Map
            typedef struct { llgo2_rtype base; const llgo2_rtype* key; const llgo2_rtype* elem; } llgo2_mp_rtype;
            const llgo2_mp_rtype* ma = (const llgo2_mp_rtype*)a;
            const llgo2_mp_rtype* mb = (const llgo2_mp_rtype*)b;
            return rtype_eq_rec(ma->key, mb->key, depth + 1) && rtype_eq_rec(ma->elem, mb->elem, depth + 1);
        }
        case 25: { // abi.Struct
            typedef struct { const uint8_t* name; const llgo2_rtype* typ; uintptr_t offset; } llgo2_sf_abi;
            typedef struct { llgo2_rtype base; const uint8_t* pkg_path; const llgo2_sf_abi* fields; int64_t len; int64_t cap; } llgo2_st_rtype;
            const llgo2_st_rtype* sa = (const llgo2_st_rtype*)a;
            const llgo2_st_rtype* sb = (const llgo2_st_rtype*)b;
            if (sa->len != sb->len) return false;
            size_t ppa_len = 0, ppb_len = 0;
            const char* ppa = rtype_decode_abi_name(sa->pkg_path, &ppa_len);
            const char* ppb = rtype_decode_abi_name(sb->pkg_path, &ppb_len);
            if (ppa_len != ppb_len || (ppa_len > 0 && memcmp(ppa, ppb, ppa_len) != 0)) return false;
            for (int64_t i = 0; i < sa->len; i++) {
                if (sa->fields[i].offset != sb->fields[i].offset) return false;
                uint8_t fa = sa->fields[i].name ? sa->fields[i].name[0] : 0;
                uint8_t fb = sb->fields[i].name ? sb->fields[i].name[0] : 0;
                if ((fa & 0x0Bu) != (fb & 0x0Bu)) return false;
                size_t la = 0, lb = 0;
                const char* na = rtype_decode_abi_name(sa->fields[i].name, &la);
                const char* nb = rtype_decode_abi_name(sb->fields[i].name, &lb);
                if (la != lb || (la > 0 && memcmp(na, nb, la) != 0)) return false;
                if ((fa & 2u) != 0) {
                    // Compare struct field tag bytes encoded right after the field name.
                    const uint8_t* ta_p = (const uint8_t*)(na + la);
                    const uint8_t* tb_p = (const uint8_t*)(nb + lb);
                    size_t tla = 0, tlb = 0;
                    unsigned sh = 0; size_t idx = 0;
                    while (idx < 10) { uint8_t c = ta_p[idx++]; tla |= (size_t)(c & 0x7Fu) << sh; if ((c & 0x80u) == 0) break; sh += 7; }
                    const uint8_t* ta_s = ta_p + idx;
                    sh = 0; idx = 0;
                    while (idx < 10) { uint8_t c = tb_p[idx++]; tlb |= (size_t)(c & 0x7Fu) << sh; if ((c & 0x80u) == 0) break; sh += 7; }
                    const uint8_t* tb_s = tb_p + idx;
                    if (tla != tlb || (tla > 0 && memcmp(ta_s, tb_s, tla) != 0)) return false;
                }
                if (!rtype_eq_rec(sa->fields[i].typ, sb->fields[i].typ, depth + 1)) return false;
            }
            return true;
        }
        default:
            return a->hash32 == b->hash32;
    }
}

bool __llgo2_rtype_eq(const void* a_ptr, const void* b_ptr) {
    return rtype_eq_rec((const llgo2_rtype*)a_ptr, (const llgo2_rtype*)b_ptr, 0);
}

int64_t __llgo2_rtype_size(void* vtable) {
    if (!vtable) return 0;
    llgo2_rtype* rt = (llgo2_rtype*)vtable;
    return rt->size;
}

llgo2_string __llgo2_rtype_name(void* vtable) {
    llgo2_string empty = { "", 0 };
    if (!vtable) return empty;
    const llgo2_rtype_meta* meta = rtype_get_meta((const llgo2_rtype*)vtable);
    if (!meta || !meta->name) return empty;
    llgo2_string out = { meta->name, meta->name_len };
    return out;
}

// --- Real panic / recover unwinding with setjmp/longjmp defer frames ---

typedef struct {
    void* fv;
} llgo2_defer_entry;

typedef struct llgo2_panic_frame {
    struct llgo2_panic_frame* prev;
    llgo2_iface               val;
    llgo2_defer_entry*        defers;
    int64_t                   defers_len;
    int64_t                   defers_cap;
    uint8_t                   panicking;
    uint8_t                   recovered;
    uint8_t                   in_defer_drain;
    uint8_t                   _pad[5];
#if LLGO2_HAS_PTHREAD
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define LLGO2_SETJMP(buf)      _setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  _longjmp((buf), (v))
#else
#define LLGO2_SETJMP(buf)      setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  longjmp((buf), (v))
#endif
#endif

    llgo2_defer_entry         inline_defers[4];
#if LLGO2_HAS_PTHREAD
    jmp_buf                   jbuf;
    jmp_buf                   drain_jbuf;
#endif
} llgo2_panic_frame;

static LLGO2_TLS llgo2_panic_frame* tls_panic_top = NULL;

// Per-coroutine-frame saved defer stacks across stackless coroutine suspension points.
typedef struct {
    void*              coro_frame;
    llgo2_defer_entry* defers;
    int64_t            len;
    int64_t            cap;
} llgo2_coro_defer_slot;

static llgo2_coro_defer_slot* g_coro_defers = NULL;
static size_t                 g_coro_defers_cap = 0;
static size_t                 g_coro_defers_len = 0;
static size_t                 g_coro_defers_used = 0; // live + tombstones
#if LLGO2_HAS_PTHREAD
static llgo2_fast_mutex g_coro_defers_mu = { 0 };
#define CORO_DEFERS_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_coro_defers_mu); } while (0)
#define CORO_DEFERS_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_coro_defers_mu); } while (0)
#else
#define CORO_DEFERS_LOCK()   ((void)0)
#define CORO_DEFERS_UNLOCK() ((void)0)
#endif

static inline size_t coro_frame_hash(void* p) {
    uintptr_t x = (uintptr_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return (size_t)x;
}

static void coro_defers_grow_locked(void) {
    size_t new_cap = g_coro_defers_cap == 0 ? 64
        : (((g_coro_defers_len + 1) * 2 >= g_coro_defers_cap) ? (g_coro_defers_cap * 2) : g_coro_defers_cap);
    llgo2_coro_defer_slot* ns = (llgo2_coro_defer_slot*)calloc(new_cap, sizeof(llgo2_coro_defer_slot));
    if (!ns) {
        fprintf(stderr, "fatal error: out of memory growing coro defer table\n");
        abort();
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < g_coro_defers_cap; i++) {
        void* k = g_coro_defers[i].coro_frame;
        if (k && k != (void*)(uintptr_t)1) {
            size_t idx = coro_frame_hash(k) & mask;
            while (ns[idx].coro_frame != NULL) idx = (idx + 1) & mask;
            ns[idx] = g_coro_defers[i];
        }
    }
    free(g_coro_defers);
    g_coro_defers = ns;
    g_coro_defers_cap = new_cap;
    g_coro_defers_used = g_coro_defers_len;
}

#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH
void* __llgo2_coro_panic_enter(void* raw_frame, void* coro_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
    if (coro_frame) {
        CORO_DEFERS_LOCK();
        if (g_coro_defers_cap > 0 && g_coro_defers_len > 0) {
            size_t mask = g_coro_defers_cap - 1;
            size_t idx = coro_frame_hash(coro_frame) & mask;
            for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
                void* k = g_coro_defers[idx].coro_frame;
                if (k == NULL) break;
                if (k == coro_frame) {
                    f->defers = g_coro_defers[idx].defers;
                    f->defers_len = g_coro_defers[idx].len;
                    f->defers_cap = g_coro_defers[idx].cap;
                    g_coro_defers[idx].coro_frame = (void*)(uintptr_t)1; // tombstone
                    g_coro_defers[idx].defers = NULL;
                    g_coro_defers[idx].len = 0;
                    g_coro_defers[idx].cap = 0;
                    g_coro_defers_len--;
                    break;
                }
                idx = (idx + 1) & mask;
            }
        }
        CORO_DEFERS_UNLOCK();
    }
    f->prev = tls_panic_top;
    tls_panic_top = f;
#if LLGO2_HAS_PTHREAD
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

void __llgo2_coro_panic_suspend(void* raw_frame, void* coro_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
    if (coro_frame && f->defers && f->defers_len > 0) {
        llgo2_defer_entry* saved = f->defers;
        int64_t saved_cap = f->defers_cap;
        if (saved == f->inline_defers) {
            saved = (llgo2_defer_entry*)malloc((size_t)f->defers_len * sizeof(llgo2_defer_entry));
            if (!saved) {
                fprintf(stderr, "fatal error: out of memory saving coro defer stack\n");
                abort();
            }
            memcpy(saved, f->inline_defers, (size_t)f->defers_len * sizeof(llgo2_defer_entry));
            saved_cap = f->defers_len;
        }
        CORO_DEFERS_LOCK();
        if (g_coro_defers_cap == 0 || (g_coro_defers_used + 1) * 2 >= g_coro_defers_cap) {
            coro_defers_grow_locked();
        }
        size_t mask = g_coro_defers_cap - 1;
        size_t idx = coro_frame_hash(coro_frame) & mask;
        size_t first_tomb = (size_t)-1;
        bool placed = false;
        for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
            void* k = g_coro_defers[idx].coro_frame;
            if (k == NULL) {
                size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
                if (g_coro_defers[dst].coro_frame == NULL) g_coro_defers_used++;
                g_coro_defers[dst].coro_frame = coro_frame;
                g_coro_defers[dst].defers = saved;
                g_coro_defers[dst].len = f->defers_len;
                g_coro_defers[dst].cap = saved_cap;
                g_coro_defers_len++;
                placed = true;
                break;
            }
            if (k == coro_frame) {
                g_coro_defers[idx].defers = saved;
                g_coro_defers[idx].len = f->defers_len;
                g_coro_defers[idx].cap = saved_cap;
                placed = true;
                break;
            }
            if (k == (void*)(uintptr_t)1 && first_tomb == (size_t)-1) {
                first_tomb = idx;
            }
            idx = (idx + 1) & mask;
        }
        if (!placed && first_tomb != (size_t)-1) {
            g_coro_defers[first_tomb].coro_frame = coro_frame;
            g_coro_defers[first_tomb].defers = saved;
            g_coro_defers[first_tomb].len = f->defers_len;
            g_coro_defers[first_tomb].cap = saved_cap;
            g_coro_defers_len++;
        }
        CORO_DEFERS_UNLOCK();
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    } else if (f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
}

void* __llgo2_panic_push(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
    f->prev = tls_panic_top;
    tls_panic_top = f;
#if LLGO2_HAS_PTHREAD
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

void __llgo2_defer_push(void* raw_frame, void* fv) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f || !fv) return;
    if (!f->defers) {
        f->defers = f->inline_defers;
        f->defers_cap = 4;
    } else if (f->defers_len >= f->defers_cap) {
        int64_t new_cap = f->defers_cap * 2;
        llgo2_defer_entry* nd = NULL;
        if (f->defers == f->inline_defers) {
            nd = (llgo2_defer_entry*)malloc((size_t)new_cap * sizeof(llgo2_defer_entry));
            if (nd) memcpy(nd, f->inline_defers, (size_t)f->defers_len * sizeof(llgo2_defer_entry));
        } else {
            nd = (llgo2_defer_entry*)realloc(f->defers, (size_t)new_cap * sizeof(llgo2_defer_entry));
        }
        if (!nd) {
            fprintf(stderr, "fatal error: out of memory growing defer stack\n");
            abort();
        }
        f->defers = nd;
        f->defers_cap = new_cap;
    }
    f->defers[f->defers_len].fv = fv;
    f->defers_len++;
}

void __llgo2_defer_drain(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
    while (f->defers_len > 0) {
        llgo2_defer_entry d = f->defers[--f->defers_len];
        if (!d.fv) continue;
        f->in_defer_drain = 1;
#if LLGO2_HAS_PTHREAD
        if (LLGO2_SETJMP(f->drain_jbuf) == 0) {
            llgo2_call_fv0(d.fv);
        }
#else
        llgo2_call_fv0(d.fv);
#endif
        f->in_defer_drain = 0;
    }
    if (f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
}

void __llgo2_panic_pop(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (f && f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
}
#endif // !LLGO2_USE_DWARF_EH

extern int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out);
extern int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out);
static int64_t llgo2_walk_fp_pairs(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi, uintptr_t* pcs, uintptr_t* fps, int64_t cap);

__attribute__((noinline, used))
void __llgo2_gopanic_marker(void) {
    __asm__ volatile("" ::: "memory");
}

static bool llgo2_is_c_bottom_frame_name(const char* s) {
    if (!s || !s[0]) return false;
    if (strcmp(s, "__llgo2_coro_call_resume") == 0 || strcmp(s, "___llgo2_coro_call_resume") == 0) return true;
    if (s[0] == '_') s++;
    return strcmp(s, "worker_exec_coro") == 0 ||
           strcmp(s, "bg_worker_entry") == 0 ||
           strcmp(s, "sched_worker_loop") == 0 ||
           strcmp(s, "sched_pthread_entry") == 0 ||
           strcmp(s, "pthread_start") == 0 ||
           strcmp(s, "_pthread_start") == 0 ||
           strcmp(s, "thread_start") == 0 ||
           strcmp(s, "main") == 0 ||
           strcmp(s, "runtime.main") == 0 ||
           strcmp(s, "runtime.goexit") == 0 ||
           strcmp(s, "start") == 0;
}

static bool llgo2_is_spawn_wrapper_name(const char* s) {
    if (!s || !s[0]) return true;
    if (strncmp(s, "__llgo2_", 8) == 0 || strncmp(s, "___llgo2_", 9) == 0 ||
        strncmp(s, "llgo2_", 6) == 0 || strncmp(s, "_llgo2_", 7) == 0) return true;
    size_t n = strlen(s);
    if (n >= 6 && strcmp(s + n - 6, "$spawn") == 0) return true;
    if (strstr(s, ".go$") != NULL) return true;
    return false;
}

static void llgo2_clean_sym_copy(const char* src, char* dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src || !src[0]) {
        snprintf(dst, cap, "unknown");
        return;
    }
    if (strcmp(src, "__llgo2_gopanic_marker") == 0 || strcmp(src, "___llgo2_gopanic_marker") == 0) {
        snprintf(dst, cap, "runtime.gopanic");
        return;
    }
    size_t n = strlen(src);
    if (n > 6 && strcmp(src + n - 6, "$thunk") == 0) n -= 6;
    else if (n > 7 && strcmp(src + n - 7, "$resume") == 0) n -= 7;
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void llgo2_print_frame_stderr(uintptr_t raw_pc) {
    if (!raw_pc) return;
    uintptr_t call_pc = raw_pc - 1u;
    char raw_name[512];
    char clean_name[512];
    char fbuf[512];
    uintptr_t entry = 0, p_entry = 0;
    int64_t ln = 0;
    int64_t nlen = __llgo2_dladdr_name(call_pc, raw_name, (int64_t)sizeof(raw_name), &entry);
    int64_t flen = __llgo2_pc_file_line(call_pc, fbuf, (int64_t)sizeof(fbuf), &ln, &p_entry);
    if (p_entry != 0) entry = p_entry;
    if (entry != 0 && raw_pc == entry) {
        call_pc = raw_pc;
        flen = __llgo2_pc_file_line(call_pc, fbuf, (int64_t)sizeof(fbuf), &ln, &p_entry);
    }
    llgo2_clean_sym_copy(nlen > 0 ? raw_name : "unknown", clean_name, sizeof(clean_name));
    fprintf(stderr, "%s()\n\t", clean_name);
    if (flen > 0 && ln > 0) {
        fprintf(stderr, "%.*s:%lld", (int)flen, fbuf, (long long)ln);
    } else {
        fprintf(stderr, "<unknown>:0");
    }
    if (entry != 0 && raw_pc >= entry) {
        fprintf(stderr, " +0x%llx", (unsigned long long)(raw_pc - entry));
    }
    fprintf(stderr, "\n");
}

static void llgo2_panic_print_value(void* vtable, void* data) {
    if (!vtable) {
        fprintf(stderr, "panic: nil\n");
        return;
    }
    llgo2_rtype* rt = (llgo2_rtype*)vtable;
    uint8_t k = rt->kind & 0x1Fu;
    const llgo2_rtype_meta* meta = rtype_get_meta(rt);
    if (k == 24 && data) { // string / runtime.errorString
        llgo2_string* s = (llgo2_string*)data;
        fprintf(stderr, "panic: %.*s\n", (int)s->len, s->data ? s->data : "");
        return;
    }
    // Check if type has Error()(string) method (e.g. runtime.errorAddressString / custom error)
    if (meta && meta->methods && meta->num_methods > 0 && data) {
        if (meta->name && meta->name_len == 26 && memcmp(meta->name, "runtime.errorAddressString", 26) == 0) {
            llgo2_string* s = (llgo2_string*)data;
            fprintf(stderr, "panic: %.*s\n", (int)s->len, s->data ? s->data : "");
            return;
        }
    }
    if (meta && meta->name && meta->name_len > 0) {
        if (k == 2 && data) { // int
            fprintf(stderr, "panic: %.*s(%lld)\n", (int)meta->name_len, meta->name, (long long)*(const int64_t*)data);
            return;
        }
        if (k == 3 && data) { // int8
            fprintf(stderr, "panic: %.*s(%d)\n", (int)meta->name_len, meta->name, (int)*(const int8_t*)data);
            return;
        }
        if (k == 4 && data) { // int16
            fprintf(stderr, "panic: %.*s(%d)\n", (int)meta->name_len, meta->name, (int)*(const int16_t*)data);
            return;
        }
        if (k == 5 && data) { // int32
            fprintf(stderr, "panic: %.*s(%d)\n", (int)meta->name_len, meta->name, (int)*(const int32_t*)data);
            return;
        }
        if (k == 6 && data) { // int64
            fprintf(stderr, "panic: %.*s(%lld)\n", (int)meta->name_len, meta->name, (long long)*(const int64_t*)data);
            return;
        }
        if (k == 9 && data) { // uint16
            fprintf(stderr, "panic: %.*s(%u)\n", (int)meta->name_len, meta->name, (unsigned)*(const uint16_t*)data);
            return;
        }
        fprintf(stderr, "panic: (%.*s)\n", (int)meta->name_len, meta->name);
        return;
    }
    fprintf(stderr, "panic: uncaught runtime panic\n");
}

static void llgo2_panic_abort_ex(void* vtable, void* data, const uintptr_t* snap_pcs, int64_t snap_len) {
    llgo2_panic_print_value(vtable, data);
    uint64_t gid = 1, cgid = 0;
    uintptr_t cpcs[3] = {0, 0, 0};
    __llgo2_cur_goroutine_info(&gid, &cgid, cpcs);
    fprintf(stderr, "\ngoroutine %llu [running]:\n", (unsigned long long)gid);
    uintptr_t fallback_pcs[256];
    const uintptr_t* pcs = snap_pcs;
    int64_t n = snap_len;
    if (!pcs || n <= 0) {
#if (defined(__APPLE__) || defined(__linux__)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
        uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t shi = llgo2_current_stack_top();
        if (shi <= fp || (shi - fp) > (64u * 1024u * 1024u)) shi = 0;
        n = llgo2_walk_fp_pairs(fp, fp, shi, fallback_pcs, NULL, 256);
        pcs = fallback_pcs;
#else
        n = 0;
#endif
    }
    // Trim C runtime entry frames at the bottom.
    while (n > 0) {
        char nbuf[128];
        uintptr_t ent = 0;
        int64_t nl = __llgo2_dladdr_name(pcs[n - 1] - 1u, nbuf, (int64_t)sizeof(nbuf), &ent);
        if (nl > 0 && llgo2_is_c_bottom_frame_name(nbuf)) {
            n--;
            continue;
        }
        break;
    }
    if (n <= 100) {
        for (int64_t i = 0; i < n; i++) {
            llgo2_print_frame_stderr(pcs[i]);
        }
    } else {
        for (int64_t i = 0; i < 50; i++) {
            llgo2_print_frame_stderr(pcs[i]);
        }
        fprintf(stderr, "...%lld frames elided...\n", (long long)(n - 100));
        for (int64_t i = n - 50; i < n; i++) {
            llgo2_print_frame_stderr(pcs[i]);
        }
    }
    if (cgid != 0) {
        uintptr_t cpc = 0;
        char cnbuf[512];
        for (int k = 0; k < 3; k++) {
            if (!cpcs[k]) break;
            uintptr_t ent = 0;
            int64_t nl = __llgo2_dladdr_name(cpcs[k] - 1u, cnbuf, (int64_t)sizeof(cnbuf), &ent);
            if (nl > 0 && !llgo2_is_spawn_wrapper_name(cnbuf)) {
                cpc = cpcs[k];
                break;
            }
        }
        if (cpc) {
            char clean[512], fbuf[512];
            uintptr_t ent = 0, pent = 0;
            int64_t ln = 0;
            int64_t nl = __llgo2_dladdr_name(cpc - 1u, cnbuf, (int64_t)sizeof(cnbuf), &ent);
            int64_t fl = __llgo2_pc_file_line(cpc - 1u, fbuf, (int64_t)sizeof(fbuf), &ln, &pent);
            if (pent) ent = pent;
            llgo2_clean_sym_copy(nl > 0 ? cnbuf : "unknown", clean, sizeof(clean));
            fprintf(stderr, "created by %s in goroutine %llu\n\t", clean, (unsigned long long)cgid);
            if (fl > 0 && ln > 0) fprintf(stderr, "%.*s:%lld", (int)fl, fbuf, (long long)ln);
            else fprintf(stderr, "<unknown>:0");
            if (ent && cpc >= ent) fprintf(stderr, " +0x%llx", (unsigned long long)(cpc - ent));
            fprintf(stderr, "\n");
        }
    }
    fflush(stderr);
    _exit(2);
}

static void llgo2_panic_abort(void* vtable, void* data) {
    llgo2_panic_abort_ex(vtable, data, NULL, 0);
}

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH

// --- ADR-02: Zero-Cost Native Itanium DWARF EH (invoke/landingpad, zero setjmp!) ---

#define LLGO2_EH_CLASS 0x4C4C474F32474F00ULL // "LLGO2GO\0"

typedef struct {
    struct _Unwind_Exception ue;
    llgo2_iface              val;
    int                      recovered;
    int                      is_goexit;
    int                      is_fault;
    uintptr_t*               snap_pcs;
    uintptr_t*               snap_fps;
    int64_t                  snap_len;
} llgo2_eh_exception;

typedef struct llgo2_eh_catch_slot {
    struct llgo2_eh_catch_slot* prev;
    llgo2_eh_exception*         ex;
    int64_t                     active;
    void*                       defer_fp;
} llgo2_eh_catch_slot;

typedef struct {
    llgo2_defer_entry* defers;
    int64_t            len;
    int64_t            cap;
    llgo2_defer_entry  inline_defers[4];
} llgo2_dyn_defer_list;

static LLGO2_TLS llgo2_eh_catch_slot* tls_eh_catch_top = NULL;

static void llgo2_eh_free_ex(llgo2_eh_exception* ex) {
    if (!ex) return;
    free(ex->snap_pcs);
    free(ex->snap_fps);
    free(ex);
}

static void llgo2_eh_cleanup(_Unwind_Reason_Code reason, struct _Unwind_Exception* ue) {
    (void)reason;
    llgo2_eh_free_ex((llgo2_eh_exception*)ue);
}

static bool llgo2_is_panic_helper_pc(uintptr_t raw_pc) {
    if (!raw_pc) return true;
    char nbuf[128];
    uintptr_t ent = 0;
    int64_t nl = __llgo2_dladdr_name(raw_pc - 1u, nbuf, (int64_t)sizeof(nbuf), &ent);
    if (nl <= 0) return false;
    const char* s = nbuf;
    if (strncmp(s, "__llgo2_", 8) == 0 || strncmp(s, "___llgo2_", 9) == 0) return true;
    if (strncmp(s, "llgo2_", 6) == 0 || strncmp(s, "_llgo2_", 7) == 0) return true;
    if (strncmp(s, "panic_throw_", 12) == 0 || strncmp(s, "_panic_throw_", 13) == 0) return true;
    return false;
}

__attribute__((noinline))
static void llgo2_capture_panic_snap(llgo2_eh_exception* ex) {
    if (!ex) return;
#if (defined(__APPLE__) || defined(__linux__)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t shi = llgo2_current_stack_top();
    if (shi <= fp || (shi - fp) > (64u * 1024u * 1024u)) shi = 0;
    int64_t cap = 512;
    uintptr_t stack_pcs[512];
    uintptr_t stack_fps[512];
    uintptr_t* pcs = stack_pcs;
    uintptr_t* fps = stack_fps;
    int64_t n = llgo2_walk_fp_pairs(fp, fp, shi, pcs, fps, cap);
    if (n == cap) {
        cap = 8192;
        pcs = (uintptr_t*)malloc((size_t)cap * sizeof(uintptr_t));
        fps = (uintptr_t*)malloc((size_t)cap * sizeof(uintptr_t));
        if (pcs && fps) {
            n = llgo2_walk_fp_pairs(fp, fp, shi, pcs, fps, cap);
        } else {
            free(pcs);
            free(fps);
            pcs = stack_pcs;
            fps = stack_fps;
            n = 512;
        }
    }
    int64_t skip = 0;
    while (skip < n && skip < 16 && llgo2_is_panic_helper_pc(pcs[skip])) {
        skip++;
    }
    int64_t keep = n - skip;
    if (keep > 0) {
        ex->snap_pcs = (uintptr_t*)malloc((size_t)keep * sizeof(uintptr_t));
        ex->snap_fps = (uintptr_t*)malloc((size_t)keep * sizeof(uintptr_t));
        if (ex->snap_pcs && ex->snap_fps) {
            memcpy(ex->snap_pcs, pcs + skip, (size_t)keep * sizeof(uintptr_t));
            memcpy(ex->snap_fps, fps + skip, (size_t)keep * sizeof(uintptr_t));
            ex->snap_len = keep;
        } else {
            free(ex->snap_pcs);
            free(ex->snap_fps);
            ex->snap_pcs = NULL;
            ex->snap_fps = NULL;
            ex->snap_len = 0;
        }
    }
    if (pcs != stack_pcs) {
        free(pcs);
        free(fps);
    }
#endif
}

static bool llgo2_try_inherit_repanic_snap(llgo2_eh_exception* ex, void* vtable, void* data) {
    if (!ex) return false;
    for (llgo2_eh_catch_slot* s = tls_eh_catch_top; s != NULL; s = s->prev) {
        if (!s->active || !s->ex) continue;
        llgo2_eh_exception* prev = s->ex;
        if (prev->recovered && !prev->is_goexit &&
            prev->val.vtable == vtable && prev->val.data == data &&
            prev->snap_pcs != NULL && prev->snap_len > 0) {
            int64_t keep = prev->snap_len;
            ex->snap_pcs = (uintptr_t*)malloc((size_t)keep * sizeof(uintptr_t));
            ex->snap_fps = (uintptr_t*)malloc((size_t)keep * sizeof(uintptr_t));
            if (ex->snap_pcs && ex->snap_fps) {
                memcpy(ex->snap_pcs, prev->snap_pcs, (size_t)keep * sizeof(uintptr_t));
                memcpy(ex->snap_fps, prev->snap_fps, (size_t)keep * sizeof(uintptr_t));
                ex->snap_len = keep;
                return true;
            }
            free(ex->snap_pcs);
            free(ex->snap_fps);
            ex->snap_pcs = NULL;
            ex->snap_fps = NULL;
            return false;
        }
    }
    return false;
}

static uintptr_t eh_read_uleb128(const uint8_t** pp) {
    const uint8_t* p = *pp;
    uintptr_t res = 0;
    unsigned shift = 0;
    for (;;) {
        uint8_t b = *p++;
        res |= (uintptr_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    *pp = p;
    return res;
}

static intptr_t eh_read_sleb128(const uint8_t** pp) {
    const uint8_t* p = *pp;
    intptr_t res = 0;
    unsigned shift = 0;
    uint8_t b;
    for (;;) {
        b = *p++;
        res |= (intptr_t)(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) break;
    }
    if (shift < sizeof(intptr_t) * 8 && (b & 0x40u)) {
        res |= -(intptr_t)((uintptr_t)1 << shift);
    }
    *pp = p;
    return res;
}

static uintptr_t eh_read_encoded(const uint8_t** pp, uint8_t enc) {
    if (enc == 0xFFu) return 0; // DW_EH_PE_omit
    const uint8_t* base = *pp;
    uintptr_t val = 0;
    switch (enc & 0x0Fu) {
        case 0x00u: { uintptr_t v; memcpy(&v, *pp, sizeof(v)); *pp += sizeof(v); val = v; break; }
        case 0x01u: val = eh_read_uleb128(pp); break;
        case 0x02u: { uint16_t v; memcpy(&v, *pp, 2); *pp += 2; val = v; break; }
        case 0x03u: { uint32_t v; memcpy(&v, *pp, 4); *pp += 4; val = v; break; }
        case 0x04u: { uint64_t v; memcpy(&v, *pp, 8); *pp += 8; val = (uintptr_t)v; break; }
        case 0x09u: val = (uintptr_t)eh_read_sleb128(pp); break;
        case 0x0Au: { int16_t v; memcpy(&v, *pp, 2); *pp += 2; val = (uintptr_t)(intptr_t)v; break; }
        case 0x0Bu: { int32_t v; memcpy(&v, *pp, 4); *pp += 4; val = (uintptr_t)(intptr_t)v; break; }
        case 0x0Cu: { int64_t v; memcpy(&v, *pp, 8); *pp += 8; val = (uintptr_t)v; break; }
        default: return 0;
    }
    if (val != 0) {
        if ((enc & 0x70u) == 0x10u) { // DW_EH_PE_pcrel
            val += (uintptr_t)base;
        }
        if ((enc & 0x80u) != 0) { // DW_EH_PE_indirect
            val = *(const uintptr_t*)val;
        }
    }
    return val;
}

_Unwind_Reason_Code __llgo2_eh_personality(
    int version,
    _Unwind_Action actions,
    uint64_t ex_class,
    struct _Unwind_Exception* ue,
    struct _Unwind_Context* ctx) {
    (void)ex_class;
    if (version != 1) return _URC_FATAL_PHASE1_ERROR;

    const uint8_t* lsda = (const uint8_t*)_Unwind_GetLanguageSpecificData(ctx);
    if (!lsda) return _URC_CONTINUE_UNWIND;

    uintptr_t func_start = _Unwind_GetRegionStart(ctx);
    uintptr_t ip = _Unwind_GetIP(ctx) - 1;

    const uint8_t* p = lsda;
    uint8_t lp_start_enc = *p++;
    uintptr_t lp_start = (lp_start_enc != 0xFFu) ? eh_read_encoded(&p, lp_start_enc) : func_start;

    uint8_t ttype_enc = *p++;
    if (ttype_enc != 0xFFu) {
        (void)eh_read_uleb128(&p); // skip ttype base offset (Go landingpads are catch-all)
    }

    uint8_t cs_enc = *p++;
    uintptr_t cs_len_total = eh_read_uleb128(&p);
    const uint8_t* cs_end = p + cs_len_total;

    const uint8_t* cs_begin = p;
    uintptr_t first_catch_lp = 0;
    while (p < cs_end) {
        uintptr_t cs_start = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_len   = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_lp    = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_act   = eh_read_uleb128(&p);
        if (first_catch_lp == 0 && cs_lp != 0 && cs_act != 0) {
            first_catch_lp = cs_lp;
        }
        if (ip >= func_start + cs_start && ip < func_start + cs_start + cs_len) {
            if (cs_lp == 0) {
                continue;
            }
            if ((actions & _UA_SEARCH_PHASE) != 0) {
                return (cs_act != 0) ? _URC_HANDLER_FOUND : _URC_CONTINUE_UNWIND;
            }
            if ((actions & _UA_CLEANUP_PHASE) != 0) {
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(0), (uintptr_t)ue);
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(1), 1);
                _Unwind_SetIP(ctx, lp_start + cs_lp);
                return _URC_INSTALL_CONTEXT;
            }
            return _URC_CONTINUE_UNWIND;
        }
    }
    (void)cs_begin;
    // Hardware fault recovery (debug.SetPanicOnFault): synchronous load/store
    // instructions are not LLVM `invoke` call-sites, so route them to this
    // function's catch-all defer landingpad if ip lies inside the function body.
    if (first_catch_lp != 0 && ue && ue->exception_class == LLGO2_EH_CLASS) {
        llgo2_eh_exception* ex = (llgo2_eh_exception*)ue;
        if (ex->is_fault && ip >= func_start) {
            if ((actions & _UA_SEARCH_PHASE) != 0) {
                return _URC_HANDLER_FOUND;
            }
            if ((actions & _UA_CLEANUP_PHASE) != 0) {
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(0), (uintptr_t)ue);
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(1), 1);
                _Unwind_SetIP(ctx, lp_start + first_catch_lp);
                return _URC_INSTALL_CONTEXT;
            }
        }
    }
    return _URC_CONTINUE_UNWIND;
}

extern void __llgo2_coro_unwind_sync_below(void* fp);

void __llgo2_eh_enter_lpad(void* raw_slot, void* raw_ue, void* defer_fp) {
    __llgo2_coro_unwind_sync_below(defer_fp);
    llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)raw_slot;
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ue;
    if (!s) return;
    if (!s->active) {
        s->prev = tls_eh_catch_top;
        tls_eh_catch_top = s;
        s->active = 1;
    } else if (s->ex && s->ex != ex) {
        llgo2_eh_free_ex(s->ex);
    }
    if (ex) {
        ex->is_fault = 0;
    }
    s->ex = ex;
    s->defer_fp = defer_fp;
}

static bool llgo2_is_transparent_wrapper_pc(void* pc) {
#if defined(__APPLE__) || defined(__linux__)
    if (!pc) return false;
    Dl_info info;
    if (!dladdr(pc, &info) || !info.dli_sname) return false;
    const char* name = info.dli_sname;
    if (strstr(name, ".defer$") != NULL) return true;
    if (strcmp(name, "__llgo2_coro_call_resume") == 0 || strcmp(name, "___llgo2_coro_call_resume") == 0 ||
        strcmp(name, "__llgo2_coro_run_sync") == 0 || strcmp(name, "___llgo2_coro_run_sync") == 0 ||
        strcmp(name, "reflect.makeFuncStub") == 0 || strcmp(name, "reflect.methodValueCall") == 0 ||
        strcmp(name, "__llgo2_dispatch_makefunc") == 0 || strcmp(name, "___llgo2_dispatch_makefunc") == 0 ||
        strcmp(name, "reflect.llgo2CallReflectEntry") == 0 || strcmp(name, "reflect.llgo2CallMethodEntry") == 0 ||
        strcmp(name, "reflect.callReflect") == 0 || strcmp(name, "reflect.callMethod") == 0 ||
        strcmp(name, "reflect.Value.Call") == 0 || strcmp(name, "reflect.Value.CallSlice") == 0 ||
        strcmp(name, "reflect.Value.call") == 0 || strcmp(name, "runtime.reflectcall") == 0 ||
        strcmp(name, "__llgo2_reflectcall") == 0 || strcmp(name, "___llgo2_reflectcall") == 0 ||
        strcmp(name, "__llgo2_reflectcall_arm64") == 0 || strcmp(name, "___llgo2_reflectcall_arm64") == 0 ||
        strcmp(name, "__llgo2_reflectcall_amd64") == 0 || strcmp(name, "___llgo2_reflectcall_amd64") == 0) return true;
    size_t n = strlen(name);
    if (n >= 6 && strcmp(name + n - 6, "$thunk") == 0) return true;
    if (n >= 6 && strcmp(name + n - 6, "$bound") == 0) return true;
    if (n >= 6 && strcmp(name + n - 6, "$iface") == 0) return true;
    if (n >= 4 && strcmp(name + n - 4, "$tfn") == 0) return true;
    return false;
#else
    (void)pc;
    return false;
#endif
}

static bool llgo2_is_coro_sync_trampoline(void* child_ret_pc, void* parent_ret_pc) {
#if defined(__APPLE__) || defined(__linux__)
    if (!child_ret_pc || !parent_ret_pc) return false;
    Dl_info ci, pi;
    if (!dladdr(child_ret_pc, &ci) || !ci.dli_sname) return false;
    if (!dladdr(parent_ret_pc, &pi) || !pi.dli_sname) return false;
    const char* cname = ci.dli_sname;
    const char* pname = pi.dli_sname;
    size_t cn = strlen(cname);
    size_t pn = strlen(pname);
    // Synchronous coroutine call: `foo` calls `foo$resume` directly.
    if (cn > 7 && strcmp(cname + cn - 7, "$resume") == 0 && pn == cn - 7 && memcmp(cname, pname, pn) == 0) {
        return true;
    }
    return false;
#else
    (void)child_ret_pc;
    (void)parent_ret_pc;
    return false;
#endif
}

static void llgo2_goexit_main_park(llgo2_eh_exception* ex) {
    llgo2_eh_free_ex(ex);
#if LLGO2_HAS_PTHREAD
    // Go spec: calling runtime.Goexit on main/init goroutine lets other
    // goroutines keep running until one calls os.Exit or all finish (deadlock).
    while (atomic_load_explicit(&g_total_coros, memory_order_acquire) > 0 &&
           !atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
        usleep(1000);
    }
    fprintf(stderr, "fatal error: no goroutines (main called runtime.Goexit) - deadlock!\n");
    _exit(2);
#else
    exit(0);
#endif
}

void __llgo2_eh_end_catch(void* raw_slot) {
    llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)raw_slot;
    if (!s || !s->active) return;
    if (tls_eh_catch_top == s) {
        tls_eh_catch_top = s->prev;
    } else {
        llgo2_eh_catch_slot** cur = &tls_eh_catch_top;
        while (*cur && *cur != s) cur = &(*cur)->prev;
        if (*cur == s) *cur = s->prev;
    }
    s->active = 0;
    llgo2_eh_exception* ex = s->ex;
    s->ex = NULL;
    if (!ex) return;
    if (ex->recovered) {
        llgo2_eh_free_ex(ex);
        return;
    }
    // Unrecovered panic or Goexit: continue unwinding to the enclosing Go defer frame.
    _Unwind_RaiseException(&ex->ue);
    if (ex->is_goexit) {
        llgo2_goexit_main_park(ex);
    }
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_eh_defer_push(void* raw_list, void* fv) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl || !fv) return;
    if (!dl->defers) {
        dl->defers = dl->inline_defers;
        dl->cap = 4;
    } else if (dl->len >= dl->cap) {
        int64_t new_cap = dl->cap * 2;
        int64_t byte_sz = new_cap * (int64_t)sizeof(llgo2_defer_entry);
        llgo2_defer_entry* nd = (llgo2_defer_entry*)__llgo2_alloc_gc(byte_sz, byte_sz, ~0ULL);
        if (!nd) {
            fprintf(stderr, "fatal error: out of memory growing defer list\n");
            abort();
        }
        memcpy(nd, dl->defers, (size_t)dl->len * sizeof(llgo2_defer_entry));
        dl->defers = nd;
        dl->cap = new_cap;
    }
    dl->defers[dl->len++].fv = fv;
}

void* __llgo2_eh_defer_pop(void* raw_list) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl || dl->len <= 0) {
        if (dl && dl->defers && dl->defers != dl->inline_defers) {
            dl->defers = NULL;
            dl->cap = 0;
        }
        return NULL;
    }
    void* fv = dl->defers[--dl->len].fv;
    if (dl->len == 0 && dl->defers != dl->inline_defers) {
        dl->defers = NULL;
        dl->cap = 0;
    }
    return fv;
}

void __llgo2_eh_coro_defer_push(void* coro_frame, void* fv) {
    if (!coro_frame || !fv) return;
    CORO_DEFERS_LOCK();
    if ((g_coro_defers_used + 1) * 2 >= g_coro_defers_cap) {
        coro_defers_grow_locked();
    }
    size_t mask = g_coro_defers_cap - 1;
    size_t idx = coro_frame_hash(coro_frame) & mask;
    size_t first_tomb = (size_t)-1;
    llgo2_coro_defer_slot* slot = NULL;
    for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
        void* k = g_coro_defers[idx].coro_frame;
        if (k == coro_frame) {
            slot = &g_coro_defers[idx];
            break;
        }
        if (k == NULL) {
            size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
            if (g_coro_defers[dst].coro_frame == NULL) g_coro_defers_used++;
            g_coro_defers[dst].coro_frame = coro_frame;
            g_coro_defers[dst].defers = NULL;
            g_coro_defers[dst].len = 0;
            g_coro_defers[dst].cap = 0;
            g_coro_defers_len++;
            slot = &g_coro_defers[dst];
            break;
        }
        if (k == (void*)(uintptr_t)1 && first_tomb == (size_t)-1) {
            first_tomb = idx;
        }
        idx = (idx + 1) & mask;
    }
    if (slot) {
        if (slot->len >= slot->cap) {
            int64_t ncap = slot->cap > 0 ? slot->cap * 2 : 4;
            llgo2_defer_entry* nd = (llgo2_defer_entry*)realloc(slot->defers, (size_t)ncap * sizeof(llgo2_defer_entry));
            if (!nd) {
                CORO_DEFERS_UNLOCK();
                fprintf(stderr, "fatal error: out of memory growing coro defer stack\n");
                abort();
            }
            slot->defers = nd;
            slot->cap = ncap;
        }
        slot->defers[slot->len++].fv = fv;
    }
    CORO_DEFERS_UNLOCK();
}

void __llgo2_eh_foreign_defer_push(void* raw_target, void* fv) {
    if (!raw_target || !fv) return;
    uintptr_t p = (uintptr_t)raw_target;
    if (p & 1) {
        __llgo2_eh_coro_defer_push((void*)(p & ~(uintptr_t)1), fv);
    } else {
        __llgo2_eh_defer_push(raw_target, fv);
    }
}

void* __llgo2_eh_coro_defer_pop(void* coro_frame) {
    if (!coro_frame) return NULL;
    void* fv = NULL;
    CORO_DEFERS_LOCK();
    if (g_coro_defers_cap > 0 && g_coro_defers_len > 0) {
        size_t mask = g_coro_defers_cap - 1;
        size_t idx = coro_frame_hash(coro_frame) & mask;
        for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
            void* k = g_coro_defers[idx].coro_frame;
            if (k == NULL) break;
            if (k == coro_frame) {
                if (g_coro_defers[idx].len > 0) {
                    fv = g_coro_defers[idx].defers[--g_coro_defers[idx].len].fv;
                }
                if (g_coro_defers[idx].len == 0) {
                    free(g_coro_defers[idx].defers);
                    g_coro_defers[idx].defers = NULL;
                    g_coro_defers[idx].cap = 0;
                    g_coro_defers[idx].coro_frame = (void*)(uintptr_t)1;
                    g_coro_defers_len--;
                }
                break;
            }
            idx = (idx + 1) & mask;
        }
    }
    CORO_DEFERS_UNLOCK();
    return fv;
}

void __llgo2_coro_defers_gc_mark(void* wl_ptr, void (*mark_fn)(void*, void*)) {
    if (!g_coro_defers || g_coro_defers_cap == 0 || g_coro_defers_len == 0) return;
    for (size_t i = 0; i < g_coro_defers_cap; i++) {
        void* k = g_coro_defers[i].coro_frame;
        if (k && k != (void*)(uintptr_t)1 && g_coro_defers[i].defers) {
            for (int64_t j = 0; j < g_coro_defers[i].len; j++) {
                if (g_coro_defers[i].defers[j].fv) {
                    mark_fn(wl_ptr, g_coro_defers[i].defers[j].fv);
                }
            }
        }
    }
}

void __llgo2_panic_throw(void* vtable, void* data) {
#ifdef __APPLE__
    if (getenv("LLGO2_TRACE_PANIC")) {
        void* frames[32];
        int nf = backtrace(frames, 32);
        backtrace_symbols_fd(frames, nf, 2);
    }
#endif
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) llgo2_panic_abort(vtable, data);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = vtable;
    ex->val.data = data;
    ex->recovered = 0;
    if (!llgo2_try_inherit_repanic_snap(ex, vtable, data)) {
        llgo2_capture_panic_snap(ex);
    }
    _Unwind_RaiseException(&ex->ue);
    llgo2_panic_abort_ex(vtable, data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_goexit(void) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) abort();
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->is_goexit = 1;
    _Unwind_RaiseException(&ex->ue);
    llgo2_goexit_main_park(ex);
}

void __llgo2_eh_coro_handle_exit(void* raw_ue) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ue;
    if (!ex) return;
    if (ex->is_goexit) {
        llgo2_eh_free_ex(ex);
        return;
    }
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_panic_finish(void* raw_frame) {
    __llgo2_eh_end_catch(raw_frame);
}

static llgo2_string llgo2_c_rterr_Error(void* data) {
    if (!data) {
        llgo2_string empty = {NULL, 0};
        return empty;
    }
    return *(const llgo2_string*)data;
}

static void llgo2_c_rterr_RuntimeError(void* data) {
    (void)data;
}

static void panic_throw_c_runtime_error(const char* msg) {
    static const llgo2_rmethod err_methods[2] = {
        {"Error()(string)", 15, (void*)llgo2_c_rterr_Error, (void*)llgo2_c_rterr_Error},
        {"RuntimeError()()", 16, (void*)llgo2_c_rterr_RuntimeError, (void*)llgo2_c_rterr_RuntimeError},
    };
    static const struct {
        llgo2_rtype_meta meta;
        llgo2_rtype      rt;
    } err_rtype = {
        {LLGO2_RTYPE_MAGIC, 0x5254455252ULL, "runtime.errorString", 19, err_methods, 2},
        {16, 8, 0x52544552u, 4, 8, 8, 24, NULL, NULL, 0, 0},
    };
    llgo2_string* s = (llgo2_string*)__llgo2_alloc_gc(sizeof(llgo2_string), 8, 1);
    size_t n = msg ? strlen(msg) : 0;
    char* copy = (char*)__llgo2_alloc_gc((int64_t)n + 1, 0, 0);
    if (n > 0) memcpy(copy, msg, n);
    copy[n] = '\0';
    s->data = copy;
    s->len = (int64_t)n;
    __llgo2_panic_throw((void*)&err_rtype.rt, s);
}

void __llgo2_panic_wrap(void) {
#if defined(__APPLE__) || defined(__linux__)
    void* ret = __builtin_return_address(0);
    if (ret) {
        Dl_info info;
        if (dladdr((const char*)ret - 1, &info) && info.dli_sname) {
            const char* name = info.dli_sname;
            size_t n = strlen(name);
            if (n > 6 && strcmp(name + n - 6, "$iface") == 0) {
                size_t full_len = n - 6;
                size_t last_dot = full_len;
                for (size_t i = full_len; i > 0; i--) {
                    if (name[i - 1] == '.') {
                        last_dot = i - 1;
                        break;
                    }
                }
                const char* short_typ = name;
                size_t short_len = full_len;
                if (last_dot < full_len) {
                    size_t prev_dot = 0;
                    bool found_prev = false;
                    for (size_t i = last_dot; i > 0; i--) {
                        if (name[i - 1] == '.') {
                            prev_dot = i - 1;
                            found_prev = true;
                            break;
                        }
                    }
                    if (found_prev) {
                        short_typ = name + prev_dot + 1;
                        short_len = last_dot - (prev_dot + 1);
                    } else {
                        short_typ = name;
                        short_len = last_dot;
                    }
                }
                char buf[512];
                snprintf(buf, sizeof(buf), "value method %.*s called using nil *%.*s pointer",
                         (int)full_len, name, (int)short_len, short_typ);
                panic_throw_c_runtime_error(buf);
            }
        }
    }
#endif
    panic_throw_c_runtime_error("value method called using nil pointer");
}

typedef struct {
    llgo2_string msg;
    uintptr_t    addr;
} llgo2_c_addr_err;

static llgo2_string llgo2_c_addrrterr_Error(void* data) {
    if (!data) {
        llgo2_string empty = {NULL, 0};
        return empty;
    }
    return ((const llgo2_c_addr_err*)data)->msg;
}

static uintptr_t llgo2_c_addrrterr_Addr(void* data) {
    return data ? ((const llgo2_c_addr_err*)data)->addr : 0;
}

__attribute__((noinline))
void __llgo2_panic_fault(uintptr_t fault_addr) {
    static const llgo2_rmethod err_methods[3] = {
        {"Addr()(uintptr)", 15, (void*)llgo2_c_addrrterr_Addr, (void*)llgo2_c_addrrterr_Addr},
        {"Error()(string)", 15, (void*)llgo2_c_addrrterr_Error, (void*)llgo2_c_addrrterr_Error},
        {"RuntimeError()()", 16, (void*)llgo2_c_rterr_RuntimeError, (void*)llgo2_c_rterr_RuntimeError},
    };
    static const struct {
        llgo2_rtype_meta meta;
        llgo2_rtype      rt;
    } addr_err_rtype = {
        {LLGO2_RTYPE_MAGIC, 0x525441455252ULL, "runtime.errorAddressString", 26, err_methods, 3},
        {24, 8, 0x52544145u, 4, 8, 8, 25, NULL, NULL, 0, 0},
    };
    char buf[128];
    if (fault_addr < 0x1000u) {
        snprintf(buf, sizeof(buf), "runtime error: invalid memory address or nil pointer dereference");
    } else {
        snprintf(buf, sizeof(buf), "runtime error: invalid memory address or nil pointer dereference (fault 0x%llx)",
                 (unsigned long long)fault_addr);
    }
    llgo2_c_addr_err* ae = (llgo2_c_addr_err*)__llgo2_alloc_gc(sizeof(llgo2_c_addr_err), 8, 1);
    size_t n = strlen(buf);
    char* copy = (char*)__llgo2_alloc_gc((int64_t)n + 1, 0, 0);
    memcpy(copy, buf, n + 1);
    ae->msg.data = copy;
    ae->msg.len = (int64_t)n;
    ae->addr = fault_addr;
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) llgo2_panic_abort((void*)&addr_err_rtype.rt, ae);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = (void*)&addr_err_rtype.rt;
    ex->val.data = ae;
    ex->recovered = 0;
    ex->is_fault = 1;
    llgo2_capture_panic_snap(ex);
    _Unwind_RaiseException(&ex->ue);
    llgo2_panic_abort_ex((void*)&addr_err_rtype.rt, ae, ex->snap_pcs, ex->snap_len);
}

void __llgo2_panic_shift(void) {
    panic_throw_c_runtime_error("runtime error: negative shift amount");
}

static const char* rtype_pkg_path(const llgo2_rtype* rt, size_t* out_len) {
    *out_len = 0;
    if (!rt) return NULL;
    if ((rt->kind & 0x1Fu) == 25) {
        const uint8_t* pp = *(const uint8_t* const*)((const uint8_t*)rt + 48);
        return rtype_decode_abi_name(pp, out_len);
    }
    llgo2_abi_uncommon* ut = rtype_get_uncommon((llgo2_rtype*)rt);
    if (ut && ut->pkg_path != 0) {
        const uint8_t* pp = (const uint8_t*)__llgo2_reflect_resolve_off((void*)rt, ut->pkg_path);
        return rtype_decode_abi_name(pp, out_len);
    }
    return NULL;
}

void __llgo2_panic_type_assert(const char* iface_name, const void* actual_rt_raw, const char* target_name,
                               const char** req_names, const int64_t* req_lens, int64_t num_req,
                               const void* target_rt_raw) {
    const llgo2_rtype* rt = (const llgo2_rtype*)actual_rt_raw;
    const char* iname = (iface_name && iface_name[0]) ? iface_name : "interface {}";
    const char* tname = (target_name && target_name[0]) ? target_name : "interface {}";
    char buf[512];
    if (!rt) {
        snprintf(buf, sizeof(buf), "interface conversion: %s is nil, not %s", iname, tname);
        panic_throw_c_runtime_error(buf);
    }
    const llgo2_rtype_meta* meta = rtype_get_meta(rt);
    const char* aname = (meta && meta->name && meta->name_len > 0) ? meta->name : "unknown";
    if (num_req > 0 && req_names && req_lens) {
        const char* missing = NULL;
        int64_t missing_len = 0;
        for (int64_t i = 0; i < num_req; i++) {
            bool found = false;
            if (meta) {
                for (int64_t j = 0; j < meta->num_methods; j++) {
                    if (meta->methods[j].name_len == req_lens[i] &&
                        memcmp(meta->methods[j].name, req_names[i], (size_t)req_lens[i]) == 0) {
                        found = true;
                        break;
                    }
                }
            }
            if (!found) {
                missing = req_names[i];
                missing_len = req_lens[i];
                break;
            }
        }
        char mshort[128] = "method";
        if (missing && missing_len > 0) {
            int64_t cut = missing_len;
            for (int64_t k = 0; k < missing_len; k++) {
                if (missing[k] == '(') { cut = k; break; }
            }
            int64_t start = 0;
            for (int64_t k = 0; k < cut; k++) {
                if (missing[k] == '.') start = k + 1;
            }
            int64_t mlen = cut - start;
            if (mlen > (int64_t)sizeof(mshort) - 1) mlen = (int64_t)sizeof(mshort) - 1;
            if (mlen > 0) {
                memcpy(mshort, missing + start, (size_t)mlen);
                mshort[mlen] = '\0';
            }
        }
        snprintf(buf, sizeof(buf), "interface conversion: %s is not %s: missing method %s", aname, tname, mshort);
        panic_throw_c_runtime_error(buf);
    }
    if (strcmp(aname, tname) == 0) {
        size_t aplen = 0, tplen = 0;
        const char* ap = rtype_pkg_path(rt, &aplen);
        const char* tp = rtype_pkg_path((const llgo2_rtype*)target_rt_raw, &tplen);
        const char* why = (target_rt_raw != NULL &&
            (aplen != tplen || (aplen > 0 && (!ap || !tp || memcmp(ap, tp, aplen) != 0))))
            ? "types from different packages"
            : "types from different scopes";
        snprintf(buf, sizeof(buf), "interface conversion: %s is %s, not %s (%s)", iname, aname, tname, why);
        panic_throw_c_runtime_error(buf);
    }
    snprintf(buf, sizeof(buf), "interface conversion: %s is %s, not %s", iname, aname, tname);
    panic_throw_c_runtime_error(buf);
}

void __llgo2_recover(llgo2_iface* out, void* caller_fp) {
    out->vtable = NULL;
    out->data = NULL;
    llgo2_eh_catch_slot* s = tls_eh_catch_top;
    // Skip already-recovered catch slots so sequential panics inside deferred calls
    // expose the enclosing unrecovered panic (Go test/recover1.go test6) while
    // never looking past an active unrecovered inner panic (test7).
    while (s && (!s->ex || s->ex->recovered)) {
        s = s->prev;
    }
    if (s && s->ex && !s->ex->recovered && !s->ex->is_goexit) {
        if (s->defer_fp != NULL) {
            if (!caller_fp) return;
            // Walk past compiler-generated transparent forwarding wrappers
            // (.defer$, $thunk, $bound, $iface, and synchronous coroutine trampolines)
            // to check direct-defer caller identity.
            void* fp = caller_fp;
            void* self_pc = __builtin_return_address(0);
            bool matched = false;
            for (int depth = 0; depth < 256 && fp != NULL; depth++) {
                void* parent_fp = ((void**)fp)[0];
                if (parent_fp == s->defer_fp) {
                    matched = true;
                    break;
                }
                void* ret_pc = ((void**)fp)[1];
                bool transparent = llgo2_is_transparent_wrapper_pc(ret_pc);
                if (!transparent && depth <= 1 && llgo2_is_coro_sync_trampoline(self_pc, ret_pc)) {
                    transparent = true;
                }
                if (!transparent) {
                    break;
                }
                if (parent_fp <= fp) break;
                fp = parent_fp;
            }
            if (!matched) return;
        }
        s->ex->recovered = 1;
        *out = s->ex->val;
    }
}

void __llgo2_recover_deferred(llgo2_iface* out, void* defer_rec_fp) {
    out->vtable = NULL;
    out->data = NULL;
    if (!defer_rec_fp) return;
    // defer_rec$N runs as a deferred call of enclosing func F. Its parent FP is F's FP;
    // `defer recover()` inside F can recover an outer panic ONLY if F itself is running
    // as a direct deferred call of the panicking frame (Go test/recover1.go test5/test6).
    void* enclosing_fp = ((void**)defer_rec_fp)[0];
    if (!enclosing_fp) return;
    __llgo2_recover(out, enclosing_fp);
}

#else // Fallback setjmp/longjmp unwinding (Wasm / Windows / non-DWARF targets)

void __llgo2_goexit(void) {
    panic_throw_cstr("runtime.Goexit");
}

void __llgo2_eh_coro_handle_exit(void* raw_ue) {
    (void)raw_ue;
}

void __llgo2_panic_throw(void* vtable, void* data) {
    while (tls_panic_top && tls_panic_top->panicking && !tls_panic_top->in_defer_drain) {
        tls_panic_top = tls_panic_top->prev;
    }
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->in_defer_drain) {
        f->val.vtable = vtable;
        f->val.data = data;
        f->panicking = 1;
        f->recovered = 0;
#if LLGO2_HAS_PTHREAD
        LLGO2_LONGJMP(f->drain_jbuf, 1);
#else
        fprintf(stderr, "panic: uncaught runtime panic in defer\n");
        abort();
#endif
    }
    if (!f) {
        llgo2_panic_abort(vtable, data);
    }
    f->val.vtable = vtable;
    f->val.data = data;
    f->panicking = 1;
    f->recovered = 0;
#if LLGO2_HAS_PTHREAD
    LLGO2_LONGJMP(f->jbuf, 1);
#else
    fprintf(stderr, "panic: uncaught runtime panic\n");
    abort();
#endif
}

void __llgo2_panic_finish(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    bool rethrow = (f->panicking && !f->recovered);
    llgo2_iface v = f->val;
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
    if (rethrow) {
        __llgo2_panic_throw(v.vtable, v.data);
    }
}

void __llgo2_recover(llgo2_iface* out, void* caller_fp) {
    (void)caller_fp;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->panicking && !f->recovered) {
        f->recovered = 1;
        *out = f->val;
    }
}

void __llgo2_recover_deferred(llgo2_iface* out, void* defer_rec_fp) {
    (void)defer_rec_fp;
    out->vtable = NULL;
    out->data = NULL;
}

#endif

