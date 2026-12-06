// Runtime interface assertions, itab cache, and RTTI structural equality.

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
