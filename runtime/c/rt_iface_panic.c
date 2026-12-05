// --- Unified RTTI (Go 1.27 internal/abi.*Type + 48-byte llgo2_rtype_meta prefix) ---

#define LLGO2_RTYPE_MAGIC 0x4C4C474F32525459ULL

typedef struct {
    const char* name;
    int64_t     name_len;
    void*       fn;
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
    void*    eq_fn;       // 24: abi.Type.Equal.code
    void*    eq_env;      // 32: abi.Type.Equal.env
    void*    gcdata;      // 40: abi.Type.GCData
    int32_t  str_off;     // 48: abi.Type.Str
    int32_t  ptr_to_this; // 52: abi.Type.PtrToThis
} llgo2_rtype;

static inline const llgo2_rtype_meta* rtype_get_meta(const llgo2_rtype* rt) {
    if (!rt) return NULL;
    const llgo2_rtype_meta* m = ((const llgo2_rtype_meta*)rt) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return NULL;
    return m;
}

void __llgo2_rtype_set_methods(void* rt_ptr, const llgo2_rmethod* methods, int64_t num_methods) {
    if (!rt_ptr || !methods || num_methods <= 0) return;
    llgo2_rtype_meta* m = ((llgo2_rtype_meta*)rt_ptr) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return;
    if (num_methods > m->num_methods) {
        m->methods = methods;
        m->num_methods = num_methods;
    }
}

typedef struct {
    void* vtable;
    void* data;
} llgo2_iface;

bool __llgo2_type_equal_sized(void* env_size, const void* a, const void* b) {
    int64_t sz = (int64_t)(intptr_t)env_size;
    if (sz <= 0 || a == b) return true;
    if (!a || !b) return false;
    return memcmp(a, b, (size_t)sz) == 0;
}

bool __llgo2_type_equal_str(void* env, const void* a, const void* b) {
    (void)env;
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
    const llgo2_rtype* ra = a_empty ? (const llgo2_rtype*)va : *(const llgo2_rtype* const*)va;
    const llgo2_rtype* rb = b_empty ? (const llgo2_rtype*)vb : *(const llgo2_rtype* const*)vb;
    // Defensive unwrap in case an empty interface still holds a non-empty vtable pointer.
    if (ra && !rtype_get_meta(ra)) {
        const llgo2_rtype* maybe = *(const llgo2_rtype* const*)va;
        if (maybe && rtype_get_meta(maybe)) ra = maybe;
    }
    if (rb && !rtype_get_meta(rb)) {
        const llgo2_rtype* maybe = *(const llgo2_rtype* const*)vb;
        if (maybe && rtype_get_meta(maybe)) rb = maybe;
    }
    if (!ra || !rb) return ra == rb;
    if (ra != rb) {
        if (ra->hash32 != rb->hash32 || ra->kind != rb->kind || ra->size != rb->size) {
            return false;
        }
    }
    if ((ra->tflag & (1u << 5)) != 0) { // abi.TFlagDirectIface
        return da == db;
    }
    if (da == db) return true;
    if (!da || !db) return false;
    if (ra->eq_fn) {
        typedef bool (*eq_fn_t)(void*, const void*, const void*);
        return ((eq_fn_t)ra->eq_fn)(ra->eq_env, da, db);
    }
    return false;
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
    void** vt = (void**)calloc((size_t)(num_req + 1), sizeof(void*));
    vt[0] = (void*)rt;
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
        vt[i + 1] = found;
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
    void* code;
    void* env;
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
static pthread_mutex_t g_coro_defers_mu = PTHREAD_MUTEX_INITIALIZER;
#define CORO_DEFERS_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) pthread_mutex_lock(&g_coro_defers_mu); } while (0)
#define CORO_DEFERS_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) pthread_mutex_unlock(&g_coro_defers_mu); } while (0)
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

void __llgo2_defer_push(void* raw_frame, void* code, void* env) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f || !code) return;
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
    f->defers[f->defers_len].code = code;
    f->defers[f->defers_len].env = env;
    f->defers_len++;
}

void __llgo2_defer_drain(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
    while (f->defers_len > 0) {
        llgo2_defer_entry d = f->defers[--f->defers_len];
        if (!d.code) continue;
        f->in_defer_drain = 1;
#if LLGO2_HAS_PTHREAD
        if (LLGO2_SETJMP(f->drain_jbuf) == 0) {
            typedef void (*defer_fn_t)(void*);
            ((defer_fn_t)d.code)(d.env);
        }
#else
        typedef void (*defer_fn_t)(void*);
        ((defer_fn_t)d.code)(d.env);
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

void __llgo2_panic_throw(void* vtable, void* data) {
#ifdef __APPLE__
    if (getenv("LLGO2_TRACE_PANIC")) {
        void* frames[32];
        int nf = backtrace(frames, 32);
        backtrace_symbols_fd(frames, nf, 2);
    }
#endif
    // Skip past frames that are already unwinding (a defer outside drain_jbuf
    // called panic(r)), but STOP at any frame currently inside __llgo2_defer_drain
    // so remaining defers in that frame still execute!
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
        if (vtable && data) {
#ifdef __APPLE__
            if (getenv("LLGO2_TRACE_PANIC")) {
                void* frames[32];
                int nf = backtrace(frames, 32);
                backtrace_symbols_fd(frames, nf, 2);
            }
#endif
            llgo2_rtype* rt = (llgo2_rtype*)vtable;
            if ((rt->kind & 0x1Fu) == 24) { // Go abi.String
                llgo2_string* s = (llgo2_string*)data;
                fprintf(stderr, "panic: %.*s\n", (int)s->len, s->data ? s->data : "");
                abort();
            } else {
                const llgo2_rtype_meta* meta = rtype_get_meta(rt);
                if (meta && meta->name) {
                    fprintf(stderr, "panic: (%.*s)\n", (int)meta->name_len, meta->name);
                    abort();
                }
            }
        }
        fprintf(stderr, "panic: uncaught runtime panic\n");
        abort();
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

void __llgo2_recover(llgo2_iface* out) {
    out->vtable = NULL;
    out->data = NULL;
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->panicking && !f->recovered) {
        f->recovered = 1;
        *out = f->val;
    }
}

