// --- Global Pointer Roots (O(1) lazy batch recording at startup, materialized on first GC) ---

typedef struct {
    const void* base;
    int64_t     n;
    uint8_t     kind; // 0=ptr_batch, 1=full_batch, 2=ptr_batch_rel, 3=full_batch_rel
} llgo2_gc_global_batch;

static llgo2_gc_global_batch g_gc_global_batches_inline[256];
static llgo2_gc_global_batch* g_gc_global_batches = g_gc_global_batches_inline;
static int64_t g_gc_global_batches_len = 0;
static int64_t g_gc_global_batches_cap = 256;
static int64_t g_gc_global_batches_total = 0;

typedef struct {
    int32_t  addr_off;
    int32_t  _pad;
    int64_t  ptrdata;
    uint64_t bitmap;
} llgo2_gc_global_rel;

static void gc_record_global_batch(const void* base, int64_t n, uint8_t kind) {
    if (!base || n <= 0) return;
    LLGO2_INLINE_VEC_ENSURE(llgo2_gc_global_batch, g_gc_global_batches, g_gc_global_batches_inline,
                            g_gc_global_batches_len, g_gc_global_batches_cap);
    g_gc_global_batches[g_gc_global_batches_len].base = base;
    g_gc_global_batches[g_gc_global_batches_len].n = n;
    g_gc_global_batches[g_gc_global_batches_len].kind = kind;
    g_gc_global_batches_len++;
    g_gc_global_batches_total += n;
}

LLGO2_COLD_SIZE LLGO2_NOINLINE void __llgo2_gc_register_global(void* addr, int64_t ptrdata, uint64_t bitmap) {
    if (!addr || ptrdata <= 0) return;
    if (g_gc_num_globals >= g_gc_cap_globals) {
        int64_t ncap = g_gc_cap_globals == 0 ? 1024 : g_gc_cap_globals * 2;
        llgo2_gc_global* ng = (llgo2_gc_global*)realloc(g_gc_globals, (size_t)ncap * sizeof(llgo2_gc_global));
        if (!ng) return;
        g_gc_globals = ng;
        g_gc_cap_globals = ncap;
    }
    g_gc_globals[g_gc_num_globals].addr = addr;
    g_gc_globals[g_gc_num_globals].ptrdata = ptrdata;
    g_gc_globals[g_gc_num_globals].bitmap = bitmap;
    g_gc_num_globals++;
}

static void gc_reserve_globals(int64_t add) {
    if (add <= 0) return;
    int64_t need = g_gc_num_globals + add;
    if (need <= g_gc_cap_globals) return;
    int64_t ncap = g_gc_cap_globals == 0 ? 1024 : g_gc_cap_globals;
    while (ncap < need) ncap *= 2;
    llgo2_gc_global* ng = (llgo2_gc_global*)realloc(g_gc_globals, (size_t)ncap * sizeof(llgo2_gc_global));
    if (!ng) return;
    g_gc_globals = ng;
    g_gc_cap_globals = ncap;
}

static void gc_materialize_global_batches(void) {
    if (g_gc_global_batches_len == 0) return;
    gc_reserve_globals(g_gc_global_batches_total);
    for (int64_t bi = 0; bi < g_gc_global_batches_len; bi++) {
        const void* base = g_gc_global_batches[bi].base;
        int64_t n = g_gc_global_batches[bi].n;
        uint8_t kind = g_gc_global_batches[bi].kind;
        if (kind == 0) {
            void* const* addrs = (void* const*)base;
            for (int64_t i = 0; i < n; i++) {
                if (!addrs[i]) continue;
                g_gc_globals[g_gc_num_globals].addr = addrs[i];
                g_gc_globals[g_gc_num_globals].ptrdata = (int64_t)sizeof(void*);
                g_gc_globals[g_gc_num_globals].bitmap = 1ULL;
                g_gc_num_globals++;
            }
        } else if (kind == 1) {
            const llgo2_gc_global* entries = (const llgo2_gc_global*)base;
            for (int64_t i = 0; i < n; i++) {
                if (!entries[i].addr || entries[i].ptrdata <= 0) continue;
                g_gc_globals[g_gc_num_globals++] = entries[i];
            }
        } else if (kind == 2) {
            const int32_t* offs = (const int32_t*)base;
            for (int64_t i = 0; i < n; i++) {
                void* addr = llgo2_rel_ptr(offs, offs[i]);
                if (!addr) continue;
                g_gc_globals[g_gc_num_globals].addr = addr;
                g_gc_globals[g_gc_num_globals].ptrdata = (int64_t)sizeof(void*);
                g_gc_globals[g_gc_num_globals].bitmap = 1ULL;
                g_gc_num_globals++;
            }
        } else if (kind == 3) {
            const llgo2_gc_global_rel* entries = (const llgo2_gc_global_rel*)base;
            for (int64_t i = 0; i < n; i++) {
                void* addr = llgo2_rel_ptr(entries, entries[i].addr_off);
                if (!addr || entries[i].ptrdata <= 0) continue;
                g_gc_globals[g_gc_num_globals].addr = addr;
                g_gc_globals[g_gc_num_globals].ptrdata = entries[i].ptrdata;
                g_gc_globals[g_gc_num_globals].bitmap = entries[i].bitmap;
                g_gc_num_globals++;
            }
        }
    }
    g_gc_global_batches_len = 0;
    g_gc_global_batches_total = 0;
}

LLGO2_COLD_SIZE LLGO2_NOINLINE void __llgo2_gc_register_globals_ptr_batch(void* const* addrs, int64_t n) {
    gc_record_global_batch((const void*)addrs, n, 0);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE void __llgo2_gc_register_globals_batch(const llgo2_gc_global* entries, int64_t n) {
    gc_record_global_batch((const void*)entries, n, 1);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE void __llgo2_gc_register_globals_ptr_batch_rel(const int32_t* offs, int64_t n) {
    gc_record_global_batch((const void*)offs, n, 2);
}

LLGO2_COLD_SIZE LLGO2_NOINLINE void __llgo2_gc_register_globals_batch_rel(const llgo2_gc_global_rel* entries, int64_t n) {
    gc_record_global_batch((const void*)entries, n, 3);
}

// --- Chunked Parallel Gray Work Buffers (4 KiB mmap-backed, zero libc malloc) ---

typedef struct {
    llgo2_gc_span* span;
    uint32_t       slot;
    uint32_t       _pad;
} gc_wl_item;

typedef struct gc_wbuf {
    struct gc_wbuf* next;
    uint32_t        len;
    uint32_t        _pad;
    gc_wl_item      items[LLGO2_WBUF_ITEMS];
} gc_wbuf;

typedef struct {
    gc_wbuf*  cur;
    gc_wbuf*  prev;
    uintptr_t min_addr;
    uintptr_t max_addr;
    bool      allow_share;
    bool      atomic_mark;
    bool      concurrent;
    gc_wbuf*  spare;
} gc_mark_ctx;

static _Alignas(128) llgo2_fast_mutex g_gc_work_mu = { 0 };
static gc_wbuf*         g_gc_full_wbufs = NULL;
static _Atomic uint32_t g_gc_full_wbuf_count = 0;
static _Atomic int32_t  g_gc_mark_active = 0;
static _Atomic uint32_t g_gc_mark_done = 0;
static _Alignas(128) _Atomic uint32_t g_gc_mark_waiting = 0;
#if LLGO2_HAS_OS
static llgo2_os_mutex_t g_gc_mark_wait_mu = LLGO2_OS_MUTEX_INIT;
static llgo2_os_cond_t  g_gc_mark_wait_cv = LLGO2_OS_COND_INIT;
static _Atomic uint32_t g_gc_mark_sleeping = 0;
#endif
static _Alignas(128) llgo2_fast_mutex g_gc_empty_mu = { 0 };
static gc_wbuf*         g_gc_empty_wbufs = NULL;
#if LLGO2_HAS_OS
static int              g_gc_num_workers;
#endif

static gc_wbuf* gc_wbuf_get_empty(void) {
    llgo2_fast_lock(&g_gc_empty_mu);
    gc_wbuf* b = g_gc_empty_wbufs;
    if (b) {
        g_gc_empty_wbufs = b->next;
        llgo2_fast_unlock(&g_gc_empty_mu);
        b->next = NULL;
        b->len = 0;
        return b;
    }
    llgo2_fast_unlock(&g_gc_empty_mu);
    // Carve 16 x 4 KiB work buffers from a single 64 KiB mmap slab (never uses libc malloc!).
    const size_t slab_bytes = 64u * 1024u;
    uint8_t* slab = (uint8_t*)gc_mmap_alloc_bytes(slab_bytes);
    if (!slab) return NULL;
    size_t stride = 4096u;
    size_t count = slab_bytes / stride;
    gc_wbuf* head = NULL;
    for (size_t i = 1; i < count; i++) {
        gc_wbuf* nb = (gc_wbuf*)(slab + i * stride);
        nb->next = head;
        nb->len = 0;
        head = nb;
    }
    llgo2_fast_lock(&g_gc_empty_mu);
    if (head) {
        gc_wbuf* tail = (gc_wbuf*)(slab + stride);
        tail->next = g_gc_empty_wbufs;
        g_gc_empty_wbufs = head;
    }
    llgo2_fast_unlock(&g_gc_empty_mu);
    gc_wbuf* first = (gc_wbuf*)slab;
    first->next = NULL;
    first->len = 0;
    return first;
}

static void gc_wbuf_put_empty(gc_wbuf* b) {
    if (!b) return;
    b->len = 0;
    llgo2_fast_lock(&g_gc_empty_mu);
    b->next = g_gc_empty_wbufs;
    g_gc_empty_wbufs = b;
    llgo2_fast_unlock(&g_gc_empty_mu);
}

static void gc_wbuf_push_full(gc_wbuf* b) {
    if (!b || b->len == 0) {
        gc_wbuf_put_empty(b);
        return;
    }
    llgo2_fast_lock(&g_gc_work_mu);
    b->next = g_gc_full_wbufs;
    g_gc_full_wbufs = b;
    atomic_fetch_add_explicit(&g_gc_full_wbuf_count, 1u, memory_order_seq_cst);
    llgo2_fast_unlock(&g_gc_work_mu);
#if LLGO2_HAS_OS
    if (__builtin_expect(atomic_load_explicit(&g_gc_mark_sleeping, memory_order_seq_cst) != 0u, 0)) {
        llgo2_os_mutex_lock(&g_gc_mark_wait_mu);
        llgo2_os_cond_signal(&g_gc_mark_wait_cv);
        llgo2_os_mutex_unlock(&g_gc_mark_wait_mu);
    }
#endif
}

static gc_wbuf* gc_wbuf_pop_full(void) {
    if (atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire) == 0u) return NULL;
    llgo2_fast_lock(&g_gc_work_mu);
    gc_wbuf* b = g_gc_full_wbufs;
    if (b) {
        g_gc_full_wbufs = b->next;
        b->next = NULL;
        atomic_fetch_sub_explicit(&g_gc_full_wbuf_count, 1u, memory_order_relaxed);
    }
    llgo2_fast_unlock(&g_gc_work_mu);
    return b;
}

static inline gc_wbuf* gc_mctx_get_empty(gc_mark_ctx* mc) {
    gc_wbuf* b = mc->spare;
    if (__builtin_expect(b != NULL, 1)) {
        mc->spare = NULL;
        b->next = NULL;
        b->len = 0;
        return b;
    }
    return gc_wbuf_get_empty();
}

static inline void gc_mctx_put_empty(gc_mark_ctx* mc, gc_wbuf* b) {
    if (!b) return;
    if (__builtin_expect(mc->spare == NULL, 1)) {
        b->len = 0;
        b->next = NULL;
        mc->spare = b;
        return;
    }
    gc_wbuf_put_empty(b);
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_mctx_push_refill(gc_mark_ctx* mc, llgo2_gc_span* s, uint32_t slot) {
    gc_wbuf* b = mc->cur;
    if (b) {
        if (mc->prev == NULL) {
            mc->prev = b;
        } else {
            gc_wbuf_push_full(mc->prev);
            mc->prev = b;
        }
    }
    b = gc_mctx_get_empty(mc);
    mc->cur = b;
    if (__builtin_expect(!b, 0)) return;
    b->items[0].span = s;
    b->items[0].slot = slot;
    b->len = 1u;
}

static inline __attribute__((always_inline)) void gc_mctx_push(gc_mark_ctx* mc, llgo2_gc_span* s, uint32_t slot) {
    gc_wbuf* b = mc->cur;
    if (__builtin_expect(!b || b->len >= LLGO2_WBUF_ITEMS, 0)) {
        gc_mctx_push_refill(mc, s, slot);
        return;
    }
    uint32_t len = b->len;
    b->items[len].span = s;
    b->items[len].slot = slot;
    b->len = len + 1u;
}

static void gc_mctx_flush(gc_mark_ctx* mc) {
    if (mc->cur) {
        if (mc->cur->len > 0) gc_wbuf_push_full(mc->cur);
        else gc_wbuf_put_empty(mc->cur);
        mc->cur = NULL;
    }
    if (mc->prev) {
        if (mc->prev->len > 0) gc_wbuf_push_full(mc->prev);
        else gc_wbuf_put_empty(mc->prev);
        mc->prev = NULL;
    }
    if (mc->spare) {
        gc_wbuf_put_empty(mc->spare);
        mc->spare = NULL;
    }
}

// Chase-Lev bottom-steal: when idle workers wait, share the shallowest/oldest bottom half
// from items[0..half-1] so workers receive huge disjoint subtrees immediately.
static inline bool gc_mctx_maybe_share(gc_mark_ctx* mc) {
    if (!mc->allow_share) return false;
    if (__builtin_expect(atomic_load_explicit(&g_gc_mark_waiting, memory_order_relaxed) == 0u, 1)) return false;
    if (atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_relaxed) >= 16u) return false;
    if (mc->prev && mc->prev->len > 0) {
        gc_wbuf_push_full(mc->prev);
        mc->prev = NULL;
        return true;
    }
    if (mc->cur && mc->cur->len >= 2u) {
        gc_wbuf* nb = gc_mctx_get_empty(mc);
        if (!nb) return false;
        uint32_t half = mc->cur->len >> 1;
        uint32_t rem = mc->cur->len - half;
        memcpy(nb->items, &mc->cur->items[0], half * sizeof(gc_wl_item));
        memmove(&mc->cur->items[0], &mc->cur->items[half], rem * sizeof(gc_wl_item));
        nb->len = half;
        mc->cur->len = rem;
        gc_wbuf_push_full(nb);
        return true;
    }
    return false;
}

static inline bool gc_obj_resolve(uintptr_t addr, llgo2_gc_span** out_span, uint32_t* out_slot) {
    llgo2_gc_span* s = gc_span_of(addr);
    if (__builtin_expect(!s, 1)) return false;
    if (__builtin_expect(s->is_large, 0)) {
        if (__atomic_load_n(&s->large_in_cache, __ATOMIC_ACQUIRE) != 0u) return false;
        if (addr >= s->base && addr < s->base + s->elem_size) {
            *out_span = s;
            *out_slot = 0;
            return true;
        }
        return false;
    }
    uint32_t slot = gc_span_slot_of(s, addr);
    if (__builtin_expect(slot >= s->n_slots, 0)) return false;
    if ((__atomic_load_n(&s->alloc_bits[slot >> 6], __ATOMIC_ACQUIRE) & (1ULL << (slot & 63u))) == 0ULL) return false;
    *out_span = s;
    *out_slot = slot;
    return true;
}

static inline bool gc_obj_is_marked(const llgo2_gc_span* s, uint32_t slot) {
    if (s->is_large) return __atomic_load_n(&s->large_marked, __ATOMIC_RELAXED) != 0;
    return (__atomic_load_n(&s->mark_bits[slot >> 6], __ATOMIC_RELAXED) & (1ULL << (slot & 63u))) != 0ULL;
}

static inline void gc_obj_set_marked(llgo2_gc_span* s, uint32_t slot) {
    if (s->is_large) {
        __atomic_store_n(&s->large_marked, 1u, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_or(&s->mark_bits[slot >> 6], 1ULL << (slot & 63u), __ATOMIC_RELAXED);
    }
}

static inline __attribute__((always_inline)) void gc_mark_ptr_fast(gc_mark_ctx* mc, void* p, llgo2_gc_span* hint_span) {
    uintptr_t addr = (uintptr_t)p;
    if (__builtin_expect(addr < mc->min_addr || addr >= mc->max_addr, 0)) return;
    llgo2_gc_span* s;
    if (hint_span && __builtin_expect((addr - hint_span->base) < (hint_span->npages << LLGO2_SPAN_SHIFT), 1)) {
        s = hint_span;
    } else {
        s = mc->concurrent ? gc_span_of(addr) : gc_span_of_mark(addr);
        if (__builtin_expect(!s, 0)) return;
        if (__builtin_expect(s->is_large, 0)) {
            if (__atomic_load_n(&s->large_in_cache, mc->concurrent ? __ATOMIC_ACQUIRE : __ATOMIC_RELAXED) != 0u) return;
            if (addr >= s->base && addr < s->base + s->elem_size) {
                if (__atomic_load_n(&s->large_marked, __ATOMIC_RELAXED) == 0u) {
                    if (!mc->atomic_mark) {
                        s->large_marked = 1u;
                        if (s->is_scan) gc_mctx_push(mc, s, 0);
                    } else if (__atomic_exchange_n(&s->large_marked, 1u, __ATOMIC_RELAXED) == 0u) {
                        if (s->is_scan) gc_mctx_push(mc, s, 0);
                    }
                }
            }
            return;
        }
    }
    uint32_t slot = gc_span_slot_of(s, addr);
    if (__builtin_expect(slot >= s->n_slots, 0)) return;
    uint32_t w = slot >> 6;
    uint64_t b = 1ULL << (slot & 63u);
    if ((__atomic_load_n(&s->alloc_bits[w], mc->concurrent ? __ATOMIC_ACQUIRE : __ATOMIC_RELAXED) & b) == 0ULL) return;
    if (!mc->atomic_mark) {
        if ((s->mark_bits[w] & b) != 0ULL) return;
        s->mark_bits[w] |= b;
    } else {
        if ((__atomic_load_n(&s->mark_bits[w], __ATOMIC_RELAXED) & b) != 0ULL) return;
        uint64_t old = __atomic_fetch_or(&s->mark_bits[w], b, __ATOMIC_RELAXED);
        if ((old & b) != 0ULL) return;
    }
    if (s->is_scan) {
        gc_mctx_push(mc, s, slot);
    }
}

static void gc_mark_ptr(gc_mark_ctx* mc, void* p) {
    gc_mark_ptr_fast(mc, p, NULL);
}

static inline void gc_scan_region_exact(gc_mark_ctx* mc, void* base, int64_t ptrdata, uint64_t bitmap, llgo2_gc_span* hint_span) {
    if (!base || ptrdata <= 0) return;
    const int64_t ptr_sz = (int64_t)sizeof(void*);
    int64_t nwords = (ptrdata + ptr_sz - 1) / ptr_sz;
    uint64_t bm = bitmap;
    if (nwords < 64) {
        bm &= (1ULL << (unsigned)nwords) - 1ULL;
    }
    uint8_t* p = (uint8_t*)base;
    while (bm != 0ULL) {
        int w = __builtin_ctzll(bm);
        bm &= bm - 1ULL;
        void* child = NULL;
        memcpy(&child, p + (size_t)w * sizeof(void*), sizeof(void*));
        if (child) gc_mark_ptr_fast(mc, child, hint_span);
    }
    if (__builtin_expect(nwords > 64, 0)) {
        for (int64_t off = 64 * ptr_sz; off < ptrdata; off += ptr_sz) {
            void* child = NULL;
            memcpy(&child, p + off, sizeof(void*));
            if (child) gc_mark_ptr_fast(mc, child, hint_span);
        }
    }
}

static inline void gc_scan_region_gcdata(gc_mark_ctx* mc, void* base, int64_t ptrdata, const uint8_t* gcdata, llgo2_gc_span* hint_span) {
    if (!base || ptrdata <= 0) return;
    if (__builtin_expect(!gcdata, 0)) {
        gc_scan_region_exact(mc, base, ptrdata, ~0ULL, hint_span);
        return;
    }
    const int64_t ptr_sz = (int64_t)sizeof(void*);
    int64_t nwords = (ptrdata + ptr_sz - 1) / ptr_sz;
    int64_t nbytes = (nwords + 7) >> 3;
    uint8_t* p = (uint8_t*)base;
    for (int64_t bi = 0; bi < nbytes; bi++) {
        uint32_t b = (uint32_t)gcdata[bi];
        if (!b) continue;
        if (bi + 1 == nbytes) {
            uint32_t rem = (uint32_t)(nwords & 7);
            if (rem != 0u) b &= (1u << rem) - 1u;
        }
        int64_t word_base = bi << 3;
        while (b) {
            int bit = __builtin_ctz(b);
            b &= b - 1u;
            void* child = NULL;
            memcpy(&child, p + (size_t)(word_base + bit) * sizeof(void*), sizeof(void*));
            if (child) gc_mark_ptr_fast(mc, child, hint_span);
        }
    }
}

static inline void gc_scan_region_repeat(gc_mark_ctx* mc, void* base, int64_t total_pd, const llgo2_rtype* elem_rt, llgo2_gc_span* hint_span) {
    if (!base || total_pd <= 0 || !elem_rt) return;
    int64_t esz = (int64_t)elem_rt->size;
    int64_t epd = (int64_t)elem_rt->ptrdata;
    if (esz <= 0 || epd <= 0) return;
    const uint8_t* gcdata = (const uint8_t*)elem_rt->gcdata;
    const int64_t ptr_sz = (int64_t)sizeof(void*);
    uint8_t* cur = (uint8_t*)base;
    uint8_t* end = cur + total_pd;
    if (epd <= 64 * ptr_sz && gcdata) {
        int64_t enwords = (epd + ptr_sz - 1) / ptr_sz;
        int64_t enbytes = (enwords + 7) >> 3;
        uint64_t ebm = 0ULL;
        memcpy(&ebm, gcdata, (size_t)enbytes);
        if (enwords < 64) ebm &= (1ULL << (unsigned)enwords) - 1ULL;
        if (ebm == 0ULL) return;
        for (; cur + epd <= end; cur += esz) {
            uint64_t bm = ebm;
            while (bm) {
                int w = __builtin_ctzll(bm);
                bm &= bm - 1ULL;
                void* child = NULL;
                memcpy(&child, cur + (size_t)w * sizeof(void*), sizeof(void*));
                if (child) gc_mark_ptr_fast(mc, child, hint_span);
            }
        }
        return;
    }
    for (; cur + epd <= end; cur += esz) {
        gc_scan_region_gcdata(mc, cur, epd, gcdata, hint_span);
    }
}

static inline void gc_scan_region_kind(gc_mark_ctx* mc, void* base, int64_t ptrdata, uint64_t meta, uint32_t kind, llgo2_gc_span* hint_span) {
    if (__builtin_expect(kind == LLGO2_SCAN_KIND_BM64, 1)) {
        gc_scan_region_exact(mc, base, ptrdata, meta, hint_span);
    } else if (kind == LLGO2_SCAN_KIND_GCBYTE) {
        gc_scan_region_gcdata(mc, base, ptrdata, (const uint8_t*)(uintptr_t)meta, hint_span);
    } else {
        gc_scan_region_repeat(mc, base, ptrdata, (const llgo2_rtype*)(uintptr_t)meta, hint_span);
    }
}

static inline __attribute__((always_inline)) void gc_scan_span_obj_inline(gc_mark_ctx* mc, llgo2_gc_span* s, uint32_t slot) {
    if (!s->is_scan) return;
    if (__builtin_expect(s->is_large, 0)) {
        gc_scan_region_kind(mc, (void*)s->base, s->large_ptrdata, s->large_bitmap, s->large_scan_kind, NULL);
        return;
    }
    uint8_t* obj = (uint8_t*)(s->base + (uintptr_t)slot * s->elem_size);
    if (s->size_class == 0) {
        void* child = NULL;
        memcpy(&child, obj, sizeof(void*));
        if (child) gc_mark_ptr_fast(mc, child, s);
        return;
    }
    if (s->size_class <= 4u && s->scan_bm8) {
        uint8_t bm = s->scan_bm8[slot];
        while (bm) {
            int w = __builtin_ctz((unsigned)bm);
            bm &= (uint8_t)(bm - 1u);
            void* child = NULL;
            memcpy(&child, obj + (size_t)w * sizeof(void*), sizeof(void*));
            if (child) gc_mark_ptr_fast(mc, child, s);
        }
        return;
    }
    if (s->size_class >= 5u && s->scan_slots) {
        const llgo2_scan_slot* ss = &s->scan_slots[slot];
        gc_scan_region_kind(mc, obj, (int64_t)ss->ptrdata, ss->bitmap, ss->kind, s);
    }
}

static void gc_scan_span_obj(gc_mark_ctx* mc, llgo2_gc_span* s, uint32_t slot) {
    gc_scan_span_obj_inline(mc, s, slot);
}

static void gc_scan_shadow_frames(gc_mark_ctx* mc, llgo2_gc_frame* top) {
    uintptr_t min_a = mc->min_addr;
    uintptr_t max_a = mc->max_addr;
    for (llgo2_gc_frame* f = top; f != NULL; f = f->prev) {
        void** slots = (void**)((uint8_t*)f + sizeof(llgo2_gc_frame));
        uint32_t nslots = f->nslots;
        for (uint32_t i = 0; i < nslots; i++) {
            void* p = slots[i];
            uintptr_t a = (uintptr_t)p;
            if (a >= min_a && a < max_a) {
                gc_mark_ptr(mc, p);
            }
        }
        uint32_t nranges = f->nranges;
        if (nranges > 0) {
            const llgo2_gc_range_root* ranges = (const llgo2_gc_range_root*)(slots + nslots);
            for (uint32_t i = 0; i < nranges; i++) {
                gc_scan_region_exact(mc, ranges[i].base, (int64_t)ranges[i].ptrdata, ranges[i].bitmap, NULL);
            }
        }
    }
}

static void gc_scan_eh_catch_chain(gc_mark_ctx* mc, void* top) {
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    for (llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)top; s != NULL; s = s->prev) {
        if (s->active && s->ex) {
            if (s->ex->val.vtable) gc_mark_ptr(mc, s->ex->val.vtable);
            if (s->ex->val.data) gc_mark_ptr(mc, s->ex->val.data);
        }
    }
#else
    if (top != NULL) {
#ifndef LLGO2_RT_SINGLE_TU
        if (__llgo2_sjlj_panic_gc_mark)
#endif
            __llgo2_sjlj_panic_gc_mark(top, mc, (void (*)(void*, void*))gc_mark_ptr);
    }
#endif
}

static void gc_worker_drain_loop(uintptr_t min_a, uintptr_t max_a, bool parallel, bool concurrent) {
    atomic_thread_fence(memory_order_acquire);
    gc_mark_ctx mc = { NULL, NULL, min_a, max_a, parallel, parallel || concurrent, concurrent, NULL };
    uint32_t scanned = 0;
    uint32_t share_cooldown = 0;
    bool is_active = true;
    for (;;) {
        if (!mc.cur || mc.cur->len == 0) {
            if (mc.cur) {
                gc_mctx_put_empty(&mc, mc.cur);
                mc.cur = NULL;
            }
            if (mc.prev && mc.prev->len > 0) {
                mc.cur = mc.prev;
                mc.prev = NULL;
            } else {
                gc_wbuf* b = gc_wbuf_pop_full();
                if (b) {
                    mc.cur = b;
                } else {
                    if (!parallel) break;
                    // Atomic work-stealing & termination check under g_gc_work_mu so
                    // pop + active++ and empty + active-- + done=1 can never race.
                    gc_wbuf* stolen = NULL;
                    uint32_t spins = 0;
                    for (;;) {
                        llgo2_fast_lock(&g_gc_work_mu);
                        if (g_gc_full_wbufs != NULL) {
                            stolen = g_gc_full_wbufs;
                            g_gc_full_wbufs = stolen->next;
                            stolen->next = NULL;
                            atomic_fetch_sub_explicit(&g_gc_full_wbuf_count, 1u, memory_order_relaxed);
                            if (!is_active) {
                                atomic_fetch_add_explicit(&g_gc_mark_active, 1, memory_order_relaxed);
                                atomic_fetch_sub_explicit(&g_gc_mark_waiting, 1u, memory_order_relaxed);
                                is_active = true;
                            }
                            llgo2_fast_unlock(&g_gc_work_mu);
                            break;
                        }
                        if (is_active) {
                            is_active = false;
                            atomic_fetch_add_explicit(&g_gc_mark_waiting, 1u, memory_order_relaxed);
                            atomic_fetch_sub_explicit(&g_gc_mark_active, 1, memory_order_relaxed);
                        }
                        if (atomic_load_explicit(&g_gc_mark_active, memory_order_relaxed) == 0 &&
                            g_gc_full_wbufs == NULL) {
                            atomic_store_explicit(&g_gc_mark_done, 1u, memory_order_seq_cst);
                            atomic_fetch_sub_explicit(&g_gc_mark_waiting, 1u, memory_order_relaxed);
                            llgo2_fast_unlock(&g_gc_work_mu);
#if LLGO2_HAS_OS
                            if (atomic_load_explicit(&g_gc_mark_sleeping, memory_order_seq_cst) != 0u) {
                                llgo2_os_mutex_lock(&g_gc_mark_wait_mu);
                                llgo2_os_cond_broadcast(&g_gc_mark_wait_cv);
                                llgo2_os_mutex_unlock(&g_gc_mark_wait_mu);
                            }
#endif
                            break;
                        }
                        if (atomic_load_explicit(&g_gc_mark_done, memory_order_acquire) != 0u) {
                            atomic_fetch_sub_explicit(&g_gc_mark_waiting, 1u, memory_order_relaxed);
                            llgo2_fast_unlock(&g_gc_work_mu);
                            break;
                        }
                        llgo2_fast_unlock(&g_gc_work_mu);
                        // Brief spin, then park cleanly on g_gc_mark_wait_cv (zero nanosleep tail!).
                        while (atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire) == 0u &&
                               atomic_load_explicit(&g_gc_mark_done, memory_order_acquire) == 0u &&
                               atomic_load_explicit(&g_gc_mark_active, memory_order_acquire) > 0) {
                            if (++spins < 1024u) {
#if LLGO2_HAS_OS
                                llgo2_cpu_pause();
#endif
                            } else {
#if LLGO2_HAS_OS
                                llgo2_os_mutex_lock(&g_gc_mark_wait_mu);
                                atomic_fetch_add_explicit(&g_gc_mark_sleeping, 1u, memory_order_seq_cst);
                                if (atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_seq_cst) == 0u &&
                                    atomic_load_explicit(&g_gc_mark_done, memory_order_seq_cst) == 0u &&
                                    atomic_load_explicit(&g_gc_mark_active, memory_order_seq_cst) > 0) {
                                    llgo2_os_cond_wait(&g_gc_mark_wait_cv, &g_gc_mark_wait_mu);
                                }
                                atomic_fetch_sub_explicit(&g_gc_mark_sleeping, 1u, memory_order_release);
                                llgo2_os_mutex_unlock(&g_gc_mark_wait_mu);
                                spins = 0;
#endif
                                break;
                            }
                        }
                    }
                    if (!stolen) break;
                    mc.cur = stolen;
                }
            }
        }
        gc_wbuf* cur = mc.cur;
        while (cur && cur->len > 0) {
            gc_wl_item it = cur->items[--cur->len];
            if (cur->len >= 4u) {
                gc_wl_item pf = cur->items[cur->len - 4u];
                __builtin_prefetch((const void*)(pf.span->base + (uintptr_t)pf.slot * pf.span->elem_size), 0, 1);
                if (pf.span->scan_bm8) {
                    __builtin_prefetch((const void*)(pf.span->scan_bm8 + pf.slot), 0, 1);
                }
            }
            gc_scan_span_obj_inline(&mc, it.span, it.slot);
            cur = mc.cur;
            scanned++;
            if (scanned <= 64u) {
                if (parallel && __builtin_expect(atomic_load_explicit(&g_gc_mark_waiting, memory_order_relaxed) != 0u, 0)) {
                    if (cur && cur->len >= 2u) {
                        gc_mctx_maybe_share(&mc);
                        cur = mc.cur;
                    }
                }
            } else if (share_cooldown > 0u) {
                share_cooldown--;
            } else if (parallel && __builtin_expect(atomic_load_explicit(&g_gc_mark_waiting, memory_order_relaxed) != 0u, 0)) {
                if ((mc.prev && mc.prev->len > 0) || (cur && cur->len >= 4u)) {
                    if (gc_mctx_maybe_share(&mc)) {
                        share_cooldown = 16u;
                        cur = mc.cur;
                    }
                }
            }
        }
    }
    gc_mctx_flush(&mc);
}

// --- Hybrid Write Barrier Entrypoints (Yuasa + Dijkstra) ---

static LLGO2_NOINLINE void gc_wb_flush_mcache(llgo2_tls_mcache* mc) {
    void* tmp[LLGO2_WB_BUF_CAP];
    atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
    atomic_signal_fence(memory_order_acq_rel);
    uint32_t n = mc->wb_len;
    if (n > LLGO2_WB_BUF_CAP) n = LLGO2_WB_BUF_CAP;
    if (n > 0) {
        memcpy(tmp, mc->wb_buf, n * sizeof(void*));
        mc->wb_len = 0;
    }
    gc_wbuf* w = (gc_wbuf*)mc->wb_wbuf;
    mc->wb_wbuf = NULL;
    atomic_signal_fence(memory_order_release);
    atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
    if (n == 0) {
        if (w) {
            if (w->len > 0) gc_wbuf_push_full(w);
            else gc_wbuf_put_empty(w);
        }
        return;
    }

    uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_acquire);
    uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_acquire);
    gc_mark_ctx mctx = { w, NULL, min_a, max_a, false, true, true, NULL };
    for (uint32_t i = 0; i < n; i++) {
        gc_mark_ptr(&mctx, tmp[i]);
    }
    if (mctx.spare != NULL) {
        gc_wbuf_put_empty(mctx.spare);
        mctx.spare = NULL;
    }
    if (mctx.prev != NULL) {
        if (mctx.prev->len > 0) gc_wbuf_push_full(mctx.prev);
        else gc_wbuf_put_empty(mctx.prev);
        mctx.prev = NULL;
    }
    if (mctx.cur != NULL && atomic_load_explicit(&__llgo2_wb_enabled, memory_order_acquire) != 0u) {
        atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
        atomic_signal_fence(memory_order_acq_rel);
        if (mc->wb_wbuf == NULL) {
            mc->wb_wbuf = mctx.cur;
            mctx.cur = NULL;
        }
        atomic_signal_fence(memory_order_release);
        atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
    }
    if (mctx.cur != NULL) {
        gc_mctx_flush(&mctx);
    }
}

static inline __attribute__((always_inline)) void gc_wb_ptr_with_mc(
    llgo2_tls_mcache* mc, void** slot, void* new_val) {
    uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_relaxed);
    uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_relaxed);
    void* old_val = slot ? *slot : NULL;
    uintptr_t oa = (uintptr_t)old_val;
    uintptr_t na = (uintptr_t)new_val;
    uintptr_t range = max_a - min_a;
    bool keep_old = (oa - min_a) < range;
    bool keep_new = (na - min_a) < range && na != oa;
    if (!keep_old && !keep_new) return;

    if (__builtin_expect(!mc, 0)) mc = gc_get_mcache();
    bool need_flush = false;
    atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
    atomic_signal_fence(memory_order_acq_rel);
    if (keep_old && mc->wb_len < LLGO2_WB_BUF_CAP) {
        mc->wb_buf[mc->wb_len++] = old_val;
    }
    if (keep_new && mc->wb_len < LLGO2_WB_BUF_CAP) {
        mc->wb_buf[mc->wb_len++] = new_val;
    }
    if (__builtin_expect(mc->wb_len >= LLGO2_WB_BUF_CAP - 2u, 0)) need_flush = true;
    atomic_signal_fence(memory_order_release);
    atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
    if (__builtin_expect(need_flush, 0)) gc_wb_flush_mcache(mc);
}

LLGO2_GC_MOST_CC void __llgo2_gc_wb_ptr(void** slot, void* new_val) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) == 0u, 1)) return;
    gc_wb_ptr_with_mc(tls_gc_mcache, slot, new_val);
}

LLGO2_GC_MOST_CC void __llgo2_gc_wb_ptr_tls(void* tls_raw, void** slot, void* new_val) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) == 0u, 1)) return;
    llgo2_tls_mcache* mc = tls_raw ? (llgo2_tls_mcache*)((llgo2_tls_state*)tls_raw)->gc_mcache : NULL;
    gc_wb_ptr_with_mc(mc, slot, new_val);
}

LLGO2_GC_MOST_CC void __llgo2_gc_wb_range(void* base, int64_t bytes) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) == 0u, 1)) return;
    if (!base || bytes < (int64_t)sizeof(void*)) return;
    uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_relaxed);
    uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_relaxed);
    uintptr_t lo = ((uintptr_t)base + sizeof(void*) - 1u) & ~(sizeof(void*) - 1u);
    uintptr_t hi = ((uintptr_t)base + (uintptr_t)bytes) & ~(sizeof(void*) - 1u);
    if (lo >= hi) return;

    llgo2_tls_mcache* mc = NULL;
    bool in_crit = false;
    for (uintptr_t p = lo; p < hi; p += sizeof(void*)) {
        void* w = NULL;
        memcpy(&w, (const void*)p, sizeof(void*));
        uintptr_t a = (uintptr_t)w;
        if (a < min_a || a >= max_a) continue;
        if (!in_crit) {
            if (!mc) mc = gc_get_mcache();
            atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
            atomic_signal_fence(memory_order_acq_rel);
            in_crit = true;
        }
        if (mc->wb_len < LLGO2_WB_BUF_CAP) {
            mc->wb_buf[mc->wb_len++] = w;
        }
        if (__builtin_expect(mc->wb_len >= LLGO2_WB_BUF_CAP - 2u, 0)) {
            atomic_signal_fence(memory_order_release);
            atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
            in_crit = false;
            gc_wb_flush_mcache(mc);
        }
    }
    if (in_crit) {
        atomic_signal_fence(memory_order_release);
        atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
    }
}

// --- Parallel Sweep Worker Helper ---

static _Atomic size_t g_gc_sweep_cursor = 0;

static void gc_sweep_span_small(llgo2_gc_span* s) {
    uint32_t live = 0;
    uint32_t freed = 0;
    uint16_t first_free_word = s->n_words;
    uint64_t first_free_mask = 0ULL;
    uint16_t mprof_rem = s->mprof_cnt;
    bool mprof_locked = false;
    for (uint16_t w = 0; w < s->n_words; w++) {
        uint64_t alloc = s->alloc_bits[w];
        uint64_t mark = s->mark_bits[w];
        uint64_t dead = alloc & ~mark;
        if (dead) {
            freed += (uint32_t)__builtin_popcountll(dead);
            if (__builtin_expect(mprof_rem > 0, 0)) {
                if (!mprof_locked) {
                    llgo2_fast_lock(&g_mprof_ht_mu);
                    mprof_locked = true;
                }
                uint64_t d = dead;
                while (d && mprof_rem > 0) {
                    int bit = __builtin_ctzll(d);
                    d &= d - 1u;
                    void* obj = (void*)(s->base + (uintptr_t)((uint32_t)w * 64u + (uint32_t)bit) * s->elem_size);
                    if (gc_mprof_free_stw(obj)) {
                        mprof_rem--;
                    }
                }
            }
            s->alloc_bits[w] = mark;
            s->was_swept = 1;
        }
        s->mark_bits[w] = 0;
        live += (uint32_t)__builtin_popcountll(mark);
        if (first_free_word == s->n_words) {
            uint64_t valid = (w + 1u == s->n_words) ? s->last_word_mask : ~0ULL;
            uint64_t free_m = (~mark) & valid;
            if (free_m != 0ULL) {
                first_free_word = w;
                first_free_mask = free_m;
            }
        }
    }
    if (__builtin_expect(mprof_locked, 0)) {
        llgo2_fast_unlock(&g_mprof_ht_mu);
    }
    s->mprof_cnt = mprof_rem;
    s->live_count = (uint16_t)live;
    s->sweep_freed = (uint16_t)freed;
    s->scan_word = first_free_word;
    s->cur_free_mask = first_free_mask;
    LLGO2_TSAN_RELEASE(s);
}

static void gc_worker_sweep_loop(size_t total_spans) {
    const size_t chunk = 64u;
    for (;;) {
        size_t start = atomic_fetch_add_explicit(&g_gc_sweep_cursor, chunk, memory_order_relaxed);
        if (start >= total_spans) break;
        size_t end = start + chunk;
        if (end > total_spans) end = total_spans;
        for (size_t i = start; i < end; i++) {
            if (i + 4u < end) __builtin_prefetch(g_gc_spans[i + 4u], 1, 1);
            llgo2_gc_span* s = g_gc_spans[i];
            if (!s->is_large) {
                gc_sweep_span_small(s);
            }
        }
    }
}

// --- Persistent Parallel GC Worker Pool & Background Concurrent Coordinator ---

#if LLGO2_HAS_OS
static llgo2_os_mutex_t g_gc_cycle_mu = LLGO2_OS_MUTEX_INIT;
static llgo2_os_mutex_t g_gc_pool_mu  = LLGO2_OS_MUTEX_INIT;
static llgo2_os_cond_t  g_gc_pool_cv  = LLGO2_OS_COND_INIT;
static llgo2_os_cond_t  g_gc_done_cv  = LLGO2_OS_COND_INIT;

static int       g_gc_num_workers = 0;
static bool      g_gc_workers_inited = false;
static uint64_t  g_gc_job_gen = 0;
static int       g_gc_job_kind = 0; // 1 = MARK, 2 = SWEEP
static int       g_gc_job_target_workers = 0;
static int       g_gc_job_claimed_workers = 0;
static int       g_gc_job_done_workers = 0;
static uintptr_t g_gc_job_min_addr = 0;
static uintptr_t g_gc_job_max_addr = 0;
static size_t    g_gc_job_span_count = 0;
static bool      g_gc_job_concurrent = false;

static void* gc_worker_thread_main(void* arg) {
    __llgo2_tls_m_state = NULL;
    (void)arg;
    uint64_t seen_gen = 0;
    for (;;) {
        llgo2_os_mutex_lock(&g_gc_pool_mu);
        while (g_gc_job_gen == seen_gen) {
            llgo2_os_cond_wait(&g_gc_pool_cv, &g_gc_pool_mu);
        }
        seen_gen = g_gc_job_gen;
        int kind = g_gc_job_kind;
        uintptr_t min_a = g_gc_job_min_addr;
        uintptr_t max_a = g_gc_job_max_addr;
        size_t nspans = g_gc_job_span_count;
        bool job_conc = g_gc_job_concurrent;
        bool do_work = false;
        if (g_gc_job_claimed_workers < g_gc_job_target_workers) {
            if (kind == 1) {
                llgo2_fast_lock(&g_gc_work_mu);
                if (atomic_load_explicit(&g_gc_mark_done, memory_order_acquire) == 0u) {
                    atomic_fetch_add_explicit(&g_gc_mark_active, 1, memory_order_relaxed);
                    g_gc_job_claimed_workers++;
                    do_work = true;
                }
                llgo2_fast_unlock(&g_gc_work_mu);
            } else {
                g_gc_job_claimed_workers++;
                do_work = true;
            }
        }
        llgo2_os_mutex_unlock(&g_gc_pool_mu);

        if (do_work) {
            if (kind == 1) {
                gc_worker_drain_loop(min_a, max_a, true, job_conc);
            } else if (kind == 2) {
                gc_worker_sweep_loop(nspans);
            }
            llgo2_os_mutex_lock(&g_gc_pool_mu);
            g_gc_job_done_workers++;
            if (g_gc_job_done_workers >= g_gc_job_target_workers) {
                llgo2_os_cond_signal(&g_gc_done_cv);
            }
            llgo2_os_mutex_unlock(&g_gc_pool_mu);
        }
    }
    return NULL;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_ensure_workers_started(void) {
    if (__builtin_expect(g_gc_workers_inited, 1)) return;
    llgo2_os_mutex_lock(&g_gc_pool_mu);
    if (!g_gc_workers_inited) {
        int64_t ncpu = __llgo2_num_cpu();
        int n = (int)ncpu;
        if (n > LLGO2_MAX_GC_WORKERS) n = LLGO2_MAX_GC_WORKERS;
        int helpers = (n > 1) ? (n - 1) : 0;
        int spawned = 0;
        for (int i = 0; i < helpers; i++) {
            if (llgo2_os_thread_spawn(gc_worker_thread_main, (void*)(intptr_t)spawned, 256u * 1024u)) {
                spawned++;
            }
        }
        g_gc_num_workers = spawned;
        g_gc_workers_inited = true;
    }
    llgo2_os_mutex_unlock(&g_gc_pool_mu);
}

static inline int gc_max_helpers_for_gomaxprocs(void) {
    int64_t gp = g_gomaxprocs;
    int eff = (gp > 1) ? (int)(gp - 1) : 0;
    if (eff > g_gc_num_workers) eff = g_gc_num_workers;
    return eff;
}

static void gc_pool_wait_helpers(void) {
    llgo2_os_mutex_lock(&g_gc_pool_mu);
    // Cancel any unawakened helper slots so the coordinator never stalls
    // waiting on sleeping OS threads under CPU contention.
    g_gc_job_target_workers = g_gc_job_claimed_workers;
    while (g_gc_job_done_workers < g_gc_job_claimed_workers) {
        llgo2_os_cond_wait(&g_gc_done_cv, &g_gc_pool_mu);
    }
    llgo2_os_mutex_unlock(&g_gc_pool_mu);
}

// Pre-expand shallow roots in BFS order before waking helper threads:
//   - Dead/small live graphs (e.g. short-lived alloc bursts with only <= 1024 live
//     runtime objects) drain completely in ~5 us with 0 helper wakeups.
//   - Large live graphs (e.g. 500k live tree) expand to a wide BFS frontier and
//     publish ~4*workers fine-grained work buffers so fast P-cores dynamically
//     load-balance around OS preemption or P/E-core speed differences.
static uint32_t gc_preexpand_bfs_for_parallel(uintptr_t min_a, uintptr_t max_a, int target_bufs, bool concurrent) {
    gc_mark_ctx mc = { NULL, NULL, min_a, max_a, false, concurrent, concurrent, NULL };
    const uint32_t max_expand = 1024u;
    const uint32_t qcap = 512u;

    // Drain initial root work buffers into a compact FIFO seed queue (<= 512 items).
    gc_wl_item q[512];
    uint32_t qhead = 0, qtail = 0;
    while (qtail < qcap) {
        gc_wbuf* b = gc_wbuf_pop_full();
        if (!b) break;
        uint32_t take = b->len;
        if (qtail + take > qcap) {
            gc_wbuf_push_full(b);
            break;
        }
        memcpy(&q[qtail], b->items, take * sizeof(gc_wl_item));
        qtail += take;
        gc_mctx_put_empty(&mc, b);
    }

    // BFS expand up to max_expand objects so small live graphs (<= 1024 live objects)
    // complete completely single-threaded, while large graphs saturate the frontier.
    uint32_t expanded = 0;
    while (qhead < qtail && expanded < max_expand &&
           atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_relaxed) == 0u &&
           mc.prev == NULL) {
        gc_wl_item it = q[qhead++];
        gc_scan_span_obj_inline(&mc, it.span, it.slot);
        expanded++;
        if (mc.cur && mc.cur->len > 0) {
            if (qtail + mc.cur->len > qcap && qhead > 0) {
                uint32_t live = qtail - qhead;
                memmove(&q[0], &q[qhead], live * sizeof(gc_wl_item));
                qhead = 0;
                qtail = live;
            }
            if (qtail + mc.cur->len <= qcap) {
                memcpy(&q[qtail], mc.cur->items, mc.cur->len * sizeof(gc_wl_item));
                qtail += mc.cur->len;
                mc.cur->len = 0;
            } else {
                // Frontier exceeded 512 live items: confirmed large live graph!
                break;
            }
        }
    }
    gc_mctx_flush(&mc);

    uint32_t rem = qtail - qhead;
    uint32_t existing = atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire);
    if (rem > 0) {
        // Only shard across parallel buffers if the graph survived the 1024-object
        // probe (or already overflowed into full work buffers). Publish ~4x workers
        // fine-grained buffers for dynamic P/E-core load balancing.
        uint32_t nbufs = 1u;
        if (existing > 0u || expanded >= max_expand || rem >= 256u) {
            nbufs = (uint32_t)target_bufs * 4u;
            if (nbufs > 32u) nbufs = 32u;
            if (nbufs > rem) nbufs = rem;
            if (nbufs < 1u) nbufs = 1u;
        }
        gc_wbuf* shards[32];
        for (uint32_t s = 0; s < nbufs; s++) {
            shards[s] = gc_wbuf_get_empty();
        }
        for (uint32_t idx = 0; idx < rem; idx++) {
            uint32_t s = idx % nbufs;
            gc_wbuf* sb = shards[s];
            if (!sb) {
                sb = gc_wbuf_get_empty();
                shards[s] = sb;
            }
            if (sb && sb->len >= LLGO2_WBUF_ITEMS) {
                gc_wbuf_push_full(sb);
                sb = gc_wbuf_get_empty();
                shards[s] = sb;
            }
            if (sb) {
                sb->items[sb->len++] = q[qhead + idx];
            }
        }
        for (uint32_t s = 0; s < nbufs; s++) {
            if (shards[s]) gc_wbuf_push_full(shards[s]);
        }
    }
    return atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire);
}

static void gc_run_parallel_mark(uintptr_t min_a, uintptr_t max_a, int max_helpers, size_t span_hint, bool concurrent) {
    uint32_t nw = atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire);
    if (nw == 0u) return;
    int helpers = gc_max_helpers_for_gomaxprocs();
    if (max_helpers < helpers) helpers = max_helpers;
    if (nw < 8u) {
        size_t min_spans = concurrent ? 512u : 256u;
        if (span_hint < min_spans) {
            helpers = 0;
        } else {
            int span_cap = (int)(span_hint / 384u);
            if (span_cap < 1) span_cap = 1;
            if (span_cap < helpers) helpers = span_cap;
        }
    }
    if (helpers > 0 && nw < (uint32_t)(helpers + 1)) {
        nw = gc_preexpand_bfs_for_parallel(min_a, max_a, helpers + 1, concurrent);
        if (nw == 0u) return;
        if (nw < 2u) helpers = 0;
        else if ((int)(nw - 1u) < helpers) helpers = (int)(nw - 1u);
    }
    if (helpers <= 0) {
        gc_worker_drain_loop(min_a, max_a, false, concurrent);
        return;
    }
    atomic_store_explicit(&g_gc_mark_done, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_mark_waiting, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_mark_sleeping, 0u, memory_order_relaxed);
    // Only count the coordinator as active initially; each helper increments
    // g_gc_mark_active atomically when it wakes up and claims the job.
    atomic_store_explicit(&g_gc_mark_active, 1, memory_order_release);

    llgo2_os_mutex_lock(&g_gc_pool_mu);
    g_gc_job_kind = 1;
    g_gc_job_target_workers = helpers;
    g_gc_job_claimed_workers = 0;
    g_gc_job_done_workers = 0;
    g_gc_job_min_addr = min_a;
    g_gc_job_max_addr = max_a;
    g_gc_job_concurrent = concurrent;
    g_gc_job_gen++;
    if (helpers >= g_gc_num_workers) {
        llgo2_os_cond_broadcast(&g_gc_pool_cv);
    } else {
        for (int i = 0; i < helpers; i++) {
            llgo2_os_cond_signal(&g_gc_pool_cv);
        }
    }
    llgo2_os_mutex_unlock(&g_gc_pool_mu);

    // Coordinator joins parallel mark directly!
    gc_worker_drain_loop(min_a, max_a, true, concurrent);
    gc_pool_wait_helpers();
}

static void gc_run_parallel_sweep(size_t total_spans) {
    if (total_spans == 0) return;
    int helpers = (total_spans >= 8192u) ? gc_max_helpers_for_gomaxprocs() : 0;
    if (helpers > (int)(total_spans / 4096u)) helpers = (int)(total_spans / 4096u);
    atomic_store_explicit(&g_gc_sweep_cursor, 0u, memory_order_release);
    if (helpers <= 0) {
        gc_worker_sweep_loop(total_spans);
        return;
    }
    llgo2_os_mutex_lock(&g_gc_pool_mu);
    g_gc_job_kind = 2;
    g_gc_job_target_workers = helpers;
    g_gc_job_claimed_workers = 0;
    g_gc_job_done_workers = 0;
    g_gc_job_span_count = total_spans;
    g_gc_job_gen++;
    if (helpers >= g_gc_num_workers) {
        llgo2_os_cond_broadcast(&g_gc_pool_cv);
    } else {
        for (int i = 0; i < helpers; i++) {
            llgo2_os_cond_signal(&g_gc_pool_cv);
        }
    }
    llgo2_os_mutex_unlock(&g_gc_pool_mu);

    gc_worker_sweep_loop(total_spans);
    gc_pool_wait_helpers();
}

static llgo2_os_mutex_t g_gc_bg_mu = LLGO2_OS_MUTEX_INIT;
static llgo2_os_cond_t  g_gc_bg_cv = LLGO2_OS_COND_INIT;
static llgo2_os_cond_t  g_gc_bg_done_cv = LLGO2_OS_COND_INIT;
static bool             g_gc_bg_started = false;
static bool             g_gc_bg_requested = false;
static bool             g_gc_bg_running = false;
static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_collect_cycle(bool concurrent, bool caller_is_mutator);

static void* gc_bg_thread_main(void* arg) {
    (void)arg;
    __llgo2_tls_m_state = NULL;
    for (;;) {
        llgo2_os_mutex_lock(&g_gc_bg_mu);
        while (!g_gc_bg_requested) {
            llgo2_os_cond_wait(&g_gc_bg_cv, &g_gc_bg_mu);
        }
        g_gc_bg_requested = false;
        bool run = atomic_load_explicit(&g_gc_percent, memory_order_acquire) >= 0;
        if (run) {
            g_gc_bg_running = true;
        }
        llgo2_os_mutex_unlock(&g_gc_bg_mu);
        if (run) {
            gc_collect_cycle(true, false);
            llgo2_os_mutex_lock(&g_gc_bg_mu);
            g_gc_bg_running = false;
            llgo2_os_cond_broadcast(&g_gc_bg_done_cv);
            llgo2_os_mutex_unlock(&g_gc_bg_mu);
        }
    }
    return NULL;
}

static void gc_ensure_bg_started(void) {
    if (__builtin_expect(__atomic_load_n(&g_gc_bg_started, __ATOMIC_ACQUIRE), 1)) return;
    llgo2_os_mutex_lock(&g_gc_bg_mu);
    if (!g_gc_bg_started) {
        if (llgo2_os_thread_spawn(gc_bg_thread_main, NULL, 512u * 1024u)) {
            __atomic_store_n(&g_gc_bg_started, true, __ATOMIC_RELEASE);
        }
    }
    llgo2_os_mutex_unlock(&g_gc_bg_mu);
}

static void gc_bg_quiesce(void) {
    if (!__atomic_load_n(&g_gc_bg_started, __ATOMIC_ACQUIRE)) return;
    __llgo2_entersyscall();
    llgo2_os_mutex_lock(&g_gc_bg_mu);
    g_gc_bg_requested = false;
    while (g_gc_bg_running) {
        llgo2_os_cond_wait(&g_gc_bg_done_cv, &g_gc_bg_mu);
    }
    llgo2_os_mutex_unlock(&g_gc_bg_mu);
    __llgo2_exitsyscall();
}
#else
static void gc_bg_quiesce(void) {}
#endif // LLGO2_HAS_OS

