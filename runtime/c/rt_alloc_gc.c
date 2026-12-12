// ============================================================================
// M24: Parallel + Concurrent Tri-Color Hybrid-WB Span/Radix GoGC
// ============================================================================
// Architecture:
//   - Page-aligned 8 KiB spans across 32 size classes (8..4096 B, 16-byte SIMD
//     aligned for >= 16 B) split into `noscan` (0 B metadata, never pushed to
//     mark worklist) and `scan` (compact out-of-band bitmap).
//   - Large objects (> 4096 B) use multi-page spans with an 8 MiB recycled
//     large-span freelist cache (<= 256 KiB / 32 pages) to eliminate mmap/munmap
//     and kernel page-fault overhead on repeated large slice allocations.
//   - O(1) 3-level lock-free radix page table (release/acquire) + contiguous
//     span pointer vector (`g_gc_spans`) for cache-friendly parallel sweeping.
//   - Multi-core parallel mark & sweep worker pool (chunked 4 KiB work-stealing
//     gray buffers + early tree-splitting) saturating all P-cores.
//   - Concurrent Tri-Color Hybrid Write Barrier (Yuasa deletion + Dijkstra
//     insertion) + allocate-black + dedicated background GC coordinator:
//       * STW1 (sub-ms): suspend mutators, enable WB & alloc-black, scan roots,
//         resume mutators immediately.
//       * Concurrent Parallel Mark (0 ms mutator pause): parallel mark workers
//         drain gray work buffers while mutators allocate & mutate freely.
//       * STW2 (sub-ms): suspend mutators, flush per-M WB buffers & rescan roots,
//         drain residual gray queue, disable WB, parallel bitmap sweep, resume!
//   - Explicit `runtime.GC()` runs synchronous parallel mark + parallel sweep.
//   - 2B Late-Lowered Precise Shadow Stack + Deadlock-Free Cooperative STW
//     (zero conservative stack/register scanning, zero Mach/SIGURG scraping).

#define LLGO2_SPAN_SHIFT           13u
#define LLGO2_SPAN_SIZE            (1u << LLGO2_SPAN_SHIFT) // 8192 bytes (8 KiB)
#define LLGO2_SPAN_MASK            (~((uintptr_t)LLGO2_SPAN_SIZE - 1u))
#define LLGO2_MAX_SMALL            4096u
#define LLGO2_NUM_CLASSES          32u
#define LLGO2_NUM_BINS             (LLGO2_NUM_CLASSES * 2u) // bin = sc*2 + is_scan
#define LLGO2_MAX_SLOTS            (LLGO2_SPAN_SIZE / 8u)   // 1024
#define LLGO2_MAX_BM_WORDS         (LLGO2_MAX_SLOTS / 64u)  // 16
#define LLGO2_CHUNK_MIN            (128u * 1024u)           // 128 KiB initial arena chunk
#define LLGO2_CHUNK_MAX            (2u * 1024u * 1024u)     // 2 MiB steady-state chunk
#define LLGO2_BATCH_BYTES          (32u * 1024u)            // 32 KiB per-thread flush batch
#define LLGO2_LARGE_CACHE_MAX_PGS  64u                      // Cache/pool large spans <= 512 KiB
#define LLGO2_MCACHE_LARGE_MAX_PGS 16u                      // Lock-free per-M large-span cache <= 128 KiB
#define LLGO2_LARGE_CACHE_MAX_BYTES (8u * 1024u * 1024u)    // 8 MiB exact-size fast cache (overflow coalesces in page pool)
#define LLGO2_PAGE_CHUNK_PGS       512u                     // 512 * 8 KiB = 4 MiB coalescing arena chunk
#define LLGO2_PAGE_CHUNK_BYTES     (LLGO2_PAGE_CHUNK_PGS << LLGO2_SPAN_SHIFT)
#define LLGO2_PAGE_CHUNK_WORDS     (LLGO2_PAGE_CHUNK_PGS / 64u) // 8 words
#define LLGO2_WB_BUF_CAP           512u
#define LLGO2_WBUF_ITEMS           254u                     // 16B * 254 + 16B hdr = 4080B <= 4 KiB
#define LLGO2_MAX_GC_WORKERS       8

typedef struct {
    uint32_t elem_size;
    uint16_t n_slots;
    uint16_t n_words;
    uint64_t last_word_mask;
    uint32_t div_magic; // ceil(2^32 / elem_size): exact for all off < 8192
} llgo2_size_class;

// All classes >= 16 are multiples of 16 bytes for SIMD vector alignment.
static const uint32_t k_class_sizes[LLGO2_NUM_CLASSES] = {
       8,   16,   32,   48,   64,   80,   96,  112,
     128,  144,  160,  192,  224,  256,  288,  320,
     384,  448,  512,  576,  640,  768,  896, 1024,
    1152, 1280, 1536, 1792, 2048, 2560, 3072, 4096
};

static llgo2_size_class g_size_classes[LLGO2_NUM_CLASSES];
static uint8_t          g_size_to_class_small[33]; // (size+7)>>3 for size <= 256
static uint8_t          g_size_to_class_med[65];   // (size+63)>>6 for size <= 4096
static bool             g_gc_tables_inited = false;

static inline uint64_t gc_now_ns(void) {
#if LLGO2_HAS_OS
    return (uint64_t)__llgo2_time_ns();
#else
    return 0;
#endif
}

static LLGO2_COLD_SIZE void gc_init_size_classes_locked(void) {
    if (__builtin_expect(g_gc_tables_inited, 1)) return;
    for (uint32_t c = 0; c < LLGO2_NUM_CLASSES; c++) {
        uint32_t es = k_class_sizes[c];
        uint16_t ns = (uint16_t)(LLGO2_SPAN_SIZE / es);
        uint16_t nw = (uint16_t)((ns + 63u) / 64u);
        uint32_t rem = ns & 63u;
        uint64_t lm = (rem == 0) ? ~0ULL : ((1ULL << rem) - 1ULL);
        uint32_t magic = (uint32_t)(((1ULL << 32) + (uint64_t)es - 1ULL) / (uint64_t)es);
        g_size_classes[c] = (llgo2_size_class){ es, ns, nw, lm, magic };
    }
    for (uint32_t i = 0; i <= 32; i++) {
        uint32_t sz = i * 8u;
        uint8_t sc = 0;
        while (sc + 1u < LLGO2_NUM_CLASSES && k_class_sizes[sc] < sz) sc++;
        g_size_to_class_small[i] = sc;
    }
    for (uint32_t i = 0; i <= 64; i++) {
        uint32_t sz = i * 64u;
        uint8_t sc = 0;
        while (sc + 1u < LLGO2_NUM_CLASSES && k_class_sizes[sc] < sz) sc++;
        g_size_to_class_med[i] = sc;
    }
    g_gc_tables_inited = true;
}

static inline uint8_t gc_size_to_class(size_t sz) {
    if (sz <= 256u) return g_size_to_class_small[(sz + 7u) >> 3];
    return g_size_to_class_med[(sz + 63u) >> 6];
}

// --- OS Virtual Memory Helpers (zero libc malloc inside STW / mark workers) ---

static void* gc_mmap_alloc_bytes(size_t bytes) {
#if LLGO2_HAS_WINDOWS
    size_t sz = (bytes + 65535u) & ~(size_t)65535u;
    if (sz == 0) sz = 65536u;
    // VirtualAlloc returns 64 KiB-aligned zeroed memory (always 8 KiB span-aligned!).
    return VirtualAlloc(NULL, sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#elif (defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    size_t sz = (bytes + 16383u) & ~(size_t)16383u;
    if (sz == 0) sz = 16384u;
    void* p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED) return NULL;
    if (__builtin_expect(((uintptr_t)p & (LLGO2_SPAN_SIZE - 1u)) == 0u, 1)) {
        return p;
    }
    // On 4 KiB page OSes (Linux arm64/amd64, macOS amd64), mmap may land on an
    // odd 4 KiB page. Over-allocate by LLGO2_SPAN_SIZE (8 KiB) and unmap slack
    // so every span base aligns strictly with the 8 KiB radix page table!
    munmap(p, sz);
    size_t over = sz + LLGO2_SPAN_SIZE;
    uint8_t* raw = (uint8_t*)mmap(NULL, over, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (raw == MAP_FAILED) return NULL;
    uintptr_t u = (uintptr_t)raw;
    uintptr_t aligned = (u + LLGO2_SPAN_SIZE - 1u) & LLGO2_SPAN_MASK;
    size_t lead = (size_t)(aligned - u);
    size_t trail = LLGO2_SPAN_SIZE - lead;
    if (lead > 0) munmap(raw, lead);
    if (trail > 0) munmap((uint8_t*)aligned + sz, trail);
    return (void*)aligned;
#else
    void* p = NULL;
    size_t sz = (bytes + LLGO2_SPAN_SIZE - 1u) & ~(size_t)(LLGO2_SPAN_SIZE - 1u);
    if (sz == 0) sz = LLGO2_SPAN_SIZE;
    if (posix_memalign(&p, LLGO2_SPAN_SIZE, sz) != 0) return NULL;
    memset(p, 0, sz);
    return p;
#endif
}

static void gc_mmap_free_bytes(void* p, size_t bytes) {
    if (!p) return;
#if LLGO2_HAS_WINDOWS
    (void)bytes;
    VirtualFree(p, 0, MEM_RELEASE);
#elif (defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    size_t sz = (bytes + 16383u) & ~(size_t)16383u;
    if (sz == 0) sz = 16384u;
    munmap(p, sz);
#else
    (void)bytes;
    free(p);
#endif
}

// --- Span & Arena Chunk Structures ---

#define LLGO2_SCAN_KIND_BM64   0u
#define LLGO2_SCAN_KIND_GCBYTE 1u
#define LLGO2_SCAN_KIND_REPEAT 2u

typedef struct llgo2_scan_slot {
    union {
        uint64_t       bitmap;
        const uint8_t* gcdata;
        const void*    elem_rt;
    };
    uint32_t ptrdata;
    uint32_t kind;
} llgo2_scan_slot;

typedef struct llgo2_gc_chunk {
    struct llgo2_gc_chunk* next;
    uintptr_t              base;
    size_t                 size;
    size_t                 bump_off;
    uint32_t               live_spans;
    uint32_t               _pad;
} llgo2_gc_chunk;

// Coalescing 4 MiB page-run chunk for multi-page large spans (1..64 pages = 8..512 KiB).
typedef struct llgo2_page_chunk {
    struct llgo2_page_chunk* next;
    void*                    raw_base;
    size_t                   raw_size;
    uintptr_t                base;
    uint64_t                 free_bits[LLGO2_PAGE_CHUNK_WORDS];      // 1 = free 8 KiB page
    uint64_t                 zero_bits[LLGO2_PAGE_CHUNK_WORDS];      // 1 = OS-fresh zeroed page
    uint64_t                 scavenged_bits[LLGO2_PAGE_CHUNK_WORDS]; // 1 = advised reusable/dontneed
    uint16_t                 total_pages;
    uint16_t                 free_pages;
    uint16_t                 idle_cycles;
    uint16_t                 _pad;
} llgo2_page_chunk;

typedef struct llgo2_gc_span {
    uintptr_t              base;
    struct llgo2_gc_span*  all_next;    // Used for dead/empty lists & large-cache chains
    struct llgo2_gc_span*  bin_next;    // Used for partial/free/high-VA chains
    union {
        llgo2_gc_chunk*    chunk;       // Owning chunk for small spans
        llgo2_page_chunk*  page_chunk;  // Owning coalescing page chunk for large spans (<= 512 KiB)
    };
    size_t                 elem_size;   // Size-class slot size (small) or exact size (large)
    size_t                 npages;      // 1 for small spans; ceil(size/8192) for large spans
    uint32_t               div_magic;   // Reciprocal for O(1) (addr-base)/elem_size
    uint16_t               n_slots;     // 1..1024 for small; 1 for large
    uint16_t               n_words;     // 1..16 for small
    uint16_t               scan_word;   // Next alloc_bits word cursor with free slots
    uint16_t               live_count;  // Surviving objects after last sweep
    uint16_t               sweep_freed; // Freed objects counted during parallel sweep pass
    uint16_t               page_idx;    // Starting page index in page_chunk (large spans)
    uint16_t               scan_bm8_cap;
    uint16_t               scan_slots_cap;
    uint16_t               mprof_cnt;   // Count of live objects in span tracked by mprof
    uint8_t                size_class;  // 0..31 for small
    uint8_t                bin;         // 0..63 for small
    uint8_t                is_scan;     // 1 if contains pointers
    uint8_t                is_large;    // 1 if dedicated multi-page span (> 4096 B)
    uint8_t                was_swept;   // 1 if recycled slots need zeroing on alloc
    uint8_t                large_marked;
    uint8_t                in_mcache;
    uint8_t                large_in_cache;
    uint8_t                large_is_zeroed; // 1 if all pages are OS-fresh zeroed (skip memset)
    uint8_t                large_scan_kind; // LLGO2_SCAN_KIND_*
    uint8_t                scavenged;       // 1 if free small span was madvise-reclaimed
    uint8_t                idle_cycles;     // GC cycles spent idle in free pool / large cache
    uint64_t               last_word_mask;
    uint64_t               cur_free_mask;
    // Large object exact pointer info (unused for small spans):
    int64_t                large_ptrdata;
    union {
        uint64_t           large_bitmap;
        const uint8_t*     large_gcdata;
        const void*        large_elem_rt;
    };
    // Small span out-of-band pointer metadata (NULL for noscan & 8B scan):
    uint8_t*               scan_bm8;    // sc 1..4 (16..64 B): 1 byte/slot
    llgo2_scan_slot*       scan_slots;  // sc 5..31 (80..4096 B): 16 bytes/slot
    // Inline bitmaps (256 bytes total for up to 1024 slots):
    uint64_t               alloc_bits[LLGO2_MAX_BM_WORDS];
    uint64_t               mark_bits[LLGO2_MAX_BM_WORDS];
} llgo2_gc_span;

static inline uint32_t gc_span_slot_of(const llgo2_gc_span* s, uintptr_t addr) {
    uint32_t off = (uint32_t)(addr - s->base);
    return (uint32_t)(((uint64_t)off * (uint64_t)s->div_magic) >> 32);
}

// --- O(1) 3-Level Lock-Free Radix Page Table (48-bit VA: 11 + 12 + 12 + 13 = 48 bits) ---

#define LLGO2_RADIX_L0_BITS 11u
#define LLGO2_RADIX_L1_BITS 12u
#define LLGO2_RADIX_L2_BITS 12u
#define LLGO2_RADIX_L0_SIZE (1u << LLGO2_RADIX_L0_BITS) // 2048
#define LLGO2_RADIX_L1_SIZE (1u << LLGO2_RADIX_L1_BITS) // 4096
#define LLGO2_RADIX_L2_SIZE (1u << LLGO2_RADIX_L2_BITS) // 4096

typedef struct {
    llgo2_gc_span* entries[LLGO2_RADIX_L2_SIZE];
} llgo2_radix_l2;

typedef struct {
    llgo2_radix_l2* entries[LLGO2_RADIX_L1_SIZE];
} llgo2_radix_l1;

static llgo2_radix_l1*   g_radix_root[LLGO2_RADIX_L0_SIZE];
static llgo2_gc_span*    g_high_va_spans = NULL; // Rare fallback for 57-bit VA Linux
static _Atomic uintptr_t g_gc_min_addr = ~(uintptr_t)0;
static _Atomic uintptr_t g_gc_max_addr = 0;

static void gc_radix_set_page_locked(uintptr_t addr, llgo2_gc_span* s) {
#if UINTPTR_MAX > 0xFFFFFFFFu
    if (__builtin_expect((addr >> 48) != 0, 0)) {
        return; // Handled by g_high_va_spans fallback
    }
#endif
    uintptr_t p = addr >> LLGO2_SPAN_SHIFT;
    size_t i0 = (size_t)((p >> (LLGO2_RADIX_L1_BITS + LLGO2_RADIX_L2_BITS)) & (LLGO2_RADIX_L0_SIZE - 1u));
    size_t i1 = (size_t)((p >> LLGO2_RADIX_L2_BITS) & (LLGO2_RADIX_L1_SIZE - 1u));
    size_t i2 = (size_t)(p & (LLGO2_RADIX_L2_SIZE - 1u));
    llgo2_radix_l1* l1 = g_radix_root[i0];
    if (!l1) {
        if (!s) return;
        l1 = (llgo2_radix_l1*)gc_mmap_alloc_bytes(sizeof(llgo2_radix_l1));
        if (!l1) return;
        __atomic_store_n(&g_radix_root[i0], l1, __ATOMIC_RELEASE);
    }
    llgo2_radix_l2* l2 = l1->entries[i1];
    if (!l2) {
        if (!s) return;
        l2 = (llgo2_radix_l2*)gc_mmap_alloc_bytes(sizeof(llgo2_radix_l2));
        if (!l2) return;
        __atomic_store_n(&l1->entries[i1], l2, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&l2->entries[i2], s, __ATOMIC_RELEASE);
}

static void gc_radix_register_span_locked(llgo2_gc_span* s) {
    uintptr_t lo = s->base;
    uintptr_t hi = s->base + s->npages * LLGO2_SPAN_SIZE;
#if UINTPTR_MAX > 0xFFFFFFFFu
    if (__builtin_expect((lo >> 48) != 0 || ((hi - 1u) >> 48) != 0, 0)) {
        s->bin_next = g_high_va_spans;
        __atomic_store_n(&g_high_va_spans, s, __ATOMIC_RELEASE);
    } else
#endif
    {
        for (size_t k = 0; k < s->npages; k++) {
            gc_radix_set_page_locked(lo + k * LLGO2_SPAN_SIZE, s);
        }
    }
    uintptr_t cur_min = atomic_load_explicit(&g_gc_min_addr, memory_order_relaxed);
    if (lo < cur_min) atomic_store_explicit(&g_gc_min_addr, lo, memory_order_release);
    uintptr_t cur_max = atomic_load_explicit(&g_gc_max_addr, memory_order_relaxed);
    if (hi > cur_max) atomic_store_explicit(&g_gc_max_addr, hi, memory_order_release);
}

static void gc_radix_unregister_span_locked(llgo2_gc_span* s) {
    uintptr_t lo = s->base;
#if UINTPTR_MAX > 0xFFFFFFFFu
    uintptr_t hi = lo + s->npages * LLGO2_SPAN_SIZE;
    if (__builtin_expect((lo >> 48) != 0 || ((hi - 1u) >> 48) != 0, 0)) {
        llgo2_gc_span** pp = &g_high_va_spans;
        while (*pp) {
            if (*pp == s) { *pp = s->bin_next; break; }
            pp = &(*pp)->bin_next;
        }
        return;
    }
#endif
    for (size_t k = 0; k < s->npages; k++) {
        gc_radix_set_page_locked(lo + k * LLGO2_SPAN_SIZE, NULL);
    }
}

static __attribute__((always_inline)) inline llgo2_gc_span* gc_span_of_impl(uintptr_t addr, int mem_order) {
#if UINTPTR_MAX > 0xFFFFFFFFu
    if (__builtin_expect((addr >> 48) != 0, 0)) {
        for (llgo2_gc_span* s = __atomic_load_n(&g_high_va_spans, mem_order); s != NULL; s = s->bin_next) {
            if (addr >= s->base && addr < s->base + s->npages * LLGO2_SPAN_SIZE) return s;
        }
        return NULL;
    }
#endif
    uintptr_t p = addr >> LLGO2_SPAN_SHIFT;
    size_t i0 = (size_t)((p >> (LLGO2_RADIX_L1_BITS + LLGO2_RADIX_L2_BITS)) & (LLGO2_RADIX_L0_SIZE - 1u));
    llgo2_radix_l1* l1 = __atomic_load_n(&g_radix_root[i0], mem_order);
    if (__builtin_expect(!l1, 0)) return NULL;
    size_t i1 = (size_t)((p >> LLGO2_RADIX_L2_BITS) & (LLGO2_RADIX_L1_SIZE - 1u));
    llgo2_radix_l2* l2 = __atomic_load_n(&l1->entries[i1], mem_order);
    if (__builtin_expect(!l2, 0)) return NULL;
    size_t i2 = (size_t)(p & (LLGO2_RADIX_L2_SIZE - 1u));
    return __atomic_load_n(&l2->entries[i2], mem_order);
}

static inline llgo2_gc_span* gc_span_of(uintptr_t addr) {
    uintptr_t lo = atomic_load_explicit(&g_gc_min_addr, memory_order_relaxed);
    uintptr_t hi = atomic_load_explicit(&g_gc_max_addr, memory_order_relaxed);
    if (__builtin_expect(addr < lo || addr >= hi, 0)) return NULL;
    return gc_span_of_impl(addr, __ATOMIC_ACQUIRE);
}

// Fast relaxed radix lookup for GC marking where [min_addr, max_addr) was checked
// and STW / work-buffer acquire already ordered prior radix table publications.
static inline llgo2_gc_span* gc_span_of_mark(uintptr_t addr) {
    return gc_span_of_impl(addr, __ATOMIC_RELAXED);
}

// --- Global Heap State, Span Vector, Large-Span Cache & Per-Thread Cache ---

#define LLGO2_TLAB_NUM_SC   9u  // sc 0..8: 8..128 B noscan, 8..64 B (sc 0..4) scan
#define LLGO2_TLAB_NUM_BINS (LLGO2_TLAB_NUM_SC * 2u) // 18 bins: bin = sc*2 + is_scan

// Fixed 32-byte inline bump-pointer TLAB bin layout (must match run_inline_tlab_alloc in cshim_session.cpp).
typedef struct llgo2_tlab_bin {
    uint8_t*       ptr;      // +0:  next pre-zeroed slot (ptr < end => fast-path hit)
    uint8_t*       end;      // +8:  end of contiguous pre-allocated run in span
    uint8_t*       meta_ptr; // +16: &span->scan_bm8[slot] (sc 1..4) or &span->scan_slots[slot] (sc 5..8)
    llgo2_gc_span* span;     // +24: owning span (for STW tail flush)
} llgo2_tlab_bin;

typedef struct __attribute__((aligned(64))) llgo2_tls_mcache {
    struct llgo2_tls_mcache* next;           // +0
    _Atomic uint32_t         in_alloc;       // +8:  1 during fast-path bit/tlab update (STW checks == 0)
    uint32_t                 wb_len;         // +12: buffered pointers in wb_buf
    llgo2_tlab_bin           tlab[LLGO2_TLAB_NUM_BINS]; // +16: inline LLVM IR TLAB fast bins
    _Atomic uint64_t         pending_allocs; // Exact unflushed alloc count (incl. TLAB batch)
    _Atomic uint64_t         pending_bytes;  // Exact unflushed alloc bytes (incl. TLAB batch)
    int64_t                  since_flush_bytes;
    llgo2_gc_span*           active[LLGO2_NUM_BINS];
    llgo2_gc_span*           bin_reserve[LLGO2_NUM_BINS]; // Lock-free per-M reserve spans for sc >= 18
    llgo2_gc_span*           large_cache[LLGO2_MCACHE_LARGE_MAX_PGS + 1u];
    void*                    wb_buf[LLGO2_WB_BUF_CAP];
    void*                    wb_wbuf;
    int64_t                  mprof_next_sample;
    int64_t                  mprof_last_rate;
} llgo2_tls_mcache;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(offsetof(llgo2_tls_mcache, in_alloc) == 8, "llgo2_tls_mcache.in_alloc ABI offset");
_Static_assert(offsetof(llgo2_tls_mcache, tlab) == 16, "llgo2_tls_mcache.tlab ABI offset");
_Static_assert(sizeof(llgo2_scan_slot) == 16, "llgo2_scan_slot ABI size");
_Static_assert(offsetof(llgo2_scan_slot, bitmap) == 0, "llgo2_scan_slot.bitmap ABI offset");
_Static_assert(offsetof(llgo2_scan_slot, ptrdata) == 8, "llgo2_scan_slot.ptrdata ABI offset");
_Static_assert(offsetof(llgo2_scan_slot, kind) == 12, "llgo2_scan_slot.kind ABI offset");
_Static_assert(sizeof(llgo2_tlab_bin) == 32, "llgo2_tlab_bin ABI size");
#endif

typedef struct llgo2_gc_global {
    void*    addr;
    int64_t  ptrdata;
    uint64_t bitmap;
} llgo2_gc_global;

// Contiguous span vector (mmap-backed, zero libc malloc during STW).
static llgo2_gc_span**   g_gc_spans = NULL;
static size_t            g_gc_span_count = 0;
static size_t            g_gc_span_cap = 0;
static size_t            g_gc_span_cap_bytes = 0;

typedef struct __attribute__((aligned(64))) {
    llgo2_fast_mutex mu;
} llgo2_bin_lock;

static llgo2_bin_lock    g_bin_locks[LLGO2_NUM_BINS];
static llgo2_gc_span*    g_gc_partial_spans[LLGO2_NUM_BINS];
static llgo2_gc_span*    g_gc_free_spans = NULL;
static uint32_t          g_gc_free_span_count = 0;
static llgo2_gc_span*    g_gc_span_struct_free = NULL;
static llgo2_gc_span*    g_gc_large_cache[LLGO2_LARGE_CACHE_MAX_PGS + 1u];
static size_t            g_gc_large_cache_bytes = 0;
static llgo2_page_chunk* g_page_chunks = NULL;
static size_t            g_page_free_pages = 0;
static llgo2_gc_chunk*   g_gc_chunks = NULL;
static llgo2_gc_chunk*   g_gc_cur_chunk = NULL;
static size_t            g_gc_next_chunk_size = LLGO2_CHUNK_MIN;
static llgo2_tls_mcache* g_gc_mcaches = NULL;
#define tls_gc_mcache (*(llgo2_tls_mcache**)&__llgo2_tls_mc)

static int64_t           g_gc_freed_objs = 0;
static _Atomic int64_t   g_gc_cycles = 0;
static _Atomic int64_t   g_gc_alloc_since_gc = 0;
static _Atomic int64_t   g_gc_next_threshold = 4 * 1024 * 1024;
static _Atomic int32_t   g_gc_percent = 100;
static _Atomic int64_t   g_gc_mem_limit = INT64_MAX;
static _Atomic int32_t   g_gc_env_inited = 0;
static _Atomic int64_t   g_gc_live_bytes_atomic = 0;
static _Atomic int64_t   g_gc_heap_sys_atomic = 0;
static _Atomic uint32_t  g_gc_in_progress = 0;
static _Atomic uint32_t  g_gc_alloc_black = 0;
#define LLGO2_FORK_STW_WANT 0x80000000u
static _Atomic uint32_t  g_gc_fork_state = 0; // Bit 31: STW wants/holds gate; bits 0..30: active forks
static int32_t           g_gc_conc_mode = -1; // -1 = uninited, 0 = disabled, 1 = enabled

// STW pause telemetry (nanoseconds).
static _Atomic uint64_t  g_gc_pause_total_ns = 0;
static _Atomic uint64_t  g_gc_pause_max_ns = 0;
static _Atomic uint64_t  g_gc_pause_last_ns = 0;
static uint64_t          g_gc_pause_ring[256];

void __llgo2_gc_collect(void);
static void gc_trigger_auto_gc(void);

static llgo2_gc_global*  g_gc_globals = NULL;
static int64_t           g_gc_num_globals = 0;
static int64_t           g_gc_cap_globals = 0;

static LLGO2_TLS int64_t tls_mprof_next_sample = 0;
static LLGO2_TLS int64_t tls_mprof_last_rate = 0;

static void gc_spans_push_locked(llgo2_gc_span* s) {
    if (__builtin_expect(g_gc_span_count >= g_gc_span_cap, 0)) {
        size_t old_bytes = g_gc_span_cap_bytes;
        size_t new_bytes = old_bytes < (16u * 1024u) ? (16u * 1024u) : (old_bytes * 2u);
        llgo2_gc_span** nv = (llgo2_gc_span**)gc_mmap_alloc_bytes(new_bytes);
        if (!nv) {
            fprintf(stderr, "fatal error: out of memory growing GC span table\n");
            abort();
        }
        if (g_gc_spans && g_gc_span_count > 0) {
            memcpy(nv, g_gc_spans, g_gc_span_count * sizeof(llgo2_gc_span*));
        }
        gc_mmap_free_bytes(g_gc_spans, old_bytes);
        g_gc_spans = nv;
        g_gc_span_cap_bytes = new_bytes;
        g_gc_span_cap = new_bytes / sizeof(llgo2_gc_span*);
    }
    g_gc_spans[g_gc_span_count++] = s;
}

static inline void gc_record_cycle_pause(uint64_t cycle_idx, uint64_t stw1_ns, uint64_t stw2_ns) {
    uint64_t total = stw1_ns + stw2_ns;
    uint64_t single_max = stw1_ns > stw2_ns ? stw1_ns : stw2_ns;
    atomic_fetch_add_explicit(&g_gc_pause_total_ns, total, memory_order_relaxed);
    atomic_store_explicit(&g_gc_pause_last_ns, total, memory_order_relaxed);
    uint64_t prev_max = atomic_load_explicit(&g_gc_pause_max_ns, memory_order_relaxed);
    while (single_max > prev_max &&
           !atomic_compare_exchange_weak_explicit(&g_gc_pause_max_ns, &prev_max, single_max,
                                                  memory_order_relaxed, memory_order_relaxed)) {
    }
    g_gc_pause_ring[(cycle_idx - 1u) & 255u] = total;
}

void __llgo2_gc_pause_stats(uint64_t* total_ns, uint64_t* max_ns, uint64_t* last_ns, uint64_t* ring256) {
    if (total_ns) *total_ns = atomic_load_explicit(&g_gc_pause_total_ns, memory_order_relaxed);
    if (max_ns) *max_ns = atomic_load_explicit(&g_gc_pause_max_ns, memory_order_relaxed);
    if (last_ns) *last_ns = atomic_load_explicit(&g_gc_pause_last_ns, memory_order_relaxed);
    if (ring256) memcpy(ring256, g_gc_pause_ring, sizeof(g_gc_pause_ring));
}

// --- Out-of-Band MProf Side Hash Table (0 bytes overhead on unsampled objects) ---

typedef struct {
    void*    obj;
    uint32_t bucket; // 0 = empty, 0xFFFFFFFF = tombstone, else 1-based bucket ID
    uint32_t _pad;
} llgo2_mprof_ht_entry;

static llgo2_mprof_ht_entry* g_mprof_ht = NULL;
static size_t                g_mprof_ht_cap = 0;
static size_t                g_mprof_ht_used = 0;
static size_t                g_mprof_ht_live = 0;
static llgo2_fast_mutex      g_mprof_ht_mu = { 0 };

static inline size_t gc_ptr_hash(void* p) { return coro_frame_hash(p); }

static LLGO2_COLD_SIZE void gc_mprof_ht_rehash_locked(size_t ncap) {
    llgo2_mprof_ht_entry* nt = (llgo2_mprof_ht_entry*)gc_mmap_alloc_bytes(ncap * sizeof(llgo2_mprof_ht_entry));
    if (!nt) return;
    size_t mask = ncap - 1u;
    size_t live = 0;
    for (size_t i = 0; i < g_mprof_ht_cap; i++) {
        uint32_t b = g_mprof_ht[i].bucket;
        if (b == 0 || b == 0xFFFFFFFFu) continue;
        size_t idx = gc_ptr_hash(g_mprof_ht[i].obj) & mask;
        while (nt[idx].bucket != 0) idx = (idx + 1u) & mask;
        nt[idx].obj = g_mprof_ht[i].obj;
        nt[idx].bucket = b;
        live++;
    }
    if (g_mprof_ht) gc_mmap_free_bytes(g_mprof_ht, g_mprof_ht_cap * sizeof(llgo2_mprof_ht_entry));
    g_mprof_ht = nt;
    g_mprof_ht_cap = ncap;
    g_mprof_ht_used = live;
    g_mprof_ht_live = live;
}

static LLGO2_COLD_SIZE void gc_mprof_ht_insert(void* obj, uint32_t bucket) {
    if (!obj || bucket == 0) return;
    llgo2_fast_lock(&g_mprof_ht_mu);
    if (g_mprof_ht_cap == 0) {
        gc_mprof_ht_rehash_locked(256u);
    } else if ((g_mprof_ht_used + 1u) * 2u >= g_mprof_ht_cap) {
        size_t ncap = (g_mprof_ht_live * 4u > g_mprof_ht_cap) ? (g_mprof_ht_cap * 2u) : g_mprof_ht_cap;
        if (ncap < 256u) ncap = 256u;
        gc_mprof_ht_rehash_locked(ncap);
    }
    if (g_mprof_ht_cap > 0) {
        size_t mask = g_mprof_ht_cap - 1u;
        size_t idx = gc_ptr_hash(obj) & mask;
        size_t first_tomb = (size_t)-1;
        for (size_t p = 0; p < g_mprof_ht_cap; p++) {
            uint32_t b = g_mprof_ht[idx].bucket;
            if (b == 0) {
                size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
                g_mprof_ht[dst].obj = obj;
                g_mprof_ht[dst].bucket = bucket;
                if (first_tomb == (size_t)-1) g_mprof_ht_used++;
                g_mprof_ht_live++;
                break;
            }
            if (b == 0xFFFFFFFFu && first_tomb == (size_t)-1) {
                first_tomb = idx;
            } else if (b != 0xFFFFFFFFu && g_mprof_ht[idx].obj == obj) {
                g_mprof_ht[idx].bucket = bucket;
                break;
            }
            idx = (idx + 1u) & mask;
        }
    }
    llgo2_fast_unlock(&g_mprof_ht_mu);
}

// Called ONLY during STW (zero allocations, zero locks needed).
static LLGO2_COLD_SIZE bool gc_mprof_free_stw(void* obj) {
    if (!obj || g_mprof_ht_cap == 0 || g_mprof_ht_live == 0) return false;
    size_t mask = g_mprof_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    for (size_t p = 0; p < g_mprof_ht_cap; p++) {
        uint32_t b = g_mprof_ht[idx].bucket;
        if (b == 0) return false;
        if (b != 0xFFFFFFFFu && g_mprof_ht[idx].obj == obj) {
            if (g_mprof_record_free_stw_fn) g_mprof_record_free_stw_fn(b);
            g_mprof_ht[idx].bucket = 0xFFFFFFFFu;
            g_mprof_ht[idx].obj = NULL;
            g_mprof_ht_live--;
            return true;
        }
        idx = (idx + 1u) & mask;
    }
    return false;
}

static inline void gc_hard_lock(void) {
#if LLGO2_HAS_OS
    llgo2_fast_lock(&g_gc_mu);
    LLGO2_TSAN_ACQUIRE(&g_gc_mu);
#endif
}

static inline void gc_hard_unlock(void) {
#if LLGO2_HAS_OS
    LLGO2_TSAN_RELEASE(&g_gc_mu);
    llgo2_fast_unlock(&g_gc_mu);
#endif
}

static int64_t gc_parse_mem_limit_env(const char* s) {
    if (!s || !*s) return INT64_MAX;
    if (strcmp(s, "off") == 0) return INT64_MAX;
    uint64_t val = 0;
    const char* p = s;
    if (*p < '0' || *p > '9') return INT64_MAX;
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (val > ((uint64_t)INT64_MAX - d) / 10u) return INT64_MAX;
        val = val * 10u + d;
        p++;
    }
    uint64_t mult = 1u;
    if (*p == '\0' || strcmp(p, "B") == 0) mult = 1u;
    else if (strcmp(p, "KiB") == 0) mult = 1024u;
    else if (strcmp(p, "MiB") == 0) mult = 1024u * 1024u;
    else if (strcmp(p, "GiB") == 0) mult = 1024u * 1024u * 1024u;
    else if (strcmp(p, "TiB") == 0) mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    else return INT64_MAX;
    if (val > (uint64_t)INT64_MAX / mult) return INT64_MAX;
    return (int64_t)(val * mult);
}

static void gc_init_env_once(void) {
    if (__builtin_expect(atomic_load_explicit(&g_gc_env_inited, memory_order_acquire) != 0, 1)) return;
    if (atomic_exchange_explicit(&g_gc_env_inited, 1, memory_order_acq_rel) == 0) {
        const char* gogc = getenv("GOGC");
        if (gogc && *gogc) {
            if (strcmp(gogc, "off") == 0) {
                atomic_store_explicit(&g_gc_percent, -1, memory_order_relaxed);
            } else {
                int v = atoi(gogc);
                atomic_store_explicit(&g_gc_percent, (int32_t)v, memory_order_relaxed);
            }
        }
        const char* ml = getenv("GOMEMLIMIT");
        if (ml && *ml) {
            int64_t lim = gc_parse_mem_limit_env(ml);
            atomic_store_explicit(&g_gc_mem_limit, lim, memory_order_relaxed);
        }
    }
}

static inline int64_t gc_compute_threshold(int64_t live_bytes, int32_t pct) {
    gc_init_env_once();
    int64_t limit = atomic_load_explicit(&g_gc_mem_limit, memory_order_relaxed);
    int64_t t = INT64_MAX;
    if (pct == 0) {
        t = 512 * 1024;
    } else if (pct > 0) {
        int64_t base = live_bytes < (4 * 1024 * 1024) ? (4 * 1024 * 1024) : live_bytes;
        if (pct > 1000000) {
            t = INT64_MAX / 2;
        } else {
            t = (base / 100) * (int64_t)pct;
            // Start concurrent marking slightly early (87.5% of GOGC headroom) once the live
            // heap exceeds 8 MiB so concurrent mark completes near live*(1+pct/100) without
            // overshooting peak RSS after startup bursts.
            if (live_bytes >= (8 * 1024 * 1024)) {
                t -= (t >> 3);
            }
            if (t < 4 * 1024 * 1024) t = 4 * 1024 * 1024;
        }
    }
    if (limit > 0 && limit < INT64_MAX) {
        // Soft GOMEMLIMIT pacer: keep live + headroom inside limit, with 256 KiB floor
        // to avoid degenerate continuous GC thrashing if live set itself exceeds limit.
        int64_t headroom = limit - live_bytes;
        if (headroom < 256 * 1024) headroom = 256 * 1024;
        if (headroom < t) t = headroom;
    }
    return t;
}

static void gc_bg_quiesce(void);

int32_t __llgo2_set_gc_percent(int32_t in) {
    gc_init_env_once();
    int32_t old = atomic_exchange_explicit(&g_gc_percent, in, memory_order_acq_rel);
    int64_t live = atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed);
    int64_t thresh = gc_compute_threshold(live, in);
    atomic_store_explicit(&g_gc_next_threshold, thresh, memory_order_release);
    if (in < 0) {
        gc_bg_quiesce();
    }
    return old;
}

int64_t __llgo2_set_memory_limit(int64_t in) {
    gc_init_env_once();
    int64_t old = atomic_load_explicit(&g_gc_mem_limit, memory_order_acquire);
    if (in >= 0) {
        old = atomic_exchange_explicit(&g_gc_mem_limit, in, memory_order_acq_rel);
        int64_t live = atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed);
        int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_relaxed);
        int64_t thresh = gc_compute_threshold(live, pct);
        atomic_store_explicit(&g_gc_next_threshold, thresh, memory_order_release);
    }
    return old;
}

static inline void gc_mcache_tlab_unused(const llgo2_tls_mcache* mc, uint64_t* out_objs, uint64_t* out_bytes) {
    uint64_t uobjs = 0, ubytes = 0;
    for (uint32_t b = 0; b < LLGO2_TLAB_NUM_BINS; b++) {
        uint8_t* p = __atomic_load_n(&mc->tlab[b].ptr, __ATOMIC_RELAXED);
        uint8_t* e = __atomic_load_n(&mc->tlab[b].end, __ATOMIC_RELAXED);
        if (p != NULL && e > p) {
            size_t rem = (size_t)(e - p);
            if (rem <= LLGO2_SPAN_SIZE) {
                size_t es = k_class_sizes[b >> 1];
                uobjs += (uint64_t)(rem / es);
                ubytes += (uint64_t)rem;
            }
        }
    }
    if (out_objs) *out_objs = uobjs;
    if (out_bytes) *out_bytes = ubytes;
}

static uint64_t gc_sum_pending_allocs(uint64_t* out_bytes) {
    uint64_t cnt = 0, bytes = 0;
    for (llgo2_tls_mcache* mc = __atomic_load_n(&g_gc_mcaches, __ATOMIC_ACQUIRE); mc != NULL; mc = mc->next) {
        uint64_t mc_cnt = atomic_load_explicit(&mc->pending_allocs, memory_order_relaxed);
        uint64_t mc_bytes = atomic_load_explicit(&mc->pending_bytes, memory_order_relaxed);
        uint64_t uobjs = 0, ubytes = 0;
        gc_mcache_tlab_unused(mc, &uobjs, &ubytes);
        cnt += (mc_cnt > uobjs) ? (mc_cnt - uobjs) : 0;
        bytes += (mc_bytes > ubytes) ? (mc_bytes - ubytes) : 0;
    }
    if (out_bytes) *out_bytes = bytes;
    return cnt;
}

// Reclaim all unused inline-TLAB tail slots back to their spans during STW
// (all mutators are suspended with in_alloc == 0).
static LLGO2_COLD_SIZE void gc_flush_mcache_tlab_stw(llgo2_tls_mcache* mc) {
    uint64_t uobjs = 0, ubytes = 0;
    for (uint32_t b = 0; b < LLGO2_TLAB_NUM_BINS; b++) {
        uint8_t* p = mc->tlab[b].ptr;
        uint8_t* e = mc->tlab[b].end;
        llgo2_gc_span* s = mc->tlab[b].span;
        if (s != NULL && p != NULL && e > p) {
            size_t es = s->elem_size;
            uint32_t unused = (uint32_t)((size_t)(e - p) / es);
            uint32_t first_slot = (uint32_t)(((uintptr_t)p - s->base) / es);
            uint32_t w = first_slot >> 6;
            uint32_t bit0 = first_slot & 63u;
            if (unused > 0 && w < s->n_words && bit0 + unused <= 64u) {
                uint64_t mask = (unused == 64u) ? ~0ULL : (((1ULL << unused) - 1ULL) << bit0);
                s->alloc_bits[w] &= ~mask;
                s->mark_bits[w] &= ~mask;
                if (w == s->scan_word) {
                    s->cur_free_mask |= mask;
                } else if (w < s->scan_word) {
                    s->scan_word = (uint16_t)w;
                    uint64_t valid = (w + 1u == s->n_words) ? s->last_word_mask : ~0ULL;
                    s->cur_free_mask = (~s->alloc_bits[w]) & valid;
                }
            }
            uobjs += unused;
            ubytes += (uint64_t)unused * (uint64_t)es;
        }
        mc->tlab[b].ptr = NULL;
        mc->tlab[b].end = NULL;
        mc->tlab[b].meta_ptr = NULL;
        mc->tlab[b].span = NULL;
    }
    if (uobjs > 0 || ubytes > 0) {
        uint64_t pc = atomic_load_explicit(&mc->pending_allocs, memory_order_relaxed);
        uint64_t pb = atomic_load_explicit(&mc->pending_bytes, memory_order_relaxed);
        atomic_store_explicit(&mc->pending_allocs, pc > uobjs ? (pc - uobjs) : 0, memory_order_relaxed);
        atomic_store_explicit(&mc->pending_bytes, pb > ubytes ? (pb - ubytes) : 0, memory_order_relaxed);
    }
}

uint64_t __llgo2_memstats_live_bytes(void) {
    int64_t live = atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed);
    int64_t since = atomic_load_explicit(&g_gc_alloc_since_gc, memory_order_relaxed);
    uint64_t pend = 0;
    (void)gc_sum_pending_allocs(&pend);
    if (live < 0) live = 0;
    if (since < 0) since = 0;
    return (uint64_t)live + (uint64_t)since + pend;
}

uint64_t __llgo2_memstats_heap_sys(void) {
    int64_t sys = atomic_load_explicit(&g_gc_heap_sys_atomic, memory_order_relaxed);
    uint64_t cur = __llgo2_memstats_live_bytes();
    return (sys > 0 && (uint64_t)sys > cur) ? (uint64_t)sys : cur;
}

void __llgo2_memstats(uint64_t* mallocs, uint64_t* frees, uint64_t* total_bytes) {
    uint64_t pend_bytes = 0;
    uint64_t pend_cnt = gc_sum_pending_allocs(&pend_bytes);
    if (mallocs) *mallocs = atomic_load_explicit(&g_llgo2_total_mallocs, memory_order_relaxed) + pend_cnt;
    if (frees) *frees = (uint64_t)g_gc_freed_objs;
    if (total_bytes) *total_bytes = atomic_load_explicit(&g_llgo2_total_alloc_bytes, memory_order_relaxed) + pend_bytes;
}

uint64_t __llgo2_memstats_mallocs(void) {
    return atomic_load_explicit(&g_llgo2_total_mallocs, memory_order_relaxed) + gc_sum_pending_allocs(NULL);
}
uint64_t __llgo2_memstats_frees(void) { return (uint64_t)g_gc_freed_objs; }
uint64_t __llgo2_memstats_bytes(void) {
    uint64_t pend_bytes = 0;
    (void)gc_sum_pending_allocs(&pend_bytes);
    return atomic_load_explicit(&g_llgo2_total_alloc_bytes, memory_order_relaxed) + pend_bytes;
}

// --- Span & Chunk Allocation (called under gc_hard_lock) ---

static LLGO2_COLD_SIZE __attribute__((noinline)) llgo2_tls_mcache* gc_alloc_mcache_slow(void) {
    llgo2_tls_mcache* mc = (llgo2_tls_mcache*)gc_mmap_alloc_bytes(sizeof(llgo2_tls_mcache));
    if (!mc) {
        fprintf(stderr, "fatal error: out of memory allocating GC mcache\n");
        abort();
    }
    tls_gc_mcache = mc;
    __llgo2_tls.gc_mcache = mc;
    gc_hard_lock();
    gc_init_size_classes_locked();
    if (g_gc_conc_mode < 0) {
        const char* env = getenv("LLGO2_GC_CONCURRENT");
        g_gc_conc_mode = (env && env[0] == '0') ? 0 : 1;
    }
    mc->next = g_gc_mcaches;
    __atomic_store_n(&g_gc_mcaches, mc, __ATOMIC_RELEASE);
    gc_hard_unlock();
    return mc;
}

static inline llgo2_tls_mcache* gc_get_mcache(void) {
    llgo2_tls_mcache* mc = tls_gc_mcache;
    if (__builtin_expect(mc != NULL, 1)) return mc;
    return gc_alloc_mcache_slow();
}

static LLGO2_COLD_SIZE __attribute__((noinline)) llgo2_gc_span* gc_alloc_span_slab_locked(void) {
    const size_t n = 64u;
    size_t sz = n * sizeof(llgo2_gc_span);
    llgo2_gc_span* arr = (llgo2_gc_span*)gc_mmap_alloc_bytes(sz);
    if (!arr) return NULL;
    for (size_t i = 1u; i < n; i++) {
        arr[i].all_next = g_gc_span_struct_free;
        g_gc_span_struct_free = &arr[i];
    }
    return &arr[0];
}

static inline llgo2_gc_span* gc_alloc_span_struct_locked(void) {
    llgo2_gc_span* s = g_gc_span_struct_free;
    if (__builtin_expect(s != NULL, 1)) {
        g_gc_span_struct_free = s->all_next;
        memset(s, 0, sizeof(llgo2_gc_span));
        return s;
    }
    return gc_alloc_span_slab_locked();
}

static inline void gc_free_span_struct_locked(llgo2_gc_span* s) {
    if (!s) return;
    if (s->scan_bm8) { free(s->scan_bm8); s->scan_bm8 = NULL; s->scan_bm8_cap = 0; }
    if (s->scan_slots) { free(s->scan_slots); s->scan_slots = NULL; s->scan_slots_cap = 0; }
    s->all_next = g_gc_span_struct_free;
    g_gc_span_struct_free = s;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) llgo2_page_chunk* gc_page_alloc_chunk_new_locked(void) {
    void* raw = gc_mmap_alloc_bytes(LLGO2_PAGE_CHUNK_BYTES);
    if (!raw) return NULL;
    llgo2_page_chunk* ch = (llgo2_page_chunk*)calloc(1, sizeof(llgo2_page_chunk));
    if (!ch) {
        gc_mmap_free_bytes(raw, LLGO2_PAGE_CHUNK_BYTES);
        return NULL;
    }
    ch->raw_base = raw;
    ch->raw_size = LLGO2_PAGE_CHUNK_BYTES;
    uintptr_t u = (uintptr_t)raw;
    if ((u & (LLGO2_SPAN_SIZE - 1u)) == 0u) {
        ch->base = u;
        ch->total_pages = LLGO2_PAGE_CHUNK_PGS;
        for (uint32_t w = 0; w < LLGO2_PAGE_CHUNK_WORDS; w++) {
            ch->free_bits[w] = ~0ULL;
            ch->zero_bits[w] = ~0ULL;
        }
    } else {
        ch->base = (u + LLGO2_SPAN_SIZE - 1u) & LLGO2_SPAN_MASK;
        ch->total_pages = LLGO2_PAGE_CHUNK_PGS - 1u;
        for (uint32_t w = 0; w < LLGO2_PAGE_CHUNK_WORDS; w++) {
            ch->free_bits[w] = ~0ULL;
            ch->zero_bits[w] = ~0ULL;
        }
        ch->free_bits[LLGO2_PAGE_CHUNK_WORDS - 1u] &= ~(1ULL << 63);
        ch->zero_bits[LLGO2_PAGE_CHUNK_WORDS - 1u] &= ~(1ULL << 63);
    }
    ch->free_pages = ch->total_pages;
    ch->idle_cycles = 0;
    ch->next = g_page_chunks;
    g_page_chunks = ch;
    g_page_free_pages += ch->total_pages;
    atomic_fetch_add_explicit(&g_gc_heap_sys_atomic, (int64_t)ch->raw_size, memory_order_relaxed);
    return ch;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) bool gc_page_alloc_existing_locked(
    size_t npages, bool warm_only, llgo2_page_chunk** out_chunk, uint16_t* out_pidx, bool* out_all_zero) {
    llgo2_page_chunk* chosen = NULL;
    int32_t found = -1;
    int max_pass = warm_only ? 1 : 2;
    for (int pass = 0; pass < max_pass && !chosen; pass++) {
        for (llgo2_page_chunk* ch = g_page_chunks; ch != NULL; ch = ch->next) {
            if ((size_t)ch->free_pages < npages) continue;
            if (npages == 1u) {
                for (uint32_t w = 0; w < LLGO2_PAGE_CHUNK_WORDS; w++) {
                    uint64_t fb = (pass == 0) ? (ch->free_bits[w] & ~ch->scavenged_bits[w]) : ch->free_bits[w];
                    if (fb != 0ULL) {
                        found = (int32_t)(w * 64u + (uint32_t)__builtin_ctzll(fb));
                        chosen = ch;
                        break;
                    }
                }
                if (found >= 0) break;
                continue;
            }
            uint32_t run_start = 0, run_len = 0;
            for (uint32_t w = 0; w < LLGO2_PAGE_CHUNK_WORDS; w++) {
                uint64_t fb = (pass == 0) ? (ch->free_bits[w] & ~ch->scavenged_bits[w]) : ch->free_bits[w];
                if (fb == ~0ULL) {
                    if (run_len == 0) run_start = w * 64u;
                    run_len += 64u;
                    if (run_len >= npages) { found = (int32_t)run_start; break; }
                    continue;
                }
                if (fb == 0ULL) {
                    run_len = 0;
                    continue;
                }
                if (run_len > 0) {
                    uint32_t lead = (uint32_t)__builtin_ctzll(~fb);
                    if (run_len + lead >= npages) { found = (int32_t)run_start; break; }
                }
                uint64_t rem = fb;
                while (rem != 0ULL) {
                    uint32_t b0 = (uint32_t)__builtin_ctzll(rem);
                    uint64_t shifted = rem >> b0;
                    uint32_t ones = (shifted == ~0ULL) ? (64u - b0) : (uint32_t)__builtin_ctzll(~shifted);
                    if (b0 + ones >= 64u) {
                        ones = 64u - b0;
                        if (ones >= npages) { found = (int32_t)(w * 64u + b0); break; }
                        run_start = w * 64u + b0;
                        run_len = ones;
                        break;
                    }
                    if (ones >= npages) { found = (int32_t)(w * 64u + b0); break; }
                    uint32_t next_pos = b0 + ones;
                    rem &= (~0ULL << next_pos);
                    run_len = 0;
                }
                if (found >= 0) break;
                if ((fb >> 63) == 0ULL) run_len = 0;
            }
            if (found >= 0) {
                chosen = ch;
                break;
            }
        }
    }
    if (!chosen) return false;
    uint32_t w = (uint32_t)found >> 6;
    uint32_t b = (uint32_t)found & 63u;
    uint32_t rem = (uint32_t)npages;
    bool all_zero = true;
    while (rem > 0) {
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ULL : (((1ULL << take) - 1ULL) << b);
        if ((chosen->zero_bits[w] & mask) != mask) all_zero = false;
        chosen->free_bits[w] &= ~mask;
        chosen->zero_bits[w] &= ~mask;
        chosen->scavenged_bits[w] &= ~mask;
        rem -= take;
        w++;
        b = 0;
    }
    chosen->free_pages -= (uint16_t)npages;
    chosen->idle_cycles = 0;
    g_page_free_pages -= npages;
    *out_chunk = chosen;
    *out_pidx = (uint16_t)found;
    if (out_all_zero) *out_all_zero = all_zero;
    return true;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) bool gc_page_alloc_locked(size_t npages, llgo2_page_chunk** out_chunk, uint16_t* out_pidx, bool* out_all_zero) {
    if (gc_page_alloc_existing_locked(npages, false, out_chunk, out_pidx, out_all_zero)) {
        return true;
    }
    llgo2_page_chunk* chosen = gc_page_alloc_chunk_new_locked();
    if (!chosen) return false;
    uint32_t w = 0, b = 0;
    uint32_t rem = (uint32_t)npages;
    while (rem > 0) {
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ULL : (((1ULL << take) - 1ULL) << b);
        chosen->free_bits[w] &= ~mask;
        chosen->zero_bits[w] &= ~mask;
        chosen->scavenged_bits[w] &= ~mask;
        rem -= take;
        w++;
        b = 0;
    }
    chosen->free_pages -= (uint16_t)npages;
    chosen->idle_cycles = 0;
    g_page_free_pages -= npages;
    *out_chunk = chosen;
    *out_pidx = 0;
    if (out_all_zero) *out_all_zero = true;
    return true;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_page_free_locked(llgo2_page_chunk* ch, uint16_t pidx, size_t npages) {
    if (!ch || npages == 0) return;
    uint32_t w = (uint32_t)pidx >> 6;
    uint32_t b = (uint32_t)pidx & 63u;
    uint32_t rem = (uint32_t)npages;
    while (rem > 0) {
        uint32_t take = 64u - b;
        if (take > rem) take = rem;
        uint64_t mask = (take == 64u) ? ~0ULL : (((1ULL << take) - 1ULL) << b);
        ch->free_bits[w] |= mask;
        rem -= take;
        w++;
        b = 0;
    }
    ch->free_pages += (uint16_t)npages;
    g_page_free_pages += npages;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) llgo2_gc_span* gc_alloc_raw_small_span_locked(void) {
    if (g_gc_free_spans) {
        llgo2_gc_span* s = g_gc_free_spans;
        g_gc_free_spans = s->bin_next;
        g_gc_free_span_count--;
        s->bin_next = NULL;
        if (s->chunk) s->chunk->live_spans++;
#if defined(__linux__) && LLGO2_HAS_PTHREAD
        // Linux MADV_DONTNEED guarantees zero-filled demand pages on next touch.
        s->was_swept = s->scavenged ? 0 : 1;
#else
        s->was_swept = 1;
#endif
        s->scavenged = 0;
        s->idle_cycles = 0;
        return s;
    }
    if (!g_gc_cur_chunk || g_gc_cur_chunk->bump_off + LLGO2_SPAN_SIZE > g_gc_cur_chunk->size) {
        size_t csz = g_gc_next_chunk_size;
        void* raw = gc_mmap_alloc_bytes(csz);
        if (!raw) return NULL;
        llgo2_gc_chunk* ch = (llgo2_gc_chunk*)calloc(1, sizeof(llgo2_gc_chunk));
        if (!ch) {
            gc_mmap_free_bytes(raw, csz);
            return NULL;
        }
        ch->base = (uintptr_t)raw;
        ch->size = csz;
        ch->bump_off = 0;
        ch->live_spans = 0;
        ch->next = g_gc_chunks;
        g_gc_chunks = ch;
        g_gc_cur_chunk = ch;
        if (g_gc_next_chunk_size < LLGO2_CHUNK_MAX) {
            g_gc_next_chunk_size *= 2u;
            if (g_gc_next_chunk_size > LLGO2_CHUNK_MAX) g_gc_next_chunk_size = LLGO2_CHUNK_MAX;
        }
        atomic_fetch_add_explicit(&g_gc_heap_sys_atomic, (int64_t)csz, memory_order_relaxed);
    }
    llgo2_gc_span* s = gc_alloc_span_struct_locked();
    if (!s) return NULL;
    s->base = g_gc_cur_chunk->base + g_gc_cur_chunk->bump_off;
    g_gc_cur_chunk->bump_off += LLGO2_SPAN_SIZE;
    g_gc_cur_chunk->live_spans++;
    s->chunk = g_gc_cur_chunk;
    s->npages = 1;
    s->was_swept = 0; // Fresh mmap page is guaranteed zeroed by OS!
    return s;
}

static LLGO2_COLD_SIZE __attribute__((noinline)) llgo2_gc_span* gc_acquire_fresh_span_for_bin_locked(uint8_t sc, uint8_t is_scan) {
    uint8_t bin = (uint8_t)(sc * 2u + is_scan);
    llgo2_gc_span* s = gc_alloc_raw_small_span_locked();
    if (!s) return NULL;
    const llgo2_size_class* info = &g_size_classes[sc];
    s->elem_size = info->elem_size;
    s->npages = 1;
    s->div_magic = info->div_magic;
    s->n_slots = info->n_slots;
    s->n_words = info->n_words;
    s->last_word_mask = info->last_word_mask;
    s->size_class = sc;
    s->bin = bin;
    s->is_scan = is_scan;
    s->is_large = 0;
    s->mprof_cnt = 0;
    s->in_mcache = 1;
    s->scan_word = 0;
    s->cur_free_mask = (info->n_words == 1) ? info->last_word_mask : ~0ULL;
    s->live_count = 0;
    s->sweep_freed = 0;
    memset(s->alloc_bits, 0, sizeof(s->alloc_bits));
    memset(s->mark_bits, 0, sizeof(s->mark_bits));
    if (is_scan) {
        if (sc >= 1 && sc <= 4) {
            if (s->scan_bm8_cap < info->n_slots) {
                free(s->scan_bm8);
                s->scan_bm8 = (uint8_t*)calloc(info->n_slots, 1);
                if (!s->scan_bm8) { s->scan_bm8_cap = 0; return NULL; }
                s->scan_bm8_cap = info->n_slots;
            } else {
                memset(s->scan_bm8, 0, info->n_slots);
            }
        } else if (sc >= 5) {
            if (s->scan_slots_cap < info->n_slots) {
                free(s->scan_slots);
                s->scan_slots = (llgo2_scan_slot*)calloc(info->n_slots, sizeof(llgo2_scan_slot));
                if (!s->scan_slots) { s->scan_slots_cap = 0; return NULL; }
                s->scan_slots_cap = info->n_slots;
            } else {
                memset(s->scan_slots, 0, (size_t)info->n_slots * sizeof(llgo2_scan_slot));
            }
        }
    }
    gc_spans_push_locked(s);
    gc_radix_register_span_locked(s);
    return s;
}

static inline void gc_zero_small_slot(void* ptr, size_t es) {
    if (__builtin_expect(es <= 64u, 1)) {
        uint64_t* p = (uint64_t*)ptr;
        p[0] = 0;
        if (es > 8u)  { p[1] = 0; }
        if (es > 16u) { p[2] = 0; p[3] = 0; }
        if (es > 32u) { p[4] = 0; p[5] = 0; }
        if (es > 48u) { p[6] = 0; p[7] = 0; }
        return;
    }
    if (es <= 128u) {
        uint64_t* p = (uint64_t*)ptr;
        p[0] = 0; p[1] = 0; p[2] = 0; p[3] = 0;
        p[4] = 0; p[5] = 0; p[6] = 0; p[7] = 0;
        p[8] = 0; p[9] = 0;
        if (es > 80u)  { p[10] = 0; p[11] = 0; }
        if (es > 96u)  { p[12] = 0; p[13] = 0; }
        if (es > 112u) { p[14] = 0; p[15] = 0; }
        return;
    }
    memset(ptr, 0, es);
}

static inline void gc_record_scan_meta(llgo2_gc_span* s, uint32_t slot, int64_t ptrdata, uint64_t bitmap, uint8_t scan_kind) {
    if (s->size_class == 0) return; // 8-byte scan slot is always a single pointer
    if (s->size_class <= 4u && s->scan_bm8) {
        uint32_t nw = (uint32_t)((ptrdata + (int64_t)sizeof(void*) - 1) / (int64_t)sizeof(void*));
        uint8_t mask = (nw >= 8u) ? 0xFFu : (uint8_t)((1u << nw) - 1u);
        s->scan_bm8[slot] = (uint8_t)(bitmap & (uint64_t)mask);
    } else if (s->size_class >= 5u && s->scan_slots) {
        s->scan_slots[slot].bitmap = bitmap;
        s->scan_slots[slot].ptrdata = (uint32_t)ptrdata;
        s->scan_slots[slot].kind = (uint32_t)scan_kind;
    }
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_mprof_maybe_sample_slow(
    llgo2_tls_mcache* mc, void* obj, llgo2_gc_span* s, int64_t size, int64_t ptrdata, int64_t* rate_ptr) {
    if (__builtin_expect(tls_in_mprof ||
        atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 1)) return;
    int64_t rate = __atomic_load_n(rate_ptr, __ATOMIC_RELAXED);
    if (__builtin_expect(rate <= 0, 1)) return;
    int64_t prof_sz = (size <= 16 && ptrdata == 0) ? 16 : size;
    int64_t* last_rate = mc ? &mc->mprof_last_rate : &tls_mprof_last_rate;
    int64_t* next_samp = mc ? &mc->mprof_next_sample : &tls_mprof_next_sample;
    if (__builtin_expect(rate != *last_rate, 0)) {
        *last_rate = rate;
        *next_samp = g_mprof_next_sample_fn(rate);
    }
    *next_samp -= prof_sz;
    if (__builtin_expect(*next_samp < 0, 0)) {
        *next_samp = g_mprof_next_sample_fn(rate);
        uint32_t bid = g_mprof_record_alloc_fn(prof_sz);
        if (bid != 0) {
            if (s->mprof_cnt < 65535u) s->mprof_cnt++;
            gc_mprof_ht_insert(obj, bid);
        }
    }
}

static inline void gc_mprof_maybe_sample(llgo2_tls_mcache* mc, void* obj, llgo2_gc_span* s, int64_t size, int64_t ptrdata) {
    int64_t* rate_ptr = g_mprof_rate_ptr;
    if (__builtin_expect(rate_ptr == NULL, 0)) return;
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) return;
    int64_t rate = __atomic_load_n(rate_ptr, __ATOMIC_RELAXED);
    if (__builtin_expect(rate <= 0, 0)) return;
    int64_t prof_sz = (size <= 16 && ptrdata == 0) ? 16 : size;
    if (__builtin_expect(mc != NULL && rate == mc->mprof_last_rate && mc->mprof_next_sample >= prof_sz, 1)) {
        mc->mprof_next_sample -= prof_sz;
        return;
    }
    gc_mprof_maybe_sample_slow(mc, obj, s, size, ptrdata, rate_ptr);
}

static inline void gc_maybe_trigger_or_pace(int64_t since, int64_t thresh) {
    int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_relaxed);
    if (__builtin_expect(pct < 0 || since < thresh, 1)) return;
    if (__builtin_expect(g_mprof_rate_ptr != NULL && tls_in_mprof != 0, 0)) return;
    if (atomic_load_explicit(&g_gc_in_progress, memory_order_acquire) == 0u) {
        // Atomic CAS ensures at most one mutator triggers an auto-GC cycle per
        // threshold crossing, preventing duplicate back-to-back STW cycles.
        int64_t cur = atomic_load_explicit(&g_gc_alloc_since_gc, memory_order_relaxed);
        if (cur >= thresh &&
            atomic_compare_exchange_strong_explicit(&g_gc_alloc_since_gc, &cur, 0,
                memory_order_acq_rel, memory_order_relaxed)) {
            gc_trigger_auto_gc();
        }
    } else if (since >= thresh * 8) {
        // Light pacing only when mutators significantly outrun concurrent mark
        // (> 8x threshold), avoiding premature yields during normal multi-worker bursts
        // and avoiding long futex sleeps that inflate single-request max latency.
#if LLGO2_HAS_OS
        llgo2_os_yield();
#endif
    }
}

static __attribute__((noinline)) void gc_flush_mcache_accounting(llgo2_tls_mcache* mc, bool allow_gc) {
    uint64_t uobjs = 0, ubytes = 0;
    gc_mcache_tlab_unused(mc, &uobjs, &ubytes);
    uint64_t pend_cnt = atomic_load_explicit(&mc->pending_allocs, memory_order_relaxed);
    uint64_t pend_bytes = atomic_load_explicit(&mc->pending_bytes, memory_order_relaxed);
    uint64_t cnt = (pend_cnt > uobjs) ? (pend_cnt - uobjs) : 0;
    uint64_t bytes = (pend_bytes > ubytes) ? (pend_bytes - ubytes) : 0;
    atomic_store_explicit(&mc->pending_allocs, uobjs, memory_order_relaxed);
    atomic_store_explicit(&mc->pending_bytes, ubytes, memory_order_relaxed);
    mc->since_flush_bytes = 0;
    if (cnt > 0) atomic_fetch_add_explicit(&g_llgo2_total_mallocs, cnt, memory_order_relaxed);
    if (bytes > 0) {
        atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, bytes, memory_order_relaxed);
        int64_t since = atomic_fetch_add_explicit(&g_gc_alloc_since_gc, (int64_t)bytes, memory_order_relaxed) + (int64_t)bytes;
        if (allow_gc) {
            int64_t thresh = atomic_load_explicit(&g_gc_next_threshold, memory_order_relaxed);
            gc_maybe_trigger_or_pace(since, thresh);
        }
    }
}

static __attribute__((noinline)) llgo2_gc_span* gc_refill_bin_slow(llgo2_tls_mcache* mc, uint8_t sc, uint8_t is_scan) {
    uint8_t bin = (uint8_t)(sc * 2u + is_scan);
    int partial_extra = (sc >= 24u) ? 2 : 1;
    int fresh_extra = 0;

    // 1. Lock-free per-M reserve span pop (protected by mc->in_alloc against async STW).
#if LLGO2_HAS_OS
    if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
        llgo2_gc_wait_stw_done();
    }
#endif
    atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
    atomic_signal_fence(memory_order_acq_rel);
    llgo2_gc_span* r = mc->bin_reserve[bin];
    if (r != NULL) {
        mc->bin_reserve[bin] = r->bin_next;
        r->bin_next = NULL;
        mc->active[bin] = r;
        atomic_signal_fence(memory_order_release);
        atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
        return r;
    }
    atomic_signal_fence(memory_order_release);
    atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);

    // 2. Per-bin mcentral fast path: pop swept partial spans under fine-grained g_bin_locks[bin]
    //    without contending on the global gc_hard_lock!
    if (__atomic_load_n(&g_gc_partial_spans[bin], __ATOMIC_ACQUIRE) != NULL) {
        for (;;) {
#if LLGO2_HAS_OS
            if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
                llgo2_gc_wait_stw_done();
            }
#endif
            llgo2_fast_lock(&g_bin_locks[bin].mu);
#if LLGO2_HAS_OS
            if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
                llgo2_fast_unlock(&g_bin_locks[bin].mu);
                continue;
            }
#endif
            atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
            atomic_signal_fence(memory_order_acq_rel);
#if LLGO2_HAS_OS
            if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
                atomic_signal_fence(memory_order_release);
                atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
                llgo2_fast_unlock(&g_bin_locks[bin].mu);
                continue;
            }
#endif
            llgo2_gc_span* ps = g_gc_partial_spans[bin];
            if (ps != NULL) {
                LLGO2_TSAN_ACQUIRE(ps);
                g_gc_partial_spans[bin] = ps->bin_next;
                ps->bin_next = NULL;
                ps->in_mcache = 1;
                mc->active[bin] = ps;
                for (int k = 0; k < partial_extra && g_gc_partial_spans[bin] != NULL; k++) {
                    llgo2_gc_span* rs = g_gc_partial_spans[bin];
                    LLGO2_TSAN_ACQUIRE(rs);
                    g_gc_partial_spans[bin] = rs->bin_next;
                    rs->in_mcache = 1;
                    rs->bin_next = mc->bin_reserve[bin];
                    mc->bin_reserve[bin] = rs;
                }
            }
            atomic_signal_fence(memory_order_release);
            atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
            llgo2_fast_unlock(&g_bin_locks[bin].mu);
            if (ps != NULL) return ps;
            break;
        }
    }

    // 3. Slow path: carve fresh spans under gc_hard_lock (zero libc calloc!).
    gc_hard_lock();
    llgo2_gc_span* ns = gc_acquire_fresh_span_for_bin_locked(sc, is_scan);
    if (ns) {
        mc->active[bin] = ns;
        for (int k = 0; k < fresh_extra; k++) {
            llgo2_gc_span* rs = gc_acquire_fresh_span_for_bin_locked(sc, is_scan);
            if (!rs) break;
            rs->bin_next = mc->bin_reserve[bin];
            mc->bin_reserve[bin] = rs;
        }
    }
    gc_hard_unlock();
    if (!ns) {
        fprintf(stderr, "fatal error: out of memory allocating span for class %u\n", (unsigned)sc);
        abort();
    }
    return ns;
}

static llgo2_gc_span* gc_pop_or_alloc_large_span_locked(size_t npages, size_t map_bytes, bool* out_zero) {
    llgo2_gc_span* s = g_gc_large_cache[npages];
    if (s != NULL) {
        g_gc_large_cache[npages] = s->all_next;
        s->all_next = NULL;
        g_gc_large_cache_bytes -= map_bytes;
        *out_zero = (s->large_is_zeroed != 0);
        s->large_is_zeroed = 0;
        s->idle_cycles = 0;
        return s;
    }
    llgo2_page_chunk* pch = NULL;
    uint16_t pidx = 0;
    if (!gc_page_alloc_locked(npages, &pch, &pidx, out_zero)) return NULL;
    s = gc_alloc_span_struct_locked();
    if (!s) {
        gc_page_free_locked(pch, pidx, npages);
        return NULL;
    }
    s->base = pch->base + (uintptr_t)pidx * LLGO2_SPAN_SIZE;
    s->page_chunk = pch;
    s->page_idx = pidx;
    s->npages = npages;
    s->n_slots = 1;
    s->is_large = 1;
    return s;
}

static inline void gc_init_large_span_fields(llgo2_gc_span* s, size_t elem_size, uint8_t is_scan,
                                             uint8_t in_cache, uint8_t is_zeroed,
                                             int64_t ptrdata, uint64_t bitmap, uint8_t scan_kind) {
    s->elem_size = elem_size;
    s->is_scan = is_scan;
    s->is_large = 1;
    s->large_in_cache = in_cache;
    s->large_is_zeroed = is_zeroed;
    s->large_scan_kind = is_scan ? scan_kind : LLGO2_SCAN_KIND_BM64;
    s->large_ptrdata = is_scan ? ptrdata : 0;
    s->large_bitmap = is_scan ? bitmap : 0;
    s->mprof_cnt = 0;
}

static inline void gc_publish_large_span_locked(llgo2_gc_span* s, bool mark_black) {
    s->large_marked = (mark_black && atomic_load_explicit(&g_gc_alloc_black, memory_order_acquire)) ? 1u : 0u;
    gc_spans_push_locked(s);
    gc_radix_register_span_locked(s);
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void* gc_alloc_large_slow(
    int64_t size, int64_t ptrdata, uint64_t bitmap, uint8_t scan_kind, uint8_t is_scan, bool zero_mem, bool* out_zeroed) {
    if (out_zeroed) *out_zeroed = false;
    size_t npages = ((size_t)size + LLGO2_SPAN_SIZE - 1u) >> LLGO2_SPAN_SHIFT;
    size_t map_bytes = npages << LLGO2_SPAN_SHIFT;

    // 1. Lock-free per-M large-span cache hit for noscan spans <= 128 KiB (8..128 KiB):
    if (!is_scan && npages <= LLGO2_MCACHE_LARGE_MAX_PGS) {
        llgo2_tls_mcache* mc = gc_get_mcache();
        if (__builtin_expect(mc->since_flush_bytes >= (int64_t)LLGO2_BATCH_BYTES, 0)) {
            gc_flush_mcache_accounting(mc, true);
        }
#if LLGO2_HAS_OS
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
#endif
        atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
        atomic_signal_fence(memory_order_acq_rel);
        llgo2_gc_span* ls = mc->large_cache[npages];
        if (__builtin_expect(ls != NULL, 1)) {
            mc->large_cache[npages] = ls->all_next;
            ls->all_next = NULL;
            void* volatile keep_raw = (void*)ls->base;
            bool is_fresh_zero = (ls->large_is_zeroed != 0);
            ls->large_is_zeroed = 0;
            ls->elem_size = (size_t)size;
            ls->is_scan = 0;
            ls->mprof_cnt = 0;
            ls->large_marked = atomic_load_explicit(&g_gc_alloc_black, memory_order_relaxed) ? 1u : 0u;
            __atomic_store_n(&ls->large_in_cache, 0u, __ATOMIC_RELEASE);
            atomic_signal_fence(memory_order_release);
            atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
            atomic_store_explicit(&mc->pending_allocs,
                atomic_load_explicit(&mc->pending_allocs, memory_order_relaxed) + 1u,
                memory_order_relaxed);
            atomic_store_explicit(&mc->pending_bytes,
                atomic_load_explicit(&mc->pending_bytes, memory_order_relaxed) + (uint64_t)size,
                memory_order_relaxed);
            mc->since_flush_bytes += size;
            if (zero_mem && !is_fresh_zero) {
                memset(keep_raw, 0, (size_t)size);
            }
            if (out_zeroed) *out_zeroed = is_fresh_zero || zero_mem;
            gc_mprof_maybe_sample(mc, keep_raw, ls, size, 0);
            return keep_raw;
        }
        atomic_signal_fence(memory_order_release);
        atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
    }

    int64_t since = atomic_fetch_add_explicit(&g_gc_alloc_since_gc, size, memory_order_relaxed) + size;
    int64_t thresh = atomic_load_explicit(&g_gc_next_threshold, memory_order_relaxed);
    gc_maybe_trigger_or_pace(since, thresh);

    llgo2_record_alloc((size_t)size);

    // 2. Pooled large spans (<= 512 KiB / 64 pages): exact-size fast cache OR coalescing 4 MiB page pool!
    //    Zero per-span mmap/munmap syscalls and zero libc calloc!
    if (npages <= LLGO2_LARGE_CACHE_MAX_PGS) {
        gc_hard_lock();
        bool all_zero = false;
        llgo2_gc_span* s = gc_pop_or_alloc_large_span_locked(npages, map_bytes, &all_zero);
        if (s != NULL) {
            if (!is_scan) {
                void* volatile keep_raw = (void*)s->base;
                gc_init_large_span_fields(s, (size_t)size, 0, 0, 0, 0, 0, LLGO2_SCAN_KIND_BM64);
                gc_publish_large_span_locked(s, true);
                // Batch-refill up to 3 spans into lock-free per-M large_cache from
                // already-cached large spans or warm (non-scavenged) free runs in
                // existing page chunks — never carving fresh OS chunks (keeps RSS tight!).
                if (npages <= LLGO2_MCACHE_LARGE_MAX_PGS) {
                    llgo2_tls_mcache* mc = tls_gc_mcache;
                    for (int k = 0; mc != NULL && k < 3; k++) {
                        llgo2_gc_span* bs = g_gc_large_cache[npages];
                        bool bs_zero = false;
                        if (bs != NULL) {
                            g_gc_large_cache[npages] = bs->all_next;
                            bs->all_next = NULL;
                            g_gc_large_cache_bytes -= map_bytes;
                            bs_zero = (bs->large_is_zeroed != 0);
                            bs->large_is_zeroed = 0;
                            bs->idle_cycles = 0;
                        } else if (g_page_free_pages >= npages) {
                            llgo2_page_chunk* bpch = NULL;
                            uint16_t bpidx = 0;
                            if (!gc_page_alloc_existing_locked(npages, true, &bpch, &bpidx, &bs_zero)) {
                                break;
                            }
                            bs = gc_alloc_span_struct_locked();
                            if (!bs) {
                                gc_page_free_locked(bpch, bpidx, npages);
                                break;
                            }
                            bs->base = bpch->base + (uintptr_t)bpidx * LLGO2_SPAN_SIZE;
                            bs->page_chunk = bpch;
                            bs->page_idx = bpidx;
                            bs->npages = npages;
                            bs->n_slots = 1;
                            bs->is_large = 1;
                        } else {
                            break;
                        }
                        gc_init_large_span_fields(bs, map_bytes, 0, 1, bs_zero ? 1u : 0u, 0, 0, LLGO2_SCAN_KIND_BM64);
                        gc_publish_large_span_locked(bs, false);
                        bs->all_next = mc->large_cache[npages];
                        mc->large_cache[npages] = bs;
                    }
                }
                gc_hard_unlock();
                void* raw = keep_raw;
                if (zero_mem && !all_zero) {
                    memset(raw, 0, (size_t)size);
                }
                if (out_zeroed) *out_zeroed = all_zero || zero_mem;
                gc_mprof_maybe_sample(gc_get_mcache(), raw, s, size, ptrdata);
                return keep_raw;
            }
            // Scan large span: release lock before zeroing reused pages so lock hold stays tiny!
            void* volatile keep_raw = (void*)s->base;
            gc_init_large_span_fields(s, (size_t)size, 1, 0, 0, ptrdata, bitmap, scan_kind);
            if (!all_zero) {
                gc_hard_unlock();
                memset((void*)keep_raw, 0, (size_t)size);
                gc_hard_lock();
            }
            gc_publish_large_span_locked(s, true);
            gc_hard_unlock();
            if (out_zeroed) *out_zeroed = true;
            gc_mprof_maybe_sample(gc_get_mcache(), keep_raw, s, size, ptrdata);
            return keep_raw;
        }
        gc_hard_unlock();
    }

    // 3. Oversized (> 512 KiB) direct mmap allocation (OS-zeroed!).
    void* volatile keep_raw = gc_mmap_alloc_bytes(map_bytes);
    void* raw = keep_raw;
    if (!raw) {
        fprintf(stderr, "fatal error: out of memory allocating %lld bytes\n", (long long)size);
        abort();
    }
    gc_hard_lock();
    llgo2_gc_span* s = gc_alloc_span_struct_locked();
    if (!s) {
        gc_hard_unlock();
        gc_mmap_free_bytes(raw, map_bytes);
        fprintf(stderr, "fatal error: out of memory allocating large span\n");
        abort();
    }
    s->base = (uintptr_t)raw;
    s->page_chunk = NULL;
    s->npages = npages;
    s->n_slots = 1;
    gc_init_large_span_fields(s, (size_t)size, is_scan, 0, 0, ptrdata, bitmap, scan_kind);
    gc_publish_large_span_locked(s, true);
    atomic_fetch_add_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
    gc_hard_unlock();
    if (out_zeroed) *out_zeroed = true;
    gc_mprof_maybe_sample(gc_get_mcache(), raw, s, size, ptrdata);
    return keep_raw;
}

size_t __llgo2_gc_roundupsize(size_t size) {
    if (size == 0) return 0;
    if (size > LLGO2_MAX_SMALL) {
        return (size + LLGO2_SPAN_SIZE - 1u) & ~(size_t)(LLGO2_SPAN_SIZE - 1u);
    }
    if (__builtin_expect(!g_gc_tables_inited, 0)) {
        gc_hard_lock();
        gc_init_size_classes_locked();
        gc_hard_unlock();
    }
    return k_class_sizes[gc_size_to_class(size)];
}

static __attribute__((always_inline)) inline void* gc_alloc_small_fast(
    int64_t size, int64_t ptrdata, uint64_t bitmap, uint8_t scan_kind, uint8_t is_scan, bool zero_mem, bool* out_zeroed) {
    llgo2_tls_mcache* mc = gc_get_mcache();
    if (__builtin_expect(mc->since_flush_bytes >= (int64_t)LLGO2_BATCH_BYTES, 0)) {
        gc_flush_mcache_accounting(mc, true);
    }
    uint8_t sc = gc_size_to_class((size_t)size);
    uint8_t bin = (uint8_t)(sc * 2u + is_scan);

    for (;;) {
#if LLGO2_HAS_OS
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
#endif
        atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
        atomic_signal_fence(memory_order_acq_rel);
        llgo2_gc_span* s = mc->active[bin];
        if (__builtin_expect(s != NULL, 1)) {
            uint64_t fm = s->cur_free_mask;
            if (__builtin_expect(fm == 0ULL, 0)) {
                uint16_t w = s->scan_word + 1u;
                while (w < s->n_words) {
                    uint64_t valid = (w + 1u == s->n_words) ? s->last_word_mask : ~0ULL;
                    uint64_t cand = (~s->alloc_bits[w]) & valid;
                    if (cand != 0ULL) {
                        s->scan_word = w;
                        fm = cand;
                        break;
                    }
                    w++;
                }
            }
            if (__builtin_expect(fm != 0ULL, 1)) {
                int bit = __builtin_ctzll(fm);
                s->cur_free_mask = fm & (fm - 1u);
                uint16_t w = s->scan_word;
                uint32_t slot = (uint32_t)w * 64u + (uint32_t)bit;
                size_t es = s->elem_size;
                bool fresh = (s->was_swept == 0);
                void* ptr = (void*)(s->base + (uintptr_t)slot * es);
                if (zero_mem && __builtin_expect(!fresh, 1)) {
                    gc_zero_small_slot(ptr, es);
                }
                if (is_scan) {
                    gc_record_scan_meta(s, slot, ptrdata, bitmap, scan_kind);
                }
                uint64_t mask = 1ULL << bit;
                if (__builtin_expect(atomic_load_explicit(&g_gc_alloc_black, memory_order_relaxed) != 0u, 0)) {
                    // Allocate-black during concurrent mark: mark BEFORE publishing alloc_bit!
                    // mc->active[bin] is exclusively owned by this M for alloc_bits writes, so
                    // release-store suffices (concurrent GC only reads alloc_bits with acquire).
                    __atomic_fetch_or(&s->mark_bits[w], mask, __ATOMIC_RELEASE);
                    __atomic_store_n(&s->alloc_bits[w], s->alloc_bits[w] | mask, __ATOMIC_RELEASE);
                } else {
                    s->alloc_bits[w] |= mask;
                }
                atomic_signal_fence(memory_order_release);
                atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);

                if (out_zeroed) *out_zeroed = fresh || zero_mem;
                atomic_store_explicit(&mc->pending_allocs,
                    atomic_load_explicit(&mc->pending_allocs, memory_order_relaxed) + 1u,
                    memory_order_relaxed);
                atomic_store_explicit(&mc->pending_bytes,
                    atomic_load_explicit(&mc->pending_bytes, memory_order_relaxed) + (uint64_t)es,
                    memory_order_relaxed);
                mc->since_flush_bytes += (int64_t)es;
                gc_mprof_maybe_sample(mc, ptr, s, size, is_scan ? ptrdata : 0);
                return ptr;
            }
            s->in_mcache = 0;
            mc->active[bin] = NULL;
        }
        atomic_signal_fence(memory_order_release);
        atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
        (void)gc_refill_bin_slow(mc, sc, is_scan);
    }
}

static __attribute__((noinline)) void* gc_alloc_tlab_slow_impl(int64_t size, int64_t ptrdata, uint64_t bitmap, uint8_t is_scan);

// Marked noinline so ThinLTO does not prematurely inline the TLAB body into
// Go callers before `run_post_inline_heap_to_stack` (PreCodeGenModuleHook) can
// promote non-escaping allocations to stack; escaping <=128 B sites are then
// specialized by `run_inline_tlab_alloc` right after H2S.
__attribute__((noinline))
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    if (__builtin_expect(size == 0, 0)) return &__llgo2_zerobase;
    if (__builtin_expect(size < 0, 0)) size = 1;
    if (ptrdata > size) ptrdata = size;

    uint8_t is_scan = (ptrdata > 0 && (ptrdata > 64 * (int64_t)sizeof(void*) || bitmap != 0ULL)) ? 1u : 0u;
    if (__builtin_expect((size_t)size <= 128u, 1)) {
        llgo2_tls_mcache* mc = tls_gc_mcache;
        if (__builtin_expect(mc != NULL, 1)) {
            uint8_t sc = gc_size_to_class((size_t)size);
            uint8_t bin = (uint8_t)(sc * 2u + is_scan);
            atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
            atomic_signal_fence(memory_order_acq_rel);
            uint8_t* p = mc->tlab[bin].ptr;
            if (__builtin_expect(p < mc->tlab[bin].end, 1)) {
                mc->tlab[bin].ptr = p + k_class_sizes[sc];
                if (is_scan && sc >= 1u) {
                    uint8_t* mp = mc->tlab[bin].meta_ptr;
                    if (sc <= 4u) {
                        uint32_t nw = (uint32_t)((ptrdata + (int64_t)sizeof(void*) - 1) / (int64_t)sizeof(void*));
                        uint8_t mask = (nw >= 8u) ? 0xFFu : (uint8_t)((1u << nw) - 1u);
                        *mp = (uint8_t)(bitmap & (uint64_t)mask);
                        mc->tlab[bin].meta_ptr = mp + 1;
                    } else {
                        llgo2_scan_slot* ss = (llgo2_scan_slot*)mp;
                        ss->bitmap = bitmap;
                        ss->ptrdata = (uint32_t)ptrdata;
                        ss->kind = LLGO2_SCAN_KIND_BM64;
                        mc->tlab[bin].meta_ptr = mp + sizeof(llgo2_scan_slot);
                    }
                }
                atomic_signal_fence(memory_order_release);
                atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
                return (void*)p;
            }
            atomic_signal_fence(memory_order_release);
            atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
        }
        return gc_alloc_tlab_slow_impl(size, ptrdata, bitmap, is_scan);
    }
    if (__builtin_expect((size_t)size > LLGO2_MAX_SMALL, 0)) {
        return gc_alloc_large_slow(size, ptrdata, bitmap, LLGO2_SCAN_KIND_BM64, is_scan, true, NULL);
    }
    return gc_alloc_small_fast(size, ptrdata, bitmap, LLGO2_SCAN_KIND_BM64, is_scan, true, NULL);
}

// Exact allocation with arbitrary-length byte-packed Go GCData bitmap (ptrdata > 512 B).
__attribute__((noinline))
void* __llgo2_alloc_gc_ext(int64_t size, int64_t ptrdata, const uint8_t* gcdata) {
    if (__builtin_expect(size == 0, 0)) return &__llgo2_zerobase;
    if (__builtin_expect(size < 0, 0)) size = 1;
    if (ptrdata > size) ptrdata = size;
    if (ptrdata <= 0) {
        return __llgo2_alloc_gc(size, 0, 0);
    }
    const int64_t ptr_sz = (int64_t)sizeof(void*);
    if (ptrdata <= 64 * ptr_sz) {
        uint64_t bm = ~0ULL;
        if (gcdata) {
            int64_t nw = (ptrdata + ptr_sz - 1) / ptr_sz;
            int64_t nb = (nw + 7) >> 3;
            bm = 0ULL;
            memcpy(&bm, gcdata, (size_t)nb);
            if (nw < 64) bm &= (1ULL << (unsigned)nw) - 1ULL;
        }
        return __llgo2_alloc_gc(size, ptrdata, bm);
    }
    // ptrdata > 512 B => size > 512 B => guaranteed sc >= 19 (scan_slots) or large span.
    uint64_t meta = (uint64_t)(uintptr_t)gcdata;
    uint8_t kind = gcdata ? LLGO2_SCAN_KIND_GCBYTE : LLGO2_SCAN_KIND_BM64;
    if (!gcdata) meta = ~0ULL;
    if (__builtin_expect((size_t)size > LLGO2_MAX_SMALL, 0)) {
        return gc_alloc_large_slow(size, ptrdata, meta, kind, 1u, true, NULL);
    }
    return gc_alloc_small_fast(size, ptrdata, meta, kind, 1u, true, NULL);
}

// Exact typed slice/array backing allocation using repeated element abi.Type metadata.
__attribute__((noinline))
void* __llgo2_alloc_gc_typed(const void* elem_rt_raw, int64_t count) {
    if (__builtin_expect(count <= 0 || !elem_rt_raw, 0)) return &__llgo2_zerobase;
    const llgo2_rtype* rt = (const llgo2_rtype*)elem_rt_raw;
    int64_t esz = (int64_t)rt->size;
    if (__builtin_expect(esz <= 0, 0)) return &__llgo2_zerobase;
    uint64_t total_u = 0;
    if (__builtin_mul_overflow((uint64_t)count, (uint64_t)esz, &total_u) || total_u > (1ULL << 48)) {
        return &__llgo2_zerobase;
    }
    int64_t total = (int64_t)total_u;
    int64_t epd = (int64_t)rt->ptrdata;
    if (epd <= 0) {
        return __llgo2_alloc_gc(total, 0, 0);
    }
    const int64_t ptr_sz = (int64_t)sizeof(void*);
    // Total ptrdata stops after the last element's ptr_bytes (trailing scalar tail of last element is skipped).
    int64_t total_pd = (count - 1) * esz + epd;
    const uint8_t* gcdata = (const uint8_t*)rt->gcdata;
    if (total_pd <= 64 * ptr_sz && gcdata != NULL && (esz % ptr_sz) == 0) {
        // Materialize repeated element bitmap directly into a single 64-bit mask (also covers sc <= 4!).
        int64_t ewords = esz / ptr_sz;
        int64_t epwords = (epd + ptr_sz - 1) / ptr_sz;
        int64_t enbytes = (epwords + 7) >> 3;
        uint64_t ebm = 0ULL;
        memcpy(&ebm, gcdata, (size_t)enbytes);
        if (epwords < 64) ebm &= (1ULL << (unsigned)epwords) - 1ULL;
        uint64_t full_bm = 0ULL;
        for (int64_t i = 0; i < count; i++) {
            full_bm |= (ebm << (unsigned)(i * ewords));
        }
        return __llgo2_alloc_gc(total, total_pd, full_bm);
    }
    if (total <= 64 * ptr_sz) {
        // Fallback when total <= 512 B (e.g. missing gcdata): conservative BM64 so sc <= 4 stays valid.
        return __llgo2_alloc_gc(total, total_pd, ~0ULL);
    }
    // total > 512 B => guaranteed sc >= 19 (scan_slots) or large span.
    uint64_t meta = (uint64_t)(uintptr_t)rt;
    if (__builtin_expect((size_t)total > LLGO2_MAX_SMALL, 0)) {
        return gc_alloc_large_slow(total, total_pd, meta, LLGO2_SCAN_KIND_REPEAT, 1u, true, NULL);
    }
    return gc_alloc_small_fast(total, total_pd, meta, LLGO2_SCAN_KIND_REPEAT, 1u, true, NULL);
}

// Unzeroed noscan allocator for growslice/append (caller copies prefix and zeroes only tail,
// skipping tail memset completely when *out_zeroed is true for fresh OS-zeroed pages!).
__attribute__((noinline))
void* __llgo2_alloc_gc_noscan_raw_ex(int64_t size, bool* out_zeroed) {
    if (out_zeroed) *out_zeroed = false;
    if (__builtin_expect(size == 0, 0)) {
        if (out_zeroed) *out_zeroed = true;
        return &__llgo2_zerobase;
    }
    if (__builtin_expect(size < 0, 0)) size = 1;
    if (__builtin_expect((size_t)size > LLGO2_MAX_SMALL, 0)) {
        return gc_alloc_large_slow(size, 0, 0, LLGO2_SCAN_KIND_BM64, 0, false, out_zeroed);
    }
    return gc_alloc_small_fast(size, 0, 0, LLGO2_SCAN_KIND_BM64, 0, false, out_zeroed);
}

__attribute__((noinline))
void* __llgo2_alloc_gc_noscan_raw(int64_t size) {
    return __llgo2_alloc_gc_noscan_raw_ex(size, NULL);
}

// Slow-path refill for inline LLVM IR TLAB bump-pointer allocator (`run_inline_tlab_alloc`)
// and `__llgo2_alloc_gc` small-object TLAB hits (`size <= 128`, both noscan and scan).
// Pre-commits a contiguous zeroed run of slots from mc->active[bin] into mc->tlab[bin],
// batch-marking black during concurrent mark (`g_gc_alloc_black`) and batching accounting/mprof!
static __attribute__((noinline)) void* gc_alloc_tlab_slow_impl(
    int64_t size, int64_t ptrdata, uint64_t bitmap, uint8_t is_scan) {
    // When the next Poisson heap profile sample falls within this <= 2048 B TLAB refill batch,
    // delegate directly to gc_alloc_small_fast for exact per-object mprof sampling.
    // For default MemProfileRate=512 KiB, >99.5% of refills stay on batched TLAB!
    llgo2_tls_mcache* mc = gc_get_mcache();
    int64_t* rate_ptr = g_mprof_rate_ptr;
    int64_t mprof_rate = (rate_ptr != NULL) ? __atomic_load_n(rate_ptr, __ATOMIC_RELAXED) : 0;
    if (__builtin_expect(mprof_rate > 0, 1)) {
        if (__builtin_expect(mprof_rate != mc->mprof_last_rate, 0)) {
            mc->mprof_last_rate = mprof_rate;
            mc->mprof_next_sample = g_mprof_next_sample_fn(mprof_rate);
        }
    }
    if (__builtin_expect((mprof_rate > 0 && (mprof_rate <= 2048 || mc->mprof_next_sample <= 2048)) ||
                         (size_t)size > 128u, 0)) {
        return gc_alloc_small_fast(size, ptrdata, bitmap, LLGO2_SCAN_KIND_BM64, is_scan, true, NULL);
    }

    if (__builtin_expect(mc->since_flush_bytes >= (int64_t)LLGO2_BATCH_BYTES, 0)) {
        gc_flush_mcache_accounting(mc, true);
    }

    uint8_t sc = gc_size_to_class((size_t)size);
    uint8_t bin = (uint8_t)(sc * 2u + is_scan);

    for (;;) {
#if LLGO2_HAS_OS
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_relaxed) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
#endif
        atomic_store_explicit(&mc->in_alloc, 1u, memory_order_relaxed);
        atomic_signal_fence(memory_order_acq_rel);
        llgo2_gc_span* s = mc->active[bin];
        if (__builtin_expect(s != NULL, 1)) {
            uint64_t fm = s->cur_free_mask;
            if (__builtin_expect(fm == 0ULL, 0)) {
                uint16_t w = s->scan_word + 1u;
                while (w < s->n_words) {
                    uint64_t valid = (w + 1u == s->n_words) ? s->last_word_mask : ~0ULL;
                    uint64_t cand = (~s->alloc_bits[w]) & valid;
                    if (cand != 0ULL) {
                        s->scan_word = w;
                        fm = cand;
                        break;
                    }
                    w++;
                }
            }
            if (__builtin_expect(fm != 0ULL, 1)) {
                int bit0 = __builtin_ctzll(fm);
                uint64_t shifted = fm >> bit0;
                uint64_t inv = ~shifted;
                int run = (inv == 0ULL) ? (64 - bit0) : __builtin_ctzll(inv);
                if (run > 64 - bit0) run = 64 - bit0;
                size_t es = s->elem_size;
                int max_run = (int)(2048u / es);
                if (max_run < 1) max_run = 1;
                if (max_run > 64) max_run = 64;
                if (run > max_run) run = max_run;

                uint64_t run_mask = (run == 64) ? ~0ULL : (((1ULL << run) - 1ULL) << bit0);
                s->cur_free_mask = fm & ~run_mask;
                uint16_t w = s->scan_word;
                uint32_t slot0 = (uint32_t)w * 64u + (uint32_t)bit0;
                uint8_t* base_p = (uint8_t*)(s->base + (uintptr_t)slot0 * es);
                size_t run_bytes = (size_t)run * es;
                if (s->was_swept != 0) {
                    memset(base_p, 0, run_bytes);
                }
                uint8_t* next_meta = NULL;
                if (is_scan && sc >= 1u) {
                    if (sc <= 4u && s->scan_bm8) {
                        memset(&s->scan_bm8[slot0], 0, (size_t)run);
                        gc_record_scan_meta(s, slot0, ptrdata, bitmap, LLGO2_SCAN_KIND_BM64);
                        next_meta = &s->scan_bm8[slot0 + 1u];
                    } else if (sc >= 5u && s->scan_slots) {
                        memset(&s->scan_slots[slot0], 0, (size_t)run * sizeof(llgo2_scan_slot));
                        gc_record_scan_meta(s, slot0, ptrdata, bitmap, LLGO2_SCAN_KIND_BM64);
                        next_meta = (uint8_t*)&s->scan_slots[slot0 + 1u];
                    }
                }
                // Publish mark_bits (if concurrent mark active) BEFORE alloc_bits,
                // AFTER zeroing memory & clearing scan metadata! STW1/STW2 flush
                // clears both alloc_bits & mark_bits for any unused TLAB tail slots.
                if (__builtin_expect(atomic_load_explicit(&g_gc_alloc_black, memory_order_relaxed) != 0u, 0)) {
                    __atomic_fetch_or(&s->mark_bits[w], run_mask, __ATOMIC_RELEASE);
                    __atomic_store_n(&s->alloc_bits[w], s->alloc_bits[w] | run_mask, __ATOMIC_RELEASE);
                } else {
                    s->alloc_bits[w] |= run_mask;
                }

                if (run > 1) {
                    mc->tlab[bin].ptr = base_p + es;
                    mc->tlab[bin].end = base_p + run_bytes;
                    mc->tlab[bin].meta_ptr = next_meta;
                    mc->tlab[bin].span = s;
                } else {
                    mc->tlab[bin].ptr = NULL;
                    mc->tlab[bin].end = NULL;
                    mc->tlab[bin].meta_ptr = NULL;
                    mc->tlab[bin].span = NULL;
                }
                atomic_store_explicit(&mc->pending_allocs,
                    atomic_load_explicit(&mc->pending_allocs, memory_order_relaxed) + (uint64_t)run,
                    memory_order_relaxed);
                atomic_store_explicit(&mc->pending_bytes,
                    atomic_load_explicit(&mc->pending_bytes, memory_order_relaxed) + (uint64_t)run_bytes,
                    memory_order_relaxed);
                mc->since_flush_bytes += (int64_t)run_bytes;
                if (mprof_rate > 0) {
                    mc->mprof_next_sample -= (int64_t)run_bytes;
                }

                atomic_signal_fence(memory_order_release);
                atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
                return (void*)base_p;
            }
            s->in_mcache = 0;
            mc->active[bin] = NULL;
        }
        atomic_signal_fence(memory_order_release);
        atomic_store_explicit(&mc->in_alloc, 0u, memory_order_relaxed);
        (void)gc_refill_bin_slow(mc, sc, is_scan);
    }
}

void* __llgo2_alloc_tlab_slow(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    if (__builtin_expect(size <= 0, 0)) {
        return size == 0 ? &__llgo2_zerobase : __llgo2_alloc_gc(size, ptrdata, bitmap);
    }
    if (ptrdata > size) ptrdata = size;
    uint8_t is_scan = (ptrdata > 0 && (ptrdata > 64 * (int64_t)sizeof(void*) || bitmap != 0ULL)) ? 1u : 0u;
    return gc_alloc_tlab_slow_impl(size, ptrdata, bitmap, is_scan);
}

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
    atomic_fetch_add_explicit(&g_gc_full_wbuf_count, 1u, memory_order_release);
    llgo2_fast_unlock(&g_gc_work_mu);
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
    if (atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_relaxed) >= 6u) return false;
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
                            atomic_store_explicit(&g_gc_mark_done, 1u, memory_order_release);
                            atomic_fetch_sub_explicit(&g_gc_mark_waiting, 1u, memory_order_relaxed);
                            llgo2_fast_unlock(&g_gc_work_mu);
                            break;
                        }
                        if (atomic_load_explicit(&g_gc_mark_done, memory_order_acquire) != 0u) {
                            atomic_fetch_sub_explicit(&g_gc_mark_waiting, 1u, memory_order_relaxed);
                            llgo2_fast_unlock(&g_gc_work_mu);
                            break;
                        }
                        llgo2_fast_unlock(&g_gc_work_mu);
                        // Wait briefly without holding g_gc_work_mu until new work or termination.
                        while (atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire) == 0u &&
                               atomic_load_explicit(&g_gc_mark_done, memory_order_acquire) == 0u &&
                               atomic_load_explicit(&g_gc_mark_active, memory_order_acquire) > 0) {
                            if (++spins < 512u) {
#if LLGO2_HAS_OS
                                llgo2_cpu_pause();
#endif
                            } else if (spins < 520u) {
#if LLGO2_HAS_OS
                                llgo2_os_yield();
#endif
                            } else {
#if LLGO2_HAS_WINDOWS
                                SwitchToThread();
#elif LLGO2_HAS_PTHREAD
                                struct timespec ts = { 0, 10000L };
                                nanosleep(&ts, NULL);
#endif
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
            if (scanned <= 16u) {
                if (parallel && __builtin_expect(atomic_load_explicit(&g_gc_mark_waiting, memory_order_relaxed) != 0u, 0)) {
                    if (cur && cur->len >= 2u) {
                        gc_mctx_maybe_share(&mc);
                        cur = mc.cur;
                    }
                }
            } else if (share_cooldown > 0u) {
                share_cooldown--;
            } else if (parallel && __builtin_expect(atomic_load_explicit(&g_gc_mark_waiting, memory_order_relaxed) != 0u, 0)) {
                if ((mc.prev && mc.prev->len > 0) || (cur && cur->len >= 6u)) {
                    if (gc_mctx_maybe_share(&mc)) {
                        share_cooldown = 128u;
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

static void gc_run_parallel_mark(uintptr_t min_a, uintptr_t max_a, int max_helpers, bool concurrent) {
    uint32_t nw = atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire);
    if (nw == 0u) return;
    int helpers = gc_max_helpers_for_gomaxprocs();
    if (max_helpers < helpers) helpers = max_helpers;
    if (nw < 8u) helpers = 0;
    if (helpers <= 0) {
        gc_worker_drain_loop(min_a, max_a, false, concurrent);
        return;
    }
    atomic_store_explicit(&g_gc_mark_done, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_mark_waiting, 0u, memory_order_relaxed);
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
    for (int i = 0; i < helpers; i++) {
        llgo2_os_cond_signal(&g_gc_pool_cv);
    }
    llgo2_os_mutex_unlock(&g_gc_pool_mu);

    // Coordinator joins parallel mark directly!
    gc_worker_drain_loop(min_a, max_a, true, concurrent);
    gc_pool_wait_helpers();
}

static void gc_run_parallel_sweep(size_t total_spans) {
    if (total_spans == 0) return;
    int helpers = (total_spans >= 4096u) ? gc_max_helpers_for_gomaxprocs() : 0;
    if (helpers > (int)(total_spans / 2048u)) helpers = (int)(total_spans / 2048u);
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
    for (int i = 0; i < helpers; i++) {
        llgo2_os_cond_signal(&g_gc_pool_cv);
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

// --- Weak Pointers (O(1) lookup via radix page table) ---

typedef struct llgo2_weak_entry {
    void*           obj;
    llgo2_gc_span*  span;
    uint32_t        slot;
    int             active;
    _Atomic(void*)* cell;
} llgo2_weak_entry;

static llgo2_weak_entry* g_weak_entries = NULL;
static int64_t g_weak_len = 0;
static int64_t g_weak_cap = 0;

LLGO2_COLD_SIZE void* __llgo2_weak_register(void* p) {
    if (!p) return NULL;
    gc_hard_lock();
    for (int64_t i = 0; i < g_weak_len; i++) {
        if (g_weak_entries[i].active && g_weak_entries[i].obj == p) {
            void* cell = (void*)g_weak_entries[i].cell;
            gc_hard_unlock();
            return cell;
        }
    }
    llgo2_gc_span* owner = NULL;
    uint32_t slot = 0;
    (void)gc_obj_resolve((uintptr_t)p, &owner, &slot);
    _Atomic(void*)* cell = (_Atomic(void*)*)calloc(1, sizeof(_Atomic(void*)));
    if (!cell) {
        gc_hard_unlock();
        return NULL;
    }
    atomic_store_explicit(cell, p, memory_order_release);
    if (g_weak_len == g_weak_cap) {
        int64_t nc = g_weak_cap == 0 ? 16 : g_weak_cap * 2;
        g_weak_entries = (llgo2_weak_entry*)realloc(g_weak_entries, (size_t)nc * sizeof(llgo2_weak_entry));
        g_weak_cap = nc;
    }
    g_weak_entries[g_weak_len++] = (llgo2_weak_entry){ p, owner, slot, 1, cell };
    gc_hard_unlock();
    return (void*)cell;
}

void* __llgo2_weak_load(void* u) {
    if (!u) return NULL;
    return atomic_load_explicit((_Atomic(void*)*)u, memory_order_acquire);
}

// --- Finalizers & Async Cleanups (O(1) span resolution) ---

typedef struct llgo2_finalizer {
    void*    obj;
    void*    fv;
    void*    iface_tab;
    int64_t  ret_size;
    uint64_t id;
    uint8_t  is_zero_arg;
    uint8_t  active;
} llgo2_finalizer;

static llgo2_finalizer* g_finalizers = NULL;
static int64_t g_fin_len = 0;
static int64_t g_fin_cap = 0;
static uint64_t g_fin_next_id = 1;

typedef struct {
    void*   obj;
    int64_t slot; // 1-based index into g_finalizers, 0 = empty, -1 = tombstone
} llgo2_fin_ht_entry;

static llgo2_fin_ht_entry* g_fin_ht = NULL;
static size_t g_fin_ht_cap = 0;
static size_t g_fin_ht_used = 0;

static LLGO2_COLD_SIZE void fin_ht_rebuild_locked(void) {
    size_t ncap = 64;
    while (ncap < (size_t)g_fin_len * 4u) ncap <<= 1;
    llgo2_fin_ht_entry* nt = (llgo2_fin_ht_entry*)calloc(ncap, sizeof(llgo2_fin_ht_entry));
    if (!nt) return;
    size_t mask = ncap - 1u;
    size_t used = 0;
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (!g_finalizers[i].active || g_finalizers[i].is_zero_arg) continue;
        size_t idx = gc_ptr_hash(g_finalizers[i].obj) & mask;
        while (nt[idx].slot > 0) idx = (idx + 1u) & mask;
        nt[idx].obj = g_finalizers[i].obj;
        nt[idx].slot = i + 1;
        used++;
    }
    free(g_fin_ht);
    g_fin_ht = nt;
    g_fin_ht_cap = ncap;
    g_fin_ht_used = used;
}

static LLGO2_COLD_SIZE int64_t fin_ht_find_locked(void* obj) {
    if (g_fin_ht_cap == 0) return -1;
    size_t mask = g_fin_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) return -1;
        if (s > 0 && g_fin_ht[idx].obj == obj) {
            int64_t fi = s - 1;
            if (fi < g_fin_len && g_finalizers[fi].active && !g_finalizers[fi].is_zero_arg && g_finalizers[fi].obj == obj) {
                return fi;
            }
            return -1;
        }
        idx = (idx + 1u) & mask;
    }
    return -1;
}

static LLGO2_COLD_SIZE void fin_ht_insert_locked(void* obj, int64_t fi) {
    if (g_fin_ht_cap == 0 || (g_fin_ht_used + 1u) * 2u >= g_fin_ht_cap) {
        fin_ht_rebuild_locked();
        return;
    }
    size_t mask = g_fin_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    size_t first_tomb = (size_t)-1;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) {
            size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
            g_fin_ht[dst].obj = obj;
            g_fin_ht[dst].slot = fi + 1;
            if (first_tomb == (size_t)-1) g_fin_ht_used++;
            return;
        }
        if (s < 0 && first_tomb == (size_t)-1) {
            first_tomb = idx;
        } else if (s > 0 && g_fin_ht[idx].obj == obj) {
            g_fin_ht[idx].slot = fi + 1;
            return;
        }
        idx = (idx + 1u) & mask;
    }
    fin_ht_rebuild_locked();
}

static LLGO2_COLD_SIZE void fin_ht_remove_locked(void* obj) {
    if (g_fin_ht_cap == 0) return;
    size_t mask = g_fin_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) return;
        if (s > 0 && g_fin_ht[idx].obj == obj) {
            g_fin_ht[idx].slot = -1;
            g_fin_ht[idx].obj = NULL;
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

LLGO2_COLD_SIZE void __llgo2_set_finalizer_ex(void* obj, void* fv, void* iface_tab, int64_t ret_size) {
    if (!obj) return;
    gc_hard_lock();
    int64_t existing = fin_ht_find_locked(obj);
    if (existing >= 0) {
        if (!fv) {
            g_finalizers[existing].active = 0;
            fin_ht_remove_locked(obj);
        } else {
            g_finalizers[existing].fv = fv;
            g_finalizers[existing].iface_tab = iface_tab;
            g_finalizers[existing].ret_size = ret_size;
        }
        gc_hard_unlock();
        return;
    }
    if (!fv) {
        gc_hard_unlock();
        return;
    }
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    int64_t fi = g_fin_len++;
    g_finalizers[fi] = (llgo2_finalizer){ obj, fv, iface_tab, ret_size, g_fin_next_id++, 0, 1 };
    fin_ht_insert_locked(obj, fi);
    gc_hard_unlock();
}

void __llgo2_set_finalizer(void* obj, void* fv) {
    __llgo2_set_finalizer_ex(obj, fv, NULL, 0);
}

static _Atomic int32_t g_cleanup_worker_active = 0;

LLGO2_COLD_SIZE uint64_t __llgo2_add_cleanup(void* obj, void* fv) {
    if (!obj || !fv) return 0;
#if LLGO2_HAS_OS
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
#endif
    gc_hard_lock();
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    uint64_t id = g_fin_next_id++;
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fv, NULL, 0, id, 1, 1 };
    gc_hard_unlock();
    return id;
}

LLGO2_COLD_SIZE void __llgo2_stop_cleanup(uint64_t id) {
    if (id == 0) return;
    gc_hard_lock();
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && g_finalizers[i].id == id) {
            g_finalizers[i].active = 0;
            break;
        }
    }
    gc_hard_unlock();
}

extern void __llgo2_entersyscall(void);
extern void __llgo2_exitsyscall(void);
#if LLGO2_HAS_OS
static llgo2_os_mutex_t g_cleanup_mu = LLGO2_OS_MUTEX_INIT;
static llgo2_os_cond_t  g_cleanup_cv = LLGO2_OS_COND_INIT;
static llgo2_os_cond_t  g_cleanup_empty_cv = LLGO2_OS_COND_INIT;
#endif
static void**  g_cleanup_q = NULL;
static int64_t g_cleanup_q_head = 0;
static int64_t g_cleanup_q_tail = 0;
static int64_t g_cleanup_q_cap = 0;
static int32_t g_cleanup_in_flight = 0;

static bool llgo2_cleanup_enqueue(void* fv) {
    if (!fv || !atomic_load_explicit(&g_cleanup_worker_active, memory_order_acquire)) return false;
#if LLGO2_HAS_OS
    llgo2_os_mutex_lock(&g_cleanup_mu);
    int64_t count = g_cleanup_q_tail - g_cleanup_q_head;
    if (count >= g_cleanup_q_cap) {
        int64_t ncap = g_cleanup_q_cap == 0 ? 32 : g_cleanup_q_cap * 2;
        void** nq = (void**)malloc((size_t)ncap * sizeof(void*));
        if (nq) {
            for (int64_t i = 0; i < count; i++) {
                nq[i] = g_cleanup_q[(g_cleanup_q_head + i) % g_cleanup_q_cap];
            }
            free(g_cleanup_q);
            g_cleanup_q = nq;
            g_cleanup_q_head = 0;
            g_cleanup_q_tail = count;
            g_cleanup_q_cap = ncap;
        }
    }
    if (g_cleanup_q && (g_cleanup_q_tail - g_cleanup_q_head) < g_cleanup_q_cap) {
        g_cleanup_q[g_cleanup_q_tail % g_cleanup_q_cap] = fv;
        g_cleanup_q_tail++;
        llgo2_os_cond_signal(&g_cleanup_cv);
        llgo2_os_mutex_unlock(&g_cleanup_mu);
        return true;
    }
    llgo2_os_mutex_unlock(&g_cleanup_mu);
#endif
    return false;
}

void* __llgo2_cleanup_dequeue(void) {
#if LLGO2_HAS_OS
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
    __llgo2_entersyscall();
    llgo2_os_mutex_lock(&g_cleanup_mu);
    while (g_cleanup_q_head == g_cleanup_q_tail) {
        llgo2_os_cond_wait(&g_cleanup_cv, &g_cleanup_mu);
    }
    void* fv = g_cleanup_q[g_cleanup_q_head % g_cleanup_q_cap];
    g_cleanup_q_head++;
    g_cleanup_in_flight++;
    llgo2_os_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();
    return fv;
#else
    return NULL;
#endif
}

void __llgo2_cleanup_done(void) {
#if LLGO2_HAS_OS
    llgo2_os_mutex_lock(&g_cleanup_mu);
    if (g_cleanup_in_flight > 0) g_cleanup_in_flight--;
    if (g_cleanup_q_head == g_cleanup_q_tail && g_cleanup_in_flight == 0) {
        llgo2_os_cond_broadcast(&g_cleanup_empty_cv);
    }
    llgo2_os_mutex_unlock(&g_cleanup_mu);
#endif
}

void __llgo2_cleanup_wait_empty(void) {
#if LLGO2_HAS_OS
    if (!atomic_load_explicit(&g_cleanup_worker_active, memory_order_acquire)) return;
    __llgo2_entersyscall();
    llgo2_os_mutex_lock(&g_cleanup_mu);
    while (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
        llgo2_os_cond_wait(&g_cleanup_empty_cv, &g_cleanup_mu);
    }
    llgo2_os_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();
#endif
}

void __llgo2_call_fv0(void* fv) { llgo2_call_fv0(fv); }

static _Atomic uintptr_t g_gc_pool_cleanup_fv = 0;

void __llgo2_gc_register_pool_cleanup(void* fv) {
    atomic_store_explicit(&g_gc_pool_cleanup_fv, (uintptr_t)fv, memory_order_release);
}

static inline void gc_run_pool_cleanup_stw(void) {
#if !(defined(LLGO2_TSAN) && LLGO2_TSAN)
    void* fv = (void*)atomic_load_explicit(&g_gc_pool_cleanup_fv, memory_order_acquire);
    if (fv != NULL) {
        llgo2_call_fv0(fv);
    }
#endif
}

void __llgo2_call_finalizer(void* fv, uintptr_t arg0, uintptr_t arg1, int64_t ret_size) {
    if (!fv) return;
    void* code = *(void**)fv;
    if (!code) return;
    uint8_t stack_ret[256];
    void* ret_buf = stack_ret;
    bool heap_ret = false;
    if (ret_size > (int64_t)sizeof(stack_ret)) {
        ret_buf = calloc(1, (size_t)ret_size);
        if (!ret_buf) return;
        heap_ret = true;
    } else if (ret_size > 0) {
        memset(stack_ret, 0, (size_t)ret_size);
    }
    __llgo2_coro_nosuspend_enter();
#if defined(__aarch64__) || defined(__arm64__)
    register void*     r_fv   __asm__("x20") = fv;
    register uintptr_t r_a0   __asm__("x0")  = arg0;
    register uintptr_t r_a1   __asm__("x1")  = arg1;
    register void*     r_sret __asm__("x8")  = ret_buf;
    register void*     r_fn   __asm__("x9")  = code;
    __asm__ volatile(
        "blr %[fn]\n"
        : "+r"(r_a0), "+r"(r_a1), "+r"(r_fv), "+r"(r_sret), [fn] "+r"(r_fn)
        :
        : "x2", "x3", "x4", "x5", "x6", "x7", "x10", "x11", "x12", "x13",
          "x14", "x15", "x16", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
          "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
          "cc", "memory");
#elif defined(__x86_64__)
    if (ret_size > 16) {
        typedef void (*fin_sret_t)(void* LLGO2_SWIFTSELF, void*, uintptr_t, uintptr_t) LLGO2_SWIFTCALL;
        ((fin_sret_t)code)(fv, ret_buf, arg0, arg1);
    } else {
        typedef void (*fin_reg_t)(void* LLGO2_SWIFTSELF, uintptr_t, uintptr_t) LLGO2_SWIFTCALL;
        ((fin_reg_t)code)(fv, arg0, arg1);
    }
#else
    (void)arg1;
    llgo2_call_fv1(fv, (void*)arg0);
#endif
    __llgo2_coro_nosuspend_exit();
    if (heap_ret) free(ret_buf);
}

// --- Cooperative Safepoint STW & Precise Root Scan Helpers ---

static llgo2_finalizer* g_gc_ready_buf = NULL;
static size_t           g_gc_ready_cap_bytes = 0;

typedef struct llgo2_fin_inflight {
    struct llgo2_fin_inflight* next;
    llgo2_finalizer*           arr;
    int64_t                    len;
} llgo2_fin_inflight;

static llgo2_fin_inflight* g_gc_fin_inflight = NULL;

static bool gc_any_mcache_in_alloc(void) {
    for (llgo2_tls_mcache* mc = __atomic_load_n(&g_gc_mcaches, __ATOMIC_ACQUIRE); mc != NULL; mc = mc->next) {
        if (atomic_load_explicit(&mc->in_alloc, memory_order_acquire) != 0u) return true;
    }
    return false;
}

typedef struct {
    uint64_t t_start_ns;
    int32_t  n_c_marked;
    int32_t  c_marked[LLGO2_MAX_M_STATES];
} gc_stw_state;

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_stw_enter(gc_stw_state* st, bool caller_is_mutator) {
    memset(st, 0, sizeof(*st));
    extern void __llgo2_coro_pool_lock(void);
    extern void __llgo2_coro_pool_unlock(void);
    st->t_start_ns = gc_now_ns();

    // Serialize with any in-flight BeforeFork..AfterFork BEFORE publishing
    // g_gc_stw_active = 1 so no thread holding gc_hard_lock() across fork()
    // can ever overlap with STW (eliminates AB-BA fork vs GC STW deadlock).
#if LLGO2_HAS_PTHREAD
    atomic_fetch_or_explicit(&g_gc_fork_state, LLGO2_FORK_STW_WANT, memory_order_acq_rel);
    for (;;) {
        uint32_t fst = atomic_load_explicit(&g_gc_fork_state, memory_order_acquire);
        if (fst == LLGO2_FORK_STW_WANT) break;
        llgo2_futex_wait_timeout(&g_gc_fork_state, fst, 1000000LL);
    }
#endif

    // Deadlock-free Cooperative Safepoint STW:
    // Publish g_gc_stw_active = 1 and __llgo2_preempt_flag = 1 BEFORE acquiring
    // any runtime locks (g_gc_mu / g_sched_mu / g_cleanup_mu / g_coro_pool_mu /
    // g_m_states_spin) so no mutator holding or waiting on a runtime lock can
    // deadlock with GC.
    atomic_store_explicit(&g_gc_stw_active, 1u, memory_order_seq_cst);
    atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_seq_cst);

#if LLGO2_HAS_OS
    llgo2_m_state* self_m = caller_is_mutator ? __llgo2_cur_m() : NULL;
    uint64_t c_mark_time[LLGO2_MAX_M_STATES];
    uint8_t  c_is_marked[LLGO2_MAX_M_STATES];
    memset(c_mark_time, 0, sizeof(c_mark_time));
    memset(c_is_marked, 0, sizeof(c_is_marked));

    for (int attempt = 0; ; attempt++) {
        // Re-assert preempt flag in case a mutator raced clearing it before seeing g_gc_stw_active.
        atomic_store_explicit(&__llgo2_preempt_flag, 1, memory_order_relaxed);
        int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
        if (m_hi > LLGO2_MAX_M_STATES) m_hi = LLGO2_MAX_M_STATES;
        bool all_safe = true;
        bool any_c_draining = false;
        uint64_t now_ns = 0;

        for (int32_t i = 0; i < m_hi; i++) {
            llgo2_m_state* m = llgo2_m_state_at(i);
            if (!m || m == self_m) continue;
            if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0u) continue;
            if (atomic_load_explicit(&m->gc_idle, memory_order_seq_cst) != 0u) continue;
            if (atomic_load_explicit(&m->in_c_since, memory_order_acquire) != 0u) {
                // Asymmetric store-buffer barrier for Tier-1 inline C calls:
                // Set LLGO2_DETACH_GC_STW in m->detached so any future emitExitC traps into
                // __llgo2_exitsyscall_slow -> llgo2_gc_wait_stw_done(), wait >= 2 us for any
                // in-flight emitExitC store buffer to drain, then re-verify in_c_since != 0.
                if (now_ns == 0) now_ns = gc_now_ns();
                if (!c_is_marked[i]) {
                    atomic_fetch_or_explicit(&m->detached, LLGO2_DETACH_GC_STW, memory_order_seq_cst);
                    st->c_marked[st->n_c_marked++] = i;
                    c_is_marked[i] = 1;
                    c_mark_time[i] = now_ns ? now_ns : 1u;
                    all_safe = false;
                    any_c_draining = true;
                } else if (c_mark_time[i] == 0u) {
                    c_mark_time[i] = now_ns ? now_ns : 1u;
                    all_safe = false;
                    any_c_draining = true;
                } else if (now_ns - c_mark_time[i] < 2000u) {
                    all_safe = false;
                    any_c_draining = true;
                }
                continue;
            }
            if (c_mark_time[i] != 0u) {
                c_mark_time[i] = 0u;
            }
            all_safe = false;
        }

        if (all_safe) {
            bool busy = gc_any_mcache_in_alloc() ||
                        (atomic_load_explicit(&g_mprof_ht_mu.state, memory_order_acquire) != 0u) ||
                        (atomic_load_explicit(&g_gc_work_mu.state, memory_order_acquire) != 0u) ||
                        (atomic_load_explicit(&g_gc_empty_mu.state, memory_order_acquire) != 0u);
            if (!busy) {
                // Acquire runtime locks in strict canonical order now that all Ms are parked.
                gc_hard_lock();
                SCHED_LOCK();
                llgo2_os_mutex_lock(&g_cleanup_mu);
                __llgo2_coro_pool_lock();
                llgo2_m_states_lock();

                // Re-verify no brand-new M snuck in right before llgo2_m_states_lock().
                int32_t m_hi2 = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
                if (m_hi2 > LLGO2_MAX_M_STATES) m_hi2 = LLGO2_MAX_M_STATES;
                bool still_safe = !gc_any_mcache_in_alloc() &&
                                  (atomic_load_explicit(&g_mprof_ht_mu.state, memory_order_acquire) == 0u) &&
                                  (atomic_load_explicit(&g_gc_work_mu.state, memory_order_acquire) == 0u) &&
                                  (atomic_load_explicit(&g_gc_empty_mu.state, memory_order_acquire) == 0u);
                for (int32_t i = 0; still_safe && i < m_hi2; i++) {
                    llgo2_m_state* m = llgo2_m_state_at(i);
                    if (!m || m == self_m) continue;
                    if (atomic_load_explicit(&m->in_use, memory_order_acquire) == 0u) continue;
                    if (atomic_load_explicit(&m->gc_idle, memory_order_seq_cst) != 0u) continue;
                    if (c_is_marked[i] && c_mark_time[i] != 0u &&
                        atomic_load_explicit(&m->in_c_since, memory_order_acquire) != 0u) {
                        continue;
                    }
                    still_safe = false;
                }
                if (still_safe) {
                    atomic_store_explicit(&g_gc_stw_owner_tls, (uintptr_t)&__llgo2_tls, memory_order_relaxed);
                    LLGO2_TSAN_ACQUIRE(&g_gc_stw_active);
                    break;
                }

                llgo2_m_states_unlock();
                __llgo2_coro_pool_unlock();
                llgo2_os_mutex_unlock(&g_cleanup_mu);
                SCHED_UNLOCK();
                gc_hard_unlock();
            }
        }
        if (attempt < 64 || (any_c_draining && attempt < 128)) {
            llgo2_cpu_pause();
        } else {
            llgo2_os_yield();
        }
    }
#else
    (void)caller_is_mutator;
    gc_hard_lock();
    SCHED_LOCK();
    __llgo2_coro_pool_lock();
    llgo2_m_states_lock();
    atomic_store_explicit(&g_gc_stw_owner_tls, (uintptr_t)&__llgo2_tls, memory_order_relaxed);
#endif
}

static LLGO2_COLD_SIZE __attribute__((noinline)) uint64_t gc_stw_leave_keep_hard_lock(gc_stw_state* st, bool rebuild_fin_ht) {
    extern void __llgo2_coro_pool_unlock(void);
    for (int32_t k = 0; k < st->n_c_marked; k++) {
        llgo2_m_state* m = llgo2_m_state_at(st->c_marked[k]);
        if (m) atomic_fetch_and_explicit(&m->detached, ~LLGO2_DETACH_GC_STW, memory_order_release);
    }
    // Leave __llgo2_preempt_flag set so cooperative coro loops returning from
    // runtime.GC() still observe pending sysmon preemption ticks (__llgo2_yield
    // clears __llgo2_preempt_flag on the next poll).
    atomic_store_explicit(&g_gc_stw_owner_tls, 0u, memory_order_relaxed);
    LLGO2_TSAN_RELEASE(&g_gc_stw_active);
    atomic_store_explicit(&g_gc_stw_active, 0u, memory_order_release);
#if LLGO2_HAS_PTHREAD
    atomic_fetch_and_explicit(&g_gc_fork_state, ~LLGO2_FORK_STW_WANT, memory_order_release);
    llgo2_futex_wake(&g_gc_fork_state, 256);
#endif
    llgo2_futex_wake(&g_gc_stw_active, 256);
    uint64_t elapsed = gc_now_ns() - st->t_start_ns;
    llgo2_m_states_unlock();
    if (rebuild_fin_ht && g_fin_ht_cap > 0) fin_ht_rebuild_locked();
    __llgo2_coro_pool_unlock();
#if LLGO2_HAS_OS
    llgo2_os_mutex_unlock(&g_cleanup_mu);
#endif
    SCHED_UNLOCK();
    return elapsed;
}

static inline void gc_scan_dstack_frames(gc_mark_ctx* mc, llgo2_dstack_frame* top) {
    for (llgo2_dstack_frame* f = top; f != NULL; f = f->prev) {
        uint64_t bm = f->bitmap;
        if (bm == 0u) continue;
        void** words = (void**)((uint8_t*)f + sizeof(llgo2_dstack_frame));
        while (bm != 0u) {
            unsigned bit = (unsigned)__builtin_ctzll(bm);
            bm &= bm - 1u;
            void* p = words[bit];
            if (p) gc_mark_ptr_fast(mc, p, NULL);
        }
    }
}

static inline void gc_scan_cframe_frames(gc_mark_ctx* mc, llgo2_cframe_hdr* top) {
    for (llgo2_cframe_hdr* f = top; f != NULL; f = f->prev) {
        uint64_t bm = f->bitmap;
        if (bm == 0u) continue;
        void** words = (void**)((uint8_t*)f + sizeof(llgo2_cframe_hdr));
        while (bm != 0u) {
            unsigned bit = (unsigned)__builtin_ctzll(bm);
            bm &= bm - 1u;
            void* p = words[bit];
            if (p) gc_mark_ptr_fast(mc, p, NULL);
        }
    }
}

static __attribute__((noinline)) void gc_scan_all_roots_stw(gc_mark_ctx* mc, bool caller_is_mutator) {
    // 1. Exact global pointer roots (materialize lazy pkg_ctor batches on first GC).
    if (__builtin_expect(g_gc_global_batches_len != 0, 0)) {
        gc_materialize_global_batches();
    }
    for (int64_t i = 0; i < g_gc_num_globals; i++) {
        gc_scan_region_exact(mc, g_gc_globals[i].addr, g_gc_globals[i].ptrdata, g_gc_globals[i].bitmap, NULL);
    }

    // 1b. Exact 2B shadow-stack frames & EH catch chains across all live Ms (zero conservative scanning!).
#if LLGO2_HAS_OS
    llgo2_m_state* self_m = caller_is_mutator ? __llgo2_cur_m() : NULL;
    int32_t m_hi = atomic_load_explicit(&g_m_states_hi, memory_order_acquire);
    if (m_hi > LLGO2_MAX_M_STATES) m_hi = LLGO2_MAX_M_STATES;
    for (int32_t i = 0; i < m_hi; i++) {
        llgo2_m_state* m = llgo2_m_state_at(i);
        if (!m || atomic_load_explicit(&m->in_use, memory_order_acquire) == 0u) continue;
        if (m->gc_frame_slot != NULL) {
            llgo2_gc_frame* top = (atomic_load_explicit(&m->gc_idle, memory_order_acquire) != 0u)
                                  ? m->idle_gc_frame
                                  : *m->gc_frame_slot;
            if (top != NULL) gc_scan_shadow_frames(mc, top);
        }
        if (m->tls_state != NULL) {
            if (m->tls_state->susp_frame != NULL) {
                gc_mark_ptr(mc, (void*)m->tls_state->susp_frame);
            }
            if (m->tls_state->dstack_top != NULL) {
                gc_scan_dstack_frames(mc, m->tls_state->dstack_top);
            }
            if (m->tls_state->cframe_top != NULL) {
                gc_scan_cframe_frames(mc, m->tls_state->cframe_top);
            }
        }
        if (m->eh_catch_slot != NULL) {
            void* eh_top = *m->eh_catch_slot;
            if (eh_top != NULL) gc_scan_eh_catch_chain(mc, eh_top);
        }
    }
    // Also cover a calling mutator thread that didn't claim a dedicated M slot (fallback to M0).
    if (caller_is_mutator && (self_m == NULL || self_m->gc_frame_slot != &__llgo2_tls.gc_frame)) {
        if (__llgo2_tls.gc_frame != NULL) gc_scan_shadow_frames(mc, __llgo2_tls.gc_frame);
        if (__llgo2_tls.susp_frame != NULL) gc_mark_ptr(mc, (void*)__llgo2_tls.susp_frame);
        if (__llgo2_tls.dstack_top != NULL) gc_scan_dstack_frames(mc, __llgo2_tls.dstack_top);
        if (__llgo2_tls.cframe_top != NULL) gc_scan_cframe_frames(mc, __llgo2_tls.cframe_top);
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
        if (tls_eh_catch_top != NULL) gc_scan_eh_catch_chain(mc, (void*)tls_eh_catch_top);
#else
        if (__llgo2_tls.eh_catch_top != NULL) gc_scan_eh_catch_chain(mc, __llgo2_tls.eh_catch_top);
#endif
    }
#else
    (void)caller_is_mutator;
    if (__llgo2_tls.gc_frame != NULL) gc_scan_shadow_frames(mc, __llgo2_tls.gc_frame);
    if (__llgo2_tls.susp_frame != NULL) gc_mark_ptr(mc, (void*)__llgo2_tls.susp_frame);
    if (__llgo2_tls.dstack_top != NULL) gc_scan_dstack_frames(mc, __llgo2_tls.dstack_top);
    if (__llgo2_tls.cframe_top != NULL) gc_scan_cframe_frames(mc, __llgo2_tls.cframe_top);
    if (__llgo2_tls.eh_catch_top != NULL) gc_scan_eh_catch_chain(mc, __llgo2_tls.eh_catch_top);
#endif

    // 2. Exact stackless coroutine frames + parked/runnable goroutine shadow frames + saved defers.
    extern void __llgo2_coro_gc_mark_tls(void* wl_ptr,
                                         void (*mark_fn)(void*, void*),
                                         void (*scan_frames_fn)(void*, llgo2_gc_frame*),
                                         void (*scan_eh_fn)(void*, void*));
    __llgo2_coro_gc_mark_tls(mc,
                             (void (*)(void*, void*))gc_mark_ptr,
                             (void (*)(void*, llgo2_gc_frame*))gc_scan_shadow_frames,
                             (void (*)(void*, void*))gc_scan_eh_catch_chain);
    extern void __llgo2_coro_defers_gc_mark(void* wl_ptr, void (*mark_fn)(void*, void*));
    __llgo2_coro_defers_gc_mark(mc, (void (*)(void*, void*))gc_mark_ptr);

    // 3b. Registered finalizer/cleanup closures (NOT the watched objects) + in-flight ready finalizers.
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active) {
            if (g_finalizers[i].fv) gc_mark_ptr(mc, g_finalizers[i].fv);
            if (g_finalizers[i].iface_tab) gc_mark_ptr(mc, g_finalizers[i].iface_tab);
        }
    }
    for (llgo2_fin_inflight* inf = g_gc_fin_inflight; inf != NULL; inf = inf->next) {
        for (int64_t i = 0; i < inf->len; i++) {
            if (inf->arr[i].fv) gc_mark_ptr(mc, inf->arr[i].fv);
            if (inf->arr[i].iface_tab) gc_mark_ptr(mc, inf->arr[i].iface_tab);
            if (!inf->arr[i].is_zero_arg && inf->arr[i].obj) gc_mark_ptr(mc, inf->arr[i].obj);
        }
    }
#if LLGO2_HAS_OS
    for (int64_t i = g_cleanup_q_head; i < g_cleanup_q_tail; i++) {
        if (g_cleanup_q[i % g_cleanup_q_cap]) gc_mark_ptr(mc, g_cleanup_q[i % g_cleanup_q_cap]);
    }
#endif
}

// --- Full GC Cycle: Concurrent Tri-Color (Auto) or Synchronous Parallel (runtime.GC) ---

static inline void gc_flush_mcache_stats_stw(llgo2_tls_mcache* mc) {
    gc_flush_mcache_tlab_stw(mc);
    uint64_t cnt = atomic_exchange_explicit(&mc->pending_allocs, 0u, memory_order_relaxed);
    uint64_t bytes = atomic_exchange_explicit(&mc->pending_bytes, 0u, memory_order_relaxed);
    mc->since_flush_bytes = 0;
    if (cnt > 0) atomic_fetch_add_explicit(&g_llgo2_total_mallocs, cnt, memory_order_relaxed);
    if (bytes > 0) atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, bytes, memory_order_relaxed);
}

static void gc_madvise_free_bytes(void* p, size_t bytes) {
    if (!p || bytes == 0) return;
#if LLGO2_HAS_WINDOWS
    VirtualAlloc(p, bytes, MEM_RESET, PAGE_READWRITE);
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
    madvise(p, bytes, MADV_FREE_REUSABLE);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    madvise(p, bytes, MADV_DONTNEED);
#endif
}

static llgo2_gc_chunk* gc_reap_empty_chunks_locked(void) {
    llgo2_gc_chunk* dead_chunks = NULL;
    llgo2_gc_chunk** cp = &g_gc_chunks;
    while (*cp != NULL) {
        llgo2_gc_chunk* ch = *cp;
        if (ch != g_gc_cur_chunk && ch->live_spans == 0 && ch->bump_off >= ch->size) {
            llgo2_gc_span** fp = &g_gc_free_spans;
            while (*fp != NULL) {
                if ((*fp)->chunk == ch) {
                    llgo2_gc_span* ds = *fp;
                    *fp = ds->bin_next;
                    g_gc_free_span_count--;
                    gc_free_span_struct_locked(ds);
                } else {
                    fp = &(*fp)->bin_next;
                }
            }
            *cp = ch->next;
            ch->next = dead_chunks;
            dead_chunks = ch;
            atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)ch->size, memory_order_relaxed);
        } else {
            cp = &ch->next;
        }
    }
    return dead_chunks;
}

typedef struct {
    llgo2_page_chunk* pch;
    uint16_t          start;
    uint16_t          len;
} gc_scav_page_run;

// Perform OS madvise reclamation on pre-reserved page runs and detached idle
// small spans OUTSIDE gc_hard_lock(), then briefly re-acquire gc_hard_lock()
// to publish free/scavenged bitmaps and return the small spans to g_gc_free_spans.
static void gc_madvise_and_return_scavenged(const gc_scav_page_run* runs, size_t n_runs,
                                            llgo2_gc_span* scav_small) {
    if (n_runs == 0 && scav_small == NULL) return;
    for (size_t i = 0; i < n_runs; i++) {
        void* adv_ptr = (void*)(runs[i].pch->base + ((size_t)runs[i].start << LLGO2_SPAN_SHIFT));
        size_t adv_bytes = (size_t)runs[i].len << LLGO2_SPAN_SHIFT;
        gc_madvise_free_bytes(adv_ptr, adv_bytes);
    }
    for (llgo2_gc_span* s = scav_small; s != NULL; s = s->bin_next) {
        gc_madvise_free_bytes((void*)s->base, LLGO2_SPAN_SIZE);
    }
    gc_hard_lock();
    for (size_t i = 0; i < n_runs; i++) {
        llgo2_page_chunk* pch = runs[i].pch;
        uint32_t end = (uint32_t)runs[i].start + (uint32_t)runs[i].len;
        for (uint32_t q = runs[i].start; q < end; q++) {
            uint64_t bit = 1ULL << (q & 63u);
            pch->free_bits[q >> 6] |= bit;
            pch->scavenged_bits[q >> 6] |= bit;
#if defined(__linux__) && LLGO2_HAS_PTHREAD
            pch->zero_bits[q >> 6] |= bit;
#endif
        }
        pch->free_pages += runs[i].len;
        g_page_free_pages += runs[i].len;
    }
    while (scav_small != NULL) {
        llgo2_gc_span* s = scav_small;
        scav_small = s->bin_next;
        s->scavenged = 1;
        if (s->chunk && s->chunk->live_spans > 0) s->chunk->live_spans--;
        s->bin_next = g_gc_free_spans;
        g_gc_free_spans = s;
        g_gc_free_span_count++;
    }
    gc_hard_unlock();
}

static void gc_release_dead_os_lists(llgo2_gc_span* dead_large, llgo2_page_chunk* dead_pchunks, llgo2_gc_chunk* dead_chunks) {
    while (dead_large != NULL) {
        llgo2_gc_span* s = dead_large;
        dead_large = s->all_next;
        gc_mmap_free_bytes((void*)s->base, s->npages << LLGO2_SPAN_SHIFT);
        gc_hard_lock();
        gc_free_span_struct_locked(s);
        gc_hard_unlock();
    }
    while (dead_pchunks != NULL) {
        llgo2_page_chunk* pch = dead_pchunks;
        dead_pchunks = pch->next;
        gc_mmap_free_bytes(pch->raw_base, pch->raw_size);
        free(pch);
    }
    while (dead_chunks != NULL) {
        llgo2_gc_chunk* ch = dead_chunks;
        dead_chunks = ch->next;
        gc_mmap_free_bytes((void*)ch->base, ch->size);
        free(ch);
    }
}

static LLGO2_COLD_SIZE __attribute__((noinline)) void gc_collect_cycle(bool concurrent, bool caller_is_mutator) {
#if LLGO2_HAS_OS
    // Mark calling mutator gc_idle while waiting on g_gc_cycle_mu so an in-progress
    // STW by another thread can park us without deadlocking on g_gc_cycle_mu!
    llgo2_m_state* cycle_m = caller_is_mutator ? __llgo2_cur_m() : NULL;
    if (cycle_m) llgo2_m_enter_gc_idle(cycle_m);
    llgo2_os_mutex_lock(&g_gc_cycle_mu);
    if (cycle_m) atomic_fetch_sub_explicit(&cycle_m->gc_idle, 1u, memory_order_seq_cst);
    // Lazily spawn parallel mark/sweep helpers once heap grows past 512 KiB (64 spans).
    if (g_gc_span_count >= 64u) {
        gc_ensure_workers_started();
    }
#else
    concurrent = false;
#endif
    atomic_store_explicit(&g_gc_active_atomic, 1u, memory_order_release);
    atomic_store_explicit(&g_gc_in_progress, 1u, memory_order_release);
    atomic_store_explicit(&g_gc_alloc_since_gc, 0, memory_order_relaxed);

    gc_stw_state stw;
    uint64_t stw1_ns = 0;

#if LLGO2_HAS_OS
    if (concurrent) {
        // ======================= STW 1: Mark Setup & Root Scan =======================
        gc_stw_enter(&stw, false);
        gc_run_pool_cleanup_stw();
        for (llgo2_tls_mcache* mc = g_gc_mcaches; mc != NULL; mc = mc->next) {
            gc_flush_mcache_stats_stw(mc);
            mc->wb_len = 0;
        }
        uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_acquire);
        uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_acquire);
        bool has_heap = (g_gc_span_count > 0 && min_a < max_a);
        if (has_heap) {
            atomic_store_explicit(&__llgo2_wb_enabled, 1u, memory_order_release);
            atomic_store_explicit(&g_gc_alloc_black, 1u, memory_order_release);
            gc_mark_ctx root_mc = { NULL, NULL, min_a, max_a, false, false, false, NULL };
            gc_scan_all_roots_stw(&root_mc, false);
            gc_mctx_flush(&root_mc);
        }
        stw1_ns = gc_stw_leave_keep_hard_lock(&stw, false);
        gc_hard_unlock(); // Mutators resume immediately with full allocation & WB!

        if (has_heap) {
            // ================= Concurrent Parallel Mark (0 ms STW!) ==================
            int max_h = gc_max_helpers_for_gomaxprocs();
            int conc_helpers = max_h > 1 ? (max_h / 2) : max_h;
            gc_run_parallel_mark(min_a, max_a, conc_helpers, true);
        }
    }
#endif

    // =================== STW (Full Sync Mark OR STW2 Termination) ====================
    gc_stw_enter(&stw, caller_is_mutator);
    if (!concurrent) {
        gc_run_pool_cleanup_stw();
    }

    // Flush per-thread accounting, drain per-thread WB buffers (STW2), and detach active spans.
    uintptr_t min_a = atomic_load_explicit(&g_gc_min_addr, memory_order_acquire);
    uintptr_t max_a = atomic_load_explicit(&g_gc_max_addr, memory_order_acquire);
    bool has_heap = (g_gc_span_count > 0 && min_a < max_a);

    gc_mark_ctx root_mc = { NULL, NULL, min_a, max_a, false, false, false, NULL };
    for (llgo2_tls_mcache* mc = g_gc_mcaches; mc != NULL; mc = mc->next) {
        gc_flush_mcache_stats_stw(mc);
        if (concurrent && has_heap && mc->wb_len > 0) {
            uint32_t wn = mc->wb_len;
            if (wn > LLGO2_WB_BUF_CAP) wn = LLGO2_WB_BUF_CAP;
            for (uint32_t i = 0; i < wn; i++) {
                gc_mark_ptr(&root_mc, mc->wb_buf[i]);
            }
            mc->wb_len = 0;
        }
        if (mc->wb_wbuf != NULL) {
            gc_wbuf* wb = (gc_wbuf*)mc->wb_wbuf;
            mc->wb_wbuf = NULL;
            if (concurrent && has_heap && wb->len > 0) gc_wbuf_push_full(wb);
            else gc_wbuf_put_empty(wb);
        }
        for (uint32_t b = 0; b < LLGO2_NUM_BINS; b++) {
            if (mc->active[b]) {
                mc->active[b]->in_mcache = 0;
                mc->active[b] = NULL;
            }
            llgo2_gc_span* rs = mc->bin_reserve[b];
            mc->bin_reserve[b] = NULL;
            while (rs) {
                llgo2_gc_span* nxt = rs->bin_next;
                rs->bin_next = NULL;
                rs->in_mcache = 0;
                rs = nxt;
            }
        }
        for (uint32_t p = 0; p <= LLGO2_MCACHE_LARGE_MAX_PGS; p++) {
            mc->large_cache[p] = NULL;
        }
    }

    if (has_heap) {
        // Scan roots (for sync mode: full root scan; for concurrent STW2: fast <30 us safety rescan).
        gc_scan_all_roots_stw(&root_mc, caller_is_mutator);
        gc_mctx_flush(&root_mc);

        // Drain worklist (parallel only for sync GC or large residual STW2 to avoid
        // waking sleeping helper threads for tiny residual work under contention).
#if LLGO2_HAS_OS
        if (!concurrent || atomic_load_explicit(&g_gc_full_wbuf_count, memory_order_acquire) >= 32u) {
            gc_run_parallel_mark(min_a, max_a, gc_max_helpers_for_gomaxprocs(), false);
        } else {
            gc_worker_drain_loop(min_a, max_a, false, false);
        }
#else
        gc_worker_drain_loop(min_a, max_a, false, false);
#endif

        // 4a. Go finalizer dependency ordering (A -> B: mark B so finalA runs before finalB).
        if (g_fin_len > 0) {
            bool marked_any = false;
            for (int64_t i = 0; i < g_fin_len; i++) {
                if (!g_finalizers[i].active || g_finalizers[i].is_zero_arg) continue;
                llgo2_gc_span* fs = NULL;
                uint32_t fslot = 0;
                if (gc_obj_resolve((uintptr_t)g_finalizers[i].obj, &fs, &fslot) && !gc_obj_is_marked(fs, fslot)) {
                    if (fs->is_scan) {
                        gc_scan_span_obj(&root_mc, fs, fslot);
                        marked_any = true;
                    }
                }
            }
            if (marked_any) {
                gc_mctx_flush(&root_mc);
                gc_worker_drain_loop(min_a, max_a, false, false);
            }
        }

        // 4b. Clear weak pointers targeting unmarked objects in O(1) per entry.
        for (int64_t i = 0; i < g_weak_len; i++) {
            if (g_weak_entries[i].active && g_weak_entries[i].span != NULL &&
                !gc_obj_is_marked(g_weak_entries[i].span, g_weak_entries[i].slot)) {
                atomic_store_explicit(g_weak_entries[i].cell, NULL, memory_order_release);
                g_weak_entries[i].active = 0;
            }
        }
        if (g_weak_len > 64) {
            int64_t w = 0;
            for (int64_t i = 0; i < g_weak_len; i++) {
                if (g_weak_entries[i].active) g_weak_entries[w++] = g_weak_entries[i];
            }
            g_weak_len = w;
        }
    }

    // Turn off concurrent WB & alloc-black before sweeping.
    if (concurrent) {
        atomic_store_explicit(&__llgo2_wb_enabled, 0u, memory_order_release);
        atomic_store_explicit(&g_gc_alloc_black, 0u, memory_order_release);
    }

    // 5a. Detach ready finalizers/cleanups in O(F) and keep finalized objects alive this cycle.
    if (g_fin_len > 0) {
        size_t need_ready = (size_t)g_fin_len * sizeof(llgo2_finalizer);
        if (need_ready > g_gc_ready_cap_bytes) {
            size_t alloc_bytes = need_ready < 4096u ? 4096u : need_ready * 2u;
            llgo2_finalizer* nb = (llgo2_finalizer*)gc_mmap_alloc_bytes(alloc_bytes);
            if (nb) {
                gc_mmap_free_bytes(g_gc_ready_buf, g_gc_ready_cap_bytes);
                g_gc_ready_buf = nb;
                g_gc_ready_cap_bytes = alloc_bytes;
            }
        }
    }
    int64_t ready_len = 0;
    int64_t ready_cap = (int64_t)(g_gc_ready_cap_bytes / sizeof(llgo2_finalizer));
    bool fin_compacted_need_ht = false;
    if (g_fin_len > 0 && has_heap) {
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (!g_finalizers[i].active) continue;
            llgo2_gc_span* fs = NULL;
            uint32_t fslot = 0;
            if (!gc_obj_resolve((uintptr_t)g_finalizers[i].obj, &fs, &fslot)) continue;
            if (!gc_obj_is_marked(fs, fslot)) {
                if (g_gc_ready_buf && ready_len < ready_cap) {
                    g_gc_ready_buf[ready_len++] = g_finalizers[i];
                }
                g_finalizers[i].active = 0;
                fin_compacted_need_ht = true;
                if (!g_finalizers[i].is_zero_arg) {
                    gc_obj_set_marked(fs, fslot);
                }
            }
        }
    }

    // 5b. Parallel word-level bitmap sweep across g_gc_spans + fast compaction.
    memset(g_gc_partial_spans, 0, sizeof(g_gc_partial_spans));
#if LLGO2_HAS_OS
    gc_run_parallel_sweep(g_gc_span_count);
#else
    gc_worker_sweep_loop(g_gc_span_count);
#endif

    int64_t live_bytes = 0;
    llgo2_gc_span* dead_large_spans = NULL;
    llgo2_gc_span* empty_small_spans = NULL;
    size_t write_idx = 0;
    for (size_t i = 0; i < g_gc_span_count; i++) {
        llgo2_gc_span* s = g_gc_spans[i];
        s->bin_next = NULL;
        if (s->is_large) {
            if (!s->large_marked || s->large_in_cache) {
                bool was_cached = (s->large_in_cache != 0);
                s->large_in_cache = 0;
                s->large_marked = 0;
                if (!was_cached) {
                    if (s->mprof_cnt > 0) {
                        (void)gc_mprof_free_stw((void*)s->base);
                        s->mprof_cnt = 0;
                    }
                    g_gc_freed_objs++;
                }
                gc_radix_unregister_span_locked(s);
                size_t map_bytes = s->npages << LLGO2_SPAN_SHIFT;
                if (s->npages <= LLGO2_LARGE_CACHE_MAX_PGS &&
                    g_gc_large_cache_bytes + map_bytes <= LLGO2_LARGE_CACHE_MAX_BYTES) {
                    s->idle_cycles = 0;
                    s->all_next = g_gc_large_cache[s->npages];
                    g_gc_large_cache[s->npages] = s;
                    g_gc_large_cache_bytes += map_bytes;
                } else if (s->page_chunk != NULL) {
                    // Return to coalescing 4 MiB page pool (zero munmap, instant multi-size reuse!).
                    gc_page_free_locked(s->page_chunk, s->page_idx, s->npages);
                    gc_free_span_struct_locked(s);
                } else {
                    s->all_next = dead_large_spans;
                    dead_large_spans = s;
                    atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
                }
            } else {
                s->large_marked = 0;
                live_bytes += (int64_t)s->elem_size;
                g_gc_spans[write_idx++] = s;
            }
            continue;
        }
        g_gc_freed_objs += (int64_t)s->sweep_freed;
        if (s->live_count == 0) {
            gc_radix_unregister_span_locked(s);
            s->all_next = empty_small_spans;
            empty_small_spans = s;
        } else {
            live_bytes += (int64_t)s->live_count * (int64_t)s->elem_size;
            if (s->scan_word < s->n_words) {
                s->bin_next = g_gc_partial_spans[s->bin];
                g_gc_partial_spans[s->bin] = s;
            }
            g_gc_spans[write_idx++] = s;
        }
    }
    g_gc_span_count = write_idx;

    int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_relaxed);
    atomic_store_explicit(&g_gc_live_bytes_atomic, live_bytes, memory_order_relaxed);
    atomic_store_explicit(&g_gc_next_threshold, gc_compute_threshold(live_bytes, pct), memory_order_release);

    if (g_fin_len > 32) {
        int64_t w = 0;
        for (int64_t i = 0; i < g_fin_len; i++) {
            if (g_finalizers[i].active) g_finalizers[w++] = g_finalizers[i];
        }
        if (w != g_fin_len) fin_compacted_need_ht = true;
        g_fin_len = w;
    }
    uint64_t cycle_num = (uint64_t)atomic_fetch_add_explicit(&g_gc_cycles, 1, memory_order_release) + 1u;

    uint64_t stw2_ns = gc_stw_leave_keep_hard_lock(&stw, fin_compacted_need_ht);
    gc_record_cycle_pause(cycle_num, stw1_ns, stw2_ns);

    // Recycle empty small spans into free pool; release large scan_slots buffers
    // once free pool headroom is filled so idle spans do not pin C heap metadata.
    while (empty_small_spans != NULL) {
        llgo2_gc_span* s = empty_small_spans;
        empty_small_spans = s->all_next;
        s->all_next = NULL;
        s->mprof_cnt = 0;
        s->scavenged = 0;
        s->idle_cycles = 0;
        if (s->scan_slots && g_gc_free_span_count >= 64u) {
            free(s->scan_slots);
            s->scan_slots = NULL;
            s->scan_slots_cap = 0;
        }
        if (s->chunk && s->chunk->live_spans > 0) s->chunk->live_spans--;
        s->bin_next = g_gc_free_spans;
        g_gc_free_spans = s;
        g_gc_free_span_count++;
    }
    llgo2_gc_chunk* dead_chunks = (g_gc_free_span_count > 64u) ? gc_reap_empty_chunks_locked() : NULL;

    // Decay idle cached large spans (unused for >= 3 consecutive GC cycles) back
    // to the coalescing page pool so burst large buffers don't pin RSS forever.
    if (g_gc_large_cache_bytes > 0) {
        for (size_t np = 1; np <= LLGO2_LARGE_CACHE_MAX_PGS; np++) {
            llgo2_gc_span** lp = &g_gc_large_cache[np];
            while (*lp != NULL) {
                llgo2_gc_span* ls = *lp;
                if (ls->idle_cycles < 255u) ls->idle_cycles++;
                if (ls->idle_cycles >= 3u) {
                    *lp = ls->all_next;
                    ls->all_next = NULL;
                    size_t map_bytes = ls->npages << LLGO2_SPAN_SHIFT;
                    if (g_gc_large_cache_bytes >= map_bytes) g_gc_large_cache_bytes -= map_bytes;
                    else g_gc_large_cache_bytes = 0;
                    if (ls->page_chunk != NULL) {
                        gc_page_free_locked(ls->page_chunk, ls->page_idx, ls->npages);
                        gc_free_span_struct_locked(ls);
                    } else {
                        ls->all_next = dead_large_spans;
                        dead_large_spans = ls;
                        atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
                    }
                    continue;
                }
                lp = &ls->all_next;
            }
        }
    }

    // Reserve idle free small spans inside partially empty 2 MiB chunks for
    // unlocked OS madvise scavenging (avoiding permanent RSS pinning on bursts).
    llgo2_page_chunk* dead_pchunks = NULL;
    llgo2_gc_span* scav_small_spans = NULL;
    gc_scav_page_run scav_page_runs[64];
    size_t n_scav_page_runs = 0;
    {
        int64_t mem_lim = atomic_load_explicit(&g_gc_mem_limit, memory_order_relaxed);
        bool has_mem_lim = (mem_lim > 0 && mem_lim < INT64_MAX);
        size_t keep_free_spans = has_mem_lim ? 16u : 64u;
        size_t small_scav_budget = (g_gc_free_span_count > keep_free_spans) ? (g_gc_free_span_count - keep_free_spans) : 0u;
        if (small_scav_budget > 128u) small_scav_budget = 128u;
        llgo2_gc_span** fp = &g_gc_free_spans;
        while (*fp != NULL) {
            llgo2_gc_span* s = *fp;
            if (!s->scavenged) {
                if (s->idle_cycles < 255u) s->idle_cycles++;
                if (small_scav_budget > 0 && s->idle_cycles >= 2u && s->chunk != NULL) {
                    *fp = s->bin_next;
                    g_gc_free_span_count--;
                    // Pin parent chunk while madvise runs outside gc_hard_lock().
                    s->chunk->live_spans++;
                    if (s->scan_slots) { free(s->scan_slots); s->scan_slots = NULL; s->scan_slots_cap = 0; }
                    s->bin_next = scav_small_spans;
                    scav_small_spans = s;
                    small_scav_budget--;
                    continue;
                }
            }
            fp = &s->bin_next;
        }

        // Scavenge completely empty 4 MiB coalescing page chunks beyond warm working-set headroom,
        // and reserve large contiguous free runs in partial chunks for unlocked madvise.
        size_t keep_free_pgs = (live_bytes > 0) ? ((size_t)live_bytes >> (LLGO2_SPAN_SHIFT + 1u)) : 0u;
        if (keep_free_pgs < 768u) keep_free_pgs = 768u;   // >= 6 MiB warm headroom (compact RSS, low page-fault churn)
        if (keep_free_pgs > 1536u) keep_free_pgs = 1536u; // <= 12 MiB cap
        if (has_mem_lim) {
            keep_free_pgs = 256u; // 2 MiB under explicit GOMEMLIMIT
        }
        size_t min_scav_run = has_mem_lim ? 16u : 128u; // 128 KiB under GOMEMLIMIT, 1 MiB default (preserves warm 64K spans)
        size_t scav_budget_pgs = (g_page_free_pages > keep_free_pgs) ? (g_page_free_pages - keep_free_pgs) : 0u;
        llgo2_page_chunk** pp = &g_page_chunks;
        while (*pp != NULL) {
            llgo2_page_chunk* pch = *pp;
            if (pch->free_pages == pch->total_pages) {
                pch->idle_cycles++;
                if (g_page_free_pages > keep_free_pgs &&
                    (pch->idle_cycles >= 1u || g_page_free_pages > keep_free_pgs * 2u)) {
                    *pp = pch->next;
                    pch->next = dead_pchunks;
                    dead_pchunks = pch;
                    g_page_free_pages -= pch->free_pages;
                    if (scav_budget_pgs >= pch->free_pages) scav_budget_pgs -= pch->free_pages;
                    else scav_budget_pgs = 0u;
                    atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)pch->raw_size, memory_order_relaxed);
                    continue;
                }
            } else {
                pch->idle_cycles = 0;
                if (scav_budget_pgs >= min_scav_run && pch->free_pages >= min_scav_run && n_scav_page_runs < 64u) {
                    uint32_t run_start = 0, run_len = 0;
                    for (uint32_t p = 0; p <= pch->total_pages; p++) {
                        bool avail = false;
                        if (p < pch->total_pages) {
                            uint32_t w = p >> 6, b = p & 63u;
                            uint64_t bit = 1ULL << b;
                            avail = ((pch->free_bits[w] & bit) != 0ULL) && ((pch->scavenged_bits[w] & bit) == 0ULL);
                        }
                        if (avail) {
                            if (run_len == 0) run_start = p;
                            run_len++;
                        } else {
                            if (run_len >= min_scav_run && n_scav_page_runs < 64u) {
                                // Reserve run (clear free_bits) so unlocked madvise cannot race with allocation.
                                for (uint32_t q = run_start; q < run_start + run_len; q++) {
                                    pch->free_bits[q >> 6] &= ~(1ULL << (q & 63u));
                                }
                                pch->free_pages -= (uint16_t)run_len;
                                g_page_free_pages -= run_len;
                                scav_page_runs[n_scav_page_runs++] = (gc_scav_page_run){
                                    pch, (uint16_t)run_start, (uint16_t)run_len
                                };
                                if (scav_budget_pgs >= run_len) scav_budget_pgs -= run_len;
                                else scav_budget_pgs = 0u;
                                if (scav_budget_pgs < min_scav_run || n_scav_page_runs >= 64u) break;
                            }
                            run_len = 0;
                        }
                    }
                }
            }
            pp = &pch->next;
        }
    }

    llgo2_finalizer* ready = NULL;
    llgo2_fin_inflight inflight = { NULL, NULL, 0 };
    if (ready_len > 0 && g_gc_ready_buf) {
        ready = (llgo2_finalizer*)malloc((size_t)ready_len * sizeof(llgo2_finalizer));
        if (ready) {
            memcpy(ready, g_gc_ready_buf, (size_t)ready_len * sizeof(llgo2_finalizer));
            inflight.arr = ready;
            inflight.len = ready_len;
            inflight.next = g_gc_fin_inflight;
            g_gc_fin_inflight = &inflight;
        } else {
            ready_len = 0;
        }
    }

    atomic_store_explicit(&g_gc_in_progress, 0u, memory_order_release);
    atomic_store_explicit(&g_gc_active_atomic, 0u, memory_order_release);
    gc_hard_unlock();
#if LLGO2_HAS_OS
    llgo2_os_mutex_unlock(&g_gc_cycle_mu);
#endif

    // 5c. Return oversized dead large spans, empty chunks, and scavenged runs to OS outside all locks.
    gc_madvise_and_return_scavenged(scav_page_runs, n_scav_page_runs, scav_small_spans);
    gc_release_dead_os_lists(dead_large_spans, dead_pchunks, dead_chunks);

    // 6. Execute ready finalizers/cleanups outside GC/scheduler locks and outside synctest bubbles.
    llgo2_synctest_bubble* saved_fin_bubble = tls_cur_bubble;
    tls_cur_bubble = NULL;
    bool enqueued_cleanup = false;
    for (int64_t i = 0; i < ready_len; i++) {
        if (ready[i].is_zero_arg && llgo2_cleanup_enqueue(ready[i].fv)) {
            enqueued_cleanup = true;
            continue;
        }
        if (ready[i].is_zero_arg) {
            llgo2_call_fv0(ready[i].fv);
        } else if (ready[i].iface_tab != NULL) {
            __llgo2_call_finalizer(ready[i].fv, (uintptr_t)ready[i].iface_tab, (uintptr_t)ready[i].obj, ready[i].ret_size);
        } else if (ready[i].ret_size > 0) {
            __llgo2_call_finalizer(ready[i].fv, (uintptr_t)ready[i].obj, 0, ready[i].ret_size);
        } else {
            llgo2_call_fv1(ready[i].fv, ready[i].obj);
        }
    }
    tls_cur_bubble = saved_fin_bubble;
    if (ready != NULL) {
        gc_hard_lock();
        llgo2_fin_inflight** pp = &g_gc_fin_inflight;
        while (*pp != NULL) {
            if (*pp == &inflight) { *pp = inflight.next; break; }
            pp = &(*pp)->next;
        }
        gc_hard_unlock();
        free(ready);
    }
#if LLGO2_HAS_OS
    if (enqueued_cleanup && caller_is_mutator) {
        __llgo2_entersyscall();
        llgo2_os_mutex_lock(&g_cleanup_mu);
        if (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
            uint64_t deadline = gc_now_ns() + 20000000ULL;
            while (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
                uint64_t now = gc_now_ns();
                if (now >= deadline) break;
                uint32_t ms = (uint32_t)((deadline - now + 999999ULL) / 1000000ULL);
                if (ms < 1u) ms = 1u;
                if (!llgo2_os_cond_timedwait_ms(&g_cleanup_empty_cv, &g_cleanup_mu, ms)) break;
            }
        }
        llgo2_os_mutex_unlock(&g_cleanup_mu);
        __llgo2_exitsyscall();
    }
#endif
}

static void gc_trigger_auto_gc(void) {
    int32_t pct = atomic_load_explicit(&g_gc_percent, memory_order_acquire);
    if (pct < 0) return;
#if LLGO2_HAS_OS
    // Use background concurrent Tri-Color GC when live set >= 4 MiB, heap >= 8 MiB
    // (1024 spans), or HeapSys >= 16 MiB so large-heap mutators only experience
    // sub-millisecond STW1 + STW2 pauses; small mostly-dead heaps and GOGC=0 collect inline.
    if (pct > 0 && g_gc_conc_mode != 0 &&
        (atomic_load_explicit(&g_gc_live_bytes_atomic, memory_order_relaxed) >= (4LL * 1024 * 1024) ||
         atomic_load_explicit(&g_gc_heap_sys_atomic, memory_order_relaxed) >= (16LL * 1024 * 1024) ||
         g_gc_span_count >= 1024u)) {
        gc_ensure_bg_started();
        if (__atomic_load_n(&g_gc_bg_started, __ATOMIC_ACQUIRE)) {
            llgo2_os_mutex_lock(&g_gc_bg_mu);
            if (atomic_load_explicit(&g_gc_percent, memory_order_acquire) >= 0) {
                g_gc_bg_requested = true;
                llgo2_os_cond_signal(&g_gc_bg_cv);
            }
            llgo2_os_mutex_unlock(&g_gc_bg_mu);
            return;
        }
    }
#endif
    __llgo2_gc_collect();
}

void __llgo2_gc_collect(void) {
    gc_collect_cycle(false, true);
}

int64_t __llgo2_gc_freed_count(void) { return g_gc_freed_objs; }
int64_t __llgo2_gc_cycles(void) { return atomic_load_explicit(&g_gc_cycles, memory_order_acquire); }

bool __llgo2_gc_is_heap_ptr(void* p) {
    if (!p) return false;
    gc_hard_lock();
    llgo2_gc_span* s = NULL;
    uint32_t slot = 0;
    bool found = gc_obj_resolve((uintptr_t)p, &s, &slot);
    gc_hard_unlock();
    return found;
}

void __llgo2_set_preempt(int32_t v) {
    atomic_store_explicit(&__llgo2_preempt_flag, v, memory_order_relaxed);
}

LLGO2_COLD_SIZE void __llgo2_free_os_memory(void) {
    __llgo2_gc_collect();
    llgo2_gc_span* dead_large = NULL;
    llgo2_page_chunk* dead_pchunks = NULL;
    llgo2_gc_chunk* dead_chunks = NULL;
    llgo2_gc_span* scav_small = NULL;
    gc_scav_page_run scav_runs[256];
    size_t n_scav_runs = 0;
    gc_hard_lock();
    // 1. Evict all cached large spans back to page pool or direct unmap.
    for (size_t np = 1; np <= LLGO2_LARGE_CACHE_MAX_PGS; np++) {
        llgo2_gc_span* s = g_gc_large_cache[np];
        g_gc_large_cache[np] = NULL;
        while (s != NULL) {
            llgo2_gc_span* next = s->all_next;
            s->all_next = NULL;
            size_t map_bytes = s->npages << LLGO2_SPAN_SHIFT;
            if (g_gc_large_cache_bytes >= map_bytes) g_gc_large_cache_bytes -= map_bytes;
            else g_gc_large_cache_bytes = 0;
            if (s->page_chunk != NULL) {
                gc_page_free_locked(s->page_chunk, s->page_idx, s->npages);
                gc_free_span_struct_locked(s);
            } else {
                s->all_next = dead_large;
                dead_large = s;
                atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)map_bytes, memory_order_relaxed);
            }
            s = next;
        }
    }
    // 2. Unmap all completely empty coalescing page chunks; reserve partial free runs for unlocked madvise.
    llgo2_page_chunk** pp = &g_page_chunks;
    while (*pp != NULL) {
        llgo2_page_chunk* pch = *pp;
        if (pch->free_pages == pch->total_pages) {
            *pp = pch->next;
            pch->next = dead_pchunks;
            dead_pchunks = pch;
            g_page_free_pages -= pch->free_pages;
            atomic_fetch_sub_explicit(&g_gc_heap_sys_atomic, (int64_t)pch->raw_size, memory_order_relaxed);
            continue;
        }
        uint32_t run_start = 0, run_len = 0;
        for (uint32_t p = 0; p <= pch->total_pages; p++) {
            bool avail = false;
            if (p < pch->total_pages) {
                uint32_t w = p >> 6, b = p & 63u;
                uint64_t bit = 1ULL << b;
                avail = ((pch->free_bits[w] & bit) != 0ULL) && ((pch->scavenged_bits[w] & bit) == 0ULL);
            }
            if (avail) {
                if (run_len == 0) run_start = p;
                run_len++;
            } else {
                if (run_len >= 8u && n_scav_runs < 256u) {
                    for (uint32_t q = run_start; q < run_start + run_len; q++) {
                        pch->free_bits[q >> 6] &= ~(1ULL << (q & 63u));
                    }
                    pch->free_pages -= (uint16_t)run_len;
                    g_page_free_pages -= run_len;
                    scav_runs[n_scav_runs++] = (gc_scav_page_run){
                        pch, (uint16_t)run_start, (uint16_t)run_len
                    };
                }
                run_len = 0;
            }
        }
        pp = &pch->next;
    }
    // 3. Unmap completely empty small-span chunks; reserve remaining free small spans for unlocked madvise.
    dead_chunks = gc_reap_empty_chunks_locked();
    {
        llgo2_gc_span** fp = &g_gc_free_spans;
        while (*fp != NULL) {
            llgo2_gc_span* s = *fp;
            if (!s->scavenged && s->chunk != NULL) {
                *fp = s->bin_next;
                g_gc_free_span_count--;
                s->chunk->live_spans++;
                if (s->scan_slots) { free(s->scan_slots); s->scan_slots = NULL; s->scan_slots_cap = 0; }
                s->bin_next = scav_small;
                scav_small = s;
                continue;
            }
            fp = &s->bin_next;
        }
    }
    gc_hard_unlock();
    gc_madvise_and_return_scavenged(scav_runs, n_scav_runs, scav_small);
    gc_release_dead_os_lists(dead_large, dead_pchunks, dead_chunks);
}

// M28/P0-1: Fork-safety hooks wired to syscall.runtime_{BeforeFork,AfterFork,AfterForkInChild}.
// Atomically serialize fork against GC STW via g_gc_fork_state BEFORE acquiring
// gc_hard_lock(), guaranteeing zero AB-BA overlap between fork() and STW.
LLGO2_COLD_SIZE void __llgo2_gc_before_fork(void) {
#if LLGO2_HAS_PTHREAD
    for (;;) {
        uint32_t fst = atomic_load_explicit(&g_gc_fork_state, memory_order_acquire);
        if ((fst & LLGO2_FORK_STW_WANT) != 0u ||
            atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
            if (atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u) {
                llgo2_gc_wait_stw_done();
            } else {
                llgo2_m_state* m = __llgo2_cur_m();
                llgo2_m_enter_gc_idle(m);
                llgo2_futex_wait_timeout(&g_gc_fork_state, fst, 1000000LL);
                llgo2_m_exit_gc_idle(m);
            }
            continue;
        }
        if (atomic_compare_exchange_weak_explicit(
                &g_gc_fork_state, &fst, fst + 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            break;
        }
    }
    gc_hard_lock();
    // Prevent coroutine suspension / __llgo2_yield() between BeforeFork and
    // AfterFork (both in the parent holding gc_hard_lock and in the forked child
    // before execve where parent scheduler threads/locks no longer exist!).
    __llgo2_tls.no_suspend_depth++;
    __llgo2_tls.no_suspend_expected++;
#endif
}

LLGO2_COLD_SIZE void __llgo2_gc_after_fork(void) {
#if LLGO2_HAS_PTHREAD
    gc_hard_unlock();
    uint32_t prev = atomic_fetch_sub_explicit(&g_gc_fork_state, 1u, memory_order_acq_rel);
    if ((prev & ~LLGO2_FORK_STW_WANT) == 1u) {
        llgo2_futex_wake(&g_gc_fork_state, 256);
    }
    if (__llgo2_tls.no_suspend_depth > 0) __llgo2_tls.no_suspend_depth--;
    if (__llgo2_tls.no_suspend_expected > 0) __llgo2_tls.no_suspend_expected--;
#endif
}

LLGO2_COLD_SIZE void __llgo2_gc_after_fork_child(void) {
#if LLGO2_HAS_PTHREAD
    // Forked child has only the single calling OS thread before execve():
    // keep no_suspend_depth >= 1 and disable GMP/preemption so loop backedges
    // inside forkAndExecInChild($coro) never suspend or touch parent locks.
    if (__llgo2_tls.no_suspend_depth == 0) __llgo2_tls.no_suspend_depth = 1;
    if (__llgo2_tls.no_suspend_expected == 0) __llgo2_tls.no_suspend_expected = 1;
    atomic_store_explicit(&g_gmp_active, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
    atomic_store_explicit(&g_gc_fork_state, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_stw_active, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_in_progress, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_wb_enabled, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_alloc_black, 0u, memory_order_relaxed);
    atomic_store_explicit(&g_gc_percent, -1, memory_order_relaxed);
    atomic_store_explicit(&g_gc_mu.state, 0u, memory_order_relaxed);
    for (uint32_t i = 0; i < LLGO2_NUM_BINS; i++) {
        atomic_store_explicit(&g_bin_locks[i].mu.state, 0u, memory_order_relaxed);
    }
#endif
}
