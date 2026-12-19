#ifndef LLGO2_RT_SCHED_TYPES_H
#define LLGO2_RT_SCHED_TYPES_H

// --- Per-M State & Coroutine / Channel / Synctest / EH Shared Types ---

#define LLGO2_WAIT_RUNNING    0u
#define LLGO2_WAIT_CHAN_RECV  1u
#define LLGO2_WAIT_CHAN_SEND  2u
#define LLGO2_WAIT_SELECT     3u
#define LLGO2_WAIT_SEMACQUIRE 4u
#define LLGO2_WAIT_SLEEP      5u
#define LLGO2_WAIT_RUNNABLE   6u

#define LLGO2_WAIT_NETPOLL    7u

#if LLGO2_HAS_OS
#define LLGO2_HAS_GMP 1
#else
#define LLGO2_HAS_GMP 0
#endif

// Uniform 24-byte header at offset 0 of EVERY materialized stackless coroutine
// heap frame (matches mir/coro/stackless_native.go).
// GC ptrdata covers offset 0 (child ptr, bit 0 = 1); resume_fn/state/flags are non-GC.
typedef int32_t (*llgo2_coro_resume_fn)(void* frame, void* ret_out);
typedef int32_t (*llgo2_coro_entry_fn)(void* arg);

typedef struct llgo2_coro_frame_hdr {
    struct llgo2_coro_frame_hdr* child;     // +0  GC-traced child frame ptr
    llgo2_coro_resume_fn         resume_fn; // +8  static resume code ptr
    int32_t                      state;     // +16 resume state id
    uint32_t                     flags;     // +20 reserved
} llgo2_coro_frame_hdr;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(sizeof(llgo2_coro_frame_hdr) == 24, "llgo2_coro_frame_hdr ABI size");
_Static_assert(offsetof(llgo2_coro_frame_hdr, child) == 0, "hdr.child ABI offset");
_Static_assert(offsetof(llgo2_coro_frame_hdr, resume_fn) == 8, "hdr.resume_fn ABI offset");
_Static_assert(offsetof(llgo2_coro_frame_hdr, state) == 16, "hdr.state ABI offset");
#endif

#define LLGO2_G_IDLE      0u
#define LLGO2_G_RUNNABLE  1u
#define LLGO2_G_RUNNING   2u
#define LLGO2_G_PARKING   3u
#define LLGO2_G_WAITING   4u
#define LLGO2_G_WOKEN     5u
#define LLGO2_G_DEAD      6u

#define LLGO2_MAX_P       64
#define LLGO2_P_RUNQ_CAP  256
#define LLGO2_P_RUNQ_MASK (LLGO2_P_RUNQ_CAP - 1u)
#define LLGO2_P_IDLE      0u
#define LLGO2_P_RUNNING   1u
#define LLGO2_P_SYSCALL   2u

struct llgo2_coro;
struct llgo2_p;
struct llgo2_m_state;

typedef struct __attribute__((aligned(64))) llgo2_p {
    int32_t                     id;
    _Atomic uint32_t            runq_head;
    _Atomic uint32_t            runq_tail;
    _Atomic(struct llgo2_coro*) runnext;
    _Atomic uint32_t            status;
    uint32_t                    sched_tick;
    uint32_t                    direct_handoffs;
    uint64_t                    rng_state;
    uint64_t                    goidcache;
    uint64_t                    goidcacheend;
    _Atomic int64_t             coro_delta;
    struct llgo2_coro*          runq[LLGO2_P_RUNQ_CAP];
} llgo2_p;

// --- 2B Late-Lowered Precise Shadow Stack GC Frame ABI ---
// Layout MUST match backend/llvm/cshim_gc_precise.cpp:
//   +0:  prev (llgo2_gc_frame*)
//   +8:  nslots (uint32_t)
//   +12: nranges (uint32_t)
//   +16: void* slots[nslots]
//   +16 + nslots*sizeof(void*): llgo2_gc_range_root ranges[nranges]

typedef struct llgo2_gc_range_root {
    void*     base;
    uintptr_t ptrdata;
    uint64_t  bitmap;
} llgo2_gc_range_root;

typedef struct llgo2_gc_frame {
    struct llgo2_gc_frame* prev;
    uint32_t               nslots;
    uint32_t               nranges;
} llgo2_gc_frame;

typedef struct llgo2_gc_frame_1 {
    llgo2_gc_frame hdr;
    void*          slot0;
} llgo2_gc_frame_1;

// Unified per-M TLS state: ONE TLS lookup caches GC shadow stack, stackless
// coroutine unwind chain (susp_frame), cur_coro, cur_m, gc_mcache, and eh_catch_top!
// Because Stage 3B stackless frames NEVER migrate OS threads mid-activation,
// `&__llgo2_tls` is invariant across every function call!
// Per-G lightweight LIFO data side-stack frame header (32B, 16B-aligned payload).
// Holds non-escaping stackless-coroutine allocas whose addresses enter or survive
// MaySuspend calls without allocating on the GC heap. Scanned precisely by GC
// via the 64-bit pointer bitmap (up to 512B payload per frame).
typedef struct llgo2_dstack_frame {
    struct llgo2_dstack_frame* prev;       // +0: previous active frame on this G
    uint64_t                   bitmap;     // +8: bit w = 1 iff 8-byte payload word w is a GC pointer
    uint32_t                   nwords;     // +16: payload size in 8-byte words (<= 64)
    uint32_t                   chunk_mark; // +20: 0 = fast inline pop, 1 = crosses back to prev chunk
    uint64_t                   _reserved;  // +24: pads header to 32B for 16B-aligned payload
} llgo2_dstack_frame;

typedef struct llgo2_dstack_chunk {
    struct llgo2_dstack_chunk* prev;       // older chunk in LIFO chain
    struct llgo2_dstack_chunk* next;       // 1-chunk reusable lookahead cache
    uint8_t*                   base;       // 16B-aligned payload start
    uint8_t*                   end;        // payload end
    uint8_t*                   saved_sp;   // saved bump ptr when overflowed or parked
    llgo2_dstack_frame*        saved_top;  // active frame chain while G is parked (NULL while running on M)
    uint32_t                   is_std;     // 1 = standard 4KiB poolable chunk, 0 = oversized malloc
    uint32_t                   _pad;
} llgo2_dstack_chunk;

#define LLGO2_CORO_FLAG_CFRAME 1u

// Per-G LIFO-rewind coroutine suspension frame arena header (32B, 16B-aligned payload).
// Holds <=512B stackless coroutine suspension frames off the GC heap with exact 64-bit
// GC bitmap scanning (zero GC heap allocs and zero write barriers on suspend/resume).
typedef struct llgo2_cframe_hdr {
    struct llgo2_cframe_hdr* prev;      // +0: previous frame on this G's cframe chain
    uint64_t                 bitmap;    // +8: active GC pointer bitmap (0 when scrubbed/freed)
    uint64_t                 saved_bm;  // +16: original GC pointer bitmap (restored on re-suspend)
    uint32_t                 nwords;    // +24: payload size in 8-byte words (<= 64)
    uint16_t                 flags;     // +28: bit 0 = freed, bit 1 = chunk_mark
    uint16_t                 _pad;      // +30
} llgo2_cframe_hdr;

typedef struct llgo2_cframe_chunk {
    struct llgo2_cframe_chunk* prev;       // older chunk in chain
    struct llgo2_cframe_chunk* next;       // 1-chunk reusable lookahead cache
    uint8_t*                   base;       // 16B-aligned payload start
    uint8_t*                   end;        // payload end
    uint8_t*                   saved_sp;   // saved bump ptr when overflowed or parked
    llgo2_cframe_hdr*          saved_top;  // active frame chain while G is parked (NULL while running)
    uint32_t                   pool_kind;  // 1 = 512B initial pool, 2 = 2048B overflow pool, 0 = oversized
    uint32_t                   _pad;
} llgo2_cframe_chunk;

typedef struct llgo2_tls_state {
    llgo2_gc_frame*        gc_frame;            // +0
    llgo2_coro_frame_hdr*  susp_frame;          // +8
    struct llgo2_coro*     cur_coro;            // +16
    struct llgo2_m_state*  cur_m;               // +24
    void*                  gc_mcache;           // +32
    void*                  eh_catch_top;        // +40
    int32_t                no_suspend_depth;    // +48 Guard 1: >0 -> park on M (detach P) instead of stackless suspend
    int32_t                no_suspend_expected; // +52 Guard 1: >0 inside known boundaries (reflect/EH/export)
    uint8_t*               dstack_sp;           // +56 Per-G LIFO data side-stack bump pointer
    uint8_t*               dstack_end;          // +64 Per-G LIFO data side-stack chunk end
    llgo2_dstack_frame*    dstack_top;          // +72 Per-G LIFO data side-stack active frame chain
    llgo2_dstack_chunk*    dstack_cur;          // +80 Per-G LIFO data side-stack active chunk
    uint8_t*               cframe_sp;           // +88 Per-G coro suspension frame arena bump pointer
    uint8_t*               cframe_end;          // +96 Per-G coro suspension frame arena chunk end
    llgo2_cframe_hdr*      cframe_top;          // +104 Per-G coro suspension frame arena active chain
    llgo2_cframe_chunk*    cframe_cur;          // +112 Per-G coro suspension frame arena active chunk
    uint64_t               rand_state;          // +120 Per-M fast xorshift64 PRNG state (selectgo / runtime.rand)
} llgo2_tls_state;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(sizeof(llgo2_gc_frame) == 16, "llgo2_gc_frame ABI size");
_Static_assert(sizeof(llgo2_gc_range_root) == 24, "llgo2_gc_range_root ABI size");
_Static_assert(offsetof(llgo2_gc_frame_1, slot0) == 16, "llgo2_gc_frame_1.slot0 ABI offset");
_Static_assert(sizeof(llgo2_dstack_frame) == 32, "llgo2_dstack_frame ABI size");
_Static_assert(sizeof(llgo2_cframe_hdr) == 32, "llgo2_cframe_hdr ABI size");
_Static_assert(offsetof(llgo2_dstack_frame, prev) == 0, "llgo2_dstack_frame.prev ABI offset");
_Static_assert(offsetof(llgo2_dstack_frame, bitmap) == 8, "llgo2_dstack_frame.bitmap ABI offset");
_Static_assert(offsetof(llgo2_dstack_frame, nwords) == 16, "llgo2_dstack_frame.nwords ABI offset");
_Static_assert(offsetof(llgo2_dstack_frame, chunk_mark) == 20, "llgo2_dstack_frame.chunk_mark ABI offset");
_Static_assert(offsetof(llgo2_tls_state, gc_frame) == 0, "tls.gc_frame ABI offset");
_Static_assert(offsetof(llgo2_tls_state, susp_frame) == 8, "tls.susp_frame ABI offset");
_Static_assert(offsetof(llgo2_tls_state, cur_coro) == 16, "tls.cur_coro ABI offset");
_Static_assert(offsetof(llgo2_tls_state, no_suspend_depth) == 48, "tls.no_suspend_depth ABI offset");
_Static_assert(offsetof(llgo2_tls_state, no_suspend_expected) == 52, "tls.no_suspend_expected ABI offset");
_Static_assert(offsetof(llgo2_tls_state, dstack_sp) == 56, "tls.dstack_sp ABI offset");
_Static_assert(offsetof(llgo2_tls_state, dstack_end) == 64, "tls.dstack_end ABI offset");
_Static_assert(offsetof(llgo2_tls_state, dstack_top) == 72, "tls.dstack_top ABI offset");
_Static_assert(offsetof(llgo2_tls_state, dstack_cur) == 80, "tls.dstack_cur ABI offset");
_Static_assert(offsetof(llgo2_tls_state, cur_m) == 24, "tls.cur_m ABI offset");
_Static_assert(offsetof(llgo2_tls_state, gc_mcache) == 32, "tls.gc_mcache ABI offset");
#endif

extern LLGO2_TLS llgo2_tls_state __llgo2_tls;
#define __llgo2_tls_gc_frame (__llgo2_tls.gc_frame)

#define LLGO2_GC_ROOT1(p)                                               \
    llgo2_gc_frame_1 _llgo2_gc_r1;                                      \
    _llgo2_gc_r1.hdr.prev = __llgo2_tls.gc_frame;                       \
    _llgo2_gc_r1.hdr.nslots = 1u;                                       \
    _llgo2_gc_r1.hdr.nranges = 0u;                                      \
    _llgo2_gc_r1.slot0 = (void*)(p);                                    \
    __llgo2_tls.gc_frame = &_llgo2_gc_r1.hdr

#define LLGO2_GC_UNROOT1()                                              \
    do {                                                                \
        __llgo2_tls.gc_frame = _llgo2_gc_r1.hdr.prev;                   \
    } while (0)

#define LLGO2_DETACH_SYSMON 1u
#define LLGO2_DETACH_GC_STW 2u

#define LLGO2_MAX_M_STATES 640
typedef struct __attribute__((aligned(64))) llgo2_m_state {
    _Atomic uint64_t             in_c_since;   // +0
    _Atomic uint32_t             detached;     // +8
    uint8_t                      in_syscall_p; // +12
    _Atomic uint32_t             in_use;       // +16
    _Atomic(struct llgo2_p*)     cur_p;        // +24
    int32_t                      pin_depth;    // +32
    int32_t                      pin_pid;      // +36
    uint8_t                      pin_locked;   // +40
    uint8_t                      is_m0;
    _Atomic uint32_t             gc_idle;
    llgo2_tls_state*             tls_state;
    llgo2_gc_frame**             gc_frame_slot;
    llgo2_gc_frame*              idle_gc_frame;
    void**                       eh_catch_slot;
    uintptr_t                    gc_stack_hi;
    _Atomic uintptr_t            cur_coro;
    _Atomic uintptr_t            parked_fp;
    _Atomic uintptr_t            parked_resume_pc;
    _Atomic uint8_t              wait_reason;
    struct llgo2_p*              old_p;
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    mach_port_t        mach_thread;
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    pthread_t          pthread_id;
#elif LLGO2_HAS_WINDOWS
    HANDLE             win_thread;
#endif
} llgo2_m_state;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(llgo2_m_state, in_c_since) == 0, "llgo2_m_state.in_c_since ABI offset");
_Static_assert(offsetof(llgo2_m_state, detached) == 8, "llgo2_m_state.detached ABI offset");
#if UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(offsetof(llgo2_p, id) == 0, "llgo2_p.id ABI offset");
_Static_assert(offsetof(llgo2_m_state, cur_p) == 24, "llgo2_m_state.cur_p ABI offset");
_Static_assert(offsetof(llgo2_m_state, pin_depth) == 32, "llgo2_m_state.pin_depth ABI offset");
_Static_assert(offsetof(llgo2_m_state, pin_pid) == 36, "llgo2_m_state.pin_pid ABI offset");
_Static_assert(offsetof(llgo2_m_state, pin_locked) == 40, "llgo2_m_state.pin_locked ABI offset");
#endif
#endif

typedef int32_t (*llgo2_resume_fn)(void* frame);

struct llgo2_coro;
struct llgo2_chan;
struct llgo2_synctest_bubble;

typedef struct llgo2_synctest_bubble {
    llgo2_fast_mutex mu;       // offset 0
    _Atomic uint32_t wake_seq; // offset 4
    int64_t          total;    // offset 8
    int64_t          running;  // offset 16
} llgo2_synctest_bubble;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(offsetof(llgo2_synctest_bubble, wake_seq) == 4, "synctest_bubble.wake_seq ABI");
_Static_assert(offsetof(llgo2_synctest_bubble, total) == 8, "synctest_bubble.total ABI");
_Static_assert(offsetof(llgo2_synctest_bubble, running) == 16, "synctest_bubble.running ABI");
#endif

#define LLGO2_SELECT_MAX_WATCH      32
#define LLGO2_SELECT_SHARDS         16
#define LLGO2_SELECT_SMALL_CASES    4
#define LLGO2_SELECT_MAX_CASES      16
#define LLGO2_RECVQ_SHARD_THRESHOLD 16u
#define LLGO2_SELECT_RECV_MULTI ((void*)(uintptr_t)2)

typedef struct __attribute__((aligned(64))) llgo2_select_shard {
    llgo2_fast_mutex          mu;
    uint32_t                  send_count;
    struct llgo2_select_node* head;
} llgo2_select_shard;

typedef struct llgo2_select_node {
    struct llgo2_coro*        coro;
    struct llgo2_chan*        ch;
    struct llgo2_select_shard* shard;
    struct llgo2_select_node* prev;
    struct llgo2_select_node* next;
    uint8_t                   is_send;
    uint8_t                   linked;
} llgo2_select_node;

typedef struct llgo2_select_case {
    void*   ch;
    void*   elem;
    bool*   recv_ok;
    int64_t is_send;
} llgo2_select_case;

typedef struct llgo2_sudog_shard {
    llgo2_fast_mutex    mu;
    struct llgo2_sudog* head;
    struct llgo2_sudog* tail;
} __attribute__((aligned(64))) llgo2_sudog_shard;

typedef struct llgo2_sudog {
    struct llgo2_coro*        g;
    struct llgo2_chan*        ch;
    struct llgo2_sudog_shard* shard;
    void*                     elem;
    bool*                     recv_ok;
    struct llgo2_sudog*       prev;
    struct llgo2_sudog*       next;
    _Atomic uint32_t*         select_done;
    int64_t*                  select_winner;
    int64_t                   case_idx;
    uint8_t                   is_send;
    uint8_t                   in_queue;
    uint8_t                   handoff_done;
    uint8_t                   is_closed_wake;
} llgo2_sudog;

typedef struct llgo2_sema_waiter {
    struct llgo2_sema_waiter* next;
    struct llgo2_sema_waiter* prev;
    uint32_t*                 addr;
    struct llgo2_coro*        coro;      // Non-NULL when parked via M:N stackless park!
    _Atomic uint32_t          wake_word; // 2 = parked, 1 = waking, 3 = waker finished
    uint8_t                   handed_off;
} llgo2_sema_waiter;

// Lazily allocated per-goroutine profiling state (allocated only when block or
// mutex profiling is active; attached permanently to the pooled llgo2_coro slot
// so concurrent pprof snapshots never race with free()).
typedef struct llgo2_coro_prof {
    _Atomic int64_t wait_t0;
    int32_t         nstk;
    uint8_t         wait_kind; // 0=none, 1=block, 2=mutex
    uintptr_t       stk[16];
} llgo2_coro_prof;

// Slim pure M:N stackless goroutine descriptor (ZERO mmap stacks, ~304B on 64-bit).
typedef struct llgo2_coro {
    llgo2_coro_entry_fn   entry_fn;
    void*                 arg_ptr;        // GC-traced initial arg before first suspend
    void*                 frame;          // GC-traced top llgo2_coro_frame_hdr*
    struct llgo2_coro*    next;
    llgo2_coro_frame_hdr  leaf_frame;     // Inline 24B zero-alloc leaf frame!
    void*                 leaf_arg0;      // GC-traced (ch / pd / sel_state / bubble)
    void*                 leaf_heap_buf;  // GC-traced (channel elem > 32B)
    void*                 cached_sel_state; // Reusable GC-traced llgo2_select_state* (0 alloc on repeated select!)
    uint64_t              leaf_arg1;      // mode / elem_size / ticket / lifo
    uint64_t              leaf_arg2;
    // Mutually-exclusive inline wait state (a goroutine blocks in at most one
    // wait queue at a time: channel send/recv, semaphore, or notifyList).
    union {
        struct {
            llgo2_sudog inline_sg;
            uint64_t    leaf_buf[4];      // 32B inline channel handoff buffer!
        };
        llgo2_sema_waiter leaf_sema;      // Inline semaphore waiter (zero alloc!)
        struct {
            struct llgo2_coro* leaf_notify_next;
            void*              leaf_notify_lp;
            uint32_t           leaf_notify_ticket;
        };
    };
    uint64_t              gid;
    uint64_t              creator_gid;
    uintptr_t             creator_pc;
    llgo2_dstack_chunk*   dstack_cur;     // Lazily allocated Per-G LIFO data side-stack chunk (NULL if unused)
    llgo2_cframe_chunk*   cframe_cur;     // Lazily allocated Per-G coro suspension frame arena chunk (NULL if unused)
    llgo2_synctest_bubble* bubble;
    llgo2_select_node*    select_nodes;   // Lazily allocated ONLY if legacy select used!
    void*                 prof_label;
    _Atomic(llgo2_coro_prof*) prof;       // Lazily allocated ONLY when block/mutex profiling enabled!
    _Atomic uint32_t      g_state;
    _Atomic uint32_t      m_park_futex;   // Guard 1: futex woken when park_on_m == 1
    llgo2_fast_mutex      select_park_mu;
    _Atomic uint32_t      select_done;
    _Atomic uint32_t      select_in_flight;
    uint8_t               park_on_m;      // Guard 1: 1 while blocked in M-fallback (no_suspend_depth > 0)
    uint8_t               handoff_done;
    uint8_t               done;
    uint8_t               leaf_ok;
    uint8_t               leaf_has_ptr;
    uint8_t               requeue_tail;
    uint8_t               is_main;
    uint8_t               select_n;
    uint8_t               select_overflow;
    uint8_t               panic_on_fault;
    _Atomic uint8_t       wait_reason;
    _Atomic uint8_t       durably_blocked;
    uint8_t               chunk_slot;     // Slot index (0..255) inside owning llgo2_coro_chunk
    uint8_t               is_system;      // 1 for internal runtime goroutines (excluded from NumGoroutine/Stack)
} llgo2_coro;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(sizeof(llgo2_coro) <= 328, "llgo2_coro slim footprint regression (>328B)");
#endif

// ptrdata-prefix layout: buf, handoff_buf, sel_shards & recvq_shards are the ONLY
// GC-traced pointers (ptrdata = 4 * sizeof(void*), bitmap = 15). Channels live on the
// GC heap so short-lived channels are reclaimed automatically with zero global lock.
typedef struct llgo2_chan {
    uint8_t*            buf;
    uint8_t*            handoff_buf;
    llgo2_select_shard* sel_shards;
    llgo2_sudog_shard*  recvq_shards;
    llgo2_fast_mutex   mu;
    llgo2_fast_mutex   sel_mu;
    _Atomic uint8_t    has_select_waiters;
    _Atomic uint8_t    has_select_send_waiters;
    uint32_t           select_send_count;
    _Atomic uint32_t   recvq_len;
    int64_t            elem_size;
    int64_t            cap;
    int64_t            count;
    int64_t            head;
    int64_t            tail;
    bool               elem_has_ptr;
    bool               closed;
    llgo2_sudog*       sendq_head;
    llgo2_sudog*       sendq_tail;
    llgo2_sudog*       recvq_head;
    llgo2_sudog*       recvq_tail;
    bool               has_handoff;
    void*              select_recv_tag;
    llgo2_select_node* select_head;
    llgo2_synctest_bubble* bubble;
} llgo2_chan;

// Pooled select state for parked multi-channel `select` (compact 4-case small
// vs 16-case large; non-GC pooled per-M/global, explicitly GC-traced by
// coro_mark_one while active so short-lived select goroutines allocate 0 GC bytes!).
typedef struct llgo2_select_state {
    struct llgo2_select_state* next;
    llgo2_chan**               chs;
    void**                     elem_bufs;
    void*                    (*inline_elems)[3];
    bool*                      oks;
    llgo2_sudog*               sgs;
    int64_t                    ncases;
    int64_t                    winner;
    uint8_t                    cap_cases;
    uint8_t                    use_locks;
} llgo2_select_state;

#define LLGO2_CORO_CHUNK_CAP 256
typedef struct llgo2_coro_chunk {
    struct llgo2_coro_chunk* next;
    _Atomic uint64_t         live_mask[LLGO2_CORO_CHUNK_CAP / 64];
    llgo2_coro               slots[LLGO2_CORO_CHUNK_CAP];
} llgo2_coro_chunk;

typedef struct {
    void* fv;
} llgo2_defer_entry;

typedef struct {
    llgo2_defer_entry* defers;
    int64_t            len;
    int64_t            cap;
    llgo2_defer_entry  inline_defers[4];
} llgo2_dyn_defer_list;

typedef struct {
    llgo2_defer_entry* defers; // offset 0 -> GC-traced (ptrdata=8, bitmap=1)
    int64_t            len;
    int64_t            cap;
} llgo2_saved_dyn_defers;

typedef struct {
    void*              coro_frame;
    llgo2_defer_entry* defers;
    int64_t            len;
    int64_t            cap;
} llgo2_coro_defer_slot;

static inline size_t coro_frame_hash(void* p) {
    uintptr_t x = (uintptr_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return (size_t)x;
}

static inline uint64_t llgo2_read_uleb128(const uint8_t** pp) {
    const uint8_t* p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; i++) {
        uint8_t b = *p++;
        v |= (uint64_t)(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) break;
        shift += 7;
    }
    *pp = p;
    return v;
}

static inline int64_t llgo2_read_sleb128(const uint8_t** pp) {
    const uint8_t* p = *pp;
    uint64_t v = 0;
    unsigned shift = 0;
    uint8_t b = 0;
    for (int i = 0; i < 10; i++) {
        b = *p++;
        v |= (uint64_t)(b & 0x7Fu) << shift;
        shift += 7;
        if ((b & 0x80u) == 0) break;
    }
    if (shift < 64 && (b & 0x40u) != 0) {
        v |= (~0ULL << shift);
    }
    *pp = p;
    return (int64_t)v;
}

#define LLGO2_INLINE_VEC_ENSURE(T, ptr, inline_buf, len, cap) \
    do { \
        if ((len) >= (cap)) { \
            int64_t _nc = (cap) * 2; \
            T* _np = (T*)malloc((size_t)_nc * sizeof(T)); \
            if (!_np) return; \
            memcpy(_np, (ptr), (size_t)(len) * sizeof(T)); \
            if ((ptr) != (inline_buf)) free((ptr)); \
            (ptr) = _np; \
            (cap) = _nc; \
        } \
    } while (0)

static inline void coro_init_leaf_frame(llgo2_coro* c, llgo2_coro_resume_fn fn) {
    c->leaf_frame.child = NULL;
    c->leaf_frame.resume_fn = fn;
    c->leaf_frame.state = 1;
    c->leaf_frame.flags = 0;
}

static inline void coro_set_leaf_frame(llgo2_coro* c, llgo2_coro_resume_fn fn) {
    coro_init_leaf_frame(c, fn);
    __llgo2_tls.susp_frame = &c->leaf_frame;
}

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
#define LLGO2_EH_INLINE_SNAP_CAP 64
typedef struct {
    struct _Unwind_Exception ue;
    llgo2_iface              val;
    int                      recovered;
    int                      is_goexit;
    int                      is_fault;
    uint8_t                  from_tls_pool;
    uint8_t                  snap_trimmed;
    uint8_t                  _pad_eh[2];
    uintptr_t*               snap_pcs;
    uintptr_t*               snap_fps;
    int64_t                  snap_len;
    uintptr_t                inline_pcs[LLGO2_EH_INLINE_SNAP_CAP];
    uintptr_t                inline_fps[LLGO2_EH_INLINE_SNAP_CAP];
} llgo2_eh_exception;

typedef struct llgo2_eh_catch_slot {
    struct llgo2_eh_catch_slot* prev;
    llgo2_eh_exception*         ex;
    int64_t                     active;
    void*                       defer_fp;
    int32_t                     saved_ns_depth;
    int32_t                     saved_ns_expected;
    llgo2_dstack_frame*         saved_dstack_top;
} llgo2_eh_catch_slot;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(sizeof(llgo2_eh_catch_slot) == 6u * sizeof(int64_t), "llgo2_eh_catch_slot ABI size");
_Static_assert(offsetof(llgo2_eh_catch_slot, saved_ns_depth) == 32, "llgo2_eh_catch_slot.saved_ns_depth ABI offset");
_Static_assert(offsetof(llgo2_eh_catch_slot, saved_dstack_top) == 40, "llgo2_eh_catch_slot.saved_dstack_top ABI offset");
#endif

LLGO2_RT_EXT LLGO2_TLS llgo2_eh_catch_slot* tls_eh_catch_top;
#endif


#endif // LLGO2_RT_SCHED_TYPES_H
