#ifndef LLGO2_RT_CORE_H
#define LLGO2_RT_CORE_H

#include <inttypes.h>
#include <math.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(__wasm__) && !defined(LLGO2_BAREMETAL)
#define LLGO2_HAS_PTHREAD 1
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__) || defined(__linux__)
#include <dlfcn.h>
#include <execinfo.h>
#include <sys/time.h>
#ifdef __APPLE__
#include <sys/ucontext.h>
#else
#include <ucontext.h>
#endif
#if defined(__x86_64__) || defined(__aarch64__)
#define LLGO2_USE_DWARF_EH 1
#include <unwind.h>
#endif
#endif
#ifdef __APPLE__
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/ldsyms.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
// Private Darwin kernel futex (used by libc++, libdispatch, Go runtime, Rust parking_lot).
extern int __ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout);
extern int __ulock_wake(uint32_t operation, void* addr, uint64_t wake_value);
#define LLGO2_UL_COMPARE_AND_WAIT 1u
#define LLGO2_ULF_WAKE_ALL        0x00000100u
#define LLGO2_ULF_NO_ERRNO        0x01000000u
#elif defined(__linux__)
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
extern char** environ;
#define LLGO2_TLS _Thread_local
#if defined(__APPLE__) && defined(CLOCK_UPTIME_RAW)
// macOS CLOCK_MONOTONIC has 1 us granularity; CLOCK_UPTIME_RAW matches Go's
// mach_absolute_time (~42 ns on Apple Silicon).
#define LLGO2_CLOCK_MONO CLOCK_UPTIME_RAW
#else
#define LLGO2_CLOCK_MONO CLOCK_MONOTONIC
#endif
#else
#define LLGO2_HAS_PTHREAD 0
#define LLGO2_TLS
#endif

// Storage qualifiers for cross-file runtime symbols (works in both parallel
// multi-TU static archive builds and single-TU llgo2_rt.c builds).
#ifdef LLGO2_RT_SINGLE_TU
#define LLGO2_RT_DEF static
#define LLGO2_RT_EXT static
#define LLGO2_RT_WEAK_EXT static
#else
#define LLGO2_RT_DEF __attribute__((visibility("hidden")))
#define LLGO2_RT_EXT extern __attribute__((visibility("hidden")))
#define LLGO2_RT_WEAK_EXT extern __attribute__((weak, visibility("hidden")))
#endif

// ADR-08 Option 2: Uniform 1-word *funcval calling convention helpers.
#if defined(__clang__) && !defined(__wasm__)
#define LLGO2_SWIFTCALL __attribute__((swiftcall))
#define LLGO2_SWIFTSELF __attribute__((swift_context))
#else
#define LLGO2_SWIFTCALL
#define LLGO2_SWIFTSELF
#endif

static inline void llgo2_call_fv0(void* fv) {
    if (!fv) return;
    void* fn = *(void**)fv;
    if (!fn) return;
    typedef void (*fv0_t)(void* LLGO2_SWIFTSELF) LLGO2_SWIFTCALL;
    ((fv0_t)fn)(fv);
}

static inline void llgo2_call_fv1(void* fv, void* a0) {
    if (!fv) return;
    void* fn = *(void**)fv;
    if (!fn) return;
    typedef void (*fv1_t)(void* LLGO2_SWIFTSELF, void*) LLGO2_SWIFTCALL;
    ((fv1_t)fn)(fv, a0);
}

static inline bool llgo2_call_eq_fv(void* fv, const void* a, const void* b) {
    if (!fv) return false;
    void* fn = *(void**)fv;
    if (!fn) return false;
    typedef bool (*eq_fv_t)(void* LLGO2_SWIFTSELF, const void*, const void*) LLGO2_SWIFTCALL;
    return ((eq_fv_t)fn)(fv, a, b);
}

static inline uint64_t llgo2_wymix(uint64_t a, uint64_t b) {
#if defined(__SIZEOF_INT128__)
    __uint128_t r = (__uint128_t)a * (__uint128_t)b;
    return (uint64_t)r ^ (uint64_t)(r >> 64);
#else
    uint64_t x = a ^ b;
    x *= 0xbf58476d1ce4e5b9ULL;
    return x ^ (x >> 31);
#endif
}

// --- Core Go Runtime Value & Descriptor Types ---

typedef struct {
    const char* data;
    int64_t     len;
} llgo2_string;

typedef struct {
    void*   data;
    int64_t len;
    int64_t cap;
} llgo2_slice;

typedef struct {
    void* vtable;
    void* data;
} llgo2_iface;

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

static inline const llgo2_rtype_meta* rtype_get_meta(const llgo2_rtype* rt) {
    if (!rt) return NULL;
    const llgo2_rtype_meta* m = ((const llgo2_rtype_meta*)rt) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return NULL;
    return m;
}

static inline const char* rtype_decode_abi_name(const uint8_t* p, size_t* out_len) {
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
    return (llgo2_abi_uncommon*)((char*)rt + off);
}

// --- Lightweight 4-byte OS Futex & Atomic Spin-Futex Lock ---

static inline void llgo2_cpu_pause(void) {
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    __asm__ volatile("isb" ::: "memory");
#elif defined(__aarch64__) || defined(__arm64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#endif
}

static inline void llgo2_spill_callee_saved_regs(volatile uintptr_t out[16]) {
    for (int i = 0; i < 16; i++) out[i] = 0;
#if defined(__aarch64__) || defined(__arm64__)
    __asm__ volatile(
        "stp x19, x20, [%0, #0]\n\t"
        "stp x21, x22, [%0, #16]\n\t"
        "stp x23, x24, [%0, #32]\n\t"
        "stp x25, x26, [%0, #48]\n\t"
        "stp x27, x28, [%0, #64]\n\t"
        "str x29, [%0, #80]\n\t"
        :
        : "r"(out)
        : "memory");
#elif defined(__x86_64__)
    __asm__ volatile(
        "movq %%rbx, 0(%0)\n\t"
        "movq %%rbp, 8(%0)\n\t"
        "movq %%r12, 16(%0)\n\t"
        "movq %%r13, 24(%0)\n\t"
        "movq %%r14, 32(%0)\n\t"
        "movq %%r15, 40(%0)\n\t"
        :
        : "r"(out)
        : "memory");
#else
    (void)out;
#endif
}

static inline uintptr_t llgo2_strip_pac(uintptr_t pc) {
#if defined(__aarch64__) || defined(__arm64__)
    return pc & (uintptr_t)0x0000FFFFFFFFFFFFULL;
#else
    return pc;
#endif
}

static inline void llgo2_futex_wait(_Atomic uint32_t* addr, uint32_t expected) {
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    __ulock_wait(LLGO2_UL_COMPARE_AND_WAIT | LLGO2_ULF_NO_ERRNO, (void*)addr, (uint64_t)expected, 0);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    syscall(SYS_futex, (uint32_t*)addr, FUTEX_WAIT_PRIVATE, expected, NULL, NULL, 0);
#elif LLGO2_HAS_PTHREAD
    (void)addr; (void)expected;
    sched_yield();
#else
    (void)addr; (void)expected;
#endif
}

static inline void llgo2_futex_wait_timeout(_Atomic uint32_t* addr, uint32_t expected, int64_t timeout_ns) {
    if (timeout_ns <= 0) {
        llgo2_futex_wait(addr, expected);
        return;
    }
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    int64_t us = (timeout_ns + 999) / 1000;
    if (us < 1) us = 1;
    if (us > 0x7fffffffLL) us = 0x7fffffffLL;
    __ulock_wait(LLGO2_UL_COMPARE_AND_WAIT | LLGO2_ULF_NO_ERRNO, (void*)addr, (uint64_t)expected, (uint32_t)us);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    struct timespec rel;
    rel.tv_sec = (time_t)(timeout_ns / 1000000000LL);
    rel.tv_nsec = (long)(timeout_ns % 1000000000LL);
    syscall(SYS_futex, (uint32_t*)addr, FUTEX_WAIT_PRIVATE, expected, &rel, NULL, 0);
#elif LLGO2_HAS_PTHREAD
    (void)addr; (void)expected;
    struct timespec ts;
    ts.tv_sec = (time_t)(timeout_ns / 1000000000LL);
    ts.tv_nsec = (long)(timeout_ns % 1000000000LL);
    if (ts.tv_sec > 0 || ts.tv_nsec > 1000000) { ts.tv_sec = 0; ts.tv_nsec = 1000000; }
    nanosleep(&ts, NULL);
#else
    (void)addr; (void)expected; (void)timeout_ns;
#endif
}

static inline void llgo2_futex_wake(_Atomic uint32_t* addr, int count) {
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    uint32_t op = LLGO2_UL_COMPARE_AND_WAIT | LLGO2_ULF_NO_ERRNO | (count > 1 ? LLGO2_ULF_WAKE_ALL : 0u);
    __ulock_wake(op, (void*)addr, 0);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    syscall(SYS_futex, (uint32_t*)addr, FUTEX_WAKE_PRIVATE, count, NULL, NULL, 0);
#else
    (void)addr; (void)count;
#endif
}

typedef struct {
    _Atomic uint32_t state;
} llgo2_fast_mutex;

static inline void llgo2_fast_lock(llgo2_fast_mutex* m) {
    uint32_t c = 0;
    if (__builtin_expect(atomic_compare_exchange_strong_explicit(
            &m->state, &c, 1u, memory_order_acquire, memory_order_relaxed), 1)) {
        return;
    }
    for (int spin = 0; spin < 32; spin++) {
        if (atomic_load_explicit(&m->state, memory_order_relaxed) == 0) {
            c = 0;
            if (atomic_compare_exchange_weak_explicit(
                    &m->state, &c, 1u, memory_order_acquire, memory_order_relaxed)) {
                return;
            }
        }
        llgo2_cpu_pause();
    }
    if (c != 2u) {
        c = atomic_exchange_explicit(&m->state, 2u, memory_order_acquire);
    }
    while (c != 0) {
        llgo2_futex_wait(&m->state, 2u);
        c = atomic_exchange_explicit(&m->state, 2u, memory_order_acquire);
    }
}

static inline void llgo2_fast_unlock(llgo2_fast_mutex* m) {
    if (__builtin_expect(atomic_fetch_sub_explicit(&m->state, 1u, memory_order_release) != 1u, 0)) {
        atomic_store_explicit(&m->state, 0u, memory_order_release);
        llgo2_futex_wake(&m->state, 1);
    }
}

// --- Per-M State & Coroutine / Channel / Synctest / EH Shared Types ---

#define LLGO2_WAIT_RUNNING    0u
#define LLGO2_WAIT_CHAN_RECV  1u
#define LLGO2_WAIT_CHAN_SEND  2u
#define LLGO2_WAIT_SELECT     3u
#define LLGO2_WAIT_SEMACQUIRE 4u
#define LLGO2_WAIT_SLEEP      5u
#define LLGO2_WAIT_RUNNABLE   6u

#if LLGO2_HAS_PTHREAD && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
#define LLGO2_HAS_STACKFUL 1
#else
#define LLGO2_HAS_STACKFUL 0
#endif

// Callee-saved CPU context for Native M:N stackful goroutines (~10 ns context switch).
#if defined(__aarch64__) || defined(__arm64__)
typedef struct __attribute__((aligned(16))) llgo2_g_ctx {
    uint64_t x19, x20, x21, x22, x23, x24, x25, x26, x27, x28; // 0..72
    uint64_t fp, lr;                                          // 80, 88
    uint64_t sp;                                              // 96
    uint64_t _pad;                                            // 104
    uint64_t d8, d9, d10, d11, d12, d13, d14, d15;            // 112..168
} llgo2_g_ctx;
#elif defined(__x86_64__)
typedef struct __attribute__((aligned(16))) llgo2_g_ctx {
    uint64_t rbx, rbp, r12, r13, r14, r15; // 0..40
    uint64_t rsp, rip;                     // 48, 56
} llgo2_g_ctx;
#else
typedef struct llgo2_g_ctx {
    uintptr_t sp;
} llgo2_g_ctx;
#endif

#define LLGO2_G_IDLE      0u
#define LLGO2_G_RUNNABLE  1u
#define LLGO2_G_RUNNING   2u
#define LLGO2_G_PARKING   3u
#define LLGO2_G_WAITING   4u
#define LLGO2_G_DEAD      5u

#define LLGO2_MAX_P       64
#define LLGO2_P_RUNQ_CAP  256
#define LLGO2_P_RUNQ_MASK (LLGO2_P_RUNQ_CAP - 1u)
#define LLGO2_P_IDLE      0u
#define LLGO2_P_RUNNING   1u
#define LLGO2_P_SYSCALL   2u

struct llgo2_coro;
struct llgo2_p;

typedef struct __attribute__((aligned(64))) llgo2_p {
    int32_t                     id;
    _Atomic uint32_t            runq_head;
    _Atomic uint32_t            runq_tail;
    _Atomic(struct llgo2_coro*) runnext;
    _Atomic uint32_t            status;
    uint32_t                    sched_tick;
    uint32_t                    direct_handoffs;
    uint64_t                    rng_state;
    void*                       stack_free;
    int32_t                     stack_free_n;
    struct llgo2_coro*          runq[LLGO2_P_RUNQ_CAP];
} llgo2_p;

#define LLGO2_MAX_M_STATES 640
typedef struct __attribute__((aligned(64))) llgo2_m_state {
    _Atomic uint64_t   in_c_since;
    _Atomic uint32_t   detached;
    _Atomic uint32_t   in_use;
    _Atomic uint32_t   in_switch;
    _Atomic uintptr_t  gc_parked_sp;
    uintptr_t          gc_stack_hi;
    _Atomic uintptr_t  cur_coro;
    _Atomic uintptr_t  parked_fp;
    _Atomic uintptr_t  parked_resume_pc;
    _Atomic uint8_t    wait_reason;
    _Atomic uint8_t    gc_idle;
    _Atomic int32_t              busy_depth;
    _Atomic(struct llgo2_p*)     cur_p;
    struct llgo2_p*              old_p;
    struct llgo2_coro*           g0;
    uintptr_t                    g0_stack_base;
    uintptr_t                    g0_stack_hi;
    size_t                       g0_stack_sz;
    llgo2_fast_mutex*            park_unlock_mu;
    struct llgo2_chan*           park_wake_sel_ch;
    struct llgo2_coro*           parked_g;
    struct llgo2_coro*           requeue_g;
    struct llgo2_coro*           dead_g;
    int32_t                      pin_depth;
    int32_t                      pin_pid;
    uint8_t                      pin_locked;
    uint8_t                      is_m0;
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    mach_port_t        mach_thread;
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    pthread_t          pthread_id;
    _Atomic uint32_t   stw_state;      // 0=running, 1=parked-in-sigurg, 2=busy-in-alloc
    uintptr_t          stw_sp;
    uintptr_t          stw_regs[32];
    int32_t            stw_nregs;
#endif
} llgo2_m_state;

typedef int32_t (*llgo2_resume_fn)(void* frame);

struct llgo2_coro;
struct llgo2_chan;
struct llgo2_synctest_bubble;

typedef struct llgo2_synctest_sleep {
    struct llgo2_synctest_sleep* next;
    int64_t                      when;
    _Atomic uint32_t             wake_word;
} llgo2_synctest_sleep;

typedef struct llgo2_synctest_bubble {
    llgo2_fast_mutex       mu;
    _Atomic uint32_t       wake_seq;
    int64_t                now_ns;
    int64_t                total;
    int64_t                running;
    int64_t                active_refs;
    int64_t                waiter_count;
    _Atomic uint32_t       waiter_wake;
    uint8_t                root_done;
    llgo2_synctest_sleep*  sleeps;
} llgo2_synctest_bubble;

#define LLGO2_SELECT_MAX_WATCH 32
#define LLGO2_SELECT_SHARDS    16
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

typedef struct llgo2_coro {
    llgo2_g_ctx        ctx;
    uintptr_t          stack_base;
    uintptr_t          stack_lo;
    uintptr_t          stack_hi;
    size_t             stack_mmap_sz;
    llgo2_resume_fn    resume;
    void*              frame;
    void*              eh_catch_top;
    struct llgo2_coro* next;
    struct llgo2_coro* sync_prev;
    void*              send_src;
    void*              recv_dst;
    bool*              recv_ok;
    _Atomic uint32_t   wake_word;
    _Atomic uint32_t   g_state;
    uint8_t            is_stackful;
    uint8_t            is_g0;
    uint8_t            handoff_done;
    uint8_t            done;
    _Atomic uint8_t    running;
    _Atomic uint8_t    pending_wake;
    uint8_t            is_main;
    uint8_t            is_sync_waiter;
    uint8_t            select_n;
    uint8_t            select_overflow;
    uint8_t            panic_on_fault;
    _Atomic uint8_t    wait_reason;
    uintptr_t          wait_pc;
    uint64_t           gid;
    uint64_t           creator_gid;
    uintptr_t          creator_pcs[3];
    llgo2_synctest_bubble* bubble;
    _Atomic uint8_t    durably_blocked;
    llgo2_fast_mutex   select_park_mu;
    _Atomic uint32_t   select_done;
    _Atomic uint32_t   select_in_flight;
    llgo2_select_node  select_nodes[LLGO2_SELECT_MAX_WATCH];
} llgo2_coro;

// ptrdata-prefix layout: buf, handoff_buf & sel_shards are the ONLY GC-traced pointers
// (ptrdata = 3 * sizeof(void*), bitmap = 7). Channels live on the GC heap so
// short-lived channels are reclaimed automatically with zero global lock.
typedef struct llgo2_chan {
    uint8_t*           buf;
    uint8_t*           handoff_buf;
    llgo2_select_shard* sel_shards;
    llgo2_fast_mutex   mu;
    llgo2_fast_mutex   sel_mu;
    _Atomic uint8_t    has_select_waiters;
    _Atomic uint8_t    has_select_send_waiters;
    uint32_t           select_send_count;
    int64_t            elem_size;
    int64_t            cap;
    int64_t            count;
    int64_t            head;
    int64_t            tail;
    bool               elem_has_ptr;
    bool               closed;
    llgo2_coro*        sendq_head;
    llgo2_coro*        sendq_tail;
    llgo2_coro*        recvq_head;
    llgo2_coro*        recvq_tail;
    bool               has_handoff;
    void*              select_recv_tag;
    llgo2_select_node* select_head;
    struct llgo2_chan* all_next;
    llgo2_synctest_bubble* bubble;
} llgo2_chan;

#define LLGO2_CORO_CHUNK_CAP 256
typedef struct llgo2_coro_chunk {
    struct llgo2_coro_chunk* next;
    llgo2_coro               slots[LLGO2_CORO_CHUNK_CAP];
} llgo2_coro_chunk;

typedef struct {
    void* fv;
} llgo2_defer_entry;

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

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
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

LLGO2_RT_EXT LLGO2_TLS llgo2_eh_catch_slot* tls_eh_catch_top;
#endif

// --- Shared Core Globals (defined in rt_core.c) ---

extern _Atomic int32_t __llgo2_preempt_flag;
extern _Atomic int64_t __llgo2_cwrap_count;
extern _Atomic int64_t __llgo2_in_c_count;
extern _Atomic int64_t __llgo2_sysmon_tick_count;
extern llgo2_m_state __llgo2_m_states[LLGO2_MAX_M_STATES];
extern LLGO2_TLS llgo2_m_state* __llgo2_tls_m_state;

LLGO2_RT_EXT _Atomic int64_t  g_detached_m_count;
LLGO2_RT_EXT _Atomic int64_t  g_gc_parked_threads;
LLGO2_RT_EXT _Atomic uint32_t g_gc_active_atomic;
LLGO2_RT_EXT int64_t          g_gomaxprocs;
LLGO2_RT_EXT _Atomic int32_t  g_m_states_hi;
LLGO2_RT_EXT _Atomic uint32_t g_m_states_spin;
LLGO2_RT_EXT _Atomic uint64_t g_llgo2_total_mallocs;
LLGO2_RT_EXT _Atomic uint64_t g_llgo2_total_alloc_bytes;
LLGO2_RT_EXT LLGO2_TLS uint8_t* tls_bump_cur;
LLGO2_RT_EXT LLGO2_TLS uint8_t* tls_bump_end;
LLGO2_RT_EXT int64_t*         g_mprof_rate_ptr;
LLGO2_RT_EXT LLGO2_TLS uint8_t tls_in_mprof;
LLGO2_RT_EXT int64_t          (*g_mprof_next_sample_fn)(int64_t rate);
LLGO2_RT_EXT uint32_t         (*g_mprof_record_alloc_fn)(int64_t prof_sz);
LLGO2_RT_EXT void             (*g_mprof_record_free_stw_fn)(uint32_t bid);

LLGO2_RT_EXT _Atomic int32_t g_synctest_active;
LLGO2_RT_EXT LLGO2_TLS llgo2_synctest_bubble* tls_cur_bubble;
LLGO2_RT_EXT llgo2_coro* g_all_coros;
LLGO2_RT_EXT llgo2_coro* g_rq_head;
LLGO2_RT_EXT llgo2_coro* g_rq_tail;
LLGO2_RT_EXT LLGO2_TLS llgo2_coro* tls_cur_coro;
LLGO2_RT_EXT llgo2_chan* g_all_chans;
LLGO2_RT_EXT _Atomic int64_t g_total_coros;
LLGO2_RT_EXT _Atomic int64_t g_busy_workers;
LLGO2_RT_EXT _Atomic bool    g_sched_done;
LLGO2_RT_EXT bool            g_multi_core;
LLGO2_RT_EXT llgo2_coro_chunk* g_coro_chunks;
LLGO2_RT_EXT llgo2_fast_mutex  g_coro_pool_mu;
LLGO2_RT_EXT _Atomic bool g_bg_workers_started;
LLGO2_RT_EXT _Atomic bool g_main_is_coro;
LLGO2_RT_EXT uint8_t      g_sigpipe_inherited_ign;

// Per-P GMP scheduler globals (zero-init BSS in rt_core.c).
LLGO2_RT_EXT llgo2_p          g_ps[LLGO2_MAX_P];
LLGO2_RT_EXT llgo2_coro       g_main_coro;
LLGO2_RT_EXT _Atomic uint32_t g_gmp_active;
LLGO2_RT_EXT _Atomic uint32_t g_gc_stw_active;
LLGO2_RT_EXT _Atomic int32_t  g_idle_p_count;
LLGO2_RT_EXT _Atomic int32_t  g_spinning_m_count;
LLGO2_RT_EXT _Atomic uint32_t g_m_park_futex;
LLGO2_RT_EXT _Atomic int32_t  g_m_park_waiters;
LLGO2_RT_EXT _Atomic int32_t  g_select_spinners;
LLGO2_RT_EXT llgo2_fast_mutex g_select_mu;
LLGO2_RT_EXT llgo2_fast_mutex g_rq_mu;

#if LLGO2_HAS_PTHREAD
LLGO2_RT_EXT llgo2_fast_mutex g_gc_mu;
LLGO2_RT_EXT llgo2_fast_mutex g_sched_mu;
LLGO2_RT_EXT _Atomic uint32_t g_sched_futex;
LLGO2_RT_EXT _Atomic int64_t  g_sched_waiters_atomic;
LLGO2_RT_EXT _Atomic int64_t  g_sched_sleeping;
#define GC_LOCK()      do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_gc_mu); } while (0)
#define GC_UNLOCK()    do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_gc_mu); } while (0)
#define SCHED_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_sched_mu); } while (0)
#define SCHED_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_sched_mu); } while (0)
static inline void sched_signal_locked(void) {
    if (!g_multi_core) return;
    if (atomic_load_explicit(&g_sched_waiters_atomic, memory_order_acquire) > 0) {
        int64_t detached = atomic_load_explicit(&g_detached_m_count, memory_order_relaxed);
        int64_t active_cpu = g_busy_workers - detached;
        if (active_cpu < g_gomaxprocs) {
            atomic_fetch_add_explicit(&g_sched_futex, 1u, memory_order_release);
            if (atomic_load_explicit(&g_sched_sleeping, memory_order_acquire) > 0) {
                llgo2_futex_wake(&g_sched_futex, 1);
            }
        }
    }
}
static inline void sched_bcast_locked(void) {
    if (!g_multi_core) return;
    atomic_fetch_add_explicit(&g_sched_futex, 1u, memory_order_release);
    if (atomic_load_explicit(&g_sched_sleeping, memory_order_acquire) > 0) {
        llgo2_futex_wake(&g_sched_futex, 1024);
    }
}
#define SCHED_SIGNAL() sched_signal_locked()
#define SCHED_BCAST()  sched_bcast_locked()
#else
#define GC_LOCK()      ((void)0)
#define GC_UNLOCK()    ((void)0)
#define SCHED_LOCK()   ((void)0)
#define SCHED_UNLOCK() ((void)0)
#define SCHED_SIGNAL() ((void)0)
#define SCHED_BCAST()  ((void)0)
#endif

// --- Inline Stack / Per-M / Bump Alloc Helpers ---

static inline uintptr_t llgo2_current_stack_top(void) {
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    return (uintptr_t)pthread_get_stackaddr_np(pthread_self());
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    pthread_attr_t attr;
    uintptr_t hi = 0;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        void* sbase = NULL;
        size_t ssz = 0;
        if (pthread_attr_getstack(&attr, &sbase, &ssz) == 0) {
            hi = (uintptr_t)sbase + ssz;
        }
        pthread_attr_destroy(&attr);
    }
    return hi;
#else
    return 0;
#endif
}

static inline void llgo2_m_states_lock(void) {
    while (atomic_exchange_explicit(&g_m_states_spin, 1u, memory_order_acquire) != 0u) {
        llgo2_cpu_pause();
    }
}

static inline void llgo2_m_states_unlock(void) {
    atomic_store_explicit(&g_m_states_spin, 0u, memory_order_release);
}

static inline llgo2_m_state* llgo2_m_state_claim(void) {
    llgo2_m_states_lock();
    for (int32_t i = 1; i < LLGO2_MAX_M_STATES; i++) {
        uint32_t exp = 0;
        if (atomic_compare_exchange_strong_explicit(
                &__llgo2_m_states[i].in_use, &exp, 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            atomic_store_explicit(&__llgo2_m_states[i].in_c_since, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].detached, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].gc_parked_sp, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].cur_coro, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].parked_fp, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].parked_resume_pc, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].gc_idle, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].busy_depth, 0, memory_order_relaxed);
            __llgo2_m_states[i].gc_stack_hi = llgo2_current_stack_top();
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
            __llgo2_m_states[i].mach_thread = mach_thread_self();
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
            __llgo2_m_states[i].pthread_id = pthread_self();
            atomic_store_explicit(&__llgo2_m_states[i].stw_state, 0u, memory_order_relaxed);
            __llgo2_m_states[i].stw_sp = 0;
            __llgo2_m_states[i].stw_nregs = 0;
#endif
            int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_relaxed);
            while (i + 1 > hi && !atomic_compare_exchange_weak_explicit(
                    &g_m_states_hi, &hi, i + 1, memory_order_release, memory_order_relaxed)) {}
            llgo2_m_states_unlock();
            __llgo2_tls_m_state = &__llgo2_m_states[i];
            return &__llgo2_m_states[i];
        }
    }
    llgo2_m_states_unlock();
    __llgo2_tls_m_state = &__llgo2_m_states[0];
    return &__llgo2_m_states[0];
}

static inline void llgo2_m_state_release(llgo2_m_state* m) {
    if (!m || m == &__llgo2_m_states[0]) return;
    llgo2_m_states_lock();
    atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->cur_coro, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->parked_fp, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->parked_resume_pc, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    atomic_store_explicit(&m->gc_idle, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->busy_depth, 0, memory_order_relaxed);
    if (atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel) != 0) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    mach_port_t mt = m->mach_thread;
    m->mach_thread = MACH_PORT_NULL;
    if (mt != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), mt);
    }
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
    atomic_store_explicit(&m->stw_state, 0u, memory_order_relaxed);
    m->stw_sp = 0;
    m->stw_nregs = 0;
#endif
    atomic_store_explicit(&m->in_use, 0u, memory_order_release);
    llgo2_m_states_unlock();
}

static inline void llgo2_record_alloc(size_t n) {
    atomic_fetch_add_explicit(&g_llgo2_total_mallocs, 1u, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, (uint64_t)n, memory_order_relaxed);
}

#define LLGO2_TLS_SLAB_SIZE (64 * 1024)

static inline void* llgo2_tls_bump_alloc(size_t n) {
    llgo2_record_alloc(n ? n : 1);
    if (n <= 512) {
        size_t aligned = (n + 15u) & ~15u;
        if (aligned == 0) aligned = 16;
        if (__builtin_expect(tls_bump_cur != NULL && (size_t)(tls_bump_end - tls_bump_cur) >= aligned, 1)) {
            uint8_t* p = tls_bump_cur;
            tls_bump_cur = p + aligned;
            return p;
        }
        uint8_t* slab = (uint8_t*)calloc(1, LLGO2_TLS_SLAB_SIZE);
        if (slab) {
            tls_bump_cur = slab + aligned;
            tls_bump_end = slab + LLGO2_TLS_SLAB_SIZE;
            return slab;
        }
    }
    return calloc(1, n ? n : 1);
}

// --- Cross-Unit Function Prototypes ---

extern uint8_t __llgo2_zerobase;
extern const uint64_t __llgo2_staticuint64s[256];
extern const uint64_t __llgo2_zero_val64[8];
#define g_llgo2_zerobase __llgo2_zerobase

void  __llgo2_rt_init(void);
void  __llgo2_exitsyscall_slow(void* raw_m);
int64_t __llgo2_num_cpu(void);
void  __llgo2_enter_c(void);
void  __llgo2_exit_c(void);
int64_t __llgo2_set_gomaxprocs(int64_t n);
int64_t __llgo2_time_ns(void);
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap);
void* __llgo2_alloc_gc_noscan_raw(int64_t size);
size_t __llgo2_gc_roundupsize(size_t size);
void* __llgo2_alloc(int64_t size);
void  __llgo2_gc_collect(void);
void  __llgo2_yield(void);
void  __llgo2_g_spawn(void* entry_fn, void* arg_ptr);
void  __llgo2_rt_exit_main(void);
void  __llgo2_chan_send_blocking(void* chp, void* val_ptr);
void  __llgo2_chan_recv_blocking(void* chp, void* out_val_ptr, bool* out_ok_ptr);
void  __llgo2_coro_select_park_blocking(void);
void  __llgo2_entersyscall(void);
void  __llgo2_exitsyscall(void);
void  __llgo2_sched_ensure_bg(void);
void  __llgo2_sched_wake_one_on_detach(void);
void  __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_cgid, uintptr_t out_cpcs[3]);
void  __llgo2_tls_lq_flush(void);
void  __llgo2_coro_run_sync(void* resume_fn, void* frame);

LLGO2_RT_EXT llgo2_coro* __llgo2_cur_g(void);
LLGO2_RT_EXT llgo2_m_state* __llgo2_cur_m(void);
#ifdef LLGO2_RT_SINGLE_TU
LLGO2_RT_EXT void llgo2_gopark_unlock(llgo2_fast_mutex* unlock_mu, uint8_t wait_reason);
LLGO2_RT_EXT void llgo2_gopark_unlock_chan(llgo2_fast_mutex* unlock_mu, llgo2_chan* wake_sel_ch, uint8_t wait_reason);
LLGO2_RT_EXT void llgo2_goready(llgo2_coro* g);
LLGO2_RT_EXT bool llgo2_goready_nowake(llgo2_coro* g);
LLGO2_RT_EXT void llgo2_gmp_wakep_ext(void);
LLGO2_RT_EXT void llgo2_g_yield(void);
LLGO2_RT_EXT void llgo2_p_release_for_syscall(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_p_reacquire_from_syscall(llgo2_m_state* m);
LLGO2_RT_EXT uint8_t llgo2_get_tls_panic_on_fault(void);
LLGO2_RT_EXT void llgo2_set_tls_panic_on_fault(uint8_t v);
#else
LLGO2_RT_WEAK_EXT void llgo2_gopark_unlock(llgo2_fast_mutex* unlock_mu, uint8_t wait_reason);
LLGO2_RT_WEAK_EXT void llgo2_gopark_unlock_chan(llgo2_fast_mutex* unlock_mu, llgo2_chan* wake_sel_ch, uint8_t wait_reason);
LLGO2_RT_WEAK_EXT void llgo2_goready(llgo2_coro* g);
LLGO2_RT_WEAK_EXT bool llgo2_goready_nowake(llgo2_coro* g);
LLGO2_RT_WEAK_EXT void llgo2_gmp_wakep_ext(void);
LLGO2_RT_WEAK_EXT void llgo2_g_yield(void);
LLGO2_RT_WEAK_EXT void llgo2_p_release_for_syscall(llgo2_m_state* m);
LLGO2_RT_WEAK_EXT void llgo2_p_reacquire_from_syscall(llgo2_m_state* m);
LLGO2_RT_WEAK_EXT uint8_t llgo2_get_tls_panic_on_fault(void);
LLGO2_RT_WEAK_EXT void llgo2_set_tls_panic_on_fault(uint8_t v);
#endif
bool  __llgo2_iface_eq(void* va, void* da, void* vb, void* db, int64_t a_empty, int64_t b_empty);
bool LLGO2_SWIFTCALL __llgo2_type_equal_sized_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b);
bool LLGO2_SWIFTCALL __llgo2_type_equal_str_fv(void* LLGO2_SWIFTSELF fv, const void* a, const void* b);

static inline bool llgo2_fast_memeq(const void* a, const void* b, int64_t sz) {
    if (sz <= 0 || a == b) return true;
    if (!a || !b) return false;
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    if (__builtin_expect(sz == 8, 0)) {
        uint64_t va, vb;
        memcpy(&va, pa, 8);
        memcpy(&vb, pb, 8);
        return va == vb;
    }
    if (__builtin_expect(sz <= 16, 0)) {
        if (sz >= 8) {
            uint64_t a0, b0, a1, b1;
            memcpy(&a0, pa, 8);
            memcpy(&b0, pb, 8);
            memcpy(&a1, pa + sz - 8, 8);
            memcpy(&b1, pb + sz - 8, 8);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        if (sz >= 4) {
            uint32_t a0, b0, a1, b1;
            memcpy(&a0, pa, 4);
            memcpy(&b0, pb, 4);
            memcpy(&a1, pa + sz - 4, 4);
            memcpy(&b1, pb + sz - 4, 4);
            return ((a0 ^ b0) | (a1 ^ b1)) == 0;
        }
        return memcmp(pa, pb, (size_t)sz) == 0;
    }
    if (__builtin_expect(sz <= 32, 1)) {
        uint64_t a0, b0, a1, b1, a2, b2, a3, b3;
        memcpy(&a0, pa, 8);
        memcpy(&b0, pb, 8);
        memcpy(&a1, pa + 8, 8);
        memcpy(&b1, pb + 8, 8);
        memcpy(&a2, pa + sz - 16, 8);
        memcpy(&b2, pb + sz - 16, 8);
        memcpy(&a3, pa + sz - 8, 8);
        memcpy(&b3, pb + sz - 8, 8);
        return ((a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2) | (a3 ^ b3)) == 0;
    }
    return memcmp(pa, pb, (size_t)sz) == 0;
}
void  __llgo2_gopanic_marker(void);
void  __llgo2_panic_throw(void* vtable, void* data);
void  __llgo2_coro_pool_lock(void);
void  __llgo2_coro_pool_unlock(void);
int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out);
int32_t __llgo2_reflect_add_off(void* ptr);
void* __llgo2_reflect_resolve_off(void* base, int32_t off);

LLGO2_RT_EXT void llgo2_panic_abort(void* vtable, void* data);
LLGO2_RT_EXT llgo2_coro_defer_slot* g_coro_defers;
LLGO2_RT_EXT size_t                 g_coro_defers_cap;
LLGO2_RT_EXT size_t                 g_coro_defers_len;
LLGO2_RT_EXT size_t                 g_coro_defers_used;
#if LLGO2_HAS_PTHREAD
LLGO2_RT_EXT llgo2_fast_mutex       g_coro_defers_mu;
#define CORO_DEFERS_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_coro_defers_mu); } while (0)
#define CORO_DEFERS_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_coro_defers_mu); } while (0)
#else
#define CORO_DEFERS_LOCK()   ((void)0)
#define CORO_DEFERS_UNLOCK() ((void)0)
#endif
LLGO2_RT_EXT void coro_defers_grow_locked(void);
LLGO2_RT_EXT void panic_throw_cstr(const char* msg);
LLGO2_RT_EXT void panic_throw_c_runtime_error(const char* msg);
LLGO2_RT_EXT void panic_throw_runtime_error(const char* msg);
LLGO2_RT_EXT void llgo2_format_go_float(double v, char* out, size_t out_sz, bool force_sign);
LLGO2_RT_EXT llgo2_coro* rq_pop_locked(void);
LLGO2_RT_EXT void rq_push_locked(llgo2_coro* c);
LLGO2_RT_EXT void coro_wake(llgo2_coro* c);
LLGO2_RT_EXT void coro_unlink_and_free_locked(llgo2_coro* c);
LLGO2_RT_EXT void select_unlink_coro_locked(llgo2_coro* c);
LLGO2_RT_EXT void select_wake_ch_locked(llgo2_chan* ch);
LLGO2_RT_EXT bool sema_try_help_coro(void);
LLGO2_RT_EXT int64_t llgo2_walk_fp_pairs(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi, uintptr_t* pcs, uintptr_t* fps, int64_t cap);

// --- Shared Inline Queue / Synctest / Select Helpers ---

static inline void wq_push(llgo2_coro** head, llgo2_coro** tail, llgo2_coro* c) {
    c->next = NULL;
    if (*tail) {
        (*tail)->next = c;
        *tail = c;
    } else {
        *tail = c;
        __atomic_store_n(head, c, __ATOMIC_RELEASE);
    }
}

static inline llgo2_coro* wq_pop(llgo2_coro** head, llgo2_coro** tail) {
    llgo2_coro* c = *head;
    if (!c) return NULL;
    llgo2_coro* nxt = c->next;
    __atomic_store_n(head, nxt, __ATOMIC_RELEASE);
    if (!nxt) *tail = NULL;
    c->next = NULL;
    return c;
}

static inline void synctest_signal_idle_locked(llgo2_synctest_bubble* b) {
    if (b->running == 0) {
        atomic_fetch_add_explicit(&b->wake_seq, 1u, memory_order_release);
        llgo2_futex_wake(&b->wake_seq, 2);
    }
}

static inline void synctest_coro_mark_durable(llgo2_coro* c) {
    if (!c) return;
    llgo2_synctest_bubble* b = c->bubble;
    if (__builtin_expect(b == NULL, 1)) return;
    uint8_t exp = 0;
    if (atomic_compare_exchange_strong_explicit(&c->durably_blocked, &exp, 1u,
            memory_order_acq_rel, memory_order_relaxed)) {
        llgo2_fast_lock(&b->mu);
        b->running--;
        synctest_signal_idle_locked(b);
        llgo2_fast_unlock(&b->mu);
    }
}

static inline void synctest_coro_unmark_durable(llgo2_coro* c) {
    if (!c) return;
    llgo2_synctest_bubble* b = c->bubble;
    if (__builtin_expect(b == NULL, 1)) return;
    if (atomic_exchange_explicit(&c->durably_blocked, 0u, memory_order_acq_rel) != 0) {
        llgo2_fast_lock(&b->mu);
        b->running++;
        llgo2_fast_unlock(&b->mu);
    }
}

static inline void synctest_coro_finish(llgo2_coro* target) {
    if (!target) return;
    llgo2_synctest_bubble* b = target->bubble;
    if (__builtin_expect(b == NULL, 1)) return;
    uint8_t was_dur = atomic_exchange_explicit(&target->durably_blocked, 0u, memory_order_acq_rel);
    target->bubble = NULL;
    llgo2_fast_lock(&b->mu);
    if (!was_dur) b->running--;
    b->total--;
    synctest_signal_idle_locked(b);
    llgo2_fast_unlock(&b->mu);
}

static inline void select_unlink_coro_per_chan(llgo2_coro* c) {
    if (!c) return;
    atomic_store_explicit(&c->select_done, 1u, memory_order_release);
    for (uint8_t i = 0; i < c->select_n; i++) {
        llgo2_select_node* n = &c->select_nodes[i];
        llgo2_chan* ch = n->ch;
        if (!ch) continue;
        if (__atomic_load_n(&n->linked, __ATOMIC_ACQUIRE) != 0u) {
            llgo2_select_shard* sh = n->shard;
            if (sh != NULL) {
                llgo2_fast_lock(&sh->mu);
                if (n->linked) {
                    if (n->prev) {
                        n->prev->next = n->next;
                    } else if (sh->head == n) {
                        sh->head = n->next;
                    }
                    if (n->next) {
                        n->next->prev = n->prev;
                    }
                    n->prev = NULL;
                    n->next = NULL;
                    if (n->is_send && sh->send_count > 0) {
                        sh->send_count--;
                    }
                    __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
                }
                llgo2_fast_unlock(&sh->mu);
            } else {
                llgo2_fast_lock(&ch->sel_mu);
                if (n->linked) {
                    if (n->prev) {
                        n->prev->next = n->next;
                    } else if (ch->select_head == n) {
                        ch->select_head = n->next;
                    }
                    if (n->next) {
                        n->next->prev = n->prev;
                    }
                    n->prev = NULL;
                    n->next = NULL;
                    if (n->is_send && ch->select_send_count > 0) {
                        ch->select_send_count--;
                        if (ch->select_send_count == 0 &&
                            __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE) == NULL) {
                            atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_release);
                        }
                    }
                    if (ch->select_head == NULL &&
                        __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE) == NULL) {
                        atomic_store_explicit(&ch->has_select_waiters, 0u, memory_order_release);
                    }
                    __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
                }
                llgo2_fast_unlock(&ch->sel_mu);
            }
        }
    }
    while (atomic_load_explicit(&c->select_in_flight, memory_order_acquire) != 0u) {
        llgo2_cpu_pause();
    }
    c->select_n = 0;
    c->select_overflow = 0;
}

static inline void select_wake_batch_stackful(llgo2_coro** batch, int n_batch) {
    int n_wakep = 0;
    for (int i = 0; i < n_batch; i++) {
        llgo2_coro* c = batch[i];
        // Synchronize with c's select_park_mu critical section so c has either seen
        // select_done == 1 and avoided parking, or finished switching to G_WAITING.
        llgo2_fast_lock(&c->select_park_mu);
        llgo2_fast_unlock(&c->select_park_mu);
        if (llgo2_goready_nowake(c)) {
            n_wakep++;
        }
        // Decrement select_in_flight BEFORE kernel __ulock_wake in gmp_wakep so c
        // never spins in select_unlink_coro_per_chan while waker is in kernel space.
        atomic_fetch_sub_explicit(&c->select_in_flight, 1u, memory_order_release);
    }
    for (int i = 0; i < n_wakep; i++) {
        llgo2_gmp_wakep_ext();
    }
}

static inline void select_drain_list_all(llgo2_fast_mutex* mu, llgo2_select_node** head,
                                         uint32_t* send_count, llgo2_coro** batch, int* n_batch) {
    if (__atomic_load_n(head, __ATOMIC_ACQUIRE) == NULL) return;
    llgo2_fast_lock(mu);
    while (*head != NULL) {
        llgo2_select_node* n = *head;
        *head = n->next;
        if (*head) (*head)->prev = NULL;
        n->prev = NULL;
        n->next = NULL;
        if (n->is_send && *send_count > 0) {
            (*send_count)--;
        }
        bool flush = false;
        llgo2_coro* c = n->coro;
        if (c) {
            if (c->is_stackful) {
                if (atomic_exchange_explicit(&c->select_done, 1u, memory_order_acq_rel) == 0u) {
                    atomic_fetch_add_explicit(&c->select_in_flight, 1u, memory_order_acq_rel);
                    batch[(*n_batch)++] = c;
                    if (*n_batch == 32) flush = true;
                }
            } else {
                SCHED_LOCK();
                rq_push_locked(c);
                SCHED_UNLOCK();
            }
        }
        // Publish linked = 0 AFTER select_in_flight++ so select_unlink_coro_per_chan
        // cannot return while this waker still has an in-flight llgo2_goready(c).
        __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
        if (flush) {
            llgo2_fast_unlock(mu);
            select_wake_batch_stackful(batch, *n_batch);
            *n_batch = 0;
            llgo2_fast_lock(mu);
        }
    }
    *send_count = 0;
    llgo2_fast_unlock(mu);
}

static inline void select_drain_list_senders(llgo2_fast_mutex* mu, llgo2_select_node** head,
                                             uint32_t* send_count, llgo2_coro** batch, int* n_batch) {
    if (__atomic_load_n(send_count, __ATOMIC_ACQUIRE) == 0u) return;
    llgo2_fast_lock(mu);
    llgo2_select_node* n = *head;
    while (n != NULL) {
        llgo2_select_node* next = n->next;
        if (n->is_send) {
            if (n->prev) n->prev->next = n->next;
            else if (*head == n) *head = n->next;
            if (n->next) n->next->prev = n->prev;
            n->prev = NULL;
            n->next = NULL;
            if (*send_count > 0) (*send_count)--;
            bool flush = false;
            llgo2_coro* c = n->coro;
            if (c) {
                if (c->is_stackful) {
                    if (atomic_exchange_explicit(&c->select_done, 1u, memory_order_acq_rel) == 0u) {
                        atomic_fetch_add_explicit(&c->select_in_flight, 1u, memory_order_acq_rel);
                        batch[(*n_batch)++] = c;
                        if (*n_batch == 32) flush = true;
                    }
                } else {
                    SCHED_LOCK();
                    rq_push_locked(c);
                    SCHED_UNLOCK();
                }
            }
            __atomic_store_n(&n->linked, 0u, __ATOMIC_RELEASE);
            if (flush) {
                llgo2_fast_unlock(mu);
                select_wake_batch_stackful(batch, *n_batch);
                *n_batch = 0;
                llgo2_fast_lock(mu);
                next = *head;
            }
        }
        n = next;
    }
    llgo2_fast_unlock(mu);
}

static inline void select_wake_ch_if_needed(llgo2_chan* ch) {
    atomic_thread_fence(memory_order_seq_cst);
    if (__builtin_expect(atomic_load_explicit(&ch->has_select_waiters, memory_order_acquire) != 0, 0)) {
        // Clear flags with seq_cst BEFORE draining all shards (Dekker pair with
        // waiter's link-then-set(has_select_waiters=1, seq_cst)): any waiter that links
        // after our drain runs strictly after this store and restores has_select_waiters = 1.
        atomic_store_explicit(&ch->has_select_waiters, 0u, memory_order_seq_cst);
        atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_seq_cst);
        llgo2_coro* batch[32];
        int n_batch = 0;
        select_drain_list_all(&ch->sel_mu, &ch->select_head, &ch->select_send_count, batch, &n_batch);
        llgo2_select_shard* shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        if (shards != NULL) {
            for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                select_drain_list_all(&shards[k].mu, &shards[k].head, &shards[k].send_count, batch, &n_batch);
            }
        } else {
            llgo2_select_shard* shards2 = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
            if (shards2 != NULL) {
                for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                    select_drain_list_all(&shards2[k].mu, &shards2[k].head, &shards2[k].send_count, batch, &n_batch);
                }
            }
        }
        if (n_batch > 0) {
            select_wake_batch_stackful(batch, n_batch);
        }
    }
}

static inline void select_wake_ch_senders_if_needed(llgo2_chan* ch) {
    atomic_thread_fence(memory_order_seq_cst);
    if (__builtin_expect(atomic_load_explicit(&ch->has_select_send_waiters, memory_order_acquire) != 0, 0)) {
        atomic_store_explicit(&ch->has_select_send_waiters, 0u, memory_order_seq_cst);
        llgo2_coro* batch[32];
        int n_batch = 0;
        select_drain_list_senders(&ch->sel_mu, &ch->select_head, &ch->select_send_count, batch, &n_batch);
        llgo2_select_shard* shards = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
        if (shards != NULL) {
            for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                select_drain_list_senders(&shards[k].mu, &shards[k].head, &shards[k].send_count, batch, &n_batch);
            }
        } else {
            llgo2_select_shard* shards2 = __atomic_load_n(&ch->sel_shards, __ATOMIC_ACQUIRE);
            if (shards2 != NULL) {
                for (int k = 0; k < LLGO2_SELECT_SHARDS; k++) {
                    select_drain_list_senders(&shards2[k].mu, &shards2[k].head, &shards2[k].send_count, batch, &n_batch);
                }
            }
        }
        if (n_batch > 0) {
            select_wake_batch_stackful(batch, n_batch);
        }
    }
}

static inline void select_record_watch(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!c || !ch || c->select_overflow) return;
    for (uint8_t i = 0; i < c->select_n; i++) {
        if (c->select_nodes[i].ch == ch && c->select_nodes[i].is_send == is_send) {
            return;
        }
    }
    if (c->select_n >= LLGO2_SELECT_MAX_WATCH) {
        c->select_overflow = 1;
        return;
    }
    llgo2_select_node* n = &c->select_nodes[c->select_n++];
    n->coro = c;
    n->ch = ch;
    n->prev = NULL;
    n->next = NULL;
    n->is_send = is_send;
    n->linked = 0;
}

// Weak cross-unit hooks so small programs don't pull optional subsystems from rt.a.
extern _Atomic uint32_t __llgo2_wb_enabled;
#ifdef LLGO2_RT_SINGLE_TU
extern bool __llgo2_pcln_contains_pc(uintptr_t raw_pc);
extern void __llgo2_gc_wb_ptr(void** slot, void* new_val);
extern void __llgo2_gc_wb_range(void* base, int64_t bytes);
#else
extern bool __llgo2_pcln_contains_pc(uintptr_t raw_pc) __attribute__((weak));
extern void __llgo2_gc_wb_ptr(void** slot, void* new_val) __attribute__((weak));
extern void __llgo2_gc_wb_range(void* base, int64_t bytes) __attribute__((weak));
#endif

static inline void llgo2_wb_ptr(void** slot, void* new_val) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) != 0u, 0)) {
#ifndef LLGO2_RT_SINGLE_TU
        if (__llgo2_gc_wb_ptr)
#endif
            __llgo2_gc_wb_ptr(slot, new_val);
    }
}

static inline void llgo2_wb_range(void* base, int64_t bytes) {
    if (__builtin_expect(atomic_load_explicit(&__llgo2_wb_enabled, memory_order_relaxed) != 0u, 0)) {
#ifndef LLGO2_RT_SINGLE_TU
        if (__llgo2_gc_wb_range)
#endif
            __llgo2_gc_wb_range(base, bytes);
    }
}

void __llgo2_gc_pause_stats(uint64_t* total_ns, uint64_t* max_ns, uint64_t* last_ns, uint64_t* ring256);

#endif // LLGO2_RT_CORE_H
