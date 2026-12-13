#ifndef LLGO2_RT_CORE_H
#define LLGO2_RT_CORE_H

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define LLGO2_HAS_WINDOWS 1
#define LLGO2_HAS_PTHREAD 0
#define LLGO2_HAS_OS      1
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <synchapi.h>
#include <process.h>
#include <io.h>
#include <errno.h>
#include <setjmp.h>
#define LLGO2_TLS _Thread_local
#elif !defined(__wasm__) && !defined(LLGO2_BAREMETAL)
#define LLGO2_HAS_WINDOWS 0
#define LLGO2_HAS_PTHREAD 1
#define LLGO2_HAS_OS      1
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
#include <sys/stat.h>
#include <sys/time.h>
#ifdef __APPLE__
#include <sys/ucontext.h>
#else
#include <sys/auxv.h>
#include <ucontext.h>
#endif
#if defined(__x86_64__) || defined(__aarch64__)
#ifndef LLGO2_USE_DWARF_EH
#define LLGO2_USE_DWARF_EH 1
#endif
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
#include <elf.h>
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
#define LLGO2_HAS_WINDOWS 0
#define LLGO2_HAS_PTHREAD 0
#define LLGO2_HAS_OS      0
#define LLGO2_TLS
#endif

// Storage qualifiers for cross-file runtime symbols (works in both parallel
// multi-TU static archive builds and single-TU llgo2_rt.c builds).
#ifdef LLGO2_RT_SINGLE_TU
#define LLGO2_RT_DEF static
#define LLGO2_RT_EXT static
#define LLGO2_RT_WEAK_EXT static
#define LLGO2_VIS_DEFAULT
#elif defined(_WIN32)
#define LLGO2_RT_DEF
#define LLGO2_RT_EXT extern
// COFF weak externals get resolved to 0 (bad ARM64 range thunk) when the same TU
// also defines the symbol; with -ffunction-sections + --gc-sections strong externs
// still dead-strip unused runtime units cleanly.
#define LLGO2_RT_WEAK_EXT extern
#define LLGO2_VIS_DEFAULT
#else
#define LLGO2_RT_DEF __attribute__((visibility("hidden")))
#define LLGO2_RT_EXT extern __attribute__((visibility("hidden")))
#define LLGO2_RT_WEAK_EXT extern __attribute__((weak, visibility("hidden")))
#define LLGO2_VIS_DEFAULT __attribute__((visibility("default")))
#endif

// ThreadSanitizer happens-before annotations (zero-cost no-ops unless -race / LLGO2_TSAN=1).
#if defined(LLGO2_TSAN) && LLGO2_TSAN
extern void __tsan_acquire(void* addr);
extern void __tsan_release(void* addr);
#define LLGO2_TSAN_ACQUIRE(addr) __tsan_acquire((void*)(addr))
#define LLGO2_TSAN_RELEASE(addr) __tsan_release((void*)(addr))
#else
#define LLGO2_TSAN_ACQUIRE(addr) ((void)0)
#define LLGO2_TSAN_RELEASE(addr) ((void)0)
#endif

// ADR-08 Option 2: Uniform 1-word *funcval calling convention helpers.
#if defined(__clang__) && !defined(__wasm__)
#define LLGO2_SWIFTCALL __attribute__((swiftcall))
#define LLGO2_SWIFTSELF __attribute__((swift_context))
#else
#define LLGO2_SWIFTCALL
#define LLGO2_SWIFTSELF
#endif

void __llgo2_coro_nosuspend_enter(void);
void __llgo2_coro_nosuspend_exit(void);

static __attribute__((always_inline)) inline void llgo2_call_fv0(void* fv) {
    if (!fv) return;
    void* fn = *(void**)fv;
    if (!fn) return;
    typedef void (*fv0_t)(void* LLGO2_SWIFTSELF) LLGO2_SWIFTCALL;
    __llgo2_coro_nosuspend_enter();
    ((fv0_t)fn)(fv);
    __llgo2_coro_nosuspend_exit();
}

static inline void llgo2_call_fv1(void* fv, void* a0) {
    if (!fv) return;
    void* fn = *(void**)fv;
    if (!fn) return;
    typedef void (*fv1_t)(void* LLGO2_SWIFTSELF, void*) LLGO2_SWIFTCALL;
    __llgo2_coro_nosuspend_enter();
    ((fv1_t)fn)(fv, a0);
    __llgo2_coro_nosuspend_exit();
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

// --- Core Go Runtime Value & Descriptor Types (shared with freestanding via rt_abi.h) ---

#include "rt_abi.h"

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

static inline uintptr_t llgo2_strip_pac(uintptr_t pc) {
#if defined(__aarch64__) || defined(__arm64__)
    return pc & (uintptr_t)0x0000FFFFFFFFFFFFULL;
#else
    return pc;
#endif
}

static inline void llgo2_os_yield(void) {
#if LLGO2_HAS_WINDOWS
    SwitchToThread();
#elif LLGO2_HAS_PTHREAD
    sched_yield();
#endif
}

static inline void llgo2_futex_wait(_Atomic uint32_t* addr, uint32_t expected) {
#if LLGO2_HAS_WINDOWS
    uint32_t exp = expected;
    WaitOnAddress((volatile void*)addr, &exp, sizeof(uint32_t), INFINITE);
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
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
#if LLGO2_HAS_WINDOWS
    int64_t ms = (timeout_ns + 999999LL) / 1000000LL;
    if (ms < 1) ms = 1;
    if (ms > 0x7ffffffeLL) ms = 0x7ffffffeLL;
    uint32_t exp = expected;
    WaitOnAddress((volatile void*)addr, &exp, sizeof(uint32_t), (DWORD)ms);
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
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
#if LLGO2_HAS_WINDOWS
    if (count > 1) {
        WakeByAddressAll((void*)addr);
    } else {
        WakeByAddressSingle((void*)addr);
    }
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
    uint32_t op = LLGO2_UL_COMPARE_AND_WAIT | LLGO2_ULF_NO_ERRNO | (count > 1 ? LLGO2_ULF_WAKE_ALL : 0u);
    __ulock_wake(op, (void*)addr, 0);
#elif defined(__linux__) && LLGO2_HAS_PTHREAD
    syscall(SYS_futex, (uint32_t*)addr, FUTEX_WAKE_PRIVATE, count, NULL, NULL, 0);
#else
    (void)addr; (void)count;
#endif
}

// --- Portable OS Mutex / Condvar / Thread / Once (POSIX & Native Win32) ---

#if LLGO2_HAS_WINDOWS
typedef SRWLOCK llgo2_os_mutex_t;
#define LLGO2_OS_MUTEX_INIT SRWLOCK_INIT
static inline void llgo2_os_mutex_lock(llgo2_os_mutex_t* m)   { AcquireSRWLockExclusive(m); }
static inline void llgo2_os_mutex_unlock(llgo2_os_mutex_t* m) { ReleaseSRWLockExclusive(m); }

typedef CONDITION_VARIABLE llgo2_os_cond_t;
#define LLGO2_OS_COND_INIT CONDITION_VARIABLE_INIT
static inline void llgo2_os_cond_wait(llgo2_os_cond_t* cv, llgo2_os_mutex_t* m) {
    SleepConditionVariableSRW(cv, m, INFINITE, 0);
}
static inline bool llgo2_os_cond_timedwait_ms(llgo2_os_cond_t* cv, llgo2_os_mutex_t* m, uint32_t ms) {
    return SleepConditionVariableSRW(cv, m, (DWORD)ms, 0) != 0;
}
static inline void llgo2_os_cond_signal(llgo2_os_cond_t* cv)    { WakeConditionVariable(cv); }
static inline void llgo2_os_cond_broadcast(llgo2_os_cond_t* cv) { WakeAllConditionVariable(cv); }

typedef struct {
    void* (*fn)(void*);
    void*   arg;
} llgo2_win_thread_arg;

static unsigned __stdcall llgo2_win_thread_tramp(void* raw) {
    llgo2_win_thread_arg a = *(llgo2_win_thread_arg*)raw;
    free(raw);
    a.fn(a.arg);
    return 0;
}

LLGO2_RT_EXT _Atomic uint64_t __llgo2_pprof_thread_creates;
LLGO2_RT_EXT void    (*volatile __llgo2_pprof_thread_fn)(void);

static inline bool llgo2_os_thread_spawn(void* (*fn)(void*), void* arg, size_t stack_bytes) {
    llgo2_win_thread_arg* a = (llgo2_win_thread_arg*)malloc(sizeof(llgo2_win_thread_arg));
    if (!a) return false;
    a->fn = fn;
    a->arg = arg;
    uintptr_t h = _beginthreadex(NULL, (unsigned)stack_bytes, llgo2_win_thread_tramp, a, 0, NULL);
    if (h == 0) {
        free(a);
        return false;
    }
    CloseHandle((HANDLE)h);
    return true;
}
#elif LLGO2_HAS_PTHREAD
typedef pthread_mutex_t llgo2_os_mutex_t;
#define LLGO2_OS_MUTEX_INIT PTHREAD_MUTEX_INITIALIZER
static inline void llgo2_os_mutex_lock(llgo2_os_mutex_t* m)   { pthread_mutex_lock(m); }
static inline void llgo2_os_mutex_unlock(llgo2_os_mutex_t* m) { pthread_mutex_unlock(m); }

typedef pthread_cond_t llgo2_os_cond_t;
#define LLGO2_OS_COND_INIT PTHREAD_COND_INITIALIZER
static inline void llgo2_os_cond_wait(llgo2_os_cond_t* cv, llgo2_os_mutex_t* m) {
    pthread_cond_wait(cv, m);
}
static inline bool llgo2_os_cond_timedwait_ms(llgo2_os_cond_t* cv, llgo2_os_mutex_t* m, uint32_t ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(ms / 1000u);
    ts.tv_nsec += (long)((ms % 1000u) * 1000000u);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    return pthread_cond_timedwait(cv, m, &ts) == 0;
}
static inline void llgo2_os_cond_signal(llgo2_os_cond_t* cv)    { pthread_cond_signal(cv); }
static inline void llgo2_os_cond_broadcast(llgo2_os_cond_t* cv) { pthread_cond_broadcast(cv); }

LLGO2_RT_EXT _Atomic uint64_t __llgo2_pprof_thread_creates;
LLGO2_RT_EXT void    (*volatile __llgo2_pprof_thread_fn)(void);

static inline bool llgo2_os_thread_spawn(void* (*fn)(void*), void* arg, size_t stack_bytes) {
    pthread_t pt;
    if (stack_bytes > 0) {
        pthread_attr_t attr;
        if (pthread_attr_init(&attr) == 0) {
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            pthread_attr_setstacksize(&attr, stack_bytes);
            int rc = pthread_create(&pt, &attr, fn, arg);
            pthread_attr_destroy(&attr);
            if (rc == 0) {
                atomic_fetch_add_explicit(&__llgo2_pprof_thread_creates, 1u, memory_order_relaxed);
                if (__builtin_expect(__llgo2_pprof_thread_fn != NULL, 0)) __llgo2_pprof_thread_fn();
                return true;
            }
            return false;
        }
    }
    if (pthread_create(&pt, NULL, fn, arg) == 0) {
        pthread_detach(pt);
        atomic_fetch_add_explicit(&__llgo2_pprof_thread_creates, 1u, memory_order_relaxed);
        if (__builtin_expect(__llgo2_pprof_thread_fn != NULL, 0)) __llgo2_pprof_thread_fn();
        return true;
    }
    return false;
}
#endif

typedef _Atomic uint32_t llgo2_os_once_t;
#define LLGO2_OS_ONCE_INIT 0u
static inline void llgo2_os_once(llgo2_os_once_t* once, void (*fn)(void)) {
    if (__builtin_expect(atomic_load_explicit(once, memory_order_acquire) == 2u, 1)) return;
    uint32_t exp = 0u;
    if (atomic_compare_exchange_strong_explicit(once, &exp, 1u, memory_order_acq_rel, memory_order_acquire)) {
        fn();
        atomic_store_explicit(once, 2u, memory_order_release);
        llgo2_futex_wake(once, 256);
        return;
    }
    while (atomic_load_explicit(once, memory_order_acquire) != 2u) {
        llgo2_futex_wait(once, 1u);
    }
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

// --- Shared Core Globals (defined in rt_core.c) ---

extern _Atomic int32_t __llgo2_preempt_flag;
extern _Atomic int64_t __llgo2_cwrap_count;
extern _Atomic int64_t __llgo2_in_c_count;
extern _Atomic int64_t __llgo2_sysmon_tick_count;
extern llgo2_m_state __llgo2_m0_state;
extern llgo2_m_state* __llgo2_m_states_extra;
extern LLGO2_TLS llgo2_m_state* __llgo2_tls_m_state;

static inline llgo2_m_state* llgo2_m_state_at(int32_t i) {
    if (i == 0) return &__llgo2_m0_state;
    llgo2_m_state* ext = __atomic_load_n(&__llgo2_m_states_extra, __ATOMIC_ACQUIRE);
    return (ext && i > 0 && i < LLGO2_MAX_M_STATES) ? &ext[i - 1] : NULL;
}

LLGO2_RT_EXT _Atomic int64_t  g_detached_m_count;
LLGO2_RT_EXT _Atomic int64_t  g_gc_parked_threads;
LLGO2_RT_EXT _Atomic uint32_t g_gc_active_atomic;
LLGO2_RT_EXT int64_t          g_gomaxprocs;
LLGO2_RT_EXT _Atomic uint32_t g_pin_use_locks;
LLGO2_RT_EXT _Atomic int32_t  g_m_states_hi;
LLGO2_RT_EXT _Atomic uint32_t g_m_states_spin;
LLGO2_RT_EXT _Atomic uint64_t g_llgo2_total_mallocs;
LLGO2_RT_EXT _Atomic uint64_t g_llgo2_total_alloc_bytes;
#if defined(__clang__) || defined(__GNUC__)
#define LLGO2_NOINLINE __attribute__((noinline))
#else
#define LLGO2_NOINLINE
#endif
#ifdef __clang__
#define LLGO2_COLD_SIZE __attribute__((cold, minsize))
#if __has_attribute(nomerge)
#define LLGO2_PANIC_FN __attribute__((noinline, cold, minsize, nomerge))
#else
#define LLGO2_PANIC_FN __attribute__((noinline, cold, minsize))
#endif
#else
#define LLGO2_COLD_SIZE __attribute__((cold))
#define LLGO2_PANIC_FN LLGO2_NOINLINE LLGO2_COLD_SIZE
#endif
#if defined(__APPLE__)
#define LLGO2_SCHED_TRAMP __attribute__((section("__TEXT,__llgo2_tramp,regular,pure_instructions"), noinline))
#elif defined(__linux__)
#define LLGO2_SCHED_TRAMP __attribute__((section("llgo2_tramp"), noinline))
#else
#define LLGO2_SCHED_TRAMP LLGO2_NOINLINE
#endif

extern LLGO2_TLS void*          __llgo2_tls_mc;
LLGO2_RT_EXT int64_t*         g_mprof_rate_ptr;
LLGO2_RT_EXT LLGO2_TLS uint8_t tls_in_mprof;
LLGO2_RT_EXT int64_t          (*g_mprof_next_sample_fn)(int64_t rate);
LLGO2_RT_EXT uint32_t         (*g_mprof_record_alloc_fn)(int64_t prof_sz);
LLGO2_RT_EXT void             (*g_mprof_record_free_stw_fn)(uint32_t bid);

LLGO2_RT_EXT _Atomic int32_t g_synctest_active;
LLGO2_RT_EXT LLGO2_TLS llgo2_synctest_bubble* tls_cur_bubble;
LLGO2_RT_EXT LLGO2_TLS llgo2_coro* tls_cur_coro;
LLGO2_RT_EXT _Atomic int64_t g_total_coros;
LLGO2_RT_EXT _Atomic bool    g_sched_done;
LLGO2_RT_EXT bool            g_multi_core;
LLGO2_RT_EXT llgo2_coro_chunk* g_coro_chunks;
LLGO2_RT_EXT llgo2_fast_mutex  g_coro_pool_mu;
LLGO2_RT_EXT _Atomic bool g_main_is_coro;
LLGO2_RT_EXT uint8_t      g_sigpipe_inherited_ign;

// Per-P GMP scheduler globals (lazily allocated on first concurrency use -> <1 KiB BSS).
LLGO2_RT_EXT llgo2_p*         g_ps;
LLGO2_RT_EXT llgo2_coro       g_main_coro;
LLGO2_RT_EXT _Atomic uint32_t g_gmp_active;
extern _Atomic uint32_t __llgo2_gc_stw_active;
#define g_gc_stw_active __llgo2_gc_stw_active
LLGO2_RT_EXT _Atomic uintptr_t g_gc_stw_owner_tls;
#ifndef LLGO2_GC_CC
#if defined(__clang__) && !defined(__wasm__) && (defined(__aarch64__) || defined(__x86_64__))
#define LLGO2_GC_CC __attribute__((noinline, preserve_all))
#else
#define LLGO2_GC_CC __attribute__((noinline))
#endif
#endif

#ifndef LLGO2_GC_MOST_CC
#if defined(__clang__) && !defined(__wasm__) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
#define LLGO2_GC_MOST_CC __attribute__((noinline, preserve_most))
#else
#define LLGO2_GC_MOST_CC __attribute__((noinline))
#endif
#endif

LLGO2_RT_EXT LLGO2_GC_MOST_CC void llgo2_gc_wait_stw_done(void);
LLGO2_GC_MOST_CC void __llgo2_gc_safepoint(void);
LLGO2_RT_EXT _Atomic int32_t  g_idle_p_count;
LLGO2_RT_EXT _Atomic int32_t  g_spinning_m_count;
LLGO2_RT_EXT _Atomic uint32_t g_m_park_futex;
LLGO2_RT_EXT _Atomic int32_t  g_m_park_waiters;
LLGO2_RT_EXT _Atomic int32_t  g_select_spinners;
LLGO2_RT_EXT llgo2_fast_mutex g_select_mu;
LLGO2_RT_EXT llgo2_fast_mutex g_rq_mu;

#if LLGO2_HAS_OS
LLGO2_RT_EXT llgo2_fast_mutex g_gc_mu;
LLGO2_RT_EXT llgo2_fast_mutex g_sched_mu;
#define GC_LOCK()      do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_gc_mu); } while (0)
#define GC_UNLOCK()    do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_gc_mu); } while (0)
#define SCHED_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_sched_mu); } while (0)
#define SCHED_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_sched_mu); } while (0)
#else
#define GC_LOCK()      ((void)0)
#define GC_UNLOCK()    ((void)0)
#define SCHED_LOCK()   ((void)0)
#define SCHED_UNLOCK() ((void)0)
#endif

// --- Inline Stack / Per-M / Bump Alloc Helpers ---

static inline uintptr_t llgo2_current_stack_top(void) {
#if LLGO2_HAS_WINDOWS
    ULONG_PTR lo = 0, hi = 0;
    GetCurrentThreadStackLimits(&lo, &hi);
    return (uintptr_t)hi;
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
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

static inline void llgo2_m_enter_gc_idle(llgo2_m_state* m) {
    if (!m) return;
    if (atomic_load_explicit(&m->gc_idle, memory_order_relaxed) == 0u) {
        m->idle_gc_frame = __llgo2_tls.gc_frame;
        LLGO2_TSAN_RELEASE(&g_gc_stw_active);
    }
    atomic_fetch_add_explicit(&m->gc_idle, 1u, memory_order_seq_cst);
}

static inline void llgo2_m_exit_gc_idle(llgo2_m_state* m) {
    if (!m) return;
    uint32_t prev = atomic_fetch_sub_explicit(&m->gc_idle, 1u, memory_order_seq_cst);
    if (prev == 1u) {
        if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_seq_cst) != 0u, 0)) {
            llgo2_gc_wait_stw_done();
        }
        LLGO2_TSAN_ACQUIRE(&g_gc_stw_active);
    }
}

static inline llgo2_m_state* llgo2_m_state_claim(void) {
    llgo2_m_states_lock();
    llgo2_m_state* ext = __atomic_load_n(&__llgo2_m_states_extra, __ATOMIC_RELAXED);
    if (!ext) {
        ext = (llgo2_m_state*)calloc(LLGO2_MAX_M_STATES - 1, sizeof(llgo2_m_state));
        if (ext) {
            __atomic_store_n(&__llgo2_m_states_extra, ext, __ATOMIC_RELEASE);
        }
    }
    if (ext) {
        for (int32_t i = 1; i < LLGO2_MAX_M_STATES; i++) {
            llgo2_m_state* slot = &ext[i - 1];
            uint32_t exp = 0;
            if (atomic_compare_exchange_strong_explicit(
                    &slot->in_use, &exp, 1u,
                    memory_order_acq_rel, memory_order_relaxed)) {
                atomic_store_explicit(&slot->in_c_since, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->detached, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->cur_coro, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->parked_fp, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->parked_resume_pc, 0u, memory_order_relaxed);
                atomic_store_explicit(&slot->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
                atomic_store_explicit(&slot->gc_idle, 0u, memory_order_relaxed);
                slot->tls_state = &__llgo2_tls;
                slot->gc_frame_slot = &__llgo2_tls.gc_frame;
                slot->idle_gc_frame = NULL;
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
                slot->eh_catch_slot = (void**)&tls_eh_catch_top;
#else
                slot->eh_catch_slot = &__llgo2_tls.eh_catch_top;
#endif
                slot->gc_stack_hi = llgo2_current_stack_top();
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
                slot->mach_thread = mach_thread_self();
#elif (defined(__linux__) || defined(__FreeBSD__)) && LLGO2_HAS_PTHREAD
                slot->pthread_id = pthread_self();
#elif LLGO2_HAS_WINDOWS
                {
                    HANDLE cur_h = NULL;
                    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                                    &cur_h, THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                    FALSE, 0);
                    slot->win_thread = cur_h;
                }
#endif
                int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_relaxed);
                while (i + 1 > hi && !atomic_compare_exchange_weak_explicit(
                        &g_m_states_hi, &hi, i + 1, memory_order_release, memory_order_relaxed)) {}
                llgo2_m_states_unlock();
                __llgo2_tls_m_state = slot;
                __llgo2_tls.cur_m = slot;
                if (__builtin_expect(atomic_load_explicit(&g_gc_stw_active, memory_order_acquire) != 0u, 0)) {
                    llgo2_gc_wait_stw_done();
                }
                return slot;
            }
        }
    }
    llgo2_m_states_unlock();
    __llgo2_tls_m_state = &__llgo2_m0_state;
    __llgo2_tls.cur_m = &__llgo2_m0_state;
    return &__llgo2_m0_state;
}

static inline void llgo2_m_state_release(llgo2_m_state* m) {
    if (!m || m == &__llgo2_m0_state) return;
    llgo2_m_states_lock();
    atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->cur_coro, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->parked_fp, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->parked_resume_pc, 0u, memory_order_relaxed);
    atomic_store_explicit(&m->wait_reason, LLGO2_WAIT_RUNNING, memory_order_relaxed);
    atomic_store_explicit(&m->gc_idle, 0u, memory_order_relaxed);
    m->tls_state = NULL;
    m->gc_frame_slot = NULL;
    m->idle_gc_frame = NULL;
    m->eh_catch_slot = NULL;
    uint32_t prev_det = atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel);
    if ((prev_det & LLGO2_DETACH_SYSMON) != 0u) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
#if defined(__APPLE__) && LLGO2_HAS_PTHREAD
    mach_port_t mt = m->mach_thread;
    m->mach_thread = MACH_PORT_NULL;
    if (mt != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), mt);
    }
#elif LLGO2_HAS_WINDOWS
    HANDLE wt = m->win_thread;
    m->win_thread = NULL;
    if (wt != NULL) {
        CloseHandle(wt);
    }
#endif
    atomic_store_explicit(&m->in_use, 0u, memory_order_release);
    llgo2_m_states_unlock();
}

static inline void llgo2_record_alloc(size_t n) {
    atomic_fetch_add_explicit(&g_llgo2_total_mallocs, 1u, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, (uint64_t)n, memory_order_relaxed);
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
void* __llgo2_alloc_gc_ext(int64_t size, int64_t ptrdata, const uint8_t* gcdata);
void* __llgo2_alloc_gc_typed(const void* elem_rt, int64_t count);
void* __llgo2_alloc_gc_noscan_raw(int64_t size);
void* __llgo2_alloc_gc_noscan_raw_ex(int64_t size, bool* out_zeroed);
void* __llgo2_alloc_tlab_slow(int64_t size, int64_t ptrdata, uint64_t bitmap);
size_t __llgo2_gc_roundupsize(size_t size);
void* __llgo2_alloc(int64_t size);
void  __llgo2_gc_collect(void);

LLGO2_GC_CC llgo2_tls_state* __llgo2_tls_ptr(void);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push1(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push2(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push3(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push4(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_r1(llgo2_gc_frame* f, uint64_t k_pd, void* base, uint64_t bm);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_kr(llgo2_gc_frame* f, uint64_t kr);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_nz(llgo2_gc_frame* f, uint64_t kr);
LLGO2_GC_CC llgo2_gc_frame** __llgo2_gc_push_nz_r1(llgo2_gc_frame* f, uint64_t k_pd, void* base, uint64_t bm);
LLGO2_GC_CC void  __llgo2_gc_pop(llgo2_gc_frame* f);
LLGO2_GC_CC llgo2_gc_frame* __llgo2_gc_top(void);
LLGO2_GC_CC void  __llgo2_gc_set_top(llgo2_gc_frame* f);
void  __llgo2_yield(void);
void  __llgo2_g_spawn(void* entry_fn, void* arg_ptr);
void  __llgo2_run_init_susp(void);
void* __llgo2_coro_alloc_frame(int64_t size, int64_t ptrdata, uint64_t bitmap, void* resume_fn);
LLGO2_RT_EXT void llgo2_cframe_free(void* frame);
LLGO2_RT_EXT void llgo2_cframe_release_all(llgo2_cframe_chunk* cur);
LLGO2_RT_EXT llgo2_select_state* llgo2_select_state_try_pop_small(void);
LLGO2_RT_EXT llgo2_select_state* llgo2_select_state_alloc(int64_t ncases);
LLGO2_RT_EXT void llgo2_select_state_release(llgo2_select_state* st);
void  __llgo2_coro_init_hdr(void* frame, void* resume_fn);
void  __llgo2_coro_scrub(void* frame, int64_t ptrdata);
void  __llgo2_coro_set_susp_wb(void* frame, int64_t ptrdata);
void  __llgo2_coro_save_frame(void* frame, const void* local_frame, int64_t nbytes, int64_t ptrdata);
void  __llgo2_coro_copy_payload(void* dst, const void* src, int64_t nbytes);
void  __llgo2_coro_nosuspend_enter(void);
void  __llgo2_coro_nosuspend_exit(void);
void* __llgo2_dstack_push_slow(llgo2_tls_state* tls, uint64_t payload_bytes, uint64_t bitmap);
void  __llgo2_dstack_pop_slow(llgo2_tls_state* tls, llgo2_dstack_frame* frame);
void  __llgo2_dstack_unwind_to(llgo2_dstack_frame* target);
LLGO2_RT_EXT void llgo2_dstack_release_all(llgo2_dstack_chunk* cur);
LLGO2_RT_EXT void llgo2_coro_park_on_m_fallback(llgo2_coro* cur, void* ret_out);
void* __llgo2_coro_get_susp(void);
void* __llgo2_coro_take_susp(void);
void  __llgo2_coro_set_susp(void* frame);
void  __llgo2_coro_await_child(void* child, void* ret_buf);
int32_t __llgo2_coro_resume_child(void* child, void* ret_out);
int32_t __llgo2_coro_select_resume(void* child, int64_t* out_chosen, void** case_ptrs, int64_t ncases, uint64_t is_send_mask);
void* __llgo2_eh_dyn_defer_save(void* list);
void  __llgo2_eh_dyn_defer_restore(void* list, void* saved);
void* __llgo2_sleep_park_begin(void);
void  __llgo2_sleep_park_commit(void* coro_ptr);
void  __llgo2_sleep_wake_coro(void* coro_ptr);
void* __llgo2_netpoll_open_ex(uintptr_t fd, int32_t* out_errno);
void  __llgo2_netpoll_wait_canceled(void* ctx, int32_t mode);
void  __llgo2_netpoll_retain(void* ctx);
void  __llgo2_netpoll_release(void* ctx);
void  __llgo2_netpoll_wake_deadline(void* ctx, int32_t mode);
void  __llgo2_gc_register_pool_cleanup(void* fv);
intptr_t __llgo2_netpoll_wait(void* ctx, int32_t mode);
void  __llgo2_rt_exit_main(void);
void  __llgo2_exit_fast(int32_t code);
void  __llgo2_chan_send_blocking(void* chp, void* val_ptr);
void  __llgo2_chan_recv_blocking(void* chp, void* out_val_ptr, bool* out_ok_ptr);
int64_t __llgo2_selectgo(llgo2_select_case* cases, int64_t ncases, bool has_default);
void  __llgo2_coro_select_park_blocking(void);
uint64_t* __llgo2_tls_rand_state(void);
void  __llgo2_entersyscall(void);
void  __llgo2_exitsyscall(void);
void  __llgo2_sched_ensure_bg(void);
void  __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_cgid, uintptr_t out_cpcs[3]);

LLGO2_RT_EXT _Atomic uint8_t g_legacy_select_ever_used;

LLGO2_RT_EXT _Atomic int64_t  __llgo2_pprof_block_rate;
LLGO2_RT_EXT _Atomic int32_t  __llgo2_pprof_mutex_rate;
LLGO2_RT_EXT int64_t (*volatile __llgo2_pprof_backtrace_fn)(uintptr_t* buf, int64_t cap);
LLGO2_RT_EXT void    (*volatile __llgo2_pprof_block_stk_fn)(int64_t cycles, const uintptr_t* stk, int32_t nstk);
LLGO2_RT_EXT void    (*volatile __llgo2_pprof_mutex_stk_fn)(int64_t cycles, const uintptr_t* stk, int32_t nstk);
LLGO2_RT_EXT void* __llgo2_cgo_traceback_fn;
LLGO2_RT_EXT void* __llgo2_cgo_context_fn;
LLGO2_RT_EXT void* __llgo2_cgo_symbolizer_fn;
LLGO2_RT_EXT uintptr_t __llgo2_sigpanic_trampoline_pc;
LLGO2_RT_EXT int64_t __llgo2_nanotime(void);

static inline void llgo2_prof_coro_park(llgo2_coro* c, uint8_t kind) {
    if (!c) return;
    bool enabled = (kind == 2u)
        ? (atomic_load_explicit(&__llgo2_pprof_mutex_rate, memory_order_relaxed) > 0)
        : (atomic_load_explicit(&__llgo2_pprof_block_rate, memory_order_relaxed) > 0);
    if (__builtin_expect(!enabled, 1)) {
        llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_relaxed);
        if (__builtin_expect(p != NULL, 0)) {
            atomic_store_explicit(&p->wait_t0, 0, memory_order_relaxed);
            p->wait_kind = 0;
        }
        return;
    }
    llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_acquire);
    if (__builtin_expect(!p, 0)) {
        p = (llgo2_coro_prof*)calloc(1, sizeof(llgo2_coro_prof));
        if (!p) return;
        atomic_store_explicit(&c->prof, p, memory_order_release);
    }
    int64_t (*bt)(uintptr_t*, int64_t) = __llgo2_pprof_backtrace_fn;
    p->nstk = bt ? (int32_t)bt(p->stk, 16) : 0;
    p->wait_kind = kind;
    int64_t now = __llgo2_nanotime();
    if (now == 0) now = 1;
    atomic_store_explicit(&p->wait_t0, now, memory_order_release);
}

static inline void llgo2_prof_coro_wake(llgo2_coro* c) {
    if (!c) return;
    llgo2_coro_prof* p = atomic_load_explicit(&c->prof, memory_order_acquire);
    if (__builtin_expect(!p, 1)) return;
    int64_t t0 = atomic_load_explicit(&p->wait_t0, memory_order_relaxed);
    if (__builtin_expect(t0 == 0, 1)) return;
    t0 = atomic_exchange_explicit(&p->wait_t0, 0, memory_order_acq_rel);
    if (t0 == 0) return;
    uint8_t kind = p->wait_kind;
    p->wait_kind = 0;
    int64_t dt = __llgo2_nanotime() - t0;
    if (dt < 1) dt = 1;
    if (kind == 2u) {
        void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_mutex_stk_fn;
        if (fn) fn(dt, p->stk, p->nstk);
    } else if (kind == 1u) {
        void (*fn)(int64_t, const uintptr_t*, int32_t) = __llgo2_pprof_block_stk_fn;
        if (fn) fn(dt, p->stk, p->nstk);
    }
}
LLGO2_RT_EXT llgo2_coro* __llgo2_cur_g(void);
LLGO2_RT_EXT llgo2_m_state* __llgo2_cur_m(void);
#ifdef LLGO2_RT_SINGLE_TU
LLGO2_RT_EXT void llgo2_goready(llgo2_coro* g);
LLGO2_RT_EXT bool llgo2_goready_nowake(llgo2_coro* g);
LLGO2_RT_EXT void llgo2_gmp_wakep_n(int32_t count);
LLGO2_RT_EXT void llgo2_gmp_init_ext(void);
LLGO2_RT_EXT void llgo2_p_release_for_syscall(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_p_reacquire_from_syscall(llgo2_m_state* m);
LLGO2_RT_EXT void llgo2_gmp_on_set_gomaxprocs(int64_t prev, int64_t n);
#else
LLGO2_RT_WEAK_EXT void llgo2_goready(llgo2_coro* g);
LLGO2_RT_WEAK_EXT bool llgo2_goready_nowake(llgo2_coro* g);
LLGO2_RT_WEAK_EXT void llgo2_gmp_wakep_n(int32_t count);
LLGO2_RT_WEAK_EXT void llgo2_gmp_init_ext(void);
LLGO2_RT_WEAK_EXT void llgo2_p_release_for_syscall(llgo2_m_state* m);
LLGO2_RT_WEAK_EXT void llgo2_p_reacquire_from_syscall(llgo2_m_state* m);
LLGO2_RT_WEAK_EXT void llgo2_gmp_on_set_gomaxprocs(int64_t prev, int64_t n);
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
int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out);
LLGO2_RT_EXT bool llgo2_is_panic_helper_pc(uintptr_t raw_pc);
LLGO2_RT_EXT bool llgo2_is_transparent_wrapper_pc(void* pc);
LLGO2_RT_EXT bool llgo2_is_coro_sync_trampoline(void* child_ret_pc, void* parent_ret_pc);
#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH
LLGO2_RT_EXT void* llgo2_sjlj_panic_head(void);
LLGO2_RT_EXT bool llgo2_sjlj_panic_snap_match(void** cursor, uintptr_t next_fp, const uintptr_t** out_pcs, const uintptr_t** out_fps, int64_t* out_len, bool* out_inlined, uintptr_t* out_dfp);
#endif
void  __llgo2_coro_pool_lock(void);
void  __llgo2_coro_pool_unlock(void);
int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out);
int32_t __llgo2_reflect_add_off(void* ptr);
void* __llgo2_reflect_resolve_off(void* base, int32_t off);
void  __llgo2_rtti_materialize(void);
LLGO2_RT_EXT _Atomic uint8_t g_rtti_lazy_dirty;
static inline void llgo2_ensure_rtti_materialized(void) {
    if (__builtin_expect(atomic_load_explicit(&g_rtti_lazy_dirty, memory_order_acquire) != 0u, 0)) {
        __llgo2_rtti_materialize();
    }
}

#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH
#ifdef LLGO2_RT_SINGLE_TU
LLGO2_RT_EXT int32_t llgo2_sjlj_run_coro_step(llgo2_coro* c, bool is_entry);
LLGO2_RT_EXT void __llgo2_sjlj_panic_gc_mark(void* top, void* wl_ptr, void (*mark_fn)(void*, void*));
#else
LLGO2_RT_WEAK_EXT int32_t llgo2_sjlj_run_coro_step(llgo2_coro* c, bool is_entry);
LLGO2_RT_WEAK_EXT void __llgo2_sjlj_panic_gc_mark(void* top, void* wl_ptr, void (*mark_fn)(void*, void*));
#endif
#endif
LLGO2_RT_EXT void llgo2_panic_abort(void* vtable, void* data);
LLGO2_RT_EXT void llgo2_panic_abort_ex(void* vtable, void* data, const uintptr_t* snap_pcs, int64_t snap_len);
LLGO2_RT_EXT llgo2_coro_defer_slot* g_coro_defers;
LLGO2_RT_EXT size_t                 g_coro_defers_cap;
LLGO2_RT_EXT size_t                 g_coro_defers_len;
LLGO2_RT_EXT size_t                 g_coro_defers_used;
#if LLGO2_HAS_OS
LLGO2_RT_EXT llgo2_fast_mutex       g_coro_defers_mu;
#define CORO_DEFERS_LOCK()   do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_lock(&g_coro_defers_mu); } while (0)
#define CORO_DEFERS_UNLOCK() do { if (__builtin_expect(g_multi_core, 0)) llgo2_fast_unlock(&g_coro_defers_mu); } while (0)
#else
#define CORO_DEFERS_LOCK()   ((void)0)
#define CORO_DEFERS_UNLOCK() ((void)0)
#endif
LLGO2_RT_EXT void coro_defers_grow_locked(void);
LLGO2_RT_EXT llgo2_coro_defer_slot* llgo2_coro_defer_find_locked(void* coro_frame);
LLGO2_RT_EXT llgo2_coro_defer_slot* llgo2_coro_defer_get_or_insert_locked(void* coro_frame);
LLGO2_RT_EXT void llgo2_coro_defer_tombstone_locked(llgo2_coro_defer_slot* slot);
LLGO2_RT_EXT void  llgo2_dyn_defer_push_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, llgo2_defer_entry* inline_buf, void* fv);
LLGO2_RT_EXT void* llgo2_dyn_defer_pop_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, llgo2_defer_entry* inline_buf);
LLGO2_RT_EXT void* llgo2_dyn_defer_save_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, llgo2_defer_entry* inline_buf);
LLGO2_RT_EXT void  llgo2_dyn_defer_restore_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap, void* saved);
LLGO2_RT_EXT void  llgo2_dyn_defer_clear_impl(llgo2_defer_entry** p_defers, int64_t* p_len, int64_t* p_cap);
LLGO2_RT_EXT void llgo2_capture_panic_snap_raw(bool check_fault_tramp, uintptr_t** out_pcs, uintptr_t** out_fps, int64_t* out_len);
LLGO2_RT_EXT bool llgo2_clone_panic_snap(const uintptr_t* src_pcs, const uintptr_t* src_fps, int64_t len, uintptr_t** out_pcs, uintptr_t** out_fps, int64_t* out_len);
LLGO2_RT_EXT bool llgo2_fp_is_direct_defer(void* caller_fp, void* self_pc, void* defer_fp, void* drain_fp);
LLGO2_RT_EXT void llgo2_goexit_main_deadlock(void) __attribute__((noreturn));
LLGO2_RT_EXT void panic_throw_cstr(const char* msg);
LLGO2_RT_EXT void panic_throw_c_runtime_error(const char* msg);
LLGO2_RT_EXT void panic_throw_runtime_error(const char* msg);
LLGO2_RT_EXT void llgo2_format_go_float(double v, char* out, size_t out_sz, bool force_sign);
LLGO2_RT_EXT void coro_wake(llgo2_coro* c);
LLGO2_RT_EXT int64_t llgo2_walk_fp_pairs(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi, uintptr_t* pcs, uintptr_t* fps, int64_t cap);
LLGO2_RT_EXT int64_t llgo2_walk_fp_spliced(uintptr_t fp, uintptr_t stack_lo, uintptr_t stack_hi, uintptr_t* buf, int64_t cap);
LLGO2_RT_EXT void llgo2_pcln_ensure_init(void);
LLGO2_RT_EXT int  llgo2_pcln_classify_pc(uintptr_t raw_pc);
LLGO2_RT_EXT const char* llgo2_ext_pcln_lookup_name(uintptr_t pc, uintptr_t* entry_out);
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
LLGO2_RT_EXT void llgo2_eh_throw_fault(void* vtable, void* data);
#endif
#if defined(_WIN32) && defined(__x86_64__)
LLGO2_RT_EXT int64_t llgo2_win64_walk_frames(uintptr_t* pcs, uintptr_t* fps, int64_t cap);
#if defined(__clang__)
LLGO2_RT_EXT __attribute__((not_tail_called)) int64_t llgo2_win64_walk_spliced(uintptr_t* buf, int64_t cap, int64_t skip_top);
#else
LLGO2_RT_EXT int64_t llgo2_win64_walk_spliced(uintptr_t* buf, int64_t cap, int64_t skip_top);
#endif
#endif
#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
LLGO2_RT_EXT const char* llgo2_pe_symtab_lookup(uintptr_t pc, uintptr_t* entry_out);
#endif
#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
extern const char __ehdr_start[] __attribute__((weak, visibility("hidden")));
#endif

// --- Shared Inline Queue / Synctest / Select Helpers ---

static inline void sudog_push(llgo2_sudog** head, llgo2_sudog** tail, llgo2_sudog* sg) {
    sg->next = NULL;
    sg->prev = *tail;
    sg->in_queue = 1;
    if (*tail) {
        (*tail)->next = sg;
        *tail = sg;
    } else {
        *tail = sg;
        __atomic_store_n(head, sg, __ATOMIC_RELEASE);
    }
}

static inline void sudog_unlink(llgo2_sudog** head, llgo2_sudog** tail, llgo2_sudog* sg) {
    if (!sg->in_queue) return;
    if (sg->prev) {
        sg->prev->next = sg->next;
    } else if (*head == sg) {
        __atomic_store_n(head, sg->next, __ATOMIC_RELEASE);
    }
    if (sg->next) {
        sg->next->prev = sg->prev;
    } else if (*tail == sg) {
        *tail = sg->prev;
    }
    sg->prev = NULL;
    sg->next = NULL;
    sg->in_queue = 0;
}

static inline llgo2_sudog* sudog_pop_valid(llgo2_sudog** head, llgo2_sudog** tail) {
    while (*head != NULL) {
        llgo2_sudog* sg = *head;
        llgo2_sudog* nxt = sg->next;
        __atomic_store_n(head, nxt, __ATOMIC_RELEASE);
        if (nxt) {
            nxt->prev = NULL;
        } else {
            *tail = NULL;
        }
        sg->prev = NULL;
        sg->next = NULL;
        sg->in_queue = 0;
        if (sg->select_done != NULL) {
            uint32_t expected = 0u;
            if (!atomic_compare_exchange_strong_explicit(
                    sg->select_done, &expected, 1u,
                    memory_order_acq_rel, memory_order_acquire)) {
                // Another channel already won this select; skip stale waiter.
                continue;
            }
        }
        return sg;
    }
    return NULL;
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
    if (!c || !c->select_nodes) return;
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

LLGO2_RT_EXT void llgo2_select_wake_ch_slow(llgo2_chan* ch);
LLGO2_RT_EXT void llgo2_select_wake_ch_senders_slow(llgo2_chan* ch);

static inline void select_wake_ch_if_needed(llgo2_chan* ch) {
    if (__builtin_expect(atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) == 0u, 1)) {
        return;
    }
    llgo2_select_wake_ch_slow(ch);
}

static inline void select_wake_ch_senders_if_needed(llgo2_chan* ch) {
    if (__builtin_expect(atomic_load_explicit(&g_legacy_select_ever_used, memory_order_relaxed) == 0u, 1)) {
        return;
    }
    llgo2_select_wake_ch_senders_slow(ch);
}

static inline void select_record_watch(llgo2_coro* c, llgo2_chan* ch, uint8_t is_send) {
    if (!c || !ch || c->select_overflow) return;
    if (!c->select_nodes) {
        c->select_nodes = (llgo2_select_node*)calloc(LLGO2_SELECT_MAX_WATCH, sizeof(llgo2_select_node));
        if (!c->select_nodes) { c->select_overflow = 1; return; }
    }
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
#if defined(LLGO2_RT_SINGLE_TU) || defined(_WIN32)
extern bool __llgo2_pcln_contains_pc(uintptr_t raw_pc);
extern bool __llgo2_pcln_has_entries(void);
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr(void** slot, void* new_val);
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr_tls(void* tls_raw, void** slot, void* new_val);
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_range(void* base, int64_t bytes);
#else
extern bool __llgo2_pcln_contains_pc(uintptr_t raw_pc) __attribute__((weak));
extern bool __llgo2_pcln_has_entries(void) __attribute__((weak));
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr(void** slot, void* new_val) __attribute__((weak));
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_ptr_tls(void* tls_raw, void** slot, void* new_val) __attribute__((weak));
LLGO2_GC_MOST_CC extern void __llgo2_gc_wb_range(void* base, int64_t bytes) __attribute__((weak));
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
