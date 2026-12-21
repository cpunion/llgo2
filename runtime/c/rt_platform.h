#ifndef LLGO2_RT_PLATFORM_H
#define LLGO2_RT_PLATFORM_H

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
#if defined(__APPLE__) || defined(__GLIBC__)
#define LLGO2_HAS_EXECINFO 1
#include <execinfo.h>
#else
#define LLGO2_HAS_EXECINFO 0
#endif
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
#if defined(__GLIBC__)
#include <link.h>
#endif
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
#elif defined(__APPLE__) && LLGO2_HAS_PTHREAD
    // On Darwin/XNU, sched_yield() depresses thread priority for a 10ms quantum;
    // match Go's runtime/os_darwin.go (usleep(1)) to yield cleanly without depression.
    struct timespec ts = { 0, 1000L };
    nanosleep(&ts, NULL);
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

static __attribute__((noinline, cold)) void llgo2_fast_lock_slow(llgo2_fast_mutex* m, uint32_t c) {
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

static inline void llgo2_fast_lock(llgo2_fast_mutex* m) {
    uint32_t c = 0;
    if (__builtin_expect(atomic_compare_exchange_strong_explicit(
            &m->state, &c, 1u, memory_order_acquire, memory_order_relaxed), 1)) {
        return;
    }
    llgo2_fast_lock_slow(m, c);
}

static __attribute__((noinline, cold)) void llgo2_fast_unlock_slow(llgo2_fast_mutex* m) {
    atomic_store_explicit(&m->state, 0u, memory_order_release);
    llgo2_futex_wake(&m->state, 1);
}

static inline void llgo2_fast_unlock(llgo2_fast_mutex* m) {
    if (__builtin_expect(atomic_fetch_sub_explicit(&m->state, 1u, memory_order_release) != 1u, 0)) {
        llgo2_fast_unlock_slow(m);
    }
}


#endif // LLGO2_RT_PLATFORM_H
