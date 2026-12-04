#ifndef LLGO2_RT_CORE_H
#define LLGO2_RT_CORE_H

#include <inttypes.h>
#include <stdatomic.h>
#include <stdbool.h>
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
#endif
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
extern char** environ;
#define LLGO2_TLS _Thread_local
#else
#define LLGO2_HAS_PTHREAD 0
#define LLGO2_TLS
#endif

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Atomic int64_t __llgo2_cwrap_count = 0;
_Atomic int64_t __llgo2_in_c_count = 0;
_Atomic int64_t __llgo2_sysmon_tick_count = 0;
static int64_t  g_gomaxprocs = 1;

void __llgo2_rt_init(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
#if LLGO2_HAS_PTHREAD
    const char* env = getenv("LLGO2_GOMAXPROCS");
    if (env && env[0]) {
        int64_t n = strtoll(env, NULL, 10);
        if (n >= 1 && n <= 64) {
            g_gomaxprocs = n;
        }
    }
#endif
}

void __llgo2_yield(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
}

void __llgo2_enter_c(void) {
    atomic_fetch_add_explicit(&__llgo2_cwrap_count, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&__llgo2_in_c_count, 1, memory_order_relaxed);
}

void __llgo2_exit_c(void) {
    atomic_fetch_sub_explicit(&__llgo2_in_c_count, 1, memory_order_relaxed);
}

int64_t __llgo2_cwrap_get(void) {
    return atomic_load_explicit(&__llgo2_cwrap_count, memory_order_relaxed);
}

int64_t __llgo2_set_gomaxprocs(int64_t n) {
    int64_t prev = g_gomaxprocs;
    if (n >= 1 && n <= 64) {
        g_gomaxprocs = n;
    }
    return prev;
}

int64_t __llgo2_sysmon_ticks(void) {
    return atomic_load_explicit(&__llgo2_sysmon_tick_count, memory_order_relaxed);
}

int64_t __llgo2_time_ns(void) {
#if LLGO2_HAS_PTHREAD
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#else
    return 0;
#endif
}

// Coroutine-friendly non-blocking mutex, WaitGroup, and atomic primitives.
bool __llgo2_mutex_trylock(int64_t* state) {
    int64_t expected = 0;
    return atomic_compare_exchange_strong((_Atomic int64_t*)state, &expected, 1);
}

void __llgo2_mutex_unlock(int64_t* state) {
    atomic_store((_Atomic int64_t*)state, 0);
}

void __llgo2_wg_add(int64_t* state, int64_t delta) {
    atomic_fetch_add((_Atomic int64_t*)state, delta);
}

bool __llgo2_wg_is_zero(int64_t* state) {
    return atomic_load((_Atomic int64_t*)state) <= 0;
}

int64_t __llgo2_atomic_add64(int64_t* p, int64_t delta) {
    return atomic_fetch_add((_Atomic int64_t*)p, delta) + delta;
}

int64_t __llgo2_atomic_load64(int64_t* p) {
    return atomic_load((_Atomic int64_t*)p);
}

// Forward declarations for M4 Precise GoGC allocator.
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap);

// Zero-initialized heap allocation (delegates to M4 exact GoGC allocator).
void* __llgo2_alloc(int64_t size) {
    return __llgo2_alloc_gc(size, 0, 0);
}

// Per-thread 64 KiB bump-pointer slab for small immutable strings & slice
// backing buffers (<= 512 B): 2-instruction fast path with zero lock and zero
// per-object malloc/calloc overhead.
#define LLGO2_TLS_SLAB_SIZE (64 * 1024)
static LLGO2_TLS uint8_t* tls_bump_cur = NULL;
static LLGO2_TLS uint8_t* tls_bump_end = NULL;

static inline void* llgo2_tls_bump_alloc(size_t n) {
    if (n <= 512) {
        size_t aligned = (n + 7u) & ~7u;
        if (aligned == 0) aligned = 8;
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

typedef struct {
    const char* data;
    int64_t     len;
} llgo2_string;


#endif // LLGO2_RT_CORE_H
