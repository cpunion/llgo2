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
#include <mach-o/dyld.h>
#include <sys/sysctl.h>
// Private Darwin kernel futex (used by libc++, libdispatch, Go runtime, Rust parking_lot).
extern int __ulock_wait(uint32_t operation, void* addr, uint64_t value, uint32_t timeout);
extern int __ulock_wake(uint32_t operation, void* addr, uint64_t wake_value);
#define LLGO2_UL_COMPARE_AND_WAIT 1u
#define LLGO2_ULF_WAKE_ALL        0x00000100u
#define LLGO2_ULF_NO_ERRNO        0x01000000u
#elif defined(__linux__)
#include <linux/futex.h>
#include <sys/syscall.h>
#endif
extern char** environ;
#define LLGO2_TLS _Thread_local
#else
#define LLGO2_HAS_PTHREAD 0
#define LLGO2_TLS
#endif

// ADR-08 Option 2: Uniform 1-word *funcval calling convention helpers.
// Native targets pass *funcval in LLVM swiftself (X20 on arm64, R13 on amd64);
// Wasm passes *funcval as plain leading parameter 0.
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

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Atomic int64_t __llgo2_cwrap_count = 0;
_Atomic int64_t __llgo2_in_c_count = 0;
_Atomic int64_t __llgo2_sysmon_tick_count = 0;
static _Atomic int64_t g_detached_m_count = 0;
static _Atomic int64_t g_gc_parked_threads = 0;
static _Atomic uint32_t g_gc_active_atomic = 0;
static int64_t  g_gomaxprocs = 1;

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

// ADR-09: Per-M 64B-aligned C-call state table for ~1ns inline TLS enter/exit
// and lazy sysmon Detach-M (zero atomic RMW, zero global cache-line bounces).
#define LLGO2_MAX_M_STATES 320
typedef struct __attribute__((aligned(64))) llgo2_m_state {
    _Atomic uint64_t  in_c_since;   // 0 = in Go, 1 = entered C, >=2 = sysmon timestamp
    _Atomic uint32_t  detached;     // 0 = normal, 1 = detached by sysmon -> exitsyscall_slow
    _Atomic uint32_t  in_use;       // 0 = free, 1 = owned by OS thread
    _Atomic uintptr_t gc_parked_sp; // Non-zero while parked in __llgo2_coro_run_sync
    uintptr_t         gc_stack_hi;  // High address (top) of this OS thread's C stack
} llgo2_m_state;

llgo2_m_state __llgo2_m_states[LLGO2_MAX_M_STATES];
static _Atomic int32_t g_m_states_hi = 1;
LLGO2_TLS llgo2_m_state* __llgo2_tls_m_state = &__llgo2_m_states[0];

static inline llgo2_m_state* llgo2_m_state_claim(void) {
    for (int32_t i = 1; i < LLGO2_MAX_M_STATES; i++) {
        uint32_t exp = 0;
        if (atomic_compare_exchange_strong_explicit(
                &__llgo2_m_states[i].in_use, &exp, 1u,
                memory_order_acq_rel, memory_order_relaxed)) {
            atomic_store_explicit(&__llgo2_m_states[i].in_c_since, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].detached, 0u, memory_order_relaxed);
            atomic_store_explicit(&__llgo2_m_states[i].gc_parked_sp, 0u, memory_order_relaxed);
            __llgo2_m_states[i].gc_stack_hi = 0;
            int32_t hi = atomic_load_explicit(&g_m_states_hi, memory_order_relaxed);
            while (i + 1 > hi && !atomic_compare_exchange_weak_explicit(
                    &g_m_states_hi, &hi, i + 1, memory_order_release, memory_order_relaxed)) {}
            __llgo2_tls_m_state = &__llgo2_m_states[i];
            return &__llgo2_m_states[i];
        }
    }
    __llgo2_tls_m_state = &__llgo2_m_states[0];
    return &__llgo2_m_states[0];
}

static inline void llgo2_m_state_release(llgo2_m_state* m) {
    if (!m || m == &__llgo2_m_states[0]) return;
    atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
    if (atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel) != 0) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
    atomic_store_explicit(&m->in_use, 0u, memory_order_release);
}

void __llgo2_exitsyscall_slow(void* raw_m) {
    llgo2_m_state* m = (llgo2_m_state*)raw_m;
    if (!m) return;
    if (atomic_exchange_explicit(&m->detached, 0u, memory_order_acq_rel) != 0) {
        atomic_fetch_sub_explicit(&g_detached_m_count, 1, memory_order_relaxed);
    }
}

void __llgo2_rt_init(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].in_c_since, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].detached, 0u, memory_order_relaxed);
    atomic_store_explicit(&__llgo2_m_states[0].in_use, 1u, memory_order_relaxed);
    __llgo2_tls_m_state = &__llgo2_m_states[0];
#if LLGO2_HAS_PTHREAD
    const char* env = getenv("GOMAXPROCS");
    if (!env || !env[0]) {
        env = getenv("LLGO2_GOMAXPROCS");
    }
    if (env && env[0]) {
        int64_t n = strtoll(env, NULL, 10);
        if (n >= 1 && n <= 64) {
            g_gomaxprocs = n;
        }
    }
#endif
}

int64_t __llgo2_num_cpu(void) {
#if LLGO2_HAS_PTHREAD
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n >= 1 ? (int64_t)n : 1;
#else
    return 1;
#endif
}

// --- Lightweight 4-byte OS Futex & Atomic Spin-Futex Lock ---
static inline void llgo2_cpu_pause(void) {
#if defined(__aarch64__) || defined(__arm64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#endif
}

// Spill callee-saved general-purpose registers onto the C stack for conservative
// GC root scanning without pulling in libc setjmp/longjmp symbols on DWARF-EH targets.
static inline void llgo2_spill_callee_saved_regs(volatile uintptr_t out[16]) {
#if defined(__aarch64__) || defined(__arm64__)
    register uintptr_t r19 __asm__("x19");
    register uintptr_t r20 __asm__("x20");
    register uintptr_t r21 __asm__("x21");
    register uintptr_t r22 __asm__("x22");
    register uintptr_t r23 __asm__("x23");
    register uintptr_t r24 __asm__("x24");
    register uintptr_t r25 __asm__("x25");
    register uintptr_t r26 __asm__("x26");
    register uintptr_t r27 __asm__("x27");
    register uintptr_t r28 __asm__("x28");
    register uintptr_t r29 __asm__("x29");
    out[0] = r19; out[1] = r20; out[2] = r21; out[3] = r22;
    out[4] = r23; out[5] = r24; out[6] = r25; out[7] = r26;
    out[8] = r27; out[9] = r28; out[10] = r29;
    __asm__ volatile("" : : "r"(out) : "memory");
#elif defined(__x86_64__)
    uintptr_t rbx, rbp, r12, r13, r14, r15;
    __asm__ volatile(
        "movq %%rbx, %0\n\t"
        "movq %%rbp, %1\n\t"
        "movq %%r12, %2\n\t"
        "movq %%r13, %3\n\t"
        "movq %%r14, %4\n\t"
        "movq %%r15, %5\n\t"
        : "=r"(rbx), "=r"(rbp), "=r"(r12), "=r"(r13), "=r"(r14), "=r"(r15)
        :
        : "memory");
    out[0] = rbx; out[1] = rbp; out[2] = r12;
    out[3] = r13; out[4] = r14; out[5] = r15;
    __asm__ volatile("" : : "r"(out) : "memory");
#else
    (void)out;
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

// Wait on futex up to timeout_ns nanoseconds (0 = infinite).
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

// 4-byte futex mutex: 0 = unlocked, 1 = locked (uncontended), 2 = locked with waiters.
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

// __llgo2_yield is defined in rt_coro_chan.c so it can also clear select watch state.

void __llgo2_enter_c(void) {
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 1u, memory_order_relaxed);
    }
}

void __llgo2_exit_c(void) {
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (__builtin_expect(m != NULL, 1)) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_relaxed);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            __llgo2_exitsyscall_slow(m);
        }
    }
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

// Forward declarations for M4 Precise GoGC allocator and zero-size base address.
extern uint8_t __llgo2_zerobase;
#define g_llgo2_zerobase __llgo2_zerobase
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap);

// Zero-initialized heap allocation (delegates to M4 exact GoGC allocator).
void* __llgo2_alloc(int64_t size) {
    return __llgo2_alloc_gc(size, 0, 0);
}

// Per-thread 64 KiB bump-pointer slab for small immutable strings & slice
// backing buffers (<= 512 B): 2-instruction fast path with zero lock and zero
// per-object malloc/calloc overhead.
static _Atomic uint64_t g_llgo2_total_mallocs = 0;
static _Atomic uint64_t g_llgo2_total_alloc_bytes = 0;

static inline void llgo2_record_alloc(size_t n) {
    atomic_fetch_add_explicit(&g_llgo2_total_mallocs, 1u, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_llgo2_total_alloc_bytes, (uint64_t)n, memory_order_relaxed);
}

#define LLGO2_TLS_SLAB_SIZE (64 * 1024)
static LLGO2_TLS uint8_t* tls_bump_cur = NULL;
static LLGO2_TLS uint8_t* tls_bump_end = NULL;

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

typedef struct {
    const char* data;
    int64_t     len;
} llgo2_string;


#endif // LLGO2_RT_CORE_H
