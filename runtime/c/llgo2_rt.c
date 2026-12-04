#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>

// Cooperative preemption flag polled at loop headers / strip-mined chunk boundaries.
_Atomic int32_t __llgo2_preempt_flag = 0;

// Diagnostic counter tracking default-safe enterC/exitC transitions.
_Atomic int64_t __llgo2_cwrap_count = 0;

void __llgo2_rt_init(void) {
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
}

void __llgo2_yield(void) {
    // M1 single-threaded stub; M4 wires this into the M:N stackless coroutine scheduler.
    atomic_store_explicit(&__llgo2_preempt_flag, 0, memory_order_relaxed);
}

void __llgo2_enter_c(void) {
    atomic_fetch_add_explicit(&__llgo2_cwrap_count, 1, memory_order_relaxed);
}

void __llgo2_exit_c(void) {
    // M4 restores M state / reacquires P if sysmon handed P off during blocking C call.
}

void __llgo2_println_int(int64_t v) {
    fprintf(stderr, "%" PRId64, v);
}

void __llgo2_println_uint(uint64_t v) {
    fprintf(stderr, "%" PRIu64, v);
}

void __llgo2_println_bool(bool v) {
    fputs(v ? "true" : "false", stderr);
}

void __llgo2_println_float(double v) {
    fprintf(stderr, "%g", v);
}

void __llgo2_println_str(const char* data, int64_t len) {
    if (data && len > 0) {
        fwrite(data, 1, (size_t)len, stderr);
    }
}

void __llgo2_println_space(void) {
    fputc(' ', stderr);
}

void __llgo2_println_nl(void) {
    fputc('\n', stderr);
}
