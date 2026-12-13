// ============================================================================
// Freestanding Console Output (__llgo2_println_*) + WASI / Embedded Startup
// ============================================================================

#if defined(__wasm__) && defined(LLGO2_WASI) && LLGO2_WASI
typedef struct { const uint8_t* buf; uint32_t len; } wasi_ciovec_t;
typedef struct { uint8_t* buf; uint32_t len; } wasi_iovec_t;
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_write")))
extern uint32_t __wasi_fd_write(uint32_t fd, const wasi_ciovec_t* iovs, uint32_t iovs_len, uint32_t* nwritten);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_read")))
extern uint32_t __wasi_fd_read(uint32_t fd, const wasi_iovec_t* iovs, uint32_t iovs_len, uint32_t* nread);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("fd_close")))
extern uint32_t __wasi_fd_close(uint32_t fd);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("path_open")))
extern uint32_t __wasi_path_open(uint32_t dirfd, uint32_t dirflags, const char* path, uint32_t path_len,
                                 uint32_t oflags, uint64_t fs_rights_base, uint64_t fs_rights_inh,
                                 uint32_t fdflags, uint32_t* opened_fd);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("clock_time_get")))
extern uint32_t __wasi_clock_time_get(uint32_t clock_id, uint64_t precision, uint64_t* time_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("args_sizes_get")))
extern uint32_t __wasi_args_sizes_get(uint32_t* argc_out, uint32_t* argv_buf_size_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("args_get")))
extern uint32_t __wasi_args_get(char** argv_out, char* argv_buf_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("environ_sizes_get")))
extern uint32_t __wasi_environ_sizes_get(uint32_t* count_out, uint32_t* buf_size_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("environ_get")))
extern uint32_t __wasi_environ_get(char** env_out, char* buf_out);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("random_get")))
extern uint32_t __wasi_random_get(void* buf, uint32_t buf_len);
__attribute__((import_module("wasi_snapshot_preview1"), import_name("proc_exit")))
extern void __wasi_proc_exit(uint32_t rval) __attribute__((noreturn));

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    wasi_ciovec_t iov = { (const uint8_t*)p, n };
    uint32_t nw = 0;
    (void)__wasi_fd_write(1u, &iov, 1u, &nw);
}

int64_t __llgo2_nanotime(void) {
    uint64_t t = 0;
    if (__wasi_clock_time_get(1u /* CLOCK_MONOTONIC */, 1ULL, &t) == 0u) return (int64_t)t;
    return 0;
}

int64_t __llgo2_walltime_ns(void) {
    uint64_t t = 0;
    if (__wasi_clock_time_get(0u /* CLOCK_REALTIME */, 1000ULL, &t) == 0u) return (int64_t)t;
    return 0;
}

int32_t __llgo2_wasi_write(int32_t fd, const void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    wasi_ciovec_t iov = { (const uint8_t*)buf, (uint32_t)n };
    uint32_t nw = 0;
    uint32_t rc = __wasi_fd_write((uint32_t)fd, &iov, 1u, &nw);
    return rc == 0u ? (int32_t)nw : -(int32_t)rc;
}

int32_t __llgo2_wasi_read(int32_t fd, void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    wasi_iovec_t iov = { (uint8_t*)buf, (uint32_t)n };
    uint32_t nr = 0;
    uint32_t rc = __wasi_fd_read((uint32_t)fd, &iov, 1u, &nr);
    return rc == 0u ? (int32_t)nr : -(int32_t)rc;
}

int32_t __llgo2_wasi_close(int32_t fd) {
    return (int32_t)__wasi_fd_close((uint32_t)fd);
}

int32_t __llgo2_wasi_open(int32_t dirfd, const char* path, int32_t path_len, uint32_t oflags) {
    if (!path || path_len <= 0) return -1;
    uint32_t fd = 0;
    uint64_t rights = (1ULL << 1) | (1ULL << 2) | (1ULL << 6) | (1ULL << 13); // read|seek|write|path_open
    uint32_t rc = __wasi_path_open((uint32_t)dirfd, 0u, path, (uint32_t)path_len, oflags, rights, rights, 0u, &fd);
    return rc == 0u ? (int32_t)fd : -(int32_t)rc;
}

int32_t __llgo2_random_bytes(void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    return __wasi_random_get(buf, (uint32_t)n) == 0u ? n : -1;
}

int32_t __llgo2_wasi_args_count(void) {
    uint32_t argc = 0, bsz = 0;
    if (__wasi_args_sizes_get(&argc, &bsz) != 0u) return 0;
    return (int32_t)argc;
}

int32_t __llgo2_wasi_arg_at(int32_t idx, char* out, int32_t cap) {
    if (idx < 0 || !out || cap <= 0) return -1;
    uint32_t argc = 0, bsz = 0;
    if (__wasi_args_sizes_get(&argc, &bsz) != 0u || (uint32_t)idx >= argc) return -1;
    char** argv = (char**)__llgo2_alloc_gc((int64_t)((argc + 1u) * sizeof(char*)), 0, 0);
    char* abuf = (char*)__llgo2_alloc_gc((int64_t)(bsz + 1u), 0, 0);
    if (__wasi_args_get(argv, abuf) != 0u) return -1;
    const char* s = argv[idx];
    int32_t len = 0;
    while (s && s[len] && len < cap) {
        out[len] = s[len];
        len++;
    }
    return len;
}

int32_t __llgo2_wasi_getenv(const char* key, int32_t klen, char* out, int32_t cap) {
    if (!key || klen <= 0 || !out || cap <= 0) return -1;
    uint32_t cnt = 0, bsz = 0;
    if (__wasi_environ_sizes_get(&cnt, &bsz) != 0u || cnt == 0u) return -1;
    char** envp = (char**)__llgo2_alloc_gc((int64_t)((cnt + 1u) * sizeof(char*)), 0, 0);
    char* ebuf = (char*)__llgo2_alloc_gc((int64_t)(bsz + 1u), 0, 0);
    if (__wasi_environ_get(envp, ebuf) != 0u) return -1;
    for (uint32_t i = 0; i < cnt; i++) {
        const char* kv = envp[i];
        if (!kv) continue;
        int32_t j = 0;
        while (j < klen && kv[j] == key[j]) j++;
        if (j == klen && kv[j] == '=') {
            const char* val = kv + klen + 1;
            int32_t n = 0;
            while (val[n] && n < cap) {
                out[n] = val[n];
                n++;
            }
            return n;
        }
    }
    return -1;
}

void __llgo2_exit(int32_t code) {
    __wasi_proc_exit((uint32_t)code);
}

extern void __wasm_call_ctors(void);
extern int main(int argc, char** argv) __attribute__((weak));
__attribute__((weak, export_name("_start")))
void _start(void) {
    volatile uintptr_t top_anchor = 0;
    g_rt_stack_top = (uintptr_t)&top_anchor;
    __wasm_call_ctors();
    if (main) (void)main(0, (char**)0);
}

#elif defined(__wasm__) && defined(LLGO2_GOJS) && LLGO2_GOJS
// Zero-emcc, zero-Binaryen, zero-Asyncify native Go-JS host ABI linked purely by wasm-ld!
__attribute__((import_module("gojs"), import_name("write")))
extern void __gojs_write(const uint8_t* ptr, uint32_t len);
__attribute__((import_module("gojs"), import_name("now_ns")))
extern int64_t __gojs_now_ns(void);
__attribute__((import_module("gojs"), import_name("exit")))
extern void __gojs_exit(int32_t code);
__attribute__((import_module("gojs"), import_name("random")))
extern void __gojs_random(void* buf, uint32_t len);

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    __gojs_write((const uint8_t*)p, n);
}

int64_t __llgo2_nanotime(void) { return __gojs_now_ns(); }
int64_t __llgo2_walltime_ns(void) { return __gojs_now_ns(); }
int32_t __llgo2_random_bytes(void* buf, int32_t n) {
    if (!buf || n <= 0) return 0;
    __gojs_random(buf, (uint32_t)n);
    return n;
}
void __llgo2_exit(int32_t code) {
    __gojs_exit(code);
    __builtin_trap();
}

extern void __wasm_call_ctors(void);
extern int main(int argc, char** argv) __attribute__((weak));
__attribute__((weak, export_name("_start")))
void _start(void) {
    volatile uintptr_t top_anchor = 0;
    g_rt_stack_top = (uintptr_t)&top_anchor;
    __wasm_call_ctors();
    if (main) (void)main(0, (char**)0);
}

#elif defined(__wasm__) && defined(LLGO2_EMSCRIPTEN) && LLGO2_EMSCRIPTEN
extern long write(int fd, const void* buf, size_t count);

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    (void)write(1, p, (size_t)n);
}

#elif defined(__arm__) && defined(__thumb__) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
// Cortex-M4 bare-metal startup + ARM semihosting stdout & clean exit (QEMU mps2-an386 / lm3s6965evb).
extern uint32_t _estack __attribute__((weak));
extern uint32_t _stack_top __attribute__((weak));
extern uint32_t _sidata __attribute__((weak)), _sdata __attribute__((weak)), _edata __attribute__((weak));
extern uint32_t _sbss __attribute__((weak)), _ebss __attribute__((weak));
extern void (*__init_array_start[])(void) __attribute__((weak));
extern void (*__init_array_end[])(void) __attribute__((weak));
extern int main(int argc, char** argv);

static inline int32_t arm_semihost(uint32_t op, void* arg) {
    register uint32_t r0 __asm__("r0") = op;
    register void*    r1 __asm__("r1") = arg;
    __asm__ volatile("bkpt #0xAB" : "+r"(r0) : "r"(r1) : "memory");
    return (int32_t)r0;
}

static void rt_console_write(const char* p, uint32_t n) {
    if (!p || n == 0) return;
    char buf[65];
    while (n > 0) {
        uint32_t k = n > 64u ? 64u : n;
        for (uint32_t i = 0; i < k; i++) buf[i] = p[i];
        buf[k] = 0;
        arm_semihost(0x04u, buf); // SYS_WRITE0
        p += k;
        n -= k;
    }
}

__attribute__((weak)) void Reset_Handler(void) {
    uint32_t* src = &_sidata;
    uint32_t* dst = &_sdata;
    if (src && dst) {
        while (dst < &_edata) *dst++ = *src++;
    }
    if (&_sbss && &_ebss) {
        for (uint32_t* b = &_sbss; b < &_ebss; b++) *b = 0;
    }
    g_rt_stack_top = &_estack ? (uintptr_t)&_estack : (uintptr_t)&_stack_top;
    if (__init_array_start && __init_array_end) {
        for (void (**fn)(void) = __init_array_start; fn < __init_array_end; fn++) {
            if (*fn) (*fn)();
        }
    }
    (void)main(0, (char**)0);
    // ADP_Stopped_ApplicationExit (0x20026) -> QEMU exits with status 0!
    arm_semihost(0x18u, (void*)0x20026u);
    for (;;) __asm__ volatile("wfi");
}

__attribute__((weak)) void Default_Handler(void) {
    arm_semihost(0x18u, (void*)0x20024u);
    for (;;) __asm__ volatile("wfi");
}

__attribute__((section(".isr_vector"), weak, used))
const void* const g_isr_vector[16] = {
    &_estack,
    Reset_Handler,
    Default_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    0, 0, 0, 0,
    Default_Handler, Default_Handler, 0, Default_Handler, Default_Handler
};

#elif defined(__riscv) && (__riscv_xlen == 32) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
// RISC-V RV32 bare-metal startup + QEMU virt 16550 UART + SiFive Test Finisher exit.
extern uint32_t _estack __attribute__((weak));
extern uint32_t _stack_top __attribute__((weak));
extern uint32_t _sbss __attribute__((weak)), _ebss __attribute__((weak));
extern uint32_t __bss_start __attribute__((weak)), _end __attribute__((weak));
extern void (*__init_array_start[])(void) __attribute__((weak));
extern void (*__init_array_end[])(void) __attribute__((weak));
extern int main(int argc, char** argv);

static void rt_console_write(const char* p, uint32_t n) {
    volatile uint8_t* uart = (volatile uint8_t*)0x10000000u;
    for (uint32_t i = 0; i < n; i++) *uart = (uint8_t)p[i];
}

__attribute__((noinline))
void _llgo2_rv32_boot(void) {
    uint32_t* bss_lo = &_sbss ? &_sbss : &__bss_start;
    uint32_t* bss_hi = &_ebss ? &_ebss : &_end;
    if (bss_lo && bss_hi) {
        for (uint32_t* b = bss_lo; b < bss_hi; b++) *b = 0;
    }
    g_rt_stack_top = &_estack ? (uintptr_t)&_estack : (uintptr_t)&_stack_top;
    if (__init_array_start && __init_array_end) {
        for (void (**fn)(void) = __init_array_start; fn < __init_array_end; fn++) {
            if (*fn) (*fn)();
        }
    }
    (void)main(0, (char**)0);
    // QEMU virt SiFive Test Finisher: 0x5555 = clean PASS exit(0).
    *(volatile uint32_t*)0x100000u = 0x5555u;
    for (;;) __asm__ volatile("wfi");
}

__attribute__((section(".text._start"), naked, weak, used))
void _start(void) {
    __asm__ volatile(
        ".option push\n"
        ".option norelax\n"
        ".weak _estack\n"
        ".weak _stack_top\n"
        "la sp, _estack\n"
        "bnez sp, 1f\n"
        "la sp, _stack_top\n"
        "1:\n"
        ".option pop\n"
        "tail _llgo2_rv32_boot\n"
    );
}

#else
static void rt_console_write(const char* p, uint32_t n) { (void)p; (void)n; }
#endif

__attribute__((weak)) void __llgo2_println_str(const char* data, int64_t len) {
    if (data && len > 0) rt_console_write(data, (uint32_t)len);
}
__attribute__((weak)) void __llgo2_println_space(void) { rt_console_write(" ", 1); }
__attribute__((weak)) void __llgo2_println_nl(void) { rt_console_write("\n", 1); }
__attribute__((weak)) void __llgo2_println_bool(bool v) {
    if (v) rt_console_write("true", 4);
    else rt_console_write("false", 5);
}
__attribute__((weak)) void __llgo2_println_uint(uint64_t v) {
    char buf[24];
    int i = 24;
    if (v == 0) { rt_console_write("0", 1); return; }
    while (v > 0) { buf[--i] = (char)('0' + (v % 10u)); v /= 10u; }
    rt_console_write(&buf[i], (uint32_t)(24 - i));
}
__attribute__((weak)) void __llgo2_println_int(int64_t v) {
    if (v < 0) {
        rt_console_write("-", 1);
        __llgo2_println_uint((uint64_t)(-(v + 1)) + 1u);
        return;
    }
    __llgo2_println_uint((uint64_t)v);
}
__attribute__((weak)) void __llgo2_println_ptr(void* p) {
    static const char hex[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0'; buf[1] = 'x';
    uintptr_t v = (uintptr_t)p;
    int pos = 18;
    if (v == 0) { rt_console_write("0x0", 3); return; }
    while (v > 0) { buf[--pos] = hex[v & 0xFu]; v >>= 4; }
    buf[--pos] = 'x'; buf[--pos] = '0';
    rt_console_write(&buf[pos], (uint32_t)(18 - pos));
}
__attribute__((weak)) void __llgo2_println_float(double v) {
    if (v < 0) { rt_console_write("-", 1); v = -v; }
    uint64_t ip = (uint64_t)v;
    __llgo2_println_uint(ip);
    rt_console_write(".", 1);
    uint64_t fp = (uint64_t)((v - (double)ip) * 1000000.0 + 0.5);
    char buf[6];
    for (int i = 5; i >= 0; i--) { buf[i] = (char)('0' + (fp % 10u)); fp /= 10u; }
    rt_console_write(buf, 6);
}
__attribute__((weak)) void __llgo2_println_complex(double re, double im) {
    rt_console_write("(", 1);
    __llgo2_println_float(re);
    if (im >= 0) rt_console_write("+", 1);
    __llgo2_println_float(im);
    rt_console_write("i)", 2);
}
__attribute__((weak)) void __llgo2_println_slice(void* data, int64_t len, int64_t cap) {
    rt_console_write("[", 1); __llgo2_println_int(len);
    rt_console_write("/", 1); __llgo2_println_int(cap);
    rt_console_write("]", 1); __llgo2_println_ptr(data);
}
__attribute__((weak)) void __llgo2_println_iface(void* vtable, void* data) {
    rt_console_write("(", 1); __llgo2_println_ptr(vtable);
    rt_console_write(",", 1); __llgo2_println_ptr(data);
    rt_console_write(")", 1);
}

