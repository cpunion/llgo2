// ============================================================================
// Weak Freestanding C Standard Library Shims (WASI / Embedded C-FFI Support)
// Marked __attribute__((weak)) so any real libc (wasi-libc / newlib) overrides
// them seamlessly, and --gc-sections strips them completely when unused (0 B).
// ============================================================================
#if !(defined(__wasm__) && defined(LLGO2_EMSCRIPTEN) && LLGO2_EMSCRIPTEN)

typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
    int    to_console;
} llgo2_fmt_sink;

static void fmt_sink_putc(llgo2_fmt_sink* s, char ch) {
    if (s->to_console) {
        rt_console_write(&ch, 1u);
        s->len++;
        return;
    }
    if (s->buf && s->cap > 0u && s->len + 1u < s->cap) {
        s->buf[s->len] = ch;
    }
    s->len++;
}

static void fmt_sink_write(llgo2_fmt_sink* s, const char* p, size_t n) {
    if (s->to_console) {
        if (n > 0u) rt_console_write(p, (uint32_t)n);
        s->len += n;
        return;
    }
    for (size_t i = 0; i < n; i++) {
        fmt_sink_putc(s, p[i]);
    }
}

static void fmt_sink_uint(llgo2_fmt_sink* s, uint64_t v, unsigned base, int upper, int width, char pad) {
    char tmp[32];
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    int n = 0;
    if (v == 0u) {
        tmp[n++] = '0';
    } else {
        while (v > 0u && n < (int)sizeof(tmp)) {
            tmp[n++] = digits[v % base];
            v /= base;
        }
    }
    for (int i = n; i < width; i++) fmt_sink_putc(s, pad);
    for (int i = n - 1; i >= 0; i--) fmt_sink_putc(s, tmp[i]);
}

static int llgo2_vformat_sink(llgo2_fmt_sink* s, const char* fmt, va_list ap) {
    if (!fmt) return 0;
    for (const char* p = fmt; *p; p++) {
        if (*p != '%') {
            fmt_sink_putc(s, *p);
            continue;
        }
        p++;
        if (*p == '\0') break;
        if (*p == '%') {
            fmt_sink_putc(s, '%');
            continue;
        }
        char pad = ' ';
        int width = 0;
        if (*p == '0') { pad = '0'; p++; }
        while (*p >= '0' && *p <= '9') {
            width = width * 10 + (*p - '0');
            p++;
        }
        if (*p == '.') {
            p++;
            while (*p >= '0' && *p <= '9') p++;
        }
        int len_mod = 0; // 1 = l, 2 = ll, 3 = z
        if (*p == 'l') {
            len_mod = 1; p++;
            if (*p == 'l') { len_mod = 2; p++; }
        } else if (*p == 'z') {
            len_mod = 3; p++;
        } else if (*p == 'h') {
            p++;
            if (*p == 'h') p++;
        }
        switch (*p) {
        case 'd':
        case 'i': {
            int64_t val = 0;
            if (len_mod == 2) val = (int64_t)va_arg(ap, long long);
            else if (len_mod == 1) val = (int64_t)va_arg(ap, long);
            else if (len_mod == 3) val = (int64_t)va_arg(ap, ptrdiff_t);
            else val = (int64_t)va_arg(ap, int);
            uint64_t uv = 0;
            if (val < 0) {
                fmt_sink_putc(s, '-');
                uv = (uint64_t)(-(val + 1)) + 1ULL;
                if (width > 0) width--;
            } else {
                uv = (uint64_t)val;
            }
            fmt_sink_uint(s, uv, 10u, 0, width, pad);
            break;
        }
        case 'u':
        case 'x':
        case 'X':
        case 'o': {
            uint64_t uv = 0;
            if (len_mod == 2) uv = (uint64_t)va_arg(ap, unsigned long long);
            else if (len_mod == 1) uv = (uint64_t)va_arg(ap, unsigned long);
            else if (len_mod == 3) uv = (uint64_t)va_arg(ap, size_t);
            else uv = (uint64_t)va_arg(ap, unsigned int);
            unsigned base = (*p == 'o') ? 8u : ((*p == 'u') ? 10u : 16u);
            fmt_sink_uint(s, uv, base, (*p == 'X'), width, pad);
            break;
        }
        case 'p': {
            uintptr_t pv = (uintptr_t)va_arg(ap, void*);
            fmt_sink_write(s, "0x", 2u);
            fmt_sink_uint(s, (uint64_t)pv, 16u, 0, 0, '0');
            break;
        }
        case 's': {
            const char* str = va_arg(ap, const char*);
            if (!str) str = "(null)";
            size_t n = 0;
            while (str[n]) n++;
            fmt_sink_write(s, str, n);
            break;
        }
        case 'c': {
            char ch = (char)va_arg(ap, int);
            fmt_sink_putc(s, ch);
            break;
        }
        case 'f':
        case 'g':
        case 'e': {
            double dv = va_arg(ap, double);
            if (dv < 0.0) { fmt_sink_putc(s, '-'); dv = -dv; }
            uint64_t ip = (uint64_t)dv;
            double frac = dv - (double)ip;
            fmt_sink_uint(s, ip, 10u, 0, 0, '0');
            fmt_sink_putc(s, '.');
            uint64_t fp = (uint64_t)(frac * 1000000.0 + 0.5);
            if (fp >= 1000000u) fp = 999999u;
            fmt_sink_uint(s, fp, 10u, 0, 6, '0');
            break;
        }
        default:
            fmt_sink_putc(s, '%');
            fmt_sink_putc(s, *p);
            break;
        }
    }
    if (!s->to_console && s->buf && s->cap > 0u) {
        size_t term = s->len < s->cap ? s->len : (s->cap - 1u);
        s->buf[term] = '\0';
    }
    return (int)s->len;
}

__attribute__((weak)) int vprintf(const char* fmt, va_list ap) {
    llgo2_fmt_sink s = { (char*)0, 0u, 0u, 1 };
    return llgo2_vformat_sink(&s, fmt, ap);
}

__attribute__((weak)) int printf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((weak)) int fprintf(void* stream, const char* fmt, ...) {
    (void)stream;
    va_list ap;
    va_start(ap, fmt);
    int n = vprintf(fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((weak)) int vsnprintf(char* buf, size_t cap, const char* fmt, va_list ap) {
    llgo2_fmt_sink s = { buf, cap, 0u, 0 };
    return llgo2_vformat_sink(&s, fmt, ap);
}

__attribute__((weak)) int snprintf(char* buf, size_t cap, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

__attribute__((weak)) int putchar(int c) {
    char ch = (char)c;
    rt_console_write(&ch, 1u);
    return (unsigned char)ch;
}

__attribute__((weak)) int puts(const char* s) {
    if (!s) s = "(null)";
    size_t n = 0;
    while (s[n]) n++;
    if (n > 0u) rt_console_write(s, (uint32_t)n);
    char nl = '\n';
    rt_console_write(&nl, 1u);
    return (int)(n + 1u);
}

__attribute__((weak)) size_t strlen(const char* s) {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) n++;
    return n;
}

__attribute__((weak)) int strcmp(const char* a, const char* b) {
    while (*a && (*a == *b)) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__attribute__((weak)) int strncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    return 0;
}

__attribute__((weak)) void* malloc(size_t size) {
    if (size == 0u) size = 1u;
    return __llgo2_alloc((int64_t)size);
}

__attribute__((weak)) void* calloc(size_t nmemb, size_t size) {
    size_t total = nmemb * size;
    if (total == 0u) total = 1u;
    return __llgo2_alloc((int64_t)total);
}

__attribute__((weak)) void* realloc(void* ptr, size_t size) {
    if (!ptr) return malloc(size);
    if (size == 0u) return (void*)0;
    void* nptr = __llgo2_alloc((int64_t)size);
    if (nptr) mem_copy(nptr, ptr, size);
    return nptr;
}

__attribute__((weak)) void free(void* ptr) {
    (void)ptr;
}

__attribute__((weak)) void exit(int status) {
#if (defined(__wasm__) && defined(LLGO2_WASI) && LLGO2_WASI) || (defined(__wasm__) && defined(LLGO2_GOJS) && LLGO2_GOJS)
    __llgo2_exit((int32_t)status);
#else
    (void)status;
#endif
    for (;;) {
        __builtin_trap();
    }
}

#endif // !LLGO2_EMSCRIPTEN
