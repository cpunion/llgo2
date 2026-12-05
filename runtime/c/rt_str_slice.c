// String, UTF-8, println, and slice runtime helpers.

llgo2_string __llgo2_str_concat(const char* a_ptr, int64_t a_len,
                                const char* b_ptr, int64_t b_len) {
    int64_t total = a_len + b_len;
    char* buf = (char*)llgo2_tls_bump_alloc((size_t)(total + 1));
    if (a_len > 0 && a_ptr) {
        memcpy(buf, a_ptr, (size_t)a_len);
    }
    if (b_len > 0 && b_ptr) {
        memcpy(buf + a_len, b_ptr, (size_t)b_len);
    }
    buf[total] = '\0';
    llgo2_string out = { buf, total };
    return out;
}

bool __llgo2_str_eq(const char* a_ptr, int64_t a_len,
                    const char* b_ptr, int64_t b_len) {
    if (a_len != b_len) {
        return false;
    }
    if (a_len == 0) {
        return true;
    }
    return memcmp(a_ptr, b_ptr, (size_t)a_len) == 0;
}

int64_t __llgo2_str_cmp(const char* a_ptr, int64_t a_len,
                        const char* b_ptr, int64_t b_len) {
    int64_t min_len = a_len < b_len ? a_len : b_len;
    if (min_len > 0) {
        int c = memcmp(a_ptr, b_ptr, (size_t)min_len);
        if (c < 0) return -1;
        if (c > 0) return 1;
    }
    if (a_len < b_len) return -1;
    if (a_len > b_len) return 1;
    return 0;
}

// Decodes one UTF-8 rune at byte offset pos; stores rune in *out_rune and returns next byte offset.
int64_t __llgo2_utf8_next(const char* s, int64_t len, int64_t pos, int32_t* out_rune) {
    if (!s || pos < 0 || pos >= len) {
        if (out_rune) *out_rune = 0xFFFD;
        return len;
    }
    uint8_t b0 = (uint8_t)s[pos];
    if (b0 < 0x80) {
        if (out_rune) *out_rune = (int32_t)b0;
        return pos + 1;
    }
    if ((b0 & 0xE0) == 0xC0 && pos + 1 < len) {
        uint8_t b1 = (uint8_t)s[pos + 1];
        if ((b1 & 0xC0) == 0x80) {
            int32_t r = ((int32_t)(b0 & 0x1F) << 6) | (int32_t)(b1 & 0x3F);
            if (r >= 0x80) {
                if (out_rune) *out_rune = r;
                return pos + 2;
            }
        }
    } else if ((b0 & 0xF0) == 0xE0 && pos + 2 < len) {
        uint8_t b1 = (uint8_t)s[pos + 1];
        uint8_t b2 = (uint8_t)s[pos + 2];
        if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80) {
            int32_t r = ((int32_t)(b0 & 0x0F) << 12) | ((int32_t)(b1 & 0x3F) << 6) | (int32_t)(b2 & 0x3F);
            if (r >= 0x800 && (r < 0xD800 || r > 0xDFFF)) {
                if (out_rune) *out_rune = r;
                return pos + 3;
            }
        }
    } else if ((b0 & 0xF8) == 0xF0 && pos + 3 < len) {
        uint8_t b1 = (uint8_t)s[pos + 1];
        uint8_t b2 = (uint8_t)s[pos + 2];
        uint8_t b3 = (uint8_t)s[pos + 3];
        if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
            int32_t r = ((int32_t)(b0 & 0x07) << 18) | ((int32_t)(b1 & 0x3F) << 12) |
                        ((int32_t)(b2 & 0x3F) << 6) | (int32_t)(b3 & 0x3F);
            if (r >= 0x10000 && r <= 0x10FFFF) {
                if (out_rune) *out_rune = r;
                return pos + 4;
            }
        }
    }
    if (out_rune) *out_rune = 0xFFFD;
    return pos + 1;
}

static void panic_throw_cstr(const char* msg);

void __attribute__((weak)) __llgo2_go_panic_error(const char* ptr, int64_t len) {
    (void)ptr;
    (void)len;
}

static void panic_throw_runtime_error(const char* msg) {
    __llgo2_go_panic_error(msg, (int64_t)strlen(msg));
    panic_throw_cstr(msg);
}

void __llgo2_panic_bounds(int64_t idx, int64_t len) {
    char buf[128];
    snprintf(buf, sizeof(buf), "runtime error: index out of range [%lld] with length %lld",
             (long long)idx, (long long)len);
    panic_throw_runtime_error(buf);
}

void __llgo2_panic_slice_to_array(int64_t slen, int64_t alen) {
    char buf[160];
    snprintf(buf, sizeof(buf),
             "runtime error: cannot convert slice with length %lld to array or pointer to array with length %lld",
             (long long)slen, (long long)alen);
    panic_throw_runtime_error(buf);
}

void __llgo2_panic_nil(void) {
    panic_throw_runtime_error("runtime error: invalid memory address or nil pointer dereference");
}

void __attribute__((weak)) __llgo2_go_panic_div0(void) {}

void __llgo2_panic_div0(void) {
    __llgo2_go_panic_div0();
    panic_throw_cstr("runtime error: integer divide by zero");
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

void __llgo2_println_ptr(void* p) {
    fprintf(stderr, "0x%" PRIxPTR, (uintptr_t)p);
}

void __llgo2_println_slice(void* data, int64_t len, int64_t cap) {
    fprintf(stderr, "[%" PRId64 "/%" PRId64 "]0x%" PRIxPTR, len, cap, (uintptr_t)data);
}

void __llgo2_println_iface(void* vtable, void* data) {
    fprintf(stderr, "(0x%" PRIxPTR ",0x%" PRIxPTR ")", (uintptr_t)vtable, (uintptr_t)data);
}

void __llgo2_println_space(void) {
    fputc(' ', stderr);
}

void __llgo2_println_nl(void) {
    fputc('\n', stderr);
}

// --- M3 Slice Runtime Helpers ({ ptr, i64 len, i64 cap }) ---

typedef struct {
    void*   data;
    int64_t len;
    int64_t cap;
} llgo2_slice;

static uint8_t g_llgo2_zerobase = 0;

void __llgo2_slice_make(llgo2_slice* out, int64_t elem_size, int64_t len, int64_t cap) {
    if (len < 0 || cap < len) {
        fprintf(stderr, "panic: runtime error: makeslice: len/cap out of range (%lld, %lld)\n",
                (long long)len, (long long)cap);
        abort();
    }
    void* data = &g_llgo2_zerobase;
    if (cap > 0 && elem_size > 0) {
        size_t total = (size_t)cap * (size_t)elem_size;
        if (total <= 512) {
            data = llgo2_tls_bump_alloc(total);
        } else {
            llgo2_record_alloc(total);
            data = calloc((size_t)cap, (size_t)elem_size);
        }
    }
    out->data = data;
    out->len = len;
    out->cap = cap;
}

void __llgo2_slice_grow(llgo2_slice* s, int64_t elem_size, int64_t new_len) {
    if (elem_size <= 0) elem_size = 1;
    if (new_len <= s->cap) {
        s->len = new_len;
        return;
    }
    int64_t new_cap = s->cap > 0 ? s->cap * 2 : 4;
    if (new_cap < new_len) {
        new_cap = new_len;
    }
    size_t total = (size_t)new_cap * (size_t)elem_size;
    void* next = total <= 512 ? llgo2_tls_bump_alloc(total) : calloc((size_t)new_cap, (size_t)elem_size);
    if (s->data && s->len > 0) {
        memcpy(next, s->data, (size_t)(s->len * elem_size));
    }
    s->data = next;
    s->len = new_len;
    s->cap = new_cap;
}


void __llgo2_slice_append_slice(llgo2_slice* dst, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    if (!dst || src_len <= 0) return;
    if (elem_size <= 0) elem_size = 1;
    int64_t old_len = dst->len;
    int64_t new_len = old_len + src_len;
    __llgo2_slice_grow(dst, elem_size, new_len);
    if (src_ptr) {
        memcpy((uint8_t*)dst->data + (size_t)(old_len * elem_size), src_ptr, (size_t)(src_len * elem_size));
    } else {
        memset((uint8_t*)dst->data + (size_t)(old_len * elem_size), 0, (size_t)(src_len * elem_size));
    }
}

int64_t __llgo2_copy(void* dst_ptr, int64_t dst_len, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    int64_t n = dst_len < src_len ? dst_len : src_len;
    if (n <= 0 || !dst_ptr || !src_ptr) return 0;
    if (elem_size <= 0) elem_size = 1;
    memmove(dst_ptr, src_ptr, (size_t)(n * elem_size));
    return n;
}

void __llgo2_slice_clear(void* ptr, int64_t len, int64_t elem_size) {
    if (!ptr || len <= 0) return;
    if (elem_size <= 0) elem_size = 1;
    memset(ptr, 0, (size_t)(len * elem_size));
}

