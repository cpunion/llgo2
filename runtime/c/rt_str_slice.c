// String, UTF-8, println, and slice runtime helpers.

llgo2_string __llgo2_str_concat(const char* a_ptr, int64_t a_len,
                                const char* b_ptr, int64_t b_len) {
    int64_t total = a_len + b_len;
    if (total <= 0) {
        llgo2_string empty = { "", 0 };
        return empty;
    }
    char* buf = (char*)__llgo2_alloc_gc_noscan_raw(total);
    if (a_len > 0 && a_ptr) {
        memcpy(buf, a_ptr, (size_t)a_len);
    }
    if (b_len > 0 && b_ptr) {
        memcpy(buf + a_len, b_ptr, (size_t)b_len);
    }
    llgo2_string out = { buf, total };
    return out;
}

bool __llgo2_str_eq(const char* a_ptr, int64_t a_len,
                    const char* b_ptr, int64_t b_len) {
    if (a_len != b_len) {
        return false;
    }
    if (a_len == 0 || a_ptr == b_ptr) {
        return true;
    }
    return memcmp(a_ptr, b_ptr, (size_t)a_len) == 0;
}

int64_t __llgo2_str_cmp(const char* a_ptr, int64_t a_len,
                        const char* b_ptr, int64_t b_len) {
    if (a_len == b_len && a_ptr == b_ptr) {
        return 0;
    }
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

void __llgo2_make_nozero(llgo2_slice* out, int64_t n) {
    if (n < 0) n = 0;
    out->data = (n > 0) ? __llgo2_alloc_gc_noscan_raw(n) : &__llgo2_zerobase;
    out->len = n;
    out->cap = n;
}

void __llgo2_bytes_to_str(llgo2_string* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = "";
        out->len = 0;
        return;
    }
    char* buf = (char*)__llgo2_alloc_gc_noscan_raw(len);
    memcpy(buf, ptr, (size_t)len);
    out->data = buf;
    out->len = len;
}

void __llgo2_str_to_bytes(llgo2_slice* out, const void* ptr, int64_t len) {
    if (!ptr || len <= 0) {
        out->data = &__llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    char* buf = (char*)__llgo2_alloc_gc_noscan_raw(len);
    memcpy(buf, ptr, (size_t)len);
    out->data = buf;
    out->len = len;
    out->cap = len;
}

void __attribute__((weak)) __llgo2_go_panic_error(const char* ptr, int64_t len) {
    (void)ptr;
    (void)len;
}

LLGO2_RT_DEF void panic_throw_runtime_error(const char* msg) {
    __llgo2_go_panic_error(msg, (int64_t)strlen(msg));
    panic_throw_c_runtime_error(msg);
}

void __llgo2_panic_bounds(int64_t idx, int64_t len) {
    char buf[128];
    if (idx < 0) {
        snprintf(buf, sizeof(buf), "runtime error: index out of range [%lld]",
                 (long long)idx);
    } else {
        snprintf(buf, sizeof(buf), "runtime error: index out of range [%lld] with length %lld",
                 (long long)idx, (long long)len);
    }
    panic_throw_runtime_error(buf);
}

void __llgo2_panic_bounds_u(uint64_t idx, int64_t len) {
    char buf[128];
    snprintf(buf, sizeof(buf), "runtime error: index out of range [%llu] with length %lld",
             (unsigned long long)idx, (long long)len);
    panic_throw_runtime_error(buf);
}

// flags: bit0=isLenLimit (string/array -> "length", slice -> "capacity"),
//        bit1=hasMax (3-index slice), bit2=loUnsigned, bit3=hiUnsigned, bit4=maxUnsigned.
void __llgo2_panic_slice_bounds(int64_t lo, int64_t hi, int64_t maxc, int64_t lim, int64_t flags) {
    char buf[160];
    const char* limWord = (flags & 1) ? "length" : "capacity";
    bool hasMax = (flags & 2) != 0;
    bool loU = (flags & 4) != 0;
    bool hiU = (flags & 8) != 0;
    bool maxU = (flags & 16) != 0;
    char loS[32], hiS[32], maxS[32];
    if (loU) snprintf(loS, sizeof(loS), "%llu", (unsigned long long)(uint64_t)lo);
    else snprintf(loS, sizeof(loS), "%lld", (long long)lo);
    if (hiU) snprintf(hiS, sizeof(hiS), "%llu", (unsigned long long)(uint64_t)hi);
    else snprintf(hiS, sizeof(hiS), "%lld", (long long)hi);
    if (maxU) snprintf(maxS, sizeof(maxS), "%llu", (unsigned long long)(uint64_t)maxc);
    else snprintf(maxS, sizeof(maxS), "%lld", (long long)maxc);

    if (hasMax) {
        if (!maxU && maxc < 0) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [::%s]", maxS);
        } else if ((uint64_t)maxc > (uint64_t)lim) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [::%s] with %s %lld",
                     maxS, limWord, (long long)lim);
        } else if (!hiU && hi < 0) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [:%s:]", hiS);
        } else if ((uint64_t)hi > (uint64_t)maxc) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [:%s:%lld]", hiS, (long long)maxc);
        } else if (!loU && lo < 0) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [%s::]", loS);
        } else {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [%s:%lld:]", loS, (long long)hi);
        }
    } else {
        if (!hiU && hi < 0) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [:%s]", hiS);
        } else if ((uint64_t)hi > (uint64_t)lim) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [:%s] with %s %lld",
                     hiS, limWord, (long long)lim);
        } else if (!loU && lo < 0) {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [%s:]", loS);
        } else {
            snprintf(buf, sizeof(buf), "runtime error: slice bounds out of range [%s:%lld]", loS, (long long)hi);
        }
    }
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

void __llgo2_panic_simd_imm(void) {
    panic_throw_runtime_error("runtime error: out-of-range immediate for simd intrinsic");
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

LLGO2_RT_DEF void llgo2_format_go_float(double v, char* out, size_t out_sz, bool force_sign) {
    if (isnan(v)) {
        snprintf(out, out_sz, "%sNaN", force_sign ? "+" : "");
        return;
    }
    if (isinf(v)) {
        snprintf(out, out_sz, "%sInf", signbit(v) ? "-" : "+");
        return;
    }
    if (v == 0.0) {
        if (signbit(v) && !force_sign) {
            snprintf(out, out_sz, "-0");
        } else {
            snprintf(out, out_sz, "%s0", force_sign ? "+" : "");
        }
        return;
    }
    double av = fabs(v);
    if (av >= 1e6 || av < 1e-4) {
        // Go 1.26+ strconv.AppendFloat('g', -1, 64) switches to scientific notation at exp < -4 || exp >= 6.
        char tmp[64];
        for (int prec = 0; prec <= 16; prec++) {
            snprintf(tmp, sizeof(tmp), force_sign ? "%+.*e" : "%.*e", prec, v);
            if (strtod(tmp, NULL) == v || prec == 16) {
                // Trim redundant trailing zeros before 'e' (e.g. "1.00e+07" -> "1e+07").
                char* epos = strchr(tmp, 'e');
                if (epos) {
                    char* dot = strchr(tmp, '.');
                    if (dot && dot < epos) {
                        char* end = epos - 1;
                        while (end > dot && *end == '0') end--;
                        if (end == dot) end--;
                        memmove(end + 1, epos, strlen(epos) + 1);
                    }
                }
                snprintf(out, out_sz, "%s", tmp);
                return;
            }
        }
    }
    if (force_sign) {
        snprintf(out, out_sz, "%+.15g", v);
    } else {
        snprintf(out, out_sz, "%.15g", v);
    }
}

void __llgo2_println_float(double v) {
    char buf[64];
    llgo2_format_go_float(v, buf, sizeof(buf), false);
    fputs(buf, stderr);
}

void __llgo2_println_complex(double re, double im) {
    char rbuf[64], ibuf[64];
    llgo2_format_go_float(re, rbuf, sizeof(rbuf), false);
    llgo2_format_go_float(im, ibuf, sizeof(ibuf), true);
    fprintf(stderr, "(%s%si)", rbuf, ibuf);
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

uint8_t __llgo2_zerobase = 0;

void __llgo2_panic_makeslice(int64_t len, int64_t cap) {
    (void)cap;
    if (len < 0) {
        panic_throw_runtime_error("runtime error: makeslice: len out of range");
    }
    panic_throw_runtime_error("runtime error: makeslice: cap out of range");
}

void* __llgo2_slice_make_data(int64_t elem_size, int64_t len, int64_t cap) {
    if (len < 0) {
        panic_throw_runtime_error("runtime error: makeslice: len out of range");
    }
    const uint64_t max_alloc = (1ULL << 48);
    uint64_t total = 0;
    if (elem_size > 0) {
        uint64_t len_bytes = 0;
        if (__builtin_mul_overflow((uint64_t)len, (uint64_t)elem_size, &len_bytes) || len_bytes > max_alloc) {
            panic_throw_runtime_error("runtime error: makeslice: len out of range");
        }
    }
    if (cap < len) {
        panic_throw_runtime_error("runtime error: makeslice: cap out of range");
    }
    if (elem_size > 0) {
        if (__builtin_mul_overflow((uint64_t)cap, (uint64_t)elem_size, &total) || total > max_alloc) {
            panic_throw_runtime_error("runtime error: makeslice: cap out of range");
        }
    }
    void* data = &__llgo2_zerobase;
    if (cap > 0 && elem_size > 0) {
        int64_t ptrdata = (elem_size < (int64_t)sizeof(void*)) ? 0 : (int64_t)total;
        uint64_t bitmap = (elem_size < (int64_t)sizeof(void*)) ? 0 : ~0ULL;
        data = __llgo2_alloc_gc((int64_t)total, ptrdata, bitmap);
    }
    return data;
}

void __llgo2_slice_make(llgo2_slice* out, int64_t elem_size, int64_t len, int64_t cap) {
    out->data = __llgo2_slice_make_data(elem_size, len, cap);
    out->len = len;
    out->cap = cap;
}

static __attribute__((noinline)) bool slice_grow_ex(llgo2_slice* s, int64_t elem_size, int64_t new_len, bool zero_appended, bool elem_has_ptr) {
    if (new_len < 0) {
        panic_throw_runtime_error("runtime error: growslice: len out of range");
    }
    if (elem_size <= 0) {
        if (!s->data && new_len > 0) s->data = &__llgo2_zerobase;
        s->len = new_len;
        if (s->cap < new_len) s->cap = new_len;
        return false;
    }
    if (new_len <= s->cap) {
        s->len = new_len;
        return false;
    }
    // Go 1.27 runtime.nextslicecap curve: 2x below 256, smooth transition to 1.25x above 256.
    int64_t new_cap = s->cap;
    int64_t double_cap = new_cap + new_cap;
    if (new_len > double_cap) {
        new_cap = new_len;
    } else if (s->cap < 256) {
        new_cap = double_cap > 0 ? double_cap : 4;
    } else {
        while ((uint64_t)new_cap < (uint64_t)new_len) {
            new_cap += (new_cap + 3 * 256) >> 2;
        }
        if (new_cap <= 0) {
            new_cap = new_len;
        }
    }
    if (new_cap < new_len) {
        new_cap = new_len;
    }
    const uint64_t max_alloc = (1ULL << 48);
    uint64_t total = 0;
    if (__builtin_mul_overflow((uint64_t)new_cap, (uint64_t)elem_size, &total) || total > max_alloc) {
        if (__builtin_mul_overflow((uint64_t)new_len, (uint64_t)elem_size, &total) || total > max_alloc) {
            panic_throw_runtime_error("runtime error: growslice: len out of range");
        }
        new_cap = new_len;
    }
    // Match Go runtime.growslice: round byte allocation up to the allocator's
    // actual size-class / 8 KiB page granularity so callers like io.ReadAll
    // receive the full usable capacity instead of repeatedly reallocating within
    // the same page/size class.
    uint64_t rounded = (uint64_t)__llgo2_gc_roundupsize((size_t)total);
    if (rounded > total && rounded <= max_alloc) {
        total = rounded;
        new_cap = (int64_t)(total / (uint64_t)elem_size);
    }
    int64_t ptrdata = (!elem_has_ptr || elem_size < (int64_t)sizeof(void*)) ? 0 : (int64_t)total;
    uint64_t bitmap = (ptrdata == 0) ? 0 : ~0ULL;
    void* next;
    int64_t old_bytes = (s->data && s->len > 0) ? (s->len * elem_size) : 0;
    if (ptrdata == 0) {
        // Noscan slice growth: allocate raw memory, copy live prefix, and
        // zero ONLY the uncopied tail when the backing pages are not already OS-zeroed.
        bool already_zeroed = false;
        next = __llgo2_alloc_gc_noscan_raw_ex((int64_t)total, &already_zeroed);
        if (old_bytes > 0) {
            memcpy(next, s->data, (size_t)old_bytes);
        }
        if (!already_zeroed) {
            int64_t zero_from = zero_appended ? old_bytes : (new_len * elem_size);
            if ((uint64_t)zero_from < total) {
                memset((uint8_t*)next + zero_from, 0, (size_t)(total - (uint64_t)zero_from));
            }
        }
    } else {
        next = __llgo2_alloc_gc((int64_t)total, ptrdata, bitmap);
        if (old_bytes > 0) {
            memcpy(next, s->data, (size_t)old_bytes);
            llgo2_wb_range(next, old_bytes);
        }
    }
    llgo2_wb_ptr(&s->data, next);
    s->data = next;
    s->len = new_len;
    s->cap = new_cap;
    return true;
}

void __llgo2_slice_grow(llgo2_slice* s, int64_t elem_size, int64_t new_len) {
    bool elem_has_ptr = (elem_size > 0);
    if (elem_size < 0) elem_size = -elem_size;
    if (elem_size < (int64_t)sizeof(void*)) elem_has_ptr = false;
    (void)slice_grow_ex(s, elem_size, new_len, true, elem_has_ptr);
}

void __llgo2_slice_append_slice(llgo2_slice* dst, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    if (!dst || src_len <= 0) return;
    bool elem_has_ptr = (elem_size > 0);
    if (elem_size < 0) elem_size = -elem_size;
    if (elem_size < (int64_t)sizeof(void*)) elem_has_ptr = false;
    int64_t old_len = dst->len;
    int64_t new_len = 0;
    if (__builtin_add_overflow(old_len, src_len, &new_len) || new_len < 0) {
        panic_throw_runtime_error("runtime error: growslice: len out of range");
    }
    if (elem_size <= 0) {
        if (!dst->data) dst->data = &__llgo2_zerobase;
        dst->len = new_len;
        if (dst->cap < new_len) dst->cap = new_len;
        return;
    }
    bool grew = slice_grow_ex(dst, elem_size, new_len, src_ptr == NULL, elem_has_ptr);
    uint8_t* dst_off = (uint8_t*)dst->data + (size_t)(old_len * elem_size);
    int64_t byte_len = src_len * elem_size;
    if (src_ptr) {
        if (elem_has_ptr) llgo2_wb_range(dst_off, byte_len);
        memmove(dst_off, src_ptr, (size_t)byte_len);
        if (elem_has_ptr) llgo2_wb_range(dst_off, byte_len);
    } else if (!grew) {
        if (elem_has_ptr) llgo2_wb_range(dst_off, byte_len);
        memset(dst_off, 0, (size_t)byte_len);
    }
}

int64_t __llgo2_copy(void* dst_ptr, int64_t dst_len, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    int64_t n = dst_len < src_len ? dst_len : src_len;
    if (n <= 0 || !dst_ptr || !src_ptr) return 0;
    if (elem_size <= 0) return n;
    int64_t bytes = n * elem_size;
    if (elem_size >= (int64_t)sizeof(void*)) llgo2_wb_range(dst_ptr, bytes);
    memmove(dst_ptr, src_ptr, (size_t)bytes);
    if (elem_size >= (int64_t)sizeof(void*)) llgo2_wb_range(dst_ptr, bytes);
    return n;
}

void __llgo2_slice_clear(void* ptr, int64_t len, int64_t elem_size) {
    if (!ptr || len <= 0 || elem_size <= 0) return;
    int64_t bytes = len * elem_size;
    if (elem_size >= (int64_t)sizeof(void*)) llgo2_wb_range(ptr, bytes);
    memset(ptr, 0, (size_t)bytes);
}

void __llgo2_unsafe_slice_check(void* ptr, int64_t len, int64_t elem_size, int64_t is_unsigned) {
    if (!is_unsigned && len < 0) {
        panic_throw_runtime_error("runtime error: unsafe.Slice: len out of range");
    }
    uint64_t ulen = (uint64_t)len;
    if (ulen > (uint64_t)INT64_MAX) {
        panic_throw_runtime_error("runtime error: unsafe.Slice: len out of range");
    }
    if (!ptr) {
        if (ulen == 0) return;
        panic_throw_runtime_error("runtime error: unsafe.Slice: ptr is nil and len is not zero");
    }
    if (elem_size <= 0 || ulen == 0) return;
    uint64_t mem = 0;
    if (__builtin_mul_overflow(ulen, (uint64_t)elem_size, &mem) || mem > ((uint64_t)1 << 48)) {
        panic_throw_runtime_error("runtime error: unsafe.Slice: len out of range");
    }
    uintptr_t avail = UINTPTR_MAX - (uintptr_t)ptr;
    if ((mem - 1) > (uint64_t)avail) {
        panic_throw_runtime_error("runtime error: unsafe.Slice: len out of range");
    }
}

void __llgo2_unsafe_string_check(void* ptr, int64_t len, int64_t is_unsigned) {
    if (!is_unsigned && len < 0) {
        panic_throw_runtime_error("runtime error: unsafe.String: len out of range");
    }
    uint64_t ulen = (uint64_t)len;
    if (ulen > (uint64_t)INT64_MAX) {
        panic_throw_runtime_error("runtime error: unsafe.String: len out of range");
    }
    if (!ptr) {
        if (ulen == 0) return;
        panic_throw_runtime_error("runtime error: unsafe.String: ptr is nil and len is not zero");
    }
    if (ulen == 0) return;
    if (ulen > ((uint64_t)1 << 48)) {
        panic_throw_runtime_error("runtime error: unsafe.String: len out of range");
    }
    uintptr_t avail = UINTPTR_MAX - (uintptr_t)ptr;
    if ((ulen - 1) > (uint64_t)avail) {
        panic_throw_runtime_error("runtime error: unsafe.String: len out of range");
    }
}


