// Standalone builtin print/println runtime helpers (zero GC/panic/scheduler deps
// so minimal `println("hello")` binaries never pull allocator or runtime code).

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
    uint64_t bits = 0;
    memcpy(&bits, &v, sizeof(bits));
    uint64_t abs_bits = bits & 0x7FFFFFFFFFFFFFFFULL;
    bool neg = (bits >> 63) != 0u;
    if (abs_bits > 0x7FF0000000000000ULL) {
        snprintf(out, out_sz, "%sNaN", force_sign ? "+" : "");
        return;
    }
    if (abs_bits == 0x7FF0000000000000ULL) {
        snprintf(out, out_sz, "%sInf", neg ? "-" : "+");
        return;
    }
    if (abs_bits == 0ULL) {
        if (neg && !force_sign) {
            snprintf(out, out_sz, "-0");
        } else {
            snprintf(out, out_sz, "%s0", force_sign ? "+" : "");
        }
        return;
    }
    double av = 0.0;
    memcpy(&av, &abs_bits, sizeof(av));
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
