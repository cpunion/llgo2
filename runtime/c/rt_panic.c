// Panic formatting, stack trace printing, and ADR-02 native Itanium DWARF EH.

extern int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out);
extern int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out);

__attribute__((noinline, used))
void __llgo2_gopanic_marker(void) {
    __asm__ volatile("" ::: "memory");
}

static bool llgo2_is_c_bottom_frame_name(const char* s) {
    if (!s || !s[0]) return false;
    if (strcmp(s, "__llgo2_coro_call_resume") == 0 || strcmp(s, "___llgo2_coro_call_resume") == 0) return true;
    if (s[0] == '_') s++;
    return strcmp(s, "llgo2_m_schedule_loop") == 0 ||
           strcmp(s, "llgo2_run_coro_chain") == 0 ||
           strcmp(s, "llgo2_sjlj_run_coro_step") == 0 ||
           strcmp(s, "llgo2_win_thread_tramp") == 0 ||
           strcmp(s, "gmp_worker_entry") == 0 ||
           strcmp(s, "pthread_start") == 0 ||
           strcmp(s, "_pthread_start") == 0 ||
           strcmp(s, "thread_start") == 0 ||
           strcmp(s, "main") == 0 ||
           strcmp(s, "runtime.main") == 0 ||
           strcmp(s, "runtime.goexit") == 0 ||
           strcmp(s, "start") == 0;
}

static bool llgo2_is_spawn_wrapper_name(const char* s) {
    if (!s || !s[0]) return true;
    if (strncmp(s, "__llgo2_", 8) == 0 || strncmp(s, "___llgo2_", 9) == 0 ||
        strncmp(s, "llgo2_", 6) == 0 || strncmp(s, "_llgo2_", 7) == 0) return true;
    size_t n = strlen(s);
    if (n >= 6 && strcmp(s + n - 6, "$spawn") == 0) return true;
    if (strstr(s, ".go$") != NULL) return true;
    return false;
}

static void llgo2_clean_sym_copy(const char* src, char* dst, size_t cap) {
    if (!dst || cap == 0) return;
    if (!src || !src[0]) {
        snprintf(dst, cap, "unknown");
        return;
    }
    if (strcmp(src, "__llgo2_gopanic_marker") == 0 || strcmp(src, "___llgo2_gopanic_marker") == 0) {
        snprintf(dst, cap, "runtime.gopanic");
        return;
    }
    size_t n = strlen(src);
    if (n > 8 && strcmp(src + n - 8, "$rescoro") == 0) n -= 8;
    else if (n > 6 && strcmp(src + n - 6, "$thunk") == 0) n -= 6;
    else if (n > 7 && strcmp(src + n - 7, "$resume") == 0) n -= 7;
    else if (n > 5 && strcmp(src + n - 5, "$coro") == 0) n -= 5;
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void llgo2_print_frame_stderr(uintptr_t raw_pc) {
    if (!raw_pc) return;
    uintptr_t call_pc = raw_pc - 1u;
    char raw_name[512];
    char clean_name[512];
    char fbuf[512];
    uintptr_t entry = 0, p_entry = 0;
    int64_t ln = 0;
    int64_t nlen = __llgo2_dladdr_name(call_pc, raw_name, (int64_t)sizeof(raw_name), &entry);
    int64_t flen = __llgo2_pc_file_line(call_pc, fbuf, (int64_t)sizeof(fbuf), &ln, &p_entry);
    if (p_entry != 0) entry = p_entry;
    if (entry != 0 && raw_pc == entry) {
        call_pc = raw_pc;
        flen = __llgo2_pc_file_line(call_pc, fbuf, (int64_t)sizeof(fbuf), &ln, &p_entry);
    }
    llgo2_clean_sym_copy(nlen > 0 ? raw_name : "unknown", clean_name, sizeof(clean_name));
    fprintf(stderr, "%s()\n\t", clean_name);
    if (flen > 0 && ln > 0) {
        fprintf(stderr, "%.*s:%lld", (int)flen, fbuf, (long long)ln);
    } else {
        fprintf(stderr, "<unknown>:0");
    }
    if (entry != 0 && raw_pc >= entry) {
        fprintf(stderr, " +0x%llx", (unsigned long long)(raw_pc - entry));
    }
    fprintf(stderr, "\n");
}

static void llgo2_panic_print_value(void* vtable, void* data) {
    if (!vtable) {
        fprintf(stderr, "panic: nil\n");
        return;
    }
    llgo2_rtype* rt = (llgo2_rtype*)vtable;
    uint8_t k = rt->kind & 0x1Fu;
    const llgo2_rtype_meta* meta = rtype_get_meta(rt);
    if (k == 24 && data) { // string / runtime.errorString
        llgo2_string* s = (llgo2_string*)data;
        fprintf(stderr, "panic: %.*s\n", (int)s->len, s->data ? s->data : "");
        return;
    }
    int64_t m_name_len = 0;
    const char* m_name = llgo2_rtype_meta_name(meta, &m_name_len);
    // Check if type has Error()(string) method (e.g. runtime.errorAddressString / custom error)
    llgo2_ensure_rtti_materialized();
    if (meta && meta->methods && meta->num_methods != 0 && data) {
        if (m_name && m_name_len == 26 && memcmp(m_name, "runtime.errorAddressString", 26) == 0) {
            llgo2_string* s = (llgo2_string*)data;
            fprintf(stderr, "panic: %.*s\n", (int)s->len, s->data ? s->data : "");
            return;
        }
    }
    if (m_name && m_name_len > 0) {
        if (k == 2 && data) { // int
            fprintf(stderr, "panic: %.*s(%lld)\n", (int)m_name_len, m_name, (long long)*(const int64_t*)data);
            return;
        }
        if (k == 3 && data) { // int8
            fprintf(stderr, "panic: %.*s(%d)\n", (int)m_name_len, m_name, (int)*(const int8_t*)data);
            return;
        }
        if (k == 4 && data) { // int16
            fprintf(stderr, "panic: %.*s(%d)\n", (int)m_name_len, m_name, (int)*(const int16_t*)data);
            return;
        }
        if (k == 5 && data) { // int32
            fprintf(stderr, "panic: %.*s(%d)\n", (int)m_name_len, m_name, (int)*(const int32_t*)data);
            return;
        }
        if (k == 6 && data) { // int64
            fprintf(stderr, "panic: %.*s(%lld)\n", (int)m_name_len, m_name, (long long)*(const int64_t*)data);
            return;
        }
        if (k == 9 && data) { // uint16
            fprintf(stderr, "panic: %.*s(%u)\n", (int)m_name_len, m_name, (unsigned)*(const uint16_t*)data);
            return;
        }
        fprintf(stderr, "panic: (%.*s)\n", (int)m_name_len, m_name);
        return;
    }
    fprintf(stderr, "panic: uncaught runtime panic\n");
}

static LLGO2_TLS uint8_t tls_in_panic_abort = 0;

LLGO2_RT_DEF LLGO2_COLD_SIZE void llgo2_panic_abort_ex(void* vtable, void* data, const uintptr_t* snap_pcs, int64_t snap_len) {
    if (tls_in_panic_abort) {
        fprintf(stderr, "fatal error: recursive fault during panic stack unwind\n");
        fflush(stderr);
#ifdef _WIN32
        TerminateProcess(GetCurrentProcess(), 2);
#else
        _exit(2);
#endif
    }
    tls_in_panic_abort = 1;
    llgo2_panic_print_value(vtable, data);
    uint64_t gid = 1, cgid = 0;
    uintptr_t cpcs[3] = {0, 0, 0};
    __llgo2_cur_goroutine_info(&gid, &cgid, cpcs);
    fprintf(stderr, "\ngoroutine %llu [running]:\n", (unsigned long long)gid);
    uintptr_t fallback_pcs[256];
    const uintptr_t* pcs = snap_pcs;
    int64_t n = snap_len;
    if (!pcs || n <= 0) {
#if defined(_WIN32) && defined(__x86_64__)
        n = llgo2_win64_walk_frames(fallback_pcs, NULL, 256);
        pcs = fallback_pcs;
        int64_t skip = 0;
        while (skip < n && skip < 16 && llgo2_is_panic_helper_pc(pcs[skip])) {
            skip++;
        }
        pcs += skip;
        n -= skip;
#elif (defined(__APPLE__) || defined(__linux__) || defined(_WIN32)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
        uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
        uintptr_t shi = llgo2_current_stack_top();
        if (shi <= fp || (shi - fp) > (64u * 1024u * 1024u)) shi = 0;
        n = llgo2_walk_fp_pairs(fp, fp, shi, fallback_pcs, NULL, 256);
        pcs = fallback_pcs;
        int64_t skip = 0;
        while (skip < n && skip < 16 && llgo2_is_panic_helper_pc(pcs[skip])) {
            skip++;
        }
        pcs += skip;
        n -= skip;
#else
        n = 0;
#endif
    }
    // Trim C runtime entry frames at the bottom.
    while (n > 0) {
        char nbuf[128];
        uintptr_t ent = 0;
        int64_t nl = __llgo2_dladdr_name(pcs[n - 1] - 1u, nbuf, (int64_t)sizeof(nbuf), &ent);
        if (nl > 0 && llgo2_is_c_bottom_frame_name(nbuf)) {
            n--;
            continue;
        }
        break;
    }
    if (n <= 100) {
        for (int64_t i = 0; i < n; i++) {
            llgo2_print_frame_stderr(pcs[i]);
        }
    } else {
        for (int64_t i = 0; i < 50; i++) {
            llgo2_print_frame_stderr(pcs[i]);
        }
        fprintf(stderr, "...%lld frames elided...\n", (long long)(n - 100));
        for (int64_t i = n - 50; i < n; i++) {
            llgo2_print_frame_stderr(pcs[i]);
        }
    }
    if (cgid != 0) {
        uintptr_t cpc = 0;
        char cnbuf[512];
        for (int k = 0; k < 3; k++) {
            if (!cpcs[k]) break;
            uintptr_t ent = 0;
            int64_t nl = __llgo2_dladdr_name(cpcs[k] - 1u, cnbuf, (int64_t)sizeof(cnbuf), &ent);
            if (nl > 0 && !llgo2_is_spawn_wrapper_name(cnbuf)) {
                cpc = cpcs[k];
                break;
            }
        }
        if (cpc) {
            char clean[512], fbuf[512];
            uintptr_t ent = 0, pent = 0;
            int64_t ln = 0;
            int64_t nl = __llgo2_dladdr_name(cpc - 1u, cnbuf, (int64_t)sizeof(cnbuf), &ent);
            int64_t fl = __llgo2_pc_file_line(cpc - 1u, fbuf, (int64_t)sizeof(fbuf), &ln, &pent);
            if (pent) ent = pent;
            llgo2_clean_sym_copy(nl > 0 ? cnbuf : "unknown", clean, sizeof(clean));
            fprintf(stderr, "created by %s in goroutine %llu\n\t", clean, (unsigned long long)cgid);
            if (fl > 0 && ln > 0) fprintf(stderr, "%.*s:%lld", (int)fl, fbuf, (long long)ln);
            else fprintf(stderr, "<unknown>:0");
            if (ent && cpc >= ent) fprintf(stderr, " +0x%llx", (unsigned long long)(cpc - ent));
            fprintf(stderr, "\n");
        }
    }
    fflush(stderr);
#ifdef _WIN32
    TerminateProcess(GetCurrentProcess(), 2);
#else
    _exit(2);
#endif
}

LLGO2_RT_DEF void llgo2_panic_abort(void* vtable, void* data) {
    llgo2_panic_abort_ex(vtable, data, NULL, 0);
}

// Per-coroutine-frame saved defer stacks across stackless coroutine suspension points.
LLGO2_RT_DEF llgo2_coro_defer_slot* g_coro_defers = NULL;
LLGO2_RT_DEF size_t                 g_coro_defers_cap = 0;
LLGO2_RT_DEF size_t                 g_coro_defers_len = 0;
LLGO2_RT_DEF size_t                 g_coro_defers_used = 0;
#if LLGO2_HAS_OS
LLGO2_RT_DEF llgo2_fast_mutex       g_coro_defers_mu = { 0 };
#endif

LLGO2_RT_DEF void coro_defers_grow_locked(void) {
    size_t new_cap = g_coro_defers_cap == 0 ? 64
        : (((g_coro_defers_len + 1) * 2 >= g_coro_defers_cap) ? (g_coro_defers_cap * 2) : g_coro_defers_cap);
    llgo2_coro_defer_slot* ns = (llgo2_coro_defer_slot*)calloc(new_cap, sizeof(llgo2_coro_defer_slot));
    if (!ns) {
        fprintf(stderr, "fatal error: out of memory growing coro defer table\n");
        abort();
    }
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < g_coro_defers_cap; i++) {
        void* k = g_coro_defers[i].coro_frame;
        if (k && k != (void*)(uintptr_t)1) {
            size_t idx = coro_frame_hash(k) & mask;
            while (ns[idx].coro_frame != NULL) idx = (idx + 1) & mask;
            ns[idx] = g_coro_defers[i];
        }
    }
    free(g_coro_defers);
    g_coro_defers = ns;
    g_coro_defers_cap = new_cap;
    g_coro_defers_used = g_coro_defers_len;
}

void __llgo2_coro_defers_gc_mark(void* wl_ptr, void (*mark_fn)(void*, void*)) {
    if (!g_coro_defers || g_coro_defers_cap == 0 || g_coro_defers_len == 0) return;
    for (size_t i = 0; i < g_coro_defers_cap; i++) {
        void* k = g_coro_defers[i].coro_frame;
        if (k && k != (void*)(uintptr_t)1 && g_coro_defers[i].defers) {
            for (int64_t j = 0; j < g_coro_defers[i].len; j++) {
                if (g_coro_defers[i].defers[j].fv) {
                    mark_fn(wl_ptr, g_coro_defers[i].defers[j].fv);
                }
            }
        }
    }
}


LLGO2_RT_DEF void panic_throw_cstr(const char* msg) {
    static const struct {
        uint64_t magic;
        int64_t  hash;
        const char* name;
        int64_t  name_len;
        const void* methods;
        int64_t  num_methods;
        uintptr_t size;
        uintptr_t ptrdata;
        uint32_t  hash32;
        uint8_t   tflag;
        uint8_t   align;
        uint8_t   field_align;
        uint8_t   kind;
        void*     eq_fv;
        void*     gcdata;
        int32_t   str_off;
        int32_t   ptr_to_this;
    } str_rtype = {
        0x4C4C474F32525459ULL, 0, "string", 6, NULL, 0,
        16, 8, 0, 4, 8, 8, 24, NULL, NULL, 0, 0
    };
    llgo2_string* s = (llgo2_string*)__llgo2_alloc_gc(sizeof(llgo2_string), (int64_t)sizeof(void*), 1ULL);
    LLGO2_GC_ROOT1(s);
    size_t n = strlen(msg);
    char* copy = (char*)__llgo2_alloc_gc((int64_t)n + 1, 0, 0);
    memcpy(copy, msg, n + 1);
    s->data = copy;
    s->len = (int64_t)n;
    LLGO2_GC_UNROOT1();
	__llgo2_panic_throw((void*)&str_rtype.size, s);
}

LLGO2_RT_DEF bool llgo2_is_panic_helper_pc(uintptr_t raw_pc) {
    if (!raw_pc) return true;
    // Every Go function (including the panicking call site) is in pclntab;
    // C runtime panic/signal helpers (__llgo2_panic*, llgo2_sigsegv_*) are not.
    if (__llgo2_pcln_contains_pc(raw_pc)) return false;
    if (__llgo2_pcln_has_entries()) return true;
    char nbuf[128];
    uintptr_t ent = 0;
    int64_t nl = __llgo2_dladdr_name(raw_pc - 1u, nbuf, (int64_t)sizeof(nbuf), &ent);
    if (nl <= 0) return true;
    const char* s = nbuf;
    if (strncmp(s, "__llgo2_", 8) == 0 || strncmp(s, "___llgo2_", 9) == 0) return true;
    if (strncmp(s, "llgo2_", 6) == 0 || strncmp(s, "_llgo2_", 7) == 0) return true;
    if (strncmp(s, "panic_throw_", 12) == 0 || strncmp(s, "_panic_throw_", 13) == 0) return true;
    if (strncmp(s, "sjlj_", 5) == 0 || strncmp(s, "_sjlj_", 6) == 0) return true;
    // With -fvisibility=hidden, dladdr maps hidden C panic/signal helpers onto
    // the nearest preceding exported Go symbol; trust pclntab when populated.
    return __llgo2_pcln_has_entries();
}

LLGO2_RT_DEF bool llgo2_is_transparent_wrapper_pc(void* pc) {
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    if (!pc) return false;
    char name[256];
    uintptr_t ent = 0;
    if (__llgo2_dladdr_name((uintptr_t)pc, name, (int64_t)sizeof(name), &ent) <= 0) return false;
    // Normalize coroutine-lowered wrapper symbols (e.g. reflect.callReflect$coro/$resume)
    // so transparent reflection/runtime wrappers remain transparent when coroutine-lowered.
    size_t n = strlen(name);
    if (n > 8 && strcmp(name + n - 8, "$rescoro") == 0) {
        name[n - 8] = '\0';
        n -= 8;
    } else if (n > 7 && strcmp(name + n - 7, "$resume") == 0) {
        name[n - 7] = '\0';
        n -= 7;
    } else if (n > 5 && strcmp(name + n - 5, "$coro") == 0) {
        name[n - 5] = '\0';
        n -= 5;
    }
    if (strstr(name, ".defer$") != NULL) return true;
    if (strcmp(name, "llgo2_call_fv0") == 0 || strcmp(name, "_llgo2_call_fv0") == 0 ||
        strcmp(name, "__llgo2_coro_call_resume") == 0 || strcmp(name, "___llgo2_coro_call_resume") == 0 ||
        strcmp(name, "__llgo2_coro_call_resume2") == 0 || strcmp(name, "___llgo2_coro_call_resume2") == 0 ||
        strcmp(name, "__llgo2_coro_run_sync") == 0 || strcmp(name, "___llgo2_coro_run_sync") == 0 ||
        strcmp(name, "reflect.makeFuncStub") == 0 || strcmp(name, "reflect.methodValueCall") == 0 ||
        strcmp(name, "__llgo2_dispatch_makefunc") == 0 || strcmp(name, "___llgo2_dispatch_makefunc") == 0 ||
        strcmp(name, "reflect.llgo2CallReflectEntry") == 0 || strcmp(name, "reflect.llgo2CallMethodEntry") == 0 ||
        strncmp(name, "reflect.llgo2CallReflectEntry.", 30) == 0 ||
        strncmp(name, "reflect.llgo2CallMethodEntry.", 29) == 0 ||
        strcmp(name, "reflect.llgo2DispatchAMD64SRet") == 0 ||
        strcmp(name, "reflect.llgo2DispatchSRet") == 0 ||
        strcmp(name, "reflect.callReflect") == 0 || strcmp(name, "reflect.callMethod") == 0 ||
        strcmp(name, "reflect.Value.Call") == 0 || strcmp(name, "reflect.Value.CallSlice") == 0 ||
        strcmp(name, "reflect.Value.call") == 0 || strcmp(name, "runtime.reflectcall") == 0 ||
        strcmp(name, "__llgo2_reflectcall") == 0 || strcmp(name, "___llgo2_reflectcall") == 0 ||
        strcmp(name, "__llgo2_reflectcall_arm64") == 0 || strcmp(name, "___llgo2_reflectcall_arm64") == 0 ||
        strcmp(name, "__llgo2_reflectcall_amd64") == 0 || strcmp(name, "___llgo2_reflectcall_amd64") == 0) return true;
    if (n >= 7 && strcmp(name + n - 7, "$gentry") == 0) return true;
    if (n >= 6 && strcmp(name + n - 6, "$thunk") == 0) return true;
    if (n >= 6 && strcmp(name + n - 6, "$bound") == 0) return true;
    if (n >= 6 && strcmp(name + n - 6, "$iface") == 0) return true;
    if (n >= 4 && strcmp(name + n - 4, "$tfn") == 0) return true;
    return false;
#else
    (void)pc;
    return false;
#endif
}

LLGO2_RT_DEF bool llgo2_is_coro_sync_trampoline(void* child_ret_pc, void* parent_ret_pc) {
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    if (!child_ret_pc || !parent_ret_pc) return false;
    char cname[256], pname[256];
    uintptr_t cent = 0, pent = 0;
    if (__llgo2_dladdr_name((uintptr_t)child_ret_pc, cname, (int64_t)sizeof(cname), &cent) <= 0) return false;
    if (__llgo2_dladdr_name((uintptr_t)parent_ret_pc, pname, (int64_t)sizeof(pname), &pent) <= 0) return false;
    size_t cn = strlen(cname);
    size_t pn = strlen(pname);
    // Synchronous coroutine call: `foo` calls `foo$resume` or `foo$coro` directly.
    if (cn > 7 && strcmp(cname + cn - 7, "$resume") == 0 && pn == cn - 7 && memcmp(cname, pname, pn) == 0) {
        return true;
    }
    if (cn > 5 && strcmp(cname + cn - 5, "$coro") == 0 && pn == cn - 5 && memcmp(cname, pname, pn) == 0) {
        return true;
    }
    if (cn > 5 && strcmp(cname + cn - 5, "$coro") == 0 && pn > 7 && strcmp(pname + pn - 7, "$resume") == 0 &&
        cn - 5 == pn - 7 && memcmp(cname, pname, cn - 5) == 0) {
        return true;
    }
    if (cn > 8 && strcmp(cname + cn - 8, "$rescoro") == 0 && pn > 7 && strcmp(pname + pn - 7, "$resume") == 0 &&
        cn - 8 == pn - 7 && memcmp(cname, pname, cn - 8) == 0) {
        return true;
    }
    return false;
#else
    (void)child_ret_pc;
    (void)parent_ret_pc;
    return false;
#endif
}

LLGO2_RT_DEF llgo2_coro_defer_slot* llgo2_coro_defer_find_locked(void* coro_frame) {
    if (!coro_frame || g_coro_defers_cap == 0 || g_coro_defers_len == 0) return NULL;
    size_t mask = g_coro_defers_cap - 1;
    size_t idx = coro_frame_hash(coro_frame) & mask;
    for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
        void* k = g_coro_defers[idx].coro_frame;
        if (k == NULL) return NULL;
        if (k == coro_frame) return &g_coro_defers[idx];
        idx = (idx + 1) & mask;
    }
    return NULL;
}

LLGO2_RT_DEF llgo2_coro_defer_slot* llgo2_coro_defer_get_or_insert_locked(void* coro_frame) {
    if (!coro_frame) return NULL;
    if (g_coro_defers_cap == 0 || (g_coro_defers_used + 1) * 2 >= g_coro_defers_cap) {
        coro_defers_grow_locked();
    }
    size_t mask = g_coro_defers_cap - 1;
    size_t idx = coro_frame_hash(coro_frame) & mask;
    size_t first_tomb = (size_t)-1;
    for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
        void* k = g_coro_defers[idx].coro_frame;
        if (k == coro_frame) return &g_coro_defers[idx];
        if (k == NULL) {
            size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
            if (g_coro_defers[dst].coro_frame == NULL) g_coro_defers_used++;
            g_coro_defers[dst].coro_frame = coro_frame;
            g_coro_defers[dst].defers = NULL;
            g_coro_defers[dst].len = 0;
            g_coro_defers[dst].cap = 0;
            g_coro_defers_len++;
            return &g_coro_defers[dst];
        }
        if (k == (void*)(uintptr_t)1 && first_tomb == (size_t)-1) first_tomb = idx;
        idx = (idx + 1) & mask;
    }
    if (first_tomb != (size_t)-1) {
        g_coro_defers[first_tomb].coro_frame = coro_frame;
        g_coro_defers[first_tomb].defers = NULL;
        g_coro_defers[first_tomb].len = 0;
        g_coro_defers[first_tomb].cap = 0;
        g_coro_defers_len++;
        return &g_coro_defers[first_tomb];
    }
    return NULL;
}

LLGO2_RT_DEF void llgo2_coro_defer_tombstone_locked(llgo2_coro_defer_slot* slot) {
    if (!slot) return;
    slot->defers = NULL;
    slot->len = 0;
    slot->cap = 0;
    slot->coro_frame = (void*)(uintptr_t)1;
    g_coro_defers_len--;
}

LLGO2_RT_DEF bool llgo2_clone_panic_snap(const uintptr_t* src_pcs, const uintptr_t* src_fps, int64_t len,
                                         uintptr_t** out_pcs, uintptr_t** out_fps, int64_t* out_len) {
    if (!src_pcs || !src_fps || len <= 0) return false;
    uintptr_t* pcs = (uintptr_t*)malloc((size_t)len * sizeof(uintptr_t));
    uintptr_t* fps = (uintptr_t*)malloc((size_t)len * sizeof(uintptr_t));
    if (pcs && fps) {
        memcpy(pcs, src_pcs, (size_t)len * sizeof(uintptr_t));
        memcpy(fps, src_fps, (size_t)len * sizeof(uintptr_t));
        *out_pcs = pcs;
        *out_fps = fps;
        *out_len = len;
        return true;
    }
    free(pcs);
    free(fps);
    return false;
}

__attribute__((noinline))
LLGO2_RT_DEF void llgo2_capture_panic_snap_raw(bool check_fault_tramp,
                                               uintptr_t** out_pcs, uintptr_t** out_fps, int64_t* out_len) {
    *out_pcs = NULL;
    *out_fps = NULL;
    *out_len = 0;
#if (defined(__APPLE__) || defined(__linux__) || defined(_WIN32)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    int64_t cap = 512;
    uintptr_t stack_pcs[512];
    uintptr_t stack_fps[512];
    uintptr_t* pcs = stack_pcs;
    uintptr_t* fps = stack_fps;
#if defined(_WIN32) && defined(__x86_64__)
    int64_t n = llgo2_win64_walk_frames(pcs, fps, cap);
    if (n == cap) {
        cap = 8192;
        pcs = (uintptr_t*)malloc((size_t)cap * sizeof(uintptr_t));
        fps = (uintptr_t*)malloc((size_t)cap * sizeof(uintptr_t));
        if (pcs && fps) {
            n = llgo2_win64_walk_frames(pcs, fps, cap);
        } else {
            free(pcs);
            free(fps);
            pcs = stack_pcs;
            fps = stack_fps;
            n = 512;
        }
    }
#else
    uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
    uintptr_t shi = llgo2_current_stack_top();
    if (shi <= fp || (shi - fp) > (64u * 1024u * 1024u)) shi = 0;
    int64_t n = llgo2_walk_fp_pairs(fp, fp, shi, pcs, fps, cap);
    if (n == cap) {
        cap = 8192;
        pcs = (uintptr_t*)malloc((size_t)cap * sizeof(uintptr_t));
        fps = (uintptr_t*)malloc((size_t)cap * sizeof(uintptr_t));
        if (pcs && fps) {
            n = llgo2_walk_fp_pairs(fp, fp, shi, pcs, fps, cap);
        } else {
            free(pcs);
            free(fps);
            pcs = stack_pcs;
            fps = stack_fps;
            n = 512;
        }
    }
#endif
    int64_t skip = 0;
    if (check_fault_tramp && __llgo2_sigpanic_trampoline_pc != 0) {
        uintptr_t tramp = __llgo2_sigpanic_trampoline_pc;
        for (int64_t i = 0; i < n && i < 12; i++) {
            if (pcs[i] >= tramp && pcs[i] < tramp + 128u) {
                skip = i + 1;
                break;
            }
        }
    }
    if (skip == 0) {
        while (skip < n && skip < 16 && llgo2_is_panic_helper_pc(pcs[skip])) {
            skip++;
        }
    }
    int64_t keep = n - skip;
    if (keep > 0) {
        (void)llgo2_clone_panic_snap(pcs + skip, fps + skip, keep, out_pcs, out_fps, out_len);
    }
    if (pcs != stack_pcs) {
        free(pcs);
        free(fps);
    }
#else
    (void)check_fault_tramp;
#endif
}

LLGO2_RT_DEF bool llgo2_fp_is_direct_defer(void* caller_fp, void* self_pc, void* defer_fp, void* drain_fp) {
    if (!caller_fp) return false;
    void* fp = caller_fp;
    for (int depth = 0; depth < 256 && fp != NULL && (((uintptr_t)fp & 7u) == 0); depth++) {
        void* parent_fp = ((void**)fp)[0];
        if ((drain_fp != NULL && parent_fp == drain_fp) || (defer_fp != NULL && parent_fp == defer_fp)) {
            return true;
        }
        void* ret_pc = ((void**)fp)[1];
        bool transparent = llgo2_is_transparent_wrapper_pc(ret_pc);
        if (!transparent && depth <= 1 && llgo2_is_coro_sync_trampoline(self_pc, ret_pc)) {
            transparent = true;
        }
        if (!transparent || parent_fp <= fp) break;
        fp = parent_fp;
    }
    return false;
}

LLGO2_RT_DEF void llgo2_goexit_main_deadlock(void) {
#if LLGO2_HAS_PTHREAD || LLGO2_HAS_WINDOWS
    // Go spec: calling runtime.Goexit on main/init goroutine lets other
    // goroutines keep running until one calls os.Exit or all finish (deadlock).
    llgo2_m_enter_gc_idle(__llgo2_cur_m());
    while (atomic_load_explicit(&g_total_coros, memory_order_acquire) > 0 &&
           !atomic_load_explicit(&g_sched_done, memory_order_acquire)) {
#if LLGO2_HAS_WINDOWS
        Sleep(1);
#else
        usleep(1000);
#endif
    }
    fprintf(stderr, "fatal error: no goroutines (main called runtime.Goexit) - deadlock!\n");
    fflush(stderr);
    _exit(2);
#else
    fprintf(stderr, "fatal error: no goroutines (main called runtime.Goexit) - deadlock!\n");
    fflush(stderr);
    abort();
#endif
}

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH

// --- ADR-02: Zero-Cost Native Itanium DWARF EH (invoke/landingpad, zero setjmp!) ---

#define LLGO2_EH_CLASS 0x4C4C474F32474F00ULL // "LLGO2GO\0"

typedef struct {
    llgo2_defer_entry* defers;
    int64_t            len;
    int64_t            cap;
    llgo2_defer_entry  inline_defers[4];
} llgo2_dyn_defer_list;

static void llgo2_eh_free_ex(llgo2_eh_exception* ex) {
    if (!ex) return;
    free(ex->snap_pcs);
    free(ex->snap_fps);
    free(ex);
}

static void llgo2_eh_cleanup(_Unwind_Reason_Code reason, struct _Unwind_Exception* ue) {
    (void)reason;
    llgo2_eh_free_ex((llgo2_eh_exception*)ue);
}

__attribute__((noinline))
static void llgo2_capture_panic_snap(llgo2_eh_exception* ex) {
    if (!ex) return;
    llgo2_capture_panic_snap_raw(ex->is_fault != 0, &ex->snap_pcs, &ex->snap_fps, &ex->snap_len);
}

static bool llgo2_try_inherit_repanic_snap(llgo2_eh_exception* ex, void* vtable, void* data) {
    if (!ex) return false;
    for (llgo2_eh_catch_slot* s = tls_eh_catch_top; s != NULL; s = s->prev) {
        if (!s->active || !s->ex) continue;
        llgo2_eh_exception* prev = s->ex;
        if (prev->recovered && !prev->is_goexit &&
            prev->val.vtable == vtable && prev->val.data == data &&
            prev->snap_pcs != NULL && prev->snap_len > 0) {
            return llgo2_clone_panic_snap(prev->snap_pcs, prev->snap_fps, prev->snap_len,
                                          &ex->snap_pcs, &ex->snap_fps, &ex->snap_len);
        }
    }
    return false;
}

static uintptr_t eh_read_encoded(const uint8_t** pp, uint8_t enc) {
    if (enc == 0xFFu) return 0; // DW_EH_PE_omit
    const uint8_t* base = *pp;
    uintptr_t val = 0;
    switch (enc & 0x0Fu) {
        case 0x00u: { uintptr_t v; memcpy(&v, *pp, sizeof(v)); *pp += sizeof(v); val = v; break; }
        case 0x01u: val = (uintptr_t)llgo2_read_uleb128(pp); break;
        case 0x02u: { uint16_t v; memcpy(&v, *pp, 2); *pp += 2; val = v; break; }
        case 0x03u: { uint32_t v; memcpy(&v, *pp, 4); *pp += 4; val = v; break; }
        case 0x04u: { uint64_t v; memcpy(&v, *pp, 8); *pp += 8; val = (uintptr_t)v; break; }
        case 0x09u: val = (uintptr_t)(intptr_t)llgo2_read_sleb128(pp); break;
        case 0x0Au: { int16_t v; memcpy(&v, *pp, 2); *pp += 2; val = (uintptr_t)(intptr_t)v; break; }
        case 0x0Bu: { int32_t v; memcpy(&v, *pp, 4); *pp += 4; val = (uintptr_t)(intptr_t)v; break; }
        case 0x0Cu: { int64_t v; memcpy(&v, *pp, 8); *pp += 8; val = (uintptr_t)v; break; }
        default: return 0;
    }
    if (val != 0) {
        if ((enc & 0x70u) == 0x10u) { // DW_EH_PE_pcrel
            val += (uintptr_t)base;
        }
        if ((enc & 0x80u) != 0) { // DW_EH_PE_indirect
            val = *(const uintptr_t*)val;
        }
    }
    return val;
}

_Unwind_Reason_Code __llgo2_eh_personality(
    int version,
    _Unwind_Action actions,
    uint64_t ex_class,
    struct _Unwind_Exception* ue,
    struct _Unwind_Context* ctx) {
    (void)ex_class;
    if (version != 1) return _URC_FATAL_PHASE1_ERROR;

    const uint8_t* lsda = (const uint8_t*)_Unwind_GetLanguageSpecificData(ctx);
    if (!lsda) return _URC_CONTINUE_UNWIND;

    uintptr_t func_start = _Unwind_GetRegionStart(ctx);
    uintptr_t ip = _Unwind_GetIP(ctx) - 1;

    const uint8_t* p = lsda;
    uint8_t lp_start_enc = *p++;
    uintptr_t lp_start = (lp_start_enc != 0xFFu) ? eh_read_encoded(&p, lp_start_enc) : func_start;

    uint8_t ttype_enc = *p++;
    if (ttype_enc != 0xFFu) {
        (void)llgo2_read_uleb128(&p); // skip ttype base offset (Go landingpads are catch-all)
    }

    uint8_t cs_enc = *p++;
    uintptr_t cs_len_total = (uintptr_t)llgo2_read_uleb128(&p);
    const uint8_t* cs_end = p + cs_len_total;

    const uint8_t* cs_begin = p;
    const uint8_t* action_table = cs_end;
    uintptr_t primary_catch_lp = 0;
    uintptr_t fallback_catch_lp = 0;
    while (p < cs_end) {
        uintptr_t cs_start = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_len   = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_lp    = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_act   = (uintptr_t)llgo2_read_uleb128(&p);
        if (cs_lp != 0 && cs_act != 0) {
            // Primary body eh.lpad uses `catch ptr null` (positive TypeInfo +1);
            // secondary defer-unwind stage landingpads use `filter [0 x ptr]`
            // (negative TypeInfo -1). Prefer primary eh.lpad for hardware faults.
            const uint8_t* act_p = action_table + (cs_act - 1);
            int64_t tfilter = llgo2_read_sleb128(&act_p);
            if (tfilter > 0) {
                if (primary_catch_lp == 0) primary_catch_lp = cs_lp;
            } else if (fallback_catch_lp == 0) {
                fallback_catch_lp = cs_lp;
            }
        }
        if (ip >= func_start + cs_start && ip < func_start + cs_start + cs_len) {
            if (cs_lp == 0) {
                continue;
            }
            if ((actions & _UA_SEARCH_PHASE) != 0) {
                return (cs_act != 0) ? _URC_HANDLER_FOUND : _URC_CONTINUE_UNWIND;
            }
            if ((actions & _UA_CLEANUP_PHASE) != 0) {
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(0), (uintptr_t)ue);
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(1), 1);
                _Unwind_SetIP(ctx, lp_start + cs_lp);
                return _URC_INSTALL_CONTEXT;
            }
            return _URC_CONTINUE_UNWIND;
        }
    }
    (void)cs_begin;
    uintptr_t first_catch_lp = primary_catch_lp ? primary_catch_lp : fallback_catch_lp;
    // Hardware fault recovery (debug.SetPanicOnFault): synchronous load/store
    // instructions are not LLVM `invoke` call-sites, so route them to this
    // function's catch-all defer landingpad if ip lies inside the function body.
    if (first_catch_lp != 0 && ue && ue->exception_class == LLGO2_EH_CLASS) {
        llgo2_eh_exception* ex = (llgo2_eh_exception*)ue;
        if (ex->is_fault && ip >= func_start) {
            if ((actions & _UA_SEARCH_PHASE) != 0) {
                return _URC_HANDLER_FOUND;
            }
            if ((actions & _UA_CLEANUP_PHASE) != 0) {
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(0), (uintptr_t)ue);
                _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(1), 1);
                _Unwind_SetIP(ctx, lp_start + first_catch_lp);
                return _URC_INSTALL_CONTEXT;
            }
        }
    }
    return _URC_CONTINUE_UNWIND;
}

void __llgo2_eh_enter_lpad(void* raw_slot, void* raw_ue, void* defer_fp, int32_t selector) {
    (void)selector;
    llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)raw_slot;
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ue;
    if (!s) return;
    if (!s->active) {
        __llgo2_tls.no_suspend_depth = s->saved_ns_depth;
        __llgo2_tls.no_suspend_expected = s->saved_ns_expected;
        __llgo2_dstack_unwind_to(s->saved_dstack_top);
        s->prev = tls_eh_catch_top;
        tls_eh_catch_top = s;
        s->active = 1;
        __llgo2_coro_nosuspend_enter();
    } else {
        if (s->ex && s->ex != ex) {
            llgo2_eh_free_ex(s->ex);
        }
        __llgo2_tls.no_suspend_depth = s->saved_ns_depth + 1;
        __llgo2_tls.no_suspend_expected = s->saved_ns_expected + 1;
        __llgo2_dstack_unwind_to(s->saved_dstack_top);
    }
    if (ex) {
        ex->is_fault = 0;
    }
    s->ex = ex;
    s->defer_fp = defer_fp;
}

static void llgo2_goexit_main_park(llgo2_eh_exception* ex) {
    llgo2_eh_free_ex(ex);
    llgo2_goexit_main_deadlock();
}

void __llgo2_eh_end_catch(void* raw_slot) {
    llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)raw_slot;
    if (!s || !s->active) return;
    if (tls_eh_catch_top == s) {
        tls_eh_catch_top = s->prev;
    } else {
        llgo2_eh_catch_slot** cur = &tls_eh_catch_top;
        while (*cur && *cur != s) cur = &(*cur)->prev;
        if (*cur == s) *cur = s->prev;
    }
    s->active = 0;
    __llgo2_coro_nosuspend_exit();
    llgo2_eh_exception* ex = s->ex;
    s->ex = NULL;
    if (!ex) return;
    if (ex->recovered) {
        llgo2_eh_free_ex(ex);
        return;
    }
    // Unrecovered panic or Goexit: continue unwinding to the enclosing Go defer frame.
    _Unwind_RaiseException(&ex->ue);
    if (ex->is_goexit) {
        llgo2_goexit_main_park(ex);
    }
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_eh_defer_push(void* raw_list, void* fv) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl || !fv) return;
    if (!dl->defers) {
        dl->defers = dl->inline_defers;
        dl->cap = 4;
    } else if (dl->len >= dl->cap) {
        int64_t new_cap = dl->cap * 2;
        int64_t byte_sz = new_cap * (int64_t)sizeof(llgo2_defer_entry);
        LLGO2_GC_ROOT1(fv);
        llgo2_defer_entry* nd = (llgo2_defer_entry*)__llgo2_alloc_gc(byte_sz, byte_sz, ~0ULL);
        LLGO2_GC_UNROOT1();
        if (!nd) {
            fprintf(stderr, "fatal error: out of memory growing defer list\n");
            abort();
        }
        int64_t copy_sz = dl->len * (int64_t)sizeof(llgo2_defer_entry);
        if (copy_sz > 0) {
            memcpy(nd, dl->defers, (size_t)copy_sz);
            llgo2_wb_range(nd, copy_sz);
        }
        llgo2_wb_ptr((void**)&dl->defers, nd);
        dl->defers = nd;
        dl->cap = new_cap;
    }
    llgo2_wb_ptr((void**)&dl->defers[dl->len].fv, fv);
    dl->defers[dl->len++].fv = fv;
}

void* __llgo2_eh_defer_pop(void* raw_list) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl || dl->len <= 0) {
        if (dl && dl->defers && dl->defers != dl->inline_defers) {
            llgo2_wb_ptr((void**)&dl->defers, NULL);
            dl->defers = NULL;
            dl->cap = 0;
        }
        return NULL;
    }
    int64_t idx = --dl->len;
    void* fv = dl->defers[idx].fv;
    llgo2_wb_ptr((void**)&dl->defers[idx].fv, NULL);
    dl->defers[idx].fv = NULL;
    if (dl->len == 0 && dl->defers != dl->inline_defers) {
        llgo2_wb_ptr((void**)&dl->defers, NULL);
        dl->defers = NULL;
        dl->cap = 0;
    }
    return fv;
}

typedef struct {
    llgo2_defer_entry* defers; // offset 0 -> GC-traced (ptrdata=8, bitmap=1)
    int64_t            len;
    int64_t            cap;
} llgo2_saved_dyn_defers;

void* __llgo2_eh_dyn_defer_save(void* raw_list) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl || dl->len <= 0 || !dl->defers) return NULL;
    llgo2_defer_entry* arr = dl->defers;
    int64_t len = dl->len;
    int64_t cap = dl->cap;
    if (arr == dl->inline_defers) {
        int64_t byte_sz = len * (int64_t)sizeof(llgo2_defer_entry);
        arr = (llgo2_defer_entry*)__llgo2_alloc_gc(byte_sz, byte_sz, ~0ULL);
        memcpy(arr, dl->inline_defers, (size_t)byte_sz);
        llgo2_wb_range(arr, byte_sz);
        cap = len;
    }
    LLGO2_GC_ROOT1(arr);
    llgo2_saved_dyn_defers* sv = (llgo2_saved_dyn_defers*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_saved_dyn_defers), (int64_t)sizeof(void*), 1ULL);
    llgo2_wb_ptr((void**)&sv->defers, arr);
    sv->defers = arr;
    sv->len = len;
    sv->cap = cap;
    LLGO2_GC_UNROOT1();
    llgo2_wb_ptr((void**)&dl->defers, NULL);
    dl->defers = NULL;
    dl->len = 0;
    dl->cap = 0;
    return sv;
}

void __llgo2_eh_dyn_defer_restore(void* raw_list, void* saved) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    llgo2_saved_dyn_defers* sv = (llgo2_saved_dyn_defers*)saved;
    if (!dl || !sv || sv->len <= 0 || !sv->defers) return;
    llgo2_wb_ptr((void**)&dl->defers, sv->defers);
    dl->defers = sv->defers;
    dl->len = sv->len;
    dl->cap = sv->cap;
}

void __llgo2_eh_coro_defer_push(void* coro_frame, void* fv) {
    if (!coro_frame || !fv) return;
    CORO_DEFERS_LOCK();
    llgo2_coro_defer_slot* slot = llgo2_coro_defer_get_or_insert_locked(coro_frame);
    if (slot) {
        if (slot->len >= slot->cap) {
            int64_t ncap = slot->cap > 0 ? slot->cap * 2 : 4;
            llgo2_defer_entry* nd = (llgo2_defer_entry*)realloc(slot->defers, (size_t)ncap * sizeof(llgo2_defer_entry));
            if (!nd) {
                CORO_DEFERS_UNLOCK();
                fprintf(stderr, "fatal error: out of memory growing coro defer stack\n");
                abort();
            }
            slot->defers = nd;
            slot->cap = ncap;
        }
        slot->defers[slot->len++].fv = fv;
    }
    CORO_DEFERS_UNLOCK();
}

void __llgo2_eh_foreign_defer_push(void* raw_target, void* fv) {
    if (!raw_target || !fv) return;
    uintptr_t p = (uintptr_t)raw_target;
    if (p & 1) {
        __llgo2_eh_coro_defer_push((void*)(p & ~(uintptr_t)1), fv);
    } else {
        __llgo2_eh_defer_push(raw_target, fv);
    }
}

void* __llgo2_eh_coro_defer_pop(void* coro_frame) {
    if (!coro_frame) return NULL;
    void* fv = NULL;
    CORO_DEFERS_LOCK();
    llgo2_coro_defer_slot* slot = llgo2_coro_defer_find_locked(coro_frame);
    if (slot) {
        if (slot->len > 0) {
            fv = slot->defers[--slot->len].fv;
        }
        if (slot->len == 0) {
            free(slot->defers);
            llgo2_coro_defer_tombstone_locked(slot);
        }
    }
    CORO_DEFERS_UNLOCK();
    return fv;
}

void __llgo2_panic_throw(void* vtable, void* data) {
#ifdef __APPLE__
    static _Atomic int g_trace_panic = -1;
    int tp = atomic_load_explicit(&g_trace_panic, memory_order_relaxed);
    if (__builtin_expect(tp < 0, 0)) {
        const char* ev = getenv("LLGO2_TRACE_PANIC");
        tp = (ev != NULL && ev[0] != '\0') ? 1 : 0;
        atomic_store_explicit(&g_trace_panic, tp, memory_order_relaxed);
    }
    if (__builtin_expect(tp != 0, 0)) {
        void* frames[32];
        int nf = backtrace(frames, 32);
        backtrace_symbols_fd(frames, nf, 2);
    }
#endif
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) llgo2_panic_abort(vtable, data);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = vtable;
    ex->val.data = data;
    ex->recovered = 0;
    if (!llgo2_try_inherit_repanic_snap(ex, vtable, data)) {
        llgo2_capture_panic_snap(ex);
    }
    _Unwind_RaiseException(&ex->ue);
    llgo2_panic_abort_ex(vtable, data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_goexit(void) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) abort();
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->is_goexit = 1;
    _Unwind_RaiseException(&ex->ue);
    llgo2_goexit_main_park(ex);
}

void __llgo2_eh_coro_handle_exit(void* raw_ue) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ue;
    if (!ex) return;
    if (ex->is_goexit) {
        llgo2_eh_free_ex(ex);
        return;
    }
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_panic_finish(void* raw_frame) {
    __llgo2_eh_end_catch(raw_frame);
}

#endif // LLGO2_USE_DWARF_EH (unwind implementation; runtime error helpers below are shared)

#if defined(_WIN32) && defined(__x86_64__)
// Win64 C ABI uses hidden sret in %rcx for 16B structs, whereas LLVM Go
// interface calls pass receiver in %rcx and return {ptr, i64} in (%rax, %rdx).
extern void llgo2_c_rterr_Error_win64(void);
__asm__(
    ".text\n"
    ".p2align 4\n"
    "llgo2_c_rterr_Error_win64:\n"
    "  testq %rcx, %rcx\n"
    "  jz 1f\n"
    "  movq 0(%rcx), %rax\n"
    "  movq 8(%rcx), %rdx\n"
    "  retq\n"
    "1:\n"
    "  xorl %eax, %eax\n"
    "  xorl %edx, %edx\n"
    "  retq\n"
);
#define LLGO2_RTERR_ERROR_FN     ((void*)llgo2_c_rterr_Error_win64)
#define LLGO2_ADDRRTERR_ERROR_FN ((void*)llgo2_c_rterr_Error_win64)
#else
static llgo2_string llgo2_c_rterr_Error(void* data) {
    if (!data) {
        llgo2_string empty = {NULL, 0};
        return empty;
    }
    return *(const llgo2_string*)data;
}
#define LLGO2_RTERR_ERROR_FN     ((void*)llgo2_c_rterr_Error)
#define LLGO2_ADDRRTERR_ERROR_FN ((void*)llgo2_c_addrrterr_Error)
#endif

static void llgo2_c_rterr_RuntimeError(void* data) {
    (void)data;
}

LLGO2_RT_DEF void panic_throw_c_runtime_error(const char* msg) {
    static const llgo2_rmethod err_methods[2] = {
        {"Error()(string)", 15, LLGO2_RTERR_ERROR_FN, LLGO2_RTERR_ERROR_FN},
        {"RuntimeError()()", 16, (void*)llgo2_c_rterr_RuntimeError, (void*)llgo2_c_rterr_RuntimeError},
    };
    static const struct {
        llgo2_rtype_meta meta;
        llgo2_rtype      rt;
    } err_rtype = {
        {LLGO2_RTYPE_MAGIC, 0x5254455252ULL, "runtime.errorString", 19, err_methods, 2},
        {16, 8, 0x52544552u, 4, 8, 8, 24, NULL, NULL, 0, 0},
    };
    llgo2_string* s = (llgo2_string*)__llgo2_alloc_gc(sizeof(llgo2_string), 8, 1);
    LLGO2_GC_ROOT1(s);
    size_t n = msg ? strlen(msg) : 0;
    char* copy = (char*)__llgo2_alloc_gc((int64_t)n + 1, 0, 0);
    if (n > 0) memcpy(copy, msg, n);
    copy[n] = '\0';
    s->data = copy;
    s->len = (int64_t)n;
    LLGO2_GC_UNROOT1();
    __llgo2_panic_throw((void*)&err_rtype.rt, s);
}

LLGO2_PANIC_FN void __llgo2_panic_wrap(void) {
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    void* ret = __builtin_return_address(0);
    if (ret) {
        char name[256];
        uintptr_t ent = 0;
        if (__llgo2_dladdr_name((uintptr_t)ret - 1u, name, (int64_t)sizeof(name), &ent) > 0) {
            size_t n = strlen(name);
            if (n > 6 && strcmp(name + n - 6, "$iface") == 0) {
                size_t full_len = n - 6;
                size_t last_dot = full_len;
                for (size_t i = full_len; i > 0; i--) {
                    if (name[i - 1] == '.') {
                        last_dot = i - 1;
                        break;
                    }
                }
                const char* short_typ = name;
                size_t short_len = full_len;
                if (last_dot < full_len) {
                    size_t prev_dot = 0;
                    bool found_prev = false;
                    for (size_t i = last_dot; i > 0; i--) {
                        if (name[i - 1] == '.') {
                            prev_dot = i - 1;
                            found_prev = true;
                            break;
                        }
                    }
                    if (found_prev) {
                        short_typ = name + prev_dot + 1;
                        short_len = last_dot - (prev_dot + 1);
                    } else {
                        short_typ = name;
                        short_len = last_dot;
                    }
                }
                char buf[512];
                snprintf(buf, sizeof(buf), "value method %.*s called using nil *%.*s pointer",
                         (int)full_len, name, (int)short_len, short_typ);
                panic_throw_c_runtime_error(buf);
            }
        }
    }
#endif
    panic_throw_c_runtime_error("value method called using nil pointer");
}

typedef struct {
    llgo2_string msg;
    uintptr_t    addr;
} llgo2_c_addr_err;

#if !(defined(_WIN32) && defined(__x86_64__))
static llgo2_string llgo2_c_addrrterr_Error(void* data) {
    if (!data) {
        llgo2_string empty = {NULL, 0};
        return empty;
    }
    return ((const llgo2_c_addr_err*)data)->msg;
}
#endif

static uintptr_t llgo2_c_addrrterr_Addr(void* data) {
    return data ? ((const llgo2_c_addr_err*)data)->addr : 0;
}

__attribute__((noinline))
void __llgo2_panic_fault(uintptr_t fault_addr) {
    static const llgo2_rmethod err_methods[3] = {
        {"Addr()(uintptr)", 15, (void*)llgo2_c_addrrterr_Addr, (void*)llgo2_c_addrrterr_Addr},
        {"Error()(string)", 15, LLGO2_ADDRRTERR_ERROR_FN, LLGO2_ADDRRTERR_ERROR_FN},
        {"RuntimeError()()", 16, (void*)llgo2_c_rterr_RuntimeError, (void*)llgo2_c_rterr_RuntimeError},
    };
    static const struct {
        llgo2_rtype_meta meta;
        llgo2_rtype      rt;
    } addr_err_rtype = {
        {LLGO2_RTYPE_MAGIC, 0x525441455252ULL, "runtime.errorAddressString", 26, err_methods, 3},
        {24, 8, 0x52544145u, 4, 8, 8, 25, NULL, NULL, 0, 0},
    };
    char buf[128];
    if (fault_addr < 0x1000u) {
        snprintf(buf, sizeof(buf), "runtime error: invalid memory address or nil pointer dereference");
    } else {
        snprintf(buf, sizeof(buf), "runtime error: invalid memory address or nil pointer dereference (fault 0x%llx)",
                 (unsigned long long)fault_addr);
    }
    llgo2_c_addr_err* ae = (llgo2_c_addr_err*)__llgo2_alloc_gc(sizeof(llgo2_c_addr_err), 8, 1);
    LLGO2_GC_ROOT1(ae);
    size_t n = strlen(buf);
    char* copy = (char*)__llgo2_alloc_gc((int64_t)n + 1, 0, 0);
    memcpy(copy, buf, n + 1);
    ae->msg.data = copy;
    ae->msg.len = (int64_t)n;
    ae->addr = fault_addr;
    LLGO2_GC_UNROOT1();
#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) llgo2_panic_abort((void*)&addr_err_rtype.rt, ae);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = (void*)&addr_err_rtype.rt;
    ex->val.data = ae;
    ex->recovered = 0;
    ex->is_fault = 1;
    llgo2_capture_panic_snap(ex);
    _Unwind_RaiseException(&ex->ue);
    llgo2_panic_abort_ex((void*)&addr_err_rtype.rt, ae, ex->snap_pcs, ex->snap_len);
#else
    __llgo2_panic_throw((void*)&addr_err_rtype.rt, ae);
#endif
}

LLGO2_PANIC_FN void __llgo2_panic_shift(void) {
    panic_throw_c_runtime_error("runtime error: negative shift amount");
}

static const char* rtype_pkg_path(const llgo2_rtype* rt, size_t* out_len) {
    *out_len = 0;
    if (!rt) return NULL;
    if ((rt->kind & 0x1Fu) == 25) {
        const uint8_t* pp = *(const uint8_t* const*)((const uint8_t*)rt + 48);
        return rtype_decode_abi_name(pp, out_len);
    }
    llgo2_abi_uncommon* ut = rtype_get_uncommon((llgo2_rtype*)rt);
    if (ut && ut->pkg_path != 0) {
        const uint8_t* pp = (const uint8_t*)__llgo2_reflect_resolve_off((void*)rt, ut->pkg_path);
        return rtype_decode_abi_name(pp, out_len);
    }
    return NULL;
}

void __attribute__((weak)) LLGO2_VIS_DEFAULT __llgo2_go_panic_type_assert(const char* ptr, int64_t len) {
    (void)ptr;
    (void)len;
}

static void panic_throw_type_assert_error(const char* msg) {
    __llgo2_go_panic_type_assert(msg, (int64_t)strlen(msg));
    panic_throw_c_runtime_error(msg);
}

LLGO2_COLD_SIZE
LLGO2_PANIC_FN void __llgo2_panic_type_assert(const char* iface_name, const void* actual_rt_raw, const char* target_name,
                               const char** req_names, const int64_t* req_lens, int64_t num_req,
                               const void* target_rt_raw) {
    const llgo2_rtype* rt = (const llgo2_rtype*)actual_rt_raw;
    const char* iname = (iface_name && iface_name[0]) ? iface_name : "interface {}";
    const char* tname = (target_name && target_name[0]) ? target_name : "interface {}";
    char buf[512];
    if (!rt) {
        snprintf(buf, sizeof(buf), "interface conversion: %s is nil, not %s", iname, tname);
        panic_throw_type_assert_error(buf);
    }
    const llgo2_rtype_meta* meta = rtype_get_meta(rt);
    int64_t aname_len = 0;
    const char* aname_raw = llgo2_rtype_meta_name(meta, &aname_len);
    const char* aname = (aname_raw && aname_len > 0) ? aname_raw : "unknown";
    if (num_req > 0 && req_names && req_lens) {
        llgo2_ensure_rtti_materialized();
        const char* missing = NULL;
        int64_t missing_len = 0;
        for (int64_t i = 0; i < num_req; i++) {
            bool found = false;
            if (meta) {
                int64_t nm = llgo2_rmethod_count(meta->num_methods);
                for (int64_t j = 0; j < nm; j++) {
                    const char* rm_name = NULL;
                    int64_t rm_len = 0;
                    llgo2_rmethod_get(meta->methods, meta->num_methods, j, &rm_name, &rm_len, NULL, NULL);
                    if (rm_len == req_lens[i] && rm_name &&
                        memcmp(rm_name, req_names[i], (size_t)req_lens[i]) == 0) {
                        found = true;
                        break;
                    }
                }
            }
            if (!found) {
                missing = req_names[i];
                missing_len = req_lens[i];
                break;
            }
        }
        char mshort[128] = "method";
        if (missing && missing_len > 0) {
            int64_t cut = missing_len;
            for (int64_t k = 0; k < missing_len; k++) {
                if (missing[k] == '(') { cut = k; break; }
            }
            int64_t start = 0;
            for (int64_t k = 0; k < cut; k++) {
                if (missing[k] == '.') start = k + 1;
            }
            int64_t mlen = cut - start;
            if (mlen > (int64_t)sizeof(mshort) - 1) mlen = (int64_t)sizeof(mshort) - 1;
            if (mlen > 0) {
                memcpy(mshort, missing + start, (size_t)mlen);
                mshort[mlen] = '\0';
            }
        }
        snprintf(buf, sizeof(buf), "interface conversion: %s is not %s: missing method %s", aname, tname, mshort);
        panic_throw_type_assert_error(buf);
    }
    if (strcmp(aname, tname) == 0) {
        size_t aplen = 0, tplen = 0;
        const char* ap = rtype_pkg_path(rt, &aplen);
        const char* tp = rtype_pkg_path((const llgo2_rtype*)target_rt_raw, &tplen);
        const char* why = (target_rt_raw != NULL &&
            (aplen != tplen || (aplen > 0 && (!ap || !tp || memcmp(ap, tp, aplen) != 0))))
            ? "types from different packages"
            : "types from different scopes";
        snprintf(buf, sizeof(buf), "interface conversion: %s is %s, not %s (%s)", iname, aname, tname, why);
        panic_throw_type_assert_error(buf);
    }
    snprintf(buf, sizeof(buf), "interface conversion: %s is %s, not %s", iname, aname, tname);
    panic_throw_type_assert_error(buf);
}

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH
void __llgo2_recover(llgo2_iface* out, void* caller_fp) {
    out->vtable = NULL;
    out->data = NULL;
    llgo2_eh_catch_slot* s = tls_eh_catch_top;
    // Skip already-recovered catch slots so sequential panics inside deferred calls
    // expose the enclosing unrecovered panic (Go test/recover1.go test6) while
    // never looking past an active unrecovered inner panic (test7).
    while (s && (!s->ex || s->ex->recovered)) {
        s = s->prev;
    }
    if (s && s->ex && !s->ex->recovered && !s->ex->is_goexit) {
        if (s->defer_fp != NULL) {
            if (!llgo2_fp_is_direct_defer(caller_fp, __builtin_return_address(0), s->defer_fp, NULL)) return;
        }
        s->ex->recovered = 1;
        *out = s->ex->val;
    }
}

void __llgo2_recover_deferred(llgo2_iface* out, void* defer_rec_fp) {
    out->vtable = NULL;
    out->data = NULL;
    if (!defer_rec_fp) return;
    // defer_rec$N runs as a deferred call of enclosing func F. Its parent FP is F's FP;
    // `defer recover()` inside F can recover an outer panic ONLY if F itself is running
    // as a direct deferred call of the panicking frame (Go test/recover1.go test5/test6).
    void* enclosing_fp = ((void**)defer_rec_fp)[0];
    if (!enclosing_fp) return;
    __llgo2_recover(out, enclosing_fp);
}

void __llgo2_recover_inline(llgo2_iface* out, void* raw_slot) {
    out->vtable = NULL;
    out->data = NULL;
    llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)raw_slot;
    if (s && s->active && s->ex && !s->ex->recovered && !s->ex->is_goexit) {
        s->ex->recovered = 1;
        *out = s->ex->val;
    }
}


#endif // LLGO2_USE_DWARF_EH
