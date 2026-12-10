// Fallback setjmp/longjmp panic/defer/recover unwinding for non-DWARF targets
// (Wasm, Windows, bare-metal). Compiles to an empty object on DWARF-EH targets.

#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH

#if LLGO2_HAS_OS
#if LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__))
// Self-contained 12-instruction ARM64 setjmp/longjmp: avoids UCRT _setjmpex/RtlUnwindEx
// and works identically across MinGW clangarm64 and MSVC toolchains.
typedef uint64_t llgo2_jmp_buf[24];
extern int  __llgo2_setjmp(void* buf) __attribute__((returns_twice));
extern void __llgo2_longjmp(void* buf, int val) __attribute__((noreturn));
__asm__(
    ".text\n"
    ".p2align 2\n"
    ".globl __llgo2_setjmp\n"
    "__llgo2_setjmp:\n"
    "  stp x19, x20, [x0, #0]\n"
    "  stp x21, x22, [x0, #16]\n"
    "  stp x23, x24, [x0, #32]\n"
    "  stp x25, x26, [x0, #48]\n"
    "  stp x27, x28, [x0, #64]\n"
    "  stp x29, x30, [x0, #80]\n"
    "  mov x9, sp\n"
    "  str x9, [x0, #96]\n"
    "  stp d8,  d9,  [x0, #104]\n"
    "  stp d10, d11, [x0, #120]\n"
    "  stp d12, d13, [x0, #136]\n"
    "  stp d14, d15, [x0, #152]\n"
    "  mov w0, #0\n"
    "  ret\n"
    ".p2align 2\n"
    ".globl __llgo2_longjmp\n"
    "__llgo2_longjmp:\n"
    "  ldp x19, x20, [x0, #0]\n"
    "  ldp x21, x22, [x0, #16]\n"
    "  ldp x23, x24, [x0, #32]\n"
    "  ldp x25, x26, [x0, #48]\n"
    "  ldp x27, x28, [x0, #64]\n"
    "  ldp x29, x30, [x0, #80]\n"
    "  ldr x9, [x0, #96]\n"
    "  mov sp, x9\n"
    "  ldp d8,  d9,  [x0, #104]\n"
    "  ldp d10, d11, [x0, #120]\n"
    "  ldp d12, d13, [x0, #136]\n"
    "  ldp d14, d15, [x0, #152]\n"
    "  cmp w1, #0\n"
    "  cinc w0, w1, eq\n"
    "  ret\n"
);
#define LLGO2_SETJMP(buf)      __llgo2_setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  __llgo2_longjmp((buf), (v))
#elif LLGO2_HAS_WINDOWS && defined(__x86_64__)
// Self-contained Win64 setjmp/longjmp: avoids UCRT _setjmpex/RtlUnwindEx and
// saves all Win64 non-volatile GPRs + XMM6-XMM15 (30 x 8 = 240 bytes).
typedef uint64_t llgo2_jmp_buf[30];
extern int  __llgo2_setjmp(void* buf) __attribute__((returns_twice));
extern void __llgo2_longjmp(void* buf, int val) __attribute__((noreturn));
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl __llgo2_setjmp\n"
    "__llgo2_setjmp:\n"
    "  movq %rbx, 0(%rcx)\n"
    "  movq %rbp, 8(%rcx)\n"
    "  movq %rdi, 16(%rcx)\n"
    "  movq %rsi, 24(%rcx)\n"
    "  movq %r12, 32(%rcx)\n"
    "  movq %r13, 40(%rcx)\n"
    "  movq %r14, 48(%rcx)\n"
    "  movq %r15, 56(%rcx)\n"
    "  leaq 8(%rsp), %rax\n"
    "  movq %rax, 64(%rcx)\n"
    "  movq (%rsp), %rax\n"
    "  movq %rax, 72(%rcx)\n"
    "  movdqu %xmm6,  80(%rcx)\n"
    "  movdqu %xmm7,  96(%rcx)\n"
    "  movdqu %xmm8,  112(%rcx)\n"
    "  movdqu %xmm9,  128(%rcx)\n"
    "  movdqu %xmm10, 144(%rcx)\n"
    "  movdqu %xmm11, 160(%rcx)\n"
    "  movdqu %xmm12, 176(%rcx)\n"
    "  movdqu %xmm13, 192(%rcx)\n"
    "  movdqu %xmm14, 208(%rcx)\n"
    "  movdqu %xmm15, 224(%rcx)\n"
    "  xorl %eax, %eax\n"
    "  retq\n"
    ".p2align 4\n"
    ".globl __llgo2_longjmp\n"
    "__llgo2_longjmp:\n"
    "  movq 0(%rcx), %rbx\n"
    "  movq 8(%rcx), %rbp\n"
    "  movq 16(%rcx), %rdi\n"
    "  movq 24(%rcx), %rsi\n"
    "  movq 32(%rcx), %r12\n"
    "  movq 40(%rcx), %r13\n"
    "  movq 48(%rcx), %r14\n"
    "  movq 56(%rcx), %r15\n"
    "  movdqu 80(%rcx),  %xmm6\n"
    "  movdqu 96(%rcx),  %xmm7\n"
    "  movdqu 112(%rcx), %xmm8\n"
    "  movdqu 128(%rcx), %xmm9\n"
    "  movdqu 144(%rcx), %xmm10\n"
    "  movdqu 160(%rcx), %xmm11\n"
    "  movdqu 176(%rcx), %xmm12\n"
    "  movdqu 192(%rcx), %xmm13\n"
    "  movdqu 208(%rcx), %xmm14\n"
    "  movdqu 224(%rcx), %xmm15\n"
    "  movl %edx, %eax\n"
    "  testl %eax, %eax\n"
    "  jnz 1f\n"
    "  movl $1, %eax\n"
    "1:\n"
    "  movq 64(%rcx), %rsp\n"
    "  jmpq *72(%rcx)\n"
);
#define LLGO2_SETJMP(buf)      __llgo2_setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  __llgo2_longjmp((buf), (v))
#elif defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
typedef jmp_buf llgo2_jmp_buf;
#define LLGO2_SETJMP(buf)      _setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  _longjmp((buf), (v))
#else
typedef jmp_buf llgo2_jmp_buf;
#define LLGO2_SETJMP(buf)      setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  longjmp((buf), (v))
#endif
#endif

typedef struct llgo2_panic_frame {
    struct llgo2_panic_frame* prev;
    llgo2_gc_frame*           saved_gc_frame;
    llgo2_dstack_frame*       saved_dstack_top;
    llgo2_iface               val;
    llgo2_defer_entry*        defers;
    int64_t                   defers_len;
    int64_t                   defers_cap;
    uint8_t                   panicking;
    uint8_t                   recovered;
    uint8_t                   in_defer_drain;
    uint8_t                   is_goexit;
    uint8_t                   in_inline_defer;
    uint8_t                   _pad[3];
    int32_t                   saved_ns_depth;
    int32_t                   saved_ns_expected;
    llgo2_defer_entry         inline_defers[4];
#if LLGO2_HAS_WINDOWS
    void*                     defer_fp;
    void*                     drain_fp;
    uintptr_t*                snap_pcs;
    uintptr_t*                snap_fps;
    int64_t                   snap_len;
#endif
#if LLGO2_HAS_OS
    llgo2_jmp_buf             jbuf;
    llgo2_jmp_buf             drain_jbuf;
#endif
} llgo2_panic_frame;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(llgo2_panic_frame) <= 96u * sizeof(uint64_t), "llgo2_panic_frame exceeds 768B LLVM alloca");
#if UINTPTR_MAX > 0xFFFFFFFFu
_Static_assert(offsetof(llgo2_panic_frame, saved_dstack_top) == 16, "llgo2_panic_frame.saved_dstack_top ABI offset");
#endif
#endif

static inline void sjlj_free_snap(llgo2_panic_frame* f) {
#if LLGO2_HAS_WINDOWS
    if (f) {
        free(f->snap_pcs);
        free(f->snap_fps);
        f->snap_pcs = NULL;
        f->snap_fps = NULL;
        f->snap_len = 0;
    }
#else
    (void)f;
#endif
}

static __attribute__((always_inline)) inline void* sjlj_caller_fp(void) {
#if LLGO2_HAS_WINDOWS && defined(__x86_64__)
    uintptr_t pcs[2];
    uintptr_t fps[2];
    if (llgo2_win64_walk_frames(pcs, fps, 2) >= 2) {
        return (void*)fps[1];
    }
#elif LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__))
    void* fp = __builtin_frame_address(0);
    if (fp && (((uintptr_t)fp & 7u) == 0)) {
        return ((void**)fp)[0];
    }
#endif
    return NULL;
}

static inline void sjlj_clear_defers(llgo2_panic_frame* f) {
    if (f && f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
}

#if LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
__attribute__((noinline))
static void sjlj_capture_panic_snap(llgo2_panic_frame* f) {
    if (!f) return;
    sjlj_free_snap(f);
    llgo2_capture_panic_snap_raw(true, &f->snap_pcs, &f->snap_fps, &f->snap_len);
}

static bool sjlj_try_inherit_repanic_snap(void* vtable, void* data,
                                          uintptr_t** out_pcs, uintptr_t** out_fps,
                                          int64_t* out_len) {
    for (llgo2_panic_frame* prev = (llgo2_panic_frame*)__llgo2_tls.eh_catch_top;
         prev != NULL; prev = prev->prev) {
        if (prev->panicking && prev->recovered && !prev->is_goexit &&
            prev->val.vtable == vtable && prev->val.data == data &&
            prev->snap_pcs != NULL && prev->snap_len > 0) {
            return llgo2_clone_panic_snap(prev->snap_pcs, prev->snap_fps, prev->snap_len,
                                          out_pcs, out_fps, out_len);
        }
    }
    return false;
}
#endif

static inline llgo2_panic_frame* sjlj_panic_top_get(void) {
    return (llgo2_panic_frame*)__llgo2_tls.eh_catch_top;
}
static inline void sjlj_panic_top_set(llgo2_panic_frame* f) {
    __llgo2_tls.eh_catch_top = (void*)f;
}

LLGO2_RT_DEF void __llgo2_sjlj_panic_gc_mark(void* top, void* wl_ptr, void (*mark_fn)(void*, void*)) {
    for (llgo2_panic_frame* f = (llgo2_panic_frame*)top; f != NULL; f = f->prev) {
        if (f->panicking) {
            if (f->val.vtable) mark_fn(wl_ptr, f->val.vtable);
            if (f->val.data) mark_fn(wl_ptr, f->val.data);
        }
        if (f->defers != NULL) {
            for (int64_t i = 0; i < f->defers_len; i++) {
                if (f->defers[i].fv) mark_fn(wl_ptr, f->defers[i].fv);
            }
        }
    }
}

static LLGO2_TLS void*              tls_goexit_jbuf = NULL;
static LLGO2_TLS llgo2_gc_frame*    tls_goexit_gc_frame = NULL;

LLGO2_RT_DEF LLGO2_SCHED_TRAMP int32_t llgo2_sjlj_run_coro_step(llgo2_coro* c, bool is_entry) {
#if LLGO2_HAS_OS
    llgo2_jmp_buf jb;
    void* prev_jb = tls_goexit_jbuf;
    llgo2_gc_frame* prev_gc = tls_goexit_gc_frame;
    llgo2_panic_frame* prev_ptop = sjlj_panic_top_get();
    tls_goexit_jbuf = (void*)&jb;
    tls_goexit_gc_frame = __llgo2_tls.gc_frame;
    int32_t rc = 0;
    if (LLGO2_SETJMP(jb) == 0) {
        if (is_entry) {
            rc = c->entry_fn(c->arg_ptr);
        } else {
            llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)c->frame;
            rc = h->resume_fn(c->frame, NULL);
        }
    } else {
        // Caught runtime.Goexit() cleanly!
        __llgo2_tls.gc_frame = tls_goexit_gc_frame;
        __llgo2_tls.susp_frame = NULL;
        sjlj_panic_top_set(prev_ptop);
        rc = 0;
    }
    tls_goexit_jbuf = prev_jb;
    tls_goexit_gc_frame = prev_gc;
    return rc;
#else
    if (is_entry) return c->entry_fn(c->arg_ptr);
    llgo2_coro_frame_hdr* h = (llgo2_coro_frame_hdr*)c->frame;
    return h->resume_fn(c->frame, NULL);
#endif
}

__attribute__((noinline))
void* __llgo2_coro_panic_enter(void* raw_frame, void* coro_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
    if (coro_frame) {
        CORO_DEFERS_LOCK();
        llgo2_coro_defer_slot* slot = llgo2_coro_defer_find_locked(coro_frame);
        if (slot) {
            f->defers = slot->defers;
            f->defers_len = slot->len;
            f->defers_cap = slot->cap;
            llgo2_coro_defer_tombstone_locked(slot);
        }
        CORO_DEFERS_UNLOCK();
    }
#if LLGO2_HAS_WINDOWS
    f->defer_fp = sjlj_caller_fp();
#endif
    f->saved_gc_frame = __llgo2_tls.gc_frame;
    f->saved_dstack_top = __llgo2_tls.dstack_top;
    f->saved_ns_depth = __llgo2_tls.no_suspend_depth;
    f->saved_ns_expected = __llgo2_tls.no_suspend_expected;
    f->prev = sjlj_panic_top_get();
    sjlj_panic_top_set(f);
#if LLGO2_HAS_OS
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

void __llgo2_coro_panic_suspend(void* raw_frame, void* coro_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
    if (coro_frame && f->defers && f->defers_len > 0) {
        llgo2_defer_entry* saved = f->defers;
        int64_t saved_cap = f->defers_cap;
        if (saved == f->inline_defers) {
            saved = (llgo2_defer_entry*)malloc((size_t)f->defers_len * sizeof(llgo2_defer_entry));
            if (!saved) {
                fprintf(stderr, "fatal error: out of memory saving coro defer stack\n");
                abort();
            }
            memcpy(saved, f->inline_defers, (size_t)f->defers_len * sizeof(llgo2_defer_entry));
            saved_cap = f->defers_len;
        }
        CORO_DEFERS_LOCK();
        llgo2_coro_defer_slot* slot = llgo2_coro_defer_get_or_insert_locked(coro_frame);
        if (slot) {
            slot->defers = saved;
            slot->len = f->defers_len;
            slot->cap = saved_cap;
        }
        CORO_DEFERS_UNLOCK();
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    } else if (f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    sjlj_free_snap(f);
    if (sjlj_panic_top_get() == f) {
        sjlj_panic_top_set(f->prev);
    }
}

__attribute__((noinline))
void* __llgo2_panic_push(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
#if LLGO2_HAS_WINDOWS
    f->defer_fp = sjlj_caller_fp();
#endif
    f->saved_gc_frame = __llgo2_tls.gc_frame;
    f->saved_dstack_top = __llgo2_tls.dstack_top;
    f->saved_ns_depth = __llgo2_tls.no_suspend_depth;
    f->saved_ns_expected = __llgo2_tls.no_suspend_expected;
    f->prev = sjlj_panic_top_get();
    sjlj_panic_top_set(f);
#if LLGO2_HAS_OS
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

// Re-arms a zero-initialized panic frame after coro.dispatch has already restored
// any dynamic defers into f->defers, without wiping f->defers/defers_len/defers_cap.
__attribute__((noinline))
void* __llgo2_panic_push_resume(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    f->panicking = 0;
    f->recovered = 0;
    f->in_defer_drain = 0;
    f->is_goexit = 0;
    f->in_inline_defer = 0;
#if LLGO2_HAS_WINDOWS
    f->defer_fp = sjlj_caller_fp();
    f->drain_fp = NULL;
    f->snap_pcs = NULL;
    f->snap_fps = NULL;
    f->snap_len = 0;
#endif
    f->saved_gc_frame = __llgo2_tls.gc_frame;
    f->saved_dstack_top = __llgo2_tls.dstack_top;
    f->saved_ns_depth = __llgo2_tls.no_suspend_depth;
    f->saved_ns_expected = __llgo2_tls.no_suspend_expected;
    f->prev = sjlj_panic_top_get();
    sjlj_panic_top_set(f);
#if LLGO2_HAS_OS
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

void __llgo2_defer_push(void* raw_frame, void* fv) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f || !fv) return;
    if (!f->defers) {
        f->defers = f->inline_defers;
        f->defers_cap = 4;
    } else if (f->defers_len >= f->defers_cap) {
        int64_t new_cap = f->defers_cap * 2;
        llgo2_defer_entry* nd = NULL;
        if (f->defers == f->inline_defers) {
            nd = (llgo2_defer_entry*)malloc((size_t)new_cap * sizeof(llgo2_defer_entry));
            if (nd) memcpy(nd, f->inline_defers, (size_t)f->defers_len * sizeof(llgo2_defer_entry));
        } else {
            nd = (llgo2_defer_entry*)realloc(f->defers, (size_t)new_cap * sizeof(llgo2_defer_entry));
        }
        if (!nd) {
            fprintf(stderr, "fatal error: out of memory growing defer stack\n");
            abort();
        }
        f->defers = nd;
        f->defers_cap = new_cap;
    }
    llgo2_wb_ptr((void**)&f->defers[f->defers_len].fv, fv);
    f->defers[f->defers_len].fv = fv;
    f->defers_len++;
}

typedef struct {
    llgo2_defer_entry* defers; // offset 0 -> GC-traced (ptrdata=8, bitmap=1)
    int64_t            len;
    int64_t            cap;
} llgo2_sjlj_saved_defers;

void* __llgo2_eh_dyn_defer_save(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f || f->defers_len <= 0 || !f->defers) return NULL;
    int64_t len = f->defers_len;
    int64_t byte_sz = len * (int64_t)sizeof(llgo2_defer_entry);
    llgo2_defer_entry* arr = (llgo2_defer_entry*)__llgo2_alloc_gc(byte_sz, byte_sz, ~0ULL);
    memcpy(arr, f->defers, (size_t)byte_sz);
    if (f->defers != f->inline_defers) {
        free(f->defers);
    }
    f->defers = NULL;
    f->defers_len = 0;
    f->defers_cap = 0;
    LLGO2_GC_ROOT1(arr);
    llgo2_sjlj_saved_defers* sv = (llgo2_sjlj_saved_defers*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_sjlj_saved_defers), (int64_t)sizeof(void*), 1ULL);
    sv->defers = arr;
    sv->len = len;
    sv->cap = len;
    LLGO2_GC_UNROOT1();
    return sv;
}

void __llgo2_eh_dyn_defer_restore(void* raw_frame, void* saved) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    llgo2_sjlj_saved_defers* sv = (llgo2_sjlj_saved_defers*)saved;
    if (!f || !sv || sv->len <= 0 || !sv->defers) return;
    int64_t len = sv->len;
    if (len <= 4) {
        memcpy(f->inline_defers, sv->defers, (size_t)len * sizeof(llgo2_defer_entry));
        f->defers = f->inline_defers;
        f->defers_len = len;
        f->defers_cap = 4;
    } else {
        llgo2_defer_entry* copy = (llgo2_defer_entry*)malloc((size_t)len * sizeof(llgo2_defer_entry));
        if (!copy) {
            fprintf(stderr, "fatal error: out of memory restoring coro defer stack\n");
            abort();
        }
        memcpy(copy, sv->defers, (size_t)len * sizeof(llgo2_defer_entry));
        f->defers = copy;
        f->defers_len = len;
        f->defers_cap = len;
    }
}

void* __llgo2_defer_pop(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return NULL;
    while (f->defers_len > 0) {
        llgo2_defer_entry d = f->defers[--f->defers_len];
        if (d.fv) return d.fv;
    }
    sjlj_clear_defers(f);
    return NULL;
}

__attribute__((noinline))
void __llgo2_defer_drain(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
#if LLGO2_HAS_WINDOWS && defined(__x86_64__)
    {
        uintptr_t pcs[1];
        uintptr_t fps[1];
        f->drain_fp = (llgo2_win64_walk_frames(pcs, fps, 1) >= 1) ? (void*)fps[0] : NULL;
    }
#elif LLGO2_HAS_WINDOWS
    f->drain_fp = __builtin_frame_address(0);
#endif
    while (f->defers_len > 0) {
        llgo2_defer_entry d = f->defers[--f->defers_len];
        if (!d.fv) continue;
        f->in_defer_drain = 1;
#if LLGO2_HAS_OS
        llgo2_gc_frame* saved_drain_gc = __llgo2_tls.gc_frame;
        int32_t saved_ns_depth = __llgo2_tls.no_suspend_depth;
        int32_t saved_ns_exp = __llgo2_tls.no_suspend_expected;
        if (LLGO2_SETJMP(f->drain_jbuf) == 0) {
            LLGO2_GC_ROOT1(d.fv);
            llgo2_call_fv0(d.fv);
            LLGO2_GC_UNROOT1();
        } else {
            __llgo2_tls.gc_frame = saved_drain_gc;
            __llgo2_tls.no_suspend_depth = saved_ns_depth;
            __llgo2_tls.no_suspend_expected = saved_ns_exp;
        }
#else
        LLGO2_GC_ROOT1(d.fv);
        llgo2_call_fv0(d.fv);
        LLGO2_GC_UNROOT1();
#endif
        f->in_defer_drain = 0;
    }
#if LLGO2_HAS_WINDOWS
    f->drain_fp = NULL;
#endif
    sjlj_clear_defers(f);
}

void __llgo2_panic_pop(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    sjlj_clear_defers(f);
    if (f) {
        sjlj_free_snap(f);
    }
    if (sjlj_panic_top_get() == f) {
        sjlj_panic_top_set(f->prev);
    }
}

static void sjlj_prepare_frame_throw(llgo2_panic_frame* f, void* vtable, void* data, uint8_t is_goexit,
                                     uintptr_t* inh_pcs, uintptr_t* inh_fps, int64_t inh_len) {
    llgo2_wb_ptr((void**)&f->val.vtable, vtable);
    llgo2_wb_ptr((void**)&f->val.data, data);
    f->val.vtable = vtable;
    f->val.data = data;
    f->panicking = 1;
    f->recovered = 0;
    f->is_goexit = is_goexit;
#if LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    if (inh_pcs && inh_len > 0) {
        sjlj_free_snap(f);
        f->snap_pcs = inh_pcs;
        f->snap_fps = inh_fps;
        f->snap_len = inh_len;
    } else if (!is_goexit) {
        sjlj_capture_panic_snap(f);
    } else {
        sjlj_free_snap(f);
    }
#else
    (void)inh_pcs; (void)inh_fps; (void)inh_len;
#endif
    __llgo2_tls.gc_frame = f->saved_gc_frame;
    __llgo2_dstack_unwind_to(f->saved_dstack_top);
    __llgo2_tls.no_suspend_depth = f->saved_ns_depth;
    __llgo2_tls.no_suspend_expected = f->saved_ns_expected;
}

static void sjlj_throw_with_snap(void* vtable, void* data, uint8_t is_goexit,
                                 uintptr_t* inh_pcs, uintptr_t* inh_fps, int64_t inh_len) {
#if LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    if (!is_goexit && (!inh_pcs || inh_len <= 0)) {
        sjlj_try_inherit_repanic_snap(vtable, data, &inh_pcs, &inh_fps, &inh_len);
    }
#endif
    llgo2_panic_frame* f = sjlj_panic_top_get();
    if (f && f->in_defer_drain) {
        sjlj_prepare_frame_throw(f, vtable, data, is_goexit, inh_pcs, inh_fps, inh_len);
#if LLGO2_HAS_OS
        LLGO2_LONGJMP(f->drain_jbuf, 1);
#else
        fprintf(stderr, "panic: uncaught runtime panic in defer\n");
        abort();
#endif
    }
    if (!f) {
        if (is_goexit) {
            free(inh_pcs);
            free(inh_fps);
#if LLGO2_HAS_OS
            if (tls_goexit_jbuf != NULL) {
                LLGO2_LONGJMP(*(llgo2_jmp_buf*)tls_goexit_jbuf, 1);
            }
#endif
            llgo2_goexit_main_deadlock();
        }
        llgo2_panic_abort_ex(vtable, data, inh_pcs, inh_len);
    }
    f->in_inline_defer = 0;
    sjlj_prepare_frame_throw(f, vtable, data, is_goexit, inh_pcs, inh_fps, inh_len);
#if LLGO2_HAS_OS
    LLGO2_LONGJMP(f->jbuf, 1);
#else
    fprintf(stderr, "panic: uncaught runtime panic\n");
    abort();
#endif
}

static void sjlj_throw_impl(void* vtable, void* data, uint8_t is_goexit) {
    sjlj_throw_with_snap(vtable, data, is_goexit, NULL, NULL, 0);
}

void __llgo2_goexit(void) {
    sjlj_throw_impl(NULL, NULL, 1u);
}

void __llgo2_eh_coro_handle_exit(void* raw_ue) {
    (void)raw_ue;
}

void __llgo2_panic_throw(void* vtable, void* data) {
    sjlj_throw_impl(vtable, data, 0u);
}

void __llgo2_panic_finish(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    bool rethrow = (f->panicking && !f->recovered);
    llgo2_iface v = f->val;
    uint8_t is_goexit = f->is_goexit;
    uintptr_t* inh_pcs = NULL;
    uintptr_t* inh_fps = NULL;
    int64_t inh_len = 0;
#if LLGO2_HAS_WINDOWS
    inh_pcs = f->snap_pcs;
    inh_fps = f->snap_fps;
    inh_len = f->snap_len;
    f->snap_pcs = NULL;
    f->snap_fps = NULL;
    f->snap_len = 0;
#endif
    if (sjlj_panic_top_get() == f) {
        sjlj_panic_top_set(f->prev);
    }
    if (rethrow) {
        sjlj_throw_with_snap(v.vtable, v.data, is_goexit, inh_pcs, inh_fps, inh_len);
    } else {
        free(inh_pcs);
        free(inh_fps);
    }
}

void __llgo2_sjlj_set_inline_defer(void* raw_frame, int64_t v) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (f) f->in_inline_defer = (uint8_t)(v != 0);
}

#if LLGO2_HAS_WINDOWS && defined(__x86_64__)
static bool sjlj_win64_is_direct_defer(const uintptr_t* pcs, const uintptr_t* fps, int64_t n,
                                       int64_t start_idx, uintptr_t self_pc,
                                       void* defer_fp, void* drain_fp) {
    for (int64_t i = start_idx, depth = 0; i < n && depth < 256; i++, depth++) {
        uintptr_t pfp = fps[i];
        if ((drain_fp != NULL && pfp == (uintptr_t)drain_fp) ||
            (defer_fp != NULL && pfp == (uintptr_t)defer_fp)) {
            return true;
        }
        void* ret_pc = (void*)pcs[i];
        bool transparent = llgo2_is_transparent_wrapper_pc(ret_pc);
        if (!transparent && depth <= 1 && llgo2_is_coro_sync_trampoline((void*)self_pc, ret_pc)) {
            transparent = true;
        }
        if (!transparent) break;
    }
    return false;
}
#endif

__attribute__((noinline))
void __llgo2_recover(llgo2_iface* out, void* caller_fp) {
    out->vtable = NULL;
    out->data = NULL;
#if LLGO2_HAS_WINDOWS && defined(__x86_64__)
    (void)caller_fp;
    llgo2_panic_frame* f = sjlj_panic_top_get();
    while (f && (!f->panicking || f->recovered)) {
        f = f->prev;
    }
    if (f && f->panicking && !f->recovered && !f->is_goexit && !f->in_inline_defer) {
        void* dfp = f->defer_fp;
        void* drfp = f->drain_fp;
        if (dfp != NULL || drfp != NULL) {
            uintptr_t pcs[64];
            uintptr_t fps[64];
            int64_t n = llgo2_win64_walk_frames(pcs, fps, 64);
            // pcs[0] = __llgo2_recover, pcs[1] = caller D, pcs[2]/fps[2] = D's caller.
            if (n < 3 || !sjlj_win64_is_direct_defer(pcs, fps, n, 2, pcs[1], dfp, drfp)) return;
        }
        f->recovered = 1;
        *out = f->val;
    }
#elif LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__))
    llgo2_panic_frame* f = sjlj_panic_top_get();
    while (f && (!f->panicking || f->recovered)) {
        f = f->prev;
    }
    if (f && f->panicking && !f->recovered && !f->is_goexit && !f->in_inline_defer) {
        void* dfp = f->defer_fp;
        void* drfp = f->drain_fp;
        if (dfp != NULL || drfp != NULL) {
            if (!llgo2_fp_is_direct_defer(caller_fp, __builtin_return_address(0), dfp, drfp)) return;
        }
        f->recovered = 1;
        *out = f->val;
    }
#else
    (void)caller_fp;
    llgo2_panic_frame* f = sjlj_panic_top_get();
    while (f && f->panicking && f->recovered) {
        f = f->prev;
    }
    if (f && f->panicking && !f->recovered && !f->is_goexit && !f->in_inline_defer) {
        f->recovered = 1;
        *out = f->val;
    }
#endif
}

__attribute__((noinline))
void __llgo2_recover_deferred(llgo2_iface* out, void* defer_rec_fp) {
#if LLGO2_HAS_WINDOWS && defined(__x86_64__)
    (void)defer_rec_fp;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_panic_frame* f = sjlj_panic_top_get();
    while (f && (!f->panicking || f->recovered)) {
        f = f->prev;
    }
    if (f && f->panicking && !f->recovered && !f->is_goexit && !f->in_inline_defer) {
        void* dfp = f->defer_fp;
        void* drfp = f->drain_fp;
        if (dfp != NULL || drfp != NULL) {
            uintptr_t pcs[64];
            uintptr_t fps[64];
            int64_t n = llgo2_win64_walk_frames(pcs, fps, 64);
            // pcs[0] = __llgo2_recover_deferred, pcs[1] = defer_rec$N,
            // pcs[2] = drain_F (if drained) or enclosing F (if inline).
            int64_t f_idx = 2;
            if (f_idx < n) {
                for (llgo2_panic_frame* c = sjlj_panic_top_get(); c != NULL; c = c->prev) {
                    if (c->drain_fp != NULL && (uintptr_t)c->drain_fp == fps[f_idx]) {
                        f_idx = 3;
                        break;
                    }
                }
            }
            if (f_idx + 1 >= n || !sjlj_win64_is_direct_defer(pcs, fps, n, f_idx + 1, pcs[f_idx], dfp, drfp)) {
                return;
            }
        }
        f->recovered = 1;
        *out = f->val;
    }
#elif LLGO2_HAS_WINDOWS && (defined(__aarch64__) || defined(__arm64__))
    out->vtable = NULL;
    out->data = NULL;
    if (!defer_rec_fp || (((uintptr_t)defer_rec_fp & 7u) != 0)) return;
    void* parent_fp = ((void**)defer_rec_fp)[0];
    if (!parent_fp || (((uintptr_t)parent_fp & 7u) != 0)) return;
    for (llgo2_panic_frame* c = sjlj_panic_top_get(); c != NULL; c = c->prev) {
        if (c->drain_fp == parent_fp) {
            parent_fp = ((void**)parent_fp)[0];
            break;
        }
    }
    __llgo2_recover(out, parent_fp);
#else
    (void)defer_rec_fp;
    __llgo2_recover(out, NULL);
#endif
}

void __llgo2_recover_inline(llgo2_iface* out, void* raw_slot) {
    out->vtable = NULL;
    out->data = NULL;
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_slot;
    if (f && f->panicking && !f->recovered && !f->is_goexit) {
        f->recovered = 1;
        *out = f->val;
    }
}

LLGO2_RT_DEF void* llgo2_sjlj_panic_head(void) {
#if LLGO2_HAS_WINDOWS
    return (void*)sjlj_panic_top_get();
#else
    return NULL;
#endif
}

LLGO2_RT_DEF bool llgo2_sjlj_panic_snap_match(void** cursor, uintptr_t next_fp,
                                              const uintptr_t** out_pcs,
                                              const uintptr_t** out_fps,
                                              int64_t* out_len,
                                              bool* out_inlined,
                                              uintptr_t* out_dfp) {
#if LLGO2_HAS_WINDOWS
    if (!cursor) return false;
    llgo2_panic_frame* f = *(llgo2_panic_frame**)cursor;
    while (f && (!f->panicking || !f->snap_pcs || f->snap_len <= 0 ||
                 ((uintptr_t)f->drain_fp < next_fp && (uintptr_t)f->defer_fp < next_fp))) {
        f = f->prev;
    }
    *cursor = (void*)f;
    if (f && (((uintptr_t)f->drain_fp != 0u && next_fp == (uintptr_t)f->drain_fp) ||
              ((uintptr_t)f->defer_fp != 0u && next_fp == (uintptr_t)f->defer_fp))) {
        bool via_drain = ((uintptr_t)f->drain_fp != 0u && next_fp == (uintptr_t)f->drain_fp);
        *out_pcs = f->snap_pcs;
        *out_fps = f->snap_fps;
        *out_len = f->snap_len;
        *out_inlined = (!via_drain && f->in_inline_defer != 0);
        *out_dfp = (uintptr_t)f->defer_fp;
        *cursor = (void*)f->prev;
        return true;
    }
    return false;
#else
    (void)cursor; (void)next_fp; (void)out_pcs; (void)out_fps;
    (void)out_len; (void)out_inlined; (void)out_dfp;
    return false;
#endif
}


#else
typedef int llgo2_rt_panic_sjlj_unused_t;
#endif // !LLGO2_USE_DWARF_EH
