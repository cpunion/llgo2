// Fallback setjmp/longjmp panic/defer/recover unwinding for non-DWARF targets
// (Wasm, Windows, bare-metal). Compiles to an empty object on DWARF-EH targets.

#if !defined(LLGO2_USE_DWARF_EH) || !LLGO2_USE_DWARF_EH

typedef struct llgo2_panic_frame {
    struct llgo2_panic_frame* prev;
    llgo2_iface               val;
    llgo2_defer_entry*        defers;
    int64_t                   defers_len;
    int64_t                   defers_cap;
    uint8_t                   panicking;
    uint8_t                   recovered;
    uint8_t                   in_defer_drain;
    uint8_t                   _pad[5];
#if LLGO2_HAS_PTHREAD
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#define LLGO2_SETJMP(buf)      _setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  _longjmp((buf), (v))
#else
#define LLGO2_SETJMP(buf)      setjmp(buf)
#define LLGO2_LONGJMP(buf, v)  longjmp((buf), (v))
#endif
#endif

    llgo2_defer_entry         inline_defers[4];
#if LLGO2_HAS_PTHREAD
    jmp_buf                   jbuf;
    jmp_buf                   drain_jbuf;
#endif
} llgo2_panic_frame;

static LLGO2_TLS llgo2_panic_frame* tls_panic_top = NULL;

void* __llgo2_coro_panic_enter(void* raw_frame, void* coro_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
    if (coro_frame) {
        CORO_DEFERS_LOCK();
        if (g_coro_defers_cap > 0 && g_coro_defers_len > 0) {
            size_t mask = g_coro_defers_cap - 1;
            size_t idx = coro_frame_hash(coro_frame) & mask;
            for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
                void* k = g_coro_defers[idx].coro_frame;
                if (k == NULL) break;
                if (k == coro_frame) {
                    f->defers = g_coro_defers[idx].defers;
                    f->defers_len = g_coro_defers[idx].len;
                    f->defers_cap = g_coro_defers[idx].cap;
                    g_coro_defers[idx].coro_frame = (void*)(uintptr_t)1; // tombstone
                    g_coro_defers[idx].defers = NULL;
                    g_coro_defers[idx].len = 0;
                    g_coro_defers[idx].cap = 0;
                    g_coro_defers_len--;
                    break;
                }
                idx = (idx + 1) & mask;
            }
        }
        CORO_DEFERS_UNLOCK();
    }
    f->prev = tls_panic_top;
    tls_panic_top = f;
#if LLGO2_HAS_PTHREAD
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
        if (g_coro_defers_cap == 0 || (g_coro_defers_used + 1) * 2 >= g_coro_defers_cap) {
            coro_defers_grow_locked();
        }
        size_t mask = g_coro_defers_cap - 1;
        size_t idx = coro_frame_hash(coro_frame) & mask;
        size_t first_tomb = (size_t)-1;
        bool placed = false;
        for (size_t probe = 0; probe < g_coro_defers_cap; probe++) {
            void* k = g_coro_defers[idx].coro_frame;
            if (k == NULL) {
                size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
                if (g_coro_defers[dst].coro_frame == NULL) g_coro_defers_used++;
                g_coro_defers[dst].coro_frame = coro_frame;
                g_coro_defers[dst].defers = saved;
                g_coro_defers[dst].len = f->defers_len;
                g_coro_defers[dst].cap = saved_cap;
                g_coro_defers_len++;
                placed = true;
                break;
            }
            if (k == coro_frame) {
                g_coro_defers[idx].defers = saved;
                g_coro_defers[idx].len = f->defers_len;
                g_coro_defers[idx].cap = saved_cap;
                placed = true;
                break;
            }
            if (k == (void*)(uintptr_t)1 && first_tomb == (size_t)-1) {
                first_tomb = idx;
            }
            idx = (idx + 1) & mask;
        }
        if (!placed && first_tomb != (size_t)-1) {
            g_coro_defers[first_tomb].coro_frame = coro_frame;
            g_coro_defers[first_tomb].defers = saved;
            g_coro_defers[first_tomb].len = f->defers_len;
            g_coro_defers[first_tomb].cap = saved_cap;
            g_coro_defers_len++;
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
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
}

void* __llgo2_panic_push(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    memset(f, 0, sizeof(llgo2_panic_frame));
    f->prev = tls_panic_top;
    tls_panic_top = f;
#if LLGO2_HAS_PTHREAD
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
    f->defers[f->defers_len].fv = fv;
    f->defers_len++;
}

void __llgo2_defer_drain(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (!f) return;
    while (f->defers_len > 0) {
        llgo2_defer_entry d = f->defers[--f->defers_len];
        if (!d.fv) continue;
        f->in_defer_drain = 1;
#if LLGO2_HAS_PTHREAD
        if (LLGO2_SETJMP(f->drain_jbuf) == 0) {
            llgo2_call_fv0(d.fv);
        }
#else
        llgo2_call_fv0(d.fv);
#endif
        f->in_defer_drain = 0;
    }
    if (f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
}

void __llgo2_panic_pop(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    if (f && f->defers) {
        if (f->defers != f->inline_defers) free(f->defers);
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
}

void __llgo2_goexit(void) {
    panic_throw_cstr("runtime.Goexit");
}

void __llgo2_eh_coro_handle_exit(void* raw_ue) {
    (void)raw_ue;
}

void __llgo2_panic_throw(void* vtable, void* data) {
    while (tls_panic_top && tls_panic_top->panicking && !tls_panic_top->in_defer_drain) {
        tls_panic_top = tls_panic_top->prev;
    }
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->in_defer_drain) {
        f->val.vtable = vtable;
        f->val.data = data;
        f->panicking = 1;
        f->recovered = 0;
#if LLGO2_HAS_PTHREAD
        LLGO2_LONGJMP(f->drain_jbuf, 1);
#else
        fprintf(stderr, "panic: uncaught runtime panic in defer\n");
        abort();
#endif
    }
    if (!f) {
        llgo2_panic_abort(vtable, data);
    }
    f->val.vtable = vtable;
    f->val.data = data;
    f->panicking = 1;
    f->recovered = 0;
#if LLGO2_HAS_PTHREAD
    LLGO2_LONGJMP(f->jbuf, 1);
#else
    fprintf(stderr, "panic: uncaught runtime panic\n");
    abort();
#endif
}

void __llgo2_panic_finish(void* raw_frame) {
    llgo2_panic_frame* f = (llgo2_panic_frame*)raw_frame;
    bool rethrow = (f->panicking && !f->recovered);
    llgo2_iface v = f->val;
    if (tls_panic_top == f) {
        tls_panic_top = f->prev;
    }
    if (rethrow) {
        __llgo2_panic_throw(v.vtable, v.data);
    }
}

void __llgo2_recover(llgo2_iface* out, void* caller_fp) {
    (void)caller_fp;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_panic_frame* f = tls_panic_top;
    if (f && f->panicking && !f->recovered) {
        f->recovered = 1;
        *out = f->val;
    }
}

void __llgo2_recover_deferred(llgo2_iface* out, void* defer_rec_fp) {
    (void)defer_rec_fp;
    out->vtable = NULL;
    out->data = NULL;
}

void __llgo2_recover_inline(llgo2_iface* out, void* raw_slot) {
    (void)raw_slot;
    __llgo2_recover(out, NULL);
}


#else
typedef int llgo2_rt_panic_sjlj_unused_t;
#endif // !LLGO2_USE_DWARF_EH
