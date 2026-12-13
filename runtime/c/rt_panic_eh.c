// ADR-02: Zero-Cost Native Itanium DWARF EH (invoke/landingpad, zero setjmp!).
// Compiles to an empty object on non-DWARF targets (Windows, Wasm, bare-metal).

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH

// --- ADR-02: Zero-Cost Native Itanium DWARF EH (invoke/landingpad, zero setjmp!) ---

#define LLGO2_EH_CLASS 0x4C4C474F32474F00ULL // "LLGO2GO\0"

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
    llgo2_dyn_defer_push_impl(&dl->defers, &dl->len, &dl->cap, dl->inline_defers, fv);
}

void* __llgo2_eh_defer_pop(void* raw_list) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl) return NULL;
    return llgo2_dyn_defer_pop_impl(&dl->defers, &dl->len, &dl->cap, dl->inline_defers);
}

void* __llgo2_eh_dyn_defer_save(void* raw_list) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl) return NULL;
    return llgo2_dyn_defer_save_impl(&dl->defers, &dl->len, &dl->cap, dl->inline_defers);
}

void __llgo2_eh_dyn_defer_restore(void* raw_list, void* saved) {
    llgo2_dyn_defer_list* dl = (llgo2_dyn_defer_list*)raw_list;
    if (!dl) return;
    llgo2_dyn_defer_restore_impl(&dl->defers, &dl->len, &dl->cap, saved);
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

LLGO2_RT_DEF void llgo2_eh_throw_fault(void* vtable, void* data) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    if (!ex) llgo2_panic_abort(vtable, data);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = vtable;
    ex->val.data = data;
    ex->recovered = 0;
    ex->is_fault = 1;
    llgo2_capture_panic_snap(ex);
    _Unwind_RaiseException(&ex->ue);
    llgo2_panic_abort_ex(vtable, data, ex->snap_pcs, ex->snap_len);
}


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



#else
typedef int llgo2_rt_panic_eh_unused_t;
#endif // LLGO2_USE_DWARF_EH
