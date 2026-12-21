// ADR-02: Zero-Cost Native Itanium DWARF EH (invoke/landingpad, zero setjmp!).
// Compiles to an empty object on non-DWARF targets (Windows, Wasm, bare-metal).

#if defined(LLGO2_USE_DWARF_EH) && LLGO2_USE_DWARF_EH

// --- ADR-02: Zero-Cost Native Itanium DWARF EH (invoke/landingpad, zero setjmp!) ---

#define LLGO2_EH_CLASS 0x4C4C474F32474F00ULL // "LLGO2GO\0"

// Per-thread cached exception object to avoid calloc/free on recovered panics.
static LLGO2_TLS llgo2_eh_exception tls_eh_ex_pool;
static LLGO2_TLS uint8_t            tls_eh_ex_in_use = 0;

static llgo2_eh_exception* llgo2_eh_alloc_ex(void) {
    llgo2_eh_exception* ex;
    if (__builtin_expect(tls_eh_ex_in_use == 0, 1)) {
        tls_eh_ex_in_use = 1;
        ex = &tls_eh_ex_pool;
        memset(ex, 0, offsetof(llgo2_eh_exception, inline_pcs));
        ex->from_tls_pool = 1;
    } else {
        ex = (llgo2_eh_exception*)calloc(1, sizeof(llgo2_eh_exception));
    }
    return ex;
}

static void llgo2_eh_free_ex(llgo2_eh_exception* ex) {
    if (!ex) return;
    if (ex->snap_pcs && ex->snap_pcs != ex->inline_pcs) free(ex->snap_pcs);
    if (ex->snap_fps && ex->snap_fps != ex->inline_fps) free(ex->snap_fps);
    ex->snap_pcs = NULL;
    ex->snap_fps = NULL;
    ex->snap_len = 0;
    if (ex->from_tls_pool && ex == &tls_eh_ex_pool) {
        tls_eh_ex_in_use = 0;
        return;
    }
    free(ex);
}

static void llgo2_eh_cleanup(_Unwind_Reason_Code reason, struct _Unwind_Exception* ue) {
    (void)reason;
    llgo2_eh_free_ex((llgo2_eh_exception*)ue);
}

// Lazily strip C panic/signal helper frames from captured panic stack traces only
// when a caller actually inspects the trace (runtime.Callers / uncaught panic abort).
LLGO2_RT_DEF void llgo2_eh_ensure_snap_trimmed(llgo2_eh_exception* ex) {
    if (!ex || ex->snap_trimmed || !ex->snap_pcs || ex->snap_len <= 0) return;
    ex->snap_trimmed = 1;
    int64_t skip = 0;
    if (ex->is_fault && __llgo2_sigpanic_trampoline_pc != 0) {
        uintptr_t tramp = __llgo2_sigpanic_trampoline_pc;
        for (int64_t i = 0; i < ex->snap_len && i < 12; i++) {
            if (ex->snap_pcs[i] >= tramp && ex->snap_pcs[i] < tramp + 128u) {
                skip = i + 1;
                break;
            }
        }
    }
    if (skip == 0) {
        while (skip < ex->snap_len && skip < 16 && llgo2_is_panic_helper_pc(ex->snap_pcs[skip])) {
            skip++;
        }
    }
    if (skip > 0) {
        int64_t keep = ex->snap_len - skip;
        if (keep > 0) {
            memmove(ex->snap_pcs, ex->snap_pcs + skip, (size_t)keep * sizeof(uintptr_t));
            memmove(ex->snap_fps, ex->snap_fps + skip, (size_t)keep * sizeof(uintptr_t));
            ex->snap_len = keep;
        } else {
            ex->snap_len = 0;
        }
    }
}

__attribute__((noinline))
static void llgo2_capture_panic_snap(llgo2_eh_exception* ex) {
    if (!ex) return;
#if (defined(__APPLE__) || defined(__linux__)) && (defined(__aarch64__) || defined(__arm64__) || defined(__x86_64__))
    if (!ex->is_fault) {
        // Zero-malloc inline FP walk directly into ex->inline_pcs/inline_fps,
        // skipping dladdr/helper trimming unless the trace is actually inspected.
        uintptr_t fp = (uintptr_t)__builtin_frame_address(0);
        llgo2_m_state* cur_m = __llgo2_cur_m();
        uintptr_t shi = (cur_m && cur_m->gc_stack_hi > fp) ? cur_m->gc_stack_hi : llgo2_current_stack_top();
        if (shi <= fp || (shi - fp) > (64u * 1024u * 1024u)) shi = 0;
        int64_t n = llgo2_walk_fp_pairs(fp, fp, shi, ex->inline_pcs, ex->inline_fps, LLGO2_EH_INLINE_SNAP_CAP);
        if (n < LLGO2_EH_INLINE_SNAP_CAP) {
            ex->snap_pcs = ex->inline_pcs;
            ex->snap_fps = ex->inline_fps;
            ex->snap_len = n;
            ex->snap_trimmed = 0;
            return;
        }
    }
#endif
    llgo2_capture_panic_snap_raw(ex->is_fault != 0, &ex->snap_pcs, &ex->snap_fps, &ex->snap_len);
    ex->snap_trimmed = 1;
}

static bool llgo2_try_inherit_repanic_snap(llgo2_eh_exception* ex, void* vtable, void* data) {
    if (!ex || !tls_eh_catch_top) return false;
    for (llgo2_eh_catch_slot* s = tls_eh_catch_top; s != NULL; s = s->prev) {
        if (!s->active || !s->ex) continue;
        llgo2_eh_exception* prev = s->ex;
        if (prev->recovered && !prev->is_goexit &&
            prev->val.vtable == vtable && prev->val.data == data &&
            prev->snap_pcs != NULL && prev->snap_len > 0) {
            llgo2_eh_ensure_snap_trimmed(prev);
            if (prev->snap_len <= 0) continue;
            if (prev->snap_len <= LLGO2_EH_INLINE_SNAP_CAP) {
                memcpy(ex->inline_pcs, prev->snap_pcs, (size_t)prev->snap_len * sizeof(uintptr_t));
                memcpy(ex->inline_fps, prev->snap_fps, (size_t)prev->snap_len * sizeof(uintptr_t));
                ex->snap_pcs = ex->inline_pcs;
                ex->snap_fps = ex->inline_fps;
                ex->snap_len = prev->snap_len;
                ex->snap_trimmed = 1;
                return true;
            }
            if (llgo2_clone_panic_snap(prev->snap_pcs, prev->snap_fps, prev->snap_len,
                                       &ex->snap_pcs, &ex->snap_fps, &ex->snap_len)) {
                ex->snap_trimmed = 1;
                return true;
            }
            return false;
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

// Shared LSDA call-site parser for both __llgo2_eh_personality and the fast unwinder.
// Returns landingpad address (lp_start + cs_lp) if matched, or 0 if no match.
// Sets *out_has_handler = true when cs_act != 0 (or fault catch-all), false for cleanup-only.
static uintptr_t llgo2_lsda_find_lpad(const uint8_t* lsda, uintptr_t func_start,
                                      uintptr_t ip, bool is_fault, bool* out_has_handler) {
    *out_has_handler = false;
    if (!lsda) return 0;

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
    const uint8_t* action_table = cs_end;

    uintptr_t primary_catch_lp = 0;
    uintptr_t fallback_catch_lp = 0;
    while (p < cs_end) {
        uintptr_t cs_start = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_len   = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_lp    = eh_read_encoded(&p, cs_enc);
        uintptr_t cs_act   = (uintptr_t)llgo2_read_uleb128(&p);
        if (is_fault && cs_lp != 0 && cs_act != 0) {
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
            *out_has_handler = (cs_act != 0);
            return lp_start + cs_lp;
        }
    }
    uintptr_t first_catch_lp = primary_catch_lp ? primary_catch_lp : fallback_catch_lp;
    if (is_fault && first_catch_lp != 0 && ip >= func_start) {
        *out_has_handler = true;
        return lp_start + first_catch_lp;
    }
    return 0;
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
    bool is_fault = (ue && ue->exception_class == LLGO2_EH_CLASS && ((llgo2_eh_exception*)ue)->is_fault != 0);
    bool has_handler = false;
    uintptr_t lp = llgo2_lsda_find_lpad(lsda, func_start, ip, is_fault, &has_handler);
    if (lp == 0) return _URC_CONTINUE_UNWIND;
    if ((actions & _UA_SEARCH_PHASE) != 0) {
        return has_handler ? _URC_HANDLER_FOUND : _URC_CONTINUE_UNWIND;
    }
    if ((actions & _UA_CLEANUP_PHASE) != 0) {
        _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(0), (uintptr_t)ue);
        _Unwind_SetGR(ctx, __builtin_eh_return_data_regno(1), 1);
        _Unwind_SetIP(ctx, lp);
        return _URC_INSTALL_CONTEXT;
    }
    return _URC_CONTINUE_UNWIND;
}

#if defined(__APPLE__)
typedef struct {
    uint32_t version;
    uint32_t commonEncodingsArraySectionOffset;
    uint32_t commonEncodingsArrayCount;
    uint32_t personalityArraySectionOffset;
    uint32_t personalityArrayCount;
    uint32_t indexSectionOffset;
    uint32_t indexCount;
} llgo2_ui_hdr;

typedef struct {
    uint32_t functionOffset;
    uint32_t secondLevelPagesSectionOffset;
    uint32_t lsdaIndexArraySectionOffset;
} llgo2_ui_idx;

typedef struct {
    uint32_t functionOffset;
    uint32_t lsdaOffset;
} llgo2_ui_lsda;

typedef struct {
    uint32_t kind;
    uint16_t entryPageOffset;
    uint16_t entryCount;
} llgo2_ui_reg_hdr;

typedef struct {
    uint32_t functionOffset;
    uint32_t encoding;
} llgo2_ui_reg_ent;

typedef struct {
    uint32_t kind;
    uint16_t entryPageOffset;
    uint16_t entryCount;
    uint16_t encodingsPageOffset;
    uint16_t encodingsCount;
} llgo2_ui_comp_hdr;
#endif

// --- Zero-dyld Cached Mach-O __unwind_info Single-Pass Fast Unwinder (Darwin ARM64) ---
// Bypasses Apple libunwind + dyld4::_dyld_find_unwind_sections (~7 us/throw) for
// Go-to-Go panic/recover while preserving 0-cost normal-path open-coded defers.
// Any foreign/dylib/exotic frame seamlessly falls back to _Unwind_RaiseException.
#if defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))

typedef struct {
    uint64_t x[10]; // x19..x28
    uint64_t fp;    // x29 (+80)
    uint64_t pc;    // x30 (+88)
    uint64_t sp;    //     (+96)
    uint64_t _pad;  //     (+104)
    uint64_t d[8];  // d8..d15 (+112..+175)
} llgo2_a64_unwind_ctx;

typedef struct {
    uintptr_t      mh;
    const uint8_t* ui;
    size_t         ui_sz;
    const uint8_t* eh_frame;
    size_t         eh_frame_sz;
    const uint32_t* common_enc;
    uint32_t       common_cnt;
    const llgo2_ui_idx* top_idx;
    uint32_t       top_cnt;
    uint32_t       first_off;
    uint32_t       last_off;
    uint32_t       go_pers_idx; // 1-based personality index for __llgo2_eh_personality
} llgo2_darwin_unwind_cache;

static _Atomic int32_t           g_darwin_ui_state = 0; // 0=uninit, 1=initing, 2=ready, -1=unavailable
static llgo2_darwin_unwind_cache g_darwin_ui;

static bool llgo2_darwin_ui_ensure_init(void) {
    int32_t st = atomic_load_explicit(&g_darwin_ui_state, memory_order_acquire);
    if (__builtin_expect(st == 2, 1)) return true;
    if (st == -1) return false;
    int32_t exp = 0;
    if (!atomic_compare_exchange_strong_explicit(&g_darwin_ui_state, &exp, 1,
                                                 memory_order_acq_rel, memory_order_acquire)) {
        while ((st = atomic_load_explicit(&g_darwin_ui_state, memory_order_acquire)) == 1) {
            llgo2_cpu_pause();
        }
        return st == 2;
    }
    Dl_info dli;
    if (dladdr((const void*)&__llgo2_eh_personality, &dli) == 0 || !dli.dli_fbase) {
        atomic_store_explicit(&g_darwin_ui_state, -1, memory_order_release);
        return false;
    }
    const struct mach_header_64* mh = (const struct mach_header_64*)dli.dli_fbase;
    unsigned long ui_sz = 0;
    const uint8_t* ui = getsectiondata(mh, "__TEXT", "__unwind_info", &ui_sz);
    if (!ui || ui_sz < sizeof(llgo2_ui_hdr)) {
        atomic_store_explicit(&g_darwin_ui_state, -1, memory_order_release);
        return false;
    }
    const llgo2_ui_hdr* hdr = (const llgo2_ui_hdr*)ui;
    if (hdr->version != 1u || hdr->indexCount < 2u ||
        hdr->indexSectionOffset + (size_t)hdr->indexCount * sizeof(llgo2_ui_idx) > ui_sz) {
        atomic_store_explicit(&g_darwin_ui_state, -1, memory_order_release);
        return false;
    }
    unsigned long eh_sz = 0;
    const uint8_t* eh_frame = getsectiondata(mh, "__TEXT", "__eh_frame", &eh_sz);

    uint32_t pers_idx = 0;
    if (hdr->personalityArrayCount > 0 &&
        hdr->personalityArraySectionOffset + (size_t)hdr->personalityArrayCount * sizeof(uint32_t) <= ui_sz) {
        const uint32_t* parr = (const uint32_t*)(ui + hdr->personalityArraySectionOffset);
        uintptr_t want = llgo2_strip_pac((uintptr_t)&__llgo2_eh_personality);
        for (uint32_t i = 0; i < hdr->personalityArrayCount && i < 3u; i++) {
            const uintptr_t* slot = (const uintptr_t*)((uintptr_t)mh + parr[i]);
            if (llgo2_strip_pac(*slot) == want) {
                pers_idx = i + 1u;
                break;
            }
        }
    }

    const llgo2_ui_idx* top = (const llgo2_ui_idx*)(ui + hdr->indexSectionOffset);
    g_darwin_ui.mh = (uintptr_t)mh;
    g_darwin_ui.ui = ui;
    g_darwin_ui.ui_sz = ui_sz;
    g_darwin_ui.eh_frame = eh_frame;
    g_darwin_ui.eh_frame_sz = eh_sz;
    g_darwin_ui.common_enc = (const uint32_t*)(ui + hdr->commonEncodingsArraySectionOffset);
    g_darwin_ui.common_cnt = hdr->commonEncodingsArrayCount;
    g_darwin_ui.top_idx = top;
    g_darwin_ui.top_cnt = hdr->indexCount;
    g_darwin_ui.first_off = top[0].functionOffset;
    g_darwin_ui.last_off = top[hdr->indexCount - 1u].functionOffset;
    g_darwin_ui.go_pers_idx = pers_idx;
    atomic_store_explicit(&g_darwin_ui_state, 2, memory_order_release);
    return true;
}

typedef struct {
    uintptr_t      ip;
    uintptr_t      func_start;
    const uint8_t* lsda;
    uint32_t       enc;
} llgo2_ui_tls_ent;

static LLGO2_TLS llgo2_ui_tls_ent tls_ui_cache[32];

static bool llgo2_darwin_ui_lookup(uintptr_t ip, uintptr_t* out_func_start,
                                   uint32_t* out_encoding, const uint8_t** out_lsda) {
    llgo2_ui_tls_ent* slot = &tls_ui_cache[((ip >> 2) ^ (ip >> 9)) & 31u];
    if (__builtin_expect(slot->ip == ip, 1)) {
        *out_func_start = slot->func_start;
        *out_encoding = slot->enc;
        *out_lsda = slot->lsda;
        return true;
    }
    const llgo2_darwin_unwind_cache* c = &g_darwin_ui;
    if (ip < c->mh) return false;
    uintptr_t rel64 = ip - c->mh;
    if (rel64 < c->first_off || rel64 >= c->last_off) return false;
    uint32_t rel = (uint32_t)rel64;

    // 1. Binary search top-level index [0 .. top_cnt - 2].
    uint32_t lo = 0, hi = c->top_cnt - 1u;
    while (lo + 1u < hi) {
        uint32_t mid = lo + ((hi - lo) >> 1);
        if (c->top_idx[mid].functionOffset <= rel) lo = mid;
        else hi = mid;
    }
    const llgo2_ui_idx* ti = &c->top_idx[lo];
    if (ti->secondLevelPagesSectionOffset == 0 || ti->secondLevelPagesSectionOffset >= c->ui_sz) {
        return false;
    }
    const uint8_t* page = c->ui + ti->secondLevelPagesSectionOffset;
    uint32_t kind = *(const uint32_t*)page;
    uint32_t func_off = 0;
    uint32_t enc = 0;

    if (kind == 3u) { // UNWIND_SECOND_LEVEL_COMPRESSED
        const llgo2_ui_comp_hdr* ch = (const llgo2_ui_comp_hdr*)page;
        if (ch->entryCount == 0) return false;
        const uint32_t* ents = (const uint32_t*)(page + ch->entryPageOffset);
        uint32_t target = rel - ti->functionOffset;
        uint32_t elo = 0, ehi = ch->entryCount;
        while (elo + 1u < ehi) {
            uint32_t mid = elo + ((ehi - elo) >> 1);
            if ((ents[mid] & 0x00FFFFFFu) <= target) elo = mid;
            else ehi = mid;
        }
        uint32_t e = ents[elo];
        func_off = ti->functionOffset + (e & 0x00FFFFFFu);
        uint32_t eidx = (e >> 24) & 0xFFu;
        if (eidx < c->common_cnt) {
            enc = c->common_enc[eidx];
        } else {
            uint32_t pidx = eidx - c->common_cnt;
            if (pidx >= ch->encodingsCount) return false;
            const uint32_t* pencs = (const uint32_t*)(page + ch->encodingsPageOffset);
            enc = pencs[pidx];
        }
    } else if (kind == 2u) { // UNWIND_SECOND_LEVEL_REGULAR
        const llgo2_ui_reg_hdr* rh = (const llgo2_ui_reg_hdr*)page;
        if (rh->entryCount == 0) return false;
        const llgo2_ui_reg_ent* ents = (const llgo2_ui_reg_ent*)(page + rh->entryPageOffset);
        uint32_t elo = 0, ehi = rh->entryCount;
        while (elo + 1u < ehi) {
            uint32_t mid = elo + ((ehi - elo) >> 1);
            if (ents[mid].functionOffset <= rel) elo = mid;
            else ehi = mid;
        }
        func_off = ents[elo].functionOffset;
        enc = ents[elo].encoding;
    } else {
        return false;
    }

    uintptr_t fstart = c->mh + func_off;
    const uint8_t* lsda_ptr = NULL;

    if ((enc & 0x40000000u) != 0u) { // UNWIND_HAS_LSDA
        uint32_t lstart = ti->lsdaIndexArraySectionOffset;
        uint32_t lend = c->top_idx[lo + 1u].lsdaIndexArraySectionOffset;
        if (lstart < lend && lend <= c->ui_sz) {
            const llgo2_ui_lsda* la = (const llgo2_ui_lsda*)(c->ui + lstart);
            uint32_t lcnt = (lend - lstart) / (uint32_t)sizeof(llgo2_ui_lsda);
            uint32_t llo = 0, lhi = lcnt;
            while (llo < lhi) {
                uint32_t mid = llo + ((lhi - llo) >> 1);
                if (la[mid].functionOffset < func_off) llo = mid + 1u;
                else if (la[mid].functionOffset > func_off) lhi = mid;
                else {
                    lsda_ptr = (const uint8_t*)(c->mh + la[mid].lsdaOffset);
                    break;
                }
            }
        }
    }
    slot->ip = ip;
    slot->func_start = fstart;
    slot->enc = enc;
    slot->lsda = lsda_ptr;
    *out_func_start = fstart;
    *out_encoding = enc;
    *out_lsda = lsda_ptr;
    return true;
}

static bool llgo2_a64_step_dwarf_fde(llgo2_a64_unwind_ctx* ctx, uintptr_t ip, uint32_t fde_off) {
    const llgo2_darwin_unwind_cache* c = &g_darwin_ui;
    if (!c->eh_frame || (size_t)fde_off + 8u > c->eh_frame_sz) return false;
    const uint8_t* fde = c->eh_frame + fde_off;
    uint32_t fde_len = 0, cie_delta = 0;
    memcpy(&fde_len, fde, 4);
    if (fde_len == 0u || fde_len == 0xFFFFFFFFu) return false;
    const uint8_t* fde_end = fde + 4u + fde_len;
    if (fde_end > c->eh_frame + c->eh_frame_sz) return false;
    const uint8_t* fde_id_ptr = fde + 4u;
    memcpy(&cie_delta, fde_id_ptr, 4);
    if (cie_delta == 0u || cie_delta > (uintptr_t)(fde_id_ptr - c->eh_frame)) return false;

    const uint8_t* cie = fde_id_ptr - cie_delta;
    uint32_t cie_len = 0, cie_id = 0;
    memcpy(&cie_len, cie, 4);
    memcpy(&cie_id, cie + 4u, 4);
    if (cie_len == 0u || cie_len == 0xFFFFFFFFu || cie_id != 0u) return false;
    const uint8_t* cie_end = cie + 4u + cie_len;
    if (cie_end > c->eh_frame + c->eh_frame_sz) return false;

    const uint8_t* cp = cie + 8u;
    uint8_t ver = *cp++;
    if (ver != 1u && ver != 3u) return false;
    const char* aug = (const char*)cp;
    while (cp < cie_end && *cp != 0) cp++;
    if (cp >= cie_end) return false;
    cp++; // skip NUL

    uint64_t code_align = llgo2_read_uleb128(&cp);
    int64_t data_align = llgo2_read_sleb128(&cp);
    uint64_t ra_reg = (ver == 1u) ? (uint64_t)(*cp++) : llgo2_read_uleb128(&cp);
    if (ra_reg != 30u) return false;

    uint8_t fde_enc = 0x00u;
    bool has_z = (aug[0] == 'z');
    if (has_z) {
        uint64_t aug_len = llgo2_read_uleb128(&cp);
        const uint8_t* aug_end = cp + aug_len;
        if (aug_end > cie_end) return false;
        for (const char* a = aug + 1; *a; a++) {
            if (*a == 'P') {
                uint8_t penc = *cp++;
                (void)eh_read_encoded(&cp, penc);
            } else if (*a == 'L') {
                cp++; // LSDA encoding byte
            } else if (*a == 'R') {
                fde_enc = *cp++;
            } else if (*a == 'S') {
                return false; // signal frame -> fallback to libunwind
            }
        }
        cp = aug_end;
    }

    // Parse FDE header.
    const uint8_t* fp = fde + 8u;
    uintptr_t pc_begin = eh_read_encoded(&fp, fde_enc);
    uintptr_t pc_range = eh_read_encoded(&fp, fde_enc & 0x0Fu);
    if (ip < pc_begin || ip >= pc_begin + pc_range) return false;
    if (has_z) {
        uint64_t faug = llgo2_read_uleb128(&fp);
        fp += faug;
    }
    if (fp > fde_end) return false;

    // Interpret standard AArch64 CFA instructions (CIE initial + FDE up to ip).
    uint32_t cfa_reg = 31u; // SP
    int64_t cfa_off = 0;
    // Track saved offsets from CFA for x19..x30 (indices 0..11) and d8..d15 (indices 12..19).
    uint32_t saved_mask = 0u;
    int64_t reg_off[20];
    uintptr_t loc = pc_begin;

    for (int pass = 0; pass < 2; pass++) {
        const uint8_t* p = (pass == 0) ? cp : fp;
        const uint8_t* end = (pass == 0) ? cie_end : fde_end;
        while (p < end) {
            if (pass == 1 && loc > ip) break;
            uint8_t op = *p++;
            uint8_t hi = op & 0xC0u;
            uint8_t lo = op & 0x3Fu;
            if (hi == 0x40u) { // DW_CFA_advance_loc
                loc += (uintptr_t)lo * (uintptr_t)code_align;
            } else if (hi == 0x80u) { // DW_CFA_offset
                uint64_t fact = llgo2_read_uleb128(&p);
                int64_t off = (int64_t)fact * data_align;
                if (lo >= 19u && lo <= 30u) {
                    uint32_t idx = lo - 19u;
                    saved_mask |= (1u << idx);
                    reg_off[idx] = off;
                } else if (lo >= 72u && lo <= 79u) {
                    uint32_t idx = 12u + (lo - 72u);
                    saved_mask |= (1u << idx);
                    reg_off[idx] = off;
                }
            } else if (hi == 0xC0u) { // DW_CFA_restore
                if (lo >= 19u && lo <= 30u) saved_mask &= ~(1u << (lo - 19u));
            } else {
                switch (op) {
                    case 0x00u: break; // DW_CFA_nop
                    case 0x02u: loc += (uintptr_t)(*p++) * (uintptr_t)code_align; break;
                    case 0x03u: { uint16_t d; memcpy(&d, p, 2); p += 2; loc += (uintptr_t)d * (uintptr_t)code_align; break; }
                    case 0x04u: { uint32_t d; memcpy(&d, p, 4); p += 4; loc += (uintptr_t)d * (uintptr_t)code_align; break; }
                    case 0x05u: { // DW_CFA_offset_extended
                        uint64_t r = llgo2_read_uleb128(&p);
                        uint64_t fact = llgo2_read_uleb128(&p);
                        int64_t off = (int64_t)fact * data_align;
                        if (r >= 19u && r <= 30u) {
                            uint32_t idx = (uint32_t)(r - 19u);
                            saved_mask |= (1u << idx);
                            reg_off[idx] = off;
                        } else if (r >= 72u && r <= 79u) {
                            uint32_t idx = 12u + (uint32_t)(r - 72u);
                            saved_mask |= (1u << idx);
                            reg_off[idx] = off;
                        }
                        break;
                    }
                    case 0x0cu: // DW_CFA_def_cfa
                        cfa_reg = (uint32_t)llgo2_read_uleb128(&p);
                        cfa_off = (int64_t)llgo2_read_uleb128(&p);
                        break;
                    case 0x0du: // DW_CFA_def_cfa_register
                        cfa_reg = (uint32_t)llgo2_read_uleb128(&p);
                        break;
                    case 0x0eu: // DW_CFA_def_cfa_offset
                        cfa_off = (int64_t)llgo2_read_uleb128(&p);
                        break;
                    case 0x08u: { // DW_CFA_same_value
                        uint64_t r = llgo2_read_uleb128(&p);
                        if (r >= 19u && r <= 30u) saved_mask &= ~(1u << (r - 19u));
                        else if (r >= 72u && r <= 79u) saved_mask &= ~(1u << (12u + r - 72u));
                        break;
                    }
                    default:
                        return false; // Exotic CFA opcode -> fallback to libunwind
                }
            }
        }
    }

    uintptr_t cfa = 0;
    if (cfa_reg == 29u) cfa = (uintptr_t)((int64_t)ctx->fp + cfa_off);
    else if (cfa_reg == 31u) cfa = (uintptr_t)((int64_t)ctx->sp + cfa_off);
    else return false;

    if ((saved_mask & (1u << 11)) == 0u) return false; // x30 (LR) must be saved
    uint64_t new_pc = *(const uint64_t*)(uintptr_t)((int64_t)cfa + reg_off[11]);
    uint64_t new_fp = (saved_mask & (1u << 10)) ? *(const uint64_t*)(uintptr_t)((int64_t)cfa + reg_off[10]) : ctx->fp;
    for (uint32_t i = 0; i < 10u; i++) {
        if (saved_mask & (1u << i)) {
            ctx->x[i] = *(const uint64_t*)(uintptr_t)((int64_t)cfa + reg_off[i]);
        }
    }
    for (uint32_t i = 0; i < 8u; i++) {
        if (saved_mask & (1u << (12u + i))) {
            ctx->d[i] = *(const uint64_t*)(uintptr_t)((int64_t)cfa + reg_off[12u + i]);
        }
    }
    ctx->sp = cfa;
    ctx->fp = new_fp;
    ctx->pc = llgo2_strip_pac(new_pc);
    return ctx->pc != 0u;
}

static uintptr_t llgo2_a64_unwind_step_all(void* raw_ex, void* raw_ctx) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ex;
    llgo2_a64_unwind_ctx* ctx = (llgo2_a64_unwind_ctx*)raw_ctx;
    if (!llgo2_darwin_ui_ensure_init()) return 0;

    bool is_fault = (ex && ex->is_fault != 0);
    for (int depth = 0; depth < 4096; depth++) {
        uintptr_t pc = llgo2_strip_pac(ctx->pc);
        if (pc == 0u) return 0;
        uintptr_t ip = pc - 1u;

        uintptr_t func_start = 0;
        uint32_t enc = 0;
        const uint8_t* lsda = NULL;
        if (!llgo2_darwin_ui_lookup(ip, &func_start, &enc, &lsda)) {
            return 0; // Frame outside main image (e.g. C dylib) -> fallback
        }

        // Step A: Check whether this frame catches our exception (skip frame 0 which is
        // __llgo2_panic_throw / __llgo2_eh_end_catch / __llgo2_goexit itself).
        if (depth > 0 && (enc & 0x40000000u) != 0u) {
            uint32_t pidx = (enc >> 28) & 0x3u;
            if (pidx != g_darwin_ui.go_pers_idx) {
                return 0; // Non-Go personality (e.g. C++/ObjC) -> fallback
            }
            if (lsda != NULL) {
                bool has_handler = false;
                uintptr_t lp = llgo2_lsda_find_lpad(lsda, func_start, ip, is_fault, &has_handler);
                if (lp != 0u) {
                    if (!has_handler) return 0; // Cleanup-only -> fallback
                    return lp; // ctx already holds this frame's exact live register state!
                }
            }
        }

        // Step B: Unwind out of this frame into its caller.
        uint32_t mode = enc & 0x0F000000u;
        if (mode == 0x04000000u) { // UNWIND_ARM64_MODE_FRAME
            uintptr_t fp = ctx->fp;
            if (fp == 0u || (fp & 7u) != 0u) return 0;
            const uint64_t* p = (const uint64_t*)fp;
            if (enc & 0x00000001u) { p -= 2; ctx->x[1] = p[0]; ctx->x[0] = p[1]; } // x20, x19
            if (enc & 0x00000002u) { p -= 2; ctx->x[3] = p[0]; ctx->x[2] = p[1]; } // x22, x21
            if (enc & 0x00000004u) { p -= 2; ctx->x[5] = p[0]; ctx->x[4] = p[1]; } // x24, x23
            if (enc & 0x00000008u) { p -= 2; ctx->x[7] = p[0]; ctx->x[6] = p[1]; } // x26, x25
            if (enc & 0x00000010u) { p -= 2; ctx->x[9] = p[0]; ctx->x[8] = p[1]; } // x28, x27
            if (enc & 0x00000100u) { p -= 2; ctx->d[1] = p[0]; ctx->d[0] = p[1]; } // d9, d8
            if (enc & 0x00000200u) { p -= 2; ctx->d[3] = p[0]; ctx->d[2] = p[1]; } // d11, d10
            if (enc & 0x00000400u) { p -= 2; ctx->d[5] = p[0]; ctx->d[4] = p[1]; } // d13, d12
            if (enc & 0x00000800u) { p -= 2; ctx->d[7] = p[0]; ctx->d[6] = p[1]; } // d15, d14
            const uint64_t* fr = (const uint64_t*)fp;
            ctx->sp = fp + 16u;
            ctx->fp = fr[0];
            ctx->pc = llgo2_strip_pac(fr[1]);
        } else if (mode == 0x03000000u) { // UNWIND_ARM64_MODE_DWARF
            if (!llgo2_a64_step_dwarf_fde(ctx, ip, enc & 0x00FFFFFFu)) {
                return 0;
            }
        } else {
            return 0; // Frameless / PAUTH / unknown -> fallback to libunwind
        }
    }
    return 0;
}

extern void llgo2_a64_try_fast_unwind(void* ex, uintptr_t (*step_fn)(void*, void*))
    __asm__("_llgo2_a64_try_fast_unwind");

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".private_extern _llgo2_a64_try_fast_unwind\n"
    "_llgo2_a64_try_fast_unwind:\n"
    "  sub sp, sp, #208\n"
    "  stp x19, x20, [sp, #0]\n"
    "  stp x21, x22, [sp, #16]\n"
    "  stp x23, x24, [sp, #32]\n"
    "  stp x25, x26, [sp, #48]\n"
    "  stp x27, x28, [sp, #64]\n"
    "  stp x29, x30, [sp, #80]\n"
    "  add x9, sp, #208\n"
    "  str x9, [sp, #96]\n"
    "  str xzr, [sp, #104]\n"
    "  stp d8,  d9,  [sp, #112]\n"
    "  stp d10, d11, [sp, #128]\n"
    "  stp d12, d13, [sp, #144]\n"
    "  stp d14, d15, [sp, #160]\n"
    "  str x0, [sp, #184]\n"
    "  stp x29, x30, [sp, #192]\n"
    "  add x29, sp, #192\n"
    "  mov x8, x1\n"
    "  mov x1, sp\n"
    "  blr x8\n"
    "  cbz x0, Lllgo2_a64_unwind_fallback\n"
    "  mov x16, x0\n"
    "  ldr x0, [sp, #184]\n"
    "  mov x1, #1\n"
    "  ldp x19, x20, [sp, #0]\n"
    "  ldp x21, x22, [sp, #16]\n"
    "  ldp x23, x24, [sp, #32]\n"
    "  ldp x25, x26, [sp, #48]\n"
    "  ldp x27, x28, [sp, #64]\n"
    "  ldr x29, [sp, #80]\n"
    "  ldp d8,  d9,  [sp, #112]\n"
    "  ldp d10, d11, [sp, #128]\n"
    "  ldp d12, d13, [sp, #144]\n"
    "  ldp d14, d15, [sp, #160]\n"
    "  ldr x9, [sp, #96]\n"
    "  mov sp, x9\n"
    "  br x16\n"
    "Lllgo2_a64_unwind_fallback:\n"
    "  ldp x29, x30, [sp, #192]\n"
    "  add sp, sp, #208\n"
    "  ret\n"
);

static LLGO2_TLS llgo2_c_fence* tls_c_fence_top = NULL;

static inline void llgo2_c_fence_jump_if_armed(llgo2_eh_exception* ex) {
    llgo2_c_fence* f = tls_c_fence_top;
    if (__builtin_expect(f != NULL && __llgo2_c_fence_longjmp_fn != NULL, 0)) {
        tls_c_fence_top = f->prev;
        f->pending_ex = ex;
        __llgo2_c_fence_longjmp_fn(&f->jb);
    }
}

static inline void llgo2_eh_raise(llgo2_eh_exception* ex) {
    llgo2_a64_try_fast_unwind(ex, llgo2_a64_unwind_step_all);
    _Unwind_RaiseException(&ex->ue);
    llgo2_c_fence_jump_if_armed(ex);
}

#else

static LLGO2_TLS llgo2_c_fence* tls_c_fence_top = NULL;

static inline void llgo2_c_fence_jump_if_armed(llgo2_eh_exception* ex) {
    llgo2_c_fence* f = tls_c_fence_top;
    if (__builtin_expect(f != NULL && __llgo2_c_fence_longjmp_fn != NULL, 0)) {
        tls_c_fence_top = f->prev;
        f->pending_ex = ex;
        __llgo2_c_fence_longjmp_fn(&f->jb);
    }
}

static inline void llgo2_eh_raise(llgo2_eh_exception* ex) {
    _Unwind_RaiseException(&ex->ue);
    llgo2_c_fence_jump_if_armed(ex);
}

#endif // __APPLE__ && (__aarch64__ || __arm64__)

LLGO2_RT_DEF llgo2_c_fence* llgo2_c_fence_head(void) {
    return tls_c_fence_top;
}

#if defined(__APPLE__)
static bool llgo2_darwin_personality_is_safe(const void* pfn) {
    if (!pfn) return true;
    uintptr_t p = llgo2_strip_pac((uintptr_t)pfn);
    if (p == llgo2_strip_pac((uintptr_t)&__llgo2_eh_personality)) return true;
    Dl_info dli;
    if (dladdr((const void*)p, &dli) != 0 && dli.dli_sname) {
        if (strstr(dli.dli_sname, "gcc_personality") != NULL) return true;
    }
    return false;
}

static bool llgo2_darwin_image_needs_fence(const struct mach_header_64* mh) {
    if (!mh || mh->magic != MH_MAGIC_64) return false;
    // Skip Apple dyld shared-cache system frameworks (all carry valid __unwind_info).
    if ((mh->flags & 0x80000000u) != 0) return false;
    bool is_exe = (mh->filetype == MH_EXECUTE);
    bool is_dylib = (mh->filetype == MH_DYLIB || mh->filetype == MH_BUNDLE);
    if (!is_exe && !is_dylib) return false;

    unsigned long text_sz = 0, ui_sz = 0, eh_sz = 0;
    (void)getsectiondata(mh, "__TEXT", "__text", &text_sz);
    const uint8_t* ui = getsectiondata(mh, "__TEXT", "__unwind_info", &ui_sz);
    const uint8_t* eh = getsectiondata(mh, "__TEXT", "__eh_frame", &eh_sz);
    if (is_dylib && text_sz > 0 && (!ui || ui_sz < sizeof(llgo2_ui_hdr)) && (!eh || eh_sz == 0)) {
        return true; // Shared library compiled with -fno-unwind-tables / zero unwind info.
    }
    if (!ui || ui_sz < sizeof(llgo2_ui_hdr)) return false;

    const llgo2_ui_hdr* hdr = (const llgo2_ui_hdr*)ui;
    if (hdr->version != 1u) return true;

    // Detect C++ / foreign personalities (e.g. ___gxx_personality_v0 for C++ noexcept).
    if (hdr->personalityArrayCount > 0 &&
        hdr->personalityArraySectionOffset + (size_t)hdr->personalityArrayCount * sizeof(uint32_t) <= ui_sz) {
        const uint32_t* parr = (const uint32_t*)(ui + hdr->personalityArraySectionOffset);
        for (uint32_t i = 0; i < hdr->personalityArrayCount; i++) {
            const uintptr_t* slot = (const uintptr_t*)((uintptr_t)mh + parr[i]);
            if (slot && !llgo2_darwin_personality_is_safe((const void*)(*slot))) {
                return true;
            }
        }
    }

    // For user dylibs/bundles, check whether any text function lacks compact/DWARF unwind
    // info (UNWIND_MODE_NONE == 0, e.g. hand-written .S without .cfi_* mixed into a dylib).
    if (is_dylib && hdr->indexCount >= 2u &&
        hdr->indexSectionOffset + (size_t)hdr->indexCount * sizeof(llgo2_ui_idx) <= ui_sz) {
        const uint32_t* common_enc = NULL;
        uint32_t common_cnt = 0;
        if (hdr->commonEncodingsArrayCount > 0 &&
            hdr->commonEncodingsArraySectionOffset + (size_t)hdr->commonEncodingsArrayCount * sizeof(uint32_t) <= ui_sz) {
            common_enc = (const uint32_t*)(ui + hdr->commonEncodingsArraySectionOffset);
            common_cnt = hdr->commonEncodingsArrayCount;
        }
        const llgo2_ui_idx* top = (const llgo2_ui_idx*)(ui + hdr->indexSectionOffset);
        for (uint32_t ti = 0; ti + 1u < hdr->indexCount; ti++) {
            uint32_t p_off = top[ti].secondLevelPagesSectionOffset;
            if (p_off == 0 || p_off + sizeof(llgo2_ui_reg_hdr) > ui_sz) continue;
            const uint8_t* page = ui + p_off;
            uint32_t kind = *(const uint32_t*)page;
            if (kind == 3u && p_off + sizeof(llgo2_ui_comp_hdr) <= ui_sz) {
                const llgo2_ui_comp_hdr* ch = (const llgo2_ui_comp_hdr*)page;
                size_t ents_end = (size_t)p_off + ch->entryPageOffset + (size_t)ch->entryCount * sizeof(uint32_t);
                size_t encs_end = (size_t)p_off + ch->encodingsPageOffset + (size_t)ch->encodingsCount * sizeof(uint32_t);
                if (ents_end > ui_sz || encs_end > ui_sz) continue;
                const uint32_t* ents = (const uint32_t*)(page + ch->entryPageOffset);
                const uint32_t* penc = (const uint32_t*)(page + ch->encodingsPageOffset);
                for (uint16_t j = 0; j < ch->entryCount; j++) {
                    if (j + 1u < ch->entryCount && (ents[j + 1u] & 0x00FFFFFFu) == (ents[j] & 0x00FFFFFFu)) continue;
                    uint32_t eidx = (ents[j] >> 24) & 0xFFu;
                    uint32_t enc = 0;
                    if (eidx < common_cnt) enc = common_enc[eidx];
                    else if (eidx - common_cnt < ch->encodingsCount) enc = penc[eidx - common_cnt];
                    if (enc == 0u) return true;
                }
            } else if (kind == 2u) {
                const llgo2_ui_reg_hdr* rh = (const llgo2_ui_reg_hdr*)page;
                size_t ents_end = (size_t)p_off + rh->entryPageOffset + (size_t)rh->entryCount * sizeof(llgo2_ui_reg_ent);
                if (ents_end > ui_sz) continue;
                const llgo2_ui_reg_ent* rents = (const llgo2_ui_reg_ent*)(page + rh->entryPageOffset);
                for (uint16_t j = 0; j < rh->entryCount; j++) {
                    if (j + 1u < rh->entryCount && rents[j + 1u].functionOffset == rents[j].functionOffset) continue;
                    if (rents[j].encoding == 0u) return true;
                }
            }
        }
    }
    return false;
}
#endif

// Optional link-time static archive (.a / external .o) unwind-safety tables
// emitted by driver/link_cfence.go only when external static archives/objects
// are linked. Weak zero-initialized defaults live in .bss (0 file bytes on
// pure-Go and dylib-only binaries) and are overridden by strong definitions
// in cfence_meta.o when external .a/.o archives are linked.
__attribute__((weak)) void* const* __llgo2_static_unsafe_syms_ptr = NULL;
__attribute__((weak)) size_t       __llgo2_static_unsafe_syms_len = 0;
__attribute__((weak)) void* const* __llgo2_static_safe_syms_ptr = NULL;
__attribute__((weak)) size_t       __llgo2_static_safe_syms_len = 0;
__attribute__((weak)) int32_t      __llgo2_static_has_unsafe = 0;

static _Atomic int32_t g_fence_env_mode = -1; // -1=unset, 0=force off, 1=force on, 2=auto

static int32_t llgo2_fence_get_env_mode(void) {
    int32_t m = atomic_load_explicit(&g_fence_env_mode, memory_order_acquire);
    if (__builtin_expect(m >= 0, 1)) return m;
    const char* env = getenv("LLGO2_C_FENCE");
    if (env && env[0] != '\0') {
        m = (env[0] == '0') ? 0 : 1;
    } else {
        m = 2;
    }
    atomic_store_explicit(&g_fence_env_mode, m, memory_order_release);
    return m;
}

static inline const char* llgo2_path_basename(const char* p) {
    if (!p) return "";
    const char* slash = strrchr(p, '/');
    return slash ? (slash + 1) : p;
}

static inline void llgo2_c_fence_bump_epoch(void) {
    // Safe token is always odd (1, 3, 5, ...); fence token is safe_token + 1 (even).
    __atomic_fetch_add(&__llgo2_c_fence_safe_token, 2u, __ATOMIC_ACQ_REL);
}

static int32_t llgo2_check_static_sym_tables(uintptr_t pc) {
    void* const* utbl = __llgo2_static_unsafe_syms_ptr;
    size_t un = __llgo2_static_unsafe_syms_len;
    if (utbl != NULL && un > 0) {
        for (size_t i = 0; i < un; i++) {
            if (llgo2_strip_pac((uintptr_t)utbl[i]) == pc) {
                return 1; // Known unsafe static .a/.o symbol (or transitive caller)
            }
        }
    }
    void* const* stbl = __llgo2_static_safe_syms_ptr;
    size_t sn = __llgo2_static_safe_syms_len;
    if (stbl != NULL && sn > 0) {
        for (size_t i = 0; i < sn; i++) {
            if (llgo2_strip_pac((uintptr_t)stbl[i]) == pc) {
                return 0; // Verified safe static .a/.o symbol with 0 unsafe transitive deps
            }
        }
    }
    return -1; // Not in static tables
}

static inline bool llgo2_static_archive_has_unsafe(void) {
    return (__llgo2_static_has_unsafe != 0);
}

#if defined(__APPLE__)
#define LLGO2_MAX_TRACKED_IMGS 256u
typedef struct {
    const struct mach_header_64* mh;
    uintptr_t   text_lo;
    uintptr_t   text_hi;
    const char* id_base;
    const char* file_base;
    uint8_t     is_exe;
    uint8_t     self_unsafe;
} llgo2_darwin_img;

static llgo2_darwin_img  g_darwin_imgs[LLGO2_MAX_TRACKED_IMGS];
static _Atomic uint32_t  g_darwin_img_cnt = 0;
static _Atomic int32_t   g_darwin_any_unsafe = 0;
static _Atomic uint32_t  g_darwin_img_lock = 0;

static void llgo2_darwin_add_image_cb(const struct mach_header* raw_mh, intptr_t slide) {
    (void)slide;
    const struct mach_header_64* mh = (const struct mach_header_64*)raw_mh;
    if (!mh || mh->magic != MH_MAGIC_64) return;
    if ((mh->flags & 0x80000000u) != 0) return; // Skip Apple dyld shared cache.
    bool is_exe = (mh->filetype == MH_EXECUTE);
    bool is_dylib = (mh->filetype == MH_DYLIB || mh->filetype == MH_BUNDLE);
    if (!is_exe && !is_dylib) return;

    uintptr_t text_lo = (uintptr_t)mh;
    uintptr_t text_hi = text_lo;
    const char* id_name = NULL;
    const uint8_t* lcp = (const uint8_t*)(mh + 1);
    for (uint32_t ci = 0; ci < mh->ncmds; ci++) {
        const struct load_command* lc = (const struct load_command*)lcp;
        if (lc->cmdsize < sizeof(struct load_command)) break;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* sc = (const struct segment_command_64*)lc;
            if (memcmp(sc->segname, "__TEXT", 6) == 0) {
                text_lo = (uintptr_t)mh;
                text_hi = text_lo + (uintptr_t)sc->vmsize;
            }
        } else if (lc->cmd == LC_ID_DYLIB) {
            const struct dylib_command* dc = (const struct dylib_command*)lc;
            if (dc->dylib.name.offset < lc->cmdsize) {
                id_name = (const char*)lc + dc->dylib.name.offset;
            }
        }
        lcp += lc->cmdsize;
    }
    Dl_info dli;
    const char* file_name = (dladdr((const void*)mh, &dli) != 0 && dli.dli_fname) ? dli.dli_fname : NULL;
    bool self_unsafe = llgo2_darwin_image_needs_fence(mh);

    while (atomic_exchange_explicit(&g_darwin_img_lock, 1u, memory_order_acquire) != 0u) {
        llgo2_cpu_pause();
    }
    uint32_t cnt = atomic_load_explicit(&g_darwin_img_cnt, memory_order_relaxed);
    bool dup = false;
    for (uint32_t i = 0; i < cnt; i++) {
        if (g_darwin_imgs[i].mh == mh) {
            dup = true;
            break;
        }
    }
    if (!dup && cnt < LLGO2_MAX_TRACKED_IMGS) {
        g_darwin_imgs[cnt].mh = mh;
        g_darwin_imgs[cnt].text_lo = text_lo;
        g_darwin_imgs[cnt].text_hi = text_hi;
        g_darwin_imgs[cnt].id_base = llgo2_path_basename(id_name);
        g_darwin_imgs[cnt].file_base = llgo2_path_basename(file_name);
        g_darwin_imgs[cnt].is_exe = is_exe ? 1u : 0u;
        g_darwin_imgs[cnt].self_unsafe = self_unsafe ? 1u : 0u;
        atomic_store_explicit(&g_darwin_img_cnt, cnt + 1u, memory_order_release);
    }
    atomic_store_explicit(&g_darwin_img_lock, 0u, memory_order_release);

    if (self_unsafe) {
        atomic_store_explicit(&g_darwin_any_unsafe, 1, memory_order_release);
        __llgo2_c_fence_enabled = 1;
        llgo2_c_fence_bump_epoch();
    }
}

static bool llgo2_darwin_img_transitive_unsafe(uint32_t idx, uint32_t cnt, uint8_t* visited) {
    if (idx >= cnt || idx >= LLGO2_MAX_TRACKED_IMGS) return false;
    if (visited[idx]) return false;
    visited[idx] = 1;
    const llgo2_darwin_img* img = &g_darwin_imgs[idx];
    if (img->self_unsafe) return true;
    const struct mach_header_64* mh = img->mh;
    if (!mh) return false;
    const uint8_t* lcp = (const uint8_t*)(mh + 1);
    for (uint32_t ci = 0; ci < mh->ncmds; ci++) {
        const struct load_command* lc = (const struct load_command*)lcp;
        if (lc->cmdsize < sizeof(struct load_command)) break;
        if (lc->cmd == LC_LOAD_DYLIB || lc->cmd == LC_LOAD_WEAK_DYLIB ||
            lc->cmd == LC_REEXPORT_DYLIB || lc->cmd == LC_LAZY_LOAD_DYLIB) {
            const struct dylib_command* dc = (const struct dylib_command*)lc;
            if (dc->dylib.name.offset < lc->cmdsize) {
                const char* dep = (const char*)lc + dc->dylib.name.offset;
                if (strstr(dep, "libc++") != NULL || strstr(dep, "libstdc++") != NULL) {
                    return true;
                }
                const char* dep_base = llgo2_path_basename(dep);
                if (dep_base && dep_base[0]) {
                    for (uint32_t j = 0; j < cnt; j++) {
                        if (j == idx || g_darwin_imgs[j].is_exe) continue;
                        if ((g_darwin_imgs[j].id_base && g_darwin_imgs[j].id_base[0] &&
                             strcmp(g_darwin_imgs[j].id_base, dep_base) == 0) ||
                            (g_darwin_imgs[j].file_base && g_darwin_imgs[j].file_base[0] &&
                             strcmp(g_darwin_imgs[j].file_base, dep_base) == 0)) {
                            if (llgo2_darwin_img_transitive_unsafe(j, cnt, visited)) return true;
                        }
                    }
                }
            }
        }
        lcp += lc->cmdsize;
    }
    return false;
}

static int32_t llgo2_darwin_probe_target(uintptr_t pc) {
    uint32_t cnt = atomic_load_explicit(&g_darwin_img_cnt, memory_order_acquire);
    int32_t found = -1;
    for (uint32_t i = 0; i < cnt; i++) {
        if (pc >= g_darwin_imgs[i].text_lo && pc < g_darwin_imgs[i].text_hi) {
            found = (int32_t)i;
            break;
        }
    }
    if (found < 0) {
        Dl_info dli;
        if (dladdr((const void*)pc, &dli) == 0 || !dli.dli_fbase) {
            return 1; // Unknown / JIT code: fence conservatively.
        }
        const struct mach_header_64* mh = (const struct mach_header_64*)dli.dli_fbase;
        if (mh->magic == MH_MAGIC_64 && (mh->flags & 0x80000000u) != 0) {
            // Apple dyld shared-cache framework: safe unless C++ runtime.
            if (dli.dli_fname && (strstr(dli.dli_fname, "libc++") != NULL)) return 1;
            return 0;
        }
        for (uint32_t i = 0; i < cnt; i++) {
            if (g_darwin_imgs[i].mh == mh) {
                found = (int32_t)i;
                break;
            }
        }
        if (found < 0) {
            return llgo2_darwin_image_needs_fence(mh) ? 1 : 0;
        }
    }
    if (g_darwin_imgs[found].is_exe) {
        // Static .a symbols were already classified above; remaining MH_EXECUTE
        // targets (e.g. inline static CGo helpers) conservatively defer to
        // whether any unsafe dylib/static archive is linked in the process.
        if (g_darwin_imgs[found].self_unsafe ||
            atomic_load_explicit(&g_darwin_any_unsafe, memory_order_acquire) != 0 ||
            llgo2_static_archive_has_unsafe()) {
            return 1;
        }
        return 0;
    }
    uint8_t visited[LLGO2_MAX_TRACKED_IMGS];
    memset(visited, 0, sizeof(visited));
    return llgo2_darwin_img_transitive_unsafe((uint32_t)found, cnt, visited) ? 1 : 0;
}

#elif defined(__linux__) && defined(__GLIBC__)
#define LLGO2_MAX_LINUX_DSOS 256u
typedef struct {
    uintptr_t        addr;
    uintptr_t        text_lo;
    uintptr_t        text_hi;
    const char*      name;
    const char*      base;
    const ElfW(Dyn)* dyn;
    const uint8_t*   eh_hdr;
    size_t           eh_hdr_sz;
    uint8_t          is_exe;
    uint8_t          self_unsafe;
} llgo2_linux_dso;

typedef struct {
    llgo2_linux_dso dsos[LLGO2_MAX_LINUX_DSOS];
    uint32_t        cnt;
    bool            any_unsafe;
} llgo2_linux_snap;

struct llgo2_dwarf_eh_bases {
    void* tbase;
    void* dbase;
    void* func;
};
extern const void* _Unwind_Find_FDE(void* pc, struct llgo2_dwarf_eh_bases* bases) __attribute__((weak));

static int llgo2_linux_collect_phdr_cb(struct dl_phdr_info* info, size_t size, void* data) {
    (void)size;
    llgo2_linux_snap* snap = (llgo2_linux_snap*)data;
    if (snap->cnt >= LLGO2_MAX_LINUX_DSOS) return 0;
    const char* name = info->dlpi_name ? info->dlpi_name : "";
    if (strstr(name, "linux-vdso") != NULL) return 0;

    bool is_exe = (name[0] == '\0');
    uintptr_t text_lo = (uintptr_t)-1, text_hi = 0;
    const ElfW(Phdr)* eh_ph = NULL;
    const ElfW(Dyn)* dyn = NULL;
    uintptr_t bsearch_pc = (uintptr_t)&bsearch;
    bool contains_bsearch = false;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr)* ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_GNU_EH_FRAME) {
            eh_ph = ph;
        } else if (ph->p_type == PT_DYNAMIC) {
            dyn = (const ElfW(Dyn)*)((uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr);
        } else if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X) != 0) {
            uintptr_t lo = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
            uintptr_t hi = lo + (uintptr_t)ph->p_memsz;
            if (lo < text_lo) text_lo = lo;
            if (hi > text_hi) text_hi = hi;
            if (bsearch_pc >= lo && bsearch_pc < hi) contains_bsearch = true;
        }
    }
    bool self_unsafe = false;
    const uint8_t* eh_hdr = NULL;
    size_t eh_hdr_sz = 0;
    if (!is_exe) {
        if (strstr(name, "libstdc++") != NULL || strstr(name, "libc++") != NULL) {
            self_unsafe = true;
        } else if (!eh_ph || eh_ph->p_memsz < 12u) {
            self_unsafe = true;
        } else {
            eh_hdr = (const uint8_t*)((uintptr_t)info->dlpi_addr + (uintptr_t)eh_ph->p_vaddr);
            eh_hdr_sz = (size_t)eh_ph->p_memsz;
            if (eh_hdr[0] != 1u) {
                self_unsafe = true;
            } else {
                const uint8_t* p = eh_hdr + 4u;
                (void)eh_read_encoded(&p, eh_hdr[1]);
                uintptr_t fde_cnt = eh_read_encoded(&p, eh_hdr[2]);
                if (fde_cnt == 0u || (contains_bsearch && fde_cnt < 16u)) {
                    self_unsafe = true;
                }
            }
        }
    }
    llgo2_linux_dso* d = &snap->dsos[snap->cnt++];
    d->addr = (uintptr_t)info->dlpi_addr;
    d->text_lo = (text_lo <= text_hi) ? text_lo : 0;
    d->text_hi = text_hi;
    d->name = name;
    d->base = llgo2_path_basename(name);
    d->dyn = dyn;
    d->eh_hdr = eh_hdr;
    d->eh_hdr_sz = eh_hdr_sz;
    d->is_exe = is_exe ? 1u : 0u;
    d->self_unsafe = self_unsafe ? 1u : 0u;
    if (self_unsafe) snap->any_unsafe = true;
    return 0;
}

static bool llgo2_linux_dso_transitive_unsafe(const llgo2_linux_snap* snap, uint32_t idx, uint8_t* visited) {
    if (idx >= snap->cnt || idx >= LLGO2_MAX_LINUX_DSOS) return false;
    if (visited[idx]) return false;
    visited[idx] = 1;
    const llgo2_linux_dso* d = &snap->dsos[idx];
    if (d->self_unsafe) return true;
    if (!d->dyn) return false;
    const char* strtab = NULL;
    for (const ElfW(Dyn)* dp = d->dyn; dp->d_tag != DT_NULL; dp++) {
        if (dp->d_tag == DT_STRTAB) {
            uintptr_t sv = (uintptr_t)dp->d_un.d_ptr;
            strtab = (const char*)((sv < d->addr) ? (d->addr + sv) : sv);
            break;
        }
    }
    if (!strtab) return false;
    for (const ElfW(Dyn)* dp = d->dyn; dp->d_tag != DT_NULL; dp++) {
        if (dp->d_tag != DT_NEEDED) continue;
        const char* dep = strtab + dp->d_un.d_val;
        if (strstr(dep, "libstdc++") != NULL || strstr(dep, "libc++") != NULL) return true;
        const char* dep_base = llgo2_path_basename(dep);
        for (uint32_t j = 0; j < snap->cnt; j++) {
            if (j == idx || snap->dsos[j].is_exe) continue;
            if (snap->dsos[j].base && strcmp(snap->dsos[j].base, dep_base) == 0) {
                if (llgo2_linux_dso_transitive_unsafe(snap, j, visited)) return true;
            }
        }
    }
    return false;
}

static int32_t llgo2_linux_probe_target(uintptr_t pc) {
    llgo2_linux_snap snap;
    memset(&snap, 0, sizeof(snap));
    dl_iterate_phdr(llgo2_linux_collect_phdr_cb, &snap);
    int32_t found = -1;
    for (uint32_t i = 0; i < snap.cnt; i++) {
        if (pc >= snap.dsos[i].text_lo && pc < snap.dsos[i].text_hi) {
            found = (int32_t)i;
            break;
        }
    }
    if (found < 0) return 1; // Unknown / JIT code: fence conservatively.
    if (snap.dsos[found].is_exe) {
        if (snap.any_unsafe || llgo2_static_archive_has_unsafe() ||
            dlsym(RTLD_DEFAULT, "__gxx_personality_v0") != NULL) {
            return 1;
        }
        return 0;
    }
    // Check whether pc itself has an FDE (catches mixed .c + no-.cfi .S inside a .so!).
    if (&_Unwind_Find_FDE != NULL) {
        struct llgo2_dwarf_eh_bases bases;
        if (_Unwind_Find_FDE((void*)pc, &bases) == NULL) {
            return 1;
        }
    }
    uint8_t visited[LLGO2_MAX_LINUX_DSOS];
    memset(visited, 0, sizeof(visited));
    return llgo2_linux_dso_transitive_unsafe(&snap, (uint32_t)found, visited) ? 1 : 0;
}
#endif

LLGO2_RT_DEF int32_t llgo2_c_fence_probe_target(void* target_fn) {
    int32_t mode = llgo2_fence_get_env_mode();
    if (mode == 0) return 0;
    if (mode == 1) return 1;
    if (!target_fn) return 1;

    uintptr_t pc = llgo2_strip_pac((uintptr_t)target_fn);
    int32_t st = llgo2_check_static_sym_tables(pc);
    if (st >= 0) return st;

#if defined(__APPLE__)
    return llgo2_darwin_probe_target(pc);
#elif defined(__linux__)
#if !defined(__GLIBC__)
    return 1; // Alpine musl / Bionic libc lacks FDEs on bsearch/qsort.
#else
    return llgo2_linux_probe_target(pc);
#endif
#else
    return 1;
#endif
}

LLGO2_RT_DEF void llgo2_c_fence_auto_probe(void) {
    static _Atomic int g_probed = 0;
    if (atomic_exchange_explicit(&g_probed, 1, memory_order_acq_rel) != 0) return;

    int32_t mode = llgo2_fence_get_env_mode();
    if (mode == 0) {
        __llgo2_c_fence_enabled = 0;
        llgo2_c_fence_bump_epoch();
        return;
    }
    if (mode == 1) {
        __llgo2_c_fence_enabled = 1;
        llgo2_c_fence_bump_epoch();
        return;
    }
    if (llgo2_static_archive_has_unsafe()) {
        __llgo2_c_fence_enabled = 1;
    }
#if defined(__APPLE__)
    _dyld_register_func_for_add_image(llgo2_darwin_add_image_cb);
#elif defined(__linux__)
#if !defined(__GLIBC__)
    __llgo2_c_fence_enabled = 1;
#else
    if (dlsym(RTLD_DEFAULT, "__gxx_personality_v0") != NULL) {
        __llgo2_c_fence_enabled = 1;
    } else {
        llgo2_linux_snap snap;
        memset(&snap, 0, sizeof(snap));
        dl_iterate_phdr(llgo2_linux_collect_phdr_cb, &snap);
        if (snap.any_unsafe) {
            __llgo2_c_fence_enabled = 1;
        }
    }
#endif
#else
    __llgo2_c_fence_enabled = 1;
#endif
    llgo2_c_fence_bump_epoch();
}

void __llgo2_c_fence_push(void* raw_fence, void (*lj)(void*), void* caller_fp) {
    if (lj) __llgo2_c_fence_longjmp_fn = lj;
    llgo2_c_fence* f = (llgo2_c_fence*)raw_fence;
    f->prev = tls_c_fence_top;
    f->saved_gc_frame = __llgo2_tls.gc_frame;
    f->saved_dstack_top = __llgo2_tls.dstack_top;
    f->saved_eh_catch_top = tls_eh_catch_top;
    f->saved_m_state = __llgo2_tls_m_state;
    f->saved_fp = (uintptr_t)caller_fp;
    f->callback_fp = 0;
    f->saved_ns_depth = __llgo2_tls.no_suspend_depth;
    f->saved_ns_expected = __llgo2_tls.no_suspend_expected;
    f->pending_ex = NULL;
    tls_c_fence_top = f;
}

void __llgo2_c_fence_pop(void* raw_fence) {
    llgo2_c_fence* f = (llgo2_c_fence*)raw_fence;
    if (__builtin_expect(tls_c_fence_top == f, 1)) {
        tls_c_fence_top = f->prev;
        return;
    }
    llgo2_c_fence** cur = &tls_c_fence_top;
    while (*cur && *cur != f) cur = &(*cur)->prev;
    if (*cur == f) *cur = f->prev;
}

void __llgo2_c_fence_intercept_if_panicking(void) {
    llgo2_c_fence* f = tls_c_fence_top;
    if (__builtin_expect(f == NULL || __llgo2_c_fence_longjmp_fn == NULL, 1)) return;
    llgo2_eh_catch_slot* s = tls_eh_catch_top;
    // Only intercept when a new catch slot was entered inside this C->Go callback
    // (s != f->saved_eh_catch_top), avoiding false positives when C was invoked from
    // an outer Go defer that already had an active panic.
    if (!s || s == f->saved_eh_catch_top) return;
    llgo2_eh_exception* ex = s->ex;
    if (!ex || ex->recovered) return;
    s->ex = NULL;
    s->active = 0;
    tls_eh_catch_top = s->prev;
    tls_c_fence_top = f->prev;
    f->pending_ex = ex;
    __llgo2_c_fence_longjmp_fn(&f->jb);
}

void __llgo2_eh_enter_lpad(void* raw_slot, void* raw_ue, void* defer_fp, int32_t selector) {
    (void)selector;
    llgo2_eh_catch_slot* s = (llgo2_eh_catch_slot*)raw_slot;
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ue;
    if (!s) return;
    // If unwinding bypassed emitExitC after a C call, ensure M is back in Go mode.
    llgo2_m_state* m = __llgo2_tls_m_state;
    if (m && __builtin_expect(atomic_load_explicit(&m->in_c_since, memory_order_relaxed) != 0u, 0)) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_release);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            llgo2_gc_frame_1 root;
            root.hdr.prev = __llgo2_tls.gc_frame;
            root.hdr.nslots = 1;
            root.hdr.nranges = 0;
            root.slot0 = ex ? ex->val.data : NULL;
            __llgo2_tls.gc_frame = &root.hdr;
            __llgo2_exitsyscall_slow(m);
            __llgo2_tls.gc_frame = root.hdr.prev;
        }
    }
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

void __llgo2_c_fence_rethrow(void* raw_fence) {
    llgo2_c_fence* f = (llgo2_c_fence*)raw_fence;
    llgo2_eh_exception* ex = (llgo2_eh_exception*)f->pending_ex;
    f->pending_ex = NULL;
    __llgo2_tls.gc_frame = f->saved_gc_frame;
    __llgo2_dstack_unwind_to(f->saved_dstack_top);
    tls_eh_catch_top = f->saved_eh_catch_top;
    __llgo2_tls.no_suspend_depth = f->saved_ns_depth;
    __llgo2_tls.no_suspend_expected = f->saved_ns_expected;
    llgo2_m_state* m = f->saved_m_state ? f->saved_m_state : __llgo2_tls_m_state;
    if (m) {
        atomic_store_explicit(&m->in_c_since, 0u, memory_order_release);
        if (__builtin_expect(atomic_load_explicit(&m->detached, memory_order_relaxed) != 0, 0)) {
            llgo2_gc_frame_1 root;
            root.hdr.prev = __llgo2_tls.gc_frame;
            root.hdr.nslots = 1;
            root.hdr.nranges = 0;
            root.slot0 = ex ? ex->val.data : NULL;
            __llgo2_tls.gc_frame = &root.hdr;
            __llgo2_exitsyscall_slow(m);
            __llgo2_tls.gc_frame = root.hdr.prev;
        }
    }
    if (!ex) abort();
    llgo2_eh_raise(ex);
    if (ex->is_goexit) {
        llgo2_goexit_main_park(ex);
    }
    llgo2_eh_ensure_snap_trimmed(ex);
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
    __builtin_unreachable();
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
    llgo2_eh_raise(ex);
    if (ex->is_goexit) {
        llgo2_goexit_main_park(ex);
    }
    llgo2_eh_ensure_snap_trimmed(ex);
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
    __builtin_unreachable();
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
#if LLGO2_HAS_EXECINFO
    if (__builtin_expect(tp != 0, 0)) {
        void* frames[32];
        int nf = backtrace(frames, 32);
        backtrace_symbols_fd(frames, nf, 2);
    }
#endif
#endif
    llgo2_eh_exception* ex = llgo2_eh_alloc_ex();
    if (!ex) llgo2_panic_abort(vtable, data);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = vtable;
    ex->val.data = data;
    ex->recovered = 0;
    if (!llgo2_try_inherit_repanic_snap(ex, vtable, data)) {
        llgo2_capture_panic_snap(ex);
    }
    llgo2_eh_raise(ex);
    llgo2_eh_ensure_snap_trimmed(ex);
    llgo2_panic_abort_ex(vtable, data, ex->snap_pcs, ex->snap_len);
}

void __llgo2_goexit(void) {
    llgo2_eh_exception* ex = llgo2_eh_alloc_ex();
    if (!ex) abort();
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->is_goexit = 1;
    llgo2_eh_raise(ex);
    llgo2_goexit_main_park(ex);
}

void __llgo2_eh_coro_handle_exit(void* raw_ue) {
    llgo2_eh_exception* ex = (llgo2_eh_exception*)raw_ue;
    if (!ex) return;
    if (ex->is_goexit) {
        llgo2_eh_free_ex(ex);
        return;
    }
    llgo2_eh_ensure_snap_trimmed(ex);
    llgo2_panic_abort_ex(ex->val.vtable, ex->val.data, ex->snap_pcs, ex->snap_len);
    __builtin_unreachable();
}

void __llgo2_panic_finish(void* raw_frame) {
    __llgo2_eh_end_catch(raw_frame);
}

LLGO2_RT_DEF void llgo2_eh_throw_fault(void* vtable, void* data) {
    llgo2_eh_exception* ex = llgo2_eh_alloc_ex();
    if (!ex) llgo2_panic_abort(vtable, data);
    ex->ue.exception_class = LLGO2_EH_CLASS;
    ex->ue.exception_cleanup = llgo2_eh_cleanup;
    ex->val.vtable = vtable;
    ex->val.data = data;
    ex->recovered = 0;
    ex->is_fault = 1;
    llgo2_capture_panic_snap(ex);
    llgo2_eh_raise(ex);
    llgo2_eh_ensure_snap_trimmed(ex);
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
