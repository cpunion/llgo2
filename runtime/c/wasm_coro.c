// ============================================================================
// Stackless Coroutine Scheduler & Channels (GC-traced!)
// ============================================================================

typedef int32_t (*llgo2_resume_fn)(void* frame);

typedef struct llgo2_coro {
    llgo2_resume_fn    resume;
    void*              frame;
    struct llgo2_coro* next;
    struct llgo2_coro* all_next;
    void*              send_src;
    void*              recv_dst;
    bool*              recv_ok;
    uint8_t            handoff_done;
    uint8_t            done;
} llgo2_coro;

typedef struct llgo2_chan {
    int64_t            elem_size;
    int64_t            cap;
    int64_t            count;
    int64_t            head;
    int64_t            tail;
    uint8_t*           buf;
    bool               closed;
    uint8_t            elem_has_ptr;
    llgo2_coro*        sendq_head;
    llgo2_coro*        sendq_tail;
    llgo2_coro*        recvq_head;
    llgo2_coro*        recvq_tail;
    struct llgo2_chan* all_next;
} llgo2_chan;

static llgo2_coro* g_all_coros = (llgo2_coro*)0;
static llgo2_chan* g_all_chans = (llgo2_chan*)0;
static llgo2_coro* g_rq_head = (llgo2_coro*)0;
static llgo2_coro* g_rq_tail = (llgo2_coro*)0;
static llgo2_coro* g_cur_coro = (llgo2_coro*)0;

static void rt_trace_coro_chan_roots(void (*mark_fn)(void*)) {
    if (g_wasm_mr) mark_fn(g_wasm_mr);
    for (llgo2_coro* c = g_all_coros; c != (llgo2_coro*)0; c = c->all_next) {
        if (c->done) continue;
        mark_fn(c);
        if (c->frame) mark_fn(c->frame);
        if (c->send_src) mark_fn(c->send_src);
        if (c->recv_dst) mark_fn(c->recv_dst);
    }
    if (g_cur_coro) {
        mark_fn(g_cur_coro);
        if (g_cur_coro->frame) mark_fn(g_cur_coro->frame);
    }
    for (llgo2_chan* ch = g_all_chans; ch != (llgo2_chan*)0; ch = ch->all_next) {
        if (ch->count > 0 && ch->buf && ch->elem_has_ptr) {
            for (int64_t k = 0; k < ch->count; k++) {
                int64_t idx = (ch->head + k) % ch->cap;
                uint8_t* slot = ch->buf + (uint32_t)(idx * ch->elem_size);
                for (int64_t off = 0; off + (int64_t)sizeof(void*) <= ch->elem_size; off += (int64_t)sizeof(void*)) {
                    void* child = (void*)0;
                    mem_copy(&child, slot + off, sizeof(void*));
                    if (child) mark_fn(child);
                }
            }
        }
    }
}

static void rq_push(llgo2_coro* c) {
    c->next = (llgo2_coro*)0;
    if (g_rq_tail) { g_rq_tail->next = c; g_rq_tail = c; }
    else { g_rq_head = g_rq_tail = c; }
}

static llgo2_coro* rq_pop(void) {
    llgo2_coro* c = g_rq_head;
    if (!c) return (llgo2_coro*)0;
    g_rq_head = c->next;
    if (!g_rq_head) g_rq_tail = (llgo2_coro*)0;
    c->next = (llgo2_coro*)0;
    return c;
}

static void wq_push(llgo2_coro** h, llgo2_coro** t, llgo2_coro* c) {
    c->next = (llgo2_coro*)0;
    if (*t) { (*t)->next = c; *t = c; } else { *h = *t = c; }
}

static llgo2_coro* wq_pop(llgo2_coro** h, llgo2_coro** t) {
    llgo2_coro* c = *h;
    if (!c) return (llgo2_coro*)0;
    *h = c->next;
    if (!*h) *t = (llgo2_coro*)0;
    c->next = (llgo2_coro*)0;
    return c;
}

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    llgo2_coro* c = (llgo2_coro*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_coro), (int64_t)sizeof(llgo2_coro), ~0ULL);
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;
    c->all_next = g_all_coros;
    g_all_coros = c;
    rq_push(c);
}

void __llgo2_coro_requeue_self(void) {
    if (g_cur_coro) rq_push(g_cur_coro);
}

void __llgo2_coro_select_park(void) {
    if (g_cur_coro) rq_push(g_cur_coro);
}

void __llgo2_sched_run(void) {
    while (g_rq_head != (llgo2_coro*)0) {
        llgo2_coro* c = rq_pop();
        g_cur_coro = c;
        int32_t st = c->resume(c->frame);
        if (st == 0) c->done = 1;
        g_cur_coro = (llgo2_coro*)0;
    }
}

void __llgo2_coro_run_sync(void* resume_fn, void* frame) {
    if (!resume_fn) return;
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 2u);
    rf.slots[0] = frame;
    llgo2_coro* prev = g_cur_coro;
    rf.slots[1] = prev ? prev->frame : (void*)0;
    llgo2_coro self;
    mem_zero(&self, sizeof(self));
    self.resume = (llgo2_resume_fn)resume_fn;
    self.frame = frame;
    rq_push(&self);
    int done = 0;
    while (!done && g_rq_head != (llgo2_coro*)0) {
        llgo2_coro* c = rq_pop();
        g_cur_coro = c;
        int32_t st = c->resume(c->frame);
        if (st == 0) c->done = 1;
        g_cur_coro = (llgo2_coro*)0;
        if (c == &self && st == 0) done = 1;
    }
    g_cur_coro = prev;
    rt_root_pop(&rf);
}

int64_t __llgo2_chan_len(void* chp) { llgo2_chan* ch = (llgo2_chan*)chp; return ch ? ch->count : 0; }
int64_t __llgo2_chan_cap(void* chp) { llgo2_chan* ch = (llgo2_chan*)chp; return ch ? ch->cap : 0; }

void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    if (elem_size <= 0) elem_size = 4;
    llgo2_rt_root_frame8 rf;
    rt_root_push(&rf, 1u);
    llgo2_chan* ch = (llgo2_chan*)__llgo2_alloc_gc((int64_t)sizeof(llgo2_chan), (int64_t)sizeof(llgo2_chan), ~0ULL);
    rf.slots[0] = ch;
    ch->elem_size = elem_size;
    ch->cap = cap;
    ch->elem_has_ptr = elem_has_ptr ? 1u : 0u;
    if (cap > 0) {
        int64_t bsz = cap * elem_size;
        ch->buf = (uint8_t*)__llgo2_alloc_gc(bsz, elem_has_ptr ? bsz : 0, elem_has_ptr ? ~0ULL : 0ULL);
    }
    ch->all_next = g_all_chans;
    g_all_chans = ch;
    rt_root_pop(&rf);
    return ch;
}

bool __llgo2_chan_try_send(void* chp, void* val_ptr) {
    if (g_cur_coro && g_cur_coro->handoff_done) {
        g_cur_coro->handoff_done = 0;
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch || ch->closed) __builtin_trap();
    if (ch->recvq_head) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst && val_ptr) mem_copy(r->recv_dst, val_ptr, (uint32_t)ch->elem_size);
        if (r->recv_ok) *r->recv_ok = true;
        r->handoff_done = 1;
        rq_push(r);
        return true;
    }
    if (ch->cap > 0 && ch->count < ch->cap) {
        mem_copy(ch->buf + (uint32_t)(ch->tail * ch->elem_size), val_ptr, (uint32_t)ch->elem_size);
        ch->tail = (ch->tail + 1) % ch->cap;
        ch->count++;
        return true;
    }
    if (g_cur_coro) {
        g_cur_coro->send_src = val_ptr;
        wq_push(&ch->sendq_head, &ch->sendq_tail, g_cur_coro);
    }
    return false;
}

bool __llgo2_chan_try_recv(void* chp, void* out_val_ptr, bool* out_ok_ptr) {
    if (g_cur_coro && g_cur_coro->handoff_done) {
        g_cur_coro->handoff_done = 0;
        return true;
    }
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch) return false;
    if (ch->cap > 0 && ch->count > 0) {
        mem_copy(out_val_ptr, ch->buf + (uint32_t)(ch->head * ch->elem_size), (uint32_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        ch->head = (ch->head + 1) % ch->cap;
        ch->count--;
        if (ch->sendq_head) {
            llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
            mem_copy(ch->buf + (uint32_t)(ch->tail * ch->elem_size), s->send_src, (uint32_t)ch->elem_size);
            ch->tail = (ch->tail + 1) % ch->cap;
            ch->count++;
            s->handoff_done = 1;
            rq_push(s);
        }
        return true;
    }
    if (ch->sendq_head) {
        llgo2_coro* s = wq_pop(&ch->sendq_head, &ch->sendq_tail);
        mem_copy(out_val_ptr, s->send_src, (uint32_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = true;
        s->handoff_done = 1;
        rq_push(s);
        return true;
    }
    if (ch->closed) {
        mem_zero(out_val_ptr, (uint32_t)ch->elem_size);
        if (out_ok_ptr) *out_ok_ptr = false;
        return true;
    }
    if (g_cur_coro) {
        g_cur_coro->recv_dst = out_val_ptr;
        g_cur_coro->recv_ok = out_ok_ptr;
        wq_push(&ch->recvq_head, &ch->recvq_tail, g_cur_coro);
    }
    return false;
}

void __llgo2_chan_close(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    if (!ch || ch->closed) __builtin_trap();
    ch->closed = true;
    while (ch->recvq_head) {
        llgo2_coro* r = wq_pop(&ch->recvq_head, &ch->recvq_tail);
        if (r->recv_dst) mem_zero(r->recv_dst, (uint32_t)ch->elem_size);
        if (r->recv_ok) *r->recv_ok = false;
        r->handoff_done = 1;
        rq_push(r);
    }
}

void __llgo2_unsafe_slice_check(void* ptr, int64_t len, int64_t elem_size, int64_t is_unsigned) {
    if ((!is_unsigned && len < 0) || (!ptr && len != 0)) __builtin_trap();
    (void)elem_size;
}
void __llgo2_unsafe_string_check(void* ptr, int64_t len, int64_t is_unsigned) {
    if ((!is_unsigned && len < 0) || (!ptr && len != 0)) __builtin_trap();
}
void __llgo2_panic_wrap(void) { __builtin_trap(); }
void __llgo2_panic_shift(void) { __builtin_trap(); }

typedef struct llgo2_wasm_defer_entry {
    void* fv;
} llgo2_wasm_defer_entry;

#if defined(__wasm__) && defined(__wasm_exception_handling__)
typedef struct {
    void*    id;
    uint32_t label;
} llgo2_wasm_jmp_buf;

typedef struct {
    void* env;
    int   val;
} llgo2_wasm_lj_arg;

static llgo2_wasm_lj_arg g_wasm_lj_arg;
#ifdef __wasm64__
__asm__(".globl __c_longjmp\n.tagtype __c_longjmp i64\n__c_longjmp:\n");
#else
__asm__(".globl __c_longjmp\n.tagtype __c_longjmp i32\n__c_longjmp:\n");
#endif

void __wasm_setjmp(void* env, uint32_t label, void* id) {
    llgo2_wasm_jmp_buf* jb = (llgo2_wasm_jmp_buf*)env;
    jb->id = id;
    jb->label = label;
}

uint32_t __wasm_setjmp_test(void* env, void* id) {
    llgo2_wasm_jmp_buf* jb = (llgo2_wasm_jmp_buf*)env;
    return (jb->id == id) ? jb->label : 0;
}

__attribute__((noreturn)) void __wasm_longjmp(void* env, int val) {
    g_wasm_lj_arg.env = env;
    g_wasm_lj_arg.val = (val == 0) ? 1 : val;
    __builtin_wasm_throw(1, &g_wasm_lj_arg);
}
#endif

typedef struct llgo2_wasm_panic_frame {
    struct llgo2_wasm_panic_frame* prev;
    llgo2_wasm_eh_iface            val;
    llgo2_wasm_defer_entry*        defers;
    int64_t                        defers_len;
    int64_t                        defers_cap;
    uint8_t                        panicking;
    uint8_t                        recovered;
    uint8_t                        in_defer_drain;
    uint8_t                        is_goexit;
    uint8_t                        in_inline_defer;
    uint8_t                        _pad[3];
    llgo2_wasm_defer_entry         inline_defers[4];
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    llgo2_wasm_jmp_buf             jbuf;
#endif
} llgo2_wasm_panic_frame;

static llgo2_wasm_panic_frame* g_wasm_panic_top = (llgo2_wasm_panic_frame*)0;

static inline void wasm_call_fv0(void* fv) {
    if (!fv) return;
    typedef void (*fn0_t)(void*);
    fn0_t fn = *(fn0_t*)fv;
    if (fn) fn(fv);
}

static void wasm_sjlj_throw(void* rt, void* data, uint8_t is_goexit) {
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    llgo2_wasm_panic_frame* f = g_wasm_panic_top;
    if (f) {
        f->val.vtable = rt;
        f->val.data = data;
        f->panicking = 1;
        f->recovered = 0;
        f->is_goexit = is_goexit;
        f->in_defer_drain = 0;
        f->in_inline_defer = 0;
        __wasm_longjmp(&f->jbuf, 1);
    }
#endif
    (void)is_goexit;
    rt_console_write("panic", 5);
    if (rt && data) {
        const llgo2_abi_type* t = (const llgo2_abi_type*)rt;
        uint8_t k = t->kind & 0x1Fu;
        if (k == 24u || k == 22u || k == 25u) {
            const llgo2_wasm_str* s = (const llgo2_wasm_str*)data;
            if (s->data && s->len > 0 && s->len < 4096) {
                rt_console_write(": ", 2);
                rt_console_write(s->data, (uint32_t)s->len);
            }
        }
    }
    rt_console_write("\n", 1);
#if defined(__arm__) && defined(__thumb__) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
    arm_semihost(0x18u, (void*)0x20024u);
#elif defined(__riscv) && (__riscv_xlen == 32) && defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
    *(volatile uint32_t*)0x100000u = 0x3333u;
#endif
    __builtin_trap();
}

typedef struct {
    llgo2_word_t size;
    llgo2_word_t ptrdata;
    uint32_t     hash;
    uint8_t      tflag;
    uint8_t      align;
    uint8_t      field_align;
    uint8_t      kind;
    void*        equal;
    uint8_t*     gcdata;
    int32_t      str;
    int32_t      ptr_to_this;
    uint8_t      name_bytes[16];
} llgo2_wasm_string_rtype;

static llgo2_wasm_string_rtype g_wasm_string_rtype = {
    (llgo2_word_t)sizeof(llgo2_wasm_str), (llgo2_word_t)sizeof(void*), 0xE0FF5CB4u, (1u << 5),
    (uint8_t)sizeof(llgo2_word_t), (uint8_t)sizeof(llgo2_word_t), 24,
    NULL, NULL,
    (int32_t)__builtin_offsetof(llgo2_wasm_string_rtype, name_bytes), 0,
    { 0, 6, 's', 't', 'r', 'i', 'n', 'g', 0 }
};

static void wasm_panic_cstr(const char* msg) {
    if (!msg) msg = "runtime error";
    size_t n = 0;
    while (msg[n] != '\0') n++;
    __llgo2_go_panic_runtime_error(msg, (int64_t)n);
    llgo2_wasm_str* s = (llgo2_wasm_str*)__llgo2_alloc_gc(
        (int64_t)sizeof(llgo2_wasm_str), (int64_t)sizeof(void*), 1ULL);
    if (s) {
        s->data = msg;
        s->len = (llgo2_word_t)n;
    }
    wasm_sjlj_throw(&g_wasm_string_rtype, s, 0u);
}

void __llgo2_panic_throw(void* rt, void* data) {
    wasm_sjlj_throw(rt, data, 0u);
}

void __llgo2_panic_type_assert(const char* iface_name, const void* actual_rt_raw, const char* target_name,
                               const char** req_names, const int64_t* req_lens, int64_t num_req,
                               const void* target_rt_raw) {
    (void)iface_name; (void)actual_rt_raw; (void)target_name;
    (void)req_names; (void)req_lens; (void)num_req; (void)target_rt_raw;
    wasm_panic_cstr("interface conversion: invalid type assertion");
}

__attribute__((weak)) void __llgo2_goexit(void) {
    wasm_sjlj_throw(NULL, NULL, 1u);
}

#if (!defined(LLGO2_EMSCRIPTEN) || !LLGO2_EMSCRIPTEN) && !(defined(__wasm__) && defined(__wasm_exception_handling__))
__attribute__((weak)) int setjmp(void* env) {
    (void)env;
    return 0;
}
__attribute__((weak)) void longjmp(void* env, int val) {
    (void)env; (void)val;
    __builtin_trap();
}
#endif

__attribute__((weak)) void* __llgo2_panic_push(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return NULL;
    mem_zero(f, (uint32_t)sizeof(llgo2_wasm_panic_frame));
    f->prev = g_wasm_panic_top;
    g_wasm_panic_top = f;
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

__attribute__((weak)) void* __llgo2_panic_push_resume(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return NULL;
    f->panicking = 0;
    f->recovered = 0;
    f->in_defer_drain = 0;
    f->is_goexit = 0;
    f->in_inline_defer = 0;
    f->prev = g_wasm_panic_top;
    g_wasm_panic_top = f;
#if defined(__wasm__) && defined(__wasm_exception_handling__)
    return (void*)&f->jbuf;
#else
    return raw_frame;
#endif
}

__attribute__((weak)) void __llgo2_panic_pop(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (f) {
        f->defers = NULL;
        f->defers_len = 0;
        f->defers_cap = 0;
    }
    if (g_wasm_panic_top == f) {
        g_wasm_panic_top = f->prev;
    }
}

__attribute__((weak)) void __llgo2_panic_finish(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return;
    bool rethrow = (f->panicking && !f->recovered);
    llgo2_wasm_eh_iface v = f->val;
    uint8_t is_goexit = f->is_goexit;
    if (g_wasm_panic_top == f) {
        g_wasm_panic_top = f->prev;
    }
    if (rethrow) {
        wasm_sjlj_throw(v.vtable, v.data, is_goexit);
    }
}

__attribute__((weak)) void __llgo2_defer_push(void* raw_frame, void* fv) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f || !fv) return;
    if (!f->defers) {
        f->defers = f->inline_defers;
        f->defers_cap = 4;
    } else if (f->defers_len >= f->defers_cap) {
        int64_t new_cap = f->defers_cap * 2;
        llgo2_wasm_defer_entry* nd = (llgo2_wasm_defer_entry*)__llgo2_alloc_gc(
            new_cap * (int64_t)sizeof(llgo2_wasm_defer_entry),
            new_cap * (int64_t)sizeof(llgo2_wasm_defer_entry), ~0ULL);
        if (!nd) __builtin_trap();
        mem_copy(nd, f->defers, (uint32_t)(f->defers_len * (int64_t)sizeof(llgo2_wasm_defer_entry)));
        f->defers = nd;
        f->defers_cap = new_cap;
    }
    f->defers[f->defers_len].fv = fv;
    f->defers_len++;
}

__attribute__((weak)) void* __llgo2_defer_pop(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return NULL;
    while (f->defers_len > 0) {
        llgo2_wasm_defer_entry d = f->defers[--f->defers_len];
        if (d.fv) return d.fv;
    }
    f->defers = NULL;
    f->defers_len = 0;
    f->defers_cap = 0;
    return NULL;
}

__attribute__((weak)) void __llgo2_defer_drain(void* raw_frame) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (!f) return;
    while (f->defers_len > 0) {
        llgo2_wasm_defer_entry d = f->defers[--f->defers_len];
        if (!d.fv) continue;
        f->in_defer_drain = 1;
        wasm_call_fv0(d.fv);
        f->in_defer_drain = 0;
    }
    f->defers = NULL;
    f->defers_len = 0;
    f->defers_cap = 0;
}

__attribute__((weak)) void __llgo2_sjlj_set_inline_defer(void* raw_frame, int64_t slot) {
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_frame;
    if (f) f->in_inline_defer = (uint8_t)(slot != 0);
}

__attribute__((weak)) void __llgo2_recover(void* out_raw, void* caller_fp) {
    (void)caller_fp;
    llgo2_wasm_eh_iface* out = (llgo2_wasm_eh_iface*)out_raw;
    if (!out) return;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_wasm_panic_frame* f = g_wasm_panic_top;
    while (f && f->panicking && f->recovered) {
        f = f->prev;
    }
    if (f && f->panicking && !f->recovered && !f->is_goexit && !f->in_inline_defer) {
        f->recovered = 1;
        *out = f->val;
    }
}

__attribute__((weak)) void __llgo2_recover_deferred(void* out, void* defer_rec_fp) {
    (void)defer_rec_fp;
    __llgo2_recover(out, NULL);
}

__attribute__((weak)) void __llgo2_recover_inline(void* out_raw, void* raw_slot) {
    llgo2_wasm_eh_iface* out = (llgo2_wasm_eh_iface*)out_raw;
    if (!out) return;
    out->vtable = NULL;
    out->data = NULL;
    llgo2_wasm_panic_frame* f = (llgo2_wasm_panic_frame*)raw_slot;
    if (f && f->panicking && !f->recovered && !f->is_goexit) {
        f->recovered = 1;
        *out = f->val;
    }
}

__attribute__((weak)) void* __llgo2_coro_panic_enter(void* frame, void* coro_frame) {
    (void)coro_frame;
    return __llgo2_panic_push(frame);
}
__attribute__((weak)) void __llgo2_coro_panic_suspend(void* frame, void* coro_frame) {
    (void)coro_frame;
    __llgo2_panic_pop(frame);
}

static int wasm_decode_rune(const uint8_t* p, int64_t len, int32_t* out_r) {
    if (!p || len <= 0) { if (out_r) *out_r = 0xFFFD; return 0; }
    uint8_t b0 = p[0];
    if (b0 < 0x80u) { if (out_r) *out_r = (int32_t)b0; return 1; }
    if (b0 < 0xC2u) { if (out_r) *out_r = 0xFFFD; return 1; }
    if (b0 < 0xE0u) {
        if (len < 2 || (p[1] & 0xC0u) != 0x80u) { if (out_r) *out_r = 0xFFFD; return 1; }
        if (out_r) *out_r = ((int32_t)(b0 & 0x1Fu) << 6) | (int32_t)(p[1] & 0x3Fu);
        return 2;
    }
    if (b0 < 0xF0u) {
        if (len < 3 || (p[1] & 0xC0u) != 0x80u || (p[2] & 0xC0u) != 0x80u) {
            if (out_r) *out_r = 0xFFFD; return 1;
        }
        int32_t r = ((int32_t)(b0 & 0x0Fu) << 12) | ((int32_t)(p[1] & 0x3Fu) << 6) | (int32_t)(p[2] & 0x3Fu);
        if (r < 0x800 || (r >= 0xD800 && r <= 0xDFFF)) { if (out_r) *out_r = 0xFFFD; return 1; }
        if (out_r) *out_r = r;
        return 3;
    }
    if (b0 <= 0xF4u) {
        if (len < 4 || (p[1] & 0xC0u) != 0x80u || (p[2] & 0xC0u) != 0x80u || (p[3] & 0xC0u) != 0x80u) {
            if (out_r) *out_r = 0xFFFD; return 1;
        }
        int32_t r = ((int32_t)(b0 & 0x07u) << 18) | ((int32_t)(p[1] & 0x3Fu) << 12) |
                    ((int32_t)(p[2] & 0x3Fu) << 6) | (int32_t)(p[3] & 0x3Fu);
        if (r < 0x10000 || r > 0x10FFFF) { if (out_r) *out_r = 0xFFFD; return 1; }
        if (out_r) *out_r = r;
        return 4;
    }
    if (out_r) *out_r = 0xFFFD;
    return 1;
}

static int wasm_encode_rune(uint8_t* dst, int32_t r) {
    uint32_t u = (uint32_t)r;
    if (u <= 0x7Fu) { dst[0] = (uint8_t)u; return 1; }
    if (u <= 0x7FFu) { dst[0] = (uint8_t)(0xC0u | (u >> 6)); dst[1] = (uint8_t)(0x80u | (u & 0x3Fu)); return 2; }
    if (u > 0x10FFFFu || (u >= 0xD800u && u <= 0xDFFFu)) u = 0xFFFDu;
    if (u <= 0xFFFFu) {
        dst[0] = (uint8_t)(0xE0u | (u >> 12));
        dst[1] = (uint8_t)(0x80u | ((u >> 6) & 0x3Fu));
        dst[2] = (uint8_t)(0x80u | (u & 0x3Fu));
        return 3;
    }
    dst[0] = (uint8_t)(0xF0u | (u >> 18));
    dst[1] = (uint8_t)(0x80u | ((u >> 12) & 0x3Fu));
    dst[2] = (uint8_t)(0x80u | ((u >> 6) & 0x3Fu));
    dst[3] = (uint8_t)(0x80u | (u & 0x3Fu));
    return 4;
}

__attribute__((weak)) int64_t __llgo2_utf8_next(const uint8_t* p, int64_t len, int64_t pos, int32_t* out_rune) {
    if (!p || pos < 0 || pos >= len) {
        if (out_rune) *out_rune = 0xFFFD;
        return len;
    }
    int32_t r = 0;
    int w = wasm_decode_rune(p + pos, len - pos, &r);
    if (out_rune) *out_rune = r;
    return pos + (int64_t)w;
}

__attribute__((weak)) void __llgo2_rune_to_str(llgo2_wasm_str* out, int64_t r) {
    if (!out) return;
    uint8_t tmp[4];
    int32_t rr = (r < 0 || r > 0x10FFFF) ? 0xFFFD : (int32_t)r;
    int n = wasm_encode_rune(tmp, rr);
    char* buf = (char*)__llgo2_alloc_gc((int64_t)n, 0, 0);
    mem_copy(buf, tmp, (uint32_t)n);
    out->data = buf;
    out->len = (llgo2_word_t)n;
}

__attribute__((weak)) void __llgo2_str_to_runes(llgo2_wasm_slice* out, const uint8_t* p, int64_t len) {
    if (!out) return;
    if (!p || len <= 0) {
        out->data = &__llgo2_zerobase; out->len = 0; out->cap = 0; return;
    }
    int64_t n = 0;
    for (int64_t pos = 0; pos < len; ) {
        int32_t r = 0;
        pos += (int64_t)wasm_decode_rune(p + pos, len - pos, &r);
        n++;
    }
    int32_t* buf = (int32_t*)__llgo2_alloc_gc(n * 4, 0, 0);
    int64_t idx = 0;
    for (int64_t pos = 0; pos < len; ) {
        int32_t r = 0;
        pos += (int64_t)wasm_decode_rune(p + pos, len - pos, &r);
        buf[idx++] = r;
    }
    out->data = buf;
    out->len = (llgo2_word_t)n;
    out->cap = (llgo2_word_t)n;
}

__attribute__((weak)) void __llgo2_runes_to_str(llgo2_wasm_str* out, const int32_t* rs, int64_t len) {
    if (!out) return;
    if (!rs || len <= 0) { out->data = ""; out->len = 0; return; }
    uint8_t tmp[4];
    int64_t tot = 0;
    for (int64_t i = 0; i < len; i++) tot += (int64_t)wasm_encode_rune(tmp, rs[i]);
    char* buf = (char*)__llgo2_alloc_gc(tot > 0 ? tot : 1, 0, 0);
    int64_t off = 0;
    for (int64_t i = 0; i < len; i++) off += (int64_t)wasm_encode_rune((uint8_t*)buf + off, rs[i]);
    out->data = buf;
    out->len = (llgo2_word_t)tot;
}

#if !defined(__wasm__) || !defined(LLGO2_WASI) || !LLGO2_WASI
__attribute__((weak)) int32_t __llgo2_wasi_args_count(void) { return 0; }
__attribute__((weak)) int32_t __llgo2_wasi_arg_at(int32_t idx, char* out, int32_t cap) {
    (void)idx; (void)out; (void)cap;
    return -1;
}
#endif
__attribute__((weak)) void __llgo2_make_nozero(llgo2_wasm_slice* out, int64_t n) {
    if (!out) return;
    if (n <= 0) {
        out->data = &__llgo2_zerobase;
        out->len = 0;
        out->cap = 0;
        return;
    }
    out->data = __llgo2_alloc_gc(n, 0, 0);
    out->len = (llgo2_word_t)n;
    out->cap = (llgo2_word_t)n;
}
__attribute__((weak)) int32_t __llgo2_sysctl_i32(const void* name, int64_t nlen, int32_t* out) {
    (void)name; (void)nlen;
    if (out) *out = 0;
    return -1;
}
__attribute__((weak)) int32_t __llgo2_sysctl_bytes(const void* name, int64_t nlen, void* out, int64_t olen) {
    (void)name; (void)nlen; (void)out; (void)olen;
    return -1;
}
__attribute__((weak)) uint64_t __llgo2_linux_hwcap(void) {
    return 0;
}
__attribute__((weak)) void __llgo2_godebug_env(const char** out_ptr, int64_t* out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
}

typedef struct {
    llgo2_word_t size;
    llgo2_word_t ptrdata;
    uint32_t     hash;
    uint8_t      tflag;
    uint8_t      align;
    uint8_t      field_align;
    uint8_t      kind;
    void*        equal;
    uint8_t*     gcdata;
    int32_t      str;
    int32_t      ptr_to_this;
    uint16_t     in_count;
    uint16_t     out_count;
    uint32_t     pad;
    uint8_t      name_bytes[16];
} llgo2_wasm_stub_func_rtype;

static llgo2_wasm_stub_func_rtype g_wasm_stub_func_rtype = {
    (llgo2_word_t)sizeof(llgo2_word_t), (llgo2_word_t)sizeof(llgo2_word_t), 0x12345678u, (1u << 5),
    (uint8_t)sizeof(llgo2_word_t), (uint8_t)sizeof(llgo2_word_t), 19,
    NULL, NULL,
    (int32_t)__builtin_offsetof(llgo2_wasm_stub_func_rtype, name_bytes), 0,
    0, 0, 0,
    { 0, 6, 'f', 'u', 'n', 'c', '(', ')', 0 }
};

#if defined(LLGO2_BAREMETAL) && LLGO2_BAREMETAL
#define LLGO2_WASM_REFLECT_OFF_CAP 64
#else
#define LLGO2_WASM_REFLECT_OFF_CAP 8192
#endif
static void* g_wasm_reflect_offs[LLGO2_WASM_REFLECT_OFF_CAP];
static int32_t g_wasm_reflect_off_len = 0;

__attribute__((weak)) int32_t __llgo2_reflect_add_off(void* ptr) {
    if (!ptr) return 0;
    for (int32_t i = 0; i < g_wasm_reflect_off_len; i++) {
        if (g_wasm_reflect_offs[i] == ptr) {
            return (int32_t)(0x40000000u | (uint32_t)i);
        }
    }
    if (g_wasm_reflect_off_len >= LLGO2_WASM_REFLECT_OFF_CAP) return 0;
    int32_t idx = g_wasm_reflect_off_len++;
    g_wasm_reflect_offs[idx] = ptr;
    return (int32_t)(0x40000000u | (uint32_t)idx);
}

__attribute__((weak)) void* __llgo2_reflect_resolve_off(void* base, int32_t off) {
    if (off == 0 || off == -1) return NULL;
    if (off == 0x7FFFFFFF) return (void*)&g_wasm_stub_func_rtype;
    if (off > 0 && ((uint32_t)off & 0x40000000u) != 0) {
        int32_t idx = (int32_t)((uint32_t)off & 0x3FFFFFFFu);
        if (idx >= 0 && idx < g_wasm_reflect_off_len) {
            return g_wasm_reflect_offs[idx];
        }
        return NULL;
    }
    if (!base) return NULL;
    return (void*)((const uint8_t*)base + (intptr_t)off);
}
void __llgo2_mprof_set_rate_ptr(void* ptr) { (void)ptr; }
int64_t __llgo2_mprof_read(void* out_raw, int64_t cap, bool inuse_zero) {
    (void)out_raw; (void)cap; (void)inuse_zero;
    return 0;
}
void __llgo2_sema_acquire_durable(uint32_t* addr) { (void)addr; }
void __llgo2_sema_acquire_ex(uint32_t* addr, bool lifo) { (void)addr; (void)lifo; }
void __llgo2_sema_release_ex(uint32_t* addr, bool handoff) { (void)addr; (void)handoff; }
void __llgo2_procyield(int32_t cycles) { (void)cycles; }
bool __llgo2_can_spin(int64_t i) { (void)i; return false; }
void* __llgo2_synctest_cur_bubble(void) { return (void*)0; }
void* __llgo2_synctest_set_bubble(void* bp) { (void)bp; return (void*)0; }
int32_t __llgo2_coro_set_spawn_system(int32_t v) { (void)v; return 0; }
void __llgo2_cleanup_run_next(void) {}
void __llgo2_synctest_active_add(int32_t delta) { (void)delta; }
void __llgo2_fast_lock_u32(uint32_t* mu) { (void)mu; }
void __llgo2_fast_unlock_u32(uint32_t* mu) { (void)mu; }
void __llgo2_futex_wait_sys(uint32_t* addr, uint32_t expected) { (void)addr; (void)expected; }
void __llgo2_futex_wake_n(uint32_t* addr, int32_t n) { (void)addr; (void)n; }
int64_t __llgo2_get_auxv(uintptr_t* out, int64_t cap) { (void)out; (void)cap; return 0; }
void __llgo2_entersyscall(void) {}
void __llgo2_exitsyscall(void) {}
uintptr_t __llgo2_linux_syscall6(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                 uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t* err_out) {
    (void)trap; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (err_out) *err_out = 38;
    return (uintptr_t)-1;
}
uintptr_t __llgo2_linux_rawsyscall6(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                    uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t* err_out) {
    (void)trap; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    if (err_out) *err_out = 38;
    return (uintptr_t)-1;
}
uintptr_t __llgo2_linux_raw_vfork_syscall(uintptr_t trap, uintptr_t a1, uintptr_t a2, uintptr_t a3,
                                          uintptr_t* err_out) {
    (void)trap; (void)a1; (void)a2; (void)a3;
    if (err_out) *err_out = 38;
    return (uintptr_t)-1;
}

