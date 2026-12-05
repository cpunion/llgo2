// Freestanding zero-libc WebAssembly / Embedded micro-runtime for llgo2 stackless
// coroutines and channels. Compiles with zero external headers (`clang --target=wasm32-unknown-unknown`).
#include <stdbool.h>
#include <stdint.h>

int32_t __llgo2_preempt_flag = 0;

// Tiny 256 KiB static linear heap bump allocator (zero libc required).
static uint8_t g_heap[262144] __attribute__((aligned(16)));
static uint32_t g_heap_off = 0;

static void* bump_alloc(uint32_t n) {
    if (n == 0) n = 1;
    n = (n + 7u) & ~7u;
    if (g_heap_off + n > sizeof(g_heap)) {
        __builtin_trap();
    }
    void* p = &g_heap[g_heap_off];
    g_heap_off += n;
    for (uint32_t i = 0; i < n; i++) ((uint8_t*)p)[i] = 0;
    return p;
}

static void mem_copy(void* dst, const void* src, uint32_t n) {
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    for (uint32_t i = 0; i < n; i++) d[i] = s[i];
}

static void mem_zero(void* dst, uint32_t n) {
    uint8_t* d = (uint8_t*)dst;
    for (uint32_t i = 0; i < n; i++) d[i] = 0;
}

void __llgo2_rt_init(void) { __llgo2_preempt_flag = 0; }
void __llgo2_yield(void) { __llgo2_preempt_flag = 0; }
void __llgo2_enter_c(void) {}
void __llgo2_exit_c(void) {}
void __llgo2_panic_nil(void) { __builtin_trap(); }
void __llgo2_panic_simd_imm(void) { __builtin_trap(); }
void __llgo2_panic_div0(void) { __builtin_trap(); }
void __llgo2_panic_bounds(int64_t idx, int64_t len) { (void)idx; (void)len; __builtin_trap(); }
void __llgo2_panic_bounds_u(uint64_t idx, int64_t len) { (void)idx; (void)len; __builtin_trap(); }
void __llgo2_panic_slice_bounds(int64_t lo, int64_t hi, int64_t maxc, int64_t lim, int64_t flags) {
    (void)lo; (void)hi; (void)maxc; (void)lim; (void)flags; __builtin_trap();
}
uint8_t __llgo2_zerobase = 0;

void __llgo2_panic_makeslice(int64_t len, int64_t cap) { (void)len; (void)cap; __builtin_trap(); }
void __llgo2_panic_slice_to_array(int64_t slen, int64_t alen) { (void)slen; (void)alen; __builtin_trap(); }

void* __llgo2_alloc(int64_t size) { return (size == 0) ? (void*)&__llgo2_zerobase : bump_alloc((uint32_t)size); }
void* __llgo2_alloc_gc(int64_t size, int64_t ptrdata, uint64_t bitmap) {
    (void)ptrdata; (void)bitmap;
    if (size == 0) return &__llgo2_zerobase;
    return bump_alloc((uint32_t)size);
}
void __llgo2_gc_register_global(void* addr, int64_t ptrdata, uint64_t bitmap) {
    (void)addr; (void)ptrdata; (void)bitmap;
}

typedef int32_t (*llgo2_resume_fn)(void* frame);

typedef struct llgo2_coro {
    llgo2_resume_fn    resume;
    void*              frame;
    struct llgo2_coro* next;
    void*              send_src;
    void*              recv_dst;
    bool*              recv_ok;
    uint8_t            handoff_done;
} llgo2_coro;

typedef struct llgo2_chan {
    int64_t     elem_size;
    int64_t     cap;
    int64_t     count;
    int64_t     head;
    int64_t     tail;
    uint8_t*    buf;
    bool        closed;
    llgo2_coro* sendq_head;
    llgo2_coro* sendq_tail;
    llgo2_coro* recvq_head;
    llgo2_coro* recvq_tail;
} llgo2_chan;

static llgo2_coro* g_rq_head = 0;
static llgo2_coro* g_rq_tail = 0;
static llgo2_coro* g_cur_coro = 0;

static void rq_push(llgo2_coro* c) {
    c->next = 0;
    if (g_rq_tail) { g_rq_tail->next = c; g_rq_tail = c; }
    else { g_rq_head = g_rq_tail = c; }
}

static llgo2_coro* rq_pop(void) {
    llgo2_coro* c = g_rq_head;
    if (!c) return 0;
    g_rq_head = c->next;
    if (!g_rq_head) g_rq_tail = 0;
    c->next = 0;
    return c;
}

static void wq_push(llgo2_coro** h, llgo2_coro** t, llgo2_coro* c) {
    c->next = 0;
    if (*t) { (*t)->next = c; *t = c; } else { *h = *t = c; }
}

static llgo2_coro* wq_pop(llgo2_coro** h, llgo2_coro** t) {
    llgo2_coro* c = *h;
    if (!c) return 0;
    *h = c->next;
    if (!*h) *t = 0;
    c->next = 0;
    return c;
}

void __llgo2_coro_spawn(void* resume_fn, void* frame) {
    llgo2_coro* c = (llgo2_coro*)bump_alloc(sizeof(llgo2_coro));
    c->resume = (llgo2_resume_fn)resume_fn;
    c->frame = frame;
    rq_push(c);
}

void __llgo2_coro_requeue_self(void) {
    if (g_cur_coro) rq_push(g_cur_coro);
}

void __llgo2_sched_run(void) {
    while (g_rq_head != 0) {
        llgo2_coro* c = rq_pop();
        g_cur_coro = c;
        (void)c->resume(c->frame);
        g_cur_coro = 0;
    }
}

int64_t __llgo2_chan_len(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    return ch ? ch->count : 0;
}

int64_t __llgo2_chan_cap(void* chp) {
    llgo2_chan* ch = (llgo2_chan*)chp;
    return ch ? ch->cap : 0;
}

void* __llgo2_chan_make(int64_t elem_size, int64_t cap, int64_t elem_has_ptr) {
    (void)elem_has_ptr;
    if (elem_size <= 0) elem_size = 4;
    llgo2_chan* ch = (llgo2_chan*)bump_alloc(sizeof(llgo2_chan));
    ch->elem_size = elem_size;
    ch->cap = cap;
    if (cap > 0) ch->buf = (uint8_t*)bump_alloc((uint32_t)(cap * elem_size));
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

void __llgo2_panic_wrap(void) {
    __builtin_trap();
}

void __llgo2_panic_type_assert(const char* iface_name, const void* actual_rt_raw, const char* target_name,
                               const char** req_names, const int64_t* req_lens, int64_t num_req) {
    (void)iface_name; (void)actual_rt_raw; (void)target_name;
    (void)req_names; (void)req_lens; (void)num_req;
    __builtin_trap();
}

void __llgo2_recover_deferred(void* out, void* defer_rec_fp) {
    (void)defer_rec_fp;
    if (out) mem_zero(out, 16);
}
