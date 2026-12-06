// Freestanding zero-libc WebAssembly / Embedded micro-runtime for llgo2 stackless
// coroutines and channels. Compiles with zero external headers (`clang --target=wasm32-unknown-unknown`).
#include <stdbool.h>
#include <stdint.h>

int32_t __llgo2_preempt_flag = 0;

// Tiny 512 KiB static linear heap bump allocator (zero libc required).
static uint8_t g_heap[524288] __attribute__((aligned(16)));
static uint32_t g_heap_off = 0;

#if defined(LLGO2_WASM_WIDE_GO) && LLGO2_WASM_WIDE_GO
typedef int64_t  llgo2_word_t;
typedef uint64_t llgo2_uword_t;
#else
typedef int32_t  llgo2_word_t;
typedef uint32_t llgo2_uword_t;
#endif

typedef struct {
    const char*  data;
    llgo2_word_t len;
} llgo2_wasm_str;

typedef struct {
    void*        data;
    llgo2_word_t len;
    llgo2_word_t cap;
} llgo2_wasm_slice;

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
void __llgo2_gc_register_globals_ptr_batch(void* const* addrs, int64_t n) {
    (void)addrs; (void)n;
}
void __llgo2_gc_register_globals_batch(const void* entries, int64_t n) {
    (void)entries; (void)n;
}
void __llgo2_rtype_set_methods_batch(const void* const* pairs, const uint16_t* counts, int64_t n) {
    (void)pairs; (void)counts; (void)n;
}
void __llgo2_cur_goroutine_info(uint64_t* out_gid, uint64_t* out_creator_gid, uintptr_t* out_creator_pcs3) {
    if (out_gid) *out_gid = 1;
    if (out_creator_gid) *out_creator_gid = 0;
    if (out_creator_pcs3) { out_creator_pcs3[0] = 0; out_creator_pcs3[1] = 0; out_creator_pcs3[2] = 0; }
}
int64_t __llgo2_stack_all_capture(uintptr_t* out, int64_t cap) {
    (void)out; (void)cap;
    return 0;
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

void __llgo2_coro_select_park(void) {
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

void __llgo2_coro_run_sync(void* resume_fn, void* frame) {
    if (!resume_fn) return;
    llgo2_coro* prev = g_cur_coro;
    llgo2_coro self;
    mem_zero(&self, sizeof(self));
    self.resume = (llgo2_resume_fn)resume_fn;
    self.frame = frame;
    rq_push(&self);
    int done = 0;
    while (!done && g_rq_head != 0) {
        llgo2_coro* c = rq_pop();
        g_cur_coro = c;
        int32_t st = c->resume(c->frame);
        g_cur_coro = 0;
        if (c == &self && st == 0) {
            done = 1;
        }
    }
    g_cur_coro = prev;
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

void __llgo2_panic_shift(void) {
    __builtin_trap();
}

void __llgo2_panic_type_assert(const char* iface_name, const void* actual_rt_raw, const char* target_name,
                               const char** req_names, const int64_t* req_lens, int64_t num_req,
                               const void* target_rt_raw) {
    (void)iface_name; (void)actual_rt_raw; (void)target_name;
    (void)req_names; (void)req_lens; (void)num_req; (void)target_rt_raw;
    __builtin_trap();
}

void __llgo2_recover_deferred(void* out, void* defer_rec_fp) {
    (void)defer_rec_fp;
    if (out) mem_zero(out, 16);
}

void __llgo2_mprof_set_rate_ptr(void* ptr) { (void)ptr; }
int64_t __llgo2_mprof_read(void* out_raw, int64_t cap, bool inuse_zero) {
    (void)out_raw; (void)cap; (void)inuse_zero;
    return 0;
}
bool __llgo2_gc_is_heap_ptr(void* p) { return p != (void*)0; }
void __llgo2_sema_acquire_durable(uint32_t* addr) { (void)addr; }
void __llgo2_sema_acquire_ex(uint32_t* addr, bool lifo) { (void)addr; (void)lifo; }
void __llgo2_sema_release_ex(uint32_t* addr, bool handoff) { (void)addr; (void)handoff; }
void __llgo2_procyield(int32_t cycles) { (void)cycles; }
bool __llgo2_can_spin(int64_t i) { (void)i; return false; }
void* __llgo2_synctest_cur_bubble(void) { return (void*)0; }
void* __llgo2_synctest_set_bubble(void* bp) { (void)bp; return (void*)0; }
void* __llgo2_synctest_bubble_new(void) { return (void*)0; }
void __llgo2_synctest_bubble_free(void* bp) { (void)bp; }
int64_t __llgo2_synctest_now(void* bp) { (void)bp; return 0; }
void __llgo2_synctest_advance_now(void* bp, int64_t next_ns) { (void)bp; (void)next_ns; }
void __llgo2_synctest_mark_root_done(void* bp) { (void)bp; }
int32_t __llgo2_synctest_root_done(void* bp) { (void)bp; return 1; }
int64_t __llgo2_synctest_total(void* bp) { (void)bp; return 0; }
int64_t __llgo2_synctest_running(void* bp) { (void)bp; return 0; }
void __llgo2_synctest_acquire(void* bp) { (void)bp; }
void __llgo2_synctest_release(void* bp) { (void)bp; }
int32_t __llgo2_synctest_wait_idle(void* bp) { (void)bp; return 0; }
int32_t __llgo2_synctest_wait(void* bp) { (void)bp; return 0; }
int32_t __llgo2_synctest_try_wake_waiter(void* bp) { (void)bp; return 0; }
void __llgo2_synctest_sleep(void* bp, int64_t ns) { (void)bp; (void)ns; }
int64_t __llgo2_synctest_next_sleep(void* bp) { (void)bp; return 0; }
int32_t __llgo2_synctest_fire_sleeps(void* bp, int64_t now) { (void)bp; (void)now; return 0; }

// --- Freestanding weak memory / string / slice helpers ---

static bool wasm_mem_eq(const void* a, const void* b, uint32_t n) {
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    for (uint32_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) return false;
    }
    return true;
}

__attribute__((weak)) void __llgo2_memclr(void* p, int64_t n) {
    if (!p || n <= 0) return;
    mem_zero(p, (uint32_t)n);
}

__attribute__((weak)) void __llgo2_memmove(void* dst, const void* src, int64_t n) {
    if (!dst || !src || n <= 0 || dst == src) return;
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;
    uint32_t len = (uint32_t)n;
    if (d < s) {
        for (uint32_t i = 0; i < len; i++) d[i] = s[i];
    } else {
        for (uint32_t i = len; i > 0; i--) d[i - 1] = s[i - 1];
    }
}

__attribute__((weak)) uint8_t __llgo2_memequal(const void* a, const void* b, int64_t n) {
    if (n <= 0 || a == b) return 1;
    if (!a || !b) return 0;
    return wasm_mem_eq(a, b, (uint32_t)n) ? 1 : 0;
}

__attribute__((weak)) bool __llgo2_str_eq(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    if (n1 != n2) return false;
    if (n1 <= 0 || p1 == p2) return true;
    if (!p1 || !p2) return false;
    return wasm_mem_eq(p1, p2, (uint32_t)n1);
}

__attribute__((weak)) int64_t __llgo2_str_cmp(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    int64_t min_n = n1 < n2 ? n1 : n2;
    const uint8_t* a = (const uint8_t*)p1;
    const uint8_t* b = (const uint8_t*)p2;
    for (int64_t i = 0; i < min_n; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    if (n1 < n2) return -1;
    if (n1 > n2) return 1;
    return 0;
}

__attribute__((weak)) llgo2_wasm_str __llgo2_str_concat(const void* p1, int64_t n1, const void* p2, int64_t n2) {
    if (n1 <= 0) {
        llgo2_wasm_str r = { (const char*)p2, (llgo2_word_t)n2 };
        return r;
    }
    if (n2 <= 0) {
        llgo2_wasm_str r = { (const char*)p1, (llgo2_word_t)n1 };
        return r;
    }
    uint32_t tot = (uint32_t)(n1 + n2);
    char* buf = (char*)bump_alloc(tot + 1u);
    mem_copy(buf, p1, (uint32_t)n1);
    mem_copy(buf + (uint32_t)n1, p2, (uint32_t)n2);
    buf[tot] = 0;
    llgo2_wasm_str r = { buf, (llgo2_word_t)tot };
    return r;
}

__attribute__((weak)) void* __llgo2_slice_make_data(int64_t elem_size, int64_t len, int64_t cap) {
    if (len < 0 || cap < len) __builtin_trap();
    if (elem_size <= 0 || cap == 0) return &__llgo2_zerobase;
    return bump_alloc((uint32_t)(cap * elem_size));
}

__attribute__((weak)) void __llgo2_slice_make(llgo2_wasm_slice* out, int64_t elem_size, int64_t len, int64_t cap) {
    out->data = __llgo2_slice_make_data(elem_size, len, cap);
    out->len = (llgo2_word_t)len;
    out->cap = (llgo2_word_t)cap;
}

__attribute__((weak)) void __llgo2_slice_grow(llgo2_wasm_slice* s, int64_t elem_size, int64_t new_len) {
    if (new_len < 0) __builtin_trap();
    if (elem_size <= 0) {
        if (!s->data && new_len > 0) s->data = &__llgo2_zerobase;
        s->len = (llgo2_word_t)new_len;
        if (s->cap < new_len) s->cap = (llgo2_word_t)new_len;
        return;
    }
    if (new_len <= (int64_t)s->cap) {
        s->len = (llgo2_word_t)new_len;
        return;
    }
    int64_t new_cap = s->cap > 0 ? (int64_t)s->cap * 2 : 4;
    if (new_cap < new_len) new_cap = new_len;
    void* nbuf = bump_alloc((uint32_t)(new_cap * elem_size));
    if (s->data && s->len > 0) {
        mem_copy(nbuf, s->data, (uint32_t)((int64_t)s->len * elem_size));
    }
    s->data = nbuf;
    s->len = (llgo2_word_t)new_len;
    s->cap = (llgo2_word_t)new_cap;
}

__attribute__((weak)) void __llgo2_slice_append_slice(llgo2_wasm_slice* dst, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    if (!dst || src_len <= 0) return;
    int64_t old_len = (int64_t)dst->len;
    int64_t new_len = old_len + src_len;
    __llgo2_slice_grow(dst, elem_size, new_len);
    if (elem_size > 0 && src_ptr) {
        __llgo2_memmove((uint8_t*)dst->data + (uint32_t)(old_len * elem_size), src_ptr, src_len * elem_size);
    }
}

__attribute__((weak)) int64_t __llgo2_copy(void* dst_ptr, int64_t dst_len, const void* src_ptr, int64_t src_len, int64_t elem_size) {
    int64_t n = dst_len < src_len ? dst_len : src_len;
    if (n <= 0 || !dst_ptr || !src_ptr) return 0;
    if (elem_size > 0) __llgo2_memmove(dst_ptr, src_ptr, n * elem_size);
    return n;
}

__attribute__((weak)) void __llgo2_slice_clear(void* ptr, int64_t len, int64_t elem_size) {
    if (!ptr || len <= 0 || elem_size <= 0) return;
    mem_zero(ptr, (uint32_t)(len * elem_size));
}

// --- Freestanding weak Go 1.27 internal/abi.Type & M22 Map runtime ---
// All runtime.map* symbols are weak so full-stdlib Wasm builds linking GOROOT
// internal/runtime/maps automatically override them with Go's SwissTable.

typedef struct llgo2_abi_type {
    llgo2_uword_t size;
    llgo2_uword_t ptrbytes;
    uint32_t      hash;
    uint8_t       tflag;
    uint8_t       align;
    uint8_t       field_align;
    uint8_t       kind;
    void*         equal;
    void*         gcdata;
    int32_t       str;
    int32_t       ptr_to_this;
} llgo2_abi_type;

typedef struct llgo2_abi_maptype {
    llgo2_abi_type        base;
    const llgo2_abi_type* key;
    const llgo2_abi_type* elem;
    const llgo2_abi_type* group;
    void*                 hasher;
    llgo2_uword_t         group_size;
    llgo2_uword_t         keys_off;
    llgo2_uword_t         key_stride;
    llgo2_uword_t         elems_off;
    llgo2_uword_t         elem_stride;
    llgo2_uword_t         elem_off;
    uint32_t              flags;
} llgo2_abi_maptype;

typedef struct {
    void*   fn;
    int64_t size;
} llgo2_eq_sized_fv;

typedef struct {
    void*                 fn;
    const llgo2_abi_type* rt;
} llgo2_rt_fv;

__attribute__((weak)) bool __llgo2_type_equal_str_fv(void* fv, const void* a, const void* b) {
    (void)fv;
    const llgo2_wasm_str* sa = (const llgo2_wasm_str*)a;
    const llgo2_wasm_str* sb = (const llgo2_wasm_str*)b;
    if (sa->len != sb->len) return false;
    if (sa->len <= 0 || sa->data == sb->data) return true;
    return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
}

__attribute__((weak)) bool __llgo2_type_equal_sized_fv(void* fv, const void* a, const void* b) {
    const llgo2_eq_sized_fv* f = (const llgo2_eq_sized_fv*)fv;
    if (!f || f->size <= 0) return true;
    return wasm_mem_eq(a, b, (uint32_t)f->size);
}

__attribute__((weak)) bool __llgo2_type_equal_rt_fv(void* fv, const void* a, const void* b) {
    const llgo2_rt_fv* f = (const llgo2_rt_fv*)fv;
    if (!f || !f->rt) return false;
    if ((f->rt->kind & 0x1Fu) == 24u) return __llgo2_type_equal_str_fv(fv, a, b);
    return wasm_mem_eq(a, b, (uint32_t)f->rt->size);
}

static uint32_t wasm_fnv1a(const uint8_t* p, uint32_t n, uint32_t seed) {
    uint32_t h = 2166136261u ^ seed;
    for (uint32_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

__attribute__((weak)) llgo2_uword_t __llgo2_map_hasher_fv(void* fv, const void* key, llgo2_uword_t seed) {
    const llgo2_rt_fv* f = (const llgo2_rt_fv*)fv;
    if (!f || !f->rt || !key) return seed;
    if ((f->rt->kind & 0x1Fu) == 24u) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)key;
        return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, (uint32_t)seed);
    }
    return (llgo2_uword_t)wasm_fnv1a((const uint8_t*)key, (uint32_t)f->rt->size, (uint32_t)seed);
}

// First field MUST be uint64_t used at offset 0 (matches internal/runtime/maps.Map
// so inline OpMapLen reads len(m) directly without any compiler special-casing).
typedef struct llgo2_wasm_map {
    uint64_t used;
    uint32_t cap;
    uint32_t occupied;
    uint32_t key_size;
    uint32_t val_size;
    uint8_t  key_is_str;
    uint8_t* keys;
    uint8_t* vals;
    uint8_t* states; // 0 = empty, 1 = occupied, 2 = tombstone
} llgo2_wasm_map;

typedef struct {
    llgo2_wasm_map* m;
    uint32_t        idx;
} llgo2_wasm_map_iter;

typedef struct {
    void* ptr;
    bool  ok;
} llgo2_map_access2_res;

typedef struct {
    void* k;
    void* v;
} llgo2_map_iter_res;

static uint8_t g_wasm_zero_val[1024];

static uint32_t wasm_map_key_hash(const llgo2_wasm_map* m, const void* key) {
    if (m->key_is_str) {
        const llgo2_wasm_str* s = (const llgo2_wasm_str*)key;
        return wasm_fnv1a((const uint8_t*)s->data, (uint32_t)s->len, 0u);
    }
    return wasm_fnv1a((const uint8_t*)key, m->key_size, 0u);
}

static bool wasm_map_key_eq(const llgo2_wasm_map* m, const void* a, const void* b) {
    if (m->key_is_str) {
        const llgo2_wasm_str* sa = (const llgo2_wasm_str*)a;
        const llgo2_wasm_str* sb = (const llgo2_wasm_str*)b;
        if (sa->len != sb->len) return false;
        if (sa->len <= 0 || sa->data == sb->data) return true;
        return wasm_mem_eq(sa->data, sb->data, (uint32_t)sa->len);
    }
    return wasm_mem_eq(a, b, m->key_size);
}

static void wasm_map_init_types(llgo2_wasm_map* m, const llgo2_abi_maptype* mt) {
    if (m->key_size != 0 || !mt) return;
    if (mt->key) {
        m->key_size = (uint32_t)mt->key->size;
        m->key_is_str = ((mt->key->kind & 0x1Fu) == 24u) ? 1u : 0u;
    }
    if (mt->elem) {
        m->val_size = (uint32_t)mt->elem->size;
    }
}

static void wasm_map_rehash(llgo2_wasm_map* m, uint32_t new_cap) {
    if (new_cap < 16u) new_cap = 16u;
    uint32_t p2 = 16u;
    while (p2 < new_cap) p2 <<= 1u;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint8_t* nkeys = (uint8_t*)bump_alloc(p2 * ks);
    uint8_t* nvals = (uint8_t*)bump_alloc(p2 * vs);
    uint8_t* nstates = (uint8_t*)bump_alloc(p2);
    uint32_t old_cap = m->cap;
    uint8_t* okeys = m->keys;
    uint8_t* ovals = m->vals;
    uint8_t* ostates = m->states;

    m->cap = p2;
    m->keys = nkeys;
    m->vals = nvals;
    m->states = nstates;
    m->used = 0;
    m->occupied = 0;

    uint32_t mask = p2 - 1u;
    for (uint32_t i = 0; i < old_cap; i++) {
        if (ostates[i] != 1u) continue;
        const uint8_t* ok = okeys + i * ks;
        uint32_t slot = wasm_map_key_hash(m, ok) & mask;
        while (nstates[slot] == 1u) slot = (slot + 1u) & mask;
        nstates[slot] = 1u;
        if (m->key_size > 0) mem_copy(nkeys + slot * ks, ok, m->key_size);
        if (m->val_size > 0) mem_copy(nvals + slot * vs, ovals + i * vs, m->val_size);
        m->used++;
        m->occupied++;
    }
}

static void* wasm_map_lookup_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key, bool* found) {
    *found = false;
    if (!m || m->used == 0 || m->cap == 0) return &g_wasm_zero_val[0];
    wasm_map_init_types(m, mt);
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) return &g_wasm_zero_val[0];
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            *found = true;
            return m->val_size > 0 ? (void*)(m->vals + slot * vs) : (void*)&__llgo2_zerobase;
        }
        slot = (slot + 1u) & mask;
    }
    return &g_wasm_zero_val[0];
}

static void* wasm_map_assign_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key) {
    if (!m) __builtin_trap();
    wasm_map_init_types(m, mt);
    if (m->cap == 0 || (m->occupied + 1u) * 10u >= m->cap * 7u) {
        uint32_t next_cap = m->cap == 0 ? 16u : (m->used * 2u >= m->cap ? m->cap * 2u : m->cap);
        wasm_map_rehash(m, next_cap);
    }
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    int32_t first_tomb = -1;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) {
            uint32_t dst = (first_tomb >= 0) ? (uint32_t)first_tomb : slot;
            if (m->states[dst] == 0u) m->occupied++;
            m->states[dst] = 1u;
            if (m->key_size > 0) mem_copy(m->keys + dst * ks, key, m->key_size);
            if (m->val_size > 0) mem_zero(m->vals + dst * vs, m->val_size);
            m->used++;
            return m->val_size > 0 ? (void*)(m->vals + dst * vs) : (void*)&__llgo2_zerobase;
        }
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            if (m->key_is_str && m->key_size > 0) mem_copy(m->keys + slot * ks, key, m->key_size);
            return m->val_size > 0 ? (void*)(m->vals + slot * vs) : (void*)&__llgo2_zerobase;
        }
        if (st == 2u && first_tomb < 0) first_tomb = (int32_t)slot;
        slot = (slot + 1u) & mask;
    }
    __builtin_trap();
}

static void wasm_map_delete_slot(llgo2_wasm_map* m, const llgo2_abi_maptype* mt, const void* key) {
    if (!m || m->used == 0 || m->cap == 0) return;
    wasm_map_init_types(m, mt);
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    uint32_t mask = m->cap - 1u;
    uint32_t slot = wasm_map_key_hash(m, key) & mask;
    for (uint32_t probe = 0; probe < m->cap; probe++) {
        uint8_t st = m->states[slot];
        if (st == 0u) return;
        if (st == 1u && wasm_map_key_eq(m, m->keys + slot * ks, key)) {
            m->states[slot] = 2u;
            if (m->key_size > 0) mem_zero(m->keys + slot * ks, m->key_size);
            if (m->val_size > 0) mem_zero(m->vals + slot * vs, m->val_size);
            m->used--;
            return;
        }
        slot = (slot + 1u) & mask;
    }
}

__attribute__((weak)) void* wasm_makemap_small(void) __asm__("runtime.makemap_small");
__attribute__((weak)) void* wasm_makemap_small(void) {
    return bump_alloc(sizeof(llgo2_wasm_map));
}

__attribute__((weak)) void* wasm_makemap64(const llgo2_abi_maptype* mt, int64_t hint, void* mraw) __asm__("runtime.makemap64");
__attribute__((weak)) void* wasm_makemap64(const llgo2_abi_maptype* mt, int64_t hint, void* mraw) {
    llgo2_wasm_map* m = mraw ? (llgo2_wasm_map*)mraw : (llgo2_wasm_map*)bump_alloc(sizeof(llgo2_wasm_map));
    wasm_map_init_types(m, mt);
    if (hint > 0) {
        uint32_t cap = (uint32_t)(hint * 2);
        if (cap < 16u) cap = 16u;
        wasm_map_rehash(m, cap);
    }
    return m;
}

__attribute__((weak)) void* wasm_mapaccess1(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapaccess1");
__attribute__((weak)) void* wasm_mapaccess1(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapaccess2");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapaccess1_fast32");
__attribute__((weak)) void* wasm_mapaccess1_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapaccess2_fast32");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapaccess1_fast64");
__attribute__((weak)) void* wasm_mapaccess1_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &key, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapaccess2_fast64");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &key, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapaccess1_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapaccess1_faststr");
__attribute__((weak)) void* wasm_mapaccess1_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    bool found = false;
    return wasm_map_lookup_slot(m, mt, &s, &found);
}

__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapaccess2_faststr");
__attribute__((weak)) llgo2_map_access2_res wasm_mapaccess2_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    llgo2_map_access2_res r;
    r.ptr = wasm_map_lookup_slot(m, mt, &s, &r.ok);
    return r;
}

__attribute__((weak)) void* wasm_mapassign(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapassign");
__attribute__((weak)) void* wasm_mapassign(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    return wasm_map_assign_slot(m, mt, key);
}

__attribute__((weak)) void* wasm_mapassign_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapassign_fast32");
__attribute__((weak)) void* wasm_mapassign_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast32ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) __asm__("runtime.mapassign_fast32ptr");
__attribute__((weak)) void* wasm_mapassign_fast32ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapassign_fast64");
__attribute__((weak)) void* wasm_mapassign_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_fast64ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) __asm__("runtime.mapassign_fast64ptr");
__attribute__((weak)) void* wasm_mapassign_fast64ptr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, void* key) {
    return wasm_map_assign_slot(m, mt, &key);
}

__attribute__((weak)) void* wasm_mapassign_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapassign_faststr");
__attribute__((weak)) void* wasm_mapassign_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    return wasm_map_assign_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) __asm__("runtime.mapdelete");
__attribute__((weak)) void wasm_mapdelete(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const void* key) {
    wasm_map_delete_slot(m, mt, key);
}

__attribute__((weak)) void wasm_mapdelete_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) __asm__("runtime.mapdelete_fast32");
__attribute__((weak)) void wasm_mapdelete_fast32(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint32_t key) {
    wasm_map_delete_slot(m, mt, &key);
}

__attribute__((weak)) void wasm_mapdelete_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) __asm__("runtime.mapdelete_fast64");
__attribute__((weak)) void wasm_mapdelete_fast64(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, uint64_t key) {
    wasm_map_delete_slot(m, mt, &key);
}

__attribute__((weak)) void wasm_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) __asm__("runtime.mapdelete_faststr");
__attribute__((weak)) void wasm_mapdelete_faststr(const llgo2_abi_maptype* mt, llgo2_wasm_map* m, const char* data, llgo2_word_t len) {
    llgo2_wasm_str s = { data, len };
    wasm_map_delete_slot(m, mt, &s);
}

__attribute__((weak)) void wasm_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("runtime.mapclear");
__attribute__((weak)) void wasm_mapclear(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    (void)mt;
    if (!m || m->cap == 0) return;
    mem_zero(m->states, m->cap);
    m->used = 0;
    m->occupied = 0;
}

__attribute__((weak)) void* wasm_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) __asm__("runtime.llgo2MapIterInit");
__attribute__((weak)) void* wasm_mapiterinit(const llgo2_abi_maptype* mt, llgo2_wasm_map* m) {
    llgo2_wasm_map_iter* it = (llgo2_wasm_map_iter*)bump_alloc(sizeof(llgo2_wasm_map_iter));
    if (m) wasm_map_init_types(m, mt);
    it->m = m;
    it->idx = 0;
    return it;
}

__attribute__((weak)) llgo2_map_iter_res wasm_mapiternext(llgo2_wasm_map_iter* it) __asm__("runtime.llgo2MapIterNext");
__attribute__((weak)) llgo2_map_iter_res wasm_mapiternext(llgo2_wasm_map_iter* it) {
    llgo2_map_iter_res r = { (void*)0, (void*)0 };
    if (!it || !it->m || it->m->cap == 0) return r;
    llgo2_wasm_map* m = it->m;
    uint32_t ks = m->key_size > 0 ? m->key_size : 1u;
    uint32_t vs = m->val_size > 0 ? m->val_size : 1u;
    while (it->idx < m->cap) {
        uint32_t i = it->idx++;
        if (m->states[i] == 1u) {
            r.k = m->key_size > 0 ? (void*)(m->keys + i * ks) : (void*)&__llgo2_zerobase;
            r.v = m->val_size > 0 ? (void*)(m->vals + i * vs) : (void*)&__llgo2_zerobase;
            return r;
        }
    }
    return r;
}
