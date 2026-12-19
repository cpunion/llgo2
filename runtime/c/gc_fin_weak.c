// --- Weak Pointers (O(1) lookup via radix page table) ---

typedef struct llgo2_weak_entry {
    void*           obj;
    llgo2_gc_span*  span;
    uint32_t        slot;
    int             active;
    _Atomic(void*)* cell;
} llgo2_weak_entry;

static llgo2_weak_entry* g_weak_entries = NULL;
static int64_t g_weak_len = 0;
static int64_t g_weak_cap = 0;

LLGO2_COLD_SIZE void* __llgo2_weak_register(void* p) {
    if (!p) return NULL;
    gc_hard_lock();
    for (int64_t i = 0; i < g_weak_len; i++) {
        if (g_weak_entries[i].active && g_weak_entries[i].obj == p) {
            void* cell = (void*)g_weak_entries[i].cell;
            gc_hard_unlock();
            return cell;
        }
    }
    llgo2_gc_span* owner = NULL;
    uint32_t slot = 0;
    (void)gc_obj_resolve((uintptr_t)p, &owner, &slot);
    _Atomic(void*)* cell = (_Atomic(void*)*)calloc(1, sizeof(_Atomic(void*)));
    if (!cell) {
        gc_hard_unlock();
        return NULL;
    }
    atomic_store_explicit(cell, p, memory_order_release);
    if (g_weak_len == g_weak_cap) {
        int64_t nc = g_weak_cap == 0 ? 16 : g_weak_cap * 2;
        g_weak_entries = (llgo2_weak_entry*)realloc(g_weak_entries, (size_t)nc * sizeof(llgo2_weak_entry));
        g_weak_cap = nc;
    }
    g_weak_entries[g_weak_len++] = (llgo2_weak_entry){ p, owner, slot, 1, cell };
    gc_hard_unlock();
    return (void*)cell;
}

void* __llgo2_weak_load(void* u) {
    if (!u) return NULL;
    return atomic_load_explicit((_Atomic(void*)*)u, memory_order_acquire);
}

// --- Finalizers & Async Cleanups (O(1) span resolution) ---

typedef struct llgo2_finalizer {
    void*    obj;
    void*    fv;
    void*    iface_tab;
    int64_t  ret_size;
    uint64_t id;
    uint8_t  is_zero_arg;
    uint8_t  active;
} llgo2_finalizer;

static llgo2_finalizer* g_finalizers = NULL;
static int64_t g_fin_len = 0;
static int64_t g_fin_cap = 0;
static uint64_t g_fin_next_id = 1;

typedef struct {
    void*   obj;
    int64_t slot; // 1-based index into g_finalizers, 0 = empty, -1 = tombstone
} llgo2_fin_ht_entry;

static llgo2_fin_ht_entry* g_fin_ht = NULL;
static size_t g_fin_ht_cap = 0;
static size_t g_fin_ht_used = 0;

static LLGO2_COLD_SIZE void fin_ht_rebuild_locked(void) {
    size_t ncap = 64;
    while (ncap < (size_t)g_fin_len * 4u) ncap <<= 1;
    llgo2_fin_ht_entry* nt = (llgo2_fin_ht_entry*)calloc(ncap, sizeof(llgo2_fin_ht_entry));
    if (!nt) return;
    size_t mask = ncap - 1u;
    size_t used = 0;
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (!g_finalizers[i].active || g_finalizers[i].is_zero_arg) continue;
        size_t idx = gc_ptr_hash(g_finalizers[i].obj) & mask;
        while (nt[idx].slot > 0) idx = (idx + 1u) & mask;
        nt[idx].obj = g_finalizers[i].obj;
        nt[idx].slot = i + 1;
        used++;
    }
    free(g_fin_ht);
    g_fin_ht = nt;
    g_fin_ht_cap = ncap;
    g_fin_ht_used = used;
}

static LLGO2_COLD_SIZE int64_t fin_ht_find_locked(void* obj) {
    if (g_fin_ht_cap == 0) return -1;
    size_t mask = g_fin_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) return -1;
        if (s > 0 && g_fin_ht[idx].obj == obj) {
            int64_t fi = s - 1;
            if (fi < g_fin_len && g_finalizers[fi].active && !g_finalizers[fi].is_zero_arg && g_finalizers[fi].obj == obj) {
                return fi;
            }
            return -1;
        }
        idx = (idx + 1u) & mask;
    }
    return -1;
}

static LLGO2_COLD_SIZE void fin_ht_insert_locked(void* obj, int64_t fi) {
    if (g_fin_ht_cap == 0 || (g_fin_ht_used + 1u) * 2u >= g_fin_ht_cap) {
        fin_ht_rebuild_locked();
        return;
    }
    size_t mask = g_fin_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    size_t first_tomb = (size_t)-1;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) {
            size_t dst = (first_tomb != (size_t)-1) ? first_tomb : idx;
            g_fin_ht[dst].obj = obj;
            g_fin_ht[dst].slot = fi + 1;
            if (first_tomb == (size_t)-1) g_fin_ht_used++;
            return;
        }
        if (s < 0 && first_tomb == (size_t)-1) {
            first_tomb = idx;
        } else if (s > 0 && g_fin_ht[idx].obj == obj) {
            g_fin_ht[idx].slot = fi + 1;
            return;
        }
        idx = (idx + 1u) & mask;
    }
    fin_ht_rebuild_locked();
}

static LLGO2_COLD_SIZE void fin_ht_remove_locked(void* obj) {
    if (g_fin_ht_cap == 0) return;
    size_t mask = g_fin_ht_cap - 1u;
    size_t idx = gc_ptr_hash(obj) & mask;
    for (size_t probe = 0; probe < g_fin_ht_cap; probe++) {
        int64_t s = g_fin_ht[idx].slot;
        if (s == 0) return;
        if (s > 0 && g_fin_ht[idx].obj == obj) {
            g_fin_ht[idx].slot = -1;
            g_fin_ht[idx].obj = NULL;
            return;
        }
        idx = (idx + 1u) & mask;
    }
}

static _Atomic int32_t g_cleanup_worker_active = 0;
void __llgo2_call_finalizer(void* fv, uintptr_t arg0, uintptr_t arg1, int64_t ret_size);

LLGO2_COLD_SIZE void __llgo2_set_finalizer_ex(void* obj, void* fv, void* iface_tab, int64_t ret_size) {
    if (!obj) return;
#if LLGO2_HAS_OS
    if (fv) {
        atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
    }
#endif
    gc_hard_lock();
    int64_t existing = fin_ht_find_locked(obj);
    if (existing >= 0) {
        if (!fv) {
            g_finalizers[existing].active = 0;
            fin_ht_remove_locked(obj);
        } else {
            g_finalizers[existing].fv = fv;
            g_finalizers[existing].iface_tab = iface_tab;
            g_finalizers[existing].ret_size = ret_size;
        }
        gc_hard_unlock();
        return;
    }
    if (!fv) {
        gc_hard_unlock();
        return;
    }
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    int64_t fi = g_fin_len++;
    g_finalizers[fi] = (llgo2_finalizer){ obj, fv, iface_tab, ret_size, g_fin_next_id++, 0, 1 };
    fin_ht_insert_locked(obj, fi);
    gc_hard_unlock();
}

void __llgo2_set_finalizer(void* obj, void* fv) {
    __llgo2_set_finalizer_ex(obj, fv, NULL, 0);
}

LLGO2_COLD_SIZE uint64_t __llgo2_add_cleanup(void* obj, void* fv) {
    if (!obj || !fv) return 0;
#if LLGO2_HAS_OS
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
#endif
    gc_hard_lock();
    if (g_fin_len == g_fin_cap) {
        int64_t nc = g_fin_cap == 0 ? 16 : g_fin_cap * 2;
        g_finalizers = (llgo2_finalizer*)realloc(g_finalizers, (size_t)nc * sizeof(llgo2_finalizer));
        g_fin_cap = nc;
    }
    uint64_t id = g_fin_next_id++;
    g_finalizers[g_fin_len++] = (llgo2_finalizer){ obj, fv, NULL, 0, id, 1, 1 };
    gc_hard_unlock();
    return id;
}

LLGO2_COLD_SIZE void __llgo2_stop_cleanup(uint64_t id) {
    if (id == 0) return;
    gc_hard_lock();
    for (int64_t i = 0; i < g_fin_len; i++) {
        if (g_finalizers[i].active && g_finalizers[i].id == id) {
            g_finalizers[i].active = 0;
            break;
        }
    }
    gc_hard_unlock();
}

extern void __llgo2_entersyscall(void);
extern void __llgo2_exitsyscall(void);
#if LLGO2_HAS_OS
static llgo2_os_mutex_t g_cleanup_mu = LLGO2_OS_MUTEX_INIT;
static llgo2_os_cond_t  g_cleanup_cv = LLGO2_OS_COND_INIT;
static llgo2_os_cond_t  g_cleanup_empty_cv = LLGO2_OS_COND_INIT;
#endif
static llgo2_finalizer* g_cleanup_q = NULL;
static int64_t          g_cleanup_q_head = 0;
static int64_t          g_cleanup_q_tail = 0;
static int64_t          g_cleanup_q_cap = 0;
static llgo2_finalizer  g_cleanup_cur = {0};
static int32_t          g_cleanup_in_flight = 0;

static bool llgo2_cleanup_enqueue(const llgo2_finalizer* fin) {
    if (!fin || !fin->fv || !atomic_load_explicit(&g_cleanup_worker_active, memory_order_acquire)) return false;
#if LLGO2_HAS_OS
    llgo2_os_mutex_lock(&g_cleanup_mu);
    int64_t count = g_cleanup_q_tail - g_cleanup_q_head;
    if (count >= g_cleanup_q_cap) {
        int64_t ncap = g_cleanup_q_cap == 0 ? 32 : g_cleanup_q_cap * 2;
        llgo2_finalizer* nq = (llgo2_finalizer*)malloc((size_t)ncap * sizeof(llgo2_finalizer));
        if (nq) {
            for (int64_t i = 0; i < count; i++) {
                nq[i] = g_cleanup_q[(g_cleanup_q_head + i) % g_cleanup_q_cap];
            }
            free(g_cleanup_q);
            g_cleanup_q = nq;
            g_cleanup_q_head = 0;
            g_cleanup_q_tail = count;
            g_cleanup_q_cap = ncap;
        }
    }
    if (g_cleanup_q && (g_cleanup_q_tail - g_cleanup_q_head) < g_cleanup_q_cap) {
        g_cleanup_q[g_cleanup_q_tail % g_cleanup_q_cap] = *fin;
        g_cleanup_q_tail++;
        llgo2_os_cond_signal(&g_cleanup_cv);
        llgo2_os_mutex_unlock(&g_cleanup_mu);
        return true;
    }
    llgo2_os_mutex_unlock(&g_cleanup_mu);
#endif
    return false;
}

void __llgo2_cleanup_run_next(void) {
#if LLGO2_HAS_OS
    atomic_store_explicit(&g_cleanup_worker_active, 1, memory_order_release);
    __llgo2_entersyscall();
    llgo2_os_mutex_lock(&g_cleanup_mu);
    while (g_cleanup_q_head == g_cleanup_q_tail) {
        llgo2_os_cond_wait(&g_cleanup_cv, &g_cleanup_mu);
    }
    llgo2_finalizer item = g_cleanup_q[g_cleanup_q_head % g_cleanup_q_cap];
    g_cleanup_q_head++;
    g_cleanup_cur = item;
    g_cleanup_in_flight++;
    llgo2_os_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();

    if (item.is_zero_arg) {
        llgo2_call_fv0(item.fv);
    } else if (item.iface_tab != NULL) {
        __llgo2_call_finalizer(item.fv, (uintptr_t)item.iface_tab, (uintptr_t)item.obj, item.ret_size);
    } else if (item.ret_size > 0) {
        __llgo2_call_finalizer(item.fv, (uintptr_t)item.obj, 0, item.ret_size);
    } else {
        llgo2_call_fv1(item.fv, item.obj);
    }

    __llgo2_entersyscall();
    llgo2_os_mutex_lock(&g_cleanup_mu);
    memset(&g_cleanup_cur, 0, sizeof(g_cleanup_cur));
    if (g_cleanup_in_flight > 0) g_cleanup_in_flight--;
    if (g_cleanup_q_head == g_cleanup_q_tail && g_cleanup_in_flight == 0) {
        llgo2_os_cond_broadcast(&g_cleanup_empty_cv);
    }
    llgo2_os_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();
#endif
}

void __llgo2_cleanup_wait_empty(void) {
#if LLGO2_HAS_OS
    if (!atomic_load_explicit(&g_cleanup_worker_active, memory_order_acquire)) return;
    __llgo2_entersyscall();
    llgo2_os_mutex_lock(&g_cleanup_mu);
    while (g_cleanup_q_head != g_cleanup_q_tail || g_cleanup_in_flight > 0) {
        llgo2_os_cond_wait(&g_cleanup_empty_cv, &g_cleanup_mu);
    }
    llgo2_os_mutex_unlock(&g_cleanup_mu);
    __llgo2_exitsyscall();
#endif
}

void __llgo2_call_fv0(void* fv) { llgo2_call_fv0(fv); }

static _Atomic uintptr_t g_gc_pool_cleanup_fv = 0;

void __llgo2_gc_register_pool_cleanup(void* fv) {
    atomic_store_explicit(&g_gc_pool_cleanup_fv, (uintptr_t)fv, memory_order_release);
}

static inline void gc_run_pool_cleanup_stw(void) {
#if !(defined(LLGO2_TSAN) && LLGO2_TSAN)
    void* fv = (void*)atomic_load_explicit(&g_gc_pool_cleanup_fv, memory_order_acquire);
    if (fv != NULL) {
        llgo2_call_fv0(fv);
    }
#endif
}

void __llgo2_call_finalizer(void* fv, uintptr_t arg0, uintptr_t arg1, int64_t ret_size) {
    if (!fv) return;
    void* code = *(void**)fv;
    if (!code) return;
    uint8_t stack_ret[256];
    void* ret_buf = stack_ret;
    bool heap_ret = false;
    if (ret_size > (int64_t)sizeof(stack_ret)) {
        ret_buf = calloc(1, (size_t)ret_size);
        if (!ret_buf) return;
        heap_ret = true;
    } else if (ret_size > 0) {
        memset(stack_ret, 0, (size_t)ret_size);
    }
    __llgo2_coro_nosuspend_enter();
#if defined(__aarch64__) || defined(__arm64__)
    register void*     r_fv   __asm__("x20") = fv;
    register uintptr_t r_a0   __asm__("x0")  = arg0;
    register uintptr_t r_a1   __asm__("x1")  = arg1;
    register void*     r_sret __asm__("x8")  = ret_buf;
    register void*     r_fn   __asm__("x9")  = code;
    __asm__ volatile(
        "blr %[fn]\n"
        : "+r"(r_a0), "+r"(r_a1), "+r"(r_fv), "+r"(r_sret), [fn] "+r"(r_fn)
        :
        : "x2", "x3", "x4", "x5", "x6", "x7", "x10", "x11", "x12", "x13",
          "x14", "x15", "x16", "x17", "x30",
          "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7",
          "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23",
          "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31",
          "cc", "memory");
#elif defined(__x86_64__)
    if (ret_size > 16) {
        typedef void (*fin_sret_t)(void* LLGO2_SWIFTSELF, void*, uintptr_t, uintptr_t) LLGO2_SWIFTCALL;
        ((fin_sret_t)code)(fv, ret_buf, arg0, arg1);
    } else {
        typedef void (*fin_reg_t)(void* LLGO2_SWIFTSELF, uintptr_t, uintptr_t) LLGO2_SWIFTCALL;
        ((fin_reg_t)code)(fv, arg0, arg1);
    }
#else
    (void)arg1;
    llgo2_call_fv1(fv, (void*)arg0);
#endif
    __llgo2_coro_nosuspend_exit();
    if (heap_ret) free(ret_buf);
}

