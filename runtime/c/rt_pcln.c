// Embedded pclntab v4 and external `.pcln` sidecar lookup.

typedef struct {
    int32_t  fn_rel;
    uint32_t fn_size;
    int32_t  data_rel;
} llgo2_pcln_disk_ent;

typedef struct {
    uintptr_t      start;
    uintptr_t      end;
    const uint8_t* stream;     // NULL when is_inline != 0
    uint32_t       inline_val; // (fileIdx<<19) | line
    uint16_t       pool_idx;   // index into g_pcln_pools[]
    uint8_t        is_wrapper; // bit 30 of fn_size ($iface/$tfn/$bound/$thunk/coro trampoline)
} llgo2_pcln_entry;

typedef struct {
    uint8_t     has_prefix;
    const char* str;
} llgo2_pcln_dir;

typedef struct {
    uint32_t    dir_idx;
    const char* base;
} llgo2_pcln_file;

typedef struct {
    const uint8_t*   raw;
    const char*      prefix;
    uint32_t         prefix_len;
    llgo2_pcln_dir*  dirs;
    uint32_t         ndirs;
    llgo2_pcln_file* files;
    uint32_t         nfiles;
    const char**     inl_syms;
    uint32_t         ninl_syms;
} llgo2_pcln_pool;

#if defined(__linux__)
extern const llgo2_pcln_disk_ent __start_llgo2_pcln[] __attribute__((weak));
extern const llgo2_pcln_disk_ent __stop_llgo2_pcln[] __attribute__((weak));
#endif

static llgo2_pcln_entry* g_pcln_entries = NULL;
static size_t            g_pcln_len = 0;
static llgo2_pcln_pool*  g_pcln_pools = NULL;
static uint32_t          g_pcln_npools = 0;
static uint32_t          g_pcln_pools_cap = 0;

// External native `.pcln` sidecar ("LLGO2EP1") loaded lazily when embedded pclntab
// is absent (`-pclntab=external`), giving lean release binaries full O(log N)
// symbol + file:line resolution for runtime.Caller / pprof without binary bloat.
typedef struct {
    uintptr_t   start;
    uintptr_t   end;
    const char* name;
    uint32_t    rows_start;
    uint32_t    nrows;
    uint8_t     is_wrapper;
} llgo2_ext_pcln_entry;

typedef struct {
    uint32_t rel_pc;
    uint32_t file_idx;
    uint32_t line;
} llgo2_ext_pcln_row;

static uint8_t*              g_ext_pcln_buf = NULL;
static llgo2_ext_pcln_entry* g_ext_pcln_entries = NULL;
static size_t                g_ext_pcln_len = 0;
static const uint32_t*       g_ext_pcln_file_offs = NULL;
static uint32_t              g_ext_pcln_nfiles = 0;
static const llgo2_ext_pcln_row* g_ext_pcln_rows = NULL;
static uint32_t              g_ext_pcln_nrows = 0;
static const char*           g_ext_pcln_strtab = NULL;
static uint32_t              g_ext_pcln_strtab_len = 0;


static void pcln_try_load_external(void) {
#if (defined(__APPLE__) || defined(__linux__)) && UINTPTR_MAX > 0xFFFFFFFFu
    char path_buf[1024];
    const char* sidecar = getenv("LLGO2_PCLN_PATH");
    if (!sidecar || !sidecar[0]) {
        extern int64_t __llgo2_executable_path(char* buf, int64_t cap);
        int64_t elen = __llgo2_executable_path(path_buf, (int64_t)(sizeof(path_buf) - 6));
        if (elen <= 0 || elen >= (int64_t)(sizeof(path_buf) - 6)) return;
        memcpy(path_buf + elen, ".pcln", 6);
        sidecar = path_buf;
    }
    int fd = open(sidecar, O_RDONLY);
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 28 || st.st_size > (off_t)(256 * 1024 * 1024)) {
        close(fd);
        return;
    }
    size_t fsz = (size_t)st.st_size;
    uint8_t* buf = (uint8_t*)malloc(fsz);
    if (!buf) {
        close(fd);
        return;
    }
    size_t got = 0;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, fsz - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    if (got != fsz || memcmp(buf, "LLGO2EP1", 8) != 0) {
        free(buf);
        return;
    }
    uint32_t hdr_flags = 0, nentries = 0, nfiles = 0, nrows = 0, strtab_len = 0;
    memcpy(&hdr_flags, buf + 8, 4);
    memcpy(&nentries, buf + 12, 4);
    memcpy(&nfiles, buf + 16, 4);
    memcpy(&nrows, buf + 20, 4);
    memcpy(&strtab_len, buf + 24, 4);
    size_t need = 28u + (size_t)nentries * 24u + (size_t)nfiles * 4u + (size_t)nrows * 12u + (size_t)strtab_len;
    if (need > fsz || strtab_len == 0 || buf[fsz - 1] != '\0' || nentries == 0) {
        free(buf);
        return;
    }
    uintptr_t base = 0;
#if defined(__APPLE__)
    (void)hdr_flags;
    base = (uintptr_t)&_mh_execute_header;
#elif defined(__linux__)
    base = (hdr_flags & 1u) ? (uintptr_t)__ehdr_start : 0u;
#endif
    llgo2_ext_pcln_entry* arr = (llgo2_ext_pcln_entry*)malloc((size_t)nentries * sizeof(llgo2_ext_pcln_entry));
    if (!arr) {
        free(buf);
        return;
    }
    const uint8_t* ent_p = buf + 28u;
    const uint32_t* foffs = (const uint32_t*)(ent_p + (size_t)nentries * 24u);
    const llgo2_ext_pcln_row* rows_p = (const llgo2_ext_pcln_row*)((const uint8_t*)foffs + (size_t)nfiles * 4u);
    const char* strtab = (const char*)((const uint8_t*)rows_p + (size_t)nrows * 12u);
    size_t out_n = 0;
    for (uint32_t i = 0; i < nentries; i++) {
        uint64_t rva = 0;
        uint32_t sf = 0, name_off = 0, rstart = 0, nr = 0;
        memcpy(&rva, ent_p + (size_t)i * 24u + 0u, 8);
        memcpy(&sf, ent_p + (size_t)i * 24u + 8u, 4);
        memcpy(&name_off, ent_p + (size_t)i * 24u + 12u, 4);
        memcpy(&rstart, ent_p + (size_t)i * 24u + 16u, 4);
        memcpy(&nr, ent_p + (size_t)i * 24u + 20u, 4);
        uint32_t fsz_ent = sf & 0x3FFFFFFFu;
        if (fsz_ent == 0 || name_off >= strtab_len) continue;
        if (rstart > nrows || nr > nrows - rstart) { rstart = 0; nr = 0; }
        arr[out_n].start = base + (uintptr_t)rva;
        arr[out_n].end = arr[out_n].start + (uintptr_t)fsz_ent;
        arr[out_n].name = strtab + name_off;
        arr[out_n].rows_start = rstart;
        arr[out_n].nrows = nr;
        arr[out_n].is_wrapper = (sf & 0x40000000u) != 0 ? 1u : 0u;
        out_n++;
    }
    g_ext_pcln_buf = buf;
    g_ext_pcln_file_offs = foffs;
    g_ext_pcln_nfiles = nfiles;
    g_ext_pcln_rows = rows_p;
    g_ext_pcln_nrows = nrows;
    g_ext_pcln_strtab = strtab;
    g_ext_pcln_strtab_len = strtab_len;
    g_ext_pcln_entries = arr;
    g_ext_pcln_len = out_n;
#endif
}

static inline const llgo2_ext_pcln_entry* ext_pcln_find_entry(uintptr_t pc) {
    if (!g_ext_pcln_entries || g_ext_pcln_len == 0) return NULL;
    size_t lo = 0, hi = g_ext_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_ext_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_ext_pcln_entry* e = &g_ext_pcln_entries[lo - 1];
    return (pc >= e->start && pc < e->end) ? e : NULL;
}
#if LLGO2_HAS_OS
static llgo2_os_once_t   g_pcln_once = LLGO2_OS_ONCE_INIT;
#else
static bool              g_pcln_inited = false;
#endif

static int pcln_cmp_entry(const void* a, const void* b) {
    uintptr_t sa = ((const llgo2_pcln_entry*)a)->start;
    uintptr_t sb = ((const llgo2_pcln_entry*)b)->start;
    return (sa > sb) - (sa < sb);
}

static uint16_t pcln_intern_pool(const uint8_t* raw) {
    if (!raw) return 0xFFFFu;
    if (g_pcln_npools > 0 && g_pcln_pools[g_pcln_npools - 1].raw == raw) {
        return (uint16_t)(g_pcln_npools - 1);
    }
    for (uint32_t i = 0; i < g_pcln_npools; i++) {
        if (g_pcln_pools[i].raw == raw) return (uint16_t)i;
    }
    if (g_pcln_npools >= 65534u) return 0xFFFFu;
    if (g_pcln_npools >= g_pcln_pools_cap) {
        uint32_t nc = g_pcln_pools_cap ? g_pcln_pools_cap * 2u : 16u;
        llgo2_pcln_pool* np = (llgo2_pcln_pool*)realloc(g_pcln_pools, (size_t)nc * sizeof(llgo2_pcln_pool));
        if (!np) return 0xFFFFu;
        g_pcln_pools = np;
        g_pcln_pools_cap = nc;
    }
    llgo2_pcln_pool* pool = &g_pcln_pools[g_pcln_npools];
    memset(pool, 0, sizeof(*pool));
    pool->raw = raw;
    const uint8_t* fp = raw;
    uint32_t pfx_len = 0;
    memcpy(&pfx_len, fp, 4); fp += 4;
    pool->prefix = (const char*)fp;
    pool->prefix_len = pfx_len;
    fp += pfx_len;
    uint32_t ndirs = 0;
    memcpy(&ndirs, fp, 4); fp += 4;
    if (ndirs > 0) {
        pool->dirs = (llgo2_pcln_dir*)malloc(ndirs * sizeof(llgo2_pcln_dir));
        if (pool->dirs) {
            for (uint32_t i = 0; i < ndirs; i++) {
                pool->dirs[i].has_prefix = *fp++;
                pool->dirs[i].str = (const char*)fp;
                fp += strlen((const char*)fp) + 1;
            }
            pool->ndirs = ndirs;
        }
    }
    uint32_t nfiles = 0;
    memcpy(&nfiles, fp, 4); fp += 4;
    if (nfiles > 0) {
        pool->files = (llgo2_pcln_file*)malloc(nfiles * sizeof(llgo2_pcln_file));
        if (pool->files) {
            for (uint32_t i = 0; i < nfiles; i++) {
                pool->files[i].dir_idx = (uint32_t)llgo2_read_uleb128(&fp);
                pool->files[i].base = (const char*)fp;
                fp += strlen((const char*)fp) + 1;
            }
            pool->nfiles = nfiles;
        }
    }
    uint32_t nsym_pkgs = 0;
    memcpy(&nsym_pkgs, fp, 4); fp += 4;
    const char** sym_pkgs = NULL;
    if (nsym_pkgs > 0) {
        sym_pkgs = (const char**)malloc(nsym_pkgs * sizeof(const char*));
        for (uint32_t i = 0; i < nsym_pkgs; i++) {
            if (sym_pkgs) sym_pkgs[i] = (const char*)fp;
            fp += strlen((const char*)fp) + 1;
        }
    }
    uint32_t ninl_syms = 0;
    memcpy(&ninl_syms, fp, 4); fp += 4;
    if (ninl_syms > 0) {
        pool->inl_syms = (const char**)malloc(ninl_syms * sizeof(const char*));
        const uint8_t* sym_start = fp;
        size_t slab_bytes = 0;
        for (uint32_t i = 0; i < ninl_syms; i++) {
            uint32_t pidx = (uint32_t)llgo2_read_uleb128(&fp);
            size_t rlen = strlen((const char*)fp);
            if (sym_pkgs && pidx > 0 && pidx < nsym_pkgs && sym_pkgs[pidx][0] != '\0') {
                slab_bytes += strlen(sym_pkgs[pidx]) + 1 + rlen + 1;
            }
            fp += rlen + 1;
        }
        char* slab = slab_bytes > 0 ? (char*)malloc(slab_bytes) : NULL;
        char* sp = slab;
        fp = sym_start;
        if (pool->inl_syms) {
            for (uint32_t i = 0; i < ninl_syms; i++) {
                uint32_t pidx = (uint32_t)llgo2_read_uleb128(&fp);
                const char* rest = (const char*)fp;
                size_t rlen = strlen(rest);
                if (slab && sym_pkgs && pidx > 0 && pidx < nsym_pkgs && sym_pkgs[pidx][0] != '\0') {
                    size_t plen = strlen(sym_pkgs[pidx]);
                    pool->inl_syms[i] = sp;
                    memcpy(sp, sym_pkgs[pidx], plen); sp += plen;
                    *sp++ = '.';
                    memcpy(sp, rest, rlen + 1); sp += rlen + 1;
                } else {
                    pool->inl_syms[i] = rest;
                }
                fp += rlen + 1;
            }
            pool->ninl_syms = ninl_syms;
        }
    }
    if (sym_pkgs) free(sym_pkgs);
    return (uint16_t)(g_pcln_npools++);
}

static void pcln_init_once(void) {
    const llgo2_pcln_disk_ent* disk = NULL;
    size_t count = 0;
#if defined(__APPLE__)
    unsigned long sz = 0;
    const uint8_t* sec = getsectiondata(&_mh_execute_header, "__TEXT", "__llgo2_pcln", &sz);
    if (sec && sz >= sizeof(llgo2_pcln_disk_ent)) {
        disk = (const llgo2_pcln_disk_ent*)sec;
        count = (size_t)sz / sizeof(llgo2_pcln_disk_ent);
    }
#elif defined(__linux__)
    if (__start_llgo2_pcln && __stop_llgo2_pcln && __stop_llgo2_pcln > __start_llgo2_pcln) {
        disk = __start_llgo2_pcln;
        count = (size_t)(__stop_llgo2_pcln - __start_llgo2_pcln);
    }
#elif defined(_WIN32)
    HMODULE mod = GetModuleHandleW(NULL);
    if (mod) {
        const uint8_t* base = (const uint8_t*)mod;
        const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const IMAGE_NT_HEADERS* nt = (const IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const IMAGE_SECTION_HEADER* secs = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
                    if (memcmp(secs[i].Name, ".llgo2pn", 8) == 0) {
                        DWORD vsz = secs[i].Misc.VirtualSize ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
                        if (vsz >= sizeof(llgo2_pcln_disk_ent)) {
                            disk = (const llgo2_pcln_disk_ent*)(base + secs[i].VirtualAddress);
                            count = (size_t)vsz / sizeof(llgo2_pcln_disk_ent);
                        }
                        break;
                    }
                }
            }
        }
    }
#endif
    if (!disk || count == 0) {
        pcln_try_load_external();
        return;
    }

    llgo2_pcln_entry* arr = (llgo2_pcln_entry*)malloc(count * sizeof(llgo2_pcln_entry));
    if (!arr) return;
    size_t out_n = 0;
    for (size_t i = 0; i < count; i++) {
        uintptr_t start = (uintptr_t)&disk[i].fn_rel + (intptr_t)disk[i].fn_rel;
        uint32_t raw_sz = disk[i].fn_size;
        uint32_t fsz = raw_sz & 0x3FFFFFFFu;
        if (fsz == 0) continue;
        const uint8_t* data_ptr = (const uint8_t*)((uintptr_t)&disk[i].data_rel + (intptr_t)disk[i].data_rel);
        int32_t pool_rel = 0;
        memcpy(&pool_rel, data_ptr, sizeof(pool_rel));
        const uint8_t* pool_ptr = (pool_rel != 0) ? (data_ptr + (intptr_t)pool_rel) : NULL;
        arr[out_n].start = start;
        arr[out_n].end = start + (uintptr_t)fsz;
        arr[out_n].pool_idx = pcln_intern_pool(pool_ptr);
        arr[out_n].is_wrapper = (raw_sz & 0x40000000u) != 0 ? 1u : 0u;
        if ((raw_sz & 0x80000000u) != 0) {
            uint32_t iv = 0;
            memcpy(&iv, data_ptr + 4, sizeof(iv));
            arr[out_n].stream = NULL;
            arr[out_n].inline_val = iv;
        } else {
            arr[out_n].stream = data_ptr + 4;
            arr[out_n].inline_val = 0;
        }
        out_n++;
    }
    if (out_n > 1) {
        qsort(arr, out_n, sizeof(llgo2_pcln_entry), pcln_cmp_entry);
    }
    g_pcln_entries = arr;
    g_pcln_len = out_n;
}

static int64_t pcln_format_file(uint16_t pool_idx, uint32_t file_idx, char* out, int64_t cap) {
    if (!out || cap <= 0 || file_idx == 0 || pool_idx >= g_pcln_npools) return 0;
    const llgo2_pcln_pool* pool = &g_pcln_pools[pool_idx];
    if (file_idx >= pool->nfiles) return 0;
    const llgo2_pcln_file* fe = &pool->files[file_idx];
    int64_t pos = 0;
    int64_t max_w = cap - 1;
    if (fe->dir_idx > 0 && fe->dir_idx < pool->ndirs) {
        const llgo2_pcln_dir* de = &pool->dirs[fe->dir_idx];
        if (de->has_prefix && pool->prefix_len > 0) {
            int64_t n = (int64_t)pool->prefix_len;
            if (pos + n > max_w) n = max_w - pos;
            if (n > 0) { memcpy(out + pos, pool->prefix, (size_t)n); pos += n; }
        }
        size_t slen = strlen(de->str);
        int64_t n = (int64_t)slen;
        if (pos + n > max_w) n = max_w - pos;
        if (n > 0) { memcpy(out + pos, de->str, (size_t)n); pos += n; }
        if (pos > 0 && out[pos - 1] != '/' && pos < max_w) {
            out[pos++] = '/';
        }
    }
    size_t blen = strlen(fe->base);
    int64_t bn = (int64_t)blen;
    if (pos + bn > max_w) bn = max_w - pos;
    if (bn > 0) { memcpy(out + pos, fe->base, (size_t)bn); pos += bn; }
    out[pos] = '\0';
    return pos;
}

#if defined(__aarch64__) || defined(__arm64__)
#define LLGO2_PCLN_PC_SHIFT 2u
#else
#define LLGO2_PCLN_PC_SHIFT 0u
#endif

static inline const llgo2_pcln_entry* pcln_find_entry(uintptr_t pc) {
    if (!g_pcln_entries || g_pcln_len == 0) return NULL;
    size_t lo = 0, hi = g_pcln_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pcln_entries[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_pcln_entry* e = &g_pcln_entries[lo - 1];
    return (pc >= e->start && pc < e->end) ? e : NULL;
}

LLGO2_RT_DEF int llgo2_pcln_classify_pc(uintptr_t raw_pc) {
    if (!raw_pc) return -1;
    const llgo2_pcln_entry* e = pcln_find_entry(raw_pc - 1u);
    if (e) return e->is_wrapper != 0 ? 1 : 0;
    const llgo2_ext_pcln_entry* ee = ext_pcln_find_entry(raw_pc - 1u);
    if (ee) return ee->is_wrapper != 0 ? 1 : 0;
    return -1;
}

LLGO2_RT_DEF void llgo2_pcln_ensure_init(void) {
#if LLGO2_HAS_OS
    llgo2_os_once(&g_pcln_once, pcln_init_once);
#else
    if (!g_pcln_inited) { g_pcln_inited = true; pcln_init_once(); }
#endif
}

bool __llgo2_pcln_has_entries(void) {
    llgo2_pcln_ensure_init();
    return (g_pcln_entries != NULL && g_pcln_len > 0) ||
           (g_ext_pcln_entries != NULL && g_ext_pcln_len > 0);
}

bool __llgo2_pcln_contains_pc(uintptr_t raw_pc) {
    if (!raw_pc) return false;
    llgo2_pcln_ensure_init();
    return pcln_find_entry(raw_pc - 1u) != NULL || ext_pcln_find_entry(raw_pc - 1u) != NULL;
}

LLGO2_COLD_SIZE int64_t __llgo2_pc_file_line(uintptr_t pc, char* file_out, int64_t file_cap, int64_t* line_out, uintptr_t* entry_out) {
    if (line_out) *line_out = 0;
    if (entry_out) *entry_out = 0;
    if (!pc) return 0;
    llgo2_pcln_ensure_init();
    const llgo2_pcln_entry* e = pcln_find_entry(pc);
    if (!e) {
        const llgo2_ext_pcln_entry* ee = ext_pcln_find_entry(pc);
        if (!ee) return 0;
        if (entry_out) *entry_out = ee->start;
        if (ee->nrows == 0) return 0;
        uint32_t rel = (uint32_t)(pc - ee->start);
        uint32_t lo = 0, hi = ee->nrows;
        const llgo2_ext_pcln_row* rows = g_ext_pcln_rows + ee->rows_start;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (rows[mid].rel_pc <= rel) lo = mid + 1;
            else hi = mid;
        }
        const llgo2_ext_pcln_row* r = &rows[lo > 0 ? lo - 1 : 0];
        if (line_out) *line_out = (int64_t)r->line;
        if (r->file_idx == 0 || r->file_idx >= g_ext_pcln_nfiles || !file_out || file_cap <= 0) {
            return 0;
        }
        uint32_t foff = g_ext_pcln_file_offs[r->file_idx];
        if (foff >= g_ext_pcln_strtab_len) return 0;
        const char* fstr = g_ext_pcln_strtab + foff;
        size_t flen = strlen(fstr);
        int64_t n = (int64_t)flen;
        if (n >= file_cap) n = file_cap - 1;
        memcpy(file_out, fstr, (size_t)n);
        file_out[n] = '\0';
        return n;
    }

    uint32_t cur_file_idx = 0;
    int64_t cur_line = 0;
    if (!e->stream) {
        cur_file_idx = e->inline_val >> 19;
        cur_line = (int64_t)(e->inline_val & 0x7FFFFu);
    } else {
        const uint8_t* p = e->stream;
        cur_file_idx = (uint32_t)llgo2_read_uleb128(&p);
        cur_line = (int64_t)llgo2_read_uleb128(&p);
        uintptr_t cur_pc = e->start;
        uint32_t pending_file_idx = cur_file_idx;
        for (;;) {
            uint8_t b = *p++;
            if (b == 0) break;
            if (b == 1) {
                uint32_t fi = (uint32_t)llgo2_read_uleb128(&p);
                if (fi == 0) break; // [0x01, 0x00] ends line stream; InlTree follows
                pending_file_idx = fi;
                continue;
            }
            uint64_t pc_steps = 0;
            int64_t line_delta = 0;
            if (b >= 0x20u) {
                uint32_t v = (uint32_t)(b - 0x20u);
                pc_steps = (uint64_t)((v >> 4) + 1u);
                line_delta = (int64_t)(v & 15u) - 4;
            } else if (b == 0x1Fu) {
                pc_steps = llgo2_read_uleb128(&p);
                line_delta = llgo2_read_sleb128(&p);
            } else {
                pc_steps = (uint64_t)(b - 1u);
                line_delta = llgo2_read_sleb128(&p);
            }
            uintptr_t next_pc = cur_pc + (uintptr_t)(pc_steps << LLGO2_PCLN_PC_SHIFT);
            if (next_pc > pc) break;
            cur_pc = next_pc;
            cur_file_idx = pending_file_idx;
            cur_line += line_delta;
        }
    }

    if (line_out) *line_out = cur_line;
    if (entry_out) *entry_out = e->start;
    return pcln_format_file(e->pool_idx, cur_file_idx, file_out, file_cap);
}

typedef struct {
    int32_t  parent;
    uint32_t func_idx;
    uint32_t file_idx;
    uint32_t call_line;
} llgo2_pcln_inl_node;

static const uint8_t* pcln_find_inltree(const llgo2_pcln_entry* e) {
    if (!e || !e->stream) return NULL;
    const uint8_t* p = e->stream;
    (void)llgo2_read_uleb128(&p); // initial file_idx
    (void)llgo2_read_uleb128(&p); // initial line
    for (;;) {
        uint8_t b = *p++;
        if (b == 0) return NULL;
        if (b == 1) {
            uint32_t fi = (uint32_t)llgo2_read_uleb128(&p);
            if (fi == 0) return p; // InlTree payload starts right here
            continue;
        }
        if (b >= 0x20u) {
            continue;
        } else if (b == 0x1Fu) {
            (void)llgo2_read_uleb128(&p);
            (void)llgo2_read_sleb128(&p);
        } else {
            (void)llgo2_read_sleb128(&p);
        }
    }
}

static int64_t pcln_lookup_inl_chain(
    const llgo2_pcln_entry* e,
    uintptr_t pc,
    llgo2_pcln_inl_node* stack_nodes,
    uint32_t stack_cap,
    llgo2_pcln_inl_node** heap_nodes_out,
    uint32_t* chain_out,
    uint32_t max_depth) {
    *heap_nodes_out = NULL;
    const uint8_t* p = pcln_find_inltree(e);
    if (!p) return 0;
    uint32_t nnodes = (uint32_t)llgo2_read_uleb128(&p);
    if (nnodes == 0 || nnodes > 65536u) return 0;
    llgo2_pcln_inl_node* nodes = stack_nodes;
    if (nnodes > stack_cap) {
        nodes = (llgo2_pcln_inl_node*)malloc((size_t)nnodes * sizeof(llgo2_pcln_inl_node));
        if (!nodes) return 0;
        *heap_nodes_out = nodes;
    }
    for (uint32_t i = 0; i < nnodes; i++) {
        uint32_t p1 = (uint32_t)llgo2_read_uleb128(&p);
        nodes[i].parent = (int32_t)p1 - 1;
        nodes[i].func_idx = (uint32_t)llgo2_read_uleb128(&p);
        nodes[i].file_idx = (uint32_t)llgo2_read_uleb128(&p);
        nodes[i].call_line = (uint32_t)llgo2_read_uleb128(&p);
    }
    uint32_t nranges = (uint32_t)llgo2_read_uleb128(&p);
    uint32_t rel = (uint32_t)(pc - e->start);
    uint32_t cur_lo = 0;
    int32_t matched = -1;
    for (uint32_t i = 0; i < nranges; i++) {
        uint32_t lo_delta = (uint32_t)(llgo2_read_uleb128(&p) << LLGO2_PCLN_PC_SHIFT);
        uint32_t rg_len = (uint32_t)(llgo2_read_uleb128(&p) << LLGO2_PCLN_PC_SHIFT);
        uint32_t node_idx = (uint32_t)llgo2_read_uleb128(&p);
        cur_lo += lo_delta;
        if (rel < cur_lo) break;
        if (rel < cur_lo + rg_len && node_idx < nnodes) {
            matched = (int32_t)node_idx;
            break;
        }
    }
    if (matched < 0) return 0;
    int64_t depth = 0;
    int32_t cur = matched;
    while (cur >= 0 && (uint32_t)cur < nnodes && (uint32_t)depth < max_depth) {
        if (chain_out) chain_out[depth] = (uint32_t)cur;
        depth++;
        int32_t next = nodes[cur].parent;
        if (next >= cur) break; // prevent cycle on malformed data
        cur = next;
    }
    return depth;
}

LLGO2_COLD_SIZE int64_t __llgo2_pc_inl_count(uintptr_t pc) {
    if (!pc) return 0;
    llgo2_pcln_ensure_init();
    const llgo2_pcln_entry* e = pcln_find_entry(pc);
    if (!e || !e->stream) return 0;
    llgo2_pcln_inl_node stack_nodes[64];
    llgo2_pcln_inl_node* heap_nodes = NULL;
    int64_t depth = pcln_lookup_inl_chain(e, pc, stack_nodes, 64u, &heap_nodes, NULL, 32u);
    if (heap_nodes) free(heap_nodes);
    return depth;
}

extern const char* const __llgo2_main_pkg_prefix;

LLGO2_COLD_SIZE int64_t __llgo2_pc_inl_frame(
    uintptr_t pc,
    int64_t idx,
    char* func_out,
    int64_t func_cap,
    int64_t* func_len_out,
    char* file_out,
    int64_t file_cap,
    int64_t* line_out) {
    if (func_len_out) *func_len_out = 0;
    if (line_out) *line_out = 0;
    if (func_out && func_cap > 0) func_out[0] = '\0';
    if (file_out && file_cap > 0) file_out[0] = '\0';
    if (!pc || idx < 0) return 0;
    llgo2_pcln_ensure_init();
    const llgo2_pcln_entry* e = pcln_find_entry(pc);
    if (!e || !e->stream) return 0;
    llgo2_pcln_inl_node stack_nodes[64];
    llgo2_pcln_inl_node* heap_nodes = NULL;
    uint32_t chain[32];
    int64_t depth = pcln_lookup_inl_chain(e, pc, stack_nodes, 64u, &heap_nodes, chain, 32u);
    llgo2_pcln_inl_node* nodes = heap_nodes ? heap_nodes : stack_nodes;
    int64_t file_len = 0;
    if (depth > 0 && idx <= depth) {
        if (idx < depth) {
            const llgo2_pcln_inl_node* nd = &nodes[chain[idx]];
            if (e->pool_idx < g_pcln_npools && nd->func_idx < g_pcln_pools[e->pool_idx].ninl_syms &&
                func_out && func_cap > 0) {
                const char* fn = g_pcln_pools[e->pool_idx].inl_syms[nd->func_idx];
                if (fn) {
                    const char* mp = __llgo2_main_pkg_prefix;
                    int64_t n = 0;
                    if (mp && mp[0]) {
                        size_t mplen = strlen(mp);
                        if (strncmp(fn, mp, mplen) == 0) {
                            const char* rest = fn + mplen;
                            size_t rlen = strlen(rest);
                            int64_t tot = (int64_t)(5u + rlen);
                            if (tot >= func_cap) tot = func_cap - 1;
                            if (tot >= 5) {
                                memcpy(func_out, "main.", 5);
                                if (tot > 5) memcpy(func_out + 5, rest, (size_t)(tot - 5));
                            } else if (tot > 0) {
                                memcpy(func_out, "main.", (size_t)tot);
                            }
                            n = tot;
                        }
                    }
                    if (n == 0) {
                        n = (int64_t)strlen(fn);
                        if (n >= func_cap) n = func_cap - 1;
                        if (n > 0) memcpy(func_out, fn, (size_t)n);
                    }
                    func_out[n] = '\0';
                    if (func_len_out) *func_len_out = n;
                }
            }
            if (idx == 0) {
                file_len = __llgo2_pc_file_line(pc, file_out, file_cap, line_out, NULL);
            } else {
                const llgo2_pcln_inl_node* child = &nodes[chain[idx - 1]];
                if (line_out) *line_out = (int64_t)child->call_line;
                file_len = pcln_format_file(e->pool_idx, child->file_idx, file_out, file_cap);
            }
        } else {
            // idx == depth: outermost physical function's call site for the top inlined frame.
            const llgo2_pcln_inl_node* outermost = &nodes[chain[depth - 1]];
            if (line_out) *line_out = (int64_t)outermost->call_line;
            file_len = pcln_format_file(e->pool_idx, outermost->file_idx, file_out, file_cap);
        }
    }
    if (heap_nodes) free(heap_nodes);
    return file_len;
}


LLGO2_RT_DEF const char* llgo2_ext_pcln_lookup_name(uintptr_t pc, uintptr_t* entry_out) {
    llgo2_pcln_ensure_init();
    if (g_ext_pcln_entries && g_ext_pcln_len > 0) {
        const llgo2_ext_pcln_entry* ee = ext_pcln_find_entry(pc);
        if (ee && ee->name && ee->name[0]) {
            if (entry_out) *entry_out = ee->start;
            return ee->name;
        }
    }
    return NULL;
}
