// PE COFF / ELF .symtab symbol readers and cached __llgo2_dladdr_name.

__attribute__((weak)) LLGO2_VIS_DEFAULT const char* const __llgo2_main_pkg_prefix = NULL;

#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
typedef struct {
    uintptr_t   start;
    const char* name;
} llgo2_pe_sym_ent;

static llgo2_pe_sym_ent* g_pe_syms = NULL;
static size_t            g_pe_syms_len = 0;
static char*             g_pe_strtab = NULL;
static llgo2_os_once_t   g_pe_syms_once = LLGO2_OS_ONCE_INIT;

static int pe_sym_cmp(const void* a, const void* b) {
    uintptr_t sa = ((const llgo2_pe_sym_ent*)a)->start;
    uintptr_t sb = ((const llgo2_pe_sym_ent*)b)->start;
    return (sa > sb) - (sa < sb);
}

static void pe_syms_init_once(void) {
    HMODULE mod = GetModuleHandleW(NULL);
    if (!mod) return;
    uintptr_t base = (uintptr_t)mod;
    WCHAR path[1024];
    DWORD plen = GetModuleFileNameW(mod, path, 1024);
    if (plen == 0 || plen >= 1024) return;
    FILE* fp = _wfopen(path, L"rb");
    if (!fp) return;
    IMAGE_DOS_HEADER dos;
    if (fread(&dos, 1, sizeof(dos), fp) != sizeof(dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        fclose(fp);
        return;
    }
    if (fseek(fp, dos.e_lfanew, SEEK_SET) != 0) { fclose(fp); return; }
    DWORD sig = 0;
    IMAGE_FILE_HEADER fh;
    if (fread(&sig, 1, sizeof(sig), fp) != sizeof(sig) || sig != IMAGE_NT_SIGNATURE ||
        fread(&fh, 1, sizeof(fh), fp) != sizeof(fh)) {
        fclose(fp);
        return;
    }
    if (fh.PointerToSymbolTable == 0 || fh.NumberOfSymbols == 0) {
        fclose(fp);
        return;
    }
    if (fseek(fp, (long)fh.SizeOfOptionalHeader, SEEK_CUR) != 0) { fclose(fp); return; }
    IMAGE_SECTION_HEADER* secs = (IMAGE_SECTION_HEADER*)malloc(fh.NumberOfSections * sizeof(IMAGE_SECTION_HEADER));
    if (!secs || fread(secs, sizeof(IMAGE_SECTION_HEADER), fh.NumberOfSections, fp) != fh.NumberOfSections) {
        free(secs);
        fclose(fp);
        return;
    }
    size_t sym_bytes = (size_t)fh.NumberOfSymbols * sizeof(IMAGE_SYMBOL);
    IMAGE_SYMBOL* syms = (IMAGE_SYMBOL*)malloc(sym_bytes);
    if (!syms || fseek(fp, (long)fh.PointerToSymbolTable, SEEK_SET) != 0 ||
        fread(syms, 1, sym_bytes, fp) != sym_bytes) {
        free(syms);
        free(secs);
        fclose(fp);
        return;
    }
    DWORD str_sz = 0;
    if (fread(&str_sz, 1, sizeof(str_sz), fp) != sizeof(str_sz) || str_sz < 4) {
        free(syms);
        free(secs);
        fclose(fp);
        return;
    }
    char* strtab = (char*)malloc((size_t)str_sz + 1u);
    if (!strtab) { free(syms); free(secs); fclose(fp); return; }
    memset(strtab, 0, 4);
    if (str_sz > 4 && fread(strtab + 4, 1, (size_t)(str_sz - 4), fp) != (size_t)(str_sz - 4)) {
        free(strtab); free(syms); free(secs); fclose(fp); return;
    }
    strtab[str_sz] = '\0';
    fclose(fp);

    size_t count = 0;
    for (DWORD i = 0; i < fh.NumberOfSymbols; i++) {
        const IMAGE_SYMBOL* s = &syms[i];
        if (s->SectionNumber > 0 && s->SectionNumber <= (SHORT)fh.NumberOfSections &&
            (s->StorageClass == IMAGE_SYM_CLASS_EXTERNAL || s->StorageClass == IMAGE_SYM_CLASS_STATIC) &&
            (secs[s->SectionNumber - 1].Characteristics & IMAGE_SCN_CNT_CODE) != 0) {
            count++;
        }
        i += s->NumberOfAuxSymbols;
    }
    if (count > 0) {
        // Reserve extra space at end of strtab for short (<=8B) inline COFF names.
        char* full_str = (char*)realloc(strtab, (size_t)str_sz + 1u + count * 10u);
        if (full_str) {
            strtab = full_str;
            size_t short_pos = (size_t)str_sz + 1u;
            llgo2_pe_sym_ent* arr = (llgo2_pe_sym_ent*)malloc(count * sizeof(llgo2_pe_sym_ent));
            if (arr) {
                size_t k = 0;
                for (DWORD i = 0; i < fh.NumberOfSymbols; i++) {
                    const IMAGE_SYMBOL* s = &syms[i];
                    if (s->SectionNumber > 0 && s->SectionNumber <= (SHORT)fh.NumberOfSections &&
                        (s->StorageClass == IMAGE_SYM_CLASS_EXTERNAL || s->StorageClass == IMAGE_SYM_CLASS_STATIC) &&
                        (secs[s->SectionNumber - 1].Characteristics & IMAGE_SCN_CNT_CODE) != 0) {
                        const char* nm = NULL;
                        if (s->N.Name.Short == 0) {
                            DWORD off = s->N.Name.Long;
                            if (off >= 4 && off < str_sz) nm = strtab + off;
                        } else {
                            char* dst = strtab + short_pos;
                            memcpy(dst, s->N.ShortName, 8);
                            dst[8] = '\0';
                            short_pos += 9;
                            nm = dst;
                        }
                        if (nm && nm[0] && nm[0] != '.') {
                            arr[k].start = base + (uintptr_t)secs[s->SectionNumber - 1].VirtualAddress + (uintptr_t)s->Value;
                            arr[k].name = nm;
                            k++;
                        }
                    }
                    i += s->NumberOfAuxSymbols;
                }
                qsort(arr, k, sizeof(llgo2_pe_sym_ent), pe_sym_cmp);
                g_pe_strtab = strtab;
                g_pe_syms = arr;
                g_pe_syms_len = k;
                strtab = NULL;
            }
        }
    }
    free(strtab);
    free(syms);
    free(secs);
}

LLGO2_RT_DEF const char* llgo2_llgo2_pe_symtab_lookup(uintptr_t pc, uintptr_t* entry_out) {
    llgo2_os_once(&g_pe_syms_once, pe_syms_init_once);
    if (!g_pe_syms || g_pe_syms_len == 0) return NULL;
    size_t lo = 0, hi = g_pe_syms_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_pe_syms[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_pe_sym_ent* e = &g_pe_syms[lo - 1];
    if (pc >= e->start && (pc - e->start) < (16u * 1024u * 1024u)) {
        if (entry_out) *entry_out = e->start;
        return e->name;
    }
    return NULL;
}
#endif

#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
typedef struct {
    uintptr_t   start;
    uintptr_t   end;
    const char* name;
} llgo2_elf_sym_ent;

static llgo2_elf_sym_ent* g_elf_syms = NULL;
static size_t             g_elf_syms_len = 0;
static char*              g_elf_strtab = NULL;
static llgo2_os_once_t    g_elf_syms_once = LLGO2_OS_ONCE_INIT;

static int elf_sym_cmp(const void* a, const void* b) {
    uintptr_t sa = ((const llgo2_elf_sym_ent*)a)->start;
    uintptr_t sb = ((const llgo2_elf_sym_ent*)b)->start;
    return (sa > sb) - (sa < sb);
}

static void elf_syms_init_once(void) {
    uintptr_t fbase = (uintptr_t)__ehdr_start;
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0) return;
    Elf64_Ehdr ehdr;
    if (pread(fd, &ehdr, sizeof(ehdr), 0) != (ssize_t)sizeof(ehdr) ||
        memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr.e_shoff == 0 || ehdr.e_shnum == 0 || ehdr.e_shentsize != sizeof(Elf64_Shdr)) {
        close(fd);
        return;
    }
    if (ehdr.e_type == ET_DYN && fbase == 0u) {
        close(fd);
        return;
    }
    uintptr_t bias = (ehdr.e_type == ET_DYN) ? fbase : 0u;
    size_t sh_bytes = (size_t)ehdr.e_shnum * sizeof(Elf64_Shdr);
    Elf64_Shdr* shdrs = (Elf64_Shdr*)malloc(sh_bytes);
    if (!shdrs) { close(fd); return; }
    if (pread(fd, shdrs, sh_bytes, (off_t)ehdr.e_shoff) != (ssize_t)sh_bytes) {
        free(shdrs);
        close(fd);
        return;
    }
    int sym_idx = -1;
    for (uint16_t i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_SYMTAB) { sym_idx = (int)i; break; }
    }
    if (sym_idx < 0 || shdrs[sym_idx].sh_link >= ehdr.e_shnum ||
        shdrs[sym_idx].sh_entsize != sizeof(Elf64_Sym)) {
        free(shdrs);
        close(fd);
        return;
    }
    const Elf64_Shdr* sym_sh = &shdrs[sym_idx];
    const Elf64_Shdr* str_sh = &shdrs[sym_sh->sh_link];
    char* strtab = (char*)malloc((size_t)str_sh->sh_size + 1u);
    Elf64_Sym* syms = (Elf64_Sym*)malloc((size_t)sym_sh->sh_size);
    if (!strtab || !syms ||
        pread(fd, strtab, (size_t)str_sh->sh_size, (off_t)str_sh->sh_offset) != (ssize_t)str_sh->sh_size ||
        pread(fd, syms, (size_t)sym_sh->sh_size, (off_t)sym_sh->sh_offset) != (ssize_t)sym_sh->sh_size) {
        free(strtab);
        free(syms);
        free(shdrs);
        close(fd);
        return;
    }
    strtab[str_sh->sh_size] = '\0';
    size_t nsyms = (size_t)(sym_sh->sh_size / sizeof(Elf64_Sym));
    size_t count = 0;
    for (size_t i = 0; i < nsyms; i++) {
        if (ELF64_ST_TYPE(syms[i].st_info) == STT_FUNC &&
            syms[i].st_shndx != SHN_UNDEF &&
            syms[i].st_size > 0 &&
            syms[i].st_name > 0 && syms[i].st_name < str_sh->sh_size) {
            count++;
        }
    }
    if (count > 0) {
        llgo2_elf_sym_ent* arr = (llgo2_elf_sym_ent*)malloc(count * sizeof(llgo2_elf_sym_ent));
        if (arr) {
            size_t k = 0;
            for (size_t i = 0; i < nsyms; i++) {
                if (ELF64_ST_TYPE(syms[i].st_info) == STT_FUNC &&
                    syms[i].st_shndx != SHN_UNDEF &&
                    syms[i].st_size > 0 &&
                    syms[i].st_name > 0 && syms[i].st_name < str_sh->sh_size) {
                    uintptr_t st = bias + (uintptr_t)syms[i].st_value;
                    arr[k].start = st;
                    arr[k].end = st + (uintptr_t)syms[i].st_size;
                    arr[k].name = strtab + syms[i].st_name;
                    k++;
                }
            }
            qsort(arr, k, sizeof(llgo2_elf_sym_ent), elf_sym_cmp);
            g_elf_strtab = strtab;
            g_elf_syms = arr;
            g_elf_syms_len = k;
            strtab = NULL;
        }
    }
    free(strtab);
    free(syms);
    free(shdrs);
    close(fd);
}

static const char* elf_symtab_lookup(uintptr_t pc, uintptr_t* entry_out) {
    llgo2_os_once(&g_elf_syms_once, elf_syms_init_once);
    if (!g_elf_syms || g_elf_syms_len == 0) return NULL;
    size_t lo = 0, hi = g_elf_syms_len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_elf_syms[mid].start <= pc) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return NULL;
    const llgo2_elf_sym_ent* e = &g_elf_syms[lo - 1];
    if (pc >= e->start && pc < e->end) {
        if (entry_out) *entry_out = e->start;
        return e->name;
    }
    return NULL;
}
#endif

typedef struct {
    uintptr_t pc;
    uintptr_t entry;
    int16_t   len; // -1 = cached miss, >= 0 = cached name length
    char      name[256];
} llgo2_dladdr_cache_ent;

static llgo2_dladdr_cache_ent* g_dladdr_cache = NULL;
static _Atomic uint32_t        g_dladdr_cache_lock = 0;

int64_t __llgo2_dladdr_name(uintptr_t pc, char* out, int64_t cap, uintptr_t* entry_out) {
    if (entry_out) *entry_out = 0;
    if (!pc || !out || cap <= 0) return 0;
    // Direct check for __llgo2_gopanic_marker so runtime.Caller / FuncForPC work
    // reliably with -fvisibility=hidden and stripped binaries (no dladdr dependency).
    uintptr_t gp_pc = (uintptr_t)&__llgo2_gopanic_marker;
    if (pc >= gp_pc && pc < gp_pc + 16u) {
        if (entry_out) *entry_out = gp_pc;
        static const char k_gp[] = "__llgo2_gopanic_marker";
        size_t n = sizeof(k_gp) - 1u;
        if ((int64_t)n >= cap) n = (size_t)(cap - 1);
        memcpy(out, k_gp, n);
        out[n] = '\0';
        return (int64_t)n;
    }
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    uint32_t cslot = (uint32_t)(((pc >> 2) * 2654435761u) & 511u);
    if (atomic_exchange_explicit(&g_dladdr_cache_lock, 1u, memory_order_acquire) == 0u) {
        if (g_dladdr_cache && g_dladdr_cache[cslot].pc == pc) {
            llgo2_dladdr_cache_ent* ce = &g_dladdr_cache[cslot];
            if (ce->len < 0) {
                atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
                return 0;
            }
            if (entry_out) *entry_out = ce->entry;
            int64_t n = (int64_t)ce->len;
            if (n >= cap) n = cap - 1;
            memcpy(out, ce->name, (size_t)n);
            out[n] = '\0';
            atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
            return n;
        }
        atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
    }
    const char* s = NULL;
    uintptr_t resolved_entry = 0;
    s = llgo2_ext_pcln_lookup_name(pc, &resolved_entry);
#if defined(_WIN32) && UINTPTR_MAX > 0xFFFFFFFFu
    if (!s) s = llgo2_pe_symtab_lookup(pc, &resolved_entry);
#else
    if (!s) {
        Dl_info info;
        memset(&info, 0, sizeof(info));
        bool has_dl = (dladdr((const void*)pc, &info) != 0);
        if (has_dl && info.dli_sname) {
            resolved_entry = (uintptr_t)info.dli_saddr;
            s = info.dli_sname;
        }
#if defined(__linux__) && UINTPTR_MAX > 0xFFFFFFFFu
        if (!s) {
            s = elf_symtab_lookup(pc, &resolved_entry);
        }
#endif
        if (!s && has_dl) {
            resolved_entry = (uintptr_t)info.dli_saddr;
            s = info.dli_fname;
        }
    }
#endif
    if (entry_out) *entry_out = resolved_entry;
    if (s) {
        char full_buf[256];
        const char* src = s;
        size_t full_len = 0;
        const char* mp = __llgo2_main_pkg_prefix;
        if (mp && mp[0]) {
            size_t mplen = strlen(mp);
            if (strncmp(s, mp, mplen) == 0) {
                const char* rest = s + mplen;
                size_t rlen = strlen(rest);
                full_len = 5u + rlen;
                if (full_len < sizeof(full_buf)) {
                    memcpy(full_buf, "main.", 5);
                    memcpy(full_buf + 5, rest, rlen);
                    full_buf[full_len] = '\0';
                    src = full_buf;
                } else {
                    int64_t n = (int64_t)full_len;
                    if (n >= cap) n = cap - 1;
                    if (n >= 5) {
                        memcpy(out, "main.", 5);
                        memcpy(out + 5, rest, (size_t)(n - 5));
                    } else {
                        memcpy(out, "main.", (size_t)n);
                    }
                    out[n] = '\0';
                    return n;
                }
            }
        }
        if (full_len == 0) full_len = strlen(src);
        if (full_len < sizeof(full_buf) &&
            atomic_exchange_explicit(&g_dladdr_cache_lock, 1u, memory_order_acquire) == 0u) {
            if (!g_dladdr_cache) {
                g_dladdr_cache = (llgo2_dladdr_cache_ent*)calloc(512, sizeof(llgo2_dladdr_cache_ent));
            }
            if (g_dladdr_cache) {
                llgo2_dladdr_cache_ent* ce = &g_dladdr_cache[cslot];
                ce->pc = pc;
                ce->entry = resolved_entry;
                ce->len = (int16_t)full_len;
                memcpy(ce->name, src, full_len);
                ce->name[full_len] = '\0';
            }
            atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
        }
        int64_t n = (int64_t)full_len;
        if (n >= cap) n = cap - 1;
        memcpy(out, src, (size_t)n);
        out[n] = '\0';
        return n;
    }
    if (atomic_exchange_explicit(&g_dladdr_cache_lock, 1u, memory_order_acquire) == 0u) {
        if (!g_dladdr_cache) {
            g_dladdr_cache = (llgo2_dladdr_cache_ent*)calloc(512, sizeof(llgo2_dladdr_cache_ent));
        }
        if (g_dladdr_cache) {
            g_dladdr_cache[cslot].pc = pc;
            g_dladdr_cache[cslot].entry = 0;
            g_dladdr_cache[cslot].len = -1;
        }
        atomic_store_explicit(&g_dladdr_cache_lock, 0u, memory_order_release);
    }
#endif
    return 0;
}
