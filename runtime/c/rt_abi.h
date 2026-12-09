#ifndef LLGO2_RT_ABI_H
#define LLGO2_RT_ABI_H

// Freestanding-safe Go 1.27 runtime ABI definitions shared across the native
// runtime (rt_core.h / rt_*.c) and the freestanding micro-runtime
// (llgo2_wasm_rt.c for Wasm32/WASI/Embedded MCU). Zero libc headers required.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(LLGO2_FREESTANDING) && !defined(LLGO2_WASM_WIDE_GO)
typedef int32_t  llgo2_word_t;
typedef uint32_t llgo2_uword_t;
#elif defined(LLGO2_FREESTANDING) && LLGO2_WASM_WIDE_GO
typedef int64_t  llgo2_word_t;
typedef uint64_t llgo2_uword_t;
#else
typedef int64_t  llgo2_word_t;
typedef uint64_t llgo2_uword_t;
#endif

// --- Core Go Runtime Value Types ---

typedef struct {
    const char*  data;
    llgo2_word_t len;
} llgo2_string;

typedef struct {
    void*        data;
    llgo2_word_t len;
    llgo2_word_t cap;
} llgo2_slice;

typedef struct {
    void* vtable;
    void* data;
} llgo2_iface;

// --- Unified RTTI (Go 1.27 internal/abi.*Type + 48-byte llgo2_rtype_meta prefix) ---

#define LLGO2_RTYPE_MAGIC 0x4C4C474F32525459ULL

typedef struct {
    const char* name;
    int64_t     name_len;
    void*       fn;
    void*       tfn;
} llgo2_rmethod;

typedef struct {
    int32_t name_off;
    int32_t name_len;
    int32_t fn_off;
    int32_t tfn_off;
} llgo2_rmethod_rel;

static inline void* llgo2_rel_ptr(const void* base, int32_t off) {
    return off == 0 ? (void*)0 : (void*)((const char*)base + (intptr_t)off);
}

static inline int64_t llgo2_rmethod_count(int64_t num_methods) {
    return num_methods < 0 ? -num_methods : num_methods;
}

static inline void llgo2_rmethod_get(const void* methods, int64_t num_methods, int64_t j,
                                     const char** out_name, int64_t* out_len,
                                     void** out_fn, void** out_tfn) {
    if (num_methods < 0) {
        const llgo2_rmethod_rel* rm = &((const llgo2_rmethod_rel*)methods)[j];
        if (out_name) *out_name = (const char*)llgo2_rel_ptr(methods, rm->name_off);
        if (out_len)  *out_len  = (int64_t)rm->name_len;
        if (out_fn)   *out_fn   = llgo2_rel_ptr(methods, rm->fn_off);
        if (out_tfn)  *out_tfn  = llgo2_rel_ptr(methods, rm->tfn_off);
    } else {
        const llgo2_rmethod* rm = &((const llgo2_rmethod*)methods)[j];
        if (out_name) *out_name = rm->name;
        if (out_len)  *out_len  = rm->name_len;
        if (out_fn)   *out_fn   = rm->fn;
        if (out_tfn)  *out_tfn  = rm->tfn;
    }
}

typedef struct {
    uint64_t             magic;
    int64_t              hash;
    const char*          name;        // if name_len < 0: low 32 bits hold int32_t offset relative to &meta
    int64_t              name_len;    // <0 => relative name offset, len = -name_len
    const llgo2_rmethod* methods;
    int64_t              num_methods; // <0 => methods points to (-num_methods) llgo2_rmethod_rel
} llgo2_rtype_meta;

static inline const char* llgo2_rtype_meta_name(const llgo2_rtype_meta* m, int64_t* out_len) {
    if (!m) {
        if (out_len) *out_len = 0;
        return (const char*)0;
    }
    if (m->name_len < 0) {
        int32_t off = 0;
        __builtin_memcpy(&off, &m->name, sizeof(off));
        if (out_len) *out_len = -m->name_len;
        return (const char*)llgo2_rel_ptr(m, off);
    }
    if (out_len) *out_len = m->name_len;
    return m->name;
}

typedef struct llgo2_rtype {
    llgo2_word_t size;        // abi.Type.Size_
    llgo2_word_t ptrdata;     // abi.Type.PtrBytes
    uint32_t     hash32;      // abi.Type.Hash
    uint8_t      tflag;       // abi.Type.TFlag
    uint8_t      align;       // abi.Type.Align_
    uint8_t      field_align; // abi.Type.FieldAlign_
    uint8_t      kind;        // abi.Type.Kind_ (low 5 bits = Go abi.Kind)
    void*        eq_fv;       // abi.Type.Equal (*funcval, 1 word)
    void*        gcdata;      // abi.Type.GCData
    int32_t      str_off;     // abi.Type.Str
    int32_t      ptr_to_this; // abi.Type.PtrToThis
} llgo2_rtype;

typedef struct {
    int32_t  pkg_path;
    uint16_t mcount;
    uint16_t xcount;
    uint32_t moff;
    uint32_t pad;
} llgo2_abi_uncommon;

typedef struct {
    int32_t name;
    int32_t mtyp;
    int32_t ifn;
    int32_t tfn;
} llgo2_abi_method;

typedef struct llgo2_abi_maptype {
    llgo2_rtype        base;
    const llgo2_rtype* key;
    const llgo2_rtype* elem;
    const llgo2_rtype* group;
    void*              hasher;
    llgo2_uword_t      group_size;
    llgo2_uword_t      keys_off;
    llgo2_uword_t      key_stride;
    llgo2_uword_t      elems_off;
    llgo2_uword_t      elem_stride;
    llgo2_uword_t      elem_off;
    uint32_t           flags;
} llgo2_abi_maptype;

static inline const llgo2_rtype_meta* rtype_get_meta(const llgo2_rtype* rt) {
    if (!rt) return (const llgo2_rtype_meta*)0;
    const llgo2_rtype_meta* m = ((const llgo2_rtype_meta*)rt) - 1;
    if (m->magic != LLGO2_RTYPE_MAGIC) return (const llgo2_rtype_meta*)0;
    return m;
}

// Static read-only 0..255 table initializer for zero-alloc interface boxing.
#define LLGO2_STATIC_UINT64S_INIT { \
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, \
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, \
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, \
    48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, \
    64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, \
    80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, \
    96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, \
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, \
    128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, \
    144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, \
    160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, \
    176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, \
    192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207, \
    208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223, \
    224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239, \
    240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255  \
}

#endif // LLGO2_RT_ABI_H
