#ifndef LLGO2_LLVM_H
#define LLGO2_LLVM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct llgo2_session llgo2_session;

typedef struct llgo2_session_opts {
    const char* triple;
    const char* cpu;
    const char* features;
    uint8_t opt_level;        // 0=O0, 1=O1, 2=O2, 3=O3, 4=Os, 5=Oz
    uint8_t function_sections;
} llgo2_session_opts;

typedef struct llgo2_compile_opts {
    uint8_t opt_level;
    uint8_t emit_object;
    uint8_t emit_ir;
    uint8_t emit_bitcode;
    uint8_t debug_info;
    uint8_t float_to_uint32_sat;
    uint8_t goroot_minor; // 0 = default (27); e.g. 22..27 for abi.MapType / KindDirectIface
    int8_t  emit_line_tables; // 0 = default (emit on native object), 1 = force on, -1 = force off
    const char* pgo_profile; // optional .profdata path for LLVM IR PGO use
    const char* pgo_gen_dir; // optional directory for LLVM IR PGO instrumentation
    const char* sanitizer;   // optional sanitizer mode: "address" or "thread"
    const char* wpd_blob;    // optional guarded WPD table for -O2/-O3 ("key\tt1\x1ft2\n...")
} llgo2_compile_opts;

typedef struct llgo2_compile_result {
    uint8_t* obj_data;
    size_t   obj_len;
    uint8_t* bc_data;
    size_t   bc_len;
    char*    ir_text;
    size_t   ir_len;
} llgo2_compile_result;

void           llgo2_llvm_init(void);
llgo2_session* llgo2_session_create(const llgo2_session_opts* opts, char** err_out);
int            llgo2_session_has_target_machine(llgo2_session* sess);
void           llgo2_session_destroy(llgo2_session* sess);

// Single CGo crossing per package: decodes Low-MIR wire bytes, builds LLVM IR,
// verifies, runs LLVM 22 C++ PassBuilder, and emits in-memory .o / .bc / .ll.
int llgo2_compile_unit(llgo2_session* sess,
                       const uint8_t* mir_buf, size_t mir_len,
                       const llgo2_compile_opts* opts,
                       llgo2_compile_result* out,
                       char** err_out);

// Compiles a textual LLVM IR (.ll) module (such as translated Plan 9 assembly)
// directly into an object file / bitcode using the same LLVM 22 session.
int llgo2_compile_ll(llgo2_session* sess,
                     const char* ll_text, size_t ll_len,
                     const llgo2_compile_opts* opts,
                     llgo2_compile_result* out,
                     char** err_out);

// Runs in-process LLVM 22 parallel ThinLTO across Go + C/C++ bitcode inputs,
// writing native object files into out_dir (using optional persistent cache_dir).
int llgo2_run_thinlto(const char* triple,
                      const char* cpu,
                      const char* features,
                      uint8_t opt_level,
                      const char* cache_dir,
                      const char* out_dir,
                      const char* const* bc_paths,
                      size_t num_bc,
                      const char* const* wpd_keys,
                      const char* const* wpd_targets,
                      size_t num_wpd,
                      char*** out_obj_paths,
                      size_t* num_out_objs,
                      char** err_out);

void llgo2_result_free(llgo2_compile_result* res);
void llgo2_string_free(char* s);
void llgo2_string_array_free(char** arr, size_t n);

#ifdef __cplusplus
}
#endif

#endif // LLGO2_LLVM_H
