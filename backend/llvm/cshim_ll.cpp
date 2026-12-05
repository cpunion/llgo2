#include "cshim_internal.h"

#include "llvm/AsmParser/Parser.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"

extern "C" {

int llgo2_compile_ll(llgo2_session* sess,
                     const char* ll_text, size_t ll_len,
                     const llgo2_compile_opts* opts,
                     llgo2_compile_result* out,
                     char** err_out) {
    if (!sess || !ll_text || !opts || !out) {
        llgo2::set_err(err_out, "llgo2_compile_ll: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    llvm::SMDiagnostic smErr;
    auto mod = llvm::parseAssemblyString(llvm::StringRef(ll_text, ll_len), smErr, sess->ctx);
    if (!mod) {
        std::string msg;
        llvm::raw_string_ostream os(msg);
        smErr.print("plan9asm.ll", os);
        os.flush();
        llgo2::set_err(err_out, "llgo2_compile_ll parse failed: " + msg);
        return -1;
    }
    llgo2::session_set_module_layout(sess, *mod, sess->triple);
    for (auto& fn : *mod) {
        if (!fn.isDeclaration()) {
            fn.addFnAttr("frame-pointer", "non-leaf");
        }
    }
    return llgo2::optimize_and_emit(sess, *mod, sess->triple, opts, out, false, err_out);
}

} // extern "C"
