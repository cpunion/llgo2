#include "cshim_internal.h"

#include <mutex>

#include "llvm/ADT/SmallVector.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"

llgo2_session::~llgo2_session() = default;

namespace llgo2 {

char* dup_string(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (p) {
        std::memcpy(p, s.data(), s.size());
        p[s.size()] = '\0';
    }
    return p;
}

void set_err(char** err_out, const std::string& msg) {
    if (err_out) *err_out = dup_string(msg);
}


void session_set_module_layout(llgo2_session* sess, llvm::Module& mod, const std::string& triple_str) {
    mod.setTargetTriple(llvm::Triple(triple_str));
    mod.setDataLayout(sess->tm->createDataLayout());
}

int optimize_and_emit(llgo2_session* sess,
                      llvm::Module& mod,
                      const std::string& triple_str,
                      const llgo2_compile_opts* opts,
                      llgo2_compile_result* out,
                      bool dump_ir_on_verify_err,
                      char** err_out) {
    if (opts->emit_ir || opts->emit_bitcode || std::getenv("LLGO2_VERIFY_IR") != nullptr) {
        std::string verifyErr;
        llvm::raw_string_ostream verifyOS(verifyErr);
        if (llvm::verifyModule(mod, &verifyOS)) {
            verifyOS.flush();
            if (dump_ir_on_verify_err) {
                std::string irDump;
                llvm::raw_string_ostream irOS(irDump);
                mod.print(irOS, nullptr);
                set_err(err_out, "LLVM IR verification failed: " + verifyErr + "\n" + irDump);
            } else {
                set_err(err_out, "LLVM IR verification failed: " + verifyErr);
            }
            return -1;
        }
    }

    if (opts->opt_level > 0) {
        llvm::LoopAnalysisManager LAM;
        llvm::FunctionAnalysisManager FAM;
        llvm::CGSCCAnalysisManager CGAM;
        llvm::ModuleAnalysisManager MAM;

        llvm::PassBuilder PB(sess->tm.get());
        PB.registerModuleAnalyses(MAM);
        PB.registerCGSCCAnalyses(CGAM);
        PB.registerFunctionAnalyses(FAM);
        PB.registerLoopAnalyses(LAM);
        PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

        llvm::OptimizationLevel level = llvm::OptimizationLevel::O2;
        switch (opts->opt_level) {
            case 1: level = llvm::OptimizationLevel::O1; break;
            case 2: level = llvm::OptimizationLevel::O2; break;
            case 3: level = llvm::OptimizationLevel::O3; break;
            case 4: level = llvm::OptimizationLevel::Os; break;
            case 5: level = llvm::OptimizationLevel::Oz; break;
        }
        auto MPM = PB.buildPerModuleDefaultPipeline(level);
        MPM.run(mod, MAM);
    }

    if (opts->emit_ir) {
        std::string ir;
        llvm::raw_string_ostream os(ir);
        mod.print(os, nullptr);
        os.flush();
        out->ir_text = dup_string(ir);
        out->ir_len = ir.size();
    }

    if (opts->emit_bitcode) {
        llvm::SmallVector<char, 0> bcBuf;
        llvm::raw_svector_ostream bcOS(bcBuf);
        llvm::WriteBitcodeToFile(mod, bcOS);
        out->bc_len = bcBuf.size();
        out->bc_data = static_cast<uint8_t*>(std::malloc(bcBuf.size()));
        if (out->bc_data && !bcBuf.empty()) {
            std::memcpy(out->bc_data, bcBuf.data(), bcBuf.size());
        }
    }

    if (opts->emit_object) {
        llvm::SmallVector<char, 0> objBuf;
        llvm::raw_svector_ostream objOS(objBuf);
        llvm::legacy::PassManager codegenPM;
        if (sess->tm->addPassesToEmitFile(codegenPM, objOS, nullptr, llvm::CodeGenFileType::ObjectFile)) {
            set_err(err_out, "LLVM TargetMachine cannot emit object file for " + triple_str);
            llgo2_result_free(out);
            return -1;
        }
        codegenPM.run(mod);
        out->obj_len = objBuf.size();
        out->obj_data = static_cast<uint8_t*>(std::malloc(objBuf.size()));
        if (out->obj_data && !objBuf.empty()) {
            std::memcpy(out->obj_data, objBuf.data(), objBuf.size());
        }
    }

    return 0;
}

} // namespace llgo2

static std::once_flag g_llvm_init_once;

extern "C" {

void llgo2_llvm_init(void) {
    std::call_once(g_llvm_init_once, []() {
        llvm::InitializeAllTargetInfos();
        llvm::InitializeAllTargets();
        llvm::InitializeAllTargetMCs();
        llvm::InitializeAllAsmParsers();
        llvm::InitializeAllAsmPrinters();
    });
}

llgo2_session* llgo2_session_create(const llgo2_session_opts* opts, char** err_out) {
    llgo2_llvm_init();
    if (!opts || !opts->triple || !opts->triple[0]) {
        llgo2::set_err(err_out, "llvm session: triple is required");
        return nullptr;
    }
    std::string err;
    llvm::Triple triple(opts->triple);
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, err);
    if (!target) {
        llgo2::set_err(err_out, "llvm target lookup failed for " + std::string(opts->triple) + ": " + err);
        return nullptr;
    }
    llvm::TargetOptions topts;
    topts.FunctionSections = opts->function_sections != 0;
    topts.DataSections = opts->function_sections != 0;

    auto optLevel = llvm::CodeGenOptLevel::None;
    switch (opts->opt_level) {
        case 0: optLevel = llvm::CodeGenOptLevel::None; break;
        case 1: optLevel = llvm::CodeGenOptLevel::Less; break;
        case 3: optLevel = llvm::CodeGenOptLevel::Aggressive; break;
        default: optLevel = llvm::CodeGenOptLevel::Default; break;
    }

    std::string cpu = (opts->cpu && opts->cpu[0]) ? opts->cpu
                      : ((triple.isOSDarwin() && triple.isAArch64()) ? "apple-m1" : "generic");
    std::string features = (opts->features && opts->features[0]) ? opts->features : "";

    auto* tm = target->createTargetMachine(
        triple, cpu, features, topts, llvm::Reloc::PIC_, std::nullopt, optLevel);
    if (!tm) {
        llgo2::set_err(err_out, "llvm: failed to create TargetMachine for " + std::string(opts->triple));
        return nullptr;
    }

    auto* sess = new llgo2_session();
    sess->tm.reset(tm);
    sess->triple = opts->triple;
    sess->default_opt = opts->opt_level;
    return sess;
}

void llgo2_session_destroy(llgo2_session* sess) {
    delete sess;
}

void llgo2_result_free(llgo2_compile_result* res) {
    if (!res) return;
    std::free(res->obj_data);
    std::free(res->bc_data);
    std::free(res->ir_text);
    std::memset(res, 0, sizeof(*res));
}

void llgo2_string_free(char* s) {
    std::free(s);
}

} // extern "C"
