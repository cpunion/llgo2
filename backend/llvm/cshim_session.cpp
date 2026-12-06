#include "cshim_internal.h"

#include <mutex>

#include "llvm/ADT/SmallVector.h"
#include "llvm/Bitcode/BitcodeWriterPass.h"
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
    if (sess->tm) {
        mod.setDataLayout(sess->tm->createDataLayout());
    } else if (!sess->fallback_datalayout.empty()) {
        mod.setDataLayout(sess->fallback_datalayout);
    }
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

    if (sess->tm) {
        llvm::StringRef cpu = sess->tm->getTargetCPU();
        llvm::StringRef feats = sess->tm->getTargetFeatureString();
        if (!cpu.empty() || !feats.empty()) {
            for (llvm::Function& F : mod) {
                if (F.isDeclaration()) continue;
                if (!cpu.empty() && !F.hasFnAttribute("target-cpu")) {
                    F.addFnAttr("target-cpu", cpu);
                }
                if (!feats.empty() && !F.hasFnAttribute("target-features")) {
                    F.addFnAttr("target-features", feats);
                }
            }
        }
    }

    if (opts->opt_level > 0 || opts->emit_bitcode) {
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

        if (opts->opt_level > 0) {
            llvm::OptimizationLevel level = llvm::OptimizationLevel::O2;
            switch (opts->opt_level) {
                case 1: level = llvm::OptimizationLevel::O1; break;
                case 2: level = llvm::OptimizationLevel::O2; break;
                case 3: level = llvm::OptimizationLevel::O3; break;
                case 4: level = llvm::OptimizationLevel::Os; break;
                case 5: level = llvm::OptimizationLevel::Oz; break;
            }
            if (opts->emit_bitcode && !opts->emit_object) {
                auto MPM = PB.buildThinLTOPreLinkDefaultPipeline(level);
                MPM.run(mod, MAM);
            } else {
                auto MPM = PB.buildPerModuleDefaultPipeline(level);
                MPM.run(mod, MAM);
            }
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
            llvm::ModulePassManager bcPM;
            bcPM.addPass(llvm::BitcodeWriterPass(
                bcOS, /*ShouldPreserveUseListOrder=*/false,
                /*EmitSummaryIndex=*/true, /*EmitModuleHash=*/true));
            bcPM.run(mod, MAM);
            out->bc_len = bcBuf.size();
            out->bc_data = static_cast<uint8_t*>(std::malloc(bcBuf.size()));
            if (out->bc_data && !bcBuf.empty()) {
                std::memcpy(out->bc_data, bcBuf.data(), bcBuf.size());
            }
        }
    } else if (opts->emit_ir) {
        std::string ir;
        llvm::raw_string_ostream os(ir);
        mod.print(os, nullptr);
        os.flush();
        out->ir_text = dup_string(ir);
        out->ir_len = ir.size();
    }

    if (opts->emit_object) {
        if (!sess->tm) {
            set_err(err_out, "LLVM IR-only session cannot emit object directly for " + triple_str + " (requires external toolchain IR handoff)");
            llgo2_result_free(out);
            return -1;
        }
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
    std::string tripleStr(opts->triple);
    llvm::Triple triple(tripleStr);
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, err);
    if (!target) {
        // Layer-2 external LLVM 22 IR-handoff mode for out-of-tree embedded targets
        // (e.g., Espressif Xtensa ESP32/ESP32-S3 when host LLVM 22 lacks Xtensa).
        if (tripleStr.rfind("xtensa", 0) == 0) {
            auto* sess = new llgo2_session();
            sess->triple = tripleStr;
            sess->fallback_datalayout = "e-m:e-p:32:32-v1:8:8-i64:64-i128:128-n32";
            sess->default_opt = opts->opt_level;
            return sess;
        }
        llgo2::set_err(err_out, "llvm target lookup failed for " + tripleStr + ": " + err);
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

int llgo2_session_has_target_machine(llgo2_session* sess) {
    return (sess && sess->tm != nullptr) ? 1 : 0;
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
