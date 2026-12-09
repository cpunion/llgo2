#include "cshim_internal.h"

#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "llvm/IR/DiagnosticInfo.h"
#include "llvm/IR/DiagnosticPrinter.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Module.h"
#include "llvm/LTO/Config.h"
#include "llvm/LTO/LTO.h"
#include "llvm/Support/Caching.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

namespace {

// M28: Guarded Whole-Program Devirtualization (WPD) for ThinLTO.
// Rewrites indirect interface calls tagged with `!llgo2.iface` whose closed-world
// reachable implementations have 1 (monomorphic) or 2 (bimorphic) targets into
// a 1-instruction guarded direct call (`if fnPtr == @target { call @target } else { indirect }`).
// 100% sound even with reflection/dynamic itabs because the fallback preserves exact indirect dispatch.
void run_guarded_wpd(llvm::Module& M,
                     const std::unordered_map<std::string, std::vector<std::string>>& wpdMap) {
    if (wpdMap.empty()) return;
    unsigned mdKind = M.getContext().getMDKindID("llgo2.iface");
    llvm::MDBuilder mdb(M.getContext());
    llvm::MDNode* monoWeights = mdb.createBranchWeights(2000, 1);
    llvm::MDNode* biWeights = mdb.createBranchWeights(2000, 1000);

    for (llvm::Function& F : M) {
        if (F.isDeclaration() || F.empty() || F.hasOptNone() || F.callsFunctionThatReturnsTwice()) {
            continue;
        }
        llvm::SmallVector<llvm::CallBase*, 8> sites;
        for (llvm::BasicBlock& BB : F) {
            for (llvm::Instruction& I : BB) {
                auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                if (!CB || CB->getCalledFunction() != nullptr) continue;
                if (llvm::isa<llvm::InlineAsm>(CB->getCalledOperand())) continue;
                if (auto* CI = llvm::dyn_cast<llvm::CallInst>(CB); CI && CI->isMustTailCall()) continue;
                if (CB->getMetadata(mdKind) != nullptr) {
                    sites.push_back(CB);
                }
            }
        }
        for (llvm::CallBase* CB : sites) {
            llvm::MDNode* md = CB->getMetadata(mdKind);
            if (!md || md->getNumOperands() < 1) continue;
            auto* mds = llvm::dyn_cast<llvm::MDString>(md->getOperand(0));
            if (!mds) continue;
            auto it = wpdMap.find(mds->getString().str());
            if (it == wpdMap.end() || it->second.empty() || it->second.size() > 2) continue;

            llvm::FunctionType* fty = CB->getFunctionType();
            llvm::SmallVector<llvm::Function*, 2> targets;
            bool okTargets = true;
            for (const std::string& sym : it->second) {
                llvm::Function* fn = M.getFunction(sym);
                if (fn != nullptr) {
                    if (fn->getFunctionType() != fty || fn->isVarArg() ||
                        fn->getCallingConv() != CB->getCallingConv()) {
                        okTargets = false;
                        break;
                    }
                } else {
                    fn = llvm::Function::Create(fty, llvm::GlobalValue::ExternalLinkage, sym, &M);
                    fn->setCallingConv(CB->getCallingConv());
                }
                targets.push_back(fn);
            }
            if (!okTargets || targets.empty()) continue;

            // Clear metadata so the fallback call is never revisited.
            CB->setMetadata(mdKind, nullptr);

            llvm::Value* fnPtr = CB->getCalledOperand();
            llvm::SmallVector<llvm::Value*, 8> callArgs(CB->args());
            llvm::DebugLoc dl = CB->getDebugLoc();
            llvm::AttributeList callAttrs = CB->getAttributes();
            bool hasRet = !CB->getType()->isVoidTy();

            if (auto* CI = llvm::dyn_cast<llvm::CallInst>(CB)) {
                llvm::BasicBlock* origBB = CI->getParent();
                llvm::BasicBlock* joinBB = origBB->splitBasicBlock(CI, "wpd.join");
                origBB->getTerminator()->eraseFromParent();

                auto* indBB = llvm::BasicBlock::Create(M.getContext(), "wpd.ind", &F, joinBB);
                CI->moveBefore(indBB->end());
                {
                    llvm::IRBuilder<> ib(indBB);
                    if (F.getSubprogram()) ib.SetCurrentDebugLocation(dl);
                    ib.CreateBr(joinBB);
                }

                llvm::SmallVector<std::pair<llvm::Value*, llvm::BasicBlock*>, 3> incoming;
                incoming.push_back({CI, indBB});

                llvm::BasicBlock* curTestBB = origBB;
                for (size_t ti = 0; ti < targets.size(); ti++) {
                    auto* directBB = llvm::BasicBlock::Create(M.getContext(), "wpd.dir", &F, indBB);
                    llvm::BasicBlock* nextFalseBB = (ti + 1 < targets.size())
                        ? llvm::BasicBlock::Create(M.getContext(), "wpd.chk", &F, indBB)
                        : indBB;
                    {
                        llvm::IRBuilder<> tb(curTestBB);
                        if (F.getSubprogram()) tb.SetCurrentDebugLocation(dl);
                        llvm::Value* eq = tb.CreateICmpEQ(fnPtr, targets[ti]);
                        auto* br = tb.CreateCondBr(eq, directBB, nextFalseBB);
                        br->setMetadata(llvm::LLVMContext::MD_prof,
                                        (ti == 0 && targets.size() == 2) ? biWeights : monoWeights);
                    }
                    {
                        llvm::IRBuilder<> db(directBB);
                        if (F.getSubprogram()) db.SetCurrentDebugLocation(dl);
                        llvm::CallInst* dci = db.CreateCall(fty, targets[ti], callArgs);
                        dci->setCallingConv(CI->getCallingConv());
                        dci->setAttributes(callAttrs);
                        db.CreateBr(joinBB);
                        incoming.push_back({dci, directBB});
                    }
                    curTestBB = nextFalseBB;
                }

                if (hasRet) {
                    auto* phi = llvm::PHINode::Create(
                        CI->getType(), static_cast<unsigned>(incoming.size()), "wpd.res", joinBB->begin());
                    if (F.getSubprogram()) phi->setDebugLoc(dl);
                    CI->replaceAllUsesWith(phi);
                    for (const auto& inc : incoming) {
                        phi->addIncoming(inc.first, inc.second);
                    }
                }
            } else if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                llvm::BasicBlock* origBB = II->getParent();
                llvm::BasicBlock* normBB = II->getNormalDest();
                llvm::BasicBlock* unwdBB = II->getUnwindDest();
                auto* joinBB = llvm::BasicBlock::Create(M.getContext(), "wpd.join", &F, normBB);
                auto* indBB = llvm::BasicBlock::Create(M.getContext(), "wpd.ind", &F, joinBB);

                // Redirect normBB PHIs from origBB -> joinBB.
                for (llvm::PHINode& PN : normBB->phis()) {
                    PN.replaceIncomingBlockWith(origBB, joinBB);
                }
                // Snapshot unwindDest PHI incoming values for origBB before rewriting.
                llvm::SmallVector<std::pair<llvm::PHINode*, llvm::Value*>, 4> unwdPhis;
                for (llvm::PHINode& PN : unwdBB->phis()) {
                    unwdPhis.push_back({&PN, PN.getIncomingValueForBlock(origBB)});
                }

                II->moveBefore(indBB->end());
                II->setNormalDest(joinBB);
                for (auto& up : unwdPhis) {
                    up.first->replaceIncomingBlockWith(origBB, indBB);
                }

                llvm::SmallVector<std::pair<llvm::Value*, llvm::BasicBlock*>, 3> incoming;
                incoming.push_back({II, indBB});

                llvm::BasicBlock* curTestBB = origBB;
                for (size_t ti = 0; ti < targets.size(); ti++) {
                    auto* directBB = llvm::BasicBlock::Create(M.getContext(), "wpd.dir", &F, indBB);
                    llvm::BasicBlock* nextFalseBB = (ti + 1 < targets.size())
                        ? llvm::BasicBlock::Create(M.getContext(), "wpd.chk", &F, indBB)
                        : indBB;
                    {
                        llvm::IRBuilder<> tb(curTestBB);
                        if (F.getSubprogram()) tb.SetCurrentDebugLocation(dl);
                        llvm::Value* eq = tb.CreateICmpEQ(fnPtr, targets[ti]);
                        auto* br = tb.CreateCondBr(eq, directBB, nextFalseBB);
                        br->setMetadata(llvm::LLVMContext::MD_prof,
                                        (ti == 0 && targets.size() == 2) ? biWeights : monoWeights);
                    }
                    {
                        llvm::IRBuilder<> db(directBB);
                        if (F.getSubprogram()) db.SetCurrentDebugLocation(dl);
                        llvm::InvokeInst* dii = db.CreateInvoke(fty, targets[ti], joinBB, unwdBB, callArgs);
                        dii->setCallingConv(II->getCallingConv());
                        dii->setAttributes(callAttrs);
                        incoming.push_back({dii, directBB});
                        for (auto& up : unwdPhis) {
                            up.first->addIncoming(up.second, directBB);
                        }
                    }
                    curTestBB = nextFalseBB;
                }

                {
                    llvm::IRBuilder<> jb(joinBB);
                    if (F.getSubprogram()) jb.SetCurrentDebugLocation(dl);
                    if (hasRet) {
                        auto* phi = jb.CreatePHI(II->getType(), static_cast<unsigned>(incoming.size()), "wpd.res");
                        II->replaceAllUsesWith(phi);
                        for (const auto& inc : incoming) {
                            phi->addIncoming(inc.first, inc.second);
                        }
                    }
                    jb.CreateBr(normBB);
                }
            }
        }
    }
}

} // namespace

extern "C" {

void llgo2_string_array_free(char** arr, size_t n) {
    if (!arr) return;
    for (size_t i = 0; i < n; i++) {
        std::free(arr[i]);
    }
    std::free(arr);
}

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
                      char** err_out) {
    if (!out_dir || !bc_paths || num_bc == 0 || !out_obj_paths || !num_out_objs) {
        llgo2::set_err(err_out, "llgo2_run_thinlto: invalid arguments");
        return -1;
    }
    *out_obj_paths = nullptr;
    *num_out_objs = 0;

    llgo2_llvm_init();

    // 1. Load all bitcode inputs into MemoryBuffers (must outlive lto.run()).
    struct LoadedBC {
        std::unique_ptr<llvm::MemoryBuffer> buf;
        std::unique_ptr<llvm::lto::InputFile> input;
    };
    std::vector<LoadedBC> loaded;
    loaded.reserve(num_bc);

    for (size_t i = 0; i < num_bc; i++) {
        if (!bc_paths[i]) continue;
        auto mbOrErr = llvm::MemoryBuffer::getFile(bc_paths[i]);
        if (!mbOrErr) {
            llgo2::set_err(err_out, std::string("thinlto: read ") + bc_paths[i] + ": " + mbOrErr.getError().message());
            return -1;
        }
        auto inOrErr = llvm::lto::InputFile::create((*mbOrErr)->getMemBufferRef());
        if (!inOrErr) {
            llgo2::set_err(err_out, std::string("thinlto: parse ") + bc_paths[i] + ": " + llvm::toString(inOrErr.takeError()));
            return -1;
        }
        loaded.push_back(LoadedBC{std::move(*mbOrErr), std::move(*inOrErr)});
    }
    if (loaded.empty()) {
        return 0;
    }

    // 2. Resolve prevailing symbol definitions across all Go + C bitcode modules.
    // Strong definitions beat weak/common definitions.
    struct BestSym {
        size_t file_idx = 0;
        size_t sym_idx = 0;
        bool is_strong = false;
    };
    std::unordered_map<std::string, BestSym> prevailing;
    prevailing.reserve(loaded.size() * 64);

    for (size_t fi = 0; fi < loaded.size(); fi++) {
        size_t si = 0;
        for (const auto& sym : loaded[fi].input->symbols()) {
            if (!sym.isUndefined()) {
                std::string name = sym.getName().str();
                bool strong = !sym.isWeak() && !sym.isCommon();
                auto it = prevailing.find(name);
                if (it == prevailing.end()) {
                    prevailing.emplace(std::move(name), BestSym{fi, si, strong});
                } else if (strong && !it->second.is_strong) {
                    it->second = BestSym{fi, si, true};
                }
            }
            si++;
        }
    }

    // Filter WPD map to targets that are prevailing defined symbols in this link unit.
    std::unordered_map<std::string, std::vector<std::string>> wpdMap;
    if (wpd_keys && wpd_targets && num_wpd > 0) {
        wpdMap.reserve(num_wpd);
        for (size_t wi = 0; wi < num_wpd; wi++) {
            if (!wpd_keys[wi] || !wpd_targets[wi]) continue;
            std::string raw(wpd_targets[wi]);
            std::vector<std::string> tgts;
            size_t pos = 0;
            bool allDefined = true;
            while (pos <= raw.size()) {
                size_t sep = raw.find('\x1f', pos);
                std::string sym = (sep == std::string::npos) ? raw.substr(pos) : raw.substr(pos, sep - pos);
                if (!sym.empty()) {
                    // Mach-O symbol names in InputFile may carry a leading '_' prefix.
                    if (prevailing.count(sym) == 0 && prevailing.count("_" + sym) == 0) {
                        allDefined = false;
                        break;
                    }
                    tgts.push_back(std::move(sym));
                }
                if (sep == std::string::npos) break;
                pos = sep + 1;
            }
            if (allDefined && !tgts.empty() && tgts.size() <= 2) {
                wpdMap.emplace(std::string(wpd_keys[wi]), std::move(tgts));
            }
        }
    }

    // 3. Configure LLVM 22 in-process parallel ThinLTO.
    llvm::lto::Config conf;
    llvm::Triple targetTriple((triple && triple[0]) ? std::string(triple) : std::string());
    if (cpu && cpu[0]) {
        conf.CPU = std::string(cpu);
    } else if (targetTriple.isOSDarwin() && targetTriple.isAArch64()) {
        conf.CPU = "apple-m1";
    }
    if (features && features[0]) {
        std::string fstr(features);
        size_t pos = 0;
        while (pos < fstr.size()) {
            size_t comma = fstr.find(',', pos);
            if (comma == std::string::npos) comma = fstr.size();
            if (comma > pos) conf.MAttrs.push_back(fstr.substr(pos, comma - pos));
            pos = comma + 1;
        }
    }
    conf.RelocModel = llvm::Reloc::PIC_;
    conf.OptLevel = (opt_level == 3) ? 3u : 2u;
    conf.CGOptLevel = (opt_level == 3) ? llvm::CodeGenOptLevel::Aggressive : llvm::CodeGenOptLevel::Default;
    conf.Options.FunctionSections = true;
    conf.Options.DataSections = true;
    if (targetTriple.isOSBinFormatELF()) {
        conf.Options.UseInitArray = true;
    }
    conf.DisableVerify = true;
    conf.KeepSymbolNameCopies = true;
    if (triple && triple[0]) {
        conf.OverrideTriple = triple;
    }

    // Harmonize target-cpu / target-features between Go-emitted bitcode and
    // Clang-emitted C/C++ bitcode after cross-module importing so LLVM's
    // inliner can inline imported C functions directly into Go callers.
    conf.PostImportModuleHook = [&wpdMap](unsigned, const llvm::Module& CM) -> bool {
        auto& M = const_cast<llvm::Module&>(CM);
        std::string commonCPU;
        std::string commonFeats;
        for (const llvm::Function& F : M) {
            if (F.isDeclaration()) continue;
            if (F.hasFnAttribute("target-features")) {
                commonFeats = F.getFnAttribute("target-features").getValueAsString().str();
                if (F.hasFnAttribute("target-cpu")) {
                    commonCPU = F.getFnAttribute("target-cpu").getValueAsString().str();
                }
                break;
            }
        }
        if (!commonFeats.empty()) {
            for (llvm::Function& F : M) {
                if (F.isDeclaration()) continue;
                if (!F.hasFnAttribute("target-features")) {
                    if (!commonCPU.empty()) {
                        F.addFnAttr("target-cpu", commonCPU);
                    }
                    F.addFnAttr("target-features", commonFeats);
                }
            }
        }
        run_guarded_wpd(M, wpdMap);
        llgo2::run_cold_branch_hinting(M);
        return true;
    };

    // M27/M28: Run post-inline LLVM IR Heap-to-Stack + stack WB elision, inline TLAB
    // fast-path allocation (expanded at -O3 with straight-line TLS reuse), and
    // interpreter switch-latch threading after cross-module ThinLTO.
    bool aggTlab = (opt_level == 3);
    bool optSize = (opt_level == 4 || opt_level == 5);
    conf.PreCodeGenModuleHook = [aggTlab, optSize](unsigned, const llvm::Module& CM) -> bool {
        auto& M = const_cast<llvm::Module&>(CM);
        llgo2::run_post_inline_heap_to_stack(M);
        if (!optSize) {
            llgo2::run_inline_tlab_alloc(M, aggTlab);
            llgo2::run_interpreter_switch_threading(M);
        }
        llgo2::run_late_lower_gc_frame(M);
        return true;
    };

    std::mutex diagMu;
    std::string diagErr;
    conf.DiagHandler = [&](const llvm::DiagnosticInfo& di) {
        if (di.getSeverity() == llvm::DS_Error) {
            std::string msg;
            llvm::raw_string_ostream os(msg);
            llvm::DiagnosticPrinterRawOStream dp(os);
            di.print(dp);
            os.flush();
            std::lock_guard<std::mutex> lk(diagMu);
            if (!diagErr.empty()) diagErr += "\n";
            diagErr += msg;
        }
    };

    unsigned ltoThreads = llvm::heavyweight_hardware_concurrency().compute_thread_count();
    if (ltoThreads > 8u) ltoThreads = 8u;
    if (const char* envT = std::getenv("LLGO2_LTO_THREADS"); envT && envT[0]) {
        int v = std::atoi(envT);
        if (v >= 1 && v <= 32) ltoThreads = static_cast<unsigned>(v);
    }
    llvm::lto::ThinBackend backend =
        llvm::lto::createInProcessThinBackend(llvm::hardware_concurrency(ltoThreads));
    llvm::lto::LTO lto(std::move(conf), std::move(backend));

    for (size_t fi = 0; fi < loaded.size(); fi++) {
        auto syms = loaded[fi].input->symbols();
        std::vector<llvm::lto::SymbolResolution> res;
        res.reserve(syms.size());
        size_t si = 0;
        for (const auto& sym : syms) {
            llvm::lto::SymbolResolution r;
            if (!sym.isUndefined()) {
                auto it = prevailing.find(sym.getName().str());
                if (it != prevailing.end() && it->second.file_idx == fi && it->second.sym_idx == si) {
                    r.Prevailing = 1;
                    r.FinalDefinitionInLinkageUnit = 1;
                    // Keep visible to native archive/runtime linker while still enabling
                    // full cross-module ThinLTO importing & inlining across Go + C bitcode!
                    r.VisibleToRegularObj = 1;
                }
            }
            res.push_back(r);
            si++;
        }
        if (llvm::Error err = lto.add(std::move(loaded[fi].input), res)) {
            llgo2::set_err(err_out, std::string("thinlto: add module failed: ") + llvm::toString(std::move(err)));
            return -1;
        }
    }

    unsigned maxTasks = lto.getMaxTasks();
    std::vector<std::string> taskPaths(maxTasks);
    std::mutex outMu;

    auto writeObjFile = [&](unsigned task, llvm::StringRef bytes) -> std::string {
        if (bytes.empty()) return "";
        std::string p = std::string(out_dir) + "/lto_" + std::to_string(task) + ".o";
        std::error_code ec;
        llvm::raw_fd_ostream os(p, ec, llvm::sys::fs::OF_None);
        if (ec) return "";
        os.write(bytes.data(), bytes.size());
        os.flush();
        return p;
    };

    struct VecHolder {
        llvm::SmallVector<char, 0> buf;
    };

    struct VectorStream : private VecHolder, public llvm::CachedFileStream {
        unsigned task;
        std::string outPath;
        std::vector<std::string>& taskPaths;
        std::mutex& outMu;

        VectorStream(unsigned t, std::string p, std::vector<std::string>& tp, std::mutex& mu)
            : VecHolder(),
              llvm::CachedFileStream(std::make_unique<llvm::raw_svector_ostream>(this->buf), p),
              task(t), outPath(std::move(p)), taskPaths(tp), outMu(mu) {}

        llvm::Error commit() override {
            if (auto err = llvm::CachedFileStream::commit()) return err;
            if (!this->buf.empty()) {
                std::error_code ec;
                llvm::raw_fd_ostream os(outPath, ec, llvm::sys::fs::OF_None);
                if (ec) {
                    return llvm::createStringError(ec, "thinlto: write %s failed", outPath.c_str());
                }
                os.write(this->buf.data(), this->buf.size());
                os.flush();
                std::lock_guard<std::mutex> lk(outMu);
                if (task < taskPaths.size()) taskPaths[task] = outPath;
            }
            return llvm::Error::success();
        }
    };

    llvm::AddStreamFn addStream = [&](unsigned task, const llvm::Twine&) -> llvm::Expected<std::unique_ptr<llvm::CachedFileStream>> {
        std::string p = std::string(out_dir) + "/lto_" + std::to_string(task) + ".o";
        return std::make_unique<VectorStream>(task, std::move(p), taskPaths, outMu);
    };

    llvm::FileCache fileCache;
    if (cache_dir && cache_dir[0]) {
        auto cacheOrErr = llvm::localCache(
            "llgo2-thinlto", "lto", cache_dir,
            [&](unsigned task, const llvm::Twine&, std::unique_ptr<llvm::MemoryBuffer> mb) {
                if (!mb || mb->getBufferSize() == 0) return;
                std::string p = writeObjFile(task, mb->getBuffer());
                if (!p.empty()) {
                    std::lock_guard<std::mutex> lk(outMu);
                    if (task < taskPaths.size()) taskPaths[task] = std::move(p);
                }
            });
        if (cacheOrErr) {
            fileCache = std::move(*cacheOrErr);
        } else {
            llvm::consumeError(cacheOrErr.takeError());
        }
    }

    if (llvm::Error err = lto.run(addStream, fileCache)) {
        std::string msg = "thinlto: run failed: " + llvm::toString(std::move(err));
        if (!diagErr.empty()) msg += "\n" + diagErr;
        llgo2::set_err(err_out, msg);
        return -1;
    }
    if (!diagErr.empty()) {
        llgo2::set_err(err_out, "thinlto: " + diagErr);
        return -1;
    }

    std::vector<std::string> nonEmpty;
    nonEmpty.reserve(taskPaths.size());
    for (const auto& p : taskPaths) {
        if (!p.empty()) nonEmpty.push_back(p);
    }
    char** resArr = nullptr;
    if (!nonEmpty.empty()) {
        resArr = static_cast<char**>(std::malloc(nonEmpty.size() * sizeof(char*)));
        if (!resArr) {
            llgo2::set_err(err_out, "thinlto: out of memory");
            return -1;
        }
        for (size_t i = 0; i < nonEmpty.size(); i++) {
            resArr[i] = llgo2::dup_string(nonEmpty[i]);
        }
    }
    *out_obj_paths = resArr;
    *num_out_objs = nonEmpty.size();
    return 0;
}

} // extern "C"
