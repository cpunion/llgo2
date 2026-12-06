#include "cshim_internal.h"

#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "llvm/IR/DiagnosticInfo.h"
#include "llvm/IR/DiagnosticPrinter.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Module.h"
#include "llvm/LTO/Config.h"
#include "llvm/LTO/LTO.h"
#include "llvm/Support/Caching.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Threading.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/Triple.h"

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
    conf.OptLevel = (opt_level >= 3) ? 3u : 2u;
    conf.CGOptLevel = (opt_level >= 3) ? llvm::CodeGenOptLevel::Aggressive : llvm::CodeGenOptLevel::Default;
    conf.Options.FunctionSections = true;
    conf.Options.DataSections = true;
    conf.DisableVerify = true;
    conf.KeepSymbolNameCopies = true;
    if (triple && triple[0]) {
        conf.OverrideTriple = triple;
    }

    // Harmonize target-cpu / target-features between Go-emitted bitcode and
    // Clang-emitted C/C++ bitcode after cross-module importing so LLVM's
    // inliner can inline imported C functions directly into Go callers.
    conf.PostImportModuleHook = [](unsigned, const llvm::Module& CM) -> bool {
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
        return true;
    };

    // M27: Run post-inline LLVM IR Heap-to-Stack promotion, inline TLAB fast-path
    // allocation, and interpreter switch-latch threading after cross-module ThinLTO.
    conf.PreCodeGenModuleHook = [](unsigned, const llvm::Module& CM) -> bool {
        auto& M = const_cast<llvm::Module&>(CM);
        llgo2::run_post_inline_heap_to_stack(M);
        llgo2::run_inline_tlab_alloc(M);
        llgo2::run_interpreter_switch_threading(M);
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

    llvm::lto::ThinBackend backend =
        llvm::lto::createInProcessThinBackend(llvm::heavyweight_hardware_concurrency());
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
