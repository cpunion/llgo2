#include "cshim_internal.h"

#include <mutex>

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Analysis/CaptureTracking.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Bitcode/BitcodeWriterPass.h"
#include "llvm/IR/Comdat.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ModRef.h"
#include "llvm/Support/PGOOptions.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"
#include "llvm/Transforms/InstCombine/InstCombine.h"
#include "llvm/Transforms/Instrumentation/AddressSanitizer.h"
#include "llvm/Transforms/Instrumentation/ThreadSanitizer.h"
#include "llvm/Transforms/Scalar/DeadStoreElimination.h"
#include "llvm/Transforms/Scalar/EarlyCSE.h"
#include "llvm/Transforms/Scalar/SROA.h"
#include "llvm/Transforms/Scalar/SimplifyCFG.h"
#include "llvm/Transforms/Utils/PromoteMemToReg.h"
#include "llvm/Transforms/Utils/ValueMapper.h"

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

namespace {

struct H2SCaptureTracker : public llvm::CaptureTracker {
    bool Captured = false;
    llvm::SmallPtrSet<llvm::CallBase*, 8> WBCalls;

    void tooManyUses() override { Captured = true; }

    Action captured(const llvm::Use* U, llvm::UseCaptureInfo CI) override {
        auto* User = U->getUser();
        if (llvm::isa<llvm::ReturnInst>(User) || llvm::isa<llvm::PtrToIntInst>(User)) {
            Captured = true;
            return Stop;
        }
        if (auto* CB = llvm::dyn_cast<llvm::CallBase>(User)) {
            if (auto* Callee = CB->getCalledFunction()) {
                llvm::StringRef Name = Callee->getName();
                if (((Name == "__llgo2_gc_wb_ptr" || Name == "__llgo2_gc_wb_range") && U->getOperandNo() == 0) ||
                    (Name == "__llgo2_gc_wb_ptr_tls" && U->getOperandNo() == 1)) {
                    WBCalls.insert(const_cast<llvm::CallBase*>(CB));
                    return ContinueIgnoringReturn;
                }
            }
        }
        if (llvm::capturesAnyProvenance(CI.UseCC)) {
            Captured = true;
            return Stop;
        }
        if (llvm::capturesAnything(CI.ResultCC)) {
            return Continue;
        }
        return ContinueIgnoringReturn;
    }
};

} // namespace

// M28: Attach static cold branch weights (`MD_prof {2000, 1}`) to branches leading
// to cold runtime paths (`Attribute::Cold` calls such as panic/slice_grow/yield or
// `unreachable`). This discounts cold blocks in LLVM InlineCost (unlocking inlining
// of error-checked helpers into large interpreter loops) and improves block placement
// and register allocation priority on hot arms.
void run_cold_branch_hinting(llvm::Module& mod) {
    auto& ctx = mod.getContext();
    llvm::MDBuilder MDB(ctx);
    llvm::MDNode* trueLikely = MDB.createBranchWeights(2000, 1);
    llvm::MDNode* falseLikely = MDB.createBranchWeights(1, 2000);

    auto isColdBlock = [](const llvm::BasicBlock* BB) -> bool {
        if (!BB) return false;
        llvm::StringRef bbName = BB->getName();
        if (bbName.starts_with("coro.susp") || bbName.starts_with("coro.save") ||
            bbName.starts_with("coro.alloc") || bbName.starts_with("coro.preempt")) {
            return true;
        }
        const llvm::Instruction* term = BB->getTerminator();
        if (llvm::isa_and_nonnull<llvm::UnreachableInst>(term)) return true;
        unsigned count = 0;
        for (const llvm::Instruction& I : *BB) {
            if (++count > 16) break;
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                if (auto* Callee = CB->getCalledFunction()) {
                    if (Callee->hasFnAttribute(llvm::Attribute::Cold)) {
                        return true;
                    }
                    llvm::StringRef cname = Callee->getName();
                    if (cname == "fmt.Errorf" || cname == "errors.New" ||
                        cname == "__llgo2_coro_init_hdr" ||
                        cname == "__llgo2_coro_set_susp_wb" ||
                        cname == "__llgo2_coro_save_frame") {
                        return true;
                    }
                }
            }
        }
        return false;
    };

    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.empty() || F.hasOptNone()) continue;
        for (llvm::BasicBlock& BB : F) {
            auto* BI = llvm::dyn_cast<llvm::BranchInst>(BB.getTerminator());
            if (!BI || !BI->isConditional() || BI->getMetadata(llvm::LLVMContext::MD_prof) != nullptr) {
                continue;
            }
            bool c0 = isColdBlock(BI->getSuccessor(0));
            bool c1 = isColdBlock(BI->getSuccessor(1));
            if (c0 != c1) {
                BI->setMetadata(llvm::LLVMContext::MD_prof, c0 ? falseLikely : trueLikely);
            }
        }
    }
}

void run_post_inline_heap_to_stack(llvm::Module& mod) {
    if (!is_native_64bit_opt_target(mod.getTargetTriple())) {
        return;
    }

    llvm::SmallVector<llvm::Function*, 32> modifiedFuncs;
    auto& ctx = mod.getContext();
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);
    auto* z8 = llvm::ConstantInt::get(i8Ty, 0);

    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.empty() || F.hasOptNone() || F.callsFunctionThatReturnsTwice()) {
            continue;
        }
        llvm::StringRef FName = F.getName();

        // M28: Strip post-inline write barriers targeting stack AllocaInst slots
        // (e.g. inlined struct helpers in runtime.mapaccess2_fast64 writing to local
        // groupReference allocas). Eliminates both useless runtime WB calls AND
        // frees LLVM SROA to scalarize stack structs into registers!
        bool stackWBStripped = false;
        if (!FName.starts_with("__llgo2_")) {
            llvm::SmallVector<llvm::CallBase*, 8> deadStackWBs;
            for (llvm::BasicBlock& BB : F) {
                for (llvm::Instruction& I : BB) {
                    auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (!CB || !CB->use_empty() || CB->arg_size() < 1) continue;
                    auto* Callee = CB->getCalledFunction();
                    if (!Callee) continue;
                    llvm::StringRef CName = Callee->getName();
                    if (CName != "__llgo2_gc_wb_ptr" && CName != "__llgo2_gc_wb_ptr_tls" && CName != "__llgo2_gc_wb_range") continue;
                    unsigned slotArg = (CName == "__llgo2_gc_wb_ptr_tls") ? 1u : 0u;
                    if (CB->arg_size() <= slotArg) continue;
                    llvm::Value* base = CB->getArgOperand(slotArg)->stripInBoundsOffsets();
                    if (llvm::isa<llvm::AllocaInst>(base)) {
                        deadStackWBs.push_back(CB);
                    }
                }
            }
            for (llvm::CallBase* wbCB : deadStackWBs) {
                if (auto* wbII = llvm::dyn_cast<llvm::InvokeInst>(wbCB)) {
                    llvm::BranchInst::Create(wbII->getNormalDest(), wbII->getIterator());
                    wbII->getUnwindDest()->removePredecessor(wbII->getParent());
                }
                wbCB->eraseFromParent();
                stackWBStripped = true;
            }
        }

        if (F.hasFnAttribute("llgo2-coro-resume") || F.hasFnAttribute("llgo2-coro-cold") ||
            FName.contains("$gentry") || FName.contains("$alloc") ||
            FName.starts_with("__llgo2_") || FName.starts_with("runtime.")) {
            if (stackWBStripped) {
                modifiedFuncs.push_back(&F);
            }
            continue;
        }
        const bool isCoroFn = F.hasFnAttribute("llgo2-coro");

        // Quick scan to avoid building DominatorTree/LoopInfo for functions with no alloc calls.
        llvm::SmallVector<llvm::CallBase*, 8> allocs;
        for (llvm::BasicBlock& BB : F) {
            for (llvm::Instruction& I : BB) {
                auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                if (!CB) continue;
                auto* Callee = CB->getCalledFunction();
                if (!Callee) continue;
                llvm::StringRef CName = Callee->getName();
                if (CName != "__llgo2_alloc" && CName != "__llgo2_alloc_gc") continue;
                if (CB->arg_size() < 1) continue;
                auto* SzCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(0));
                if (!SzCI) continue;
                uint64_t sz = SzCI->getZExtValue();
                if (sz == 0 || sz > 1024) continue;
                allocs.push_back(CB);
            }
        }
        if (allocs.empty()) {
            if (stackWBStripped) {
                modifiedFuncs.push_back(&F);
            }
            continue;
        }

        llvm::DominatorTree DT(F);
        llvm::LoopInfo LI(DT);
        uint64_t fnBudgetBytes = 0;
        bool fnModified = false;

        // Multi-pass (up to 2) in case promoting an outer object frees an inner one.
        for (int pass = 0; pass < 2; pass++) {
            bool passChanged = false;
            llvm::SmallVector<llvm::CallBase*, 8> remaining;
            for (llvm::CallBase* CB : allocs) {
                uint64_t sz = llvm::cast<llvm::ConstantInt>(CB->getArgOperand(0))->getZExtValue();
                if (fnBudgetBytes + sz > 4096) {
                    remaining.push_back(CB);
                    continue;
                }
                llvm::Loop* cbLoop = LI.getLoopFor(CB->getParent());
                H2SCaptureTracker tracker;
                llvm::PointerMayBeCaptured(CB, &tracker);
                if (tracker.Captured) {
                    remaining.push_back(CB);
                    continue;
                }
                // Soundness guard: never stack-promote an alloc if any transitive user passes
                // it into a coroutine or coro wrapper (which could suspend while holding a
                // pointer to the stack buffer), or an indirect call inside a coroutine.
                {
                    bool hitsCoroCall = false;
                    llvm::SmallVector<llvm::Value*, 16> cwl;
                    llvm::SmallPtrSet<llvm::Value*, 32> cseen;
                    cwl.push_back(CB);
                    cseen.insert(CB);
                    while (!cwl.empty() && !hitsCoroCall) {
                        llvm::Value* V = cwl.pop_back_val();
                        for (llvm::Use& U : V->uses()) {
                            llvm::User* Usr = U.getUser();
                            if (auto* UCB = llvm::dyn_cast<llvm::CallBase>(Usr)) {
                                llvm::Function* CF = UCB->getCalledFunction();
                                if (!CF) {
                                    if (isCoroFn || F.hasFnAttribute("llgo2-coro-wrapper")) {
                                        hitsCoroCall = true;
                                        break;
                                    }
                                    continue;
                                }
                                if (CF->hasFnAttribute("llgo2-coro") ||
                                    CF->hasFnAttribute("llgo2-coro-resume") ||
                                    CF->hasFnAttribute("llgo2-coro-cold") ||
                                    CF->hasFnAttribute("llgo2-coro-wrapper") ||
                                    mod.getFunction((CF->getName() + "$coro").str()) != nullptr ||
                                    mod.getFunction((CF->getName() + "$resume").str()) != nullptr) {
                                    hitsCoroCall = true;
                                    break;
                                }
                            } else if (llvm::isa<llvm::GetElementPtrInst>(Usr) ||
                                       llvm::isa<llvm::BitCastInst>(Usr) ||
                                       llvm::isa<llvm::AddrSpaceCastInst>(Usr) ||
                                       llvm::isa<llvm::SelectInst>(Usr) ||
                                       llvm::isa<llvm::PHINode>(Usr) ||
                                       llvm::isa<llvm::InsertValueInst>(Usr)) {
                                if (cseen.insert(Usr).second) {
                                    cwl.push_back(Usr);
                                }
                            }
                        }
                    }
                    if (hitsCoroCall) {
                        remaining.push_back(CB);
                        continue;
                    }
                }
                if (cbLoop != nullptr) {
                    // Loop-nested promotion is safe iff every transitive use of CB stays
                    // strictly inside cbLoop within a single iteration (no PHIs, no uses
                    // outside cbLoop, no pointer-identity comparisons against non-null,
                    // and no pointer-returning calls whose result is used).
                    bool loopSafe = true;
                    llvm::SmallVector<llvm::Value*, 16> wl;
                    llvm::SmallPtrSet<llvm::Value*, 32> seen;
                    wl.push_back(CB);
                    seen.insert(CB);
                    while (!wl.empty() && loopSafe) {
                        llvm::Value* V = wl.pop_back_val();
                        for (llvm::Use& U : V->uses()) {
                            auto* UI = llvm::dyn_cast<llvm::Instruction>(U.getUser());
                            if (!UI || !cbLoop->contains(UI->getParent()) || llvm::isa<llvm::PHINode>(UI)) {
                                loopSafe = false;
                                break;
                            }
                            if (llvm::isa<llvm::LoadInst>(UI)) {
                                continue;
                            }
                            if (auto* SI = llvm::dyn_cast<llvm::StoreInst>(UI)) {
                                if (U.getOperandNo() != 1) {
                                    loopSafe = false;
                                    break;
                                }
                                continue;
                            }
                            if (auto* IC = llvm::dyn_cast<llvm::ICmpInst>(UI)) {
                                llvm::Value* other = IC->getOperand(1 - U.getOperandNo());
                                if (!llvm::isa<llvm::ConstantPointerNull>(other)) {
                                    loopSafe = false;
                                    break;
                                }
                                continue;
                            }
                            if (llvm::isa<llvm::GetElementPtrInst>(UI) ||
                                llvm::isa<llvm::BitCastInst>(UI) ||
                                llvm::isa<llvm::AddrSpaceCastInst>(UI) ||
                                llvm::isa<llvm::SelectInst>(UI)) {
                                if (seen.size() >= 64) {
                                    loopSafe = false;
                                    break;
                                }
                                if (seen.insert(UI).second) {
                                    wl.push_back(UI);
                                }
                                continue;
                            }
                            if (auto* CallU = llvm::dyn_cast<llvm::CallBase>(UI)) {
                                // Already verified non-capturing by PointerMayBeCaptured;
                                // disallow used pointer-typed return values conservatively.
                                if (CallU->getType()->isPointerTy() && !CallU->use_empty()) {
                                    loopSafe = false;
                                    break;
                                }
                                continue;
                            }
                            loopSafe = false;
                            break;
                        }
                    }
                    if (!loopSafe) {
                        remaining.push_back(CB);
                        continue;
                    }
                }

                // Promote CB -> typed entry-block alloca (preserving exact ptr fields for
                // 2B precise GC across SROA!) + zero memset + strip dead WBs!
                llvm::Align align(sz >= 16 ? 16 : 8);
                llvm::IRBuilder<> entryB(&F.getEntryBlock(), F.getEntryBlock().begin());
                uint64_t pd = 0;
                uint64_t bm = 0;
                if (auto* callee = CB->getCalledFunction();
                    callee && callee->getName() == "__llgo2_alloc_gc" && CB->arg_size() >= 3) {
                    if (auto* pdCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(1))) {
                        int64_t v = pdCI->getSExtValue();
                        pd = v > 0 ? static_cast<uint64_t>(v) : 0;
                    } else {
                        pd = sz;
                    }
                    if (auto* bmCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(2))) {
                        bm = bmCI->getZExtValue();
                    } else {
                        bm = ~0ULL;
                    }
                    if (pd > sz) pd = sz;
                }
                llvm::Type* allocTy = llvm::ArrayType::get(i8Ty, sz);
                if (pd > 0 && (pd > 512 || bm != 0ULL)) {
                    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
                    llvm::SmallVector<llvm::Type*, 16> fields;
                    uint64_t off = 0;
                    while (off + 8 <= sz) {
                        uint64_t w = off >> 3;
                        bool isPtr = (off + 8 <= pd) && (w >= 64 || ((bm >> w) & 1ULL) != 0);
                        fields.push_back(isPtr ? static_cast<llvm::Type*>(ptrTy) : static_cast<llvm::Type*>(i64Ty));
                        off += 8;
                    }
                    if (off < sz) {
                        fields.push_back(llvm::ArrayType::get(i8Ty, sz - off));
                    }
                    allocTy = llvm::StructType::get(ctx, fields, /*isPacked=*/true);
                }
                auto* AI = entryB.CreateAlloca(allocTy, nullptr, "h2s.stack");
                AI->setAlignment(align);
                if (pd > 0 && CB->getParent() != &F.getEntryBlock()) {
                    entryB.CreateMemSet(AI, z8, llvm::ConstantInt::get(i64Ty, sz), llvm::MaybeAlign(align));
                }

                llvm::IRBuilder<> atB(CB);
                atB.CreateMemSet(AI, z8, llvm::ConstantInt::get(i64Ty, sz), llvm::MaybeAlign(align));

                // Erase write-barrier calls targeting the newly stack-promoted object.
                for (llvm::CallBase* wbCB : tracker.WBCalls) {
                    if (wbCB->use_empty()) {
                        if (auto* wbII = llvm::dyn_cast<llvm::InvokeInst>(wbCB)) {
                            llvm::BranchInst::Create(wbII->getNormalDest(), wbII->getIterator());
                            wbII->getUnwindDest()->removePredecessor(wbII->getParent());
                        }
                        wbCB->eraseFromParent();
                    }
                }

                if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                    llvm::BranchInst::Create(II->getNormalDest(), II->getIterator());
                    II->getUnwindDest()->removePredecessor(II->getParent());
                }
                CB->replaceAllUsesWith(AI);
                CB->eraseFromParent();

                fnBudgetBytes += sz;
                fnModified = true;
                passChanged = true;
            }
            if (!passChanged || remaining.empty()) break;
            allocs = std::move(remaining);
        }

        if (fnModified) {
            // CRITICAL LLVM IR INVARIANT: a `tail` / `musttail` call is forbidden from
            // accessing any caller `alloca`. Clear `tail` on calls in F after promoting
            // heap allocations to stack allocas so DSE/AliasAnalysis never treat stores
            // to the promoted alloca before a call as dead!
            for (llvm::BasicBlock& BB : F) {
                for (llvm::Instruction& I : BB) {
                    if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                        if (CI->isTailCall() && !CI->isMustTailCall()) {
                            CI->setTailCallKind(llvm::CallInst::TCK_None);
                        }
                    }
                }
            }
            modifiedFuncs.push_back(&F);
        } else if (stackWBStripped) {
            modifiedFuncs.push_back(&F);
        }
    }

    if (modifiedFuncs.empty()) return;

    // Run targeted post-promotion cleanup (SROA + InstCombine + SimplifyCFG + EarlyCSE + DSE)
    // so promoted structs scalarize into registers and empty wb.slow diamonds vanish.
    llvm::LoopAnalysisManager LAM;
    llvm::FunctionAnalysisManager FAM;
    llvm::CGSCCAnalysisManager CGAM;
    llvm::ModuleAnalysisManager MAM;
    llvm::PassBuilder PB;
    PB.registerModuleAnalyses(MAM);
    PB.registerCGSCCAnalyses(CGAM);
    PB.registerFunctionAnalyses(FAM);
    PB.registerLoopAnalyses(LAM);
    PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

    llvm::FunctionPassManager FPM;
    FPM.addPass(llvm::SimplifyCFGPass());
    FPM.addPass(llvm::SROAPass(llvm::SROAOptions::ModifyCFG));
    FPM.addPass(llvm::EarlyCSEPass());
    FPM.addPass(llvm::InstCombinePass());
    FPM.addPass(llvm::DSEPass());
    FPM.addPass(llvm::SimplifyCFGPass());

    for (llvm::Function* F : modifiedFuncs) {
        FPM.run(*F, FAM);
    }
}

// M27: Interpreter / large-switch loop latch unmerger.
// In Go bytecode interpreters (`for { switch op { case ...: goto write } write: ... }`),
// all switch arms converge onto a tiny shared latch/epilog block before jumping to the
// loop header's jump-table SwitchInst, preventing LLVM's MachineTailDuplicator from
// threading independent indirect-branch predictors (`br xN`) per opcode.
// Cloning the tiny latch block (<= 16 insns) into simple non-call switch arms removes
// the extra unconditional branch AND exposes direct predecessors to the dispatch header!
void run_interpreter_switch_threading(llvm::Module& mod) {
    if (!is_native_64bit_opt_target(mod.getTargetTriple())) {
        return;
    }

    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.empty() || F.hasOptNone() || F.callsFunctionThatReturnsTwice()) {
            continue;
        }
        // Quick scan: only analyze functions containing a large SwitchInst (>= 16 cases).
        llvm::SmallVector<llvm::SwitchInst*, 4> bigSwitches;
        for (llvm::BasicBlock& BB : F) {
            if (auto* SW = llvm::dyn_cast<llvm::SwitchInst>(BB.getTerminator())) {
                if (SW->getNumCases() >= 16) {
                    bigSwitches.push_back(SW);
                }
            }
        }
        if (bigSwitches.empty()) continue;

        llvm::DominatorTree DT(F);
        llvm::LoopInfo LI(DT);
        llvm::SmallPtrSet<llvm::BasicBlock*, 4> handledLatches;

        for (llvm::SwitchInst* SW : bigSwitches) {
            llvm::Loop* L = LI.getLoopFor(SW->getParent());
            if (!L) continue;
            llvm::BasicBlock* Header = L->getHeader();
            if (!Header) continue;

            // Find candidate small shared latch blocks feeding Header with >= 8 predecessors in L.
            llvm::SmallVector<llvm::BasicBlock*, 4> candLatches;
            for (llvm::BasicBlock* Pred : llvm::predecessors(Header)) {
                if (Pred == Header || !L->contains(Pred) || handledLatches.count(Pred)) continue;
                if (llvm::pred_size(Pred) >= 8) {
                    candLatches.push_back(Pred);
                }
            }

            for (llvm::BasicBlock* Latch : candLatches) {
                if (Latch->hasAddressTaken()) continue;
                auto* LBr = llvm::dyn_cast<llvm::BranchInst>(Latch->getTerminator());
                if (!LBr) continue;
                bool selfLoop = false;
                for (unsigned s = 0; s < LBr->getNumSuccessors(); s++) {
                    if (LBr->getSuccessor(s) == Latch) { selfLoop = true; break; }
                }
                if (selfLoop) continue;

                // Validate Latch size and instructions (no calls, allocas, atomics, EH).
                unsigned nonPhiCount = 0;
                bool safeLatch = true;
                auto isDirectSucc = [&](llvm::BasicBlock* BB) {
                    for (unsigned s = 0; s < LBr->getNumSuccessors(); s++) {
                        if (LBr->getSuccessor(s) == BB) return true;
                    }
                    return false;
                };
                for (llvm::Instruction& I : *Latch) {
                    if (!llvm::isa<llvm::PHINode>(I)) {
                        nonPhiCount++;
                        if (nonPhiCount > 24) { safeLatch = false; break; }
                        if (llvm::isa<llvm::AllocaInst>(I) || llvm::isa<llvm::CallBase>(I) ||
                            llvm::isa<llvm::FenceInst>(I) || llvm::isa<llvm::AtomicRMWInst>(I) ||
                            llvm::isa<llvm::AtomicCmpXchgInst>(I) || I.isEHPad()) {
                            safeLatch = false;
                            break;
                        }
                    }
                    // Every use of any Latch-defined value outside Latch MUST be a PHINode
                    // in a direct successor of Latch (preserves strict SSA dominance).
                    for (llvm::User* U : I.users()) {
                        auto* UI = llvm::dyn_cast<llvm::Instruction>(U);
                        if (!UI) { safeLatch = false; break; }
                        if (UI->getParent() == Latch) continue;
                        auto* PN = llvm::dyn_cast<llvm::PHINode>(UI);
                        if (!PN || !isDirectSucc(PN->getParent())) {
                            safeLatch = false;
                            break;
                        }
                    }
                    if (!safeLatch) break;
                }
                if (!safeLatch) continue;

                // Collect eligible simple switch-arm predecessors of Latch.
                llvm::SmallVector<llvm::BasicBlock*, 64> predsToClone;
                for (llvm::BasicBlock* P : llvm::predecessors(Latch)) {
                    if (predsToClone.size() >= 256) break;
                    if (P == Latch || P == Header || !L->contains(P)) continue;
                    auto* PBr = llvm::dyn_cast<llvm::BranchInst>(P->getTerminator());
                    if (!PBr || !PBr->isUnconditional() || PBr->getSuccessor(0) != Latch) continue;
                    if (P->size() > 40) continue;
                    bool hasCall = false;
                    for (llvm::Instruction& PI : *P) {
                        if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&PI)) {
                            if (!llvm::isa<llvm::IntrinsicInst>(CB)) { hasCall = true; break; }
                        }
                    }
                    if (hasCall) continue;
                    predsToClone.push_back(P);
                }
                if (predsToClone.size() < 4) continue;
                handledLatches.insert(Latch);

                for (llvm::BasicBlock* P : predsToClone) {
                    llvm::ValueToValueMapTy VMap;
                    for (llvm::PHINode& PN : Latch->phis()) {
                        VMap[&PN] = PN.getIncomingValueForBlock(P);
                    }
                    // Erase P's unconditional jump to Latch and clone Latch's non-PHI insns.
                    P->getTerminator()->eraseFromParent();
                    for (llvm::Instruction& I : *Latch) {
                        if (llvm::isa<llvm::PHINode>(I)) continue;
                        llvm::Instruction* Clone = I.clone();
                        Clone->insertInto(P, P->end());
                        VMap[&I] = Clone;
                    }
                    for (llvm::Instruction& I : *Latch) {
                        if (llvm::isa<llvm::PHINode>(I)) continue;
                        auto* Clone = llvm::cast<llvm::Instruction>(VMap[&I]);
                        llvm::RemapInstruction(Clone, VMap,
                            llvm::RF_NoModuleLevelChanges | llvm::RF_IgnoreMissingLocals);
                    }
                    // Update PHINodes in each direct successor of Latch.
                    llvm::SmallPtrSet<llvm::BasicBlock*, 2> seenSuccs;
                    for (unsigned s = 0; s < LBr->getNumSuccessors(); s++) {
                        llvm::BasicBlock* Succ = LBr->getSuccessor(s);
                        if (!seenSuccs.insert(Succ).second) continue;
                        // Count how many edges Latch->Succ existed (usually 1).
                        for (llvm::PHINode& SPN : Succ->phis()) {
                            llvm::Value* Inc = SPN.getIncomingValueForBlock(Latch);
                            if (auto it = VMap.find(Inc); it != VMap.end()) {
                                Inc = it->second;
                            }
                            SPN.addIncoming(Inc, P);
                        }
                    }
                    // Remove P from Latch's PHINodes (P no longer branches to Latch).
                    for (llvm::PHINode& PN : Latch->phis()) {
                        PN.removeIncomingValue(P, /*DeletePHIIfEmpty=*/false);
                    }
                }

                if (llvm::pred_empty(Latch)) {
                    llvm::SmallPtrSet<llvm::BasicBlock*, 2> seenSuccs;
                    for (unsigned s = 0; s < LBr->getNumSuccessors(); s++) {
                        llvm::BasicBlock* Succ = LBr->getSuccessor(s);
                        if (seenSuccs.insert(Succ).second) {
                            Succ->removePredecessor(Latch);
                        }
                    }
                    Latch->eraseFromParent();
                }
            }
        }
    }
}

// M27/M28: Inline LLVM IR TLAB bump-pointer allocation fast path for constant-size
// small heap allocations (`__llgo2_alloc(1..128)` and `__llgo2_alloc_gc(1..64)`).
// Runs AFTER `run_post_inline_heap_to_stack` so non-escaping post-inline allocs
// are still promoted to stack `alloca` first, and every surviving hot small heap
// alloc executes a 5-8 instruction lock-free TLS bump instead of calling into C.
// At `-O3`/ThinLTO (`aggressive = true`), covers hot non-cold allocs across larger
// functions (up to 8 sites/fn) and reuses the TLS mcache pointer across consecutive
// straight-line allocations with no intervening suspension calls (cutting _tlv_get_addr).
void run_inline_tlab_alloc(llvm::Module& mod, bool aggressive) {
    const llvm::Triple& triple = mod.getTargetTriple();
    if (triple.isWasm() || triple.isOSUnknown() || triple.isOSWindows() || !triple.isArch64Bit()) {
        return;
    }
    if (!triple.isOSDarwin() && !triple.isOSLinux() && !triple.isOSFreeBSD()) {
        return;
    }

    llvm::Function* allocNoScanFn = mod.getFunction("__llgo2_alloc");
    llvm::Function* allocGCFn = mod.getFunction("__llgo2_alloc_gc");
    if (!allocNoScanFn && !allocGCFn) return;

    auto sizeToClass = [](int64_t sz, int64_t& elemSize) -> uint32_t {
        static const int64_t kSizes[9] = {8, 16, 32, 48, 64, 80, 96, 112, 128};
        for (uint32_t sc = 0; sc < 9; sc++) {
            if (sz <= kSizes[sc]) {
                elemSize = kSizes[sc];
                return sc;
            }
        }
        elemSize = 0;
        return 99;
    };

    struct TlabSite {
        llvm::CallInst* ci;
        int64_t sz;
        int64_t pd;
        uint64_t bitmap;
        int64_t elemSize;
        uint32_t sc;
        uint32_t bin;
        uint8_t bm8;
        bool isScan;
        bool reusePrevMc;
    };

    llvm::LLVMContext& ctx = mod.getContext();
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);

    llvm::GlobalVariable* tlsMcGV = nullptr;
    llvm::Function* slowFn = nullptr;
    llvm::MDNode* likelyWeights = nullptr;

    auto ensureHelpers = [&]() {
        if (!tlsMcGV) {
            tlsMcGV = mod.getGlobalVariable("__llgo2_tls_mc");
            if (!tlsMcGV) {
                tlsMcGV = new llvm::GlobalVariable(
                    mod, ptrTy, false, llvm::GlobalValue::ExternalLinkage, nullptr,
                    "__llgo2_tls_mc", nullptr, llvm::GlobalValue::GeneralDynamicTLSModel);
                tlsMcGV->setAlignment(llvm::Align(8));
            }
        }
        if (!slowFn) {
            auto* sft = llvm::FunctionType::get(ptrTy, {i64Ty, i64Ty, i64Ty}, false);
            slowFn = llvm::cast<llvm::Function>(mod.getOrInsertFunction("__llgo2_alloc_tlab_slow", sft).getCallee());
            slowFn->addRetAttr(llvm::Attribute::NoAlias);
            slowFn->addRetAttr(llvm::Attribute::NonNull);
            slowFn->addFnAttr(llvm::Attribute::NoUnwind);
            slowFn->addFnAttr(llvm::Attribute::Cold);
        }
        if (!likelyWeights) {
            llvm::MDBuilder mdb(ctx);
            likelyWeights = mdb.createBranchWeights(2000, 1);
        }
    };

    const size_t maxSitesPerFn = aggressive ? 12u : 4u;

    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.hasOptNone() || F.hasMinSize() || F.hasOptSize()) continue;
        if (F.hasFnAttribute(llvm::Attribute::Cold)) continue;
        llvm::StringRef fname = F.getName();
        if (fname.starts_with("runtime.") || fname.starts_with("__llgo2_") ||
            fname.ends_with(".init") || fname.contains(".init.")) {
            continue;
        }

        // Quick scan: count instructions & check if F has any constant small alloc call.
        size_t totalInsns = 0;
        bool anyCandidate = false;
        for (llvm::BasicBlock& BB : F) {
            totalInsns += BB.size();
            for (llvm::Instruction& I : BB) {
                if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                    llvm::Function* callee = CI->getCalledFunction();
                    if (callee && (callee == allocNoScanFn || callee == allocGCFn)) {
                        anyCandidate = true;
                    }
                }
            }
        }
        if (!anyCandidate) continue;
        llvm::Argument* coroTlsArg = findCoroTlsArg(F, /*requireLiveUse=*/true);
        llvm::Value* entryTlsPtr = coroTlsArg;
        if (!entryTlsPtr && !F.empty() && !F.callsFunctionThatReturnsTwice()) {
            for (llvm::Instruction& EI : F.getEntryBlock()) {
                if (auto* ECI = llvm::dyn_cast<llvm::CallInst>(&EI)) {
                    if (auto* ECF = ECI->getCalledFunction(); ECF && ECF->getName() == "__llgo2_tls_ptr") {
                        for (llvm::Instruction& FI : F.getEntryBlock()) {
                            if (!llvm::isa<llvm::AllocaInst>(&FI)) {
                                if (&FI != ECI) ECI->moveBefore(FI.getIterator());
                                break;
                            }
                        }
                        entryTlsPtr = ECI;
                        break;
                    }
                }
            }
        }
        if (aggressive && totalInsns > (coroTlsArg ? 8000u : 4000u)) continue;

        bool isSmallHelper = (!aggressive && totalInsns <= 80);
        std::unique_ptr<llvm::DominatorTree> DT;
        std::unique_ptr<llvm::LoopInfo> LI;
        if (!aggressive && !isSmallHelper) {
            DT = std::make_unique<llvm::DominatorTree>(F);
            LI = std::make_unique<llvm::LoopInfo>(*DT);
            if (LI->empty()) continue;
        }

        llvm::SmallVector<TlabSite, 8> sites;
        for (llvm::BasicBlock& BB : F) {
            llvm::StringRef bname = BB.getName();
            if (bname.contains("panic") || bname.contains("unwind") || bname.contains("lpad") ||
                (aggressive && (bname.contains("cold") || llvm::isa_and_nonnull<llvm::UnreachableInst>(BB.getTerminator())))) {
                continue;
            }
            if (aggressive) {
                bool isColdBB = false;
                for (llvm::Instruction& BI : BB) {
                    if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&BI)) {
                        if (auto* cf = CB->getCalledFunction(); cf && cf->hasFnAttribute(llvm::Attribute::Cold)) {
                            isColdBB = true;
                            break;
                        }
                    }
                }
                if (isColdBB) continue;
            } else if (!isSmallHelper) {
                llvm::Loop* L = LI->getLoopFor(&BB);
                if (!L || L->getBlocks().size() > 12) continue;
                bool hasHeavyCall = false;
                for (llvm::BasicBlock* LBB : L->getBlocks()) {
                    for (llvm::Instruction& LI_I : *LBB) {
                        auto* CB = llvm::dyn_cast<llvm::CallBase>(&LI_I);
                        if (!CB || llvm::isa<llvm::IntrinsicInst>(CB)) continue;
                        llvm::Function* cf = CB->getCalledFunction();
                        if (cf && (cf == allocNoScanFn || cf == allocGCFn ||
                                   cf->getName() == "__llgo2_yield" ||
                                   cf->getName() == "__llgo2_gc_safepoint" ||
                                   cf->getName() == "__llgo2_gc_wb_ptr" ||
                                   cf->getName() == "__llgo2_gc_wb_ptr_tls" ||
                                   cf->getName().starts_with("__llgo2_panic_"))) {
                            continue;
                        }
                        hasHeavyCall = true;
                        break;
                    }
                    if (hasHeavyCall) break;
                }
                if (hasHeavyCall) continue;
            }
            bool hasPrevInBlock = false;
            for (llvm::Instruction& I : BB) {
                auto* CI = llvm::dyn_cast<llvm::CallInst>(&I);
                if (!CI) {
                    if (llvm::isa<llvm::InvokeInst>(&I)) {
                        hasPrevInBlock = false;
                    }
                    continue;
                }
                llvm::Function* callee = CI->getCalledFunction();
                if (!callee || (callee != allocNoScanFn && callee != allocGCFn)) {
                    if (!llvm::isa<llvm::IntrinsicInst>(CI) &&
                        !(callee && (callee->getName() == "__llgo2_gc_wb_ptr" ||
                                     callee->getName() == "__llgo2_gc_wb_ptr_tls" ||
                                     callee->getName() == "__llgo2_gc_wb_range"))) {
                        hasPrevInBlock = false;
                    }
                    continue;
                }
                if (CI->arg_size() < 1) { hasPrevInBlock = false; continue; }
                auto* szC = llvm::dyn_cast<llvm::ConstantInt>(CI->getArgOperand(0));
                if (!szC) { hasPrevInBlock = false; continue; }
                int64_t sz = szC->getSExtValue();
                if (sz < 1 || sz > 128) { hasPrevInBlock = false; continue; }

                int64_t pd = 0;
                uint64_t bm = 0;
                bool isScan = false;
                if (callee == allocGCFn) {
                    if (CI->arg_size() < 3) { hasPrevInBlock = false; continue; }
                    auto* pdC = llvm::dyn_cast<llvm::ConstantInt>(CI->getArgOperand(1));
                    auto* bmC = llvm::dyn_cast<llvm::ConstantInt>(CI->getArgOperand(2));
                    if (!pdC || !bmC) { hasPrevInBlock = false; continue; }
                    pd = pdC->getSExtValue();
                    if (pd > sz) pd = sz;
                    if (pd < 0) pd = 0;
                    bm = bmC->getZExtValue();
                    isScan = (pd > 0 && bm != 0ULL);
                    if (isScan && sz > 128) { hasPrevInBlock = false; continue; }
                }
                int64_t es = 0;
                uint32_t sc = sizeToClass(sz, es);
                if (sc >= 9u) { hasPrevInBlock = false; continue; }
                uint32_t bin = sc * 2u + (isScan ? 1u : 0u);
                uint8_t bm8 = 0;
                if (isScan && sc >= 1u && sc <= 4u) {
                    uint32_t nw = static_cast<uint32_t>((pd + 7) / 8);
                    uint8_t mask = (nw >= 8u) ? 0xFFu : static_cast<uint8_t>((1u << nw) - 1u);
                    bm8 = static_cast<uint8_t>(bm & static_cast<uint64_t>(mask));
                }
                sites.push_back({CI, sz, pd, bm, es, sc, bin, bm8, isScan, hasPrevInBlock});
                hasPrevInBlock = true;
                if (sites.size() >= maxSitesPerFn) break;
            }
            if (sites.size() >= maxSitesPerFn) break;
        }
        if (sites.empty()) continue;

        ensureHelpers();
        llvm::Value* prevMcAfter = nullptr;
        for (size_t si = 0; si < sites.size(); si++) {
            const TlabSite& st = sites[si];
            bool nextReuses = (si + 1 < sites.size() && sites[si + 1].reusePrevMc);
            llvm::CallInst* CI = st.ci;
            llvm::BasicBlock* origBB = CI->getParent();
            llvm::DebugLoc dl = CI->getDebugLoc();
            llvm::BasicBlock* doneBB = origBB->splitBasicBlock(CI, "tlab.done");
            origBB->getTerminator()->eraseFromParent();

            auto* tryBB = llvm::BasicBlock::Create(ctx, "tlab.try", &F, doneBB);
            auto* hitBB = llvm::BasicBlock::Create(ctx, "tlab.hit", &F, doneBB);
            auto* missBB = llvm::BasicBlock::Create(ctx, "tlab.miss", &F, doneBB);
            auto* slowBB = llvm::BasicBlock::Create(ctx, "tlab.slow", &F, doneBB);

            llvm::IRBuilder<> b(origBB);
            if (F.getSubprogram()) b.SetCurrentDebugLocation(dl);

            // Volatile load prevents hoisting across goroutine OS-thread migrations.
            // When consecutive sites lie in the same straight-line block with no
            // intervening calls, reuse the previous fast-path mc pointer (slow path
            // feeds null so any migration safely falls through to slowBB).
            llvm::Value* mcLoad = nullptr;
            if (st.reusePrevMc && prevMcAfter != nullptr) {
                mcLoad = prevMcAfter;
            } else if (entryTlsPtr) {
                // Direct 1-instruction load from dominating `&__llgo2_tls` (offset +32 == gc_mcache),
                // avoiding dyld `_tlv_get_addr` on macOS and redundant TLS lookup on Linux!
                llvm::Value* mcSlot = b.CreateConstInBoundsGEP1_64(i8Ty, entryTlsPtr, 32);
                auto* ld = b.CreateLoad(ptrTy, mcSlot, "tlab.mc");
                ld->setAlignment(llvm::Align(8));
                mcLoad = ld;
            } else {
                // Stackless frames never migrate OS threads mid-activation, so a non-volatile
                // TLS load (except under returns_twice/setjmp) allows LLVM LICM to hoist
                // `_tlv_get_addr(&__llgo2_tls_mc)` out of allocation loops!
                bool vol = F.callsFunctionThatReturnsTwice();
                auto* ld = b.CreateLoad(ptrTy, tlsMcGV, vol, "tlab.mc");
                ld->setAlignment(llvm::Align(8));
                mcLoad = ld;
            }
            llvm::Value* mcOk = b.CreateICmpNE(mcLoad, llvm::ConstantPointerNull::get(ptrTy));
            auto* br1 = b.CreateCondBr(mcOk, tryBB, slowBB);
            br1->setMetadata(llvm::LLVMContext::MD_prof, likelyWeights);

            b.SetInsertPoint(tryBB);
            llvm::Value* inAllocP = b.CreateInBoundsGEP(i8Ty, mcLoad, b.getInt64(8));
            auto* st1 = b.CreateStore(b.getInt32(1), inAllocP);
            st1->setAtomic(llvm::AtomicOrdering::Monotonic);
            st1->setAlignment(llvm::Align(4));
            b.CreateFence(llvm::AtomicOrdering::AcquireRelease, llvm::SyncScope::SingleThread);

            int64_t binOff = 16 + static_cast<int64_t>(st.bin) * 32;
            llvm::Value* ptrP = b.CreateInBoundsGEP(i8Ty, mcLoad, b.getInt64(binOff));
            llvm::Value* endP = b.CreateInBoundsGEP(i8Ty, mcLoad, b.getInt64(binOff + 8));
            auto* curP = b.CreateLoad(ptrTy, ptrP, "tlab.p");
            curP->setAlignment(llvm::Align(8));
            auto* endV = b.CreateLoad(ptrTy, endP, "tlab.end");
            endV->setAlignment(llvm::Align(8));
            llvm::Value* hasSlot = b.CreateICmpULT(curP, endV);
            auto* br2 = b.CreateCondBr(hasSlot, hitBB, missBB);
            br2->setMetadata(llvm::LLVMContext::MD_prof, likelyWeights);

            b.SetInsertPoint(hitBB);
            llvm::Value* nextP = b.CreateInBoundsGEP(i8Ty, curP, b.getInt64(st.elemSize));
            auto* stPtr = b.CreateStore(nextP, ptrP);
            stPtr->setAlignment(llvm::Align(8));
            if (st.isScan && st.sc >= 1u) {
                llvm::Value* metaPP = b.CreateInBoundsGEP(i8Ty, mcLoad, b.getInt64(binOff + 16));
                auto* mp = b.CreateLoad(ptrTy, metaPP, "tlab.mp");
                mp->setAlignment(llvm::Align(8));
                if (st.sc <= 4u) {
                    auto* stBm = b.CreateStore(b.getInt8(st.bm8), mp);
                    stBm->setAlignment(llvm::Align(1));
                    llvm::Value* nextMP = b.CreateInBoundsGEP(i8Ty, mp, b.getInt64(1));
                    auto* stMP = b.CreateStore(nextMP, metaPP);
                    stMP->setAlignment(llvm::Align(8));
                } else {
                    auto* stBm = b.CreateStore(b.getInt64(st.bitmap), mp);
                    stBm->setAlignment(llvm::Align(8));
                    llvm::Value* pdP = b.CreateInBoundsGEP(i8Ty, mp, b.getInt64(8));
                    auto* stPd = b.CreateStore(b.getInt32(static_cast<uint32_t>(st.pd)), pdP);
                    stPd->setAlignment(llvm::Align(4));
                    llvm::Value* kindP = b.CreateInBoundsGEP(i8Ty, mp, b.getInt64(12));
                    auto* stKind = b.CreateStore(b.getInt32(0), kindP);
                    stKind->setAlignment(llvm::Align(4));
                    llvm::Value* nextMP = b.CreateInBoundsGEP(i8Ty, mp, b.getInt64(16));
                    auto* stMP = b.CreateStore(nextMP, metaPP);
                    stMP->setAlignment(llvm::Align(8));
                }
            }
            b.CreateFence(llvm::AtomicOrdering::Release, llvm::SyncScope::SingleThread);
            auto* st0 = b.CreateStore(b.getInt32(0), inAllocP);
            st0->setAtomic(llvm::AtomicOrdering::Monotonic);
            st0->setAlignment(llvm::Align(4));
            b.CreateBr(doneBB);

            b.SetInsertPoint(missBB);
            b.CreateFence(llvm::AtomicOrdering::Release, llvm::SyncScope::SingleThread);
            auto* st0m = b.CreateStore(b.getInt32(0), inAllocP);
            st0m->setAtomic(llvm::AtomicOrdering::Monotonic);
            st0m->setAlignment(llvm::Align(4));
            b.CreateBr(slowBB);

            b.SetInsertPoint(slowBB);
            auto* slowCall = b.CreateCall(slowFn, {
                b.getInt64(st.sz), b.getInt64(st.pd), b.getInt64(static_cast<int64_t>(st.bitmap))
            });
            b.CreateBr(doneBB);

            auto* phi = llvm::PHINode::Create(ptrTy, 2, "tlab.res", CI->getIterator());
            if (F.getSubprogram()) phi->setDebugLoc(dl);
            phi->addIncoming(curP, hitBB);
            phi->addIncoming(slowCall, slowBB);
            if (nextReuses) {
                auto* mcPhi = llvm::PHINode::Create(ptrTy, 2, "tlab.mc.next", phi->getIterator());
                if (F.getSubprogram()) mcPhi->setDebugLoc(dl);
                mcPhi->addIncoming(mcLoad, hitBB);
                mcPhi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), slowBB);
                prevMcAfter = mcPhi;
            } else {
                prevMcAfter = nullptr;
            }
            CI->replaceAllUsesWith(phi);
            CI->eraseFromParent();
        }
    }
}

int optimize_and_emit(llgo2_session* sess,
                      llvm::Module& mod,
                      const std::string& triple_str,
                      const llgo2_compile_opts* opts,
                      llgo2_compile_result* out,
                      bool dump_ir_on_verify_err,
                      char** err_out) {
    auto ensureCOFFComdats = [&]() {
        const llvm::Triple& modTriple = mod.getTargetTriple();
        if (!modTriple.isOSBinFormatCOFF()) return;
        // COFF has no native ELF weak definitions: non-COMDAT linkonce_odr/weak_odr
        // globals lower to weak externals backed by `.weak.<sym>.default.<firstSym>`,
        // which collide across .o files / CGU shards whenever two objects share the
        // same first non-weak symbol (e.g. an x86_64 `__xmm@...` constant). Put every
        // ODR definition in a matching Comdat::Any group (matching Clang on Windows).
        auto attachComdat = [&](llvm::GlobalObject& go) {
            if (go.isDeclaration() || go.hasComdat() || go.getName().empty()) return;
            if (go.hasLinkOnceLinkage() || go.hasWeakODRLinkage()) {
                llvm::Comdat* C = mod.getOrInsertComdat(go.getName());
                C->setSelectionKind(llvm::Comdat::Any);
                go.setComdat(C);
            }
        };
        for (llvm::GlobalVariable& gv : mod.globals()) attachComdat(gv);
        for (llvm::Function& fn : mod.functions()) attachComdat(fn);
    };
    ensureCOFFComdats();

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

    auto ensureWin64UWTable = [&]() {
        const llvm::Triple& modTriple = mod.getTargetTriple();
        if (modTriple.isOSWindows() && modTriple.isArch64Bit()) {
            for (llvm::Function& F : mod) {
                if (!F.isDeclaration() && !F.hasUWTable()) {
                    F.setUWTableKind(llvm::UWTableKind::Sync);
                }
            }
        }
    };
    ensureWin64UWTable();

    if (sess->tm) {
        llvm::StringRef cpu = sess->tm->getTargetCPU();
        llvm::StringRef feats = sess->tm->getTargetFeatureString();
        if (!cpu.empty() || !feats.empty()) {
            for (llvm::Function& F : mod) {
                if (F.isDeclaration()) continue;
                if (!cpu.empty() && !F.hasFnAttribute("target-cpu")) {
                    F.addFnAttr("target-cpu", cpu);
                }
                if (!feats.empty()) {
                    if (!F.hasFnAttribute("target-features")) {
                        F.addFnAttr("target-features", feats);
                    } else {
                        std::string existing = F.getFnAttribute("target-features").getValueAsString().str();
                        if (existing.find(feats.str()) == std::string::npos) {
                            F.addFnAttr("target-features", feats.str() + "," + existing);
                        }
                    }
                }
            }
        }
    }

    const bool wantASan = (opts->sanitizer != nullptr && std::strcmp(opts->sanitizer, "address") == 0);
    const bool wantTSan = (opts->sanitizer != nullptr && std::strcmp(opts->sanitizer, "thread") == 0);
    size_t sanInstrumentedFns = 0;
    if (wantASan || wantTSan) {
        if (wantASan) {
            // Keep compiler-generated RTTI/vtable/GC metadata globals unpadded so
            // internal/abi casts between *abi.Type and *abi.PtrType/StructType/UncommonType
            // and LinkOnceODR linker deduplication stay exact.
            llvm::GlobalValue::SanitizerMetadata noASanMeta;
            noASanMeta.NoAddress = true;
            for (llvm::GlobalVariable& GV : mod.globals()) {
                if (GV.getName().starts_with("__llgo2_") || GV.hasLinkOnceLinkage() || GV.hasWeakLinkage()) {
                    GV.setSanitizerMetadata(noASanMeta);
                }
            }
        }
        for (llvm::Function& F : mod) {
            if (F.isDeclaration() || F.empty()) {
                continue;
            }
            llvm::StringRef nm = F.getName();
            if (wantASan) {
                if (F.hasFnAttribute("llgo2-go-fn")) {
                    F.addFnAttr(llvm::Attribute::SanitizeAddress);
                    sanInstrumentedFns++;
                } else {
                    F.addFnAttr(llvm::Attribute::DisableSanitizerInstrumentation);
                }
            } else if (wantTSan) {
                // Match Go's race detector: instrument user code, stdlib, sync, sync/atomic,
                // internal/runtime/atomic (Plan 9 .s atomics), and internal/runtime/maps,
                // while skipping low-level runtime internals. Inside internal/sync (e.g.
                // Mutex.lockSlow's benign `old := m.state` read before CAS), promote aligned
                // 32/64-bit plain loads to relaxed atomic loads so TSan keeps 100% of
                // cmpxchg/atomicrmw happens-before edges without flagging benign spin reads.
                bool isAtomicAsm = nm.starts_with("internal/runtime/atomic.");
                bool isExcluded = nm.starts_with("runtime.") ||
                                  nm.starts_with("internal/runtime/sys.");
                if ((F.hasFnAttribute("llgo2-go-fn") || isAtomicAsm) && !isExcluded) {
                    if (nm.starts_with("internal/sync.")) {
                        for (llvm::BasicBlock& BB : F) {
                            for (llvm::Instruction& I : BB) {
                                if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                                    if (!LI->isAtomic() && !LI->isVolatile()) {
                                        llvm::Type* lty = LI->getType();
                                        if (lty->isIntegerTy(32) || lty->isIntegerTy(64)) {
                                            uint64_t sz = lty->getIntegerBitWidth() / 8;
                                            if (LI->getAlign().value() >= sz) {
                                                LI->setOrdering(llvm::AtomicOrdering::Monotonic);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    F.addFnAttr(llvm::Attribute::SanitizeThread);
                    sanInstrumentedFns++;
                } else {
                    F.addFnAttr(llvm::Attribute::DisableSanitizerInstrumentation);
                }
            }
        }
    }

    auto promoteO0ScalarPtrAllocas = [&]() {
        if (opts->opt_level != 0) return;
        for (llvm::Function& F : mod) {
            if (F.isDeclaration() || F.empty() || !F.hasFnAttribute("llgo2-go-fn")) {
                continue;
            }
            llvm::SmallVector<llvm::AllocaInst*, 16> ptrAllocas;
            llvm::BasicBlock& entry = F.getEntryBlock();
            for (llvm::Instruction& I : entry) {
                auto* AI = llvm::dyn_cast<llvm::AllocaInst>(&I);
                if (!AI) continue;
                if (AI->getMetadata("llgo2.no_gc_root") != nullptr ||
                    AI->getName().starts_with(".coro.ret")) {
                    continue;
                }
                if (AI->getAllocatedType()->isPointerTy() && llvm::isAllocaPromotable(AI)) {
                    ptrAllocas.push_back(AI);
                }
            }
            if (!ptrAllocas.empty()) {
                llvm::DominatorTree DT(F);
                llvm::PromoteMemToReg(ptrAllocas, DT);
            }
        }
    };

    if (opts->opt_level > 0 || opts->emit_bitcode || sanInstrumentedFns > 0) {
        llvm::LoopAnalysisManager LAM;
        llvm::FunctionAnalysisManager FAM;
        llvm::CGSCCAnalysisManager CGAM;
        llvm::ModuleAnalysisManager MAM;

        std::optional<llvm::PGOOptions> pgoOpt;
        bool hasPGOUse = (opts->pgo_profile != nullptr && opts->pgo_profile[0] != '\0');
        bool hasPGOGen = (opts->pgo_gen_dir != nullptr && opts->pgo_gen_dir[0] != '\0');
        if (hasPGOGen) {
            std::string pat = std::string(opts->pgo_gen_dir) + "/llgo2_%p_%m.profraw";
            pgoOpt = llvm::PGOOptions(pat, "", "", "", llvm::PGOOptions::IRInstr);
        } else if (hasPGOUse) {
            pgoOpt = llvm::PGOOptions(opts->pgo_profile, "", "", "", llvm::PGOOptions::IRUse);
        }

        llvm::PassBuilder PB(sess->tm.get(), llvm::PipelineTuningOptions(), pgoOpt);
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
            if (opts->opt_level >= 2 && opts->opt_level <= 3 && !hasPGOUse) {
                run_cold_branch_hinting(mod);
            }
            if (opts->emit_bitcode && !opts->emit_object) {
                auto MPM = PB.buildThinLTOPreLinkDefaultPipeline(level);
                MPM.run(mod, MAM);
            } else {
                auto MPM = PB.buildPerModuleDefaultPipeline(level);
                MPM.run(mod, MAM);
                if (opts->opt_level >= 2 && !wantASan && !wantTSan) {
                    run_post_inline_heap_to_stack(mod);
                    if (opts->opt_level <= 3) {
                        run_inline_tlab_alloc(mod, opts->opt_level == 3);
                        run_interpreter_switch_threading(mod);
                    }
                }
            }
        }
        if (wantASan && sanInstrumentedFns > 0) {
            // Lower precise GC frames BEFORE AddressSanitizerPass replaces pointer-bearing
            // stack allocas with opaque `[N x i8]` redzone buffers (`MyAlloca`), and run
            // -O0 scalar pointer mem2reg beforehand so dead local pointers don't stay rooted.
            if (opts->emit_object) {
                promoteO0ScalarPtrAllocas();
                run_late_lower_gc_frame(mod);
            }
            // LLVM's AddressSanitizerPass (`FunctionStackPoisoner`) hoists entry-block
            // static allocas and `store <Argument>, ptr <Alloca>` above `%MyAlloca`.
            // Ensure all static allocas sit at entry.begin(), and prevent any entry-block
            // argument store from leaping past an earlier store/access to the same alloca.
            for (llvm::Function& F : mod) {
                if (F.isDeclaration() || F.empty() || !F.hasFnAttribute(llvm::Attribute::SanitizeAddress)) {
                    continue;
                }
                llvm::BasicBlock& entry = F.getEntryBlock();
                llvm::SmallVector<llvm::AllocaInst*, 16> misplacedAllocas;
                bool seenNonAlloca = false;
                for (llvm::Instruction& I : entry) {
                    if (auto* AI = llvm::dyn_cast<llvm::AllocaInst>(&I)) {
                        if (seenNonAlloca && AI->isStaticAlloca()) {
                            misplacedAllocas.push_back(AI);
                        }
                    } else if (!llvm::isa<llvm::DbgInfoIntrinsic>(&I)) {
                        seenNonAlloca = true;
                    }
                }
                if (!misplacedAllocas.empty()) {
                    auto insertPt = entry.begin();
                    while (insertPt != entry.end() && llvm::isa<llvm::AllocaInst>(&*insertPt)) {
                        ++insertPt;
                    }
                    for (llvm::AllocaInst* AI : misplacedAllocas) {
                        AI->moveBefore(entry, insertPt);
                    }
                }
                llvm::SmallDenseMap<llvm::AllocaInst*, llvm::StoreInst*, 16> deadInitStore;
                llvm::SmallPtrSet<llvm::AllocaInst*, 16> touchedAlloca;
                llvm::SmallVector<llvm::StoreInst*, 8> toErase;
                bool seenCallOrBarrier = false;
                for (llvm::Instruction& I : entry) {
                    if (llvm::isa<llvm::AllocaInst>(&I) || llvm::isa<llvm::DbgInfoIntrinsic>(&I)) {
                        continue;
                    }
                    if (auto* SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                        if (auto* valAI = llvm::dyn_cast<llvm::AllocaInst>(SI->getValueOperand())) {
                            touchedAlloca.insert(valAI);
                        }
                        if (auto* AI = llvm::dyn_cast<llvm::AllocaInst>(SI->getPointerOperand())) {
                            if (AI->isStaticAlloca() && AI->getParent() == &entry) {
                                if (llvm::isa<llvm::Argument>(SI->getValueOperand())) {
                                    auto it = deadInitStore.find(AI);
                                    if (!seenCallOrBarrier && it != deadInitStore.end() && !touchedAlloca.count(AI)) {
                                        toErase.push_back(it->second);
                                        deadInitStore.erase(it);
                                    } else if (seenCallOrBarrier || touchedAlloca.count(AI) || it != deadInitStore.end()) {
                                        // Wrap Argument in zero-cost `freeze` so ASan does not
                                        // mis-hoist this non-prologue store above prior accesses.
                                        auto* fr = new llvm::FreezeInst(SI->getValueOperand(), "", SI->getIterator());
                                        if (auto dl = SI->getDebugLoc()) fr->setDebugLoc(dl);
                                        SI->setOperand(0, fr);
                                    }
                                    touchedAlloca.insert(AI);
                                    continue;
                                }
                                if (!seenCallOrBarrier && !touchedAlloca.count(AI) &&
                                    !deadInitStore.count(AI) && !SI->isVolatile() && !SI->isAtomic() &&
                                    llvm::isa<llvm::Constant>(SI->getValueOperand())) {
                                    deadInitStore[AI] = SI;
                                    continue;
                                }
                                touchedAlloca.insert(AI);
                            }
                        }
                    } else if (llvm::isa<llvm::CallBase>(&I)) {
                        seenCallOrBarrier = true;
                    } else {
                        for (llvm::Value* Op : I.operands()) {
                            if (auto* AI = llvm::dyn_cast<llvm::AllocaInst>(Op)) {
                                touchedAlloca.insert(AI);
                            }
                        }
                    }
                }
                for (llvm::StoreInst* SI : toErase) {
                    SI->eraseFromParent();
                }
            }
            llvm::ModulePassManager sanPM;
            llvm::AddressSanitizerOptions asanOpts;
            // Keep Go stack frames on the real OS stack (required by frame-pointer
            // unwinding & GC stack scanning) and avoid minor runtime version-tag
            // mismatches across system clang vs Homebrew LLVM 22.
            asanOpts.UseAfterReturn = llvm::AsanDetectStackUseAfterReturnMode::Never;
            asanOpts.InsertVersionCheck = false;
            sanPM.addPass(llvm::AddressSanitizerPass(asanOpts));
            sanPM.run(mod, MAM);
        } else if (wantTSan && sanInstrumentedFns > 0) {
            llvm::ModulePassManager sanPM;
            sanPM.addPass(llvm::ModuleThreadSanitizerPass());
            sanPM.addPass(llvm::createModuleToFunctionPassAdaptor(llvm::ThreadSanitizerPass()));
            sanPM.run(mod, MAM);
        }

        if (!opts->debug_info) {
            for (llvm::Function& F : mod) {
                if (F.isDeclaration() || !F.getSubprogram()) continue;
                for (llvm::BasicBlock& BB : F) {
                    for (llvm::Instruction& I : BB) {
                        if (llvm::DebugLoc dl = I.getDebugLoc()) {
                            if (const llvm::DILocation* loc = dl.get(); loc && loc->getInlinedAt()) {
                                while (const llvm::DILocation* ia = loc->getInlinedAt()) {
                                    loc = ia;
                                }
                                I.setDebugLoc(llvm::DebugLoc(loc));
                            }
                        }
                    }
                }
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
        // At -O0, promote non-escaping scalar pointer allocas to SSA before
        // precise GC lowering so dead local pointers (e.g. a finalized object
        // whose last use precedes runtime.GC()) do not stay pinned in gc.allocas
        // for the entire function activation. Avoid full SROA at -O0 because
        // exploding large struct/array allocas across huge EH graphs (recover.go)
        // causes multi-GB PHI blowups without downstream CFG/InstCombine cleanup.
        if (opts->opt_level == 0 && !wantASan) {
            promoteO0ScalarPtrAllocas();
        }
        // 2B Optimized Late-Lower Precise Shadow Stack GC (post-inline, post-SROA, post-TLAB).
        if (!wantASan || sanInstrumentedFns == 0) {
            run_late_lower_gc_frame(mod);
        }
        ensureWin64UWTable();
        ensureCOFFComdats();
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
        // M27/M28: Tune LLVM 22 machine tail-duplication (indirect branch threading)
        // and ThinLTO cross-module import + InlineHint thresholds for large dispatchers.
        static const char* kLlvmArgs[] = {
            "llgo2",
            "-tail-dup-indirect-size=32",
            "-import-instr-limit=250",
            "-inlinehint-threshold=600",
            "-wasm-enable-sjlj",
            "-wasm-use-legacy-eh=false",
        };
        llvm::cl::ParseCommandLineOptions(6, kLlvmArgs);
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
    // Layer-2 external LLVM 22 IR-handoff mode for Espressif Xtensa ESP32/ESP32-S3:
    // always use the Espressif datalayout & esp-clang handoff even when upstream
    // LLVM builds include experimental Xtensa (which lacks esp32s3 / PIC support).
    if (tripleStr.rfind("xtensa", 0) == 0) {
        auto* sess = new llgo2_session();
        sess->triple = tripleStr;
        sess->fallback_datalayout = "e-m:e-p:32:32-v1:8:8-i64:64-i128:128-n32";
        sess->default_opt = opts->opt_level;
        return sess;
    }
    llvm::Triple triple(tripleStr);
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, err);
    if (!target) {
        llgo2::set_err(err_out, "llvm target lookup failed for " + tripleStr + ": " + err);
        return nullptr;
    }
    llvm::TargetOptions topts;
    // Enable per-function/per-data sections on ELF and COFF so --gc-sections,
    // --icf=safe, and /OPT:REF,/OPT:ICF match Mach-O MH_SUBSECTIONS_VIA_SYMBOLS.
    bool splitSections = (opts->function_sections != 0) ||
                         triple.isOSBinFormatELF() || triple.isOSBinFormatCOFF();
    topts.FunctionSections = splitSections;
    topts.DataSections = splitSections;
    if (triple.isOSBinFormatELF()) {
        topts.UseInitArray = true;
    }

    auto optLevel = llvm::CodeGenOptLevel::None;
    switch (opts->opt_level) {
        case 0: optLevel = llvm::CodeGenOptLevel::None; break;
        case 1: optLevel = llvm::CodeGenOptLevel::Less; break;
        case 3: optLevel = llvm::CodeGenOptLevel::Aggressive; break;
        default: optLevel = llvm::CodeGenOptLevel::Default; break;
    }

    std::string cpu = (opts->cpu && opts->cpu[0]) ? opts->cpu : llgo2::default_cpu_for_triple(triple);
    std::string features = (opts->features && opts->features[0]) ? opts->features : "";
    if (triple.isWasm()) {
        topts.ExceptionModel = llvm::ExceptionHandling::Wasm;
        if (features.find("exception-handling") == std::string::npos) {
            if (!features.empty()) features += ",";
            features += "+exception-handling";
        }
    }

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
