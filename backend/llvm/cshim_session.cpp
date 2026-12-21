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
                    if (Callee->hasFnAttribute(llvm::Attribute::Cold) ||
                        Callee->hasFnAttribute("llgo2.cold_callee")) {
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

// Fold post-inline calls to `@__llgo2_str_concat(outSlot, aPtr, aLen, bPtr, bLen)`
// when both string operands are compile-time constants (e.g. `CStr("hello")`
// implemented as `func CStr(s string) *byte { return unsafe.StringData(s + "\x00") }`).
// Replaces the runtime call with a direct constant `{ ptr @.str.fold, word N }` store
// and runs targeted SROA/InstCombine so `unsafe.StringData(s + "\x00")` collapses to
// a direct `.rodata` global pointer with zero runtime calls and zero heap allocations.
void run_post_inline_const_str_concat(llvm::Module& mod) {
    llvm::Function* concatFn = mod.getFunction("__llgo2_str_concat");
    if (!concatFn || concatFn->use_empty()) {
        return;
    }
    auto& ctx = mod.getContext();
    const llvm::DataLayout& DL = mod.getDataLayout();
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);

    auto extractConstBytes = [&](llvm::Value* pVal, llvm::Value* lVal, std::string& out) -> bool {
        auto* lCI = llvm::dyn_cast<llvm::ConstantInt>(lVal);
        if (!lCI) return false;
        uint64_t len = lCI->getZExtValue();
        if (len == 0) {
            out.clear();
            return true;
        }
        if (len > (1ULL << 20)) return false; // Cap compile-time folded string size at 1 MiB.
        llvm::APInt apOff(DL.getIndexSizeInBits(0), 0);
        llvm::Value* base = pVal->stripAndAccumulateConstantOffsets(DL, apOff, /*AllowNonInbounds=*/true);
        auto* gv = llvm::dyn_cast<llvm::GlobalVariable>(base);
        if (!gv || !gv->isConstant() || !gv->hasDefinitiveInitializer()) return false;
        if (apOff.isNegative()) return false;
        uint64_t off = apOff.getZExtValue();
        llvm::Constant* init = gv->getInitializer();
        if (auto* cda = llvm::dyn_cast<llvm::ConstantDataSequential>(init)) {
            llvm::StringRef raw = cda->getRawDataValues();
            if (off > raw.size() || len > raw.size() - off) return false;
            out.assign(raw.data() + off, static_cast<size_t>(len));
            return true;
        }
        if (llvm::isa<llvm::ConstantAggregateZero>(init)) {
            uint64_t totalSz = DL.getTypeAllocSize(gv->getValueType());
            if (off > totalSz || len > totalSz - off) return false;
            out.assign(static_cast<size_t>(len), '\0');
            return true;
        }
        return false;
    };

    auto deduceOutStrTy = [&](llvm::Value* outSlot) -> llvm::StructType* {
        auto checkTy = [](llvm::Type* t) -> llvm::StructType* {
            auto* st = llvm::dyn_cast_or_null<llvm::StructType>(t);
            if (st && st->getNumElements() == 2 &&
                st->getElementType(0)->isPointerTy() &&
                st->getElementType(1)->isIntegerTy()) {
                return st;
            }
            return nullptr;
        };
        if (auto* ai = llvm::dyn_cast<llvm::AllocaInst>(outSlot->stripPointerCasts())) {
            if (auto* st = checkTy(ai->getAllocatedType())) return st;
        }
        for (llvm::User* U : outSlot->users()) {
            if (auto* li = llvm::dyn_cast<llvm::LoadInst>(U)) {
                if (auto* st = checkTy(li->getType())) return st;
            }
        }
        return nullptr;
    };

    std::unordered_map<std::string, llvm::GlobalVariable*> foldedStrs;
    auto getOrCreateFoldedStr = [&](const std::string& bytes) -> llvm::Constant* {
        if (bytes.empty()) {
            return llvm::ConstantPointerNull::get(ptrTy);
        }
        auto it = foldedStrs.find(bytes);
        if (it != foldedStrs.end()) {
            return it->second;
        }
        // Add a trailing NUL terminator only if bytes does not already end in NUL,
        // so `"abc\x00"` emits exact 4 bytes `abc\0` while non-NUL strings remain safe.
        bool addNull = (bytes.back() != '\0');
        auto* cda = llvm::ConstantDataArray::getString(ctx, bytes, addNull);
        auto* gv = new llvm::GlobalVariable(
            mod, cda->getType(), true, llvm::GlobalValue::PrivateLinkage, cda, ".str.fold");
        gv->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
        foldedStrs[bytes] = gv;
        return gv;
    };

    for (int round = 0; round < 4; round++) {
        llvm::SmallPtrSet<llvm::Function*, 16> modifiedSet;
        llvm::SmallVector<llvm::Function*, 16> modifiedFuncs;
        llvm::SmallVector<llvm::CallBase*, 16> calls;
        for (llvm::User* U : concatFn->users()) {
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(U)) {
                if (CB->getCalledFunction() == concatFn && CB->arg_size() == 5) {
                    llvm::Function* F = CB->getFunction();
                    if (F && !F->hasOptNone()) {
                        calls.push_back(CB);
                    }
                }
            }
        }
        if (calls.empty()) break;

        for (llvm::CallBase* CB : calls) {
            auto* II = llvm::dyn_cast<llvm::InvokeInst>(CB);
            if (!II && !llvm::isa<llvm::CallInst>(CB)) continue;
            std::string lhs, rhs;
            if (!extractConstBytes(CB->getArgOperand(1), CB->getArgOperand(2), lhs)) continue;
            if (!extractConstBytes(CB->getArgOperand(3), CB->getArgOperand(4), rhs)) continue;
            llvm::Value* outSlot = CB->getArgOperand(0);
            llvm::StructType* strTy = deduceOutStrTy(outSlot);
            if (!strTy) continue;
            std::string combined;
            combined.reserve(lhs.size() + rhs.size());
            combined.append(lhs);
            combined.append(rhs);
            llvm::Constant* dataPtr = getOrCreateFoldedStr(combined);
            auto* lenTy = llvm::cast<llvm::IntegerType>(strTy->getElementType(1));
            llvm::Constant* strConst = llvm::ConstantStruct::get(
                strTy, {dataPtr, llvm::ConstantInt::get(lenTy, combined.size())});
            llvm::IRBuilder<> b(CB);
            if (auto dl = CB->getDebugLoc()) b.SetCurrentDebugLocation(dl);
            b.CreateStore(strConst, outSlot);
            llvm::Function* F = CB->getFunction();
            if (II) {
                llvm::BasicBlock* parentBB = II->getParent();
                llvm::BasicBlock* normalDest = II->getNormalDest();
                llvm::BasicBlock* unwindDest = II->getUnwindDest();
                b.CreateBr(normalDest);
                unwindDest->removePredecessor(parentBB);
                II->eraseFromParent();
            } else {
                CB->eraseFromParent();
            }
            if (modifiedSet.insert(F).second) {
                modifiedFuncs.push_back(F);
            }
        }
        if (modifiedFuncs.empty()) break;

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
        FPM.addPass(llvm::SROAPass(llvm::SROAOptions::ModifyCFG));
        FPM.addPass(llvm::EarlyCSEPass());
        FPM.addPass(llvm::InstCombinePass());
        FPM.addPass(llvm::DSEPass());

        llvm::FunctionPassManager lightFPM;
        lightFPM.addPass(llvm::EarlyCSEPass());
        lightFPM.addPass(llvm::InstCombinePass());
        lightFPM.addPass(llvm::DSEPass());

        for (llvm::Function* F : modifiedFuncs) {
            if (F->size() <= 1000) {
                FPM.run(*F, FAM);
            } else {
                lightFPM.run(*F, FAM);
            }
        }
    }
}

// Wave 6: Sink Guard-1 `__llgo2_coro_nosuspend_enter/exit` pairs past call-free
// atomic fast paths (e.g. inlined `sync.(*Mutex).Lock` CAS fast path) into the
// cold contended slow block, and lower remaining enter/exit calls inline onto
// `tls + 48/+52` so -O2/-O3 never pay out-of-line C calls or redundant TLS lookups.
void run_lower_nosuspend_guards(llvm::Module& mod, bool inlineRemaining) {
    if (!is_native_64bit_opt_target(mod.getTargetTriple())) {
        return;
    }
    llvm::Function* enterFn = mod.getFunction("__llgo2_coro_nosuspend_enter");
    llvm::Function* exitFn = mod.getFunction("__llgo2_coro_nosuspend_exit");
    if (!enterFn && !exitFn) return;

    auto isCallFreeBetween = [](llvm::BasicBlock::iterator beg, llvm::BasicBlock::iterator end) -> bool {
        for (auto it = beg; it != end; ++it) {
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&*it)) {
                if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(CB)) {
                    if (II->isAssumeLikeIntrinsic() || llvm::isa<llvm::DbgInfoIntrinsic>(II)) {
                        continue;
                    }
                }
                return false;
            }
        }
        return true;
    };
    auto firstExitCall = [&](llvm::BasicBlock* BB) -> llvm::CallInst* {
        if (!exitFn || !BB) return nullptr;
        for (auto it = BB->getFirstNonPHIIt(); it != BB->end(); ++it) {
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&*it)) {
                if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(CB)) {
                    if (II->isAssumeLikeIntrinsic() || llvm::isa<llvm::DbgInfoIntrinsic>(II)) continue;
                }
                if (auto* CI = llvm::dyn_cast<llvm::CallInst>(CB)) {
                    if (CI->getCalledFunction() == exitFn) return CI;
                }
                return nullptr;
            }
        }
        return nullptr;
    };
    auto isNoReturnBlock = [](llvm::BasicBlock* BB) -> bool {
        if (!BB) return false;
        llvm::Instruction* term = BB->getTerminator();
        if (llvm::isa<llvm::UnreachableInst>(term)) return true;
        if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(term)) {
            llvm::BasicBlock* nd = II->getNormalDest();
            if (nd && llvm::isa<llvm::UnreachableInst>(nd->getFirstNonPHIOrDbgOrLifetime())) {
                return true;
            }
        }
        return false;
    };

    // Part 1: Sink enter/exit past call-free fast paths (e.g. inlined Mutex.Lock /
    // RWMutex.RLock / RWMutex.Lock CAS fast paths) into the cold contended slow
    // region, supporting both plain BranchInst and DWARF-EH InvokeInst slow blocks.
    if (enterFn && exitFn) {
        for (llvm::Function& F : mod) {
            if (F.isDeclaration() || F.empty() || F.hasOptNone()) continue;
            llvm::SmallVector<llvm::CallInst*, 8> enters;
            for (llvm::BasicBlock& BB : F) {
                for (llvm::Instruction& I : BB) {
                    if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                        if (CI->getCalledFunction() == enterFn) {
                            enters.push_back(CI);
                        }
                    }
                }
            }
            for (llvm::CallInst* enterCI : enters) {
                llvm::BasicBlock* curBB = enterCI->getParent();
                if (!isCallFreeBetween(std::next(enterCI->getIterator()), curBB->end())) {
                    continue;
                }
                // Step past at most 3 call-free nil/bounds guard blocks whose
                // off-path terminates in noreturn (direct unreachable or noreturn invoke).
                bool okChain = true;
                for (int hop = 0; hop < 3; hop++) {
                    auto* br = llvm::dyn_cast<llvm::BranchInst>(curBB->getTerminator());
                    if (!br || !br->isConditional()) {
                        okChain = false;
                        break;
                    }
                    llvm::BasicBlock* s0 = br->getSuccessor(0);
                    llvm::BasicBlock* s1 = br->getSuccessor(1);
                    if (s0 == s1) { okChain = false; break; }
                    if (isNoReturnBlock(s0) && s1->getUniquePredecessor() == curBB &&
                        isCallFreeBetween(s1->getFirstNonPHIIt(), s1->end())) {
                        curBB = s1;
                        continue;
                    }
                    if (isNoReturnBlock(s1) && s0->getUniquePredecessor() == curBB &&
                        isCallFreeBetween(s0->getFirstNonPHIIt(), s0->end())) {
                        curBB = s0;
                        continue;
                    }
                    break;
                }
                if (!okChain) continue;
                auto* br = llvm::dyn_cast<llvm::BranchInst>(curBB->getTerminator());
                if (!br || !br->isConditional()) continue;
                llvm::BasicBlock* s0 = br->getSuccessor(0);
                llvm::BasicBlock* s1 = br->getSuccessor(1);
                if (s0 == s1) continue;

                llvm::BasicBlock* exitBB = nullptr;
                llvm::BasicBlock* slowBB = nullptr;
                llvm::CallInst* exitCI = nullptr;
                llvm::SmallVector<llvm::BasicBlock*, 8> exitSources;
                for (int side = 0; side < 2; side++) {
                    llvm::BasicBlock* candExit = (side == 0) ? s0 : s1;
                    llvm::BasicBlock* candSlow = (side == 0) ? s1 : s0;
                    llvm::CallInst* eci = firstExitCall(candExit);
                    if (!eci) continue;
                    if (candSlow->getUniquePredecessor() != curBB) continue;

                    // BFS collect the closed single-entry slow region (up to 8 blocks).
                    llvm::SmallPtrSet<llvm::BasicBlock*, 16> region;
                    llvm::SmallVector<llvm::BasicBlock*, 8> wl;
                    llvm::SmallVector<llvm::BasicBlock*, 8> srcs;
                    region.insert(candSlow);
                    wl.push_back(candSlow);
                    bool regionOk = true;
                    for (size_t wi = 0; wi < wl.size() && regionOk; wi++) {
                        llvm::BasicBlock* B = wl[wi];
                        for (llvm::Instruction& SI : *B) {
                            if (auto* SCI = llvm::dyn_cast<llvm::CallInst>(&SI)) {
                                if (SCI->getCalledFunction() == enterFn || SCI->getCalledFunction() == exitFn) {
                                    regionOk = false;
                                    break;
                                }
                            }
                        }
                        if (!regionOk) break;
                        llvm::Instruction* term = B->getTerminator();
                        if (llvm::isa<llvm::UnreachableInst>(term)) {
                            continue;
                        } else if (auto* sbr = llvm::dyn_cast<llvm::BranchInst>(term)) {
                            for (unsigned si = 0; si < sbr->getNumSuccessors(); si++) {
                                llvm::BasicBlock* succ = sbr->getSuccessor(si);
                                if (succ == candExit) {
                                    srcs.push_back(B);
                                } else if (succ == curBB || succ->isEHPad()) {
                                    regionOk = false;
                                    break;
                                } else if (region.insert(succ).second) {
                                    if (wl.size() >= 8) {
                                        regionOk = false;
                                        break;
                                    }
                                    wl.push_back(succ);
                                }
                            }
                        } else if (auto* inv = llvm::dyn_cast<llvm::InvokeInst>(term)) {
                            llvm::BasicBlock* uw = inv->getUnwindDest();
                            if (!uw || !uw->isEHPad() || uw == candExit || region.count(uw)) {
                                regionOk = false;
                                break;
                            }
                            llvm::BasicBlock* nd = inv->getNormalDest();
                            if (nd == candExit) {
                                srcs.push_back(B);
                            } else if (nd && llvm::isa<llvm::UnreachableInst>(nd->getFirstNonPHIOrDbgOrLifetime())) {
                                // Noreturn invoke (e.g. panic/fatal); unwind pad restores saved_ns_depth.
                            } else if (!nd || nd == curBB || nd->isEHPad()) {
                                regionOk = false;
                                break;
                            } else if (region.insert(nd).second) {
                                if (wl.size() >= 8) {
                                    regionOk = false;
                                    break;
                                }
                                wl.push_back(nd);
                            }
                        } else {
                            regionOk = false;
                        }
                    }
                    if (!regionOk || srcs.empty()) continue;
                    // Verify single-entry closure: every non-entry block in region has
                    // all predecessors inside region, and every predecessor of candExit
                    // is either curBB or inside region.
                    for (llvm::BasicBlock* B : wl) {
                        if (B == candSlow) continue;
                        for (llvm::BasicBlock* P : llvm::predecessors(B)) {
                            if (!region.count(P)) {
                                regionOk = false;
                                break;
                            }
                        }
                        if (!regionOk) break;
                    }
                    if (!regionOk) continue;
                    for (llvm::BasicBlock* P : llvm::predecessors(candExit)) {
                        if (P != curBB && !region.count(P)) {
                            regionOk = false;
                            break;
                        }
                    }
                    if (!regionOk) continue;
                    exitBB = candExit;
                    slowBB = candSlow;
                    exitCI = eci;
                    exitSources = std::move(srcs);
                    break;
                }
                if (!exitBB || !slowBB || !exitCI) continue;
                enterCI->moveBefore(slowBB->getFirstNonPHIIt());
                // Deduplicate source blocks (a conditional br could theoretically name exitBB twice).
                llvm::SmallPtrSet<llvm::BasicBlock*, 8> handledSrc;
                for (llvm::BasicBlock* srcBB : exitSources) {
                    if (!handledSrc.insert(srcBB).second) continue;
                    llvm::Instruction* term = srcBB->getTerminator();
                    if (auto* sbr = llvm::dyn_cast<llvm::BranchInst>(term); sbr && !sbr->isConditional()) {
                        llvm::Instruction* clonedExit = exitCI->clone();
                        clonedExit->insertBefore(term->getIterator());
                    } else if (auto* inv = llvm::dyn_cast<llvm::InvokeInst>(term)) {
                        // Split the normal edge `srcBB -> exitBB` so exit runs after invoke returns.
                        auto* splitBB = llvm::BasicBlock::Create(F.getContext(), "ns.exit.slow", &F, exitBB);
                        llvm::IRBuilder<> sb(splitBB);
                        llvm::Instruction* clonedExit = exitCI->clone();
                        sb.Insert(clonedExit);
                        sb.CreateBr(exitBB);
                        inv->setNormalDest(splitBB);
                        for (llvm::PHINode& phi : exitBB->phis()) {
                            phi.replaceIncomingBlockWith(srcBB, splitBB);
                        }
                    } else if (auto* cbr = llvm::dyn_cast<llvm::BranchInst>(term); cbr && cbr->isConditional()) {
                        auto* splitBB = llvm::BasicBlock::Create(F.getContext(), "ns.exit.slow", &F, exitBB);
                        llvm::IRBuilder<> sb(splitBB);
                        llvm::Instruction* clonedExit = exitCI->clone();
                        sb.Insert(clonedExit);
                        sb.CreateBr(exitBB);
                        for (unsigned si = 0; si < cbr->getNumSuccessors(); si++) {
                            if (cbr->getSuccessor(si) == exitBB) {
                                cbr->setSuccessor(si, splitBB);
                            }
                        }
                        for (llvm::PHINode& phi : exitBB->phis()) {
                            phi.replaceIncomingBlockWith(srcBB, splitBB);
                        }
                    }
                }
                exitCI->eraseFromParent();
            }
        }
    }

    if (!inlineRemaining) return;

    // Part 2: Inline remaining enter/exit calls onto tlsPtr + 48 / + 52.
    llvm::LLVMContext& ctx = mod.getContext();
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* zero32 = llvm::ConstantInt::get(i32Ty, 0);
    auto* one32 = llvm::ConstantInt::get(i32Ty, 1);
    llvm::Function* tlsPtrFn = mod.getFunction("__llgo2_tls_ptr");
    const llvm::Triple& triple = mod.getTargetTriple();
    const bool usePreserveAll = !triple.isWasm() && (triple.isAArch64() || triple.isX86_64());
    auto ensureTlsPtrFn = [&]() -> llvm::Function* {
        if (!tlsPtrFn) {
            auto* ft = llvm::FunctionType::get(ptrTy, false);
            tlsPtrFn = llvm::cast<llvm::Function>(mod.getOrInsertFunction("__llgo2_tls_ptr", ft).getCallee());
            tlsPtrFn->addFnAttr(llvm::Attribute::NoUnwind);
            tlsPtrFn->addFnAttr(llvm::Attribute::WillReturn);
            tlsPtrFn->setMemoryEffects(llvm::MemoryEffects::none());
            tlsPtrFn->addRetAttr(llvm::Attribute::NonNull);
            if (usePreserveAll) {
                tlsPtrFn->setCallingConv(llvm::CallingConv::PreserveAll);
            }
        }
        return tlsPtrFn;
    };

    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.empty() || F.hasOptNone()) continue;
        llvm::Value* fnTls = findCoroTlsArg(F, /*requireLiveUse=*/false);
        if (!fnTls) {
            for (llvm::Instruction& I : F.getEntryBlock()) {
                if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                    if (auto* CF = CI->getCalledFunction(); CF && CF->getName() == "__llgo2_tls_ptr") {
                        for (llvm::Instruction& FI : F.getEntryBlock()) {
                            if (!llvm::isa<llvm::AllocaInst>(&FI)) {
                                if (&FI != CI) CI->moveBefore(FI.getIterator());
                                break;
                            }
                        }
                        fnTls = CI;
                        break;
                    }
                }
            }
        }
        for (llvm::BasicBlock& BB : F) {
            llvm::Value* bbTls = fnTls;
            llvm::SmallVector<llvm::CallInst*, 4> calls;
            for (llvm::Instruction& I : BB) {
                if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                    llvm::Function* CF = CI->getCalledFunction();
                    if ((enterFn && CF == enterFn) || (exitFn && CF == exitFn)) {
                        calls.push_back(CI);
                    }
                }
            }
            if (calls.empty()) continue;
            for (llvm::CallInst* CI : calls) {
                llvm::IRBuilder<> b(CI);
                if (auto dl = CI->getDebugLoc()) b.SetCurrentDebugLocation(dl);
                if (!bbTls) {
                    auto* tc = b.CreateCall(ensureTlsPtrFn());
                    tc->setCallingConv(ensureTlsPtrFn()->getCallingConv());
                    bbTls = tc;
                }
                llvm::Value* dSlot = b.CreateConstInBoundsGEP1_64(i8Ty, bbTls, 48);
                llvm::Value* eSlot = b.CreateConstInBoundsGEP1_64(i8Ty, bbTls, 52);
                if (enterFn && CI->getCalledFunction() == enterFn) {
                    llvm::Value* dv = b.CreateLoad(i32Ty, dSlot);
                    b.CreateStore(b.CreateAdd(dv, one32), dSlot);
                    llvm::Value* ev = b.CreateLoad(i32Ty, eSlot);
                    b.CreateStore(b.CreateAdd(ev, one32), eSlot);
                } else {
                    llvm::Value* dv = b.CreateLoad(i32Ty, dSlot);
                    llvm::Value* dNext = b.CreateSelect(b.CreateICmpSGT(dv, zero32), b.CreateSub(dv, one32), dv);
                    b.CreateStore(dNext, dSlot);
                    llvm::Value* ev = b.CreateLoad(i32Ty, eSlot);
                    llvm::Value* eNext = b.CreateSelect(b.CreateICmpSGT(ev, zero32), b.CreateSub(ev, one32), ev);
                    b.CreateStore(eNext, eSlot);
                }
                CI->eraseFromParent();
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

        // Extract constant allocation size and exact per-word GC pointer layout for
        // __llgo2_alloc, __llgo2_alloc_gc, __llgo2_slice_make_data, and
        // __llgo2_slice_make_data_typed so post-inline non-capturing slices (e.g.
        // canonical.cases([]model.Field{...})) promote to stack allocas too!
        auto extractAllocLayout = [&](llvm::CallBase* CB, uint64_t& outSz, uint64_t& outPd,
                                      llvm::SmallVectorImpl<bool>& outWordIsPtr) -> bool {
            outSz = 0;
            outPd = 0;
            outWordIsPtr.clear();
            auto* Callee = CB->getCalledFunction();
            if (!Callee) return false;
            llvm::StringRef CName = Callee->getName();
            if (CName == "__llgo2_alloc" || CName == "__llgo2_alloc_gc") {
                if (CB->arg_size() < 1) return false;
                auto* SzCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(0));
                if (!SzCI) return false;
                uint64_t sz = SzCI->getZExtValue();
                if (sz == 0 || sz > 1024) return false;
                outSz = sz;
                if (CName == "__llgo2_alloc_gc" && CB->arg_size() >= 3) {
                    uint64_t pd = sz;
                    if (auto* pdCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(1))) {
                        int64_t v = pdCI->getSExtValue();
                        pd = v > 0 ? static_cast<uint64_t>(v) : 0;
                    }
                    if (pd > sz) pd = sz;
                    uint64_t bm = ~0ULL;
                    if (auto* bmCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(2))) {
                        bm = bmCI->getZExtValue();
                    }
                    outPd = pd;
                    if (pd > 0 && (pd > 512 || bm != 0ULL)) {
                        size_t nwords = static_cast<size_t>(sz / 8);
                        outWordIsPtr.assign(nwords, false);
                        for (size_t w = 0; w < nwords; w++) {
                            uint64_t off = static_cast<uint64_t>(w) * 8;
                            if (off + 8 <= pd && (w >= 64 || ((bm >> w) & 1ULL) != 0)) {
                                outWordIsPtr[w] = true;
                            }
                        }
                    }
                }
                return true;
            }
            if (CName == "__llgo2_slice_make_data" && CB->arg_size() >= 3) {
                auto* eszCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(0));
                auto* lenCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(1));
                auto* capCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(2));
                if (!eszCI || !lenCI || !capCI) return false;
                int64_t encEsz = eszCI->getSExtValue();
                int64_t lenV = lenCI->getSExtValue();
                int64_t capV = capCI->getSExtValue();
                if (encEsz == 0 || lenV < 0 || capV <= 0 || lenV > capV) return false;
                bool hasPtr = encEsz > 0;
                uint64_t esz = static_cast<uint64_t>(hasPtr ? encEsz : -encEsz);
                uint64_t ucap = static_cast<uint64_t>(capV);
                if (esz > 1024 || ucap > 1024 || esz * ucap > 1024) return false;
                uint64_t sz = esz * ucap;
                outSz = sz;
                if (hasPtr) {
                    if (sz % 8 != 0) return false;
                    outPd = sz;
                    outWordIsPtr.assign(static_cast<size_t>(sz / 8), true);
                }
                return true;
            }
            auto parseHexU64 = [](llvm::StringRef s, uint64_t& out) -> bool {
                if (s.empty() || s.size() > 16) return false;
                uint64_t v = 0;
                for (char c : s) {
                    uint64_t d = 0;
                    if (c >= '0' && c <= '9') d = static_cast<uint64_t>(c - '0');
                    else if (c >= 'a' && c <= 'f') d = static_cast<uint64_t>(10 + (c - 'a'));
                    else if (c >= 'A' && c <= 'F') d = static_cast<uint64_t>(10 + (c - 'A'));
                    else return false;
                    v = (v << 4) | d;
                }
                out = v;
                return true;
            };
            auto parseDecU64 = [](llvm::StringRef s, uint64_t& out) -> bool {
                if (s.empty() || s.size() > 12) return false;
                uint64_t v = 0;
                for (char c : s) {
                    if (c < '0' || c > '9') return false;
                    v = v * 10 + static_cast<uint64_t>(c - '0');
                }
                out = v;
                return true;
            };
            auto extractTypedElemLayout = [&](llvm::Value* descVal, uint64_t expectedEsz,
                                              uint64_t& eszOut, uint64_t& elemPdOut,
                                              llvm::SmallVectorImpl<uint8_t>& gcBytesOut) -> bool {
                auto* descGV = llvm::dyn_cast<llvm::GlobalVariable>(descVal->stripPointerCasts());
                if (!descGV) return false;
                gcBytesOut.clear();
                if (descGV->hasDefinitiveInitializer()) {
                    auto* descCS = llvm::dyn_cast<llvm::ConstantStruct>(descGV->getInitializer());
                    if (!descCS || descCS->getNumOperands() < 9) return false;
                    auto* etSzCI = llvm::dyn_cast<llvm::ConstantInt>(descCS->getOperand(0));
                    auto* etPdCI = llvm::dyn_cast<llvm::ConstantInt>(descCS->getOperand(1));
                    if (!etSzCI || !etPdCI) return false;
                    uint64_t esz = etSzCI->getZExtValue();
                    uint64_t elemPd = etPdCI->getZExtValue();
                    if (expectedEsz != 0 && esz != expectedEsz) return false;
                    if (esz == 0 || esz > 1024 || elemPd > esz) return false;
                    eszOut = esz;
                    elemPdOut = elemPd;
                    if (elemPd == 0) return true;
                    auto* gcGV = llvm::dyn_cast<llvm::GlobalVariable>(descCS->getOperand(8)->stripPointerCasts());
                    if (!gcGV) return false;
                    if (gcGV->hasDefinitiveInitializer()) {
                        auto* gcCDA = llvm::dyn_cast<llvm::ConstantDataArray>(gcGV->getInitializer());
                        if (!gcCDA || !gcCDA->getElementType()->isIntegerTy(8)) return false;
                        llvm::StringRef raw = gcCDA->getRawDataValues();
                        gcBytesOut.assign(raw.begin(), raw.end());
                        return true;
                    }
                    // ThinLTO may demote non-prevailing linkonce_odr `@__llgo2_gcdata.<hex>` to an external decl.
                    llvm::StringRef gnm = gcGV->getName();
                    if (gnm.starts_with("__llgo2_gcdata.")) {
                        uint64_t bm = 0;
                        if (parseHexU64(gnm.drop_front(15), bm)) {
                            gcBytesOut.resize(8);
                            for (int k = 0; k < 8; k++) gcBytesOut[k] = static_cast<uint8_t>((bm >> (k * 8)) & 0xFFu);
                            return true;
                        }
                    }
                    return false;
                }
                // ThinLTO may demote non-prevailing linkonce_odr `@__llgo2_gcelem.<sz>.<pd>.<hex>`
                // to an external decl; its name deterministically encodes size, ptrdata, and 64-bit bitmap.
                llvm::StringRef nm = descGV->getName();
                if (!nm.starts_with("__llgo2_gcelem.")) return false;
                llvm::StringRef rest = nm.drop_front(15);
                size_t d1 = rest.find('.');
                if (d1 == llvm::StringRef::npos) return false;
                llvm::StringRef sSz = rest.slice(0, d1);
                rest = rest.drop_front(d1 + 1);
                size_t d2 = rest.find('.');
                if (d2 == llvm::StringRef::npos) return false;
                llvm::StringRef sPd = rest.slice(0, d2);
                llvm::StringRef sHex = rest.drop_front(d2 + 1);
                uint64_t esz = 0, elemPd = 0, bm = 0;
                if (!parseDecU64(sSz, esz) || !parseDecU64(sPd, elemPd) || !parseHexU64(sHex, bm)) return false;
                if (expectedEsz != 0 && esz != expectedEsz) return false;
                if (esz == 0 || esz > 1024 || elemPd > esz || elemPd > 512) return false;
                eszOut = esz;
                elemPdOut = elemPd;
                gcBytesOut.resize(8);
                for (int k = 0; k < 8; k++) gcBytesOut[k] = static_cast<uint8_t>((bm >> (k * 8)) & 0xFFu);
                return true;
            };
            auto fillRepeatedTypedPtrs = [&](uint64_t esz, uint64_t elemPd, uint64_t ucap,
                                             const llvm::SmallVectorImpl<uint8_t>& gcBytes) -> bool {
                uint64_t sz = esz * ucap;
                outSz = sz;
                if (elemPd == 0) return true;
                size_t nwords = static_cast<size_t>(sz / 8);
                outWordIsPtr.assign(nwords, false);
                bool anyPtr = false;
                for (uint64_t e = 0; e < ucap; e++) {
                    for (uint64_t wOff = 0; wOff + 8 <= elemPd; wOff += 8) {
                        uint64_t byteOff = e * esz + wOff;
                        if ((byteOff & 7u) != 0) return false;
                        uint64_t elemWord = wOff >> 3;
                        size_t bIdx = static_cast<size_t>(elemWord >> 3);
                        unsigned bit = static_cast<unsigned>(elemWord & 7u);
                        if (bIdx >= gcBytes.size()) return false;
                        if ((gcBytes[bIdx] >> bit) & 1u) {
                            size_t wIdx = static_cast<size_t>(byteOff >> 3);
                            if (wIdx >= nwords) return false;
                            outWordIsPtr[wIdx] = true;
                            anyPtr = true;
                        }
                    }
                }
                if (anyPtr) {
                    outPd = (ucap - 1) * esz + elemPd;
                } else {
                    outWordIsPtr.clear();
                }
                return true;
            };
            if (CName == "__llgo2_slice_make_data_typed" && CB->arg_size() >= 4) {
                auto* eszCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(1));
                auto* lenCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(2));
                auto* capCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(3));
                if (!eszCI || !lenCI || !capCI) return false;
                int64_t eszS = eszCI->getSExtValue();
                int64_t lenV = lenCI->getSExtValue();
                int64_t capV = capCI->getSExtValue();
                if (eszS <= 0 || lenV < 0 || capV <= 0 || lenV > capV) return false;
                uint64_t esz = static_cast<uint64_t>(eszS);
                uint64_t ucap = static_cast<uint64_t>(capV);
                if (esz > 1024 || ucap > 1024 || esz * ucap > 1024) return false;
                uint64_t parsedEsz = 0, elemPd = 0;
                llvm::SmallVector<uint8_t, 16> gcBytes;
                if (!extractTypedElemLayout(CB->getArgOperand(0), esz, parsedEsz, elemPd, gcBytes)) return false;
                return fillRepeatedTypedPtrs(parsedEsz, elemPd, ucap, gcBytes);
            }
            if (CName == "__llgo2_alloc_gc_typed" && CB->arg_size() >= 2) {
                // ThinLTO inlines __llgo2_slice_make_data_typed into __llgo2_alloc_gc_typed(elem_rt, count).
                auto* cntCI = llvm::dyn_cast<llvm::ConstantInt>(CB->getArgOperand(1));
                if (!cntCI) return false;
                int64_t cntS = cntCI->getSExtValue();
                if (cntS <= 0 || cntS > 1024) return false;
                uint64_t ucap = static_cast<uint64_t>(cntS);
                uint64_t esz = 0, elemPd = 0;
                llvm::SmallVector<uint8_t, 16> gcBytes;
                if (!extractTypedElemLayout(CB->getArgOperand(0), 0, esz, elemPd, gcBytes)) return false;
                if (esz * ucap > 1024) return false;
                return fillRepeatedTypedPtrs(esz, elemPd, ucap, gcBytes);
            }
            return false;
        };

        // Quick scan to avoid building DominatorTree/LoopInfo for functions with no alloc calls.
        llvm::SmallVector<llvm::CallBase*, 8> allocs;
        {
            uint64_t tmpSz = 0, tmpPd = 0;
            llvm::SmallVector<bool, 32> tmpPtrs;
            for (llvm::BasicBlock& BB : F) {
                for (llvm::Instruction& I : BB) {
                    auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (!CB) continue;
                    if (extractAllocLayout(CB, tmpSz, tmpPd, tmpPtrs)) {
                        allocs.push_back(CB);
                    }
                }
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
                uint64_t sz = 0, pd = 0;
                llvm::SmallVector<bool, 32> wordIsPtr;
                if (!extractAllocLayout(CB, sz, pd, wordIsPtr)) {
                    continue;
                }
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
                llvm::Type* allocTy = llvm::ArrayType::get(i8Ty, sz);
                if (pd > 0 && !wordIsPtr.empty()) {
                    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
                    llvm::SmallVector<llvm::Type*, 16> fields;
                    uint64_t off = 0;
                    for (size_t w = 0; w < wordIsPtr.size() && off + 8 <= sz; w++, off += 8) {
                        fields.push_back(wordIsPtr[w] ? static_cast<llvm::Type*>(ptrTy) : static_cast<llvm::Type*>(i64Ty));
                    }
                    while (off + 8 <= sz) {
                        fields.push_back(i64Ty);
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
// Fold long constant-integer `if tag == C0 { goto L0 } else if tag == C1 { goto L1 } ...`
// chains (emitted by hir/build_switch.go for multi-case integer switches) directly
// into a single dense LLVM SwitchInst BEFORE the main optimization pipeline.
// Without this, LLVM SimplifyCFG hits its branch-folding cap (~24-36 blocks) and
// splits large bytecode interpreter switches (e.g. 128-opcode Wasm numeric dispatch)
// into 2+ jump tables plus trailing if-chains, adding an extra branch on every opcode.
void run_fold_const_int_switches(llvm::Module& mod) {
    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.empty() || F.hasOptNone()) continue;

        llvm::SmallPtrSet<llvm::BasicBlock*, 32> deadBBs;
        llvm::SmallVector<llvm::BasicBlock*, 64> worklist;
        worklist.reserve(F.size());
        for (llvm::BasicBlock& BB : F) worklist.push_back(&BB);

        auto matchEqBranch = [](llvm::BasicBlock* BB, bool allowExtraInsns,
                                llvm::AllocaInst* expectedSlot, llvm::Value* expectedSSA,
                                llvm::AllocaInst*& outSlot, llvm::Value*& outKey,
                                llvm::ICmpInst*& outCmp, llvm::ConstantInt*& outCI,
                                llvm::BasicBlock*& outTrueBB, llvm::BasicBlock*& outFalseBB) -> bool {
            auto* BI = llvm::dyn_cast<llvm::BranchInst>(BB->getTerminator());
            if (!BI || !BI->isConditional()) return false;
            auto* IC = llvm::dyn_cast<llvm::ICmpInst>(BI->getCondition());
            if (!IC || IC->getParent() != BB) return false;
            llvm::CmpInst::Predicate pred = IC->getPredicate();
            if (pred != llvm::ICmpInst::ICMP_EQ && pred != llvm::ICmpInst::ICMP_NE) return false;
            llvm::Value* op0 = IC->getOperand(0);
            llvm::Value* op1 = IC->getOperand(1);
            llvm::ConstantInt* CI = llvm::dyn_cast<llvm::ConstantInt>(op1);
            llvm::Value* lhs = op0;
            if (!CI) {
                CI = llvm::dyn_cast<llvm::ConstantInt>(op0);
                lhs = op1;
            }
            if (!CI || CI->getBitWidth() > 64 || !lhs || !lhs->getType()->isIntegerTy()) return false;
            llvm::AllocaInst* slot = nullptr;
            llvm::LoadInst* keyLoad = nullptr;
            if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(lhs)) {
                if (!LI->isVolatile() && !LI->isAtomic()) {
                    if (auto* AI = llvm::dyn_cast<llvm::AllocaInst>(LI->getPointerOperand())) {
                        slot = AI;
                        keyLoad = LI;
                    }
                }
            }
            if (!allowExtraInsns) {
                if (!BB->phis().empty()) return false;
                if (expectedSlot) {
                    if (slot != expectedSlot || !keyLoad || keyLoad->getParent() != BB) return false;
                } else {
                    if (lhs != expectedSSA) return false;
                }
                for (llvm::Instruction& I : *BB) {
                    if (&I == BI || &I == IC || &I == keyLoad || llvm::isa<llvm::DbgInfoIntrinsic>(&I)) {
                        continue;
                    }
                    return false;
                }
                if (!IC->hasOneUse()) return false;
                if (keyLoad && !keyLoad->hasOneUse()) return false;
            }
            outSlot = slot;
            outKey = lhs;
            outCmp = IC;
            outCI = CI;
            if (pred == llvm::ICmpInst::ICMP_EQ) {
                outTrueBB = BI->getSuccessor(0);
                outFalseBB = BI->getSuccessor(1);
            } else {
                outTrueBB = BI->getSuccessor(1);
                outFalseBB = BI->getSuccessor(0);
            }
            return true;
        };

        auto peelTrivialJump = [](llvm::BasicBlock* cand, llvm::BasicBlock* predBB,
                                  llvm::BasicBlock*& outDeadStub) -> llvm::BasicBlock* {
            outDeadStub = nullptr;
            if (!cand || cand == predBB || cand->hasAddressTaken() || cand->getSinglePredecessor() != predBB) {
                return cand;
            }
            if (!cand->phis().empty()) return cand;
            auto* UB = llvm::dyn_cast<llvm::BranchInst>(cand->getTerminator());
            if (!UB || UB->isConditional()) return cand;
            for (llvm::Instruction& I : *cand) {
                if (&I != UB && !llvm::isa<llvm::DbgInfoIntrinsic>(&I)) return cand;
            }
            llvm::BasicBlock* realTgt = UB->getSuccessor(0);
            if (!realTgt || realTgt == cand || !realTgt->phis().empty()) return cand;
            outDeadStub = cand;
            return realTgt;
        };

        for (llvm::BasicBlock* headBB : worklist) {
            if (deadBBs.count(headBB)) continue;
            llvm::AllocaInst* slot = nullptr;
            llvm::Value* headKey = nullptr;
            llvm::ICmpInst* headCmp = nullptr;
            llvm::ConstantInt* ci0 = nullptr;
            llvm::BasicBlock* true0 = nullptr;
            llvm::BasicBlock* nextBB = nullptr;
            if (!matchEqBranch(headBB, /*allowExtraInsns=*/true, nullptr, nullptr,
                               slot, headKey, headCmp, ci0, true0, nextBB)) {
                continue;
            }
            if (!nextBB || nextBB == headBB || nextBB == true0) continue;
            // Require headBB's branch target to have no conflicting PHIs if merged.
            struct CaseEntry {
                llvm::ConstantInt* ci;
                llvm::BasicBlock* target;
                llvm::BasicBlock* srcBB;
                llvm::BasicBlock* deadStub;
            };
            llvm::SmallVector<CaseEntry, 32> cases;
            llvm::SmallVector<llvm::BasicBlock*, 32> chainBBs;
            llvm::SmallPtrSet<llvm::BasicBlock*, 32> visitedChain;
            visitedChain.insert(headBB);

            llvm::BasicBlock* stub0 = nullptr;
            llvm::BasicBlock* tgt0 = peelTrivialJump(true0, headBB, stub0);
            if (!tgt0 || !tgt0->phis().empty()) continue;
            cases.push_back({ci0, tgt0, headBB, stub0});

            llvm::BasicBlock* prevBB = headBB;
            llvm::BasicBlock* curBB = nextBB;
            while (curBB && !visitedChain.count(curBB) && !deadBBs.count(curBB) &&
                   !curBB->hasAddressTaken() && curBB->getSinglePredecessor() == prevBB) {
                llvm::AllocaInst* cSlot = nullptr;
                llvm::Value* cKey = nullptr;
                llvm::ICmpInst* cCmp = nullptr;
                llvm::ConstantInt* cCI = nullptr;
                llvm::BasicBlock* cTrue = nullptr;
                llvm::BasicBlock* cFalse = nullptr;
                if (!matchEqBranch(curBB, /*allowExtraInsns=*/false, slot, headKey,
                                   cSlot, cKey, cCmp, cCI, cTrue, cFalse)) {
                    break;
                }
                if (cKey->getType() != headKey->getType()) break;
                if (!cTrue || cTrue == curBB || visitedChain.count(cTrue)) break;
                llvm::BasicBlock* cStub = nullptr;
                llvm::BasicBlock* cTgt = peelTrivialJump(cTrue, curBB, cStub);
                if (!cTgt || !cTgt->phis().empty() || visitedChain.count(cTgt)) break;
                visitedChain.insert(curBB);
                chainBBs.push_back(curBB);
                cases.push_back({cCI, cTgt, curBB, cStub});
                prevBB = curBB;
                curBB = cFalse;
            }
            if (cases.size() < 4) continue;
            llvm::BasicBlock* defaultBB = curBB;
            if (!defaultBB || visitedChain.count(defaultBB) || !defaultBB->phis().empty()) continue;

            // Replace headBB's conditional branch with a single SwitchInst!
            llvm::Instruction* oldTerm = headBB->getTerminator();
            llvm::IRBuilder<> swB(oldTerm);
            llvm::SwitchInst* SW = swB.CreateSwitch(headKey, defaultBB, static_cast<unsigned>(cases.size()));
            oldTerm->eraseFromParent();
            if (headCmp->use_empty()) headCmp->eraseFromParent();

            llvm::SmallPtrSet<llvm::ConstantInt*, 32> seenVals;
            llvm::SmallVector<llvm::BasicBlock*, 32> deadStubs;
            for (const auto& ce : cases) {
                if (ce.deadStub && !visitedChain.count(ce.deadStub)) {
                    deadStubs.push_back(ce.deadStub);
                }
                if (seenVals.insert(ce.ci).second) {
                    SW->addCase(ce.ci, ce.target);
                }
            }
            // Drop all references in dead chain & stub blocks BEFORE erasing them so
            // LLVM's use-def lists stay clean regardless of erasure order.
            for (llvm::BasicBlock* cbb : chainBBs) {
                deadBBs.insert(cbb);
                cbb->dropAllReferences();
            }
            for (llvm::BasicBlock* stub : deadStubs) {
                if (deadBBs.insert(stub).second) {
                    stub->dropAllReferences();
                }
            }
            for (llvm::BasicBlock* cbb : chainBBs) {
                cbb->eraseFromParent();
            }
            for (llvm::BasicBlock* stub : deadStubs) {
                if (stub->getParent() == &F) {
                    stub->eraseFromParent();
                }
            }
        }
    }
}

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
                if (GV.getName().starts_with("__llgo2_") || GV.hasLinkOnceLinkage() ||
                    GV.hasWeakLinkage() || GV.hasCommonLinkage()) {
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
                bool isAtomicAsm = F.hasFnAttribute("llgo2.tsan_atomic_asm") ||
                                   nm.starts_with("internal/runtime/atomic.");
                bool isExcluded = F.hasFnAttribute("llgo2.tsan_skip");
                bool isInternalSync = F.hasFnAttribute("llgo2.tsan_relaxed_loads");
                bool isSyncPoolPin = F.hasFnAttribute("llgo2.tsan_acquire_loads");
                if ((F.hasFnAttribute("llgo2-go-fn") || isAtomicAsm) && !isExcluded) {
                    if (isInternalSync || isSyncPoolPin) {
                        const llvm::DataLayout& DL = mod.getDataLayout();
                        for (llvm::BasicBlock& BB : F) {
                            for (llvm::Instruction& I : BB) {
                                if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                                    if (!LI->isAtomic() && !LI->isVolatile()) {
                                        llvm::Type* lty = LI->getType();
                                        if (lty->isIntegerTy(32) || lty->isIntegerTy(64) ||
                                            (isSyncPoolPin && lty->isPointerTy())) {
                                            uint64_t sz = DL.getTypeStoreSize(lty);
                                            if (LI->getAlign().value() >= sz) {
                                                LI->setOrdering(isSyncPoolPin
                                                                    ? llvm::AtomicOrdering::Acquire
                                                                    : llvm::AtomicOrdering::Monotonic);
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
            if (opts->opt_level >= 1) {
                run_fold_const_int_switches(mod);
            }
            if (opts->opt_level >= 2 && opts->opt_level <= 3 && !opts->emit_bitcode &&
                opts->wpd_blob != nullptr && opts->wpd_blob[0] != '\0' &&
                !wantASan && !wantTSan) {
                std::unordered_map<std::string, std::vector<std::string>> wpdMap;
                llvm::StringRef blob(opts->wpd_blob);
                while (!blob.empty()) {
                    size_t nl = blob.find('\n');
                    llvm::StringRef line = (nl == llvm::StringRef::npos) ? blob : blob.slice(0, nl);
                    blob = (nl == llvm::StringRef::npos) ? llvm::StringRef() : blob.drop_front(nl + 1);
                    size_t tab = line.find('\t');
                    if (tab == llvm::StringRef::npos || tab == 0) continue;
                    llvm::StringRef key = line.slice(0, tab);
                    llvm::StringRef raw = line.drop_front(tab + 1);
                    std::vector<std::string> tgts;
                    while (!raw.empty()) {
                        size_t sep = raw.find('\x1f');
                        llvm::StringRef sym = (sep == llvm::StringRef::npos) ? raw : raw.slice(0, sep);
                        if (!sym.empty()) tgts.push_back(sym.str());
                        raw = (sep == llvm::StringRef::npos) ? llvm::StringRef() : raw.drop_front(sep + 1);
                    }
                    if (!tgts.empty() && tgts.size() <= 2) {
                        wpdMap.emplace(key.str(), std::move(tgts));
                    }
                }
                if (!wpdMap.empty()) {
                    run_guarded_wpd(mod, wpdMap, /*allowExternalLinkOnce=*/false);
                }
            }
            // Always inline tiny single-concat wrappers (e.g. `func CStr(s string) *byte
            // { return unsafe.StringData(s + "\x00") }`) across all non-O0 opt levels so
            // `run_post_inline_const_str_concat` folds constant arguments into `.rodata`!
            for (llvm::Function& F : mod) {
                if (F.isDeclaration() || F.empty() || F.hasOptNone() ||
                    F.hasFnAttribute(llvm::Attribute::NoInline) ||
                    F.hasFnAttribute(llvm::Attribute::AlwaysInline) ||
                    F.hasFnAttribute("llgo2-coro") ||
                    F.hasFnAttribute("llgo2-coro-resume") ||
                    F.hasFnAttribute("llgo2-coro-cold") ||
                    F.getReturnType()->isVoidTy() ||
                    F.size() > 4) {
                    continue;
                }
                llvm::StringRef FName = F.getName();
                if (FName.starts_with("__llgo2_") || FName.starts_with("runtime.")) {
                    continue;
                }
                unsigned nInsn = 0;
                bool hasStrConcat = false;
                bool hasOtherCall = false;
                for (const llvm::BasicBlock& BB : F) {
                    for (const llvm::Instruction& I : BB) {
                        if (llvm::isa<llvm::DbgInfoIntrinsic>(&I)) continue;
                        if (++nInsn > 48) break;
                        if (const auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                            if (llvm::isa<llvm::IntrinsicInst>(CB)) continue;
                            const llvm::Function* CF = CB->getCalledFunction();
                            if (CF && CF->getName() == "__llgo2_str_concat") {
                                hasStrConcat = true;
                            } else if (CF && (CF->getName().starts_with("__llgo2_gc_push") ||
                                              CF->getName().starts_with("__llgo2_gc_pop") ||
                                              CF->getName() == "__llgo2_tls_ptr")) {
                                continue;
                            } else {
                                hasOtherCall = true;
                                break;
                            }
                        }
                    }
                    if (nInsn > 48 || hasOtherCall) break;
                }
                if (hasStrConcat && !hasOtherCall && nInsn <= 48) {
                    F.addFnAttr(llvm::Attribute::AlwaysInline);
                }
            }
            // Always inline tiny acyclic anonymous closures wrapping a single C/cgo
            // call (e.g. complex `_cgoCheckPointer` wrappers with `_cgoBase*` bindings)
            // so callers eliminate stack closure construction and extra wrapper frames.
            if (opts->opt_level >= 2 && opts->opt_level <= 3) {
                for (llvm::Function& F : mod) {
                    if (F.isDeclaration() || F.empty() || F.hasOptNone() ||
                        F.hasFnAttribute(llvm::Attribute::NoInline) ||
                        F.hasFnAttribute(llvm::Attribute::AlwaysInline) ||
                        F.hasFnAttribute("llgo2-coro") ||
                        F.hasFnAttribute("llgo2-coro-resume") ||
                        F.hasFnAttribute("llgo2-coro-cold") ||
                        F.size() > 6) {
                        continue;
                    }
                    llvm::StringRef FName = F.getName();
                    if (!FName.contains(".func") ||
                        FName.starts_with("__llgo2_") || FName.starts_with("runtime.")) {
                        continue;
                    }
                    unsigned nInsn = 0;
                    unsigned nForeignCalls = 0;
                    bool disqualified = false;
                    llvm::SmallPtrSet<const llvm::BasicBlock*, 8> seenBB;
                    for (const llvm::BasicBlock& BB : F) {
                        seenBB.insert(&BB);
                        for (const llvm::Instruction& I : BB) {
                            if (llvm::isa<llvm::DbgInfoIntrinsic>(&I)) continue;
                            if (++nInsn > 64) {
                                disqualified = true;
                                break;
                            }
                            if (const auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                                if (llvm::isa<llvm::IntrinsicInst>(CB)) continue;
                                const llvm::Function* CF = CB->getCalledFunction();
                                if (!CF || CF == &F) {
                                    disqualified = true;
                                    break;
                                }
                                llvm::StringRef CN = CF->getName();
                                if (CN == "__llgo2_exitsyscall_slow" ||
                                    CN == "__llgo2_tls_ptr" ||
                                    CN.starts_with("__llgo2_gc_push") ||
                                    CN.starts_with("__llgo2_gc_pop") ||
                                    CN.starts_with("__llgo2_panic_")) {
                                    continue;
                                }
                                if (CF->isDeclaration() && !CN.starts_with("__llgo2_") && !CN.starts_with("runtime.")) {
                                    nForeignCalls++;
                                    if (nForeignCalls > 1) {
                                        disqualified = true;
                                        break;
                                    }
                                    continue;
                                }
                                disqualified = true;
                                break;
                            }
                        }
                        if (!disqualified) {
                            for (const llvm::BasicBlock* succ : llvm::successors(&BB)) {
                                if (seenBB.count(succ)) {
                                    disqualified = true;
                                    break;
                                }
                            }
                        }
                        if (disqualified) break;
                    }
                    if (!disqualified && nForeignCalls == 1 && nInsn <= 64) {
                        F.addFnAttr(llvm::Attribute::AlwaysInline);
                    }
                }
            }
            if (opts->opt_level >= 2 && opts->opt_level <= 3 && !hasPGOUse) {
                run_cold_branch_hinting(mod);
                // Encourage LLVM to inline tiny non-recursive allocation-returning helpers
                // (e.g. canonical.cases([]model.Field{{}, {Type: t.Element}})) into large
                // callers so run_post_inline_heap_to_stack can eliminate their heap alloc!
                for (llvm::Function& F : mod) {
                    if (F.isDeclaration() || F.empty() || F.hasOptNone() ||
                        F.hasFnAttribute(llvm::Attribute::NoInline) ||
                        F.hasFnAttribute(llvm::Attribute::AlwaysInline) ||
                        F.hasFnAttribute("llgo2-coro") ||
                        F.hasFnAttribute("llgo2-coro-resume") ||
                        F.hasFnAttribute("llgo2-coro-cold") ||
                        F.getReturnType()->isVoidTy()) {
                        continue;
                    }
                    llvm::StringRef FName = F.getName();
                    if (FName.starts_with("__llgo2_") || FName.starts_with("runtime.")) {
                        continue;
                    }
                    unsigned nInsn = 0;
                    unsigned nNonAllocCalls = 0;
                    bool hasSmallAlloc = false;
                    bool selfRec = false;
                    if (F.size() > 16) continue;
                    for (const llvm::BasicBlock& BB : F) {
                        for (const llvm::Instruction& I : BB) {
                            if (llvm::isa<llvm::DbgInfoIntrinsic>(&I)) continue;
                            if (++nInsn > 160) break;
                            if (const auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                                const llvm::Function* CF = CB->getCalledFunction();
                                if (CF == &F) {
                                    selfRec = true;
                                    break;
                                }
                                if (llvm::isa<llvm::IntrinsicInst>(CB)) continue;
                                bool isIgnorableCall = false;
                                if (CF) {
                                    llvm::StringRef CN = CF->getName();
                                    if (CN == "__llgo2_alloc_gc" || CN == "__llgo2_alloc" ||
                                        CN == "__llgo2_slice_make_data" ||
                                        CN == "__llgo2_slice_make_data_typed" ||
                                        CN == "__llgo2_alloc_gc_typed") {
                                        hasSmallAlloc = true;
                                        isIgnorableCall = true;
                                    } else if (CN.starts_with("__llgo2_panic_") ||
                                               CN.starts_with("__llgo2_gc_wb_") ||
                                               CN.starts_with("__llgo2_gc_push") ||
                                               CN.starts_with("__llgo2_gc_pop") ||
                                               CN == "__llgo2_tls_ptr") {
                                        isIgnorableCall = true;
                                    }
                                }
                                if (!isIgnorableCall) {
                                    nNonAllocCalls++;
                                }
                            }
                        }
                        if (nInsn > 160 || selfRec) break;
                    }
                    if (hasSmallAlloc && !selfRec && nNonAllocCalls == 0 && nInsn <= 160) {
                        if (nInsn <= 130 && F.size() <= 14) {
                            F.addFnAttr(llvm::Attribute::AlwaysInline);
                        } else {
                            F.addFnAttr(llvm::Attribute::InlineHint);
                        }
                    }
                }
            }
            if (opts->emit_bitcode && !opts->emit_object) {
                auto MPM = PB.buildThinLTOPreLinkDefaultPipeline(level);
                MPM.run(mod, MAM);
                run_post_inline_const_str_concat(mod);
                if (opts->opt_level >= 2 && !wantASan && !wantTSan) {
                    // Defer inline expansion of remaining enter/exit calls to ThinLTO
                    // PreCodeGenModuleHook so cross-module inlining (e.g. Mutex.Lock /
                    // RWMutex.RLock) exposes call-free fast paths for sinking first!
                    run_lower_nosuspend_guards(mod, /*inlineRemaining=*/false);
                }
            } else {
                auto MPM = PB.buildPerModuleDefaultPipeline(level);
                MPM.run(mod, MAM);
                run_post_inline_const_str_concat(mod);
                if (opts->opt_level >= 2 && !wantASan && !wantTSan) {
                    run_lower_nosuspend_guards(mod, /*inlineRemaining=*/true);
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

        // When !opts->debug_info, keep DILocation inlinedAt chains ONLY on
        // instructions that can actually produce a Go call/panic stack frame
        // (calls/invokes and traps, excluding pure LLVM intrinsics and internal
        // GC/TLS bookkeeping helpers). Stripping inlinedAt from pure ALU/memory
        // instructions of inlined leaf helpers preserves 100% exact Go
        // runtime.Caller / CallersFrames / panic stack fidelity across -O2/-O3
        // inlining while preventing DW_TAG_inlined_subroutine and pcln bloat.
        if (!opts->debug_info) {
            for (llvm::Function& F : mod) {
                if (F.isDeclaration() || !F.getSubprogram()) continue;
                for (llvm::BasicBlock& BB : F) {
                    for (llvm::Instruction& I : BB) {
                        llvm::DebugLoc dl = I.getDebugLoc();
                        if (!dl) continue;
                        const llvm::DILocation* loc = dl.get();
                        if (!loc || !loc->getInlinedAt()) continue;
                        bool keepInlinedAt = false;
                        if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                            if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(CB)) {
                                auto id = II->getIntrinsicID();
                                keepInlinedAt = (id == llvm::Intrinsic::trap || id == llvm::Intrinsic::ubsantrap);
                            } else {
                                keepInlinedAt = true;
                                if (auto* CF = CB->getCalledFunction()) {
                                    llvm::StringRef nm = CF->getName();
                                    if (nm.starts_with("__llgo2_gc_") ||
                                        nm == "__llgo2_tls_ptr" ||
                                        nm.starts_with("__llgo2_dstack_") ||
                                        nm.starts_with("__llgo2_coro_") ||
                                        nm.starts_with("__llgo2_alloc") ||
                                        nm.starts_with("__llgo2_slice_") ||
                                        nm.starts_with("__llgo2_mem") ||
                                        nm == "memmove" || nm == "memcpy" ||
                                        nm == "memcmp" || nm == "memset" || nm == "bzero") {
                                        keepInlinedAt = false;
                                    }
                                }
                            }
                        }
                        if (!keepInlinedAt) {
                            while (const llvm::DILocation* ia = loc->getInlinedAt()) {
                                loc = ia;
                            }
                            I.setDebugLoc(llvm::DebugLoc(loc));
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
