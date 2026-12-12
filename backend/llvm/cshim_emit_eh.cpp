#include "cshim_internal.h"

#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Intrinsics.h"

namespace llgo2 {

llvm::BasicBlock* create_dwarf_eh_lpad(FuncEmitCtx& fctx, llvm::DILocation* fnLoc) {
    if (!fctx.use_dwarf_eh || !fctx.eh_catch_slot || !fctx.eh_unwind_bb) {
        return nullptr;
    }
    llgo2_session* sess = fctx.sess;
    llvm::Module& mod = fctx.mod;
    UnitLowering& ul = fctx.ul;
    llvm::Function* llfn = fctx.llfn;
    llvm::PointerType* ptrTy = fctx.ptrTy;

    llfn->setPersonalityFn(ul.getOrDeclareRuntime("__llgo2_eh_personality"));
    llfn->addFnAttr("frame-pointer", "all");
    llvm::BasicBlock* lpadBB = llvm::BasicBlock::Create(sess->ctx, "eh.lpad", llfn);
    llvm::IRBuilder<> lpb(lpadBB);
    if (fnLoc) lpb.SetCurrentDebugLocation(fnLoc);
    auto* lpTy = llvm::StructType::get(sess->ctx, {ptrTy, llvm::Type::getInt32Ty(sess->ctx)});
    auto* lp = lpb.CreateLandingPad(lpTy, 1, "eh.lp");
    lp->addClause(llvm::ConstantPointerNull::get(ptrTy));
    llvm::Value* exPtr = lpb.CreateExtractValue(lp, {0}, "eh.ex");
    // Always consume the landingpad selector (index 1) so LLVM's -O0 RegAllocFast
    // on AArch64 does not leave live-in $x1 dead and silently drop a PHI reload when
    // >=10 PHIs arrive at eh.lpad.
    llvm::Value* selVal = lpb.CreateExtractValue(lp, {1}, "eh.sel");
    llvm::Function* faFn = llvm::Intrinsic::getOrInsertDeclaration(
        &mod, llvm::Intrinsic::frameaddress, {ptrTy});
    llvm::Value* fpVal = lpb.CreateCall(faFn, {lpb.getInt32(0)});
    lpb.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_enter_lpad"), {fctx.eh_catch_slot, exPtr, fpVal, selVal});
    lpb.CreateBr(fctx.eh_unwind_bb);
    fctx.eh_lpad_bb = lpadBB;
    return lpadBB;
}

void finalize_dwarf_eh_invokes(llvm::Function* llfn, llvm::BasicBlock* eh_lpad_bb,
                               llvm::BasicBlock* eh_body_bb,
                               llvm::BasicBlock* eh_unwind_bb,
                               llvm::AllocaInst* eh_catch_slot) {
    if (eh_lpad_bb) {
        auto isNoThrowHelper = [](llvm::StringRef name) -> bool {
            return name == "__llgo2_eh_enter_lpad" ||
                   name == "__llgo2_eh_end_catch" ||
                   name == "__llgo2_eh_defer_push" ||
                   name == "__llgo2_eh_foreign_defer_push" ||
                   name == "__llgo2_eh_defer_pop" ||
                   name == "__llgo2_eh_coro_defer_push" ||
                   name == "__llgo2_eh_coro_defer_pop" ||
                   name == "__llgo2_defer_pop" ||
                   name == "__llgo2_recover" ||
                   name == "__llgo2_recover_deferred" ||
                   name == "__llgo2_recover_inline" ||
                   name == "__llgo2_alloc" ||
                   name == "__llgo2_alloc_gc" ||
                   name == "__llgo2_alloc_gc_ext" ||
                   name == "__llgo2_alloc_gc_typed" ||
                   name == "__llgo2_alloc_noscan" ||
                   name == "__llgo2_gc_add_root" ||
                   name == "__llgo2_gc_wb_ptr" ||
                   name == "__llgo2_gc_wb_ptr_tls" ||
                   name == "__llgo2_gc_wb_range" ||
                   name == "__llgo2_gc_wb_memmove" ||
                   name == "__llgo2_gc_wb_memset" ||
                   name == "__llgo2_gc_wb_bulk" ||
                   name == "__llgo2_gc_wb_flush" ||
                   name == "__llgo2_safepoint_poll" ||
                   name == "__llgo2_preempt_check" ||
                   name == "__llgo2_str_eq" ||
                   name == "__llgo2_string_cmp" ||
                   name == "__llgo2_tls_ptr" ||
                   name == "__llgo2_coro_get_susp" ||
                   name == "__llgo2_coro_set_susp" ||
                   name == "__llgo2_coro_alloc_frame" ||
                   name == "__llgo2_coro_init_hdr" ||
                   name == "__llgo2_coro_scrub" ||
                   name == "__llgo2_coro_set_susp_wb" ||
                   name == "__llgo2_coro_save_frame" ||
                   name == "__llgo2_coro_copy_payload" ||
                   name == "__llgo2_coro_nosuspend_enter" ||
                   name == "__llgo2_coro_nosuspend_exit" ||
                   name == "__llgo2_dstack_push_slow" ||
                   name == "__llgo2_dstack_pop_slow" ||
                   name == "__llgo2_dstack_unwind_to" ||
                   name == "__llgo2_eh_dyn_defer_save" ||
                   name == "__llgo2_eh_dyn_defer_restore" ||
                   name == "__llgo2_sleep_park_begin" ||
                   name == "__llgo2_sleep_park_commit" ||
                   name == "__llgo2_sleep_wake_coro" ||
                   name == "__llgo2_netpoll_wake_deadline" ||
                   name == "__llgo2_yield" ||
                   name == "__llgo2_gc_safepoint";
        };
        // Collect entry-prologue basic blocks strictly before defer.body / defer.unwind
        // (e.g. parameter heap-box allocations + write-barrier slow paths emitted before
        // OpDeferPush). Calls in prologueBBs MUST NOT unwind to eh.lpad, both semantically
        // (no defer is armed yet) and structurally (preserving SSA dominance of every
        // prologue __llgo2_alloc_gc over eh.lpad and defer.unwind).
        std::unordered_set<llvm::BasicBlock*> prologueBBs;
        if (!llfn->empty() && (eh_body_bb || eh_unwind_bb)) {
            std::vector<llvm::BasicBlock*> work;
            llvm::BasicBlock* entry = &llfn->getEntryBlock();
            if (entry != eh_body_bb && entry != eh_unwind_bb && entry != eh_lpad_bb) {
                prologueBBs.insert(entry);
                work.push_back(entry);
            }
            while (!work.empty()) {
                llvm::BasicBlock* cur = work.back();
                work.pop_back();
                if (auto* term = cur->getTerminator()) {
                    for (unsigned si = 0; si < term->getNumSuccessors(); si++) {
                        llvm::BasicBlock* succ = term->getSuccessor(si);
                        if (!succ || succ == eh_body_bb || succ == eh_unwind_bb || succ == eh_lpad_bb ||
                            succ->getName().starts_with("coro.resume.")) {
                            continue;
                        }
                        if (prologueBBs.insert(succ).second) {
                            work.push_back(succ);
                        }
                    }
                }
            }
        }

        // Recover __llgo2_eh_enter_lpad callee + debug location from primary eh.lpad so
        // we can synthesize forward per-stage unwind landingpads for defer.unwind.run.
        //
        // Routing calls inside defer.unwind.run[k] to a forward landingpad targeting
        // defer.next[k] (instead of looping back to primary eh.lpad) keeps open-coded
        // defer unwind strictly acyclic (DAG). Without this, eh.lpad -> defer.unwind.run
        // -> invoke -> eh.lpad forms a synthetic EH loop (and, in $coro functions with a
        // suspend inside defer, an irreducible outer cycle via coro.after.k), which
        // triggers an LLVM 22 SimpleLoopUnswitchPass (-O3 nontrivial unswitch) bug that
        // synthesizes `poison` for live defer captures on the unswitched exit edge.
        llvm::Function* enterLpadFn = nullptr;
        llvm::DebugLoc lpadLoc;
        for (llvm::Instruction& I : *eh_lpad_bb) {
            if (!lpadLoc && I.getDebugLoc()) {
                lpadLoc = I.getDebugLoc();
            }
            if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                if (auto* CF = CI->getCalledFunction()) {
                    if (CF->getName() == "__llgo2_eh_enter_lpad") {
                        enterLpadFn = CF;
                    }
                }
            }
        }

        auto isSharedCoroInfra = [](llvm::StringRef n) -> bool {
            return n == "coro.save.common" || n == "coro.alloc.common" ||
                   n == "coro.save.body" || n == "coro.dispatch" ||
                   n == "coro.resume.common" || n == "coro.scrub.common";
        };
        auto isUnwindRunName = [](llvm::StringRef n) -> bool {
            return n.starts_with("defer.unwind.run") || n.starts_with("coro.defer.unwind.run");
        };
        auto isDeferNextName = [](llvm::StringRef n) -> bool {
            return n.starts_with("defer.next") || n.starts_with("coro.defer.next");
        };
        auto isDrainLoopName = [](llvm::StringRef n) -> bool {
            return n.starts_with("defer.drain.loop") || n.starts_with("coro.defer.drain.loop") ||
                   n.starts_with("eh.drain.loop");
        };
        auto isDrainRunName = [](llvm::StringRef n) -> bool {
            return n.starts_with("defer.unwind.run") || n.starts_with("coro.defer.unwind.run") ||
                   n.starts_with("eh.drain.call");
        };
        auto isDrainDoneName = [](llvm::StringRef n) -> bool {
            return n.starts_with("defer.drain.done") || n.starts_with("coro.defer.drain.done") ||
                   n.starts_with("eh.drain.done");
        };

        struct UnwindStage {
            llvm::BasicBlock* checkBB = nullptr;
            llvm::BasicBlock* runBB = nullptr;
            llvm::BasicBlock* targetBB = nullptr; // next_k (open-coded) or drainLoopBB (dynamic)
            bool isDrainLoop = false;
        };
        std::vector<UnwindStage> stages;
        std::unordered_map<llvm::BasicBlock*, int> bbToStage;

        if (eh_unwind_bb && eh_catch_slot && enterLpadFn) {
            // 1. Open-coded LIFO defer unwind chain: check_0 -> (run_0, next_0=check_1) -> ...
            std::unordered_set<llvm::BasicBlock*> visitedChecks;
            llvm::BasicBlock* curCheck = eh_unwind_bb;
            while (curCheck && visitedChecks.insert(curCheck).second) {
                auto* BI = llvm::dyn_cast_or_null<llvm::BranchInst>(curCheck->getTerminator());
                if (!BI || !BI->isConditional()) break;
                llvm::BasicBlock* runBB = BI->getSuccessor(0);
                llvm::BasicBlock* nextBB = BI->getSuccessor(1);
                if (!runBB || !nextBB || runBB == nextBB || runBB == curCheck || nextBB == curCheck ||
                    !isUnwindRunName(runBB->getName()) || !isDeferNextName(nextBB->getName())) {
                    break;
                }
                stages.push_back(UnwindStage{curCheck, runBB, nextBB, false});
                curCheck = nextBB;
            }

            if (!stages.empty()) {
                std::unordered_set<llvm::BasicBlock*> stageBoundaries;
                stageBoundaries.insert(eh_lpad_bb);
                if (eh_body_bb) stageBoundaries.insert(eh_body_bb);
                stageBoundaries.insert(eh_unwind_bb);
                for (const auto& st : stages) {
                    stageBoundaries.insert(st.checkBB);
                    stageBoundaries.insert(st.targetBB);
                }
                std::vector<std::unordered_set<llvm::BasicBlock*>> stageBBLists(stages.size());
                for (size_t si = 0; si < stages.size(); si++) {
                    std::vector<llvm::BasicBlock*> bfs;
                    if (!stageBoundaries.count(stages[si].runBB) && !prologueBBs.count(stages[si].runBB) &&
                        !isSharedCoroInfra(stages[si].runBB->getName())) {
                        stageBBLists[si].insert(stages[si].runBB);
                        bfs.push_back(stages[si].runBB);
                    }
                    while (!bfs.empty()) {
                        llvm::BasicBlock* cur = bfs.back();
                        bfs.pop_back();
                        if (auto* term = cur->getTerminator()) {
                            for (unsigned j = 0; j < term->getNumSuccessors(); j++) {
                                llvm::BasicBlock* succ = term->getSuccessor(j);
                                if (!succ || stageBoundaries.count(succ) || prologueBBs.count(succ) ||
                                    isSharedCoroInfra(succ->getName())) {
                                    continue;
                                }
                                if (stageBBLists[si].insert(succ).second) {
                                    bfs.push_back(succ);
                                }
                            }
                        }
                    }
                    // Verify SSA dominance safety for routing directly to targetBB (next_si):
                    // targetBB must have no PHINodes and no value defined in check_0..check_si
                    // may be used downstream of stage si.
                    llvm::BasicBlock* nextBB = stages[si].targetBB;
                    bool safe = !nextBB->empty() && !llvm::isa<llvm::PHINode>(nextBB->front());
                    for (llvm::BasicBlock* sbb : stageBBLists[si]) {
                        if (bbToStage.count(sbb)) {
                            safe = false;
                            break;
                        }
                    }
                    if (safe) {
                        for (size_t cj = 0; cj <= si && safe; cj++) {
                            for (const llvm::Instruction& I : *stages[cj].checkBB) {
                                if (I.isTerminator()) continue;
                                for (const llvm::User* U : I.users()) {
                                    const auto* UI = llvm::dyn_cast<llvm::Instruction>(U);
                                    if (!UI) continue;
                                    llvm::BasicBlock* UBB = const_cast<llvm::BasicBlock*>(UI->getParent());
                                    bool inPrefix = false;
                                    for (size_t pk = 0; pk <= si; pk++) {
                                        if (UBB == stages[pk].checkBB || stageBBLists[pk].count(UBB)) {
                                            inPrefix = true;
                                            break;
                                        }
                                    }
                                    if (!inPrefix) {
                                        safe = false;
                                        break;
                                    }
                                }
                                if (!safe) break;
                            }
                        }
                    }
                    if (safe) {
                        for (llvm::BasicBlock* sbb : stageBBLists[si]) {
                            bbToStage[sbb] = static_cast<int>(si);
                        }
                    }
                }
            } else {
                // 2. Dynamic defer drain loop: eh_unwind_bb -> drainLoopBB -> (drainRunBB, drainDoneBB).
                // Route throws inside drainRunBB to a dedicated eh.lpad.drain targeting drainLoopBB
                // (keeping primary eh.lpad acyclic) and disable LLVM loop unswitching on drainLoopBB.
                auto* ub = llvm::dyn_cast_or_null<llvm::BranchInst>(eh_unwind_bb->getTerminator());
                llvm::BasicBlock* drainLoopBB = (ub && ub->isUnconditional()) ? ub->getSuccessor(0) : nullptr;
                if (drainLoopBB && isDrainLoopName(drainLoopBB->getName()) &&
                    !drainLoopBB->empty() && !llvm::isa<llvm::PHINode>(drainLoopBB->front())) {
                    auto* lb = llvm::dyn_cast_or_null<llvm::BranchInst>(drainLoopBB->getTerminator());
                    if (lb && lb->isConditional()) {
                        llvm::BasicBlock* drainRunBB = lb->getSuccessor(0);
                        llvm::BasicBlock* drainDoneBB = lb->getSuccessor(1);
                        if (drainRunBB && drainDoneBB &&
                            isDrainRunName(drainRunBB->getName()) && isDrainDoneName(drainDoneBB->getName())) {
                            bool unwindSafe = true;
                            for (const llvm::Instruction& I : *eh_unwind_bb) {
                                if (I.isTerminator()) continue;
                                for (const llvm::User* U : I.users()) {
                                    const auto* UI = llvm::dyn_cast<llvm::Instruction>(U);
                                    if (UI && UI->getParent() != eh_unwind_bb) {
                                        unwindSafe = false;
                                        break;
                                    }
                                }
                                if (!unwindSafe) break;
                            }
                            if (unwindSafe) {
                                std::unordered_set<llvm::BasicBlock*> drainBBs;
                                std::vector<llvm::BasicBlock*> bfs;
                                drainBBs.insert(drainRunBB);
                                bfs.push_back(drainRunBB);
                                while (!bfs.empty()) {
                                    llvm::BasicBlock* cur = bfs.back();
                                    bfs.pop_back();
                                    if (auto* term = cur->getTerminator()) {
                                        for (unsigned j = 0; j < term->getNumSuccessors(); j++) {
                                            llvm::BasicBlock* succ = term->getSuccessor(j);
                                            if (!succ || succ == drainLoopBB || succ == drainDoneBB ||
                                                succ == eh_lpad_bb || succ == eh_unwind_bb || succ == eh_body_bb ||
                                                prologueBBs.count(succ) || isSharedCoroInfra(succ->getName())) {
                                                continue;
                                            }
                                            if (drainBBs.insert(succ).second) {
                                                bfs.push_back(succ);
                                            }
                                        }
                                    }
                                }
                                stages.push_back(UnwindStage{drainLoopBB, drainRunBB, drainLoopBB, true});
                                for (llvm::BasicBlock* dbb : drainBBs) {
                                    bbToStage[dbb] = 0;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Snapshot (CallInst*, stageIdx) before splitBasicBlock mutates basic block membership.
        std::vector<std::pair<llvm::CallInst*, int>> toConvert;
        size_t nonUnwindInvokes = 0;
        for (auto& BB : *llfn) {
            if (&BB == eh_lpad_bb || prologueBBs.count(&BB)) continue;
            int stageIdx = -1;
            if (auto it = bbToStage.find(&BB); it != bbToStage.end()) {
                stageIdx = it->second;
            }
            for (auto& I : BB) {
                auto* CI = llvm::dyn_cast<llvm::CallInst>(&I);
                if (!CI || CI->isInlineAsm() || CI->doesNotThrow()) continue;
                if (auto* CF = CI->getCalledFunction()) {
                    if (CF->isIntrinsic() || isNoThrowHelper(CF->getName())) continue;
                }
                toConvert.push_back({CI, stageIdx});
                if (stageIdx < 0) nonUnwindInvokes++;
            }
        }
        // If no call outside defer.unwind converts to an invoke (e.g. a pure-unsafe
        // debug.SetPanicOnFault body), keep primary eh.lpad alive so hardware fault
        // recovery still has a catch-all LSDA landingpad.
        if (nonUnwindInvokes == 0) {
            for (auto& item : toConvert) {
                item.second = -1;
            }
        }

        auto createStageLpad = [&](llvm::BasicBlock* targetBB, const llvm::Twine& name) -> llvm::BasicBlock* {
            auto& ctx = llfn->getContext();
            auto* ptrTy = llvm::PointerType::getUnqual(ctx);
            auto* i32Ty = llvm::Type::getInt32Ty(ctx);
            auto* lpadBB = llvm::BasicBlock::Create(ctx, name, llfn);
            llvm::IRBuilder<> lpb(lpadBB);
            if (lpadLoc) lpb.SetCurrentDebugLocation(lpadLoc);
            auto* lpTy = llvm::StructType::get(ctx, {ptrTy, i32Ty});
            auto* lp = lpb.CreateLandingPad(lpTy, 1, "eh.lp");
            // Empty filter clause (`filter [0 x ptr] zeroinitializer`) emits a negative
            // TypeInfo (-1) in the LSDA action table so `__llgo2_eh_personality` prefers
            // primary `eh.lpad` (`catch ptr null`, +1) for hardware fault recovery while
            // still catching throws inside defer unwind bodies.
            auto* emptyArrTy = llvm::ArrayType::get(ptrTy, 0);
            lp->addClause(llvm::ConstantArray::get(emptyArrTy, {}));
            llvm::Value* exPtr = lpb.CreateExtractValue(lp, {0}, "eh.ex");
            llvm::Value* selVal = lpb.CreateExtractValue(lp, {1}, "eh.sel");
            llvm::Function* faFn = llvm::Intrinsic::getOrInsertDeclaration(
                llfn->getParent(), llvm::Intrinsic::frameaddress, {ptrTy});
            llvm::Value* fpVal = lpb.CreateCall(faFn, {lpb.getInt32(0)});
            lpb.CreateCall(enterLpadFn, {eh_catch_slot, exPtr, fpVal, selVal});
            lpb.CreateBr(targetBB);
            return lpadBB;
        };

        std::vector<llvm::BasicBlock*> stageLpads(stages.size(), nullptr);
        for (const auto& [CI, stageIdx] : toConvert) {
            llvm::BasicBlock* BB = CI->getParent();
            llvm::BasicBlock* contBB = BB->splitBasicBlock(std::next(CI->getIterator()), "eh.cont");
            BB->getTerminator()->eraseFromParent();
            llvm::BasicBlock* unwindDest = eh_lpad_bb;
            if (stageIdx >= 0) {
                if (!stageLpads[static_cast<size_t>(stageIdx)]) {
                    const auto& st = stages[static_cast<size_t>(stageIdx)];
                    std::string lname = st.isDrainLoop
                        ? "eh.lpad.drain"
                        : ("eh.lpad.unwind." + std::to_string(stageIdx));
                    stageLpads[static_cast<size_t>(stageIdx)] = createStageLpad(st.targetBB, lname);
                }
                unwindDest = stageLpads[static_cast<size_t>(stageIdx)];
            }
            std::vector<llvm::Value*> callArgs(CI->arg_begin(), CI->arg_end());
            auto* II = llvm::InvokeInst::Create(
                CI->getFunctionType(),
                CI->getCalledOperand(),
                contBB,
                unwindDest,
                callArgs,
                CI->getName(),
                BB);
            II->setCallingConv(CI->getCallingConv());
            II->setAttributes(CI->getAttributes());
            II->setDebugLoc(CI->getDebugLoc());
            if (!CI->getType()->isVoidTy()) {
                CI->replaceAllUsesWith(II);
            }
            CI->eraseFromParent();
        }

        // For dynamic defer drain loops, attach !llvm.loop.unswitch.disable to all
        // backedge latches targeting drainLoopBB so SimpleLoopUnswitchPass never
        // unswitches a genuine EH drain loop.
        if (stages.size() == 1 && stages[0].isDrainLoop && stageLpads[0] != nullptr) {
            llvm::BasicBlock* drainLoopBB = stages[0].targetBB;
            auto& ctx = llfn->getContext();
            llvm::MDNode* disableUnswitch = llvm::MDNode::get(
                ctx, {llvm::MDString::get(ctx, "llvm.loop.unswitch.disable")});
            llvm::MDNode* loopID = llvm::MDNode::getDistinct(ctx, {nullptr, disableUnswitch});
            loopID->replaceOperandWith(0, loopID);
            for (llvm::BasicBlock* pred : llvm::predecessors(drainLoopBB)) {
                if (pred == eh_unwind_bb || prologueBBs.count(pred)) continue;
                if (auto* term = pred->getTerminator()) {
                    term->setMetadata(llvm::LLVMContext::MD_loop, loopID);
                }
            }
        }
    }
}

void finalize_sjlj_volatile_allocas(llvm::Function* llfn,
                                    llvm::AllocaInst* panic_frame_alloca,
                                    llvm::BasicBlock* eh_unwind_bb) {
    if (!llfn || llfn->empty() || !panic_frame_alloca) return;

    // Collect basic blocks reachable from eh_unwind_bb (the longjmp landing path).
    // Under C11 7.13.2.1p3 / LLVM returns_twice semantics, any non-volatile alloca
    // modified after setjmp (in defer.body) and read in defer.unwind (or reached
    // indirectly through an escaped stack address, e.g. stack-promoted slice backing
    // arrays or by-ref captured defer locals) would otherwise be constant-folded by
    // Mem2Reg/SROA/GVN along the direct entry->defer.unwind CFG edge!
    std::unordered_set<llvm::BasicBlock*> unwindReach;
    if (eh_unwind_bb) {
        std::vector<llvm::BasicBlock*> work;
        unwindReach.insert(eh_unwind_bb);
        work.push_back(eh_unwind_bb);
        while (!work.empty()) {
            llvm::BasicBlock* cur = work.back();
            work.pop_back();
            if (auto* term = cur->getTerminator()) {
                for (unsigned si = 0; si < term->getNumSuccessors(); si++) {
                    llvm::BasicBlock* succ = term->getSuccessor(si);
                    if (succ && unwindReach.insert(succ).second) {
                        work.push_back(succ);
                    }
                }
            }
        }
    }

    llvm::BasicBlock& entryBB = llfn->getEntryBlock();
    std::vector<llvm::AllocaInst*> volatileAllocas;
    for (auto& I : entryBB) {
        auto* AI = llvm::dyn_cast<llvm::AllocaInst>(&I);
        if (!AI || AI == panic_frame_alloca || AI->getMetadata("llgo2.no_gc_root")) continue;

        bool usedInUnwind = false;
        bool addrEscapes = false;
        std::vector<llvm::Value*> work{AI};
        std::unordered_set<llvm::Value*> seen{AI};
        while (!work.empty() && (!usedInUnwind || !addrEscapes)) {
            llvm::Value* V = work.back();
            work.pop_back();
            for (llvm::Use& U : V->uses()) {
                auto* Inst = llvm::dyn_cast<llvm::Instruction>(U.getUser());
                if (!Inst) {
                    addrEscapes = true;
                    continue;
                }
                if (eh_unwind_bb && unwindReach.count(Inst->getParent())) {
                    usedInUnwind = true;
                }
                if (llvm::isa<llvm::GetElementPtrInst>(Inst) ||
                    llvm::isa<llvm::BitCastInst>(Inst) ||
                    llvm::isa<llvm::AddrSpaceCastInst>(Inst)) {
                    if (seen.insert(Inst).second) work.push_back(Inst);
                } else if (auto* SI = llvm::dyn_cast<llvm::StoreInst>(Inst)) {
                    if (U.getOperandNo() == 0) addrEscapes = true;
                } else if (llvm::isa<llvm::LoadInst>(Inst)) {
                    // Direct load through alloca/GEP; handled by usedInUnwind check.
                } else if (auto* MI = llvm::dyn_cast<llvm::MemIntrinsic>(Inst)) {
                    (void)MI;
                } else if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(Inst)) {
                    auto id = II->getIntrinsicID();
                    if (id != llvm::Intrinsic::lifetime_start &&
                        id != llvm::Intrinsic::lifetime_end &&
                        id != llvm::Intrinsic::dbg_declare &&
                        id != llvm::Intrinsic::dbg_value) {
                        addrEscapes = true;
                    }
                } else {
                    // Call argument, PHI, Select, PtrToInt, ICmp, etc.
                    addrEscapes = true;
                }
            }
        }
        if (usedInUnwind || addrEscapes || !eh_unwind_bb) {
            volatileAllocas.push_back(AI);
        }
    }

    llvm::ConstantInt* trueVal = llvm::ConstantInt::getTrue(llfn->getContext());
    std::vector<llvm::Instruction*> toErase;
    for (llvm::AllocaInst* AI : volatileAllocas) {
        std::vector<llvm::Value*> work{AI};
        std::unordered_set<llvm::Value*> seen{AI};
        while (!work.empty()) {
            llvm::Value* V = work.back();
            work.pop_back();
            for (llvm::Use& U : V->uses()) {
                auto* Inst = llvm::dyn_cast<llvm::Instruction>(U.getUser());
                if (!Inst) continue;
                if (llvm::isa<llvm::GetElementPtrInst>(Inst) ||
                    llvm::isa<llvm::BitCastInst>(Inst) ||
                    llvm::isa<llvm::AddrSpaceCastInst>(Inst)) {
                    if (seen.insert(Inst).second) work.push_back(Inst);
                } else if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(Inst)) {
                    LI->setVolatile(true);
                } else if (auto* SI = llvm::dyn_cast<llvm::StoreInst>(Inst)) {
                    if (U.getOperandNo() == 1) SI->setVolatile(true);
                } else if (auto* MI = llvm::dyn_cast<llvm::MemIntrinsic>(Inst)) {
                    MI->setVolatile(trueVal);
                } else if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(Inst)) {
                    auto id = II->getIntrinsicID();
                    if (id == llvm::Intrinsic::lifetime_start || id == llvm::Intrinsic::lifetime_end) {
                        toErase.push_back(II);
                    }
                }
            }
        }
    }
    for (llvm::Instruction* I : toErase) {
        I->eraseFromParent();
    }
}

} // namespace llgo2
