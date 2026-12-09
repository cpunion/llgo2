#include "cshim_internal.h"
#include "llvm/IR/MDBuilder.h"

#include <functional>

namespace llgo2 {

static llvm::Value* unwrap_direct_iface_val(llvm::IRBuilder<>& builder, UnitLowering& ul,
                                            llvm::PointerType* ptrTy, llvm::Value* val) {
    llvm::Value* cur = val;
    for (int depth = 0; cur && depth < 16; depth++) {
        llvm::Type* t = cur->getType();
        if (t->isArrayTy() && t->getArrayNumElements() == 1) {
            cur = builder.CreateExtractValue(cur, {0});
        } else if (t->isStructTy() && t->getStructNumElements() == 1) {
            cur = builder.CreateExtractValue(cur, {0});
        } else {
            break;
        }
    }
    if (!cur) return llvm::ConstantPointerNull::get(ptrTy);
    if (cur->getType()->isPointerTy()) return cur;
    return ul.coerceValue(builder, cur, ptrTy, false);
}

static llvm::Value* wrap_direct_iface_val(llvm::IRBuilder<>& builder, UnitLowering& ul,
                                          llvm::Type* targetTy, llvm::Value* dataPtr) {
    llvm::SmallVector<llvm::Type*, 8> chain;
    llvm::Type* curTy = targetTy;
    for (int depth = 0; curTy && depth < 16; depth++) {
        if (curTy->isArrayTy() && curTy->getArrayNumElements() == 1) {
            chain.push_back(curTy);
            curTy = curTy->getArrayElementType();
        } else if (curTy->isStructTy() && curTy->getStructNumElements() == 1) {
            chain.push_back(curTy);
            curTy = curTy->getStructElementType(0);
        } else {
            break;
        }
    }
    llvm::Value* v = (curTy && curTy->isPointerTy())
        ? dataPtr
        : (curTy ? ul.coerceValue(builder, dataPtr, curTy, false) : dataPtr);
    for (size_t i = chain.size(); i > 0; i--) {
        v = builder.CreateInsertValue(llvm::UndefValue::get(chain[i - 1]), v, {0});
    }
    return v;
}

void emit_make_interface(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto* llfn = fctx.llfn;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    auto& llvals = fctx.llvals;
    auto& exitBBs = fctx.exitBBs;
    uint32_t bi = fctx.bi;

    uint32_t valId = fctx.arg_of(wv, 0);
    llvm::Value* val = llvals[valId];
    if (wv.aux_int == -2 && val && val->getType() == ul.ifaceStructTy()) {
        // Non-empty interface -> empty interface (any): unwrap itab.Type (slot 1) -> *abi.Type.
        llvm::Value* vt = builder.CreateExtractValue(val, {0});
        llvm::Value* dp = builder.CreateExtractValue(val, {1});
        llvm::Value* nonNull = builder.CreateICmpNE(vt, llvm::ConstantPointerNull::get(ptrTy));
        auto* ldBB = llvm::BasicBlock::Create(sess->ctx, "i2e.ld", llfn);
        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "i2e.join", llfn);
        llvm::BasicBlock* curBB = builder.GetInsertBlock();
        builder.CreateCondBr(nonNull, ldBB, joinBB);
        builder.SetInsertPoint(ldBB);
        llvm::Value* rtSlot = builder.CreateInBoundsGEP(
            ptrTy, vt, llvm::ConstantInt::get(ul.wordIntTy(), 1));
        llvm::Value* rtPtr = builder.CreateLoad(ptrTy, rtSlot);
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(joinBB);
        exitBBs[bi] = joinBB;
        auto* rtPhi = builder.CreatePHI(ptrTy, 2);
        rtPhi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), curBB);
        rtPhi->addIncoming(rtPtr, ldBB);
        llvm::Value* iv = llvm::UndefValue::get(ul.ifaceStructTy());
        iv = builder.CreateInsertValue(iv, rtPhi, {0});
        iv = builder.CreateInsertValue(iv, dp, {1});
        llvals[vid] = iv;
        return;
    }
    if (wv.aux_int == -3 && val && val->getType() == ul.ifaceStructTy()) {
        // Non-empty interface -> narrower non-empty interface (nil-safe).
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* vt = builder.CreateExtractValue(val, {0});
        llvm::Value* dp = builder.CreateExtractValue(val, {1});
        std::vector<std::string> reqNames;
        if (!wv.aux_sym.empty()) {
            size_t pos = 0;
            while (pos <= wv.aux_sym.size()) {
                size_t comma = wv.aux_sym.find(',', pos);
                if (comma == std::string::npos) {
                    reqNames.push_back(wv.aux_sym.substr(pos));
                    break;
                }
                reqNames.push_back(wv.aux_sym.substr(pos, comma - pos));
                pos = comma + 1;
            }
        }
        llvm::Constant* reqNamesGV = llvm::ConstantPointerNull::get(ptrTy);
        llvm::Constant* reqLensGV = llvm::ConstantPointerNull::get(ptrTy);
        if (!reqNames.empty()) {
            std::vector<llvm::Constant*> nptrs, nlens;
            for (const auto& rn : reqNames) {
                nptrs.push_back(fctx.getOrMakeCStrGV(rn, ".ic.m"));
                nlens.push_back(llvm::ConstantInt::get(i64Ty, rn.size()));
            }
            auto* pArrTy = llvm::ArrayType::get(ptrTy, nptrs.size());
            reqNamesGV = new llvm::GlobalVariable(mod, pArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(pArrTy, nptrs), ".ic.names");
            auto* lArrTy = llvm::ArrayType::get(i64Ty, nlens.size());
            reqLensGV = new llvm::GlobalVariable(mod, lArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(lArrTy, nlens), ".ic.lens");
        }
        auto* outIface = fctx.getScratchAlloca(ul.ifaceStructTy());
        builder.CreateStore(llvm::Constant::getNullValue(ul.ifaceStructTy()), outIface);
        llvm::Value* nonNull = builder.CreateICmpNE(vt, llvm::ConstantPointerNull::get(ptrTy));
        auto* cvtBB = llvm::BasicBlock::Create(sess->ctx, "i2i.cvt", llfn);
        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "i2i.join", llfn);
        builder.CreateCondBr(nonNull, cvtBB, joinBB);
        builder.SetInsertPoint(cvtBB);
        llvm::Value* rtSlot = builder.CreateInBoundsGEP(
            ptrTy, vt, llvm::ConstantInt::get(ul.wordIntTy(), 1));
        llvm::Value* rtPtr = builder.CreateLoad(ptrTy, rtSlot);
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_assert"), {
            rtPtr, dp, reqNamesGV, reqLensGV,
            llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(reqNames.size())),
            outIface,
        });
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(joinBB);
        exitBBs[bi] = joinBB;
        llvals[vid] = builder.CreateLoad(ul.ifaceStructTy(), outIface);
        return;
    }
    llvm::Value* dataPtr = nullptr;
    uint32_t boxTid = (valId < wf.values.size()) ? wf.values[valId].type : 0;
    bool directIface = is_direct_iface_type(ul, boxTid);
    bool stackBox = !fctx.is_resume_fn && ((wv.flags & FlagStackBox) != 0);
    if (directIface) {
        if (fctx.elidedCopyLoad[valId]) {
            llvm::Value* srcPtr = llvals[fctx.arg_of(wf.values[valId], 0)];
            dataPtr = srcPtr ? static_cast<llvm::Value*>(builder.CreateLoad(ptrTy, srcPtr)) : llvm::ConstantPointerNull::get(ptrTy);
        } else if (val && val->getType()->isPointerTy()) {
            dataPtr = val;
        } else if (val) {
            dataPtr = unwrap_direct_iface_val(builder, ul, ptrTy, val);
        } else {
            dataPtr = llvm::ConstantPointerNull::get(ptrTy);
        }
    } else if (fctx.elidedCopyLoad[valId]) {
        llvm::Value* srcPtr = llvals[fctx.arg_of(wf.values[valId], 0)];
        uint32_t vtid = wf.values[valId].type;
        llvm::Type* ldTy = ul.toLLVMType(vtid);
        int64_t sz = (ldTy && ldTy->isSized())
            ? static_cast<int64_t>(mod.getDataLayout().getTypeAllocSize(ldTy)) : 8;
        if (sz <= 0) sz = 8;
        int64_t pd = (vtid < ul.types.size()) ? ul.types[vtid].ptr_data : 0;
        uint64_t bm = (vtid < ul.types.size()) ? ul.types[vtid].bitmap : 0;
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        if (stackBox && ldTy && ldTy->isSized()) {
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            dataPtr = eb.CreateAlloca(ldTy);
            if (pd > 0) {
                eb.CreateStore(llvm::Constant::getNullValue(ldTy), dataPtr);
            }
            if (srcPtr) {
                builder.CreateMemMove(dataPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1),
                    llvm::ConstantInt::get(i64Ty, sz));
            }
        } else {
            if (pd == 0) {
                dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_alloc"), {
                    llvm::ConstantInt::get(i64Ty, sz),
                });
            } else {
                dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_alloc_gc"), {
                    llvm::ConstantInt::get(i64Ty, sz),
                    llvm::ConstantInt::get(i64Ty, pd),
                    llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(bm)),
                });
            }
            if (srcPtr) {
                if (pd > 0) {
                    emit_wb_memmove(fctx, dataPtr, srcPtr, llvm::ConstantInt::get(i64Ty, sz));
                } else {
                    builder.CreateMemMove(dataPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1),
                        llvm::ConstantInt::get(i64Ty, sz));
                }
            }
        }
    } else if (val && val->getType()->isPointerTy()) {
        dataPtr = val;
    } else if (val) {
        uint32_t vtid = wf.values[valId].type;
        uint8_t vkind = (vtid < ul.types.size()) ? ul.types[vtid].kind : 0;
        int64_t sz = (vtid < ul.types.size()) ? ul.types[vtid].size : 8;
        if (sz <= 0) sz = 8;
        int64_t pd = (vtid < ul.types.size()) ? ul.types[vtid].ptr_data : 0;
        uint64_t bm = (vtid < ul.types.size()) ? ul.types[vtid].bitmap : 0;
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto getStaticU64Table = [&]() -> llvm::GlobalVariable* {
            auto* arrTy = llvm::ArrayType::get(i64Ty, 256);
            auto* gv = mod.getGlobalVariable("__llgo2_staticuint64s");
            if (!gv) {
                gv = new llvm::GlobalVariable(
                    mod, arrTy, true, llvm::GlobalValue::ExternalLinkage, nullptr, "__llgo2_staticuint64s");
            }
            return gv;
        };
        auto getZeroVal64 = [&]() -> llvm::GlobalVariable* {
            auto* arrTy = llvm::ArrayType::get(i64Ty, 8);
            auto* gv = mod.getGlobalVariable("__llgo2_zero_val64");
            if (!gv) {
                gv = new llvm::GlobalVariable(
                    mod, arrTy, true, llvm::GlobalValue::ExternalLinkage, nullptr, "__llgo2_zero_val64");
            }
            return gv;
        };
        bool isSmallIntKind = (vkind == TypeInt || vkind == TypeInt8 || vkind == TypeInt16 ||
                               vkind == TypeInt32 || vkind == TypeInt64 ||
                               vkind == TypeUint || vkind == TypeUint16 ||
                               vkind == TypeUint32 || vkind == TypeUint64 || vkind == TypeUintptr);
        if (auto* cVal = llvm::dyn_cast<llvm::Constant>(val);
            cVal && cVal->isNullValue() && sz <= 64) {
            // Compile-time zero value <= 64 B: zero-alloc immutable table.
            dataPtr = getZeroVal64();
        } else if (auto* cVal = llvm::dyn_cast<llvm::Constant>(val);
                   cVal && !llvm::isa<llvm::UndefValue>(cVal) && val->getType()->isSized() && !ul.is_wasm) {
            // Compile-time constant value (string literals, ints, floats, const structs):
            // Go interface payloads are immutable, so emit a read-only unnamed_addr constant
            // global (0 heap allocs, 0 write barriers, ~100 B smaller per panic("const")!).
            auto* constGV = new llvm::GlobalVariable(
                mod, val->getType(), /*isConstant=*/true,
                llvm::GlobalValue::PrivateLinkage, cVal, ".box.c");
            constGV->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
            constGV->setAlignment(llvm::Align(8));
            dataPtr = constGV;
        } else if ((vkind == TypeBool || vkind == TypeUint8) && val->getType()->isIntegerTy()) {
            // bool / uint8 (0..255): unconditional zero-alloc lookup in staticuint64s[256].
            llvm::Value* idx = builder.CreateZExtOrTrunc(val, i64Ty);
            dataPtr = builder.CreateInBoundsGEP(i64Ty, getStaticU64Table(), idx);
        } else if (stackBox && val->getType()->isSized()) {
            // Proven non-escaping value boxing: stack alloca (0 heap alloc, 0 WB).
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            dataPtr = eb.CreateAlloca(val->getType());
            if (pd > 0) {
                eb.CreateStore(llvm::Constant::getNullValue(val->getType()), dataPtr);
            }
            builder.CreateStore(val, dataPtr);
        } else if (isSmallIntKind && val->getType()->isIntegerTy() && sz <= 8) {
            // Integer boxing: zero-alloc fast path for values in [0, 255] (matching Go convT64).
            bool isSigned = (vkind == TypeInt || vkind == TypeInt8 || vkind == TypeInt16 ||
                             vkind == TypeInt32 || vkind == TypeInt64);
            llvm::Value* ext = isSigned ? builder.CreateSExtOrTrunc(val, i64Ty)
                                        : builder.CreateZExtOrTrunc(val, i64Ty);
            llvm::Value* inRange = builder.CreateICmpULT(ext, llvm::ConstantInt::get(i64Ty, 256));
            auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "box.u64.fast", llfn);
            auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "box.u64.slow", llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "box.u64.join", llfn);
            builder.CreateCondBr(inRange, fastBB, slowBB);
            builder.SetInsertPoint(fastBB);
            llvm::Value* fastPtr = builder.CreateInBoundsGEP(i64Ty, getStaticU64Table(), ext);
            builder.CreateBr(joinBB);
            builder.SetInsertPoint(slowBB);
            llvm::Value* slowPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_alloc"), {
                llvm::ConstantInt::get(i64Ty, sz),
            });
            builder.CreateStore(val, slowPtr);
            builder.CreateBr(joinBB);
            builder.SetInsertPoint(joinBB);
            exitBBs[bi] = joinBB;
            auto* phi = builder.CreatePHI(ptrTy, 2);
            phi->addIncoming(fastPtr, fastBB);
            phi->addIncoming(slowPtr, slowBB);
            dataPtr = phi;
        } else {
            if (pd == 0) {
                dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_alloc"), {
                    llvm::ConstantInt::get(i64Ty, sz),
                });
                builder.CreateStore(val, dataPtr);
            } else {
                dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_alloc_gc"), {
                    llvm::ConstantInt::get(i64Ty, sz),
                    llvm::ConstantInt::get(i64Ty, pd),
                    llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(bm)),
                });
                emit_wb_store(fctx, dataPtr, val, false);
            }
        }
    } else {
        dataPtr = llvm::ConstantPointerNull::get(ptrTy);
    }
    llvm::Value* vtPtr = llvm::ConstantPointerNull::get(ptrTy);
    if (wv.aux_int >= 0 && static_cast<size_t>(wv.aux_int) < ul.vtables.size() && ul.vtables[wv.aux_int]) {
        size_t vi = static_cast<size_t>(wv.aux_int);
        vtPtr = ul.vtables[vi];
        if (vi < fctx.vtable_method_regs.size() && fctx.vtable_method_regs[vi].numMethods > 0) {
            const auto& mr = fctx.vtable_method_regs[vi];
            // Register live boxed type's methods & PtrToThis once at startup in
            // __llgo2_pkg_ctor (avoids emitting redundant runtime calls at every boxing site).
            ul.method_rtype_regs.push_back(mr);
            if (auto pit = ul.ptr_elem_by_rtype.find(mr.rtypePtr); pit != ul.ptr_elem_by_rtype.end()) {
                ul.ptr_rtype_regs.push_back({pit->second, mr.rtypePtr});
            }
        }
    }
    llvm::Value* iv = llvm::UndefValue::get(ul.ifaceStructTy());
    iv = builder.CreateInsertValue(iv, vtPtr, {0});
    iv = builder.CreateInsertValue(iv, dataPtr, {1});
    llvals[vid] = iv;
}

void emit_iface_invoke(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, const WireBlock& wb) {
    auto* sess = fctx.sess;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto* llfn = fctx.llfn;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    auto& llvals = fctx.llvals;
    auto& exitBBs = fctx.exitBBs;
    uint32_t bi = fctx.bi;

    uint32_t ifaceId = fctx.arg_of(wv, 0);
    llvm::Value* iv = llvals[ifaceId];
    llvm::Value* vtPtr = builder.CreateExtractValue(iv, {0});
    llvm::Value* dataPtr = builder.CreateExtractValue(iv, {1});
    if ((wv.flags & FlagNonNil) == 0) {
        llvm::Value* isNull = builder.CreateICmpEQ(vtPtr, llvm::ConstantPointerNull::get(ptrTy));
        auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "iface.nil.trap", llfn);
        auto* okBB = llvm::BasicBlock::Create(sess->ctx, "iface.nil.ok", llfn);
        builder.CreateCondBr(isNull, trapBB, okBB);
        builder.SetInsertPoint(trapBB);
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
        builder.CreateUnreachable();
        builder.SetInsertPoint(okBB);
        exitBBs[bi] = okBB;
    }
    llvm::Value* slotPtr = builder.CreateInBoundsGEP(
        ptrTy, vtPtr, llvm::ConstantInt::get(ul.wordIntTy(), wv.aux_int + 3));
    llvm::Value* fnPtr = builder.CreateLoad(ptrTy, slotPtr);
    uint32_t sigTid = 0;
    uint32_t ifaceTid = wf.values[ifaceId].type;
    if (ifaceTid < ul.types.size() && wv.aux_int >= 0 &&
        static_cast<size_t>(wv.aux_int) < ul.types[ifaceTid].fields.size()) {
        sigTid = ul.types[ifaceTid].fields[static_cast<size_t>(wv.aux_int)].type;
    }
    llvm::Type* ifSRetTy = nullptr;
    std::vector<llvm::Type*> ifIndirectTys;
    auto* fty = ul.signatureToLLVMFuncType(sigTid, true, &ifSRetTy, &ifIndirectTys);
    std::vector<llvm::Value*> cargs;
    llvm::Value* ifSRetPtr = nullptr;
    unsigned argBase = 1;
    if (ifSRetTy != nullptr) {
        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
        ifSRetPtr = eb.CreateAlloca(ifSRetTy);
        cargs.push_back(ifSRetPtr);
        argBase = 2;
    }
    cargs.push_back(dataPtr);
    uint16_t n_args = wv.arg_len >= 2 ? wv.arg_len - 2 : 0;
    for (uint16_t k = 0; k < n_args && (k + argBase) < fty->getNumParams(); k++) {
        uint32_t aid = fctx.arg_of(wv, 1 + k);
        unsigned pi = k + argBase;
        llvm::Type* indTy = (pi < ifIndirectTys.size()) ? ifIndirectTys[pi] : nullptr;
        cargs.push_back(marshal_go_call_arg(fctx, aid, fty->getParamType(pi), indTy));
    }
    llvm::CallInst* ci = builder.CreateCall(fty, fnPtr, cargs);
    if (!fctx.is_tail_wrapper) {
        ci->setTailCallKind(llvm::CallInst::TCK_NoTail);
    }
    if (ifSRetTy != nullptr) {
        ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, ifSRetTy));
    }
    // M28: Tag non-empty interface calls with canonical method-set+signature key
    // when emitting ThinLTO bitcode so llgo2_run_thinlto can perform 100%-sound
    // guarded whole-program devirtualization (monomorphic & bimorphic).
    if (fctx.opts && fctx.opts->emit_bitcode && !ul.is_wasm && !ul.is_embedded &&
        ifaceTid < ul.types.size() && ul.types[ifaceTid].kind == TypeInterface &&
        !ul.types[ifaceTid].fields.empty() && wv.aux_int >= 0) {
        std::string wpdKey;
        const auto& mfds = ul.types[ifaceTid].fields;
        for (size_t mi = 0; mi < mfds.size(); mi++) {
            if (mi > 0) wpdKey.push_back(';');
            wpdKey += mfds[mi].name;
            wpdKey.push_back('(');
            uint32_t msig = mfds[mi].type;
            if (msig > 0 && msig < ul.types.size()) {
                bool firstOut = true;
                for (const auto& pfd : ul.types[msig].fields) {
                    uint8_t pk = (pfd.type > 0 && pfd.type < ul.types.size()) ? ul.types[pfd.type].kind : 0;
                    if (pfd.offset == 0) {
                        wpdKey += std::to_string(static_cast<unsigned>(pk));
                        wpdKey.push_back(',');
                    } else {
                        if (firstOut) {
                            wpdKey += "->";
                            firstOut = false;
                        }
                        wpdKey += std::to_string(static_cast<unsigned>(pk));
                        wpdKey.push_back(',');
                    }
                }
            }
            wpdKey.push_back(')');
        }
        wpdKey.push_back('#');
        wpdKey += std::to_string(wv.aux_int);
        ci->setMetadata("llgo2.iface", llvm::MDNode::get(sess->ctx, {llvm::MDString::get(sess->ctx, wpdKey)}));
    }
    if (!ul.is_wasm && !fctx.eh_lpad_bb && !fctx.coro_has_defer && ifSRetTy == nullptr &&
        wf.name.find("$prom$") != std::string::npos && str_ends_with(wf.name, "$iface") &&
        fty == llfn->getFunctionType() &&
        wb.term == TermReturn && !wb.values.empty() && vid == wb.values.back() &&
        (fty->getReturnType()->isVoidTy() || wb.ret_val == vid)) {
        // Use TCK_Tail (not TCK_MustTail): on x86-64 SysV/Win64, multi-value
        // struct returns >16B (e.g. io.Reader.Read -> (int, error)) are lowered
        // to implicit sret by X86ISelLowering, where `musttail` aborts LLVM.
        ci->setTailCallKind(llvm::CallInst::TCK_Tail);
    }
    if (ifSRetTy != nullptr) {
        if (fctx.valDataUseCount[vid] > 0) {
            fctx.callSRetSlot[vid] = ifSRetPtr;
            if (fctx.sretNeedsVal[vid]) {
                llvals[vid] = builder.CreateLoad(ifSRetTy, ifSRetPtr);
            }
        }
    } else if (!fty->getReturnType()->isVoidTy()) {
        llvals[vid] = ci;
    }
}

void emit_type_assert(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto* llfn = fctx.llfn;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    auto& llvals = fctx.llvals;
    auto& exitBBs = fctx.exitBBs;
    uint32_t bi = fctx.bi;

    uint32_t ivId = fctx.arg_of(wv, 0);
    llvm::Value* iv = llvals[ivId];
    llvm::Value* vtPtr = builder.CreateExtractValue(iv, {0});
    llvm::Value* dataPtr = builder.CreateExtractValue(iv, {1});
    bool commaOk = (wv.aux_sym == "ok" || wv.aux_sym.rfind("ok|", 0) == 0);
    bool isIfaceAssert = (wv.aux_int == -1);
    llvm::Type* targetTy = lty;
    if (commaOk && lty->isStructTy() && lty->getStructNumElements() >= 2) {
        targetTy = lty->getStructElementType(0);
    }
    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
    uint32_t srcIfaceTid = wf.values[ivId].type;
    bool srcIsEmpty = (srcIfaceTid < ul.types.size() && ul.types[srcIfaceTid].fields.empty());

    std::function<std::string(uint32_t, int)> taTypeName = [&](uint32_t tid, int depth) -> std::string {
        if (tid == 0 || tid >= ul.types.size() || depth > 6) return "interface {}";
        const auto& td = ul.types[tid];
        if (!td.name.empty()) {
            std::string s;
            for (size_t i = 0; i < td.name.size(); ) {
                if (i + 1 < td.name.size() && td.name[i] == '#' && td.name[i + 1] == '$') {
                    i += 2;
                    while (i < td.name.size() && ((td.name[i] >= '0' && td.name[i] <= '9') || td.name[i] == '_')) i++;
                } else {
                    s.push_back(td.name[i++]);
                }
            }
            size_t prefixEnd = 0;
            while (prefixEnd < s.size() && (s[prefixEnd] == '*' || s[prefixEnd] == '[' || s[prefixEnd] == ']')) prefixEnd++;
            size_t headEnd = s.find('[', prefixEnd);
            if (headEnd == std::string::npos) headEnd = s.size();
            size_t sep = s.find('\x1f', prefixEnd);
            if (sep != std::string::npos && sep < headEnd) {
                return s.substr(0, prefixEnd) + s.substr(sep + 1);
            }
            size_t dot = s.rfind('.', headEnd == 0 ? 0 : headEnd - 1);
            if (dot != std::string::npos && dot >= prefixEnd) {
                size_t slash = s.rfind('/', dot);
                if (slash != std::string::npos && slash >= prefixEnd) {
                    return s.substr(0, prefixEnd) + s.substr(slash + 1);
                }
            }
            return s;
        }
        switch (td.kind) {
            case TypeBool: return "bool";
            case TypeInt: return "int";
            case TypeInt8: return "int8";
            case TypeInt16: return "int16";
            case TypeInt32: return "int32";
            case TypeInt64: return "int64";
            case TypeUint: return "uint";
            case TypeUint8: return "uint8";
            case TypeUint16: return "uint16";
            case TypeUint32: return "uint32";
            case TypeUint64: return "uint64";
            case TypeUintptr: return "uintptr";
            case TypeFloat32: return "float32";
            case TypeFloat64: return "float64";
            case TypeComplex64: return "complex64";
            case TypeComplex128: return "complex128";
            case TypeString: return "string";
            case TypeUnsafePtr: return "unsafe.Pointer";
            case TypePointer: return "*" + taTypeName(td.elem, depth + 1);
            case TypeSlice: return "[]" + taTypeName(td.elem, depth + 1);
            case TypeArray: return "[" + std::to_string(td.length) + "]" + taTypeName(td.elem, depth + 1);
            case TypeMap: return "map[" + taTypeName(td.key, depth + 1) + "]" + taTypeName(td.elem, depth + 1);
            case TypeChan: {
                int64_t dir = (td.length >= 1 && td.length <= 3) ? td.length : 3;
                std::string pfx = (dir == 1) ? "<-chan " : (dir == 2) ? "chan<- " : "chan ";
                return pfx + taTypeName(td.elem, depth + 1);
            }
            case TypeSignature: {
                size_t lastParam = td.fields.size();
                for (size_t i = 0; i < td.fields.size(); i++) {
                    if (td.fields[i].offset == 0) lastParam = i;
                }
                std::string ps, rs;
                size_t rc = 0;
                for (size_t i = 0; i < td.fields.size(); i++) {
                    const auto& fd = td.fields[i];
                    std::string ft;
                    if (td.length != 0 && i == lastParam) {
                        if (fd.type > 0 && fd.type < ul.types.size() && ul.types[fd.type].kind == TypeSlice) {
                            ft = "..." + taTypeName(ul.types[fd.type].elem, depth + 1);
                        } else {
                            ft = taTypeName(fd.type, depth + 1);
                            if (ft.rfind("[]", 0) == 0) ft = "..." + ft.substr(2);
                        }
                    } else {
                        ft = taTypeName(fd.type, depth + 1);
                    }
                    if (fd.offset == 0) {
                        if (!ps.empty()) ps += ", ";
                        ps += ft;
                    } else {
                        if (!rs.empty()) rs += ", ";
                        rs += ft;
                        rc++;
                    }
                }
                std::string s = "func(" + ps + ")";
                if (rc == 1) s += " " + rs;
                else if (rc > 1) s += " (" + rs + ")";
                return s;
            }
            case TypeInterface: {
                if (td.fields.empty()) return "interface {}";
                std::string s = "interface { ";
                for (size_t i = 0; i < td.fields.size(); i++) {
                    if (i > 0) s += "; ";
                    s += bare_field_name(td.fields[i].name);
                    if (td.fields[i].type > 0 && td.fields[i].type < ul.types.size()) {
                        std::string sig = taTypeName(td.fields[i].type, depth + 1);
                        if (sig.rfind("func", 0) == 0) sig = sig.substr(4);
                        s += sig;
                    }
                }
                return s + " }";
            }
            case TypeStruct: {
                if (td.fields.empty()) return "struct {}";
                std::string s = "struct { ";
                for (size_t i = 0; i < td.fields.size(); i++) {
                    if (i > 0) s += "; ";
                    std::string fn = bare_field_name(td.fields[i].name);
                    if (!td.fields[i].embedded && !fn.empty()) {
                        s += fn + " ";
                    }
                    s += taTypeName(td.fields[i].type, depth + 1);
                    if (!td.fields[i].tag.empty()) {
                        s += " `" + td.fields[i].tag + "`";
                    }
                }
                return s + " }";
            }
            default: return "interface {}";
        }
    };
    auto makeCStrGV = [&](const std::string& s) -> llvm::Constant* {
        return fctx.getOrMakeCStrGV(s, ".ta.s");
    };
    uint32_t dstTidForMsg = wv.type;
    if (commaOk && dstTidForMsg < ul.types.size() && ul.types[dstTidForMsg].kind == TypeTuple &&
        !ul.types[dstTidForMsg].fields.empty()) {
        dstTidForMsg = ul.types[dstTidForMsg].fields[0].type;
    }

    if (isIfaceAssert) {
        std::string reqList = wv.aux_sym;
        if (reqList.rfind("ok|", 0) == 0) reqList = reqList.substr(3);
        if (reqList.rfind("iface:", 0) == 0) reqList = reqList.substr(6);
        std::vector<std::string> reqNames;
        if (!reqList.empty()) {
            size_t pos = 0;
            while (pos <= reqList.size()) {
                size_t comma = reqList.find(',', pos);
                if (comma == std::string::npos) {
                    reqNames.push_back(reqList.substr(pos));
                    break;
                }
                reqNames.push_back(reqList.substr(pos, comma - pos));
                pos = comma + 1;
            }
        }
        llvm::Constant* reqNamesGV = llvm::ConstantPointerNull::get(ptrTy);
        llvm::Constant* reqLensGV = llvm::ConstantPointerNull::get(ptrTy);
        if (!reqNames.empty()) {
            std::vector<llvm::Constant*> nptrs, nlens;
            for (size_t k = 0; k < reqNames.size(); k++) {
                nptrs.push_back(fctx.getOrMakeCStrGV(reqNames[k], ".ta.m"));
                nlens.push_back(llvm::ConstantInt::get(i64Ty, reqNames[k].size()));
            }
            auto* pArrTy = llvm::ArrayType::get(ptrTy, nptrs.size());
            reqNamesGV = new llvm::GlobalVariable(mod, pArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(pArrTy, nptrs), ".ta.names");
            auto* lArrTy = llvm::ArrayType::get(i64Ty, nlens.size());
            reqLensGV = new llvm::GlobalVariable(mod, lArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(lArrTy, nlens), ".ta.lens");
        }
        llvm::Value* okVal = nullptr;
        llvm::Value* rtVal = nullptr;
        llvm::Value* outVal = nullptr;
        auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
        llvm::Constant* nullIface = llvm::Constant::getNullValue(ul.ifaceStructTy());

        bool isInitFn = wf.name.size() >= 5 &&
            (wf.name.compare(wf.name.size() - 5, 5, ".init") == 0 ||
             wf.name.find(".init.") != std::string::npos);
        if (!ul.is_wasm && !ul.is_embedded && !reqNames.empty() && !isInitFn) {
            // Lock-free 2-entry call-site PIC ([rt0, vt0, rt1, vt1]): handles both positive
            // and negative interface assertions (e.g. io.StringWriter, io.WriterTo, ExtraIface)
            // in ~4 instructions with zero runtime call after warmup!
            auto* picArrTy = llvm::ArrayType::get(ptrTy, 4);
            auto* picGV = new llvm::GlobalVariable(
                mod, picArrTy, false, llvm::GlobalValue::PrivateLinkage,
                llvm::ConstantAggregateZero::get(picArrTy), ".ta.pic");
            picGV->setAlignment(llvm::Align(32));
            llvm::Value* negSentinel = llvm::ConstantExpr::getIntToPtr(
                llvm::ConstantInt::get(ul.wordIntTy(), 1), ptrTy);

            llvm::Value* nonNull = builder.CreateICmpNE(vtPtr, llvm::ConstantPointerNull::get(ptrTy));
            auto* chk0BB = llvm::BasicBlock::Create(sess->ctx, "ta.pic0", llfn);
            auto* chk1BB = llvm::BasicBlock::Create(sess->ctx, "ta.pic1", llfn);
            auto* hitBB = llvm::BasicBlock::Create(sess->ctx, "ta.hit", llfn);
            auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "ta.slow", llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ta.join", llfn);
            llvm::BasicBlock* entryBB = builder.GetInsertBlock();
            builder.CreateCondBr(nonNull, chk0BB, joinBB);

            llvm::MDBuilder mdb(sess->ctx);
            auto* hotWeights = mdb.createBranchWeights(2000, 1);

            builder.SetInsertPoint(chk0BB);
            llvm::Value* rtypePtr = srcIsEmpty ? vtPtr : builder.CreateLoad(
                ptrTy, builder.CreateInBoundsGEP(ptrTy, vtPtr, llvm::ConstantInt::get(ul.wordIntTy(), 1)));
            llvm::Value* rt0Ptr = builder.CreateInBoundsGEP(ptrTy, picGV, llvm::ConstantInt::get(ul.wordIntTy(), 0));
            auto* rt0 = builder.CreateLoad(ptrTy, rt0Ptr);
            rt0->setAtomic(llvm::AtomicOrdering::Acquire);
            rt0->setAlignment(llvm::Align(ul.ptr_size));
            builder.CreateCondBr(builder.CreateICmpEQ(rt0, rtypePtr), hitBB, chk1BB);

            builder.SetInsertPoint(chk1BB);
            llvm::Value* rt1Ptr = builder.CreateInBoundsGEP(ptrTy, picGV, llvm::ConstantInt::get(ul.wordIntTy(), 2));
            auto* rt1 = builder.CreateLoad(ptrTy, rt1Ptr);
            rt1->setAtomic(llvm::AtomicOrdering::Acquire);
            rt1->setAlignment(llvm::Align(ul.ptr_size));
            builder.CreateCondBr(builder.CreateICmpEQ(rt1, rtypePtr), hitBB, slowBB, hotWeights);

            builder.SetInsertPoint(hitBB);
            auto* vtSlotIdx = builder.CreatePHI(ul.wordIntTy(), 2);
            vtSlotIdx->addIncoming(llvm::ConstantInt::get(ul.wordIntTy(), 1), chk0BB);
            vtSlotIdx->addIncoming(llvm::ConstantInt::get(ul.wordIntTy(), 3), chk1BB);
            llvm::Value* vtHit = builder.CreateLoad(ptrTy, builder.CreateInBoundsGEP(ptrTy, picGV, vtSlotIdx));
            llvm::Value* posHit = builder.CreateICmpNE(vtHit, negSentinel);
            llvm::Value* posIface = builder.CreateInsertValue(
                builder.CreateInsertValue(llvm::UndefValue::get(ul.ifaceStructTy()), vtHit, {0}),
                dataPtr, {1});
            llvm::Value* outHit = builder.CreateSelect(posHit, posIface, nullIface);
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(slowBB);
            auto* outIface = fctx.getScratchAlloca(ul.ifaceStructTy());
            auto* slowCall = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_assert_cached"), {
                rtypePtr, dataPtr, reqNamesGV, reqLensGV,
                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(reqNames.size())),
                outIface, picGV,
            });
            slowCall->addFnAttr(llvm::Attribute::Cold);
            llvm::Value* okRes = slowCall;
            llvm::Value* slowOut = builder.CreateLoad(ul.ifaceStructTy(), outIface);
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(joinBB);
            exitBBs[bi] = joinBB;
            auto* okPhi = builder.CreatePHI(i1Ty, 3);
            okPhi->addIncoming(llvm::ConstantInt::get(i1Ty, 0), entryBB);
            okPhi->addIncoming(posHit, hitBB);
            okPhi->addIncoming(okRes, slowBB);
            auto* rtPhi = builder.CreatePHI(ptrTy, 3);
            rtPhi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), entryBB);
            rtPhi->addIncoming(rtypePtr, hitBB);
            rtPhi->addIncoming(rtypePtr, slowBB);
            auto* outPhi = builder.CreatePHI(ul.ifaceStructTy(), 3);
            outPhi->addIncoming(nullIface, entryBB);
            outPhi->addIncoming(outHit, hitBB);
            outPhi->addIncoming(slowOut, slowBB);
            okVal = okPhi;
            rtVal = rtPhi;
            outVal = outPhi;
        } else {
            auto* outIface = fctx.getScratchAlloca(ul.ifaceStructTy());
            builder.CreateStore(nullIface, outIface);
            llvm::Value* nonNull = builder.CreateICmpNE(vtPtr, llvm::ConstantPointerNull::get(ptrTy));
            auto* chkBB = llvm::BasicBlock::Create(sess->ctx, "ta.chk", llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ta.join", llfn);
            llvm::BasicBlock* entryBB = builder.GetInsertBlock();
            builder.CreateCondBr(nonNull, chkBB, joinBB);

            builder.SetInsertPoint(chkBB);
            llvm::Value* rtypePtr = srcIsEmpty ? vtPtr : builder.CreateLoad(
                ptrTy, builder.CreateInBoundsGEP(ptrTy, vtPtr, llvm::ConstantInt::get(ul.wordIntTy(), 1)));
            llvm::Value* okRes = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_assert"), {
                rtypePtr, dataPtr, reqNamesGV, reqLensGV,
                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(reqNames.size())),
                outIface,
            });
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(joinBB);
            exitBBs[bi] = joinBB;
            auto* okPhi = builder.CreatePHI(i1Ty, 2);
            okPhi->addIncoming(llvm::ConstantInt::get(i1Ty, 0), entryBB);
            okPhi->addIncoming(okRes, chkBB);
            auto* rtPhi = builder.CreatePHI(ptrTy, 2);
            rtPhi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), entryBB);
            rtPhi->addIncoming(rtypePtr, chkBB);
            okVal = okPhi;
            rtVal = rtPhi;
            outVal = builder.CreateLoad(ul.ifaceStructTy(), outIface);
        }
        if (commaOk) {
            llvm::Value* tup = llvm::UndefValue::get(lty);
            tup = builder.CreateInsertValue(tup, outVal, {0});
            tup = builder.CreateInsertValue(tup, okVal, {1});
            llvals[vid] = tup;
        } else {
            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "ta.ok", llfn);
            auto* panicBB = llvm::BasicBlock::Create(sess->ctx, "ta.panic", llfn);
            builder.CreateCondBr(okVal, okBB, panicBB);
            builder.SetInsertPoint(panicBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_type_assert"), {
                makeCStrGV(taTypeName(srcIfaceTid, 0)),
                rtVal,
                makeCStrGV(taTypeName(dstTidForMsg, 0)),
                reqNamesGV,
                reqLensGV,
                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(reqNames.size())),
                llvm::ConstantPointerNull::get(ptrTy),
            });
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            exitBBs[bi] = okBB;
            llvals[vid] = outVal;
        }
        return;
    }

    llvm::Value* nonNull = builder.CreateICmpNE(vtPtr, llvm::ConstantPointerNull::get(ptrTy));
    auto* chkBB = llvm::BasicBlock::Create(sess->ctx, "ta.chk", llfn);
    auto* hitBB = llvm::BasicBlock::Create(sess->ctx, "ta.hit", llfn);
    auto* missBB = llvm::BasicBlock::Create(sess->ctx, "ta.miss", llfn);
    auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ta.join", llfn);
    llvm::BasicBlock* entryBB = builder.GetInsertBlock();
    builder.CreateCondBr(nonNull, chkBB, missBB);

    builder.SetInsertPoint(chkBB);
    llvm::Value* rtypePtr = srcIsEmpty ? vtPtr : builder.CreateLoad(
        ptrTy, builder.CreateInBoundsGEP(ptrTy, vtPtr, llvm::ConstantInt::get(ul.wordIntTy(), 1)));
    uint32_t targetTid = dstTidForMsg;
    llvm::SmallVector<llvm::BasicBlock*, 2> missRTypePreds;
    if (!ul.is_wasm && targetTid > 0 && targetTid < ul.types.size()) {
        llvm::Constant* targetRT = emit_or_get_rtype(sess, mod, ul, targetTid);
        auto isNamedTid = [&](uint32_t tid) -> bool {
            if (tid == 0 || tid >= ul.types.size()) return false;
            const auto& t = ul.types[tid];
            return (t.kind >= TypeBool && t.kind <= TypeUnsafePtr) ||
                   t.kind == TypeComplex64 || t.kind == TypeComplex128 ||
                   !t.name.empty();
        };
        auto* baseGV = llvm::dyn_cast<llvm::GlobalVariable>(targetRT->stripInBoundsOffsets());
        bool isCanonTarget = (baseGV != nullptr && baseGV->hasLinkOnceODRLinkage());
        bool targetNamed = isNamedTid(targetTid);
        bool targetPtrToNamed = (ul.types[targetTid].kind == TypePointer &&
                                 isNamedTid(ul.types[targetTid].elem));
        // M28: Canonical named types and canonical pointers-to-named types have a
        // unique LinkOnceODR *abi.Type address across the whole program (and
        // elemRT->ptr_to_this is registered in global_ctors before Go code runs),
        // so single-instruction pointer equality is exact with zero rtype loads or calls!
        bool exactPtrOnly = isCanonTarget && (targetNamed || targetPtrToNamed);
        llvm::Value* ptrEq = builder.CreateICmpEQ(rtypePtr, targetRT);
        if (exactPtrOnly) {
            builder.CreateCondBr(ptrEq, hitBB, missBB);
            missRTypePreds.push_back(chkBB);
        } else {
            // For unnamed / local types, hit immediately on pointer match, then reject
            // mismatched kind or namedness inline before calling __llgo2_rtype_eq.
            auto* kindChkBB = llvm::BasicBlock::Create(sess->ctx, "ta.kind", llfn);
            auto* slowChkBB = llvm::BasicBlock::Create(sess->ctx, "ta.slow", llfn);
            builder.CreateCondBr(ptrEq, hitBB, kindChkBB);

            builder.SetInsertPoint(kindChkBB);
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* kindVal = builder.CreateLoad(i8Ty, builder.CreateStructGEP(ul.rtypeStructTy(), rtypePtr, 6));
            llvm::Value* kindLow = builder.CreateAnd(kindVal, llvm::ConstantInt::get(i8Ty, 0x1Fu));
            uint8_t wantKind = UnitLowering::toGoABIKind(ul.types[targetTid].kind) & 0x1Fu;
            llvm::Value* kindEq = builder.CreateICmpEQ(kindLow, llvm::ConstantInt::get(i8Ty, wantKind));
            llvm::Value* tflagVal = builder.CreateLoad(i8Ty, builder.CreateStructGEP(ul.rtypeStructTy(), rtypePtr, 3));
            llvm::Value* namedBit = builder.CreateAnd(tflagVal, llvm::ConstantInt::get(i8Ty, 4u));
            llvm::Value* namedEq = builder.CreateICmpEQ(namedBit, llvm::ConstantInt::get(i8Ty, targetNamed ? 4u : 0u));
            llvm::Value* actualSize = builder.CreateLoad(ul.wordIntTy(), builder.CreateStructGEP(ul.rtypeStructTy(), rtypePtr, 0));
            llvm::Value* targetSize = builder.CreateLoad(ul.wordIntTy(), builder.CreateStructGEP(ul.rtypeStructTy(), targetRT, 0));
            llvm::Value* sizeEq = builder.CreateICmpEQ(actualSize, targetSize);
            llvm::Value* maybeSame = builder.CreateAnd(builder.CreateAnd(kindEq, namedEq), sizeEq);
            llvm::MDBuilder mdb(sess->ctx);
            auto* slowBr = builder.CreateCondBr(maybeSame, slowChkBB, missBB);
            slowBr->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
            missRTypePreds.push_back(kindChkBB);

            builder.SetInsertPoint(slowChkBB);
            auto* eqSlowCall = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_rtype_eq"), {rtypePtr, targetRT});
            eqSlowCall->addFnAttr(llvm::Attribute::Cold);
            builder.CreateCondBr(eqSlowCall, hitBB, missBB);
            missRTypePreds.push_back(slowChkBB);
        }
    } else {
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        llvm::Value* hashPtr = builder.CreateStructGEP(ul.rtypeStructTy(), rtypePtr, 2);
        llvm::Value* actualHash = builder.CreateLoad(i32Ty, hashPtr);
        llvm::Value* match = builder.CreateICmpEQ(actualHash, llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(wv.aux_int)));
        builder.CreateCondBr(match, hitBB, missBB);
        missRTypePreds.push_back(chkBB);
    }

    builder.SetInsertPoint(hitBB);
    llvm::Value* hitVal = nullptr;
    if (targetTy->isPointerTy()) {
        hitVal = dataPtr;
    } else if (is_direct_iface_type(ul, targetTid)) {
        hitVal = wrap_direct_iface_val(builder, ul, targetTy, dataPtr);
    } else {
        hitVal = builder.CreateLoad(targetTy, dataPtr);
    }
    builder.CreateBr(joinBB);

    builder.SetInsertPoint(missBB);
    if (!commaOk) {
        auto* missRTPhi = builder.CreatePHI(ptrTy, static_cast<unsigned>(1 + missRTypePreds.size()));
        missRTPhi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), entryBB);
        for (llvm::BasicBlock* mp : missRTypePreds) {
            missRTPhi->addIncoming(rtypePtr, mp);
        }
        llvm::Constant* panicTargetRT = (!ul.is_wasm && targetTid > 0 && targetTid < ul.types.size())
            ? emit_or_get_rtype(sess, mod, ul, targetTid)
            : llvm::ConstantPointerNull::get(ptrTy);
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_type_assert"), {
            makeCStrGV(taTypeName(srcIfaceTid, 0)),
            missRTPhi,
            makeCStrGV(taTypeName(dstTidForMsg, 0)),
            llvm::ConstantPointerNull::get(ptrTy),
            llvm::ConstantPointerNull::get(ptrTy),
            llvm::ConstantInt::get(i64Ty, 0),
            panicTargetRT,
        });
        builder.CreateUnreachable();
    } else {
        builder.CreateBr(joinBB);
    }

    builder.SetInsertPoint(joinBB);
    exitBBs[bi] = joinBB;
    if (commaOk) {
        auto* valPhi = builder.CreatePHI(targetTy, 2);
        valPhi->addIncoming(hitVal, hitBB);
        valPhi->addIncoming(llvm::Constant::getNullValue(targetTy), missBB);
        auto* okPhi = builder.CreatePHI(llvm::Type::getInt1Ty(sess->ctx), 2);
        okPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 1), hitBB);
        okPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0), missBB);
        llvm::Value* tup = llvm::UndefValue::get(lty);
        tup = builder.CreateInsertValue(tup, valPhi, {0});
        tup = builder.CreateInsertValue(tup, okPhi, {1});
        llvals[vid] = tup;
    } else {
        llvals[vid] = hitVal;
    }
}

} // namespace llgo2
