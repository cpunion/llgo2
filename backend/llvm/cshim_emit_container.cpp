#include "cshim_internal.h"

#include "llvm/IR/MDBuilder.h"

namespace llgo2 {

bool emit_container_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty) {
    llgo2_session* sess = fctx.sess;
    llvm::Module& mod = fctx.mod;
    UnitLowering& ul = fctx.ul;
    const WireFunc& wf = fctx.wf;
    llvm::Function* llfn = fctx.llfn;
    llvm::IRBuilder<>& builder = fctx.builder;
    llvm::PointerType* ptrTy = fctx.ptrTy;
    auto& llvals = fctx.llvals;
    auto& exitBBs = fctx.exitBBs;
    uint32_t bi = fctx.bi;
    bool is_resume_fn = fctx.is_resume_fn;
    auto arg_of = [&](const WireValue& v, uint16_t idx) -> uint32_t { return fctx.arg_of(v, idx); };
    auto getScratchAlloca = [&](llvm::Type* ty, int slot = 0) -> llvm::AllocaInst* {
        return fctx.getScratchAlloca(ty, slot);
    };
    auto clearScratch = [&](llvm::AllocaInst* ai, llvm::Type* ty) {
        if (!ai || !ty || ty->isVoidTy() || !ty->isSized()) return;
        if (ty->isIntOrIntVectorTy() || ty->isFPOrFPVectorTy()) return;
        uint64_t sz = mod.getDataLayout().getTypeAllocSize(ty);
        if (sz == 0) return;
        if (sz <= 64) {
            builder.CreateStore(llvm::Constant::getNullValue(ty), ai);
        } else {
            builder.CreateMemSet(ai, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0), sz, ai->getAlign());
        }
    };

    auto emitIndexBounds = [&](llvm::Value* idx, uint32_t idxId, llvm::Value* bound) {
        bool isUns = ul.isUnsignedType(wf.values[idxId].type);
        const char* pbSym = isUns ? "__llgo2_panic_bounds_u" : "__llgo2_panic_bounds";
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        emit_trap_if(fctx, builder.CreateICmpUGE(idx, bound), pbSym, {
            ul.coerceValue(builder, idx, i64Ty, isUns),
            ul.coerceValue(builder, bound, i64Ty, false),
        }, "idx");
    };
    auto allocTypedStackBuf = [&](uint32_t elemTid, bool elemHasPtr, int64_t elemSz,
                                  uint64_t count, uint64_t totalBytes) -> llvm::AllocaInst* {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
        llvm::Type* arrTy = llvm::ArrayType::get(llvm::Type::getInt8Ty(sess->ctx), totalBytes);
        if (elemHasPtr) {
            llvm::Type* ety = (elemTid > 0 && elemTid < ul.types.size()) ? ul.toLLVMType(elemTid) : nullptr;
            if (ety && ety->isSized() && mod.getDataLayout().getTypeAllocSize(ety) == static_cast<uint64_t>(elemSz)) {
                arrTy = llvm::ArrayType::get(ety, count);
            } else {
                arrTy = llvm::ArrayType::get(ptrTy, (totalBytes + ul.ptr_size - 1) / ul.ptr_size);
            }
        }
        auto* buf = eb.CreateAlloca(arrTy);
        buf->setAlignment(llvm::Align(8));
        if (elemHasPtr) {
            // Entry zero-init guarantees safe GC scanning before the slice creation point is reached.
            eb.CreateMemSet(buf, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                            llvm::ConstantInt::get(i64Ty, totalBytes), llvm::MaybeAlign(8));
        }
        return buf;
    };
    auto emitMapKeyCall = [&](uint32_t mapTid, llvm::Constant* mapRT, llvm::Value* mp,
                              llvm::Value* kv, llvm::Type* elemFallbackTy,
                              const char* baseSym, bool splitPtrFast) -> llvm::Value* {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        uint32_t ktid = (mapTid < ul.types.size()) ? ul.types[mapTid].key : 0;
        uint32_t etid = (mapTid < ul.types.size()) ? ul.types[mapTid].elem : 0;
        uint8_t kKind = (ktid > 0 && ktid < ul.types.size()) ? ul.types[ktid].kind : 0;
        llvm::Type* eLL = (etid > 0 && etid < ul.types.size()) ? ul.toLLVMType(etid) : elemFallbackTy;
        uint64_t eSz = (eLL && eLL->isSized()) ? mod.getDataLayout().getTypeAllocSize(eLL) : 0;
        uint64_t eAl = (eLL && eLL->isSized()) ? mod.getDataLayout().getABITypeAlign(eLL).value() : 1;
        uint64_t kSz = kv->getType()->isSized() ? mod.getDataLayout().getTypeAllocSize(kv->getType()) : 0;
        bool directElem = (eSz <= 128);
        bool isPtrKey = (kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan);
        bool is64IntKey = (kKind == TypeInt64 || kKind == TypeUint64 || kKind == TypeInt ||
                           kKind == TypeUint || kKind == TypeUintptr);
        bool is32IntKey = (kKind == TypeInt32 || kKind == TypeUint32 ||
                           (ul.word_size == 4 && (kKind == TypeInt || kKind == TypeUint || kKind == TypeUintptr)));

        if (directElem && kKind == TypeString && eAl <= 2 * ul.ptr_size) {
            return builder.CreateCall(ul.getOrDeclareRuntime(std::string(baseSym) + "_faststr"), {mapRT, mp, kv});
        }
        if (directElem && eAl <= 8 && ul.word_size == 8 && kSz == 8 && (is64IntKey || isPtrKey)) {
            if (splitPtrFast && isPtrKey) {
                return builder.CreateCall(ul.getOrDeclareRuntime(std::string(baseSym) + "_fast64ptr"), {
                    mapRT, mp, ul.coerceValue(builder, kv, ptrTy, true),
                });
            }
            return builder.CreateCall(ul.getOrDeclareRuntime(std::string(baseSym) + "_fast64"), {
                mapRT, mp, ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(ktid)),
            });
        }
        if (directElem && kSz == 4 && (is32IntKey || (ul.word_size == 4 && isPtrKey))) {
            if (splitPtrFast && isPtrKey) {
                return builder.CreateCall(ul.getOrDeclareRuntime(std::string(baseSym) + "_fast32ptr"), {
                    mapRT, mp, ul.coerceValue(builder, kv, ptrTy, true),
                });
            }
            return builder.CreateCall(ul.getOrDeclareRuntime(std::string(baseSym) + "_fast32"), {
                mapRT, mp, ul.coerceValue(builder, kv, i32Ty, ul.isUnsignedType(ktid)),
            });
        }
        auto* ktmp = getScratchAlloca(kv->getType());
        builder.CreateStore(kv, ktmp);
        llvm::Value* res = builder.CreateCall(ul.getOrDeclareRuntime(baseSym), {mapRT, mp, ktmp});
        clearScratch(ktmp, kv->getType());
        return res;
    };

    switch (wv.op) {
    case OpStringLen: {
        llvm::Value* sv = llvals[arg_of(wv, 0)];
        if (sv && sv->getType()->isStructTy() && sv->getType()->getStructNumElements() >= 2) {
            llvals[vid] = builder.CreateExtractValue(sv, {1});
        } else {
            llvals[vid] = llvm::ConstantInt::get(ul.wordIntTy(), 0);
        }
        break;
    }
    case OpStringConcat: {
        llvm::Value* a = llvals[arg_of(wv, 0)];
        llvm::Value* b = llvals[arg_of(wv, 1)];
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* fn = ul.getOrDeclareRuntime("__llgo2_str_concat");
        auto* strTy = a->getType();
        auto* outSlot = getScratchAlloca(strTy);
        builder.CreateCall(fn, {
            outSlot,
            builder.CreateExtractValue(a, {0}),
            ul.coerceValue(builder, builder.CreateExtractValue(a, {1}), i64Ty, false),
            builder.CreateExtractValue(b, {0}),
            ul.coerceValue(builder, builder.CreateExtractValue(b, {1}), i64Ty, false),
        });
        llvals[vid] = builder.CreateLoad(strTy, outSlot);
        clearScratch(outSlot, strTy);
        break;
    }
    case OpStringEq: {
        llvm::Value* a = llvals[arg_of(wv, 0)];
        llvm::Value* b = llvals[arg_of(wv, 1)];
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        if (fctx.opts && fctx.opts->opt_level >= 2 && !ul.is_wasm && !ul.is_embedded) {
            auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
            auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
            llvm::Value* ap = builder.CreateExtractValue(a, {0});
            llvm::Value* al = ul.coerceValue(builder, builder.CreateExtractValue(a, {1}), i64Ty, false);
            llvm::Value* bp = builder.CreateExtractValue(b, {0});
            llvm::Value* bl = ul.coerceValue(builder, builder.CreateExtractValue(b, {1}), i64Ty, false);
            llvm::BasicBlock* curBB = builder.GetInsertBlock();
            auto* lenEqBB = llvm::BasicBlock::Create(sess->ctx, "streq.len", llfn);
            auto* cmpBB = llvm::BasicBlock::Create(sess->ctx, "streq.cmp", llfn);
            auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "streq.done", llfn);
            builder.CreateCondBr(builder.CreateICmpEQ(al, bl), lenEqBB, doneBB);
            builder.SetInsertPoint(lenEqBB);
            llvm::Value* trivial = builder.CreateOr(
                builder.CreateICmpEQ(al, llvm::ConstantInt::get(i64Ty, 0)),
                builder.CreateICmpEQ(ap, bp));
            builder.CreateCondBr(trivial, doneBB, cmpBB);
            builder.SetInsertPoint(cmpBB);
            llvm::FunctionCallee memcmpFn = mod.getOrInsertFunction(
                "memcmp", llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy, ul.wordIntTy()}, false));
            if (auto* mf = llvm::dyn_cast<llvm::Function>(memcmpFn.getCallee())) {
                mf->setDoesNotThrow();
                mf->setOnlyReadsMemory();
            }
            llvm::Value* mc = builder.CreateCall(
                memcmpFn, {ap, bp, ul.coerceValue(builder, al, ul.wordIntTy(), false)});
            llvm::Value* mcEq = builder.CreateICmpEQ(mc, llvm::ConstantInt::get(i32Ty, 0));
            builder.CreateBr(doneBB);
            builder.SetInsertPoint(doneBB);
            exitBBs[bi] = doneBB;
            auto* phi = builder.CreatePHI(i1Ty, 3, "streq.res");
            phi->addIncoming(llvm::ConstantInt::getFalse(sess->ctx), curBB);
            phi->addIncoming(llvm::ConstantInt::getTrue(sess->ctx), lenEqBB);
            phi->addIncoming(mcEq, cmpBB);
            llvals[vid] = phi;
            break;
        }
        auto* fn = ul.getOrDeclareRuntime("__llgo2_str_eq");
        llvals[vid] = builder.CreateCall(fn, {
            builder.CreateExtractValue(a, {0}),
            ul.coerceValue(builder, builder.CreateExtractValue(a, {1}), i64Ty, false),
            builder.CreateExtractValue(b, {0}),
            ul.coerceValue(builder, builder.CreateExtractValue(b, {1}), i64Ty, false),
        });
        break;
    }
    case OpSliceIndex: {
        llvm::Value* sv = llvals[arg_of(wv, 0)];
        uint32_t idxId = arg_of(wv, 1);
        llvm::Value* idx = ul.coerceValue(builder, llvals[idxId], ul.wordIntTy(), ul.isUnsignedType(wf.values[idxId].type));
        if (!sv || !idx) {
            llvals[vid] = llvm::Constant::getNullValue(lty);
            break;
        }
        bool skipBounds = (wv.flags & FlagInBounds) != 0;
        if (sv->getType()->isStructTy() && sv->getType()->getStructNumElements() >= 2 &&
            sv->getType()->getStructElementType(0)->isPointerTy()) {
            // Go string / slice indexing with optional BCE-elided bounds check.
            llvm::Value* ptr = builder.CreateExtractValue(sv, {0});
            if (!skipBounds) {
                llvm::Value* slen = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), ul.wordIntTy(), false);
                emitIndexBounds(idx, idxId, slen);
            }
            llvm::Type* gepTy = (lty && !lty->isVoidTy()) ? lty : llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* gep = builder.CreateInBoundsGEP(gepTy, ptr, idx);
            llvals[vid] = builder.CreateLoad(gepTy, gep);
        } else if (auto* aty = llvm::dyn_cast<llvm::ArrayType>(sv->getType())) {
            uint64_t arrLen = aty->getNumElements();
            uint32_t svTid = wf.values[arg_of(wv, 0)].type;
            if (svTid < ul.types.size() && ul.types[svTid].kind == TypeArray && ul.types[svTid].length >= 0) {
                arrLen = static_cast<uint64_t>(ul.types[svTid].length);
            }
            if (!skipBounds) {
                emitIndexBounds(idx, idxId, llvm::ConstantInt::get(ul.wordIntTy(), arrLen));
            }
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* tmp = eb.CreateAlloca(aty);
            builder.CreateStore(sv, tmp);
            llvm::Value* gep = builder.CreateInBoundsGEP(aty, tmp, {llvm::ConstantInt::get(ul.wordIntTy(), 0), idx});
            llvals[vid] = builder.CreateLoad(aty->getElementType(), gep);
        } else {
            llvals[vid] = llvm::Constant::getNullValue(lty);
        }
        break;
    }
    case OpSliceElemAddr: {
        llvm::Value* base = llvals[arg_of(wv, 0)];
        uint32_t idxId = arg_of(wv, 1);
        llvm::Value* idx = ul.coerceValue(builder, llvals[idxId], ul.wordIntTy(), ul.isUnsignedType(wf.values[idxId].type));
        bool skipBounds = (wv.flags & FlagInBounds) != 0;
        if (wv.aux_int == 1 && lty->isArrayTy()) {
            auto* aty = llvm::cast<llvm::ArrayType>(lty);
            uint64_t arrLen = aty->getNumElements();
            if (wv.type < ul.types.size() && ul.types[wv.type].kind == TypeArray && ul.types[wv.type].length >= 0) {
                arrLen = static_cast<uint64_t>(ul.types[wv.type].length);
            }
            if (!skipBounds) {
                emitIndexBounds(idx, idxId, llvm::ConstantInt::get(ul.wordIntTy(), arrLen));
            }
            llvals[vid] = builder.CreateInBoundsGEP(aty, base, {llvm::ConstantInt::get(ul.wordIntTy(), 0), idx});
        } else if (wv.aux_int == 2 && base) {
            // Pointer-to-array (*[N]T): GEP directly without loading the array by value.
            llvm::Type* gepTy = (lty && !lty->isVoidTy()) ? lty : llvm::Type::getInt8Ty(sess->ctx);
            llvals[vid] = builder.CreateInBoundsGEP(gepTy, base, idx);
        } else if (base && base->getType()->isStructTy()) {
            llvm::Value* ptr = builder.CreateExtractValue(base, {0});
            if (!skipBounds) {
                llvm::Value* slen = ul.coerceValue(builder, builder.CreateExtractValue(base, {1}), ul.wordIntTy(), false);
                emitIndexBounds(idx, idxId, slen);
            }
            llvm::Type* gepTy = (lty && !lty->isVoidTy()) ? lty : llvm::Type::getInt8Ty(sess->ctx);
            llvals[vid] = builder.CreateInBoundsGEP(gepTy, ptr, idx);
        }
        break;
    }
    case OpSliceCap: {
        llvm::Value* sv = llvals[arg_of(wv, 0)];
        if (sv && sv->getType()->isStructTy() && sv->getType()->getStructNumElements() >= 3) {
            llvals[vid] = builder.CreateExtractValue(sv, {2});
        } else {
            llvals[vid] = llvm::ConstantInt::get(ul.wordIntTy(), 0);
        }
        break;
    }
    case OpSliceMake: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        uint32_t lenId = arg_of(wv, 0), capId = arg_of(wv, 1);
        llvm::Value* lenV = ul.coerceValue(builder, llvals[lenId], i64Ty, ul.isUnsignedType(wf.values[lenId].type));
        llvm::Value* capV = ul.coerceValue(builder, llvals[capId], i64Ty, ul.isUnsignedType(wf.values[capId].type));
        int64_t elemSz = wv.aux_int >= 0 ? wv.aux_int : 0;
        if ((wv.flags & FlagZeroAppend) != 0) {
            // Fused append(dst, make([]E, n)...): validate len/cap and return {NULL, len, cap}
            // so OpSliceAppendSlice zero-fills directly without allocating a temp buffer!
            uint64_t maxCap = (elemSz > 0)
                ? ((uint64_t(1) << 48) / static_cast<uint64_t>(elemSz))
                : static_cast<uint64_t>(INT64_MAX);
            llvm::Value* maxCapV = llvm::ConstantInt::get(i64Ty, maxCap);
            llvm::Value* badLen = builder.CreateICmpUGT(lenV, maxCapV);
            llvm::Value* badCap = builder.CreateOr(
                builder.CreateICmpUGT(capV, maxCapV), builder.CreateICmpSGT(lenV, capV));
            llvm::Value* bad = builder.CreateOr(badLen, badCap);
            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "zmake.oob", llfn);
            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "zmake.ok", llfn);
            builder.CreateCondBr(bad, trapBB, okBB);
            builder.SetInsertPoint(trapBB);
            llvm::Value* panicLen = builder.CreateSelect(
                badLen, llvm::ConstantInt::get(i64Ty, -1), lenV);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_makeslice"), {panicLen, capV});
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            exitBBs[bi] = okBB;
            llvm::Value* sv = llvm::UndefValue::get(ul.sliceStructTy());
            sv = builder.CreateInsertValue(sv, llvm::ConstantPointerNull::get(ptrTy), {0});
            sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, lenV, ul.wordIntTy(), false), {1});
            sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, capV, ul.wordIntTy(), false), {2});
            llvals[vid] = sv;
            break;
        }
        if (!ul.is_wasm && !ul.is_embedded) {
            auto* clen = llvm::dyn_cast<llvm::ConstantInt>(lenV);
            auto* ccap = llvm::dyn_cast<llvm::ConstantInt>(capV);
            if (clen && ccap && clen->isZero() && ccap->isZero()) {
                auto* zb = mod.getGlobalVariable("__llgo2_zerobase");
                if (!zb) {
                    zb = new llvm::GlobalVariable(
                        mod, llvm::Type::getInt64Ty(sess->ctx), false,
                        llvm::GlobalValue::ExternalLinkage, nullptr, "__llgo2_zerobase");
                }
                llvm::Value* sv = llvm::UndefValue::get(ul.sliceStructTy());
                sv = builder.CreateInsertValue(sv, zb, {0});
                sv = builder.CreateInsertValue(sv, llvm::ConstantInt::get(ul.wordIntTy(), 0), {1});
                sv = builder.CreateInsertValue(sv, llvm::ConstantInt::get(ul.wordIntTy(), 0), {2});
                llvals[vid] = sv;
                break;
            }
        }
        if ((wv.flags & FlagStackSlice) != 0 && elemSz > 0 && !is_resume_fn) {
            uint32_t slElemTid = (wv.type < ul.types.size()) ? ul.types[wv.type].elem : 0;
            bool slElemHasPtr = (slElemTid > 0 && slElemTid < ul.types.size() && ul.types[slElemTid].ptr_data > 0);
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(capV)) {
                int64_t cval = ci->getSExtValue();
                int64_t maxStackBytes = ul.is_embedded ? 512 : (slElemHasPtr ? 4096 : 65536);
                if (cval > 0 && cval <= maxStackBytes && cval * elemSz <= maxStackBytes) {
                    llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
                    llvm::Value* badLen = builder.CreateOr(
                        builder.CreateICmpSLT(lenV, zero64),
                        builder.CreateICmpSGT(lenV, capV));
                    emit_trap_if(fctx, badLen, "__llgo2_panic_makeslice", {lenV, capV}, "smake");
                    uint64_t totalBytes = static_cast<uint64_t>(cval * elemSz);
                    auto* buf = allocTypedStackBuf(slElemTid, slElemHasPtr, elemSz, static_cast<uint64_t>(cval), totalBytes);
                    builder.CreateMemSet(buf, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                         llvm::ConstantInt::get(i64Ty, totalBytes), llvm::MaybeAlign(8));
                    llvm::Value* sv = llvm::UndefValue::get(ul.sliceStructTy());
                    sv = builder.CreateInsertValue(sv, buf, {0});
                    sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, lenV, ul.wordIntTy(), false), {1});
                    sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, capV, ul.wordIntTy(), false), {2});
                    llvals[vid] = sv;
                    break;
                }
            } else if (elemSz <= 64) {
                int64_t dynBufBytes = ul.is_embedded ? 32 : 64;
                int64_t maxStackElems = dynBufBytes / elemSz;
                if (maxStackElems >= 1) {
                    llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
                    llvm::Value* badLen = builder.CreateOr(
                        builder.CreateICmpSLT(lenV, zero64),
                        builder.CreateICmpSGT(lenV, capV));
                    emit_trap_if(fctx, badLen, "__llgo2_panic_makeslice", {lenV, capV}, "smake");
                    uint64_t totalStackBytes = static_cast<uint64_t>(maxStackElems * elemSz);
                    auto* sbuf = allocTypedStackBuf(slElemTid, slElemHasPtr, elemSz, static_cast<uint64_t>(maxStackElems), totalStackBytes);
                    llvm::Value* fitsStack = builder.CreateICmpULE(capV, llvm::ConstantInt::get(i64Ty, maxStackElems));
                    auto* stkBB = llvm::BasicBlock::Create(sess->ctx, "smake.stk", llfn);
                    auto* heapBB = llvm::BasicBlock::Create(sess->ctx, "smake.heap", llfn);
                    auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "smake.join", llfn);
                    builder.CreateCondBr(fitsStack, stkBB, heapBB);

                    builder.SetInsertPoint(stkBB);
                    if (slElemHasPtr) {
                        // Zero full fixed buffer so prior loop iterations never retain dead pointers.
                        builder.CreateMemSet(sbuf, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                             llvm::ConstantInt::get(i64Ty, totalStackBytes), llvm::MaybeAlign(8));
                    } else {
                        llvm::Value* nbytes = (elemSz == 1)
                            ? capV
                            : builder.CreateMul(capV, llvm::ConstantInt::get(i64Ty, elemSz));
                        builder.CreateMemSet(sbuf, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                             nbytes, llvm::MaybeAlign(8));
                    }
                    builder.CreateBr(joinBB);

                    builder.SetInsertPoint(heapBB);
                    bool makeElemHasPtr = (slElemTid == 0 || slElemTid >= ul.types.size() || ul.types[slElemTid].ptr_data > 0);
                    llvm::Value* heapPtr = nullptr;
                    if (!ul.is_wasm && !ul.is_embedded && makeElemHasPtr &&
                        slice_elem_needs_typed_gc(ul, slElemTid)) {
                        llvm::Constant* elemDesc = emit_or_get_gc_elem_desc(sess, mod, ul, slElemTid);
                        if (!llvm::isa<llvm::ConstantPointerNull>(elemDesc)) {
                            heapPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_make_data_typed"), {
                                elemDesc, llvm::ConstantInt::get(i64Ty, elemSz), lenV, capV,
                            });
                        }
                    }
                    if (!heapPtr) {
                        int64_t encMakeEsz = (!makeElemHasPtr && !ul.is_wasm && !ul.is_embedded) ? -elemSz : elemSz;
                        heapPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_make_data"), {
                            llvm::ConstantInt::get(i64Ty, encMakeEsz), lenV, capV,
                        });
                    }
                    builder.CreateBr(joinBB);

                    builder.SetInsertPoint(joinBB);
                    exitBBs[bi] = joinBB;
                    auto* pphi = builder.CreatePHI(ptrTy, 2, "smake.ptr");
                    pphi->addIncoming(sbuf, stkBB);
                    pphi->addIncoming(heapPtr, heapBB);
                    llvm::Value* sv = llvm::UndefValue::get(ul.sliceStructTy());
                    sv = builder.CreateInsertValue(sv, pphi, {0});
                    sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, lenV, ul.wordIntTy(), false), {1});
                    sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, capV, ul.wordIntTy(), false), {2});
                    llvals[vid] = sv;
                    break;
                }
            }
        }
        uint32_t makeElemTid = (wv.type < ul.types.size()) ? ul.types[wv.type].elem : 0;
        bool makeElemHasPtr = (makeElemTid == 0 || makeElemTid >= ul.types.size() || ul.types[makeElemTid].ptr_data > 0);
        llvm::Value* dataPtr = nullptr;
        if (!ul.is_wasm && !ul.is_embedded && makeElemHasPtr && elemSz > 0 &&
            slice_elem_needs_typed_gc(ul, makeElemTid)) {
            llvm::Constant* elemDesc = emit_or_get_gc_elem_desc(sess, mod, ul, makeElemTid);
            if (!llvm::isa<llvm::ConstantPointerNull>(elemDesc)) {
                dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_make_data_typed"), {
                    elemDesc, llvm::ConstantInt::get(i64Ty, elemSz), lenV, capV,
                });
            }
        }
        if (!dataPtr) {
            int64_t encMakeEsz = (!makeElemHasPtr && elemSz > 0 && !ul.is_wasm && !ul.is_embedded) ? -elemSz : elemSz;
            llvm::Value* esz = llvm::ConstantInt::get(i64Ty, encMakeEsz);
            dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_make_data"), {esz, lenV, capV});
        }
        llvm::Value* sv = llvm::UndefValue::get(ul.sliceStructTy());
        sv = builder.CreateInsertValue(sv, dataPtr, {0});
        sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, lenV, ul.wordIntTy(), false), {1});
        sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, capV, ul.wordIntTy(), false), {2});
        llvals[vid] = sv;
        break;
    }
    case OpSliceAppend: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* sv = llvals[arg_of(wv, 0)];
        uint16_t nElems = wv.arg_len >= 3 ? (wv.arg_len - 2) : 0;
        if (nElems == 0) {
            llvals[vid] = sv;
            break;
        }
        llvm::Value* oldLen = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
        llvm::Value* oldCap = ul.coerceValue(builder, builder.CreateExtractValue(sv, {2}), i64Ty, false);
        llvm::Value* newLen = builder.CreateAdd(oldLen, llvm::ConstantInt::get(i64Ty, nElems));
        llvm::Value* hasCap = builder.CreateICmpULE(newLen, oldCap);
        auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "app.fast", llfn);
        auto* growBB = llvm::BasicBlock::Create(sess->ctx, "app.grow", llfn);
        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "app.join", llfn);
        builder.CreateCondBr(hasCap, fastBB, growBB);

        builder.SetInsertPoint(fastBB);
        llvm::Value* fastSlice = builder.CreateInsertValue(
            sv, ul.coerceValue(builder, newLen, ul.wordIntTy(), false), {1});
        builder.CreateBr(joinBB);

        builder.SetInsertPoint(growBB);
        int64_t rawGrowEsz = wv.aux_int >= 0 ? wv.aux_int : 0;
        uint32_t growElemTid = (wv.type < ul.types.size()) ? ul.types[wv.type].elem : 0;
        bool growElemHasPtr = (growElemTid == 0 || growElemTid >= ul.types.size() || ul.types[growElemTid].ptr_data > 0);
        int64_t encGrowEsz = (!growElemHasPtr && rawGrowEsz > 0 && !ul.is_wasm && !ul.is_embedded) ? -rawGrowEsz : rawGrowEsz;
        llvm::Value* esz = llvm::ConstantInt::get(i64Ty, encGrowEsz);
        llvm::Constant* growElemDesc = nullptr;
        if (!ul.is_wasm && !ul.is_embedded && growElemHasPtr && rawGrowEsz > 0 &&
            slice_elem_needs_typed_gc(ul, growElemTid)) {
            llvm::Constant* ed = emit_or_get_gc_elem_desc(sess, mod, ul, growElemTid);
            if (!llvm::isa<llvm::ConstantPointerNull>(ed)) growElemDesc = ed;
        }
        auto emitSliceGrowCall = [&](llvm::Value* sliceTmp) {
            if (growElemDesc) {
                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_grow_typed"), {
                    sliceTmp, growElemDesc, llvm::ConstantInt::get(i64Ty, rawGrowEsz), newLen,
                });
            } else {
                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_grow"), {sliceTmp, esz, newLen});
            }
        };
        llvm::Value* grownSlice = nullptr;
        llvm::BasicBlock* growEndBB = growBB;
        if (!is_resume_fn && (wv.flags & FlagStackAppend) != 0 && rawGrowEsz > 0 && rawGrowEsz <= 64) {
            // Non-escaping append from nil: use a 64-byte entry stack buffer when
            // oldCap == 0 && newLen * elemSz <= 64 (32B on embedded).
            int64_t appBufBytes = ul.is_embedded ? 32 : 64;
            int64_t maxStackElems = appBufBytes / rawGrowEsz;
            if (maxStackElems >= 1) {
            uint64_t totalAppBytes = static_cast<uint64_t>(maxStackElems * rawGrowEsz);
            auto* sbuf = allocTypedStackBuf(growElemTid, growElemHasPtr, rawGrowEsz, static_cast<uint64_t>(maxStackElems), totalAppBytes);
            llvm::Value* isEmptyCap = builder.CreateICmpEQ(oldCap, llvm::ConstantInt::get(i64Ty, 0));
            llvm::Value* fitsStack = builder.CreateICmpULE(newLen, llvm::ConstantInt::get(i64Ty, maxStackElems));
            llvm::Value* useStk = builder.CreateAnd(isEmptyCap, fitsStack);
            auto* stkGrowBB = llvm::BasicBlock::Create(sess->ctx, "app.stk", llfn);
            auto* heapGrowBB = llvm::BasicBlock::Create(sess->ctx, "app.heap", llfn);
            auto* growMergeBB = llvm::BasicBlock::Create(sess->ctx, "app.grow.m", llfn);
            builder.CreateCondBr(useStk, stkGrowBB, heapGrowBB);

            builder.SetInsertPoint(stkGrowBB);
            if (growElemHasPtr) {
                builder.CreateMemSet(sbuf, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                     llvm::ConstantInt::get(i64Ty, totalAppBytes), llvm::MaybeAlign(8));
            }
            llvm::Value* stkCap = llvm::ConstantInt::get(ul.wordIntTy(), maxStackElems);
            llvm::Value* stkSlice = llvm::UndefValue::get(ul.sliceStructTy());
            stkSlice = builder.CreateInsertValue(stkSlice, sbuf, {0});
            stkSlice = builder.CreateInsertValue(stkSlice, ul.coerceValue(builder, newLen, ul.wordIntTy(), false), {1});
            stkSlice = builder.CreateInsertValue(stkSlice, stkCap, {2});
            builder.CreateBr(growMergeBB);

            builder.SetInsertPoint(heapGrowBB);
            auto* tmp = getScratchAlloca(ul.sliceStructTy());
            builder.CreateStore(sv, tmp);
            emitSliceGrowCall(tmp);
            llvm::Value* heapSlice = builder.CreateLoad(ul.sliceStructTy(), tmp);
            builder.CreateBr(growMergeBB);

            builder.SetInsertPoint(growMergeBB);
            auto* gphi = builder.CreatePHI(ul.sliceStructTy(), 2);
            gphi->addIncoming(stkSlice, stkGrowBB);
            gphi->addIncoming(heapSlice, heapGrowBB);
            grownSlice = gphi;
            growEndBB = growMergeBB;
            builder.CreateBr(joinBB);
            } else {
                auto* tmp = getScratchAlloca(ul.sliceStructTy());
                builder.CreateStore(sv, tmp);
                emitSliceGrowCall(tmp);
                grownSlice = builder.CreateLoad(ul.sliceStructTy(), tmp);
                builder.CreateBr(joinBB);
            }
        } else {
            auto* tmp = getScratchAlloca(ul.sliceStructTy());
            builder.CreateStore(sv, tmp);
            emitSliceGrowCall(tmp);
            grownSlice = builder.CreateLoad(ul.sliceStructTy(), tmp);
            builder.CreateBr(joinBB);
        }

        builder.SetInsertPoint(joinBB);
        exitBBs[bi] = joinBB;
        auto* slicePhi = builder.CreatePHI(ul.sliceStructTy(), 2);
        slicePhi->addIncoming(fastSlice, fastBB);
        slicePhi->addIncoming(grownSlice, growEndBB);
        llvm::Value* ptr = builder.CreateExtractValue(slicePhi, {0});
        uint32_t sliceElemTid = (wv.type < ul.types.size()) ? ul.types[wv.type].elem : 0;
        bool elemHasPtr = (sliceElemTid > 0 && sliceElemTid < ul.types.size() && ul.types[sliceElemTid].ptr_data > 0);
        for (uint16_t k = 0; k < nElems; k++) {
            uint32_t evId = arg_of(wv, 1 + k);
            llvm::Value* ev = llvals[evId];
            llvm::Type* elemTy = (sliceElemTid > 0) ? ul.toLLVMType(sliceElemTid) : ev->getType();
            ev = ul.coerceValue(builder, ev, elemTy, ul.isUnsignedType(wf.values[evId].type));
            llvm::Value* idxV = (k == 0) ? oldLen : builder.CreateAdd(oldLen, llvm::ConstantInt::get(i64Ty, k));
            llvm::Value* dst = builder.CreateInBoundsGEP(elemTy, ptr, idxV);
            if (elemHasPtr && !ul.is_wasm && !ul.is_embedded) {
                emit_wb_store(fctx, dst, ev, false);
            } else {
                builder.CreateStore(ev, dst);
            }
        }
        llvals[vid] = slicePhi;
        break;
    }
    case OpSliceSub: {
        llvm::Value* base = llvals[arg_of(wv, 0)];
        uint32_t loId = arg_of(wv, 1), hiId = arg_of(wv, 2);
        bool loUnsigned = ul.isUnsignedType(wf.values[loId].type);
        bool hiUnsigned = ul.isUnsignedType(wf.values[hiId].type);
        llvm::Value* lo = ul.coerceValue(builder, llvals[loId], ul.wordIntTy(), loUnsigned);
        llvm::Value* hi = ul.coerceValue(builder, llvals[hiId], ul.wordIntTy(), hiUnsigned);
        if (!base || !lo || !hi) {
            llvals[vid] = llvm::Constant::getNullValue(lty);
            break;
        }
        llvm::Value* newLen = builder.CreateSub(hi, lo);
        bool maxUnsigned = wv.arg_len >= 4 && ul.isUnsignedType(wf.values[arg_of(wv, 3)].type);
        llvm::Value* maxCap = (wv.arg_len >= 4 && llvals[arg_of(wv, 3)])
            ? ul.coerceValue(builder, llvals[arg_of(wv, 3)], ul.wordIntTy(), maxUnsigned)
            : nullptr;
        auto emitSliceSubBounds = [&](llvm::Value* limit, bool isLenLimit) {
            if ((wv.flags & FlagInBounds) != 0 || !limit) return;
            // Because 0 <= limit <= MaxInt64, unsigned comparison u(x) > u(limit)
            // catches BOTH negative signed values AND out-of-range unsigned/signed values.
            llvm::Value* bad = nullptr;
            if (maxCap) {
                auto* badMax = builder.CreateICmpUGT(maxCap, limit);
                auto* badHi = builder.CreateICmpUGT(hi, maxCap);
                auto* badLo = builder.CreateICmpUGT(lo, hi);
                bad = builder.CreateOr(builder.CreateOr(badMax, badHi), badLo);
            } else {
                auto* badHi = builder.CreateICmpUGT(hi, limit);
                auto* badLo = builder.CreateICmpUGT(lo, hi);
                bad = builder.CreateOr(badHi, badLo);
            }
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            int64_t flags = (isLenLimit ? 1 : 0) | (maxCap ? 2 : 0) |
                            (loUnsigned ? 4 : 0) | (hiUnsigned ? 8 : 0) | (maxUnsigned ? 16 : 0);
            llvm::Value* maxArg = maxCap ? ul.coerceValue(builder, maxCap, i64Ty, maxUnsigned)
                                         : llvm::ConstantInt::get(i64Ty, 0);
            emit_trap_if(fctx, bad, "__llgo2_panic_slice_bounds", {
                ul.coerceValue(builder, lo, i64Ty, loUnsigned),
                ul.coerceValue(builder, hi, i64Ty, hiUnsigned),
                maxArg,
                ul.coerceValue(builder, limit, i64Ty, false),
                llvm::ConstantInt::get(i64Ty, flags),
            }, "sub");
        };
        if (base->getType()->isPointerTy()) {
            // Slicing a fixed-size array or *[N]T: base is ptr, aux_int is array len.
            llvm::Value* arrLen = llvm::ConstantInt::get(ul.wordIntTy(), wv.aux_int);
            emitSliceSubBounds(arrLen, true);
            llvm::Type* elemTy = (wv.type < ul.types.size()) ? ul.toLLVMType(ul.types[wv.type].elem) : llvm::Type::getInt8Ty(sess->ctx);
            if (!elemTy || elemTy->isVoidTy()) elemTy = llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* oldCap = maxCap ? maxCap : arrLen;
            llvm::Value* newCap = builder.CreateSub(oldCap, lo);
            llvm::Value* offPtr = builder.CreateInBoundsGEP(elemTy, base, lo);
            llvm::Value* isZeroCap = builder.CreateICmpEQ(newCap, llvm::ConstantInt::get(ul.wordIntTy(), 0));
            llvm::Value* newPtr = builder.CreateSelect(isZeroCap, base, offPtr);
            llvm::Value* res = llvm::UndefValue::get(ul.sliceStructTy());
            res = builder.CreateInsertValue(res, newPtr, {0});
            res = builder.CreateInsertValue(res, newLen, {1});
            res = builder.CreateInsertValue(res, newCap, {2});
            llvals[vid] = res;
        } else if (base->getType() == ul.stringStructTy()) {
            llvm::Value* basePtr = builder.CreateExtractValue(base, {0});
            llvm::Value* baseLen = builder.CreateExtractValue(base, {1});
            emitSliceSubBounds(baseLen, true);
            llvm::Value* offPtr = builder.CreateInBoundsGEP(llvm::Type::getInt8Ty(sess->ctx), basePtr, lo);
            llvm::Value* isEmpty = builder.CreateICmpEQ(newLen, llvm::ConstantInt::get(ul.wordIntTy(), 0));
            llvm::Value* newPtr = builder.CreateSelect(isEmpty, basePtr, offPtr);
            llvm::Value* res = llvm::UndefValue::get(ul.stringStructTy());
            res = builder.CreateInsertValue(res, newPtr, {0});
            res = builder.CreateInsertValue(res, newLen, {1});
            llvals[vid] = res;
        } else if (base->getType()->isStructTy() && base->getType()->getStructNumElements() >= 3) {
            llvm::Value* basePtr = builder.CreateExtractValue(base, {0});
            llvm::Value* baseCap = builder.CreateExtractValue(base, {2});
            uint32_t baseId = arg_of(wv, 0);
            // Fast Go slice invariant: for 2-index s[lo:] where hi == len(s),
            // 0 <= len(s) <= cap(s) always holds, so 0 <= lo <= hi <= cap
            // collapses to a single unsigned `lo > hi` check!
            bool hiIsOwnLen = !maxCap && hiId < wf.values.size() &&
                wf.values[hiId].op == OpStringLen &&
                wf.values[hiId].arg_len >= 1 &&
                arg_of(wf.values[hiId], 0) == baseId;
            if ((wv.flags & FlagInBounds) == 0) {
                if (hiIsOwnLen) {
                    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                    int64_t flags = (loUnsigned ? 4 : 0);
                    emit_trap_if(fctx, builder.CreateICmpUGT(lo, hi), "__llgo2_panic_slice_bounds", {
                        ul.coerceValue(builder, lo, i64Ty, loUnsigned),
                        ul.coerceValue(builder, hi, i64Ty, false),
                        llvm::ConstantInt::get(i64Ty, 0),
                        ul.coerceValue(builder, baseCap, i64Ty, false),
                        llvm::ConstantInt::get(i64Ty, flags),
                    }, "sub");
                } else {
                    // Go slice invariant: 0 <= len(s) <= cap(s). Exposing this lets LLVM
                    // prove hi <= cap(s) automatically whenever hi <= len(s) was already checked.
                    llvm::Value* baseLen = builder.CreateExtractValue(base, {1});
                    builder.CreateAssumption(builder.CreateICmpULE(baseLen, baseCap));
                    emitSliceSubBounds(baseCap, false);
                }
            }
            llvm::Type* elemTy = (wv.type < ul.types.size()) ? ul.toLLVMType(ul.types[wv.type].elem) : llvm::Type::getInt8Ty(sess->ctx);
            if (!elemTy || elemTy->isVoidTy()) elemTy = llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* oldCap = maxCap ? maxCap : baseCap;
            llvm::Value* newCap = builder.CreateSub(oldCap, lo);
            llvm::Value* offPtr = builder.CreateInBoundsGEP(elemTy, basePtr, lo);
            llvm::Value* isZeroCap = builder.CreateICmpEQ(newCap, llvm::ConstantInt::get(ul.wordIntTy(), 0));
            llvm::Value* newPtr = builder.CreateSelect(isZeroCap, basePtr, offPtr);
            llvm::Value* res = llvm::UndefValue::get(ul.sliceStructTy());
            res = builder.CreateInsertValue(res, newPtr, {0});
            res = builder.CreateInsertValue(res, newLen, {1});
            res = builder.CreateInsertValue(res, newCap, {2});
            llvals[vid] = res;
        } else {
            llvals[vid] = llvm::Constant::getNullValue(lty);
        }
        break;
    }
    case OpMapMake: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        if ((wv.flags & FlagStackMap) != 0 && !is_resume_fn &&
            ul.word_size == 8 && ul.ptr_size == 8 && !ul.is_wasm && !ul.is_embedded &&
            wv.type > 0 && wv.type < ul.types.size() && ul.types[wv.type].kind == TypeMap) {
            uint32_t ktid = ul.types[wv.type].key;
            uint32_t etid = ul.types[wv.type].elem;
            llvm::Type* kLL = (ktid > 0 && ktid < ul.types.size()) ? ul.toLLVMType(ktid) : nullptr;
            llvm::Type* eLL = (etid > 0 && etid < ul.types.size()) ? ul.toLLVMType(etid) : nullptr;
            if (kLL && kLL->isSized() && eLL && eLL->isSized()) {
                const auto& dl = mod.getDataLayout();
                uint64_t kSz = dl.getTypeAllocSize(kLL);
                uint64_t eSz = dl.getTypeAllocSize(eLL);
                bool indirectKey = (kSz > 128);
                bool indirectElem = (eSz > 128);
                llvm::Type* kSlotLL = indirectKey ? static_cast<llvm::Type*>(ptrTy) : kLL;
                llvm::Type* eSlotLL = indirectElem ? static_cast<llvm::Type*>(ptrTy) : eLL;
                uint64_t ksSz = dl.getTypeAllocSize(kSlotLL);
                uint64_t ksAl = std::max<uint64_t>(1, dl.getABITypeAlign(kSlotLL).value());
                uint64_t esSz = dl.getTypeAllocSize(eSlotLL);
                uint64_t esAl = std::max<uint64_t>(1, dl.getABITypeAlign(eSlotLL).value());
                auto alignUp64 = [](uint64_t v, uint64_t a) -> uint64_t {
                    return (a <= 1) ? v : ((v + a - 1) & ~(a - 1));
                };
                uint64_t elemOff = alignUp64(ksSz, esAl);
                uint64_t slotAlign = std::max(ksAl, esAl);
                uint64_t slotSize = alignUp64(elemOff + esSz, slotAlign);
                uint64_t slotsOff = alignUp64(8, slotAlign);
                uint64_t grpAlign = std::max<uint64_t>(8, slotAlign);
                uint64_t grpSize = alignUp64(slotsOff + 8 * slotSize, grpAlign);

                auto* slotTy = llvm::StructType::get(sess->ctx, {kSlotLL, eSlotLL});
                auto* groupTy = llvm::StructType::get(sess->ctx, {i64Ty, llvm::ArrayType::get(slotTy, 8)});
                if (grpSize <= 512 && grpAlign <= 16 &&
                    dl.getTypeAllocSize(slotTy) == slotSize &&
                    dl.getStructLayout(slotTy)->getElementOffset(1) == elemOff &&
                    dl.getTypeAllocSize(groupTy) == grpSize &&
                    dl.getStructLayout(groupTy)->getElementOffset(1) == slotsOff) {
                    // Exact Go 1.24+ maps.Map layout on 64-bit:
                    // { i64 used, i64 seed, ptr dirPtr, i64 dirLen, i64 flags_pad, i64 clearSeq } (48B).
                    auto* mapStructTy = llvm::StructType::get(sess->ctx, {i64Ty, i64Ty, ptrTy, i64Ty, i64Ty, i64Ty});
                    llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                    auto* mapAI = eb.CreateAlloca(mapStructTy, nullptr, "smap.hdr");
                    mapAI->setAlignment(llvm::Align(8));
                    auto* grpAI = eb.CreateAlloca(groupTy, nullptr, "smap.grp");
                    grpAI->setAlignment(llvm::Align(grpAlign));
                    auto* zero8 = llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0);
                    eb.CreateMemSet(mapAI, zero8, llvm::ConstantInt::get(i64Ty, 48), llvm::MaybeAlign(8));
                    eb.CreateMemSet(grpAI, zero8, llvm::ConstantInt::get(i64Ty, grpSize), llvm::MaybeAlign(grpAlign));

                    llvm::Value* hintV = (wv.arg_len >= 2)
                        ? ul.coerceValue(builder, llvals[arg_of(wv, 0)], i64Ty, false)
                        : llvm::ConstantInt::get(i64Ty, 0);
                    llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, wv.type);
                    llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("runtime.makemap_stack"), {
                        mapRT, hintV, mapAI, grpAI,
                    });
                    break;
                }
            }
        }
        if (wv.arg_len >= 2) {
            llvm::Value* hintV = ul.coerceValue(builder, llvals[arg_of(wv, 0)], i64Ty, false);
            llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, wv.type);
            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("runtime.makemap64"), {
                mapRT, hintV, llvm::ConstantPointerNull::get(ptrTy),
            });
        } else {
            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("runtime.makemap_small"), {});
        }
        break;
    }
    case OpMapSet: {
        uint32_t mid = arg_of(wv, 0);
        uint32_t mapTid = wf.values[mid].type;
        llvm::Value* mp = llvals[mid];
        llvm::Value* kv = llvals[arg_of(wv, 1)];
        llvm::Value* vv = llvals[arg_of(wv, 2)];
        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, mapTid);
        llvm::Value* slotPtr = emitMapKeyCall(mapTid, mapRT, mp, kv, vv->getType(), "runtime.mapassign", true);
        uint32_t etid = (mapTid < ul.types.size()) ? ul.types[mapTid].elem : 0;
        bool mapValHasPtr = (etid > 0 && etid < ul.types.size() && ul.types[etid].ptr_data > 0);
        if (mapValHasPtr && ul.isNativeGoGC()) {
            emit_wb_store(fctx, slotPtr, vv, false);
        } else {
            builder.CreateStore(vv, slotPtr);
        }
        break;
    }
    case OpMapGet: {
        uint32_t mid = arg_of(wv, 0);
        uint32_t mapTid = wf.values[mid].type;
        llvm::Value* mp = llvals[mid];
        llvm::Value* kv = llvals[arg_of(wv, 1)];
        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, mapTid);

        llvm::Type* valTy = lty;
        bool commaOk = (wv.aux_int == 1);
        if (commaOk && lty->isStructTy() && lty->getStructNumElements() >= 2) {
            valTy = lty->getStructElementType(0);
        }
        uint64_t vSz = valTy->isSized() ? mod.getDataLayout().getTypeAllocSize(valTy) : 0;
        // When !commaOk and sizeof(V) <= abi.ZeroValSize (1024), mapaccess1*
        // always returns a valid pointer (either the entry or &runtime.zeroVal[0]).
        if (!commaOk && vSz <= 1024) {
            llvm::Value* elemPtr = emitMapKeyCall(mapTid, mapRT, mp, kv, valTy, "runtime.mapaccess1", false);
            llvals[vid] = builder.CreateLoad(valTy, elemPtr);
        } else {
            llvm::Value* resPair = emitMapKeyCall(mapTid, mapRT, mp, kv, valTy, "runtime.mapaccess2", false);
            llvm::Value* slotPtr = builder.CreateExtractValue(resPair, {0});
            llvm::Value* found = builder.CreateExtractValue(resPair, {1});
            auto* hitBB = llvm::BasicBlock::Create(sess->ctx, "map.hit", llfn);
            auto* missBB = llvm::BasicBlock::Create(sess->ctx, "map.miss", llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "map.join", llfn);
            builder.CreateCondBr(found, hitBB, missBB);
            builder.SetInsertPoint(hitBB);
            llvm::Value* loaded = builder.CreateLoad(valTy, slotPtr);
            builder.CreateBr(joinBB);
            builder.SetInsertPoint(missBB);
            llvm::Value* zeroV = llvm::Constant::getNullValue(valTy);
            builder.CreateBr(joinBB);
            builder.SetInsertPoint(joinBB);
            exitBBs[bi] = joinBB;
            auto* phiVal = builder.CreatePHI(valTy, 2);
            phiVal->addIncoming(loaded, hitBB);
            phiVal->addIncoming(zeroV, missBB);
            if (commaOk) {
                llvm::Value* tup = llvm::UndefValue::get(lty);
                tup = builder.CreateInsertValue(tup, phiVal, {0});
                tup = builder.CreateInsertValue(tup, found, {1});
                llvals[vid] = tup;
            } else {
                llvals[vid] = phiVal;
            }
        }
        break;
    }
    case OpMapDelete: {
        uint32_t mid = arg_of(wv, 0);
        uint32_t mapTid = wf.values[mid].type;
        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, mapTid);
        emitMapKeyCall(mapTid, mapRT, llvals[mid], llvals[arg_of(wv, 1)], nullptr, "runtime.mapdelete", false);
        break;
    }
    case OpMapLen: {
        // maps.Map.used is guaranteed to be uint64 at offset 0 (same as Go gc).
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* mp = llvals[arg_of(wv, 0)];
        llvm::Value* nonNil = builder.CreateICmpNE(mp, llvm::ConstantPointerNull::get(ptrTy));
        auto* nonNilBB = llvm::BasicBlock::Create(sess->ctx, "mlen.ok", llfn);
        auto* nilBB = llvm::BasicBlock::Create(sess->ctx, "mlen.nil", llfn);
        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "mlen.join", llfn);
        builder.CreateCondBr(nonNil, nonNilBB, nilBB);
        builder.SetInsertPoint(nonNilBB);
        llvm::Value* used = builder.CreateLoad(i64Ty, mp);
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(nilBB);
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(joinBB);
        exitBBs[bi] = joinBB;
        auto* phi = builder.CreatePHI(i64Ty, 2);
        phi->addIncoming(used, nonNilBB);
        phi->addIncoming(llvm::ConstantInt::get(i64Ty, 0), nilBB);
        llvals[vid] = ul.coerceValue(builder, phi, lty, false);
        break;
    }
    case OpChanMake: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* capV = ul.coerceValue(builder, llvals[arg_of(wv, 0)], i64Ty, false);
        int64_t elemHasPtr = 0;
        int64_t elemSz = wv.aux_int >= 0 ? wv.aux_int : 8;
        if (wv.type < ul.types.size()) {
            uint32_t etid = ul.types[wv.type].elem;
            if (etid > 0 && etid < ul.types.size()) {
                if (ul.types[etid].ptr_data > 0) {
                    elemHasPtr = 1;
                }
                llvm::Type* elemTy = ul.toLLVMType(etid);
                if (elemTy && elemTy->isSized()) {
                    elemSz = static_cast<int64_t>(mod.getDataLayout().getTypeAllocSize(elemTy));
                }
            }
        }
        llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_make"), {
            llvm::ConstantInt::get(i64Ty, elemSz),
            capV,
            llvm::ConstantInt::get(i64Ty, elemHasPtr),
        });
        break;
    }
    case OpChanSend: {
        // Native stackful blocking channel send: materialize value on stack (zero heap alloc!).
        llvm::Value* ch = llvals[arg_of(wv, 0)];
        llvm::Value* varg = llvals[arg_of(wv, 1)];
        llvm::Value* valPtr = llvm::ConstantPointerNull::get(ptrTy);
        llvm::AllocaInst* tmp = nullptr;
        if (varg && !varg->getType()->isVoidTy() && varg->getType()->isSized() &&
            mod.getDataLayout().getTypeAllocSize(varg->getType()) > 0) {
            tmp = getScratchAlloca(varg->getType());
            builder.CreateStore(varg, tmp);
            valPtr = tmp;
        }
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_send_blocking"), {ch, valPtr});
        clearScratch(tmp, varg ? varg->getType() : nullptr);
        break;
    }
    case OpChanRecv:
    case OpChanTryRecv: {
        llvm::Value* ch = llvals[arg_of(wv, 0)];
        if (wv.op == OpChanTryRecv && (wv.flags & FlagNonBlocking) == 0) {
            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_recv"),
                                             {ch, llvals[arg_of(wv, 1)], llvals[arg_of(wv, 2)]});
            break;
        }
        bool isTryNB = (wv.op == OpChanTryRecv);
        bool wantOk = isTryNB || (wv.aux_sym == "ok");
        llvm::StructType* st = wantOk ? llvm::cast<llvm::StructType>(lty) : nullptr;
        llvm::Type* elemTy = st ? st->getElementType(0) : lty;
        llvm::Value* valPtr = llvm::ConstantPointerNull::get(ptrTy);
        llvm::AllocaInst* valTmp = nullptr;
        if (elemTy && !elemTy->isVoidTy() && elemTy->isSized() &&
            (isTryNB || mod.getDataLayout().getTypeAllocSize(elemTy) > 0)) {
            valTmp = getScratchAlloca(elemTy, 0);
            builder.CreateStore(llvm::Constant::getNullValue(elemTy), valTmp);
            valPtr = valTmp;
        }
        auto* i8TyC = llvm::Type::getInt8Ty(sess->ctx);
        llvm::AllocaInst* okTmp = nullptr;
        llvm::Value* okPtr = llvm::ConstantPointerNull::get(ptrTy);
        if (wantOk) {
            okTmp = getScratchAlloca(i8TyC, 1);
            builder.CreateStore(llvm::ConstantInt::get(i8TyC, 0), okTmp);
            okPtr = okTmp;
        }
        llvm::Value* ready = builder.CreateCall(
            ul.getOrDeclareRuntime(isTryNB ? "__llgo2_chan_try_recv_nb" : "__llgo2_chan_recv_blocking"),
            {ch, valPtr, okPtr});
        llvm::Value* vLd = valTmp ? static_cast<llvm::Value*>(builder.CreateLoad(elemTy, valTmp))
                                  : ((elemTy && !elemTy->isVoidTy()) ? llvm::Constant::getNullValue(elemTy) : nullptr);
        clearScratch(valTmp, elemTy);
        if (wantOk) {
            llvm::Value* okBool = builder.CreateICmpNE(builder.CreateLoad(i8TyC, okTmp), llvm::ConstantInt::get(i8TyC, 0));
            llvm::Value* tup = llvm::UndefValue::get(st);
            tup = builder.CreateInsertValue(tup, vLd, {0});
            tup = builder.CreateInsertValue(tup, okBool, {1});
            if (isTryNB) tup = builder.CreateInsertValue(tup, ready, {2});
            llvals[vid] = tup;
        } else if (vLd) {
            llvals[vid] = vLd;
        }
        break;
    }
    case OpCoroSuspend: {
        // Native stackful blocking select yield / park with adaptive spin.
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_coro_select_park_blocking"));
        break;
    }
    case OpChanTrySend: {
        llvm::Value* ch = llvals[arg_of(wv, 0)];
        llvm::Value* varg = llvals[arg_of(wv, 1)];
        if ((wv.flags & FlagNonBlocking) != 0) {
            auto* tmp = getScratchAlloca(varg->getType());
            builder.CreateStore(varg, tmp);
            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_send_nb"), {ch, tmp});
            clearScratch(tmp, varg->getType());
        } else {
            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_send"), {ch, varg});
        }
        break;
    }
    case OpChanSelect: {
        // Native 1-phase direct-handoff multi-channel select (`__llgo2_selectgo`).
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
        uint16_t nData = wv.arg_len > 0 ? static_cast<uint16_t>(wv.arg_len - 1) : 0;
        uint16_t ncases = static_cast<uint16_t>(nData / 3);
        auto* caseTy = llvm::StructType::get(sess->ctx, {ptrTy, ptrTy, ptrTy, i64Ty});
        llvm::Value* casesPtr = llvm::ConstantPointerNull::get(ptrTy);
        if (ncases > 0) {
            auto* arrTy = llvm::ArrayType::get(caseTy, ncases);
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* casesArr = eb.CreateAlloca(arrTy, nullptr, "sel.cases");
            llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
            for (uint16_t k = 0; k < ncases; k++) {
                bool isSend = ((static_cast<uint64_t>(wv.aux_int) >> k) & 1ULL) != 0;
                llvm::Value* chV = llvals[arg_of(wv, static_cast<uint16_t>(3 * k + 0))];
                if (!chV) chV = llvm::ConstantPointerNull::get(ptrTy);
                llvm::Value* elemPtr = llvm::ConstantPointerNull::get(ptrTy);
                llvm::Value* okPtr = llvm::ConstantPointerNull::get(ptrTy);
                if (isSend) {
                    llvm::Value* varg = llvals[arg_of(wv, static_cast<uint16_t>(3 * k + 1))];
                    if (varg && !varg->getType()->isVoidTy() && varg->getType()->isSized() &&
                        mod.getDataLayout().getTypeAllocSize(varg->getType()) > 0) {
                        auto* sendTmp = eb.CreateAlloca(varg->getType(), nullptr, "sel.send");
                        builder.CreateStore(varg, sendTmp);
                        elemPtr = sendTmp;
                    }
                } else {
                    llvm::Value* eSlot = llvals[arg_of(wv, static_cast<uint16_t>(3 * k + 1))];
                    if (eSlot && eSlot->getType()->isPointerTy()) elemPtr = eSlot;
                    llvm::Value* oSlot = llvals[arg_of(wv, static_cast<uint16_t>(3 * k + 2))];
                    if (oSlot && oSlot->getType()->isPointerTy()) okPtr = oSlot;
                }
                llvm::Value* cPtr = builder.CreateInBoundsGEP(
                    arrTy, casesArr, {zero64, llvm::ConstantInt::get(i64Ty, k)});
                builder.CreateStore(chV, builder.CreateStructGEP(caseTy, cPtr, 0));
                builder.CreateStore(elemPtr, builder.CreateStructGEP(caseTy, cPtr, 1));
                builder.CreateStore(okPtr, builder.CreateStructGEP(caseTy, cPtr, 2));
                builder.CreateStore(
                    llvm::ConstantInt::get(i64Ty, isSend ? 1 : 0),
                    builder.CreateStructGEP(caseTy, cPtr, 3));
            }
            casesPtr = casesArr;
        }
        llvm::Value* chosen = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_selectgo"), {
            casesPtr,
            llvm::ConstantInt::get(i64Ty, ncases),
            llvm::ConstantInt::get(i1Ty, 0),
        });
        llvals[vid] = ul.coerceValue(builder, chosen, lty, false);
        break;
    }
    case OpChanClose: {
        llvm::Value* ch = llvals[arg_of(wv, 0)];
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_close"), {ch});
        break;
    }
    case OpCopy: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* dst = llvals[arg_of(wv, 0)];
        llvm::Value* src = llvals[arg_of(wv, 1)];
        llvm::Value* dstPtr = builder.CreateExtractValue(dst, {0});
        llvm::Value* dstLen = ul.coerceValue(builder, builder.CreateExtractValue(dst, {1}), i64Ty, false);
        llvm::Value* srcPtr = builder.CreateExtractValue(src, {0});
        llvm::Value* srcLen = ul.coerceValue(builder, builder.CreateExtractValue(src, {1}), i64Ty, false);
        llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
        llvm::Value* minLen = builder.CreateSelect(builder.CreateICmpSLT(dstLen, srcLen), dstLen, srcLen);
        llvm::Value* n = builder.CreateSelect(builder.CreateICmpSGT(minLen, zero64), minLen, zero64);
        llvm::Value* nBytes = builder.CreateMul(n, llvm::ConstantInt::get(i64Ty, wv.aux_int > 0 ? wv.aux_int : 1));
        builder.CreateMemMove(dstPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), nBytes);
        llvals[vid] = ul.coerceValue(builder, n, lty, false);
        break;
    }
    case OpClear: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        uint32_t aid0 = arg_of(wv, 0);
        llvm::Value* x = llvals[aid0];
        if (wv.aux_sym == "map") {
            llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, wf.values[aid0].type);
            builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapclear"), {mapRT, x});
        } else if (x && x->getType()->isStructTy()) {
            llvm::Value* ptr = builder.CreateExtractValue(x, {0});
            llvm::Value* len = ul.coerceValue(builder, builder.CreateExtractValue(x, {1}), i64Ty, false);
            llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
            llvm::Value* posLen = builder.CreateSelect(builder.CreateICmpSGT(len, zero64), len, zero64);
            int64_t elemSz = wv.aux_int > 0 ? wv.aux_int : 1;
            llvm::Value* nBytes = builder.CreateMul(posLen, llvm::ConstantInt::get(i64Ty, elemSz));
            uint32_t sliceTid = wf.values[aid0].type;
            uint32_t clearElemTid = (sliceTid < ul.types.size()) ? ul.types[sliceTid].elem : 0;
            bool clearHasPtr = (clearElemTid > 0 && clearElemTid < ul.types.size() && ul.types[clearElemTid].ptr_data > 0);
            if (clearHasPtr && !ul.is_wasm && !ul.is_embedded) {
                emit_wb_memset_zero(fctx, ptr, nBytes);
            } else if (!clearHasPtr && fctx.opts && fctx.opts->opt_level >= 2 &&
                       !ul.is_wasm && !ul.is_embedded &&
                       elemSz >= 8 && (elemSz % 8) == 0) {
                // Branchless overlapping head/tail inline zeroing for small word-multiple
                // pointer-free slices (<= 128 B) — avoids bzero DYLD stub calls and
                // caller-saved register spills on hot frame clears (e.g. Wasm stack slots).
                auto* i128Ty = llvm::Type::getIntNTy(sess->ctx, 128);
                llvm::Value* z64 = llvm::ConstantInt::get(i64Ty, 0);
                llvm::Value* z128 = llvm::ConstantInt::get(i128Ty, 0);
                uint64_t elemAlign = 1;
                if (clearElemTid > 0 && clearElemTid < ul.types.size() && ul.types[clearElemTid].align > 0) {
                    elemAlign = ul.types[clearElemTid].align;
                }
                llvm::Align stAlign8(elemAlign >= 8 ? 8 : elemAlign);
                llvm::Align stAlign16(elemAlign >= 16 ? 16 : (elemAlign >= 8 ? 8 : elemAlign));
                llvm::MDBuilder mdb(sess->ctx);
                auto* hotSmall = mdb.createBranchWeights(2000, 1);

                auto* nonEmptyBB = llvm::BasicBlock::Create(sess->ctx, "clr.ne", llfn);
                auto* le32BB = llvm::BasicBlock::Create(sess->ctx, "clr.le32", llfn);
                auto* gt32BB = llvm::BasicBlock::Create(sess->ctx, "clr.gt32", llfn);
                auto* le64BB = llvm::BasicBlock::Create(sess->ctx, "clr.le64", llfn);
                auto* gt64BB = llvm::BasicBlock::Create(sess->ctx, "clr.gt64", llfn);
                auto* le128BB = llvm::BasicBlock::Create(sess->ctx, "clr.le128", llfn);
                auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "clr.slow", llfn);
                auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "clr.done", llfn);

                builder.CreateCondBr(builder.CreateICmpNE(nBytes, z64), nonEmptyBB, doneBB);

                builder.SetInsertPoint(nonEmptyBB);
                auto emitZ16 = [&](llvm::Value* base, llvm::Value* off) {
                    auto* p = builder.CreateInBoundsGEP(i8Ty, base, off);
                    auto* s = builder.CreateStore(z128, p);
                    s->setAlignment(stAlign16);
                };
                if ((elemSz % 16) != 0) {
                    auto* le16BB = llvm::BasicBlock::Create(sess->ctx, "clr.le16", llfn);
                    auto* gt16BB = llvm::BasicBlock::Create(sess->ctx, "clr.gt16", llfn);
                    builder.CreateCondBr(builder.CreateICmpULE(nBytes, llvm::ConstantInt::get(i64Ty, 16)), le16BB, gt16BB);
                    builder.SetInsertPoint(le16BB);
                    auto* s0 = builder.CreateStore(z64, ptr);
                    s0->setAlignment(stAlign8);
                    auto* pTail = builder.CreateInBoundsGEP(i8Ty, ptr, builder.CreateSub(nBytes, llvm::ConstantInt::get(i64Ty, 8)));
                    auto* s1 = builder.CreateStore(z64, pTail);
                    s1->setAlignment(stAlign8);
                    builder.CreateBr(doneBB);
                    builder.SetInsertPoint(gt16BB);
                }
                builder.CreateCondBr(builder.CreateICmpULE(nBytes, llvm::ConstantInt::get(i64Ty, 32)), le32BB, gt32BB);

                auto emitZ16Band = [&](uint64_t halfPairs) {
                    for (uint64_t k = 0; k < halfPairs; k++) {
                        emitZ16(ptr, llvm::ConstantInt::get(i64Ty, k * 16));
                    }
                    for (uint64_t k = halfPairs; k > 0; k--) {
                        emitZ16(ptr, builder.CreateSub(nBytes, llvm::ConstantInt::get(i64Ty, k * 16)));
                    }
                    builder.CreateBr(doneBB);
                };
                builder.SetInsertPoint(le32BB);
                emitZ16Band(1);

                builder.SetInsertPoint(gt32BB);
                builder.CreateCondBr(builder.CreateICmpULE(nBytes, llvm::ConstantInt::get(i64Ty, 64)), le64BB, gt64BB);
                builder.SetInsertPoint(le64BB);
                emitZ16Band(2);

                builder.SetInsertPoint(gt64BB);
                builder.CreateCondBr(builder.CreateICmpULE(nBytes, llvm::ConstantInt::get(i64Ty, 128)), le128BB, slowBB, hotSmall);
                builder.SetInsertPoint(le128BB);
                emitZ16Band(4);

                builder.SetInsertPoint(slowBB);
                builder.CreateMemSet(ptr, llvm::ConstantInt::get(i8Ty, 0), nBytes, llvm::MaybeAlign(elemAlign));
                builder.CreateBr(doneBB);

                builder.SetInsertPoint(doneBB);
                exitBBs[bi] = doneBB;
            } else {
                builder.CreateMemSet(ptr, llvm::ConstantInt::get(i8Ty, 0), nBytes, llvm::MaybeAlign(1));
            }
        }
        break;
    }
    case OpSliceAppendSlice: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* dst = llvals[arg_of(wv, 0)];
        llvm::Value* src = llvals[arg_of(wv, 1)];
        llvm::Value* srcPtr = builder.CreateExtractValue(src, {0});
        llvm::Value* srcLen = ul.coerceValue(builder, builder.CreateExtractValue(src, {1}), i64Ty, false);
        int64_t elemSz = wv.aux_int >= 0 ? wv.aux_int : 0;
        if (elemSz == 0) {
            auto* tmp = getScratchAlloca(ul.sliceStructTy());
            builder.CreateStore(dst, tmp);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_append_slice"), {
                tmp, srcPtr, srcLen, llvm::ConstantInt::get(i64Ty, 0),
            });
            llvals[vid] = builder.CreateLoad(ul.sliceStructTy(), tmp);
            break;
        }
        llvm::Value* oldPtr = builder.CreateExtractValue(dst, {0});
        llvm::Value* oldLen = ul.coerceValue(builder, builder.CreateExtractValue(dst, {1}), i64Ty, false);
        llvm::Value* oldCap = ul.coerceValue(builder, builder.CreateExtractValue(dst, {2}), i64Ty, false);
        llvm::Value* newLen = builder.CreateAdd(oldLen, srcLen);
        llvm::Value* fastOk = builder.CreateAnd(
            builder.CreateICmpULE(newLen, oldCap),
            builder.CreateICmpSGE(srcLen, llvm::ConstantInt::get(i64Ty, 0)));
        auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "apps.fast", llfn);
        auto* copyBB = llvm::BasicBlock::Create(sess->ctx, "apps.copy", llfn);
        auto* growBB = llvm::BasicBlock::Create(sess->ctx, "apps.grow", llfn);
        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "apps.join", llfn);
        builder.CreateCondBr(fastOk, fastBB, growBB);

        builder.SetInsertPoint(fastBB);
        llvm::Value* fastSlice = builder.CreateInsertValue(
            dst, ul.coerceValue(builder, newLen, ul.wordIntTy(), false), {1});
        llvm::Value* hasSrc = builder.CreateICmpSGT(srcLen, llvm::ConstantInt::get(i64Ty, 0));
        builder.CreateCondBr(hasSrc, copyBB, joinBB);

        builder.SetInsertPoint(copyBB);
        llvm::Value* byteOff = (elemSz == 1) ? oldLen : builder.CreateMul(oldLen, llvm::ConstantInt::get(i64Ty, elemSz));
        llvm::Value* byteLen = (elemSz == 1) ? srcLen : builder.CreateMul(srcLen, llvm::ConstantInt::get(i64Ty, elemSz));
        llvm::Value* dstOff = builder.CreateInBoundsGEP(llvm::Type::getInt8Ty(sess->ctx), oldPtr, byteOff);
        auto* cpyMemBB = llvm::BasicBlock::Create(sess->ctx, "apps.cpy", llfn);
        auto* zeroMemBB = llvm::BasicBlock::Create(sess->ctx, "apps.zero", llfn);
        llvm::Value* hasSrcPtr = builder.CreateICmpNE(srcPtr, llvm::ConstantPointerNull::get(ptrTy));
        builder.CreateCondBr(hasSrcPtr, cpyMemBB, zeroMemBB);
        uint32_t appElemTid = (wv.type < ul.types.size()) ? ul.types[wv.type].elem : 0;
        bool appElemHasPtr = (appElemTid > 0 && appElemTid < ul.types.size() && ul.types[appElemTid].ptr_data > 0);
        builder.SetInsertPoint(cpyMemBB);
        if (appElemHasPtr && !ul.is_wasm && !ul.is_embedded) {
            emit_wb_memmove(fctx, dstOff, srcPtr, byteLen);
        } else {
            builder.CreateMemMove(dstOff, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), byteLen);
        }
        llvm::BasicBlock* cpyEndBB = builder.GetInsertBlock();
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(zeroMemBB);
        if (appElemHasPtr && !ul.is_wasm && !ul.is_embedded) {
            emit_wb_memset_zero(fctx, dstOff, byteLen);
        } else {
            builder.CreateMemSet(dstOff, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0), byteLen, llvm::MaybeAlign(1));
        }
        llvm::BasicBlock* zeroEndBB = builder.GetInsertBlock();
        builder.CreateBr(joinBB);

        builder.SetInsertPoint(growBB);
        auto* tmp = getScratchAlloca(ul.sliceStructTy());
        builder.CreateStore(dst, tmp);
        bool growAppHasPtr = (appElemTid == 0 || appElemTid >= ul.types.size() || ul.types[appElemTid].ptr_data > 0);
        llvm::Constant* appElemDesc = nullptr;
        if (!ul.is_wasm && !ul.is_embedded && growAppHasPtr && elemSz > 0 &&
            slice_elem_needs_typed_gc(ul, appElemTid)) {
            llvm::Constant* ed = emit_or_get_gc_elem_desc(sess, mod, ul, appElemTid);
            if (!llvm::isa<llvm::ConstantPointerNull>(ed)) appElemDesc = ed;
        }
        if (appElemDesc) {
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_append_slice_typed"), {
                tmp, appElemDesc, srcPtr, srcLen, llvm::ConstantInt::get(i64Ty, elemSz),
            });
        } else {
            int64_t encAppEsz = (!growAppHasPtr && elemSz > 0 && !ul.is_wasm && !ul.is_embedded) ? -elemSz : elemSz;
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_append_slice"), {
                tmp, srcPtr, srcLen, llvm::ConstantInt::get(i64Ty, encAppEsz),
            });
        }
        llvm::Value* grownSlice = builder.CreateLoad(ul.sliceStructTy(), tmp);
        builder.CreateBr(joinBB);

        builder.SetInsertPoint(joinBB);
        exitBBs[bi] = joinBB;
        auto* slicePhi = builder.CreatePHI(ul.sliceStructTy(), 4);
        slicePhi->addIncoming(fastSlice, fastBB);
        slicePhi->addIncoming(fastSlice, cpyEndBB);
        slicePhi->addIncoming(fastSlice, zeroEndBB);
        slicePhi->addIncoming(grownSlice, growBB);
        llvals[vid] = slicePhi;
        break;
    }
    case OpUnsafeAdd: {
        llvm::Value* p = llvals[arg_of(wv, 0)];
        uint32_t offId = arg_of(wv, 1);
        llvm::Value* off = ul.coerceValue(builder, llvals[offId], ul.wordIntTy(), ul.isUnsignedType(wf.values[offId].type));
        if (p && off) {
            if (!p->getType()->isPointerTy()) p = ul.coerceValue(builder, p, ptrTy, true);
            llvals[vid] = builder.CreateGEP(llvm::Type::getInt8Ty(sess->ctx), p, off);
        } else {
            llvals[vid] = llvm::ConstantPointerNull::get(ptrTy);
        }
        break;
    }
    case OpUnsafeSlice: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* p = llvals[arg_of(wv, 0)];
        uint32_t nId = arg_of(wv, 1);
        bool nUnsigned = ul.isUnsignedType(wf.values[nId].type);
        llvm::Value* n64 = ul.coerceValue(builder, llvals[nId], i64Ty, nUnsigned);
        if ((wv.flags & FlagInBounds) == 0) {
            int64_t elemSz = wv.aux_int >= 0 ? wv.aux_int : 0;
            if (fctx.opts && fctx.opts->opt_level >= 2 && !ul.is_wasm && !ul.is_embedded && ul.ptr_size == 8) {
                llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
                llvm::Value* isZero = builder.CreateICmpEQ(n64, zero64);
                llvm::Value* nonNeg = builder.CreateICmpSGT(n64, zero64);
                llvm::Value* pNotNull = builder.CreateICmpNE(p, llvm::ConstantPointerNull::get(ptrTy));
                llvm::Value* posOk = builder.CreateAnd(nonNeg, pNotNull);
                if (elemSz > 0) {
                    uint64_t maxCount = (uint64_t(1) << 48) / static_cast<uint64_t>(elemSz);
                    llvm::Value* inCount = builder.CreateICmpULE(n64, llvm::ConstantInt::get(i64Ty, maxCount));
                    llvm::Value* memBytes = (elemSz == 1)
                        ? n64
                        : builder.CreateMul(n64, llvm::ConstantInt::get(i64Ty, static_cast<uint64_t>(elemSz)));
                    llvm::Value* lastOff = builder.CreateSub(memBytes, llvm::ConstantInt::get(i64Ty, 1));
                    llvm::Value* pInt = builder.CreatePtrToInt(p, i64Ty);
                    llvm::Value* avail = builder.CreateXor(pInt, llvm::ConstantInt::get(i64Ty, ~uint64_t(0)));
                    llvm::Value* noWrap = builder.CreateICmpULE(lastOff, avail);
                    posOk = builder.CreateAnd(posOk, builder.CreateAnd(inCount, noWrap));
                }
                llvm::Value* bad = builder.CreateNot(builder.CreateOr(isZero, posOk));
                emit_trap_if(fctx, bad, "__llgo2_unsafe_slice_check", {
                    p, n64,
                    llvm::ConstantInt::get(i64Ty, elemSz),
                    llvm::ConstantInt::get(i64Ty, nUnsigned ? 1 : 0),
                }, "uslice");
            } else {
                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_unsafe_slice_check"), {
                    p, n64,
                    llvm::ConstantInt::get(i64Ty, elemSz),
                    llvm::ConstantInt::get(i64Ty, nUnsigned ? 1 : 0),
                });
            }
        }
        llvm::Value* n = ul.coerceValue(builder, n64, ul.wordIntTy(), false);
        llvm::Value* capV = n;
        // Optional 4-arg form (ptr, len, cap, mem) emitted by dstack slice packing when len != cap.
        if (wv.arg_len >= 4) {
            uint32_t cId = arg_of(wv, 2);
            bool cUnsigned = ul.isUnsignedType(wf.values[cId].type);
            capV = ul.coerceValue(builder, llvals[cId], ul.wordIntTy(), cUnsigned);
        }
        llvm::Value* sl = llvm::UndefValue::get(ul.sliceStructTy());
        sl = builder.CreateInsertValue(sl, p, {0});
        sl = builder.CreateInsertValue(sl, n, {1});
        sl = builder.CreateInsertValue(sl, capV, {2});
        llvals[vid] = sl;
        break;
    }
    case OpUnsafeData: {
        llvm::Value* x = llvals[arg_of(wv, 0)];
        llvals[vid] = (x && x->getType()->isStructTy()) ? builder.CreateExtractValue(x, {0}) : x;
        break;
    }
    case OpUnsafeString: {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* p = llvals[arg_of(wv, 0)];
        uint32_t nId = arg_of(wv, 1);
        bool nUnsigned = ul.isUnsignedType(wf.values[nId].type);
        llvm::Value* n64 = ul.coerceValue(builder, llvals[nId], i64Ty, nUnsigned);
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_unsafe_string_check"), {
            p, n64,
            llvm::ConstantInt::get(i64Ty, nUnsigned ? 1 : 0),
        });
        llvm::Value* n = ul.coerceValue(builder, n64, ul.wordIntTy(), false);
        llvm::Value* st = llvm::UndefValue::get(ul.stringStructTy());
        st = builder.CreateInsertValue(st, p, {0});
        st = builder.CreateInsertValue(st, n, {1});
        llvals[vid] = st;
        break;
    }
    case OpMapIterInit: {
        uint32_t mid = arg_of(wv, 0);
        llvm::Value* mp = llvals[mid];
        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, wf.values[mid].type);
        if (!ul.is_wasm && !ul.is_embedded && !is_resume_fn && (wv.flags & FlagEscapes) == 0) {
            // Stack-allocate maps.Iter (192B buffer in entry block, conservatively
            // scanned by GC): zero heap allocations for every `for k, v := range m`.
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* iterBufTy = llvm::ArrayType::get(llvm::Type::getInt64Ty(sess->ctx), 24);
            auto* iterBuf = eb.CreateAlloca(iterBufTy, nullptr, ".mapiter");
            iterBuf->setAlignment(llvm::Align(8));
            llvals[vid] = builder.CreateCall(
                ul.getOrDeclareRuntime("runtime.llgo2MapIterInitInPlace"),
                {mapRT, mp, iterBuf});
        } else {
            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("runtime.llgo2MapIterInit"), {mapRT, mp});
        }
        break;
    }
    case OpMapIterNext: {
        auto* st = llvm::cast<llvm::StructType>(lty);
        llvm::Type* kTy = st->getElementType(0);
        llvm::Type* vTy = st->getElementType(1);
        llvm::Value* it = llvals[arg_of(wv, 0)];
        llvm::Value* pair = builder.CreateCall(ul.getOrDeclareRuntime("runtime.llgo2MapIterNext"), {it});
        llvm::Value* kPtr = builder.CreateExtractValue(pair, {0});
        llvm::Value* vPtr = builder.CreateExtractValue(pair, {1});
        llvm::Value* ok = builder.CreateICmpNE(kPtr, llvm::ConstantPointerNull::get(ptrTy));
        auto* hitBB = llvm::BasicBlock::Create(sess->ctx, "miter.hit", llfn);
        auto* endBB = llvm::BasicBlock::Create(sess->ctx, "miter.end", llfn);
        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "miter.join", llfn);
        builder.CreateCondBr(ok, hitBB, endBB);
        builder.SetInsertPoint(hitBB);
        llvm::Value* kLoaded = builder.CreateLoad(kTy, kPtr);
        llvm::Value* vLoaded = builder.CreateLoad(vTy, vPtr);
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(endBB);
        llvm::Value* kZero = llvm::Constant::getNullValue(kTy);
        llvm::Value* vZero = llvm::Constant::getNullValue(vTy);
        builder.CreateBr(joinBB);
        builder.SetInsertPoint(joinBB);
        exitBBs[bi] = joinBB;
        auto* kPhi = builder.CreatePHI(kTy, 2);
        kPhi->addIncoming(kLoaded, hitBB);
        kPhi->addIncoming(kZero, endBB);
        auto* vPhi = builder.CreatePHI(vTy, 2);
        vPhi->addIncoming(vLoaded, hitBB);
        vPhi->addIncoming(vZero, endBB);
        llvm::Value* tup = llvm::UndefValue::get(st);
        tup = builder.CreateInsertValue(tup, kPhi, {0});
        tup = builder.CreateInsertValue(tup, vPhi, {1});
        tup = builder.CreateInsertValue(tup, ok, {2});
        llvals[vid] = tup;
        break;
    }
        default:
            return false;
    }
    return true;
}

} // namespace llgo2
