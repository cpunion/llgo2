#include "cshim_internal.h"

#include <functional>

#include "llvm/IR/Intrinsics.h"

namespace llgo2 {

void emit_cmp_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv) {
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

    uint32_t lid = fctx.arg_of(wv, 0), rid = fctx.arg_of(wv, 1);
    std::function<bool(uint32_t, int)> isByteComparable = [&](uint32_t ctid, int depth) -> bool {
        if (ctid == 0 || ctid >= ul.types.size() || depth > 8) return true;
        const auto& ctd = ul.types[ctid];
        switch (ctd.kind) {
            case TypeString:
            case TypeInterface:
            case TypeFloat32:
            case TypeFloat64:
            case TypeComplex64:
            case TypeComplex128:
                return false;
            case TypeArray:
                return isByteComparable(ctd.elem, depth + 1);
            case TypeStruct: {
                llvm::Type* sty = ul.toLLVMType(ctid);
                uint64_t totalSz = (sty && sty->isSized()) ? mod.getDataLayout().getTypeAllocSize(sty) : 0;
                uint64_t sumSz = 0;
                for (const auto& fd : ctd.fields) {
                    if (is_blank_field_name(fd.name)) return false;
                    if (!isByteComparable(fd.type, depth + 1)) return false;
                    llvm::Type* fty = ul.toLLVMType(fd.type);
                    if (fty && fty->isSized()) sumSz += mod.getDataLayout().getTypeAllocSize(fty);
                }
                return sumSz == totalSz;
            }
            default:
                return true;
        }
    };
    if ((wv.op == OpCmpEq || wv.op == OpCmpNeq) &&
        (fctx.elidedCopyLoad[lid] || fctx.elidedCopyLoad[rid])) {
        uint32_t cmpTid = fctx.elidedCopyLoad[lid] ? wf.values[lid].type : wf.values[rid].type;
        llvm::Type* cmpTy = ul.toLLVMType(cmpTid);
        uint64_t sz = cmpTy && cmpTy->isSized() ? mod.getDataLayout().getTypeAllocSize(cmpTy) : 0;
        bool byteEq = isByteComparable(cmpTid, 0) || ul.is_wasm;
        auto getCmpPtr = [&](uint32_t sideId) -> llvm::Value* {
            if (fctx.elidedCopyLoad[sideId]) {
                return llvals[fctx.arg_of(wf.values[sideId], 0)];
            }
            llvm::Value* sv = llvals[sideId];
            if (byteEq && (!sv || llvm::isa<llvm::ConstantAggregateZero>(sv))) {
                return llvm::ConstantPointerNull::get(ptrTy);
            }
            auto* slot = fctx.getScratchAlloca(sv ? sv->getType() : cmpTy, sideId == rid ? 1 : 0);
            builder.CreateStore(sv ? sv : llvm::Constant::getNullValue(cmpTy), slot);
            return slot;
        };
        llvm::Value* la = getCmpPtr(lid);
        llvm::Value* ra = getCmpPtr(rid);
        llvm::Value* eq = nullptr;
        if (byteEq) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* eqByte = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_memequal"), {
                la, ra, llvm::ConstantInt::get(i64Ty, sz),
            });
            eq = builder.CreateICmpNE(eqByte, llvm::ConstantInt::get(eqByte->getType(), 0));
        } else {
            llvm::Constant* rt = emit_or_get_rtype(sess, mod, ul, cmpTid);
            eq = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_type_equal"), {rt, la, ra});
        }
        llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
        return;
    }
    llvm::Value* lhs = llvals[lid];
    llvm::Value* rhs = llvals[rid];
    if (!lhs || !rhs) {
        llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
        return;
    }
    bool isFP = lhs->getType()->isFloatingPointTy();
    bool isUns = ul.isUnsignedType(wf.values[lid].type);
    if (lhs->getType() != rhs->getType()) {
        rhs = ul.coerceValue(builder, rhs, lhs->getType(), isUns);
    }
    if (lhs->getType() != rhs->getType()) {
        llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
        return;
    }
    if (isFP) {
        switch (wv.op) {
            case OpCmpEq:  llvals[vid] = builder.CreateFCmpOEQ(lhs, rhs); break;
            case OpCmpNeq: llvals[vid] = builder.CreateFCmpUNE(lhs, rhs); break;
            case OpCmpLt:  llvals[vid] = builder.CreateFCmpOLT(lhs, rhs); break;
            case OpCmpLeq: llvals[vid] = builder.CreateFCmpOLE(lhs, rhs); break;
            case OpCmpGt:  llvals[vid] = builder.CreateFCmpOGT(lhs, rhs); break;
            case OpCmpGeq: llvals[vid] = builder.CreateFCmpOGE(lhs, rhs); break;
        }
    } else if (lhs->getType() == ul.stringStructTy()) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* lp = builder.CreateExtractValue(lhs, {0});
        llvm::Value* ll = ul.coerceValue(builder, builder.CreateExtractValue(lhs, {1}), i64Ty, false);
        llvm::Value* rp = builder.CreateExtractValue(rhs, {0});
        llvm::Value* rl = ul.coerceValue(builder, builder.CreateExtractValue(rhs, {1}), i64Ty, false);
        if (wv.op == OpCmpEq || wv.op == OpCmpNeq) {
            auto* lci = llvm::dyn_cast<llvm::ConstantInt>(ll);
            auto* rci = llvm::dyn_cast<llvm::ConstantInt>(rl);
            if (rci && rci->isZero()) {
                llvm::Value* z = llvm::ConstantInt::get(i64Ty, 0);
                llvals[vid] = (wv.op == OpCmpEq) ? builder.CreateICmpEQ(ll, z) : builder.CreateICmpNE(ll, z);
            } else if (lci && lci->isZero()) {
                llvm::Value* z = llvm::ConstantInt::get(i64Ty, 0);
                llvals[vid] = (wv.op == OpCmpEq) ? builder.CreateICmpEQ(rl, z) : builder.CreateICmpNE(rl, z);
            } else {
                llvm::Value* lenEq = builder.CreateICmpEQ(ll, rl);
                auto* checkBB = llvm::BasicBlock::Create(sess->ctx, "streq.chk", llfn);
                auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "streq.slow", llfn);
                auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "streq.join", llfn);
                llvm::BasicBlock* entryBB = builder.GetInsertBlock();
                builder.CreateCondBr(lenEq, checkBB, joinBB);

                builder.SetInsertPoint(checkBB);
                llvm::Value* trivialEq = builder.CreateOr(
                    builder.CreateICmpEQ(lp, rp),
                    builder.CreateICmpEQ(ll, llvm::ConstantInt::get(i64Ty, 0)));
                builder.CreateCondBr(trivialEq, joinBB, slowBB);

                builder.SetInsertPoint(slowBB);
                llvm::Value* callEq = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_str_eq"), {lp, ll, rp, rl});
                builder.CreateBr(joinBB);

                builder.SetInsertPoint(joinBB);
                exitBBs[bi] = joinBB;
                auto* eqPhi = builder.CreatePHI(llvm::Type::getInt1Ty(sess->ctx), 3);
                eqPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0), entryBB);
                eqPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 1), checkBB);
                eqPhi->addIncoming(callEq, slowBB);
                llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eqPhi) : eqPhi;
            }
        } else {
            llvm::Value* cmp = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_string_cmp"), {lp, ll, rp, rl});
            llvm::Value* zero = llvm::ConstantInt::get(cmp->getType(), 0);
            switch (wv.op) {
                case OpCmpLt:  llvals[vid] = builder.CreateICmpSLT(cmp, zero); break;
                case OpCmpLeq: llvals[vid] = builder.CreateICmpSLE(cmp, zero); break;
                case OpCmpGt:  llvals[vid] = builder.CreateICmpSGT(cmp, zero); break;
                case OpCmpGeq: llvals[vid] = builder.CreateICmpSGE(cmp, zero); break;
                default: break;
            }
        }
    } else if (lhs->getType() == ul.sliceStructTy()) {
        llvm::Value* lp = builder.CreateExtractValue(lhs, {0});
        llvm::Value* rp = builder.CreateExtractValue(rhs, {0});
        llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateICmpNE(lp, rp) : builder.CreateICmpEQ(lp, rp);
    } else if (lhs->getType() == ul.ifaceStructTy()) {
        // Fast path: comparing interface against nil (if err != nil) is a
        // single pointer test on the tab/rtype slot (zero runtime call!).
        if (llvm::isa<llvm::ConstantAggregateZero>(rhs)) {
            llvm::Value* lv = builder.CreateExtractValue(lhs, {0});
            llvm::Value* nullP = llvm::ConstantPointerNull::get(ptrTy);
            llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateICmpNE(lv, nullP) : builder.CreateICmpEQ(lv, nullP);
        } else if (llvm::isa<llvm::ConstantAggregateZero>(lhs)) {
            llvm::Value* rv = builder.CreateExtractValue(rhs, {0});
            llvm::Value* nullP = llvm::ConstantPointerNull::get(ptrTy);
            llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateICmpNE(rv, nullP) : builder.CreateICmpEQ(rv, nullP);
        } else {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
            llvm::Value* nullP = llvm::ConstantPointerNull::get(ptrTy);
            llvm::Value* lv = builder.CreateExtractValue(lhs, {0});
            llvm::Value* rv = builder.CreateExtractValue(rhs, {0});
            llvm::Value* ld = builder.CreateExtractValue(lhs, {1});
            llvm::Value* rd = builder.CreateExtractValue(rhs, {1});
            uint32_t ltid = wf.values[lid].type;
            uint32_t rtid = wf.values[rid].type;
            int64_t lEmpty = (ltid < ul.types.size() && ul.types[ltid].kind == TypeInterface && ul.types[ltid].fields.empty()) ? 1 : 0;
            int64_t rEmpty = (rtid < ul.types.size() && ul.types[rtid].kind == TypeInterface && ul.types[rtid].fields.empty()) ? 1 : 0;
            if (lEmpty == rEmpty && ul.ptr_size == 8 && fctx.opts && fctx.opts->opt_level >= 2) {
                // Inline nil + same-type direct pointer/chan/unsafe.Pointer fast-path for
                // both `any == any` and `error == error` (zero runtime call on hot comparisons!).
                // On 64-bit abi.Type, `kind` lives at offset 23 (for abi.ITab offset 23 is 0
                // padding, so kind&0x1f == 22/18/26 strictly matches valid Pointer/Chan/UnsafePointer
                // rtypes, which are unconditionally comparable and always TFlagDirectIface).
                auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
                llvm::Value* lvNull = builder.CreateICmpEQ(lv, nullP);
                llvm::Value* rvNull = builder.CreateICmpEQ(rv, nullP);
                llvm::Value* anyNull = builder.CreateOr(lvNull, rvNull);
                llvm::BasicBlock* curBB = builder.GetInsertBlock();
                auto* nonNullBB = llvm::BasicBlock::Create(sess->ctx, "ife.nn", llfn);
                auto* checkPtrBB = llvm::BasicBlock::Create(sess->ctx, "ife.ptr", llfn);
                auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "ife.slow", llfn);
                auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ife.join", llfn);
                llvm::Value* nullEq = builder.CreateAnd(lvNull, rvNull);
                builder.CreateCondBr(anyNull, joinBB, nonNullBB);

                builder.SetInsertPoint(nonNullBB);
                llvm::Value* sameV = builder.CreateICmpEQ(lv, rv);
                builder.CreateCondBr(sameV, checkPtrBB, slowBB);

                builder.SetInsertPoint(checkPtrBB);
                llvm::Value* rtPtr = lv;
                if (lEmpty == 0) {
                    llvm::Value* rtSlot = builder.CreateConstInBoundsGEP1_64(i8Ty, lv, 8);
                    rtPtr = builder.CreateLoad(ptrTy, rtSlot);
                }
                llvm::Value* rtNonNull = builder.CreateICmpNE(rtPtr, nullP);
                auto* checkKindBB = llvm::BasicBlock::Create(sess->ctx, "ife.kind", llfn);
                builder.CreateCondBr(rtNonNull, checkKindBB, slowBB);

                builder.SetInsertPoint(checkKindBB);
                llvm::Value* kindSlot = builder.CreateConstInBoundsGEP1_64(i8Ty, rtPtr, 23);
                llvm::Value* rawKind = builder.CreateLoad(i8Ty, kindSlot);
                llvm::Value* kind5 = builder.CreateAnd(rawKind, llvm::ConstantInt::get(i8Ty, 0x1F));
                llvm::Value* isPtrKind = builder.CreateICmpEQ(kind5, llvm::ConstantInt::get(i8Ty, 22));
                llvm::Value* isChanKind = builder.CreateICmpEQ(kind5, llvm::ConstantInt::get(i8Ty, 18));
                llvm::Value* isUPtrKind = builder.CreateICmpEQ(kind5, llvm::ConstantInt::get(i8Ty, 26));
                llvm::Value* isDirectCmp = builder.CreateOr(builder.CreateOr(isPtrKind, isChanKind), isUPtrKind);
                llvm::Value* dataEq = builder.CreateICmpEQ(ld, rd);
                builder.CreateCondBr(isDirectCmp, joinBB, slowBB);

                builder.SetInsertPoint(slowBB);
                llvm::Value* slowEq = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_eq"), {
                    lv, ld, rv, rd,
                    llvm::ConstantInt::get(i64Ty, lEmpty),
                    llvm::ConstantInt::get(i64Ty, rEmpty),
                });
                builder.CreateBr(joinBB);

                builder.SetInsertPoint(joinBB);
                exitBBs[bi] = joinBB;
                auto* eqPhi = builder.CreatePHI(i1Ty, 3);
                eqPhi->addIncoming(nullEq, curBB);
                eqPhi->addIncoming(dataEq, checkKindBB);
                eqPhi->addIncoming(slowEq, slowBB);
                llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eqPhi) : eqPhi;
            } else {
                llvm::Value* eq = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_eq"), {
                    lv, ld, rv, rd,
                    llvm::ConstantInt::get(i64Ty, lEmpty),
                    llvm::ConstantInt::get(i64Ty, rEmpty),
                });
                llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
            }
        }
    } else if (lhs->getType() == ul.complex64StructTy() || lhs->getType() == ul.complex128StructTy()) {
        llvm::Value* lr = builder.CreateExtractValue(lhs, {0});
        llvm::Value* li = builder.CreateExtractValue(lhs, {1});
        llvm::Value* rr = builder.CreateExtractValue(rhs, {0});
        llvm::Value* ri = builder.CreateExtractValue(rhs, {1});
        llvm::Value* eq = builder.CreateAnd(builder.CreateFCmpOEQ(lr, rr), builder.CreateFCmpOEQ(li, ri));
        llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
    } else if (lhs->getType()->isStructTy() || lhs->getType()->isArrayTy()) {
        uint32_t cmpTid = wf.values[lid].type;
        auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        // Recursive Go value equality for structs and arrays: skips blank `_`
        // fields and padding, and compares nested strings/floats/interfaces/structs/arrays
        // by Go value semantics rather than raw memcmp.
        std::function<llvm::Value*(llvm::Value*, llvm::Value*, uint32_t, int)> emitValueEq =
            [&](llvm::Value* lv, llvm::Value* rv, uint32_t vtid, int depth) -> llvm::Value* {
            llvm::Type* vty = lv->getType();
            if (vty->isFloatingPointTy()) {
                return builder.CreateFCmpOEQ(lv, rv);
            }
            if (vty->isIntegerTy() || vty->isPointerTy()) {
                return builder.CreateICmpEQ(lv, rv);
            }
            if (vty == ul.stringStructTy()) {
                return builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_str_eq"), {
                    builder.CreateExtractValue(lv, {0}),
                    ul.coerceValue(builder, builder.CreateExtractValue(lv, {1}), i64Ty, false),
                    builder.CreateExtractValue(rv, {0}),
                    ul.coerceValue(builder, builder.CreateExtractValue(rv, {1}), i64Ty, false),
                });
            }
            if (vty == ul.ifaceStructTy()) {
                int64_t isEmp = (vtid < ul.types.size() && ul.types[vtid].kind == TypeInterface && ul.types[vtid].fields.empty()) ? 1 : 0;
                return builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_eq"), {
                    builder.CreateExtractValue(lv, {0}),
                    builder.CreateExtractValue(lv, {1}),
                    builder.CreateExtractValue(rv, {0}),
                    builder.CreateExtractValue(rv, {1}),
                    llvm::ConstantInt::get(i64Ty, isEmp),
                    llvm::ConstantInt::get(i64Ty, isEmp),
                });
            }
            if (vty == ul.complex64StructTy() || vty == ul.complex128StructTy()) {
                return builder.CreateAnd(
                    builder.CreateFCmpOEQ(builder.CreateExtractValue(lv, {0}), builder.CreateExtractValue(rv, {0})),
                    builder.CreateFCmpOEQ(builder.CreateExtractValue(lv, {1}), builder.CreateExtractValue(rv, {1})));
            }
            std::function<bool(uint32_t, int)> typeHasInterface = [&](uint32_t ctid, int d) -> bool {
                if (ctid == 0 || ctid >= ul.types.size() || d > 8) return false;
                const auto& ctd = ul.types[ctid];
                if (ctd.kind == TypeInterface) return true;
                if (ctd.kind == TypeArray) return typeHasInterface(ctd.elem, d + 1);
                if (ctd.kind == TypeStruct) {
                    for (const auto& fd : ctd.fields) {
                        if (!is_blank_field_name(fd.name) && typeHasInterface(fd.type, d + 1)) return true;
                    }
                }
                return false;
            };
            if (depth < 8 && vtid > 0 && vtid < ul.types.size() && ul.types[vtid].kind == TypeStruct && vty->isStructTy()) {
                const auto& fds = ul.types[vtid].fields;
                if (fds.size() <= 32 && fds.size() == vty->getStructNumElements()) {
                    if (typeHasInterface(vtid, 0)) {
                        auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "eq.st.done", llfn);
                        std::vector<std::pair<llvm::Value*, llvm::BasicBlock*>> incomings;
                        for (size_t fi = 0; fi < fds.size(); fi++) {
                            if (is_blank_field_name(fds[fi].name)) continue;
                            llvm::Value* lf = builder.CreateExtractValue(lv, {static_cast<unsigned>(fi)});
                            llvm::Value* rf = builder.CreateExtractValue(rv, {static_cast<unsigned>(fi)});
                            llvm::Value* feq = emitValueEq(lf, rf, fds[fi].type, depth + 1);
                            if (!feq) continue;
                            auto* nextBB = llvm::BasicBlock::Create(sess->ctx, "eq.st.next", llfn);
                            incomings.push_back({llvm::ConstantInt::get(i1Ty, 0), builder.GetInsertBlock()});
                            builder.CreateCondBr(feq, nextBB, doneBB);
                            builder.SetInsertPoint(nextBB);
                        }
                        incomings.push_back({llvm::ConstantInt::get(i1Ty, 1), builder.GetInsertBlock()});
                        builder.CreateBr(doneBB);
                        builder.SetInsertPoint(doneBB);
                        exitBBs[bi] = doneBB;
                        auto* phi = builder.CreatePHI(i1Ty, static_cast<unsigned>(incomings.size()));
                        for (auto& inc : incomings) phi->addIncoming(inc.first, inc.second);
                        return phi;
                    }
                    llvm::Value* eq = llvm::ConstantInt::get(i1Ty, 1);
                    for (size_t fi = 0; fi < fds.size(); fi++) {
                        if (is_blank_field_name(fds[fi].name)) continue;
                        llvm::Value* lf = builder.CreateExtractValue(lv, {static_cast<unsigned>(fi)});
                        llvm::Value* rf = builder.CreateExtractValue(rv, {static_cast<unsigned>(fi)});
                        llvm::Value* feq = emitValueEq(lf, rf, fds[fi].type, depth + 1);
                        if (feq) eq = builder.CreateAnd(eq, feq);
                    }
                    return eq;
                }
            }
            if (depth < 8 && vtid > 0 && vtid < ul.types.size() && ul.types[vtid].kind == TypeArray && vty->isArrayTy()) {
                uint64_t alen = vty->getArrayNumElements();
                uint32_t etid = ul.types[vtid].elem;
                if (alen <= 16) {
                    if (typeHasInterface(etid, 0)) {
                        auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "eq.arr.done", llfn);
                        std::vector<std::pair<llvm::Value*, llvm::BasicBlock*>> incomings;
                        for (uint64_t ai = 0; ai < alen; ai++) {
                            llvm::Value* le = builder.CreateExtractValue(lv, {static_cast<unsigned>(ai)});
                            llvm::Value* re = builder.CreateExtractValue(rv, {static_cast<unsigned>(ai)});
                            llvm::Value* eeq = emitValueEq(le, re, etid, depth + 1);
                            if (!eeq) continue;
                            auto* nextBB = llvm::BasicBlock::Create(sess->ctx, "eq.arr.next", llfn);
                            incomings.push_back({llvm::ConstantInt::get(i1Ty, 0), builder.GetInsertBlock()});
                            builder.CreateCondBr(eeq, nextBB, doneBB);
                            builder.SetInsertPoint(nextBB);
                        }
                        incomings.push_back({llvm::ConstantInt::get(i1Ty, 1), builder.GetInsertBlock()});
                        builder.CreateBr(doneBB);
                        builder.SetInsertPoint(doneBB);
                        exitBBs[bi] = doneBB;
                        auto* phi = builder.CreatePHI(i1Ty, static_cast<unsigned>(incomings.size()));
                        for (auto& inc : incomings) phi->addIncoming(inc.first, inc.second);
                        return phi;
                    }
                    llvm::Value* eq = llvm::ConstantInt::get(i1Ty, 1);
                    for (uint64_t ai = 0; ai < alen; ai++) {
                        llvm::Value* le = builder.CreateExtractValue(lv, {static_cast<unsigned>(ai)});
                        llvm::Value* re = builder.CreateExtractValue(rv, {static_cast<unsigned>(ai)});
                        llvm::Value* eeq = emitValueEq(le, re, etid, depth + 1);
                        if (eeq) eq = builder.CreateAnd(eq, eeq);
                    }
                    return eq;
                }
            }
            if (vty->isSized()) {
                uint64_t fsz = mod.getDataLayout().getTypeAllocSize(vty);
                if (fsz == 0) {
                    return llvm::ConstantInt::get(i1Ty, 1);
                }
                if (!ul.is_wasm && vtid > 0 && vtid < ul.types.size() && !isByteComparable(vtid, 0)) {
                    auto* fla = fctx.getScratchAlloca(vty, 0);
                    builder.CreateStore(lv, fla);
                    auto* fra = fctx.getScratchAlloca(vty, 1);
                    builder.CreateStore(rv, fra);
                    llvm::Constant* rt = emit_or_get_rtype(sess, mod, ul, vtid);
                    return builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_type_equal"), {rt, fla, fra});
                }
                llvm::Value* fla = (llvm::isa<llvm::ConstantAggregateZero>(lv) && fsz > 64)
                    ? static_cast<llvm::Value*>(llvm::ConstantPointerNull::get(ptrTy))
                    : [&]() -> llvm::Value* { auto* p = fctx.getScratchAlloca(vty, 0); builder.CreateStore(lv, p); return p; }();
                llvm::Value* fra = (llvm::isa<llvm::ConstantAggregateZero>(rv) && fsz > 64)
                    ? static_cast<llvm::Value*>(llvm::ConstantPointerNull::get(ptrTy))
                    : [&]() -> llvm::Value* { auto* p = fctx.getScratchAlloca(vty, 1); builder.CreateStore(rv, p); return p; }();
                llvm::Value* me = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_memequal"), {
                    fla, fra, llvm::ConstantInt::get(i64Ty, fsz),
                });
                return builder.CreateICmpNE(me, llvm::ConstantInt::get(me->getType(), 0));
            }
            return llvm::ConstantInt::get(i1Ty, 1);
        };
        llvm::Value* eq = emitValueEq(lhs, rhs, cmpTid, 0);
        llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
    } else {
        switch (wv.op) {
            case OpCmpEq:  llvals[vid] = builder.CreateICmpEQ(lhs, rhs); break;
            case OpCmpNeq: llvals[vid] = builder.CreateICmpNE(lhs, rhs); break;
            case OpCmpLt:  llvals[vid] = isUns ? builder.CreateICmpULT(lhs, rhs) : builder.CreateICmpSLT(lhs, rhs); break;
            case OpCmpLeq: llvals[vid] = isUns ? builder.CreateICmpULE(lhs, rhs) : builder.CreateICmpSLE(lhs, rhs); break;
            case OpCmpGt:  llvals[vid] = isUns ? builder.CreateICmpUGT(lhs, rhs) : builder.CreateICmpSGT(lhs, rhs); break;
            case OpCmpGeq: llvals[vid] = isUns ? builder.CreateICmpUGE(lhs, rhs) : builder.CreateICmpSGE(lhs, rhs); break;
        }
    }
}

void emit_convert_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& ul = fctx.ul;
    const auto* opts = fctx.opts;
    const auto& wf = fctx.wf;
    auto* llfn = fctx.llfn;
    auto& builder = fctx.builder;
    auto& llvals = fctx.llvals;
    auto& exitBBs = fctx.exitBBs;
    uint32_t bi = fctx.bi;

    uint32_t sid = fctx.arg_of(wv, 0);
    llvm::Value* sv = llvals[sid];
    if (!sv || lty->isVoidTy()) return;
    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
    // Handle Go string <-> []byte and string <-> []rune.
    if (sv->getType() == ul.stringStructTy() && lty == ul.sliceStructTy()) {
        llvm::Value* p = builder.CreateExtractValue(sv, {0});
        llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
        bool isRuneSlice = false;
        if (wv.type < ul.types.size()) {
            uint32_t et = ul.types[wv.type].elem;
            if (et < ul.types.size() && ul.types[et].kind == TypeInt32) {
                isRuneSlice = true;
            }
        }
        if (!isRuneSlice && (wv.flags & FlagZeroCopyBytes) != 0) {
            // Read-only non-escaping []byte(s): alias string backing bytes directly (0 alloc, 0 copy).
            // Preserve Go's non-nil guarantee for []byte("") using branchless select with __llgo2_zerobase.
            auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
            llvm::Value* zb = mod.getOrInsertGlobal("__llgo2_zerobase", llvm::Type::getInt8Ty(sess->ctx));
            llvm::Value* isNull = builder.CreateICmpEQ(p, llvm::ConstantPointerNull::get(ptrTy));
            llvm::Value* nonNullP = builder.CreateSelect(isNull, zb, p);
            llvm::Value* lw = ul.coerceValue(builder, l, ul.wordIntTy(), false);
            llvm::Value* resS = llvm::UndefValue::get(ul.sliceStructTy());
            resS = builder.CreateInsertValue(resS, nonNullP, {0});
            resS = builder.CreateInsertValue(resS, lw, {1});
            resS = builder.CreateInsertValue(resS, lw, {2});
            llvals[vid] = resS;
        } else if (!isRuneSlice && !fctx.is_resume_fn && (wv.flags & FlagStackSlice) != 0 &&
            sid < wf.values.size() && wf.values[sid].op == OpConstString &&
            !wf.values[sid].aux_sym.empty() && wf.values[sid].aux_sym.size() <= 4096) {
            uint64_t slen = static_cast<uint64_t>(wf.values[sid].aux_sym.size());
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* arrTy = llvm::ArrayType::get(llvm::Type::getInt8Ty(sess->ctx), slen);
            auto* buf = eb.CreateAlloca(arrTy);
            buf->setAlignment(llvm::Align(8));
            builder.CreateMemCpy(buf, llvm::MaybeAlign(8), p, llvm::MaybeAlign(1), llvm::ConstantInt::get(i64Ty, slen));
            llvm::Value* resS = llvm::UndefValue::get(ul.sliceStructTy());
            resS = builder.CreateInsertValue(resS, buf, {0});
            resS = builder.CreateInsertValue(resS, llvm::ConstantInt::get(ul.wordIntTy(), slen), {1});
            resS = builder.CreateInsertValue(resS, llvm::ConstantInt::get(ul.wordIntTy(), slen), {2});
            llvals[vid] = resS;
        } else if (!isRuneSlice && !fctx.is_resume_fn && (wv.flags & FlagStackSlice) != 0) {
            // Non-escaping dynamic string -> []byte: copy into a 32-byte stack buffer when
            // len <= 32 (matching Go runtime.stringtoslicebyte(&tmpBuf, s); 0 heap allocs!).
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* arrTy = llvm::ArrayType::get(llvm::Type::getInt8Ty(sess->ctx), 32);
            auto* sbuf = eb.CreateAlloca(arrTy);
            sbuf->setAlignment(llvm::Align(8));
            auto* tmp = fctx.getScratchAlloca(ul.sliceStructTy());
            llvm::Value* isSmall = builder.CreateICmpULE(l, llvm::ConstantInt::get(i64Ty, 32));
            auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "s2b.stk", fctx.llfn);
            auto* cpBB = llvm::BasicBlock::Create(sess->ctx, "s2b.stk.cp", fctx.llfn);
            auto* fastDoneBB = llvm::BasicBlock::Create(sess->ctx, "s2b.stk.done", fctx.llfn);
            auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "s2b.heap", fctx.llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "s2b.join", fctx.llfn);
            builder.CreateCondBr(isSmall, fastBB, slowBB);

            builder.SetInsertPoint(fastBB);
            llvm::Value* nonZero = builder.CreateICmpNE(l, llvm::ConstantInt::get(i64Ty, 0));
            builder.CreateCondBr(nonZero, cpBB, fastDoneBB);

            builder.SetInsertPoint(cpBB);
            builder.CreateMemCpy(sbuf, llvm::MaybeAlign(8), p, llvm::MaybeAlign(1), l);
            builder.CreateBr(fastDoneBB);

            builder.SetInsertPoint(fastDoneBB);
            llvm::Value* lw = ul.coerceValue(builder, l, ul.wordIntTy(), false);
            llvm::Value* fastS = llvm::UndefValue::get(ul.sliceStructTy());
            fastS = builder.CreateInsertValue(fastS, sbuf, {0});
            fastS = builder.CreateInsertValue(fastS, lw, {1});
            fastS = builder.CreateInsertValue(fastS, lw, {2});
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(slowBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_str_to_bytes"), {tmp, p, l});
            llvm::Value* slowS = builder.CreateLoad(ul.sliceStructTy(), tmp);
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(joinBB);
            fctx.exitBBs[fctx.bi] = joinBB;
            auto* phi = builder.CreatePHI(ul.sliceStructTy(), 2);
            phi->addIncoming(fastS, fastDoneBB);
            phi->addIncoming(slowS, slowBB);
            llvals[vid] = phi;
        } else {
            auto* tmp = fctx.getScratchAlloca(ul.sliceStructTy());
            builder.CreateCall(ul.getOrDeclareRuntime(isRuneSlice ? "__llgo2_str_to_runes" : "__llgo2_str_to_bytes"), {tmp, p, l});
            llvals[vid] = builder.CreateLoad(ul.sliceStructTy(), tmp);
        }
    } else if (sv->getType() == ul.sliceStructTy() && lty == ul.stringStructTy()) {
        llvm::Value* p = builder.CreateExtractValue(sv, {0});
        llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
        bool isRuneSlice = false;
        uint32_t srcTid = wf.values[sid].type;
        if (srcTid < ul.types.size()) {
            uint32_t et = ul.types[srcTid].elem;
            if (et < ul.types.size() && ul.types[et].kind == TypeInt32) {
                isRuneSlice = true;
            }
        }
        if (!isRuneSlice && (wv.flags & FlagStackSlice) != 0) {
            // Zero-copy non-escaping string([]byte) view (0 heap alloc!).
            llvm::Value* resStr = llvm::UndefValue::get(ul.stringStructTy());
            resStr = builder.CreateInsertValue(resStr, p, {0});
            resStr = builder.CreateInsertValue(resStr, ul.coerceValue(builder, l, ul.wordIntTy(), false), {1});
            llvals[vid] = resStr;
        } else {
            auto* tmp = fctx.getScratchAlloca(ul.stringStructTy());
            builder.CreateCall(ul.getOrDeclareRuntime(isRuneSlice ? "__llgo2_runes_to_str" : "__llgo2_bytes_to_str"), {tmp, p, l});
            llvals[vid] = builder.CreateLoad(ul.stringStructTy(), tmp);
        }
    } else if ((sv->getType() == ul.complex64StructTy() || sv->getType() == ul.complex128StructTy()) &&
               (lty == ul.complex64StructTy() || lty == ul.complex128StructTy())) {
        auto* dstTy = llvm::cast<llvm::StructType>(lty);
        llvm::Type* ety = dstTy->getElementType(0);
        llvm::Value* re = ul.coerceValue(builder, builder.CreateExtractValue(sv, {0}), ety, false);
        llvm::Value* im = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), ety, false);
        llvm::Value* res = llvm::UndefValue::get(dstTy);
        res = builder.CreateInsertValue(res, re, {0});
        res = builder.CreateInsertValue(res, im, {1});
        llvals[vid] = res;
    } else if ((sv->getType()->isFloatingPointTy() || sv->getType()->isIntegerTy()) &&
               (lty == ul.complex64StructTy() || lty == ul.complex128StructTy())) {
        auto* dstTy = llvm::cast<llvm::StructType>(lty);
        llvm::Type* ety = dstTy->getElementType(0);
        llvm::Value* re = ul.coerceValue(builder, sv, ety, ul.isUnsignedType(wf.values[sid].type));
        llvm::Value* res = llvm::UndefValue::get(dstTy);
        res = builder.CreateInsertValue(res, re, {0});
        res = builder.CreateInsertValue(res, llvm::ConstantFP::get(ety, 0.0), {1});
        llvals[vid] = res;
    } else if (sv->getType() == ul.sliceStructTy() && lty->isArrayTy()) {
        auto* aty = llvm::cast<llvm::ArrayType>(lty);
        uint64_t n = aty->getNumElements();
        if (n == 0) {
            llvals[vid] = llvm::Constant::getNullValue(lty);
        } else {
            llvm::Value* p = builder.CreateExtractValue(sv, {0});
            llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
            llvm::Value* need = llvm::ConstantInt::get(i64Ty, n);
            llvm::Value* oob = builder.CreateICmpSLT(l, need);
            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "s2a.oob", llfn);
            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "s2a.ok", llfn);
            builder.CreateCondBr(oob, trapBB, okBB);
            builder.SetInsertPoint(trapBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_slice_to_array"), {l, need});
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            exitBBs[bi] = okBB;
            llvals[vid] = builder.CreateLoad(lty, p);
        }
    } else if (sv->getType() == ul.sliceStructTy() && lty->isPointerTy()) {
        // Go 1.17+ slice-to-array-pointer conversion: (*[N]T)(s) with length check!
        llvm::Value* p = builder.CreateExtractValue(sv, {0});
        int64_t arrLen = 0;
        if (wv.type < ul.types.size() && ul.types[wv.type].kind == TypePointer) {
            uint32_t et = ul.types[wv.type].elem;
            if (et < ul.types.size() && ul.types[et].kind == TypeArray) {
                arrLen = ul.types[et].length;
            }
        }
        if (arrLen > 0) {
            llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
            llvm::Value* need = llvm::ConstantInt::get(i64Ty, arrLen);
            llvm::Value* oob = builder.CreateICmpSLT(l, need);
            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "s2ap.oob", llfn);
            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "s2ap.ok", llfn);
            builder.CreateCondBr(oob, trapBB, okBB);
            builder.SetInsertPoint(trapBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_slice_to_array"), {l, need});
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            exitBBs[bi] = okBB;
        }
        llvals[vid] = p;
    } else if (sv->getType()->isIntegerTy() && lty == ul.stringStructTy()) {
        llvm::Value* r = ul.coerceValue(builder, sv, i64Ty, ul.isUnsignedType(wf.values[sid].type));
        auto* tmp = fctx.getScratchAlloca(ul.stringStructTy());
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_rune_to_str"), {tmp, r});
        llvals[vid] = builder.CreateLoad(ul.stringStructTy(), tmp);
    } else if (sv->getType()->isFloatingPointTy() && lty->isIntegerTy()) {
        // Float->integer conversion uses destination integer signedness (NOT source float!).
        // On ARM64/Go, conversions to sub-32-bit integers (int8/uint8/int16/uint16)
        // convert to signed i32 first and truncate (matching fcvtzs w, d + trunc),
        // while 32/64-bit targets saturate directly with their target signedness.
        unsigned bw = lty->getIntegerBitWidth();
        if (bw < 32) {
            auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
            llvm::Function* fn = llvm::Intrinsic::getOrInsertDeclaration(
                &mod, llvm::Intrinsic::fptosi_sat, {i32Ty, sv->getType()});
            llvm::Value* v32 = builder.CreateCall(fn, {sv});
            llvals[vid] = builder.CreateTrunc(v32, lty);
        } else if (bw == 32 && ul.isUnsignedType(wv.type) && !(opts && opts->float_to_uint32_sat)) {
            // On ARM64 Go, float->uint32 uses fcvtzs to i64 then truncates to i32
            // (matching convinline.go on negative floats like -1.5 -> 0xffffffff).
            // Under -gcflags=-d=converthash=qy (convert5.go), fall through to fptoui_sat.
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Function* fn = llvm::Intrinsic::getOrInsertDeclaration(
                &mod, llvm::Intrinsic::fptosi_sat, {i64Ty, sv->getType()});
            llvm::Value* v64 = builder.CreateCall(fn, {sv});
            llvals[vid] = builder.CreateTrunc(v64, lty);
        } else {
            auto intr = ul.isUnsignedType(wv.type) ? llvm::Intrinsic::fptoui_sat : llvm::Intrinsic::fptosi_sat;
            llvm::Function* fn = llvm::Intrinsic::getOrInsertDeclaration(&mod, intr, {lty, sv->getType()});
            llvals[vid] = builder.CreateCall(fn, {sv});
        }
    } else {
        llvals[vid] = ul.coerceValue(builder, sv, lty, ul.isUnsignedType(wf.values[sid].type));
    }
}

} // namespace llgo2
