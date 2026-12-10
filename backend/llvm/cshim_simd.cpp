#include "cshim_internal.h"

#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/IntrinsicsAArch64.h"
#include "llvm/IR/IntrinsicsX86.h"
#include "llvm/IR/MDBuilder.h"

namespace llgo2 {

static bool isVecElemUnsigned(const UnitLowering& ul, uint32_t tid) {
    if (tid == 0 || tid >= ul.types.size()) return false;
    const auto& td = ul.types[tid];
    if (td.kind == TypeVector && td.elem < ul.types.size()) {
        return ul.isUnsignedType(td.elem);
    }
    return ul.isUnsignedType(tid);
}

static llvm::Value* splatScalar(llvm::IRBuilder<>& builder, llvm::Value* s, unsigned lanes) {
    auto& ctx = builder.getContext();
    auto* vty = llvm::FixedVectorType::get(s->getType(), lanes);
    llvm::Value* ins = builder.CreateInsertElement(llvm::PoisonValue::get(vty), s, builder.getInt32(0));
    llvm::SmallVector<int, 16> mask(lanes, 0);
    return builder.CreateShuffleVector(ins, llvm::PoisonValue::get(vty), mask);
}

static llvm::Value* maskToI1Vec(llvm::IRBuilder<>& builder, llvm::Value* maskVec) {
    auto* vty = llvm::cast<llvm::FixedVectorType>(maskVec->getType());
    if (vty->getElementType()->isIntegerTy(1)) return maskVec;
    llvm::Value* zero = llvm::Constant::getNullValue(vty);
    return builder.CreateICmpSLT(maskVec, zero);
}

static llvm::Value* i1VecToMask(llvm::IRBuilder<>& builder, llvm::Value* i1Vec, llvm::Type* dstMaskTy) {
    if (!dstMaskTy || !dstMaskTy->isVectorTy()) return i1Vec;
    auto* dvt = llvm::cast<llvm::FixedVectorType>(dstMaskTy);
    if (dvt->getElementType()->isIntegerTy(1)) return i1Vec;
    return builder.CreateSExt(i1Vec, dvt);
}

static llvm::Value* callVecIntrinsic(
    llvm::Module& mod,
    llvm::IRBuilder<>& builder,
    llvm::Intrinsic::ID id,
    llvm::ArrayRef<llvm::Type*> overloadTys,
    llvm::ArrayRef<llvm::Value*> args) {
    auto* fn = llvm::Intrinsic::getOrInsertDeclaration(&mod, id, overloadTys);
    return builder.CreateCall(fn, args);
}

llvm::Value* emit_simd_op(
    llgo2_session* sess,
    llvm::Module& mod,
    llvm::IRBuilder<>& builder,
    UnitLowering& ul,
    llvm::Function* llfn,
    llvm::BasicBlock*& curExitBB,
    uint16_t sop,
    int64_t imm,
    uint32_t flags,
    const std::string& sym,
    llvm::ArrayRef<llvm::Value*> args,
    llvm::ArrayRef<uint32_t> argTids,
    llvm::Type* retTy,
    uint32_t retTid,
    std::string* errOut) {
    auto& ctx = mod.getContext();
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);

    auto argVal = [&](size_t i) -> llvm::Value* {
        return (i < args.size()) ? args[i] : nullptr;
    };
    auto argTid = [&](size_t i) -> uint32_t {
        return (i < argTids.size()) ? argTids[i] : 0;
    };

    switch (static_cast<SimdOp>(sop)) {
        case SIMDLen: {
            uint64_t lanes = 1;
            if (auto* v = argVal(0)) {
                if (auto* vt = llvm::dyn_cast<llvm::FixedVectorType>(v->getType())) {
                    lanes = vt->getNumElements();
                }
            }
            return llvm::ConstantInt::get(retTy ? retTy : ul.wordIntTy(), lanes);
        }

        case SIMDLoadArray: {
            llvm::Value* p = argVal(0);
            if (!p || !retTy || !retTy->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(retTy);
            uint64_t elemAlign = mod.getDataLayout().getABITypeAlign(vt->getElementType()).value();
            auto* ld = builder.CreateLoad(vt, p);
            ld->setAlignment(llvm::Align(elemAlign));
            return ld;
        }

        case SIMDStoreArray: {
            llvm::Value* v = argVal(0);
            llvm::Value* p = argVal(1);
            if (!v || !p || !v->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(v->getType());
            uint64_t elemAlign = mod.getDataLayout().getABITypeAlign(vt->getElementType()).value();
            auto* st = builder.CreateStore(v, p);
            st->setAlignment(llvm::Align(elemAlign));
            return nullptr;
        }

        case SIMDLoadSlice: {
            llvm::Value* sl = argVal(0);
            if (!sl || !retTy || !retTy->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(retTy);
            uint64_t lanes = vt->getNumElements();
            llvm::Value* dataPtr = builder.CreateExtractValue(sl, {0});
            if ((flags & FlagInBounds) == 0) {
                llvm::Value* slLen = ul.coerceValue(builder, builder.CreateExtractValue(sl, {1}), i64Ty, false);
                llvm::Value* need = llvm::ConstantInt::get(i64Ty, lanes);
                llvm::Value* oob = builder.CreateICmpULT(slLen, need);
                auto* trapBB = llvm::BasicBlock::Create(ctx, "simd.ld.oob", llfn);
                auto* okBB = llvm::BasicBlock::Create(ctx, "simd.ld.ok", llfn);
                auto* br = builder.CreateCondBr(oob, trapBB, okBB);
                llvm::MDBuilder mdb(ctx);
                br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                builder.SetInsertPoint(trapBB);
                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {need, slLen});
                builder.CreateUnreachable();
                builder.SetInsertPoint(okBB);
                curExitBB = okBB;
            }
            uint64_t elemAlign = mod.getDataLayout().getABITypeAlign(vt->getElementType()).value();
            auto* ld = builder.CreateLoad(vt, dataPtr);
            ld->setAlignment(llvm::Align(elemAlign));
            return ld;
        }

        case SIMDStoreSlice: {
            llvm::Value* v = argVal(0);
            llvm::Value* sl = argVal(1);
            if (!v || !sl || !v->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(v->getType());
            uint64_t lanes = vt->getNumElements();
            llvm::Value* dataPtr = builder.CreateExtractValue(sl, {0});
            if ((flags & FlagInBounds) == 0) {
                llvm::Value* slLen = ul.coerceValue(builder, builder.CreateExtractValue(sl, {1}), i64Ty, false);
                llvm::Value* need = llvm::ConstantInt::get(i64Ty, lanes);
                llvm::Value* oob = builder.CreateICmpULT(slLen, need);
                auto* trapBB = llvm::BasicBlock::Create(ctx, "simd.st.oob", llfn);
                auto* okBB = llvm::BasicBlock::Create(ctx, "simd.st.ok", llfn);
                auto* br = builder.CreateCondBr(oob, trapBB, okBB);
                llvm::MDBuilder mdb(ctx);
                br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                builder.SetInsertPoint(trapBB);
                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {need, slLen});
                builder.CreateUnreachable();
                builder.SetInsertPoint(okBB);
                curExitBB = okBB;
            }
            uint64_t elemAlign = mod.getDataLayout().getABITypeAlign(vt->getElementType()).value();
            auto* st = builder.CreateStore(v, dataPtr);
            st->setAlignment(llvm::Align(elemAlign));
            return nullptr;
        }

        case SIMDLoadPart: {
            llvm::Value* sl = argVal(0);
            if (!sl || !retTy) break;
            bool isTuple = retTy->isStructTy() && retTy->getStructNumElements() == 2;
            llvm::Type* vecTy = isTuple ? retTy->getStructElementType(0) : retTy;
            if (!vecTy || !vecTy->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(vecTy);
            uint64_t lanes = vt->getNumElements();
            uint64_t elemBytes = mod.getDataLayout().getTypeAllocSize(vt->getElementType());
            llvm::Value* dataPtr = builder.CreateExtractValue(sl, {0});
            llvm::Value* slLen = ul.coerceValue(builder, builder.CreateExtractValue(sl, {1}), i64Ty, false);
            llvm::Value* maxLanes = llvm::ConstantInt::get(i64Ty, lanes);
            llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
            llvm::Value* clamped = builder.CreateSelect(builder.CreateICmpSLT(slLen, zero64), zero64, slLen);
            clamped = builder.CreateSelect(builder.CreateICmpSGT(clamped, maxLanes), maxLanes, clamped);
            llvm::Value* copyBytes = (elemBytes == 1) ? clamped : builder.CreateMul(clamped, llvm::ConstantInt::get(i64Ty, elemBytes));
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* tmp = eb.CreateAlloca(vt);
            builder.CreateStore(llvm::Constant::getNullValue(vt), tmp);
            auto* cpyBB = llvm::BasicBlock::Create(ctx, "simd.ldp.cpy", llfn);
            auto* doneBB = llvm::BasicBlock::Create(ctx, "simd.ldp.done", llfn);
            builder.CreateCondBr(builder.CreateICmpSGT(copyBytes, zero64), cpyBB, doneBB);
            builder.SetInsertPoint(cpyBB);
            builder.CreateMemCpy(tmp, llvm::MaybeAlign(1), dataPtr, llvm::MaybeAlign(1), copyBytes);
            builder.CreateBr(doneBB);
            builder.SetInsertPoint(doneBB);
            curExitBB = doneBB;
            llvm::Value* vecV = builder.CreateLoad(vt, tmp);
            if (isTuple) {
                llvm::Value* tup = llvm::UndefValue::get(retTy);
                tup = builder.CreateInsertValue(tup, vecV, {0});
                tup = builder.CreateInsertValue(tup, ul.coerceValue(builder, clamped, retTy->getStructElementType(1), false), {1});
                return tup;
            }
            return vecV;
        }

        case SIMDStorePart: {
            llvm::Value* v = argVal(0);
            llvm::Value* sl = argVal(1);
            if (!v || !sl || !v->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(v->getType());
            uint64_t lanes = vt->getNumElements();
            uint64_t elemBytes = mod.getDataLayout().getTypeAllocSize(vt->getElementType());
            llvm::Value* dataPtr = builder.CreateExtractValue(sl, {0});
            llvm::Value* slLen = ul.coerceValue(builder, builder.CreateExtractValue(sl, {1}), i64Ty, false);
            llvm::Value* maxLanes = llvm::ConstantInt::get(i64Ty, lanes);
            llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
            llvm::Value* clamped = builder.CreateSelect(builder.CreateICmpSLT(slLen, zero64), zero64, slLen);
            clamped = builder.CreateSelect(builder.CreateICmpSGT(clamped, maxLanes), maxLanes, clamped);
            llvm::Value* copyBytes = (elemBytes == 1) ? clamped : builder.CreateMul(clamped, llvm::ConstantInt::get(i64Ty, elemBytes));
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* tmp = eb.CreateAlloca(vt);
            builder.CreateStore(v, tmp);
            auto* cpyBB = llvm::BasicBlock::Create(ctx, "simd.stp.cpy", llfn);
            auto* doneBB = llvm::BasicBlock::Create(ctx, "simd.stp.done", llfn);
            builder.CreateCondBr(builder.CreateICmpSGT(copyBytes, zero64), cpyBB, doneBB);
            builder.SetInsertPoint(cpyBB);
            builder.CreateMemCpy(dataPtr, llvm::MaybeAlign(1), tmp, llvm::MaybeAlign(1), copyBytes);
            builder.CreateBr(doneBB);
            builder.SetInsertPoint(doneBB);
            curExitBB = doneBB;
            if (retTy && !retTy->isVoidTy()) {
                return ul.coerceValue(builder, clamped, retTy, false);
            }
            return nullptr;
        }

        case SIMDBroadcast: {
            llvm::Value* s = argVal(0);
            if (!s || !retTy || !retTy->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(retTy);
            if (imm == 1 && s->getType()->isVectorTy()) {
                // broadcast1ToN(vec): splat lane 0 of vec to all lanes!
                llvm::SmallVector<int, 16> mask(vt->getNumElements(), 0);
                return builder.CreateShuffleVector(s, llvm::PoisonValue::get(s->getType()), mask);
            }
            s = ul.coerceValue(builder, s, vt->getElementType(), isVecElemUnsigned(ul, retTid));
            return splatScalar(builder, s, vt->getNumElements());
        }

        case SIMDGetElem: {
            llvm::Value* v = argVal(0);
            llvm::Value* idx = argVal(1);
            if (!v || !idx || !v->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(v->getType());
            llvm::Value* i64Idx = ul.coerceValue(builder, idx, i64Ty, ul.isUnsignedType(argTid(1)));
            llvm::Value* lim = llvm::ConstantInt::get(i64Ty, vt->getNumElements());
            llvm::Value* oob = builder.CreateICmpUGE(i64Idx, lim);
            auto* trapBB = llvm::BasicBlock::Create(ctx, "simd.get.oob", llfn);
            auto* okBB = llvm::BasicBlock::Create(ctx, "simd.get.ok", llfn);
            builder.CreateCondBr(oob, trapBB, okBB);
            builder.SetInsertPoint(trapBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_simd_imm"));
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            curExitBB = okBB;
            llvm::Value* res = builder.CreateExtractElement(v, builder.CreateTrunc(i64Idx, i32Ty));
            return ul.coerceValue(builder, res, retTy, ul.isUnsignedType(retTid));
        }

        case SIMDSetElem: {
            llvm::Value* v = argVal(0);
            llvm::Value* idx = argVal(1);
            llvm::Value* elem = argVal(2);
            if (!v || !idx || !elem || !v->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(v->getType());
            llvm::Value* i64Idx = ul.coerceValue(builder, idx, i64Ty, ul.isUnsignedType(argTid(1)));
            llvm::Value* lim = llvm::ConstantInt::get(i64Ty, vt->getNumElements());
            llvm::Value* oob = builder.CreateICmpUGE(i64Idx, lim);
            auto* trapBB = llvm::BasicBlock::Create(ctx, "simd.set.oob", llfn);
            auto* okBB = llvm::BasicBlock::Create(ctx, "simd.set.ok", llfn);
            builder.CreateCondBr(oob, trapBB, okBB);
            builder.SetInsertPoint(trapBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_simd_imm"));
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            curExitBB = okBB;
            elem = ul.coerceValue(builder, elem, vt->getElementType(), isVecElemUnsigned(ul, argTid(0)));
            return builder.CreateInsertElement(v, elem, builder.CreateTrunc(i64Idx, i32Ty));
        }

        // Arithmetic
        case SIMDAdd: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return x->getType()->isFPOrFPVectorTy() ? builder.CreateFAdd(x, y) : builder.CreateAdd(x, y);
        }
        case SIMDSub: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return x->getType()->isFPOrFPVectorTy() ? builder.CreateFSub(x, y) : builder.CreateSub(x, y);
        }
        case SIMDMul: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return x->getType()->isFPOrFPVectorTy() ? builder.CreateFMul(x, y) : builder.CreateMul(x, y);
        }
        case SIMDDiv: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            if (x->getType()->isFPOrFPVectorTy()) return builder.CreateFDiv(x, y);
            return isVecElemUnsigned(ul, argTid(0)) ? builder.CreateUDiv(x, y) : builder.CreateSDiv(x, y);
        }
        case SIMDNeg: {
            llvm::Value* x = argVal(0);
            if (!x) break;
            return x->getType()->isFPOrFPVectorTy() ? builder.CreateFNeg(x) : builder.CreateNeg(x);
        }
        case SIMDAbs: {
            llvm::Value* x = argVal(0);
            if (!x) break;
            if (x->getType()->isFPOrFPVectorTy()) {
                return callVecIntrinsic(mod, builder, llvm::Intrinsic::fabs, {x->getType()}, {x});
            }
            return callVecIntrinsic(mod, builder, llvm::Intrinsic::abs, {x->getType()}, {x, builder.getInt1(false)});
        }
        case SIMDSqrt: {
            llvm::Value* x = argVal(0);
            if (!x) break;
            return callVecIntrinsic(mod, builder, llvm::Intrinsic::sqrt, {x->getType()}, {x});
        }
        case SIMDMin: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            if (x->getType()->isFPOrFPVectorTy()) {
                return callVecIntrinsic(mod, builder, llvm::Intrinsic::minimum, {x->getType()}, {x, y});
            }
            auto id = isVecElemUnsigned(ul, argTid(0)) ? llvm::Intrinsic::umin : llvm::Intrinsic::smin;
            return callVecIntrinsic(mod, builder, id, {x->getType()}, {x, y});
        }
        case SIMDMax: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            if (x->getType()->isFPOrFPVectorTy()) {
                return callVecIntrinsic(mod, builder, llvm::Intrinsic::maximum, {x->getType()}, {x, y});
            }
            auto id = isVecElemUnsigned(ul, argTid(0)) ? llvm::Intrinsic::umax : llvm::Intrinsic::smax;
            return callVecIntrinsic(mod, builder, id, {x->getType()}, {x, y});
        }
        case SIMDCeil: {
            llvm::Value* x = argVal(0);
            return x ? callVecIntrinsic(mod, builder, llvm::Intrinsic::ceil, {x->getType()}, {x}) : nullptr;
        }
        case SIMDFloor: {
            llvm::Value* x = argVal(0);
            return x ? callVecIntrinsic(mod, builder, llvm::Intrinsic::floor, {x->getType()}, {x}) : nullptr;
        }
        case SIMDRound: {
            llvm::Value* x = argVal(0);
            return x ? callVecIntrinsic(mod, builder, llvm::Intrinsic::roundeven, {x->getType()}, {x}) : nullptr;
        }
        case SIMDTrunc: {
            llvm::Value* x = argVal(0);
            return x ? callVecIntrinsic(mod, builder, llvm::Intrinsic::trunc, {x->getType()}, {x}) : nullptr;
        }
        case SIMDAddSat: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            auto id = isVecElemUnsigned(ul, argTid(0)) ? llvm::Intrinsic::uadd_sat : llvm::Intrinsic::sadd_sat;
            return callVecIntrinsic(mod, builder, id, {x->getType()}, {x, y});
        }
        case SIMDSubSat: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            auto id = isVecElemUnsigned(ul, argTid(0)) ? llvm::Intrinsic::usub_sat : llvm::Intrinsic::ssub_sat;
            return callVecIntrinsic(mod, builder, id, {x->getType()}, {x, y});
        }
        case SIMDAverage: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned bw = vt->getElementType()->getIntegerBitWidth();
            bool uns = isVecElemUnsigned(ul, argTid(0));
            auto* wideTy = llvm::FixedVectorType::get(llvm::Type::getIntNTy(ctx, bw * 2), vt->getNumElements());
            llvm::Value* wx = uns ? builder.CreateZExt(x, wideTy) : builder.CreateSExt(x, wideTy);
            llvm::Value* wy = uns ? builder.CreateZExt(y, wideTy) : builder.CreateSExt(y, wideTy);
            llvm::Value* one = splatScalar(builder, llvm::ConstantInt::get(wideTy->getElementType(), 1), vt->getNumElements());
            llvm::Value* sum = builder.CreateAdd(builder.CreateAdd(wx, wy), one);
            llvm::Value* shr = uns ? builder.CreateLShr(sum, one) : builder.CreateAShr(sum, one);
            return builder.CreateTrunc(shr, vt);
        }
        case SIMDMulAdd: {
            llvm::Value *x = argVal(0), *y = argVal(1), *z = argVal(2);
            if (!x || !y || !z) break;
            if (x->getType()->isFPOrFPVectorTy()) {
                if (ul.is_wasm) {
                    // Official Go/Wasm archsimd MulAdd uses separate multiply and add
                    // (standard Wasm SIMD128 has no guaranteed FMA instruction).
                    return builder.CreateFAdd(builder.CreateFMul(x, y), z);
                }
                return callVecIntrinsic(mod, builder, llvm::Intrinsic::fma, {x->getType()}, {x, y, z});
            }
            return builder.CreateAdd(builder.CreateMul(x, y), z);
        }
        case SIMDAddPairs: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned n = vt->getNumElements();
            uint64_t totalBits = mod.getDataLayout().getTypeSizeInBits(vt);
            unsigned groups = (imm == 1 && totalBits >= 128) ? static_cast<unsigned>(totalBits / 128) : 1u;
            unsigned gLanes = n / groups;
            llvm::SmallVector<int, 32> evenMask, oddMask;
            for (unsigned g = 0; g < groups; g++) {
                unsigned base = g * gLanes;
                for (unsigned j = 0; j < gLanes / 2; j++) {
                    evenMask.push_back(static_cast<int>(base + 2 * j));
                    oddMask.push_back(static_cast<int>(base + 2 * j + 1));
                }
                for (unsigned j = 0; j < gLanes / 2; j++) {
                    evenMask.push_back(static_cast<int>(n + base + 2 * j));
                    oddMask.push_back(static_cast<int>(n + base + 2 * j + 1));
                }
            }
            llvm::Value* ev = builder.CreateShuffleVector(x, y, evenMask);
            llvm::Value* od = builder.CreateShuffleVector(x, y, oddMask);
            return vt->isFPOrFPVectorTy() ? builder.CreateFAdd(ev, od) : builder.CreateAdd(ev, od);
        }
        case SIMDGetLo:
        case SIMDGetHi: {
            llvm::Value* x = argVal(0);
            if (!x || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned half = vt->getNumElements() / 2;
            unsigned base = (static_cast<SimdOp>(sop) == SIMDGetHi) ? half : 0;
            llvm::SmallVector<int, 32> mask;
            for (unsigned i = 0; i < half; i++) mask.push_back(static_cast<int>(base + i));
            llvm::Value* res = builder.CreateShuffleVector(x, llvm::PoisonValue::get(vt), mask);
            return (retTy && res->getType() != retTy) ? builder.CreateBitCast(res, retTy) : res;
        }
        case SIMDSetLo:
        case SIMDSetHi: {
            llvm::Value *x = argVal(0), *sub = argVal(1);
            if (!x || !sub || !x->getType()->isVectorTy() || !sub->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto* svt = llvm::cast<llvm::FixedVectorType>(sub->getType());
            unsigned n = vt->getNumElements();
            unsigned half = n / 2;
            llvm::SmallVector<int, 32> widenMask;
            for (unsigned i = 0; i < half; i++) widenMask.push_back(static_cast<int>(i));
            for (unsigned i = half; i < n; i++) widenMask.push_back(llvm::PoisonMaskElem);
            llvm::Value* wideSub = builder.CreateShuffleVector(sub, llvm::PoisonValue::get(svt), widenMask);
            llvm::SmallVector<int, 32> mergeMask;
            if (static_cast<SimdOp>(sop) == SIMDSetLo) {
                for (unsigned i = 0; i < half; i++) mergeMask.push_back(static_cast<int>(n + i));
                for (unsigned i = half; i < n; i++) mergeMask.push_back(static_cast<int>(i));
            } else {
                for (unsigned i = 0; i < half; i++) mergeMask.push_back(static_cast<int>(i));
                for (unsigned i = 0; i < half; i++) mergeMask.push_back(static_cast<int>(n + i));
            }
            return builder.CreateShuffleVector(x, wideSub, mergeMask);
        }
        case SIMDMulWidenLo:
        case SIMDMulWidenHi: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !retTy || !retTy->isVectorTy()) break;
            auto* svt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto* dvt = llvm::cast<llvm::FixedVectorType>(retTy);
            unsigned half = dvt->getNumElements();
            unsigned base = (static_cast<SimdOp>(sop) == SIMDMulWidenHi) ? half : 0;
            llvm::SmallVector<int, 8> halfMask;
            for (unsigned i = 0; i < half; i++) halfMask.push_back(static_cast<int>(base + i));
            llvm::Value* lx = builder.CreateShuffleVector(x, llvm::PoisonValue::get(svt), halfMask);
            llvm::Value* ly = builder.CreateShuffleVector(y, llvm::PoisonValue::get(svt), halfMask);
            bool uns = isVecElemUnsigned(ul, argTid(0));
            llvm::Value* ex = uns ? builder.CreateZExt(lx, dvt) : builder.CreateSExt(lx, dvt);
            llvm::Value* ey = uns ? builder.CreateZExt(ly, dvt) : builder.CreateSExt(ly, dvt);
            return builder.CreateMul(ex, ey);
        }

        // Bitwise & Shifts
        case SIMDAnd: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return builder.CreateAnd(x, y);
        }
        case SIMDOr: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return builder.CreateOr(x, y);
        }
        case SIMDXor: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return builder.CreateXor(x, y);
        }
        case SIMDNot: {
            llvm::Value* x = argVal(0);
            if (!x) break;
            return builder.CreateNot(x);
        }
        case SIMDAndNot: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return builder.CreateAnd(x, builder.CreateNot(y));
        }
        case SIMDOrNot: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            return builder.CreateOr(x, builder.CreateNot(y));
        }
        case SIMDShiftAllLeft: {
            llvm::Value *x = argVal(0), *sh = argVal(1);
            if (!x || !sh || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned bw = vt->getElementType()->getIntegerBitWidth();
            llvm::Value* sh64 = ul.coerceValue(builder, sh, i64Ty, true);
            llvm::Value* oob = builder.CreateICmpUGE(sh64, llvm::ConstantInt::get(i64Ty, bw));
            llvm::Value* safeSh = builder.CreateSelect(oob, llvm::ConstantInt::get(i64Ty, 0), sh64);
            llvm::Value* sv = splatScalar(builder, builder.CreateTrunc(safeSh, vt->getElementType()), vt->getNumElements());
            llvm::Value* shifted = builder.CreateShl(x, sv);
            return builder.CreateSelect(oob, llvm::Constant::getNullValue(vt), shifted);
        }
        case SIMDShiftAllRight: {
            llvm::Value *x = argVal(0), *sh = argVal(1);
            if (!x || !sh || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned bw = vt->getElementType()->getIntegerBitWidth();
            bool uns = isVecElemUnsigned(ul, argTid(0));
            llvm::Value* sh64 = ul.coerceValue(builder, sh, i64Ty, true);
            llvm::Value* oob = builder.CreateICmpUGE(sh64, llvm::ConstantInt::get(i64Ty, bw));
            if (uns) {
                llvm::Value* safeSh = builder.CreateSelect(oob, llvm::ConstantInt::get(i64Ty, 0), sh64);
                llvm::Value* sv = splatScalar(builder, builder.CreateTrunc(safeSh, vt->getElementType()), vt->getNumElements());
                return builder.CreateSelect(oob, llvm::Constant::getNullValue(vt), builder.CreateLShr(x, sv));
            }
            llvm::Value* clamped = builder.CreateSelect(oob, llvm::ConstantInt::get(i64Ty, bw - 1), sh64);
            llvm::Value* sv = splatScalar(builder, builder.CreateTrunc(clamped, vt->getElementType()), vt->getNumElements());
            return builder.CreateAShr(x, sv);
        }
        case SIMDShift: {
            llvm::Value *x = argVal(0), *sv = argVal(1);
            if (!x || !sv || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned bw = vt->getElementType()->getIntegerBitWidth();
            bool uns = isVecElemUnsigned(ul, argTid(0));
            // ARM64 NEON SSHL/USHL reads only the signed low 8 bits of each shift lane.
            if (bw > 8) {
                auto* i8vt = llvm::FixedVectorType::get(llvm::Type::getInt8Ty(ctx), vt->getNumElements());
                sv = builder.CreateSExt(builder.CreateTrunc(sv, i8vt), vt);
            }
            llvm::Value* zero = llvm::Constant::getNullValue(vt);
            llvm::Value* bwVec = splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), bw), vt->getNumElements());
            llvm::Value* isNeg = builder.CreateICmpSLT(sv, zero);
            llvm::Value* negSv = builder.CreateNeg(sv);
            // Left shift for sv >= 0
            llvm::Value* lOob = builder.CreateICmpUGE(sv, bwVec);
            llvm::Value* lSafe = builder.CreateSelect(lOob, zero, sv);
            llvm::Value* lRes = builder.CreateSelect(lOob, zero, builder.CreateShl(x, lSafe));
            // Right shift for sv < 0 (note: when bw==8 and sv==-128, negSv==-128 which is >= 8 unsigned).
            llvm::Value* rOob = builder.CreateICmpUGE(negSv, bwVec);
            llvm::Value* rRes = nullptr;
            if (uns) {
                llvm::Value* rSafe = builder.CreateSelect(rOob, zero, negSv);
                rRes = builder.CreateSelect(rOob, zero, builder.CreateLShr(x, rSafe));
            } else {
                llvm::Value* maxS = splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), bw - 1), vt->getNumElements());
                llvm::Value* rSafe = builder.CreateSelect(rOob, maxS, negSv);
                rRes = builder.CreateAShr(x, rSafe);
            }
            return builder.CreateSelect(isNeg, rRes, lRes);
        }
        case SIMDRotateAllLeft: {
            llvm::Value *x = argVal(0), *cnt = argVal(1);
            if (!x || !cnt || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            llvm::Value* cv = splatScalar(builder, ul.coerceValue(builder, cnt, vt->getElementType(), true), vt->getNumElements());
            return callVecIntrinsic(mod, builder, llvm::Intrinsic::fshl, {vt}, {x, x, cv});
        }
        case SIMDRotateAllRight: {
            llvm::Value *x = argVal(0), *cnt = argVal(1);
            if (!x || !cnt || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            llvm::Value* cv = splatScalar(builder, ul.coerceValue(builder, cnt, vt->getElementType(), true), vt->getNumElements());
            return callVecIntrinsic(mod, builder, llvm::Intrinsic::fshr, {vt}, {x, x, cv});
        }
        case SIMDOnesCount: {
            llvm::Value* x = argVal(0);
            return x ? callVecIntrinsic(mod, builder, llvm::Intrinsic::ctpop, {x->getType()}, {x}) : nullptr;
        }
        case SIMDShiftSaturated: {
            llvm::Value *x = argVal(0), *s = argVal(1);
            if (!x || !s || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            bool uns = isVecElemUnsigned(ul, argTid(0));
            llvm::Value* sv = (s->getType() == vt) ? s : builder.CreateBitCast(s, vt);
            if (mod.getTargetTriple().isAArch64()) {
                auto intr = uns ? llvm::Intrinsic::aarch64_neon_uqshl : llvm::Intrinsic::aarch64_neon_sqshl;
                return callVecIntrinsic(mod, builder, intr, {vt}, {x, sv});
            }
            // Portable fallback: per-lane variable shift clamped to signed/unsigned bounds.
            unsigned bw = vt->getElementType()->getIntegerBitWidth();
            llvm::Value* zero = llvm::Constant::getNullValue(vt);
            llvm::Value* bwVec = splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), bw), vt->getNumElements());
            llvm::Value* isNeg = builder.CreateICmpSLT(sv, zero);
            llvm::Value* negSv = builder.CreateNeg(sv);
            llvm::Value* rOob = builder.CreateICmpUGE(negSv, bwVec);
            llvm::Value* rRes = nullptr;
            if (uns) {
                llvm::Value* rSafe = builder.CreateSelect(rOob, zero, negSv);
                rRes = builder.CreateSelect(rOob, zero, builder.CreateLShr(x, rSafe));
            } else {
                llvm::Value* maxS = splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), bw - 1), vt->getNumElements());
                llvm::Value* rSafe = builder.CreateSelect(rOob, maxS, negSv);
                rRes = builder.CreateAShr(x, rSafe);
            }
            llvm::Value* lOob = builder.CreateICmpUGE(sv, bwVec);
            llvm::Value* lSafe = builder.CreateSelect(lOob, zero, sv);
            llvm::Value* lSh = builder.CreateShl(x, lSafe);
            llvm::Value* lRes = nullptr;
            if (uns) {
                llvm::Value* maxU = llvm::Constant::getAllOnesValue(vt);
                llvm::Value* ovf = builder.CreateOr(
                    builder.CreateAnd(lOob, builder.CreateICmpNE(x, zero)),
                    builder.CreateICmpNE(builder.CreateLShr(lSh, lSafe), x));
                lRes = builder.CreateSelect(ovf, maxU, lSh);
            } else {
                llvm::Value* maxS = splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), (uint64_t(1) << (bw - 1)) - 1), vt->getNumElements());
                llvm::Value* minS = splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), uint64_t(1) << (bw - 1)), vt->getNumElements());
                llvm::Value* xNeg = builder.CreateICmpSLT(x, zero);
                llvm::Value* satLim = builder.CreateSelect(xNeg, minS, maxS);
                llvm::Value* ovf = builder.CreateOr(
                    builder.CreateAnd(lOob, builder.CreateICmpNE(x, zero)),
                    builder.CreateICmpNE(builder.CreateAShr(lSh, lSafe), x));
                lRes = builder.CreateSelect(ovf, satLim, lSh);
            }
            return builder.CreateSelect(isNeg, rRes, lRes);
        }
        case SIMDLeadingSignBits: {
            llvm::Value* x = argVal(0);
            if (!x || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            if (mod.getTargetTriple().isAArch64() && vt->getElementType()->getIntegerBitWidth() <= 32) {
                return callVecIntrinsic(mod, builder, llvm::Intrinsic::aarch64_neon_cls, {vt}, {x});
            }
            unsigned bw = vt->getElementType()->getIntegerBitWidth();
            llvm::Value* sign = builder.CreateAShr(x, splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), bw - 1), vt->getNumElements()));
            llvm::Value* diff = builder.CreateXor(x, sign);
            llvm::Value* lz = callVecIntrinsic(mod, builder, llvm::Intrinsic::ctlz, {vt}, {diff, builder.getInt1(false)});
            return builder.CreateSub(lz, splatScalar(builder, llvm::ConstantInt::get(vt->getElementType(), 1), vt->getNumElements()));
        }
        case SIMDLeadingZeros: {
            llvm::Value* x = argVal(0);
            return x ? callVecIntrinsic(mod, builder, llvm::Intrinsic::ctlz, {x->getType()}, {x, builder.getInt1(false)}) : nullptr;
        }

        // Comparisons & Masks
        case SIMDEqual:
        case SIMDNotEqual:
        case SIMDLess:
        case SIMDLessEqual:
        case SIMDGreater:
        case SIMDGreaterEqual: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y) break;
            bool isFP = x->getType()->isFPOrFPVectorTy();
            bool uns = isVecElemUnsigned(ul, argTid(0));
            llvm::Value* cmp = nullptr;
            if (isFP) {
                switch (static_cast<SimdOp>(sop)) {
                    case SIMDEqual:        cmp = builder.CreateFCmpOEQ(x, y); break;
                    case SIMDNotEqual:     cmp = builder.CreateFCmpUNE(x, y); break;
                    case SIMDLess:         cmp = builder.CreateFCmpOLT(x, y); break;
                    case SIMDLessEqual:    cmp = builder.CreateFCmpOLE(x, y); break;
                    case SIMDGreater:      cmp = builder.CreateFCmpOGT(x, y); break;
                    case SIMDGreaterEqual: cmp = builder.CreateFCmpOGE(x, y); break;
                    default: break;
                }
            } else {
                switch (static_cast<SimdOp>(sop)) {
                    case SIMDEqual:        cmp = builder.CreateICmpEQ(x, y); break;
                    case SIMDNotEqual:     cmp = builder.CreateICmpNE(x, y); break;
                    case SIMDLess:         cmp = uns ? builder.CreateICmpULT(x, y) : builder.CreateICmpSLT(x, y); break;
                    case SIMDLessEqual:    cmp = uns ? builder.CreateICmpULE(x, y) : builder.CreateICmpSLE(x, y); break;
                    case SIMDGreater:      cmp = uns ? builder.CreateICmpUGT(x, y) : builder.CreateICmpSGT(x, y); break;
                    case SIMDGreaterEqual: cmp = uns ? builder.CreateICmpUGE(x, y) : builder.CreateICmpSGE(x, y); break;
                    default: break;
                }
            }
            return i1VecToMask(builder, cmp, retTy);
        }

        case SIMDIfElse: {
            // Go 1.27 archsimd:
            //   imm == 0: x.IfElse(mask, y)     -> args = (x, mask, y) -> select(mask, x, y)
            //   imm == 1: x.Merge(y, mask)      -> args = (x, y, mask) -> select(mask, x, y)
            //   imm == 2: x.bitSelect(y, mask)  -> bitwise (x & mask) | (y &^ mask)
            llvm::Value *a0 = argVal(0), *a1 = argVal(1), *a2 = argVal(2);
            if (!a0 || !a1 || !a2) break;
            if (imm == 2) {
                return builder.CreateOr(builder.CreateAnd(a0, a2), builder.CreateAnd(a1, builder.CreateNot(a2)));
            }
            if (imm == 3) {
                // ARM64 bitSelectNot(x, y, mask): if mask then y else x -> (y & mask) | (x &^ mask)
                return builder.CreateOr(builder.CreateAnd(a1, a2), builder.CreateAnd(a0, builder.CreateNot(a2)));
            }
            llvm::Value* maskV = (imm == 1) ? a2 : a1;
            llvm::Value* trueV = a0;
            llvm::Value* falseV = (imm == 1) ? a1 : a2;
            llvm::Value* cond = maskToI1Vec(builder, maskV);
            return builder.CreateSelect(cond, trueV, falseV);
        }

        case SIMDMasked: {
            llvm::Value *x = argVal(0), *m = argVal(1);
            if (!x || !m) break;
            llvm::Value* cond = maskToI1Vec(builder, m);
            return builder.CreateSelect(cond, x, llvm::Constant::getNullValue(x->getType()));
        }

        case SIMDToBits: {
            llvm::Value* m = argVal(0);
            if (!m || !m->getType()->isVectorTy()) break;
            // On Go 1.27 arm64, x.ToBits() returns an unsigned integer vector bitcast (e.g. Int32x4 -> Uint32x4);
            // on Mask*.ToBits(), it returns a scalar integer bitmask of lane MSBs.
            if (retTy && retTy->isVectorTy()) {
                return (m->getType() == retTy) ? m : builder.CreateBitCast(m, retTy);
            }
            auto* vt = llvm::cast<llvm::FixedVectorType>(m->getType());
            unsigned n = vt->getNumElements();
            llvm::Value* i1v = maskToI1Vec(builder, m);
            llvm::Value* bits = builder.CreateBitCast(i1v, llvm::Type::getIntNTy(ctx, n));
            return ul.coerceValue(builder, bits, retTy ? retTy : i64Ty, true);
        }

        case SIMDToMask: {
            llvm::Value* x = argVal(0);
            if (!x || !retTy || !retTy->isVectorTy()) break;
            auto* dvt = llvm::cast<llvm::FixedVectorType>(retTy);
            if (imm == 1 && x->getType()->isIntegerTy()) {
                // MaskFromBits(bits): int -> <N x i1> -> <N x iW>
                unsigned n = dvt->getNumElements();
                llvm::Value* truncB = ul.coerceValue(builder, x, llvm::Type::getIntNTy(ctx, n), true);
                llvm::Value* i1v = builder.CreateBitCast(truncB, llvm::FixedVectorType::get(llvm::Type::getInt1Ty(ctx), n));
                return builder.CreateSExt(i1v, dvt);
            }
            if (x->getType()->isVectorTy()) {
                // Go 1.27 simd/archsimd ToMask(): non-zero lane -> all-1s (-1), zero lane -> 0.
                llvm::Value* nz = builder.CreateICmpNE(x, llvm::Constant::getNullValue(x->getType()));
                return builder.CreateSExt(nz, dvt);
            }
            return x;
        }

        case SIMDMaskToInt: {
            llvm::Value* m = argVal(0);
            if (!m || !retTy) break;
            if (m->getType() == retTy) return m;
            return builder.CreateBitCast(m, retTy);
        }

        // Reductions
        case SIMDReduceSum: {
            llvm::Value* x = argVal(0);
            if (!x || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            llvm::Value* r = nullptr;
            if (vt->isFPOrFPVectorTy()) {
                llvm::Value* z = llvm::ConstantFP::get(vt->getElementType(), 0.0);
                r = callVecIntrinsic(mod, builder, llvm::Intrinsic::vector_reduce_fadd, {vt}, {z, x});
            } else {
                r = callVecIntrinsic(mod, builder, llvm::Intrinsic::vector_reduce_add, {vt}, {x});
            }
            if (retTy && retTy->isVectorTy()) {
                return builder.CreateInsertElement(llvm::Constant::getNullValue(retTy), r, builder.getInt32(0));
            }
            return ul.coerceValue(builder, r, retTy, isVecElemUnsigned(ul, argTid(0)));
        }
        case SIMDReduceMin: {
            llvm::Value* x = argVal(0);
            if (!x || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto id = vt->isFPOrFPVectorTy()
                ? llvm::Intrinsic::vector_reduce_fminimum
                : (isVecElemUnsigned(ul, argTid(0)) ? llvm::Intrinsic::vector_reduce_umin : llvm::Intrinsic::vector_reduce_smin);
            llvm::Value* r = callVecIntrinsic(mod, builder, id, {vt}, {x});
            if (retTy && retTy->isVectorTy()) {
                return builder.CreateInsertElement(llvm::Constant::getNullValue(retTy), r, builder.getInt32(0));
            }
            return ul.coerceValue(builder, r, retTy, isVecElemUnsigned(ul, argTid(0)));
        }
        case SIMDReduceMax: {
            llvm::Value* x = argVal(0);
            if (!x || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto id = vt->isFPOrFPVectorTy()
                ? llvm::Intrinsic::vector_reduce_fmaximum
                : (isVecElemUnsigned(ul, argTid(0)) ? llvm::Intrinsic::vector_reduce_umax : llvm::Intrinsic::vector_reduce_smax);
            llvm::Value* r = callVecIntrinsic(mod, builder, id, {vt}, {x});
            if (retTy && retTy->isVectorTy()) {
                return builder.CreateInsertElement(llvm::Constant::getNullValue(retTy), r, builder.getInt32(0));
            }
            return ul.coerceValue(builder, r, retTy, isVecElemUnsigned(ul, argTid(0)));
        }

        // Conversions, Reshapes & Permutes
        case SIMDBitcast: {
            llvm::Value* x = argVal(0);
            if (!x || !retTy) break;
            if (x->getType() == retTy) return x;
            if (x->getType()->getPrimitiveSizeInBits() == retTy->getPrimitiveSizeInBits()) {
                return builder.CreateBitCast(x, retTy);
            }
            return x;
        }
        case SIMDConvert: {
            llvm::Value* x = argVal(0);
            if (!x || !retTy || !x->getType()->isVectorTy() || !retTy->isVectorTy()) break;
            auto* svt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto* dvt = llvm::cast<llvm::FixedVectorType>(retTy);
            llvm::Value* src = x;
            bool needZeroPad = false;
            llvm::FixedVectorType* convDstTy = dvt;
            if (svt->getNumElements() > dvt->getNumElements()) {
                // ExtendLo* / ConvertLo* (imm==0) or ExtendHi* (imm==1): extract half first.
                unsigned base = (imm == 1) ? (svt->getNumElements() - dvt->getNumElements()) : 0;
                llvm::SmallVector<int, 16> halfMask;
                for (unsigned i = 0; i < dvt->getNumElements(); i++) halfMask.push_back(static_cast<int>(base + i));
                src = builder.CreateShuffleVector(x, llvm::PoisonValue::get(svt), halfMask);
                svt = llvm::cast<llvm::FixedVectorType>(src->getType());
            } else if (svt->getNumElements() < dvt->getNumElements()) {
                // Narrowing conversion with zero upper half (e.g. Float64x2 -> Float32x4):
                // convert <srcN x srcElem> -> <srcN x dstElem>, then zero-pad to <dstN x dstElem>.
                convDstTy = llvm::FixedVectorType::get(dvt->getElementType(), svt->getNumElements());
                needZeroPad = true;
            }
            bool srcUns = isVecElemUnsigned(ul, argTid(0));
            bool dstUns = isVecElemUnsigned(ul, retTid);
            auto* se = svt->getElementType();
            auto* de = dvt->getElementType();
            llvm::Value* res = src;
            if (se != de) {
                if (se->isIntegerTy() && de->isFloatingPointTy()) {
                    res = srcUns ? builder.CreateUIToFP(src, convDstTy) : builder.CreateSIToFP(src, convDstTy);
                } else if (se->isFloatingPointTy() && de->isIntegerTy()) {
                    // Use saturating FP->Int intrinsics so NaN -> 0 and overflow clamps cleanly
                    // (lowers to a single fcvtzs/fcvtzu on ARM64 NEON without LLVM poison).
                    auto intr = dstUns ? llvm::Intrinsic::fptoui_sat : llvm::Intrinsic::fptosi_sat;
                    res = callVecIntrinsic(mod, builder, intr, {convDstTy, svt}, {src});
                } else if (se->isFloatingPointTy() && de->isFloatingPointTy()) {
                    res = builder.CreateFPCast(src, convDstTy);
                } else if (se->isIntegerTy() && de->isIntegerTy()) {
                    if (se->getIntegerBitWidth() < de->getIntegerBitWidth()) {
                        res = srcUns ? builder.CreateZExt(src, convDstTy) : builder.CreateSExt(src, convDstTy);
                    } else {
                        res = builder.CreateTrunc(src, convDstTy);
                    }
                }
            }
            if (needZeroPad) {
                llvm::Value* zeroMid = llvm::Constant::getNullValue(convDstTy);
                llvm::SmallVector<int, 16> padMask;
                for (unsigned i = 0; i < dvt->getNumElements(); i++) {
                    padMask.push_back(i < svt->getNumElements() ? static_cast<int>(i) : static_cast<int>(svt->getNumElements()));
                }
                res = builder.CreateShuffleVector(res, zeroMid, padMask);
            }
            return res;
        }
        case SIMDTruncTo: {
            llvm::Value* x = argVal(0);
            if (!x || !retTy || !x->getType()->isVectorTy() || !retTy->isVectorTy()) break;
            auto* svt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto* dvt = llvm::cast<llvm::FixedVectorType>(retTy);
            if (svt->getNumElements() == dvt->getNumElements()) {
                return builder.CreateTrunc(x, dvt);
            }
            // Narrowing with zero upper half (e.g. Int32x4.TruncToInt16 -> Int16x8):
            auto* midTy = llvm::FixedVectorType::get(dvt->getElementType(), svt->getNumElements());
            llvm::Value* tr = builder.CreateTrunc(x, midTy);
            llvm::Value* zeroMid = llvm::Constant::getNullValue(midTy);
            llvm::SmallVector<int, 16> mask;
            unsigned sn = svt->getNumElements();
            for (unsigned i = 0; i < dvt->getNumElements(); i++) {
                mask.push_back(i < sn ? static_cast<int>(i) : static_cast<int>(sn));
            }
            return builder.CreateShuffleVector(tr, zeroMid, mask);
        }
        case SIMDSaturateTo: {
            llvm::Value* x = argVal(0);
            if (!x || !retTy || !x->getType()->isVectorTy() || !retTy->isVectorTy()) break;
            auto* svt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto* dvt = llvm::cast<llvm::FixedVectorType>(retTy);
            bool srcUns = isVecElemUnsigned(ul, argTid(0));
            bool dstUns = isVecElemUnsigned(ul, retTid);
            unsigned dstBits = dvt->getElementType()->getIntegerBitWidth();
            int64_t loLim = dstUns ? 0 : -(int64_t(1) << (dstBits - 1));
            uint64_t hiLim = dstUns ? ((uint64_t(1) << dstBits) - 1) : ((uint64_t(1) << (dstBits - 1)) - 1);
            llvm::Value* loV = splatScalar(builder, llvm::ConstantInt::get(svt->getElementType(), static_cast<uint64_t>(loLim)), svt->getNumElements());
            llvm::Value* hiV = splatScalar(builder, llvm::ConstantInt::get(svt->getElementType(), hiLim), svt->getNumElements());
            llvm::Value* clamped = x;
            if (srcUns) {
                clamped = callVecIntrinsic(mod, builder, llvm::Intrinsic::umin, {svt}, {clamped, hiV});
            } else {
                clamped = callVecIntrinsic(mod, builder, llvm::Intrinsic::smax, {svt}, {clamped, loV});
                clamped = callVecIntrinsic(mod, builder, llvm::Intrinsic::smin, {svt}, {clamped, hiV});
            }
            if (svt->getNumElements() == dvt->getNumElements()) {
                return builder.CreateTrunc(clamped, dvt);
            }
            auto* midTy = llvm::FixedVectorType::get(dvt->getElementType(), svt->getNumElements());
            llvm::Value* tr = builder.CreateTrunc(clamped, midTy);
            llvm::SmallVector<int, 16> mask;
            unsigned sn = svt->getNumElements();
            for (unsigned i = 0; i < dvt->getNumElements(); i++) {
                mask.push_back(i < sn ? static_cast<int>(i) : static_cast<int>(sn));
            }
            return builder.CreateShuffleVector(tr, llvm::Constant::getNullValue(midTy), mask);
        }

        case SIMDInterleaveLo: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            unsigned n = llvm::cast<llvm::FixedVectorType>(x->getType())->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = 0; i < n / 2; i++) {
                mask.push_back(static_cast<int>(i));
                mask.push_back(static_cast<int>(n + i));
            }
            return builder.CreateShuffleVector(x, y, mask);
        }
        case SIMDInterleaveHi: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            unsigned n = llvm::cast<llvm::FixedVectorType>(x->getType())->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = n / 2; i < n; i++) {
                mask.push_back(static_cast<int>(i));
                mask.push_back(static_cast<int>(n + i));
            }
            return builder.CreateShuffleVector(x, y, mask);
        }
        case SIMDInterleaveEven: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            unsigned n = llvm::cast<llvm::FixedVectorType>(x->getType())->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = 0; i < n; i += 2) {
                mask.push_back(static_cast<int>(i));
                mask.push_back(static_cast<int>(n + i));
            }
            return builder.CreateShuffleVector(x, y, mask);
        }
        case SIMDInterleaveOdd: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            unsigned n = llvm::cast<llvm::FixedVectorType>(x->getType())->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = 1; i < n; i += 2) {
                mask.push_back(static_cast<int>(i));
                mask.push_back(static_cast<int>(n + i));
            }
            return builder.CreateShuffleVector(x, y, mask);
        }
        case SIMDConcatEven: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            unsigned n = llvm::cast<llvm::FixedVectorType>(x->getType())->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = 0; i < n; i += 2) mask.push_back(static_cast<int>(i));
            for (unsigned i = 0; i < n; i += 2) mask.push_back(static_cast<int>(n + i));
            return builder.CreateShuffleVector(x, y, mask);
        }
        case SIMDConcatOdd: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            unsigned n = llvm::cast<llvm::FixedVectorType>(x->getType())->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = 1; i < n; i += 2) mask.push_back(static_cast<int>(i));
            for (unsigned i = 1; i < n; i += 2) mask.push_back(static_cast<int>(n + i));
            return builder.CreateShuffleVector(x, y, mask);
        }
        case SIMDHiToLo: {
            llvm::Value* x = argVal(0);
            if (!x || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned n = vt->getNumElements();
            llvm::SmallVector<int, 16> mask;
            for (unsigned i = 0; i < n / 2; i++) mask.push_back(static_cast<int>(n / 2 + i));
            for (unsigned i = 0; i < n / 2; i++) mask.push_back(static_cast<int>(n + i));
            return builder.CreateShuffleVector(x, llvm::Constant::getNullValue(vt), mask);
        }
        case SIMDConcatShiftBytesRight: {
            llvm::Value *x = argVal(0), *y = argVal(1), *shiftV = argVal(2);
            if (!x || !y || !shiftV || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            unsigned totalBytes = static_cast<unsigned>(mod.getDataLayout().getTypeAllocSize(vt));
            auto* byteVecTy = llvm::FixedVectorType::get(i8Ty, totalBytes);
            llvm::Value* bx = builder.CreateBitCast(x, byteVecTy);
            llvm::Value* by = builder.CreateBitCast(y, byteVecTy);
            // Go 1.27 archsimd ConcatShiftBytesRight(y, shift): concatenates (x_hi : y_lo)
            // and shifts right by `shift` bytes (extracting bytes [shift .. shift+N-1] from [y, x]).
            // - On x86 (PALIGNR): immediate is masked to uint8(shift); offsets [N..2N-1] shift in
            //   zeros from above x, and offsets >= 2N produce all zeros (no panic).
            // - On ARM64/Wasm (VEXT): out-of-range shift (>= totalBytes) panics.
            llvm::Value* sh64 = ul.coerceValue(builder, shiftV, i64Ty, ul.isUnsignedType(argTid(2)));
            if (mod.getTargetTriple().isX86()) {
                llvm::Value* sh8 = builder.CreateAnd(sh64, llvm::ConstantInt::get(i64Ty, 0xff));
                if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(sh8)) {
                    uint64_t s = ci->getZExtValue();
                    if (s >= totalBytes * 2) {
                        return llvm::Constant::getNullValue(vt);
                    }
                    if (s < totalBytes) {
                        llvm::SmallVector<int, 64> mask;
                        for (unsigned i = 0; i < totalBytes; i++) mask.push_back(static_cast<int>(s + i));
                        return builder.CreateBitCast(builder.CreateShuffleVector(by, bx, mask), vt);
                    }
                    unsigned off = static_cast<unsigned>(s - totalBytes);
                    llvm::SmallVector<int, 64> mask;
                    for (unsigned i = 0; i < totalBytes; i++) mask.push_back(static_cast<int>(off + i));
                    llvm::Value* resB = builder.CreateShuffleVector(bx, llvm::Constant::getNullValue(byteVecTy), mask);
                    return builder.CreateBitCast(resB, vt);
                }
                // Branchless dynamic shift via 3x stack buffer [y, x, 0] with Align(1) load.
                llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                auto* buf = eb.CreateAlloca(llvm::ArrayType::get(i8Ty, totalBytes * 3));
                buf->setAlignment(llvm::Align(totalBytes));
                builder.CreateAlignedStore(by, buf, llvm::Align(totalBytes));
                builder.CreateAlignedStore(
                    bx,
                    builder.CreateInBoundsGEP(i8Ty, buf, llvm::ConstantInt::get(i64Ty, totalBytes)),
                    llvm::Align(totalBytes));
                builder.CreateAlignedStore(
                    llvm::Constant::getNullValue(byteVecTy),
                    builder.CreateInBoundsGEP(i8Ty, buf, llvm::ConstantInt::get(i64Ty, totalBytes * 2)),
                    llvm::Align(totalBytes));
                llvm::Value* lim = llvm::ConstantInt::get(i64Ty, totalBytes * 2);
                llvm::Value* clamped = builder.CreateSelect(builder.CreateICmpULT(sh8, lim), sh8, lim);
                llvm::Value* srcP = builder.CreateInBoundsGEP(i8Ty, buf, clamped);
                return builder.CreateAlignedLoad(vt, srcP, llvm::Align(1));
            }
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(sh64)) {
                uint64_t s = ci->getZExtValue();
                if (s >= totalBytes) {
                    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_simd_imm"));
                    builder.CreateUnreachable();
                    auto* contBB = llvm::BasicBlock::Create(ctx, "simd.ext.dead", llfn);
                    builder.SetInsertPoint(contBB);
                    curExitBB = contBB;
                    return llvm::Constant::getNullValue(vt);
                }
                llvm::SmallVector<int, 64> mask;
                for (unsigned i = 0; i < totalBytes; i++) mask.push_back(static_cast<int>(s + i));
                llvm::Value* resB = builder.CreateShuffleVector(by, bx, mask);
                return builder.CreateBitCast(resB, vt);
            }
            llvm::Value* oob = builder.CreateICmpUGE(sh64, llvm::ConstantInt::get(i64Ty, totalBytes));
            auto* trapBB = llvm::BasicBlock::Create(ctx, "simd.ext.oob", llfn);
            auto* okBB = llvm::BasicBlock::Create(ctx, "simd.ext.ok", llfn);
            builder.CreateCondBr(oob, trapBB, okBB);
            builder.SetInsertPoint(trapBB);
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_simd_imm"));
            builder.CreateUnreachable();
            builder.SetInsertPoint(okBB);
            curExitBB = okBB;
            // Dynamic shift fallback via 2x stack buffer [y, x] with unaligned load.
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* buf = eb.CreateAlloca(llvm::ArrayType::get(i8Ty, totalBytes * 2));
            buf->setAlignment(llvm::Align(totalBytes));
            builder.CreateAlignedStore(by, buf, llvm::Align(totalBytes));
            builder.CreateAlignedStore(
                bx,
                builder.CreateInBoundsGEP(i8Ty, buf, llvm::ConstantInt::get(i64Ty, totalBytes)),
                llvm::Align(totalBytes));
            llvm::Value* srcP = builder.CreateInBoundsGEP(i8Ty, buf, sh64);
            return builder.CreateAlignedLoad(vt, srcP, llvm::Align(1));
        }
        case SIMDLookupOrZero: {
            llvm::Value *tbl = argVal(0), *idx = argVal(1);
            if (!tbl || !idx || !tbl->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(tbl->getType());
            unsigned n = vt->getNumElements();
            if (n == 16 && vt->getElementType()->isIntegerTy(8) && mod.getTargetTriple().isAArch64()) {
                llvm::Value* idx8 = builder.CreateBitCast(idx, vt);
                return callVecIntrinsic(mod, builder, llvm::Intrinsic::aarch64_neon_tbl1, {vt}, {tbl, idx8});
            }
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            auto* tblBuf = eb.CreateAlloca(vt);
            builder.CreateStore(tbl, tblBuf);
            llvm::Value* out = llvm::Constant::getNullValue(vt);
            for (unsigned i = 0; i < n; i++) {
                llvm::Value* iv = ul.coerceValue(builder, builder.CreateExtractElement(idx, builder.getInt32(i)), i64Ty, true);
                llvm::Value* inB = builder.CreateICmpULT(iv, llvm::ConstantInt::get(i64Ty, n));
                llvm::Value* safeI = builder.CreateSelect(inB, iv, llvm::ConstantInt::get(i64Ty, 0));
                llvm::Value* loaded = builder.CreateLoad(vt->getElementType(), builder.CreateInBoundsGEP(vt->getElementType(), tblBuf, safeI));
                llvm::Value* elem = builder.CreateSelect(inB, loaded, llvm::Constant::getNullValue(vt->getElementType()));
                out = builder.CreateInsertElement(out, elem, builder.getInt32(i));
            }
            return out;
        }
        case SIMDCarrylessMul: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            uint64_t totalBits = mod.getDataLayout().getTypeSizeInBits(vt);
            if (totalBits < 128 || (totalBits % 128) != 0) break;
            unsigned lanes128 = static_cast<unsigned>(totalBits / 128);
            auto* v2i64 = llvm::FixedVectorType::get(i64Ty, 2);
            auto* vWide = llvm::FixedVectorType::get(i64Ty, lanes128 * 2);
            llvm::Value* vx = builder.CreateBitCast(x, vWide);
            llvm::Value* vy = builder.CreateBitCast(y, vWide);
            unsigned laneX = (imm == 1 || imm == 3) ? 1 : 0;
            unsigned laneY = (imm == 1 || imm == 2) ? 1 : 0;
            auto* i128Ty = llvm::Type::getIntNTy(ctx, 128);
            auto emitClmul128 = [&](llvm::Value* a, llvm::Value* b) -> llvm::Value* {
                // On Apple Silicon ARM64 (apple-m1+), PMULL is always available: emit single hardware pmull64.
                if (mod.getTargetTriple().isAArch64() && mod.getTargetTriple().isOSDarwin()) {
                    llvm::Function* pmullFn = llvm::Intrinsic::getOrInsertDeclaration(
                        &mod, llvm::Intrinsic::aarch64_neon_pmull64);
                    llvm::Value* res = builder.CreateCall(pmullFn, {a, b});
                    return builder.CreateBitCast(res, v2i64);
                }
                // Portable exact 64x64->128 GF(2) carryless multiply fallback.
                llvm::Value* a128 = builder.CreateZExt(a, i128Ty);
                llvm::Value* b128 = builder.CreateZExt(b, i128Ty);
                llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                auto* accSlot = eb.CreateAlloca(i128Ty);
                auto* idxSlot = eb.CreateAlloca(i32Ty);
                builder.CreateStore(llvm::ConstantInt::get(i128Ty, 0), accSlot);
                builder.CreateStore(llvm::ConstantInt::get(i32Ty, 0), idxSlot);
                auto* loopCond = llvm::BasicBlock::Create(ctx, "clmul.cond", llfn);
                auto* loopBody = llvm::BasicBlock::Create(ctx, "clmul.body", llfn);
                auto* loopDone = llvm::BasicBlock::Create(ctx, "clmul.done", llfn);
                builder.CreateBr(loopCond);
                builder.SetInsertPoint(loopCond);
                llvm::Value* k = builder.CreateLoad(i32Ty, idxSlot);
                builder.CreateCondBr(builder.CreateICmpULT(k, llvm::ConstantInt::get(i32Ty, 64)), loopBody, loopDone);
                builder.SetInsertPoint(loopBody);
                llvm::Value* k128 = builder.CreateZExt(k, i128Ty);
                llvm::Value* bit = builder.CreateAnd(builder.CreateLShr(b128, k128), llvm::ConstantInt::get(i128Ty, 1));
                llvm::Value* hasBit = builder.CreateICmpNE(bit, llvm::ConstantInt::get(i128Ty, 0));
                llvm::Value* curAcc = builder.CreateLoad(i128Ty, accSlot);
                llvm::Value* xored = builder.CreateXor(curAcc, builder.CreateShl(a128, k128));
                builder.CreateStore(builder.CreateSelect(hasBit, xored, curAcc), accSlot);
                builder.CreateStore(builder.CreateAdd(k, llvm::ConstantInt::get(i32Ty, 1)), idxSlot);
                builder.CreateBr(loopCond);
                builder.SetInsertPoint(loopDone);
                curExitBB = loopDone;
                llvm::Value* res128 = builder.CreateLoad(i128Ty, accSlot);
                return builder.CreateBitCast(res128, v2i64);
            };
            if (lanes128 == 1) {
                llvm::Value* a = builder.CreateExtractElement(vx, builder.getInt32(laneX));
                llvm::Value* b = builder.CreateExtractElement(vy, builder.getInt32(laneY));
                return builder.CreateBitCast(emitClmul128(a, b), retTy ? retTy : vt);
            }
            llvm::Value* out = llvm::PoisonValue::get(vWide);
            for (unsigned l = 0; l < lanes128; l++) {
                llvm::Value* a = builder.CreateExtractElement(vx, builder.getInt32(l * 2 + laneX));
                llvm::Value* b = builder.CreateExtractElement(vy, builder.getInt32(l * 2 + laneY));
                llvm::Value* r128 = emitClmul128(a, b);
                out = builder.CreateInsertElement(out, builder.CreateExtractElement(r128, builder.getInt32(0)), builder.getInt32(l * 2));
                out = builder.CreateInsertElement(out, builder.CreateExtractElement(r128, builder.getInt32(1)), builder.getInt32(l * 2 + 1));
            }
            return builder.CreateBitCast(out, retTy ? retTy : vt);
        }

        case SIMDAESEnc: {
            llvm::Value *x = argVal(0), *y = argVal(1);
            if (!x || !y || !x->getType()->isVectorTy()) break;
            auto* vt = llvm::cast<llvm::FixedVectorType>(x->getType());
            auto* v2i64 = llvm::FixedVectorType::get(i64Ty, 2);
            if (mod.getTargetTriple().isX86()) {
                // Promote +aes,+sse2 on the enclosing function so aesenc selects on generic x86-64.
                if (llfn) {
                    std::string cur = llfn->hasFnAttribute("target-features")
                                          ? llfn->getFnAttribute("target-features").getValueAsString().str()
                                          : std::string();
                    if (cur.find("+aes") == std::string::npos) {
                        if (!cur.empty()) cur += ",";
                        cur += "+aes,+sse2";
                        llfn->addFnAttr("target-features", cur);
                    }
                }
                llvm::Function* aesFn = llvm::Intrinsic::getOrInsertDeclaration(
                    &mod, llvm::Intrinsic::x86_aesni_aesenc);
                uint64_t totalBits = mod.getDataLayout().getTypeSizeInBits(vt);
                if (totalBits == 128) {
                    llvm::Value* vx = builder.CreateBitCast(x, v2i64);
                    llvm::Value* vy = builder.CreateBitCast(y, v2i64);
                    llvm::Value* res = builder.CreateCall(aesFn, {vx, vy});
                    return builder.CreateBitCast(res, retTy ? retTy : vt);
                }
                unsigned lanes = static_cast<unsigned>(totalBits / 128);
                auto* vWide = llvm::FixedVectorType::get(i64Ty, lanes * 2);
                llvm::Value* vx = builder.CreateBitCast(x, vWide);
                llvm::Value* vy = builder.CreateBitCast(y, vWide);
                llvm::Value* out = llvm::PoisonValue::get(vWide);
                for (unsigned l = 0; l < lanes; l++) {
                    llvm::Value* sx = builder.CreateShuffleVector(vx, vx, {static_cast<int>(l * 2), static_cast<int>(l * 2 + 1)});
                    llvm::Value* sy = builder.CreateShuffleVector(vy, vy, {static_cast<int>(l * 2), static_cast<int>(l * 2 + 1)});
                    llvm::Value* sr = builder.CreateCall(aesFn, {sx, sy});
                    out = builder.CreateInsertElement(out, builder.CreateExtractElement(sr, builder.getInt32(0)), builder.getInt32(l * 2));
                    out = builder.CreateInsertElement(out, builder.CreateExtractElement(sr, builder.getInt32(1)), builder.getInt32(l * 2 + 1));
                }
                return builder.CreateBitCast(out, retTy ? retTy : vt);
            }
            return builder.CreateXor(x, builder.CreateBitCast(y, x->getType()));
        }

        case SIMDToArch: {
            llvm::Value* x = argVal(0);
            if (!x) break;
            uint64_t sz = mod.getDataLayout().getTypeAllocSize(x->getType());
            if (sz == 0) sz = 16;
            llvm::Value* heapPtr = builder.CreateCall(
                ul.getOrDeclareRuntime("__llgo2_alloc"),
                {llvm::ConstantInt::get(i64Ty, sz)});
            builder.CreateStore(x, heapPtr);
            // Resolve canonical *abi.Type for the corresponding 128-bit simd/archsimd type.
            llvm::Constant* rtypePtr = llvm::ConstantPointerNull::get(ptrTy);
            uint32_t stid = argTid(0);
            std::string archKey;
            if (stid > 0 && stid < ul.types.size()) {
                const std::string& sn = ul.types[stid].name;
                if (sn == "simd.Int8s") archKey = "simd/archsimd.Int8x16";
                else if (sn == "simd.Int16s") archKey = "simd/archsimd.Int16x8";
                else if (sn == "simd.Int32s") archKey = "simd/archsimd.Int32x4";
                else if (sn == "simd.Int64s") archKey = "simd/archsimd.Int64x2";
                else if (sn == "simd.Uint8s") archKey = "simd/archsimd.Uint8x16";
                else if (sn == "simd.Uint16s") archKey = "simd/archsimd.Uint16x8";
                else if (sn == "simd.Uint32s") archKey = "simd/archsimd.Uint32x4";
                else if (sn == "simd.Uint64s") archKey = "simd/archsimd.Uint64x2";
                else if (sn == "simd.Float32s") archKey = "simd/archsimd.Float32x4";
                else if (sn == "simd.Float64s") archKey = "simd/archsimd.Float64x2";
                else if (sn == "simd.Mask8s") archKey = "simd/archsimd.Mask8x16";
                else if (sn == "simd.Mask16s") archKey = "simd/archsimd.Mask16x8";
                else if (sn == "simd.Mask32s") archKey = "simd/archsimd.Mask32x4";
                else if (sn == "simd.Mask64s") archKey = "simd/archsimd.Mask64x2";
            }
            if (!archKey.empty()) {
                std::string gvName = "__llgo2_rt." + archKey;
                if (auto it = ul.rtype_by_canon_sym.find(gvName); it != ul.rtype_by_canon_sym.end()) {
                    rtypePtr = it->second;
                } else if (auto it2 = ul.rtypes_by_canon.find(archKey); it2 != ul.rtypes_by_canon.end()) {
                    rtypePtr = it2->second;
                } else if (auto* gv = mod.getGlobalVariable(gvName)) {
                    rtypePtr = llvm::ConstantExpr::getGetElementPtr(
                        i8Ty, gv, llvm::ConstantInt::get(i64Ty, 48));
                    ul.rtype_by_canon_sym[gvName] = rtypePtr;
                    ul.rtypes_by_canon[archKey] = rtypePtr;
                } else {
                    // Prefer the unit's real TypeID for archKey if present so emit_or_get_rtype
                    // emits the full canonical abi.StructType (fields + methods) with exact pointer identity.
                    uint32_t archTid = 0;
                    if (sess) {
                        for (uint32_t ti = 1; ti < ul.types.size(); ti++) {
                            if (ul.types[ti].name == archKey) {
                                archTid = ti;
                                break;
                            }
                        }
                    }
                    if (archTid != 0) {
                        rtypePtr = emit_or_get_rtype(sess, mod, ul, archTid);
                    } else {
                        // Synthesize a canonical LinkOnceODR StructType wrapper so cross-package
                        // type assertions `v.ToArch().(archsimd.T)` match by exact pointer identity.
                        auto* i8TyTop = llvm::Type::getInt8Ty(ctx);
                        std::string shortDisp = "archsimd." + archKey.substr(strlen("simd/archsimd."));
                        std::vector<uint8_t> nameBytes = {1u, static_cast<uint8_t>(shortDisp.size())};
                        nameBytes.insert(nameBytes.end(), shortDisp.begin(), shortDisp.end());
                        auto* nameCda = llvm::ConstantDataArray::get(ctx, nameBytes);
                        std::vector<uint8_t> pkgBytes = {0u, static_cast<uint8_t>(strlen("simd/archsimd"))};
                        const char* pkgStr = "simd/archsimd";
                        pkgBytes.insert(pkgBytes.end(), pkgStr, pkgStr + strlen(pkgStr));
                        auto* pkgCda = llvm::ConstantDataArray::get(ctx, pkgBytes);
                        auto* pkgGV = new llvm::GlobalVariable(
                            mod, pkgCda->getType(), true, llvm::GlobalValue::PrivateLinkage,
                            pkgCda, ".abiname.toarch." + shortDisp);
                        auto* bodyTy = llvm::StructType::get(ctx, {ul.rtypeStructTy(), ptrTy, ul.sliceStructTy()});
                        auto* wrapTy = llvm::StructType::get(ctx, {ul.rtypeMetaStructTy(), bodyTy, nameCda->getType()});
                        uint64_t h = fnv1a64(archKey);
                        auto* abiVal = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
                            llvm::ConstantInt::get(i64Ty, sz),
                            llvm::ConstantInt::get(i64Ty, 0),
                            llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(h)),
                            llvm::ConstantInt::get(i8TyTop, 4), // TFlagNamed
                            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(sz > 16 ? 16 : sz)),
                            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(sz > 16 ? 16 : sz)),
                            llvm::ConstantInt::get(i8TyTop, 25), // abi.Struct
                            llvm::ConstantPointerNull::get(ptrTy),
                            llvm::ConstantPointerNull::get(ptrTy),
                            llvm::ConstantInt::get(i32Ty, 80),
                            llvm::ConstantInt::get(i32Ty, 0),
                        });
                        auto* bodyVal = llvm::ConstantStruct::get(bodyTy, {
                            abiVal, pkgGV, llvm::Constant::getNullValue(ul.sliceStructTy()),
                        });
                        auto* symCda = llvm::ConstantDataArray::getString(ctx, archKey, true);
                        auto* symGV = new llvm::GlobalVariable(
                            mod, symCda->getType(), true, llvm::GlobalValue::PrivateLinkage,
                            symCda, ".sym.toarch." + shortDisp);
                        auto* metaVal = llvm::ConstantStruct::get(ul.rtypeMetaStructTy(), {
                            llvm::ConstantInt::get(i64Ty, 0x4C4C474F32525459ULL),
                            llvm::ConstantInt::get(i64Ty, h),
                            symGV,
                            llvm::ConstantInt::get(i64Ty, archKey.size()),
                            llvm::ConstantPointerNull::get(ptrTy),
                            llvm::ConstantInt::get(i64Ty, 0),
                        });
                        auto* wrapGV = new llvm::GlobalVariable(
                            mod, wrapTy, false, llvm::GlobalValue::LinkOnceODRLinkage,
                            llvm::ConstantStruct::get(wrapTy, {metaVal, bodyVal, nameCda}),
                            gvName);
                        llvm::Constant* gepIdx[2] = {llvm::ConstantInt::get(i32Ty, 0), llvm::ConstantInt::get(i32Ty, 1)};
                        rtypePtr = llvm::ConstantExpr::getInBoundsGetElementPtr(wrapTy, wrapGV, gepIdx);
                        ul.rtype_by_canon_sym[gvName] = rtypePtr;
                        ul.rtypes_by_canon[archKey] = rtypePtr;
                    }
                }
            }
            // When simd.Emulated() is true (e.g. GODEBUG=simd=0 or missing HW features),
            // Go's Midway spec requires ToArch() to retain the portable `simd.T` dynamic type.
            llvm::Value* finalRtype = rtypePtr;
            if (sess && stid > 0 && stid < ul.types.size() &&
                (mod.getTargetTriple().isX86() || mod.getTargetTriple().isAArch64() || mod.getTargetTriple().isWasm())) {
                if (llvm::Constant* portableRtype = emit_or_get_rtype(sess, mod, ul, stid)) {
                    llvm::GlobalVariable* emulGV = mod.getGlobalVariable("simd.emulated");
                    if (!emulGV) {
                        emulGV = new llvm::GlobalVariable(
                            mod, llvm::Type::getInt1Ty(ctx), false,
                            llvm::GlobalValue::ExternalLinkage, nullptr, "simd.emulated");
                    }
                    llvm::Value* isEmul = builder.CreateICmpNE(
                        builder.CreateLoad(i8Ty, emulGV), llvm::ConstantInt::get(i8Ty, 0));
                    finalRtype = builder.CreateSelect(isEmul, portableRtype, rtypePtr);
                }
            }
            llvm::Value* iv = llvm::UndefValue::get(ul.ifaceStructTy());
            iv = builder.CreateInsertValue(iv, finalRtype, {0});
            iv = builder.CreateInsertValue(iv, heapPtr, {1});
            return iv;
        }

        default:
            break;
    }
    if (errOut) {
        *errOut = "unsupported OpSIMD opcode: " + std::to_string(sop) +
            " sym=" + sym +
            " nargs=" + std::to_string(args.size()) +
            " arg0=" + std::string(!args.empty() && args[0] ? "ok" : "null") +
            " retVec=" + std::string(retTy && retTy->isVectorTy() ? "yes" : "no");
    }
    return nullptr;
}

} // namespace llgo2
