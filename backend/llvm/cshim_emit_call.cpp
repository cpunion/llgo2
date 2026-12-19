#include "cshim_internal.h"

#include <algorithm>

#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/MDBuilder.h"

namespace {

// Lower uniform backend-agnostic Core-IR atomic intrinsics
// ("llgo2.atomic.<op>.<width>.<ord>") produced by mir/lower/lower_atomic.go
// directly to native LLVM atomic IR instructions (or non-atomic load/store on
// single-threaded targets).
static bool emitCoreAtomicIntrinsic(
    llgo2::FuncEmitCtx& fctx,
    uint32_t vid,
    const llgo2::WireValue& wv,
    llvm::Type* lty,
    uint16_t nArgs) {
    auto& ul = fctx.ul;
    if (nArgs < 1 || !wv.aux_sym.starts_with("llgo2.atomic.")) return false;
    llvm::StringRef rest = wv.aux_sym.substr(13);
    auto dot1 = rest.find('.');
    if (dot1 == llvm::StringRef::npos) return false;
    llvm::StringRef kind = rest.slice(0, dot1);
    llvm::StringRef tail = rest.substr(dot1 + 1);
    auto dot2 = tail.find('.');
    if (dot2 == llvm::StringRef::npos) return false;
    llvm::StringRef width = tail.slice(0, dot2);
    llvm::StringRef ordStr = tail.substr(dot2 + 1);

    auto* sess = fctx.sess;
    auto& builder = fctx.builder;
    auto& llvals = fctx.llvals;
    auto* ptrTy = fctx.ptrTy;
    llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
    if (!addr || !addr->getType()->isPointerTy()) return false;

    llvm::Type* valTy = nullptr;
    uint64_t align = 4;
    if (width == "8")         { valTy = llvm::Type::getInt8Ty(sess->ctx);  align = 1; }
    else if (width == "32")   { valTy = llvm::Type::getInt32Ty(sess->ctx); align = 4; }
    else if (width == "64")   { valTy = llvm::Type::getInt64Ty(sess->ctx); align = 8; }
    else if (width == "word") { valTy = ul.wordIntTy();                    align = ul.ptr_size; }
    else if (width == "ptr")  { valTy = ptrTy;                             align = ul.ptr_size; }
    else return false;

    llvm::AtomicOrdering ord = llvm::AtomicOrdering::SequentiallyConsistent;
    if (ordStr == "acq")       ord = llvm::AtomicOrdering::Acquire;
    else if (ordStr == "rel")  ord = llvm::AtomicOrdering::Release;
    else if (ordStr == "mono") ord = llvm::AtomicOrdering::Monotonic;

    const bool singleThreaded = (ul.is_wasm || ul.is_embedded || ul.word_size < 8);
    const uint64_t effAlign = singleThreaded ? std::min<uint64_t>(align, ul.ptr_size) : align;

    if (kind == "load") {
        auto* ld = builder.CreateLoad(valTy, addr);
        ld->setAlignment(llvm::Align(effAlign));
        if (!singleThreaded) ld->setAtomic(ord);
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, ld, lty, ul.isUnsignedType(wv.type));
        }
        return true;
    }
    if (kind == "store" && nArgs >= 2) {
        llvm::Value* v = llvals[fctx.arg_of(wv, 1)];
        if (!v) return false;
        v = ul.coerceValue(builder, v, valTy, false);
        auto* st = builder.CreateStore(v, addr);
        st->setAlignment(llvm::Align(effAlign));
        if (!singleThreaded) st->setAtomic(ord);
        return true;
    }
    if (kind == "add" && nArgs >= 2) {
        llvm::Value* d = llvals[fctx.arg_of(wv, 1)];
        if (!d) return false;
        d = ul.coerceValue(builder, d, valTy, false);
        llvm::Value* nv = nullptr;
        if (singleThreaded) {
            auto* old = builder.CreateLoad(valTy, addr);
            old->setAlignment(llvm::Align(effAlign));
            nv = builder.CreateAdd(old, d);
            auto* st = builder.CreateStore(nv, addr);
            st->setAlignment(llvm::Align(effAlign));
        } else {
            auto* old = builder.CreateAtomicRMW(
                llvm::AtomicRMWInst::Add, addr, d, llvm::MaybeAlign(align), ord);
            nv = builder.CreateAdd(old, d);
        }
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, nv, lty, ul.isUnsignedType(wv.type));
        }
        return true;
    }
    if ((kind == "xchg" || kind == "and" || kind == "or") && nArgs >= 2) {
        llvm::Value* v = llvals[fctx.arg_of(wv, 1)];
        if (!v) return false;
        v = ul.coerceValue(builder, v, valTy, false);
        llvm::AtomicRMWInst::BinOp bop = llvm::AtomicRMWInst::Xchg;
        if (kind == "and") bop = llvm::AtomicRMWInst::And;
        else if (kind == "or") bop = llvm::AtomicRMWInst::Or;
        llvm::Value* old = nullptr;
        if (singleThreaded) {
            auto* cur = builder.CreateLoad(valTy, addr);
            cur->setAlignment(llvm::Align(effAlign));
            old = cur;
            llvm::Value* nv = v;
            if (bop == llvm::AtomicRMWInst::And) nv = builder.CreateAnd(cur, v);
            else if (bop == llvm::AtomicRMWInst::Or) nv = builder.CreateOr(cur, v);
            auto* st = builder.CreateStore(nv, addr);
            st->setAlignment(llvm::Align(effAlign));
        } else {
            old = builder.CreateAtomicRMW(bop, addr, v, llvm::MaybeAlign(align), ord);
        }
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, old, lty, ul.isUnsignedType(wv.type));
        }
        return true;
    }
    if (kind == "cas" && nArgs >= 3) {
        llvm::Value* oldV = llvals[fctx.arg_of(wv, 1)];
        llvm::Value* newV = llvals[fctx.arg_of(wv, 2)];
        if (!oldV || !newV) return false;
        oldV = ul.coerceValue(builder, oldV, valTy, false);
        newV = ul.coerceValue(builder, newV, valTy, false);
        if (singleThreaded) {
            auto* cur = builder.CreateLoad(valTy, addr);
            cur->setAlignment(llvm::Align(effAlign));
            llvm::Value* eq = builder.CreateICmpEQ(cur, oldV);
            auto* st = builder.CreateStore(builder.CreateSelect(eq, newV, cur), addr);
            st->setAlignment(llvm::Align(effAlign));
            llvals[vid] = eq;
            return true;
        }
        auto* cx = builder.CreateAtomicCmpXchg(
            addr, oldV, newV, llvm::MaybeAlign(align), ord, ord);
        llvals[vid] = builder.CreateExtractValue(cx, {1});
        return true;
    }
    return false;
}

// Dynamically resolve and emit ANY LLVM 22 intrinsic (portable or target-specific:
// llvm.ctpop, llvm.fshl, llvm.sadd.with.overflow, llvm.aarch64.*, llvm.x86.*, etc.).
static llvm::Value* emitDynamicLLVMIntrinsic(
    llvm::Module& mod,
    llvm::IRBuilder<>& builder,
    llgo2::UnitLowering& ul,
    llvm::StringRef sym,
    llvm::SmallVectorImpl<llvm::Value*>& rawArgs,
    llvm::Type* lty,
    uint32_t retTypeID,
    std::string* errOut) {
    auto& ctx = mod.getContext();
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i1Ty = llvm::Type::getInt1Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);

    // Fast path for memory intrinsics (accept both 3-arg and 4-arg Go declarations).
    if (rawArgs.size() >= 3) {
        auto isMemIntr = [&](llvm::StringRef pfx) {
            return sym == pfx || (sym.size() > pfx.size() && sym.starts_with(pfx) && sym[pfx.size()] == '.');
        };
        bool isSet = isMemIntr("llvm.memset");
        bool isMove = !isSet && isMemIntr("llvm.memmove");
        bool isCpy = !isSet && !isMove && isMemIntr("llvm.memcpy");
        if (isSet || isMove || isCpy) {
            llvm::Value* sz = ul.coerceValue(builder, rawArgs[2], i64Ty, false);
            bool isVol = false;
            if (rawArgs.size() >= 4) {
                if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(rawArgs[3])) isVol = !ci->isZero();
            }
            if (isSet) {
                builder.CreateMemSet(rawArgs[0], ul.coerceValue(builder, rawArgs[1], i8Ty, true), sz, llvm::MaybeAlign(1), isVol);
            } else if (isMove) {
                builder.CreateMemMove(rawArgs[0], llvm::MaybeAlign(1), rawArgs[1], llvm::MaybeAlign(1), sz, isVol);
            } else {
                builder.CreateMemCpy(rawArgs[0], llvm::MaybeAlign(1), rawArgs[1], llvm::MaybeAlign(1), sz, isVol);
            }
            return nullptr;
        }
    }

    // Lookup intrinsic ID (try exact name first, then strip explicit overload suffixes).
    llvm::Intrinsic::ID intrID = llvm::Intrinsic::lookupIntrinsicID(sym);
    if (intrID == llvm::Intrinsic::not_intrinsic) {
        llvm::StringRef cand = sym;
        while (intrID == llvm::Intrinsic::not_intrinsic) {
            auto dot = cand.rfind('.');
            if (dot == llvm::StringRef::npos || dot <= 4) break;
            cand = cand.slice(0, dot);
            intrID = llvm::Intrinsic::lookupIntrinsicID(cand);
        }
    }
    if (intrID == llvm::Intrinsic::not_intrinsic) {
        if (errOut) *errOut = "unknown LLVM intrinsic: " + sym.str();
        return nullptr;
    }

    // Ensure target-specific intrinsics have their required LLVM subtarget feature
    // on the enclosing function even when compiling for generic CPU targets (e.g. Linux).
    if (auto* bb = builder.GetInsertBlock()) {
        if (auto* curFn = bb->getParent()) {
            const char* reqFeat = nullptr;
            if (sym.starts_with("llvm.aarch64.crc32")) reqFeat = "+crc";
            else if (sym.starts_with("llvm.aarch64.crypto.aes")) reqFeat = "+aes";
            else if (sym.starts_with("llvm.aarch64.crypto.sha3")) reqFeat = "+sha3";
            else if (sym.starts_with("llvm.aarch64.crypto.sha")) reqFeat = "+sha2";
            else if (sym.starts_with("llvm.x86.sse42.")) reqFeat = "+sse4.2,+crc32";
            else if (sym.starts_with("llvm.x86.avx2.")) reqFeat = "+avx2,+avx";
            else if (sym.starts_with("llvm.x86.avx.")) reqFeat = "+avx";
            else if (sym.starts_with("llvm.x86.aesni.")) reqFeat = "+aes,+sse2";
            else if (sym.starts_with("llvm.x86.sha")) reqFeat = "+sha,+sse2";
            if (reqFeat) {
                std::string cur = curFn->hasFnAttribute("target-features")
                                      ? curFn->getFnAttribute("target-features").getValueAsString().str()
                                      : std::string();
                if (cur.find(reqFeat) == std::string::npos) {
                    if (!cur.empty()) cur += ",";
                    cur += reqFeat;
                    curFn->addFnAttr("target-features", cur);
                }
            }
        }
    }

    llvm::Function* intrFn = nullptr;
    llvm::SmallVector<llvm::Value*, 8> callArgs(rawArgs.begin(), rawArgs.end());

    if (!llvm::Intrinsic::isOverloaded(intrID)) {
        intrFn = llvm::Intrinsic::getOrInsertDeclaration(&mod, intrID);
    } else {
        // Normalize named return struct types (e.g. Go multi-return tuple) to literal struct
        // so intrinsics like llvm.sadd.with.overflow returning {iN, i1} match cleanly.
        llvm::Type* candRetTy = lty ? lty : llvm::Type::getVoidTy(ctx);
        if (auto* st = llvm::dyn_cast<llvm::StructType>(candRetTy)) {
            if (!st->isLiteral()) {
                llvm::SmallVector<llvm::Type*, 4> elems(st->element_begin(), st->element_end());
                candRetTy = llvm::StructType::get(ctx, elems, st->isPacked());
            }
        }
        auto tryMatch = [&](llvm::Type* rTy, llvm::SmallVectorImpl<llvm::Value*>& args) -> llvm::Function* {
            llvm::SmallVector<llvm::Type*, 8> argTys;
            argTys.reserve(args.size());
            for (auto* a : args) argTys.push_back(a->getType());
            auto* candFT = llvm::FunctionType::get(rTy, argTys, false);
            llvm::SmallVector<llvm::Type*, 4> overloadTys;
            if (llvm::Intrinsic::getIntrinsicSignature(intrID, candFT, overloadTys)) {
                return llvm::Intrinsic::getOrInsertDeclaration(&mod, intrID, overloadTys);
            }
            return nullptr;
        };

        // Portable MIR intrinsics lowered from math/bits.{Leading,Trailing}Zeros* and
        // internal/runtime/sys.{Leading,Trailing}Zeros* pass only the integer operand;
        // Go defines zero input as returning bit-width (never poison), so append `i1 false`.
        if ((intrID == llvm::Intrinsic::ctlz || intrID == llvm::Intrinsic::cttz) && callArgs.size() == 1) {
            callArgs.push_back(llvm::ConstantInt::getFalse(ctx));
        }

        intrFn = tryMatch(candRetTy, callArgs);
        // Retry common Go->LLVM scalar immarg/width normalizations (e.g. i8->i1 for ctlz/cttz/abs, i64->i32 for powi).
        if (!intrFn && !callArgs.empty()) {
            if ((intrID == llvm::Intrinsic::ctlz || intrID == llvm::Intrinsic::cttz || intrID == llvm::Intrinsic::abs) &&
                callArgs.size() == 2 && callArgs[1]->getType()->isIntegerTy() && !callArgs[1]->getType()->isIntegerTy(1)) {
                llvm::SmallVector<llvm::Value*, 8> alt = callArgs;
                if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(alt[1])) {
                    alt[1] = llvm::ConstantInt::get(i1Ty, !ci->isZero());
                } else {
                    alt[1] = builder.CreateICmpNE(alt[1], llvm::ConstantInt::get(alt[1]->getType(), 0));
                }
                if (auto* f = tryMatch(candRetTy, alt)) {
                    callArgs = std::move(alt);
                    intrFn = f;
                }
            } else if (intrID == llvm::Intrinsic::powi && callArgs.size() == 2 && callArgs[1]->getType()->isIntegerTy(64)) {
                llvm::SmallVector<llvm::Value*, 8> alt = callArgs;
                alt[1] = builder.CreateTrunc(alt[1], llvm::Type::getInt32Ty(ctx));
                if (auto* f = tryMatch(candRetTy, alt)) {
                    callArgs = std::move(alt);
                    intrFn = f;
                }
            }
        }
        // Fallback: try LLVM's automatic overload deduction with ArgTys[0] first
        // (crucial for width-narrowing/counting intrinsics like llvm.ctpop.i8 -> int),
        // then RetTy if ArgTys[0] does not match.
        if (!intrFn) {
            llvm::SmallVector<llvm::Type*, 8> argTys;
            for (auto* a : callArgs) argTys.push_back(a->getType());
            if (!argTys.empty()) {
                llvm::SmallVector<llvm::Type*, 2> candidates;
                candidates.push_back(argTys[0]);
                if (!candRetTy->isVoidTy() && !candRetTy->isStructTy() && candRetTy != argTys[0]) {
                    candidates.push_back(candRetTy);
                }
                for (llvm::Type* probeTy : candidates) {
                    llvm::SmallVector<llvm::Type*, 2> probe = {probeTy};
                    auto* candF = llvm::Intrinsic::getOrInsertDeclaration(&mod, intrID, probe);
                    if (candF && candF->getFunctionType()->getNumParams() == callArgs.size()) {
                        intrFn = candF;
                        break;
                    }
                }
            }
        }
    }

    if (!intrFn) {
        if (errOut) *errOut = "LLVM intrinsic signature mismatch for: " + sym.str();
        return nullptr;
    }

    auto* fty = intrFn->getFunctionType();
    for (unsigned i = 0; i < callArgs.size() && i < fty->getNumParams(); i++) {
        llvm::Type* pty = fty->getParamType(i);
        if (callArgs[i]->getType() != pty) {
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(callArgs[i]); ci && pty->isIntegerTy()) {
                callArgs[i] = llvm::ConstantInt::get(pty, ci->getZExtValue());
            } else {
                callArgs[i] = ul.coerceValue(builder, callArgs[i], pty, false);
            }
        }
    }
    if (callArgs.size() > fty->getNumParams() && !fty->isVarArg()) {
        callArgs.resize(fty->getNumParams());
    }

    llvm::Value* res = builder.CreateCall(intrFn, callArgs);
    if (!lty || lty->isVoidTy() || res->getType()->isVoidTy()) {
        return nullptr;
    }
    if (res->getType() == lty) {
        return res;
    }
    if (auto* rst = llvm::dyn_cast<llvm::StructType>(res->getType())) {
        if (auto* dstSt = llvm::dyn_cast<llvm::StructType>(lty);
            dstSt && rst->getNumElements() == dstSt->getNumElements()) {
            llvm::Value* out = llvm::PoisonValue::get(dstSt);
            for (unsigned i = 0; i < rst->getNumElements(); i++) {
                llvm::Value* ev = builder.CreateExtractValue(res, {i});
                if (ev->getType() != dstSt->getElementType(i)) {
                    ev = ul.coerceValue(builder, ev, dstSt->getElementType(i), false);
                }
                out = builder.CreateInsertValue(out, ev, {i});
            }
            return out;
        }
    }
    bool resUnsigned = ul.isUnsignedType(retTypeID) ||
        intrID == llvm::Intrinsic::ctpop ||
        intrID == llvm::Intrinsic::ctlz ||
        intrID == llvm::Intrinsic::cttz;
    return ul.coerceValue(builder, res, lty, resUnsigned);
}

} // namespace

namespace llgo2 {

static llvm::Value* unwrapCFuncArg(llgo2::FuncEmitCtx& fctx, llvm::Function* callee, uint32_t aid, llvm::Value* av, uint16_t wvOp) {
    auto* sess = fctx.sess;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    if (wvOp != llgo2::OpForeignCall || !callee || callee->getCallingConv() != llvm::CallingConv::C) {
        return av;
    }
    if (!av || !av->getType()->isPointerTy() || aid >= wf.values.size()) {
        return av;
    }
    uint32_t aTid = wf.values[aid].type;
    if (aTid >= ul.types.size() || ul.types[aTid].kind != llgo2::TypeSignature) {
        return av;
    }
    llvm::Value* nonNull = builder.CreateICmpNE(av, llvm::ConstantPointerNull::get(ptrTy));
    auto* ldBB = llvm::BasicBlock::Create(sess->ctx, "cfn.ld", fctx.llfn);
    auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "cfn.join", fctx.llfn);
    llvm::BasicBlock* curBB = builder.GetInsertBlock();
    builder.CreateCondBr(nonNull, ldBB, joinBB);
    builder.SetInsertPoint(ldBB);
    llvm::Value* loaded = builder.CreateLoad(ptrTy, av);
    builder.CreateBr(joinBB);
    builder.SetInsertPoint(joinBB);
    fctx.exitBBs[fctx.bi] = joinBB;
    auto* phi = builder.CreatePHI(ptrTy, 2);
    phi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), curBB);
    phi->addIncoming(loaded, ldBB);
    return phi;
}

static llvm::Value* promoteCVarArg(llgo2::FuncEmitCtx& fctx, uint32_t aid, llvm::Value* av) {
    auto* sess = fctx.sess;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto& builder = fctx.builder;
    if (!av) return llvm::ConstantPointerNull::get(fctx.ptrTy);
    if (av->getType()->isFloatTy()) {
        return builder.CreateFPExt(av, llvm::Type::getDoubleTy(sess->ctx));
    }
    if (av->getType()->isIntegerTy() && av->getType()->getIntegerBitWidth() < 32) {
        bool isU = av->getType()->isIntegerTy(1) ||
                   (aid < wf.values.size() && ul.isUnsignedType(wf.values[aid].type));
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        return isU ? builder.CreateZExt(av, i32Ty) : builder.CreateSExt(av, i32Ty);
    }
    return av;
}

bool emit_intrinsic_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty, char** err_out) {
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

    uint16_t n_intr_args = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
    if (wv.aux_int == -1) {
        if (wv.aux_sym == "llgo2.wymix" && n_intr_args >= 2) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            auto* i128Ty = llvm::Type::getInt128Ty(sess->ctx);
            llvm::Value* x = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], i64Ty, true);
            llvm::Value* y = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, true);
            llvm::Value* prod = builder.CreateMul(builder.CreateZExt(x, i128Ty), builder.CreateZExt(y, i128Ty));
            llvm::Value* lo = builder.CreateTrunc(prod, i64Ty);
            llvm::Value* hi = builder.CreateTrunc(builder.CreateLShr(prod, llvm::ConstantInt::get(i128Ty, 64)), i64Ty);
            llvals[vid] = builder.CreateXor(lo, hi);
            return true;
        }
        if (wv.aux_sym == "llgo2.memcpy" && n_intr_args >= 3) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* src = llvals[fctx.arg_of(wv, 1)];
            llvm::Value* len = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], i64Ty, false);
            uint64_t align = 1;
            if (n_intr_args >= 4) {
                if (auto* ci = llvm::dyn_cast_or_null<llvm::ConstantInt>(llvals[fctx.arg_of(wv, 3)])) {
                    if (ci->getZExtValue() > 0) align = ci->getZExtValue();
                }
            }
            if (dst && src && len) {
                builder.CreateMemCpy(dst, llvm::MaybeAlign(align), src, llvm::MaybeAlign(1), len);
            }
            return true;
        }
        if (wv.aux_sym == "llgo2.memmove" && n_intr_args >= 3) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* src = llvals[fctx.arg_of(wv, 1)];
            llvm::Value* len = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], i64Ty, false);
            if (dst && src && len) {
                builder.CreateMemMove(dst, llvm::MaybeAlign(1), src, llvm::MaybeAlign(1), len);
            }
            return true;
        }
        if (wv.aux_sym == "llgo2.memzero" && n_intr_args >= 2) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* len = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, false);
            uint64_t align = 1;
            if (n_intr_args >= 3) {
                if (auto* ci = llvm::dyn_cast_or_null<llvm::ConstantInt>(llvals[fctx.arg_of(wv, 2)])) {
                    if (ci->getZExtValue() > 0) align = ci->getZExtValue();
                }
            }
            if (dst && len) {
                builder.CreateMemSet(dst, llvm::ConstantInt::get(i8Ty, 0), len, llvm::MaybeAlign(align));
            }
            return true;
        }
        if (wv.aux_sym == "llgo2.wb_ptr" && n_intr_args >= 2) {
            llvm::Value* slot = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* newV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ptrTy, false);
            if (slot && newV) {
                emit_wb_ptr_before(fctx, slot, newV);
            }
            return true;
        }
        if (wv.aux_sym.starts_with("llgo2.atomic.")) {
            if (emitCoreAtomicIntrinsic(fctx, vid, wv, lty, n_intr_args)) {
                return true;
            }
        }
        if (wv.aux_sym == "llgo2.wb_memmove" && n_intr_args >= 3) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* src = llvals[fctx.arg_of(wv, 1)];
            llvm::Value* len = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], i64Ty, false);
            emit_wb_memmove(fctx, dst, src, len);
            return true;
        }
        if (wv.aux_sym == "llgo2.wb_memzero" && n_intr_args >= 2) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* len = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, false);
            emit_wb_memset_zero(fctx, dst, len);
            return true;
        }
        if (wv.aux_sym == "llgo2.assume" && n_intr_args >= 1) {
            llvm::Value* cond = llvals[fctx.arg_of(wv, 0)];
            if (cond && cond->getType()->isIntegerTy(1)) {
                builder.CreateAssumption(cond);
            }
            return true;
        }
        if ((wv.aux_sym == "llgo2.store_zero64" || wv.aux_sym == "llgo2.store_zero128") && n_intr_args >= 1) {
            llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
            uint64_t align = 8;
            if (n_intr_args >= 2) {
                if (auto* ci = llvm::dyn_cast_or_null<llvm::ConstantInt>(llvals[fctx.arg_of(wv, 1)])) {
                    if (ci->getZExtValue() > 0) align = ci->getZExtValue();
                }
            }
            if (dst) {
                auto* zTy = (wv.aux_sym == "llgo2.store_zero128")
                    ? llvm::Type::getIntNTy(sess->ctx, 128)
                    : llvm::Type::getInt64Ty(sess->ctx);
                auto* st = builder.CreateStore(llvm::ConstantInt::get(zTy, 0), dst);
                st->setAlignment(llvm::Align(align));
            }
            return true;
        }
        if (wv.aux_sym == "llgo2.atomic_load_ptr_acq" && n_intr_args >= 1) {
            llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
            if (addr) {
                auto* ld = builder.CreateLoad(ptrTy, addr);
                ld->setAlignment(llvm::Align(ul.ptr_size));
                if (!ul.is_wasm && !ul.is_embedded) {
                    ld->setAtomic(llvm::AtomicOrdering::Acquire);
                }
                llvals[vid] = ld;
            }
            return true;
        }
        if (wv.aux_sym == "llgo2.memcmp" && n_intr_args >= 3) {
            auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
            llvm::Value* ap = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* bp = llvals[fctx.arg_of(wv, 1)];
            llvm::Value* len = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], ul.wordIntTy(), false);
            llvm::FunctionCallee memcmpFn = mod.getOrInsertFunction(
                "memcmp", llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy, ul.wordIntTy()}, false));
            if (auto* mf = llvm::dyn_cast<llvm::Function>(memcmpFn.getCallee())) {
                mf->setDoesNotThrow();
                mf->setOnlyReadsMemory();
            }
            llvals[vid] = builder.CreateCall(memcmpFn, {ap, bp, len});
            return true;
        }
        if (wv.aux_sym == "llgo2.frameaddress") {
            llvm::Function* faFn = llvm::Intrinsic::getOrInsertDeclaration(
                &mod, llvm::Intrinsic::frameaddress, {ptrTy});
            llvals[vid] = builder.CreateCall(faFn, {builder.getInt32(0)});
            return true;
        }
        if (wv.aux_sym == "llgo2.tls_ptr") {
            llvals[vid] = fctx.getTlsPtr();
            return true;
        }
        // ADR-05: Dynamic resolution of ALL LLVM 22 intrinsics (portable & arch-specific).
        llvm::SmallVector<llvm::Value*, 8> rawArgs;
        rawArgs.reserve(n_intr_args);
        for (uint16_t ai = 0; ai < n_intr_args; ai++) {
            llvm::Value* av = llvals[fctx.arg_of(wv, ai)];
            if (av) rawArgs.push_back(av);
        }
        std::string intrErr;
        llvm::Value* res = emitDynamicLLVMIntrinsic(
            mod, builder, ul, wv.aux_sym, rawArgs, lty, wv.type, &intrErr);
        if (!intrErr.empty()) {
            llgo2::set_err(err_out, intrErr);
            return false;
        }
        if (res) llvals[vid] = res;
    } else if ((wv.aux_int == kBuiltinFuncAddr || wv.aux_int == kBuiltinFuncPCABI0) && n_intr_args >= 1) {
        uint32_t a0 = fctx.arg_of(wv, 0);
        llvm::Value* fv = llvals[a0];
        llvm::Value* fnPtr = fv;
        uint32_t a0Tid = (a0 < wf.values.size()) ? wf.values[a0].type : 0;
        bool isGoFuncVal = (a0Tid < ul.types.size() && ul.types[a0Tid].kind == TypeSignature);
        if (!isGoFuncVal && a0Tid < ul.types.size() && ul.types[a0Tid].kind == TypeInterface &&
            fv && fv->getType() == ul.ifaceStructTy()) {
            fv = builder.CreateExtractValue(fv, {1});
            fnPtr = fv;
            isGoFuncVal = true;
        }
        if (isGoFuncVal && fv && fv->getType()->isPointerTy()) {
            // Dereference 1-word *funcval safely to obtain raw code address.
            llvm::Value* nonNull = builder.CreateICmpNE(fv, llvm::ConstantPointerNull::get(ptrTy));
            auto* ldBB = llvm::BasicBlock::Create(sess->ctx, "faddr.ld", llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "faddr.join", llfn);
            llvm::BasicBlock* curBB = builder.GetInsertBlock();
            builder.CreateCondBr(nonNull, ldBB, joinBB);
            builder.SetInsertPoint(ldBB);
            llvm::Value* loaded = builder.CreateLoad(ptrTy, fv);
            builder.CreateBr(joinBB);
            builder.SetInsertPoint(joinBB);
            exitBBs[bi] = joinBB;
            auto* phi = builder.CreatePHI(ptrTy, 2);
            phi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), curBB);
            phi->addIncoming(loaded, ldBB);
            fnPtr = phi;
        }
        llvals[vid] = ul.coerceValue(builder, fnPtr, lty, true);
    } else if (wv.aux_int == kBuiltinInternalKeepAlive && n_intr_args >= 1) {
        llvm::Value* v = llvals[fctx.arg_of(wv, 0)];
        if (v && (v->getType()->isPointerTy() || v->getType()->isIntegerTy())) {
            auto* iaFT = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {v->getType()}, false);
            auto* ia = llvm::InlineAsm::get(iaFT, "", "r,~{memory}", true);
            builder.CreateCall(iaFT, ia, {v});
        }
    } else if (wv.aux_int == kBuiltinAsm && n_intr_args >= 1) {
        // Inline assembly:
        // - 1 arg: asm(template) -> empty constraints, void return
        // - >=2 args where arg1 is OpConstString: asm(template, constraints, input0, ...)
        // - legacy direct operands: asm(template, arg1, ...)
        std::string asmText;
        uint32_t a0 = fctx.arg_of(wv, 0);
        if (a0 < wf.values.size() && wf.values[a0].op == OpConstString) {
            asmText = wf.values[a0].aux_sym.str();
        }
        bool hasExplicitConstraints = false;
        std::string explicitConstraints;
        if (n_intr_args >= 2) {
            uint32_t a1 = fctx.arg_of(wv, 1);
            if (a1 < wf.values.size() && wf.values[a1].op == OpConstString) {
                hasExplicitConstraints = true;
                explicitConstraints = wf.values[a1].aux_sym.str();
            }
        }
        bool nonEmptyRet = lty && !lty->isVoidTy() && !(lty->isStructTy() && lty->getStructNumElements() == 0);
        if (hasExplicitConstraints) {
            llvm::SmallVector<llvm::Value*, 4> asmArgs;
            llvm::SmallVector<llvm::Type*, 4> asmArgTys;
            for (uint16_t ai = 2; ai < n_intr_args; ai++) {
                llvm::Value* av = llvals[fctx.arg_of(wv, ai)];
                if (!av) continue;
                asmArgs.push_back(av);
                asmArgTys.push_back(av->getType());
            }
            bool hasOutput = (explicitConstraints.find('=') != std::string::npos);
            auto* retT = (hasOutput && nonEmptyRet) ? lty : llvm::Type::getVoidTy(sess->ctx);
            auto* iaFT = llvm::FunctionType::get(retT, asmArgTys, false);
            auto* ia = llvm::InlineAsm::get(iaFT, asmText, explicitConstraints, true);
            llvm::Value* r = builder.CreateCall(iaFT, ia, asmArgs);
            if (hasOutput && nonEmptyRet) {
                llvals[vid] = r;
            } else if (lty && !lty->isVoidTy()) {
                llvals[vid] = llvm::Constant::getNullValue(lty);
            }
        } else if (!asmText.empty()) {
            llvm::SmallVector<llvm::Value*, 4> asmArgs;
            llvm::SmallVector<llvm::Type*, 4> asmArgTys;
            std::string constraints;
            bool hasRet = nonEmptyRet;
            if (hasRet) constraints = "=r";
            for (uint16_t ai = 1; ai < n_intr_args; ai++) {
                llvm::Value* av = llvals[fctx.arg_of(wv, ai)];
                if (!av) continue;
                if (!constraints.empty()) constraints += ",";
                constraints += "r";
                asmArgs.push_back(av);
                asmArgTys.push_back(av->getType());
            }
            auto* retT = hasRet ? lty : llvm::Type::getVoidTy(sess->ctx);
            auto* iaFT = llvm::FunctionType::get(retT, asmArgTys, false);
            auto* ia = llvm::InlineAsm::get(iaFT, asmText, constraints, true);
            llvm::Value* r = builder.CreateCall(iaFT, ia, asmArgs);
            if (hasRet) llvals[vid] = r;
            else if (lty && !lty->isVoidTy()) llvals[vid] = llvm::Constant::getNullValue(lty);
        }
    } else if (wv.aux_int == kBuiltinSyscall && n_intr_args >= 1) {
        // Route llgo.syscall(num, a1..a6) to C syscall(...)
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* scFT = llvm::FunctionType::get(i64Ty, {i64Ty}, true);
        llvm::FunctionCallee scFn = mod.getOrInsertFunction("syscall", scFT);
        llvm::SmallVector<llvm::Value*, 8> scArgs;
        for (uint16_t ai = 0; ai < n_intr_args; ai++) {
            scArgs.push_back(ul.coerceValue(builder, llvals[fctx.arg_of(wv, ai)], i64Ty, false));
        }
        llvm::Value* r = builder.CreateCall(scFn, scArgs);
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, r, lty, false);
    }
    return true;
}

bool emit_call_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty, char** err_out) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto* llfn = fctx.llfn;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    auto& llvals = fctx.llvals;
    uint32_t bi = fctx.bi;

    // Lower cross-package `//go:linkname ... llvm.*` calls via dynamic LLVM 22 intrinsic resolver.
    uint16_t n_call_args_pre = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
    if (wv.aux_sym.starts_with("llvm.")) {
        llvm::SmallVector<llvm::Value*, 8> rawArgs;
        rawArgs.reserve(n_call_args_pre);
        for (uint16_t ai = 0; ai < n_call_args_pre; ai++) {
            llvm::Value* av = llvals[fctx.arg_of(wv, ai)];
            if (av) rawArgs.push_back(av);
        }
        std::string intrErr;
        llvm::Value* res = emitDynamicLLVMIntrinsic(
            mod, builder, ul, wv.aux_sym, rawArgs, lty, wv.type, &intrErr);
        if (!intrErr.empty()) {
            llgo2::set_err(err_out, intrErr);
            return false;
        }
        if (res) llvals[vid] = res;
        return true;
    }
    const bool wantTSan = (fctx.opts && fctx.opts->sanitizer && std::strcmp(fctx.opts->sanitizer, "thread") == 0);
    const bool isRuntimeTSan = wantTSan && fctx.llfn && fctx.llfn->hasFnAttribute("llgo2.tsan_skip");
    if ((wv.aux_sym == "__llgo2_tsan_acquire" || wv.aux_sym == "__llgo2_tsan_release") && n_call_args_pre == 1) {
        if (wantTSan) {
            const char* tsanSym = (wv.aux_sym == "__llgo2_tsan_acquire") ? "__tsan_acquire" : "__tsan_release";
            auto* ft = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {ptrTy}, false);
            auto fn = mod.getOrInsertFunction(tsanSym, ft);
            llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
            addr = addr ? ul.coerceValue(builder, addr, ptrTy, false) : llvm::ConstantPointerNull::get(ptrTy);
            builder.CreateCall(fn, {addr});
        }
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_cas_ptr" && n_call_args_pre == 3) {
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* oldV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ptrTy, false);
        llvm::Value* newV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], ptrTy, false);
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getInt1Ty(sess->ctx), {ptrTy, ptrTy, ptrTy}, false);
            llvals[vid] = builder.CreateCall(mod.getOrInsertFunction("__llgo2_atomic_cas_ptr", ft), {addr, oldV, newV});
            return true;
        }
        auto* cx = builder.CreateAtomicCmpXchg(
            addr, oldV, newV, llvm::MaybeAlign(ul.ptr_size),
            llvm::AtomicOrdering::SequentiallyConsistent,
            llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = builder.CreateExtractValue(cx, {1});
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_store_ptr" && n_call_args_pre == 2) {
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* valV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ptrTy, false);
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {ptrTy, ptrTy}, false);
            builder.CreateCall(mod.getOrInsertFunction("__llgo2_atomic_store_ptr", ft), {addr, valV});
            return true;
        }
        auto* st = builder.CreateStore(valV, addr);
        st->setAlignment(llvm::Align(ul.ptr_size));
        st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_swap_ptr" && n_call_args_pre == 2) {
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* newV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ptrTy, false);
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy}, false);
            llvals[vid] = builder.CreateCall(mod.getOrInsertFunction("__llgo2_atomic_swap_ptr", ft), {addr, newV});
            return true;
        }
        auto* rmw = builder.CreateAtomicRMW(
            llvm::AtomicRMWInst::Xchg, addr, newV, llvm::MaybeAlign(ul.ptr_size),
            llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = rmw;
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_add64" && n_call_args_pre == 2) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* delta = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, false);
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty}, false);
            auto* res = builder.CreateCall(mod.getOrInsertFunction("__llgo2_atomic_add64", ft), {addr, delta});
            llvals[vid] = ul.coerceValue(builder, res, lty, false);
            return true;
        }
        auto* old = builder.CreateAtomicRMW(
            llvm::AtomicRMWInst::Add, addr, delta, llvm::MaybeAlign(8),
            llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = ul.coerceValue(builder, builder.CreateAdd(old, delta), lty, false);
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_load64" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(i64Ty, {ptrTy}, false);
            auto* res = builder.CreateCall(mod.getOrInsertFunction("__llgo2_atomic_load64", ft), {addr});
            llvals[vid] = ul.coerceValue(builder, res, lty, false);
            return true;
        }
        auto* ld = builder.CreateLoad(i64Ty, addr);
        ld->setAlignment(llvm::Align(8));
        ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = ul.coerceValue(builder, ld, lty, false);
        return true;
    }
    if (wv.aux_sym == "__llgo2_mutex_trylock" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getInt1Ty(sess->ctx), {ptrTy}, false);
            llvals[vid] = builder.CreateCall(mod.getOrInsertFunction("__llgo2_mutex_trylock", ft), {addr});
            return true;
        }
        auto* cx = builder.CreateAtomicCmpXchg(
            addr, llvm::ConstantInt::get(i64Ty, 0), llvm::ConstantInt::get(i64Ty, 1),
            llvm::MaybeAlign(8), llvm::AtomicOrdering::SequentiallyConsistent,
            llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = builder.CreateExtractValue(cx, {1});
        return true;
    }
    if (wv.aux_sym == "__llgo2_mutex_unlock" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {ptrTy}, false);
            builder.CreateCall(mod.getOrInsertFunction("__llgo2_mutex_unlock", ft), {addr});
            return true;
        }
        auto* st = builder.CreateStore(llvm::ConstantInt::get(i64Ty, 0), addr);
        st->setAlignment(llvm::Align(8));
        st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        return true;
    }
    if (wv.aux_sym == "__llgo2_wg_add" && n_call_args_pre == 2) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* delta = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, false);
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {ptrTy, i64Ty}, false);
            builder.CreateCall(mod.getOrInsertFunction("__llgo2_wg_add", ft), {addr, delta});
            return true;
        }
        builder.CreateAtomicRMW(
            llvm::AtomicRMWInst::Add, addr, delta, llvm::MaybeAlign(8),
            llvm::AtomicOrdering::SequentiallyConsistent);
        return true;
    }
    if (wv.aux_sym == "__llgo2_wg_is_zero" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        if (isRuntimeTSan) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getInt1Ty(sess->ctx), {ptrTy}, false);
            llvals[vid] = builder.CreateCall(mod.getOrInsertFunction("__llgo2_wg_is_zero", ft), {addr});
            return true;
        }
        auto* ld = builder.CreateLoad(i64Ty, addr);
        ld->setAlignment(llvm::Align(8));
        ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = builder.CreateICmpSLE(ld, llvm::ConstantInt::get(i64Ty, 0));
        return true;
    }
    llvm::Function* callee = nullptr;
    if (wv.op == OpForeignCall && ul.ptr_size == 8 && !ul.is_wasm && !ul.is_embedded) {
        if (wv.aux_sym == "__llgo2_dstack_push" && n_call_args_pre >= 2) {
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* tlsP = fctx.getTlsPtr();
            llvm::Value* payV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], i64Ty, true);
            llvm::Value* bmV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, true);
            uint64_t payConst = 0;
            bool isConstPay = false;
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(payV)) {
                payConst = (ci->getZExtValue() + 7u) & ~7ULL;
                isConstPay = true;
            }
            if (isConstPay) {
                uint64_t totalAligned = (32u + payConst + 15u) & ~15ULL;
                llvm::Value* spSlot = builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 56);
                llvm::Value* endSlot = builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 64);
                llvm::Value* topSlot = builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 72);
                llvm::Value* sp = builder.CreateLoad(ptrTy, spSlot, "ds.sp");
                llvm::Value* end = builder.CreateLoad(ptrTy, endSlot, "ds.end");
                llvm::Value* avail = builder.CreateSub(
                    builder.CreatePtrToInt(end, i64Ty),
                    builder.CreatePtrToInt(sp, i64Ty), "ds.avail");
                llvm::Value* fits = builder.CreateICmpUGE(
                    avail, llvm::ConstantInt::get(i64Ty, totalAligned), "ds.fits");
                auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "ds.push.fast", fctx.llfn);
                auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "ds.push.slow", fctx.llfn);
                auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ds.push.join", fctx.llfn);
                auto* br = builder.CreateCondBr(fits, fastBB, slowBB);
                llvm::MDBuilder mdb(sess->ctx);
                br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(2000, 1));

                builder.SetInsertPoint(fastBB);
                llvm::Value* oldTop = builder.CreateLoad(ptrTy, topSlot, "ds.prev");
                builder.CreateStore(oldTop, sp);
                builder.CreateStore(bmV, builder.CreateConstInBoundsGEP1_64(i8Ty, sp, 8));
                // Pack nwords (low 32) | chunk_mark=0 (high 32) in a single 64-bit store.
                builder.CreateStore(
                    llvm::ConstantInt::get(i64Ty, payConst >> 3),
                    builder.CreateConstInBoundsGEP1_64(i8Ty, sp, 16));
                if (payConst > 0) {
                    llvm::Value* payloadP = builder.CreateConstInBoundsGEP1_64(i8Ty, sp, 32);
                    builder.CreateMemSet(payloadP, builder.getInt8(0), builder.getInt64(payConst), llvm::Align(16));
                }
                llvm::Value* nextSp = builder.CreateConstInBoundsGEP1_64(i8Ty, sp, totalAligned);
                builder.CreateStore(nextSp, spSlot);
                builder.CreateStore(sp, topSlot);
                builder.CreateBr(joinBB);

                builder.SetInsertPoint(slowBB);
                llvm::Function* slowFn = ul.getOrDeclareRuntime("__llgo2_dstack_push_slow");
                llvm::Value* slowFrame = builder.CreateCall(
                    slowFn, {tlsP, llvm::ConstantInt::get(i64Ty, payConst), bmV}, "ds.slow");
                builder.CreateBr(joinBB);

                builder.SetInsertPoint(joinBB);
                fctx.exitBBs[fctx.bi] = joinBB;
                auto* phi = builder.CreatePHI(ptrTy, 2, "ds.frame");
                phi->addIncoming(sp, fastBB);
                phi->addIncoming(slowFrame, slowBB);
                fctx.dstack_frame_val = phi;
                llvals[vid] = phi;
                return true;
            }
            llvm::Function* slowFn = ul.getOrDeclareRuntime("__llgo2_dstack_push_slow");
            llvm::Value* dsVal = builder.CreateCall(slowFn, {tlsP, payV, bmV}, "ds.frame");
            fctx.dstack_frame_val = dsVal;
            llvals[vid] = dsVal;
            return true;
        }
        if (wv.aux_sym == "__llgo2_dstack_pop" && n_call_args_pre >= 1) {
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
            llvm::Value* tlsP = fctx.getTlsPtr();
            llvm::Value* frameP = llvals[fctx.arg_of(wv, 0)];
            if (!frameP) return true;
            llvm::Value* cmPtr = builder.CreateConstInBoundsGEP1_64(i8Ty, frameP, 20);
            llvm::Value* cm = builder.CreateLoad(i32Ty, cmPtr, "ds.cm");
            llvm::Value* isFast = builder.CreateICmpEQ(cm, llvm::ConstantInt::get(i32Ty, 0));
            auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "ds.pop.fast", fctx.llfn);
            auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "ds.pop.slow", fctx.llfn);
            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ds.pop.join", fctx.llfn);
            auto* br = builder.CreateCondBr(isFast, fastBB, slowBB);
            llvm::MDBuilder mdb(sess->ctx);
            br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(2000, 1));

            builder.SetInsertPoint(fastBB);
            llvm::Value* prevF = builder.CreateLoad(ptrTy, frameP, "ds.prev");
            builder.CreateStore(prevF, builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 72));
            builder.CreateStore(frameP, builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 56));
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(slowBB);
            llvm::Function* slowFn = ul.getOrDeclareRuntime("__llgo2_dstack_pop_slow");
            builder.CreateCall(slowFn, {tlsP, frameP});
            builder.CreateBr(joinBB);

            builder.SetInsertPoint(joinBB);
            fctx.exitBBs[fctx.bi] = joinBB;
            return true;
        }
        if (wv.aux_sym == "__llgo2_dstack_get_top") {
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* tlsP = fctx.getTlsPtr();
            llvals[vid] = builder.CreateLoad(ptrTy, builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 72), "ds.top");
            return true;
        }
        if (wv.aux_sym == "__llgo2_dstack_eh_anchor" && n_call_args_pre >= 1) {
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            llvm::Value* anchor = llvals[fctx.arg_of(wv, 0)];
            if (!anchor) anchor = llvm::ConstantPointerNull::get(ptrTy);
            if (fctx.eh_catch_slot) {
                builder.CreateStore(anchor, builder.CreateConstInBoundsGEP1_64(i8Ty, fctx.eh_catch_slot, 40));
            } else if (fctx.panic_frame_alloca) {
                builder.CreateStore(anchor, builder.CreateConstInBoundsGEP1_64(i8Ty, fctx.panic_frame_alloca, 16));
            }
            return true;
        }
    }
    if (auto it = ul.funcs_by_sym.find(wv.aux_sym); it != ul.funcs_by_sym.end()) {
        callee = it->second;
    } else if (auto it2 = ul.funcs_by_goname.find(wv.aux_sym); it2 != ul.funcs_by_goname.end()) {
        callee = it2->second;
    } else {
        callee = ul.getOrDeclareRuntime(wv.aux_sym);
    }
    if (!callee && wv.aux_sym.starts_with("simd/archsimd.") &&
        wv.aux_sym.ends_with(".String") &&
        wv.arg_len >= 2 && llvals[fctx.arg_of(wv, 0)]) {
        auto* ft = llvm::FunctionType::get(ul.stringStructTy(), {llvals[fctx.arg_of(wv, 0)]->getType()}, false);
        callee = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, wv.aux_sym, &mod);
        ul.funcs_by_sym[wv.aux_sym] = callee;
    }
    if (!callee) {
        // Unresolved builtin (e.g. panic in unreachable branch) -> trap safely.
        if (wv.aux_sym.empty()) {
            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
            return true;
        }
        llgo2::set_err(err_out, "llgo2_compile_unit: unresolved callee " + wv.aux_sym.str());
        return false;
    }
    uint16_t n_call_args = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
    if (wv.op == OpForeignCall) {
        if (wv.aux_sym == "__llgo2_coro_get_susp") {
            llvm::Value* tlsP = fctx.getTlsPtr();
            llvm::Value* suspSlot = builder.CreateConstInBoundsGEP1_64(llvm::Type::getInt8Ty(sess->ctx), tlsP, 8);
            llvals[vid] = builder.CreateLoad(ptrTy, suspSlot, "coro.susp");
            return true;
        }
        if (wv.aux_sym == "__llgo2_coro_set_susp" && n_call_args >= 1) {
            llvm::Value* tlsP = fctx.getTlsPtr();
            llvm::Value* suspSlot = builder.CreateConstInBoundsGEP1_64(llvm::Type::getInt8Ty(sess->ctx), tlsP, 8);
            llvm::Value* fp = llvals[fctx.arg_of(wv, 0)];
            if (!fp) fp = llvm::ConstantPointerNull::get(ptrTy);
            builder.CreateStore(fp, suspSlot);
            return true;
        }
        if (wv.aux_sym == "__llgo2_coro_copy_payload" && n_call_args >= 3) {
            llvm::Value* dstP = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* srcP = llvals[fctx.arg_of(wv, 1)];
            llvm::Value* lenV = llvals[fctx.arg_of(wv, 2)];
            if (dstP && srcP && lenV) {
                auto* ciLen = llvm::dyn_cast<llvm::ConstantInt>(lenV);
                // Inline tiny frames (<= 32B) for zero-call-overhead fast suspend/resume;
                // emit a 3-instruction cold runtime call for larger frames so LLVM never
                // unrolls cold frame copies into dozens of ldp/stp instructions!
                if (ciLen && ciLen->getZExtValue() <= 32) {
                    auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
                    llvm::Value* d = builder.CreateConstInBoundsGEP1_64(i8Ty, dstP, 24);
                    llvm::Value* s = builder.CreateConstInBoundsGEP1_64(i8Ty, srcP, 24);
                    builder.CreateMemCpy(d, llvm::Align(8), s, llvm::Align(8),
                                         ul.coerceValue(builder, lenV, ul.wordIntTy(), false));
                } else {
                    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                    builder.CreateCall(
                        ul.getOrDeclareRuntime("__llgo2_coro_copy_payload"),
                        {dstP, srcP, ul.coerceValue(builder, lenV, i64Ty, false)});
                }
            }
            return true;
        }
        if (wv.aux_sym == "__llgo2_coro_resume_child" && n_call_args >= 2) {
            llvm::Value* childP = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* retOutP = llvals[fctx.arg_of(wv, 1)];
            if (!retOutP) retOutP = llvm::ConstantPointerNull::get(ptrTy);
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
            llvm::Value* fnSlot = builder.CreateConstInBoundsGEP1_64(i8Ty, childP, 8);
            llvm::Value* resumeFn = builder.CreateLoad(ptrTy, fnSlot, "child.resume");
            auto* resumeFT = llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy}, false);
            llvals[vid] = builder.CreateCall(resumeFT, resumeFn, {childP, retOutP});
            return true;
        }
        if (wv.aux_sym == "__llgo2_coro_select_resume" && n_call_args >= 2) {
            llvm::Value* childP = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* outChosenP = llvals[fctx.arg_of(wv, 1)];
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            uint16_t nCaseArgs = static_cast<uint16_t>(n_call_args - 2);
            uint16_t ncases = static_cast<uint16_t>(nCaseArgs / 3);
            llvm::Value* arrPtr = llvm::ConstantPointerNull::get(ptrTy);
            if (nCaseArgs > 0) {
                auto* arrTy = llvm::ArrayType::get(ptrTy, nCaseArgs);
                llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                auto* arrAlloca = eb.CreateAlloca(arrTy, nullptr, "sel.res.ptrs");
                llvm::Value* z64 = llvm::ConstantInt::get(i64Ty, 0);
                for (uint16_t k = 0; k < nCaseArgs; k++) {
                    llvm::Value* av = llvals[fctx.arg_of(wv, static_cast<uint16_t>(2 + k))];
                    llvm::Value* pv = (av && av->getType()->isPointerTy())
                        ? av : llvm::ConstantPointerNull::get(ptrTy);
                    llvm::Value* ep = builder.CreateInBoundsGEP(arrTy, arrAlloca, {z64, llvm::ConstantInt::get(i64Ty, k)});
                    builder.CreateStore(pv, ep);
                }
                arrPtr = arrAlloca;
            }
            llvm::Function* selResFn = ul.getOrDeclareRuntime("__llgo2_coro_select_resume");
            llvals[vid] = builder.CreateCall(selResFn, {
                childP,
                outChosenP,
                arrPtr,
                llvm::ConstantInt::get(i64Ty, ncases),
                llvm::ConstantInt::get(i64Ty, static_cast<uint64_t>(wv.aux_int)),
            });
            return true;
        }
    }
    std::vector<llvm::Value*> cargs;
    llvm::Type* goSRetTy = nullptr;
    llvm::Value* goSRetPtr = nullptr;
    {
        auto* fty = callee->getFunctionType();
        bool isCSRet = ul.c_sret_funcs.count(callee) != 0;
        goSRetTy = (!isCSRet && callee->arg_size() > 0) ? callee->getParamStructRetType(0) : nullptr;
        unsigned paramOff = 0;
        if (goSRetTy != nullptr) {
            paramOff = 1;
            if (fctx.callSRetDst[vid] != kNoValue && llvals[fctx.callSRetDst[vid]] != nullptr) {
                goSRetPtr = llvals[fctx.callSRetDst[vid]];
            } else {
                llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                goSRetPtr = eb.CreateAlloca(goSRetTy);
            }
            cargs.push_back(goSRetPtr);
        }
        auto pmIt = ul.go_param_maps.find(callee);
        if (pmIt != ul.go_param_maps.end()) {
            const auto& pm = pmIt->second;
            for (uint16_t k = 0; k < n_call_args && k < pm.entries.size(); k++) {
                uint32_t aid = fctx.arg_of(wv, k);
                const auto& pe = pm.entries[k];
                if (pe.isFlattened) {
                    llvm::Value* av = (aid < llvals.size()) ? llvals[aid] : nullptr;
                    if (!av) {
                        av = llvm::Constant::getNullValue(pe.origTy);
                    } else if (av->getType() != pe.origTy) {
                        av = ul.coerceValue(builder, av, pe.origTy, false);
                    }
                    extract_flat_leaf_values(builder, av, cargs);
                } else {
                    llvm::Type* indTy = pe.isIndirect ? pe.origTy : nullptr;
                    cargs.push_back(marshal_go_call_arg(fctx, aid, fty->getParamType(pe.llStart), indTy));
                }
            }
        } else {
            for (uint16_t k = 0; k < n_call_args && (fty->isVarArg() || (k + paramOff) < fty->getNumParams()); k++) {
                uint32_t aid = fctx.arg_of(wv, k);
                unsigned pi = k + paramOff;
                if (pi < fty->getNumParams()) {
                    if (wv.op == OpForeignCall && callee->getCallingConv() == llvm::CallingConv::C &&
                        aid < wf.values.size() && wf.values[aid].type < ul.types.size() &&
                        ul.types[wf.values[aid].type].kind == TypeSignature) {
                        llvm::Value* rawFn = unwrapCFuncArg(fctx, callee, aid, llvals[aid], wv.op);
                        cargs.push_back(ul.coerceValue(builder, rawFn, fty->getParamType(pi), false));
                    } else {
                        llvm::Type* indTy = nullptr;
                        if (callee->hasParamAttribute(pi, "llgo2-indirect-param") && aid < wf.values.size()) {
                            indTy = ul.toLLVMType(wf.values[aid].type);
                        }
                        cargs.push_back(marshal_go_call_arg(fctx, aid, fty->getParamType(pi), indTy));
                    }
                } else {
                    llvm::Value* rawArg = unwrapCFuncArg(fctx, callee, aid, llvals[aid], wv.op);
                    cargs.push_back(promoteCVarArg(fctx, aid, rawArg));
                }
            }
        }
        // Pad any missing fixed params with zero values.
        while (cargs.size() < fty->getNumParams()) {
            cargs.push_back(llvm::Constant::getNullValue(fty->getParamType(static_cast<unsigned>(cargs.size()))));
        }
    }
    bool wrapC = (wv.op == OpForeignCall) && ((wv.flags & FlagCWrapSafe) != 0);
    if (wrapC) fctx.emitEnterC(wv.flags);
    llvm::CallInst* ci = builder.CreateCall(callee, cargs);
    if (callee->getCallingConv() != llvm::CallingConv::C) {
        ci->setCallingConv(callee->getCallingConv());
    }
    if (wv.op == OpCall && !fctx.is_tail_wrapper) {
        ci->setTailCallKind(llvm::CallInst::TCK_NoTail);
    }
    if (goSRetTy != nullptr) {
        ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, goSRetTy));
    } else if (ul.c_sret_funcs.count(callee) != 0 && callee->arg_size() > 0 && !cargs.empty()) {
        if (llvm::Type* csretTy = callee->getParamStructRetType(0)) {
            ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, csretTy));
        }
    }
    for (unsigned pi = 0; pi < callee->arg_size() && pi < cargs.size(); ++pi) {
        if (llvm::Type* bvTy = callee->getParamByValType(pi)) {
            ci->addParamAttr(pi, llvm::Attribute::getWithByValType(sess->ctx, bvTy));
        }
    }
    unsigned envIdx = goSRetTy ? 1u : 0u;
    if (!ul.isWasm() && callee->arg_size() > envIdx &&
        callee->hasParamAttribute(envIdx, llvm::Attribute::SwiftSelf) && cargs.size() > envIdx) {
        ci->addParamAttr(envIdx, llvm::Attribute::SwiftSelf);
    }
    const auto& blbl = wf.blocks[bi].label;
    if (fctx.is_defer_fwd_wrapper ||
        (fctx.is_coro_entry_wrapper && wv.op == OpCall && callee->hasFnAttribute("llgo2-coro")) ||
        blbl == "defer.call" ||
        blbl == "defer.unwind" || blbl == "defer.unwind.run" ||
        blbl == "coro.defer.unwind" || blbl == "coro.defer.unwind.run") {
        ci->setIsNoInline();
    }
    if (wrapC) fctx.emitExitC(wv.flags);
    if (goSRetTy != nullptr) {
        if (fctx.callSRetDst[vid] == kNoValue && fctx.valDataUseCount[vid] > 0) {
            fctx.callSRetSlot[vid] = goSRetPtr;
            if (fctx.sretNeedsVal[vid]) {
                llvals[vid] = builder.CreateLoad(goSRetTy, goSRetPtr);
            }
        }
    } else if (!callee->getReturnType()->isVoidTy()) {
        llvals[vid] = ci;
    }
    return true;
}

void emit_indirect_call_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, const WireBlock& wb, bool isClosure) {
    auto* sess = fctx.sess;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto* llfn = fctx.llfn;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    auto& llvals = fctx.llvals;
    uint32_t bi = fctx.bi;

    llvm::Value* fnPtr = nullptr;
    llvm::Value* leadingPtr = nullptr;
    uint16_t userArgStart = 1;
    if (isClosure) {
        llvm::Value* fv = llvals[fctx.arg_of(wv, 0)];
        if (!fv || !fv->getType()->isPointerTy()) return;
        leadingPtr = fv;
        userArgStart = 1;
    } else {
        fnPtr = llvals[fctx.arg_of(wv, 0)];
        leadingPtr = llvals[fctx.arg_of(wv, 1)];
        if (!fnPtr) return;
        userArgStart = 2;
    }

    llvm::Type* sretTy = nullptr;
    std::vector<llvm::Type*> indirectTys;
    GoParamMap paramMap;
    uint32_t sigTid = static_cast<uint32_t>(wv.aux_int);
    auto* fty = ul.signatureToLLVMFuncType(sigTid, true, &sretTy, &indirectTys, &paramMap);
    if (isClosure) {
        if (!wv.aux_sym.empty()) {
            if (auto it = ul.funcs_by_sym.find(wv.aux_sym);
                it != ul.funcs_by_sym.end() && it->second &&
                it->second->getFunctionType() == fty) {
                fnPtr = it->second;
            }
        }
        if (!fnPtr) {
            fnPtr = builder.CreateLoad(ptrTy, leadingPtr);
        }
    }

    std::vector<llvm::Value*> cargs;
    llvm::Value* sretPtr = nullptr;
    if (sretTy != nullptr) {
        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
        sretPtr = eb.CreateAlloca(sretTy);
        cargs.push_back(sretPtr);
    }
    cargs.push_back(leadingPtr ? leadingPtr : llvm::ConstantPointerNull::get(ptrTy));
    uint16_t n_args = (wv.arg_len > userArgStart + 1) ? static_cast<uint16_t>(wv.arg_len - userArgStart - 1) : 0;
    for (uint16_t k = 0; k < n_args && (1u + k) < paramMap.entries.size(); k++) {
        uint32_t aid = fctx.arg_of(wv, static_cast<uint16_t>(userArgStart + k));
        const auto& pe = paramMap.entries[1u + k];
        if (pe.isFlattened) {
            llvm::Value* av = (aid < llvals.size()) ? llvals[aid] : nullptr;
            if (!av) {
                av = llvm::Constant::getNullValue(pe.origTy);
            } else if (av->getType() != pe.origTy) {
                av = ul.coerceValue(builder, av, pe.origTy, false);
            }
            extract_flat_leaf_values(builder, av, cargs);
        } else {
            llvm::Type* indTy = pe.isIndirect ? pe.origTy : nullptr;
            cargs.push_back(marshal_go_call_arg(fctx, aid, fty->getParamType(pe.llStart), indTy));
        }
    }

    llvm::CallInst* ci = builder.CreateCall(fty, fnPtr, cargs);
    if (isClosure && sigTid < ul.types.size() && ul.types[sigTid].call_conv == 2 && ul.isX86_32()) {
        ci->setCallingConv(llvm::CallingConv::X86_StdCall);
    }
    if (!fctx.is_tail_wrapper) {
        ci->setTailCallKind(llvm::CallInst::TCK_NoTail);
    }
    if (sretTy != nullptr) {
        ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, sretTy));
    }
    if (isClosure) {
        if (ul.useSwiftSelf()) {
            ci->addParamAttr(sretTy ? 1u : 0u, llvm::Attribute::SwiftSelf);
        }
        const auto& blbl = wf.blocks[bi].label;
        if (fctx.is_defer_fwd_wrapper || blbl == "defer.call" ||
            blbl == "defer.unwind" || blbl == "defer.unwind.run" ||
            blbl == "coro.defer.unwind" || blbl == "coro.defer.unwind.run") {
            ci->setIsNoInline();
        }
    } else {
        if (!wv.aux_sym.empty()) {
            ci->setMetadata("llgo2.iface", llvm::MDNode::get(sess->ctx, {llvm::MDString::get(sess->ctx, wv.aux_sym)}));
        }
        if (!ul.isWasm() && !fctx.has_dwarf_eh && !fctx.coro_has_defer && sretTy == nullptr &&
            (wf.decl_flags & FuncFlagPromotedIface) != 0 &&
            fty == llfn->getFunctionType() &&
            wb.term == TermReturn && !wb.values.empty() && vid == wb.values.back() &&
            (fty->getReturnType()->isVoidTy() || wb.ret_val == vid)) {
            ci->setTailCallKind(llvm::CallInst::TCK_Tail);
        }
    }
    if (sretTy != nullptr) {
        if (fctx.valDataUseCount[vid] > 0) {
            fctx.callSRetSlot[vid] = sretPtr;
            if (fctx.sretNeedsVal[vid]) {
                llvals[vid] = builder.CreateLoad(sretTy, sretPtr);
            }
        }
    } else if (!fty->getReturnType()->isVoidTy()) {
        llvals[vid] = ci;
    }
}

llvm::Value* marshal_go_call_arg(FuncEmitCtx& fctx, uint32_t aid, llvm::Type* expectedParamTy, llvm::Type* indirectOrigTy) {
    if (indirectOrigTy && expectedParamTy && expectedParamTy->isPointerTy() &&
        go_type_uses_indirect_param(fctx.mod, indirectOrigTy)) {
        llvm::IRBuilder<> eb(&fctx.llfn->getEntryBlock(), fctx.llfn->getEntryBlock().begin());
        auto* tmp = eb.CreateAlloca(indirectOrigTy, nullptr, ".arg.tmp");
        uint64_t sz = fctx.mod.getDataLayout().getTypeAllocSize(indirectOrigTy);
        llvm::Value* szV = llvm::ConstantInt::get(llvm::Type::getInt64Ty(fctx.sess->ctx), sz);
        if (aid < fctx.callSRetSlot.size() && fctx.callSRetSlot[aid] != nullptr) {
            fctx.builder.CreateMemMove(tmp, llvm::MaybeAlign(1), fctx.callSRetSlot[aid], llvm::MaybeAlign(1), szV);
        } else if (aid < fctx.llvals.size() && fctx.llvals[aid] != nullptr) {
            llvm::Value* av = fctx.llvals[aid];
            if (llvm::isa<llvm::ConstantAggregateZero>(av)) {
                fctx.builder.CreateMemSet(
                    tmp, llvm::ConstantInt::get(llvm::Type::getInt8Ty(fctx.sess->ctx), 0), szV, llvm::MaybeAlign(1));
            } else {
                fctx.builder.CreateStore(av, tmp);
            }
        } else {
            fctx.builder.CreateMemSet(
                tmp, llvm::ConstantInt::get(llvm::Type::getInt8Ty(fctx.sess->ctx), 0), szV, llvm::MaybeAlign(1));
        }
        return tmp;
    }
    llvm::Value* av = (aid < fctx.llvals.size()) ? fctx.llvals[aid] : nullptr;
    if (!av) return llvm::Constant::getNullValue(expectedParamTy);
    return fctx.ul.coerceValue(fctx.builder, av, expectedParamTy, fctx.ul.isUnsignedType(fctx.wf.values[aid].type));
}

} // namespace llgo2
