#include "cshim_internal.h"

#include <algorithm>

#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/MDBuilder.h"

namespace {

// Lower Go's standard sync/atomic and internal/runtime/atomic calls directly to
// native LLVM atomic IR instructions (LDADDAL / CASAL / SWPAL / LDAR / STLR on
// ARM64 LSE; LOCK XADD / LOCK CMPXCHG / MOV on x86-64), eliminating out-of-line
// Plan 9 asm call overhead on hot Mutex / RWMutex / atomic paths.
static bool tryEmitGoAtomicIntrinsic(
    llgo2::FuncEmitCtx& fctx,
    uint32_t vid,
    const llgo2::WireValue& wv,
    llvm::Type* lty,
    uint16_t nArgs) {
    auto& ul = fctx.ul;
    if (nArgs == 0) return false;
    const bool singleThreaded = (ul.is_wasm || ul.is_embedded || ul.word_size < 8);
    const std::string& sym = wv.aux_sym;
    const bool isSync = sym.rfind("sync/atomic.", 0) == 0;
    const bool isRT = !isSync && (sym.rfind("internal/runtime/atomic.", 0) == 0 ||
                                  sym.rfind("runtime/internal/atomic.", 0) == 0);
    if (!isSync && !isRT) return false;
    std::string fn = isSync ? sym.substr(12) : sym.substr(24);

    auto* sess = fctx.sess;
    auto& builder = fctx.builder;
    auto& llvals = fctx.llvals;
    auto* ptrTy = fctx.ptrTy;
    auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
    auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
    auto* wordTy = ul.wordIntTy();

    llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
    if (!addr || !addr->getType()->isPointerTy()) return false;

    auto effAlign = [&](uint64_t align) -> uint64_t {
        return singleThreaded ? std::min<uint64_t>(align, ul.ptr_size) : align;
    };
    auto emitLoad = [&](llvm::Type* valTy, uint64_t align, llvm::AtomicOrdering ord) -> bool {
        if (nArgs != 1) return false;
        auto* ld = builder.CreateLoad(valTy, addr);
        ld->setAlignment(llvm::Align(effAlign(align)));
        if (!singleThreaded) ld->setAtomic(ord);
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, ld, lty, ul.isUnsignedType(wv.type));
        }
        return true;
    };
    auto emitStore = [&](llvm::Type* valTy, uint64_t align, llvm::AtomicOrdering ord, bool wb = false) -> bool {
        if (nArgs != 2) return false;
        llvm::Value* v = llvals[fctx.arg_of(wv, 1)];
        if (!v) return false;
        v = ul.coerceValue(builder, v, valTy, false);
        if (wb && valTy == ptrTy) {
            emit_wb_ptr_before(fctx, addr, v);
        }
        auto* st = builder.CreateStore(v, addr);
        st->setAlignment(llvm::Align(effAlign(align)));
        if (!singleThreaded) st->setAtomic(ord);
        return true;
    };
    auto emitAdd = [&](llvm::Type* valTy, uint64_t align) -> bool {
        if (nArgs != 2) return false;
        llvm::Value* d = llvals[fctx.arg_of(wv, 1)];
        if (!d) return false;
        d = ul.coerceValue(builder, d, valTy, false);
        llvm::Value* nv = nullptr;
        if (singleThreaded) {
            auto* old = builder.CreateLoad(valTy, addr);
            old->setAlignment(llvm::Align(effAlign(align)));
            nv = builder.CreateAdd(old, d);
            auto* st = builder.CreateStore(nv, addr);
            st->setAlignment(llvm::Align(effAlign(align)));
        } else {
            auto* old = builder.CreateAtomicRMW(
                llvm::AtomicRMWInst::Add, addr, d, llvm::MaybeAlign(align),
                llvm::AtomicOrdering::SequentiallyConsistent);
            nv = builder.CreateAdd(old, d);
        }
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, nv, lty, ul.isUnsignedType(wv.type));
        }
        return true;
    };
    auto emitRMW = [&](llvm::AtomicRMWInst::BinOp op, llvm::Type* valTy, uint64_t align, bool wb = false) -> bool {
        if (nArgs != 2) return false;
        llvm::Value* v = llvals[fctx.arg_of(wv, 1)];
        if (!v) return false;
        v = ul.coerceValue(builder, v, valTy, false);
        if (wb && valTy == ptrTy) {
            emit_wb_ptr_before(fctx, addr, v);
        }
        llvm::Value* old = nullptr;
        if (singleThreaded) {
            auto* cur = builder.CreateLoad(valTy, addr);
            cur->setAlignment(llvm::Align(effAlign(align)));
            old = cur;
            llvm::Value* nv = v;
            if (op == llvm::AtomicRMWInst::And) nv = builder.CreateAnd(cur, v);
            else if (op == llvm::AtomicRMWInst::Or) nv = builder.CreateOr(cur, v);
            auto* st = builder.CreateStore(nv, addr);
            st->setAlignment(llvm::Align(effAlign(align)));
        } else {
            old = builder.CreateAtomicRMW(
                op, addr, v, llvm::MaybeAlign(align),
                llvm::AtomicOrdering::SequentiallyConsistent);
        }
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, old, lty, ul.isUnsignedType(wv.type));
        }
        return true;
    };
    auto emitCAS = [&](llvm::Type* valTy, uint64_t align, bool wb = false) -> bool {
        if (nArgs != 3) return false;
        llvm::Value* oldV = llvals[fctx.arg_of(wv, 1)];
        llvm::Value* newV = llvals[fctx.arg_of(wv, 2)];
        if (!oldV || !newV) return false;
        oldV = ul.coerceValue(builder, oldV, valTy, false);
        newV = ul.coerceValue(builder, newV, valTy, false);
        if (wb && valTy == ptrTy) {
            emit_wb_ptr_before(fctx, addr, newV);
        }
        if (singleThreaded) {
            auto* cur = builder.CreateLoad(valTy, addr);
            cur->setAlignment(llvm::Align(effAlign(align)));
            llvm::Value* eq = builder.CreateICmpEQ(cur, oldV);
            llvm::Value* nextV = builder.CreateSelect(eq, newV, cur);
            auto* st = builder.CreateStore(nextV, addr);
            st->setAlignment(llvm::Align(effAlign(align)));
            llvals[vid] = eq;
            return true;
        }
        auto* cx = builder.CreateAtomicCmpXchg(
            addr, oldV, newV, llvm::MaybeAlign(align),
            llvm::AtomicOrdering::SequentiallyConsistent,
            llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = builder.CreateExtractValue(cx, {1});
        return true;
    };

    if (isSync) {
        if (fn == "LoadInt32" || fn == "LoadUint32") return emitLoad(i32Ty, 4, llvm::AtomicOrdering::SequentiallyConsistent);
        if (fn == "LoadInt64" || fn == "LoadUint64") return emitLoad(i64Ty, 8, llvm::AtomicOrdering::SequentiallyConsistent);
        if (fn == "LoadUintptr") return emitLoad(wordTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);
        if (fn == "LoadPointer") return emitLoad(ptrTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);

        if (fn == "StoreInt32" || fn == "StoreUint32") return emitStore(i32Ty, 4, llvm::AtomicOrdering::SequentiallyConsistent);
        if (fn == "StoreInt64" || fn == "StoreUint64") return emitStore(i64Ty, 8, llvm::AtomicOrdering::SequentiallyConsistent);
        if (fn == "StoreUintptr") return emitStore(wordTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);
        if (fn == "StorePointer") return emitStore(ptrTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent, true);

        if (fn == "AddInt32" || fn == "AddUint32") return emitAdd(i32Ty, 4);
        if (fn == "AddInt64" || fn == "AddUint64") return emitAdd(i64Ty, 8);
        if (fn == "AddUintptr") return emitAdd(wordTy, ul.ptr_size);

        if (fn == "SwapInt32" || fn == "SwapUint32") return emitRMW(llvm::AtomicRMWInst::Xchg, i32Ty, 4);
        if (fn == "SwapInt64" || fn == "SwapUint64") return emitRMW(llvm::AtomicRMWInst::Xchg, i64Ty, 8);
        if (fn == "SwapUintptr") return emitRMW(llvm::AtomicRMWInst::Xchg, wordTy, ul.ptr_size);
        if (fn == "SwapPointer") return emitRMW(llvm::AtomicRMWInst::Xchg, ptrTy, ul.ptr_size, true);

        if (fn == "CompareAndSwapInt32" || fn == "CompareAndSwapUint32") return emitCAS(i32Ty, 4);
        if (fn == "CompareAndSwapInt64" || fn == "CompareAndSwapUint64") return emitCAS(i64Ty, 8);
        if (fn == "CompareAndSwapUintptr") return emitCAS(wordTy, ul.ptr_size);
        if (fn == "CompareAndSwapPointer") return emitCAS(ptrTy, ul.ptr_size, true);

        if (fn == "AndInt32" || fn == "AndUint32") return emitRMW(llvm::AtomicRMWInst::And, i32Ty, 4);
        if (fn == "AndInt64" || fn == "AndUint64") return emitRMW(llvm::AtomicRMWInst::And, i64Ty, 8);
        if (fn == "AndUintptr") return emitRMW(llvm::AtomicRMWInst::And, wordTy, ul.ptr_size);

        if (fn == "OrInt32" || fn == "OrUint32") return emitRMW(llvm::AtomicRMWInst::Or, i32Ty, 4);
        if (fn == "OrInt64" || fn == "OrUint64") return emitRMW(llvm::AtomicRMWInst::Or, i64Ty, 8);
        if (fn == "OrUintptr") return emitRMW(llvm::AtomicRMWInst::Or, wordTy, ul.ptr_size);
        return false;
    }

    // internal/runtime/atomic.*
    if (fn == "Load" || fn == "Loadint32") return emitLoad(i32Ty, 4, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "LoadAcq") return emitLoad(i32Ty, 4, llvm::AtomicOrdering::Acquire);
    if (fn == "Load64" || fn == "Loadint64") return emitLoad(i64Ty, 8, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "LoadAcq64") return emitLoad(i64Ty, 8, llvm::AtomicOrdering::Acquire);
    if (fn == "Loaduintptr" || fn == "Loaduint") return emitLoad(wordTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "LoadAcquintptr") return emitLoad(wordTy, ul.ptr_size, llvm::AtomicOrdering::Acquire);
    if (fn == "Loadp") return emitLoad(ptrTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "Load8") return emitLoad(i8Ty, 1, llvm::AtomicOrdering::SequentiallyConsistent);

    if (fn == "Store" || fn == "Storeint32") return emitStore(i32Ty, 4, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "StoreRel") return emitStore(i32Ty, 4, llvm::AtomicOrdering::Release);
    if (fn == "Store64" || fn == "Storeint64") return emitStore(i64Ty, 8, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "StoreRel64") return emitStore(i64Ty, 8, llvm::AtomicOrdering::Release);
    if (fn == "Storeuintptr") return emitStore(wordTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "StoreReluintptr") return emitStore(wordTy, ul.ptr_size, llvm::AtomicOrdering::Release);
    if (fn == "StorepNoWB") return emitStore(ptrTy, ul.ptr_size, llvm::AtomicOrdering::SequentiallyConsistent);
    if (fn == "Store8") return emitStore(i8Ty, 1, llvm::AtomicOrdering::SequentiallyConsistent);

    if (fn == "Xadd" || fn == "Xaddint32") return emitAdd(i32Ty, 4);
    if (fn == "Xadd64" || fn == "Xaddint64") return emitAdd(i64Ty, 8);
    if (fn == "Xadduintptr") return emitAdd(wordTy, ul.ptr_size);

    if (fn == "Xchg" || fn == "Xchgint32") return emitRMW(llvm::AtomicRMWInst::Xchg, i32Ty, 4);
    if (fn == "Xchg64" || fn == "Xchgint64") return emitRMW(llvm::AtomicRMWInst::Xchg, i64Ty, 8);
    if (fn == "Xchguintptr") return emitRMW(llvm::AtomicRMWInst::Xchg, wordTy, ul.ptr_size);
    if (fn == "Xchg8") return emitRMW(llvm::AtomicRMWInst::Xchg, i8Ty, 1);

    if (fn == "Cas" || fn == "Casint32" || fn == "CasRel") return emitCAS(i32Ty, 4);
    if (fn == "Cas64" || fn == "Casint64") return emitCAS(i64Ty, 8);
    if (fn == "Casuintptr") return emitCAS(wordTy, ul.ptr_size);
    if (fn == "Casp1") return emitCAS(ptrTy, ul.ptr_size);

    if (fn == "And" || fn == "And32") return emitRMW(llvm::AtomicRMWInst::And, i32Ty, 4);
    if (fn == "And64") return emitRMW(llvm::AtomicRMWInst::And, i64Ty, 8);
    if (fn == "Anduintptr") return emitRMW(llvm::AtomicRMWInst::And, wordTy, ul.ptr_size);
    if (fn == "And8") return emitRMW(llvm::AtomicRMWInst::And, i8Ty, 1);

    if (fn == "Or" || fn == "Or32") return emitRMW(llvm::AtomicRMWInst::Or, i32Ty, 4);
    if (fn == "Or64") return emitRMW(llvm::AtomicRMWInst::Or, i64Ty, 8);
    if (fn == "Oruintptr") return emitRMW(llvm::AtomicRMWInst::Or, wordTy, ul.ptr_size);
    if (fn == "Or8") return emitRMW(llvm::AtomicRMWInst::Or, i8Ty, 1);
    return false;
}

// Dynamically resolve and emit ANY LLVM 22 intrinsic (portable or target-specific:
// llvm.ctpop, llvm.fshl, llvm.sadd.with.overflow, llvm.aarch64.*, llvm.x86.*, etc.).
static llvm::Value* emitDynamicLLVMIntrinsic(
    llvm::Module& mod,
    llvm::IRBuilder<>& builder,
    llgo2::UnitLowering& ul,
    const std::string& sym,
    llvm::SmallVectorImpl<llvm::Value*>& rawArgs,
    llvm::Type* lty,
    uint32_t retTypeID,
    std::string* errOut) {
    auto& ctx = mod.getContext();
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i1Ty = llvm::Type::getInt1Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);

    // Fast path for memory intrinsics (accept both 3-arg and 4-arg Go declarations).
    if ((sym == "llvm.memset" || sym.rfind("llvm.memset.", 0) == 0) && rawArgs.size() >= 3) {
        llvm::Value* dst = rawArgs[0];
        llvm::Value* val = ul.coerceValue(builder, rawArgs[1], i8Ty, true);
        llvm::Value* sz = ul.coerceValue(builder, rawArgs[2], i64Ty, false);
        bool isVol = false;
        if (rawArgs.size() >= 4) {
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(rawArgs[3])) isVol = !ci->isZero();
        }
        builder.CreateMemSet(dst, val, sz, llvm::MaybeAlign(1), isVol);
        return nullptr;
    }
    if ((sym == "llvm.memmove" || sym.rfind("llvm.memmove.", 0) == 0) && rawArgs.size() >= 3) {
        llvm::Value* dst = rawArgs[0];
        llvm::Value* src = rawArgs[1];
        llvm::Value* sz = ul.coerceValue(builder, rawArgs[2], i64Ty, false);
        bool isVol = false;
        if (rawArgs.size() >= 4) {
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(rawArgs[3])) isVol = !ci->isZero();
        }
        builder.CreateMemMove(dst, llvm::MaybeAlign(1), src, llvm::MaybeAlign(1), sz, isVol);
        return nullptr;
    }
    if ((sym == "llvm.memcpy" || sym.rfind("llvm.memcpy.", 0) == 0) && rawArgs.size() >= 3) {
        llvm::Value* dst = rawArgs[0];
        llvm::Value* src = rawArgs[1];
        llvm::Value* sz = ul.coerceValue(builder, rawArgs[2], i64Ty, false);
        bool isVol = false;
        if (rawArgs.size() >= 4) {
            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(rawArgs[3])) isVol = !ci->isZero();
        }
        builder.CreateMemCpy(dst, llvm::MaybeAlign(1), src, llvm::MaybeAlign(1), sz, isVol);
        return nullptr;
    }

    // Lookup intrinsic ID (try exact name first, then strip explicit overload suffixes).
    llvm::Intrinsic::ID intrID = llvm::Intrinsic::lookupIntrinsicID(sym);
    if (intrID == llvm::Intrinsic::not_intrinsic) {
        std::string cand = sym;
        while (intrID == llvm::Intrinsic::not_intrinsic) {
            auto dot = cand.rfind('.');
            if (dot == std::string::npos || dot <= 4) break;
            cand.resize(dot);
            intrID = llvm::Intrinsic::lookupIntrinsicID(cand);
        }
    }
    if (intrID == llvm::Intrinsic::not_intrinsic) {
        if (errOut) *errOut = "unknown LLVM intrinsic: " + sym;
        return nullptr;
    }

    // Ensure target-specific intrinsics have their required LLVM subtarget feature
    // on the enclosing function even when compiling for generic CPU targets (e.g. Linux).
    if (auto* bb = builder.GetInsertBlock()) {
        if (auto* curFn = bb->getParent()) {
            const char* reqFeat = nullptr;
            if (sym.rfind("llvm.aarch64.crc32", 0) == 0) reqFeat = "+crc";
            else if (sym.rfind("llvm.aarch64.crypto.aes", 0) == 0) reqFeat = "+aes";
            else if (sym.rfind("llvm.aarch64.crypto.sha3", 0) == 0) reqFeat = "+sha3";
            else if (sym.rfind("llvm.aarch64.crypto.sha", 0) == 0) reqFeat = "+sha2";
            else if (sym.rfind("llvm.x86.sse42.", 0) == 0) reqFeat = "+sse4.2,+crc32";
            else if (sym.rfind("llvm.x86.avx2.", 0) == 0) reqFeat = "+avx2,+avx";
            else if (sym.rfind("llvm.x86.avx.", 0) == 0) reqFeat = "+avx";
            else if (sym.rfind("llvm.x86.aesni.", 0) == 0) reqFeat = "+aes,+sse2";
            else if (sym.rfind("llvm.x86.sha", 0) == 0) reqFeat = "+sha,+sse2";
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
        if (errOut) *errOut = "LLVM intrinsic signature mismatch for: " + sym;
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

void emit_ensure_py_init(FuncEmitCtx& fctx) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& builder = fctx.builder;
    auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
    auto* voidTy = llvm::Type::getVoidTy(sess->ctx);
    llvm::FunctionCallee isInitFn = mod.getOrInsertFunction(
        "Py_IsInitialized", llvm::FunctionType::get(i32Ty, {}, false));
    llvm::Value* initialized = builder.CreateCall(isInitFn, {});
    llvm::Value* needInit = builder.CreateICmpEQ(initialized, llvm::ConstantInt::get(i32Ty, 0));
    auto* initBB = llvm::BasicBlock::Create(sess->ctx, "py.ensure.init", fctx.llfn);
    auto* contBB = llvm::BasicBlock::Create(sess->ctx, "py.ensure.cont", fctx.llfn);
    llvm::MDBuilder mdb(sess->ctx);
    auto* br = builder.CreateCondBr(needInit, initBB, contBB);
    br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
    builder.SetInsertPoint(initBB);
    llvm::FunctionCallee initExFn = mod.getOrInsertFunction(
        "Py_InitializeEx", llvm::FunctionType::get(voidTy, {i32Ty}, false));
    builder.CreateCall(initExFn, {llvm::ConstantInt::get(i32Ty, 0)});
    builder.CreateBr(contBB);
    builder.SetInsertPoint(contBB);
    fctx.exitBBs[fctx.bi] = contBB;
}

static llvm::Value* boxPyArg(FuncEmitCtx& fctx, uint32_t aid, llvm::Value* av) {
    auto* sess = fctx.sess;
    auto& mod = fctx.mod;
    auto& ul = fctx.ul;
    const auto& wf = fctx.wf;
    auto& builder = fctx.builder;
    auto* ptrTy = fctx.ptrTy;
    if (!av) return llvm::ConstantPointerNull::get(ptrTy);
    uint32_t aTid = (aid < wf.values.size()) ? wf.values[aid].type : 0;
    uint8_t kind = (aTid < ul.types.size()) ? ul.types[aTid].kind : static_cast<uint8_t>(TypeInvalid);
    llvm::Type* avTy = av->getType();
    if (kind == TypePointer) {
        return ul.coerceValue(builder, av, ptrTy, false);
    }
    if (kind == TypeFloat32 || kind == TypeFloat64 || avTy->isFloatingPointTy()) {
        auto* f64Ty = llvm::Type::getDoubleTy(sess->ctx);
        llvm::Value* dv = (avTy == f64Ty) ? av : builder.CreateFPExt(av, f64Ty);
        auto* ft = llvm::FunctionType::get(ptrTy, {f64Ty}, false);
        return builder.CreateCall(mod.getOrInsertFunction("PyFloat_FromDouble", ft), {dv});
    }
    if (kind == TypeBool || avTy->isIntegerTy(1)) {
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        llvm::Value* bv = builder.CreateZExtOrTrunc(av, i32Ty);
        auto* ft = llvm::FunctionType::get(ptrTy, {i32Ty}, false);
        return builder.CreateCall(mod.getOrInsertFunction("PyBool_FromLong", ft), {bv});
    }
    if (kind == TypeString || (avTy->isStructTy() && avTy->getStructNumElements() == 2)) {
        llvm::Value* sptr = builder.CreateExtractValue(av, {0});
        llvm::Value* slen = ul.coerceValue(builder, builder.CreateExtractValue(av, {1}), ul.wordIntTy(), false);
        auto* ft = llvm::FunctionType::get(ptrTy, {ptrTy, ul.wordIntTy()}, false);
        return builder.CreateCall(mod.getOrInsertFunction("PyUnicode_FromStringAndSize", ft), {sptr, slen});
    }
    if (kind == TypeUint || kind == TypeUint8 || kind == TypeUint16 ||
        kind == TypeUint32 || kind == TypeUint64 || kind == TypeUintptr ||
        kind == TypeUnsafePtr) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* uv = ul.coerceValue(builder, av, i64Ty, true);
        auto* ft = llvm::FunctionType::get(ptrTy, {i64Ty}, false);
        return builder.CreateCall(mod.getOrInsertFunction("PyLong_FromUnsignedLongLong", ft), {uv});
    }
    if (avTy->isIntegerTy()) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* iv = ul.coerceValue(builder, av, i64Ty, false);
        auto* ft = llvm::FunctionType::get(ptrTy, {i64Ty}, false);
        return builder.CreateCall(mod.getOrInsertFunction("PyLong_FromLongLong", ft), {iv});
    }
    return ul.coerceValue(builder, av, ptrTy, false);
}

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
    } else if (wv.aux_int == kBuiltinCStr && n_intr_args >= 1) {
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* pv = sv->getType()->isStructTy() ? builder.CreateExtractValue(sv, {0}) : sv;
        llvals[vid] = ul.coerceValue(builder, pv, lty, false);
    } else if (wv.aux_int == kBuiltinAlloca && n_intr_args >= 1) {
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        llvm::Value* sz = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], llvm::Type::getInt64Ty(sess->ctx), true);
        llvm::Value* mem = builder.CreateAlloca(i8Ty, sz, "llgo.alloca");
        llvals[vid] = ul.coerceValue(builder, mem, lty, false);
    } else if (wv.aux_int == kBuiltinAllocaCStr && n_intr_args >= 1) {
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* sptr = builder.CreateExtractValue(sv, {0});
        llvm::Value* slen = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, true);
        llvm::Value* buf = builder.CreateAlloca(i8Ty, builder.CreateAdd(slen, llvm::ConstantInt::get(i64Ty, 1)), "llgo.allocacstr");
        builder.CreateMemCpy(buf, llvm::MaybeAlign(1), sptr, llvm::MaybeAlign(1), slen);
        llvm::Value* nulPtr = builder.CreateInBoundsGEP(i8Ty, buf, slen);
        builder.CreateStore(llvm::ConstantInt::get(i8Ty, 0), nulPtr);
        llvals[vid] = ul.coerceValue(builder, buf, lty, false);
    } else if (wv.aux_int == kBuiltinAllocaCStrs && n_intr_args >= 1) {
        // Stack-allocate char** array of len(slice)+1 NUL-terminated C strings.
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* slv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* dataPtr = builder.CreateExtractValue(slv, {0});
        llvm::Value* count = ul.coerceValue(builder, builder.CreateExtractValue(slv, {1}), i64Ty, true);
        llvm::Value* arr = builder.CreateAlloca(ptrTy, builder.CreateAdd(count, llvm::ConstantInt::get(i64Ty, 1)), "llgo.allocacstrs");
        auto* strTy = llvm::StructType::get(sess->ctx, {ptrTy, llvm::IntegerType::get(sess->ctx, ul.word_size * 8)});
        auto* curFn = builder.GetInsertBlock()->getParent();
        auto* loopCond = llvm::BasicBlock::Create(sess->ctx, "cstrs.cond", curFn);
        auto* loopBody = llvm::BasicBlock::Create(sess->ctx, "cstrs.body", curFn);
        auto* loopEnd = llvm::BasicBlock::Create(sess->ctx, "cstrs.end", curFn);
        llvm::BasicBlock* preBB = builder.GetInsertBlock();
        builder.CreateBr(loopCond);
        builder.SetInsertPoint(loopCond);
        auto* idxPhi = builder.CreatePHI(i64Ty, 2);
        idxPhi->addIncoming(llvm::ConstantInt::get(i64Ty, 0), preBB);
        builder.CreateCondBr(builder.CreateICmpSLT(idxPhi, count), loopBody, loopEnd);
        builder.SetInsertPoint(loopBody);
        llvm::Value* elemPtr = builder.CreateInBoundsGEP(strTy, dataPtr, idxPhi);
        llvm::Value* elemStr = builder.CreateLoad(strTy, elemPtr);
        llvm::Value* ep = builder.CreateExtractValue(elemStr, {0});
        llvm::Value* el = ul.coerceValue(builder, builder.CreateExtractValue(elemStr, {1}), i64Ty, true);
        llvm::Value* cbuf = builder.CreateAlloca(i8Ty, builder.CreateAdd(el, llvm::ConstantInt::get(i64Ty, 1)));
        builder.CreateMemCpy(cbuf, llvm::MaybeAlign(1), ep, llvm::MaybeAlign(1), el);
        builder.CreateStore(llvm::ConstantInt::get(i8Ty, 0), builder.CreateInBoundsGEP(i8Ty, cbuf, el));
        builder.CreateStore(cbuf, builder.CreateInBoundsGEP(ptrTy, arr, idxPhi));
        llvm::Value* nextIdx = builder.CreateAdd(idxPhi, llvm::ConstantInt::get(i64Ty, 1));
        idxPhi->addIncoming(nextIdx, loopBody);
        builder.CreateBr(loopCond);
        builder.SetInsertPoint(loopEnd);
        builder.CreateStore(llvm::ConstantPointerNull::get(ptrTy), builder.CreateInBoundsGEP(ptrTy, arr, count));
        exitBBs[bi] = loopEnd;
        llvals[vid] = ul.coerceValue(builder, arr, lty, false);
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
    } else if (wv.aux_int == kBuiltinKeepAlive && n_intr_args >= 1) {
        llvm::Value* v = llvals[fctx.arg_of(wv, 0)];
        if (v && (v->getType()->isPointerTy() || v->getType()->isIntegerTy())) {
            auto* iaFT = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {v->getType()}, false);
            auto* ia = llvm::InlineAsm::get(iaFT, "", "r,~{memory}", true);
            builder.CreateCall(iaFT, ia, {v});
        }
    } else if (wv.aux_int == kBuiltinNoEscape && n_intr_args >= 1) {
        llvm::Value* v = llvals[fctx.arg_of(wv, 0)];
        llvals[vid] = ul.coerceValue(builder, v, lty, ul.isUnsignedType(wv.type));
    } else if (wv.aux_int == kBuiltinUnreachable) {
        builder.CreateUnreachable();
    } else if (wv.aux_int == kBuiltinAsm && n_intr_args >= 1) {
        // Inline assembly:
        // - 1 arg: asm(template) -> empty constraints, void return
        // - >=2 args where arg1 is OpConstString: asm(template, constraints, input0, ...)
        // - legacy direct operands: asm(template, arg1, ...)
        std::string asmText;
        uint32_t a0 = fctx.arg_of(wv, 0);
        if (a0 < wf.values.size() && wf.values[a0].op == OpConstString) {
            asmText = wf.values[a0].aux_sym;
        }
        bool hasExplicitConstraints = false;
        std::string explicitConstraints;
        if (n_intr_args >= 2) {
            uint32_t a1 = fctx.arg_of(wv, 1);
            if (a1 < wf.values.size() && wf.values[a1].op == OpConstString) {
                hasExplicitConstraints = true;
                explicitConstraints = wf.values[a1].aux_sym;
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
    } else if (wv.aux_int == kBuiltinPyStr && n_intr_args >= 1) {
        emit_ensure_py_init(fctx);
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* sptr = (sv && sv->getType()->isStructTy()) ? builder.CreateExtractValue(sv, {0}) : sv;
        llvm::Value* slen = (sv && sv->getType()->isStructTy())
            ? ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), ul.wordIntTy(), false)
            : llvm::ConstantInt::get(ul.wordIntTy(), 0);
        auto* pyFT = llvm::FunctionType::get(ptrTy, {ptrTy, ul.wordIntTy()}, false);
        llvm::FunctionCallee pyFn = mod.getOrInsertFunction("PyUnicode_FromStringAndSize", pyFT);
        llvm::Value* r = builder.CreateCall(pyFn, {sptr, slen});
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, r, lty, false);
    } else if ((wv.aux_int == kBuiltinPyList || wv.aux_int == kBuiltinPyTuple)) {
        emit_ensure_py_init(fctx);
        const bool isList = (wv.aux_int == kBuiltinPyList);
        llvm::Value* nVal = llvm::ConstantInt::get(ul.wordIntTy(), n_intr_args);
        auto* newFT = llvm::FunctionType::get(ptrTy, {ul.wordIntTy()}, false);
        llvm::FunctionCallee newFn = mod.getOrInsertFunction(isList ? "PyList_New" : "PyTuple_New", newFT);
        llvm::Value* obj = builder.CreateCall(newFn, {nVal});
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* setFT = llvm::FunctionType::get(i32Ty, {ptrTy, ul.wordIntTy(), ptrTy}, false);
        llvm::FunctionCallee setFn = mod.getOrInsertFunction(isList ? "PyList_SetItem" : "PyTuple_SetItem", setFT);
        for (uint16_t ai = 0; ai < n_intr_args; ai++) {
            uint32_t aid = fctx.arg_of(wv, ai);
            llvm::Value* boxed = boxPyArg(fctx, aid, llvals[aid]);
            builder.CreateCall(setFn, {obj, llvm::ConstantInt::get(ul.wordIntTy(), ai), boxed});
        }
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, obj, lty, false);
    } else if (wv.aux_int == kBuiltinAdvance && n_intr_args >= 2) {
        uint32_t a0 = fctx.arg_of(wv, 0);
        uint32_t a1 = fctx.arg_of(wv, 1);
        llvm::Value* pv = ul.coerceValue(builder, llvals[a0], ptrTy, false);
        bool offUnsigned = (a1 < wf.values.size()) && ul.isUnsignedType(wf.values[a1].type);
        llvm::Value* off = ul.coerceValue(builder, llvals[a1], llvm::Type::getInt64Ty(sess->ctx), offUnsigned);
        llvm::Type* elemTy = llvm::Type::getInt8Ty(sess->ctx);
        uint32_t a0Tid = (a0 < wf.values.size()) ? wf.values[a0].type : 0;
        if (a0Tid < ul.types.size() && ul.types[a0Tid].kind == TypePointer) {
            llvm::Type* et = ul.toLLVMType(ul.types[a0Tid].elem);
            if (et && !et->isVoidTy() && et->isSized()) elemTy = et;
        }
        llvm::Value* gep = builder.CreateGEP(elemTy, pv, off, "llgo.advance");
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, gep, lty, false);
    } else if (wv.aux_int == kBuiltinIndex && n_intr_args >= 2) {
        uint32_t a0 = fctx.arg_of(wv, 0);
        uint32_t a1 = fctx.arg_of(wv, 1);
        llvm::Value* pv = ul.coerceValue(builder, llvals[a0], ptrTy, false);
        bool idxUnsigned = (a1 < wf.values.size()) && ul.isUnsignedType(wf.values[a1].type);
        llvm::Value* idx = ul.coerceValue(builder, llvals[a1], llvm::Type::getInt64Ty(sess->ctx), idxUnsigned);
        llvm::Type* elemTy = (lty && !lty->isVoidTy()) ? lty : llvm::Type::getInt8Ty(sess->ctx);
        uint32_t a0Tid = (a0 < wf.values.size()) ? wf.values[a0].type : 0;
        if (a0Tid < ul.types.size() && ul.types[a0Tid].kind == TypePointer) {
            llvm::Type* et = ul.toLLVMType(ul.types[a0Tid].elem);
            if (et && !et->isVoidTy() && et->isSized()) elemTy = et;
        }
        llvm::Value* gep = builder.CreateGEP(elemTy, pv, idx, "llgo.index.ptr");
        llvm::Value* lv = builder.CreateLoad(elemTy, gep, "llgo.index");
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, lv, lty, ul.isUnsignedType(wv.type));
    } else if (wv.aux_int == kBuiltinAllocCStr && n_intr_args >= 1) {
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* sptr = builder.CreateExtractValue(sv, {0});
        llvm::Value* slen = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
        llvm::Value* buf = builder.CreateCall(
            ul.getOrDeclareRuntime("__llgo2_alloc"),
            {builder.CreateAdd(slen, llvm::ConstantInt::get(i64Ty, 1))},
            "llgo.alloccstr");
        builder.CreateMemCpy(buf, llvm::MaybeAlign(1), sptr, llvm::MaybeAlign(1), slen);
        builder.CreateStore(llvm::ConstantInt::get(i8Ty, 0), builder.CreateInBoundsGEP(i8Ty, buf, slen));
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, buf, lty, false);
    } else if (wv.aux_int == kBuiltinString && n_intr_args >= 1) {
        llvm::Value* cstr = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Type* strTy = (lty && lty->isStructTy()) ? lty : ul.stringStructTy();
        llvm::Value* slen = nullptr;
        if (n_intr_args >= 2) {
            slen = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ul.wordIntTy(), false);
        } else {
            auto* sizeTTy = llvm::IntegerType::get(sess->ctx, ul.ptr_size * 8);
            auto* strlenFT = llvm::FunctionType::get(sizeTTy, {ptrTy}, false);
            llvm::FunctionCallee strlenFn = mod.getOrInsertFunction("strlen", strlenFT);
            auto* isNull = builder.CreateICmpEQ(cstr, llvm::ConstantPointerNull::get(ptrTy));
            auto* nullBB = llvm::BasicBlock::Create(sess->ctx, "llgo.str.null", llfn);
            auto* lenBB = llvm::BasicBlock::Create(sess->ctx, "llgo.str.len", llfn);
            auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "llgo.str.done", llfn);
            builder.CreateCondBr(isNull, nullBB, lenBB);
            builder.SetInsertPoint(nullBB);
            builder.CreateBr(doneBB);
            builder.SetInsertPoint(lenBB);
            llvm::Value* rawLen = ul.coerceValue(builder, builder.CreateCall(strlenFn, {cstr}), ul.wordIntTy(), false);
            builder.CreateBr(doneBB);
            builder.SetInsertPoint(doneBB);
            auto* phi = builder.CreatePHI(ul.wordIntTy(), 2, "llgo.strlen");
            phi->addIncoming(llvm::ConstantInt::get(ul.wordIntTy(), 0), nullBB);
            phi->addIncoming(rawLen, lenBB);
            slen = phi;
            exitBBs[bi] = doneBB;
        }
        llvm::Value* out = llvm::UndefValue::get(strTy);
        out = builder.CreateInsertValue(out, cstr, {0});
        out = builder.CreateInsertValue(out, slen, {1});
        llvals[vid] = out;
    } else if (wv.aux_int == kBuiltinStringData && n_intr_args >= 1) {
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* pv = (sv && sv->getType()->isStructTy()) ? builder.CreateExtractValue(sv, {0}) : sv;
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, pv, lty, false);
    } else if (wv.aux_int == kBuiltinSkip) {
        // Intentional no-op.
    } else if (wv.aux_int == kBuiltinAllocaNew) {
        llvm::Type* elemTy = llvm::Type::getInt8Ty(sess->ctx);
        if (wv.type < ul.types.size() && ul.types[wv.type].kind == TypePointer) {
            llvm::Type* et = ul.toLLVMType(ul.types[wv.type].elem);
            if (et && !et->isVoidTy() && et->isSized()) elemTy = et;
        }
        auto* mem = builder.CreateAlloca(elemTy, nullptr, "llgo.allocanew");
        uint64_t szBytes = mod.getDataLayout().getTypeAllocSize(elemTy);
        if (szBytes > 0) {
            builder.CreateMemSet(
                mem, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), szBytes),
                llvm::MaybeAlign(1));
        }
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, mem, lty, false);
    } else if (wv.aux_int == kBuiltinStackSave) {
        llvm::Function* ssFn = llvm::Intrinsic::getOrInsertDeclaration(&mod, llvm::Intrinsic::stacksave, {ptrTy});
        llvm::Value* sp = builder.CreateCall(ssFn);
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, sp, lty, false);
    } else if (wv.aux_int == kBuiltinDeferData) {
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, llvm::ConstantPointerNull::get(ptrTy), lty, false);
    } else if (wv.aux_int == kBuiltinSigjmpbuf) {
        auto* bufTy = llvm::ArrayType::get(llvm::Type::getInt64Ty(sess->ctx), 64);
        auto* ai = builder.CreateAlloca(bufTy, nullptr, "llgo.sigjmpbuf");
        ai->setAlignment(llvm::Align(16));
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, ai, lty, false);
    } else if (wv.aux_int == kBuiltinSigsetjmp && n_intr_args >= 2) {
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        llvm::Value* jb = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Value* mask = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i32Ty, false);
        llvm::Triple triple(mod.getTargetTriple());
        llvm::CallInst* ci = nullptr;
        if (triple.isOSWindows() && triple.isAArch64()) {
            auto* ft = llvm::FunctionType::get(i32Ty, {ptrTy}, false);
            llvm::FunctionCallee fc = mod.getOrInsertFunction("__llgo2_setjmp", ft);
            if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            ci = builder.CreateCall(fc, {jb});
        } else if (triple.isOSWindows()) {
            auto* ft = llvm::FunctionType::get(i32Ty, {ptrTy}, false);
            llvm::FunctionCallee fc = mod.getOrInsertFunction("setjmp", ft);
            if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            ci = builder.CreateCall(fc, {jb});
        } else {
            auto* ft = llvm::FunctionType::get(i32Ty, {ptrTy, i32Ty}, false);
            llvm::FunctionCallee fc = mod.getOrInsertFunction("sigsetjmp", ft);
            if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            ci = builder.CreateCall(fc, {jb, mask});
        }
        ci->addFnAttr(llvm::Attribute::ReturnsTwice);
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, ci, lty, false);
    } else if (wv.aux_int == kBuiltinSetjmp && n_intr_args >= 1) {
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        llvm::Value* jb = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Triple triple(mod.getTargetTriple());
        llvm::CallInst* ci = nullptr;
        if (triple.isOSWindows() && triple.isAArch64()) {
            auto* ft = llvm::FunctionType::get(i32Ty, {ptrTy}, false);
            llvm::FunctionCallee fc = mod.getOrInsertFunction("__llgo2_setjmp", ft);
            if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            ci = builder.CreateCall(fc, {jb});
        } else if (triple.isOSWindows()) {
            auto* faFn = llvm::Intrinsic::getOrInsertDeclaration(&mod, llvm::Intrinsic::frameaddress, {ptrTy});
            llvm::Value* fp = builder.CreateCall(faFn, {builder.getInt32(0)});
            auto* ft = llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy}, false);
            llvm::FunctionCallee fc = mod.getOrInsertFunction("_setjmp", ft);
            if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            ci = builder.CreateCall(fc, {jb, fp});
        } else {
            auto* ft = llvm::FunctionType::get(i32Ty, {ptrTy}, false);
            llvm::FunctionCallee fc = mod.getOrInsertFunction("_setjmp", ft);
            if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            ci = builder.CreateCall(fc, {jb});
        }
        ci->addFnAttr(llvm::Attribute::ReturnsTwice);
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, ci, lty, false);
    } else if ((wv.aux_int == kBuiltinSiglongjmp || wv.aux_int == kBuiltinLongjmp) && n_intr_args >= 2) {
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* voidTy = llvm::Type::getVoidTy(sess->ctx);
        llvm::Value* jb = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Value* rv = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i32Ty, false);
        llvm::Triple triple(mod.getTargetTriple());
        const char* fnName = (triple.isOSWindows() && triple.isAArch64())
            ? "__llgo2_longjmp"
            : ((wv.aux_int == kBuiltinSiglongjmp && !triple.isOSWindows())
                ? "siglongjmp"
                : (triple.isOSWindows() ? "longjmp" : "_longjmp"));
        auto* ft = llvm::FunctionType::get(voidTy, {ptrTy, i32Ty}, false);
        llvm::FunctionCallee fc = mod.getOrInsertFunction(fnName, ft);
        if (auto* fn = llvm::dyn_cast<llvm::Function>(fc.getCallee())) fn->addFnAttr(llvm::Attribute::NoReturn);
        auto* ci = builder.CreateCall(fc, {jb, rv});
        ci->addFnAttr(llvm::Attribute::NoReturn);
    } else if (wv.aux_int == kBuiltinAtomicLoad && n_intr_args >= 1) {
        const bool singleThreaded = (ul.is_wasm || ul.is_embedded || ul.word_size < 8);
        llvm::Value* addr = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Type* valTy = (lty && !lty->isVoidTy()) ? lty : ul.wordIntTy();
        uint64_t align = std::max<uint64_t>(1, mod.getDataLayout().getTypeAllocSize(valTy));
        uint64_t effAlign = singleThreaded ? std::min<uint64_t>(align, ul.ptr_size) : align;
        auto* ld = builder.CreateLoad(valTy, addr);
        ld->setAlignment(llvm::Align(effAlign));
        if (!singleThreaded) ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, ld, lty, ul.isUnsignedType(wv.type));
    } else if (wv.aux_int == kBuiltinAtomicStore && n_intr_args >= 2) {
        const bool singleThreaded = (ul.is_wasm || ul.is_embedded || ul.word_size < 8);
        llvm::Value* addr = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Value* val = llvals[fctx.arg_of(wv, 1)];
        llvm::Type* valTy = val ? val->getType() : ul.wordIntTy();
        uint64_t align = std::max<uint64_t>(1, mod.getDataLayout().getTypeAllocSize(valTy));
        uint64_t effAlign = singleThreaded ? std::min<uint64_t>(align, ul.ptr_size) : align;
        auto* st = builder.CreateStore(val, addr);
        st->setAlignment(llvm::Align(effAlign));
        if (!singleThreaded) st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
    } else if (wv.aux_int >= kBuiltinAtomicAdd && wv.aux_int <= kBuiltinAtomicXchg && n_intr_args >= 2) {
        const bool singleThreaded = (ul.is_wasm || ul.is_embedded || ul.word_size < 8);
        llvm::Value* addr = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Value* rawArg = llvals[fctx.arg_of(wv, 1)];
        bool isPtr = (rawArg && rawArg->getType()->isPointerTy()) || (lty && lty->isPointerTy());
        llvm::Type* rmwTy = isPtr ? ul.wordIntTy()
            : ((rawArg && rawArg->getType()->isIntegerTy()) ? rawArg->getType()
                : ((lty && lty->isIntegerTy()) ? lty : ul.wordIntTy()));
        llvm::Value* rhs = ul.coerceValue(builder, rawArg, rmwTy, false);
        uint64_t align = std::max<uint64_t>(1, mod.getDataLayout().getTypeAllocSize(rmwTy));
        uint64_t effAlign = singleThreaded ? std::min<uint64_t>(align, ul.ptr_size) : align;
        llvm::AtomicRMWInst::BinOp rmwOp = llvm::AtomicRMWInst::Add;
        switch (wv.aux_int) {
            case kBuiltinAtomicAdd:  rmwOp = llvm::AtomicRMWInst::Add; break;
            case kBuiltinAtomicSub:  rmwOp = llvm::AtomicRMWInst::Sub; break;
            case kBuiltinAtomicAnd:  rmwOp = llvm::AtomicRMWInst::And; break;
            case kBuiltinAtomicNand: rmwOp = llvm::AtomicRMWInst::Nand; break;
            case kBuiltinAtomicOr:   rmwOp = llvm::AtomicRMWInst::Or; break;
            case kBuiltinAtomicXor:  rmwOp = llvm::AtomicRMWInst::Xor; break;
            case kBuiltinAtomicMax:  rmwOp = llvm::AtomicRMWInst::Max; break;
            case kBuiltinAtomicMin:  rmwOp = llvm::AtomicRMWInst::Min; break;
            case kBuiltinAtomicUMax: rmwOp = llvm::AtomicRMWInst::UMax; break;
            case kBuiltinAtomicUMin: rmwOp = llvm::AtomicRMWInst::UMin; break;
            case kBuiltinAtomicXchg: rmwOp = llvm::AtomicRMWInst::Xchg; break;
            default: break;
        }
        llvm::Value* oldVal = nullptr;
        if (singleThreaded) {
            auto* cur = builder.CreateLoad(rmwTy, addr);
            cur->setAlignment(llvm::Align(effAlign));
            oldVal = cur;
            llvm::Value* nv = rhs;
            switch (rmwOp) {
                case llvm::AtomicRMWInst::Add:  nv = builder.CreateAdd(cur, rhs); break;
                case llvm::AtomicRMWInst::Sub:  nv = builder.CreateSub(cur, rhs); break;
                case llvm::AtomicRMWInst::And:  nv = builder.CreateAnd(cur, rhs); break;
                case llvm::AtomicRMWInst::Nand: nv = builder.CreateNot(builder.CreateAnd(cur, rhs)); break;
                case llvm::AtomicRMWInst::Or:   nv = builder.CreateOr(cur, rhs); break;
                case llvm::AtomicRMWInst::Xor:  nv = builder.CreateXor(cur, rhs); break;
                case llvm::AtomicRMWInst::Max:  nv = builder.CreateSelect(builder.CreateICmpSGT(cur, rhs), cur, rhs); break;
                case llvm::AtomicRMWInst::Min:  nv = builder.CreateSelect(builder.CreateICmpSLT(cur, rhs), cur, rhs); break;
                case llvm::AtomicRMWInst::UMax: nv = builder.CreateSelect(builder.CreateICmpUGT(cur, rhs), cur, rhs); break;
                case llvm::AtomicRMWInst::UMin: nv = builder.CreateSelect(builder.CreateICmpULT(cur, rhs), cur, rhs); break;
                case llvm::AtomicRMWInst::Xchg: nv = rhs; break;
                default: break;
            }
            auto* st = builder.CreateStore(nv, addr);
            st->setAlignment(llvm::Align(effAlign));
        } else {
            oldVal = builder.CreateAtomicRMW(
                rmwOp, addr, rhs, llvm::MaybeAlign(align),
                llvm::AtomicOrdering::SequentiallyConsistent);
        }
        if (lty && !lty->isVoidTy()) llvals[vid] = ul.coerceValue(builder, oldVal, lty, ul.isUnsignedType(wv.type));
    } else if (wv.aux_int == kBuiltinAtomicCmpXchg && n_intr_args >= 3) {
        const bool singleThreaded = (ul.is_wasm || ul.is_embedded || ul.word_size < 8);
        llvm::Value* addr = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], ptrTy, false);
        llvm::Value* rawOld = llvals[fctx.arg_of(wv, 1)];
        llvm::Value* rawNew = llvals[fctx.arg_of(wv, 2)];
        llvm::Type* elem0Ty = (lty && lty->isStructTy() && lty->getStructNumElements() >= 2)
            ? lty->getStructElementType(0) : nullptr;
        bool isPtr = (rawOld && rawOld->getType()->isPointerTy()) || (elem0Ty && elem0Ty->isPointerTy());
        llvm::Type* cmpTy = isPtr ? ul.wordIntTy()
            : ((elem0Ty && elem0Ty->isIntegerTy()) ? elem0Ty
                : ((rawOld && rawOld->getType()->isIntegerTy()) ? rawOld->getType() : ul.wordIntTy()));
        llvm::Value* oldV = ul.coerceValue(builder, rawOld, cmpTy, false);
        llvm::Value* newV = ul.coerceValue(builder, rawNew, cmpTy, false);
        uint64_t align = std::max<uint64_t>(1, mod.getDataLayout().getTypeAllocSize(cmpTy));
        uint64_t effAlign = singleThreaded ? std::min<uint64_t>(align, ul.ptr_size) : align;
        llvm::Value* oldOut = nullptr;
        llvm::Value* okOut = nullptr;
        if (singleThreaded) {
            auto* cur = builder.CreateLoad(cmpTy, addr);
            cur->setAlignment(llvm::Align(effAlign));
            llvm::Value* eq = builder.CreateICmpEQ(cur, oldV);
            llvm::Value* nextV = builder.CreateSelect(eq, newV, cur);
            auto* st = builder.CreateStore(nextV, addr);
            st->setAlignment(llvm::Align(effAlign));
            oldOut = cur;
            okOut = eq;
        } else {
            auto* cx = builder.CreateAtomicCmpXchg(
                addr, oldV, newV, llvm::MaybeAlign(align),
                llvm::AtomicOrdering::SequentiallyConsistent,
                llvm::AtomicOrdering::SequentiallyConsistent);
            oldOut = builder.CreateExtractValue(cx, {0});
            okOut = builder.CreateExtractValue(cx, {1});
        }
        if (lty && lty->isStructTy() && lty->getStructNumElements() >= 2) {
            llvm::Value* res = llvm::UndefValue::get(lty);
            res = builder.CreateInsertValue(res, ul.coerceValue(builder, oldOut, lty->getStructElementType(0), false), {0});
            res = builder.CreateInsertValue(res, ul.coerceValue(builder, okOut, lty->getStructElementType(1), true), {1});
            llvals[vid] = res;
        }
    }
    return true;
}

static bool needs_auto_py_init(const std::string& sym) {
    if (sym.rfind("Py", 0) != 0 && sym.rfind("_Py", 0) != 0) return false;
    if (sym == "Py_Initialize" || sym == "Py_InitializeEx" || sym == "Py_IsInitialized" ||
        sym == "Py_Finalize" || sym == "Py_FinalizeEx") return false;
    if (sym.rfind("Py_Set", 0) == 0 || sym.rfind("PyConfig_", 0) == 0 ||
        sym.rfind("PyPreConfig_", 0) == 0 || sym.rfind("PyStatus_", 0) == 0) return false;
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

    // Fast inline load of @__llgo2_wb_enabled for runtime typedmemmove/typedmemclr on llvm.memmove/memset.
    if (wv.aux_sym == "runtime.llgo2WBEnabled") {
        auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
        if (ul.is_wasm || ul.is_embedded) {
            llvals[vid] = llvm::ConstantInt::get(i1Ty, 0);
            return true;
        }
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* ld = builder.CreateLoad(i32Ty, ul.getOrDeclareWBEnabled());
        ld->setAlignment(llvm::Align(4));
        ld->setAtomic(llvm::AtomicOrdering::Monotonic);
        llvals[vid] = builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
        return true;
    }

    // Lower cross-package `//go:linkname ... llvm.*` calls via dynamic LLVM 22 intrinsic resolver.
    uint16_t n_call_args_pre = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
    if (wv.aux_sym.rfind("llvm.", 0) == 0) {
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
    if (tryEmitGoAtomicIntrinsic(fctx, vid, wv, lty, n_call_args_pre)) {
        return true;
    }
    // Inline sync.runtime_procPin / runtime_procUnpin fast paths directly from
    // tls->cur_m (ABI offsets verified by _Static_assert in runtime/c/rt_core.h)
    // so sync.Pool.Get/Put execute zero-call, zero-TLS-lookup P pinning.
    if (!ul.is_wasm && !ul.is_embedded && ul.ptr_size == 8 && n_call_args_pre == 0 &&
        (wv.aux_sym == "sync.runtime_procPin" || wv.aux_sym == "sync/atomic.runtime_procPin")) {
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* wordTy = ul.wordIntTy();
        auto* llfn = fctx.llfn;
        llvm::MDBuilder mdb(sess->ctx);
        auto* likelyW = mdb.createBranchWeights(2000, 1);
        llvm::Value* tlsP = fctx.getTlsPtr();
        llvm::Value* mPtr = builder.CreateLoad(
            ptrTy, builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 24), "pin.m");
        auto* checkDepthBB = llvm::BasicBlock::Create(sess->ctx, "pin.chk", llfn);
        auto* fastZeroBB = llvm::BasicBlock::Create(sess->ctx, "pin.z", llfn);
        auto* fastPinBB = llvm::BasicBlock::Create(sess->ctx, "pin.fast", llfn);
        auto* repinOrSlowBB = llvm::BasicBlock::Create(sess->ctx, "pin.nz", llfn);
        auto* repinBB = llvm::BasicBlock::Create(sess->ctx, "pin.re", llfn);
        auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "pin.slow", llfn);
        auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "pin.done", llfn);

        auto* brM = builder.CreateCondBr(
            builder.CreateICmpNE(mPtr, llvm::ConstantPointerNull::get(ptrTy)),
            checkDepthBB, slowBB);
        brM->setMetadata(llvm::LLVMContext::MD_prof, likelyW);

        builder.SetInsertPoint(checkDepthBB);
        llvm::Value* depthP = builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 32);
        llvm::Value* d = builder.CreateLoad(i32Ty, depthP, "pin.d");
        auto* brZ = builder.CreateCondBr(
            builder.CreateICmpEQ(d, llvm::ConstantInt::get(i32Ty, 0)),
            fastZeroBB, repinOrSlowBB);
        brZ->setMetadata(llvm::LLVMContext::MD_prof, likelyW);

        builder.SetInsertPoint(fastZeroBB);
        auto* curPLd = builder.CreateLoad(
            ptrTy, builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 24), "pin.p");
        curPLd->setAlignment(llvm::Align(8));
        curPLd->setAtomic(llvm::AtomicOrdering::Monotonic);
        auto* brP = builder.CreateCondBr(
            builder.CreateICmpNE(curPLd, llvm::ConstantPointerNull::get(ptrTy)),
            fastPinBB, slowBB);
        brP->setMetadata(llvm::LLVMContext::MD_prof, likelyW);

        builder.SetInsertPoint(fastPinBB);
        llvm::Value* pid32 = builder.CreateLoad(i32Ty, curPLd, "pin.pid");
        builder.CreateStore(llvm::ConstantInt::get(i32Ty, 1), depthP);
        builder.CreateStore(pid32, builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 36));
        builder.CreateStore(llvm::ConstantInt::get(i8Ty, 0), builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 40));
        llvm::Value* pidFast = builder.CreateSExt(pid32, wordTy);
        builder.CreateBr(doneBB);

        builder.SetInsertPoint(repinOrSlowBB);
        auto* brPos = builder.CreateCondBr(
            builder.CreateICmpSGT(d, llvm::ConstantInt::get(i32Ty, 0)),
            repinBB, slowBB);
        brPos->setMetadata(llvm::LLVMContext::MD_prof, likelyW);

        builder.SetInsertPoint(repinBB);
        llvm::Value* pidRepin32 = builder.CreateLoad(
            i32Ty, builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 36));
        builder.CreateStore(builder.CreateAdd(d, llvm::ConstantInt::get(i32Ty, 1)), depthP);
        llvm::Value* pidRepin = builder.CreateSExt(pidRepin32, wordTy);
        builder.CreateBr(doneBB);

        builder.SetInsertPoint(slowBB);
        auto* slowCI = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_proc_pin"), {});
        llvm::Value* slowVal = ul.coerceValue(builder, slowCI, wordTy, true);
        builder.CreateBr(doneBB);

        builder.SetInsertPoint(doneBB);
        fctx.exitBBs[fctx.bi] = doneBB;
        auto* phi = builder.CreatePHI(wordTy, 3, "pin.res");
        phi->addIncoming(pidFast, fastPinBB);
        phi->addIncoming(pidRepin, repinBB);
        phi->addIncoming(slowVal, slowBB);
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, phi, lty, !ul.isUnsignedType(wv.type));
        }
        return true;
    }
    if (!ul.is_wasm && !ul.is_embedded && ul.ptr_size == 8 && n_call_args_pre == 0 &&
        (wv.aux_sym == "sync.runtime_procUnpin" || wv.aux_sym == "sync/atomic.runtime_procUnpin")) {
        auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* llfn = fctx.llfn;
        llvm::MDBuilder mdb(sess->ctx);
        auto* likelyW = mdb.createBranchWeights(2000, 1);
        llvm::Value* tlsP = fctx.getTlsPtr();
        llvm::Value* mPtr = builder.CreateLoad(
            ptrTy, builder.CreateConstInBoundsGEP1_64(i8Ty, tlsP, 24), "unpin.m");
        auto* chkBB = llvm::BasicBlock::Create(sess->ctx, "unpin.chk", llfn);
        auto* fastBB = llvm::BasicBlock::Create(sess->ctx, "unpin.fast", llfn);
        auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "unpin.slow", llfn);
        auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "unpin.done", llfn);

        auto* brM = builder.CreateCondBr(
            builder.CreateICmpNE(mPtr, llvm::ConstantPointerNull::get(ptrTy)),
            chkBB, doneBB);
        brM->setMetadata(llvm::LLVMContext::MD_prof, likelyW);

        builder.SetInsertPoint(chkBB);
        llvm::Value* depthP = builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 32);
        llvm::Value* d = builder.CreateLoad(i32Ty, depthP, "unpin.d");
        llvm::Value* lck = builder.CreateLoad(
            i8Ty, builder.CreateConstInBoundsGEP1_64(i8Ty, mPtr, 40), "unpin.l");
        llvm::Value* fastOK = builder.CreateAnd(
            builder.CreateICmpSGT(d, llvm::ConstantInt::get(i32Ty, 0)),
            builder.CreateICmpEQ(lck, llvm::ConstantInt::get(i8Ty, 0)));
        auto* brFast = builder.CreateCondBr(fastOK, fastBB, slowBB);
        brFast->setMetadata(llvm::LLVMContext::MD_prof, likelyW);

        builder.SetInsertPoint(fastBB);
        builder.CreateStore(builder.CreateSub(d, llvm::ConstantInt::get(i32Ty, 1)), depthP);
        builder.CreateBr(doneBB);

        builder.SetInsertPoint(slowBB);
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_proc_unpin"), {});
        builder.CreateBr(doneBB);

        builder.SetInsertPoint(doneBB);
        fctx.exitBBs[fctx.bi] = doneBB;
        return true;
    }
    // Lower runtime memory/atomic helpers directly to native LLVM IR instructions.
    if (wv.aux_sym == "__llgo2_memclr" && n_call_args_pre == 2) {
        llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* val = llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0);
        llvm::Value* sz = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], llvm::Type::getInt64Ty(sess->ctx), false);
        if (dst && sz) {
            builder.CreateMemSet(dst, val, sz, llvm::MaybeAlign(1), false);
        }
        return true;
    }
    if (wv.aux_sym == "__llgo2_memmove" && n_call_args_pre >= 3) {
        llvm::Value* dst = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* src = llvals[fctx.arg_of(wv, 1)];
        llvm::Value* sz = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], llvm::Type::getInt64Ty(sess->ctx), false);
        if (dst && src && sz) {
            builder.CreateMemMove(dst, llvm::MaybeAlign(1), src, llvm::MaybeAlign(1), sz);
        }
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_cas_ptr" && n_call_args_pre == 3) {
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* oldV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ptrTy, false);
        llvm::Value* newV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], ptrTy, false);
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
        auto* st = builder.CreateStore(valV, addr);
        st->setAlignment(llvm::Align(ul.ptr_size));
        st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_swap_ptr" && n_call_args_pre == 2) {
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* newV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], ptrTy, false);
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
        auto* old = builder.CreateAtomicRMW(
            llvm::AtomicRMWInst::Add, addr, delta, llvm::MaybeAlign(8),
            llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = ul.coerceValue(builder, builder.CreateAdd(old, delta), lty, false);
        return true;
    }
    if (wv.aux_sym == "__llgo2_atomic_load64" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        auto* ld = builder.CreateLoad(i64Ty, addr);
        ld->setAlignment(llvm::Align(8));
        ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = ul.coerceValue(builder, ld, lty, false);
        return true;
    }
    if (wv.aux_sym == "__llgo2_mutex_trylock" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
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
        auto* st = builder.CreateStore(llvm::ConstantInt::get(i64Ty, 0), addr);
        st->setAlignment(llvm::Align(8));
        st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        return true;
    }
    if (wv.aux_sym == "__llgo2_wg_add" && n_call_args_pre == 2) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* delta = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, false);
        builder.CreateAtomicRMW(
            llvm::AtomicRMWInst::Add, addr, delta, llvm::MaybeAlign(8),
            llvm::AtomicOrdering::SequentiallyConsistent);
        return true;
    }
    if (wv.aux_sym == "__llgo2_wg_is_zero" && n_call_args_pre == 1) {
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        llvm::Value* addr = llvals[fctx.arg_of(wv, 0)];
        auto* ld = builder.CreateLoad(i64Ty, addr);
        ld->setAlignment(llvm::Align(8));
        ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
        llvals[vid] = builder.CreateICmpSLE(ld, llvm::ConstantInt::get(i64Ty, 0));
        return true;
    }
    if (wv.aux_sym.rfind("__llgo_py.", 0) == 0) {
        std::string rest = wv.aux_sym.substr(10);
        size_t dot = rest.rfind('.');
        std::string modName = (dot != std::string::npos) ? rest.substr(0, dot) : "builtins";
        std::string attrName = (dot != std::string::npos) ? rest.substr(dot + 1) : rest;
        auto getOrCreatePyCacheGV = [&](const std::string& gname) -> llvm::GlobalVariable* {
            if (auto* existing = mod.getGlobalVariable(gname, true)) return existing;
            return new llvm::GlobalVariable(
                mod, ptrTy, false, llvm::GlobalValue::LinkOnceODRLinkage,
                llvm::ConstantPointerNull::get(ptrTy), gname);
        };
        llvm::GlobalVariable* modGV = getOrCreatePyCacheGV("__llgo_py_mod." + modName);
        llvm::GlobalVariable* fnGV = getOrCreatePyCacheGV("__llgo_py_fn." + modName + "." + attrName);
        llvm::MDBuilder mdb(sess->ctx);
        llvm::MDNode* coldW = mdb.createBranchWeights(1, 2000);
        llvm::BasicBlock* preBB = builder.GetInsertBlock();
        llvm::Value* cachedFn = builder.CreateLoad(ptrTy, fnGV, "py.fn.cached");
        llvm::Value* fnNull = builder.CreateICmpEQ(cachedFn, llvm::ConstantPointerNull::get(ptrTy));
        auto* initBB = llvm::BasicBlock::Create(sess->ctx, "py.init", llfn);
        auto* callBB = llvm::BasicBlock::Create(sess->ctx, "py.call", llfn);
        auto* brInit = builder.CreateCondBr(fnNull, initBB, callBB);
        brInit->setMetadata(llvm::LLVMContext::MD_prof, coldW);

        builder.SetInsertPoint(initBB);
        llvm::Value* cachedMod = builder.CreateLoad(ptrTy, modGV, "py.mod.cached");
        llvm::Value* modNull = builder.CreateICmpEQ(cachedMod, llvm::ConstantPointerNull::get(ptrTy));
        auto* impBB = llvm::BasicBlock::Create(sess->ctx, "py.imp", llfn);
        auto* attrBB = llvm::BasicBlock::Create(sess->ctx, "py.attr", llfn);
        auto* brMod = builder.CreateCondBr(modNull, impBB, attrBB);
        brMod->setMetadata(llvm::LLVMContext::MD_prof, coldW);

        builder.SetInsertPoint(impBB);
        emit_ensure_py_init(fctx);
        llvm::BasicBlock* impEndBB = builder.GetInsertBlock();
        auto* impFT = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
        llvm::FunctionCallee impFn = mod.getOrInsertFunction("PyImport_ImportModule", impFT);
        llvm::Value* loadedMod = builder.CreateCall(impFn, {fctx.getOrMakeCStrGV(modName, ".py.mod")});
        builder.CreateStore(loadedMod, modGV);
        builder.CreateBr(attrBB);

        builder.SetInsertPoint(attrBB);
        auto* modPhi = builder.CreatePHI(ptrTy, 2, "py.mod");
        modPhi->addIncoming(cachedMod, initBB);
        modPhi->addIncoming(loadedMod, impEndBB);
        auto* getAttrFT = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy}, false);
        llvm::FunctionCallee getAttrFn = mod.getOrInsertFunction("PyObject_GetAttrString", getAttrFT);
        llvm::Value* resolvedFn = builder.CreateCall(getAttrFn, {modPhi, fctx.getOrMakeCStrGV(attrName, ".py.attr")});
        builder.CreateStore(resolvedFn, fnGV);
        builder.CreateBr(callBB);

        builder.SetInsertPoint(callBB);
        fctx.exitBBs[bi] = callBB;
        auto* fnObj = builder.CreatePHI(ptrTy, 2, "py.fn");
        fnObj->addIncoming(cachedFn, preBB);
        fnObj->addIncoming(resolvedFn, attrBB);

        bool wrapC = (wv.op == OpForeignCall) && ((wv.flags & FlagCWrapSafe) != 0);
        if (wrapC) fctx.emitEnterC(wv.flags);
        llvm::Value* pyRes = nullptr;
        if (n_call_args_pre == 0) {
            auto* ft = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
            pyRes = builder.CreateCall(mod.getOrInsertFunction("PyObject_CallNoArgs", ft), {fnObj});
        } else if (n_call_args_pre == 1) {
            auto* ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy}, false);
            llvm::Value* a0 = llvals[fctx.arg_of(wv, 0)];
            a0 = a0 ? ul.coerceValue(builder, a0, ptrTy, false) : llvm::ConstantPointerNull::get(ptrTy);
            pyRes = builder.CreateCall(mod.getOrInsertFunction("PyObject_CallOneArg", ft), {fnObj, a0});
        } else {
            auto* ft = llvm::FunctionType::get(ptrTy, {ptrTy}, true);
            llvm::SmallVector<llvm::Value*, 8> pyArgs;
            pyArgs.push_back(fnObj);
            for (uint16_t k = 0; k < n_call_args_pre; k++) {
                llvm::Value* ak = llvals[fctx.arg_of(wv, k)];
                pyArgs.push_back(ak ? ul.coerceValue(builder, ak, ptrTy, false) : llvm::ConstantPointerNull::get(ptrTy));
            }
            pyArgs.push_back(llvm::ConstantPointerNull::get(ptrTy));
            pyRes = builder.CreateCall(mod.getOrInsertFunction("PyObject_CallFunctionObjArgs", ft), pyArgs);
        }
        if (wrapC) fctx.emitExitC(wv.flags);
        if (lty && !lty->isVoidTy()) {
            llvals[vid] = ul.coerceValue(builder, pyRes, lty, false);
        }
        return true;
    }
    llvm::Function* callee = nullptr;
    if (auto it = ul.funcs_by_sym.find(wv.aux_sym); it != ul.funcs_by_sym.end()) {
        callee = it->second;
    } else if (auto it2 = ul.funcs_by_goname.find(wv.aux_sym); it2 != ul.funcs_by_goname.end()) {
        callee = it2->second;
    } else {
        callee = ul.getOrDeclareRuntime(wv.aux_sym);
    }
    if (!callee && wv.aux_sym.rfind("simd/archsimd.", 0) == 0 &&
        wv.aux_sym.size() > 7 && wv.aux_sym.compare(wv.aux_sym.size() - 7, 7, ".String") == 0 &&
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
        llgo2::set_err(err_out, "llgo2_compile_unit: unresolved callee " + wv.aux_sym);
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
        if (wv.aux_sym == "__llgo2_coro_init_hdr" && n_call_args >= 2) {
            llvm::Value* frameP = llvals[fctx.arg_of(wv, 0)];
            llvm::Value* fv = llvals[fctx.arg_of(wv, 1)];
            llvm::Value* fnPtr = (fv && fv->getType()->isPointerTy())
                ? builder.CreateLoad(ptrTy, fv) : fv;
            auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            builder.CreateStore(llvm::ConstantPointerNull::get(ptrTy), frameP);
            builder.CreateStore(fnPtr, builder.CreateConstInBoundsGEP1_64(i8Ty, frameP, 8));
            builder.CreateStore(llvm::ConstantInt::get(i64Ty, 0), builder.CreateConstInBoundsGEP1_64(i8Ty, frameP, 16));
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
    if (wv.op == OpForeignCall && needs_auto_py_init(callee->getName().str())) {
        emit_ensure_py_init(fctx);
    }
    std::vector<llvm::Value*> cargs;
    if (wv.aux_sym == "__llgo2_println_str" && n_call_args == 1) {
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        cargs.push_back(builder.CreateExtractValue(sv, {0}));
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false));
    } else if (wv.aux_sym == "__llgo2_println_complex" && n_call_args == 1) {
        llvm::Value* cv = llvals[fctx.arg_of(wv, 0)];
        auto* f64Ty = llvm::Type::getDoubleTy(sess->ctx);
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(cv, {0}), f64Ty, false));
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(cv, {1}), f64Ty, false));
    } else if (wv.aux_sym == "__llgo2_println_slice" && n_call_args == 1) {
        llvm::Value* sl = llvals[fctx.arg_of(wv, 0)];
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        cargs.push_back(builder.CreateExtractValue(sl, {0}));
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(sl, {1}), i64Ty, false));
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(sl, {2}), i64Ty, false));
    } else if (wv.aux_sym == "__llgo2_println_iface" && n_call_args == 1) {
        llvm::Value* iv = llvals[fctx.arg_of(wv, 0)];
        cargs.push_back(builder.CreateExtractValue(iv, {0}));
        cargs.push_back(builder.CreateExtractValue(iv, {1}));
    } else if (wv.aux_sym == "__llgo2_str_cmp" && n_call_args == 2) {
        llvm::Value* a = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* b = llvals[fctx.arg_of(wv, 1)];
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        cargs.push_back(builder.CreateExtractValue(a, {0}));
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(a, {1}), i64Ty, false));
        cargs.push_back(builder.CreateExtractValue(b, {0}));
        cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(b, {1}), i64Ty, false));
    } else if (wv.aux_sym == "__llgo2_utf8_next" && n_call_args == 2) {
        // Unpack string + pos, pass &runeTmp, return {i32 rune, i64 nextPos} tuple!
        llvm::Value* sv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* posV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], llvm::Type::getInt64Ty(sess->ctx), false);
        auto* runeTmp = fctx.getScratchAlloca(llvm::Type::getInt32Ty(sess->ctx));
        llvm::Value* nextPos = builder.CreateCall(callee, {
            builder.CreateExtractValue(sv, {0}),
            ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), llvm::Type::getInt64Ty(sess->ctx), false),
            posV,
            runeTmp,
        });
        llvm::Value* rVal = builder.CreateLoad(llvm::Type::getInt32Ty(sess->ctx), runeTmp);
        llvm::Value* tup = llvm::UndefValue::get(lty);
        tup = builder.CreateInsertValue(tup, rVal, {0});
        tup = builder.CreateInsertValue(tup, ul.coerceValue(builder, nextPos, ul.wordIntTy(), false), {1});
        llvals[vid] = tup;
        return true;
    } else if ((wv.aux_sym == "__llgo2_coro_spawn" || wv.aux_sym == "__llgo2_coro_run_sync" ||
                wv.aux_sym == "__llgo2_g_spawn") && n_call_args == 2) {
        llvm::Value* fv = llvals[fctx.arg_of(wv, 0)];
        llvm::Value* fnPtr = (fv && fv->getType()->isPointerTy())
            ? builder.CreateLoad(ptrTy, fv) : fv;
        cargs.push_back(fnPtr);
        cargs.push_back(llvals[fctx.arg_of(wv, 1)]);
    } else if (auto itC = ul.cabi_by_sym.find(callee->getName().str()); itC != ul.cabi_by_sym.end() && itC->second.has_cabi_wrap) {
        // Full multi-arch C ABI lowering driven by pure-Go cabi.Signature!
        const WireCABISig& csig = itC->second;
        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
        const auto& dl = mod.getDataLayout();
        llvm::AllocaInst* sretSlot = nullptr;
        llvm::Type* sretElemTy = nullptr;
        std::vector<std::pair<unsigned, llvm::Type*>> callByvals;
        if (csig.ret_kind == RetSRet && !lty->isVoidTy()) {
            sretElemTy = lty;
            sretSlot = eb.CreateAlloca(sretElemTy);
            cargs.push_back(sretSlot);
        }
        auto* fty = callee->getFunctionType();
        for (uint16_t k = 0; k < n_call_args; k++) {
            uint32_t aid = fctx.arg_of(wv, k);
            llvm::Value* av = unwrapCFuncArg(fctx, callee, aid, llvals[aid], wv.op);
            if (k >= csig.params.size()) {
                if (fty->isVarArg()) {
                    cargs.push_back(promoteCVarArg(fctx, aid, av));
                }
                continue;
            }
            uint8_t pk = csig.params[k].kind;
            if (pk == PassIgnore) continue;
            unsigned llArgIdx = static_cast<unsigned>(cargs.size());
            if (pk == PassCoerce) {
                llvm::Type* targetTy = (llArgIdx < fty->getNumParams())
                    ? fty->getParamType(llArgIdx)
                    : cabi_coerce_type(sess->ctx, csig.params[k].regs);
                llvm::Type* srcTy = av ? av->getType() : ul.toLLVMType(csig.go_param_tids[k]);
                uint64_t allocSz = std::max(dl.getTypeAllocSize(srcTy).getFixedValue(),
                                            dl.getTypeAllocSize(targetTy).getFixedValue());
                auto* tmp = eb.CreateAlloca(llvm::ArrayType::get(llvm::Type::getInt8Ty(sess->ctx), allocSz));
                tmp->setAlignment(llvm::Align(8));
                if (av) builder.CreateStore(av, tmp);
                cargs.push_back(builder.CreateLoad(targetTy, tmp));
            } else if (pk == PassIndirect || pk == PassByVal) {
                llvm::Type* srcTy = av ? av->getType() : ul.toLLVMType(csig.go_param_tids[k]);
                auto* tmp = eb.CreateAlloca(srcTy);
                if (av) builder.CreateStore(av, tmp);
                if (pk == PassByVal) callByvals.push_back({llArgIdx, srcTy});
                cargs.push_back(tmp);
            } else {
                if (llArgIdx < fty->getNumParams()) {
                    if (!av) av = llvm::Constant::getNullValue(fty->getParamType(llArgIdx));
                    else av = ul.coerceValue(builder, av, fty->getParamType(llArgIdx), ul.isUnsignedType(wf.values[aid].type));
                }
                cargs.push_back(av);
            }
        }
        bool wrapC = (wv.op == OpForeignCall) && ((wv.flags & FlagCWrapSafe) != 0);
        if (wrapC) fctx.emitEnterC(wv.flags);
        llvm::CallInst* ci = builder.CreateCall(callee, cargs);
        if (callee->getCallingConv() != llvm::CallingConv::C) {
            ci->setCallingConv(callee->getCallingConv());
        }
        if (sretSlot && sretElemTy) {
            ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, sretElemTy));
        }
        for (const auto& bv : callByvals) {
            ci->addParamAttr(bv.first, llvm::Attribute::getWithByValType(sess->ctx, bv.second));
        }
        if (wrapC) fctx.emitExitC(wv.flags);
        if (sretSlot && sretElemTy) {
            llvals[vid] = builder.CreateLoad(sretElemTy, sretSlot);
        } else if (csig.ret_kind == RetCoerce && !lty->isVoidTy()) {
            uint64_t allocSz = std::max(dl.getTypeAllocSize(lty).getFixedValue(),
                                        dl.getTypeAllocSize(ci->getType()).getFixedValue());
            auto* tmp = eb.CreateAlloca(llvm::ArrayType::get(llvm::Type::getInt8Ty(sess->ctx), allocSz));
            tmp->setAlignment(llvm::Align(8));
            builder.CreateStore(ci, tmp);
            llvals[vid] = builder.CreateLoad(lty, tmp);
        } else if (!callee->getReturnType()->isVoidTy()) {
            llvals[vid] = ci;
        }
        return true;
    } else {
        auto* fty = callee->getFunctionType();
        llvm::Type* goSRetTy = (callee->arg_size() > 0) ? callee->getParamStructRetType(0) : nullptr;
        llvm::Value* goSRetPtr = nullptr;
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
        // Pad any missing fixed params with zero values.
        while (cargs.size() < fty->getNumParams()) {
            cargs.push_back(llvm::Constant::getNullValue(fty->getParamType(static_cast<unsigned>(cargs.size()))));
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
        }
        unsigned envIdx = goSRetTy ? 1u : 0u;
        if (!ul.is_wasm && callee->arg_size() > envIdx && callee->hasParamAttribute(envIdx, llvm::Attribute::SwiftSelf) && cargs.size() > envIdx) {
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
    bool wrapC = (wv.op == OpForeignCall) && ((wv.flags & FlagCWrapSafe) != 0);
    if (wrapC) fctx.emitEnterC(wv.flags);
    llvm::CallInst* ci = builder.CreateCall(callee, cargs);
    if (callee->getCallingConv() != llvm::CallingConv::C) {
        ci->setCallingConv(callee->getCallingConv());
    }
    if (wv.op == OpCall && !fctx.is_tail_wrapper) {
        ci->setTailCallKind(llvm::CallInst::TCK_NoTail);
    }
    if (!ul.is_wasm && callee->arg_size() > 0 && callee->hasParamAttribute(0, llvm::Attribute::SwiftSelf) && !cargs.empty()) {
        ci->addParamAttr(0, llvm::Attribute::SwiftSelf);
    }
    const auto& blbl2 = wf.blocks[bi].label;
    if (fctx.is_defer_fwd_wrapper ||
        (fctx.is_coro_entry_wrapper && wv.op == OpCall && callee->hasFnAttribute("llgo2-coro")) ||
        blbl2 == "defer.call" ||
        blbl2 == "defer.unwind" || blbl2 == "defer.unwind.run" ||
        blbl2 == "coro.defer.unwind" || blbl2 == "coro.defer.unwind.run") {
        ci->setIsNoInline();
    }
    if (wrapC) fctx.emitExitC(wv.flags);
    if (!callee->getReturnType()->isVoidTy()) {
        llvals[vid] = (!lty->isVoidTy() && ci->getType() != lty) ? ul.coerceValue(builder, ci, lty, false) : ci;
    }
    return true;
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
