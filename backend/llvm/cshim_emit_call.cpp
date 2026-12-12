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

    enum AtomicKind : uint8_t { AK_Load, AK_Store, AK_Add, AK_Xchg, AK_And, AK_Or, AK_CAS };
    enum AtomicWidth : uint8_t { AW_8, AW_32, AW_64, AW_Word, AW_Ptr };
    struct AtomicSpec {
        const char* name;
        AtomicKind kind;
        AtomicWidth width;
        llvm::AtomicOrdering ord;
        bool wb;
    };
    static constexpr AtomicSpec kSyncAtomics[] = {
        {"LoadInt32", AK_Load, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadUint32", AK_Load, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadInt64", AK_Load, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadUint64", AK_Load, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadUintptr", AK_Load, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadPointer", AK_Load, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreInt32", AK_Store, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreUint32", AK_Store, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreInt64", AK_Store, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreUint64", AK_Store, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreUintptr", AK_Store, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StorePointer", AK_Store, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, true},
        {"AddInt32", AK_Add, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AddUint32", AK_Add, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AddInt64", AK_Add, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AddUint64", AK_Add, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AddUintptr", AK_Add, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"SwapInt32", AK_Xchg, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"SwapUint32", AK_Xchg, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"SwapInt64", AK_Xchg, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"SwapUint64", AK_Xchg, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"SwapUintptr", AK_Xchg, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"SwapPointer", AK_Xchg, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, true},
        {"CompareAndSwapInt32", AK_CAS, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"CompareAndSwapUint32", AK_CAS, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"CompareAndSwapInt64", AK_CAS, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"CompareAndSwapUint64", AK_CAS, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"CompareAndSwapUintptr", AK_CAS, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"CompareAndSwapPointer", AK_CAS, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, true},
        {"AndInt32", AK_And, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AndUint32", AK_And, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AndInt64", AK_And, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AndUint64", AK_And, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"AndUintptr", AK_And, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"OrInt32", AK_Or, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"OrUint32", AK_Or, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"OrInt64", AK_Or, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"OrUint64", AK_Or, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"OrUintptr", AK_Or, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
    };
    static constexpr AtomicSpec kRTAtomics[] = {
        {"Load", AK_Load, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Loadint32", AK_Load, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadAcq", AK_Load, AW_32, llvm::AtomicOrdering::Acquire, false},
        {"Load64", AK_Load, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Loadint64", AK_Load, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadAcq64", AK_Load, AW_64, llvm::AtomicOrdering::Acquire, false},
        {"Loaduintptr", AK_Load, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Loaduint", AK_Load, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"LoadAcquintptr", AK_Load, AW_Word, llvm::AtomicOrdering::Acquire, false},
        {"Loadp", AK_Load, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Load8", AK_Load, AW_8, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Store", AK_Store, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Storeint32", AK_Store, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreRel", AK_Store, AW_32, llvm::AtomicOrdering::Release, false},
        {"Store64", AK_Store, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Storeint64", AK_Store, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreRel64", AK_Store, AW_64, llvm::AtomicOrdering::Release, false},
        {"Storeuintptr", AK_Store, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"StoreReluintptr", AK_Store, AW_Word, llvm::AtomicOrdering::Release, false},
        {"StorepNoWB", AK_Store, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Store8", AK_Store, AW_8, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xadd", AK_Add, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xaddint32", AK_Add, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xadd64", AK_Add, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xaddint64", AK_Add, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xadduintptr", AK_Add, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xchg", AK_Xchg, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xchgint32", AK_Xchg, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xchg64", AK_Xchg, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xchgint64", AK_Xchg, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xchguintptr", AK_Xchg, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Xchg8", AK_Xchg, AW_8, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Cas", AK_CAS, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Casint32", AK_CAS, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"CasRel", AK_CAS, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Cas64", AK_CAS, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Casint64", AK_CAS, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Casuintptr", AK_CAS, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Casp1", AK_CAS, AW_Ptr, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"And", AK_And, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"And32", AK_And, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"And64", AK_And, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Anduintptr", AK_And, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"And8", AK_And, AW_8, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Or", AK_Or, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Or32", AK_Or, AW_32, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Or64", AK_Or, AW_64, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Oruintptr", AK_Or, AW_Word, llvm::AtomicOrdering::SequentiallyConsistent, false},
        {"Or8", AK_Or, AW_8, llvm::AtomicOrdering::SequentiallyConsistent, false},
    };
    static const auto kSyncMap = []() {
        std::unordered_map<std::string, const AtomicSpec*> m;
        for (const auto& s : kSyncAtomics) m.emplace(s.name, &s);
        return m;
    }();
    static const auto kRTMap = []() {
        std::unordered_map<std::string, const AtomicSpec*> m;
        for (const auto& s : kRTAtomics) m.emplace(s.name, &s);
        return m;
    }();
    const auto& tbl = isSync ? kSyncMap : kRTMap;
    auto it = tbl.find(fn);
    if (it == tbl.end()) return false;
    const AtomicSpec& sp = *it->second;
    llvm::Type* valTy = nullptr;
    uint64_t align = 4;
    switch (sp.width) {
        case AW_8:    valTy = i8Ty;   align = 1; break;
        case AW_32:   valTy = i32Ty;  align = 4; break;
        case AW_64:   valTy = i64Ty;  align = 8; break;
        case AW_Word: valTy = wordTy; align = ul.ptr_size; break;
        case AW_Ptr:  valTy = ptrTy;  align = ul.ptr_size; break;
    }
    switch (sp.kind) {
        case AK_Load:  return emitLoad(valTy, align, sp.ord);
        case AK_Store: return emitStore(valTy, align, sp.ord, sp.wb);
        case AK_Add:   return emitAdd(valTy, align);
        case AK_Xchg:  return emitRMW(llvm::AtomicRMWInst::Xchg, valTy, align, sp.wb);
        case AK_And:   return emitRMW(llvm::AtomicRMWInst::And, valTy, align);
        case AK_Or:    return emitRMW(llvm::AtomicRMWInst::Or, valTy, align);
        case AK_CAS:   return emitCAS(valTy, align, sp.wb);
    }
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
    if (rawArgs.size() >= 3) {
        auto isMemIntr = [&](const char* pfx) {
            size_t n = std::strlen(pfx);
            return sym == pfx || (sym.size() > n && sym.compare(0, n, pfx) == 0 && sym[n] == '.');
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
    // Elide empty no-op cgo pointer check hooks (driver/overlays/runtime/cgo.go).
    if (wv.aux_sym == "runtime.cgoCheckPointer" || wv.aux_sym == "runtime.cgoCheckResult") {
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
    const bool wantTSan = (fctx.opts && fctx.opts->sanitizer && std::strcmp(fctx.opts->sanitizer, "thread") == 0);
    const bool isRuntimeTSan = wantTSan && fctx.llfn &&
        (fctx.llfn->getName().starts_with("runtime.") || fctx.llfn->getName().starts_with("internal/runtime/sys."));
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
        if (wv.aux_sym == "__llgo2_coro_alloc_frame" && n_call_args >= 4) {
            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
            llvm::Value* szV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 0)], i64Ty, false);
            llvm::Value* pdV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 1)], i64Ty, false);
            llvm::Value* bmV = ul.coerceValue(builder, llvals[fctx.arg_of(wv, 2)], i64Ty, true);
            llvm::Value* fv = llvals[fctx.arg_of(wv, 3)];
            llvm::Value* fnPtr = (fv && fv->getType()->isPointerTy())
                ? builder.CreateLoad(ptrTy, fv) : fv;
            llvm::Function* allocFn = ul.getOrDeclareRuntime("__llgo2_coro_alloc_frame");
            llvals[vid] = builder.CreateCall(allocFn, {szV, pdV, bmV, fnPtr});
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
    std::vector<llvm::Value*> cargs;
    llvm::Type* goSRetTy = nullptr;
    llvm::Value* goSRetPtr = nullptr;
    bool coerceRet = true;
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
        goSRetTy = (callee->arg_size() > 0) ? callee->getParamStructRetType(0) : nullptr;
        coerceRet = false;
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
        llvals[vid] = (coerceRet && !lty->isVoidTy() && ci->getType() != lty)
            ? ul.coerceValue(builder, ci, lty, false) : ci;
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
        auto* isNull = builder.CreateICmpEQ(fv, llvm::ConstantPointerNull::get(ptrTy));
        emit_trap_if(fctx, isNull, "__llgo2_panic_nil", {}, "cl.nil");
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
    uint32_t sigTid = static_cast<uint32_t>(wv.aux_int);
    auto* fty = ul.signatureToLLVMFuncType(sigTid, true, &sretTy, &indirectTys);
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
    unsigned argBase = 1;
    if (sretTy != nullptr) {
        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
        sretPtr = eb.CreateAlloca(sretTy);
        cargs.push_back(sretPtr);
        argBase = 2;
    }
    cargs.push_back(leadingPtr ? leadingPtr : llvm::ConstantPointerNull::get(ptrTy));
    uint16_t n_args = (wv.arg_len > userArgStart + 1) ? static_cast<uint16_t>(wv.arg_len - userArgStart - 1) : 0;
    for (uint16_t k = 0; k < n_args && (k + argBase) < fty->getNumParams(); k++) {
        uint32_t aid = fctx.arg_of(wv, static_cast<uint16_t>(userArgStart + k));
        unsigned pi = k + argBase;
        llvm::Type* indTy = (pi < indirectTys.size()) ? indirectTys[pi] : nullptr;
        cargs.push_back(marshal_go_call_arg(fctx, aid, fty->getParamType(pi), indTy));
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
        if (!ul.isWasm() && !fctx.eh_lpad_bb && !fctx.coro_has_defer && sretTy == nullptr &&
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
