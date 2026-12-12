#include "cshim_internal.h"

#include <algorithm>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Verifier.h"
#include "llvm/TargetParser/Triple.h"

namespace llgo2 {

namespace {

bool isKnownNonSafepointCallee(const llvm::Function* Callee) {
    if (!Callee) return false;
    if (Callee->isIntrinsic()) return true;
    if (Callee->doesNotAccessMemory() || Callee->onlyReadsMemory()) return true;

    llvm::StringRef N = Callee->getName();
    if (N.starts_with("internal/runtime/atomic.") || N.starts_with("__llgo2_println_")) {
        return true;
    }
    static const llvm::StringSet<> kNonSafepointSyms = {
        "__llgo2_gc_wb_ptr", "__llgo2_gc_wb_ptr_tls", "__llgo2_gc_wb_range",
        "__llgo2_gc_push", "__llgo2_gc_push1", "__llgo2_gc_push2", "__llgo2_gc_push3",
        "__llgo2_gc_push4", "__llgo2_gc_push_r1", "__llgo2_gc_push_kr",
        "__llgo2_gc_push_nz", "__llgo2_gc_push_nz_r1", "__llgo2_gc_pop",
        "__llgo2_gc_top", "__llgo2_gc_set_top",
        "__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal", "__llgo2_slice_clear",
        "__llgo2_copy", "__llgo2_str_eq", "__llgo2_str_cmp", "__llgo2_utf8_next",
        "__llgo2_rtype_eq", "__llgo2_chan_len", "__llgo2_chan_cap",
        "__llgo2_time_ns", "__llgo2_nanotime", "__llgo2_realtime_now",
        "__llgo2_cur_pid", "__llgo2_proc_pin", "__llgo2_proc_unpin",
        "__llgo2_procyield", "__llgo2_can_spin", "__llgo2_timer_seq", "__llgo2_timer_wake",
        "__llgo2_weak_load", "__llgo2_tls_rand_state", "__llgo2_cstr_len",
        "__llgo2_complex128_div", "__llgo2_eh_enter_lpad", "__llgo2_eh_end_catch",
        "__llgo2_eh_defer_pop", "__llgo2_eh_coro_defer_pop",
        "__llgo2_panic_finish", "__llgo2_panic_throw", "__llgo2_goexit",
        "__llgo2_recover", "__llgo2_recover_deferred", "__llgo2_recover_inline",
        "__llgo2_sjlj_set_inline_defer", "__llgo2_coro_unwind_sync_below",
        "__llgo2_tls_ptr", "__llgo2_coro_get_susp", "__llgo2_coro_set_susp",
        "__llgo2_coro_init_hdr", "__llgo2_coro_scrub", "__llgo2_eh_dyn_defer_restore",
        "__llgo2_coro_nosuspend_enter", "__llgo2_coro_nosuspend_exit",
        "__llgo2_dstack_push_slow", "__llgo2_dstack_pop_slow", "__llgo2_dstack_unwind_to",
        "__llgo2_sleep_park_begin", "__llgo2_sleep_park_commit", "__llgo2_sleep_wake_coro",
        "__llgo2_netpoll_wake_deadline",
        "__llgo2_atomic_add64", "__llgo2_atomic_load64", "__llgo2_atomic_cas_ptr",
        "__llgo2_atomic_store_ptr", "__llgo2_atomic_swap_ptr",
        "__llgo2_mutex_trylock", "__llgo2_mutex_unlock", "__llgo2_wg_add", "__llgo2_wg_is_zero",
        "__tsan_acquire", "__tsan_release",
        "__llgo2_enter_c",
        "internal/bytealg.IndexByte", "internal/bytealg.IndexByteString",
        "internal/bytealg.Compare", "internal/bytealg.Equal",
        "internal/bytealg.Count", "internal/bytealg.CountString",
        "internal/bytealg.Index", "internal/bytealg.IndexString",
        "internal/bytealg.IndexRabinKarp", "internal/bytealg.LastIndexByte",
        "internal/bytealg.LastIndexByteString", "internal/bytealg.Cutover",
        "runtime.memequal", "runtime.memequal0", "runtime.memequal8", "runtime.memequal16",
        "runtime.memequal32", "runtime.memequal64", "runtime.memequal128",
        "runtime.strequal", "runtime.memhash", "runtime.memhash32", "runtime.memhash64",
        "runtime.memhashFallback", "runtime.memhash32Fallback", "runtime.memhash64Fallback",
        "runtime.aeshash", "runtime.aeshash32", "runtime.aeshash64", "runtime.aeshashstr",
        "runtime.strhash", "runtime.fastrand", "runtime.fastrandn", "runtime.fastrand64",
        "runtime.rand", "runtime.rand32", "runtime.rand64",
        "runtime.nanotime", "runtime.walltime", "runtime.KeepAlive",
        "internal/runtime/maps.memHashAES", "internal/runtime/maps.memHash32AES",
        "internal/runtime/maps.memHash64AES", "internal/runtime/maps.memHashFallback",
        "internal/runtime/maps.memHash32Fallback", "internal/runtime/maps.memHash64Fallback",
        "internal/runtime/maps.rand", "internal/runtime/maps.typedmemmove",
        "internal/runtime/maps.typedmemclr",
        "memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strnlen",
        "strcmp", "strncmp", "bcmp", "bzero", "abs", "labs", "llabs",
        "sin", "cos", "tan", "asin", "acos", "atan", "atan2",
        "exp", "exp2", "log", "log2", "log10", "pow", "sqrt", "cbrt", "hypot",
        "floor", "ceil", "trunc", "round", "rint", "fma", "fmod", "remainder",
        "sinf", "cosf", "sqrtf", "floorf", "ceilf", "truncf", "roundf",
        "clock_gettime", "clock_gettime_nsec_np", "mach_absolute_time",
        "__error", "__errno_location",
    };
    return kNonSafepointSyms.count(N) != 0;
}

template <typename ReplFn>
void replaceTlsPtrCalls(llvm::Function& F, ReplFn&& makeRepl) {
    llvm::SmallVector<llvm::CallInst*, 8> tlsCalls;
    for (llvm::BasicBlock& BB : F) {
        for (llvm::Instruction& I : BB) {
            if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                if (auto* CF = CI->getCalledFunction(); CF && CF->getName() == "__llgo2_tls_ptr") {
                    tlsCalls.push_back(CI);
                }
            }
        }
    }
    for (llvm::CallInst* CI : tlsCalls) {
        CI->replaceAllUsesWith(makeRepl(CI));
        CI->eraseFromParent();
    }
}

// Upgrade `__llgo2_gc_wb_ptr(slot, newVal)` -> `__llgo2_gc_wb_ptr_tls(tlsPtr, slot, newVal)`
// and rewrite non-volatile loads of `@__llgo2_tls_mc` / `@__llgo2_tls_m_state` to
// `tlsPtr + 32` (`gc_mcache`) / `tlsPtr + 24` (`cur_m`) whenever `gcSlotPtr`
// (`&__llgo2_tls`, offset 0) already dominates the entire function.
template <typename GetTlsFn>
void upgradeWbAndTlsMcWithSlot(llvm::Function& F, GetTlsFn&& getTlsAt) {
    llvm::Module* M = F.getParent();
    if (!M) return;
    auto& ctx = M->getContext();
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    llvm::SmallVector<llvm::CallInst*, 8> wbCalls;
    llvm::SmallVector<llvm::LoadInst*, 8> mcLoads;
    llvm::SmallVector<llvm::LoadInst*, 8> mStateLoads;
    for (llvm::BasicBlock& BB : F) {
        for (llvm::Instruction& I : BB) {
            if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                if (auto* CF = CI->getCalledFunction(); CF && CF->getName() == "__llgo2_gc_wb_ptr" && CI->arg_size() == 2) {
                    wbCalls.push_back(CI);
                }
            } else if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                if (!LI->isVolatile() && LI->getType()->isPointerTy()) {
                    if (auto* GV = llvm::dyn_cast<llvm::GlobalVariable>(LI->getPointerOperand())) {
                        llvm::StringRef GN = GV->getName();
                        if (GN == "__llgo2_tls_mc") {
                            mcLoads.push_back(LI);
                        } else if (GN == "__llgo2_tls_m_state") {
                            mStateLoads.push_back(LI);
                        }
                    }
                }
            }
        }
    }
    if (!wbCalls.empty()) {
        llvm::Function* wbTlsFn = M->getFunction("__llgo2_gc_wb_ptr_tls");
        if (!wbTlsFn) {
            auto* ft = llvm::FunctionType::get(llvm::Type::getVoidTy(ctx), {ptrTy, ptrTy, ptrTy}, false);
            wbTlsFn = llvm::cast<llvm::Function>(M->getOrInsertFunction("__llgo2_gc_wb_ptr_tls", ft).getCallee());
            wbTlsFn->addFnAttr(llvm::Attribute::NoUnwind);
            wbTlsFn->addFnAttr(llvm::Attribute::Cold);
            wbTlsFn->setCallingConv(wbCalls.front()->getCallingConv());
        }
        for (llvm::CallInst* CI : wbCalls) {
            llvm::IRBuilder<> wb(CI);
            if (auto dl = CI->getDebugLoc()) wb.SetCurrentDebugLocation(dl);
            llvm::Value* tlsV = getTlsAt(CI);
            auto* nci = wb.CreateCall(wbTlsFn, {tlsV, CI->getArgOperand(0), CI->getArgOperand(1)});
            nci->setCallingConv(wbTlsFn->getCallingConv());
            CI->eraseFromParent();
        }
    }
    for (llvm::LoadInst* LI : mcLoads) {
        llvm::IRBuilder<> mb(LI);
        if (auto dl = LI->getDebugLoc()) mb.SetCurrentDebugLocation(dl);
        llvm::Value* tlsV = getTlsAt(LI);
        llvm::Value* mcSlot = mb.CreateConstInBoundsGEP1_64(i8Ty, tlsV, 32, "tls.mc.slot");
        LI->setOperand(0, mcSlot);
    }
    for (llvm::LoadInst* LI : mStateLoads) {
        llvm::IRBuilder<> mb(LI);
        if (auto dl = LI->getDebugLoc()) mb.SetCurrentDebugLocation(dl);
        llvm::Value* tlsV = getTlsAt(LI);
        llvm::Value* mSlot = mb.CreateConstInBoundsGEP1_64(i8Ty, tlsV, 24, "tls.m.slot");
        LI->setOperand(0, mSlot);
    }
}

bool typeContainsPointer(llvm::Type* Ty) {
    if (!Ty) return false;
    if (Ty->isPointerTy()) return true;
    if (auto* ST = llvm::dyn_cast<llvm::StructType>(Ty)) {
        for (unsigned i = 0; i < ST->getNumElements(); i++) {
            if (typeContainsPointer(ST->getElementType(i))) return true;
        }
        return false;
    }
    if (auto* AT = llvm::dyn_cast<llvm::ArrayType>(Ty)) {
        return AT->getNumElements() > 0 && typeContainsPointer(AT->getElementType());
    }
    if (auto* VT = llvm::dyn_cast<llvm::VectorType>(Ty)) {
        return typeContainsPointer(VT->getElementType());
    }
    return false;
}

bool isThrowOnlyRuntimeCallee(const llvm::Function* Callee) {
    if (!Callee) return false;
    llvm::StringRef N = Callee->getName();
    return N == "__llgo2_panic_nil" ||
           N == "__llgo2_panic_bounds" ||
           N == "__llgo2_panic_bounds_u" ||
           N == "__llgo2_panic_slice_bounds" ||
           N == "__llgo2_panic_div0" ||
           N == "__llgo2_panic_wrap" ||
           N == "__llgo2_panic_shift" ||
           N == "__llgo2_panic_type_assert" ||
           N == "__llgo2_unsafe_string_check" ||
           N == "__llgo2_unsafe_slice_check" ||
           N == "internal/runtime/maps.fatal" ||
           N == "runtime.mapaccess1_fast32" ||
           N == "runtime.mapaccess2_fast32" ||
           N == "runtime.mapaccess1_fast64" ||
           N == "runtime.mapaccess2_fast64" ||
           N == "runtime.mapaccess1_faststr" ||
           N == "runtime.mapaccess2_faststr" ||
           N == "runtime.mapdelete_fast32" ||
           N == "runtime.mapdelete_fast64" ||
           N == "runtime.mapdelete_faststr";
}

struct ModuleSafepointSummary {
    struct Flags {
        bool normalSP = false; // May GC-safepoint AND return normally (or read ptr across GC before throwing)
        bool unwindSP = false; // May GC-safepoint on any path (normal or throwing)
    };
    llvm::DenseMap<const llvm::Function*, Flags> fnFlags;

    void analyze(const llvm::Module& M) {
        std::vector<const llvm::Function*> defs;
        for (const llvm::Function& F : M) {
            if (!F.isDeclaration() && !F.empty() && F.hasExactDefinition()) {
                fnFlags[&F] = Flags{false, false};
                defs.push_back(&F);
            }
        }
        bool changed = true;
        while (changed) {
            changed = false;
            for (const llvm::Function* F : defs) {
                Flags cur = fnFlags[F];
                if (cur.normalSP && cur.unwindSP) continue;
                for (const llvm::BasicBlock& BB : *F) {
                    for (const llvm::Instruction& I : BB) {
                        const auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                        if (!CB) continue;
                        Flags cf = classifyCall(CB);
                        if (cf.unwindSP) cur.unwindSP = true;
                        if (cf.normalSP) cur.normalSP = true;
                        // If an InvokeInst can GC-safepoint on its unwind path, this
                        // function can catch the panic via its landingpad and return normally.
                        if (llvm::isa<llvm::InvokeInst>(CB) && cf.unwindSP) {
                            cur.normalSP = true;
                        }
                        if (cur.normalSP && cur.unwindSP) break;
                    }
                    if (cur.normalSP && cur.unwindSP) break;
                }
                Flags& slot = fnFlags[F];
                if (cur.normalSP != slot.normalSP || cur.unwindSP != slot.unwindSP) {
                    slot = cur;
                    changed = true;
                }
            }
        }
    }

    Flags classifyCall(const llvm::CallBase* CB) const {
        if (!CB || CB->isInlineAsm() || llvm::isa<llvm::IntrinsicInst>(CB)) {
            return {false, false};
        }
        const llvm::Function* Callee = CB->getCalledFunction();
        if (!Callee) {
            return {true, true};
        }
        if (isKnownNonSafepointCallee(Callee) || Callee->hasFnAttribute("llgo2-no-safepoint")) {
            return {false, false};
        }
        if (isThrowOnlyRuntimeCallee(Callee) || Callee->hasFnAttribute("llgo2-no-normal-safepoint")) {
            return {false, true};
        }
        if (auto it = fnFlags.find(Callee); it != fnFlags.end()) {
            return it->second;
        }
        if (Callee->doesNotReturn()) {
            bool anyPtrArg = false;
            for (const llvm::Value* A : CB->args()) {
                if (typeContainsPointer(A->getType())) {
                    anyPtrArg = true;
                    break;
                }
            }
            if (!anyPtrArg) return {false, true};
        }
        return {true, true};
    }

    bool isSafepointCall(const llvm::CallBase* CB) const {
        Flags cf = classifyCall(CB);
        if (llvm::isa<llvm::InvokeInst>(CB)) {
            return cf.unwindSP;
        }
        return cf.normalSP;
    }
};

void collectTypePtrOffsets(const llvm::DataLayout& DL,
                           llvm::Type* Ty,
                           uint64_t baseOff,
                           llvm::SmallVectorImpl<uint64_t>& out) {
    if (!Ty || !Ty->isSized() || !typeContainsPointer(Ty)) return;
    if (Ty->isPointerTy()) {
        out.push_back(baseOff);
        return;
    }
    if (auto* ST = llvm::dyn_cast<llvm::StructType>(Ty)) {
        const llvm::StructLayout* SL = DL.getStructLayout(ST);
        for (unsigned i = 0; i < ST->getNumElements(); i++) {
            collectTypePtrOffsets(DL, ST->getElementType(i), baseOff + SL->getElementOffset(i), out);
        }
        return;
    }
    if (auto* AT = llvm::dyn_cast<llvm::ArrayType>(Ty)) {
        llvm::Type* ETy = AT->getElementType();
        uint64_t esz = DL.getTypeAllocSize(ETy);
        uint64_t n = AT->getNumElements();
        for (uint64_t i = 0; i < n; i++) {
            collectTypePtrOffsets(DL, ETy, baseOff + i * esz, out);
        }
        return;
    }
    if (auto* VT = llvm::dyn_cast<llvm::FixedVectorType>(Ty)) {
        if (VT->getElementType()->isPointerTy()) {
            uint64_t esz = DL.getPointerSize();
            for (unsigned i = 0; i < VT->getNumElements(); i++) {
                out.push_back(baseOff + i * esz);
            }
        }
    }
}

using FieldPath = llvm::SmallVector<unsigned, 4>;

void collectTypePtrPaths(llvm::Type* Ty,
                         FieldPath& cur,
                         llvm::SmallVectorImpl<FieldPath>& out,
                         size_t maxPaths) {
    if (!Ty || out.size() >= maxPaths || !typeContainsPointer(Ty)) return;
    if (Ty->isPointerTy()) {
        out.push_back(cur);
        return;
    }
    if (auto* ST = llvm::dyn_cast<llvm::StructType>(Ty)) {
        for (unsigned i = 0; i < ST->getNumElements(); i++) {
            cur.push_back(i);
            collectTypePtrPaths(ST->getElementType(i), cur, out, maxPaths);
            cur.pop_back();
            if (out.size() >= maxPaths) return;
        }
        return;
    }
    if (auto* AT = llvm::dyn_cast<llvm::ArrayType>(Ty)) {
        uint64_t n = AT->getNumElements();
        for (uint64_t i = 0; i < n; i++) {
            cur.push_back(static_cast<unsigned>(i));
            collectTypePtrPaths(AT->getElementType(), cur, out, maxPaths);
            cur.pop_back();
            if (out.size() >= maxPaths) return;
        }
    }
}

struct RootKey {
    llvm::Value* val = nullptr;
    FieldPath path;

    bool operator==(const RootKey& o) const {
        return val == o.val && path == o.path;
    }
};

struct RootKeyHash {
    size_t operator()(const RootKey& k) const {
        size_t h = std::hash<const void*>{}(k.val);
        for (unsigned idx : k.path) {
            h ^= static_cast<size_t>(idx) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
        }
        return h;
    }
};

// Peel trivial pointer casts/GEPs (without following PHIs/Selects).
llvm::Value* peelSimplePtr(llvm::Value* V) {
    for (int d = 0; d < 32 && V != nullptr; d++) {
        if (auto* BC = llvm::dyn_cast<llvm::BitCastInst>(V)) {
            V = BC->getOperand(0);
            continue;
        }
        if (auto* ASC = llvm::dyn_cast<llvm::AddrSpaceCastInst>(V)) {
            V = ASC->getOperand(0);
            continue;
        }
        if (auto* FR = llvm::dyn_cast<llvm::FreezeInst>(V)) {
            V = FR->getOperand(0);
            continue;
        }
        if (auto* GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(V)) {
            if (GEP->isInBounds() && GEP->getPointerOperandType()->isPointerTy()) {
                V = GEP->getPointerOperand();
                continue;
            }
        }
        break;
    }
    return V;
}

// If a pointer PHINode / SelectInst only produces interior pointers derived from
// ONE common base object (ignoring cycle backedges and undef/poison) that dominates
// V, return that common base so all derived PHIs collapse into the single base root.
llvm::Value* unwrapSingleBasePhiOrSelect(llvm::Instruction* rootI, const llvm::DominatorTree* DT) {
    if (!DT || !rootI || !rootI->getType()->isPointerTy()) return nullptr;
    llvm::SmallVector<llvm::Value*, 8> work;
    llvm::SmallPtrSet<const llvm::Value*, 8> seen;
    seen.insert(rootI);
    if (auto* PN = llvm::dyn_cast<llvm::PHINode>(rootI)) {
        for (unsigned i = 0; i < PN->getNumIncomingValues(); i++) {
            work.push_back(PN->getIncomingValue(i));
        }
    } else if (auto* Sel = llvm::dyn_cast<llvm::SelectInst>(rootI)) {
        work.push_back(Sel->getTrueValue());
        work.push_back(Sel->getFalseValue());
    } else {
        return nullptr;
    }
    llvm::Value* commonBase = nullptr;
    while (!work.empty()) {
        llvm::Value* cur = peelSimplePtr(work.pop_back_val());
        if (!cur) return nullptr;
        if (llvm::isa<llvm::UndefValue>(cur)) continue; // covers PoisonValue too
        if (auto* PN = llvm::dyn_cast<llvm::PHINode>(cur)) {
            if (!seen.insert(PN).second) continue; // cycle backedge
            if (seen.size() > 8) return nullptr;
            for (unsigned i = 0; i < PN->getNumIncomingValues(); i++) {
                work.push_back(PN->getIncomingValue(i));
            }
            continue;
        }
        if (auto* Sel = llvm::dyn_cast<llvm::SelectInst>(cur)) {
            if (!seen.insert(Sel).second) continue;
            if (seen.size() > 8) return nullptr;
            work.push_back(Sel->getTrueValue());
            work.push_back(Sel->getFalseValue());
            continue;
        }
        if (!commonBase) {
            commonBase = cur;
        } else if (commonBase != cur) {
            return nullptr;
        }
    }
    if (!commonBase || commonBase == rootI) return nullptr;
    if (auto* baseI = llvm::dyn_cast<llvm::Instruction>(commonBase)) {
        if (!DT->dominates(baseI, rootI)) return nullptr;
    }
    return commonBase;
}

// Unwrap zero-cost structural aliases (ExtractValue / InsertValue / BitCast /
// AddrSpaceCast / Freeze / inbounds GEP / single-base PHI or Select) so composite
// aggregates and interior pointers reuse their base SSA pointer with zero duplicate
// shadow slots.
RootKey unwrapLeaf(llvm::Value* V, FieldPath path, const llvm::DominatorTree* DT = nullptr) {
    for (int depth = 0; depth < 32 && V != nullptr; depth++) {
        if (path.empty()) {
            if (auto* BC = llvm::dyn_cast<llvm::BitCastInst>(V)) {
                V = BC->getOperand(0);
                continue;
            }
            if (auto* ASC = llvm::dyn_cast<llvm::AddrSpaceCastInst>(V)) {
                V = ASC->getOperand(0);
                continue;
            }
            if (auto* FR = llvm::dyn_cast<llvm::FreezeInst>(V)) {
                V = FR->getOperand(0);
                continue;
            }
            if (auto* GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(V)) {
                if (GEP->isInBounds() && GEP->getPointerOperandType()->isPointerTy()) {
                    V = GEP->getPointerOperand();
                    continue;
                }
            }
            if (DT && (llvm::isa<llvm::PHINode>(V) || llvm::isa<llvm::SelectInst>(V))) {
                if (llvm::Value* base = unwrapSingleBasePhiOrSelect(llvm::cast<llvm::Instruction>(V), DT)) {
                    V = base;
                    continue;
                }
            }
        }
        if (auto* EV = llvm::dyn_cast<llvm::ExtractValueInst>(V)) {
            FieldPath np;
            for (unsigned idx : EV->indices()) np.push_back(idx);
            for (unsigned idx : path) np.push_back(idx);
            V = EV->getAggregateOperand();
            path = std::move(np);
            continue;
        }
        if (auto* IV = llvm::dyn_cast<llvm::InsertValueInst>(V)) {
            auto ivIdx = IV->getIndices();
            if (path.size() >= ivIdx.size() &&
                std::equal(ivIdx.begin(), ivIdx.end(), path.begin())) {
                FieldPath rem(path.begin() + ivIdx.size(), path.end());
                V = IV->getInsertedValueOperand();
                path = std::move(rem);
                continue;
            }
            // Disjoint field index: continue tracing the underlying aggregate.
            bool prefixConflict = (ivIdx.size() > path.size() &&
                                   std::equal(path.begin(), path.end(), ivIdx.begin()));
            if (!prefixConflict) {
                V = IV->getAggregateOperand();
                continue;
            }
        }
        break;
    }
    return RootKey{V, std::move(path)};
}

// Compute the set of function Arguments pointing to immutable Go heap objects
// rooted by the caller:
//  - swiftself closure environment structs (Go closure funcvals are immutable after init)
//  - arg0 boxed receiver of *$iface value-method wrappers (Go boxed iface values are immutable)
// Extra safety guard: verify F never writes through or escapes the argument pointer.
void collectImmutableRootedArgs(const llvm::Function& F,
                                llvm::SmallPtrSetImpl<const llvm::Argument*>& out) {
    bool isIfaceWrap = F.hasFnAttribute("llgo2-iface-wrapper") || F.getName().ends_with("$iface");
    for (const llvm::Argument& Arg : F.args()) {
        if (!Arg.getType()->isPointerTy()) continue;
        bool cand = Arg.hasSwiftSelfAttr() || (isIfaceWrap && Arg.getArgNo() == 0);
        if (!cand) continue;
        bool safe = true;
        llvm::SmallVector<const llvm::Value*, 8> wl;
        llvm::SmallPtrSet<const llvm::Value*, 16> seen;
        wl.push_back(&Arg);
        seen.insert(&Arg);
        while (!wl.empty() && safe) {
            const llvm::Value* cur = wl.pop_back_val();
            for (const llvm::Use& U : cur->uses()) {
                const auto* UI = llvm::dyn_cast<llvm::Instruction>(U.getUser());
                if (!UI) { safe = false; break; }
                if (llvm::isa<llvm::GetElementPtrInst>(UI) ||
                    llvm::isa<llvm::BitCastInst>(UI) ||
                    llvm::isa<llvm::AddrSpaceCastInst>(UI)) {
                    if (seen.insert(UI).second) wl.push_back(UI);
                } else if (llvm::isa<llvm::LoadInst>(UI)) {
                    if (U.getOperandNo() != 0) { safe = false; break; }
                } else if (llvm::isa<llvm::ICmpInst>(UI) || llvm::isa<llvm::PtrToIntInst>(UI)) {
                    // Nil check / pointer comparison only.
                } else {
                    safe = false;
                    break;
                }
            }
        }
        if (safe) out.insert(&Arg);
    }
}

// Classify whether a pointer leaf is definitely NOT a GC heap pointer
// (null, undef, global/function/RTTI, stack alloca, or constant address) OR is
// exclusively borrowed from caller function arguments (rooted by the caller).
bool isNonGCOrBorrowed(llvm::Value* V,
                       const FieldPath& path,
                       llvm::SmallPtrSetImpl<const llvm::Value*>& visited,
                       const llvm::SmallPtrSetImpl<const llvm::Argument*>* immutableRootedArgs = nullptr) {
    RootKey rk = unwrapLeaf(V, path);
    V = rk.val;
    if (!V) return true;
    if (llvm::isa<llvm::ConstantPointerNull>(V) ||
        llvm::isa<llvm::UndefValue>(V) ||
        llvm::isa<llvm::GlobalValue>(V) ||
        llvm::isa<llvm::AllocaInst>(V) ||
        llvm::isa<llvm::Argument>(V)) {
        return true;
    }
    if (auto* C = llvm::dyn_cast<llvm::Constant>(V)) {
        // Any constant aggregate / ConstantExpr (e.g. GEP of global string/RTTI,
        // inttoptr of constant) never points into the GC heap.
        (void)C;
        return true;
    }
    if (auto* CB = llvm::dyn_cast<llvm::CallBase>(V)) {
        if (const llvm::Function* Callee = CB->getCalledFunction()) {
            llvm::StringRef N = Callee->getName();
            if (N == "__llgo2_tls_ptr" || N == "__llgo2_tls_rand_state") {
                return true;
            }
        }
    }
    if (!visited.insert(V).second) {
        // Cycle backedge through PHI: neutral; other incoming edges decide.
        return true;
    }
    if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(V)) {
        const llvm::Value* base = LI->getPointerOperand()->stripInBoundsOffsets();
        if (auto* CB = llvm::dyn_cast<llvm::CallBase>(base)) {
            if (CB->getIntrinsicID() == llvm::Intrinsic::threadlocal_address && CB->arg_size() >= 1) {
                base = CB->getArgOperand(0)->stripInBoundsOffsets();
            }
        }
        if (auto* GV = llvm::dyn_cast<llvm::GlobalVariable>(base)) {
            if (GV->isConstant() || GV->getName() == "__llgo2_tls_m_state") return true;
        }
        if (immutableRootedArgs) {
            if (auto* Arg = llvm::dyn_cast<llvm::Argument>(base)) {
                if (immutableRootedArgs->count(Arg)) return true;
            }
        }
        return false;
    }
    if (rk.path.empty()) {
        if (auto* GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(V)) {
            return isNonGCOrBorrowed(GEP->getPointerOperand(), {}, visited, immutableRootedArgs);
        }
        if (auto* Sel = llvm::dyn_cast<llvm::SelectInst>(V)) {
            return isNonGCOrBorrowed(Sel->getTrueValue(), {}, visited, immutableRootedArgs) &&
                   isNonGCOrBorrowed(Sel->getFalseValue(), {}, visited, immutableRootedArgs);
        }
        if (auto* PN = llvm::dyn_cast<llvm::PHINode>(V)) {
            for (unsigned i = 0; i < PN->getNumIncomingValues(); i++) {
                if (!isNonGCOrBorrowed(PN->getIncomingValue(i), {}, visited, immutableRootedArgs)) {
                    return false;
                }
            }
            return true;
        }
    } else {
        if (auto* Sel = llvm::dyn_cast<llvm::SelectInst>(V)) {
            return isNonGCOrBorrowed(Sel->getTrueValue(), rk.path, visited, immutableRootedArgs) &&
                   isNonGCOrBorrowed(Sel->getFalseValue(), rk.path, visited, immutableRootedArgs);
        }
        if (auto* PN = llvm::dyn_cast<llvm::PHINode>(V)) {
            for (unsigned i = 0; i < PN->getNumIncomingValues(); i++) {
                if (!isNonGCOrBorrowed(PN->getIncomingValue(i), rk.path, visited, immutableRootedArgs)) {
                    return false;
                }
            }
            return true;
        }
    }
    return false;
}

struct RangedAllocaInfo {
    llvm::AllocaInst* ai = nullptr;
    uint64_t allocSize = 0;
    llvm::Align align = llvm::Align(8);
    llvm::SmallVector<uint64_t, 16> ptrOffsets;
    bool needsZeroInit = true;
    uint64_t mergedOffset = 0;
    unsigned mergedFieldIdx = 0;
};

struct RangeEntry {
    llvm::AllocaInst* ai = nullptr;
    uint64_t byteOffset = 0;
    uint64_t ptrdata = 0;
    uint64_t bitmap = 0;
};

bool isPureOutputCallArg(const llvm::CallBase* CB, unsigned argIdx) {
    if (!CB) return false;
    const llvm::Function* Callee = CB->getCalledFunction();
    if (!Callee) return false;
    llvm::StringRef N = Callee->getName();
    if ((N == "__llgo2_iface_assert_cached" || N == "__llgo2_iface_assert") && argIdx == 5) {
        return true;
    }
    if ((N == "__llgo2_bytes_to_str" || N == "__llgo2_str_to_bytes" ||
         N == "__llgo2_runes_to_str" || N == "__llgo2_str_to_runes" ||
         N == "__llgo2_rune_to_str" || N == "__llgo2_str_concat" ||
         N == "__llgo2_str_concat_n") && argIdx == 0) {
        return true;
    }
    return false;
}

bool isAllocaPtrsInitedBeforeFirstSafepointInEntry(
    llvm::AllocaInst* AI,
    llvm::BasicBlock& EntryBB,
    const llvm::SmallVectorImpl<uint64_t>& ptrOffsets,
    const llvm::DataLayout& DL,
    const ModuleSafepointSummary& spSummary) {
    llvm::BitVector inited(static_cast<unsigned>(ptrOffsets.size()), false);
    auto markRange = [&](uint64_t start, uint64_t end) {
        for (size_t i = 0; i < ptrOffsets.size(); i++) {
            if (ptrOffsets[i] >= start && ptrOffsets[i] + 8 <= end) {
                inited.set(static_cast<unsigned>(i));
            }
        }
    };
    for (llvm::Instruction& I : EntryBB) {
        if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
            if (auto* MS = llvm::dyn_cast<llvm::MemSetInst>(CB)) {
                llvm::APInt off(64, 0);
                if (MS->getRawDest()->stripAndAccumulateConstantOffsets(DL, off, true) == AI) {
                    if (auto* ValC = llvm::dyn_cast<llvm::ConstantInt>(MS->getValue());
                        ValC && ValC->isZero()) {
                        if (auto* LenC = llvm::dyn_cast<llvm::ConstantInt>(MS->getLength())) {
                            uint64_t s = off.getZExtValue();
                            markRange(s, s + LenC->getZExtValue());
                            if (inited.all()) return true;
                        }
                    }
                }
                continue;
            }
            if (spSummary.isSafepointCall(CB)) {
                return inited.all();
            }
        } else if (auto* SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
            llvm::APInt off(64, 0);
            if (SI->getPointerOperand()->stripAndAccumulateConstantOffsets(DL, off, true) == AI) {
                llvm::Value* V = SI->getValueOperand();
                uint64_t s = off.getZExtValue();
                if (auto* C = llvm::dyn_cast<llvm::Constant>(V); C && C->isNullValue()) {
                    markRange(s, s + DL.getTypeStoreSize(V->getType()));
                    if (inited.all()) return true;
                } else if (!llvm::isa<llvm::UndefValue>(V) && typeContainsPointer(V->getType())) {
                    llvm::SmallVector<uint64_t, 8> vOffs;
                    collectTypePtrOffsets(DL, V->getType(), s, vOffs);
                    for (uint64_t vo : vOffs) {
                        for (size_t i = 0; i < ptrOffsets.size(); i++) {
                            if (ptrOffsets[i] == vo) {
                                inited.set(static_cast<unsigned>(i));
                            }
                        }
                    }
                    if (inited.all()) return true;
                }
            }
        }
    }
    return inited.all();
}

bool isAllocaUnneededForGC(llvm::AllocaInst* AI,
                           const llvm::DataLayout& DL,
                           const ModuleSafepointSummary& spSummary) {
    // Coroutine return out-params (`.coro.ret` in entry wrapper F, `.coro.ret_t*` in F$coro)
    // are strictly write-only-on-exit buffers: written right before StatusDone (zero safepoints
    // after write) and immediately loaded into an SSA register on return, so they never hold
    // live GC pointers across any safepoint.
    if (AI->getName().starts_with(".coro.ret") ||
        AI->getMetadata("llgo2.no_gc_root") != nullptr) {
        return true;
    }
    // Walk through GEP / BitCast / AddrSpaceCast to inspect every actual leaf use.
    llvm::SmallVector<llvm::Value*, 16> worklist;
    llvm::SmallPtrSet<const llvm::Value*, 32> seen;
    worklist.push_back(AI);
    seen.insert(AI);

    llvm::SmallVector<llvm::Instruction*, 16> memUses;
    llvm::SmallVector<llvm::LoadInst*, 8> loadUses;
    llvm::SmallVector<llvm::StoreInst*, 8> storeUses;
    llvm::SmallVector<std::pair<llvm::CallBase*, unsigned>, 8> callUses;
    bool hasNonZeroStore = false;
    bool allStoresBorrowedOrNonGC = true;
    bool hasMemCpyWrite = false;

    while (!worklist.empty()) {
        llvm::Value* cur = worklist.pop_back_val();
        for (llvm::Use& U : cur->uses()) {
            auto* UI = llvm::dyn_cast<llvm::Instruction>(U.getUser());
            if (!UI) return false;
            if (llvm::isa<llvm::GetElementPtrInst>(UI) ||
                llvm::isa<llvm::BitCastInst>(UI) ||
                llvm::isa<llvm::AddrSpaceCastInst>(UI)) {
                if (seen.insert(UI).second) worklist.push_back(UI);
                continue;
            }
            if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(UI)) {
                auto id = II->getIntrinsicID();
                if (id == llvm::Intrinsic::lifetime_start ||
                    id == llvm::Intrinsic::lifetime_end ||
                    id == llvm::Intrinsic::dbg_declare ||
                    id == llvm::Intrinsic::dbg_value) {
                    continue;
                }
                if (auto* MS = llvm::dyn_cast<llvm::MemSetInst>(II)) {
                    if (U.getOperandNo() != 0) return false;
                    memUses.push_back(MS);
                    auto* ValC = llvm::dyn_cast<llvm::ConstantInt>(MS->getValue());
                    if (!ValC || !ValC->isZero()) {
                        hasNonZeroStore = true;
                        allStoresBorrowedOrNonGC = false;
                    }
                    continue;
                }
                if (auto* MC = llvm::dyn_cast<llvm::MemTransferInst>(II)) {
                    memUses.push_back(MC);
                    if (U.getOperandNo() == 0) {
                        hasNonZeroStore = true;
                        hasMemCpyWrite = true;
                        allStoresBorrowedOrNonGC = false;
                    }
                    continue;
                }
                return false;
            }
            if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(UI)) {
                if (U.getOperandNo() != 0) return false;
                memUses.push_back(LI);
                loadUses.push_back(LI);
                continue;
            }
            if (auto* SI = llvm::dyn_cast<llvm::StoreInst>(UI)) {
                // Must be the destination pointer, never stored as a value (escaping addr).
                if (U.getOperandNo() != 1) return false;
                memUses.push_back(SI);
                storeUses.push_back(SI);
                llvm::Value* V = SI->getValueOperand();
                if (auto* C = llvm::dyn_cast<llvm::Constant>(V); !(C && C->isNullValue())) {
                    hasNonZeroStore = true;
                    if (typeContainsPointer(V->getType())) {
                        llvm::SmallVector<FieldPath, 8> paths;
                        FieldPath fp;
                        collectTypePtrPaths(V->getType(), fp, paths, 32);
                        for (const FieldPath& p : paths) {
                            llvm::SmallPtrSet<const llvm::Value*, 16> vis;
                            if (!isNonGCOrBorrowed(V, p, vis)) {
                                allStoresBorrowedOrNonGC = false;
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(UI)) {
                if (!CB->isArgOperand(&U)) return false;
                unsigned argIdx = CB->getArgOperandNo(&U);
                callUses.push_back({CB, argIdx});
                continue;
            }
            return false;
        }
    }

    // Case 0: Unused or lifetime-only alloca.
    if (memUses.empty() && callUses.empty()) return true;

    // Case 1: Pure local memory uses (no call uses), all within a single BB with no
    // safepoint between firstUse and lastUse.
    if (callUses.empty()) {
        llvm::BasicBlock* singleBB = nullptr;
        llvm::SmallPtrSet<const llvm::Instruction*, 16> useSet;
        for (llvm::Instruction* I : memUses) {
            if (!singleBB) singleBB = I->getParent();
            else if (singleBB != I->getParent()) return false;
            useSet.insert(I);
        }
        llvm::Instruction* firstUse = nullptr;
        llvm::Instruction* lastUse = nullptr;
        for (llvm::Instruction& I : *singleBB) {
            if (useSet.count(&I)) {
                if (!firstUse) firstUse = &I;
                lastUse = &I;
            }
        }
        if (!firstUse || !lastUse) return true;
        for (auto it = firstUse->getIterator(), end = lastUse->getIterator(); it != end; ++it) {
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&*it)) {
                if (spSummary.isSafepointCall(CB)) return false;
            }
        }
        return true;
    }

    // Case 2 (Rule 3a): Pure single-call output alloca (e.g. __llgo2_iface_assert_cached,
    // __llgo2_str_to_bytes, __llgo2_bytes_to_str, __llgo2_str_concat).
    // Only initialized to zero (optional), written once by OutCB, and read immediately
    // before any subsequent safepoint (either in OutCB's block after OutCB, or in an
    // immediate single-predecessor successor block before any safepoint in that block).
    if (callUses.size() == 1 && !hasNonZeroStore && !hasMemCpyWrite &&
        isPureOutputCallArg(callUses[0].first, callUses[0].second)) {
        llvm::CallBase* OutCB = callUses[0].first;
        llvm::BasicBlock* OutBB = OutCB->getParent();
        // Check whether any safepoint occurs AFTER OutCB in OutBB.
        bool spAfterOutInOutBB = false;
        llvm::SmallPtrSet<const llvm::Instruction*, 8> safeLoadsInOutBB;
        for (auto it = std::next(OutCB->getIterator()), end = OutBB->end(); it != end; ++it) {
            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&*it)) {
                if (spSummary.isSafepointCall(CB)) {
                    spAfterOutInOutBB = true;
                    break;
                }
            }
            if (auto* LI = llvm::dyn_cast<llvm::LoadInst>(&*it)) {
                safeLoadsInOutBB.insert(LI);
            }
        }
        bool allLoadsSafe = true;
        for (llvm::LoadInst* LI : loadUses) {
            if (LI->getParent() == OutBB) {
                if (!safeLoadsInOutBB.count(LI)) {
                    allLoadsSafe = false;
                    break;
                }
            } else {
                // Allow loads in an immediate single-predecessor successor of OutBB
                // as long as OutBB had no safepoint after OutCB and no safepoint precedes LI.
                if (spAfterOutInOutBB || LI->getParent()->getSinglePredecessor() != OutBB) {
                    allLoadsSafe = false;
                    break;
                }
                for (llvm::Instruction& I : *LI->getParent()) {
                    if (&I == LI) break;
                    if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        if (spSummary.isSafepointCall(CB)) {
                            allLoadsSafe = false;
                            break;
                        }
                    }
                }
                if (!allLoadsSafe) break;
            }
        }
        if (allLoadsSafe) return true;
    }

    // Case 3 (Rule 3b): All stores to AI are non-GC or caller-borrowed, and every
    // call passing AI only reads that parameter (never writes a new GC pointer into AI).
    if (allStoresBorrowedOrNonGC && !hasMemCpyWrite) {
        bool allCallsReadOnly = true;
        for (const auto& [CB, argIdx] : callUses) {
            if (!CB->onlyReadsMemory() && !CB->onlyReadsMemory(argIdx)) {
                allCallsReadOnly = false;
                break;
            }
        }
        if (allCallsReadOnly) return true;
    }

    (void)DL;
    return false;
}

struct GCHelpers {
    llvm::Function* push1Fn = nullptr;
    llvm::Function* push2Fn = nullptr;
    llvm::Function* push3Fn = nullptr;
    llvm::Function* push4Fn = nullptr;
    llvm::Function* pushR1Fn = nullptr;
    llvm::Function* pushKRFn = nullptr;
    llvm::Function* pushNZFn = nullptr;
    llvm::Function* pushNZR1Fn = nullptr;
    llvm::Function* popFn = nullptr;
    llvm::Function* topFn = nullptr;
    llvm::Function* setTopFn = nullptr;
    llvm::CallingConv::ID cc = llvm::CallingConv::C;

    void ensure(llvm::Module& M) {
        if (push1Fn) return;
        const llvm::Triple& triple = M.getTargetTriple();
        if (triple.isAArch64() || triple.getArch() == llvm::Triple::x86_64) {
            cc = llvm::CallingConv::PreserveAll;
        }
        auto& ctx = M.getContext();
        auto* voidTy = llvm::Type::getVoidTy(ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(ctx);
        auto getFn = [&](const char* name, llvm::FunctionType* fty) -> llvm::Function* {
            auto* fn = llvm::cast<llvm::Function>(M.getOrInsertFunction(name, fty).getCallee());
            fn->addFnAttr(llvm::Attribute::NoUnwind);
            fn->addFnAttr(llvm::Attribute::NoInline);
            fn->setCallingConv(cc);
            return fn;
        };
        auto* ptrVoidFT = llvm::FunctionType::get(voidTy, {ptrTy}, false);
        auto* ptrPtrFT = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
        push1Fn = getFn("__llgo2_gc_push1", ptrPtrFT);
        push2Fn = getFn("__llgo2_gc_push2", ptrPtrFT);
        push3Fn = getFn("__llgo2_gc_push3", ptrPtrFT);
        push4Fn = getFn("__llgo2_gc_push4", ptrPtrFT);
        pushR1Fn = getFn("__llgo2_gc_push_r1", llvm::FunctionType::get(ptrTy, {ptrTy, i64Ty, ptrTy, i64Ty}, false));
        pushKRFn = getFn("__llgo2_gc_push_kr", llvm::FunctionType::get(ptrTy, {ptrTy, i64Ty}, false));
        pushNZFn = getFn("__llgo2_gc_push_nz", llvm::FunctionType::get(ptrTy, {ptrTy, i64Ty}, false));
        pushNZR1Fn = getFn("__llgo2_gc_push_nz_r1", llvm::FunctionType::get(ptrTy, {ptrTy, i64Ty, ptrTy, i64Ty}, false));
        popFn = getFn("__llgo2_gc_pop", ptrVoidFT);
        topFn = getFn("__llgo2_gc_top", llvm::FunctionType::get(ptrTy, {}, false));
        setTopFn = getFn("__llgo2_gc_set_top", ptrVoidFT);
    }

    llvm::CallInst* emitCall(llvm::IRBuilder<>& b, llvm::Function* fn,
                             llvm::ArrayRef<llvm::Value*> args, const llvm::Twine& name = "") const {
        auto* ci = b.CreateCall(fn, args, name);
        ci->setCallingConv(cc);
        return ci;
    }
};

void lowerFunctionGCFrame(llvm::Function& F,
                          GCHelpers& helpers,
                          const ModuleSafepointSummary& spSummary) {
    llvm::Module& M = *F.getParent();
    llvm::LLVMContext& ctx = M.getContext();
    const llvm::DataLayout& DL = M.getDataLayout();

    const bool hasReturnsTwice = F.callsFunctionThatReturnsTwice();

    // Stage 3B: `$coro` functions receive `&__llgo2_tls` (offset 0 == gc_frame)
    // as a tagged `llgo2-tls` parameter. Only reuse it if it is still live after
    // optimization (otherwise DAE may have replaced callers' argument with poison).
    // For functions calling setjmp/returns_twice, avoid holding `&__llgo2_tls` in an
    // SSA register across setjmp/longjmp; spill `gcSlotPtr` into volatile `lpadGcSlotAI`.
    llvm::Value* coroTlsArg = hasReturnsTwice ? nullptr : findCoroTlsArg(F, /*requireLiveUse=*/true);
    if (coroTlsArg) {
        replaceTlsPtrCalls(F, [&](llvm::CallInst*) -> llvm::Value* { return coroTlsArg; });
    }

    // 1. Collect all safepoint calls and DWARF EH landingpads.
    llvm::SmallVector<llvm::CallBase*, 16> safepoints;
    llvm::SmallPtrSet<const llvm::CallBase*, 16> safepointSet;
    llvm::SmallVector<llvm::LandingPadInst*, 4> lpads;
    for (llvm::BasicBlock& BB : F) {
        for (llvm::Instruction& I : BB) {
            if (auto* LP = llvm::dyn_cast<llvm::LandingPadInst>(&I)) {
                lpads.push_back(LP);
            } else if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                if (spSummary.isSafepointCall(CB)) {
                    safepoints.push_back(CB);
                    safepointSet.insert(CB);
                }
            }
        }
    }
    if (safepoints.empty() && lpads.empty()) {
        return;
    }

    auto makeFnDebugLoc = [&]() -> llvm::DebugLoc {
        if (auto* SP = F.getSubprogram()) {
            return llvm::DILocation::get(ctx, SP->getLine(), 0, SP);
        }
        return llvm::DebugLoc();
    };
    llvm::DebugLoc fnDL = makeFnDebugLoc();
    auto locFor = [&](const llvm::Instruction* I) -> llvm::DebugLoc {
        if (!F.getSubprogram()) return llvm::DebugLoc();
        if (I && I->getDebugLoc()) return I->getDebugLoc();
        return fnDL;
    };

    llvm::SmallPtrSet<const llvm::Argument*, 2> immutableRootedArgs;
    collectImmutableRootedArgs(F, immutableRootedArgs);

    // 2. Collect surviving pointer-containing stack AllocaInsts (to be merged into
    //    one contiguous gc.allocas struct in step 9 so almost all functions have R <= 1).
    llvm::SmallVector<RangedAllocaInfo, 8> rangedAllocas;
    if (!safepoints.empty()) {
        llvm::BasicBlock& entryBB = F.getEntryBlock();
        for (llvm::Instruction& I : entryBB) {
            auto* AI = llvm::dyn_cast<llvm::AllocaInst>(&I);
            if (!AI || AI->isArrayAllocation()) continue;
            llvm::StringRef aname = AI->getName();
            if (aname.starts_with(".eh.catch") || aname.starts_with(".panic.frame") ||
                aname.starts_with("gc.frame") || aname.starts_with("gc.allocas")) {
                continue;
            }
            llvm::Type* ATy = AI->getAllocatedType();
            if (!ATy || !ATy->isSized() || !typeContainsPointer(ATy)) continue;
            if (AI->getName().starts_with(".coro.ret") ||
                AI->getMetadata("llgo2.no_gc_root") != nullptr) {
                continue;
            }
            if (!hasReturnsTwice && isAllocaUnneededForGC(AI, DL, spSummary)) continue;

            llvm::SmallVector<uint64_t, 16> offsets;
            collectTypePtrOffsets(DL, ATy, 0, offsets);
            if (offsets.empty()) continue;

            std::sort(offsets.begin(), offsets.end());
            offsets.erase(std::unique(offsets.begin(), offsets.end()), offsets.end());

            RangedAllocaInfo info;
            info.ai = AI;
            info.allocSize = DL.getTypeAllocSize(ATy);
            info.align = std::max(AI->getAlign(), DL.getABITypeAlign(ATy));
            info.needsZeroInit = !isAllocaPtrsInitedBeforeFirstSafepointInEntry(AI, entryBB, offsets, DL, spSummary);
            info.ptrOffsets = std::move(offsets);
            rangedAllocas.push_back(std::move(info));
        }
    }

    // 3. Collect candidate SSA RootVars (excluding non-GC origins & borrowed caller args).
    std::unique_ptr<llvm::DominatorTree> DT;
    if (!safepoints.empty()) {
        DT = std::make_unique<llvm::DominatorTree>(F);
    }
    std::vector<RootKey> roots;
    std::unordered_map<RootKey, uint32_t, RootKeyHash> rootMap;
    llvm::DenseMap<const llvm::Instruction*, llvm::SmallVector<uint32_t, 2>> defRoots;

    auto getOrAddRoot = [&](llvm::Value* V, const FieldPath& path) -> int32_t {
        RootKey rk = unwrapLeaf(V, path, DT.get());
        if (!rk.val || !llvm::isa<llvm::Instruction>(rk.val) || llvm::isa<llvm::LandingPadInst>(rk.val)) return -1;
        if (auto it = rootMap.find(rk); it != rootMap.end()) {
            return static_cast<int32_t>(it->second);
        }
        llvm::SmallPtrSet<const llvm::Value*, 16> visited;
        if (isNonGCOrBorrowed(rk.val, rk.path, visited, &immutableRootedArgs)) {
            return -1;
        }
        uint32_t id = static_cast<uint32_t>(roots.size());
        roots.push_back(rk);
        rootMap.emplace(roots.back(), id);
        defRoots[llvm::cast<llvm::Instruction>(rk.val)].push_back(id);
        return static_cast<int32_t>(id);
    };

    auto collectValueRoots = [&](llvm::Value* V, llvm::SmallVectorImpl<uint32_t>& out) {
        if (!V || !typeContainsPointer(V->getType())) return;
        llvm::SmallVector<FieldPath, 8> paths;
        FieldPath cur;
        collectTypePtrPaths(V->getType(), cur, paths, 64);
        for (const FieldPath& p : paths) {
            int32_t id = getOrAddRoot(V, p);
            if (id >= 0) {
                uint32_t uid = static_cast<uint32_t>(id);
                if (std::find(out.begin(), out.end(), uid) == out.end()) {
                    out.push_back(uid);
                }
            }
        }
    };

    std::vector<llvm::BasicBlock*> blocks;
    llvm::DenseMap<const llvm::BasicBlock*, uint32_t> bbIdx;
    llvm::DenseMap<const llvm::Instruction*, llvm::SmallVector<uint32_t, 4>> useRoots;
    std::vector<llvm::SmallVector<uint32_t, 4>> phiPredUses;

    if (!safepoints.empty()) {
        for (llvm::BasicBlock& BB : F) {
            bbIdx[&BB] = static_cast<uint32_t>(blocks.size());
            blocks.push_back(&BB);
        }
        phiPredUses.resize(blocks.size());
        for (llvm::BasicBlock* BB : blocks) {
            for (llvm::Instruction& I : *BB) {
                if (auto* PN = llvm::dyn_cast<llvm::PHINode>(&I)) {
                    if (!typeContainsPointer(PN->getType())) continue;
                    for (unsigned i = 0; i < PN->getNumIncomingValues(); i++) {
                        llvm::BasicBlock* pred = PN->getIncomingBlock(i);
                        auto pit = bbIdx.find(pred);
                        if (pit == bbIdx.end()) continue;
                        collectValueRoots(PN->getIncomingValue(i), phiPredUses[pit->second]);
                    }
                    continue;
                }
                if (llvm::isa<llvm::PtrToIntInst>(&I)) {
                    // Go spec: converting unsafe.Pointer -> uintptr does not keep the
                    // target object alive across GC safepoints, even if LLVM sinks
                    // `ptrtoint` past a runtime.GC() call at -O2/-O3.
                    continue;
                }
                llvm::SmallVector<uint32_t, 4> ulist;
                if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                    // Only call arguments can be GC heap pointers; never root the
                    // called function code pointer (getCalledOperand()).
                    for (llvm::Value* Arg : CB->args()) {
                        collectValueRoots(Arg, ulist);
                    }
                } else {
                    for (llvm::Use& U : I.operands()) {
                        collectValueRoots(U.get(), ulist);
                    }
                }
                if (!ulist.empty()) {
                    useRoots[&I] = std::move(ulist);
                }
            }
        }
    }

    const uint32_t numRoots = static_cast<uint32_t>(roots.size());
    llvm::BitVector activeRoots(numRoots, false);
    llvm::DenseMap<const llvm::CallBase*, llvm::BitVector> liveAtSafepoint;
    llvm::DenseMap<const llvm::Instruction*, llvm::BitVector> liveAfterDef;
    llvm::DenseMap<const llvm::BasicBlock*, llvm::BitVector> liveAfterPhis;
    llvm::DenseMap<const llvm::BasicBlock*, llvm::BitVector> liveInMap;

    if (numRoots > 0 && !safepoints.empty()) {
        // 4. Standard backward liveness fixpoint over CFG.
        const uint32_t numBBs = static_cast<uint32_t>(blocks.size());
        std::vector<llvm::BitVector> liveIn(numBBs, llvm::BitVector(numRoots, false));
        std::vector<llvm::BitVector> liveOut(numBBs, llvm::BitVector(numRoots, false));

        // Precompute per-block summary (gen, kill) for fast convergence.
        std::vector<llvm::BitVector> bbUse(numBBs, llvm::BitVector(numRoots, false));
        std::vector<llvm::BitVector> bbDef(numBBs, llvm::BitVector(numRoots, false));
        for (uint32_t bi = 0; bi < numBBs; bi++) {
            llvm::BasicBlock* BB = blocks[bi];
            llvm::BitVector live(numRoots, false);
            for (uint32_t r : phiPredUses[bi]) live.set(r);
            for (auto it = BB->rbegin(), end = BB->rend(); it != end; ++it) {
                llvm::Instruction& I = *it;
                if (llvm::isa<llvm::PHINode>(&I)) continue;
                if (auto dit = defRoots.find(&I); dit != defRoots.end()) {
                    for (uint32_t r : dit->second) {
                        live.reset(r);
                        bbDef[bi].set(r);
                    }
                }
                if (auto uit = useRoots.find(&I); uit != useRoots.end()) {
                    for (uint32_t r : uit->second) live.set(r);
                }
            }
            for (llvm::PHINode& PN : BB->phis()) {
                if (auto dit = defRoots.find(&PN); dit != defRoots.end()) {
                    for (uint32_t r : dit->second) {
                        live.reset(r);
                        bbDef[bi].set(r);
                    }
                }
            }
            bbUse[bi] = live;
        }

        bool changed = true;
        while (changed) {
            changed = false;
            for (int bi = static_cast<int>(numBBs) - 1; bi >= 0; bi--) {
                llvm::BasicBlock* BB = blocks[bi];
                llvm::BitVector out(numRoots, false);
                for (llvm::BasicBlock* Succ : llvm::successors(BB)) {
                    out |= liveIn[bbIdx[Succ]];
                }
                llvm::BitVector in = out;
                in.reset(bbDef[bi]);
                in |= bbUse[bi];
                if (in != liveIn[bi] || out != liveOut[bi]) {
                    liveIn[bi] = std::move(in);
                    liveOut[bi] = std::move(out);
                    changed = true;
                }
            }
        }

        for (uint32_t bi = 0; bi < numBBs; bi++) {
            liveInMap[blocks[bi]] = liveIn[bi];
        }

        // Exact instruction-level backward replay to snapshot liveAtSafepoint[CB]
        // (including borrowed-param caller contract: arguments of CB are live DURING CB!)
        // and liveAfterDef[I] for sound definition-site interference coloring.
        for (uint32_t bi = 0; bi < numBBs; bi++) {
            llvm::BasicBlock* BB = blocks[bi];
            llvm::BitVector live = liveOut[bi];
            for (uint32_t r : phiPredUses[bi]) live.set(r);

            for (auto it = BB->rbegin(), end = BB->rend(); it != end; ++it) {
                llvm::Instruction& I = *it;
                if (llvm::isa<llvm::PHINode>(&I)) continue;

                bool isDef = (defRoots.count(&I) != 0);
                bool isSP = false;
                const llvm::CallBase* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                if (CB && safepointSet.count(CB)) isSP = true;

                if (isDef && !llvm::isa<llvm::InvokeInst>(&I)) {
                    liveAfterDef[&I] = live;
                }
                if (auto dit = defRoots.find(&I); dit != defRoots.end()) {
                    for (uint32_t r : dit->second) live.reset(r);
                }
                if (auto uit = useRoots.find(&I); uit != useRoots.end()) {
                    for (uint32_t r : uit->second) live.set(r);
                }
                if (isSP) {
                    // Snapshot AFTER removing CB's return value and AFTER adding CB's arguments:
                    // guarantees caller roots all pointer arguments across CB!
                    liveAtSafepoint[CB] = live;
                    activeRoots |= live;
                }
            }
            liveAfterPhis[BB] = live;
        }
    }

    // 5. Fast exit if zero active SSA roots and zero ranged allocas!
    if (activeRoots.none() && rangedAllocas.empty()) {
        if (!lpads.empty()) {
            // Function has defer/landingpad but needs no gcframe of its own:
            // save caller's __llgo2_tls_gc_frame at entry and restore at each landingpad
            // so unwinding past callees with gcframes never leaves dangling stack pointers!
            helpers.ensure(M);
            llvm::BasicBlock& entryBB = F.getEntryBlock();
            llvm::IRBuilder<> eb(&entryBB, entryBB.getFirstInsertionPt());
            if (fnDL) eb.SetCurrentDebugLocation(fnDL);
            llvm::Value* savedTop = helpers.emitCall(eb, helpers.topFn, {}, "gc.saved.top");
            for (llvm::LandingPadInst* LP : lpads) {
                llvm::IRBuilder<> lb(LP->getNextNode());
                if (auto dl = locFor(LP)) lb.SetCurrentDebugLocation(dl);
                helpers.emitCall(lb, helpers.setTopFn, {savedTop});
            }
        }
        return;
    }

    // 6. Compact active SSA roots -> build interference graph -> greedy graph coloring into K slots.
    std::vector<uint32_t> activeList;
    std::vector<int32_t> rootToActive(numRoots, -1);
    for (uint32_t r = 0; r < numRoots; r++) {
        if (activeRoots.test(r)) {
            rootToActive[r] = static_cast<int32_t>(activeList.size());
            activeList.push_back(r);
        }
    }
    const uint32_t numActive = static_cast<uint32_t>(activeList.size());
    std::vector<llvm::BitVector> adj(numActive, llvm::BitVector(numActive, false));

    auto addClique = [&](const llvm::BitVector& bv) {
        llvm::SmallVector<uint32_t, 16> members;
        for (int r = bv.find_first(); r >= 0; r = bv.find_next(r)) {
            int32_t ai = rootToActive[r];
            if (ai >= 0) members.push_back(static_cast<uint32_t>(ai));
        }
        for (size_t i = 0; i < members.size(); i++) {
            for (size_t j = i + 1; j < members.size(); j++) {
                adj[members[i]].set(members[j]);
                adj[members[j]].set(members[i]);
            }
        }
    };

    auto addStar = [&](uint32_t ai, const llvm::BitVector& bv) {
        for (int r = bv.find_first(); r >= 0; r = bv.find_next(r)) {
            int32_t bi = rootToActive[r];
            if (bi >= 0 && static_cast<uint32_t>(bi) != ai) {
                adj[ai].set(static_cast<uint32_t>(bi));
                adj[bi].set(ai);
            }
        }
    };

    // Interference 1: simultaneously live at any safepoint.
    for (llvm::CallBase* CB : safepoints) {
        if (auto it = liveAtSafepoint.find(CB); it != liveAtSafepoint.end()) {
            addClique(it->second);
        }
    }
    // Interference 2: live immediately after any active root's definition point
    // (guarantees definition-site store hoisting never clobbers another live root!).
    for (uint32_t ai = 0; ai < numActive; ai++) {
        auto* DefI = llvm::cast<llvm::Instruction>(roots[activeList[ai]].val);
        if (auto* PN = llvm::dyn_cast<llvm::PHINode>(DefI)) {
            if (auto it = liveAfterPhis.find(PN->getParent()); it != liveAfterPhis.end()) {
                addStar(ai, it->second);
            }
        } else if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(DefI)) {
            if (auto it = liveInMap.find(II->getNormalDest()); it != liveInMap.end()) {
                addStar(ai, it->second);
            }
        } else if (auto it = liveAfterDef.find(DefI); it != liveAfterDef.end()) {
            addStar(ai, it->second);
        }
    }

    // Order vertices by descending degree (Welsh-Powell greedy coloring).
    std::vector<uint32_t> order(numActive);
    for (uint32_t i = 0; i < numActive; i++) order[i] = i;
    std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        return adj[a].count() > adj[b].count();
    });
    std::vector<uint32_t> color(numActive, 0);
    std::vector<bool> colored(numActive, false);
    uint32_t K = 0;
    llvm::BitVector usedColors;
    for (uint32_t u : order) {
        usedColors.clear();
        usedColors.resize(K + 1, false);
        for (int v = adj[u].find_first(); v >= 0; v = adj[u].find_next(v)) {
            if (colored[v]) usedColors.set(color[v]);
        }
        uint32_t c = 0;
        while (c < K && usedColors.test(c)) c++;
        color[u] = c;
        colored[u] = true;
        if (c + 1 > K) K = c + 1;
    }

    // 7. Split any critical NormalDest edges for InvokeInsts defining active roots BEFORE
    //    running forward dead-slot analysis so CFG is final.
    llvm::DenseMap<llvm::InvokeInst*, llvm::BasicBlock*> invokeStoreBB;
    for (uint32_t ai = 0; ai < numActive; ai++) {
        auto* II = llvm::dyn_cast<llvm::InvokeInst>(roots[activeList[ai]].val);
        if (!II || invokeStoreBB.count(II)) continue;
        llvm::BasicBlock* Norm = II->getNormalDest();
        if (Norm->getSinglePredecessor() == II->getParent()) {
            invokeStoreBB[II] = Norm;
        } else {
            auto* Bridge = llvm::BasicBlock::Create(ctx, "gc.inv.root", &F, Norm);
            II->setNormalDest(Bridge);
            for (llvm::PHINode& PN : Norm->phis()) {
                PN.replaceIncomingBlockWith(II->getParent(), Bridge);
            }
            llvm::IRBuilder<> bb(Bridge);
            if (auto dl = locFor(II)) bb.SetCurrentDebugLocation(dl);
            bb.CreateBr(Norm);
            invokeStoreBB[II] = Bridge;
        }
    }

    // 8. Forward dataflow analysis for exact zero-false-retention dead-slot nulling.
    //    Tracks which of the K slots may currently hold a non-null pointer; emits
    //    `store ptr null` before a safepoint CB ONLY for slots that are dirty AND dead at CB!
    llvm::DenseMap<const llvm::CallBase*, llvm::BitVector> nullSlotsBefore;
    if (K > 0) {
        std::vector<llvm::BasicBlock*> fblocks;
        llvm::DenseMap<const llvm::BasicBlock*, uint32_t> fbbIdx;
        for (llvm::BasicBlock& BB : F) {
            fbbIdx[&BB] = static_cast<uint32_t>(fblocks.size());
            fblocks.push_back(&BB);
        }
        const uint32_t nFB = static_cast<uint32_t>(fblocks.size());

        // Map each block/instruction to the colors it stores.
        llvm::DenseMap<const llvm::BasicBlock*, llvm::BitVector> phiStoreColors;
        llvm::DenseMap<const llvm::BasicBlock*, llvm::BitVector> invStoreColors;
        llvm::DenseMap<const llvm::Instruction*, llvm::BitVector> instStoreColors;
        for (uint32_t ai = 0; ai < numActive; ai++) {
            uint32_t c = color[ai];
            auto* DefI = llvm::cast<llvm::Instruction>(roots[activeList[ai]].val);
            if (auto* PN = llvm::dyn_cast<llvm::PHINode>(DefI)) {
                auto& bv = phiStoreColors[PN->getParent()];
                if (bv.size() < K) bv.resize(K, false);
                bv.set(c);
            } else if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(DefI)) {
                llvm::BasicBlock* SB = invokeStoreBB[II];
                auto& bv = invStoreColors[SB];
                if (bv.size() < K) bv.resize(K, false);
                bv.set(c);
            } else {
                auto& bv = instStoreColors[DefI];
                if (bv.size() < K) bv.resize(K, false);
                bv.set(c);
            }
        }

        // Precompute liveColors[CB] for each safepoint CB.
        llvm::DenseMap<const llvm::CallBase*, llvm::BitVector> liveColors;
        for (llvm::CallBase* CB : safepoints) {
            llvm::BitVector lc(K, false);
            if (auto it = liveAtSafepoint.find(CB); it != liveAtSafepoint.end()) {
                for (int r = it->second.find_first(); r >= 0; r = it->second.find_next(r)) {
                    int32_t ai = rootToActive[r];
                    if (ai >= 0) lc.set(color[ai]);
                }
            }
            liveColors[CB] = std::move(lc);
        }

        std::vector<llvm::BitVector> dirtyIn(nFB, llvm::BitVector(K, false));
        std::vector<llvm::BitVector> dirtyOut(nFB, llvm::BitVector(K, false));
        bool dchanged = true;
        while (dchanged) {
            dchanged = false;
            for (uint32_t bi = 0; bi < nFB; bi++) {
                llvm::BasicBlock* BB = fblocks[bi];
                llvm::BitVector in(K, false);
                if (bi != 0) {
                    for (llvm::BasicBlock* Pred : llvm::predecessors(BB)) {
                        in |= dirtyOut[fbbIdx[Pred]];
                    }
                }
                llvm::BitVector cur = in;
                if (auto it = invStoreColors.find(BB); it != invStoreColors.end()) cur |= it->second;
                if (auto it = phiStoreColors.find(BB); it != phiStoreColors.end()) cur |= it->second;
                for (llvm::Instruction& I : *BB) {
                    if (llvm::isa<llvm::PHINode>(&I)) continue;
                    if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        if (safepointSet.count(CB)) {
                            const llvm::Function* Callee = CB->getCalledFunction();
                            bool skipNull = (Callee && Callee->doesNotReturn());
                            if (!skipNull) {
                                // Dead dirty slots will be nulled before CB, leaving only liveColors[CB] dirty.
                                cur &= liveColors[CB];
                            }
                        }
                    }
                    if (auto it = instStoreColors.find(&I); it != instStoreColors.end()) {
                        cur |= it->second;
                    }
                }
                if (in != dirtyIn[bi] || cur != dirtyOut[bi]) {
                    dirtyIn[bi] = std::move(in);
                    dirtyOut[bi] = std::move(cur);
                    dchanged = true;
                }
            }
        }

        // Compute exact slots to null right before each safepoint CB.
        for (uint32_t bi = 0; bi < nFB; bi++) {
            llvm::BasicBlock* BB = fblocks[bi];
            llvm::BitVector cur = dirtyIn[bi];
            if (auto it = invStoreColors.find(BB); it != invStoreColors.end()) cur |= it->second;
            if (auto it = phiStoreColors.find(BB); it != phiStoreColors.end()) cur |= it->second;
            for (llvm::Instruction& I : *BB) {
                if (llvm::isa<llvm::PHINode>(&I)) continue;
                if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                    if (safepointSet.count(CB)) {
                        const llvm::Function* Callee = CB->getCalledFunction();
                        bool skipNull = (Callee && Callee->doesNotReturn());
                        if (!skipNull) {
                            const llvm::BitVector& lc = liveColors[CB];
                            llvm::BitVector toNull = cur;
                            toNull.reset(lc);
                            if (toNull.any()) {
                                nullSlotsBefore[CB] = toNull;
                            }
                            cur &= lc;
                        }
                    }
                }
                if (auto it = instStoreColors.find(&I); it != instStoreColors.end()) {
                    cur |= it->second;
                }
            }
        }
    }

    // 9. Merge surviving ranged allocas into one contiguous gc.allocas struct (if >= 2)
    //    so almost every function needs at most R == 1 range root, then emit gc.frame!
    helpers.ensure(M);
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
    auto* i8Ty = llvm::Type::getInt8Ty(ctx);
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);

    llvm::BasicBlock& entryBB = F.getEntryBlock();
    llvm::IRBuilder<> allocaB(&entryBB, entryBB.begin());
    if (fnDL) allocaB.SetCurrentDebugLocation(fnDL);

    llvm::SmallVector<RangeEntry, 4> ranges;
    llvm::SmallVector<uint64_t, 16> zeroPtrOffsets;
    llvm::SmallVector<std::pair<llvm::Value*, std::pair<uint64_t, llvm::Align>>, 8> zeroFallbackMemsets;
    llvm::AllocaInst* rootBaseAIForZero = nullptr;
    llvm::Instruction* lastInsertedGEP = nullptr;

    if (!rangedAllocas.empty()) {
        auto zeroAndEraseLifetimeIntrinsics = [&](const RangedAllocaInfo& ra) {
            llvm::SmallVector<llvm::Instruction*, 4> dead;
            for (llvm::User* U : ra.ai->users()) {
                if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(U)) {
                    auto id = II->getIntrinsicID();
                    if (id == llvm::Intrinsic::lifetime_end) {
                        llvm::IRBuilder<> zb(II);
                        if (auto dl = locFor(II)) zb.SetCurrentDebugLocation(dl);
                        llvm::Type* aty = ra.ai->getAllocatedType();
                        if (ra.allocSize <= 32 && aty->isSized()) {
                            zb.CreateStore(llvm::Constant::getNullValue(aty), ra.ai);
                        } else {
                            zb.CreateMemSet(ra.ai, zb.getInt8(0), zb.getInt64(ra.allocSize), ra.align);
                        }
                        dead.push_back(II);
                    } else if (id == llvm::Intrinsic::lifetime_start) {
                        dead.push_back(II);
                    }
                }
            }
            for (llvm::Instruction* D : dead) D->eraseFromParent();
        };

        llvm::AllocaInst* rootBaseAI = nullptr;
        llvm::SmallVector<uint64_t, 32> allOffsets;
        if (rangedAllocas.size() == 1) {
            auto& ra = rangedAllocas[0];
            zeroAndEraseLifetimeIntrinsics(ra);
            // Hoist static entry alloca to entryBB start so it always dominates
            // zero-init and gc_push_r1 even if another instruction preceded it.
            ra.ai->moveBefore(entryBB, entryBB.begin());
            rootBaseAI = ra.ai;
            allOffsets.assign(ra.ptrOffsets.begin(), ra.ptrOffsets.end());
            if (ra.needsZeroInit) {
                if (ra.ptrOffsets.size() <= 8) {
                    zeroPtrOffsets.assign(ra.ptrOffsets.begin(), ra.ptrOffsets.end());
                } else {
                    zeroFallbackMemsets.push_back({ra.ai, {ra.allocSize, ra.align}});
                }
            }
        } else {
            llvm::SmallVector<llvm::Type*, 16> fields;
            uint64_t curOff = 0;
            llvm::Align maxAlign(8);
            for (auto& ra : rangedAllocas) {
                uint64_t reqA = std::max<uint64_t>(8u, ra.align.value());
                if (llvm::Align(reqA) > maxAlign) maxAlign = llvm::Align(reqA);
                uint64_t alignedOff = llvm::alignTo(curOff, reqA);
                if (alignedOff > curOff) {
                    fields.push_back(llvm::ArrayType::get(i8Ty, alignedOff - curOff));
                    curOff = alignedOff;
                }
                ra.mergedOffset = curOff;
                ra.mergedFieldIdx = static_cast<unsigned>(fields.size());
                fields.push_back(ra.ai->getAllocatedType());
                curOff += ra.allocSize;
            }
            auto* mergedTy = llvm::StructType::get(ctx, fields, /*isPacked=*/true);
            auto* mergedAI = allocaB.CreateAlloca(mergedTy, nullptr, "gc.allocas");
            mergedAI->setAlignment(maxAlign);
            rootBaseAI = mergedAI;

            llvm::SmallVector<llvm::Value*, 8> fieldPtrs;
            fieldPtrs.reserve(rangedAllocas.size());
            // Erase lifetime intrinsics on merged allocas BEFORE taking gepPt so
            // gepPt can never point at an erased lifetime.start instruction.
            for (auto& ra : rangedAllocas) {
                zeroAndEraseLifetimeIntrinsics(ra);
            }
            // Keep all static entry allocas contiguous at the top of entryBB by placing
            // the field GEPs right after the last leading entry AllocaInst.
            auto gepPt = entryBB.begin();
            while (gepPt != entryBB.end() && llvm::isa<llvm::AllocaInst>(&*gepPt)) {
                ++gepPt;
            }
            llvm::IRBuilder<> gepB(&entryBB, gepPt);
            if (fnDL) gepB.SetCurrentDebugLocation(fnDL);
            size_t totalNeedZeroPtrs = 0;
            for (auto& ra : rangedAllocas) {
                llvm::Value* fptr = gepB.CreateStructGEP(mergedTy, mergedAI, ra.mergedFieldIdx);
                if (auto* fInst = llvm::dyn_cast<llvm::Instruction>(fptr)) {
                    lastInsertedGEP = fInst;
                }
                ra.ai->replaceAllUsesWith(fptr);
                ra.ai->eraseFromParent();
                ra.ai = nullptr;
                fieldPtrs.push_back(fptr);
                for (uint64_t pOff : ra.ptrOffsets) {
                    allOffsets.push_back(ra.mergedOffset + pOff);
                }
                if (ra.needsZeroInit) {
                    totalNeedZeroPtrs += ra.ptrOffsets.size();
                }
            }
            if (totalNeedZeroPtrs <= 10) {
                for (const auto& ra : rangedAllocas) {
                    if (!ra.needsZeroInit) continue;
                    for (uint64_t pOff : ra.ptrOffsets) {
                        zeroPtrOffsets.push_back(ra.mergedOffset + pOff);
                    }
                }
            } else {
                for (size_t i = 0; i < rangedAllocas.size(); i++) {
                    if (!rangedAllocas[i].needsZeroInit) continue;
                    if (rangedAllocas[i].ptrOffsets.size() <= 4) {
                        for (uint64_t pOff : rangedAllocas[i].ptrOffsets) {
                            zeroPtrOffsets.push_back(rangedAllocas[i].mergedOffset + pOff);
                        }
                    } else {
                        zeroFallbackMemsets.push_back({fieldPtrs[i], {rangedAllocas[i].allocSize, rangedAllocas[i].align}});
                    }
                }
            }
        }
        rootBaseAIForZero = rootBaseAI;

        std::sort(allOffsets.begin(), allOffsets.end());
        allOffsets.erase(std::unique(allOffsets.begin(), allOffsets.end()), allOffsets.end());
        size_t idx = 0;
        while (idx < allOffsets.size()) {
            uint64_t chunkBase = (allOffsets[idx] / 512u) * 512u;
            uint64_t bm = 0;
            uint64_t maxEnd = 0;
            while (idx < allOffsets.size() && allOffsets[idx] < chunkBase + 512u) {
                uint64_t rel = allOffsets[idx] - chunkBase;
                uint64_t word = rel >> 3;
                if (word < 64u) {
                    bm |= (1ULL << word);
                    uint64_t endB = (word + 1u) << 3;
                    if (endB > maxEnd) maxEnd = endB;
                }
                idx++;
            }
            if (bm != 0 && maxEnd > 0) {
                ranges.push_back(RangeEntry{rootBaseAI, chunkBase, maxEnd, bm});
            }
        }
    }

    const uint32_t R = static_cast<uint32_t>(ranges.size());
    auto* rangeStructTy = llvm::StructType::get(ctx, {ptrTy, i64Ty, i64Ty});
    auto* slotsArrTy = llvm::ArrayType::get(ptrTy, K);
    auto* rangesArrTy = llvm::ArrayType::get(rangeStructTy, R);
    llvm::StructType* frameTy = (R > 0)
        ? llvm::StructType::get(ctx, {ptrTy, i32Ty, i32Ty, slotsArrTy, rangesArrTy})
        : llvm::StructType::get(ctx, {ptrTy, i32Ty, i32Ty, slotsArrTy});

    // Clear `tail` and `musttail` on every CallInst in F because F now owns a stack
    // shadow frame that must stay alive across calls and be popped before return.
    for (llvm::BasicBlock& BB : F) {
        for (llvm::Instruction& I : BB) {
            if (auto* CI = llvm::dyn_cast<llvm::CallInst>(&I)) {
                if (CI->isTailCall() || CI->isMustTailCall()) {
                    CI->setTailCallKind(llvm::CallInst::TCK_None);
                }
            }
        }
    }

    // Place gc.frame alloca at entry start, and emit init/push right after all static entry allocas.
    allocaB.SetInsertPoint(&entryBB, entryBB.begin());
    llvm::AllocaInst* frameAI = allocaB.CreateAlloca(frameTy, nullptr, "gc.frame");
    frameAI->setAlignment(llvm::Align(8));

    // Find insertion point right after all static entry allocas, merged GEPs, and dbg intrinsics.
    llvm::BasicBlock::iterator initPt = entryBB.begin();
    if (lastInsertedGEP) {
        initPt = std::next(lastInsertedGEP->getIterator());
    } else {
        while (initPt != entryBB.end() &&
               (llvm::isa<llvm::AllocaInst>(&*initPt) ||
                llvm::isa<llvm::DbgInfoIntrinsic>(&*initPt))) {
            ++initPt;
        }
    }
    llvm::IRBuilder<> eb(&entryBB, initPt);
    if (fnDL) eb.SetCurrentDebugLocation(fnDL);

    // Zero-initialize ONLY the uninitialized pointer words of surviving stack allocas
    // (avoids calling bzero/memset on large non-pointer struct buffers).
    if (rootBaseAIForZero && !zeroPtrOffsets.empty()) {
        auto* nullP = llvm::ConstantPointerNull::get(ptrTy);
        for (uint64_t off : zeroPtrOffsets) {
            llvm::Value* p = rootBaseAIForZero;
            if (off > 0) {
                p = eb.CreateInBoundsGEP(i8Ty, rootBaseAIForZero, llvm::ConstantInt::get(i64Ty, off));
            }
            auto* st = eb.CreateStore(nullP, p);
            st->setAlignment(llvm::Align(8));
        }
    }
    for (const auto& [dstPtr, szAlign] : zeroFallbackMemsets) {
        eb.CreateMemSet(dstPtr, llvm::ConstantInt::get(i8Ty, 0),
                        llvm::ConstantInt::get(i64Ty, szAlign.first), szAlign.second);
    }

    auto getSlotPtr = [&](llvm::IRBuilder<>& b, uint32_t c) -> llvm::Value* {
        llvm::Value* idx[3] = {b.getInt32(0), b.getInt32(3), b.getInt32(c)};
        return b.CreateInBoundsGEP(frameTy, frameAI, idx);
    };
    auto* nullPtr = llvm::ConstantPointerNull::get(ptrTy);

    // 9b. Fast-path shrink-wrapping (lazy gc_push / conditional gc_pop):
    //     When F has a fast-path ReturnInst reachable from entryBB without crossing ANY
    //     active safepoint (e.g. (*callContext).Err, Execution.poll, maps.(*Iter).Next,
    //     sync.(*WaitGroup).Add), avoid calling gc_push* / gc_pop (and dyld _tlv_get_addr)
    //     on the fast path. Supports DWARF EH functions (!lpads.empty()) safely by
    //     handling LandingPadInst restore and ResumeInst pop with volatile gc.slot.ptr.
    bool useLazyPush = false;
    llvm::SmallPtrSet<const llvm::CallBase*, 16> activeSPSet;
    llvm::SmallPtrSet<const llvm::CallBase*, 16> scopedPushPopCB;
    llvm::DenseMap<const llvm::CallBase*, std::pair<bool, bool>> lazyPushAtCB; // (mayPushed, mustPushed)
    llvm::SmallPtrSet<const llvm::CallBase*, 16> lazyMayPushedCB;
    llvm::SmallVector<std::tuple<llvm::ReturnInst*, bool, bool>, 8> lazyRetInfo;
    llvm::SmallVector<std::tuple<llvm::ResumeInst*, bool, bool>, 4> lazyResumeInfo;
    llvm::SmallVector<std::pair<llvm::LandingPadInst*, bool>, 4> lazyLpadInfo;
    llvm::SmallVector<llvm::CallInst*, 8> lazyTlsReuse;
    llvm::DenseMap<const llvm::CallBase*, uint16_t> lazyDirtyBeforeCB;
    if (!hasReturnsTwice && K <= 16 && R <= 1) {
        for (llvm::CallBase* CB : safepoints) {
            bool hasLive = (R > 0);
            if (!hasLive) {
                if (auto it = liveAtSafepoint.find(CB); it != liveAtSafepoint.end() && it->second.any()) {
                    hasLive = true;
                }
            }
            if (hasLive) {
                activeSPSet.insert(CB);
            }
        }
        if (!activeSPSet.empty()) {
            // Check whether any ReturnInst is reachable from entryBB via normal flow
            // with zero active safepoints.
            llvm::SmallPtrSet<const llvm::BasicBlock*, 16> fastVis;
            llvm::SmallVector<llvm::BasicBlock*, 16> fastWL;
            fastVis.insert(&entryBB);
            fastWL.push_back(&entryBB);
            bool hasFastPathRet = false;
            while (!fastWL.empty() && !hasFastPathRet) {
                llvm::BasicBlock* BB = fastWL.pop_back_val();
                bool hasActSP = false;
                for (llvm::Instruction& I : *BB) {
                    if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        if (activeSPSet.count(CB)) {
                            hasActSP = true;
                            break;
                        }
                    }
                }
                if (hasActSP) continue;
                if (llvm::isa_and_nonnull<llvm::ReturnInst>(BB->getTerminator())) {
                    hasFastPathRet = true;
                    break;
                }
                if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(BB->getTerminator())) {
                    if (fastVis.insert(II->getNormalDest()).second) {
                        fastWL.push_back(II->getNormalDest());
                    }
                } else {
                    for (llvm::BasicBlock* Succ : llvm::successors(BB)) {
                        if (fastVis.insert(Succ).second) {
                            fastWL.push_back(Succ);
                        }
                    }
                }
            }
            if (hasFastPathRet) {
                std::vector<llvm::BasicBlock*> pblocks;
                llvm::DenseMap<const llvm::BasicBlock*, uint32_t> pbbIdx;
                std::vector<uint8_t> mayIn, mayOut, mustIn, mustOut, bbHasSP;
                auto runPushDataflow = [&]() {
                    pblocks.clear();
                    pbbIdx.clear();
                    llvm::SmallPtrSet<const llvm::BasicBlock*, 32> reachSet;
                    llvm::SmallVector<llvm::BasicBlock*, 32> rwl;
                    reachSet.insert(&entryBB);
                    rwl.push_back(&entryBB);
                    while (!rwl.empty()) {
                        llvm::BasicBlock* BB = rwl.pop_back_val();
                        pbbIdx[BB] = static_cast<uint32_t>(pblocks.size());
                        pblocks.push_back(BB);
                        for (llvm::BasicBlock* Succ : llvm::successors(BB)) {
                            if (reachSet.insert(Succ).second) rwl.push_back(Succ);
                        }
                    }
                    const uint32_t nPB = static_cast<uint32_t>(pblocks.size());
                    mayIn.assign(nPB, 0);
                    mayOut.assign(nPB, 0);
                    mustIn.assign(nPB, 1);
                    mustOut.assign(nPB, 1);
                    mustIn[0] = 0;
                    bbHasSP.assign(nPB, 0);
                    for (uint32_t bi = 0; bi < nPB; bi++) {
                        for (llvm::Instruction& I : *pblocks[bi]) {
                            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                                if (activeSPSet.count(CB) && !scopedPushPopCB.count(CB)) { bbHasSP[bi] = 1; break; }
                            }
                        }
                    }
                    bool pchanged = true;
                    while (pchanged) {
                        pchanged = false;
                        for (uint32_t bi = 0; bi < nPB; bi++) {
                            uint8_t mi = 0;
                            uint8_t mui = (bi == 0) ? 0 : 1;
                            if (bi != 0) {
                                bool anyPred = false;
                                for (llvm::BasicBlock* Pred : llvm::predecessors(pblocks[bi])) {
                                    auto pit = pbbIdx.find(Pred);
                                    if (pit == pbbIdx.end()) continue;
                                    anyPred = true;
                                    mi |= mayOut[pit->second];
                                    mui &= mustOut[pit->second];
                                }
                                if (!anyPred) mui = 0;
                            }
                            uint8_t mo = mi | bbHasSP[bi];
                            uint8_t muo = mui | bbHasSP[bi];
                            if (mi != mayIn[bi] || mo != mayOut[bi] || mui != mustIn[bi] || muo != mustOut[bi]) {
                                mayIn[bi] = mi;
                                mayOut[bi] = mo;
                                mustIn[bi] = mui;
                                mustOut[bi] = muo;
                                pchanged = true;
                            }
                        }
                    }
                };
                runPushDataflow();

                // Detect one-shot terminal cold safepoints (lpads.empty(), CallInst,
                // not in a loop, curMay == 0 before CB, and zero active safepoints
                // reachable after CB on any path). Scoping push+pop right around CB
                // keeps curMay == 0 everywhere else, eliminating the entry sentinel
                // store and exit sentinel branch on the hot fast path (e.g. cold
                // slice append inside a hot closure like CollectReferences.func3).
                if (lpads.empty()) {
                    const uint32_t nPB0 = static_cast<uint32_t>(pblocks.size());
                    std::vector<uint8_t> futIn(nPB0, 0), futOut(nPB0, 0);
                    bool fchanged = true;
                    while (fchanged) {
                        fchanged = false;
                        for (uint32_t bi = nPB0; bi-- > 0; ) {
                            uint8_t fo = 0;
                            for (llvm::BasicBlock* Succ : llvm::successors(pblocks[bi])) {
                                auto sit = pbbIdx.find(Succ);
                                if (sit != pbbIdx.end()) fo |= futIn[sit->second];
                            }
                            uint8_t fi = fo | bbHasSP[bi];
                            if (fo != futOut[bi] || fi != futIn[bi]) {
                                futOut[bi] = fo;
                                futIn[bi] = fi;
                                fchanged = true;
                            }
                        }
                    }
                    for (uint32_t bi = 0; bi < nPB0; bi++) {
                        if (mayIn[bi] != 0 || bbHasSP[bi] == 0 || futOut[bi] != 0) continue;
                        llvm::CallBase* onlyCB = nullptr;
                        uint32_t actCount = 0;
                        for (llvm::Instruction& I : *pblocks[bi]) {
                            if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                                if (activeSPSet.count(CB)) {
                                    onlyCB = CB;
                                    actCount++;
                                }
                            }
                        }
                        if (actCount == 1 && onlyCB) {
                            if (auto* CI = llvm::dyn_cast<llvm::CallInst>(onlyCB)) {
                                const llvm::Function* Callee = CI->getCalledFunction();
                                if (!CI->isMustTailCall() && !(Callee && Callee->doesNotReturn())) {
                                    scopedPushPopCB.insert(onlyCB);
                                }
                            }
                        }
                    }
                    if (!scopedPushPopCB.empty()) {
                        runPushDataflow();
                    }
                }

                // Split pure fast-path predecessors away from merged return blocks
                // (e.g. Execution.poll fast-return vs slow context.Err()) so fast
                // returns emit zero sentinel checks!
                if (lpads.empty()) {
                    bool didSplitRet = false;
                    const uint32_t nPB0 = static_cast<uint32_t>(pblocks.size());
                    for (uint32_t bi = 0; bi < nPB0; bi++) {
                        llvm::BasicBlock* RetBB = pblocks[bi];
                        auto* RI = llvm::dyn_cast_or_null<llvm::ReturnInst>(RetBB->getTerminator());
                        if (!RI || !mayIn[bi] || mustIn[bi] || bbHasSP[bi]) continue;
                        bool pureRetBB = true;
                        for (llvm::Instruction& I : *RetBB) {
                            if (&I == RI || llvm::isa<llvm::PHINode>(&I)) continue;
                            if (auto* II = llvm::dyn_cast<llvm::IntrinsicInst>(&I)) {
                                if (II->isAssumeLikeIntrinsic()) continue;
                            }
                            pureRetBB = false;
                            break;
                        }
                        if (!pureRetBB) continue;
                        llvm::SmallVector<llvm::BasicBlock*, 4> fastPreds;
                        llvm::SmallDenseMap<const llvm::BasicBlock*, uint32_t, 8> predCounts;
                        for (llvm::BasicBlock* Pred : llvm::predecessors(RetBB)) {
                            predCounts[Pred]++;
                        }
                        for (llvm::BasicBlock* Pred : llvm::predecessors(RetBB)) {
                            if (predCounts[Pred] != 1) continue;
                            auto pit = pbbIdx.find(Pred);
                            if (pit == pbbIdx.end() || mayOut[pit->second] != 0) continue;
                            if (llvm::isa<llvm::BranchInst>(Pred->getTerminator())) {
                                fastPreds.push_back(Pred);
                            }
                        }
                        if (fastPreds.empty() || fastPreds.size() >= llvm::pred_size(RetBB)) continue;
                        llvm::Value* origRetV = RI->getReturnValue();
                        for (llvm::BasicBlock* Pred : fastPreds) {
                            auto* fastRetBB = llvm::BasicBlock::Create(ctx, "gc.fast.ret", &F, RetBB);
                            llvm::IRBuilder<> frb(fastRetBB);
                            if (RI->getDebugLoc()) frb.SetCurrentDebugLocation(RI->getDebugLoc());
                            llvm::Value* rv = origRetV;
                            if (rv) {
                                if (auto* PN = llvm::dyn_cast<llvm::PHINode>(rv)) {
                                    if (PN->getParent() == RetBB) rv = PN->getIncomingValueForBlock(Pred);
                                }
                            }
                            if (rv) frb.CreateRet(rv);
                            else frb.CreateRetVoid();
                            auto* PBI = llvm::cast<llvm::BranchInst>(Pred->getTerminator());
                            for (unsigned si = 0; si < PBI->getNumSuccessors(); si++) {
                                if (PBI->getSuccessor(si) == RetBB) {
                                    PBI->setSuccessor(si, fastRetBB);
                                }
                            }
                            for (llvm::PHINode& PN : RetBB->phis()) {
                                PN.removeIncomingValue(Pred, /*DeletePHIIfEmpty=*/false);
                            }
                            didSplitRet = true;
                        }
                    }
                    if (didSplitRet) {
                        runPushDataflow();
                    }
                }

                // Count lazy push sites (first activeSP along unpushed paths).
                const uint32_t nPB = static_cast<uint32_t>(pblocks.size());
                uint32_t lazySites = 0;
                for (uint32_t bi = 0; bi < nPB; bi++) {
                    bool curMay = mayIn[bi] != 0;
                    bool curMust = mustIn[bi] != 0;
                    for (llvm::Instruction& I : *pblocks[bi]) {
                        if (auto* CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                            if (scopedPushPopCB.count(CB)) {
                                lazyPushAtCB[CB] = {false, false};
                                lazySites++;
                            } else if (activeSPSet.count(CB)) {
                                if (!curMust) {
                                    lazyPushAtCB[CB] = {curMay, curMust};
                                    lazySites++;
                                }
                                curMay = true;
                                curMust = true;
                            } else if (curMay) {
                                lazyMayPushedCB.insert(CB);
                                if (curMust) {
                                    if (auto* CI = llvm::dyn_cast<llvm::CallInst>(CB)) {
                                        if (auto* CF = CI->getCalledFunction(); CF && CF->getName() == "__llgo2_tls_ptr") {
                                            lazyTlsReuse.push_back(CI);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (auto* RI = llvm::dyn_cast_or_null<llvm::ReturnInst>(pblocks[bi]->getTerminator())) {
                        lazyRetInfo.push_back({RI, curMay, curMust});
                    } else if (auto* RsI = llvm::dyn_cast_or_null<llvm::ResumeInst>(pblocks[bi]->getTerminator())) {
                        lazyResumeInfo.push_back({RsI, curMay, curMust});
                    }
                    if (auto* LP = pblocks[bi]->getLandingPadInst()) {
                        if (mayIn[bi] != 0) {
                            lazyLpadInfo.push_back({LP, mustIn[bi] != 0});
                        }
                    }
                }
                if (lazySites >= 1 && lazySites <= 32) {
                    bool anyMayPInCycle = false;
                    if (K > 4 && activeSPSet.size() >= 6) {
                        for (const auto& kv : lazyPushAtCB) {
                            if (!kv.second.first) continue;
                            const llvm::BasicBlock* startBB = kv.first->getParent();
                            llvm::SmallPtrSet<const llvm::BasicBlock*, 32> cvis;
                            llvm::SmallVector<const llvm::BasicBlock*, 32> cwl;
                            for (const llvm::BasicBlock* Succ : llvm::successors(startBB)) {
                                if (Succ == startBB) {
                                    anyMayPInCycle = true;
                                    break;
                                }
                                if (cvis.insert(Succ).second) cwl.push_back(Succ);
                            }
                            while (!cwl.empty() && !anyMayPInCycle) {
                                const llvm::BasicBlock* Cur = cwl.pop_back_val();
                                for (const llvm::BasicBlock* Succ : llvm::successors(Cur)) {
                                    if (Succ == startBB) {
                                        anyMayPInCycle = true;
                                        break;
                                    }
                                    if (cvis.insert(Succ).second) cwl.push_back(Succ);
                                }
                            }
                            if (anyMayPInCycle) break;
                        }
                    }
                    // Large-K multi-safepoint loops (e.g. VM interpreter loop runSlotsLoop)
                    // pay more for per-call sentinel checks inside the loop than one eager
                    // inline coro push at function entry (still using sunk safepoint stores).
                    // Acyclic / early-return DAGs (e.g. copyValue, configureCanonicalCodecMemory)
                    // keep lazy push so fast returns pay zero shadow-frame overhead.
                    if (!anyMayPInCycle) {
                        useLazyPush = true;
                    }
                }
            }
        }
    }

    auto rangeBasePtr = [&](llvm::IRBuilder<>& pb, const RangeEntry& re) -> llvm::Value* {
        return (re.byteOffset > 0)
            ? pb.CreateInBoundsGEP(i8Ty, re.ai, llvm::ConstantInt::get(i64Ty, re.byteOffset))
            : static_cast<llvm::Value*>(re.ai);
    };
    auto fillRangeTable = [&](llvm::IRBuilder<>& pb) {
        if (R == 0) return;
        auto* rangesBase = pb.CreateStructGEP(frameTy, frameAI, 4);
        for (uint32_t ri = 0; ri < R; ri++) {
            const RangeEntry& re = ranges[ri];
            auto* rPtr = pb.CreateInBoundsGEP(rangesArrTy, rangesBase, {pb.getInt32(0), pb.getInt32(ri)});
            pb.CreateStore(rangeBasePtr(pb, re), pb.CreateStructGEP(rangeStructTy, rPtr, 0));
            pb.CreateStore(llvm::ConstantInt::get(i64Ty, re.ptrdata), pb.CreateStructGEP(rangeStructTy, rPtr, 1));
            pb.CreateStore(llvm::ConstantInt::get(i64Ty, re.bitmap), pb.CreateStructGEP(rangeStructTy, rPtr, 2));
        }
    };
    auto emitInlineCoroPush = [&](llvm::IRBuilder<>& pb, bool zeroSlots) -> llvm::Value* {
        llvm::Value* prev = pb.CreateLoad(ptrTy, coroTlsArg, "gc.prev");
        pb.CreateStore(prev, frameAI);
        pb.CreateStore(pb.getInt32(K), pb.CreateStructGEP(frameTy, frameAI, 1));
        pb.CreateStore(pb.getInt32(R), pb.CreateStructGEP(frameTy, frameAI, 2));
        if (zeroSlots && K > 0) {
            if (K <= 6) {
                for (uint32_t c = 0; c < K; c++) pb.CreateStore(nullPtr, getSlotPtr(pb, c));
            } else {
                pb.CreateMemSet(getSlotPtr(pb, 0), pb.getInt8(0), pb.getInt64(uint64_t(K) * 8), llvm::Align(8));
            }
        }
        fillRangeTable(pb);
        pb.CreateStore(frameAI, coroTlsArg);
        return coroTlsArg;
    };
    auto emitRuntimePush = [&](llvm::IRBuilder<>& pb, bool zeroOnPush) -> llvm::Value* {
        if (coroTlsArg) return emitInlineCoroPush(pb, zeroOnPush);
        if (zeroOnPush) {
            if (R == 0 && K >= 1 && K <= 4) {
                llvm::Function* pfn = (K == 1) ? helpers.push1Fn :
                                      (K == 2) ? helpers.push2Fn :
                                      (K == 3) ? helpers.push3Fn : helpers.push4Fn;
                return helpers.emitCall(pb, pfn, {frameAI}, "gc.slot");
            }
            if (R == 1) {
                const RangeEntry& re = ranges[0];
                uint64_t kpd = static_cast<uint64_t>(K) | (re.ptrdata << 32);
                return helpers.emitCall(pb, helpers.pushR1Fn,
                                        {frameAI, llvm::ConstantInt::get(i64Ty, kpd),
                                         rangeBasePtr(pb, re), llvm::ConstantInt::get(i64Ty, re.bitmap)}, "gc.slot");
            }
            fillRangeTable(pb);
            uint64_t kr = static_cast<uint64_t>(K) | (static_cast<uint64_t>(R) << 32);
            return helpers.emitCall(pb, helpers.pushKRFn, {frameAI, llvm::ConstantInt::get(i64Ty, kr)}, "gc.slot");
        }
        if (R == 1) {
            const RangeEntry& re = ranges[0];
            uint64_t kpd = static_cast<uint64_t>(K) | (re.ptrdata << 32);
            return helpers.emitCall(pb, helpers.pushNZR1Fn,
                                    {frameAI, llvm::ConstantInt::get(i64Ty, kpd),
                                     rangeBasePtr(pb, re), llvm::ConstantInt::get(i64Ty, re.bitmap)}, "gc.slot");
        }
        return helpers.emitCall(pb, helpers.pushNZFn, {frameAI, llvm::ConstantInt::get(i64Ty, static_cast<uint64_t>(K))}, "gc.slot");
    };

    // When every active safepoint's live SSA roots strictly dominate that safepoint
    // (true for almost all functions), sink slot stores directly to safepoint sites
    // (under lazy push OR eager-entry push for large-K multi-safepoint loops).
    bool sinkLazyStores = false;
    bool lazyNeedsSentinel = false;
    const bool trySinkStores = !hasReturnsTwice && (useLazyPush || (K <= 16 && R <= 1 && K > 4 && activeSPSet.size() >= 6 && lpads.empty()));
    if (trySinkStores && !activeSPSet.empty() && activeSPSet.size() <= 32 && DT) {
        bool allDom = true;
        for (llvm::CallBase* CB : safepoints) {
            if (!activeSPSet.count(CB)) continue;
            auto lit = liveAtSafepoint.find(CB);
            if (lit == liveAtSafepoint.end()) continue;
            for (int r = lit->second.find_first(); r >= 0; r = lit->second.find_next(r)) {
                int32_t ai = rootToActive[static_cast<uint32_t>(r)];
                if (ai < 0) continue;
                const RootKey& rk = roots[static_cast<uint32_t>(r)];
                if (auto* DefI = llvm::dyn_cast<llvm::Instruction>(rk.val)) {
                    if (!DT->dominates(DefI, CB)) {
                        allDom = false;
                        break;
                    }
                }
            }
            if (!allDom) break;
        }
        if (allDom) {
            sinkLazyStores = true;
        }
    }
    if (useLazyPush && K > 6 && !sinkLazyStores) {
        useLazyPush = false;
    }
    if (!useLazyPush) {
        scopedPushPopCB.clear();
    } else {
        // Compute lazyNeedsSentinel whenever useLazyPush is active (both when
        // sinkLazyStores is true and when sinkLazyStores is false, e.g. acyclic
        // functions with >32 active safepoints), so scopedPushPopCB always
        // restores frameAI->prev = lazySentinel before merging into any exit
        // or push site that dynamically tests the sentinel.
        if (!lpads.empty()) {
            lazyNeedsSentinel = true;
        }
        for (const auto& kv : lazyPushAtCB) {
            if (kv.second.first) { lazyNeedsSentinel = true; break; }
        }
        if (!lazyNeedsSentinel) {
            for (const auto& [RI, mayP, mustP] : lazyRetInfo) {
                if (mayP && !mustP) { lazyNeedsSentinel = true; break; }
            }
        }
        if (!lazyNeedsSentinel) {
            for (const auto& [RsI, mayP, mustP] : lazyResumeInfo) {
                if (mayP && !mustP) { lazyNeedsSentinel = true; break; }
            }
        }
    }

    llvm::Value* gcSlotPtr = nullptr;
    llvm::AllocaInst* gcSlotAI = nullptr;
    bool hasNonScopedLazy = useLazyPush && (lazyPushAtCB.size() > scopedPushPopCB.size());
    if (useLazyPush) {
        if (!coroTlsArg && hasNonScopedLazy) {
            gcSlotAI = allocaB.CreateAlloca(ptrTy, nullptr, "gc.slot.ptr");
            if (!lpads.empty()) {
                eb.CreateStore(nullPtr, gcSlotAI)->setVolatile(true);
            }
        }
        if (sinkLazyStores) {
            // Fast path entry: zero gc.frame slot stores! Only write sentinel if
            // some merge/return/lpad path needs to dynamically test whether frame was pushed.
            if (lazyNeedsSentinel) {
                llvm::Value* sentinel = llvm::ConstantExpr::getIntToPtr(llvm::ConstantInt::get(i64Ty, 1), ptrTy);
                eb.CreateStore(sentinel, frameAI);
            }
        } else {
            // Fast path entry: mark frame unpushed (prev = 1 sentinel) & zero K<=6 slots inline (1-3 cycles!).
            llvm::Value* sentinel = llvm::ConstantExpr::getIntToPtr(llvm::ConstantInt::get(i64Ty, 1), ptrTy);
            eb.CreateStore(sentinel, frameAI);
            for (uint32_t c = 0; c < K; c++) {
                eb.CreateStore(nullPtr, getSlotPtr(eb, c));
            }
        }
    } else {
        gcSlotPtr = emitRuntimePush(eb, /*zeroOnPush=*/true);
    }

    // When F has DWARF EH landingpads, an async hardware fault (SIGSEGV under
    // debug.SetPanicOnFault) can transfer directly into eh.lpad without traversing
    // an LLVM `invoke` edge. Spill `gcSlotPtr` to a volatile entry slot so landingpads,
    // returns, and TLS-reusing calls never read an uninitialized register spill!
    llvm::AllocaInst* lpadGcSlotAI = nullptr;
    if (!useLazyPush && (!lpads.empty() || hasReturnsTwice) && gcSlotPtr) {
        llvm::IRBuilder<> sb(&entryBB, entryBB.begin());
        lpadGcSlotAI = sb.CreateAlloca(ptrTy, nullptr, "gc.slot.eh");
        auto* st = eb.CreateStore(gcSlotPtr, lpadGcSlotAI);
        st->setVolatile(true);
    }

    // 10. Emit lazy pushes FIRST when sinkLazyStores is active (so cold push slot-zeroing
    //     always precedes the root stores emitted right before CB), and then emit SSA
    //     root stores (only writing live or previously-dirty slots under sinkLazyStores!).
    llvm::Value* lazySentinel = useLazyPush
        ? llvm::ConstantExpr::getIntToPtr(llvm::ConstantInt::get(i64Ty, 1), ptrTy)
        : nullptr;
    llvm::DenseMap<const llvm::CallBase*, uint16_t> lazyLiveMask;
    const uint16_t fullKMask = (K >= 16) ? uint16_t(0xFFFFu) : static_cast<uint16_t>((1u << K) - 1u);
    bool usePostCleanup = false;
    uint16_t alwaysLiveMask = 0;
    if (sinkLazyStores) {
        for (llvm::CallBase* CB : safepoints) {
            if (!activeSPSet.count(CB)) continue;
            uint16_t liveMask = 0;
            if (auto lit = liveAtSafepoint.find(CB); lit != liveAtSafepoint.end()) {
                for (int r = lit->second.find_first(); r >= 0; r = lit->second.find_next(r)) {
                    int32_t ai = rootToActive[static_cast<uint32_t>(r)];
                    if (ai < 0) continue;
                    const RootKey& rk = roots[static_cast<uint32_t>(r)];
                    if (rk.val->getType()->isPointerTy() || !rk.path.empty()) {
                        uint32_t c = color[static_cast<uint32_t>(ai)];
                        liveMask |= static_cast<uint16_t>(1u << c);
                    }
                }
            }
            lazyLiveMask[CB] = liveMask;
        }
        if (K > 0) {
            std::vector<llvm::BasicBlock*> sblocks;
            llvm::DenseMap<const llvm::BasicBlock*, uint32_t> sbbIdx;
            for (llvm::BasicBlock& BB : F) {
                sbbIdx[&BB] = static_cast<uint32_t>(sblocks.size());
                sblocks.push_back(&BB);
            }
            const uint32_t nSB = static_cast<uint32_t>(sblocks.size());
            if (lpads.empty() && activeSPSet.size() >= 6) {
                // Only emit post-call cleanup in cyclic loop functions (e.g. runSlotsLoop);
                // straight-line functions (e.g. runCall) return without revisiting dirty slots.
                std::vector<uint8_t> spInBB(nSB, 0);
                for (llvm::CallBase* CB : safepoints) {
                    if (activeSPSet.count(CB)) {
                        spInBB[sbbIdx[CB->getParent()]] = 1;
                    }
                }
                std::vector<uint8_t> vis(nSB, 0);
                llvm::SmallVector<uint32_t, 32> wl;
                for (uint32_t start = 0; start < nSB && !usePostCleanup; start++) {
                    if (!spInBB[start]) continue;
                    std::fill(vis.begin(), vis.end(), 0);
                    wl.clear();
                    for (llvm::BasicBlock* Succ : llvm::successors(sblocks[start])) {
                        uint32_t si = sbbIdx[Succ];
                        if (si == start) {
                            usePostCleanup = true;
                            break;
                        }
                        if (!vis[si]) {
                            vis[si] = 1;
                            wl.push_back(si);
                        }
                    }
                    while (!wl.empty() && !usePostCleanup) {
                        uint32_t cur = wl.pop_back_val();
                        for (llvm::BasicBlock* Succ : llvm::successors(sblocks[cur])) {
                            uint32_t si = sbbIdx[Succ];
                            if (si == start) {
                                usePostCleanup = true;
                                break;
                            }
                            if (!vis[si]) {
                                vis[si] = 1;
                                wl.push_back(si);
                            }
                        }
                    }
                }
            }
            if (usePostCleanup) {
                alwaysLiveMask = fullKMask;
                for (llvm::CallBase* CB : safepoints) {
                    const llvm::Function* Callee = CB->getCalledFunction();
                    if (Callee && Callee->doesNotReturn()) continue;
                    alwaysLiveMask &= lazyLiveMask.lookup(CB);
                }
            }
            std::vector<uint16_t> dirtyIn(nSB, 0), dirtyOut(nSB, 0);
            bool dchanged = true;
            while (dchanged) {
                dchanged = false;
                for (uint32_t bi = 0; bi < nSB; bi++) {
                    uint16_t di = 0;
                    if (bi != 0) {
                        for (llvm::BasicBlock* Pred : llvm::predecessors(sblocks[bi])) {
                            auto pit = sbbIdx.find(Pred);
                            if (pit != sbbIdx.end()) di |= dirtyOut[pit->second];
                        }
                    }
                    uint16_t cur = di;
                    for (llvm::Instruction& I : *sblocks[bi]) {
                        auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                        if (!CB || !safepointSet.count(CB)) continue;
                        const llvm::Function* Callee = CB->getCalledFunction();
                        if (Callee && Callee->doesNotReturn()) {
                            cur = 0;
                        } else if (useLazyPush && scopedPushPopCB.count(CB)) {
                            cur = 0;
                        } else if (activeSPSet.count(CB)) {
                            uint16_t lm = lazyLiveMask.lookup(CB);
                            cur = (usePostCleanup && llvm::isa<llvm::CallInst>(CB)) ? (lm & alwaysLiveMask) : lm;
                        } else if (!useLazyPush || lazyMayPushedCB.count(CB)) {
                            cur = 0;
                        }
                    }
                    if (di != dirtyIn[bi] || cur != dirtyOut[bi]) {
                        dirtyIn[bi] = di;
                        dirtyOut[bi] = cur;
                        dchanged = true;
                    }
                }
            }
            for (uint32_t bi = 0; bi < nSB; bi++) {
                uint16_t cur = dirtyIn[bi];
                for (llvm::Instruction& I : *sblocks[bi]) {
                    auto* CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (!CB || !safepointSet.count(CB)) continue;
                    const llvm::Function* Callee = CB->getCalledFunction();
                    bool noRet = (Callee && Callee->doesNotReturn());
                    if (useLazyPush && scopedPushPopCB.count(CB)) {
                        lazyDirtyBeforeCB[CB] = 0;
                        cur = 0;
                    } else if (activeSPSet.count(CB)) {
                        lazyDirtyBeforeCB[CB] = cur;
                        if (noRet) {
                            cur = 0;
                        } else {
                            uint16_t lm = lazyLiveMask.lookup(CB);
                            cur = (usePostCleanup && llvm::isa<llvm::CallInst>(CB)) ? (lm & alwaysLiveMask) : lm;
                        }
                    } else if (!useLazyPush || lazyMayPushedCB.count(CB)) {
                        lazyDirtyBeforeCB[CB] = cur;
                        cur = 0;
                    }
                }
            }
        }
    }

    auto emitLazySentinelBranch = [&](llvm::Instruction* splitBefore, bool branchOnEq,
                                      const char* contName, const char* bodyName,
                                      llvm::DebugLoc dl, auto&& emitBody) {
        llvm::BasicBlock* curBB = splitBefore->getParent();
        llvm::BasicBlock* contBB = curBB->splitBasicBlock(splitBefore, contName);
        llvm::BasicBlock* bodyBB = llvm::BasicBlock::Create(ctx, bodyName, &F, contBB);
        curBB->getTerminator()->eraseFromParent();
        llvm::IRBuilder<> cb(curBB);
        if (dl) cb.SetCurrentDebugLocation(dl);
        llvm::Value* prevV = cb.CreateLoad(ptrTy, frameAI);
        llvm::Value* cond = branchOnEq ? cb.CreateICmpEQ(prevV, lazySentinel)
                                       : cb.CreateICmpNE(prevV, lazySentinel);
        cb.CreateCondBr(cond, bodyBB, contBB);
        llvm::IRBuilder<> dp(bodyBB);
        if (dl) dp.SetCurrentDebugLocation(dl);
        emitBody(dp, prevV);
        dp.CreateBr(contBB);
    };

    auto emitLazyPushes = [&]() {
        auto emitLazyPushCall = [&](llvm::IRBuilder<>& pb, bool zeroOnPush, bool storeSlot) -> llvm::Value* {
            llvm::Value* sp = emitRuntimePush(pb, zeroOnPush);
            if (!coroTlsArg && storeSlot && gcSlotAI) {
                auto* st = pb.CreateStore(sp, gcSlotAI);
                if (!lpads.empty()) st->setVolatile(true);
            }
            return sp;
        };
        for (llvm::CallBase* CB : safepoints) {
            auto it = lazyPushAtCB.find(CB);
            if (it == lazyPushAtCB.end()) continue;
            bool mayP = it->second.first;
            uint16_t cbWriteMask = lazyLiveMask.lookup(CB) | lazyDirtyBeforeCB.lookup(CB);
            bool zeroOnPush = sinkLazyStores && (cbWriteMask != fullKMask);
            auto dl = locFor(CB);
            if (scopedPushPopCB.count(CB)) {
                llvm::IRBuilder<> pb(CB);
                if (dl) pb.SetCurrentDebugLocation(dl);
                llvm::Value* sp = emitLazyPushCall(pb, zeroOnPush, /*storeSlot=*/false);
                if (auto* CI = llvm::dyn_cast<llvm::CallInst>(CB); CI && CI->isTailCall()) {
                    CI->setTailCall(false);
                }
                llvm::IRBuilder<> popB(CB->getNextNode());
                if (dl) popB.SetCurrentDebugLocation(dl);
                popB.CreateStore(popB.CreateLoad(ptrTy, frameAI), sp);
                if (lazyNeedsSentinel) {
                    popB.CreateStore(lazySentinel, frameAI);
                }
            } else if (!mayP) {
                llvm::IRBuilder<> pb(CB);
                if (dl) pb.SetCurrentDebugLocation(dl);
                emitLazyPushCall(pb, zeroOnPush, /*storeSlot=*/true);
            } else {
                emitLazySentinelBranch(CB, /*branchOnEq=*/true, "gc.lpush.cont", "gc.lpush.do", dl,
                                       [&](llvm::IRBuilder<>& dp, llvm::Value*) {
                                           emitLazyPushCall(dp, zeroOnPush, /*storeSlot=*/true);
                                       });
            }
        }
    };

    if (useLazyPush && sinkLazyStores) {
        emitLazyPushes();
    }

    if (sinkLazyStores) {
        for (llvm::CallBase* CB : safepoints) {
            uint16_t dirtyMask = lazyDirtyBeforeCB.lookup(CB);
            if (activeSPSet.count(CB)) {
                llvm::IRBuilder<> sb(CB);
                if (auto dl = locFor(CB)) sb.SetCurrentDebugLocation(dl);
                llvm::SmallVector<llvm::Value*, 16> slotVals(K, nullPtr);
                uint16_t liveMask = 0;
                if (auto lit = liveAtSafepoint.find(CB); lit != liveAtSafepoint.end()) {
                    for (int r = lit->second.find_first(); r >= 0; r = lit->second.find_next(r)) {
                        int32_t ai = rootToActive[static_cast<uint32_t>(r)];
                        if (ai < 0) continue;
                        const RootKey& rk = roots[static_cast<uint32_t>(r)];
                        llvm::Value* ptrVal = rk.val;
                        if (!rk.path.empty()) {
                            ptrVal = sb.CreateExtractValue(ptrVal, rk.path);
                        }
                        if (ptrVal->getType()->isPointerTy()) {
                            uint32_t c = color[static_cast<uint32_t>(ai)];
                            slotVals[c] = ptrVal;
                            liveMask |= static_cast<uint16_t>(1u << c);
                        }
                    }
                }
                uint16_t writeMask = liveMask | dirtyMask;
                for (uint32_t c = 0; c < K; c++) {
                    if (((writeMask >> c) & 1u) != 0u) {
                        sb.CreateStore(slotVals[c], getSlotPtr(sb, c));
                    }
                }
                if (usePostCleanup && !(useLazyPush && scopedPushPopCB.count(CB))) {
                    if (auto* CI = llvm::dyn_cast<llvm::CallInst>(CB)) {
                        const llvm::Function* Callee = CI->getCalledFunction();
                        if (!(Callee && Callee->doesNotReturn())) {
                            uint16_t postZeroMask = liveMask & ~alwaysLiveMask;
                            if (postZeroMask != 0) {
                                llvm::IRBuilder<> pb(CI->getNextNode());
                                if (auto dl = locFor(CI)) pb.SetCurrentDebugLocation(dl);
                                for (uint32_t c = 0; c < K; c++) {
                                    if (((postZeroMask >> c) & 1u) != 0u) {
                                        pb.CreateStore(nullPtr, getSlotPtr(pb, c));
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (K > 0 && (!useLazyPush || lazyMayPushedCB.count(CB)) && dirtyMask != 0) {
                // Frame may already be pushed and holds dirty non-null pointers from an
                // earlier active safepoint: zero only those dirty slots.
                llvm::IRBuilder<> nb(CB);
                if (auto dl = locFor(CB)) nb.SetCurrentDebugLocation(dl);
                for (uint32_t c = 0; c < K; c++) {
                    if (((dirtyMask >> c) & 1u) != 0u) {
                        nb.CreateStore(nullPtr, getSlotPtr(nb, c));
                    }
                }
            }
        }
    } else {
        for (uint32_t ai = 0; ai < numActive; ai++) {
            const RootKey& rk = roots[activeList[ai]];
            uint32_t c = color[ai];
            auto* DefI = llvm::cast<llvm::Instruction>(rk.val);
            llvm::IRBuilder<> sb(ctx);
            if (auto* PN = llvm::dyn_cast<llvm::PHINode>(DefI)) {
                sb.SetInsertPoint(&*PN->getParent()->getFirstInsertionPt());
            } else if (auto* II = llvm::dyn_cast<llvm::InvokeInst>(DefI)) {
                llvm::BasicBlock* SB = invokeStoreBB[II];
                sb.SetInsertPoint(&*SB->getFirstInsertionPt());
            } else {
                sb.SetInsertPoint(DefI->getNextNode());
            }
            if (auto dl = locFor(DefI)) sb.SetCurrentDebugLocation(dl);

            llvm::Value* ptrVal = DefI;
            if (!rk.path.empty()) {
                ptrVal = sb.CreateExtractValue(DefI, rk.path);
            }
            if (ptrVal->getType()->isPointerTy()) {
                sb.CreateStore(ptrVal, getSlotPtr(sb, c));
            }
        }

        // 11. Emit zero-false-retention null stores before safepoints where a dirty slot died.
        for (llvm::CallBase* CB : safepoints) {
            auto it = nullSlotsBefore.find(CB);
            if (it == nullSlotsBefore.end()) continue;
            llvm::IRBuilder<> nb(CB);
            if (auto dl = locFor(CB)) nb.SetCurrentDebugLocation(dl);
            for (int c = it->second.find_first(); c >= 0; c = it->second.find_next(c)) {
                nb.CreateStore(nullPtr, getSlotPtr(nb, static_cast<uint32_t>(c)));
            }
        }
    }

    // 12. Emit lazy pushes (when !sinkLazyStores), EH landingpad restores, and Return/Resume pops.
    if (useLazyPush) {
        if (!sinkLazyStores) {
            emitLazyPushes();
        }
        auto loadLazySlot = [&](llvm::IRBuilder<>& b) -> llvm::Value* {
            if (coroTlsArg) return coroTlsArg;
            auto* ld = b.CreateLoad(ptrTy, gcSlotAI);
            if (!lpads.empty()) ld->setVolatile(true);
            return ld;
        };
        auto emitLazyExitPop = [&](llvm::Instruction* Term, bool mayP, bool mustP) {
            if (!mayP) return;
            auto dl = locFor(Term);
            if (mustP) {
                llvm::IRBuilder<> rb(Term);
                if (dl) rb.SetCurrentDebugLocation(dl);
                rb.CreateStore(rb.CreateLoad(ptrTy, frameAI), loadLazySlot(rb));
            } else {
                emitLazySentinelBranch(Term, /*branchOnEq=*/false, "gc.lpop.ret", "gc.lpop.do", dl,
                                       [&](llvm::IRBuilder<>& dp, llvm::Value* prevV) {
                                           dp.CreateStore(prevV, loadLazySlot(dp));
                                       });
            }
        };
        for (const auto& [LP, mustP] : lazyLpadInfo) {
            (void)mustP;
            emitLazySentinelBranch(LP->getNextNode(), /*branchOnEq=*/false, "gc.lpad.cont", "gc.lpad.rest",
                                   locFor(LP), [&](llvm::IRBuilder<>& dp, llvm::Value*) {
                                       dp.CreateStore(frameAI, loadLazySlot(dp));
                                   });
        }
        for (const auto& [RI, mayP, mustP] : lazyRetInfo) {
            emitLazyExitPop(RI, mayP, mustP);
        }
        for (const auto& [RsI, mayP, mustP] : lazyResumeInfo) {
            emitLazyExitPop(RsI, mayP, mustP);
        }
        // Reuse cached `&__llgo2_tls` (gcSlotAI, offset 0 == gc_frame) for any
        // `__llgo2_tls_ptr()` call strictly dominated by a lazy gc_push_nz call.
        if (gcSlotAI) {
            for (llvm::CallInst* CI : lazyTlsReuse) {
                llvm::IRBuilder<> tb(CI);
                if (auto dl = locFor(CI)) tb.SetCurrentDebugLocation(dl);
                llvm::Value* slotP = tb.CreateLoad(ptrTy, gcSlotAI, "tls.reuse");
                CI->replaceAllUsesWith(slotP);
                CI->eraseFromParent();
            }
        }
    } else {
        // Reuse entry `gcSlotPtr` (`&__llgo2_tls.gc_frame` == `&__llgo2_tls`,
        // _Static_assert'd offset 0) for every `__llgo2_tls_ptr()` call in F,
        // eliminating redundant dyld `_tlv_get_addr` calls on macOS/Linux.
        if (gcSlotPtr) {
            auto getTlsAt = [&](llvm::Instruction* I) -> llvm::Value* {
                if (!lpadGcSlotAI) return gcSlotPtr;
                llvm::IRBuilder<> tb(I);
                if (auto dl = locFor(I)) tb.SetCurrentDebugLocation(dl);
                return tb.CreateLoad(ptrTy, lpadGcSlotAI, /*isVolatile=*/true, "tls.reuse");
            };
            replaceTlsPtrCalls(F, getTlsAt);
            upgradeWbAndTlsMcWithSlot(F, getTlsAt);
        }
        for (llvm::LandingPadInst* LP : lpads) {
            llvm::IRBuilder<> lb(LP->getNextNode());
            if (auto dl = locFor(LP)) lb.SetCurrentDebugLocation(dl);
            llvm::Value* slotP = lpadGcSlotAI ? lb.CreateLoad(ptrTy, lpadGcSlotAI, /*isVolatile=*/true) : gcSlotPtr;
            lb.CreateStore(frameAI, slotP);
        }
        for (llvm::BasicBlock& BB : F) {
            llvm::Instruction* Term = BB.getTerminator();
            if (llvm::isa_and_nonnull<llvm::ReturnInst>(Term) ||
                llvm::isa_and_nonnull<llvm::ResumeInst>(Term)) {
                llvm::IRBuilder<> rb(Term);
                if (auto dl = locFor(Term)) rb.SetCurrentDebugLocation(dl);
                llvm::Value* slotP = lpadGcSlotAI ? rb.CreateLoad(ptrTy, lpadGcSlotAI, /*isVolatile=*/true) : gcSlotPtr;
                llvm::Value* prevV = rb.CreateLoad(ptrTy, frameAI);
                rb.CreateStore(prevV, slotP);
            }
        }
    }
}

} // namespace

void run_late_lower_gc_frame(llvm::Module& mod) {
    const llvm::Triple& triple = mod.getTargetTriple();
    if (!is_native_64bit_opt_target(triple) || triple.isOSUnknown()) {
        return;
    }

    ModuleSafepointSummary spSummary;
    spSummary.analyze(mod);

    GCHelpers helpers;
    for (llvm::Function& F : mod) {
        if (F.isDeclaration() || F.empty() || !F.hasFnAttribute("llgo2-go-fn") ||
            F.hasFnAttribute("llgo2-gc-lowered")) {
            continue;
        }
        F.addFnAttr("llgo2-gc-lowered");
        lowerFunctionGCFrame(F, helpers, spSummary);
    }
    if (std::getenv("LLGO2_VERIFY_GC_IR") != nullptr) {
        if (llvm::verifyModule(mod, &llvm::errs())) {
            llvm::errs() << "[gc-precise] verifyModule FAILED on " << mod.getModuleIdentifier() << "\n";
            abort();
        }
    }
}

} // namespace llgo2
