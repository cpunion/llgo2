#include "cshim_internal.h"

namespace llgo2 {

bool is_direct_iface_type(const UnitLowering& ul, uint32_t tid, int depth) {
    if (tid == 0 || tid >= ul.types.size() || depth > 16) return false;
    const auto& td = ul.types[tid];
    switch (td.kind) {
        case TypePointer:
        case TypeMap:
        case TypeChan:
        case TypeUnsafePtr:
        case TypeSignature:
            return true;
        case TypeArray:
            return td.length == 1 && is_direct_iface_type(ul, td.elem, depth + 1);
        case TypeStruct:
            return td.fields.size() == 1 && is_direct_iface_type(ul, td.fields[0].type, depth + 1);
        default:
            return false;
    }
}

UnitLowering::UnitLowering(llvm::LLVMContext& c, llvm::Module& m, uint32_t ps, uint32_t ws, uint32_t tc)
    : ctx(c),
      mod(m),
      ptr_size(ps),
      word_size(ws),
      caps(tc),
      is_wasm((tc & CapWasm) != 0),
      is_embedded((tc & CapEmbedded) != 0) {}

UnitLowering::~UnitLowering() = default;

llvm::Constant* emit_or_get_rtype(llgo2_session* sess,
                                  llvm::Module& /*mod*/,
                                  UnitLowering& ul,
                                  uint32_t tid) {
    if (auto it = ul.rtype_by_tid.find(tid); it != ul.rtype_by_tid.end() && it->second) {
        return it->second;
    }
    return llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(sess->ctx));
}

llvm::Constant* emit_or_get_gcdata(llgo2_session* sess,
                                   llvm::Module& /*mod*/,
                                   UnitLowering& ul,
                                   uint32_t tid) {
    if (auto it = ul.gcdata_by_tid.find(tid); it != ul.gcdata_by_tid.end() && it->second) {
        return it->second;
    }
    return llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(sess->ctx));
}

bool slice_elem_needs_typed_gc(const UnitLowering& ul, uint32_t elemTid) {
    auto it = ul.gcelem_by_tid.find(elemTid);
    return it != ul.gcelem_by_tid.end() && it->second != nullptr;
}

llvm::Constant* emit_or_get_gc_elem_desc(llgo2_session* sess,
                                         llvm::Module& /*mod*/,
                                         UnitLowering& ul,
                                         uint32_t elemTid) {
    if (auto it = ul.gcelem_by_tid.find(elemTid); it != ul.gcelem_by_tid.end() && it->second) {
        return it->second;
    }
    return llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(sess->ctx));
}

void emit_module_epilogue(llgo2_session* sess,
                          llvm::Module& mod,
                          UnitLowering& ul,
                          const std::string& entry_main,
                          bool entry_main_is_coro,
                          uint8_t rt_init_flags) {
    auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);

    // 1. Emit llvm.global_ctors from pure-Go lowered constructor declarations.
    if (!ul.ctors.empty()) {
        auto* ctorElemTy = llvm::StructType::get(sess->ctx, {i32Ty, ptrTy, ptrTy});
        llvm::SmallVector<llvm::Constant*, 4> elems;
        elems.reserve(ul.ctors.size());
        for (const auto& kv : ul.ctors) {
            elems.push_back(llvm::ConstantStruct::get(ctorElemTy, {
                llvm::ConstantInt::get(i32Ty, kv.first),
                kv.second,
                llvm::ConstantPointerNull::get(ptrTy),
            }));
        }
        auto* ctorArrTy = llvm::ArrayType::get(ctorElemTy, elems.size());
        new llvm::GlobalVariable(
            mod, ctorArrTy, false, llvm::GlobalValue::AppendingLinkage,
            llvm::ConstantArray::get(ctorArrTy, elems), "llvm.global_ctors");
    }

    // 2. Emit DWARF-EH landingpad trampolines for stackless coroutine dispatch.
    if (!entry_main.empty()) {
        const bool rt_pruned = (rt_init_flags & 1u) != 0;
        const bool uses_conc = !rt_pruned || (rt_init_flags & 4u) != 0 || entry_main_is_coro;
        if (ul.useDwarfEH() && uses_conc) {
            auto emitCoroResumeTramp = [&](const char* sym, unsigned nPayloadArgs) {
                if (mod.getFunction(sym)) return;
                std::vector<llvm::Type*> trampParams(1 + nPayloadArgs, ptrTy);
                std::vector<llvm::Type*> resumeParams(nPayloadArgs, ptrTy);
                auto* trampFn = llvm::Function::Create(
                    llvm::FunctionType::get(i32Ty, trampParams, false),
                    llvm::GlobalValue::ExternalLinkage, sym, &mod);
                trampFn->setPersonalityFn(ul.getOrDeclareRuntime("__llgo2_eh_personality"));
                trampFn->setUWTableKind(llvm::UWTableKind::Async);
                if (ul.isDarwin()) {
                    trampFn->setSection("__TEXT,__llgo2_tramp,regular,pure_instructions");
                } else if (ul.isELF()) {
                    trampFn->setSection("llgo2_tramp");
                }
                auto* tEntry = llvm::BasicBlock::Create(sess->ctx, "entry", trampFn);
                auto* tOk = llvm::BasicBlock::Create(sess->ctx, "ok", trampFn);
                auto* tLpad = llvm::BasicBlock::Create(sess->ctx, "lpad", trampFn);
                llvm::IRBuilder<> tb(tEntry);
                std::vector<llvm::Value*> callArgs;
                for (unsigned i = 0; i < nPayloadArgs; i++) callArgs.push_back(trampFn->getArg(1 + i));
                auto* res = tb.CreateInvoke(
                    llvm::FunctionType::get(i32Ty, resumeParams, false),
                    trampFn->getArg(0), tOk, tLpad, callArgs);
                tb.SetInsertPoint(tOk);
                tb.CreateRet(res);
                tb.SetInsertPoint(tLpad);
                auto* lp = tb.CreateLandingPad(llvm::StructType::get(sess->ctx, {ptrTy, i32Ty}), 1);
                lp->addClause(llvm::ConstantPointerNull::get(ptrTy));
                tb.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_coro_handle_exit"), {tb.CreateExtractValue(lp, {0})});
                tb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
            };
            emitCoroResumeTramp("__llgo2_coro_call_resume", 1);
            emitCoroResumeTramp("__llgo2_coro_call_resume2", 2);
        }
    }

    // 3. Hide linker-deduplicated compiler metadata globals and non-exported Go definitions
    // on Mach-O/ELF without bloating LC_DYLD_EXPORTS_TRIE.
    if (!ul.isWasm() && (ul.isMachO() || ul.isELF())) {
        auto shouldKeepDefaultVis = [](const llvm::GlobalValue& gv, llvm::StringRef nm) -> bool {
            if (gv.hasWeakAnyLinkage() || gv.hasWeakLinkage() || gv.hasCommonLinkage()) return true;
            if (nm == "main" || nm == "_start" || nm == "WinMain" || nm == "DllMain" ||
                nm == "__llgo2_go_type_hash" || nm == "runtime.llgo2GoTypeHash" ||
                nm == "os.executablePath" || nm == "internal/cpu.__llgo2_init") {
                return true;
            }
            return nm.starts_with("_cgo") || nm.starts_with("__cgo") || nm.starts_with("crosscall");
        };
        auto hideIfInternal = [&](llvm::GlobalValue& gv) {
            if (gv.isDeclaration()) return;
            if (gv.hasLinkOnceODRLinkage() || gv.hasWeakODRLinkage() ||
                (gv.hasExternalLinkage() && !shouldKeepDefaultVis(gv, gv.getName()))) {
                gv.setVisibility(llvm::GlobalValue::HiddenVisibility);
            }
        };
        for (llvm::GlobalVariable& gv : mod.globals()) hideIfInternal(gv);
        for (llvm::Function& fn : mod.functions()) hideIfInternal(fn);
    }
}

} // namespace llgo2
