#include "cshim_internal.h"

#include <functional>

#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/MDBuilder.h"

namespace llgo2 {

llvm::Type* cabi_coerce_type(llvm::LLVMContext& ctx, const std::vector<uint8_t>& regs) {
    auto cabiRegToLLVM = [&](uint8_t rk) -> llvm::Type* {
        switch (rk) {
            case 0: return llvm::Type::getInt8Ty(ctx);
            case 1: return llvm::Type::getInt16Ty(ctx);
            case 2: return llvm::Type::getInt32Ty(ctx);
            case 3: return llvm::Type::getInt64Ty(ctx);
            case 4: return llvm::Type::getFloatTy(ctx);
            case 5: return llvm::Type::getDoubleTy(ctx);
            default: return llvm::Type::getInt64Ty(ctx);
        }
    };
    if (regs.empty()) return llvm::Type::getVoidTy(ctx);
    if (regs.size() == 1) return cabiRegToLLVM(regs[0]);
    bool allSame = true;
    for (size_t k = 1; k < regs.size(); k++) {
        if (regs[k] != regs[0]) { allSame = false; break; }
    }
    if (allSame) {
        return llvm::ArrayType::get(cabiRegToLLVM(regs[0]), regs.size());
    }
    std::vector<llvm::Type*> elts;
    elts.reserve(regs.size());
    for (uint8_t rk : regs) elts.push_back(cabiRegToLLVM(rk));
    return llvm::StructType::get(ctx, elts);
}

std::string bare_field_name(const std::string& raw) {
    size_t sep = raw.find('\x1f');
    return (sep != std::string::npos) ? raw.substr(sep + 1) : raw;
}

bool is_blank_field_name(const std::string& raw) {
    if (raw == "_") return true;
    size_t sep = raw.find('\x1f');
    return sep != std::string::npos && raw.size() == sep + 2 && raw[sep + 1] == '_';
}

bool str_ends_with(const std::string& s, const char* suf) {
    size_t sl = std::strlen(suf);
    return s.size() >= sl && s.compare(s.size() - sl, sl, suf) == 0;
}

llvm::Constant* FuncEmitCtx::getOrMakeCStrGV(const std::string& s, const char* pfx) {
    if (auto it = cstrDedupCache.find(s); it != cstrDedupCache.end()) {
        return it->second;
    }
    auto* sd = llvm::ConstantDataArray::getString(sess->ctx, s, true);
    auto* gv = new llvm::GlobalVariable(mod, sd->getType(), true, llvm::GlobalValue::PrivateLinkage, sd, pfx);
    gv->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
    cstrDedupCache[s] = gv;
    return gv;
}

// ADR-09: ~1ns inline Per-M TLS enter/exit with region coalescing
// (zero function calls, zero atomic RMWs, cold out-of-line slow exit).
void FuncEmitCtx::emitEnterC(uint32_t cflags) {
    if (ul.is_wasm) {
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_enter_c"));
        return;
    }
    if ((cflags & FlagNoEnterC) != 0) {
        return;
    }
    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
    auto* mPtr = builder.CreateLoad(ptrTy, ul.getOrDeclareTlsMState(), "m.state");
    mPtr->setAlignment(llvm::Align(ul.ptr_size));
    auto* st = builder.CreateStore(llvm::ConstantInt::get(i64Ty, 1), mPtr);
    st->setAlignment(llvm::Align(8));
    active_c_m_state = mPtr;
}

void FuncEmitCtx::emitExitC(uint32_t cflags) {
    if (ul.is_wasm) {
        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_exit_c"));
        return;
    }
    if ((cflags & FlagNoExitC) != 0) {
        return;
    }
    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
    auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
    auto* i8Ty  = llvm::Type::getInt8Ty(sess->ctx);
    llvm::Value* mPtr = active_c_m_state;
    if (!mPtr) {
        auto* ld = builder.CreateLoad(ptrTy, ul.getOrDeclareTlsMState(), "m.state");
        ld->setAlignment(llvm::Align(ul.ptr_size));
        mPtr = ld;
    }
    active_c_m_state = nullptr;
    auto* st = builder.CreateStore(llvm::ConstantInt::get(i64Ty, 0), mPtr);
    st->setAlignment(llvm::Align(8));
    llvm::Value* detPtr = builder.CreateInBoundsGEP(
        i8Ty, mPtr, llvm::ConstantInt::get(i64Ty, 8), "m.det.ptr");
    auto* det = builder.CreateLoad(i32Ty, detPtr, "m.det");
    det->setAlignment(llvm::Align(4));
    llvm::Value* isDet = builder.CreateICmpNE(det, llvm::ConstantInt::get(i32Ty, 0), "m.is.det");
    auto* slowBB = llvm::BasicBlock::Create(sess->ctx, "c.exit.slow", llfn);
    auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "c.exit.done", llfn);
    auto* br = builder.CreateCondBr(isDet, slowBB, doneBB);
    llvm::MDBuilder mdb(sess->ctx);
    br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
    builder.SetInsertPoint(slowBB);
    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_exitsyscall_slow"), {mPtr});
    builder.CreateBr(doneBB);
    builder.SetInsertPoint(doneBB);
    exitBBs[bi] = doneBB;
}

} // namespace llgo2

using namespace llgo2;

extern "C" {

int llgo2_compile_unit(llgo2_session* sess,
                       const uint8_t* mir_buf, size_t mir_len,
                       const llgo2_compile_opts* opts,
                       llgo2_compile_result* out,
                       char** err_out) {
    if (!sess || !mir_buf || !opts || !out) {
        llgo2::set_err(err_out, "llgo2_compile_unit: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));

    WireReader r{mir_buf, mir_len, 0, true};
    if (mir_len < 12 || std::memcmp(mir_buf, "LL2MIR\x00\x08", 8) != 0) {
        llgo2::set_err(err_out, "llgo2_compile_unit: invalid Low-MIR wire magic");
        return -1;
    }
    r.pos = 8;
    if (r.u32() != 8) {
        llgo2::set_err(err_out, "llgo2_compile_unit: unsupported wire version");
        return -1;
    }
    std::string pkg_path = r.str();
    std::string triple_str = r.str();
    uint32_t ptr_size = r.u32();
    uint32_t word_size = r.u32();
    std::string entry_main = r.str();
    bool entry_main_is_coro = r.u8() != 0;
    uint32_t n_inits = r.u32();
    std::vector<std::string> init_syms(n_inits);
    for (uint32_t i = 0; i < n_inits; i++) init_syms[i] = r.str();
    uint32_t n_files = r.u32();
    std::vector<std::string> unit_files(n_files);
    for (uint32_t i = 0; i < n_files; i++) unit_files[i] = r.str();

    llvm::Module mod(pkg_path, sess->ctx);
    llgo2::session_set_module_layout(sess, mod, triple_str);

    UnitLowering ul{sess->ctx, mod, ptr_size, word_size};
    ul.is_wasm = (triple_str.find("wasm") != std::string::npos);

    // 1. Decode types (including exact GC ptrdata + bitmap + RTTI names/tags).
    uint32_t n_types = r.u32();
    ul.types.resize(n_types);
    for (uint32_t i = 0; i < n_types; i++) {
        ul.types[i].kind = r.u8();
        ul.types[i].name = r.str();
        ul.types[i].size = r.i64();
        ul.types[i].align = r.i64();
        ul.types[i].key = r.u32();
        ul.types[i].elem = r.u32();
        ul.types[i].length = r.i64();
        ul.types[i].ptr_data = r.i64();
        ul.types[i].bitmap = static_cast<uint64_t>(r.i64());
        uint32_t nf = r.u32();
        ul.types[i].fields.resize(nf);
        for (uint32_t j = 0; j < nf; j++) {
            ul.types[i].fields[j].type = r.u32();
            ul.types[i].fields[j].offset = r.i64();
            ul.types[i].fields[j].name = r.str();
            ul.types[i].fields[j].tag = r.str();
            ul.types[i].fields[j].embedded = r.u8() != 0;
        }
        uint32_t nm = r.u32();
        ul.types[i].methods.resize(nm);
        ul.types[i].method_types.resize(nm);
        for (uint32_t j = 0; j < nm; j++) {
            ul.types[i].methods[j] = r.str();
            ul.types[i].method_types[j] = r.u32();
        }
    }

    // 2. Decode & declare globals (recording pointer-containing globals for exact GC root registration).
    std::function<llvm::Constant*(llvm::Type*, const uint8_t*, size_t, size_t)> buildConstFromBytes;
    buildConstFromBytes = [&](llvm::Type* ty, const uint8_t* data, size_t len, size_t off) -> llvm::Constant* {
        if (!ty || !data || off >= len) return llvm::Constant::getNullValue(ty);
        if (auto* ity = llvm::dyn_cast<llvm::IntegerType>(ty)) {
            unsigned bits = ity->getBitWidth();
            uint64_t val = 0;
            size_t nbytes = (bits + 7) / 8;
            if (nbytes > 8) nbytes = 8;
            for (size_t k = 0; k < nbytes && (off + k) < len; k++) {
                val |= static_cast<uint64_t>(data[off + k]) << (k * 8);
            }
            if (bits == 1) val = (val != 0) ? 1 : 0;
            return llvm::ConstantInt::get(ity, val, false);
        }
        if (ty->isFloatTy() && off + 4 <= len) {
            uint32_t bits = 0;
            std::memcpy(&bits, data + off, 4);
            float f = 0;
            std::memcpy(&f, &bits, 4);
            return llvm::ConstantFP::get(ty, static_cast<double>(f));
        }
        if (ty->isDoubleTy() && off + 8 <= len) {
            uint64_t bits = 0;
            std::memcpy(&bits, data + off, 8);
            double d = 0;
            std::memcpy(&d, &bits, 8);
            return llvm::ConstantFP::get(ty, d);
        }
        if (auto* aty = llvm::dyn_cast<llvm::ArrayType>(ty)) {
            llvm::Type* ety = aty->getElementType();
            uint64_t n = aty->getNumElements();
            uint64_t esz = mod.getDataLayout().getTypeAllocSize(ety);
            if ((ety->isIntegerTy(8) || ety->isIntegerTy(16) || ety->isIntegerTy(32) ||
                 ety->isIntegerTy(64) || ety->isFloatTy() || ety->isDoubleTy()) &&
                off + n * esz <= len) {
                return llvm::ConstantDataArray::getRaw(
                    llvm::StringRef(reinterpret_cast<const char*>(data + off), static_cast<size_t>(n * esz)),
                    n, ety);
            }
            std::vector<llvm::Constant*> elems;
            elems.reserve(static_cast<size_t>(n));
            for (uint64_t k = 0; k < n; k++) {
                elems.push_back(buildConstFromBytes(ety, data, len, off + static_cast<size_t>(k * esz)));
            }
            return llvm::ConstantArray::get(aty, elems);
        }
        if (auto* sty = llvm::dyn_cast<llvm::StructType>(ty)) {
            const llvm::StructLayout* sl = mod.getDataLayout().getStructLayout(sty);
            std::vector<llvm::Constant*> fields;
            fields.reserve(sty->getNumElements());
            for (unsigned k = 0; k < sty->getNumElements(); k++) {
                fields.push_back(buildConstFromBytes(
                    sty->getElementType(k), data, len, off + static_cast<size_t>(sl->getElementOffset(k))));
            }
            return llvm::ConstantStruct::get(sty, fields);
        }
        return llvm::Constant::getNullValue(ty);
    };

    std::vector<llgo2::GlobalRootInfo> gc_global_roots;
    uint32_t n_globals = r.u32();
    for (uint32_t i = 0; i < n_globals; i++) {
        std::string gsym = r.str();
        uint32_t gtid = r.u32();
        bool is_ext = r.u8() != 0;
        uint32_t init_len = r.u32();
        const uint8_t* init_ptr = nullptr;
        if (init_len > 0) {
            if (r.pos + init_len <= r.len) {
                init_ptr = r.data + r.pos;
                r.pos += init_len;
            } else {
                r.ok = false;
            }
        }
        llvm::Type* gty = ul.toLLVMType(gtid);
        llvm::Constant* init = nullptr;
        if (!is_ext) {
            if (init_ptr && init_len > 0) {
                init = buildConstFromBytes(gty, init_ptr, init_len, 0);
            } else {
                init = llvm::Constant::getNullValue(gty);
            }
        }
        auto gLinkage = llvm::GlobalValue::ExternalLinkage;
        auto* gv = new llvm::GlobalVariable(
            mod, gty, false, gLinkage, init, gsym);
        ul.globals_by_sym[gsym] = gv;
        if (!is_ext && gtid < ul.types.size() && ul.types[gtid].ptr_data > 0) {
            gc_global_roots.push_back({gv, ul.types[gtid].ptr_data, ul.types[gtid].bitmap});
        }
    }

    // 3. Decode & declare functions (with explicit CallConv + cabi.Signature lowering).
    std::unordered_set<std::string> avail_ext_syms;
    uint32_t n_decls = r.u32();
    for (uint32_t i = 0; i < n_decls; i++) {
        WireDecl d;
        d.sym = r.str();
        d.go_name = r.str();
        d.link_ns = r.u8();
        d.call_conv = r.u8();
        uint8_t flags = r.u8();
        d.variadic_c = (flags & 1) != 0;
        d.is_external = (flags & 2) != 0;
        d.has_abi = (flags & 4) != 0;
        d.has_closure_env = (flags & 8) != 0;
        d.available_externally = (flags & 16) != 0;
        d.no_inline = (flags & 32) != 0;
        if ((flags & 64) != 0) {
            d.target_features = r.str();
        }
        if (d.available_externally) {
            avail_ext_syms.insert(d.sym);
        }
        uint32_t n_pt = r.u32();
        d.param_types.resize(n_pt);
        for (uint32_t j = 0; j < n_pt; j++) d.param_types[j] = r.u32();
        uint32_t n_rt = r.u32();
        d.result_types.resize(n_rt);
        for (uint32_t j = 0; j < n_rt; j++) d.result_types[j] = r.u32();
        if (d.has_abi) {
            d.ret_kind = r.u8();
            uint8_t n_rregs = r.u8();
            d.ret_regs.resize(n_rregs);
            for (uint8_t k = 0; k < n_rregs; k++) d.ret_regs[k] = r.u8();
            uint32_t n_pabi = r.u32();
            d.params_abi.resize(n_pabi);
            for (uint32_t j = 0; j < n_pabi; j++) {
                d.params_abi[j].kind = r.u8();
                uint8_t n_pregs = r.u8();
                d.params_abi[j].regs.resize(n_pregs);
                for (uint8_t k = 0; k < n_pregs; k++) d.params_abi[j].regs[k] = r.u8();
            }
        }

        if (ul.funcs_by_sym.count(d.sym)) continue;

        // Check whether a CallConvC external declaration requires explicit CABI coercion/sret/indirect.
        bool needsCABIWrap = false;
        if (d.call_conv == CallConvC && d.is_external && d.has_abi) {
            if (d.ret_kind == RetCoerce || d.ret_kind == RetSRet) needsCABIWrap = true;
            for (const auto& pa : d.params_abi) {
                if (pa.kind == PassCoerce || pa.kind == PassIndirect || pa.kind == PassByVal || pa.kind == PassIgnore) {
                    needsCABIWrap = true;
                    break;
                }
            }
        }

        std::vector<llvm::Type*> ll_params;
        llvm::Type* ll_ret = llvm::Type::getVoidTy(sess->ctx);
        llvm::Type* sretElemTy = nullptr;
        std::vector<std::pair<unsigned, llvm::Type*>> byvalAttrs;

        if (needsCABIWrap) {
            auto* ptrTyC = llvm::PointerType::getUnqual(sess->ctx);
            WireCABISig csig;
            csig.call_conv = d.call_conv;
            csig.has_cabi_wrap = true;
            csig.ret_kind = d.ret_kind;
            csig.ret_regs = d.ret_regs;
            csig.go_ret_tid = d.result_types.empty() ? 0 : d.result_types[0];
            csig.go_param_tids = d.param_types;
            csig.params = d.params_abi;

            if (d.ret_kind == RetSRet && !d.result_types.empty()) {
                sretElemTy = ul.toLLVMType(d.result_types[0]);
                ll_params.push_back(ptrTyC);
                ll_ret = llvm::Type::getVoidTy(sess->ctx);
            } else if (d.ret_kind == RetCoerce) {
                ll_ret = cabi_coerce_type(sess->ctx, d.ret_regs);
            } else if (d.result_types.size() == 1) {
                ll_ret = ul.toLLVMType(d.result_types[0]);
            }

            for (size_t j = 0; j < d.param_types.size(); j++) {
                uint8_t pk = (j < d.params_abi.size()) ? d.params_abi[j].kind : PassDirect;
                if (pk == PassIgnore) continue;
                if (pk == PassCoerce) {
                    ll_params.push_back(cabi_coerce_type(sess->ctx, d.params_abi[j].regs));
                } else if (pk == PassIndirect) {
                    ll_params.push_back(ptrTyC);
                } else if (pk == PassByVal) {
                    unsigned argIdx = static_cast<unsigned>(ll_params.size());
                    ll_params.push_back(ptrTyC);
                    byvalAttrs.push_back({argIdx, ul.toLLVMType(d.param_types[j])});
                } else {
                    ll_params.push_back(ul.toLLVMType(d.param_types[j]));
                }
            }
            ul.cabi_by_sym[d.sym] = std::move(csig);
        } else {
            for (uint32_t pt : d.param_types) ll_params.push_back(ul.toLLVMType(pt));
            if (d.result_types.size() == 1) {
                ll_ret = ul.toLLVMType(d.result_types[0]);
            } else if (d.result_types.size() > 1) {
                std::vector<llvm::Type*> rts;
                rts.reserve(d.result_types.size());
                for (uint32_t rt : d.result_types) rts.push_back(ul.toLLVMType(rt));
                ll_ret = llvm::StructType::get(sess->ctx, rts);
            }
            if (d.call_conv != CallConvC && ll_ret && ll_ret->isAggregateType() && ll_ret->isSized() &&
                mod.getDataLayout().getTypeAllocSize(ll_ret) > 65536) {
                sretElemTy = ll_ret;
                ll_params.insert(ll_params.begin(), llvm::PointerType::getUnqual(sess->ctx));
                ll_ret = llvm::Type::getVoidTy(sess->ctx);
            }
        }
        auto* fty = llvm::FunctionType::get(ll_ret, ll_params, d.variadic_c);
        auto* fn = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, d.sym, &mod);
        if (sretElemTy) {
            fn->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, sretElemTy));
        }
        for (const auto& bv : byvalAttrs) {
            fn->addParamAttr(bv.first, llvm::Attribute::getWithByValType(sess->ctx, bv.second));
        }
        if (d.has_closure_env && !ul.is_wasm && !ll_params.empty()) {
            unsigned envIdx = sretElemTy ? 1u : 0u;
            if (envIdx < ll_params.size()) {
                fn->addParamAttr(envIdx, llvm::Attribute::SwiftSelf);
            }
        }
        if (d.no_inline) {
            fn->addFnAttr(llvm::Attribute::NoInline);
        }
        if (!d.target_features.empty()) {
            fn->addFnAttr("target-features", d.target_features);
        }
        ul.funcs_by_sym[d.sym] = fn;
        if (!d.go_name.empty()) ul.funcs_by_goname[d.go_name] = fn;
    }


    std::vector<RTypeMethodsReg> vtable_method_regs;
    decode_rtti_and_vtables(sess, mod, ul, r, vtable_method_regs);
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
    std::unordered_map<std::string, llvm::Constant*> cstrDedupCache;

    // 4. Decode & emit defined functions (always emit LineTablesOnly DWARF on native
    // object builds for exact runtime.Caller / pclntab; FullDebug when -g is set).
    std::unique_ptr<llvm::DIBuilder> dib;
    llvm::DIFile* diFile = nullptr;
    std::vector<llvm::DIFile*> diFiles;
    llvm::DISubroutineType* diFuncTy = nullptr;
    std::unordered_map<uint32_t, llvm::DIType*> diTypeCache;
    bool fullDebug = (opts && opts->debug_info != 0);
    bool emitLines = fullDebug || (!ul.is_wasm && opts && opts->emit_object != 0);
    if (emitLines) {
        mod.addModuleFlag(llvm::Module::Warning, "Debug Info Version", llvm::DEBUG_METADATA_VERSION);
        mod.addModuleFlag(llvm::Module::Warning, "Dwarf Version", 4);
        dib = std::make_unique<llvm::DIBuilder>(mod);
        diFiles.reserve(unit_files.size());
        for (const auto& uf : unit_files) {
            diFiles.push_back(dib->createFile(uf.empty() ? (pkg_path + ".go") : uf, ""));
        }
        diFile = !diFiles.empty() ? diFiles[0] : dib->createFile(pkg_path + ".go", ".");
        dib->createCompileUnit(
            llvm::dwarf::DW_LANG_Go, diFile, "llgo2", opts->opt_level > 0, "", 0, "",
            fullDebug ? llvm::DICompileUnit::FullDebug : llvm::DICompileUnit::LineTablesOnly);
        diFuncTy = dib->createSubroutineType(dib->getOrCreateTypeArray({}));
    }
    auto getDIFile = [&](uint32_t fidx) -> llvm::DIFile* {
        if (!dib) return nullptr;
        if (fidx > 0 && fidx <= diFiles.size() && diFiles[fidx - 1]) {
            return diFiles[fidx - 1];
        }
        return diFile;
    };
    auto toDIType = [&](uint32_t tid) -> llvm::DIType* {
        if (!dib) return nullptr;
        if (auto it = diTypeCache.find(tid); it != diTypeCache.end()) return it->second;
        llvm::DIType* res = nullptr;
        uint64_t ptrBits = static_cast<uint64_t>(ul.ptr_size) * 8;
        uint64_t wordBits = static_cast<uint64_t>(ul.word_size) * 8;
        if (tid > 0 && tid < ul.types.size()) {
            const auto& td = ul.types[tid];
            std::string tname = td.name;
            switch (td.kind) {
                case TypeBool:
                    res = dib->createBasicType(tname.empty() ? "bool" : tname, 8, llvm::dwarf::DW_ATE_boolean);
                    break;
                case TypeInt8:
                    res = dib->createBasicType(tname.empty() ? "int8" : tname, 8, llvm::dwarf::DW_ATE_signed);
                    break;
                case TypeInt16:
                    res = dib->createBasicType(tname.empty() ? "int16" : tname, 16, llvm::dwarf::DW_ATE_signed);
                    break;
                case TypeInt32:
                    res = dib->createBasicType(tname.empty() ? "int32" : tname, 32, llvm::dwarf::DW_ATE_signed);
                    break;
                case TypeInt64:
                    res = dib->createBasicType(tname.empty() ? "int64" : tname, 64, llvm::dwarf::DW_ATE_signed);
                    break;
                case TypeInt:
                    res = dib->createBasicType(tname.empty() ? "int" : tname, wordBits, llvm::dwarf::DW_ATE_signed);
                    break;
                case TypeUint8:
                    res = dib->createBasicType(tname.empty() ? "uint8" : tname, 8, llvm::dwarf::DW_ATE_unsigned);
                    break;
                case TypeUint16:
                    res = dib->createBasicType(tname.empty() ? "uint16" : tname, 16, llvm::dwarf::DW_ATE_unsigned);
                    break;
                case TypeUint32:
                    res = dib->createBasicType(tname.empty() ? "uint32" : tname, 32, llvm::dwarf::DW_ATE_unsigned);
                    break;
                case TypeUint64:
                    res = dib->createBasicType(tname.empty() ? "uint64" : tname, 64, llvm::dwarf::DW_ATE_unsigned);
                    break;
                case TypeUint:
                case TypeUintptr:
                    res = dib->createBasicType(tname.empty() ? "uint" : tname, wordBits, llvm::dwarf::DW_ATE_unsigned);
                    break;
                case TypeFloat32:
                    res = dib->createBasicType(tname.empty() ? "float32" : tname, 32, llvm::dwarf::DW_ATE_float);
                    break;
                case TypeFloat64:
                    res = dib->createBasicType(tname.empty() ? "float64" : tname, 64, llvm::dwarf::DW_ATE_float);
                    break;
                case TypePointer:
                case TypeUnsafePtr:
                case TypeMap:
                case TypeChan:
                    res = dib->createPointerType(nullptr, ptrBits, 0, std::nullopt, tname);
                    break;
                default: {
                    uint64_t bits = td.size > 0 ? static_cast<uint64_t>(td.size) * 8 : wordBits;
                    res = dib->createBasicType(tname.empty() ? "go.value" : tname, bits, llvm::dwarf::DW_ATE_unsigned);
                    break;
                }
            }
        }
        if (!res) {
            res = dib->createBasicType("int", wordBits, llvm::dwarf::DW_ATE_signed);
        }
        diTypeCache[tid] = res;
        return res;
    };
    uint32_t n_funcs = r.u32();
    for (uint32_t fi = 0; fi < n_funcs; fi++) {
        WireFunc wf;
        wf.name = r.str();
        wf.line = r.u32();
        uint32_t n_vals = r.u32();
        wf.values.resize(n_vals);
        for (uint32_t i = 0; i < n_vals; i++) {
            auto& v = wf.values[i];
            v.block = r.u32();
            v.op = r.u16();
            v.type = r.u32();
            v.aux_int = r.i64();
            v.aux_sym = r.str();
            v.arg_off = r.u32();
            v.arg_len = r.u16();
            v.flags = r.u32();
            v.line = r.u32();
        }
        uint32_t n_args = r.u32();
        wf.args.resize(n_args);
        for (uint32_t i = 0; i < n_args; i++) wf.args[i] = r.u32();

        uint32_t n_blks = r.u32();
        wf.blocks.resize(n_blks);
        for (uint32_t i = 0; i < n_blks; i++) {
            auto& b = wf.blocks[i];
            b.label = r.str();
            uint32_t np = r.u32();
            b.preds.resize(np);
            for (uint32_t j = 0; j < np; j++) b.preds[j] = r.u32();
            uint32_t ns = r.u32();
            b.succs.resize(ns);
            for (uint32_t j = 0; j < ns; j++) b.succs[j] = r.u32();
            uint32_t nv = r.u32();
            b.values.resize(nv);
            for (uint32_t j = 0; j < nv; j++) b.values[j] = r.u32();
            b.term = r.u8();
            b.cond = r.u32();
            b.ret_val = r.u32();
            b.term_mem = r.u32();
        }
        if (!r.ok) {
            llgo2::set_err(err_out, "llgo2_compile_unit: truncated Low-MIR stream");
            return -1;
        }

        llvm::Function* llfn = nullptr;
        if (auto it = ul.funcs_by_sym.find(wf.name); it != ul.funcs_by_sym.end()) {
            llfn = it->second;
        } else if (auto it2 = ul.funcs_by_goname.find(wf.name); it2 != ul.funcs_by_goname.end()) {
            llfn = it2->second;
        } else {
            auto* fty = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), false);
            llfn = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, wf.name, &mod);
            ul.funcs_by_sym[wf.name] = llfn;
        }

        // Deduplicate cross-package synthesized wrappers ($iface, $cl, $bound) and
        // monomorphized generic instantiations ([...]) via linkonce_odr linkage,
        // or mark cross-package inline bodies as available_externally so LLVM
        // inlines them and drops the body before object emission.
        {
            llvm::StringRef fnName = llfn->getName();
            if (avail_ext_syms.count(wf.name)) {
                llfn->setLinkage(llvm::GlobalValue::AvailableExternallyLinkage);
            } else if (fnName.ends_with("$iface") || fnName.ends_with("$tfn") || fnName.ends_with("$cl") ||
                fnName.contains("$bound") || fnName.contains("[")) {
                llfn->setLinkage(llvm::GlobalValue::LinkOnceODRLinkage);
            }
        }
        // Preserve frame pointers on non-leaf functions so backtrace(3) / runtime.Caller
        // / profilers walk the full Go call stack with zero leaf-function overhead.
        llfn->addFnAttr("frame-pointer", "non-leaf");

        // ADR-02: Native Itanium DWARF EH (zero-cost invoke/landingpad on darwin/linux
        // arm64/x86_64; fallback to setjmp/longjmp on Wasm / Windows).
        bool use_dwarf_eh = !ul.is_wasm &&
            ((sess->triple.find("apple") != std::string::npos ||
              sess->triple.find("darwin") != std::string::npos ||
              sess->triple.find("macos") != std::string::npos ||
              sess->triple.find("linux") != std::string::npos) &&
             (sess->triple.find("aarch64") != std::string::npos ||
              sess->triple.find("arm64") != std::string::npos ||
              sess->triple.find("x86_64") != std::string::npos));
        if (use_dwarf_eh) {
            llfn->setUWTableKind(llvm::UWTableKind::Sync);
        }

        // Giant package init() functions (e.g. strconv/unicode constant lookup tables)
        // or huge setjmp/defer state-machine functions (when using setjmp fallback)
        // trigger quadratic DAGCombiner/TokenFactor work in LLVM SelectionDAG at -O2;
        // mark them optnone so SelectionDAG uses FastISel (ms instead of minutes).
        bool has_defer_push = false;
        bool has_dyn_defer = false;
        bool has_recover = false;
        for (const auto& v : wf.values) {
            if (v.op == OpDeferPush) has_defer_push = true;
            if (v.op == OpDeferRun && (v.aux_int == 2 || v.aux_int == 3 || v.aux_int == 4)) has_dyn_defer = true;
            if (v.op == OpRecover) has_recover = true;
        }
        bool is_defer_fwd_wrapper = use_dwarf_eh && (
            wf.name.find(".defer$") != std::string::npos ||
            str_ends_with(wf.name, "$thunk") ||
            str_ends_with(wf.name, "$bound") ||
            str_ends_with(wf.name, "$iface"));
        if (has_recover) {
            llfn->addFnAttr(llvm::Attribute::NoInline);
            llfn->addFnAttr("frame-pointer", "all");
        } else if (is_defer_fwd_wrapper) {
            llfn->addFnAttr("frame-pointer", "non-leaf");
        }
        bool is_giant_init = wf.values.size() > 800 && wf.name.size() >= 5 &&
            wf.name.compare(wf.name.size() - 5, 5, ".init") == 0;
        bool is_giant_setjmp = !use_dwarf_eh && has_defer_push && wf.values.size() > 500;
        bool is_giant_fn = wf.values.size() > 3000;
        if (is_giant_init || is_giant_setjmp || is_giant_fn) {
            llfn->addFnAttr(llvm::Attribute::OptimizeNone);
            llfn->addFnAttr(llvm::Attribute::NoInline);
        }

        std::vector<llvm::BasicBlock*> entryBBs(n_blks);
        std::vector<llvm::BasicBlock*> exitBBs(n_blks);
        for (uint32_t bi = 0; bi < n_blks; bi++) {
            entryBBs[bi] = llvm::BasicBlock::Create(sess->ctx, wf.blocks[bi].label, llfn);
            exitBBs[bi] = entryBBs[bi];
        }

        std::vector<llvm::Value*> llvals(n_vals, nullptr);
        std::vector<std::pair<uint32_t, llvm::PHINode*>> pending_phis;
        llvm::AllocaInst* panic_frame_alloca = nullptr;
        llvm::AllocaInst* eh_catch_slot = nullptr;
        llvm::AllocaInst* eh_dyn_list = nullptr;
        llvm::BasicBlock* eh_lpad_bb = nullptr;
        bool is_resume_fn = llfn->getName().ends_with("$resume");
        bool coro_has_defer = false;
        uint32_t coro_unwind_blk = kNoValue;
        uint32_t eh_unwind_blk = kNoValue;
        llvm::DISubprogram* sp = nullptr;
        uint32_t fnPacked = wf.line;
        if (fnPacked == 0) {
            for (const auto& v : wf.values) {
                if (v.line > 0) { fnPacked = v.line; break; }
            }
        }
        uint32_t fnFidx = fnPacked >> 20;
        uint32_t fnLine = fnPacked & 0xFFFFFu;
        if (fnLine == 0) fnLine = 1;
        llvm::DIFile* fnDIFile = getDIFile(fnFidx);
        std::unordered_map<uint32_t, llvm::DILexicalBlockFile*> lexFiles;
        if (dib && fnDIFile && diFuncTy && !avail_ext_syms.count(wf.name)) {
            sp = dib->createFunction(
                fnDIFile, llfn->getName(), llfn->getName(), fnDIFile, fnLine, diFuncTy, fnLine,
                llvm::DINode::FlagPrototyped, llvm::DISubprogram::SPFlagDefinition);
            llfn->setSubprogram(sp);
        }
        auto locFor = [&](uint32_t packed) -> llvm::DILocation* {
            if (!sp) return nullptr;
            uint32_t fi = packed >> 20;
            uint32_t ln = packed & 0xFFFFFu;
            if (ln == 0) {
                fi = fnFidx;
                ln = fnLine;
            }
            llvm::DIScope* scope = sp;
            if (fi != 0 && fi != fnFidx) {
                auto it = lexFiles.find(fi);
                if (it != lexFiles.end()) {
                    scope = it->second;
                } else if (llvm::DIFile* df = getDIFile(fi)) {
                    auto* lbf = dib->createLexicalBlockFile(sp, df);
                    lexFiles[fi] = lbf;
                    scope = lbf;
                }
            }
            return llvm::DILocation::get(sess->ctx, ln, 0, scope);
        };
        llvm::DILocation* fnLoc = locFor(fnPacked);

        if (has_defer_push && n_blks > 0) {
            bool is_resume = llfn->getName().ends_with("$resume") && llfn->arg_size() >= 1;
            for (uint32_t bi = 0; bi < n_blks; bi++) {
                for (uint32_t vid : wf.blocks[bi].values) {
                    if (wf.values[vid].op == OpDeferPush) {
                        if (is_resume) coro_has_defer = true;
                        if (wf.blocks[bi].term == TermBranch && wf.blocks[bi].succs.size() >= 2) {
                            eh_unwind_blk = wf.blocks[bi].succs[1];
                            if (is_resume) coro_unwind_blk = eh_unwind_blk;
                        }
                        break;
                    }
                }
                if (eh_unwind_blk != kNoValue) break;
            }
            if (use_dwarf_eh && eh_unwind_blk != kNoValue && eh_unwind_blk < n_blks) {
                llfn->setPersonalityFn(ul.getOrDeclareRuntime("__llgo2_eh_personality"));
                llfn->addFnAttr("frame-pointer", "all");
                llvm::IRBuilder<> eb(entryBBs[0]);
                if (fnLoc) eb.SetCurrentDebugLocation(fnLoc);
                auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                auto* catchArrTy = llvm::ArrayType::get(i64Ty, 4);
                eh_catch_slot = eb.CreateAlloca(catchArrTy, nullptr, ".eh.catch");
                eb.CreateStore(llvm::ConstantAggregateZero::get(catchArrTy), eh_catch_slot);
                if (has_dyn_defer && !coro_has_defer) {
                    auto* dynArrTy = llvm::ArrayType::get(i64Ty, 7);
                    eh_dyn_list = eb.CreateAlloca(dynArrTy, nullptr, ".eh.defers");
                    eb.CreateStore(llvm::ConstantAggregateZero::get(dynArrTy), eh_dyn_list);
                }
                eh_lpad_bb = llvm::BasicBlock::Create(sess->ctx, "eh.lpad", llfn);
                llvm::IRBuilder<> lpb(eh_lpad_bb);
                if (fnLoc) lpb.SetCurrentDebugLocation(fnLoc);
                auto* lpTy = llvm::StructType::get(sess->ctx, {ptrTy, llvm::Type::getInt32Ty(sess->ctx)});
                auto* lp = lpb.CreateLandingPad(lpTy, 1, "eh.lp");
                lp->addClause(llvm::ConstantPointerNull::get(ptrTy));
                llvm::Value* exPtr = lpb.CreateExtractValue(lp, {0}, "eh.ex");
                llvm::Function* faFn = llvm::Intrinsic::getOrInsertDeclaration(
                    &mod, llvm::Intrinsic::frameaddress, {ptrTy});
                llvm::Value* fpVal = lpb.CreateCall(faFn, {lpb.getInt32(0)});
                lpb.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_enter_lpad"), {eh_catch_slot, exPtr, fpVal});
                lpb.CreateBr(entryBBs[eh_unwind_blk]);
            } else if (coro_has_defer) {
                llvm::IRBuilder<> eb(entryBBs[0]);
                auto* frameArrTy = llvm::ArrayType::get(llvm::Type::getInt64Ty(sess->ctx), 96);
                panic_frame_alloca = eb.CreateAlloca(frameArrTy, nullptr, ".panic.frame");
            }
        }
        llvm::IRBuilder<> builder(sess->ctx);
        if (fnLoc) {
            builder.SetCurrentDebugLocation(fnLoc);
        }

        std::unordered_map<uint32_t, unsigned> slotParamIdx;
        if (fullDebug && sp) {
            for (const auto& v : wf.values) {
                if (v.op == OpStore && v.arg_len >= 2) {
                    uint32_t dstId = wf.args[v.arg_off];
                    uint32_t valId = wf.args[v.arg_off + 1];
                    if (dstId < wf.values.size() && valId < wf.values.size() &&
                        wf.values[dstId].op == OpAlloc && wf.values[valId].op == OpParam) {
                        slotParamIdx[dstId] = static_cast<unsigned>(wf.values[valId].aux_int) + 1;
                    }
                }
            }
        }

        auto arg_of = [&](const WireValue& wv, uint16_t idx) -> uint32_t {
            return wf.args[wv.arg_off + idx];
        };

        // Detect back-to-back large aggregate copies: OpLoad(src, M) -> OpStore(dst, load, M)
        // where the load has a single use and shares the exact same Mem token M (guaranteeing
        // zero intervening memory writes). Lowering these via llvm.memmove instead of huge
        // first-class aggregate load/store ([256 x i32], [4][4][256]uint16 in mlkem/mldsa)
        // prevents O(N^2) SROA/InstCombine::visitAllocSite blowups (15s -> 0.2s!).
        std::vector<uint32_t> valUseCount(n_vals, 0);
        std::vector<uint32_t> valDataUseCount(n_vals, 0);
        auto opTakesTrailingMem = [](uint8_t op) -> bool {
            switch (op) {
                case OpAlloc: case OpHeapAlloc: case OpLoad: case OpStore: case OpWriteBarrier:
                case OpCall: case OpForeignCall: case OpCallClosure:
                case OpGoSpawn: case OpChanMake: case OpChanSend: case OpChanRecv:
                case OpChanTrySend: case OpChanTryRecv: case OpChanClose:
                case OpMapMake: case OpMapGet: case OpMapSet: case OpMapDelete:
                case OpMapIterInit: case OpMapIterNext:
                case OpDeferPush: case OpDeferRun: case OpPanic: case OpRecover:
                case OpCoroSuspend: case OpPreemptCheck:
                case OpSliceAppend: case OpSliceMake: case OpSliceAppendSlice:
                    return true;
                default:
                    return false;
            }
        };
        for (uint32_t vid = 0; vid < n_vals; vid++) {
            const auto& v = wf.values[vid];
            bool hasMem = v.arg_len > 0 && opTakesTrailingMem(v.op);
            for (uint16_t k = 0; k < v.arg_len; k++) {
                uint32_t a = wf.args[v.arg_off + k];
                if (a < n_vals) {
                    valUseCount[a]++;
                    if (!hasMem || k + 1 < v.arg_len) {
                        valDataUseCount[a]++;
                    }
                }
            }
        }
        for (uint32_t bi = 0; bi < n_blks; bi++) {
            const auto& wb = wf.blocks[bi];
            if (wb.cond != kNoValue && wb.cond < n_vals) { valUseCount[wb.cond]++; valDataUseCount[wb.cond]++; }
            if (wb.ret_val != kNoValue && wb.ret_val < n_vals) { valUseCount[wb.ret_val]++; valDataUseCount[wb.ret_val]++; }
        }
        std::vector<bool> elidedCopyLoad(n_vals, false);
        std::vector<uint32_t> storeCopySrc(n_vals, kNoValue);
        std::vector<llvm::Value*> callSRetSlot(n_vals, nullptr);
        // Helper: check if mem token stMem equals ldMem or only advanced via pure
        // fresh allocations (OpAlloc / OpHeapAlloc), which cannot alias any existing ptr.
        auto sameOrFreshAllocMem = [&](uint32_t stMem, uint32_t ldMem) -> bool {
            uint32_t cur = stMem;
            for (int depth = 0; depth < 16; depth++) {
                if (cur == ldMem) return true;
                if (cur >= n_vals) return false;
                const auto& mv = wf.values[cur];
                if ((mv.op == OpAlloc || mv.op == OpHeapAlloc) && mv.arg_len >= 1) {
                    cur = wf.args[mv.arg_off + mv.arg_len - 1];
                    continue;
                }
                return false;
            }
            return false;
        };
        llvm::Type* fnSRetTy = (llfn->arg_size() > 0) ? llfn->getParamStructRetType(0) : nullptr;
        std::vector<uint32_t> retCopySrc(n_blks, kNoValue);
        std::vector<uint32_t> callSRetDst(n_vals, kNoValue);
        std::vector<bool> elidedSRetStore(n_vals, false);
        std::vector<uint32_t> valBlock(n_vals, kNoValue);
        std::vector<uint32_t> valPos(n_vals, 0);
        for (uint32_t bi = 0; bi < n_blks; bi++) {
            for (uint32_t pi = 0; pi < wf.blocks[bi].values.size(); pi++) {
                uint32_t vid = wf.blocks[bi].values[pi];
                if (vid < n_vals) {
                    valBlock[vid] = bi;
                    valPos[vid] = pi;
                }
            }
        }
        if (fnSRetTy != nullptr) {
            for (uint32_t bi = 0; bi < n_blks; bi++) {
                const auto& wb = wf.blocks[bi];
                if (wb.term == TermReturn && wb.ret_val != kNoValue && wb.ret_val < n_vals && valUseCount[wb.ret_val] == 1) {
                    const auto& ld = wf.values[wb.ret_val];
                    if (ld.op == OpLoad && (ld.flags & FlagVolatile) == 0 && ld.arg_len >= 2 &&
                        sameOrFreshAllocMem(wb.term_mem, wf.args[ld.arg_off + ld.arg_len - 1])) {
                        elidedCopyLoad[wb.ret_val] = true;
                        retCopySrc[bi] = wb.ret_val;
                    }
                }
            }
        }
        for (uint32_t vid = 0; vid < n_vals; vid++) {
            const auto& st = wf.values[vid];
            if ((st.op == OpStore || st.op == OpWriteBarrier) && st.arg_len >= 3) {
                uint32_t dstId = wf.args[st.arg_off + 0];
                uint32_t ldId = wf.args[st.arg_off + 1];
                uint32_t stMem = wf.args[st.arg_off + st.arg_len - 1];
                if (ldId < n_vals && valDataUseCount[ldId] == 1) {
                    const auto& ld = wf.values[ldId];
                    if (ld.op == OpLoad && valUseCount[ldId] == 1 && (ld.flags & FlagVolatile) == 0 && ld.arg_len >= 2 &&
                        sameOrFreshAllocMem(stMem, wf.args[ld.arg_off + ld.arg_len - 1])) {
                        llvm::Type* ldTy = ul.toLLVMType(ld.type);
                        if (ldTy && ldTy->isAggregateType() && ldTy->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(ldTy) > 64) {
                            elidedCopyLoad[ldId] = true;
                            storeCopySrc[vid] = ldId;
                        }
                    } else if (ld.op == OpCall && valBlock[ldId] == valBlock[vid] &&
                               sameOrFreshAllocMem(stMem, ldId) && dstId < n_vals &&
                               (wf.values[dstId].op == OpAlloc || wf.values[dstId].op == OpGlobalAddr ||
                                (valBlock[dstId] == valBlock[ldId] && valPos[dstId] < valPos[ldId]))) {
                        llvm::Type* cTy = ul.toLLVMType(ld.type);
                        if (cTy && cTy->isAggregateType() && cTy->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(cTy) > 65536) {
                            callSRetDst[ldId] = dstId;
                            elidedSRetStore[vid] = true;
                        }
                    }
                }
            } else if ((st.op == OpCmpEq || st.op == OpCmpNeq) && st.arg_len >= 2) {
                // Elide huge aggregate loads (>64B) fed directly into ==/!= in the same block!
                // Skip structs containing blank `_` fields, padding, strings, interfaces, or floats
                // so those compare with exact Go field semantics rather than raw memcmp.
                std::function<bool(uint32_t, int)> isFlatMemEqType = [&](uint32_t tid, int depth) -> bool {
                    if (tid == 0 || tid >= ul.types.size() || depth > 8) return false;
                    const auto& td = ul.types[tid];
                    if (td.kind == TypeString || td.kind == TypeInterface ||
                        td.kind == TypeFloat32 || td.kind == TypeFloat64 ||
                        td.kind == TypeComplex64 || td.kind == TypeComplex128) return false;
                    if (td.kind == TypeArray) return isFlatMemEqType(td.elem, depth + 1);
                    if (td.kind == TypeStruct) {
                        llvm::Type* sty = ul.toLLVMType(tid);
                        if (!sty || !sty->isStructTy() || !sty->isSized()) return false;
                        uint64_t totalSz = mod.getDataLayout().getTypeAllocSize(sty);
                        uint64_t sumFieldSz = 0;
                        for (size_t fi = 0; fi < td.fields.size(); fi++) {
                            if (is_blank_field_name(td.fields[fi].name)) return false;
                            if (!isFlatMemEqType(td.fields[fi].type, depth + 1)) return false;
                            llvm::Type* fty = ul.toLLVMType(td.fields[fi].type);
                            if (fty && fty->isSized()) {
                                sumFieldSz += mod.getDataLayout().getTypeAllocSize(fty);
                            }
                        }
                        if (sumFieldSz != totalSz) return false;
                    }
                    return true;
                };
                for (int side = 0; side < 2; side++) {
                    uint32_t ldId = wf.args[st.arg_off + side];
                    if (ldId < n_vals && valUseCount[ldId] == 1 && valBlock[ldId] == valBlock[vid]) {
                        const auto& ld = wf.values[ldId];
                        if (ld.op == OpLoad && (ld.flags & FlagVolatile) == 0 && ld.arg_len >= 2 &&
                            isFlatMemEqType(ld.type, 0)) {
                            llvm::Type* ldTy = ul.toLLVMType(ld.type);
                            if (ldTy && (ldTy->isStructTy() || ldTy->isArrayTy()) &&
                                ldTy != ul.stringStructTy() && ldTy != ul.sliceStructTy() &&
                                ldTy != ul.ifaceStructTy() && ldTy != ul.complex64StructTy() &&
                                ldTy != ul.complex128StructTy() && ldTy->isSized() &&
                                mod.getDataLayout().getTypeAllocSize(ldTy) > 64) {
                                // Ensure no store/call occurs between ldId and vid in this block.
                                bool clean = true;
                                bool seenLd = false;
                                for (uint32_t bvid : wf.blocks[valBlock[vid]].values) {
                                    if (bvid == ldId) { seenLd = true; continue; }
                                    if (bvid == vid) break;
                                    if (seenLd) {
                                        uint8_t bop = wf.values[bvid].op;
                                        if (bop == OpStore || bop == OpWriteBarrier || bop == OpCall ||
                                            bop == OpForeignCall || bop == OpIfaceInvoke || bop == OpCallClosure ||
                                            bop == OpCopy || bop == OpClear) {
                                            clean = false;
                                            break;
                                        }
                                    }
                                }
                                if (clean) {
                                    elidedCopyLoad[ldId] = true;
                                }
                            }
                        }
                    }
                }
            } else if (st.op == OpMakeInterface && st.arg_len >= 1 && st.aux_int >= 0) {
                // Elide huge aggregate loads (>64B) fed directly into interface boxing
                // (e.g. `use(*a10Mp)` on `*[1<<20]int`) so LLVM never materializes an 8 MiB SSA load.
                uint32_t ldId = wf.args[st.arg_off];
                if (ldId < n_vals && valUseCount[ldId] == 1 && valBlock[ldId] == valBlock[vid]) {
                    const auto& ld = wf.values[ldId];
                    if (ld.op == OpLoad && (ld.flags & FlagVolatile) == 0 && ld.arg_len >= 2) {
                        llvm::Type* ldTy = ul.toLLVMType(ld.type);
                        if (ldTy && (ldTy->isStructTy() || ldTy->isArrayTy()) &&
                            ldTy != ul.stringStructTy() && ldTy != ul.sliceStructTy() &&
                            ldTy != ul.ifaceStructTy() && ldTy != ul.complex64StructTy() &&
                            ldTy != ul.complex128StructTy() && ldTy->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(ldTy) > 64) {
                            bool clean = true;
                            bool seenLd = false;
                            for (uint32_t bvid : wf.blocks[valBlock[vid]].values) {
                                if (bvid == ldId) { seenLd = true; continue; }
                                if (bvid == vid) break;
                                if (seenLd) {
                                    uint8_t bop = wf.values[bvid].op;
                                    if (bop == OpStore || bop == OpWriteBarrier || bop == OpCall ||
                                        bop == OpForeignCall || bop == OpIfaceInvoke || bop == OpCallClosure ||
                                        bop == OpCopy || bop == OpClear) {
                                        clean = false;
                                        break;
                                    }
                                }
                            }
                            if (clean) {
                                elidedCopyLoad[ldId] = true;
                            }
                        }
                    }
                }
            }
        }

        // Emit a fresh single-use entry-block scratch alloca per op so LLVM
        // SROA/InstCombine::visitAllocSite stays O(1) per alloca (pooling one
        // alloca across hundreds of ops triggers O(U^2) WeakTrackingVH scans).
        auto getScratchAlloca = [&](llvm::Type* ty, int /*slot*/ = 0) -> llvm::AllocaInst* {
            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
            return eb.CreateAlloca(ty);
        };

        // Lower basic blocks in Reverse Post-Order (RPO) from entry block 0 so
        // every dominating block (including coroutine continuation blocks appended
        // after original CFG blocks) is lowered before every dominated block.
        std::vector<uint32_t> block_order;
        block_order.reserve(n_blks);
        std::vector<uint8_t> vis(n_blks, 0);
        if (n_blks > 0) {
            std::vector<std::pair<uint32_t, size_t>> stk;
            vis[0] = 1;
            stk.push_back({0, 0});
            while (!stk.empty()) {
                auto& top = stk.back();
                const auto& succs = wf.blocks[top.first].succs;
                if (top.second < succs.size()) {
                    uint32_t s = succs[top.second++];
                    if (s < n_blks && !vis[s]) {
                        vis[s] = 1;
                        stk.push_back({s, 0});
                    }
                } else {
                    block_order.push_back(top.first);
                    stk.pop_back();
                }
            }
            std::reverse(block_order.begin(), block_order.end());
        }
        for (uint32_t i = 0; i < n_blks; i++) {
            if (!vis[i]) block_order.push_back(i);
        }

        if (sp && !fullDebug && fnLoc) {
            builder.SetCurrentDebugLocation(fnLoc);
        }
        FuncEmitCtx fctx{
            sess, mod, ul, opts, wf, llfn, builder, ptrTy,
            llvals, exitBBs, elidedCopyLoad, callSRetDst, callSRetSlot, valDataUseCount,
            vtable_method_regs, cstrDedupCache,
            eh_lpad_bb, coro_has_defer, is_resume_fn, is_defer_fwd_wrapper,
        };
        for (uint32_t bi : block_order) {
            const auto& wb = wf.blocks[bi];
            builder.SetInsertPoint(entryBBs[bi]);
            fctx.bi = bi;
            fctx.active_c_m_state = nullptr;

            auto isLocalAddr = [&](uint32_t ptrId) -> bool {
                for (int depth = 0; depth < 4 && ptrId < n_vals; depth++) {
                    uint16_t pop = wf.values[ptrId].op;
                    if (pop == OpAlloc) return true;
                    if (pop == OpFieldAddr && wf.values[ptrId].arg_len >= 1) {
                        ptrId = wf.args[wf.values[ptrId].arg_off];
                        continue;
                    }
                    break;
                }
                return false;
            };
            auto needsLineLoc = [&](uint32_t vid, const WireValue& wv) -> bool {
                if (fullDebug) return true;
                switch (wv.op) {
                    case OpCall:
                    case OpCallClosure:
                    case OpIfaceInvoke:
                    case OpForeignCall:
                    case OpIntrinsic:
                    case OpGoSpawn:
                    case OpDeferRun:
                    case OpNilCheck:
                    case OpCopy:
                    case OpClear:
                    case OpDiv:
                    case OpRem:
                    case OpConvert:
                    case OpCmpEq:
                    case OpCmpNeq:
                    case OpSliceIndex:
                    case OpSliceElemAddr:
                    case OpSliceSub:
                    case OpSliceMake:
                    case OpSliceAppend:
                    case OpSliceAppendSlice:
                    case OpMakeInterface:
                    case OpTypeAssert:
                    case OpPanic:
                    case OpRecover:
                    case OpChanMake:
                    case OpChanSend:
                    case OpChanRecv:
                    case OpChanClose:
                    case OpChanTrySend:
                    case OpChanTryRecv:
                    case OpMapMake:
                    case OpMapGet:
                    case OpMapSet:
                    case OpMapDelete:
                    case OpMapIterInit:
                    case OpMapIterNext:
                    case OpUnsafeSlice:
                    case OpUnsafeString:
                    case OpStringConcat:
                    case OpHeapAlloc:
                    case OpPreemptCheck:
                    case OpCoroSuspend:
                    case OpSIMD:
                        return true;
                    case OpLoad:
                        return wv.arg_len == 0 || !isLocalAddr(wf.args[wv.arg_off]);
                    case OpStore:
                    case OpWriteBarrier:
                        return wv.arg_len == 0 || !isLocalAddr(wf.args[wv.arg_off]) || storeCopySrc[vid] != kNoValue;
                    default:
                        return false;
                }
            };

            for (uint32_t vid : wb.values) {
                const auto& wv = wf.values[vid];
                if (sp && needsLineLoc(vid, wv)) {
                    builder.SetCurrentDebugLocation(locFor(wv.line));
                }
                llvm::Type* lty = ul.toLLVMType(wv.type);

                switch (wv.op) {
                    case OpInitMem:
                        break;
                    case OpParam: {
                        unsigned argIdx = static_cast<unsigned>(wv.aux_int) + (fnSRetTy ? 1u : 0u);
                        if (wv.aux_int >= 0 && static_cast<size_t>(argIdx) < llfn->arg_size()) {
                            llvals[vid] = llfn->getArg(argIdx);
                        }
                        break;
                    }
                    case OpPhi: {
                        if ((wv.flags & FlagIsMem) != 0 || lty->isVoidTy()) break;
                        auto* phi = builder.CreatePHI(lty, static_cast<unsigned>(wb.preds.size()));
                        llvals[vid] = phi;
                        pending_phis.push_back({vid, phi});
                        break;
                    }
                    case OpConstInt:
                        if (!lty->isIntegerTy()) {
                            lty = ul.wordIntTy();
                        }
                        llvals[vid] = llvm::ConstantInt::get(lty, static_cast<uint64_t>(wv.aux_int), !ul.isUnsignedType(wv.type));
                        break;
                    case OpConstBool:
                        llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), wv.aux_int != 0 ? 1 : 0);
                        break;
                    case OpConstFloat: {
                        double fv = std::strtod(wv.aux_sym.c_str(), nullptr);
                        if (!lty->isFloatingPointTy()) {
                            lty = llvm::Type::getDoubleTy(sess->ctx);
                        }
                        llvals[vid] = llvm::ConstantFP::get(lty, fv);
                        break;
                    }
                    case OpConstComplex: {
                        double re = 0.0, im = 0.0;
                        auto comma = wv.aux_sym.find(',');
                        if (comma != std::string::npos) {
                            re = std::strtod(wv.aux_sym.substr(0, comma).c_str(), nullptr);
                            im = std::strtod(wv.aux_sym.substr(comma + 1).c_str(), nullptr);
                        }
                        auto* cty = (lty == ul.complex64StructTy()) ? ul.complex64StructTy() : ul.complex128StructTy();
                        auto* ety = cty->getElementType(0);
                        llvm::Value* cv = llvm::UndefValue::get(cty);
                        cv = builder.CreateInsertValue(cv, llvm::ConstantFP::get(ety, re), {0});
                        cv = builder.CreateInsertValue(cv, llvm::ConstantFP::get(ety, im), {1});
                        llvals[vid] = cv;
                        break;
                    }
                    case OpComplexMake: {
                        auto* cty = (lty == ul.complex64StructTy()) ? ul.complex64StructTy() : ul.complex128StructTy();
                        auto* ety = cty->getElementType(0);
                        llvm::Value* re = ul.coerceValue(builder, llvals[arg_of(wv, 0)], ety, false);
                        llvm::Value* im = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ety, false);
                        llvm::Value* cv = llvm::UndefValue::get(cty);
                        cv = builder.CreateInsertValue(cv, re, {0});
                        cv = builder.CreateInsertValue(cv, im, {1});
                        llvals[vid] = cv;
                        break;
                    }
                    case OpComplexReal: {
                        llvm::Value* cv = llvals[arg_of(wv, 0)];
                        llvals[vid] = (cv && cv->getType()->isStructTy())
                            ? ul.coerceValue(builder, builder.CreateExtractValue(cv, {0}), lty, false)
                            : llvm::Constant::getNullValue(lty);
                        break;
                    }
                    case OpComplexImag: {
                        llvm::Value* cv = llvals[arg_of(wv, 0)];
                        llvals[vid] = (cv && cv->getType()->isStructTy())
                            ? ul.coerceValue(builder, builder.CreateExtractValue(cv, {1}), lty, false)
                            : llvm::Constant::getNullValue(lty);
                        break;
                    }
                    case OpConstString: {
                        auto* sty = ul.stringStructTy();
                        if (wv.aux_sym.empty()) {
                            // Go spec: empty string literal "" has nil data ptr (matching var s string).
                            llvals[vid] = llvm::Constant::getNullValue(sty);
                            break;
                        }
                        auto* gstr = builder.CreateGlobalString(wv.aux_sym, ".str", 0, &mod);
                        llvm::Value* sv = llvm::UndefValue::get(sty);
                        sv = builder.CreateInsertValue(sv, gstr, {0});
                        sv = builder.CreateInsertValue(sv, llvm::ConstantInt::get(ul.wordIntTy(), wv.aux_sym.size()), {1});
                        llvals[vid] = sv;
                        break;
                    }
                    case OpConstNil:
                        if (lty->isVoidTy()) lty = llvm::PointerType::getUnqual(sess->ctx);
                        llvals[vid] = llvm::Constant::getNullValue(lty);
                        break;
                    case OpAlloc: {
                        if (lty->isVoidTy()) lty = ul.wordIntTy();
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* ai = eb.CreateAlloca(lty, nullptr, wv.aux_sym);
                        llvm::Instruction* initSt = nullptr;
                        if (lty->isAggregateType() && lty->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(lty) > 64) {
                            uint64_t sz = mod.getDataLayout().getTypeAllocSize(lty);
                            initSt = eb.CreateMemSet(
                                ai,
                                llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz),
                                llvm::MaybeAlign(1));
                        } else {
                            initSt = eb.CreateStore(llvm::Constant::getNullValue(lty), ai);
                        }
                        if (fullDebug && dib && sp && fnDIFile && !wv.aux_sym.empty() && wv.aux_sym[0] != '.' && wv.aux_sym != "_") {
                            uint32_t vLine = (wv.line & 0xFFFFFu) > 0 ? (wv.line & 0xFFFFFu) : fnLine;
                            llvm::DIType* diTy = toDIType(wv.type);
                            llvm::DILocalVariable* diVar = nullptr;
                            if (auto pit = slotParamIdx.find(vid); pit != slotParamIdx.end()) {
                                diVar = dib->createParameterVariable(sp, wv.aux_sym, pit->second, fnDIFile, vLine, diTy, true);
                            } else {
                                diVar = dib->createAutoVariable(sp, wv.aux_sym, fnDIFile, vLine, diTy, true);
                            }
                            auto* loc = locFor(wv.line);
                            dib->insertDeclare(ai, diVar, dib->createExpression(), loc, initSt->getIterator());
                        }
                        llvals[vid] = ai;
                        break;
                    }
                    case OpHeapAlloc: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        int64_t llSz = -1;
                        if (lty && !lty->isVoidTy() && lty->isSized()) {
                            llSz = static_cast<int64_t>(mod.getDataLayout().getTypeAllocSize(lty));
                        }
                        if (wv.aux_int == 0 && wv.type > 0 && wv.type < ul.types.size() &&
                            ul.types[wv.type].size == 0 && llSz == 0) {
                            llvals[vid] = mod.getOrInsertGlobal("__llgo2_zerobase", llvm::Type::getInt8Ty(sess->ctx));
                            break;
                        }
                        int64_t allocSize = wv.aux_int > 0 ? wv.aux_int : 8;
                        if (llSz > allocSize) allocSize = llSz;
                        int64_t ptrData = 0;
                        uint64_t bitmap = 0;
                        if (wv.type < ul.types.size()) {
                            ptrData = ul.types[wv.type].ptr_data;
                            bitmap = ul.types[wv.type].bitmap;
                        }
                        if (ptrData == 0) {
                            auto* allocFn = ul.getOrDeclareRuntime("__llgo2_alloc");
                            llvals[vid] = builder.CreateCall(allocFn, {
                                llvm::ConstantInt::get(i64Ty, allocSize),
                            });
                        } else {
                            auto* allocFn = ul.getOrDeclareRuntime("__llgo2_alloc_gc");
                            llvals[vid] = builder.CreateCall(allocFn, {
                                llvm::ConstantInt::get(i64Ty, allocSize),
                                llvm::ConstantInt::get(i64Ty, ptrData),
                                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(bitmap)),
                            });
                        }
                        break;
                    }
                    case OpGlobalAddr: {
                        if (lty->isVoidTy()) lty = ul.wordIntTy();
                        if (wv.type > 0 && wv.type < ul.types.size() && ul.types[wv.type].size == 0) {
                            auto itg = ul.globals_by_sym.find(wv.aux_sym);
                            if (itg != ul.globals_by_sym.end() &&
                                itg->second->getValueType()->isSized() &&
                                mod.getDataLayout().getTypeAllocSize(itg->second->getValueType()) == 0) {
                                llvals[vid] = mod.getOrInsertGlobal("__llgo2_zerobase", llvm::Type::getInt8Ty(sess->ctx));
                                break;
                            }
                        }
                        if (auto it = ul.globals_by_sym.find(wv.aux_sym); it != ul.globals_by_sym.end()) {
                            llvals[vid] = it->second;
                        } else if (auto* existing = mod.getGlobalVariable(wv.aux_sym)) {
                            ul.globals_by_sym[wv.aux_sym] = existing;
                            llvals[vid] = existing;
                        } else if (auto itf = ul.funcs_by_sym.find(wv.aux_sym); itf != ul.funcs_by_sym.end()) {
                            llvals[vid] = itf->second;
                        } else if (auto* existingFn = mod.getFunction(wv.aux_sym)) {
                            ul.funcs_by_sym[wv.aux_sym] = existingFn;
                            llvals[vid] = existingFn;
                        } else {
                            auto* gv = new llvm::GlobalVariable(
                                mod, lty, false, llvm::GlobalValue::ExternalLinkage, nullptr, wv.aux_sym);
                            ul.globals_by_sym[wv.aux_sym] = gv;
                            llvals[vid] = gv;
                        }
                        break;
                    }
                    case OpFieldAddr: {
                        llvm::Value* basePtr = llvals[arg_of(wv, 0)];
                        if (basePtr && lty->isStructTy()) {
                            auto* st = llvm::cast<llvm::StructType>(lty);
                            if (wv.aux_int < 0 || static_cast<unsigned>(wv.aux_int) >= st->getNumElements()) {
                                llgo2::set_err(err_out, "OpFieldAddr index out of range in " + wf.name +
                                    " idx=" + std::to_string(wv.aux_int) + " numElems=" + std::to_string(st->getNumElements()));
                                return -1;
                            }
                            llvals[vid] = builder.CreateStructGEP(lty, basePtr, static_cast<unsigned>(wv.aux_int));
                        } else if (basePtr && lty->isVectorTy()) {
                            // ADR-07: simd/archsimd internal field `.vals` starts at byte offset 0 of `<N x T>`.
                            llvals[vid] = basePtr;
                        }
                        break;
                    }
                    case OpFieldExtract: {
                        llvm::Value* sv = llvals[arg_of(wv, 0)];
                        if (sv && sv->getType()->isStructTy()) {
                            auto* st = llvm::cast<llvm::StructType>(sv->getType());
                            if (wv.aux_int < 0 || static_cast<unsigned>(wv.aux_int) >= st->getNumElements()) {
                                llgo2::set_err(err_out, "OpFieldExtract index out of range in " + wf.name +
                                    " idx=" + std::to_string(wv.aux_int) + " numElems=" + std::to_string(st->getNumElements()));
                                return -1;
                            }
                            llvals[vid] = builder.CreateExtractValue(sv, {static_cast<unsigned>(wv.aux_int)});
                        } else if (sv && sv->getType()->isVectorTy() && lty && !lty->isVoidTy()) {
                            auto* tmp = getScratchAlloca(sv->getType());
                            builder.CreateStore(sv, tmp);
                            llvals[vid] = builder.CreateLoad(lty, tmp);
                        }
                        break;
                    }
                    case OpLoad: {
                        if (elidedCopyLoad[vid]) {
                            break;
                        }
                        llvm::Value* ptr = llvals[arg_of(wv, 0)];
                        if (wv.type == 0) lty = ul.wordIntTy();
                        if (ptr && !lty->isVoidTy()) {
                            auto* ld = builder.CreateLoad(lty, ptr);
                            if ((wv.flags & FlagVolatile) != 0) {
                                ld->setVolatile(true);
                            }
                            llvals[vid] = ld;
                        }
                        break;
                    }
                    case OpStore:
                    case OpWriteBarrier: {
                        if (elidedSRetStore[vid]) {
                            break;
                        }
                        llvm::Value* ptr = llvals[arg_of(wv, 0)];
                        if (storeCopySrc[vid] != kNoValue) {
                            uint32_t ldId = storeCopySrc[vid];
                            llvm::Value* srcPtr = llvals[arg_of(wf.values[ldId], 0)];
                            llvm::Type* ldTy = ul.toLLVMType(wf.values[ldId].type);
                            if (ptr && srcPtr && ldTy && ldTy->isSized()) {
                                uint64_t sz = mod.getDataLayout().getTypeAllocSize(ldTy);
                                builder.CreateMemMove(
                                    ptr, llvm::MaybeAlign(1),
                                    srcPtr, llvm::MaybeAlign(1),
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz));
                            }
                            break;
                        }
                        uint32_t val_id = arg_of(wv, 1);
                        if (val_id < n_vals && callSRetSlot[val_id] != nullptr && ptr) {
                            llvm::Type* cTy = ul.toLLVMType(wf.values[val_id].type);
                            if (cTy && cTy->isSized()) {
                                uint64_t sz = mod.getDataLayout().getTypeAllocSize(cTy);
                                builder.CreateMemMove(
                                    ptr, llvm::MaybeAlign(1),
                                    callSRetSlot[val_id], llvm::MaybeAlign(1),
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz));
                            }
                            break;
                        }
                        llvm::Value* val = llvals[val_id];
                        if (!ptr || !val || val->getType()->isVoidTy()) break;
                        if (auto* ai = llvm::dyn_cast<llvm::AllocaInst>(ptr)) {
                            val = ul.coerceValue(builder, val, ai->getAllocatedType(), ul.isUnsignedType(wf.values[val_id].type));
                        } else if (auto* gv = llvm::dyn_cast<llvm::GlobalVariable>(ptr)) {
                            val = ul.coerceValue(builder, val, gv->getValueType(), ul.isUnsignedType(wf.values[val_id].type));
                        }
                        if (llvm::isa<llvm::ConstantAggregateZero>(val) && val->getType()->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(val->getType()) > 64) {
                            uint64_t sz = mod.getDataLayout().getTypeAllocSize(val->getType());
                            builder.CreateMemSet(
                                ptr,
                                llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz),
                                llvm::MaybeAlign(1));
                            break;
                        }
                        auto* st = builder.CreateStore(val, ptr);
                        if ((wv.flags & FlagVolatile) != 0) {
                            st->setVolatile(true);
                        }
                        break;
                    }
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
                        auto* fn = ul.getOrDeclareRuntime("__llgo2_str_concat");
                        llvals[vid] = builder.CreateCall(fn, {
                            builder.CreateExtractValue(a, {0}),
                            builder.CreateExtractValue(a, {1}),
                            builder.CreateExtractValue(b, {0}),
                            builder.CreateExtractValue(b, {1}),
                        });
                        break;
                    }
                    case OpStringEq: {
                        llvm::Value* a = llvals[arg_of(wv, 0)];
                        llvm::Value* b = llvals[arg_of(wv, 1)];
                        auto* fn = ul.getOrDeclareRuntime("__llgo2_str_eq");
                        llvals[vid] = builder.CreateCall(fn, {
                            builder.CreateExtractValue(a, {0}),
                            builder.CreateExtractValue(a, {1}),
                            builder.CreateExtractValue(b, {0}),
                            builder.CreateExtractValue(b, {1}),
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
                                llvm::Value* oob = builder.CreateICmpUGE(idx, slen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                const char* pbSym = ul.isUnsignedType(wf.values[idxId].type) ? "__llgo2_panic_bounds_u" : "__llgo2_panic_bounds";
                                builder.CreateCall(ul.getOrDeclareRuntime(pbSym), {idx, slen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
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
                                llvm::Value* alen = llvm::ConstantInt::get(ul.wordIntTy(), arrLen);
                                llvm::Value* oob = builder.CreateICmpUGE(idx, alen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                const char* pbSym = ul.isUnsignedType(wf.values[idxId].type) ? "__llgo2_panic_bounds_u" : "__llgo2_panic_bounds";
                                builder.CreateCall(ul.getOrDeclareRuntime(pbSym), {idx, alen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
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
                                llvm::Value* alen = llvm::ConstantInt::get(ul.wordIntTy(), arrLen);
                                llvm::Value* oob = builder.CreateICmpUGE(idx, alen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                const char* pbSym = ul.isUnsignedType(wf.values[idxId].type) ? "__llgo2_panic_bounds_u" : "__llgo2_panic_bounds";
                                builder.CreateCall(ul.getOrDeclareRuntime(pbSym), {idx, alen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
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
                                llvm::Value* oob = builder.CreateICmpUGE(idx, slen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                const char* pbSym = ul.isUnsignedType(wf.values[idxId].type) ? "__llgo2_panic_bounds_u" : "__llgo2_panic_bounds";
                                builder.CreateCall(ul.getOrDeclareRuntime(pbSym), {idx, slen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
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
                            llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
                            llvm::Value* bad = builder.CreateOr(
                                builder.CreateICmpSLT(lenV, zero64),
                                builder.CreateOr(builder.CreateICmpSLT(capV, zero64), builder.CreateICmpSGT(lenV, capV)));
                            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "zmake.oob", llfn);
                            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "zmake.ok", llfn);
                            builder.CreateCondBr(bad, trapBB, okBB);
                            builder.SetInsertPoint(trapBB);
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {lenV, capV});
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
                        if ((wv.flags & FlagStackSlice) != 0 && elemSz > 0 && !is_resume_fn) {
                            if (auto* ci = llvm::dyn_cast<llvm::ConstantInt>(capV)) {
                                int64_t cval = ci->getSExtValue();
                                if (cval > 0 && cval <= 4096 && cval * elemSz <= 4096) {
                                    llvm::Value* zero64 = llvm::ConstantInt::get(i64Ty, 0);
                                    llvm::Value* badLen = builder.CreateOr(
                                        builder.CreateICmpSLT(lenV, zero64),
                                        builder.CreateICmpSGT(lenV, capV));
                                    auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "smake.oob", llfn);
                                    auto* okBB = llvm::BasicBlock::Create(sess->ctx, "smake.ok", llfn);
                                    auto* br = builder.CreateCondBr(badLen, trapBB, okBB);
                                    llvm::MDBuilder mdb(sess->ctx);
                                    br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                                    builder.SetInsertPoint(trapBB);
                                    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_makeslice"), {lenV, capV});
                                    builder.CreateUnreachable();
                                    builder.SetInsertPoint(okBB);
                                    exitBBs[bi] = okBB;
                                    uint64_t totalBytes = static_cast<uint64_t>(cval * elemSz);
                                    llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                                    auto* arrTy = llvm::ArrayType::get(llvm::Type::getInt8Ty(sess->ctx), totalBytes);
                                    auto* buf = eb.CreateAlloca(arrTy);
                                    buf->setAlignment(llvm::Align(8));
                                    builder.CreateMemSet(buf, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                                         llvm::ConstantInt::get(i64Ty, totalBytes), llvm::MaybeAlign(8));
                                    llvm::Value* sv = llvm::UndefValue::get(ul.sliceStructTy());
                                    sv = builder.CreateInsertValue(sv, buf, {0});
                                    sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, lenV, ul.wordIntTy(), false), {1});
                                    sv = builder.CreateInsertValue(sv, ul.coerceValue(builder, capV, ul.wordIntTy(), false), {2});
                                    llvals[vid] = sv;
                                    break;
                                }
                            }
                        }
                        llvm::Value* esz = llvm::ConstantInt::get(i64Ty, elemSz);
                        llvm::Value* dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_make_data"), {esz, lenV, capV});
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
                        llvm::Value* esz = llvm::ConstantInt::get(i64Ty, wv.aux_int >= 0 ? wv.aux_int : 0);
                        auto* tmp = getScratchAlloca(ul.sliceStructTy());
                        builder.CreateStore(sv, tmp);
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_grow"), {tmp, esz, newLen});
                        llvm::Value* grownSlice = builder.CreateLoad(ul.sliceStructTy(), tmp);
                        builder.CreateBr(joinBB);

                        builder.SetInsertPoint(joinBB);
                        exitBBs[bi] = joinBB;
                        auto* slicePhi = builder.CreatePHI(ul.sliceStructTy(), 2);
                        slicePhi->addIncoming(fastSlice, fastBB);
                        slicePhi->addIncoming(grownSlice, growBB);
                        llvm::Value* ptr = builder.CreateExtractValue(slicePhi, {0});
                        for (uint16_t k = 0; k < nElems; k++) {
                            uint32_t evId = arg_of(wv, 1 + k);
                            llvm::Value* ev = llvals[evId];
                            llvm::Type* elemTy = (wv.type < ul.types.size()) ? ul.toLLVMType(ul.types[wv.type].elem) : ev->getType();
                            ev = ul.coerceValue(builder, ev, elemTy, ul.isUnsignedType(wf.values[evId].type));
                            llvm::Value* idxV = (k == 0) ? oldLen : builder.CreateAdd(oldLen, llvm::ConstantInt::get(i64Ty, k));
                            llvm::Value* dst = builder.CreateInBoundsGEP(elemTy, ptr, idxV);
                            builder.CreateStore(ev, dst);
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
                            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "sub.oob", llfn);
                            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "sub.ok", llfn);
                            auto* br = builder.CreateCondBr(bad, trapBB, okBB);
                            llvm::MDBuilder mdb(sess->ctx);
                            br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                            builder.SetInsertPoint(trapBB);
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            int64_t flags = (isLenLimit ? 1 : 0) | (maxCap ? 2 : 0) |
                                            (loUnsigned ? 4 : 0) | (hiUnsigned ? 8 : 0) | (maxUnsigned ? 16 : 0);
                            llvm::Value* maxArg = maxCap ? ul.coerceValue(builder, maxCap, i64Ty, maxUnsigned)
                                                         : llvm::ConstantInt::get(i64Ty, 0);
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_slice_bounds"),
                                               {ul.coerceValue(builder, lo, i64Ty, loUnsigned),
                                                ul.coerceValue(builder, hi, i64Ty, hiUnsigned),
                                                maxArg,
                                                ul.coerceValue(builder, limit, i64Ty, false),
                                                llvm::ConstantInt::get(i64Ty, flags)});
                            builder.CreateUnreachable();
                            builder.SetInsertPoint(okBB);
                            exitBBs[bi] = okBB;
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
                                    auto* bad = builder.CreateICmpUGT(lo, hi);
                                    auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "sub.oob", llfn);
                                    auto* okBB = llvm::BasicBlock::Create(sess->ctx, "sub.ok", llfn);
                                    auto* br = builder.CreateCondBr(bad, trapBB, okBB);
                                    llvm::MDBuilder mdb(sess->ctx);
                                    br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                                    builder.SetInsertPoint(trapBB);
                                    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                                    int64_t flags = (loUnsigned ? 4 : 0);
                                    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_slice_bounds"),
                                                       {ul.coerceValue(builder, lo, i64Ty, loUnsigned),
                                                        ul.coerceValue(builder, hi, i64Ty, false),
                                                        llvm::ConstantInt::get(i64Ty, 0),
                                                        ul.coerceValue(builder, baseCap, i64Ty, false),
                                                        llvm::ConstantInt::get(i64Ty, flags)});
                                    builder.CreateUnreachable();
                                    builder.SetInsertPoint(okBB);
                                    exitBBs[bi] = okBB;
                                } else {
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
                    case OpPackTuple: {
                        auto* st = llvm::dyn_cast<llvm::StructType>(lty);
                        if (!st && wv.arg_len > 0) {
                            std::vector<llvm::Type*> etys;
                            etys.reserve(wv.arg_len);
                            for (uint16_t k = 0; k < wv.arg_len; k++) {
                                llvm::Value* av = llvals[arg_of(wv, k)];
                                etys.push_back(av ? av->getType() : ul.wordIntTy());
                            }
                            st = llvm::StructType::get(sess->ctx, etys);
                        }
                        if (st) {
                            llvm::Value* agg = llvm::UndefValue::get(st);
                            for (uint16_t k = 0; k < wv.arg_len && k < st->getNumElements(); k++) {
                                uint32_t aid = arg_of(wv, k);
                                llvm::Value* av = llvals[aid];
                                if (!av) {
                                    av = llvm::Constant::getNullValue(st->getElementType(k));
                                } else {
                                    av = ul.coerceValue(builder, av, st->getElementType(k), ul.isUnsignedType(wf.values[aid].type));
                                    if (av->getType() != st->getElementType(k)) {
                                        av = llvm::Constant::getNullValue(st->getElementType(k));
                                    }
                                }
                                agg = builder.CreateInsertValue(agg, av, {static_cast<unsigned>(k)});
                            }
                            llvals[vid] = agg;
                        }
                        break;
                    }
                    case OpExtractTuple: {
                        llvm::Value* tup = llvals[arg_of(wv, 0)];
                        if (tup && tup->getType()->isStructTy()) {
                            auto* st = llvm::cast<llvm::StructType>(tup->getType());
                            if (wv.aux_int < 0 || static_cast<unsigned>(wv.aux_int) >= st->getNumElements()) {
                                llgo2::set_err(err_out, "OpExtractTuple index out of range in " + wf.name +
                                    " idx=" + std::to_string(wv.aux_int) + " numElems=" + std::to_string(st->getNumElements()));
                                return -1;
                            }
                            llvals[vid] = builder.CreateExtractValue(tup, {static_cast<unsigned>(wv.aux_int)});
                        }
                        break;
                    }
                    case OpMakeClosure: {
                        uint32_t envArgId = arg_of(wv, 0);
                        bool envIsNil = (envArgId < wf.values.size() && wf.values[envArgId].op == OpConstNil);
                        llvm::Value* envPtr = llvals[envArgId];
                        llvm::Function* fn = nullptr;
                        if (auto it = ul.funcs_by_sym.find(wv.aux_sym); it != ul.funcs_by_sym.end()) {
                            fn = it->second;
                        }
                        llvm::Constant* fnConst = fn ? static_cast<llvm::Constant*>(fn)
                                                     : static_cast<llvm::Constant*>(llvm::ConstantPointerNull::get(ptrTy));
                        if (envIsNil || !envPtr || llvm::isa<llvm::ConstantPointerNull>(envPtr)) {
                            // Zero-capture function value: static LinkOnceODR { ptr @fn } constant (0 heap alloc!).
                            std::string fvName = "__llgo2_fv." + wv.aux_sym;
                            llvm::GlobalVariable* fvGV = mod.getGlobalVariable(fvName);
                            if (!fvGV) {
                                auto* fvTy = llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
                                fvGV = new llvm::GlobalVariable(
                                    mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
                                    llvm::ConstantStruct::get(fvTy, {fnConst}), fvName);
                            }
                            llvals[vid] = fvGV;
                        } else {
                            // Capturing closure: store @fn into field 0 of inline *funcval envStruct!
                            builder.CreateStore(fnConst, envPtr);
                            llvals[vid] = envPtr;
                        }
                        break;
                    }
                    case OpCallClosure: {
                        llvm::Value* fv = llvals[arg_of(wv, 0)];
                        if (!fv || !fv->getType()->isPointerTy()) {
                            break;
                        }
                        auto* isNull = builder.CreateICmpEQ(fv, llvm::ConstantPointerNull::get(ptrTy));
                        auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "cl.nil.trap", llfn);
                        auto* okBB = llvm::BasicBlock::Create(sess->ctx, "cl.nil.ok", llfn);
                        auto* br = builder.CreateCondBr(isNull, trapBB, okBB);
                        llvm::MDBuilder mdb(sess->ctx);
                        br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                        builder.SetInsertPoint(trapBB);
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
                        builder.CreateUnreachable();
                        builder.SetInsertPoint(okBB);
                        exitBBs[bi] = okBB;
                        llvm::Value* fnPtr = builder.CreateLoad(ptrTy, fv);
                        auto* fty = ul.signatureToLLVMFuncType(static_cast<uint32_t>(wv.aux_int), true);
                        std::vector<llvm::Value*> cargs;
                        cargs.push_back(fv);
                        uint16_t n_args = wv.arg_len >= 2 ? wv.arg_len - 2 : 0; // exclude closure + trailing mem
                        for (uint16_t k = 0; k < n_args && (k + 1) < fty->getNumParams(); k++) {
                            uint32_t aid = arg_of(wv, 1 + k);
                            llvm::Value* av = ul.coerceValue(builder, llvals[aid], fty->getParamType(k + 1), ul.isUnsignedType(wf.values[aid].type));
                            cargs.push_back(av);
                        }
                        llvm::CallInst* ci = builder.CreateCall(fty, fnPtr, cargs);
                        if (!ul.is_wasm) {
                            ci->addParamAttr(0, llvm::Attribute::SwiftSelf);
                        }
                        if (is_defer_fwd_wrapper || wf.blocks[bi].label == "defer.call" || wf.blocks[bi].label == "defer.unwind") {
                            ci->setIsNoInline();
                        }
                        if (!fty->getReturnType()->isVoidTy()) llvals[vid] = ci;
                        break;
                    }
                    case OpMakeInterface:
                        emit_make_interface(fctx, vid, wv);
                        break;
                    case OpIfaceInvoke:
                        emit_iface_invoke(fctx, vid, wv, wb);
                        break;
                    case OpNilCheck: {
                        if ((wv.flags & FlagNonNil) != 0) break;
                        llvm::Value* p = llvals[arg_of(wv, 0)];
                        llvm::Value* chkPtr = nullptr;
                        if (p && p->getType()->isPointerTy()) {
                            chkPtr = p;
                        } else if (p && p->getType() == ul.ifaceStructTy()) {
                            chkPtr = builder.CreateExtractValue(p, {0});
                        }
                        if (chkPtr) {
                            llvm::Value* isNull = builder.CreateICmpEQ(chkPtr, llvm::ConstantPointerNull::get(ptrTy));
                            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "nil.trap", llfn);
                            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "nil.ok", llfn);
                            builder.CreateCondBr(isNull, trapBB, okBB);
                            builder.SetInsertPoint(trapBB);
                            if (str_ends_with(wf.name, "$iface") && wf.name.find("$prom$") == std::string::npos &&
                                bi == 0 && p && p->getType()->isPointerTy()) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_wrap"));
                            } else {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
                            }
                            builder.CreateUnreachable();
                            builder.SetInsertPoint(okBB);
                            exitBBs[bi] = okBB;
                        }
                        break;
                    }
                    case OpMapMake: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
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
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
                        uint32_t mid = arg_of(wv, 0);
                        uint32_t kid = arg_of(wv, 1);
                        uint32_t vidArg = arg_of(wv, 2);
                        uint32_t mapTid = wf.values[mid].type;
                        llvm::Value* mp = llvals[mid];
                        llvm::Value* kv = llvals[kid];
                        llvm::Value* vv = llvals[vidArg];
                        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, mapTid);

                        uint32_t ktid = (mapTid < ul.types.size()) ? ul.types[mapTid].key : 0;
                        uint32_t etid = (mapTid < ul.types.size()) ? ul.types[mapTid].elem : 0;
                        uint8_t kKind = (ktid > 0 && ktid < ul.types.size()) ? ul.types[ktid].kind : 0;
                        llvm::Type* eLL = (etid > 0 && etid < ul.types.size()) ? ul.toLLVMType(etid) : vv->getType();
                        uint64_t eSz = (eLL && eLL->isSized()) ? mod.getDataLayout().getTypeAllocSize(eLL) : 0;
                        uint64_t eAl = (eLL && eLL->isSized()) ? mod.getDataLayout().getABITypeAlign(eLL).value() : 1;
                        uint64_t kSz = kv->getType()->isSized() ? mod.getDataLayout().getTypeAllocSize(kv->getType()) : 0;
                        bool directElem = (eSz <= 128);

                        llvm::Value* slotPtr = nullptr;
                        if (directElem && kKind == TypeString && eAl <= 2 * ul.ptr_size) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapassign_faststr"), {mapRT, mp, kv});
                        } else if (directElem && eAl <= 8 && ul.word_size == 8 && kSz == 8 &&
                                   (kKind == TypeInt64 || kKind == TypeUint64 || kKind == TypeInt ||
                                    kKind == TypeUint || kKind == TypeUintptr)) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapassign_fast64"), {
                                mapRT, mp, ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(ktid)),
                            });
                        } else if (directElem && eAl <= 8 && ul.word_size == 8 && kSz == 8 &&
                                   (kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan)) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapassign_fast64ptr"), {
                                mapRT, mp, ul.coerceValue(builder, kv, ptrTy, true),
                            });
                        } else if (directElem && kSz == 4 &&
                                   (kKind == TypeInt32 || kKind == TypeUint32 ||
                                    (ul.word_size == 4 && (kKind == TypeInt || kKind == TypeUint || kKind == TypeUintptr)))) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapassign_fast32"), {
                                mapRT, mp, ul.coerceValue(builder, kv, i32Ty, ul.isUnsignedType(ktid)),
                            });
                        } else if (directElem && ul.word_size == 4 && kSz == 4 &&
                                   (kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan)) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapassign_fast32ptr"), {
                                mapRT, mp, ul.coerceValue(builder, kv, ptrTy, true),
                            });
                        } else {
                            auto* ktmp = getScratchAlloca(kv->getType());
                            builder.CreateStore(kv, ktmp);
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapassign"), {mapRT, mp, ktmp});
                        }
                        builder.CreateStore(vv, slotPtr);
                        break;
                    }
                    case OpMapGet: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
                        uint32_t mid = arg_of(wv, 0);
                        uint32_t kid = arg_of(wv, 1);
                        uint32_t mapTid = wf.values[mid].type;
                        llvm::Value* mp = llvals[mid];
                        llvm::Value* kv = llvals[kid];
                        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, mapTid);

                        llvm::Type* valTy = lty;
                        bool commaOk = (wv.aux_int == 1);
                        if (commaOk && lty->isStructTy() && lty->getStructNumElements() >= 2) {
                            valTy = lty->getStructElementType(0);
                        }
                        uint32_t ktid = (mapTid < ul.types.size()) ? ul.types[mapTid].key : 0;
                        uint32_t etid = (mapTid < ul.types.size()) ? ul.types[mapTid].elem : 0;
                        uint8_t kKind = (ktid > 0 && ktid < ul.types.size()) ? ul.types[ktid].kind : 0;
                        llvm::Type* eLL = (etid > 0 && etid < ul.types.size()) ? ul.toLLVMType(etid) : valTy;
                        uint64_t eSz = (eLL && eLL->isSized()) ? mod.getDataLayout().getTypeAllocSize(eLL) : 0;
                        uint64_t eAl = (eLL && eLL->isSized()) ? mod.getDataLayout().getABITypeAlign(eLL).value() : 1;
                        uint64_t kSz = kv->getType()->isSized() ? mod.getDataLayout().getTypeAllocSize(kv->getType()) : 0;
                        uint64_t vSz = valTy->isSized() ? mod.getDataLayout().getTypeAllocSize(valTy) : 0;
                        bool directElem = (eSz <= 128);
                        bool useFastStr = directElem && kKind == TypeString && eAl <= 2 * ul.ptr_size;
                        bool useFast64 = directElem && eAl <= 8 && ul.word_size == 8 && kSz == 8 &&
                                         (kKind == TypeInt64 || kKind == TypeUint64 || kKind == TypeInt ||
                                          kKind == TypeUint || kKind == TypeUintptr ||
                                          kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan);
                        bool useFast32 = directElem && kSz == 4 &&
                                         (kKind == TypeInt32 || kKind == TypeUint32 ||
                                          (ul.word_size == 4 && (kKind == TypeInt || kKind == TypeUint || kKind == TypeUintptr ||
                                                                  kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan)));

                        // When !commaOk and sizeof(V) <= abi.ZeroValSize (1024), mapaccess1*
                        // always returns a valid pointer (either the entry or &runtime.zeroVal[0]),
                        // allowing a single branchless load!
                        if (!commaOk && vSz <= 1024) {
                            llvm::Value* elemPtr = nullptr;
                            if (useFastStr) {
                                elemPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess1_faststr"), {mapRT, mp, kv});
                            } else if (useFast64) {
                                elemPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess1_fast64"), {
                                    mapRT, mp, ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(ktid)),
                                });
                            } else if (useFast32) {
                                elemPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess1_fast32"), {
                                    mapRT, mp, ul.coerceValue(builder, kv, i32Ty, ul.isUnsignedType(ktid)),
                                });
                            } else {
                                auto* ktmp = getScratchAlloca(kv->getType());
                                builder.CreateStore(kv, ktmp);
                                elemPtr = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess1"), {mapRT, mp, ktmp});
                            }
                            llvals[vid] = builder.CreateLoad(valTy, elemPtr);
                        } else {
                            llvm::Value* resPair = nullptr;
                            if (useFastStr) {
                                resPair = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess2_faststr"), {mapRT, mp, kv});
                            } else if (useFast64) {
                                resPair = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess2_fast64"), {
                                    mapRT, mp, ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(ktid)),
                                });
                            } else if (useFast32) {
                                resPair = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess2_fast32"), {
                                    mapRT, mp, ul.coerceValue(builder, kv, i32Ty, ul.isUnsignedType(ktid)),
                                });
                            } else {
                                auto* ktmp = getScratchAlloca(kv->getType());
                                builder.CreateStore(kv, ktmp);
                                resPair = builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapaccess2"), {mapRT, mp, ktmp});
                            }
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
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
                        uint32_t mid = arg_of(wv, 0);
                        uint32_t kid = arg_of(wv, 1);
                        uint32_t mapTid = wf.values[mid].type;
                        llvm::Value* mp = llvals[mid];
                        llvm::Value* kv = llvals[kid];
                        llvm::Constant* mapRT = emit_or_get_rtype(sess, mod, ul, mapTid);

                        uint32_t ktid = (mapTid < ul.types.size()) ? ul.types[mapTid].key : 0;
                        uint32_t etid = (mapTid < ul.types.size()) ? ul.types[mapTid].elem : 0;
                        uint8_t kKind = (ktid > 0 && ktid < ul.types.size()) ? ul.types[ktid].kind : 0;
                        llvm::Type* eLL = (etid > 0 && etid < ul.types.size()) ? ul.toLLVMType(etid) : nullptr;
                        uint64_t eSz = (eLL && eLL->isSized()) ? mod.getDataLayout().getTypeAllocSize(eLL) : 0;
                        uint64_t eAl = (eLL && eLL->isSized()) ? mod.getDataLayout().getABITypeAlign(eLL).value() : 1;
                        uint64_t kSz = kv->getType()->isSized() ? mod.getDataLayout().getTypeAllocSize(kv->getType()) : 0;
                        bool directElem = (eSz <= 128);

                        if (directElem && kKind == TypeString && eAl <= 2 * ul.ptr_size) {
                            builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapdelete_faststr"), {mapRT, mp, kv});
                        } else if (directElem && eAl <= 8 && ul.word_size == 8 && kSz == 8 &&
                                   (kKind == TypeInt64 || kKind == TypeUint64 || kKind == TypeInt ||
                                    kKind == TypeUint || kKind == TypeUintptr ||
                                    kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan)) {
                            builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapdelete_fast64"), {
                                mapRT, mp, ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(ktid)),
                            });
                        } else if (directElem && kSz == 4 &&
                                   (kKind == TypeInt32 || kKind == TypeUint32 ||
                                    (ul.word_size == 4 && (kKind == TypeInt || kKind == TypeUint || kKind == TypeUintptr ||
                                                            kKind == TypePointer || kKind == TypeUnsafePtr || kKind == TypeChan)))) {
                            builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapdelete_fast32"), {
                                mapRT, mp, ul.coerceValue(builder, kv, i32Ty, ul.isUnsignedType(ktid)),
                            });
                        } else {
                            auto* ktmp = getScratchAlloca(kv->getType());
                            builder.CreateStore(kv, ktmp);
                            builder.CreateCall(ul.getOrDeclareRuntime("runtime.mapdelete"), {mapRT, mp, ktmp});
                        }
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
                    case OpChanTrySend: {
                        llvm::Value* ch = llvals[arg_of(wv, 0)];
                        llvm::Value* varg = llvals[arg_of(wv, 1)];
                        if ((wv.flags & FlagNonBlocking) != 0) {
                            // Select non-blocking try-send: varg is value, materialize into temp alloca.
                            auto* tmp = getScratchAlloca(varg->getType());
                            builder.CreateStore(varg, tmp);
                            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_send_nb"), {ch, tmp});
                        } else {
                            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_send"), {ch, varg});
                        }
                        break;
                    }
                    case OpChanTryRecv: {
                        llvm::Value* ch = llvals[arg_of(wv, 0)];
                        if ((wv.flags & FlagNonBlocking) != 0) {
                            // Select non-blocking try-recv returning TypeTuple{Elem, ok, ready}.
                            auto* st = llvm::cast<llvm::StructType>(lty);
                            llvm::Type* elemTy = st->getElementType(0);
                            llvm::Type* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
                            auto* valTmp = getScratchAlloca(elemTy, 0);
                            auto* okTmp = getScratchAlloca(llvm::Type::getInt8Ty(sess->ctx), 1);
                            builder.CreateStore(llvm::Constant::getNullValue(elemTy), valTmp);
                            builder.CreateStore(llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0), okTmp);
                            llvm::Value* ready = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_recv_nb"), {ch, valTmp, okTmp});
                            llvm::Value* vLd = builder.CreateLoad(elemTy, valTmp);
                            llvm::Value* okByte = builder.CreateLoad(llvm::Type::getInt8Ty(sess->ctx), okTmp);
                            llvm::Value* okBool = builder.CreateICmpNE(okByte, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0));
                            llvm::Value* tup = llvm::UndefValue::get(st);
                            tup = builder.CreateInsertValue(tup, vLd, {0});
                            tup = builder.CreateInsertValue(tup, okBool, {1});
                            tup = builder.CreateInsertValue(tup, ready, {2});
                            llvals[vid] = tup;
                        } else {
                            llvm::Value* outValPtr = llvals[arg_of(wv, 1)];
                            llvm::Value* outOkPtr = llvals[arg_of(wv, 2)];
                            llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_try_recv"), {ch, outValPtr, outOkPtr});
                        }
                        break;
                    }
                    case OpChanClose: {
                        llvm::Value* ch = llvals[arg_of(wv, 0)];
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_chan_close"), {ch});
                        break;
                    }
                    case OpTypeAssert:
                        emit_type_assert(fctx, vid, wv, lty);
                        break;
                    case OpDeferPush: {
                        if (eh_lpad_bb) {
                            // ADR-02: Native DWARF EH uses zero-cost invoke/landingpad!
                            llvals[vid] = llvm::ConstantInt::get(ul.wordIntTy(), 0);
                            break;
                        }
                        if (coro_has_defer && panic_frame_alloca) {
                            // Already installed & armed by coro.defer.entry before switch(state).
                            llvals[vid] = llvm::ConstantInt::get(ul.wordIntTy(), 0);
                            break;
                        }
                        // Fallback setjmp/longjmp panic/defer frame (Wasm / Windows).
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* frameArrTy = llvm::ArrayType::get(llvm::Type::getInt64Ty(sess->ctx), 96);
                        panic_frame_alloca = eb.CreateAlloca(frameArrTy, nullptr, ".panic.frame");
                        llvm::Value* jbufPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_push"), {panic_frame_alloca});
                        const char* sjSym = (sess->triple.find("windows") != std::string::npos ||
                                             sess->triple.find("wasm") != std::string::npos)
                            ? "setjmp" : "_setjmp";
                        llvm::Value* sj = builder.CreateCall(ul.getOrDeclareRuntime(sjSym), {jbufPtr});
                        llvals[vid] = ul.coerceValue(builder, sj, ul.wordIntTy(), false);
                        break;
                    }
                    case OpDeferRun: {
                        if (wv.aux_int == 5) {
                            llvm::Value* fp = llvals[arg_of(wv, 0)];
                            llvm::Value* fv = llvals[arg_of(wv, 1)];
                            if (fp && fp->getType()->isPointerTy() && fv && fv->getType()->isPointerTy()) {
                                const char* pushSym = use_dwarf_eh ? "__llgo2_eh_foreign_defer_push" : "__llgo2_defer_push";
                                builder.CreateCall(ul.getOrDeclareRuntime(pushSym), {fp, fv});
                            }
                            break;
                        }
                        if (eh_lpad_bb && eh_catch_slot) {
                            if (wv.aux_int == 0) {
                                // Normal return pop: zero-cost no-op under DWARF EH!
                            } else if (wv.aux_int == 1) {
                                // End of unwind (or dynamic-defer normal return): inline active guard!
                                auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                                auto* catchArrTy = llvm::ArrayType::get(i64Ty, 4);
                                llvm::Value* activePtr = builder.CreateInBoundsGEP(
                                    catchArrTy, eh_catch_slot,
                                    {llvm::ConstantInt::get(i64Ty, 0), llvm::ConstantInt::get(i64Ty, 2)});
                                llvm::Value* activeVal = builder.CreateLoad(i64Ty, activePtr);
                                llvm::Value* isActive = builder.CreateICmpNE(activeVal, llvm::ConstantInt::get(i64Ty, 0));
                                auto* endBB = llvm::BasicBlock::Create(sess->ctx, "eh.end", llfn);
                                auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "eh.done", llfn);
                                builder.CreateCondBr(isActive, endBB, doneBB);
                                builder.SetInsertPoint(endBB);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_end_catch"), {eh_catch_slot});
                                builder.CreateBr(doneBB);
                                builder.SetInsertPoint(doneBB);
                                exitBBs[bi] = doneBB;
                            } else if (wv.aux_int == 2) {
                                llvm::Value* fv = llvals[arg_of(wv, 0)];
                                if (fv && fv->getType()->isPointerTy()) {
                                    if (coro_has_defer) {
                                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_coro_defer_push"), {llfn->getArg(0), fv});
                                    } else if (eh_dyn_list) {
                                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_defer_push"), {eh_dyn_list, fv});
                                    }
                                }
                            } else if (wv.aux_int == 3) {
                                llvm::Value* listArg = coro_has_defer
                                    ? static_cast<llvm::Value*>(llfn->getArg(0))
                                    : static_cast<llvm::Value*>(eh_dyn_list);
                                if (listArg) {
                                    const char* popSym = coro_has_defer ? "__llgo2_eh_coro_defer_pop" : "__llgo2_eh_defer_pop";
                                    auto* loopBB = llvm::BasicBlock::Create(sess->ctx, "eh.drain.loop", llfn);
                                    auto* callBB = llvm::BasicBlock::Create(sess->ctx, "eh.drain.call", llfn);
                                    auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "eh.drain.done", llfn);
                                    builder.CreateBr(loopBB);
                                    builder.SetInsertPoint(loopBB);
                                    llvm::Value* fv = builder.CreateCall(ul.getOrDeclareRuntime(popSym), {listArg});
                                    llvm::Value* hasMore = builder.CreateICmpNE(fv, llvm::ConstantPointerNull::get(ptrTy));
                                    builder.CreateCondBr(hasMore, callBB, doneBB);
                                    builder.SetInsertPoint(callBB);
                                    llvm::Value* fnPtr = builder.CreateLoad(ptrTy, fv);
                                    auto* fv0Ty = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), {ptrTy}, false);
                                    auto* ci = builder.CreateCall(fv0Ty, fnPtr, {fv});
                                    if (!ul.is_wasm) ci->addParamAttr(0, llvm::Attribute::SwiftSelf);
                                    builder.CreateBr(loopBB);
                                    builder.SetInsertPoint(doneBB);
                                    exitBBs[bi] = doneBB;
                                }
                            } else if (wv.aux_int == 4) {
                                if (coro_has_defer) {
                                    llvm::Value* pi = builder.CreatePtrToInt(llfn->getArg(0), ul.wordIntTy());
                                    llvm::Value* tagged = builder.CreateOr(pi, llvm::ConstantInt::get(ul.wordIntTy(), 1));
                                    llvals[vid] = builder.CreateIntToPtr(tagged, ptrTy);
                                } else if (eh_dyn_list) {
                                    llvals[vid] = eh_dyn_list;
                                } else {
                                    llvals[vid] = llvm::ConstantPointerNull::get(ptrTy);
                                }
                            }
                            break;
                        }
                        if (panic_frame_alloca) {
                            if (wv.aux_int == 0) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_pop"), {panic_frame_alloca});
                            } else if (wv.aux_int == 1) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_finish"), {panic_frame_alloca});
                            } else if (wv.aux_int == 2) {
                                llvm::Value* fv = llvals[arg_of(wv, 0)];
                                if (fv && fv->getType()->isPointerTy()) {
                                    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_defer_push"), {panic_frame_alloca, fv});
                                }
                            } else if (wv.aux_int == 3) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_defer_drain"), {panic_frame_alloca});
                            } else if (wv.aux_int == 4) {
                                llvals[vid] = panic_frame_alloca;
                            }
                        }
                        break;
                    }
                    case OpPanic: {
                        llvm::Value* iv = llvals[arg_of(wv, 0)];
                        llvm::Value* vt = llvm::ConstantPointerNull::get(ptrTy);
                        llvm::Value* dp = llvm::ConstantPointerNull::get(ptrTy);
                        if (iv && iv->getType()->isStructTy() && iv->getType()->getStructNumElements() >= 2) {
                            vt = builder.CreateExtractValue(iv, {0});
                            dp = builder.CreateExtractValue(iv, {1});
                        }
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_throw"), {vt, dp});
                        break;
                    }
                    case OpRecover: {
                        auto* tmp = getScratchAlloca(ul.ifaceStructTy());
                        llvm::Value* fpVal = llvm::ConstantPointerNull::get(ptrTy);
                        if (use_dwarf_eh) {
                            llvm::Function* faFn = llvm::Intrinsic::getOrInsertDeclaration(
                                &mod, llvm::Intrinsic::frameaddress, {ptrTy});
                            fpVal = builder.CreateCall(faFn, {builder.getInt32(0)});
                        }
                        const char* recSym = (wf.name.find(".defer_rec$") != std::string::npos)
                            ? "__llgo2_recover_deferred" : "__llgo2_recover";
                        builder.CreateCall(ul.getOrDeclareRuntime(recSym), {tmp, fpVal});
                        llvals[vid] = builder.CreateLoad(ul.ifaceStructTy(), tmp);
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
                            llvm::Value* nBytes = builder.CreateMul(posLen, llvm::ConstantInt::get(i64Ty, wv.aux_int > 0 ? wv.aux_int : 1));
                            builder.CreateMemSet(ptr, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0), nBytes, llvm::MaybeAlign(1));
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
                        builder.SetInsertPoint(cpyMemBB);
                        builder.CreateMemMove(dstOff, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), byteLen);
                        builder.CreateBr(joinBB);
                        builder.SetInsertPoint(zeroMemBB);
                        builder.CreateMemSet(dstOff, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0), byteLen, llvm::MaybeAlign(1));
                        builder.CreateBr(joinBB);

                        builder.SetInsertPoint(growBB);
                        auto* tmp = getScratchAlloca(ul.sliceStructTy());
                        builder.CreateStore(dst, tmp);
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_append_slice"), {
                            tmp, srcPtr, srcLen, llvm::ConstantInt::get(i64Ty, elemSz),
                        });
                        llvm::Value* grownSlice = builder.CreateLoad(ul.sliceStructTy(), tmp);
                        builder.CreateBr(joinBB);

                        builder.SetInsertPoint(joinBB);
                        exitBBs[bi] = joinBB;
                        auto* slicePhi = builder.CreatePHI(ul.sliceStructTy(), 4);
                        slicePhi->addIncoming(fastSlice, fastBB);
                        slicePhi->addIncoming(fastSlice, cpyMemBB);
                        slicePhi->addIncoming(fastSlice, zeroMemBB);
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
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_unsafe_slice_check"), {
                            p, n64,
                            llvm::ConstantInt::get(i64Ty, wv.aux_int >= 0 ? wv.aux_int : 0),
                            llvm::ConstantInt::get(i64Ty, nUnsigned ? 1 : 0),
                        });
                        llvm::Value* n = ul.coerceValue(builder, n64, ul.wordIntTy(), false);
                        llvm::Value* sl = llvm::UndefValue::get(ul.sliceStructTy());
                        sl = builder.CreateInsertValue(sl, p, {0});
                        sl = builder.CreateInsertValue(sl, n, {1});
                        sl = builder.CreateInsertValue(sl, n, {2});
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
                        llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("runtime.llgo2MapIterInit"), {mapRT, mp});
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
                    case OpAdd: case OpSub: case OpMul: case OpDiv: case OpRem:
                    case OpBitAnd: case OpBitOr: case OpBitXor: case OpShl: case OpShr: {
                        uint32_t lid = arg_of(wv, 0), rid = arg_of(wv, 1);
                        if (!llvals[lid] || !llvals[rid]) {
                            if (!lty->isVoidTy()) llvals[vid] = llvm::Constant::getNullValue(lty);
                            break;
                        }
                        if (lty == ul.complex64StructTy() || lty == ul.complex128StructTy()) {
                            llvm::Value* a = llvals[lid];
                            llvm::Value* b = llvals[rid];
                            llvm::Value* ar = builder.CreateExtractValue(a, {0});
                            llvm::Value* ai = builder.CreateExtractValue(a, {1});
                            llvm::Value* br = builder.CreateExtractValue(b, {0});
                            llvm::Value* bi = builder.CreateExtractValue(b, {1});
                            llvm::Value *rr = ar, *ri = ai;
                            if (wv.op == OpAdd) {
                                rr = builder.CreateFAdd(ar, br);
                                ri = builder.CreateFAdd(ai, bi);
                            } else if (wv.op == OpSub) {
                                rr = builder.CreateFSub(ar, br);
                                ri = builder.CreateFSub(ai, bi);
                            } else if (wv.op == OpMul) {
                                rr = builder.CreateFSub(builder.CreateFMul(ar, br), builder.CreateFMul(ai, bi));
                                ri = builder.CreateFAdd(builder.CreateFMul(ar, bi), builder.CreateFMul(ai, br));
                            } else if (wv.op == OpDiv) {
                                bool isC64 = (lty == ul.complex64StructTy());
                                auto* f64Ty = llvm::Type::getDoubleTy(sess->ctx);
                                llvm::Value* ar64 = isC64 ? builder.CreateFPExt(ar, f64Ty) : ar;
                                llvm::Value* ai64 = isC64 ? builder.CreateFPExt(ai, f64Ty) : ai;
                                llvm::Value* br64 = isC64 ? builder.CreateFPExt(br, f64Ty) : br;
                                llvm::Value* bi64 = isC64 ? builder.CreateFPExt(bi, f64Ty) : bi;
                                llvm::Value* outR = getScratchAlloca(f64Ty, 0);
                                llvm::Value* outI = getScratchAlloca(f64Ty, 1);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_complex128_div"),
                                    {ar64, ai64, br64, bi64, outR, outI});
                                llvm::Value* rr64 = builder.CreateLoad(f64Ty, outR);
                                llvm::Value* ri64 = builder.CreateLoad(f64Ty, outI);
                                rr = isC64 ? builder.CreateFPTrunc(rr64, llvm::Type::getFloatTy(sess->ctx)) : rr64;
                                ri = isC64 ? builder.CreateFPTrunc(ri64, llvm::Type::getFloatTy(sess->ctx)) : ri64;
                            }
                            llvm::Value* res = llvm::UndefValue::get(lty);
                            res = builder.CreateInsertValue(res, rr, {0});
                            res = builder.CreateInsertValue(res, ri, {1});
                            llvals[vid] = res;
                            break;
                        }
                        if (!lty->isIntegerTy() && !lty->isFloatingPointTy()) {
                            if (!lty->isVoidTy()) llvals[vid] = llvm::Constant::getNullValue(lty);
                            break;
                        }
                        llvm::Value* lhs = ul.coerceValue(builder, llvals[lid], lty, ul.isUnsignedType(wf.values[lid].type));
                        llvm::Value* rhs = ul.coerceValue(builder, llvals[rid], lty, ul.isUnsignedType(wf.values[rid].type));
                        bool isFP = lty->isFloatingPointTy();
                        bool isUns = ul.isUnsignedType(wv.type);
                        bool allowFMA = isFP && opts && opts->opt_level >= 2;
                        auto markContract = [&](llvm::Value* v) -> llvm::Value* {
                            if (allowFMA) {
                                if (auto* fpi = llvm::dyn_cast<llvm::Instruction>(v)) {
                                    fpi->setHasAllowContract(true);
                                }
                            }
                            return v;
                        };
                        switch (wv.op) {
                            case OpAdd: llvals[vid] = isFP ? markContract(builder.CreateFAdd(lhs, rhs)) : builder.CreateAdd(lhs, rhs); break;
                            case OpSub: llvals[vid] = isFP ? markContract(builder.CreateFSub(lhs, rhs)) : builder.CreateSub(lhs, rhs); break;
                            case OpMul: llvals[vid] = isFP ? markContract(builder.CreateFMul(lhs, rhs)) : builder.CreateMul(lhs, rhs); break;
                            case OpDiv:
                            case OpRem: {
                                if (isFP) {
                                    llvals[vid] = (wv.op == OpDiv) ? builder.CreateFDiv(lhs, rhs) : builder.CreateFRem(lhs, rhs);
                                    break;
                                }
                                auto* ciRhs = llvm::dyn_cast<llvm::ConstantInt>(rhs);
                                if (!ciRhs || ciRhs->isZero()) {
                                    auto* isZ = builder.CreateICmpEQ(rhs, llvm::ConstantInt::get(lty, 0));
                                    auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "div.zero", llfn);
                                    auto* okBB = llvm::BasicBlock::Create(sess->ctx, "div.ok", llfn);
                                    auto* br = builder.CreateCondBr(isZ, trapBB, okBB);
                                    llvm::MDBuilder mdb(sess->ctx);
                                    br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                                    builder.SetInsertPoint(trapBB);
                                    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_div0"));
                                    builder.CreateUnreachable();
                                    builder.SetInsertPoint(okBB);
                                    exitBBs[bi] = okBB;
                                }
                                if (isUns) {
                                    llvals[vid] = (wv.op == OpDiv) ? builder.CreateUDiv(lhs, rhs) : builder.CreateURem(lhs, rhs);
                                } else {
                                    // Go spec: MIN_INT / -1 == MIN_INT, MIN_INT % -1 == 0 (never SIGFPE).
                                    auto* neg1 = llvm::ConstantInt::getSigned(lty, -1);
                                    auto* isNeg1 = builder.CreateICmpEQ(rhs, neg1);
                                    auto* safeRhs = builder.CreateSelect(isNeg1, llvm::ConstantInt::get(lty, 1), rhs);
                                    if (wv.op == OpDiv) {
                                        auto* q = builder.CreateSDiv(lhs, safeRhs);
                                        llvals[vid] = builder.CreateSelect(isNeg1, builder.CreateNeg(lhs), q);
                                    } else {
                                        auto* r = builder.CreateSRem(lhs, safeRhs);
                                        llvals[vid] = builder.CreateSelect(isNeg1, llvm::ConstantInt::get(lty, 0), r);
                                    }
                                }
                                break;
                            }
                            case OpBitAnd: llvals[vid] = builder.CreateAnd(lhs, rhs); break;
                            case OpBitOr:  llvals[vid] = builder.CreateOr(lhs, rhs); break;
                            case OpBitXor: llvals[vid] = builder.CreateXor(lhs, rhs); break;
                            case OpShl: {
                                unsigned bw = lty->getIntegerBitWidth();
                                auto* i64TyS = llvm::Type::getInt64Ty(sess->ctx);
                                bool rhsUns = ul.isUnsignedType(wf.values[rid].type);
                                llvm::Value* rawRhs64 = ul.coerceValue(builder, llvals[rid], i64TyS, rhsUns);
                                if (!rhsUns) {
                                    auto* ci = llvm::dyn_cast<llvm::ConstantInt>(rawRhs64);
                                    if (!ci || ci->getSExtValue() < 0) {
                                        llvm::Value* isNeg = builder.CreateICmpSLT(rawRhs64, llvm::ConstantInt::get(i64TyS, 0));
                                        auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "shl.neg", llfn);
                                        auto* okBB = llvm::BasicBlock::Create(sess->ctx, "shl.ok", llfn);
                                        builder.CreateCondBr(isNeg, trapBB, okBB);
                                        builder.SetInsertPoint(trapBB);
                                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_shift"));
                                        builder.CreateUnreachable();
                                        builder.SetInsertPoint(okBB);
                                        exitBBs[bi] = okBB;
                                    }
                                }
                                llvm::Value* bw64 = llvm::ConstantInt::get(i64TyS, bw);
                                llvm::Value* zeroV = llvm::ConstantInt::get(lty, 0);
                                llvm::Value* oob = builder.CreateICmpUGE(rawRhs64, bw64);
                                llvm::Value* safeRhs = builder.CreateSelect(oob, zeroV, rhs);
                                llvm::Value* shifted = builder.CreateShl(lhs, safeRhs);
                                llvals[vid] = builder.CreateSelect(oob, zeroV, shifted);
                                break;
                            }
                            case OpShr: {
                                unsigned bw = lty->getIntegerBitWidth();
                                auto* i64TyS = llvm::Type::getInt64Ty(sess->ctx);
                                bool rhsUns = ul.isUnsignedType(wf.values[rid].type);
                                llvm::Value* rawRhs64 = ul.coerceValue(builder, llvals[rid], i64TyS, rhsUns);
                                if (!rhsUns) {
                                    auto* ci = llvm::dyn_cast<llvm::ConstantInt>(rawRhs64);
                                    if (!ci || ci->getSExtValue() < 0) {
                                        llvm::Value* isNeg = builder.CreateICmpSLT(rawRhs64, llvm::ConstantInt::get(i64TyS, 0));
                                        auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "shr.neg", llfn);
                                        auto* okBB = llvm::BasicBlock::Create(sess->ctx, "shr.ok", llfn);
                                        builder.CreateCondBr(isNeg, trapBB, okBB);
                                        builder.SetInsertPoint(trapBB);
                                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_shift"));
                                        builder.CreateUnreachable();
                                        builder.SetInsertPoint(okBB);
                                        exitBBs[bi] = okBB;
                                    }
                                }
                                llvm::Value* bw64 = llvm::ConstantInt::get(i64TyS, bw);
                                llvm::Value* zeroV = llvm::ConstantInt::get(lty, 0);
                                llvm::Value* oob = builder.CreateICmpUGE(rawRhs64, bw64);
                                if (isUns) {
                                    llvm::Value* safeRhs = builder.CreateSelect(oob, zeroV, rhs);
                                    llvm::Value* shifted = builder.CreateLShr(lhs, safeRhs);
                                    llvals[vid] = builder.CreateSelect(oob, zeroV, shifted);
                                } else {
                                    llvm::Value* maxS = llvm::ConstantInt::get(lty, bw > 0 ? bw - 1 : 0);
                                    llvm::Value* safeRhs = builder.CreateSelect(oob, maxS, rhs);
                                    llvals[vid] = builder.CreateAShr(lhs, safeRhs);
                                }
                                break;
                            }
                        }
                        break;
                    }
                    case OpCmpEq: case OpCmpNeq: case OpCmpLt: case OpCmpLeq: case OpCmpGt: case OpCmpGeq:
                        emit_cmp_op(fctx, vid, wv);
                        break;
                    case OpNeg: {
                        llvm::Value* x = llvals[arg_of(wv, 0)];
                        if (!x) break;
                        if (x->getType() == ul.complex64StructTy() || x->getType() == ul.complex128StructTy()) {
                            llvm::Value* r = builder.CreateFNeg(builder.CreateExtractValue(x, {0}));
                            llvm::Value* im = builder.CreateFNeg(builder.CreateExtractValue(x, {1}));
                            llvm::Value* res = llvm::UndefValue::get(x->getType());
                            res = builder.CreateInsertValue(res, r, {0});
                            res = builder.CreateInsertValue(res, im, {1});
                            llvals[vid] = res;
                        } else {
                            llvals[vid] = x->getType()->isFloatingPointTy() ? builder.CreateFNeg(x) : builder.CreateNeg(x);
                        }
                        break;
                    }
                    case OpNot: {
                        llvm::Value* x = llvals[arg_of(wv, 0)];
                        if (!x) break;
                        if (lty->isIntegerTy(1) && !x->getType()->isIntegerTy(1)) {
                            if (x->getType()->isIntegerTy()) {
                                x = builder.CreateICmpNE(x, llvm::ConstantInt::get(x->getType(), 0));
                            } else {
                                x = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
                            }
                        }
                        llvals[vid] = builder.CreateNot(x);
                        break;
                    }
                    case OpConvert:
                        emit_convert_op(fctx, vid, wv, lty);
                        break;
                    case OpPreemptCheck: {
                        // Proven call-free countable inner loops (tagged by mir/pass StripMining
                        // with AuxInt > 0) omit per-iteration preemption polls at -O2+ so LLVM 22
                        // auto-vectorizes (NEON/AVX2 SIMD) and unrolls hot loops at physical floor.
                        if (wv.aux_int > 0 && opts && opts->opt_level >= 2) {
                            break;
                        }
                        auto* gv = ul.getPreemptFlag();
                        auto* flag = builder.CreateLoad(llvm::Type::getInt32Ty(sess->ctx), gv);
                        auto* cmp = builder.CreateICmpNE(flag, llvm::ConstantInt::get(llvm::Type::getInt32Ty(sess->ctx), 0));
                        auto* yieldBB = llvm::BasicBlock::Create(sess->ctx, "preempt.yield", llfn);
                        auto* contBB = llvm::BasicBlock::Create(sess->ctx, "preempt.cont", llfn);
                        builder.CreateCondBr(cmp, yieldBB, contBB);
                        builder.SetInsertPoint(yieldBB);
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_yield"));
                        builder.CreateBr(contBB);
                        builder.SetInsertPoint(contBB);
                        exitBBs[bi] = contBB;
                        break;
                    }
                    case OpSIMD: {
                        uint16_t n_simd_args = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
                        llvm::SmallVector<llvm::Value*, 4> sArgs;
                        llvm::SmallVector<uint32_t, 4> sArgTids;
                        sArgs.reserve(n_simd_args);
                        sArgTids.reserve(n_simd_args);
                        for (uint16_t ai = 0; ai < n_simd_args; ai++) {
                            uint32_t aid = arg_of(wv, ai);
                            sArgs.push_back(llvals[aid]);
                            sArgTids.push_back(aid < wf.values.size() ? wf.values[aid].type : 0);
                        }
                        uint16_t sop = static_cast<uint16_t>(wv.aux_int & 0xFFFF);
                        int64_t imm = wv.aux_int >> 16;
                        std::string simdErr;
                        llvm::BasicBlock* exitBB = exitBBs[bi];
                        llvm::Value* res = llgo2::emit_simd_op(
                            mod, builder, ul, llfn, exitBB, sop, imm, wv.flags, wv.aux_sym,
                            sArgs, sArgTids, lty, wv.type, &simdErr);
                        exitBBs[bi] = exitBB;
                        if (!simdErr.empty()) {
                            llgo2::set_err(err_out, simdErr);
                            return -1;
                        }
                        if (res) llvals[vid] = res;
                        break;
                    }
                    case OpIntrinsic:
                        if (!emit_intrinsic_op(fctx, vid, wv, lty, err_out)) return -1;
                        break;
                    case OpCall:
                    case OpForeignCall:
                        if (!emit_call_op(fctx, vid, wv, lty, err_out)) return -1;
                        break;
                    default:
                        break;
                }
            }

            // For coroutine $resume functions using defer under setjmp fallback, arm
            // the persistent defer frame and setjmp at the end of entry block 0.
            if (bi == 0 && !eh_lpad_bb && coro_has_defer && panic_frame_alloca) {
                llvm::Value* jbufPtr = builder.CreateCall(
                    ul.getOrDeclareRuntime("__llgo2_coro_panic_enter"),
                    {panic_frame_alloca, llfn->getArg(0)});
                const char* sjSym = (sess->triple.find("windows") != std::string::npos ||
                                     sess->triple.find("wasm") != std::string::npos)
                    ? "setjmp" : "_setjmp";
                llvm::Value* sj = builder.CreateCall(ul.getOrDeclareRuntime(sjSym), {jbufPtr});
                if (coro_unwind_blk != kNoValue && coro_unwind_blk < n_blks) {
                    auto* dispBB = llvm::BasicBlock::Create(sess->ctx, "coro.defer.dispatch", llfn);
                    llvm::Value* isNormal = builder.CreateICmpEQ(sj, llvm::ConstantInt::get(sj->getType(), 0));
                    builder.CreateCondBr(isNormal, dispBB, entryBBs[coro_unwind_blk]);
                    builder.SetInsertPoint(dispBB);
                    exitBBs[bi] = dispBB;
                }
            }

            switch (wb.term) {
                case TermJump:
                    builder.CreateBr(entryBBs[wb.succs[0]]);
                    break;
                case TermBranch: {
                    llvm::Value* cv = (wb.cond != kNoValue) ? llvals[wb.cond] : nullptr;
                    auto* i1Ty = llvm::Type::getInt1Ty(sess->ctx);
                    if (!cv) {
                        cv = llvm::ConstantInt::get(i1Ty, 0);
                    } else if (cv->getType() != i1Ty) {
                        if (cv->getType()->isIntegerTy()) {
                            cv = builder.CreateICmpNE(cv, llvm::ConstantInt::get(cv->getType(), 0));
                        } else {
                            cv = llvm::ConstantInt::get(i1Ty, 0);
                        }
                    }
                    builder.CreateCondBr(cv, entryBBs[wb.succs[0]], entryBBs[wb.succs[1]]);
                    break;
                }
                case TermReturn:
                    if (fnSRetTy != nullptr) {
                        llvm::Value* sretArg = llfn->getArg(0);
                        uint64_t sz = mod.getDataLayout().getTypeAllocSize(fnSRetTy);
                        if (retCopySrc[bi] != kNoValue) {
                            llvm::Value* srcPtr = llvals[arg_of(wf.values[retCopySrc[bi]], 0)];
                            if (srcPtr) {
                                builder.CreateMemMove(
                                    sretArg, llvm::MaybeAlign(1),
                                    srcPtr, llvm::MaybeAlign(1),
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz));
                            }
                        } else if (wb.ret_val != kNoValue && llvals[wb.ret_val] != nullptr) {
                            llvm::Value* rv = ul.coerceValue(
                                builder, llvals[wb.ret_val], fnSRetTy,
                                ul.isUnsignedType(wf.values[wb.ret_val].type));
                            if (llvm::isa<llvm::ConstantAggregateZero>(rv)) {
                                builder.CreateMemSet(
                                    sretArg,
                                    llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz),
                                    llvm::MaybeAlign(1));
                            } else {
                                builder.CreateStore(rv, sretArg);
                            }
                        } else {
                            builder.CreateMemSet(
                                sretArg,
                                llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz),
                                llvm::MaybeAlign(1));
                        }
                        builder.CreateRetVoid();
                    } else if (wb.ret_val != kNoValue && llvals[wb.ret_val] != nullptr && !llfn->getReturnType()->isVoidTy()) {
                        llvm::Value* rv = ul.coerceValue(
                            builder, llvals[wb.ret_val], llfn->getReturnType(),
                            ul.isUnsignedType(wf.values[wb.ret_val].type));
                        if (coro_has_defer && panic_frame_alloca &&
                            wf.values[wb.ret_val].op == OpConstInt && wf.values[wb.ret_val].aux_int != 0) {
                            builder.CreateCall(
                                ul.getOrDeclareRuntime("__llgo2_coro_panic_suspend"),
                                {panic_frame_alloca, llfn->getArg(0)});
                        }
                        builder.CreateRet(rv);
                    } else if (llfn->getReturnType()->isVoidTy()) {
                        builder.CreateRetVoid();
                    } else {
                        builder.CreateRet(llvm::Constant::getNullValue(llfn->getReturnType()));
                    }
                    break;
                case TermUnreachable:
                    builder.CreateUnreachable();
                    break;
            }
        }

        for (auto& [vid, phi] : pending_phis) {
            const auto& wv = wf.values[vid];
            const auto& wb = wf.blocks[wv.block];
            for (uint16_t k = 0; k < wv.arg_len && k < wb.preds.size(); k++) {
                uint32_t aid = wf.args[wv.arg_off + k];
                llvm::BasicBlock* predBB = exitBBs[wb.preds[k]];
                llvm::Value* inc = llvals[aid];
                if (!inc) {
                    inc = llvm::Constant::getNullValue(phi->getType());
                } else if (inc->getType() != phi->getType()) {
                    llvm::IRBuilder<> pb(predBB->getTerminator());
                    inc = ul.coerceValue(pb, inc, phi->getType(), ul.isUnsignedType(wf.values[aid].type));
                    if (inc->getType() != phi->getType()) {
                        inc = llvm::Constant::getNullValue(phi->getType());
                    }
                }
                phi->addIncoming(inc, predBB);
            }
        }

        // ADR-02 Post-Emission Pass: rewrite potentially-throwing CallInsts in
        // DWARF-EH deferring functions into InvokeInsts unwinding to eh.lpad.
        if (eh_lpad_bb) {
            auto isNoThrowHelper = [](llvm::StringRef name) -> bool {
                return name == "__llgo2_eh_enter_lpad" ||
                       name == "__llgo2_eh_end_catch" ||
                       name == "__llgo2_eh_defer_push" ||
                       name == "__llgo2_eh_foreign_defer_push" ||
                       name == "__llgo2_eh_defer_pop" ||
                       name == "__llgo2_eh_coro_defer_push" ||
                       name == "__llgo2_eh_coro_defer_pop" ||
                       name == "__llgo2_recover" ||
                       name == "__llgo2_recover_deferred" ||
                       name == "__llgo2_alloc" ||
                       name == "__llgo2_alloc_gc" ||
                       name == "__llgo2_alloc_noscan" ||
                       name == "__llgo2_gc_add_root" ||
                       name == "__llgo2_str_eq" ||
                       name == "__llgo2_string_cmp" ||
                       name == "__llgo2_yield";
            };
            std::vector<llvm::CallInst*> toConvert;
            for (auto& BB : *llfn) {
                if (&BB == eh_lpad_bb) continue;
                for (auto& I : BB) {
                    auto* CI = llvm::dyn_cast<llvm::CallInst>(&I);
                    if (!CI || CI->isInlineAsm() || CI->doesNotThrow()) continue;
                    if (auto* CF = CI->getCalledFunction()) {
                        if (CF->isIntrinsic() || isNoThrowHelper(CF->getName())) continue;
                    }
                    toConvert.push_back(CI);
                }
            }
            for (llvm::CallInst* CI : toConvert) {
                llvm::BasicBlock* BB = CI->getParent();
                llvm::BasicBlock* contBB = BB->splitBasicBlock(std::next(CI->getIterator()), "eh.cont");
                BB->getTerminator()->eraseFromParent();
                std::vector<llvm::Value*> callArgs(CI->arg_begin(), CI->arg_end());
                auto* II = llvm::InvokeInst::Create(
                    CI->getFunctionType(),
                    CI->getCalledOperand(),
                    contBB,
                    eh_lpad_bb,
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
        }
    }


    emit_module_epilogue(sess, mod, ul, gc_global_roots, entry_main, entry_main_is_coro, init_syms);

    if (dib) {
        dib->finalize();
    }

    return optimize_and_emit(sess, mod, triple_str, opts, out, true, err_out);
}

} // extern "C"
