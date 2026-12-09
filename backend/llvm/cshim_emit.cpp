#include "cshim_internal.h"

#include <functional>

#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/Support/ModRef.h"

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

llvm::Value* FuncEmitCtx::getTlsPtr() {
    if (llfn) {
        if (llvm::Argument* tlsArg = findCoroTlsArg(*llfn, /*requireLiveUse=*/false)) {
            return tlsArg;
        }
    }
    llvm::BasicBlock* curBB = builder.GetInsertBlock();
    if (cached_tls_ptr && cached_tls_bb == curBB) return cached_tls_ptr;
    llvm::Function* tlsFn = ul.getOrDeclareRuntime("__llgo2_tls_ptr");
    llvm::CallInst* tlsP = builder.CreateCall(tlsFn, {}, "llgo2.tls");
    tlsP->setCallingConv(tlsFn->getCallingConv());
    cached_tls_ptr = tlsP;
    cached_tls_bb = curBB;
    return tlsP;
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
    uint8_t entry_flags = r.u8();
    bool entry_main_is_coro = (entry_flags & 1u) != 0;
    uint8_t rt_init_flags = (entry_flags >> 1) & 0x1Fu;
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
    ul.is_embedded = (triple_str.find("none") != std::string::npos ||
                      triple_str.find("eabi") != std::string::npos ||
                      triple_str.find("xtensa") != std::string::npos ||
                      triple_str.find("riscv32") != std::string::npos ||
                      triple_str.find("thumb") != std::string::npos);
    ul.goroot_minor = (opts && opts->goroot_minor > 0) ? opts->goroot_minor : 27;

    // 1. Decode types (including exact GC ptrdata + bitmap + RTTI names/tags).
    uint32_t n_types = r.u32();
    ul.types.resize(n_types);
    for (uint32_t i = 0; i < n_types; i++) {
        ul.types[i].kind = r.u8();
        ul.types[i].call_conv = r.u8();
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
    struct DecodedGlobalReloc {
        uint32_t offset = 0;
        std::string sym;
        std::string str;
    };
    struct DecodedGlobal {
        std::string sym;
        uint32_t tid = 0;
        bool is_ext = false;
        const uint8_t* init_ptr = nullptr;
        uint32_t init_len = 0;
        std::vector<DecodedGlobalReloc> relocs;
        llvm::Type* ty = nullptr;
        llvm::GlobalVariable* gv = nullptr;
    };
    std::unordered_map<std::string, llvm::Constant*> globalStrCache;
    std::function<llvm::Constant*(
        llvm::Type*, const uint8_t*, size_t, size_t,
        const std::unordered_map<size_t, const DecodedGlobalReloc*>&)> buildConstFromBytes;
    buildConstFromBytes = [&](
        llvm::Type* ty, const uint8_t* data, size_t len, size_t off,
        const std::unordered_map<size_t, const DecodedGlobalReloc*>& relocs) -> llvm::Constant* {
        if (!ty || !data || off >= len) return llvm::Constant::getNullValue(ty);
        if (ty->isPointerTy()) {
            auto it = relocs.find(off);
            if (it != relocs.end()) {
                const DecodedGlobalReloc* rel = it->second;
                if (!rel->str.empty()) {
                    auto cit = globalStrCache.find(rel->str);
                    if (cit != globalStrCache.end()) {
                        return cit->second;
                    }
                    auto* sd = llvm::ConstantDataArray::getString(
                        sess->ctx, llvm::StringRef(rel->str.data(), rel->str.size()), true);
                    auto* sgv = new llvm::GlobalVariable(
                        mod, sd->getType(), true, llvm::GlobalValue::PrivateLinkage, sd, ".gstr");
                    sgv->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
                    globalStrCache[rel->str] = sgv;
                    return sgv;
                }
                if (!rel->sym.empty()) {
                    auto git = ul.globals_by_sym.find(rel->sym);
                    if (git != ul.globals_by_sym.end() && git->second) {
                        return git->second;
                    }
                    auto* egv = new llvm::GlobalVariable(
                        mod, llvm::Type::getInt8Ty(sess->ctx), false,
                        llvm::GlobalValue::ExternalLinkage, nullptr, rel->sym);
                    ul.globals_by_sym[rel->sym] = egv;
                    return egv;
                }
            }
            return llvm::Constant::getNullValue(ty);
        }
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
                elems.push_back(buildConstFromBytes(ety, data, len, off + static_cast<size_t>(k * esz), relocs));
            }
            return llvm::ConstantArray::get(aty, elems);
        }
        if (auto* sty = llvm::dyn_cast<llvm::StructType>(ty)) {
            const llvm::StructLayout* sl = mod.getDataLayout().getStructLayout(sty);
            std::vector<llvm::Constant*> fields;
            fields.reserve(sty->getNumElements());
            for (unsigned k = 0; k < sty->getNumElements(); k++) {
                fields.push_back(buildConstFromBytes(
                    sty->getElementType(k), data, len, off + static_cast<size_t>(sl->getElementOffset(k)), relocs));
            }
            return llvm::ConstantStruct::get(sty, fields);
        }
        return llvm::Constant::getNullValue(ty);
    };

    std::vector<llgo2::GlobalRootInfo> gc_global_roots;
    uint32_t n_globals = r.u32();
    std::vector<DecodedGlobal> decoded_globals;
    decoded_globals.reserve(n_globals);
    for (uint32_t i = 0; i < n_globals; i++) {
        DecodedGlobal dg;
        dg.sym = r.str();
        dg.tid = r.u32();
        dg.is_ext = r.u8() != 0;
        dg.init_len = r.u32();
        if (dg.init_len > 0) {
            if (r.pos + dg.init_len <= r.len) {
                dg.init_ptr = r.data + r.pos;
                r.pos += dg.init_len;
            } else {
                r.ok = false;
            }
        }
        uint32_t n_relocs = r.u32();
        dg.relocs.resize(n_relocs);
        for (uint32_t j = 0; j < n_relocs; j++) {
            dg.relocs[j].offset = r.u32();
            dg.relocs[j].sym = r.str();
            dg.relocs[j].str = r.str();
        }
        dg.ty = ul.toLLVMType(dg.tid);
        auto gLinkage = llvm::GlobalValue::ExternalLinkage;
        dg.gv = new llvm::GlobalVariable(
            mod, dg.ty, false, gLinkage, nullptr, dg.sym);
        ul.globals_by_sym[dg.sym] = dg.gv;
        if (!dg.is_ext && dg.tid < ul.types.size() && ul.types[dg.tid].ptr_data > 0) {
            gc_global_roots.push_back({dg.gv, ul.types[dg.tid].ptr_data, ul.types[dg.tid].bitmap});
        }
        decoded_globals.push_back(std::move(dg));
    }
    for (const DecodedGlobal& dg : decoded_globals) {
        if (dg.is_ext) continue;
        llvm::Constant* init = nullptr;
        if (dg.init_ptr && dg.init_len > 0) {
            std::unordered_map<size_t, const DecodedGlobalReloc*> relocMap;
            relocMap.reserve(dg.relocs.size());
            for (const auto& rel : dg.relocs) {
                relocMap[static_cast<size_t>(rel.offset)] = &rel;
            }
            init = buildConstFromBytes(dg.ty, dg.init_ptr, dg.init_len, 0, relocMap);
        } else {
            init = llvm::Constant::getNullValue(dg.ty);
        }
        dg.gv->setInitializer(init);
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
        uint8_t flags2 = r.u8();
        d.variadic_c = (flags & 1) != 0;
        d.is_external = (flags & 2) != 0;
        d.has_abi = (flags & 4) != 0;
        d.has_closure_env = (flags & 8) != 0;
        d.available_externally = (flags & 16) != 0;
        d.no_inline = (flags & 32) != 0;
        d.no_normal_safepoint = (flags2 & 1) != 0;
        d.is_coro = (flags2 & 2) != 0;
        d.is_coro_resume = (flags2 & 4) != 0;
        d.is_coro_cold = (flags2 & 8) != 0;
        if ((flags & 64) != 0) {
            d.target_features = r.str();
        }
        if ((flags & 128) != 0) {
            d.wasm_import_module = r.str();
            d.wasm_import_name = r.str();
            d.wasm_export_name = r.str();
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
        d.no_escape_mask = r.u64();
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

        // Check whether a CallConvC/CallConvStdcall external declaration requires explicit CABI coercion/sret/indirect.
        bool needsCABIWrap = false;
        if ((d.call_conv == CallConvC || d.call_conv == CallConvStdcall) && d.is_external && d.has_abi) {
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
        std::vector<std::pair<unsigned, llvm::Type*>> goIndirectParams;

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
            auto* ptrTyG = llvm::PointerType::getUnqual(sess->ctx);
            for (uint32_t pt : d.param_types) {
                llvm::Type* pty = ul.toLLVMType(pt);
                if (d.call_conv != CallConvC && d.call_conv != CallConvStdcall && go_type_uses_indirect_param(mod, pty)) {
                    goIndirectParams.push_back({static_cast<unsigned>(ll_params.size()), pty});
                    ll_params.push_back(ptrTyG);
                } else {
                    ll_params.push_back(pty);
                }
            }
            if (d.result_types.size() == 1) {
                ll_ret = ul.toLLVMType(d.result_types[0]);
            } else if (d.result_types.size() > 1) {
                std::vector<llvm::Type*> rts;
                rts.reserve(d.result_types.size());
                for (uint32_t rt : d.result_types) rts.push_back(ul.toLLVMType(rt));
                ll_ret = llvm::StructType::get(sess->ctx, rts);
            }
            if (d.call_conv != CallConvC && d.call_conv != CallConvStdcall && go_type_uses_sret(mod, ll_ret)) {
                sretElemTy = ll_ret;
                ll_params.insert(ll_params.begin(), llvm::PointerType::getUnqual(sess->ctx));
                for (auto& gp : goIndirectParams) gp.first += 1u;
                ll_ret = llvm::Type::getVoidTy(sess->ctx);
            }
        }
        auto* fty = llvm::FunctionType::get(ll_ret, ll_params, d.variadic_c);
        auto* fn = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, d.sym, &mod);
        if (!d.wasm_import_module.empty() && !d.wasm_import_name.empty()) {
            fn->addFnAttr("wasm-import-module", d.wasm_import_module);
            fn->addFnAttr("wasm-import-name", d.wasm_import_name);
        }
        if (!d.wasm_export_name.empty()) {
            fn->addFnAttr("wasm-export-name", d.wasm_export_name);
        }
        if (sretElemTy) {
            fn->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, sretElemTy));
        }
        if (d.is_coro) {
            fn->addFnAttr("llgo2-coro");
            if (!ul.is_wasm) {
                unsigned tlsIdx = sretElemTy ? 1u : 0u;
                if (tlsIdx + 1u < ll_params.size() && ll_params[tlsIdx]->isPointerTy()) {
                    fn->addParamAttr(tlsIdx, llvm::Attribute::get(sess->ctx, "llgo2-tls"));
                }
            }
        }
        if (d.is_coro_resume) {
            fn->addFnAttr("llgo2-coro-resume");
            fn->addFnAttr(llvm::Attribute::MinSize);
            fn->addFnAttr(llvm::Attribute::OptimizeForSize);
            fn->addFnAttr(llvm::Attribute::Cold);
        }
        if (d.is_coro_cold) {
            fn->addFnAttr("llgo2-coro-cold");
            fn->addFnAttr(llvm::Attribute::MinSize);
            fn->addFnAttr(llvm::Attribute::OptimizeForSize);
            fn->addFnAttr(llvm::Attribute::Cold);
        }
        for (const auto& bv : byvalAttrs) {
            fn->addParamAttr(bv.first, llvm::Attribute::getWithByValType(sess->ctx, bv.second));
        }
        for (const auto& gp : goIndirectParams) {
            fn->addParamAttr(gp.first, llvm::Attribute::get(sess->ctx, "llgo2-indirect-param"));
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
        if (d.no_normal_safepoint) {
            fn->addFnAttr("llgo2-no-normal-safepoint");
        }
        if (!d.target_features.empty()) {
            fn->addFnAttr("target-features", d.target_features);
        }
        if (d.no_escape_mask != 0 && !d.is_coro && !d.is_coro_resume && !d.is_coro_cold &&
            !needsCABIWrap && d.call_conv != CallConvC && d.call_conv != CallConvStdcall && !d.variadic_c) {
            unsigned argBase = sretElemTy ? 1u : 0u;
            auto addrOnlyCap = llvm::Attribute::getWithCaptureInfo(
                sess->ctx,
                llvm::CaptureInfo(llvm::CaptureComponents::Address, llvm::CaptureComponents::None));
            for (size_t j = 0; j < d.param_types.size() && j < 64; j++) {
                bool noEsc = ((d.no_escape_mask & (1ULL << j)) != 0);
                if (j == 0 && d.has_closure_env && ((d.no_escape_mask & (1ULL << 63)) != 0)) {
                    noEsc = true;
                }
                if (noEsc) {
                    unsigned llIdx = argBase + static_cast<unsigned>(j);
                    if (llIdx < ll_params.size() && ll_params[llIdx]->isPointerTy() &&
                        !go_type_uses_indirect_param(mod, ul.toLLVMType(d.param_types[j]))) {
                        fn->addParamAttr(llIdx, addrOnlyCap);
                    }
                }
            }
        }
        if (d.call_conv == CallConvStdcall || d.link_ns == 2) {
            llvm::Triple tt(mod.getTargetTriple());
            if (tt.getArch() == llvm::Triple::x86) {
                fn->setCallingConv(llvm::CallingConv::X86_StdCall);
            }
        }
        if (d.sym == "__llgo2_gc_wb_ptr" || d.sym == "__llgo2_gc_wb_range" || d.sym == "__llgo2_gc_safepoint") {
            llvm::Triple tt(mod.getTargetTriple());
            if (!ul.is_wasm && !ul.is_embedded && (tt.isAArch64() || tt.getArch() == llvm::Triple::x86_64)) {
                fn->setCallingConv(llvm::CallingConv::PreserveMost);
            }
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

        // Tag every Go function definition for 2B post-inline precise GC lowering.
        llfn->addFnAttr("llgo2-go-fn");

        // Deduplicate cross-package synthesized wrappers ($iface, $cl, $bound) and
        // monomorphized generic instantiations ([...]) via linkonce_odr linkage,
        // or mark cross-package inline bodies as available_externally so LLVM
        // inlines them and drops the body before object emission.
        {
            llvm::StringRef fnName = llfn->getName();
            if (!ul.is_wasm && (fnName.ends_with(".init") || fnName.ends_with(".init$coro") || fnName.contains(".init."))) {
                llvm::Triple modTriple(mod.getTargetTriple());
                if (modTriple.isOSBinFormatMachO()) {
                    llfn->setSection("__TEXT,__text_startup,regular,pure_instructions");
                } else if (modTriple.isOSBinFormatELF()) {
                    llfn->setSection(".text.startup");
                }
            }
            uint32_t hintLimit = (opts && opts->opt_level == 3) ? 48u : 36u;
            if (avail_ext_syms.count(wf.name)) {
                llfn->setLinkage(llvm::GlobalValue::AvailableExternallyLinkage);
                if (opts && opts->opt_level >= 2 && opts->opt_level <= 3 &&
                    wf.values.size() <= hintLimit &&
                    !llfn->hasFnAttribute(llvm::Attribute::NoInline)) {
                    llfn->addFnAttr(llvm::Attribute::InlineHint);
                }
            } else {
                llvm::StringRef baseName = fnName;
                if (baseName.ends_with("$rescoro")) baseName = baseName.drop_back(8);
                else if (baseName.ends_with("$coro")) baseName = baseName.drop_back(5);
                else if (baseName.ends_with("$resume")) baseName = baseName.drop_back(7);
                else if (baseName.ends_with("$alloc")) baseName = baseName.drop_back(6);
                else if (baseName.ends_with("$spawn")) baseName = baseName.drop_back(6);
                if (baseName.ends_with("$iface") || baseName.ends_with("$tfn") || baseName.ends_with("$cl") ||
                    baseName.ends_with("$gspawn") || baseName.ends_with("$gentry") ||
                    baseName.contains("$bound") || baseName.contains("[")) {
                    llfn->setLinkage(llvm::GlobalValue::LinkOnceODRLinkage);
                }
            }
            bool isCoroBridge = llfn->hasFnAttribute("llgo2-coro") &&
                !llfn->hasFnAttribute("llgo2-coro-cold") &&
                fnName.ends_with("$coro") &&
                ul.funcs_by_sym.count(wf.name.substr(0, wf.name.size() - 5) + "$resume") == 0;
            bool isCompactCoro = llfn->hasFnAttribute("llgo2-coro") &&
                !llfn->hasFnAttribute("llgo2-coro-cold") &&
                fnName.ends_with("$coro");
            if (opts && opts->opt_level >= 2 && opts->opt_level <= 3 &&
                !llfn->hasFnAttribute(llvm::Attribute::NoInline) &&
                (!llfn->hasFnAttribute("llgo2-coro") || isCompactCoro) &&
                !llfn->hasFnAttribute("llgo2-coro-resume") &&
                !fnName.ends_with(".init") && !fnName.contains(".init.") &&
                !fnName.contains("$gentry") &&
                !fnName.contains("$alloc") && !fnName.contains("$gspawn")) {
                bool addHint = false;
                if (!isCompactCoro && wf.values.size() <= hintLimit) {
                    for (const auto& v : wf.values) {
                        if (v.op == OpHeapAlloc) { addHint = true; break; }
                    }
                }
                // At -O2+, also mark compact loop-free fast-path $coro helpers/bridges
                // (e.g. push$coro, Memory.Load$coro, Execution.poll$coro) with InlineHint
                // using their HOT non-cold block/value count (excluding cold coro.*
                // suspend/resume/scrub machinery which carries MD_prof {1,2000} and Cold calls).
                // Strictly exclude defer/EH, concurrency, and multi-interface-dispatch functions
                // so cold locked/defer helpers like loadLocked never poison large hot loops.
                auto isColdCoroLabel = [](const std::string& lbl) -> bool {
                    return lbl.rfind("coro.dispatch", 0) == 0 ||
                           lbl.rfind("coro.save.", 0) == 0 ||
                           lbl.rfind("coro.alloc.", 0) == 0 ||
                           lbl.rfind("coro.susp.", 0) == 0 ||
                           lbl.rfind("coro.resume.", 0) == 0 ||
                           lbl == "coro.resusp" ||
                           lbl.rfind("coro.done.", 0) == 0 ||
                           lbl.rfind("coro.scrub.", 0) == 0 ||
                           lbl.rfind("coro.loadret.", 0) == 0 ||
                           lbl.rfind("coro.restore.", 0) == 0 ||
                           lbl.rfind("coro.preempt.", 0) == 0;
                };
                uint32_t hotVals = 0;
                uint32_t hotBlks = 0;
                for (const auto& blk : wf.blocks) {
                    if (isCompactCoro && isColdCoroLabel(blk.label)) continue;
                    hotBlks++;
                    hotVals += static_cast<uint32_t>(blk.values.size());
                }
                const uint32_t maxHotVals = isCompactCoro
                    ? ((opts->opt_level == 3) ? 180u : 112u)
                    : ((opts->opt_level == 3) ? 160u : 0u);
                const uint32_t maxHotBlks = isCompactCoro
                    ? ((opts->opt_level == 3) ? 24u : 14u)
                    : ((opts->opt_level == 3) ? 28u : 0u);
                if (!addHint && maxHotVals > 0 && hotVals <= maxHotVals && hotBlks <= maxHotBlks) {
                    bool hasBackedge = false;
                    for (uint32_t bi = 0; bi < wf.blocks.size(); bi++) {
                        for (uint32_t succ : wf.blocks[bi].succs) {
                            if (succ <= bi) { hasBackedge = true; break; }
                        }
                        if (hasBackedge) break;
                    }
                    bool allowLoop = !isCompactCoro && opts->opt_level == 3 && wf.values.size() <= 128u && wf.blocks.size() <= 16u;
                    bool allowSingleIface = !hasBackedge &&
                        ((isCoroBridge && wf.values.size() <= 48u && wf.blocks.size() <= 10u) ||
                         isCompactCoro);
                    bool hasHeavyOp = false;
                    uint32_t ifaceCount = 0;
                    if (!hasBackedge || allowLoop) {
                        for (const auto& v : wf.values) {
                            if (v.op == OpDeferPush || v.op == OpDeferRun || v.op == OpRecover ||
                                v.op == OpGoSpawn || v.op == OpChanSend || v.op == OpChanRecv ||
                                v.op == OpChanSelect ||
                                (v.op == OpForeignCall && (v.flags & FlagNonBlocking) == 0)) {
                                hasHeavyOp = true;
                                break;
                            }
                            if (v.op == OpIfaceInvoke) {
                                ifaceCount++;
                                if (!allowSingleIface || ifaceCount > 1u) {
                                    hasHeavyOp = true;
                                    break;
                                }
                            }
                        }
                    }
                    if ((!hasBackedge || allowLoop) && !hasHeavyOp) {
                        addHint = true;
                    }
                }
                if (addHint) {
                    llfn->addFnAttr(llvm::Attribute::InlineHint);
                }
            }
        }
        // Preserve frame pointers on non-leaf functions so backtrace(3) / runtime.Caller
        // / profilers walk the full Go call stack with zero leaf-function overhead.
        llfn->addFnAttr("frame-pointer", "non-leaf");
        // Go semantics forbid sibling tail-call elimination on Go functions so
        // runtime.Caller / runtime.Callers / panic tracebacks preserve every Go frame.
        // Compiler-generated forwarding trampolines ($iface, $thunk, $bound, $tfn, $cl,
        // $gentry, $resume, and full-coro entry wrappers that have a companion F$resume)
        // keep tail calls enabled so wrapper + body never double-count stack frames.
        // Tail-pass coroutines (F + F$coro with NO F$resume) keep their real body in F
        // and MUST disable tail calls!
        bool isCoroEntryWrapper = !llfn->hasFnAttribute("llgo2-coro") &&
            !llfn->hasFnAttribute("llgo2-coro-resume") &&
            ul.funcs_by_sym.count(wf.name + "$resume") > 0;
        if (!llfn->hasFnAttribute("llgo2-coro") &&
            !llfn->hasFnAttribute("llgo2-coro-resume") &&
            (isCoroEntryWrapper || ul.funcs_by_sym.count(wf.name + "$coro") > 0)) {
            llfn->addFnAttr("llgo2-coro-wrapper");
        }
        bool isTailWrapper = false;
        {
            llvm::StringRef fnName = llfn->getName();
            isTailWrapper = isCoroEntryWrapper ||
                llfn->hasFnAttribute("llgo2-coro-resume") ||
                fnName.ends_with("$iface") || fnName.ends_with("$thunk") ||
                fnName.ends_with("$bound") || fnName.ends_with("$tfn") ||
                fnName.ends_with("$cl") || fnName.ends_with("$gentry");
        }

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

        // Package init() functions run once at startup: large ones (constant tables
        // in strconv/unicode/x/text/wasmvm) dominate compile time at -O2/-O3 while
        // their speed does not matter, so mark them optnone+cold at speed opt levels.
        // For non-init functions (such as bytecode interpreters like runSlotsLoop that
        // have many small switch blocks), ONLY guard against giant single basic blocks
        // (>4000 values in one block) which trigger quadratic SelectionDAG TokenFactor.
        bool has_defer_push = false;
        bool has_dyn_defer = false;
        bool has_recover = false;
        bool has_caller_introspect = false;
        bool has_unsafe_op = false;
        bool has_blocking_foreign = false;
        for (const auto& v : wf.values) {
            if (v.op == OpDeferPush) has_defer_push = true;
            if (v.op == OpDeferRun && (v.aux_int == 2 || v.aux_int == 3 || v.aux_int == 4 || v.aux_int == 8)) has_dyn_defer = true;
            if (v.op == OpRecover) has_recover = true;
            if (v.op == OpForeignCall && (v.flags & FlagNonBlocking) == 0 && !ul.is_wasm && !ul.is_embedded) {
                has_blocking_foreign = true;
            }
            if (v.op == OpCall &&
                (v.aux_sym == "runtime.Caller" || v.aux_sym == "runtime.Callers" ||
                 v.aux_sym == "runtime.Stack" || v.aux_sym == "runtime/debug.Stack")) {
                has_caller_introspect = true;
            }
            if (v.op == OpUnsafeAdd || v.op == OpUnsafeSlice || v.op == OpUnsafeData ||
                v.op == OpUnsafeString || v.op == OpForeignCall ||
                (v.type < ul.types.size() &&
                 (ul.types[v.type].kind == TypeUnsafePtr || ul.types[v.type].kind == TypeUintptr))) {
                has_unsafe_op = true;
            }
        }
        bool is_defer_fwd_wrapper = !ul.is_wasm && !ul.is_embedded && (
            wf.name.find(".defer$") != std::string::npos ||
            str_ends_with(wf.name, "$thunk") ||
            str_ends_with(wf.name, "$bound") ||
            str_ends_with(wf.name, "$iface"));
        if (has_recover) {
            llfn->addFnAttr(llvm::Attribute::NoInline);
            llfn->addFnAttr("frame-pointer", "all");
        } else if (has_caller_introspect) {
            llfn->addFnAttr(llvm::Attribute::NoInline);
        } else if (is_defer_fwd_wrapper) {
            llfn->addFnAttr("frame-pointer", "non-leaf");
        }
        if (has_blocking_foreign) {
            // Blocking CGo/syscall wrappers emit entersyscall/exitsyscall_slow + GC
            // safepoints; keep larger helpers out-of-line so cold CGo branches never bloat
            // pure-Go helpers (e.g. Memory.store / Memory.readAccess) past LLVM's inline budget,
            // while tiny 1-call wrappers (e.g. wrapCgoAdd) still inline cleanly.
            llfn->removeFnAttr(llvm::Attribute::InlineHint);
            if (wf.values.size() > 32u) {
                llfn->addFnAttr(llvm::Attribute::NoInline);
            }
        }
        auto isPkgInitSym = [](const std::string& name) -> bool {
            size_t end = name.size();
            size_t hash = name.rfind('#');
            if (hash != std::string::npos && hash + 1 < end) {
                bool allDigits = true;
                for (size_t k = hash + 1; k < end; k++) {
                    if (name[k] < '0' || name[k] > '9') { allDigits = false; break; }
                }
                if (allDigits) end = hash;
            }
            return end > 5 && name.compare(end - 5, 5, ".init") == 0;
        };
        size_t max_bb_vals = 0;
        for (const auto& blk : wf.blocks) {
            if (blk.values.size() > max_bb_vals) max_bb_vals = blk.values.size();
        }
        bool is_speed_opt = opts && (opts->opt_level >= 1 && opts->opt_level <= 3);
        bool is_pkg_init = isPkgInitSym(wf.name);
        bool is_huge_init = is_pkg_init && wf.values.size() > 2500;
        bool is_med_init = is_pkg_init && is_speed_opt && wf.values.size() > 64 && !is_huge_init;
        bool is_giant_setjmp = !use_dwarf_eh && has_defer_push && wf.values.size() > 500;
        bool is_giant_single_bb = max_bb_vals > 4000;
        if (is_huge_init || is_giant_setjmp || is_giant_single_bb) {
            llfn->removeFnAttr(llvm::Attribute::OptimizeForSize);
            llfn->removeFnAttr(llvm::Attribute::MinSize);
            llfn->addFnAttr(llvm::Attribute::OptimizeNone);
            llfn->addFnAttr(llvm::Attribute::NoInline);
            if (is_huge_init) {
                llfn->addFnAttr(llvm::Attribute::Cold);
            }
        } else if (is_med_init) {
            // Compile medium package init() functions for size (-Os + Cold) instead of
            // -O0 OptimizeNone: keeps compile time fast while shrinking init code ~2.5x
            // and cutting startup execution time cleanly.
            llfn->addFnAttr(llvm::Attribute::OptimizeForSize);
            llfn->addFnAttr(llvm::Attribute::NoInline);
            llfn->addFnAttr(llvm::Attribute::Cold);
        }
        if (opts && !llfn->hasFnAttribute(llvm::Attribute::OptimizeNone)) {
            if (opts->opt_level == 4) {
                llfn->addFnAttr(llvm::Attribute::OptimizeForSize);
            } else if (opts->opt_level == 5) {
                llfn->addFnAttr(llvm::Attribute::MinSize);
                llfn->addFnAttr(llvm::Attribute::OptimizeForSize);
            }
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
        bool is_coro_fn = llfn->hasFnAttribute("llgo2-coro");
        bool is_resume_fn = llfn->hasFnAttribute("llgo2-coro-resume");
        bool coro_has_defer = false;
        uint32_t coro_unwind_blk = kNoValue;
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
                case OpChanTrySend: case OpChanTryRecv: case OpChanSelect: case OpChanClose:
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
        std::vector<uint32_t> retPackSrc(n_blks, kNoValue);
        std::vector<bool> elidedPackRet(n_vals, false);
        std::vector<uint32_t> callSRetDst(n_vals, kNoValue);
        std::vector<bool> elidedSRetStore(n_vals, false);
        std::vector<bool> elidedTupleLoad(n_vals, false);
        std::vector<bool> sretNeedsVal(n_vals, false);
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
                    const auto& rv = wf.values[wb.ret_val];
                    if (rv.op == OpLoad && (rv.flags & FlagVolatile) == 0 && rv.arg_len >= 2 &&
                        sameOrFreshAllocMem(wb.term_mem, wf.args[rv.arg_off + rv.arg_len - 1])) {
                        elidedCopyLoad[wb.ret_val] = true;
                        retCopySrc[bi] = wb.ret_val;
                    } else if (rv.op == OpPackTuple && valBlock[wb.ret_val] == bi && fnSRetTy->isStructTy() &&
                               rv.arg_len <= fnSRetTy->getStructNumElements()) {
                        elidedPackRet[wb.ret_val] = true;
                        retPackSrc[bi] = wb.ret_val;
                        for (uint16_t k = 0; k < rv.arg_len; k++) {
                            uint32_t aid = wf.args[rv.arg_off + k];
                            if (aid < n_vals && valUseCount[aid] == 1) {
                                const auto& ld = wf.values[aid];
                                if (ld.op == OpLoad && (ld.flags & FlagVolatile) == 0 && ld.arg_len >= 2 &&
                                    sameOrFreshAllocMem(wb.term_mem, wf.args[ld.arg_off + ld.arg_len - 1])) {
                                    llvm::Type* ldTy = ul.toLLVMType(ld.type);
                                    if (ldTy && ldTy->isAggregateType() && ldTy->isSized() &&
                                        mod.getDataLayout().getTypeAllocSize(ldTy) > 64) {
                                        elidedCopyLoad[aid] = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        auto opDataArgCount = [](const WireValue& u) -> uint16_t {
            uint16_t dataArgs = u.arg_len;
            if (dataArgs > 0 && (u.op == OpStore || u.op == OpWriteBarrier || u.op == OpLoad || u.op == OpCall ||
                u.op == OpForeignCall || u.op == OpCallClosure || u.op == OpIfaceInvoke ||
                u.op == OpIntrinsic || u.op == OpSIMD || u.op == OpDeferPush || u.op == OpGoSpawn ||
                u.op == OpSliceMake || u.op == OpSliceAppend || u.op == OpSliceAppendSlice ||
                u.op == OpMapMake || u.op == OpMapGet || u.op == OpMapSet || u.op == OpMapDelete ||
                u.op == OpMapLen || u.op == OpChanMake || u.op == OpChanSend || u.op == OpChanRecv ||
                u.op == OpChanClose || u.op == OpChanTrySend || u.op == OpChanTryRecv || u.op == OpChanSelect ||
                u.op == OpTypeAssert || u.op == OpCopy || u.op == OpClear ||
                u.op == OpStringConcat || u.op == OpStringEq || u.op == OpPanic ||
                u.op == OpUnsafeSlice || u.op == OpUnsafeString ||
                u.op == OpMapIterInit || u.op == OpMapIterNext ||
                u.op == OpAlloc || u.op == OpHeapAlloc || u.op == OpDeferRun ||
                u.op == OpPreemptCheck || u.op == OpCoroSuspend || u.op == OpRecover)) {
                dataArgs--;
            }
            return dataArgs;
        };
        // Track whether any non-sret-aware consumer needs an SSA value loaded from callSRetSlot.
        for (uint32_t vid = 0; vid < n_vals; vid++) {
            const auto& u = wf.values[vid];
            uint16_t dataArgs = opDataArgCount(u);
            for (uint16_t k = 0; k < dataArgs; k++) {
                uint32_t aid = wf.args[u.arg_off + k];
                if (aid >= n_vals) continue;
                if ((u.op == OpStore || u.op == OpWriteBarrier) && k == 1) continue;
                if (u.op == OpExtractTuple && k == 0) continue;
                if (elidedPackRet[vid]) continue;
                if ((u.op == OpCall || ((u.op == OpCallClosure || u.op == OpIfaceInvoke) && k >= 1)) &&
                    go_type_uses_indirect_param(mod, ul.toLLVMType(wf.values[aid].type))) {
                    continue;
                }
                sretNeedsVal[aid] = true;
            }
        }
        for (uint32_t bi = 0; bi < n_blks; bi++) {
            const auto& wb = wf.blocks[bi];
            if (wb.term == TermBranch && wb.cond < n_vals) {
                sretNeedsVal[wb.cond] = true;
            } else if (wb.term == TermReturn && wb.ret_val < n_vals && fnSRetTy == nullptr) {
                sretNeedsVal[wb.ret_val] = true;
            }
        }
        // Elide large aggregate struct/tuple loads (>64B) from non-escaping stack allocs
        // whose only uses are OpExtractTuple/OpStore (e.g. Go multi-return %.tuple for
        // bytes/strings.makeASCIISet returning [256]bool), avoiding 256-element SROA/ISel explosion!
        {
            std::vector<bool> allocEscapesOrBad(n_vals, false);
            for (uint32_t u = 0; u < n_vals; u++) {
                const auto& wv = wf.values[u];
                uint16_t dataArgs = opDataArgCount(wv);
                for (uint16_t k = 0; k < dataArgs; k++) {
                    uint32_t aid = wf.args[wv.arg_off + k];
                    if (aid >= n_vals || wf.values[aid].op != OpAlloc) continue;
                    bool okStore = (wv.op == OpStore || wv.op == OpWriteBarrier) && k == 0;
                    bool okLoad = (wv.op == OpLoad) && k == 0;
                    if (!okStore && !okLoad) {
                        allocEscapesOrBad[aid] = true;
                    }
                }
            }
            for (uint32_t bi = 0; bi < n_blks; bi++) {
                const auto& wb = wf.blocks[bi];
                if (wb.cond < n_vals && wf.values[wb.cond].op == OpAlloc) allocEscapesOrBad[wb.cond] = true;
                if (wb.ret_val < n_vals && wf.values[wb.ret_val].op == OpAlloc) allocEscapesOrBad[wb.ret_val] = true;
            }
            for (uint32_t vid = 0; vid < n_vals; vid++) {
                const auto& ld = wf.values[vid];
                if (ld.op != OpLoad || elidedCopyLoad[vid] || sretNeedsVal[vid] ||
                    (ld.flags & FlagVolatile) != 0 || ld.arg_len < 2 || valDataUseCount[vid] == 0) {
                    continue;
                }
                uint32_t srcId = wf.args[ld.arg_off + 0];
                if (srcId >= n_vals || wf.values[srcId].op != OpAlloc || allocEscapesOrBad[srcId]) {
                    continue;
                }
                llvm::Type* ldTy = ul.toLLVMType(ld.type);
                if (!ldTy || !ldTy->isStructTy() || !ldTy->isSized() ||
                    mod.getDataLayout().getTypeAllocSize(ldTy) <= 64) {
                    continue;
                }
                // Verify all stores to srcId occur strictly before vid in the same block
                // (so srcId is immutable after vid and callSRetSlot aliasing is 100% sound).
                bool allWritesBefore = true;
                for (uint32_t u = 0; u < n_vals; u++) {
                    const auto& wv = wf.values[u];
                    if ((wv.op == OpStore || wv.op == OpWriteBarrier) && wv.arg_len >= 1 &&
                        wf.args[wv.arg_off + 0] == srcId) {
                        if (valBlock[u] != valBlock[vid] || valPos[u] >= valPos[vid]) {
                            allWritesBefore = false;
                            break;
                        }
                    }
                }
                if (allWritesBefore) {
                    elidedTupleLoad[vid] = true;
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
                    if (ld.op == OpLoad && valUseCount[ldId] == 1 && ld.arg_len >= 2 &&
                        sameOrFreshAllocMem(stMem, wf.args[ld.arg_off + ld.arg_len - 1])) {
                        llvm::Type* ldTy = ul.toLLVMType(ld.type);
                        bool volOk = ((ld.flags & FlagVolatile) == 0) || go_type_uses_indirect_param(mod, ldTy);
                        if (volOk && ldTy && ldTy->isAggregateType() && ldTy->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(ldTy) > 64) {
                            elidedCopyLoad[ldId] = true;
                            storeCopySrc[vid] = ldId;
                        }
                    } else if (ld.op == OpCall && valBlock[ldId] == valBlock[vid] &&
                               sameOrFreshAllocMem(stMem, ldId) && dstId < n_vals &&
                               ((valBlock[dstId] == valBlock[ldId] && valPos[dstId] < valPos[ldId]) ||
                                ((wf.values[dstId].op == OpAlloc || wf.values[dstId].op == OpGlobalAddr) &&
                                 valBlock[dstId] < valBlock[ldId]))) {
                        llvm::Type* cTy = ul.toLLVMType(ld.type);
                        if (go_type_uses_sret(mod, cTy)) {
                            callSRetDst[ldId] = dstId;
                            elidedSRetStore[vid] = true;
                        }
                    }
                }
            } else if ((st.op == OpCall || st.op == OpCallClosure || st.op == OpIfaceInvoke) && st.arg_len >= 2) {
                llvm::Function* directCallee = nullptr;
                unsigned directOff = 0;
                if (st.op == OpCall) {
                    auto it = ul.funcs_by_sym.find(st.aux_sym);
                    if (it == ul.funcs_by_sym.end() || !it->second) continue;
                    directCallee = it->second;
                    if (directCallee->arg_size() > 0 && directCallee->getParamStructRetType(0) != nullptr) {
                        directOff = 1;
                    }
                }
                uint32_t callMem = wf.args[st.arg_off + st.arg_len - 1];
                uint16_t startK = (st.op == OpCall) ? 0 : 1;
                uint16_t endK = st.arg_len - 1;
                for (uint16_t k = startK; k < endK; k++) {
                    if (directCallee != nullptr) {
                        unsigned pi = static_cast<unsigned>(k) + directOff;
                        if (pi >= directCallee->arg_size() || !directCallee->hasParamAttribute(pi, "llgo2-indirect-param")) {
                            continue;
                        }
                    }
                    uint32_t ldId = wf.args[st.arg_off + k];
                    if (ldId >= n_vals || valDataUseCount[ldId] != 1 || elidedCopyLoad[ldId] || elidedTupleLoad[ldId]) continue;
                    const auto& ld = wf.values[ldId];
                    if (ld.op != OpLoad || ld.arg_len < 2 || valBlock[ldId] != valBlock[vid]) continue;
                    llvm::Type* ldTy = ul.toLLVMType(ld.type);
                    if (!go_type_uses_indirect_param(mod, ldTy)) continue;
                    if (sameOrFreshAllocMem(callMem, wf.args[ld.arg_off + ld.arg_len - 1])) {
                        elidedTupleLoad[ldId] = true;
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
            llvals, exitBBs, elidedCopyLoad, callSRetDst, callSRetSlot, sretNeedsVal, valDataUseCount,
            vtable_method_regs, cstrDedupCache,
            eh_lpad_bb, coro_has_defer, is_coro_fn, is_resume_fn, is_defer_fwd_wrapper,
            isCoroEntryWrapper, isTailWrapper,
            use_dwarf_eh, panic_frame_alloca, eh_catch_slot, eh_dyn_list, coro_unwind_blk,
        };
        emit_eh_prolog(fctx, fnLoc, entryBBs, has_defer_push, has_dyn_defer);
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
                    case OpChanSelect:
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
                            llvm::Value* argV = llfn->getArg(argIdx);
                            if (llfn->hasParamAttribute(argIdx, "llgo2-indirect-param") &&
                                argV->getType()->isPointerTy() && go_type_uses_indirect_param(mod, lty)) {
                                callSRetSlot[vid] = argV;
                                if (sretNeedsVal[vid]) {
                                    llvals[vid] = builder.CreateLoad(lty, argV);
                                }
                            } else {
                                llvals[vid] = argV;
                            }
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
                        if (wv.aux_sym.rfind(".coro.ret", 0) == 0) {
                            // Survive ThinLTO DiscardValueNames so late GC lowering always elides
                            // rooting write-only-on-exit coroutine return slots.
                            ai->setMetadata("llgo2.no_gc_root", llvm::MDNode::get(sess->ctx, {}));
                        }
                        llvm::Instruction* initSt = nullptr;
                        if (lty->isAggregateType() && lty->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(lty) > 64) {
                            uint64_t sz = mod.getDataLayout().getTypeAllocSize(lty);
                            if (sz > 128 && !ul.is_wasm && !ul.is_embedded) {
                                auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
                                auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                                auto* memsetFT = llvm::FunctionType::get(ptrTy, {ptrTy, i32Ty, i64Ty}, false);
                                auto memsetFn = mod.getOrInsertFunction("memset", memsetFT);
                                initSt = eb.CreateCall(
                                    memsetFn,
                                    {ai, llvm::ConstantInt::get(i32Ty, 0), llvm::ConstantInt::get(i64Ty, sz)});
                            } else {
                                initSt = eb.CreateMemSet(
                                    ai,
                                    llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz),
                                    llvm::MaybeAlign(8));
                            }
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
                        if (wv.aux_sym.rfind("__llgo_py.", 0) == 0) {
                            std::string rest = wv.aux_sym.substr(10);
                            size_t dot = rest.rfind('.');
                            std::string modName = (dot != std::string::npos) ? rest.substr(0, dot) : "builtins";
                            std::string attrName = (dot != std::string::npos) ? rest.substr(dot + 1) : rest;
                            auto getOrCreatePyGV = [&](const std::string& gname) -> llvm::GlobalVariable* {
                                if (auto* existing = mod.getGlobalVariable(gname, true)) return existing;
                                return new llvm::GlobalVariable(
                                    mod, ptrTy, false, llvm::GlobalValue::LinkOnceODRLinkage,
                                    llvm::ConstantPointerNull::get(ptrTy), gname);
                            };
                            llvm::GlobalVariable* modGV = getOrCreatePyGV("__llgo_py_mod." + modName);
                            llvm::GlobalVariable* varGV = getOrCreatePyGV("__llgo_py_var." + modName + "." + attrName);
                            llvm::MDBuilder mdb(sess->ctx);
                            llvm::MDNode* coldW = mdb.createBranchWeights(1, 2000);
                            llvm::Value* cachedVar = builder.CreateLoad(ptrTy, varGV, "py.var.cached");
                            llvm::Value* varNull = builder.CreateICmpEQ(cachedVar, llvm::ConstantPointerNull::get(ptrTy));
                            auto* initBB = llvm::BasicBlock::Create(sess->ctx, "py.var.init", llfn);
                            auto* doneBB = llvm::BasicBlock::Create(sess->ctx, "py.var.done", llfn);
                            auto* brVar = builder.CreateCondBr(varNull, initBB, doneBB);
                            brVar->setMetadata(llvm::LLVMContext::MD_prof, coldW);

                            builder.SetInsertPoint(initBB);
                            llvm::Value* cachedMod = builder.CreateLoad(ptrTy, modGV, "py.vmod.cached");
                            llvm::Value* modNull = builder.CreateICmpEQ(cachedMod, llvm::ConstantPointerNull::get(ptrTy));
                            auto* impBB = llvm::BasicBlock::Create(sess->ctx, "py.vmod.imp", llfn);
                            auto* attrBB = llvm::BasicBlock::Create(sess->ctx, "py.vmod.attr", llfn);
                            auto* brMod = builder.CreateCondBr(modNull, impBB, attrBB);
                            brMod->setMetadata(llvm::LLVMContext::MD_prof, coldW);

                            builder.SetInsertPoint(impBB);
                            emit_ensure_py_init(fctx);
                            llvm::BasicBlock* impEndBB = builder.GetInsertBlock();
                            auto* impFT = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
                            llvm::Value* loadedMod = builder.CreateCall(
                                mod.getOrInsertFunction("PyImport_ImportModule", impFT),
                                {fctx.getOrMakeCStrGV(modName, ".py.mod")});
                            builder.CreateStore(loadedMod, modGV);
                            builder.CreateBr(attrBB);

                            builder.SetInsertPoint(attrBB);
                            auto* modPhi = builder.CreatePHI(ptrTy, 2, "py.vmod");
                            modPhi->addIncoming(cachedMod, initBB);
                            modPhi->addIncoming(loadedMod, impEndBB);
                            auto* getAttrFT = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy}, false);
                            llvm::Value* resolvedVar = builder.CreateCall(
                                mod.getOrInsertFunction("PyObject_GetAttrString", getAttrFT),
                                {modPhi, fctx.getOrMakeCStrGV(attrName, ".py.attr")});
                            builder.CreateStore(resolvedVar, varGV);
                            builder.CreateBr(doneBB);

                            builder.SetInsertPoint(doneBB);
                            exitBBs[bi] = doneBB;
                            llvals[vid] = varGV;
                            break;
                        }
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
                        if (elidedTupleLoad[vid]) {
                            callSRetSlot[vid] = llvals[arg_of(wv, 0)];
                            break;
                        }
                        llvm::Value* ptr = llvals[arg_of(wv, 0)];
                        if (wv.type == 0) lty = ul.wordIntTy();
                        if (ptr && !lty->isVoidTy()) {
                            auto* ld = builder.CreateLoad(lty, ptr);
                            // Under DWARF EH (eh_lpad_bb != nullptr), explicit calls have LLVM invoke
                            // unwind edges so internal `.defer_*` active/fn slots do NOT need volatile
                            // (letting SROA/GVN fold active checks and inline defer closures).
                            // Keep volatile on user named-result slots so hardware faults (SIGSEGV
                            // under debug.SetPanicOnFault) preserve the last written result value!
                            uint32_t ptrId = arg_of(wv, 0);
                            bool isInternalDefer = ptrId < n_vals && wf.values[ptrId].op == OpAlloc &&
                                wf.values[ptrId].aux_sym.rfind(".defer_", 0) == 0;
                            if ((wv.flags & FlagVolatile) != 0 && (fctx.eh_lpad_bb == nullptr || !isInternalDefer)) {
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
                        bool isWB = (wv.op == OpWriteBarrier) && !ul.is_wasm && !ul.is_embedded;
                        llvm::Value* ptr = llvals[arg_of(wv, 0)];
                        if (isWB && ptr && llvm::isa<llvm::AllocaInst>(ptr->stripInBoundsOffsets())) {
                            isWB = false;
                        }
                        if (storeCopySrc[vid] != kNoValue) {
                            uint32_t ldId = storeCopySrc[vid];
                            llvm::Value* srcPtr = llvals[arg_of(wf.values[ldId], 0)];
                            llvm::Type* ldTy = ul.toLLVMType(wf.values[ldId].type);
                            if (ptr && srcPtr && ldTy && ldTy->isSized()) {
                                uint64_t sz = mod.getDataLayout().getTypeAllocSize(ldTy);
                                llvm::Value* szV = llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz);
                                if (isWB) {
                                    emit_wb_memmove(fctx, ptr, srcPtr, szV);
                                } else {
                                    builder.CreateMemMove(ptr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), szV);
                                }
                            }
                            break;
                        }
                        uint32_t val_id = arg_of(wv, 1);
                        if (val_id < n_vals && callSRetSlot[val_id] != nullptr && ptr) {
                            llvm::Type* cTy = ul.toLLVMType(wf.values[val_id].type);
                            if (cTy && cTy->isSized()) {
                                uint64_t sz = mod.getDataLayout().getTypeAllocSize(cTy);
                                llvm::Value* szV = llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz);
                                if (isWB) {
                                    emit_wb_memmove(fctx, ptr, callSRetSlot[val_id], szV);
                                } else {
                                    builder.CreateMemMove(ptr, llvm::MaybeAlign(1), callSRetSlot[val_id], llvm::MaybeAlign(1), szV);
                                }
                            }
                            break;
                        }
                        llvm::Value* val = llvals[val_id];
                        if (!ptr || !val || val->getType()->isVoidTy()) break;
                        if (auto* ai = llvm::dyn_cast<llvm::AllocaInst>(ptr)) {
                            val = ul.coerceValue(builder, val, ai->getAllocatedType(), ul.isUnsignedType(wf.values[val_id].type));
                            isWB = false;
                        } else if (auto* gv = llvm::dyn_cast<llvm::GlobalVariable>(ptr)) {
                            val = ul.coerceValue(builder, val, gv->getValueType(), ul.isUnsignedType(wf.values[val_id].type));
                        }
                        if (llvm::isa<llvm::ConstantAggregateZero>(val) && val->getType()->isSized() &&
                            mod.getDataLayout().getTypeAllocSize(val->getType()) > 64) {
                            uint64_t sz = mod.getDataLayout().getTypeAllocSize(val->getType());
                            llvm::Value* szV = llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz);
                            if (isWB) {
                                emit_wb_memset_zero(fctx, ptr, szV);
                            } else {
                                builder.CreateMemSet(
                                    ptr,
                                    llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                    szV,
                                    llvm::MaybeAlign(1));
                            }
                            break;
                        }
                        uint32_t stPtrId = arg_of(wv, 0);
                        bool isInternalDeferSt = stPtrId < n_vals && wf.values[stPtrId].op == OpAlloc &&
                            wf.values[stPtrId].aux_sym.rfind(".defer_", 0) == 0;
                        bool isVol = ((wv.flags & FlagVolatile) != 0) &&
                            (fctx.eh_lpad_bb == nullptr || !isInternalDeferSt);
                        if (isWB) {
                            emit_wb_store(fctx, ptr, val, isVol);
                        } else {
                            auto* st = builder.CreateStore(val, ptr);
                            if (isVol) {
                                st->setVolatile(true);
                            }
                        }
                        break;
                    }
                    case OpStringLen:
                    case OpStringConcat:
                    case OpStringEq:
                    case OpSliceIndex:
                    case OpSliceElemAddr:
                    case OpSliceCap:
                    case OpSliceMake:
                    case OpSliceAppend:
                    case OpSliceSub:
                    case OpMapMake:
                    case OpMapSet:
                    case OpMapGet:
                    case OpMapDelete:
                    case OpMapLen:
                    case OpChanMake:
                    case OpChanSend:
                    case OpChanRecv:
                    case OpCoroSuspend:
                    case OpChanTrySend:
                    case OpChanTryRecv:
                    case OpChanSelect:
                    case OpChanClose:
                    case OpCopy:
                    case OpClear:
                    case OpSliceAppendSlice:
                    case OpUnsafeAdd:
                    case OpUnsafeSlice:
                    case OpUnsafeData:
                    case OpUnsafeString:
                    case OpMapIterInit:
                    case OpMapIterNext:
                        emit_container_op(fctx, vid, wv, lty);
                        break;
                    case OpPackTuple: {
                        if (elidedPackRet[vid]) {
                            break;
                        }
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
                        uint32_t tupId = arg_of(wv, 0);
                        if (tupId < n_vals && callSRetSlot[tupId] != nullptr) {
                            auto* st = llvm::dyn_cast<llvm::StructType>(ul.toLLVMType(wf.values[tupId].type));
                            if (st) {
                                if (wv.aux_int < 0 || static_cast<unsigned>(wv.aux_int) >= st->getNumElements()) {
                                    llgo2::set_err(err_out, "OpExtractTuple index out of range in " + wf.name +
                                        " idx=" + std::to_string(wv.aux_int) + " numElems=" + std::to_string(st->getNumElements()));
                                    return -1;
                                }
                                unsigned idx = static_cast<unsigned>(wv.aux_int);
                                llvm::Value* elemPtr = builder.CreateStructGEP(st, callSRetSlot[tupId], idx);
                                llvm::Type* elemTy = st->getElementType(idx);
                                if (elemTy->isAggregateType() && elemTy->isSized() &&
                                    mod.getDataLayout().getTypeAllocSize(elemTy) > 64) {
                                    callSRetSlot[vid] = elemPtr;
                                    if (sretNeedsVal[vid]) {
                                        llvals[vid] = builder.CreateLoad(elemTy, elemPtr);
                                    }
                                } else {
                                    llvals[vid] = builder.CreateLoad(elemTy, elemPtr);
                                }
                                break;
                            }
                        }
                        llvm::Value* tup = llvals[tupId];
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
                        llvm::Type* clSRetTy = nullptr;
                        std::vector<llvm::Type*> clIndirectTys;
                        auto* fty = ul.signatureToLLVMFuncType(static_cast<uint32_t>(wv.aux_int), true, &clSRetTy, &clIndirectTys);
                        llvm::Value* fnPtr = nullptr;
                        if (!wv.aux_sym.empty()) {
                            if (auto it = ul.funcs_by_sym.find(wv.aux_sym);
                                it != ul.funcs_by_sym.end() && it->second &&
                                it->second->getFunctionType() == fty) {
                                // Devirtualized direct closure call (e.g. open-coded defer closure or
                                // single-def local func literal): enables full LLVM inlining & SROA!
                                fnPtr = it->second;
                            }
                        }
                        if (!fnPtr) {
                            fnPtr = builder.CreateLoad(ptrTy, fv);
                        }
                        std::vector<llvm::Value*> cargs;
                        llvm::Value* clSRetPtr = nullptr;
                        unsigned argBase = 1;
                        if (clSRetTy != nullptr) {
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            clSRetPtr = eb.CreateAlloca(clSRetTy);
                            cargs.push_back(clSRetPtr);
                            argBase = 2;
                        }
                        cargs.push_back(fv);
                        uint16_t n_args = wv.arg_len >= 2 ? wv.arg_len - 2 : 0; // exclude closure + trailing mem
                        for (uint16_t k = 0; k < n_args && (k + argBase) < fty->getNumParams(); k++) {
                            uint32_t aid = arg_of(wv, 1 + k);
                            unsigned pi = k + argBase;
                            llvm::Type* indTy = (pi < clIndirectTys.size()) ? clIndirectTys[pi] : nullptr;
                            cargs.push_back(marshal_go_call_arg(fctx, aid, fty->getParamType(pi), indTy));
                        }
                        llvm::CallInst* ci = builder.CreateCall(fty, fnPtr, cargs);
                        {
                            uint32_t sigTid = static_cast<uint32_t>(wv.aux_int);
                            if (sigTid < ul.types.size() && ul.types[sigTid].call_conv == 2) {
                                llvm::Triple tt(mod.getTargetTriple());
                                if (tt.getArch() == llvm::Triple::x86) {
                                    ci->setCallingConv(llvm::CallingConv::X86_StdCall);
                                }
                            }
                        }
                        if (!fctx.is_tail_wrapper) {
                            ci->setTailCallKind(llvm::CallInst::TCK_NoTail);
                        }
                        if (clSRetTy != nullptr) {
                            ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, clSRetTy));
                        }
                        if (!ul.is_wasm) {
                            ci->addParamAttr(clSRetTy ? 1u : 0u, llvm::Attribute::SwiftSelf);
                        }
                        const auto& blbl = wf.blocks[bi].label;
                        if (is_defer_fwd_wrapper || blbl == "defer.call" ||
                            blbl == "defer.unwind" || blbl == "defer.unwind.run" ||
                            blbl == "coro.defer.unwind" || blbl == "coro.defer.unwind.run") {
                            ci->setIsNoInline();
                        }
                        if (clSRetTy != nullptr) {
                            if (valDataUseCount[vid] > 0) {
                                callSRetSlot[vid] = clSRetPtr;
                                if (sretNeedsVal[vid]) {
                                    llvals[vid] = builder.CreateLoad(clSRetTy, clSRetPtr);
                                }
                            }
                        } else if (!fty->getReturnType()->isVoidTy()) {
                            llvals[vid] = ci;
                        }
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
                    case OpTypeAssert:
                        emit_type_assert(fctx, vid, wv, lty);
                        break;
                    case OpDeferPush:
                    case OpDeferRun:
                    case OpPanic:
                    case OpRecover:
                        emit_eh_op(fctx, vid, wv);
                        break;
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
                        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
                        llvm::MDBuilder mdb(sess->ctx);
                        auto* coldWeights = mdb.createBranchWeights(1, 2000);
                        // Coarsened loop preemption (AuxInt < 0, e.g. -256): countdown in a
                        // single SROA-promoted register and poll __llgo2_preempt_flag every
                        // |AuxInt| iterations (~100 ns max latency, 0 memory loads on fast path!).
                        if (wv.aux_int < 0 && opts && opts->opt_level >= 2 &&
                            !ul.is_wasm && !ul.is_embedded && !is_resume_fn) {
                            uint32_t stride = static_cast<uint32_t>(-wv.aux_int);
                            if (stride < 16) stride = 16;
                            if (!fctx.preempt_counter_alloca) {
                                llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                                fctx.preempt_counter_alloca = eb.CreateAlloca(i32Ty, nullptr, "preempt.cnt");
                                fctx.preempt_counter_alloca->setAlignment(llvm::Align(4));
                                eb.CreateStore(llvm::ConstantInt::get(i32Ty, stride), fctx.preempt_counter_alloca);
                            }
                            auto* cur = builder.CreateLoad(i32Ty, fctx.preempt_counter_alloca);
                            auto* next = builder.CreateSub(cur, llvm::ConstantInt::get(i32Ty, 1));
                            builder.CreateStore(next, fctx.preempt_counter_alloca);
                            auto* hitZero = builder.CreateICmpEQ(next, llvm::ConstantInt::get(i32Ty, 0));
                            auto* pollBB = llvm::BasicBlock::Create(sess->ctx, "preempt.poll", llfn);
                            auto* yieldBB = llvm::BasicBlock::Create(sess->ctx, "preempt.yield", llfn);
                            auto* contBB = llvm::BasicBlock::Create(sess->ctx, "preempt.cont", llfn);
                            builder.CreateCondBr(hitZero, pollBB, contBB, coldWeights);

                            builder.SetInsertPoint(pollBB);
                            builder.CreateStore(llvm::ConstantInt::get(i32Ty, stride), fctx.preempt_counter_alloca);
                            auto* gv = ul.getGcStwFlag();
                            auto* flag = builder.CreateLoad(i32Ty, gv);
                            flag->setAlignment(llvm::Align(4));
                            flag->setAtomic(llvm::AtomicOrdering::Monotonic);
                            auto* cmp = builder.CreateICmpNE(flag, llvm::ConstantInt::get(i32Ty, 0));
                            builder.CreateCondBr(cmp, yieldBB, contBB, coldWeights);

                            builder.SetInsertPoint(yieldBB);
                            auto* spFn = ul.getOrDeclareRuntime("__llgo2_gc_safepoint");
                            auto* spCall = builder.CreateCall(spFn);
                            spCall->setCallingConv(spFn->getCallingConv());
                            builder.CreateBr(contBB);

                            builder.SetInsertPoint(contBB);
                            exitBBs[bi] = contBB;
                            break;
                        }
                        bool useGcSafepointOnly = !ul.is_wasm && !ul.is_embedded;
                        auto* gv = useGcSafepointOnly ? ul.getGcStwFlag() : ul.getPreemptFlag();
                        auto* flag = builder.CreateLoad(i32Ty, gv);
                        flag->setAlignment(llvm::Align(4));
                        flag->setAtomic(llvm::AtomicOrdering::Monotonic);
                        auto* cmp = builder.CreateICmpNE(flag, llvm::ConstantInt::get(i32Ty, 0));
                        auto* yieldBB = llvm::BasicBlock::Create(sess->ctx, "preempt.yield", llfn);
                        auto* contBB = llvm::BasicBlock::Create(sess->ctx, "preempt.cont", llfn);
                        builder.CreateCondBr(cmp, yieldBB, contBB, coldWeights);
                        builder.SetInsertPoint(yieldBB);
                        auto* spFn = ul.getOrDeclareRuntime(useGcSafepointOnly ? "__llgo2_gc_safepoint" : "__llgo2_yield");
                        auto* spCall = builder.CreateCall(spFn);
                        spCall->setCallingConv(spFn->getCallingConv());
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

            emit_coro_sjlj_entry(fctx, entryBBs);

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
                    auto* tBB = entryBBs[wb.succs[0]];
                    auto* fBB = entryBBs[wb.succs[1]];
                    auto* br = builder.CreateCondBr(cv, tBB, fBB);
                    llvm::StringRef tName = tBB->getName();
                    llvm::StringRef fName = fBB->getName();
                    if (tName.starts_with("coro.susp.") || tName.starts_with("coro.preempt.") ||
                        tName == "coro.alloc.common" || tName == "coro.save.common" ||
                        tName == "coro.save.body" || tName == "coro.done.common" ||
                        tName == "coro.dispatch" || tName == "gentry.susp") {
                        llvm::MDBuilder mdb(sess->ctx);
                        br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(1, 2000));
                    } else if (fName == "coro.resusp") {
                        llvm::MDBuilder mdb(sess->ctx);
                        br->setMetadata(llvm::LLVMContext::MD_prof, mdb.createBranchWeights(2000, 1));
                    }
                    break;
                }
                case TermReturn:
                    if (!fctx.use_dwarf_eh && fctx.coro_has_defer && fctx.panic_frame_alloca &&
                        fctx.is_coro_fn) {
                        builder.CreateCall(
                            ul.getOrDeclareRuntime("__llgo2_panic_pop"),
                            {fctx.panic_frame_alloca});
                    }
                    if (fnSRetTy != nullptr) {
                        llvm::Value* sretArg = llfn->getArg(0);
                        uint64_t sz = mod.getDataLayout().getTypeAllocSize(fnSRetTy);
                        if (retPackSrc[bi] != kNoValue && fnSRetTy->isStructTy()) {
                            const auto& pk = wf.values[retPackSrc[bi]];
                            auto* st = llvm::cast<llvm::StructType>(fnSRetTy);
                            for (uint16_t k = 0; k < pk.arg_len && k < st->getNumElements(); k++) {
                                uint32_t aid = arg_of(pk, k);
                                llvm::Type* ety = st->getElementType(k);
                                llvm::Value* dstPtr = builder.CreateStructGEP(st, sretArg, k);
                                uint64_t esz = ety->isSized() ? mod.getDataLayout().getTypeAllocSize(ety) : 0;
                                if (aid < n_vals && elidedCopyLoad[aid]) {
                                    llvm::Value* srcPtr = llvals[arg_of(wf.values[aid], 0)];
                                    if (srcPtr && esz > 0) {
                                        builder.CreateMemMove(
                                            dstPtr, llvm::MaybeAlign(1),
                                            srcPtr, llvm::MaybeAlign(1),
                                            llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), esz));
                                    }
                                } else if (aid < n_vals && callSRetSlot[aid] != nullptr && esz > 0) {
                                    builder.CreateMemMove(
                                        dstPtr, llvm::MaybeAlign(1),
                                        callSRetSlot[aid], llvm::MaybeAlign(1),
                                        llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), esz));
                                } else if (aid < n_vals && llvals[aid] != nullptr) {
                                    llvm::Value* ev = ul.coerceValue(builder, llvals[aid], ety, ul.isUnsignedType(wf.values[aid].type));
                                    if (llvm::isa<llvm::ConstantAggregateZero>(ev) && esz > 64) {
                                        builder.CreateMemSet(
                                            dstPtr, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                            llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), esz),
                                            llvm::MaybeAlign(1));
                                    } else {
                                        builder.CreateStore(ev, dstPtr);
                                    }
                                } else if (esz > 64) {
                                    builder.CreateMemSet(
                                        dstPtr, llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0),
                                        llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), esz),
                                        llvm::MaybeAlign(1));
                                } else {
                                    builder.CreateStore(llvm::Constant::getNullValue(ety), dstPtr);
                                }
                            }
                        } else if (retCopySrc[bi] != kNoValue) {
                            llvm::Value* srcPtr = llvals[arg_of(wf.values[retCopySrc[bi]], 0)];
                            if (srcPtr) {
                                builder.CreateMemMove(
                                    sretArg, llvm::MaybeAlign(1),
                                    srcPtr, llvm::MaybeAlign(1),
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz));
                            }
                        } else if (wb.ret_val != kNoValue && wb.ret_val < n_vals && callSRetSlot[wb.ret_val] != nullptr) {
                            builder.CreateMemMove(
                                sretArg, llvm::MaybeAlign(1),
                                callSRetSlot[wb.ret_val], llvm::MaybeAlign(1),
                                llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz));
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
                        if (fctx.coro_has_defer && fctx.panic_frame_alloca &&
                            wf.values[wb.ret_val].op == OpConstInt && wf.values[wb.ret_val].aux_int != 0) {
                            builder.CreateCall(
                                ul.getOrDeclareRuntime("__llgo2_coro_panic_suspend"),
                                {fctx.panic_frame_alloca, llfn->getArg(0)});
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


        if (ul.is_wasm && !llfn->empty() && !llfn->getName().starts_with("__llgo2_")) {
            // Wasm VM locals are invisible to linear memory. For any non-leaf function
            // on wasm32/wasm64, mirror SSA pointers (and pointer fields of slices/strings/
            // interfaces) into a linked linear-memory root frame on @__llgo2_wasm_root_top
            // so GCLinear can trace live roots accurately even under -O2/-Oz.
            bool hasNonIntrinsicCall = false;
            for (auto& BB : *llfn) {
                for (auto& I : BB) {
                    if (auto* CI = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        if (auto* callee = CI->getCalledFunction()) {
                            if (callee->isIntrinsic()) continue;
                        }
                        hasNonIntrinsicCall = true;
                        break;
                    }
                }
                if (hasNonIntrinsicCall) break;
            }
            if (hasNonIntrinsicCall) {
                struct WasmRootSrc {
                    llvm::Value* val;
                    int fieldIdx; // -1 for direct ptr, >=0 for struct field ptr
                };
                std::vector<WasmRootSrc> roots;
                auto collectRootType = [&](llvm::Value* v) {
                    if (!v) return;
                    llvm::Type* ty = v->getType();
                    if (ty->isPointerTy()) {
                        roots.push_back({v, -1});
                    } else if (auto* st = llvm::dyn_cast<llvm::StructType>(ty)) {
                        if (st->getNumElements() <= 4) {
                            for (unsigned fi = 0; fi < st->getNumElements(); fi++) {
                                if (st->getElementType(fi)->isPointerTy()) {
                                    roots.push_back({v, static_cast<int>(fi)});
                                }
                            }
                        }
                    }
                };
                for (auto& arg : llfn->args()) {
                    if (!arg.use_empty()) collectRootType(&arg);
                }
                for (auto& BB : *llfn) {
                    for (auto& I : BB) {
                        if (llvm::isa<llvm::AllocaInst>(&I) || I.use_empty()) continue;
                        collectRootType(&I);
                    }
                }
                if (!roots.empty()) {
                    auto* i32TyW = llvm::Type::getInt32Ty(sess->ctx);
                    auto* slotsArrTy = llvm::ArrayType::get(ptrTy, roots.size());
                    auto* frameTy = llvm::StructType::get(sess->ctx, {ptrTy, i32TyW, slotsArrTy});
                    llvm::GlobalVariable* rootTopGV = mod.getGlobalVariable("__llgo2_wasm_root_top");
                    if (!rootTopGV) {
                        rootTopGV = new llvm::GlobalVariable(
                            mod, ptrTy, false, llvm::GlobalValue::ExternalLinkage,
                            nullptr, "__llgo2_wasm_root_top");
                    }
                    llvm::BasicBlock& entryB = llfn->getEntryBlock();
                    llvm::IRBuilder<> eb(&entryB, entryB.getFirstInsertionPt());
                    auto* frameAlloca = eb.CreateAlloca(frameTy, nullptr, "wasm.gcroots");
                    eb.CreateStore(llvm::ConstantAggregateZero::get(frameTy), frameAlloca);
                    auto* prevPtr = eb.CreateLoad(ptrTy, rootTopGV, "wasm.gcprev");
                    auto* prevSlot = eb.CreateStructGEP(frameTy, frameAlloca, 0);
                    eb.CreateStore(prevPtr, prevSlot);
                    auto* cntSlot = eb.CreateStructGEP(frameTy, frameAlloca, 1);
                    eb.CreateStore(llvm::ConstantInt::get(i32TyW, static_cast<uint32_t>(roots.size())), cntSlot);
                    eb.CreateStore(frameAlloca, rootTopGV);
                    llvm::Instruction* afterPush = &(*eb.GetInsertPoint());

                    auto* zero32 = llvm::ConstantInt::get(i32TyW, 0);
                    for (size_t ri = 0; ri < roots.size(); ri++) {
                        llvm::Value* v = roots[ri].val;
                        int fi = roots[ri].fieldIdx;
                        llvm::IRBuilder<> sb(sess->ctx);
                        if (llvm::isa<llvm::Argument>(v)) {
                            sb.SetInsertPoint(afterPush);
                        } else if (auto* phi = llvm::dyn_cast<llvm::PHINode>(v)) {
                            sb.SetInsertPoint(&(*phi->getParent()->getFirstNonPHIIt()));
                        } else if (auto* inst = llvm::dyn_cast<llvm::Instruction>(v)) {
                            if (inst->isTerminator()) continue;
                            sb.SetInsertPoint(inst->getNextNode());
                        } else {
                            continue;
                        }
                        llvm::Value* pv = (fi < 0) ? v : sb.CreateExtractValue(v, {static_cast<unsigned>(fi)});
                        llvm::Value* gepIdx[3] = {
                            zero32,
                            llvm::ConstantInt::get(i32TyW, 2),
                            llvm::ConstantInt::get(i32TyW, static_cast<uint32_t>(ri)),
                        };
                        auto* slotPtr = sb.CreateInBoundsGEP(frameTy, frameAlloca, gepIdx);
                        sb.CreateStore(pv, slotPtr);
                    }
                    for (auto& BB : *llfn) {
                        if (auto* retI = llvm::dyn_cast<llvm::ReturnInst>(BB.getTerminator())) {
                            llvm::IRBuilder<> rb(retI);
                            auto* savedPrev = rb.CreateLoad(ptrTy, prevSlot);
                            rb.CreateStore(savedPrev, rootTopGV);
                        }
                    }
                }
            }
        }

        finalize_dwarf_eh_invokes(llfn, fctx.eh_lpad_bb, fctx.eh_body_bb, fctx.eh_unwind_bb);
        if (fctx.panic_frame_alloca != nullptr) {
            finalize_sjlj_volatile_allocas(llfn, fctx.panic_frame_alloca, fctx.eh_unwind_bb);
        }

        // Sound Go Type-Based Alias Analysis (scoped alias metadata):
        // In safe Go (no unsafe.Pointer / uintptr casts), GC pointers (Ptr) and
        // distinct scalar widths (W64 = i64/f64, W32 = i32/f32, W16 = i16) cannot alias.
        // i8/i1 (byte/bool) remain omnipotent (no metadata -> MayAlias everything) so
        // []byte/string/linear-memory punning is 100% preserved.
        if (opts && opts->opt_level >= 1 && !has_unsafe_op && !llfn->hasFnAttribute(llvm::Attribute::OptimizeNone)) {
            llvm::StringRef fnName = llfn->getName();
            bool skipTBAA =
                fnName.starts_with("runtime.") || fnName.starts_with("reflect.") ||
                fnName.starts_with("syscall.") || fnName.starts_with("unsafe.") ||
                fnName.starts_with("internal/") || fnName.starts_with("golang.org/x/sys/") ||
                fnName.starts_with("encoding/binary.") || fnName.starts_with("math.") ||
                fnName.starts_with("crypto/") || fnName.starts_with("hash/");
            if (!skipTBAA) {
                for (auto& BB : *llfn) {
                    for (auto& I : BB) {
                        if (llvm::isa<llvm::IntToPtrInst>(&I) || llvm::isa<llvm::PtrToIntInst>(&I)) {
                            skipTBAA = true;
                            break;
                        }
                    }
                    if (skipTBAA) break;
                }
            }
            if (!skipTBAA) {
                enum GoTBAA : unsigned { kPtr = 0, kW64 = 1, kW32 = 2, kW16 = 3, kNumTBAA = 4 };
                std::function<bool(llvm::Type*, unsigned&)> classifyTy = [&](llvm::Type* t, unsigned& mask) -> bool {
                    if (!t) return false;
                    if (t->isPointerTy()) { mask |= (1u << kPtr); return true; }
                    if (t->isDoubleTy()) { mask |= (1u << kW64); return true; }
                    if (t->isFloatTy()) { mask |= (1u << kW32); return true; }
                    if (auto* it = llvm::dyn_cast<llvm::IntegerType>(t)) {
                        switch (it->getBitWidth()) {
                            case 64: mask |= (1u << kW64); return true;
                            case 32: mask |= (1u << kW32); return true;
                            case 16: mask |= (1u << kW16); return true;
                            default: return false; // i8/i1 omnipotent
                        }
                    }
                    if (auto* st = llvm::dyn_cast<llvm::StructType>(t)) {
                        if (st->isOpaque() || st->getNumElements() == 0) return false;
                        for (unsigned ei = 0; ei < st->getNumElements(); ei++) {
                            if (!classifyTy(st->getElementType(ei), mask)) return false;
                        }
                        return true;
                    }
                    if (auto* at = llvm::dyn_cast<llvm::ArrayType>(t)) {
                        return classifyTy(at->getElementType(), mask);
                    }
                    return false;
                };
                llvm::MDBuilder mdb(sess->ctx);
                llvm::MDNode* domain = mdb.createAnonymousAliasScopeDomain("go.types");
                llvm::MDNode* scopes[kNumTBAA] = {
                    mdb.createAnonymousAliasScope(domain, "ptr"),
                    mdb.createAnonymousAliasScope(domain, "w64"),
                    mdb.createAnonymousAliasScope(domain, "w32"),
                    mdb.createAnonymousAliasScope(domain, "w16"),
                };
                llvm::MDNode* inList[1u << kNumTBAA] = {};
                llvm::MDNode* outList[1u << kNumTBAA] = {};
                auto getLists = [&](unsigned mask, llvm::MDNode*& inMD, llvm::MDNode*& outMD) {
                    if (!inList[mask]) {
                        llvm::SmallVector<llvm::Metadata*, kNumTBAA> ins, outs;
                        for (unsigned c = 0; c < kNumTBAA; c++) {
                            if (mask & (1u << c)) ins.push_back(scopes[c]);
                            else outs.push_back(scopes[c]);
                        }
                        inList[mask] = llvm::MDNode::get(sess->ctx, ins);
                        if (!outs.empty()) outList[mask] = llvm::MDNode::get(sess->ctx, outs);
                    }
                    inMD = inList[mask];
                    outMD = outList[mask];
                };
                for (auto& BB : *llfn) {
                    for (auto& I : BB) {
                        llvm::Type* accessTy = nullptr;
                        if (auto* ld = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                            if (ld->isVolatile() || ld->isAtomic()) continue;
                            if (ld->getMetadata(llvm::LLVMContext::MD_alias_scope) || ld->getMetadata(llvm::LLVMContext::MD_noalias)) continue;
                            accessTy = ld->getType();
                        } else if (auto* st = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                            if (st->isVolatile() || st->isAtomic()) continue;
                            if (st->getMetadata(llvm::LLVMContext::MD_alias_scope) || st->getMetadata(llvm::LLVMContext::MD_noalias)) continue;
                            accessTy = st->getValueOperand()->getType();
                        }
                        if (!accessTy) continue;
                        unsigned mask = 0;
                        if (!classifyTy(accessTy, mask) || mask == 0) continue;
                        llvm::MDNode* inMD = nullptr;
                        llvm::MDNode* outMD = nullptr;
                        getLists(mask, inMD, outMD);
                        if (inMD) I.setMetadata(llvm::LLVMContext::MD_alias_scope, inMD);
                        if (outMD) I.setMetadata(llvm::LLVMContext::MD_noalias, outMD);
                    }
                }
            }
        }
    }


    bool has_pgo_gen = (opts && opts->pgo_gen_dir != nullptr && opts->pgo_gen_dir[0] != '\0');
    emit_module_epilogue(sess, mod, ul, gc_global_roots, entry_main, entry_main_is_coro, rt_init_flags, has_pgo_gen, init_syms);

    if (dib) {
        dib->finalize();
    }

    return optimize_and_emit(sess, mod, triple_str, opts, out, true, err_out);
}

} // extern "C"
