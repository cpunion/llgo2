#include "cshim_internal.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/Support/ModRef.h"

namespace llgo2 {

llvm::StructType* UnitLowering::complex64StructTy() {
    if (!go_complex64_ty) {
        auto* f32 = llvm::Type::getFloatTy(ctx);
        go_complex64_ty = llvm::StructType::create(ctx, {f32, f32}, "llgo2.complex64");
    }
    return go_complex64_ty;
}

llvm::StructType* UnitLowering::complex128StructTy() {
    if (!go_complex128_ty) {
        auto* f64 = llvm::Type::getDoubleTy(ctx);
        go_complex128_ty = llvm::StructType::create(ctx, {f64, f64}, "llgo2.complex128");
    }
    return go_complex128_ty;
}

llvm::StructType* UnitLowering::rmethodStructTy() {
    if (!go_rmethod_ty) {
        auto* i64Ty = llvm::Type::getInt64Ty(ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        go_rmethod_ty = llvm::StructType::create(ctx, {ptrTy, i64Ty, ptrTy, ptrTy}, "llgo2.rmethod");
    }
    return go_rmethod_ty;
}

llvm::StructType* UnitLowering::rtypeMetaStructTy() {
    if (!go_rtype_meta_ty) {
        auto* i64Ty = llvm::Type::getInt64Ty(ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        // 48-byte llgo2 prefix immediately preceding abi.Type in static .rodata descriptors.
        go_rtype_meta_ty = llvm::StructType::create(ctx, {
            i64Ty, // 0: magic (0x4C4C474F32525459ULL)
            i64Ty, // 1: full_hash64
            ptrTy, // 2: raw C name
            i64Ty, // 3: raw C name_len
            ptrTy, // 4: methods_ptr (*llgo2_rmethod)
            i64Ty, // 5: num_methods
        }, "llgo2.rtype_meta");
    }
    return go_rtype_meta_ty;
}

llvm::StructType* UnitLowering::abiStructFieldTy() {
    if (!go_sfield_ty) {
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        // Exact Go 1.27 internal/abi.StructField: { Name {*byte}, Typ *abi.Type, Offset uintptr }.
        // 24 bytes on 64-bit, 12 bytes on 32-bit, 16 bytes on wasm32-wide-go.
        go_sfield_ty = llvm::StructType::create(ctx, {ptrTy, ptrTy, wordIntTy()}, "llgo2.abi.sfield");
    }
    return go_sfield_ty;
}

llvm::StructType* UnitLowering::rtypeStructTy() {
    if (!go_rtype_ty) {
        auto* wordTy = wordIntTy();
        auto* i32Ty = llvm::Type::getInt32Ty(ctx);
        auto* i8Ty = llvm::Type::getInt8Ty(ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        // Exact Go 1.27 internal/abi.Type with ADR-08 Option 2 1-word *funcval:
        // 48 bytes on 64-bit (word=8,ptr=8), 32 bytes on 32-bit (word=4,ptr=4), 40 bytes on wasm32-wide-go (word=8,ptr=4).
        go_rtype_ty = llvm::StructType::create(ctx, {
            wordTy, // 0: Size_ (uintptr)
            wordTy, // 1: PtrBytes (uintptr)
            i32Ty,  // 2: Hash
            i8Ty,   // 3: TFlag
            i8Ty,   // 4: Align_
            i8Ty,   // 5: FieldAlign_
            i8Ty,   // 6: Kind_
            ptrTy,  // 7: Equal *funcval
            ptrTy,  // 8: GCData
            i32Ty,  // 9: Str NameOff
            i32Ty,  // 10: PtrToThis TypeOff
        }, "llgo2.abi.type");
    }
    return go_rtype_ty;
}

uint8_t UnitLowering::toGoABIKind(uint8_t hirKind) {
    switch (hirKind) {
        case TypeBool:      return 1;
        case TypeInt:       return 2;
        case TypeInt8:      return 3;
        case TypeInt16:     return 4;
        case TypeInt32:     return 5;
        case TypeInt64:     return 6;
        case TypeUint:      return 7;
        case TypeUint8:     return 8;
        case TypeUint16:    return 9;
        case TypeUint32:    return 10;
        case TypeUint64:    return 11;
        case TypeUintptr:   return 12;
        case TypeFloat32:   return 13;
        case TypeFloat64:   return 14;
        case TypeComplex64: return 15;
        case TypeComplex128:return 16;
        case TypeArray:     return 17;
        case TypeChan:      return 18;
        case TypeSignature: return 19;
        case TypeInterface: return 20;
        case TypeMap:       return 21;
        case TypePointer:   return 22;
        case TypeSlice:     return 23;
        case TypeString:    return 24;
        case TypeStruct:    return 25;
        case TypeVector:    return 25;
        case TypeUnsafePtr: return 26;
        default:            return 0;
    }
}

llvm::Type* UnitLowering::wordIntTy() {
    return llvm::Type::getIntNTy(ctx, word_size * 8);
}

llvm::StructType* UnitLowering::stringStructTy() {
    if (!go_string_ty) {
        go_string_ty = llvm::StructType::create(
            ctx, {llvm::PointerType::getUnqual(ctx), wordIntTy()}, "llgo2.string");
    }
    return go_string_ty;
}

llvm::StructType* UnitLowering::sliceStructTy() {
    if (!go_slice_ty) {
        go_slice_ty = llvm::StructType::create(
            ctx, {llvm::PointerType::getUnqual(ctx), wordIntTy(), wordIntTy()}, "llgo2.slice");
    }
    return go_slice_ty;
}

llvm::StructType* UnitLowering::ifaceStructTy() {
    if (!go_iface_ty) {
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        go_iface_ty = llvm::StructType::create(ctx, {ptrTy, ptrTy}, "llgo2.iface");
    }
    return go_iface_ty;
}

llvm::FunctionType* UnitLowering::signatureToLLVMFuncType(
    uint32_t sigTid, bool withLeadingPtr, llvm::Type** outSRetTy,
    std::vector<llvm::Type*>* outIndirectParamTys) {
    if (outSRetTy) *outSRetTy = nullptr;
    if (outIndirectParamTys) outIndirectParamTys->clear();
    std::vector<llvm::Type*> params;
    std::vector<llvm::Type*> results;
    if (withLeadingPtr) {
        params.push_back(llvm::PointerType::getUnqual(ctx));
        if (outIndirectParamTys) outIndirectParamTys->push_back(nullptr);
    }
    if (sigTid < types.size() && types[sigTid].kind == TypeSignature) {
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);
        for (const auto& f : types[sigTid].fields) {
            if (f.offset == 0) {
                llvm::Type* pty = toLLVMType(f.type);
                if (go_type_uses_indirect_param(mod, pty)) {
                    params.push_back(ptrTy);
                    if (outIndirectParamTys) outIndirectParamTys->push_back(pty);
                } else {
                    params.push_back(pty);
                    if (outIndirectParamTys) outIndirectParamTys->push_back(nullptr);
                }
            } else {
                results.push_back(toLLVMType(f.type));
            }
        }
    }
    llvm::Type* retTy = llvm::Type::getVoidTy(ctx);
    if (results.size() == 1) {
        retTy = results[0];
    } else if (results.size() > 1) {
        retTy = llvm::StructType::get(ctx, results);
    }
    if (go_type_uses_sret(mod, retTy)) {
        if (outSRetTy) *outSRetTy = retTy;
        params.insert(params.begin(), llvm::PointerType::getUnqual(ctx));
        if (outIndirectParamTys) outIndirectParamTys->insert(outIndirectParamTys->begin(), nullptr);
        retTy = llvm::Type::getVoidTy(ctx);
    }
    return llvm::FunctionType::get(retTy, params, false);
}

bool UnitLowering::isUnsignedType(uint32_t tid) const {
    if (tid >= types.size()) return false;
    uint8_t k = types[tid].kind;
    return k == TypeUint || k == TypeUint8 || k == TypeUint16 ||
           k == TypeUint32 || k == TypeUint64 || k == TypeUintptr || k == TypeBool;
}

llvm::Type* UnitLowering::toLLVMType(uint32_t tid) {
    if (tid == 0 || tid >= types.size()) {
        return llvm::Type::getVoidTy(ctx);
    }
    if (tid < llvm_types.size() && llvm_types[tid] != nullptr) {
        return llvm_types[tid];
    }
    if (llvm_types.size() < types.size()) {
        llvm_types.resize(types.size(), nullptr);
    }
    const auto& t = types[tid];
    llvm::Type* res = nullptr;
    switch (t.kind) {
        case TypeVoid: res = llvm::Type::getVoidTy(ctx); break;
        case TypeBool: res = llvm::Type::getInt1Ty(ctx); break;
        case TypeInt8:
        case TypeUint8: res = llvm::Type::getInt8Ty(ctx); break;
        case TypeInt16:
        case TypeUint16: res = llvm::Type::getInt16Ty(ctx); break;
        case TypeInt32:
        case TypeUint32: res = llvm::Type::getInt32Ty(ctx); break;
        case TypeInt64:
        case TypeUint64: res = llvm::Type::getInt64Ty(ctx); break;
        case TypeInt:
        case TypeUint:
        case TypeUintptr: res = wordIntTy(); break;
        case TypeFloat32: res = llvm::Type::getFloatTy(ctx); break;
        case TypeFloat64: res = llvm::Type::getDoubleTy(ctx); break;
        case TypeComplex64: res = complex64StructTy(); break;
        case TypeComplex128: res = complex128StructTy(); break;
        case TypeString: res = stringStructTy(); break;
        case TypeSlice: res = sliceStructTy(); break;
        case TypeInterface: res = ifaceStructTy(); break;
        case TypeSignature:
        case TypeUnsafePtr:
        case TypePointer:
        case TypeMap:
        case TypeChan:
            res = llvm::PointerType::getUnqual(ctx);
            break;
        case TypeArray: {
            if (t.size == 0 && t.length > 65536) {
                res = llvm::ArrayType::get(llvm::Type::getInt8Ty(ctx), 0);
                break;
            }
            llvm::Type* et = toLLVMType(t.elem);
            res = llvm::ArrayType::get(et, static_cast<uint64_t>(t.length >= 0 ? t.length : 0));
            break;
        }
        case TypeVector: {
            llvm::Type* et = toLLVMType(t.elem);
            uint64_t lanes = static_cast<uint64_t>(t.length > 0 ? t.length : 1);
            res = llvm::FixedVectorType::get(et, lanes);
            break;
        }
        case TypeTuple: {
            std::vector<llvm::Type*> fts;
            fts.reserve(t.fields.size());
            for (const auto& f : t.fields) {
                fts.push_back(toLLVMType(f.type));
            }
            res = llvm::StructType::get(ctx, fts);
            break;
        }
        case TypeStruct: {
            // With LLVM 22 opaque pointers, Go value structs cannot recurse
            // without passing through `ptr`, so structural StructType::get
            // unifies generic instantiations and type aliases by layout!
            std::vector<llvm::Type*> fts;
            fts.reserve(t.fields.size());
            for (const auto& f : t.fields) {
                fts.push_back(toLLVMType(f.type));
            }
            res = llvm::StructType::get(ctx, fts, false);
            break;
        }
        default:
            res = wordIntTy();
            break;
    }
    llvm_types[tid] = res;
    return res;
}

llvm::Function* UnitLowering::getOrDeclareRuntime(const std::string& sym) {
    if (auto it = funcs_by_sym.find(sym); it != funcs_by_sym.end()) {
        return it->second;
    }
    auto* voidTy = llvm::Type::getVoidTy(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);
    auto* i1Ty = llvm::Type::getInt1Ty(ctx);
    auto* f64Ty = llvm::Type::getDoubleTy(ctx);
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);

    llvm::FunctionType* ft = nullptr;
    if (sym == "__llgo2_rt_init" || sym == "__llgo2_rt_exit_main" || sym == "__llgo2_enter_c" ||
        sym == "__llgo2_exit_c" || sym == "__llgo2_yield" || sym == "__llgo2_gc_safepoint" ||
        sym == "__llgo2_println_space" || sym == "__llgo2_println_nl" ||
        sym == "__llgo2_panic_nil" || sym == "__llgo2_panic_simd_imm" || sym == "__llgo2_panic_div0" ||
        sym == "__llgo2_coro_requeue_self" || sym == "__llgo2_coro_select_park" ||
        sym == "__llgo2_coro_select_park_blocking" || sym == "__llgo2_run_init_susp" ||
        sym == "__llgo2_sched_run" || sym == "__llgo2_sched_begin_main" || sym == "__llgo2_gc_collect") {
        ft = llvm::FunctionType::get(voidTy, false);
    } else if (sym == "__llgo2_tls_ptr" || sym == "__llgo2_coro_get_susp" || sym == "__llgo2_sleep_park_begin") {
        ft = llvm::FunctionType::get(ptrTy, false);
    } else if (sym == "__llgo2_coro_set_susp" || sym == "__llgo2_sleep_park_commit" || sym == "__llgo2_sleep_wake_coro") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    } else if (sym == "__llgo2_coro_init_hdr" || sym == "__llgo2_eh_dyn_defer_restore") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_coro_save_frame") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_coro_copy_payload") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_coro_scrub" || sym == "__llgo2_coro_set_susp_wb") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_eh_dyn_defer_save") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
    } else if (sym == "__llgo2_coro_resume_child") {
        ft = llvm::FunctionType::get(llvm::Type::getInt32Ty(ctx), {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_coro_select_resume") {
        ft = llvm::FunctionType::get(llvm::Type::getInt32Ty(ctx), {ptrTy, ptrTy, ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_netpoll_wake_deadline") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, llvm::Type::getInt32Ty(ctx)}, false);
    } else if (sym == "__llgo2_rt_init_args") {
        ft = llvm::FunctionType::get(voidTy, {llvm::Type::getInt32Ty(ctx), ptrTy}, false);
    } else if (sym == "__llgo2_memclr") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_alloc") {
        ft = llvm::FunctionType::get(ptrTy, {i64Ty}, false);
    } else if (sym == "__llgo2_alloc_gc") {
        ft = llvm::FunctionType::get(ptrTy, {i64Ty, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_gc_register_global") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_gc_register_globals_ptr_batch" || sym == "__llgo2_gc_register_globals_batch" ||
               sym == "__llgo2_gc_register_globals_ptr_batch_rel" || sym == "__llgo2_gc_register_globals_batch_rel") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_rtype_set_methods") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_rtype_set_methods_batch" || sym == "__llgo2_rtype_set_methods_batch_rel") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_rtype_set_ptr" || sym == "__llgo2_rtype_set_type_off") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_rtype_set_ptr_batch" || sym == "__llgo2_rtype_set_type_off_batch" || sym == "__llgo2_typelinks_add_batch" ||
               sym == "__llgo2_rtype_set_ptr_batch_rel" || sym == "__llgo2_rtype_set_type_off_batch_rel" || sym == "__llgo2_typelinks_add_batch_rel") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_rtype_eq") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_coro_spawn" || sym == "__llgo2_coro_run_sync" ||
               sym == "__llgo2_g_spawn" || sym == "__llgo2_chan_send_blocking") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_chan_recv_blocking") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_chan_make") {
        ft = llvm::FunctionType::get(ptrTy, {i64Ty, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_chan_try_send" || sym == "__llgo2_chan_try_send_nb") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_chan_try_recv" || sym == "__llgo2_chan_try_recv_nb") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_selectgo") {
        ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, i1Ty}, false);
    } else if (sym == "__llgo2_chan_close") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    } else if (sym == "__llgo2_chan_len" || sym == "__llgo2_chan_cap") {
        ft = llvm::FunctionType::get(i64Ty, {ptrTy}, false);
    } else if (sym == "__llgo2_str_concat") {
        ft = llvm::FunctionType::get(stringStructTy(), {ptrTy, i64Ty, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_str_eq") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, i64Ty, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_str_cmp") {
        ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_utf8_next") {
        ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, i64Ty, ptrTy}, false);
    } else if (sym == "__llgo2_panic_bounds" || sym == "__llgo2_panic_makeslice" || sym == "__llgo2_panic_slice_to_array") {
        ft = llvm::FunctionType::get(voidTy, {i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_println_int" || sym == "__llgo2_println_uint") {
        ft = llvm::FunctionType::get(voidTy, {i64Ty}, false);
    } else if (sym == "__llgo2_println_bool") {
        ft = llvm::FunctionType::get(voidTy, {i1Ty}, false);
    } else if (sym == "__llgo2_println_float") {
        ft = llvm::FunctionType::get(voidTy, {f64Ty}, false);
    } else if (sym == "__llgo2_println_complex") {
        ft = llvm::FunctionType::get(voidTy, {f64Ty, f64Ty}, false);
    } else if (sym == "__llgo2_complex128_div") {
        ft = llvm::FunctionType::get(voidTy, {f64Ty, f64Ty, f64Ty, f64Ty, ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_println_str") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_println_ptr") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    } else if (sym == "__llgo2_println_slice") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_println_iface") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_slice_make") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_slice_make_data") {
        ft = llvm::FunctionType::get(ptrTy, {i64Ty, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_slice_grow") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_slice_append_slice") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_copy") {
        ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_slice_clear") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "runtime.makemap_small") {
        ft = llvm::FunctionType::get(ptrTy, {}, false);
    } else if (sym == "runtime.makemap64") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, i64Ty, ptrTy}, false);
    } else if (sym == "runtime.mapaccess1" || sym == "runtime.mapassign") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "runtime.mapaccess2") {
        ft = llvm::FunctionType::get(llvm::StructType::get(ctx, {ptrTy, i1Ty}), {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "runtime.mapaccess1_fast32" || sym == "runtime.mapassign_fast32") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, llvm::Type::getInt32Ty(ctx)}, false);
    } else if (sym == "runtime.mapaccess2_fast32") {
        ft = llvm::FunctionType::get(llvm::StructType::get(ctx, {ptrTy, i1Ty}), {ptrTy, ptrTy, llvm::Type::getInt32Ty(ctx)}, false);
    } else if (sym == "runtime.mapassign_fast32ptr" || sym == "runtime.mapassign_fast64ptr") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "runtime.mapaccess1_fast64" || sym == "runtime.mapassign_fast64") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "runtime.mapaccess2_fast64") {
        ft = llvm::FunctionType::get(llvm::StructType::get(ctx, {ptrTy, i1Ty}), {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "runtime.mapaccess1_faststr" || sym == "runtime.mapassign_faststr") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, stringStructTy()}, false);
    } else if (sym == "runtime.mapaccess2_faststr") {
        ft = llvm::FunctionType::get(llvm::StructType::get(ctx, {ptrTy, i1Ty}), {ptrTy, ptrTy, stringStructTy()}, false);
    } else if (sym == "runtime.mapdelete") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "runtime.mapdelete_fast32") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, llvm::Type::getInt32Ty(ctx)}, false);
    } else if (sym == "runtime.mapdelete_fast64") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "runtime.mapdelete_faststr") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, stringStructTy()}, false);
    } else if (sym == "runtime.mapclear") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "runtime.llgo2MapIterInit") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy}, false);
    } else if (sym == "runtime.llgo2MapIterInitInPlace") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "runtime.llgo2MapIterNext") {
        ft = llvm::FunctionType::get(llvm::StructType::get(ctx, {ptrTy, ptrTy}), {ptrTy}, false);
    } else if (sym == "__llgo2_panic_push" || sym == "__llgo2_panic_push_resume") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
    } else if (sym == "__llgo2_coro_panic_enter") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_coro_panic_suspend") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_panic_pop" || sym == "__llgo2_panic_finish" || sym == "__llgo2_defer_drain") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    } else if (sym == "__llgo2_recover" || sym == "__llgo2_recover_deferred" || sym == "__llgo2_recover_inline") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_sjlj_set_inline_defer") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_defer_push") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_panic_throw") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_eh_personality") {
        ft = llvm::FunctionType::get(llvm::Type::getInt32Ty(ctx), {}, true);
    } else if (sym == "__llgo2_eh_enter_lpad") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_eh_defer_push" || sym == "__llgo2_eh_coro_defer_push" || sym == "__llgo2_eh_foreign_defer_push") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_eh_end_catch" || sym == "__llgo2_eh_coro_handle_exit") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    } else if (sym == "__llgo2_eh_defer_pop" || sym == "__llgo2_eh_coro_defer_pop" || sym == "__llgo2_defer_pop") {
        ft = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
    } else if (sym == "setjmp" || sym == "_setjmp" || sym == "__llgo2_setjmp") {
        ft = llvm::FunctionType::get(llvm::Type::getInt32Ty(ctx), {ptrTy}, false);
        auto* fn = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, sym, &mod);
        fn->addFnAttr(llvm::Attribute::ReturnsTwice);
        funcs_by_sym[sym] = fn;
        return fn;
    } else if (sym == "__llgo2_memequal") {
        ft = llvm::FunctionType::get(llvm::Type::getInt8Ty(ctx), {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_memmove") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_gc_wb_ptr") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_gc_wb_range") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_bytes_to_str" || sym == "__llgo2_str_to_bytes" ||
               sym == "__llgo2_runes_to_str" || sym == "__llgo2_str_to_runes") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_rune_to_str") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
    } else if (sym == "__llgo2_iface_eq") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy, ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_iface_assert") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy, ptrTy, i64Ty, ptrTy}, false);
    } else if (sym == "__llgo2_iface_assert_cached") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy, ptrTy, i64Ty, ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_exitsyscall_slow") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
    } else if (sym == "__llgo2_panic_bounds_u") {
        ft = llvm::FunctionType::get(voidTy, {i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_panic_slice_bounds") {
        ft = llvm::FunctionType::get(voidTy, {i64Ty, i64Ty, i64Ty, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_unsafe_slice_check") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_unsafe_string_check") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
    } else if (sym == "__llgo2_panic_type_assert") {
        ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, ptrTy, ptrTy, ptrTy, i64Ty, ptrTy}, false);
    } else if (sym == "__llgo2_panic_wrap" || sym == "__llgo2_panic_shift") {
        ft = llvm::FunctionType::get(voidTy, false);
    } else if (sym == "__llgo2_type_equal") {
        ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy}, false);
    } else if (sym == "__llgo2_exit_fast") {
        ft = llvm::FunctionType::get(voidTy, {llvm::Type::getInt32Ty(ctx)}, false);
    } else if (sym == "__llgo2_proc_pin") {
        ft = llvm::FunctionType::get(i64Ty, false);
    } else if (sym == "__llgo2_proc_unpin") {
        ft = llvm::FunctionType::get(voidTy, false);
    }
    if (!ft) return nullptr;
    auto* fn = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, sym, &mod);
    if (sym == "__llgo2_panic_bounds" || sym == "__llgo2_panic_bounds_u" ||
        sym == "__llgo2_panic_makeslice" || sym == "__llgo2_panic_slice_bounds" ||
        sym == "__llgo2_panic_slice_to_array" || sym == "__llgo2_panic_type_assert" ||
        sym == "__llgo2_panic_wrap" || sym == "__llgo2_panic_shift" ||
        sym == "__llgo2_panic_nil" || sym == "__llgo2_panic_simd_imm" || sym == "__llgo2_panic_div0" ||
        sym == "__llgo2_panic_throw" || sym == "__llgo2_exitsyscall_slow" ||
        sym == "__llgo2_gc_wb_ptr" || sym == "__llgo2_gc_wb_range" ||
        sym == "__llgo2_slice_grow" ||
        sym == "__llgo2_coro_save_frame" || sym == "__llgo2_coro_set_susp_wb" ||
        sym == "__llgo2_coro_init_hdr" || sym == "__llgo2_coro_scrub" ||
        sym == "__llgo2_coro_copy_payload" || sym == "__llgo2_coro_resume_child" ||
        sym == "__llgo2_coro_select_resume" ||
        sym == "__llgo2_coro_select_park" || sym == "__llgo2_coro_select_park_blocking" ||
        sym == "__llgo2_yield" || sym == "__llgo2_gc_safepoint") {
        fn->addFnAttr(llvm::Attribute::Cold);
    }
    if (sym == "__llgo2_panic_throw" || sym == "__llgo2_panic_bounds" ||
        sym == "__llgo2_panic_bounds_u" || sym == "__llgo2_panic_makeslice" ||
        sym == "__llgo2_panic_slice_bounds" || sym == "__llgo2_panic_slice_to_array" ||
        sym == "__llgo2_panic_type_assert" || sym == "__llgo2_panic_wrap" ||
        sym == "__llgo2_panic_shift" || sym == "__llgo2_panic_nil" ||
        sym == "__llgo2_panic_simd_imm" || sym == "__llgo2_panic_div0") {
        fn->addFnAttr(llvm::Attribute::NoReturn);
        fn->addFnAttr(llvm::Attribute::NoMerge);
    }
    if (sym == "__llgo2_exitsyscall_slow" ||
        sym == "__llgo2_gc_wb_ptr" || sym == "__llgo2_gc_wb_range" ||
        sym == "__llgo2_alloc" || sym == "__llgo2_alloc_gc" ||
        sym == "__llgo2_tls_ptr" || sym == "__llgo2_coro_get_susp" ||
        sym == "__llgo2_coro_set_susp" || sym == "__llgo2_coro_init_hdr" ||
        sym == "__llgo2_coro_scrub" || sym == "__llgo2_coro_set_susp_wb" || sym == "__llgo2_coro_save_frame" || sym == "__llgo2_coro_copy_payload" ||
        sym == "__llgo2_eh_dyn_defer_save" || sym == "__llgo2_eh_dyn_defer_restore" ||
        sym == "__llgo2_sleep_park_begin" || sym == "__llgo2_sleep_park_commit" ||
        sym == "__llgo2_sleep_wake_coro" || sym == "__llgo2_netpoll_wake_deadline" ||
        sym == "__llgo2_proc_pin" || sym == "__llgo2_proc_unpin") {
        fn->addFnAttr(llvm::Attribute::NoUnwind);
    }
    if (sym == "__llgo2_proc_pin" || sym == "__llgo2_proc_unpin") {
        fn->addFnAttr(llvm::Attribute::WillReturn);
    }
    if (sym == "__llgo2_tls_ptr") {
        fn->setMemoryEffects(llvm::MemoryEffects::none());
        fn->addFnAttr(llvm::Attribute::WillReturn);
        fn->addRetAttr(llvm::Attribute::NonNull);
        llvm::Triple tt(mod.getTargetTriple());
        if (!is_wasm && !is_embedded && (tt.isAArch64() || tt.getArch() == llvm::Triple::x86_64)) {
            fn->setCallingConv(llvm::CallingConv::PreserveAll);
        }
    } else if (sym == "__llgo2_gc_wb_ptr" || sym == "__llgo2_gc_wb_range" || sym == "__llgo2_gc_safepoint") {
        llvm::Triple tt(mod.getTargetTriple());
        if (!is_wasm && !is_embedded && (tt.isAArch64() || tt.getArch() == llvm::Triple::x86_64)) {
            fn->setCallingConv(llvm::CallingConv::PreserveMost);
        }
    }
    if (sym == "__llgo2_alloc" || sym == "__llgo2_alloc_gc" ||
        sym == "__llgo2_slice_make_data") {
        fn->addRetAttr(llvm::Attribute::NoAlias);
        fn->addRetAttr(llvm::Attribute::NonNull);
    }
    auto noCapAttr = llvm::Attribute::getWithCaptureInfo(ctx, llvm::CaptureInfo::none());
    auto markNoCap = [&](std::initializer_list<unsigned> idxs) {
        for (unsigned idx : idxs) {
            if (idx < fn->arg_size() && fn->getArg(idx)->getType()->isPointerTy()) {
                fn->addParamAttr(idx, noCapAttr);
            }
        }
    };
    if (sym == "__llgo2_gc_wb_ptr" || sym == "__llgo2_gc_wb_range" ||
        sym == "__llgo2_memclr" || sym == "__llgo2_slice_clear" ||
        sym == "__llgo2_rune_to_str") {
        markNoCap({0});
    } else if (sym == "__llgo2_memequal" || sym == "__llgo2_memmove" ||
               sym == "__llgo2_rtype_eq" ||
               sym == "__llgo2_bytes_to_str" || sym == "__llgo2_str_to_bytes" ||
               sym == "__llgo2_runes_to_str" || sym == "__llgo2_str_to_runes") {
        markNoCap({0, 1});
    } else if (sym == "__llgo2_str_eq" || sym == "__llgo2_str_cmp" || sym == "__llgo2_copy") {
        markNoCap({0, 2});
    } else if (sym == "__llgo2_utf8_next") {
        markNoCap({0, 3});
    } else if (sym == "__llgo2_type_equal") {
        markNoCap({0, 1, 2});
    } else if (sym == "__llgo2_iface_eq") {
        markNoCap({0, 1, 2, 3});
    }
    if (sym == "__llgo2_yield" || sym == "__llgo2_gc_safepoint") {
        // __llgo2_yield / __llgo2_gc_safepoint only touch runtime preemption/STW state,
        // never user Go stack/heap variables — unlocking LLVM register promotion & LICM!
        fn->setOnlyAccessesInaccessibleMemory();
        fn->addFnAttr(llvm::Attribute::NoUnwind);
        fn->addFnAttr(llvm::Attribute::Cold);
    }
    funcs_by_sym[sym] = fn;
    return fn;
}

llvm::GlobalVariable* UnitLowering::getPreemptFlag() {
    if (auto* gv = mod.getGlobalVariable("__llgo2_preempt_flag")) return gv;
    return new llvm::GlobalVariable(
        mod, llvm::Type::getInt32Ty(ctx), false,
        llvm::GlobalValue::ExternalLinkage, nullptr, "__llgo2_preempt_flag");
}

llvm::GlobalVariable* UnitLowering::getGcStwFlag() {
    if (auto* gv = mod.getGlobalVariable("__llgo2_gc_stw_active")) return gv;
    return new llvm::GlobalVariable(
        mod, llvm::Type::getInt32Ty(ctx), false,
        llvm::GlobalValue::ExternalLinkage, nullptr, "__llgo2_gc_stw_active");
}

llvm::GlobalVariable* UnitLowering::getOrDeclareTlsMState() {
    if (auto* gv = mod.getGlobalVariable("__llgo2_tls_m_state")) return gv;
    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
    auto* gv = new llvm::GlobalVariable(
        mod, ptrTy, false, llvm::GlobalValue::ExternalLinkage,
        nullptr, "__llgo2_tls_m_state", nullptr,
        llvm::GlobalValue::GeneralDynamicTLSModel);
    gv->setAlignment(llvm::Align(ptr_size));
    return gv;
}

llvm::GlobalVariable* UnitLowering::getOrDeclareWBEnabled() {
    if (auto* gv = mod.getGlobalVariable("__llgo2_wb_enabled")) return gv;
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* gv = new llvm::GlobalVariable(
        mod, i32Ty, false, llvm::GlobalValue::ExternalLinkage,
        nullptr, "__llgo2_wb_enabled");
    gv->setAlignment(llvm::Align(4));
    return gv;
}

static llvm::MDNode* wbColdWeights(llvm::LLVMContext& ctx) {
    llvm::MDBuilder mdb(ctx);
    return mdb.createBranchWeights(1, 2000);
}

void emit_wb_ptr_before(FuncEmitCtx& fctx, llvm::Value* slotPtr, llvm::Value* newVal) {
    if (fctx.ul.is_wasm || fctx.ul.is_embedded || !slotPtr) return;
    auto& builder = fctx.builder;
    auto& ctx = fctx.sess->ctx;
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* wbGV = fctx.ul.getOrDeclareWBEnabled();
    auto* ld = builder.CreateLoad(i32Ty, wbGV);
    ld->setAlignment(llvm::Align(4));
    ld->setAtomic(llvm::AtomicOrdering::Monotonic);
    llvm::Value* active = builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
    auto* slowBB = llvm::BasicBlock::Create(ctx, "wb.slow", fctx.llfn);
    auto* contBB = llvm::BasicBlock::Create(ctx, "wb.cont", fctx.llfn);
    builder.CreateCondBr(active, slowBB, contBB, wbColdWeights(ctx));

    builder.SetInsertPoint(slowBB);
    llvm::Value* nv = newVal ? fctx.ul.coerceValue(builder, newVal, fctx.ptrTy, true)
                             : llvm::ConstantPointerNull::get(fctx.ptrTy);
    auto* wbPtrFn = fctx.ul.getOrDeclareRuntime("__llgo2_gc_wb_ptr");
    auto* call = builder.CreateCall(wbPtrFn, {slotPtr, nv});
    call->setCallingConv(wbPtrFn->getCallingConv());
    builder.CreateBr(contBB);

    builder.SetInsertPoint(contBB);
    fctx.exitBBs[fctx.bi] = contBB;
}

struct LLVMPtrField {
    uint64_t offset = 0;
    llvm::SmallVector<unsigned, 4> path;
};

static bool collectLLVMPtrFields(
    const llvm::DataLayout& dl,
    llvm::Type* ty,
    uint64_t baseOff,
    llvm::SmallVectorImpl<unsigned>& curPath,
    llvm::SmallVectorImpl<LLVMPtrField>& out,
    size_t maxFields) {
    if (!ty || !ty->isSized()) return false;
    if (ty->isPointerTy()) {
        if (out.size() >= maxFields) return false;
        LLVMPtrField f;
        f.offset = baseOff;
        f.path.append(curPath.begin(), curPath.end());
        out.push_back(std::move(f));
        return true;
    }
    if (auto* st = llvm::dyn_cast<llvm::StructType>(ty)) {
        const llvm::StructLayout* sl = dl.getStructLayout(st);
        for (unsigned i = 0; i < st->getNumElements(); i++) {
            curPath.push_back(i);
            bool ok = collectLLVMPtrFields(dl, st->getElementType(i), baseOff + sl->getElementOffset(i), curPath, out, maxFields);
            curPath.pop_back();
            if (!ok) return false;
        }
        return true;
    }
    if (auto* at = llvm::dyn_cast<llvm::ArrayType>(ty)) {
        llvm::Type* et = at->getElementType();
        if (!et->isPointerTy() && !et->isAggregateType()) return true;
        uint64_t n = at->getNumElements();
        if (n > maxFields) return false;
        uint64_t elemSz = dl.getTypeAllocSize(et);
        for (uint64_t i = 0; i < n; i++) {
            curPath.push_back(static_cast<unsigned>(i));
            bool ok = collectLLVMPtrFields(dl, et, baseOff + i * elemSz, curPath, out, maxFields);
            curPath.pop_back();
            if (!ok) return false;
        }
        return true;
    }
    return true;
}

void emit_wb_store(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* val, bool isVolatile) {
    auto& builder = fctx.builder;
    if (fctx.ul.is_wasm || fctx.ul.is_embedded || !dstPtr || !val) {
        if (dstPtr && val) {
            auto* st = builder.CreateStore(val, dstPtr);
            if (isVolatile) st->setVolatile(true);
        }
        return;
    }
    if (val->getType()->isPointerTy()) {
        emit_wb_ptr_before(fctx, dstPtr, val);
        auto* st = builder.CreateStore(val, dstPtr);
        if (isVolatile) st->setVolatile(true);
        return;
    }
    const auto& dl = fctx.mod.getDataLayout();
    uint64_t sz = val->getType()->isSized() ? dl.getTypeAllocSize(val->getType()) : 0;
    if (sz < fctx.ul.ptr_size) {
        auto* st = builder.CreateStore(val, dstPtr);
        if (isVolatile) st->setVolatile(true);
        return;
    }
    // Exact pointer-field extraction for aggregates (string, slice, interface,
    // and small Go structs with <= 4 pointer fields): avoids scanning non-pointer
    // integer fields (like len/cap), avoids 2x __llgo2_gc_wb_range calls, and
    // emits a single store instruction after a single cold wb_enabled branch!
    llvm::SmallVector<unsigned, 4> curPath;
    llvm::SmallVector<LLVMPtrField, 4> ptrFields;
    if (collectLLVMPtrFields(dl, val->getType(), 0, curPath, ptrFields, 4)) {
        if (ptrFields.empty()) {
            auto* st = builder.CreateStore(val, dstPtr);
            if (isVolatile) st->setVolatile(true);
            return;
        }
        auto& ctx = fctx.sess->ctx;
        auto* i8Ty = llvm::Type::getInt8Ty(ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(ctx);
        auto* wbGV = fctx.ul.getOrDeclareWBEnabled();
        auto* ld = builder.CreateLoad(i32Ty, wbGV);
        ld->setAlignment(llvm::Align(4));
        ld->setAtomic(llvm::AtomicOrdering::Monotonic);
        llvm::Value* active = builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
        auto* slowBB = llvm::BasicBlock::Create(ctx, "wb.fields.slow", fctx.llfn);
        auto* contBB = llvm::BasicBlock::Create(ctx, "wb.fields.cont", fctx.llfn);
        builder.CreateCondBr(active, slowBB, contBB, wbColdWeights(ctx));

        builder.SetInsertPoint(slowBB);
        auto* wbPtrFn = fctx.ul.getOrDeclareRuntime("__llgo2_gc_wb_ptr");
        for (const auto& pf : ptrFields) {
            llvm::Value* fieldPtr = (pf.offset == 0)
                ? dstPtr
                : builder.CreateInBoundsGEP(i8Ty, dstPtr, llvm::ConstantInt::get(i64Ty, pf.offset));
            llvm::Value* nv = builder.CreateExtractValue(val, pf.path);
            nv = fctx.ul.coerceValue(builder, nv, fctx.ptrTy, true);
            auto* call = builder.CreateCall(wbPtrFn, {fieldPtr, nv});
            call->setCallingConv(wbPtrFn->getCallingConv());
        }
        builder.CreateBr(contBB);

        builder.SetInsertPoint(contBB);
        fctx.exitBBs[fctx.bi] = contBB;
        auto* st = builder.CreateStore(val, dstPtr);
        if (isVolatile) st->setVolatile(true);
        return;
    }
    auto& ctx = fctx.sess->ctx;
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);
    auto* wbGV = fctx.ul.getOrDeclareWBEnabled();
    auto* ld = builder.CreateLoad(i32Ty, wbGV);
    ld->setAlignment(llvm::Align(4));
    ld->setAtomic(llvm::AtomicOrdering::Monotonic);
    llvm::Value* active = builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
    auto* slowBB = llvm::BasicBlock::Create(ctx, "wb.agg.slow", fctx.llfn);
    auto* fastBB = llvm::BasicBlock::Create(ctx, "wb.agg.fast", fctx.llfn);
    auto* doneBB = llvm::BasicBlock::Create(ctx, "wb.agg.done", fctx.llfn);
    builder.CreateCondBr(active, slowBB, fastBB, wbColdWeights(ctx));

    builder.SetInsertPoint(slowBB);
    auto* szV = llvm::ConstantInt::get(i64Ty, sz);
    auto* wbRange = fctx.ul.getOrDeclareRuntime("__llgo2_gc_wb_range");
    auto* c1 = builder.CreateCall(wbRange, {dstPtr, szV});
    c1->setCallingConv(wbRange->getCallingConv());
    auto* stSlow = builder.CreateStore(val, dstPtr);
    if (isVolatile) stSlow->setVolatile(true);
    if (!llvm::isa<llvm::ConstantAggregateZero>(val)) {
        auto* c2 = builder.CreateCall(wbRange, {dstPtr, szV});
        c2->setCallingConv(wbRange->getCallingConv());
    }
    builder.CreateBr(doneBB);

    builder.SetInsertPoint(fastBB);
    auto* stFast = builder.CreateStore(val, dstPtr);
    if (isVolatile) stFast->setVolatile(true);
    builder.CreateBr(doneBB);

    builder.SetInsertPoint(doneBB);
    fctx.exitBBs[fctx.bi] = doneBB;
}

void emit_wb_memmove(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* srcPtr, llvm::Value* byteLen) {
    auto& builder = fctx.builder;
    if (fctx.ul.is_wasm || fctx.ul.is_embedded || !dstPtr || !srcPtr || !byteLen) {
        if (dstPtr && srcPtr && byteLen) {
            builder.CreateMemMove(dstPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), byteLen);
        }
        return;
    }
    auto& ctx = fctx.sess->ctx;
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* wbGV = fctx.ul.getOrDeclareWBEnabled();
    auto* ld = builder.CreateLoad(i32Ty, wbGV);
    ld->setAlignment(llvm::Align(4));
    ld->setAtomic(llvm::AtomicOrdering::Monotonic);
    llvm::Value* active = builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
    auto* slowBB = llvm::BasicBlock::Create(ctx, "wb.mm.slow", fctx.llfn);
    auto* fastBB = llvm::BasicBlock::Create(ctx, "wb.mm.fast", fctx.llfn);
    auto* doneBB = llvm::BasicBlock::Create(ctx, "wb.mm.done", fctx.llfn);
    builder.CreateCondBr(active, slowBB, fastBB, wbColdWeights(ctx));

    builder.SetInsertPoint(slowBB);
    auto* wbRange = fctx.ul.getOrDeclareRuntime("__llgo2_gc_wb_range");
    auto* c1 = builder.CreateCall(wbRange, {dstPtr, byteLen});
    c1->setCallingConv(wbRange->getCallingConv());
    builder.CreateMemMove(dstPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), byteLen);
    auto* c2 = builder.CreateCall(wbRange, {dstPtr, byteLen});
    c2->setCallingConv(wbRange->getCallingConv());
    builder.CreateBr(doneBB);

    builder.SetInsertPoint(fastBB);
    builder.CreateMemMove(dstPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), byteLen);
    builder.CreateBr(doneBB);

    builder.SetInsertPoint(doneBB);
    fctx.exitBBs[fctx.bi] = doneBB;
}

void emit_wb_memset_zero(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* byteLen) {
    auto& builder = fctx.builder;
    auto& ctx = fctx.sess->ctx;
    auto* z8 = llvm::ConstantInt::get(llvm::Type::getInt8Ty(ctx), 0);
    if (fctx.ul.is_wasm || fctx.ul.is_embedded || !dstPtr || !byteLen) {
        if (dstPtr && byteLen) {
            builder.CreateMemSet(dstPtr, z8, byteLen, llvm::MaybeAlign(1));
        }
        return;
    }
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* wbGV = fctx.ul.getOrDeclareWBEnabled();
    auto* ld = builder.CreateLoad(i32Ty, wbGV);
    ld->setAlignment(llvm::Align(4));
    ld->setAtomic(llvm::AtomicOrdering::Monotonic);
    llvm::Value* active = builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
    auto* slowBB = llvm::BasicBlock::Create(ctx, "wb.zs.slow", fctx.llfn);
    auto* contBB = llvm::BasicBlock::Create(ctx, "wb.zs.cont", fctx.llfn);
    builder.CreateCondBr(active, slowBB, contBB, wbColdWeights(ctx));

    builder.SetInsertPoint(slowBB);
    auto* wbRange = fctx.ul.getOrDeclareRuntime("__llgo2_gc_wb_range");
    auto* c1 = builder.CreateCall(wbRange, {dstPtr, byteLen});
    c1->setCallingConv(wbRange->getCallingConv());
    builder.CreateBr(contBB);

    builder.SetInsertPoint(contBB);
    fctx.exitBBs[fctx.bi] = contBB;
    builder.CreateMemSet(dstPtr, z8, byteLen, llvm::MaybeAlign(1));
}

llvm::Value* UnitLowering::coerceValue(llvm::IRBuilder<>& builder, llvm::Value* v, llvm::Type* dstTy, bool isUnsigned) {
    if (!v || !dstTy || v->getType() == dstTy) return v;
    auto* srcTy = v->getType();
    if (srcTy->isIntegerTy() && dstTy->isIntegerTy()) {
        unsigned sw = srcTy->getIntegerBitWidth();
        unsigned dw = dstTy->getIntegerBitWidth();
        if (sw < dw) return isUnsigned ? builder.CreateZExt(v, dstTy) : builder.CreateSExt(v, dstTy);
        if (sw > dw) return builder.CreateTrunc(v, dstTy);
    }
    if (srcTy->isFloatingPointTy() && dstTy->isFloatingPointTy()) return builder.CreateFPCast(v, dstTy);
    if (srcTy->isIntegerTy() && dstTy->isFloatingPointTy()) {
        return isUnsigned ? builder.CreateUIToFP(v, dstTy) : builder.CreateSIToFP(v, dstTy);
    }
    if (srcTy->isFloatingPointTy() && dstTy->isIntegerTy()) {
        return isUnsigned ? builder.CreateFPToUI(v, dstTy) : builder.CreateFPToSI(v, dstTy);
    }
    if (srcTy->isVectorTy() && dstTy->isVectorTy()) {
        if (srcTy->getPrimitiveSizeInBits() == dstTy->getPrimitiveSizeInBits()) {
            return builder.CreateBitCast(v, dstTy);
        }
    }
    if (srcTy->isPointerTy() && dstTy->isIntegerTy()) return builder.CreatePtrToInt(v, dstTy);
    if (srcTy->isIntegerTy() && dstTy->isPointerTy()) return builder.CreateIntToPtr(v, dstTy);
    return v;
}

} // namespace llgo2
