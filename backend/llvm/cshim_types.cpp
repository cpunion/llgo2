#include "cshim_internal.h"
#include "llvm/IR/MDBuilder.h"
#include "llvm/Support/ModRef.h"

namespace llgo2 {

std::string split_qual_name(const std::string& raw, std::string& pkgOut) {
    size_t sep = raw.find('\x1f');
    if (sep != std::string::npos) {
        pkgOut = raw.substr(0, sep);
        return raw.substr(sep + 1);
    }
    pkgOut.clear();
    return raw;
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

std::string strip_local_tags(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ) {
        if (i + 1 < s.size() && s[i] == '#' && s[i + 1] == '$') {
            i += 2;
            while (i < s.size() && ((s[i] >= '0' && s[i] <= '9') || s[i] == '_')) i++;
        } else {
            out.push_back(s[i++]);
        }
    }
    return out;
}

std::string short_pkg_display_name(const std::string& full) {
    // Convert "pkg/path\x1fpkgName.Type[args]" -> "pkgName.Type[args]"
    // or "net/textproto.Reader" -> "textproto.Reader" while preserving type args inside [...].
    size_t prefixEnd = 0;
    while (prefixEnd < full.size() && (full[prefixEnd] == '*' || full[prefixEnd] == '[' || full[prefixEnd] == ']')) {
        prefixEnd++;
    }
    size_t headEnd = full.find('[', prefixEnd);
    if (headEnd == std::string::npos) headEnd = full.size();
    size_t sep = full.find('\x1f', prefixEnd);
    if (sep != std::string::npos && sep < headEnd) {
        return full.substr(0, prefixEnd) + full.substr(sep + 1);
    }
    if (headEnd == 0) return full;
    size_t dot = full.rfind('.', headEnd - 1);
    if (dot == std::string::npos || dot < prefixEnd) return full;
    size_t slash = full.rfind('/', dot);
    if (slash == std::string::npos || slash < prefixEnd) return full;
    return full.substr(0, prefixEnd) + full.substr(slash + 1);
}

const char* primitive_type_name(uint8_t hirKind) {
    switch (hirKind) {
        case TypeBool:       return "bool";
        case TypeInt:        return "int";
        case TypeInt8:       return "int8";
        case TypeInt16:      return "int16";
        case TypeInt32:      return "int32";
        case TypeInt64:      return "int64";
        case TypeUint:       return "uint";
        case TypeUint8:      return "uint8";
        case TypeUint16:     return "uint16";
        case TypeUint32:     return "uint32";
        case TypeUint64:     return "uint64";
        case TypeUintptr:    return "uintptr";
        case TypeFloat32:    return "float32";
        case TypeFloat64:    return "float64";
        case TypeComplex64:  return "complex64";
        case TypeComplex128: return "complex128";
        case TypeString:     return "string";
        case TypeUnsafePtr:  return "unsafe.Pointer";
        default:             return nullptr;
    }
}

bool is_named_type(const UnitLowering& ul, uint32_t tid) {
    if (tid == 0 || tid >= ul.types.size()) return false;
    const auto& t = ul.types[tid];
    return (t.kind >= TypeBool && t.kind <= TypeUnsafePtr) ||
           t.kind == TypeComplex64 || t.kind == TypeComplex128 ||
           !t.name.empty();
}

std::string type_display_name(const UnitLowering& ul, uint32_t tid, int depth,
                              int maxDepth, const char* fallback) {
    if (tid == 0 || tid >= ul.types.size() || depth > maxDepth) return fallback;
    const auto& td = ul.types[tid];
    if (!td.name.empty()) return short_pkg_display_name(strip_local_tags(td.name));
    if (const char* prim = primitive_type_name(td.kind)) return prim;
    auto rec = [&](uint32_t sub) -> std::string {
        return type_display_name(ul, sub, depth + 1, maxDepth, fallback);
    };
    switch (td.kind) {
        case TypePointer: return "*" + rec(td.elem);
        case TypeSlice:   return "[]" + rec(td.elem);
        case TypeArray:   return "[" + std::to_string(td.length) + "]" + rec(td.elem);
        case TypeMap:     return "map[" + rec(td.key) + "]" + rec(td.elem);
        case TypeChan: {
            int64_t dir = (td.length >= 1 && td.length <= 3) ? td.length : 3;
            const char* pfx = (dir == 1) ? "<-chan " : (dir == 2) ? "chan<- " : "chan ";
            return std::string(pfx) + rec(td.elem);
        }
        case TypeInterface: {
            if (td.fields.empty()) return "interface {}";
            std::string s = "interface { ";
            for (size_t i = 0; i < td.fields.size(); i++) {
                if (i > 0) s += "; ";
                s += bare_field_name(td.fields[i].name);
                if (td.fields[i].type > 0 && td.fields[i].type < ul.types.size()) {
                    std::string sig = rec(td.fields[i].type);
                    if (sig.rfind("func", 0) == 0) sig = sig.substr(4);
                    s += sig;
                }
            }
            return s + " }";
        }
        case TypeStruct: {
            if (td.fields.empty()) return "struct {}";
            std::string s = "struct { ";
            for (size_t i = 0; i < td.fields.size(); i++) {
                if (i > 0) s += "; ";
                std::string bare = bare_field_name(td.fields[i].name);
                if (!td.fields[i].embedded && !bare.empty()) {
                    s += bare + " ";
                }
                s += rec(td.fields[i].type);
                if (!td.fields[i].tag.empty()) {
                    s += " `" + td.fields[i].tag + "`";
                }
            }
            return s + " }";
        }
        case TypeSignature: {
            size_t lastParam = td.fields.size();
            for (size_t i = 0; i < td.fields.size(); i++) {
                if (td.fields[i].offset == 0) lastParam = i;
            }
            std::string ps, rs;
            size_t rc = 0;
            for (size_t i = 0; i < td.fields.size(); i++) {
                const auto& fd = td.fields[i];
                std::string ft;
                if (td.length != 0 && i == lastParam) {
                    if (fd.type > 0 && fd.type < ul.types.size() && ul.types[fd.type].kind == TypeSlice) {
                        ft = "..." + rec(ul.types[fd.type].elem);
                    } else {
                        ft = rec(fd.type);
                        if (ft.rfind("[]", 0) == 0) ft = "..." + ft.substr(2);
                    }
                } else {
                    ft = rec(fd.type);
                }
                if (fd.offset == 0) {
                    if (!ps.empty()) ps += ", ";
                    ps += ft;
                } else {
                    if (!rs.empty()) rs += ", ";
                    rs += ft;
                    rc++;
                }
            }
            std::string s = "func(" + ps + ")";
            if (rc == 1) s += " " + rs;
            else if (rc > 1) s += " (" + rs + ")";
            return s;
        }
        default: return fallback;
    }
}

void emit_trap_if(FuncEmitCtx& fctx, llvm::Value* cond, const char* trapSym,
                  llvm::ArrayRef<llvm::Value*> args, const char* bbPrefix) {
    auto& ctx = fctx.sess->ctx;
    auto* trapBB = llvm::BasicBlock::Create(ctx, std::string(bbPrefix) + ".oob", fctx.llfn);
    auto* okBB = llvm::BasicBlock::Create(ctx, std::string(bbPrefix) + ".ok", fctx.llfn);
    llvm::MDBuilder mdb(ctx);
    fctx.builder.CreateCondBr(cond, trapBB, okBB, mdb.createBranchWeights(1, 2000));
    fctx.builder.SetInsertPoint(trapBB);
    fctx.builder.CreateCall(fctx.ul.getOrDeclareRuntime(trapSym), args);
    fctx.builder.CreateUnreachable();
    fctx.builder.SetInsertPoint(okBB);
    fctx.exitBBs[fctx.bi] = okBB;
}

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
    if (go_type_uses_sret(*this, retTy)) {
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

namespace {

enum RuntimeFnFlags : uint16_t {
    RF_None         = 0,
    RF_Cold         = 1u << 0,
    RF_NoReturn     = 1u << 1,
    RF_NoMerge      = 1u << 2,
    RF_NoUnwind     = 1u << 3,
    RF_WillReturn   = 1u << 4,
    RF_ReturnsTwice = 1u << 5,
    RF_MemNone      = 1u << 6,
    RF_InaccMem     = 1u << 7,
    RF_RetNonNull   = 1u << 8,
    RF_RetNoAlias   = 1u << 9,
    RF_PreserveAll  = 1u << 10,
    RF_PreserveMost = 1u << 11,
    RF_Panic        = RF_Cold | RF_NoReturn | RF_NoMerge,
    RF_Alloc        = RF_RetNonNull | RF_RetNoAlias,
};

// Compact runtime function descriptor: sig = "<ret><params>[*]" where:
//   v=void, b=i1, c=i8, i=i32, q=i64, d=f64, p=ptr, s=string, R={ptr,i1}, P={ptr,ptr}, *=vararg.
struct RuntimeFnSpec {
    const char* name;
    const char* sig;
    uint16_t flags;
    uint8_t noCapMask;
};

constexpr RuntimeFnSpec kRuntimeFns[] = {
    // Lifecycle, scheduler & preemption
    {"__llgo2_rt_init",                    "v",        RF_None,                                        0},
    {"__llgo2_rt_init_args",               "vip",      RF_None,                                        0},
    {"__llgo2_rt_exit_main",               "v",        RF_None,                                        0},
    {"__llgo2_exit_fast",                  "vi",       RF_None,                                        0},
    {"__llgo2_enter_c",                    "v",        RF_None,                                        0},
    {"__llgo2_exit_c",                     "v",        RF_None,                                        0},
    {"__llgo2_exitsyscall_slow",           "vp",       RF_Cold | RF_NoUnwind,                          0},
    // NOTE: __llgo2_yield writes __llgo2_tls.susp_frame, which $coro bodies read
    // directly via their visible %tls argument (inlined __llgo2_coro_get_susp).
    // Never mark __llgo2_yield RF_InaccMem or LLVM GVN will fold the post-yield
    // susp_frame load to NULL and delete the suspension save branch!
    {"__llgo2_yield",                      "v",        RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_gc_safepoint",               "v",        RF_Cold | RF_NoUnwind | RF_InaccMem | RF_PreserveMost, 0},
    {"__llgo2_gc_collect",                 "v",        RF_None,                                        0},
    {"__llgo2_tls_ptr",                    "p",        RF_NoUnwind | RF_WillReturn | RF_MemNone | RF_RetNonNull | RF_PreserveAll, 0},
    {"__llgo2_proc_pin",                   "q",        RF_NoUnwind | RF_WillReturn,                    0},
    {"__llgo2_proc_unpin",                 "v",        RF_NoUnwind | RF_WillReturn,                    0},
    {"__llgo2_run_init_susp",              "v",        RF_None,                                        0},
    {"__llgo2_sched_run",                  "v",        RF_None,                                        0},
    {"__llgo2_sched_begin_main",           "v",        RF_None,                                        0},
    // Coroutines, sleep & netpoll
    {"__llgo2_coro_get_susp",              "p",        RF_NoUnwind,                                    0},
    {"__llgo2_coro_set_susp",              "vp",       RF_NoUnwind,                                    0},
    {"__llgo2_coro_alloc_frame",           "pqqqp",    RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_coro_init_hdr",              "vpp",      RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_coro_save_frame",            "vppqq",    RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_coro_copy_payload",          "vppq",     RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_coro_scrub",                 "vpq",      RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_coro_set_susp_wb",           "vpq",      RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_coro_resume_child",          "ipp",      RF_Cold,                                        0},
    {"__llgo2_coro_requeue_self",          "v",        RF_None,                                        0},
    {"__llgo2_coro_select_park",           "v",        RF_Cold,                                        0},
    {"__llgo2_coro_select_park_blocking",  "v",        RF_Cold,                                        0},
    {"__llgo2_coro_select_resume",         "ipppqq",   RF_Cold,                                        0},
    {"__llgo2_coro_spawn",                 "vpp",      RF_None,                                        0},
    {"__llgo2_coro_run_sync",              "vpp",      RF_None,                                        0},
    {"__llgo2_coro_nosuspend_enter",       "v",        RF_NoUnwind,                                    0},
    {"__llgo2_coro_nosuspend_exit",        "v",        RF_NoUnwind,                                    0},
    {"__llgo2_dstack_push_slow",           "ppqq",     RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_dstack_pop_slow",            "vpp",      RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_dstack_unwind_to",           "vp",       RF_Cold | RF_NoUnwind,                          0},
    {"__llgo2_g_spawn",                    "vpp",      RF_None,                                        0},
    {"__llgo2_sleep_park_begin",           "p",        RF_NoUnwind,                                    0},
    {"__llgo2_sleep_park_commit",          "vp",       RF_NoUnwind,                                    0},
    {"__llgo2_sleep_wake_coro",            "vp",       RF_NoUnwind,                                    0},
    {"__llgo2_netpoll_wake_deadline",      "vpi",      RF_NoUnwind,                                    0},
    // Allocation, GC write barriers & root registration
    {"__llgo2_alloc",                      "pq",       RF_NoUnwind | RF_Alloc,                         0},
    {"__llgo2_alloc_gc",                   "pqqq",     RF_NoUnwind | RF_Alloc,                         0},
    {"__llgo2_alloc_gc_ext",               "pqqp",     RF_NoUnwind | RF_Alloc,                         0},
    {"__llgo2_alloc_gc_typed",             "ppq",      RF_NoUnwind | RF_Alloc,                         0},
    {"__llgo2_gc_wb_ptr",                  "vpp",      RF_Cold | RF_NoUnwind | RF_PreserveMost,        0x1},
    {"__llgo2_gc_wb_ptr_tls",              "vppp",     RF_Cold | RF_NoUnwind | RF_PreserveMost,        0x2},
    {"__llgo2_gc_wb_range",                "vpq",      RF_Cold | RF_NoUnwind | RF_PreserveMost,        0x1},
    {"__llgo2_gc_register_global",         "vpqq",     RF_None,                                        0},
    {"__llgo2_gc_register_globals_ptr_batch",     "vpq", RF_None,                                      0},
    {"__llgo2_gc_register_globals_batch",         "vpq", RF_None,                                      0},
    {"__llgo2_gc_register_globals_ptr_batch_rel", "vpq", RF_None,                                      0},
    {"__llgo2_gc_register_globals_batch_rel",     "vpq", RF_None,                                      0},
    // RTTI & interface runtime
    {"__llgo2_rtype_set_methods",          "vppq",     RF_None,                                        0},
    {"__llgo2_rtype_set_methods_batch",    "vppq",     RF_None,                                        0},
    {"__llgo2_rtype_set_methods_batch_rel","vppq",     RF_None,                                        0},
    {"__llgo2_rtype_set_ptr",              "vpp",      RF_None,                                        0},
    {"__llgo2_rtype_set_type_off",         "vpp",      RF_None,                                        0},
    {"__llgo2_rtype_set_ptr_batch",        "vpq",      RF_None,                                        0},
    {"__llgo2_rtype_set_type_off_batch",   "vpq",      RF_None,                                        0},
    {"__llgo2_typelinks_add_batch",        "vpq",      RF_None,                                        0},
    {"__llgo2_rtype_set_ptr_batch_rel",    "vpq",      RF_None,                                        0},
    {"__llgo2_rtype_set_type_off_batch_rel","vpq",     RF_None,                                        0},
    {"__llgo2_typelinks_add_batch_rel",    "vpq",      RF_None,                                        0},
    {"__llgo2_rtype_eq",                   "bpp",      RF_None,                                        0x3},
    {"__llgo2_type_equal",                 "bppp",     RF_None,                                        0x7},
    {"__llgo2_iface_eq",                   "bppppqq",  RF_None,                                        0xF},
    {"__llgo2_iface_assert",               "bppppqp",  RF_None,                                        0},
    {"__llgo2_iface_assert_cached",        "bppppqpp", RF_None,                                        0},
    // Channels & select
    {"__llgo2_chan_make",                  "pqqq",     RF_None,                                        0},
    {"__llgo2_chan_send_blocking",         "vpp",      RF_None,                                        0},
    {"__llgo2_chan_recv_blocking",         "vppp",     RF_None,                                        0},
    {"__llgo2_chan_try_send",              "bpp",      RF_None,                                        0},
    {"__llgo2_chan_try_send_nb",           "bpp",      RF_None,                                        0},
    {"__llgo2_chan_try_recv",              "bppp",     RF_None,                                        0},
    {"__llgo2_chan_try_recv_nb",           "bppp",     RF_None,                                        0},
    {"__llgo2_selectgo",                   "qpqb",     RF_None,                                        0},
    {"__llgo2_chan_close",                 "vp",       RF_None,                                        0},
    {"__llgo2_chan_len",                   "qp",       RF_None,                                        0},
    {"__llgo2_chan_cap",                   "qp",       RF_None,                                        0},
    // Strings, slices, memory & math
    {"__llgo2_memclr",                     "vpq",      RF_None,                                        0x1},
    {"__llgo2_memequal",                   "cppq",     RF_None,                                        0x3},
    {"__llgo2_memmove",                    "vppq",     RF_None,                                        0x3},
    {"__llgo2_str_concat",                 "vppqpq",   RF_None,                                        0x1},
    {"__llgo2_str_eq",                     "bpqpq",    RF_None,                                        0x5},
    {"__llgo2_str_cmp",                    "qpqpq",    RF_None,                                        0x5},
    {"__llgo2_utf8_next",                  "qpqqp",    RF_None,                                        0x9},
    {"__llgo2_bytes_to_str",               "vppq",     RF_None,                                        0x3},
    {"__llgo2_str_to_bytes",               "vppq",     RF_None,                                        0x3},
    {"__llgo2_runes_to_str",               "vppq",     RF_None,                                        0x3},
    {"__llgo2_str_to_runes",               "vppq",     RF_None,                                        0x3},
    {"__llgo2_rune_to_str",                "vpq",      RF_None,                                        0x1},
    {"__llgo2_slice_make",                 "vpqqq",    RF_None,                                        0},
    {"__llgo2_slice_make_data",            "pqqq",     RF_Alloc,                                       0},
    {"__llgo2_slice_make_data_typed",      "ppqqq",    RF_Alloc,                                       0},
    {"__llgo2_slice_grow",                 "vpqq",     RF_Cold,                                        0},
    {"__llgo2_slice_grow_typed",           "vppqq",    RF_Cold,                                        0},
    {"__llgo2_slice_append_slice",         "vppqq",    RF_None,                                        0},
    {"__llgo2_slice_append_slice_typed",   "vpppqq",   RF_None,                                        0},
    {"__llgo2_copy",                       "qpqpqq",   RF_None,                                        0x5},
    {"__llgo2_slice_clear",                "vpqq",     RF_None,                                        0x1},
    {"__llgo2_complex128_div",             "vddddpp",  RF_None,                                        0},
    {"__llgo2_unsafe_slice_check",         "vpqqq",    RF_None,                                        0},
    {"__llgo2_unsafe_string_check",        "vpqq",     RF_None,                                        0},
    // Println builtins
    {"__llgo2_println_space",              "v",        RF_None,                                        0},
    {"__llgo2_println_nl",                 "v",        RF_None,                                        0},
    {"__llgo2_println_int",                "vq",       RF_None,                                        0},
    {"__llgo2_println_uint",               "vq",       RF_None,                                        0},
    {"__llgo2_println_bool",               "vb",       RF_None,                                        0},
    {"__llgo2_println_float",              "vd",       RF_None,                                        0},
    {"__llgo2_println_complex",            "vdd",      RF_None,                                        0},
    {"__llgo2_println_str",                "vpq",      RF_None,                                        0},
    {"__llgo2_println_ptr",                "vp",       RF_None,                                        0},
    {"__llgo2_println_slice",              "vpqq",     RF_None,                                        0},
    {"__llgo2_println_iface",              "vpp",      RF_None,                                        0},
    // Go runtime swiss-map entrypoints
    {"runtime.makemap_small",              "p",        RF_None,                                        0},
    {"runtime.makemap64",                  "ppqp",     RF_None,                                        0},
    {"runtime.makemap_stack",              "ppqpp",    RF_None,                                        0},
    {"runtime.mapaccess1",                 "pppp",     RF_None,                                        0},
    {"runtime.mapassign",                  "pppp",     RF_None,                                        0},
    {"runtime.mapaccess2",                 "Rppp",     RF_None,                                        0},
    {"runtime.mapaccess1_fast32",          "pppi",     RF_None,                                        0},
    {"runtime.mapassign_fast32",           "pppi",     RF_None,                                        0},
    {"runtime.mapaccess2_fast32",          "Rppi",     RF_None,                                        0},
    {"runtime.mapassign_fast32ptr",        "pppp",     RF_None,                                        0},
    {"runtime.mapassign_fast64ptr",        "pppp",     RF_None,                                        0},
    {"runtime.mapaccess1_fast64",          "pppq",     RF_None,                                        0},
    {"runtime.mapassign_fast64",           "pppq",     RF_None,                                        0},
    {"runtime.mapaccess2_fast64",          "Rppq",     RF_None,                                        0},
    {"runtime.mapaccess1_faststr",         "ppps",     RF_None,                                        0},
    {"runtime.mapassign_faststr",          "ppps",     RF_None,                                        0},
    {"runtime.mapaccess2_faststr",         "Rpps",     RF_None,                                        0},
    {"runtime.mapdelete",                  "vppp",     RF_None,                                        0},
    {"runtime.mapdelete_fast32",           "vppi",     RF_None,                                        0},
    {"runtime.mapdelete_fast64",           "vppq",     RF_None,                                        0},
    {"runtime.mapdelete_faststr",          "vpps",     RF_None,                                        0},
    {"runtime.mapclear",                   "vpp",      RF_None,                                        0},
    {"runtime.llgo2MapIterInit",           "ppp",      RF_None,                                        0},
    {"runtime.llgo2MapIterInitInPlace",    "pppp",     RF_None,                                        0},
    {"runtime.llgo2MapIterNext",           "Pp",       RF_None,                                        0},
    // Panic, defer, recover & EH
    {"__llgo2_panic_throw",                "vpp",      RF_Panic,                                       0},
    {"__llgo2_panic_nil",                  "v",        RF_Panic,                                       0},
    {"__llgo2_panic_simd_imm",             "v",        RF_Panic,                                       0},
    {"__llgo2_panic_div0",                 "v",        RF_Panic,                                       0},
    {"__llgo2_panic_wrap",                 "v",        RF_Panic,                                       0},
    {"__llgo2_panic_shift",                "v",        RF_Panic,                                       0},
    {"__llgo2_panic_bounds",               "vqq",      RF_Panic,                                       0},
    {"__llgo2_panic_bounds_u",             "vqq",      RF_Panic,                                       0},
    {"__llgo2_panic_makeslice",            "vqq",      RF_Panic,                                       0},
    {"__llgo2_panic_slice_to_array",       "vqq",      RF_Panic,                                       0},
    {"__llgo2_panic_slice_bounds",         "vqqqqq",   RF_Panic,                                       0},
    {"__llgo2_panic_type_assert",          "vpppppqp", RF_Panic,                                       0},
    {"__llgo2_panic_push",                 "pp",       RF_None,                                        0},
    {"__llgo2_panic_push_resume",          "pp",       RF_None,                                        0},
    {"__llgo2_coro_panic_enter",           "ppp",      RF_None,                                        0},
    {"__llgo2_coro_panic_suspend",         "vpp",      RF_None,                                        0},
    {"__llgo2_panic_pop",                  "vp",       RF_None,                                        0},
    {"__llgo2_panic_finish",               "vp",       RF_None,                                        0},
    {"__llgo2_defer_drain",                "vp",       RF_None,                                        0},
    {"__llgo2_recover",                    "vpp",      RF_None,                                        0},
    {"__llgo2_recover_deferred",           "vpp",      RF_None,                                        0},
    {"__llgo2_recover_inline",             "vpp",      RF_None,                                        0},
    {"__llgo2_sjlj_set_inline_defer",      "vpq",      RF_None,                                        0},
    {"__llgo2_defer_push",                 "vpp",      RF_None,                                        0},
    {"__llgo2_defer_pop",                  "pp",       RF_None,                                        0},
    {"__llgo2_eh_personality",             "i*",       RF_None,                                        0},
    {"__llgo2_eh_enter_lpad",              "vpppi",    RF_None,                                        0},
    {"__llgo2_eh_defer_push",              "vpp",      RF_None,                                        0},
    {"__llgo2_eh_coro_defer_push",         "vpp",      RF_None,                                        0},
    {"__llgo2_eh_foreign_defer_push",      "vpp",      RF_None,                                        0},
    {"__llgo2_eh_end_catch",               "vp",       RF_None,                                        0},
    {"__llgo2_eh_coro_handle_exit",        "vp",       RF_None,                                        0},
    {"__llgo2_eh_defer_pop",               "pp",       RF_None,                                        0},
    {"__llgo2_eh_coro_defer_pop",          "pp",       RF_None,                                        0},
    {"__llgo2_eh_dyn_defer_save",          "pp",       RF_NoUnwind,                                    0},
    {"__llgo2_eh_dyn_defer_restore",       "vpp",      RF_NoUnwind,                                    0},
    {"setjmp",                             "ip",       RF_ReturnsTwice,                                0},
    {"_setjmp",                            "ip",       RF_ReturnsTwice,                                0},
    {"__llgo2_setjmp",                     "ip",       RF_ReturnsTwice,                                0},
};

const RuntimeFnSpec* lookupRuntimeFnSpec(const std::string& sym) {
    static const std::unordered_map<std::string, const RuntimeFnSpec*> kTable = []() {
        std::unordered_map<std::string, const RuntimeFnSpec*> m;
        m.reserve(sizeof(kRuntimeFns) / sizeof(kRuntimeFns[0]) * 2);
        for (const auto& s : kRuntimeFns) {
            m.emplace(s.name, &s);
        }
        return m;
    }();
    auto it = kTable.find(sym);
    return (it != kTable.end()) ? it->second : nullptr;
}

} // namespace

llvm::Function* UnitLowering::getOrDeclareRuntime(const std::string& sym) {
    if (auto it = funcs_by_sym.find(sym); it != funcs_by_sym.end()) {
        return it->second;
    }
    const RuntimeFnSpec* spec = lookupRuntimeFnSpec(sym);
    if (!spec) return nullptr;

    auto* ptrTy = llvm::PointerType::getUnqual(ctx);
    auto decodeType = [&](char code) -> llvm::Type* {
        switch (code) {
            case 'v': return llvm::Type::getVoidTy(ctx);
            case 'b': return llvm::Type::getInt1Ty(ctx);
            case 'c': return llvm::Type::getInt8Ty(ctx);
            case 'i': return llvm::Type::getInt32Ty(ctx);
            case 'q': return llvm::Type::getInt64Ty(ctx);
            case 'd': return llvm::Type::getDoubleTy(ctx);
            case 'p': return ptrTy;
            case 's': return stringStructTy();
            case 'R': return llvm::StructType::get(ctx, {ptrTy, llvm::Type::getInt1Ty(ctx)});
            case 'P': return llvm::StructType::get(ctx, {ptrTy, ptrTy});
            default:  return llvm::Type::getVoidTy(ctx);
        }
    };

    llvm::Type* retTy = decodeType(spec->sig[0]);
    llvm::SmallVector<llvm::Type*, 8> paramTys;
    bool isVarArg = false;
    for (const char* p = spec->sig + 1; *p; ++p) {
        if (*p == '*') {
            isVarArg = true;
            break;
        }
        paramTys.push_back(decodeType(*p));
    }
    auto* ft = llvm::FunctionType::get(retTy, paramTys, isVarArg);
    auto* fn = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, sym, &mod);

    const uint16_t fl = spec->flags;
    if (fl & RF_ReturnsTwice) fn->addFnAttr(llvm::Attribute::ReturnsTwice);
    if (fl & RF_Cold)         fn->addFnAttr(llvm::Attribute::Cold);
    if (fl & RF_NoReturn)     fn->addFnAttr(llvm::Attribute::NoReturn);
    if (fl & RF_NoMerge)      fn->addFnAttr(llvm::Attribute::NoMerge);
    if (fl & RF_NoUnwind)     fn->addFnAttr(llvm::Attribute::NoUnwind);
    if (fl & RF_WillReturn)   fn->addFnAttr(llvm::Attribute::WillReturn);
    if (fl & RF_MemNone)      fn->setMemoryEffects(llvm::MemoryEffects::none());
    if (fl & RF_InaccMem)     fn->setOnlyAccessesInaccessibleMemory();
    if (fl & RF_RetNoAlias)   fn->addRetAttr(llvm::Attribute::NoAlias);
    if (fl & RF_RetNonNull)   fn->addRetAttr(llvm::Attribute::NonNull);
    if (usePreserveMostCC()) {
        if (fl & RF_PreserveAll)       fn->setCallingConv(llvm::CallingConv::PreserveAll);
        else if (fl & RF_PreserveMost) fn->setCallingConv(llvm::CallingConv::PreserveMost);
    }
    if (spec->noCapMask != 0) {
        auto noCapAttr = llvm::Attribute::getWithCaptureInfo(ctx, llvm::CaptureInfo::none());
        for (unsigned idx = 0; idx < 8 && idx < fn->arg_size(); ++idx) {
            if ((spec->noCapMask & (1u << idx)) && fn->getArg(idx)->getType()->isPointerTy()) {
                fn->addParamAttr(idx, noCapAttr);
            }
        }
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

static llvm::Value* loadWBEnabled(FuncEmitCtx& fctx) {
    auto* i32Ty = llvm::Type::getInt32Ty(fctx.sess->ctx);
    auto* ld = fctx.builder.CreateLoad(i32Ty, fctx.ul.getOrDeclareWBEnabled());
    ld->setAlignment(llvm::Align(4));
    ld->setAtomic(llvm::AtomicOrdering::Monotonic);
    return fctx.builder.CreateICmpNE(ld, llvm::ConstantInt::get(i32Ty, 0));
}

static void callWBRuntime(FuncEmitCtx& fctx, const char* sym, llvm::ArrayRef<llvm::Value*> args) {
    auto* fn = fctx.ul.getOrDeclareRuntime(sym);
    auto* call = fctx.builder.CreateCall(fn, args);
    call->setCallingConv(fn->getCallingConv());
}

template <typename SlowFn>
static void emitWBBefore(FuncEmitCtx& fctx, const char* prefix, SlowFn&& emitSlow) {
    auto& ctx = fctx.sess->ctx;
    llvm::MDBuilder mdb(ctx);
    llvm::Value* active = loadWBEnabled(fctx);
    auto* slowBB = llvm::BasicBlock::Create(ctx, std::string(prefix) + ".slow", fctx.llfn);
    auto* contBB = llvm::BasicBlock::Create(ctx, std::string(prefix) + ".cont", fctx.llfn);
    fctx.builder.CreateCondBr(active, slowBB, contBB, mdb.createBranchWeights(1, 2000));
    fctx.builder.SetInsertPoint(slowBB);
    emitSlow();
    fctx.builder.CreateBr(contBB);
    fctx.builder.SetInsertPoint(contBB);
    fctx.exitBBs[fctx.bi] = contBB;
}

template <typename SlowFn, typename FastFn>
static void emitWBWrap(FuncEmitCtx& fctx, const char* prefix, SlowFn&& emitSlow, FastFn&& emitFast) {
    auto& ctx = fctx.sess->ctx;
    llvm::MDBuilder mdb(ctx);
    llvm::Value* active = loadWBEnabled(fctx);
    auto* slowBB = llvm::BasicBlock::Create(ctx, std::string(prefix) + ".slow", fctx.llfn);
    auto* fastBB = llvm::BasicBlock::Create(ctx, std::string(prefix) + ".fast", fctx.llfn);
    auto* doneBB = llvm::BasicBlock::Create(ctx, std::string(prefix) + ".done", fctx.llfn);
    fctx.builder.CreateCondBr(active, slowBB, fastBB, mdb.createBranchWeights(1, 2000));
    fctx.builder.SetInsertPoint(slowBB);
    emitSlow();
    fctx.builder.CreateBr(doneBB);
    fctx.builder.SetInsertPoint(fastBB);
    emitFast();
    fctx.builder.CreateBr(doneBB);
    fctx.builder.SetInsertPoint(doneBB);
    fctx.exitBBs[fctx.bi] = doneBB;
}

static void emitWBPtrCall(FuncEmitCtx& fctx, llvm::Value* slotPtr, llvm::Value* nv) {
    if (llvm::Value* tlsP = fctx.tryGetExistingTlsPtr()) {
        callWBRuntime(fctx, "__llgo2_gc_wb_ptr_tls", {tlsP, slotPtr, nv});
    } else {
        callWBRuntime(fctx, "__llgo2_gc_wb_ptr", {slotPtr, nv});
    }
}

static bool isStackOrDStackBase(const FuncEmitCtx& fctx, llvm::Value* ptr) {
    if (!ptr) return false;
    llvm::Value* base = ptr->stripInBoundsOffsets();
    if (llvm::isa<llvm::AllocaInst>(base)) return true;
    if (fctx.dstack_frame_val && base == fctx.dstack_frame_val) return true;
    return false;
}

void emit_wb_ptr_before(FuncEmitCtx& fctx, llvm::Value* slotPtr, llvm::Value* newVal) {
    if (!fctx.ul.isNativeGoGC() || !slotPtr) return;
    if (isStackOrDStackBase(fctx, slotPtr)) return;
    emitWBBefore(fctx, "wb", [&]() {
        llvm::Value* nv = newVal ? fctx.ul.coerceValue(fctx.builder, newVal, fctx.ptrTy, true)
                                 : llvm::ConstantPointerNull::get(fctx.ptrTy);
        emitWBPtrCall(fctx, slotPtr, nv);
    });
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
    auto emitRawStore = [&]() {
        auto* st = fctx.builder.CreateStore(val, dstPtr);
        if (isVolatile) st->setVolatile(true);
    };
    if (!dstPtr || !val) return;
    if (!fctx.ul.isNativeGoGC() || isStackOrDStackBase(fctx, dstPtr)) {
        emitRawStore();
        return;
    }
    if (val->getType()->isPointerTy()) {
        emit_wb_ptr_before(fctx, dstPtr, val);
        emitRawStore();
        return;
    }
    const auto& dl = fctx.mod.getDataLayout();
    uint64_t sz = val->getType()->isSized() ? dl.getTypeAllocSize(val->getType()) : 0;
    if (sz < fctx.ul.ptr_size) {
        emitRawStore();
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
            emitRawStore();
            return;
        }
        auto& ctx = fctx.sess->ctx;
        auto* i8Ty = llvm::Type::getInt8Ty(ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(ctx);
        emitWBBefore(fctx, "wb.fields", [&]() {
            for (const auto& pf : ptrFields) {
                llvm::Value* fieldPtr = (pf.offset == 0)
                    ? dstPtr
                    : fctx.builder.CreateInBoundsGEP(i8Ty, dstPtr, llvm::ConstantInt::get(i64Ty, pf.offset));
                llvm::Value* nv = fctx.builder.CreateExtractValue(val, pf.path);
                nv = fctx.ul.coerceValue(fctx.builder, nv, fctx.ptrTy, true);
                emitWBPtrCall(fctx, fieldPtr, nv);
            }
        });
        emitRawStore();
        return;
    }
    auto* szV = llvm::ConstantInt::get(llvm::Type::getInt64Ty(fctx.sess->ctx), sz);
    emitWBWrap(
        fctx, "wb.agg",
        [&]() {
            callWBRuntime(fctx, "__llgo2_gc_wb_range", {dstPtr, szV});
            emitRawStore();
            if (!llvm::isa<llvm::ConstantAggregateZero>(val)) {
                callWBRuntime(fctx, "__llgo2_gc_wb_range", {dstPtr, szV});
            }
        },
        emitRawStore);
}

void emit_wb_memmove(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* srcPtr, llvm::Value* byteLen) {
    if (!dstPtr || !srcPtr || !byteLen) return;
    auto emitRawMM = [&]() {
        fctx.builder.CreateMemMove(dstPtr, llvm::MaybeAlign(1), srcPtr, llvm::MaybeAlign(1), byteLen);
    };
    if (!fctx.ul.isNativeGoGC()) {
        emitRawMM();
        return;
    }
    emitWBWrap(
        fctx, "wb.mm",
        [&]() {
            callWBRuntime(fctx, "__llgo2_gc_wb_range", {dstPtr, byteLen});
            emitRawMM();
            callWBRuntime(fctx, "__llgo2_gc_wb_range", {dstPtr, byteLen});
        },
        emitRawMM);
}

void emit_wb_memset_zero(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* byteLen) {
    if (!dstPtr || !byteLen) return;
    auto* z8 = llvm::ConstantInt::get(llvm::Type::getInt8Ty(fctx.sess->ctx), 0);
    if (fctx.ul.isNativeGoGC()) {
        emitWBBefore(fctx, "wb.zs", [&]() {
            callWBRuntime(fctx, "__llgo2_gc_wb_range", {dstPtr, byteLen});
        });
    }
    fctx.builder.CreateMemSet(dstPtr, z8, byteLen, llvm::MaybeAlign(1));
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
