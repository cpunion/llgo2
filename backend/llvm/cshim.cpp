#include "llgo2_llvm.h"

#include <cstring>
#include <cstdlib>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "llvm/ADT/SmallVector.h"
#include "llvm/AsmParser/Parser.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DIBuilder.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Target/TargetMachine.h"
#include "llvm/Target/TargetOptions.h"
#include "llvm/TargetParser/Triple.h"

namespace {

enum HirTypeKind : uint8_t {
    TypeInvalid = 0,
    TypeVoid = 1,
    TypeBool = 2,
    TypeInt = 3,
    TypeInt8 = 4,
    TypeInt16 = 5,
    TypeInt32 = 6,
    TypeInt64 = 7,
    TypeUint = 8,
    TypeUint8 = 9,
    TypeUint16 = 10,
    TypeUint32 = 11,
    TypeUint64 = 12,
    TypeUintptr = 13,
    TypeFloat32 = 14,
    TypeFloat64 = 15,
    TypeString = 16,
    TypeUnsafePtr = 17,
    TypePointer = 18,
    TypeSlice = 19,
    TypeArray = 20,
    TypeStruct = 21,
    TypeInterface = 22,
    TypeSignature = 23,
    TypeMap = 24,
    TypeChan = 25,
    TypeTuple = 26,
    TypeComplex64 = 27,
    TypeComplex128 = 28,
};

// Must match mir.Op in mir/mir.go exactly.
enum MirOp : uint16_t {
    OpInvalid = 0,
    OpInitMem = 1,
    OpParam = 2,
    OpPhi = 3,
    OpConstInt = 4,
    OpConstFloat = 5,
    OpConstBool = 6,
    OpConstString = 7,
    OpConstNil = 8,
    OpAdd = 9,
    OpSub = 10,
    OpMul = 11,
    OpDiv = 12,
    OpRem = 13,
    OpCmpEq = 14,
    OpCmpNeq = 15,
    OpCmpLt = 16,
    OpCmpLeq = 17,
    OpCmpGt = 18,
    OpCmpGeq = 19,
    OpBitAnd = 20,
    OpBitOr = 21,
    OpBitXor = 22,
    OpShl = 23,
    OpShr = 24,
    OpNeg = 25,
    OpNot = 26,
    OpConvert = 27,
    OpAlloc = 28,
    OpHeapAlloc = 29,
    OpGlobalAddr = 30,
    OpFieldAddr = 31,
    OpFieldExtract = 32,
    OpLoad = 33,
    OpStore = 34,
    OpWriteBarrier = 35,
    OpSliceIndex = 36,
    OpStringLen = 37,
    OpStringConcat = 38,
    OpStringEq = 39,
    OpNilCheck = 40,
    OpMakeInterface = 41,
    OpIfaceInvoke = 42,
    OpDeferPush = 43,
    OpDeferRun = 44,
    OpGoSpawn = 45,
    OpCall = 46,
    OpForeignCall = 47,
    OpIntrinsic = 48,
    OpPreemptCheck = 49,
    OpCoroSuspend = 50,
    OpPackTuple = 51,
    OpExtractTuple = 52,
    OpSliceCap = 53,
    OpSliceMake = 54,
    OpSliceAppend = 55,
    OpSliceSub = 56,
    OpSliceElemAddr = 57,
    OpMakeClosure = 58,
    OpCallClosure = 59,
    OpMapMake = 60,
    OpMapGet = 61,
    OpMapSet = 62,
    OpMapDelete = 63,
    OpMapLen = 64,
    OpChanMake = 65,
    OpChanSend = 66,
    OpChanRecv = 67,
    OpChanClose = 68,
    OpChanTrySend = 69,
    OpChanTryRecv = 70,
    OpTypeAssert = 71,
    OpCopy = 72,
    OpClear = 73,
    OpSliceAppendSlice = 74,
    OpUnsafeAdd = 75,
    OpUnsafeSlice = 76,
    OpUnsafeData = 77,
    OpUnsafeString = 78,
    OpPanic = 79,
    OpRecover = 80,
    OpMapIterInit = 81,
    OpMapIterNext = 82,
    OpConstComplex = 83,
    OpComplexMake = 84,
    OpComplexReal = 85,
    OpComplexImag = 86,
};

enum MirFlags : uint32_t {
    FlagNonNil      = 1u << 0,
    FlagInBounds    = 1u << 1,
    FlagCWrapSafe   = 1u << 5,
    FlagNonBlocking = 1u << 6,
    FlagVariadicC   = 1u << 7,
    FlagIsMem       = 1u << 9,
    FlagVolatile    = 1u << 10,
};

enum MirTerm : uint8_t {
    TermInvalid = 0,
    TermJump = 1,
    TermBranch = 2,
    TermReturn = 3,
    TermUnreachable = 4,
};

constexpr int64_t kBuiltinCStr = 3;
constexpr uint32_t kNoValue = ~uint32_t(0);

char* dup_string(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (p) {
        std::memcpy(p, s.data(), s.size());
        p[s.size()] = '\0';
    }
    return p;
}

void set_err(char** err_out, const std::string& msg) {
    if (err_out) *err_out = dup_string(msg);
}

struct WireReader {
    const uint8_t* data;
    size_t len;
    size_t pos = 0;
    bool ok = true;

    uint8_t u8() {
        if (!ok || pos + 1 > len) { ok = false; return 0; }
        return data[pos++];
    }
    uint16_t u16() {
        if (!ok || pos + 2 > len) { ok = false; return 0; }
        uint16_t v; std::memcpy(&v, data + pos, 2); pos += 2; return v;
    }
    uint32_t u32() {
        if (!ok || pos + 4 > len) { ok = false; return 0; }
        uint32_t v; std::memcpy(&v, data + pos, 4); pos += 4; return v;
    }
    int64_t i64() {
        if (!ok || pos + 8 > len) { ok = false; return 0; }
        int64_t v; std::memcpy(&v, data + pos, 8); pos += 8; return v;
    }
    std::string str() {
        uint32_t n = u32();
        if (!ok || pos + n > len) { ok = false; return {}; }
        std::string s(reinterpret_cast<const char*>(data + pos), n);
        pos += n;
        return s;
    }
};

struct WireField {
    uint32_t type = 0;
    int64_t offset = 0;
    std::string name;
    std::string tag;
    bool embedded = false;
};

struct WireType {
    uint8_t kind = 0;
    std::string name;
    int64_t size = 0;
    int64_t align = 1;
    uint32_t elem = 0;
    int64_t length = 0;
    int64_t ptr_data = 0;
    uint64_t bitmap = 0;
    std::vector<WireField> fields;
    std::vector<std::string> methods;
};

enum CabiCallConv : uint8_t {
    CallConvGo = 0,
    CallConvC = 1,
    CallConvAsync = 2,
    CallConvInternal = 3,
    CallConvIntrinsic = 4,
};

enum CabiPassKind : uint8_t {
    PassIgnore = 0,
    PassDirect = 1,
    PassCoerce = 2,
    PassIndirect = 3,
    PassByVal = 4,
};

enum CabiRetKind : uint8_t {
    RetVoid = 0,
    RetDirect = 1,
    RetCoerce = 2,
    RetSRet = 3,
};

struct WireParamABI {
    uint8_t kind = PassDirect;
    std::vector<uint8_t> regs;
};

struct WireCABISig {
    uint8_t call_conv = CallConvGo;
    bool has_cabi_wrap = false;
    uint8_t ret_kind = RetVoid;
    std::vector<uint8_t> ret_regs;
    uint32_t go_ret_tid = 0;
    std::vector<uint32_t> go_param_tids;
    std::vector<WireParamABI> params;
};

struct WireDecl {
    std::string sym;
    std::string go_name;
    uint8_t link_ns = 0;
    uint8_t call_conv = CallConvGo;
    bool variadic_c = false;
    bool is_external = false;
    bool has_abi = false;
    uint8_t ret_kind = RetVoid;
    std::vector<uint8_t> ret_regs;
    std::vector<WireParamABI> params_abi;
    std::vector<uint32_t> param_types;
    std::vector<uint32_t> result_types;
};

struct WireValue {
    uint32_t block = 0;
    uint16_t op = 0;
    uint32_t type = 0;
    int64_t aux_int = 0;
    std::string aux_sym;
    uint32_t arg_off = 0;
    uint16_t arg_len = 0;
    uint32_t flags = 0;
    uint32_t line = 0;
};

struct WireBlock {
    std::string label;
    std::vector<uint32_t> preds;
    std::vector<uint32_t> succs;
    std::vector<uint32_t> values;
    uint8_t term = 0;
    uint32_t cond = kNoValue;
    uint32_t ret_val = kNoValue;
    uint32_t term_mem = kNoValue;
};

struct WireFunc {
    std::string name;
    std::vector<WireValue> values;
    std::vector<uint32_t> args;
    std::vector<WireBlock> blocks;
};

struct UnitLowering {
    llvm::LLVMContext& ctx;
    llvm::Module& mod;
    uint32_t ptr_size = 8;
    uint32_t word_size = 8;
    std::vector<WireType> types;
    std::vector<llvm::Type*> llvm_types;
    std::unordered_map<std::string, llvm::Function*> funcs_by_sym;
    std::unordered_map<std::string, llvm::Function*> funcs_by_goname;
    std::unordered_map<std::string, WireCABISig> cabi_by_sym;
    std::unordered_map<std::string, llvm::GlobalVariable*> globals_by_sym;
    std::vector<llvm::Constant*> vtables;
    llvm::StructType* go_string_ty = nullptr;
    llvm::StructType* go_slice_ty = nullptr;
    llvm::StructType* go_iface_ty = nullptr;
    llvm::StructType* go_closure_ty = nullptr;
    llvm::StructType* go_rtype_ty = nullptr;
    llvm::StructType* go_rtype_meta_ty = nullptr;
    llvm::StructType* go_sfield_ty = nullptr;
    llvm::StructType* go_rmethod_ty = nullptr;
    llvm::StructType* go_complex64_ty = nullptr;
    llvm::StructType* go_complex128_ty = nullptr;

    llvm::StructType* complex64StructTy() {
        if (!go_complex64_ty) {
            auto* f32 = llvm::Type::getFloatTy(ctx);
            go_complex64_ty = llvm::StructType::create(ctx, {f32, f32}, "llgo2.complex64");
        }
        return go_complex64_ty;
    }

    llvm::StructType* complex128StructTy() {
        if (!go_complex128_ty) {
            auto* f64 = llvm::Type::getDoubleTy(ctx);
            go_complex128_ty = llvm::StructType::create(ctx, {f64, f64}, "llgo2.complex128");
        }
        return go_complex128_ty;
    }

    llvm::StructType* rmethodStructTy() {
        if (!go_rmethod_ty) {
            auto* i64Ty = llvm::Type::getInt64Ty(ctx);
            auto* ptrTy = llvm::PointerType::getUnqual(ctx);
            go_rmethod_ty = llvm::StructType::create(ctx, {ptrTy, i64Ty, ptrTy}, "llgo2.rmethod");
        }
        return go_rmethod_ty;
    }

    llvm::StructType* rtypeMetaStructTy() {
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

    llvm::StructType* abiStructFieldTy() {
        if (!go_sfield_ty) {
            auto* i64Ty = llvm::Type::getInt64Ty(ctx);
            auto* ptrTy = llvm::PointerType::getUnqual(ctx);
            // Exact Go 1.27 internal/abi.StructField (24 bytes): { Name {*byte}, Typ *abi.Type, Offset uintptr }.
            go_sfield_ty = llvm::StructType::create(ctx, {ptrTy, ptrTy, i64Ty}, "llgo2.abi.sfield");
        }
        return go_sfield_ty;
    }

    llvm::StructType* rtypeStructTy() {
        if (!go_rtype_ty) {
            auto* i64Ty = llvm::Type::getInt64Ty(ctx);
            auto* i32Ty = llvm::Type::getInt32Ty(ctx);
            auto* i8Ty = llvm::Type::getInt8Ty(ctx);
            auto* ptrTy = llvm::PointerType::getUnqual(ctx);
            // Exact Go 1.27 internal/abi.Type (56 bytes).
            go_rtype_ty = llvm::StructType::create(ctx, {
                i64Ty,             // 0: Size_ (off 0)
                i64Ty,             // 1: PtrBytes (off 8)
                i32Ty,             // 2: Hash (off 16)
                i8Ty,              // 3: TFlag (off 20)
                i8Ty,              // 4: Align_ (off 21)
                i8Ty,              // 5: FieldAlign_ (off 22)
                i8Ty,              // 6: Kind_ (off 23)
                closureStructTy(), // 7: Equal func(ptr, ptr) bool (off 24..39)
                ptrTy,             // 8: GCData (off 40)
                i32Ty,             // 9: Str NameOff (off 48)
                i32Ty,             // 10: PtrToThis TypeOff (off 52)
            }, "llgo2.abi.type");
        }
        return go_rtype_ty;
    }

    static uint8_t toGoABIKind(uint8_t hirKind) {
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
            case TypeUnsafePtr: return 26;
            default:            return 0;
        }
    }

    llvm::Type* wordIntTy() {
        return llvm::Type::getIntNTy(ctx, word_size * 8);
    }

    llvm::StructType* stringStructTy() {
        if (!go_string_ty) {
            go_string_ty = llvm::StructType::create(
                ctx, {llvm::PointerType::getUnqual(ctx), wordIntTy()}, "llgo2.string");
        }
        return go_string_ty;
    }

    llvm::StructType* sliceStructTy() {
        if (!go_slice_ty) {
            go_slice_ty = llvm::StructType::create(
                ctx, {llvm::PointerType::getUnqual(ctx), wordIntTy(), wordIntTy()}, "llgo2.slice");
        }
        return go_slice_ty;
    }

    llvm::StructType* ifaceStructTy() {
        if (!go_iface_ty) {
            auto* ptrTy = llvm::PointerType::getUnqual(ctx);
            go_iface_ty = llvm::StructType::create(ctx, {ptrTy, ptrTy}, "llgo2.iface");
        }
        return go_iface_ty;
    }

    llvm::StructType* closureStructTy() {
        if (!go_closure_ty) {
            auto* ptrTy = llvm::PointerType::getUnqual(ctx);
            go_closure_ty = llvm::StructType::create(ctx, {ptrTy, ptrTy}, "llgo2.closure");
        }
        return go_closure_ty;
    }

    llvm::FunctionType* signatureToLLVMFuncType(uint32_t sigTid, bool withLeadingPtr) {
        std::vector<llvm::Type*> params;
        std::vector<llvm::Type*> results;
        if (withLeadingPtr) {
            params.push_back(llvm::PointerType::getUnqual(ctx));
        }
        if (sigTid < types.size() && types[sigTid].kind == TypeSignature) {
            for (const auto& f : types[sigTid].fields) {
                if (f.offset == 0) {
                    params.push_back(toLLVMType(f.type));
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
        return llvm::FunctionType::get(retTy, params, false);
    }

    bool isUnsignedType(uint32_t tid) const {
        if (tid >= types.size()) return false;
        uint8_t k = types[tid].kind;
        return k == TypeUint || k == TypeUint8 || k == TypeUint16 ||
               k == TypeUint32 || k == TypeUint64 || k == TypeUintptr || k == TypeBool;
    }

    llvm::Type* toLLVMType(uint32_t tid) {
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
            case TypeSignature: res = closureStructTy(); break;
            case TypeUnsafePtr:
            case TypePointer:
            case TypeMap:
            case TypeChan:
                res = llvm::PointerType::getUnqual(ctx);
                break;
            case TypeArray: {
                llvm::Type* et = toLLVMType(t.elem);
                res = llvm::ArrayType::get(et, static_cast<uint64_t>(t.length >= 0 ? t.length : 0));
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

    llvm::Function* getOrDeclareRuntime(const std::string& sym) {
        if (auto it = funcs_by_sym.find(sym); it != funcs_by_sym.end()) {
            return it->second;
        }
        auto* voidTy = llvm::Type::getVoidTy(ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(ctx);
        auto* i1Ty = llvm::Type::getInt1Ty(ctx);
        auto* f64Ty = llvm::Type::getDoubleTy(ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(ctx);

        llvm::FunctionType* ft = nullptr;
        if (sym == "__llgo2_rt_init" || sym == "__llgo2_enter_c" ||
            sym == "__llgo2_exit_c" || sym == "__llgo2_yield" ||
            sym == "__llgo2_println_space" || sym == "__llgo2_println_nl" ||
            sym == "__llgo2_panic_nil" || sym == "__llgo2_coro_requeue_self" ||
            sym == "__llgo2_sched_run" || sym == "__llgo2_sched_begin_main" || sym == "__llgo2_gc_collect") {
            ft = llvm::FunctionType::get(voidTy, false);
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
        } else if (sym == "__llgo2_rtype_set_methods") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_coro_spawn" || sym == "__llgo2_coro_run_sync") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
        } else if (sym == "__llgo2_chan_make") {
            ft = llvm::FunctionType::get(ptrTy, {i64Ty, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_chan_try_send" || sym == "__llgo2_chan_try_send_nb") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy}, false);
        } else if (sym == "__llgo2_chan_try_recv" || sym == "__llgo2_chan_try_recv_nb") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy}, false);
        } else if (sym == "__llgo2_chan_close") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
        } else if (sym == "__llgo2_str_concat") {
            ft = llvm::FunctionType::get(stringStructTy(), {ptrTy, i64Ty, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_str_eq") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, i64Ty, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_str_cmp") {
            ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_utf8_next") {
            ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, i64Ty, ptrTy}, false);
        } else if (sym == "__llgo2_panic_bounds") {
            ft = llvm::FunctionType::get(voidTy, {i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_println_int" || sym == "__llgo2_println_uint") {
            ft = llvm::FunctionType::get(voidTy, {i64Ty}, false);
        } else if (sym == "__llgo2_println_bool") {
            ft = llvm::FunctionType::get(voidTy, {i1Ty}, false);
        } else if (sym == "__llgo2_println_float") {
            ft = llvm::FunctionType::get(voidTy, {f64Ty}, false);
        } else if (sym == "__llgo2_println_complex") {
            ft = llvm::FunctionType::get(voidTy, {f64Ty, f64Ty}, false);
        } else if (sym == "__llgo2_println_str") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_slice_make") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_slice_grow") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_slice_append_slice") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_copy") {
            ft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, ptrTy, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_slice_clear") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_map_clear") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
        } else if (sym == "__llgo2_map_iter_init") {
            ft = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
        } else if (sym == "__llgo2_map_iter_next_int" || sym == "__llgo2_map_iter_next_str") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_panic_push") {
            ft = llvm::FunctionType::get(ptrTy, {ptrTy}, false);
        } else if (sym == "__llgo2_panic_pop" || sym == "__llgo2_panic_finish" || sym == "__llgo2_recover" || sym == "__llgo2_defer_drain") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy}, false);
        } else if (sym == "__llgo2_defer_push") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, ptrTy}, false);
        } else if (sym == "__llgo2_panic_throw") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy}, false);
        } else if (sym == "setjmp") {
            ft = llvm::FunctionType::get(llvm::Type::getInt32Ty(ctx), {ptrTy}, false);
            auto* fn = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, sym, &mod);
            fn->addFnAttr(llvm::Attribute::ReturnsTwice);
            funcs_by_sym[sym] = fn;
            return fn;
        } else if (sym == "__llgo2_map_make") {
            ft = llvm::FunctionType::get(ptrTy, {i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_map_set_int" || sym == "__llgo2_map_get_int") {
            ft = llvm::FunctionType::get(ptrTy, {ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_map_del_int") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_map_set_str" || sym == "__llgo2_map_get_str") {
            ft = llvm::FunctionType::get(ptrTy, {ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_map_del_str") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_map_len") {
            ft = llvm::FunctionType::get(i64Ty, {ptrTy}, false);
        } else if (sym == "__llgo2_memequal") {
            ft = llvm::FunctionType::get(llvm::Type::getInt8Ty(ctx), {ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_memmove") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_bytes_to_str" || sym == "__llgo2_str_to_bytes" ||
                   sym == "__llgo2_runes_to_str" || sym == "__llgo2_str_to_runes") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_rune_to_str") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_iface_eq") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy, ptrTy, i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_iface_assert") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy, ptrTy, i64Ty, ptrTy}, false);
        }
        if (!ft) return nullptr;
        auto* fn = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, sym, &mod);
        if (sym == "__llgo2_panic_bounds" || sym == "__llgo2_panic_nil" || sym == "__llgo2_panic_throw") {
            fn->addFnAttr(llvm::Attribute::Cold);
        }
        funcs_by_sym[sym] = fn;
        return fn;
    }

    llvm::GlobalVariable* getPreemptFlag() {
        if (auto* gv = mod.getGlobalVariable("__llgo2_preempt_flag")) return gv;
        return new llvm::GlobalVariable(
            mod, llvm::Type::getInt32Ty(ctx), false,
            llvm::GlobalValue::ExternalLinkage, nullptr, "__llgo2_preempt_flag");
    }

    llvm::Value* coerceValue(llvm::IRBuilder<>& builder, llvm::Value* v, llvm::Type* dstTy, bool isUnsigned) {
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
        if (srcTy->isPointerTy() && dstTy->isIntegerTy()) return builder.CreatePtrToInt(v, dstTy);
        if (srcTy->isIntegerTy() && dstTy->isPointerTy()) return builder.CreateIntToPtr(v, dstTy);
        return v;
    }
};

} // namespace

struct llgo2_session {
    llvm::LLVMContext ctx;
    std::unique_ptr<llvm::TargetMachine> tm;
    std::string triple;
    uint8_t default_opt = 0;
};

static std::once_flag g_llvm_init_once;

extern "C" {

void llgo2_llvm_init(void) {
    std::call_once(g_llvm_init_once, []() {
        llvm::InitializeAllTargetInfos();
        llvm::InitializeAllTargets();
        llvm::InitializeAllTargetMCs();
        llvm::InitializeAllAsmParsers();
        llvm::InitializeAllAsmPrinters();
    });
}

llgo2_session* llgo2_session_create(const llgo2_session_opts* opts, char** err_out) {
    llgo2_llvm_init();
    if (!opts || !opts->triple || !opts->triple[0]) {
        set_err(err_out, "llvm session: triple is required");
        return nullptr;
    }
    std::string err;
    llvm::Triple triple(opts->triple);
    const llvm::Target* target = llvm::TargetRegistry::lookupTarget(triple, err);
    if (!target) {
        set_err(err_out, "llvm target lookup failed for " + std::string(opts->triple) + ": " + err);
        return nullptr;
    }
    llvm::TargetOptions topts;
    topts.FunctionSections = opts->function_sections != 0;
    topts.DataSections = opts->function_sections != 0;

    auto optLevel = llvm::CodeGenOptLevel::None;
    switch (opts->opt_level) {
        case 0: optLevel = llvm::CodeGenOptLevel::None; break;
        case 1: optLevel = llvm::CodeGenOptLevel::Less; break;
        case 3: optLevel = llvm::CodeGenOptLevel::Aggressive; break;
        default: optLevel = llvm::CodeGenOptLevel::Default; break;
    }

    std::string cpu = (opts->cpu && opts->cpu[0]) ? opts->cpu : "generic";
    std::string features = (opts->features && opts->features[0]) ? opts->features : "";

    auto* tm = target->createTargetMachine(
        triple, cpu, features, topts, llvm::Reloc::PIC_, std::nullopt, optLevel);
    if (!tm) {
        set_err(err_out, "llvm: failed to create TargetMachine for " + std::string(opts->triple));
        return nullptr;
    }

    auto* sess = new llgo2_session();
    sess->tm.reset(tm);
    sess->triple = opts->triple;
    sess->default_opt = opts->opt_level;
    return sess;
}

void llgo2_session_destroy(llgo2_session* sess) {
    delete sess;
}

int llgo2_compile_unit(llgo2_session* sess,
                       const uint8_t* mir_buf, size_t mir_len,
                       const llgo2_compile_opts* opts,
                       llgo2_compile_result* out,
                       char** err_out) {
    if (!sess || !mir_buf || !opts || !out) {
        set_err(err_out, "llgo2_compile_unit: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));

    WireReader r{mir_buf, mir_len, 0, true};
    if (mir_len < 12 || std::memcmp(mir_buf, "LL2MIR\x00\x06", 8) != 0) {
        set_err(err_out, "llgo2_compile_unit: invalid Low-MIR wire magic");
        return -1;
    }
    r.pos = 8;
    if (r.u32() != 6) {
        set_err(err_out, "llgo2_compile_unit: unsupported wire version");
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

    llvm::Module mod(pkg_path, sess->ctx);
    mod.setTargetTriple(llvm::Triple(triple_str));
    mod.setDataLayout(sess->tm->createDataLayout());

    UnitLowering ul{sess->ctx, mod, ptr_size, word_size};

    // 1. Decode types (including exact GC ptrdata + bitmap + RTTI names/tags).
    uint32_t n_types = r.u32();
    ul.types.resize(n_types);
    for (uint32_t i = 0; i < n_types; i++) {
        ul.types[i].kind = r.u8();
        ul.types[i].name = r.str();
        ul.types[i].size = r.i64();
        ul.types[i].align = r.i64();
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
        for (uint32_t j = 0; j < nm; j++) {
            ul.types[i].methods[j] = r.str();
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

    struct GlobalRootInfo {
        llvm::GlobalVariable* gv;
        int64_t ptr_data;
        uint64_t bitmap;
    };
    std::vector<GlobalRootInfo> gc_global_roots;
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

    auto cabiRegToLLVM = [&](uint8_t rk) -> llvm::Type* {
        switch (rk) {
            case 0: return llvm::Type::getInt8Ty(sess->ctx);
            case 1: return llvm::Type::getInt16Ty(sess->ctx);
            case 2: return llvm::Type::getInt32Ty(sess->ctx);
            case 3: return llvm::Type::getInt64Ty(sess->ctx);
            case 4: return llvm::Type::getFloatTy(sess->ctx);
            case 5: return llvm::Type::getDoubleTy(sess->ctx);
            default: return llvm::Type::getInt64Ty(sess->ctx);
        }
    };
    auto cabiCoerceType = [&](const std::vector<uint8_t>& regs) -> llvm::Type* {
        if (regs.empty()) return llvm::Type::getVoidTy(sess->ctx);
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
        return llvm::StructType::get(sess->ctx, elts);
    };

    // 3. Decode & declare functions (with explicit CallConv + cabi.Signature lowering).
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
                ll_ret = cabiCoerceType(d.ret_regs);
            } else if (d.result_types.size() == 1) {
                ll_ret = ul.toLLVMType(d.result_types[0]);
            }

            for (size_t j = 0; j < d.param_types.size(); j++) {
                uint8_t pk = (j < d.params_abi.size()) ? d.params_abi[j].kind : PassDirect;
                if (pk == PassIgnore) continue;
                if (pk == PassCoerce) {
                    ll_params.push_back(cabiCoerceType(d.params_abi[j].regs));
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
        }
        auto* fty = llvm::FunctionType::get(ll_ret, ll_params, d.variadic_c);
        auto* fn = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, d.sym, &mod);
        if (sretElemTy) {
            fn->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, sretElemTy));
        }
        for (const auto& bv : byvalAttrs) {
            fn->addParamAttr(bv.first, llvm::Attribute::getWithByValType(sess->ctx, bv.second));
        }
        ul.funcs_by_sym[d.sym] = fn;
        if (!d.go_name.empty()) ul.funcs_by_goname[d.go_name] = fn;
    }

    // 3b. Decode & emit static constant interface vtables + full Go 1.27 internal/abi.*Type descriptors.
    // Every static descriptor has layout: { llgo2.rtype_meta (48B), <exact abi.*Type>, [M x i8] abi.Name }.
    // The *abi.Type pointer points to field 1 (&wrapper.abi_type), so:
    //   - Go reflect/reflectlite reads exact abi.Type/StructType/SliceType/PtrType/ArrayType/MapType/InterfaceType;
    //   - abi.Type.Str holds the positive byte offset to the trailing abi.Name bytes;
    //   - llgo2 runtime reads ((llgo2_rtype_meta*)rt) - 1 after verifying LLGO2_RTYPE_MAGIC.
    uint32_t n_vtables = r.u32();
    ul.vtables.resize(n_vtables, nullptr);
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
    auto* i64TyTop = llvm::Type::getInt64Ty(sess->ctx);
    auto* i32TyTop = llvm::Type::getInt32Ty(sess->ctx);
    auto* i8TyTop = llvm::Type::getInt8Ty(sess->ctx);
    auto* i1TyTop = llvm::Type::getInt1Ty(sess->ctx);

    static constexpr uint64_t kRTypeMagic = 0x4C4C474F32525459ULL;

    auto getOrDeclEqFn = [&](const char* name) -> llvm::Function* {
        if (auto* f = mod.getFunction(name)) return f;
        auto* fty = llvm::FunctionType::get(i1TyTop, {ptrTy, ptrTy, ptrTy}, false);
        return llvm::Function::Create(fty, llvm::Function::ExternalLinkage, name, &mod);
    };
    auto getOrDeclHashFn = [&](const char* name) -> llvm::Function* {
        if (auto* f = mod.getFunction(name)) return f;
        auto* fty = llvm::FunctionType::get(i64TyTop, {ptrTy, ptrTy, i64TyTop}, false);
        return llvm::Function::Create(fty, llvm::Function::ExternalLinkage, name, &mod);
    };

    auto encodeAbiNameBytes = [&](const std::string& name, const std::string& tag, bool exported, bool embedded) -> std::vector<uint8_t> {
        uint8_t flags = 0;
        if (exported) flags |= (1u << 0);
        if (!tag.empty()) flags |= (1u << 1);
        if (embedded) flags |= (1u << 3);
        std::vector<uint8_t> out;
        out.push_back(flags);
        auto putVarint = [&](size_t n) {
            do {
                uint8_t b = static_cast<uint8_t>(n & 0x7fu);
                n >>= 7;
                if (n != 0) b |= 0x80u;
                out.push_back(b);
            } while (n != 0);
        };
        putVarint(name.size());
        out.insert(out.end(), name.begin(), name.end());
        if (!tag.empty()) {
            putVarint(tag.size());
            out.insert(out.end(), tag.begin(), tag.end());
        }
        return out;
    };

    auto makeAbiNameGV = [&](const std::string& name, const std::string& tag, bool exported, bool embedded, const std::string& gvTag) -> llvm::Constant* {
        auto bytes = encodeAbiNameBytes(name, tag, exported, embedded);
        auto* cda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(bytes));
        return new llvm::GlobalVariable(mod, cda->getType(), true, llvm::GlobalValue::PrivateLinkage, cda, ".abiname." + gvTag);
    };

    auto fnv1a64 = [](const std::string& s) -> uint64_t {
        uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : s) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        return h;
    };

    auto isExportedIdent = [](const std::string& s) -> bool {
        if (s.empty()) return false;
        return s[0] >= 'A' && s[0] <= 'Z';
    };

    std::function<std::string(uint32_t, int)> typeDisplayName;
    typeDisplayName = [&](uint32_t tid, int depth) -> std::string {
        if (tid == 0 || tid >= ul.types.size() || depth > 8) return "";
        const auto& td = ul.types[tid];
        if (!td.name.empty()) return td.name;
        switch (td.kind) {
            case TypeBool: return "bool";
            case TypeInt: return "int";
            case TypeInt8: return "int8";
            case TypeInt16: return "int16";
            case TypeInt32: return "int32";
            case TypeInt64: return "int64";
            case TypeUint: return "uint";
            case TypeUint8: return "uint8";
            case TypeUint16: return "uint16";
            case TypeUint32: return "uint32";
            case TypeUint64: return "uint64";
            case TypeUintptr: return "uintptr";
            case TypeFloat32: return "float32";
            case TypeFloat64: return "float64";
            case TypeComplex64: return "complex64";
            case TypeComplex128: return "complex128";
            case TypeString: return "string";
            case TypeUnsafePtr: return "unsafe.Pointer";
            case TypePointer: return "*" + typeDisplayName(td.elem, depth + 1);
            case TypeSlice: return "[]" + typeDisplayName(td.elem, depth + 1);
            case TypeArray: return "[" + std::to_string(td.length) + "]" + typeDisplayName(td.elem, depth + 1);
            case TypeMap: return "map[" + typeDisplayName(static_cast<uint32_t>(td.length), depth + 1) + "]" + typeDisplayName(td.elem, depth + 1);
            case TypeChan: return "chan " + typeDisplayName(td.elem, depth + 1);
            case TypeInterface: return td.fields.empty() ? "interface {}" : "interface { ... }";
            case TypeStruct: return "struct { ... }";
            case TypeSignature: return "func(...)";
            default: return "";
        }
    };

    auto stripLocalTags = [](const std::string& s) -> std::string {
        std::string out;
        out.reserve(s.size());
        for (size_t i = 0; i < s.size(); ) {
            if (i + 1 < s.size() && s[i] == '#' && s[i + 1] == '$') {
                i += 2;
                while (i < s.size() && s[i] >= '0' && s[i] <= '9') i++;
            } else {
                out.push_back(s[i++]);
            }
        }
        return out;
    };

    // Pre-decode all vtables so every concrete type's runtime method table is known
    // before buildRType constructs canonical LinkOnceODR descriptors (even recursively).
    struct DecodedVTable {
        std::string vt_sym;
        std::string concrete_sym;
        uint32_t concrete_tid = 0;
        uint64_t type_hash = 0;
        std::vector<std::string> msyms;
        llvm::Constant* methodsGVPtr = nullptr;
        int64_t numMethods = 0;
    };
    std::vector<DecodedVTable> decodedVTables(n_vtables);
    std::unordered_map<uint32_t, std::pair<llvm::Constant*, int64_t>> vtableMethodsByTid;
    std::unordered_map<std::string, std::pair<llvm::Constant*, int64_t>> vtableMethodsByCanon;
    std::unordered_map<uint32_t, std::pair<std::string, uint64_t>> vtableHashByTid;
    std::unordered_map<std::string, std::pair<std::string, uint64_t>> vtableHashByCanon;
    for (uint32_t vi = 0; vi < n_vtables; vi++) {
        auto& dvt = decodedVTables[vi];
        dvt.vt_sym = r.str();
        dvt.concrete_sym = r.str();
        dvt.concrete_tid = r.u32();
        dvt.type_hash = static_cast<uint64_t>(r.i64());
        std::string dvtDisp = (dvt.concrete_tid < ul.types.size()) ? typeDisplayName(dvt.concrete_tid, 0) : "";
        if (dvt.type_hash != 0 && !dvt.concrete_sym.empty()) {
            vtableHashByTid[dvt.concrete_tid] = {dvt.concrete_sym, dvt.type_hash};
            if (!dvtDisp.empty()) {
                vtableHashByCanon[dvtDisp] = {dvt.concrete_sym, dvt.type_hash};
            }
        }
        uint32_t nm = r.u32();
        dvt.msyms.resize(nm);
        for (uint32_t mi = 0; mi < nm; mi++) dvt.msyms[mi] = r.str();
        uint32_t nam = r.u32();
        std::vector<std::pair<std::string, std::string>> all_methods(nam);
        for (uint32_t mi = 0; mi < nam; mi++) {
            all_methods[mi].first = r.str();
            all_methods[mi].second = r.str();
        }
        dvt.methodsGVPtr = llvm::ConstantPointerNull::get(ptrTy);
        dvt.numMethods = nam;
        if (nam > 0) {
            std::vector<llvm::Constant*> rme;
            rme.reserve(nam);
            for (uint32_t mi = 0; mi < nam; mi++) {
                const auto& mn = all_methods[mi].first;
                const auto& ms = all_methods[mi].second;
                auto* mnData = llvm::ConstantDataArray::getString(sess->ctx, mn, true);
                auto* mnGV = new llvm::GlobalVariable(
                    mod, mnData->getType(), true, llvm::GlobalValue::PrivateLinkage, mnData,
                    ".rmname." + std::to_string(vi) + "." + std::to_string(mi));
                llvm::Function* mfn = nullptr;
                if (auto it = ul.funcs_by_sym.find(ms); it != ul.funcs_by_sym.end()) {
                    mfn = it->second;
                } else if (!ms.empty()) {
                    auto* stubTy = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), false);
                    mfn = llvm::Function::Create(stubTy, llvm::Function::ExternalLinkage, ms, &mod);
                    ul.funcs_by_sym[ms] = mfn;
                }
                rme.push_back(llvm::ConstantStruct::get(ul.rmethodStructTy(), {
                    mnGV,
                    llvm::ConstantInt::get(i64TyTop, mn.size()),
                    mfn ? static_cast<llvm::Constant*>(mfn) : llvm::ConstantPointerNull::get(ptrTy),
                }));
            }
            auto* mArrTy = llvm::ArrayType::get(ul.rmethodStructTy(), rme.size());
            dvt.methodsGVPtr = new llvm::GlobalVariable(
                mod, mArrTy, true, llvm::GlobalValue::InternalLinkage,
                llvm::ConstantArray::get(mArrTy, rme), "__llgo2_rmethods." + std::to_string(vi));
            auto& cur = vtableMethodsByTid[dvt.concrete_tid];
            if (!cur.first || dvt.numMethods > cur.second) {
                cur = {dvt.methodsGVPtr, dvt.numMethods};
            }
            if (!dvtDisp.empty()) {
                auto& curC = vtableMethodsByCanon[dvtDisp];
                if (!curC.first || dvt.numMethods > curC.second) {
                    curC = {dvt.methodsGVPtr, dvt.numMethods};
                }
            }
        }
    }

    auto* i16TyTop = llvm::Type::getInt16Ty(sess->ctx);
    auto* abiUncommonTy = llvm::StructType::get(sess->ctx, {i32TyTop, i16TyTop, i16TyTop, i32TyTop, i32TyTop});
    auto* abiMethodTy = llvm::StructType::get(sess->ctx, {i32TyTop, i32TyTop, i32TyTop, i32TyTop});

    std::unordered_map<uint32_t, llvm::Constant*> rtypeCacheByTid;
    std::unordered_map<std::string, llvm::Constant*> rtypeCacheByCanonSym;
    uint32_t rtypeSeq = 0;

    std::function<llvm::Constant*(uint32_t, const std::string&, uint64_t, llvm::Constant*, int64_t, bool)> buildRType;
    buildRType = [&](uint32_t tid, const std::string& overrideSym, uint64_t overrideHash,
                     llvm::Constant* methodsPtr, int64_t numMethods, bool useCache) -> llvm::Constant* {
        if (useCache && tid < ul.types.size()) {
            if (auto it = rtypeCacheByTid.find(tid); it != rtypeCacheByTid.end()) {
                return it->second;
            }
        }
        std::string dispName = (tid < ul.types.size()) ? typeDisplayName(tid, 0) : "";
        if ((!methodsPtr || numMethods == 0) && tid < ul.types.size()) {
            if (auto it = vtableMethodsByTid.find(tid); it != vtableMethodsByTid.end()) {
                methodsPtr = it->second.first;
                numMethods = it->second.second;
            } else if (!dispName.empty()) {
                if (auto it2 = vtableMethodsByCanon.find(dispName); it2 != vtableMethodsByCanon.end()) {
                    methodsPtr = it2->second.first;
                    numMethods = it2->second.second;
                }
            }
        }
        std::string effOverrideSym = overrideSym;
        uint64_t effOverrideHash = overrideHash;
        if (effOverrideHash == 0 && tid < ul.types.size()) {
            if (auto it = vtableHashByTid.find(tid); it != vtableHashByTid.end()) {
                effOverrideSym = it->second.first;
                effOverrideHash = it->second.second;
            } else if (!dispName.empty()) {
                if (auto it2 = vtableHashByCanon.find(dispName); it2 != vtableHashByCanon.end()) {
                    effOverrideSym = it2->second.first;
                    effOverrideHash = it2->second.second;
                }
            }
        }

        int64_t rtSize = 0, rtPtrData = 0, rtAlign = 1;
        uint8_t hirKind = 0;
        if (tid < ul.types.size()) {
            rtSize = ul.types[tid].size;
            rtPtrData = ul.types[tid].ptr_data;
            rtAlign = ul.types[tid].align > 0 ? ul.types[tid].align : 1;
            hirKind = ul.types[tid].kind;
        }
        uint8_t abiKind = UnitLowering::toGoABIKind(hirKind);
        // Go 1.27 moved DirectIface from Kind_ to TFlag (abi.TFlagDirectIface = 1<<5).
        bool isDirectIface = (hirKind == TypePointer || hirKind == TypeMap ||
                              hirKind == TypeChan || hirKind == TypeUnsafePtr);

        if (dispName.empty()) dispName = effOverrideSym;
        bool isCanonical = !dispName.empty() &&
                           dispName.find("#$") == std::string::npos &&
                           dispName.find("...") == std::string::npos &&
                           dispName.find("func(") == std::string::npos;
        std::string canonSym = isCanonical ? ("__llgo2_rt." + dispName) : "";
        if (isCanonical) {
            if (auto it = rtypeCacheByCanonSym.find(canonSym); it != rtypeCacheByCanonSym.end()) {
                if (tid < ul.types.size()) rtypeCacheByTid[tid] = it->second;
                return it->second;
            }
        }

        uint32_t mySeq = rtypeSeq++;
        std::string gvTag = std::to_string(mySeq);

        std::string cleanDispName = stripLocalTags(dispName);
        std::string rawSym = effOverrideSym.empty() ? cleanDispName : stripLocalTags(effOverrideSym);
        uint64_t hash64 = effOverrideHash != 0 ? effOverrideHash : fnv1a64(rawSym);

        bool isBasicNamed = (hirKind >= TypeBool && hirKind <= TypeUnsafePtr) ||
                            hirKind == TypeComplex64 || hirKind == TypeComplex128;
        bool isNamed = isBasicNamed || (tid < ul.types.size() && !ul.types[tid].name.empty());
        const auto& typeMethods = (hirKind != TypeInterface && tid < ul.types.size())
            ? ul.types[tid].methods : std::vector<std::string>{};
        bool hasUncommon = !typeMethods.empty();
        uint8_t tflag = (hasUncommon ? (1u << 0) : 0u) |
                        (isNamed ? (1u << 2) : 0u) |
                        (isDirectIface ? (1u << 5) : 0u); // TFlagUncommon | TFlagNamed | TFlagDirectIface

        // Build subtype LLVM layout so byte offsets match Go 1.27 internal/abi.*Type exactly.
        std::vector<llvm::Type*> bodyFieldTys = {ul.rtypeStructTy()};
        int32_t subtypeEndOff = 56;
        if (hirKind == TypePointer || hirKind == TypeSlice) {
            bodyFieldTys.push_back(ptrTy); // Elem *abi.Type (off 56)
            subtypeEndOff = 64;
        } else if (hirKind == TypeSignature) {
            bodyFieldTys.push_back(i16TyTop); // InCount (56)
            bodyFieldTys.push_back(i16TyTop); // OutCount (58)
            bodyFieldTys.push_back(i32TyTop); // Pad (60)
            subtypeEndOff = 64;
        } else if (hirKind == TypeArray) {
            bodyFieldTys.push_back(ptrTy); // Elem (56)
            bodyFieldTys.push_back(ptrTy); // Slice (64)
            bodyFieldTys.push_back(i64TyTop); // Len (72)
            subtypeEndOff = 80;
        } else if (hirKind == TypeChan) {
            bodyFieldTys.push_back(ptrTy); // Elem (56)
            bodyFieldTys.push_back(i64TyTop); // Dir (64)
            subtypeEndOff = 72;
        } else if (hirKind == TypeStruct || hirKind == TypeInterface) {
            bodyFieldTys.push_back(ptrTy); // PkgPath Name (56)
            bodyFieldTys.push_back(ul.sliceStructTy()); // Fields []StructField / Methods []Imethod (64..87)
            subtypeEndOff = 88;
        } else if (hirKind == TypeMap) {
            bodyFieldTys.push_back(ptrTy); // Key (56)
            bodyFieldTys.push_back(ptrTy); // Elem (64)
            bodyFieldTys.push_back(ptrTy); // Group (72)
            bodyFieldTys.push_back(ul.closureStructTy()); // Hasher (80..95)
            bodyFieldTys.push_back(i64TyTop); // GroupSize (96)
            bodyFieldTys.push_back(i64TyTop); // SlotKeyOffset (104)
            bodyFieldTys.push_back(i64TyTop); // SlotElemOffset (112)
            bodyFieldTys.push_back(i64TyTop); // Unused/extra
            bodyFieldTys.push_back(i32TyTop); // Flags
            bodyFieldTys.push_back(i32TyTop); // Pad
            subtypeEndOff = 136;
        }

        llvm::ArrayType* uncommonMethodsArrTy = nullptr;
        int32_t strOff = subtypeEndOff;
        if (hasUncommon) {
            bodyFieldTys.push_back(abiUncommonTy);
            uncommonMethodsArrTy = llvm::ArrayType::get(abiMethodTy, typeMethods.size());
            bodyFieldTys.push_back(uncommonMethodsArrTy);
            strOff = subtypeEndOff + 16 + static_cast<int32_t>(typeMethods.size() * 16);
        }

        std::string shortName = cleanDispName;
        if (auto dot = cleanDispName.rfind('.'); dot != std::string::npos) {
            shortName = cleanDispName.substr(dot + 1);
        }
        auto abiNameVec = encodeAbiNameBytes(cleanDispName, "", isExportedIdent(shortName), false);
        // For non-empty InterfaceType, append each Imethod's abi.Name bytes directly into
        // abiNameVec so t.nameOff(m.Name) resolves cleanly via offset from rtPtr.
        std::vector<int32_t> imethodNameOffs;
        if (hirKind == TypeInterface && tid < ul.types.size() && !ul.types[tid].fields.empty()) {
            for (const auto& mfd : ul.types[tid].fields) {
                imethodNameOffs.push_back(strOff + static_cast<int32_t>(abiNameVec.size()));
                auto mb = encodeAbiNameBytes(mfd.name, "", isExportedIdent(mfd.name), false);
                abiNameVec.insert(abiNameVec.end(), mb.begin(), mb.end());
            }
        }
        // For types with UncommonType, append pkgPath + each Method's abi.Name bytes.
        int32_t uncommonPkgOff = 0;
        std::vector<int32_t> uncommonMethodNameOffs;
        uint16_t uncommonXCount = 0;
        if (hasUncommon) {
            std::string pp;
            std::string baseForPkg = cleanDispName;
            if (!baseForPkg.empty() && baseForPkg[0] == '*') baseForPkg = baseForPkg.substr(1);
            if (auto dot = baseForPkg.rfind('.'); dot != std::string::npos) {
                pp = baseForPkg.substr(0, dot);
            }
            uncommonPkgOff = strOff + static_cast<int32_t>(abiNameVec.size());
            auto pb = encodeAbiNameBytes(pp, "", false, false);
            abiNameVec.insert(abiNameVec.end(), pb.begin(), pb.end());
            uncommonMethodNameOffs.reserve(typeMethods.size());
            for (const auto& mname : typeMethods) {
                bool exp = isExportedIdent(mname);
                if (exp) uncommonXCount++;
                uncommonMethodNameOffs.push_back(strOff + static_cast<int32_t>(abiNameVec.size()));
                auto mb = encodeAbiNameBytes(mname, "", exp, false);
                abiNameVec.insert(abiNameVec.end(), mb.begin(), mb.end());
            }
        }
        auto* abiNameCda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(abiNameVec));
        auto* abiNameArrTy = abiNameCda->getType();

        auto* bodyTy = llvm::StructType::get(sess->ctx, bodyFieldTys);
        auto* wrapTy = llvm::StructType::get(sess->ctx, {ul.rtypeMetaStructTy(), bodyTy, abiNameArrTy});

        // Pre-create GV and cache &wrapper.body BEFORE recursing into element/field types (breaks cycles).
        // Canonical LinkOnceODR descriptors live in writable data so any package's startup ctor
        // can attach full runtime method tables without link-order sensitivity.
        auto gvLinkage = isCanonical ? llvm::GlobalValue::LinkOnceODRLinkage : llvm::GlobalValue::InternalLinkage;
        std::string gvName = isCanonical ? canonSym : ("__llgo2_rtype." + gvTag);
        auto* wrapGV = new llvm::GlobalVariable(mod, wrapTy, !isCanonical, gvLinkage, nullptr, gvName);
        llvm::Constant* zero32 = llvm::ConstantInt::get(i32TyTop, 0);
        llvm::Constant* one32 = llvm::ConstantInt::get(i32TyTop, 1);
        llvm::Constant* gepIdx[2] = {zero32, one32};
        llvm::Constant* rtPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(wrapTy, wrapGV, llvm::ArrayRef<llvm::Constant*>(gepIdx, 2));
        if (tid < ul.types.size()) {
            rtypeCacheByTid[tid] = rtPtr;
        }
        if (isCanonical) {
            rtypeCacheByCanonSym[canonSym] = rtPtr;
        }

        // Build Equal closure: comparable types get __llgo2_type_equal_str / __llgo2_type_equal_sized.
        llvm::Constant* eqClosure = llvm::Constant::getNullValue(ul.closureStructTy());
        if (hirKind != TypeSlice && hirKind != TypeMap && hirKind != TypeSignature) {
            if (hirKind == TypeString) {
                eqClosure = llvm::ConstantStruct::get(ul.closureStructTy(), {
                    getOrDeclEqFn("__llgo2_type_equal_str"),
                    llvm::ConstantPointerNull::get(ptrTy),
                });
            } else {
                eqClosure = llvm::ConstantStruct::get(ul.closureStructTy(), {
                    getOrDeclEqFn("__llgo2_type_equal_sized"),
                    llvm::ConstantExpr::getIntToPtr(llvm::ConstantInt::get(i64TyTop, rtSize), ptrTy),
                });
            }
        }

        auto* abiTypeVal = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
            llvm::ConstantInt::get(i64TyTop, rtSize),
            llvm::ConstantInt::get(i64TyTop, rtPtrData),
            llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(hash64)),
            llvm::ConstantInt::get(i8TyTop, tflag),
            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(rtAlign)),
            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(rtAlign)),
            llvm::ConstantInt::get(i8TyTop, abiKind),
            eqClosure,
            llvm::ConstantPointerNull::get(ptrTy),
            llvm::ConstantInt::get(i32TyTop, strOff),
            llvm::ConstantInt::get(i32TyTop, 0),
        });

        std::vector<llvm::Constant*> bodyVals = {abiTypeVal};
        if (hirKind == TypePointer || hirKind == TypeSlice) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            bodyVals.push_back(elemRT);
        } else if (hirKind == TypeSignature) {
            uint16_t inCount = 0, outCount = 0;
            if (tid < ul.types.size()) {
                for (const auto& fd : ul.types[tid].fields) {
                    if (fd.offset == 0) inCount++;
                    else outCount++;
                }
            }
            bodyVals.push_back(llvm::ConstantInt::get(i16TyTop, inCount));
            bodyVals.push_back(llvm::ConstantInt::get(i16TyTop, outCount));
            bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, 0));
        } else if (hirKind == TypeArray) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            bodyVals.push_back(elemRT);
            bodyVals.push_back(llvm::ConstantPointerNull::get(ptrTy));
            bodyVals.push_back(llvm::ConstantInt::get(i64TyTop, tid < ul.types.size() ? ul.types[tid].length : 0));
        } else if (hirKind == TypeChan) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            bodyVals.push_back(elemRT);
            bodyVals.push_back(llvm::ConstantInt::get(i64TyTop, 3)); // BothDir
        } else if (hirKind == TypeStruct) {
            std::string pp;
            if (auto dot = cleanDispName.rfind('.'); dot != std::string::npos) {
                pp = cleanDispName.substr(0, dot);
            }
            llvm::Constant* pkgNamePtr = makeAbiNameGV(pp, "", false, false, "pkg." + gvTag);
            bodyVals.push_back(pkgNamePtr);
            const auto& fds = (tid < ul.types.size()) ? ul.types[tid].fields : std::vector<WireField>{};
            if (!fds.empty()) {
                std::vector<llvm::Constant*> sfElems;
                sfElems.reserve(fds.size());
                for (size_t fi = 0; fi < fds.size(); fi++) {
                    const auto& fd = fds[fi];
                    llvm::Constant* fNamePtr = makeAbiNameGV(
                        fd.name, fd.tag, isExportedIdent(fd.name), fd.embedded,
                        "sf." + gvTag + "." + std::to_string(fi));
                    llvm::Constant* fRT = (fd.type > 0 && fd.type < ul.types.size())
                        ? buildRType(fd.type, "", 0, nullptr, 0, true)
                        : llvm::ConstantPointerNull::get(ptrTy);
                    sfElems.push_back(llvm::ConstantStruct::get(ul.abiStructFieldTy(), {
                        fNamePtr, fRT, llvm::ConstantInt::get(i64TyTop, fd.offset),
                    }));
                }
                auto* sfArrTy = llvm::ArrayType::get(ul.abiStructFieldTy(), sfElems.size());
                auto* sfGV = new llvm::GlobalVariable(
                    mod, sfArrTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(sfArrTy, sfElems), "__llgo2_sfields." + gvTag);
                bodyVals.push_back(llvm::ConstantStruct::get(ul.sliceStructTy(), {
                    sfGV,
                    llvm::ConstantInt::get(i64TyTop, sfElems.size()),
                    llvm::ConstantInt::get(i64TyTop, sfElems.size()),
                }));
            } else {
                bodyVals.push_back(llvm::Constant::getNullValue(ul.sliceStructTy()));
            }
        } else if (hirKind == TypeInterface) {
            bodyVals.push_back(makeAbiNameGV("", "", false, false, "ipkg." + gvTag));
            if (!imethodNameOffs.empty()) {
                auto* imTy = llvm::StructType::get(sess->ctx, {i32TyTop, i32TyTop});
                std::vector<llvm::Constant*> imElems;
                imElems.reserve(imethodNameOffs.size());
                for (int32_t noff : imethodNameOffs) {
                    imElems.push_back(llvm::ConstantStruct::get(imTy, {
                        llvm::ConstantInt::get(i32TyTop, noff),
                        llvm::ConstantInt::get(i32TyTop, 0),
                    }));
                }
                auto* imArrTy = llvm::ArrayType::get(imTy, imElems.size());
                auto* imGV = new llvm::GlobalVariable(
                    mod, imArrTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(imArrTy, imElems), "__llgo2_imethods." + gvTag);
                bodyVals.push_back(llvm::ConstantStruct::get(ul.sliceStructTy(), {
                    imGV,
                    llvm::ConstantInt::get(i64TyTop, imElems.size()),
                    llvm::ConstantInt::get(i64TyTop, imElems.size()),
                }));
            } else {
                bodyVals.push_back(llvm::Constant::getNullValue(ul.sliceStructTy()));
            }
        } else if (hirKind == TypeMap) {
            uint32_t ktid = (tid < ul.types.size()) ? static_cast<uint32_t>(ul.types[tid].length) : 0;
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* keyRT = (ktid > 0 && ktid < ul.types.size())
                ? buildRType(ktid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            bodyVals.push_back(keyRT);
            bodyVals.push_back(elemRT);
            bodyVals.push_back(llvm::ConstantPointerNull::get(ptrTy));
            bodyVals.push_back(llvm::ConstantStruct::get(ul.closureStructTy(), {
                getOrDeclHashFn("__llgo2_map_hasher"),
                keyRT,
            }));
            bodyVals.push_back(llvm::ConstantInt::get(i64TyTop, 0));
            bodyVals.push_back(llvm::ConstantInt::get(i64TyTop, 0));
            bodyVals.push_back(llvm::ConstantInt::get(i64TyTop, 0));
            bodyVals.push_back(llvm::ConstantInt::get(i64TyTop, 0));
            bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, 0));
            bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, 0));
        }

        if (hasUncommon) {
            bodyVals.push_back(llvm::ConstantStruct::get(abiUncommonTy, {
                llvm::ConstantInt::get(i32TyTop, uncommonPkgOff),
                llvm::ConstantInt::get(i16TyTop, static_cast<uint16_t>(typeMethods.size())),
                llvm::ConstantInt::get(i16TyTop, uncommonXCount),
                llvm::ConstantInt::get(i32TyTop, 16), // Moff: [Mcount]Method immediately follows UncommonType (16B)
                llvm::ConstantInt::get(i32TyTop, 0),
            }));
            std::vector<llvm::Constant*> mElems;
            mElems.reserve(uncommonMethodNameOffs.size());
            for (int32_t mnoff : uncommonMethodNameOffs) {
                mElems.push_back(llvm::ConstantStruct::get(abiMethodTy, {
                    llvm::ConstantInt::get(i32TyTop, mnoff),
                    llvm::ConstantInt::get(i32TyTop, 0),
                    llvm::ConstantInt::get(i32TyTop, 0),
                    llvm::ConstantInt::get(i32TyTop, 0),
                }));
            }
            bodyVals.push_back(llvm::ConstantArray::get(uncommonMethodsArrTy, mElems));
        }

        auto* rawNameData = llvm::ConstantDataArray::getString(sess->ctx, rawSym, true);
        auto* rawNameGV = new llvm::GlobalVariable(
            mod, rawNameData->getType(), true, llvm::GlobalValue::PrivateLinkage, rawNameData, ".rname." + gvTag);
        auto* metaVal = llvm::ConstantStruct::get(ul.rtypeMetaStructTy(), {
            llvm::ConstantInt::get(i64TyTop, kRTypeMagic),
            llvm::ConstantInt::get(i64TyTop, hash64),
            rawNameGV,
            llvm::ConstantInt::get(i64TyTop, rawSym.size()),
            methodsPtr ? methodsPtr : llvm::ConstantPointerNull::get(ptrTy),
            llvm::ConstantInt::get(i64TyTop, numMethods),
        });
        auto* bodyVal = llvm::ConstantStruct::get(bodyTy, bodyVals);
        wrapGV->setInitializer(llvm::ConstantStruct::get(wrapTy, {metaVal, bodyVal, abiNameCda}));
        return rtPtr;
    };

    struct RTypeMethodsReg {
        llvm::Constant* rtypePtr = nullptr;
        llvm::Constant* methodsPtr = nullptr;
        int64_t numMethods = 0;
    };
    std::vector<RTypeMethodsReg> vtable_method_regs(n_vtables);

    for (uint32_t vi = 0; vi < n_vtables; vi++) {
        const auto& dvt = decodedVTables[vi];
        llvm::Constant* rtypePtr = buildRType(
            dvt.concrete_tid, dvt.concrete_sym, dvt.type_hash, dvt.methodsGVPtr, dvt.numMethods, true);
        if (dvt.numMethods > 0 && dvt.methodsGVPtr) {
            vtable_method_regs[vi] = {rtypePtr, dvt.methodsGVPtr, dvt.numMethods};
        }
        if (dvt.msyms.empty()) {
            ul.vtables[vi] = rtypePtr;
        } else {
            std::vector<llvm::Constant*> mptrs;
            mptrs.reserve(dvt.msyms.size() + 1);
            mptrs.push_back(rtypePtr);
            for (const auto& msym : dvt.msyms) {
                llvm::Function* mfn = nullptr;
                if (auto it = ul.funcs_by_sym.find(msym); it != ul.funcs_by_sym.end()) {
                    mfn = it->second;
                } else if (!msym.empty()) {
                    auto* stubTy = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), false);
                    mfn = llvm::Function::Create(stubTy, llvm::Function::ExternalLinkage, msym, &mod);
                    ul.funcs_by_sym[msym] = mfn;
                }
                mptrs.push_back(mfn ? static_cast<llvm::Constant*>(mfn) : llvm::ConstantPointerNull::get(ptrTy));
            }
            auto* arrTy = llvm::ArrayType::get(ptrTy, mptrs.size());
            auto* arrInit = llvm::ConstantArray::get(arrTy, mptrs);
            auto* gv = new llvm::GlobalVariable(
                mod, arrTy, true, llvm::GlobalValue::InternalLinkage, arrInit, dvt.vt_sym);
            ul.vtables[vi] = gv;
        }
    }

    // 4. Decode & emit defined functions (with optional LLVM DIBuilder DWARF debug info).
    std::unique_ptr<llvm::DIBuilder> dib;
    llvm::DIFile* diFile = nullptr;
    llvm::DISubroutineType* diFuncTy = nullptr;
    if (opts && opts->debug_info) {
        mod.addModuleFlag(llvm::Module::Warning, "Debug Info Version", llvm::DEBUG_METADATA_VERSION);
        mod.addModuleFlag(llvm::Module::Warning, "Dwarf Version", 4);
        dib = std::make_unique<llvm::DIBuilder>(mod);
        diFile = dib->createFile(pkg_path + ".go", ".");
        dib->createCompileUnit(llvm::dwarf::DW_LANG_Go, diFile, "llgo2", opts->opt_level > 0, "", 0);
        diFuncTy = dib->createSubroutineType(dib->getOrCreateTypeArray({}));
    }
    uint32_t n_funcs = r.u32();
    for (uint32_t fi = 0; fi < n_funcs; fi++) {
        WireFunc wf;
        wf.name = r.str();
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
            set_err(err_out, "llgo2_compile_unit: truncated Low-MIR stream");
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
        // monomorphized generic instantiations ([...]) via linkonce_odr linkage.
        {
            llvm::StringRef fnName = llfn->getName();
            if (fnName.ends_with("$iface") || fnName.ends_with("$cl") ||
                fnName.contains("$bound") || fnName.contains("[")) {
                llfn->setLinkage(llvm::GlobalValue::LinkOnceODRLinkage);
            }
        }
        // Preserve frame pointers on non-leaf functions so backtrace(3) / runtime.Caller
        // / profilers walk the full Go call stack with zero leaf-function overhead.
        llfn->addFnAttr("frame-pointer", "non-leaf");

        // Giant package init() functions (e.g. strconv/unicode constant lookup tables)
        // run once at startup and trigger quadratic DSE/GVN work in LLVM -O2; skip
        // expensive function-level optimization passes on them.
        if (wf.values.size() > 800 && wf.name.size() >= 5 &&
            wf.name.compare(wf.name.size() - 5, 5, ".init") == 0) {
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
        llvm::IRBuilder<> builder(sess->ctx);
        llvm::DISubprogram* sp = nullptr;
        uint32_t fnLine = 1;
        if (dib && diFile && diFuncTy) {
            for (const auto& v : wf.values) {
                if (v.line > 0) { fnLine = v.line; break; }
            }
            sp = dib->createFunction(
                diFile, llfn->getName(), llfn->getName(), diFile, fnLine, diFuncTy, fnLine,
                llvm::DINode::FlagPrototyped, llvm::DISubprogram::SPFlagDefinition);
            llfn->setSubprogram(sp);
            builder.SetCurrentDebugLocation(llvm::DILocation::get(sess->ctx, fnLine, 0, sp));
        }

        auto arg_of = [&](const WireValue& wv, uint16_t idx) -> uint32_t {
            return wf.args[wv.arg_off + idx];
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

        for (uint32_t bi : block_order) {
            const auto& wb = wf.blocks[bi];
            builder.SetInsertPoint(entryBBs[bi]);

            for (uint32_t vid : wb.values) {
                const auto& wv = wf.values[vid];
                if (sp) {
                    builder.SetCurrentDebugLocation(llvm::DILocation::get(sess->ctx, wv.line > 0 ? wv.line : fnLine, 0, sp));
                }
                llvm::Type* lty = ul.toLLVMType(wv.type);

                switch (wv.op) {
                    case OpInitMem:
                        break;
                    case OpParam: {
                        if (wv.aux_int >= 0 && static_cast<size_t>(wv.aux_int) < llfn->arg_size()) {
                            llvals[vid] = llfn->getArg(static_cast<unsigned>(wv.aux_int));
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
                        auto* gstr = builder.CreateGlobalString(wv.aux_sym, ".str", 0, &mod);
                        auto* sty = ul.stringStructTy();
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
                        eb.CreateStore(llvm::Constant::getNullValue(lty), ai);
                        llvals[vid] = ai;
                        break;
                    }
                    case OpHeapAlloc: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        int64_t allocSize = wv.aux_int > 0 ? wv.aux_int : 8;
                        if (lty && !lty->isVoidTy()) {
                            int64_t llSz = static_cast<int64_t>(mod.getDataLayout().getTypeAllocSize(lty));
                            if (llSz > allocSize) allocSize = llSz;
                        }
                        int64_t ptrData = 0;
                        uint64_t bitmap = 0;
                        if (wv.type < ul.types.size()) {
                            ptrData = ul.types[wv.type].ptr_data;
                            bitmap = ul.types[wv.type].bitmap;
                        }
                        auto* allocFn = ul.getOrDeclareRuntime("__llgo2_alloc_gc");
                        llvals[vid] = builder.CreateCall(allocFn, {
                            llvm::ConstantInt::get(i64Ty, allocSize),
                            llvm::ConstantInt::get(i64Ty, ptrData),
                            llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(bitmap)),
                        });
                        break;
                    }
                    case OpGlobalAddr: {
                        if (lty->isVoidTy()) lty = ul.wordIntTy();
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
                            llvals[vid] = builder.CreateStructGEP(lty, basePtr, static_cast<unsigned>(wv.aux_int));
                        }
                        break;
                    }
                    case OpFieldExtract: {
                        llvm::Value* sv = llvals[arg_of(wv, 0)];
                        if (sv && sv->getType()->isStructTy()) {
                            llvals[vid] = builder.CreateExtractValue(sv, {static_cast<unsigned>(wv.aux_int)});
                        }
                        break;
                    }
                    case OpLoad: {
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
                        llvm::Value* ptr = llvals[arg_of(wv, 0)];
                        uint32_t val_id = arg_of(wv, 1);
                        llvm::Value* val = llvals[val_id];
                        if (!ptr || !val || val->getType()->isVoidTy()) break;
                        if (auto* ai = llvm::dyn_cast<llvm::AllocaInst>(ptr)) {
                            val = ul.coerceValue(builder, val, ai->getAllocatedType(), ul.isUnsignedType(wf.values[val_id].type));
                        } else if (auto* gv = llvm::dyn_cast<llvm::GlobalVariable>(ptr)) {
                            val = ul.coerceValue(builder, val, gv->getValueType(), ul.isUnsignedType(wf.values[val_id].type));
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
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {idx, slen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
                            }
                            llvm::Value* gep = builder.CreateInBoundsGEP(lty, ptr, idx);
                            llvals[vid] = builder.CreateLoad(lty, gep);
                        } else if (auto* aty = llvm::dyn_cast<llvm::ArrayType>(sv->getType())) {
                            if (!skipBounds) {
                                llvm::Value* alen = llvm::ConstantInt::get(ul.wordIntTy(), aty->getNumElements());
                                llvm::Value* oob = builder.CreateICmpUGE(idx, alen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {idx, alen});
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
                            if (!skipBounds) {
                                llvm::Value* alen = llvm::ConstantInt::get(ul.wordIntTy(), aty->getNumElements());
                                llvm::Value* oob = builder.CreateICmpUGE(idx, alen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {idx, alen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
                            }
                            llvals[vid] = builder.CreateInBoundsGEP(aty, base, {llvm::ConstantInt::get(ul.wordIntTy(), 0), idx});
                        } else if (wv.aux_int == 2 && base) {
                            // Pointer-to-array (*[N]T): GEP directly without loading the array by value.
                            llvals[vid] = builder.CreateInBoundsGEP(lty, base, idx);
                        } else if (base && base->getType()->isStructTy()) {
                            llvm::Value* ptr = builder.CreateExtractValue(base, {0});
                            if (!skipBounds) {
                                llvm::Value* slen = ul.coerceValue(builder, builder.CreateExtractValue(base, {1}), ul.wordIntTy(), false);
                                llvm::Value* oob = builder.CreateICmpUGE(idx, slen);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "idx.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "idx.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {idx, slen});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
                            }
                            llvals[vid] = builder.CreateInBoundsGEP(lty, ptr, idx);
                        }
                        break;
                    }
                    case OpSliceCap: {
                        llvm::Value* sv = llvals[arg_of(wv, 0)];
                        llvals[vid] = builder.CreateExtractValue(sv, {2});
                        break;
                    }
                    case OpSliceMake: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        llvm::Value* lenV = ul.coerceValue(builder, llvals[arg_of(wv, 0)], i64Ty, false);
                        llvm::Value* capV = ul.coerceValue(builder, llvals[arg_of(wv, 1)], i64Ty, false);
                        llvm::Value* esz = llvm::ConstantInt::get(i64Ty, wv.aux_int > 0 ? wv.aux_int : 1);
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* tmp = eb.CreateAlloca(ul.sliceStructTy());
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_make"), {tmp, esz, lenV, capV});
                        llvals[vid] = builder.CreateLoad(ul.sliceStructTy(), tmp);
                        break;
                    }
                    case OpSliceAppend: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        llvm::Value* sv = llvals[arg_of(wv, 0)];
                        uint32_t evId = arg_of(wv, 1);
                        llvm::Value* ev = llvals[evId];
                        llvm::Value* oldLen = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
                        llvm::Value* newLen = builder.CreateAdd(oldLen, llvm::ConstantInt::get(i64Ty, 1));
                        llvm::Value* esz = llvm::ConstantInt::get(i64Ty, wv.aux_int > 0 ? wv.aux_int : 1);
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* tmp = eb.CreateAlloca(ul.sliceStructTy());
                        builder.CreateStore(sv, tmp);
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_grow"), {tmp, esz, newLen});
                        llvm::Value* grown = builder.CreateLoad(ul.sliceStructTy(), tmp);
                        llvm::Value* ptr = builder.CreateExtractValue(grown, {0});
                        llvm::Type* elemTy = (wv.type < ul.types.size()) ? ul.toLLVMType(ul.types[wv.type].elem) : ev->getType();
                        ev = ul.coerceValue(builder, ev, elemTy, ul.isUnsignedType(wf.values[evId].type));
                        llvm::Value* dst = builder.CreateInBoundsGEP(elemTy, ptr, oldLen);
                        builder.CreateStore(ev, dst);
                        llvals[vid] = grown;
                        break;
                    }
                    case OpSliceSub: {
                        llvm::Value* base = llvals[arg_of(wv, 0)];
                        llvm::Value* lo = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ul.wordIntTy(), false);
                        llvm::Value* hi = ul.coerceValue(builder, llvals[arg_of(wv, 2)], ul.wordIntTy(), false);
                        if (!base || !lo || !hi) {
                            llvals[vid] = llvm::Constant::getNullValue(lty);
                            break;
                        }
                        llvm::Value* newLen = builder.CreateSub(hi, lo);
                        llvm::Value* maxCap = (wv.arg_len >= 4 && llvals[arg_of(wv, 3)])
                            ? ul.coerceValue(builder, llvals[arg_of(wv, 3)], ul.wordIntTy(), false)
                            : nullptr;
                        if (base->getType()->isPointerTy()) {
                            // Slicing a fixed-size array or *[N]T: base is ptr, aux_int is array len.
                            llvm::Type* elemTy = (wv.type < ul.types.size()) ? ul.toLLVMType(ul.types[wv.type].elem) : llvm::Type::getInt8Ty(sess->ctx);
                            llvm::Value* newPtr = builder.CreateInBoundsGEP(elemTy, base, lo);
                            llvm::Value* oldCap = maxCap ? maxCap : llvm::ConstantInt::get(ul.wordIntTy(), wv.aux_int);
                            llvm::Value* newCap = builder.CreateSub(oldCap, lo);
                            llvm::Value* res = llvm::UndefValue::get(ul.sliceStructTy());
                            res = builder.CreateInsertValue(res, newPtr, {0});
                            res = builder.CreateInsertValue(res, newLen, {1});
                            res = builder.CreateInsertValue(res, newCap, {2});
                            llvals[vid] = res;
                        } else if (base->getType() == ul.stringStructTy()) {
                            llvm::Value* basePtr = builder.CreateExtractValue(base, {0});
                            llvm::Value* newPtr = builder.CreateInBoundsGEP(llvm::Type::getInt8Ty(sess->ctx), basePtr, lo);
                            llvm::Value* res = llvm::UndefValue::get(ul.stringStructTy());
                            res = builder.CreateInsertValue(res, newPtr, {0});
                            res = builder.CreateInsertValue(res, newLen, {1});
                            llvals[vid] = res;
                        } else if (base->getType()->isStructTy() && base->getType()->getStructNumElements() >= 3) {
                            llvm::Value* basePtr = builder.CreateExtractValue(base, {0});
                            llvm::Type* elemTy = (wv.type < ul.types.size()) ? ul.toLLVMType(ul.types[wv.type].elem) : llvm::Type::getInt8Ty(sess->ctx);
                            llvm::Value* newPtr = builder.CreateInBoundsGEP(elemTy, basePtr, lo);
                            llvm::Value* oldCap = maxCap ? maxCap : builder.CreateExtractValue(base, {2});
                            llvm::Value* newCap = builder.CreateSub(oldCap, lo);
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
                            llvals[vid] = builder.CreateExtractValue(tup, {static_cast<unsigned>(wv.aux_int)});
                        }
                        break;
                    }
                    case OpMakeClosure: {
                        llvm::Value* envPtr = llvals[arg_of(wv, 0)];
                        if (!envPtr) envPtr = llvm::ConstantPointerNull::get(ptrTy);
                        llvm::Function* fn = nullptr;
                        if (auto it = ul.funcs_by_sym.find(wv.aux_sym); it != ul.funcs_by_sym.end()) {
                            fn = it->second;
                        }
                        llvm::Value* fnVal = fn ? static_cast<llvm::Value*>(fn) : llvm::ConstantPointerNull::get(ptrTy);
                        llvm::Value* cl = llvm::UndefValue::get(ul.closureStructTy());
                        cl = builder.CreateInsertValue(cl, fnVal, {0});
                        cl = builder.CreateInsertValue(cl, envPtr, {1});
                        llvals[vid] = cl;
                        break;
                    }
                    case OpCallClosure: {
                        llvm::Value* cl = llvals[arg_of(wv, 0)];
                        if (!cl || !cl->getType()->isStructTy()) {
                            break;
                        }
                        llvm::Value* fnPtr = builder.CreateExtractValue(cl, {0});
                        llvm::Value* envPtr = builder.CreateExtractValue(cl, {1});
                        auto* fty = ul.signatureToLLVMFuncType(static_cast<uint32_t>(wv.aux_int), true);
                        std::vector<llvm::Value*> cargs;
                        cargs.push_back(envPtr);
                        uint16_t n_args = wv.arg_len >= 2 ? wv.arg_len - 2 : 0; // exclude closure + trailing mem
                        for (uint16_t k = 0; k < n_args && (k + 1) < fty->getNumParams(); k++) {
                            uint32_t aid = arg_of(wv, 1 + k);
                            llvm::Value* av = ul.coerceValue(builder, llvals[aid], fty->getParamType(k + 1), ul.isUnsignedType(wf.values[aid].type));
                            cargs.push_back(av);
                        }
                        llvm::CallInst* ci = builder.CreateCall(fty, fnPtr, cargs);
                        if (!fty->getReturnType()->isVoidTy()) llvals[vid] = ci;
                        break;
                    }
                    case OpMakeInterface: {
                        uint32_t valId = arg_of(wv, 0);
                        llvm::Value* val = llvals[valId];
                        if (wv.aux_int == -2 && val && val->getType() == ul.ifaceStructTy()) {
                            // Non-empty interface -> empty interface (any): unwrap vtable[0] -> *abi.Type.
                            llvm::Value* vt = builder.CreateExtractValue(val, {0});
                            llvm::Value* dp = builder.CreateExtractValue(val, {1});
                            llvm::Value* nonNull = builder.CreateICmpNE(vt, llvm::ConstantPointerNull::get(ptrTy));
                            auto* ldBB = llvm::BasicBlock::Create(sess->ctx, "i2e.ld", llfn);
                            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "i2e.join", llfn);
                            llvm::BasicBlock* curBB = builder.GetInsertBlock();
                            builder.CreateCondBr(nonNull, ldBB, joinBB);
                            builder.SetInsertPoint(ldBB);
                            llvm::Value* rtPtr = builder.CreateLoad(ptrTy, vt);
                            builder.CreateBr(joinBB);
                            builder.SetInsertPoint(joinBB);
                            exitBBs[bi] = joinBB;
                            auto* rtPhi = builder.CreatePHI(ptrTy, 2);
                            rtPhi->addIncoming(llvm::ConstantPointerNull::get(ptrTy), curBB);
                            rtPhi->addIncoming(rtPtr, ldBB);
                            llvm::Value* iv = llvm::UndefValue::get(ul.ifaceStructTy());
                            iv = builder.CreateInsertValue(iv, rtPhi, {0});
                            iv = builder.CreateInsertValue(iv, dp, {1});
                            llvals[vid] = iv;
                            break;
                        }
                        if (wv.aux_int == -3 && val && val->getType() == ul.ifaceStructTy()) {
                            // Non-empty interface -> narrower non-empty interface (nil-safe).
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* vt = builder.CreateExtractValue(val, {0});
                            llvm::Value* dp = builder.CreateExtractValue(val, {1});
                            std::vector<std::string> reqNames;
                            if (!wv.aux_sym.empty()) {
                                size_t pos = 0;
                                while (pos <= wv.aux_sym.size()) {
                                    size_t comma = wv.aux_sym.find(',', pos);
                                    if (comma == std::string::npos) {
                                        reqNames.push_back(wv.aux_sym.substr(pos));
                                        break;
                                    }
                                    reqNames.push_back(wv.aux_sym.substr(pos, comma - pos));
                                    pos = comma + 1;
                                }
                            }
                            llvm::Constant* reqNamesGV = llvm::ConstantPointerNull::get(ptrTy);
                            llvm::Constant* reqLensGV = llvm::ConstantPointerNull::get(ptrTy);
                            if (!reqNames.empty()) {
                                std::vector<llvm::Constant*> nptrs, nlens;
                                for (const auto& rn : reqNames) {
                                    auto* sd = llvm::ConstantDataArray::getString(sess->ctx, rn, true);
                                    auto* sgv = new llvm::GlobalVariable(mod, sd->getType(), true, llvm::GlobalValue::PrivateLinkage, sd, ".ic.m");
                                    nptrs.push_back(sgv);
                                    nlens.push_back(llvm::ConstantInt::get(i64Ty, rn.size()));
                                }
                                auto* pArrTy = llvm::ArrayType::get(ptrTy, nptrs.size());
                                reqNamesGV = new llvm::GlobalVariable(mod, pArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(pArrTy, nptrs), ".ic.names");
                                auto* lArrTy = llvm::ArrayType::get(i64Ty, nlens.size());
                                reqLensGV = new llvm::GlobalVariable(mod, lArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(lArrTy, nlens), ".ic.lens");
                            }
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* outIface = eb.CreateAlloca(ul.ifaceStructTy());
                            builder.CreateStore(llvm::Constant::getNullValue(ul.ifaceStructTy()), outIface);
                            llvm::Value* nonNull = builder.CreateICmpNE(vt, llvm::ConstantPointerNull::get(ptrTy));
                            auto* cvtBB = llvm::BasicBlock::Create(sess->ctx, "i2i.cvt", llfn);
                            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "i2i.join", llfn);
                            builder.CreateCondBr(nonNull, cvtBB, joinBB);
                            builder.SetInsertPoint(cvtBB);
                            llvm::Value* rtPtr = builder.CreateLoad(ptrTy, vt);
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_assert"), {
                                rtPtr, dp, reqNamesGV, reqLensGV,
                                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(reqNames.size())),
                                outIface,
                            });
                            builder.CreateBr(joinBB);
                            builder.SetInsertPoint(joinBB);
                            exitBBs[bi] = joinBB;
                            llvals[vid] = builder.CreateLoad(ul.ifaceStructTy(), outIface);
                            break;
                        }
                        llvm::Value* dataPtr = nullptr;
                        if (val && val->getType()->isPointerTy()) {
                            dataPtr = val;
                        } else if (val) {
                            int64_t sz = (wf.values[valId].type < ul.types.size()) ? ul.types[wf.values[valId].type].size : 8;
                            if (sz <= 0) sz = 8;
                            dataPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_alloc"),
                                {llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), sz)});
                            builder.CreateStore(val, dataPtr);
                        } else {
                            dataPtr = llvm::ConstantPointerNull::get(ptrTy);
                        }
                        llvm::Value* vtPtr = llvm::ConstantPointerNull::get(ptrTy);
                        if (wv.aux_int >= 0 && static_cast<size_t>(wv.aux_int) < ul.vtables.size() && ul.vtables[wv.aux_int]) {
                            size_t vi = static_cast<size_t>(wv.aux_int);
                            vtPtr = ul.vtables[vi];
                            if (vi < vtable_method_regs.size() && vtable_method_regs[vi].numMethods > 0) {
                                const auto& mr = vtable_method_regs[vi];
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_rtype_set_methods"), {
                                    mr.rtypePtr,
                                    mr.methodsPtr,
                                    llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), mr.numMethods),
                                });
                            }
                        }
                        llvm::Value* iv = llvm::UndefValue::get(ul.ifaceStructTy());
                        iv = builder.CreateInsertValue(iv, vtPtr, {0});
                        iv = builder.CreateInsertValue(iv, dataPtr, {1});
                        llvals[vid] = iv;
                        break;
                    }
                    case OpIfaceInvoke: {
                        uint32_t ifaceId = arg_of(wv, 0);
                        llvm::Value* iv = llvals[ifaceId];
                        llvm::Value* vtPtr = builder.CreateExtractValue(iv, {0});
                        llvm::Value* dataPtr = builder.CreateExtractValue(iv, {1});
                        llvm::Value* slotPtr = builder.CreateInBoundsGEP(
                            ptrTy, vtPtr, llvm::ConstantInt::get(ul.wordIntTy(), wv.aux_int + 1));
                        llvm::Value* fnPtr = builder.CreateLoad(ptrTy, slotPtr);
                        uint32_t sigTid = 0;
                        uint32_t ifaceTid = wf.values[ifaceId].type;
                        if (ifaceTid < ul.types.size() && wv.aux_int >= 0 &&
                            static_cast<size_t>(wv.aux_int) < ul.types[ifaceTid].fields.size()) {
                            sigTid = ul.types[ifaceTid].fields[static_cast<size_t>(wv.aux_int)].type;
                        }
                        auto* fty = ul.signatureToLLVMFuncType(sigTid, true);
                        std::vector<llvm::Value*> cargs;
                        cargs.push_back(dataPtr);
                        uint16_t n_args = wv.arg_len >= 2 ? wv.arg_len - 2 : 0;
                        for (uint16_t k = 0; k < n_args && (k + 1) < fty->getNumParams(); k++) {
                            uint32_t aid = arg_of(wv, 1 + k);
                            llvm::Value* av = ul.coerceValue(builder, llvals[aid], fty->getParamType(k + 1), ul.isUnsignedType(wf.values[aid].type));
                            cargs.push_back(av);
                        }
                        llvm::CallInst* ci = builder.CreateCall(fty, fnPtr, cargs);
                        if (!fty->getReturnType()->isVoidTy()) llvals[vid] = ci;
                        break;
                    }
                    case OpNilCheck: {
                        if ((wv.flags & FlagNonNil) != 0) break;
                        llvm::Value* p = llvals[arg_of(wv, 0)];
                        if (p && p->getType()->isPointerTy()) {
                            llvm::Value* isNull = builder.CreateICmpEQ(p, llvm::ConstantPointerNull::get(ptrTy));
                            auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "nil.trap", llfn);
                            auto* okBB = llvm::BasicBlock::Create(sess->ctx, "nil.ok", llfn);
                            builder.CreateCondBr(isNull, trapBB, okBB);
                            builder.SetInsertPoint(trapBB);
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
                            builder.CreateUnreachable();
                            builder.SetInsertPoint(okBB);
                            exitBBs[bi] = okBB;
                        }
                        break;
                    }
                    case OpMapMake: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        int64_t keyKind = 0; // 0 = int64/ptr scalar, 1 = string/bytes (struct/array/iface)
                        if (wv.type < ul.types.size()) {
                            uint32_t ktid = static_cast<uint32_t>(ul.types[wv.type].length);
                            if (ktid < ul.types.size()) {
                                uint8_t kk = ul.types[ktid].kind;
                                if (kk == TypeString || kk == TypeStruct || kk == TypeArray ||
                                    kk == TypeInterface || kk == TypeComplex64 || kk == TypeComplex128) {
                                    keyKind = 1;
                                }
                            }
                        }
                        llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_make"), {
                            llvm::ConstantInt::get(i64Ty, keyKind),
                            llvm::ConstantInt::get(i64Ty, wv.aux_int > 0 ? wv.aux_int : 8),
                        });
                        break;
                    }
                    case OpMapSet: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        llvm::Value* mp = llvals[arg_of(wv, 0)];
                        uint32_t kid = arg_of(wv, 1);
                        uint32_t vidArg = arg_of(wv, 2);
                        llvm::Value* kv = llvals[kid];
                        llvm::Value* vv = llvals[vidArg];
                        llvm::Value* slotPtr = nullptr;
                        if (kv->getType() == ul.stringStructTy()) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_set_str"), {
                                mp,
                                builder.CreateExtractValue(kv, {0}),
                                ul.coerceValue(builder, builder.CreateExtractValue(kv, {1}), i64Ty, false),
                            });
                        } else if (kv->getType()->isStructTy() || kv->getType()->isArrayTy()) {
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* ktmp = eb.CreateAlloca(kv->getType());
                            builder.CreateStore(kv, ktmp);
                            uint64_t ksz = mod.getDataLayout().getTypeAllocSize(kv->getType());
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_set_str"), {
                                mp, ktmp, llvm::ConstantInt::get(i64Ty, ksz),
                            });
                        } else {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_set_int"), {
                                mp,
                                ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(wf.values[kid].type)),
                            });
                        }
                        builder.CreateStore(vv, slotPtr);
                        break;
                    }
                    case OpMapGet: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        llvm::Value* mp = llvals[arg_of(wv, 0)];
                        uint32_t kid = arg_of(wv, 1);
                        llvm::Value* kv = llvals[kid];
                        llvm::Value* slotPtr = nullptr;
                        if (kv->getType() == ul.stringStructTy()) {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_get_str"), {
                                mp,
                                builder.CreateExtractValue(kv, {0}),
                                ul.coerceValue(builder, builder.CreateExtractValue(kv, {1}), i64Ty, false),
                            });
                        } else if (kv->getType()->isStructTy() || kv->getType()->isArrayTy()) {
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* ktmp = eb.CreateAlloca(kv->getType());
                            builder.CreateStore(kv, ktmp);
                            uint64_t ksz = mod.getDataLayout().getTypeAllocSize(kv->getType());
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_get_str"), {
                                mp, ktmp, llvm::ConstantInt::get(i64Ty, ksz),
                            });
                        } else {
                            slotPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_get_int"), {
                                mp,
                                ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(wf.values[kid].type)),
                            });
                        }
                        llvm::Type* valTy = lty;
                        bool commaOk = (wv.aux_int == 1);
                        if (commaOk && lty->isStructTy() && lty->getStructNumElements() >= 2) {
                            valTy = lty->getStructElementType(0);
                        }
                        llvm::Value* found = builder.CreateICmpNE(slotPtr, llvm::ConstantPointerNull::get(ptrTy));
                        auto* hitBB = llvm::BasicBlock::Create(sess->ctx, "map.hit", llfn);
                        auto* missBB = llvm::BasicBlock::Create(sess->ctx, "map.miss", llfn);
                        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "map.join", llfn);
                        builder.CreateCondBr(found, hitBB, missBB);
                        builder.SetInsertPoint(hitBB);
                        llvm::Value* loaded = builder.CreateLoad(valTy, slotPtr);
                        builder.CreateBr(joinBB);
                        builder.SetInsertPoint(missBB);
                        llvm::Value* zeroVal = llvm::Constant::getNullValue(valTy);
                        builder.CreateBr(joinBB);
                        builder.SetInsertPoint(joinBB);
                        exitBBs[bi] = joinBB;
                        auto* phiVal = builder.CreatePHI(valTy, 2);
                        phiVal->addIncoming(loaded, hitBB);
                        phiVal->addIncoming(zeroVal, missBB);
                        if (commaOk) {
                            llvm::Value* tup = llvm::UndefValue::get(lty);
                            tup = builder.CreateInsertValue(tup, phiVal, {0});
                            tup = builder.CreateInsertValue(tup, found, {1});
                            llvals[vid] = tup;
                        } else {
                            llvals[vid] = phiVal;
                        }
                        break;
                    }
                    case OpMapDelete: {
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        llvm::Value* mp = llvals[arg_of(wv, 0)];
                        uint32_t kid = arg_of(wv, 1);
                        llvm::Value* kv = llvals[kid];
                        if (kv->getType() == ul.stringStructTy()) {
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_del_str"), {
                                mp,
                                builder.CreateExtractValue(kv, {0}),
                                ul.coerceValue(builder, builder.CreateExtractValue(kv, {1}), i64Ty, false),
                            });
                        } else if (kv->getType()->isStructTy() || kv->getType()->isArrayTy()) {
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* ktmp = eb.CreateAlloca(kv->getType());
                            builder.CreateStore(kv, ktmp);
                            uint64_t ksz = mod.getDataLayout().getTypeAllocSize(kv->getType());
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_del_str"), {
                                mp, ktmp, llvm::ConstantInt::get(i64Ty, ksz),
                            });
                        } else {
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_del_int"), {
                                mp,
                                ul.coerceValue(builder, kv, i64Ty, ul.isUnsignedType(wf.values[kid].type)),
                            });
                        }
                        break;
                    }
                    case OpMapLen: {
                        llvm::Value* mp = llvals[arg_of(wv, 0)];
                        llvm::Value* n = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_len"), {mp});
                        llvals[vid] = ul.coerceValue(builder, n, lty, false);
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
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* tmp = eb.CreateAlloca(varg->getType());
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
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* valTmp = eb.CreateAlloca(elemTy);
                            auto* okTmp = eb.CreateAlloca(llvm::Type::getInt8Ty(sess->ctx));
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
                    case OpTypeAssert: {
                        uint32_t ivId = arg_of(wv, 0);
                        llvm::Value* iv = llvals[ivId];
                        llvm::Value* vtPtr = builder.CreateExtractValue(iv, {0});
                        llvm::Value* dataPtr = builder.CreateExtractValue(iv, {1});
                        bool commaOk = (wv.aux_sym == "ok" || wv.aux_sym.rfind("ok|", 0) == 0);
                        bool isIfaceAssert = (wv.aux_int == -1);
                        llvm::Type* targetTy = lty;
                        if (commaOk && lty->isStructTy() && lty->getStructNumElements() >= 2) {
                            targetTy = lty->getStructElementType(0);
                        }
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        uint32_t srcIfaceTid = wf.values[ivId].type;
                        bool srcIsEmpty = (srcIfaceTid < ul.types.size() && ul.types[srcIfaceTid].fields.empty());

                        if (isIfaceAssert) {
                            std::string reqList = wv.aux_sym;
                            if (reqList.rfind("ok|", 0) == 0) reqList = reqList.substr(3);
                            if (reqList.rfind("iface:", 0) == 0) reqList = reqList.substr(6);
                            std::vector<std::string> reqNames;
                            if (!reqList.empty()) {
                                size_t pos = 0;
                                while (pos <= reqList.size()) {
                                    size_t comma = reqList.find(',', pos);
                                    if (comma == std::string::npos) {
                                        reqNames.push_back(reqList.substr(pos));
                                        break;
                                    }
                                    reqNames.push_back(reqList.substr(pos, comma - pos));
                                    pos = comma + 1;
                                }
                            }
                            llvm::Constant* reqNamesGV = llvm::ConstantPointerNull::get(ptrTy);
                            llvm::Constant* reqLensGV = llvm::ConstantPointerNull::get(ptrTy);
                            if (!reqNames.empty()) {
                                std::vector<llvm::Constant*> nptrs, nlens;
                                for (size_t k = 0; k < reqNames.size(); k++) {
                                    auto* sd = llvm::ConstantDataArray::getString(sess->ctx, reqNames[k], true);
                                    auto* sgv = new llvm::GlobalVariable(mod, sd->getType(), true, llvm::GlobalValue::PrivateLinkage, sd, ".ta.m");
                                    nptrs.push_back(sgv);
                                    nlens.push_back(llvm::ConstantInt::get(i64Ty, reqNames[k].size()));
                                }
                                auto* pArrTy = llvm::ArrayType::get(ptrTy, nptrs.size());
                                reqNamesGV = new llvm::GlobalVariable(mod, pArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(pArrTy, nptrs), ".ta.names");
                                auto* lArrTy = llvm::ArrayType::get(i64Ty, nlens.size());
                                reqLensGV = new llvm::GlobalVariable(mod, lArrTy, true, llvm::GlobalValue::PrivateLinkage, llvm::ConstantArray::get(lArrTy, nlens), ".ta.lens");
                            }
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* outIface = eb.CreateAlloca(ul.ifaceStructTy());
                            builder.CreateStore(llvm::Constant::getNullValue(ul.ifaceStructTy()), outIface);
                            llvm::Value* nonNull = builder.CreateICmpNE(vtPtr, llvm::ConstantPointerNull::get(ptrTy));
                            auto* chkBB = llvm::BasicBlock::Create(sess->ctx, "ta.chk", llfn);
                            auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ta.join", llfn);
                            llvm::BasicBlock* entryBB = builder.GetInsertBlock();
                            builder.CreateCondBr(nonNull, chkBB, joinBB);

                            builder.SetInsertPoint(chkBB);
                            llvm::Value* rtypePtr = srcIsEmpty ? vtPtr : builder.CreateLoad(ptrTy, vtPtr);
                            llvm::Value* okRes = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_assert"), {
                                rtypePtr, dataPtr, reqNamesGV, reqLensGV,
                                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(reqNames.size())),
                                outIface,
                            });
                            builder.CreateBr(joinBB);

                            builder.SetInsertPoint(joinBB);
                            exitBBs[bi] = joinBB;
                            auto* okPhi = builder.CreatePHI(llvm::Type::getInt1Ty(sess->ctx), 2);
                            okPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0), entryBB);
                            okPhi->addIncoming(okRes, chkBB);
                            llvm::Value* outVal = builder.CreateLoad(ul.ifaceStructTy(), outIface);
                            if (commaOk) {
                                llvm::Value* tup = llvm::UndefValue::get(lty);
                                tup = builder.CreateInsertValue(tup, outVal, {0});
                                tup = builder.CreateInsertValue(tup, okPhi, {1});
                                llvals[vid] = tup;
                            } else {
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "ta.ok", llfn);
                                auto* panicBB = llvm::BasicBlock::Create(sess->ctx, "ta.panic", llfn);
                                builder.CreateCondBr(okPhi, okBB, panicBB);
                                builder.SetInsertPoint(panicBB);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
                                llvals[vid] = outVal;
                            }
                            break;
                        }

                        llvm::Value* nonNull = builder.CreateICmpNE(vtPtr, llvm::ConstantPointerNull::get(ptrTy));
                        auto* chkBB = llvm::BasicBlock::Create(sess->ctx, "ta.chk", llfn);
                        auto* hitBB = llvm::BasicBlock::Create(sess->ctx, "ta.hit", llfn);
                        auto* missBB = llvm::BasicBlock::Create(sess->ctx, "ta.miss", llfn);
                        auto* joinBB = llvm::BasicBlock::Create(sess->ctx, "ta.join", llfn);
                        builder.CreateCondBr(nonNull, chkBB, missBB);

                        builder.SetInsertPoint(chkBB);
                        llvm::Value* rtypePtr = srcIsEmpty ? vtPtr : builder.CreateLoad(ptrTy, vtPtr);
                        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
                        llvm::Value* hashPtr = builder.CreateStructGEP(ul.rtypeStructTy(), rtypePtr, 2);
                        llvm::Value* actualHash = builder.CreateLoad(i32Ty, hashPtr);
                        llvm::Value* match = builder.CreateICmpEQ(actualHash, llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(wv.aux_int)));
                        builder.CreateCondBr(match, hitBB, missBB);

                        builder.SetInsertPoint(hitBB);
                        llvm::Value* hitVal = targetTy->isPointerTy() ? dataPtr : builder.CreateLoad(targetTy, dataPtr);
                        builder.CreateBr(joinBB);

                        builder.SetInsertPoint(missBB);
                        if (!commaOk) {
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
                            builder.CreateUnreachable();
                        } else {
                            builder.CreateBr(joinBB);
                        }

                        builder.SetInsertPoint(joinBB);
                        exitBBs[bi] = joinBB;
                        if (commaOk) {
                            auto* valPhi = builder.CreatePHI(targetTy, 2);
                            valPhi->addIncoming(hitVal, hitBB);
                            valPhi->addIncoming(llvm::Constant::getNullValue(targetTy), missBB);
                            auto* okPhi = builder.CreatePHI(llvm::Type::getInt1Ty(sess->ctx), 2);
                            okPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 1), hitBB);
                            okPhi->addIncoming(llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0), missBB);
                            llvm::Value* tup = llvm::UndefValue::get(lty);
                            tup = builder.CreateInsertValue(tup, valPhi, {0});
                            tup = builder.CreateInsertValue(tup, okPhi, {1});
                            llvals[vid] = tup;
                        } else {
                            llvals[vid] = hitVal;
                        }
                        break;
                    }
                    case OpDeferPush: {
                        // Allocate a 768-byte panic/defer frame on the function's own stack,
                        // register it via __llgo2_panic_push, and invoke setjmp(jbuf) directly!
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* frameArrTy = llvm::ArrayType::get(llvm::Type::getInt64Ty(sess->ctx), 96);
                        panic_frame_alloca = eb.CreateAlloca(frameArrTy, nullptr, ".panic.frame");
                        llvm::Value* jbufPtr = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_push"), {panic_frame_alloca});
                        llvm::Value* sj = builder.CreateCall(ul.getOrDeclareRuntime("setjmp"), {jbufPtr});
                        llvals[vid] = ul.coerceValue(builder, sj, ul.wordIntTy(), false);
                        break;
                    }
                    case OpDeferRun: {
                        if (panic_frame_alloca) {
                            if (wv.aux_int == 0) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_pop"), {panic_frame_alloca});
                            } else if (wv.aux_int == 1) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_finish"), {panic_frame_alloca});
                            } else if (wv.aux_int == 2) {
                                llvm::Value* cl = llvals[arg_of(wv, 0)];
                                if (cl && cl->getType() == ul.closureStructTy()) {
                                    llvm::Value* codePtr = builder.CreateExtractValue(cl, {0});
                                    llvm::Value* envPtr = builder.CreateExtractValue(cl, {1});
                                    builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_defer_push"), {panic_frame_alloca, codePtr, envPtr});
                                }
                            } else if (wv.aux_int == 3) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_defer_drain"), {panic_frame_alloca});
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
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* tmp = eb.CreateAlloca(ul.ifaceStructTy());
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_recover"), {tmp});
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
                        llvm::Value* x = llvals[arg_of(wv, 0)];
                        if (wv.aux_sym == "map") {
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_clear"), {x});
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
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* tmp = eb.CreateAlloca(ul.sliceStructTy());
                        builder.CreateStore(dst, tmp);
                        builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_slice_append_slice"), {
                            tmp,
                            builder.CreateExtractValue(src, {0}),
                            ul.coerceValue(builder, builder.CreateExtractValue(src, {1}), i64Ty, false),
                            llvm::ConstantInt::get(i64Ty, wv.aux_int > 0 ? wv.aux_int : 1),
                        });
                        llvals[vid] = builder.CreateLoad(ul.sliceStructTy(), tmp);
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
                        llvm::Value* p = llvals[arg_of(wv, 0)];
                        llvm::Value* n = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ul.wordIntTy(), false);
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
                        llvm::Value* p = llvals[arg_of(wv, 0)];
                        llvm::Value* n = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ul.wordIntTy(), false);
                        llvm::Value* st = llvm::UndefValue::get(ul.stringStructTy());
                        st = builder.CreateInsertValue(st, p, {0});
                        st = builder.CreateInsertValue(st, n, {1});
                        llvals[vid] = st;
                        break;
                    }
                    case OpMapIterInit: {
                        llvm::Value* mp = llvals[arg_of(wv, 0)];
                        llvals[vid] = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_iter_init"), {mp});
                        break;
                    }
                    case OpMapIterNext: {
                        auto* st = llvm::cast<llvm::StructType>(lty);
                        llvm::Type* kTy = st->getElementType(0);
                        llvm::Type* vTy = st->getElementType(1);
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                        auto* kTmp = eb.CreateAlloca(kTy);
                        auto* vTmp = eb.CreateAlloca(vTy);
                        builder.CreateStore(llvm::Constant::getNullValue(kTy), kTmp);
                        builder.CreateStore(llvm::Constant::getNullValue(vTy), vTmp);
                        int64_t valSz = static_cast<int64_t>(mod.getDataLayout().getTypeAllocSize(vTy));
                        llvm::Value* it = llvals[arg_of(wv, 0)];
                        llvm::Value* ok = nullptr;
                        if (kTy == ul.stringStructTy()) {
                            ok = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_iter_next_str"), {it, kTmp, vTmp, llvm::ConstantInt::get(i64Ty, valSz)});
                        } else if (kTy->isStructTy() || kTy->isArrayTy()) {
                            auto* kStrTmp = eb.CreateAlloca(ul.stringStructTy());
                            builder.CreateStore(llvm::Constant::getNullValue(ul.stringStructTy()), kStrTmp);
                            ok = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_iter_next_str"), {it, kStrTmp, vTmp, llvm::ConstantInt::get(i64Ty, valSz)});
                            llvm::Value* kStr = builder.CreateLoad(ul.stringStructTy(), kStrTmp);
                            llvm::Value* kPtr = builder.CreateExtractValue(kStr, {0});
                            llvm::Value* nonNull = builder.CreateICmpNE(kPtr, llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(sess->ctx)));
                            llvm::Value* safePtr = builder.CreateSelect(builder.CreateAnd(ok, nonNull), kPtr, kTmp);
                            llvm::Value* kVal = builder.CreateLoad(kTy, safePtr);
                            builder.CreateStore(kVal, kTmp);
                        } else {
                            auto* k64Tmp = eb.CreateAlloca(i64Ty);
                            builder.CreateStore(llvm::ConstantInt::get(i64Ty, 0), k64Tmp);
                            ok = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_map_iter_next_int"), {it, k64Tmp, vTmp, llvm::ConstantInt::get(i64Ty, valSz)});
                            llvm::Value* k64 = builder.CreateLoad(i64Ty, k64Tmp);
                            builder.CreateStore(ul.coerceValue(builder, k64, kTy, false), kTmp);
                        }
                        llvm::Value* tup = llvm::UndefValue::get(st);
                        tup = builder.CreateInsertValue(tup, builder.CreateLoad(kTy, kTmp), {0});
                        tup = builder.CreateInsertValue(tup, builder.CreateLoad(vTy, vTmp), {1});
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
                                llvm::Value* denom = builder.CreateFAdd(builder.CreateFMul(br, br), builder.CreateFMul(bi, bi));
                                rr = builder.CreateFDiv(builder.CreateFAdd(builder.CreateFMul(ar, br), builder.CreateFMul(ai, bi)), denom);
                                ri = builder.CreateFDiv(builder.CreateFSub(builder.CreateFMul(ai, br), builder.CreateFMul(ar, bi)), denom);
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
                        switch (wv.op) {
                            case OpAdd: llvals[vid] = isFP ? builder.CreateFAdd(lhs, rhs) : builder.CreateAdd(lhs, rhs); break;
                            case OpSub: llvals[vid] = isFP ? builder.CreateFSub(lhs, rhs) : builder.CreateSub(lhs, rhs); break;
                            case OpMul: llvals[vid] = isFP ? builder.CreateFMul(lhs, rhs) : builder.CreateMul(lhs, rhs); break;
                            case OpDiv:
                                llvals[vid] = isFP ? builder.CreateFDiv(lhs, rhs)
                                    : (isUns ? builder.CreateUDiv(lhs, rhs) : builder.CreateSDiv(lhs, rhs));
                                break;
                            case OpRem:
                                llvals[vid] = isFP ? builder.CreateFRem(lhs, rhs)
                                    : (isUns ? builder.CreateURem(lhs, rhs) : builder.CreateSRem(lhs, rhs));
                                break;
                            case OpBitAnd: llvals[vid] = builder.CreateAnd(lhs, rhs); break;
                            case OpBitOr:  llvals[vid] = builder.CreateOr(lhs, rhs); break;
                            case OpBitXor: llvals[vid] = builder.CreateXor(lhs, rhs); break;
                            case OpShl: {
                                unsigned bw = lty->getIntegerBitWidth();
                                llvm::Value* bwV = llvm::ConstantInt::get(lty, bw);
                                llvm::Value* zeroV = llvm::ConstantInt::get(lty, 0);
                                llvm::Value* oob = builder.CreateICmpUGE(rhs, bwV);
                                llvm::Value* safeRhs = builder.CreateSelect(oob, zeroV, rhs);
                                llvm::Value* shifted = builder.CreateShl(lhs, safeRhs);
                                llvals[vid] = builder.CreateSelect(oob, zeroV, shifted);
                                break;
                            }
                            case OpShr: {
                                unsigned bw = lty->getIntegerBitWidth();
                                llvm::Value* bwV = llvm::ConstantInt::get(lty, bw);
                                llvm::Value* zeroV = llvm::ConstantInt::get(lty, 0);
                                llvm::Value* oob = builder.CreateICmpUGE(rhs, bwV);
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
                    case OpCmpEq: case OpCmpNeq: case OpCmpLt: case OpCmpLeq: case OpCmpGt: case OpCmpGeq: {
                        uint32_t lid = arg_of(wv, 0), rid = arg_of(wv, 1);
                        llvm::Value* lhs = llvals[lid];
                        llvm::Value* rhs = llvals[rid];
                        if (!lhs || !rhs) {
                            llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
                            break;
                        }
                        bool isFP = lhs->getType()->isFloatingPointTy();
                        bool isUns = ul.isUnsignedType(wf.values[lid].type);
                        if (lhs->getType() != rhs->getType()) {
                            rhs = ul.coerceValue(builder, rhs, lhs->getType(), isUns);
                        }
                        if (lhs->getType() != rhs->getType()) {
                            llvals[vid] = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
                            break;
                        }
                        if (isFP) {
                            switch (wv.op) {
                                case OpCmpEq:  llvals[vid] = builder.CreateFCmpOEQ(lhs, rhs); break;
                                case OpCmpNeq: llvals[vid] = builder.CreateFCmpUNE(lhs, rhs); break;
                                case OpCmpLt:  llvals[vid] = builder.CreateFCmpOLT(lhs, rhs); break;
                                case OpCmpLeq: llvals[vid] = builder.CreateFCmpOLE(lhs, rhs); break;
                                case OpCmpGt:  llvals[vid] = builder.CreateFCmpOGT(lhs, rhs); break;
                                case OpCmpGeq: llvals[vid] = builder.CreateFCmpOGE(lhs, rhs); break;
                            }
                        } else if (lhs->getType() == ul.stringStructTy()) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* cmp = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_string_cmp"), {
                                builder.CreateExtractValue(lhs, {0}),
                                ul.coerceValue(builder, builder.CreateExtractValue(lhs, {1}), i64Ty, false),
                                builder.CreateExtractValue(rhs, {0}),
                                ul.coerceValue(builder, builder.CreateExtractValue(rhs, {1}), i64Ty, false),
                            });
                            llvm::Value* zero = llvm::ConstantInt::get(cmp->getType(), 0);
                            switch (wv.op) {
                                case OpCmpEq:  llvals[vid] = builder.CreateICmpEQ(cmp, zero); break;
                                case OpCmpNeq: llvals[vid] = builder.CreateICmpNE(cmp, zero); break;
                                case OpCmpLt:  llvals[vid] = builder.CreateICmpSLT(cmp, zero); break;
                                case OpCmpLeq: llvals[vid] = builder.CreateICmpSLE(cmp, zero); break;
                                case OpCmpGt:  llvals[vid] = builder.CreateICmpSGT(cmp, zero); break;
                                case OpCmpGeq: llvals[vid] = builder.CreateICmpSGE(cmp, zero); break;
                            }
                        } else if (lhs->getType() == ul.sliceStructTy()) {
                            llvm::Value* lp = builder.CreateExtractValue(lhs, {0});
                            llvm::Value* rp = builder.CreateExtractValue(rhs, {0});
                            llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateICmpNE(lp, rp) : builder.CreateICmpEQ(lp, rp);
                        } else if (lhs->getType() == ul.ifaceStructTy()) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* lv = builder.CreateExtractValue(lhs, {0});
                            llvm::Value* rv = builder.CreateExtractValue(rhs, {0});
                            llvm::Value* ld = builder.CreateExtractValue(lhs, {1});
                            llvm::Value* rd = builder.CreateExtractValue(rhs, {1});
                            uint32_t ltid = wf.values[lid].type;
                            uint32_t rtid = wf.values[rid].type;
                            int64_t lEmpty = (ltid < ul.types.size() && ul.types[ltid].kind == TypeInterface && ul.types[ltid].fields.empty()) ? 1 : 0;
                            int64_t rEmpty = (rtid < ul.types.size() && ul.types[rtid].kind == TypeInterface && ul.types[rtid].fields.empty()) ? 1 : 0;
                            llvm::Value* eq = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_eq"), {
                                lv, ld, rv, rd,
                                llvm::ConstantInt::get(i64Ty, lEmpty),
                                llvm::ConstantInt::get(i64Ty, rEmpty),
                            });
                            llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
                        } else if (lhs->getType() == ul.complex64StructTy() || lhs->getType() == ul.complex128StructTy()) {
                            llvm::Value* lr = builder.CreateExtractValue(lhs, {0});
                            llvm::Value* li = builder.CreateExtractValue(lhs, {1});
                            llvm::Value* rr = builder.CreateExtractValue(rhs, {0});
                            llvm::Value* ri = builder.CreateExtractValue(rhs, {1});
                            llvm::Value* eq = builder.CreateAnd(builder.CreateFCmpOEQ(lr, rr), builder.CreateFCmpOEQ(li, ri));
                            llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
                        } else if (lhs->getType()->isStructTy() || lhs->getType()->isArrayTy()) {
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* la = eb.CreateAlloca(lhs->getType());
                            auto* ra = eb.CreateAlloca(rhs->getType());
                            builder.CreateStore(lhs, la);
                            builder.CreateStore(rhs, ra);
                            uint64_t sz = mod.getDataLayout().getTypeAllocSize(lhs->getType());
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* eqByte = builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_memequal"), {
                                la, ra, llvm::ConstantInt::get(i64Ty, sz),
                            });
                            llvm::Value* eq = builder.CreateICmpNE(eqByte, llvm::ConstantInt::get(eqByte->getType(), 0));
                            llvals[vid] = (wv.op == OpCmpNeq) ? builder.CreateNot(eq) : eq;
                        } else {
                            switch (wv.op) {
                                case OpCmpEq:  llvals[vid] = builder.CreateICmpEQ(lhs, rhs); break;
                                case OpCmpNeq: llvals[vid] = builder.CreateICmpNE(lhs, rhs); break;
                                case OpCmpLt:  llvals[vid] = isUns ? builder.CreateICmpULT(lhs, rhs) : builder.CreateICmpSLT(lhs, rhs); break;
                                case OpCmpLeq: llvals[vid] = isUns ? builder.CreateICmpULE(lhs, rhs) : builder.CreateICmpSLE(lhs, rhs); break;
                                case OpCmpGt:  llvals[vid] = isUns ? builder.CreateICmpUGT(lhs, rhs) : builder.CreateICmpSGT(lhs, rhs); break;
                                case OpCmpGeq: llvals[vid] = isUns ? builder.CreateICmpUGE(lhs, rhs) : builder.CreateICmpSGE(lhs, rhs); break;
                            }
                        }
                        break;
                    }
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
                    case OpConvert: {
                        uint32_t sid = arg_of(wv, 0);
                        llvm::Value* sv = llvals[sid];
                        if (!sv || lty->isVoidTy()) break;
                        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                        // Handle Go string <-> []byte and string <-> []rune.
                        if (sv->getType() == ul.stringStructTy() && lty == ul.sliceStructTy()) {
                            llvm::Value* p = builder.CreateExtractValue(sv, {0});
                            llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* tmp = eb.CreateAlloca(ul.sliceStructTy());
                            bool isRuneSlice = false;
                            if (wv.type < ul.types.size()) {
                                uint32_t et = ul.types[wv.type].elem;
                                if (et < ul.types.size() && ul.types[et].kind == TypeInt32) {
                                    isRuneSlice = true;
                                }
                            }
                            builder.CreateCall(ul.getOrDeclareRuntime(isRuneSlice ? "__llgo2_str_to_runes" : "__llgo2_str_to_bytes"), {tmp, p, l});
                            llvals[vid] = builder.CreateLoad(ul.sliceStructTy(), tmp);
                        } else if (sv->getType() == ul.sliceStructTy() && lty == ul.stringStructTy()) {
                            llvm::Value* p = builder.CreateExtractValue(sv, {0});
                            llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), i64Ty, false);
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* tmp = eb.CreateAlloca(ul.stringStructTy());
                            bool isRuneSlice = false;
                            uint32_t srcTid = wf.values[sid].type;
                            if (srcTid < ul.types.size()) {
                                uint32_t et = ul.types[srcTid].elem;
                                if (et < ul.types.size() && ul.types[et].kind == TypeInt32) {
                                    isRuneSlice = true;
                                }
                            }
                            builder.CreateCall(ul.getOrDeclareRuntime(isRuneSlice ? "__llgo2_runes_to_str" : "__llgo2_bytes_to_str"), {tmp, p, l});
                            llvals[vid] = builder.CreateLoad(ul.stringStructTy(), tmp);
                        } else if ((sv->getType() == ul.complex64StructTy() || sv->getType() == ul.complex128StructTy()) &&
                                   (lty == ul.complex64StructTy() || lty == ul.complex128StructTy())) {
                            auto* dstTy = llvm::cast<llvm::StructType>(lty);
                            llvm::Type* ety = dstTy->getElementType(0);
                            llvm::Value* re = ul.coerceValue(builder, builder.CreateExtractValue(sv, {0}), ety, false);
                            llvm::Value* im = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), ety, false);
                            llvm::Value* res = llvm::UndefValue::get(dstTy);
                            res = builder.CreateInsertValue(res, re, {0});
                            res = builder.CreateInsertValue(res, im, {1});
                            llvals[vid] = res;
                        } else if (sv->getType() == ul.sliceStructTy() && lty->isArrayTy()) {
                            auto* aty = llvm::cast<llvm::ArrayType>(lty);
                            uint64_t n = aty->getNumElements();
                            if (n == 0) {
                                llvals[vid] = llvm::Constant::getNullValue(lty);
                            } else {
                                llvm::Value* p = builder.CreateExtractValue(sv, {0});
                                llvm::Value* l = ul.coerceValue(builder, builder.CreateExtractValue(sv, {1}), ul.wordIntTy(), false);
                                llvm::Value* need = llvm::ConstantInt::get(ul.wordIntTy(), n);
                                llvm::Value* oob = builder.CreateICmpULT(l, need);
                                auto* trapBB = llvm::BasicBlock::Create(sess->ctx, "s2a.oob", llfn);
                                auto* okBB = llvm::BasicBlock::Create(sess->ctx, "s2a.ok", llfn);
                                builder.CreateCondBr(oob, trapBB, okBB);
                                builder.SetInsertPoint(trapBB);
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_bounds"), {need, l});
                                builder.CreateUnreachable();
                                builder.SetInsertPoint(okBB);
                                exitBBs[bi] = okBB;
                                llvals[vid] = builder.CreateLoad(lty, p);
                            }
                        } else if (sv->getType() == ul.sliceStructTy() && lty->isPointerTy()) {
                            // Go 1.17+ slice-to-array-pointer conversion: (*[N]T)(s).
                            llvals[vid] = builder.CreateExtractValue(sv, {0});
                        } else if (sv->getType()->isIntegerTy() && lty == ul.stringStructTy()) {
                            llvm::Value* r = ul.coerceValue(builder, sv, i64Ty, ul.isUnsignedType(wf.values[sid].type));
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* tmp = eb.CreateAlloca(ul.stringStructTy());
                            builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_rune_to_str"), {tmp, r});
                            llvals[vid] = builder.CreateLoad(ul.stringStructTy(), tmp);
                        } else {
                            llvals[vid] = ul.coerceValue(builder, sv, lty, ul.isUnsignedType(wf.values[sid].type));
                        }
                        break;
                    }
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
                    case OpIntrinsic: {
                        if (wv.aux_int == kBuiltinCStr && wv.arg_len >= 2) {
                            llvm::Value* sv = llvals[arg_of(wv, 0)];
                            llvals[vid] = sv->getType()->isStructTy() ? builder.CreateExtractValue(sv, {0}) : sv;
                        } else if (wv.aux_int == -1 && wv.arg_len >= 2) {
                            // Portable LLVM 22 hardware intrinsics lowered by mir/pass.Intrinsics!
                            uint32_t aid = arg_of(wv, 0);
                            llvm::Value* av = llvals[aid];
                            if (av) {
                                llvm::Intrinsic::ID intrID = llvm::Intrinsic::not_intrinsic;
                                if (wv.aux_sym == "llvm.sqrt") intrID = llvm::Intrinsic::sqrt;
                                else if (wv.aux_sym == "llvm.fabs") intrID = llvm::Intrinsic::fabs;
                                else if (wv.aux_sym == "llvm.floor") intrID = llvm::Intrinsic::floor;
                                else if (wv.aux_sym == "llvm.ceil") intrID = llvm::Intrinsic::ceil;
                                else if (wv.aux_sym == "llvm.trunc") intrID = llvm::Intrinsic::trunc;
                                else if (wv.aux_sym == "llvm.ctpop") intrID = llvm::Intrinsic::ctpop;
                                else if (wv.aux_sym == "llvm.bswap") intrID = llvm::Intrinsic::bswap;
                                else if (wv.aux_sym == "llvm.bitreverse") intrID = llvm::Intrinsic::bitreverse;
                                if (intrID != llvm::Intrinsic::not_intrinsic) {
                                    llvm::Function* intrFn = llvm::Intrinsic::getOrInsertDeclaration(&mod, intrID, {av->getType()});
                                    llvm::Value* res = builder.CreateCall(intrFn, {av});
                                    llvals[vid] = ul.coerceValue(builder, res, lty, ul.isUnsignedType(wv.type));
                                }
                            }
                        }
                        break;
                    }
                    case OpCall:
                    case OpForeignCall: {
                        // Lower LLVM memory/atomic intrinsics (including LLGo-spec `//go:linkname ... llvm.memset|memcpy|memmove`)
                        // directly to native LLVM IR instructions/intrinsics for full inlining & DSE/alias analysis.
                        uint16_t n_call_args_pre = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
                        if ((wv.aux_sym == "__llgo2_memclr" && n_call_args_pre == 2) ||
                            ((wv.aux_sym == "llvm.memset" || wv.aux_sym == "llvm.memset.p0.i64") && n_call_args_pre >= 3)) {
                            llvm::Value* dst = llvals[arg_of(wv, 0)];
                            llvm::Value* val = (wv.aux_sym == "__llgo2_memclr")
                                ? llvm::ConstantInt::get(llvm::Type::getInt8Ty(sess->ctx), 0)
                                : ul.coerceValue(builder, llvals[arg_of(wv, 1)], llvm::Type::getInt8Ty(sess->ctx), true);
                            llvm::Value* sz = ul.coerceValue(builder, llvals[arg_of(wv, wv.aux_sym == "__llgo2_memclr" ? 1 : 2)],
                                                             llvm::Type::getInt64Ty(sess->ctx), false);
                            bool isVol = false;
                            if (dst && sz) {
                                builder.CreateMemSet(dst, val, sz, llvm::MaybeAlign(1), isVol);
                            }
                            break;
                        }
                        if ((wv.aux_sym == "llvm.memmove" || wv.aux_sym == "llvm.memmove.p0.p0.i64" || wv.aux_sym == "__llgo2_memmove") && n_call_args_pre >= 3) {
                            llvm::Value* dst = llvals[arg_of(wv, 0)];
                            llvm::Value* src = llvals[arg_of(wv, 1)];
                            llvm::Value* sz = ul.coerceValue(builder, llvals[arg_of(wv, 2)], llvm::Type::getInt64Ty(sess->ctx), false);
                            if (dst && src && sz) {
                                builder.CreateMemMove(dst, llvm::MaybeAlign(1), src, llvm::MaybeAlign(1), sz);
                            }
                            break;
                        }
                        if ((wv.aux_sym == "llvm.memcpy" || wv.aux_sym == "llvm.memcpy.p0.p0.i64") && n_call_args_pre >= 3) {
                            llvm::Value* dst = llvals[arg_of(wv, 0)];
                            llvm::Value* src = llvals[arg_of(wv, 1)];
                            llvm::Value* sz = ul.coerceValue(builder, llvals[arg_of(wv, 2)], llvm::Type::getInt64Ty(sess->ctx), false);
                            if (dst && src && sz) {
                                builder.CreateMemCpy(dst, llvm::MaybeAlign(1), src, llvm::MaybeAlign(1), sz);
                            }
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_atomic_cas_ptr" && n_call_args_pre == 3) {
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            llvm::Value* oldV = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ptrTy, false);
                            llvm::Value* newV = ul.coerceValue(builder, llvals[arg_of(wv, 2)], ptrTy, false);
                            auto* cx = builder.CreateAtomicCmpXchg(
                                addr, oldV, newV, llvm::MaybeAlign(ul.ptr_size),
                                llvm::AtomicOrdering::SequentiallyConsistent,
                                llvm::AtomicOrdering::SequentiallyConsistent);
                            llvals[vid] = builder.CreateExtractValue(cx, {1});
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_atomic_store_ptr" && n_call_args_pre == 2) {
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            llvm::Value* valV = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ptrTy, false);
                            auto* st = builder.CreateStore(valV, addr);
                            st->setAlignment(llvm::Align(ul.ptr_size));
                            st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_atomic_swap_ptr" && n_call_args_pre == 2) {
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            llvm::Value* newV = ul.coerceValue(builder, llvals[arg_of(wv, 1)], ptrTy, false);
                            auto* rmw = builder.CreateAtomicRMW(
                                llvm::AtomicRMWInst::Xchg, addr, newV, llvm::MaybeAlign(ul.ptr_size),
                                llvm::AtomicOrdering::SequentiallyConsistent);
                            llvals[vid] = rmw;
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_atomic_add64" && n_call_args_pre == 2) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            llvm::Value* delta = ul.coerceValue(builder, llvals[arg_of(wv, 1)], i64Ty, false);
                            auto* old = builder.CreateAtomicRMW(
                                llvm::AtomicRMWInst::Add, addr, delta, llvm::MaybeAlign(8),
                                llvm::AtomicOrdering::SequentiallyConsistent);
                            llvals[vid] = ul.coerceValue(builder, builder.CreateAdd(old, delta), lty, false);
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_atomic_load64" && n_call_args_pre == 1) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            auto* ld = builder.CreateLoad(i64Ty, addr);
                            ld->setAlignment(llvm::Align(8));
                            ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
                            llvals[vid] = ul.coerceValue(builder, ld, lty, false);
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_mutex_trylock" && n_call_args_pre == 1) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            auto* cx = builder.CreateAtomicCmpXchg(
                                addr, llvm::ConstantInt::get(i64Ty, 0), llvm::ConstantInt::get(i64Ty, 1),
                                llvm::MaybeAlign(8), llvm::AtomicOrdering::SequentiallyConsistent,
                                llvm::AtomicOrdering::SequentiallyConsistent);
                            llvals[vid] = builder.CreateExtractValue(cx, {1});
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_mutex_unlock" && n_call_args_pre == 1) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            auto* st = builder.CreateStore(llvm::ConstantInt::get(i64Ty, 0), addr);
                            st->setAlignment(llvm::Align(8));
                            st->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_wg_add" && n_call_args_pre == 2) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            llvm::Value* delta = ul.coerceValue(builder, llvals[arg_of(wv, 1)], i64Ty, false);
                            builder.CreateAtomicRMW(
                                llvm::AtomicRMWInst::Add, addr, delta, llvm::MaybeAlign(8),
                                llvm::AtomicOrdering::SequentiallyConsistent);
                            break;
                        }
                        if (wv.aux_sym == "__llgo2_wg_is_zero" && n_call_args_pre == 1) {
                            auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
                            llvm::Value* addr = llvals[arg_of(wv, 0)];
                            auto* ld = builder.CreateLoad(i64Ty, addr);
                            ld->setAlignment(llvm::Align(8));
                            ld->setAtomic(llvm::AtomicOrdering::SequentiallyConsistent);
                            llvals[vid] = builder.CreateICmpSLE(ld, llvm::ConstantInt::get(i64Ty, 0));
                            break;
                        }
                        llvm::Function* callee = nullptr;
                        if (auto it = ul.funcs_by_sym.find(wv.aux_sym); it != ul.funcs_by_sym.end()) {
                            callee = it->second;
                        } else if (auto it2 = ul.funcs_by_goname.find(wv.aux_sym); it2 != ul.funcs_by_goname.end()) {
                            callee = it2->second;
                        } else {
                            callee = ul.getOrDeclareRuntime(wv.aux_sym);
                        }
                        if (!callee) {
                            // Unresolved builtin (e.g. panic in unreachable branch) -> trap safely.
                            if (wv.aux_sym.empty()) {
                                builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_panic_nil"));
                                break;
                            }
                            set_err(err_out, "llgo2_compile_unit: unresolved callee " + wv.aux_sym);
                            return -1;
                        }
                        uint16_t n_call_args = wv.arg_len > 0 ? wv.arg_len - 1 : 0;
                        std::vector<llvm::Value*> cargs;
                        if (wv.aux_sym == "__llgo2_println_str" && n_call_args == 1) {
                            llvm::Value* sv = llvals[arg_of(wv, 0)];
                            cargs.push_back(builder.CreateExtractValue(sv, {0}));
                            cargs.push_back(builder.CreateExtractValue(sv, {1}));
                        } else if (wv.aux_sym == "__llgo2_println_complex" && n_call_args == 1) {
                            llvm::Value* cv = llvals[arg_of(wv, 0)];
                            auto* f64Ty = llvm::Type::getDoubleTy(sess->ctx);
                            cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(cv, {0}), f64Ty, false));
                            cargs.push_back(ul.coerceValue(builder, builder.CreateExtractValue(cv, {1}), f64Ty, false));
                        } else if (wv.aux_sym == "__llgo2_str_cmp" && n_call_args == 2) {
                            llvm::Value* a = llvals[arg_of(wv, 0)];
                            llvm::Value* b = llvals[arg_of(wv, 1)];
                            cargs.push_back(builder.CreateExtractValue(a, {0}));
                            cargs.push_back(builder.CreateExtractValue(a, {1}));
                            cargs.push_back(builder.CreateExtractValue(b, {0}));
                            cargs.push_back(builder.CreateExtractValue(b, {1}));
                        } else if (wv.aux_sym == "__llgo2_utf8_next" && n_call_args == 2) {
                            // Unpack string + pos, pass &runeTmp, return {i32 rune, i64 nextPos} tuple!
                            llvm::Value* sv = llvals[arg_of(wv, 0)];
                            llvm::Value* posV = ul.coerceValue(builder, llvals[arg_of(wv, 1)], llvm::Type::getInt64Ty(sess->ctx), false);
                            llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
                            auto* runeTmp = eb.CreateAlloca(llvm::Type::getInt32Ty(sess->ctx));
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
                            break;
                        } else if ((wv.aux_sym == "__llgo2_coro_spawn" || wv.aux_sym == "__llgo2_coro_run_sync") && n_call_args == 2) {
                            llvm::Value* cl = llvals[arg_of(wv, 0)];
                            llvm::Value* fnPtr = cl->getType()->isStructTy()
                                ? builder.CreateExtractValue(cl, {0}) : cl;
                            cargs.push_back(fnPtr);
                            cargs.push_back(llvals[arg_of(wv, 1)]);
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
                                uint32_t aid = arg_of(wv, k);
                                llvm::Value* av = llvals[aid];
                                uint8_t pk = (k < csig.params.size()) ? csig.params[k].kind : PassDirect;
                                if (pk == PassIgnore) continue;
                                unsigned llArgIdx = static_cast<unsigned>(cargs.size());
                                if (pk == PassCoerce) {
                                    llvm::Type* targetTy = (llArgIdx < fty->getNumParams())
                                        ? fty->getParamType(llArgIdx)
                                        : cabiCoerceType(csig.params[k].regs);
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
                            if (wrapC) builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_enter_c"));
                            llvm::CallInst* ci = builder.CreateCall(callee, cargs);
                            if (sretSlot && sretElemTy) {
                                ci->addParamAttr(0, llvm::Attribute::getWithStructRetType(sess->ctx, sretElemTy));
                            }
                            for (const auto& bv : callByvals) {
                                ci->addParamAttr(bv.first, llvm::Attribute::getWithByValType(sess->ctx, bv.second));
                            }
                            if (wrapC) builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_exit_c"));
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
                            break;
                        } else {
                            auto* fty = callee->getFunctionType();
                            for (uint16_t k = 0; k < n_call_args && (fty->isVarArg() || k < fty->getNumParams()); k++) {
                                uint32_t aid = arg_of(wv, k);
                                llvm::Value* av = llvals[aid];
                                if (k < fty->getNumParams()) {
                                    if (!av) {
                                        av = llvm::Constant::getNullValue(fty->getParamType(k));
                                    } else {
                                        av = ul.coerceValue(builder, av, fty->getParamType(k), ul.isUnsignedType(wf.values[aid].type));
                                    }
                                }
                                cargs.push_back(av);
                            }
                            // Pad any missing fixed params with zero values.
                            while (cargs.size() < fty->getNumParams()) {
                                cargs.push_back(llvm::Constant::getNullValue(fty->getParamType(static_cast<unsigned>(cargs.size()))));
                            }
                        }
                        bool wrapC = (wv.op == OpForeignCall) && ((wv.flags & FlagCWrapSafe) != 0);
                        if (wrapC) builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_enter_c"));
                        llvm::CallInst* ci = builder.CreateCall(callee, cargs);
                        if (wrapC) builder.CreateCall(ul.getOrDeclareRuntime("__llgo2_exit_c"));
                        if (!callee->getReturnType()->isVoidTy()) llvals[vid] = ci;
                        break;
                    }
                    default:
                        break;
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
                    if (wb.ret_val != kNoValue && llvals[wb.ret_val] != nullptr && !llfn->getReturnType()->isVoidTy()) {
                        llvm::Value* rv = ul.coerceValue(
                            builder, llvals[wb.ret_val], llfn->getReturnType(),
                            ul.isUnsignedType(wf.values[wb.ret_val].type));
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
    }

    // Register every package's pointer-containing globals with the exact GC via
    // @llvm.global_ctors so stdlib globals (os.Stdout, fmt.ppFree, time.Local, ...)
    // are always rooted before main() / init() run.
    if (!gc_global_roots.empty()) {
        auto* voidTy = llvm::Type::getVoidTy(sess->ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
        auto* ctorTy = llvm::FunctionType::get(voidTy, false);
        auto* ctorFn = llvm::Function::Create(
            ctorTy, llvm::GlobalValue::InternalLinkage, "__llgo2_pkg_ctor", &mod);
        auto* cbb = llvm::BasicBlock::Create(sess->ctx, "entry", ctorFn);
        llvm::IRBuilder<> cb(cbb);
        auto* regFn = ul.getOrDeclareRuntime("__llgo2_gc_register_global");
        for (const auto& gr : gc_global_roots) {
            cb.CreateCall(regFn, {
                gr.gv,
                llvm::ConstantInt::get(i64Ty, gr.ptr_data),
                llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(gr.bitmap)),
            });
        }
        cb.CreateRetVoid();
        auto* ctorElemTy = llvm::StructType::get(sess->ctx, {i32Ty, ptrTy, ptrTy});
        auto* ctorElem = llvm::ConstantStruct::get(ctorElemTy, {
            llvm::ConstantInt::get(i32Ty, 65535),
            ctorFn,
            llvm::ConstantPointerNull::get(ptrTy),
        });
        auto* ctorArrTy = llvm::ArrayType::get(ctorElemTy, 1);
        new llvm::GlobalVariable(
            mod, ctorArrTy, false, llvm::GlobalValue::AppendingLinkage,
            llvm::ConstantArray::get(ctorArrTy, {ctorElem}), "llvm.global_ctors");
    }

    // Synthesize native C main(argc, argv) invoking all InitSyms in order then EntryMain.
    if (!entry_main.empty()) {
        auto* voidTy = llvm::Type::getVoidTy(sess->ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
        auto* mainTy = llvm::FunctionType::get(i32Ty, {i32Ty, ptrTy}, false);
        auto* cMain = llvm::Function::Create(mainTy, llvm::Function::ExternalLinkage, "main", &mod);
        auto* entryBB = llvm::BasicBlock::Create(sess->ctx, "entry", cMain);
        llvm::IRBuilder<> mb(entryBB);
        mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init"));
        mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init_args"), {cMain->getArg(0), cMain->getArg(1)});
        for (const auto& isym : init_syms) {
            llvm::Function* initFn = nullptr;
            if (auto it = ul.funcs_by_sym.find(isym); it != ul.funcs_by_sym.end()) {
                initFn = it->second;
            } else {
                initFn = llvm::Function::Create(
                    llvm::FunctionType::get(voidTy, false),
                    llvm::Function::ExternalLinkage, isym, &mod);
                ul.funcs_by_sym[isym] = initFn;
            }
            mb.CreateCall(initFn);
        }
        llvm::Function* goMain = nullptr;
        if (auto it = ul.funcs_by_sym.find(entry_main); it != ul.funcs_by_sym.end()) {
            goMain = it->second;
        } else {
            goMain = llvm::Function::Create(
                llvm::FunctionType::get(voidTy, false),
                llvm::Function::ExternalLinkage, entry_main, &mod);
        }
        if (entry_main_is_coro) {
            mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_sched_begin_main"));
        }
        mb.CreateCall(goMain);
        if (entry_main_is_coro) {
            mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_sched_run"));
        }
        mb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
    }

    if (dib) {
        dib->finalize();
    }

    std::string verifyErr;
    llvm::raw_string_ostream verifyOS(verifyErr);
    if (llvm::verifyModule(mod, &verifyOS)) {
        verifyOS.flush();
        std::string irDump;
        llvm::raw_string_ostream irOS(irDump);
        mod.print(irOS, nullptr);
        set_err(err_out, "LLVM IR verification failed: " + verifyErr + "\n" + irDump);
        return -1;
    }

    if (opts->opt_level > 0) {
        llvm::LoopAnalysisManager LAM;
        llvm::FunctionAnalysisManager FAM;
        llvm::CGSCCAnalysisManager CGAM;
        llvm::ModuleAnalysisManager MAM;

        llvm::PassBuilder PB(sess->tm.get());
        PB.registerModuleAnalyses(MAM);
        PB.registerCGSCCAnalyses(CGAM);
        PB.registerFunctionAnalyses(FAM);
        PB.registerLoopAnalyses(LAM);
        PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);

        llvm::OptimizationLevel level = llvm::OptimizationLevel::O2;
        switch (opts->opt_level) {
            case 1: level = llvm::OptimizationLevel::O1; break;
            case 2: level = llvm::OptimizationLevel::O2; break;
            case 3: level = llvm::OptimizationLevel::O3; break;
            case 4: level = llvm::OptimizationLevel::Os; break;
            case 5: level = llvm::OptimizationLevel::Oz; break;
        }
        auto MPM = PB.buildPerModuleDefaultPipeline(level);
        MPM.run(mod, MAM);
    }

    if (opts->emit_ir) {
        std::string ir;
        llvm::raw_string_ostream os(ir);
        mod.print(os, nullptr);
        os.flush();
        out->ir_text = dup_string(ir);
        out->ir_len = ir.size();
    }

    if (opts->emit_bitcode) {
        llvm::SmallVector<char, 0> bcBuf;
        llvm::raw_svector_ostream bcOS(bcBuf);
        llvm::WriteBitcodeToFile(mod, bcOS);
        out->bc_len = bcBuf.size();
        out->bc_data = static_cast<uint8_t*>(std::malloc(bcBuf.size()));
        if (out->bc_data && !bcBuf.empty()) {
            std::memcpy(out->bc_data, bcBuf.data(), bcBuf.size());
        }
    }

    if (opts->emit_object) {
        llvm::SmallVector<char, 0> objBuf;
        llvm::raw_svector_ostream objOS(objBuf);
        llvm::legacy::PassManager codegenPM;
        if (sess->tm->addPassesToEmitFile(codegenPM, objOS, nullptr, llvm::CodeGenFileType::ObjectFile)) {
            set_err(err_out, "LLVM TargetMachine cannot emit object file for " + triple_str);
            llgo2_result_free(out);
            return -1;
        }
        codegenPM.run(mod);
        out->obj_len = objBuf.size();
        out->obj_data = static_cast<uint8_t*>(std::malloc(objBuf.size()));
        if (out->obj_data && !objBuf.empty()) {
            std::memcpy(out->obj_data, objBuf.data(), objBuf.size());
        }
    }

    return 0;
}

int llgo2_compile_ll(llgo2_session* sess,
                     const char* ll_text, size_t ll_len,
                     const llgo2_compile_opts* opts,
                     llgo2_compile_result* out,
                     char** err_out) {
    if (!sess || !ll_text || !opts || !out) {
        set_err(err_out, "llgo2_compile_ll: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    llvm::SMDiagnostic smErr;
    auto mod = llvm::parseAssemblyString(llvm::StringRef(ll_text, ll_len), smErr, sess->ctx);
    if (!mod) {
        std::string msg;
        llvm::raw_string_ostream os(msg);
        smErr.print("plan9asm.ll", os);
        os.flush();
        set_err(err_out, "llgo2_compile_ll parse failed: " + msg);
        return -1;
    }
    mod->setTargetTriple(llvm::Triple(sess->triple));
    mod->setDataLayout(sess->tm->createDataLayout());

    std::string verifyErr;
    llvm::raw_string_ostream verifyOS(verifyErr);
    if (llvm::verifyModule(*mod, &verifyOS)) {
        verifyOS.flush();
        set_err(err_out, "llgo2_compile_ll verify failed: " + verifyErr);
        return -1;
    }

    if (opts->opt_level > 0) {
        llvm::LoopAnalysisManager LAM;
        llvm::FunctionAnalysisManager FAM;
        llvm::CGSCCAnalysisManager CGAM;
        llvm::ModuleAnalysisManager MAM;
        llvm::PassBuilder PB(sess->tm.get());
        PB.registerModuleAnalyses(MAM);
        PB.registerCGSCCAnalyses(CGAM);
        PB.registerFunctionAnalyses(FAM);
        PB.registerLoopAnalyses(LAM);
        PB.crossRegisterProxies(LAM, FAM, CGAM, MAM);
        llvm::OptimizationLevel level = llvm::OptimizationLevel::O2;
        switch (opts->opt_level) {
            case 1: level = llvm::OptimizationLevel::O1; break;
            case 2: level = llvm::OptimizationLevel::O2; break;
            case 3: level = llvm::OptimizationLevel::O3; break;
            case 4: level = llvm::OptimizationLevel::Os; break;
            case 5: level = llvm::OptimizationLevel::Oz; break;
        }
        auto MPM = PB.buildPerModuleDefaultPipeline(level);
        MPM.run(*mod, MAM);
    }

    if (opts->emit_ir) {
        std::string ir;
        llvm::raw_string_ostream os(ir);
        mod->print(os, nullptr);
        os.flush();
        out->ir_text = dup_string(ir);
        out->ir_len = ir.size();
    }
    if (opts->emit_bitcode) {
        llvm::SmallVector<char, 0> bcBuf;
        llvm::raw_svector_ostream bcOS(bcBuf);
        llvm::WriteBitcodeToFile(*mod, bcOS);
        out->bc_len = bcBuf.size();
        out->bc_data = static_cast<uint8_t*>(std::malloc(bcBuf.size()));
        if (out->bc_data && !bcBuf.empty()) {
            std::memcpy(out->bc_data, bcBuf.data(), bcBuf.size());
        }
    }
    if (opts->emit_object) {
        llvm::SmallVector<char, 0> objBuf;
        llvm::raw_svector_ostream objOS(objBuf);
        llvm::legacy::PassManager codegenPM;
        if (sess->tm->addPassesToEmitFile(codegenPM, objOS, nullptr, llvm::CodeGenFileType::ObjectFile)) {
            set_err(err_out, "llgo2_compile_ll: cannot emit object file for " + sess->triple);
            llgo2_result_free(out);
            return -1;
        }
        codegenPM.run(*mod);
        out->obj_len = objBuf.size();
        out->obj_data = static_cast<uint8_t*>(std::malloc(objBuf.size()));
        if (out->obj_data && !objBuf.empty()) {
            std::memcpy(out->obj_data, objBuf.data(), objBuf.size());
        }
    }
    return 0;
}

void llgo2_result_free(llgo2_compile_result* res) {
    if (!res) return;
    std::free(res->obj_data);
    std::free(res->bc_data);
    std::free(res->ir_text);
    std::memset(res, 0, sizeof(*res));
}

void llgo2_string_free(char* s) {
    std::free(s);
}

} // extern "C"
