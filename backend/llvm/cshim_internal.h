#ifndef LLGO2_CSHIM_INTERNAL_H
#define LLGO2_CSHIM_INTERNAL_H

#include "llgo2_llvm.h"

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/TargetParser/Triple.h"

namespace llvm {
class TargetMachine;
} // namespace llvm

struct llgo2_session {
    llvm::LLVMContext ctx;
    std::unique_ptr<llvm::TargetMachine> tm;
    std::string triple;
    std::string fallback_datalayout;
    uint8_t default_opt = 0;
    ~llgo2_session();
};

namespace llgo2 {

char* dup_string(const std::string& s);
void set_err(char** err_out, const std::string& msg);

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
    TypeVector = 29,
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
    OpSIMD = 87,
    OpChanSelect = 88,
};

// Synchronized 1-to-1 with mir.SIMDOp in mir/simd.go (ADR-07).
enum SimdOp : uint16_t {
    SIMDInvalid = 0,
    SIMDLoadArray = 1,
    SIMDStoreArray = 2,
    SIMDLoadSlice = 3,
    SIMDStoreSlice = 4,
    SIMDLoadPart = 5,
    SIMDStorePart = 6,
    SIMDBroadcast = 7,
    SIMDGetElem = 8,
    SIMDSetElem = 9,
    SIMDLen = 10,
    SIMDAdd = 11,
    SIMDSub = 12,
    SIMDMul = 13,
    SIMDDiv = 14,
    SIMDNeg = 15,
    SIMDAbs = 16,
    SIMDSqrt = 17,
    SIMDMin = 18,
    SIMDMax = 19,
    SIMDCeil = 20,
    SIMDFloor = 21,
    SIMDRound = 22,
    SIMDTrunc = 23,
    SIMDAddSat = 24,
    SIMDSubSat = 25,
    SIMDAverage = 26,
    SIMDMulAdd = 27,
    SIMDAddPairs = 28,
    SIMDAnd = 29,
    SIMDOr = 30,
    SIMDXor = 31,
    SIMDNot = 32,
    SIMDAndNot = 33,
    SIMDOrNot = 34,
    SIMDShiftAllLeft = 35,
    SIMDShiftAllRight = 36,
    SIMDShift = 37,
    SIMDRotateAllLeft = 38,
    SIMDRotateAllRight = 39,
    SIMDOnesCount = 40,
    SIMDLeadingZeros = 41,
    SIMDEqual = 42,
    SIMDNotEqual = 43,
    SIMDLess = 44,
    SIMDLessEqual = 45,
    SIMDGreater = 46,
    SIMDGreaterEqual = 47,
    SIMDIfElse = 48,
    SIMDMasked = 49,
    SIMDToBits = 50,
    SIMDToMask = 51,
    SIMDMaskToInt = 52,
    SIMDReduceSum = 53,
    SIMDReduceMin = 54,
    SIMDReduceMax = 55,
    SIMDBitcast = 56,
    SIMDConvert = 57,
    SIMDTruncTo = 58,
    SIMDSaturateTo = 59,
    SIMDInterleaveLo = 60,
    SIMDInterleaveHi = 61,
    SIMDInterleaveEven = 62,
    SIMDInterleaveOdd = 63,
    SIMDConcatEven = 64,
    SIMDConcatOdd = 65,
    SIMDHiToLo = 66,
    SIMDConcatShiftBytesRight = 67,
    SIMDLookupOrZero = 68,
    SIMDCarrylessMul = 69,
    SIMDMulWidenLo = 70,
    SIMDToArch = 71,
    SIMDLeadingSignBits = 72,
    SIMDShiftSaturated = 73,
    SIMDMulWidenHi = 74,
    SIMDAESEnc = 75,
    SIMDGetLo = 76,
    SIMDGetHi = 77,
    SIMDSetLo = 78,
    SIMDSetHi = 79,
};

enum MirFlags : uint32_t {
    FlagNonNil      = 1u << 0,
    FlagInBounds    = 1u << 1,
    FlagNoScan      = 1u << 2,
    FlagEscapes     = 1u << 3,
    FlagCWrapSafe   = 1u << 5,
    FlagNonBlocking = 1u << 6,
    FlagVariadicC   = 1u << 7,
    FlagIsMem       = 1u << 9,
    FlagVolatile    = 1u << 10,
    FlagStackSlice  = 1u << 11,
    FlagNoEnterC    = 1u << 12,
    FlagNoExitC     = 1u << 13,
    FlagZeroAppend    = 1u << 14,
    FlagStackBox      = 1u << 15,
    FlagZeroCopyBytes = 1u << 16,
    FlagStackAppend   = 1u << 17,
    FlagBoundedLoop   = 1u << 18,
    FlagStackMap      = 1u << 19,
};

enum MirTerm : uint8_t {
    TermInvalid = 0,
    TermJump = 1,
    TermBranch = 2,
    TermReturn = 3,
    TermUnreachable = 4,
};

// Synchronized with directive/intrinsics.go BuiltinOp (ADR-05 minimal set).
constexpr int64_t kBuiltinCStr        = 1;
constexpr int64_t kBuiltinAlloca      = 2;
constexpr int64_t kBuiltinAllocaCStr  = 3;
constexpr int64_t kBuiltinAllocaCStrs = 4;
constexpr int64_t kBuiltinFuncAddr    = 5;
constexpr int64_t kBuiltinFuncPCABI0  = 6;
constexpr int64_t kBuiltinAsm         = 7;
constexpr int64_t kBuiltinSyscall     = 8;
constexpr int64_t kBuiltinKeepAlive   = 9;
constexpr int64_t kBuiltinNoEscape    = 10;
constexpr int64_t kBuiltinUnreachable = 11;
constexpr int64_t kBuiltinSkip        = 12;
constexpr int64_t kBuiltinPyStr       = 13;
constexpr int64_t kBuiltinPyList      = 14;
constexpr int64_t kBuiltinPyTuple     = 15;
constexpr int64_t kBuiltinAdvance     = 16;
constexpr int64_t kBuiltinIndex       = 17;
constexpr int64_t kBuiltinAllocCStr     = 18;
constexpr int64_t kBuiltinString        = 19;
constexpr int64_t kBuiltinStringData    = 20;
constexpr int64_t kBuiltinAllocaNew     = 21;
constexpr int64_t kBuiltinStackSave     = 22;
constexpr int64_t kBuiltinDeferData     = 23;
constexpr int64_t kBuiltinSigjmpbuf     = 24;
constexpr int64_t kBuiltinSigsetjmp     = 25;
constexpr int64_t kBuiltinSiglongjmp    = 26;
constexpr int64_t kBuiltinSetjmp        = 27;
constexpr int64_t kBuiltinLongjmp       = 28;
constexpr int64_t kBuiltinAtomicLoad    = 29;
constexpr int64_t kBuiltinAtomicStore   = 30;
constexpr int64_t kBuiltinAtomicAdd     = 31;
constexpr int64_t kBuiltinAtomicSub     = 32;
constexpr int64_t kBuiltinAtomicAnd     = 33;
constexpr int64_t kBuiltinAtomicNand    = 34;
constexpr int64_t kBuiltinAtomicOr      = 35;
constexpr int64_t kBuiltinAtomicXor     = 36;
constexpr int64_t kBuiltinAtomicMax     = 37;
constexpr int64_t kBuiltinAtomicMin     = 38;
constexpr int64_t kBuiltinAtomicUMax    = 39;
constexpr int64_t kBuiltinAtomicUMin    = 40;
constexpr int64_t kBuiltinAtomicXchg    = 41;
constexpr int64_t kBuiltinAtomicCmpXchg = 42;
constexpr uint32_t kNoValue = ~uint32_t(0);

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
    uint64_t u64() {
        if (!ok || pos + 8 > len) { ok = false; return 0; }
        uint64_t v; std::memcpy(&v, data + pos, 8); pos += 8; return v;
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
    uint8_t call_conv = 0;
    std::string name;
    int64_t size = 0;
    int64_t align = 1;
    uint32_t key = 0;
    uint32_t elem = 0;
    int64_t length = 0;
    int64_t ptr_data = 0;
    uint64_t bitmap = 0;
    std::vector<WireField> fields;
    std::vector<std::string> methods;
    std::vector<uint32_t> method_types;
};

enum CabiCallConv : uint8_t {
    CallConvGo = 0,
    CallConvC = 1,
    CallConvStdcall = 2,
    CallConvIntrinsic = 3,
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
    bool has_closure_env = false;
    bool available_externally = false;
    bool no_inline = false;
    bool no_normal_safepoint = false;
    bool is_coro = false;
    bool is_coro_resume = false;
    bool is_coro_cold = false;
    std::string target_features;
    std::string wasm_import_module;
    std::string wasm_import_name;
    std::string wasm_export_name;
    uint8_t ret_kind = RetVoid;
    std::vector<uint8_t> ret_regs;
    std::vector<WireParamABI> params_abi;
    std::vector<uint32_t> param_types;
    std::vector<uint32_t> result_types;
    uint64_t no_escape_mask = 0;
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

// Synchronized with TargetCaps in backend/wire/wire.go.
enum TargetCaps : uint32_t {
    CapWasm           = 1u << 0,
    CapEmbedded       = 1u << 1,
    CapWindows        = 1u << 2,
    CapDarwin         = 1u << 3,
    CapLinux          = 1u << 4,
    CapMachO          = 1u << 5,
    CapELF            = 1u << 6,
    CapAArch64        = 1u << 7,
    CapX86_64         = 1u << 8,
    CapX86_32         = 1u << 9,
    CapDwarfEH        = 1u << 10,
    CapSysVAmd64      = 1u << 11,
    CapPreserveMostCC = 1u << 12,
    CapNativeGoGC     = 1u << 13,
};

// Synchronized with FuncFlags in backend/wire/wire.go.
enum FuncFlags : uint32_t {
    FuncFlagPkgInit       = 1u << 0,
    FuncFlagStartupSec    = 1u << 1,
    FuncFlagLinkOnceODR   = 1u << 2,
    FuncFlagCoroEntryWrap = 1u << 3,
    FuncFlagCoroWrapper   = 1u << 4,
    FuncFlagTailWrapper   = 1u << 5,
    FuncFlagDeferFwdWrap  = 1u << 6,
    FuncFlagDeferRecover  = 1u << 7,
    FuncFlagIfaceWrapper  = 1u << 8,
    FuncFlagPromotedIface = 1u << 9,
    FuncFlagCompactCoro   = 1u << 10,
    FuncFlagCoroBridge    = 1u << 11,
    FuncFlagCoroAux       = 1u << 12,
    FuncFlagInitLike      = 1u << 13,
};

struct WireFunc {
    std::string name;
    uint32_t line = 0;
    uint32_t decl_flags = 0;
    std::vector<WireValue> values;
    std::vector<uint32_t> args;
    std::vector<WireBlock> blocks;
};

struct RTypeMethodsReg {
    llvm::Constant* rtypePtr = nullptr;
    llvm::Constant* methodsPtr = nullptr;
    int64_t numMethods = 0;
};

struct RttiBuilder;

struct UnitLowering {
    llvm::LLVMContext& ctx;
    llvm::Module& mod;
    uint32_t ptr_size = 8;
    uint32_t word_size = 8;
    uint32_t caps = 0;
    bool is_wasm = false;
    bool is_embedded = false;
    uint8_t goroot_minor = 27;
    std::unique_ptr<RttiBuilder> rtti;
    std::vector<WireType> types;

    UnitLowering(llvm::LLVMContext& c, llvm::Module& m, uint32_t ps, uint32_t ws, uint32_t tc);
    ~UnitLowering();

    bool hasCap(uint32_t c) const { return (caps & c) != 0; }
    bool isWasm() const { return hasCap(CapWasm); }
    bool isEmbedded() const { return hasCap(CapEmbedded); }
    bool isWindows() const { return hasCap(CapWindows); }
    bool isDarwin() const { return hasCap(CapDarwin); }
    bool isLinux() const { return hasCap(CapLinux); }
    bool isMachO() const { return hasCap(CapMachO); }
    bool isELF() const { return hasCap(CapELF); }
    bool isAArch64() const { return hasCap(CapAArch64); }
    bool isX86_64() const { return hasCap(CapX86_64); }
    bool isX86_32() const { return hasCap(CapX86_32); }
    bool useDwarfEH() const { return hasCap(CapDwarfEH); }
    bool isSysVAmd64() const { return hasCap(CapSysVAmd64); }
    bool usePreserveMostCC() const { return hasCap(CapPreserveMostCC); }
    bool isNativeGoGC() const { return hasCap(CapNativeGoGC); }
    bool useSwiftSelf() const { return !isWasm() && !isEmbedded(); }
    const char* setjmpSym() const {
        if (isWindows()) return "__llgo2_setjmp";
        if (isWasm()) return "setjmp";
        return "_setjmp";
    }
    std::vector<llvm::Type*> llvm_types;
    std::unordered_map<std::string, llvm::Function*> funcs_by_sym;
    std::unordered_map<std::string, llvm::Function*> funcs_by_goname;
    std::unordered_map<std::string, WireCABISig> cabi_by_sym;
    std::unordered_map<std::string, llvm::GlobalVariable*> globals_by_sym;
    std::unordered_map<std::string, llvm::Constant*> rtypes_by_canon;
    std::unordered_map<uint32_t, llvm::Constant*> rtype_by_tid;
    std::unordered_map<std::string, llvm::Constant*> rtype_by_canon_sym;
    uint32_t rtype_seq = 0;
    std::unordered_map<llvm::Constant*, llvm::Constant*> ptr_elem_by_rtype;
    std::vector<std::pair<llvm::Constant*, llvm::Constant*>> ptr_rtype_regs;
    std::vector<llvm::Constant*> typelink_regs;
    std::vector<std::pair<llvm::Constant*, llvm::Constant*>> typeoff_regs;
    std::vector<RTypeMethodsReg> method_rtype_regs;
    std::vector<llvm::Constant*> vtables;
    llvm::StructType* go_string_ty = nullptr;
    llvm::StructType* go_slice_ty = nullptr;
    llvm::StructType* go_iface_ty = nullptr;
    llvm::StructType* go_rtype_ty = nullptr;
    llvm::StructType* go_rtype_meta_ty = nullptr;
    llvm::StructType* go_sfield_ty = nullptr;
    llvm::StructType* go_rmethod_ty = nullptr;
    llvm::StructType* go_complex64_ty = nullptr;
    llvm::StructType* go_complex128_ty = nullptr;


    llvm::StructType* complex64StructTy();
    llvm::StructType* complex128StructTy();
    llvm::StructType* rmethodStructTy();
    llvm::StructType* rtypeMetaStructTy();
    llvm::StructType* abiStructFieldTy();
    llvm::StructType* rtypeStructTy();
    static uint8_t toGoABIKind(uint8_t hirKind);
    llvm::Type* wordIntTy();
    llvm::StructType* stringStructTy();
    llvm::StructType* sliceStructTy();
    llvm::StructType* ifaceStructTy();
    llvm::FunctionType* signatureToLLVMFuncType(
        uint32_t sigTid, bool withLeadingPtr, llvm::Type** outSRetTy = nullptr,
        std::vector<llvm::Type*>* outIndirectParamTys = nullptr);
    bool isUnsignedType(uint32_t tid) const;
    llvm::Type* toLLVMType(uint32_t tid);
    llvm::Function* getOrDeclareRuntime(const std::string& sym);
    llvm::GlobalVariable* getPreemptFlag();
    llvm::GlobalVariable* getGcStwFlag();
    llvm::GlobalVariable* getOrDeclareTlsMState();
    llvm::GlobalVariable* getOrDeclareWBEnabled();
    llvm::Value* coerceValue(llvm::IRBuilder<>& builder, llvm::Value* v, llvm::Type* dstTy, bool isUnsigned);
};

struct GlobalRootInfo {
    llvm::GlobalVariable* gv = nullptr;
    int64_t ptr_data = 0;
    uint64_t bitmap = 0;
};

void session_set_module_layout(llgo2_session* sess, llvm::Module& mod, const std::string& triple_str);
void run_guarded_wpd(llvm::Module& M,
                     const std::unordered_map<std::string, std::vector<std::string>>& wpdMap,
                     bool allowExternalLinkOnce = true);
int optimize_and_emit(llgo2_session* sess,
                      llvm::Module& mod,
                      const std::string& triple_str,
                      const llgo2_compile_opts* opts,
                      llgo2_compile_result* out,
                      bool dump_ir_on_verify_err,
                      char** err_out);

void decode_rtti_and_vtables(llgo2_session* sess,
                             llvm::Module& mod,
                             UnitLowering& ul,
                             WireReader& r,
                             std::vector<RTypeMethodsReg>& vtable_method_regs);

llvm::Constant* emit_or_get_rtype(llgo2_session* sess,
                                  llvm::Module& mod,
                                  UnitLowering& ul,
                                  uint32_t tid);

llvm::Value* emit_simd_op(
    llgo2_session* sess,
    llvm::Module& mod,
    llvm::IRBuilder<>& builder,
    UnitLowering& ul,
    llvm::Function* llfn,
    llvm::BasicBlock*& curExitBB,
    uint16_t sop,
    int64_t imm,
    uint32_t flags,
    const std::string& sym,
    llvm::ArrayRef<llvm::Value*> args,
    llvm::ArrayRef<uint32_t> argTids,
    llvm::Type* retTy,
    uint32_t retTid,
    std::string* errOut);

void emit_module_epilogue(llgo2_session* sess,
                          llvm::Module& mod,
                          UnitLowering& ul,
                          const std::vector<GlobalRootInfo>& gc_global_roots,
                          const std::string& entry_main,
                          bool entry_main_is_coro,
                          uint8_t rt_init_flags,
                          bool has_pgo_gen,
                          const std::vector<std::string>& init_syms);

// Shared utility helpers for MIR-to-LLVM emission modules.
static constexpr uint64_t kGoSRetThresholdBytes = 128;
static constexpr uint64_t kGoIndirectParamThresholdBytes = 256;

inline void count_sysv_amd64_ret_regs(const llvm::DataLayout& dl, llvm::Type* ty,
                                      uint32_t& iregs, uint32_t& fregs, bool& force_sret) {
    if (!ty || ty->isVoidTy() || force_sret) return;
    if (ty->isSized() && dl.getTypeAllocSize(ty) == 0) return;
    if (ty->isFloatingPointTy()) {
        if (ty->isFloatTy() || ty->isDoubleTy()) {
            fregs++;
        } else {
            force_sret = true;
        }
        return;
    }
    if (ty->isPointerTy()) {
        iregs++;
        return;
    }
    if (ty->isIntegerTy()) {
        uint32_t bits = ty->getIntegerBitWidth();
        if (bits == 0) return;
        uint32_t words = (bits + 63u) / 64u;
        if (words > 2u) { force_sret = true; return; }
        iregs += words;
        return;
    }
    if (auto* st = llvm::dyn_cast<llvm::StructType>(ty)) {
        for (unsigned i = 0; i < st->getNumElements(); i++) {
            count_sysv_amd64_ret_regs(dl, st->getElementType(i), iregs, fregs, force_sret);
            if (force_sret) return;
        }
        return;
    }
    if (auto* at = llvm::dyn_cast<llvm::ArrayType>(ty)) {
        uint64_t n = at->getNumElements();
        if (n == 0) return;
        if (n == 1) {
            count_sysv_amd64_ret_regs(dl, at->getElementType(), iregs, fregs, force_sret);
            return;
        }
        force_sret = true;
        return;
    }
    force_sret = true;
}

inline bool go_type_uses_sret_impl(const llvm::DataLayout& dl, bool isSysVAmd64, llvm::Type* ty) {
    if (ty == nullptr || !ty->isAggregateType() || !ty->isSized()) return false;
    if (dl.getTypeAllocSize(ty) > kGoSRetThresholdBytes) return true;
    if (isSysVAmd64) {
        uint32_t iregs = 0, fregs = 0;
        bool force_sret = false;
        count_sysv_amd64_ret_regs(dl, ty, iregs, fregs, force_sret);
        if (force_sret || iregs > 3u || fregs > 2u) return true;
    }
    return false;
}

inline bool go_type_uses_sret(const UnitLowering& ul, llvm::Type* ty) {
    bool isAmd64 = ul.mod.getTargetTriple().getArch() == llvm::Triple::x86_64;
    return go_type_uses_sret_impl(ul.mod.getDataLayout(), isAmd64, ty);
}

inline bool go_type_uses_sret(const llvm::Module& mod, llvm::Type* ty) {
    bool isAmd64 = mod.getTargetTriple().getArch() == llvm::Triple::x86_64;
    return go_type_uses_sret_impl(mod.getDataLayout(), isAmd64, ty);
}

inline bool go_type_uses_indirect_param(const llvm::Module& mod, llvm::Type* ty) {
    return ty != nullptr && ty->isAggregateType() && ty->isSized() &&
           mod.getDataLayout().getTypeAllocSize(ty) > kGoIndirectParamThresholdBytes;
}

inline uint64_t fnv1a64(llvm::StringRef s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

inline bool is_native_64bit_opt_target(const llvm::Triple& triple) {
    return !triple.isWasm() &&
           triple.getArch() != llvm::Triple::avr &&
           triple.getArch() != llvm::Triple::xtensa &&
           !triple.isThumb() &&
           triple.isArch64Bit();
}

inline const char* default_cpu_for_triple(const llvm::Triple& triple) {
    return (triple.isOSDarwin() && triple.isAArch64()) ? "apple-m1" : "generic";
}

llvm::Type* cabi_coerce_type(llvm::LLVMContext& ctx, const std::vector<uint8_t>& regs);
std::string split_qual_name(const std::string& raw, std::string& pkgOut);
std::string bare_field_name(const std::string& raw);
bool is_blank_field_name(const std::string& raw);
std::string strip_local_tags(const std::string& s);
std::string short_pkg_display_name(const std::string& full);
const char* primitive_type_name(uint8_t hirKind);
std::string type_display_name(const UnitLowering& ul, uint32_t tid, int depth = 0,
                              int maxDepth = 256, const char* fallback = "");
bool is_named_type(const UnitLowering& ul, uint32_t tid);
bool str_ends_with(const std::string& s, const char* suf);

struct FuncEmitCtx {
    llgo2_session* sess;
    llvm::Module& mod;
    UnitLowering& ul;
    const llgo2_compile_opts* opts;
    const WireFunc& wf;
    llvm::Function* llfn;
    llvm::IRBuilder<>& builder;
    llvm::PointerType* ptrTy;
    std::vector<llvm::Value*>& llvals;
    std::vector<llvm::BasicBlock*>& exitBBs;
    std::vector<bool>& elidedCopyLoad;
    std::vector<uint32_t>& callSRetDst;
    std::vector<llvm::Value*>& callSRetSlot;
    std::vector<bool>& sretNeedsVal;
    std::vector<uint32_t>& valDataUseCount;
    std::vector<RTypeMethodsReg>& vtable_method_regs;
    std::unordered_map<std::string, llvm::Constant*>& cstrDedupCache;
    llvm::BasicBlock* eh_lpad_bb;
    bool coro_has_defer;
    bool is_coro_fn;
    bool is_resume_fn;
    bool is_defer_fwd_wrapper;
    bool is_coro_entry_wrapper = false;
    bool is_tail_wrapper = false;
    bool use_dwarf_eh = false;
    llvm::AllocaInst* panic_frame_alloca = nullptr;
    llvm::AllocaInst* eh_catch_slot = nullptr;
    llvm::AllocaInst* eh_dyn_list = nullptr;
    uint32_t coro_unwind_blk = kNoValue;
    llvm::Value* active_c_m_state = nullptr;
    uint32_t bi = 0;
    llvm::BasicBlock* eh_body_bb = nullptr;
    llvm::BasicBlock* eh_unwind_bb = nullptr;
    llvm::Value* cached_tls_entry = nullptr;
    llvm::Value* cached_tls_ptr = nullptr;
    llvm::BasicBlock* cached_tls_bb = nullptr;
    llvm::Value* dstack_frame_val = nullptr;

    uint32_t arg_of(const WireValue& wv, uint16_t idx) const {
        return wf.args[wv.arg_off + idx];
    }
    llvm::AllocaInst* getScratchAlloca(llvm::Type* ty, int /*slot*/ = 0) const {
        llvm::IRBuilder<> eb(&llfn->getEntryBlock(), llfn->getEntryBlock().begin());
        return eb.CreateAlloca(ty);
    }
    llvm::Value* tryGetExistingTlsPtr();
    llvm::Value* getTlsPtr();
    llvm::Constant* getOrMakeCStrGV(const std::string& s, const char* pfx);
    void emitEnterC(uint32_t cflags);
    void emitExitC(uint32_t cflags);
};

void emit_make_interface(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv);
void emit_iface_invoke(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, const WireBlock& wb);
void emit_type_assert(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty);
void emit_cmp_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv);
void emit_convert_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty);
bool emit_intrinsic_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty, char** err_out);
bool emit_call_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty, char** err_out);
void emit_ensure_py_init(FuncEmitCtx& fctx);
llvm::Value* emit_py_lazy_lookup(FuncEmitCtx& fctx, const std::string& sym, bool returnVarGV);
void emit_trap_if(FuncEmitCtx& fctx, llvm::Value* cond, const char* trapSym,
                  llvm::ArrayRef<llvm::Value*> args, const char* bbPrefix);
bool is_direct_iface_type(const UnitLowering& ul, uint32_t tid, int depth = 0);
llvm::Value* marshal_go_call_arg(FuncEmitCtx& fctx, uint32_t aid, llvm::Type* expectedParamTy, llvm::Type* indirectOrigTy = nullptr);
bool emit_container_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv, llvm::Type* lty);
void emit_eh_prolog(FuncEmitCtx& fctx, llvm::DILocation* fnLoc, const std::vector<llvm::BasicBlock*>& entryBBs,
                    bool has_defer_push, bool has_dyn_defer);
void emit_eh_op(FuncEmitCtx& fctx, uint32_t vid, const WireValue& wv);
void emit_coro_sjlj_entry(FuncEmitCtx& fctx, const std::vector<llvm::BasicBlock*>& entryBBs);
void finalize_dwarf_eh_invokes(llvm::Function* llfn, llvm::BasicBlock* eh_lpad_bb,
                               llvm::BasicBlock* eh_body_bb = nullptr,
                               llvm::BasicBlock* eh_unwind_bb = nullptr,
                               llvm::AllocaInst* eh_catch_slot = nullptr);
void finalize_sjlj_volatile_allocas(llvm::Function* llfn,
                                    llvm::AllocaInst* panic_frame_alloca,
                                    llvm::BasicBlock* eh_unwind_bb = nullptr);

// Hybrid Yuasa+Dijkstra write-barrier helpers (native GoGC targets only; no-op on Wasm/Embedded).
void emit_wb_ptr_before(FuncEmitCtx& fctx, llvm::Value* slotPtr, llvm::Value* newVal);
void emit_wb_store(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* val, bool isVolatile);
void emit_wb_memmove(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* srcPtr, llvm::Value* byteLen);
void emit_wb_memset_zero(FuncEmitCtx& fctx, llvm::Value* dstPtr, llvm::Value* byteLen);

// Exact GC pointer bitmap & element descriptor helpers (>512 B structs & typed slices).
llvm::Constant* emit_or_get_gcdata(llgo2_session* sess, llvm::Module& mod, UnitLowering& ul, uint32_t tid);
llvm::Constant* emit_or_get_gc_elem_desc(llgo2_session* sess, llvm::Module& mod, UnitLowering& ul, uint32_t elemTid);
bool slice_elem_needs_typed_gc(const UnitLowering& ul, uint32_t elemTid);
llvm::Value* emit_gc_alloc_for_type(FuncEmitCtx& fctx, uint32_t tid, int64_t allocSize, int64_t ptrData, uint64_t bitmap);

void run_cold_branch_hinting(llvm::Module& mod);
void run_lower_nosuspend_guards(llvm::Module& mod, bool inlineRemaining = true);
void run_post_inline_heap_to_stack(llvm::Module& mod);
void run_inline_tlab_alloc(llvm::Module& mod, bool aggressive = false);
void run_interpreter_switch_threading(llvm::Module& mod);
void run_late_lower_gc_frame(llvm::Module& mod);

// Returns the tagged `&__llgo2_tls` argument of a `$coro` function.
// After LLVM optimization (e.g. ThinLTO / DeadArgumentElimination), set
// requireLiveUse=true so an argument whose uses were eliminated (and thus may
// have been replaced with `poison` at call sites) is never revived.
inline llvm::Argument* findCoroTlsArg(llvm::Function& F, bool requireLiveUse) {
    if (!F.hasFnAttribute("llgo2-coro")) return nullptr;
    for (unsigned i = 0, e = F.arg_size(); i < e; ++i) {
        if (F.hasParamAttribute(i, "llgo2-tls")) {
            llvm::Argument* arg = F.getArg(i);
            if (!arg->getType()->isPointerTy()) return nullptr;
            if (requireLiveUse && arg->use_empty()) return nullptr;
            return arg;
        }
    }
    return nullptr;
}

} // namespace llgo2

#endif // LLGO2_CSHIM_INTERNAL_H
