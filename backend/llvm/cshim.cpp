#include "llgo2_llvm.h"

#include <cstring>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "llvm/ADT/SmallVector.h"
#include "llvm/Bitcode/BitcodeWriter.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/LegacyPassManager.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Verifier.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Passes/OptimizationLevel.h"
#include "llvm/Passes/PassBuilder.h"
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
};

enum MirFlags : uint32_t {
    FlagCWrapSafe   = 1u << 5,
    FlagNonBlocking = 1u << 6,
    FlagVariadicC   = 1u << 7,
    FlagIsMem       = 1u << 9,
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
};

struct WireType {
    uint8_t kind = 0;
    int64_t size = 0;
    int64_t align = 1;
    uint32_t elem = 0;
    int64_t length = 0;
    std::vector<WireField> fields;
};

struct WireDecl {
    std::string sym;
    std::string go_name;
    uint8_t link_ns = 0;
    bool variadic_c = false;
    bool is_external = false;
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
    std::unordered_map<std::string, llvm::GlobalVariable*> globals_by_sym;
    llvm::StructType* go_string_ty = nullptr;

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
            case TypeString: res = stringStructTy(); break;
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
            case TypeStruct: {
                auto* st = llvm::StructType::create(ctx, "llgo2.struct." + std::to_string(tid));
                llvm_types[tid] = st; // Pre-register before recursing fields.
                std::vector<llvm::Type*> fts;
                fts.reserve(t.fields.size());
                for (const auto& f : t.fields) {
                    fts.push_back(toLLVMType(f.type));
                }
                st->setBody(fts, false);
                return st;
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
            sym == "__llgo2_panic_nil") {
            ft = llvm::FunctionType::get(voidTy, false);
        } else if (sym == "__llgo2_alloc") {
            ft = llvm::FunctionType::get(ptrTy, {i64Ty}, false);
        } else if (sym == "__llgo2_str_concat") {
            ft = llvm::FunctionType::get(stringStructTy(), {ptrTy, i64Ty, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_str_eq") {
            ft = llvm::FunctionType::get(i1Ty, {ptrTy, i64Ty, ptrTy, i64Ty}, false);
        } else if (sym == "__llgo2_panic_bounds") {
            ft = llvm::FunctionType::get(voidTy, {i64Ty, i64Ty}, false);
        } else if (sym == "__llgo2_println_int" || sym == "__llgo2_println_uint") {
            ft = llvm::FunctionType::get(voidTy, {i64Ty}, false);
        } else if (sym == "__llgo2_println_bool") {
            ft = llvm::FunctionType::get(voidTy, {i1Ty}, false);
        } else if (sym == "__llgo2_println_float") {
            ft = llvm::FunctionType::get(voidTy, {f64Ty}, false);
        } else if (sym == "__llgo2_println_str") {
            ft = llvm::FunctionType::get(voidTy, {ptrTy, i64Ty}, false);
        }
        if (!ft) return nullptr;
        auto* fn = llvm::Function::Create(ft, llvm::Function::ExternalLinkage, sym, &mod);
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
    if (mir_len < 12 || std::memcmp(mir_buf, "LL2MIR\x00\x02", 8) != 0) {
        set_err(err_out, "llgo2_compile_unit: invalid Low-MIR wire magic");
        return -1;
    }
    r.pos = 8;
    if (r.u32() != 2) {
        set_err(err_out, "llgo2_compile_unit: unsupported wire version");
        return -1;
    }
    std::string pkg_path = r.str();
    std::string triple_str = r.str();
    uint32_t ptr_size = r.u32();
    uint32_t word_size = r.u32();
    std::string entry_main = r.str();
    uint32_t n_inits = r.u32();
    std::vector<std::string> init_syms(n_inits);
    for (uint32_t i = 0; i < n_inits; i++) init_syms[i] = r.str();

    llvm::Module mod(pkg_path, sess->ctx);
    mod.setTargetTriple(llvm::Triple(triple_str));
    mod.setDataLayout(sess->tm->createDataLayout());

    UnitLowering ul{sess->ctx, mod, ptr_size, word_size};

    // 1. Decode types.
    uint32_t n_types = r.u32();
    ul.types.resize(n_types);
    for (uint32_t i = 0; i < n_types; i++) {
        ul.types[i].kind = r.u8();
        ul.types[i].size = r.i64();
        ul.types[i].align = r.i64();
        ul.types[i].elem = r.u32();
        ul.types[i].length = r.i64();
        uint32_t nf = r.u32();
        ul.types[i].fields.resize(nf);
        for (uint32_t j = 0; j < nf; j++) {
            ul.types[i].fields[j].type = r.u32();
            ul.types[i].fields[j].offset = r.i64();
        }
    }

    // 2. Decode & declare globals.
    uint32_t n_globals = r.u32();
    for (uint32_t i = 0; i < n_globals; i++) {
        std::string gsym = r.str();
        uint32_t gtid = r.u32();
        bool is_ext = r.u8() != 0;
        llvm::Type* gty = ul.toLLVMType(gtid);
        llvm::Constant* init = is_ext ? nullptr : llvm::Constant::getNullValue(gty);
        auto* gv = new llvm::GlobalVariable(
            mod, gty, false, llvm::GlobalValue::ExternalLinkage, init, gsym);
        ul.globals_by_sym[gsym] = gv;
    }

    // 3. Decode & declare functions.
    uint32_t n_decls = r.u32();
    for (uint32_t i = 0; i < n_decls; i++) {
        WireDecl d;
        d.sym = r.str();
        d.go_name = r.str();
        d.link_ns = r.u8();
        uint8_t flags = r.u8();
        d.variadic_c = (flags & 1) != 0;
        d.is_external = (flags & 2) != 0;
        uint32_t n_pt = r.u32();
        d.param_types.resize(n_pt);
        for (uint32_t j = 0; j < n_pt; j++) d.param_types[j] = r.u32();
        uint32_t n_rt = r.u32();
        d.result_types.resize(n_rt);
        for (uint32_t j = 0; j < n_rt; j++) d.result_types[j] = r.u32();

        if (ul.funcs_by_sym.count(d.sym)) continue;
        std::vector<llvm::Type*> ll_params;
        for (uint32_t pt : d.param_types) ll_params.push_back(ul.toLLVMType(pt));
        llvm::Type* ll_ret = d.result_types.empty()
            ? llvm::Type::getVoidTy(sess->ctx)
            : ul.toLLVMType(d.result_types[0]);
        auto* fty = llvm::FunctionType::get(ll_ret, ll_params, d.variadic_c);
        auto* fn = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, d.sym, &mod);
        ul.funcs_by_sym[d.sym] = fn;
        if (!d.go_name.empty()) ul.funcs_by_goname[d.go_name] = fn;
    }

    // 4. Decode & emit defined functions.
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

        std::vector<llvm::BasicBlock*> entryBBs(n_blks);
        std::vector<llvm::BasicBlock*> exitBBs(n_blks);
        for (uint32_t bi = 0; bi < n_blks; bi++) {
            entryBBs[bi] = llvm::BasicBlock::Create(sess->ctx, wf.blocks[bi].label, llfn);
            exitBBs[bi] = entryBBs[bi];
        }

        std::vector<llvm::Value*> llvals(n_vals, nullptr);
        std::vector<std::pair<uint32_t, llvm::PHINode*>> pending_phis;
        llvm::IRBuilder<> builder(sess->ctx);

        auto arg_of = [&](const WireValue& wv, uint16_t idx) -> uint32_t {
            return wf.args[wv.arg_off + idx];
        };

        for (uint32_t bi = 0; bi < n_blks; bi++) {
            const auto& wb = wf.blocks[bi];
            builder.SetInsertPoint(entryBBs[bi]);

            for (uint32_t vid : wb.values) {
                const auto& wv = wf.values[vid];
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
                        if (lty->isAggregateType()) {
                            eb.CreateStore(llvm::Constant::getNullValue(lty), ai);
                        }
                        llvals[vid] = ai;
                        break;
                    }
                    case OpHeapAlloc: {
                        auto* allocFn = ul.getOrDeclareRuntime("__llgo2_alloc");
                        llvals[vid] = builder.CreateCall(allocFn, {llvm::ConstantInt::get(llvm::Type::getInt64Ty(sess->ctx), wv.aux_int)});
                        break;
                    }
                    case OpGlobalAddr: {
                        if (lty->isVoidTy()) lty = ul.wordIntTy();
                        auto it = ul.globals_by_sym.find(wv.aux_sym);
                        if (it != ul.globals_by_sym.end()) {
                            llvals[vid] = it->second;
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
                        if (ptr && !lty->isVoidTy()) {
                            llvals[vid] = builder.CreateLoad(lty, ptr);
                        }
                        break;
                    }
                    case OpStore: {
                        llvm::Value* ptr = llvals[arg_of(wv, 0)];
                        uint32_t val_id = arg_of(wv, 1);
                        llvm::Value* val = llvals[val_id];
                        if (!ptr || !val || val->getType()->isVoidTy()) break;
                        if (auto* ai = llvm::dyn_cast<llvm::AllocaInst>(ptr)) {
                            val = ul.coerceValue(builder, val, ai->getAllocatedType(), ul.isUnsignedType(wf.values[val_id].type));
                        } else if (auto* gv = llvm::dyn_cast<llvm::GlobalVariable>(ptr)) {
                            val = ul.coerceValue(builder, val, gv->getValueType(), ul.isUnsignedType(wf.values[val_id].type));
                        }
                        builder.CreateStore(val, ptr);
                        break;
                    }
                    case OpStringLen: {
                        llvm::Value* sv = llvals[arg_of(wv, 0)];
                        llvals[vid] = builder.CreateExtractValue(sv, {1});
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
                        if (sv->getType()->isStructTy() && sv->getType()->getStructNumElements() >= 2 &&
                            sv->getType()->getStructElementType(0)->isPointerTy()) {
                            // Go string / slice indexing with bounds check.
                            llvm::Value* ptr = builder.CreateExtractValue(sv, {0});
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
                            llvm::Value* gep = builder.CreateInBoundsGEP(lty, ptr, idx);
                            llvals[vid] = builder.CreateLoad(lty, gep);
                        } else if (auto* aty = llvm::dyn_cast<llvm::ArrayType>(sv->getType())) {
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
                    case OpAdd: case OpSub: case OpMul: case OpDiv: case OpRem:
                    case OpBitAnd: case OpBitOr: case OpBitXor: case OpShl: case OpShr: {
                        uint32_t lid = arg_of(wv, 0), rid = arg_of(wv, 1);
                        if (!llvals[lid] || !llvals[rid] || (!lty->isIntegerTy() && !lty->isFloatingPointTy())) {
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
                            case OpShl:    llvals[vid] = builder.CreateShl(lhs, rhs); break;
                            case OpShr:    llvals[vid] = isUns ? builder.CreateLShr(lhs, rhs) : builder.CreateAShr(lhs, rhs); break;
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
                        llvals[vid] = x->getType()->isFloatingPointTy() ? builder.CreateFNeg(x) : builder.CreateNeg(x);
                        break;
                    }
                    case OpNot: {
                        llvm::Value* x = llvals[arg_of(wv, 0)];
                        if (!x) break;
                        llvals[vid] = builder.CreateNot(x);
                        break;
                    }
                    case OpConvert: {
                        uint32_t sid = arg_of(wv, 0);
                        if (!llvals[sid] || lty->isVoidTy()) break;
                        llvals[vid] = ul.coerceValue(builder, llvals[sid], lty, ul.isUnsignedType(wf.values[sid].type));
                        break;
                    }
                    case OpPreemptCheck: {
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
                        }
                        break;
                    }
                    case OpCall:
                    case OpForeignCall: {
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
                    if (!cv) cv = llvm::ConstantInt::get(llvm::Type::getInt1Ty(sess->ctx), 0);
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
                phi->addIncoming(llvals[aid], exitBBs[wb.preds[k]]);
            }
        }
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
        mb.CreateCall(goMain);
        mb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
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
