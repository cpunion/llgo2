#include "cshim_internal.h"

#include <algorithm>
#include <cstdio>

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

namespace {

constexpr uint64_t kRTypeMagic = 0x4C4C474F32525459ULL;
constexpr int32_t kStubFuncTypeOff = 0x7FFFFFFF;

llvm::Constant* makeRelOff32(llvm::LLVMContext& ctx, llvm::Constant* target, llvm::Constant* base) {
    auto* i32Ty = llvm::Type::getInt32Ty(ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(ctx);
    if (!target || llvm::isa<llvm::ConstantPointerNull>(target)) {
        return llvm::ConstantInt::get(i32Ty, 0);
    }
    auto* diff = llvm::ConstantExpr::getSub(
        llvm::ConstantExpr::getPtrToInt(target, i64Ty),
        llvm::ConstantExpr::getPtrToInt(base, i64Ty));
    return llvm::ConstantExpr::getTrunc(diff, i32Ty);
}

bool isExportedIdent(const std::string& s) {
    return !s.empty() && s[0] >= 'A' && s[0] <= 'Z';
}

std::string canonicalStripPkgSep(const std::string& s) {
    if (s.find('\x1f') == std::string::npos) return s;
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ) {
        if (s[i] == '\x1f') {
            i++;
            while (i < s.size() && s[i] != '.') i++;
        } else {
            out.push_back(s[i++]);
        }
    }
    return out;
}

std::string extractTypePkgPath(const std::string& rawClean) {
    std::string base = rawClean;
    if (!base.empty() && base[0] == '*') base = base.substr(1);
    size_t headEnd = base.find('[');
    if (headEnd == std::string::npos) headEnd = base.size();
    size_t sep = base.find('\x1f');
    if (sep != std::string::npos && sep < headEnd) {
        return base.substr(0, sep);
    }
    size_t dot = base.rfind('.', headEnd == 0 ? 0 : headEnd - 1);
    if (dot != std::string::npos && dot < headEnd) {
        return base.substr(0, dot);
    }
    return "";
}

std::vector<uint8_t> encodeAbiNameBytes(const std::string& name, const std::string& tag, bool exported, bool embedded) {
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
}

std::string makeCanonRTypeSym(const std::string& key) {
    if (key.size() <= 96 && key.find('`') == std::string::npos &&
        key.find('\n') == std::string::npos && key.find('\x1f') == std::string::npos) {
        return "__llgo2_rt." + key;
    }
    uint64_t h1 = fnv1a64(key);
    uint64_t h2 = fnv1a64(key + "#llgo2");
    char buf[64];
    std::snprintf(buf, sizeof(buf), "__llgo2_rt.k.%016llx%016llx",
                  static_cast<unsigned long long>(h1),
                  static_cast<unsigned long long>(h2));
    return std::string(buf);
}

bool isEmptyFuncSig(const UnitLowering& ul, uint32_t mtid) {
    if (mtid == 0 || mtid >= ul.types.size()) return true;
    const auto& mtd = ul.types[mtid];
    return mtd.kind == TypeSignature && mtd.fields.empty() && mtd.length == 0;
}

} // namespace

// Persistent per-unit RTTI / vtable descriptor builder owned by UnitLowering.
// Pre-indexes map keys, unnamed slices, and pointer-with-methods types once in O(T)
// and retains abi.Name & vtable method caches across all emit_or_get_rtype calls.
struct RttiBuilder {
    llgo2_session* sess;
    llvm::Module& mod;
    UnitLowering& ul;

    llvm::PointerType* ptrTy;
    llvm::Type* wordTy;
    llvm::Type* i64Ty;
    llvm::Type* i32Ty;
    llvm::Type* i16Ty;
    llvm::Type* i8Ty;
    llvm::Type* i1Ty;
    llvm::StructType* abiUncommonTy;
    llvm::StructType* abiMethodTy;
    llvm::StructType* metaRelTy;
    bool useRelMachO;

    std::unordered_set<uint32_t> mapKeyTids;
    std::unordered_map<uint32_t, uint32_t> unnamedSliceByElem;
    std::unordered_map<uint32_t, uint32_t> ptrWithMethodsByElem;
    std::unordered_map<std::string, llvm::Constant*> abiNameCache;

    struct BakedMethodEntry {
        std::string name;
        llvm::Function* mfn = nullptr;
        llvm::Function* tfn = nullptr;
    };
    struct VTableMethodBundle {
        llvm::Constant* methodsGVPtr = nullptr;
        int64_t numMethods = 0;
        std::vector<BakedMethodEntry> entries;
    };
    struct DeferredMtypInfo {
        llvm::GlobalVariable* wrapGV = nullptr;
        llvm::StructType* wrapTy = nullptr;
        uint32_t methodsBodyIdx = 0;
        std::vector<uint32_t> methodTids;
    };
    struct DeferredImethodInfo {
        llvm::GlobalVariable* imGV = nullptr;
        llvm::ArrayType* imArrTy = nullptr;
        std::vector<uint32_t> fieldTids;
    };

    std::unordered_map<uint32_t, VTableMethodBundle> vtableMethodsByTid;
    std::unordered_map<std::string, VTableMethodBundle> vtableMethodsByCanon;
    std::unordered_map<uint32_t, std::pair<std::string, uint64_t>> vtableHashByTid;
    std::unordered_map<std::string, std::pair<std::string, uint64_t>> vtableHashByCanon;
    std::unordered_map<llvm::Constant*, DeferredMtypInfo> deferredMtypByPtr;
    std::unordered_map<llvm::Constant*, DeferredImethodInfo> deferredImethodByPtr;
    int inMethodSigDepth = 0;

    RttiBuilder(llgo2_session* s, llvm::Module& m, UnitLowering& u)
        : sess(s), mod(m), ul(u),
          ptrTy(llvm::PointerType::getUnqual(s->ctx)),
          wordTy(u.wordIntTy()),
          i64Ty(llvm::Type::getInt64Ty(s->ctx)),
          i32Ty(llvm::Type::getInt32Ty(s->ctx)),
          i16Ty(llvm::Type::getInt16Ty(s->ctx)),
          i8Ty(llvm::Type::getInt8Ty(s->ctx)),
          i1Ty(llvm::Type::getInt1Ty(s->ctx)),
          abiUncommonTy(llvm::StructType::get(s->ctx, {i32Ty, i16Ty, i16Ty, i32Ty, i32Ty})),
          abiMethodTy(llvm::StructType::get(s->ctx, {i32Ty, i32Ty, i32Ty, i32Ty})),
          metaRelTy(llvm::StructType::get(s->ctx, {i64Ty, i64Ty, i32Ty, i32Ty, i64Ty, ptrTy, i64Ty})),
          useRelMachO(!u.isWasm() && u.isMachO()) {
        for (uint32_t i = 1; i < ul.types.size(); i++) {
            const auto& td = ul.types[i];
            if (td.kind == TypeMap && td.key > 0 && td.key < ul.types.size()) {
                mapKeyTids.insert(td.key);
            } else if (td.kind == TypeSlice && td.name.empty() && td.elem > 0) {
                unnamedSliceByElem.emplace(td.elem, i);
            } else if (td.kind == TypePointer && td.name.empty() && !td.methods.empty() && td.elem > 0) {
                ptrWithMethodsByElem.emplace(td.elem, i);
            }
        }
    }

    llvm::Constant* relOff32(llvm::Constant* target, llvm::Constant* base) {
        return makeRelOff32(sess->ctx, target, base);
    }

    llvm::Function* resolveOrCreateStubFn(const std::string& sym) {
        if (sym.empty()) return nullptr;
        if (auto it = ul.funcs_by_sym.find(sym); it != ul.funcs_by_sym.end()) {
            return it->second;
        }
        auto* stubTy = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), false);
        auto* f = llvm::Function::Create(stubTy, llvm::Function::ExternalLinkage, sym, &mod);
        ul.funcs_by_sym[sym] = f;
        return f;
    }

    llvm::Function* getOrDeclSwiftFn(const char* name, llvm::Type* retTy, llvm::ArrayRef<llvm::Type*> params) {
        if (auto* f = mod.getFunction(name)) return f;
        auto* fty = llvm::FunctionType::get(retTy, params, false);
        auto* f = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, name, &mod);
        if (ul.useSwiftSelf()) f->addParamAttr(0, llvm::Attribute::SwiftSelf);
        return f;
    }

    llvm::Function* getOrDeclEqFn(const char* name) {
        return getOrDeclSwiftFn(name, i1Ty, {ptrTy, ptrTy, ptrTy});
    }

    llvm::Function* getOrDeclHashFn(const char* name) {
        return getOrDeclSwiftFn(name, wordTy, {ptrTy, ptrTy, wordTy});
    }

    llvm::Constant* makeFuncvalGV(const std::string& gvName,
                                  llvm::GlobalValue::LinkageTypes linkage,
                                  llvm::Constant* fn,
                                  llvm::Constant* extraField = nullptr,
                                  bool hidden = false) {
        if (auto* existing = mod.getGlobalVariable(gvName)) return existing;
        llvm::StructType* fvTy = extraField
            ? llvm::StructType::get(sess->ctx, {ptrTy, extraField->getType()})
            : llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
        llvm::Constant* init = extraField
            ? llvm::ConstantStruct::get(fvTy, {fn, extraField})
            : llvm::ConstantStruct::get(fvTy, {fn});
        auto* gv = new llvm::GlobalVariable(mod, fvTy, true, linkage, init, gvName);
        if (hidden) gv->setVisibility(llvm::GlobalValue::HiddenVisibility);
        return gv;
    }

    llvm::Constant* getOrMakeEqSizedFV(int64_t sz) {
        return makeFuncvalGV("__llgo2_eq_fv_sz." + std::to_string(sz),
                             llvm::GlobalValue::LinkOnceODRLinkage,
                             getOrDeclEqFn("__llgo2_type_equal_sized_fv"),
                             llvm::ConstantInt::get(i64Ty, sz));
    }

    llvm::Constant* getOrMakeHashMemFV(int64_t sz) {
        return makeFuncvalGV("__llgo2_hash_fv_mem." + std::to_string(sz),
                             llvm::GlobalValue::LinkOnceODRLinkage,
                             getOrDeclHashFn("__llgo2_map_hasher_mem_fv"),
                             llvm::ConstantInt::get(i64Ty, sz));
    }

    llvm::Constant* getOrMakeGCData(int64_t ptrData, uint8_t kind, uint64_t bm) {
        if (ptrData <= 0) return llvm::ConstantPointerNull::get(ptrTy);
        if (bm == 0) bm = (kind == TypeInterface) ? 3ULL : 1ULL;
        char hexbuf[24];
        std::snprintf(hexbuf, sizeof(hexbuf), "%llx", static_cast<unsigned long long>(bm));
        std::string nm = std::string("__llgo2_gcdata.") + hexbuf;
        if (auto* gv = mod.getGlobalVariable(nm)) return gv;
        uint8_t bytes[8];
        for (int k = 0; k < 8; k++) bytes[k] = static_cast<uint8_t>((bm >> (k * 8)) & 0xFFu);
        auto* cda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(bytes, 8));
        return new llvm::GlobalVariable(
            mod, cda->getType(), true, llvm::GlobalValue::LinkOnceODRLinkage, cda, nm);
    }

    llvm::Constant* makeAbiNameGV(const std::string& name, const std::string& tag,
                                  bool exported, bool embedded, const std::string& gvTag) {
        std::string ck;
        ck.reserve(name.size() + tag.size() + 4);
        ck.push_back(exported ? '1' : '0');
        ck.push_back(embedded ? '1' : '0');
        ck.append(name);
        ck.push_back('\0');
        ck.append(tag);
        if (auto it = abiNameCache.find(ck); it != abiNameCache.end()) {
            return it->second;
        }
        auto bytes = encodeAbiNameBytes(name, tag, exported, embedded);
        auto* cda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(bytes));
        auto* gv = new llvm::GlobalVariable(
            mod, cda->getType(), true, llvm::GlobalValue::PrivateLinkage, cda, ".abiname." + gvTag);
        gv->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
        abiNameCache[ck] = gv;
        return gv;
    }

    llvm::Constant* makeRTypeMeta(llvm::GlobalVariable* wrapGV, uint64_t hash64,
                                  const std::string& rawSym, const std::string& nameGvSuffix) {
        auto* rawNameData = llvm::ConstantDataArray::getString(sess->ctx, rawSym, true);
        auto* rawNameGV = new llvm::GlobalVariable(
            mod, rawNameData->getType(), true, llvm::GlobalValue::PrivateLinkage,
            rawNameData, ".rname." + nameGvSuffix);
        if (useRelMachO) {
            return llvm::ConstantStruct::get(metaRelTy, {
                llvm::ConstantInt::get(i64Ty, kRTypeMagic),
                llvm::ConstantInt::get(i64Ty, hash64),
                relOff32(rawNameGV, wrapGV),
                llvm::ConstantInt::get(i32Ty, 0),
                llvm::ConstantInt::get(i64Ty, -static_cast<int64_t>(rawSym.size())),
                llvm::ConstantPointerNull::get(ptrTy),
                llvm::ConstantInt::get(i64Ty, 0),
            });
        }
        return llvm::ConstantStruct::get(ul.rtypeMetaStructTy(), {
            llvm::ConstantInt::get(i64Ty, kRTypeMagic),
            llvm::ConstantInt::get(i64Ty, hash64),
            rawNameGV,
            llvm::ConstantInt::get(i64Ty, rawSym.size()),
            llvm::ConstantPointerNull::get(ptrTy),
            llvm::ConstantInt::get(i64Ty, 0),
        });
    }

    // ADR-08 Trap 2: Full canonical structural identity key for LinkOnceODR RTTI
    // deduplication (intentionally preserves "#$" local tags so local types stay Internal).
    std::string typeCanonicalKey(uint32_t tid, int depth = 0) {
        if (tid == 0 || tid >= ul.types.size() || depth > 256) return "";
        const auto& td = ul.types[tid];
        if (!td.name.empty()) return canonicalStripPkgSep(td.name);
        if (const char* prim = primitive_type_name(td.kind)) return prim;
        switch (td.kind) {
            case TypePointer: return "*" + typeCanonicalKey(td.elem, depth + 1);
            case TypeSlice:   return "[]" + typeCanonicalKey(td.elem, depth + 1);
            case TypeArray:   return "[" + std::to_string(td.length) + "]" + typeCanonicalKey(td.elem, depth + 1);
            case TypeMap:     return "map[" + typeCanonicalKey(td.key, depth + 1) + "]" + typeCanonicalKey(td.elem, depth + 1);
            case TypeChan: {
                int64_t dir = (td.length >= 1 && td.length <= 3) ? td.length : 3;
                const char* pfx = (dir == 1) ? "<-chan(" : (dir == 2) ? "chan<-(" : "chan(";
                return std::string(pfx) + typeCanonicalKey(td.elem, depth + 1) + ")";
            }
            case TypeInterface: {
                if (td.fields.empty()) return "interface{}";
                std::string s = "interface{";
                for (size_t i = 0; i < td.fields.size(); i++) {
                    if (i > 0) s += ";";
                    s += td.fields[i].name + ":" + typeCanonicalKey(td.fields[i].type, depth + 1);
                }
                return s + "}";
            }
            case TypeStruct: {
                if (td.fields.empty()) return "struct{}";
                std::string s = "struct{";
                for (size_t i = 0; i < td.fields.size(); i++) {
                    if (i > 0) s += ";";
                    s += td.fields[i].name;
                    if (td.fields[i].embedded) s += "@E";
                    s += ":" + typeCanonicalKey(td.fields[i].type, depth + 1);
                    if (!td.fields[i].tag.empty()) s += "`" + td.fields[i].tag + "`";
                }
                return s + "}";
            }
            case TypeSignature: {
                std::string ps, rs;
                for (const auto& fd : td.fields) {
                    std::string ft = typeCanonicalKey(fd.type, depth + 1);
                    if (fd.offset == 0) {
                        if (!ps.empty()) ps += ";";
                        ps += ft;
                    } else {
                        if (!rs.empty()) rs += ";";
                        rs += ft;
                    }
                }
                if (td.length != 0) ps += "...";
                return "func(" + ps + ")(" + rs + ")";
            }
            default: return "";
        }
    }

    // Returns the number of contiguous leading bytes comparable/hashable bitwise
    // (excluding trailing alignment padding), or -1 if interior padding, floats,
    // strings, interfaces, blank `_` fields, or uncomparable types are present.
    int64_t regularMemoryPrefixBytes(uint32_t ctid, int depth = 0) const {
        if (ctid == 0 || ctid >= ul.types.size() || depth > 64) return -1;
        const auto& ctd = ul.types[ctid];
        switch (ctd.kind) {
            case TypeBool:
            case TypeInt: case TypeInt8: case TypeInt16: case TypeInt32: case TypeInt64:
            case TypeUint: case TypeUint8: case TypeUint16: case TypeUint32: case TypeUint64:
            case TypeUintptr:
            case TypePointer: case TypeUnsafePtr: case TypeChan:
                return ctd.size;
            case TypeArray:
                if (ctd.length == 0) return 0;
                if (ctd.length == 1) return regularMemoryPrefixBytes(ctd.elem, depth + 1);
                return isRegularMemory(ctd.elem, depth + 1) ? ctd.size : -1;
            case TypeStruct: {
                int64_t off = 0;
                size_t nf = ctd.fields.size();
                for (size_t fi = 0; fi < nf; fi++) {
                    const auto& f = ctd.fields[fi];
                    if (is_blank_field_name(f.name) || f.offset != off || f.type == 0 || f.type >= ul.types.size()) {
                        return -1;
                    }
                    if (fi + 1 < nf) {
                        if (!isRegularMemory(f.type, depth + 1)) return -1;
                        off += ul.types[f.type].size;
                    } else {
                        int64_t tail = regularMemoryPrefixBytes(f.type, depth + 1);
                        if (tail < 0) return -1;
                        off += tail;
                    }
                }
                return off;
            }
            default:
                return -1;
        }
    }

    bool isRegularMemory(uint32_t ctid, int depth = 0) const {
        if (ctid == 0 || ctid >= ul.types.size() || depth > 64) return false;
        return regularMemoryPrefixBytes(ctid, depth) == ul.types[ctid].size;
    }

    bool isTypeComparable(uint32_t ctid, int depth = 0) const {
        if (ctid == 0 || ctid >= ul.types.size() || depth > 256) return true;
        const auto& ctd = ul.types[ctid];
        switch (ctd.kind) {
            case TypeSlice: case TypeMap: case TypeSignature: case TypeVector:
                return false;
            case TypeArray:
                return isTypeComparable(ctd.elem, depth + 1);
            case TypeStruct:
                for (const auto& fd : ctd.fields) {
                    if (!isTypeComparable(fd.type, depth + 1)) return false;
                }
                return true;
            default:
                return true;
        }
    }

    bool mapKeyHasProperty(uint32_t ctid, bool checkUpdate, int depth = 0) const {
        if (ctid == 0 || ctid >= ul.types.size() || depth > 16) return false;
        const auto& ctd = ul.types[ctid];
        switch (ctd.kind) {
            case TypeInterface:
                return true;
            case TypeFloat32: case TypeFloat64:
            case TypeComplex64: case TypeComplex128:
            case TypeString:
                return checkUpdate;
            case TypeArray:
                return mapKeyHasProperty(ctd.elem, checkUpdate, depth + 1);
            case TypeStruct:
                for (const auto& f : ctd.fields) {
                    if (is_blank_field_name(f.name)) continue;
                    if (mapKeyHasProperty(f.type, checkUpdate, depth + 1)) return true;
                }
                return false;
            default:
                return false;
        }
    }

    enum SpecFieldKind { SK_Int, SK_F32, SK_F64, SK_String, SK_Iface };
    struct SpecField {
        SpecFieldKind kind;
        int64_t offset;
        int64_t size;
        bool isEmptyIface;
    };

    bool classifyStructFields(uint32_t stid, bool forHash, std::vector<SpecField>& out,
                              bool& hasFloat, bool& hasIface) const {
        if (!ul.isNativeGoGC() || ul.word_size != 8) return false;
        if (stid == 0 || stid >= ul.types.size()) return false;
        const auto& std = ul.types[stid];
        if (std.kind != TypeStruct || std.fields.empty() || std.fields.size() > 12) return false;
        out.clear();
        hasFloat = false;
        hasIface = false;
        for (const auto& f : std.fields) {
            if (is_blank_field_name(f.name)) continue;
            if (f.type == 0 || f.type >= ul.types.size()) return false;
            const auto& ftd = ul.types[f.type];
            if (ftd.kind == TypeString) {
                out.push_back({SK_String, f.offset, 16, false});
            } else if (ftd.kind == TypeFloat32) {
                if (forHash) return false;
                hasFloat = true;
                out.push_back({SK_F32, f.offset, 4, false});
            } else if (ftd.kind == TypeFloat64) {
                if (forHash) return false;
                hasFloat = true;
                out.push_back({SK_F64, f.offset, 8, false});
            } else if (ftd.kind == TypeInterface) {
                bool isEmp = ftd.fields.empty();
                if (forHash && !isEmp) return false;
                hasIface = true;
                out.push_back({SK_Iface, f.offset, 16, isEmp});
            } else {
                int64_t pref = regularMemoryPrefixBytes(f.type, 0);
                if (pref == 0) continue;
                if (pref == 1 || pref == 2 || pref == 4 || pref == 8 || pref == 16) {
                    out.push_back({SK_Int, f.offset, pref, false});
                } else {
                    return false;
                }
            }
        }
        return true;
    }

    llvm::Constant* emitSpecializedStructEqFV(uint32_t stid, const std::string& stCanonSym) {
        if (stCanonSym.empty()) return nullptr;
        std::vector<SpecField> sfields;
        bool hasFloat = false, hasIface = false;
        if (!classifyStructFields(stid, false, sfields, hasFloat, hasIface)) return nullptr;
        if (sfields.empty()) return getOrMakeEqSizedFV(0);
        std::string fvName = stCanonSym + ".eqfv";
        if (auto* gv = mod.getGlobalVariable(fvName)) return gv;
        std::string fnName = stCanonSym + ".eq";
        llvm::Function* fn = mod.getFunction(fnName);
        if (!fn) {
            auto* fty = llvm::FunctionType::get(i1Ty, {ptrTy, ptrTy, ptrTy}, false);
            fn = llvm::Function::Create(fty, llvm::GlobalValue::LinkOnceODRLinkage, fnName, &mod);
            fn->setVisibility(llvm::GlobalValue::HiddenVisibility);
            if (ul.useSwiftSelf()) fn->addParamAttr(0, llvm::Attribute::SwiftSelf);
            if (!hasIface) fn->addFnAttr(llvm::Attribute::NoUnwind);

            auto* entryBB = llvm::BasicBlock::Create(sess->ctx, "entry", fn);
            auto* falseBB = llvm::BasicBlock::Create(sess->ctx, "ret.false", fn);
            llvm::IRBuilder<> fb(falseBB);
            fb.CreateRet(llvm::ConstantInt::get(i1Ty, 0));

            llvm::IRBuilder<> b(entryBB);
            llvm::Value* aPtr = fn->getArg(1);
            llvm::Value* bPtr = fn->getArg(2);
            if (!hasFloat && !hasIface) {
                auto* sameBB = llvm::BasicBlock::Create(sess->ctx, "ret.true", fn);
                llvm::IRBuilder<> tb(sameBB);
                tb.CreateRet(llvm::ConstantInt::get(i1Ty, 1));
                auto* cmpBB = llvm::BasicBlock::Create(sess->ctx, "cmp", fn);
                b.CreateCondBr(b.CreateICmpEQ(aPtr, bPtr), sameBB, cmpBB);
                b.SetInsertPoint(cmpBB);
            }
            auto emitFieldCmp = [&](const SpecField& sf, bool strLenOnly) {
                llvm::Value* pa = (sf.offset == 0) ? aPtr : b.CreateInBoundsGEP(i8Ty, aPtr, b.getInt64(sf.offset));
                llvm::Value* pb = (sf.offset == 0) ? bPtr : b.CreateInBoundsGEP(i8Ty, bPtr, b.getInt64(sf.offset));
                llvm::Value* ok = nullptr;
                if (sf.kind == SK_Int) {
                    if (sf.size == 16) {
                        llvm::Value* a0 = b.CreateLoad(i64Ty, pa);
                        llvm::Value* b0 = b.CreateLoad(i64Ty, pb);
                        llvm::Value* a1 = b.CreateLoad(i64Ty, b.CreateInBoundsGEP(i8Ty, pa, b.getInt64(8)));
                        llvm::Value* b1 = b.CreateLoad(i64Ty, b.CreateInBoundsGEP(i8Ty, pb, b.getInt64(8)));
                        ok = b.CreateAnd(b.CreateICmpEQ(a0, b0), b.CreateICmpEQ(a1, b1));
                    } else {
                        llvm::Type* it = llvm::Type::getIntNTy(sess->ctx, static_cast<unsigned>(sf.size * 8));
                        ok = b.CreateICmpEQ(b.CreateLoad(it, pa), b.CreateLoad(it, pb));
                    }
                } else if (sf.kind == SK_F32) {
                    auto* ft = llvm::Type::getFloatTy(sess->ctx);
                    ok = b.CreateFCmpOEQ(b.CreateLoad(ft, pa), b.CreateLoad(ft, pb));
                } else if (sf.kind == SK_F64) {
                    auto* dt = llvm::Type::getDoubleTy(sess->ctx);
                    ok = b.CreateFCmpOEQ(b.CreateLoad(dt, pa), b.CreateLoad(dt, pb));
                } else if (sf.kind == SK_String) {
                    llvm::Value* la = b.CreateLoad(i64Ty, b.CreateInBoundsGEP(i8Ty, pa, b.getInt64(8)));
                    llvm::Value* lb = b.CreateLoad(i64Ty, b.CreateInBoundsGEP(i8Ty, pb, b.getInt64(8)));
                    if (strLenOnly) {
                        ok = b.CreateICmpEQ(la, lb);
                    } else {
                        llvm::Value* da = b.CreateLoad(ptrTy, pa);
                        llvm::Value* db = b.CreateLoad(ptrTy, pb);
                        ok = b.CreateCall(ul.getOrDeclareRuntime("__llgo2_str_eq"), {da, la, db, lb});
                    }
                } else if (sf.kind == SK_Iface) {
                    llvm::Value* va = b.CreateLoad(ptrTy, pa);
                    llvm::Value* da = b.CreateLoad(ptrTy, b.CreateInBoundsGEP(i8Ty, pa, b.getInt64(8)));
                    llvm::Value* vb = b.CreateLoad(ptrTy, pb);
                    llvm::Value* db = b.CreateLoad(ptrTy, b.CreateInBoundsGEP(i8Ty, pb, b.getInt64(8)));
                    llvm::Value* emp = b.getInt64(sf.isEmptyIface ? 1 : 0);
                    ok = b.CreateCall(ul.getOrDeclareRuntime("__llgo2_iface_eq"), {va, da, vb, db, emp, emp});
                }
                auto* nextBB = llvm::BasicBlock::Create(sess->ctx, "next", fn);
                b.CreateCondBr(ok, nextBB, falseBB);
                b.SetInsertPoint(nextBB);
            };
            if (hasIface) {
                for (const auto& sf : sfields) emitFieldCmp(sf, false);
            } else {
                for (const auto& sf : sfields) emitFieldCmp(sf, sf.kind == SK_String);
                for (const auto& sf : sfields) {
                    if (sf.kind == SK_String) emitFieldCmp(sf, false);
                }
            }
            b.CreateRet(llvm::ConstantInt::get(i1Ty, 1));
        }
        return makeFuncvalGV(fvName, llvm::GlobalValue::LinkOnceODRLinkage, fn, nullptr, true);
    }

    llvm::Constant* emitSpecializedStructHashFV(uint32_t stid, const std::string& stCanonSym) {
        if (stCanonSym.empty()) return nullptr;
        std::vector<SpecField> sfields;
        bool hasFloat = false, hasIface = false;
        if (!classifyStructFields(stid, true, sfields, hasFloat, hasIface)) return nullptr;
        if (sfields.empty()) return getOrMakeHashMemFV(0);
        std::string fvName = stCanonSym + ".hashfv";
        if (auto* gv = mod.getGlobalVariable(fvName)) return gv;
        std::string fnName = stCanonSym + ".hash";
        llvm::Function* fn = mod.getFunction(fnName);
        if (!fn) {
            auto* fty = llvm::FunctionType::get(wordTy, {ptrTy, ptrTy, wordTy}, false);
            fn = llvm::Function::Create(fty, llvm::GlobalValue::LinkOnceODRLinkage, fnName, &mod);
            fn->setVisibility(llvm::GlobalValue::HiddenVisibility);
            if (ul.useSwiftSelf()) fn->addParamAttr(0, llvm::Attribute::SwiftSelf);
            if (!hasIface) fn->addFnAttr(llvm::Attribute::NoUnwind);

            auto* entryBB = llvm::BasicBlock::Create(sess->ctx, "entry", fn);
            llvm::IRBuilder<> b(entryBB);
            auto* i128Ty = llvm::Type::getInt128Ty(sess->ctx);
            llvm::Value* k0 = b.getInt64(0xa0761d6478bd642fULL);
            llvm::Value* k1 = b.getInt64(0xe7037ed1a0b428dbULL);
            llvm::Value* k2 = b.getInt64(0x8ebc6af09c88c6e3ULL);
            auto emitWymix = [&](llvm::Value* x, llvm::Value* y) -> llvm::Value* {
                llvm::Value* prod = b.CreateMul(b.CreateZExt(x, i128Ty), b.CreateZExt(y, i128Ty));
                llvm::Value* lo = b.CreateTrunc(prod, i64Ty);
                llvm::Value* hi = b.CreateTrunc(b.CreateLShr(prod, llvm::ConstantInt::get(i128Ty, 64)), i64Ty);
                return b.CreateXor(lo, hi);
            };
            llvm::Value* keyPtr = fn->getArg(1);
            llvm::Value* h = b.CreateXor(fn->getArg(2), k0);
            llvm::Function* memhashFn = nullptr;
            for (const auto& sf : sfields) {
                llvm::Value* fp = (sf.offset == 0) ? keyPtr : b.CreateInBoundsGEP(i8Ty, keyPtr, b.getInt64(sf.offset));
                if (sf.kind == SK_Int) {
                    if (sf.size == 16) {
                        llvm::Value* v0 = b.CreateLoad(i64Ty, fp);
                        llvm::Value* v1 = b.CreateLoad(i64Ty, b.CreateInBoundsGEP(i8Ty, fp, b.getInt64(8)));
                        h = emitWymix(b.CreateXor(v0, k1), b.CreateXor(v1, h));
                    } else {
                        llvm::Type* it = llvm::Type::getIntNTy(sess->ctx, static_cast<unsigned>(sf.size * 8));
                        llvm::Value* v = b.CreateLoad(it, fp);
                        if (sf.size < 8) v = b.CreateZExt(v, i64Ty);
                        h = emitWymix(b.CreateXor(v, k1), b.CreateXor(h, k2));
                    }
                } else if (sf.kind == SK_String) {
                    if (!memhashFn) {
                        auto* mft = llvm::FunctionType::get(i64Ty, {ptrTy, i64Ty, i64Ty}, false);
                        memhashFn = llvm::cast<llvm::Function>(mod.getOrInsertFunction("__llgo2_memhash", mft).getCallee());
                        memhashFn->addFnAttr(llvm::Attribute::NoUnwind);
                    }
                    llvm::Value* sp = b.CreateLoad(ptrTy, fp);
                    llvm::Value* sl = b.CreateLoad(i64Ty, b.CreateInBoundsGEP(i8Ty, fp, b.getInt64(8)));
                    h = emitWymix(b.CreateXor(sl, k1), b.CreateXor(h, k2));
                    h = b.CreateCall(memhashFn, {sp, sl, h});
                } else if (sf.kind == SK_Iface) {
                    auto* efFn = getOrDeclHashFn("__llgo2_map_hasher_eface_fv");
                    auto* ci = b.CreateCall(efFn, {llvm::ConstantPointerNull::get(ptrTy), fp, h});
                    if (ul.useSwiftSelf()) ci->addParamAttr(0, llvm::Attribute::SwiftSelf);
                    h = ci;
                }
            }
            b.CreateRet(h);
        }
        return makeFuncvalGV(fvName, llvm::GlobalValue::LinkOnceODRLinkage, fn, nullptr, true);
    }

    void registerMethodTypeOffSlot(llvm::Type* baseTy, llvm::GlobalVariable* baseGV,
                                   llvm::ArrayRef<llvm::Constant*> idxs, uint32_t mtid) {
        if (isEmptyFuncSig(ul, mtid)) return;
        inMethodSigDepth++;
        llvm::Constant* mtypeRT = buildRType(mtid, "", 0, nullptr, 0, true);
        inMethodSigDepth--;
        llvm::Constant* slotPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(baseTy, baseGV, idxs);
        ul.typeoff_regs.push_back({slotPtr, mtypeRT});
    }

    void flushDeferredMtyp(llvm::Constant* rtPtr) {
        if (!rtPtr) return;
        llvm::Constant* z32 = llvm::ConstantInt::get(i32Ty, 0);
        llvm::Constant* o32 = llvm::ConstantInt::get(i32Ty, 1);
        if (auto it = deferredMtypByPtr.find(rtPtr); it != deferredMtypByPtr.end()) {
            DeferredMtypInfo info = std::move(it->second);
            deferredMtypByPtr.erase(it);
            for (size_t mi = 0; mi < info.methodTids.size(); mi++) {
                llvm::Constant* slotIdx[5] = {
                    z32, o32,
                    llvm::ConstantInt::get(i32Ty, info.methodsBodyIdx),
                    llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(mi)),
                    o32,
                };
                registerMethodTypeOffSlot(info.wrapTy, info.wrapGV, slotIdx, info.methodTids[mi]);
            }
        }
        if (auto it = deferredImethodByPtr.find(rtPtr); it != deferredImethodByPtr.end()) {
            DeferredImethodInfo info = std::move(it->second);
            deferredImethodByPtr.erase(it);
            for (size_t ii = 0; ii < info.fieldTids.size(); ii++) {
                llvm::Constant* slotIdx[3] = {
                    z32,
                    llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(ii)),
                    o32,
                };
                registerMethodTypeOffSlot(info.imArrTy, info.imGV, slotIdx, info.fieldTids[ii]);
            }
        }
    }

    llvm::Constant* buildRType(uint32_t tid, const std::string& overrideSym, uint64_t overrideHash,
                               llvm::Constant* methodsPtr, int64_t numMethods, bool useCache) {
        if (useCache && tid < ul.types.size()) {
            if (auto it = ul.rtype_by_tid.find(tid); it != ul.rtype_by_tid.end()) {
                if (inMethodSigDepth == 0) flushDeferredMtyp(it->second);
                return it->second;
            }
        }
        std::string dispName = (tid < ul.types.size()) ? type_display_name(ul, tid, 0, 256, "") : "";
        std::string canonKey = (tid < ul.types.size()) ? typeCanonicalKey(tid, 0) : "";
        const std::vector<BakedMethodEntry>* bakedMethodsPtr = nullptr;
        if (tid < ul.types.size()) {
            const VTableMethodBundle* bundle = nullptr;
            if (auto it = vtableMethodsByTid.find(tid); it != vtableMethodsByTid.end()) {
                bundle = &it->second;
            } else if (!canonKey.empty()) {
                if (auto it2 = vtableMethodsByCanon.find(canonKey); it2 != vtableMethodsByCanon.end()) {
                    bundle = &it2->second;
                }
            }
            if (bundle) {
                if (!methodsPtr || numMethods == 0) {
                    methodsPtr = bundle->methodsGVPtr;
                    numMethods = bundle->numMethods;
                }
                bakedMethodsPtr = &bundle->entries;
            }
        }
        std::string effOverrideSym = overrideSym;
        uint64_t effOverrideHash = overrideHash;
        if (effOverrideHash == 0 && tid < ul.types.size()) {
            if (auto it = vtableHashByTid.find(tid); it != vtableHashByTid.end()) {
                effOverrideSym = it->second.first;
                effOverrideHash = it->second.second;
            } else if (!canonKey.empty()) {
                if (auto it2 = vtableHashByCanon.find(canonKey); it2 != vtableHashByCanon.end()) {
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
        // Go 1.22-1.25 store DirectIface in Kind_ (abi.KindDirectIface = 1<<5);
        // Go 1.26+ moved DirectIface to TFlag (abi.TFlagDirectIface = 1<<5).
        bool isDirectIface = is_direct_iface_type(ul, tid);
        if (isDirectIface && ul.goroot_minor < 26) {
            abiKind |= (1u << 5);
        }

        if (dispName.empty()) dispName = short_pkg_display_name(strip_local_tags(effOverrideSym));
        if (canonKey.empty()) canonKey = canonicalStripPkgSep(effOverrideSym);
        bool isCanonical = !canonKey.empty() && canonKey.find("#$") == std::string::npos;
        std::string canonSym = isCanonical ? makeCanonRTypeSym(canonKey) : "";
        if (isCanonical) {
            if (auto it = ul.rtype_by_canon_sym.find(canonSym); it != ul.rtype_by_canon_sym.end()) {
                if (tid < ul.types.size()) ul.rtype_by_tid[tid] = it->second;
                if (inMethodSigDepth == 0) flushDeferredMtyp(it->second);
                return it->second;
            }
        } else if (!canonKey.empty()) {
            if (auto it = ul.rtypes_by_canon.find(canonKey); it != ul.rtypes_by_canon.end()) {
                if (tid < ul.types.size()) ul.rtype_by_tid[tid] = it->second;
                if (inMethodSigDepth == 0) flushDeferredMtyp(it->second);
                return it->second;
            }
        }

        std::string gvTag = std::to_string(ul.rtype_seq++);
        std::string rawNamed = (tid < ul.types.size() && !ul.types[tid].name.empty()) ? ul.types[tid].name : effOverrideSym;
        std::string cleanRawNamed = strip_local_tags(rawNamed);
        std::string abiDisplay = short_pkg_display_name(strip_local_tags(dispName));
        std::string rawSym = abiDisplay.empty() ? short_pkg_display_name(strip_local_tags(canonKey)) : abiDisplay;
        uint64_t hash64 = effOverrideHash != 0 ? effOverrideHash : fnv1a64(canonKey.empty() ? rawSym : canonKey);

        bool hasUserName = (tid < ul.types.size() && !ul.types[tid].name.empty());
        bool isNamed = is_named_type(ul, tid);
        bool isBasicNamed = !hasUserName && isNamed;

        std::vector<std::string> typeMethods;
        std::vector<uint32_t> typeMethodTids;
        if (hirKind != TypeInterface && tid < ul.types.size()) {
            std::vector<std::pair<std::string, uint32_t>> pairs;
            pairs.reserve(ul.types[tid].methods.size());
            for (size_t mi = 0; mi < ul.types[tid].methods.size(); mi++) {
                uint32_t mtid = (mi < ul.types[tid].method_types.size()) ? ul.types[tid].method_types[mi] : 0;
                pairs.push_back({ul.types[tid].methods[mi], mtid});
            }
            // Go abi.UncommonType requires exported methods first (sorted), then unexported (sorted).
            std::sort(pairs.begin(), pairs.end(), [](const auto& a, const auto& b) {
                bool ea = isExportedIdent(a.first);
                bool eb = isExportedIdent(b.first);
                if (ea != eb) return ea;
                return a.first < b.first;
            });
            for (const auto& p : pairs) {
                if (!typeMethods.empty() && typeMethods.back() == p.first) continue;
                typeMethods.push_back(p.first);
                typeMethodTids.push_back(p.second);
            }
        }
        std::string typePkgPath;
        if (hirKind == TypeUnsafePtr && !hasUserName) {
            typePkgPath = "unsafe";
        } else if (isNamed && !isBasicNamed) {
            typePkgPath = extractTypePkgPath(cleanRawNamed);
        }

        bool hasUncommon = !typeMethods.empty() || !typePkgPath.empty();
        int64_t regMemPrefix = regularMemoryPrefixBytes(tid, 0);
        bool regMem = (tid > 0 && tid < ul.types.size() && regMemPrefix == rtSize);
        uint8_t tflag = (hasUncommon ? (1u << 0) : 0u) |
                        (isNamed ? (1u << 2) : 0u) |
                        (regMem ? (1u << 3) : 0u) |
                        (isDirectIface ? (1u << 5) : 0u);

        // Build subtype LLVM layout matching Go 1.22..1.27 internal/abi.*Type.
        std::vector<llvm::Type*> bodyFieldTys = {ul.rtypeStructTy()};
        uint16_t funcInCount = 0, funcOutCount = 0;
        std::vector<uint32_t> funcInOutTids;
        if (hirKind == TypePointer || hirKind == TypeSlice) {
            bodyFieldTys.push_back(ptrTy);
        } else if (hirKind == TypeSignature) {
            bodyFieldTys.push_back(i16Ty);
            bodyFieldTys.push_back(i16Ty);
            if (ul.word_size == 8) bodyFieldTys.push_back(i32Ty);
            if (tid < ul.types.size()) {
                for (const auto& fd : ul.types[tid].fields) {
                    if (fd.offset == 0) { funcInCount++; funcInOutTids.push_back(fd.type); }
                }
                for (const auto& fd : ul.types[tid].fields) {
                    if (fd.offset != 0) { funcOutCount++; funcInOutTids.push_back(fd.type); }
                }
            }
        } else if (hirKind == TypeArray) {
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(wordTy);
        } else if (hirKind == TypeChan) {
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(wordTy);
        } else if (hirKind == TypeStruct || hirKind == TypeVector || hirKind == TypeInterface) {
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(ul.sliceStructTy());
        } else if (hirKind == TypeMap) {
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(ptrTy);
            bodyFieldTys.push_back(ptrTy);
            if (ul.goroot_minor >= 27) {
                for (int k = 0; k < 6; k++) bodyFieldTys.push_back(wordTy);
                bodyFieldTys.push_back(i32Ty);
                if (ul.word_size == 8) bodyFieldTys.push_back(i32Ty);
            } else if (ul.goroot_minor >= 24) {
                for (int k = 0; k < 3; k++) bodyFieldTys.push_back(wordTy);
                bodyFieldTys.push_back(i32Ty);
                if (ul.word_size == 8) bodyFieldTys.push_back(i32Ty);
            } else {
                bodyFieldTys.push_back(i8Ty);
                bodyFieldTys.push_back(i8Ty);
                bodyFieldTys.push_back(i16Ty);
                bodyFieldTys.push_back(i32Ty);
            }
        }

        llvm::ArrayType* funcInOutArrTy = nullptr;
        llvm::ArrayType* uncommonMethodsArrTy = nullptr;
        if (hasUncommon) bodyFieldTys.push_back(abiUncommonTy);
        if (hirKind == TypeSignature && !funcInOutTids.empty()) {
            funcInOutArrTy = llvm::ArrayType::get(ptrTy, funcInOutTids.size());
            bodyFieldTys.push_back(funcInOutArrTy);
        }
        uint32_t uncommonMethodsBodyIdx = 0;
        if (hasUncommon) {
            uncommonMethodsArrTy = llvm::ArrayType::get(abiMethodTy, typeMethods.size());
            uncommonMethodsBodyIdx = static_cast<uint32_t>(bodyFieldTys.size());
            bodyFieldTys.push_back(uncommonMethodsArrTy);
        }
        auto* bodyTy = llvm::StructType::get(sess->ctx, bodyFieldTys);
        int32_t strOff = static_cast<int32_t>(mod.getDataLayout().getTypeAllocSize(bodyTy));

        std::string shortName = abiDisplay;
        {
            size_t headEnd = shortName.find('[');
            if (headEnd == std::string::npos) headEnd = shortName.size();
            size_t dot = shortName.rfind('.', headEnd == 0 ? 0 : headEnd - 1);
            if (dot != std::string::npos && dot < headEnd) {
                shortName = shortName.substr(dot + 1);
            }
        }
        auto abiNameVec = encodeAbiNameBytes(abiDisplay, "", isExportedIdent(shortName), false);
        std::vector<int32_t> imethodNameOffs;
        if (hirKind == TypeInterface && tid < ul.types.size() && !ul.types[tid].fields.empty()) {
            for (const auto& mfd : ul.types[tid].fields) {
                std::string bareM = bare_field_name(mfd.name);
                imethodNameOffs.push_back(strOff + static_cast<int32_t>(abiNameVec.size()));
                auto mb = encodeAbiNameBytes(bareM, "", isExportedIdent(bareM), false);
                abiNameVec.insert(abiNameVec.end(), mb.begin(), mb.end());
            }
        }
        int32_t uncommonPkgOff = 0;
        std::vector<int32_t> uncommonMethodNameOffs;
        uint16_t uncommonXCount = 0;
        if (hasUncommon) {
            std::string pp = typePkgPath.empty() ? extractTypePkgPath(cleanRawNamed) : typePkgPath;
            if (pp.empty() && hirKind == TypePointer && tid < ul.types.size()) {
                uint32_t etid = ul.types[tid].elem;
                if (etid > 0 && etid < ul.types.size() && !ul.types[etid].name.empty()) {
                    pp = extractTypePkgPath(strip_local_tags(ul.types[etid].name));
                }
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
        auto* wrapMetaTy = useRelMachO ? metaRelTy : ul.rtypeMetaStructTy();
        auto* wrapTy = llvm::StructType::get(sess->ctx, {wrapMetaTy, bodyTy, abiNameCda->getType()});

        // Pre-create GV and cache &wrapper.body BEFORE recursing into element/field types (breaks cycles).
        auto gvLinkage = isCanonical ? llvm::GlobalValue::LinkOnceODRLinkage : llvm::GlobalValue::InternalLinkage;
        std::string gvName = isCanonical ? canonSym : ("__llgo2_rtype." + gvTag);
        auto* wrapGV = new llvm::GlobalVariable(mod, wrapTy, false, gvLinkage, nullptr, gvName);
        llvm::Constant* zero32 = llvm::ConstantInt::get(i32Ty, 0);
        llvm::Constant* one32 = llvm::ConstantInt::get(i32Ty, 1);
        llvm::Constant* gepIdx[2] = {zero32, one32};
        llvm::Constant* rtPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(wrapTy, wrapGV, gepIdx);
        if (tid < ul.types.size()) ul.rtype_by_tid[tid] = rtPtr;
        if (isCanonical) ul.rtype_by_canon_sym[canonSym] = rtPtr;
        if (!canonKey.empty()) ul.rtypes_by_canon[canonKey] = rtPtr;

        // Build Equal 1-word *funcval.
        llvm::Constant* eqFV = llvm::ConstantPointerNull::get(ptrTy);
        if (isTypeComparable(tid, 0)) {
            if (hirKind == TypeString) {
                eqFV = makeFuncvalGV("__llgo2_eq_fv_str", llvm::GlobalValue::LinkOnceODRLinkage,
                                     getOrDeclEqFn("__llgo2_type_equal_str_fv"));
            } else if (regMemPrefix >= 0) {
                eqFV = getOrMakeEqSizedFV(regMemPrefix);
            } else if (hirKind == TypeInterface && tid < ul.types.size() && ul.types[tid].fields.empty()) {
                eqFV = makeFuncvalGV("__llgo2_eq_fv_eface", llvm::GlobalValue::LinkOnceODRLinkage,
                                     getOrDeclEqFn("__llgo2_type_equal_eface_fv"));
            } else if (hirKind == TypeStruct && isCanonical &&
                       (mapKeyTids.count(tid) || sess->default_opt >= 3)) {
                eqFV = emitSpecializedStructEqFV(tid, canonSym);
                if (!eqFV) {
                    eqFV = makeFuncvalGV("__llgo2_eq_fv_rt." + gvTag, llvm::GlobalValue::InternalLinkage,
                                         getOrDeclEqFn("__llgo2_type_equal_rt_fv"), rtPtr);
                }
            } else if (hirKind == TypeStruct || hirKind == TypeArray || hirKind == TypeInterface ||
                       hirKind == TypeFloat32 || hirKind == TypeFloat64 ||
                       hirKind == TypeComplex64 || hirKind == TypeComplex128) {
                eqFV = makeFuncvalGV("__llgo2_eq_fv_rt." + gvTag, llvm::GlobalValue::InternalLinkage,
                                     getOrDeclEqFn("__llgo2_type_equal_rt_fv"), rtPtr);
            } else {
                eqFV = getOrMakeEqSizedFV(rtSize);
            }
        }

        uint64_t rtBitmap = (tid < ul.types.size()) ? ul.types[tid].bitmap : 0;
        llvm::Constant* gcDataPtr = (rtPtrData > 64 * ul.ptr_size && tid < ul.types.size())
            ? emit_or_get_gcdata(sess, mod, ul, tid)
            : getOrMakeGCData(rtPtrData, hirKind, rtBitmap);
        if (rtPtrData > 0 && llvm::isa<llvm::ConstantPointerNull>(gcDataPtr)) {
            gcDataPtr = getOrMakeGCData(rtPtrData, hirKind, rtBitmap);
        }

        auto* abiTypeVal = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
            llvm::ConstantInt::get(wordTy, rtSize),
            llvm::ConstantInt::get(wordTy, rtPtrData),
            llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(hash64)),
            llvm::ConstantInt::get(i8Ty, tflag),
            llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(rtAlign)),
            llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(rtAlign)),
            llvm::ConstantInt::get(i8Ty, abiKind),
            eqFV,
            gcDataPtr,
            llvm::ConstantInt::get(i32Ty, strOff),
            llvm::ConstantInt::get(i32Ty, 0),
        });

        std::vector<llvm::Constant*> bodyVals = {abiTypeVal};
        auto buildChildRType = [&](uint32_t ctid) -> llvm::Constant* {
            return (ctid > 0 && ctid < ul.types.size())
                ? buildRType(ctid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
        };

        if (hirKind == TypePointer || hirKind == TypeSlice) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = buildChildRType(etid);
            bodyVals.push_back(elemRT);
            if (hirKind == TypePointer && !llvm::isa<llvm::ConstantPointerNull>(elemRT)) {
                ul.ptr_elem_by_rtype[rtPtr] = elemRT;
                ul.ptr_rtype_regs.push_back({elemRT, rtPtr});
            }
        } else if (hirKind == TypeSignature) {
            uint16_t outField = funcOutCount;
            if (tid < ul.types.size() && ul.types[tid].length != 0) {
                outField |= static_cast<uint16_t>(1u << 15);
            }
            bodyVals.push_back(llvm::ConstantInt::get(i16Ty, funcInCount));
            bodyVals.push_back(llvm::ConstantInt::get(i16Ty, outField));
            if (ul.word_size == 8) bodyVals.push_back(llvm::ConstantInt::get(i32Ty, 0));
        } else if (hirKind == TypeArray) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = buildChildRType(etid);
            llvm::Constant* sliceRT = llvm::ConstantPointerNull::get(ptrTy);
            if (etid > 0 && etid < ul.types.size()) {
                if (auto sit = unnamedSliceByElem.find(etid); sit != unnamedSliceByElem.end()) {
                    sliceRT = buildRType(sit->second, "", 0, nullptr, 0, true);
                } else {
                    std::string sliceKey = "[]" + typeCanonicalKey(etid, 0);
                    std::string sliceSym = makeCanonRTypeSym(sliceKey);
                    if (auto it = ul.rtype_by_canon_sym.find(sliceSym); it != ul.rtype_by_canon_sym.end()) {
                        sliceRT = it->second;
                    } else {
                        std::string sliceDisp = "[]" + short_pkg_display_name(strip_local_tags(type_display_name(ul, etid, 0, 256, "")));
                        auto sNameVec = encodeAbiNameBytes(sliceDisp, "", false, false);
                        auto* sNameCda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(sNameVec));
                        auto* sBodyTy = llvm::StructType::get(sess->ctx, {ul.rtypeStructTy(), ptrTy});
                        auto* sWrapTy = llvm::StructType::get(sess->ctx, {wrapMetaTy, sBodyTy, sNameCda->getType()});
                        auto* sWrapGV = new llvm::GlobalVariable(
                            mod, sWrapTy, false, llvm::GlobalValue::LinkOnceODRLinkage, nullptr, sliceSym);
                        sliceRT = llvm::ConstantExpr::getInBoundsGetElementPtr(sWrapTy, sWrapGV, gepIdx);
                        ul.rtype_by_canon_sym[sliceSym] = sliceRT;
                        uint64_t sh64 = fnv1a64(sliceKey);
                        uint64_t slSz = mod.getDataLayout().getTypeAllocSize(ul.sliceStructTy());
                        uint64_t slAl = mod.getDataLayout().getABITypeAlign(ul.sliceStructTy()).value();
                        int32_t sStrOff = static_cast<int32_t>(mod.getDataLayout().getTypeAllocSize(sBodyTy));
                        auto* sAbiType = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
                            llvm::ConstantInt::get(wordTy, slSz),
                            llvm::ConstantInt::get(wordTy, ul.ptr_size),
                            llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(sh64)),
                            llvm::ConstantInt::get(i8Ty, 0),
                            llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(slAl)),
                            llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(slAl)),
                            llvm::ConstantInt::get(i8Ty, UnitLowering::toGoABIKind(TypeSlice)),
                            llvm::ConstantPointerNull::get(ptrTy),
                            getOrMakeGCData(ul.ptr_size, TypeSlice, 1),
                            llvm::ConstantInt::get(i32Ty, sStrOff),
                            llvm::ConstantInt::get(i32Ty, 0),
                        });
                        auto* sMeta = makeRTypeMeta(sWrapGV, sh64, strip_local_tags(sliceKey), "sl." + gvTag);
                        sWrapGV->setInitializer(llvm::ConstantStruct::get(sWrapTy, {
                            sMeta,
                            llvm::ConstantStruct::get(sBodyTy, {sAbiType, elemRT}),
                            sNameCda,
                        }));
                    }
                }
            }
            bodyVals.push_back(elemRT);
            bodyVals.push_back(sliceRT);
            bodyVals.push_back(llvm::ConstantInt::get(wordTy, tid < ul.types.size() ? ul.types[tid].length : 0));
        } else if (hirKind == TypeChan) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            int64_t chanDir = (tid < ul.types.size() && ul.types[tid].length >= 1 && ul.types[tid].length <= 3)
                ? ul.types[tid].length : 3;
            bodyVals.push_back(buildChildRType(etid));
            bodyVals.push_back(llvm::ConstantInt::get(wordTy, chanDir));
        } else if (hirKind == TypeStruct || hirKind == TypeVector) {
            const auto& fds = (tid < ul.types.size()) ? ul.types[tid].fields : std::vector<WireField>{};
            std::string pp;
            for (const auto& fd : fds) {
                std::string fpkg;
                split_qual_name(fd.name, fpkg);
                if (!fpkg.empty()) { pp = fpkg; break; }
            }
            bodyVals.push_back(makeAbiNameGV(pp, "", false, false, "pkg." + gvTag));
            if (!fds.empty()) {
                std::vector<llvm::Constant*> sfElems;
                sfElems.reserve(fds.size());
                for (size_t fi = 0; fi < fds.size(); fi++) {
                    const auto& fd = fds[fi];
                    std::string bareName = bare_field_name(fd.name);
                    llvm::Constant* fNamePtr = makeAbiNameGV(
                        bareName, fd.tag, isExportedIdent(bareName), fd.embedded,
                        "sf." + gvTag + "." + std::to_string(fi));
                    sfElems.push_back(llvm::ConstantStruct::get(ul.abiStructFieldTy(), {
                        fNamePtr, buildChildRType(fd.type), llvm::ConstantInt::get(wordTy, fd.offset),
                    }));
                }
                auto* sfArrTy = llvm::ArrayType::get(ul.abiStructFieldTy(), sfElems.size());
                llvm::GlobalVariable* sfGV = nullptr;
                if (isCanonical && !canonSym.empty()) {
                    std::string sfSym = "__llgo2_sfields." + canonSym;
                    sfGV = mod.getGlobalVariable(sfSym, true);
                    if (!sfGV) {
                        sfGV = new llvm::GlobalVariable(
                            mod, sfArrTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
                            llvm::ConstantArray::get(sfArrTy, sfElems), sfSym);
                    }
                } else {
                    sfGV = new llvm::GlobalVariable(
                        mod, sfArrTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantArray::get(sfArrTy, sfElems), "__llgo2_sfields." + gvTag);
                }
                bodyVals.push_back(llvm::ConstantStruct::get(ul.sliceStructTy(), {
                    sfGV,
                    llvm::ConstantInt::get(wordTy, sfElems.size()),
                    llvm::ConstantInt::get(wordTy, sfElems.size()),
                }));
            } else {
                bodyVals.push_back(llvm::Constant::getNullValue(ul.sliceStructTy()));
            }
        } else if (hirKind == TypeInterface) {
            std::string ipp;
            if (tid < ul.types.size() && !ul.types[tid].name.empty()) {
                ipp = extractTypePkgPath(strip_local_tags(ul.types[tid].name));
            } else if (tid < ul.types.size()) {
                for (const auto& mfd : ul.types[tid].fields) {
                    std::string mpkg;
                    split_qual_name(mfd.name, mpkg);
                    if (!mpkg.empty()) { ipp = mpkg; break; }
                }
            }
            bodyVals.push_back(makeAbiNameGV(ipp, "", false, false, "ipkg." + gvTag));
            if (!imethodNameOffs.empty()) {
                auto* imTy = llvm::StructType::get(sess->ctx, {i32Ty, i32Ty});
                std::vector<llvm::Constant*> imElems;
                imElems.reserve(imethodNameOffs.size());
                bool bakeImTyp = useRelMachO && inMethodSigDepth == 0 && tid < ul.types.size();
                if (bakeImTyp) {
                    inMethodSigDepth++;
                    for (size_t ii = 0; ii < imethodNameOffs.size(); ii++) {
                        llvm::Constant* typOff = llvm::ConstantInt::get(i32Ty, kStubFuncTypeOff);
                        if (ii < ul.types[tid].fields.size()) {
                            uint32_t mtid = ul.types[tid].fields[ii].type;
                            if (!isEmptyFuncSig(ul, mtid)) {
                                typOff = relOff32(buildRType(mtid, "", 0, nullptr, 0, true), rtPtr);
                            }
                        }
                        imElems.push_back(llvm::ConstantStruct::get(imTy, {
                            llvm::ConstantInt::get(i32Ty, imethodNameOffs[ii]), typOff,
                        }));
                    }
                    inMethodSigDepth--;
                } else {
                    for (int32_t noff : imethodNameOffs) {
                        imElems.push_back(llvm::ConstantStruct::get(imTy, {
                            llvm::ConstantInt::get(i32Ty, noff),
                            llvm::ConstantInt::get(i32Ty, kStubFuncTypeOff),
                        }));
                    }
                }
                auto* imArrTy = llvm::ArrayType::get(imTy, imElems.size());
                auto* imGV = new llvm::GlobalVariable(
                    mod, imArrTy, bakeImTyp, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(imArrTy, imElems), "__llgo2_imethods." + gvTag);
                if (!bakeImTyp && inMethodSigDepth == 0 && tid < ul.types.size()) {
                    for (size_t ii = 0; ii < imElems.size() && ii < ul.types[tid].fields.size(); ii++) {
                        llvm::Constant* slotIdx[3] = {
                            zero32, llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(ii)), one32,
                        };
                        registerMethodTypeOffSlot(imArrTy, imGV, slotIdx, ul.types[tid].fields[ii].type);
                    }
                } else if (inMethodSigDepth > 0 && tid < ul.types.size() && !imElems.empty()) {
                    std::vector<uint32_t> ftids;
                    ftids.reserve(imElems.size());
                    for (size_t ii = 0; ii < imElems.size() && ii < ul.types[tid].fields.size(); ii++) {
                        ftids.push_back(ul.types[tid].fields[ii].type);
                    }
                    deferredImethodByPtr[rtPtr] = DeferredImethodInfo{imGV, imArrTy, std::move(ftids)};
                }
                bodyVals.push_back(llvm::ConstantStruct::get(ul.sliceStructTy(), {
                    imGV,
                    llvm::ConstantInt::get(wordTy, imElems.size()),
                    llvm::ConstantInt::get(wordTy, imElems.size()),
                }));
            } else {
                bodyVals.push_back(llvm::Constant::getNullValue(ul.sliceStructTy()));
            }
        } else if (hirKind == TypeMap) {
            uint32_t ktid = (tid < ul.types.size()) ? ul.types[tid].key : 0;
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* keyRT = buildChildRType(ktid);
            llvm::Constant* elemRT = buildChildRType(etid);

            auto typeLayout = [&](uint32_t ctid, uint64_t& sz, uint64_t& al, uint64_t& pd) {
                llvm::Type* ll = (ctid > 0 && ctid < ul.types.size()) ? ul.toLLVMType(ctid) : nullptr;
                sz = (ll && ll->isSized()) ? mod.getDataLayout().getTypeAllocSize(ll) : 0;
                al = (ll && ll->isSized()) ? mod.getDataLayout().getABITypeAlign(ll).value() : 1;
                if (al == 0) al = 1;
                pd = (ctid > 0 && ctid < ul.types.size()) ? static_cast<uint64_t>(ul.types[ctid].ptr_data) : 0;
            };
            uint64_t kSz, kAl, kPtr, eSz, eAl, ePtr;
            typeLayout(ktid, kSz, kAl, kPtr);
            typeLayout(etid, eSz, eAl, ePtr);
            uint64_t ptrSz = ul.ptr_size;
            bool indirectKey = (kSz > 128);
            bool indirectElem = (eSz > 128);
            uint64_t ksSz = indirectKey ? ptrSz : kSz;
            uint64_t ksAl = indirectKey ? ptrSz : kAl;
            uint64_t ksPtr = indirectKey ? ptrSz : kPtr;
            uint64_t esSz = indirectElem ? ptrSz : eSz;
            uint64_t esAl = indirectElem ? ptrSz : eAl;
            uint64_t esPtr = indirectElem ? ptrSz : ePtr;

            auto alignUp64 = [](uint64_t v, uint64_t a) -> uint64_t {
                return (a <= 1) ? v : ((v + a - 1) & ~(a - 1));
            };
            uint64_t elemOff = alignUp64(ksSz, esAl);
            uint64_t slotAlign = std::max(ksAl, esAl);
            uint64_t slotSize = alignUp64(elemOff + esSz, slotAlign);
            uint64_t slotsOff = alignUp64(8, slotAlign);
            uint64_t grpAlign = std::max<uint64_t>(8, slotAlign);
            uint64_t grpSize = alignUp64(slotsOff + 8 * slotSize, grpAlign);
            uint64_t grpPtrBytes = 0;
            if (esPtr > 0) grpPtrBytes = slotsOff + 7 * slotSize + elemOff + esPtr;
            else if (ksPtr > 0) grpPtrBytes = slotsOff + 7 * slotSize + ksPtr;

            std::string grpSym = isCanonical ? (canonSym + ".grp") : ("__llgo2_mapgrp." + gvTag);
            llvm::GlobalVariable* grpGV = mod.getGlobalVariable(grpSym);
            if (!grpGV) {
                auto* grpInit = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
                    llvm::ConstantInt::get(wordTy, grpSize),
                    llvm::ConstantInt::get(wordTy, grpPtrBytes),
                    llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(hash64 ^ 0x67727031u)),
                    llvm::ConstantInt::get(i8Ty, 0),
                    llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(grpAlign > 255 ? 255 : grpAlign)),
                    llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(grpAlign > 255 ? 255 : grpAlign)),
                    llvm::ConstantInt::get(i8Ty, 25), // abi.Struct
                    llvm::ConstantPointerNull::get(ptrTy),
                    llvm::ConstantPointerNull::get(ptrTy),
                    llvm::ConstantInt::get(i32Ty, 0),
                    llvm::ConstantInt::get(i32Ty, 0),
                });
                grpGV = new llvm::GlobalVariable(
                    mod, ul.rtypeStructTy(), true,
                    isCanonical ? llvm::GlobalValue::LinkOnceODRLinkage : llvm::GlobalValue::InternalLinkage,
                    grpInit, grpSym);
            }

            bool needKeyUpdate = mapKeyHasProperty(ktid, true);
            bool hashMightPanic = mapKeyHasProperty(ktid, false);
            uint32_t mapFlags = (needKeyUpdate ? 1u : 0u) |
                                (hashMightPanic ? 2u : 0u) |
                                (indirectKey ? 4u : 0u) |
                                (indirectElem ? 8u : 0u);

            bodyVals.push_back(keyRT);
            bodyVals.push_back(elemRT);
            bodyVals.push_back(grpGV);

            uint8_t kKindMap = (ktid > 0 && ktid < ul.types.size()) ? ul.types[ktid].kind : 0;
            bool usesFastScalarHash =
                kKindMap == TypeString || kKindMap == TypeInt32 || kKindMap == TypeUint32 ||
                kKindMap == TypeInt64 || kKindMap == TypeUint64 || kKindMap == TypeInt ||
                kKindMap == TypeUint || kKindMap == TypeUintptr || kKindMap == TypePointer ||
                kKindMap == TypeUnsafePtr || kKindMap == TypeChan;
            int64_t keyMemPrefix = (!usesFastScalarHash && ktid > 0 && ktid < ul.types.size())
                ? regularMemoryPrefixBytes(ktid, 0) : -1;
            llvm::Constant* hashFV = nullptr;
            if (keyMemPrefix >= 0) {
                hashFV = getOrMakeHashMemFV(keyMemPrefix);
            } else if (kKindMap == TypeInterface && ul.types[ktid].fields.empty()) {
                hashFV = makeFuncvalGV("__llgo2_hash_fv_eface", llvm::GlobalValue::LinkOnceODRLinkage,
                                       getOrDeclHashFn("__llgo2_map_hasher_eface_fv"));
            } else if (kKindMap == TypeStruct && ktid > 0 && ktid < ul.types.size()) {
                std::string keyCanon = typeCanonicalKey(ktid, 0);
                if (!keyCanon.empty() && keyCanon.find("#$") == std::string::npos) {
                    hashFV = emitSpecializedStructHashFV(ktid, makeCanonRTypeSym(keyCanon));
                }
            }
            if (!hashFV) {
                hashFV = makeFuncvalGV("__llgo2_hash_fv." + gvTag, llvm::GlobalValue::InternalLinkage,
                                       getOrDeclHashFn("__llgo2_map_hasher_fv"), keyRT);
            }
            bodyVals.push_back(hashFV);
            if (ul.goroot_minor >= 27) {
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, grpSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, slotsOff));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, slotSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, slotsOff + elemOff));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, slotSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, elemOff));
                bodyVals.push_back(llvm::ConstantInt::get(i32Ty, mapFlags));
                if (ul.word_size == 8) bodyVals.push_back(llvm::ConstantInt::get(i32Ty, 0));
            } else if (ul.goroot_minor >= 24) {
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, grpSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, slotSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTy, elemOff));
                bodyVals.push_back(llvm::ConstantInt::get(i32Ty, mapFlags));
                if (ul.word_size == 8) bodyVals.push_back(llvm::ConstantInt::get(i32Ty, 0));
            } else {
                uint32_t legacyFlags = (indirectKey ? 1u : 0u) |
                                       (indirectElem ? 2u : 0u) |
                                       (!needKeyUpdate ? 4u : 0u) |
                                       (needKeyUpdate ? 8u : 0u) |
                                       (hashMightPanic ? 16u : 0u);
                bodyVals.push_back(llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(ksSz > 255 ? 255 : ksSz)));
                bodyVals.push_back(llvm::ConstantInt::get(i8Ty, static_cast<uint8_t>(esSz > 255 ? 255 : esSz)));
                bodyVals.push_back(llvm::ConstantInt::get(i16Ty, static_cast<uint16_t>(grpSize > 65535 ? 65535 : grpSize)));
                bodyVals.push_back(llvm::ConstantInt::get(i32Ty, legacyFlags));
            }
        }

        if (hasUncommon) {
            int32_t moff = 16 + static_cast<int32_t>(funcInOutTids.size() * ul.ptr_size);
            bodyVals.push_back(llvm::ConstantStruct::get(abiUncommonTy, {
                llvm::ConstantInt::get(i32Ty, uncommonPkgOff),
                llvm::ConstantInt::get(i16Ty, static_cast<uint16_t>(typeMethods.size())),
                llvm::ConstantInt::get(i16Ty, uncommonXCount),
                llvm::ConstantInt::get(i32Ty, moff),
                llvm::ConstantInt::get(i32Ty, 0),
            }));
        }
        if (funcInOutArrTy) {
            std::vector<llvm::Constant*> fioElems;
            fioElems.reserve(funcInOutTids.size());
            for (uint32_t ptid : funcInOutTids) fioElems.push_back(buildChildRType(ptid));
            bodyVals.push_back(llvm::ConstantArray::get(funcInOutArrTy, fioElems));
        }
        if (hasUncommon) {
            std::vector<llvm::Constant*> mElems;
            mElems.reserve(uncommonMethodNameOffs.size());
            for (size_t mi = 0; mi < uncommonMethodNameOffs.size(); mi++) {
                int32_t mnoff = uncommonMethodNameOffs[mi];
                llvm::Constant* mtypOff = llvm::ConstantInt::get(i32Ty, kStubFuncTypeOff);
                if (inMethodSigDepth == 0 && mi < typeMethodTids.size() && !isEmptyFuncSig(ul, typeMethodTids[mi])) {
                    if (useRelMachO) {
                        inMethodSigDepth++;
                        llvm::Constant* mtypeRT = buildRType(typeMethodTids[mi], "", 0, nullptr, 0, true);
                        inMethodSigDepth--;
                        mtypOff = relOff32(mtypeRT, rtPtr);
                    } else {
                        llvm::Constant* slotIdx[5] = {
                            zero32, one32,
                            llvm::ConstantInt::get(i32Ty, uncommonMethodsBodyIdx),
                            llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(mi)),
                            one32,
                        };
                        registerMethodTypeOffSlot(wrapTy, wrapGV, slotIdx, typeMethodTids[mi]);
                    }
                }
                llvm::Constant* ifnOff = llvm::ConstantInt::get(i32Ty, 0);
                llvm::Constant* tfnOff = llvm::ConstantInt::get(i32Ty, 0);
                if (useRelMachO && bakedMethodsPtr && mi < typeMethods.size()) {
                    const std::string& want = typeMethods[mi];
                    size_t nb = bakedMethodsPtr->size();
                    for (size_t step = 0; step < nb; step++) {
                        const auto& be = (*bakedMethodsPtr)[(mi + step) % nb];
                        std::string base = be.name;
                        size_t lp = base.find('(');
                        if (lp != std::string::npos) base.resize(lp);
                        bool match = (base == want);
                        if (!match) {
                            size_t dot = base.rfind('.');
                            if (dot != std::string::npos && base.compare(dot + 1, base.size() - dot - 1, want) == 0) {
                                match = true;
                            }
                        }
                        if (match) {
                            if (be.mfn) ifnOff = relOff32(be.mfn, rtPtr);
                            llvm::Function* tf = be.tfn ? be.tfn : be.mfn;
                            if (tf) tfnOff = relOff32(tf, rtPtr);
                            break;
                        }
                    }
                }
                mElems.push_back(llvm::ConstantStruct::get(abiMethodTy, {
                    llvm::ConstantInt::get(i32Ty, mnoff), mtypOff, ifnOff, tfnOff,
                }));
            }
            if (inMethodSigDepth > 0 && !typeMethodTids.empty() && tid > 0 && tid < ul.types.size()) {
                deferredMtypByPtr[rtPtr] = DeferredMtypInfo{wrapGV, wrapTy, uncommonMethodsBodyIdx, typeMethodTids};
            }
            bodyVals.push_back(llvm::ConstantArray::get(uncommonMethodsArrTy, mElems));
        }

        llvm::Constant* metaVal = makeRTypeMeta(wrapGV, hash64, rawSym, gvTag);
        auto* bodyVal = llvm::ConstantStruct::get(bodyTy, bodyVals);
        wrapGV->setInitializer(llvm::ConstantStruct::get(wrapTy, {metaVal, bodyVal, abiNameCda}));

        if (inMethodSigDepth == 0 && hirKind != TypePointer && tid > 0 && tid < ul.types.size()) {
            if (auto pit = ptrWithMethodsByElem.find(tid); pit != ptrWithMethodsByElem.end()) {
                buildRType(pit->second, "", 0, nullptr, 0, true);
            }
        }
        if (hirKind == TypeMap || hirKind == TypeSlice || hirKind == TypeChan ||
            hirKind == TypeArray || hirKind == TypeSignature ||
            (hirKind == TypeStruct && !isNamed)) {
            ul.typelink_regs.push_back(rtPtr);
        }
        return rtPtr;
    }

    void decodeVTables(WireReader& r, std::vector<RTypeMethodsReg>& vtable_method_regs) {
        uint32_t n_vtables = r.u32();
        ul.vtables.resize(n_vtables, nullptr);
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
        bool useRelRM = ul.isMachO();
        auto* rmRelTy = llvm::StructType::get(sess->ctx, {i32Ty, i32Ty, i32Ty, i32Ty});

        for (uint32_t vi = 0; vi < n_vtables; vi++) {
            auto& dvt = decodedVTables[vi];
            dvt.vt_sym = r.str();
            dvt.concrete_sym = r.str();
            dvt.concrete_tid = r.u32();
            dvt.type_hash = static_cast<uint64_t>(r.i64());
            std::string dvtCanon = (dvt.concrete_tid < ul.types.size()) ? typeCanonicalKey(dvt.concrete_tid, 0) : "";
            if (dvt.type_hash != 0 && !dvt.concrete_sym.empty()) {
                vtableHashByTid[dvt.concrete_tid] = {dvt.concrete_sym, dvt.type_hash};
                if (!dvtCanon.empty()) vtableHashByCanon[dvtCanon] = {dvt.concrete_sym, dvt.type_hash};
            }
            uint32_t nm = r.u32();
            dvt.msyms.resize(nm);
            for (uint32_t mi = 0; mi < nm; mi++) dvt.msyms[mi] = r.str();
            uint32_t nam = r.u32();
            struct AllMethodEntry { std::string name, sym, direct_sym; };
            std::vector<AllMethodEntry> all_methods(nam);
            for (uint32_t mi = 0; mi < nam; mi++) {
                all_methods[mi].name = r.str();
                all_methods[mi].sym = r.str();
                all_methods[mi].direct_sym = r.str();
            }
            dvt.methodsGVPtr = llvm::ConstantPointerNull::get(ptrTy);
            dvt.numMethods = nam;
            if (nam > 0) {
                std::vector<BakedMethodEntry> bakedEntries;
                bakedEntries.reserve(nam);
                std::vector<llvm::Constant*> rme;
                rme.reserve(nam);
                llvm::Type* entryTy = useRelRM ? static_cast<llvm::Type*>(rmRelTy)
                                               : static_cast<llvm::Type*>(ul.rmethodStructTy());
                auto* mArrTy = llvm::ArrayType::get(entryTy, nam);
                auto* mGV = new llvm::GlobalVariable(
                    mod, mArrTy, true, llvm::GlobalValue::InternalLinkage,
                    nullptr, "__llgo2_rmethods." + std::to_string(vi));
                for (uint32_t mi = 0; mi < nam; mi++) {
                    const auto& am = all_methods[mi];
                    auto* mnData = llvm::ConstantDataArray::getString(sess->ctx, am.name, true);
                    auto* mnGV = new llvm::GlobalVariable(
                        mod, mnData->getType(), true, llvm::GlobalValue::PrivateLinkage, mnData,
                        ".rmname." + std::to_string(vi) + "." + std::to_string(mi));
                    llvm::Function* mfn = resolveOrCreateStubFn(am.sym);
                    llvm::Function* tfn = am.direct_sym.empty() ? mfn : resolveOrCreateStubFn(am.direct_sym);
                    bakedEntries.push_back({am.name, mfn, tfn});
                    if (useRelRM) {
                        rme.push_back(llvm::ConstantStruct::get(rmRelTy, {
                            relOff32(mnGV, mGV),
                            llvm::ConstantInt::get(i32Ty, static_cast<uint32_t>(am.name.size())),
                            relOff32(mfn, mGV),
                            relOff32(tfn, mGV),
                        }));
                    } else {
                        rme.push_back(llvm::ConstantStruct::get(ul.rmethodStructTy(), {
                            mnGV,
                            llvm::ConstantInt::get(i64Ty, am.name.size()),
                            mfn ? static_cast<llvm::Constant*>(mfn) : llvm::ConstantPointerNull::get(ptrTy),
                            tfn ? static_cast<llvm::Constant*>(tfn) : llvm::ConstantPointerNull::get(ptrTy),
                        }));
                    }
                }
                mGV->setInitializer(llvm::ConstantArray::get(mArrTy, rme));
                dvt.methodsGVPtr = mGV;
                auto updateBundle = [&](VTableMethodBundle& cur, std::vector<BakedMethodEntry> entries) {
                    if (!cur.methodsGVPtr || dvt.numMethods > cur.numMethods) {
                        cur.methodsGVPtr = dvt.methodsGVPtr;
                        cur.numMethods = dvt.numMethods;
                        cur.entries = std::move(entries);
                    }
                };
                if (!dvtCanon.empty()) {
                    updateBundle(vtableMethodsByTid[dvt.concrete_tid], bakedEntries);
                    updateBundle(vtableMethodsByCanon[dvtCanon], std::move(bakedEntries));
                } else {
                    updateBundle(vtableMethodsByTid[dvt.concrete_tid], std::move(bakedEntries));
                }
            }
        }

        vtable_method_regs.assign(n_vtables, RTypeMethodsReg{});
        for (uint32_t vi = 0; vi < n_vtables; vi++) {
            const auto& dvt = decodedVTables[vi];
            if (dvt.concrete_tid == 0 && dvt.concrete_sym.empty()) {
                ul.vtables[vi] = llvm::ConstantPointerNull::get(ptrTy);
                continue;
            }
            llvm::Constant* rtypePtr = buildRType(
                dvt.concrete_tid, dvt.concrete_sym, dvt.type_hash, dvt.methodsGVPtr, dvt.numMethods, true);
            if (dvt.numMethods > 0 && dvt.methodsGVPtr) {
                vtable_method_regs[vi] = {rtypePtr, dvt.methodsGVPtr, dvt.numMethods};
                if (dvt.msyms.empty()) ul.method_rtype_regs.push_back(vtable_method_regs[vi]);
            }
            if (dvt.msyms.empty()) {
                ul.vtables[vi] = rtypePtr;
            } else {
                std::vector<llvm::Constant*> mptrs;
                mptrs.reserve(dvt.msyms.size() + 3);
                mptrs.push_back(llvm::ConstantPointerNull::get(ptrTy));
                mptrs.push_back(rtypePtr);
                mptrs.push_back(llvm::ConstantExpr::getIntToPtr(
                    llvm::ConstantInt::get(wordTy, static_cast<uint32_t>(dvt.type_hash)), ptrTy));
                for (const auto& msym : dvt.msyms) {
                    llvm::Function* mfn = resolveOrCreateStubFn(msym);
                    mptrs.push_back(mfn ? static_cast<llvm::Constant*>(mfn) : llvm::ConstantPointerNull::get(ptrTy));
                }
                auto* arrTy = llvm::ArrayType::get(ptrTy, mptrs.size());
                ul.vtables[vi] = new llvm::GlobalVariable(
                    mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(arrTy, mptrs), dvt.vt_sym);
            }
        }
    }
};

UnitLowering::UnitLowering(llvm::LLVMContext& c, llvm::Module& m, uint32_t ps, uint32_t ws, uint32_t tc)
    : ctx(c),
      mod(m),
      ptr_size(ps),
      word_size(ws),
      caps(tc),
      is_wasm((tc & CapWasm) != 0),
      is_embedded((tc & CapEmbedded) != 0) {}

UnitLowering::~UnitLowering() = default;

static RttiBuilder& ensureRttiBuilder(llgo2_session* sess, llvm::Module& mod, UnitLowering& ul) {
    if (!ul.rtti) {
        ul.rtti = std::make_unique<RttiBuilder>(sess, mod, ul);
    }
    return *ul.rtti;
}

void decode_rtti_and_vtables(llgo2_session* sess,
                             llvm::Module& mod,
                             UnitLowering& ul,
                             WireReader& r,
                             std::vector<RTypeMethodsReg>& vtable_method_regs) {
    ensureRttiBuilder(sess, mod, ul).decodeVTables(r, vtable_method_regs);
}

llvm::Constant* emit_or_get_rtype(llgo2_session* sess,
                                  llvm::Module& mod,
                                  UnitLowering& ul,
                                  uint32_t tid) {
    if (tid == 0 || tid >= ul.types.size()) {
        return llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(sess->ctx));
    }
    if (auto it = ul.rtype_by_tid.find(tid); it != ul.rtype_by_tid.end()) {
        return it->second;
    }
    return ensureRttiBuilder(sess, mod, ul).buildRType(tid, "", 0, nullptr, 0, true);
}

namespace {

void fillExactGCBitmap(const UnitLowering& ul, uint32_t tid, int64_t baseOff,
                       std::vector<uint8_t>& out, int depth) {
    if (tid == 0 || tid >= ul.types.size() || depth > 256) return;
    const auto& td = ul.types[tid];
    if (td.ptr_data <= 0) return;
    auto setWordBit = [&](int64_t byteOff) {
        if (byteOff < 0 || ul.ptr_size <= 0) return;
        int64_t w = byteOff / ul.ptr_size;
        size_t bi = static_cast<size_t>(w >> 3);
        if (bi < out.size()) {
            out[bi] |= static_cast<uint8_t>(1u << (w & 7));
        }
    };
    switch (td.kind) {
        case TypePointer:
        case TypeUnsafePtr:
        case TypeMap:
        case TypeChan:
        case TypeSignature:
        case TypeString:
        case TypeSlice:
            setWordBit(baseOff);
            return;
        case TypeInterface:
            setWordBit(baseOff);
            setWordBit(baseOff + ul.ptr_size);
            return;
        case TypeArray:
            if (td.length > 0 && td.elem > 0 && td.elem < ul.types.size()) {
                const auto& et = ul.types[td.elem];
                if (et.ptr_data > 0 && et.size > 0) {
                    int64_t maxOff = static_cast<int64_t>(out.size()) * 8 * ul.ptr_size;
                    for (int64_t i = 0; i < td.length; i++) {
                        int64_t off = baseOff + i * et.size;
                        if (off >= maxOff) break;
                        fillExactGCBitmap(ul, td.elem, off, out, depth + 1);
                    }
                }
            }
            return;
        case TypeStruct:
        case TypeTuple:
            for (const auto& f : td.fields) {
                fillExactGCBitmap(ul, f.type, baseOff + f.offset, out, depth + 1);
            }
            return;
        default: {
            int64_t nwords = (td.ptr_data + ul.ptr_size - 1) / ul.ptr_size;
            if (nwords > 64) nwords = 64;
            for (int64_t w = 0; w < nwords; w++) {
                if (((td.bitmap >> static_cast<unsigned>(w)) & 1ULL) != 0ULL) {
                    setWordBit(baseOff + w * ul.ptr_size);
                }
            }
            return;
        }
    }
}

llvm::Constant* getOrCreateExactGCDataBytes(llgo2_session* sess, llvm::Module& mod,
                                            const std::vector<uint8_t>& bytes,
                                            std::string* outSuffix = nullptr) {
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0xcbf29ce484222325ULL ^ 0x9e3779b97f4a7c15ULL;
    for (uint8_t b : bytes) {
        h1 ^= static_cast<uint64_t>(b);
        h1 *= 1099511628211ULL;
        h2 ^= static_cast<uint64_t>(b) + 0x51u;
        h2 *= 0x100000001b3ULL;
        h2 ^= (h2 >> 29);
    }
    char suf[64];
    std::snprintf(suf, sizeof(suf), "x.%zu.%016llx%016llx",
                  bytes.size(),
                  static_cast<unsigned long long>(h1),
                  static_cast<unsigned long long>(h2));
    if (outSuffix) *outSuffix = suf;
    std::string nm = std::string("__llgo2_gcdata.") + suf;
    if (auto* gv = mod.getGlobalVariable(nm)) return gv;
    auto* cda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(bytes));
    return new llvm::GlobalVariable(
        mod, cda->getType(), true, llvm::GlobalValue::LinkOnceODRLinkage, cda, nm);
}

} // namespace

llvm::Constant* emit_or_get_gcdata(llgo2_session* sess, llvm::Module& mod, UnitLowering& ul, uint32_t tid) {
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
    if (tid == 0 || tid >= ul.types.size()) return llvm::ConstantPointerNull::get(ptrTy);
    const auto& td = ul.types[tid];
    if (td.ptr_data <= 0 || ul.ptr_size <= 0) return llvm::ConstantPointerNull::get(ptrTy);
    if (td.ptr_data <= 64 * ul.ptr_size) {
        uint64_t bm = td.bitmap;
        if (bm == 0) {
            std::vector<uint8_t> tmp(8, 0);
            fillExactGCBitmap(ul, tid, 0, tmp, 0);
            for (int k = 0; k < 8; k++) bm |= (static_cast<uint64_t>(tmp[k]) << (k * 8));
            if (bm == 0) bm = (td.kind == TypeInterface) ? 3ULL : 1ULL;
        }
        char hexbuf[24];
        std::snprintf(hexbuf, sizeof(hexbuf), "%llx", static_cast<unsigned long long>(bm));
        std::string nm = std::string("__llgo2_gcdata.") + hexbuf;
        if (auto* gv = mod.getGlobalVariable(nm)) return gv;
        uint8_t bytes[8];
        for (int k = 0; k < 8; k++) bytes[k] = static_cast<uint8_t>((bm >> (k * 8)) & 0xFFu);
        auto* cda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(bytes, 8));
        return new llvm::GlobalVariable(
            mod, cda->getType(), true, llvm::GlobalValue::LinkOnceODRLinkage, cda, nm);
    }
    // Cap materialized .rodata bitmap at 256 KiB ptrdata (<= 4 KiB bitmap); huge arrays
    // use __llgo2_alloc_gc_typed with repeated element descriptors instead.
    if (td.ptr_data > 262144) return llvm::ConstantPointerNull::get(ptrTy);
    int64_t nwords = (td.ptr_data + ul.ptr_size - 1) / ul.ptr_size;
    int64_t nbytes = (nwords + 7) >> 3;
    std::vector<uint8_t> bytes(static_cast<size_t>(nbytes), 0);
    fillExactGCBitmap(ul, tid, 0, bytes, 0);
    return getOrCreateExactGCDataBytes(sess, mod, bytes);
}

bool slice_elem_needs_typed_gc(const UnitLowering& ul, uint32_t elemTid) {
    if (elemTid == 0 || elemTid >= ul.types.size() || ul.ptr_size <= 0) return false;
    const auto& et = ul.types[elemTid];
    if (et.ptr_data <= 0 || et.size <= 0) return false;
    if (et.ptr_data > 262144) return false;
    if (et.ptr_data < et.size) return true;
    if (et.ptr_data > 64 * ul.ptr_size) return true;
    int64_t nwords = (et.ptr_data + ul.ptr_size - 1) / ul.ptr_size;
    uint64_t allMask = (nwords >= 64) ? ~0ULL : ((1ULL << static_cast<unsigned>(nwords)) - 1ULL);
    if (et.bitmap != 0 && (et.bitmap & allMask) != allMask) return true;
    return false;
}

llvm::Constant* emit_or_get_gc_elem_desc(llgo2_session* sess, llvm::Module& mod, UnitLowering& ul, uint32_t elemTid) {
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
    if (elemTid == 0 || elemTid >= ul.types.size()) return llvm::ConstantPointerNull::get(ptrTy);
    const auto& et = ul.types[elemTid];
    if (et.size <= 0 || et.ptr_data <= 0) return llvm::ConstantPointerNull::get(ptrTy);
    llvm::Constant* gcDataPtr = emit_or_get_gcdata(sess, mod, ul, elemTid);
    if (llvm::isa<llvm::ConstantPointerNull>(gcDataPtr)) {
        return llvm::ConstantPointerNull::get(ptrTy);
    }
    std::string gcSuffix;
    if (auto* gcGV = llvm::dyn_cast<llvm::GlobalVariable>(gcDataPtr)) {
        llvm::StringRef n = gcGV->getName();
        if (n.starts_with("__llgo2_gcdata.")) n = n.drop_front(15);
        gcSuffix = n.str();
    } else {
        gcSuffix = "t" + std::to_string(elemTid);
    }
    std::string nm = "__llgo2_gcelem." + std::to_string(et.size) + "." + std::to_string(et.ptr_data) + "." + gcSuffix;
    if (auto* gv = mod.getGlobalVariable(nm)) return gv;
    auto* wordTy = ul.wordIntTy();
    auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
    auto* i8Ty = llvm::Type::getInt8Ty(sess->ctx);
    uint8_t align = static_cast<uint8_t>(et.align > 0 ? et.align : ul.ptr_size);
    auto* init = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
        llvm::ConstantInt::get(wordTy, et.size),
        llvm::ConstantInt::get(wordTy, et.ptr_data),
        llvm::ConstantInt::get(i32Ty, 0),
        llvm::ConstantInt::get(i8Ty, 0),
        llvm::ConstantInt::get(i8Ty, align),
        llvm::ConstantInt::get(i8Ty, align),
        llvm::ConstantInt::get(i8Ty, 0),
        llvm::ConstantPointerNull::get(ptrTy),
        gcDataPtr,
        llvm::ConstantInt::get(i32Ty, 0),
        llvm::ConstantInt::get(i32Ty, 0),
    });
    return new llvm::GlobalVariable(
        mod, ul.rtypeStructTy(), true, llvm::GlobalValue::LinkOnceODRLinkage, init, nm);
}

void emit_module_epilogue(llgo2_session* sess,
                          llvm::Module& mod,
                          UnitLowering& ul,
                          const std::vector<GlobalRootInfo>& gc_global_roots,
                          const std::string& entry_main,
                          bool entry_main_is_coro,
                          uint8_t rt_init_flags,
                          bool has_pgo_gen,
                          const std::vector<std::string>& init_syms) {
    auto* voidTy = llvm::Type::getVoidTy(sess->ctx);
    auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
    auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);

    if (!gc_global_roots.empty() || !ul.ptr_rtype_regs.empty() || !ul.typelink_regs.empty() ||
        !ul.typeoff_regs.empty() || !ul.method_rtype_regs.empty()) {
        bool useRelTables = !ul.isWasm() && ul.isMachO();
        auto makePtrOrRelTable = [&](const std::vector<llvm::Constant*>& targets, const char* gvName) -> llvm::GlobalVariable* {
            if (useRelTables) {
                auto* arrTy = llvm::ArrayType::get(i32Ty, targets.size());
                auto* gv = new llvm::GlobalVariable(
                    mod, arrTy, true, llvm::GlobalValue::InternalLinkage, nullptr, gvName);
                std::vector<llvm::Constant*> offs;
                offs.reserve(targets.size());
                for (auto* t : targets) offs.push_back(makeRelOff32(sess->ctx, t, gv));
                gv->setInitializer(llvm::ConstantArray::get(arrTy, offs));
                return gv;
            }
            auto* arrTy = llvm::ArrayType::get(ptrTy, targets.size());
            return new llvm::GlobalVariable(
                mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                llvm::ConstantArray::get(arrTy, targets), gvName);
        };

        auto* ctorTy = llvm::FunctionType::get(voidTy, false);
        auto* ctorFn = llvm::Function::Create(
            ctorTy, llvm::GlobalValue::InternalLinkage, "__llgo2_pkg_ctor", &mod);
        if (!ul.isWasm()) {
            if (ul.isMachO()) {
                ctorFn->setSection("__TEXT,__text_startup,regular,pure_instructions");
            } else if (ul.isELF()) {
                ctorFn->setSection(".text.startup");
            }
        }
        ctorFn->addFnAttr(llvm::Attribute::OptimizeForSize);
        auto* cbb = llvm::BasicBlock::Create(sess->ctx, "entry", ctorFn);
        llvm::IRBuilder<> cb(cbb);

        auto emitPtrBatchCall = [&](const std::vector<llvm::Constant*>& items, int64_t count,
                                    const char* gvName, const char* relSym, const char* absSym) {
            auto* tblGV = makePtrOrRelTable(items, gvName);
            cb.CreateCall(ul.getOrDeclareRuntime(useRelTables ? relSym : absSym),
                          {tblGV, llvm::ConstantInt::get(i64Ty, count)});
        };

        if (!gc_global_roots.empty()) {
            std::vector<llvm::Constant*> ptrGlobals;
            std::vector<GlobalRootInfo> fullGlobals;
            ptrGlobals.reserve(gc_global_roots.size());
            for (const auto& gr : gc_global_roots) {
                if (gr.ptr_data == static_cast<int64_t>(ul.ptr_size) && gr.bitmap == 1ULL) {
                    ptrGlobals.push_back(gr.gv);
                } else {
                    fullGlobals.push_back(gr);
                }
            }
            if (ptrGlobals.size() == 1) {
                cb.CreateCall(ul.getOrDeclareRuntime("__llgo2_gc_register_global"), {
                    ptrGlobals[0],
                    llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ul.ptr_size)),
                    llvm::ConstantInt::get(i64Ty, 1),
                });
            } else if (ptrGlobals.size() > 1) {
                emitPtrBatchCall(ptrGlobals, static_cast<int64_t>(ptrGlobals.size()), "__llgo2_gc_ptr_roots",
                                 "__llgo2_gc_register_globals_ptr_batch_rel", "__llgo2_gc_register_globals_ptr_batch");
            }
            if (fullGlobals.size() == 1) {
                cb.CreateCall(ul.getOrDeclareRuntime("__llgo2_gc_register_global"), {
                    fullGlobals[0].gv,
                    llvm::ConstantInt::get(i64Ty, fullGlobals[0].ptr_data),
                    llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(fullGlobals[0].bitmap)),
                });
            } else if (fullGlobals.size() > 1) {
                auto* entTy = useRelTables
                    ? llvm::StructType::get(sess->ctx, {i32Ty, i32Ty, i64Ty, i64Ty})
                    : llvm::StructType::get(sess->ctx, {ptrTy, i64Ty, i64Ty});
                auto* arrTy = llvm::ArrayType::get(entTy, fullGlobals.size());
                auto* tblGV = new llvm::GlobalVariable(
                    mod, arrTy, true, llvm::GlobalValue::InternalLinkage, nullptr, "__llgo2_gc_roots");
                std::vector<llvm::Constant*> ents;
                ents.reserve(fullGlobals.size());
                for (const auto& gr : fullGlobals) {
                    auto* pdV = llvm::ConstantInt::get(i64Ty, gr.ptr_data);
                    auto* bmV = llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(gr.bitmap));
                    if (useRelTables) {
                        ents.push_back(llvm::ConstantStruct::get(entTy, {
                            makeRelOff32(sess->ctx, gr.gv, tblGV), llvm::ConstantInt::get(i32Ty, 0), pdV, bmV,
                        }));
                    } else {
                        ents.push_back(llvm::ConstantStruct::get(entTy, {gr.gv, pdV, bmV}));
                    }
                }
                tblGV->setInitializer(llvm::ConstantArray::get(arrTy, ents));
                cb.CreateCall(ul.getOrDeclareRuntime(
                                  useRelTables ? "__llgo2_gc_register_globals_batch_rel" : "__llgo2_gc_register_globals_batch"),
                              {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ents.size()))});
            }
        }
        auto emitPairBatch = [&](const std::vector<std::pair<llvm::Constant*, llvm::Constant*>>& regs,
                                 const char* gvName, const char* relSym, const char* absSym) {
            if (ul.isWasm() || regs.empty()) return;
            std::vector<llvm::Constant*> flat;
            std::unordered_set<llvm::Constant*> seen;
            flat.reserve(regs.size() * 2);
            for (const auto& pr : regs) {
                if (!seen.insert(pr.first).second) continue;
                flat.push_back(pr.first);
                flat.push_back(pr.second);
            }
            if (!flat.empty()) {
                emitPtrBatchCall(flat, static_cast<int64_t>(flat.size() / 2), gvName, relSym, absSym);
            }
        };
        emitPairBatch(ul.ptr_rtype_regs, "__llgo2_ptr_regs",
                      "__llgo2_rtype_set_ptr_batch_rel", "__llgo2_rtype_set_ptr_batch");
        if (!ul.isWasm() && !ul.typelink_regs.empty()) {
            std::vector<llvm::Constant*> uniqTL;
            std::unordered_set<llvm::Constant*> seenTL;
            uniqTL.reserve(ul.typelink_regs.size());
            for (auto* c : ul.typelink_regs) {
                if (seenTL.insert(c).second) uniqTL.push_back(c);
            }
            emitPtrBatchCall(uniqTL, static_cast<int64_t>(uniqTL.size()), "__llgo2_typelink_regs",
                             "__llgo2_typelinks_add_batch_rel", "__llgo2_typelinks_add_batch");
        }
        emitPairBatch(ul.typeoff_regs, "__llgo2_typeoff_regs",
                      "__llgo2_rtype_set_type_off_batch_rel", "__llgo2_rtype_set_type_off_batch");
        if (!ul.method_rtype_regs.empty()) {
            std::unordered_map<llvm::Constant*, size_t> bestIdx;
            std::vector<RTypeMethodsReg> uniqMR;
            uniqMR.reserve(ul.method_rtype_regs.size());
            for (const auto& mr : ul.method_rtype_regs) {
                auto it = bestIdx.find(mr.rtypePtr);
                if (it == bestIdx.end()) {
                    bestIdx[mr.rtypePtr] = uniqMR.size();
                    uniqMR.push_back(mr);
                } else if (mr.numMethods > uniqMR[it->second].numMethods) {
                    uniqMR[it->second] = mr;
                }
            }
            if (uniqMR.size() == 1) {
                int64_t nm = useRelTables ? -uniqMR[0].numMethods : uniqMR[0].numMethods;
                cb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rtype_set_methods"), {
                    uniqMR[0].rtypePtr, uniqMR[0].methodsPtr, llvm::ConstantInt::get(i64Ty, nm),
                });
            } else if (uniqMR.size() > 1) {
                auto* i16Ty = llvm::Type::getInt16Ty(sess->ctx);
                std::vector<llvm::Constant*> pairs, counts;
                pairs.reserve(uniqMR.size() * 2);
                counts.reserve(uniqMR.size());
                for (const auto& mr : uniqMR) {
                    pairs.push_back(mr.rtypePtr);
                    pairs.push_back(mr.methodsPtr);
                    counts.push_back(llvm::ConstantInt::get(i16Ty, static_cast<uint16_t>(mr.numMethods)));
                }
                auto* cArrTy = llvm::ArrayType::get(i16Ty, counts.size());
                auto* cGV = new llvm::GlobalVariable(
                    mod, cArrTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(cArrTy, counts), "__llgo2_method_cnts");
                auto* pGV = makePtrOrRelTable(pairs, "__llgo2_method_regs");
                cb.CreateCall(ul.getOrDeclareRuntime(
                                  useRelTables ? "__llgo2_rtype_set_methods_batch_rel" : "__llgo2_rtype_set_methods_batch"),
                              {pGV, cGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(uniqMR.size()))});
            }
        }
        cb.CreateRetVoid();
        auto* ctorElemTy = llvm::StructType::get(sess->ctx, {i32Ty, ptrTy, ptrTy});
        auto* ctorElem = llvm::ConstantStruct::get(ctorElemTy, {
            llvm::ConstantInt::get(i32Ty, 65534), ctorFn, llvm::ConstantPointerNull::get(ptrTy),
        });
        auto* ctorArrTy = llvm::ArrayType::get(ctorElemTy, 1);
        new llvm::GlobalVariable(
            mod, ctorArrTy, false, llvm::GlobalValue::AppendingLinkage,
            llvm::ConstantArray::get(ctorArrTy, {ctorElem}), "llvm.global_ctors");
    }

    // Synthesize native C main(argc, argv) invoking all InitSyms in order then EntryMain.
    if (!entry_main.empty()) {
        const bool rt_pruned = (rt_init_flags & 1u) != 0;
        const bool uses_alloc = !rt_pruned || (rt_init_flags & 2u) != 0;
        const bool uses_conc = !rt_pruned || (rt_init_flags & 4u) != 0 || entry_main_is_coro;
        const bool uses_args = !rt_pruned || (rt_init_flags & 8u) != 0;
        const bool uses_panic = !rt_pruned || (rt_init_flags & 16u) != 0;
        const bool need_rt_init = uses_alloc || uses_conc || uses_panic || !init_syms.empty();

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

        if (need_rt_init || uses_args) {
            std::string mainPfx;
            if (entry_main.size() > 12 && entry_main.compare(entry_main.size() - 12, 12, ".main$gspawn") == 0) {
                mainPfx = entry_main.substr(0, entry_main.size() - 11);
            } else if (entry_main.size() > 11 && entry_main.compare(entry_main.size() - 11, 11, ".main$spawn") == 0) {
                mainPfx = entry_main.substr(0, entry_main.size() - 10);
            } else if (entry_main.size() > 5 && entry_main.compare(entry_main.size() - 5, 5, ".main") == 0) {
                mainPfx = entry_main.substr(0, entry_main.size() - 4);
            }
            if (!mainPfx.empty() && mainPfx != "main.") {
                auto* pfxData = llvm::ConstantDataArray::getString(sess->ctx, mainPfx, true);
                auto* pfxStrGV = new llvm::GlobalVariable(
                    mod, pfxData->getType(), true, llvm::GlobalValue::PrivateLinkage, pfxData, ".main.pkg.pfx");
                new llvm::GlobalVariable(
                    mod, ptrTy, true, llvm::GlobalValue::ExternalLinkage, pfxStrGV, "__llgo2_main_pkg_prefix");
            }
        }
        auto resolveVoidFn = [&](const std::string& sym) -> llvm::Function* {
            if (auto it = ul.funcs_by_sym.find(sym); it != ul.funcs_by_sym.end()) return it->second;
            auto* f = llvm::Function::Create(llvm::FunctionType::get(voidTy, false),
                                             llvm::Function::ExternalLinkage, sym, &mod);
            ul.funcs_by_sym[sym] = f;
            return f;
        };

        if (entry_main == "__llgo2_lib_init") {
            // Library build (-buildmode=c-archive / c-shared): initialize Go runtime &
            // package init() functions via a native constructor without defining C main().
            auto* libCtor = llvm::Function::Create(
                llvm::FunctionType::get(voidTy, false),
                llvm::GlobalValue::InternalLinkage, "__llgo2_lib_ctor", &mod);
            llvm::IRBuilder<> lb(llvm::BasicBlock::Create(sess->ctx, "entry", libCtor));
            if (need_rt_init) lb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init"));
            for (const auto& isym : init_syms) {
                lb.CreateCall(resolveVoidFn(isym));
                if (ul.isNativeGoGC() && uses_conc) {
                    lb.CreateCall(ul.getOrDeclareRuntime("__llgo2_run_init_susp"));
                }
            }
            lb.CreateRetVoid();
            auto* ctorElemTy = llvm::StructType::get(sess->ctx, {i32Ty, ptrTy, ptrTy});
            llvm::SmallVector<llvm::Constant*, 4> elems;
            if (auto* existing = mod.getGlobalVariable("llvm.global_ctors")) {
                if (auto* arr = llvm::dyn_cast_or_null<llvm::ConstantArray>(existing->getInitializer())) {
                    for (unsigned i = 0; i < arr->getNumOperands(); i++) {
                        elems.push_back(arr->getOperand(i));
                    }
                }
                existing->eraseFromParent();
            }
            elems.push_back(llvm::ConstantStruct::get(ctorElemTy, {
                llvm::ConstantInt::get(i32Ty, 65535), libCtor, llvm::ConstantPointerNull::get(ptrTy),
            }));
            auto* ctorArrTy = llvm::ArrayType::get(ctorElemTy, elems.size());
            new llvm::GlobalVariable(
                mod, ctorArrTy, false, llvm::GlobalValue::AppendingLinkage,
                llvm::ConstantArray::get(ctorArrTy, elems), "llvm.global_ctors");
        } else {
            auto* cMain = llvm::Function::Create(
                llvm::FunctionType::get(i32Ty, {i32Ty, ptrTy}, false),
                llvm::Function::ExternalLinkage, "main", &mod);
            llvm::IRBuilder<> mb(llvm::BasicBlock::Create(sess->ctx, "entry", cMain));
            if (need_rt_init) mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init"));
            if (uses_args) mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init_args"), {cMain->getArg(0), cMain->getArg(1)});

            llvm::Function* goMain = resolveVoidFn(entry_main);
            if (!need_rt_init && !uses_args && !entry_main_is_coro && init_syms.empty()) {
                mb.CreateCall(goMain);
                mb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
            } else {
                auto* rtMainTy = llvm::FunctionType::get(voidTy, false);
                auto* rtMainFn = llvm::Function::Create(rtMainTy, llvm::GlobalValue::ExternalLinkage, "runtime.main", &mod);
                rtMainFn->addFnAttr(llvm::Attribute::NoInline);
                rtMainFn->addFnAttr("frame-pointer", "all");
                {
                    llvm::IRBuilder<> rb(llvm::BasicBlock::Create(sess->ctx, "entry", rtMainFn));
                    for (const auto& isym : init_syms) {
                        rb.CreateCall(resolveVoidFn(isym));
                        if (ul.isNativeGoGC() && uses_conc) {
                            rb.CreateCall(ul.getOrDeclareRuntime("__llgo2_run_init_susp"));
                        }
                    }
                    if (entry_main_is_coro) rb.CreateCall(ul.getOrDeclareRuntime("__llgo2_sched_begin_main"));
                    rb.CreateCall(goMain);
                    if (entry_main_is_coro) rb.CreateCall(ul.getOrDeclareRuntime("__llgo2_sched_run"));
                    rb.CreateRetVoid();
                }
                auto* rtGoexitFn = llvm::Function::Create(rtMainTy, llvm::GlobalValue::ExternalLinkage, "runtime.goexit", &mod);
                rtGoexitFn->addFnAttr(llvm::Attribute::NoInline);
                rtGoexitFn->addFnAttr("frame-pointer", "all");
                {
                    llvm::IRBuilder<> gb(llvm::BasicBlock::Create(sess->ctx, "entry", rtGoexitFn));
                    gb.CreateCall(rtMainFn);
                    gb.CreateRetVoid();
                }
                mb.CreateCall(rtGoexitFn);
                if (!entry_main_is_coro && ul.isNativeGoGC() && uses_conc) {
                    mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_exit_main"));
                }
                if (ul.isNativeGoGC() && !has_pgo_gen) {
                    mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_exit_fast"), {llvm::ConstantInt::get(i32Ty, 0)});
                }
                mb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
            }
        }
    }

    // Hide linker-deduplicated compiler metadata globals and non-exported Go definitions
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
