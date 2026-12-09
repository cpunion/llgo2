#include "cshim_internal.h"

#include <functional>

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

static llvm::Constant* rtti_engine(llgo2_session* sess,
                                   llvm::Module& mod,
                                   UnitLowering& ul,
                                   WireReader* rPtr,
                                   std::vector<RTypeMethodsReg>* vtable_method_regs,
                                   uint32_t single_tid) {
    // 3b. Decode & emit static constant interface vtables + full Go 1.27 internal/abi.*Type descriptors.
    // Every static descriptor has layout: { llgo2.rtype_meta (48B), <exact abi.*Type>, [M x i8] abi.Name }.
    // The *abi.Type pointer points to field 1 (&wrapper.abi_type), so:
    //   - Go reflect/reflectlite reads exact abi.Type/StructType/SliceType/PtrType/ArrayType/MapType/InterfaceType;
    //   - abi.Type.Str holds the positive byte offset to the trailing abi.Name bytes;
    //   - llgo2 runtime reads ((llgo2_rtype_meta*)rt) - 1 after verifying LLGO2_RTYPE_MAGIC.
    uint32_t n_vtables = rPtr ? rPtr->u32() : 0;
    if (rPtr) {
        ul.vtables.resize(n_vtables, nullptr);
    }
    auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
    auto* wordTyTop = ul.wordIntTy();
    auto* i64TyTop = llvm::Type::getInt64Ty(sess->ctx);
    auto* i32TyTop = llvm::Type::getInt32Ty(sess->ctx);
    auto* i8TyTop = llvm::Type::getInt8Ty(sess->ctx);
    auto* i1TyTop = llvm::Type::getInt1Ty(sess->ctx);

    static constexpr uint64_t kRTypeMagic = 0x4C4C474F32525459ULL;

    auto getOrDeclEqFn = [&](const char* name) -> llvm::Function* {
        if (auto* f = mod.getFunction(name)) return f;
        auto* fty = llvm::FunctionType::get(i1TyTop, {ptrTy, ptrTy, ptrTy}, false);
        auto* f = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, name, &mod);
        if (!ul.is_wasm) f->addParamAttr(0, llvm::Attribute::SwiftSelf);
        return f;
    };
    auto getOrDeclHashFn = [&](const char* name) -> llvm::Function* {
        if (auto* f = mod.getFunction(name)) return f;
        auto* fty = llvm::FunctionType::get(wordTyTop, {ptrTy, ptrTy, wordTyTop}, false);
        auto* f = llvm::Function::Create(fty, llvm::Function::ExternalLinkage, name, &mod);
        if (!ul.is_wasm) f->addParamAttr(0, llvm::Attribute::SwiftSelf);
        return f;
    };
    std::unordered_set<uint32_t> mapKeyTids;
    for (const auto& td : ul.types) {
        if (td.kind == TypeMap && td.key > 0 && td.key < ul.types.size()) {
            mapKeyTids.insert(td.key);
        }
    }
    auto getOrMakeEqStrFV = [&]() -> llvm::Constant* {
        if (auto* gv = mod.getGlobalVariable("__llgo2_eq_fv_str")) return gv;
        auto* fvTy = llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
        return new llvm::GlobalVariable(
            mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
            llvm::ConstantStruct::get(fvTy, {getOrDeclEqFn("__llgo2_type_equal_str_fv")}),
            "__llgo2_eq_fv_str");
    };
    auto getOrMakeEqEfaceFV = [&]() -> llvm::Constant* {
        if (auto* gv = mod.getGlobalVariable("__llgo2_eq_fv_eface")) return gv;
        auto* fvTy = llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
        return new llvm::GlobalVariable(
            mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
            llvm::ConstantStruct::get(fvTy, {getOrDeclEqFn("__llgo2_type_equal_eface_fv")}),
            "__llgo2_eq_fv_eface");
    };
    auto getOrMakeHashMemFV = [&](int64_t sz) -> llvm::Constant* {
        std::string nm = "__llgo2_hash_fv_mem." + std::to_string(sz);
        if (auto* gv = mod.getGlobalVariable(nm)) return gv;
        auto* fvTy = llvm::StructType::get(sess->ctx, {ptrTy, i64TyTop});
        return new llvm::GlobalVariable(
            mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
            llvm::ConstantStruct::get(fvTy, {
                getOrDeclHashFn("__llgo2_map_hasher_mem_fv"),
                llvm::ConstantInt::get(i64TyTop, sz),
            }),
            nm);
    };
    auto getOrMakeHashEfaceFV = [&]() -> llvm::Constant* {
        if (auto* gv = mod.getGlobalVariable("__llgo2_hash_fv_eface")) return gv;
        auto* fvTy = llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
        return new llvm::GlobalVariable(
            mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
            llvm::ConstantStruct::get(fvTy, {getOrDeclHashFn("__llgo2_map_hasher_eface_fv")}),
            "__llgo2_hash_fv_eface");
    };
    auto getOrMakeEqSizedFV = [&](int64_t sz) -> llvm::Constant* {
        std::string nm = "__llgo2_eq_fv_sz." + std::to_string(sz);
        if (auto* gv = mod.getGlobalVariable(nm)) return gv;
        auto* fvTy = llvm::StructType::get(sess->ctx, {ptrTy, i64TyTop});
        return new llvm::GlobalVariable(
            mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
            llvm::ConstantStruct::get(fvTy, {
                getOrDeclEqFn("__llgo2_type_equal_sized_fv"),
                llvm::ConstantInt::get(i64TyTop, sz),
            }),
            nm);
    };
    auto getOrMakeGCData = [&](int64_t ptrData, uint8_t kind, uint64_t bm) -> llvm::Constant* {
        if (ptrData <= 0) return llvm::ConstantPointerNull::get(ptrTy);
        if (bm == 0) {
            if (kind == TypeInterface) bm = 3ULL;
            else bm = 1ULL;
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

    std::unordered_map<std::string, llvm::Constant*> abiNameCache;
    auto makeAbiNameGV = [&](const std::string& name, const std::string& tag, bool exported, bool embedded, const std::string& gvTag) -> llvm::Constant* {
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
        auto* gv = new llvm::GlobalVariable(mod, cda->getType(), true, llvm::GlobalValue::PrivateLinkage, cda, ".abiname." + gvTag);
        gv->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
        abiNameCache[ck] = gv;
        return gv;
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

    auto stripLocalTags = [](const std::string& s) -> std::string {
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
    };

    auto canonicalStripPkgSep = [](const std::string& s) -> std::string {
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
    };

    auto shortPkgDisplayName = [](const std::string& full) -> std::string {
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
        size_t dot = full.rfind('.', headEnd - 1);
        if (dot == std::string::npos || dot < prefixEnd) return full;
        size_t slash = full.rfind('/', dot);
        if (slash == std::string::npos || slash < prefixEnd) return full;
        return full.substr(0, prefixEnd) + full.substr(slash + 1);
    };

    auto extractTypePkgPath = [](const std::string& rawClean) -> std::string {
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
    };

    auto splitQualName = [](const std::string& raw, std::string& pkgOut) -> std::string {
        size_t sep = raw.find('\x1f');
        if (sep != std::string::npos) {
            pkgOut = raw.substr(0, sep);
            return raw.substr(sep + 1);
        }
        pkgOut.clear();
        return raw;
    };

    std::function<std::string(uint32_t, int)> typeDisplayName;
    typeDisplayName = [&](uint32_t tid, int depth) -> std::string {
        if (tid == 0 || tid >= ul.types.size() || depth > 256) return "";
        const auto& td = ul.types[tid];
        if (!td.name.empty()) return shortPkgDisplayName(stripLocalTags(td.name));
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
            case TypeMap: return "map[" + typeDisplayName(td.key, depth + 1) + "]" + typeDisplayName(td.elem, depth + 1);
            case TypeChan: {
                int64_t dir = (td.length >= 1 && td.length <= 3) ? td.length : 3;
                std::string pfx = (dir == 1) ? "<-chan " : (dir == 2) ? "chan<- " : "chan ";
                return pfx + typeDisplayName(td.elem, depth + 1);
            }
            case TypeInterface: {
                if (td.fields.empty()) return "interface {}";
                std::string s = "interface { ";
                for (size_t i = 0; i < td.fields.size(); i++) {
                    if (i > 0) s += "; ";
                    std::string mpkg;
                    s += splitQualName(td.fields[i].name, mpkg);
                    if (td.fields[i].type > 0 && td.fields[i].type < ul.types.size()) {
                        std::string sig = typeDisplayName(td.fields[i].type, depth + 1);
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
                    std::string fpkg;
                    std::string bare = splitQualName(td.fields[i].name, fpkg);
                    if (!td.fields[i].embedded && !bare.empty()) {
                        s += bare + " ";
                    }
                    s += typeDisplayName(td.fields[i].type, depth + 1);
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
                            ft = "..." + typeDisplayName(ul.types[fd.type].elem, depth + 1);
                        } else {
                            ft = typeDisplayName(fd.type, depth + 1);
                            if (ft.rfind("[]", 0) == 0) ft = "..." + ft.substr(2);
                        }
                    } else {
                        ft = typeDisplayName(fd.type, depth + 1);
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
            default: return "";
        }
    };

    // ADR-08 Trap 2: Full canonical structural identity key for LinkOnceODR RTTI
    // deduplication. Eliminates collisions among distinct anonymous structs, funcs,
    // interfaces, and instantiated generic types.
    std::function<std::string(uint32_t, int)> typeCanonicalKey;
    typeCanonicalKey = [&](uint32_t tid, int depth) -> std::string {
        if (tid == 0 || tid >= ul.types.size() || depth > 256) return "";
        const auto& td = ul.types[tid];
        if (!td.name.empty()) return canonicalStripPkgSep(td.name);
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
            case TypePointer: return "*" + typeCanonicalKey(td.elem, depth + 1);
            case TypeSlice: return "[]" + typeCanonicalKey(td.elem, depth + 1);
            case TypeArray: return "[" + std::to_string(td.length) + "]" + typeCanonicalKey(td.elem, depth + 1);
            case TypeMap: return "map[" + typeCanonicalKey(td.key, depth + 1) + "]" + typeCanonicalKey(td.elem, depth + 1);
            case TypeChan: {
                int64_t dir = (td.length >= 1 && td.length <= 3) ? td.length : 3;
                std::string pfx = (dir == 1) ? "<-chan(" : (dir == 2) ? "chan<-(" : "chan(";
                return pfx + typeCanonicalKey(td.elem, depth + 1) + ")";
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
    };

    auto makeCanonRTypeSym = [&](const std::string& key) -> std::string {
        if (key.size() <= 96 && key.find('`') == std::string::npos && key.find('\n') == std::string::npos && key.find('\x1f') == std::string::npos) {
            return "__llgo2_rt." + key;
        }
        // Hash long or tag-rich structural keys into a compact collision-free LinkOnceODR symbol.
        uint64_t h1 = fnv1a64(key);
        uint64_t h2 = fnv1a64(key + "#llgo2");
        char buf[64];
        std::snprintf(buf, sizeof(buf), "__llgo2_rt.k.%016llx%016llx",
                      static_cast<unsigned long long>(h1),
                      static_cast<unsigned long long>(h2));
        return std::string(buf);
    };

    // (shortPkgDisplayName & stripLocalTags defined above before typeDisplayName)

    // Pre-decode all vtables so every concrete type's runtime method table is known
    // before buildRType constructs canonical LinkOnceODR descriptors (even recursively).
    struct BakedMethodEntry { std::string name; llvm::Function* mfn = nullptr; llvm::Function* tfn = nullptr; };
    struct VTableMethodBundle {
        llvm::Constant* methodsGVPtr = nullptr;
        int64_t numMethods = 0;
        std::vector<BakedMethodEntry> entries;
    };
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
    std::unordered_map<uint32_t, VTableMethodBundle> vtableMethodsByTid;
    std::unordered_map<std::string, VTableMethodBundle> vtableMethodsByCanon;
    std::unordered_map<uint32_t, std::pair<std::string, uint64_t>> vtableHashByTid;
    std::unordered_map<std::string, std::pair<std::string, uint64_t>> vtableHashByCanon;
    for (uint32_t vi = 0; vi < n_vtables; vi++) {
        auto& r = *rPtr;
        auto& dvt = decodedVTables[vi];
        dvt.vt_sym = r.str();
        dvt.concrete_sym = r.str();
        dvt.concrete_tid = r.u32();
        dvt.type_hash = static_cast<uint64_t>(r.i64());
        std::string dvtCanon = (dvt.concrete_tid < ul.types.size()) ? typeCanonicalKey(dvt.concrete_tid, 0) : "";
        if (dvt.type_hash != 0 && !dvt.concrete_sym.empty()) {
            vtableHashByTid[dvt.concrete_tid] = {dvt.concrete_sym, dvt.type_hash};
            if (!dvtCanon.empty()) {
                vtableHashByCanon[dvtCanon] = {dvt.concrete_sym, dvt.type_hash};
            }
        }
        uint32_t nm = r.u32();
        dvt.msyms.resize(nm);
        for (uint32_t mi = 0; mi < nm; mi++) dvt.msyms[mi] = r.str();
        uint32_t nam = r.u32();
        struct AllMethodEntry { std::string name; std::string sym; std::string direct_sym; };
        std::vector<AllMethodEntry> all_methods(nam);
        for (uint32_t mi = 0; mi < nam; mi++) {
            all_methods[mi].name = r.str();
            all_methods[mi].sym = r.str();
            all_methods[mi].direct_sym = r.str();
        }
        dvt.methodsGVPtr = llvm::ConstantPointerNull::get(ptrTy);
        dvt.numMethods = nam;
        if (nam > 0) {
            std::vector<llvm::Constant*> rme;
            rme.reserve(nam);
            auto resolveFnSym = [&](const std::string& ms) -> llvm::Function* {
                if (ms.empty()) return nullptr;
                if (auto it = ul.funcs_by_sym.find(ms); it != ul.funcs_by_sym.end()) {
                    return it->second;
                }
                auto* stubTy = llvm::FunctionType::get(llvm::Type::getVoidTy(sess->ctx), false);
                auto* f = llvm::Function::Create(stubTy, llvm::Function::ExternalLinkage, ms, &mod);
                ul.funcs_by_sym[ms] = f;
                return f;
            };
            std::vector<BakedMethodEntry> bakedEntries;
            bakedEntries.reserve(nam);
            bool useRelRM = llvm::Triple(mod.getTargetTriple()).isOSBinFormatMachO();
            if (useRelRM) {
                auto* rmRelTy = llvm::StructType::get(sess->ctx, {i32TyTop, i32TyTop, i32TyTop, i32TyTop});
                auto* mArrTy = llvm::ArrayType::get(rmRelTy, nam);
                auto* mGV = new llvm::GlobalVariable(
                    mod, mArrTy, true, llvm::GlobalValue::InternalLinkage,
                    nullptr, "__llgo2_rmethods." + std::to_string(vi));
                auto rel32 = [&](llvm::Constant* tgt) -> llvm::Constant* {
                    if (!tgt || llvm::isa<llvm::ConstantPointerNull>(tgt)) {
                        return llvm::ConstantInt::get(i32TyTop, 0);
                    }
                    auto* diff = llvm::ConstantExpr::getSub(
                        llvm::ConstantExpr::getPtrToInt(tgt, i64TyTop),
                        llvm::ConstantExpr::getPtrToInt(mGV, i64TyTop));
                    return llvm::ConstantExpr::getTrunc(diff, i32TyTop);
                };
                for (uint32_t mi = 0; mi < nam; mi++) {
                    const auto& mn = all_methods[mi].name;
                    const auto& ms = all_methods[mi].sym;
                    const auto& ds = all_methods[mi].direct_sym;
                    auto* mnData = llvm::ConstantDataArray::getString(sess->ctx, mn, true);
                    auto* mnGV = new llvm::GlobalVariable(
                        mod, mnData->getType(), true, llvm::GlobalValue::PrivateLinkage, mnData,
                        ".rmname." + std::to_string(vi) + "." + std::to_string(mi));
                    llvm::Function* mfn = resolveFnSym(ms);
                    llvm::Function* tfn = ds.empty() ? mfn : resolveFnSym(ds);
                    bakedEntries.push_back({mn, mfn, tfn});
                    rme.push_back(llvm::ConstantStruct::get(rmRelTy, {
                        rel32(mnGV),
                        llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(mn.size())),
                        rel32(mfn),
                        rel32(tfn),
                    }));
                }
                mGV->setInitializer(llvm::ConstantArray::get(mArrTy, rme));
                dvt.methodsGVPtr = mGV;
            } else {
                for (uint32_t mi = 0; mi < nam; mi++) {
                    const auto& mn = all_methods[mi].name;
                    const auto& ms = all_methods[mi].sym;
                    const auto& ds = all_methods[mi].direct_sym;
                    auto* mnData = llvm::ConstantDataArray::getString(sess->ctx, mn, true);
                    auto* mnGV = new llvm::GlobalVariable(
                        mod, mnData->getType(), true, llvm::GlobalValue::PrivateLinkage, mnData,
                        ".rmname." + std::to_string(vi) + "." + std::to_string(mi));
                    llvm::Function* mfn = resolveFnSym(ms);
                    llvm::Function* tfn = ds.empty() ? mfn : resolveFnSym(ds);
                    bakedEntries.push_back({mn, mfn, tfn});
                    rme.push_back(llvm::ConstantStruct::get(ul.rmethodStructTy(), {
                        mnGV,
                        llvm::ConstantInt::get(i64TyTop, mn.size()),
                        mfn ? static_cast<llvm::Constant*>(mfn) : llvm::ConstantPointerNull::get(ptrTy),
                        tfn ? static_cast<llvm::Constant*>(tfn) : llvm::ConstantPointerNull::get(ptrTy),
                    }));
                }
                auto* mArrTy = llvm::ArrayType::get(ul.rmethodStructTy(), rme.size());
                dvt.methodsGVPtr = new llvm::GlobalVariable(
                    mod, mArrTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(mArrTy, rme), "__llgo2_rmethods." + std::to_string(vi));
            }
            auto& cur = vtableMethodsByTid[dvt.concrete_tid];
            if (!cur.methodsGVPtr || dvt.numMethods > cur.numMethods) {
                cur.methodsGVPtr = dvt.methodsGVPtr;
                cur.numMethods = dvt.numMethods;
                cur.entries = bakedEntries;
            }
            if (!dvtCanon.empty()) {
                auto& curC = vtableMethodsByCanon[dvtCanon];
                if (!curC.methodsGVPtr || dvt.numMethods > curC.numMethods) {
                    curC.methodsGVPtr = dvt.methodsGVPtr;
                    curC.numMethods = dvt.numMethods;
                    curC.entries = std::move(bakedEntries);
                }
            }
        }
    }

    auto* i16TyTop = llvm::Type::getInt16Ty(sess->ctx);
    auto* abiUncommonTy = llvm::StructType::get(sess->ctx, {i32TyTop, i16TyTop, i16TyTop, i32TyTop, i32TyTop});
    auto* abiMethodTy = llvm::StructType::get(sess->ctx, {i32TyTop, i32TyTop, i32TyTop, i32TyTop});
    bool useRelMachO = !ul.is_wasm && llvm::Triple(mod.getTargetTriple()).isOSBinFormatMachO();
    auto* metaRelTy = llvm::StructType::get(sess->ctx, {i64TyTop, i64TyTop, i32TyTop, i32TyTop, i64TyTop, ptrTy, i64TyTop});
    auto relOff32Top = [&](llvm::Constant* target, llvm::Constant* base) -> llvm::Constant* {
        if (!target || llvm::isa<llvm::ConstantPointerNull>(target)) {
            return llvm::ConstantInt::get(i32TyTop, 0);
        }
        auto* diff = llvm::ConstantExpr::getSub(
            llvm::ConstantExpr::getPtrToInt(target, i64TyTop),
            llvm::ConstantExpr::getPtrToInt(base, i64TyTop));
        return llvm::ConstantExpr::getTrunc(diff, i32TyTop);
    };

    auto& rtypeCacheByTid = ul.rtype_by_tid;
    auto& rtypeCacheByCanonSym = ul.rtype_by_canon_sym;
    auto& rtypeSeq = ul.rtype_seq;

    int inMethodSigDepth = 0;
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
    std::unordered_map<llvm::Constant*, DeferredMtypInfo> deferredMtypByPtr;
    std::unordered_map<llvm::Constant*, DeferredImethodInfo> deferredImethodByPtr;
    std::function<llvm::Constant*(uint32_t, const std::string&, uint64_t, llvm::Constant*, int64_t, bool)> buildRType;
    auto flushDeferredMtyp = [&](llvm::Constant* rtPtr) {
        if (!rtPtr) return;
        if (auto it = deferredMtypByPtr.find(rtPtr); it != deferredMtypByPtr.end()) {
            DeferredMtypInfo info = std::move(it->second);
            deferredMtypByPtr.erase(it);
            llvm::Constant* z32 = llvm::ConstantInt::get(i32TyTop, 0);
            llvm::Constant* o32 = llvm::ConstantInt::get(i32TyTop, 1);
            for (size_t mi = 0; mi < info.methodTids.size(); mi++) {
                uint32_t mtid = info.methodTids[mi];
                if (mtid == 0 || mtid >= ul.types.size()) continue;
                const auto& mtd = ul.types[mtid];
                if (mtd.kind == TypeSignature && mtd.fields.empty() && mtd.length == 0) continue;
                inMethodSigDepth++;
                llvm::Constant* mtypeRT = buildRType(mtid, "", 0, nullptr, 0, true);
                inMethodSigDepth--;
                llvm::Constant* slotIdx[5] = {
                    z32, o32,
                    llvm::ConstantInt::get(i32TyTop, info.methodsBodyIdx),
                    llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(mi)),
                    o32,
                };
                llvm::Constant* slotPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(
                    info.wrapTy, info.wrapGV, llvm::ArrayRef<llvm::Constant*>(slotIdx, 5));
                ul.typeoff_regs.push_back({slotPtr, mtypeRT});
            }
        }
        if (auto it = deferredImethodByPtr.find(rtPtr); it != deferredImethodByPtr.end()) {
            DeferredImethodInfo info = std::move(it->second);
            deferredImethodByPtr.erase(it);
            llvm::Constant* z32 = llvm::ConstantInt::get(i32TyTop, 0);
            llvm::Constant* o32 = llvm::ConstantInt::get(i32TyTop, 1);
            for (size_t ii = 0; ii < info.fieldTids.size(); ii++) {
                uint32_t mtid = info.fieldTids[ii];
                if (mtid == 0 || mtid >= ul.types.size()) continue;
                const auto& mtd = ul.types[mtid];
                if (mtd.kind == TypeSignature && mtd.fields.empty() && mtd.length == 0) continue;
                inMethodSigDepth++;
                llvm::Constant* mtypeRT = buildRType(mtid, "", 0, nullptr, 0, true);
                inMethodSigDepth--;
                llvm::Constant* slotIdx[3] = {
                    z32,
                    llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(ii)),
                    o32,
                };
                llvm::Constant* slotPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(
                    info.imArrTy, info.imGV, llvm::ArrayRef<llvm::Constant*>(slotIdx, 3));
                ul.typeoff_regs.push_back({slotPtr, mtypeRT});
            }
        }
    };
    buildRType = [&](uint32_t tid, const std::string& overrideSym, uint64_t overrideHash,
                     llvm::Constant* methodsPtr, int64_t numMethods, bool useCache) -> llvm::Constant* {
        if (useCache && tid < ul.types.size()) {
            if (auto it = rtypeCacheByTid.find(tid); it != rtypeCacheByTid.end()) {
                if (inMethodSigDepth == 0) {
                    flushDeferredMtyp(it->second);
                }
                return it->second;
            }
        }
        std::string dispName = (tid < ul.types.size()) ? typeDisplayName(tid, 0) : "";
        std::string canonKey = (tid < ul.types.size()) ? typeCanonicalKey(tid, 0) : "";
        const std::vector<BakedMethodEntry>* bakedMethodsPtr = nullptr;
        if (tid < ul.types.size()) {
            if (auto it = vtableMethodsByTid.find(tid); it != vtableMethodsByTid.end()) {
                if (!methodsPtr || numMethods == 0) {
                    methodsPtr = it->second.methodsGVPtr;
                    numMethods = it->second.numMethods;
                }
                bakedMethodsPtr = &it->second.entries;
            } else if (!canonKey.empty()) {
                if (auto it2 = vtableMethodsByCanon.find(canonKey); it2 != vtableMethodsByCanon.end()) {
                    if (!methodsPtr || numMethods == 0) {
                        methodsPtr = it2->second.methodsGVPtr;
                        numMethods = it2->second.numMethods;
                    }
                    bakedMethodsPtr = &it2->second.entries;
                }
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
        // With ADR-08 Option 2, KindFunc is a 1-word *funcval -> DirectIface (0-alloc func->any)!
        bool isDirectIface = is_direct_iface_type(ul, tid);
        if (isDirectIface && ul.goroot_minor < 26) {
            abiKind |= (1u << 5);
        }

        if (dispName.empty()) dispName = shortPkgDisplayName(stripLocalTags(effOverrideSym));
        if (canonKey.empty()) canonKey = canonicalStripPkgSep(effOverrideSym);
        bool isCanonical = !canonKey.empty() && canonKey.find("#$") == std::string::npos;
        std::string canonSym = isCanonical ? makeCanonRTypeSym(canonKey) : "";
        if (isCanonical) {
            if (auto it = rtypeCacheByCanonSym.find(canonSym); it != rtypeCacheByCanonSym.end()) {
                if (tid < ul.types.size()) rtypeCacheByTid[tid] = it->second;
                if (inMethodSigDepth == 0) flushDeferredMtyp(it->second);
                return it->second;
            }
        } else if (!canonKey.empty()) {
            if (auto it = ul.rtypes_by_canon.find(canonKey); it != ul.rtypes_by_canon.end()) {
                if (tid < ul.types.size()) rtypeCacheByTid[tid] = it->second;
                if (inMethodSigDepth == 0) flushDeferredMtyp(it->second);
                return it->second;
            }
        }

        uint32_t mySeq = rtypeSeq++;
        std::string gvTag = std::to_string(mySeq);

        std::string rawNamed = (tid < ul.types.size() && !ul.types[tid].name.empty()) ? ul.types[tid].name : effOverrideSym;
        std::string cleanRawNamed = stripLocalTags(rawNamed);
        std::string abiDisplay = shortPkgDisplayName(stripLocalTags(dispName));
        std::string rawSym = abiDisplay.empty() ? shortPkgDisplayName(stripLocalTags(canonKey)) : abiDisplay;
        uint64_t hash64 = effOverrideHash != 0 ? effOverrideHash : fnv1a64(canonKey.empty() ? rawSym : canonKey);

        bool hasUserName = (tid < ul.types.size() && !ul.types[tid].name.empty());
        bool isBasicNamed = !hasUserName &&
                            ((hirKind >= TypeBool && hirKind <= TypeUnsafePtr) ||
                             hirKind == TypeComplex64 || hirKind == TypeComplex128);
        bool isNamed = isBasicNamed || hasUserName;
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
            std::sort(pairs.begin(), pairs.end(), [&](const auto& a, const auto& b) {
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
        std::function<bool(uint32_t, int)> isRegularMemory = [&](uint32_t ctid, int depth) -> bool {
            if (ctid == 0 || ctid >= ul.types.size() || depth > 64) return false;
            const auto& ctd = ul.types[ctid];
            switch (ctd.kind) {
                case TypeBool:
                case TypeInt: case TypeInt8: case TypeInt16: case TypeInt32: case TypeInt64:
                case TypeUint: case TypeUint8: case TypeUint16: case TypeUint32: case TypeUint64:
                case TypeUintptr:
                case TypePointer: case TypeUnsafePtr: case TypeChan:
                    return true;
                case TypeArray:
                    return ctd.length == 0 || isRegularMemory(ctd.elem, depth + 1);
                case TypeStruct: {
                    int64_t off = 0;
                    for (const auto& f : ctd.fields) {
                        std::string fpkg;
                        if (splitQualName(f.name, fpkg) == "_") {
                            return false;
                        }
                        if (f.offset != off) return false;
                        if (!isRegularMemory(f.type, depth + 1)) return false;
                        if (f.type == 0 || f.type >= ul.types.size()) return false;
                        off += ul.types[f.type].size;
                    }
                    return off == ctd.size;
                }
                default:
                    return false;
            }
        };
        // regularMemoryPrefixBytes returns the number of contiguous leading bytes
        // that can be compared/hashed bitwise (excluding trailing alignment padding),
        // or -1 if the type contains interior padding, floats, strings, interfaces,
        // blank `_` fields, or uncomparable types.
        std::function<int64_t(uint32_t, int)> regularMemoryPrefixBytes = [&](uint32_t ctid, int depth) -> int64_t {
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
                    if (isRegularMemory(ctd.elem, depth + 1)) return ctd.size;
                    return -1;
                case TypeStruct: {
                    int64_t off = 0;
                    size_t nf = ctd.fields.size();
                    for (size_t fi = 0; fi < nf; fi++) {
                        const auto& f = ctd.fields[fi];
                        std::string fpkg;
                        if (splitQualName(f.name, fpkg) == "_") return -1;
                        if (f.offset != off) return -1;
                        if (f.type == 0 || f.type >= ul.types.size()) return -1;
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
        };
        bool hasUncommon = !typeMethods.empty() || !typePkgPath.empty();
        bool regMem = isRegularMemory(tid, 0);
        int64_t regMemPrefix = regMem ? rtSize : regularMemoryPrefixBytes(tid, 0);

        // M28: Emit compiled specialized equal/hash functions for canonical comparable
        // non-regular structs (internal padding, strings, floats, interfaces, <= 12 fields)
        // so map lookups and interface comparisons avoid runtime reflection field-table loops.
        enum SpecFieldKind { SK_Int, SK_F32, SK_F64, SK_String, SK_Iface };
        struct SpecField {
            SpecFieldKind kind;
            int64_t offset;
            int64_t size;
            bool isEmptyIface;
        };
        auto classifyStructFields = [&](uint32_t stid, bool forHash, std::vector<SpecField>& out,
                                        bool& hasFloat, bool& hasIface) -> bool {
            if (ul.is_wasm || ul.is_embedded || ul.word_size != 8) return false;
            if (stid == 0 || stid >= ul.types.size()) return false;
            const auto& std = ul.types[stid];
            if (std.kind != TypeStruct || std.fields.empty() || std.fields.size() > 12) return false;
            out.clear();
            hasFloat = false;
            hasIface = false;
            for (const auto& f : std.fields) {
                std::string fpkg;
                if (splitQualName(f.name, fpkg) == "_") continue;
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
        };
        auto emitSpecializedStructEqFV = [&](uint32_t stid, const std::string& stCanonSym) -> llvm::Constant* {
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
                auto* fty = llvm::FunctionType::get(i1TyTop, {ptrTy, ptrTy, ptrTy}, false);
                fn = llvm::Function::Create(fty, llvm::GlobalValue::LinkOnceODRLinkage, fnName, &mod);
                fn->setVisibility(llvm::GlobalValue::HiddenVisibility);
                fn->addParamAttr(0, llvm::Attribute::SwiftSelf);
                if (!hasIface) fn->addFnAttr(llvm::Attribute::NoUnwind);

                auto* entryBB = llvm::BasicBlock::Create(sess->ctx, "entry", fn);
                auto* falseBB = llvm::BasicBlock::Create(sess->ctx, "ret.false", fn);
                llvm::IRBuilder<> fb(falseBB);
                fb.CreateRet(llvm::ConstantInt::get(i1TyTop, 0));

                llvm::IRBuilder<> b(entryBB);
                llvm::Value* aPtr = fn->getArg(1);
                llvm::Value* bPtr = fn->getArg(2);
                if (!hasFloat && !hasIface) {
                    auto* sameBB = llvm::BasicBlock::Create(sess->ctx, "ret.true", fn);
                    llvm::IRBuilder<> tb(sameBB);
                    tb.CreateRet(llvm::ConstantInt::get(i1TyTop, 1));
                    auto* cmpBB = llvm::BasicBlock::Create(sess->ctx, "cmp", fn);
                    b.CreateCondBr(b.CreateICmpEQ(aPtr, bPtr), sameBB, cmpBB);
                    b.SetInsertPoint(cmpBB);
                }
                auto emitFieldCmp = [&](const SpecField& sf, bool strLenOnly) {
                    llvm::Value* pa = (sf.offset == 0) ? aPtr : b.CreateInBoundsGEP(i8TyTop, aPtr, b.getInt64(sf.offset));
                    llvm::Value* pb = (sf.offset == 0) ? bPtr : b.CreateInBoundsGEP(i8TyTop, bPtr, b.getInt64(sf.offset));
                    llvm::Value* ok = nullptr;
                    if (sf.kind == SK_Int) {
                        if (sf.size == 16) {
                            llvm::Value* a0 = b.CreateLoad(i64TyTop, pa);
                            llvm::Value* b0 = b.CreateLoad(i64TyTop, pb);
                            llvm::Value* pa1 = b.CreateInBoundsGEP(i8TyTop, pa, b.getInt64(8));
                            llvm::Value* pb1 = b.CreateInBoundsGEP(i8TyTop, pb, b.getInt64(8));
                            llvm::Value* a1 = b.CreateLoad(i64TyTop, pa1);
                            llvm::Value* b1 = b.CreateLoad(i64TyTop, pb1);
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
                        llvm::Value* la = b.CreateLoad(i64TyTop, b.CreateInBoundsGEP(i8TyTop, pa, b.getInt64(8)));
                        llvm::Value* lb = b.CreateLoad(i64TyTop, b.CreateInBoundsGEP(i8TyTop, pb, b.getInt64(8)));
                        if (strLenOnly) {
                            ok = b.CreateICmpEQ(la, lb);
                        } else {
                            llvm::Value* da = b.CreateLoad(ptrTy, pa);
                            llvm::Value* db = b.CreateLoad(ptrTy, pb);
                            ok = b.CreateCall(ul.getOrDeclareRuntime("__llgo2_str_eq"), {da, la, db, lb});
                        }
                    } else if (sf.kind == SK_Iface) {
                        llvm::Value* va = b.CreateLoad(ptrTy, pa);
                        llvm::Value* da = b.CreateLoad(ptrTy, b.CreateInBoundsGEP(i8TyTop, pa, b.getInt64(8)));
                        llvm::Value* vb = b.CreateLoad(ptrTy, pb);
                        llvm::Value* db = b.CreateLoad(ptrTy, b.CreateInBoundsGEP(i8TyTop, pb, b.getInt64(8)));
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
                    for (const auto& sf : sfields) {
                        if (sf.kind != SK_String) emitFieldCmp(sf, false);
                        else emitFieldCmp(sf, true);
                    }
                    for (const auto& sf : sfields) {
                        if (sf.kind == SK_String) emitFieldCmp(sf, false);
                    }
                }
                b.CreateRet(llvm::ConstantInt::get(i1TyTop, 1));
            }
            auto* fvTy = llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
            auto* gv = new llvm::GlobalVariable(
                mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
                llvm::ConstantStruct::get(fvTy, {fn}), fvName);
            gv->setVisibility(llvm::GlobalValue::HiddenVisibility);
            return gv;
        };
        auto emitSpecializedStructHashFV = [&](uint32_t stid, const std::string& stCanonSym) -> llvm::Constant* {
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
                auto* fty = llvm::FunctionType::get(wordTyTop, {ptrTy, ptrTy, wordTyTop}, false);
                fn = llvm::Function::Create(fty, llvm::GlobalValue::LinkOnceODRLinkage, fnName, &mod);
                fn->setVisibility(llvm::GlobalValue::HiddenVisibility);
                fn->addParamAttr(0, llvm::Attribute::SwiftSelf);
                if (!hasIface) fn->addFnAttr(llvm::Attribute::NoUnwind);

                auto* entryBB = llvm::BasicBlock::Create(sess->ctx, "entry", fn);
                llvm::IRBuilder<> b(entryBB);
                auto* i128Ty = llvm::Type::getInt128Ty(sess->ctx);
                llvm::Value* k0 = b.getInt64(0xa0761d6478bd642fULL);
                llvm::Value* k1 = b.getInt64(0xe7037ed1a0b428dbULL);
                llvm::Value* k2 = b.getInt64(0x8ebc6af09c88c6e3ULL);
                auto emitWymix = [&](llvm::Value* x, llvm::Value* y) -> llvm::Value* {
                    llvm::Value* prod = b.CreateMul(b.CreateZExt(x, i128Ty), b.CreateZExt(y, i128Ty));
                    llvm::Value* lo = b.CreateTrunc(prod, i64TyTop);
                    llvm::Value* hi = b.CreateTrunc(b.CreateLShr(prod, llvm::ConstantInt::get(i128Ty, 64)), i64TyTop);
                    return b.CreateXor(lo, hi);
                };
                llvm::Value* keyPtr = fn->getArg(1);
                llvm::Value* h = b.CreateXor(fn->getArg(2), k0);
                llvm::Function* memhashFn = nullptr;
                for (const auto& sf : sfields) {
                    llvm::Value* fp = (sf.offset == 0) ? keyPtr : b.CreateInBoundsGEP(i8TyTop, keyPtr, b.getInt64(sf.offset));
                    if (sf.kind == SK_Int) {
                        if (sf.size == 16) {
                            llvm::Value* v0 = b.CreateLoad(i64TyTop, fp);
                            llvm::Value* v1 = b.CreateLoad(i64TyTop, b.CreateInBoundsGEP(i8TyTop, fp, b.getInt64(8)));
                            h = emitWymix(b.CreateXor(v0, k1), b.CreateXor(v1, h));
                        } else {
                            llvm::Type* it = llvm::Type::getIntNTy(sess->ctx, static_cast<unsigned>(sf.size * 8));
                            llvm::Value* v = b.CreateLoad(it, fp);
                            if (sf.size < 8) v = b.CreateZExt(v, i64TyTop);
                            h = emitWymix(b.CreateXor(v, k1), b.CreateXor(h, k2));
                        }
                    } else if (sf.kind == SK_String) {
                        if (!memhashFn) {
                            auto* mft = llvm::FunctionType::get(i64TyTop, {ptrTy, i64TyTop, i64TyTop}, false);
                            memhashFn = llvm::cast<llvm::Function>(mod.getOrInsertFunction("__llgo2_memhash", mft).getCallee());
                            memhashFn->addFnAttr(llvm::Attribute::NoUnwind);
                        }
                        llvm::Value* sp = b.CreateLoad(ptrTy, fp);
                        llvm::Value* sl = b.CreateLoad(i64TyTop, b.CreateInBoundsGEP(i8TyTop, fp, b.getInt64(8)));
                        h = emitWymix(b.CreateXor(sl, k1), b.CreateXor(h, k2));
                        h = b.CreateCall(memhashFn, {sp, sl, h});
                    } else if (sf.kind == SK_Iface) {
                        auto* efFn = getOrDeclHashFn("__llgo2_map_hasher_eface_fv");
                        auto* ci = b.CreateCall(efFn, {llvm::ConstantPointerNull::get(ptrTy), fp, h});
                        if (!ul.is_wasm) ci->addParamAttr(0, llvm::Attribute::SwiftSelf);
                        h = ci;
                    }
                }
                b.CreateRet(h);
            }
            auto* fvTy = llvm::StructType::get(sess->ctx, llvm::ArrayRef<llvm::Type*>{ptrTy});
            auto* gv = new llvm::GlobalVariable(
                mod, fvTy, true, llvm::GlobalValue::LinkOnceODRLinkage,
                llvm::ConstantStruct::get(fvTy, {fn}), fvName);
            gv->setVisibility(llvm::GlobalValue::HiddenVisibility);
            return gv;
        };
        uint8_t tflag = (hasUncommon ? (1u << 0) : 0u) |
                        (isNamed ? (1u << 2) : 0u) |
                        (regMem ? (1u << 3) : 0u) |
                        (isDirectIface ? (1u << 5) : 0u); // TFlagUncommon | TFlagNamed | TFlagRegularMemory | TFlagDirectIface

        // Build subtype LLVM layout so byte offsets match Go 1.27 internal/abi.*Type
        // across 64-bit, 32-bit, and wasm32-wide-go targets.
        std::vector<llvm::Type*> bodyFieldTys = {ul.rtypeStructTy()};
        uint16_t funcInCount = 0, funcOutCount = 0;
        std::vector<uint32_t> funcInOutTids;
        if (hirKind == TypePointer || hirKind == TypeSlice) {
            bodyFieldTys.push_back(ptrTy); // Elem *abi.Type
        } else if (hirKind == TypeSignature) {
            bodyFieldTys.push_back(i16TyTop); // InCount
            bodyFieldTys.push_back(i16TyTop); // OutCount
            if (ul.word_size == 8) {
                bodyFieldTys.push_back(i32TyTop); // Tail pad for 8-byte aligned FuncType
            }
            if (tid < ul.types.size()) {
                for (const auto& fd : ul.types[tid].fields) {
                    if (fd.offset == 0) {
                        funcInCount++;
                        funcInOutTids.push_back(fd.type);
                    }
                }
                for (const auto& fd : ul.types[tid].fields) {
                    if (fd.offset != 0) {
                        funcOutCount++;
                        funcInOutTids.push_back(fd.type);
                    }
                }
            }
        } else if (hirKind == TypeArray) {
            bodyFieldTys.push_back(ptrTy);     // Elem
            bodyFieldTys.push_back(ptrTy);     // Slice
            bodyFieldTys.push_back(wordTyTop); // Len uintptr
        } else if (hirKind == TypeChan) {
            bodyFieldTys.push_back(ptrTy);     // Elem
            bodyFieldTys.push_back(wordTyTop); // Dir ChanDir (int)
        } else if (hirKind == TypeStruct || hirKind == TypeVector || hirKind == TypeInterface) {
            bodyFieldTys.push_back(ptrTy);              // PkgPath Name
            bodyFieldTys.push_back(ul.sliceStructTy()); // Fields []StructField / Methods []Imethod
        } else if (hirKind == TypeMap) {
            bodyFieldTys.push_back(ptrTy);     // Key
            bodyFieldTys.push_back(ptrTy);     // Elem
            bodyFieldTys.push_back(ptrTy);     // Group (1.24+) or Bucket (1.22-1.23)
            bodyFieldTys.push_back(ptrTy);     // Hasher *funcval
            if (ul.goroot_minor >= 27) {
                bodyFieldTys.push_back(wordTyTop); // GroupSize uintptr
                bodyFieldTys.push_back(wordTyTop); // KeysOff uintptr
                bodyFieldTys.push_back(wordTyTop); // KeyStride uintptr
                bodyFieldTys.push_back(wordTyTop); // ElemsOff uintptr
                bodyFieldTys.push_back(wordTyTop); // ElemStride uintptr
                bodyFieldTys.push_back(wordTyTop); // ElemOff uintptr
                bodyFieldTys.push_back(i32TyTop);  // Flags uint32
                if (ul.word_size == 8) {
                    bodyFieldTys.push_back(i32TyTop); // Tail pad for 8-byte aligned MapType
                }
            } else if (ul.goroot_minor >= 24) {
                // Go 1.24-1.26 SwissMapType / MapType layout.
                bodyFieldTys.push_back(wordTyTop); // GroupSize uintptr
                bodyFieldTys.push_back(wordTyTop); // SlotSize uintptr
                bodyFieldTys.push_back(wordTyTop); // ElemOff uintptr
                bodyFieldTys.push_back(i32TyTop);  // Flags uint32
                if (ul.word_size == 8) {
                    bodyFieldTys.push_back(i32TyTop); // Tail pad
                }
            } else {
                // Go 1.22-1.23 legacy abi.MapType layout.
                bodyFieldTys.push_back(i8TyTop);  // KeySize uint8
                bodyFieldTys.push_back(i8TyTop);  // ValueSize uint8
                bodyFieldTys.push_back(i16TyTop); // BucketSize uint16
                bodyFieldTys.push_back(i32TyTop); // Flags uint32
            }
        }

        llvm::ArrayType* funcInOutArrTy = nullptr;
        llvm::ArrayType* uncommonMethodsArrTy = nullptr;
        if (hasUncommon) {
            bodyFieldTys.push_back(abiUncommonTy);
        }
        if (hirKind == TypeSignature && !funcInOutTids.empty()) {
            // Go 1.27 internal/abi.FuncType.InSlice/OutSlice reads [InCount+OutCount]*abi.Type
            // directly after FuncType (and optional UncommonType).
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
        constexpr int32_t kStubFuncTypeOff = 0x7FFFFFFF;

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
        // For non-empty InterfaceType, append each Imethod's abi.Name bytes directly into
        // abiNameVec so t.nameOff(m.Name) resolves cleanly via offset from rtPtr.
        std::vector<int32_t> imethodNameOffs;
        if (hirKind == TypeInterface && tid < ul.types.size() && !ul.types[tid].fields.empty()) {
            for (const auto& mfd : ul.types[tid].fields) {
                std::string mpkg;
                std::string bareM = splitQualName(mfd.name, mpkg);
                imethodNameOffs.push_back(strOff + static_cast<int32_t>(abiNameVec.size()));
                auto mb = encodeAbiNameBytes(bareM, "", isExportedIdent(bareM), false);
                abiNameVec.insert(abiNameVec.end(), mb.begin(), mb.end());
            }
        }
        // For types with UncommonType, append pkgPath + each Method's abi.Name bytes.
        int32_t uncommonPkgOff = 0;
        std::vector<int32_t> uncommonMethodNameOffs;
        uint16_t uncommonXCount = 0;
        if (hasUncommon) {
            std::string pp = typePkgPath;
            if (pp.empty()) {
                pp = extractTypePkgPath(cleanRawNamed);
            }
            if (pp.empty() && hirKind == TypePointer && tid < ul.types.size()) {
                uint32_t etid = ul.types[tid].elem;
                if (etid > 0 && etid < ul.types.size() && !ul.types[etid].name.empty()) {
                    pp = extractTypePkgPath(stripLocalTags(ul.types[etid].name));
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
        auto* abiNameArrTy = abiNameCda->getType();

        auto* wrapMetaTy = useRelMachO ? metaRelTy : ul.rtypeMetaStructTy();
        auto* wrapTy = llvm::StructType::get(sess->ctx, {wrapMetaTy, bodyTy, abiNameArrTy});

        // Pre-create GV and cache &wrapper.body BEFORE recursing into element/field types (breaks cycles).
        // Canonical LinkOnceODR descriptors live in writable data so any package's startup ctor
        // can attach full runtime method tables without link-order sensitivity.
        auto gvLinkage = isCanonical ? llvm::GlobalValue::LinkOnceODRLinkage : llvm::GlobalValue::InternalLinkage;
        std::string gvName = isCanonical ? canonSym : ("__llgo2_rtype." + gvTag);
        auto* wrapGV = new llvm::GlobalVariable(mod, wrapTy, false, gvLinkage, nullptr, gvName);
        llvm::Constant* zero32 = llvm::ConstantInt::get(i32TyTop, 0);
        llvm::Constant* one32 = llvm::ConstantInt::get(i32TyTop, 1);
        llvm::Constant* gepIdx[2] = {zero32, one32};
        llvm::Constant* rtPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(wrapTy, wrapGV, llvm::ArrayRef<llvm::Constant*>(gepIdx, 2));
        if (tid < ul.types.size()) {
            rtypeCacheByTid[tid] = rtPtr;
        }
        if (isCanonical) {
            rtypeCacheByCanonSym[canonSym] = rtPtr;
            ul.rtypes_by_canon[canonKey] = rtPtr;
        } else if (!canonKey.empty()) {
            ul.rtypes_by_canon[canonKey] = rtPtr;
        }

        // Build Equal 1-word *funcval: comparable types get static { @__llgo2_type_equal_*_fv, ... }.
        // Recursively check structs/arrays so TypeVector (v128 contains [0]func()) and aggregates
        // containing uncomparable fields properly report Comparable() == false.
        std::function<bool(uint32_t, int)> isTypeComparable = [&](uint32_t ctid, int depth) -> bool {
            if (ctid == 0 || ctid >= ul.types.size() || depth > 256) return true;
            const auto& ctd = ul.types[ctid];
            switch (ctd.kind) {
                case TypeSlice:
                case TypeMap:
                case TypeSignature:
                case TypeVector:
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
        };
        llvm::Constant* eqFV = llvm::ConstantPointerNull::get(ptrTy);
        if (isTypeComparable(tid, 0)) {
            if (hirKind == TypeString) {
                eqFV = getOrMakeEqStrFV();
            } else if (regMemPrefix >= 0) {
                // Fast bitwise word-level equality (works for scalars, pointers,
                // padding-free structs/arrays, AND structs with trailing alignment padding!).
                eqFV = getOrMakeEqSizedFV(regMemPrefix);
            } else if (hirKind == TypeInterface && tid < ul.types.size() && ul.types[tid].fields.empty()) {
                eqFV = getOrMakeEqEfaceFV();
            } else if (hirKind == TypeStruct && isCanonical &&
                       (mapKeyTids.count(tid) || sess->default_opt >= 3)) {
                eqFV = emitSpecializedStructEqFV(tid, canonSym);
                if (!eqFV) {
                    auto* fvTy = llvm::StructType::get(sess->ctx, {ptrTy, ptrTy});
                    eqFV = new llvm::GlobalVariable(
                        mod, fvTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantStruct::get(fvTy, {
                            getOrDeclEqFn("__llgo2_type_equal_rt_fv"),
                            rtPtr,
                        }),
                        "__llgo2_eq_fv_rt." + gvTag);
                }
            } else if (hirKind == TypeStruct || hirKind == TypeArray || hirKind == TypeInterface ||
                       hirKind == TypeFloat32 || hirKind == TypeFloat64 ||
                       hirKind == TypeComplex64 || hirKind == TypeComplex128) {
                auto* fvTy = llvm::StructType::get(sess->ctx, {ptrTy, ptrTy});
                eqFV = new llvm::GlobalVariable(
                    mod, fvTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantStruct::get(fvTy, {
                        getOrDeclEqFn("__llgo2_type_equal_rt_fv"),
                        rtPtr,
                    }),
                    "__llgo2_eq_fv_rt." + gvTag);
            } else {
                eqFV = getOrMakeEqSizedFV(rtSize);
            }
        }

        uint64_t rtBitmap = (tid < ul.types.size()) ? ul.types[tid].bitmap : 0;
        llvm::Constant* gcDataPtr = getOrMakeGCData(rtPtrData, hirKind, rtBitmap);

        auto* abiTypeVal = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
            llvm::ConstantInt::get(wordTyTop, rtSize),
            llvm::ConstantInt::get(wordTyTop, rtPtrData),
            llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(hash64)),
            llvm::ConstantInt::get(i8TyTop, tflag),
            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(rtAlign)),
            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(rtAlign)),
            llvm::ConstantInt::get(i8TyTop, abiKind),
            eqFV,
            gcDataPtr,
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
            if (hirKind == TypePointer && !llvm::isa<llvm::ConstantPointerNull>(elemRT)) {
                ul.ptr_elem_by_rtype[rtPtr] = elemRT;
                ul.ptr_rtype_regs.push_back({elemRT, rtPtr});
            }
        } else if (hirKind == TypeSignature) {
            uint16_t outField = funcOutCount;
            if (tid < ul.types.size() && ul.types[tid].length != 0) {
                outField |= static_cast<uint16_t>(1u << 15); // IsVariadic bit
            }
            bodyVals.push_back(llvm::ConstantInt::get(i16TyTop, funcInCount));
            bodyVals.push_back(llvm::ConstantInt::get(i16TyTop, outField));
            if (ul.word_size == 8) {
                bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, 0));
            }
        } else if (hirKind == TypeArray) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            // Resolve or synthesize []Elem SliceType so reflect.Value.Slice on arrays works.
            llvm::Constant* sliceRT = llvm::ConstantPointerNull::get(ptrTy);
            if (etid > 0 && etid < ul.types.size()) {
                for (uint32_t si = 1; si < ul.types.size(); si++) {
                    if (ul.types[si].kind == TypeSlice && ul.types[si].elem == etid && ul.types[si].name.empty()) {
                        sliceRT = buildRType(si, "", 0, nullptr, 0, true);
                        break;
                    }
                }
                if (llvm::isa<llvm::ConstantPointerNull>(sliceRT)) {
                    std::string elemKey = typeCanonicalKey(etid, 0);
                    std::string sliceKey = "[]" + elemKey;
                    std::string sliceSym = makeCanonRTypeSym(sliceKey);
                    if (auto it = rtypeCacheByCanonSym.find(sliceSym); it != rtypeCacheByCanonSym.end()) {
                        sliceRT = it->second;
                    } else {
                        std::string sliceDisp = "[]" + shortPkgDisplayName(stripLocalTags(typeDisplayName(etid, 0)));
                        auto sNameVec = encodeAbiNameBytes(sliceDisp, "", false, false);
                        auto* sNameCda = llvm::ConstantDataArray::get(sess->ctx, llvm::ArrayRef<uint8_t>(sNameVec));
                        auto* sBodyTy = llvm::StructType::get(sess->ctx, {ul.rtypeStructTy(), ptrTy});
                        auto* sWrapTy = llvm::StructType::get(sess->ctx, {ul.rtypeMetaStructTy(), sBodyTy, sNameCda->getType()});
                        auto* sWrapGV = new llvm::GlobalVariable(
                            mod, sWrapTy, false, llvm::GlobalValue::LinkOnceODRLinkage, nullptr, sliceSym);
                        llvm::Constant* sGep[2] = {zero32, one32};
                        sliceRT = llvm::ConstantExpr::getInBoundsGetElementPtr(sWrapTy, sWrapGV, llvm::ArrayRef<llvm::Constant*>(sGep, 2));
                        rtypeCacheByCanonSym[sliceSym] = sliceRT;
                        uint64_t sh64 = fnv1a64(sliceKey);
                        uint64_t slSz = mod.getDataLayout().getTypeAllocSize(ul.sliceStructTy());
                        uint64_t slAl = mod.getDataLayout().getABITypeAlign(ul.sliceStructTy()).value();
                        int32_t sStrOff = static_cast<int32_t>(mod.getDataLayout().getTypeAllocSize(sBodyTy));
                        auto* sAbiType = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
                            llvm::ConstantInt::get(wordTyTop, slSz),
                            llvm::ConstantInt::get(wordTyTop, ul.ptr_size),
                            llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(sh64)),
                            llvm::ConstantInt::get(i8TyTop, 0),
                            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(slAl)),
                            llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(slAl)),
                            llvm::ConstantInt::get(i8TyTop, UnitLowering::toGoABIKind(TypeSlice)),
                            llvm::ConstantPointerNull::get(ptrTy),
                            getOrMakeGCData(ul.ptr_size, TypeSlice, 1),
                            llvm::ConstantInt::get(i32TyTop, sStrOff),
                            llvm::ConstantInt::get(i32TyTop, 0),
                        });
                        auto* sRawName = llvm::ConstantDataArray::getString(sess->ctx, stripLocalTags(sliceKey), true);
                        auto* sRawGV = new llvm::GlobalVariable(
                            mod, sRawName->getType(), true, llvm::GlobalValue::PrivateLinkage, sRawName, ".rname.sl." + gvTag);
                        auto* sMeta = llvm::ConstantStruct::get(ul.rtypeMetaStructTy(), {
                            llvm::ConstantInt::get(i64TyTop, kRTypeMagic),
                            llvm::ConstantInt::get(i64TyTop, sh64),
                            sRawGV,
                            llvm::ConstantInt::get(i64TyTop, stripLocalTags(sliceKey).size()),
                            llvm::ConstantPointerNull::get(ptrTy),
                            llvm::ConstantInt::get(i64TyTop, 0),
                        });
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
            bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, tid < ul.types.size() ? ul.types[tid].length : 0));
        } else if (hirKind == TypeChan) {
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            int64_t chanDir = (tid < ul.types.size() && ul.types[tid].length >= 1 && ul.types[tid].length <= 3)
                ? ul.types[tid].length : 3;
            bodyVals.push_back(elemRT);
            bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, chanDir));
        } else if (hirKind == TypeStruct || hirKind == TypeVector) {
            const auto& fds = (tid < ul.types.size()) ? ul.types[tid].fields : std::vector<WireField>{};
            // Per Go runtime ABI, StructType.PkgPath is non-empty iff the struct has an unexported field
            // (a named struct's own package path lives in UncommonType.PkgPath so reflect.AssignableTo
            // treats named struct p1.S{X, Y int} as identical in underlying type to struct{X, Y int}).
            std::string pp;
            for (const auto& fd : fds) {
                std::string fpkg;
                splitQualName(fd.name, fpkg);
                if (!fpkg.empty()) {
                    pp = fpkg;
                    break;
                }
            }
            llvm::Constant* pkgNamePtr = makeAbiNameGV(pp, "", false, false, "pkg." + gvTag);
            bodyVals.push_back(pkgNamePtr);
            if (!fds.empty()) {
                std::vector<llvm::Constant*> sfElems;
                sfElems.reserve(fds.size());
                for (size_t fi = 0; fi < fds.size(); fi++) {
                    const auto& fd = fds[fi];
                    std::string fpkg;
                    std::string bareName = splitQualName(fd.name, fpkg);
                    llvm::Constant* fNamePtr = makeAbiNameGV(
                        bareName, fd.tag, isExportedIdent(bareName), fd.embedded,
                        "sf." + gvTag + "." + std::to_string(fi));
                    llvm::Constant* fRT = (fd.type > 0 && fd.type < ul.types.size())
                        ? buildRType(fd.type, "", 0, nullptr, 0, true)
                        : llvm::ConstantPointerNull::get(ptrTy);
                    sfElems.push_back(llvm::ConstantStruct::get(ul.abiStructFieldTy(), {
                        fNamePtr, fRT, llvm::ConstantInt::get(wordTyTop, fd.offset),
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
                    llvm::ConstantInt::get(wordTyTop, sfElems.size()),
                    llvm::ConstantInt::get(wordTyTop, sfElems.size()),
                }));
            } else {
                bodyVals.push_back(llvm::Constant::getNullValue(ul.sliceStructTy()));
            }
        } else if (hirKind == TypeInterface) {
            std::string ipp;
            if (tid < ul.types.size() && !ul.types[tid].name.empty()) {
                ipp = extractTypePkgPath(stripLocalTags(ul.types[tid].name));
            } else if (tid < ul.types.size()) {
                for (const auto& mfd : ul.types[tid].fields) {
                    std::string mpkg;
                    splitQualName(mfd.name, mpkg);
                    if (!mpkg.empty()) {
                        ipp = mpkg;
                        break;
                    }
                }
            }
            bodyVals.push_back(makeAbiNameGV(ipp, "", false, false, "ipkg." + gvTag));
            if (!imethodNameOffs.empty()) {
                auto* imTy = llvm::StructType::get(sess->ctx, {i32TyTop, i32TyTop});
                std::vector<llvm::Constant*> imElems;
                imElems.reserve(imethodNameOffs.size());
                bool bakeImTyp = useRelMachO && inMethodSigDepth == 0 && tid < ul.types.size();
                if (bakeImTyp) {
                    inMethodSigDepth++;
                    for (size_t ii = 0; ii < imethodNameOffs.size(); ii++) {
                        llvm::Constant* typOff = llvm::ConstantInt::get(i32TyTop, kStubFuncTypeOff);
                        if (ii < ul.types[tid].fields.size()) {
                            uint32_t mtid = ul.types[tid].fields[ii].type;
                            if (mtid > 0 && mtid < ul.types.size()) {
                                const auto& mtd = ul.types[mtid];
                                if (!(mtd.kind == TypeSignature && mtd.fields.empty() && mtd.length == 0)) {
                                    llvm::Constant* mtypeRT = buildRType(mtid, "", 0, nullptr, 0, true);
                                    typOff = relOff32Top(mtypeRT, rtPtr);
                                }
                            }
                        }
                        imElems.push_back(llvm::ConstantStruct::get(imTy, {
                            llvm::ConstantInt::get(i32TyTop, imethodNameOffs[ii]),
                            typOff,
                        }));
                    }
                    inMethodSigDepth--;
                } else {
                    for (int32_t noff : imethodNameOffs) {
                        imElems.push_back(llvm::ConstantStruct::get(imTy, {
                            llvm::ConstantInt::get(i32TyTop, noff),
                            llvm::ConstantInt::get(i32TyTop, kStubFuncTypeOff),
                        }));
                    }
                }
                auto* imArrTy = llvm::ArrayType::get(imTy, imElems.size());
                auto* imGV = new llvm::GlobalVariable(
                    mod, imArrTy, bakeImTyp, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(imArrTy, imElems), "__llgo2_imethods." + gvTag);
                if (!bakeImTyp && inMethodSigDepth == 0 && tid < ul.types.size()) {
                    inMethodSigDepth++;
                    for (size_t ii = 0; ii < imElems.size() && ii < ul.types[tid].fields.size(); ii++) {
                        uint32_t mtid = ul.types[tid].fields[ii].type;
                        if (mtid > 0 && mtid < ul.types.size()) {
                            const auto& mtd = ul.types[mtid];
                            if (mtd.kind == TypeSignature && mtd.fields.empty() && mtd.length == 0) {
                                continue; // kStubFuncTypeOff already resolves to canonical func()
                            }
                            llvm::Constant* mtypeRT = buildRType(mtid, "", 0, nullptr, 0, true);
                            llvm::Constant* slotIdx[3] = {
                                zero32,
                                llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(ii)),
                                one32,
                            };
                            llvm::Constant* slotPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(
                                imArrTy, imGV, llvm::ArrayRef<llvm::Constant*>(slotIdx, 3));
                            ul.typeoff_regs.push_back({slotPtr, mtypeRT});
                        }
                    }
                    inMethodSigDepth--;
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
                    llvm::ConstantInt::get(wordTyTop, imElems.size()),
                    llvm::ConstantInt::get(wordTyTop, imElems.size()),
                }));
            } else {
                bodyVals.push_back(llvm::Constant::getNullValue(ul.sliceStructTy()));
            }
        } else if (hirKind == TypeMap) {
            uint32_t ktid = (tid < ul.types.size()) ? ul.types[tid].key : 0;
            uint32_t etid = (tid < ul.types.size()) ? ul.types[tid].elem : 0;
            llvm::Constant* keyRT = (ktid > 0 && ktid < ul.types.size())
                ? buildRType(ktid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);
            llvm::Constant* elemRT = (etid > 0 && etid < ul.types.size())
                ? buildRType(etid, "", 0, nullptr, 0, true)
                : llvm::ConstantPointerNull::get(ptrTy);

            // Compute exact Go 1.27 SwissTable group layout (GOEXPERIMENT=nomapsplitgroup:
            // struct { ctrls uint64; slots [8]struct { key K_slot; elem V_slot } }).
            uint64_t ptrSz = ul.ptr_size;
            llvm::Type* kLL = (ktid > 0 && ktid < ul.types.size()) ? ul.toLLVMType(ktid) : nullptr;
            llvm::Type* eLL = (etid > 0 && etid < ul.types.size()) ? ul.toLLVMType(etid) : nullptr;
            uint64_t kSz = (kLL && kLL->isSized()) ? mod.getDataLayout().getTypeAllocSize(kLL) : 0;
            uint64_t kAl = (kLL && kLL->isSized()) ? mod.getDataLayout().getABITypeAlign(kLL).value() : 1;
            uint64_t kPtr = (ktid > 0 && ktid < ul.types.size()) ? static_cast<uint64_t>(ul.types[ktid].ptr_data) : 0;
            uint64_t eSz = (eLL && eLL->isSized()) ? mod.getDataLayout().getTypeAllocSize(eLL) : 0;
            uint64_t eAl = (eLL && eLL->isSized()) ? mod.getDataLayout().getABITypeAlign(eLL).value() : 1;
            uint64_t ePtr = (etid > 0 && etid < ul.types.size()) ? static_cast<uint64_t>(ul.types[etid].ptr_data) : 0;
            if (kAl == 0) kAl = 1;
            if (eAl == 0) eAl = 1;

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
            if (esPtr > 0) {
                grpPtrBytes = slotsOff + 7 * slotSize + elemOff + esPtr;
            } else if (ksPtr > 0) {
                grpPtrBytes = slotsOff + 7 * slotSize + ksPtr;
            }

            // Emit compact *abi.Type descriptor for the SwissTable slot group
            // (used by internal/runtime/maps.newarray / typedmemmove / typedmemclr).
            // Use canonSym+".grp" when canonical so LinkOnceODR merges identical map
            // types across packages without colliding on per-TU gvTag sequence numbers.
            std::string grpSym = isCanonical ? (canonSym + ".grp") : ("__llgo2_mapgrp." + gvTag);
            llvm::GlobalVariable* grpGV = mod.getGlobalVariable(grpSym);
            if (!grpGV) {
                auto* grpInit = llvm::ConstantStruct::get(ul.rtypeStructTy(), {
                    llvm::ConstantInt::get(wordTyTop, grpSize),
                    llvm::ConstantInt::get(wordTyTop, grpPtrBytes),
                    llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(hash64 ^ 0x67727031u)),
                    llvm::ConstantInt::get(i8TyTop, 0),
                    llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(grpAlign > 255 ? 255 : grpAlign)),
                    llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(grpAlign > 255 ? 255 : grpAlign)),
                    llvm::ConstantInt::get(i8TyTop, 25), // abi.Struct
                    llvm::ConstantPointerNull::get(ptrTy),
                    llvm::ConstantPointerNull::get(ptrTy),
                    llvm::ConstantInt::get(i32TyTop, 0),
                    llvm::ConstantInt::get(i32TyTop, 0),
                });
                grpGV = new llvm::GlobalVariable(
                    mod, ul.rtypeStructTy(), true,
                    isCanonical ? llvm::GlobalValue::LinkOnceODRLinkage : llvm::GlobalValue::InternalLinkage,
                    grpInit, grpSym);
            }

            std::function<bool(uint32_t, int)> mapNeedKeyUpdate = [&](uint32_t ctid, int depth) -> bool {
                if (ctid == 0 || ctid >= ul.types.size() || depth > 16) return false;
                const auto& ctd = ul.types[ctid];
                switch (ctd.kind) {
                    case TypeFloat32: case TypeFloat64:
                    case TypeComplex64: case TypeComplex128:
                    case TypeString: case TypeInterface:
                        return true;
                    case TypeArray:
                        return mapNeedKeyUpdate(ctd.elem, depth + 1);
                    case TypeStruct:
                        for (const auto& f : ctd.fields) {
                            std::string fpkg;
                            if (splitQualName(f.name, fpkg) == "_") continue;
                            if (mapNeedKeyUpdate(f.type, depth + 1)) return true;
                        }
                        return false;
                    default:
                        return false;
                }
            };
            std::function<bool(uint32_t, int)> mapHashMightPanic = [&](uint32_t ctid, int depth) -> bool {
                if (ctid == 0 || ctid >= ul.types.size() || depth > 16) return false;
                const auto& ctd = ul.types[ctid];
                switch (ctd.kind) {
                    case TypeInterface:
                        return true;
                    case TypeArray:
                        return mapHashMightPanic(ctd.elem, depth + 1);
                    case TypeStruct:
                        for (const auto& f : ctd.fields) {
                            std::string fpkg;
                            if (splitQualName(f.name, fpkg) == "_") continue;
                            if (mapHashMightPanic(f.type, depth + 1)) return true;
                        }
                        return false;
                    default:
                        return false;
                }
            };
            uint32_t mapFlags = 0;
            if (mapNeedKeyUpdate(ktid, 0)) mapFlags |= 1u;  // abi.MapNeedKeyUpdate
            if (mapHashMightPanic(ktid, 0)) mapFlags |= 2u; // abi.MapHashMightPanic
            if (indirectKey) mapFlags |= 4u;                // abi.MapIndirectKey
            if (indirectElem) mapFlags |= 8u;               // abi.MapIndirectElem

            bodyVals.push_back(keyRT);
            bodyVals.push_back(elemRT);
            bodyVals.push_back(grpGV);
            // Only use __llgo2_map_hasher_mem_fv for key kinds that NEVER route to
            // internal/runtime/maps's fast32/fast64/faststr entrypoints (which hash
            // directly with runtime.memHash32/64/Fallback instead of typ.Hasher).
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
                hashFV = getOrMakeHashEfaceFV();
            } else if (kKindMap == TypeStruct && ktid > 0 && ktid < ul.types.size()) {
                std::string keyCanon = typeCanonicalKey(ktid, 0);
                bool keyCanonOk = !keyCanon.empty() && keyCanon.find("#$") == std::string::npos;
                if (keyCanonOk) {
                    hashFV = emitSpecializedStructHashFV(ktid, makeCanonRTypeSym(keyCanon));
                }
            }
            if (!hashFV) {
                auto* hashFVTy = llvm::StructType::get(sess->ctx, {ptrTy, ptrTy});
                hashFV = new llvm::GlobalVariable(
                    mod, hashFVTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantStruct::get(hashFVTy, {
                        getOrDeclHashFn("__llgo2_map_hasher_fv"),
                        keyRT,
                    }),
                    "__llgo2_hash_fv." + gvTag);
            }
            bodyVals.push_back(hashFV);
            if (ul.goroot_minor >= 27) {
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, grpSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, slotsOff));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, slotSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, slotsOff + elemOff));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, slotSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, elemOff));
                bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, mapFlags));
                if (ul.word_size == 8) {
                    bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, 0));
                }
            } else if (ul.goroot_minor >= 24) {
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, grpSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, slotSize));
                bodyVals.push_back(llvm::ConstantInt::get(wordTyTop, elemOff));
                bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, mapFlags));
                if (ul.word_size == 8) {
                    bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, 0));
                }
            } else {
                // Go 1.22-1.23 legacy abi.MapType flags: bit0=IndirectKey, bit1=IndirectElem, bit2=ReflexiveKey, bit3=NeedKeyUpdate, bit4=HashMightPanic
                uint32_t legacyFlags = 0;
                if (indirectKey) legacyFlags |= 1u;
                if (indirectElem) legacyFlags |= 2u;
                if (!mapNeedKeyUpdate(ktid, 0)) legacyFlags |= 4u;
                if (mapNeedKeyUpdate(ktid, 0)) legacyFlags |= 8u;
                if (mapHashMightPanic(ktid, 0)) legacyFlags |= 16u;
                bodyVals.push_back(llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(ksSz > 255 ? 255 : ksSz)));
                bodyVals.push_back(llvm::ConstantInt::get(i8TyTop, static_cast<uint8_t>(esSz > 255 ? 255 : esSz)));
                bodyVals.push_back(llvm::ConstantInt::get(i16TyTop, static_cast<uint16_t>(grpSize > 65535 ? 65535 : grpSize)));
                bodyVals.push_back(llvm::ConstantInt::get(i32TyTop, legacyFlags));
            }
        }

        if (hasUncommon) {
            int32_t moff = 16 + static_cast<int32_t>(funcInOutTids.size() * ul.ptr_size);
            bodyVals.push_back(llvm::ConstantStruct::get(abiUncommonTy, {
                llvm::ConstantInt::get(i32TyTop, uncommonPkgOff),
                llvm::ConstantInt::get(i16TyTop, static_cast<uint16_t>(typeMethods.size())),
                llvm::ConstantInt::get(i16TyTop, uncommonXCount),
                llvm::ConstantInt::get(i32TyTop, moff),
                llvm::ConstantInt::get(i32TyTop, 0),
            }));
        }
        if (funcInOutArrTy) {
            std::vector<llvm::Constant*> fioElems;
            fioElems.reserve(funcInOutTids.size());
            for (uint32_t ptid : funcInOutTids) {
                llvm::Constant* prt = (ptid > 0 && ptid < ul.types.size())
                    ? buildRType(ptid, "", 0, nullptr, 0, true)
                    : llvm::ConstantPointerNull::get(ptrTy);
                fioElems.push_back(prt);
            }
            bodyVals.push_back(llvm::ConstantArray::get(funcInOutArrTy, fioElems));
        }
        if (hasUncommon) {
            std::vector<llvm::Constant*> mElems;
            mElems.reserve(uncommonMethodNameOffs.size());
            for (size_t mi = 0; mi < uncommonMethodNameOffs.size(); mi++) {
                int32_t mnoff = uncommonMethodNameOffs[mi];
                llvm::Constant* mtypOff = llvm::ConstantInt::get(i32TyTop, kStubFuncTypeOff);
                if (inMethodSigDepth == 0 && mi < typeMethodTids.size() && typeMethodTids[mi] > 0 && typeMethodTids[mi] < ul.types.size()) {
                    const auto& mtd = ul.types[typeMethodTids[mi]];
                    if (!(mtd.kind == TypeSignature && mtd.fields.empty() && mtd.length == 0)) {
                        inMethodSigDepth++;
                        llvm::Constant* mtypeRT = buildRType(typeMethodTids[mi], "", 0, nullptr, 0, true);
                        inMethodSigDepth--;
                        if (useRelMachO) {
                            mtypOff = relOff32Top(mtypeRT, rtPtr);
                        } else {
                            llvm::Constant* slotIdx[5] = {
                                zero32,
                                one32,
                                llvm::ConstantInt::get(i32TyTop, uncommonMethodsBodyIdx),
                                llvm::ConstantInt::get(i32TyTop, static_cast<uint32_t>(mi)),
                                one32,
                            };
                            llvm::Constant* slotPtr = llvm::ConstantExpr::getInBoundsGetElementPtr(
                                wrapTy, wrapGV, llvm::ArrayRef<llvm::Constant*>(slotIdx, 5));
                            ul.typeoff_regs.push_back({slotPtr, mtypeRT});
                        }
                    }
                }
                llvm::Constant* ifnOff = llvm::ConstantInt::get(i32TyTop, 0);
                llvm::Constant* tfnOff = llvm::ConstantInt::get(i32TyTop, 0);
                if (useRelMachO && bakedMethodsPtr && mi < typeMethods.size()) {
                    const std::string& want = typeMethods[mi];
                    size_t nb = bakedMethodsPtr->size();
                    for (size_t step = 0; step < nb; step++) {
                        size_t j = (mi + step) % nb;
                        const auto& be = (*bakedMethodsPtr)[j];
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
                            if (be.mfn) ifnOff = relOff32Top(be.mfn, rtPtr);
                            llvm::Function* tf = be.tfn ? be.tfn : be.mfn;
                            if (tf) tfnOff = relOff32Top(tf, rtPtr);
                            break;
                        }
                    }
                }
                mElems.push_back(llvm::ConstantStruct::get(abiMethodTy, {
                    llvm::ConstantInt::get(i32TyTop, mnoff),
                    mtypOff,
                    ifnOff,
                    tfnOff,
                }));
            }
            if (inMethodSigDepth > 0 && !typeMethodTids.empty() && tid > 0 && tid < ul.types.size()) {
                deferredMtypByPtr[rtPtr] = DeferredMtypInfo{wrapGV, wrapTy, uncommonMethodsBodyIdx, typeMethodTids};
            }
            bodyVals.push_back(llvm::ConstantArray::get(uncommonMethodsArrTy, mElems));
        }

        auto* rawNameData = llvm::ConstantDataArray::getString(sess->ctx, rawSym, true);
        auto* rawNameGV = new llvm::GlobalVariable(
            mod, rawNameData->getType(), true, llvm::GlobalValue::PrivateLinkage, rawNameData, ".rname." + gvTag);
        llvm::Constant* metaVal = nullptr;
        if (useRelMachO) {
            metaVal = llvm::ConstantStruct::get(metaRelTy, {
                llvm::ConstantInt::get(i64TyTop, kRTypeMagic),
                llvm::ConstantInt::get(i64TyTop, hash64),
                relOff32Top(rawNameGV, wrapGV),
                llvm::ConstantInt::get(i32TyTop, 0),
                llvm::ConstantInt::get(i64TyTop, -static_cast<int64_t>(rawSym.size())),
                llvm::ConstantPointerNull::get(ptrTy),
                llvm::ConstantInt::get(i64TyTop, 0),
            });
        } else {
            metaVal = llvm::ConstantStruct::get(ul.rtypeMetaStructTy(), {
                llvm::ConstantInt::get(i64TyTop, kRTypeMagic),
                llvm::ConstantInt::get(i64TyTop, hash64),
                rawNameGV,
                llvm::ConstantInt::get(i64TyTop, rawSym.size()),
                llvm::ConstantPointerNull::get(ptrTy),
                llvm::ConstantInt::get(i64TyTop, 0),
            });
        }
        auto* bodyVal = llvm::ConstantStruct::get(bodyTy, bodyVals);
        wrapGV->setInitializer(llvm::ConstantStruct::get(wrapTy, {metaVal, bodyVal, abiNameCda}));
        // If *T has methods (e.g. *time.Time), ensure *T's descriptor is emitted so
        // T.PtrToThis is registered at startup for reflect.PointerTo(T) / v.Addr().
        if (inMethodSigDepth == 0 && hirKind != TypePointer && tid > 0 && tid < ul.types.size()) {
            for (uint32_t pi = 1; pi < ul.types.size(); pi++) {
                if (ul.types[pi].kind == TypePointer && ul.types[pi].elem == tid &&
                    ul.types[pi].name.empty() && !ul.types[pi].methods.empty()) {
                    buildRType(pi, "", 0, nullptr, 0, true);
                    break;
                }
            }
        }
        if (hirKind == TypeMap || hirKind == TypeSlice || hirKind == TypeChan ||
            hirKind == TypeArray || hirKind == TypeSignature ||
            (hirKind == TypeStruct && !isNamed)) {
            ul.typelink_regs.push_back(rtPtr);
        }
        return rtPtr;
    };

    if (!rPtr) {
        return buildRType(single_tid, "", 0, nullptr, 0, true);
    }

    vtable_method_regs->assign(n_vtables, RTypeMethodsReg{});

    for (uint32_t vi = 0; vi < n_vtables; vi++) {
        const auto& dvt = decodedVTables[vi];
        if (dvt.concrete_tid == 0 && dvt.concrete_sym.empty()) {
            ul.vtables[vi] = llvm::ConstantPointerNull::get(ptrTy);
            continue;
        }
        llvm::Constant* rtypePtr = buildRType(
            dvt.concrete_tid, dvt.concrete_sym, dvt.type_hash, dvt.methodsGVPtr, dvt.numMethods, true);
        if (dvt.numMethods > 0 && dvt.methodsGVPtr) {
            (*vtable_method_regs)[vi] = {rtypePtr, dvt.methodsGVPtr, dvt.numMethods};
            if (dvt.msyms.empty()) {
                ul.method_rtype_regs.push_back((*vtable_method_regs)[vi]);
            }
        }
        if (dvt.msyms.empty()) {
            ul.vtables[vi] = rtypePtr;
        } else {
            // Go internal/abi.ITab layout (identical on 64-bit & 32-bit as ptr-sized slots):
            //   [0] Inter (*InterfaceType, null for static vtables)
            //   [1] Type  (*abi.Type, concrete type descriptor)
            //   [2] Hash  (uint32 copy of Type.Hash + 0-pad on 64-bit)
            //   [3 + i] Fun[i] (interface method pointers)
            std::vector<llvm::Constant*> mptrs;
            mptrs.reserve(dvt.msyms.size() + 3);
            mptrs.push_back(llvm::ConstantPointerNull::get(ptrTy));
            mptrs.push_back(rtypePtr);
            mptrs.push_back(llvm::ConstantExpr::getIntToPtr(
                llvm::ConstantInt::get(ul.wordIntTy(), static_cast<uint32_t>(dvt.type_hash)), ptrTy));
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
    return nullptr;
}

void decode_rtti_and_vtables(llgo2_session* sess,
                             llvm::Module& mod,
                             UnitLowering& ul,
                             WireReader& r,
                             std::vector<RTypeMethodsReg>& vtable_method_regs) {
    rtti_engine(sess, mod, ul, &r, &vtable_method_regs, 0);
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
    return rtti_engine(sess, mod, ul, nullptr, nullptr, tid);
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
    // Register every package's pointer-containing globals with the exact GC via
    // @llvm.global_ctors so stdlib globals (os.Stdout, fmt.ppFree, time.Local, ...)
    // are always rooted before main() / init() run.
    if (!gc_global_roots.empty() || !ul.ptr_rtype_regs.empty() || !ul.typelink_regs.empty() || !ul.typeoff_regs.empty() || !ul.method_rtype_regs.empty()) {
        auto* voidTy = llvm::Type::getVoidTy(sess->ctx);
        auto* i32Ty = llvm::Type::getInt32Ty(sess->ctx);
        auto* i64Ty = llvm::Type::getInt64Ty(sess->ctx);
        auto* ptrTy = llvm::PointerType::getUnqual(sess->ctx);
        bool useRelTables = !ul.is_wasm && llvm::Triple(mod.getTargetTriple()).isOSBinFormatMachO();
        auto makeRelOff32 = [&](llvm::Constant* target, llvm::Constant* base) -> llvm::Constant* {
            if (!target || llvm::isa<llvm::ConstantPointerNull>(target)) {
                return llvm::ConstantInt::get(i32Ty, 0);
            }
            auto* diff = llvm::ConstantExpr::getSub(
                llvm::ConstantExpr::getPtrToInt(target, i64Ty),
                llvm::ConstantExpr::getPtrToInt(base, i64Ty));
            return llvm::ConstantExpr::getTrunc(diff, i32Ty);
        };
        auto makeRelArrayGV = [&](const std::vector<llvm::Constant*>& targets, const char* name) -> llvm::GlobalVariable* {
            auto* arrTy = llvm::ArrayType::get(i32Ty, targets.size());
            auto* gv = new llvm::GlobalVariable(
                mod, arrTy, true, llvm::GlobalValue::InternalLinkage, nullptr, name);
            std::vector<llvm::Constant*> offs;
            offs.reserve(targets.size());
            for (auto* t : targets) offs.push_back(makeRelOff32(t, gv));
            gv->setInitializer(llvm::ConstantArray::get(arrTy, offs));
            return gv;
        };
        auto* ctorTy = llvm::FunctionType::get(voidTy, false);
        auto* ctorFn = llvm::Function::Create(
            ctorTy, llvm::GlobalValue::InternalLinkage, "__llgo2_pkg_ctor", &mod);
        if (!ul.is_wasm) {
            llvm::Triple modTriple(mod.getTargetTriple());
            if (modTriple.isOSBinFormatMachO()) {
                ctorFn->setSection("__TEXT,__text_startup,regular,pure_instructions");
            } else if (modTriple.isOSBinFormatELF()) {
                ctorFn->setSection(".text.startup");
            }
        }
        ctorFn->addFnAttr(llvm::Attribute::OptimizeForSize);
        auto* cbb = llvm::BasicBlock::Create(sess->ctx, "entry", ctorFn);
        llvm::IRBuilder<> cb(cbb);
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
                auto* regFn = ul.getOrDeclareRuntime("__llgo2_gc_register_global");
                cb.CreateCall(regFn, {
                    ptrGlobals[0],
                    llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ul.ptr_size)),
                    llvm::ConstantInt::get(i64Ty, 1),
                });
            } else if (ptrGlobals.size() > 1) {
                if (useRelTables) {
                    auto* tblGV = makeRelArrayGV(ptrGlobals, "__llgo2_gc_ptr_roots");
                    auto* batchFn = ul.getOrDeclareRuntime("__llgo2_gc_register_globals_ptr_batch_rel");
                    cb.CreateCall(batchFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ptrGlobals.size()))});
                } else {
                    auto* arrTy = llvm::ArrayType::get(ptrTy, ptrGlobals.size());
                    auto* tblGV = new llvm::GlobalVariable(
                        mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantArray::get(arrTy, ptrGlobals), "__llgo2_gc_ptr_roots");
                    auto* batchFn = ul.getOrDeclareRuntime("__llgo2_gc_register_globals_ptr_batch");
                    cb.CreateCall(batchFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ptrGlobals.size()))});
                }
            }
            if (fullGlobals.size() == 1) {
                auto* regFn = ul.getOrDeclareRuntime("__llgo2_gc_register_global");
                cb.CreateCall(regFn, {
                    fullGlobals[0].gv,
                    llvm::ConstantInt::get(i64Ty, fullGlobals[0].ptr_data),
                    llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(fullGlobals[0].bitmap)),
                });
            } else if (fullGlobals.size() > 1) {
                if (useRelTables) {
                    auto* entTy = llvm::StructType::get(sess->ctx, {i32Ty, i32Ty, i64Ty, i64Ty});
                    auto* arrTy = llvm::ArrayType::get(entTy, fullGlobals.size());
                    auto* tblGV = new llvm::GlobalVariable(
                        mod, arrTy, true, llvm::GlobalValue::InternalLinkage, nullptr, "__llgo2_gc_roots");
                    std::vector<llvm::Constant*> ents;
                    ents.reserve(fullGlobals.size());
                    for (const auto& gr : fullGlobals) {
                        ents.push_back(llvm::ConstantStruct::get(entTy, {
                            makeRelOff32(gr.gv, tblGV),
                            llvm::ConstantInt::get(i32Ty, 0),
                            llvm::ConstantInt::get(i64Ty, gr.ptr_data),
                            llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(gr.bitmap)),
                        }));
                    }
                    tblGV->setInitializer(llvm::ConstantArray::get(arrTy, ents));
                    auto* batchFn = ul.getOrDeclareRuntime("__llgo2_gc_register_globals_batch_rel");
                    cb.CreateCall(batchFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ents.size()))});
                } else {
                    auto* entTy = llvm::StructType::get(sess->ctx, {ptrTy, i64Ty, i64Ty});
                    std::vector<llvm::Constant*> ents;
                    ents.reserve(fullGlobals.size());
                    for (const auto& gr : fullGlobals) {
                        ents.push_back(llvm::ConstantStruct::get(entTy, {
                            gr.gv,
                            llvm::ConstantInt::get(i64Ty, gr.ptr_data),
                            llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(gr.bitmap)),
                        }));
                    }
                    auto* arrTy = llvm::ArrayType::get(entTy, ents.size());
                    auto* tblGV = new llvm::GlobalVariable(
                        mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantArray::get(arrTy, ents), "__llgo2_gc_roots");
                    auto* batchFn = ul.getOrDeclareRuntime("__llgo2_gc_register_globals_batch");
                    cb.CreateCall(batchFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(ents.size()))});
                }
            }
        }
        if (!ul.is_wasm && !ul.ptr_rtype_regs.empty()) {
            std::vector<llvm::Constant*> flat;
            std::unordered_set<llvm::Constant*> seenPtr;
            flat.reserve(ul.ptr_rtype_regs.size() * 2);
            for (const auto& pr : ul.ptr_rtype_regs) {
                if (!seenPtr.insert(pr.first).second) continue;
                flat.push_back(pr.first);
                flat.push_back(pr.second);
            }
            if (!flat.empty()) {
                if (useRelTables) {
                    auto* tblGV = makeRelArrayGV(flat, "__llgo2_ptr_regs");
                    auto* ptrRegFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_ptr_batch_rel");
                    cb.CreateCall(ptrRegFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(flat.size() / 2))});
                } else {
                    auto* arrTy = llvm::ArrayType::get(ptrTy, flat.size());
                    auto* tblGV = new llvm::GlobalVariable(
                        mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantArray::get(arrTy, flat), "__llgo2_ptr_regs");
                    auto* ptrRegFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_ptr_batch");
                    cb.CreateCall(ptrRegFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(flat.size() / 2))});
                }
            }
        }
        if (!ul.is_wasm && !ul.typelink_regs.empty()) {
            std::vector<llvm::Constant*> uniqTL;
            std::unordered_set<llvm::Constant*> seenTL;
            uniqTL.reserve(ul.typelink_regs.size());
            for (auto* c : ul.typelink_regs) {
                if (seenTL.insert(c).second) uniqTL.push_back(c);
            }
            if (useRelTables) {
                auto* tblGV = makeRelArrayGV(uniqTL, "__llgo2_typelink_regs");
                auto* tlRegFn = ul.getOrDeclareRuntime("__llgo2_typelinks_add_batch_rel");
                cb.CreateCall(tlRegFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(uniqTL.size()))});
            } else {
                auto* arrTy = llvm::ArrayType::get(ptrTy, uniqTL.size());
                auto* tblGV = new llvm::GlobalVariable(
                    mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                    llvm::ConstantArray::get(arrTy, uniqTL), "__llgo2_typelink_regs");
                auto* tlRegFn = ul.getOrDeclareRuntime("__llgo2_typelinks_add_batch");
                cb.CreateCall(tlRegFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(uniqTL.size()))});
            }
        }
        if (!ul.is_wasm && !ul.typeoff_regs.empty()) {
            std::vector<llvm::Constant*> flat;
            std::unordered_set<llvm::Constant*> seenTO;
            flat.reserve(ul.typeoff_regs.size() * 2);
            for (const auto& tr : ul.typeoff_regs) {
                if (!seenTO.insert(tr.first).second) continue;
                flat.push_back(tr.first);
                flat.push_back(tr.second);
            }
            if (!flat.empty()) {
                if (useRelTables) {
                    auto* tblGV = makeRelArrayGV(flat, "__llgo2_typeoff_regs");
                    auto* toRegFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_type_off_batch_rel");
                    cb.CreateCall(toRegFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(flat.size() / 2))});
                } else {
                    auto* arrTy = llvm::ArrayType::get(ptrTy, flat.size());
                    auto* tblGV = new llvm::GlobalVariable(
                        mod, arrTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantArray::get(arrTy, flat), "__llgo2_typeoff_regs");
                    auto* toRegFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_type_off_batch");
                    cb.CreateCall(toRegFn, {tblGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(flat.size() / 2))});
                }
            }
        }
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
                auto* mRegFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_methods");
                int64_t nm = useRelTables ? -uniqMR[0].numMethods : uniqMR[0].numMethods;
                cb.CreateCall(mRegFn, {
                    uniqMR[0].rtypePtr, uniqMR[0].methodsPtr, llvm::ConstantInt::get(i64Ty, nm),
                });
            } else if (uniqMR.size() > 1) {
                auto* i16Ty = llvm::Type::getInt16Ty(sess->ctx);
                std::vector<llvm::Constant*> pairs;
                std::vector<llvm::Constant*> counts;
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
                if (useRelTables) {
                    auto* pGV = makeRelArrayGV(pairs, "__llgo2_method_regs");
                    auto* mBatchFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_methods_batch_rel");
                    cb.CreateCall(mBatchFn, {pGV, cGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(uniqMR.size()))});
                } else {
                    auto* pArrTy = llvm::ArrayType::get(ptrTy, pairs.size());
                    auto* pGV = new llvm::GlobalVariable(
                        mod, pArrTy, true, llvm::GlobalValue::InternalLinkage,
                        llvm::ConstantArray::get(pArrTy, pairs), "__llgo2_method_regs");
                    auto* mBatchFn = ul.getOrDeclareRuntime("__llgo2_rtype_set_methods_batch");
                    cb.CreateCall(mBatchFn, {pGV, cGV, llvm::ConstantInt::get(i64Ty, static_cast<int64_t>(uniqMR.size()))});
                }
            }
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

        // Stage 4: Pay-for-what-you-use tiered runtime initialization.
        const bool rt_pruned = (rt_init_flags & 1u) != 0;
        const bool uses_alloc = !rt_pruned || (rt_init_flags & 2u) != 0;
        const bool uses_conc = !rt_pruned || (rt_init_flags & 4u) != 0 || entry_main_is_coro;
        const bool uses_args = !rt_pruned || (rt_init_flags & 8u) != 0;
        const bool uses_panic = !rt_pruned || (rt_init_flags & 16u) != 0;
        const bool need_rt_init = uses_alloc || uses_conc || uses_panic || !init_syms.empty();

        // Emit DWARF-EH goroutine resume trampolines only when concurrency is reachable
        // so single-threaded/minimal programs never pull DWARF EH + GC + coro_sched.
        bool use_dwarf_eh = !ul.is_wasm &&
            ((sess->triple.find("apple") != std::string::npos ||
              sess->triple.find("darwin") != std::string::npos ||
              sess->triple.find("macos") != std::string::npos ||
              sess->triple.find("linux") != std::string::npos) &&
             (sess->triple.find("aarch64") != std::string::npos ||
              sess->triple.find("arm64") != std::string::npos ||
              sess->triple.find("x86_64") != std::string::npos));
        if (use_dwarf_eh && uses_conc && !mod.getFunction("__llgo2_coro_call_resume")) {
            auto* trampTy = llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy}, false);
            auto* trampFn = llvm::Function::Create(
                trampTy, llvm::GlobalValue::ExternalLinkage, "__llgo2_coro_call_resume", &mod);
            trampFn->setPersonalityFn(ul.getOrDeclareRuntime("__llgo2_eh_personality"));
            trampFn->setUWTableKind(llvm::UWTableKind::Async);
            auto* tEntry = llvm::BasicBlock::Create(sess->ctx, "entry", trampFn);
            auto* tOk = llvm::BasicBlock::Create(sess->ctx, "ok", trampFn);
            auto* tLpad = llvm::BasicBlock::Create(sess->ctx, "lpad", trampFn);
            llvm::IRBuilder<> tb(tEntry);
            auto* resumeFT = llvm::FunctionType::get(i32Ty, {ptrTy}, false);
            auto* res = tb.CreateInvoke(resumeFT, trampFn->getArg(0), tOk, tLpad, {trampFn->getArg(1)});
            tb.SetInsertPoint(tOk);
            tb.CreateRet(res);
            tb.SetInsertPoint(tLpad);
            auto* lpTy = llvm::StructType::get(sess->ctx, {ptrTy, i32Ty});
            auto* lp = tb.CreateLandingPad(lpTy, 1);
            lp->addClause(llvm::ConstantPointerNull::get(ptrTy));
            llvm::Value* exPtr = tb.CreateExtractValue(lp, {0});
            tb.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_coro_handle_exit"), {exPtr});
            tb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
        }
        if (use_dwarf_eh && uses_conc && !mod.getFunction("__llgo2_coro_call_resume2")) {
            auto* trampTy = llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy, ptrTy}, false);
            auto* trampFn = llvm::Function::Create(
                trampTy, llvm::GlobalValue::ExternalLinkage, "__llgo2_coro_call_resume2", &mod);
            trampFn->setPersonalityFn(ul.getOrDeclareRuntime("__llgo2_eh_personality"));
            trampFn->setUWTableKind(llvm::UWTableKind::Async);
            auto* tEntry = llvm::BasicBlock::Create(sess->ctx, "entry", trampFn);
            auto* tOk = llvm::BasicBlock::Create(sess->ctx, "ok", trampFn);
            auto* tLpad = llvm::BasicBlock::Create(sess->ctx, "lpad", trampFn);
            llvm::IRBuilder<> tb(tEntry);
            auto* resumeFT = llvm::FunctionType::get(i32Ty, {ptrTy, ptrTy}, false);
            auto* res = tb.CreateInvoke(resumeFT, trampFn->getArg(0), tOk, tLpad,
                                        {trampFn->getArg(1), trampFn->getArg(2)});
            tb.SetInsertPoint(tOk);
            tb.CreateRet(res);
            tb.SetInsertPoint(tLpad);
            auto* lpTy = llvm::StructType::get(sess->ctx, {ptrTy, i32Ty});
            auto* lp = tb.CreateLandingPad(lpTy, 1);
            lp->addClause(llvm::ConstantPointerNull::get(ptrTy));
            llvm::Value* exPtr = tb.CreateExtractValue(lp, {0});
            tb.CreateCall(ul.getOrDeclareRuntime("__llgo2_eh_coro_handle_exit"), {exPtr});
            tb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
        }

        auto* mainTy = llvm::FunctionType::get(i32Ty, {i32Ty, ptrTy}, false);
        // Record the entry main package's symbol prefix so runtime.FuncForPC reports
        // "main.<fn>" even when go.mod gives the main package a non-"main" module path.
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
        auto* cMain = llvm::Function::Create(mainTy, llvm::Function::ExternalLinkage, "main", &mod);
        auto* entryBB = llvm::BasicBlock::Create(sess->ctx, "entry", cMain);
        llvm::IRBuilder<> mb(entryBB);
        if (need_rt_init) {
            mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init"));
        }
        if (uses_args) {
            mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_init_args"), {cMain->getArg(0), cMain->getArg(1)});
        }
        llvm::Function* goMain = nullptr;
        if (auto it = ul.funcs_by_sym.find(entry_main); it != ul.funcs_by_sym.end()) {
            goMain = it->second;
        } else {
            goMain = llvm::Function::Create(
                llvm::FunctionType::get(voidTy, false),
                llvm::Function::ExternalLinkage, entry_main, &mod);
        }
        if (!need_rt_init && !uses_args && !entry_main_is_coro && init_syms.empty()) {
            // Minimal zero-runtime binary (e.g. println("hello")): invoke goMain directly.
            mb.CreateCall(goMain);
            mb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
        } else {
            auto* rtMainTy = llvm::FunctionType::get(voidTy, false);
            auto* rtMainFn = llvm::Function::Create(rtMainTy, llvm::GlobalValue::ExternalLinkage, "runtime.main", &mod);
            rtMainFn->addFnAttr(llvm::Attribute::NoInline);
            rtMainFn->addFnAttr("frame-pointer", "all");
            {
                auto* rmb = llvm::BasicBlock::Create(sess->ctx, "entry", rtMainFn);
                llvm::IRBuilder<> rb(rmb);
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
                    rb.CreateCall(initFn);
                    if (!ul.is_wasm && !ul.is_embedded && uses_conc) {
                        rb.CreateCall(ul.getOrDeclareRuntime("__llgo2_run_init_susp"));
                    }
                }
                if (entry_main_is_coro) {
                    rb.CreateCall(ul.getOrDeclareRuntime("__llgo2_sched_begin_main"));
                }
                rb.CreateCall(goMain);
                if (entry_main_is_coro) {
                    rb.CreateCall(ul.getOrDeclareRuntime("__llgo2_sched_run"));
                }
                rb.CreateRetVoid();
            }
            auto* rtGoexitFn = llvm::Function::Create(rtMainTy, llvm::GlobalValue::ExternalLinkage, "runtime.goexit", &mod);
            rtGoexitFn->addFnAttr(llvm::Attribute::NoInline);
            rtGoexitFn->addFnAttr("frame-pointer", "all");
            {
                auto* rgb = llvm::BasicBlock::Create(sess->ctx, "entry", rtGoexitFn);
                llvm::IRBuilder<> gb(rgb);
                gb.CreateCall(rtMainFn);
                gb.CreateRetVoid();
            }
            mb.CreateCall(rtGoexitFn);
            if (!entry_main_is_coro && !ul.is_wasm && !ul.is_embedded && uses_conc) {
                mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_rt_exit_main"));
            }
            if (!ul.is_wasm && !ul.is_embedded && !has_pgo_gen) {
                mb.CreateCall(ul.getOrDeclareRuntime("__llgo2_exit_fast"), {llvm::ConstantInt::get(i32Ty, 0)});
            }
            mb.CreateRet(llvm::ConstantInt::get(i32Ty, 0));
        }
    }

    // Hide linker-deduplicated compiler metadata globals (__llgo2_rt.*, __llgo2_gcdata.*,
    // __llgo2_fv.*) AND non-exported Go definitions on Mach-O/ELF so they coalesce across
    // object files via private_extern/STV_HIDDEN without bloating LC_DYLD_EXPORTS_TRIE.
    {
        llvm::Triple tt(mod.getTargetTriple());
        if (!ul.is_wasm && (tt.isOSBinFormatMachO() || tt.isOSBinFormatELF())) {
            auto shouldKeepDefaultVis = [](const llvm::GlobalValue& gv, llvm::StringRef nm) -> bool {
                if (gv.hasWeakAnyLinkage() || gv.hasWeakLinkage()) {
                    return true;
                }
                if (nm == "main" || nm == "_start" || nm == "WinMain" || nm == "DllMain" ||
                    nm == "__llgo2_go_type_hash" || nm == "runtime.llgo2GoTypeHash" ||
                    nm == "os.executablePath" || nm == "internal/cpu.__llgo2_init") {
                    return true;
                }
                if (nm.starts_with("_cgo") || nm.starts_with("__cgo") || nm.starts_with("crosscall")) {
                    return true;
                }
                return false;
            };
            for (llvm::GlobalVariable& gv : mod.globals()) {
                if (gv.isDeclaration()) continue;
                if (gv.hasLinkOnceODRLinkage() || gv.hasWeakODRLinkage() ||
                    (gv.hasExternalLinkage() && !shouldKeepDefaultVis(gv, gv.getName()))) {
                    gv.setVisibility(llvm::GlobalValue::HiddenVisibility);
                }
            }
            for (llvm::Function& fn : mod.functions()) {
                if (fn.isDeclaration()) continue;
                if (fn.hasLinkOnceODRLinkage() || fn.hasWeakODRLinkage() ||
                    (fn.hasExternalLinkage() && !shouldKeepDefaultVis(fn, fn.getName()))) {
                    fn.setVisibility(llvm::GlobalValue::HiddenVisibility);
                }
            }
        }
    }
}

} // namespace llgo2
