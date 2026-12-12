package lower

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// Options configures pure-Go Core-IR lowering passes.
type Options struct {
	OptLevel    backend.OptLevel
	GOROOTMinor int  // Target Go minor version (e.g. 22..27; 0 defaults to 27)
	HasPGOGen   bool // True when compiling with -pgo-gen (avoid __llgo2_exit_fast bypassing atexit flush)
}

// LowerRTTI lowers all RTTI descriptors, vtables, GC metadata/elem descriptors,
// specialized struct eq/hash helpers, package startup registration ctor, and
// native entry/library wrappers into pure-Go GlobalDecls, FuncDecls, and
// mir.Funcs.
//
// LowerRTTI is idempotent (if unit.RTTILowered is already true it returns unit
// unchanged) and pure (it returns a shallow-cloned Unit with fresh slices so
// callers' slices are never mutated).
func LowerRTTI(unit *backend.Unit, opts Options) *backend.Unit {
	if unit == nil || unit.RTTILowered {
		return unit
	}
	u := *unit
	u.Types = append([]hir.TypeDesc(nil), unit.Types...)
	u.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	u.Strings = append([]string(nil), unit.Strings...)
	u.Globals = append([]backend.GlobalDecl(nil), unit.Globals...)
	u.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	u.Funcs = append([]*mir.Func(nil), unit.Funcs...)
	u.VTables = append([]backend.VTableDecl(nil), unit.VTables...)

	ti := computeTargetInfo(u.Target)
	phys := computePhysTypeLayouts(u.Types, u.TypeGC, ti)
	lowerRTTIInPlace(&u, ti, &phys, opts)
	return &u
}

func lowerRTTIInPlace(u *backend.Unit, ti targetInfo, physPtr *[]physTypeInfo, opts Options) {
	if u == nil || u.RTTILowered {
		return
	}
	gorootMinor := opts.GOROOTMinor
	if gorootMinor <= 0 {
		gorootMinor = 27
	}
	phys := *physPtr

	b := &rttiBuilder{
		unit:                 u,
		opts:                 opts,
		gorootMinor:          gorootMinor,
		ti:                   ti,
		metaSize:             ti.metaLayoutSize(),
		phys:                 phys,
		origTypesLen:         len(u.Types),
		origGlobalsLen:       len(u.Globals),
		origFuncsLen:         len(u.Funcs),
		definedGlobals:       make(map[string]bool, len(u.Globals)+64),
		definedDecls:         make(map[string]bool, len(u.Decls)+32),
		definedFuncs:         make(map[string]bool, len(u.Funcs)+16),
		mapKeyTids:           make(map[hir.TypeID]bool),
		unnamedSliceByElem:   make(map[hir.TypeID]hir.TypeID),
		ptrWithMethodsByElem: make(map[hir.TypeID]hir.TypeID),
		abiNameCache:         make(map[string]string),
		rtypeByTid:           make(map[hir.TypeID]backend.GlobalSymRef),
		rtypeByCanonSym:      make(map[string]backend.GlobalSymRef),
		rtypeByCanon:         make(map[string]backend.GlobalSymRef),
		gcDataByTid:          make(map[hir.TypeID]string),
		gcElemByTid:          make(map[hir.TypeID]string),
		ptrElemByRType:       make(map[backend.GlobalSymRef]backend.GlobalSymRef),
		vtableMethodsByTid:   make(map[hir.TypeID]*vtableMethodBundle),
		vtableMethodsByCanon: make(map[string]*vtableMethodBundle),
		vtableHashByTid:      make(map[hir.TypeID]symHashPair),
		vtableHashByCanon:    make(map[string]symHashPair),
		deferredMtypByRef:    make(map[backend.GlobalSymRef]deferredMtypInfo),
		basicTypeCache:       make(map[hir.TypeKind]hir.TypeID),
	}

	for _, g := range u.Globals {
		b.definedGlobals[g.Sym] = true
	}
	for _, d := range u.Decls {
		b.definedDecls[d.Sym] = true
	}
	for _, fn := range u.Funcs {
		if fn != nil {
			b.definedFuncs[fn.Name] = true
		}
	}

	// Collect package-level GC global roots BEFORE appending synthetic RTTI globals.
	for i := 0; i < b.origGlobalsLen; i++ {
		g := &u.Globals[i]
		if !g.IsExternal && g.Type > 0 && int(g.Type) < len(b.phys) && b.phys[g.Type].ptrData > 0 {
			b.gcGlobalRoots = append(b.gcGlobalRoots, gcGlobalRoot{
				sym:     g.Sym,
				ptrData: b.phys[g.Type].ptrData,
				bitmap:  b.phys[g.Type].bitmap,
			})
		}
	}

	// Pre-index map keys, unnamed slices, and pointer-with-methods types in O(T).
	for i := 1; i < b.origTypesLen; i++ {
		td := &u.Types[i]
		tid := hir.TypeID(i)
		switch td.Kind {
		case hir.TypeMap:
			if td.Key > 0 && int(td.Key) < b.origTypesLen {
				b.mapKeyTids[td.Key] = true
			}
		case hir.TypeSlice:
			if b.strOf(td.Name) == "" && td.Elem > 0 {
				if _, exists := b.unnamedSliceByElem[td.Elem]; !exists {
					b.unnamedSliceByElem[td.Elem] = tid
				}
			}
		case hir.TypePointer:
			if b.strOf(td.Name) == "" && len(td.Methods) > 0 && td.Elem > 0 {
				if _, exists := b.ptrWithMethodsByElem[td.Elem]; !exists {
					b.ptrWithMethodsByElem[td.Elem] = tid
				}
			}
		}
	}

	// 1. Decode vtables & emit reflection method tables + vtable arrays + concrete rtypes.
	b.lowerVTables()

	// 2. Scan all defined MIR functions to materialize every RTTI / gcdata / gcelem /
	//    vtable method registration referenced during backend emission.
	b.scanFuncRefs()

	// 3. Emit module epilogue (__llgo2_pkg_ctor, __llgo2_main_pkg_prefix, __llgo2_lib_ctor / main).
	b.emitPkgCtor()
	b.emitEntry()

	// 4. Populate lookup slices on Unit for backends.
	u.RTTILowered = true
	u.RTypeRefs = make([]backend.GlobalSymRef, b.origTypesLen)
	for tid, ref := range b.rtypeByTid {
		if int(tid) < len(u.RTypeRefs) {
			u.RTypeRefs[tid] = ref
		}
	}
	u.VTableRefs = b.vtableRefs
	u.GCDataRefs = make([]string, b.origTypesLen)
	for tid, sym := range b.gcDataByTid {
		if int(tid) < len(u.GCDataRefs) {
			u.GCDataRefs[tid] = sym
		}
	}
	u.GCElemRefs = make([]string, b.origTypesLen)
	for tid, sym := range b.gcElemByTid {
		if int(tid) < len(u.GCElemRefs) {
			u.GCElemRefs[tid] = sym
		}
	}
	*physPtr = b.phys
}

type symHashPair struct {
	sym  string
	hash uint64
}

type symRefPair struct {
	a backend.GlobalSymRef
	b backend.GlobalSymRef
}

type bakedMethodEntry struct {
	name   string
	mfnSym string
	tfnSym string
}

type vtableMethodBundle struct {
	methodsSym string
	numMethods int64
	entries    []bakedMethodEntry
}

type rtypeMethodsReg struct {
	rtypeRef   backend.GlobalSymRef
	methodsSym string
	numMethods int64
}

type gcGlobalRoot struct {
	sym     string
	ptrData int64
	bitmap  uint64
}

type deferredMtypInfo struct {
	wrapSym        string
	methodsWrapOff int64
	methodTids     []hir.TypeID
}

type rttiBuilder struct {
	unit           *backend.Unit
	opts           Options
	gorootMinor    int
	ti             targetInfo
	metaSize       int64
	phys           []physTypeInfo
	origTypesLen   int
	origGlobalsLen int
	origFuncsLen   int

	definedGlobals map[string]bool
	definedDecls   map[string]bool
	definedFuncs   map[string]bool

	mapKeyTids           map[hir.TypeID]bool
	unnamedSliceByElem   map[hir.TypeID]hir.TypeID
	ptrWithMethodsByElem map[hir.TypeID]hir.TypeID
	abiNameCache         map[string]string
	rtypeByTid           map[hir.TypeID]backend.GlobalSymRef
	rtypeByCanonSym      map[string]backend.GlobalSymRef
	rtypeByCanon         map[string]backend.GlobalSymRef
	gcDataByTid          map[hir.TypeID]string
	gcElemByTid          map[hir.TypeID]string
	ptrElemByRType       map[backend.GlobalSymRef]backend.GlobalSymRef

	vtableMethodsByTid   map[hir.TypeID]*vtableMethodBundle
	vtableMethodsByCanon map[string]*vtableMethodBundle
	vtableHashByTid      map[hir.TypeID]symHashPair
	vtableHashByCanon    map[string]symHashPair
	vtableRefs           []backend.GlobalSymRef
	vtableMethodRegs     []rtypeMethodsReg

	gcGlobalRoots   []gcGlobalRoot
	ptrRTypeRegs    []symRefPair
	typelinkRegs    []backend.GlobalSymRef
	typeoffRegs     []symRefPair
	methodRTypeRegs []rtypeMethodsReg

	deferredMtypByRef map[backend.GlobalSymRef]deferredMtypInfo

	inMethodSigDepth int
	rtypeSeq         uint32

	basicTypeCache map[hir.TypeKind]hir.TypeID
}

func (b *rttiBuilder) strOf(id hir.StrID) string {
	if int(id) < len(b.unit.Strings) {
		return b.unit.Strings[id]
	}
	return ""
}

func (b *rttiBuilder) addGlobal(g backend.GlobalDecl) {
	if b.definedGlobals[g.Sym] {
		return
	}
	b.definedGlobals[g.Sym] = true
	b.unit.Globals = append(b.unit.Globals, g)
}

func (b *rttiBuilder) addDecl(d backend.FuncDecl) {
	if b.definedDecls[d.Sym] {
		return
	}
	b.definedDecls[d.Sym] = true
	b.unit.Decls = append(b.unit.Decls, d)
}

func (b *rttiBuilder) ensureStubDecl(sym string) {
	if sym == "" || b.definedDecls[sym] {
		return
	}
	b.addDecl(backend.FuncDecl{
		Sym:        sym,
		IsExternal: true,
	})
}

func (b *rttiBuilder) internBasicType(kind hir.TypeKind) hir.TypeID {
	if tid, ok := b.basicTypeCache[kind]; ok {
		return tid
	}
	for i := 1; i < len(b.unit.Types); i++ {
		td := &b.unit.Types[i]
		if td.Kind == kind && td.Name == 0 {
			tid := hir.TypeID(i)
			b.basicTypeCache[kind] = tid
			return tid
		}
	}
	var sz, al int64
	hasPtr := false
	switch kind {
	case hir.TypeBool, hir.TypeInt8, hir.TypeUint8:
		sz, al = 1, 1
	case hir.TypeInt16, hir.TypeUint16:
		sz, al = 2, 2
	case hir.TypeInt32, hir.TypeUint32, hir.TypeFloat32:
		sz, al = 4, 4
	case hir.TypeInt64, hir.TypeUint64, hir.TypeFloat64:
		sz, al = 8, b.ti.i64Align
	case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		sz, al = b.ti.wordSize, b.ti.wordAlign()
	case hir.TypeUnsafePtr:
		sz, al = b.ti.ptrSize, b.ti.ptrSize
		hasPtr = true
	default:
		sz, al = b.ti.wordSize, b.ti.wordAlign()
	}
	var ptrBytes int64
	if hasPtr {
		ptrBytes = b.ti.ptrSize
	}
	tid := hir.TypeID(len(b.unit.Types))
	b.unit.Types = append(b.unit.Types, hir.TypeDesc{
		Kind:        kind,
		Size:        sz,
		Align:       al,
		PtrBytes:    ptrBytes,
		HasPointers: hasPtr,
	})
	var bm uint64
	if hasPtr {
		bm = 1
	}
	if len(b.phys) == int(tid) {
		b.phys = append(b.phys, physTypeInfo{size: sz, align: al, ptrData: ptrBytes, bitmap: bm})
	}
	if len(b.unit.TypeGC) == int(tid) {
		b.unit.TypeGC = append(b.unit.TypeGC, backend.TypeGCInfo{PtrData: ptrBytes, Bitmap: bm})
	}
	b.basicTypeCache[kind] = tid
	return tid
}

func (b *rttiBuilder) ensureSwiftEqDecl(sym string) {
	if b.definedDecls[sym] {
		return
	}
	ptrTid := b.internBasicType(hir.TypeUnsafePtr)
	boolTid := b.internBasicType(hir.TypeBool)
	b.addDecl(backend.FuncDecl{
		Sym:           sym,
		ParamTypes:    []hir.TypeID{ptrTid, ptrTid, ptrTid},
		ResultTypes:   []hir.TypeID{boolTid},
		IsExternal:    true,
		HasClosureEnv: true,
		Synthetic:     true,
	})
}

func (b *rttiBuilder) ensureSwiftHashDecl(sym string) {
	if b.definedDecls[sym] {
		return
	}
	ptrTid := b.internBasicType(hir.TypeUnsafePtr)
	wordTid := b.internBasicType(hir.TypeUintptr)
	b.addDecl(backend.FuncDecl{
		Sym:           sym,
		ParamTypes:    []hir.TypeID{ptrTid, ptrTid, wordTid},
		ResultTypes:   []hir.TypeID{wordTid},
		IsExternal:    true,
		HasClosureEnv: true,
		Synthetic:     true,
	})
}

func (b *rttiBuilder) makeFuncvalGV(gvName string, linkage backend.GlobalLinkage, fnSym string, hasExtraI64 bool, extraI64 int64, extraRef *backend.GlobalSymRef, hidden bool) backend.GlobalSymRef {
	if !b.definedGlobals[gvName] {
		buf := newByteBuf(b.ti, 16)
		buf.ptrSym(fnSym, 0, true)
		if hasExtraI64 {
			buf.i64(extraI64)
		} else if extraRef != nil {
			buf.ptrRef(*extraRef)
		}
		al := uint32(b.ti.ptrSize)
		if hasExtraI64 && uint32(b.ti.i64Align) > al {
			al = uint32(b.ti.i64Align)
		}
		b.addGlobal(backend.GlobalDecl{
			Sym:        gvName,
			Linkage:    linkage,
			ReadOnly:   true,
			Hidden:     hidden,
			Align:      al,
			InitBytes:  buf.data,
			InitRelocs: buf.relocs,
		})
	}
	return backend.GlobalSymRef{Sym: gvName}
}

func (b *rttiBuilder) getOrMakeEqSizedFV(sz int64) backend.GlobalSymRef {
	b.ensureSwiftEqDecl("__llgo2_type_equal_sized_fv")
	return b.makeFuncvalGV(
		"__llgo2_eq_fv_sz."+strconv.FormatInt(sz, 10),
		backend.GlobalLinkOnceODR,
		"__llgo2_type_equal_sized_fv",
		true, sz, nil, false,
	)
}

func (b *rttiBuilder) getOrMakeHashMemFV(sz int64) backend.GlobalSymRef {
	b.ensureSwiftHashDecl("__llgo2_map_hasher_mem_fv")
	return b.makeFuncvalGV(
		"__llgo2_hash_fv_mem."+strconv.FormatInt(sz, 10),
		backend.GlobalLinkOnceODR,
		"__llgo2_map_hasher_mem_fv",
		true, sz, nil, false,
	)
}

func (b *rttiBuilder) makeCStrPrivateGV(sym, content string, unnamedAddr bool) string {
	if !b.definedGlobals[sym] {
		raw := make([]byte, len(content)+1)
		copy(raw, content)
		b.addGlobal(backend.GlobalDecl{
			Sym:         sym,
			Linkage:     backend.GlobalPrivate,
			ReadOnly:    true,
			UnnamedAddr: unnamedAddr,
			Align:       1,
			InitBytes:   raw,
		})
	}
	return sym
}

func (b *rttiBuilder) makeAbiNameGV(name, tag string, exported, embedded bool, gvTag string) string {
	var key strings.Builder
	key.Grow(len(name) + len(tag) + 4)
	if exported {
		key.WriteByte('1')
	} else {
		key.WriteByte('0')
	}
	if embedded {
		key.WriteByte('1')
	} else {
		key.WriteByte('0')
	}
	key.WriteString(name)
	key.WriteByte(0)
	key.WriteString(tag)
	ck := key.String()
	if existing, ok := b.abiNameCache[ck]; ok {
		return existing
	}
	sym := ".abiname." + gvTag
	bytes := encodeAbiNameBytes(name, tag, exported, embedded)
	b.addGlobal(backend.GlobalDecl{
		Sym:         sym,
		Linkage:     backend.GlobalPrivate,
		ReadOnly:    true,
		UnnamedAddr: true,
		Align:       1,
		InitBytes:   bytes,
	})
	b.abiNameCache[ck] = sym
	return sym
}

func (b *rttiBuilder) typeDisplayName(tid hir.TypeID, depth, maxDepth int, fallback string) string {
	if tid == 0 || int(tid) >= b.origTypesLen || depth > maxDepth {
		return fallback
	}
	td := &b.unit.Types[tid]
	if nm := b.strOf(td.Name); nm != "" {
		return shortPkgDisplayName(stripLocalTags(nm))
	}
	if prim := primitiveTypeName(td.Kind); prim != "" {
		return prim
	}
	rec := func(sub hir.TypeID) string {
		return b.typeDisplayName(sub, depth+1, maxDepth, fallback)
	}
	switch td.Kind {
	case hir.TypePointer:
		return "*" + rec(td.Elem)
	case hir.TypeSlice:
		return "[]" + rec(td.Elem)
	case hir.TypeArray:
		return "[" + strconv.FormatInt(td.Len, 10) + "]" + rec(td.Elem)
	case hir.TypeMap:
		return "map[" + rec(td.Key) + "]" + rec(td.Elem)
	case hir.TypeChan:
		dir := td.Len
		if dir < 1 || dir > 3 {
			dir = 3
		}
		pfx := "chan "
		if dir == 1 {
			pfx = "<-chan "
		} else if dir == 2 {
			pfx = "chan<- "
		}
		return pfx + rec(td.Elem)
	case hir.TypeInterface:
		if len(td.Fields) == 0 {
			return "interface {}"
		}
		var sb strings.Builder
		sb.WriteString("interface { ")
		for i, fd := range td.Fields {
			if i > 0 {
				sb.WriteString("; ")
			}
			sb.WriteString(bareFieldName(b.strOf(fd.Name)))
			if fd.Type > 0 && int(fd.Type) < b.origTypesLen {
				sig := rec(fd.Type)
				if strings.HasPrefix(sig, "func") {
					sig = sig[4:]
				}
				sb.WriteString(sig)
			}
		}
		sb.WriteString(" }")
		return sb.String()
	case hir.TypeStruct:
		if len(td.Fields) == 0 {
			return "struct {}"
		}
		var sb strings.Builder
		sb.WriteString("struct { ")
		for i, fd := range td.Fields {
			if i > 0 {
				sb.WriteString("; ")
			}
			bare := bareFieldName(b.strOf(fd.Name))
			if !fd.Embedded && bare != "" {
				sb.WriteString(bare)
				sb.WriteByte(' ')
			}
			sb.WriteString(rec(fd.Type))
			if tag := b.strOf(fd.Tag); tag != "" {
				sb.WriteString(" `")
				sb.WriteString(tag)
				sb.WriteByte('`')
			}
		}
		sb.WriteString(" }")
		return sb.String()
	case hir.TypeSignature:
		lastParam := len(td.Fields)
		for i, fd := range td.Fields {
			if fd.Offset == 0 {
				lastParam = i
			}
		}
		var ps, rs strings.Builder
		rc := 0
		for i, fd := range td.Fields {
			var ft string
			if td.Len != 0 && i == lastParam {
				if fd.Type > 0 && int(fd.Type) < b.origTypesLen && b.unit.Types[fd.Type].Kind == hir.TypeSlice {
					ft = "..." + rec(b.unit.Types[fd.Type].Elem)
				} else {
					ft = rec(fd.Type)
					if strings.HasPrefix(ft, "[]") {
						ft = "..." + ft[2:]
					}
				}
			} else {
				ft = rec(fd.Type)
			}
			if fd.Offset == 0 {
				if ps.Len() > 0 {
					ps.WriteString(", ")
				}
				ps.WriteString(ft)
			} else {
				if rs.Len() > 0 {
					rs.WriteString(", ")
				}
				rs.WriteString(ft)
				rc++
			}
		}
		s := "func(" + ps.String() + ")"
		if rc == 1 {
			s += " " + rs.String()
		} else if rc > 1 {
			s += " (" + rs.String() + ")"
		}
		return s
	default:
		return fallback
	}
}

func (b *rttiBuilder) typeCanonicalKey(tid hir.TypeID, depth int) string {
	if tid == 0 || int(tid) >= b.origTypesLen || depth > 256 {
		return ""
	}
	td := &b.unit.Types[tid]
	if nm := b.strOf(td.Name); nm != "" {
		return canonicalStripPkgSep(nm)
	}
	if prim := primitiveTypeName(td.Kind); prim != "" {
		return prim
	}
	switch td.Kind {
	case hir.TypePointer:
		return "*" + b.typeCanonicalKey(td.Elem, depth+1)
	case hir.TypeSlice:
		return "[]" + b.typeCanonicalKey(td.Elem, depth+1)
	case hir.TypeArray:
		return "[" + strconv.FormatInt(td.Len, 10) + "]" + b.typeCanonicalKey(td.Elem, depth+1)
	case hir.TypeMap:
		return "map[" + b.typeCanonicalKey(td.Key, depth+1) + "]" + b.typeCanonicalKey(td.Elem, depth+1)
	case hir.TypeChan:
		dir := td.Len
		if dir < 1 || dir > 3 {
			dir = 3
		}
		pfx := "chan("
		if dir == 1 {
			pfx = "<-chan("
		} else if dir == 2 {
			pfx = "chan<-("
		}
		return pfx + b.typeCanonicalKey(td.Elem, depth+1) + ")"
	case hir.TypeInterface:
		if len(td.Fields) == 0 {
			return "interface{}"
		}
		var sb strings.Builder
		sb.WriteString("interface{")
		for i, fd := range td.Fields {
			if i > 0 {
				sb.WriteByte(';')
			}
			sb.WriteString(b.strOf(fd.Name))
			sb.WriteByte(':')
			sb.WriteString(b.typeCanonicalKey(fd.Type, depth+1))
		}
		sb.WriteByte('}')
		return sb.String()
	case hir.TypeStruct:
		if len(td.Fields) == 0 {
			return "struct{}"
		}
		var sb strings.Builder
		sb.WriteString("struct{")
		for i, fd := range td.Fields {
			if i > 0 {
				sb.WriteByte(';')
			}
			sb.WriteString(b.strOf(fd.Name))
			if fd.Embedded {
				sb.WriteString("@E")
			}
			sb.WriteByte(':')
			sb.WriteString(b.typeCanonicalKey(fd.Type, depth+1))
			if tag := b.strOf(fd.Tag); tag != "" {
				sb.WriteByte('`')
				sb.WriteString(tag)
				sb.WriteByte('`')
			}
		}
		sb.WriteByte('}')
		return sb.String()
	case hir.TypeSignature:
		var ps, rs strings.Builder
		for _, fd := range td.Fields {
			ft := b.typeCanonicalKey(fd.Type, depth+1)
			if fd.Offset == 0 {
				if ps.Len() > 0 {
					ps.WriteByte(';')
				}
				ps.WriteString(ft)
			} else {
				if rs.Len() > 0 {
					rs.WriteByte(';')
				}
				rs.WriteString(ft)
			}
		}
		if td.Len != 0 {
			ps.WriteString("...")
		}
		return "func(" + ps.String() + ")(" + rs.String() + ")"
	default:
		return ""
	}
}

func (b *rttiBuilder) regularMemoryPrefixBytes(ctid hir.TypeID, depth int) int64 {
	if ctid == 0 || int(ctid) >= b.origTypesLen || depth > 64 {
		return -1
	}
	ctd := &b.unit.Types[ctid]
	switch ctd.Kind {
	case hir.TypeBool,
		hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64,
		hir.TypeUintptr, hir.TypePointer, hir.TypeUnsafePtr, hir.TypeChan:
		return ctd.Size
	case hir.TypeArray:
		if ctd.Len == 0 {
			return 0
		}
		if ctd.Len == 1 {
			return b.regularMemoryPrefixBytes(ctd.Elem, depth+1)
		}
		if b.isRegularMemory(ctd.Elem, depth+1) {
			return ctd.Size
		}
		return -1
	case hir.TypeStruct:
		var off int64
		nf := len(ctd.Fields)
		for fi, f := range ctd.Fields {
			if isBlankFieldName(b.strOf(f.Name)) || f.Offset != off || f.Type == 0 || int(f.Type) >= b.origTypesLen {
				return -1
			}
			if fi+1 < nf {
				if !b.isRegularMemory(f.Type, depth+1) {
					return -1
				}
				off += b.unit.Types[f.Type].Size
			} else {
				tail := b.regularMemoryPrefixBytes(f.Type, depth+1)
				if tail < 0 {
					return -1
				}
				off += tail
			}
		}
		return off
	default:
		return -1
	}
}

func (b *rttiBuilder) isRegularMemory(ctid hir.TypeID, depth int) bool {
	if ctid == 0 || int(ctid) >= b.origTypesLen || depth > 64 {
		return false
	}
	return b.regularMemoryPrefixBytes(ctid, depth) == b.unit.Types[ctid].Size
}

func (b *rttiBuilder) isTypeComparable(ctid hir.TypeID, depth int) bool {
	if ctid == 0 || int(ctid) >= b.origTypesLen || depth > 256 {
		return true
	}
	ctd := &b.unit.Types[ctid]
	switch ctd.Kind {
	case hir.TypeSlice, hir.TypeMap, hir.TypeSignature, hir.TypeVector:
		return false
	case hir.TypeArray:
		return b.isTypeComparable(ctd.Elem, depth+1)
	case hir.TypeStruct:
		for _, fd := range ctd.Fields {
			if !b.isTypeComparable(fd.Type, depth+1) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

func (b *rttiBuilder) isByteComparable(ctid hir.TypeID, depth int) bool {
	if ctid == 0 || int(ctid) >= b.origTypesLen || depth > 8 {
		return true
	}
	ctd := &b.unit.Types[ctid]
	switch ctd.Kind {
	case hir.TypeString, hir.TypeInterface,
		hir.TypeFloat32, hir.TypeFloat64,
		hir.TypeComplex64, hir.TypeComplex128:
		return false
	case hir.TypeArray:
		return b.isByteComparable(ctd.Elem, depth+1)
	case hir.TypeStruct:
		totalSz := b.phys[ctid].size
		var sumSz int64
		for _, fd := range ctd.Fields {
			if isBlankFieldName(b.strOf(fd.Name)) {
				return false
			}
			if !b.isByteComparable(fd.Type, depth+1) {
				return false
			}
			if int(fd.Type) < len(b.phys) {
				sumSz += b.phys[fd.Type].size
			}
		}
		return sumSz == totalSz
	default:
		return true
	}
}

func (b *rttiBuilder) mapKeyHasProperty(ctid hir.TypeID, checkUpdate bool, depth int) bool {
	if ctid == 0 || int(ctid) >= b.origTypesLen || depth > 16 {
		return false
	}
	ctd := &b.unit.Types[ctid]
	switch ctd.Kind {
	case hir.TypeInterface:
		return true
	case hir.TypeFloat32, hir.TypeFloat64, hir.TypeComplex64, hir.TypeComplex128, hir.TypeString:
		return checkUpdate
	case hir.TypeArray:
		return b.mapKeyHasProperty(ctd.Elem, checkUpdate, depth+1)
	case hir.TypeStruct:
		for _, f := range ctd.Fields {
			if isBlankFieldName(b.strOf(f.Name)) {
				continue
			}
			if b.mapKeyHasProperty(f.Type, checkUpdate, depth+1) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// --- Exact GC bitmap & elem descriptor emission (1:1 port of cshim_rtti.cpp:1593-1763) ---

func (b *rttiBuilder) fillExactGCBitmap(tid hir.TypeID, baseOff int64, out []byte, depth int) {
	if tid == 0 || int(tid) >= b.origTypesLen || depth > 256 {
		return
	}
	pd := b.phys[tid].ptrData
	if pd <= 0 || b.ti.ptrSize <= 0 {
		return
	}
	setWordBit := func(byteOff int64) {
		if byteOff < 0 || b.ti.ptrSize <= 0 {
			return
		}
		w := byteOff / b.ti.ptrSize
		bi := int(w >> 3)
		if bi < len(out) {
			out[bi] |= byte(1 << uint(w&7))
		}
	}
	td := &b.unit.Types[tid]
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan,
		hir.TypeSignature, hir.TypeString, hir.TypeSlice:
		setWordBit(baseOff)
	case hir.TypeInterface:
		setWordBit(baseOff)
		setWordBit(baseOff + b.ti.ptrSize)
	case hir.TypeArray:
		if td.Len > 0 && td.Elem > 0 && int(td.Elem) < b.origTypesLen {
			epd := b.phys[td.Elem].ptrData
			esz := b.unit.Types[td.Elem].Size
			if b.ti.ptrSize != b.ti.wordSize {
				esz = b.phys[td.Elem].size
			}
			if epd > 0 && esz > 0 {
				maxOff := int64(len(out)) * 8 * b.ti.ptrSize
				for i := int64(0); i < td.Len; i++ {
					off := baseOff + i*esz
					if off >= maxOff {
						break
					}
					b.fillExactGCBitmap(td.Elem, off, out, depth+1)
				}
			}
		}
	case hir.TypeStruct, hir.TypeTuple:
		if b.ti.ptrSize != b.ti.wordSize {
			var off int64
			for _, f := range td.Fields {
				fal := b.phys[f.Type].align
				if fal <= 0 {
					fal = 1
				}
				off = alignUp64(off, fal)
				b.fillExactGCBitmap(f.Type, baseOff+off, out, depth+1)
				off += b.phys[f.Type].size
			}
		} else {
			for _, f := range td.Fields {
				b.fillExactGCBitmap(f.Type, baseOff+f.Offset, out, depth+1)
			}
		}
	default:
		nwords := (pd + b.ti.ptrSize - 1) / b.ti.ptrSize
		if nwords > 64 {
			nwords = 64
		}
		bm := b.phys[tid].bitmap
		for w := int64(0); w < nwords; w++ {
			if ((bm >> uint(w)) & 1) != 0 {
				setWordBit(baseOff + w*b.ti.ptrSize)
			}
		}
	}
}

func (b *rttiBuilder) getOrMakeGCData64(ptrData int64, kind hir.TypeKind, bm uint64) string {
	if ptrData <= 0 {
		return ""
	}
	if bm == 0 {
		if kind == hir.TypeInterface {
			bm = 3
		} else {
			bm = 1
		}
	}
	nm := fmt.Sprintf("__llgo2_gcdata.%x", bm)
	if !b.definedGlobals[nm] {
		var raw [8]byte
		for k := 0; k < 8; k++ {
			raw[k] = byte((bm >> uint(k*8)) & 0xFF)
		}
		b.addGlobal(backend.GlobalDecl{
			Sym:       nm,
			Linkage:   backend.GlobalLinkOnceODR,
			ReadOnly:  true,
			Align:     1,
			InitBytes: raw[:],
		})
	}
	return nm
}

func (b *rttiBuilder) emitOrGetGCData(tid hir.TypeID) string {
	if tid == 0 || int(tid) >= b.origTypesLen {
		return ""
	}
	if sym, ok := b.gcDataByTid[tid]; ok {
		return sym
	}
	pd := b.phys[tid].ptrData
	if pd <= 0 || b.ti.ptrSize <= 0 {
		return ""
	}
	if pd <= 64*b.ti.ptrSize {
		bm := b.phys[tid].bitmap
		if bm == 0 {
			tmp := make([]byte, 8)
			b.fillExactGCBitmap(tid, 0, tmp, 0)
			for k := 0; k < 8; k++ {
				bm |= uint64(tmp[k]) << uint(k*8)
			}
			if bm == 0 {
				if b.unit.Types[tid].Kind == hir.TypeInterface {
					bm = 3
				} else {
					bm = 1
				}
			}
		}
		sym := b.getOrMakeGCData64(pd, b.unit.Types[tid].Kind, bm)
		b.gcDataByTid[tid] = sym
		return sym
	}
	if pd > 262144 {
		return ""
	}
	nwords := (pd + b.ti.ptrSize - 1) / b.ti.ptrSize
	nbytes := (nwords + 7) >> 3
	bytes := make([]byte, nbytes)
	b.fillExactGCBitmap(tid, 0, bytes, 0)

	var h1 uint64 = 14695981039346656037
	var h2 uint64 = 0xcbf29ce484222325 ^ 0x9e3779b97f4a7c15
	for _, bv := range bytes {
		h1 ^= uint64(bv)
		h1 *= 1099511628211
		h2 ^= uint64(bv) + 0x51
		h2 *= 0x100000001b3
		h2 ^= h2 >> 29
	}
	nm := fmt.Sprintf("__llgo2_gcdata.x.%d.%016x%016x", len(bytes), h1, h2)
	if !b.definedGlobals[nm] {
		b.addGlobal(backend.GlobalDecl{
			Sym:       nm,
			Linkage:   backend.GlobalLinkOnceODR,
			ReadOnly:  true,
			Align:     1,
			InitBytes: bytes,
		})
	}
	b.gcDataByTid[tid] = nm
	return nm
}

func (b *rttiBuilder) sliceElemNeedsTypedGC(elemTid hir.TypeID) bool {
	if elemTid == 0 || int(elemTid) >= b.origTypesLen || b.ti.ptrSize <= 0 {
		return false
	}
	et := &b.unit.Types[elemTid]
	epd := b.phys[elemTid].ptrData
	if epd <= 0 || et.Size <= 0 || epd > 262144 {
		return false
	}
	if epd < et.Size {
		return true
	}
	if epd > 64*b.ti.ptrSize {
		return true
	}
	nwords := (epd + b.ti.ptrSize - 1) / b.ti.ptrSize
	var allMask uint64
	if nwords >= 64 {
		allMask = ^uint64(0)
	} else {
		allMask = (uint64(1) << uint(nwords)) - 1
	}
	ebm := b.phys[elemTid].bitmap
	if ebm != 0 && (ebm&allMask) != allMask {
		return true
	}
	return false
}

func (b *rttiBuilder) emitOrGetGCElemDesc(elemTid hir.TypeID) string {
	if elemTid == 0 || int(elemTid) >= b.origTypesLen {
		return ""
	}
	if sym, ok := b.gcElemByTid[elemTid]; ok {
		return sym
	}
	et := &b.unit.Types[elemTid]
	epd := b.phys[elemTid].ptrData
	if et.Size <= 0 || epd <= 0 {
		return ""
	}
	gcSym := b.emitOrGetGCData(elemTid)
	if gcSym == "" {
		return ""
	}
	gcSuffix := strings.TrimPrefix(gcSym, "__llgo2_gcdata.")
	nm := fmt.Sprintf("__llgo2_gcelem.%d.%d.%s", et.Size, epd, gcSuffix)
	if !b.definedGlobals[nm] {
		al := et.Align
		if al <= 0 {
			al = b.ti.ptrSize
		}
		_, rtAlign := b.ti.rtypeBaseLayout()
		buf := newByteBuf(b.ti, 48)
		b.writeAbiTypeHeader(buf, uint64(et.Size), uint64(epd), 0, 0, uint8(al), uint8(al), 0, backend.GlobalSymRef{}, gcSym, 0, 0)
		buf.align(rtAlign)
		b.addGlobal(backend.GlobalDecl{
			Sym:        nm,
			Linkage:    backend.GlobalLinkOnceODR,
			ReadOnly:   true,
			Align:      uint32(rtAlign),
			InitBytes:  buf.data,
			InitRelocs: buf.relocs,
		})
	}
	b.gcElemByTid[elemTid] = nm
	return nm
}

func (b *rttiBuilder) writeAbiTypeHeader(
	buf *byteBuf,
	size, ptrData uint64,
	hash32 uint32,
	tflag, align, fieldAlign, abiKind uint8,
	eqFV backend.GlobalSymRef,
	gcDataSym string,
	strOff, ptrToThis int32,
) {
	buf.word(size)
	buf.word(ptrData)
	buf.u32(hash32)
	buf.u8(tflag)
	buf.u8(align)
	buf.u8(fieldAlign)
	buf.u8(abiKind)
	buf.ptrRef(eqFV)
	buf.ptrSym(gcDataSym, 0, false)
	buf.i32(strOff)
	buf.i32(ptrToThis)
}

func (b *rttiBuilder) writeRTypeMeta(buf *byteBuf, wrapSym string, hash64 uint64, rawSym, nameGvSuffix string) {
	rawNameGV := b.makeCStrPrivateGV(".rname."+nameGvSuffix, rawSym, false)
	buf.u64(rtypeMagic)
	buf.u64(hash64)
	if b.ti.useRelMachO {
		buf.rel32(rawNameGV, 0, false, wrapSym, 0)
		buf.i32(0)
		buf.i64(-int64(len(rawSym)))
		buf.ptrNull()
		buf.i64(0)
	} else {
		buf.ptrSym(rawNameGV, 0, false)
		buf.i64(int64(len(rawSym)))
		buf.ptrNull()
		buf.i64(0)
	}
	buf.align(maxInt64(b.ti.i64Align, b.ti.ptrSize))
}

func (b *rttiBuilder) registerMethodTypeOffSlot(slotRef backend.GlobalSymRef, mtid hir.TypeID) {
	if isEmptyFuncSig(b.unit.Types, mtid) {
		return
	}
	b.inMethodSigDepth++
	mtypeRT := b.buildRType(mtid, "", 0, "", 0, true)
	b.inMethodSigDepth--
	b.typeoffRegs = append(b.typeoffRegs, symRefPair{slotRef, mtypeRT})
}

func (b *rttiBuilder) flushDeferredMtyp(rtRef backend.GlobalSymRef) {
	if rtRef.Sym == "" {
		return
	}
	if info, ok := b.deferredMtypByRef[rtRef]; ok {
		delete(b.deferredMtypByRef, rtRef)
		for mi, mtid := range info.methodTids {
			slotRef := backend.GlobalSymRef{
				Sym:    info.wrapSym,
				Addend: info.methodsWrapOff + int64(mi)*16 + 4,
			}
			b.registerMethodTypeOffSlot(slotRef, mtid)
		}
	}
}

func (b *rttiBuilder) buildRType(tid hir.TypeID, overrideSym string, overrideHash uint64, methodsSym string, numMethods int64, useCache bool) backend.GlobalSymRef {
	if useCache && int(tid) < b.origTypesLen {
		if existing, ok := b.rtypeByTid[tid]; ok {
			if b.inMethodSigDepth == 0 {
				b.flushDeferredMtyp(existing)
			}
			return existing
		}
	}
	dispName := ""
	canonKey := ""
	if int(tid) < b.origTypesLen {
		dispName = b.typeDisplayName(tid, 0, 256, "")
		canonKey = b.typeCanonicalKey(tid, 0)
	}
	var bakedMethods []bakedMethodEntry
	if int(tid) < b.origTypesLen {
		bundle := b.vtableMethodsByTid[tid]
		if bundle == nil && canonKey != "" {
			bundle = b.vtableMethodsByCanon[canonKey]
		}
		if bundle != nil {
			if methodsSym == "" || numMethods == 0 {
				methodsSym = bundle.methodsSym
				numMethods = bundle.numMethods
			}
			bakedMethods = bundle.entries
		}
	}
	effOverrideSym := overrideSym
	effOverrideHash := overrideHash
	if effOverrideHash == 0 && int(tid) < b.origTypesLen {
		if p, ok := b.vtableHashByTid[tid]; ok {
			effOverrideSym = p.sym
			effOverrideHash = p.hash
		} else if canonKey != "" {
			if p2, ok2 := b.vtableHashByCanon[canonKey]; ok2 {
				effOverrideSym = p2.sym
				effOverrideHash = p2.hash
			}
		}
	}

	var rtSize, rtPtrData, rtAlign int64 = 0, 0, 1
	var hirKind hir.TypeKind
	if int(tid) < b.origTypesLen {
		td := &b.unit.Types[tid]
		rtSize = td.Size
		rtPtrData = b.phys[tid].ptrData
		if td.Align > 0 {
			rtAlign = td.Align
		}
		hirKind = td.Kind
	}
	abiKind := toGoABIKind(hirKind)
	isDirectIface := isDirectIfaceType(b.unit.Types, tid, 0)
	if isDirectIface && b.gorootMinor < 26 {
		abiKind |= 1 << 5
	}

	if dispName == "" {
		dispName = shortPkgDisplayName(stripLocalTags(effOverrideSym))
	}
	if canonKey == "" {
		canonKey = canonicalStripPkgSep(effOverrideSym)
	}
	isCanonical := canonKey != "" && !strings.Contains(canonKey, "#$")
	canonSym := ""
	if isCanonical {
		canonSym = makeCanonRTypeSym(canonKey)
		if existing, ok := b.rtypeByCanonSym[canonSym]; ok {
			if int(tid) < b.origTypesLen {
				b.rtypeByTid[tid] = existing
			}
			if b.inMethodSigDepth == 0 {
				b.flushDeferredMtyp(existing)
			}
			return existing
		}
	} else if canonKey != "" {
		if existing, ok := b.rtypeByCanon[canonKey]; ok {
			if int(tid) < b.origTypesLen {
				b.rtypeByTid[tid] = existing
			}
			if b.inMethodSigDepth == 0 {
				b.flushDeferredMtyp(existing)
			}
			return existing
		}
	}

	gvTag := strconv.FormatUint(uint64(b.rtypeSeq), 10)
	b.rtypeSeq++
	rawNamed := effOverrideSym
	if int(tid) < b.origTypesLen {
		if nm := b.strOf(b.unit.Types[tid].Name); nm != "" {
			rawNamed = nm
		}
	}
	cleanRawNamed := stripLocalTags(rawNamed)
	abiDisplay := shortPkgDisplayName(stripLocalTags(dispName))
	rawSym := abiDisplay
	if rawSym == "" {
		rawSym = shortPkgDisplayName(stripLocalTags(canonKey))
	}
	hashKey := canonKey
	if hashKey == "" {
		hashKey = rawSym
	}
	hash64 := effOverrideHash
	if hash64 == 0 {
		hash64 = fnv1a64(hashKey)
	}

	hasUserName := int(tid) < b.origTypesLen && b.strOf(b.unit.Types[tid].Name) != ""
	isNamed := isNamedType(b.unit.Types, tid, b.strOf)
	isBasicNamed := !hasUserName && isNamed

	var typeMethods []string
	var typeMethodTids []hir.TypeID
	if hirKind != hir.TypeInterface && int(tid) < b.origTypesLen {
		td := &b.unit.Types[tid]
		type methodPair struct {
			name string
			tid  hir.TypeID
		}
		pairs := make([]methodPair, 0, len(td.Methods))
		for mi, msid := range td.Methods {
			var mtid hir.TypeID
			if mi < len(td.MethodTypes) {
				mtid = td.MethodTypes[mi]
			}
			pairs = append(pairs, methodPair{name: b.strOf(msid), tid: mtid})
		}
		sort.Slice(pairs, func(i, j int) bool {
			ea := isExportedIdent(pairs[i].name)
			eb := isExportedIdent(pairs[j].name)
			if ea != eb {
				return ea
			}
			return pairs[i].name < pairs[j].name
		})
		for _, p := range pairs {
			if len(typeMethods) > 0 && typeMethods[len(typeMethods)-1] == p.name {
				continue
			}
			typeMethods = append(typeMethods, p.name)
			typeMethodTids = append(typeMethodTids, p.tid)
		}
	}
	var typePkgPath string
	if hirKind == hir.TypeUnsafePtr && !hasUserName {
		typePkgPath = "unsafe"
	} else if isNamed && !isBasicNamed {
		typePkgPath = extractTypePkgPath(cleanRawNamed)
	}

	hasUncommon := len(typeMethods) > 0 || typePkgPath != ""
	regMemPrefix := b.regularMemoryPrefixBytes(tid, 0)
	regMem := tid > 0 && int(tid) < b.origTypesLen && regMemPrefix == rtSize
	var tflag uint8
	if hasUncommon {
		tflag |= 1 << 0
	}
	if isNamed {
		tflag |= 1 << 2
	}
	if regMem {
		tflag |= 1 << 3
	}
	if isDirectIface {
		tflag |= 1 << 5
	}

	// Precompute exact body struct layout (strOff = sizeof(body)) matching Go 1.22..1.27 internal/abi.*Type.
	var funcInCount, funcOutCount uint16
	var funcInOutTids []hir.TypeID
	if hirKind == hir.TypeSignature && int(tid) < b.origTypesLen {
		for _, fd := range b.unit.Types[tid].Fields {
			if fd.Offset == 0 {
				funcInCount++
				funcInOutTids = append(funcInOutTids, fd.Type)
			}
		}
		for _, fd := range b.unit.Types[tid].Fields {
			if fd.Offset != 0 {
				funcOutCount++
				funcInOutTids = append(funcInOutTids, fd.Type)
			}
		}
	}

	bodySz, bodyAlign := b.ti.rtypeBaseLayout()
	addBodyField := func(sz, al int64) int64 {
		if al > bodyAlign {
			bodyAlign = al
		}
		off := alignUp64(bodySz, al)
		bodySz = off + sz
		return off
	}
	wa := b.ti.wordAlign()
	slSz, slAl := b.ti.sliceLayout()

	switch hirKind {
	case hir.TypePointer, hir.TypeSlice:
		addBodyField(b.ti.ptrSize, b.ti.ptrSize)
	case hir.TypeSignature:
		addBodyField(2, 2)
		addBodyField(2, 2)
		if b.ti.wordSize == 8 {
			addBodyField(4, 4)
		}
	case hir.TypeArray:
		addBodyField(b.ti.ptrSize, b.ti.ptrSize)
		addBodyField(b.ti.ptrSize, b.ti.ptrSize)
		addBodyField(b.ti.wordSize, wa)
	case hir.TypeChan:
		addBodyField(b.ti.ptrSize, b.ti.ptrSize)
		addBodyField(b.ti.wordSize, wa)
	case hir.TypeStruct, hir.TypeVector, hir.TypeInterface:
		addBodyField(b.ti.ptrSize, b.ti.ptrSize)
		addBodyField(slSz, slAl)
	case hir.TypeMap:
		for k := 0; k < 4; k++ {
			addBodyField(b.ti.ptrSize, b.ti.ptrSize)
		}
		if b.gorootMinor >= 27 {
			for k := 0; k < 6; k++ {
				addBodyField(b.ti.wordSize, wa)
			}
			addBodyField(4, 4)
			if b.ti.wordSize == 8 {
				addBodyField(4, 4)
			}
		} else if b.gorootMinor >= 24 {
			for k := 0; k < 3; k++ {
				addBodyField(b.ti.wordSize, wa)
			}
			addBodyField(4, 4)
			if b.ti.wordSize == 8 {
				addBodyField(4, 4)
			}
		} else {
			addBodyField(1, 1)
			addBodyField(1, 1)
			addBodyField(2, 2)
			addBodyField(4, 4)
		}
	}
	if hasUncommon {
		addBodyField(16, 4) // abi.UncommonType {i32, i16, i16, i32, i32}
	}
	if hirKind == hir.TypeSignature && len(funcInOutTids) > 0 {
		addBodyField(int64(len(funcInOutTids))*b.ti.ptrSize, b.ti.ptrSize)
	}
	var uncommonMethodsBodyOff int64
	if hasUncommon {
		uncommonMethodsBodyOff = addBodyField(int64(len(typeMethods))*16, 4)
	}
	strOff := int32(alignUp64(bodySz, bodyAlign))

	shortName := abiDisplay
	{
		headEnd := strings.IndexByte(shortName, '[')
		if headEnd < 0 {
			headEnd = len(shortName)
		}
		if headEnd > 0 {
			if dot := strings.LastIndexByte(shortName[:headEnd], '.'); dot >= 0 && dot < headEnd {
				shortName = shortName[dot+1:]
			}
		}
	}
	abiNameVec := encodeAbiNameBytes(abiDisplay, "", isExportedIdent(shortName), false)
	var imethodNameOffs []int32
	if hirKind == hir.TypeInterface && int(tid) < b.origTypesLen && len(b.unit.Types[tid].Fields) > 0 {
		for _, mfd := range b.unit.Types[tid].Fields {
			bareM := bareFieldName(b.strOf(mfd.Name))
			imethodNameOffs = append(imethodNameOffs, strOff+int32(len(abiNameVec)))
			abiNameVec = append(abiNameVec, encodeAbiNameBytes(bareM, "", isExportedIdent(bareM), false)...)
		}
	}
	var uncommonPkgOff int32
	var uncommonMethodNameOffs []int32
	var uncommonXCount uint16
	if hasUncommon {
		pp := typePkgPath
		if pp == "" {
			pp = extractTypePkgPath(cleanRawNamed)
		}
		if pp == "" && hirKind == hir.TypePointer && int(tid) < b.origTypesLen {
			etid := b.unit.Types[tid].Elem
			if etid > 0 && int(etid) < b.origTypesLen {
				if enm := b.strOf(b.unit.Types[etid].Name); enm != "" {
					pp = extractTypePkgPath(stripLocalTags(enm))
				}
			}
		}
		uncommonPkgOff = strOff + int32(len(abiNameVec))
		abiNameVec = append(abiNameVec, encodeAbiNameBytes(pp, "", false, false)...)
		uncommonMethodNameOffs = make([]int32, 0, len(typeMethods))
		for _, mname := range typeMethods {
			exp := isExportedIdent(mname)
			if exp {
				uncommonXCount++
			}
			uncommonMethodNameOffs = append(uncommonMethodNameOffs, strOff+int32(len(abiNameVec)))
			abiNameVec = append(abiNameVec, encodeAbiNameBytes(mname, "", exp, false)...)
		}
	}

	// Cache &wrapGV + metaSize BEFORE recursing into element/field/key types to break cycles.
	gvLinkage := backend.GlobalInternal
	gvName := "__llgo2_rtype." + gvTag
	if isCanonical {
		gvLinkage = backend.GlobalLinkOnceODR
		gvName = canonSym
	}
	rtRef := backend.GlobalSymRef{Sym: gvName, Addend: b.metaSize}
	if int(tid) < b.origTypesLen {
		b.rtypeByTid[tid] = rtRef
	}
	if isCanonical {
		b.rtypeByCanonSym[canonSym] = rtRef
	}
	if canonKey != "" {
		b.rtypeByCanon[canonKey] = rtRef
	}

	// Build Equal 1-word *funcval.
	var eqFV backend.GlobalSymRef
	if b.isTypeComparable(tid, 0) {
		switch {
		case hirKind == hir.TypeString:
			b.ensureSwiftEqDecl("__llgo2_type_equal_str_fv")
			eqFV = b.makeFuncvalGV("__llgo2_eq_fv_str", backend.GlobalLinkOnceODR, "__llgo2_type_equal_str_fv", false, 0, nil, false)
		case regMemPrefix >= 0:
			eqFV = b.getOrMakeEqSizedFV(regMemPrefix)
		case hirKind == hir.TypeInterface && int(tid) < b.origTypesLen && len(b.unit.Types[tid].Fields) == 0:
			b.ensureSwiftEqDecl("__llgo2_type_equal_eface_fv")
			eqFV = b.makeFuncvalGV("__llgo2_eq_fv_eface", backend.GlobalLinkOnceODR, "__llgo2_type_equal_eface_fv", false, 0, nil, false)
		case hirKind == hir.TypeStruct && isCanonical && (b.mapKeyTids[tid] || b.opts.OptLevel >= backend.OptO3):
			eqFV = b.emitSpecializedStructEqFV(tid, canonSym)
			if eqFV.Sym == "" {
				b.ensureSwiftEqDecl("__llgo2_type_equal_rt_fv")
				eqFV = b.makeFuncvalGV("__llgo2_eq_fv_rt."+gvTag, backend.GlobalInternal, "__llgo2_type_equal_rt_fv", false, 0, &rtRef, false)
			}
		case hirKind == hir.TypeStruct || hirKind == hir.TypeArray || hirKind == hir.TypeInterface ||
			hirKind == hir.TypeFloat32 || hirKind == hir.TypeFloat64 ||
			hirKind == hir.TypeComplex64 || hirKind == hir.TypeComplex128:
			b.ensureSwiftEqDecl("__llgo2_type_equal_rt_fv")
			eqFV = b.makeFuncvalGV("__llgo2_eq_fv_rt."+gvTag, backend.GlobalInternal, "__llgo2_type_equal_rt_fv", false, 0, &rtRef, false)
		default:
			eqFV = b.getOrMakeEqSizedFV(rtSize)
		}
	}

	var rtBitmap uint64
	if int(tid) < b.origTypesLen {
		rtBitmap = b.phys[tid].bitmap
	}
	var gcDataSym string
	if rtPtrData > 64*b.ti.ptrSize && int(tid) < b.origTypesLen {
		gcDataSym = b.emitOrGetGCData(tid)
	} else {
		gcDataSym = b.getOrMakeGCData64(rtPtrData, hirKind, rtBitmap)
	}
	if rtPtrData > 0 && gcDataSym == "" {
		gcDataSym = b.getOrMakeGCData64(rtPtrData, hirKind, rtBitmap)
	}

	buildChildRType := func(ctid hir.TypeID) backend.GlobalSymRef {
		if ctid > 0 && int(ctid) < b.origTypesLen {
			return b.buildRType(ctid, "", 0, "", 0, true)
		}
		return backend.GlobalSymRef{}
	}

	// Build wrapGV bytes: [llgo2_rtype_meta][body: abi.Type + subtype + uncommon + inout + methods][abiNameVec]
	wrapAlign := maxInt64(maxInt64(b.ti.i64Align, b.ti.ptrSize), bodyAlign)
	buf := newByteBuf(b.ti, int(b.metaSize)+int(strOff)+len(abiNameVec)+16)
	b.writeRTypeMeta(buf, gvName, hash64, rawSym, gvTag)
	if buf.pos() != b.metaSize {
		panic(fmt.Sprintf("lower: meta size mismatch: got %d want %d", buf.pos(), b.metaSize))
	}
	b.writeAbiTypeHeader(buf, uint64(rtSize), uint64(rtPtrData), uint32(hash64),
		tflag, uint8(rtAlign), uint8(rtAlign), abiKind, eqFV, gcDataSym, strOff, 0)

	switch hirKind {
	case hir.TypePointer, hir.TypeSlice:
		var etid hir.TypeID
		if int(tid) < b.origTypesLen {
			etid = b.unit.Types[tid].Elem
		}
		elemRT := buildChildRType(etid)
		buf.ptrRef(elemRT)
		if hirKind == hir.TypePointer && elemRT.Sym != "" {
			b.ptrElemByRType[rtRef] = elemRT
			b.ptrRTypeRegs = append(b.ptrRTypeRegs, symRefPair{elemRT, rtRef})
		}
	case hir.TypeSignature:
		outField := funcOutCount
		if int(tid) < b.origTypesLen && b.unit.Types[tid].Len != 0 {
			outField |= 1 << 15
		}
		buf.u16(funcInCount)
		buf.u16(outField)
		if b.ti.wordSize == 8 {
			buf.u32(0)
		}
	case hir.TypeArray:
		var etid hir.TypeID
		var arrLen int64
		if int(tid) < b.origTypesLen {
			etid = b.unit.Types[tid].Elem
			arrLen = b.unit.Types[tid].Len
		}
		elemRT := buildChildRType(etid)
		var sliceRT backend.GlobalSymRef
		if etid > 0 && int(etid) < b.origTypesLen {
			if stid, ok := b.unnamedSliceByElem[etid]; ok {
				sliceRT = b.buildRType(stid, "", 0, "", 0, true)
			} else {
				sliceKey := "[]" + b.typeCanonicalKey(etid, 0)
				sliceSym := makeCanonRTypeSym(sliceKey)
				if existing, ok2 := b.rtypeByCanonSym[sliceSym]; ok2 {
					sliceRT = existing
				} else {
					sliceRT = b.emitSyntheticSliceRType(sliceSym, sliceKey, etid, elemRT, gvTag)
				}
			}
		}
		buf.ptrRef(elemRT)
		buf.ptrRef(sliceRT)
		buf.word(uint64(arrLen))
	case hir.TypeChan:
		var etid hir.TypeID
		chanDir := int64(3)
		if int(tid) < b.origTypesLen {
			etid = b.unit.Types[tid].Elem
			if b.unit.Types[tid].Len >= 1 && b.unit.Types[tid].Len <= 3 {
				chanDir = b.unit.Types[tid].Len
			}
		}
		buf.ptrRef(buildChildRType(etid))
		buf.word(uint64(chanDir))
	case hir.TypeStruct, hir.TypeVector:
		var fds []hir.FieldDesc
		if int(tid) < b.origTypesLen {
			fds = b.unit.Types[tid].Fields
		}
		pp := ""
		for _, fd := range fds {
			if _, fpkg := splitQualName(b.strOf(fd.Name)); fpkg != "" {
				pp = fpkg
				break
			}
		}
		buf.ptrSym(b.makeAbiNameGV(pp, "", false, false, "pkg."+gvTag), 0, false)
		if len(fds) > 0 {
			sfSym := "__llgo2_sfields." + gvTag
			sfLink := backend.GlobalInternal
			if isCanonical && canonSym != "" {
				sfSym = "__llgo2_sfields." + canonSym
				sfLink = backend.GlobalLinkOnceODR
			}
			if !b.definedGlobals[sfSym] {
				sfAl := maxInt64(b.ti.ptrSize, wa)
				sfBuf := newByteBuf(b.ti, len(fds)*int(alignUp64(2*b.ti.ptrSize+b.ti.wordSize, sfAl)))
				for fi, fd := range fds {
					bareName := bareFieldName(b.strOf(fd.Name))
					fNameSym := b.makeAbiNameGV(
						bareName, b.strOf(fd.Tag), isExportedIdent(bareName), fd.Embedded,
						"sf."+gvTag+"."+strconv.Itoa(fi))
					sfBuf.align(sfAl)
					sfBuf.ptrSym(fNameSym, 0, false)
					sfBuf.ptrRef(buildChildRType(fd.Type))
					sfBuf.word(uint64(fd.Offset))
					sfBuf.align(sfAl)
				}
				b.addGlobal(backend.GlobalDecl{
					Sym:        sfSym,
					Linkage:    sfLink,
					ReadOnly:   true,
					Align:      uint32(sfAl),
					InitBytes:  sfBuf.data,
					InitRelocs: sfBuf.relocs,
				})
			} else {
				// Still ensure child rtypes exist when reusing an existing canonical sfields global.
				for _, fd := range fds {
					buildChildRType(fd.Type)
				}
			}
			buf.align(slAl)
			buf.ptrSym(sfSym, 0, false)
			buf.word(uint64(len(fds)))
			buf.word(uint64(len(fds)))
			buf.align(slAl)
		} else {
			buf.align(slAl)
			buf.ptrNull()
			buf.word(0)
			buf.word(0)
			buf.align(slAl)
		}
	case hir.TypeInterface:
		ipp := ""
		if int(tid) < b.origTypesLen {
			if nm := b.strOf(b.unit.Types[tid].Name); nm != "" {
				ipp = extractTypePkgPath(stripLocalTags(nm))
			} else {
				for _, mfd := range b.unit.Types[tid].Fields {
					if _, mpkg := splitQualName(b.strOf(mfd.Name)); mpkg != "" {
						ipp = mpkg
						break
					}
				}
			}
		}
		buf.ptrSym(b.makeAbiNameGV(ipp, "", false, false, "ipkg."+gvTag), 0, false)
		if len(imethodNameOffs) > 0 {
			// Always materialize interface method signature offsets even when
			// discovered inside another type's method signature (inMethodSigDepth > 0):
			// canonical LinkOnceODR interface rtypes (e.g. `error`) must be ODR-complete
			// in every TU that emits them so reflect.Type.Implements / errors.As never
			// observe a stub 0x7fffffff signature if another TU's copy wins coalescing.
			// Cycles (e.g. `type A interface { F() A }`) terminate immediately via the
			// pre-populated rtypeByTid / rtypeByCanonSym cache.
			bakeImTyp := b.ti.useRelMachO && int(tid) < b.origTypesLen
			imSym := "__llgo2_imethods." + gvTag
			imBuf := newByteBuf(b.ti, len(imethodNameOffs)*8)
			if bakeImTyp {
				b.inMethodSigDepth++
				for ii, noff := range imethodNameOffs {
					imBuf.i32(noff)
					baked := false
					if ii < len(b.unit.Types[tid].Fields) {
						mtid := b.unit.Types[tid].Fields[ii].Type
						if !isEmptyFuncSig(b.unit.Types, mtid) {
							mRT := b.buildRType(mtid, "", 0, "", 0, true)
							imBuf.rel32(mRT.Sym, mRT.Addend, false, rtRef.Sym, rtRef.Addend)
							baked = true
						}
					}
					if !baked {
						imBuf.i32(stubFuncTypeOff)
					}
				}
				b.inMethodSigDepth--
			} else {
				for _, noff := range imethodNameOffs {
					imBuf.i32(noff)
					imBuf.i32(stubFuncTypeOff)
				}
			}
			b.addGlobal(backend.GlobalDecl{
				Sym:        imSym,
				Linkage:    backend.GlobalInternal,
				ReadOnly:   bakeImTyp,
				Align:      4,
				InitBytes:  imBuf.data,
				InitRelocs: imBuf.relocs,
			})
			if !bakeImTyp && int(tid) < b.origTypesLen {
				for ii := 0; ii < len(imethodNameOffs) && ii < len(b.unit.Types[tid].Fields); ii++ {
					slotRef := backend.GlobalSymRef{Sym: imSym, Addend: int64(ii)*8 + 4}
					b.registerMethodTypeOffSlot(slotRef, b.unit.Types[tid].Fields[ii].Type)
				}
			}
			buf.align(slAl)
			buf.ptrSym(imSym, 0, false)
			buf.word(uint64(len(imethodNameOffs)))
			buf.word(uint64(len(imethodNameOffs)))
			buf.align(slAl)
		} else {
			buf.align(slAl)
			buf.ptrNull()
			buf.word(0)
			buf.word(0)
			buf.align(slAl)
		}
	case hir.TypeMap:
		var ktid, etid hir.TypeID
		if int(tid) < b.origTypesLen {
			ktid = b.unit.Types[tid].Key
			etid = b.unit.Types[tid].Elem
		}
		keyRT := buildChildRType(ktid)
		elemRT := buildChildRType(etid)

		typeLayout := func(ctid hir.TypeID) (sz, al, pd int64) {
			if ctid > 0 && int(ctid) < len(b.phys) {
				sz = b.phys[ctid].size
				al = b.phys[ctid].align
				pd = b.phys[ctid].ptrData
			}
			if al <= 0 {
				al = 1
			}
			return
		}
		kSz, kAl, kPtr := typeLayout(ktid)
		eSz, eAl, ePtr := typeLayout(etid)
		ptrSz := b.ti.ptrSize
		indirectKey := kSz > 128
		indirectElem := eSz > 128
		ksSz, ksAl, ksPtr := kSz, kAl, kPtr
		if indirectKey {
			ksSz, ksAl, ksPtr = ptrSz, ptrSz, ptrSz
		}
		esSz, esAl, esPtr := eSz, eAl, ePtr
		if indirectElem {
			esSz, esAl, esPtr = ptrSz, ptrSz, ptrSz
		}
		elemOff := alignUp64(ksSz, esAl)
		slotAlign := maxInt64(ksAl, esAl)
		slotSize := alignUp64(elemOff+esSz, slotAlign)
		slotsOff := alignUp64(8, slotAlign)
		grpAlign := maxInt64(8, slotAlign)
		grpSize := alignUp64(slotsOff+8*slotSize, grpAlign)
		var grpPtrBytes int64
		if esPtr > 0 {
			grpPtrBytes = slotsOff + 7*slotSize + elemOff + esPtr
		} else if ksPtr > 0 {
			grpPtrBytes = slotsOff + 7*slotSize + ksPtr
		}

		grpSym := "__llgo2_mapgrp." + gvTag
		grpLink := backend.GlobalInternal
		if isCanonical {
			grpSym = canonSym + ".grp"
			grpLink = backend.GlobalLinkOnceODR
		}
		if !b.definedGlobals[grpSym] {
			_, rtAl := b.ti.rtypeBaseLayout()
			gAl := grpAlign
			if gAl > 255 {
				gAl = 255
			}
			gBuf := newByteBuf(b.ti, 48)
			b.writeAbiTypeHeader(gBuf, uint64(grpSize), uint64(grpPtrBytes),
				uint32(hash64^0x67727031), 0, uint8(gAl), uint8(gAl), 25,
				backend.GlobalSymRef{}, "", 0, 0)
			gBuf.align(rtAl)
			b.addGlobal(backend.GlobalDecl{
				Sym:        grpSym,
				Linkage:    grpLink,
				ReadOnly:   true,
				Align:      uint32(rtAl),
				InitBytes:  gBuf.data,
				InitRelocs: gBuf.relocs,
			})
		}

		needKeyUpdate := b.mapKeyHasProperty(ktid, true, 0)
		hashMightPanic := b.mapKeyHasProperty(ktid, false, 0)
		var mapFlags uint32
		if needKeyUpdate {
			mapFlags |= 1
		}
		if hashMightPanic {
			mapFlags |= 2
		}
		if indirectKey {
			mapFlags |= 4
		}
		if indirectElem {
			mapFlags |= 8
		}

		buf.ptrRef(keyRT)
		buf.ptrRef(elemRT)
		buf.ptrSym(grpSym, 0, false)

		var kKindMap hir.TypeKind
		if ktid > 0 && int(ktid) < b.origTypesLen {
			kKindMap = b.unit.Types[ktid].Kind
		}
		usesFastScalarHash := kKindMap == hir.TypeString || kKindMap == hir.TypeInt32 || kKindMap == hir.TypeUint32 ||
			kKindMap == hir.TypeInt64 || kKindMap == hir.TypeUint64 || kKindMap == hir.TypeInt ||
			kKindMap == hir.TypeUint || kKindMap == hir.TypeUintptr || kKindMap == hir.TypePointer ||
			kKindMap == hir.TypeUnsafePtr || kKindMap == hir.TypeChan
		keyMemPrefix := int64(-1)
		if !usesFastScalarHash && ktid > 0 && int(ktid) < b.origTypesLen {
			keyMemPrefix = b.regularMemoryPrefixBytes(ktid, 0)
		}
		var hashFV backend.GlobalSymRef
		if keyMemPrefix >= 0 {
			hashFV = b.getOrMakeHashMemFV(keyMemPrefix)
		} else if kKindMap == hir.TypeInterface && len(b.unit.Types[ktid].Fields) == 0 {
			b.ensureSwiftHashDecl("__llgo2_map_hasher_eface_fv")
			hashFV = b.makeFuncvalGV("__llgo2_hash_fv_eface", backend.GlobalLinkOnceODR, "__llgo2_map_hasher_eface_fv", false, 0, nil, false)
		} else if kKindMap == hir.TypeStruct && ktid > 0 && int(ktid) < b.origTypesLen {
			keyCanon := b.typeCanonicalKey(ktid, 0)
			if keyCanon != "" && !strings.Contains(keyCanon, "#$") {
				hashFV = b.emitSpecializedStructHashFV(ktid, makeCanonRTypeSym(keyCanon))
			}
		}
		if hashFV.Sym == "" {
			b.ensureSwiftHashDecl("__llgo2_map_hasher_fv")
			hashFV = b.makeFuncvalGV("__llgo2_hash_fv."+gvTag, backend.GlobalInternal, "__llgo2_map_hasher_fv", false, 0, &keyRT, false)
		}
		buf.ptrRef(hashFV)
		if b.gorootMinor >= 27 {
			buf.word(uint64(grpSize))
			buf.word(uint64(slotsOff))
			buf.word(uint64(slotSize))
			buf.word(uint64(slotsOff + elemOff))
			buf.word(uint64(slotSize))
			buf.word(uint64(elemOff))
			buf.u32(mapFlags)
			if b.ti.wordSize == 8 {
				buf.u32(0)
			}
		} else if b.gorootMinor >= 24 {
			buf.word(uint64(grpSize))
			buf.word(uint64(slotSize))
			buf.word(uint64(elemOff))
			buf.u32(mapFlags)
			if b.ti.wordSize == 8 {
				buf.u32(0)
			}
		} else {
			var legacyFlags uint32
			if indirectKey {
				legacyFlags |= 1
			}
			if indirectElem {
				legacyFlags |= 2
			}
			if !needKeyUpdate {
				legacyFlags |= 4
			} else {
				legacyFlags |= 8
			}
			if hashMightPanic {
				legacyFlags |= 16
			}
			ks8 := ksSz
			if ks8 > 255 {
				ks8 = 255
			}
			es8 := esSz
			if es8 > 255 {
				es8 = 255
			}
			gs16 := grpSize
			if gs16 > 65535 {
				gs16 = 65535
			}
			buf.u8(uint8(ks8))
			buf.u8(uint8(es8))
			buf.u16(uint16(gs16))
			buf.u32(legacyFlags)
		}
	}

	if hasUncommon {
		moff := int32(16 + int64(len(funcInOutTids))*b.ti.ptrSize)
		buf.i32(uncommonPkgOff)
		buf.u16(uint16(len(typeMethods)))
		buf.u16(uncommonXCount)
		buf.i32(moff)
		buf.u32(0)
	}
	if hirKind == hir.TypeSignature && len(funcInOutTids) > 0 {
		for _, ptid := range funcInOutTids {
			buf.ptrRef(buildChildRType(ptid))
		}
	}
	if hasUncommon {
		actualMethodsWrapOff := b.metaSize + uncommonMethodsBodyOff
		buf.align(4)
		if buf.pos() != actualMethodsWrapOff {
			panic(fmt.Sprintf("lower: uncommon methods offset mismatch: got %d want %d", buf.pos(), actualMethodsWrapOff))
		}
		for mi, mnoff := range uncommonMethodNameOffs {
			buf.i32(mnoff)
			bakedMtyp := false
			if b.inMethodSigDepth == 0 && mi < len(typeMethodTids) && !isEmptyFuncSig(b.unit.Types, typeMethodTids[mi]) {
				if b.ti.useRelMachO {
					b.inMethodSigDepth++
					mtypeRT := b.buildRType(typeMethodTids[mi], "", 0, "", 0, true)
					b.inMethodSigDepth--
					buf.rel32(mtypeRT.Sym, mtypeRT.Addend, false, rtRef.Sym, rtRef.Addend)
					bakedMtyp = true
				} else {
					slotRef := backend.GlobalSymRef{
						Sym:    gvName,
						Addend: actualMethodsWrapOff + int64(mi)*16 + 4,
					}
					b.registerMethodTypeOffSlot(slotRef, typeMethodTids[mi])
				}
			}
			if !bakedMtyp {
				buf.i32(stubFuncTypeOff)
			}
			var ifnSym, tfnSym string
			if b.ti.useRelMachO && len(bakedMethods) > 0 && mi < len(typeMethods) {
				want := typeMethods[mi]
				nb := len(bakedMethods)
				for step := 0; step < nb; step++ {
					be := bakedMethods[(mi+step)%nb]
					base := be.name
					if lp := strings.IndexByte(base, '('); lp >= 0 {
						base = base[:lp]
					}
					match := base == want
					if !match {
						if dot := strings.LastIndexByte(base, '.'); dot >= 0 && base[dot+1:] == want {
							match = true
						}
					}
					if match {
						ifnSym = be.mfnSym
						tfnSym = be.tfnSym
						if tfnSym == "" {
							tfnSym = be.mfnSym
						}
						break
					}
				}
			}
			if ifnSym != "" {
				buf.rel32(ifnSym, 0, true, rtRef.Sym, rtRef.Addend)
			} else {
				buf.i32(0)
			}
			if tfnSym != "" {
				buf.rel32(tfnSym, 0, true, rtRef.Sym, rtRef.Addend)
			} else {
				buf.i32(0)
			}
		}
		if b.inMethodSigDepth > 0 && len(typeMethodTids) > 0 && tid > 0 && int(tid) < b.origTypesLen {
			b.deferredMtypByRef[rtRef] = deferredMtypInfo{
				wrapSym:        gvName,
				methodsWrapOff: actualMethodsWrapOff,
				methodTids:     append([]hir.TypeID(nil), typeMethodTids...),
			}
		}
	}

	// Pad body to strOff, then append abiNameVec, then pad wrap to wrapAlign.
	buf.align(bodyAlign)
	if buf.pos() != b.metaSize+int64(strOff) {
		panic(fmt.Sprintf("lower: body strOff mismatch for %s: got %d want %d", gvName, buf.pos()-b.metaSize, strOff))
	}
	buf.rawBytes(abiNameVec)
	buf.align(wrapAlign)

	b.addGlobal(backend.GlobalDecl{
		Sym:        gvName,
		Linkage:    gvLinkage,
		ReadOnly:   false, // Patched at startup by __llgo2_pkg_ctor (PtrToThis, methods, typeoff)
		Align:      uint32(wrapAlign),
		InitBytes:  buf.data,
		InitRelocs: buf.relocs,
	})

	if b.inMethodSigDepth == 0 && hirKind != hir.TypePointer && tid > 0 && int(tid) < b.origTypesLen {
		if ptid, ok := b.ptrWithMethodsByElem[tid]; ok {
			b.buildRType(ptid, "", 0, "", 0, true)
		}
	}
	if hirKind == hir.TypeMap || hirKind == hir.TypeSlice || hirKind == hir.TypeChan ||
		hirKind == hir.TypeArray || hirKind == hir.TypeSignature ||
		(hirKind == hir.TypeStruct && !isNamed) {
		b.typelinkRegs = append(b.typelinkRegs, rtRef)
	}
	return rtRef
}

func (b *rttiBuilder) emitSyntheticSliceRType(sliceSym, sliceKey string, etid hir.TypeID, elemRT backend.GlobalSymRef, gvTag string) backend.GlobalSymRef {
	sliceRT := backend.GlobalSymRef{Sym: sliceSym, Addend: b.metaSize}
	b.rtypeByCanonSym[sliceSym] = sliceRT

	sliceDisp := "[]" + shortPkgDisplayName(stripLocalTags(b.typeDisplayName(etid, 0, 256, "")))
	sNameVec := encodeAbiNameBytes(sliceDisp, "", false, false)
	baseSz, baseAl := b.ti.rtypeBaseLayout()
	sBodyAl := maxInt64(baseAl, b.ti.ptrSize)
	sBodySz := alignUp64(alignUp64(baseSz, b.ti.ptrSize)+b.ti.ptrSize, sBodyAl)
	sStrOff := int32(sBodySz)

	sh64 := fnv1a64(sliceKey)
	slSz, slAl := b.ti.sliceLayout()
	wrapAlign := maxInt64(maxInt64(b.ti.i64Align, b.ti.ptrSize), sBodyAl)

	buf := newByteBuf(b.ti, int(b.metaSize)+int(sStrOff)+len(sNameVec)+16)
	b.writeRTypeMeta(buf, sliceSym, sh64, stripLocalTags(sliceKey), "sl."+gvTag)
	b.writeAbiTypeHeader(buf, uint64(slSz), uint64(b.ti.ptrSize), uint32(sh64),
		0, uint8(slAl), uint8(slAl), toGoABIKind(hir.TypeSlice),
		backend.GlobalSymRef{}, b.getOrMakeGCData64(b.ti.ptrSize, hir.TypeSlice, 1),
		sStrOff, 0)
	buf.ptrRef(elemRT)
	buf.align(sBodyAl)
	buf.rawBytes(sNameVec)
	buf.align(wrapAlign)

	b.addGlobal(backend.GlobalDecl{
		Sym:        sliceSym,
		Linkage:    backend.GlobalLinkOnceODR,
		ReadOnly:   false,
		Align:      uint32(wrapAlign),
		InitBytes:  buf.data,
		InitRelocs: buf.relocs,
	})
	return sliceRT
}

func (b *rttiBuilder) lowerVTables() {
	n := len(b.unit.VTables)
	b.vtableRefs = make([]backend.GlobalSymRef, n)
	b.vtableMethodRegs = make([]rtypeMethodsReg, n)

	type decodedVT struct {
		vtSym       string
		concreteSym string
		concreteTid hir.TypeID
		typeHash    uint64
		msyms       []string
		methodsSym  string
		numMethods  int64
	}
	decoded := make([]decodedVT, n)
	useRelRM := b.ti.isMachO

	for vi := 0; vi < n; vi++ {
		vt := &b.unit.VTables[vi]
		dvt := &decoded[vi]
		dvt.vtSym = vt.Sym
		dvt.concreteSym = vt.ConcreteSym
		dvt.concreteTid = vt.ConcreteType
		dvt.typeHash = vt.TypeHash
		dvt.msyms = vt.Methods

		dvtCanon := ""
		if int(dvt.concreteTid) < b.origTypesLen {
			dvtCanon = b.typeCanonicalKey(dvt.concreteTid, 0)
		}
		if dvt.typeHash != 0 && dvt.concreteSym != "" {
			b.vtableHashByTid[dvt.concreteTid] = symHashPair{dvt.concreteSym, dvt.typeHash}
			if dvtCanon != "" {
				b.vtableHashByCanon[dvtCanon] = symHashPair{dvt.concreteSym, dvt.typeHash}
			}
		}

		nam := len(vt.AllMethodNames)
		dvt.numMethods = int64(nam)
		if nam > 0 {
			mSym := "__llgo2_rmethods." + strconv.Itoa(vi)
			baked := make([]bakedMethodEntry, 0, nam)
			var mBuf *byteBuf
			var mAlign uint32
			if useRelRM {
				mBuf = newByteBuf(b.ti, nam*16)
				mAlign = 4
			} else {
				rmAl := maxInt64(b.ti.i64Align, b.ti.ptrSize)
				mBuf = newByteBuf(b.ti, nam*32)
				mAlign = uint32(rmAl)
			}
			for mi := 0; mi < nam; mi++ {
				mname := vt.AllMethodNames[mi]
				msym := vt.AllMethodSyms[mi]
				dsym := ""
				if mi < len(vt.AllMethodDirectSyms) {
					dsym = vt.AllMethodDirectSyms[mi]
				}
				if dsym == "" {
					dsym = msym
				}
				b.ensureStubDecl(msym)
				b.ensureStubDecl(dsym)
				mnSym := b.makeCStrPrivateGV(
					fmt.Sprintf(".rmname.%d.%d", vi, mi), mname, false)
				baked = append(baked, bakedMethodEntry{name: mname, mfnSym: msym, tfnSym: dsym})
				if useRelRM {
					mBuf.rel32(mnSym, 0, false, mSym, 0)
					mBuf.u32(uint32(len(mname)))
					mBuf.rel32(msym, 0, true, mSym, 0)
					mBuf.rel32(dsym, 0, true, mSym, 0)
				} else {
					rmAl := maxInt64(b.ti.i64Align, b.ti.ptrSize)
					mBuf.align(rmAl)
					mBuf.ptrSym(mnSym, 0, false)
					mBuf.i64(int64(len(mname)))
					mBuf.ptrSym(msym, 0, true)
					mBuf.ptrSym(dsym, 0, true)
					mBuf.align(rmAl)
				}
			}
			b.addGlobal(backend.GlobalDecl{
				Sym:        mSym,
				Linkage:    backend.GlobalInternal,
				ReadOnly:   true,
				Align:      mAlign,
				InitBytes:  mBuf.data,
				InitRelocs: mBuf.relocs,
			})
			dvt.methodsSym = mSym
			updateBundle := func(cur *vtableMethodBundle, entries []bakedMethodEntry) *vtableMethodBundle {
				if cur == nil || dvt.numMethods > cur.numMethods {
					return &vtableMethodBundle{
						methodsSym: dvt.methodsSym,
						numMethods: dvt.numMethods,
						entries:    entries,
					}
				}
				return cur
			}
			b.vtableMethodsByTid[dvt.concreteTid] = updateBundle(b.vtableMethodsByTid[dvt.concreteTid], baked)
			if dvtCanon != "" {
				b.vtableMethodsByCanon[dvtCanon] = updateBundle(b.vtableMethodsByCanon[dvtCanon], baked)
			}
		}
	}

	for vi := 0; vi < n; vi++ {
		dvt := &decoded[vi]
		if dvt.concreteTid == 0 && dvt.concreteSym == "" {
			continue
		}
		rtRef := b.buildRType(dvt.concreteTid, dvt.concreteSym, dvt.typeHash, dvt.methodsSym, dvt.numMethods, true)
		if dvt.numMethods > 0 && dvt.methodsSym != "" {
			mr := rtypeMethodsReg{
				rtypeRef:   rtRef,
				methodsSym: dvt.methodsSym,
				numMethods: dvt.numMethods,
			}
			b.vtableMethodRegs[vi] = mr
			if len(dvt.msyms) == 0 {
				b.methodRTypeRegs = append(b.methodRTypeRegs, mr)
			}
		}
		if len(dvt.msyms) == 0 {
			b.vtableRefs[vi] = rtRef
		} else {
			vtSym := dvt.vtSym
			if vtSym == "" {
				vtSym = "__llgo2_vt." + strconv.Itoa(vi)
			}
			vBuf := newByteBuf(b.ti, (3+len(dvt.msyms))*int(b.ti.ptrSize))
			vBuf.ptrNull()
			vBuf.ptrRef(rtRef)
			vBuf.ptrIntRaw(uint64(uint32(dvt.typeHash)))
			for _, msym := range dvt.msyms {
				b.ensureStubDecl(msym)
				vBuf.ptrSym(msym, 0, true)
			}
			b.addGlobal(backend.GlobalDecl{
				Sym:        vtSym,
				Linkage:    backend.GlobalInternal,
				ReadOnly:   true,
				Align:      uint32(b.ti.ptrSize),
				InitBytes:  vBuf.data,
				InitRelocs: vBuf.relocs,
			})
			b.vtableRefs[vi] = backend.GlobalSymRef{Sym: vtSym}
		}
	}
}

func (b *rttiBuilder) scanFuncRefs() {
	var ensureCmpRTypes func(tid hir.TypeID, depth int)
	ensureCmpRTypes = func(tid hir.TypeID, depth int) {
		if b.ti.isWasm || tid == 0 || int(tid) >= b.origTypesLen || depth > 8 {
			return
		}
		td := &b.unit.Types[tid]
		if !b.isByteComparable(tid, 0) {
			b.buildRType(tid, "", 0, "", 0, true)
		}
		if td.Kind == hir.TypeStruct {
			for _, fd := range td.Fields {
				if isBlankFieldName(b.strOf(fd.Name)) {
					continue
				}
				ensureCmpRTypes(fd.Type, depth+1)
			}
		} else if td.Kind == hir.TypeArray && td.Len <= 16 {
			ensureCmpRTypes(td.Elem, depth+1)
		}
	}

	for fi := 0; fi < b.origFuncsLen; fi++ {
		fn := b.unit.Funcs[fi]
		if fn == nil {
			continue
		}
		for vi := range fn.Values {
			v := &fn.Values[vi]
			args := fn.ValueArgs(mir.ValueID(vi))
			switch v.Op {
			case mir.OpMakeInterface:
				idx := int(v.AuxInt)
				if idx >= 0 && idx < len(b.vtableMethodRegs) && b.vtableMethodRegs[idx].numMethods > 0 {
					mr := b.vtableMethodRegs[idx]
					b.methodRTypeRegs = append(b.methodRTypeRegs, mr)
					if elemRef, ok := b.ptrElemByRType[mr.rtypeRef]; ok {
						b.ptrRTypeRegs = append(b.ptrRTypeRegs, symRefPair{elemRef, mr.rtypeRef})
					}
				}
				if !b.ti.isWasm && !b.ti.isEmbedded && v.AuxInt >= 0 && len(args) > 0 && int(args[0]) < len(fn.Values) {
					vtid := fn.Values[args[0]].Type
					if vtid > 0 && int(vtid) < b.origTypesLen {
						pd := b.phys[vtid].ptrData
						if pd > 64*b.ti.ptrSize {
							td := &b.unit.Types[vtid]
							if td.Kind == hir.TypeArray && td.Len > 0 && td.Elem > 0 && int(td.Elem) < b.origTypesLen &&
								b.phys[td.Elem].ptrData > 0 && b.phys[td.Elem].ptrData <= 262144 {
								b.emitOrGetGCElemDesc(td.Elem)
							}
							b.emitOrGetGCData(vtid)
						}
					}
				}
			case mir.OpTypeAssert:
				if !b.ti.isWasm && v.AuxInt != -1 {
					commaOk := v.AuxSym == "ok" || strings.HasPrefix(v.AuxSym, "ok|")
					dstTid := v.Type
					if commaOk && int(dstTid) < b.origTypesLen &&
						b.unit.Types[dstTid].Kind == hir.TypeTuple && len(b.unit.Types[dstTid].Fields) > 0 {
						dstTid = b.unit.Types[dstTid].Fields[0].Type
					}
					if dstTid > 0 && int(dstTid) < b.origTypesLen {
						b.buildRType(dstTid, "", 0, "", 0, true)
					}
				}
			case mir.OpMapMake:
				if v.Type > 0 && int(v.Type) < b.origTypesLen {
					b.buildRType(v.Type, "", 0, "", 0, true)
				}
			case mir.OpMapSet, mir.OpMapGet, mir.OpMapDelete, mir.OpMapIterInit:
				if len(args) > 0 && int(args[0]) < len(fn.Values) {
					mtid := fn.Values[args[0]].Type
					if mtid > 0 && int(mtid) < b.origTypesLen {
						b.buildRType(mtid, "", 0, "", 0, true)
					}
				}
			case mir.OpClear:
				if v.AuxSym == "map" && len(args) > 0 && int(args[0]) < len(fn.Values) {
					mtid := fn.Values[args[0]].Type
					if mtid > 0 && int(mtid) < b.origTypesLen {
						b.buildRType(mtid, "", 0, "", 0, true)
					}
				}
			case mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceAppendSlice:
				if !b.ti.isWasm && !b.ti.isEmbedded && v.Type > 0 && int(v.Type) < b.origTypesLen {
					elemTid := b.unit.Types[v.Type].Elem
					if elemTid > 0 && int(elemTid) < b.origTypesLen && b.sliceElemNeedsTypedGC(elemTid) {
						b.emitOrGetGCElemDesc(elemTid)
					}
				}
			case mir.OpHeapAlloc:
				if !b.ti.isWasm && !b.ti.isEmbedded && v.Type > 0 && int(v.Type) < b.origTypesLen {
					pd := b.phys[v.Type].ptrData
					if pd > 64*b.ti.ptrSize {
						td := &b.unit.Types[v.Type]
						if td.Kind == hir.TypeArray && td.Len > 0 && td.Elem > 0 && int(td.Elem) < b.origTypesLen &&
							b.phys[td.Elem].ptrData > 0 && b.phys[td.Elem].ptrData <= 262144 {
							b.emitOrGetGCElemDesc(td.Elem)
						}
						b.emitOrGetGCData(v.Type)
					}
				}
			case mir.OpCmpEq, mir.OpCmpNeq:
				if !b.ti.isWasm && len(args) >= 2 {
					var cmpTid hir.TypeID
					if int(args[0]) < len(fn.Values) {
						cmpTid = fn.Values[args[0]].Type
					}
					if cmpTid == 0 && int(args[1]) < len(fn.Values) {
						cmpTid = fn.Values[args[1]].Type
					}
					if cmpTid > 0 && int(cmpTid) < b.origTypesLen {
						k := b.unit.Types[cmpTid].Kind
						if k == hir.TypeStruct || k == hir.TypeArray {
							ensureCmpRTypes(cmpTid, 0)
						}
					}
				}
			case mir.OpSIMD:
				if (v.AuxInt & 0xFFFF) == int64(mir.SIMDToArch) {
					if len(args) > 0 && int(args[0]) < len(fn.Values) {
						stid := fn.Values[args[0]].Type
						b.ensureSIMDToArchRTypes(stid)
					}
				}
			}
		}
	}
}

func (b *rttiBuilder) ensureSIMDToArchRTypes(stid hir.TypeID) {
	if stid == 0 || int(stid) >= b.origTypesLen {
		return
	}
	b.buildRType(stid, "", 0, "", 0, true)
	sn := b.strOf(b.unit.Types[stid].Name)
	var archKey string
	switch sn {
	case "simd.Int8s":
		archKey = "simd/archsimd.Int8x16"
	case "simd.Int16s":
		archKey = "simd/archsimd.Int16x8"
	case "simd.Int32s":
		archKey = "simd/archsimd.Int32x4"
	case "simd.Int64s":
		archKey = "simd/archsimd.Int64x2"
	case "simd.Uint8s":
		archKey = "simd/archsimd.Uint8x16"
	case "simd.Uint16s":
		archKey = "simd/archsimd.Uint16x8"
	case "simd.Uint32s":
		archKey = "simd/archsimd.Uint32x4"
	case "simd.Uint64s":
		archKey = "simd/archsimd.Uint64x2"
	case "simd.Float32s":
		archKey = "simd/archsimd.Float32x4"
	case "simd.Float64s":
		archKey = "simd/archsimd.Float64x2"
	case "simd.Mask8s":
		archKey = "simd/archsimd.Mask8x16"
	case "simd.Mask16s":
		archKey = "simd/archsimd.Mask16x8"
	case "simd.Mask32s":
		archKey = "simd/archsimd.Mask32x4"
	case "simd.Mask64s":
		archKey = "simd/archsimd.Mask64x2"
	default:
		return
	}
	gvName := "__llgo2_rt." + archKey
	if _, ok := b.rtypeByCanonSym[gvName]; ok {
		return
	}
	if _, ok := b.rtypeByCanon[archKey]; ok {
		return
	}
	for ti := 1; ti < b.origTypesLen; ti++ {
		if b.strOf(b.unit.Types[ti].Name) == archKey {
			b.buildRType(hir.TypeID(ti), "", 0, "", 0, true)
			return
		}
	}
	// Synthesize canonical LinkOnceODR StructType wrapper so cross-package
	// `v.ToArch().(archsimd.T)` matches by exact pointer identity.
	shortDisp := "archsimd." + strings.TrimPrefix(archKey, "simd/archsimd.")
	nameBytes := encodeAbiNameBytes(shortDisp, "", true, false)
	pkgGV := ".abiname.toarch." + shortDisp
	if !b.definedGlobals[pkgGV] {
		b.addGlobal(backend.GlobalDecl{
			Sym:       pkgGV,
			Linkage:   backend.GlobalPrivate,
			ReadOnly:  true,
			Align:     1,
			InitBytes: encodeAbiNameBytes("simd/archsimd", "", false, false),
		})
	}
	sz := b.phys[stid].size
	if sz <= 0 {
		sz = 16
	}
	al := sz
	if al > 16 {
		al = 16
	}
	baseSz, baseAl := b.ti.rtypeBaseLayout()
	slSz, slAl := b.ti.sliceLayout()
	bodyAl := maxInt64(maxInt64(baseAl, b.ti.ptrSize), slAl)
	bodySz := alignUp64(baseSz, b.ti.ptrSize) + b.ti.ptrSize
	bodySz = alignUp64(bodySz, slAl) + slSz
	strOff := int32(alignUp64(bodySz, bodyAl))
	wrapAl := maxInt64(maxInt64(b.ti.i64Align, b.ti.ptrSize), bodyAl)

	h := fnv1a64(archKey)
	symGV := b.makeCStrPrivateGV(".sym.toarch."+shortDisp, archKey, false)
	buf := newByteBuf(b.ti, int(b.metaSize)+int(strOff)+len(nameBytes)+16)
	// Match cshim_simd.cpp:1302 (note: use absolute/rel meta consistent with runtime).
	buf.u64(rtypeMagic)
	buf.u64(h)
	if b.ti.useRelMachO {
		buf.rel32(symGV, 0, false, gvName, 0)
		buf.i32(0)
		buf.i64(-int64(len(archKey)))
	} else {
		buf.ptrSym(symGV, 0, false)
		buf.i64(int64(len(archKey)))
	}
	buf.ptrNull()
	buf.i64(0)
	buf.align(maxInt64(b.ti.i64Align, b.ti.ptrSize))
	b.writeAbiTypeHeader(buf, uint64(sz), 0, uint32(h), 4, uint8(al), uint8(al), 25,
		backend.GlobalSymRef{}, "", strOff, 0)
	buf.ptrSym(pkgGV, 0, false)
	buf.align(slAl)
	buf.ptrNull()
	buf.word(0)
	buf.word(0)
	buf.align(bodyAl)
	buf.rawBytes(nameBytes)
	buf.align(wrapAl)
	b.addGlobal(backend.GlobalDecl{
		Sym:        gvName,
		Linkage:    backend.GlobalLinkOnceODR,
		ReadOnly:   false,
		Align:      uint32(wrapAl),
		InitBytes:  buf.data,
		InitRelocs: buf.relocs,
	})
	ref := backend.GlobalSymRef{Sym: gvName, Addend: b.metaSize}
	b.rtypeByCanonSym[gvName] = ref
	b.rtypeByCanon[archKey] = ref
}
