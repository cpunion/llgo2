package lower

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// OpsOptions configures pure-Go high-level MIR -> Core-IR lowering.
type OpsOptions struct {
	OptLevel          backend.OptLevel
	EmitBitcode       bool
	HasWPD            bool
	FloatToUint32Sat  bool
	LowerPreemptCheck bool
	GOROOTMinor       int // Target Go minor version (e.g. 22..27; 0 defaults to 27)
}

// opsLowerer holds per-unit type/global/decl interning state for LowerOps.
type opsLowerer struct {
	unit        *backend.Unit
	opts        OpsOptions
	ti          targetInfo
	phys        []physTypeInfo
	gorootMinor int

	// Cached primitive & helper HIR TypeIDs interned into unit.Types.
	tidVoid       hir.TypeID
	tidBool       hir.TypeID
	tidI8         hir.TypeID
	tidU8         hir.TypeID
	tidI16        hir.TypeID
	tidU16        hir.TypeID
	tidI32        hir.TypeID
	tidU32        hir.TypeID
	tidI64        hir.TypeID
	tidU64        hir.TypeID
	tidInt        hir.TypeID
	tidUint       hir.TypeID
	tidUintptr    hir.TypeID
	tidF32        hir.TypeID
	tidF64        hir.TypeID
	tidString     hir.TypeID
	tidUnsafePtr  hir.TypeID
	tidIface      hir.TypeID
	tidSliceU8    hir.TypeID
	tidTuplePtrB  hir.TypeID // (unsafe.Pointer, bool) for mapaccess2
	tidTuplePtrP  hir.TypeID // (unsafe.Pointer, unsafe.Pointer) for llgo2MapIterNext
	tidSelectCase hir.TypeID // struct{ ptr, ptr, ptr, i64 } for __llgo2_selectgo
	tidStackMapH  hir.TypeID // struct{ i64, i64, ptr, i64, i64, i64 } for runtime.makemap_stack

	// Intern caches for derived types created during lowering.
	arrayTidCache  map[arrTypeKey]hir.TypeID
	structTidCache map[string]hir.TypeID
	tupleTidCache  map[string]hir.TypeID

	// Lookup tables over unit symbols (indices into unit.Decls / unit.Globals
	// so appends never invalidate pointers).
	declIdxBySym      map[string]int
	declIdxByGoName   map[string]int
	globalIdxBySym    map[string]int
	cstrSymByVal      map[string]string
	boxConstSymByKey  map[string]string
	privSeq           int
	picSeq            int
	constArrSeq       int
	fvDeclared        map[string]bool
	externGlobAdded   map[string]bool
	origTypesLen      int
	canDirectIfaceMap map[hir.TypeID]bool
}

type arrTypeKey struct {
	elem hir.TypeID
	n    int64
}

func newOpsLowerer(unit *backend.Unit, opts OpsOptions) *opsLowerer {
	ti := computeTargetInfo(unit.Target)
	phys := computePhysTypeLayouts(unit.Types, unit.TypeGC, ti)
	return newOpsLowererWithPhys(unit, opts, ti, phys)
}

func newOpsLowererWithPhys(unit *backend.Unit, opts OpsOptions, ti targetInfo, phys []physTypeInfo) *opsLowerer {
	gminor := opts.GOROOTMinor
	if gminor <= 0 {
		gminor = 27
	}
	l := &opsLowerer{
		unit:              unit,
		opts:              opts,
		ti:                ti,
		phys:              phys,
		gorootMinor:       gminor,
		arrayTidCache:     make(map[arrTypeKey]hir.TypeID),
		structTidCache:    make(map[string]hir.TypeID),
		tupleTidCache:     make(map[string]hir.TypeID),
		declIdxBySym:      make(map[string]int, len(unit.Decls)),
		declIdxByGoName:   make(map[string]int, len(unit.Decls)),
		globalIdxBySym:    make(map[string]int, len(unit.Globals)),
		cstrSymByVal:      make(map[string]string),
		boxConstSymByKey:  make(map[string]string),
		fvDeclared:        make(map[string]bool),
		externGlobAdded:   make(map[string]bool),
		origTypesLen:      len(unit.Types),
		canDirectIfaceMap: make(map[hir.TypeID]bool),
	}
	if len(l.phys) < len(unit.Types) {
		l.phys = computePhysTypeLayouts(unit.Types, unit.TypeGC, ti)
	}
	for i := range unit.Decls {
		d := &unit.Decls[i]
		if _, ok := l.declIdxBySym[d.Sym]; !ok {
			l.declIdxBySym[d.Sym] = i
		}
		if d.GoName != "" {
			l.declIdxByGoName[d.GoName] = i
		}
	}
	for i := range unit.Globals {
		g := &unit.Globals[i]
		l.globalIdxBySym[g.Sym] = i
		l.externGlobAdded[g.Sym] = true
	}
	l.initBuiltinTypes()
	return l
}

func (l *opsLowerer) hasDecl(sym string) bool {
	_, ok := l.declIdxBySym[sym]
	return ok
}

func (l *opsLowerer) findDecl(fnName string) *backend.FuncDecl {
	if idx, ok := l.declIdxBySym[fnName]; ok && idx < len(l.unit.Decls) {
		return &l.unit.Decls[idx]
	}
	if idx, ok := l.declIdxByGoName[fnName]; ok && idx < len(l.unit.Decls) {
		return &l.unit.Decls[idx]
	}
	return nil
}

func (l *opsLowerer) findGlobal(sym string) *backend.GlobalDecl {
	if idx, ok := l.globalIdxBySym[sym]; ok && idx < len(l.unit.Globals) {
		return &l.unit.Globals[idx]
	}
	return nil
}

func (l *opsLowerer) initBuiltinTypes() {
	// Single-pass scan over unit.Types to locate all existing unnamed primitive TypeIDs.
	for i := 1; i < len(l.unit.Types); i++ {
		td := &l.unit.Types[i]
		if td.Name != 0 || len(td.Fields) != 0 || td.Elem != 0 || td.Key != 0 {
			continue
		}
		tid := hir.TypeID(i)
		switch td.Kind {
		case hir.TypeVoid:
			if l.tidVoid == 0 {
				l.tidVoid = tid
			}
		case hir.TypeBool:
			if l.tidBool == 0 {
				l.tidBool = tid
			}
		case hir.TypeInt8:
			if l.tidI8 == 0 {
				l.tidI8 = tid
			}
		case hir.TypeUint8:
			if l.tidU8 == 0 {
				l.tidU8 = tid
			}
		case hir.TypeInt16:
			if l.tidI16 == 0 {
				l.tidI16 = tid
			}
		case hir.TypeUint16:
			if l.tidU16 == 0 {
				l.tidU16 = tid
			}
		case hir.TypeInt32:
			if l.tidI32 == 0 {
				l.tidI32 = tid
			}
		case hir.TypeUint32:
			if l.tidU32 == 0 {
				l.tidU32 = tid
			}
		case hir.TypeInt64:
			if l.tidI64 == 0 {
				l.tidI64 = tid
			}
		case hir.TypeUint64:
			if l.tidU64 == 0 {
				l.tidU64 = tid
			}
		case hir.TypeInt:
			if l.tidInt == 0 {
				l.tidInt = tid
			}
		case hir.TypeUint:
			if l.tidUint == 0 {
				l.tidUint = tid
			}
		case hir.TypeUintptr:
			if l.tidUintptr == 0 {
				l.tidUintptr = tid
			}
		case hir.TypeFloat32:
			if l.tidF32 == 0 {
				l.tidF32 = tid
			}
		case hir.TypeFloat64:
			if l.tidF64 == 0 {
				l.tidF64 = tid
			}
		case hir.TypeString:
			if l.tidString == 0 {
				l.tidString = tid
			}
		case hir.TypeUnsafePtr:
			if l.tidUnsafePtr == 0 {
				l.tidUnsafePtr = tid
			}
		case hir.TypeInterface:
			if l.tidIface == 0 {
				l.tidIface = tid
			}
		}
	}
	ensure := func(dst *hir.TypeID, k hir.TypeKind) {
		if *dst == 0 {
			*dst = l.addType(hir.TypeDesc{Kind: k})
		}
	}
	ensure(&l.tidVoid, hir.TypeVoid)
	ensure(&l.tidBool, hir.TypeBool)
	ensure(&l.tidI8, hir.TypeInt8)
	ensure(&l.tidU8, hir.TypeUint8)
	ensure(&l.tidI16, hir.TypeInt16)
	ensure(&l.tidU16, hir.TypeUint16)
	ensure(&l.tidI32, hir.TypeInt32)
	ensure(&l.tidU32, hir.TypeUint32)
	ensure(&l.tidI64, hir.TypeInt64)
	ensure(&l.tidU64, hir.TypeUint64)
	ensure(&l.tidInt, hir.TypeInt)
	ensure(&l.tidUint, hir.TypeUint)
	ensure(&l.tidUintptr, hir.TypeUintptr)
	ensure(&l.tidF32, hir.TypeFloat32)
	ensure(&l.tidF64, hir.TypeFloat64)
	ensure(&l.tidString, hir.TypeString)
	ensure(&l.tidUnsafePtr, hir.TypeUnsafePtr)
	ensure(&l.tidIface, hir.TypeInterface)
}

func (l *opsLowerer) sliceU8Tid() hir.TypeID {
	if l.tidSliceU8 == 0 {
		l.tidSliceU8 = l.addType(hir.TypeDesc{Kind: hir.TypeSlice, Elem: l.tidU8})
	}
	return l.tidSliceU8
}

func (l *opsLowerer) tuplePtrBTid() hir.TypeID {
	if l.tidTuplePtrB == 0 {
		l.tidTuplePtrB = l.internTuple([]hir.TypeID{l.tidUnsafePtr, l.tidBool})
	}
	return l.tidTuplePtrB
}

func (l *opsLowerer) tuplePtrPTid() hir.TypeID {
	if l.tidTuplePtrP == 0 {
		l.tidTuplePtrP = l.internTuple([]hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr})
	}
	return l.tidTuplePtrP
}

func (l *opsLowerer) selectCaseTid() hir.TypeID {
	if l.tidSelectCase == 0 {
		l.tidSelectCase = l.internStruct([]hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr, l.tidUnsafePtr, l.tidI64})
	}
	return l.tidSelectCase
}

func (l *opsLowerer) stackMapHTid() hir.TypeID {
	if l.tidStackMapH == 0 {
		l.tidStackMapH = l.internStruct([]hir.TypeID{l.tidI64, l.tidI64, l.tidUnsafePtr, l.tidI64, l.tidI64, l.tidI64})
	}
	return l.tidStackMapH
}

func (l *opsLowerer) addType(td hir.TypeDesc) hir.TypeID {
	id := hir.TypeID(len(l.unit.Types))
	l.unit.Types = append(l.unit.Types, td)
	// Compute physical layout for the newly interned type immediately.
	l.phys = append(l.phys, l.computeOnePhys(td))
	if len(l.unit.TypeGC) == int(id) {
		p := l.phys[id]
		l.unit.TypeGC = append(l.unit.TypeGC, backend.TypeGCInfo{PtrData: p.ptrData, Bitmap: p.bitmap})
	}
	return id
}

func (l *opsLowerer) computeOnePhys(td hir.TypeDesc) physTypeInfo {
	p := backend.ComputeOnePhysLayout(td, l.ti.info, func(tid hir.TypeID) backend.PhysTypeInfo {
		cp := l.physOf(tid)
		return backend.PhysTypeInfo{Size: cp.size, Align: cp.align, PtrData: cp.ptrData, Bitmap: cp.bitmap}
	})
	return physTypeInfo{size: p.Size, align: p.Align, ptrData: p.PtrData, bitmap: p.Bitmap}
}

func (l *opsLowerer) structFieldOffsets(tid hir.TypeID) []int64 {
	td := l.typeDesc(tid)
	if td == nil || (td.Kind != hir.TypeStruct && td.Kind != hir.TypeTuple) {
		return nil
	}
	offs := make([]int64, len(td.Fields))
	var off int64
	for i, f := range td.Fields {
		fp := l.physOf(f.Type)
		fa := fp.align
		if fa <= 0 {
			fa = 1
		}
		off = alignUp64(off, fa)
		offs[i] = off
		off += fp.size
	}
	return offs
}

func (l *opsLowerer) physOf(tid hir.TypeID) physTypeInfo {
	if int(tid) > 0 && int(tid) < len(l.phys) {
		return l.phys[tid]
	}
	return physTypeInfo{size: l.ti.wordSize, align: l.ti.wordAlign()}
}

func (l *opsLowerer) typeDesc(tid hir.TypeID) *hir.TypeDesc {
	if int(tid) > 0 && int(tid) < len(l.unit.Types) {
		return &l.unit.Types[tid]
	}
	return nil
}

func (l *opsLowerer) typeGC(tid hir.TypeID) (ptrData int64, bitmap uint64) {
	if int(tid) > 0 && int(tid) < len(l.phys) {
		p := l.phys[tid]
		return p.ptrData, p.bitmap
	}
	if int(tid) > 0 && int(tid) < len(l.unit.TypeGC) {
		return l.unit.TypeGC[tid].PtrData, l.unit.TypeGC[tid].Bitmap
	}
	return 0, 0
}

func (l *opsLowerer) strOf(id hir.StrID) string {
	if int(id) < len(l.unit.Strings) {
		return l.unit.Strings[id]
	}
	return ""
}

func (l *opsLowerer) isUnsigned(tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	if td == nil {
		return false
	}
	switch td.Kind {
	case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr, hir.TypeBool:
		return true
	}
	return false
}

func (l *opsLowerer) isIntKind(tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	if td == nil {
		return false
	}
	switch td.Kind {
	case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
		return true
	}
	return false
}

func (l *opsLowerer) isFloatKind(tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	return td != nil && (td.Kind == hir.TypeFloat32 || td.Kind == hir.TypeFloat64)
}

func (l *opsLowerer) isPtrKind(tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	if td == nil {
		return false
	}
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		return true
	}
	return false
}

func (l *opsLowerer) isDirectIface(tid hir.TypeID) bool {
	return l.isDirectIfaceDepth(tid, 0)
}

func (l *opsLowerer) isDirectIfaceDepth(tid hir.TypeID, depth int) bool {
	if tid == 0 || int(tid) >= len(l.unit.Types) || depth > 16 {
		return false
	}
	td := &l.unit.Types[tid]
	switch td.Kind {
	case hir.TypePointer, hir.TypeMap, hir.TypeChan, hir.TypeUnsafePtr, hir.TypeSignature:
		return true
	case hir.TypeArray:
		return td.Len == 1 && l.isDirectIfaceDepth(td.Elem, depth+1)
	case hir.TypeStruct:
		return len(td.Fields) == 1 && l.isDirectIfaceDepth(td.Fields[0].Type, depth+1)
	default:
		return false
	}
}

func (l *opsLowerer) isNamedType(tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	if td == nil {
		return false
	}
	return (td.Kind >= hir.TypeBool && td.Kind <= hir.TypeUnsafePtr) ||
		td.Kind == hir.TypeComplex64 || td.Kind == hir.TypeComplex128 ||
		l.strOf(td.Name) != ""
}

func (l *opsLowerer) internArray(elem hir.TypeID, n int64) hir.TypeID {
	key := arrTypeKey{elem: elem, n: n}
	if id, ok := l.arrayTidCache[key]; ok {
		return id
	}
	ep := l.physOf(elem)
	id := l.addType(hir.TypeDesc{
		Kind:  hir.TypeArray,
		Elem:  elem,
		Len:   n,
		Size:  n * ep.size,
		Align: ep.align,
	})
	l.arrayTidCache[key] = id
	return id
}

func (l *opsLowerer) internStruct(fields []hir.TypeID) hir.TypeID {
	var sb strings.Builder
	sb.WriteByte('S')
	for _, f := range fields {
		sb.WriteByte(',')
		sb.WriteString(strconv.FormatUint(uint64(f), 10))
	}
	key := sb.String()
	if id, ok := l.structTidCache[key]; ok {
		return id
	}
	fds := make([]hir.FieldDesc, len(fields))
	for i, ft := range fields {
		fds[i] = hir.FieldDesc{Type: ft}
	}
	id := l.addType(hir.TypeDesc{
		Kind:   hir.TypeStruct,
		Fields: fds,
	})
	l.structTidCache[key] = id
	return id
}

func (l *opsLowerer) internTuple(fields []hir.TypeID) hir.TypeID {
	var sb strings.Builder
	sb.WriteByte('T')
	for _, f := range fields {
		sb.WriteByte(',')
		sb.WriteString(strconv.FormatUint(uint64(f), 10))
	}
	key := sb.String()
	if id, ok := l.tupleTidCache[key]; ok {
		return id
	}
	fds := make([]hir.FieldDesc, len(fields))
	for i, ft := range fields {
		fds[i] = hir.FieldDesc{Type: ft}
	}
	id := l.addType(hir.TypeDesc{
		Kind:   hir.TypeTuple,
		Fields: fds,
	})
	l.tupleTidCache[key] = id
	return id
}

func (l *opsLowerer) ensureExternGlobal(sym string, tid hir.TypeID) {
	if l.externGlobAdded[sym] {
		return
	}
	l.externGlobAdded[sym] = true
	l.globalIdxBySym[sym] = len(l.unit.Globals)
	l.unit.Globals = append(l.unit.Globals, backend.GlobalDecl{
		Sym:        sym,
		Type:       tid,
		IsExternal: true,
	})
}

func (l *opsLowerer) ensureExternDecl(sym string, params, results []hir.TypeID) {
	if _, ok := l.declIdxBySym[sym]; ok {
		return
	}
	l.declIdxBySym[sym] = len(l.unit.Decls)
	l.unit.Decls = append(l.unit.Decls, backend.FuncDecl{
		Sym:         sym,
		IsExternal:  true,
		NoUnwind:    backend.IsNoThrowRuntimeSym(sym),
		ParamTypes:  params,
		ResultTypes: results,
	})
}

func (l *opsLowerer) addGlobal(g backend.GlobalDecl) string {
	l.globalIdxBySym[g.Sym] = len(l.unit.Globals)
	l.unit.Globals = append(l.unit.Globals, g)
	l.externGlobAdded[g.Sym] = true
	return g.Sym
}

// getOrMakeCStrGlobal interns a null-terminated private unnamed_addr constant C string.
func (l *opsLowerer) getOrMakeCStrGlobal(s, pfx string) string {
	if sym, ok := l.cstrSymByVal[s]; ok {
		return sym
	}
	l.privSeq++
	sym := fmt.Sprintf("%s.%d", pfx, l.privSeq)
	b := make([]byte, len(s)+1)
	copy(b, s)
	l.addGlobal(backend.GlobalDecl{
		Sym:         sym,
		Type:        0,
		Linkage:     backend.GlobalPrivate,
		ReadOnly:    true,
		UnnamedAddr: true,
		Align:       1,
		InitBytes:   b,
	})
	l.cstrSymByVal[s] = sym
	return sym
}

// addPtrArrayGlobal emits a private read-only global array of pointers to C strings.
func (l *opsLowerer) addPtrArrayGlobal(pfx string, ptrSyms []string) string {
	l.constArrSeq++
	sym := fmt.Sprintf("%s.%d", pfx, l.constArrSeq)
	ps := int(l.ti.ptrSize)
	buf := make([]byte, len(ptrSyms)*ps)
	relocs := make([]backend.GlobalReloc, len(ptrSyms))
	for i, target := range ptrSyms {
		relocs[i] = backend.GlobalReloc{
			Offset:    uint32(i * ps),
			Kind:      backend.RelocAbsPtr,
			TargetSym: target,
		}
	}
	l.addGlobal(backend.GlobalDecl{
		Sym:         sym,
		Type:        0,
		Linkage:     backend.GlobalPrivate,
		ReadOnly:    true,
		UnnamedAddr: true,
		Align:       uint32(ps),
		InitBytes:   buf,
		InitRelocs:  relocs,
	})
	return sym
}

// addI64ArrayGlobal emits a private read-only global array of int64 values.
func (l *opsLowerer) addI64ArrayGlobal(pfx string, vals []int64) string {
	l.constArrSeq++
	sym := fmt.Sprintf("%s.%d", pfx, l.constArrSeq)
	buf := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(buf[i*8:], uint64(v))
	}
	l.addGlobal(backend.GlobalDecl{
		Sym:         sym,
		Type:        0,
		Linkage:     backend.GlobalPrivate,
		ReadOnly:    true,
		UnnamedAddr: true,
		Align:       8,
		InitBytes:   buf,
	})
	return sym
}

// addPICGlobal emits a mutable 4-pointer aligned-32 private global initialized to zero.
func (l *opsLowerer) addPICGlobal() string {
	l.picSeq++
	sym := fmt.Sprintf(".ta.pic.%d", l.picSeq)
	arrTid := l.internArray(l.tidUnsafePtr, 4)
	l.addGlobal(backend.GlobalDecl{
		Sym:     sym,
		Type:    arrTid,
		Linkage: backend.GlobalPrivate,
		Align:   32,
	})
	return sym
}

// ensureFuncValGlobal emits a LinkOnceODR read-only 1-word { ptr @fnSym } funcval global.
func (l *opsLowerer) ensureFuncValGlobal(fnSym string) string {
	fvSym := "__llgo2_fv." + fnSym
	if l.fvDeclared[fvSym] || l.externGlobAdded[fvSym] {
		return fvSym
	}
	l.fvDeclared[fvSym] = true
	ps := int(l.ti.ptrSize)
	var relocs []backend.GlobalReloc
	if l.hasDecl(fnSym) {
		relocs = []backend.GlobalReloc{{
			Offset:       0,
			Kind:         backend.RelocAbsPtr,
			TargetSym:    fnSym,
			TargetIsFunc: true,
		}}
	}
	l.addGlobal(backend.GlobalDecl{
		Sym:        fvSym,
		Type:       0,
		Linkage:    backend.GlobalLinkOnceODR,
		ReadOnly:   true,
		Hidden:     !l.ti.isWasm && (l.ti.isMachO || l.ti.isELF),
		Align:      uint32(ps),
		InitBytes:  make([]byte, ps),
		InitRelocs: relocs,
	})
	return fvSym
}

// rtypeRef returns the GlobalSymRef for tid (from unit.RTypeRefs).
func (l *opsLowerer) rtypeRef(tid hir.TypeID) (backend.GlobalSymRef, bool) {
	if int(tid) > 0 && int(tid) < len(l.unit.RTypeRefs) {
		ref := l.unit.RTypeRefs[tid]
		if ref.Sym != "" {
			return ref, true
		}
	}
	return backend.GlobalSymRef{}, false
}

// vtableRef returns the GlobalSymRef for vtable index idx (from unit.VTableRefs).
func (l *opsLowerer) vtableRef(idx int) (backend.GlobalSymRef, bool) {
	if idx >= 0 && idx < len(l.unit.VTableRefs) {
		ref := l.unit.VTableRefs[idx]
		if ref.Sym != "" {
			return ref, true
		}
	}
	return backend.GlobalSymRef{}, false
}

func (l *opsLowerer) gcDataSym(tid hir.TypeID) string {
	if int(tid) > 0 && int(tid) < len(l.unit.GCDataRefs) {
		return l.unit.GCDataRefs[tid]
	}
	return ""
}

func (l *opsLowerer) gcElemSym(tid hir.TypeID) string {
	if int(tid) > 0 && int(tid) < len(l.unit.GCElemRefs) {
		return l.unit.GCElemRefs[tid]
	}
	return ""
}

func (l *opsLowerer) typeDisplayName(tid hir.TypeID) string {
	return l.typeDisplayNameDepth(tid, 0, 6, "interface {}")
}

func (l *opsLowerer) typeDisplayNameDepth(tid hir.TypeID, depth, maxDepth int, fallback string) string {
	if tid == 0 || int(tid) >= len(l.unit.Types) || depth > maxDepth {
		return fallback
	}
	td := &l.unit.Types[tid]
	if name := l.strOf(td.Name); name != "" {
		return shortPkgDisplayName(stripLocalTags(name))
	}
	if prim := primitiveTypeName(td.Kind); prim != "" {
		return prim
	}
	rec := func(sub hir.TypeID) string {
		return l.typeDisplayNameDepth(sub, depth+1, maxDepth, fallback)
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
		for i, f := range td.Fields {
			if i > 0 {
				sb.WriteString("; ")
			}
			sb.WriteString(bareFieldName(l.strOf(f.Name)))
			if f.Type > 0 && int(f.Type) < len(l.unit.Types) {
				sig := rec(f.Type)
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
		for i, f := range td.Fields {
			if i > 0 {
				sb.WriteString("; ")
			}
			bare := bareFieldName(l.strOf(f.Name))
			if !f.Embedded && bare != "" {
				sb.WriteString(bare)
				sb.WriteByte(' ')
			}
			sb.WriteString(rec(f.Type))
			if tag := l.strOf(f.Tag); tag != "" {
				sb.WriteString(" `")
				sb.WriteString(tag)
				sb.WriteByte('`')
			}
		}
		sb.WriteString(" }")
		return sb.String()
	case hir.TypeSignature:
		lastParam := len(td.Fields)
		for i, f := range td.Fields {
			if f.Offset == 0 {
				lastParam = i
			}
		}
		var ps, rs strings.Builder
		rc := 0
		for i, f := range td.Fields {
			var ft string
			if td.Len != 0 && i == lastParam {
				if f.Type > 0 && int(f.Type) < len(l.unit.Types) && l.unit.Types[f.Type].Kind == hir.TypeSlice {
					ft = "..." + rec(l.unit.Types[f.Type].Elem)
				} else {
					ft = rec(f.Type)
					if strings.HasPrefix(ft, "[]") {
						ft = "..." + ft[2:]
					}
				}
			} else {
				ft = rec(f.Type)
			}
			if f.Offset == 0 {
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

// ---------------------------------------------------------------------------
// funcRewriter: SSA/CFG-preserving single-pass MIR rewriter.
// ---------------------------------------------------------------------------

type pendingPhi struct {
	oldVid mir.ValueID
	newVid mir.ValueID
	oldBlk int
	isMem  bool
}

type phiIncoming struct {
	val mir.ValueID
	blk mir.BlockID
}

type edgeKey struct {
	from int
	to   int
}

type splitMemInfo struct {
	srcBlk    int
	hitDomBlk int
	endDomBlk int
	hitMem    mir.ValueID
	endMem    mir.ValueID
}

type mapIterFusion struct {
	stepVid     mir.ValueID
	okVid       mir.ValueID
	notVid      mir.ValueID
	hitOrigBlk  int
	endOrigBlk  int
	useKey      bool
	useVal      bool
	keyExtracts []mir.ValueID
	valExtracts []mir.ValueID
}

type typeAssertFusion struct {
	taVid       mir.ValueID
	okVid       mir.ValueID
	notVid      mir.ValueID // mir.NoValue if branch uses okVid directly
	hitOrigBlk  int
	missOrigBlk int
	valExtracts []mir.ValueID
}

type funcRewriter struct {
	l      *opsLowerer
	orig   *mir.Func
	decl   *backend.FuncDecl
	fn     *mir.Func
	isRes  bool // fn.IsCoroResume || (decl != nil && decl.IsCoroResume)
	isInit bool // isInitLike

	// 1:1 mappings from original block/value indices to rewritten MIR.
	blockEntry []mir.BlockID
	blockExit  []mir.BlockID
	valMap     []mir.ValueID // oldVid -> new data ValueID
	memMap     []mir.ValueID // oldVid -> new Mem token ValueID (FlagIsMem)

	// Entry-block allocas emitted on demand from any block; spliced into block 0 in finalize.
	entryAllocas    []mir.ValueID
	pendingPhis     []pendingPhi
	extraPreds      map[mir.BlockID][]mir.BlockID
	termMemOverride map[int]mir.ValueID
	customTerm      map[int]bool
	edgeExit        map[edgeKey]mir.BlockID
	splitMem        map[mir.ValueID]splitMemInfo

	// Precomputed analyses over orig (populated only when elideLoads is requested).
	elidedLoadSrc   map[mir.ValueID]mir.ValueID // elided large-agg OpLoad -> original srcPtr oldVid
	elidedValues    map[mir.ValueID]bool        // values replaced directly during fused lowering (e.g. map-iter extracts)
	elidedNilChecks map[mir.ValueID]bool        // dominator-proved redundant OpNilCheck / OpCallClosure
	rotateCompShift map[mir.ValueID]mir.ValueID // complementary rotate shift OpShl/OpShr -> masked shift count oldVid
	mapIterUseMask  map[mir.ValueID]uint8 // OpMapIterNext vid -> bit0=key, bit1=val, bit2=whole
	mapIterFused    map[mir.ValueID]*mapIterFusion
	typeAssertFused map[mir.ValueID]*typeAssertFusion
	elidedAllocZero map[mir.ValueID]bool // non-pointer block-0 OpAlloc dominated by full-slot store -> FlagNoZeroInit
	idom            []int
	valUseCount     []uint32
	origBlockOf     []int
	origPosInBlk    []int

	// Active cursor while rewriting origBlk.
	origBlk int
	curBlk  mir.BlockID
	curMem  mir.ValueID
	curLine uint32
	newV0   mir.ValueID // OpInitMem in rewritten fn (always ValueID(0))
}

func newFuncRewriter(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, elideLoads bool) *funcRewriter {
	nf := &mir.Func{
		Name:           orig.Name,
		Line:           orig.Line,
		Target:         orig.Target,
		TargetFeatures: orig.TargetFeatures,
		NoInline:       orig.NoInline,
		IsCoro:         orig.IsCoro,
		IsCoroResume:   orig.IsCoroResume,
		ParamTypes:     orig.ParamTypes,
		ResultTypes:    orig.ResultTypes,
		FrameDbgVars:   append([]mir.FrameDbgVar(nil), orig.FrameDbgVars...),
		Blocks:         make([]mir.Block, 0, len(orig.Blocks)+16),
		Values:         make([]mir.Value, 0, len(orig.Values)+32),
		Args:           make([]mir.ValueID, 0, len(orig.Args)+64),
	}
	nb := len(orig.Blocks)
	nv := len(orig.Values)
	rw := &funcRewriter{
		l:          l,
		orig:       orig,
		decl:       decl,
		fn:         nf,
		isRes:      orig.IsCoroResume || (decl != nil && decl.IsCoroResume),
		isInit:     isInitLikeSym(orig.Name, decl),
		blockEntry: make([]mir.BlockID, nb),
		blockExit:  make([]mir.BlockID, nb),
		valMap:     make([]mir.ValueID, nv),
		memMap:     make([]mir.ValueID, nv),
	}
	for i := range rw.valMap {
		rw.valMap[i] = mir.NoValue
		rw.memMap[i] = mir.NoValue
	}
	for bi := 0; bi < nb; bi++ {
		id := nf.NewBlock(orig.Blocks[bi].Label)
		rw.blockEntry[bi] = id
		rw.blockExit[bi] = id
	}
	if elideLoads {
		// Precompute value use counts and detect elidable large-aggregate loads for
		// OpMakeInterface and OpCmpEq/OpCmpNeq, plus dominator-tree redundant nil checks,
		// unsigned rotate shift idioms, fused comma-ok type assertions, and dominating
		// full-slot non-pointer alloca overwrites.
		rw.analyzeElidedLoads()
		rw.analyzeRotateShifts()
		rw.analyzeMapIter()
		rw.analyzeTypeAssertFusion()
		rw.analyzeDominatingAllocStores()
		rw.elidedNilChecks = computeElidedNilChecks(l, orig, decl)
	}
	return rw
}

func (rw *funcRewriter) ensureOrigDomAndUses() {
	orig := rw.orig
	nv := len(orig.Values)
	if rw.origBlockOf == nil || rw.origPosInBlk == nil {
		rw.origBlockOf = make([]int, nv)
		rw.origPosInBlk = make([]int, nv)
		for i := range rw.origBlockOf {
			rw.origBlockOf[i] = -1
			rw.origPosInBlk[i] = -1
		}
		for bi := range orig.Blocks {
			for idx, vid := range orig.Blocks[bi].Values {
				if int(vid) < nv {
					rw.origBlockOf[vid] = bi
					rw.origPosInBlk[vid] = idx
				}
			}
		}
	}
	if rw.valUseCount == nil {
		rw.valUseCount = make([]uint32, nv)
		for vid := 0; vid < nv; vid++ {
			for _, a := range orig.ValueArgs(mir.ValueID(vid)) {
				if int(a) < nv {
					rw.valUseCount[a]++
				}
			}
		}
		for bi := range orig.Blocks {
			b := &orig.Blocks[bi]
			if b.Cond != mir.NoValue && int(b.Cond) < nv {
				rw.valUseCount[b.Cond]++
			}
			if b.RetVal != mir.NoValue && int(b.RetVal) < nv {
				rw.valUseCount[b.RetVal]++
			}
			if b.TermMem != mir.NoValue && int(b.TermMem) < nv {
				rw.valUseCount[b.TermMem]++
			}
		}
	}
	if rw.idom == nil {
		_, _, rw.idom = computeReachableDomTree(orig)
	}
}

// analyzeDominatingAllocStores marks non-pointer block-0 OpAllocs with
// FlagNoZeroInit whenever an unconditional full-slot OpStore(alloc, zero/scalar)
// (e.g. cold-branch `var dec decimal` declarations) strictly dominates every
// other use of the alloca, eliminating redundant entry-block zeroing across all
// backends.
func (rw *funcRewriter) analyzeDominatingAllocStores() {
	orig := rw.orig
	if len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return
	}
	candAllocs := make(map[mir.ValueID]bool)
	for _, vid := range orig.Blocks[0].Values {
		v := &orig.Values[vid]
		if v.Op != mir.OpAlloc || (v.Flags&mir.FlagNoZeroInit) != 0 || v.Type == 0 || strings.HasPrefix(v.AuxSym, ".") {
			continue
		}
		if td := rw.l.typeDesc(v.Type); td != nil && !td.HasPointers {
			candAllocs[vid] = true
		}
	}
	if len(candAllocs) == 0 {
		return
	}
	rw.ensureOrigDomAndUses()

	type firstStore struct {
		vid mir.ValueID
		blk int
		pos int
	}
	rpo := rw.rpoOrder()
	bestStore := make(map[mir.ValueID]firstStore, len(candAllocs))
	for _, bi := range rpo {
		if bi >= len(rw.idom) || rw.idom[bi] < 0 {
			continue
		}
		for pos, uid := range orig.Blocks[bi].Values {
			u := &orig.Values[uid]
			if u.Op != mir.OpStore || (u.Flags&mir.FlagVolatile) != 0 {
				continue
			}
			args := orig.ValueArgs(uid)
			if len(args) < 2 || !candAllocs[args[0]] || args[1] == args[0] {
				continue
			}
			if _, already := bestStore[args[0]]; already {
				continue
			}
			rhs := &orig.Values[args[1]]
			av := &orig.Values[args[0]]
			if rhs.Type != av.Type {
				continue
			}
			td := rw.l.typeDesc(av.Type)
			isScalar := td != nil && ((td.Kind >= hir.TypeBool && td.Kind <= hir.TypeFloat64) || td.Kind == hir.TypeUintptr)
			isZeroFull := rhs.Op == mir.OpConstNil ||
				(isScalar && (rhs.Op == mir.OpConstInt || rhs.Op == mir.OpConstBool || rhs.Op == mir.OpConstFloat))
			if !isZeroFull {
				continue
			}
			bestStore[args[0]] = firstStore{vid: uid, blk: bi, pos: pos}
		}
	}
	if len(bestStore) == 0 {
		return
	}

	okAlloc := make(map[mir.ValueID]bool, len(bestStore))
	for avid := range bestStore {
		okAlloc[avid] = true
	}
	checkUse := func(avid mir.ValueID, ub, up int, isTerm bool) {
		if !okAlloc[avid] {
			return
		}
		fs := bestStore[avid]
		if ub == fs.blk {
			if !isTerm && up <= fs.pos {
				delete(okAlloc, avid)
			}
		} else if ub < 0 || ub >= len(rw.idom) || !blockDominates(rw.idom, fs.blk, ub) {
			delete(okAlloc, avid)
		}
	}
	// Scan ALL blocks (including any EH/unwind blocks outside rpo) so any
	// non-dominated or unreachable-CFG use fails closed.
	for bi := range orig.Blocks {
		b := &orig.Blocks[bi]
		for pos, uid := range b.Values {
			u := &orig.Values[uid]
			if u.Op == mir.OpPhi {
				if (u.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for pi, a := range orig.ValueArgs(uid) {
					if !okAlloc[a] {
						continue
					}
					if pi >= len(b.Preds) {
						delete(okAlloc, a)
						continue
					}
					checkUse(a, int(b.Preds[pi]), len(orig.Blocks[b.Preds[pi]].Values), true)
				}
				continue
			}
			args := orig.ValueArgs(uid)
			nData := len(args)
			if u.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if !okAlloc[a] || (uid == bestStore[a].vid && k == 0) {
					continue
				}
				checkUse(a, bi, pos, false)
			}
		}
		if b.Cond != mir.NoValue && okAlloc[b.Cond] {
			checkUse(b.Cond, bi, len(b.Values), true)
		}
		if b.RetVal != mir.NoValue && okAlloc[b.RetVal] {
			checkUse(b.RetVal, bi, len(b.Values), true)
		}
	}
	if len(okAlloc) > 0 {
		rw.elidedAllocZero = okAlloc
	}
}

func (rw *funcRewriter) analyzeElidedLoads() {
	orig := rw.orig
	nv := len(orig.Values)
	hasCandidate := false
	for vid := 0; vid < nv; vid++ {
		op := orig.Values[vid].Op
		if op == mir.OpMakeInterface || op == mir.OpCmpEq || op == mir.OpCmpNeq {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		return
	}
	rw.ensureOrigDomAndUses()
	isCleanBetween := func(bi int, ldId, useId mir.ValueID) bool {
		start := rw.origPosInBlk[ldId]
		end := rw.origPosInBlk[useId]
		if start < 0 || end <= start {
			return true
		}
		vals := orig.Blocks[bi].Values
		for idx := start + 1; idx < end; idx++ {
			switch orig.Values[vals[idx]].Op {
			case mir.OpStore, mir.OpWriteBarrier, mir.OpCall, mir.OpForeignCall,
				mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpCallIndirect, mir.OpCopy, mir.OpClear:
				return false
			}
		}
		return true
	}
	isLargeAggElideLoad := func(bi int, ldId mir.ValueID) bool {
		if int(ldId) >= nv || rw.valUseCount[ldId] != 1 || rw.origBlockOf[ldId] != bi {
			return false
		}
		ld := &orig.Values[ldId]
		if ld.Op != mir.OpLoad || (ld.Flags&mir.FlagVolatile) != 0 || ld.ArgLen < 2 {
			return false
		}
		td := rw.l.typeDesc(ld.Type)
		if td == nil || (td.Kind != hir.TypeStruct && td.Kind != hir.TypeArray) {
			return false
		}
		return rw.l.physOf(ld.Type).size > 64
	}
	for vid := 0; vid < nv; vid++ {
		st := &orig.Values[vid]
		bi := rw.origBlockOf[vid]
		if bi < 0 {
			continue
		}
		args := orig.ValueArgs(mir.ValueID(vid))
		if st.Op == mir.OpMakeInterface && len(args) >= 1 && st.AuxInt >= 0 {
			ldId := args[0]
			if isLargeAggElideLoad(bi, ldId) && isCleanBetween(bi, ldId, mir.ValueID(vid)) {
				if rw.elidedLoadSrc == nil {
					rw.elidedLoadSrc = make(map[mir.ValueID]mir.ValueID, 4)
				}
				ldArgs := orig.ValueArgs(ldId)
				rw.elidedLoadSrc[ldId] = ldArgs[0]
			}
		} else if (st.Op == mir.OpCmpEq || st.Op == mir.OpCmpNeq) && len(args) >= 2 {
			for side := 0; side < 2; side++ {
				ldId := args[side]
				if isLargeAggElideLoad(bi, ldId) && rw.l.isByteComparable(orig.Values[ldId].Type, 0) &&
					isCleanBetween(bi, ldId, mir.ValueID(vid)) {
					if rw.elidedLoadSrc == nil {
						rw.elidedLoadSrc = make(map[mir.ValueID]mir.ValueID, 4)
					}
					ldArgs := orig.ValueArgs(ldId)
					rw.elidedLoadSrc[ldId] = ldArgs[0]
				}
			}
		}
	}
}

func (rw *funcRewriter) rpoOrder() []int {
	nb := len(rw.orig.Blocks)
	order := make([]int, 0, nb)
	vis := make([]bool, nb)
	type frame struct {
		b   int
		idx int
	}
	if nb > 0 {
		stk := make([]frame, 0, nb)
		vis[0] = true
		stk = append(stk, frame{b: 0, idx: 0})
		for len(stk) > 0 {
			top := &stk[len(stk)-1]
			succs := rw.orig.Blocks[top.b].Succs
			if top.idx < len(succs) {
				s := int(succs[top.idx])
				top.idx++
				if s >= 0 && s < nb && !vis[s] {
					vis[s] = true
					stk = append(stk, frame{b: s, idx: 0})
				}
			} else {
				order = append(order, top.b)
				stk = stk[:len(stk)-1]
			}
		}
		for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
			order[i], order[j] = order[j], order[i]
		}
	}
	for i := 0; i < nb; i++ {
		if !vis[i] {
			order = append(order, i)
		}
	}
	return order
}

func (rw *funcRewriter) dataArg(oldVid mir.ValueID) mir.ValueID {
	if int(oldVid) < len(rw.valMap) && rw.valMap[oldVid] != mir.NoValue {
		return rw.valMap[oldVid]
	}
	var typ hir.TypeID
	if int(oldVid) < len(rw.orig.Values) {
		typ = rw.orig.Values[oldVid].Type
	}
	return rw.emitConstNil(typ)
}

// isPtrOrig reports whether oldVid evaluates to a raw pointer (LLVM ptr),
// even when its MIR Value.Type stores the pointee/allocated/struct type.
func (rw *funcRewriter) isPtrOrig(oldVid mir.ValueID) bool {
	if int(oldVid) >= len(rw.orig.Values) {
		return false
	}
	v := &rw.orig.Values[oldVid]
	switch v.Op {
	case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpFieldAddr,
		mir.OpSliceElemAddr, mir.OpPtrIndex, mir.OpUnsafeAdd, mir.OpUnsafeData,
		mir.OpMakeClosure, mir.OpMapMake, mir.OpChanMake, mir.OpMapIterInit:
		return true
	}
	return rw.l.isPtrKind(v.Type)
}

// valTypeOf returns the effective SSA value TypeID of oldVid: tidUnsafePtr
// for address-producing ops whose MIR Type field carries the pointee type.
func (rw *funcRewriter) valTypeOf(oldVid mir.ValueID) hir.TypeID {
	if int(oldVid) >= len(rw.orig.Values) {
		return 0
	}
	v := &rw.orig.Values[oldVid]
	switch v.Op {
	case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpFieldAddr,
		mir.OpSliceElemAddr, mir.OpPtrIndex, mir.OpUnsafeAdd, mir.OpUnsafeData,
		mir.OpMakeClosure:
		return rw.l.tidUnsafePtr
	}
	return v.Type
}

func (rw *funcRewriter) memArg(oldVid mir.ValueID) mir.ValueID {
	return rw.memArgInBlock(oldVid, rw.origBlk)
}

func (rw *funcRewriter) memArgInBlock(oldVid mir.ValueID, origBlk int) mir.ValueID {
	if len(rw.splitMem) > 0 {
		if sm, ok := rw.splitMem[oldVid]; ok {
			if blockDominates(rw.idom, sm.endDomBlk, origBlk) {
				return sm.endMem
			}
			return sm.hitMem
		}
	}
	if int(oldVid) < len(rw.memMap) && rw.memMap[oldVid] != mir.NoValue {
		return rw.memMap[oldVid]
	}
	return rw.curMem
}

func (rw *funcRewriter) resolveSplitMemPhi(sm splitMemInfo, phiBlk, origPred int) mir.ValueID {
	if origPred == sm.srcBlk {
		if phiBlk == sm.endDomBlk {
			return sm.endMem
		}
		return sm.hitMem
	}
	if origPred >= 0 && blockDominates(rw.idom, sm.endDomBlk, origPred) {
		return sm.endMem
	}
	return sm.hitMem
}

func (rw *funcRewriter) emit(op mir.Op, typ hir.TypeID, auxInt int64, auxSym string, flags mir.ValueFlags, args ...mir.ValueID) mir.ValueID {
	id := rw.fn.Emit(rw.curBlk, op, typ, auxInt, auxSym, flags, rw.curLine, args...)
	if op.ProducesMem() || (flags&mir.FlagIsMem) != 0 {
		rw.curMem = id
	}
	return id
}

func (rw *funcRewriter) emitIn(blk mir.BlockID, op mir.Op, typ hir.TypeID, auxInt int64, auxSym string, flags mir.ValueFlags, args ...mir.ValueID) mir.ValueID {
	return rw.fn.Emit(blk, op, typ, auxInt, auxSym, flags, rw.curLine, args...)
}

func (rw *funcRewriter) emitConstInt(typ hir.TypeID, v int64) mir.ValueID {
	return rw.emit(mir.OpConstInt, typ, v, "", 0)
}

func (rw *funcRewriter) emitConstBool(v bool) mir.ValueID {
	var iv int64
	if v {
		iv = 1
	}
	return rw.emit(mir.OpConstBool, rw.l.tidBool, iv, "", 0)
}

func (rw *funcRewriter) emitConstNil(typ hir.TypeID) mir.ValueID {
	return rw.emit(mir.OpConstNil, typ, 0, "", 0)
}

func (rw *funcRewriter) emitGlobalAddr(sym string, typ hir.TypeID, addend int64) mir.ValueID {
	return rw.emit(mir.OpGlobalAddr, typ, addend, sym, 0)
}

func (rw *funcRewriter) emitGlobalSymRef(ref backend.GlobalSymRef) mir.ValueID {
	if ref.Sym == "" {
		return rw.emitConstNil(rw.l.tidUnsafePtr)
	}
	return rw.emit(mir.OpGlobalAddr, rw.l.tidUnsafePtr, ref.Addend, ref.Sym, 0)
}

// emitCoerce converts scalar/pointer val to dstTid if their types differ.
func (rw *funcRewriter) emitCoerce(v mir.ValueID, dstTid hir.TypeID) mir.ValueID {
	srcTid := rw.fn.Values[v].Type
	if srcTid == dstTid {
		return v
	}
	// Skip redundant convert between identical-width same-signedness ints (e.g. int <-> int64 on 64-bit).
	st := rw.l.typeDesc(srcTid)
	dt := rw.l.typeDesc(dstTid)
	if st != nil && dt != nil {
		if st.Kind == dt.Kind {
			return v
		}
		if st.Kind != hir.TypeBool && dt.Kind != hir.TypeBool &&
			rw.l.isIntKind(srcTid) && rw.l.isIntKind(dstTid) &&
			rw.l.physOf(srcTid).size == rw.l.physOf(dstTid).size &&
			rw.l.isUnsigned(srcTid) == rw.l.isUnsigned(dstTid) {
			return v
		}
	}
	return rw.emit(mir.OpConvert, dstTid, 0, "", 0, v)
}

func (rw *funcRewriter) emitToI64(v mir.ValueID) mir.ValueID {
	return rw.emitCoerce(v, rw.l.tidI64)
}

func (rw *funcRewriter) emitToU64(v mir.ValueID) mir.ValueID {
	return rw.emitCoerce(v, rw.l.tidU64)
}

func (rw *funcRewriter) emitToWord(v mir.ValueID) mir.ValueID {
	return rw.emitCoerce(v, rw.l.tidInt)
}

func (rw *funcRewriter) emitToUWord(v mir.ValueID) mir.ValueID {
	return rw.emitCoerce(v, rw.l.tidUintptr)
}

func (rw *funcRewriter) emitLoad(ptr mir.ValueID, typ hir.TypeID) mir.ValueID {
	return rw.emit(mir.OpLoad, typ, 0, "", 0, ptr, rw.curMem)
}

func (rw *funcRewriter) emitStore(ptr, val mir.ValueID) mir.ValueID {
	return rw.emit(mir.OpStore, rw.l.tidVoid, 0, "", 0, ptr, val, rw.curMem)
}

func (rw *funcRewriter) emitWBStore(ptr, val mir.ValueID) mir.ValueID {
	return rw.emit(mir.OpWriteBarrier, rw.l.tidVoid, 0, "", 0, ptr, val, rw.curMem)
}

func (rw *funcRewriter) emitFieldExtract(agg mir.ValueID, idx int64, fieldTid hir.TypeID) mir.ValueID {
	return rw.emit(mir.OpFieldExtract, fieldTid, idx, "", 0, agg)
}

func (rw *funcRewriter) emitFieldAddr(structPtr mir.ValueID, idx int64, structTid hir.TypeID) mir.ValueID {
	return rw.emit(mir.OpFieldAddr, structTid, idx, "", 0, structPtr)
}

func (rw *funcRewriter) emitPack(typ hir.TypeID, elems ...mir.ValueID) mir.ValueID {
	return rw.emit(mir.OpPackTuple, typ, 0, "", 0, elems...)
}

func (rw *funcRewriter) emitPtrIndex(base, idx mir.ValueID, elemTid hir.TypeID) mir.ValueID {
	return rw.emit(mir.OpPtrIndex, elemTid, 0, "", 0, base, idx)
}

func (rw *funcRewriter) emitByteGEP(base, byteOff mir.ValueID, inbounds bool) mir.ValueID {
	aux := int64(1)
	if inbounds {
		aux = 2
	}
	return rw.emit(mir.OpPtrIndex, rw.l.tidU8, aux, "", 0, base, byteOff)
}

func (rw *funcRewriter) emitSelect(cond, tVal, fVal mir.ValueID, typ hir.TypeID) mir.ValueID {
	return rw.emit(mir.OpSelect, typ, 0, "", 0, cond, tVal, fVal)
}

func (rw *funcRewriter) emitCall(sym string, retTid hir.TypeID, args ...mir.ValueID) mir.ValueID {
	all := make([]mir.ValueID, len(args)+1)
	copy(all, args)
	all[len(args)] = rw.curMem
	return rw.emit(mir.OpCall, retTid, 0, sym, 0, all...)
}

func (rw *funcRewriter) emitIntrinsic(sym string, retTid hir.TypeID, args ...mir.ValueID) mir.ValueID {
	all := make([]mir.ValueID, len(args)+1)
	copy(all, args)
	all[len(args)] = rw.curMem
	return rw.emit(mir.OpIntrinsic, retTid, -1, sym, 0, all...)
}

// emitEntryAlloca allocates a stack slot in block 0 (spliced right after OpInitMem/prologue allocas).
func (rw *funcRewriter) emitEntryAlloca(typ hir.TypeID, align int64, sym string, noZeroInit bool) mir.ValueID {
	var flags mir.ValueFlags
	if noZeroInit {
		flags = mir.FlagNoZeroInit
	}
	return rw.emitEntryAllocaFlags(typ, align, sym, flags)
}

func (rw *funcRewriter) emitEntryAllocaFlags(typ hir.TypeID, align int64, sym string, extraFlags mir.ValueFlags) mir.ValueID {
	flags := mir.FlagIsMem | extraFlags
	id := mir.ValueID(len(rw.fn.Values))
	argOff := uint32(len(rw.fn.Args))
	rw.fn.Args = append(rw.fn.Args, rw.newV0)
	var encAlign int64
	if align > 0 {
		encAlign = -align
	}
	rw.fn.Values = append(rw.fn.Values, mir.Value{
		ID:     id,
		Block:  rw.blockEntry[0],
		Op:     mir.OpAlloc,
		Type:   typ,
		AuxInt: encAlign,
		AuxSym: sym,
		ArgOff: argOff,
		ArgLen: 1,
		Flags:  flags,
		Line:   rw.curLine,
	})
	rw.entryAllocas = append(rw.entryAllocas, id)
	return id
}

// clearScratch zeros a scratch stack slot if it contains pointers (preventing GC retention).
func (rw *funcRewriter) clearScratch(slot mir.ValueID, tid hir.TypeID) {
	if slot == mir.NoValue || tid == 0 {
		return
	}
	td := rw.l.typeDesc(tid)
	if td == nil || td.Kind == hir.TypeVoid {
		return
	}
	if rw.l.isIntKind(tid) || rw.l.isFloatKind(tid) {
		return
	}
	p := rw.l.physOf(tid)
	if p.size == 0 || p.ptrData == 0 {
		return
	}
	if p.size <= 64 {
		z := rw.emitConstNil(tid)
		rw.emitStore(slot, z)
	} else {
		szV := rw.emitConstInt(rw.l.tidI64, p.size)
		alV := rw.emitConstInt(rw.l.tidI64, p.align)
		rw.emitIntrinsic("llgo2.memzero", rw.l.tidVoid, slot, szV, alV)
	}
}

func (rw *funcRewriter) newSubBlock(label string) mir.BlockID {
	return rw.fn.NewBlock(label)
}

func (rw *funcRewriter) setJump(from, to mir.BlockID) {
	rw.fn.SetJump(from, to)
}

func (rw *funcRewriter) setBranch(from mir.BlockID, cond mir.ValueID, thenBlk, elseBlk mir.BlockID) {
	rw.fn.SetBranch(from, cond, thenBlk, elseBlk)
}

func (rw *funcRewriter) setSwitch(from mir.BlockID, scrut mir.ValueID, defBlk mir.BlockID, keys []int64, targets []mir.BlockID) {
	rw.fn.SetSwitch(from, scrut, defBlk, keys, targets)
}

func (rw *funcRewriter) setUnreachable(b mir.BlockID) {
	rw.fn.Blocks[b].Term = mir.TermUnreachable
	rw.fn.Blocks[b].Succs = nil
}

// setCurBlock advances the insertion block and updates blockExit[origBlk].
func (rw *funcRewriter) setCurBlock(b mir.BlockID) {
	rw.curBlk = b
	rw.blockExit[rw.origBlk] = b
}

// emitPhiAt emits an OpPhi at the start of blk matching blk.Preds order.
func (rw *funcRewriter) emitPhiAt(blk mir.BlockID, typ hir.TypeID, isMem bool, incomings ...phiIncoming) mir.ValueID {
	preds := rw.fn.Blocks[blk].Preds
	args := make([]mir.ValueID, len(preds))
	for i, p := range preds {
		found := false
		for _, inc := range incomings {
			if inc.blk == p {
				args[i] = inc.val
				found = true
				break
			}
		}
		if !found {
			if isMem {
				args[i] = rw.newV0
			} else {
				args[i] = rw.emitIn(p, mir.OpConstNil, typ, 0, "", 0)
			}
		}
	}
	var flags mir.ValueFlags
	if isMem {
		flags = mir.FlagIsMem
	}
	id := rw.fn.Emit(blk, mir.OpPhi, typ, 0, "", flags, rw.curLine, args...)
	if isMem {
		rw.curMem = id
	}
	return id
}

// emitTrapIf emits: if cond { call trapSym(args...); unreachable } else { continue in okBB }.
func (rw *funcRewriter) emitTrapIf(cond mir.ValueID, trapSym string, args []mir.ValueID, bbPrefix string) {
	trapBB := rw.newSubBlock(bbPrefix + ".oob")
	okLabel := bbPrefix + ".ok"
	// Preserve defer call/unwind block labels across inline traps (e.g. closure
	// nil-check inside defer.call / defer.unwind.run) so backend DWARF-EH stage
	// tracking and defer noinline enforcement see the lowered call in the defer block.
	if curLbl := rw.fn.Blocks[rw.curBlk].Label; curLbl == "defer.call" ||
		curLbl == "defer.unwind" || curLbl == "defer.unwind.run" ||
		curLbl == "coro.defer.unwind" || curLbl == "coro.defer.unwind.run" {
		okLabel = curLbl
	}
	okBB := rw.newSubBlock(okLabel)
	savedMem := rw.curMem
	rw.setBranch(rw.curBlk, cond, trapBB, okBB)

	rw.curBlk = trapBB
	rw.curMem = savedMem
	rw.emitCall(trapSym, rw.l.tidVoid, args...)
	rw.setUnreachable(trapBB)

	rw.setCurBlock(okBB)
	rw.curMem = savedMem
}

// emitGCAllocForType matches backend/llvm/cshim_emit.cpp:emit_gc_alloc_for_type.
func (rw *funcRewriter) emitGCAllocForType(tid hir.TypeID, allocSize, ptrData int64, bitmap uint64) mir.ValueID {
	if ptrData == 0 {
		return rw.emitCall("__llgo2_alloc", rw.l.tidUnsafePtr, rw.emitConstInt(rw.l.tidI64, allocSize))
	}
	if !rw.l.ti.isWasm && !rw.l.ti.isEmbedded && rw.l.ti.ptrSize > 0 &&
		ptrData > 64*rw.l.ti.ptrSize && tid > 0 && int(tid) < len(rw.l.unit.Types) {
		td := &rw.l.unit.Types[tid]
		if td.Kind == hir.TypeArray && td.Len > 0 && td.Elem > 0 && int(td.Elem) < len(rw.l.unit.Types) {
			epd, _ := rw.l.typeGC(td.Elem)
			if epd > 0 && epd <= 262144 && rw.l.physOf(tid).size == allocSize {
				if esym := rw.l.gcElemSym(td.Elem); esym != "" {
					edPtr := rw.emitGlobalAddr(esym, rw.l.tidUnsafePtr, 0)
					return rw.emitCall("__llgo2_alloc_gc_typed", rw.l.tidUnsafePtr,
						edPtr, rw.emitConstInt(rw.l.tidI64, td.Len))
				}
			}
		}
		if gsym := rw.l.gcDataSym(tid); gsym != "" {
			gdPtr := rw.emitGlobalAddr(gsym, rw.l.tidUnsafePtr, 0)
			return rw.emitCall("__llgo2_alloc_gc_ext", rw.l.tidUnsafePtr,
				rw.emitConstInt(rw.l.tidI64, allocSize),
				rw.emitConstInt(rw.l.tidI64, ptrData),
				gdPtr)
		}
	}
	return rw.emitCall("__llgo2_alloc_gc", rw.l.tidUnsafePtr,
		rw.emitConstInt(rw.l.tidI64, allocSize),
		rw.emitConstInt(rw.l.tidI64, ptrData),
		rw.emitConstInt(rw.l.tidI64, int64(bitmap)))
}

// finalize wires original block terminators, predecessor edges, OpPhi args, and entry allocas.
func (rw *funcRewriter) finalize() *mir.Func {
	orig := rw.orig
	nf := rw.fn

	// 1. Splice entryAllocas into block 0 right after OpInitMem and existing prologue OpAlloc/OpParam/OpConst*.
	if len(rw.entryAllocas) > 0 && len(nf.Blocks) > 0 {
		b0 := &nf.Blocks[0]
		insertAt := 0
		for insertAt < len(b0.Values) {
			op := nf.Values[b0.Values[insertAt]].Op
			if op == mir.OpInitMem || op == mir.OpParam || op == mir.OpAlloc {
				insertAt++
				continue
			}
			break
		}
		if insertAt == 0 && len(b0.Values) > 0 {
			insertAt = 1
		}
		merged := make([]mir.ValueID, 0, len(b0.Values)+len(rw.entryAllocas))
		merged = append(merged, b0.Values[:insertAt]...)
		merged = append(merged, rw.entryAllocas...)
		merged = append(merged, b0.Values[insertAt:]...)
		b0.Values = merged
	}

	// 2. Wire original block terminators onto blockExit[bi] and exact Preds onto blockEntry[bi].
	for bi := range orig.Blocks {
		ob := &orig.Blocks[bi]
		eb := &nf.Blocks[rw.blockEntry[bi]]
		if len(ob.Preds) > 0 {
			preds := make([]mir.BlockID, len(ob.Preds))
			for pi, p := range ob.Preds {
				if len(rw.edgeExit) > 0 {
					if ex, ok := rw.edgeExit[edgeKey{from: int(p), to: bi}]; ok {
						preds[pi] = ex
						continue
					}
				}
				preds[pi] = rw.blockExit[p]
			}
			eb.Preds = preds
		}
		if len(rw.extraPreds) > 0 {
			if ep := rw.extraPreds[rw.blockEntry[bi]]; len(ep) > 0 {
				eb.Preds = append(eb.Preds, ep...)
			}
		}
		if rw.customTerm[bi] {
			continue
		}
		xb := &nf.Blocks[rw.blockExit[bi]]
		xb.Term = ob.Term
		switch ob.Term {
		case mir.TermJump:
			if len(ob.Succs) >= 1 {
				xb.Succs = []mir.BlockID{rw.blockEntry[ob.Succs[0]]}
			}
		case mir.TermBranch:
			if len(ob.Succs) >= 2 {
				xb.Cond = rw.dataArg(ob.Cond)
				xb.Succs = []mir.BlockID{rw.blockEntry[ob.Succs[0]], rw.blockEntry[ob.Succs[1]]}
			}
		case mir.TermSwitch:
			if len(ob.Succs) >= 1 {
				xb.Cond = rw.dataArg(ob.Cond)
				xb.SwitchKeys = append([]int64(nil), ob.SwitchKeys...)
				xb.SwitchTargets = make([]mir.BlockID, len(ob.SwitchTargets))
				for k, t := range ob.SwitchTargets {
					xb.SwitchTargets[k] = rw.blockEntry[t]
				}
				xb.Succs = make([]mir.BlockID, len(ob.Succs))
				for k, s := range ob.Succs {
					xb.Succs[k] = rw.blockEntry[s]
				}
			}
		case mir.TermReturn:
			if ob.RetVal != mir.NoValue {
				xb.RetVal = rw.dataArg(ob.RetVal)
			} else {
				xb.RetVal = mir.NoValue
			}
			if tm, ok := rw.termMemOverride[bi]; ok && tm != mir.NoValue {
				xb.TermMem = tm
			} else if ob.TermMem != mir.NoValue {
				xb.TermMem = rw.memArgInBlock(ob.TermMem, bi)
			} else {
				xb.TermMem = rw.newV0
			}
		case mir.TermUnreachable:
			xb.Succs = nil
		}
	}

	// 3. Patch original OpPhi arguments now that all blocks are lowered.
	for _, pp := range rw.pendingPhis {
		origArgs := orig.ValueArgs(pp.oldVid)
		newArgs := make([]mir.ValueID, len(origArgs))
		for i, a := range origArgs {
			if pp.isMem {
				if len(rw.splitMem) > 0 {
					if sm, ok := rw.splitMem[a]; ok {
						origPred := -1
						if i < len(orig.Blocks[pp.oldBlk].Preds) {
							origPred = int(orig.Blocks[pp.oldBlk].Preds[i])
						}
						newArgs[i] = rw.resolveSplitMemPhi(sm, pp.oldBlk, origPred)
						continue
					}
				}
				if int(a) < len(rw.memMap) && rw.memMap[a] != mir.NoValue {
					newArgs[i] = rw.memMap[a]
				} else {
					newArgs[i] = rw.newV0
				}
			} else {
				if int(a) < len(rw.valMap) && rw.valMap[a] != mir.NoValue {
					newArgs[i] = rw.valMap[a]
				} else {
					// Unreachable predecessor: emit a nil constant in the predecessor's exit block.
					predBlk := nf.Blocks[rw.blockEntry[pp.oldBlk]].Preds[i]
					newArgs[i] = nf.Emit(predBlk, mir.OpConstNil, nf.Values[pp.newVid].Type, 0, "", 0, nf.Values[pp.newVid].Line)
				}
			}
		}
		ebPreds := nf.Blocks[rw.blockEntry[pp.oldBlk]].Preds
		for len(newArgs) < len(ebPreds) {
			predBlk := ebPreds[len(newArgs)]
			if pp.isMem {
				newArgs = append(newArgs, rw.newV0)
			} else {
				newArgs = append(newArgs, nf.Emit(predBlk, mir.OpConstNil, nf.Values[pp.newVid].Type, 0, "", 0, nf.Values[pp.newVid].Line))
			}
		}
		v := &nf.Values[pp.newVid]
		v.ArgOff = uint32(len(nf.Args))
		v.ArgLen = uint16(len(newArgs))
		nf.Args = append(nf.Args, newArgs...)
	}

	return nf
}

// isConstZeroOrig reports whether original ValueID is a compile-time zero constant.
func (rw *funcRewriter) isConstZeroOrig(vid mir.ValueID) bool {
	if int(vid) >= len(rw.orig.Values) {
		return false
	}
	v := &rw.orig.Values[vid]
	switch v.Op {
	case mir.OpConstNil:
		return true
	case mir.OpConstInt, mir.OpConstBool:
		return v.AuxInt == 0
	case mir.OpConstFloat:
		fv, err := strconv.ParseFloat(v.AuxSym, 64)
		return err == nil && fv == 0 && !math.Signbit(fv)
	case mir.OpConstString:
		return len(v.AuxSym) == 0
	case mir.OpConstComplex:
		re, im, ok := parseComplexSym(v.AuxSym)
		return ok && re == 0 && !math.Signbit(re) && im == 0 && !math.Signbit(im)
	case mir.OpPackTuple:
		args := rw.orig.ValueArgs(vid)
		for _, a := range args {
			if !rw.isConstZeroOrig(a) {
				return false
			}
		}
		return true
	}
	return false
}

// encodeConstVal serializes a compile-time constant original ValueID into little-endian bytes + relocs.
func (rw *funcRewriter) encodeConstVal(vid mir.ValueID, tid hir.TypeID, baseOff uint32, dst []byte, relocs *[]backend.GlobalReloc) bool {
	if int(vid) >= len(rw.orig.Values) {
		return false
	}
	v := &rw.orig.Values[vid]
	p := rw.l.physOf(tid)
	if int(baseOff)+int(p.size) > len(dst) {
		return false
	}
	switch v.Op {
	case mir.OpConstNil:
		return true
	case mir.OpConstBool:
		if v.AuxInt != 0 {
			dst[baseOff] = 1
		}
		return true
	case mir.OpConstInt:
		switch p.size {
		case 1:
			dst[baseOff] = byte(v.AuxInt)
		case 2:
			binary.LittleEndian.PutUint16(dst[baseOff:], uint16(v.AuxInt))
		case 4:
			binary.LittleEndian.PutUint32(dst[baseOff:], uint32(v.AuxInt))
		case 8:
			binary.LittleEndian.PutUint64(dst[baseOff:], uint64(v.AuxInt))
		default:
			return false
		}
		return true
	case mir.OpConstFloat:
		fv, err := strconv.ParseFloat(v.AuxSym, 64)
		if err != nil {
			return false
		}
		if p.size == 4 {
			binary.LittleEndian.PutUint32(dst[baseOff:], math.Float32bits(float32(fv)))
		} else if p.size == 8 {
			binary.LittleEndian.PutUint64(dst[baseOff:], math.Float64bits(fv))
		} else {
			return false
		}
		return true
	case mir.OpConstComplex:
		re, im, ok := parseComplexSym(v.AuxSym)
		if !ok {
			return false
		}
		if p.size == 8 {
			binary.LittleEndian.PutUint32(dst[baseOff:], math.Float32bits(float32(re)))
			binary.LittleEndian.PutUint32(dst[baseOff+4:], math.Float32bits(float32(im)))
		} else if p.size == 16 {
			binary.LittleEndian.PutUint64(dst[baseOff:], math.Float64bits(re))
			binary.LittleEndian.PutUint64(dst[baseOff+8:], math.Float64bits(im))
		} else {
			return false
		}
		return true
	case mir.OpConstString:
		strSym := rw.l.getOrMakeCStrGlobal(v.AuxSym, ".str.box")
		*relocs = append(*relocs, backend.GlobalReloc{
			Offset:    baseOff,
			Kind:      backend.RelocAbsPtr,
			TargetSym: strSym,
		})
		lenOff := baseOff + uint32(alignUp64(rw.l.ti.ptrSize, rw.l.ti.wordAlign()))
		if rw.l.ti.wordSize == 8 {
			binary.LittleEndian.PutUint64(dst[lenOff:], uint64(len(v.AuxSym)))
		} else {
			binary.LittleEndian.PutUint32(dst[lenOff:], uint32(len(v.AuxSym)))
		}
		return true
	case mir.OpPackTuple:
		td := rw.l.typeDesc(tid)
		if td == nil {
			return false
		}
		args := rw.orig.ValueArgs(vid)
		if td.Kind == hir.TypeStruct || td.Kind == hir.TypeTuple {
			offs := rw.l.structFieldOffsets(tid)
			if len(args) != len(td.Fields) || len(offs) != len(td.Fields) {
				return false
			}
			for i, a := range args {
				if !rw.encodeConstVal(a, td.Fields[i].Type, baseOff+uint32(offs[i]), dst, relocs) {
					return false
				}
			}
			return true
		}
		if td.Kind == hir.TypeArray {
			if int64(len(args)) != td.Len {
				return false
			}
			esz := uint32(rw.l.physOf(td.Elem).size)
			for i, a := range args {
				if !rw.encodeConstVal(a, td.Elem, baseOff+uint32(i)*esz, dst, relocs) {
					return false
				}
			}
			return true
		}
	}
	return false
}

func parseComplexSym(s string) (float64, float64, bool) {
	comma := strings.IndexByte(s, ',')
	if comma < 0 {
		return 0, 0, false
	}
	re, err1 := strconv.ParseFloat(s[:comma], 64)
	im, err2 := strconv.ParseFloat(s[comma+1:], 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return re, im, true
}

func isInitLikeSym(wfName string, decl *backend.FuncDecl) bool {
	return backend.IsInitLikeSym(wfName, decl)
}

func isPkgInitSymLocal(name string) bool {
	return backend.IsPkgInitSym(name)
}
