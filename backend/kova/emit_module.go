package kova

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/mir"
)

// AArch64 machine word for `br x21` (unconditional indirect branch to ctx(1)=x21).
const aarch64BrX21 uint64 = 0xD61F02A0

type moduleEmitter struct {
	unit     *backend.Unit
	optLevel backend.OptLevel
	tp       targetProps
	flat     []typeFlatInfo
	mod      *KirModule

	declBySym    map[string]*backend.FuncDecl
	declByGoName map[string]*backend.FuncDecl
	availExtSyms map[string]bool
	definedSyms  map[string]bool
	funcIdxBySym map[string]int
	protos       map[string]*funcProto

	dataIdxBySym map[string]int
	strBlobIdx   map[string]int
	gotBlobIdx   map[string]int

	rel32Patches []pendingRel32
	gotTargets   map[string]string
	indTramps    map[string]bool

	indTrampByKey  map[string]*funcProto
	invBridgeByKey map[string]*invokeBridge
	invBridgeSeq   int
	strSeq         int
	gotSeq         int
}

// EmitKBC translates a lowered Core-IR backend.Unit into a KIR module and
// encodes it to Kova's .kbc v1 binary format.
func EmitKBC(unit *backend.Unit) (*KirModule, []byte, error) {
	return EmitKBCWithOpts(unit, backend.OptO2)
}

// EmitKBCWithOpts translates a lowered Core-IR backend.Unit into a KIR module
// tuned for optLevel and encodes it to Kova's .kbc v1 binary format.
func EmitKBCWithOpts(unit *backend.Unit, optLevel backend.OptLevel) (*KirModule, []byte, error) {
	mod, raw, _, err := emitKBCWithMeta(unit, optLevel)
	return mod, raw, err
}

func emitKBCWithMeta(unit *backend.Unit, optLevel backend.OptLevel) (*KirModule, []byte, machoPatchMeta, error) {
	tp, err := computeTargetProps(unit.Target)
	if err != nil {
		return nil, nil, machoPatchMeta{}, err
	}
	e := newModuleEmitter(unit, tp, optLevel)
	if err := e.emitAll(); err != nil {
		return nil, nil, machoPatchMeta{}, err
	}
	meta := machoPatchMeta{
		Rel32:      e.rel32Patches,
		GotTargets: e.gotTargets,
		IndTramps:  e.indTramps,
	}
	return e.mod, EncodeKBC(e.mod), meta, nil
}

func newModuleEmitter(unit *backend.Unit, tp targetProps, optLevel backend.OptLevel) *moduleEmitter {
	modName := unit.PkgPath
	if modName == "" {
		modName = "llgo2_unit"
	}
	e := &moduleEmitter{
		unit:          unit,
		optLevel:      optLevel,
		tp:            tp,
		flat:          computeTypeFlatTable(unit.Types, unit.TypeGC, tp),
		mod:           &KirModule{Name: modName},
		declBySym:     make(map[string]*backend.FuncDecl, len(unit.Decls)),
		declByGoName:  make(map[string]*backend.FuncDecl, len(unit.Decls)),
		availExtSyms:  make(map[string]bool),
		definedSyms:   make(map[string]bool, len(unit.Funcs)),
		funcIdxBySym:  make(map[string]int, len(unit.Decls)+len(unit.Funcs)+32),
		protos:        make(map[string]*funcProto, len(unit.Decls)+len(unit.Funcs)+32),
		dataIdxBySym:  make(map[string]int, len(unit.Globals)+32),
		strBlobIdx:    make(map[string]int),
		gotBlobIdx:    make(map[string]int),
		indTrampByKey:  make(map[string]*funcProto),
		invBridgeByKey: make(map[string]*invokeBridge),
	}
	for _, fn := range unit.Funcs {
		if fn != nil {
			e.definedSyms[fn.Name] = true
		}
	}
	for i := range unit.Decls {
		d := &unit.Decls[i]
		if d.AvailableExternally {
			e.availExtSyms[d.Sym] = true
		}
		if prev, ok := e.declBySym[d.Sym]; !ok || (prev.IsExternal && !d.IsExternal) {
			e.declBySym[d.Sym] = d
		}
		if d.GoName != "" {
			if _, ok := e.declByGoName[d.GoName]; !ok {
				e.declByGoName[d.GoName] = d
			}
		}
	}
	return e
}

func (e *moduleEmitter) emitAll() error {
	// 1. Pre-register all defined globals (DataBlobs). External globals are
	//    resolved through synthetic local GOT rodata slots on demand.
	for i := range e.unit.Globals {
		g := &e.unit.Globals[i]
		if g.IsExternal {
			continue
		}
		if _, dup := e.dataIdxBySym[g.Sym]; dup {
			continue
		}
		if _, err := e.emitDefinedGlobal(g); err != nil {
			return err
		}
	}

	// 2. Pre-create KirFunc slots for every defined function so forward
	//    calls and OP_SYM_ADDR references resolve to stable indices.
	//    Skip AvailableExternally inline-only bodies so they are declared as
	//    extern and never collide with the canonical strong definition on Mach-O.
	for _, fn := range e.unit.Funcs {
		if fn == nil {
			continue
		}
		if _, dup := e.funcIdxBySym[fn.Name]; dup {
			continue
		}
		decl := e.declBySym[fn.Name]
		if e.availExtSyms[fn.Name] || (decl != nil && decl.AvailableExternally) {
			delete(e.definedSyms, fn.Name)
			continue
		}
		fp := e.buildFuncProtoForDef(fn, decl)
		e.protos[fn.Name] = fp
		kf := &KirFunc{
			Name:            fp.Sym,
			CC:              fp.CC,
			IsExtern:        false,
			ParamTys:        fp.KirParamTys,
			RetTys:          fp.KirRetTys,
			SymFlags:        fp.SymFlags,
			ParamAttrs:      fp.KirParamAttrs,
			RetAttrs:        fp.KirRetAttrs,
			FixedParamCount: fp.FixedParamCount,
		}
		idx := len(e.mod.Funcs)
		e.mod.Funcs = append(e.mod.Funcs, kf)
		e.funcIdxBySym[fn.Name] = idx
		fp.KirFuncIdx = idx
	}

	// 3. Emit bodies for all defined functions.
	emitted := make(map[string]bool, len(e.unit.Funcs))
	for _, fn := range e.unit.Funcs {
		if fn == nil || emitted[fn.Name] {
			continue
		}
		decl := e.declBySym[fn.Name]
		if e.availExtSyms[fn.Name] || (decl != nil && decl.AvailableExternally) {
			continue
		}
		emitted[fn.Name] = true
		if err := e.emitFunctionBody(fn, decl); err != nil {
			return err
		}
	}

	// 4. Ensure every DataBlob relocation target (both RelocAbsPtr and Mach-O
	//    RelocRel32) exists in KirModule so Kova places it into the object's
	//    symbol table. For Mach-O RelocRel32 blobs/bases/targets that are local
	//    DataRodata, also set SymVisHidden (while keeping SymLinkLocal) so Kova
	//    emits `_<name>` local N_SECT atom boundaries under MH_SUBSECTIONS_VIA_SYMBOLS.
	for i := 0; i < len(e.mod.DataBlobs); i++ {
		db := e.mod.DataBlobs[i]
		for _, rel := range db.Relocs {
			e.ensureRelocTargetSym(rel.TargetSym)
		}
	}
	for _, p := range e.rel32Patches {
		e.ensureRelocTargetSym(p.TargetSym)
		e.ensureRelocTargetSym(p.BaseSym)
		if e.tp.isMachO {
			for _, sym := range []string{p.BlobSym, p.BaseSym, p.TargetSym} {
				if idx, ok := e.dataIdxBySym[sym]; ok {
					db := e.mod.DataBlobs[idx]
					if db.Kind == DataRodata && (db.SymFlags&SymLinkLocal) != 0 {
						db.SymFlags |= SymVisHidden
					}
				}
			}
		}
	}

	return nil
}

func (e *moduleEmitter) emitDefinedGlobal(g *backend.GlobalDecl) (int, error) {
	var totalSize int64
	if g.Type != 0 {
		totalSize = e.flatOf(g.Type).Size
	}
	if int64(len(g.InitBytes)) > totalSize {
		totalSize = int64(len(g.InitBytes))
	}
	if totalSize == 0 {
		// Avoid zero-size symbol aliasing in Mach-O/ELF object writers.
		totalSize = 1
	}

	align := uint16(g.Align)
	if align == 0 && g.Type != 0 {
		al := e.flatOf(g.Type).Align
		if al > 0 && al <= 4096 {
			align = uint16(al)
		}
	}
	if align == 0 {
		align = 1
	}

	// Determine whether initializer is all-zero.
	allZero := len(g.InitRelocs) == 0
	if allZero {
		for _, b := range g.InitBytes {
			if b != 0 {
				allZero = false
				break
			}
		}
	}

	var kind uint8
	var dataBytes []byte
	var bssSize uint32
	var relocs []KirDataReloc

	if allZero && !g.ReadOnly {
		kind = DataBss
		bssSize = uint32(totalSize)
	} else {
		hasAbsReloc := false
		for _, rel := range g.InitRelocs {
			if rel.Kind != backend.RelocRel32 {
				hasAbsReloc = true
				break
			}
		}
		// Kova Wave 15A+ automatically splits relocation-bearing DataRodata blobs
		// into Mach-O __DATA_CONST,__const. Blobs whose only relocations are
		// link-time Mach-O RelocRel32 stay in __TEXT,__const (zero dyld fixups!).
		// Keep GlobalExternal abs-reloc-bearing globals in DataRW on Mach-O so we
		// don't set SymUsed (SECT_NO_DEAD_STRIP) on __DATA_CONST,__const.
		if g.ReadOnly && (!e.tp.isMachO || !hasAbsReloc || g.Linkage != backend.GlobalExternal) {
			kind = DataRodata
		} else {
			kind = DataRW
		}
		dataBytes = make([]byte, totalSize)
		copy(dataBytes, g.InitBytes)

		if len(g.InitRelocs) > 0 {
			sorted := append([]backend.GlobalReloc(nil), g.InitRelocs...)
			sort.Slice(sorted, func(i, j int) bool { return sorted[i].Offset < sorted[j].Offset })
			for _, rel := range sorted {
				targetSym := rel.TargetSym
				addend := rel.Addend
				if rel.TargetStr != "" {
					strIdx := e.internStringBlob(rel.TargetStr)
					targetSym = e.mod.DataBlobs[strIdx].Name
					addend = 0
				}
				if targetSym == "" {
					continue
				}
				if rel.Kind == backend.RelocRel32 {
					if !e.tp.isMachO {
						return -1, fmt.Errorf("kova: unsupported RelocRel32 on non-Mach-O target in global %s at offset %d", g.Sym, rel.Offset)
					}
					if int(rel.Offset)+4 > len(dataBytes) {
						return -1, fmt.Errorf("kova: RelocRel32 offset %d out of bounds for global %s (%d bytes)", rel.Offset, g.Sym, len(dataBytes))
					}
					baseSym := rel.RelBaseSym
					if baseSym == "" {
						baseSym = g.Sym
					}
					delta := int32(addend - rel.RelBaseAddend)
					binary.LittleEndian.PutUint32(dataBytes[rel.Offset:rel.Offset+4], uint32(delta))
					e.rel32Patches = append(e.rel32Patches, pendingRel32{
						BlobSym:      g.Sym,
						Offset:       rel.Offset,
						TargetSym:    targetSym,
						BaseSym:      baseSym,
						TargetAddend: addend,
						BaseAddend:   rel.RelBaseAddend,
					})
					continue
				}
				// On Mach-O, ARM64_RELOC_UNSIGNED / X86_64_RELOC_UNSIGNED reads the
				// addend directly from the in-place 8-byte slot in section bytes.
				// On ELF RELA, elf.taut uses dr.Addend. Writing the in-place addend
				// on Mach-O (and keeping dr.Addend on KirDataReloc) satisfies both.
				if e.tp.isMachO && addend != 0 && int(rel.Offset)+int(e.tp.ptrSize) <= len(dataBytes) {
					if e.tp.ptrSize == 8 {
						binary.LittleEndian.PutUint64(dataBytes[rel.Offset:rel.Offset+8], uint64(addend))
					} else {
						binary.LittleEndian.PutUint32(dataBytes[rel.Offset:rel.Offset+4], uint32(addend))
					}
				}
				relocs = append(relocs, KirDataReloc{
					Offset:    rel.Offset,
					TargetSym: targetSym,
					Addend:    addend,
				})
			}
		}
	}

	var sflags uint32
	if g.CoalesceLink && allZero {
		sflags |= SymLinkWeak
	} else {
		switch g.Linkage {
		case backend.GlobalInternal, backend.GlobalPrivate:
			sflags |= SymLinkLocal
		case backend.GlobalLinkOnceODR:
			sflags |= SymLinkWeak
		case backend.GlobalExternal:
			// Mach-O emitter marks rodata blobs as local (`l_ro_<name>`) unless
			// WEAK/COMMON/HIDDEN/USED is set (kova/backend/obj/macho.taut:598).
			// Mark exported Rodata with SymUsed so it receives external `_<name>`.
			if kind == DataRodata {
				sflags |= SymUsed
			}
		}
	}
	if g.Hidden {
		sflags |= SymVisHidden
	}

	idx := len(e.mod.DataBlobs)
	e.mod.DataBlobs = append(e.mod.DataBlobs, &KirDataBlob{
		Name:     g.Sym,
		Kind:     kind,
		Align:    align,
		Bytes:    dataBytes,
		BssSize:  bssSize,
		Relocs:   relocs,
		SymFlags: sflags,
	})
	e.dataIdxBySym[g.Sym] = idx
	return idx, nil
}

func (e *moduleEmitter) internStringBlob(s string) int {
	if idx, ok := e.strBlobIdx[s]; ok {
		return idx
	}
	e.strSeq++
	name := fmt.Sprintf("__kova_str_%d", e.strSeq)
	b := make([]byte, len(s)+1)
	copy(b, s)
	idx := len(e.mod.DataBlobs)
	e.mod.DataBlobs = append(e.mod.DataBlobs, &KirDataBlob{
		Name:     name,
		Kind:     DataRodata,
		Align:    1,
		Bytes:    b,
		SymFlags: SymLinkLocal,
	})
	e.dataIdxBySym[name] = idx
	e.strBlobIdx[s] = idx
	return idx
}

// ensureRelocTargetSym guarantees sym is present in Kova's symbol table
// (defined func, defined data blob, or extern KirFunc).
func (e *moduleEmitter) ensureRelocTargetSym(sym string) {
	if sym == "" {
		return
	}
	if _, ok := e.funcIdxBySym[sym]; ok {
		return
	}
	if _, ok := e.dataIdxBySym[sym]; ok {
		return
	}
	// Declare an extern KirFunc stub so Kova emits sym into em.extern_syms.
	if e.declBySym[sym] != nil {
		e.getOrDeclareProto(sym)
		return
	}
	if _, isRT := runtimeSigTable[sym]; isRT {
		e.getOrDeclareProto(sym)
		return
	}
	kf := &KirFunc{
		Name:            sym,
		CC:              CCC,
		IsExtern:        true,
		FixedParamCount: -1,
	}
	idx := len(e.mod.Funcs)
	e.mod.Funcs = append(e.mod.Funcs, kf)
	e.funcIdxBySym[sym] = idx
}

// internGOTSlot creates a local 8-byte rodata pointer cell relocated to targetSym,
// allowing code to load the address of any external global or external function.
// On Darwin ARM64, patchMachOObject rewrites provably-dead slot loads into native
// GOT_LOAD_PAGE21 / GOT_LOAD_PAGEOFF12; marking the slot SymLinkLocal|SymVisHidden
// on Mach-O gives it an independent `_` atom boundary so ld64 -dead_strip removes
// every unreferenced slot completely.
func (e *moduleEmitter) internGOTSlot(targetSym string) int {
	if idx, ok := e.gotBlobIdx[targetSym]; ok {
		return idx
	}
	e.ensureRelocTargetSym(targetSym)
	e.gotSeq++
	name := fmt.Sprintf("__kova_got_%d", e.gotSeq)
	cell := make([]byte, e.tp.ptrSize)
	kind := DataRodata
	sflags := SymLinkLocal
	if e.tp.isMachO {
		sflags |= SymVisHidden
		if e.gotTargets == nil {
			e.gotTargets = make(map[string]string)
		}
		e.gotTargets[name] = targetSym
	}
	idx := len(e.mod.DataBlobs)
	e.mod.DataBlobs = append(e.mod.DataBlobs, &KirDataBlob{
		Name:     name,
		Kind:     kind,
		Align:    uint16(e.tp.ptrSize),
		Bytes:    cell,
		Relocs:   []KirDataReloc{{Offset: 0, TargetSym: targetSym, Addend: 0}},
		SymFlags: sflags,
	})
	e.dataIdxBySym[name] = idx
	e.gotBlobIdx[targetSym] = idx
	return idx
}

func (e *moduleEmitter) buildFuncProtoForDef(fn *mir.Func, d *backend.FuncDecl) *funcProto {
	if d != nil {
		return e.buildProtoFromDecl(d, false)
	}
	// Standalone MIR test without FuncDecl.
	fake := &backend.FuncDecl{
		Sym:         fn.Name,
		ParamTypes:  fn.ParamTypes,
		ResultTypes: fn.ResultTypes,
		CallConv:    cabi.CallConvGo,
	}
	return e.buildProtoFromDecl(fake, false)
}

func (e *moduleEmitter) buildProtoFromDecl(d *backend.FuncDecl, isExtern bool) *funcProto {
	fp := &funcProto{
		Sym:             d.Sym,
		CC:              e.kirCallConv(d.CallConv),
		FixedParamCount: -1,
		Variadic:        d.VariadicC,
		NoUnwind:        d.NoUnwind,
		HasClosureEnv:   d.HasClosureEnv,
		OrigRetTids:     d.ResultTypes,
	}

	if d.CSRetType != 0 {
		fp.CSRet = true
	}

	// Compute return layout.
	if !fp.CSRet && len(d.ResultTypes) > 0 {
		leaves, fOff, fRng, rSz, rAl, useSRet := e.flattenResults(d.ResultTypes)
		fp.RetLeaves = leaves
		fp.RetFieldOff = fOff
		fp.RetFieldRng = fRng
		fp.RetSize = rSz
		fp.RetAlign = rAl
		fp.GoSRet = useSRet
		if !useSRet {
			for _, lf := range leaves {
				fp.KirRetTys = append(fp.KirRetTys, lf.Ty)
			}
		}
	}

	// Build KIR parameters & attributes.
	hasAnyAttr := false
	if fp.GoSRet {
		fp.KirParamTys = append(fp.KirParamTys, TyPtrAs0)
		fp.KirParamAttrs = append(fp.KirParamAttrs, PAttrNoAlias)
		hasAnyAttr = true
	}

	fp.Params = make([]paramSlotDesc, len(d.ParamTypes))
	for i, pt := range d.ParamTypes {
		isEnv := i == 0 && d.HasClosureEnv && e.tp.useSwiftSelf
		isByVal := i < len(d.CByValTypes) && d.CByValTypes[i] != 0
		isGoInd := !isEnv && !isByVal && d.CallConv == cabi.CallConvGo && e.goTypeUsesIndirectParam(pt)

		desc := paramSlotDesc{
			KirStart: len(fp.KirParamTys),
			Tid:      pt,
		}
		if isEnv {
			desc.KirCount = 1
			desc.Leaves = []flatLeaf{{Offset: 0, Ty: TyPtrAs0}}
			fp.KirParamTys = append(fp.KirParamTys, TyPtrAs0)
			fp.KirParamAttrs = append(fp.KirParamAttrs, makeCtxAttr(0))
			hasAnyAttr = true
		} else if isByVal {
			desc.KirCount = 1
			desc.Leaves = []flatLeaf{{Offset: 0, Ty: TyPtrAs0}}
			bsz := uint32(e.flatOf(d.CByValTypes[i]).Size)
			fp.KirParamTys = append(fp.KirParamTys, TyPtrAs0)
			fp.KirParamAttrs = append(fp.KirParamAttrs, makeByValAttr(bsz))
			hasAnyAttr = true
		} else if isGoInd {
			desc.Indirect = true
			desc.KirCount = 1
			desc.Leaves = e.flatOf(pt).Leaves
			fp.KirParamTys = append(fp.KirParamTys, TyPtrAs0)
			fp.KirParamAttrs = append(fp.KirParamAttrs, PAttrNone)
		} else {
			fi := e.flatOf(pt)
			desc.Leaves = fi.Leaves
			desc.KirCount = len(fi.Leaves)
			for _, lf := range fi.Leaves {
				fp.KirParamTys = append(fp.KirParamTys, lf.Ty)
				fp.KirParamAttrs = append(fp.KirParamAttrs, PAttrNone)
			}
		}
		fp.Params[i] = desc
	}
	if !hasAnyAttr {
		fp.KirParamAttrs = nil
	}
	if d.VariadicC {
		fp.FixedParamCount = int32(len(fp.KirParamTys))
	}

	// Symbol flags (linkage, visibility, ctors, inline hints).
	if !isExtern {
		switch {
		case d.Internal:
			fp.SymFlags |= SymLinkLocal
		case d.AvailableExternally || d.Weak || d.LinkOnceODR || backend.IsLinkOnceSym(d.Sym):
			fp.SymFlags |= SymLinkWeak
		}
		if d.Hidden {
			fp.SymFlags |= SymVisHidden
		}
		if d.NoInline {
			fp.SymFlags |= SymNoInline
		}
		if d.CtorPriority != 0 {
			fp.SymFlags |= SymInitCtor
		}
	}

	// Overlay known runtime calling conventions (preserve_all / preserve_most /
	// returns_twice / noUnwind). Kova Wave 15A+ aligns preserve_most/preserve_all
	// clobber sets with Clang on AArch64 and x86_64.
	if spec, ok := runtimeSigTable[d.Sym]; ok {
		if e.tp.usePreserveMost {
			if spec.preserveAll {
				fp.SymFlags |= SymPreserveAll
			} else if spec.preserveMost {
				fp.SymFlags |= SymPreserveMost
			}
		}
		if spec.returnsTwice {
			fp.SymFlags |= SymReturnsTwice
			fp.ReturnsTwice = true
		}
		if spec.noUnwind {
			fp.NoUnwind = true
		}
	}
	return fp
}

func (e *moduleEmitter) getOrDeclareProto(sym string) *funcProto {
	if fp, ok := e.protos[sym]; ok {
		return fp
	}
	if d, ok := e.declBySym[sym]; ok {
		fp := e.buildProtoFromDecl(d, true)
		e.registerExternProto(fp)
		return fp
	}
	if d, ok := e.declByGoName[sym]; ok {
		if fp, ok2 := e.protos[d.Sym]; ok2 {
			e.protos[sym] = fp
			return fp
		}
		fp := e.buildProtoFromDecl(d, true)
		e.registerExternProto(fp)
		e.protos[sym] = fp
		return fp
	}
	if spec, ok := runtimeSigTable[sym]; ok {
		fp := e.buildRuntimeProto(sym, spec)
		e.registerExternProto(fp)
		return fp
	}
	return nil
}

func (e *moduleEmitter) buildRuntimeProto(sym string, spec runtimeSigSpec) *funcProto {
	decodeChar := func(ch byte) (uint16, bool) {
		switch ch {
		case 'v':
			return TyVoid, false
		case 'b':
			return TyI1, true
		case 'c':
			return TyI8, true
		case 'i':
			return TyI32, true
		case 'q':
			return TyI64, true
		case 'd':
			return TyF64, true
		case 'p':
			return TyPtrAs0, true
		default:
			return TyI64, true
		}
	}
	fp := &funcProto{
		Sym:             sym,
		CC:              e.kirCallConv(cabi.CallConvC),
		FixedParamCount: -1,
		NoUnwind:        spec.noUnwind,
		ReturnsTwice:    spec.returnsTwice,
	}
	if e.tp.usePreserveMost {
		if spec.preserveAll {
			fp.SymFlags |= SymPreserveAll
		} else if spec.preserveMost {
			fp.SymFlags |= SymPreserveMost
		}
	}
	if spec.returnsTwice {
		fp.SymFlags |= SymReturnsTwice
	}
	if len(spec.sig) > 0 {
		if rty, hasRet := decodeChar(spec.sig[0]); hasRet {
			fp.KirRetTys = []uint16{rty}
			fp.RetLeaves = []flatLeaf{{Offset: 0, Ty: rty}}
			fp.RetSize = tyByteSize(rty, e.tp.ptrSize)
			fp.RetAlign = fp.RetSize
		}
		for i := 1; i < len(spec.sig); i++ {
			ch := spec.sig[i]
			if ch == '*' {
				fp.Variadic = true
				fp.FixedParamCount = int32(len(fp.KirParamTys))
				break
			}
			pty, ok := decodeChar(ch)
			if !ok {
				continue
			}
			desc := paramSlotDesc{
				KirStart: len(fp.KirParamTys),
				KirCount: 1,
				Leaves:   []flatLeaf{{Offset: 0, Ty: pty}},
			}
			fp.Params = append(fp.Params, desc)
			fp.KirParamTys = append(fp.KirParamTys, pty)
		}
	}
	return fp
}

func (e *moduleEmitter) registerExternProto(fp *funcProto) {
	if idx, exists := e.funcIdxBySym[fp.Sym]; exists {
		// Upgrade stub extern func signature if it was previously created as a
		// bare reloc target stub.
		kf := e.mod.Funcs[idx]
		if kf.IsExtern && len(kf.ParamTys) == 0 && len(kf.RetTys) == 0 {
			kf.CC = fp.CC
			kf.ParamTys = fp.KirParamTys
			kf.RetTys = fp.KirRetTys
			kf.SymFlags = fp.SymFlags
			kf.ParamAttrs = fp.KirParamAttrs
			kf.RetAttrs = fp.KirRetAttrs
			kf.FixedParamCount = fp.FixedParamCount
		}
		fp.KirFuncIdx = idx
		e.protos[fp.Sym] = fp
		return
	}
	kf := &KirFunc{
		Name:            fp.Sym,
		CC:              fp.CC,
		IsExtern:        true,
		ParamTys:        fp.KirParamTys,
		RetTys:          fp.KirRetTys,
		SymFlags:        fp.SymFlags,
		ParamAttrs:      fp.KirParamAttrs,
		RetAttrs:        fp.KirRetAttrs,
		FixedParamCount: fp.FixedParamCount,
	}
	idx := len(e.mod.Funcs)
	e.mod.Funcs = append(e.mod.Funcs, kf)
	e.funcIdxBySym[fp.Sym] = idx
	fp.KirFuncIdx = idx
	e.protos[fp.Sym] = fp
}

// getOrCreateIndirectTrampoline creates a 1-instruction local naked AArch64
// trampoline (`br x21`) for an indirect / closure call signature.
//
// Because callers invoke this trampoline via direct OP_CALL or OP_INVOKE:
//   - closure .env rides in ctx(0) (x20 = swiftself) with zero shifts
//   - target fnPtr rides in ctx(1) (x21) with zero shifts
//   - all user GPR/FPR/stack arguments remain in exact AAPCS64 slots
//   - multi-value returns work natively via OP_RET_VAL (x0..x7 / d0..d3)
//   - DWARF EH OP_INVOKE unwinds straight through `br x21` to caller landingpad!
func (e *moduleEmitter) getOrCreateIndirectTrampoline(hasEnv bool, paramTys, retTys []uint16) *funcProto {
	var kb strings.Builder
	if hasEnv {
		kb.WriteByte('C')
	} else {
		kb.WriteByte('I')
	}
	kb.WriteByte('(')
	for i, pt := range paramTys {
		if i > 0 {
			kb.WriteByte(',')
		}
		fmt.Fprintf(&kb, "%d", pt)
	}
	kb.WriteString(")->(")
	for i, rt := range retTys {
		if i > 0 {
			kb.WriteByte(',')
		}
		fmt.Fprintf(&kb, "%d", rt)
	}
	kb.WriteByte(')')
	key := kb.String()
	if fp, ok := e.indTrampByKey[key]; ok {
		return fp
	}

	name := fmt.Sprintf("__kova_ind_%d", len(e.indTrampByKey))
	var fullParams []uint16
	var fullAttrs []uint32
	if hasEnv {
		fullParams = append(fullParams, TyPtrAs0)
		fullAttrs = append(fullAttrs, makeCtxAttr(0))
	}
	fullParams = append(fullParams, TyPtrAs0)
	fullAttrs = append(fullAttrs, makeCtxAttr(1))
	for _, pt := range paramTys {
		fullParams = append(fullParams, pt)
		fullAttrs = append(fullAttrs, PAttrNone)
	}

	// Work around Kova 1.3.4 regalloc missing callee.param_attrs ctx(k) in
	// fixed_occ_reg: append trailing ctx(k) markers to RetAttrs after
	// max(1, len(retTys)) leading PAttrNone entries so return 0..N-1 keep
	// standard x0..x7/d0..d7 registers while Kova marks x20/x21 clobbered
	// at every call site and saves them in the caller's prologue.
	leadZeros := len(retTys)
	if leadZeros == 0 {
		leadZeros = 1
	}
	retAttrs := make([]uint32, leadZeros, leadZeros+2)
	if hasEnv {
		retAttrs = append(retAttrs, makeCtxAttr(0))
	}
	retAttrs = append(retAttrs, makeCtxAttr(1))

	kf := &KirFunc{
		Name:            name,
		CC:              e.kirCallConv(cabi.CallConvGo),
		IsExtern:        false,
		ParamTys:        fullParams,
		RetTys:          append([]uint16(nil), retTys...),
		SymFlags:        SymLinkLocal | SymNaked | SymNoInline,
		ParamAttrs:      fullAttrs,
		RetAttrs:        retAttrs,
		FixedParamCount: -1,
	}

	// Single block bb0: OP_PARAMs + const(aarch64BrX21) + intrin.asm_word + unreachable.
	// Work around Kova 1.3.4 Bug K6: when stack parameters (>8 GPRs or >8 FPRs)
	// exist in a SYM_NAKED function, Kova's isel still emits `ldr` for every
	// stack OP_PARAM; if register params (x0..x7 / d0..d7) have zero uses,
	// regalloc treats them as dead and clobbers x0..x7 with stack-param loads
	// before `br x21`! Pinning all register-passed params alive via unreachable
	// volatile stores AFTER `br x21` prevents regalloc from clobbering x0..x7,
	// d0..d7, x20, or x21 while adding zero executed instructions after `br x21`.
	var regParamIdx []int32
	gprUsed, fprUsed := 0, 0
	for i, pt := range fullParams {
		kf.Insts = append(kf.Insts, makeInst(OpParam, FlagNone, pt, uint16(i), 0, 0))
		if i < len(fullAttrs) && (fullAttrs[i]&PAttrHasCtx) != 0 {
			regParamIdx = append(regParamIdx, int32(i))
		} else if isFloatTy(pt) {
			if fprUsed < 8 {
				regParamIdx = append(regParamIdx, int32(i))
			}
			fprUsed++
		} else {
			if gprUsed < 8 {
				regParamIdx = append(regParamIdx, int32(i))
			}
			gprUsed++
		}
	}
	cIdx := int32(len(kf.Consts))
	kf.Consts = append(kf.Consts, aarch64BrX21)
	vWord := int32(len(kf.Insts))
	kf.Insts = append(kf.Insts, makeInst(OpConstInt, FlagNone, TyI64, 0, cIdx, 0))
	poolStart := int32(len(kf.ArgPool))
	kf.ArgPool = append(kf.ArgPool, vWord)
	kf.Insts = append(kf.Insts, makeInst(OpIntrin, FlagNone, TyVoid, IntrinAsmWord, poolStart, 1))
	// Work around Kova 1.3.4 Bug K7: opt/infer_attrs.taut does not treat
	// SYM_NAKED or INTRIN_ASM_WORD as mutating memory, so without an explicit
	// OP_BARRIER here Kova marks every @__kova_ind_* trampoline FLAG_READONLY
	// and forwards caller stores across closure/interface calls!
	kf.Insts = append(kf.Insts, makeInst(OpBarrier, FlagNone, TyVoid, ScopeSystem, 0, 0))
	if gprUsed > 8 || fprUsed > 8 {
		zIdx := int32(len(kf.Consts))
		kf.Consts = append(kf.Consts, 0)
		vZero := int32(len(kf.Insts))
		kf.Insts = append(kf.Insts, makeInst(OpConstInt, FlagNone, TyI64, 0, zIdx, 0))
		vNull := int32(len(kf.Insts))
		kf.Insts = append(kf.Insts, makeInst(OpBitcast, FlagNone, TyPtrAs0, 0, vZero, 0))
		for _, pid := range regParamIdx {
			al := uint16(tyByteSize(fullParams[pid], e.tp.ptrSize))
			if al == 0 {
				al = 1
			}
			kf.Insts = append(kf.Insts, makeInst(OpStore, FlagVolatile, TyVoid, al, vNull, pid))
		}
	}
	kf.Insts = append(kf.Insts, makeInst(OpUnreachable, FlagNone, TyVoid, 0, 0, 0))
	kf.Blocks = []KirBlock{{
		InstStart:  0,
		InstCount:  uint32(len(kf.Insts)),
		ParamCount: uint32(len(fullParams)),
	}}

	idx := len(e.mod.Funcs)
	e.mod.Funcs = append(e.mod.Funcs, kf)
	e.funcIdxBySym[name] = idx
	fp := &funcProto{
		Sym:             name,
		CC:              kf.CC,
		SymFlags:        kf.SymFlags,
		KirFuncIdx:      idx,
		KirParamTys:     fullParams,
		KirParamAttrs:   fullAttrs,
		KirRetTys:       kf.RetTys,
		FixedParamCount: -1,
	}
	e.protos[name] = fp
	e.indTrampByKey[key] = fp
	if e.tp.isMachO && e.tp.isAArch64 {
		if e.indTramps == nil {
			e.indTramps = make(map[string]bool)
		}
		e.indTramps[name] = true
	}
	return fp
}

// hasCtxParamAttr reports whether any parameter attribute binds a ctx(k) register.
func hasCtxParamAttr(attrs []uint32) bool {
	for _, a := range attrs {
		if (a & PAttrHasCtx) != 0 {
			return true
		}
	}
	return false
}

type invokeBridge struct {
	proto    *funcProto
	argOffs  []int64
	packSize int64
	packAl   int64
}

// getOrCreateInvokeBridge synthesizes (and caches) a tiny local noinline
// wrapper for an OP_INVOKE call that takes only OP_STACK_SLOT pointer args:
//   - `(ptr %pack) -> ()` or `(ptr %pack) -> (R0)` when len(RetTys) <= 1
//   - `(ptr %out, ptr %pack) -> ()` when len(RetTys) > 1
//
// This cleanly solves three Kova 1.3.4 OP_INVOKE constraints in one place:
//   1. OP_RET_VAL only accepts OP_CALL (not OP_INVOKE) for multi-return callees.
//   2. Kova 1.3.4 omits M_INVOKE from prologue ctx(k) callee-save discovery.
//   3. Pre-1.3.5 Kova binaries (before isel_invoke_inc_uses) omitted OP_INVOKE
//      operands from isel_fusion total_uses, dropping fused OP_CONST_INT args;
//      packing args into an OP_STACK_SLOT via OP_STORE guarantees total_uses is
//      counted and OP_INVOKE only receives OP_STACK_SLOT pointers.
func (e *moduleEmitter) getOrCreateInvokeBridge(callee *funcProto, retLeaves []flatLeaf) *invokeBridge {
	var kb strings.Builder
	fmt.Fprintf(&kb, "%d|", callee.KirFuncIdx)
	if len(callee.KirRetTys) > 1 {
		for _, lf := range retLeaves {
			fmt.Fprintf(&kb, "%d:%d,", lf.Offset, lf.Ty)
		}
	}
	key := kb.String()
	if existing, ok := e.invBridgeByKey[key]; ok {
		return existing
	}

	e.invBridgeSeq++
	name := fmt.Sprintf("__kova_inv_%d", e.invBridgeSeq)

	// Compute packed argument layout inside %pack.
	argOffs := make([]int64, len(callee.KirParamTys))
	var off int64
	var maxAl int64 = 8
	for i, pt := range callee.KirParamTys {
		sz := tyByteSize(pt, e.tp.ptrSize)
		if sz <= 0 {
			sz = 8
		}
		al := sz
		if al > 16 {
			al = 16
		}
		if al > maxAl {
			maxAl = al
		}
		off = alignUp64(off, al)
		argOffs[i] = off
		off += sz
	}
	packSize := alignUp64(off, 8)
	if packSize == 0 {
		packSize = 8
	}

	nRets := len(callee.KirRetTys)
	useOut := nRets > 1
	var fullParams []uint16
	var fullAttrs []uint32
	packParamIdx := int32(0)
	if useOut {
		fullParams = []uint16{TyPtrAs0, TyPtrAs0}
		fullAttrs = []uint32{PAttrNoAlias, PAttrNoAlias}
		packParamIdx = 1
	} else {
		fullParams = []uint16{TyPtrAs0}
		fullAttrs = []uint32{PAttrNoAlias}
		packParamIdx = 0
	}

	var bridgeRetTys []uint16
	if nRets == 1 {
		bridgeRetTys = []uint16{callee.KirRetTys[0]}
	}

	kf := &KirFunc{
		Name:            name,
		CC:              callee.CC,
		IsExtern:        false,
		ParamTys:        fullParams,
		RetTys:          bridgeRetTys,
		SymFlags:        SymLinkLocal | SymNoInline,
		ParamAttrs:      fullAttrs,
		FixedParamCount: -1,
	}

	for i, pt := range fullParams {
		kf.Insts = append(kf.Insts, makeInst(OpParam, FlagNone, pt, uint16(i), 0, 0))
	}

	// Load each argument from %pack at argOffs[i].
	loadedArgs := make([]int32, len(callee.KirParamTys))
	for i, pt := range callee.KirParamTys {
		srcPtr := packParamIdx
		if argOffs[i] != 0 {
			ci := int32(len(kf.Consts))
			kf.Consts = append(kf.Consts, uint64(argOffs[i]))
			vOff := int32(len(kf.Insts))
			kf.Insts = append(kf.Insts, makeInst(OpConstInt, FlagNone, e.tp.ptrIntTy, 0, ci, 0))
			srcPtr = int32(len(kf.Insts))
			kf.Insts = append(kf.Insts, makeInst(OpPtrAdd, FlagNone, TyPtrAs0, 0, packParamIdx, vOff))
		}
		al := uint16(tyByteSize(pt, e.tp.ptrSize))
		if al == 0 {
			al = 1
		}
		lv := int32(len(kf.Insts))
		kf.Insts = append(kf.Insts, makeInst(OpLoad, FlagNone, pt, al, srcPtr, 0))
		loadedArgs[i] = lv
	}

	// Call @callee via OP_CALL.
	callPool := int32(len(kf.ArgPool))
	kf.ArgPool = append(kf.ArgPool, loadedArgs...)
	r0Ty := TyVoid
	if nRets > 0 {
		r0Ty = callee.KirRetTys[0]
	}
	callVid := int32(len(kf.Insts))
	kf.Insts = append(kf.Insts, makeInst(OpCall, FlagNone, r0Ty, uint16(callee.KirFuncIdx), callPool, int32(len(callee.KirParamTys))))

	if useOut {
		for j, rty := range callee.KirRetTys {
			rv := callVid
			if j > 0 {
				rv = int32(len(kf.Insts))
				kf.Insts = append(kf.Insts, makeInst(OpRetVal, FlagNone, rty, uint16(j), callVid, 0))
			}
			dstPtr := int32(0)
			var roff int64
			if j < len(retLeaves) {
				roff = retLeaves[j].Offset
			} else {
				roff = int64(j) * 8
			}
			if roff != 0 {
				ci := int32(len(kf.Consts))
				kf.Consts = append(kf.Consts, uint64(roff))
				vOff := int32(len(kf.Insts))
				kf.Insts = append(kf.Insts, makeInst(OpConstInt, FlagNone, e.tp.ptrIntTy, 0, ci, 0))
				dstPtr = int32(len(kf.Insts))
				kf.Insts = append(kf.Insts, makeInst(OpPtrAdd, FlagNone, TyPtrAs0, 0, 0, vOff))
			}
			al := uint16(tyByteSize(rty, e.tp.ptrSize))
			if al == 0 {
				al = 1
			}
			kf.Insts = append(kf.Insts, makeInst(OpStore, FlagNone, TyVoid, al, dstPtr, rv))
		}
		retPool := int32(len(kf.ArgPool))
		kf.Insts = append(kf.Insts, makeInst(OpRet, FlagNone, TyVoid, 0, retPool, 0))
	} else if nRets == 1 {
		retPool := int32(len(kf.ArgPool))
		kf.ArgPool = append(kf.ArgPool, callVid)
		kf.Insts = append(kf.Insts, makeInst(OpRet, FlagNone, TyVoid, 0, retPool, 1))
	} else {
		retPool := int32(len(kf.ArgPool))
		kf.Insts = append(kf.Insts, makeInst(OpRet, FlagNone, TyVoid, 0, retPool, 0))
	}

	kf.Blocks = []KirBlock{{
		InstStart:  0,
		InstCount:  uint32(len(kf.Insts)),
		ParamCount: uint32(len(fullParams)),
	}}

	idx := len(e.mod.Funcs)
	e.mod.Funcs = append(e.mod.Funcs, kf)
	e.funcIdxBySym[name] = idx
	fp := &funcProto{
		Sym:             name,
		CC:              kf.CC,
		SymFlags:        kf.SymFlags,
		KirFuncIdx:      idx,
		KirParamTys:     fullParams,
		KirParamAttrs:   fullAttrs,
		KirRetTys:       bridgeRetTys,
		FixedParamCount: -1,
	}
	e.protos[name] = fp
	ib := &invokeBridge{
		proto:    fp,
		argOffs:  argOffs,
		packSize: packSize,
		packAl:   maxAl,
	}
	e.invBridgeByKey[key] = ib
	return ib
}
