// Package wire implements the compact, zero-external-dep binary protocol used
// to transfer an entire Low-MIR compilation Unit across the Go <-> C++20 LLVM
// shim boundary in a single CGo call (1 CGo crossing per package).
package wire

import (
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// Magic and Version identify the Low-MIR wire format consumed by cshim_emit.cpp.
const (
	Magic   = "LL2MIR\x00\x11"
	Version = uint32(17)
)

// Target capability bits precomputed once in Go from target.Spec and consumed
// directly in C++ (synchronized with llgo2::TargetCaps in cshim_internal.h).
const (
	CapWasm           = target.CapWasm
	CapEmbedded       = target.CapEmbedded
	CapWindows        = target.CapWindows
	CapDarwin         = target.CapDarwin
	CapLinux          = target.CapLinux
	CapMachO          = target.CapMachO
	CapELF            = target.CapELF
	CapAArch64        = target.CapAArch64
	CapX86_64         = target.CapX86_64
	CapX86_32         = target.CapX86_32
	CapDwarfEH        = target.CapDwarfEH
	CapSysVAmd64      = target.CapSysVAmd64
	CapPreserveMostCC = target.CapPreserveMostCC
	CapNativeGoGC     = target.CapNativeGoGC
)

// Function declaration semantic classification bits precomputed once in Go
// from backend/symclass.go (synchronized with llgo2::DeclSemFlags in cshim_internal.h).
const (
	DeclSemNoSafepoint      uint8 = 1 << 0
	DeclSemThrowOnly        uint8 = 1 << 1
	DeclSemColdCallee       uint8 = 1 << 2
	DeclSemDefaultVis       uint8 = 1 << 3
	DeclSemCallerIntrospect uint8 = 1 << 4
)

// Defined-function classification bits precomputed once in Go and carried on
// each WireFunc (synchronized with llgo2::FuncFlags in cshim_internal.h).
const (
	FuncFlagStartupSec       uint32 = 1 << 0
	FuncFlagLinkOnceODR      uint32 = 1 << 1
	FuncFlagCoroEntryWrap    uint32 = 1 << 2
	FuncFlagCoroWrapper      uint32 = 1 << 3
	FuncFlagTailWrapper      uint32 = 1 << 4
	FuncFlagDeferFwdWrap     uint32 = 1 << 5
	FuncFlagIfaceWrapper     uint32 = 1 << 6
	FuncFlagPromotedIface    uint32 = 1 << 7
	FuncFlagHasUnsafe        uint32 = 1 << 8
	FuncFlagInlineHint       uint32 = 1 << 9
	FuncFlagHugeInit         uint32 = 1 << 10
	FuncFlagMedInit          uint32 = 1 << 11
	FuncFlagGiantSetjmp      uint32 = 1 << 12
	FuncFlagGiantSingleBB    uint32 = 1 << 13
	FuncFlagCoroHasDefer     uint32 = 1 << 14
	FuncFlagSkipTBAA         uint32 = 1 << 15
	FuncFlagTSanSkip         uint32 = 1 << 16
	FuncFlagTSanAtomicAsm    uint32 = 1 << 17
	FuncFlagTSanRelaxedLoads uint32 = 1 << 18
	FuncFlagTSanAcquireLoads uint32 = 1 << 19
	FuncFlagCallerIntrospect uint32 = 1 << 20
	FuncFlagDefaultVis       uint32 = 1 << 21
	FuncFlagHasFrameDbgVars  uint32 = 1 << 22
)

func computeTargetCaps(spec *target.Spec) uint32 {
	return spec.TargetCaps()
}

func computeFuncFlags(wfName string, decl *backend.FuncDecl, declSyms map[string]bool) uint32 {
	fnName := wfName
	isCoro := false
	isCoroResume := false
	if decl != nil {
		if decl.Sym != "" {
			fnName = decl.Sym
		}
		isCoro = decl.IsCoro
		isCoroResume = decl.IsCoroResume
	}
	var flags uint32
	if strings.HasSuffix(fnName, ".init") || strings.HasSuffix(fnName, ".init$coro") || strings.Contains(fnName, ".init.") ||
		(decl != nil && decl.StartupSection) {
		flags |= FuncFlagStartupSec
	}
	if (decl != nil && decl.LinkOnceODR) || backend.IsLinkOnceSym(fnName) {
		flags |= FuncFlagLinkOnceODR
	}
	isCoroEntry := !isCoro && !isCoroResume && declSyms[wfName+"$resume"]
	if isCoroEntry {
		flags |= FuncFlagCoroEntryWrap
	}
	if !isCoro && !isCoroResume && (isCoroEntry || declSyms[wfName+"$coro"]) {
		flags |= FuncFlagCoroWrapper
	}
	if isCoroEntry || isCoroResume ||
		strings.HasSuffix(fnName, "$iface") || strings.HasSuffix(fnName, "$thunk") ||
		strings.HasSuffix(fnName, "$bound") || strings.HasSuffix(fnName, "$tfn") ||
		strings.HasSuffix(fnName, "$cl") || strings.HasSuffix(fnName, "$gentry") {
		flags |= FuncFlagTailWrapper
	}
	if strings.Contains(wfName, ".defer$") ||
		strings.HasSuffix(wfName, "$thunk") ||
		strings.HasSuffix(wfName, "$bound") ||
		strings.HasSuffix(wfName, "$iface") {
		flags |= FuncFlagDeferFwdWrap
	}
	if strings.HasSuffix(wfName, "$iface") || strings.HasSuffix(fnName, "$iface") {
		flags |= FuncFlagIfaceWrapper
		if strings.Contains(wfName, "$prom$") {
			flags |= FuncFlagPromotedIface
		}
	}
	if decl != nil {
		if decl.HasUnsafeOp {
			flags |= FuncFlagHasUnsafe
		}
		if decl.InlineHint {
			flags |= FuncFlagInlineHint
		}
		if decl.HugeInit {
			flags |= FuncFlagHugeInit
		}
		if decl.MedInit {
			flags |= FuncFlagMedInit
		}
		if decl.GiantSetjmp {
			flags |= FuncFlagGiantSetjmp
		}
		if decl.GiantSingleBB {
			flags |= FuncFlagGiantSingleBB
		}
		if decl.CoroHasDefer {
			flags |= FuncFlagCoroHasDefer
		}
		if decl.HasCallerIntrospect {
			flags |= FuncFlagCallerIntrospect
		}
	}
	if backend.IsSkipTBAASym(fnName) {
		flags |= FuncFlagSkipTBAA
	}
	if backend.IsTSanSkipSym(fnName) {
		flags |= FuncFlagTSanSkip
	}
	if backend.IsTSanAtomicAsmSym(fnName) {
		flags |= FuncFlagTSanAtomicAsm
	}
	if backend.IsTSanRelaxedLoadsSym(fnName) {
		flags |= FuncFlagTSanRelaxedLoads
	}
	if backend.IsTSanAcquireLoadsSym(fnName) {
		flags |= FuncFlagTSanAcquireLoads
	}
	if backend.IsDefaultVisSym(fnName) ||
		(decl != nil && !decl.IsExternal && !decl.Internal &&
			(decl.LinkNamespace == directive.LinkC || decl.LinkNamespace == directive.LinkStdcall)) {
		flags |= FuncFlagDefaultVis
	}
	return flags
}

func computeDeclSemFlags(sym string) uint8 {
	var sf uint8
	if backend.IsNonSafepointRuntimeSym(sym) {
		sf |= DeclSemNoSafepoint
	}
	if backend.IsThrowOnlyRuntimeSym(sym) {
		sf |= DeclSemThrowOnly
	}
	if backend.IsColdCalleeSym(sym) {
		sf |= DeclSemColdCallee
	}
	if backend.IsDefaultVisSym(sym) {
		sf |= DeclSemDefaultVis
	}
	return sf
}

// Encode serializes unit into a flat, little-endian binary buffer optimized
// for sequential, zero-copy decoding in C++20.
func Encode(unit *backend.Unit) []byte {
	est := 256 + len(unit.Types)*32 + len(unit.Globals)*48 + len(unit.Decls)*48
	for _, fn := range unit.Funcs {
		if fn != nil {
			est += 64 + len(fn.Values)*40 + len(fn.Args)*4 + len(fn.Blocks)*32
		}
	}
	var w bytes.Buffer
	w.Grow(est)
	w.WriteString(Magic)
	writeU32(&w, Version)
	writeStr(&w, unit.PkgPath)
	writeStr(&w, unit.Target.Triple)
	writeU32(&w, uint32(unit.Target.PointerSize))
	writeU32(&w, uint32(unit.Target.GoWordSize))
	writeU32(&w, computeTargetCaps(unit.Target))
	writeStr(&w, unit.EntryMain)
	var entryFlags byte
	if unit.EntryMainIsCoro {
		entryFlags |= 1
	}
	entryFlags |= (unit.RuntimeInitFlags & 0x1F) << 1
	w.WriteByte(entryFlags)
	writeU32(&w, uint32(len(unit.Files)))
	for _, f := range unit.Files {
		writeStr(&w, f)
	}

	strOf := func(id hir.StrID) string {
		if int(id) < len(unit.Strings) {
			return unit.Strings[id]
		}
		return ""
	}
	// 1. Type table (structural layout + debug type names only; RTTI & GC metadata
	//    are already lowered into globals by mir/lower).
	writeU32(&w, uint32(len(unit.Types)))
	for _, td := range unit.Types {
		w.WriteByte(byte(td.Kind))
		w.WriteByte(byte(td.CallConv))
		writeStr(&w, strOf(td.Name))
		writeI64(&w, td.Size)
		writeU32(&w, uint32(td.Elem))
		writeI64(&w, td.Len)
		writeU32(&w, uint32(len(td.Fields)))
		for _, f := range td.Fields {
			writeU32(&w, uint32(f.Type))
			writeI64(&w, f.Offset)
		}
	}

	// 2. Global variable declarations.
	writeU32(&w, uint32(len(unit.Globals)))
	for _, g := range unit.Globals {
		writeStr(&w, g.Sym)
		writeU32(&w, uint32(g.Type))
		var gFlags byte
		if g.IsExternal {
			gFlags |= 1 << 0
			if g.ExternWeak {
				gFlags |= 1 << 1
			}
		} else if g.CoalesceLink {
			gFlags |= 1 << 1
		}
		gFlags |= (byte(g.Linkage) & 0x3) << 2
		if g.ReadOnly {
			gFlags |= 1 << 4
		}
		if g.UnnamedAddr {
			gFlags |= 1 << 5
		}
		if g.Hidden {
			gFlags |= 1 << 6
		}
		if g.Align != 0 {
			gFlags |= 1 << 7
		}
		w.WriteByte(gFlags)
		if g.Align != 0 {
			writeU32(&w, g.Align)
		}
		writeU32(&w, uint32(len(g.InitBytes)))
		if len(g.InitBytes) > 0 {
			w.Write(g.InitBytes)
		}
		writeU32(&w, uint32(len(g.InitRelocs)))
		for _, rel := range g.InitRelocs {
			writeU32(&w, rel.Offset)
			var rFlags byte
			if rel.Kind == backend.RelocRel32 {
				rFlags |= 1 << 0
			}
			if rel.TargetIsFunc {
				rFlags |= 1 << 1
			}
			if rel.Addend != 0 {
				rFlags |= 1 << 2
			}
			if rel.RelBaseSym != "" {
				rFlags |= 1 << 3
			}
			if rel.RelBaseAddend != 0 {
				rFlags |= 1 << 4
			}
			w.WriteByte(rFlags)
			writeStr(&w, rel.TargetSym)
			writeStr(&w, rel.TargetStr)
			if rel.Addend != 0 {
				writeI64(&w, rel.Addend)
			}
			if rel.RelBaseSym != "" {
				writeStr(&w, rel.RelBaseSym)
			}
			if rel.RelBaseAddend != 0 {
				writeI64(&w, rel.RelBaseAddend)
			}
		}
	}

	// 3. Function declarations (external C/runtime/imported + internal Go prototypes).
	writeU32(&w, uint32(len(unit.Decls)))
	for _, d := range unit.Decls {
		writeStr(&w, d.Sym)
		writeStr(&w, d.GoName)
		w.WriteByte(byte(d.LinkNamespace))
		w.WriteByte(byte(d.CallConv))
		var flags byte
		if d.VariadicC {
			flags |= 1 << 0
		}
		if d.IsExternal {
			flags |= 1 << 1
		}
		if d.HasClosureEnv {
			flags |= 1 << 3
		}
		if d.AvailableExternally {
			flags |= 1 << 4
		}
		if d.NoInline {
			flags |= 1 << 5
		}
		if d.TargetFeatures != "" {
			flags |= 1 << 6
		}
		hasWasmMeta := d.WasmImportModule != "" || d.WasmImportName != "" || d.WasmExportName != ""
		if hasWasmMeta {
			flags |= 1 << 7
		}
		w.WriteByte(flags)
		var flags2 byte
		if d.NoNormalSafepoint {
			flags2 |= 1 << 0
		}
		if d.IsCoro {
			flags2 |= 1 << 1
		}
		if d.IsCoroResume {
			flags2 |= 1 << 2
		}
		if d.IsCoroCold {
			flags2 |= 1 << 3
		}
		if d.Synthetic {
			flags2 |= 1 << 4
		}
		if d.LinkOnceODR {
			flags2 |= 1 << 5
		}
		if d.Internal {
			flags2 |= 1 << 6
		}
		if d.NoUnwind {
			flags2 |= 1 << 7
		}
		w.WriteByte(flags2)
		var flags3 byte
		if d.Hidden {
			flags3 |= 1 << 0
		}
		if d.OptForSize {
			flags3 |= 1 << 1
		}
		if d.FramePointerAll {
			flags3 |= 1 << 2
		}
		if d.Weak {
			flags3 |= 1 << 3
		}
		var nByVal uint32
		for _, bv := range d.CByValTypes {
			if bv != 0 {
				nByVal++
			}
		}
		hasCAttrs := d.CSRetType != 0 || nByVal > 0
		hasEHBlocks := d.EHBodyBlock != 0 || d.EHUnwindBlock != 0
		if d.CtorPriority != 0 {
			flags3 |= 1 << 4
		}
		if hasCAttrs {
			flags3 |= 1 << 5
		}
		if hasEHBlocks {
			flags3 |= 1 << 6
		}
		w.WriteByte(flags3)
		semFlags := computeDeclSemFlags(d.Sym)
		if d.HasCallerIntrospect {
			semFlags |= DeclSemCallerIntrospect
		}
		if !d.IsExternal && !d.Internal && (d.LinkNamespace == directive.LinkC || d.LinkNamespace == directive.LinkStdcall) {
			semFlags |= DeclSemDefaultVis
		}
		w.WriteByte(semFlags)
		if d.CtorPriority != 0 {
			writeU16(&w, d.CtorPriority)
		}
		if hasCAttrs {
			writeU32(&w, uint32(d.CSRetType))
			writeU32(&w, nByVal)
			for idx, bv := range d.CByValTypes {
				if bv != 0 {
					writeU32(&w, uint32(idx))
					writeU32(&w, uint32(bv))
				}
			}
		}
		if hasEHBlocks {
			writeU32(&w, d.EHBodyBlock)
			writeU32(&w, d.EHUnwindBlock)
		}
		if d.TargetFeatures != "" {
			writeStr(&w, d.TargetFeatures)
		}
		if hasWasmMeta {
			writeStr(&w, d.WasmImportModule)
			writeStr(&w, d.WasmImportName)
			writeStr(&w, d.WasmExportName)
		}
		writeU32(&w, uint32(len(d.ParamTypes)))
		for _, pt := range d.ParamTypes {
			writeU32(&w, uint32(pt))
		}
		writeU32(&w, uint32(len(d.ResultTypes)))
		for _, rt := range d.ResultTypes {
			writeU32(&w, uint32(rt))
		}
		writeU64(&w, d.NoEscapeParamMask)
	}

	// 4. Defined MIR functions.
	declBySym := make(map[string]*backend.FuncDecl, len(unit.Decls))
	declByGoName := make(map[string]*backend.FuncDecl, len(unit.Decls))
	declSyms := make(map[string]bool, len(unit.Decls))
	for i := range unit.Decls {
		d := &unit.Decls[i]
		if _, exists := declBySym[d.Sym]; !exists {
			declBySym[d.Sym] = d
		}
		declSyms[d.Sym] = true
		if d.GoName != "" {
			declByGoName[d.GoName] = d
		}
	}
	writeU32(&w, uint32(len(unit.Funcs)))
	for _, fn := range unit.Funcs {
		d := declBySym[fn.Name]
		if d == nil {
			d = declByGoName[fn.Name]
		}
		ff := computeFuncFlags(fn.Name, d, declSyms)
		if len(fn.FrameDbgVars) > 0 {
			ff |= FuncFlagHasFrameDbgVars
		}
		encodeFunc(&w, fn, ff)
	}

	return w.Bytes()
}

func encodeFunc(w *bytes.Buffer, fn *mir.Func, funcFlags uint32) {
	writeStr(w, fn.Name)
	writeU32(w, fn.Line)
	writeU32(w, funcFlags)
	writeU32(w, uint32(len(fn.Values)))
	for i := range fn.Values {
		v := &fn.Values[i]
		writeU32(w, uint32(v.Block))
		writeU16(w, uint16(v.Op))
		writeU32(w, uint32(v.Type))
		writeI64(w, v.AuxInt)
		writeStr(w, v.AuxSym)
		writeU32(w, v.ArgOff)
		writeU16(w, v.ArgLen)
		writeU32(w, uint32(v.Flags))
		writeU32(w, v.Line)
	}
	writeU32(w, uint32(len(fn.Args)))
	for _, a := range fn.Args {
		writeU32(w, uint32(a))
	}
	writeU32(w, uint32(len(fn.Blocks)))
	for i := range fn.Blocks {
		b := &fn.Blocks[i]
		writeStr(w, b.Label)
		writeU32(w, uint32(len(b.Preds)))
		for _, p := range b.Preds {
			writeU32(w, uint32(p))
		}
		writeU32(w, uint32(len(b.Succs)))
		for _, s := range b.Succs {
			writeU32(w, uint32(s))
		}
		writeU32(w, uint32(len(b.Values)))
		for _, vid := range b.Values {
			writeU32(w, uint32(vid))
		}
		w.WriteByte(byte(b.Term))
		writeU32(w, uint32(b.Cond))
		writeU32(w, uint32(b.RetVal))
		writeU32(w, uint32(b.TermMem))
		if b.Term == mir.TermSwitch {
			nc := len(b.SwitchKeys)
			if len(b.SwitchTargets) < nc {
				nc = len(b.SwitchTargets)
			}
			writeU32(w, uint32(nc))
			for k := 0; k < nc; k++ {
				writeI64(w, b.SwitchKeys[k])
				writeU32(w, uint32(b.SwitchTargets[k]))
			}
		}
	}
	if funcFlags&FuncFlagHasFrameDbgVars != 0 {
		writeU32(w, uint32(len(fn.FrameDbgVars)))
		for i := range fn.FrameDbgVars {
			dv := &fn.FrameDbgVars[i]
			writeStr(w, dv.Name)
			writeU32(w, uint32(dv.Type))
			writeU32(w, dv.FrameParam)
			writeI64(w, dv.FrameOffset)
			writeI64(w, dv.IndirectOffset)
			writeU16(w, dv.ArgIndex)
			writeU32(w, dv.Line)
			var dvFlags byte
			if dv.IsIndirect {
				dvFlags |= 1 << 0
			}
			w.WriteByte(dvFlags)
		}
	}
}

func writeU16(w *bytes.Buffer, v uint16) {
	var b [2]byte
	binary.LittleEndian.PutUint16(b[:], v)
	w.Write(b[:])
}

func writeU32(w *bytes.Buffer, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	w.Write(b[:])
}

func writeI64(w *bytes.Buffer, v int64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(v))
	w.Write(b[:])
}

func writeU64(w *bytes.Buffer, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	w.Write(b[:])
}

func writeStr(w *bytes.Buffer, s string) {
	writeU32(w, uint32(len(s)))
	w.WriteString(s)
}
