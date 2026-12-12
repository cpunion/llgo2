// Package wire implements the compact, zero-external-dep binary protocol used
// to transfer an entire Low-MIR compilation Unit across the Go <-> C++20 LLVM
// shim boundary in a single CGo call (1 CGo crossing per package).
package wire

import (
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// Magic and Version identify the Low-MIR wire format consumed by cshim_emit.cpp.
const (
	Magic   = "LL2MIR\x00\x0c"
	Version = uint32(12)
)

// Target capability bits precomputed once in Go from target.Spec and consumed
// directly in C++ (synchronized with llgo2::TargetCaps in cshim_internal.h).
const (
	CapWasm           uint32 = 1 << 0
	CapEmbedded       uint32 = 1 << 1
	CapWindows        uint32 = 1 << 2
	CapDarwin         uint32 = 1 << 3
	CapLinux          uint32 = 1 << 4
	CapMachO          uint32 = 1 << 5
	CapELF            uint32 = 1 << 6
	CapAArch64        uint32 = 1 << 7
	CapX86_64         uint32 = 1 << 8
	CapX86_32         uint32 = 1 << 9
	CapDwarfEH        uint32 = 1 << 10
	CapSysVAmd64      uint32 = 1 << 11
	CapPreserveMostCC uint32 = 1 << 12
	CapNativeGoGC     uint32 = 1 << 13
)

// Defined-function classification bits precomputed once in Go and carried on
// each WireFunc (synchronized with llgo2::FuncFlags in cshim_internal.h).
const (
	FuncFlagPkgInit       uint32 = 1 << 0
	FuncFlagStartupSec    uint32 = 1 << 1
	FuncFlagLinkOnceODR   uint32 = 1 << 2
	FuncFlagCoroEntryWrap uint32 = 1 << 3
	FuncFlagCoroWrapper   uint32 = 1 << 4
	FuncFlagTailWrapper   uint32 = 1 << 5
	FuncFlagDeferFwdWrap  uint32 = 1 << 6
	FuncFlagDeferRecover  uint32 = 1 << 7
	FuncFlagIfaceWrapper  uint32 = 1 << 8
	FuncFlagPromotedIface uint32 = 1 << 9
	FuncFlagCompactCoro   uint32 = 1 << 10
	FuncFlagCoroBridge    uint32 = 1 << 11
	FuncFlagCoroAux       uint32 = 1 << 12
	FuncFlagInitLike      uint32 = 1 << 13
	FuncFlagHasUnsafe     uint32 = 1 << 14
	FuncFlagInlineHint    uint32 = 1 << 15
	FuncFlagHugeInit      uint32 = 1 << 16
	FuncFlagMedInit       uint32 = 1 << 17
	FuncFlagGiantSetjmp   uint32 = 1 << 18
	FuncFlagGiantSingleBB uint32 = 1 << 19
	FuncFlagOpsLowered    uint32 = 1 << 20
	FuncFlagDeferLowered  uint32 = 1 << 21
	FuncFlagCoroHasDefer  uint32 = 1 << 22
)

func computeTargetCaps(spec *target.Spec) uint32 {
	if spec == nil {
		return 0
	}
	triple := spec.Triple
	var caps uint32
	if strings.Contains(triple, "wasm") {
		caps |= CapWasm
	}
	if strings.Contains(triple, "none") ||
		strings.Contains(triple, "eabi") ||
		strings.Contains(triple, "xtensa") ||
		strings.Contains(triple, "riscv32") ||
		strings.Contains(triple, "thumb") {
		caps |= CapEmbedded
	}
	if strings.Contains(triple, "windows") {
		caps |= CapWindows
	}
	if strings.Contains(triple, "apple") ||
		strings.Contains(triple, "darwin") ||
		strings.Contains(triple, "macos") {
		caps |= CapDarwin | CapMachO
	}
	if strings.Contains(triple, "linux") {
		caps |= CapLinux
	}
	if (caps & (CapWasm | CapWindows | CapMachO)) == 0 {
		caps |= CapELF
	}
	if strings.Contains(triple, "aarch64") || strings.Contains(triple, "arm64") {
		caps |= CapAArch64
	}
	if strings.Contains(triple, "x86_64") || strings.Contains(triple, "amd64") {
		caps |= CapX86_64
	}
	if strings.HasPrefix(triple, "i386") || strings.HasPrefix(triple, "i486") ||
		strings.HasPrefix(triple, "i586") || strings.HasPrefix(triple, "i686") ||
		strings.HasPrefix(triple, "x86-") {
		caps |= CapX86_32
	}
	if (caps&CapWasm) == 0 && (caps&(CapDarwin|CapLinux)) != 0 && (caps&(CapAArch64|CapX86_64)) != 0 {
		caps |= CapDwarfEH
	}
	if (caps&CapX86_64) != 0 && (caps&CapWindows) == 0 {
		caps |= CapSysVAmd64
	}
	if (caps & (CapWasm | CapEmbedded)) == 0 {
		caps |= CapNativeGoGC
		if (caps & (CapAArch64 | CapX86_64)) != 0 {
			caps |= CapPreserveMostCC
		}
	}
	return caps
}

func isPkgInitSym(name string) bool {
	end := len(name)
	if hash := strings.LastIndexByte(name, '#'); hash >= 0 && hash+1 < end {
		allDigits := true
		for k := hash + 1; k < end; k++ {
			if name[k] < '0' || name[k] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			end = hash
		}
	}
	return end > 5 && name[end-5:end] == ".init"
}

func computeFuncFlags(wfName string, decl *backend.FuncDecl, declSyms map[string]bool) uint32 {
	fnName := wfName
	isCoro := false
	isCoroResume := false
	isCoroCold := false
	if decl != nil {
		if decl.Sym != "" {
			fnName = decl.Sym
		}
		isCoro = decl.IsCoro
		isCoroResume = decl.IsCoroResume
		isCoroCold = decl.IsCoroCold
	}
	var flags uint32
	if isPkgInitSym(wfName) {
		flags |= FuncFlagPkgInit
	}
	if strings.HasSuffix(fnName, ".init") || strings.HasSuffix(fnName, ".init$coro") || strings.Contains(fnName, ".init.") ||
		(decl != nil && decl.StartupSection) {
		flags |= FuncFlagStartupSec
	}
	if strings.HasSuffix(fnName, ".init") || strings.Contains(fnName, ".init.") ||
		strings.HasSuffix(wfName, ".init") || strings.Contains(wfName, ".init.") {
		flags |= FuncFlagInitLike
	}
	baseName := fnName
	switch {
	case strings.HasSuffix(baseName, "$rescoro"):
		baseName = baseName[:len(baseName)-8]
	case strings.HasSuffix(baseName, "$coro"):
		baseName = baseName[:len(baseName)-5]
	case strings.HasSuffix(baseName, "$resume"):
		baseName = baseName[:len(baseName)-7]
	case strings.HasSuffix(baseName, "$alloc"):
		baseName = baseName[:len(baseName)-6]
	case strings.HasSuffix(baseName, "$spawn"):
		baseName = baseName[:len(baseName)-6]
	}
	if (decl != nil && decl.LinkOnceODR) ||
		strings.HasSuffix(baseName, "$iface") || strings.HasSuffix(baseName, "$thunk") ||
		strings.HasSuffix(baseName, "$tfn") ||
		strings.HasSuffix(baseName, "$cl") || strings.HasSuffix(baseName, "$gspawn") ||
		strings.HasSuffix(baseName, "$gentry") || strings.Contains(baseName, "$bound") ||
		strings.Contains(baseName, "[") {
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
	if strings.Contains(wfName, ".defer_rec$") {
		flags |= FuncFlagDeferRecover
	}
	if strings.HasSuffix(wfName, "$iface") || strings.HasSuffix(fnName, "$iface") {
		flags |= FuncFlagIfaceWrapper
		if strings.Contains(wfName, "$prom$") {
			flags |= FuncFlagPromotedIface
		}
	}
	if isCoro && !isCoroCold && strings.HasSuffix(fnName, "$coro") {
		flags |= FuncFlagCompactCoro
		if len(wfName) >= 5 && !declSyms[wfName[:len(wfName)-5]+"$resume"] {
			flags |= FuncFlagCoroBridge
		}
	}
	if strings.Contains(fnName, "$gentry") || strings.Contains(fnName, "$alloc") || strings.Contains(fnName, "$gspawn") {
		flags |= FuncFlagCoroAux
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
	}
	return flags
}

// Encode serializes unit into a flat, little-endian binary buffer optimized
// for sequential, zero-copy decoding in C++20.
func Encode(unit *backend.Unit) []byte {
	var w bytes.Buffer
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
	writeU32(&w, uint32(len(unit.InitSyms)))
	for _, s := range unit.InitSyms {
		writeStr(&w, s)
	}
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
	// 1. Type table (including struct field layouts + exact GC ptrdata/bitmap + RTTI names/tags).
	writeU32(&w, uint32(len(unit.Types)))
	for i, td := range unit.Types {
		w.WriteByte(byte(td.Kind))
		w.WriteByte(byte(td.CallConv))
		writeStr(&w, strOf(td.Name))
		writeI64(&w, td.Size)
		writeI64(&w, td.Align)
		writeU32(&w, uint32(td.Key))
		writeU32(&w, uint32(td.Elem))
		writeI64(&w, td.Len)
		var ptrData int64
		var bitmap uint64
		if i < len(unit.TypeGC) {
			ptrData = unit.TypeGC[i].PtrData
			bitmap = unit.TypeGC[i].Bitmap
		} else {
			ptrData = td.PtrBytes
		}
		writeI64(&w, ptrData)
		writeI64(&w, int64(bitmap))
		writeU32(&w, uint32(len(td.Fields)))
		for _, f := range td.Fields {
			writeU32(&w, uint32(f.Type))
			writeI64(&w, f.Offset)
			writeStr(&w, strOf(f.Name))
			writeStr(&w, strOf(f.Tag))
			if f.Embedded {
				w.WriteByte(1)
			} else {
				w.WriteByte(0)
			}
		}
		writeU32(&w, uint32(len(td.Methods)))
		for mi, m := range td.Methods {
			writeStr(&w, strOf(m))
			var mt hir.TypeID
			if mi < len(td.MethodTypes) {
				mt = td.MethodTypes[mi]
			}
			writeU32(&w, uint32(mt))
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
		}
		if g.CoalesceLink {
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
		if d.ABI != nil {
			flags |= 1 << 2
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
		if d.StartupSection {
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
		if d.ABI != nil {
			w.WriteByte(byte(d.ABI.Return.Kind))
			w.WriteByte(byte(len(d.ABI.Return.CoerceRegs)))
			for _, rk := range d.ABI.Return.CoerceRegs {
				w.WriteByte(byte(rk))
			}
			writeU32(&w, uint32(len(d.ABI.Params)))
			for _, p := range d.ABI.Params {
				w.WriteByte(byte(p.Kind))
				w.WriteByte(byte(len(p.CoerceRegs)))
				for _, rk := range p.CoerceRegs {
					w.WriteByte(byte(rk))
				}
			}
		}
	}

	// 3b. Pre-lowered RTTI / vtable / GC descriptor symbol tables (from mir/lower).
	if unit.RTTILowered {
		w.WriteByte(1)
		// Sparse RTypeRefs: count of non-empty entries, then (tid u32, sym str, addend i64).
		var nRT uint32
		for _, ref := range unit.RTypeRefs {
			if ref.Sym != "" {
				nRT++
			}
		}
		writeU32(&w, nRT)
		for tid, ref := range unit.RTypeRefs {
			if ref.Sym != "" {
				writeU32(&w, uint32(tid))
				writeStr(&w, ref.Sym)
				writeI64(&w, ref.Addend)
			}
		}
		// Dense VTableRefs (matching VTables indices).
		writeU32(&w, uint32(len(unit.VTableRefs)))
		for _, ref := range unit.VTableRefs {
			writeStr(&w, ref.Sym)
			if ref.Sym != "" {
				writeI64(&w, ref.Addend)
			}
		}
		// Sparse GCDataRefs.
		var nGCD uint32
		for _, sym := range unit.GCDataRefs {
			if sym != "" {
				nGCD++
			}
		}
		writeU32(&w, nGCD)
		for tid, sym := range unit.GCDataRefs {
			if sym != "" {
				writeU32(&w, uint32(tid))
				writeStr(&w, sym)
			}
		}
		// Sparse GCElemRefs.
		var nGCE uint32
		for _, sym := range unit.GCElemRefs {
			if sym != "" {
				nGCE++
			}
		}
		writeU32(&w, nGCE)
		for tid, sym := range unit.GCElemRefs {
			if sym != "" {
				writeU32(&w, uint32(tid))
				writeStr(&w, sym)
			}
		}
	} else {
		w.WriteByte(0)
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
		if unit.OpsLowered {
			ff |= FuncFlagOpsLowered
		}
		if unit.DeferLowered {
			ff |= FuncFlagDeferLowered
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
