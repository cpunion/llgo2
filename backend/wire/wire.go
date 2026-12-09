// Package wire implements the compact, zero-external-dep binary protocol used
// to transfer an entire Low-MIR compilation Unit across the Go <-> C++20 LLVM
// shim boundary in a single CGo call (1 CGo crossing per package).
package wire

import (
	"bytes"
	"encoding/binary"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// Magic and Version identify the Low-MIR wire format consumed by cshim.cpp.
const (
	Magic   = "LL2MIR\x00\x08"
	Version = uint32(8)
)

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
		if g.IsExternal {
			w.WriteByte(1)
		} else {
			w.WriteByte(0)
		}
		writeU32(&w, uint32(len(g.InitBytes)))
		if len(g.InitBytes) > 0 {
			w.Write(g.InitBytes)
		}
		writeU32(&w, uint32(len(g.InitRelocs)))
		for _, rel := range g.InitRelocs {
			writeU32(&w, rel.Offset)
			writeStr(&w, rel.TargetSym)
			writeStr(&w, rel.TargetStr)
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
		w.WriteByte(flags2)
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

	// 3b. Interface vtables (+ unified RTTI concrete type metadata).
	writeU32(&w, uint32(len(unit.VTables)))
	for _, vt := range unit.VTables {
		writeStr(&w, vt.Sym)
		writeStr(&w, vt.ConcreteSym)
		writeU32(&w, uint32(vt.ConcreteType))
		writeI64(&w, int64(vt.TypeHash))
		writeU32(&w, uint32(len(vt.Methods)))
		for _, m := range vt.Methods {
			writeStr(&w, m)
		}
		writeU32(&w, uint32(len(vt.AllMethodNames)))
		for i := range vt.AllMethodNames {
			writeStr(&w, vt.AllMethodNames[i])
			writeStr(&w, vt.AllMethodSyms[i])
			var ds string
			if i < len(vt.AllMethodDirectSyms) {
				ds = vt.AllMethodDirectSyms[i]
			}
			writeStr(&w, ds)
		}
	}

	// 4. Defined MIR functions.
	writeU32(&w, uint32(len(unit.Funcs)))
	for _, fn := range unit.Funcs {
		encodeFunc(&w, fn)
	}

	return w.Bytes()
}

func encodeFunc(w *bytes.Buffer, fn *mir.Func) {
	writeStr(w, fn.Name)
	writeU32(w, fn.Line)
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
