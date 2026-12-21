package hir

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"

	"github.com/xgo-dev/llgo2/directive"
)

const (
	numSections    = 4
	headerByteSize = 8 + 4 + numSections*8
)

// Encode serializes p into the .llgounified indexed binary format.
func Encode(p *Package) ([]byte, error) {
	// Sec 3: Lazy individual function bodies.
	var sec3 bytes.Buffer
	offsets := make([]uint32, len(p.Funcs))
	lengths := make([]uint32, len(p.Funcs))
	for i := range p.Funcs {
		fid := p.Funcs[i].ID
		body, ok := p.Bodies[fid]
		if !ok || body == nil {
			continue
		}
		start := uint32(sec3.Len())
		encodeBody(&sec3, body)
		offsets[i] = start
		lengths[i] = uint32(sec3.Len()) - start
	}

	// Sec 0: Package metadata + imports + string table.
	var sec0 bytes.Buffer
	writeStr(&sec0, p.Path)
	writeStr(&sec0, p.Name)
	writeStr(&sec0, p.GoVersion)
	writeStr(&sec0, p.TargetFP)
	writeStr(&sec0, p.ActionID)
	writeBool(&sec0, p.HasInit)
	writeUvarint(&sec0, uint64(len(p.Imports)))
	for _, imp := range p.Imports {
		writeStr(&sec0, imp)
	}
	writeUvarint(&sec0, uint64(len(p.Strings)))
	for _, s := range p.Strings {
		writeStr(&sec0, s)
	}
	writeUvarint(&sec0, uint64(len(p.Files)))
	for _, f := range p.Files {
		writeUvarint(&sec0, uint64(f))
	}

	// Sec 1: Type table + Globals + External decls.
	var sec1 bytes.Buffer
	writeUvarint(&sec1, uint64(len(p.Types)))
	for _, td := range p.Types {
		sec1.WriteByte(byte(td.Kind))
		writeUvarint(&sec1, uint64(td.Name))
		writeVarint(&sec1, td.Size)
		writeVarint(&sec1, td.Align)
		writeVarint(&sec1, td.PtrBytes)
		writeBool(&sec1, td.HasPointers)
		sec1.WriteByte(byte(td.CallConv))
		writeUvarint(&sec1, uint64(td.Key))
		writeUvarint(&sec1, uint64(td.Elem))
		writeVarint(&sec1, td.Len)
		writeBool(&sec1, td.IsMask)
		writeUvarint(&sec1, uint64(len(td.Fields)))
		for _, f := range td.Fields {
			writeUvarint(&sec1, uint64(f.Name))
			writeUvarint(&sec1, uint64(f.Type))
			writeVarint(&sec1, f.Offset)
			writeUvarint(&sec1, uint64(f.Tag))
			writeBool(&sec1, f.Embedded)
		}
		writeUvarint(&sec1, uint64(len(td.Methods)))
		for i, m := range td.Methods {
			writeUvarint(&sec1, uint64(m))
			var mt TypeID
			if i < len(td.MethodTypes) {
				mt = td.MethodTypes[i]
			}
			writeUvarint(&sec1, uint64(mt))
		}
	}
	writeUvarint(&sec1, uint64(len(p.Globals)))
	for _, g := range p.Globals {
		writeUvarint(&sec1, uint64(g.ID))
		writeUvarint(&sec1, uint64(g.Name))
		writeUvarint(&sec1, uint64(g.Sym))
		writeUvarint(&sec1, uint64(g.Type))
		var gflags byte
		if g.Extern {
			gflags |= 1 << 0
		}
		if g.CoalesceLink {
			gflags |= 1 << 1
		}
		sec1.WriteByte(gflags)
		sec1.WriteByte(byte(g.Locality))
		writeUvarint(&sec1, uint64(len(g.InitBytes)))
		if len(g.InitBytes) > 0 {
			sec1.Write(g.InitBytes)
		}
		writeUvarint(&sec1, uint64(len(g.InitRelocs)))
		for _, rel := range g.InitRelocs {
			writeUvarint(&sec1, uint64(rel.Offset))
			writeUvarint(&sec1, uint64(rel.TargetSym))
			writeUvarint(&sec1, uint64(rel.TargetStr))
		}
	}
	writeUvarint(&sec1, uint64(len(p.Externals)))
	for _, ex := range p.Externals {
		writeUvarint(&sec1, uint64(ex.Sym))
		writeBool(&sec1, ex.IsGlobal)
		writeUvarint(&sec1, uint64(ex.GlobalType))
		sec1.WriteByte(byte(ex.LinkNamespace))
		writeUvarint(&sec1, uint64(ex.BuiltinOp))
		writeUvarint(&sec1, uint64(ex.Flags))
		writeUvarint(&sec1, uint64(len(ex.ParamTypes)))
		for _, pt := range ex.ParamTypes {
			writeUvarint(&sec1, uint64(pt))
		}
		writeUvarint(&sec1, uint64(len(ex.ResultTypes)))
		for _, rt := range ex.ResultTypes {
			writeUvarint(&sec1, uint64(rt))
		}
	}
	writeUvarint(&sec1, uint64(len(p.VTables)))
	for _, vt := range p.VTables {
		writeUvarint(&sec1, uint64(vt.Sym))
		writeUvarint(&sec1, uint64(vt.ConcreteSym))
		writeUvarint(&sec1, uint64(vt.ConcreteType))
		writeUvarint(&sec1, vt.TypeHash)
		writeUvarint(&sec1, uint64(vt.IfaceType))
		writeUvarint(&sec1, uint64(len(vt.Methods)))
		for _, m := range vt.Methods {
			writeUvarint(&sec1, uint64(m))
		}
		writeUvarint(&sec1, uint64(len(vt.AllMethodNames)))
		for i := range vt.AllMethodNames {
			writeUvarint(&sec1, uint64(vt.AllMethodNames[i]))
			writeUvarint(&sec1, uint64(vt.AllMethodSyms[i]))
			var ds StrID
			if i < len(vt.AllMethodDirectSyms) {
				ds = vt.AllMethodDirectSyms[i]
			}
			writeUvarint(&sec1, uint64(ds))
		}
	}

	// Sec 2: Interproc Function Summary table.
	var sec2 bytes.Buffer
	writeUvarint(&sec2, uint64(len(p.Funcs)))
	for i, fn := range p.Funcs {
		writeUvarint(&sec2, uint64(fn.ID))
		writeUvarint(&sec2, uint64(fn.Name))
		writeUvarint(&sec2, uint64(fn.Sym))
		writeUvarint(&sec2, uint64(fn.SigType))
		writeUvarint(&sec2, uint64(len(fn.ParamNames)))
		for _, pn := range fn.ParamNames {
			writeUvarint(&sec2, uint64(pn))
		}
		writeUvarint(&sec2, uint64(len(fn.ParamTypes)))
		for _, pt := range fn.ParamTypes {
			writeUvarint(&sec2, uint64(pt))
		}
		writeUvarint(&sec2, uint64(len(fn.ResultTypes)))
		for _, rt := range fn.ResultTypes {
			writeUvarint(&sec2, uint64(rt))
		}
		writeUvarint(&sec2, uint64(fn.Flags))
		writeUvarint(&sec2, uint64(fn.InlineCost))
		writeUvarint(&sec2, fn.StaticParamMask)
		sec2.WriteByte(byte(fn.LinkNamespace))
		writeUvarint(&sec2, uint64(fn.LinkSymbol))
		writeUvarint(&sec2, uint64(fn.BuiltinOp))
		writeUvarint(&sec2, uint64(fn.Line))
		writeUvarint(&sec2, uint64(offsets[i]))
		writeUvarint(&sec2, uint64(lengths[i]))
	}

	secs := [numSections][]byte{sec0.Bytes(), sec1.Bytes(), sec2.Bytes(), sec3.Bytes()}
	totalLen := headerByteSize
	for _, s := range secs {
		totalLen += len(s)
	}

	out := make([]byte, headerByteSize, totalLen)
	copy(out[0:8], FormatMagic)
	binary.LittleEndian.PutUint32(out[8:12], FormatVersion)
	cur := uint32(headerByteSize)
	for i, s := range secs {
		dirOff := 12 + i*8
		binary.LittleEndian.PutUint32(out[dirOff:dirOff+4], cur)
		binary.LittleEndian.PutUint32(out[dirOff+4:dirOff+8], uint32(len(s)))
		cur += uint32(len(s))
	}
	for _, s := range secs {
		out = append(out, s...)
	}
	return out, nil
}

// Reader provides O(1) lazy access to an encoded .llgounified package without
// decoding Section 3 function bodies until explicitly requested.
type Reader struct {
	Pkg      *Package
	sec3Data []byte
}

// Open decodes only Sections 0, 1, and 2, leaving Section 3 bodies undecoded.
func Open(data []byte) (*Reader, error) {
	if len(data) < headerByteSize {
		return nil, fmt.Errorf("hir: truncated container (%d bytes)", len(data))
	}
	if string(data[0:8]) != FormatMagic {
		return nil, fmt.Errorf("hir: invalid magic %q", data[0:8])
	}
	ver := binary.LittleEndian.Uint32(data[8:12])
	if ver != FormatVersion {
		return nil, fmt.Errorf("hir: unsupported format version %d", ver)
	}

	var secs [numSections][]byte
	for i := 0; i < numSections; i++ {
		dirOff := 12 + i*8
		off := binary.LittleEndian.Uint32(data[dirOff : dirOff+4])
		ln := binary.LittleEndian.Uint32(data[dirOff+4 : dirOff+8])
		if uint64(off)+uint64(ln) > uint64(len(data)) {
			return nil, fmt.Errorf("hir: section %d out of bounds", i)
		}
		secs[i] = data[off : off+ln]
	}

	// Decode Sec 0.
	r0 := &byteReader{b: secs[0]}
	pkg := &Package{Bodies: make(map[FuncID]*FuncBody)}
	pkg.Path = r0.readStr()
	pkg.Name = r0.readStr()
	pkg.GoVersion = r0.readStr()
	pkg.TargetFP = r0.readStr()
	pkg.ActionID = r0.readStr()
	pkg.HasInit = r0.readBool()
	nImp := int(r0.readUvarint())
	if nImp > 0 {
		pkg.Imports = make([]string, nImp)
		for i := 0; i < nImp; i++ {
			pkg.Imports[i] = r0.readStr()
		}
	}
	nStr := int(r0.readUvarint())
	pkg.Strings = make([]string, nStr)
	for i := 0; i < nStr; i++ {
		pkg.Strings[i] = r0.readStr()
	}
	nFiles := int(r0.readUvarint())
	if nFiles > 0 {
		pkg.Files = make([]StrID, nFiles)
		for i := 0; i < nFiles; i++ {
			pkg.Files[i] = StrID(r0.readUvarint())
		}
	}
	if r0.err != nil {
		return nil, fmt.Errorf("hir: decode sec0: %w", r0.err)
	}

	// Decode Sec 1.
	r1 := &byteReader{b: secs[1]}
	nTypes := int(r1.readUvarint())
	pkg.Types = make([]TypeDesc, nTypes)
	for i := 0; i < nTypes; i++ {
		td := TypeDesc{
			Kind:        TypeKind(r1.readByte()),
			Name:        StrID(r1.readUvarint()),
			Size:        r1.readVarint(),
			Align:       r1.readVarint(),
			PtrBytes:    r1.readVarint(),
			HasPointers: r1.readBool(),
			CallConv:    directive.CallConv(r1.readByte()),
			Key:         TypeID(r1.readUvarint()),
			Elem:        TypeID(r1.readUvarint()),
			Len:         r1.readVarint(),
			IsMask:      r1.readBool(),
		}
		nf := int(r1.readUvarint())
		if nf > 0 {
			td.Fields = make([]FieldDesc, nf)
			for j := 0; j < nf; j++ {
				td.Fields[j] = FieldDesc{
					Name:     StrID(r1.readUvarint()),
					Type:     TypeID(r1.readUvarint()),
					Offset:   r1.readVarint(),
					Tag:      StrID(r1.readUvarint()),
					Embedded: r1.readBool(),
				}
			}
		}
		nm := int(r1.readUvarint())
		if nm > 0 {
			td.Methods = make([]StrID, nm)
			td.MethodTypes = make([]TypeID, nm)
			for j := 0; j < nm; j++ {
				td.Methods[j] = StrID(r1.readUvarint())
				td.MethodTypes[j] = TypeID(r1.readUvarint())
			}
		}
		pkg.Types[i] = td
	}
	nGlobals := int(r1.readUvarint())
	if nGlobals > 0 {
		pkg.Globals = make([]GlobalDesc, nGlobals)
		for i := 0; i < nGlobals; i++ {
			gid := GlobalID(r1.readUvarint())
			gname := StrID(r1.readUvarint())
			gsym := StrID(r1.readUvarint())
			gtype := TypeID(r1.readUvarint())
			gflags := r1.readByte()
			g := GlobalDesc{
				ID:           gid,
				Name:         gname,
				Sym:          gsym,
				Type:         gtype,
				Extern:       (gflags & (1 << 0)) != 0,
				CoalesceLink: (gflags & (1 << 1)) != 0,
				Locality:     directive.Locality(r1.readByte()),
			}
			initLen := int(r1.readUvarint())
			if initLen > 0 {
				g.InitBytes = make([]byte, initLen)
				for j := 0; j < initLen; j++ {
					g.InitBytes[j] = r1.readByte()
				}
			}
			nRelocs := int(r1.readUvarint())
			if nRelocs > 0 {
				g.InitRelocs = make([]GlobalReloc, nRelocs)
				for j := 0; j < nRelocs; j++ {
					g.InitRelocs[j] = GlobalReloc{
						Offset:    uint32(r1.readUvarint()),
						TargetSym: StrID(r1.readUvarint()),
						TargetStr: StrID(r1.readUvarint()),
					}
				}
			}
			pkg.Globals[i] = g
		}
	}
	nExt := int(r1.readUvarint())
	if nExt > 0 {
		pkg.Externals = make([]ExternalDecl, nExt)
		for i := 0; i < nExt; i++ {
			ex := ExternalDecl{
				Sym:           StrID(r1.readUvarint()),
				IsGlobal:      r1.readBool(),
				GlobalType:    TypeID(r1.readUvarint()),
				LinkNamespace: directive.LinkNamespace(r1.readByte()),
				BuiltinOp:     directive.BuiltinOp(r1.readUvarint()),
				Flags:         SummaryFlags(r1.readUvarint()),
			}
			npt := int(r1.readUvarint())
			if npt > 0 {
				ex.ParamTypes = make([]TypeID, npt)
				for j := 0; j < npt; j++ {
					ex.ParamTypes[j] = TypeID(r1.readUvarint())
				}
			}
			nrt := int(r1.readUvarint())
			if nrt > 0 {
				ex.ResultTypes = make([]TypeID, nrt)
				for j := 0; j < nrt; j++ {
					ex.ResultTypes[j] = TypeID(r1.readUvarint())
				}
			}
			pkg.Externals[i] = ex
		}
	}
	nVT := int(r1.readUvarint())
	if nVT > 0 {
		pkg.VTables = make([]VTableDesc, nVT)
		for i := 0; i < nVT; i++ {
			vt := VTableDesc{
				Sym:          StrID(r1.readUvarint()),
				ConcreteSym:  StrID(r1.readUvarint()),
				ConcreteType: TypeID(r1.readUvarint()),
				TypeHash:     r1.readUvarint(),
				IfaceType:    TypeID(r1.readUvarint()),
			}
			nm := int(r1.readUvarint())
			if nm > 0 {
				vt.Methods = make([]StrID, nm)
				for j := 0; j < nm; j++ {
					vt.Methods[j] = StrID(r1.readUvarint())
				}
			}
			nam := int(r1.readUvarint())
			if nam > 0 {
				vt.AllMethodNames = make([]StrID, nam)
				vt.AllMethodSyms = make([]StrID, nam)
				vt.AllMethodDirectSyms = make([]StrID, nam)
				for j := 0; j < nam; j++ {
					vt.AllMethodNames[j] = StrID(r1.readUvarint())
					vt.AllMethodSyms[j] = StrID(r1.readUvarint())
					vt.AllMethodDirectSyms[j] = StrID(r1.readUvarint())
				}
			}
			pkg.VTables[i] = vt
		}
	}
	if r1.err != nil {
		return nil, fmt.Errorf("hir: decode sec1: %w", r1.err)
	}

	// Decode Sec 2.
	r2 := &byteReader{b: secs[2]}
	nFuncs := int(r2.readUvarint())
	pkg.Funcs = make([]FuncSummary, nFuncs)
	for i := 0; i < nFuncs; i++ {
		var fn FuncSummary
		fn.ID = FuncID(r2.readUvarint())
		fn.Name = StrID(r2.readUvarint())
		fn.Sym = StrID(r2.readUvarint())
		fn.SigType = TypeID(r2.readUvarint())
		nPN := int(r2.readUvarint())
		fn.ParamNames = make([]StrID, nPN)
		for j := 0; j < nPN; j++ {
			fn.ParamNames[j] = StrID(r2.readUvarint())
		}
		nPT := int(r2.readUvarint())
		fn.ParamTypes = make([]TypeID, nPT)
		for j := 0; j < nPT; j++ {
			fn.ParamTypes[j] = TypeID(r2.readUvarint())
		}
		nRT := int(r2.readUvarint())
		fn.ResultTypes = make([]TypeID, nRT)
		for j := 0; j < nRT; j++ {
			fn.ResultTypes[j] = TypeID(r2.readUvarint())
		}
		fn.Flags = SummaryFlags(r2.readUvarint())
		fn.InlineCost = uint16(r2.readUvarint())
		fn.StaticParamMask = r2.readUvarint()
		fn.LinkNamespace = directive.LinkNamespace(r2.readByte())
		fn.LinkSymbol = StrID(r2.readUvarint())
		fn.BuiltinOp = directive.BuiltinOp(r2.readUvarint())
		fn.Line = uint32(r2.readUvarint())
		fn.BodyOffset = uint32(r2.readUvarint())
		fn.BodyLen = uint32(r2.readUvarint())
		pkg.Funcs[i] = fn
	}
	if r2.err != nil {
		return nil, fmt.Errorf("hir: decode sec2: %w", r2.err)
	}

	// Copy Section 3 into a tight slice so the full encoded container buffer
	// (Sections 0/1/2 already decoded above) can be garbage-collected immediately.
	var sec3 []byte
	if len(secs[3]) > 0 {
		sec3 = make([]byte, len(secs[3]))
		copy(sec3, secs[3])
	}
	return &Reader{Pkg: pkg, sec3Data: sec3}, nil
}

// DecodeBody lazily decodes ONLY the single function body identified by id in O(1)
// and caches it in r.Pkg.Bodies. For whole-program scanning passes (reachability,
// coroutine analysis, escape/inline summaries) prefer DecodeBodyTransient so
// decoded AST trees are not retained simultaneously across hundreds of packages.
func (r *Reader) DecodeBody(id FuncID) (*FuncBody, error) {
	if cached, ok := r.Pkg.Bodies[id]; ok {
		return cached, nil
	}
	body, err := r.DecodeBodyTransient(id)
	if err != nil || body == nil {
		return body, err
	}
	if r.Pkg.Bodies == nil {
		r.Pkg.Bodies = make(map[FuncID]*FuncBody)
	}
	r.Pkg.Bodies[id] = body
	return body, nil
}

// DecodeBodyTransient decodes ONLY the single function body identified by id in
// O(1) without caching it in r.Pkg.Bodies (returning an already-cached body if
// one is present). This keeps peak live Go heap bounded during closed-world
// analysis across hundreds of packages.
func (r *Reader) DecodeBodyTransient(id FuncID) (*FuncBody, error) {
	if r.Pkg.Bodies != nil {
		if cached, ok := r.Pkg.Bodies[id]; ok {
			return cached, nil
		}
	}
	if int(id) >= len(r.Pkg.Funcs) {
		return nil, fmt.Errorf("hir: invalid FuncID %d", id)
	}
	fn := r.Pkg.Funcs[id]
	if fn.BodyLen == 0 {
		return nil, nil
	}
	end := uint64(fn.BodyOffset) + uint64(fn.BodyLen)
	if end > uint64(len(r.sec3Data)) {
		return nil, fmt.Errorf("hir: body slice out of bounds for func %d", id)
	}
	br := &byteReader{b: r.sec3Data[fn.BodyOffset:end]}
	body := decodeBody(br)
	if br.err != nil {
		return nil, fmt.Errorf("hir: decode body %d: %w", id, br.err)
	}
	return body, nil
}

// ClearBodies releases any cached decoded function bodies while preserving the
// encoded sec3Data buffer so bodies can still be decoded on demand.
func (r *Reader) ClearBodies() {
	if r != nil && r.Pkg != nil {
		r.Pkg.Bodies = nil
	}
}

func encodeBody(w *bytes.Buffer, b *FuncBody) {
	writeUvarint(w, uint64(b.Func))
	writeUvarint(w, uint64(len(b.Locals)))
	for _, lv := range b.Locals {
		writeUvarint(w, uint64(lv.Name))
		writeUvarint(w, uint64(lv.Type))
		var flags byte
		if lv.IsParam {
			flags |= 1
		}
		if lv.IsResult {
			flags |= 2
		}
		if lv.InLoop {
			flags |= 4
		}
		w.WriteByte(flags)
		writeBool(w, lv.Escapes)
	}
	encodeStmts(w, b.Stmts)
}

func decodeBody(r *byteReader) *FuncBody {
	b := &FuncBody{Func: FuncID(r.readUvarint())}
	nLoc := int(r.readUvarint())
	b.Locals = make([]LocalVar, nLoc)
	for i := 0; i < nLoc; i++ {
		name := StrID(r.readUvarint())
		typ := TypeID(r.readUvarint())
		flags := r.readByte()
		b.Locals[i] = LocalVar{
			Name:     name,
			Type:     typ,
			IsParam:  (flags & 1) != 0,
			IsResult: (flags & 2) != 0,
			InLoop:   (flags & 4) != 0,
			Escapes:  r.readBool(),
		}
	}
	b.Stmts = decodeStmts(r)
	return b
}

func encodeStmts(w *bytes.Buffer, stmts []Stmt) {
	writeUvarint(w, uint64(len(stmts)))
	for i := range stmts {
		s := &stmts[i]
		w.WriteByte(byte(s.Kind))
		writeVarint(w, int64(s.LocalIdx))
		writeUvarint(w, uint64(s.Label))
		encodeExpr(w, &s.Target)
		encodeExpr(w, &s.Expr)
		encodeExpr(w, &s.Cond)
		encodeStmts(w, s.Body)
		encodeStmts(w, s.ElseBody)
		encodeStmts(w, s.Post)
		if s.Kind == StmtSwitch {
			writeUvarint(w, uint64(len(s.SwitchCases)))
			for _, sc := range s.SwitchCases {
				writeVarint(w, sc.Val)
				writeUvarint(w, uint64(sc.Label))
			}
		}
		writeUvarint(w, uint64(s.Line))
	}
}

func decodeStmts(r *byteReader) []Stmt {
	n := int(r.readUvarint())
	if n == 0 {
		return nil
	}
	out := make([]Stmt, n)
	for i := 0; i < n; i++ {
		kind := StmtKind(r.readByte())
		st := Stmt{
			Kind:     kind,
			LocalIdx: int32(r.readVarint()),
			Label:    StrID(r.readUvarint()),
			Target:   decodeExpr(r),
			Expr:     decodeExpr(r),
			Cond:     decodeExpr(r),
			Body:     decodeStmts(r),
			ElseBody: decodeStmts(r),
			Post:     decodeStmts(r),
		}
		if kind == StmtSwitch {
			nc := int(r.readUvarint())
			if nc > 0 {
				st.SwitchCases = make([]SwitchCase, nc)
				for j := 0; j < nc; j++ {
					st.SwitchCases[j] = SwitchCase{
						Val:   r.readVarint(),
						Label: StrID(r.readUvarint()),
					}
				}
			}
		}
		st.Line = uint32(r.readUvarint())
		out[i] = st
	}
	return out
}

func encodeExpr(w *bytes.Buffer, e *Expr) {
	w.WriteByte(byte(e.Kind))
	if e.Kind == ExprInvalid {
		return
	}
	writeUvarint(w, uint64(e.Type))
	w.WriteByte(byte(e.Op))
	writeVarint(w, e.IntVal)
	writeUvarint(w, math.Float64bits(e.FloatVal))
	writeBool(w, e.BoolVal)
	writeUvarint(w, uint64(e.StrVal))
	writeVarint(w, int64(e.LocalIdx))
	writeVarint(w, int64(e.FieldIdx))
	writeUvarint(w, uint64(e.FuncRef))
	writeUvarint(w, uint64(e.ExtSym))
	writeUvarint(w, uint64(e.Builtin))
	writeUvarint(w, uint64(e.Line))
	writeUvarint(w, uint64(len(e.Args)))
	for i := range e.Args {
		encodeExpr(w, &e.Args[i])
	}
	writeUvarint(w, uint64(len(e.FieldInits)))
	for _, fi := range e.FieldInits {
		writeVarint(w, int64(fi))
	}
}

func decodeExpr(r *byteReader) Expr {
	kind := ExprKind(r.readByte())
	if kind == ExprInvalid {
		return Expr{}
	}
	e := Expr{
		Kind:     kind,
		Type:     TypeID(r.readUvarint()),
		Op:       BinaryOp(r.readByte()),
		IntVal:   r.readVarint(),
		FloatVal: math.Float64frombits(r.readUvarint()),
		BoolVal:  r.readBool(),
		StrVal:   StrID(r.readUvarint()),
		LocalIdx: int32(r.readVarint()),
		FieldIdx: int32(r.readVarint()),
		FuncRef:  FuncID(r.readUvarint()),
		ExtSym:   StrID(r.readUvarint()),
		Builtin:  directive.BuiltinOp(r.readUvarint()),
		Line:     uint32(r.readUvarint()),
	}
	nArgs := int(r.readUvarint())
	if nArgs > 0 {
		e.Args = make([]Expr, nArgs)
		for i := 0; i < nArgs; i++ {
			e.Args[i] = decodeExpr(r)
		}
	}
	nFI := int(r.readUvarint())
	if nFI > 0 {
		e.FieldInits = make([]int32, nFI)
		for i := 0; i < nFI; i++ {
			e.FieldInits[i] = int32(r.readVarint())
		}
	}
	return e
}

func writeUvarint(w *bytes.Buffer, v uint64) {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(buf[:], v)
	w.Write(buf[:n])
}

func writeVarint(w *bytes.Buffer, v int64) {
	var buf [binary.MaxVarintLen64]byte
	n := binary.PutVarint(buf[:], v)
	w.Write(buf[:n])
}

func writeStr(w *bytes.Buffer, s string) {
	writeUvarint(w, uint64(len(s)))
	w.WriteString(s)
}

func writeBool(w *bytes.Buffer, v bool) {
	if v {
		w.WriteByte(1)
	} else {
		w.WriteByte(0)
	}
}

type byteReader struct {
	b   []byte
	pos int
	err error
}

func (r *byteReader) readByte() byte {
	if r.err != nil {
		return 0
	}
	if r.pos >= len(r.b) {
		r.err = fmt.Errorf("unexpected EOF")
		return 0
	}
	v := r.b[r.pos]
	r.pos++
	return v
}

func (r *byteReader) readBool() bool {
	return r.readByte() != 0
}

func (r *byteReader) readUvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b[r.pos:])
	if n <= 0 {
		r.err = fmt.Errorf("invalid uvarint at offset %d", r.pos)
		return 0
	}
	r.pos += n
	return v
}

func (r *byteReader) readVarint() int64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Varint(r.b[r.pos:])
	if n <= 0 {
		r.err = fmt.Errorf("invalid varint at offset %d", r.pos)
		return 0
	}
	r.pos += n
	return v
}

func (r *byteReader) readStr() string {
	n := int(r.readUvarint())
	if r.err != nil {
		return ""
	}
	if n < 0 || r.pos+n > len(r.b) {
		r.err = fmt.Errorf("string out of bounds at offset %d", r.pos)
		return ""
	}
	s := string(r.b[r.pos : r.pos+n])
	r.pos += n
	return s
}
