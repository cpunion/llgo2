package exportcache

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"go/constant"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"sort"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

const bexpMagic = "L2BX02"

var nopos syntax.Pos

// Type encoding tags.
const (
	btagInvalid byte = iota
	btagBasic
	btagPointer
	btagSlice
	btagArray
	btagMap
	btagChan
	btagStruct
	btagSignature
	btagInterface
	btagUnion
	btagTypeParam
	btagLocalNamed
	btagLocalAlias
	btagExtNamed
	btagExtAlias
	btagNamedInst
	btagAliasInst
)

// Constant value encoding tags.
const (
	bconstUnknown byte = iota
	bconstBool
	bconstString
	bconstInt64
	bconstBigInt
	bconstBigRat
	bconstBigFloat
	bconstComplex
)

// GetBinaryExport retrieves raw binary export bytes for typeKey from memory or disk.
func (s *Store) GetBinaryExport(typeKey string) ([]byte, bool) {
	if s == nil || typeKey == "" {
		return nil, false
	}
	s.mu.RLock()
	if b, ok := s.bexpMem[typeKey]; ok {
		s.mu.RUnlock()
		return b, true
	}
	s.mu.RUnlock()

	if s.dir == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(s.dir, "bexp_"+typeKey+".bin"))
	if err != nil || len(data) < len(bexpMagic) {
		return nil, false
	}
	s.mu.Lock()
	s.bexpMem[typeKey] = data
	s.mu.Unlock()
	return data, true
}

// PutBinaryExport serializes pkg's exported API into compact binary export data
// and stores it in memory and on disk under typeKey.
func (s *Store) PutBinaryExport(typeKey string, pkg *types2.Package) bool {
	if s == nil || typeKey == "" || pkg == nil {
		return false
	}
	data, err := EncodePackage(pkg)
	if err != nil || len(data) == 0 {
		return false
	}
	s.mu.Lock()
	s.bexpMem[typeKey] = data
	s.mu.Unlock()
	if s.dir != "" {
		_ = writeAtomic(filepath.Join(s.dir, "bexp_"+typeKey+".bin"), data)
	}
	return true
}

type bexpEncoder struct {
	pkg *types2.Package

	strIdx map[string]uint64
	strs   []string

	extPkgIdx map[string]uint64 // path -> 2..N+1 (0=universe/nil, 1=self)
	extPaths  []string

	localNamedIdx map[*types2.Named]uint64
	localNameds   []*types2.Named

	localAliasIdx map[*types2.Alias]uint64
	localAliases  []*types2.Alias

	consts []*types2.Const
	vars   []*types2.Var
	funcs  []*types2.Func

	tparams []*types2.TypeParam
	err     error
}

// EncodePackage encodes pkg's exported API (plus any transitively reachable
// unexported local named/alias types) into a compact deterministic binary blob.
func EncodePackage(pkg *types2.Package) ([]byte, error) {
	if pkg == nil {
		return nil, errors.New("bexport: nil package")
	}
	enc := &bexpEncoder{
		pkg:           pkg,
		strIdx:        make(map[string]uint64, 64),
		extPkgIdx:     make(map[string]uint64, 16),
		localNamedIdx: make(map[*types2.Named]uint64, 32),
		localAliasIdx: make(map[*types2.Alias]uint64, 16),
	}
	enc.internStr("") // index 0 = empty string

	// Phase 1: Discover all exported package objects and transitively reachable
	// local Named/Alias types and external packages.
	scope := pkg.Scope()
	names := scope.Names() // already sorted by types2.Scope.Names()
	for _, name := range names {
		obj := scope.Lookup(name)
		if obj == nil || !obj.Exported() {
			continue
		}
		switch o := obj.(type) {
		case *types2.Const:
			enc.consts = append(enc.consts, o)
			enc.collectType(o.Type())
		case *types2.Var:
			enc.vars = append(enc.vars, o)
			enc.collectType(o.Type())
		case *types2.Func:
			enc.funcs = append(enc.funcs, o)
			enc.collectType(o.Type())
		case *types2.TypeName:
			if a, ok := o.Type().(*types2.Alias); ok {
				enc.addLocalAlias(a)
			} else if n, ok := o.Type().(*types2.Named); ok {
				enc.addLocalNamed(n)
			} else {
				// Predeclared or unexpected TypeName in package scope.
				return nil, fmt.Errorf("bexport: unsupported TypeName %s: %T", name, o.Type())
			}
		}
	}

	// Process BFS worklist for newly discovered local Named and Alias types.
	namedDone := 0
	aliasDone := 0
	for namedDone < len(enc.localNameds) || aliasDone < len(enc.localAliases) {
		for namedDone < len(enc.localNameds) {
			n := enc.localNameds[namedDone]
			namedDone++
			if tps := n.TypeParams(); tps != nil {
				for i := 0; i < tps.Len(); i++ {
					enc.collectType(tps.At(i).Constraint())
				}
			}
			enc.collectType(n.Underlying())
			for i := 0; i < n.NumMethods(); i++ {
				m := n.Method(i)
				enc.internPkg(m.Pkg())
				enc.collectType(m.Type())
			}
		}
		for aliasDone < len(enc.localAliases) {
			a := enc.localAliases[aliasDone]
			aliasDone++
			if tps := a.TypeParams(); tps != nil {
				for i := 0; i < tps.Len(); i++ {
					enc.collectType(tps.At(i).Constraint())
				}
			}
			enc.collectType(a.Rhs())
		}
	}
	if enc.err != nil {
		return nil, enc.err
	}

	// Topologically sort localAliases so alias i only directly references aliases < i.
	if len(enc.localAliases) > 1 {
		if err := enc.topoSortLocalAliases(); err != nil {
			return nil, err
		}
	}

	// Collect direct import paths.
	var directImports []string
	for _, imp := range pkg.Imports() {
		if imp == nil || imp.Path() == "" || imp.Path() == "unsafe" {
			continue
		}
		directImports = append(directImports, imp.Path())
		enc.internPkg(imp)
	}

	// Phase 2: Encode body into a buffer while finalizing the string table.
	var body bytes.Buffer
	writeUvarint(&body, enc.internStr(pkg.Path()))
	writeUvarint(&body, enc.internStr(pkg.Name()))

	// Direct imports (as pkgIdx).
	writeUvarint(&body, uint64(len(directImports)))
	for _, dp := range directImports {
		writeUvarint(&body, enc.extPkgIdx[dp])
	}

	// Pass 1 table: local Named shells (name + tparam names).
	writeUvarint(&body, uint64(len(enc.localNameds)))
	for _, n := range enc.localNameds {
		writeUvarint(&body, enc.internStr(n.Obj().Name()))
		tps := n.TypeParams()
		tpLen := 0
		if tps != nil {
			tpLen = tps.Len()
		}
		writeUvarint(&body, uint64(tpLen))
		for i := 0; i < tpLen; i++ {
			writeUvarint(&body, enc.internStr(tps.At(i).Obj().Name()))
		}
	}

	// Pass 1b table: local Alias definitions (in topological order, constraints deferred to Pass 2b).
	writeUvarint(&body, uint64(len(enc.localAliases)))
	for _, a := range enc.localAliases {
		writeUvarint(&body, enc.internStr(a.Obj().Name()))
		tps := a.TypeParams()
		tpLen := 0
		if tps != nil {
			tpLen = tps.Len()
		}
		writeUvarint(&body, uint64(tpLen))
		base := len(enc.tparams)
		for i := 0; i < tpLen; i++ {
			tp := tps.At(i)
			writeUvarint(&body, enc.internStr(tp.Obj().Name()))
			enc.tparams = append(enc.tparams, tp)
		}
		enc.writeType(&body, a.Rhs())
		enc.tparams = enc.tparams[:base]
	}

	// Pass 2a: local Named underlying types (BEFORE setting TypeParam constraints,
	// because SetConstraint calls iface()->Underlying() which may expand another local Named!).
	for _, n := range enc.localNameds {
		tps := n.TypeParams()
		tpLen := 0
		if tps != nil {
			tpLen = tps.Len()
		}
		base := len(enc.tparams)
		for i := 0; i < tpLen; i++ {
			enc.tparams = append(enc.tparams, tps.At(i))
		}
		enc.writeType(&body, n.Underlying())
		enc.tparams = enc.tparams[:base]
	}

	// Pass 2b: local Alias and Named TypeParam constraints.
	for _, a := range enc.localAliases {
		tps := a.TypeParams()
		tpLen := 0
		if tps != nil {
			tpLen = tps.Len()
		}
		if tpLen == 0 {
			continue
		}
		base := len(enc.tparams)
		for i := 0; i < tpLen; i++ {
			enc.tparams = append(enc.tparams, tps.At(i))
		}
		for i := 0; i < tpLen; i++ {
			enc.writeType(&body, tps.At(i).Constraint())
		}
		enc.tparams = enc.tparams[:base]
	}
	for _, n := range enc.localNameds {
		tps := n.TypeParams()
		tpLen := 0
		if tps != nil {
			tpLen = tps.Len()
		}
		if tpLen == 0 {
			continue
		}
		base := len(enc.tparams)
		for i := 0; i < tpLen; i++ {
			enc.tparams = append(enc.tparams, tps.At(i))
		}
		for i := 0; i < tpLen; i++ {
			enc.writeType(&body, tps.At(i).Constraint())
		}
		enc.tparams = enc.tparams[:base]
	}

	// Pass 2c: local Named methods.
	for _, n := range enc.localNameds {
		nm := n.NumMethods()
		writeUvarint(&body, uint64(nm))
		for i := 0; i < nm; i++ {
			m := n.Method(i)
			writeUvarint(&body, enc.internStr(m.Name()))
			writeUvarint(&body, enc.internPkg(m.Pkg()))
			sig, ok := m.Type().(*types2.Signature)
			if !ok {
				return nil, fmt.Errorf("bexport: method %s has non-signature type %T", m.Name(), m.Type())
			}
			enc.writeSignature(&body, sig, false)
		}
	}

	// Pass 3: package-level Consts, Vars, Funcs.
	writeUvarint(&body, uint64(len(enc.consts)))
	for _, c := range enc.consts {
		writeUvarint(&body, enc.internStr(c.Name()))
		enc.writeType(&body, c.Type())
		enc.writeConstVal(&body, c.Val())
	}

	writeUvarint(&body, uint64(len(enc.vars)))
	for _, v := range enc.vars {
		writeUvarint(&body, enc.internStr(v.Name()))
		enc.writeType(&body, v.Type())
	}

	writeUvarint(&body, uint64(len(enc.funcs)))
	for _, fn := range enc.funcs {
		writeUvarint(&body, enc.internStr(fn.Name()))
		sig, ok := fn.Type().(*types2.Signature)
		if !ok {
			return nil, fmt.Errorf("bexport: func %s has non-signature type %T", fn.Name(), fn.Type())
		}
		enc.writeSignature(&body, sig, false)
	}

	if enc.err != nil {
		return nil, enc.err
	}

	// Assemble final output: magic + string table + external package paths + body.
	var out bytes.Buffer
	out.Grow(len(bexpMagic) + len(enc.strs)*12 + len(enc.extPaths)*16 + body.Len() + 32)
	out.WriteString(bexpMagic)

	writeUvarint(&out, uint64(len(enc.strs)))
	for _, s := range enc.strs {
		writeUvarint(&out, uint64(len(s)))
		out.WriteString(s)
	}

	writeUvarint(&out, uint64(len(enc.extPaths)))
	for _, p := range enc.extPaths {
		writeUvarint(&out, uint64(len(p)))
		out.WriteString(p)
	}

	out.Write(body.Bytes())
	return out.Bytes(), nil
}

func (e *bexpEncoder) internStr(s string) uint64 {
	if idx, ok := e.strIdx[s]; ok {
		return idx
	}
	idx := uint64(len(e.strs))
	e.strs = append(e.strs, s)
	e.strIdx[s] = idx
	return idx
}

func (e *bexpEncoder) internPkg(p *types2.Package) uint64 {
	if p == nil {
		return 0 // universe
	}
	if p == e.pkg || p.Path() == e.pkg.Path() {
		return 1 // self
	}
	path := p.Path()
	if idx, ok := e.extPkgIdx[path]; ok {
		return idx
	}
	idx := uint64(len(e.extPaths)) + 2
	e.extPaths = append(e.extPaths, path)
	e.extPkgIdx[path] = idx
	return idx
}

func (e *bexpEncoder) addLocalNamed(n *types2.Named) {
	orig := n.Origin()
	if _, ok := e.localNamedIdx[orig]; ok {
		return
	}
	obj := orig.Obj()
	if obj == nil || obj.Pkg() != e.pkg {
		return
	}
	if e.pkg.Scope().Lookup(obj.Name()) != obj {
		if e.err == nil {
			e.err = fmt.Errorf("bexport: non-package-scope named type %s", obj.Name())
		}
		return
	}
	idx := uint64(len(e.localNameds))
	e.localNameds = append(e.localNameds, orig)
	e.localNamedIdx[orig] = idx
}

func (e *bexpEncoder) addLocalAlias(a *types2.Alias) {
	orig := a.Origin()
	if _, ok := e.localAliasIdx[orig]; ok {
		return
	}
	obj := orig.Obj()
	if obj == nil || obj.Pkg() != e.pkg {
		return
	}
	if e.pkg.Scope().Lookup(obj.Name()) != obj {
		if e.err == nil {
			e.err = fmt.Errorf("bexport: non-package-scope alias type %s", obj.Name())
		}
		return
	}
	idx := uint64(len(e.localAliases))
	e.localAliases = append(e.localAliases, orig)
	e.localAliasIdx[orig] = idx
}

func (e *bexpEncoder) collectType(t types2.Type) {
	if t == nil || e.err != nil {
		return
	}
	switch t := t.(type) {
	case *types2.Basic, *types2.TypeParam:
		return
	case *types2.Pointer:
		e.collectType(t.Elem())
	case *types2.Slice:
		e.collectType(t.Elem())
	case *types2.Array:
		e.collectType(t.Elem())
	case *types2.Map:
		e.collectType(t.Key())
		e.collectType(t.Elem())
	case *types2.Chan:
		e.collectType(t.Elem())
	case *types2.Struct:
		for i := 0; i < t.NumFields(); i++ {
			f := t.Field(i)
			e.internPkg(f.Pkg())
			e.collectType(f.Type())
		}
	case *types2.Signature:
		if rtp := t.RecvTypeParams(); rtp != nil {
			for i := 0; i < rtp.Len(); i++ {
				e.collectType(rtp.At(i).Constraint())
			}
		}
		if tp := t.TypeParams(); tp != nil {
			for i := 0; i < tp.Len(); i++ {
				e.collectType(tp.At(i).Constraint())
			}
		}
		if r := t.Recv(); r != nil {
			e.internPkg(r.Pkg())
			e.collectType(r.Type())
		}
		if ps := t.Params(); ps != nil {
			for i := 0; i < ps.Len(); i++ {
				e.internPkg(ps.At(i).Pkg())
				e.collectType(ps.At(i).Type())
			}
		}
		if rs := t.Results(); rs != nil {
			for i := 0; i < rs.Len(); i++ {
				e.internPkg(rs.At(i).Pkg())
				e.collectType(rs.At(i).Type())
			}
		}
	case *types2.Interface:
		for i := 0; i < t.NumExplicitMethods(); i++ {
			m := t.ExplicitMethod(i)
			e.internPkg(m.Pkg())
			if sig, ok := m.Type().(*types2.Signature); ok {
				// Skip sig.Recv() since it points back to the enclosing interface/Named.
				if ps := sig.Params(); ps != nil {
					for j := 0; j < ps.Len(); j++ {
						e.internPkg(ps.At(j).Pkg())
						e.collectType(ps.At(j).Type())
					}
				}
				if rs := sig.Results(); rs != nil {
					for j := 0; j < rs.Len(); j++ {
						e.internPkg(rs.At(j).Pkg())
						e.collectType(rs.At(j).Type())
					}
				}
			}
		}
		for i := 0; i < t.NumEmbeddeds(); i++ {
			e.collectType(t.EmbeddedType(i))
		}
	case *types2.Union:
		for i := 0; i < t.Len(); i++ {
			e.collectType(t.Term(i).Type())
		}
	case *types2.Named:
		orig := t.Origin()
		obj := orig.Obj()
		if obj != nil {
			if obj.Pkg() == e.pkg {
				e.addLocalNamed(orig)
			} else {
				e.internPkg(obj.Pkg())
			}
		}
		if targs := t.TypeArgs(); targs != nil {
			for i := 0; i < targs.Len(); i++ {
				e.collectType(targs.At(i))
			}
		}
	case *types2.Alias:
		orig := t.Origin()
		obj := orig.Obj()
		if obj != nil {
			if obj.Pkg() == e.pkg {
				e.addLocalAlias(orig)
			} else {
				e.internPkg(obj.Pkg())
			}
		}
		if targs := t.TypeArgs(); targs != nil {
			for i := 0; i < targs.Len(); i++ {
				e.collectType(targs.At(i))
			}
		}
	default:
		if e.err == nil {
			e.err = fmt.Errorf("bexport: unsupported type %T", t)
		}
	}
}

func (e *bexpEncoder) topoSortLocalAliases() error {
	// Sort by name first for deterministic tie-breaking.
	sort.Slice(e.localAliases, func(i, j int) bool {
		return e.localAliases[i].Obj().Name() < e.localAliases[j].Obj().Name()
	})
	state := make(map[*types2.Alias]int, len(e.localAliases)) // 0=unvisited, 1=visiting, 2=done
	sorted := make([]*types2.Alias, 0, len(e.localAliases))

	var visitAlias func(a *types2.Alias) error
	var walkType func(t types2.Type) error
	walkType = func(t types2.Type) error {
		if t == nil {
			return nil
		}
		switch t := t.(type) {
		case *types2.Basic, *types2.TypeParam:
			return nil
		case *types2.Pointer:
			return walkType(t.Elem())
		case *types2.Slice:
			return walkType(t.Elem())
		case *types2.Array:
			return walkType(t.Elem())
		case *types2.Map:
			if err := walkType(t.Key()); err != nil {
				return err
			}
			return walkType(t.Elem())
		case *types2.Chan:
			return walkType(t.Elem())
		case *types2.Struct:
			for i := 0; i < t.NumFields(); i++ {
				if err := walkType(t.Field(i).Type()); err != nil {
					return err
				}
			}
		case *types2.Signature:
			if r := t.Recv(); r != nil {
				if err := walkType(r.Type()); err != nil {
					return err
				}
			}
			if ps := t.Params(); ps != nil {
				for i := 0; i < ps.Len(); i++ {
					if err := walkType(ps.At(i).Type()); err != nil {
						return err
					}
				}
			}
			if rs := t.Results(); rs != nil {
				for i := 0; i < rs.Len(); i++ {
					if err := walkType(rs.At(i).Type()); err != nil {
						return err
					}
				}
			}
		case *types2.Interface:
			for i := 0; i < t.NumExplicitMethods(); i++ {
				if sig, ok := t.ExplicitMethod(i).Type().(*types2.Signature); ok {
					if ps := sig.Params(); ps != nil {
						for j := 0; j < ps.Len(); j++ {
							if err := walkType(ps.At(j).Type()); err != nil {
								return err
							}
						}
					}
					if rs := sig.Results(); rs != nil {
						for j := 0; j < rs.Len(); j++ {
							if err := walkType(rs.At(j).Type()); err != nil {
								return err
							}
						}
					}
				}
			}
			for i := 0; i < t.NumEmbeddeds(); i++ {
				if err := walkType(t.EmbeddedType(i)); err != nil {
					return err
				}
			}
		case *types2.Union:
			for i := 0; i < t.Len(); i++ {
				if err := walkType(t.Term(i).Type()); err != nil {
					return err
				}
			}
		case *types2.Named:
			// Named shells exist before aliases, so only check type args!
			if targs := t.TypeArgs(); targs != nil {
				for i := 0; i < targs.Len(); i++ {
					if err := walkType(targs.At(i)); err != nil {
						return err
					}
				}
			}
		case *types2.Alias:
			orig := t.Origin()
			if _, isLocal := e.localAliasIdx[orig]; isLocal {
				if err := visitAlias(orig); err != nil {
					return err
				}
			}
			if targs := t.TypeArgs(); targs != nil {
				for i := 0; i < targs.Len(); i++ {
					if err := walkType(targs.At(i)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	visitAlias = func(a *types2.Alias) error {
		switch state[a] {
		case 2:
			return nil
		case 1:
			return fmt.Errorf("bexport: cyclic local alias %s", a.Obj().Name())
		}
		state[a] = 1
		if tps := a.TypeParams(); tps != nil {
			for i := 0; i < tps.Len(); i++ {
				if err := walkType(tps.At(i).Constraint()); err != nil {
					return err
				}
			}
		}
		if err := walkType(a.Rhs()); err != nil {
			return err
		}
		state[a] = 2
		sorted = append(sorted, a)
		return nil
	}

	for _, a := range e.localAliases {
		if err := visitAlias(a); err != nil {
			return err
		}
	}
	e.localAliases = sorted
	for i, a := range e.localAliases {
		e.localAliasIdx[a] = uint64(i)
	}
	return nil
}

func (e *bexpEncoder) writeType(w *bytes.Buffer, t types2.Type) {
	if e.err != nil {
		return
	}
	if t == nil {
		w.WriteByte(btagInvalid)
		return
	}
	switch t := t.(type) {
	case *types2.Basic:
		w.WriteByte(btagBasic)
		w.WriteByte(byte(t.Kind()))
		var aliasFlag byte
		if t.Kind() == types2.Byte && t.Name() == "byte" {
			aliasFlag = 1
		} else if t.Kind() == types2.Rune && t.Name() == "rune" {
			aliasFlag = 2
		}
		w.WriteByte(aliasFlag)
	case *types2.Pointer:
		w.WriteByte(btagPointer)
		e.writeType(w, t.Elem())
	case *types2.Slice:
		w.WriteByte(btagSlice)
		e.writeType(w, t.Elem())
	case *types2.Array:
		w.WriteByte(btagArray)
		writeVarint(w, t.Len())
		e.writeType(w, t.Elem())
	case *types2.Map:
		w.WriteByte(btagMap)
		e.writeType(w, t.Key())
		e.writeType(w, t.Elem())
	case *types2.Chan:
		w.WriteByte(btagChan)
		w.WriteByte(byte(t.Dir()))
		e.writeType(w, t.Elem())
	case *types2.Struct:
		w.WriteByte(btagStruct)
		nf := t.NumFields()
		writeUvarint(w, uint64(nf))
		for i := 0; i < nf; i++ {
			f := t.Field(i)
			writeUvarint(w, e.internStr(f.Name()))
			writeUvarint(w, e.internPkg(f.Pkg()))
			e.writeType(w, f.Type())
			var emb byte
			if f.Embedded() {
				emb = 1
			}
			w.WriteByte(emb)
			writeUvarint(w, e.internStr(t.Tag(i)))
		}
	case *types2.Signature:
		w.WriteByte(btagSignature)
		e.writeSignature(w, t, false)
	case *types2.Interface:
		w.WriteByte(btagInterface)
		var flags byte
		if t.IsImplicit() {
			flags |= 1
		}
		w.WriteByte(flags)
		nm := t.NumExplicitMethods()
		writeUvarint(w, uint64(nm))
		for i := 0; i < nm; i++ {
			m := t.ExplicitMethod(i)
			writeUvarint(w, e.internStr(m.Name()))
			writeUvarint(w, e.internPkg(m.Pkg()))
			sig, ok := m.Type().(*types2.Signature)
			if !ok {
				e.err = fmt.Errorf("bexport: interface method %s non-signature %T", m.Name(), m.Type())
				return
			}
			e.writeSignature(w, sig, true)
		}
		ne := t.NumEmbeddeds()
		writeUvarint(w, uint64(ne))
		for i := 0; i < ne; i++ {
			e.writeType(w, t.EmbeddedType(i))
		}
	case *types2.Union:
		w.WriteByte(btagUnion)
		nt := t.Len()
		writeUvarint(w, uint64(nt))
		for i := 0; i < nt; i++ {
			term := t.Term(i)
			var tilde byte
			if term.Tilde() {
				tilde = 1
			}
			w.WriteByte(tilde)
			e.writeType(w, term.Type())
		}
	case *types2.TypeParam:
		found := -1
		for i := len(e.tparams) - 1; i >= 0; i-- {
			if e.tparams[i] == t {
				found = i
				break
			}
		}
		if found < 0 {
			e.err = fmt.Errorf("bexport: unbound type param %s", t.Obj().Name())
			return
		}
		w.WriteByte(btagTypeParam)
		writeUvarint(w, uint64(found))
	case *types2.Named:
		targs := t.TypeArgs()
		if targs != nil && targs.Len() > 0 {
			w.WriteByte(btagNamedInst)
			e.writeNamedOrigin(w, t.Origin())
			writeUvarint(w, uint64(targs.Len()))
			for i := 0; i < targs.Len(); i++ {
				e.writeType(w, targs.At(i))
			}
			return
		}
		e.writeNamedOrigin(w, t.Origin())
	case *types2.Alias:
		targs := t.TypeArgs()
		if targs != nil && targs.Len() > 0 {
			w.WriteByte(btagAliasInst)
			e.writeAliasOrigin(w, t.Origin())
			writeUvarint(w, uint64(targs.Len()))
			for i := 0; i < targs.Len(); i++ {
				e.writeType(w, targs.At(i))
			}
			return
		}
		e.writeAliasOrigin(w, t.Origin())
	default:
		e.err = fmt.Errorf("bexport: cannot encode type %T", t)
	}
}

func (e *bexpEncoder) writeNamedOrigin(w *bytes.Buffer, orig *types2.Named) {
	if idx, ok := e.localNamedIdx[orig]; ok {
		w.WriteByte(btagLocalNamed)
		writeUvarint(w, idx)
		return
	}
	obj := orig.Obj()
	if obj == nil {
		e.err = errors.New("bexport: named type with nil obj")
		return
	}
	w.WriteByte(btagExtNamed)
	writeUvarint(w, e.internPkg(obj.Pkg()))
	writeUvarint(w, e.internStr(obj.Name()))
}

func (e *bexpEncoder) writeAliasOrigin(w *bytes.Buffer, orig *types2.Alias) {
	if idx, ok := e.localAliasIdx[orig]; ok {
		w.WriteByte(btagLocalAlias)
		writeUvarint(w, idx)
		return
	}
	obj := orig.Obj()
	if obj == nil {
		e.err = errors.New("bexport: alias type with nil obj")
		return
	}
	w.WriteByte(btagExtAlias)
	writeUvarint(w, e.internPkg(obj.Pkg()))
	writeUvarint(w, e.internStr(obj.Name()))
}

func (e *bexpEncoder) writeSignature(w *bytes.Buffer, sig *types2.Signature, omitRecv bool) {
	var flags byte
	if sig.Variadic() {
		flags |= 1
	}
	recv := sig.Recv()
	if omitRecv {
		recv = nil
	}
	if recv != nil {
		flags |= 2
	}
	rtp := sig.RecvTypeParams()
	if omitRecv {
		rtp = nil
	}
	if rtp != nil && rtp.Len() > 0 {
		flags |= 4
	}
	tp := sig.TypeParams()
	if tp != nil && tp.Len() > 0 {
		flags |= 8
	}
	w.WriteByte(flags)

	base := len(e.tparams)
	if (flags & 4) != 0 {
		writeUvarint(w, uint64(rtp.Len()))
		for i := 0; i < rtp.Len(); i++ {
			t := rtp.At(i)
			writeUvarint(w, e.internStr(t.Obj().Name()))
			e.tparams = append(e.tparams, t)
		}
		for i := 0; i < rtp.Len(); i++ {
			e.writeType(w, rtp.At(i).Constraint())
		}
	}
	if (flags & 8) != 0 {
		writeUvarint(w, uint64(tp.Len()))
		for i := 0; i < tp.Len(); i++ {
			t := tp.At(i)
			writeUvarint(w, e.internStr(t.Obj().Name()))
			e.tparams = append(e.tparams, t)
		}
		for i := 0; i < tp.Len(); i++ {
			e.writeType(w, tp.At(i).Constraint())
		}
	}
	if (flags & 2) != 0 {
		writeUvarint(w, e.internStr(recv.Name()))
		writeUvarint(w, e.internPkg(recv.Pkg()))
		e.writeType(w, recv.Type())
	}
	e.writeTuple(w, sig.Params())
	e.writeTuple(w, sig.Results())
	e.tparams = e.tparams[:base]
}

func (e *bexpEncoder) writeTuple(w *bytes.Buffer, tup *types2.Tuple) {
	if tup == nil {
		writeUvarint(w, 0)
		return
	}
	n := tup.Len()
	writeUvarint(w, uint64(n))
	for i := 0; i < n; i++ {
		v := tup.At(i)
		writeUvarint(w, e.internStr(v.Name()))
		writeUvarint(w, e.internPkg(v.Pkg()))
		e.writeType(w, v.Type())
	}
}

func (e *bexpEncoder) writeConstVal(w *bytes.Buffer, v constant.Value) {
	if v == nil || v.Kind() == constant.Unknown {
		w.WriteByte(bconstUnknown)
		return
	}
	if v.Kind() == constant.Complex {
		w.WriteByte(bconstComplex)
		e.writeConstVal(w, constant.Real(v))
		e.writeConstVal(w, constant.Imag(v))
		return
	}
	switch x := constant.Val(v).(type) {
	case bool:
		w.WriteByte(bconstBool)
		if x {
			w.WriteByte(1)
		} else {
			w.WriteByte(0)
		}
	case string:
		w.WriteByte(bconstString)
		writeUvarint(w, e.internStr(x))
	case int64:
		w.WriteByte(bconstInt64)
		writeVarint(w, x)
	case *big.Int:
		w.WriteByte(bconstBigInt)
		writeUvarint(w, e.internStr(x.Text(16)))
	case *big.Rat:
		w.WriteByte(bconstBigRat)
		writeUvarint(w, e.internStr(x.Num().Text(16)))
		writeUvarint(w, e.internStr(x.Denom().Text(16)))
	case *big.Float:
		b, err := x.GobEncode()
		if err != nil {
			e.err = err
			return
		}
		w.WriteByte(bconstBigFloat)
		writeUvarint(w, uint64(len(b)))
		w.Write(b)
	default:
		e.err = fmt.Errorf("bexport: unsupported constant value %T", x)
	}
}

type bexpDecoder struct {
	data []byte
	pos  int

	strs    []string
	extPkgs []*types2.Package // extPkgs[i] corresponds to pkgIdx = i + 2
	pkg     *types2.Package
	ctxt    *types2.Context

	localNameds []*types2.Named
	localAliases []*types2.Alias
	tparams     []*types2.TypeParam
	ifaces      []*types2.Interface
}

// DecodePackage reconstructs a complete *types2.Package from binary export data
// produced by EncodePackage. External package references are resolved through
// importer; if prefetch != nil it is invoked once with all external package paths
// before importing them sequentially.
func DecodePackage(data []byte, importer types2.Importer, prefetch func([]string)) (*types2.Package, error) {
	if len(data) < len(bexpMagic) || string(data[:len(bexpMagic)]) != bexpMagic {
		return nil, errors.New("bexport: bad magic")
	}
	d := &bexpDecoder{
		data: data,
		pos:  len(bexpMagic),
		ctxt: types2.NewContext(),
	}

	// String table.
	nStrs, err := d.readUvarint()
	if err != nil || nStrs > 1<<22 {
		return nil, errors.New("bexport: corrupt string table")
	}
	d.strs = make([]string, nStrs)
	for i := uint64(0); i < nStrs; i++ {
		s, err := d.readRawString()
		if err != nil {
			return nil, err
		}
		d.strs[i] = s
	}

	// External package paths.
	nExt, err := d.readUvarint()
	if err != nil || nExt > 1<<18 {
		return nil, errors.New("bexport: corrupt ext pkg table")
	}
	extPaths := make([]string, nExt)
	for i := uint64(0); i < nExt; i++ {
		p, err := d.readRawString()
		if err != nil {
			return nil, err
		}
		extPaths[i] = p
	}
	if prefetch != nil && len(extPaths) > 1 {
		prefetch(extPaths)
	}
	d.extPkgs = make([]*types2.Package, nExt)
	for i, p := range extPaths {
		if p == "unsafe" {
			d.extPkgs[i] = types2.Unsafe
			continue
		}
		if importer == nil {
			return nil, fmt.Errorf("bexport: missing importer for %q", p)
		}
		impPkg, err := importer.Import(p)
		if err != nil || impPkg == nil {
			return nil, fmt.Errorf("bexport: import %q: %w", p, err)
		}
		d.extPkgs[i] = impPkg
	}

	pkgPath, err := d.readStr()
	if err != nil {
		return nil, err
	}
	pkgName, err := d.readStr()
	if err != nil {
		return nil, err
	}
	d.pkg = types2.NewPackage(pkgPath, pkgName)

	// Direct imports.
	nDirImp, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	directImps := make([]*types2.Package, 0, nDirImp)
	for i := uint64(0); i < nDirImp; i++ {
		pidx, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		p, err := d.lookupPkg(pidx)
		if err != nil {
			return nil, err
		}
		if p != nil {
			directImps = append(directImps, p)
		}
	}
	d.pkg.SetImports(directImps)

	// Pass 1: Local Named shells & their TypeParam shells.
	nNamed, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	d.localNameds = make([]*types2.Named, nNamed)
	namedTParams := make([][]*types2.TypeParam, nNamed)
	for i := uint64(0); i < nNamed; i++ {
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		nTP, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		tn := types2.NewTypeName(nopos, d.pkg, name, nil)
		named := types2.NewNamed(tn, nil, nil)
		if nTP > 0 {
			tps := make([]*types2.TypeParam, nTP)
			for j := uint64(0); j < nTP; j++ {
				tpName, err := d.readStr()
				if err != nil {
					return nil, err
				}
				tps[j] = types2.NewTypeParam(types2.NewTypeName(nopos, d.pkg, tpName, nil), nil)
			}
			named.SetTypeParams(tps)
			namedTParams[i] = tps
		}
		d.localNameds[i] = named
		d.pkg.Scope().Insert(tn)
	}

	// Pass 1b: Local Alias definitions (already topologically sorted; constraints set in Pass 2b).
	nAlias, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	d.localAliases = make([]*types2.Alias, nAlias)
	aliasTParams := make([][]*types2.TypeParam, nAlias)
	for i := uint64(0); i < nAlias; i++ {
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		nTP, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		base := len(d.tparams)
		var tps []*types2.TypeParam
		if nTP > 0 {
			tps = make([]*types2.TypeParam, nTP)
			for j := uint64(0); j < nTP; j++ {
				tpName, err := d.readStr()
				if err != nil {
					return nil, err
				}
				tps[j] = types2.NewTypeParam(types2.NewTypeName(nopos, d.pkg, tpName, nil), nil)
				d.tparams = append(d.tparams, tps[j])
			}
		}
		rhs, err := d.readType()
		if err != nil {
			return nil, err
		}
		d.tparams = d.tparams[:base]

		tn := types2.NewTypeName(nopos, d.pkg, name, nil)
		al := types2.NewAlias(tn, rhs)
		if len(tps) > 0 {
			al.SetTypeParams(tps)
			aliasTParams[i] = tps
		}
		d.localAliases[i] = al
		d.pkg.Scope().Insert(tn)
	}

	// Pass 2a: Local Named underlying types (must complete BEFORE any SetConstraint,
	// because SetConstraint inspects constraint.Underlying() which may expand local Named types).
	for i := uint64(0); i < nNamed; i++ {
		tps := namedTParams[i]
		base := len(d.tparams)
		d.tparams = append(d.tparams, tps...)
		u, err := d.readType()
		if err != nil {
			return nil, err
		}
		if u == nil {
			return nil, fmt.Errorf("bexport: nil underlying type for %s", d.localNameds[i].Obj().Name())
		}
		d.localNameds[i].SetUnderlying(u)
		d.tparams = d.tparams[:base]
	}

	// Pass 2b: Local Alias and Named TypeParam constraints.
	for i := uint64(0); i < nAlias; i++ {
		tps := aliasTParams[i]
		if len(tps) == 0 {
			continue
		}
		base := len(d.tparams)
		d.tparams = append(d.tparams, tps...)
		for _, tp := range tps {
			c, err := d.readType()
			if err != nil {
				return nil, err
			}
			tp.SetConstraint(c)
		}
		d.tparams = d.tparams[:base]
	}
	for i := uint64(0); i < nNamed; i++ {
		tps := namedTParams[i]
		if len(tps) == 0 {
			continue
		}
		base := len(d.tparams)
		d.tparams = append(d.tparams, tps...)
		for _, tp := range tps {
			c, err := d.readType()
			if err != nil {
				return nil, err
			}
			tp.SetConstraint(c)
		}
		d.tparams = d.tparams[:base]
	}

	// Pass 2c: Local Named methods.
	for i := uint64(0); i < nNamed; i++ {
		nm, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		for j := uint64(0); j < nm; j++ {
			mName, err := d.readStr()
			if err != nil {
				return nil, err
			}
			pidx, err := d.readUvarint()
			if err != nil {
				return nil, err
			}
			mPkg, err := d.lookupPkg(pidx)
			if err != nil {
				return nil, err
			}
			sig, err := d.readSignature()
			if err != nil {
				return nil, err
			}
			d.localNameds[i].AddMethod(types2.NewFunc(nopos, mPkg, mName, sig))
		}
	}

	// Pass 3: Package-level Consts, Vars, Funcs.
	nConsts, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < nConsts; i++ {
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		typ, err := d.readType()
		if err != nil {
			return nil, err
		}
		val, err := d.readConstVal()
		if err != nil {
			return nil, err
		}
		d.pkg.Scope().Insert(types2.NewConst(nopos, d.pkg, name, typ, val))
	}

	nVars, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < nVars; i++ {
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		typ, err := d.readType()
		if err != nil {
			return nil, err
		}
		d.pkg.Scope().Insert(types2.NewVar(nopos, d.pkg, name, typ))
	}

	nFuncs, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	for i := uint64(0); i < nFuncs; i++ {
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		sig, err := d.readSignature()
		if err != nil {
			return nil, err
		}
		d.pkg.Scope().Insert(types2.NewFunc(nopos, d.pkg, name, sig))
	}

	// Pass 4: Eagerly compute interface type sets so concurrent readers never race.
	for _, it := range d.ifaces {
		_ = it.NumMethods()
	}
	d.pkg.MarkComplete()
	return d.pkg, nil
}

func (d *bexpDecoder) lookupPkg(idx uint64) (*types2.Package, error) {
	switch idx {
	case 0:
		return nil, nil
	case 1:
		return d.pkg, nil
	default:
		ei := idx - 2
		if ei >= uint64(len(d.extPkgs)) {
			return nil, fmt.Errorf("bexport: bad pkg idx %d", idx)
		}
		return d.extPkgs[ei], nil
	}
}

func (d *bexpDecoder) lookupObj(pidx uint64, name string) (types2.Object, error) {
	if pidx == 0 {
		obj := types2.Universe.Lookup(name)
		if obj == nil {
			return nil, fmt.Errorf("bexport: universe object %q not found", name)
		}
		return obj, nil
	}
	p, err := d.lookupPkg(pidx)
	if err != nil {
		return nil, err
	}
	obj := p.Scope().Lookup(name)
	if obj == nil {
		return nil, fmt.Errorf("bexport: object %s.%s not found", p.Path(), name)
	}
	return obj, nil
}

func (d *bexpDecoder) readType() (types2.Type, error) {
	tag, err := d.readByte()
	if err != nil {
		return nil, err
	}
	switch tag {
	case btagInvalid:
		return types2.Typ[types2.Invalid], nil
	case btagBasic:
		kb, err := d.readByte()
		if err != nil {
			return nil, err
		}
		af, err := d.readByte()
		if err != nil {
			return nil, err
		}
		if af == 1 {
			return types2.Universe.Lookup("byte").Type(), nil
		}
		if af == 2 {
			return types2.Universe.Lookup("rune").Type(), nil
		}
		if int(kb) >= len(types2.Typ) {
			return nil, fmt.Errorf("bexport: invalid basic kind %d", kb)
		}
		return types2.Typ[types2.BasicKind(kb)], nil
	case btagPointer:
		elem, err := d.readType()
		if err != nil {
			return nil, err
		}
		return types2.NewPointer(elem), nil
	case btagSlice:
		elem, err := d.readType()
		if err != nil {
			return nil, err
		}
		return types2.NewSlice(elem), nil
	case btagArray:
		n, err := d.readVarint()
		if err != nil {
			return nil, err
		}
		elem, err := d.readType()
		if err != nil {
			return nil, err
		}
		return types2.NewArray(elem, n), nil
	case btagMap:
		k, err := d.readType()
		if err != nil {
			return nil, err
		}
		v, err := d.readType()
		if err != nil {
			return nil, err
		}
		return types2.NewMap(k, v), nil
	case btagChan:
		dir, err := d.readByte()
		if err != nil {
			return nil, err
		}
		elem, err := d.readType()
		if err != nil {
			return nil, err
		}
		return types2.NewChan(types2.ChanDir(dir), elem), nil
	case btagStruct:
		nf, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		fields := make([]*types2.Var, nf)
		tags := make([]string, nf)
		hasTags := false
		for i := uint64(0); i < nf; i++ {
			name, err := d.readStr()
			if err != nil {
				return nil, err
			}
			pidx, err := d.readUvarint()
			if err != nil {
				return nil, err
			}
			fPkg, err := d.lookupPkg(pidx)
			if err != nil {
				return nil, err
			}
			ft, err := d.readType()
			if err != nil {
				return nil, err
			}
			emb, err := d.readByte()
			if err != nil {
				return nil, err
			}
			tg, err := d.readStr()
			if err != nil {
				return nil, err
			}
			fields[i] = types2.NewField(nopos, fPkg, name, ft, emb != 0)
			tags[i] = tg
			if tg != "" {
				hasTags = true
			}
		}
		if !hasTags {
			tags = nil
		}
		return types2.NewStruct(fields, tags), nil
	case btagSignature:
		return d.readSignature()
	case btagInterface:
		flags, err := d.readByte()
		if err != nil {
			return nil, err
		}
		nm, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		var methods []*types2.Func
		if nm > 0 {
			methods = make([]*types2.Func, nm)
			for i := uint64(0); i < nm; i++ {
				mName, err := d.readStr()
				if err != nil {
					return nil, err
				}
				pidx, err := d.readUvarint()
				if err != nil {
					return nil, err
				}
				mPkg, err := d.lookupPkg(pidx)
				if err != nil {
					return nil, err
				}
				sig, err := d.readSignature()
				if err != nil {
					return nil, err
				}
				methods[i] = types2.NewFunc(nopos, mPkg, mName, sig)
			}
		}
		ne, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		var embeds []types2.Type
		if ne > 0 {
			embeds = make([]types2.Type, ne)
			for i := uint64(0); i < ne; i++ {
				et, err := d.readType()
				if err != nil {
					return nil, err
				}
				embeds[i] = et
			}
		}
		it := types2.NewInterfaceType(methods, embeds)
		if (flags & 1) != 0 {
			it.MarkImplicit()
		}
		if nm > 0 || ne > 0 {
			d.ifaces = append(d.ifaces, it)
		}
		return it, nil
	case btagUnion:
		nt, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		terms := make([]*types2.Term, nt)
		for i := uint64(0); i < nt; i++ {
			tilde, err := d.readByte()
			if err != nil {
				return nil, err
			}
			tt, err := d.readType()
			if err != nil {
				return nil, err
			}
			terms[i] = types2.NewTerm(tilde != 0, tt)
		}
		return types2.NewUnion(terms), nil
	case btagTypeParam:
		idx, err := d.readUvarint()
		if err != nil || idx >= uint64(len(d.tparams)) {
			return nil, fmt.Errorf("bexport: bad tparam idx %d", idx)
		}
		return d.tparams[idx], nil
	case btagLocalNamed:
		idx, err := d.readUvarint()
		if err != nil || idx >= uint64(len(d.localNameds)) {
			return nil, fmt.Errorf("bexport: bad local named idx %d", idx)
		}
		return d.localNameds[idx], nil
	case btagLocalAlias:
		idx, err := d.readUvarint()
		if err != nil || idx >= uint64(len(d.localAliases)) {
			return nil, fmt.Errorf("bexport: bad local alias idx %d", idx)
		}
		return d.localAliases[idx], nil
	case btagExtNamed:
		pidx, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		obj, err := d.lookupObj(pidx, name)
		if err != nil {
			return nil, err
		}
		return obj.Type(), nil
	case btagExtAlias:
		pidx, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		obj, err := d.lookupObj(pidx, name)
		if err != nil {
			return nil, err
		}
		return obj.Type(), nil
	case btagNamedInst:
		orig, err := d.readType()
		if err != nil {
			return nil, err
		}
		nArgs, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		targs := make([]types2.Type, nArgs)
		for i := uint64(0); i < nArgs; i++ {
			ta, err := d.readType()
			if err != nil {
				return nil, err
			}
			targs[i] = ta
		}
		return types2.Instantiate(d.ctxt, orig, targs, false)
	case btagAliasInst:
		orig, err := d.readType()
		if err != nil {
			return nil, err
		}
		nArgs, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		targs := make([]types2.Type, nArgs)
		for i := uint64(0); i < nArgs; i++ {
			ta, err := d.readType()
			if err != nil {
				return nil, err
			}
			targs[i] = ta
		}
		return types2.Instantiate(d.ctxt, orig, targs, false)
	default:
		return nil, fmt.Errorf("bexport: unknown type tag %d", tag)
	}
}

func (d *bexpDecoder) readSignature() (*types2.Signature, error) {
	flags, err := d.readByte()
	if err != nil {
		return nil, err
	}
	base := len(d.tparams)
	var recvTPs []*types2.TypeParam
	if (flags & 4) != 0 {
		n, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		recvTPs = make([]*types2.TypeParam, n)
		for i := uint64(0); i < n; i++ {
			tpName, err := d.readStr()
			if err != nil {
				return nil, err
			}
			recvTPs[i] = types2.NewTypeParam(types2.NewTypeName(nopos, d.pkg, tpName, nil), nil)
			d.tparams = append(d.tparams, recvTPs[i])
		}
		for i := uint64(0); i < n; i++ {
			c, err := d.readType()
			if err != nil {
				return nil, err
			}
			recvTPs[i].SetConstraint(c)
		}
	}
	var tps []*types2.TypeParam
	if (flags & 8) != 0 {
		n, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		tps = make([]*types2.TypeParam, n)
		for i := uint64(0); i < n; i++ {
			tpName, err := d.readStr()
			if err != nil {
				return nil, err
			}
			tps[i] = types2.NewTypeParam(types2.NewTypeName(nopos, d.pkg, tpName, nil), nil)
			d.tparams = append(d.tparams, tps[i])
		}
		for i := uint64(0); i < n; i++ {
			c, err := d.readType()
			if err != nil {
				return nil, err
			}
			tps[i].SetConstraint(c)
		}
	}
	var recv *types2.Var
	if (flags & 2) != 0 {
		rName, err := d.readStr()
		if err != nil {
			return nil, err
		}
		pidx, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		rPkg, err := d.lookupPkg(pidx)
		if err != nil {
			return nil, err
		}
		rTyp, err := d.readType()
		if err != nil {
			return nil, err
		}
		recv = types2.NewParam(nopos, rPkg, rName, rTyp)
		recv.SetKind(types2.RecvVar)
	}
	params, err := d.readTuple(types2.ParamVar)
	if err != nil {
		return nil, err
	}
	results, err := d.readTuple(types2.ResultVar)
	if err != nil {
		return nil, err
	}
	d.tparams = d.tparams[:base]
	return types2.NewSignatureType(recv, recvTPs, tps, params, results, (flags&1) != 0), nil
}

func (d *bexpDecoder) readTuple(kind types2.VarKind) (*types2.Tuple, error) {
	n, err := d.readUvarint()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	vars := make([]*types2.Var, n)
	for i := uint64(0); i < n; i++ {
		name, err := d.readStr()
		if err != nil {
			return nil, err
		}
		pidx, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		vPkg, err := d.lookupPkg(pidx)
		if err != nil {
			return nil, err
		}
		vt, err := d.readType()
		if err != nil {
			return nil, err
		}
		v := types2.NewParam(nopos, vPkg, name, vt)
		v.SetKind(kind)
		vars[i] = v
	}
	return types2.NewTuple(vars...), nil
}

func (d *bexpDecoder) readConstVal() (constant.Value, error) {
	tag, err := d.readByte()
	if err != nil {
		return nil, err
	}
	switch tag {
	case bconstUnknown:
		return constant.MakeUnknown(), nil
	case bconstBool:
		b, err := d.readByte()
		if err != nil {
			return nil, err
		}
		return constant.MakeBool(b != 0), nil
	case bconstString:
		s, err := d.readStr()
		if err != nil {
			return nil, err
		}
		return constant.MakeString(s), nil
	case bconstInt64:
		v, err := d.readVarint()
		if err != nil {
			return nil, err
		}
		return constant.MakeInt64(v), nil
	case bconstBigInt:
		s, err := d.readStr()
		if err != nil {
			return nil, err
		}
		bi, ok := new(big.Int).SetString(s, 16)
		if !ok {
			return nil, fmt.Errorf("bexport: bad big.Int %q", s)
		}
		return constant.Make(bi), nil
	case bconstBigRat:
		ns, err := d.readStr()
		if err != nil {
			return nil, err
		}
		ds, err := d.readStr()
		if err != nil {
			return nil, err
		}
		num, ok1 := new(big.Int).SetString(ns, 16)
		den, ok2 := new(big.Int).SetString(ds, 16)
		if !ok1 || !ok2 || den.Sign() == 0 {
			return nil, errors.New("bexport: bad big.Rat")
		}
		return constant.Make(new(big.Rat).SetFrac(num, den)), nil
	case bconstBigFloat:
		n, err := d.readUvarint()
		if err != nil {
			return nil, err
		}
		if d.pos+int(n) > len(d.data) {
			return nil, errors.New("bexport: truncated big.Float")
		}
		f := new(big.Float)
		if err := f.GobDecode(d.data[d.pos : d.pos+int(n)]); err != nil {
			return nil, err
		}
		d.pos += int(n)
		return constant.Make(f), nil
	case bconstComplex:
		re, err := d.readConstVal()
		if err != nil {
			return nil, err
		}
		im, err := d.readConstVal()
		if err != nil {
			return nil, err
		}
		return constant.BinaryOp(re, token.ADD, constant.MakeImag(im)), nil
	default:
		return nil, fmt.Errorf("bexport: unknown const tag %d", tag)
	}
}

func (d *bexpDecoder) readByte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, errors.New("bexport: unexpected EOF")
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *bexpDecoder) readUvarint() (uint64, error) {
	v, n := binary.Uvarint(d.data[d.pos:])
	if n <= 0 {
		return 0, errors.New("bexport: bad uvarint")
	}
	d.pos += n
	return v, nil
}

func (d *bexpDecoder) readVarint() (int64, error) {
	v, n := binary.Varint(d.data[d.pos:])
	if n <= 0 {
		return 0, errors.New("bexport: bad varint")
	}
	d.pos += n
	return v, nil
}

func (d *bexpDecoder) readRawString() (string, error) {
	n, err := d.readUvarint()
	if err != nil {
		return "", err
	}
	if uint64(len(d.data)-d.pos) < n {
		return "", errors.New("bexport: truncated string")
	}
	s := string(d.data[d.pos : d.pos+int(n)])
	d.pos += int(n)
	return s, nil
}

func (d *bexpDecoder) readStr() (string, error) {
	idx, err := d.readUvarint()
	if err != nil || idx >= uint64(len(d.strs)) {
		return "", fmt.Errorf("bexport: bad str idx %d", idx)
	}
	return d.strs[idx], nil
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
