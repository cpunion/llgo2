package hir

import (
	"encoding/binary"
	"fmt"
	"go/constant"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

// Build constructs a Unified HIR Package directly from a CheckedPackage.
func Build(cp *frontend.CheckedPackage) *Package {
	return BuildWithDeps(cp, nil)
}

// BuildWithDeps constructs a Unified HIR Package using pre-built dependency
// Unified HIR summaries (for cross-package linkname, NonBlocking, and MaySuspend resolution).
func BuildWithDeps(cp *frontend.CheckedPackage, deps map[string]*Package) *Package {
	return BuildWithDepsAndAST(cp, deps, nil)
}

// BuildWithDepsAndAST additionally accepts checked dependency ASTs so cross-package
// generic functions (e.g. GOROOT `cmp.Less`, `cmp.Compare`) can be monomorphized on demand.
func BuildWithDepsAndAST(cp *frontend.CheckedPackage, deps map[string]*Package, depCPs map[string]*frontend.CheckedPackage) *Package {
	b := &builder{
		cp:           cp,
		deps:         deps,
		depCPs:       depCPs,
		pkg:          NewPackage(cp.Pkg.Path(), cp.Pkg.Name(), cp.GoVersion, cp.Target.Fingerprint()),
		typeMap:      make(map[types2.Type]TypeID),
		funcMap:      make(map[*types2.Func]FuncID),
		genericFuncs: make(map[*types2.Func]*syntax.FuncDecl),
		genericCP:    make(map[*types2.Func]*frontend.CheckedPackage),
		monoMap:      make(map[string]FuncID),
		globalMap:    make(map[*types2.Var]GlobalID),
		extMap:       make(map[string]bool),
		vtableMap:    make(map[string]int32),
		thunkMap:     make(map[string]FuncID),
		valWrapMap:   make(map[string]string),
	}
	// Index generic templates from imported dependency ASTs for cross-package instantiation.
	for _, dcp := range depCPs {
		if dcp == nil {
			continue
		}
		for _, f := range dcp.Files {
			for _, decl := range f.DeclList {
				fd, ok := decl.(*syntax.FuncDecl)
				if !ok || fd.Body == nil || fd.Name == nil {
					continue
				}
				if fn, ok := dcp.Info.Defs[fd.Name].(*types2.Func); ok && isGenericFunc(fn, fd) {
					b.genericFuncs[fn] = fd
					b.genericCP[fn] = dcp
				}
			}
		}
	}
	b.pkg.PkgKind = cp.Meta.Pkg.Kind
	b.pkg.PkgArg = cp.Meta.Pkg.KindArg
	b.pkg.LLGoFiles = cp.Meta.Pkg.Files
	for _, imp := range cp.Pkg.Imports() {
		if imp.Path() != "unsafe" {
			b.pkg.Imports = append(b.pkg.Imports, imp.Path())
		}
	}

	// Pass 1: Register package-level globals and functions/methods.
	var initDecls []*syntax.FuncDecl
	var varInitStmts []varInitItem

	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			switch d := decl.(type) {
			case *syntax.VarDecl:
				var rhsList []syntax.Expr
				if d.Values != nil {
					if lst, ok := d.Values.(*syntax.ListExpr); ok {
						rhsList = lst.ElemList
					} else {
						rhsList = []syntax.Expr{d.Values}
					}
				}
				if len(d.NameList) > 1 && len(rhsList) == 1 {
					// Multi-return package var decl: `var a, b = f()`
					var mv []*types2.Var
					var mg []GlobalID
					for _, name := range d.NameList {
						if name.Value == "_" {
							mv = append(mv, nil)
							mg = append(mg, 0)
							continue
						}
						v, _ := cp.Info.Defs[name].(*types2.Var)
						if v == nil {
							mv = append(mv, nil)
							mg = append(mg, 0)
							continue
						}
						gid := b.registerGlobal(v)
						mv = append(mv, v)
						mg = append(mg, gid)
					}
					varInitStmts = append(varInitStmts, varInitItem{multiVars: mv, multiGIDs: mg, expr: rhsList[0]})
					continue
				}
				for i, name := range d.NameList {
					if name.Value == "_" {
						continue
					}
					v, _ := cp.Info.Defs[name].(*types2.Var)
					if v == nil {
						continue
					}
					gid := b.registerGlobal(v)
					if i < len(rhsList) {
						initExpr := rhsList[i]
						if raw, ok := b.tryEvalConstGlobal(v.Type(), initExpr); ok {
							b.pkg.Globals[gid].InitBytes = raw
						} else {
							varInitStmts = append(varInitStmts, varInitItem{v: v, gid: gid, expr: initExpr})
						}
					} else if vm := cp.Meta.VarByObj[v]; vm != nil && len(vm.EmbedPatterns) > 0 && cp.PkgDir != "" {
						if data, err := os.ReadFile(filepath.Join(cp.PkgDir, vm.EmbedPatterns[0])); err == nil {
							varInitStmts = append(varInitStmts, varInitItem{v: v, gid: gid, embedBytes: data})
						}
					}
				}
			case *syntax.FuncDecl:
				if d.Recv == nil && d.Name != nil && d.Name.Value == "init" {
					initDecls = append(initDecls, d)
					continue
				}
				fn, _ := cp.Info.Defs[d.Name].(*types2.Func)
				if fn == nil {
					continue
				}
				if isGenericFunc(fn, d) {
					b.genericFuncs[fn] = d
					continue
				}
				b.registerFunc(fn, d)
			}
		}
	}

	// Pass 2: Lower non-generic function and method bodies into compact typed HIR.
	// Generic templates in b.genericFuncs are monomorphized lazily on demand!
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			fd, ok := decl.(*syntax.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil && fd.Name != nil && fd.Name.Value == "init" {
				continue
			}
			fn, _ := cp.Info.Defs[fd.Name].(*types2.Func)
			if fn == nil {
				continue
			}
			if _, isGen := b.genericFuncs[fn]; isGen {
				continue
			}
			fid := b.funcMap[fn]
			b.buildFuncBody(fid, fn, fd)
		}
	}

	// Pass 3: Synthesize canonical package initializer (<pkgPath>.init) if needed.
	if cp.Meta.Pkg.Kind != directive.PkgNoInit && (len(varInitStmts) > 0 || len(initDecls) > 0) {
		b.buildPackageInit(varInitStmts, initDecls)
	}

	return b.pkg
}

type varInitItem struct {
	v          *types2.Var
	gid        GlobalID
	multiVars  []*types2.Var
	multiGIDs  []GlobalID
	expr       syntax.Expr
	embedBytes []byte
}

// FuncSymbol returns the canonical physical symbol name for a Go function or method.
func FuncSymbol(fn *types2.Func) string {
	pkgPath := "main"
	if fn.Pkg() != nil && fn.Pkg().Path() != "" {
		pkgPath = fn.Pkg().Path()
	}
	sig, _ := fn.Type().(*types2.Signature)
	if sig != nil && sig.Recv() != nil {
		rt := sig.Recv().Type()
		if ptr, ok := rt.(*types2.Pointer); ok {
			if named, ok := types2.Unalias(ptr.Elem()).(*types2.Named); ok && named.Obj() != nil {
				return fmt.Sprintf("%s.(*%s).%s", pkgPath, named.Obj().Name(), fn.Name())
			}
		}
		if named, ok := types2.Unalias(rt).(*types2.Named); ok && named.Obj() != nil {
			return fmt.Sprintf("%s.%s.%s", pkgPath, named.Obj().Name(), fn.Name())
		}
	}
	return pkgPath + "." + fn.Name()
}

// GlobalSymbol returns the canonical physical symbol name for a package variable.
func GlobalSymbol(v *types2.Var) string {
	pkgPath := "main"
	if v.Pkg() != nil && v.Pkg().Path() != "" {
		pkgPath = v.Pkg().Path()
	}
	return pkgPath + "." + v.Name()
}

type builder struct {
	cp           *frontend.CheckedPackage
	deps         map[string]*Package
	depCPs       map[string]*frontend.CheckedPackage
	pkg          *Package
	typeMap      map[types2.Type]TypeID
	funcMap      map[*types2.Func]FuncID
	genericFuncs map[*types2.Func]*syntax.FuncDecl
	genericCP    map[*types2.Func]*frontend.CheckedPackage
	monoMap      map[string]FuncID
	globalMap    map[*types2.Var]GlobalID
	extMap       map[string]bool
	vtableMap    map[string]int32
	thunkMap     map[string]FuncID
	valWrapMap   map[string]string
	anonSeq      int
}

func (b *builder) registerGlobal(v *types2.Var) GlobalID {
	gid := GlobalID(len(b.pkg.Globals))
	b.globalMap[v] = gid
	sym := GlobalSymbol(v)
	var extern bool
	var loc directive.Locality
	if vm := b.cp.Meta.VarByObj[v]; vm != nil {
		extern = vm.Extern
		loc = vm.Locality
		if vm.Link != nil && vm.Link.Symbol != "" {
			sym = vm.Link.Symbol
		}
	}
	b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
		ID:       gid,
		Name:     b.pkg.Intern(v.Name()),
		Sym:      b.pkg.Intern(sym),
		Type:     b.internType(v.Type()),
		Extern:   extern,
		Locality: loc,
	})
	return gid
}

// tryEvalConstGlobal packs pure-constant scalar, array, and struct global
// initializers (e.g. strconv.detailedPowersOfTen, strings.asciiSpace) into a
// static little-endian byte buffer so LLVM emits them directly into .data/.rodata
// with zero runtime init() stores.
func (b *builder) tryCreateConstSliceBacking(sl *types2.Slice, cl *syntax.CompositeLit) (StrID, TypeID, int64, bool) {
	if sl == nil || cl == nil || b.cp == nil || b.cp.Layout == nil {
		return 0, 0, 0, false
	}
	elemLayout := b.cp.Layout.Layout(sl.Elem())
	if elemLayout == nil || elemLayout.Size <= 0 || elemLayout.HasPointers {
		return 0, 0, 0, false
	}
	// First determine total slice length (handling keyed indices if any).
	var maxLen int64
	var curIdx int64
	for _, elt := range cl.ElemList {
		if kv, ok := elt.(*syntax.KeyValueExpr); ok {
			ktv := b.cp.Info.Types[kv.Key]
			if ktv.Value == nil {
				return 0, 0, 0, false
			}
			ki, ok := constant.Int64Val(ktv.Value)
			if !ok || ki < 0 {
				return 0, 0, 0, false
			}
			curIdx = ki
		}
		if curIdx+1 > maxLen {
			maxLen = curIdx + 1
		}
		curIdx++
	}
	if maxLen <= 0 || maxLen*elemLayout.Size > 1<<20 {
		return 0, 0, 0, false
	}
	arrT := types2.NewArray(sl.Elem(), maxLen)
	raw, ok := b.tryEvalConstGlobal(arrT, cl)
	if !ok {
		return 0, 0, 0, false
	}
	b.anonSeq++
	sym := fmt.Sprintf("%s.$cslice.%d", b.pkg.Path, b.anonSeq)
	arrTid := b.internType(arrT)
	symID := b.pkg.Intern(sym)
	gid := GlobalID(len(b.pkg.Globals))
	b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
		ID:        gid,
		Name:      symID,
		Sym:       symID,
		Type:      arrTid,
		InitBytes: raw,
	})
	return symID, arrTid, maxLen, true
}

func (b *builder) tryEvalConstGlobal(t types2.Type, expr syntax.Expr) ([]byte, bool) {
	if t == nil || expr == nil || b.cp == nil || b.cp.Layout == nil {
		return nil, false
	}
	tl := b.cp.Layout.Layout(t)
	if tl == nil || tl.Size <= 0 || tl.HasPointers || tl.Size > 1<<20 {
		return nil, false
	}
	buf := make([]byte, tl.Size)
	if !b.packConstInto(buf, 0, t, expr) {
		return nil, false
	}
	return buf, true
}

func (b *builder) packConstInto(buf []byte, off int64, t types2.Type, expr syntax.Expr) bool {
	if expr == nil {
		return true
	}
	t = types2.Unalias(t)
	u := t.Underlying()
	switch ut := u.(type) {
	case *types2.Basic:
		tv, ok := b.cp.Info.Types[expr]
		if !ok || tv.Value == nil {
			return false
		}
		return packConstScalar(buf, off, ut.Kind(), tv.Value, int(b.cp.Target.GoWordSize))
	case *types2.Array:
		cl, ok := expr.(*syntax.CompositeLit)
		if !ok {
			return false
		}
		elemLayout := b.cp.Layout.Layout(ut.Elem())
		if elemLayout == nil || elemLayout.Size < 0 {
			return false
		}
		elemStride := elemLayout.Size
		var idx int64
		for _, elt := range cl.ElemList {
			valExpr := elt
			if kv, ok := elt.(*syntax.KeyValueExpr); ok {
				ktv := b.cp.Info.Types[kv.Key]
				if ktv.Value == nil {
					return false
				}
				ki, ok := constant.Int64Val(ktv.Value)
				if !ok || ki < 0 || ki >= ut.Len() {
					return false
				}
				idx = ki
				valExpr = kv.Value
			}
			if idx < 0 || idx >= ut.Len() {
				return false
			}
			if !b.packConstInto(buf, off+idx*elemStride, ut.Elem(), valExpr) {
				return false
			}
			idx++
		}
		return true
	case *types2.Struct:
		cl, ok := expr.(*syntax.CompositeLit)
		if !ok {
			return false
		}
		stLayout := b.cp.Layout.Layout(t)
		if stLayout == nil || len(stLayout.Offsets) < ut.NumFields() {
			return false
		}
		for i, elt := range cl.ElemList {
			fi := i
			valExpr := elt
			if kv, ok := elt.(*syntax.KeyValueExpr); ok {
				kn, ok := kv.Key.(*syntax.Name)
				if !ok {
					return false
				}
				fi = findStructField(ut, kn.Value)
				if fi < 0 {
					return false
				}
				valExpr = kv.Value
			}
			if fi < 0 || fi >= ut.NumFields() {
				return false
			}
			if !b.packConstInto(buf, off+stLayout.Offsets[fi], ut.Field(fi).Type(), valExpr) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func packConstScalar(buf []byte, off int64, kind types2.BasicKind, val constant.Value, wordSize int) bool {
	switch kind {
	case types2.Bool:
		if off+1 > int64(len(buf)) {
			return false
		}
		if constant.BoolVal(val) {
			buf[off] = 1
		}
		return true
	case types2.Int8, types2.Uint8:
		if off+1 > int64(len(buf)) {
			return false
		}
		if iv, ok := constant.Int64Val(val); ok {
			buf[off] = byte(iv)
			return true
		}
		if uv, ok := constant.Uint64Val(val); ok {
			buf[off] = byte(uv)
			return true
		}
		return false
	case types2.Int16, types2.Uint16:
		if off+2 > int64(len(buf)) {
			return false
		}
		if iv, ok := constant.Int64Val(val); ok {
			binary.LittleEndian.PutUint16(buf[off:], uint16(iv))
			return true
		}
		if uv, ok := constant.Uint64Val(val); ok {
			binary.LittleEndian.PutUint16(buf[off:], uint16(uv))
			return true
		}
		return false
	case types2.Int32, types2.Uint32:
		if off+4 > int64(len(buf)) {
			return false
		}
		if iv, ok := constant.Int64Val(val); ok {
			binary.LittleEndian.PutUint32(buf[off:], uint32(iv))
			return true
		}
		if uv, ok := constant.Uint64Val(val); ok {
			binary.LittleEndian.PutUint32(buf[off:], uint32(uv))
			return true
		}
		return false
	case types2.Int64, types2.Uint64:
		if off+8 > int64(len(buf)) {
			return false
		}
		if iv, ok := constant.Int64Val(val); ok {
			binary.LittleEndian.PutUint64(buf[off:], uint64(iv))
			return true
		}
		if uv, ok := constant.Uint64Val(val); ok {
			binary.LittleEndian.PutUint64(buf[off:], uv)
			return true
		}
		return false
	case types2.Int, types2.Uint, types2.Uintptr:
		if wordSize == 4 {
			return packConstScalar(buf, off, types2.Uint32, val, wordSize)
		}
		return packConstScalar(buf, off, types2.Uint64, val, wordSize)
	case types2.Float32:
		if off+4 > int64(len(buf)) {
			return false
		}
		fv, _ := constant.Float32Val(val)
		binary.LittleEndian.PutUint32(buf[off:], math.Float32bits(fv))
		return true
	case types2.Float64:
		if off+8 > int64(len(buf)) {
			return false
		}
		fv, _ := constant.Float64Val(val)
		binary.LittleEndian.PutUint64(buf[off:], math.Float64bits(fv))
		return true
	default:
		return false
	}
}

func (b *builder) recordExternalFunc(fn *types2.Func) StrID {
	sym := FuncSymbol(fn)
	var linkNS directive.LinkNamespace
	var flags SummaryFlags
	if fn.Pkg() != nil && b.deps != nil {
		if dp, ok := b.deps[fn.Pkg().Path()]; ok && dp != nil {
			sig, _ := fn.Type().(*types2.Signature)
			isMethod := sig != nil && sig.Recv() != nil
			for i := range dp.Funcs {
				fs := &dp.Funcs[i]
				if dp.Str(fs.Sym) == sym || (!isMethod && dp.Str(fs.Name) == fn.Name() && (fs.LinkSymbol != 0 || fs.LinkNamespace != 0)) {
					if fs.Sym != 0 {
						sym = dp.Str(fs.Sym)
					}
					linkNS = fs.LinkNamespace
					flags = fs.Flags
					break
				}
			}
		}
	}
	symID := b.pkg.Intern(sym)
	if b.extMap[sym] {
		return symID
	}
	b.extMap[sym] = true
	var pTypes, rTypes []TypeID
	if sig, ok := fn.Type().(*types2.Signature); ok {
		if sig.Recv() != nil {
			pTypes = append(pTypes, b.internType(sig.Recv().Type()))
		}
		for i := 0; i < sig.Params().Len(); i++ {
			pTypes = append(pTypes, b.internType(sig.Params().At(i).Type()))
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
		}
	}
	b.pkg.Externals = append(b.pkg.Externals, ExternalDecl{
		Sym:           symID,
		ParamTypes:    pTypes,
		ResultTypes:   rTypes,
		LinkNamespace: linkNS,
		Flags:         flags,
	})
	return symID
}

func (b *builder) recordExternalGlobal(v *types2.Var) StrID {
	sym := GlobalSymbol(v)
	symID := b.pkg.Intern(sym)
	if b.extMap[sym] {
		return symID
	}
	b.extMap[sym] = true
	b.pkg.Externals = append(b.pkg.Externals, ExternalDecl{
		Sym:        symID,
		IsGlobal:   true,
		GlobalType: b.internType(v.Type()),
	})
	return symID
}

func (b *builder) internType(t types2.Type) TypeID {
	if t == nil {
		return 0
	}
	if id, ok := b.typeMap[t]; ok {
		return id
	}
	id := TypeID(len(b.pkg.Types))
	b.typeMap[t] = id
	b.pkg.Types = append(b.pkg.Types, TypeDesc{})

	lay := b.cp.Layout.Layout(t)
	td := TypeDesc{
		Size:        lay.Size,
		Align:       lay.Align,
		PtrBytes:    lay.PtrBytes,
		HasPointers: lay.HasPointers,
		CallConv:    b.cp.Meta.TypeCallConv(t),
	}
	if named, ok := types2.Unalias(t).(*types2.Named); ok && named.Obj() != nil {
		if named.Obj().Pkg() != nil && named.Obj().Pkg().Name() != "" {
			td.Name = b.pkg.Intern(named.Obj().Pkg().Name() + "." + named.Obj().Name())
		} else {
			td.Name = b.pkg.Intern(named.Obj().Name())
		}
	}
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		td.Kind = basicTypeKind(u.Kind())
	case *types2.Pointer:
		td.Kind = TypePointer
		td.Elem = b.internType(u.Elem())
	case *types2.Slice:
		td.Kind = TypeSlice
		td.Elem = b.internType(u.Elem())
	case *types2.Array:
		td.Kind = TypeArray
		td.Elem = b.internType(u.Elem())
		td.Len = u.Len()
	case *types2.Struct:
		td.Kind = TypeStruct
		td.Fields = make([]FieldDesc, u.NumFields())
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			var off int64
			if i < len(lay.Offsets) {
				off = lay.Offsets[i]
			}
			td.Fields[i] = FieldDesc{
				Name:     b.pkg.Intern(f.Name()),
				Type:     b.internType(f.Type()),
				Offset:   off,
				Tag:      b.pkg.Intern(u.Tag(i)),
				Embedded: f.Embedded(),
			}
		}
	case *types2.Interface:
		td.Kind = TypeInterface
		methods := sortedInterfaceMethods(u)
		if len(methods) > 0 {
			td.Fields = make([]FieldDesc, len(methods))
			for i, m := range methods {
				td.Fields[i] = FieldDesc{
					Name:   b.pkg.Intern(m.Name()),
					Type:   b.internType(m.Type()),
					Offset: int64(i),
				}
			}
		}
	case *types2.Signature:
		td.Kind = TypeSignature
		// Encode param types with Offset=0 and result types with Offset=1.
		for i := 0; i < u.Params().Len(); i++ {
			td.Fields = append(td.Fields, FieldDesc{
				Name:   b.pkg.Intern(u.Params().At(i).Name()),
				Type:   b.internType(u.Params().At(i).Type()),
				Offset: 0,
			})
		}
		for i := 0; i < u.Results().Len(); i++ {
			td.Fields = append(td.Fields, FieldDesc{
				Name:   b.pkg.Intern(u.Results().At(i).Name()),
				Type:   b.internType(u.Results().At(i).Type()),
				Offset: 1,
			})
		}
	case *types2.Map:
		td.Kind = TypeMap
		td.Elem = b.internType(u.Elem())
		td.Len = int64(b.internType(u.Key()))
	case *types2.Chan:
		td.Kind = TypeChan
		td.Elem = b.internType(u.Elem())
	case *types2.Tuple:
		td.Kind = TypeTuple
		td.Fields = make([]FieldDesc, u.Len())
		for i := 0; i < u.Len(); i++ {
			v := u.At(i)
			td.Fields[i] = FieldDesc{
				Name:   b.pkg.Intern(v.Name()),
				Type:   b.internType(v.Type()),
				Offset: int64(i),
			}
		}
	}
	b.pkg.Types[id] = td
	return id
}

func (b *builder) registerFunc(fn *types2.Func, fd *syntax.FuncDecl) FuncID {
	fid := FuncID(len(b.pkg.Funcs))
	b.funcMap[fn] = fid

	sig, _ := fn.Type().(*types2.Signature)
	var pNames []StrID
	var pTypes, rTypes []TypeID
	if sig != nil {
		if sig.Recv() != nil {
			pNames = append(pNames, b.pkg.Intern(sig.Recv().Name()))
			pTypes = append(pTypes, b.internType(sig.Recv().Type()))
		}
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pNames = append(pNames, b.pkg.Intern(p.Name()))
			pTypes = append(pTypes, b.internType(p.Type()))
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
		}
	}

	var flags SummaryFlags
	if fd.Body != nil {
		flags |= FlagHasBody | FlagExportableBody
	}
	if fd.TParamList != nil && len(fd.TParamList) > 0 {
		flags |= FlagGeneric
	}
	var linkNS directive.LinkNamespace
	var linkSym StrID
	var builtinOp directive.BuiltinOp
	sym := FuncSymbol(fn)
	if fm := b.cp.Meta.FuncByObj[fn]; fm != nil {
		if fm.NoInline {
			flags |= FlagNoInline
		}
		if fm.NoSplit {
			flags |= FlagNoSplit
		}
		if fm.NoEscape {
			flags |= FlagNoEscape
		}
		if fm.NonBlocking {
			flags |= FlagNonBlocking
		}
		if fm.Export != "" {
			sym = fm.Export
		}
		if fm.WasmExport != "" {
			sym = fm.WasmExport
		}
		if fm.Link != nil {
			linkNS = fm.Link.Namespace
			linkSym = b.pkg.Intern(fm.Link.Symbol)
			if fm.Link.Symbol != "" {
				sym = fm.Link.Symbol
			}
			if linkNS == directive.LinkC && sig != nil && sig.Variadic() {
				flags |= FlagVariadicC
			}
		}
		builtinOp = fm.BuiltinOp
	}

	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:            fid,
		Name:          b.pkg.Intern(fn.Name()),
		Sym:           b.pkg.Intern(sym),
		SigType:       b.internType(fn.Type()),
		ParamNames:    pNames,
		ParamTypes:    pTypes,
		ResultTypes:   rTypes,
		Flags:         flags,
		LinkNamespace: linkNS,
		LinkSymbol:    linkSym,
		BuiltinOp:     builtinOp,
	})
	return fid
}

func (b *builder) buildFuncBody(fid FuncID, fn *types2.Func, fd *syntax.FuncDecl) {
	sig, _ := fn.Type().(*types2.Signature)
	fb := &funcBuilder{
		b:      b,
		sig:    sig,
		body:   &FuncBody{Func: fid},
		locals: make(map[*types2.Var]int32),
	}
	if sig != nil {
		if sig.Recv() != nil {
			fb.addLocal(sig.Recv(), true)
		}
		for i := 0; i < sig.Params().Len(); i++ {
			fb.addLocal(sig.Params().At(i), true)
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rv := sig.Results().At(i)
			if rv.Name() != "" && rv.Name() != "_" {
				idx := fb.addLocal(rv, false)
				fb.body.Locals[idx].IsResult = true
				fb.namedResults = append(fb.namedResults, idx)
			}
		}
	}
	fb.body.Stmts = fb.lowerStmts(fd.Body.List)
	b.pkg.Bodies[fid] = fb.body
	if fb.hasLoop && (b.pkg.Funcs[fid].Flags&FlagNoSplit) == 0 {
		b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}
	b.pkg.Funcs[fid].InlineCost = uint16(fb.cost)
}

func (b *builder) buildPackageInit(varInits []varInitItem, initDecls []*syntax.FuncDecl) {
	fid := FuncID(len(b.pkg.Funcs))
	initSym := b.pkg.Path + ".init"
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:    fid,
		Name:  b.pkg.Intern("init"),
		Sym:   b.pkg.Intern(initSym),
		Flags: FlagHasBody | FlagIsInit,
	})
	b.pkg.HasInit = true

	fb := &funcBuilder{
		b:         b,
		body:      &FuncBody{Func: fid},
		locals:    make(map[*types2.Var]int32),
		inPkgInit: true,
	}
	var stmts []Stmt
	for _, vi := range varInits {
		if len(vi.multiVars) > 0 && vi.expr != nil {
			line := uint32(vi.expr.Pos().Line())
			rhsExpr := fb.lowerExpr(vi.expr)
			tmpIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".gtuple"), Type: rhsExpr.Type})
			stmts = append(stmts, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: rhsExpr, Line: line})
			for i, mv := range vi.multiVars {
				if mv == nil {
					continue
				}
				gSym := b.pkg.Globals[vi.multiGIDs[i]].Sym
				vTid := b.internType(mv.Type())
				ext := Expr{
					Kind:     ExprExtract,
					Type:     vTid,
					FieldIdx: int32(i),
					Args:     []Expr{{Kind: ExprLocal, Type: rhsExpr.Type, LocalIdx: tmpIdx, Line: line}},
					Line:     line,
				}
				stmts = append(stmts, Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym, Line: line},
					Expr:   ext,
					Line:   line,
				})
			}
			continue
		}
		gSym := b.pkg.Globals[vi.gid].Sym
		vTid := b.internType(vi.v.Type())
		if vi.embedBytes != nil {
			if sl, isSlice := vi.v.Type().Underlying().(*types2.Slice); isSlice {
				// Emit static backing array global for //go:embed []byte.
				arrT := types2.NewArray(sl.Elem(), int64(len(vi.embedBytes)))
				b.anonSeq++
				arrSym := b.pkg.Intern(fmt.Sprintf("%s.$embed.%d", b.pkg.Path, b.anonSeq))
				arrTid := b.internType(arrT)
				b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
					ID:        GlobalID(len(b.pkg.Globals)),
					Name:      arrSym,
					Sym:       arrSym,
					Type:      arrTid,
					InitBytes: vi.embedBytes,
				})
				intTid := b.internType(types2.Typ[types2.Int])
				stmts = append(stmts, Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym},
					Expr: Expr{
						Kind: ExprSlice,
						Type: vTid,
						Args: []Expr{
							{Kind: ExprGlobal, Type: arrTid, ExtSym: arrSym},
							{Kind: ExprConstInt, Type: intTid, IntVal: 0},
							{Kind: ExprConstInt, Type: intTid, IntVal: int64(len(vi.embedBytes))},
						},
					},
				})
			} else {
				stmts = append(stmts, Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym},
					Expr:   Expr{Kind: ExprConstString, Type: vTid, StrVal: b.pkg.Intern(string(vi.embedBytes))},
				})
			}
			continue
		}
		stmts = append(stmts, Stmt{
			Kind:   StmtAssignAddr,
			Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym},
			Expr:   fb.lowerExpr(vi.expr),
			Line:   uint32(vi.expr.Pos().Line()),
		})
	}
	for _, id := range initDecls {
		if id.Body != nil {
			stmts = append(stmts, fb.lowerStmts(id.Body.List)...)
		}
	}
	fb.body.Stmts = stmts
	b.pkg.Bodies[fid] = fb.body
}

type funcBuilder struct {
	b            *builder
	sig          *types2.Signature
	typeSubst    map[*types2.TypeParam]types2.Type // Active type param substitutions when monomorphizing generics
	body         *FuncBody
	locals       map[*types2.Var]int32
	captured     map[*types2.Var]int32 // If inside a closure, maps captured outer var -> field idx in env struct
	envLocalIdx  int32                 // LocalIdx of env pointer param (when captured != nil)
	envPtrType   TypeID
	namedResults []int32
	inPkgInit    bool
	hasLoop      bool
	cost         int
}

func (fb *funcBuilder) resolveType(t types2.Type) types2.Type {
	if len(fb.typeSubst) == 0 || t == nil {
		return t
	}
	return substType(t, fb.typeSubst)
}

func (fb *funcBuilder) addLocal(v *types2.Var, isParam bool) int32 {
	if idx, ok := fb.locals[v]; ok {
		return idx
	}
	idx := int32(len(fb.body.Locals))
	fb.locals[v] = idx
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name:    fb.b.pkg.Intern(v.Name()),
		Type:    fb.b.internType(fb.resolveType(v.Type())),
		IsParam: isParam,
	})
	return idx
}

func (fb *funcBuilder) lowerStmts(list []syntax.Stmt) []Stmt {
	out := make([]Stmt, 0, len(list))
	for _, st := range list {
		fb.cost++
		switch s := st.(type) {
		case *syntax.ReturnStmt:
			line := uint32(s.Pos().Line())
			var ret Expr
			if s.Results != nil {
				if lst, ok := s.Results.(*syntax.ListExpr); ok {
					args := make([]Expr, len(lst.ElemList))
					var resTypes []TypeID
					for i, re := range lst.ElemList {
						ev := fb.lowerExpr(re)
						if fb.sig != nil && i < fb.sig.Results().Len() {
							dstT := fb.sig.Results().At(i).Type()
							srcT := fb.b.cp.Info.Types[re].Type
							ev = fb.maybeBoxInterface(ev, srcT, dstT, line)
							resTypes = append(resTypes, fb.b.internType(dstT))
						} else {
							resTypes = append(resTypes, ev.Type)
						}
						args[i] = ev
					}
					tupTid := fb.b.internTupleTypes(resTypes)
					ret = Expr{Kind: ExprTuple, Type: tupTid, Args: args, Line: line}
				} else {
					ret = fb.lowerExpr(s.Results)
					if fb.sig != nil && fb.sig.Results().Len() == 1 {
						dstT := fb.sig.Results().At(0).Type()
						srcT := fb.b.cp.Info.Types[s.Results].Type
						ret = fb.maybeBoxInterface(ret, srcT, dstT, line)
					} else if fb.sig != nil && fb.sig.Results().Len() > 1 {
						if srcTup, ok := fb.resolveType(fb.b.cp.Info.Types[s.Results].Type).(*types2.Tuple); ok && srcTup.Len() == fb.sig.Results().Len() {
							needBox := false
							for i := 0; i < srcTup.Len(); i++ {
								dstT := fb.sig.Results().At(i).Type()
								if _, dstIface := dstT.Underlying().(*types2.Interface); dstIface {
									if _, srcIface := srcTup.At(i).Type().Underlying().(*types2.Interface); !srcIface {
										needBox = true
										break
									}
								}
							}
							if needBox {
								tmpIdx := int32(len(fb.body.Locals))
								fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rtup"), Type: ret.Type})
								out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: ret, Line: line})
								args := make([]Expr, srcTup.Len())
								resTypes := make([]TypeID, srcTup.Len())
								for i := 0; i < srcTup.Len(); i++ {
									st := srcTup.At(i).Type()
									dt := fb.sig.Results().At(i).Type()
									ev := Expr{
										Kind:     ExprExtract,
										Type:     fb.b.internType(st),
										FieldIdx: int32(i),
										Args:     []Expr{{Kind: ExprLocal, Type: ret.Type, LocalIdx: tmpIdx, Line: line}},
										Line:     line,
									}
									ev = fb.maybeBoxInterface(ev, st, dt, line)
									args[i] = ev
									resTypes[i] = fb.b.internType(dt)
								}
								ret = Expr{Kind: ExprTuple, Type: fb.b.internTupleTypes(resTypes), Args: args, Line: line}
							}
						}
					}
				}
			} else if len(fb.namedResults) == 1 {
				idx := fb.namedResults[0]
				ret = Expr{Kind: ExprLocal, Type: fb.body.Locals[idx].Type, LocalIdx: idx, Line: line}
			} else if len(fb.namedResults) > 1 {
				args := make([]Expr, len(fb.namedResults))
				resTypes := make([]TypeID, len(fb.namedResults))
				for i, idx := range fb.namedResults {
					args[i] = Expr{Kind: ExprLocal, Type: fb.body.Locals[idx].Type, LocalIdx: idx, Line: line}
					resTypes[i] = fb.body.Locals[idx].Type
				}
				tupTid := fb.b.internTupleTypes(resTypes)
				ret = Expr{Kind: ExprTuple, Type: tupTid, Args: args, Line: line}
			}
			out = append(out, Stmt{Kind: StmtReturn, Expr: ret, Line: line})

		case *syntax.AssignStmt:
			line := uint32(s.Pos().Line())
			// Handle x++ / x-- (syntax represents IncDec as AssignStmt with Rhs == nil).
			if s.Rhs == nil && (s.Op == syntax.Add || s.Op == syntax.Sub) {
				lhsExpr := fb.lowerExpr(s.Lhs)
				one := Expr{Kind: ExprConstInt, Type: lhsExpr.Type, IntVal: 1, Line: line}
				rhs := Expr{Kind: ExprBinary, Type: lhsExpr.Type, Op: mapBinOp(s.Op), Args: []Expr{lhsExpr, one}, Line: line}
				out = append(out, fb.assignTo(s.Lhs, rhs, line))
				continue
			}
			// Handle multi-LHS assignments (e.g. a, b := 1, 2 or q, r := divmod(x, y) or v, ok := m[k]).
			if lhsList, ok := s.Lhs.(*syntax.ListExpr); ok {
				if rhsList, ok := s.Rhs.(*syntax.ListExpr); ok && len(lhsList.ElemList) == len(rhsList.ElemList) {
					// Evaluate all RHS first into temps (preserving parallel swap semantics `a, b = b, a`).
					tmps := make([]int32, len(rhsList.ElemList))
					rhsTypes := make([]types2.Type, len(rhsList.ElemList))
					for i, re := range rhsList.ElemList {
						ev := fb.lowerExpr(re)
						rhsTypes[i] = fb.b.cp.Info.Types[re].Type
						tidx := int32(len(fb.body.Locals))
						fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tmp"), Type: ev.Type})
						tmps[i] = tidx
						out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tidx, Expr: ev, Line: line})
					}
					for i, le := range lhsList.ElemList {
						tExpr := Expr{Kind: ExprLocal, Type: fb.body.Locals[tmps[i]].Type, LocalIdx: tmps[i], Line: line}
						tExpr = fb.maybeBoxInterface(tExpr, rhsTypes[i], fb.b.cp.Info.Types[le].Type, line)
						out = append(out, fb.assignTo(le, tExpr, line))
					}
					continue
				}
				// Multi-return RHS (e.g. q, r := f() or v, ok := m[k] or v, ok := <-ch).
				var rhsExpr Expr
				if idxExpr, ok := s.Rhs.(*syntax.IndexExpr); ok {
					if mType, ok := fb.b.cp.Info.Types[idxExpr.X].Type.Underlying().(*types2.Map); ok {
						valTid := fb.b.internType(mType.Elem())
						boolTid := fb.b.internType(types2.Typ[types2.Bool])
						tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
						rhsExpr = Expr{
							Kind: ExprMapIndexOk,
							Type: tupTid,
							Args: []Expr{fb.lowerExpr(idxExpr.X), fb.lowerExpr(idxExpr.Index)},
							Line: line,
						}
					}
				} else if opExpr, ok := s.Rhs.(*syntax.Operation); ok && opExpr.Op == syntax.Recv && opExpr.Y == nil {
					if cType, ok := fb.resolveType(fb.b.cp.Info.Types[opExpr.X].Type).Underlying().(*types2.Chan); ok {
						valTid := fb.b.internType(cType.Elem())
						boolTid := fb.b.internType(types2.Typ[types2.Bool])
						tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
						rhsExpr = Expr{
							Kind: ExprChanRecvOk,
							Type: tupTid,
							Args: []Expr{fb.lowerExpr(opExpr.X)},
							Line: line,
						}
					}
				} else if ae, ok := s.Rhs.(*syntax.AssertExpr); ok {
					targetT := fb.resolveType(fb.b.cp.Info.Types[ae.Type].Type)
					valTid := fb.b.internType(targetT)
					boolTid := fb.b.internType(types2.Typ[types2.Bool])
					tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
					rhsExpr = fb.makeTypeAssertExpr(targetT, fb.lowerExpr(ae.X), tupTid, true, line)
				}
				if rhsExpr.Kind == ExprInvalid {
					rhsExpr = fb.lowerExpr(s.Rhs)
				}
				tmpIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tuple"), Type: rhsExpr.Type})
				out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: rhsExpr, Line: line})
				for i, le := range lhsList.ElemList {
					if ln, ok := le.(*syntax.Name); ok && ln.Value == "_" {
						continue
					}
					elemTid := fb.b.internType(fb.b.cp.Info.Types[le].Type)
					if elemTid == 0 && int(rhsExpr.Type) < len(fb.b.pkg.Types) && i < len(fb.b.pkg.Types[rhsExpr.Type].Fields) {
						elemTid = fb.b.pkg.Types[rhsExpr.Type].Fields[i].Type
					}
					ext := Expr{
						Kind:     ExprExtract,
						Type:     elemTid,
						FieldIdx: int32(i),
						Args:     []Expr{{Kind: ExprLocal, Type: rhsExpr.Type, LocalIdx: tmpIdx, Line: line}},
						Line:     line,
					}
					out = append(out, fb.assignTo(le, ext, line))
				}
				continue
			}
			if name, ok := s.Lhs.(*syntax.Name); ok && name.Value == "_" {
				out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.Rhs), Line: line})
				continue
			}
			rhs := fb.lowerExpr(s.Rhs)
			if s.Op != 0 && s.Op != syntax.Def {
				lhsVal := fb.lowerExpr(s.Lhs)
				rhs = Expr{
					Kind: ExprBinary,
					Type: lhsVal.Type,
					Op:   mapBinOp(s.Op),
					Args: []Expr{lhsVal, rhs},
					Line: line,
				}
			} else {
				rhs = fb.maybeBoxInterface(rhs, fb.b.cp.Info.Types[s.Rhs].Type, fb.b.cp.Info.Types[s.Lhs].Type, line)
			}
			out = append(out, fb.assignTo(s.Lhs, rhs, line))

		case *syntax.DeclStmt:
			for _, d := range s.DeclList {
				if vd, ok := d.(*syntax.VarDecl); ok {
					line := uint32(vd.Pos().Line())
					// Check multi-return var decl: `var a, b = f()`
					if vd.Values != nil && len(vd.NameList) > 1 {
						if _, isList := vd.Values.(*syntax.ListExpr); !isList {
							rhsExpr := fb.lowerExpr(vd.Values)
							tmpIdx := int32(len(fb.body.Locals))
							fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tuple"), Type: rhsExpr.Type})
							out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: rhsExpr, Line: line})
							for i, name := range vd.NameList {
								if name.Value == "_" {
									continue
								}
								if v, ok := fb.b.cp.Info.Defs[name].(*types2.Var); ok {
									idx := fb.addLocal(v, false)
									ext := Expr{
										Kind:     ExprExtract,
										Type:     fb.b.internType(v.Type()),
										FieldIdx: int32(i),
										Args:     []Expr{{Kind: ExprLocal, Type: rhsExpr.Type, LocalIdx: tmpIdx, Line: line}},
										Line:     line,
									}
									out = append(out, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: ext, Line: line})
								}
							}
							continue
						}
					}
					for i, name := range vd.NameList {
						if name.Value == "_" {
							continue
						}
						if v, ok := fb.b.cp.Info.Defs[name].(*types2.Var); ok {
							idx := fb.addLocal(v, false)
							var initExpr Expr
							if vd.Values != nil {
								var valNode syntax.Expr
								if vl, ok := vd.Values.(*syntax.ListExpr); ok && i < len(vl.ElemList) {
									valNode = vl.ElemList[i]
								} else if i == 0 {
									valNode = vd.Values
								}
								if valNode != nil {
									initExpr = fb.lowerExpr(valNode)
									initExpr = fb.maybeBoxInterface(initExpr, fb.b.cp.Info.Types[valNode].Type, v.Type(), line)
								}
							}
							out = append(out, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: initExpr, Line: line})
						}
					}
				}
			}

		case *syntax.IfStmt:
			if s.Init != nil {
				out = append(out, fb.lowerStmts([]syntax.Stmt{s.Init})...)
			}
			st := Stmt{
				Kind: StmtIf,
				Cond: fb.lowerExpr(s.Cond),
				Body: fb.lowerStmts(s.Then.List),
				Line: uint32(s.Pos().Line()),
			}
			if s.Else != nil {
				if blk, ok := s.Else.(*syntax.BlockStmt); ok {
					st.ElseBody = fb.lowerStmts(blk.List)
				} else {
					st.ElseBody = fb.lowerStmts([]syntax.Stmt{s.Else})
				}
			}
			out = append(out, st)

		case *syntax.ForStmt:
			fb.hasLoop = true
			line := uint32(s.Pos().Line())
			// Go 1.22+ range over int OR slice/array/string.
			if rc, ok := s.Init.(*syntax.RangeClause); ok {
				out = append(out, fb.lowerRange(rc, s.Body.List, line)...)
				continue
			}
			if s.Init != nil {
				out = append(out, fb.lowerStmts([]syntax.Stmt{s.Init})...)
			}
			fs := Stmt{
				Kind: StmtFor,
				Body: fb.lowerStmts(s.Body.List),
				Line: line,
			}
			if s.Cond != nil {
				fs.Cond = fb.lowerExpr(s.Cond)
			}
			if s.Post != nil {
				fs.Post = fb.lowerStmts([]syntax.Stmt{s.Post})
			}
			out = append(out, fs)

		case *syntax.SwitchStmt:
			out = append(out, fb.lowerSwitch(s)...)

		case *syntax.SelectStmt:
			out = append(out, fb.lowerSelect(s)...)

		case *syntax.BranchStmt:
			line := uint32(s.Pos().Line())
			var lbl StrID
			if s.Label != nil {
				lbl = fb.b.pkg.Intern(s.Label.Value)
			}
			switch s.Tok {
			case syntax.Break:
				out = append(out, Stmt{Kind: StmtBreak, Label: lbl, Line: line})
			case syntax.Continue:
				out = append(out, Stmt{Kind: StmtContinue, Label: lbl, Line: line})
			case syntax.Goto:
				out = append(out, Stmt{Kind: StmtGoto, Label: lbl, Line: line})
			}

		case *syntax.LabeledStmt:
			line := uint32(s.Pos().Line())
			lbl := fb.b.pkg.Intern(s.Label.Value)
			inner := fb.lowerStmts([]syntax.Stmt{s.Stmt})
			// If labeling a loop (ForStmt), attach Label directly onto the StmtFor so labeled break/continue targets it!
			if len(inner) > 0 && inner[len(inner)-1].Kind == StmtFor {
				inner[len(inner)-1].Label = lbl
				out = append(out, inner...)
			} else {
				out = append(out, Stmt{Kind: StmtLabel, Label: lbl, Body: inner, Line: line})
			}

		case *syntax.BlockStmt:
			out = append(out, fb.lowerStmts(s.List)...)

		case *syntax.ExprStmt:
			out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.X), Line: uint32(s.Pos().Line())})

		case *syntax.SendStmt:
			line := uint32(s.Pos().Line())
			chExpr := fb.lowerExpr(s.Chan)
			valExpr := fb.lowerExpr(s.Value)
			if cType, ok := fb.b.cp.Info.Types[s.Chan].Type.Underlying().(*types2.Chan); ok {
				valExpr = fb.maybeBoxInterface(valExpr, fb.b.cp.Info.Types[s.Value].Type, cType.Elem(), line)
			}
			out = append(out, Stmt{Kind: StmtChanSend, Target: chExpr, Expr: valExpr, Line: line})

		case *syntax.CallStmt:
			kind := StmtDefer
			if s.Tok == syntax.Go {
				kind = StmtGo
			}
			out = append(out, Stmt{Kind: kind, Expr: fb.lowerExpr(s.Call), Line: uint32(s.Pos().Line())})
		}
	}
	return out
}

func (fb *funcBuilder) lowerRange(rc *syntax.RangeClause, body []syntax.Stmt, line uint32) []Stmt {
	xType := fb.resolveType(fb.b.cp.Info.Types[rc.X].Type)
	if xType != nil {
		switch u := xType.Underlying().(type) {
		case *types2.Basic:
			if (u.Info() & types2.IsInteger) != 0 {
				return fb.lowerRangeInt(rc, body, line)
			}
			if (u.Info() & types2.IsString) != 0 {
				return fb.lowerRangeString(rc, body, line)
			}
		case *types2.Slice, *types2.Array:
			return fb.lowerRangeSeq(rc, body, line)
		case *types2.Map:
			return fb.lowerRangeMap(rc, u, body, line)
		case *types2.Chan:
			return fb.lowerRangeChan(rc, u, body, line)
		}
	}
	return fb.lowerRangeInt(rc, body, line)
}

func (fb *funcBuilder) lowerRangeMap(rc *syntax.RangeClause, mType *types2.Map, body []syntax.Stmt, line uint32) []Stmt {
	mExpr := fb.lowerExpr(rc.X)
	ptrTid := fb.b.internType(types2.Typ[types2.UnsafePointer])
	keyTid := fb.b.internType(mType.Key())
	valTid := fb.b.internType(mType.Elem())
	boolTid := fb.b.internType(types2.Typ[types2.Bool])
	stepTid := fb.b.internTupleTypes([]TypeID{keyTid, valTid, boolTid})

	itIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".map.it"), Type: ptrTid})
	stepIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".map.step"), Type: stepTid})

	var keyIdx int32 = -1
	var valIdx int32 = -1
	var lhsElems []syntax.Expr
	if rc.Lhs != nil {
		if lst, ok := rc.Lhs.(*syntax.ListExpr); ok {
			lhsElems = lst.ElemList
		} else {
			lhsElems = []syntax.Expr{rc.Lhs}
		}
	}
	if len(lhsElems) >= 1 {
		if n, ok := lhsElems[0].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				keyIdx = fb.addLocal(v, false)
			}
		}
	}
	if len(lhsElems) >= 2 {
		if n, ok := lhsElems[1].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
			}
		}
	}

	itVar := Expr{Kind: ExprLocal, Type: ptrTid, LocalIdx: itIdx, Line: line}
	stepVar := Expr{Kind: ExprLocal, Type: stepTid, LocalIdx: stepIdx, Line: line}
	okExpr := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 2, Args: []Expr{stepVar}, Line: line}
	notOk := Expr{Kind: ExprUnary, Type: boolTid, Op: BinNot, Args: []Expr{okExpr}, Line: line}

	loopBody := []Stmt{
		{Kind: StmtAssign, LocalIdx: stepIdx, Expr: Expr{Kind: ExprMapIterNext, Type: stepTid, Args: []Expr{itVar}, Line: line}, Line: line},
		{Kind: StmtIf, Cond: notOk, Body: []Stmt{{Kind: StmtBreak, Line: line}}, Line: line},
	}
	if keyIdx >= 0 {
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: keyIdx, Expr: Expr{Kind: ExprExtract, Type: keyTid, FieldIdx: 0, Args: []Expr{stepVar}, Line: line}, Line: line})
	}
	if valIdx >= 0 {
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: Expr{Kind: ExprExtract, Type: valTid, FieldIdx: 1, Args: []Expr{stepVar}, Line: line}, Line: line})
	}
	loopBody = append(loopBody, fb.lowerStmts(body)...)

	return []Stmt{
		{Kind: StmtAssign, LocalIdx: itIdx, Expr: Expr{Kind: ExprMapIterInit, Type: ptrTid, Args: []Expr{mExpr}, Line: line}, Line: line},
		{Kind: StmtFor, Body: loopBody, Line: line},
	}
}

func (fb *funcBuilder) lowerRangeChan(rc *syntax.RangeClause, cType *types2.Chan, body []syntax.Stmt, line uint32) []Stmt {
	chExpr := fb.lowerExpr(rc.X)
	chIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.ch"), Type: chExpr.Type})
	elemTid := fb.b.internType(cType.Elem())
	boolTid := fb.b.internType(types2.Typ[types2.Bool])
	tupTid := fb.b.internTupleTypes([]TypeID{elemTid, boolTid})

	tupIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.rcv"), Type: tupTid})

	var valIdx int32 = -1
	if rc.Lhs != nil {
		if n, ok := rc.Lhs.(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
			}
		}
	}

	chVar := Expr{Kind: ExprLocal, Type: chExpr.Type, LocalIdx: chIdx, Line: line}
	tupVar := Expr{Kind: ExprLocal, Type: tupTid, LocalIdx: tupIdx, Line: line}
	okExpr := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 1, Args: []Expr{tupVar}, Line: line}
	notOk := Expr{Kind: ExprUnary, Type: boolTid, Op: BinNot, Args: []Expr{okExpr}, Line: line}

	loopBody := []Stmt{
		{Kind: StmtAssign, LocalIdx: tupIdx, Expr: Expr{Kind: ExprChanRecvOk, Type: tupTid, Args: []Expr{chVar}, Line: line}, Line: line},
		{Kind: StmtIf, Cond: notOk, Body: []Stmt{{Kind: StmtBreak, Line: line}}, Line: line},
	}
	if valIdx >= 0 {
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: Expr{Kind: ExprExtract, Type: elemTid, FieldIdx: 0, Args: []Expr{tupVar}, Line: line}, Line: line})
	}
	loopBody = append(loopBody, fb.lowerStmts(body)...)

	return []Stmt{
		{Kind: StmtAssign, LocalIdx: chIdx, Expr: chExpr, Line: line},
		{Kind: StmtFor, Body: loopBody, Line: line},
	}
}

func (fb *funcBuilder) lowerRangeString(rc *syntax.RangeClause, body []syntax.Stmt, line uint32) []Stmt {
	strExpr := fb.lowerExpr(rc.X)
	strIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.str"), Type: strExpr.Type})
	intTid := fb.b.internType(types2.Typ[types2.Int])
	runeTid := fb.b.internType(types2.Typ[types2.Int32])
	boolTid := fb.b.internType(types2.Typ[types2.Bool])
	stepTupTid := fb.b.internTupleTypes([]TypeID{runeTid, intTid})

	var keyIdx int32 = -1
	var valIdx int32 = -1
	var lhsElems []syntax.Expr
	if rc.Lhs != nil {
		if lst, ok := rc.Lhs.(*syntax.ListExpr); ok {
			lhsElems = lst.ElemList
		} else {
			lhsElems = []syntax.Expr{rc.Lhs}
		}
	}
	if len(lhsElems) >= 1 {
		if n, ok := lhsElems[0].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				keyIdx = fb.addLocal(v, false)
			}
		}
	}
	if len(lhsElems) >= 2 {
		if n, ok := lhsElems[1].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
			}
		}
	}

	posIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.pos"), Type: intTid})
	nextIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.next"), Type: intTid})
	tupIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.step"), Type: stepTupTid})

	strVar := Expr{Kind: ExprLocal, Type: strExpr.Type, LocalIdx: strIdx, Line: line}
	posVar := Expr{Kind: ExprLocal, Type: intTid, LocalIdx: posIdx, Line: line}
	nextVar := Expr{Kind: ExprLocal, Type: intTid, LocalIdx: nextIdx, Line: line}
	tupVar := Expr{Kind: ExprLocal, Type: stepTupTid, LocalIdx: tupIdx, Line: line}
	zero := Expr{Kind: ExprConstInt, Type: intTid, IntVal: 0, Line: line}
	lenExpr := Expr{Kind: ExprLen, Type: intTid, Args: []Expr{strVar}, Line: line}

	stepExpr := Expr{Kind: ExprStrNextRune, Type: stepTupTid, Args: []Expr{strVar, posVar}, Line: line}
	loopBody := []Stmt{
		{Kind: StmtAssign, LocalIdx: tupIdx, Expr: stepExpr, Line: line},
		{Kind: StmtAssign, LocalIdx: nextIdx, Expr: Expr{Kind: ExprExtract, Type: intTid, FieldIdx: 1, Args: []Expr{tupVar}, Line: line}, Line: line},
	}
	if keyIdx >= 0 {
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: keyIdx, Expr: posVar, Line: line})
	}
	if valIdx >= 0 {
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: Expr{Kind: ExprExtract, Type: runeTid, FieldIdx: 0, Args: []Expr{tupVar}, Line: line}, Line: line})
	}
	loopBody = append(loopBody, fb.lowerStmts(body)...)

	return []Stmt{
		{Kind: StmtAssign, LocalIdx: strIdx, Expr: strExpr, Line: line},
		{Kind: StmtAssign, LocalIdx: posIdx, Expr: zero, Line: line},
		{
			Kind: StmtFor,
			Cond: Expr{Kind: ExprBinary, Type: boolTid, Op: BinLt, Args: []Expr{posVar, lenExpr}, Line: line},
			Body: loopBody,
			Post: []Stmt{{Kind: StmtAssign, LocalIdx: posIdx, Expr: nextVar, Line: line}},
			Line: line,
		},
	}
}

func (fb *funcBuilder) lowerRangeSeq(rc *syntax.RangeClause, body []syntax.Stmt, line uint32) []Stmt {
	seqExpr := fb.lowerExpr(rc.X)
	seqIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name: fb.b.pkg.Intern(".range.seq"),
		Type: seqExpr.Type,
	})
	intTid := fb.b.internType(types2.Typ[types2.Int])
	boolTid := fb.b.internType(types2.Typ[types2.Bool])

	var keyIdx int32 = -1
	var valIdx int32 = -1
	var valType types2.Type

	var lhsElems []syntax.Expr
	if rc.Lhs != nil {
		if lst, ok := rc.Lhs.(*syntax.ListExpr); ok {
			lhsElems = lst.ElemList
		} else {
			lhsElems = []syntax.Expr{rc.Lhs}
		}
	}
	if len(lhsElems) >= 1 {
		if n, ok := lhsElems[0].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				keyIdx = fb.addLocal(v, false)
			}
		}
	}
	if keyIdx < 0 {
		keyIdx = int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.i"), Type: intTid})
	}
	if len(lhsElems) >= 2 {
		if n, ok := lhsElems[1].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
				valType = v.Type()
			}
		}
	}

	seqVar := Expr{Kind: ExprLocal, Type: seqExpr.Type, LocalIdx: seqIdx, Line: line}
	keyVar := Expr{Kind: ExprLocal, Type: intTid, LocalIdx: keyIdx, Line: line}
	zero := Expr{Kind: ExprConstInt, Type: intTid, IntVal: 0, Line: line}
	one := Expr{Kind: ExprConstInt, Type: intTid, IntVal: 1, Line: line}
	lenExpr := Expr{Kind: ExprLen, Type: intTid, Args: []Expr{seqVar}, Line: line}

	var loopBody []Stmt
	if valIdx >= 0 {
		elemTid := fb.b.internType(fb.resolveType(valType))
		elemExpr := Expr{Kind: ExprIndex, Type: elemTid, Args: []Expr{seqVar, keyVar}, Line: line}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: elemExpr, Line: line})
	}
	loopBody = append(loopBody, fb.lowerStmts(body)...)

	return []Stmt{
		{Kind: StmtAssign, LocalIdx: seqIdx, Expr: seqExpr, Line: line},
		{Kind: StmtAssign, LocalIdx: keyIdx, Expr: zero, Line: line},
		{
			Kind: StmtFor,
			Cond: Expr{Kind: ExprBinary, Type: boolTid, Op: BinLt, Args: []Expr{keyVar, lenExpr}, Line: line},
			Body: loopBody,
			Post: []Stmt{{
				Kind:     StmtAssign,
				LocalIdx: keyIdx,
				Expr:     Expr{Kind: ExprBinary, Type: intTid, Op: BinAdd, Args: []Expr{keyVar, one}, Line: line},
				Line:     line,
			}},
			Line: line,
		},
	}
}

func (fb *funcBuilder) lowerRangeInt(rc *syntax.RangeClause, body []syntax.Stmt, line uint32) []Stmt {
	limitExpr := fb.lowerExpr(rc.X)
	limitIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name: fb.b.pkg.Intern(".range.lim"),
		Type: limitExpr.Type,
	})
	var iterIdx int32
	if name, ok := rc.Lhs.(*syntax.Name); ok && name.Value != "_" {
		if v, ok := fb.objOf(name).(*types2.Var); ok {
			iterIdx = fb.addLocal(v, false)
		}
	} else {
		iterIdx = int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{
			Name: fb.b.pkg.Intern(".range.i"),
			Type: limitExpr.Type,
		})
	}
	zero := Expr{Kind: ExprConstInt, Type: limitExpr.Type, IntVal: 0, Line: line}
	one := Expr{Kind: ExprConstInt, Type: limitExpr.Type, IntVal: 1, Line: line}
	iterVar := Expr{Kind: ExprLocal, Type: limitExpr.Type, LocalIdx: iterIdx, Line: line}
	limVar := Expr{Kind: ExprLocal, Type: limitExpr.Type, LocalIdx: limitIdx, Line: line}
	return []Stmt{
		{Kind: StmtAssign, LocalIdx: limitIdx, Expr: limitExpr, Line: line},
		{Kind: StmtAssign, LocalIdx: iterIdx, Expr: zero, Line: line},
		{
			Kind: StmtFor,
			Cond: Expr{Kind: ExprBinary, Type: fb.b.internType(types2.Typ[types2.Bool]), Op: BinLt, Args: []Expr{iterVar, limVar}, Line: line},
			Body: fb.lowerStmts(body),
			Post: []Stmt{{
				Kind:     StmtAssign,
				LocalIdx: iterIdx,
				Expr:     Expr{Kind: ExprBinary, Type: limitExpr.Type, Op: BinAdd, Args: []Expr{iterVar, one}, Line: line},
				Line:     line,
			}},
			Line: line,
		},
	}
}

func (fb *funcBuilder) assignTo(lhs syntax.Expr, rhs Expr, line uint32) Stmt {
	if name, ok := lhs.(*syntax.Name); ok {
		if name.Value == "_" {
			return Stmt{Kind: StmtExpr, Expr: rhs, Line: line}
		}
		if v, ok := fb.objOf(name).(*types2.Var); ok {
			if fieldIdx, isCap := fb.captured[v]; isCap {
				// Store into captured variable's heap cell via *env.field_k.
				ptrTid := fb.b.internPointerTo(fb.b.internType(v.Type()))
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				cellPtr := Expr{Kind: ExprField, Type: ptrTid, FieldIdx: fieldIdx, Args: []Expr{envLoad}, Line: line}
				return Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprDeref, Type: fb.b.internType(v.Type()), Args: []Expr{cellPtr}, Line: line},
					Expr:   rhs,
					Line:   line,
				}
			}
			if _, isLocal := fb.locals[v]; isLocal || v.Pkg() == nil || v.Parent() != fb.b.cp.Pkg.Scope() {
				idx := fb.addLocal(v, false)
				return Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: rhs, Line: line}
			}
			// Package-level global assignment.
			sym := GlobalSymbol(v)
			if gid, ok := fb.b.globalMap[v]; ok {
				sym = fb.b.pkg.Str(fb.b.pkg.Globals[gid].Sym)
			}
			return Stmt{
				Kind:   StmtAssignAddr,
				Target: Expr{Kind: ExprGlobal, Type: fb.b.internType(v.Type()), ExtSym: fb.b.pkg.Intern(sym), Line: line},
				Expr:   rhs,
				Line:   line,
			}
		}
	}
	return Stmt{
		Kind:   StmtAssignAddr,
		Target: fb.lowerExpr(lhs),
		Expr:   rhs,
		Line:   line,
	}
}

func (fb *funcBuilder) lowerExpr(e syntax.Expr) Expr {
	if e == nil {
		return Expr{}
	}
	fb.cost++
	tv := fb.b.cp.Info.Types[e]
	resT := fb.resolveType(tv.Type)
	tid := fb.b.internType(resT)
	line := uint32(e.Pos().Line())

	if tv.Value != nil {
		switch tv.Value.Kind() {
		case constant.Int:
			if v, ok := constant.Int64Val(tv.Value); ok {
				return Expr{Kind: ExprConstInt, Type: tid, IntVal: v, Line: line}
			}
			if u, ok := constant.Uint64Val(tv.Value); ok {
				return Expr{Kind: ExprConstInt, Type: tid, IntVal: int64(u), Line: line}
			}
		case constant.Float:
			v, _ := constant.Float64Val(tv.Value)
			return Expr{Kind: ExprConstFloat, Type: tid, FloatVal: v, Line: line}
		case constant.Complex:
			re, _ := constant.Float64Val(constant.Real(tv.Value))
			im, _ := constant.Float64Val(constant.Imag(tv.Value))
			return Expr{Kind: ExprConstComplex, Type: tid, FloatVal: re, IntVal: int64(math.Float64bits(im)), Line: line}
		case constant.Bool:
			return Expr{Kind: ExprConstBool, Type: tid, BoolVal: constant.BoolVal(tv.Value), Line: line}
		case constant.String:
			return Expr{Kind: ExprConstString, Type: tid, StrVal: fb.b.pkg.Intern(constant.StringVal(tv.Value)), Line: line}
		}
	}

	switch x := e.(type) {
	case *syntax.ParenExpr:
		return fb.lowerExpr(x.X)

	case *syntax.Name:
		if tv.IsNil() {
			return Expr{Kind: ExprConstNil, Type: tid, Line: line}
		}
		if v, ok := fb.objOf(x).(*types2.Var); ok {
			if fieldIdx, isCap := fb.captured[v]; isCap {
				ptrTid := fb.b.internPointerTo(tid)
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				cellPtr := Expr{Kind: ExprField, Type: ptrTid, FieldIdx: fieldIdx, Args: []Expr{envLoad}, Line: line}
				return Expr{Kind: ExprDeref, Type: tid, Args: []Expr{cellPtr}, Line: line}
			}
			if idx, ok := fb.locals[v]; ok {
				return Expr{Kind: ExprLocal, Type: tid, LocalIdx: idx, Line: line}
			}
			if v.Parent() != fb.b.cp.Pkg.Scope() {
				idx := fb.addLocal(v, false)
				return Expr{Kind: ExprLocal, Type: tid, LocalIdx: idx, Line: line}
			}
			sym := GlobalSymbol(v)
			if gid, ok := fb.b.globalMap[v]; ok {
				sym = fb.b.pkg.Str(fb.b.pkg.Globals[gid].Sym)
			}
			return Expr{Kind: ExprGlobal, Type: tid, ExtSym: fb.b.pkg.Intern(sym), Line: line}
		}
		if fn, ok := fb.objOf(x).(*types2.Func); ok {
			thunkFID := fb.b.getOrCreateFuncValueThunk(fn)
			return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
		}

	case *syntax.FuncLit:
		return fb.lowerFuncLit(x, tid, line)

	case *syntax.SelectorExpr:
		// Multi-level field selection (including embedded struct fields via sel.Index() chain).
		if sel := fb.b.cp.Info.Selections[x]; sel != nil {
			base := fb.lowerExpr(x.X)
			if sel.Kind() == types2.FieldVal && len(sel.Index()) > 0 {
				baseT := fb.resolveType(fb.b.cp.Info.Types[x.X].Type)
				return fb.walkFieldChain(base, baseT, sel.Index(), line)
			}
			if sel.Kind() == types2.MethodExpr {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					thunkFID := fb.b.getOrCreateFuncValueThunk(fn)
					return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
				}
			}
			if sel.Kind() == types2.MethodVal {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					baseT := fb.resolveType(fb.b.cp.Info.Types[x.X].Type)
					recvExpr := base
					if len(sel.Index()) > 1 {
						recvExpr = fb.walkFieldChain(base, baseT, sel.Index()[:len(sel.Index())-1], line)
					}
					if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
						wantPtr := false
						if _, isPtr := sig.Recv().Type().(*types2.Pointer); isPtr {
							wantPtr = true
						}
						if wantPtr && fb.b.pkg.Types[recvExpr.Type].Kind != TypePointer {
							recvExpr = Expr{Kind: ExprAddr, Type: fb.b.internPointerTo(recvExpr.Type), Args: []Expr{recvExpr}, Line: line}
						} else if !wantPtr && fb.b.pkg.Types[recvExpr.Type].Kind == TypePointer {
							recvExpr = Expr{Kind: ExprDeref, Type: fb.b.pkg.Types[recvExpr.Type].Elem, Args: []Expr{recvExpr}, Line: line}
						}
					}
					thunkFID, envStructTid := fb.b.getOrCreateBoundMethodThunk(fn, recvExpr.Type)
					return Expr{
						Kind:     ExprClosure,
						Type:     tid,
						FuncRef:  thunkFID,
						FieldIdx: int32(envStructTid),
						Args:     []Expr{recvExpr},
						Line:     line,
					}
				}
			}
		} else if obj := fb.b.cp.Info.Uses[x.Sel]; obj != nil {
			if v, ok := obj.(*types2.Var); ok {
				symID := fb.b.recordExternalGlobal(v)
				return Expr{Kind: ExprGlobal, Type: tid, ExtSym: symID, Line: line}
			}
			if fn, ok := obj.(*types2.Func); ok {
				thunkFID := fb.b.getOrCreateFuncValueThunk(fn)
				return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
			}
		}

	case *syntax.Operation:
		if x.Y != nil {
			lhs := fb.lowerExpr(x.X)
			rhs := fb.lowerExpr(x.Y)
			if x.Op == syntax.Eql || x.Op == syntax.Neq {
				lt := fb.resolveType(fb.b.cp.Info.Types[x.X].Type)
				rt := fb.resolveType(fb.b.cp.Info.Types[x.Y].Type)
				if lt != nil && rt != nil {
					_, lIface := lt.Underlying().(*types2.Interface)
					_, rIface := rt.Underlying().(*types2.Interface)
					if lIface && !rIface {
						rhs = fb.maybeBoxInterface(rhs, rt, lt, line)
					} else if rIface && !lIface {
						lhs = fb.maybeBoxInterface(lhs, lt, rt, line)
					}
				}
			}
			return Expr{
				Kind: ExprBinary,
				Type: tid,
				Op:   mapBinOp(x.Op),
				Args: []Expr{lhs, rhs},
				Line: line,
			}
		}
		switch x.Op {
		case syntax.And: // &x
			return Expr{Kind: ExprAddr, Type: tid, Args: []Expr{fb.lowerExpr(x.X)}, Line: line}
		case syntax.Mul: // *p
			return Expr{Kind: ExprDeref, Type: tid, Args: []Expr{fb.lowerExpr(x.X)}, Line: line}
		case syntax.Recv: // <-ch
			return Expr{Kind: ExprChanRecv, Type: tid, Args: []Expr{fb.lowerExpr(x.X)}, Line: line}
		default:
			return Expr{
				Kind: ExprUnary,
				Type: tid,
				Op:   mapBinOp(x.Op),
				Args: []Expr{fb.lowerExpr(x.X)},
				Line: line,
			}
		}

	case *syntax.CompositeLit:
		switch u := resT.Underlying().(type) {
		case *types2.Struct:
			args := make([]Expr, 0, len(x.ElemList))
			fidxs := make([]int32, 0, len(x.ElemList))
			for i, elt := range x.ElemList {
				if kv, ok := elt.(*syntax.KeyValueExpr); ok {
					if kn, ok := kv.Key.(*syntax.Name); ok {
						fi := findStructField(u, kn.Value)
						if fi >= 0 {
							fidxs = append(fidxs, int32(fi))
							ev := fb.lowerExpr(kv.Value)
							ev = fb.maybeBoxInterface(ev, fb.b.cp.Info.Types[kv.Value].Type, u.Field(fi).Type(), line)
							args = append(args, ev)
						}
					}
				} else {
					fidxs = append(fidxs, int32(i))
					ev := fb.lowerExpr(elt)
					if i < u.NumFields() {
						ev = fb.maybeBoxInterface(ev, fb.b.cp.Info.Types[elt].Type, u.Field(i).Type(), line)
					}
					args = append(args, ev)
				}
			}
			return Expr{Kind: ExprComposite, Type: tid, Args: args, FieldInits: fidxs, Line: line}
		case *types2.Slice:
			if fb.inPkgInit && len(x.ElemList) >= 4 {
				if arrSym, arrTid, n, ok := fb.b.tryCreateConstSliceBacking(u, x); ok {
					intTid := fb.b.internType(types2.Typ[types2.Int])
					return Expr{
						Kind: ExprSlice,
						Type: tid,
						Args: []Expr{
							{Kind: ExprGlobal, Type: arrTid, ExtSym: arrSym, Line: line},
							{Kind: ExprConstInt, Type: intTid, IntVal: 0, Line: line},
							{Kind: ExprConstInt, Type: intTid, IntVal: n, Line: line},
						},
						Line: line,
					}
				}
			}
			args := make([]Expr, 0, len(x.ElemList))
			fidxs := make([]int32, 0, len(x.ElemList))
			nextIdx := int32(0)
			for _, elt := range x.ElemList {
				if kv, ok := elt.(*syntax.KeyValueExpr); ok {
					if ktv := fb.b.cp.Info.Types[kv.Key]; ktv.Value != nil {
						if ki, ok := constant.Int64Val(ktv.Value); ok {
							nextIdx = int32(ki)
						}
					}
					ev := fb.lowerExpr(kv.Value)
					ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[kv.Value].Type), u.Elem(), line)
					args = append(args, ev)
					fidxs = append(fidxs, nextIdx)
					nextIdx++
				} else {
					ev := fb.lowerExpr(elt)
					ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[elt].Type), u.Elem(), line)
					args = append(args, ev)
					fidxs = append(fidxs, nextIdx)
					nextIdx++
				}
			}
			return Expr{Kind: ExprComposite, Type: tid, Args: args, FieldInits: fidxs, Line: line}
		case *types2.Array:
			args := make([]Expr, 0, len(x.ElemList))
			fidxs := make([]int32, 0, len(x.ElemList))
			nextIdx := int32(0)
			for _, elt := range x.ElemList {
				if kv, ok := elt.(*syntax.KeyValueExpr); ok {
					if ktv := fb.b.cp.Info.Types[kv.Key]; ktv.Value != nil {
						if ki, ok := constant.Int64Val(ktv.Value); ok {
							nextIdx = int32(ki)
						}
					}
					ev := fb.lowerExpr(kv.Value)
					ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[kv.Value].Type), u.Elem(), line)
					args = append(args, ev)
					fidxs = append(fidxs, nextIdx)
					nextIdx++
				} else {
					ev := fb.lowerExpr(elt)
					ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[elt].Type), u.Elem(), line)
					args = append(args, ev)
					fidxs = append(fidxs, nextIdx)
					nextIdx++
				}
			}
			return Expr{Kind: ExprComposite, Type: tid, Args: args, FieldInits: fidxs, Line: line}
		case *types2.Map:
			args := make([]Expr, 0, len(x.ElemList)*2)
			for _, elt := range x.ElemList {
				if kv, ok := elt.(*syntax.KeyValueExpr); ok {
					ke := fb.lowerExpr(kv.Key)
					ke = fb.maybeBoxInterface(ke, fb.resolveType(fb.b.cp.Info.Types[kv.Key].Type), u.Key(), line)
					ve := fb.lowerExpr(kv.Value)
					ve = fb.maybeBoxInterface(ve, fb.resolveType(fb.b.cp.Info.Types[kv.Value].Type), u.Elem(), line)
					args = append(args, ke, ve)
				}
			}
			return Expr{Kind: ExprComposite, Type: tid, Args: args, Line: line}
		}

	case *syntax.SliceExpr:
		base := fb.lowerExpr(x.X)
		var lo, hi Expr
		if x.Index[0] != nil {
			lo = fb.lowerExpr(x.Index[0])
		}
		if x.Index[1] != nil {
			hi = fb.lowerExpr(x.Index[1])
		}
		args := []Expr{base, lo, hi}
		if x.Index[2] != nil {
			args = append(args, fb.lowerExpr(x.Index[2]))
		}
		return Expr{Kind: ExprSlice, Type: tid, Args: args, Line: line}

	case *syntax.AssertExpr:
		targetT := fb.resolveType(fb.b.cp.Info.Types[x.Type].Type)
		return fb.makeTypeAssertExpr(targetT, fb.lowerExpr(x.X), tid, false, line)

	case *syntax.CallExpr:
		// Builtins: println, print, len, cap, new, make, append, delete.
		if name, ok := x.Fun.(*syntax.Name); ok {
			if bi, ok := fb.objOf(name).(*types2.Builtin); ok {
				switch bi.Name() {
				case "println", "print":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprPrintln, Type: tid, BoolVal: bi.Name() == "println", Args: args, Line: line}
				case "len":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprLen, Type: tid, Args: args, Line: line}
				case "cap":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprCap, Type: tid, Args: args, Line: line}
				case "complex":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprComplex, Type: tid, Args: args, Line: line}
				case "real":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprReal, Type: tid, Args: args, Line: line}
				case "imag":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprImag, Type: tid, Args: args, Line: line}
				case "new":
					var initArgs []Expr
					if len(x.ArgList) == 1 {
						if atv := fb.b.cp.Info.Types[x.ArgList[0]]; !atv.IsType() {
							initArgs = []Expr{fb.lowerExpr(x.ArgList[0])}
						}
					}
					return Expr{Kind: ExprNew, Type: tid, Args: initArgs, Line: line}
				case "make":
					var margs []Expr
					for i := 1; i < len(x.ArgList); i++ {
						margs = append(margs, fb.lowerExpr(x.ArgList[i]))
					}
					return Expr{Kind: ExprMake, Type: tid, Args: margs, Line: line}
				case "append":
					args := fb.lowerExprs(x.ArgList)
					if x.HasDots && len(args) == 2 {
						return Expr{Kind: ExprAppendSpread, Type: tid, Args: args, Line: line}
					}
					if sl, ok := resT.Underlying().(*types2.Slice); ok {
						for i := 1; i < len(args); i++ {
							args[i] = fb.maybeBoxInterface(args[i], fb.resolveType(fb.b.cp.Info.Types[x.ArgList[i]].Type), sl.Elem(), line)
						}
					}
					return Expr{Kind: ExprAppend, Type: tid, Args: args, Line: line}
				case "copy":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprCopy, Type: tid, Args: args, Line: line}
				case "clear":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprClear, Type: tid, Args: args, Line: line}
				case "min", "max":
					return fb.lowerMinMax(bi.Name() == "max", tid, x.ArgList, line)
				case "delete":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprDelete, Type: tid, Args: args, Line: line}
				case "close":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprClose, Type: tid, Args: args, Line: line}
				case "panic":
					var pArg Expr
					if len(x.ArgList) == 1 {
						ev := fb.lowerExpr(x.ArgList[0])
						anyT := types2.Universe.Lookup("any").Type()
						pArg = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[x.ArgList[0]].Type), anyT, line)
					}
					return Expr{Kind: ExprPanic, Type: tid, Args: []Expr{pArg}, Line: line}
				case "recover":
					return Expr{Kind: ExprRecover, Type: tid, Line: line}
				}
			}
		}
		// Handle `unsafe` package builtins (`unsafe.Add`, `unsafe.Slice`, `unsafe.SliceData`, `unsafe.String`, `unsafe.StringData`)
		// and `internal/abi.FuncPCABI0` / `FuncPCABIInternal` compiler intrinsics.
		if selExpr, ok := x.Fun.(*syntax.SelectorExpr); ok {
			if bi, ok := fb.b.cp.Info.Uses[selExpr.Sel].(*types2.Builtin); ok {
				args := fb.lowerExprs(x.ArgList)
				switch bi.Name() {
				case "Add":
					return Expr{Kind: ExprUnsafeAdd, Type: tid, Args: args, Line: line}
				case "Slice":
					return Expr{Kind: ExprUnsafeSlice, Type: tid, Args: args, Line: line}
				case "SliceData":
					return Expr{Kind: ExprUnsafeSliceData, Type: tid, Args: args, Line: line}
				case "String":
					return Expr{Kind: ExprUnsafeString, Type: tid, Args: args, Line: line}
				case "StringData":
					return Expr{Kind: ExprUnsafeStringData, Type: tid, Args: args, Line: line}
				}
			}
			if fnObj, ok := fb.b.cp.Info.Uses[selExpr.Sel].(*types2.Func); ok && fnObj.Pkg() != nil && fnObj.Pkg().Path() == "internal/abi" &&
				(fnObj.Name() == "FuncPCABI0" || fnObj.Name() == "FuncPCABIInternal") && len(x.ArgList) == 1 {
				var targetFn *types2.Func
				switch a0 := x.ArgList[0].(type) {
				case *syntax.Name:
					targetFn, _ = fb.objOf(a0).(*types2.Func)
				case *syntax.SelectorExpr:
					targetFn, _ = fb.b.cp.Info.Uses[a0.Sel].(*types2.Func)
				}
				if targetFn != nil {
					var symID StrID
					if fid, ok := fb.b.funcMap[targetFn]; ok {
						symID = fb.b.pkg.Funcs[fid].Sym
					} else {
						symID = fb.b.recordExternalFunc(targetFn)
					}
					ptrTid := fb.b.internType(types2.Typ[types2.UnsafePointer])
					addrExpr := Expr{
						Kind: ExprAddr,
						Type: ptrTid,
						Args: []Expr{{Kind: ExprGlobal, Type: ptrTid, ExtSym: symID, Line: line}},
						Line: line,
					}
					return Expr{Kind: ExprConvert, Type: tid, Args: []Expr{addrExpr}, Line: line}
				}
			}
		}
		// Type conversion T(x).
		if tvFun := fb.b.cp.Info.Types[x.Fun]; tvFun.IsType() && len(x.ArgList) == 1 {
			inner := fb.lowerExpr(x.ArgList[0])
			if _, isIface := tv.Type.Underlying().(*types2.Interface); isIface {
				return fb.maybeBoxInterface(inner, fb.b.cp.Info.Types[x.ArgList[0]].Type, tv.Type, line)
			}
			return Expr{Kind: ExprConvert, Type: tid, Args: []Expr{inner}, Line: line}
		}

		args := fb.lowerExprs(x.ArgList)
		// Box any concrete args passed to interface parameters & pack Go variadic args into slice.
		if calleeSig, ok := fb.resolveType(fb.b.cp.Info.Types[x.Fun].Type).(*types2.Signature); ok {
			isCVariadic := false
			if nm, ok := x.Fun.(*syntax.Name); ok {
				if fn, ok := fb.objOf(nm).(*types2.Func); ok {
					if fid, ok := fb.b.funcMap[fn]; ok && (fb.b.pkg.Funcs[fid].Flags&FlagVariadicC) != 0 {
						isCVariadic = true
					}
				}
			}
			for i := 0; i < len(args) && i < calleeSig.Params().Len(); i++ {
				if calleeSig.Variadic() && i == calleeSig.Params().Len()-1 {
					break
				}
				args[i] = fb.maybeBoxInterface(args[i], fb.resolveType(fb.b.cp.Info.Types[x.ArgList[i]].Type), calleeSig.Params().At(i).Type(), line)
			}
			if calleeSig.Variadic() && !isCVariadic && !x.HasDots {
				nFixed := calleeSig.Params().Len() - 1
				varSliceT := fb.resolveType(calleeSig.Params().At(nFixed).Type())
				varSliceTid := fb.b.internType(varSliceT)
				var elemT types2.Type
				if sl, ok := varSliceT.Underlying().(*types2.Slice); ok {
					elemT = sl.Elem()
				}
				var tailArgs []Expr
				var tailIdxs []int32
				for i := nFixed; i < len(args); i++ {
					ev := args[i]
					if elemT != nil {
						ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[x.ArgList[i]].Type), elemT, line)
					}
					tailArgs = append(tailArgs, ev)
					tailIdxs = append(tailIdxs, int32(i-nFixed))
				}
				packed := Expr{Kind: ExprComposite, Type: varSliceTid, Args: tailArgs, FieldInits: tailIdxs, Line: line}
				args = append(args[:nFixed:nFixed], packed)
			}
		}

		// Generic function call: explicit `Min[int](a, b)` or inferred `Min(a, b)`.
		if funName := unwrapInstName(x.Fun); funName != nil {
			if inst, isInst := fb.b.cp.Info.Instances[funName]; isInst {
				if fn, ok := fb.objOf(funName).(*types2.Func); ok {
					origFn := fn.Origin()
					if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
						targs := make([]types2.Type, inst.TypeArgs.Len())
						for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
							targs[ti] = fb.resolveType(inst.TypeArgs.At(ti))
						}
						fid := fb.b.instantiateGenericFunc(origFn, fd, targs)
						return fb.makeLocalFuncCall(fid, tid, args, line)
					}
				}
			}
		}

		// Direct same-package function call.
		if name, ok := x.Fun.(*syntax.Name); ok {
			if fn, ok := fb.objOf(name).(*types2.Func); ok {
				if fid, ok := fb.b.funcMap[fn]; ok {
					return fb.makeLocalFuncCall(fid, tid, args, line)
				}
			}
		}

		// Selector call: cross-package function (pkg.Fn), cross-package generic (pkg.Fn[T]), concrete/generic method call, OR interface method call.
		selExpr, isSel := x.Fun.(*syntax.SelectorExpr)
		if !isSel {
			if idxE, ok := x.Fun.(*syntax.IndexExpr); ok {
				selExpr, isSel = idxE.X.(*syntax.SelectorExpr)
			}
		}
		if isSel {
			if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && sel.Kind() == types2.MethodVal {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					recvType := fb.resolveType(fb.b.cp.Info.Types[selExpr.X].Type)
					// Interface dynamic dispatch: receiver is an interface type!
					if iface, isIface := recvType.Underlying().(*types2.Interface); isIface {
						recv := fb.lowerExpr(selExpr.X)
						slotIdx := findInterfaceMethodSlot(iface, fn.Name())
						fullArgs := append([]Expr{recv}, args...)
						return Expr{
							Kind:     ExprIfaceCall,
							Type:     tid,
							StrVal:   fb.b.pkg.Intern(fn.Name()),
							FieldIdx: int32(slotIdx),
							Args:     fullArgs,
							Line:     line,
						}
					}
					recv := fb.lowerExpr(selExpr.X)
					// Walk embedded struct fields if this is a promoted method (`len(sel.Index()) > 1`).
					if len(sel.Index()) > 1 {
						prefix := sel.Index()[:len(sel.Index())-1]
						recv = fb.walkFieldChain(recv, recvType, prefix, line)
						recvType = walkFieldChainType(recvType, prefix)
					}
					sig, _ := fn.Type().(*types2.Signature)
					// Auto-take address when calling pointer-receiver method on addressable value.
					if sig != nil && sig.Recv() != nil {
						wantRecvT := fb.resolveType(sig.Recv().Type())
						if _, wantPtr := wantRecvT.(*types2.Pointer); wantPtr {
							if _, havePtr := recvType.Underlying().(*types2.Pointer); !havePtr {
								recv = Expr{Kind: ExprAddr, Type: fb.b.internType(wantRecvT), Args: []Expr{recv}, Line: line}
							}
						} else if _, havePtr := recvType.Underlying().(*types2.Pointer); havePtr {
							recv = Expr{Kind: ExprDeref, Type: fb.b.internType(wantRecvT), Args: []Expr{recv}, Line: line}
						}
					}
					fullArgs := append([]Expr{recv}, args...)
					// Check if this is an instantiated method on a generic type (e.g. (*Stack[int]).Push)!
					origFn := fn.Origin()
					if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
						targs := extractRecvTypeArgs(recvType)
						fid := fb.b.instantiateGenericFunc(origFn, fd, targs)
						return fb.makeLocalFuncCall(fid, tid, fullArgs, line)
					}
					if fid, ok := fb.b.funcMap[fn]; ok {
						return fb.makeLocalFuncCall(fid, tid, fullArgs, line)
					}
					symID := fb.b.recordExternalFunc(fn)
					return Expr{Kind: ExprExtCall, Type: tid, ExtSym: symID, Args: fullArgs, Line: line}
				}
			} else if fn, ok := fb.b.cp.Info.Uses[selExpr.Sel].(*types2.Func); ok {
				// Cross-package generic call (e.g. `cmp.Less(a, b)` or `cmp.Compare[int](a, b)`).
				origFn := fn.Origin()
				if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
					if inst, isInst := fb.b.cp.Info.Instances[selExpr.Sel]; isInst {
						targs := make([]types2.Type, inst.TypeArgs.Len())
						for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
							targs[ti] = fb.resolveType(inst.TypeArgs.At(ti))
						}
						fid := fb.b.instantiateGenericFunc(origFn, fd, targs)
						return fb.makeLocalFuncCall(fid, tid, args, line)
					}
				}
				symID := fb.b.recordExternalFunc(fn)
				return Expr{Kind: ExprExtCall, Type: tid, ExtSym: symID, Args: args, Line: line}
			}
		}

		// Indirect call through closure / function value!
		calleeExpr := fb.lowerExpr(x.Fun)
		fullArgs := append([]Expr{calleeExpr}, args...)
		return Expr{Kind: ExprCallClosure, Type: tid, Args: fullArgs, Line: line}

	case *syntax.IndexExpr:
		return Expr{Kind: ExprIndex, Type: tid, Args: []Expr{fb.lowerExpr(x.X), fb.lowerExpr(x.Index)}, Line: line}
	}
	return Expr{Kind: ExprInvalid, Type: tid, Line: line}
}

func (fb *funcBuilder) makeLocalFuncCall(fid FuncID, tid TypeID, args []Expr, line uint32) Expr {
	fsum := fb.b.pkg.Funcs[fid]
	if fsum.BuiltinOp != directive.BuiltinNone {
		return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: fsum.BuiltinOp, Args: args, Line: line}
	}
	if fsum.LinkNamespace == directive.LinkC || fsum.LinkNamespace == directive.LinkStdcall {
		return Expr{Kind: ExprForeignCall, Type: tid, FuncRef: fid, Args: args, Line: line}
	}
	return Expr{Kind: ExprCall, Type: tid, FuncRef: fid, Args: args, Line: line}
}

func (fb *funcBuilder) lowerExprs(list []syntax.Expr) []Expr {
	out := make([]Expr, len(list))
	for i, a := range list {
		out[i] = fb.lowerExpr(a)
	}
	return out
}

func (fb *funcBuilder) objOf(n *syntax.Name) types2.Object {
	if obj := fb.b.cp.Info.Uses[n]; obj != nil {
		return obj
	}
	return fb.b.cp.Info.Defs[n]
}

func findStructField(st *types2.Struct, name string) int {
	for i := 0; i < st.NumFields(); i++ {
		if st.Field(i).Name() == name {
			return i
		}
	}
	return -1
}

func sortedInterfaceMethods(iface *types2.Interface) []*types2.Func {
	n := iface.NumMethods()
	if n == 0 {
		return nil
	}
	methods := make([]*types2.Func, n)
	for i := 0; i < n; i++ {
		methods[i] = iface.Method(i)
	}
	sort.Slice(methods, func(i, j int) bool {
		return methods[i].Name() < methods[j].Name()
	})
	return methods
}

func findInterfaceMethodSlot(iface *types2.Interface, name string) int {
	methods := sortedInterfaceMethods(iface)
	for i, m := range methods {
		if m.Name() == name {
			return i
		}
	}
	return 0
}

func (b *builder) internTupleTypes(elemTypes []TypeID) TypeID {
	id := TypeID(len(b.pkg.Types))
	fields := make([]FieldDesc, len(elemTypes))
	var off int64
	hasPtrs := false
	for i, et := range elemTypes {
		fields[i] = FieldDesc{Type: et, Offset: off}
		if int(et) < len(b.pkg.Types) {
			off += b.pkg.Types[et].Size
			if b.pkg.Types[et].HasPointers {
				hasPtrs = true
			}
		}
	}
	b.pkg.Types = append(b.pkg.Types, TypeDesc{
		Kind:        TypeTuple,
		Size:        off,
		Align:       int64(b.cp.Target.PointerSize),
		HasPointers: hasPtrs,
		Fields:      fields,
	})
	return id
}

func (b *builder) internPointerTo(elem TypeID) TypeID {
	id := TypeID(len(b.pkg.Types))
	ptrSz := int64(b.cp.Target.PointerSize)
	b.pkg.Types = append(b.pkg.Types, TypeDesc{
		Kind:        TypePointer,
		Size:        ptrSz,
		Align:       ptrSz,
		PtrBytes:    ptrSz,
		HasPointers: true,
		Elem:        elem,
	})
	return id
}

func concreteTypeSym(t types2.Type, defaultPkg string) string {
	if ptr, ok := t.(*types2.Pointer); ok {
		if named, ok := types2.Unalias(ptr.Elem()).(*types2.Named); ok && named.Obj() != nil {
			pp := defaultPkg
			if named.Obj().Pkg() != nil && named.Obj().Pkg().Path() != "" {
				pp = named.Obj().Pkg().Path()
			}
			return fmt.Sprintf("%s.(*%s)", pp, named.Obj().Name())
		}
	}
	if named, ok := types2.Unalias(t).(*types2.Named); ok && named.Obj() != nil {
		pp := defaultPkg
		if named.Obj().Pkg() != nil && named.Obj().Pkg().Path() != "" {
			pp = named.Obj().Pkg().Path()
		}
		return fmt.Sprintf("%s.%s", pp, named.Obj().Name())
	}
	return defaultPkg + "." + t.String()
}

func (fb *funcBuilder) maybeBoxInterface(e Expr, srcType, dstType types2.Type, line uint32) Expr {
	if e.Kind == ExprConstNil && dstType != nil {
		e.Type = fb.b.internType(dstType)
		return e
	}
	if srcType == nil || dstType == nil || e.Kind == ExprInvalid || e.Kind == ExprConstNil {
		return e
	}
	iface, dstIsIface := dstType.Underlying().(*types2.Interface)
	if !dstIsIface {
		return e
	}
	dstTid := fb.b.internType(dstType)
	if srcIface, srcIsIface := srcType.Underlying().(*types2.Interface); srcIsIface {
		if srcIface.NumMethods() > 0 && iface.NumMethods() == 0 {
			// Non-empty interface -> empty interface (any): unwrap vtable[0] -> *abi.Type.
			return Expr{
				Kind:   ExprMakeIface,
				Type:   dstTid,
				IntVal: -2,
				Args:   []Expr{e},
				Line:   line,
			}
		}
		if srcIface.NumMethods() > 0 && iface.NumMethods() > 0 && !types2.Identical(srcIface, iface) {
			// Non-empty interface -> narrower non-empty interface (e.g. ReadCloser -> Reader).
			methods := sortedInterfaceMethods(iface)
			names := make([]string, len(methods))
			for i, m := range methods {
				names[i] = m.Name()
			}
			return Expr{
				Kind:   ExprMakeIface,
				Type:   dstTid,
				IntVal: -3,
				ExtSym: fb.b.pkg.Intern(strings.Join(names, ",")),
				Args:   []Expr{e},
				Line:   line,
			}
		}
		return e
	}
	cSym := concreteTypeSym(srcType, fb.b.pkg.Path)
	vtIdx := fb.b.getOrCreateVTable(srcType, iface, dstTid, cSym)
	return Expr{
		Kind:   ExprMakeIface,
		Type:   dstTid,
		ExtSym: fb.b.pkg.Intern(cSym),
		IntVal: int64(vtIdx),
		Args:   []Expr{e},
		Line:   line,
	}
}

func (b *builder) getOrCreateVTable(srcType types2.Type, iface *types2.Interface, ifaceTid TypeID, cSym string) int32 {
	key := fmt.Sprintf("%s->%d", cSym, ifaceTid)
	if idx, ok := b.vtableMap[key]; ok {
		return idx
	}
	methods := sortedInterfaceMethods(iface)
	mSyms := make([]StrID, len(methods))
	for i, m := range methods {
		obj, _, _ := types2.LookupFieldOrMethod(srcType, true, b.cp.Pkg, m.Name())
		fn, _ := obj.(*types2.Func)
		if fn == nil {
			continue
		}
		sym := FuncSymbol(fn)
		isIfaceMethod := false
		if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
			if _, ok := sig.Recv().Type().Underlying().(*types2.Interface); ok {
				isIfaceMethod = true
			}
		}
		if !isIfaceMethod {
			if fid, ok := b.funcMap[fn]; ok {
				sym = b.pkg.Str(b.pkg.Funcs[fid].Sym)
			} else {
				sym = b.pkg.Str(b.recordExternalFunc(fn))
			}
		}
		// If concrete method takes a value receiver T (not *T), synthesize a pointer-receiver
		// wrapper thunk so vtable slots uniformly receive (dataPtr ptr, args...).
		if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
			if _, isPtr := sig.Recv().Type().(*types2.Pointer); !isPtr {
				sym = b.getOrCreateValRecvWrapper(fn, sym)
			}
		}
		mSyms[i] = b.pkg.Intern(sym)
	}
	// Collect full concrete method set for dynamic interface-to-interface assertions (%llgo2.rtype).
	var allMNames, allMSyms []StrID
	seenM := make(map[string]bool)
	for _, fn := range collectTypeMethods(srcType) {
		if fn == nil || seenM[fn.Name()] {
			continue
		}
		seenM[fn.Name()] = true
		sym := FuncSymbol(fn)
		isIfaceMethod := false
		if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
			if _, ok := sig.Recv().Type().Underlying().(*types2.Interface); ok {
				isIfaceMethod = true
			}
		}
		if !isIfaceMethod {
			if fid, ok := b.funcMap[fn]; ok {
				sym = b.pkg.Str(b.pkg.Funcs[fid].Sym)
			} else {
				sym = b.pkg.Str(b.recordExternalFunc(fn))
			}
		}
		if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
			if _, isPtr := sig.Recv().Type().(*types2.Pointer); !isPtr {
				sym = b.getOrCreateValRecvWrapper(fn, sym)
			}
		}
		allMNames = append(allMNames, b.pkg.Intern(fn.Name()))
		allMSyms = append(allMSyms, b.pkg.Intern(sym))
	}
	idx := int32(len(b.pkg.VTables))
	vtSym := fmt.Sprintf("%s$vt$%d", cSym, idx)
	b.pkg.VTables = append(b.pkg.VTables, VTableDesc{
		Sym:            b.pkg.Intern(vtSym),
		ConcreteSym:    b.pkg.Intern(cSym),
		ConcreteType:   b.internType(srcType),
		TypeHash:       typeIDHash(cSym),
		IfaceType:      ifaceTid,
		Methods:        mSyms,
		AllMethodNames: allMNames,
		AllMethodSyms:  allMSyms,
	})
	b.vtableMap[key] = idx
	return idx
}

func collectTypeMethods(t types2.Type) []*types2.Func {
	t = types2.Unalias(t)
	isPtr := false
	if p, ok := t.(*types2.Pointer); ok {
		isPtr = true
		t = types2.Unalias(p.Elem())
	}
	var out []*types2.Func
	if named, ok := t.(*types2.Named); ok {
		for i := 0; i < named.NumMethods(); i++ {
			m := named.Method(i)
			if sig, ok := m.Type().(*types2.Signature); ok && sig.Recv() != nil {
				_, recvPtr := sig.Recv().Type().(*types2.Pointer)
				if recvPtr && !isPtr {
					continue
				}
			}
			out = append(out, m)
		}
	}
	if st, ok := t.Underlying().(*types2.Struct); ok {
		for i := 0; i < st.NumFields(); i++ {
			f := st.Field(i)
			if f.Embedded() {
				out = append(out, collectTypeMethods(f.Type())...)
			}
		}
	}
	return out
}

func (fb *funcBuilder) makeTypeAssertExpr(targetT types2.Type, xExpr Expr, resTid TypeID, commaOk bool, line uint32) Expr {
	if iface, isIface := targetT.Underlying().(*types2.Interface); isIface {
		methods := sortedInterfaceMethods(iface)
		names := make([]string, len(methods))
		for i, m := range methods {
			names[i] = m.Name()
		}
		return Expr{
			Kind:    ExprTypeAssert,
			Type:    resTid,
			IntVal:  -1,
			ExtSym:  fb.b.pkg.Intern(strings.Join(names, ",")),
			BoolVal: commaOk,
			Args:    []Expr{xExpr},
			Line:    line,
		}
	}
	cSym := concreteTypeSym(targetT, fb.b.pkg.Path)
	return Expr{
		Kind:    ExprTypeAssert,
		Type:    resTid,
		IntVal:  int64(typeIDHash(cSym)),
		BoolVal: commaOk,
		Args:    []Expr{xExpr},
		Line:    line,
	}
}

func (b *builder) getOrCreateValRecvWrapper(fn *types2.Func, origSym string) string {
	if wrapSym, ok := b.valWrapMap[origSym]; ok {
		return wrapSym
	}
	wrapSym := origSym + "$iface"
	b.valWrapMap[origSym] = wrapSym
	sig, _ := fn.Type().(*types2.Signature)
	recvValTid := b.internType(sig.Recv().Type())
	recvPtrTid := b.internPointerTo(recvValTid)

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".recv")}
	pTypes := []TypeID{recvPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".recv"), Type: recvPtrTid, IsParam: true},
		},
	}
	callArgs := []Expr{{
		Kind: ExprDeref,
		Type: recvValTid,
		Args: []Expr{{Kind: ExprLocal, Type: recvPtrTid, LocalIdx: 0}},
	}}
	for i := 0; i < sig.Params().Len(); i++ {
		p := sig.Params().At(i)
		pt := b.internType(p.Type())
		pn := b.pkg.Intern(p.Name())
		pNames = append(pNames, pn)
		pTypes = append(pTypes, pt)
		idx := int32(len(body.Locals))
		body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
		callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
	}
	var rTypes []TypeID
	for i := 0; i < sig.Results().Len(); i++ {
		rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := 0
			for i, im := range sortedInterfaceMethods(recvIface) {
				if im.Name() == fn.Name() {
					mIdx = i
					break
				}
			}
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: b.pkg.Intern(origSym), Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(wrapSym),
		Sym:         b.pkg.Intern(wrapSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = body
	return wrapSym
}

func (b *builder) getOrCreateFuncValueThunk(fn *types2.Func) FuncID {
	origSym := FuncSymbol(fn)
	if origFID, ok := b.funcMap[fn]; ok {
		origSym = b.pkg.Str(b.pkg.Funcs[origFID].Sym)
	}
	if fid, ok := b.thunkMap[origSym]; ok {
		return fid
	}
	thunkSym := origSym + "$thunk"
	if _, isLocal := b.funcMap[fn]; !isLocal {
		thunkSym = b.pkg.Path + "$" + origSym + "$thunk"
	}
	sig, _ := fn.Type().(*types2.Signature)
	envPtrTid := b.internType(types2.Typ[types2.UnsafePointer])

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
	}
	var callArgs []Expr
	if sig != nil {
		if sig.Recv() != nil {
			pt := b.internType(sig.Recv().Type())
			pn := b.pkg.Intern(".recv")
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pt := b.internType(p.Type())
			pn := b.pkg.Intern(p.Name())
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
	}
	var rTypes []TypeID
	if sig != nil {
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
		}
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := 0
			for i, im := range sortedInterfaceMethods(recvIface) {
				if im.Name() == fn.Name() {
					mIdx = i
					break
				}
			}
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		symID := b.recordExternalFunc(fn)
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: symID, Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(thunkSym),
		Sym:         b.pkg.Intern(thunkSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = body
	b.thunkMap[origSym] = fid
	return fid
}

func (b *builder) getOrCreateBoundMethodThunk(fn *types2.Func, recvTid TypeID) (FuncID, TypeID) {
	origSym := FuncSymbol(fn)
	if origFID, ok := b.funcMap[fn]; ok {
		origSym = b.pkg.Str(b.pkg.Funcs[origFID].Sym)
	}
	key := "bound$" + origSym
	envStructTid := TypeID(len(b.pkg.Types))
	recvTD := b.pkg.Types[recvTid]
	b.pkg.Types = append(b.pkg.Types, TypeDesc{
		Kind:        TypeStruct,
		Size:        recvTD.Size,
		Align:       recvTD.Align,
		HasPointers: recvTD.HasPointers || recvTD.Kind == TypePointer,
		Fields:      []FieldDesc{{Name: b.pkg.Intern("recv"), Type: recvTid, Offset: 0}},
	})
	if fid, ok := b.thunkMap[key]; ok {
		return fid, envStructTid
	}
	thunkSym := b.pkg.Path + "$" + origSym + "$bound"
	sig, _ := fn.Type().(*types2.Signature)
	envPtrTid := b.internPointerTo(envStructTid)

	fid := FuncID(len(b.pkg.Funcs))
	pNames := []StrID{b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	body := &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
	}
	envLoad := Expr{Kind: ExprLocal, Type: envPtrTid, LocalIdx: 0}
	recvField := Expr{Kind: ExprField, Type: recvTid, FieldIdx: 0, Args: []Expr{envLoad}}
	callArgs := []Expr{recvField}
	if sig != nil {
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pt := b.internType(p.Type())
			pn := b.pkg.Intern(p.Name())
			pNames = append(pNames, pn)
			pTypes = append(pTypes, pt)
			idx := int32(len(body.Locals))
			body.Locals = append(body.Locals, LocalVar{Name: pn, Type: pt, IsParam: true})
			callArgs = append(callArgs, Expr{Kind: ExprLocal, Type: pt, LocalIdx: idx})
		}
	}
	var rTypes []TypeID
	if sig != nil {
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(sig.Results().At(i).Type()))
		}
	}
	var retTid TypeID
	if len(rTypes) == 1 {
		retTid = rTypes[0]
	} else if len(rTypes) > 1 {
		retTid = b.internTupleTypes(rTypes)
	}
	var callExpr Expr
	if sig != nil && sig.Recv() != nil {
		if recvIface, isIface := sig.Recv().Type().Underlying().(*types2.Interface); isIface {
			mIdx := 0
			for i, im := range sortedInterfaceMethods(recvIface) {
				if im.Name() == fn.Name() {
					mIdx = i
					break
				}
			}
			callExpr = Expr{Kind: ExprIfaceCall, Type: retTid, FieldIdx: int32(mIdx), StrVal: b.pkg.Intern(fn.Name()), Args: callArgs}
		}
	}
	if callExpr.Kind != ExprInvalid {
	} else if origFID, ok := b.funcMap[fn]; ok {
		callExpr = Expr{Kind: ExprCall, Type: retTid, FuncRef: origFID, Args: callArgs}
	} else {
		symID := b.recordExternalFunc(fn)
		callExpr = Expr{Kind: ExprExtCall, Type: retTid, ExtSym: symID, Args: callArgs}
	}
	if len(rTypes) > 0 {
		body.Stmts = []Stmt{{Kind: StmtReturn, Expr: callExpr}}
	} else {
		body.Stmts = []Stmt{{Kind: StmtExpr, Expr: callExpr}, {Kind: StmtReturn}}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(thunkSym),
		Sym:         b.pkg.Intern(thunkSym),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = body
	b.thunkMap[key] = fid
	return fid, envStructTid
}

func (fb *funcBuilder) lowerFuncLit(fl *syntax.FuncLit, sigTid TypeID, line uint32) Expr {
	// 1. Collect free outer variables referenced inside the closure body.
	var capVars []*types2.Var
	capSeen := make(map[*types2.Var]bool)
	syntax.Inspect(fl.Body, func(n syntax.Node) bool {
		if nm, ok := n.(*syntax.Name); ok {
			if v, ok := fb.b.cp.Info.Uses[nm].(*types2.Var); ok {
				if _, isOuter := fb.locals[v]; isOuter {
					if !capSeen[v] {
						capSeen[v] = true
						capVars = append(capVars, v)
					}
				} else if _, isOuterCap := fb.captured[v]; isOuterCap {
					if !capSeen[v] {
						capSeen[v] = true
						capVars = append(capVars, v)
					}
				}
			}
		}
		return true
	})

	// 2. Build env struct type { *T0, *T1, ... } and gather pointer expressions to captured cells.
	ptrSz := int64(fb.b.cp.Target.PointerSize)
	envStructTid := TypeID(len(fb.b.pkg.Types))
	fb.b.pkg.Types = append(fb.b.pkg.Types, TypeDesc{}) // Reserve slot before interning field pointer types!
	envFields := make([]FieldDesc, len(capVars))
	capMap := make(map[*types2.Var]int32, len(capVars))
	capPtrExprs := make([]Expr, len(capVars))

	for i, cv := range capVars {
		vTid := fb.b.internType(cv.Type())
		pTid := fb.b.internPointerTo(vTid)
		envFields[i] = FieldDesc{
			Name:   fb.b.pkg.Intern(cv.Name()),
			Type:   pTid,
			Offset: int64(i) * ptrSz,
		}
		capMap[cv] = int32(i)

		if lidx, isLocal := fb.locals[cv]; isLocal {
			// Mark outer local as escaping so its storage cell is heap-allocated!
			fb.body.Locals[lidx].Escapes = true
			capPtrExprs[i] = Expr{
				Kind: ExprAddr,
				Type: pTid,
				Args: []Expr{{Kind: ExprLocal, Type: vTid, LocalIdx: lidx, Line: line}},
				Line: line,
			}
		} else if outerFieldIdx, isOuterCap := fb.captured[cv]; isOuterCap {
			envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
			capPtrExprs[i] = Expr{Kind: ExprField, Type: pTid, FieldIdx: outerFieldIdx, Args: []Expr{envLoad}, Line: line}
		}
	}
	fb.b.pkg.Types[envStructTid] = TypeDesc{
		Kind:        TypeStruct,
		Size:        int64(len(capVars)) * ptrSz,
		Align:       ptrSz,
		PtrBytes:    int64(len(capVars)) * ptrSz,
		HasPointers: len(capVars) > 0,
		Fields:      envFields,
	}
	envPtrTid := fb.b.internPointerTo(envStructTid)

	// 3. Register synthesized closure function `<pkg>.func$N(env *Env, params...) results...`.
	fb.b.anonSeq++
	fnName := fmt.Sprintf("func$%d", fb.b.anonSeq)
	fnSym := fb.b.pkg.Path + "." + fnName
	fid := FuncID(len(fb.b.pkg.Funcs))

	sig, _ := fb.b.cp.Info.Types[fl].Type.(*types2.Signature)
	pNames := []StrID{fb.b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	var rTypes []TypeID
	if sig != nil {
		for i := 0; i < sig.Params().Len(); i++ {
			p := sig.Params().At(i)
			pNames = append(pNames, fb.b.pkg.Intern(p.Name()))
			pTypes = append(pTypes, fb.b.internType(p.Type()))
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rTypes = append(rTypes, fb.b.internType(sig.Results().At(i).Type()))
		}
	}

	fb.b.pkg.Funcs = append(fb.b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        fb.b.pkg.Intern(fnName),
		Sym:         fb.b.pkg.Intern(fnSym),
		SigType:     sigTid,
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})

	// 4. Lower closure body with captured-var redirection through param 0 (.env).
	cfb := &funcBuilder{
		b:           fb.b,
		sig:         sig,
		body:        &FuncBody{Func: fid},
		locals:      make(map[*types2.Var]int32),
		captured:    capMap,
		envLocalIdx: 0,
		envPtrType:  envPtrTid,
	}
	cfb.body.Locals = append(cfb.body.Locals, LocalVar{
		Name:    fb.b.pkg.Intern(".env"),
		Type:    envPtrTid,
		IsParam: true,
	})
	if sig != nil {
		for i := 0; i < sig.Params().Len(); i++ {
			cfb.addLocal(sig.Params().At(i), true)
		}
		for i := 0; i < sig.Results().Len(); i++ {
			rv := sig.Results().At(i)
			if rv.Name() != "" && rv.Name() != "_" {
				idx := cfb.addLocal(rv, false)
				cfb.namedResults = append(cfb.namedResults, idx)
			}
		}
	}
	cfb.body.Stmts = cfb.lowerStmts(fl.Body.List)
	fb.b.pkg.Bodies[fid] = cfb.body
	if cfb.hasLoop {
		fb.b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}

	return Expr{
		Kind:     ExprClosure,
		Type:     sigTid,
		FuncRef:  fid,
		FieldIdx: int32(envStructTid),
		Args:     capPtrExprs,
		Line:     line,
	}
}

func mapBinOp(op syntax.Operator) BinaryOp {
	switch op {
	case syntax.Add:
		return BinAdd
	case syntax.Sub:
		return BinSub
	case syntax.Mul:
		return BinMul
	case syntax.Div:
		return BinDiv
	case syntax.Rem:
		return BinRem
	case syntax.Eql:
		return BinEq
	case syntax.Neq:
		return BinNeq
	case syntax.Lss:
		return BinLt
	case syntax.Leq:
		return BinLeq
	case syntax.Gtr:
		return BinGt
	case syntax.Geq:
		return BinGeq
	case syntax.And:
		return BinAnd
	case syntax.Or:
		return BinOr
	case syntax.Xor:
		return BinXor
	case syntax.Shl:
		return BinShl
	case syntax.Shr:
		return BinShr
	case syntax.AndAnd:
		return BinLogAnd
	case syntax.OrOr:
		return BinLogOr
	case syntax.Not:
		return BinNot
	default:
		return BinInvalid
	}
}

func basicTypeKind(k types2.BasicKind) TypeKind {
	switch k {
	case types2.Bool, types2.UntypedBool:
		return TypeBool
	case types2.Int, types2.UntypedInt:
		return TypeInt
	case types2.Int8:
		return TypeInt8
	case types2.Int16:
		return TypeInt16
	case types2.Int32, types2.UntypedRune:
		return TypeInt32
	case types2.Int64:
		return TypeInt64
	case types2.Uint:
		return TypeUint
	case types2.Uint8:
		return TypeUint8
	case types2.Uint16:
		return TypeUint16
	case types2.Uint32:
		return TypeUint32
	case types2.Uint64:
		return TypeUint64
	case types2.Uintptr:
		return TypeUintptr
	case types2.Float32:
		return TypeFloat32
	case types2.Float64, types2.UntypedFloat:
		return TypeFloat64
	case types2.Complex64:
		return TypeComplex64
	case types2.Complex128, types2.UntypedComplex:
		return TypeComplex128
	case types2.String, types2.UntypedString:
		return TypeString
	case types2.UnsafePointer:
		return TypeUnsafePtr
	default:
		return TypeInvalid
	}
}

// typeIDHash computes a stable, non-zero FNV-1a 64-bit type tag for runtime type assertions.
func typeIDHash(sym string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(sym); i++ {
		h ^= uint64(sym[i])
		h *= 1099511628211
	}
	if h == 0 {
		h = 1
	}
	return h
}

func isGenericFunc(fn *types2.Func, fd *syntax.FuncDecl) bool {
	if fd.TParamList != nil && len(fd.TParamList) > 0 {
		return true
	}
	if sig, ok := fn.Type().(*types2.Signature); ok {
		if sig.TypeParams() != nil && sig.TypeParams().Len() > 0 {
			return true
		}
		if sig.RecvTypeParams() != nil && sig.RecvTypeParams().Len() > 0 {
			return true
		}
	}
	return false
}

func unwrapInstName(e syntax.Expr) *syntax.Name {
	switch x := e.(type) {
	case *syntax.Name:
		return x
	case *syntax.IndexExpr:
		if n, ok := x.X.(*syntax.Name); ok {
			return n
		}
	}
	return nil
}

func extractRecvTypeArgs(recvType types2.Type) []types2.Type {
	if ptr, ok := recvType.(*types2.Pointer); ok {
		recvType = ptr.Elem()
	}
	if named, ok := types2.Unalias(recvType).(*types2.Named); ok {
		ta := named.TypeArgs()
		if ta != nil && ta.Len() > 0 {
			out := make([]types2.Type, ta.Len())
			for i := 0; i < ta.Len(); i++ {
				out[i] = ta.At(i)
			}
			return out
		}
	}
	return nil
}

// substType recursively replaces *types2.TypeParam with concrete types during monomorphization.
func substType(t types2.Type, m map[*types2.TypeParam]types2.Type) types2.Type {
	if t == nil || len(m) == 0 {
		return t
	}
	switch x := t.(type) {
	case *types2.TypeParam:
		if rep, ok := m[x]; ok {
			return rep
		}
		return x
	case *types2.Pointer:
		elem := substType(x.Elem(), m)
		if elem == x.Elem() {
			return x
		}
		return types2.NewPointer(elem)
	case *types2.Slice:
		elem := substType(x.Elem(), m)
		if elem == x.Elem() {
			return x
		}
		return types2.NewSlice(elem)
	case *types2.Array:
		elem := substType(x.Elem(), m)
		if elem == x.Elem() {
			return x
		}
		return types2.NewArray(elem, x.Len())
	case *types2.Map:
		k := substType(x.Key(), m)
		v := substType(x.Elem(), m)
		if k == x.Key() && v == x.Elem() {
			return x
		}
		return types2.NewMap(k, v)
	case *types2.Chan:
		elem := substType(x.Elem(), m)
		if elem == x.Elem() {
			return x
		}
		return types2.NewChan(x.Dir(), elem)
	case *types2.Tuple:
		changed := false
		vars := make([]*types2.Var, x.Len())
		for i := 0; i < x.Len(); i++ {
			v := x.At(i)
			nt := substType(v.Type(), m)
			if nt != v.Type() {
				changed = true
				vars[i] = types2.NewVar(v.Pos(), v.Pkg(), v.Name(), nt)
			} else {
				vars[i] = v
			}
		}
		if !changed {
			return x
		}
		return types2.NewTuple(vars...)
	case *types2.Signature:
		var recv *types2.Var
		changed := false
		if x.Recv() != nil {
			nt := substType(x.Recv().Type(), m)
			if nt != x.Recv().Type() {
				changed = true
				recv = types2.NewVar(x.Recv().Pos(), x.Recv().Pkg(), x.Recv().Name(), nt)
			} else {
				recv = x.Recv()
			}
		}
		pTup := substType(x.Params(), m).(*types2.Tuple)
		rTup := substType(x.Results(), m).(*types2.Tuple)
		if !changed && pTup == x.Params() && rTup == x.Results() {
			return x
		}
		return types2.NewSignatureType(recv, nil, nil, pTup, rTup, x.Variadic())
	case *types2.Named:
		ta := x.TypeArgs()
		if ta != nil && ta.Len() > 0 {
			changed := false
			newArgs := make([]types2.Type, ta.Len())
			for i := 0; i < ta.Len(); i++ {
				nt := substType(ta.At(i), m)
				if nt != ta.At(i) {
					changed = true
				}
				newArgs[i] = nt
			}
			if changed {
				inst, err := types2.Instantiate(nil, x.Origin(), newArgs, false)
				if err == nil && inst != nil {
					return inst
				}
			}
		}
		return x
	default:
		return t
	}
}

// instantiateGenericFunc lazily monomorphizes a generic function or generic-type
// method for the given concrete typeArgs, deduplicating by canonical symbol key.
func (b *builder) instantiateGenericFunc(origFn *types2.Func, fd *syntax.FuncDecl, typeArgs []types2.Type) FuncID {
	argNames := make([]string, len(typeArgs))
	for i, ta := range typeArgs {
		argNames[i] = ta.String()
	}
	baseSym := FuncSymbol(origFn)
	monoSym := fmt.Sprintf("%s[%s]", baseSym, strings.Join(argNames, ","))
	if existing, ok := b.monoMap[monoSym]; ok {
		return existing
	}

	origSig, _ := origFn.Type().(*types2.Signature)
	tparamMap := make(map[*types2.TypeParam]types2.Type)
	if origSig != nil {
		if origSig.RecvTypeParams() != nil && origSig.RecvTypeParams().Len() > 0 {
			for i := 0; i < origSig.RecvTypeParams().Len() && i < len(typeArgs); i++ {
				tparamMap[origSig.RecvTypeParams().At(i)] = typeArgs[i]
			}
		} else if origSig.TypeParams() != nil && origSig.TypeParams().Len() > 0 {
			for i := 0; i < origSig.TypeParams().Len() && i < len(typeArgs); i++ {
				tparamMap[origSig.TypeParams().At(i)] = typeArgs[i]
			}
		}
	}

	var concSig *types2.Signature
	if origSig != nil {
		concSig, _ = substType(origSig, tparamMap).(*types2.Signature)
	}

	fid := FuncID(len(b.pkg.Funcs))
	b.monoMap[monoSym] = fid

	var pNames []StrID
	var pTypes, rTypes []TypeID
	if concSig != nil {
		if concSig.Recv() != nil {
			pNames = append(pNames, b.pkg.Intern(concSig.Recv().Name()))
			pTypes = append(pTypes, b.internType(concSig.Recv().Type()))
		}
		for i := 0; i < concSig.Params().Len(); i++ {
			p := concSig.Params().At(i)
			pNames = append(pNames, b.pkg.Intern(p.Name()))
			pTypes = append(pTypes, b.internType(p.Type()))
		}
		for i := 0; i < concSig.Results().Len(); i++ {
			rTypes = append(rTypes, b.internType(concSig.Results().At(i).Type()))
		}
	}

	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(monoSym),
		Sym:         b.pkg.Intern(monoSym),
		SigType:     b.internType(concSig),
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: rTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})

	// Lower instantiated body with active typeParam substitution map!
	// Temporarily switch b.cp when instantiating a generic from an imported package!
	savedCP := b.cp
	if dcp, ok := b.genericCP[origFn]; ok && dcp != nil {
		b.cp = dcp
	}
	fb := &funcBuilder{
		b:         b,
		sig:       concSig,
		typeSubst: tparamMap,
		body:      &FuncBody{Func: fid},
		locals:    make(map[*types2.Var]int32),
	}
	if origSig != nil {
		if origSig.Recv() != nil {
			fb.addLocal(origSig.Recv(), true)
		}
		for i := 0; i < origSig.Params().Len(); i++ {
			fb.addLocal(origSig.Params().At(i), true)
		}
		for i := 0; i < origSig.Results().Len(); i++ {
			rv := origSig.Results().At(i)
			if rv.Name() != "" && rv.Name() != "_" {
				idx := fb.addLocal(rv, false)
				fb.namedResults = append(fb.namedResults, idx)
			}
		}
	}
	if fd != nil && fd.Body != nil {
		fb.body.Stmts = fb.lowerStmts(fd.Body.List)
	}
	b.cp = savedCP
	b.pkg.Bodies[fid] = fb.body
	if fb.hasLoop {
		b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}
	b.pkg.Funcs[fid].InlineCost = uint16(fb.cost)
	return fid
}

// lowerSwitch lowers value switch, tagless switch, and type switch (`switch v := x.(type)`)
// into structured if/else chains cleanly compatible with both Plain and Async coroutines.
func (fb *funcBuilder) lowerSwitch(s *syntax.SwitchStmt) []Stmt {
	line := uint32(s.Pos().Line())
	var out []Stmt
	if s.Init != nil {
		out = append(out, fb.lowerStmts([]syntax.Stmt{s.Init})...)
	}

	// Type switch: `switch v := x.(type) { case int: ... default: ... }`.
	if tsg, isTypeSw := s.Tag.(*syntax.TypeSwitchGuard); isTypeSw {
		xExpr := fb.lowerExpr(tsg.X)
		xIdx := int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tsw"), Type: xExpr.Type})
		out = append(out, Stmt{Kind: StmtAssign, LocalIdx: xIdx, Expr: xExpr, Line: line})
		xVar := Expr{Kind: ExprLocal, Type: xExpr.Type, LocalIdx: xIdx, Line: line}
		boolTid := fb.b.internType(types2.Typ[types2.Bool])

		var defaultBody []Stmt
		var cases []*syntax.CaseClause
		for _, cc := range s.Body {
			if cc.Cases == nil {
				var db []Stmt
				if impVar, ok := fb.b.cp.Info.Implicits[cc].(*types2.Var); ok {
					idx := fb.addLocal(impVar, false)
					db = append(db, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: xVar, Line: uint32(cc.Pos().Line())})
				}
				db = append(db, fb.lowerStmts(cc.Body)...)
				defaultBody = db
			} else {
				cases = append(cases, cc)
			}
		}

		curElse := defaultBody
		for i := len(cases) - 1; i >= 0; i-- {
			cc := cases[i]
			cLine := uint32(cc.Pos().Line())
			var caseExprs []syntax.Expr
			if le, ok := cc.Cases.(*syntax.ListExpr); ok {
				caseExprs = le.ElemList
			} else {
				caseExprs = []syntax.Expr{cc.Cases}
			}

			// Single non-nil type case binds the narrowed concrete type to impVar;
			// multi-type or nil cases bind the original interface value xVar to impVar.
			if len(caseExprs) == 1 {
				ce := caseExprs[0]
				ctv := fb.b.cp.Info.Types[ce]
				if ctv.IsNil() || ctv.Type == nil || ctv.Type == types2.Typ[types2.UntypedNil] {
					nilExpr := Expr{Kind: ExprConstNil, Type: xVar.Type, Line: cLine}
					cond := Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{xVar, nilExpr}, Line: cLine}
					var thenBody []Stmt
					if impVar, ok := fb.b.cp.Info.Implicits[cc].(*types2.Var); ok {
						vIdx := fb.addLocal(impVar, false)
						thenBody = append(thenBody, Stmt{Kind: StmtAssign, LocalIdx: vIdx, Expr: xVar, Line: cLine})
					}
					thenBody = append(thenBody, fb.lowerStmts(cc.Body)...)
					curElse = []Stmt{{Kind: StmtIf, Cond: cond, Body: thenBody, ElseBody: curElse, Line: cLine}}
					continue
				}
				targetT := fb.resolveType(ctv.Type)
				valTid := fb.b.internType(targetT)
				tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
				assertExpr := fb.makeTypeAssertExpr(targetT, xVar, tupTid, true, cLine)
				tmpIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".ta"), Type: tupTid})
				tmpRef := Expr{Kind: ExprLocal, Type: tupTid, LocalIdx: tmpIdx, Line: cLine}
				okExpr := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 1, Args: []Expr{tmpRef}, Line: cLine}

				var thenBody []Stmt
				if impVar, ok := fb.b.cp.Info.Implicits[cc].(*types2.Var); ok {
					vIdx := fb.addLocal(impVar, false)
					valExpr := Expr{Kind: ExprExtract, Type: valTid, FieldIdx: 0, Args: []Expr{tmpRef}, Line: cLine}
					thenBody = append(thenBody, Stmt{Kind: StmtAssign, LocalIdx: vIdx, Expr: valExpr, Line: cLine})
				}
				thenBody = append(thenBody, fb.lowerStmts(cc.Body)...)
				curElse = []Stmt{
					{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: assertExpr, Line: cLine},
					{Kind: StmtIf, Cond: okExpr, Body: thenBody, ElseBody: curElse, Line: cLine},
				}
				continue
			}

			// Multi-type case: match any of caseExprs (including nil).
			var matchStmts []Stmt
			matchedIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tam"), Type: boolTid})
			matchedRef := Expr{Kind: ExprLocal, Type: boolTid, LocalIdx: matchedIdx, Line: cLine}
			matchStmts = append(matchStmts, Stmt{Kind: StmtAssign, LocalIdx: matchedIdx, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: cLine}, Line: cLine})
			for _, ce := range caseExprs {
				ctv := fb.b.cp.Info.Types[ce]
				if ctv.IsNil() || ctv.Type == nil || ctv.Type == types2.Typ[types2.UntypedNil] {
					nilExpr := Expr{Kind: ExprConstNil, Type: xVar.Type, Line: cLine}
					cond := Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{xVar, nilExpr}, Line: cLine}
					matchStmts = append(matchStmts, Stmt{Kind: StmtIf, Cond: cond, Body: []Stmt{
						{Kind: StmtAssign, LocalIdx: matchedIdx, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: cLine}, Line: cLine},
					}, Line: cLine})
					continue
				}
				targetT := fb.resolveType(ctv.Type)
				valTid := fb.b.internType(targetT)
				tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
				assertExpr := fb.makeTypeAssertExpr(targetT, xVar, tupTid, true, cLine)
				tmpIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".ta"), Type: tupTid})
				tmpRef := Expr{Kind: ExprLocal, Type: tupTid, LocalIdx: tmpIdx, Line: cLine}
				okExpr := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 1, Args: []Expr{tmpRef}, Line: cLine}
				matchStmts = append(matchStmts,
					Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: assertExpr, Line: cLine},
					Stmt{Kind: StmtIf, Cond: okExpr, Body: []Stmt{
						{Kind: StmtAssign, LocalIdx: matchedIdx, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: cLine}, Line: cLine},
					}, Line: cLine},
				)
			}
			var thenBody []Stmt
			if impVar, ok := fb.b.cp.Info.Implicits[cc].(*types2.Var); ok {
				vIdx := fb.addLocal(impVar, false)
				thenBody = append(thenBody, Stmt{Kind: StmtAssign, LocalIdx: vIdx, Expr: xVar, Line: cLine})
			}
			thenBody = append(thenBody, fb.lowerStmts(cc.Body)...)
			matchStmts = append(matchStmts, Stmt{Kind: StmtIf, Cond: matchedRef, Body: thenBody, ElseBody: curElse, Line: cLine})
			curElse = matchStmts
		}
		out = append(out, curElse...)
		return out
	}

	// Value switch or tagless switch.
	boolTid := fb.b.internType(types2.Typ[types2.Bool])
	var tagVar Expr
	hasTag := s.Tag != nil
	if hasTag {
		tagExpr := fb.lowerExpr(s.Tag)
		tagIdx := int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sw"), Type: tagExpr.Type})
		out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tagIdx, Expr: tagExpr, Line: line})
		tagVar = Expr{Kind: ExprLocal, Type: tagExpr.Type, LocalIdx: tagIdx, Line: line}
	}

	var defaultBody []Stmt
	var cases []*syntax.CaseClause
	for _, cc := range s.Body {
		if cc.Cases == nil {
			defaultBody = fb.lowerStmts(cc.Body)
		} else {
			cases = append(cases, cc)
		}
	}

	curElse := defaultBody
	for i := len(cases) - 1; i >= 0; i-- {
		cc := cases[i]
		cLine := uint32(cc.Pos().Line())
		var exprs []syntax.Expr
		if lst, ok := cc.Cases.(*syntax.ListExpr); ok {
			exprs = lst.ElemList
		} else {
			exprs = []syntax.Expr{cc.Cases}
		}
		var cond Expr
		for j, ce := range exprs {
			cVal := fb.lowerExpr(ce)
			var oneCond Expr
			if hasTag {
				oneCond = Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{tagVar, cVal}, Line: cLine}
			} else {
				oneCond = cVal
			}
			if j == 0 {
				cond = oneCond
			} else {
				cond = Expr{Kind: ExprBinary, Type: boolTid, Op: BinLogOr, Args: []Expr{cond, oneCond}, Line: cLine}
			}
		}
		curElse = []Stmt{{
			Kind:     StmtIf,
			Cond:     cond,
			Body:     fb.lowerStmts(cc.Body),
			ElseBody: curElse,
			Line:     cLine,
		}}
	}
	out = append(out, curElse...)
	return out
}

// lowerSelect lowers Go `select` statements (both non-blocking with `default:`
// and blocking multi-channel `select`) into non-blocking channel probes plus
// cooperative `StmtYield` (`OpCoroSuspend`) handled natively by `mir/coro`.
func (fb *funcBuilder) lowerSelect(s *syntax.SelectStmt) []Stmt {
	line := uint32(s.Pos().Line())
	boolTid := fb.b.internType(types2.Typ[types2.Bool])

	type selCase struct {
		isSend  bool
		chIdx   int32
		chType  TypeID
		valIdx  int32
		valType TypeID
		recvLhs syntax.Expr
		okLhs   syntax.Expr
		elemTid TypeID
		body    []Stmt
		line    uint32
	}

	var preStmts []Stmt
	var cases []selCase
	var hasDefault bool
	var defaultBody []Stmt

	for _, cc := range s.Body {
		cLine := uint32(cc.Pos().Line())
		if cc.Comm == nil {
			hasDefault = true
			defaultBody = fb.lowerStmts(cc.Body)
			continue
		}
		switch comm := cc.Comm.(type) {
		case *syntax.SendStmt:
			chExpr := fb.lowerExpr(comm.Chan)
			valExpr := fb.lowerExpr(comm.Value)
			chIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sel.ch"), Type: chExpr.Type})
			valIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sel.val"), Type: valExpr.Type})
			preStmts = append(preStmts,
				Stmt{Kind: StmtAssign, LocalIdx: chIdx, Expr: chExpr, Line: cLine},
				Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: valExpr, Line: cLine},
			)
			cases = append(cases, selCase{
				isSend:  true,
				chIdx:   chIdx,
				chType:  chExpr.Type,
				valIdx:  valIdx,
				valType: valExpr.Type,
				body:    fb.lowerStmts(cc.Body),
				line:    cLine,
			})

		case *syntax.ExprStmt:
			if op, ok := comm.X.(*syntax.Operation); ok && op.Op == syntax.Recv && op.Y == nil {
				chExpr := fb.lowerExpr(op.X)
				chIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sel.ch"), Type: chExpr.Type})
				preStmts = append(preStmts, Stmt{Kind: StmtAssign, LocalIdx: chIdx, Expr: chExpr, Line: cLine})
				var elemTid TypeID
				if cType, ok := fb.resolveType(fb.b.cp.Info.Types[op.X].Type).Underlying().(*types2.Chan); ok {
					elemTid = fb.b.internType(cType.Elem())
				}
				cases = append(cases, selCase{
					isSend:  false,
					chIdx:   chIdx,
					chType:  chExpr.Type,
					elemTid: elemTid,
					body:    fb.lowerStmts(cc.Body),
					line:    cLine,
				})
			}

		case *syntax.AssignStmt:
			if op, ok := comm.Rhs.(*syntax.Operation); ok && op.Op == syntax.Recv && op.Y == nil {
				chExpr := fb.lowerExpr(op.X)
				chIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sel.ch"), Type: chExpr.Type})
				preStmts = append(preStmts, Stmt{Kind: StmtAssign, LocalIdx: chIdx, Expr: chExpr, Line: cLine})
				var elemTid TypeID
				if cType, ok := fb.resolveType(fb.b.cp.Info.Types[op.X].Type).Underlying().(*types2.Chan); ok {
					elemTid = fb.b.internType(cType.Elem())
				}
				var rLhs, okLhs syntax.Expr
				if lst, ok := comm.Lhs.(*syntax.ListExpr); ok {
					if len(lst.ElemList) >= 1 {
						rLhs = lst.ElemList[0]
					}
					if len(lst.ElemList) >= 2 {
						okLhs = lst.ElemList[1]
					}
				} else {
					rLhs = comm.Lhs
				}
				// Pre-register LHS locals before lowering cc.Body so body references resolve!
				for _, le := range []syntax.Expr{rLhs, okLhs} {
					if nm, ok := le.(*syntax.Name); ok && nm.Value != "_" {
						if v, ok := fb.objOf(nm).(*types2.Var); ok {
							fb.addLocal(v, false)
						}
					}
				}
				cases = append(cases, selCase{
					isSend:  false,
					chIdx:   chIdx,
					chType:  chExpr.Type,
					recvLhs: rLhs,
					okLhs:   okLhs,
					elemTid: elemTid,
					body:    fb.lowerStmts(cc.Body),
					line:    cLine,
				})
			}
		}
	}

	buildCaseChain := func(elseStmts []Stmt, breakOnMatch bool) []Stmt {
		curElse := elseStmts
		for i := len(cases) - 1; i >= 0; i-- {
			sc := cases[i]
			chRef := Expr{Kind: ExprLocal, Type: sc.chType, LocalIdx: sc.chIdx, Line: sc.line}
			var thenBody []Stmt
			if sc.isSend {
				valRef := Expr{Kind: ExprLocal, Type: sc.valType, LocalIdx: sc.valIdx, Line: sc.line}
				tryExpr := Expr{Kind: ExprChanTrySend, Type: boolTid, Args: []Expr{chRef, valRef}, Line: sc.line}
				thenBody = append(thenBody, sc.body...)
				if breakOnMatch {
					thenBody = append(thenBody, Stmt{Kind: StmtBreak, Line: sc.line})
				}
				curElse = []Stmt{{Kind: StmtIf, Cond: tryExpr, Body: thenBody, ElseBody: curElse, Line: sc.line}}
			} else {
				tupTid := fb.b.internTupleTypes([]TypeID{sc.elemTid, boolTid, boolTid})
				tryExpr := Expr{Kind: ExprChanTryRecv, Type: tupTid, Args: []Expr{chRef}, Line: sc.line}
				tmpIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sel.r"), Type: tupTid})
				tmpRef := Expr{Kind: ExprLocal, Type: tupTid, LocalIdx: tmpIdx, Line: sc.line}
				readyExpr := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 2, Args: []Expr{tmpRef}, Line: sc.line}
				if sc.recvLhs != nil {
					valExt := Expr{Kind: ExprExtract, Type: sc.elemTid, FieldIdx: 0, Args: []Expr{tmpRef}, Line: sc.line}
					thenBody = append(thenBody, fb.assignTo(sc.recvLhs, valExt, sc.line))
				}
				if sc.okLhs != nil {
					okExt := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 1, Args: []Expr{tmpRef}, Line: sc.line}
					thenBody = append(thenBody, fb.assignTo(sc.okLhs, okExt, sc.line))
				}
				thenBody = append(thenBody, sc.body...)
				if breakOnMatch {
					thenBody = append(thenBody, Stmt{Kind: StmtBreak, Line: sc.line})
				}
				curElse = []Stmt{
					{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: tryExpr, Line: sc.line},
					{Kind: StmtIf, Cond: readyExpr, Body: thenBody, ElseBody: curElse, Line: sc.line},
				}
			}
		}
		return curElse
	}

	if hasDefault {
		return append(preStmts, buildCaseChain(defaultBody, false)...)
	}

	// Blocking select: poll all cases non-blockingly, yield to scheduler if none ready!
	fb.hasLoop = true
	loopBody := buildCaseChain([]Stmt{{Kind: StmtYield, Line: line}}, true)
	return append(preStmts, Stmt{
		Kind: StmtFor,
		Body: loopBody,
		Line: line,
	})
}

func (fb *funcBuilder) walkFieldChain(base Expr, curT types2.Type, indices []int, line uint32) Expr {
	cur := base
	for _, fi := range indices {
		st := unwrapStruct(curT)
		if st == nil || fi >= st.NumFields() {
			break
		}
		ft := fb.resolveType(st.Field(fi).Type())
		cur = Expr{
			Kind:     ExprField,
			Type:     fb.b.internType(ft),
			FieldIdx: int32(fi),
			Args:     []Expr{cur},
			Line:     line,
		}
		curT = ft
	}
	return cur
}

func walkFieldChainType(curT types2.Type, indices []int) types2.Type {
	for _, fi := range indices {
		st := unwrapStruct(curT)
		if st == nil || fi >= st.NumFields() {
			break
		}
		curT = st.Field(fi).Type()
	}
	return curT
}

func unwrapStruct(t types2.Type) *types2.Struct {
	if t == nil {
		return nil
	}
	u := t.Underlying()
	if ptr, ok := u.(*types2.Pointer); ok {
		u = ptr.Elem().Underlying()
	}
	st, _ := u.(*types2.Struct)
	return st
}

func (fb *funcBuilder) lowerMinMax(isMax bool, tid TypeID, argNodes []syntax.Expr, line uint32) Expr {
	args := fb.lowerExprs(argNodes)
	kind := ExprMin
	if isMax {
		kind = ExprMax
	}
	return Expr{Kind: kind, Type: tid, Args: args, Line: line}
}
