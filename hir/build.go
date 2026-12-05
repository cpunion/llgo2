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
	"github.com/xgo-dev/llgo2/layout"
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
		typeMap:          make(map[types2.Type]TypeID),
		scopedTypeMap:    make(map[string]TypeID),
		funcMap:          make(map[*types2.Func]FuncID),
		genericFuncs: make(map[*types2.Func]*syntax.FuncDecl),
		genericCP:    make(map[*types2.Func]*frontend.CheckedPackage),
		monoMap:      make(map[string]FuncID),
		globalMap:    make(map[*types2.Var]GlobalID),
		extMap:       make(map[string]bool),
		vtableMap:        make(map[string]int32),
		thunkMap:         make(map[string]FuncID),
		valWrapMap:       make(map[string]string),
		reflectVTVisited: make(map[string]bool),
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
						if i < len(rhsList) {
							initExpr := rhsList[i]
							if tv, ok := cp.Info.Types[initExpr]; !ok || tv.Value == nil {
								varInitStmts = append(varInitStmts, varInitItem{v: nil, expr: initExpr})
							}
						}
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
						if isEmbedFSType(v.Type()) {
							entries := collectEmbedEntries(cp.PkgDir, vm.EmbedPatterns)
							varInitStmts = append(varInitStmts, varInitItem{v: v, gid: gid, embedEntries: entries})
						} else if data, err := os.ReadFile(filepath.Join(cp.PkgDir, vm.EmbedPatterns[0])); err == nil {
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
	embedBytes   []byte
	embedEntries []embedEntry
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
	typeMap          map[types2.Type]TypeID
	scopedTypeMap    map[string]TypeID
	curGenericScope  *types2.Scope
	curGenericInstID int
	genericInstSeq   int
	funcMap          map[*types2.Func]FuncID
	genericFuncs map[*types2.Func]*syntax.FuncDecl
	genericCP    map[*types2.Func]*frontend.CheckedPackage
	monoMap      map[string]FuncID
	globalMap    map[*types2.Var]GlobalID
	extMap       map[string]bool
	vtableMap        map[string]int32
	thunkMap         map[string]FuncID
	valWrapMap       map[string]string
	reflectVTVisited map[string]bool
	anonSeq          int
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

func (b *builder) isLocalInCurGeneric(obj *types2.TypeName) bool {
	if b.curGenericScope == nil || obj == nil {
		return false
	}
	for s := obj.Parent(); s != nil; s = s.Parent() {
		if s == b.curGenericScope {
			return true
		}
	}
	return false
}

func (b *builder) typeContainsLocalInCurGeneric(t types2.Type, vis map[types2.Type]bool) bool {
	if t == nil || b.curGenericScope == nil {
		return false
	}
	t = types2.Unalias(t)
	if vis[t] {
		return false
	}
	vis[t] = true
	switch x := t.(type) {
	case *types2.Named:
		if b.isLocalInCurGeneric(x.Obj()) {
			return true
		}
		if ta := x.TypeArgs(); ta != nil {
			for i := 0; i < ta.Len(); i++ {
				if b.typeContainsLocalInCurGeneric(ta.At(i), vis) {
					return true
				}
			}
		}
		return false
	case *types2.Pointer:
		return b.typeContainsLocalInCurGeneric(x.Elem(), vis)
	case *types2.Slice:
		return b.typeContainsLocalInCurGeneric(x.Elem(), vis)
	case *types2.Array:
		return b.typeContainsLocalInCurGeneric(x.Elem(), vis)
	case *types2.Map:
		return b.typeContainsLocalInCurGeneric(x.Key(), vis) || b.typeContainsLocalInCurGeneric(x.Elem(), vis)
	case *types2.Chan:
		return b.typeContainsLocalInCurGeneric(x.Elem(), vis)
	case *types2.Struct:
		for i := 0; i < x.NumFields(); i++ {
			if b.typeContainsLocalInCurGeneric(x.Field(i).Type(), vis) {
				return true
			}
		}
		return false
	case *types2.Signature:
		for i := 0; i < x.Params().Len(); i++ {
			if b.typeContainsLocalInCurGeneric(x.Params().At(i).Type(), vis) {
				return true
			}
		}
		for i := 0; i < x.Results().Len(); i++ {
			if b.typeContainsLocalInCurGeneric(x.Results().At(i).Type(), vis) {
				return true
			}
		}
		return false
	}
	return false
}

func (b *builder) scopedTypeKey(t types2.Type, vis map[types2.Type]bool) string {
	if t == nil {
		return ""
	}
	t = types2.Unalias(t)
	if named, ok := t.(*types2.Named); ok && named.Obj() != nil {
		obj := named.Obj()
		base := obj.Name()
		if obj.Pkg() != nil && obj.Pkg().Path() != "" {
			base = obj.Pkg().Path() + "." + base
		} else if obj.Pkg() != nil && obj.Pkg().Name() != "" {
			base = obj.Pkg().Name() + "." + base
		}
		if vis[named] {
			return base
		}
		vis[named] = true
		if ta := named.TypeArgs(); ta != nil && ta.Len() > 0 {
			parts := make([]string, ta.Len())
			for i := 0; i < ta.Len(); i++ {
				parts[i] = b.scopedTypeKey(ta.At(i), vis)
			}
			base += "[" + strings.Join(parts, ",") + "]"
		}
		if obj.Pkg() != nil && obj.Parent() != obj.Pkg().Scope() {
			pos := obj.Pos()
			if b.isLocalInCurGeneric(obj) {
				base = fmt.Sprintf("%s#$%d_%d_%d", base, pos.Line(), pos.Col(), b.curGenericInstID)
			} else {
				base = fmt.Sprintf("%s#$%d_%d", base, pos.Line(), pos.Col())
			}
		}
		return base
	}
	switch x := t.(type) {
	case *types2.Pointer:
		return "*" + b.scopedTypeKey(x.Elem(), vis)
	case *types2.Slice:
		return "[]" + b.scopedTypeKey(x.Elem(), vis)
	case *types2.Array:
		return fmt.Sprintf("[%d]%s", x.Len(), b.scopedTypeKey(x.Elem(), vis))
	case *types2.Map:
		return "map[" + b.scopedTypeKey(x.Key(), vis) + "]" + b.scopedTypeKey(x.Elem(), vis)
	case *types2.Chan:
		return "chan " + b.scopedTypeKey(x.Elem(), vis)
	}
	return canonicalTypeKey(t)
}

func (b *builder) internType(t types2.Type) TypeID {
	if t == nil {
		return 0
	}
	t = types2.Unalias(t)
	useScoped := b.curGenericScope != nil && b.typeContainsLocalInCurGeneric(t, make(map[types2.Type]bool))
	var scopedKey string
	if useScoped {
		scopedKey = b.scopedTypeKey(t, make(map[types2.Type]bool))
		if id, ok := b.scopedTypeMap[scopedKey]; ok {
			return id
		}
	} else {
		if id, ok := b.typeMap[t]; ok {
			return id
		}
	}
	id := TypeID(len(b.pkg.Types))
	if useScoped {
		b.scopedTypeMap[scopedKey] = id
	} else {
		b.typeMap[t] = id
	}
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
		if useScoped {
			td.Name = b.pkg.Intern(scopedKey)
		} else {
			baseName := named.Obj().Name()
			if named.Obj().Pkg() != nil && named.Obj().Pkg().Path() != "" {
				baseName = named.Obj().Pkg().Path() + "." + baseName
			} else if named.Obj().Pkg() != nil && named.Obj().Pkg().Name() != "" {
				baseName = named.Obj().Pkg().Name() + "." + baseName
			}
			if ta := named.TypeArgs(); ta != nil && ta.Len() > 0 {
				baseName += "["
				for i := 0; i < ta.Len(); i++ {
					if i > 0 {
						baseName += ","
					}
					baseName += canonicalTypeKey(ta.At(i))
				}
				baseName += "]"
			}
			if named.Obj().Pkg() != nil && named.Obj().Parent() != named.Obj().Pkg().Scope() {
				pos := named.Obj().Pos()
				baseName = fmt.Sprintf("%s#$%d_%d", baseName, pos.Line(), pos.Col())
			}
			td.Name = b.pkg.Intern(baseName)
		}
	}
	// Populate concrete/pointer method names for Go 1.27 abi.UncommonType so
	// reflect.Type.Implements / errors.As work across packages.
	if _, isTP := t.(*types2.TypeParam); !isTP {
		if _, isIface := t.Underlying().(*types2.Interface); !isIface {
			needMethods := false
			switch tt := t.(type) {
			case *types2.Named:
				needMethods = true
			case *types2.Pointer:
				if _, ok := types2.Unalias(tt.Elem()).(*types2.Named); ok {
					needMethods = true
				} else if _, ok := tt.Elem().Underlying().(*types2.Struct); ok {
					needMethods = true
				}
			case *types2.Struct:
				needMethods = tt.NumFields() > 0
			}
			if needMethods {
				ms := collectTypeMethods(t)
				if len(ms) > 0 {
					seen := make(map[string]bool, len(ms))
					uniq := make([]*types2.Func, 0, len(ms))
					for _, fn := range ms {
						if fn != nil && !seen[fn.Name()] {
							if fm := b.cp.Meta.FuncByObj[fn.Origin()]; fm != nil && fm.NoInterface {
								continue
							}
							seen[fn.Name()] = true
							uniq = append(uniq, fn)
						}
					}
					sort.Slice(uniq, func(i, j int) bool {
						ni, nj := uniq[i].Name(), uniq[j].Name()
						ei := len(ni) > 0 && ni[0] >= 'A' && ni[0] <= 'Z'
						ej := len(nj) > 0 && nj[0] >= 'A' && nj[0] <= 'Z'
						if ei != ej {
							return ei
						}
						return ni < nj
					})
					td.Methods = make([]StrID, len(uniq))
					td.MethodTypes = make([]TypeID, len(uniq))
					for i, fn := range uniq {
						td.Methods[i] = b.pkg.Intern(fn.Name())
						if sig, ok := fn.Type().(*types2.Signature); ok && sig != nil {
							recvless := types2.NewSignatureType(nil, nil, nil, sig.Params(), sig.Results(), sig.Variadic())
							td.MethodTypes[i] = b.internType(recvless)
						}
					}
				}
			}
		}
	}
	if elemT, lanes, isMask, isVec := layout.SIMDVectorSpec(t, b.cp.Layout.Spec.GOARCH); isVec {
		td.Kind = TypeVector
		td.Elem = b.internType(elemT)
		td.Len = lanes
		td.IsMask = isMask
		// Preserve underlying Go 1.27 struct fields (e.g. float32x4 v128; vals [4]float32)
		// so reflect.TypeOf(v) emits a complete abi.StructType (NumField, DeepEqual, fmt).
		if u, ok := t.Underlying().(*types2.Struct); ok && u.NumFields() > 0 {
			td.Fields = make([]FieldDesc, u.NumFields())
			for i := 0; i < u.NumFields(); i++ {
				f := u.Field(i)
				td.Fields[i] = FieldDesc{
					Name:     b.pkg.Intern(f.Name()),
					Type:     b.internType(f.Type()),
					Offset:   0,
					Tag:      b.pkg.Intern(u.Tag(i)),
					Embedded: f.Embedded(),
				}
			}
		}
		b.pkg.Types[id] = td
		return id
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
		if u.Variadic() {
			td.Len = 1
		}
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
	// Ensure *T is also interned for non-interface named types with pointer methods
	// (e.g. *time.Time) so reflect.PointerTo(T) resolves PtrToThis with full methods.
	if named, ok := t.(*types2.Named); ok {
		if _, isIface := named.Underlying().(*types2.Interface); !isIface {
			ptrT := types2.NewPointer(t)
			if len(collectTypeMethods(ptrT)) > 0 {
				b.internType(ptrT)
			}
		}
	}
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
			if rv.Name() != "" {
				idx := fb.addLocal(rv, false)
				fb.body.Locals[idx].IsResult = true
				fb.namedResults = append(fb.namedResults, idx)
			}
		}
	}
	if b.pkg.Path == "crypto/internal/constanttime" && fn.Name() == "boolToUint8" && len(fb.body.Locals) >= 1 {
		// Go 1.26+ constant-time compiler intrinsic: lower branchlessly to
		// `zext i1 %b to i8` via ExprConvert (zero secret-dependent branches even at -O0).
		u8Tid := b.internType(types2.Typ[types2.Uint8])
		bTid := fb.body.Locals[0].Type
		fb.body.Stmts = []Stmt{
			{
				Kind: StmtReturn,
				Expr: Expr{
					Kind: ExprConvert,
					Type: u8Tid,
					Args: []Expr{{Kind: ExprLocal, Type: bTid, LocalIdx: 0}},
				},
			},
		}
	} else {
		fb.hasLoopDefer = astHasLoopDefer(fd.Body.List)
		fb.body.Stmts = fb.lowerStmts(fd.Body.List)
	}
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
	if b.cp != nil && b.cp.Info != nil && len(b.cp.Info.InitOrder) > 0 && len(varInits) > 1 {
		rank := make(map[*types2.Var]int, len(b.cp.Info.InitOrder)*2)
		rhsRank := make(map[syntax.Expr]int, len(b.cp.Info.InitOrder))
		for idx, init := range b.cp.Info.InitOrder {
			for _, lv := range init.Lhs {
				rank[lv] = idx + 1
			}
			if init.Rhs != nil {
				rhsRank[init.Rhs] = idx + 1
			}
		}
		itemRank := func(vi varInitItem) int {
			if vi.embedBytes != nil || vi.embedEntries != nil {
				return 0
			}
			if vi.v != nil {
				if r, ok := rank[vi.v]; ok {
					return r
				}
			}
			if vi.expr != nil {
				if r, ok := rhsRank[vi.expr]; ok {
					return r
				}
			}
			for _, mv := range vi.multiVars {
				if mv != nil {
					if r, ok := rank[mv]; ok {
						return r
					}
				}
			}
			return len(b.cp.Info.InitOrder) + 1
		}
		sort.SliceStable(varInits, func(i, j int) bool {
			return itemRank(varInits[i]) < itemRank(varInits[j])
		})
	}
	var stmts []Stmt
	for _, vi := range varInits {
		if len(vi.multiVars) > 0 && vi.expr != nil {
			line := uint32(vi.expr.Pos().Line())
			rhsExpr := fb.lowerMultiValueRHS(vi.expr, line)
			tmpIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".gtuple"), Type: rhsExpr.Type})
			stmts = append(stmts, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: rhsExpr, Line: line})
			rhsTuple, _ := fb.resolveType(fb.b.cp.Info.Types[vi.expr].Type).(*types2.Tuple)
			for i, mv := range vi.multiVars {
				if mv == nil {
					continue
				}
				gSym := b.pkg.Globals[vi.multiGIDs[i]].Sym
				vTid := b.internType(mv.Type())
				elemTid := vTid
				if int(rhsExpr.Type) < len(b.pkg.Types) && i < len(b.pkg.Types[rhsExpr.Type].Fields) {
					elemTid = b.pkg.Types[rhsExpr.Type].Fields[i].Type
				}
				ext := Expr{
					Kind:     ExprExtract,
					Type:     elemTid,
					FieldIdx: int32(i),
					Args:     []Expr{{Kind: ExprLocal, Type: rhsExpr.Type, LocalIdx: tmpIdx, Line: line}},
					Line:     line,
				}
				if rhsTuple != nil && i < rhsTuple.Len() {
					ext = fb.maybeBoxInterface(ext, rhsTuple.At(i).Type(), mv.Type(), line)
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
		if vi.v == nil && vi.expr != nil {
			line := uint32(vi.expr.Pos().Line())
			stmts = append(stmts, Stmt{
				Kind: StmtExpr,
				Expr: fb.lowerExpr(vi.expr),
				Line: line,
			})
			continue
		}
		gSym := b.pkg.Globals[vi.gid].Sym
		vTid := b.internType(vi.v.Type())
		if vi.embedEntries != nil {
			stmts = append(stmts, b.lowerEmbedFSInit(vi.v, gSym, vi.embedEntries))
			continue
		}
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
		line := uint32(vi.expr.Pos().Line())
		rhs := fb.lowerExpr(vi.expr)
		rhs = fb.maybeBoxInterface(rhs, fb.b.cp.Info.Types[vi.expr].Type, vi.v.Type(), line)
		stmts = append(stmts, Stmt{
			Kind:   StmtAssignAddr,
			Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym},
			Expr:   rhs,
			Line:   line,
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
	typeSubst      map[*types2.TypeParam]types2.Type // Active type param substitutions when monomorphizing generics
	localTypeSubst map[*types2.Named]*types2.Named   // Per-instantiation cache for function-local named types referencing type params
	body         *FuncBody
	locals       map[*types2.Var]int32
	captured     map[*types2.Var]int32 // If inside a closure, maps captured outer var -> field idx in env struct
	envLocalIdx  int32                 // LocalIdx of env pointer param (when captured != nil)
	envPtrType   TypeID
	namedResults      []int32
	inPkgInit         bool
	hasLoop           bool
	hasLoopDefer      bool
	loopDepth         int
	cost              int
	breakStack        []StrID
	labelBreak        map[StrID]StrID
	fallthroughTarget StrID
	synthLabelSeq     int
	rangeFuncDepth    int // >0 when inside a range-over-func yield closure
	rangeFuncLoopNest int // nested for loops inside a range-over-func yield closure
	rfDidRetField     int32
	rfRetValField     int32
	rfRetTid          TypeID
	rfOuterSig        *types2.Signature
	rfNamedResultVars []*types2.Var
	hasRfDeferLocal   bool
	rfDeferLocalIdx   int32
	hasRfDeferField   bool
	rfDeferFrameField int32
}
