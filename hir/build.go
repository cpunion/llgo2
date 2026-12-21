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
		canonTypeMap:     make(map[string]TypeID),
		scopedTypeMap:    make(map[string]TypeID),
		localTypeOrd:     make(map[*types2.TypeName]int),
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
		constMapInitMap:  make(map[TypeID]FuncID),
	}
	// Index generic templates & local type ordinals from current and dependency ASTs.
	b.collectLocalTypeOrdinals(cp)
	for _, dcp := range depCPs {
		if dcp == nil {
			continue
		}
		b.collectLocalTypeOrdinals(dcp)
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
						if raw, relocs, ok := b.tryEvalConstGlobal(v.Type(), initExpr); ok {
							b.pkg.Globals[gid].InitBytes = raw
							b.pkg.Globals[gid].InitRelocs = relocs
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
				// Go blank functions/methods (`func _()`, `func (T) _()`) cannot be
				// referenced or called; skip lowering them unless explicitly exported.
				if d.Name != nil && d.Name.Value == "_" {
					fm := cp.Meta.FuncByObj[fn]
					if fm == nil || (fm.Export == "" && fm.WasmExport == "") {
						continue
					}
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
			fid, ok := b.funcMap[fn]
			if !ok {
				continue
			}
			if (b.pkg.Funcs[fid].Flags & FlagHasBody) == 0 {
				continue
			}
			b.buildFuncBody(fid, fn, fd)
		}
	}

	// Pass 3: Synthesize canonical package initializer (<pkgPath>.init) if needed.
	if len(varInitStmts) > 0 || len(initDecls) > 0 {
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
	typeMap            map[types2.Type]TypeID
	canonTypeMap       map[string]TypeID
	scopedTypeMap      map[string]TypeID
	localTypeOrd       map[*types2.TypeName]int
	curGenericScope    *types2.Scope
	curGenericTypeArgs []types2.Type
	curGenericInstID   int
	genericInstSeq     int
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
	constMapInitMap  map[TypeID]FuncID
	anonSeq          int
}

func (b *builder) registerGlobal(v *types2.Var) GlobalID {
	gid := GlobalID(len(b.pkg.Globals))
	b.globalMap[v] = gid
	sym := GlobalSymbol(v)
	var extern bool
	var coalesceLink bool
	var loc directive.Locality
	if vm := b.cp.Meta.VarByObj[v]; vm != nil {
		extern = vm.Extern
		coalesceLink = vm.CoalesceLink
		loc = vm.Locality
		if vm.Link != nil && vm.Link.Symbol != "" {
			sym = vm.Link.Symbol
		}
	}
	b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
		ID:           gid,
		Name:         b.pkg.Intern(v.Name()),
		Sym:          b.pkg.Intern(sym),
		Type:         b.internType(v.Type()),
		Extern:       extern,
		CoalesceLink: coalesceLink,
		Locality:     loc,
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
	if elemLayout == nil || elemLayout.Size <= 0 {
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
	raw, relocs, ok := b.tryEvalConstGlobal(arrT, cl)
	if !ok {
		return 0, 0, 0, false
	}
	b.anonSeq++
	sym := fmt.Sprintf("%s.$cslice.%d", b.pkg.Path, b.anonSeq)
	arrTid := b.internType(arrT)
	symID := b.pkg.Intern(sym)
	gid := GlobalID(len(b.pkg.Globals))
	b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
		ID:         gid,
		Name:       symID,
		Sym:        symID,
		Type:       arrTid,
		InitBytes:  raw,
		InitRelocs: relocs,
	})
	return symID, arrTid, maxLen, true
}

// typeIsValueOnlyConst reports whether t contains only pure immutable value
// types (scalars, strings, arrays, structs of those) with no mutable slices,
// pointers, maps, channels, funcs, or interfaces.
func typeIsValueOnlyConst(t types2.Type) bool {
	if t == nil {
		return false
	}
	t = types2.Unalias(t)
	switch u := t.Underlying().(type) {
	case *types2.Basic:
		return u.Kind() != types2.UnsafePointer && u.Kind() != types2.Invalid
	case *types2.Array:
		return typeIsValueOnlyConst(u.Elem())
	case *types2.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if !typeIsValueOnlyConst(u.Field(i).Type()) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// tryCreateConstMapInit lowers a pure compile-time constant map composite
// literal (`len >= 4`) into static `[N]K` / `[N]V` data tables populated by a
// single shared loop helper per map type in the package. This prevents massive
// generated map literals (e.g. aws-sdk-go/aws/endpoints) from exploding into
// hundreds of thousands of procedural OpAlloc/OpStore/OpMapSet instructions.
func (b *builder) tryCreateConstMapInit(mapTid TypeID, mt *types2.Map, cl *syntax.CompositeLit, inPkgInit bool, line uint32) (Expr, bool) {
	n := len(cl.ElemList)
	if n < 4 || mt == nil || cl == nil || b.cp == nil || b.cp.Layout == nil {
		return Expr{}, false
	}
	if !inPkgInit && (!typeIsValueOnlyConst(mt.Key()) || !typeIsValueOnlyConst(mt.Elem())) {
		return Expr{}, false
	}
	keyLayout := b.cp.Layout.Layout(mt.Key())
	valLayout := b.cp.Layout.Layout(mt.Elem())
	if keyLayout == nil || keyLayout.Size <= 0 || valLayout == nil || valLayout.Size < 0 {
		return Expr{}, false
	}
	if int64(n)*keyLayout.Size > 4<<20 || int64(n)*valLayout.Size > 4<<20 {
		return Expr{}, false
	}
	origGlobals := len(b.pkg.Globals)
	keyBuf := make([]byte, int64(n)*keyLayout.Size)
	var keyRelocs []GlobalReloc
	var valBuf []byte
	var valRelocs []GlobalReloc
	zeroVal := valLayout.Size == 0
	if !zeroVal {
		valBuf = make([]byte, int64(n)*valLayout.Size)
	}
	for i, elt := range cl.ElemList {
		kv, ok := elt.(*syntax.KeyValueExpr)
		if !ok {
			b.pkg.Globals = b.pkg.Globals[:origGlobals]
			return Expr{}, false
		}
		if !b.packConstInto(keyBuf, int64(i)*keyLayout.Size, mt.Key(), kv.Key, &keyRelocs) {
			b.pkg.Globals = b.pkg.Globals[:origGlobals]
			return Expr{}, false
		}
		if !zeroVal {
			if !b.packConstInto(valBuf, int64(i)*valLayout.Size, mt.Elem(), kv.Value, &valRelocs) {
				b.pkg.Globals = b.pkg.Globals[:origGlobals]
				return Expr{}, false
			}
		} else {
			// Ensure zero-sized value expression is pure (e.g. `struct{}{}`).
			vExpr := kv.Value
			for {
				p, ok := vExpr.(*syntax.ParenExpr)
				if !ok {
					break
				}
				vExpr = p.X
			}
			clv, ok := vExpr.(*syntax.CompositeLit)
			if !ok || len(clv.ElemList) != 0 {
				b.pkg.Globals = b.pkg.Globals[:origGlobals]
				return Expr{}, false
			}
		}
	}

	b.anonSeq++
	seq := b.anonSeq
	keyArrT := types2.NewArray(mt.Key(), int64(n))
	keyArrTid := b.internType(keyArrT)
	keyArrSym := b.pkg.Intern(fmt.Sprintf("%s.$cmapk.%d", b.pkg.Path, seq))
	b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
		ID:         GlobalID(len(b.pkg.Globals)),
		Name:       keyArrSym,
		Sym:        keyArrSym,
		Type:       keyArrTid,
		InitBytes:  keyBuf,
		InitRelocs: keyRelocs,
	})

	intTid := b.internType(types2.Typ[types2.Int])
	keySliceTid := b.internType(types2.NewSlice(mt.Key()))
	keySliceExpr := Expr{
		Kind: ExprSlice,
		Type: keySliceTid,
		Args: []Expr{
			{Kind: ExprGlobal, Type: keyArrTid, ExtSym: keyArrSym, Line: line},
			{Kind: ExprConstInt, Type: intTid, IntVal: 0, Line: line},
			{Kind: ExprConstInt, Type: intTid, IntVal: int64(n), Line: line},
		},
		Line: line,
	}

	callArgs := []Expr{keySliceExpr}
	if !zeroVal {
		valArrT := types2.NewArray(mt.Elem(), int64(n))
		valArrTid := b.internType(valArrT)
		valArrSym := b.pkg.Intern(fmt.Sprintf("%s.$cmapv.%d", b.pkg.Path, seq))
		b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
			ID:         GlobalID(len(b.pkg.Globals)),
			Name:       valArrSym,
			Sym:        valArrSym,
			Type:       valArrTid,
			InitBytes:  valBuf,
			InitRelocs: valRelocs,
		})
		valSliceTid := b.internType(types2.NewSlice(mt.Elem()))
		callArgs = append(callArgs, Expr{
			Kind: ExprSlice,
			Type: valSliceTid,
			Args: []Expr{
				{Kind: ExprGlobal, Type: valArrTid, ExtSym: valArrSym, Line: line},
				{Kind: ExprConstInt, Type: intTid, IntVal: 0, Line: line},
				{Kind: ExprConstInt, Type: intTid, IntVal: int64(n), Line: line},
			},
			Line: line,
		})
	}

	helperFid := b.getOrCreateConstMapInitHelper(mapTid, mt, zeroVal)
	return Expr{
		Kind:    ExprCall,
		Type:    mapTid,
		FuncRef: helperFid,
		Args:    callArgs,
		Line:    line,
	}, true
}

func (b *builder) getOrCreateConstMapInitHelper(mapTid TypeID, mt *types2.Map, zeroVal bool) FuncID {
	if fid, ok := b.constMapInitMap[mapTid]; ok {
		return fid
	}
	intTid := b.internType(types2.Typ[types2.Int])
	boolTid := b.internType(types2.Typ[types2.Bool])
	keyTid := b.internType(mt.Key())
	valTid := b.internType(mt.Elem())
	keySliceTid := b.internType(types2.NewSlice(mt.Key()))

	fid := FuncID(len(b.pkg.Funcs))
	name := fmt.Sprintf("$mapinit.%d", mapTid)
	sym := b.pkg.Path + "." + name

	paramNames := []StrID{b.pkg.Intern("keys")}
	paramTypes := []TypeID{keySliceTid}
	locals := []LocalVar{
		{Name: b.pkg.Intern("keys"), Type: keySliceTid, IsParam: true},
	}
	var valsIdx int32 = -1
	if !zeroVal {
		valSliceTid := b.internType(types2.NewSlice(mt.Elem()))
		paramNames = append(paramNames, b.pkg.Intern("vals"))
		paramTypes = append(paramTypes, valSliceTid)
		valsIdx = int32(len(locals))
		locals = append(locals, LocalVar{Name: b.pkg.Intern("vals"), Type: valSliceTid, IsParam: true})
	}
	mIdx := int32(len(locals))
	locals = append(locals, LocalVar{Name: b.pkg.Intern("m"), Type: mapTid})
	nIdx := int32(len(locals))
	locals = append(locals, LocalVar{Name: b.pkg.Intern("n"), Type: intTid})
	iIdx := int32(len(locals))
	locals = append(locals, LocalVar{Name: b.pkg.Intern("i"), Type: intTid})

	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(name),
		Sym:         b.pkg.Intern(sym),
		ParamNames:  paramNames,
		ParamTypes:  paramTypes,
		ResultTypes: []TypeID{mapTid},
		Flags:       FlagHasBody | FlagNoInline,
	})
	b.constMapInitMap[mapTid] = fid

	var valExpr Expr
	if zeroVal {
		valExpr = Expr{Kind: ExprComposite, Type: valTid}
	} else {
		valExpr = Expr{
			Kind: ExprIndex,
			Type: valTid,
			Args: []Expr{
				{Kind: ExprLocal, Type: paramTypes[1], LocalIdx: valsIdx},
				{Kind: ExprLocal, Type: intTid, LocalIdx: iIdx},
			},
		}
	}
	body := &FuncBody{
		Func:   fid,
		Locals: locals,
		Stmts: []Stmt{
			{
				Kind:     StmtAssign,
				LocalIdx: nIdx,
				Expr: Expr{
					Kind: ExprLen,
					Type: intTid,
					Args: []Expr{{Kind: ExprLocal, Type: keySliceTid, LocalIdx: 0}},
				},
			},
			{
				Kind:     StmtAssign,
				LocalIdx: mIdx,
				Expr: Expr{
					Kind: ExprMake,
					Type: mapTid,
					Args: []Expr{{Kind: ExprLocal, Type: intTid, LocalIdx: nIdx}},
				},
			},
			{
				Kind:     StmtAssign,
				LocalIdx: iIdx,
				Expr:     Expr{Kind: ExprConstInt, Type: intTid, IntVal: 0},
			},
			{
				Kind: StmtFor,
				Cond: Expr{
					Kind: ExprBinary,
					Type: boolTid,
					Op:   BinLt,
					Args: []Expr{
						{Kind: ExprLocal, Type: intTid, LocalIdx: iIdx},
						{Kind: ExprLocal, Type: intTid, LocalIdx: nIdx},
					},
				},
				Body: []Stmt{
					{
						Kind: StmtAssignAddr,
						Target: Expr{
							Kind: ExprIndex,
							Type: valTid,
							Args: []Expr{
								{Kind: ExprLocal, Type: mapTid, LocalIdx: mIdx},
								{
									Kind: ExprIndex,
									Type: keyTid,
									Args: []Expr{
										{Kind: ExprLocal, Type: keySliceTid, LocalIdx: 0},
										{Kind: ExprLocal, Type: intTid, LocalIdx: iIdx},
									},
								},
							},
						},
						Expr: valExpr,
					},
				},
				Post: []Stmt{
					{
						Kind:     StmtAssign,
						LocalIdx: iIdx,
						Expr: Expr{
							Kind: ExprBinary,
							Type: intTid,
							Op:   BinAdd,
							Args: []Expr{
								{Kind: ExprLocal, Type: intTid, LocalIdx: iIdx},
								{Kind: ExprConstInt, Type: intTid, IntVal: 1},
							},
						},
					},
				},
			},
			{
				Kind: StmtReturn,
				Expr: Expr{Kind: ExprLocal, Type: mapTid, LocalIdx: mIdx},
			},
		},
	}
	b.pkg.Bodies[fid] = body
	return fid
}

// countASTNodes counts syntax nodes in n up to limit.
func countASTNodes(n syntax.Node, limit int) int {
	if n == nil || limit <= 0 {
		return 0
	}
	count := 0
	syntax.Inspect(n, func(cur syntax.Node) bool {
		if cur == nil || count >= limit {
			return false
		}
		count++
		return count < limit
	})
	return count
}

func (b *builder) tryEvalConstGlobal(t types2.Type, expr syntax.Expr) ([]byte, []GlobalReloc, bool) {
	if t == nil || expr == nil || b.cp == nil || b.cp.Layout == nil {
		return nil, nil, false
	}
	tl := b.cp.Layout.Layout(t)
	if tl == nil || tl.Size <= 0 || tl.Size > 1<<20 {
		return nil, nil, false
	}
	buf := make([]byte, tl.Size)
	var relocs []GlobalReloc
	origGlobals := len(b.pkg.Globals)
	if !b.packConstInto(buf, 0, t, expr, &relocs) {
		b.pkg.Globals = b.pkg.Globals[:origGlobals]
		return nil, nil, false
	}
	return buf, relocs, true
}

func packConstWord(buf []byte, off int64, val uint64, wordSize int) {
	if wordSize == 4 {
		binary.LittleEndian.PutUint32(buf[off:], uint32(val))
		return
	}
	binary.LittleEndian.PutUint64(buf[off:], val)
}

func (b *builder) packConstInto(buf []byte, off int64, t types2.Type, expr syntax.Expr, relocs *[]GlobalReloc) bool {
	if expr == nil {
		return true
	}
	for {
		p, ok := expr.(*syntax.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	t = types2.Unalias(t)
	u := t.Underlying()
	ws := int(b.cp.Target.GoWordSize)
	switch ut := u.(type) {
	case *types2.Basic:
		tv, ok := b.cp.Info.Types[expr]
		if !ok || tv.Value == nil {
			return false
		}
		if ut.Kind() == types2.String {
			if tv.Value.Kind() != constant.String {
				return false
			}
			s := constant.StringVal(tv.Value)
			if off+int64(ws)*2 > int64(len(buf)) {
				return false
			}
			if len(s) > 0 {
				*relocs = append(*relocs, GlobalReloc{
					Offset:    uint32(off),
					TargetStr: b.pkg.Intern(s),
				})
				packConstWord(buf, off+int64(ws), uint64(len(s)), ws)
			}
			return true
		}
		return packConstScalar(buf, off, ut.Kind(), tv.Value, ws)
	case *types2.Slice:
		if off+int64(ws)*3 > int64(len(buf)) {
			return false
		}
		if tv, ok := b.cp.Info.Types[expr]; ok && tv.IsNil() {
			return true
		}
		cl, ok := expr.(*syntax.CompositeLit)
		if !ok || len(cl.ElemList) == 0 {
			return false
		}
		symID, _, maxLen, ok := b.tryCreateConstSliceBacking(ut, cl)
		if !ok || maxLen <= 0 {
			return false
		}
		*relocs = append(*relocs, GlobalReloc{
			Offset:    uint32(off),
			TargetSym: symID,
		})
		packConstWord(buf, off+int64(ws), uint64(maxLen), ws)
		packConstWord(buf, off+int64(ws)*2, uint64(maxLen), ws)
		return true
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
			if !b.packConstInto(buf, off+idx*elemStride, ut.Elem(), valExpr, relocs) {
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
			if ut.Field(fi).Name() == "_" {
				continue
			}
			if !b.packConstInto(buf, off+stLayout.Offsets[fi], ut.Field(fi).Type(), valExpr, relocs) {
				return false
			}
		}
		return true
	case *types2.Pointer:
		if off+int64(ws) > int64(len(buf)) {
			return false
		}
		if tv, ok := b.cp.Info.Types[expr]; ok && tv.IsNil() {
			return true
		}
		if op, ok := expr.(*syntax.Operation); ok && op.Op == syntax.And && op.Y == nil {
			inner := op.X
			for {
				p, ok := inner.(*syntax.ParenExpr)
				if !ok {
					break
				}
				inner = p.X
			}
			if cl, ok := inner.(*syntax.CompositeLit); ok {
				raw, elemRelocs, ok := b.tryEvalConstGlobal(ut.Elem(), cl)
				if !ok {
					return false
				}
				b.anonSeq++
				sym := fmt.Sprintf("%s.$cptr.%d", b.pkg.Path, b.anonSeq)
				elemTid := b.internType(ut.Elem())
				symID := b.pkg.Intern(sym)
				gid := GlobalID(len(b.pkg.Globals))
				b.pkg.Globals = append(b.pkg.Globals, GlobalDesc{
					ID:         gid,
					Name:       symID,
					Sym:        symID,
					Type:       elemTid,
					InitBytes:  raw,
					InitRelocs: elemRelocs,
				})
				*relocs = append(*relocs, GlobalReloc{
					Offset:    uint32(off),
					TargetSym: symID,
				})
				return true
			}
		}
		return false
	case *types2.Map, *types2.Chan, *types2.Signature, *types2.Interface:
		if tv, ok := b.cp.Info.Types[expr]; ok && tv.IsNil() {
			return true
		}
		return false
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

func hirRecvMatches(dp *Package, paramTid TypeID, recvT types2.Type) bool {
	if dp == nil || recvT == nil || int(paramTid) >= len(dp.Types) {
		return false
	}
	td := dp.Types[paramTid]
	rt := types2.Unalias(recvT)
	if ptr, isPtr := rt.(*types2.Pointer); isPtr {
		if td.Kind != TypePointer || int(td.Elem) >= len(dp.Types) {
			return false
		}
		td = dp.Types[td.Elem]
		rt = types2.Unalias(ptr.Elem())
	} else if td.Kind == TypePointer {
		return false
	}
	if named, ok := rt.(*types2.Named); ok && named.Obj() != nil {
		wantSym := dp.Str(td.Name)
		short := named.Obj().Name()
		if named.Obj().Pkg() != nil && named.Obj().Pkg().Path() != "" {
			full := named.Obj().Pkg().Path() + "." + short
			if wantSym == full || strings.HasPrefix(wantSym, full+"[") {
				return true
			}
		}
		return wantSym == short || strings.HasSuffix(wantSym, "."+short)
	}
	return false
}

func (b *builder) lookupDepFunc(fn *types2.Func) (*Package, *FuncSummary) {
	if fn == nil || fn.Pkg() == nil || b.deps == nil {
		return nil, nil
	}
	dp := b.deps[fn.Pkg().Path()]
	if dp == nil {
		return nil, nil
	}
	sym := FuncSymbol(fn)
	sig, _ := fn.Type().(*types2.Signature)
	isMethod := sig != nil && sig.Recv() != nil
	wantParams := 0
	if sig != nil {
		wantParams = sig.Params().Len()
		if isMethod {
			wantParams++
		}
	}
	for i := range dp.Funcs {
		fs := &dp.Funcs[i]
		if dp.Str(fs.Sym) == sym {
			return dp, fs
		}
	}
	for i := range dp.Funcs {
		fs := &dp.Funcs[i]
		if fs.LinkSymbol == 0 && fs.LinkNamespace == 0 && fs.BuiltinOp == 0 {
			continue
		}
		if ((fs.Flags & FlagIsMethod) != 0) != isMethod {
			continue
		}
		if dp.Str(fs.Name) != fn.Name() || len(fs.ParamTypes) != wantParams {
			continue
		}
		if !isMethod {
			return dp, fs
		}
		if len(fs.ParamTypes) > 0 && hirRecvMatches(dp, fs.ParamTypes[0], sig.Recv().Type()) {
			return dp, fs
		}
	}
	return dp, nil
}

func (b *builder) recordExternalFunc(fn *types2.Func) StrID {
	sym := FuncSymbol(fn)
	var linkNS directive.LinkNamespace
	var builtinOp directive.BuiltinOp
	var flags SummaryFlags
	if dp, fs := b.lookupDepFunc(fn); dp != nil && fs != nil {
		if fs.Sym != 0 {
			sym = dp.Str(fs.Sym)
		}
		linkNS = fs.LinkNamespace
		builtinOp = fs.BuiltinOp
		flags = fs.Flags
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
		BuiltinOp:     builtinOp,
		Flags:         flags,
	})
	return symID
}

func (b *builder) recordExternalGlobal(v *types2.Var) StrID {
	sym := GlobalSymbol(v)
	if v != nil && v.Pkg() != nil && b.deps != nil {
		if dp, ok := b.deps[v.Pkg().Path()]; ok && dp != nil {
			for i := range dp.Globals {
				g := &dp.Globals[i]
				if g.Name != 0 && dp.Str(g.Name) == v.Name() {
					if g.Sym != 0 {
						sym = dp.Str(g.Sym)
					}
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

func (b *builder) collectLocalTypeOrdinals(cp *frontend.CheckedPackage) {
	if cp == nil {
		return
	}
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			var root syntax.Node
			switch d := decl.(type) {
			case *syntax.FuncDecl:
				if d.Body != nil {
					root = d.Body
				}
			case *syntax.VarDecl:
				if d.Values != nil {
					root = d.Values
				}
			}
			if root == nil {
				continue
			}
			seq := 0
			syntax.Inspect(root, func(n syntax.Node) bool {
				if td, ok := n.(*syntax.TypeDecl); ok && td.Name != nil && !td.Alias {
					if tn, ok := cp.Info.Defs[td.Name].(*types2.TypeName); ok && tn != nil {
						if _, exists := b.localTypeOrd[tn]; !exists {
							seq++
							b.localTypeOrd[tn] = seq
						}
					}
				}
				return true
			})
		}
	}
}

func (b *builder) localTypeOrdinal(obj *types2.TypeName) int {
	if obj != nil {
		if ord, ok := b.localTypeOrd[obj]; ok && ord > 0 {
			return ord
		}
	}
	return 1
}

func formatNamedPkgPrefix(pkg *types2.Package, forTypeArg bool) string {
	if pkg == nil {
		return ""
	}
	pp := pkg.Path()
	pn := pkg.Name()
	if forTypeArg {
		if pp != "" {
			return pp
		}
		return pn
	}
	if pp == "" {
		return pn
	}
	lastSeg := pp
	if idx := strings.LastIndexByte(pp, '/'); idx >= 0 {
		lastSeg = pp[idx+1:]
	}
	if pn != "" && pn != lastSeg {
		return pp + "\x1f" + pn
	}
	return pp
}

func stripPkgNameSep(s string) string {
	if !strings.ContainsRune(s, '\x1f') {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1f' {
			i++
			for i < len(s) && s[i] != '.' {
				i++
			}
		} else {
			sb.WriteByte(s[i])
			i++
		}
	}
	return sb.String()
}

func (b *builder) formatTypeName(t types2.Type, forTypeArg bool, vis map[types2.Type]bool) string {
	if t == nil {
		return ""
	}
	t = types2.Unalias(t)
	switch x := t.(type) {
	case *types2.Basic:
		switch x.Kind() {
		case types2.Byte:
			return "uint8"
		case types2.Rune:
			return "int32"
		default:
			return x.Name()
		}
	case *types2.Named:
		obj := x.Obj()
		if obj == nil {
			return x.String()
		}
		prefix := formatNamedPkgPrefix(obj.Pkg(), forTypeArg)
		base := obj.Name()
		if prefix != "" {
			base = prefix + "." + base
		}
		if vis[x] {
			return base
		}
		vis[x] = true
		defer delete(vis, x)

		var outerParts []string
		if b.isLocalInCurGeneric(obj) && len(b.curGenericTypeArgs) > 0 {
			outerParts = make([]string, len(b.curGenericTypeArgs))
			for i, oa := range b.curGenericTypeArgs {
				outerParts[i] = b.formatTypeName(oa, true, vis)
			}
		}
		var innerParts []string
		if ta := x.TypeArgs(); ta != nil && ta.Len() > 0 {
			innerParts = make([]string, ta.Len())
			for i := 0; i < ta.Len(); i++ {
				innerParts[i] = b.formatTypeName(ta.At(i), true, vis)
			}
		}
		if len(outerParts) > 0 && len(innerParts) > 0 {
			base += "[" + strings.Join(outerParts, ",") + ";" + strings.Join(innerParts, ",") + "]"
		} else if len(outerParts) > 0 {
			base += "[" + strings.Join(outerParts, ",") + "]"
		} else if len(innerParts) > 0 {
			base += "[" + strings.Join(innerParts, ",") + "]"
		}
		if obj.Pkg() != nil && obj.Parent() != obj.Pkg().Scope() {
			if forTypeArg {
				base = fmt.Sprintf("%s·%d", base, b.localTypeOrdinal(obj))
			}
			pos := obj.Pos()
			base = fmt.Sprintf("%s#$%d_%d", base, pos.Line(), pos.Col())
		}
		return base
	case *types2.Pointer:
		return "*" + b.formatTypeName(x.Elem(), forTypeArg, vis)
	case *types2.Slice:
		return "[]" + b.formatTypeName(x.Elem(), forTypeArg, vis)
	case *types2.Array:
		return fmt.Sprintf("[%d]%s", x.Len(), b.formatTypeName(x.Elem(), forTypeArg, vis))
	case *types2.Map:
		return "map[" + b.formatTypeName(x.Key(), forTypeArg, vis) + "]" + b.formatTypeName(x.Elem(), forTypeArg, vis)
	case *types2.Chan:
		return "chan " + b.formatTypeName(x.Elem(), forTypeArg, vis)
	}
	return canonicalTypeKey(t)
}

func (b *builder) scopedTypeKey(t types2.Type, vis map[types2.Type]bool) string {
	return b.formatTypeName(t, false, vis)
}

// internTypeKey builds a canonical structural key for interning Go types so
// repeated generic instantiations (e.g. sync/atomic.Pointer[T]), newly
// constructed receiver-less method signatures (types2.NewSignatureType), and
// duplicate unnamed pointer/slice/array/map/chan/struct/interface instances
// share a single TypeID instead of exploding pkg.Types.
func (b *builder) internTypeKey(t types2.Type, cc directive.CallConv) string {
	var sb strings.Builder
	if cc != 0 {
		fmt.Fprintf(&sb, "cc%d:", cc)
	}
	vis := make(map[types2.Type]bool)
	b.writeInternTypeKey(&sb, t, vis)
	return sb.String()
}

func (b *builder) writeInternTypeKey(sb *strings.Builder, t types2.Type, vis map[types2.Type]bool) {
	if t == nil {
		sb.WriteString("<nil>")
		return
	}
	t = types2.Unalias(t)
	switch x := t.(type) {
	case *types2.Basic:
		switch x.Kind() {
		case types2.Byte:
			sb.WriteString("uint8")
		case types2.Rune:
			sb.WriteString("int32")
		default:
			fmt.Fprintf(sb, "b%d", x.Kind())
		}
	case *types2.Named:
		sb.WriteString("N:")
		sb.WriteString(b.formatTypeName(x, false, vis))
	case *types2.TypeParam:
		fmt.Fprintf(sb, "TP:%p", x)
	case *types2.Pointer:
		sb.WriteByte('*')
		b.writeInternTypeKey(sb, x.Elem(), vis)
	case *types2.Slice:
		sb.WriteString("[]")
		b.writeInternTypeKey(sb, x.Elem(), vis)
	case *types2.Array:
		fmt.Fprintf(sb, "[%d]", x.Len())
		b.writeInternTypeKey(sb, x.Elem(), vis)
	case *types2.Map:
		sb.WriteString("map[")
		b.writeInternTypeKey(sb, x.Key(), vis)
		sb.WriteByte(']')
		b.writeInternTypeKey(sb, x.Elem(), vis)
	case *types2.Chan:
		fmt.Fprintf(sb, "ch%d(", x.Dir())
		b.writeInternTypeKey(sb, x.Elem(), vis)
		sb.WriteByte(')')
	case *types2.Signature:
		sb.WriteString("fn(")
		for i := 0; i < x.Params().Len(); i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			b.writeInternTypeKey(sb, x.Params().At(i).Type(), vis)
		}
		if x.Variadic() {
			sb.WriteString("...")
		}
		sb.WriteString(")->(")
		for i := 0; i < x.Results().Len(); i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			b.writeInternTypeKey(sb, x.Results().At(i).Type(), vis)
		}
		sb.WriteByte(')')
	case *types2.Struct:
		sb.WriteString("S{")
		for i := 0; i < x.NumFields(); i++ {
			if i > 0 {
				sb.WriteByte(';')
			}
			f := x.Field(i)
			if !f.Exported() && f.Pkg() != nil && f.Pkg().Path() != "" {
				sb.WriteString(f.Pkg().Path())
				sb.WriteByte('\x1f')
			}
			sb.WriteString(f.Name())
			if f.Embedded() {
				sb.WriteString("@E")
			}
			sb.WriteByte(':')
			b.writeInternTypeKey(sb, f.Type(), vis)
			if tag := x.Tag(i); tag != "" {
				fmt.Fprintf(sb, "#%d:%s", len(tag), tag)
			}
		}
		sb.WriteByte('}')
	case *types2.Interface:
		ms := sortedInterfaceMethods(x)
		sb.WriteString("I{")
		for i, m := range ms {
			if i > 0 {
				sb.WriteByte(';')
			}
			if !m.Exported() && m.Pkg() != nil && m.Pkg().Path() != "" {
				sb.WriteString(m.Pkg().Path())
				sb.WriteByte('\x1f')
			}
			sb.WriteString(m.Name())
			sb.WriteByte(':')
			b.writeInternTypeKey(sb, m.Type(), vis)
		}
		sb.WriteByte('}')
	case *types2.Tuple:
		sb.WriteString("T(")
		for i := 0; i < x.Len(); i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			b.writeInternTypeKey(sb, x.At(i).Type(), vis)
		}
		sb.WriteByte(')')
	default:
		sb.WriteString(x.String())
	}
}

func (b *builder) internType(t types2.Type) TypeID {
	if t == nil {
		return 0
	}
	t = types2.Unalias(t)
	useScoped := b.curGenericScope != nil && b.typeContainsLocalInCurGeneric(t, make(map[types2.Type]bool))
	var scopedKey string
	var canonKey string
	cc := b.cp.Meta.TypeCallConv(t)
	if useScoped {
		scopedKey = b.scopedTypeKey(t, make(map[types2.Type]bool))
		if cc != 0 {
			scopedKey = fmt.Sprintf("cc%d:%s", cc, scopedKey)
		}
		if id, ok := b.scopedTypeMap[scopedKey]; ok {
			return id
		}
	} else {
		if id, ok := b.typeMap[t]; ok {
			return id
		}
		canonKey = b.internTypeKey(t, cc)
		if id, ok := b.canonTypeMap[canonKey]; ok {
			b.typeMap[t] = id
			return id
		}
	}
	id := TypeID(len(b.pkg.Types))
	if useScoped {
		b.scopedTypeMap[scopedKey] = id
	} else {
		b.typeMap[t] = id
		b.canonTypeMap[canonKey] = id
	}
	b.pkg.Types = append(b.pkg.Types, TypeDesc{})

	lay := b.cp.Layout.Layout(t)
	td := TypeDesc{
		Size:        lay.Size,
		Align:       lay.Align,
		PtrBytes:    lay.PtrBytes,
		HasPointers: lay.HasPointers,
		CallConv:    cc,
	}
	if named, ok := types2.Unalias(t).(*types2.Named); ok && named.Obj() != nil {
		if useScoped {
			td.Name = b.pkg.Intern(b.scopedTypeKey(t, make(map[types2.Type]bool)))
		} else {
			td.Name = b.pkg.Intern(b.formatTypeName(named, false, make(map[types2.Type]bool)))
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
						if fn != nil && !seen[fn.Id()] {
							if b.isNoInterfaceFunc(fn) {
								continue
							}
							seen[fn.Id()] = true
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
			fname := f.Name()
			if !f.Exported() && f.Pkg() != nil && f.Pkg().Path() != "" {
				fname = f.Pkg().Path() + "\x1f" + fname
			}
			td.Fields[i] = FieldDesc{
				Name:     b.pkg.Intern(fname),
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
				mname := m.Name()
				if !m.Exported() && m.Pkg() != nil && m.Pkg().Path() != "" {
					mname = m.Pkg().Path() + "\x1f" + mname
				}
				td.Fields[i] = FieldDesc{
					Name:   b.pkg.Intern(mname),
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
		td.Key = b.internType(u.Key())
		td.Elem = b.internType(u.Elem())
	case *types2.Chan:
		td.Kind = TypeChan
		td.Elem = b.internType(u.Elem())
		switch u.Dir() {
		case types2.RecvOnly:
			td.Len = 1 // abi.RecvDir
		case types2.SendOnly:
			td.Len = 2 // abi.SendDir
		default:
			td.Len = 3 // abi.BothDir
		}
	case *types2.Tuple:
		td.Kind = TypeTuple
		td.Fields = make([]FieldDesc, u.Len())
		var off int64
		var maxAlign int64 = 1
		var ptrEnd int64
		hasPtrs := false
		for i := 0; i < u.Len(); i++ {
			v := u.At(i)
			ftid := b.internType(v.Type())
			var fsz, fal int64 = 0, 1
			var fptr bool
			var fptrBytes int64
			if int(ftid) < len(b.pkg.Types) {
				ftd := b.pkg.Types[ftid]
				fsz = ftd.Size
				fal = ftd.Align
				fptr = ftd.HasPointers
				fptrBytes = ftd.PtrBytes
			}
			if fal <= 0 {
				fal = 1
			}
			if fal > maxAlign {
				maxAlign = fal
			}
			off = (off + fal - 1) &^ (fal - 1)
			td.Fields[i] = FieldDesc{
				Name:   b.pkg.Intern(v.Name()),
				Type:   ftid,
				Offset: off,
			}
			if fptr {
				hasPtrs = true
				end := off + fptrBytes
				if fptrBytes <= 0 {
					end = off + fsz
				}
				if end > ptrEnd {
					ptrEnd = end
				}
			}
			off += fsz
		}
		td.Size = (off + maxAlign - 1) &^ (maxAlign - 1)
		td.Align = maxAlign
		td.HasPointers = hasPtrs
		td.PtrBytes = ptrEnd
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

// encodePos packs (fileIdx, relLine) into a uint32 using Go's //line-aware
// syntax.Pos.RelFilename() / RelLine() (upper 12 bits = 1-based file index in
// Package.Files, lower 20 bits = relative line number).
func (b *builder) encodePos(pos syntax.Pos) uint32 {
	if !pos.IsKnown() {
		return 0
	}
	relLine := pos.RelLine()
	if relLine == 0 {
		relLine = pos.Line()
	}
	if relLine == 0 {
		return 0
	}
	relFile := pos.RelFilename()
	if relFile == "" && pos.Base() != nil {
		if !pos.Base().IsFileBase() {
			relFile = "??"
		} else {
			relFile = pos.Base().Filename()
		}
	}
	fidx := b.pkg.InternFile(relFile)
	if fidx > 0xFFF {
		fidx = 0xFFF
	}
	if relLine > 0xFFFFF {
		relLine = 0xFFFFF
	}
	return (fidx << 20) | uint32(relLine&0xFFFFF)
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
	if sig != nil && sig.Recv() != nil {
		flags |= FlagIsMethod
	}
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
	if fn.Name() == "_" {
		sym = fmt.Sprintf("%s$%d", sym, fid)
	}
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
		if fm.UintptrEscape {
			flags |= FlagUintptrEscapes
		}
		if fm.NoInterface {
			flags |= FlagNoInterface
		}
		if fm.NonBlocking {
			flags |= FlagNonBlocking
		}
		if fm.Export != "" {
			sym = fm.Export
			flags |= FlagExport
		}
		if fm.WasmExport != "" {
			sym = fm.WasmExport
			flags |= FlagWasmExport
		}
		if fm.WasmImport != nil {
			linkNS = directive.LinkWasmImport
			linkSym = b.pkg.Intern(fm.WasmImport.Module + "\x1f" + fm.WasmImport.Name)
			flags |= FlagNonBlocking
		}
		if fm.Link != nil {
			linkNS = fm.Link.Namespace
			targetSym := fm.Link.Symbol
			if linkNS == directive.LinkGo && (b.pkg.Name == "main" || b.pkg.Name == "llgo2undertest") && b.pkg.Path != "main" && strings.HasPrefix(targetSym, "main.") {
				targetSym = b.pkg.Path + targetSym[len("main"):]
			}
			linkSym = b.pkg.Intern(targetSym)
			if targetSym != "" {
				sym = targetSym
			}
		}
		builtinOp = fm.BuiltinOp
		isNativeExport := fm.Link != nil && fm.Link.Directive == "go:linkname" &&
			(linkNS == directive.LinkC || linkNS == directive.LinkStdcall) &&
			(flags&FlagHasBody) != 0
		if isNativeExport {
			flags |= FlagExport
		} else if linkNS == directive.LinkC || linkNS == directive.LinkStdcall ||
			linkNS == directive.LinkWasmImport || linkNS == directive.LinkLLVM || builtinOp != directive.BuiltinNone {
			flags &^= FlagHasBody | FlagExportableBody
		}
		if sig != nil && sig.Variadic() && linkNS == directive.LinkC && !isNativeExport {
			flags |= FlagVariadicC
		}
	}

	var fnLine uint32
	if fd != nil {
		fnLine = b.encodePos(fd.Pos())
	} else if fn != nil {
		fnLine = b.encodePos(fn.Pos())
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
		Line:          fnLine,
	})
	return fid
}

func (b *builder) buildFuncBody(fid FuncID, fn *types2.Func, fd *syntax.FuncDecl) {
	sig, _ := fn.Type().(*types2.Signature)
	fb := &funcBuilder{
		b:            b,
		sig:          sig,
		enclosingSym: b.pkg.Str(b.pkg.Funcs[fid].Sym),
		body:         &FuncBody{Func: fid},
		locals:       make(map[*types2.Var]int32),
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
	fb.mutatedOrAddr = computeMutatedOrAddrVars(b.cp.Info, fd.Body)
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
		if (sig == nil || sig.Results().Len() == 0) && fd.Body != nil && fd.Body.Rbrace.IsKnown() &&
			(len(fb.body.Stmts) == 0 || fb.body.Stmts[len(fb.body.Stmts)-1].Kind != StmtReturn) {
			fb.body.Stmts = append(fb.body.Stmts, Stmt{
				Kind: StmtReturn,
				Line: b.encodePos(fd.Body.Rbrace),
			})
		}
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
		b:            b,
		enclosingSym: initSym,
		body:         &FuncBody{Func: fid},
		locals:       make(map[*types2.Var]int32),
		inPkgInit:    true,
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
			line := b.encodePos(vi.expr.Pos())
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
			line := b.encodePos(vi.expr.Pos())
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
		line := b.encodePos(vi.expr.Pos())
		var rhs Expr
		if countASTNodes(vi.expr, 400) >= 400 {
			b.anonSeq++
			subFid := FuncID(len(b.pkg.Funcs))
			subName := fmt.Sprintf("init$v%d", b.anonSeq)
			subSym := b.pkg.Path + "." + subName
			b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
				ID:          subFid,
				Name:        b.pkg.Intern(subName),
				Sym:         b.pkg.Intern(subSym),
				ResultTypes: []TypeID{vTid},
				Flags:       FlagHasBody | FlagNoInline,
				Line:        line,
			})
			subFB := &funcBuilder{
				b:            b,
				enclosingSym: subSym,
				body:         &FuncBody{Func: subFid},
				locals:       make(map[*types2.Var]int32),
				inPkgInit:    true,
			}
			valExpr := subFB.lowerExpr(vi.expr)
			valExpr = subFB.maybeBoxInterface(valExpr, fb.b.cp.Info.Types[vi.expr].Type, vi.v.Type(), line)
			subFB.body.Stmts = []Stmt{{Kind: StmtReturn, Expr: valExpr, Line: line}}
			b.pkg.Bodies[subFid] = subFB.body
			if subFB.hasLoop {
				b.pkg.Funcs[subFid].Flags |= FlagLoopPreempt
			}
			rhs = Expr{Kind: ExprCall, Type: vTid, FuncRef: subFid, Line: line}
		} else {
			rhs = fb.lowerExpr(vi.expr)
			rhs = fb.maybeBoxInterface(rhs, fb.b.cp.Info.Types[vi.expr].Type, vi.v.Type(), line)
		}
		stmts = append(stmts, Stmt{
			Kind:   StmtAssignAddr,
			Target: Expr{Kind: ExprGlobal, Type: vTid, ExtSym: gSym},
			Expr:   rhs,
			Line:   line,
		})
	}
	for idx, id := range initDecls {
		if id.Body == nil {
			continue
		}
		if len(initDecls) <= 16 && !initDeclNeedsOutline(id.Body.List) {
			stmts = append(stmts, fb.lowerStmts(id.Body.List)...)
			continue
		}
		subFid := FuncID(len(b.pkg.Funcs))
		subName := fmt.Sprintf("init$%d", idx)
		subSym := b.pkg.Path + "." + subName
		idLine := b.encodePos(id.Pos())
		b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
			ID:    subFid,
			Name:  b.pkg.Intern(subName),
			Sym:   b.pkg.Intern(subSym),
			Flags: FlagHasBody,
			Line:  idLine,
		})
		subFB := &funcBuilder{
			b:            b,
			enclosingSym: subSym,
			body:         &FuncBody{Func: subFid},
			locals:       make(map[*types2.Var]int32),
			inPkgInit:    true,
			hasLoopDefer: astHasLoopDefer(id.Body.List),
		}
		subFB.body.Stmts = subFB.lowerStmts(id.Body.List)
		b.pkg.Bodies[subFid] = subFB.body
		if subFB.hasLoop {
			b.pkg.Funcs[subFid].Flags |= FlagLoopPreempt
		}
		stmts = append(stmts, Stmt{
			Kind: StmtExpr,
			Expr: Expr{
				Kind:    ExprCall,
				FuncRef: subFid,
				Line:    idLine,
			},
			Line: idLine,
		})
	}
	fb.body.Stmts = stmts
	b.pkg.Bodies[fid] = fb.body
}

// initDeclNeedsOutline returns true if a `func init()` body uses control flow
// (return, defer, or labels/goto) that requires its own function frame rather
// than being inlined into the package's combined init function (where
// demand-driven global init pruning can inspect top-level statements directly).
func initDeclNeedsOutline(list []syntax.Stmt) bool {
	if len(list) > 32 {
		return true
	}
	need := false
	for _, st := range list {
		syntax.Inspect(st, func(n syntax.Node) bool {
			if need || n == nil {
				return false
			}
			switch x := n.(type) {
			case *syntax.FuncLit:
				return false
			case *syntax.ReturnStmt, *syntax.LabeledStmt, *syntax.SelectStmt, *syntax.SendStmt:
				need = true
				return false
			case *syntax.CallStmt:
				if x.Tok == syntax.Defer || x.Tok == syntax.Go {
					need = true
					return false
				}
			case *syntax.BranchStmt:
				if x.Tok == syntax.Goto {
					need = true
					return false
				}
			}
			return true
		})
		if need {
			return true
		}
	}
	return false
}

type rfOuterJump struct {
	tok   syntax.Token
	label StrID
	code  int64
}

type funcBuilder struct {
	b                 *builder
	sig               *types2.Signature
	enclosingSym      string // Enclosing function symbol for Go-style closure names (<fn>.funcN)
	closureSeq        int    // Per-enclosing-function 1-based closure counter
	isClosure         bool   // True when building a FuncLit closure body
	typeSubst         map[*types2.TypeParam]types2.Type // Active type param substitutions when monomorphizing generics
	localTypeSubst    map[*types2.Named]*types2.Named   // Per-instantiation cache for function-local named types referencing type params
	body              *FuncBody
	locals            map[*types2.Var]int32
	captured          map[*types2.Var]int32 // If inside a closure, maps captured outer var -> field idx in env struct
	capturedByVal     map[*types2.Var]bool  // True for read-only captured outer vars stored directly by value in .env
	mutatedOrAddr     map[*types2.Var]bool  // Enclosing function vars mutated after init or address-taken (nil = conservative)
	envLocalIdx       int32                 // LocalIdx of env pointer param (when captured != nil)
	envPtrType        TypeID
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
	rfStateField      int32
	rfExitField       int32
	rfOwnLabel        StrID
	pendingForLabel   StrID
	rfExits           []rfOuterJump
}
