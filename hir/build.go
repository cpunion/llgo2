package hir

import (
	"fmt"
	"go/constant"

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
	b := &builder{
		cp:        cp,
		deps:      deps,
		pkg:       NewPackage(cp.Pkg.Path(), cp.Pkg.Name(), cp.GoVersion, cp.Target.Fingerprint()),
		typeMap:   make(map[types2.Type]TypeID),
		funcMap:   make(map[*types2.Func]FuncID),
		globalMap: make(map[*types2.Var]GlobalID),
		extMap:    make(map[string]bool),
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
				for i, name := range d.NameList {
					if name.Value == "_" {
						continue
					}
					v, _ := cp.Info.Defs[name].(*types2.Var)
					if v == nil {
						continue
					}
					gid := b.registerGlobal(v)
					if d.Values != nil && i == 0 {
						varInitStmts = append(varInitStmts, varInitItem{v: v, gid: gid, expr: d.Values})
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
				b.registerFunc(fn, d)
			}
		}
	}

	// Pass 2: Lower function and method bodies into compact typed HIR.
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
	v    *types2.Var
	gid  GlobalID
	expr syntax.Expr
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
	cp        *frontend.CheckedPackage
	deps      map[string]*Package
	pkg       *Package
	typeMap   map[types2.Type]TypeID
	funcMap   map[*types2.Func]FuncID
	globalMap map[*types2.Var]GlobalID
	extMap    map[string]bool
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

func (b *builder) recordExternalFunc(fn *types2.Func) StrID {
	sym := FuncSymbol(fn)
	var linkNS directive.LinkNamespace
	var flags SummaryFlags
	if fn.Pkg() != nil && b.deps != nil {
		if dp, ok := b.deps[fn.Pkg().Path()]; ok && dp != nil {
			for i := range dp.Funcs {
				fs := &dp.Funcs[i]
				if dp.Str(fs.Name) == fn.Name() {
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
		td.Name = b.pkg.Intern(named.Obj().Name())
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
				Name:   b.pkg.Intern(f.Name()),
				Type:   b.internType(f.Type()),
				Offset: off,
			}
		}
	case *types2.Interface:
		td.Kind = TypeInterface
	case *types2.Signature:
		td.Kind = TypeSignature
	case *types2.Map:
		td.Kind = TypeMap
	case *types2.Chan:
		td.Kind = TypeChan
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
	fb := &funcBuilder{
		b:      b,
		body:   &FuncBody{Func: fid},
		locals: make(map[*types2.Var]int32),
	}
	if sig, ok := fn.Type().(*types2.Signature); ok {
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
		b:      b,
		body:   &FuncBody{Func: fid},
		locals: make(map[*types2.Var]int32),
	}
	var stmts []Stmt
	for _, vi := range varInits {
		gSym := b.pkg.Globals[vi.gid].Sym
		stmts = append(stmts, Stmt{
			Kind:   StmtAssignAddr,
			Target: Expr{Kind: ExprGlobal, Type: b.internType(vi.v.Type()), ExtSym: gSym},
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
	body         *FuncBody
	locals       map[*types2.Var]int32
	namedResults []int32
	hasLoop      bool
	cost         int
}

func (fb *funcBuilder) addLocal(v *types2.Var, isParam bool) int32 {
	if idx, ok := fb.locals[v]; ok {
		return idx
	}
	idx := int32(len(fb.body.Locals))
	fb.locals[v] = idx
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name:    fb.b.pkg.Intern(v.Name()),
		Type:    fb.b.internType(v.Type()),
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
			var ret Expr
			if s.Results != nil {
				ret = fb.lowerExpr(s.Results)
			} else if len(fb.namedResults) == 1 {
				idx := fb.namedResults[0]
				ret = Expr{Kind: ExprLocal, Type: fb.body.Locals[idx].Type, LocalIdx: idx, Line: uint32(s.Pos().Line())}
			}
			out = append(out, Stmt{Kind: StmtReturn, Expr: ret, Line: uint32(s.Pos().Line())})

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
			// Handle multi-LHS assignments (e.g. a, b := 1, 2 or _, rem := Div64(...)).
			if lhsList, ok := s.Lhs.(*syntax.ListExpr); ok {
				if rhsList, ok := s.Rhs.(*syntax.ListExpr); ok && len(lhsList.ElemList) == len(rhsList.ElemList) {
					for i := range lhsList.ElemList {
						out = append(out, fb.assignTo(lhsList.ElemList[i], fb.lowerExpr(rhsList.ElemList[i]), line))
					}
					continue
				}
				// Multi-return RHS (e.g. _, rem := f()): register all local LHS vars and evaluate RHS.
				for _, le := range lhsList.ElemList {
					if ln, ok := le.(*syntax.Name); ok && ln.Value != "_" {
						if v, ok := fb.objOf(ln).(*types2.Var); ok {
							fb.addLocal(v, false)
						}
					}
				}
				out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.Rhs), Line: line})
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
			}
			out = append(out, fb.assignTo(s.Lhs, rhs, line))

		case *syntax.DeclStmt:
			for _, d := range s.DeclList {
				if vd, ok := d.(*syntax.VarDecl); ok {
					for i, name := range vd.NameList {
						if name.Value == "_" {
							continue
						}
						if v, ok := fb.b.cp.Info.Defs[name].(*types2.Var); ok {
							idx := fb.addLocal(v, false)
							var initExpr Expr
							if vd.Values != nil {
								if vl, ok := vd.Values.(*syntax.ListExpr); ok && i < len(vl.ElemList) {
									initExpr = fb.lowerExpr(vl.ElemList[i])
								} else if i == 0 {
									initExpr = fb.lowerExpr(vd.Values)
								}
							}
							out = append(out, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: initExpr, Line: uint32(vd.Pos().Line())})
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
			// Go 1.22+ range over int: `for i := range N { ... }` or `for range N { ... }`.
			if rc, ok := s.Init.(*syntax.RangeClause); ok {
				out = append(out, fb.lowerRangeInt(rc, s.Body.List, line)...)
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

		case *syntax.BranchStmt:
			if s.Tok == syntax.Break {
				out = append(out, Stmt{Kind: StmtBreak, Line: uint32(s.Pos().Line())})
			} else if s.Tok == syntax.Continue {
				out = append(out, Stmt{Kind: StmtContinue, Line: uint32(s.Pos().Line())})
			}

		case *syntax.ExprStmt:
			out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.X), Line: uint32(s.Pos().Line())})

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
	tid := fb.b.internType(tv.Type)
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

	case *syntax.SelectorExpr:
		// Package-qualified variable (e.g. otherpkg.GlobalVar).
		if sel := fb.b.cp.Info.Selections[x]; sel != nil {
			base := fb.lowerExpr(x.X)
			if sel.Kind() == types2.FieldVal && len(sel.Index()) > 0 {
				return Expr{
					Kind:     ExprField,
					Type:     tid,
					FieldIdx: int32(sel.Index()[0]),
					Args:     []Expr{base},
					Line:     line,
				}
			}
		} else if obj := fb.b.cp.Info.Uses[x.Sel]; obj != nil {
			if v, ok := obj.(*types2.Var); ok {
				symID := fb.b.recordExternalGlobal(v)
				return Expr{Kind: ExprGlobal, Type: tid, ExtSym: symID, Line: line}
			}
		}

	case *syntax.Operation:
		if x.Y != nil {
			return Expr{
				Kind: ExprBinary,
				Type: tid,
				Op:   mapBinOp(x.Op),
				Args: []Expr{fb.lowerExpr(x.X), fb.lowerExpr(x.Y)},
				Line: line,
			}
		}
		switch x.Op {
		case syntax.And: // &x
			return Expr{Kind: ExprAddr, Type: tid, Args: []Expr{fb.lowerExpr(x.X)}, Line: line}
		case syntax.Mul: // *p
			return Expr{Kind: ExprDeref, Type: tid, Args: []Expr{fb.lowerExpr(x.X)}, Line: line}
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
		st, _ := tv.Type.Underlying().(*types2.Struct)
		if st != nil {
			args := make([]Expr, 0, len(x.ElemList))
			fidxs := make([]int32, 0, len(x.ElemList))
			for i, elt := range x.ElemList {
				if kv, ok := elt.(*syntax.KeyValueExpr); ok {
					if kn, ok := kv.Key.(*syntax.Name); ok {
						fi := findStructField(st, kn.Value)
						if fi >= 0 {
							fidxs = append(fidxs, int32(fi))
							args = append(args, fb.lowerExpr(kv.Value))
						}
					}
				} else {
					fidxs = append(fidxs, int32(i))
					args = append(args, fb.lowerExpr(elt))
				}
			}
			return Expr{Kind: ExprComposite, Type: tid, Args: args, FieldInits: fidxs, Line: line}
		}

	case *syntax.CallExpr:
		// Builtin new(T) or Go 1.26 new(expr).
		if name, ok := x.Fun.(*syntax.Name); ok {
			if bi, ok := fb.objOf(name).(*types2.Builtin); ok {
				switch bi.Name() {
				case "println", "print":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprPrintln, Type: tid, BoolVal: bi.Name() == "println", Args: args, Line: line}
				case "len":
					args := fb.lowerExprs(x.ArgList)
					return Expr{Kind: ExprLen, Type: tid, Args: args, Line: line}
				case "new":
					var initArgs []Expr
					if len(x.ArgList) == 1 {
						if atv := fb.b.cp.Info.Types[x.ArgList[0]]; !atv.IsType() {
							initArgs = []Expr{fb.lowerExpr(x.ArgList[0])}
						}
					}
					return Expr{Kind: ExprNew, Type: tid, Args: initArgs, Line: line}
				}
			}
		}
		// Type conversion T(x).
		if tvFun := fb.b.cp.Info.Types[x.Fun]; tvFun.IsType() && len(x.ArgList) == 1 {
			return Expr{Kind: ExprConvert, Type: tid, Args: []Expr{fb.lowerExpr(x.ArgList[0])}, Line: line}
		}

		args := fb.lowerExprs(x.ArgList)

		// Direct same-package function call.
		if name, ok := x.Fun.(*syntax.Name); ok {
			if fn, ok := fb.objOf(name).(*types2.Func); ok {
				if fid, ok := fb.b.funcMap[fn]; ok {
					return fb.makeLocalFuncCall(fid, tid, args, line)
				}
			}
		}

		// Selector call: cross-package function (pkg.Fn) OR method call (x.Method).
		if selExpr, ok := x.Fun.(*syntax.SelectorExpr); ok {
			if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && sel.Kind() == types2.MethodVal {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					recv := fb.lowerExpr(selExpr.X)
					sig, _ := fn.Type().(*types2.Signature)
					// Auto-take address when calling pointer-receiver method on addressable value.
					if sig != nil && sig.Recv() != nil {
						if _, wantPtr := sig.Recv().Type().(*types2.Pointer); wantPtr {
							if _, havePtr := fb.b.cp.Info.Types[selExpr.X].Type.Underlying().(*types2.Pointer); !havePtr {
								recv = Expr{Kind: ExprAddr, Type: fb.b.internType(sig.Recv().Type()), Args: []Expr{recv}, Line: line}
							}
						} else if _, havePtr := fb.b.cp.Info.Types[selExpr.X].Type.Underlying().(*types2.Pointer); havePtr {
							recv = Expr{Kind: ExprDeref, Type: fb.b.internType(sig.Recv().Type()), Args: []Expr{recv}, Line: line}
						}
					}
					fullArgs := append([]Expr{recv}, args...)
					if fid, ok := fb.b.funcMap[fn]; ok {
						return fb.makeLocalFuncCall(fid, tid, fullArgs, line)
					}
					symID := fb.b.recordExternalFunc(fn)
					return Expr{Kind: ExprExtCall, Type: tid, ExtSym: symID, Args: fullArgs, Line: line}
				}
			} else if fn, ok := fb.b.cp.Info.Uses[selExpr.Sel].(*types2.Func); ok {
				symID := fb.b.recordExternalFunc(fn)
				return Expr{Kind: ExprExtCall, Type: tid, ExtSym: symID, Args: args, Line: line}
			}
		}

		return Expr{Kind: ExprCall, Type: tid, Args: args, Line: line}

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
	case types2.String, types2.UntypedString:
		return TypeString
	case types2.UnsafePointer:
		return TypeUnsafePtr
	default:
		return TypeInvalid
	}
}
