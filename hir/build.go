package hir

import (
	"go/constant"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/frontend"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

// Build constructs a Unified HIR Package directly from a CheckedPackage
// (syntax + types2 + FrontMeta + *layout.Context), bypassing x/tools/go/ssa.
func Build(cp *frontend.CheckedPackage) *Package {
	b := &builder{
		cp:      cp,
		pkg:     NewPackage(cp.Pkg.Path(), cp.Pkg.Name(), cp.GoVersion, cp.Target.Fingerprint()),
		typeMap: make(map[types2.Type]TypeID),
		funcMap: make(map[*types2.Func]FuncID),
	}
	b.pkg.PkgKind = cp.Meta.Pkg.Kind
	b.pkg.PkgArg = cp.Meta.Pkg.KindArg

	// Pass 1: Register all package-level function declarations & summaries.
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			fd, ok := decl.(*syntax.FuncDecl)
			if !ok {
				continue
			}
			fn, _ := cp.Info.Defs[fd.Name].(*types2.Func)
			if fn == nil {
				continue
			}
			b.registerFunc(fn, fd)
		}
	}

	// Pass 2: Lower function bodies directly into compact typed HIR.
	for _, f := range cp.Files {
		for _, decl := range f.DeclList {
			fd, ok := decl.(*syntax.FuncDecl)
			if !ok || fd.Body == nil {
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
	return b.pkg
}

type builder struct {
	cp      *frontend.CheckedPackage
	pkg     *Package
	typeMap map[types2.Type]TypeID
	funcMap map[*types2.Func]FuncID
}

func (b *builder) internType(t types2.Type) TypeID {
	if t == nil {
		return 0
	}
	if id, ok := b.typeMap[t]; ok {
		return id
	}
	// Reserve slot first to handle recursive named types cleanly.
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
			if linkNS == directive.LinkC && sig != nil && sig.Variadic() {
				flags |= FlagVariadicC
			}
		}
		builtinOp = fm.BuiltinOp
	}

	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:            fid,
		Name:          b.pkg.Intern(fn.Name()),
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
		for i := 0; i < sig.Params().Len(); i++ {
			v := sig.Params().At(i)
			fb.addLocal(v, true)
		}
	}
	fb.body.Stmts = fb.lowerStmts(fd.Body.List)
	b.pkg.Bodies[fid] = fb.body
	// Record simple inline cost & loop preemption summary flag.
	if fb.hasLoop && (b.pkg.Funcs[fid].Flags&FlagNoSplit) == 0 {
		b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}
	b.pkg.Funcs[fid].InlineCost = uint16(fb.cost)
}

type funcBuilder struct {
	b       *builder
	body    *FuncBody
	locals  map[*types2.Var]int32
	hasLoop bool
	cost    int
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
			}
			out = append(out, Stmt{Kind: StmtReturn, Expr: ret, Line: uint32(s.Pos().Line())})

		case *syntax.AssignStmt:
			if name, ok := s.Lhs.(*syntax.Name); ok {
				if name.Value == "_" {
					out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.Rhs), Line: uint32(s.Pos().Line())})
					continue
				}
				if v, ok := fb.objOf(name).(*types2.Var); ok {
					idx := fb.addLocal(v, false)
					rhs := fb.lowerExpr(s.Rhs)
					if s.Op != 0 && s.Op != syntax.Def {
						rhs = Expr{
							Kind: ExprBinary,
							Type: rhs.Type,
							Op:   mapBinOp(s.Op),
							Args: []Expr{{Kind: ExprLocal, Type: fb.b.internType(v.Type()), LocalIdx: idx}, rhs},
							Line: uint32(s.Pos().Line()),
						}
					}
					out = append(out, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: rhs, Line: uint32(s.Pos().Line())})
				}
			}

		case *syntax.DeclStmt:
			for _, d := range s.DeclList {
				if vd, ok := d.(*syntax.VarDecl); ok {
					for i, name := range vd.NameList {
						if v, ok := fb.b.cp.Info.Defs[name].(*types2.Var); ok {
							idx := fb.addLocal(v, false)
							var initExpr Expr
							if vd.Values != nil && i == 0 {
								initExpr = fb.lowerExpr(vd.Values)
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
			if s.Init != nil {
				out = append(out, fb.lowerStmts([]syntax.Stmt{s.Init})...)
			}
			fs := Stmt{
				Kind: StmtFor,
				Body: fb.lowerStmts(s.Body.List),
				Line: uint32(s.Pos().Line()),
			}
			if s.Cond != nil {
				fs.Cond = fb.lowerExpr(s.Cond)
			}
			if s.Post != nil {
				fs.Post = fb.lowerStmts([]syntax.Stmt{s.Post})
			}
			out = append(out, fs)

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

func (fb *funcBuilder) lowerExpr(e syntax.Expr) Expr {
	if e == nil {
		return Expr{}
	}
	fb.cost++
	tv := fb.b.cp.Info.Types[e]
	tid := fb.b.internType(tv.Type)
	line := uint32(e.Pos().Line())

	// Constant folding straight from types2.
	if tv.Value != nil {
		switch tv.Value.Kind() {
		case constant.Int:
			if v, ok := constant.Int64Val(tv.Value); ok {
				return Expr{Kind: ExprConstInt, Type: tid, IntVal: v, Line: line}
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
			return Expr{Kind: ExprGlobal, Type: tid, StrVal: fb.b.pkg.Intern(v.Name()), Line: line}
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
		return Expr{
			Kind: ExprUnary,
			Type: tid,
			Op:   mapBinOp(x.Op),
			Args: []Expr{fb.lowerExpr(x.X)},
			Line: line,
		}
	case *syntax.CallExpr:
		args := make([]Expr, len(x.ArgList))
		for i, a := range x.ArgList {
			args[i] = fb.lowerExpr(a)
		}
		if name, ok := x.Fun.(*syntax.Name); ok {
			if obj := fb.objOf(name); obj != nil {
				if bi, ok := obj.(*types2.Builtin); ok && (bi.Name() == "println" || bi.Name() == "print") {
					return Expr{Kind: ExprPrintln, Type: tid, BoolVal: bi.Name() == "println", Args: args, Line: line}
				}
				if fn, ok := obj.(*types2.Func); ok {
					if fid, ok := fb.b.funcMap[fn]; ok {
						fsum := fb.b.pkg.Funcs[fid]
						if fsum.BuiltinOp != directive.BuiltinNone {
							return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: fsum.BuiltinOp, Args: args, Line: line}
						}
						if fsum.LinkNamespace == directive.LinkC || fsum.LinkNamespace == directive.LinkStdcall {
							return Expr{Kind: ExprForeignCall, Type: tid, FuncRef: fid, Args: args, Line: line}
						}
						return Expr{Kind: ExprCall, Type: tid, FuncRef: fid, Args: args, Line: line}
					}
				}
			}
		}
		// Handle type conversions such as int64(x), float64(x), int32(x).
		if tvFun := fb.b.cp.Info.Types[x.Fun]; tvFun.IsType() && len(args) == 1 {
			return Expr{Kind: ExprConvert, Type: tid, Args: args, Line: line}
		}
		return Expr{Kind: ExprCall, Type: tid, Args: args, Line: line}
	case *syntax.IndexExpr:
		return Expr{Kind: ExprIndex, Type: tid, Args: []Expr{fb.lowerExpr(x.X), fb.lowerExpr(x.Index)}, Line: line}
	}
	return Expr{Kind: ExprInvalid, Type: tid, Line: line}
}

func (fb *funcBuilder) objOf(n *syntax.Name) types2.Object {
	if obj := fb.b.cp.Info.Uses[n]; obj != nil {
		return obj
	}
	return fb.b.cp.Info.Defs[n]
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
