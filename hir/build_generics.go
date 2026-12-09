package hir

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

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
	return substTypeWithMemo(t, m, nil)
}

func typeContainsParam(t types2.Type, m map[*types2.TypeParam]types2.Type, vis map[types2.Type]bool) bool {
	if t == nil || (m != nil && len(m) == 0) || vis[t] {
		return false
	}
	vis[t] = true
	switch x := t.(type) {
	case *types2.TypeParam:
		if m == nil {
			return true
		}
		_, ok := m[x]
		return ok
	case *types2.Alias:
		return typeContainsParam(types2.Unalias(x), m, vis)
	case *types2.Pointer:
		return typeContainsParam(x.Elem(), m, vis)
	case *types2.Slice:
		return typeContainsParam(x.Elem(), m, vis)
	case *types2.Array:
		return typeContainsParam(x.Elem(), m, vis)
	case *types2.Map:
		return typeContainsParam(x.Key(), m, vis) || typeContainsParam(x.Elem(), m, vis)
	case *types2.Chan:
		return typeContainsParam(x.Elem(), m, vis)
	case *types2.Tuple:
		for i := 0; i < x.Len(); i++ {
			if typeContainsParam(x.At(i).Type(), m, vis) {
				return true
			}
		}
		return false
	case *types2.Signature:
		if x.Recv() != nil && typeContainsParam(x.Recv().Type(), m, vis) {
			return true
		}
		return typeContainsParam(x.Params(), m, vis) || typeContainsParam(x.Results(), m, vis)
	case *types2.Struct:
		for i := 0; i < x.NumFields(); i++ {
			if typeContainsParam(x.Field(i).Type(), m, vis) {
				return true
			}
		}
		return false
	case *types2.Interface:
		for i := 0; i < x.NumExplicitMethods(); i++ {
			if typeContainsParam(x.ExplicitMethod(i).Type(), m, vis) {
				return true
			}
		}
		for i := 0; i < x.NumEmbeddeds(); i++ {
			if typeContainsParam(x.EmbeddedType(i), m, vis) {
				return true
			}
		}
		return false
	case *types2.Named:
		if ta := x.TypeArgs(); ta != nil && ta.Len() > 0 {
			for i := 0; i < ta.Len(); i++ {
				if typeContainsParam(ta.At(i), m, vis) {
					return true
				}
			}
			return false
		}
		if x.Obj() != nil && (x.Obj().Pkg() == nil || x.Obj().Parent() != x.Obj().Pkg().Scope()) {
			return typeContainsParam(x.Underlying(), m, vis)
		}
		return false
	default:
		return false
	}
}

func substTypeWithMemo(t types2.Type, m map[*types2.TypeParam]types2.Type, memo map[*types2.Named]*types2.Named) types2.Type {
	if t == nil || len(m) == 0 {
		return t
	}
	switch x := t.(type) {
	case *types2.TypeParam:
		if rep, ok := m[x]; ok {
			return rep
		}
		return x
	case *types2.Alias:
		u := types2.Unalias(x)
		nu := substTypeWithMemo(u, m, memo)
		if nu == u {
			return x
		}
		return nu
	case *types2.Pointer:
		elem := substTypeWithMemo(x.Elem(), m, memo)
		if elem == x.Elem() {
			return x
		}
		return types2.NewPointer(elem)
	case *types2.Slice:
		elem := substTypeWithMemo(x.Elem(), m, memo)
		if elem == x.Elem() {
			return x
		}
		return types2.NewSlice(elem)
	case *types2.Array:
		elem := substTypeWithMemo(x.Elem(), m, memo)
		if elem == x.Elem() {
			return x
		}
		return types2.NewArray(elem, x.Len())
	case *types2.Map:
		k := substTypeWithMemo(x.Key(), m, memo)
		v := substTypeWithMemo(x.Elem(), m, memo)
		if k == x.Key() && v == x.Elem() {
			return x
		}
		return types2.NewMap(k, v)
	case *types2.Chan:
		elem := substTypeWithMemo(x.Elem(), m, memo)
		if elem == x.Elem() {
			return x
		}
		return types2.NewChan(x.Dir(), elem)
	case *types2.Tuple:
		changed := false
		vars := make([]*types2.Var, x.Len())
		for i := 0; i < x.Len(); i++ {
			v := x.At(i)
			nt := substTypeWithMemo(v.Type(), m, memo)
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
			nt := substTypeWithMemo(x.Recv().Type(), m, memo)
			if nt != x.Recv().Type() {
				changed = true
				recv = types2.NewVar(x.Recv().Pos(), x.Recv().Pkg(), x.Recv().Name(), nt)
			} else {
				recv = x.Recv()
			}
		}
		pTup := substTypeWithMemo(x.Params(), m, memo).(*types2.Tuple)
		rTup := substTypeWithMemo(x.Results(), m, memo).(*types2.Tuple)
		if !changed && pTup == x.Params() && rTup == x.Results() {
			return x
		}
		return types2.NewSignatureType(recv, nil, nil, pTup, rTup, x.Variadic())
	case *types2.Struct:
		changed := false
		fields := make([]*types2.Var, x.NumFields())
		tags := make([]string, x.NumFields())
		for i := 0; i < x.NumFields(); i++ {
			f := x.Field(i)
			tags[i] = x.Tag(i)
			nt := substTypeWithMemo(f.Type(), m, memo)
			if nt != f.Type() {
				changed = true
				fields[i] = types2.NewField(f.Pos(), f.Pkg(), f.Name(), nt, f.Embedded())
			} else {
				fields[i] = f
			}
		}
		if !changed {
			return x
		}
		return types2.NewStruct(fields, tags)
	case *types2.Interface:
		if !typeContainsParam(x, m, make(map[types2.Type]bool)) {
			return x
		}
		changed := false
		methods := make([]*types2.Func, x.NumExplicitMethods())
		for i := 0; i < x.NumExplicitMethods(); i++ {
			fn := x.ExplicitMethod(i)
			if sig, ok := fn.Type().(*types2.Signature); ok {
				pTup := substTypeWithMemo(sig.Params(), m, memo).(*types2.Tuple)
				rTup := substTypeWithMemo(sig.Results(), m, memo).(*types2.Tuple)
				if pTup != sig.Params() || rTup != sig.Results() {
					changed = true
					nsig := types2.NewSignatureType(nil, nil, nil, pTup, rTup, sig.Variadic())
					methods[i] = types2.NewFunc(fn.Pos(), fn.Pkg(), fn.Name(), nsig)
					continue
				}
			}
			methods[i] = fn
		}
		embeddeds := make([]types2.Type, x.NumEmbeddeds())
		for i := 0; i < x.NumEmbeddeds(); i++ {
			et := x.EmbeddedType(i)
			nt := substTypeWithMemo(et, m, memo)
			if nt != et {
				changed = true
			}
			embeddeds[i] = nt
		}
		if !changed {
			return x
		}
		return types2.NewInterfaceType(methods, embeddeds)
	case *types2.Named:
		ta := x.TypeArgs()
		if ta != nil && ta.Len() > 0 {
			changed := false
			newArgs := make([]types2.Type, ta.Len())
			for i := 0; i < ta.Len(); i++ {
				nt := substTypeWithMemo(ta.At(i), m, memo)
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
			return x
		}
		// Function-local named types inside generic functions (e.g. `type result struct { res T; err error }`)
		// have no TypeArgs of their own, yet their underlying type references enclosing TypeParams.
		if x.Obj() != nil && (x.Obj().Pkg() == nil || x.Obj().Parent() != x.Obj().Pkg().Scope()) {
			if memo != nil {
				if cached, ok := memo[x]; ok {
					return cached
				}
			}
			if typeContainsParam(x.Underlying(), m, make(map[types2.Type]bool)) {
				if memo == nil {
					memo = make(map[*types2.Named]*types2.Named)
				}
				nn := types2.NewNamed(x.Obj(), nil, nil)
				memo[x] = nn
				nn.SetUnderlying(substTypeWithMemo(x.Underlying(), m, memo))
				return nn
			}
		}
		return x
	default:
		return t
	}
}

// unaliasTypeDeep strips Go 1.22+ *types2.Alias wrappers (including function-local
// type aliases like `type F = float32` vs `type F = float64` in Go 1.27 strconv)
// so generic monomorphization keys and substitutions never collide on alias names.
func unaliasTypeDeep(t types2.Type) types2.Type {
	if t == nil {
		return nil
	}
	t = types2.Unalias(t)
	switch x := t.(type) {
	case *types2.Pointer:
		e := unaliasTypeDeep(x.Elem())
		if e != x.Elem() {
			return types2.NewPointer(e)
		}
	case *types2.Slice:
		e := unaliasTypeDeep(x.Elem())
		if e != x.Elem() {
			return types2.NewSlice(e)
		}
	case *types2.Array:
		e := unaliasTypeDeep(x.Elem())
		if e != x.Elem() {
			return types2.NewArray(e, x.Len())
		}
	case *types2.Map:
		k := unaliasTypeDeep(x.Key())
		v := unaliasTypeDeep(x.Elem())
		if k != x.Key() || v != x.Elem() {
			return types2.NewMap(k, v)
		}
	case *types2.Chan:
		e := unaliasTypeDeep(x.Elem())
		if e != x.Elem() {
			return types2.NewChan(x.Dir(), e)
		}
	}
	return t
}

// instantiateGenericFunc lazily monomorphizes a generic function or generic-type
// method for the given concrete typeArgs, deduplicating by canonical symbol key.
func (b *builder) instantiateGenericFunc(origFn *types2.Func, fd *syntax.FuncDecl, typeArgs []types2.Type) FuncID {
	argNames := make([]string, len(typeArgs))
	cleanArgs := make([]types2.Type, len(typeArgs))
	for i, ta := range typeArgs {
		u := unaliasTypeDeep(ta)
		cleanArgs[i] = u
		argNames[i] = canonicalTypeKey(u)
	}
	typeArgs = cleanArgs
	baseSym := FuncSymbol(origFn)
	monoSym := fmt.Sprintf("%s[%s]", baseSym, strings.Join(argNames, ","))
	if existing, ok := b.monoMap[monoSym]; ok {
		return existing
	}

	origSig, _ := origFn.Type().(*types2.Signature)
	tparamMap := make(map[*types2.TypeParam]types2.Type)
	if origSig != nil {
		argIdx := 0
		if origSig.RecvTypeParams() != nil && origSig.RecvTypeParams().Len() > 0 {
			for i := 0; i < origSig.RecvTypeParams().Len() && argIdx < len(typeArgs); i++ {
				tparamMap[origSig.RecvTypeParams().At(i)] = typeArgs[argIdx]
				argIdx++
			}
		}
		if origSig.TypeParams() != nil && origSig.TypeParams().Len() > 0 {
			for i := 0; i < origSig.TypeParams().Len() && argIdx < len(typeArgs); i++ {
				tparamMap[origSig.TypeParams().At(i)] = typeArgs[argIdx]
				argIdx++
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

	var genLine uint32
	if fd != nil {
		genLine = b.encodePos(fd.Pos())
	}
	genFlags := FlagHasBody | FlagExportableBody
	metaCP := b.cp
	if dcp, ok := b.genericCP[origFn]; ok && dcp != nil {
		metaCP = dcp
	}
	var genLinkNS directive.LinkNamespace
	var genLinkSym StrID
	var genBuiltinOp directive.BuiltinOp
	genSym := monoSym
	if metaCP != nil && metaCP.Meta != nil {
		if fm := metaCP.Meta.FuncByObj[origFn]; fm != nil {
			if fm.NoInline {
				genFlags |= FlagNoInline
			}
			if fm.NoSplit {
				genFlags |= FlagNoSplit
			}
			if fm.NoEscape {
				genFlags |= FlagNoEscape
			}
			if fm.UintptrEscape {
				genFlags |= FlagUintptrEscapes
			}
			if fm.NoInterface {
				genFlags |= FlagNoInterface
			}
			if fm.NonBlocking {
				genFlags |= FlagNonBlocking
			}
			if fm.Link != nil {
				genLinkNS = fm.Link.Namespace
				ts := fm.Link.Symbol
				if genLinkNS == directive.LinkPy && ts != "" && !strings.HasPrefix(ts, "__llgo_py.") {
					if metaCP.Meta.Pkg.Kind == directive.PkgPyModule && metaCP.Meta.Pkg.KindArg != "" && !strings.Contains(ts, ".") {
						ts = "__llgo_py." + metaCP.Meta.Pkg.KindArg + "." + ts
					} else {
						ts = "__llgo_py." + ts
					}
				}
				genLinkSym = b.pkg.Intern(ts)
				if ts != "" {
					genSym = ts
				}
			}
			genBuiltinOp = fm.BuiltinOp
			if concSig != nil && concSig.Variadic() &&
				(genLinkNS == directive.LinkC || genLinkNS == directive.LinkPy ||
					genBuiltinOp == directive.BuiltinPyList || genBuiltinOp == directive.BuiltinPyTuple || genBuiltinOp == directive.BuiltinString) {
				genFlags |= FlagVariadicC
			}
		}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:            fid,
		Name:          b.pkg.Intern(monoSym),
		Sym:           b.pkg.Intern(genSym),
		SigType:       b.internType(concSig),
		ParamNames:    pNames,
		ParamTypes:    pTypes,
		ResultTypes:   rTypes,
		Flags:         genFlags,
		LinkNamespace: genLinkNS,
		LinkSymbol:    genLinkSym,
		BuiltinOp:     genBuiltinOp,
		Line:          genLine,
	})

	// Lower instantiated body with active typeParam substitution map!
	// Temporarily switch b.cp and generic local-type scope when instantiating!
	savedCP := b.cp
	savedGenScope := b.curGenericScope
	savedGenTypeArgs := b.curGenericTypeArgs
	savedGenInstID := b.curGenericInstID
	if dcp, ok := b.genericCP[origFn]; ok && dcp != nil {
		b.cp = dcp
	}
	b.genericInstSeq++
	b.curGenericScope = origFn.Scope()
	b.curGenericTypeArgs = typeArgs
	b.curGenericInstID = b.genericInstSeq
	fb := &funcBuilder{
		b:              b,
		sig:            concSig,
		typeSubst:      tparamMap,
		localTypeSubst: make(map[*types2.Named]*types2.Named),
		body:           &FuncBody{Func: fid},
		locals:         make(map[*types2.Var]int32),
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
			if rv.Name() != "" {
				idx := fb.addLocal(rv, false)
				fb.body.Locals[idx].IsResult = true
				fb.namedResults = append(fb.namedResults, idx)
			}
		}
	}
	if origFn.Pkg() != nil && origFn.Pkg().Path() == "internal/abi" && origFn.Name() == "EscapeNonString" {
		// Go 1.24+ compiler escape-analysis intrinsic; llgo2 stacks do not move,
		// so EscapeNonString[T] is a no-op (replaces GOROOT's panic("intrinsic")).
	} else if fd != nil && fd.Body != nil {
		fb.mutatedOrAddr = computeMutatedOrAddrVars(b.cp.Info, fd.Body)
		fb.hasLoopDefer = astHasLoopDefer(fd.Body.List)
		fb.body.Stmts = fb.lowerStmts(fd.Body.List)
	}
	b.cp = savedCP
	b.curGenericScope = savedGenScope
	b.curGenericTypeArgs = savedGenTypeArgs
	b.curGenericInstID = savedGenInstID
	b.pkg.Bodies[fid] = fb.body
	if fb.hasLoop {
		b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}
	b.pkg.Funcs[fid].InlineCost = uint16(fb.cost)
	return fid
}

// lowerSwitch lowers value switch, tagless switch, and type switch (`switch v := x.(type)`)
// into structured if/else chains cleanly compatible with both Plain and Async coroutines.
