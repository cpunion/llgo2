package hir

import (
	"go/constant"
	"math"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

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
		// If the resolved Go type is float or complex, even an integer constant
		// (e.g. generic T(math.MaxUint64) instantiated with T=float64) must lower
		// as a float/complex constant via Float64Val instead of int64(-1).
		if bt, ok := resT.Underlying().(*types2.Basic); ok {
			if bt.Info()&types2.IsFloat != 0 && (tv.Value.Kind() == constant.Int || tv.Value.Kind() == constant.Float) {
				v, _ := constant.Float64Val(tv.Value)
				return Expr{Kind: ExprConstFloat, Type: tid, FloatVal: v, Line: line}
			}
			if bt.Info()&types2.IsComplex != 0 && (tv.Value.Kind() == constant.Int || tv.Value.Kind() == constant.Float || tv.Value.Kind() == constant.Complex) {
				re, _ := constant.Float64Val(constant.Real(tv.Value))
				im, _ := constant.Float64Val(constant.Imag(tv.Value))
				return Expr{Kind: ExprConstComplex, Type: tid, FloatVal: re, IntVal: int64(math.Float64bits(im)), Line: line}
			}
		}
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
			isPkgGlobal := v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
			if !isPkgGlobal {
				idx := fb.addLocal(v, false)
				return Expr{Kind: ExprLocal, Type: tid, LocalIdx: idx, Line: line}
			}
			if v.Pkg() != fb.b.cp.Pkg {
				symID := fb.b.recordExternalGlobal(v)
				return Expr{Kind: ExprGlobal, Type: tid, ExtSym: symID, Line: line}
			}
			sym := GlobalSymbol(v)
			if gid, ok := fb.b.globalMap[v]; ok {
				sym = fb.b.pkg.Str(fb.b.pkg.Globals[gid].Sym)
			}
			return Expr{Kind: ExprGlobal, Type: tid, ExtSym: fb.b.pkg.Intern(sym), Line: line}
		}
		if fn, ok := fb.objOf(x).(*types2.Func); ok {
			if inst, isInst := fb.b.cp.Info.Instances[x]; isInst {
				origFn := fn.Origin()
				if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
					targs := make([]types2.Type, inst.TypeArgs.Len())
					for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
						targs[ti] = fb.resolveType(inst.TypeArgs.At(ti))
					}
					monoFID := fb.b.instantiateGenericFunc(origFn, fd, targs)
					thunkFID := fb.b.getOrCreateLocalFuncValueThunk(monoFID)
					return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
				}
			}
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
					recvT := fb.resolveType(sel.Recv())
					thunkFID := fb.b.getOrCreateMethodExprThunk(fn, recvT, sel.Index())
					return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
				}
			}
			if sel.Kind() == types2.MethodVal {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					baseT := fb.resolveType(fb.b.cp.Info.Types[x.X].Type)
					recvExpr := base
					recvT := baseT
					if len(sel.Index()) > 1 {
						prefix := sel.Index()[:len(sel.Index())-1]
						recvExpr = fb.walkFieldChain(base, baseT, prefix, line)
						recvT = walkFieldChainType(baseT, prefix)
					}
					if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
						wantPtr := false
						if _, isPtr := sig.Recv().Type().(*types2.Pointer); isPtr {
							wantPtr = true
						}
						if wantPtr && fb.b.pkg.Types[recvExpr.Type].Kind != TypePointer {
							fb.markAddrEscapes(recvExpr)
							recvExpr = Expr{Kind: ExprAddr, Type: fb.b.internPointerTo(recvExpr.Type), Args: []Expr{recvExpr}, Line: line}
						} else if !wantPtr && fb.b.pkg.Types[recvExpr.Type].Kind == TypePointer {
							recvExpr = Expr{Kind: ExprDeref, Type: fb.b.pkg.Types[recvExpr.Type].Elem, Args: []Expr{recvExpr}, Line: line}
						}
					}
					thunkFID, envStructTid := fb.b.getOrCreateBoundMethodThunk(fn, recvT, recvExpr.Type)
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
				if inst, isInst := fb.b.cp.Info.Instances[x.Sel]; isInst {
					origFn := fn.Origin()
					if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
						targs := make([]types2.Type, inst.TypeArgs.Len())
						for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
							targs[ti] = fb.resolveType(inst.TypeArgs.At(ti))
						}
						monoFID := fb.b.instantiateGenericFunc(origFn, fd, targs)
						thunkFID := fb.b.getOrCreateLocalFuncValueThunk(monoFID)
						return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
					}
				}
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
			if x.Op == syntax.AndNot {
				return Expr{
					Kind: ExprBinary,
					Type: tid,
					Op:   BinAnd,
					Args: []Expr{
						lhs,
						{Kind: ExprUnary, Type: rhs.Type, Op: BinXor, Args: []Expr{rhs}, Line: line},
					},
					Line: line,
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
			inner := fb.lowerExpr(x.X)
			fb.markAddrEscapes(inner)
			return Expr{Kind: ExprAddr, Type: tid, Args: []Expr{inner}, Line: line}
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
		return fb.lowerCompositeLit(x, resT, tid, line)

	case *syntax.SliceExpr:
		base := fb.lowerExpr(x.X)
		if int(base.Type) < len(fb.b.pkg.Types) && fb.b.pkg.Types[base.Type].Kind == TypeArray {
			fb.markAddrEscapes(base)
		}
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
		for {
			if pe, ok := x.Fun.(*syntax.ParenExpr); ok {
				x.Fun = pe.X
				continue
			}
			break
		}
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
					if len(args) == 2 {
						if mt, ok := fb.resolveType(fb.b.cp.Info.Types[x.ArgList[0]].Type).Underlying().(*types2.Map); ok {
							args[1] = fb.maybeBoxInterface(args[1], fb.resolveType(fb.b.cp.Info.Types[x.ArgList[1]].Type), mt.Key(), line)
						}
					}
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
				switch bi.Name() {
				case "Sizeof":
					if len(x.ArgList) == 1 {
						argT := fb.resolveType(fb.b.cp.Info.Types[x.ArgList[0]].Type)
						sz := fb.b.cp.Layout.Layout(argT).Size
						return Expr{Kind: ExprConstInt, Type: tid, IntVal: sz, Line: line}
					}
				case "Alignof":
					if len(x.ArgList) == 1 {
						argT := fb.resolveType(fb.b.cp.Info.Types[x.ArgList[0]].Type)
						al := fb.b.cp.Layout.Layout(argT).Align
						return Expr{Kind: ExprConstInt, Type: tid, IntVal: al, Line: line}
					}
				case "Offsetof":
					if len(x.ArgList) == 1 {
						if fsel, ok := x.ArgList[0].(*syntax.SelectorExpr); ok {
							if s := fb.b.cp.Info.Selections[fsel]; s != nil {
								recvT := fb.resolveType(s.Recv())
								if p, ok := recvT.Underlying().(*types2.Pointer); ok {
									recvT = p.Elem()
								}
								var off int64
								curT := recvT
								for _, idx := range s.Index() {
									if p, ok := curT.Underlying().(*types2.Pointer); ok {
										curT = p.Elem()
									}
									lay := fb.b.cp.Layout.Layout(curT)
									if lay != nil && idx < len(lay.Offsets) {
										off += lay.Offsets[idx]
									}
									if st, ok := curT.Underlying().(*types2.Struct); ok && idx < st.NumFields() {
										curT = st.Field(idx).Type()
									}
								}
								return Expr{Kind: ExprConstInt, Type: tid, IntVal: off, Line: line}
							}
						}
					}
				}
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
		// Use .Underlying() so named function types (e.g. context.CancelCauseFunc, http.HandlerFunc) are handled!
		if funT := fb.resolveType(fb.b.cp.Info.Types[x.Fun].Type); funT != nil {
			if calleeSig, ok := funT.Underlying().(*types2.Signature); ok {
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
			if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && sel.Kind() == types2.MethodExpr && len(args) >= 1 {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					recvType := fb.resolveType(sel.Recv())
					recv := args[0]
					rest := args[1:]
					if iface, isIface := recvType.Underlying().(*types2.Interface); isIface {
						slotIdx := findInterfaceMethodSlot(iface, fn.Name())
						return Expr{
							Kind:     ExprIfaceCall,
							Type:     tid,
							StrVal:   fb.b.pkg.Intern(fn.Name()),
							FieldIdx: int32(slotIdx),
							Args:     args,
							Line:     line,
						}
					}
					selIndex := sel.Index()
					if len(selIndex) > 1 {
						prefix := selIndex[:len(selIndex)-1]
						recv = fb.walkFieldChain(recv, recvType, prefix, line)
						recvType = walkFieldChainType(recvType, prefix)
						if iface, isIface := recvType.Underlying().(*types2.Interface); isIface {
							slotIdx := findInterfaceMethodSlot(iface, fn.Name())
							fullArgs := append([]Expr{recv}, rest...)
							return Expr{
								Kind:     ExprIfaceCall,
								Type:     tid,
								StrVal:   fb.b.pkg.Intern(fn.Name()),
								FieldIdx: int32(slotIdx),
								Args:     fullArgs,
								Line:     line,
							}
						}
					}
					sig, _ := fn.Type().(*types2.Signature)
					if sig != nil && sig.Recv() != nil {
						wantRecvT := fb.resolveType(sig.Recv().Type())
						if _, wantPtr := wantRecvT.(*types2.Pointer); wantPtr {
							if _, havePtr := recvType.Underlying().(*types2.Pointer); !havePtr {
								fb.markAddrEscapes(recv)
								recv = Expr{Kind: ExprAddr, Type: fb.b.internType(wantRecvT), Args: []Expr{recv}, Line: line}
							}
						} else if _, havePtr := recvType.Underlying().(*types2.Pointer); havePtr {
							recv = Expr{Kind: ExprDeref, Type: fb.b.internType(wantRecvT), Args: []Expr{recv}, Line: line}
						}
					}
					fullArgs := append([]Expr{recv}, rest...)
					origFn := fn.Origin()
					if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
						targs := extractRecvTypeArgs(recvType)
						if inst, isInst := fb.b.cp.Info.Instances[selExpr.Sel]; isInst {
							for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
								targs = append(targs, fb.resolveType(inst.TypeArgs.At(ti)))
							}
						}
						fid := fb.b.instantiateGenericFunc(origFn, fd, targs)
						return fb.makeLocalFuncCall(fid, tid, fullArgs, line)
					}
					if fid, ok := fb.b.funcMap[fn]; ok {
						return fb.makeLocalFuncCall(fid, tid, fullArgs, line)
					}
					symID := fb.b.recordExternalFunc(fn)
					return Expr{Kind: ExprExtCall, Type: tid, ExtSym: symID, Args: fullArgs, Line: line}
				}
			}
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
					selIndex := sel.Index()
					// When monomorphizing a generic function whose type parameter is
					// constrained by an interface (e.g. Point[P]), sel.Obj() points to
					// the constraint interface method while the substituted recvType is
					// concrete (*nistec.P256Point): resolve the concrete method directly!
					if len(fb.typeSubst) > 0 {
						if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
							if _, recvIsIface := sig.Recv().Type().Underlying().(*types2.Interface); recvIsIface {
								lookupPkg := fn.Pkg()
								if lookupPkg == nil {
									lookupPkg = fb.b.cp.Pkg
								}
								if obj, idx, _ := types2.LookupFieldOrMethod(recvType, true, lookupPkg, fn.Name()); obj != nil {
									if cfn, ok := obj.(*types2.Func); ok {
										fn = cfn
										selIndex = idx
									}
								}
							}
						}
					}
					recv := fb.lowerExpr(selExpr.X)
					// Walk embedded struct fields if this is a promoted method (`len(selIndex) > 1`).
					if len(selIndex) > 1 {
						prefix := selIndex[:len(selIndex)-1]
						recv = fb.walkFieldChain(recv, recvType, prefix, line)
						recvType = walkFieldChainType(recvType, prefix)
						// Promoted method from an embedded interface field (e.g. struct { fmt.ScanState }).
						if iface, isIface := recvType.Underlying().(*types2.Interface); isIface {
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
					}
					sig, _ := fn.Type().(*types2.Signature)
					// Auto-take address when calling pointer-receiver method on addressable value.
					if sig != nil && sig.Recv() != nil {
						wantRecvT := fb.resolveType(sig.Recv().Type())
						if _, wantPtr := wantRecvT.(*types2.Pointer); wantPtr {
							if _, havePtr := recvType.Underlying().(*types2.Pointer); !havePtr {
								fb.markAddrEscapes(recv)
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
						if inst, isInst := fb.b.cp.Info.Instances[selExpr.Sel]; isInst {
							for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
								targs = append(targs, fb.resolveType(inst.TypeArgs.At(ti)))
							}
						}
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
		// Explicitly instantiated generic function value: `equal[int]` or `slices.Equal[int]` or `f[K, V]`.
		if _, isSig := fb.resolveType(tv.Type).Underlying().(*types2.Signature); isSig {
			var ident *syntax.Name
			switch base := x.X.(type) {
			case *syntax.Name:
				ident = base
			case *syntax.SelectorExpr:
				ident = base.Sel
			}
			if ident != nil {
				if fn, ok := fb.objOf(ident).(*types2.Func); ok {
					if inst, isInst := fb.b.cp.Info.Instances[ident]; isInst {
						origFn := fn.Origin()
						if fd, isGen := fb.b.genericFuncs[origFn]; isGen {
							targs := make([]types2.Type, inst.TypeArgs.Len())
							for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
								targs[ti] = fb.resolveType(inst.TypeArgs.At(ti))
							}
							monoFID := fb.b.instantiateGenericFunc(origFn, fd, targs)
							thunkFID := fb.b.getOrCreateLocalFuncValueThunk(monoFID)
							return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
						}
					}
					thunkFID := fb.b.getOrCreateFuncValueThunk(fn)
					return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}
				}
			}
		}
		baseExpr := fb.lowerExpr(x.X)
		idxExpr := fb.lowerExpr(x.Index)
		if mt, ok := fb.resolveType(fb.b.cp.Info.Types[x.X].Type).Underlying().(*types2.Map); ok {
			idxExpr = fb.maybeBoxInterface(idxExpr, fb.resolveType(fb.b.cp.Info.Types[x.Index].Type), mt.Key(), line)
		}
		return Expr{Kind: ExprIndex, Type: tid, Args: []Expr{baseExpr, idxExpr}, Line: line}
	}
	return Expr{Kind: ExprInvalid, Type: tid, Line: line}
}

func (fb *funcBuilder) makeLocalFuncCall(fid FuncID, tid TypeID, args []Expr, line uint32) Expr {
	fsum := fb.b.pkg.Funcs[fid]
	if fsum.BuiltinOp != directive.BuiltinNone {
		return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: fsum.BuiltinOp, Args: args, Line: line}
	}
	if fsum.LinkNamespace == directive.LinkLLVM {
		return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: directive.BuiltinNone, Args: args, Line: line}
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

// markAddrEscapes marks the underlying local variable of an addressable
// expression (&local, &local.field, &local[i], localArr[:]) as potentially
// escaping to the heap. Non-escaping allocations are promoted back to stack
// slots by mir/pass/escape.
func (fb *funcBuilder) markAddrEscapes(e Expr) {
	switch e.Kind {
	case ExprLocal:
		if int(e.LocalIdx) >= 0 && int(e.LocalIdx) < len(fb.body.Locals) {
			fb.body.Locals[e.LocalIdx].Escapes = true
		}
	case ExprField:
		if len(e.Args) >= 1 {
			base := e.Args[0]
			if int(base.Type) < len(fb.b.pkg.Types) && fb.b.pkg.Types[base.Type].Kind != TypePointer {
				fb.markAddrEscapes(base)
			}
		}
	case ExprIndex:
		if len(e.Args) >= 1 {
			base := e.Args[0]
			if int(base.Type) < len(fb.b.pkg.Types) && fb.b.pkg.Types[base.Type].Kind == TypeArray {
				fb.markAddrEscapes(base)
			}
		}
	}
}

func (fb *funcBuilder) lowerCompositeLit(x *syntax.CompositeLit, resT types2.Type, tid TypeID, line uint32) Expr {
	if resT == nil {
		return Expr{Kind: ExprConstNil, Type: tid, Line: line}
	}
	switch u := resT.Underlying().(type) {
	case *types2.Pointer:
		// Go spec: elided composite literals inside []*T, [N]*T, map[K]*T have type *T
		// and denote &T{...} allocated on the heap.
		elemT := u.Elem()
		elemTid := fb.b.internType(elemT)
		inner := fb.lowerCompositeLit(x, elemT, elemTid, line)
		return Expr{Kind: ExprAddr, Type: tid, Args: []Expr{inner}, Line: line}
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
						ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[kv.Value].Type), u.Field(fi).Type(), line)
						args = append(args, ev)
					}
				}
			} else {
				fidxs = append(fidxs, int32(i))
				ev := fb.lowerExpr(elt)
				if i < u.NumFields() {
					ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[elt].Type), u.Field(i).Type(), line)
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
	return Expr{Kind: ExprConstNil, Type: tid, Line: line}
}
