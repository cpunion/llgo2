package hir

import (
	"fmt"
	"go/constant"
	"math"
	"regexp"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

var asmRegPlaceholderRe = regexp.MustCompile(`\{([a-zA-Z_][a-zA-Z0-9_]*)\}`)

func (fb *funcBuilder) lowerExpr(e syntax.Expr) Expr {
	if e == nil {
		return Expr{}
	}
	fb.cost++
	tv := fb.b.cp.Info.Types[e]
	resT := fb.resolveType(tv.Type)
	tid := fb.b.internType(resT)
	line := fb.b.encodePos(e.Pos())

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
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				if fb.capturedByVal[v] {
					return Expr{Kind: ExprField, Type: tid, FieldIdx: fieldIdx, Args: []Expr{envLoad}, Line: line}
				}
				ptrTid := fb.b.internPointerTo(tid)
				cellPtr := Expr{Kind: ExprField, Type: ptrTid, BoolVal: true, FieldIdx: fieldIdx, Args: []Expr{envLoad}, Line: line}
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
			if sel.Kind() == types2.MethodExpr || sel.Kind() == types2.MethodVal {
				if e, ok := fb.lowerMethodSelection(x, sel, nil, tid, line); ok {
					return e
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
			var lhs Expr
			var rhs Expr
			if x.Op == syntax.Shl || x.Op == syntax.Shr {
				if ltv, ok := fb.b.cp.Info.Types[x.X]; ok && ltv.Value != nil {
					if bi, isBasic := fb.resolveType(tv.Type).Underlying().(*types2.Basic); isBasic && (bi.Info()&types2.IsInteger) != 0 {
						iv := constant.ToInt(ltv.Value)
						if iv.Kind() == constant.Int {
							if (bi.Info() & types2.IsUnsigned) != 0 {
								if u, exact := constant.Uint64Val(iv); exact {
									lhs = Expr{Kind: ExprConstInt, Type: tid, IntVal: int64(u), Line: line}
								}
							} else if sv, exact := constant.Int64Val(iv); exact {
								lhs = Expr{Kind: ExprConstInt, Type: tid, IntVal: sv, Line: line}
							}
						}
					}
				}
				if rtv, ok := fb.b.cp.Info.Types[x.Y]; ok && rtv.Value != nil {
					iv := constant.ToInt(rtv.Value)
					if iv.Kind() == constant.Int {
						u64Tid := fb.b.internType(types2.Typ[types2.Uint64])
						if u, exact := constant.Uint64Val(iv); exact {
							rhs = Expr{Kind: ExprConstInt, Type: u64Tid, IntVal: int64(u), Line: line}
						} else if sv, exact := constant.Int64Val(iv); exact {
							rhs = Expr{Kind: ExprConstInt, Type: fb.b.internType(types2.Typ[types2.Int64]), IntVal: sv, Line: line}
						} else {
							// Shift count larger than MaxUint64: saturates to >= 64 (zero shift result).
							rhs = Expr{Kind: ExprConstInt, Type: u64Tid, IntVal: 64, Line: line}
						}
					}
				}
			}
			if lhs.Kind == ExprInvalid {
				lhs = fb.lowerExpr(x.X)
			}
			if rhs.Kind == ExprInvalid {
				rhs = fb.lowerExpr(x.Y)
			}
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
		funExpr := x.Fun
		for {
			if pe, ok := funExpr.(*syntax.ParenExpr); ok {
				funExpr = pe.X
				continue
			}
			break
		}
		// Builtins: println, print, len, cap, new, make, append, delete.
		if name, ok := funExpr.(*syntax.Name); ok {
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
		if selExpr, ok := funExpr.(*syntax.SelectorExpr); ok {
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
		if tvFun := fb.b.cp.Info.Types[funExpr]; tvFun.IsType() && len(x.ArgList) == 1 {
			inner := fb.lowerExpr(x.ArgList[0])
			if _, isIface := resT.Underlying().(*types2.Interface); isIface {
				return fb.maybeBoxInterface(inner, fb.resolveType(fb.b.cp.Info.Types[x.ArgList[0]].Type), resT, line)
			}
			return Expr{Kind: ExprConvert, Type: tid, Args: []Expr{inner}, Line: line}
		}

		if calleeFn := fb.resolveCallTargetFunc(funExpr); calleeFn != nil && fb.funcBuiltinOp(calleeFn) == directive.BuiltinAsm {
			return fb.lowerAsmCall(calleeFn, tid, x.ArgList, line)
		}

		args := fb.lowerExprs(x.ArgList)
		// Box any concrete args passed to interface parameters & pack Go variadic args into slice.
		// Use .Underlying() so named function types (e.g. context.CancelCauseFunc, http.HandlerFunc) are handled!
		if funT := fb.resolveType(fb.b.cp.Info.Types[funExpr].Type); funT != nil {
			if calleeSig, ok := funT.Underlying().(*types2.Signature); ok {
				isCVariadic := false
				isUintptrEscapes := false
				if nm, ok := funExpr.(*syntax.Name); ok {
					if fn, ok := fb.objOf(nm).(*types2.Func); ok {
						if fid, ok := fb.b.funcMap[fn]; ok {
							if (fb.b.pkg.Funcs[fid].Flags & FlagVariadicC) != 0 {
								isCVariadic = true
							}
							if (fb.b.pkg.Funcs[fid].Flags & FlagUintptrEscapes) != 0 {
								isUintptrEscapes = true
							}
						}
					}
				} else if se, ok := funExpr.(*syntax.SelectorExpr); ok {
					var fn *types2.Func
					if sel := fb.b.cp.Info.Selections[se]; sel != nil {
						fn, _ = sel.Obj().(*types2.Func)
					} else if obj, ok := fb.b.cp.Info.Uses[se.Sel].(*types2.Func); ok {
						fn = obj
					}
					if fn != nil {
						if fid, ok := fb.b.funcMap[fn]; ok {
							if (fb.b.pkg.Funcs[fid].Flags & FlagVariadicC) != 0 {
								isCVariadic = true
							}
							if (fb.b.pkg.Funcs[fid].Flags & FlagUintptrEscapes) != 0 {
								isUintptrEscapes = true
							}
						} else if _, fs := fb.b.lookupDepFunc(fn); fs != nil {
							if (fs.Flags & FlagVariadicC) != 0 {
								isCVariadic = true
							}
							if (fs.Flags & FlagUintptrEscapes) != 0 {
								isUintptrEscapes = true
							}
						}
					}
				}
				// Multi-return call forwarding `g(f())` where f() returns a tuple:
				// adapt via a zero-capture helper when boxing or variadic packing is needed!
				handledTupleFwd := false
				if len(args) == 1 {
					if tup, isTup := fb.resolveType(fb.b.cp.Info.Types[x.ArgList[0]].Type).(*types2.Tuple); isTup && tup.Len() > 1 {
						needsVariadicPack := calleeSig.Variadic() && !isCVariadic && !x.HasDots
						needsBox := false
						nFixed := calleeSig.Params().Len()
						if calleeSig.Variadic() {
							nFixed--
						}
						for i := 0; i < tup.Len(); i++ {
							var dstT types2.Type
							if i < nFixed {
								dstT = fb.resolveType(calleeSig.Params().At(i).Type())
							} else if needsVariadicPack {
								if sl, ok := fb.resolveType(calleeSig.Params().At(nFixed).Type()).Underlying().(*types2.Slice); ok {
									dstT = sl.Elem()
								}
							}
							if dstT != nil {
								if _, isIface := dstT.Underlying().(*types2.Interface); isIface && !types2.Identical(tup.At(i).Type(), dstT) {
									needsBox = true
									break
								}
							}
						}
						if needsVariadicPack || needsBox {
							args = []Expr{fb.adaptTupleCallArg(args[0], tup, calleeSig, needsVariadicPack, line)}
							handledTupleFwd = true
						}
					}
				}
				if !handledTupleFwd {
					for i := 0; i < len(args) && i < calleeSig.Params().Len(); i++ {
						if calleeSig.Variadic() && i == calleeSig.Params().Len()-1 {
							break
						}
						args[i] = fb.maybeBoxInterface(args[i], fb.resolveType(fb.b.cp.Info.Types[x.ArgList[i]].Type), fb.resolveType(calleeSig.Params().At(i).Type()), line)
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
						if isUintptrEscapes && elemT != nil {
							if bElem, ok := elemT.Underlying().(*types2.Basic); ok && bElem.Kind() == types2.Uintptr && len(tailArgs) > 0 {
								upTid := fb.b.internType(types2.Typ[types2.UnsafePointer])
								upSliceTid := fb.b.internType(types2.NewSlice(types2.Typ[types2.UnsafePointer]))
								ptrArgs := make([]Expr, len(tailArgs))
								for ti, ta := range tailArgs {
									ptrArgs[ti] = Expr{Kind: ExprConvert, Type: upTid, Args: []Expr{ta}, Line: line}
								}
								packed = Expr{
									Kind: ExprConvert,
									Type: varSliceTid,
									Args: []Expr{{Kind: ExprComposite, Type: upSliceTid, Args: ptrArgs, FieldInits: tailIdxs, Line: line}},
									Line: line,
								}
							}
						}
						args = append(args[:nFixed:nFixed], packed)
					}
				}
			}
		}

		// Generic function call: explicit `Min[int](a, b)` or inferred `Min(a, b)`.
		if funName := unwrapInstName(funExpr); funName != nil {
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
		if name, ok := funExpr.(*syntax.Name); ok {
			if fn, ok := fb.objOf(name).(*types2.Func); ok {
				if fid, ok := fb.b.funcMap[fn]; ok {
					return fb.makeLocalFuncCall(fid, tid, args, line)
				}
			}
		}

		// Selector call: cross-package function (pkg.Fn), cross-package generic (pkg.Fn[T]), concrete/generic method call, OR interface method call.
		selExpr, isSel := funExpr.(*syntax.SelectorExpr)
		if !isSel {
			if idxE, ok := funExpr.(*syntax.IndexExpr); ok {
				selExpr, isSel = idxE.X.(*syntax.SelectorExpr)
			}
		}
		if isSel {
			if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && sel.Kind() == types2.MethodExpr && len(args) >= 1 {
				if fn, ok := sel.Obj().(*types2.Func); ok {
					recvType := fb.resolveType(sel.Recv())
					if iface, isIface := recvType.Underlying().(*types2.Interface); isIface {
						slotIdx := findInterfaceMethodSlot(iface, fn)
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
					fn, selIndex = fb.resolveConcreteMethod(fn, recvType, selIndex)
					needsThunk := len(selIndex) > 1
					if !needsThunk {
						if sig, _ := fn.Type().(*types2.Signature); sig != nil && sig.Recv() != nil {
							wantRecvT := fb.resolveType(sig.Recv().Type())
							_, wantPtr := wantRecvT.(*types2.Pointer)
							_, havePtr := recvType.Underlying().(*types2.Pointer)
							if !wantPtr && havePtr {
								needsThunk = true
							}
						}
					}
					if needsThunk {
						var extraTArgs []types2.Type
						if inst, isInst := fb.b.cp.Info.Instances[selExpr.Sel]; isInst {
							for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
								extraTArgs = append(extraTArgs, fb.resolveType(inst.TypeArgs.At(ti)))
							}
						}
						thunkFID := fb.b.getOrCreateMethodExprThunk(fn, recvType, selIndex, extraTArgs, fb.resolveType)
						calleeExpr := Expr{Kind: ExprClosure, Type: fb.b.internType(fb.resolveType(fb.b.cp.Info.Types[funExpr].Type)), FuncRef: thunkFID, Line: line}
						return Expr{Kind: ExprCallClosure, Type: tid, Args: append([]Expr{calleeExpr}, args...), Line: line}
					}
					recv := args[0]
					rest := args[1:]
					sig, _ := fn.Type().(*types2.Signature)
					if sig != nil && sig.Recv() != nil {
						wantRecvT := fb.resolveType(sig.Recv().Type())
						if _, wantPtr := wantRecvT.(*types2.Pointer); wantPtr {
							if _, havePtr := recvType.Underlying().(*types2.Pointer); !havePtr {
								fb.markAddrEscapes(recv)
								recv = Expr{Kind: ExprAddr, Type: fb.b.internType(wantRecvT), Args: []Expr{recv}, Line: line}
							}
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
						slotIdx := findInterfaceMethodSlot(iface, fn)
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
					fn, selIndex = fb.resolveConcreteMethod(fn, recvType, selIndex)
					recv := fb.lowerExpr(selExpr.X)
					// Walk embedded struct fields if this is a promoted method (`len(selIndex) > 1`).
					if len(selIndex) > 1 {
						prefix := selIndex[:len(selIndex)-1]
						recv = fb.walkFieldChain(recv, recvType, prefix, line)
						recvType = walkFieldChainType(recvType, prefix)
						// Promoted method from an embedded interface field (e.g. struct { fmt.ScanState }).
						if iface, isIface := recvType.Underlying().(*types2.Interface); isIface {
							slotIdx := findInterfaceMethodSlot(iface, fn)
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
		calleeExpr := fb.lowerExpr(funExpr)
		fullArgs := append([]Expr{calleeExpr}, args...)
		return Expr{Kind: ExprCallClosure, Type: tid, Args: fullArgs, Line: line}

	case *syntax.IndexExpr:
		// Explicitly instantiated generic function/method value: `equal[int]`, `slices.Equal[int]`,
		// `S[T1, T2]{}.n[T3, T4]`, `S[T1, T2].n[T3, T4]`.
		if _, isSig := fb.resolveType(tv.Type).Underlying().(*types2.Signature); isSig {
			if selExpr, ok := x.X.(*syntax.SelectorExpr); ok {
				if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && (sel.Kind() == types2.MethodExpr || sel.Kind() == types2.MethodVal) {
					var extraTArgs []types2.Type
					if inst, isInst := fb.b.cp.Info.Instances[selExpr.Sel]; isInst {
						for ti := 0; ti < inst.TypeArgs.Len(); ti++ {
							extraTArgs = append(extraTArgs, fb.resolveType(inst.TypeArgs.At(ti)))
						}
					}
					if e, ok := fb.lowerMethodSelection(selExpr, sel, extraTArgs, tid, line); ok {
						return e
					}
				}
			}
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

func (fb *funcBuilder) resolveCallTargetFunc(fun syntax.Expr) *types2.Func {
	switch f := fun.(type) {
	case *syntax.Name:
		fn, _ := fb.objOf(f).(*types2.Func)
		return fn
	case *syntax.SelectorExpr:
		if sel := fb.b.cp.Info.Selections[f]; sel != nil {
			fn, _ := sel.Obj().(*types2.Func)
			return fn
		}
		fn, _ := fb.b.cp.Info.Uses[f.Sel].(*types2.Func)
		return fn
	}
	return nil
}

func (fb *funcBuilder) funcBuiltinOp(fn *types2.Func) directive.BuiltinOp {
	if fn == nil {
		return directive.BuiltinNone
	}
	if fid, ok := fb.b.funcMap[fn]; ok {
		return fb.b.pkg.Funcs[fid].BuiltinOp
	}
	if _, fs := fb.b.lookupDepFunc(fn); fs != nil {
		return fs.BuiltinOp
	}
	return directive.BuiltinNone
}

func (fb *funcBuilder) makeAsmBuiltinExpr(fn *types2.Func, tid TypeID, args []Expr, line uint32) Expr {
	if fid, ok := fb.b.funcMap[fn]; ok {
		return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: directive.BuiltinAsm, Args: args, Line: line}
	}
	symID := fb.b.recordExternalFunc(fn)
	return Expr{Kind: ExprBuiltin, Type: tid, ExtSym: symID, Builtin: directive.BuiltinAsm, Args: args, Line: line}
}

func (fb *funcBuilder) lowerAsmCall(fn *types2.Func, tid TypeID, argExprs []syntax.Expr, line uint32) Expr {
	if len(argExprs) == 0 {
		return Expr{Kind: ExprInvalid, Type: tid, Line: line}
	}
	if len(argExprs) == 1 {
		strTid := fb.b.internType(types2.Typ[types2.String])
		emptyC := Expr{Kind: ExprConstString, Type: strTid, StrVal: fb.b.pkg.Intern(""), Line: line}
		return fb.makeAsmBuiltinExpr(fn, tid, []Expr{fb.lowerExpr(argExprs[0]), emptyC}, line)
	}
	asmTemplate := ""
	if tv := fb.b.cp.Info.Types[argExprs[0]]; tv.Value != nil && tv.Value.Kind() == constant.String {
		asmTemplate = constant.StringVal(tv.Value)
	}
	regs := make(map[string]Expr)
	if cl, ok := argExprs[1].(*syntax.CompositeLit); ok {
		for _, elt := range cl.ElemList {
			kv, ok := elt.(*syntax.KeyValueExpr)
			if !ok {
				continue
			}
			ktv := fb.b.cp.Info.Types[kv.Key]
			if ktv.Value == nil || ktv.Value.Kind() != constant.String {
				continue
			}
			regs[constant.StringVal(ktv.Value)] = fb.lowerExpr(kv.Value)
		}
	}
	var constraints []string
	var inputExprs []Expr
	regIdx := make(map[string]int)
	nextIdx := 0
	if strings.Contains(asmTemplate, "{}") {
		asmTemplate = strings.ReplaceAll(asmTemplate, "{}", "$0")
		constraints = append(constraints, "=&r")
		nextIdx = 1
	}
	finalAsm := asmRegPlaceholderRe.ReplaceAllStringFunc(asmTemplate, func(m string) string {
		name := m[1 : len(m)-1]
		valExpr, exists := regs[name]
		if !exists {
			return m
		}
		idx, seen := regIdx[name]
		if !seen {
			idx = nextIdx
			nextIdx++
			regIdx[name] = idx
			inputExprs = append(inputExprs, valExpr)
			constraints = append(constraints, "r")
		}
		return fmt.Sprintf("$%d", idx)
	})
	strTid := fb.b.internType(types2.Typ[types2.String])
	a0 := Expr{Kind: ExprConstString, Type: strTid, StrVal: fb.b.pkg.Intern(finalAsm), Line: line}
	a1 := Expr{Kind: ExprConstString, Type: strTid, StrVal: fb.b.pkg.Intern(strings.Join(constraints, ",")), Line: line}
	callArgs := append([]Expr{a0, a1}, inputExprs...)
	return fb.makeAsmBuiltinExpr(fn, tid, callArgs, line)
}

func (fb *funcBuilder) makeLocalFuncCall(fid FuncID, tid TypeID, args []Expr, line uint32) Expr {
	fsum := fb.b.pkg.Funcs[fid]
	if fsum.BuiltinOp != directive.BuiltinNone {
		return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: fsum.BuiltinOp, Args: args, Line: line}
	}
	if fsum.LinkNamespace == directive.LinkLLVM {
		return Expr{Kind: ExprBuiltin, Type: tid, FuncRef: fid, Builtin: directive.BuiltinNone, Args: args, Line: line}
	}
	if (fsum.LinkNamespace == directive.LinkC || fsum.LinkNamespace == directive.LinkStdcall || fsum.LinkNamespace == directive.LinkWasmImport) &&
		(fsum.Flags&FlagHasBody) == 0 {
		return Expr{Kind: ExprForeignCall, Type: tid, FuncRef: fid, Args: args, Line: line}
	}
	return Expr{Kind: ExprCall, Type: tid, FuncRef: fid, Args: args, Line: line}
}

func (fb *funcBuilder) resolveConcreteMethod(fn *types2.Func, recvT types2.Type, selIndex []int) (*types2.Func, []int) {
	if fn == nil || recvT == nil || len(fb.typeSubst) == 0 {
		return fn, selIndex
	}
	if _, isIface := recvT.Underlying().(*types2.Interface); isIface {
		return fn, selIndex
	}
	sig, _ := fn.Type().(*types2.Signature)
	if sig != nil && sig.Recv() != nil {
		if _, recvIsIface := sig.Recv().Type().Underlying().(*types2.Interface); recvIsIface {
			lookupPkg := fn.Pkg()
			if lookupPkg == nil {
				lookupPkg = fb.b.cp.Pkg
			}
			if obj, idx, _ := types2.LookupFieldOrMethod(recvT, true, lookupPkg, fn.Name()); obj != nil {
				if cfn, ok := obj.(*types2.Func); ok {
					return cfn, idx
				}
			}
		}
	}
	return fn, selIndex
}

func (fb *funcBuilder) lowerMethodSelection(x *syntax.SelectorExpr, sel *types2.Selection, extraTArgs []types2.Type, tid TypeID, line uint32) (Expr, bool) {
	fn, ok := sel.Obj().(*types2.Func)
	if !ok {
		return Expr{}, false
	}
	if sel.Kind() == types2.MethodExpr {
		recvT := fb.resolveType(sel.Recv())
		selIndex := sel.Index()
		fn, selIndex = fb.resolveConcreteMethod(fn, recvT, selIndex)
		thunkFID := fb.b.getOrCreateMethodExprThunk(fn, recvT, selIndex, extraTArgs, fb.resolveType)
		return Expr{Kind: ExprClosure, Type: tid, FuncRef: thunkFID, Line: line}, true
	}
	if sel.Kind() == types2.MethodVal {
		base := fb.lowerExpr(x.X)
		baseT := fb.resolveType(fb.b.cp.Info.Types[x.X].Type)
		selIndex := sel.Index()
		fn, selIndex = fb.resolveConcreteMethod(fn, baseT, selIndex)
		recvExpr := base
		recvT := baseT
		if len(selIndex) > 1 {
			prefix := selIndex[:len(selIndex)-1]
			recvExpr = fb.walkFieldChain(base, baseT, prefix, line)
			recvT = walkFieldChainType(baseT, prefix)
		}
		_, recvIsIface := recvT.Underlying().(*types2.Interface)
		if !recvIsIface {
			if sig, ok := fn.Type().(*types2.Signature); ok && sig.Recv() != nil {
				wantRecvT := fb.resolveType(sig.Recv().Type())
				_, wantPtr := wantRecvT.(*types2.Pointer)
				if wantPtr && fb.b.pkg.Types[recvExpr.Type].Kind != TypePointer {
					fb.markAddrEscapes(recvExpr)
					recvExpr = Expr{Kind: ExprAddr, Type: fb.b.internPointerTo(recvExpr.Type), Args: []Expr{recvExpr}, Line: line}
				} else if !wantPtr && fb.b.pkg.Types[recvExpr.Type].Kind == TypePointer {
					recvExpr = Expr{Kind: ExprDeref, Type: fb.b.pkg.Types[recvExpr.Type].Elem, Args: []Expr{recvExpr}, Line: line}
				}
			}
		}
		thunkFID, envStructTid := fb.b.getOrCreateBoundMethodThunk(fn, recvT, recvExpr.Type, extraTArgs, fb.resolveType)
		return Expr{
			Kind:     ExprClosure,
			Type:     tid,
			BoolVal:  recvIsIface,
			FuncRef:  thunkFID,
			FieldIdx: int32(envStructTid),
			Args:     []Expr{recvExpr},
			Line:     line,
		}, true
	}
	return Expr{}, false
}

func (fb *funcBuilder) adaptTupleCallArg(tupExpr Expr, tup *types2.Tuple, calleeSig *types2.Signature, packVariadic bool, line uint32) Expr {
	b := fb.b
	b.anonSeq++
	fnName := fmt.Sprintf("tupadapt$%d", b.anonSeq)
	fnSym := b.pkg.Path + "." + fnName
	fid := FuncID(len(b.pkg.Funcs))

	tupTid := tupExpr.Type
	paramNames := make([]StrID, tup.Len())
	paramTypes := make([]TypeID, tup.Len())
	locals := make([]LocalVar, tup.Len())
	for i := 0; i < tup.Len(); i++ {
		srcT := fb.resolveType(tup.At(i).Type())
		elemTid := b.internType(srcT)
		if int(tupTid) < len(b.pkg.Types) && i < len(b.pkg.Types[tupTid].Fields) {
			elemTid = b.pkg.Types[tupTid].Fields[i].Type
		}
		pname := b.pkg.Intern(fmt.Sprintf(".tup%d", i))
		paramNames[i] = pname
		paramTypes[i] = elemTid
		locals[i] = LocalVar{Name: pname, Type: elemTid, IsParam: true}
	}
	elemExpr := func(i int) Expr {
		return Expr{Kind: ExprLocal, Type: paramTypes[i], LocalIdx: int32(i), Line: line}
	}
	nFixed := calleeSig.Params().Len()
	if calleeSig.Variadic() {
		nFixed--
	}
	var outArgs []Expr
	var outTypes []TypeID
	for i := 0; i < nFixed && i < tup.Len(); i++ {
		srcT := fb.resolveType(tup.At(i).Type())
		dstT := fb.resolveType(calleeSig.Params().At(i).Type())
		ext := elemExpr(i)
		ext = fb.maybeBoxInterface(ext, srcT, dstT, line)
		outArgs = append(outArgs, ext)
		outTypes = append(outTypes, ext.Type)
	}
	if packVariadic {
		varSliceT := fb.resolveType(calleeSig.Params().At(nFixed).Type())
		varSliceTid := b.internType(varSliceT)
		var elemT types2.Type
		if sl, ok := varSliceT.Underlying().(*types2.Slice); ok {
			elemT = sl.Elem()
		}
		var tailArgs []Expr
		var tailIdxs []int32
		for i := nFixed; i < tup.Len(); i++ {
			srcT := fb.resolveType(tup.At(i).Type())
			ext := elemExpr(i)
			if elemT != nil {
				ext = fb.maybeBoxInterface(ext, srcT, elemT, line)
			}
			tailArgs = append(tailArgs, ext)
			tailIdxs = append(tailIdxs, int32(i-nFixed))
		}
		packed := Expr{Kind: ExprComposite, Type: varSliceTid, Args: tailArgs, FieldInits: tailIdxs, Line: line}
		outArgs = append(outArgs, packed)
		outTypes = append(outTypes, varSliceTid)
	} else {
		for i := nFixed; i < tup.Len(); i++ {
			ext := elemExpr(i)
			outArgs = append(outArgs, ext)
			outTypes = append(outTypes, ext.Type)
		}
	}
	var retExpr Expr
	var retTid TypeID
	if len(outArgs) == 1 {
		retExpr = outArgs[0]
		retTid = outTypes[0]
	} else {
		retTid = b.internTupleTypes(outTypes)
		retExpr = Expr{Kind: ExprTuple, Type: retTid, Args: outArgs, Line: line}
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        b.pkg.Intern(fnName),
		Sym:         b.pkg.Intern(fnSym),
		ParamNames:  paramNames,
		ParamTypes:  paramTypes,
		ResultTypes: outTypes,
		Flags:       FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = &FuncBody{
		Func: fid,
		Locals: locals,
		Stmts: []Stmt{
			{Kind: StmtReturn, Expr: retExpr, Line: line},
		},
	}
	return Expr{Kind: ExprCall, Type: retTid, FuncRef: fid, Args: []Expr{tupExpr}, Line: line}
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
		type fieldInit struct {
			index []int
			expr  Expr
		}
		var inits []fieldInit
		hasNested := false
		for i, elt := range x.ElemList {
			if kv, ok := elt.(*syntax.KeyValueExpr); ok {
				if kn, ok := kv.Key.(*syntax.Name); ok {
					fi := findStructField(u, kn.Value)
					if fi >= 0 {
						ev := fb.lowerExpr(kv.Value)
						ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[kv.Value].Type), u.Field(fi).Type(), line)
						inits = append(inits, fieldInit{index: []int{fi}, expr: ev})
					} else if obj, idx, _ := types2.LookupFieldOrMethod(u, false, fb.b.cp.Pkg, kn.Value); obj != nil && len(idx) > 0 {
						var leafT types2.Type
						if v, ok := obj.(*types2.Var); ok {
							leafT = fb.resolveType(v.Type())
						}
						ev := fb.lowerExpr(kv.Value)
						if leafT != nil {
							ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[kv.Value].Type), leafT, line)
						}
						inits = append(inits, fieldInit{index: idx, expr: ev})
						if len(idx) > 1 {
							hasNested = true
						}
					}
				}
			} else {
				ev := fb.lowerExpr(elt)
				fi := i
				if i < u.NumFields() {
					if u.Field(i).Name() == "_" {
						// Go spec: blank `_` fields in struct literals are evaluated for
						// side effects only and must remain zero.
						fi = -1
					} else {
						ev = fb.maybeBoxInterface(ev, fb.resolveType(fb.b.cp.Info.Types[elt].Type), u.Field(i).Type(), line)
					}
				}
				inits = append(inits, fieldInit{index: []int{fi}, expr: ev})
			}
		}
		if !hasNested {
			args := make([]Expr, len(inits))
			fidxs := make([]int32, len(inits))
			for i, in := range inits {
				fidxs[i] = int32(in.index[0])
				args[i] = in.expr
			}
			return Expr{Kind: ExprComposite, Type: tid, Args: args, FieldInits: fidxs, Line: line}
		}
		var buildNested func(st *types2.Struct, stTid TypeID, items []fieldInit) Expr
		buildNested = func(st *types2.Struct, stTid TypeID, items []fieldInit) Expr {
			var args []Expr
			var fidxs []int32
			nestedOrder := make([]int, 0)
			nestedGroups := make(map[int][]fieldInit)
			for _, it := range items {
				if len(it.index) == 1 {
					fidxs = append(fidxs, int32(it.index[0]))
					args = append(args, it.expr)
				} else {
					top := it.index[0]
					if _, exists := nestedGroups[top]; !exists {
						nestedOrder = append(nestedOrder, top)
					}
					nestedGroups[top] = append(nestedGroups[top], fieldInit{index: it.index[1:], expr: it.expr})
				}
			}
			for _, top := range nestedOrder {
				if top >= 0 && top < st.NumFields() {
					ft := fb.resolveType(st.Field(top).Type())
					if subSt, ok := ft.Underlying().(*types2.Struct); ok {
						subTid := fb.b.internType(ft)
						fidxs = append(fidxs, int32(top))
						args = append(args, buildNested(subSt, subTid, nestedGroups[top]))
					}
				}
			}
			return Expr{Kind: ExprComposite, Type: stTid, Args: args, FieldInits: fidxs, Line: line}
		}
		return buildNested(u, tid, inits)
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
		if outlined, ok := fb.tryOutlineLargeSliceLit(tid, u, x, line); ok {
			return outlined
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
		if len(x.ElemList) >= 4 {
			if constCall, ok := fb.b.tryCreateConstMapInit(tid, u, x, fb.inPkgInit, line); ok {
				return constCall
			}
		}
		if outlined, ok := fb.tryOutlineLargeMapLit(tid, u, x, line); ok {
			return outlined
		}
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

// canOutlineCompositeLit reports whether cl has no free references to enclosing
// function local variables (or generic type params) and can safely be split
// into package-level initialization helper functions.
func (fb *funcBuilder) canOutlineCompositeLit(cl *syntax.CompositeLit) bool {
	if cl == nil || fb.typeSubst != nil || fb.isClosure || fb.rangeFuncDepth > 0 || fb.b.curGenericScope != nil {
		return false
	}
	info := fb.b.cp.Info
	if info == nil {
		return false
	}
	localDefs := make(map[*types2.Var]bool)
	syntax.Inspect(cl, func(n syntax.Node) bool {
		if n == nil {
			return false
		}
		if nm, ok := n.(*syntax.Name); ok {
			if v, ok := info.Defs[nm].(*types2.Var); ok && v != nil {
				localDefs[v] = true
			}
		}
		if v, ok := info.Implicits[n].(*types2.Var); ok && v != nil {
			localDefs[v] = true
		}
		return true
	})
	hasFreeLocal := false
	syntax.Inspect(cl, func(n syntax.Node) bool {
		if hasFreeLocal || n == nil {
			return false
		}
		if nm, ok := n.(*syntax.Name); ok {
			if v, ok := info.Uses[nm].(*types2.Var); ok && v != nil && !v.IsField() {
				if !localDefs[v] && (v.Pkg() == nil || v.Parent() != v.Pkg().Scope()) {
					hasFreeLocal = true
					return false
				}
			}
		}
		return true
	})
	return !hasFreeLocal
}

// partitionCompositeChunks groups composite literal elements into chunks bounded
// by both element count (<= maxElems) and AST node weight (<= maxNodes).
func partitionCompositeChunks(elems []syntax.Expr, maxElems, maxNodes int) [][]int {
	var chunks [][]int
	var cur []int
	curNodes := 0
	for i, elt := range elems {
		n := countASTNodes(elt, maxNodes+1)
		if len(cur) > 0 && (len(cur) >= maxElems || curNodes+n > maxNodes) {
			chunks = append(chunks, cur)
			cur = nil
			curNodes = 0
		}
		cur = append(cur, i)
		curNodes += n
	}
	if len(cur) > 0 {
		chunks = append(chunks, cur)
	}
	return chunks
}

func (fb *funcBuilder) tryOutlineLargeSliceLit(tid TypeID, u *types2.Slice, x *syntax.CompositeLit, line uint32) (Expr, bool) {
	if len(x.ElemList) < 4 {
		return Expr{}, false
	}
	if len(x.ElemList) < 32 && countASTNodes(x, 500) < 500 {
		return Expr{}, false
	}
	if !fb.canOutlineCompositeLit(x) {
		return Expr{}, false
	}
	chunks := partitionCompositeChunks(x.ElemList, 32, 400)
	if len(chunks) < 2 {
		return Expr{}, false
	}

	// Precompute concrete slice indices and total slice length in source order.
	indices := make([]int64, len(x.ElemList))
	var nextIdx int64
	var maxLen int64
	for i, elt := range x.ElemList {
		if kv, ok := elt.(*syntax.KeyValueExpr); ok {
			if ktv := fb.b.cp.Info.Types[kv.Key]; ktv.Value != nil {
				if ki, ok := constant.Int64Val(ktv.Value); ok {
					nextIdx = ki
				}
			}
		}
		indices[i] = nextIdx
		if nextIdx+1 > maxLen {
			maxLen = nextIdx + 1
		}
		nextIdx++
	}

	b := fb.b
	intTid := b.internType(types2.Typ[types2.Int])
	elemTid := b.internType(u.Elem())

	b.anonSeq++
	sbFid := FuncID(len(b.pkg.Funcs))
	sbName := fmt.Sprintf("$sb.%d", b.anonSeq)
	sbSym := b.pkg.Path + "." + sbName
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          sbFid,
		Name:        b.pkg.Intern(sbName),
		Sym:         b.pkg.Intern(sbSym),
		ResultTypes: []TypeID{tid},
		Flags:       FlagHasBody | FlagNoInline,
		Line:        line,
	})
	sbBody := &FuncBody{
		Func:   sbFid,
		Locals: []LocalVar{{Name: b.pkg.Intern("s"), Type: tid}},
	}
	sbStmts := make([]Stmt, 0, len(chunks)+2)
	sbStmts = append(sbStmts, Stmt{
		Kind:     StmtAssign,
		LocalIdx: 0,
		Expr: Expr{
			Kind: ExprMake,
			Type: tid,
			Args: []Expr{{Kind: ExprConstInt, Type: intTid, IntVal: maxLen, Line: line}},
			Line: line,
		},
		Line: line,
	})

	for _, chunk := range chunks {
		b.anonSeq++
		scFid := FuncID(len(b.pkg.Funcs))
		scName := fmt.Sprintf("$sc.%d", b.anonSeq)
		scSym := b.pkg.Path + "." + scName
		b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
			ID:         scFid,
			Name:       b.pkg.Intern(scName),
			Sym:        b.pkg.Intern(scSym),
			ParamNames: []StrID{b.pkg.Intern("s")},
			ParamTypes: []TypeID{tid},
			Flags:      FlagHasBody | FlagNoInline,
			Line:       line,
		})
		scFB := &funcBuilder{
			b:            b,
			enclosingSym: scSym,
			body: &FuncBody{
				Func:   scFid,
				Locals: []LocalVar{{Name: b.pkg.Intern("s"), Type: tid, IsParam: true}},
			},
			locals:    make(map[*types2.Var]int32),
			inPkgInit: fb.inPkgInit,
		}
		scStmts := make([]Stmt, 0, len(chunk)+1)
		for _, ei := range chunk {
			elt := x.ElemList[ei]
			valNode := elt
			if kv, ok := elt.(*syntax.KeyValueExpr); ok {
				valNode = kv.Value
			}
			eltLine := b.encodePos(valNode.Pos())
			ev := scFB.lowerExpr(valNode)
			ev = scFB.maybeBoxInterface(ev, scFB.resolveType(b.cp.Info.Types[valNode].Type), u.Elem(), eltLine)
			scStmts = append(scStmts, Stmt{
				Kind: StmtAssignAddr,
				Target: Expr{
					Kind: ExprIndex,
					Type: elemTid,
					Args: []Expr{
						{Kind: ExprLocal, Type: tid, LocalIdx: 0, Line: eltLine},
						{Kind: ExprConstInt, Type: intTid, IntVal: indices[ei], Line: eltLine},
					},
					Line: eltLine,
				},
				Expr: ev,
				Line: eltLine,
			})
		}
		scStmts = append(scStmts, Stmt{Kind: StmtReturn, Line: line})
		scFB.body.Stmts = scStmts
		b.pkg.Bodies[scFid] = scFB.body
		if scFB.hasLoop {
			b.pkg.Funcs[scFid].Flags |= FlagLoopPreempt
		}
		sbStmts = append(sbStmts, Stmt{
			Kind: StmtExpr,
			Expr: Expr{
				Kind:    ExprCall,
				FuncRef: scFid,
				Args:    []Expr{{Kind: ExprLocal, Type: tid, LocalIdx: 0, Line: line}},
				Line:    line,
			},
			Line: line,
		})
	}

	sbStmts = append(sbStmts, Stmt{
		Kind: StmtReturn,
		Expr: Expr{Kind: ExprLocal, Type: tid, LocalIdx: 0, Line: line},
		Line: line,
	})
	sbBody.Stmts = sbStmts
	b.pkg.Bodies[sbFid] = sbBody
	return Expr{Kind: ExprCall, Type: tid, FuncRef: sbFid, Line: line}, true
}

func (fb *funcBuilder) tryOutlineLargeMapLit(tid TypeID, u *types2.Map, x *syntax.CompositeLit, line uint32) (Expr, bool) {
	if len(x.ElemList) < 4 {
		return Expr{}, false
	}
	if len(x.ElemList) < 32 && countASTNodes(x, 500) < 500 {
		return Expr{}, false
	}
	if !fb.canOutlineCompositeLit(x) {
		return Expr{}, false
	}
	chunks := partitionCompositeChunks(x.ElemList, 32, 400)
	if len(chunks) < 2 {
		return Expr{}, false
	}

	b := fb.b
	intTid := b.internType(types2.Typ[types2.Int])
	valTid := b.internType(u.Elem())

	b.anonSeq++
	mbFid := FuncID(len(b.pkg.Funcs))
	mbName := fmt.Sprintf("$mb.%d", b.anonSeq)
	mbSym := b.pkg.Path + "." + mbName
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:          mbFid,
		Name:        b.pkg.Intern(mbName),
		Sym:         b.pkg.Intern(mbSym),
		ResultTypes: []TypeID{tid},
		Flags:       FlagHasBody | FlagNoInline,
		Line:        line,
	})
	mbBody := &FuncBody{
		Func:   mbFid,
		Locals: []LocalVar{{Name: b.pkg.Intern("m"), Type: tid}},
	}
	mbStmts := make([]Stmt, 0, len(chunks)+2)
	mbStmts = append(mbStmts, Stmt{
		Kind:     StmtAssign,
		LocalIdx: 0,
		Expr: Expr{
			Kind: ExprMake,
			Type: tid,
			Args: []Expr{{Kind: ExprConstInt, Type: intTid, IntVal: int64(len(x.ElemList)), Line: line}},
			Line: line,
		},
		Line: line,
	})

	for _, chunk := range chunks {
		b.anonSeq++
		mcFid := FuncID(len(b.pkg.Funcs))
		mcName := fmt.Sprintf("$mc.%d", b.anonSeq)
		mcSym := b.pkg.Path + "." + mcName
		b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
			ID:         mcFid,
			Name:       b.pkg.Intern(mcName),
			Sym:        b.pkg.Intern(mcSym),
			ParamNames: []StrID{b.pkg.Intern("m")},
			ParamTypes: []TypeID{tid},
			Flags:      FlagHasBody | FlagNoInline,
			Line:       line,
		})
		mcFB := &funcBuilder{
			b:            b,
			enclosingSym: mcSym,
			body: &FuncBody{
				Func:   mcFid,
				Locals: []LocalVar{{Name: b.pkg.Intern("m"), Type: tid, IsParam: true}},
			},
			locals:    make(map[*types2.Var]int32),
			inPkgInit: fb.inPkgInit,
		}
		mcStmts := make([]Stmt, 0, len(chunk)+1)
		for _, ei := range chunk {
			kv, ok := x.ElemList[ei].(*syntax.KeyValueExpr)
			if !ok {
				continue
			}
			eltLine := b.encodePos(kv.Pos())
			ke := mcFB.lowerExpr(kv.Key)
			ke = mcFB.maybeBoxInterface(ke, mcFB.resolveType(b.cp.Info.Types[kv.Key].Type), u.Key(), eltLine)
			ve := mcFB.lowerExpr(kv.Value)
			ve = mcFB.maybeBoxInterface(ve, mcFB.resolveType(b.cp.Info.Types[kv.Value].Type), u.Elem(), eltLine)
			mcStmts = append(mcStmts, Stmt{
				Kind: StmtAssignAddr,
				Target: Expr{
					Kind: ExprIndex,
					Type: valTid,
					Args: []Expr{
						{Kind: ExprLocal, Type: tid, LocalIdx: 0, Line: eltLine},
						ke,
					},
					Line: eltLine,
				},
				Expr: ve,
				Line: eltLine,
			})
		}
		mcStmts = append(mcStmts, Stmt{Kind: StmtReturn, Line: line})
		mcFB.body.Stmts = mcStmts
		b.pkg.Bodies[mcFid] = mcFB.body
		if mcFB.hasLoop {
			b.pkg.Funcs[mcFid].Flags |= FlagLoopPreempt
		}
		mbStmts = append(mbStmts, Stmt{
			Kind: StmtExpr,
			Expr: Expr{
				Kind:    ExprCall,
				FuncRef: mcFid,
				Args:    []Expr{{Kind: ExprLocal, Type: tid, LocalIdx: 0, Line: line}},
				Line:    line,
			},
			Line: line,
		})
	}

	mbStmts = append(mbStmts, Stmt{
		Kind: StmtReturn,
		Expr: Expr{Kind: ExprLocal, Type: tid, LocalIdx: 0, Line: line},
		Line: line,
	})
	mbBody.Stmts = mbStmts
	b.pkg.Bodies[mbFid] = mbBody
	return Expr{Kind: ExprCall, Type: tid, FuncRef: mbFid, Line: line}, true
}
