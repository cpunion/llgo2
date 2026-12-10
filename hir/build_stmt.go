package hir

import (
	"fmt"
	"go/constant"
	"go/token"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

func stmtsHaveLabel(list []syntax.Stmt) bool {
	found := false
	for _, st := range list {
		syntax.Inspect(st, func(n syntax.Node) bool {
			if found || n == nil {
				return false
			}
			switch n.(type) {
			case *syntax.FuncLit:
				return false
			case *syntax.LabeledStmt:
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func stmtHasLabel(st syntax.Stmt) bool {
	if st == nil {
		return false
	}
	return stmtsHaveLabel([]syntax.Stmt{st})
}

func constValsEqual(a, b constant.Value) (eq bool, ok bool) {
	if a == nil || b == nil {
		return false, false
	}
	ka, kb := a.Kind(), b.Kind()
	if ka == constant.Unknown || kb == constant.Unknown {
		return false, false
	}
	isNum := func(k constant.Kind) bool {
		return k == constant.Int || k == constant.Float || k == constant.Complex
	}
	if ka == kb || (isNum(ka) && isNum(kb)) {
		return constant.Compare(a, token.EQL, b), true
	}
	return false, false
}

func (fb *funcBuilder) resolveType(t types2.Type) types2.Type {
	if len(fb.typeSubst) == 0 || t == nil {
		return t
	}
	return substTypeWithMemo(t, fb.typeSubst, fb.localTypeSubst)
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
		InLoop:  !isParam && fb.loopDepth > 0,
	})
	return idx
}

func (fb *funcBuilder) addSyntheticLocal(name string, tid TypeID) int32 {
	idx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name:   fb.b.pkg.Intern(name),
		Type:   tid,
		InLoop: fb.loopDepth > 0,
	})
	return idx
}

func syntaxExprHasCall(e syntax.Expr) bool {
	if e == nil {
		return false
	}
	found := false
	syntax.Inspect(e, func(cur syntax.Node) bool {
		if found || cur == nil {
			return false
		}
		switch x := cur.(type) {
		case *syntax.FuncLit:
			return false
		case *syntax.CallExpr:
			found = true
			return false
		case *syntax.Operation:
			if x.Y == nil && x.Op == syntax.Recv {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func astHasLoopDefer(stmts []syntax.Stmt) bool {
	found := false
	var walk func(n syntax.Node, inLoop bool)
	walk = func(n syntax.Node, inLoop bool) {
		if found || n == nil {
			return
		}
		syntax.Inspect(n, func(cur syntax.Node) bool {
			if found || cur == nil {
				return false
			}
			switch x := cur.(type) {
			case *syntax.FuncLit:
				return false // Nested closure has its own defer frame
			case *syntax.ForStmt:
				walk(x.Body, true)
				return false
			case *syntax.CallStmt:
				if x.Tok == syntax.Defer && inLoop {
					found = true
					return false
				}
			}
			return true
		})
	}
	for _, st := range stmts {
		walk(st, false)
	}
	return found
}

func (fb *funcBuilder) emitLoopReallocIfDef(lhs syntax.Expr, isDef bool, line uint32) []Stmt {
	if !isDef || fb.loopDepth == 0 {
		return nil
	}
	var out []Stmt
	var elems []syntax.Expr
	if lst, ok := lhs.(*syntax.ListExpr); ok {
		elems = lst.ElemList
	} else if lhs != nil {
		elems = []syntax.Expr{lhs}
	}
	for _, le := range elems {
		if nm, ok := le.(*syntax.Name); ok && nm.Value != "_" {
			if v, ok := fb.b.cp.Info.Defs[nm].(*types2.Var); ok {
				idx := fb.addLocal(v, false)
				out = append(out, Stmt{Kind: StmtReallocLocal, LocalIdx: idx, Line: line})
			}
		}
	}
	return out
}

func (fb *funcBuilder) lowerStmts(list []syntax.Stmt) []Stmt {
	out := make([]Stmt, 0, len(list))
	for _, st := range list {
		fb.cost++
		switch s := st.(type) {
		case *syntax.ReturnStmt:
			line := fb.b.encodePos(s.Pos())
			effSig := fb.sig
			if fb.rangeFuncDepth > 0 && fb.rfOuterSig != nil {
				effSig = fb.rfOuterSig
			}
			var ret Expr
			if s.Results != nil {
				if lst, ok := s.Results.(*syntax.ListExpr); ok {
					// Go spec order of evaluation: evaluate call/recv expressions left-to-right
					// before loading non-call operands (e.g. `return o, o.unmarshal()`).
					hasLateCall := false
					for i := 1; i < len(lst.ElemList); i++ {
						if syntaxExprHasCall(lst.ElemList[i]) {
							hasLateCall = true
							break
						}
					}
					hoisted := make([]int32, len(lst.ElemList))
					for i := range hoisted {
						hoisted[i] = -1
					}
					if hasLateCall {
						for i, re := range lst.ElemList {
							if !syntaxExprHasCall(re) {
								continue
							}
							ev := fb.lowerExpr(re)
							var dstTid TypeID
							if effSig != nil && i < effSig.Results().Len() {
								dstT := fb.resolveType(effSig.Results().At(i).Type())
								srcT := fb.resolveType(fb.b.cp.Info.Types[re].Type)
								ev = fb.maybeBoxInterface(ev, srcT, dstT, line)
								dstTid = fb.b.internType(dstT)
							} else {
								dstTid = ev.Type
							}
							tmpIdx := fb.addSyntheticLocal(fmt.Sprintf("__ret_call_%d_%d", line, i), dstTid)
							out = append(out, Stmt{
								Kind:     StmtAssign,
								LocalIdx: tmpIdx,
								Expr:     ev,
								Line:     line,
							})
							hoisted[i] = tmpIdx
						}
					}
					args := make([]Expr, len(lst.ElemList))
					var resTypes []TypeID
					for i, re := range lst.ElemList {
						if hoisted[i] >= 0 {
							dstTid := fb.body.Locals[hoisted[i]].Type
							args[i] = Expr{Kind: ExprLocal, Type: dstTid, LocalIdx: hoisted[i], Line: line}
							resTypes = append(resTypes, dstTid)
							continue
						}
						ev := fb.lowerExpr(re)
						if effSig != nil && i < effSig.Results().Len() {
							dstT := fb.resolveType(effSig.Results().At(i).Type())
							srcT := fb.resolveType(fb.b.cp.Info.Types[re].Type)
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
					if effSig != nil && effSig.Results().Len() == 1 {
						dstT := fb.resolveType(effSig.Results().At(0).Type())
						srcT := fb.resolveType(fb.b.cp.Info.Types[s.Results].Type)
						ret = fb.maybeBoxInterface(ret, srcT, dstT, line)
					} else if effSig != nil && effSig.Results().Len() > 1 {
						if srcTup, ok := fb.resolveType(fb.b.cp.Info.Types[s.Results].Type).(*types2.Tuple); ok && srcTup.Len() == effSig.Results().Len() {
							needBox := false
							for i := 0; i < srcTup.Len(); i++ {
								dstT := fb.resolveType(effSig.Results().At(i).Type())
								if dstIface, ok := dstT.Underlying().(*types2.Interface); ok {
									srcIface, srcIsIface := srcTup.At(i).Type().Underlying().(*types2.Interface)
									if !srcIsIface || !types2.Identical(srcIface, dstIface) {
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
									dt := fb.resolveType(effSig.Results().At(i).Type())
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
			} else if fb.rangeFuncDepth > 0 && len(fb.rfNamedResultVars) > 0 {
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				args := make([]Expr, len(fb.rfNamedResultVars))
				resTypes := make([]TypeID, len(fb.rfNamedResultVars))
				for i, rv := range fb.rfNamedResultVars {
					vTid := fb.b.internType(fb.resolveType(rv.Type()))
					if fIdx, isCap := fb.captured[rv]; isCap {
						pTid := fb.b.internPointerTo(vTid)
						cellPtr := Expr{Kind: ExprField, Type: pTid, BoolVal: true, FieldIdx: fIdx, Args: []Expr{envLoad}, Line: line}
						args[i] = Expr{Kind: ExprDeref, Type: vTid, Args: []Expr{cellPtr}, Line: line}
					} else {
						args[i] = Expr{Kind: ExprConstInt, Type: vTid, IntVal: 0, Line: line}
					}
					resTypes[i] = vTid
				}
				if len(args) == 1 {
					ret = args[0]
				} else {
					ret = Expr{Kind: ExprTuple, Type: fb.b.internTupleTypes(resTypes), Args: args, Line: line}
				}
			}
			if fb.rangeFuncDepth > 0 && fb.rfDidRetField >= 0 {
				boolTid := fb.b.internType(types2.Typ[types2.Bool])
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				if fb.rfRetValField >= 0 && ret.Kind != ExprInvalid {
					rPtrTid := fb.b.internPointerTo(fb.rfRetTid)
					rCell := Expr{Kind: ExprField, Type: rPtrTid, BoolVal: true, FieldIdx: fb.rfRetValField, Args: []Expr{envLoad}, Line: line}
					out = append(out, Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: fb.rfRetTid, Args: []Expr{rCell}, Line: line},
						Expr:   ret,
						Line:   line,
					})
				}
				bPtrTid := fb.b.internPointerTo(boolTid)
				bCell := Expr{Kind: ExprField, Type: bPtrTid, BoolVal: true, FieldIdx: fb.rfDidRetField, Args: []Expr{envLoad}, Line: line}
				out = append(out,
					Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: boolTid, Args: []Expr{bCell}, Line: line},
						Expr:   Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: line},
						Line:   line,
					},
				)
				if fb.rfStateField >= 0 {
					i32Tid := fb.b.internType(types2.Typ[types2.Int32])
					sPtrTid := fb.b.internPointerTo(i32Tid)
					sCell := Expr{Kind: ExprField, Type: sPtrTid, BoolVal: true, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
					out = append(out, Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
						Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line},
						Line:   line,
					})
				}
				out = append(out,
					Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line}, Line: line},
				)
				continue
			}
			out = append(out, Stmt{Kind: StmtReturn, Expr: ret, Line: line})

		case *syntax.AssignStmt:
			line := fb.b.encodePos(s.Pos())
			// Handle x++ / x-- (syntax represents IncDec as AssignStmt with Rhs == nil).
			if s.Rhs == nil && (s.Op == syntax.Add || s.Op == syntax.Sub) {
				tgt, pre := fb.prepareAssignTarget(s.Lhs, line)
				out = append(out, pre...)
				lhsExpr := tgt.read(fb, line)
				one := Expr{Kind: ExprConstInt, Type: lhsExpr.Type, IntVal: 1, Line: line}
				if int(lhsExpr.Type) < len(fb.b.pkg.Types) {
					switch fb.b.pkg.Types[lhsExpr.Type].Kind {
					case TypeFloat32, TypeFloat64:
						one = Expr{Kind: ExprConstFloat, Type: lhsExpr.Type, FloatVal: 1.0, Line: line}
					case TypeComplex64, TypeComplex128:
						one = Expr{Kind: ExprConstComplex, Type: lhsExpr.Type, FloatVal: 1.0, Line: line}
					}
				}
				rhs := Expr{Kind: ExprBinary, Type: lhsExpr.Type, Op: mapBinOp(s.Op), Args: []Expr{lhsExpr, one}, Line: line}
				out = append(out, tgt.write(fb, rhs, line))
				continue
			}
			// Handle multi-LHS assignments (e.g. a, b := 1, 2 or q, r := divmod(x, y) or v, ok := m[k]).
			if lhsList, ok := s.Lhs.(*syntax.ListExpr); ok {
				// Phase 1 (Go spec): evaluate all LHS index/indirection/map targets left-to-right
				// BEFORE evaluating RHS expressions and BEFORE performing any assignment.
				targets := make([]assignTarget, len(lhsList.ElemList))
				for i, le := range lhsList.ElemList {
					tgt, pre := fb.prepareAssignTarget(le, line)
					targets[i] = tgt
					out = append(out, pre...)
				}
				if rhsList, ok := s.Rhs.(*syntax.ListExpr); ok && len(lhsList.ElemList) == len(rhsList.ElemList) {
					// Evaluate all RHS into temps (preserving parallel swap semantics `a, b = b, a`).
					tmps := make([]int32, len(rhsList.ElemList))
					rhsTypes := make([]types2.Type, len(rhsList.ElemList))
					for i, re := range rhsList.ElemList {
						ev := fb.lowerExpr(re)
						rhsTypes[i] = fb.resolveType(fb.b.cp.Info.Types[re].Type)
						tidx := int32(len(fb.body.Locals))
						fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tmp"), Type: ev.Type})
						tmps[i] = tidx
						out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tidx, Expr: ev, Line: line})
					}
					out = append(out, fb.emitLoopReallocIfDef(s.Lhs, s.Op == syntax.Def, line)...)
					for i, le := range lhsList.ElemList {
						tExpr := Expr{Kind: ExprLocal, Type: fb.body.Locals[tmps[i]].Type, LocalIdx: tmps[i], Line: line}
						tExpr = fb.maybeBoxInterface(tExpr, rhsTypes[i], fb.resolveType(fb.b.cp.Info.Types[le].Type), line)
						out = append(out, targets[i].write(fb, tExpr, line))
					}
					continue
				}
				// Multi-return RHS (e.g. q, r := f() or v, ok := m[k] or v, ok := <-ch).
				rhsExpr := fb.lowerMultiValueRHS(s.Rhs, line)
				tmpIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tuple"), Type: rhsExpr.Type})
				out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: rhsExpr, Line: line})
				out = append(out, fb.emitLoopReallocIfDef(s.Lhs, s.Op == syntax.Def, line)...)
				rhsTuple, _ := fb.resolveType(fb.b.cp.Info.Types[s.Rhs].Type).(*types2.Tuple)
				for i, le := range lhsList.ElemList {
					if ln, ok := le.(*syntax.Name); ok && ln.Value == "_" {
						continue
					}
					dstType := fb.resolveType(fb.b.cp.Info.Types[le].Type)
					var srcType types2.Type
					if rhsTuple != nil && i < rhsTuple.Len() {
						srcType = rhsTuple.At(i).Type()
					}
					var elemTid TypeID
					if int(rhsExpr.Type) < len(fb.b.pkg.Types) && i < len(fb.b.pkg.Types[rhsExpr.Type].Fields) {
						elemTid = fb.b.pkg.Types[rhsExpr.Type].Fields[i].Type
					}
					if elemTid == 0 {
						elemTid = fb.b.internType(dstType)
					}
					ext := Expr{
						Kind:     ExprExtract,
						Type:     elemTid,
						FieldIdx: int32(i),
						Args:     []Expr{{Kind: ExprLocal, Type: rhsExpr.Type, LocalIdx: tmpIdx, Line: line}},
						Line:     line,
					}
					if srcType != nil && dstType != nil {
						ext = fb.maybeBoxInterface(ext, srcType, dstType, line)
					}
					out = append(out, targets[i].write(fb, ext, line))
				}
				if int(rhsExpr.Type) < len(fb.b.pkg.Types) && fb.b.pkg.Types[rhsExpr.Type].HasPointers {
					out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: Expr{Kind: ExprConstNil, Type: rhsExpr.Type, Line: line}, Line: line})
				}
				continue
			}
			if name, ok := s.Lhs.(*syntax.Name); ok && name.Value == "_" {
				out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.Rhs), Line: line})
				continue
			}
			// Fast path for simple single-LHS `=` when neither LHS nor RHS contains a
			// call/recv (so RHS cannot mutate LHS base/index variables), avoiding
			// unnecessary `.lhs.p` stack temps.
			if (s.Op == 0 || s.Op == syntax.Def) && !syntaxExprHasCall(s.Lhs) && !syntaxExprHasCall(s.Rhs) {
				rhs := fb.lowerExpr(s.Rhs)
				rhs = fb.maybeBoxInterface(rhs, fb.resolveType(fb.b.cp.Info.Types[s.Rhs].Type), fb.resolveType(fb.b.cp.Info.Types[s.Lhs].Type), line)
				out = append(out, fb.emitLoopReallocIfDef(s.Lhs, s.Op == syntax.Def, line)...)
				out = append(out, fb.assignTo(s.Lhs, rhs, line))
				continue
			}
			tgt, pre := fb.prepareAssignTarget(s.Lhs, line)
			out = append(out, pre...)
			rhs := fb.lowerExpr(s.Rhs)
			if s.Op != 0 && s.Op != syntax.Def {
				lhsVal := tgt.read(fb, line)
				if s.Op == syntax.AndNot {
					rhs = Expr{
						Kind: ExprBinary,
						Type: lhsVal.Type,
						Op:   BinAnd,
						Args: []Expr{
							lhsVal,
							{Kind: ExprUnary, Type: rhs.Type, Op: BinXor, Args: []Expr{rhs}, Line: line},
						},
						Line: line,
					}
				} else {
					rhs = Expr{
						Kind: ExprBinary,
						Type: lhsVal.Type,
						Op:   mapBinOp(s.Op),
						Args: []Expr{lhsVal, rhs},
						Line: line,
					}
				}
			} else {
				rhs = fb.maybeBoxInterface(rhs, fb.resolveType(fb.b.cp.Info.Types[s.Rhs].Type), fb.resolveType(fb.b.cp.Info.Types[s.Lhs].Type), line)
			}
			if tgt.kind != 0 {
				rhsIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rhs"), Type: rhs.Type})
				out = append(out, Stmt{Kind: StmtAssign, LocalIdx: rhsIdx, Expr: rhs, Line: line})
				rhs = Expr{Kind: ExprLocal, Type: rhs.Type, LocalIdx: rhsIdx, Line: line}
			}
			out = append(out, fb.emitLoopReallocIfDef(s.Lhs, s.Op == syntax.Def, line)...)
			out = append(out, tgt.write(fb, rhs, line))

		case *syntax.DeclStmt:
			for _, d := range s.DeclList {
				if vd, ok := d.(*syntax.VarDecl); ok {
					line := fb.b.encodePos(vd.Pos())
					// Check multi-return var decl: `var a, b = f()` or `var a, ok = m[k]`
					if vd.Values != nil && len(vd.NameList) > 1 {
						if _, isList := vd.Values.(*syntax.ListExpr); !isList {
							rhsExpr := fb.lowerMultiValueRHS(vd.Values, line)
							tmpIdx := int32(len(fb.body.Locals))
							fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".tuple"), Type: rhsExpr.Type})
							out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: rhsExpr, Line: line})
							rhsTuple, _ := fb.resolveType(fb.b.cp.Info.Types[vd.Values].Type).(*types2.Tuple)
							for i, name := range vd.NameList {
								if name.Value == "_" {
									continue
								}
								if v, ok := fb.b.cp.Info.Defs[name].(*types2.Var); ok {
									idx := fb.addLocal(v, false)
									var elemTid TypeID
									if int(rhsExpr.Type) < len(fb.b.pkg.Types) && i < len(fb.b.pkg.Types[rhsExpr.Type].Fields) {
										elemTid = fb.b.pkg.Types[rhsExpr.Type].Fields[i].Type
									}
									if elemTid == 0 {
										elemTid = fb.b.internType(v.Type())
									}
									ext := Expr{
										Kind:     ExprExtract,
										Type:     elemTid,
										FieldIdx: int32(i),
										Args:     []Expr{{Kind: ExprLocal, Type: rhsExpr.Type, LocalIdx: tmpIdx, Line: line}},
										Line:     line,
									}
									if rhsTuple != nil && i < rhsTuple.Len() {
										ext = fb.maybeBoxInterface(ext, rhsTuple.At(i).Type(), v.Type(), line)
									}
									if fb.loopDepth > 0 {
										out = append(out, Stmt{Kind: StmtReallocLocal, LocalIdx: idx, Line: line})
									}
									out = append(out, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: ext, Line: line})
								}
							}
							if int(rhsExpr.Type) < len(fb.b.pkg.Types) && fb.b.pkg.Types[rhsExpr.Type].HasPointers {
								out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tmpIdx, Expr: Expr{Kind: ExprConstNil, Type: rhsExpr.Type, Line: line}, Line: line})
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
							if fb.loopDepth > 0 {
								out = append(out, Stmt{Kind: StmtReallocLocal, LocalIdx: idx, Line: line})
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
			if tv, ok := fb.b.cp.Info.Types[s.Cond]; ok && tv.Value != nil && tv.Value.Kind() == constant.Bool {
				if constant.BoolVal(tv.Value) {
					if !stmtHasLabel(s.Else) {
						out = append(out, fb.lowerStmts(s.Then.List)...)
						continue
					}
				} else {
					if !stmtsHaveLabel(s.Then.List) {
						if s.Else != nil {
							if blk, ok := s.Else.(*syntax.BlockStmt); ok {
								out = append(out, fb.lowerStmts(blk.List)...)
							} else {
								out = append(out, fb.lowerStmts([]syntax.Stmt{s.Else})...)
							}
						}
						continue
					}
				}
			}
			st := Stmt{
				Kind: StmtIf,
				Cond: fb.lowerExpr(s.Cond),
				Body: fb.lowerStmts(s.Then.List),
				Line: fb.b.encodePos(s.Pos()),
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
			line := fb.b.encodePos(s.Pos())
			ownLbl := fb.pendingForLabel
			fb.pendingForLabel = 0
			// Go 1.22+ range over int OR slice/array/string/map/chan/func.
			fb.breakStack = append(fb.breakStack, 0)
			fb.loopDepth++
			if fb.rangeFuncDepth > 0 {
				fb.rangeFuncLoopNest++
			}
			if rc, ok := s.Init.(*syntax.RangeClause); ok {
				out = append(out, fb.lowerRange(rc, s.Body.List, ownLbl, line)...)
				fb.loopDepth--
				fb.breakStack = fb.breakStack[:len(fb.breakStack)-1]
				if fb.rangeFuncDepth > 0 {
					fb.rangeFuncLoopNest--
				}
				continue
			}
			var initDefIdxs []int32
			if s.Init != nil {
				out = append(out, fb.lowerStmts([]syntax.Stmt{s.Init})...)
				if as, ok := s.Init.(*syntax.AssignStmt); ok && as.Op == syntax.Def {
					var elems []syntax.Expr
					if lst, ok := as.Lhs.(*syntax.ListExpr); ok {
						elems = lst.ElemList
					} else if as.Lhs != nil {
						elems = []syntax.Expr{as.Lhs}
					}
					for _, le := range elems {
						if nm, ok := le.(*syntax.Name); ok && nm.Value != "_" {
							if v, ok := fb.b.cp.Info.Defs[nm].(*types2.Var); ok {
								if idx, ok := fb.locals[v]; ok {
									initDefIdxs = append(initDefIdxs, idx)
								}
							}
						}
					}
				}
			}
			fs := Stmt{
				Kind: StmtFor,
				Body: fb.lowerStmts(s.Body.List),
				Line: line,
			}
			if s.Cond != nil {
				fs.Cond = fb.lowerExpr(s.Cond)
			}
			// Go 1.22 per-iteration loop variable capture: clone escaping loop-header
			// vars into a fresh heap cell right before Post runs so closures captured
			// during iteration k keep value k while iteration k+1 mutates its own cell!
			var postStmts []Stmt
			for _, idx := range initDefIdxs {
				if fb.body.Locals[idx].Escapes {
					postStmts = append(postStmts, Stmt{
						Kind:     StmtReallocLocal,
						LocalIdx: idx,
						Expr:     Expr{Kind: ExprLocal, Type: fb.body.Locals[idx].Type, LocalIdx: idx, Line: line},
						Line:     line,
					})
				}
			}
			if s.Post != nil {
				postStmts = append(postStmts, fb.lowerStmts([]syntax.Stmt{s.Post})...)
			}
			fs.Post = postStmts
			fb.loopDepth--
			fb.breakStack = fb.breakStack[:len(fb.breakStack)-1]
			if fb.rangeFuncDepth > 0 {
				fb.rangeFuncLoopNest--
			}
			out = append(out, fs)

		case *syntax.SwitchStmt:
			out = append(out, fb.lowerSwitchLabeled(s, 0)...)

		case *syntax.SelectStmt:
			out = append(out, fb.lowerSelectLabeled(s, 0)...)

		case *syntax.BranchStmt:
			line := fb.b.encodePos(s.Pos())
			var lbl StrID
			if s.Label != nil {
				lbl = fb.b.pkg.Intern(s.Label.Value)
			}
			if fb.rangeFuncDepth > 0 && lbl != 0 && fb.rfExitField >= 0 &&
				(s.Tok == syntax.Break || s.Tok == syntax.Continue || s.Tok == syntax.Goto) {
				var matchedCode int64
				for _, j := range fb.rfExits {
					if j.tok == s.Tok && j.label == lbl {
						matchedCode = j.code
						break
					}
				}
				if matchedCode != 0 {
					i32Tid := fb.b.internType(types2.Typ[types2.Int32])
					i32PtrTid := fb.b.internPointerTo(i32Tid)
					boolTid := fb.b.internType(types2.Typ[types2.Bool])
					envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
					eCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfExitField, Args: []Expr{envLoad}, Line: line}
					out = append(out, Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{eCell}, Line: line},
						Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: matchedCode, Line: line},
						Line:   line,
					})
					if fb.rfStateField >= 0 {
						sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
						out = append(out, Stmt{
							Kind:   StmtAssignAddr,
							Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
							Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line},
							Line:   line,
						})
					}
					out = append(out, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line}, Line: line})
					continue
				}
			}
			switch s.Tok {
			case syntax.Break:
				if fb.rangeFuncDepth > 0 && lbl != 0 && lbl == fb.rfOwnLabel {
					boolTid := fb.b.internType(types2.Typ[types2.Bool])
					if fb.rfStateField >= 0 {
						i32Tid := fb.b.internType(types2.Typ[types2.Int32])
						i32PtrTid := fb.b.internPointerTo(i32Tid)
						envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
						sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
						out = append(out, Stmt{
							Kind:   StmtAssignAddr,
							Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
							Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line},
							Line:   line,
						})
					}
					out = append(out, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line}, Line: line})
				} else if lbl != 0 {
					if endLbl, ok := fb.labelBreak[lbl]; ok {
						out = append(out, Stmt{Kind: StmtGoto, Label: endLbl, Line: line})
					} else {
						out = append(out, Stmt{Kind: StmtBreak, Label: lbl, Line: line})
					}
				} else if n := len(fb.breakStack); n > 0 && fb.breakStack[n-1] != 0 {
					out = append(out, Stmt{Kind: StmtGoto, Label: fb.breakStack[n-1], Line: line})
				} else if fb.rangeFuncDepth > 0 && fb.rangeFuncLoopNest == 0 && len(fb.breakStack) == 0 {
					boolTid := fb.b.internType(types2.Typ[types2.Bool])
					if fb.rfStateField >= 0 {
						i32Tid := fb.b.internType(types2.Typ[types2.Int32])
						i32PtrTid := fb.b.internPointerTo(i32Tid)
						envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
						sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
						out = append(out, Stmt{
							Kind:   StmtAssignAddr,
							Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
							Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line},
							Line:   line,
						})
					}
					out = append(out, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line}, Line: line})
				} else {
					out = append(out, Stmt{Kind: StmtBreak, Line: line})
				}
			case syntax.Continue:
				if fb.rangeFuncDepth > 0 && ((lbl == 0 && fb.rangeFuncLoopNest == 0) || (lbl != 0 && lbl == fb.rfOwnLabel)) {
					boolTid := fb.b.internType(types2.Typ[types2.Bool])
					if fb.rfStateField >= 0 {
						i32Tid := fb.b.internType(types2.Typ[types2.Int32])
						i32PtrTid := fb.b.internPointerTo(i32Tid)
						envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
						sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
						out = append(out, Stmt{
							Kind:   StmtAssignAddr,
							Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
							Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 0, Line: line},
							Line:   line,
						})
					}
					out = append(out, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: line}, Line: line})
				} else {
					out = append(out, Stmt{Kind: StmtContinue, Label: lbl, Line: line})
				}
			case syntax.Goto:
				out = append(out, Stmt{Kind: StmtGoto, Label: lbl, Line: line})
			case syntax.Fallthrough:
				if fb.fallthroughTarget != 0 {
					out = append(out, Stmt{Kind: StmtGoto, Label: fb.fallthroughTarget, Line: line})
				}
			}

		case *syntax.LabeledStmt:
			line := fb.b.encodePos(s.Pos())
			lbl := fb.b.pkg.Intern(s.Label.Value)
			if sw, ok := s.Stmt.(*syntax.SwitchStmt); ok {
				out = append(out, Stmt{Kind: StmtLabel, Label: lbl, Body: fb.lowerSwitchLabeled(sw, lbl), Line: line})
				continue
			}
			if sel, ok := s.Stmt.(*syntax.SelectStmt); ok {
				out = append(out, Stmt{Kind: StmtLabel, Label: lbl, Body: fb.lowerSelectLabeled(sel, lbl), Line: line})
				continue
			}
			if _, isFor := s.Stmt.(*syntax.ForStmt); isFor {
				fb.pendingForLabel = lbl
			}
			inner := fb.lowerStmts([]syntax.Stmt{s.Stmt})
			fb.pendingForLabel = 0
			// If labeling a loop (ForStmt), attach Label onto StmtFor for labeled break/continue
			// AND wrap in StmtLabel so `goto label` also jumps to the loop entry!
			if len(inner) > 0 && inner[len(inner)-1].Kind == StmtFor {
				inner[len(inner)-1].Label = lbl
			}
			out = append(out, Stmt{Kind: StmtLabel, Label: lbl, Body: inner, Line: line})

		case *syntax.BlockStmt:
			out = append(out, fb.lowerStmts(s.List)...)

		case *syntax.ExprStmt:
			out = append(out, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(s.X), Line: fb.b.encodePos(s.Pos())})

		case *syntax.SendStmt:
			line := fb.b.encodePos(s.Pos())
			chExpr := fb.lowerExpr(s.Chan)
			valExpr := fb.lowerExpr(s.Value)
			if cType, ok := fb.resolveType(fb.b.cp.Info.Types[s.Chan].Type).Underlying().(*types2.Chan); ok {
				valExpr = fb.maybeBoxInterface(valExpr, fb.resolveType(fb.b.cp.Info.Types[s.Value].Type), cType.Elem(), line)
			}
			out = append(out, Stmt{Kind: StmtChanSend, Target: chExpr, Expr: valExpr, Line: line})

		case *syntax.CallStmt:
			line := fb.b.encodePos(s.Pos())
			callExpr := fb.lowerExpr(s.Call)
			if s.Tok == syntax.Go {
				needWrap := callExpr.Kind == ExprExtCall ||
					callExpr.Kind == ExprIfaceCall ||
					callExpr.Kind == ExprBuiltin ||
					(callExpr.Kind == ExprCallClosure && (len(callExpr.Args) == 0 || callExpr.Args[0].Kind != ExprClosure))
				if needWrap {
					callExpr = fb.b.wrapGoCallTrampoline(callExpr, line)
				}
				out = append(out, Stmt{Kind: StmtGo, Expr: callExpr, Line: line})
			} else {
				// Unified per-frame LIFO defer stack: capture callee + args immediately
				// into a zero-arg func() closure (fast-pathing 0-arg closures directly).
				// Works uniformly across loops, panic-in-defer, and stackless coroutines.
				deferClosure := fb.b.wrapDeferClosure(callExpr, line)
				if fb.rangeFuncDepth > 0 && fb.hasRfDeferField {
					// Go 1.23+ range-over-func: defer inside a yield body attaches to the
					// enclosing function's defer frame, not the synthetic yield closure.
					envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
					dframeExpr := Expr{
						Kind:     ExprField,
						Type:     fb.b.internType(types2.Typ[types2.UnsafePointer]),
						FieldIdx: fb.rfDeferFrameField,
						Args:     []Expr{envLoad},
						Line:     line,
					}
					out = append(out, Stmt{Kind: StmtDefer, Cond: dframeExpr, Expr: deferClosure, Line: line})
				} else {
					out = append(out, Stmt{Kind: StmtDefer, Expr: deferClosure, Line: line})
				}
			}
		}
	}
	return out
}


type assignTarget struct {
	kind     uint8 // 0=simple Name/blank, 1=map(mIdx,kIdx), 2=ptr(*ptrIdx), 3=slice/arrptr idx(mIdx,kIdx), 4=ptr field chain(ptrIdx,fieldIdx), 5=ptr field arr idx(ptrIdx,fieldIdx,kIdx)
	orig     syntax.Expr
	mIdx     int32
	mTid     TypeID
	kIdx     int32
	kTid     TypeID
	vTid     TypeID
	ptrIdx   int32
	ptrTid   TypeID
	elemTid  TypeID
	baseType types2.Type
	fieldIdx []int
}

func (t assignTarget) targetExpr(fb *funcBuilder, line uint32) Expr {
	switch t.kind {
	case 1:
		return Expr{
			Kind: ExprIndex,
			Type: t.vTid,
			Args: []Expr{
				{Kind: ExprLocal, Type: t.mTid, LocalIdx: t.mIdx, Line: line},
				{Kind: ExprLocal, Type: t.kTid, LocalIdx: t.kIdx, Line: line},
			},
			Line: line,
		}
	case 2:
		return Expr{
			Kind: ExprDeref,
			Type: t.elemTid,
			Args: []Expr{{Kind: ExprLocal, Type: t.ptrTid, LocalIdx: t.ptrIdx, Line: line}},
			Line: line,
		}
	case 3:
		return Expr{
			Kind: ExprIndex,
			Type: t.vTid,
			Args: []Expr{
				{Kind: ExprLocal, Type: t.mTid, LocalIdx: t.mIdx, Line: line},
				{Kind: ExprLocal, Type: t.kTid, LocalIdx: t.kIdx, Line: line},
			},
			Line: line,
		}
	case 4:
		base := Expr{Kind: ExprLocal, Type: t.ptrTid, LocalIdx: t.ptrIdx, Line: line}
		return fb.walkFieldChain(base, t.baseType, t.fieldIdx, line)
	case 5:
		base := Expr{Kind: ExprLocal, Type: t.ptrTid, LocalIdx: t.ptrIdx, Line: line}
		field := fb.walkFieldChain(base, t.baseType, t.fieldIdx, line)
		return Expr{
			Kind: ExprIndex,
			Type: t.vTid,
			Args: []Expr{
				field,
				{Kind: ExprLocal, Type: t.kTid, LocalIdx: t.kIdx, Line: line},
			},
			Line: line,
		}
	default:
		return fb.lowerExpr(t.orig)
	}
}

func (t assignTarget) read(fb *funcBuilder, line uint32) Expr {
	return t.targetExpr(fb, line)
}

func (t assignTarget) write(fb *funcBuilder, rhs Expr, line uint32) Stmt {
	if t.kind == 0 {
		return fb.assignTo(t.orig, rhs, line)
	}
	return Stmt{
		Kind:   StmtAssignAddr,
		Target: t.targetExpr(fb, line),
		Expr:   rhs,
		Line:   line,
	}
}

func (fb *funcBuilder) prepareAssignTarget(lhs syntax.Expr, line uint32) (assignTarget, []Stmt) {
	u := lhs
	for {
		if pe, ok := u.(*syntax.ParenExpr); ok {
			u = pe.X
			continue
		}
		break
	}
	if _, isName := u.(*syntax.Name); isName {
		return assignTarget{kind: 0, orig: u}, nil
	}
	// Pure value-struct field chain rooted at a named variable (`result.Lo`, `a.b.c`):
	// its address is a fixed offset from the variable (zero pointer indirections,
	// cannot alias/mutate during RHS evaluation or nil-panic), so skip `.lhs.p` temps.
	if selRoot, isSel := u.(*syntax.SelectorExpr); isSel {
		cur := syntax.Expr(selRoot)
		pureValChain := true
		for {
			for {
				if pe, ok := cur.(*syntax.ParenExpr); ok {
					cur = pe.X
					continue
				}
				break
			}
			if _, isName := cur.(*syntax.Name); isName {
				break
			}
			se, ok := cur.(*syntax.SelectorExpr)
			if !ok {
				pureValChain = false
				break
			}
			sel := fb.b.cp.Info.Selections[se]
			if sel == nil || sel.Kind() != types2.FieldVal || sel.Indirect() {
				pureValChain = false
				break
			}
			baseT := fb.resolveType(fb.b.cp.Info.Types[se.X].Type)
			if baseT == nil {
				pureValChain = false
				break
			}
			if _, isPtr := baseT.Underlying().(*types2.Pointer); isPtr {
				pureValChain = false
				break
			}
			cur = se.X
		}
		if pureValChain {
			return assignTarget{kind: 0, orig: u}, nil
		}
	}
	if idxExpr, ok := u.(*syntax.IndexExpr); ok {
		xType := fb.resolveType(fb.b.cp.Info.Types[idxExpr.X].Type)
		if mType, ok := xType.Underlying().(*types2.Map); ok {
			mExpr := fb.lowerExpr(idxExpr.X)
			kExpr := fb.lowerExpr(idxExpr.Index)
			kExpr = fb.maybeBoxInterface(kExpr, fb.resolveType(fb.b.cp.Info.Types[idxExpr.Index].Type), mType.Key(), line)
			mIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.m"), Type: mExpr.Type})
			kIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.k"), Type: kExpr.Type})
			pre := []Stmt{
				{Kind: StmtAssign, LocalIdx: mIdx, Expr: mExpr, Line: line},
				{Kind: StmtAssign, LocalIdx: kIdx, Expr: kExpr, Line: line},
			}
			return assignTarget{
				kind: 1, orig: u,
				mIdx: mIdx, mTid: mExpr.Type,
				kIdx: kIdx, kTid: kExpr.Type,
				vTid: fb.b.internType(mType.Elem()),
			}, pre
		}
		// Slice or *[N]T indexing: evaluate base and index in Phase 1 WITHOUT triggering
		// bounds/nil panics until Phase 2 store (Go spec assignment order).
		isSliceOrPtrArr := false
		if _, isSl := xType.Underlying().(*types2.Slice); isSl {
			isSliceOrPtrArr = true
		} else if pt, isPtr := xType.Underlying().(*types2.Pointer); isPtr {
			if _, isArr := pt.Elem().Underlying().(*types2.Array); isArr {
				isSliceOrPtrArr = true
			}
		}
		if isSliceOrPtrArr {
			sExpr := fb.lowerExpr(idxExpr.X)
			kExpr := fb.lowerExpr(idxExpr.Index)
			mIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.s"), Type: sExpr.Type})
			kIdx := int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.i"), Type: kExpr.Type})
			pre := []Stmt{
				{Kind: StmtAssign, LocalIdx: mIdx, Expr: sExpr, Line: line},
				{Kind: StmtAssign, LocalIdx: kIdx, Expr: kExpr, Line: line},
			}
			return assignTarget{
				kind: 3, orig: u,
				mIdx: mIdx, mTid: sExpr.Type,
				kIdx: kIdx, kTid: kExpr.Type,
				vTid: fb.b.internType(fb.resolveType(fb.b.cp.Info.Types[u].Type)),
			}, pre
		}
		// Pointer-selected array field indexing `p.arr[i]`: evaluate pointer `p` and index `i`
		// in Phase 1 WITHOUT dereferencing `p` until Phase 2 store (`TestNilFieldArrayAssignmentOrder`).
		if selExpr, ok := idxExpr.X.(*syntax.SelectorExpr); ok {
			if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && sel.Kind() == types2.FieldVal && len(sel.Index()) > 0 {
				selBaseT := fb.resolveType(fb.b.cp.Info.Types[selExpr.X].Type)
				if _, isPtr := selBaseT.Underlying().(*types2.Pointer); isPtr {
					pExpr := fb.lowerExpr(selExpr.X)
					kExpr := fb.lowerExpr(idxExpr.Index)
					ptrIdx := int32(len(fb.body.Locals))
					fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.p"), Type: pExpr.Type})
					kIdx := int32(len(fb.body.Locals))
					fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.i"), Type: kExpr.Type})
					pre := []Stmt{
						{Kind: StmtAssign, LocalIdx: ptrIdx, Expr: pExpr, Line: line},
						{Kind: StmtAssign, LocalIdx: kIdx, Expr: kExpr, Line: line},
					}
					return assignTarget{
						kind: 5, orig: u,
						ptrIdx: ptrIdx, ptrTid: pExpr.Type,
						kIdx: kIdx, kTid: kExpr.Type,
						vTid:     fb.b.internType(fb.resolveType(fb.b.cp.Info.Types[u].Type)),
						baseType: selBaseT,
						fieldIdx: sel.Index(),
					}, pre
				}
			}
		}
	}
	// Pointer field selector `p.f`: evaluate `p` in Phase 1 WITHOUT nil-checking until Phase 2 store.
	if selExpr, ok := u.(*syntax.SelectorExpr); ok {
		if sel := fb.b.cp.Info.Selections[selExpr]; sel != nil && sel.Kind() == types2.FieldVal && len(sel.Index()) > 0 {
			selBaseT := fb.resolveType(fb.b.cp.Info.Types[selExpr.X].Type)
			if _, isPtr := selBaseT.Underlying().(*types2.Pointer); isPtr {
				pExpr := fb.lowerExpr(selExpr.X)
				ptrIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.p"), Type: pExpr.Type})
				pre := []Stmt{{Kind: StmtAssign, LocalIdx: ptrIdx, Expr: pExpr, Line: line}}
				return assignTarget{
					kind: 4, orig: u,
					ptrIdx: ptrIdx, ptrTid: pExpr.Type,
					elemTid:  fb.b.internType(fb.resolveType(fb.b.cp.Info.Types[u].Type)),
					baseType: selBaseT,
					fieldIdx: sel.Index(),
				}, pre
			}
		}
	}
	if op, ok := u.(*syntax.Operation); ok && op.Op == syntax.Mul && op.Y == nil {
		ptrExpr := fb.lowerExpr(op.X)
		elemTid := fb.b.internType(fb.resolveType(fb.b.cp.Info.Types[u].Type))
		ptrIdx := int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.p"), Type: ptrExpr.Type})
		pre := []Stmt{{Kind: StmtAssign, LocalIdx: ptrIdx, Expr: ptrExpr, Line: line}}
		return assignTarget{
			kind: 2, orig: u,
			ptrIdx: ptrIdx, ptrTid: ptrExpr.Type, elemTid: elemTid,
		}, pre
	}
	elemExpr := fb.lowerExpr(u)
	ptrTid := fb.b.internPointerTo(elemExpr.Type)
	addrExpr := Expr{Kind: ExprAddr, Type: ptrTid, Args: []Expr{elemExpr}, Line: line}
	ptrIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".lhs.p"), Type: ptrTid})
	pre := []Stmt{{Kind: StmtAssign, LocalIdx: ptrIdx, Expr: addrExpr, Line: line}}
	return assignTarget{
		kind: 2, orig: u,
		ptrIdx: ptrIdx, ptrTid: ptrTid, elemTid: elemExpr.Type,
	}, pre
}

func (fb *funcBuilder) lowerMultiValueRHS(rhs syntax.Expr, line uint32) Expr {
	if idxExpr, ok := rhs.(*syntax.IndexExpr); ok {
		if mType, ok := fb.resolveType(fb.b.cp.Info.Types[idxExpr.X].Type).Underlying().(*types2.Map); ok {
			valTid := fb.b.internType(mType.Elem())
			boolTid := fb.b.internType(types2.Typ[types2.Bool])
			tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
			mExpr := fb.lowerExpr(idxExpr.X)
			keyExpr := fb.lowerExpr(idxExpr.Index)
			keyExpr = fb.maybeBoxInterface(keyExpr, fb.resolveType(fb.b.cp.Info.Types[idxExpr.Index].Type), mType.Key(), line)
			return Expr{
				Kind: ExprMapIndexOk,
				Type: tupTid,
				Args: []Expr{mExpr, keyExpr},
				Line: line,
			}
		}
	} else if opExpr, ok := rhs.(*syntax.Operation); ok && opExpr.Op == syntax.Recv && opExpr.Y == nil {
		if cType, ok := fb.resolveType(fb.b.cp.Info.Types[opExpr.X].Type).Underlying().(*types2.Chan); ok {
			valTid := fb.b.internType(cType.Elem())
			boolTid := fb.b.internType(types2.Typ[types2.Bool])
			tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
			return Expr{
				Kind: ExprChanRecvOk,
				Type: tupTid,
				Args: []Expr{fb.lowerExpr(opExpr.X)},
				Line: line,
			}
		}
	} else if ae, ok := rhs.(*syntax.AssertExpr); ok {
		targetT := fb.resolveType(fb.b.cp.Info.Types[ae.Type].Type)
		valTid := fb.b.internType(targetT)
		boolTid := fb.b.internType(types2.Typ[types2.Bool])
		tupTid := fb.b.internTupleTypes([]TypeID{valTid, boolTid})
		return fb.makeTypeAssertExpr(targetT, fb.lowerExpr(ae.X), tupTid, true, line)
	}
	return fb.lowerExpr(rhs)
}

func syntaxHasCallOrRecv(e syntax.Expr) bool {
	found := false
	syntax.Inspect(e, func(n syntax.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *syntax.CallExpr:
			found = true
			return false
		case *syntax.Operation:
			if x.Op == syntax.Recv && x.Y == nil {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func (fb *funcBuilder) assignTo(lhs syntax.Expr, rhs Expr, line uint32) Stmt {
	if name, ok := lhs.(*syntax.Name); ok {
		if name.Value == "_" {
			return Stmt{Kind: StmtExpr, Expr: rhs, Line: line}
		}
		if v, ok := fb.objOf(name).(*types2.Var); ok {
			if fieldIdx, isCap := fb.captured[v]; isCap {
				// Store into captured variable's heap cell via *env.field_k.
				vTid := fb.b.internType(fb.resolveType(v.Type()))
				ptrTid := fb.b.internPointerTo(vTid)
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				cellPtr := Expr{Kind: ExprField, Type: ptrTid, BoolVal: true, FieldIdx: fieldIdx, Args: []Expr{envLoad}, Line: line}
				return Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprDeref, Type: vTid, Args: []Expr{cellPtr}, Line: line},
					Expr:   rhs,
					Line:   line,
				}
			}
			isPkgGlobal := v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
			if _, isLocal := fb.locals[v]; isLocal || !isPkgGlobal {
				idx := fb.addLocal(v, false)
				return Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: rhs, Line: line}
			}
			// Package-level global assignment (local or dot-imported external).
			var symID StrID
			if v.Pkg() != fb.b.cp.Pkg {
				symID = fb.b.recordExternalGlobal(v)
			} else {
				sym := GlobalSymbol(v)
				if gid, ok := fb.b.globalMap[v]; ok {
					sym = fb.b.pkg.Str(fb.b.pkg.Globals[gid].Sym)
				}
				symID = fb.b.pkg.Intern(sym)
			}
			return Stmt{
				Kind:   StmtAssignAddr,
				Target: Expr{Kind: ExprGlobal, Type: fb.b.internType(v.Type()), ExtSym: symID, Line: line},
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


// formalNamedSigArgType returns the callee's formal parameter TypeID for
// callExpr.Args[argIdx] when that formal parameter is a named function type
// (e.g. context.CancelFunc) and the argument is an unnamed signature. Preserving
// the named function type across synthetic `go` trampolines lets whole-program
// MaySuspend analysis keep named function types isolated from unrelated closures.
func (b *builder) formalNamedSigArgType(callExpr *Expr, argIdx int, argTid TypeID) TypeID {
	if argTid == 0 || int(argTid) >= len(b.pkg.Types) || b.pkg.Types[argTid].Kind != TypeSignature {
		return argTid
	}
	var formalTid TypeID
	switch callExpr.Kind {
	case ExprCall:
		if int(callExpr.FuncRef) < len(b.pkg.Funcs) {
			pts := b.pkg.Funcs[callExpr.FuncRef].ParamTypes
			if argIdx < len(pts) {
				formalTid = pts[argIdx]
			}
		}
	case ExprCallClosure:
		if argIdx >= 1 && len(callExpr.Args) >= 1 {
			sigTid := callExpr.Args[0].Type
			if int(sigTid) < len(b.pkg.Types) && b.pkg.Types[sigTid].Kind == TypeSignature {
				pi := 0
				for _, pf := range b.pkg.Types[sigTid].Fields {
					if pf.Offset != 0 {
						break
					}
					if pi == argIdx-1 {
						formalTid = pf.Type
						break
					}
					pi++
				}
			}
		}
	case ExprIfaceCall:
		if argIdx >= 1 && len(callExpr.Args) >= 1 {
			ifaceTid := callExpr.Args[0].Type
			if int(ifaceTid) < len(b.pkg.Types) && b.pkg.Types[ifaceTid].Kind == TypeInterface &&
				int(callExpr.FieldIdx) >= 0 && int(callExpr.FieldIdx) < len(b.pkg.Types[ifaceTid].Fields) {
				sigTid := b.pkg.Types[ifaceTid].Fields[callExpr.FieldIdx].Type
				if int(sigTid) < len(b.pkg.Types) && b.pkg.Types[sigTid].Kind == TypeSignature {
					pi := 0
					for _, pf := range b.pkg.Types[sigTid].Fields {
						if pf.Offset != 0 {
							break
						}
						if pi == argIdx-1 {
							formalTid = pf.Type
							break
						}
						pi++
					}
				}
			}
		}
	}
	if formalTid != 0 && int(formalTid) < len(b.pkg.Types) &&
		b.pkg.Types[formalTid].Kind == TypeSignature && b.pkg.Types[formalTid].Name != 0 {
		return formalTid
	}
	return argTid
}

// wrapGoCallTrampoline wraps a cross-package, interface, or indirect closure
// `go` statement call in a synthetic local function so mir/coro lowers it
// uniformly to $alloc/$resume/$spawn.
func (b *builder) wrapGoCallTrampoline(callExpr Expr, line uint32) Expr {
	b.anonSeq++
	sym := fmt.Sprintf("%s.go$%d", b.pkg.Path, b.anonSeq)
	fid := FuncID(len(b.pkg.Funcs))

	pNames := make([]StrID, len(callExpr.Args))
	pTypes := make([]TypeID, len(callExpr.Args))
	locals := make([]LocalVar, len(callExpr.Args))
	fwdArgs := make([]Expr, len(callExpr.Args))
	for i, a := range callExpr.Args {
		pn := b.pkg.Intern(fmt.Sprintf("a%d", i))
		pt := b.formalNamedSigArgType(&callExpr, i, a.Type)
		pNames[i] = pn
		pTypes[i] = pt
		locals[i] = LocalVar{Name: pn, Type: pt, IsParam: true}
		fwdArgs[i] = Expr{Kind: ExprLocal, Type: pt, LocalIdx: int32(i), Line: line}
	}
	inner := callExpr
	inner.Args = fwdArgs

	trampFlags := FlagHasBody
	if callExpr.Kind == ExprCall && int(callExpr.FuncRef) < len(b.pkg.Funcs) &&
		(b.pkg.Funcs[callExpr.FuncRef].Flags&FlagUintptrEscapes) != 0 {
		trampFlags |= FlagUintptrEscapes
	}
	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:         fid,
		Name:       b.pkg.Intern(sym),
		Sym:        b.pkg.Intern(sym),
		ParamNames: pNames,
		ParamTypes: pTypes,
		Flags:      trampFlags,
	})
	b.pkg.Bodies[fid] = &FuncBody{
		Func:   fid,
		Locals: locals,
		Stmts: []Stmt{
			{Kind: StmtExpr, Expr: inner, Line: line},
			{Kind: StmtReturn, Line: line},
		},
	}
	return Expr{
		Kind:    ExprCall,
		FuncRef: fid,
		Args:    callExpr.Args,
		Line:    line,
	}
}

// wrapDeferClosure wraps any deferred call into a uniform zero-arg `func()`
// closure capturing its callee and arguments immediately by value, so dynamic
// per-frame LIFO loop defer stacks can invoke it with a single {code, env} pair.
func (b *builder) wrapDeferClosure(callExpr Expr, line uint32) Expr {
	// Fast path: `defer fn()` where fn is already a zero-arg closure (0 extra alloc!).
	if callExpr.Kind == ExprCallClosure && len(callExpr.Args) == 1 {
		return callExpr.Args[0]
	}

	voidSig := types2.NewSignatureType(nil, nil, nil, nil, nil, false)
	voidSigTid := b.internType(voidSig)

	ptrSz := int64(b.cp.Target.PointerSize)
	fnPtrTid := b.internType(types2.Typ[types2.UnsafePointer])
	envStructTid := TypeID(len(b.pkg.Types))
	b.pkg.Types = append(b.pkg.Types, TypeDesc{})
	envFields := make([]FieldDesc, len(callExpr.Args)+1)
	envFields[0] = FieldDesc{
		Name:   b.pkg.Intern(".fn"),
		Type:   fnPtrTid,
		Offset: 0,
	}
	var off int64 = ptrSz
	var maxAlign int64 = ptrSz
	hasPtrs := false
	isUintptrEscapes := callExpr.Kind == ExprCall && int(callExpr.FuncRef) < len(b.pkg.Funcs) &&
		(b.pkg.Funcs[callExpr.FuncRef].Flags&FlagUintptrEscapes) != 0
	intTid := b.internType(types2.Typ[types2.Int])
	capArgs := make([]Expr, len(callExpr.Args))
	origArgTids := make([]TypeID, len(callExpr.Args))
	for i, a := range callExpr.Args {
		at := a.Type
		if at == 0 {
			at = intTid
		}
		origArgTids[i] = at
		capArgs[i] = a
		if isUintptrEscapes && int(at) < len(b.pkg.Types) && b.pkg.Types[at].Kind == TypeUintptr {
			// //go:uintptrescapes: store captured uintptr argument as unsafe.Pointer in the
			// deferred closure environment so GC keeps the referenced object alive until defer runs.
			at = fnPtrTid
			capArgs[i] = Expr{Kind: ExprConvert, Type: fnPtrTid, Args: []Expr{a}, Line: line}
		}
		var sz, al int64 = int64(b.cp.Target.GoWordSize), int64(b.cp.Target.GoWordSize)
		if int(at) < len(b.pkg.Types) {
			td := b.pkg.Types[at]
			if td.Size > 0 {
				sz = td.Size
			}
			if td.Align > 0 {
				al = td.Align
			}
			if td.HasPointers || td.Kind == TypePointer || td.Kind == TypeSlice || td.Kind == TypeString || td.Kind == TypeInterface || td.Kind == TypeSignature || td.Kind == TypeMap || td.Kind == TypeChan || td.Kind == TypeUnsafePtr {
				hasPtrs = true
			}
		}
		if al > maxAlign {
			maxAlign = al
		}
		if al > 1 && off%al != 0 {
			off += al - (off % al)
		}
		envFields[i+1] = FieldDesc{
			Name:   b.pkg.Intern(fmt.Sprintf("a%d", i)),
			Type:   at,
			Offset: off,
		}
		off += sz
	}
	if maxAlign > 1 && off%maxAlign != 0 {
		off += maxAlign - (off % maxAlign)
	}
	b.pkg.Types[envStructTid] = TypeDesc{
		Kind:        TypeStruct,
		Size:        off,
		Align:       maxAlign,
		HasPointers: hasPtrs,
		Fields:      envFields,
	}
	envPtrTid := b.internPointerTo(envStructTid)

	b.anonSeq++
	fnName := fmt.Sprintf("defer$%d", b.anonSeq)
	if callExpr.Kind == ExprRecover {
		fnName = fmt.Sprintf("defer_rec$%d", b.anonSeq)
	}
	fnSym := b.pkg.Path + "." + fnName
	fid := FuncID(len(b.pkg.Funcs))

	envLoad := Expr{Kind: ExprLocal, Type: envPtrTid, LocalIdx: 0, Line: line}
	fwdArgs := make([]Expr, len(callExpr.Args))
	for i := range callExpr.Args {
		fExpr := Expr{
			Kind:     ExprField,
			Type:     envFields[i+1].Type,
			FieldIdx: int32(i + 1),
			Args:     []Expr{envLoad},
			Line:     line,
		}
		if origArgTids[i] != envFields[i+1].Type {
			fExpr = Expr{Kind: ExprConvert, Type: origArgTids[i], Args: []Expr{fExpr}, Line: line}
		}
		fwdArgs[i] = fExpr
	}
	inner := callExpr
	inner.Args = fwdArgs

	b.pkg.Funcs = append(b.pkg.Funcs, FuncSummary{
		ID:         fid,
		Name:       b.pkg.Intern(fnName),
		Sym:        b.pkg.Intern(fnSym),
		SigType:    voidSigTid,
		ParamNames: []StrID{b.pkg.Intern(".env")},
		ParamTypes: []TypeID{envPtrTid},
		Flags:      FlagHasBody | FlagExportableBody,
	})
	b.pkg.Bodies[fid] = &FuncBody{
		Func: fid,
		Locals: []LocalVar{
			{Name: b.pkg.Intern(".env"), Type: envPtrTid, IsParam: true},
		},
		Stmts: []Stmt{
			{Kind: StmtExpr, Expr: inner, Line: line},
			{Kind: StmtReturn, Line: line},
		},
	}
	return Expr{
		Kind:     ExprClosure,
		Type:     voidSigTid,
		FuncRef:  fid,
		FieldIdx: int32(envStructTid),
		BoolVal:  callExpr.Kind == ExprIfaceCall,
		Args:     capArgs,
		Line:     line,
	}
}
