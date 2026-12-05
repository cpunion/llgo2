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
						cellPtr := Expr{Kind: ExprField, Type: pTid, FieldIdx: fIdx, Args: []Expr{envLoad}, Line: line}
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
					rCell := Expr{Kind: ExprField, Type: rPtrTid, FieldIdx: fb.rfRetValField, Args: []Expr{envLoad}, Line: line}
					out = append(out, Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: fb.rfRetTid, Args: []Expr{rCell}, Line: line},
						Expr:   ret,
						Line:   line,
					})
				}
				bPtrTid := fb.b.internPointerTo(boolTid)
				bCell := Expr{Kind: ExprField, Type: bPtrTid, FieldIdx: fb.rfDidRetField, Args: []Expr{envLoad}, Line: line}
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
					sCell := Expr{Kind: ExprField, Type: sPtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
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

func (fb *funcBuilder) lowerRange(rc *syntax.RangeClause, body []syntax.Stmt, ownLabel StrID, line uint32) []Stmt {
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
		case *types2.Pointer:
			if _, isArr := u.Elem().Underlying().(*types2.Array); isArr {
				return fb.lowerRangeSeq(rc, body, line)
			}
		case *types2.Map:
			return fb.lowerRangeMap(rc, u, body, line)
		case *types2.Chan:
			return fb.lowerRangeChan(rc, u, body, line)
		case *types2.Signature:
			return fb.lowerRangeFunc(rc, u, body, ownLabel, line)
		}
	}
	return fb.lowerRangeInt(rc, body, line)
}

func rangeBodyHasReturn(stmts []syntax.Stmt) bool {
	found := false
	for _, st := range stmts {
		syntax.Inspect(st, func(n syntax.Node) bool {
			if found {
				return false
			}
			if _, isFL := n.(*syntax.FuncLit); isFL {
				return false
			}
			if _, isRet := n.(*syntax.ReturnStmt); isRet {
				found = true
				return false
			}
			return true
		})
	}
	return found
}

func rangeBodyHasDefer(stmts []syntax.Stmt) bool {
	found := false
	for _, st := range stmts {
		syntax.Inspect(st, func(n syntax.Node) bool {
			if found {
				return false
			}
			if _, isFL := n.(*syntax.FuncLit); isFL {
				return false
			}
			if cs, ok := n.(*syntax.CallStmt); ok && cs.Tok == syntax.Defer {
				found = true
				return false
			}
			return true
		})
	}
	return found
}

// lowerRangeFunc lowers Go 1.23+ range-over-func (`for k, v := range seq`)
// by synthesizing a yield closure `func(env, params...) bool` and invoking `seq(yield)`.
func (fb *funcBuilder) lowerRangeFunc(rc *syntax.RangeClause, seqSig *types2.Signature, body []syntax.Stmt, ownLabel StrID, line uint32) []Stmt {
	seqExpr := fb.lowerExpr(rc.X)
	boolTid := fb.b.internType(types2.Typ[types2.Bool])

	var yieldSig *types2.Signature
	if seqSig.Params().Len() >= 1 {
		yieldSig, _ = fb.resolveType(seqSig.Params().At(0).Type()).Underlying().(*types2.Signature)
	}
	if yieldSig == nil {
		return nil
	}

	// Collect LHS nodes (0, 1, or 2 vars).
	var lhsElems []syntax.Expr
	if rc.Lhs != nil {
		if lst, ok := rc.Lhs.(*syntax.ListExpr); ok {
			lhsElems = lst.ElemList
		} else {
			lhsElems = []syntax.Expr{rc.Lhs}
		}
	}

	// Collect free outer variables referenced inside body (and non-def LHS).
	var capVars []*types2.Var
	capSeen := make(map[*types2.Var]bool)
	scanNode := func(root syntax.Node) {
		if root == nil {
			return
		}
		syntax.Inspect(root, func(n syntax.Node) bool {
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
	}
	if !rc.Def {
		for _, le := range lhsElems {
			scanNode(le)
		}
	}
	for _, st := range body {
		scanNode(st)
	}

	hasRet := rangeBodyHasReturn(body)
	hasDefer := rangeBodyHasDefer(body)
	var rfNamedResultVars []*types2.Var
	if hasRet {
		if fb.rangeFuncDepth > 0 && len(fb.rfNamedResultVars) > 0 {
			rfNamedResultVars = fb.rfNamedResultVars
		} else if len(fb.namedResults) > 0 && fb.sig != nil && fb.sig.Results().Len() > 0 {
			for i := 0; i < fb.sig.Results().Len(); i++ {
				rv := fb.sig.Results().At(i)
				if rv.Name() != "" {
					rfNamedResultVars = append(rfNamedResultVars, rv)
				}
			}
		}
		for _, rv := range rfNamedResultVars {
			if _, isOuter := fb.locals[rv]; isOuter || fb.captured[rv] != 0 {
				if !capSeen[rv] {
					capSeen[rv] = true
					capVars = append(capVars, rv)
				}
			}
		}
	}
	var preOut []Stmt
	var didRetIdx int32 = -1
	var retValIdx int32 = -1
	var outerRetTid TypeID
	var rfDidRetField int32 = -1
	var rfRetValField int32 = -1
	var hasRfDeferField bool
	var rfDeferFrameField int32

	// Build inline *funcval env struct { .fn unsafe.Pointer, *T0, *T1, ... [, *bool, *OuterRet] }.
	ptrSz := int64(fb.b.cp.Target.PointerSize)
	fnPtrTid := fb.b.internType(types2.Typ[types2.UnsafePointer])
	envStructTid := TypeID(len(fb.b.pkg.Types))
	fb.b.pkg.Types = append(fb.b.pkg.Types, TypeDesc{})
	envFields := make([]FieldDesc, 0, len(capVars)+3)
	envFields = append(envFields, FieldDesc{
		Name:   fb.b.pkg.Intern(".fn"),
		Type:   fnPtrTid,
		Offset: 0,
	})
	capMap := make(map[*types2.Var]int32, len(capVars))
	capPtrExprs := make([]Expr, 0, len(capVars)+2)

	for i, cv := range capVars {
		vTid := fb.b.internType(fb.resolveType(cv.Type()))
		pTid := fb.b.internPointerTo(vTid)
		envFields = append(envFields, FieldDesc{
			Name:   fb.b.pkg.Intern(cv.Name()),
			Type:   pTid,
			Offset: int64(len(envFields)) * ptrSz,
		})
		capMap[cv] = int32(i + 1)
		if lidx, isLocal := fb.locals[cv]; isLocal {
			fb.body.Locals[lidx].Escapes = true
			capPtrExprs = append(capPtrExprs, Expr{
				Kind: ExprAddr,
				Type: pTid,
				Args: []Expr{{Kind: ExprLocal, Type: vTid, LocalIdx: lidx, Line: line}},
				Line: line,
			})
		} else if outerFieldIdx, isOuterCap := fb.captured[cv]; isOuterCap {
			envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
			capPtrExprs = append(capPtrExprs, Expr{Kind: ExprField, Type: pTid, FieldIdx: outerFieldIdx, Args: []Expr{envLoad}, Line: line})
		}
	}

	effOuterSig := fb.sig
	if fb.rangeFuncDepth > 0 && fb.rfOuterSig != nil {
		effOuterSig = fb.rfOuterSig
	}
	if hasRet {
		didRetIdx = int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rf.ret"), Type: boolTid, Escapes: true})
		preOut = append(preOut, Stmt{
			Kind:     StmtAssign,
			LocalIdx: didRetIdx,
			Expr:     Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line},
			Line:     line,
		})
		bPtrTid := fb.b.internPointerTo(boolTid)
		rfDidRetField = int32(len(envFields))
		envFields = append(envFields, FieldDesc{
			Name:   fb.b.pkg.Intern(".rf.ret"),
			Type:   bPtrTid,
			Offset: int64(len(envFields)) * ptrSz,
		})
		capPtrExprs = append(capPtrExprs, Expr{
			Kind: ExprAddr,
			Type: bPtrTid,
			Args: []Expr{{Kind: ExprLocal, Type: boolTid, LocalIdx: didRetIdx, Line: line}},
			Line: line,
		})
		if effOuterSig != nil && effOuterSig.Results().Len() > 0 {
			if effOuterSig.Results().Len() == 1 {
				outerRetTid = fb.b.internType(fb.resolveType(effOuterSig.Results().At(0).Type()))
			} else {
				rts := make([]TypeID, effOuterSig.Results().Len())
				for i := 0; i < effOuterSig.Results().Len(); i++ {
					rts[i] = fb.b.internType(fb.resolveType(effOuterSig.Results().At(i).Type()))
				}
				outerRetTid = fb.b.internTupleTypes(rts)
			}
			retValIdx = int32(len(fb.body.Locals))
			fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rf.val"), Type: outerRetTid, Escapes: true})
			rPtrTid := fb.b.internPointerTo(outerRetTid)
			rfRetValField = int32(len(envFields))
			envFields = append(envFields, FieldDesc{
				Name:   fb.b.pkg.Intern(".rf.val"),
				Type:   rPtrTid,
				Offset: int64(len(envFields)) * ptrSz,
			})
			capPtrExprs = append(capPtrExprs, Expr{
				Kind: ExprAddr,
				Type: rPtrTid,
				Args: []Expr{{Kind: ExprLocal, Type: outerRetTid, LocalIdx: retValIdx, Line: line}},
				Line: line,
			})
		}
	}

	// Go 1.23+ rangefunc state machine:
	//   state 0 = ready for next yield
	//   state 1 = active inside loop body (or panicked during body)
	//   state 2 = loop exited (returned false / break / return / outer jump / seq finished)
	i32Tid := fb.b.internType(types2.Typ[types2.Int32])
	i32PtrTid := fb.b.internPointerTo(i32Tid)
	stateIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rf.state"), Type: i32Tid, Escapes: true})
	preOut = append(preOut, Stmt{
		Kind:     StmtAssign,
		LocalIdx: stateIdx,
		Expr:     Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 0, Line: line},
		Line:     line,
	})
	rfStateField := int32(len(envFields))
	envFields = append(envFields, FieldDesc{
		Name:   fb.b.pkg.Intern(".rf.state"),
		Type:   i32PtrTid,
		Offset: int64(len(envFields)) * ptrSz,
	})
	capPtrExprs = append(capPtrExprs, Expr{
		Kind: ExprAddr,
		Type: i32PtrTid,
		Args: []Expr{{Kind: ExprLocal, Type: i32Tid, LocalIdx: stateIdx, Line: line}},
		Line: line,
	})

	// Detect outer jumps (goto / labeled break / labeled continue targeting labels outside body).
	innerLabels := make(map[string]bool)
	for _, st := range body {
		syntax.Inspect(st, func(n syntax.Node) bool {
			if _, isFL := n.(*syntax.FuncLit); isFL {
				return false
			}
			if ls, ok := n.(*syntax.LabeledStmt); ok && ls.Label != nil {
				innerLabels[ls.Label.Value] = true
			}
			return true
		})
	}
	var rfExits []rfOuterJump
	exitSeen := make(map[string]bool)
	ownLabelStr := ""
	if ownLabel != 0 {
		ownLabelStr = fb.b.pkg.Str(ownLabel)
	}
	for _, st := range body {
		syntax.Inspect(st, func(n syntax.Node) bool {
			if _, isFL := n.(*syntax.FuncLit); isFL {
				return false
			}
			if bs, ok := n.(*syntax.BranchStmt); ok && bs.Label != nil &&
				(bs.Tok == syntax.Break || bs.Tok == syntax.Continue || bs.Tok == syntax.Goto) {
				if ownLabelStr != "" && bs.Label.Value == ownLabelStr &&
					(bs.Tok == syntax.Break || bs.Tok == syntax.Continue) {
					// break/continue targeting this range-over-func's own label is handled directly inside yield!
					return true
				}
				if !innerLabels[bs.Label.Value] {
					key := fmt.Sprintf("%d:%s", bs.Tok, bs.Label.Value)
					if !exitSeen[key] {
						exitSeen[key] = true
						rfExits = append(rfExits, rfOuterJump{
							tok:   bs.Tok,
							label: fb.b.pkg.Intern(bs.Label.Value),
							code:  int64(len(rfExits) + 1),
						})
					}
				}
			}
			return true
		})
	}
	var exitCodeIdx int32 = -1
	var rfExitField int32 = -1
	if len(rfExits) > 0 {
		exitCodeIdx = int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rf.exit"), Type: i32Tid, Escapes: true})
		preOut = append(preOut, Stmt{
			Kind:     StmtAssign,
			LocalIdx: exitCodeIdx,
			Expr:     Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 0, Line: line},
			Line:     line,
		})
		rfExitField = int32(len(envFields))
		envFields = append(envFields, FieldDesc{
			Name:   fb.b.pkg.Intern(".rf.exit"),
			Type:   i32PtrTid,
			Offset: int64(len(envFields)) * ptrSz,
		})
		capPtrExprs = append(capPtrExprs, Expr{
			Kind: ExprAddr,
			Type: i32PtrTid,
			Args: []Expr{{Kind: ExprLocal, Type: i32Tid, LocalIdx: exitCodeIdx, Line: line}},
			Line: line,
		})
	}

	if hasDefer {
		hasRfDeferField = true
		rfDeferFrameField = int32(len(envFields))
		envFields = append(envFields, FieldDesc{
			Name:   fb.b.pkg.Intern(".rf.dframe"),
			Type:   fnPtrTid,
			Offset: int64(len(envFields)) * ptrSz,
		})
		if fb.rangeFuncDepth > 0 && fb.hasRfDeferField {
			envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
			capPtrExprs = append(capPtrExprs, Expr{
				Kind:     ExprField,
				Type:     fnPtrTid,
				FieldIdx: fb.rfDeferFrameField,
				Args:     []Expr{envLoad},
				Line:     line,
			})
		} else {
			if !fb.hasRfDeferLocal {
				dframeIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".rf.dframe"), Type: fnPtrTid})
				fb.hasRfDeferLocal = true
				fb.rfDeferLocalIdx = dframeIdx
			}
			preOut = append(preOut, Stmt{
				Kind:     StmtDefer,
				LocalIdx: fb.rfDeferLocalIdx,
				Line:     line,
			})
			capPtrExprs = append(capPtrExprs, Expr{
				Kind:     ExprLocal,
				Type:     fnPtrTid,
				LocalIdx: fb.rfDeferLocalIdx,
				Line:     line,
			})
		}
	}

	fb.b.pkg.Types[envStructTid] = TypeDesc{
		Kind:        TypeStruct,
		Size:        int64(len(envFields)) * ptrSz,
		Align:       ptrSz,
		PtrBytes:    int64(len(envFields)) * ptrSz,
		HasPointers: len(envFields) > 0,
		Fields:      envFields,
	}
	envPtrTid := fb.b.internPointerTo(envStructTid)

	// Synthesize yield function `<pkg>.yield$N(env *Env, p0, ...) bool`.
	fb.b.anonSeq++
	fnName := fmt.Sprintf("yield$%d", fb.b.anonSeq)
	fnSym := fb.b.pkg.Path + "." + fnName
	fid := FuncID(len(fb.b.pkg.Funcs))

	yieldSigTid := fb.b.internType(yieldSig)
	pNames := []StrID{fb.b.pkg.Intern(".env")}
	pTypes := []TypeID{envPtrTid}
	for i := 0; i < yieldSig.Params().Len(); i++ {
		p := yieldSig.Params().At(i)
		pNames = append(pNames, fb.b.pkg.Intern(fmt.Sprintf("p%d", i)))
		pTypes = append(pTypes, fb.b.internType(fb.resolveType(p.Type())))
	}
	fb.b.pkg.Funcs = append(fb.b.pkg.Funcs, FuncSummary{
		ID:          fid,
		Name:        fb.b.pkg.Intern(fnName),
		Sym:         fb.b.pkg.Intern(fnSym),
		SigType:     yieldSigTid,
		ParamNames:  pNames,
		ParamTypes:  pTypes,
		ResultTypes: []TypeID{boolTid},
		Flags:       FlagHasBody | FlagExportableBody,
	})

	cfb := &funcBuilder{
		b:              fb.b,
		sig:            yieldSig,
		typeSubst:      fb.typeSubst,
		localTypeSubst: fb.localTypeSubst,
		body:           &FuncBody{Func: fid},
		locals:         make(map[*types2.Var]int32),
		captured:       capMap,
		envLocalIdx:    0,
		envPtrType:     envPtrTid,
		rangeFuncDepth: fb.rangeFuncDepth + 1,
		rfDidRetField:     rfDidRetField,
		rfRetValField:     rfRetValField,
		rfRetTid:          outerRetTid,
		rfOuterSig:        effOuterSig,
		rfNamedResultVars: rfNamedResultVars,
		hasRfDeferField:   hasRfDeferField,
		rfDeferFrameField: rfDeferFrameField,
		rfStateField:      rfStateField,
		rfExitField:       rfExitField,
		rfOwnLabel:        ownLabel,
		rfExits:           rfExits,
	}
	cfb.body.Locals = append(cfb.body.Locals, LocalVar{
		Name:    fb.b.pkg.Intern(".env"),
		Type:    envPtrTid,
		IsParam: true,
	})
	paramLocalIdx := make([]int32, yieldSig.Params().Len())
	for i := 0; i < yieldSig.Params().Len(); i++ {
		pt := pTypes[i+1]
		idx := int32(len(cfb.body.Locals))
		cfb.body.Locals = append(cfb.body.Locals, LocalVar{
			Name:    pNames[i+1],
			Type:    pt,
			IsParam: true,
		})
		paramLocalIdx[i] = idx
	}

	var yStmts []Stmt
	// Guard against illegal yield calls after body panic (state==1) or loop exit (state==2).
	{
		envLoad := Expr{Kind: ExprLocal, Type: envPtrTid, LocalIdx: 0, Line: line}
		stateCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: rfStateField, Args: []Expr{envLoad}, Line: line}
		stateVal := Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{stateCell}, Line: line}
		strTid := fb.b.internType(types2.Typ[types2.String])
		anyT := types2.Universe.Lookup("any").Type()
		panicBodyMsg := cfb.maybeBoxInterface(
			Expr{Kind: ExprConstString, Type: strTid, StrVal: fb.b.pkg.Intern("runtime error: range function continued iteration after loop body panic"), Line: line},
			types2.Typ[types2.String], anyT, line,
		)
		panicExitMsg := cfb.maybeBoxInterface(
			Expr{Kind: ExprConstString, Type: strTid, StrVal: fb.b.pkg.Intern("runtime error: range function continued iteration after function for loop body returned false"), Line: line},
			types2.Typ[types2.String], anyT, line,
		)
		yStmts = append(yStmts,
			Stmt{
				Kind: StmtIf,
				Cond: Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{stateVal, {Kind: ExprConstInt, Type: i32Tid, IntVal: 1, Line: line}}, Line: line},
				Body: []Stmt{{Kind: StmtExpr, Expr: Expr{Kind: ExprPanic, Args: []Expr{panicBodyMsg}, Line: line}, Line: line}},
				Line: line,
			},
			Stmt{
				Kind: StmtIf,
				Cond: Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{stateVal, {Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line}}, Line: line},
				Body: []Stmt{{Kind: StmtExpr, Expr: Expr{Kind: ExprPanic, Args: []Expr{panicExitMsg}, Line: line}, Line: line}},
				Line: line,
			},
			Stmt{
				Kind:   StmtAssignAddr,
				Target: stateVal,
				Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 1, Line: line},
				Line:   line,
			},
		)
	}
	for i, le := range lhsElems {
		if i >= len(paramLocalIdx) {
			break
		}
		if nm, ok := le.(*syntax.Name); ok && nm.Value == "_" {
			continue
		}
		pRef := Expr{Kind: ExprLocal, Type: pTypes[i+1], LocalIdx: paramLocalIdx[i], Line: line}
		if rc.Def {
			if nm, ok := le.(*syntax.Name); ok {
				if v, ok := fb.objOf(nm).(*types2.Var); ok {
					vIdx := cfb.addLocal(v, false)
					srcT := fb.resolveType(yieldSig.Params().At(i).Type())
					dstT := fb.resolveType(v.Type())
					yStmts = append(yStmts, Stmt{Kind: StmtAssign, LocalIdx: vIdx, Expr: cfb.maybeBoxInterface(pRef, srcT, dstT, line), Line: line})
					continue
				}
			}
		}
		srcT := fb.resolveType(yieldSig.Params().At(i).Type())
		dstT := fb.resolveType(fb.b.cp.Info.Types[le].Type)
		yStmts = append(yStmts, cfb.assignTo(le, cfb.maybeBoxInterface(pRef, srcT, dstT, line), line))
	}
	yStmts = append(yStmts, cfb.lowerStmts(body)...)
	{
		envLoad := Expr{Kind: ExprLocal, Type: envPtrTid, LocalIdx: 0, Line: line}
		stateCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: rfStateField, Args: []Expr{envLoad}, Line: line}
		yStmts = append(yStmts, Stmt{
			Kind:   StmtAssignAddr,
			Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{stateCell}, Line: line},
			Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 0, Line: line},
			Line:   line,
		})
	}
	yStmts = append(yStmts, Stmt{
		Kind: StmtReturn,
		Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: line},
		Line: line,
	})
	cfb.body.Stmts = yStmts
	fb.b.pkg.Bodies[fid] = cfb.body
	if cfb.hasLoop {
		fb.b.pkg.Funcs[fid].Flags |= FlagLoopPreempt
	}

	yieldClosure := Expr{
		Kind:     ExprClosure,
		Type:     yieldSigTid,
		FuncRef:  fid,
		FieldIdx: int32(envStructTid),
		Args:     capPtrExprs,
		Line:     line,
	}
	callSeq := Expr{
		Kind: ExprCallClosure,
		Args: []Expr{seqExpr, yieldClosure},
		Line: line,
	}
	out := append(preOut,
		Stmt{Kind: StmtExpr, Expr: callSeq, Line: line},
		Stmt{Kind: StmtAssign, LocalIdx: stateIdx, Expr: Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line}, Line: line},
	)
	if len(rfExits) > 0 && exitCodeIdx >= 0 {
		exitRef := Expr{Kind: ExprLocal, Type: i32Tid, LocalIdx: exitCodeIdx, Line: line}
		for _, j := range rfExits {
			var jumpStmts []Stmt
			if fb.rangeFuncDepth > 0 && fb.rfOwnLabel != 0 && j.label == fb.rfOwnLabel &&
				(j.tok == syntax.Break || j.tok == syntax.Continue) {
				// Inner rangefunc jumped directly to the enclosing rangefunc's own label!
				envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
				wantState := int64(2)
				wantRet := false
				if j.tok == syntax.Continue {
					wantState = 0
					wantRet = true
				}
				if fb.rfStateField >= 0 {
					sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
					jumpStmts = append(jumpStmts, Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
						Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: wantState, Line: line},
						Line:   line,
					})
				}
				jumpStmts = append(jumpStmts, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: wantRet, Line: line}, Line: line})
			} else if fb.rangeFuncDepth > 0 && fb.rfExitField >= 0 {
				// Propagate outer jump through nested rangefunc!
				var outerCode int64
				for _, oj := range fb.rfExits {
					if oj.tok == j.tok && oj.label == j.label {
						outerCode = oj.code
						break
					}
				}
				if outerCode != 0 {
					envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
					eCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfExitField, Args: []Expr{envLoad}, Line: line}
					jumpStmts = append(jumpStmts, Stmt{
						Kind:   StmtAssignAddr,
						Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{eCell}, Line: line},
						Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: outerCode, Line: line},
						Line:   line,
					})
					if fb.rfStateField >= 0 {
						sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
						jumpStmts = append(jumpStmts, Stmt{
							Kind:   StmtAssignAddr,
							Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
							Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line},
							Line:   line,
						})
					}
					jumpStmts = append(jumpStmts, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line}, Line: line})
				}
			}
			if len(jumpStmts) == 0 {
				switch j.tok {
				case syntax.Break:
					if endLbl, ok := fb.labelBreak[j.label]; ok {
						jumpStmts = []Stmt{{Kind: StmtGoto, Label: endLbl, Line: line}}
					} else {
						jumpStmts = []Stmt{{Kind: StmtBreak, Label: j.label, Line: line}}
					}
				case syntax.Continue:
					jumpStmts = []Stmt{{Kind: StmtContinue, Label: j.label, Line: line}}
				case syntax.Goto:
					jumpStmts = []Stmt{{Kind: StmtGoto, Label: j.label, Line: line}}
				}
			}
			out = append(out, Stmt{
				Kind: StmtIf,
				Cond: Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{exitRef, {Kind: ExprConstInt, Type: i32Tid, IntVal: j.code, Line: line}}, Line: line},
				Body: jumpStmts,
				Line: line,
			})
		}
	}
	if hasRet {
		didRetRef := Expr{Kind: ExprLocal, Type: boolTid, LocalIdx: didRetIdx, Line: line}
		var retBody []Stmt
		if fb.rangeFuncDepth > 0 && fb.rfDidRetField >= 0 {
			// Propagate return through enclosing range-over-func yield closure!
			envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
			if retValIdx >= 0 && fb.rfRetValField >= 0 {
				retRef := Expr{Kind: ExprLocal, Type: outerRetTid, LocalIdx: retValIdx, Line: line}
				rPtrTid := fb.b.internPointerTo(fb.rfRetTid)
				rCell := Expr{Kind: ExprField, Type: rPtrTid, FieldIdx: fb.rfRetValField, Args: []Expr{envLoad}, Line: line}
				retBody = append(retBody, Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprDeref, Type: fb.rfRetTid, Args: []Expr{rCell}, Line: line},
					Expr:   retRef,
					Line:   line,
				})
			}
			bPtrTid := fb.b.internPointerTo(boolTid)
			bCell := Expr{Kind: ExprField, Type: bPtrTid, FieldIdx: fb.rfDidRetField, Args: []Expr{envLoad}, Line: line}
			retBody = append(retBody, Stmt{
				Kind:   StmtAssignAddr,
				Target: Expr{Kind: ExprDeref, Type: boolTid, Args: []Expr{bCell}, Line: line},
				Expr:   Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: line},
				Line:   line,
			})
			if fb.rfStateField >= 0 {
				sCell := Expr{Kind: ExprField, Type: i32PtrTid, FieldIdx: fb.rfStateField, Args: []Expr{envLoad}, Line: line}
				retBody = append(retBody, Stmt{
					Kind:   StmtAssignAddr,
					Target: Expr{Kind: ExprDeref, Type: i32Tid, Args: []Expr{sCell}, Line: line},
					Expr:   Expr{Kind: ExprConstInt, Type: i32Tid, IntVal: 2, Line: line},
					Line:   line,
				})
			}
			retBody = append(retBody, Stmt{Kind: StmtReturn, Expr: Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: false, Line: line}, Line: line})
		} else if retValIdx >= 0 {
			retRef := Expr{Kind: ExprLocal, Type: outerRetTid, LocalIdx: retValIdx, Line: line}
			if len(fb.namedResults) == 1 {
				retBody = append(retBody, Stmt{Kind: StmtAssign, LocalIdx: fb.namedResults[0], Expr: retRef, Line: line})
			} else if len(fb.namedResults) > 1 {
				for i, nidx := range fb.namedResults {
					retBody = append(retBody, Stmt{
						Kind:     StmtAssign,
						LocalIdx: nidx,
						Expr:     Expr{Kind: ExprExtract, Type: fb.body.Locals[nidx].Type, FieldIdx: int32(i), Args: []Expr{retRef}, Line: line},
						Line:     line,
					})
				}
			}
			retBody = append(retBody, Stmt{Kind: StmtReturn, Expr: retRef, Line: line})
		} else {
			retBody = append(retBody, Stmt{Kind: StmtReturn, Line: line})
		}
		out = append(out, Stmt{
			Kind: StmtIf,
			Cond: didRetRef,
			Body: retBody,
			Line: line,
		})
	}
	return out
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
	var keyDstT, valDstT types2.Type
	if len(lhsElems) >= 1 {
		if n, ok := lhsElems[0].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				keyIdx = fb.addLocal(v, false)
				keyDstT = fb.resolveType(v.Type())
			}
		}
	}
	if len(lhsElems) >= 2 {
		if n, ok := lhsElems[1].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
				valDstT = fb.resolveType(v.Type())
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
	var mkTgt, mvTgt assignTarget
	hasMKTgt, hasMVTgt := false, false
	if len(lhsElems) >= 1 && keyIdx < 0 {
		if nm, ok := lhsElems[0].(*syntax.Name); !ok || nm.Value != "_" {
			var pre []Stmt
			mkTgt, pre = fb.prepareAssignTarget(lhsElems[0], line)
			loopBody = append(loopBody, pre...)
			hasMKTgt = true
		}
	}
	if len(lhsElems) >= 2 && valIdx < 0 {
		if nm, ok := lhsElems[1].(*syntax.Name); !ok || nm.Value != "_" {
			var pre []Stmt
			mvTgt, pre = fb.prepareAssignTarget(lhsElems[1], line)
			loopBody = append(loopBody, pre...)
			hasMVTgt = true
		}
	}
	if keyIdx >= 0 {
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: keyIdx, Line: line})
		}
		kExt := Expr{Kind: ExprExtract, Type: keyTid, FieldIdx: 0, Args: []Expr{stepVar}, Line: line}
		if keyDstT != nil {
			kExt = fb.maybeBoxInterface(kExt, mType.Key(), keyDstT, line)
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: keyIdx, Expr: kExt, Line: line})
	} else if hasMKTgt {
		kExt := Expr{Kind: ExprExtract, Type: keyTid, FieldIdx: 0, Args: []Expr{stepVar}, Line: line}
		if tv, ok := fb.b.cp.Info.Types[lhsElems[0]]; ok && tv.Type != nil {
			kExt = fb.maybeBoxInterface(kExt, mType.Key(), fb.resolveType(tv.Type), line)
		}
		loopBody = append(loopBody, mkTgt.write(fb, kExt, line))
	}
	if valIdx >= 0 {
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: valIdx, Line: line})
		}
		vExt := Expr{Kind: ExprExtract, Type: valTid, FieldIdx: 1, Args: []Expr{stepVar}, Line: line}
		if valDstT != nil {
			vExt = fb.maybeBoxInterface(vExt, mType.Elem(), valDstT, line)
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: vExt, Line: line})
	} else if hasMVTgt {
		vExt := Expr{Kind: ExprExtract, Type: valTid, FieldIdx: 1, Args: []Expr{stepVar}, Line: line}
		if tv, ok := fb.b.cp.Info.Types[lhsElems[1]]; ok && tv.Type != nil {
			vExt = fb.maybeBoxInterface(vExt, mType.Elem(), fb.resolveType(tv.Type), line)
		}
		loopBody = append(loopBody, mvTgt.write(fb, vExt, line))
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
	var valDstT types2.Type
	if rc.Lhs != nil {
		if n, ok := rc.Lhs.(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
				valDstT = fb.resolveType(v.Type())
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
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: valIdx, Line: line})
		}
		vExt := Expr{Kind: ExprExtract, Type: elemTid, FieldIdx: 0, Args: []Expr{tupVar}, Line: line}
		if valDstT != nil {
			vExt = fb.maybeBoxInterface(vExt, cType.Elem(), valDstT, line)
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: vExt, Line: line})
	} else if rc.Lhs != nil {
		if nm, ok := rc.Lhs.(*syntax.Name); !ok || nm.Value != "_" {
			vExt := Expr{Kind: ExprExtract, Type: elemTid, FieldIdx: 0, Args: []Expr{tupVar}, Line: line}
			if tv, ok := fb.b.cp.Info.Types[rc.Lhs]; ok && tv.Type != nil {
				vExt = fb.maybeBoxInterface(vExt, cType.Elem(), fb.resolveType(tv.Type), line)
			}
			loopBody = append(loopBody, fb.assignTo(rc.Lhs, vExt, line))
		}
	}
	if int(tupTid) < len(fb.b.pkg.Types) && fb.b.pkg.Types[tupTid].HasPointers {
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: tupIdx, Expr: Expr{Kind: ExprConstNil, Type: tupTid, Line: line}, Line: line})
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
	var keyDstT, valDstT types2.Type
	if len(lhsElems) >= 1 {
		if n, ok := lhsElems[0].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				keyIdx = fb.addLocal(v, false)
				keyDstT = fb.resolveType(v.Type())
			}
		}
	}
	if len(lhsElems) >= 2 {
		if n, ok := lhsElems[1].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
				valDstT = fb.resolveType(v.Type())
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
	// Go spec: evaluate all non-Name LHS targets left-to-right BEFORE assigning either key or value.
	var skTgt, svTgt assignTarget
	hasSKTgt, hasSVTgt := false, false
	if len(lhsElems) >= 1 && keyIdx < 0 {
		if nm, ok := lhsElems[0].(*syntax.Name); !ok || nm.Value != "_" {
			var pre []Stmt
			skTgt, pre = fb.prepareAssignTarget(lhsElems[0], line)
			loopBody = append(loopBody, pre...)
			hasSKTgt = true
		}
	}
	if len(lhsElems) >= 2 && valIdx < 0 {
		if nm, ok := lhsElems[1].(*syntax.Name); !ok || nm.Value != "_" {
			var pre []Stmt
			svTgt, pre = fb.prepareAssignTarget(lhsElems[1], line)
			loopBody = append(loopBody, pre...)
			hasSVTgt = true
		}
	}
	if keyIdx >= 0 {
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: keyIdx, Line: line})
		}
		kVal := posVar
		if keyDstT != nil {
			kVal = fb.maybeBoxInterface(kVal, types2.Typ[types2.Int], keyDstT, line)
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: keyIdx, Expr: kVal, Line: line})
	} else if hasSKTgt {
		kVal := posVar
		if tv, ok := fb.b.cp.Info.Types[lhsElems[0]]; ok && tv.Type != nil {
			kVal = fb.maybeBoxInterface(kVal, types2.Typ[types2.Int], fb.resolveType(tv.Type), line)
		}
		loopBody = append(loopBody, skTgt.write(fb, kVal, line))
	}
	if valIdx >= 0 {
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: valIdx, Line: line})
		}
		vVal := Expr{Kind: ExprExtract, Type: runeTid, FieldIdx: 0, Args: []Expr{tupVar}, Line: line}
		if valDstT != nil {
			vVal = fb.maybeBoxInterface(vVal, types2.Typ[types2.Int32], valDstT, line)
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: vVal, Line: line})
	} else if hasSVTgt {
		vVal := Expr{Kind: ExprExtract, Type: runeTid, FieldIdx: 0, Args: []Expr{tupVar}, Line: line}
		if tv, ok := fb.b.cp.Info.Types[lhsElems[1]]; ok && tv.Type != nil {
			vVal = fb.maybeBoxInterface(vVal, types2.Typ[types2.Int32], fb.resolveType(tv.Type), line)
		}
		loopBody = append(loopBody, svTgt.write(fb, vVal, line))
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
	intTid := fb.b.internType(types2.Typ[types2.Int])
	boolTid := fb.b.internType(types2.Typ[types2.Bool])

	var lhsElems []syntax.Expr
	if rc.Lhs != nil {
		if lst, ok := rc.Lhs.(*syntax.ListExpr); ok {
			lhsElems = lst.ElemList
		} else {
			lhsElems = []syntax.Expr{rc.Lhs}
		}
	}
	usesVal := false
	if len(lhsElems) >= 2 {
		if nm, ok := lhsElems[1].(*syntax.Name); !ok || nm.Value != "_" {
			usesVal = true
		}
	}

	// Determine sequence element type and whether Go spec skips evaluating rc.X
	// (ranging over array/[N]T or *[N]T without reading elements must not dereference nil *p).
	xType := fb.resolveType(fb.b.cp.Info.Types[rc.X].Type)
	var seqElemT types2.Type
	var constArrLen int64 = -1
	if xType != nil {
		switch u := xType.Underlying().(type) {
		case *types2.Slice:
			seqElemT = u.Elem()
		case *types2.Array:
			seqElemT = u.Elem()
			constArrLen = u.Len()
		case *types2.Pointer:
			if arr, ok := u.Elem().Underlying().(*types2.Array); ok {
				seqElemT = arr.Elem()
				constArrLen = arr.Len()
			}
		}
	}

	var initStmts []Stmt
	var seqVar Expr
	var lenExpr Expr
	if !usesVal && constArrLen >= 0 {
		// Go spec (issue72844): only evaluate rc.X if it has function calls or channel receives;
		// when it does, evaluate the FULL expression (including `*` deref on nil)!
		if syntaxHasCallOrRecv(rc.X) {
			initStmts = append(initStmts, Stmt{Kind: StmtExpr, Expr: fb.lowerExpr(rc.X), Line: line})
		}
		lenExpr = Expr{Kind: ExprConstInt, Type: intTid, IntVal: constArrLen, Line: line}
	} else {
		seqExpr := fb.lowerExpr(rc.X)
		seqIdx := int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{
			Name: fb.b.pkg.Intern(".range.seq"),
			Type: seqExpr.Type,
		})
		seqVar = Expr{Kind: ExprLocal, Type: seqExpr.Type, LocalIdx: seqIdx, Line: line}
		initStmts = append(initStmts, Stmt{Kind: StmtAssign, LocalIdx: seqIdx, Expr: seqExpr, Line: line})
		lenExpr = Expr{Kind: ExprLen, Type: intTid, Args: []Expr{seqVar}, Line: line}
	}

	var userKeyIdx int32 = -1
	var keyDstT types2.Type
	var keyIdx int32 = -1
	var valIdx int32 = -1
	var valType types2.Type

	if len(lhsElems) >= 1 {
		if n, ok := lhsElems[0].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				userKeyIdx = fb.addLocal(v, false)
				keyDstT = fb.resolveType(v.Type())
			}
		}
	}
	// Always use a synthetic loop counter so `for i = range s` leaves `i` at
	// the last valid index (not len(s)) and does not clobber `i` on empty s.
	keyIdx = int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".range.i"), Type: intTid})
	if len(lhsElems) >= 2 {
		if n, ok := lhsElems[1].(*syntax.Name); ok && n.Value != "_" {
			if v, ok := fb.objOf(n).(*types2.Var); ok {
				valIdx = fb.addLocal(v, false)
				valType = fb.resolveType(v.Type())
			}
		}
	}

	keyVar := Expr{Kind: ExprLocal, Type: intTid, LocalIdx: keyIdx, Line: line}
	zero := Expr{Kind: ExprConstInt, Type: intTid, IntVal: 0, Line: line}
	one := Expr{Kind: ExprConstInt, Type: intTid, IntVal: 1, Line: line}

	var loopBody []Stmt
	// Go spec: in `for a, b = range s`, LHS targets (e.g. `for i, a[i] = range s`)
	// are evaluated in parallel BEFORE either assignment takes effect!
	var kTgt, vTgt assignTarget
	hasKTgt, hasVTgt := false, false
	if len(lhsElems) >= 1 && userKeyIdx < 0 {
		if nm, ok := lhsElems[0].(*syntax.Name); !ok || nm.Value != "_" {
			var pre []Stmt
			kTgt, pre = fb.prepareAssignTarget(lhsElems[0], line)
			loopBody = append(loopBody, pre...)
			hasKTgt = true
		}
	}
	if usesVal && valIdx < 0 {
		var pre []Stmt
		vTgt, pre = fb.prepareAssignTarget(lhsElems[1], line)
		loopBody = append(loopBody, pre...)
		hasVTgt = true
	}

	var elemExpr Expr
	if usesVal {
		var elemTid TypeID
		if seqElemT != nil {
			elemTid = fb.b.internType(seqElemT)
		} else if valType != nil {
			elemTid = fb.b.internType(valType)
		} else if tv, ok := fb.b.cp.Info.Types[lhsElems[1]]; ok && tv.Type != nil {
			elemTid = fb.b.internType(fb.resolveType(tv.Type))
		}
		elemExpr = Expr{Kind: ExprIndex, Type: elemTid, Args: []Expr{seqVar, keyVar}, Line: line}
	}

	if userKeyIdx >= 0 {
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: userKeyIdx, Line: line})
		}
		kVal := keyVar
		if keyDstT != nil {
			kVal = fb.maybeBoxInterface(kVal, types2.Typ[types2.Int], keyDstT, line)
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: userKeyIdx, Expr: kVal, Line: line})
	} else if hasKTgt {
		kVal := keyVar
		if tv, ok := fb.b.cp.Info.Types[lhsElems[0]]; ok && tv.Type != nil {
			kVal = fb.maybeBoxInterface(kVal, types2.Typ[types2.Int], fb.resolveType(tv.Type), line)
		}
		loopBody = append(loopBody, kTgt.write(fb, kVal, line))
	}
	if valIdx >= 0 {
		vVal := elemExpr
		if seqElemT != nil && valType != nil {
			vVal = fb.maybeBoxInterface(vVal, seqElemT, valType, line)
		}
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: valIdx, Line: line})
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: valIdx, Expr: vVal, Line: line})
	} else if hasVTgt {
		vVal := elemExpr
		if seqElemT != nil {
			if tv, ok := fb.b.cp.Info.Types[lhsElems[1]]; ok && tv.Type != nil {
				vVal = fb.maybeBoxInterface(vVal, seqElemT, fb.resolveType(tv.Type), line)
			}
		}
		loopBody = append(loopBody, vTgt.write(fb, vVal, line))
	}
	loopBody = append(loopBody, fb.lowerStmts(body)...)

	initStmts = append(initStmts,
		Stmt{Kind: StmtAssign, LocalIdx: keyIdx, Expr: zero, Line: line},
		Stmt{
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
	)
	return initStmts
}

func (fb *funcBuilder) lowerRangeInt(rc *syntax.RangeClause, body []syntax.Stmt, line uint32) []Stmt {
	limitExpr := fb.lowerExpr(rc.X)
	limitIdx := int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name: fb.b.pkg.Intern(".range.lim"),
		Type: limitExpr.Type,
	})
	var userIterIdx int32 = -1
	var iterIdx int32
	if name, ok := rc.Lhs.(*syntax.Name); ok && name.Value != "_" {
		if v, ok := fb.objOf(name).(*types2.Var); ok {
			userIterIdx = fb.addLocal(v, false)
		}
	}
	iterIdx = int32(len(fb.body.Locals))
	fb.body.Locals = append(fb.body.Locals, LocalVar{
		Name: fb.b.pkg.Intern(".range.i"),
		Type: limitExpr.Type,
	})
	zero := Expr{Kind: ExprConstInt, Type: limitExpr.Type, IntVal: 0, Line: line}
	one := Expr{Kind: ExprConstInt, Type: limitExpr.Type, IntVal: 1, Line: line}
	iterVar := Expr{Kind: ExprLocal, Type: limitExpr.Type, LocalIdx: iterIdx, Line: line}
	limVar := Expr{Kind: ExprLocal, Type: limitExpr.Type, LocalIdx: limitIdx, Line: line}
	var loopBody []Stmt
	if userIterIdx >= 0 {
		if rc.Def {
			loopBody = append(loopBody, Stmt{Kind: StmtReallocLocal, LocalIdx: userIterIdx, Line: line})
		}
		loopBody = append(loopBody, Stmt{Kind: StmtAssign, LocalIdx: userIterIdx, Expr: iterVar, Line: line})
	} else if rc.Lhs != nil {
		if nm, ok := rc.Lhs.(*syntax.Name); !ok || nm.Value != "_" {
			loopBody = append(loopBody, fb.assignTo(rc.Lhs, iterVar, line))
		}
	}
	loopBody = append(loopBody, fb.lowerStmts(body)...)
	return []Stmt{
		{Kind: StmtAssign, LocalIdx: limitIdx, Expr: limitExpr, Line: line},
		{Kind: StmtAssign, LocalIdx: iterIdx, Expr: zero, Line: line},
		{
			Kind: StmtFor,
			Cond: Expr{Kind: ExprBinary, Type: fb.b.internType(types2.Typ[types2.Bool]), Op: BinLt, Args: []Expr{iterVar, limVar}, Line: line},
			Body: loopBody,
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
				cellPtr := Expr{Kind: ExprField, Type: ptrTid, FieldIdx: fieldIdx, Args: []Expr{envLoad}, Line: line}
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

func (fb *funcBuilder) nextSynthLabel(prefix string) StrID {
	fb.synthLabelSeq++
	return fb.b.pkg.Intern(fmt.Sprintf(".%s.%d", prefix, fb.synthLabelSeq))
}

func switchHasFallthrough(clauses []*syntax.CaseClause) bool {
	var check func(stmts []syntax.Stmt) bool
	check = func(stmts []syntax.Stmt) bool {
		for _, st := range stmts {
			switch s := st.(type) {
			case *syntax.BranchStmt:
				if s.Tok == syntax.Fallthrough {
					return true
				}
			case *syntax.BlockStmt:
				if check(s.List) {
					return true
				}
			case *syntax.IfStmt:
				if s.Then != nil && check(s.Then.List) {
					return true
				}
				if s.Else != nil && check([]syntax.Stmt{s.Else}) {
					return true
				}
			case *syntax.LabeledStmt:
				if check([]syntax.Stmt{s.Stmt}) {
					return true
				}
			}
		}
		return false
	}
	for _, cc := range clauses {
		if check(cc.Body) {
			return true
		}
	}
	return false
}

func (fb *funcBuilder) lowerSwitchLabeled(s *syntax.SwitchStmt, userLbl StrID) []Stmt {
	line := fb.b.encodePos(s.Pos())
	endLbl := fb.nextSynthLabel("sw.end")
	fb.breakStack = append(fb.breakStack, endLbl)
	if userLbl != 0 {
		if fb.labelBreak == nil {
			fb.labelBreak = make(map[StrID]StrID)
		}
		fb.labelBreak[userLbl] = endLbl
	}
	defer func() {
		fb.breakStack = fb.breakStack[:len(fb.breakStack)-1]
		if userLbl != 0 {
			delete(fb.labelBreak, userLbl)
		}
	}()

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
					db = append(db, Stmt{Kind: StmtAssign, LocalIdx: idx, Expr: xVar, Line: fb.b.encodePos(cc.Pos())})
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
			cLine := fb.b.encodePos(cc.Pos())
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
		out = append(out, Stmt{Kind: StmtLabel, Label: endLbl, Line: line})
		return out
	}

	// Value switch or tagless switch.
	boolTid := fb.b.internType(types2.Typ[types2.Bool])
	var tagVar Expr
	var tagType types2.Type
	hasTag := s.Tag != nil
	if hasTag {
		tagType = fb.resolveType(fb.b.cp.Info.Types[s.Tag].Type)
		tagExpr := fb.lowerExpr(s.Tag)
		tagIdx := int32(len(fb.body.Locals))
		fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sw"), Type: tagExpr.Type})
		out = append(out, Stmt{Kind: StmtAssign, LocalIdx: tagIdx, Expr: tagExpr, Line: line})
		tagVar = Expr{Kind: ExprLocal, Type: tagExpr.Type, LocalIdx: tagIdx, Line: line}
	}

	buildCaseCond := func(cc *syntax.CaseClause) Expr {
		cLine := fb.b.encodePos(cc.Pos())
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
				lhsVal := tagVar
				rhsVal := cVal
				ct := fb.resolveType(fb.b.cp.Info.Types[ce].Type)
				if tagType != nil && ct != nil {
					_, lIface := tagType.Underlying().(*types2.Interface)
					_, rIface := ct.Underlying().(*types2.Interface)
					if lIface && !rIface {
						rhsVal = fb.maybeBoxInterface(rhsVal, ct, tagType, cLine)
					} else if rIface && !lIface {
						lhsVal = fb.maybeBoxInterface(lhsVal, tagType, ct, cLine)
					}
				}
				oneCond = Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{lhsVal, rhsVal}, Line: cLine}
			} else {
				ct := fb.resolveType(fb.b.cp.Info.Types[ce].Type)
				if ct != nil {
					if _, rIface := ct.Underlying().(*types2.Interface); rIface {
						trueExpr := fb.maybeBoxInterface(
							Expr{Kind: ExprConstBool, Type: boolTid, BoolVal: true, Line: cLine},
							types2.Typ[types2.Bool], ct, cLine)
						oneCond = Expr{Kind: ExprBinary, Type: boolTid, Op: BinEq, Args: []Expr{trueExpr, cVal}, Line: cLine}
					} else {
						oneCond = cVal
					}
				} else {
					oneCond = cVal
				}
			}
			if j == 0 {
				cond = oneCond
			} else {
				cond = Expr{Kind: ExprBinary, Type: boolTid, Op: BinLogOr, Args: []Expr{cond, oneCond}, Line: cLine}
			}
		}
		return cond
	}

	if switchHasFallthrough(s.Body) {
		caseLbls := make([]StrID, len(s.Body))
		defaultLbl := endLbl
		for i, cc := range s.Body {
			caseLbls[i] = fb.nextSynthLabel("sw.case")
			if cc.Cases == nil {
				defaultLbl = caseLbls[i]
			}
		}
		dispatch := []Stmt{{Kind: StmtGoto, Label: defaultLbl, Line: line}}
		for i := len(s.Body) - 1; i >= 0; i-- {
			cc := s.Body[i]
			if cc.Cases == nil {
				continue
			}
			cLine := fb.b.encodePos(cc.Pos())
			dispatch = []Stmt{{
				Kind:     StmtIf,
				Cond:     buildCaseCond(cc),
				Body:     []Stmt{{Kind: StmtGoto, Label: caseLbls[i], Line: cLine}},
				ElseBody: dispatch,
				Line:     cLine,
			}}
		}
		out = append(out, dispatch...)
		prevFT := fb.fallthroughTarget
		for i, cc := range s.Body {
			cLine := fb.b.encodePos(cc.Pos())
			if i+1 < len(s.Body) {
				fb.fallthroughTarget = caseLbls[i+1]
			} else {
				fb.fallthroughTarget = endLbl
			}
			body := fb.lowerStmts(cc.Body)
			body = append(body, Stmt{Kind: StmtGoto, Label: endLbl, Line: cLine})
			out = append(out, Stmt{Kind: StmtLabel, Label: caseLbls[i], Body: body, Line: cLine})
		}
		fb.fallthroughTarget = prevFT
		out = append(out, Stmt{Kind: StmtLabel, Label: endLbl, Line: line})
		return out
	}

	var constTagVal constant.Value
	if !hasTag {
		constTagVal = constant.MakeBool(true)
	} else if tv, ok := fb.b.cp.Info.Types[s.Tag]; ok && tv.Value != nil && tv.Value.Kind() != constant.Unknown {
		constTagVal = tv.Value
	}

	var defaultClause *syntax.CaseClause
	var cases []*syntax.CaseClause
	var matchedClause *syntax.CaseClause
	allPriorDead := true
	canPruneAfterMatch := false
	for _, cc := range s.Body {
		if cc.Cases == nil {
			defaultClause = cc
			continue
		}
		if constTagVal != nil && !stmtsHaveLabel(cc.Body) {
			var exprs []syntax.Expr
			if lst, ok := cc.Cases.(*syntax.ListExpr); ok {
				exprs = lst.ElemList
			} else {
				exprs = []syntax.Expr{cc.Cases}
			}
			allConst := true
			matched := false
			for _, ce := range exprs {
				ctv, ok := fb.b.cp.Info.Types[ce]
				if !ok || ctv.Value == nil {
					allConst = false
					break
				}
				eq, cmpOK := constValsEqual(constTagVal, ctv.Value)
				if !cmpOK {
					allConst = false
					break
				}
				if eq {
					matched = true
					break
				}
			}
			if allConst && !matched {
				// Statically unreachable case with no labels: skip completely.
				continue
			}
			if matched && allPriorDead {
				matchedClause = cc
				canPruneAfterMatch = true
				break
			}
		}
		allPriorDead = false
		cases = append(cases, cc)
	}

	if canPruneAfterMatch && matchedClause != nil {
		// Verify no skipped later clauses (or default) contain labels.
		hasDeadLabel := false
		seenMatched := false
		for _, cc := range s.Body {
			if cc == matchedClause {
				seenMatched = true
				continue
			}
			if seenMatched || cc.Cases == nil {
				if stmtsHaveLabel(cc.Body) {
					hasDeadLabel = true
					break
				}
			}
		}
		if !hasDeadLabel {
			out = append(out, fb.lowerStmts(matchedClause.Body)...)
			out = append(out, Stmt{Kind: StmtLabel, Label: endLbl, Line: line})
			return out
		}
		// Fall back to lowering all clauses safely when a label exists.
		cases = nil
		defaultClause = nil
		for _, cc := range s.Body {
			if cc.Cases == nil {
				defaultClause = cc
			} else {
				cases = append(cases, cc)
			}
		}
	}

	var defaultBody []Stmt
	if defaultClause != nil {
		defaultBody = fb.lowerStmts(defaultClause.Body)
	}

	curElse := defaultBody
	for i := len(cases) - 1; i >= 0; i-- {
		cc := cases[i]
		cLine := fb.b.encodePos(cc.Pos())
		curElse = []Stmt{{
			Kind:     StmtIf,
			Cond:     buildCaseCond(cc),
			Body:     fb.lowerStmts(cc.Body),
			ElseBody: curElse,
			Line:     cLine,
		}}
	}
	out = append(out, curElse...)
	out = append(out, Stmt{Kind: StmtLabel, Label: endLbl, Line: line})
	return out
}

// lowerSelectLabeled lowers Go `select` statements (both non-blocking with `default:`
// and blocking multi-channel `select`) into non-blocking channel probes plus
// cooperative `StmtYield` (`OpCoroSuspend`) handled natively by `mir/coro`.
func (fb *funcBuilder) lowerSelectLabeled(s *syntax.SelectStmt, userLbl StrID) []Stmt {
	line := fb.b.encodePos(s.Pos())
	endLbl := fb.nextSynthLabel("sel.end")
	fb.breakStack = append(fb.breakStack, endLbl)
	if userLbl != 0 {
		if fb.labelBreak == nil {
			fb.labelBreak = make(map[StrID]StrID)
		}
		fb.labelBreak[userLbl] = endLbl
	}
	defer func() {
		fb.breakStack = fb.breakStack[:len(fb.breakStack)-1]
		if userLbl != 0 {
			delete(fb.labelBreak, userLbl)
		}
	}()
	boolTid := fb.b.internType(types2.Typ[types2.Bool])

	type selCase struct {
		isSend   bool
		isDef    bool
		chIdx    int32
		chType   TypeID
		valIdx   int32
		valType  TypeID
		recvLhs  syntax.Expr
		okLhs    syntax.Expr
		elemTid  TypeID
		elemType types2.Type
		body     []Stmt
		line     uint32
	}

	var preStmts []Stmt
	var cases []selCase
	var hasDefault bool
	var defaultBody []Stmt

	for _, cc := range s.Body {
		cLine := fb.b.encodePos(cc.Pos())
		if cc.Comm == nil {
			hasDefault = true
			defaultBody = fb.lowerStmts(cc.Body)
			continue
		}
		switch comm := cc.Comm.(type) {
		case *syntax.SendStmt:
			chExpr := fb.lowerExpr(comm.Chan)
			valExpr := fb.lowerExpr(comm.Value)
			if cType, ok := fb.resolveType(fb.b.cp.Info.Types[comm.Chan].Type).Underlying().(*types2.Chan); ok {
				valExpr = fb.maybeBoxInterface(valExpr, fb.resolveType(fb.b.cp.Info.Types[comm.Value].Type), cType.Elem(), cLine)
			}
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
			if op, ok := syntax.Unparen(comm.X).(*syntax.Operation); ok && op.Op == syntax.Recv && op.Y == nil {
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
			if op, ok := syntax.Unparen(comm.Rhs).(*syntax.Operation); ok && op.Op == syntax.Recv && op.Y == nil {
				chExpr := fb.lowerExpr(op.X)
				chIdx := int32(len(fb.body.Locals))
				fb.body.Locals = append(fb.body.Locals, LocalVar{Name: fb.b.pkg.Intern(".sel.ch"), Type: chExpr.Type})
				preStmts = append(preStmts, Stmt{Kind: StmtAssign, LocalIdx: chIdx, Expr: chExpr, Line: cLine})
				var elemTid TypeID
				var elemType types2.Type
				if cType, ok := fb.resolveType(fb.b.cp.Info.Types[op.X].Type).Underlying().(*types2.Chan); ok {
					elemType = cType.Elem()
					elemTid = fb.b.internType(elemType)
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
				// Pre-register newly defined `:=` LHS locals before lowering cc.Body so body references resolve.
				// Never register `=` assignment targets here — they may be package globals or outer locals!
				if comm.Op == syntax.Def {
					for _, le := range []syntax.Expr{rLhs, okLhs} {
						if nm, ok := le.(*syntax.Name); ok && nm.Value != "_" {
							if v, ok := fb.objOf(nm).(*types2.Var); ok {
								if _, exists := fb.locals[v]; !exists {
									fb.addLocal(v, false)
								}
							}
						}
					}
				}
				cases = append(cases, selCase{
					isSend:   false,
					isDef:    comm.Op == syntax.Def,
					chIdx:    chIdx,
					chType:   chExpr.Type,
					recvLhs:  rLhs,
					okLhs:    okLhs,
					elemTid:  elemTid,
					elemType: elemType,
					body:     fb.lowerStmts(cc.Body),
					line:     cLine,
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
					if sc.isDef && fb.loopDepth > 0 {
						if nm, ok := sc.recvLhs.(*syntax.Name); ok && nm.Value != "_" {
							if v, ok := fb.objOf(nm).(*types2.Var); ok {
								if idx, exists := fb.locals[v]; exists {
									thenBody = append(thenBody, Stmt{Kind: StmtReallocLocal, LocalIdx: idx, Line: sc.line})
								}
							}
						}
					}
					valExt := Expr{Kind: ExprExtract, Type: sc.elemTid, FieldIdx: 0, Args: []Expr{tmpRef}, Line: sc.line}
					if sc.elemType != nil {
						if tv, ok := fb.b.cp.Info.Types[sc.recvLhs]; ok && tv.Type != nil {
							valExt = fb.maybeBoxInterface(valExt, sc.elemType, fb.resolveType(tv.Type), sc.line)
						}
					}
					thenBody = append(thenBody, fb.assignTo(sc.recvLhs, valExt, sc.line))
				}
				if sc.okLhs != nil {
					if sc.isDef && fb.loopDepth > 0 {
						if nm, ok := sc.okLhs.(*syntax.Name); ok && nm.Value != "_" {
							if v, ok := fb.objOf(nm).(*types2.Var); ok {
								if idx, exists := fb.locals[v]; exists {
									thenBody = append(thenBody, Stmt{Kind: StmtReallocLocal, LocalIdx: idx, Line: sc.line})
								}
							}
						}
					}
					okExt := Expr{Kind: ExprExtract, Type: boolTid, FieldIdx: 1, Args: []Expr{tmpRef}, Line: sc.line}
					if tv, ok := fb.b.cp.Info.Types[sc.okLhs]; ok && tv.Type != nil {
						okExt = fb.maybeBoxInterface(okExt, types2.Typ[types2.Bool], fb.resolveType(tv.Type), sc.line)
					}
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
		res := append(preStmts, buildCaseChain(defaultBody, false)...)
		return append(res, Stmt{Kind: StmtLabel, Label: endLbl, Line: line})
	}

	// Blocking select: poll all cases non-blockingly, yield to scheduler if none ready!
	fb.hasLoop = true
	loopBody := buildCaseChain([]Stmt{{Kind: StmtYield, Line: line}}, true)
	return append(preStmts,
		Stmt{
			Kind: StmtFor,
			Body: loopBody,
			Line: line,
		},
		Stmt{Kind: StmtLabel, Label: endLbl, Line: line},
	)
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
		pNames[i] = pn
		pTypes[i] = a.Type
		locals[i] = LocalVar{Name: pn, Type: a.Type, IsParam: true}
		fwdArgs[i] = Expr{Kind: ExprLocal, Type: a.Type, LocalIdx: int32(i), Line: line}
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
