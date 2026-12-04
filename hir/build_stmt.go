package hir

import (
	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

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
