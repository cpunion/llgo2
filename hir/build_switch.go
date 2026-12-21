package hir

import (
	"fmt"
	"go/constant"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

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

	extractConstIntSwitchCases := func(clauses []*syntax.CaseClause, caseLbls []StrID) ([]SwitchCase, bool) {
		if !hasTag || tagType == nil {
			return nil, false
		}
		basic, ok := tagType.Underlying().(*types2.Basic)
		if !ok || (basic.Info()&types2.IsInteger) == 0 {
			return nil, false
		}
		isUnsigned := (basic.Info() & types2.IsUnsigned) != 0
		bits := uint(64)
		if int(tagVar.Type) < len(fb.b.pkg.Types) && fb.b.pkg.Types[tagVar.Type].Size > 0 {
			bits = uint(fb.b.pkg.Types[tagVar.Type].Size) * 8
		}
		normKey := func(k int64) uint64 {
			if bits >= 64 {
				return uint64(k)
			}
			return uint64(k) & ((uint64(1) << bits) - 1)
		}
		var swCases []SwitchCase
		seen := make(map[uint64]bool, len(clauses)*2)
		for i, cc := range clauses {
			if cc.Cases == nil {
				continue
			}
			var exprs []syntax.Expr
			if lst, ok := cc.Cases.(*syntax.ListExpr); ok {
				exprs = lst.ElemList
			} else {
				exprs = []syntax.Expr{cc.Cases}
			}
			for _, ce := range exprs {
				ctv, ok := fb.b.cp.Info.Types[ce]
				if !ok || ctv.Value == nil || ctv.Value.Kind() != constant.Int {
					return nil, false
				}
				var key int64
				if isUnsigned {
					u, ok := constant.Uint64Val(ctv.Value)
					if !ok {
						return nil, false
					}
					key = int64(u)
				} else {
					iv, ok := constant.Int64Val(ctv.Value)
					if !ok {
						return nil, false
					}
					key = iv
				}
				nk := normKey(key)
				if seen[nk] {
					continue
				}
				seen[nk] = true
				swCases = append(swCases, SwitchCase{Val: key, Label: caseLbls[i]})
			}
		}
		if len(swCases) < 2 || len(swCases) > 65000 {
			return nil, false
		}
		return swCases, true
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
		if swCases, ok := extractConstIntSwitchCases(s.Body, caseLbls); ok {
			fb.cost += len(swCases)
			out = append(out, Stmt{
				Kind:        StmtSwitch,
				Expr:        tagVar,
				Label:       defaultLbl,
				SwitchCases: swCases,
				Line:        line,
			})
		} else {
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
		}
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

	// Constant-integer multi-case switch fast path: preserve pure constant-integer
	// dispatch as first-class StmtSwitch -> mir.TermSwitch so BOTH LLVM (SwitchInst)
	// and Kova (OP_SWITCH) receive exact multi-way switch semantics without losing
	// ordered case evaluation on side-effecting/non-constant switches.
	if hasTag && len(cases) >= 1 && tagType != nil {
		caseLbls := make([]StrID, len(cases))
		for i := range cases {
			caseLbls[i] = fb.nextSynthLabel("sw.case")
		}
		if swCases, ok := extractConstIntSwitchCases(cases, caseLbls); ok {
			defaultLbl := endLbl
			if defaultClause != nil {
				defaultLbl = fb.nextSynthLabel("sw.def")
			}
			fb.cost += len(swCases)
			out = append(out, Stmt{
				Kind:        StmtSwitch,
				Expr:        tagVar,
				Label:       defaultLbl,
				SwitchCases: swCases,
				Line:        line,
			})
			for i, cc := range cases {
				cLine := fb.b.encodePos(cc.Pos())
				body := fb.lowerStmts(cc.Body)
				body = append(body, Stmt{Kind: StmtGoto, Label: endLbl, Line: cLine})
				out = append(out, Stmt{Kind: StmtLabel, Label: caseLbls[i], Body: body, Line: cLine})
			}
			if defaultClause != nil {
				dLine := fb.b.encodePos(defaultClause.Pos())
				body := fb.lowerStmts(defaultClause.Body)
				body = append(body, Stmt{Kind: StmtGoto, Label: endLbl, Line: dLine})
				out = append(out, Stmt{Kind: StmtLabel, Label: defaultLbl, Body: body, Line: dLine})
			}
			out = append(out, Stmt{Kind: StmtLabel, Label: endLbl, Line: line})
			return out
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

