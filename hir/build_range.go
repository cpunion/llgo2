package hir

import (
	"fmt"

	"github.com/xgo-dev/llgo2/internal/gofront/syntax"
	"github.com/xgo-dev/llgo2/internal/gofront/types2"
)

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
	capByVal := make(map[*types2.Var]bool)
	capPtrExprs := make([]Expr, 0, len(capVars)+2)

	for i, cv := range capVars {
		vTid := fb.b.internType(fb.resolveType(cv.Type()))
		pTid := fb.b.internPointerTo(vTid)
		capMap[cv] = int32(i + 1)
		if lidx, isLocal := fb.locals[cv]; isLocal {
			fb.body.Locals[lidx].Escapes = true
			envFields = append(envFields, FieldDesc{
				Name: fb.b.pkg.Intern(cv.Name()),
				Type: pTid,
			})
			capPtrExprs = append(capPtrExprs, Expr{
				Kind: ExprAddr,
				Type: pTid,
				Args: []Expr{{Kind: ExprLocal, Type: vTid, LocalIdx: lidx, Line: line}},
				Line: line,
			})
		} else if outerFieldIdx, isOuterCap := fb.captured[cv]; isOuterCap {
			envLoad := Expr{Kind: ExprLocal, Type: fb.envPtrType, LocalIdx: fb.envLocalIdx, Line: line}
			if fb.capturedByVal[cv] {
				capByVal[cv] = true
				envFields = append(envFields, FieldDesc{
					Name: fb.b.pkg.Intern(cv.Name()),
					Type: vTid,
				})
				capPtrExprs = append(capPtrExprs, Expr{Kind: ExprField, Type: vTid, FieldIdx: outerFieldIdx, Args: []Expr{envLoad}, Line: line})
			} else {
				envFields = append(envFields, FieldDesc{
					Name: fb.b.pkg.Intern(cv.Name()),
					Type: pTid,
				})
				capPtrExprs = append(capPtrExprs, Expr{Kind: ExprField, Type: pTid, FieldIdx: outerFieldIdx, Args: []Expr{envLoad}, Line: line})
			}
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

	fb.b.pkg.Types[envStructTid] = layoutEnvStructDesc(fb.b.pkg, envFields, ptrSz)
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
		capturedByVal:  capByVal,
		mutatedOrAddr:  fb.mutatedOrAddr,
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

