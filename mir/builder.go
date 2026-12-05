package mir

import (
	"fmt"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// BuildFunc lowers one Unified HIR function (summary + lazily decoded body)
// directly into a Flat Arena Go-MIR Func with explicit Mem token threading,
// default-safe C call wrapping flags, open-coded LIFO defers, and cooperative
// loop preemption checks.
func BuildFunc(pkg *hir.Package, fsum *hir.FuncSummary, body *hir.FuncBody, spec *target.Spec) (*Func, error) {
	if pkg == nil || fsum == nil || body == nil {
		return nil, fmt.Errorf("mir/builder: nil package, summary, or body")
	}
	name := pkg.Str(fsum.Sym)
	if name == "" {
		name = pkg.Str(fsum.Name)
	}
	fn := NewFunc(name, spec)
	mb := &mirBuilder{
		pkg:           pkg,
		fsum:          fsum,
		body:          body,
		spec:          spec,
		fn:            fn,
		curBlock:      0,
		curMem:        0, // v0 = OpInitMem
		localSlot:     make([]ValueID, len(body.Locals)),
		indirectLocal: make([]bool, len(body.Locals)),
		indirectPtrTy: make([]hir.TypeID, len(body.Locals)),
		labelBlocks:   make(map[hir.StrID]BlockID),
		useDynDefer:   needsDynDefer(body.Stmts),
	}

	paramIdx := 0
	for i, lv := range body.Locals {
		var slot ValueID
		if lv.Escapes && lv.InLoop && !lv.IsParam {
			ptrTid := mb.findPtrTypeID(lv.Type)
			if ptrTid != 0 {
				sz := mb.typeSize(lv.Type)
				if sz <= 0 {
					sz = 8
				}
				slotPtr := fn.Emit(0, OpAlloc, ptrTid, 0, pkg.Str(lv.Name)+".cellp", 0, 0, mb.curMem)
				mb.curMem = slotPtr
				initCell := fn.Emit(0, OpHeapAlloc, lv.Type, sz, pkg.Str(lv.Name), FlagEscapes, 0, mb.curMem)
				mb.curMem = initCell
				mb.curMem = fn.Emit(0, OpStore, 0, 0, "", 0, 0, slotPtr, initCell, mb.curMem)
				slot = slotPtr
				mb.indirectLocal[i] = true
				mb.indirectPtrTy[i] = ptrTid
			}
		}
		if slot == 0 {
			if lv.Escapes {
				sz := mb.typeSize(lv.Type)
				if sz <= 0 {
					sz = 8
				}
				slot = fn.Emit(0, OpHeapAlloc, lv.Type, sz, pkg.Str(lv.Name), 0, 0, mb.curMem)
				mb.curMem = slot
			} else {
				slot = fn.Emit(0, OpAlloc, lv.Type, 0, pkg.Str(lv.Name), 0, 0, mb.curMem)
				mb.curMem = slot
			}
		}
		mb.localSlot[i] = slot
		if lv.IsParam {
			pv := fn.Emit(0, OpParam, lv.Type, int64(paramIdx), pkg.Str(lv.Name), 0, 0)
			st := fn.Emit(0, OpStore, 0, 0, "", 0, 0, slot, pv, mb.curMem)
			mb.curMem = st
			paramIdx++
		}
	}

	// Pre-allocate target blocks for any StmtLabel so forward `goto L` resolves cleanly.
	mb.preRegisterLabels(body.Stmts)

	// If this function uses `defer`, install a lightweight setjmp panic landing pad!
	var unwindBlk BlockID = NoBlock
	var entryDeferMem ValueID = mb.curMem
	if hasDeferStmt(body.Stmts) {
		mb.hasPanicFrame = true
		jmpRes := fn.Emit(0, OpDeferPush, 0, 0, "", 0, 0, mb.curMem)
		mb.curMem = jmpRes
		entryDeferMem = jmpRes
		zero := fn.Emit(0, OpConstInt, 0, 0, "", 0, 0)
		isNormal := fn.Emit(0, OpCmpEq, 0, 0, "", 0, 0, jmpRes, zero)
		bodyBlk := fn.NewBlock("defer.body")
		unwindBlk = fn.NewBlock("defer.unwind")
		fn.SetBranch(0, isNormal, bodyBlk, unwindBlk)
		mb.curBlock = bodyBlk
	}

	mb.lowerStmts(body.Stmts)

	if fn.Blocks[mb.curBlock].Term == TermInvalid {
		if mb.useDynDefer {
			mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 3, "", 0, 0, mb.curMem)
			mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, 0, mb.curMem)
		} else {
			if mb.hasPanicFrame {
				mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, 0, mb.curMem)
			}
			mb.emitOpenDefers()
		}
		fn.SetReturn(mb.curBlock, NoValue, mb.curMem)
	}

	// Populate panic unwind landing pad (runs LIFO defers + recover check / rethrow).
	if unwindBlk != NoBlock {
		mb.curBlock = unwindBlk
		mb.curMem = entryDeferMem
		if mb.useDynDefer {
			mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 3, "", 0, 0, mb.curMem)
		} else {
			mb.emitOpenDefers()
		}
		mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, 0, mb.curMem)
		retVal := mb.loadNamedResults(0)
		fn.SetReturn(mb.curBlock, retVal, mb.curMem)
	}
	return fn, nil
}

func (mb *mirBuilder) namedResultIndices() []int {
	var idxs []int
	for i, lv := range mb.body.Locals {
		if lv.IsResult {
			idxs = append(idxs, i)
		}
	}
	return idxs
}

func (mb *mirBuilder) loadNamedResults(line uint32) ValueID {
	idxs := mb.namedResultIndices()
	if len(idxs) == 0 {
		return NoValue
	}
	if len(idxs) == 1 {
		idx := idxs[0]
		return mb.fn.Emit(mb.curBlock, OpLoad, mb.body.Locals[idx].Type, 0, "", 0, line, mb.localSlot[idx], mb.curMem)
	}
	vals := make([]ValueID, len(idxs))
	for i, idx := range idxs {
		vals[i] = mb.fn.Emit(mb.curBlock, OpLoad, mb.body.Locals[idx].Type, 0, "", 0, line, mb.localSlot[idx], mb.curMem)
	}
	return mb.fn.Emit(mb.curBlock, OpPackTuple, 0, 0, "", 0, line, vals...)
}

type loopCtx struct {
	label       hir.StrID
	continueBlk BlockID
	breakBlk    BlockID
	breakMems   []edgeMem
	contMems    []edgeMem
}

type edgeMem struct {
	blk BlockID
	mem ValueID
}

type openDefer struct {
	fnSlot     ValueID
	activeSlot ValueID
	sigTid     hir.TypeID
	line       uint32
}

type mirBuilder struct {
	pkg           *hir.Package
	fsum          *hir.FuncSummary
	body          *hir.FuncBody
	spec          *target.Spec
	fn            *Func
	curBlock      BlockID
	curMem        ValueID
	localSlot     []ValueID
	indirectLocal []bool
	indirectPtrTy []hir.TypeID
	loops         []*loopCtx
	defers        []openDefer // Open-coded LIFO defer stack guarded by per-defer active flags
	hasPanicFrame bool
	useDynDefer   bool
	labelBlocks   map[hir.StrID]BlockID
}

func (mb *mirBuilder) findPtrTypeID(elem hir.TypeID) hir.TypeID {
	var anyPtr hir.TypeID
	for i := 1; i < len(mb.pkg.Types); i++ {
		td := mb.pkg.Types[i]
		if td.Kind == hir.TypePointer && td.Elem == elem {
			return hir.TypeID(i)
		}
		if anyPtr == 0 && (td.Kind == hir.TypeUnsafePtr || td.Kind == hir.TypePointer) {
			anyPtr = hir.TypeID(i)
		}
	}
	return anyPtr
}

func (mb *mirBuilder) localAddr(idx int32, line uint32) ValueID {
	if int(idx) >= 0 && int(idx) < len(mb.indirectLocal) && mb.indirectLocal[idx] {
		return mb.fn.Emit(mb.curBlock, OpLoad, mb.indirectPtrTy[idx], 0, "", 0, line, mb.localSlot[idx], mb.curMem)
	}
	return mb.localSlot[idx]
}

func needsDynDefer(stmts []hir.Stmt) bool {
	count := 0
	hasGoto := false
	inLoopDefer := false
	var walk func(list []hir.Stmt, inLoop bool)
	walk = func(list []hir.Stmt, inLoop bool) {
		for i := range list {
			s := &list[i]
			switch s.Kind {
			case hir.StmtDefer:
				if s.Cond.Kind != hir.ExprInvalid {
					// Foreign-frame defer push (range-over-func yield): owned by caller.
					continue
				}
				count++
				if inLoop || s.Expr.Kind == hir.ExprInvalid {
					inLoopDefer = true
				}
			case hir.StmtGoto:
				hasGoto = true
			}
			nextLoop := inLoop || s.Kind == hir.StmtFor
			walk(s.Body, nextLoop)
			walk(s.ElseBody, inLoop)
			walk(s.Post, nextLoop)
		}
	}
	walk(stmts, false)
	if count == 0 {
		return false
	}
	// Use dynamic defer stack only for loop/goto defers or >8 static defers;
	// otherwise lower to zero-overhead open-coded static defers!
	return inLoopDefer || hasGoto || count > 8
}

func hasDeferStmt(stmts []hir.Stmt) bool {
	for i := range stmts {
		s := &stmts[i]
		if s.Kind == hir.StmtDefer && s.Cond.Kind == hir.ExprInvalid {
			return true
		}
		if hasDeferStmt(s.Body) || hasDeferStmt(s.ElseBody) || hasDeferStmt(s.Post) {
			return true
		}
	}
	return false
}

func (mb *mirBuilder) preRegisterLabels(stmts []hir.Stmt) {
	for i := range stmts {
		s := &stmts[i]
		if s.Kind == hir.StmtLabel && s.Label != 0 {
			if _, ok := mb.labelBlocks[s.Label]; !ok {
				mb.labelBlocks[s.Label] = mb.fn.NewBlock("lbl." + mb.pkg.Str(s.Label))
			}
		}
		mb.preRegisterLabels(s.Body)
		mb.preRegisterLabels(s.ElseBody)
		mb.preRegisterLabels(s.Post)
	}
}

func (mb *mirBuilder) emitOpenDefers() {
	for i := len(mb.defers) - 1; i >= 0; i-- {
		d := mb.defers[i]
		preBlk := mb.curBlock
		preMem := mb.curMem
		act := mb.fn.Emit(preBlk, OpLoad, 0, 0, "", FlagVolatile, d.line, d.activeSlot, preMem)
		zero := mb.fn.Emit(preBlk, OpConstInt, 0, 0, "", 0, d.line)
		active := mb.fn.Emit(preBlk, OpCmpNeq, 0, 0, "", 0, d.line, act, zero)
		runBlk := mb.fn.NewBlock("defer.run")
		nextBlk := mb.fn.NewBlock("defer.next")
		mb.fn.SetBranch(preBlk, active, runBlk, nextBlk)

		mb.curBlock = runBlk
		clearZero := mb.fn.Emit(runBlk, OpConstInt, 0, 0, "", 0, d.line)
		mb.curMem = mb.fn.Emit(runBlk, OpStore, 0, 0, "", FlagVolatile, d.line, d.activeSlot, clearZero, preMem)
		fv := mb.fn.Emit(runBlk, OpLoad, d.sigTid, 0, "", FlagVolatile, d.line, d.fnSlot, mb.curMem)
		mb.curMem = mb.fn.Emit(runBlk, OpCallClosure, 0, int64(d.sigTid), "", 0, d.line, fv, mb.curMem)
		runExitBlk := mb.curBlock
		runExitMem := mb.curMem
		mb.fn.SetJump(runExitBlk, nextBlk)

		mb.curBlock = nextBlk
		mb.curMem = mb.fn.Emit(nextBlk, OpPhi, 0, 0, "", FlagIsMem, d.line, preMem, runExitMem)
	}
}

func (mb *mirBuilder) lowerStmts(stmts []hir.Stmt) {
	for i := range stmts {
		s := &stmts[i]
		if mb.fn.Blocks[mb.curBlock].Term != TermInvalid {
			if s.Kind != hir.StmtLabel {
				continue
			}
		}
		switch s.Kind {
		case hir.StmtReturn:
			retVal := NoValue
			if s.Expr.Kind != hir.ExprInvalid {
				retVal = mb.lowerExpr(&s.Expr)
			}
			// If defers exist and the function has named results, store explicit
			// return values into named result slots BEFORE running defers, then
			// reload them afterward so deferred closures can observe/modify them.
			resIdxs := mb.namedResultIndices()
			if (len(mb.defers) > 0 || mb.useDynDefer) && len(resIdxs) > 0 {
				if retVal != NoValue {
					if len(resIdxs) == 1 {
						mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localAddr(int32(resIdxs[0]), s.Line), retVal, mb.curMem)
					} else {
						for k, idx := range resIdxs {
							ev := mb.fn.Emit(mb.curBlock, OpExtractTuple, mb.body.Locals[idx].Type, int64(k), "", 0, s.Line, retVal)
							mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localAddr(int32(idx), s.Line), ev, mb.curMem)
						}
					}
				}
				if mb.useDynDefer {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 3, "", 0, s.Line, mb.curMem)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, s.Line, mb.curMem)
				} else {
					if mb.hasPanicFrame {
						mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, s.Line, mb.curMem)
					}
					mb.emitOpenDefers()
				}
				retVal = mb.loadNamedResults(s.Line)
			} else if mb.useDynDefer {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 3, "", 0, s.Line, mb.curMem)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, s.Line, mb.curMem)
			} else {
				if mb.hasPanicFrame {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, s.Line, mb.curMem)
				}
				mb.emitOpenDefers()
			}
			mb.fn.SetReturn(mb.curBlock, retVal, mb.curMem)

		case hir.StmtReallocLocal:
			if int(s.LocalIdx) >= 0 && int(s.LocalIdx) < len(mb.indirectLocal) && mb.indirectLocal[s.LocalIdx] {
				lv := mb.body.Locals[s.LocalIdx]
				copyVal := NoValue
				if s.Expr.Kind != hir.ExprInvalid {
					copyVal = mb.lowerExpr(&s.Expr)
				}
				sz := mb.typeSize(lv.Type)
				if sz <= 0 {
					sz = 8
				}
				cell := mb.fn.Emit(mb.curBlock, OpHeapAlloc, lv.Type, sz, mb.pkg.Str(lv.Name), FlagEscapes, s.Line, mb.curMem)
				mb.curMem = cell
				if copyVal != NoValue {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, cell, copyVal, mb.curMem)
				}
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localSlot[s.LocalIdx], cell, mb.curMem)
			}

		case hir.StmtAssign:
			if int(s.LocalIdx) >= 0 && int(s.LocalIdx) < len(mb.localSlot) {
				addr := mb.localAddr(s.LocalIdx, s.Line)
				if s.Expr.Kind == hir.ExprInvalid {
					// Always store zero value (handles `var x T` re-entered in loops!).
					lt := mb.body.Locals[s.LocalIdx].Type
					var val ValueID
					if mb.isScalarType(lt) {
						val = mb.fn.Emit(mb.curBlock, OpConstInt, lt, 0, "", 0, s.Line)
					} else {
						val = mb.fn.Emit(mb.curBlock, OpConstNil, lt, 0, "", 0, s.Line)
					}
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, addr, val, mb.curMem)
				} else {
					val := mb.lowerExpr(&s.Expr)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, addr, val, mb.curMem)
				}
			}

		case hir.StmtAssignAddr:
			// Map element assignment: m[k] = v.
			if s.Target.Kind == hir.ExprIndex && len(s.Target.Args) == 2 && mb.typeKind(s.Target.Args[0].Type) == hir.TypeMap {
				m := mb.lowerExpr(&s.Target.Args[0])
				k := mb.lowerExpr(&s.Target.Args[1])
				v := mb.lowerExpr(&s.Expr)
				valSz := mb.typeSize(s.Target.Type)
				if valSz <= 0 {
					valSz = 8
				}
				mb.curMem = mb.fn.Emit(mb.curBlock, OpMapSet, s.Target.Args[0].Type, valSz, "", 0, s.Line, m, k, v, mb.curMem)
				continue
			}
			ptr := mb.lowerAddr(&s.Target)
			if s.Expr.Kind == hir.ExprComposite && (mb.typeKind(s.Expr.Type) == hir.TypeArray || mb.typeKind(s.Expr.Type) == hir.TypeStruct) {
				mb.lowerCompositeInto(ptr, &s.Expr)
				continue
			}
			val := mb.lowerExpr(&s.Expr)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, ptr, val, mb.curMem)

		case hir.StmtExpr:
			mb.lowerExpr(&s.Expr)

		case hir.StmtIf:
			cond := mb.lowerExpr(&s.Cond)
			thenBlk := mb.fn.NewBlock("if.then")
			elseBlk := mb.fn.NewBlock("if.else")
			mergeBlk := mb.fn.NewBlock("if.merge")
			entryMem := mb.curMem
			mb.fn.SetBranch(mb.curBlock, cond, thenBlk, elseBlk)

			mb.curBlock = thenBlk
			mb.curMem = entryMem
			mb.lowerStmts(s.Body)
			thenEnd := mb.curBlock
			thenMem := mb.curMem
			thenFalls := mb.fn.Blocks[thenEnd].Term == TermInvalid
			if thenFalls {
				mb.fn.SetJump(thenEnd, mergeBlk)
			}

			mb.curBlock = elseBlk
			mb.curMem = entryMem
			mb.lowerStmts(s.ElseBody)
			elseEnd := mb.curBlock
			elseMem := mb.curMem
			elseFalls := mb.fn.Blocks[elseEnd].Term == TermInvalid
			if elseFalls {
				mb.fn.SetJump(elseEnd, mergeBlk)
			}

			mb.curBlock = mergeBlk
			switch {
			case thenFalls && elseFalls:
				mb.curMem = mb.fn.Emit(mergeBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, thenMem, elseMem)
			case thenFalls:
				mb.curMem = thenMem
			case elseFalls:
				mb.curMem = elseMem
			default:
				mb.fn.Blocks[mergeBlk].Term = TermUnreachable
			}

		case hir.StmtFor:
			hdrBlk := mb.fn.NewBlock("for.hdr")
			bodyBlk := mb.fn.NewBlock("for.body")
			postBlk := mb.fn.NewBlock("for.post")
			exitBlk := mb.fn.NewBlock("for.exit")
			entryMem := mb.curMem
			mb.fn.SetJump(mb.curBlock, hdrBlk)

			mb.curBlock = hdrBlk
			memPhi := mb.fn.Emit(hdrBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, entryMem, entryMem)
			mb.curMem = memPhi

			if (mb.fsum.Flags & hir.FlagNoSplit) == 0 {
				mb.curMem = mb.fn.Emit(hdrBlk, OpPreemptCheck, 0, 0, "", FlagInLoop, s.Line, mb.curMem)
			}

			var exitEdges []edgeMem
			if s.Cond.Kind != hir.ExprInvalid {
				cond := mb.lowerExpr(&s.Cond)
				mb.fn.SetBranch(mb.curBlock, cond, bodyBlk, exitBlk)
				exitEdges = append(exitEdges, edgeMem{blk: mb.curBlock, mem: mb.curMem})
			} else {
				mb.fn.SetJump(mb.curBlock, bodyBlk)
			}
			hdrExitMem := mb.curMem

			lc := &loopCtx{label: s.Label, continueBlk: postBlk, breakBlk: exitBlk}
			mb.loops = append(mb.loops, lc)

			mb.curBlock = bodyBlk
			mb.curMem = hdrExitMem
			mb.lowerStmts(s.Body)
			if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
				lc.contMems = append(lc.contMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
				mb.fn.SetJump(mb.curBlock, postBlk)
			}
			mb.loops = mb.loops[:len(mb.loops)-1]

			// Post block.
			mb.curBlock = postBlk
			if len(lc.contMems) == 0 {
				mb.fn.Blocks[postBlk].Term = TermUnreachable
				mb.fn.Values[memPhi].ArgLen = 1
			} else {
				if len(lc.contMems) == 1 {
					mb.curMem = lc.contMems[0].mem
				} else {
					margs := make([]ValueID, len(lc.contMems))
					for k, em := range lc.contMems {
						margs[k] = em.mem
					}
					mb.curMem = mb.fn.Emit(postBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, margs...)
				}
				mb.lowerStmts(s.Post)
				if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
					backMem := mb.curMem
					mb.fn.SetJump(mb.curBlock, hdrBlk)
					phiVal := &mb.fn.Values[memPhi]
					mb.fn.Args[phiVal.ArgOff+1] = backMem
				} else {
					mb.fn.Values[memPhi].ArgLen = 1
				}
			}

			// Exit block merges loop-cond false edge + any break edges.
			exitEdges = append(exitEdges, lc.breakMems...)
			mb.curBlock = exitBlk
			if len(exitEdges) == 0 {
				mb.fn.Blocks[exitBlk].Term = TermUnreachable
			} else if len(exitEdges) == 1 {
				mb.curMem = exitEdges[0].mem
			} else {
				margs := make([]ValueID, len(exitEdges))
				for k, em := range exitEdges {
					margs[k] = em.mem
				}
				mb.curMem = mb.fn.Emit(exitBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, margs...)
			}

		case hir.StmtBreak:
			if lc := mb.findLoop(s.Label); lc != nil {
				lc.breakMems = append(lc.breakMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
				mb.fn.SetJump(mb.curBlock, lc.breakBlk)
			}

		case hir.StmtContinue:
			if lc := mb.findLoop(s.Label); lc != nil {
				lc.contMems = append(lc.contMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
				mb.fn.SetJump(mb.curBlock, lc.continueBlk)
			}

		case hir.StmtLabel:
			if tgt, ok := mb.labelBlocks[s.Label]; ok {
				if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
					mb.fn.SetJump(mb.curBlock, tgt)
				}
				mb.curBlock = tgt
				mb.curMem = 0 // Entry OpInitMem dominates all blocks
			}
			mb.lowerStmts(s.Body)

		case hir.StmtGoto:
			if tgt, ok := mb.labelBlocks[s.Label]; ok {
				mb.fn.SetJump(mb.curBlock, tgt)
			}

		case hir.StmtDefer:
			if s.Cond.Kind == hir.ExprInvalid && s.Expr.Kind == hir.ExprInvalid {
				// Capture this function's dynamic defer frame pointer into LocalIdx
				// for range-over-func yield closures to attach defers to this frame.
				fp := mb.fn.Emit(mb.curBlock, OpDeferRun, mb.body.Locals[s.LocalIdx].Type, 4, "", 0, s.Line, mb.curMem)
				mb.curMem = fp
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localAddr(s.LocalIdx, s.Line), fp, mb.curMem)
				break
			}
			if s.Cond.Kind != hir.ExprInvalid {
				// Push deferred closure onto enclosing function's defer frame (range-over-func).
				framePtr := mb.lowerExpr(&s.Cond)
				clVal := mb.lowerExpr(&s.Expr)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 5, "", 0, s.Line, framePtr, clVal, mb.curMem)
				break
			}
			clVal := mb.lowerExpr(&s.Expr)
			if mb.useDynDefer {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 2, "", 0, s.Line, clVal, mb.curMem)
			} else {
				// Open-coded LIFO defer: store pre-evaluated *funcval into a zero-initialized
				// entry slot (nil = inactive, non-nil = active). Under native DWARF EH,
				// zero runtime defer push/pop calls are needed and LLVM inlines static defers!
				slot := mb.fn.Emit(0, OpAlloc, s.Expr.Type, 0, fmt.Sprintf(".defer_%d", len(mb.defers)), 0, s.Line, 0)
				actSlot := mb.fn.Emit(0, OpAlloc, 0, 0, fmt.Sprintf(".defer_act_%d", len(mb.defers)), 0, s.Line, 0)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", FlagVolatile, s.Line, slot, clVal, mb.curMem)
				one := mb.fn.Emit(mb.curBlock, OpConstInt, 0, 1, "", 0, s.Line)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", FlagVolatile, s.Line, actSlot, one, mb.curMem)
				mb.defers = append(mb.defers, openDefer{fnSlot: slot, activeSlot: actSlot, sigTid: s.Expr.Type, line: s.Line})
			}

		case hir.StmtChanSend:
			ch := mb.lowerExpr(&s.Target)
			val := mb.lowerExpr(&s.Expr)
			elemSz := int64(8)
			if int(s.Target.Type) < len(mb.pkg.Types) {
				elemSz = mb.typeSize(mb.pkg.Types[s.Target.Type].Elem)
				if elemSz <= 0 {
					elemSz = 8
				}
			}
			mb.curMem = mb.fn.Emit(mb.curBlock, OpChanSend, 0, elemSz, "", 0, s.Line, ch, val, mb.curMem)

		case hir.StmtGo:
			mb.lowerGoStmt(&s.Expr, s.Line)

		case hir.StmtYield:
			mb.curMem = mb.fn.Emit(mb.curBlock, OpCoroSuspend, 0, 0, "", 0, s.Line, mb.curMem)
		}
	}
}

func (mb *mirBuilder) lowerAddr(e *hir.Expr) ValueID {
	switch e.Kind {
	case hir.ExprLocal:
		return mb.localAddr(e.LocalIdx, e.Line)
	case hir.ExprGlobal:
		return mb.fn.Emit(mb.curBlock, OpGlobalAddr, e.Type, 0, mb.pkg.Str(e.ExtSym), 0, e.Line)
	case hir.ExprDeref:
		ptr := mb.lowerExpr(&e.Args[0])
		mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, ptr)
		return ptr
	case hir.ExprField:
		base := &e.Args[0]
		var basePtr ValueID
		if mb.typeKind(base.Type) == hir.TypePointer {
			basePtr = mb.lowerExpr(base)
			mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, basePtr)
		} else {
			basePtr = mb.lowerAddr(base)
		}
		// Encode struct type ID in Type field and field index in AuxInt for LLVM GEP.
		structTid := base.Type
		if mb.typeKind(structTid) == hir.TypePointer {
			structTid = mb.pkg.Types[structTid].Elem
		}
		return mb.fn.Emit(mb.curBlock, OpFieldAddr, structTid, int64(e.FieldIdx), "", 0, e.Line, basePtr)
	case hir.ExprIndex:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypeMap {
			// Map elements are not addressable in Go; materialize into a temporary slot
			// (e.g. for `m[k][i]` or `m[k].field`).
			val := mb.lowerExpr(e)
			slot := mb.fn.Emit(mb.curBlock, OpAlloc, e.Type, 0, "", 0, e.Line, mb.curMem)
			mb.curMem = slot
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, slot, val, mb.curMem)
			return slot
		}
		idx := mb.lowerExpr(&e.Args[1])
		if mb.typeKind(base.Type) == hir.TypeArray {
			arrPtr := mb.lowerAddr(base)
			return mb.fn.Emit(mb.curBlock, OpSliceElemAddr, base.Type, 1, "", 0, e.Line, arrPtr, idx)
		}
		if mb.typeKind(base.Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[base.Type].Elem) == hir.TypeArray {
			arrPtr := mb.lowerExpr(base)
			mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, arrPtr)
			arrTid := mb.pkg.Types[base.Type].Elem
			return mb.fn.Emit(mb.curBlock, OpSliceElemAddr, arrTid, 1, "", 0, e.Line, arrPtr, idx)
		}
		sliceVal := mb.lowerExpr(base)
		return mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 0, "", 0, e.Line, sliceVal, idx)
	case hir.ExprComposite:
		// Heap-allocate addressable composite literal &T{...} so pointers may escape safely.
		size := mb.typeSize(e.Type)
		kind := mb.typeKind(e.Type)
		if kind == hir.TypeStruct || kind == hir.TypeArray {
			ptr := mb.fn.Emit(mb.curBlock, OpHeapAlloc, e.Type, size, "", 0, e.Line, mb.curMem)
			mb.curMem = ptr
			mb.lowerCompositeInto(ptr, e)
			return ptr
		}
		val := mb.lowerExpr(e)
		ptr := mb.fn.Emit(mb.curBlock, OpHeapAlloc, e.Type, size, "", 0, e.Line, mb.curMem)
		mb.curMem = ptr
		mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, ptr, val, mb.curMem)
		return ptr
	default:
		// Fallback: materialize into a temporary stack slot.
		val := mb.lowerExpr(e)
		slot := mb.fn.Emit(mb.curBlock, OpAlloc, e.Type, 0, "", 0, e.Line, mb.curMem)
		mb.curMem = slot
		mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, slot, val, mb.curMem)
		return slot
	}
}

func (mb *mirBuilder) lowerCompositeInto(dstPtr ValueID, e *hir.Expr) {
	// Evaluate non-nested field values BEFORE zeroing dstPtr so self-referential
	// assignments like `x = S{A: x.B}` preserve old field values.
	preVals := make([]ValueID, len(e.Args))
	for i := range e.Args {
		if !(e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct)) {
			preVals[i] = mb.lowerExpr(&e.Args[i])
		}
	}
	if sz := mb.typeSize(e.Type); sz > 0 {
		szVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, sz, "", 0, e.Line)
		mb.curMem = mb.fn.Emit(mb.curBlock, OpCall, 0, 0, "__llgo2_memclr", 0, e.Line, dstPtr, szVal, mb.curMem)
	}
	switch mb.typeKind(e.Type) {
	case hir.TypeArray:
		for i := range e.Args {
			arrIdx := int64(i)
			if i < len(e.FieldInits) {
				arrIdx = int64(e.FieldInits[i])
			}
			idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, arrIdx, "", 0, e.Line)
			eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 1, "", FlagInBounds, e.Line, dstPtr, idxVal)
			if preVals[i] == 0 && e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct) {
				mb.lowerCompositeInto(eptr, &e.Args[i])
			} else {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, preVals[i], mb.curMem)
			}
		}
	case hir.TypeStruct:
		for i := range e.Args {
			fidx := int64(e.FieldInits[i])
			fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, e.Type, fidx, "", 0, e.Line, dstPtr)
			if preVals[i] == 0 && e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct) {
				mb.lowerCompositeInto(fptr, &e.Args[i])
			} else {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, preVals[i], mb.curMem)
			}
		}
	}
}
