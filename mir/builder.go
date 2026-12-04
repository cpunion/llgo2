package mir

import (
	"fmt"
	"math"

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
		pkg:         pkg,
		fsum:        fsum,
		body:        body,
		spec:        spec,
		fn:          fn,
		curBlock:    0,
		curMem:      0, // v0 = OpInitMem
		localSlot:   make([]ValueID, len(body.Locals)),
		labelBlocks: make(map[hir.StrID]BlockID),
	}

	paramIdx := 0
	for i, lv := range body.Locals {
		var slot ValueID
		if lv.Escapes {
			sz := mb.typeSize(lv.Type)
			if sz <= 0 {
				sz = 8
			}
			slot = fn.Emit(0, OpHeapAlloc, lv.Type, sz, pkg.Str(lv.Name), FlagEscapes, 0, mb.curMem)
			mb.curMem = slot
		} else {
			slot = fn.Emit(0, OpAlloc, lv.Type, 0, pkg.Str(lv.Name), 0, 0, mb.curMem)
			mb.curMem = slot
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
		if mb.hasPanicFrame {
			mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, 0, mb.curMem)
		}
		mb.emitOpenDefers()
		fn.SetReturn(mb.curBlock, NoValue, mb.curMem)
	}

	// Populate panic unwind landing pad (runs LIFO defers + recover check / rethrow).
	if unwindBlk != NoBlock {
		mb.curBlock = unwindBlk
		mb.curMem = entryDeferMem
		mb.emitOpenDefers()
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

type mirBuilder struct {
	pkg           *hir.Package
	fsum          *hir.FuncSummary
	body          *hir.FuncBody
	spec          *target.Spec
	fn            *Func
	curBlock      BlockID
	curMem        ValueID
	localSlot     []ValueID
	loops         []*loopCtx
	defers        []hir.Expr // Open-coded LIFO defer stack (evaluated at return / panic unwind)
	hasPanicFrame bool
	labelBlocks   map[hir.StrID]BlockID
}

func hasDeferStmt(stmts []hir.Stmt) bool {
	for i := range stmts {
		s := &stmts[i]
		if s.Kind == hir.StmtDefer {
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
		mb.lowerExpr(&d)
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
			if len(mb.defers) > 0 && len(resIdxs) > 0 {
				if retVal != NoValue {
					if len(resIdxs) == 1 {
						mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localSlot[resIdxs[0]], retVal, mb.curMem)
					} else {
						for k, idx := range resIdxs {
							ev := mb.fn.Emit(mb.curBlock, OpExtractTuple, mb.body.Locals[idx].Type, int64(k), "", 0, s.Line, retVal)
							mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localSlot[idx], ev, mb.curMem)
						}
					}
				}
				if mb.hasPanicFrame {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, s.Line, mb.curMem)
				}
				mb.emitOpenDefers()
				retVal = mb.loadNamedResults(s.Line)
			} else {
				if mb.hasPanicFrame {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, s.Line, mb.curMem)
				}
				mb.emitOpenDefers()
			}
			mb.fn.SetReturn(mb.curBlock, retVal, mb.curMem)

		case hir.StmtAssign:
			if int(s.LocalIdx) >= 0 && int(s.LocalIdx) < len(mb.localSlot) {
				if s.Expr.Kind == hir.ExprInvalid {
					// Zero-initialized by OpAlloc / zero constant store.
					if mb.isScalarType(mb.body.Locals[s.LocalIdx].Type) {
						val := mb.fn.Emit(mb.curBlock, OpConstInt, mb.body.Locals[s.LocalIdx].Type, 0, "", 0, s.Line)
						mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localSlot[s.LocalIdx], val, mb.curMem)
					}
				} else {
					val := mb.lowerExpr(&s.Expr)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.localSlot[s.LocalIdx], val, mb.curMem)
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
			// Open-coded LIFO defer for M2 (executed in reverse order before every return).
			mb.defers = append(mb.defers, s.Expr)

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
		return mb.localSlot[e.LocalIdx]
	case hir.ExprGlobal:
		return mb.fn.Emit(mb.curBlock, OpGlobalAddr, e.Type, 0, mb.pkg.Str(e.ExtSym), 0, e.Line)
	case hir.ExprDeref:
		return mb.lowerExpr(&e.Args[0])
	case hir.ExprField:
		base := &e.Args[0]
		var basePtr ValueID
		if mb.typeKind(base.Type) == hir.TypePointer {
			basePtr = mb.lowerExpr(base)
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
		idx := mb.lowerExpr(&e.Args[1])
		if mb.typeKind(base.Type) == hir.TypeArray {
			arrPtr := mb.lowerAddr(base)
			return mb.fn.Emit(mb.curBlock, OpSliceElemAddr, base.Type, 1, "", 0, e.Line, arrPtr, idx)
		}
		if mb.typeKind(base.Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[base.Type].Elem) == hir.TypeArray {
			arrPtr := mb.lowerExpr(base)
			return mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 2, "", 0, e.Line, arrPtr, idx)
		}
		sliceVal := mb.lowerExpr(base)
		return mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 0, "", 0, e.Line, sliceVal, idx)
	case hir.ExprComposite:
		// Heap-allocate addressable composite literal &T{...} so pointers may escape safely.
		size := mb.typeSize(e.Type)
		ptr := mb.fn.Emit(mb.curBlock, OpHeapAlloc, e.Type, size, "", 0, e.Line, mb.curMem)
		mb.curMem = ptr
		for i := range e.Args {
			fidx := int64(e.FieldInits[i])
			fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, e.Type, fidx, "", 0, e.Line, ptr)
			fval := mb.lowerExpr(&e.Args[i])
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, fval, mb.curMem)
		}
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

func (mb *mirBuilder) lowerExpr(e *hir.Expr) ValueID {
	switch e.Kind {
	case hir.ExprConstInt:
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, e.IntVal, "", 0, e.Line)
	case hir.ExprConstFloat:
		return mb.fn.Emit(mb.curBlock, OpConstFloat, e.Type, 0, fmt.Sprintf("%g", e.FloatVal), 0, e.Line)
	case hir.ExprConstComplex:
		im := math.Float64frombits(uint64(e.IntVal))
		return mb.fn.Emit(mb.curBlock, OpConstComplex, e.Type, 0, fmt.Sprintf("%.17g,%.17g", e.FloatVal, im), 0, e.Line)
	case hir.ExprComplex:
		re := mb.lowerExpr(&e.Args[0])
		im := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpComplexMake, e.Type, 0, "", 0, e.Line, re, im)
	case hir.ExprReal:
		c := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpComplexReal, e.Type, 0, "", 0, e.Line, c)
	case hir.ExprImag:
		c := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpComplexImag, e.Type, 0, "", 0, e.Line, c)
	case hir.ExprConstBool:
		var b int64
		if e.BoolVal {
			b = 1
		}
		return mb.fn.Emit(mb.curBlock, OpConstBool, e.Type, b, "", 0, e.Line)
	case hir.ExprConstString:
		return mb.fn.Emit(mb.curBlock, OpConstString, e.Type, 0, mb.pkg.Str(e.StrVal), 0, e.Line)
	case hir.ExprConstNil:
		return mb.fn.Emit(mb.curBlock, OpConstNil, e.Type, 0, "", 0, e.Line)
	case hir.ExprLocal:
		slot := mb.localSlot[e.LocalIdx]
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
	case hir.ExprGlobal:
		ptr := mb.fn.Emit(mb.curBlock, OpGlobalAddr, e.Type, 0, mb.pkg.Str(e.ExtSym), 0, e.Line)
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, ptr, mb.curMem)
	case hir.ExprAddr:
		return mb.lowerAddr(&e.Args[0])
	case hir.ExprDeref:
		ptr := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, ptr, mb.curMem)
	case hir.ExprField:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer {
			ptr := mb.lowerExpr(base)
			structTid := mb.pkg.Types[base.Type].Elem
			fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, structTid, int64(e.FieldIdx), "", 0, e.Line, ptr)
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, fptr, mb.curMem)
		}
		val := mb.lowerExpr(base)
		return mb.fn.Emit(mb.curBlock, OpFieldExtract, e.Type, int64(e.FieldIdx), "", 0, e.Line, val)
	case hir.ExprComposite:
		switch mb.typeKind(e.Type) {
		case hir.TypeSlice:
			elemTid := mb.pkg.Types[e.Type].Elem
			elemSz := mb.typeSize(elemTid)
			n := int64(len(e.Args))
			for _, fi := range e.FieldInits {
				if int64(fi)+1 > n {
					n = int64(fi) + 1
				}
			}
			nVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, n, "", 0, e.Line)
			sVal := mb.fn.Emit(mb.curBlock, OpSliceMake, e.Type, elemSz, "", 0, e.Line, nVal, nVal, mb.curMem)
			mb.curMem = sVal
			for i := range e.Args {
				slIdx := int64(i)
				if i < len(e.FieldInits) {
					slIdx = int64(e.FieldInits[i])
				}
				idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, slIdx, "", 0, e.Line)
				eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, elemTid, 0, "", FlagInBounds, e.Line, sVal, idxVal)
				ev := mb.lowerExpr(&e.Args[i])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, ev, mb.curMem)
			}
			return sVal
		case hir.TypeArray:
			slot := mb.fn.Emit(mb.curBlock, OpAlloc, e.Type, 0, "", 0, e.Line, mb.curMem)
			mb.curMem = slot
			for i := range e.Args {
				arrIdx := int64(i)
				if i < len(e.FieldInits) {
					arrIdx = int64(e.FieldInits[i])
				}
				idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, arrIdx, "", 0, e.Line)
				eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 1, "", FlagInBounds, e.Line, slot, idxVal)
				ev := mb.lowerExpr(&e.Args[i])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, ev, mb.curMem)
			}
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
		case hir.TypeMap:
			valTid := mb.pkg.Types[e.Type].Elem
			valSz := mb.typeSize(valTid)
			if valSz <= 0 {
				valSz = 8
			}
			mVal := mb.fn.Emit(mb.curBlock, OpMapMake, e.Type, valSz, "", 0, e.Line, mb.curMem)
			mb.curMem = mVal
			for i := 0; i+1 < len(e.Args); i += 2 {
				kv := mb.lowerExpr(&e.Args[i])
				vv := mb.lowerExpr(&e.Args[i+1])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpMapSet, e.Type, valSz, "", 0, e.Line, mVal, kv, vv, mb.curMem)
			}
			return mVal
		default:
			slot := mb.fn.Emit(mb.curBlock, OpAlloc, e.Type, 0, "", 0, e.Line, mb.curMem)
			mb.curMem = slot
			for i := range e.Args {
				fidx := int64(e.FieldInits[i])
				fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, e.Type, fidx, "", 0, e.Line, slot)
				fval := mb.lowerExpr(&e.Args[i])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, fval, mb.curMem)
			}
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
		}
	case hir.ExprNew:
		elemTid := e.Type
		if mb.typeKind(elemTid) == hir.TypePointer {
			elemTid = mb.pkg.Types[elemTid].Elem
		}
		size := mb.typeSize(elemTid)
		ptr := mb.fn.Emit(mb.curBlock, OpHeapAlloc, elemTid, size, "", 0, e.Line, mb.curMem)
		mb.curMem = ptr
		// Go 1.26 new(expr): initialize allocated storage with expr's value.
		if len(e.Args) == 1 {
			v := mb.lowerExpr(&e.Args[0])
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, ptr, v, mb.curMem)
		}
		return ptr
	case hir.ExprLen:
		arg := &e.Args[0]
		switch mb.typeKind(arg.Type) {
		case hir.TypeMap:
			m := mb.lowerExpr(arg)
			res := mb.fn.Emit(mb.curBlock, OpMapLen, e.Type, 0, "", 0, e.Line, m, mb.curMem)
			mb.curMem = res
			return res
		case hir.TypeArray:
			arrLen := mb.pkg.Types[arg.Type].Len
			return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, arrLen, "", 0, e.Line)
		default:
			x := mb.lowerExpr(arg)
			return mb.fn.Emit(mb.curBlock, OpStringLen, e.Type, 0, "", 0, e.Line, x)
		}
	case hir.ExprCap:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpSliceCap, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprMake:
		if mb.typeKind(e.Type) == hir.TypeChan {
			elemTid := mb.pkg.Types[e.Type].Elem
			elemSz := mb.typeSize(elemTid)
			if elemSz <= 0 {
				elemSz = 8
			}
			var capVal ValueID
			if len(e.Args) >= 1 {
				capVal = mb.lowerExpr(&e.Args[0])
			} else {
				capVal = mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
			}
			res := mb.fn.Emit(mb.curBlock, OpChanMake, e.Type, elemSz, "", 0, e.Line, capVal, mb.curMem)
			mb.curMem = res
			return res
		}
		if mb.typeKind(e.Type) == hir.TypeMap {
			valTid := mb.pkg.Types[e.Type].Elem
			valSz := mb.typeSize(valTid)
			if valSz <= 0 {
				valSz = 8
			}
			res := mb.fn.Emit(mb.curBlock, OpMapMake, e.Type, valSz, "", 0, e.Line, mb.curMem)
			mb.curMem = res
			return res
		}
		// make([]T, len[, cap])
		elemTid := mb.pkg.Types[e.Type].Elem
		elemSz := mb.typeSize(elemTid)
		lenVal := mb.lowerExpr(&e.Args[0])
		capVal := lenVal
		if len(e.Args) >= 2 {
			capVal = mb.lowerExpr(&e.Args[1])
		}
		res := mb.fn.Emit(mb.curBlock, OpSliceMake, e.Type, elemSz, "", 0, e.Line, lenVal, capVal, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprAppend:
		elemTid := mb.pkg.Types[e.Type].Elem
		elemSz := mb.typeSize(elemTid)
		cur := mb.lowerExpr(&e.Args[0])
		for i := 1; i < len(e.Args); i++ {
			ev := mb.lowerExpr(&e.Args[i])
			cur = mb.fn.Emit(mb.curBlock, OpSliceAppend, e.Type, elemSz, "", 0, e.Line, cur, ev, mb.curMem)
			mb.curMem = cur
		}
		return cur
	case hir.ExprSlice:
		var base ValueID
		isArr := mb.typeKind(e.Args[0].Type) == hir.TypeArray
		isPtrArr := mb.typeKind(e.Args[0].Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[e.Args[0].Type].Elem) == hir.TypeArray
		var arrLen int64
		if isArr {
			base = mb.lowerAddr(&e.Args[0])
			arrLen = mb.pkg.Types[e.Args[0].Type].Len
		} else if isPtrArr {
			base = mb.lowerExpr(&e.Args[0])
			arrLen = mb.pkg.Types[mb.pkg.Types[e.Args[0].Type].Elem].Len
		} else {
			base = mb.lowerExpr(&e.Args[0])
		}
		var lo, hi ValueID
		if e.Args[1].Kind != hir.ExprInvalid {
			lo = mb.lowerExpr(&e.Args[1])
		} else {
			lo = mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
		}
		if e.Args[2].Kind != hir.ExprInvalid {
			hi = mb.lowerExpr(&e.Args[2])
		} else if isArr || isPtrArr {
			hi = mb.fn.Emit(mb.curBlock, OpConstInt, 0, arrLen, "", 0, e.Line)
		} else {
			hi = mb.fn.Emit(mb.curBlock, OpStringLen, 0, 0, "", 0, e.Line, base)
		}
		aux := int64(1)
		if isArr || isPtrArr {
			aux = arrLen
		} else if mb.typeKind(e.Type) == hir.TypeSlice {
			aux = mb.typeSize(mb.pkg.Types[e.Type].Elem)
		}
		if len(e.Args) >= 4 && e.Args[3].Kind != hir.ExprInvalid {
			maxV := mb.lowerExpr(&e.Args[3])
			return mb.fn.Emit(mb.curBlock, OpSliceSub, e.Type, aux, "", 0, e.Line, base, lo, hi, maxV)
		}
		return mb.fn.Emit(mb.curBlock, OpSliceSub, e.Type, aux, "", 0, e.Line, base, lo, hi)
	case hir.ExprTuple:
		vals := make([]ValueID, len(e.Args))
		for i := range e.Args {
			vals[i] = mb.lowerExpr(&e.Args[i])
		}
		return mb.fn.Emit(mb.curBlock, OpPackTuple, e.Type, 0, "", 0, e.Line, vals...)
	case hir.ExprExtract:
		tup := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpExtractTuple, e.Type, int64(e.FieldIdx), "", 0, e.Line, tup)
	case hir.ExprClosure:
		var envPtr ValueID
		if len(e.Args) > 0 {
			envStructTid := hir.TypeID(e.FieldIdx)
			envSz := mb.typeSize(envStructTid)
			if envSz <= 0 {
				envSz = int64(len(e.Args)) * 8
			}
			envPtr = mb.fn.Emit(mb.curBlock, OpHeapAlloc, envStructTid, envSz, ".env", FlagEscapes, e.Line, mb.curMem)
			mb.curMem = envPtr
			for i := range e.Args {
				fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, envStructTid, int64(i), "", 0, e.Line, envPtr)
				cv := mb.lowerExpr(&e.Args[i])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, cv, mb.curMem)
			}
		} else {
			envPtr = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, e.Line)
		}
		fnSym := mb.pkg.Str(mb.pkg.Funcs[e.FuncRef].Sym)
		return mb.fn.Emit(mb.curBlock, OpMakeClosure, e.Type, 0, fnSym, 0, e.Line, envPtr)
	case hir.ExprCallClosure:
		args := make([]ValueID, 0, len(e.Args)+1)
		for i := range e.Args {
			args = append(args, mb.lowerExpr(&e.Args[i]))
		}
		args = append(args, mb.curMem)
		sigTid := int64(e.Args[0].Type)
		res := mb.fn.Emit(mb.curBlock, OpCallClosure, e.Type, sigTid, "", 0, e.Line, args...)
		mb.curMem = res
		return res
	case hir.ExprMakeIface:
		val := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpMakeInterface, e.Type, e.IntVal, mb.pkg.Str(e.ExtSym), 0, e.Line, val)
	case hir.ExprIfaceCall:
		args := make([]ValueID, 0, len(e.Args)+1)
		for i := range e.Args {
			args = append(args, mb.lowerExpr(&e.Args[i]))
		}
		args = append(args, mb.curMem)
		res := mb.fn.Emit(mb.curBlock, OpIfaceInvoke, e.Type, int64(e.FieldIdx), mb.pkg.Str(e.StrVal), 0, e.Line, args...)
		mb.curMem = res
		return res
	case hir.ExprDelete:
		m := mb.lowerExpr(&e.Args[0])
		k := mb.lowerExpr(&e.Args[1])
		mb.curMem = mb.fn.Emit(mb.curBlock, OpMapDelete, e.Args[0].Type, 0, "", 0, e.Line, m, k, mb.curMem)
		return mb.curMem
	case hir.ExprMapIndexOk:
		m := mb.lowerExpr(&e.Args[0])
		k := mb.lowerExpr(&e.Args[1])
		res := mb.fn.Emit(mb.curBlock, OpMapGet, e.Type, 1, "", 0, e.Line, m, k, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprChanRecv:
		ch := mb.lowerExpr(&e.Args[0])
		elemSz := mb.typeSize(e.Type)
		if elemSz <= 0 {
			elemSz = 8
		}
		res := mb.fn.Emit(mb.curBlock, OpChanRecv, e.Type, elemSz, "", 0, e.Line, ch, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprChanRecvOk:
		ch := mb.lowerExpr(&e.Args[0])
		elemSz := int64(8)
		if int(e.Type) < len(mb.pkg.Types) && len(mb.pkg.Types[e.Type].Fields) >= 1 {
			elemSz = mb.typeSize(mb.pkg.Types[e.Type].Fields[0].Type)
			if elemSz <= 0 {
				elemSz = 8
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpChanRecv, e.Type, elemSz, "ok", 0, e.Line, ch, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprClose:
		ch := mb.lowerExpr(&e.Args[0])
		mb.curMem = mb.fn.Emit(mb.curBlock, OpChanClose, 0, 0, "", 0, e.Line, ch, mb.curMem)
		return mb.curMem
	case hir.ExprChanTrySend:
		ch := mb.lowerExpr(&e.Args[0])
		val := mb.lowerExpr(&e.Args[1])
		elemSz := mb.typeSize(e.Args[1].Type)
		if elemSz <= 0 {
			elemSz = 8
		}
		res := mb.fn.Emit(mb.curBlock, OpChanTrySend, e.Type, elemSz, "", FlagNonBlocking, e.Line, ch, val, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprChanTryRecv:
		ch := mb.lowerExpr(&e.Args[0])
		elemSz := int64(8)
		if int(e.Type) < len(mb.pkg.Types) && len(mb.pkg.Types[e.Type].Fields) >= 1 {
			elemSz = mb.typeSize(mb.pkg.Types[e.Type].Fields[0].Type)
			if elemSz <= 0 {
				elemSz = 8
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpChanTryRecv, e.Type, elemSz, "", FlagNonBlocking, e.Line, ch, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprTypeAssert:
		iv := mb.lowerExpr(&e.Args[0])
		sym := ""
		if e.IntVal == -1 {
			req := mb.pkg.Str(e.ExtSym)
			if e.BoolVal {
				sym = "ok|iface:" + req
			} else {
				sym = "iface:" + req
			}
		} else if e.BoolVal {
			sym = "ok"
		}
		res := mb.fn.Emit(mb.curBlock, OpTypeAssert, e.Type, e.IntVal, sym, 0, e.Line, iv, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprStrNextRune:
		s := mb.lowerExpr(&e.Args[0])
		pos := mb.lowerExpr(&e.Args[1])
		res := mb.fn.Emit(mb.curBlock, OpForeignCall, e.Type, 0, "__llgo2_utf8_next", FlagNonBlocking, e.Line, s, pos, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprCopy:
		dst := mb.lowerExpr(&e.Args[0])
		src := mb.lowerExpr(&e.Args[1])
		elemSz := int64(1)
		if int(e.Args[0].Type) < len(mb.pkg.Types) {
			elemSz = mb.typeSize(mb.pkg.Types[e.Args[0].Type].Elem)
			if elemSz <= 0 {
				elemSz = 1
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpCopy, e.Type, elemSz, "", 0, e.Line, dst, src, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprClear:
		x := mb.lowerExpr(&e.Args[0])
		sym := ""
		elemSz := int64(1)
		if mb.typeKind(e.Args[0].Type) == hir.TypeMap {
			sym = "map"
		} else if int(e.Args[0].Type) < len(mb.pkg.Types) {
			elemSz = mb.typeSize(mb.pkg.Types[e.Args[0].Type].Elem)
			if elemSz <= 0 {
				elemSz = 1
			}
		}
		mb.curMem = mb.fn.Emit(mb.curBlock, OpClear, 0, elemSz, sym, 0, e.Line, x, mb.curMem)
		return mb.curMem
	case hir.ExprAppendSpread:
		dst := mb.lowerExpr(&e.Args[0])
		src := mb.lowerExpr(&e.Args[1])
		elemSz := mb.typeSize(mb.pkg.Types[e.Type].Elem)
		if elemSz <= 0 {
			elemSz = 1
		}
		res := mb.fn.Emit(mb.curBlock, OpSliceAppendSlice, e.Type, elemSz, "", 0, e.Line, dst, src, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprUnsafeAdd:
		ptr := mb.lowerExpr(&e.Args[0])
		off := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpUnsafeAdd, e.Type, 0, "", 0, e.Line, ptr, off)
	case hir.ExprUnsafeSlice:
		ptr := mb.lowerExpr(&e.Args[0])
		ln := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpUnsafeSlice, e.Type, 0, "", 0, e.Line, ptr, ln)
	case hir.ExprUnsafeSliceData, hir.ExprUnsafeStringData:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpUnsafeData, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprUnsafeString:
		ptr := mb.lowerExpr(&e.Args[0])
		ln := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpUnsafeString, e.Type, 0, "", 0, e.Line, ptr, ln)
	case hir.ExprPanic:
		var v ValueID
		if len(e.Args) == 1 && e.Args[0].Kind != hir.ExprInvalid {
			v = mb.lowerExpr(&e.Args[0])
		} else {
			v = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, e.Line)
		}
		mb.curMem = mb.fn.Emit(mb.curBlock, OpPanic, 0, 0, "", 0, e.Line, v, mb.curMem)
		return mb.curMem
	case hir.ExprRecover:
		res := mb.fn.Emit(mb.curBlock, OpRecover, e.Type, 0, "", 0, e.Line, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprMapIterInit:
		m := mb.lowerExpr(&e.Args[0])
		res := mb.fn.Emit(mb.curBlock, OpMapIterInit, e.Type, 0, "", 0, e.Line, m, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprMapIterNext:
		it := mb.lowerExpr(&e.Args[0])
		keyKind := int64(0)
		if int(e.Type) < len(mb.pkg.Types) && len(mb.pkg.Types[e.Type].Fields) >= 1 {
			if mb.typeKind(mb.pkg.Types[e.Type].Fields[0].Type) == hir.TypeString {
				keyKind = 1
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpMapIterNext, e.Type, keyKind, "", 0, e.Line, it, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprMin, hir.ExprMax:
		return mb.lowerMinMax(e)
	case hir.ExprBinary:
		// Short-circuit && and ||.
		if e.Op == hir.BinLogAnd || e.Op == hir.BinLogOr {
			return mb.lowerShortCircuit(e)
		}
		lhs := mb.lowerExpr(&e.Args[0])
		rhs := mb.lowerExpr(&e.Args[1])
		// String concatenation, equality, and lexicographical comparison.
		if mb.typeKind(e.Args[0].Type) == hir.TypeString {
			if e.Op == hir.BinAdd {
				res := mb.fn.Emit(mb.curBlock, OpStringConcat, e.Type, 0, "", 0, e.Line, lhs, rhs, mb.curMem)
				mb.curMem = res
				return res
			}
			if e.Op == hir.BinEq || e.Op == hir.BinNeq {
				eq := mb.fn.Emit(mb.curBlock, OpStringEq, e.Type, 0, "", 0, e.Line, lhs, rhs, mb.curMem)
				mb.curMem = eq
				if e.Op == hir.BinNeq {
					return mb.fn.Emit(mb.curBlock, OpNot, e.Type, 0, "", 0, e.Line, eq)
				}
				return eq
			}
			if e.Op == hir.BinLt || e.Op == hir.BinLeq || e.Op == hir.BinGt || e.Op == hir.BinGeq {
				cmp := mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_str_cmp", FlagNonBlocking, e.Line, lhs, rhs, mb.curMem)
				mb.curMem = cmp
				zero := mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
				return mb.fn.Emit(mb.curBlock, mapMirBinOp(e.Op), e.Type, 0, "", 0, e.Line, cmp, zero)
			}
		}
		return mb.fn.Emit(mb.curBlock, mapMirBinOp(e.Op), e.Type, 0, "", 0, e.Line, lhs, rhs)
	case hir.ExprUnary:
		x := mb.lowerExpr(&e.Args[0])
		if e.Op == hir.BinNot {
			return mb.fn.Emit(mb.curBlock, OpNot, e.Type, 0, "", 0, e.Line, x)
		}
		return mb.fn.Emit(mb.curBlock, OpNeg, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprCall, hir.ExprForeignCall, hir.ExprBuiltin, hir.ExprExtCall:
		args := make([]ValueID, 0, len(e.Args)+1)
		if len(e.Args) == 1 && int(e.Args[0].Type) < len(mb.pkg.Types) && mb.pkg.Types[e.Args[0].Type].Kind == hir.TypeTuple {
			tupFields := mb.pkg.Types[e.Args[0].Type].Fields
			tupVal := mb.lowerExpr(&e.Args[0])
			for fi, tf := range tupFields {
				args = append(args, mb.fn.Emit(mb.curBlock, OpExtractTuple, tf.Type, int64(fi), "", 0, e.Line, tupVal))
			}
		} else {
			for i := range e.Args {
				args = append(args, mb.lowerExpr(&e.Args[i]))
			}
		}
		args = append(args, mb.curMem)

		var sym string
		var flags ValueFlags
		if e.Kind == hir.ExprExtCall {
			sym = mb.pkg.Str(e.ExtSym)
			// Check whether this cross-package call targets an external C/stdcall symbol.
			for _, ex := range mb.pkg.Externals {
				if ex.Sym == e.ExtSym && ex.LinkNamespace != 0 {
					e.Kind = hir.ExprForeignCall
					if (ex.Flags&hir.FlagNonBlocking) != 0 || (mb.spec != nil && mb.spec.DefaultCWrap == target.CWrapUnwrapped) {
						flags |= FlagNonBlocking
					} else {
						flags |= FlagCWrapSafe
					}
					if (ex.Flags & hir.FlagVariadicC) != 0 {
						flags |= FlagVariadicC
					}
					break
				}
			}
		} else if int(e.FuncRef) < len(mb.pkg.Funcs) {
			callee := &mb.pkg.Funcs[e.FuncRef]
			if callee.Sym != 0 {
				sym = mb.pkg.Str(callee.Sym)
			} else if callee.LinkSymbol != 0 {
				sym = mb.pkg.Str(callee.LinkSymbol)
			} else {
				sym = mb.pkg.Str(callee.Name)
			}
			if e.Kind == hir.ExprForeignCall {
				if (callee.Flags&hir.FlagNonBlocking) != 0 || (mb.spec != nil && mb.spec.DefaultCWrap == target.CWrapUnwrapped) {
					flags |= FlagNonBlocking
				} else {
					flags |= FlagCWrapSafe
				}
				if (callee.Flags & hir.FlagVariadicC) != 0 {
					flags |= FlagVariadicC
				}
			}
		}
		op := OpCall
		auxInt := int64(0)
		if e.Kind == hir.ExprForeignCall {
			op = OpForeignCall
		} else if e.Kind == hir.ExprBuiltin {
			op = OpIntrinsic
			auxInt = int64(e.Builtin)
		}
		res := mb.fn.Emit(mb.curBlock, op, e.Type, auxInt, sym, flags, e.Line, args...)
		mb.curMem = res
		return res
	case hir.ExprIndex:
		if mb.typeKind(e.Args[0].Type) == hir.TypeMap {
			m := mb.lowerExpr(&e.Args[0])
			k := mb.lowerExpr(&e.Args[1])
			res := mb.fn.Emit(mb.curBlock, OpMapGet, e.Type, 0, "", 0, e.Line, m, k, mb.curMem)
			mb.curMem = res
			return res
		}
		if mb.typeKind(e.Args[0].Type) == hir.TypeArray {
			arrPtr := mb.lowerAddr(&e.Args[0])
			idx := mb.lowerExpr(&e.Args[1])
			eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Args[0].Type, 1, "", 0, e.Line, arrPtr, idx)
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, eptr, mb.curMem)
		}
		if mb.typeKind(e.Args[0].Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[e.Args[0].Type].Elem) == hir.TypeArray {
			arrPtr := mb.lowerExpr(&e.Args[0])
			idx := mb.lowerExpr(&e.Args[1])
			eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 2, "", 0, e.Line, arrPtr, idx)
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, eptr, mb.curMem)
		}
		base := mb.lowerExpr(&e.Args[0])
		idx := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpSliceIndex, e.Type, 0, "", 0, e.Line, base, idx)
	case hir.ExprConvert:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpConvert, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprPrintln:
		// Go spec: evaluate all arguments left-to-right BEFORE printing any of them.
		vals := make([]ValueID, len(e.Args))
		for i := range e.Args {
			vals[i] = mb.lowerExpr(&e.Args[i])
		}
		for i, av := range vals {
			if i > 0 && e.BoolVal {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_println_space", FlagNonBlocking, e.Line, mb.curMem)
			}
			sym := printlnRuntimeSym(mb.pkg, e.Args[i].Type)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, sym, FlagNonBlocking, e.Line, av, mb.curMem)
		}
		if e.BoolVal {
			mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_println_nl", FlagNonBlocking, e.Line, mb.curMem)
		}
		return mb.curMem
	default:
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, 0, "", 0, e.Line)
	}
}

func (mb *mirBuilder) lowerGoStmt(call *hir.Expr, line uint32) {
	// Go spec: evaluate goroutine arguments synchronously in the caller BEFORE spawning.
	switch call.Kind {
	case hir.ExprCall, hir.ExprExtCall:
		args := make([]ValueID, 0, len(call.Args)+1)
		for i := range call.Args {
			args = append(args, mb.lowerExpr(&call.Args[i]))
		}
		args = append(args, mb.curMem)
		var sym string
		if call.Kind == hir.ExprExtCall {
			sym = mb.pkg.Str(call.ExtSym)
		} else if int(call.FuncRef) < len(mb.pkg.Funcs) {
			callee := &mb.pkg.Funcs[call.FuncRef]
			if callee.Sym != 0 {
				sym = mb.pkg.Str(callee.Sym)
			} else {
				sym = mb.pkg.Str(callee.Name)
			}
		}
		mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, sym, 0, line, args...)
	case hir.ExprCallClosure:
		// Support `go func(...) { ... }(args...)` directly by spawning the synthesized closure func with its envPtr!
		if len(call.Args) >= 1 && call.Args[0].Kind == hir.ExprClosure {
			cl := &call.Args[0]
			var envPtr ValueID
			if len(cl.Args) > 0 {
				envStructTid := hir.TypeID(cl.FieldIdx)
				envSz := mb.typeSize(envStructTid)
				if envSz <= 0 {
					envSz = int64(len(cl.Args)) * 8
				}
				envPtr = mb.fn.Emit(mb.curBlock, OpHeapAlloc, envStructTid, envSz, ".env", FlagEscapes, line, mb.curMem)
				mb.curMem = envPtr
				for i := range cl.Args {
					fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, envStructTid, int64(i), "", 0, line, envPtr)
					cv := mb.lowerExpr(&cl.Args[i])
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, line, fptr, cv, mb.curMem)
				}
			} else {
				envPtr = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, line)
			}
			args := make([]ValueID, 0, len(call.Args)+1)
			args = append(args, envPtr)
			for i := 1; i < len(call.Args); i++ {
				args = append(args, mb.lowerExpr(&call.Args[i]))
			}
			args = append(args, mb.curMem)
			fnSym := mb.pkg.Str(mb.pkg.Funcs[cl.FuncRef].Sym)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, fnSym, 0, line, args...)
			return
		}
		val := mb.lowerExpr(call)
		mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, "", 0, line, val, mb.curMem)
	default:
		val := mb.lowerExpr(call)
		mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, "", 0, line, val, mb.curMem)
	}
}

func (mb *mirBuilder) findLoop(label hir.StrID) *loopCtx {
	if len(mb.loops) == 0 {
		return nil
	}
	if label == 0 {
		return mb.loops[len(mb.loops)-1]
	}
	for i := len(mb.loops) - 1; i >= 0; i-- {
		if mb.loops[i].label == label {
			return mb.loops[i]
		}
	}
	return mb.loops[len(mb.loops)-1]
}

func (mb *mirBuilder) lowerMinMax(e *hir.Expr) ValueID {
	if len(e.Args) == 0 {
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, 0, "", 0, e.Line)
	}
	cur := mb.lowerExpr(&e.Args[0])
	cmpOp := OpCmpLt
	if e.Kind == hir.ExprMax {
		cmpOp = OpCmpGt
	}
	for i := 1; i < len(e.Args); i++ {
		cand := mb.lowerExpr(&e.Args[i])
		var takeCand ValueID
		if mb.typeKind(e.Type) == hir.TypeString {
			c := mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_str_cmp", FlagNonBlocking, e.Line, cand, cur, mb.curMem)
			mb.curMem = c
			z := mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
			takeCand = mb.fn.Emit(mb.curBlock, cmpOp, 0, 0, "", 0, e.Line, c, z)
		} else {
			takeCand = mb.fn.Emit(mb.curBlock, cmpOp, 0, 0, "", 0, e.Line, cand, cur)
		}
		thenBlk := mb.fn.NewBlock("mm.take")
		elseBlk := mb.fn.NewBlock("mm.keep")
		mergeBlk := mb.fn.NewBlock("mm.merge")
		entryMem := mb.curMem
		mb.fn.SetBranch(mb.curBlock, takeCand, thenBlk, elseBlk)
		mb.fn.SetJump(thenBlk, mergeBlk)
		mb.fn.SetJump(elseBlk, mergeBlk)
		mb.curBlock = mergeBlk
		mb.curMem = mb.fn.Emit(mergeBlk, OpPhi, 0, 0, "mem", FlagIsMem, e.Line, entryMem, entryMem)
		cur = mb.fn.Emit(mergeBlk, OpPhi, e.Type, 0, "", 0, e.Line, cand, cur)
	}
	return cur
}

func (mb *mirBuilder) lowerShortCircuit(e *hir.Expr) ValueID {
	lhs := mb.lowerExpr(&e.Args[0])
	lhsBlk := mb.curBlock
	lhsMem := mb.curMem
	rhsBlk := mb.fn.NewBlock("sc.rhs")
	mergeBlk := mb.fn.NewBlock("sc.merge")
	if e.Op == hir.BinLogAnd {
		mb.fn.SetBranch(lhsBlk, lhs, rhsBlk, mergeBlk)
	} else {
		mb.fn.SetBranch(lhsBlk, lhs, mergeBlk, rhsBlk)
	}
	mb.curBlock = rhsBlk
	mb.curMem = lhsMem
	rhs := mb.lowerExpr(&e.Args[1])
	rhsMem := mb.curMem
	mb.fn.SetJump(mb.curBlock, mergeBlk)

	mb.curBlock = mergeBlk
	mb.curMem = mb.fn.Emit(mergeBlk, OpPhi, 0, 0, "mem", FlagIsMem, e.Line, lhsMem, rhsMem)
	return mb.fn.Emit(mergeBlk, OpPhi, e.Type, 0, "", 0, e.Line, lhs, rhs)
}

func (mb *mirBuilder) typeKind(tid hir.TypeID) hir.TypeKind {
	if int(tid) < len(mb.pkg.Types) {
		return mb.pkg.Types[tid].Kind
	}
	return hir.TypeInvalid
}

func (mb *mirBuilder) typeSize(tid hir.TypeID) int64 {
	if int(tid) < len(mb.pkg.Types) {
		return mb.pkg.Types[tid].Size
	}
	return 8
}

func (mb *mirBuilder) isScalarType(tid hir.TypeID) bool {
	switch mb.typeKind(tid) {
	case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
		return true
	default:
		return false
	}
}

func printlnRuntimeSym(pkg *hir.Package, tid hir.TypeID) string {
	if int(tid) < len(pkg.Types) {
		switch pkg.Types[tid].Kind {
		case hir.TypeBool:
			return "__llgo2_println_bool"
		case hir.TypeString:
			return "__llgo2_println_str"
		case hir.TypeFloat32, hir.TypeFloat64:
			return "__llgo2_println_float"
		case hir.TypeComplex64, hir.TypeComplex128:
			return "__llgo2_println_complex"
		case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
			return "__llgo2_println_uint"
		}
	}
	return "__llgo2_println_int"
}

func mapMirBinOp(op hir.BinaryOp) Op {
	switch op {
	case hir.BinAdd:
		return OpAdd
	case hir.BinSub:
		return OpSub
	case hir.BinMul:
		return OpMul
	case hir.BinDiv:
		return OpDiv
	case hir.BinRem:
		return OpRem
	case hir.BinEq:
		return OpCmpEq
	case hir.BinNeq:
		return OpCmpNeq
	case hir.BinLt:
		return OpCmpLt
	case hir.BinLeq:
		return OpCmpLeq
	case hir.BinGt:
		return OpCmpGt
	case hir.BinGeq:
		return OpCmpGeq
	case hir.BinAnd:
		return OpBitAnd
	case hir.BinOr:
		return OpBitOr
	case hir.BinXor:
		return OpBitXor
	case hir.BinShl:
		return OpShl
	case hir.BinShr:
		return OpShr
	default:
		return OpAdd
	}
}
