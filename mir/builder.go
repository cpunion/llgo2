package mir

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

// BuildFunc lowers one Unified HIR function (summary + lazily decoded body)
// directly into a Flat Arena Go-MIR Func with explicit Mem token threading,
// default-safe C call wrapping flags, open-coded LIFO defers, and cooperative
// loop preemption checks.
func BuildFunc(pkg *hir.Package, fsum *hir.FuncSummary, body *hir.FuncBody, spec *target.Spec) (*Func, error) {
	return BuildFuncWithResolver(pkg, fsum, body, spec, nil)
}

// BuildFuncWithResolver is identical to BuildFunc, with an optional same-package
// body resolver used to inline open-coded defer closures directly into defer.ret
// and defer.unwind (eliminating heap-promoted .env / captured-local allocations
// in stackless coroutines).
func BuildFuncWithResolver(
	pkg *hir.Package,
	fsum *hir.FuncSummary,
	body *hir.FuncBody,
	spec *target.Spec,
	resolveBody func(hir.FuncID) (*hir.FuncBody, error),
) (*Func, error) {
	if pkg == nil || fsum == nil || body == nil {
		return nil, fmt.Errorf("mir/builder: nil package, summary, or body")
	}
	name := pkg.Str(fsum.Sym)
	if name == "" {
		name = pkg.Str(fsum.Name)
	}
	fn := NewFunc(name, spec)
	fn.Line = fsum.Line
	mb := &mirBuilder{
		pkg:           pkg,
		fsum:          fsum,
		body:          body,
		spec:          spec,
		resolveBody:   resolveBody,
		fn:            fn,
		curBlock:      0,
		curMem:        0, // v0 = OpInitMem
		localSlot:     make([]ValueID, len(body.Locals)),
		indirectLocal: make([]bool, len(body.Locals)),
		indirectPtrTy: make([]hir.TypeID, len(body.Locals)),
		labelBlocks:   make(map[hir.StrID]BlockID),
		useDynDefer:   needsDynDefer(body.Stmts),
	}

	var reallocLocals map[int32]bool
	for _, lv := range body.Locals {
		if lv.Escapes && lv.InLoop && !lv.IsParam {
			reallocLocals = collectReallocLocals(body.Stmts)
			break
		}
	}

	paramIdx := 0
	for i, lv := range body.Locals {
		var slot ValueID
		if lv.Escapes && lv.InLoop && !lv.IsParam {
			ptrTid := mb.findPtrTypeID(lv.Type)
			if ptrTid != 0 {
				slotPtr := fn.Emit(0, OpAlloc, ptrTid, 0, pkg.Str(lv.Name)+".cellp", 0, 0, mb.curMem)
				mb.curMem = slotPtr
				if reallocLocals[int32(i)] {
					// Variable is always initialized via StmtReallocLocal at its declaration
					// site inside the loop; avoid an unconditional dead block-0 heap alloc
					// on cold-branch loop locals (e.g. `if err != nil { var t *T; ... }`).
					nilCell := fn.Emit(0, OpConstNil, ptrTid, 0, "", 0, 0)
					mb.curMem = fn.Emit(0, OpStore, 0, 0, "", 0, 0, slotPtr, nilCell, mb.curMem)
				} else {
					sz := mb.typeSize(lv.Type)
					if sz <= 0 {
						sz = 8
					}
					initCell := fn.Emit(0, OpHeapAlloc, lv.Type, sz, pkg.Str(lv.Name), FlagEscapes, 0, mb.curMem)
					mb.curMem = initCell
					mb.curMem = fn.Emit(0, OpStore, 0, 0, "", 0, 0, slotPtr, initCell, mb.curMem)
				}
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
			if (fsum.Flags&hir.FlagUintptrEscapes) != 0 && mb.typeKind(lv.Type) == hir.TypeUintptr {
				upTid := mb.ensureUnsafePtrTypeID()
				kp := fn.Emit(0, OpConvert, upTid, 0, "", 0, 0, pv)
				mb.uintptrEscKeep = append(mb.uintptrEscKeep, kp)
			}
			paramIdx++
		}
	}

	// Pre-allocate target blocks for any StmtLabel so forward `goto L` resolves cleanly.
	mb.preRegisterLabels(body.Stmts)

	// If this function uses `defer`, install a lightweight setjmp panic landing pad!
	var unwindBlk BlockID = NoBlock
	var entryDeferMem ValueID = mb.curMem
	mb.deferRetBlk = NoBlock
	if hasDeferStmt(body.Stmts) {
		if !mb.useDynDefer && countReturnStmts(body.Stmts) > 1 {
			if len(mb.namedResultIndices()) == 0 && len(fsum.ResultTypes) > 0 {
				mb.deferRetSlots = make([]ValueID, len(fsum.ResultTypes))
				for k, rtid := range fsum.ResultTypes {
					slot := fn.Emit(0, OpAlloc, rtid, 0, fmt.Sprintf(".defer.ret_%d", k), 0, 0, mb.curMem)
					mb.curMem = slot
					mb.deferRetSlots[k] = slot
				}
			}
			mb.deferRetBlk = fn.NewBlock("defer.ret")
		}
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
		if mb.deferRetBlk != NoBlock {
			mb.deferRetMems = append(mb.deferRetMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
			fn.SetJump(mb.curBlock, mb.deferRetBlk)
		} else if mb.useDynDefer {
			mb.emitDynDeferDrain(0, false)
			mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, 0, mb.curMem)
			mb.emitUintptrEscKeepAlive(0)
			fn.SetReturn(mb.curBlock, NoValue, mb.curMem)
		} else {
			mb.emitOpenDefers(0, false)
			if mb.hasPanicFrame {
				mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, 0, mb.curMem)
			}
			mb.emitUintptrEscKeepAlive(0)
			fn.SetReturn(mb.curBlock, NoValue, mb.curMem)
		}
	}

	// Emit single shared open-coded defer return epilogue (collapses N return sites into 1!).
	if mb.deferRetBlk != NoBlock {
		if len(mb.deferRetMems) == 0 {
			fn.Blocks[mb.deferRetBlk].Term = TermUnreachable
		} else {
			mb.curBlock = mb.deferRetBlk
			if len(mb.deferRetMems) == 1 {
				mb.curMem = mb.deferRetMems[0].mem
			} else {
				mems := make([]ValueID, len(mb.deferRetMems))
				for i, em := range mb.deferRetMems {
					mems[i] = em.mem
				}
				mb.curMem = fn.Emit(mb.deferRetBlk, OpPhi, 0, 0, "", FlagIsMem, 0, mems...)
			}
			mb.emitOpenDefers(0, false)
			if mb.hasPanicFrame {
				mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, 0, mb.curMem)
			}
			var retVal ValueID = NoValue
			if len(mb.namedResultIndices()) > 0 {
				retVal = mb.loadNamedResults(0)
			} else if len(mb.deferRetSlots) == 1 {
				retVal = fn.Emit(mb.curBlock, OpLoad, fsum.ResultTypes[0], 0, "", 0, 0, mb.deferRetSlots[0], mb.curMem)
			} else if len(mb.deferRetSlots) > 1 {
				vals := make([]ValueID, len(mb.deferRetSlots))
				for k, sl := range mb.deferRetSlots {
					vals[k] = fn.Emit(mb.curBlock, OpLoad, fsum.ResultTypes[k], 0, "", 0, 0, sl, mb.curMem)
				}
				retVal = fn.Emit(mb.curBlock, OpPackTuple, 0, 0, "", 0, 0, vals...)
			}
			mb.emitUintptrEscKeepAlive(0)
			fn.SetReturn(mb.curBlock, retVal, mb.curMem)
		}
	}

	// Populate panic unwind landing pad (runs LIFO defers + recover check / rethrow).
	if unwindBlk != NoBlock {
		mb.curBlock = unwindBlk
		mb.curMem = entryDeferMem
		if mb.useDynDefer {
			mb.emitDynDeferDrain(0, true)
		} else {
			mb.emitOpenDefers(0, true)
		}
		mb.curMem = fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, 0, mb.curMem)
		retVal := mb.loadNamedResults(0)
		mb.emitUintptrEscKeepAlive(0)
		fn.SetReturn(mb.curBlock, retVal, mb.curMem)
	}
	// Any pre-registered label block nested inside unreachable dead code (e.g.,
	// a switch/loop after an unconditional return) was never lowered and has no
	// terminator; mark it TermUnreachable so MIR verification succeeds.
	for _, blk := range mb.labelBlocks {
		if fn.Blocks[blk].Term == TermInvalid {
			fn.Blocks[blk].Term = TermUnreachable
		}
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
	var lflags ValueFlags
	if mb.hasPanicFrame {
		lflags = FlagVolatile
	}
	if len(idxs) == 1 {
		idx := idxs[0]
		return mb.fn.Emit(mb.curBlock, OpLoad, mb.body.Locals[idx].Type, 0, "", lflags, line, mb.localSlot[idx], mb.curMem)
	}
	vals := make([]ValueID, len(idxs))
	for i, idx := range idxs {
		vals[i] = mb.fn.Emit(mb.curBlock, OpLoad, mb.body.Locals[idx].Type, 0, "", lflags, line, mb.localSlot[idx], mb.curMem)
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

type inlineDeferCap struct {
	isByRefLocal bool
	outerLocal   int32
	valSlot      ValueID
}

type inlineDeferEnv struct {
	hasEnv             bool
	caps               []inlineDeferCap
	outerBody          *hir.FuncBody
	outerLocalSlot     []ValueID
	outerIndirectLocal []bool
	outerIndirectPtrTy []hir.TypeID
}

type openDefer struct {
	fnSlot           ValueID
	activeSlot       ValueID
	sigTid           hir.TypeID
	line             uint32
	inlined          bool
	hasEnv           bool
	isSyntheticDefer bool
	inlineBody       *hir.FuncBody
	inlineCaps       []inlineDeferCap
}

type mirBuilder struct {
	pkg                 *hir.Package
	fsum                *hir.FuncSummary
	body                *hir.FuncBody
	spec                *target.Spec
	resolveBody         func(hir.FuncID) (*hir.FuncBody, error)
	fn                  *Func
	curBlock            BlockID
	curMem              ValueID
	localSlot           []ValueID
	indirectLocal       []bool
	indirectPtrTy       []hir.TypeID
	loops               []*loopCtx
	defers              []openDefer // Open-coded LIFO defer stack guarded by per-defer active flags
	hasPanicFrame       bool
	useDynDefer         bool
	deferRetBlk         BlockID   // Shared normal-return epilogue block when >1 returns & open-coded defers
	deferRetSlots       []ValueID // Unnamed return value slots for shared defer.ret epilogue
	deferRetMems        []edgeMem // Incoming memory edges into defer.ret
	labelBlocks         map[hir.StrID]BlockID
	inInlineDefer       bool
	inInlineDeferUnwind bool
	inlineRetBlk        BlockID
	inlineRetMems       []edgeMem
	inlineDeferEnv      *inlineDeferEnv
	uintptrEscKeep      []ValueID
}

func (mb *mirBuilder) ensureUnsafePtrTypeID() hir.TypeID {
	for i := 1; i < len(mb.pkg.Types); i++ {
		if mb.pkg.Types[i].Kind == hir.TypeUnsafePtr {
			return hir.TypeID(i)
		}
	}
	ptrSz := int64(8)
	if mb.spec != nil && mb.spec.PointerSize > 0 {
		ptrSz = int64(mb.spec.PointerSize)
	}
	tid := hir.TypeID(len(mb.pkg.Types))
	mb.pkg.Types = append(mb.pkg.Types, hir.TypeDesc{
		Kind:  hir.TypeUnsafePtr,
		Size:  ptrSz,
		Align: ptrSz,
	})
	return tid
}

func (mb *mirBuilder) emitUintptrEscKeepAlive(line uint32) {
	for _, kp := range mb.uintptrEscKeep {
		mb.curMem = mb.fn.Emit(mb.curBlock, OpIntrinsic, 0, int64(directive.BuiltinInternalKeepAlive), "", 0, line, kp, mb.curMem)
	}
}

func specUsesDwarfEH(spec *target.Spec) bool {
	if spec == nil || spec.IsWasm() || spec.Embedded {
		return false
	}
	return (spec.GOOS == "darwin" || spec.GOOS == "linux") &&
		(spec.GOARCH == "arm64" || spec.GOARCH == "amd64")
}

func (mb *mirBuilder) lookupFuncBody(fid hir.FuncID) *hir.FuncBody {
	if mb.pkg != nil && mb.pkg.Bodies != nil {
		if b := mb.pkg.Bodies[fid]; b != nil {
			return b
		}
	}
	if mb.resolveBody != nil {
		if b, err := mb.resolveBody(fid); err == nil && b != nil {
			return b
		}
	}
	return nil
}

func (mb *mirBuilder) matchInlineDeferCap(e *hir.Expr) (inlineDeferCap, bool) {
	if mb.inlineDeferEnv == nil || !mb.inlineDeferEnv.hasEnv || e == nil {
		return inlineDeferCap{}, false
	}
	if e.Kind == hir.ExprField && len(e.Args) == 1 &&
		e.Args[0].Kind == hir.ExprLocal && e.Args[0].LocalIdx == 0 &&
		e.FieldIdx >= 1 && int(e.FieldIdx-1) < len(mb.inlineDeferEnv.caps) {
		return mb.inlineDeferEnv.caps[e.FieldIdx-1], true
	}
	return inlineDeferCap{}, false
}

func (mb *mirBuilder) outerLocalAddr(idx int32, line uint32) ValueID {
	env := mb.inlineDeferEnv
	if int(idx) >= 0 && int(idx) < len(env.outerIndirectLocal) && env.outerIndirectLocal[idx] {
		return mb.fn.Emit(mb.curBlock, OpLoad, env.outerIndirectPtrTy[idx], 0, "", 0, line, env.outerLocalSlot[idx], mb.curMem)
	}
	return env.outerLocalSlot[idx]
}

// tryInlineOpenDefer checks whether an open-coded `defer` closure literal can
// be safely inlined directly into defer.ret / defer.unwind without allocating
// an `.env` struct or taking addresses of outer locals across suspend sites.
func (mb *mirBuilder) tryInlineOpenDefer(e *hir.Expr) (calleeBody *hir.FuncBody, hasEnv bool, isSynth bool, ok bool) {
	if mb.inInlineDefer || e == nil || e.Kind != hir.ExprClosure {
		return nil, false, false, false
	}
	if int(e.FuncRef) < 0 || int(e.FuncRef) >= len(mb.pkg.Funcs) {
		return nil, false, false, false
	}
	cfs := &mb.pkg.Funcs[e.FuncRef]
	if (cfs.Flags&hir.FlagHasBody) == 0 ||
		(cfs.Flags&(hir.FlagNoInline|hir.FlagNoSplit|hir.FlagUintptrEscapes|hir.FlagIsInit|hir.FlagGeneric|hir.FlagVariadicC)) != 0 {
		return nil, false, false, false
	}
	if len(cfs.ResultTypes) != 0 {
		return nil, false, false, false
	}
	sym := mb.pkg.Str(cfs.Sym)
	if strings.Contains(sym, ".defer_rec$") {
		return nil, false, false, false
	}
	isSynth = strings.Contains(sym, ".defer$") || strings.HasSuffix(sym, "$bound") || strings.HasSuffix(sym, "$thunk")
	if len(e.Args) > 0 {
		if len(cfs.ParamTypes) != 1 || len(cfs.ParamNames) != 1 || mb.pkg.Str(cfs.ParamNames[0]) != ".env" {
			return nil, false, false, false
		}
		hasEnv = true
		for i := range e.Args {
			if e.Args[i].Type == 0 {
				return nil, false, false, false
			}
		}
	} else {
		if len(cfs.ParamTypes) != 0 {
			return nil, false, false, false
		}
	}
	cbody := mb.lookupFuncBody(e.FuncRef)
	if cbody == nil {
		return nil, false, false, false
	}
	const maxInlineDeferStmts = 48
	stmtCount := 0
	hasRecover := false
	valid := true
	var checkExpr func(ex *hir.Expr, inEnvField bool)
	var checkStmts func(list []hir.Stmt)
	checkExpr = func(ex *hir.Expr, inEnvField bool) {
		if !valid || ex == nil || ex.Kind == hir.ExprInvalid {
			return
		}
		switch ex.Kind {
		case hir.ExprRecover:
			hasRecover = true
		case hir.ExprCall:
			if int(ex.FuncRef) < len(mb.pkg.Funcs) {
				switch mb.pkg.Str(mb.pkg.Funcs[ex.FuncRef].Sym) {
				case "runtime.Caller", "runtime.Callers", "runtime.Stack", "runtime/debug.Stack":
					valid = false
					return
				}
			}
		case hir.ExprExtCall:
			switch mb.pkg.Str(ex.ExtSym) {
			case "runtime.Caller", "runtime.Callers", "runtime.Stack", "runtime/debug.Stack":
				valid = false
				return
			}
		case hir.ExprLocal:
			if hasEnv && ex.LocalIdx == 0 && !inEnvField {
				valid = false
				return
			}
		case hir.ExprField:
			if hasEnv && len(ex.Args) == 1 && ex.Args[0].Kind == hir.ExprLocal && ex.Args[0].LocalIdx == 0 {
				if ex.FieldIdx < 1 || int(ex.FieldIdx-1) >= len(e.Args) {
					valid = false
				}
				return
			}
		}
		for i := range ex.Args {
			checkExpr(&ex.Args[i], false)
		}
	}
	checkStmts = func(list []hir.Stmt) {
		for i := range list {
			if !valid {
				return
			}
			stmtCount++
			if stmtCount > maxInlineDeferStmts {
				valid = false
				return
			}
			st := &list[i]
			switch st.Kind {
			case hir.StmtDefer, hir.StmtGoto, hir.StmtLabel, hir.StmtSwitch:
				valid = false
				return
			case hir.StmtAssign:
				if hasEnv && st.LocalIdx == 0 {
					valid = false
					return
				}
				checkExpr(&st.Expr, false)
			case hir.StmtReallocLocal:
				if hasEnv && st.LocalIdx == 0 {
					valid = false
					return
				}
				checkExpr(&st.Expr, false)
			case hir.StmtAssignAddr:
				// Forbid direct overwrite of an env slot itself (writes to *env.p via ExprDeref are fine).
				if hasEnv && st.Target.Kind == hir.ExprField && len(st.Target.Args) == 1 &&
					st.Target.Args[0].Kind == hir.ExprLocal && st.Target.Args[0].LocalIdx == 0 {
					valid = false
					return
				}
				checkExpr(&st.Target, false)
				checkExpr(&st.Expr, false)
			default:
				checkExpr(&st.Cond, false)
				checkExpr(&st.Target, false)
				checkExpr(&st.Expr, false)
			}
			checkStmts(st.Body)
			checkStmts(st.ElseBody)
			checkStmts(st.Post)
		}
	}
	checkStmts(cbody.Stmts)
	if !valid {
		return nil, false, false, false
	}
	canInlineRecover := specUsesDwarfEH(mb.spec) || (mb.spec != nil && mb.spec.GOOS == "windows")
	if hasRecover && (isSynth || !canInlineRecover) {
		return nil, false, false, false
	}
	return cbody, hasEnv, isSynth, true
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

func collectReallocLocals(stmts []hir.Stmt) map[int32]bool {
	var m map[int32]bool
	var walk func([]hir.Stmt)
	walk = func(list []hir.Stmt) {
		for i := range list {
			st := &list[i]
			if st.Kind == hir.StmtReallocLocal {
				if m == nil {
					m = make(map[int32]bool)
				}
				m[st.LocalIdx] = true
			}
			if len(st.Body) > 0 {
				walk(st.Body)
			}
			if len(st.ElseBody) > 0 {
				walk(st.ElseBody)
			}
			if len(st.Post) > 0 {
				walk(st.Post)
			}
		}
	}
	walk(stmts)
	return m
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
	return !hir.WalkStmts(stmts, func(s *hir.Stmt) bool {
		return !(s.Kind == hir.StmtDefer && s.Cond.Kind == hir.ExprInvalid)
	}, nil)
}

func countReturnStmts(stmts []hir.Stmt) int {
	n := 0
	hir.WalkStmts(stmts, func(s *hir.Stmt) bool {
		if s.Kind == hir.StmtReturn {
			n++
		}
		return true
	}, nil)
	return n
}

func (mb *mirBuilder) preRegisterLabels(stmts []hir.Stmt) {
	hir.WalkStmts(stmts, func(s *hir.Stmt) bool {
		if s.Kind == hir.StmtLabel && s.Label != 0 {
			if _, ok := mb.labelBlocks[s.Label]; !ok {
				mb.labelBlocks[s.Label] = mb.fn.NewBlock("lbl." + mb.pkg.Str(s.Label))
			}
		}
		return true
	}, nil)
}

func (mb *mirBuilder) emitDynDeferDrain(line uint32, inUnwind bool) {
	loopBlk := mb.fn.NewBlock("defer.drain.loop")
	callLabel := "defer.call"
	if inUnwind {
		callLabel = "defer.unwind.run"
	}
	callBlk := mb.fn.NewBlock(callLabel)
	doneBlk := mb.fn.NewBlock("defer.drain.done")
	preMem := mb.curMem
	mb.fn.SetJump(mb.curBlock, loopBlk)

	memPhi := mb.fn.Emit(loopBlk, OpPhi, 0, 0, "mem", FlagIsMem, line, preMem, preMem)
	fv := mb.fn.Emit(loopBlk, OpDeferRun, 0, 8, "", 0, line, memPhi)
	nilVal := mb.fn.Emit(loopBlk, OpConstNil, 0, 0, "", 0, line)
	hasMore := mb.fn.Emit(loopBlk, OpCmpNeq, 0, 0, "", 0, line, fv, nilVal)
	mb.fn.SetBranch(loopBlk, hasMore, callBlk, doneBlk)

	callMem := mb.fn.Emit(callBlk, OpCallClosure, 0, 0, ".dyn_defer", 0, line, fv, fv)
	mb.fn.SetJump(callBlk, loopBlk)
	mb.fn.Args[mb.fn.Values[memPhi].ArgOff+1] = callMem

	mb.curBlock = doneBlk
	mb.curMem = fv
}

func (mb *mirBuilder) emitOpenDefers(callLine uint32, inUnwind bool) {
	runLabel := "defer.run"
	if inUnwind {
		runLabel = "defer.unwind.run"
	}
	for i := len(mb.defers) - 1; i >= 0; i-- {
		d := mb.defers[i]
		ln := callLine
		if ln == 0 {
			ln = d.line
		}
		preBlk := mb.curBlock
		preMem := mb.curMem
		act := mb.fn.Emit(preBlk, OpLoad, 0, 0, "", FlagVolatile, ln, d.activeSlot, preMem)
		zero := mb.fn.Emit(preBlk, OpConstInt, 0, 0, "", 0, ln)
		active := mb.fn.Emit(preBlk, OpCmpNeq, 0, 0, "", 0, ln, act, zero)
		runBlk := mb.fn.NewBlock(runLabel)
		nextBlk := mb.fn.NewBlock("defer.next")
		mb.fn.SetBranch(preBlk, active, runBlk, nextBlk)

		mb.curBlock = runBlk
		clearZero := mb.fn.Emit(runBlk, OpConstInt, 0, 0, "", 0, ln)
		mb.curMem = mb.fn.Emit(runBlk, OpStore, 0, 0, "", FlagVolatile, ln, d.activeSlot, clearZero, preMem)
		if d.inlined {
			if inUnwind && !d.isSyntheticDefer {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 6, "", 0, ln, mb.curMem)
			}
			afterBodyBlk := mb.fn.NewBlock("defer.body.done")
			savedBody := mb.body
			savedLocalSlot := mb.localSlot
			savedIndirectLocal := mb.indirectLocal
			savedIndirectPtrTy := mb.indirectPtrTy
			savedInInline := mb.inInlineDefer
			savedInUnwind := mb.inInlineDeferUnwind
			savedRetBlk := mb.inlineRetBlk
			savedRetMems := mb.inlineRetMems
			savedEnv := mb.inlineDeferEnv

			mb.body = d.inlineBody
			mb.localSlot = make([]ValueID, len(d.inlineBody.Locals))
			mb.indirectLocal = make([]bool, len(d.inlineBody.Locals))
			mb.indirectPtrTy = make([]hir.TypeID, len(d.inlineBody.Locals))
			var dReallocLocals map[int32]bool
			for li, lv := range d.inlineBody.Locals {
				if d.hasEnv && li == 0 {
					continue
				}
				if lv.Escapes && lv.InLoop && !lv.IsParam {
					dReallocLocals = collectReallocLocals(d.inlineBody.Stmts)
					break
				}
			}
			for li, lv := range d.inlineBody.Locals {
				if d.hasEnv && li == 0 {
					continue
				}
				var slot ValueID
				if lv.Escapes && lv.InLoop && !lv.IsParam {
					ptrTid := mb.findPtrTypeID(lv.Type)
					if ptrTid != 0 {
						slotPtr := mb.fn.Emit(0, OpAlloc, ptrTid, 0, mb.pkg.Str(lv.Name)+".cellp", 0, ln, 0)
						if dReallocLocals[int32(li)] {
							nilCell := mb.fn.Emit(mb.curBlock, OpConstNil, ptrTid, 0, "", 0, ln)
							mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, ln, slotPtr, nilCell, mb.curMem)
						} else {
							sz := mb.typeSize(lv.Type)
							if sz <= 0 {
								sz = 8
							}
							initCell := mb.fn.Emit(mb.curBlock, OpHeapAlloc, lv.Type, sz, mb.pkg.Str(lv.Name), FlagEscapes, ln, mb.curMem)
							mb.curMem = initCell
							mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, ln, slotPtr, initCell, mb.curMem)
						}
						slot = slotPtr
						mb.indirectLocal[li] = true
						mb.indirectPtrTy[li] = ptrTid
					}
				}
				if slot == 0 {
					if lv.Escapes {
						sz := mb.typeSize(lv.Type)
						if sz <= 0 {
							sz = 8
						}
						slot = mb.fn.Emit(mb.curBlock, OpHeapAlloc, lv.Type, sz, mb.pkg.Str(lv.Name), 0, ln, mb.curMem)
						mb.curMem = slot
					} else {
						slot = mb.fn.Emit(0, OpAlloc, lv.Type, 0, mb.pkg.Str(lv.Name), 0, ln, 0)
					}
				}
				mb.localSlot[li] = slot
			}
			mb.inInlineDefer = true
			mb.inInlineDeferUnwind = inUnwind
			mb.inlineRetBlk = afterBodyBlk
			mb.inlineRetMems = nil
			mb.inlineDeferEnv = &inlineDeferEnv{
				hasEnv:             d.hasEnv,
				caps:               d.inlineCaps,
				outerBody:          savedBody,
				outerLocalSlot:     savedLocalSlot,
				outerIndirectLocal: savedIndirectLocal,
				outerIndirectPtrTy: savedIndirectPtrTy,
			}

			mb.lowerStmts(d.inlineBody.Stmts)
			if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
				mb.inlineRetMems = append(mb.inlineRetMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
				mb.fn.SetJump(mb.curBlock, afterBodyBlk)
			}
			retMems := mb.inlineRetMems

			mb.body = savedBody
			mb.localSlot = savedLocalSlot
			mb.indirectLocal = savedIndirectLocal
			mb.indirectPtrTy = savedIndirectPtrTy
			mb.inInlineDefer = savedInInline
			mb.inInlineDeferUnwind = savedInUnwind
			mb.inlineRetBlk = savedRetBlk
			mb.inlineRetMems = savedRetMems
			mb.inlineDeferEnv = savedEnv

			if len(retMems) == 0 {
				mb.fn.Blocks[afterBodyBlk].Term = TermUnreachable
				mb.curBlock = nextBlk
				mb.curMem = preMem
			} else {
				mb.curBlock = afterBodyBlk
				if len(retMems) == 1 {
					mb.curMem = retMems[0].mem
				} else {
					margs := make([]ValueID, len(retMems))
					for k, em := range retMems {
						margs[k] = em.mem
					}
					mb.curMem = mb.fn.Emit(afterBodyBlk, OpPhi, 0, 0, "mem", FlagIsMem, ln, margs...)
				}
				if inUnwind && !d.isSyntheticDefer {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 7, "", 0, ln, mb.curMem)
				}
				runExitMem := mb.curMem
				mb.fn.SetJump(mb.curBlock, nextBlk)
				mb.curBlock = nextBlk
				mb.curMem = mb.fn.Emit(nextBlk, OpPhi, 0, 0, "", FlagIsMem, ln, preMem, runExitMem)
			}
		} else {
			fv := mb.fn.Emit(runBlk, OpLoad, d.sigTid, 0, "", FlagVolatile, ln, d.fnSlot, mb.curMem)
			mb.curMem = mb.fn.Emit(runBlk, OpCallClosure, 0, int64(d.sigTid), "", 0, ln, fv, mb.curMem)
			runExitBlk := mb.curBlock
			runExitMem := mb.curMem
			mb.fn.SetJump(runExitBlk, nextBlk)

			mb.curBlock = nextBlk
			mb.curMem = mb.fn.Emit(nextBlk, OpPhi, 0, 0, "", FlagIsMem, ln, preMem, runExitMem)
		}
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
			if mb.inInlineDefer {
				mb.inlineRetMems = append(mb.inlineRetMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
				mb.fn.SetJump(mb.curBlock, mb.inlineRetBlk)
				break
			}
			retVal := NoValue
			if s.Expr.Kind != hir.ExprInvalid {
				retVal = mb.lowerExpr(&s.Expr)
			}
			resIdxs := mb.namedResultIndices()
			// Fast path: jump to shared open-coded defer epilogue when >1 return sites exist.
			if mb.deferRetBlk != NoBlock {
				if len(resIdxs) > 0 {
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
				} else if len(mb.deferRetSlots) > 0 && retVal != NoValue {
					if len(mb.deferRetSlots) == 1 {
						mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, mb.deferRetSlots[0], retVal, mb.curMem)
					} else {
						for k, sl := range mb.deferRetSlots {
							ev := mb.fn.Emit(mb.curBlock, OpExtractTuple, mb.fsum.ResultTypes[k], int64(k), "", 0, s.Line, retVal)
							mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, s.Line, sl, ev, mb.curMem)
						}
					}
				}
				mb.deferRetMems = append(mb.deferRetMems, edgeMem{blk: mb.curBlock, mem: mb.curMem})
				mb.fn.SetJump(mb.curBlock, mb.deferRetBlk)
				break
			}
			// If defers exist and the function has named results, store explicit
			// return values into named result slots BEFORE running defers, then
			// reload them afterward so deferred closures can observe/modify them.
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
					mb.emitDynDeferDrain(s.Line, false)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, s.Line, mb.curMem)
				} else {
					mb.emitOpenDefers(s.Line, false)
					if mb.hasPanicFrame {
						mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, s.Line, mb.curMem)
					}
				}
				retVal = mb.loadNamedResults(s.Line)
			} else if mb.useDynDefer {
				mb.emitDynDeferDrain(s.Line, false)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 1, "", 0, s.Line, mb.curMem)
			} else {
				mb.emitOpenDefers(s.Line, false)
				if mb.hasPanicFrame {
					mb.curMem = mb.fn.Emit(mb.curBlock, OpDeferRun, 0, 0, "", 0, s.Line, mb.curMem)
				}
			}
			mb.emitUintptrEscKeepAlive(s.Line)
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
				var sflags ValueFlags
				if mb.hasPanicFrame && mb.body.Locals[s.LocalIdx].IsResult {
					sflags = FlagVolatile
				}
				if s.Expr.Kind == hir.ExprInvalid {
					// Always store zero value (handles `var x T` re-entered in loops!).
					lt := mb.body.Locals[s.LocalIdx].Type
					var val ValueID
					if mb.isScalarType(lt) {
						val = mb.fn.Emit(mb.curBlock, OpConstInt, lt, 0, "", 0, s.Line)
					} else {
						val = mb.fn.Emit(mb.curBlock, OpConstNil, lt, 0, "", 0, s.Line)
					}
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", sflags, s.Line, addr, val, mb.curMem)
				} else {
					val := mb.lowerExpr(&s.Expr)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", sflags, s.Line, addr, val, mb.curMem)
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
			var sflags ValueFlags
			if mb.hasPanicFrame && mb.inlineDeferEnv != nil && s.Target.Kind == hir.ExprDeref && len(s.Target.Args) == 1 {
				if cap, ok := mb.matchInlineDeferCap(&s.Target.Args[0]); ok && cap.isByRefLocal &&
					int(cap.outerLocal) >= 0 && int(cap.outerLocal) < len(mb.inlineDeferEnv.outerBody.Locals) &&
					mb.inlineDeferEnv.outerBody.Locals[cap.outerLocal].IsResult {
					sflags = FlagVolatile
				}
			}
			if s.Expr.Kind == hir.ExprComposite && (mb.typeKind(s.Expr.Type) == hir.TypeArray || mb.typeKind(s.Expr.Type) == hir.TypeStruct) {
				mb.lowerCompositeInto(ptr, &s.Expr)
				continue
			}
			val := mb.lowerExpr(&s.Expr)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", sflags, s.Line, ptr, val, mb.curMem)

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
			if mb.useNativeStackful() {
				if cases, ok := mb.matchBlockingSelectFor(s); ok {
					mb.lowerNativeBlockingSelect(s, cases)
					break
				}
			}
			hdrBlk := mb.fn.NewBlock("for.hdr")
			bodyBlk := mb.fn.NewBlock("for.body")
			postBlk := mb.fn.NewBlock("for.post")
			exitBlk := mb.fn.NewBlock("for.exit")
			entryMem := mb.curMem
			mb.fn.SetJump(mb.curBlock, hdrBlk)

			mb.curBlock = hdrBlk
			memPhi := mb.fn.Emit(hdrBlk, OpPhi, 0, 0, "mem", FlagIsMem, s.Line, entryMem, entryMem)
			mb.curMem = memPhi

			emitPreempt := (mb.fsum.Flags&hir.FlagNoSplit) == 0 && !hir.SuppressLoopPreempt(mb.pkg.Path)
			var preemptFlags ValueFlags
			if emitPreempt {
				preemptFlags = FlagInLoop
				if !hir.NeedsLoopPreempt(mb.pkg, s) {
					preemptFlags |= FlagBoundedLoop
				}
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
			if s.Cond.Kind != hir.ExprInvalid && emitPreempt {
				mb.curMem = mb.fn.Emit(bodyBlk, OpPreemptCheck, 0, 0, "", preemptFlags, s.Line, mb.curMem)
			}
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
					if s.Cond.Kind == hir.ExprInvalid && emitPreempt {
						mb.curMem = mb.fn.Emit(mb.curBlock, OpPreemptCheck, 0, 0, "", preemptFlags, s.Line, mb.curMem)
					}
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

		case hir.StmtSwitch:
			scrut := mb.lowerExpr(&s.Expr)
			defBlk, okDef := mb.labelBlocks[s.Label]
			if !okDef {
				mb.fn.Blocks[mb.curBlock].Term = TermUnreachable
				break
			}
			keys := make([]int64, 0, len(s.SwitchCases))
			targets := make([]BlockID, 0, len(s.SwitchCases))
			for _, sc := range s.SwitchCases {
				if tgt, ok := mb.labelBlocks[sc.Label]; ok {
					keys = append(keys, sc.Val)
					targets = append(targets, tgt)
				}
			}
			mb.fn.SetSwitch(mb.curBlock, scrut, defBlk, keys, targets)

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
			if !mb.useDynDefer {
				if cbody, hasEnv, isSynth, ok := mb.tryInlineOpenDefer(&s.Expr); ok {
					deferIdx := len(mb.defers)
					actSlot := mb.fn.Emit(0, OpAlloc, 0, 0, fmt.Sprintf(".defer_act_%d", deferIdx), 0, s.Line, 0)
					var caps []inlineDeferCap
					if hasEnv && len(s.Expr.Args) > 0 {
						caps = make([]inlineDeferCap, len(s.Expr.Args))
						ce := &s.Expr
						deferRecvCheck := len(ce.Args) >= 2 && ce.Args[0].Kind == hir.ExprAddr && len(ce.Args[0].Args) == 1 && mb.hasDeferredAddrNilCheck(&ce.Args[0].Args[0])
						if deferRecvCheck {
							baseVal, steps := mb.evalAddrBase(&ce.Args[0].Args[0])
							for ci := 1; ci < len(ce.Args); ci++ {
								ca := &ce.Args[ci]
								if ca.Kind == hir.ExprAddr && len(ca.Args) == 1 && ca.Args[0].Kind == hir.ExprLocal {
									li := ca.Args[0].LocalIdx
									if int(li) >= 0 && int(li) < len(mb.localSlot) && !mb.indirectLocal[li] {
										caps[ci] = inlineDeferCap{isByRefLocal: true, outerLocal: li}
										continue
									}
								}
								cslot := mb.fn.Emit(0, OpAlloc, ca.Type, 0, fmt.Sprintf(".defer_cap_%d_%d", deferIdx, ci), 0, s.Line, 0)
								cv := mb.lowerExpr(ca)
								mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", FlagVolatile, s.Line, cslot, cv, mb.curMem)
								caps[ci] = inlineDeferCap{valSlot: cslot}
							}
							recvAddr := mb.finishDeferredAddr(baseVal, steps)
							cslot0 := mb.fn.Emit(0, OpAlloc, ce.Args[0].Type, 0, fmt.Sprintf(".defer_cap_%d_0", deferIdx), 0, s.Line, 0)
							mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", FlagVolatile, s.Line, cslot0, recvAddr, mb.curMem)
							caps[0] = inlineDeferCap{valSlot: cslot0}
						} else {
							for ci := range ce.Args {
								ca := &ce.Args[ci]
								if ca.Kind == hir.ExprAddr && len(ca.Args) == 1 && ca.Args[0].Kind == hir.ExprLocal {
									li := ca.Args[0].LocalIdx
									if int(li) >= 0 && int(li) < len(mb.localSlot) && !mb.indirectLocal[li] {
										caps[ci] = inlineDeferCap{isByRefLocal: true, outerLocal: li}
										continue
									}
								}
								cslot := mb.fn.Emit(0, OpAlloc, ca.Type, 0, fmt.Sprintf(".defer_cap_%d_%d", deferIdx, ci), 0, s.Line, 0)
								cv := mb.lowerExpr(ca)
								if ce.BoolVal && ci == 0 && mb.typeKind(ca.Type) == hir.TypeInterface {
									mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, s.Line, cv)
								}
								mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", FlagVolatile, s.Line, cslot, cv, mb.curMem)
								caps[ci] = inlineDeferCap{valSlot: cslot}
							}
						}
					}
					one := mb.fn.Emit(mb.curBlock, OpConstInt, 0, 1, "", 0, s.Line)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", FlagVolatile, s.Line, actSlot, one, mb.curMem)
					mb.defers = append(mb.defers, openDefer{
						activeSlot:       actSlot,
						sigTid:           s.Expr.Type,
						line:             s.Line,
						inlined:          true,
						hasEnv:           hasEnv,
						isSyntheticDefer: isSynth,
						inlineBody:       cbody,
						inlineCaps:       caps,
					})
					break
				}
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
		if cap, ok := mb.matchInlineDeferCap(&e.Args[0]); ok && cap.isByRefLocal {
			return mb.outerLocalAddr(cap.outerLocal, e.Line)
		}
		ptr := mb.lowerExpr(&e.Args[0])
		mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, ptr)
		return ptr
	case hir.ExprField:
		if cap, ok := mb.matchInlineDeferCap(e); ok && !cap.isByRefLocal {
			return cap.valSlot
		}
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

type deferredAddrStep struct {
	kind       hir.ExprKind
	needsCheck bool
	structTid  hir.TypeID
	fieldIdx   int64
	idxVal     ValueID
	line       uint32
}

// hasDeferredAddrNilCheck reports whether taking the address of e involves a
// dereference or pointer field/array indirection whose implicit nil-check must
// run after call arguments are evaluated (Go spec order of evaluation).
func (mb *mirBuilder) hasDeferredAddrNilCheck(e *hir.Expr) bool {
	if e == nil {
		return false
	}
	if _, ok := mb.matchInlineDeferCap(e); ok {
		return false
	}
	switch e.Kind {
	case hir.ExprDeref:
		if len(e.Args) == 1 {
			if cap, ok := mb.matchInlineDeferCap(&e.Args[0]); ok && cap.isByRefLocal {
				return false
			}
		}
		return true
	case hir.ExprField:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer {
			return true
		}
		return mb.hasDeferredAddrNilCheck(base)
	case hir.ExprIndex:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[base.Type].Elem) == hir.TypeArray {
			return true
		}
		if mb.typeKind(base.Type) == hir.TypeArray {
			return mb.hasDeferredAddrNilCheck(base)
		}
	}
	return false
}

// evalAddrBase evaluates the receiver/base sub-expressions of an addressable
// expression before subsequent call arguments, deferring implicit nil-checks
// and address projections to finishDeferredAddr.
func (mb *mirBuilder) evalAddrBase(e *hir.Expr) (ValueID, []deferredAddrStep) {
	switch e.Kind {
	case hir.ExprDeref:
		ptr := mb.lowerExpr(&e.Args[0])
		return ptr, []deferredAddrStep{{
			kind:       hir.ExprDeref,
			needsCheck: true,
			line:       e.Line,
		}}
	case hir.ExprField:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer {
			basePtr := mb.lowerExpr(base)
			structTid := mb.pkg.Types[base.Type].Elem
			return basePtr, []deferredAddrStep{{
				kind:       hir.ExprField,
				needsCheck: true,
				structTid:  structTid,
				fieldIdx:   int64(e.FieldIdx),
				line:       e.Line,
			}}
		}
		basePtr, steps := mb.evalAddrBase(base)
		steps = append(steps, deferredAddrStep{
			kind:      hir.ExprField,
			structTid: base.Type,
			fieldIdx:  int64(e.FieldIdx),
			line:      e.Line,
		})
		return basePtr, steps
	case hir.ExprIndex:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[base.Type].Elem) == hir.TypeArray {
			arrPtr := mb.lowerExpr(base)
			idx := mb.lowerExpr(&e.Args[1])
			return arrPtr, []deferredAddrStep{{
				kind:       hir.ExprIndex,
				needsCheck: true,
				structTid:  mb.pkg.Types[base.Type].Elem,
				idxVal:     idx,
				line:       e.Line,
			}}
		}
		if mb.typeKind(base.Type) == hir.TypeArray {
			arrPtr, steps := mb.evalAddrBase(base)
			idx := mb.lowerExpr(&e.Args[1])
			steps = append(steps, deferredAddrStep{
				kind:      hir.ExprIndex,
				structTid: base.Type,
				idxVal:    idx,
				line:      e.Line,
			})
			return arrPtr, steps
		}
	}
	return mb.lowerAddr(e), nil
}

func (mb *mirBuilder) finishDeferredAddr(cur ValueID, steps []deferredAddrStep) ValueID {
	for _, st := range steps {
		if st.needsCheck {
			mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, st.line, cur)
		}
		switch st.kind {
		case hir.ExprField:
			cur = mb.fn.Emit(mb.curBlock, OpFieldAddr, st.structTid, st.fieldIdx, "", 0, st.line, cur)
		case hir.ExprIndex:
			cur = mb.fn.Emit(mb.curBlock, OpSliceElemAddr, st.structTid, 1, "", 0, st.line, cur, st.idxVal)
		}
	}
	return cur
}

func (mb *mirBuilder) isLargeAggregate(tid hir.TypeID) bool {
	k := mb.typeKind(tid)
	return (k == hir.TypeStruct || k == hir.TypeArray) && mb.typeSize(tid) > 64
}

// isAddressableLValue reports whether e has an addressable storage location in
// memory so field projection can take OpFieldAddr + OpLoad of just the field
// instead of loading the entire enclosing struct value.
func (mb *mirBuilder) isAddressableLValue(e *hir.Expr) bool {
	if e == nil {
		return false
	}
	switch e.Kind {
	case hir.ExprLocal, hir.ExprGlobal, hir.ExprDeref:
		return true
	case hir.ExprField:
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer {
			return true
		}
		return mb.isAddressableLValue(base)
	case hir.ExprIndex:
		base := &e.Args[0]
		k := mb.typeKind(base.Type)
		if k == hir.TypeSlice {
			return true
		}
		if k == hir.TypePointer && mb.typeKind(mb.pkg.Types[base.Type].Elem) == hir.TypeArray {
			return true
		}
		if k == hir.TypeArray {
			return mb.isAddressableLValue(base)
		}
		return false
	default:
		return false
	}
}

func (mb *mirBuilder) isFreshZeroedPtr(v ValueID) bool {
	if int(v) < 0 || int(v) >= len(mb.fn.Values) {
		return false
	}
	return mb.fn.Values[v].Op == OpHeapAlloc
}

func (mb *mirBuilder) compositeCopyDisjoint(dstPtr ValueID, src *hir.Expr) bool {
	if int(dstPtr) < 0 || int(dstPtr) >= len(mb.fn.Values) {
		return false
	}
	dv := mb.fn.Values[dstPtr]
	if dv.Op == OpHeapAlloc {
		return true
	}
	if dv.Op == OpGlobalAddr && src.Kind == hir.ExprGlobal {
		return dv.AuxSym != mb.pkg.Str(src.ExtSym)
	}
	if dv.Op == OpAlloc {
		if src.Kind == hir.ExprGlobal {
			return true
		}
		if src.Kind == hir.ExprLocal {
			if int(src.LocalIdx) >= 0 && int(src.LocalIdx) < len(mb.localSlot) && mb.localSlot[src.LocalIdx] != dstPtr {
				return true
			}
		}
	}
	return false
}

func (mb *mirBuilder) lowerCompositeInto(dstPtr ValueID, e *hir.Expr) {
	// Fast path: freshly heap-allocated zeroed storage cannot alias any field
	// initializer and is already zeroed by __llgo2_alloc_gc. Lowering each field
	// directly in place lets backend elidedCopyLoad emit memcpy for large arrays/structs.
	if mb.isFreshZeroedPtr(dstPtr) {
		switch mb.typeKind(e.Type) {
		case hir.TypeArray:
			for i := range e.Args {
				arrIdx := int64(i)
				if i < len(e.FieldInits) {
					arrIdx = int64(e.FieldInits[i])
				}
				idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, arrIdx, "", 0, e.Line)
				eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 1, "", FlagInBounds, e.Line, dstPtr, idxVal)
				if e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct) {
					mb.lowerCompositeInto(eptr, &e.Args[i])
				} else {
					v := mb.lowerExpr(&e.Args[i])
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, v, mb.curMem)
				}
			}
		case hir.TypeStruct:
			for i := range e.Args {
				fidx := int64(e.FieldInits[i])
				if fidx < 0 {
					continue
				}
				fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, e.Type, fidx, "", 0, e.Line, dstPtr)
				if e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct) {
					mb.lowerCompositeInto(fptr, &e.Args[i])
				} else {
					v := mb.lowerExpr(&e.Args[i])
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, v, mb.curMem)
				}
			}
		}
		return
	}

	// Check if any field expression has calls/receives that could mutate globals/locals.
	hasLaterEffect := false
	for i := range e.Args {
		if exprHasCallOrRecv(&e.Args[i]) {
			hasLaterEffect = true
			break
		}
	}

	// Evaluate non-nested field values BEFORE zeroing dstPtr so self-referential
	// assignments like `x = S{A: x.B}` preserve old field values.
	// For large aggregates (>64B), keep a source pointer (or snapshot into a temp via
	// immediate load+store -> memcpy) so LLVM never materializes huge SSA load/store values.
	preVals := make([]ValueID, len(e.Args))
	preCopyPtr := make([]ValueID, len(e.Args))
	for i := range e.Args {
		arg := &e.Args[i]
		if arg.Kind == hir.ExprComposite && (mb.typeKind(arg.Type) == hir.TypeArray || mb.typeKind(arg.Type) == hir.TypeStruct) {
			continue
		}
		if mb.isLargeAggregate(arg.Type) {
			if !hasLaterEffect && mb.compositeCopyDisjoint(dstPtr, arg) {
				preCopyPtr[i] = mb.lowerAddr(arg)
				continue
			}
			// Snapshot into a temporary via immediate OpLoad+OpStore so elidedCopyLoad turns it into memcpy.
			sz := mb.typeSize(arg.Type)
			var tmp ValueID
			if sz > 4096 {
				tmp = mb.fn.Emit(mb.curBlock, OpHeapAlloc, arg.Type, sz, "", 0, e.Line, mb.curMem)
			} else {
				tmp = mb.fn.Emit(mb.curBlock, OpAlloc, arg.Type, 0, "", 0, e.Line, mb.curMem)
			}
			mb.curMem = tmp
			v := mb.lowerExpr(arg)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, tmp, v, mb.curMem)
			preCopyPtr[i] = tmp
			continue
		}
		preVals[i] = mb.lowerExpr(arg)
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
			if preCopyPtr[i] != 0 {
				ld := mb.fn.Emit(mb.curBlock, OpLoad, e.Args[i].Type, 0, "", 0, e.Line, preCopyPtr[i], mb.curMem)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, ld, mb.curMem)
			} else if preVals[i] == 0 && e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct) {
				mb.lowerCompositeInto(eptr, &e.Args[i])
			} else {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, preVals[i], mb.curMem)
			}
		}
	case hir.TypeStruct:
		for i := range e.Args {
			fidx := int64(e.FieldInits[i])
			if fidx < 0 {
				continue
			}
			fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, e.Type, fidx, "", 0, e.Line, dstPtr)
			if preCopyPtr[i] != 0 {
				ld := mb.fn.Emit(mb.curBlock, OpLoad, e.Args[i].Type, 0, "", 0, e.Line, preCopyPtr[i], mb.curMem)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, ld, mb.curMem)
			} else if preVals[i] == 0 && e.Args[i].Kind == hir.ExprComposite && (mb.typeKind(e.Args[i].Type) == hir.TypeArray || mb.typeKind(e.Args[i].Type) == hir.TypeStruct) {
				mb.lowerCompositeInto(fptr, &e.Args[i])
			} else {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, preVals[i], mb.curMem)
			}
		}
	}
}

func (mb *mirBuilder) useNativeStackful() bool {
	s := mb.spec
	return s != nil && !s.IsWasm() && !s.Embedded &&
		(s.GOARCH == "arm64" || s.GOARCH == "amd64") &&
		(s.GOOS == "darwin" || s.GOOS == "linux" || s.GOOS == "freebsd" || s.GOOS == "windows")
}

type blockingSelectCase struct {
	isSend   bool
	chExpr   *hir.Expr
	valExpr  *hir.Expr
	tmpIdx   int32
	tupTid   hir.TypeID
	boolTid  hir.TypeID
	thenBody []hir.Stmt
	line     uint32
}

// matchBlockingSelectFor recognizes the blocking select StmtFor chain emitted
// by hir/build_switch.go:lowerSelectLabeled (1..16 send/recv cases ending in
// StmtYield).
func (mb *mirBuilder) matchBlockingSelectFor(s *hir.Stmt) ([]blockingSelectCase, bool) {
	if s.Cond.Kind != hir.ExprInvalid || len(s.Post) != 0 || s.Label != 0 {
		return nil, false
	}
	cur := s.Body
	var cases []blockingSelectCase
	for len(cur) > 0 {
		if len(cur) == 1 && cur[0].Kind == hir.StmtYield {
			if len(cases) >= 1 && len(cases) <= 16 {
				return cases, true
			}
			return nil, false
		}
		if len(cases) >= 16 {
			return nil, false
		}
		// Send case: [StmtIf{Cond: ExprChanTrySend(ch, val), Body: [...user..., StmtBreak{0}], ElseBody: next}]
		if len(cur) == 1 && cur[0].Kind == hir.StmtIf &&
			cur[0].Cond.Kind == hir.ExprChanTrySend && len(cur[0].Cond.Args) == 2 &&
			len(cur[0].Body) >= 1 &&
			cur[0].Body[len(cur[0].Body)-1].Kind == hir.StmtBreak &&
			cur[0].Body[len(cur[0].Body)-1].Label == 0 {
			cases = append(cases, blockingSelectCase{
				isSend:   true,
				chExpr:   &cur[0].Cond.Args[0],
				valExpr:  &cur[0].Cond.Args[1],
				thenBody: cur[0].Body[:len(cur[0].Body)-1],
				line:     cur[0].Line,
			})
			cur = cur[0].ElseBody
			continue
		}
		// Recv case: [StmtAssign(tmpIdx, ExprChanTryRecv(ch)), StmtIf{Cond: ExprExtract(2, Local(tmpIdx)), Body: [...user..., StmtBreak{0}], ElseBody: next}]
		if len(cur) == 2 && cur[0].Kind == hir.StmtAssign &&
			cur[0].Expr.Kind == hir.ExprChanTryRecv && len(cur[0].Expr.Args) == 1 &&
			cur[1].Kind == hir.StmtIf &&
			cur[1].Cond.Kind == hir.ExprExtract && cur[1].Cond.FieldIdx == 2 &&
			len(cur[1].Cond.Args) == 1 && cur[1].Cond.Args[0].Kind == hir.ExprLocal &&
			cur[1].Cond.Args[0].LocalIdx == cur[0].LocalIdx &&
			len(cur[1].Body) >= 1 &&
			cur[1].Body[len(cur[1].Body)-1].Kind == hir.StmtBreak &&
			cur[1].Body[len(cur[1].Body)-1].Label == 0 {
			tupTid := cur[0].Expr.Type
			if int(tupTid) >= len(mb.pkg.Types) || len(mb.pkg.Types[tupTid].Fields) != 3 {
				return nil, false
			}
			cases = append(cases, blockingSelectCase{
				isSend:   false,
				chExpr:   &cur[0].Expr.Args[0],
				tmpIdx:   cur[0].LocalIdx,
				tupTid:   tupTid,
				boolTid:  cur[1].Cond.Type,
				thenBody: cur[1].Body[:len(cur[1].Body)-1],
				line:     cur[0].Line,
			})
			cur = cur[1].ElseBody
			continue
		}
		return nil, false
	}
	return nil, false
}

// lowerNativeBlockingSelect lowers a blocking Go `select` directly to a single
// 1-phase direct-handoff OpChanSelect (`__llgo2_selectgo`) + case dispatch,
// eliminating 2-phase poll/park/re-poll loops and handoff_buf allocations.
func (mb *mirBuilder) lowerNativeBlockingSelect(s *hir.Stmt, cases []blockingSelectCase) {
	n := len(cases)
	args := make([]ValueID, 0, 3*n+1)
	elemSlots := make([]ValueID, n)
	okSlots := make([]ValueID, n)
	var isSendMask int64
	for i, c := range cases {
		chVal := mb.lowerExpr(c.chExpr)
		if c.isSend {
			isSendMask |= int64(1) << uint(i)
			sendVal := mb.lowerExpr(c.valExpr)
			nilVal := mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, c.line)
			args = append(args, chVal, sendVal, nilVal)
		} else {
			elemTid := mb.pkg.Types[c.tupTid].Fields[0].Type
			if mb.typeSize(elemTid) > 0 {
				elemSlots[i] = mb.fn.Emit(0, OpAlloc, elemTid, 0, fmt.Sprintf(".sel_v_%d", i), 0, c.line, 0)
			} else {
				elemSlots[i] = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, c.line)
			}
			okSlots[i] = mb.fn.Emit(0, OpAlloc, c.boolTid, 0, fmt.Sprintf(".sel_ok_%d", i), 0, c.line, 0)
			args = append(args, chVal, elemSlots[i], okSlots[i])
		}
	}
	args = append(args, mb.curMem)
	chosen := mb.fn.Emit(mb.curBlock, OpChanSelect, 0, isSendMask, "", 0, s.Line, args...)
	mb.curMem = chosen
	selMem := chosen

	exitBlk := mb.fn.NewBlock("sel.exit")
	var exitEdges []edgeMem

	for i, c := range cases {
		idxC := mb.fn.Emit(mb.curBlock, OpConstInt, 0, int64(i), "", 0, c.line)
		isCase := mb.fn.Emit(mb.curBlock, OpCmpEq, 0, 0, "", 0, c.line, chosen, idxC)
		caseBlk := mb.fn.NewBlock(fmt.Sprintf("sel.case.%d", i))
		var nextBlk BlockID
		if i+1 < n {
			nextBlk = mb.fn.NewBlock(fmt.Sprintf("sel.next.%d", i))
		} else {
			nextBlk = mb.fn.NewBlock("sel.unreach")
		}
		mb.fn.SetBranch(mb.curBlock, isCase, caseBlk, nextBlk)

		mb.curBlock = caseBlk
		mb.curMem = selMem
		if !c.isSend {
			elemTid := mb.pkg.Types[c.tupTid].Fields[0].Type
			var valLd ValueID
			if mb.typeSize(elemTid) > 0 {
				valLd = mb.fn.Emit(mb.curBlock, OpLoad, elemTid, 0, "", 0, c.line, elemSlots[i], selMem)
			} else {
				valLd = mb.fn.Emit(mb.curBlock, OpConstNil, elemTid, 0, "", 0, c.line)
			}
			okLd := mb.fn.Emit(mb.curBlock, OpLoad, c.boolTid, 0, "", 0, c.line, okSlots[i], selMem)
			readyTrue := mb.fn.Emit(mb.curBlock, OpConstBool, c.boolTid, 1, "", 0, c.line)
			tup := mb.fn.Emit(mb.curBlock, OpPackTuple, c.tupTid, 0, "", 0, c.line, valLd, okLd, readyTrue)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, c.line, mb.localAddr(c.tmpIdx, c.line), tup, selMem)
		}
		mb.lowerStmts(c.thenBody)
		if mb.fn.Blocks[mb.curBlock].Term == TermInvalid {
			exitEdges = append(exitEdges, edgeMem{blk: mb.curBlock, mem: mb.curMem})
			mb.fn.SetJump(mb.curBlock, exitBlk)
		}

		mb.curBlock = nextBlk
		mb.curMem = selMem
	}
	mb.fn.Blocks[mb.curBlock].Term = TermUnreachable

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
}
