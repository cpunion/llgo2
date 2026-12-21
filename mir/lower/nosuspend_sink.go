package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

const (
	symNoSuspendEnter = "__llgo2_coro_nosuspend_enter"
	symNoSuspendExit  = "__llgo2_coro_nosuspend_exit"
)

// SinkNoSuspendGuards is a pure, idempotent MIR optimization pass that
// eliminates or sinks Guard-1 `__llgo2_coro_nosuspend_enter` /
// `__llgo2_coro_nosuspend_exit` pairs past call-free fast paths (for example,
// an inlined `sync.(*Mutex).Lock` CAS fast path) into the cold contended slow
// region.
//
// This mirrors backend/llvm/cshim_session.cpp (`run_lower_nosuspend_guards`
// Part 1) in portable pure Go so non-LLVM backends (such as Kova) get zero
// nosuspend / TLS overhead on uncontended fast paths while remaining 100%
// idempotent when composed with LLVM's later pass.
func SinkNoSuspendGuards(unit *backend.Unit) *backend.Unit {
	if unit == nil {
		return nil
	}
	ti := computeTargetInfo(unit.Target)
	if !ti.isNativeGoGC {
		return unit
	}
	var out *backend.Unit
	for i, fn := range unit.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		var decl *backend.FuncDecl
		for di := range unit.Decls {
			if unit.Decls[di].Sym == fn.Name || (unit.Decls[di].GoName != "" && unit.Decls[di].GoName == fn.Name) {
				decl = &unit.Decls[di]
				break
			}
		}
		if decl != nil && decl.Synthetic {
			continue
		}
		nf, changed := sinkFuncNoSuspendGuards(fn, decl)
		if changed {
			if out == nil {
				cp := *unit
				cp.Funcs = append([]*mir.Func(nil), unit.Funcs...)
				out = &cp
			}
			out.Funcs[i] = nf
		}
	}
	if out == nil {
		return unit
	}
	return out
}

func sinkNoSuspendGuardsInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || !l.ti.isNativeGoGC {
		return
	}
	for i, fn := range l.unit.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && decl.Synthetic {
			continue
		}
		if nf, changed := sinkFuncNoSuspendGuards(fn, decl); changed {
			l.unit.Funcs[i] = nf
		}
	}
}

func isNoSuspendEnter(v *mir.Value) bool {
	return (v.Op == mir.OpForeignCall || v.Op == mir.OpCall) && v.AuxSym == symNoSuspendEnter
}

func isNoSuspendExit(v *mir.Value) bool {
	return (v.Op == mir.OpForeignCall || v.Op == mir.OpCall) && v.AuxSym == symNoSuspendExit
}

func isSafeCallFreeNoSuspendOp(v *mir.Value) bool {
	switch v.Op {
	case mir.OpInitMem, mir.OpParam, mir.OpPhi,
		mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString, mir.OpConstNil, mir.OpConstComplex,
		mir.OpAdd, mir.OpSub, mir.OpMul, mir.OpDiv, mir.OpRem,
		mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
		mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpShl, mir.OpShr, mir.OpNeg, mir.OpNot,
		mir.OpConvert, mir.OpSelect,
		mir.OpAlloc, mir.OpGlobalAddr, mir.OpFieldAddr, mir.OpFieldExtract, mir.OpPtrIndex,
		mir.OpLoad, mir.OpStore,
		mir.OpPackTuple, mir.OpExtractTuple, mir.OpStringLen, mir.OpSliceCap, mir.OpSliceSub,
		mir.OpUnsafeAdd, mir.OpUnsafeSlice, mir.OpUnsafeData, mir.OpUnsafeString,
		mir.OpComplexMake, mir.OpComplexReal, mir.OpComplexImag, mir.OpSIMD:
		return true
	case mir.OpIntrinsic:
		sym := v.AuxSym
		if strings.HasPrefix(sym, "llgo2.atomic.") {
			return true
		}
		if sym == "llgo2.tls_ptr" || sym == "llgo2.frameaddress" {
			return true
		}
		if strings.HasPrefix(sym, "llvm.") &&
			!strings.HasPrefix(sym, "llvm.coro.") &&
			!strings.HasPrefix(sym, "llvm.eh.") {
			return true
		}
		return false
	default:
		return false
	}
}

func isSafeNoReturnGuardBlock(fn *mir.Func, bi int) bool {
	if bi < 0 || bi >= len(fn.Blocks) {
		return false
	}
	b := &fn.Blocks[bi]
	if b.Term != mir.TermUnreachable {
		return false
	}
	for _, vid := range b.Values {
		v := &fn.Values[vid]
		if isSafeCallFreeNoSuspendOp(v) {
			continue
		}
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym) {
			continue
		}
		return false
	}
	return true
}

func isCallFreeBlock(fn *mir.Func, bi int) bool {
	for _, vid := range fn.Blocks[bi].Values {
		if !isSafeCallFreeNoSuspendOp(&fn.Values[vid]) {
			return false
		}
	}
	return true
}

func isCallFreeAfter(fn *mir.Func, bi int, pos int) bool {
	vals := fn.Blocks[bi].Values
	for k := pos + 1; k < len(vals); k++ {
		if !isSafeCallFreeNoSuspendOp(&fn.Values[vals[k]]) {
			return false
		}
	}
	return true
}

// firstExitInBlock returns the first __llgo2_coro_nosuspend_exit ValueID in
// block bi provided every instruction before it in bi is call-free (and not
// another enter/exit). Returns mir.NoValue otherwise.
func firstExitInBlock(fn *mir.Func, bi int) mir.ValueID {
	for _, vid := range fn.Blocks[bi].Values {
		v := &fn.Values[vid]
		if isNoSuspendExit(v) {
			return vid
		}
		if !isSafeCallFreeNoSuspendOp(v) {
			return mir.NoValue
		}
	}
	return mir.NoValue
}

func blockHasNoSuspendGuard(fn *mir.Func, bi int) bool {
	for _, vid := range fn.Blocks[bi].Values {
		v := &fn.Values[vid]
		if isNoSuspendEnter(v) || isNoSuspendExit(v) {
			return true
		}
	}
	return false
}

func computeReachableBlocks(fn *mir.Func) []bool {
	nb := len(fn.Blocks)
	inReach := make([]bool, nb)
	if nb == 0 {
		return inReach
	}
	wl := make([]int, 0, nb)
	inReach[0] = true
	wl = append(wl, 0)
	for len(wl) > 0 {
		bi := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		for _, s := range fn.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < nb && !inReach[si] {
				inReach[si] = true
				wl = append(wl, si)
			}
		}
	}
	return inReach
}

func uniqueReachPred(fn *mir.Func, inReach []bool, bi int) int {
	uniq := -1
	for _, pred := range fn.Blocks[bi].Preds {
		pi := int(pred)
		if pi < 0 || pi >= len(inReach) || !inReach[pi] {
			continue
		}
		if uniq < 0 {
			uniq = pi
		} else if uniq != pi {
			return -1
		}
	}
	return uniq
}

func cloneFuncForNoSuspend(orig *mir.Func) *mir.Func {
	nf := &mir.Func{
		Name:           orig.Name,
		Line:           orig.Line,
		Target:         orig.Target,
		TargetFeatures: orig.TargetFeatures,
		NoInline:       orig.NoInline,
		IsCoro:         orig.IsCoro,
		IsCoroResume:   orig.IsCoroResume,
		ParamTypes:     append([]hir.TypeID(nil), orig.ParamTypes...),
		ResultTypes:    append([]hir.TypeID(nil), orig.ResultTypes...),
		FrameDbgVars:   append([]mir.FrameDbgVar(nil), orig.FrameDbgVars...),
		Blocks:         make([]mir.Block, len(orig.Blocks)),
		Values:         append([]mir.Value(nil), orig.Values...),
		Args:           append([]mir.ValueID(nil), orig.Args...),
	}
	for i := range orig.Blocks {
		ob := &orig.Blocks[i]
		nf.Blocks[i] = mir.Block{
			ID:            ob.ID,
			Label:         ob.Label,
			Preds:         append([]mir.BlockID(nil), ob.Preds...),
			Succs:         append([]mir.BlockID(nil), ob.Succs...),
			Values:        append([]mir.ValueID(nil), ob.Values...),
			Term:          ob.Term,
			Cond:          ob.Cond,
			RetVal:        ob.RetVal,
			TermMem:       ob.TermMem,
			SwitchKeys:    append([]int64(nil), ob.SwitchKeys...),
			SwitchTargets: append([]mir.BlockID(nil), ob.SwitchTargets...),
		}
	}
	return nf
}

func findValuePos(fn *mir.Func, vid mir.ValueID) (bi int, pos int, ok bool) {
	if int(vid) < 0 || int(vid) >= len(fn.Values) {
		return -1, -1, false
	}
	bi = int(fn.Values[vid].Block)
	if bi < 0 || bi >= len(fn.Blocks) {
		return -1, -1, false
	}
	for idx, v := range fn.Blocks[bi].Values {
		if v == vid {
			return bi, idx, true
		}
	}
	return -1, -1, false
}

// isRemovableNoSuspendGuard reports whether vid is a valid mem-only nosuspend
// guard call whose input mem token is a FlagIsMem value and whose output is
// never consumed as a non-memory data operand.
func isRemovableNoSuspendGuard(fn *mir.Func, vid mir.ValueID) bool {
	if int(vid) < 0 || int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.ArgLen < 1 || (v.Flags&mir.FlagIsMem) == 0 {
		return false
	}
	inMem := fn.Args[v.ArgOff+uint32(v.ArgLen)-1]
	if int(inMem) < 0 || int(inMem) >= len(fn.Values) || (fn.Values[inMem].Flags&mir.FlagIsMem) == 0 {
		return false
	}
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if b.Cond == vid || b.RetVal == vid {
			return false
		}
		for _, uid := range b.Values {
			uv := &fn.Values[uid]
			if uv.ArgLen == 0 {
				continue
			}
			args := fn.ValueArgs(uid)
			if uv.Op == mir.OpPhi {
				if (uv.Flags & mir.FlagIsMem) == 0 {
					for _, a := range args {
						if a == vid {
							return false
						}
					}
				}
				continue
			}
			nData := len(args)
			if uv.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				if args[k] == vid {
					return false
				}
			}
		}
	}
	return true
}

// removeNoSuspendGuard deletes a single void mem-only nosuspend enter/exit
// instruction from its block and rewires all memory uses to its input mem arg.
func removeNoSuspendGuard(fn *mir.Func, vid mir.ValueID) {
	bi, pos, ok := findValuePos(fn, vid)
	if !ok {
		return
	}
	args := fn.ValueArgs(vid)
	if len(args) < 1 {
		return
	}
	inMem := args[len(args)-1]

	vals := fn.Blocks[bi].Values
	copy(vals[pos:], vals[pos+1:])
	fn.Blocks[bi].Values = vals[:len(vals)-1]

	for i := range fn.Args {
		if fn.Args[i] == vid {
			fn.Args[i] = inMem
		}
	}
	for i := range fn.Blocks {
		if fn.Blocks[i].TermMem == vid {
			fn.Blocks[i].TermMem = inMem
		}
	}
}

func emitDetachedNoSuspend(fn *mir.Func, blk mir.BlockID, sym string, line uint32, memArg mir.ValueID) mir.ValueID {
	id := mir.ValueID(len(fn.Values))
	argOff := uint32(len(fn.Args))
	fn.Args = append(fn.Args, memArg)
	fn.Values = append(fn.Values, mir.Value{
		ID:     id,
		Block:  blk,
		Op:     mir.OpForeignCall,
		AuxSym: sym,
		ArgOff: argOff,
		ArgLen: 1,
		Flags:  mir.FlagIsMem,
		Line:   line,
	})
	return id
}

func lastMemInBlockOrDom(fn *mir.Func, idom []int, startBB int) mir.ValueID {
	cur := startBB
	for steps := 0; steps <= len(fn.Blocks) && cur >= 0 && cur < len(fn.Blocks); steps++ {
		vals := fn.Blocks[cur].Values
		for k := len(vals) - 1; k >= 0; k-- {
			vid := vals[k]
			if (fn.Values[vid].Flags & mir.FlagIsMem) != 0 {
				return vid
			}
		}
		if cur == 0 || cur >= len(idom) || idom[cur] < 0 || idom[cur] == cur {
			break
		}
		cur = idom[cur]
	}
	return mir.ValueID(0)
}

func sinkFuncNoSuspendGuards(orig *mir.Func, decl *backend.FuncDecl) (*mir.Func, bool) {
	// Fast scan: skip functions without both enter and exit.
	var enters []mir.ValueID
	hasExit := false
	for bi := range orig.Blocks {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if isNoSuspendEnter(v) {
				enters = append(enters, vid)
			} else if isNoSuspendExit(v) {
				hasExit = true
			}
		}
	}
	if len(enters) == 0 || !hasExit {
		return orig, false
	}

	var ehUnwindBlk int = -1
	if decl != nil && decl.EHUnwindBlock != 0 {
		ehUnwindBlk = int(decl.EHUnwindBlock)
	}

	fn := orig
	changed := false
	ensureCloned := func() {
		if !changed {
			fn = cloneFuncForNoSuspend(orig)
			changed = true
		}
	}

	inReach := computeReachableBlocks(fn)

	for _, enterID := range enters {
		enterBB, enterPos, ok := findValuePos(fn, enterID)
		if !ok || enterBB >= len(inReach) || !inReach[enterBB] {
			continue
		}
		if !isRemovableNoSuspendGuard(fn, enterID) {
			continue
		}

		// Case 1A: Same-block pure elimination (no calls/suspends between enter and exit).
		sameBlkExit := mir.NoValue
		sameBlkCallFree := true
		{
			vals := fn.Blocks[enterBB].Values
			for k := enterPos + 1; k < len(vals); k++ {
				vid := vals[k]
				v := &fn.Values[vid]
				if isNoSuspendExit(v) {
					sameBlkExit = vid
					break
				}
				if !isSafeCallFreeNoSuspendOp(v) {
					sameBlkCallFree = false
					break
				}
			}
		}
		if sameBlkExit != mir.NoValue && isRemovableNoSuspendGuard(fn, sameBlkExit) {
			ensureCloned()
			removeNoSuspendGuard(fn, enterID)
			removeNoSuspendGuard(fn, sameBlkExit)
			continue
		}
		if !sameBlkCallFree {
			continue
		}

		// Case 1B: Multi-block closed call-free region between enterBB and a single exitBB.
		if exitBB, exitID, okElim := tryFindPureCallFreeExit(fn, inReach, enterBB, ehUnwindBlk); okElim && isRemovableNoSuspendGuard(fn, exitID) {
			ensureCloned()
			removeNoSuspendGuard(fn, enterID)
			removeNoSuspendGuard(fn, exitID)
			_ = exitBB
			continue
		}

		// Case 2: Fast-path sinking (branch splitting past call-free fast path into
		// closed single-entry slow region).
		if trySinkNoSuspendDiamond(fn, inReach, enterID, enterBB, ehUnwindBlk, ensureCloned, &fn) {
			inReach = computeReachableBlocks(fn)
		}
	}

	if !changed {
		return orig, false
	}
	return fn, true
}

// tryFindPureCallFreeExit checks whether every path leaving enterBB reaches a
// single matching __llgo2_coro_nosuspend_exit in exitBB (or terminates at a
// safe noreturn panic guard) without executing ANY call/suspend/invoke or
// escaping/re-entering the region.
func tryFindPureCallFreeExit(fn *mir.Func, inReach []bool, enterBB int, ehUnwindBlk int) (int, mir.ValueID, bool) {
	eb := &fn.Blocks[enterBB]
	if eb.Term != mir.TermJump && eb.Term != mir.TermBranch {
		return -1, mir.NoValue, false
	}
	interior := make(map[int]bool, 16)
	wl := make([]int, 0, 16)
	foundExitBB := -1
	foundExitID := mir.NoValue

	enqueue := func(si int) bool {
		if si < 0 || si >= len(fn.Blocks) || si == enterBB || si == ehUnwindBlk {
			return false
		}
		if si == foundExitBB {
			return true
		}
		if eid := firstExitInBlock(fn, si); eid != mir.NoValue {
			if fn.Values[eid].ArgLen < 1 {
				return false
			}
			if foundExitBB < 0 {
				foundExitBB = si
				foundExitID = eid
				return true
			}
			return foundExitBB == si
		}
		if interior[si] {
			return true
		}
		if len(wl) >= 16 {
			return false
		}
		interior[si] = true
		wl = append(wl, si)
		return true
	}

	for _, s := range eb.Succs {
		if !enqueue(int(s)) {
			return -1, mir.NoValue, false
		}
	}
	for wi := 0; wi < len(wl); wi++ {
		bi := wl[wi]
		b := &fn.Blocks[bi]
		if isSafeNoReturnGuardBlock(fn, bi) {
			continue
		}
		if b.Term != mir.TermJump && b.Term != mir.TermBranch {
			return -1, mir.NoValue, false
		}
		if !isCallFreeBlock(fn, bi) {
			return -1, mir.NoValue, false
		}
		for _, s := range b.Succs {
			if !enqueue(int(s)) {
				return -1, mir.NoValue, false
			}
		}
	}
	if foundExitBB < 0 || foundExitID == mir.NoValue {
		return -1, mir.NoValue, false
	}
	// Verify single-entry closure for every interior block and exitBB.
	for _, bi := range wl {
		for _, pred := range fn.Blocks[bi].Preds {
			pi := int(pred)
			if pi < 0 || pi >= len(inReach) || !inReach[pi] {
				continue
			}
			if pi != enterBB && !interior[pi] {
				return -1, mir.NoValue, false
			}
		}
	}
	exitHasReachPred := false
	for _, pred := range fn.Blocks[foundExitBB].Preds {
		pi := int(pred)
		if pi < 0 || pi >= len(inReach) || !inReach[pi] {
			continue
		}
		exitHasReachPred = true
		if pi != enterBB && !interior[pi] {
			return -1, mir.NoValue, false
		}
	}
	if !exitHasReachPred {
		return -1, mir.NoValue, false
	}
	return foundExitBB, foundExitID, true
}

func trySinkNoSuspendDiamond(fn *mir.Func, inReach []bool, enterID mir.ValueID, enterBB int, ehUnwindBlk int, ensureCloned func(), fnPtr **mir.Func) bool {
	// Step past at most 3 call-free nil/bounds guard blocks whose off-path is a
	// safe noreturn panic guard.
	curBB := enterBB
	hopBlocks := map[int]bool{enterBB: true}
	for hop := 0; hop < 3; hop++ {
		b := &fn.Blocks[curBB]
		if b.Term != mir.TermBranch || len(b.Succs) != 2 {
			return false
		}
		s0, s1 := int(b.Succs[0]), int(b.Succs[1])
		if s0 == s1 {
			return false
		}
		if isSafeNoReturnGuardBlock(fn, s0) && uniqueReachPred(fn, inReach, s1) == curBB &&
			!hopBlocks[s1] && isCallFreeBlock(fn, s1) {
			curBB = s1
			hopBlocks[s1] = true
			continue
		}
		if isSafeNoReturnGuardBlock(fn, s1) && uniqueReachPred(fn, inReach, s0) == curBB &&
			!hopBlocks[s0] && isCallFreeBlock(fn, s0) {
			curBB = s0
			hopBlocks[s0] = true
			continue
		}
		break
	}

	cb := &fn.Blocks[curBB]
	if cb.Term != mir.TermBranch || len(cb.Succs) != 2 {
		return false
	}
	s0, s1 := int(cb.Succs[0]), int(cb.Succs[1])
	if s0 == s1 {
		return false
	}

	exitBB := -1
	slowBB := -1
	exitID := mir.NoValue
	var exitSources []int
	var slowRegion map[int]bool

	for side := 0; side < 2; side++ {
		candFast, candSlow := s0, s1
		if side == 1 {
			candFast, candSlow = s1, s0
		}

		// Follow a call-free single-pred fast-path chain (0..4 trampoline blocks
		// from inlined returns) to the merge block starting with matching exit.
		fastChain := make(map[int]bool, 4)
		fCur := candFast
		fastLastPred := curBB
		candExit := -1
		candExitID := mir.NoValue
		for step := 0; step <= 4; step++ {
			if fCur < 0 || fCur >= len(fn.Blocks) || hopBlocks[fCur] || fastChain[fCur] || fCur == ehUnwindBlk {
				break
			}
			if eid := firstExitInBlock(fn, fCur); eid != mir.NoValue {
				if isRemovableNoSuspendGuard(fn, eid) {
					candExit = fCur
					candExitID = eid
				}
				break
			}
			if step == 4 {
				break
			}
			if uniqueReachPred(fn, inReach, fCur) != fastLastPred {
				break
			}
			if !isCallFreeBlock(fn, fCur) {
				break
			}
			fb := &fn.Blocks[fCur]
			if fb.Term != mir.TermJump || len(fb.Succs) != 1 {
				break
			}
			fastChain[fCur] = true
			fastLastPred = fCur
			fCur = int(fb.Succs[0])
		}
		if candExit < 0 || candExitID == mir.NoValue {
			continue
		}
		if candSlow == candExit || fastChain[candSlow] || hopBlocks[candSlow] || candSlow == ehUnwindBlk {
			continue
		}
		if uniqueReachPred(fn, inReach, candSlow) != curBB {
			continue
		}

		// BFS-collect the closed single-entry slow region (up to 12 blocks).
		region := map[int]bool{candSlow: true}
		wl := []int{candSlow}
		var srcs []int
		regionOk := true
		for wi := 0; wi < len(wl) && regionOk; wi++ {
			bi := wl[wi]
			if blockHasNoSuspendGuard(fn, bi) {
				regionOk = false
				break
			}
			b := &fn.Blocks[bi]
			switch b.Term {
			case mir.TermUnreachable:
				continue
			case mir.TermJump, mir.TermBranch:
				for _, s := range b.Succs {
					si := int(s)
					if si == candExit {
						srcs = append(srcs, bi)
					} else if si < 0 || si >= len(fn.Blocks) || hopBlocks[si] || fastChain[si] || si == candSlow || si == ehUnwindBlk {
						regionOk = false
						break
					} else if !region[si] {
						if len(wl) >= 12 {
							regionOk = false
							break
						}
						region[si] = true
						wl = append(wl, si)
					}
				}
			default:
				regionOk = false
			}
		}
		if !regionOk || len(srcs) == 0 {
			continue
		}
		// Verify single-entry closure: every non-entry block in region has all
		// reachable predecessors inside region.
		for _, bi := range wl {
			if bi == candSlow {
				continue
			}
			for _, pred := range fn.Blocks[bi].Preds {
				pi := int(pred)
				if pi < 0 || pi >= len(inReach) || !inReach[pi] {
					continue
				}
				if !region[pi] {
					regionOk = false
					break
				}
			}
			if !regionOk {
				break
			}
		}
		if !regionOk {
			continue
		}
		// Verify every reachable predecessor of candExit is either fastLastPred or in region.
		for _, pred := range fn.Blocks[candExit].Preds {
			pi := int(pred)
			if pi < 0 || pi >= len(inReach) || !inReach[pi] {
				continue
			}
			if pi != fastLastPred && !region[pi] {
				regionOk = false
				break
			}
		}
		if !regionOk {
			continue
		}

		exitBB = candExit
		slowBB = candSlow
		exitID = candExitID
		exitSources = srcs
		slowRegion = region
		break
	}
	if exitBB < 0 || slowBB < 0 || exitID == mir.NoValue {
		return false
	}

	// Perform the verified rewrite on a cloned Func!
	enterLine := fn.Values[enterID].Line
	exitLine := fn.Values[exitID].Line
	ensureCloned()
	fn = *fnPtr

	// Step A: Delete original enter from enterBB (rewiring uses to its input mem).
	removeNoSuspendGuard(fn, enterID)

	// Step B: Insert newEnter at start of slowBB (right after any OpPhis).
	_, _, idom := computeReachableDomTree(fn)
	slowVals := fn.Blocks[slowBB].Values
	insertPos := 0
	slowInMem := mir.NoValue
	for insertPos < len(slowVals) && fn.Values[slowVals[insertPos]].Op == mir.OpPhi {
		if (fn.Values[slowVals[insertPos]].Flags & mir.FlagIsMem) != 0 {
			slowInMem = slowVals[insertPos]
		}
		insertPos++
	}
	if slowInMem == mir.NoValue {
		slowInMem = lastMemInBlockOrDom(fn, idom, curBB)
	}
	newEnter := emitDetachedNoSuspend(fn, mir.BlockID(slowBB), symNoSuspendEnter, enterLine, slowInMem)
	newSlowVals := make([]mir.ValueID, 0, len(slowVals)+1)
	newSlowVals = append(newSlowVals, slowVals[:insertPos]...)
	newSlowVals = append(newSlowVals, newEnter)
	newSlowVals = append(newSlowVals, slowVals[insertPos:]...)
	fn.Blocks[slowBB].Values = newSlowVals

	// Re-thread memory uses inside slowRegion that referenced any memory token
	// defined outside slowRegion (or slowInMem) to depend on newEnter.
	isDefInRegion := func(vid mir.ValueID) bool {
		if int(vid) < 0 || int(vid) >= len(fn.Values) {
			return false
		}
		return slowRegion[int(fn.Values[vid].Block)]
	}
	for rbi := range slowRegion {
		rb := &fn.Blocks[rbi]
		for _, vid := range rb.Values {
			if vid == newEnter {
				continue
			}
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi {
				if rbi == slowBB || (v.Flags&mir.FlagIsMem) == 0 {
					continue
				}
				for pi := 0; pi < int(v.ArgLen) && pi < len(rb.Preds); pi++ {
					if slowRegion[int(rb.Preds[pi])] {
						arg := fn.Args[v.ArgOff+uint32(pi)]
						if arg == slowInMem || !isDefInRegion(arg) {
							fn.Args[v.ArgOff+uint32(pi)] = newEnter
						}
					}
				}
				continue
			}
			if v.Op.RequiresMem() && v.ArgLen > 0 {
				memIdx := v.ArgOff + uint32(v.ArgLen) - 1
				arg := fn.Args[memIdx]
				if arg == slowInMem || !isDefInRegion(arg) {
					fn.Args[memIdx] = newEnter
				}
			}
		}
	}

	// Step C: Emit cloned exit on every edge srcBB -> exitBB from slowRegion.
	handledSrc := make(map[int]bool, len(exitSources))
	for _, srcBB := range exitSources {
		if handledSrc[srcBB] {
			continue
		}
		handledSrc[srcBB] = true

		// Find incoming memory token along srcBB -> exitBB (preferring region-local mem).
		srcOutMem := mir.NoValue
		eb := &fn.Blocks[exitBB]
		for _, vid := range eb.Values {
			v := &fn.Values[vid]
			if v.Op != mir.OpPhi {
				break
			}
			if (v.Flags & mir.FlagIsMem) == 0 {
				continue
			}
			for pi, pred := range eb.Preds {
				if int(pred) == srcBB && pi < int(v.ArgLen) {
					cand := fn.Args[v.ArgOff+uint32(pi)]
					if isDefInRegion(cand) {
						srcOutMem = cand
					}
					break
				}
			}
			if srcOutMem != mir.NoValue {
				break
			}
		}
		if srcOutMem == mir.NoValue {
			// Walk srcBB backward (then up idom within slowRegion) to find latest mem >= newEnter.
			cur := srcBB
			for steps := 0; steps <= len(slowRegion) && slowRegion[cur]; steps++ {
				vals := fn.Blocks[cur].Values
				for k := len(vals) - 1; k >= 0; k-- {
					if (fn.Values[vals[k]].Flags & mir.FlagIsMem) != 0 {
						srcOutMem = vals[k]
						break
					}
				}
				if srcOutMem != mir.NoValue || cur == slowBB {
					break
				}
				cur = idom[cur]
			}
			if srcOutMem == mir.NoValue {
				srcOutMem = newEnter
			}
		}

		sb := &fn.Blocks[srcBB]
		allSuccsExit := sb.Term == mir.TermJump ||
			(sb.Term == mir.TermBranch && len(sb.Succs) == 2 && int(sb.Succs[0]) == exitBB && int(sb.Succs[1]) == exitBB)

		if allSuccsExit {
			newExit := emitDetachedNoSuspend(fn, mir.BlockID(srcBB), symNoSuspendExit, exitLine, srcOutMem)
			fn.Blocks[srcBB].Values = append(fn.Blocks[srcBB].Values, newExit)
			for _, vid := range fn.Blocks[exitBB].Values {
				v := &fn.Values[vid]
				if v.Op != mir.OpPhi {
					break
				}
				if (v.Flags & mir.FlagIsMem) == 0 {
					continue
				}
				for pi, pred := range fn.Blocks[exitBB].Preds {
					if int(pred) == srcBB && pi < int(v.ArgLen) {
						fn.Args[v.ArgOff+uint32(pi)] = newExit
					}
				}
			}
		} else if sb.Term == mir.TermBranch && len(sb.Succs) == 2 {
			splitBB := fn.NewBlock("ns.exit.slow")
			fn.Blocks[splitBB].Preds = []mir.BlockID{mir.BlockID(srcBB)}
			fn.Blocks[splitBB].Term = mir.TermJump
			fn.Blocks[splitBB].Succs = []mir.BlockID{mir.BlockID(exitBB)}
			newExit := emitDetachedNoSuspend(fn, splitBB, symNoSuspendExit, exitLine, srcOutMem)
			fn.Blocks[splitBB].Values = append(fn.Blocks[splitBB].Values, newExit)

			for si := range fn.Blocks[srcBB].Succs {
				if int(fn.Blocks[srcBB].Succs[si]) == exitBB {
					fn.Blocks[srcBB].Succs[si] = splitBB
				}
			}
			for pi, pred := range fn.Blocks[exitBB].Preds {
				if int(pred) == srcBB {
					fn.Blocks[exitBB].Preds[pi] = splitBB
					for _, vid := range fn.Blocks[exitBB].Values {
						v := &fn.Values[vid]
						if v.Op != mir.OpPhi {
							break
						}
						if (v.Flags&mir.FlagIsMem) != 0 && pi < int(v.ArgLen) {
							fn.Args[v.ArgOff+uint32(pi)] = newExit
						}
					}
				}
			}
		}
	}

	// Step D: Delete original exit from exitBB (rewiring uses to its input mem).
	removeNoSuspendGuard(fn, exitID)
	return true
}
