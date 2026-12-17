package kova

import (
	"sort"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/mir"
)

// tryEmitSwitchChain detects a multi-case constant-integer if-else chain rooted
// at MIR block bi and lowers it to dense-cluster Kova OpSwitch jump tables
// (matching emit_a64.taut's span <= 256 && span <= nc*4 native O(1) `br` jump
// table threshold) plus a balanced binary search tree for sparse/outlier cases.
func (fe *funcEmitter) tryEmitSwitchChain(bi int) bool {
	if fe.e.optLevel < backend.OptO2 {
		return false
	}
	scrut, scrutPtr, c0, m0, e0, ok := fe.matchEqIntBranch(bi)
	if !ok {
		return false
	}
	scrutType := fe.fn.Values[scrut].Type
	sameScrut := func(s mir.ValueID, sp mir.ValueID) bool {
		return s == scrut || (scrutPtr != mir.NoValue && sp == scrutPtr && fe.fn.Values[s].Type == scrutType)
	}
	// Quick pre-check before allocating: see if e0 is also a matching branch on scrut.
	usedOutside := fe.computeValUsedOutsideOwnBlock()
	if !fe.isPureSwitchChainBlock(e0, bi, usedOutside, scrutPtr, scrutType) {
		return false
	}
	s1, s1Ptr, c1, m1, e1, ok1 := fe.matchEqIntBranch(e0)
	if !ok1 || !sameScrut(s1, s1Ptr) {
		return false
	}

	seenVals := make(map[int64]bool, 16)
	seenBlks := make(map[int]bool, 16)
	seenBlks[bi] = true
	seenBlks[e0] = true

	var cases []mirSwitchCase
	addCase := func(val int64, targetMIR, predMIR int) {
		if seenVals[val] {
			return
		}
		seenVals[val] = true
		cases = append(cases, mirSwitchCase{val: val, targetMIR: targetMIR, predMIR: predMIR})
	}
	addCase(c0, m0, bi)
	addCase(c1, m1, e0)

	absorbed := []int{e0}
	prevBlk := e0
	curElse := e1
	for len(cases) < 4096 {
		if seenBlks[curElse] || !fe.isPureSwitchChainBlock(curElse, prevBlk, usedOutside, scrutPtr, scrutType) {
			break
		}
		sc, scPtr, cv, mt, nextElse, okN := fe.matchEqIntBranch(curElse)
		if !okN || !sameScrut(sc, scPtr) {
			break
		}
		seenBlks[curElse] = true
		absorbed = append(absorbed, curElse)
		addCase(cv, mt, curElse)
		prevBlk = curElse
		curElse = nextElse
	}

	if len(cases) < 4 {
		return false
	}

	// Mark absorbed intermediate else-blocks so emitMIRBlockTerm skips them and
	// finalize()'s RPO prunes them completely.
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(absorbed))
	}
	for _, ab := range absorbed {
		fe.skippedSwitchBlks[ab] = true
	}

	sTid := fe.fn.Values[scrut].Type
	sFi := fe.e.flatOf(sTid)
	sTy := sFi.Leaves[0].Ty
	uns := fe.isUnsigned(sTid)
	isU64 := sTy == TyI64 && uns

	// Sort cases ascending in the scrutinee's comparison domain.
	sort.Slice(cases, func(i, j int) bool {
		if isU64 {
			return uint64(cases[i].val) < uint64(cases[j].val)
		}
		return cases[i].val < cases[j].val
	})

	// Evaluate scrutinee once as TyI64 in the head block.
	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	// Build mem2reg-safe, 0-block-param KIR target blocks for each (targetMIR, predMIR).
	// If targetMIR has 0 block params and only 1 MIR predecessor, jump directly;
	// otherwise emit a 0-param single-predecessor trampoline block so Kova's
	// OP_SWITCH verifier (0 block args) and mem2reg (no IDF touching switch targets)
	// are both 100% satisfied!
	type trampKey struct {
		targetMIR int
		predMIR   int
	}
	trampCache := make(map[trampKey]int, len(cases)+1)
	noPhiTramp := make(map[int]int, len(cases)+1)

	getSwitchTarget := func(targetMIR, predMIR int) int {
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			return fe.newBlock()
		}
		hasPhis := len(fe.phisByMIR[targetMIR]) > 0
		if !hasPhis {
			// Single-predecessor block with 0 params -> jump directly.
			if len(fe.fn.Blocks[targetMIR].Preds) == 1 && !fe.skippedSwitchBlks[targetMIR] {
				return fe.mirEntryBB[targetMIR]
			}
			if kb, ok := noPhiTramp[targetMIR]; ok {
				return kb
			}
			tb := fe.newBlock()
			fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR]}
			noPhiTramp[targetMIR] = tb
			return tb
		}
		tk := trampKey{targetMIR: targetMIR, predMIR: predMIR}
		if kb, ok := trampCache[tk]; ok {
			return kb
		}
		tb := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = tb
		eArgs := fe.resolvePhiEdgeArgs(predMIR, targetMIR)
		fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR], args0: eArgs}
		fe.curBB = savedBB
		trampCache[tk] = tb
		return tb
	}

	defBB := getSwitchTarget(curElse, prevBlk)

	// Partition sorted cases into dense jump-table clusters (span <= 256, span <= nc*4,
	// fits comfortably in int32) and singletons.
	clusters := partitionSwitchClusters(cases, isU64)

	// If one dominant dense cluster holds >= 8 cases (or >= half of all cases, e.g.
	// Wasm 0x00..0xFD opcodes in runSlotsLoop), place its O(1) OpSwitch jump table
	// directly at the root! Its out-of-range default branches straight into the BST
	// for the remaining clusters (e.g. 0xFC/0xFD prefix opcodes) -> ZERO extra
	// comparisons on the hot 99% primary opcode path!
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	if domIdx >= 0 && (len(clusters[domIdx].cases) >= 8 || len(clusters[domIdx].cases)*2 >= len(cases)) {
		dom := clusters[domIdx]
		rest := make([]switchCluster, 0, len(clusters)-1)
		rest = append(rest, clusters[:domIdx]...)
		rest = append(rest, clusters[domIdx+1:]...)

		fallbackBB := defBB
		if len(rest) > 0 {
			fallbackBB = fe.newBlock()
			savedBB := fe.curBB
			fe.curBB = fallbackBB
			fe.emitSwitchBST(scrut64, isU64, rest, defBB, getSwitchTarget)
			fe.curBB = savedBB
		}
		fe.emitDenseOpSwitch(scrut64, dom, fallbackBB, getSwitchTarget)
		return true
	}

	fe.emitSwitchBST(scrut64, isU64, clusters, defBB, getSwitchTarget)
	return true
}

func isInt32ClusterVal(v int64, isU64 bool) bool {
	if isU64 {
		return uint64(v) <= uint64(1<<30)
	}
	return v >= -(1<<30) && v <= (1<<30)
}

func partitionSwitchClusters(cases []mirSwitchCase, isU64 bool) []switchCluster {
	n := len(cases)
	var out []switchCluster
	i := 0
	for i < n {
		if !isInt32ClusterVal(cases[i].val, isU64) {
			out = append(out, switchCluster{
				cases: cases[i : i+1],
				loVal: cases[i].val,
				hiVal: cases[i].val,
				isJT:  false,
			})
			i++
			continue
		}
		// Grow maximal dense jump-table cluster starting at i:
		// Kova emit_a64.taut:1164 requires nc >= 3, span > 0, span <= 256, span <= nc*4.
		bestEnd := i
		for j := i + 1; j < n; j++ {
			if !isInt32ClusterVal(cases[j].val, isU64) {
				break
			}
			span := cases[j].val - cases[i].val + 1
			if span <= 0 || span > 256 {
				break
			}
			// Don't bridge huge empty holes (> 24 missing values) into one table
			// if we already have a solid cluster.
			if bestEnd >= i+2 && cases[j].val-cases[j-1].val > 24 {
				break
			}
			nc := int64(j - i + 1)
			if nc >= 3 && span <= nc*4 {
				bestEnd = j
			}
		}
		if bestEnd >= i+2 {
			out = append(out, switchCluster{
				cases: cases[i : bestEnd+1],
				loVal: cases[i].val,
				hiVal: cases[bestEnd].val,
				isJT:  true,
			})
			i = bestEnd + 1
		} else {
			out = append(out, switchCluster{
				cases: cases[i : i+1],
				loVal: cases[i].val,
				hiVal: cases[i].val,
				isJT:  false,
			})
			i++
		}
	}
	return out
}

func (fe *funcEmitter) emitDenseOpSwitch(scrut64 int32, cl switchCluster, defBB int, getTarget func(int, int) int) {
	swVal := scrut64
	base := int64(0)
	if cl.loVal != 0 {
		// Normalize dense cluster to [0, span-1] via `idx = scrut64 - loVal`.
		// Besides giving emit_a64/emit_x64 a 0-based table index directly, using
		// a distinct SSA scrutinee per non-zero cluster prevents Kova's
		// merge_chained_switches from coalescing disjoint clusters across a huge
		// gap into a sparse >256-span switch that degrades to linear compares.
		base = cl.loVal
		baseV := fe.emitConstInt(TyI64, uint64(base))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	swCases := make([]bSwitchCase, len(cl.cases))
	for i, c := range cl.cases {
		swCases[i] = bSwitchCase{
			val:    int32(c.val - base),
			target: getTarget(c.targetMIR, c.predMIR),
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defBB,
		switchCases: swCases,
	}
}

func (fe *funcEmitter) emitSwitchBST(scrut64 int32, isU64 bool, clusters []switchCluster, defBB int, getTarget func(int, int) int) {
	m := len(clusters)
	if m == 0 {
		fe.blocks[fe.curBB].term = bTerm{kind: btJmp, target0: defBB}
		return
	}
	if m == 1 {
		cl := clusters[0]
		if cl.isJT {
			fe.emitDenseOpSwitch(scrut64, cl, defBB, getTarget)
			return
		}
		c := cl.cases[0]
		cv := fe.emitConstInt(TyI64, uint64(c.val))
		eq := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: scrut64, arg1: cv})
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btBr,
			cond:    eq,
			target0: getTarget(c.targetMIR, c.predMIR),
			target1: defBB,
		}
		return
	}
	if m == 2 && !clusters[0].isJT && !clusters[1].isJT {
		c0 := clusters[0].cases[0]
		c1 := clusters[1].cases[0]
		nextBB := fe.newBlock()
		cv0 := fe.emitConstInt(TyI64, uint64(c0.val))
		eq0 := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: scrut64, arg1: cv0})
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btBr,
			cond:    eq0,
			target0: getTarget(c0.targetMIR, c0.predMIR),
			target1: nextBB,
		}
		fe.curBB = nextBB
		cv1 := fe.emitConstInt(TyI64, uint64(c1.val))
		eq1 := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: scrut64, arg1: cv1})
		fe.blocks[nextBB].term = bTerm{
			kind:    btBr,
			cond:    eq1,
			target0: getTarget(c1.targetMIR, c1.predMIR),
			target1: defBB,
		}
		return
	}

	// Binary split: pick midpoint by cluster index (or weight by case count).
	totalW := 0
	for _, cl := range clusters {
		totalW += len(cl.cases)
	}
	mid := 1
	acc := len(clusters[0].cases)
	for mid < m-1 && acc*2 < totalW {
		acc += len(clusters[mid].cases)
		mid++
	}
	pivot := clusters[mid].loVal
	ltPred := ICmpSLt
	if isU64 {
		ltPred = ICmpULt
	}
	pv := fe.emitConstInt(TyI64, uint64(pivot))
	isLt := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ltPred, arg0: scrut64, arg1: pv})
	leftBB := fe.newBlock()
	rightBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{
		kind:    btBr,
		cond:    isLt,
		target0: leftBB,
		target1: rightBB,
	}

	fe.curBB = leftBB
	fe.emitSwitchBST(scrut64, isU64, clusters[:mid], defBB, getTarget)

	fe.curBB = rightBB
	fe.emitSwitchBST(scrut64, isU64, clusters[mid:], defBB, getTarget)
}
