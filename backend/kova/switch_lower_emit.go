package kova

import (
	"sort"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/mir"
)

type switchTrampKey struct {
	targetMIR int
	predMIR   int
}

// switchTargetResolver produces Kova-verifier-safe, 0-block-param KIR target
// blocks for OpSwitch arms and out-of-range fallback branches, deduplicating
// trampolines per (targetMIR, predMIR) edge.
type switchTargetResolver struct {
	fe             *funcEmitter
	trampCache     map[switchTrampKey]int
	noPhiTramp     map[int]int
	directZeroPhi  bool // true => jump directly to any 0-phi target without checking Preds
	oobUnreachable bool // true => emit btUnreachable for out-of-bounds targetMIR
}

func newSwitchTargetResolver(fe *funcEmitter, capHint int, directZeroPhi, oobUnreachable bool) *switchTargetResolver {
	return &switchTargetResolver{
		fe:             fe,
		trampCache:     make(map[switchTrampKey]int, capHint),
		noPhiTramp:     make(map[int]int, capHint),
		directZeroPhi:  directZeroPhi,
		oobUnreachable: oobUnreachable,
	}
}

func (r *switchTargetResolver) resolve(targetMIR, predMIR int, forceTramp bool) int {
	fe := r.fe
	if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
		tb := fe.newBlock()
		if r.oobUnreachable {
			fe.blocks[tb].term = bTerm{kind: btUnreachable}
		}
		return tb
	}
	if len(fe.phisByMIR[targetMIR]) == 0 {
		if r.directZeroPhi {
			return fe.mirEntryBB[targetMIR]
		}
		if !forceTramp && len(fe.fn.Blocks[targetMIR].Preds) == 1 && !fe.skippedSwitchBlks[targetMIR] {
			return fe.mirEntryBB[targetMIR]
		}
		if kb, ok := r.noPhiTramp[targetMIR]; ok {
			return kb
		}
		tb := fe.newBlock()
		fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR]}
		r.noPhiTramp[targetMIR] = tb
		return tb
	}
	tk := switchTrampKey{targetMIR: targetMIR, predMIR: predMIR}
	if kb, ok := r.trampCache[tk]; ok {
		return kb
	}
	tb := fe.newBlock()
	savedBB := fe.curBB
	fe.curBB = tb
	eArgs := fe.resolvePhiEdgeArgs(predMIR, targetMIR)
	fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR], args0: eArgs}
	fe.curBB = savedBB
	r.trampCache[tk] = tb
	return tb
}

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
	sameScrut := func(s, sp mir.ValueID) bool {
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
	seenBlks := map[int]bool{bi: true, e0: true}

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
	fe.markSkippedSwitchBlocks(absorbed)

	sTid := fe.fn.Values[scrut].Type
	sFi := fe.e.flatOf(sTid)
	uns := fe.isUnsigned(sTid)
	isU64 := sFi.Leaves[0].Ty == TyI64 && uns

	sortSwitchCases(cases, isU64)
	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	tr := newSwitchTargetResolver(fe, len(cases)+1, false, false)
	getSwitchTarget := func(targetMIR, predMIR int) int {
		return tr.resolve(targetMIR, predMIR, false)
	}
	defBB := getSwitchTarget(curElse, prevBlk)

	clusters := partitionSwitchClusters(cases, isU64)
	domIdx := findDominantJTCluster(clusters)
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

func sortSwitchCases(cases []mirSwitchCase, isU64 bool) {
	sort.Slice(cases, func(i, j int) bool {
		if isU64 {
			return uint64(cases[i].val) < uint64(cases[j].val)
		}
		return cases[i].val < cases[j].val
	})
}

func findDominantJTCluster(clusters []switchCluster) int {
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	return domIdx
}

func (fe *funcEmitter) markSkippedSwitchBlocks(absorbed []int) {
	if len(absorbed) == 0 {
		return
	}
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(absorbed))
	}
	for _, ab := range absorbed {
		fe.skippedSwitchBlks[ab] = true
	}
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
		// Kova emit_a64.taut requires nc >= 3, span > 0, span <= 256, span <= nc*4.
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

// emitNormalizedOpSwitch emits a Kova btSwitch in fe.curBB over (scrut64 - base)
// where swCases already carry base-relative case keys. Using a distinct SSA
// scrutinee per non-zero base also prevents Kova's merge_chained_switches from
// coalescing disjoint clusters across a huge gap into a sparse >256-span switch.
func (fe *funcEmitter) emitNormalizedOpSwitch(scrut64 int32, base int64, swCases []bSwitchCase, defBB int) {
	swVal := scrut64
	if base != 0 {
		baseV := fe.emitConstInt(TyI64, uint64(base))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defBB,
		switchCases: swCases,
	}
}

func (fe *funcEmitter) emitDenseOpSwitch(scrut64 int32, cl switchCluster, defBB int, getTarget func(int, int) int) {
	base := cl.loVal
	swCases := make([]bSwitchCase, len(cl.cases))
	for i, c := range cl.cases {
		swCases[i] = bSwitchCase{
			val:    c.val - base,
			target: getTarget(c.targetMIR, c.predMIR),
		}
	}
	fe.emitNormalizedOpSwitch(scrut64, base, swCases, defBB)
}

// emitOuterRangeGuards prepends unsigned range checks `uint64(scrut-lo) <= hi-lo`
// in original order ahead of defaultBB, returning the entry block of the chain.
func (fe *funcEmitter) emitOuterRangeGuards(scrut64 int32, outerGuards []pendingRangeGuard, defaultBB int, getTarget func(int, int) int) int {
	curDef := defaultBB
	for i := len(outerGuards) - 1; i >= 0; i-- {
		g := outerGuards[i]
		gBB := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = gBB
		diff := scrut64
		if g.lo != 0 {
			loV := fe.emitConstInt(TyI64, uint64(g.lo))
			diff = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: loV})
		}
		spanV := fe.emitConstInt(TyI64, uint64(g.hi-g.lo))
		inR := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpULe, arg0: diff, arg1: spanV})
		fe.blocks[gBB].term = bTerm{
			kind:    btBr,
			cond:    inR,
			target0: getTarget(g.targetMIR, g.predMIR),
			target1: curDef,
		}
		fe.curBB = savedBB
		curDef = gBB
	}
	return curDef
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

	// Binary split: pick midpoint weighted by case count.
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
