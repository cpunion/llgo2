package kova

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/mir"
)

type absorbedRangeDef struct {
	lo, hi  int64
	defMIR  int
	defPred int
}

type pendingRangeGuard struct {
	lo, hi    int64
	targetMIR int
	predMIR   int
}

type rangeTreeScan struct {
	rangeDefs    []absorbedRangeDef
	outerGuards  []pendingRangeGuard
	cases        []mirSwitchCase
	finalDefMIR  int
	finalDefPred int
}

// walkRangeGuardTree walks up to 8 chained range guards starting from rg0,
// expanding dense in-range switch chains (including IR-1B TermSwitch blocks)
// and any trailing equality switch chain on the exact same scrutinee.
func (fe *funcEmitter) walkRangeGuardTree(
	rg0 rangeGuardMatch,
	scrut mir.ValueID,
	scrutKey scrutAddrKey,
	seenBlks map[int]bool,
	markBlk func(...int),
	maxOuterGuards int,
) (rangeTreeScan, bool) {
	scan := rangeTreeScan{finalDefMIR: -1, finalDefPred: -1}
	seenVals := make(map[int64]bool, 128)
	shadowed := func(v int64) bool {
		for _, g := range scan.outerGuards {
			if v >= g.lo && v <= g.hi {
				return true
			}
		}
		for _, rd := range scan.rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				return true
			}
		}
		return false
	}
	addCases := func(list []mirSwitchCase) {
		for _, c := range list {
			if seenVals[c.val] || shadowed(c.val) {
				continue
			}
			seenVals[c.val] = true
			scan.cases = append(scan.cases, c)
		}
	}

	curRG := &rg0
	for step := 0; step < 8 && curRG != nil; step++ {
		rg := *curRG
		curRG = nil
		markBlk(rg.bbSecond, rg.bbJoin)

		// Check if rg.inRangeMIR is a dense switch chain contained inside [rg.lo, rg.hi].
		inLand, inPred, inTramps := fe.skipPureJumpTrampolines(rg.inRangeMIR, rg.bbJoin)
		expandedSwitch := false
		if rg.hi-rg.lo+1 >= 3 && rg.hi-rg.lo+1 <= 256 {
			if subCases, subDefMIR, subDefPred, subAbs, okSw := fe.collectPureSwitchChain(inLand, inPred, scrut, rg.scrut, scrutKey, seenBlks, 512, false); okSw && len(subCases) >= 3 {
				allInBounds := true
				for _, c := range subCases {
					if c.val < rg.lo || c.val > rg.hi {
						allInBounds = false
						break
					}
				}
				if allInBounds {
					markBlk(inTramps...)
					markBlk(subAbs...)
					addCases(subCases)
					scan.rangeDefs = append(scan.rangeDefs, absorbedRangeDef{
						lo:      rg.lo,
						hi:      rg.hi,
						defMIR:  subDefMIR,
						defPred: subDefPred,
					})
					expandedSwitch = true
				}
			}
		}
		if !expandedSwitch {
			if maxOuterGuards > 0 && len(scan.outerGuards) >= maxOuterGuards {
				return rangeTreeScan{}, false
			}
			scan.outerGuards = append(scan.outerGuards, pendingRangeGuard{
				lo:        rg.lo,
				hi:        rg.hi,
				targetMIR: rg.inRangeMIR,
				predMIR:   rg.bbJoin,
			})
		}

		// Inspect rg.outRangeMIR (through pure jump trampolines) for chained range
		// guards or a trailing equality switch chain on the exact same scrutinee.
		outLand, outPred, outTramps := fe.skipPureJumpTrampolines(rg.outRangeMIR, rg.bbJoin)
		if !seenBlks[outLand] && fe.isPureDispatchHeadBlock(outLand, outPred, scrutKey) {
			if nextRG, okNext := fe.matchRangeGuard(outLand, scrut, scrutKey); okNext &&
				!seenBlks[nextRG.bbSecond] && !seenBlks[nextRG.bbJoin] {
				markBlk(outTramps...)
				markBlk(outLand)
				curRG = &nextRG
				continue
			}
			if tailCases, tailDefMIR, tailDefPred, tailAbs, okTail := fe.collectPureSwitchChain(outLand, outPred, scrut, rg.scrut, scrutKey, seenBlks, 4096, false); okTail {
				markBlk(outTramps...)
				markBlk(tailAbs...)
				addCases(tailCases)
				scan.finalDefMIR = tailDefMIR
				scan.finalDefPred = tailDefPred
				break
			}
		}
		scan.finalDefMIR = rg.outRangeMIR
		scan.finalDefPred = rg.bbJoin
	}
	return scan, true
}

// checkAbsorbedSwitchEscapes verifies ZERO non-mem values defined inside
// absorbed blocks are used outside absorbedSet, EXCEPT identical-type
// non-volatile reloads of scrutKey (returned for aliasing to root scrut/scrutPtr).
func (fe *funcEmitter) checkAbsorbedSwitchEscapes(
	absorbed []int,
	absorbedSet map[int]bool,
	scrut, scrutPtr mir.ValueID,
	scrutKey scrutAddrKey,
) (aliasScrutLoads, aliasFieldAddrs []mir.ValueID, ok bool) {
	sTid := fe.fn.Values[scrut].Type
	rootVal := fe.vals[scrut]
	var rootPtrVal valRep
	if scrutPtr != mir.NoValue {
		rootPtrVal = fe.vals[scrutPtr]
	}
	isAliasVal := make(map[mir.ValueID]bool, 16)
	if scrutKey.valid() && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
		for _, ab := range absorbed {
			for _, vid := range fe.fn.Blocks[ab].Values {
				v := &fe.fn.Values[vid]
				if v.Op == mir.OpLoad && (v.Flags&mir.FlagVolatile) == 0 && v.Type == sTid {
					largs := fe.fn.ValueArgs(vid)
					ov := fe.vals[vid]
					if len(largs) >= 1 && fe.addrKeyOfLoad(largs[0], v.Type) == scrutKey &&
						ov.kind == valScalar && ov.scalar.vid >= 0 && ov.scalar.ty == rootVal.scalar.ty {
						isAliasVal[vid] = true
						aliasScrutLoads = append(aliasScrutLoads, vid)
					}
				} else if v.Op == mir.OpFieldAddr && scrutPtr != mir.NoValue && scrutKey.fieldIdx >= 0 &&
					v.Type == scrutKey.structType && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
					fargs := fe.fn.ValueArgs(vid)
					ov := fe.vals[vid]
					if len(fargs) >= 1 && fargs[0] == scrutKey.base && v.AuxInt == scrutKey.fieldIdx &&
						ov.kind == valScalar && ov.scalar.vid >= 0 && ov.scalar.ty == rootPtrVal.scalar.ty {
						isAliasVal[vid] = true
						aliasFieldAddrs = append(aliasFieldAddrs, vid)
					}
				}
			}
		}
	}
	isForbiddenEscape := func(a mir.ValueID) bool {
		if a == mir.NoValue || int(a) >= len(fe.fn.Values) {
			return false
		}
		defBlk := int(fe.fn.Values[a].Block)
		return absorbedSet[defBlk] && (fe.fn.Values[a].Flags&mir.FlagIsMem) == 0 && !isAliasVal[a]
	}
	for bIdx := range fe.fn.Blocks {
		if absorbedSet[bIdx] {
			continue
		}
		blk := &fe.fn.Blocks[bIdx]
		if isForbiddenEscape(blk.Cond) || isForbiddenEscape(blk.RetVal) {
			return nil, nil, false
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isForbiddenEscape(a) {
					return nil, nil, false
				}
			}
		}
	}
	return aliasScrutLoads, aliasFieldAddrs, true
}

// commitAbsorbedSwitch marks absorbed blocks skipped and aliases identical
// scrutinee loads/field-addrs to the root SSA values.
func (fe *funcEmitter) commitAbsorbedSwitch(absorbed []int, scrut, scrutPtr mir.ValueID, aliasScrutLoads, aliasFieldAddrs []mir.ValueID) {
	fe.markSkippedSwitchBlocks(absorbed)
	if len(aliasScrutLoads) == 0 && len(aliasFieldAddrs) == 0 {
		return
	}
	if fe.valAlias == nil {
		fe.valAlias = make(map[int32]int32, len(aliasScrutLoads)+len(aliasFieldAddrs))
	}
	rootVal := fe.vals[scrut]
	for _, lv := range aliasScrutLoads {
		old := fe.vals[lv]
		if old.kind == valScalar && old.scalar.vid >= 0 && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
			fe.valAlias[old.scalar.vid] = rootVal.scalar.vid
		}
		fe.vals[lv] = rootVal
	}
	if scrutPtr != mir.NoValue {
		rootPtrVal := fe.vals[scrutPtr]
		if rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
			for _, fv := range aliasFieldAddrs {
				old := fe.vals[fv]
				if old.kind == valScalar && old.scalar.vid >= 0 {
					fe.valAlias[old.scalar.vid] = rootPtrVal.scalar.vid
				}
				fe.vals[fv] = rootPtrVal
			}
		}
	}
}

// selectDominantRangeCluster sorts allCases, selects the dominant dense cluster
// widened by overlapping rangeDefs, and proves strict disjointness against all
// preceding unexpanded outerGuards so hoisting OpSwitch([dLo..dHi]) is exact.
func selectDominantRangeCluster(
	allCases []mirSwitchCase,
	rangeDefs []absorbedRangeDef,
	outerGuards []pendingRangeGuard,
	isU64 bool,
	requireAllRangeDefsInside bool,
) (clusters []switchCluster, domIdx int, dLo, dHi int64, ok bool) {
	sortSwitchCases(allCases, isU64)
	clusters = partitionSwitchClusters(allCases, isU64)
	domIdx = findDominantJTCluster(clusters)
	if domIdx < 0 {
		return nil, -1, 0, 0, false
	}
	dom := clusters[domIdx]
	dLo, dHi = dom.loVal, dom.hiVal
	for _, rd := range rangeDefs {
		if rd.hi >= dLo && rd.lo <= dHi {
			if rd.lo < dLo {
				dLo = rd.lo
			}
			if rd.hi > dHi {
				dHi = rd.hi
			}
		}
	}
	span := dHi - dLo + 1
	if span < 4 || span > 256 {
		return nil, -1, 0, 0, false
	}
	if requireAllRangeDefsInside {
		for _, rd := range rangeDefs {
			if rd.lo < dLo || rd.hi > dHi {
				return nil, -1, 0, 0, false
			}
		}
	}
	for _, g := range outerGuards {
		if !(g.hi < dLo || g.lo > dHi) || uint64(g.hi-g.lo) >= (uint64(1)<<62) {
			return nil, -1, 0, 0, false
		}
	}
	return clusters, domIdx, dLo, dHi, true
}

// tryEmitRangeGuardedSwitch detects Go's range-guarded and chained multi-range
// switch dispatch idioms:
//
//	if x >= gLo && x <= gHi { coldRange }
//	else if x >= rLo && x <= rHi { switch x { ... } }
//	else { switch x { ... } }
//
// When the merged dense cluster [dLo..dHi] (span <= 256) is provably disjoint
// from every preceding unexpanded range guard [gLo..gHi], emits ONE SINGLE O(1)
// KIR OpSwitch(x - dLo) covering [dLo..dHi] directly in bi.
func (fe *funcEmitter) tryEmitRangeGuardedSwitch(bi int) bool {
	if fe.e.optLevel < backend.OptO2 {
		return false
	}
	rg0, ok0 := fe.matchRangeGuard(bi, mir.NoValue, scrutAddrKey{base: mir.NoValue, fieldIdx: -1})
	if !ok0 {
		return false
	}

	scrut, scrutPtr, scrutKey := rg0.scrut, rg0.scrutPtr, rg0.scrutKey
	sTid := fe.fn.Values[scrut].Type
	sFi := fe.e.flatOf(sTid)
	if sFi.IsAgg || len(sFi.Leaves) != 1 || !isIntTy(sFi.Leaves[0].Ty) {
		return false
	}
	uns := fe.isUnsigned(sTid)
	isU64 := sFi.Leaves[0].Ty == TyI64 && uns

	seenBlks := map[int]bool{bi: true}
	absorbed := make([]int, 0, 64)
	markAbsorbed := func(blks ...int) {
		for _, b := range blks {
			if !seenBlks[b] {
				seenBlks[b] = true
				absorbed = append(absorbed, b)
			}
		}
	}

	scan, okScan := fe.walkRangeGuardTree(rg0, scrut, scrutKey, seenBlks, markAbsorbed, 4)
	if !okScan {
		return false
	}
	if len(scan.cases) < 4 || scan.finalDefMIR < 0 {
		if len(scan.cases) == 0 && len(scan.outerGuards) >= 1 && scan.finalDefMIR >= 0 {
			return fe.tryHoistMultiPredDisjointSwitch(
				bi, scrut, scrutPtr, scrutKey, uns, isU64,
				scan.outerGuards, absorbed, seenBlks, scan.finalDefMIR, scan.finalDefPred,
			)
		}
		return false
	}

	absorbedSet := make(map[int]bool, len(absorbed))
	for _, ab := range absorbed {
		absorbedSet[ab] = true
	}
	aliasScrutLoads, aliasFieldAddrs, okEsc := fe.checkAbsorbedSwitchEscapes(absorbed, absorbedSet, scrut, scrutPtr, scrutKey)
	if !okEsc {
		return false
	}

	clusters, domIdx, dLo, dHi, okDom := selectDominantRangeCluster(scan.cases, scan.rangeDefs, scan.outerGuards, isU64, true)
	if !okDom {
		return false
	}

	// Partition cases into in-cluster [dLo, dHi] and remaining outlier clusters.
	caseByVal := make(map[int64]mirSwitchCase, len(clusters[domIdx].cases)+16)
	var restClusters []switchCluster
	for i, cl := range clusters {
		if i == domIdx {
			for _, c := range cl.cases {
				caseByVal[c.val] = c
			}
			continue
		}
		var kept []mirSwitchCase
		for _, c := range cl.cases {
			if c.val >= dLo && c.val <= dHi {
				caseByVal[c.val] = c
			} else {
				kept = append(kept, c)
			}
		}
		if len(kept) > 0 {
			restClusters = append(restClusters, partitionSwitchClusters(kept, isU64)...)
		}
	}

	fe.commitAbsorbedSwitch(absorbed, scrut, scrutPtr, aliasScrutLoads, aliasFieldAddrs)
	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	span := dHi - dLo + 1
	tr := newSwitchTargetResolver(fe, int(span)+8, false, false)
	getSafeTarget := func(targetMIR, predMIR int) int {
		return tr.resolve(targetMIR, predMIR, true)
	}

	// Build out-of-range default path: outerGuards (in original order) -> restClusters BST -> finalDef.
	finalDefBB := getSafeTarget(scan.finalDefMIR, scan.finalDefPred)
	defaultBB := finalDefBB
	if len(restClusters) > 0 {
		bstBB := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = bstBB
		fe.emitSwitchBST(scrut64, isU64, restClusters, defaultBB, getSafeTarget)
		fe.curBB = savedBB
		defaultBB = bstBB
	}
	defaultBB = fe.emitOuterRangeGuards(scrut64, scan.outerGuards, defaultBB, getSafeTarget)

	// Emit ONE SINGLE dense O(1) OpSwitch(scrut64 - dLo) covering [dLo..dHi] in bi!
	swCases := make([]bSwitchCase, 0, int(span))
	for v := dLo; v <= dHi; v++ {
		if c, ok := caseByVal[v]; ok {
			swCases = append(swCases, bSwitchCase{
				val:    v - dLo,
				target: tr.resolve(c.targetMIR, c.predMIR, false),
			})
			continue
		}
		// Hole inside [dLo, dHi]: route to matching absorbed rangeDef.
		// Holes outside any rangeDef fall through to defaultBB so finalDefBB keeps
		// predecessor count 1 for accurate switch-arm frequency weighting.
		for _, rd := range scan.rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				holeTgt := getSafeTarget(rd.defMIR, rd.defPred)
				if holeTgt != defaultBB {
					swCases = append(swCases, bSwitchCase{val: v - dLo, target: holeTgt})
				}
				break
			}
		}
	}
	fe.emitNormalizedOpSwitch(scrut64, dLo, swCases, defaultBB)
	return true
}

// tryHoistMultiPredDisjointSwitch handles outer unexpanded range guards whose
// `else` continuation (`outLand`) has multiple predecessors (e.g. a cold
// fallthrough from inside an outer range body) and therefore cannot be absorbed:
//
//	if x >= gLo && x <= gHi { ... /* may fall through to outLand */ }
//	outLand: // Preds > 1
//	  if x >= rLo && x <= rHi { switch x { ... } } else { switch x { ... } }
//
// Read-only inspects `outLand`'s dispatch tree (leaving `outLand` and every
// block in `outBlks` 100% intact and unskipped!), verifies the dominant dense
// cluster [dLo..dHi] is strictly disjoint from all `outerGuards`, computes exact
// SSA dominance safety (`badBlks`/`badPhiEdges`), and hoists ONE single O(1)
// OpSwitch([dLo..dHi]) directly into `bi`.
func (fe *funcEmitter) tryHoistMultiPredDisjointSwitch(
	bi int,
	scrut, scrutPtr mir.ValueID,
	scrutKey scrutAddrKey,
	uns, isU64 bool,
	outerGuards []pendingRangeGuard,
	outerAbsorbed []int,
	outerSeen map[int]bool,
	finalDefMIR, finalDefPred int,
) bool {
	outLand, outPred, outTramps := fe.skipPureJumpTrampolines(finalDefMIR, finalDefPred)
	if outLand <= 0 || outLand >= len(fe.fn.Blocks) || outerSeen[outLand] {
		return false
	}
	if len(fe.fn.Blocks[outLand].Preds) <= 1 || !fe.isPureDispatchBody(outLand, scrutKey) {
		return false
	}

	extAbs := make([]int, 0, len(outerAbsorbed)+len(outTramps))
	extAbs = append(extAbs, outerAbsorbed...)
	extAbsSet := make(map[int]bool, len(outerAbsorbed)+len(outTramps)+1)
	for _, ab := range outerAbsorbed {
		extAbsSet[ab] = true
	}
	for _, tb := range outTramps {
		if !extAbsSet[tb] {
			extAbsSet[tb] = true
			extAbs = append(extAbs, tb)
		}
	}

	aliasScrutLoads, aliasFieldAddrs, okEsc := fe.checkAbsorbedSwitchEscapes(extAbs, extAbsSet, scrut, scrutPtr, scrutKey)
	if !okEsc {
		return false
	}

	// Read-only inspection of outLand's dispatch tree (NEVER skipped!).
	outSeen := make(map[int]bool, len(outerSeen)+64)
	for k := range outerSeen {
		outSeen[k] = true
	}
	for k := range extAbsSet {
		outSeen[k] = true
	}
	outBlks := make(map[int]bool, 64)
	markOutBlk := func(blks ...int) {
		for _, b := range blks {
			outSeen[b] = true
			outBlks[b] = true
		}
	}

	var subScan rangeTreeScan
	if subRG0, okSubRG := fe.matchRangeGuard(outLand, scrut, scrutKey); okSubRG &&
		!outSeen[subRG0.bbSecond] && !outSeen[subRG0.bbJoin] {
		markOutBlk(outLand)
		subScan, _ = fe.walkRangeGuardTree(subRG0, scrut, scrutKey, outSeen, markOutBlk, 0)
	} else if tcs, _, _, tAbs, okTail := fe.collectPureSwitchChain(outLand, outPred, scrut, mir.NoValue, scrutKey, outSeen, 4096, true); okTail {
		markOutBlk(tAbs...)
		seenVals := make(map[int64]bool, len(tcs))
		for _, c := range tcs {
			if !seenVals[c.val] {
				seenVals[c.val] = true
				subScan.cases = append(subScan.cases, c)
			}
		}
	}
	if len(subScan.cases) < 4 {
		return false
	}

	clusters, domIdx, dLo, dHi, okDom := selectDominantRangeCluster(subScan.cases, subScan.rangeDefs, outerGuards, isU64, false)
	if !okDom {
		return false
	}

	caseByVal := make(map[int64]mirSwitchCase, len(clusters[domIdx].cases)+16)
	for _, c := range subScan.cases {
		if c.val >= dLo && c.val <= dHi {
			caseByVal[c.val] = c
		}
	}

	// Exact SSA dominance safety analysis for bypassing outBlks:
	// backward BFS from every external use of a non-mem value defined in outBlks.
	isOutVal := func(a mir.ValueID) bool {
		if a == mir.NoValue || int(a) >= len(fe.fn.Values) {
			return false
		}
		v := &fe.fn.Values[a]
		return outBlks[int(v.Block)] && (v.Flags&mir.FlagIsMem) == 0
	}
	badBlks := make(map[int]bool, 32)
	badPhiEdges := make(map[[2]int]bool, 8)
	wl := make([]int, 0, 32)
	markBad := func(b int) {
		if b >= 0 && b < len(fe.fn.Blocks) && !outBlks[b] && !badBlks[b] {
			badBlks[b] = true
			wl = append(wl, b)
		}
	}
	for u := range fe.fn.Blocks {
		if outBlks[u] {
			continue
		}
		blk := &fe.fn.Blocks[u]
		if isOutVal(blk.Cond) || isOutVal(blk.RetVal) {
			markBad(u)
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				args := fe.fn.ValueArgs(vid)
				for k, a := range args {
					if isOutVal(a) && k < len(blk.Preds) {
						p := int(blk.Preds[k])
						if outBlks[p] {
							badPhiEdges[[2]int{p, u}] = true
						} else {
							markBad(p)
						}
					}
				}
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isOutVal(a) {
					markBad(u)
					break
				}
			}
		}
	}
	for len(wl) > 0 {
		cur := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		for _, p := range fe.fn.Blocks[cur].Preds {
			markBad(int(p))
		}
	}

	inSubOuterGuard := func(v int64) bool {
		for _, sg := range subScan.outerGuards {
			if v >= sg.lo && v <= sg.hi {
				return true
			}
		}
		return false
	}
	isTargetSafe := func(targetMIR, predMIR int) bool {
		if targetMIR < 0 || targetMIR >= len(fe.fn.Blocks) {
			return false
		}
		return !outBlks[targetMIR] && !badBlks[targetMIR] &&
			!badPhiEdges[[2]int{predMIR, targetMIR}] && !fe.skippedSwitchBlks[targetMIR]
	}

	safeCases := 0
	for _, c := range caseByVal {
		if !inSubOuterGuard(c.val) && isTargetSafe(c.targetMIR, c.predMIR) {
			safeCases++
		}
	}
	if safeCases < 4 {
		return false
	}

	// Commit ONLY outerAbsorbed (+ outTramps) — outLand & outBlks stay 100% live!
	fe.commitAbsorbedSwitch(extAbs, scrut, scrutPtr, aliasScrutLoads, aliasFieldAddrs)
	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	span := dHi - dLo + 1
	tr := newSwitchTargetResolver(fe, int(span)+8, true, false)
	getHoistTarget := func(targetMIR, predMIR int) int {
		return tr.resolve(targetMIR, predMIR, false)
	}

	// outLand has 0 non-mem phis (verified by isPureDispatchBody).
	outLandBB := fe.mirEntryBB[outLand]
	defaultBB := fe.emitOuterRangeGuards(scrut64, outerGuards, outLandBB, getHoistTarget)

	swCases := make([]bSwitchCase, 0, int(span))
	for v := dLo; v <= dHi; v++ {
		if inSubOuterGuard(v) {
			swCases = append(swCases, bSwitchCase{val: v - dLo, target: outLandBB})
			continue
		}
		if c, ok := caseByVal[v]; ok {
			tgt := outLandBB
			if isTargetSafe(c.targetMIR, c.predMIR) {
				tgt = getHoistTarget(c.targetMIR, c.predMIR)
			}
			swCases = append(swCases, bSwitchCase{val: v - dLo, target: tgt})
			continue
		}
		for _, rd := range subScan.rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				tgt := outLandBB
				if isTargetSafe(rd.defMIR, rd.defPred) {
					tgt = getHoistTarget(rd.defMIR, rd.defPred)
				}
				if tgt != defaultBB {
					swCases = append(swCases, bSwitchCase{val: v - dLo, target: tgt})
				}
				break
			}
		}
	}
	fe.emitNormalizedOpSwitch(scrut64, dLo, swCases, defaultBB)
	return true
}
