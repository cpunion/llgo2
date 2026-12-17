package kova

import (
	"sort"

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

// tryEmitRangeGuardedSwitch detects Go's range-guarded and chained multi-range
// switch dispatch idioms:
//
//	if x >= lo && x <= hi { switch x { ... } } else { outerElse }
//
// as well as chained trees combining disjoint outer range guards (e.g. cold
// prefix ranges) with one or more dense range-guarded switches and a trailing
// switch chain on the exact same scrutinee (or non-volatile reload from the
// exact same scrutinee address):
//
//	if x >= gLo && x <= gHi { coldRange }
//	else if x >= rLo && x <= rHi { switch x { ... } }
//	else { switch x { ... } }
//
// When the merged dense cluster [dLo..dHi] (span <= 256) is provably disjoint
// from every preceding unexpanded range guard [gLo..gHi], emits ONE SINGLE O(1)
// KIR OpSwitch(x - dLo) covering [dLo..dHi] directly in bi, dispatching holes
// to their exact enclosing innerDef/finalDef and routing out-of-range values
// (`default`) through the remaining range guards and outlier BST.
func (fe *funcEmitter) tryEmitRangeGuardedSwitch(bi int) bool {
	if fe.e.optLevel < backend.OptO2 {
		return false
	}
	rg0, ok0 := fe.matchRangeGuard(bi, mir.NoValue, scrutAddrKey{base: mir.NoValue, fieldIdx: -1})
	if !ok0 {
		return false
	}

	scrut := rg0.scrut
	scrutPtr := rg0.scrutPtr
	scrutKey := rg0.scrutKey
	sTid := fe.fn.Values[scrut].Type
	sFi := fe.e.flatOf(sTid)
	if sFi.IsAgg || len(sFi.Leaves) != 1 || !isIntTy(sFi.Leaves[0].Ty) {
		return false
	}
	sTy := sFi.Leaves[0].Ty
	uns := fe.isUnsigned(sTid)
	isU64 := sTy == TyI64 && uns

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

	var rangeDefs []absorbedRangeDef
	var outerGuards []pendingRangeGuard
	var allCases []mirSwitchCase
	seenVals := make(map[int64]bool, 128)

	shadowedByEarlierRange := func(v int64) bool {
		for _, g := range outerGuards {
			if v >= g.lo && v <= g.hi {
				return true
			}
		}
		for _, rd := range rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				return true
			}
		}
		return false
	}
	addCases := func(list []mirSwitchCase) {
		for _, c := range list {
			if seenVals[c.val] || shadowedByEarlierRange(c.val) {
				continue
			}
			seenVals[c.val] = true
			allCases = append(allCases, c)
		}
	}

	finalDefMIR := -1
	finalDefPred := -1
	curRG := &rg0
	for step := 0; step < 8 && curRG != nil; step++ {
		rg := *curRG
		curRG = nil
		markAbsorbed(rg.bbSecond, rg.bbJoin)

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
					markAbsorbed(inTramps...)
					markAbsorbed(subAbs...)
					addCases(subCases)
					rangeDefs = append(rangeDefs, absorbedRangeDef{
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
			if len(outerGuards) >= 4 {
				return false
			}
			outerGuards = append(outerGuards, pendingRangeGuard{
				lo:        rg.lo,
				hi:        rg.hi,
				targetMIR: rg.inRangeMIR,
				predMIR:   rg.bbJoin,
			})
		}

		// Inspect rg.outRangeMIR (through any pure jump trampolines) for chained range
		// guards or a trailing equality switch chain on the exact same scrutinee.
		outLand, outPred, outTramps := fe.skipPureJumpTrampolines(rg.outRangeMIR, rg.bbJoin)
		if !seenBlks[outLand] && fe.isPureDispatchHeadBlock(outLand, outPred, scrutKey) {
			if nextRG, okNext := fe.matchRangeGuard(outLand, scrut, scrutKey); okNext &&
				!seenBlks[nextRG.bbSecond] && !seenBlks[nextRG.bbJoin] {
				markAbsorbed(outTramps...)
				markAbsorbed(outLand)
				curRG = &nextRG
				continue
			}
			if tailCases, tailDefMIR, tailDefPred, tailAbs, okTail := fe.collectPureSwitchChain(outLand, outPred, scrut, rg.scrut, scrutKey, seenBlks, 4096, false); okTail {
				markAbsorbed(outTramps...)
				markAbsorbed(tailAbs...)
				addCases(tailCases)
				finalDefMIR = tailDefMIR
				finalDefPred = tailDefPred
				break
			}
		}
		finalDefMIR = rg.outRangeMIR
		finalDefPred = rg.bbJoin
	}

	if len(allCases) < 4 || finalDefMIR < 0 {
		if len(allCases) == 0 && len(outerGuards) >= 1 && finalDefMIR >= 0 {
			return fe.tryHoistMultiPredDisjointSwitch(
				bi, scrut, scrutPtr, scrutKey, uns, isU64,
				outerGuards, absorbed, seenBlks, finalDefMIR, finalDefPred,
			)
		}
		return false
	}

	// Formal safety check: verify ZERO values defined inside absorbed blocks are
	// used outside the absorbed dispatch tree, EXCEPT identical-type non-volatile
	// OpLoads of scrutPtr (which are provably equal to root scrut and aliased below).
	absorbedSet := make(map[int]bool, len(absorbed))
	for _, ab := range absorbed {
		absorbedSet[ab] = true
	}
	aliasScrutLoads := make([]mir.ValueID, 0, 8)
	aliasFieldAddrs := make([]mir.ValueID, 0, 8)
	isAliasVal := make(map[mir.ValueID]bool, 16)
	rootVal := fe.vals[scrut]
	var rootPtrVal valRep
	if scrutPtr != mir.NoValue {
		rootPtrVal = fe.vals[scrutPtr]
	}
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
		if !absorbedSet[defBlk] {
			return false
		}
		if (fe.fn.Values[a].Flags & mir.FlagIsMem) != 0 {
			return false
		}
		if isAliasVal[a] {
			return false
		}
		return true
	}
	for bIdx := range fe.fn.Blocks {
		if absorbedSet[bIdx] {
			continue
		}
		blk := &fe.fn.Blocks[bIdx]
		if isForbiddenEscape(blk.Cond) || isForbiddenEscape(blk.RetVal) {
			return false
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isForbiddenEscape(a) {
					return false
				}
			}
		}
	}

	// Sort all collected single-value cases and find the primary dense cluster.
	sort.Slice(allCases, func(i, j int) bool {
		if isU64 {
			return uint64(allCases[i].val) < uint64(allCases[j].val)
		}
		return allCases[i].val < allCases[j].val
	})
	clusters := partitionSwitchClusters(allCases, isU64)
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	if domIdx < 0 {
		return false
	}

	dom := clusters[domIdx]
	dLo, dHi := dom.loVal, dom.hiVal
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
		return false
	}
	// Every absorbed range-guarded switch must fit completely inside [dLo, dHi]
	// so its hole semantics (innerDef) are preserved verbatim.
	for _, rd := range rangeDefs {
		if rd.lo < dLo || rd.hi > dHi {
			return false
		}
	}
	// Formal disjointness proof: every unexpanded outer range guard [g.lo, g.hi]
	// MUST be strictly disjoint from [dLo, dHi] so hoisting OpSwitch([dLo..dHi])
	// ahead of outerGuards is 100% semantically identical for every integer value!
	for _, g := range outerGuards {
		if !(g.hi < dLo || g.lo > dHi) {
			return false
		}
		// Ensure uint64(g.hi - g.lo) fits safely in unsigned range comparison.
		if uint64(g.hi-g.lo) >= (uint64(1) << 62) {
			return false
		}
	}

	// Partition cases into in-cluster [dLo, dHi] and remaining outlier clusters.
	caseByVal := make(map[int64]mirSwitchCase, len(dom.cases)+16)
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

	// Commit fusion: mark all absorbed blocks skipped and alias identical scrutPtr reloads.
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(absorbed))
	}
	for _, ab := range absorbed {
		fe.skippedSwitchBlks[ab] = true
	}
	if len(aliasScrutLoads) > 0 || len(aliasFieldAddrs) > 0 {
		if fe.valAlias == nil {
			fe.valAlias = make(map[int32]int32, len(aliasScrutLoads)+len(aliasFieldAddrs))
		}
		for _, lv := range aliasScrutLoads {
			old := fe.vals[lv]
			if old.kind == valScalar && old.scalar.vid >= 0 && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
				fe.valAlias[old.scalar.vid] = rootVal.scalar.vid
			}
			fe.vals[lv] = rootVal
		}
		if scrutPtr != mir.NoValue && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
			for _, fv := range aliasFieldAddrs {
				old := fe.vals[fv]
				if old.kind == valScalar && old.scalar.vid >= 0 {
					fe.valAlias[old.scalar.vid] = rootPtrVal.scalar.vid
				}
				fe.vals[fv] = rootPtrVal
			}
		}
	}

	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	type trampKey struct {
		targetMIR int
		predMIR   int
	}
	trampCache := make(map[trampKey]int, int(span)+8)
	noPhiTramp := make(map[int]int, int(span)+8)
	getSwitchTarget := func(targetMIR, predMIR int, forceTramp bool) int {
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			return fe.newBlock()
		}
		hasPhis := len(fe.phisByMIR[targetMIR]) > 0
		if !hasPhis {
			if !forceTramp && len(fe.fn.Blocks[targetMIR].Preds) == 1 && !fe.skippedSwitchBlks[targetMIR] {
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
	getSafeTarget := func(targetMIR, predMIR int) int {
		return getSwitchTarget(targetMIR, predMIR, true)
	}

	// Build out-of-range default path: outerGuards (in original order) -> restClusters BST -> finalDef.
	finalDefBB := getSafeTarget(finalDefMIR, finalDefPred)
	defaultBB := finalDefBB
	if len(restClusters) > 0 {
		bstBB := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = bstBB
		fe.emitSwitchBST(scrut64, isU64, restClusters, defaultBB, getSafeTarget)
		fe.curBB = savedBB
		defaultBB = bstBB
	}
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
			target0: getSafeTarget(g.targetMIR, g.predMIR),
			target1: defaultBB,
		}
		fe.curBB = savedBB
		defaultBB = gBB
	}

	// Emit ONE SINGLE dense O(1) OpSwitch(scrut64 - dLo) covering [dLo..dHi] in bi!
	swVal := scrut64
	if dLo != 0 {
		baseV := fe.emitConstInt(TyI64, uint64(dLo))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	swCases := make([]bSwitchCase, 0, int(span))
	for v := dLo; v <= dHi; v++ {
		if c, ok := caseByVal[v]; ok {
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: getSwitchTarget(c.targetMIR, c.predMIR, false),
			})
			continue
		}
		// Hole inside [dLo, dHi]: route to matching absorbed rangeDef.
		// Holes not covered by any rangeDef fall through to defaultBB, which checks
		// disjoint outerGuards (false) and out-of-range restClusters (false) before
		// landing in finalDefBB — omitting those redundant hole entries keeps
		// finalDefBB's predecessor count at 1 for accurate switch-arm frequency weighting.
		holeTgt := finalDefBB
		hasRangeDef := false
		for _, rd := range rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				holeTgt = getSafeTarget(rd.defMIR, rd.defPred)
				hasRangeDef = true
				break
			}
		}
		if hasRangeDef && holeTgt != defaultBB {
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: holeTgt,
			})
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defaultBB,
		switchCases: swCases,
	}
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
// SSA dominance safety (`badBlks`/`badPhiEdges`) for values defined inside
// `outBlks`, and hoists ONE single O(1) OpSwitch([dLo..dHi]) directly into `bi`:
//   - Every safe case jumps directly to its case body (0-param) or phi tramp;
//   - Any case reading a value defined in `outBlks` routes safely via `outLand`;
//   - Out-of-range values (`default`) evaluate `outerGuards` then jump to `outLand`.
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

	// Copy outer absorbed list + pure jump trampolines leading exclusively into outLand.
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

	// Formal safety check on outerAbsorbed (+ outTramps): zero non-mem values
	// defined inside extAbs may escape outside extAbs, except identical-type
	// non-volatile reloads of scrutKey (which are aliased to root scrut/scrutPtr).
	sTid := fe.fn.Values[scrut].Type
	rootVal := fe.vals[scrut]
	var rootPtrVal valRep
	if scrutPtr != mir.NoValue {
		rootPtrVal = fe.vals[scrutPtr]
	}
	aliasScrutLoads := make([]mir.ValueID, 0, 4)
	aliasFieldAddrs := make([]mir.ValueID, 0, 4)
	isAliasVal := make(map[mir.ValueID]bool, 8)
	if scrutKey.valid() && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
		for _, ab := range extAbs {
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
	isForbiddenOuterEscape := func(a mir.ValueID) bool {
		if a == mir.NoValue || int(a) >= len(fe.fn.Values) {
			return false
		}
		defBlk := int(fe.fn.Values[a].Block)
		if !extAbsSet[defBlk] || (fe.fn.Values[a].Flags&mir.FlagIsMem) != 0 || isAliasVal[a] {
			return false
		}
		return true
	}
	for bIdx := range fe.fn.Blocks {
		if extAbsSet[bIdx] {
			continue
		}
		blk := &fe.fn.Blocks[bIdx]
		if isForbiddenOuterEscape(blk.Cond) || isForbiddenOuterEscape(blk.RetVal) {
			return false
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isForbiddenOuterEscape(a) {
					return false
				}
			}
		}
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

	var subRangeDefs []absorbedRangeDef
	var subOuterGuards []pendingRangeGuard
	var subCases []mirSwitchCase
	subSeenVals := make(map[int64]bool, 128)
	subShadowed := func(v int64) bool {
		for _, g := range subOuterGuards {
			if v >= g.lo && v <= g.hi {
				return true
			}
		}
		for _, rd := range subRangeDefs {
			if v >= rd.lo && v <= rd.hi {
				return true
			}
		}
		return false
	}
	addSubCases := func(list []mirSwitchCase) {
		for _, c := range list {
			if subSeenVals[c.val] || subShadowed(c.val) {
				continue
			}
			subSeenVals[c.val] = true
			subCases = append(subCases, c)
		}
	}

	if subRG0, okSubRG := fe.matchRangeGuard(outLand, scrut, scrutKey); okSubRG &&
		!outSeen[subRG0.bbSecond] && !outSeen[subRG0.bbJoin] {
		markOutBlk(outLand)
		curRG := &subRG0
		for step := 0; step < 8 && curRG != nil; step++ {
			rg := *curRG
			curRG = nil
			markOutBlk(rg.bbSecond, rg.bbJoin)

			inLand, inPred, inTramps := fe.skipPureJumpTrampolines(rg.inRangeMIR, rg.bbJoin)
			expandedSwitch := false
			if rg.hi-rg.lo+1 >= 3 && rg.hi-rg.lo+1 <= 256 {
				if scs, sDefMIR, sDefPred, sAbs, okSw := fe.collectPureSwitchChain(inLand, inPred, scrut, rg.scrut, scrutKey, outSeen, 512, false); okSw && len(scs) >= 3 {
					allInBounds := true
					for _, c := range scs {
						if c.val < rg.lo || c.val > rg.hi {
							allInBounds = false
							break
						}
					}
					if allInBounds {
						markOutBlk(inTramps...)
						markOutBlk(sAbs...)
						addSubCases(scs)
						subRangeDefs = append(subRangeDefs, absorbedRangeDef{
							lo:      rg.lo,
							hi:      rg.hi,
							defMIR:  sDefMIR,
							defPred: sDefPred,
						})
						expandedSwitch = true
					}
				}
			}
			if !expandedSwitch {
				subOuterGuards = append(subOuterGuards, pendingRangeGuard{
					lo:        rg.lo,
					hi:        rg.hi,
					targetMIR: rg.inRangeMIR,
					predMIR:   rg.bbJoin,
				})
			}

			nextLand, nextPred, nextTramps := fe.skipPureJumpTrampolines(rg.outRangeMIR, rg.bbJoin)
			if !outSeen[nextLand] && fe.isPureDispatchHeadBlock(nextLand, nextPred, scrutKey) {
				if nextRG, okNext := fe.matchRangeGuard(nextLand, scrut, scrutKey); okNext &&
					!outSeen[nextRG.bbSecond] && !outSeen[nextRG.bbJoin] {
					markOutBlk(nextTramps...)
					markOutBlk(nextLand)
					curRG = &nextRG
					continue
				}
				if tcs, _, _, tAbs, okTail := fe.collectPureSwitchChain(nextLand, nextPred, scrut, rg.scrut, scrutKey, outSeen, 4096, false); okTail {
					markOutBlk(nextTramps...)
					markOutBlk(tAbs...)
					addSubCases(tcs)
					break
				}
			}
			break
		}
	} else if tcs, _, _, tAbs, okTail := fe.collectPureSwitchChain(outLand, outPred, scrut, mir.NoValue, scrutKey, outSeen, 4096, true); okTail {
		markOutBlk(tAbs...)
		addSubCases(tcs)
	}

	if len(subCases) < 4 {
		return false
	}

	// Find dominant dense jump-table cluster [dLo, dHi].
	sort.Slice(subCases, func(i, j int) bool {
		if isU64 {
			return uint64(subCases[i].val) < uint64(subCases[j].val)
		}
		return subCases[i].val < subCases[j].val
	})
	clusters := partitionSwitchClusters(subCases, isU64)
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	if domIdx < 0 {
		return false
	}
	dom := clusters[domIdx]
	dLo, dHi := dom.loVal, dom.hiVal
	for _, rd := range subRangeDefs {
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
		return false
	}
	// Formal disjointness proof: every outerGuard [g.lo, g.hi] MUST be strictly
	// disjoint from [dLo, dHi] so hoisting OpSwitch([dLo..dHi]) ahead of
	// outerGuards is 100% semantically identical for every integer value!
	for _, g := range outerGuards {
		if !(g.hi < dLo || g.lo > dHi) {
			return false
		}
		if uint64(g.hi-g.lo) >= (uint64(1) << 62) {
			return false
		}
	}

	caseByVal := make(map[int64]mirSwitchCase, len(dom.cases)+16)
	for _, c := range subCases {
		if c.val >= dLo && c.val <= dHi {
			caseByVal[c.val] = c
		}
	}

	// Exact SSA dominance safety analysis for bypassing outBlks:
	// Every value defined in D ∈ outBlks is dominated by outLand. Therefore any
	// use U ∉ outBlks of a non-mem value defined in outBlks is strictly dominated
	// by outLand, so a backward BFS from all such U stopping at outBlks visits
	// EXACTLY the set `badBlks` from which an outBlks-free path can reach a use
	// of an outBlks-defined value (and never escapes Dom(outLand)).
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
		for _, sg := range subOuterGuards {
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
		if outBlks[targetMIR] || badBlks[targetMIR] || badPhiEdges[[2]int{predMIR, targetMIR}] {
			return false
		}
		if fe.skippedSwitchBlks[targetMIR] {
			return false
		}
		return true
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
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(extAbs))
	}
	for _, ab := range extAbs {
		fe.skippedSwitchBlks[ab] = true
	}
	if len(aliasScrutLoads) > 0 || len(aliasFieldAddrs) > 0 {
		if fe.valAlias == nil {
			fe.valAlias = make(map[int32]int32, len(aliasScrutLoads)+len(aliasFieldAddrs))
		}
		for _, lv := range aliasScrutLoads {
			old := fe.vals[lv]
			if old.kind == valScalar && old.scalar.vid >= 0 && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
				fe.valAlias[old.scalar.vid] = rootVal.scalar.vid
			}
			fe.vals[lv] = rootVal
		}
		if scrutPtr != mir.NoValue && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
			for _, fv := range aliasFieldAddrs {
				old := fe.vals[fv]
				if old.kind == valScalar && old.scalar.vid >= 0 {
					fe.valAlias[old.scalar.vid] = rootPtrVal.scalar.vid
				}
				fe.vals[fv] = rootPtrVal
			}
		}
	}

	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	type trampKey struct {
		targetMIR int
		predMIR   int
	}
	trampCache := make(map[trampKey]int, int(span)+8)
	getHoistTarget := func(targetMIR, predMIR int) int {
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			return fe.newBlock()
		}
		// Kova OP_SWITCH only requires 0 block params on targets; jump directly
		// to 0-param targets (zero trampoline overhead on every hot dispatch!).
		if len(fe.phisByMIR[targetMIR]) == 0 {
			return fe.mirEntryBB[targetMIR]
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

	// outLand has 0 non-mem phis (verified by isPureDispatchBody), so fe.mirEntryBB[outLand]
	// has 0 block params and can be targeted directly by both btBr and btSwitch.
	outLandBB := fe.mirEntryBB[outLand]
	defaultBB := outLandBB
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
			target0: getHoistTarget(g.targetMIR, g.predMIR),
			target1: defaultBB,
		}
		fe.curBB = savedBB
		defaultBB = gBB
	}

	swVal := scrut64
	if dLo != 0 {
		baseV := fe.emitConstInt(TyI64, uint64(dLo))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	swCases := make([]bSwitchCase, 0, int(span))
	for v := dLo; v <= dHi; v++ {
		if inSubOuterGuard(v) {
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: outLandBB,
			})
			continue
		}
		if c, ok := caseByVal[v]; ok {
			tgt := outLandBB
			if isTargetSafe(c.targetMIR, c.predMIR) {
				tgt = getHoistTarget(c.targetMIR, c.predMIR)
			}
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: tgt,
			})
			continue
		}
		for _, rd := range subRangeDefs {
			if v >= rd.lo && v <= rd.hi {
				tgt := outLandBB
				if isTargetSafe(rd.defMIR, rd.defPred) {
					tgt = getHoistTarget(rd.defMIR, rd.defPred)
				}
				if tgt != defaultBB {
					swCases = append(swCases, bSwitchCase{
						val:    int32(v - dLo),
						target: tgt,
					})
				}
				break
			}
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defaultBB,
		switchCases: swCases,
	}
	return true
}
