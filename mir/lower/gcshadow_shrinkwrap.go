package lower

import "github.com/xgo-dev/llgo2/mir"

// Stage 6: Fast-path shrink-wrapping analysis (lazyPush + scopedPushPop +
// sinkLazyStores).
func (p *gcShadowPlan) analyzeLazyShrinkWrap() {
	p.scopedPushPop = make(map[mir.ValueID]bool)
	p.lazyPushAt = make(map[mir.ValueID]lazySiteInfo)
	p.retLazyInfo = make(map[int]lazySiteInfo)

	if !p.needFrame || p.hasEH || p.callsSetjmp || len(p.lateRangeIdx) != 0 || len(p.activeSPSet) == 0 || p.K > 32 {
		return
	}

	reachRPO, _, idom := computeReachableDomTree(p.orig)
	inReach := make([]bool, p.nBlks)
	for _, bi := range reachRPO {
		inReach[bi] = true
	}

	// Check if any TermReturn is reachable from block 0 with zero active safepoints.
	fastVis := make([]bool, p.nBlks)
	fastWL := []int{0}
	fastVis[0] = true
	hasFastPathRet := false
	for len(fastWL) > 0 && !hasFastPathRet {
		bi := fastWL[len(fastWL)-1]
		fastWL = fastWL[:len(fastWL)-1]
		hasAct := false
		for _, vid := range p.orig.Blocks[bi].Values {
			if p.activeSPSet[vid] {
				hasAct = true
				break
			}
		}
		if hasAct {
			continue
		}
		if p.orig.Blocks[bi].Term == mir.TermReturn {
			hasFastPathRet = true
			break
		}
		for _, s := range p.orig.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < p.nBlks && !fastVis[si] {
				fastVis[si] = true
				fastWL = append(fastWL, si)
			}
		}
	}
	if !hasFastPathRet {
		return
	}

	mayIn := make([]bool, p.nBlks)
	mayOut := make([]bool, p.nBlks)
	mustIn := make([]bool, p.nBlks)
	mustOut := make([]bool, p.nBlks)
	bbHasSP := make([]bool, p.nBlks)

	runPushDataflow := func() {
		for _, bi := range reachRPO {
			mayIn[bi] = false
			mayOut[bi] = false
			mustIn[bi] = bi != 0
			mustOut[bi] = true
			has := false
			for _, vid := range p.orig.Blocks[bi].Values {
				if p.activeSPSet[vid] && !p.scopedPushPop[vid] {
					has = true
					break
				}
			}
			bbHasSP[bi] = has
		}
		for changed := true; changed; {
			changed = false
			for _, bi := range reachRPO {
				mi := false
				mui := bi != 0
				if bi != 0 {
					anyPred := false
					for _, pred := range p.orig.Blocks[bi].Preds {
						pi := int(pred)
						if pi < 0 || pi >= p.nBlks || !inReach[pi] {
							continue
						}
						anyPred = true
						if mayOut[pi] {
							mi = true
						}
						if !mustOut[pi] {
							mui = false
						}
					}
					if !anyPred {
						mui = false
					}
				}
				mo := mi || bbHasSP[bi]
				muo := mui || bbHasSP[bi]
				if mi != mayIn[bi] || mo != mayOut[bi] || mui != mustIn[bi] || muo != mustOut[bi] {
					mayIn[bi] = mi
					mayOut[bi] = mo
					mustIn[bi] = mui
					mustOut[bi] = muo
					changed = true
				}
			}
		}
	}
	runPushDataflow()

	// Compute natural loop blocks via idom so small functions with <= 4
	// cold non-loop safepoints (not in block 0) can use per-site scopedPushPop
	// with zero entry sentinel store, zero .gc.tls.lazy slot, and zero exit check.
	inLoop := make([]bool, p.nBlks)
	for _, bi := range reachRPO {
		for _, s := range p.orig.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < p.nBlks && inReach[si] && blockDominates(idom, si, bi) {
				inLoop[si] = true
				if !inLoop[bi] {
					inLoop[bi] = true
					lwl := []int{bi}
					for len(lwl) > 0 {
						cur := lwl[len(lwl)-1]
						lwl = lwl[:len(lwl)-1]
						for _, pred := range p.orig.Blocks[cur].Preds {
							pi := int(pred)
							if pi >= 0 && pi < p.nBlks && inReach[pi] && !inLoop[pi] {
								inLoop[pi] = true
								lwl = append(lwl, pi)
							}
						}
					}
				}
			}
		}
	}
	anySPInLoop := false
	allSmallAcyclicEligible := !bbHasSP[0] && len(p.activeSPSet) <= 4
	for sp := range p.activeSPSet {
		if sb := p.blkOf[sp]; sb >= 0 && sb < p.nBlks && inLoop[sb] {
			anySPInLoop = true
			allSmallAcyclicEligible = false
			break
		}
		v := &p.orig.Values[sp]
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym) {
			allSmallAcyclicEligible = false
		}
	}
	if allSmallAcyclicEligible && !anySPInLoop {
		for sp := range p.activeSPSet {
			p.scopedPushPop[sp] = true
		}
	} else {
		// Detect one-shot terminal cold safepoints (mayIn == 0, 1 active SP in BB,
		// zero active SPs reachable after BB, not noreturn throw).
		futIn := make([]bool, p.nBlks)
		futOut := make([]bool, p.nBlks)
		for changed := true; changed; {
			changed = false
			for idx := len(reachRPO) - 1; idx >= 0; idx-- {
				bi := reachRPO[idx]
				fo := false
				for _, s := range p.orig.Blocks[bi].Succs {
					si := int(s)
					if si >= 0 && si < p.nBlks && inReach[si] && futIn[si] {
						fo = true
						break
					}
				}
				fi := fo || bbHasSP[bi]
				if fo != futOut[bi] || fi != futIn[bi] {
					futOut[bi] = fo
					futIn[bi] = fi
					changed = true
				}
			}
		}
		for _, bi := range reachRPO {
			if mayIn[bi] || !bbHasSP[bi] || futOut[bi] {
				continue
			}
			var onlySP mir.ValueID = mir.NoValue
			cnt := 0
			for _, vid := range p.orig.Blocks[bi].Values {
				if p.activeSPSet[vid] {
					onlySP = vid
					cnt++
				}
			}
			if cnt == 1 && onlySP != mir.NoValue {
				v := &p.orig.Values[onlySP]
				if !((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
					p.scopedPushPop[onlySP] = true
				}
			}
		}
	}
	if len(p.scopedPushPop) > 0 {
		runPushDataflow()
	}

	// Count lazy push sites & record per-site and per-return push states.
	lazySites := 0
	for _, bi := range reachRPO {
		curMay := mayIn[bi]
		curMust := mustIn[bi]
		for _, vid := range p.orig.Blocks[bi].Values {
			if p.scopedPushPop[vid] {
				p.lazyPushAt[vid] = lazySiteInfo{mayPushed: false, mustPushed: false}
				lazySites++
			} else if p.activeSPSet[vid] {
				if !curMust {
					p.lazyPushAt[vid] = lazySiteInfo{mayPushed: curMay, mustPushed: curMust}
					lazySites++
				}
				curMay = true
				curMust = true
			}
		}
		if p.orig.Blocks[bi].Term == mir.TermReturn {
			p.retLazyInfo[bi] = lazySiteInfo{mayPushed: curMay, mustPushed: curMust}
		}
	}

	if lazySites >= 1 && lazySites <= 32 {
		// Avoid sentinel-check overhead inside hot multi-safepoint loops.
		anyMayPInCycle := false
		if p.K > 4 && len(p.activeSPSet) >= 6 {
			for sp, info := range p.lazyPushAt {
				if !info.mayPushed {
					continue
				}
				startBB := p.blkOf[sp]
				cvis := make([]bool, p.nBlks)
				cwl := []int{}
				for _, s := range p.orig.Blocks[startBB].Succs {
					si := int(s)
					if si == startBB {
						anyMayPInCycle = true
						break
					}
					if si >= 0 && si < p.nBlks && !cvis[si] {
						cvis[si] = true
						cwl = append(cwl, si)
					}
				}
				for len(cwl) > 0 && !anyMayPInCycle {
					cur := cwl[len(cwl)-1]
					cwl = cwl[:len(cwl)-1]
					for _, s := range p.orig.Blocks[cur].Succs {
						si := int(s)
						if si == startBB {
							anyMayPInCycle = true
							break
						}
						if si >= 0 && si < p.nBlks && !cvis[si] {
							cvis[si] = true
							cwl = append(cwl, si)
						}
					}
				}
				if anyMayPInCycle {
					break
				}
			}
		}
		if !anyMayPInCycle {
			p.useLazyPush = true
		}
	}

	// Verify whether all live SSA roots at every active safepoint strictly dominate
	// that safepoint -> enables sinkLazyStores (zero fast-path slot stores!).
	if p.useLazyPush && len(p.activeSPSet) <= 32 {
		allDom := true
		for sp := range p.activeSPSet {
			spBB := p.blkOf[sp]
			if spBB < 0 || !inReach[spBB] {
				continue
			}
			for _, ex := range p.liveExtsBySP[sp] {
				defBB := p.blkOf[ex.origVid]
				if defBB < 0 {
					allDom = false
					break
				}
				if defBB == spBB {
					if p.posOf[ex.origVid] >= p.posOf[sp] {
						allDom = false
						break
					}
				} else if !blockDominates(idom, defBB, spBB) {
					allDom = false
					break
				}
			}
			if !allDom {
				break
			}
		}
		if allDom {
			p.sinkLazyStores = true
		}
	}
	if p.useLazyPush && p.K > 6 && !p.sinkLazyStores {
		p.useLazyPush = false
	}
	if !p.useLazyPush {
		p.sinkLazyStores = false
		p.lazyNeedsSentinel = false
		for k := range p.scopedPushPop {
			delete(p.scopedPushPop, k)
		}
		for k := range p.lazyPushAt {
			delete(p.lazyPushAt, k)
		}
		for k := range p.retLazyInfo {
			delete(p.retLazyInfo, k)
		}
	} else {
		for _, info := range p.lazyPushAt {
			if info.mayPushed {
				p.lazyNeedsSentinel = true
				break
			}
		}
		if !p.lazyNeedsSentinel {
			for _, info := range p.retLazyInfo {
				if info.mayPushed && !info.mustPushed {
					p.lazyNeedsSentinel = true
					break
				}
			}
		}
	}
}

// Stage 7: Forward dirty-slot analysis for zero-false-retention dead-slot nulling.
func (p *gcShadowPlan) analyzeDirtySlots() {
	p.nullSlotsBefore = make(map[mir.ValueID][]uint64)
	if !p.needFrame || p.K <= 0 {
		return
	}
	cWords := p.cWords
	dirtyIn := make([]uint64, p.nBlks*cWords)
	dirtyOut := make([]uint64, p.nBlks*cWords)
	if !p.sinkLazyStores {
		// Def-site stores dirty slot colors at each defining instruction / phi.
		phiDirty := make([]uint64, p.nBlks*cWords)
		for bi := 0; bi < p.nBlks; bi++ {
			for _, vid := range p.orig.Blocks[bi].Values {
				if p.orig.Values[vid].Op != mir.OpPhi {
					break
				}
				for _, ex := range p.slotsByOrig[vid] {
					phiDirty[bi*cWords+(ex.slotIdx>>6)] |= uint64(1) << uint(ex.slotIdx&63)
				}
			}
		}
		cur := make([]uint64, cWords)
		for changed := true; changed; {
			changed = false
			for bi := 0; bi < p.nBlks; bi++ {
				for w := 0; w < cWords; w++ {
					inW := uint64(0)
					if bi != 0 {
						for _, pred := range p.orig.Blocks[bi].Preds {
							if int(pred) < p.nBlks {
								inW |= dirtyOut[int(pred)*cWords+w]
							}
						}
					}
					dirtyIn[bi*cWords+w] = inW
					cur[w] = inW | phiDirty[bi*cWords+w]
				}
				for _, vid := range p.orig.Blocks[bi].Values {
					v := &p.orig.Values[vid]
					if v.Op == mir.OpPhi {
						continue
					}
					if p.activeSPSet[vid] && !((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
						lc := p.liveColorsBySP[vid]
						for w := 0; w < cWords; w++ {
							if len(lc) > w {
								cur[w] &= lc[w]
							} else {
								cur[w] = 0
							}
						}
					}
					for _, ex := range p.slotsByOrig[vid] {
						cur[ex.slotIdx>>6] |= uint64(1) << uint(ex.slotIdx&63)
					}
				}
				for w := 0; w < cWords; w++ {
					if cur[w] != dirtyOut[bi*cWords+w] {
						dirtyOut[bi*cWords+w] = cur[w]
						changed = true
					}
				}
			}
		}
		for bi := 0; bi < p.nBlks; bi++ {
			for w := 0; w < cWords; w++ {
				cur[w] = dirtyIn[bi*cWords+w] | phiDirty[bi*cWords+w]
			}
			for _, vid := range p.orig.Blocks[bi].Values {
				v := &p.orig.Values[vid]
				if v.Op == mir.OpPhi {
					continue
				}
				if p.activeSPSet[vid] && !((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
					lc := p.liveColorsBySP[vid]
					var toNull []uint64
					for w := 0; w < cWords; w++ {
						lw := uint64(0)
						if len(lc) > w {
							lw = lc[w]
						}
						nw := cur[w] &^ lw
						if nw != 0 {
							if toNull == nil {
								toNull = make([]uint64, cWords)
							}
							toNull[w] = nw
						}
						cur[w] &= lw
					}
					if toNull != nil {
						p.nullSlotsBefore[vid] = toNull
					}
				}
				for _, ex := range p.slotsByOrig[vid] {
					cur[ex.slotIdx>>6] |= uint64(1) << uint(ex.slotIdx&63)
				}
			}
		}
		return
	}

	// Under sinkLazyStores, only non-scoped active safepoints dirty liveColorsBySP[sp].
	cur := make([]uint64, cWords)
	for changed := true; changed; {
		changed = false
		for bi := 0; bi < p.nBlks; bi++ {
			for w := 0; w < cWords; w++ {
				inW := uint64(0)
				if bi != 0 {
					for _, pred := range p.orig.Blocks[bi].Preds {
						if int(pred) < p.nBlks {
							inW |= dirtyOut[int(pred)*cWords+w]
						}
					}
				}
				dirtyIn[bi*cWords+w] = inW
				cur[w] = inW
			}
			for _, vid := range p.orig.Blocks[bi].Values {
				if !p.activeSPSet[vid] || p.scopedPushPop[vid] {
					continue
				}
				lc := p.liveColorsBySP[vid]
				for w := 0; w < cWords; w++ {
					if len(lc) > w {
						cur[w] = lc[w]
					} else {
						cur[w] = 0
					}
				}
			}
			for w := 0; w < cWords; w++ {
				if cur[w] != dirtyOut[bi*cWords+w] {
					dirtyOut[bi*cWords+w] = cur[w]
					changed = true
				}
			}
		}
	}
	for bi := 0; bi < p.nBlks; bi++ {
		for w := 0; w < cWords; w++ {
			cur[w] = dirtyIn[bi*cWords+w]
		}
		for _, vid := range p.orig.Blocks[bi].Values {
			if !p.activeSPSet[vid] || p.scopedPushPop[vid] {
				continue
			}
			lc := p.liveColorsBySP[vid]
			var toNull []uint64
			for w := 0; w < cWords; w++ {
				lw := uint64(0)
				if len(lc) > w {
					lw = lc[w]
				}
				nw := cur[w] &^ lw
				if nw != 0 {
					if toNull == nil {
						toNull = make([]uint64, cWords)
					}
					toNull[w] = nw
				}
				cur[w] = lw
			}
			if toNull != nil {
				p.nullSlotsBefore[vid] = toNull
			}
		}
	}
}
