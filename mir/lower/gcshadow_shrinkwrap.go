package lower

import (
	"sort"

	"github.com/xgo-dev/llgo2/mir"
)

// Stage 6: Fast-path shrink-wrapping analysis (lazyPush + loop preheader
// hoisting + scopedPushPop + sinkLazyStores).
func (p *gcShadowPlan) analyzeLazyShrinkWrap() {
	p.scopedPushPop = make(map[mir.ValueID]bool)
	p.lazyPushAt = make(map[mir.ValueID]lazySiteInfo)
	p.hoistPushAtEnd = make(map[int]lazySiteInfo)
	p.hoistPushOnEdge = make(map[hoistPushEdge]lazySiteInfo)
	p.hoistStoresAtEnd = make(map[int][]coloredExtract)
	p.hoistStoresOnEdge = make(map[hoistPushEdge][]coloredExtract)
	p.skipLazyStoreAtSP = make(map[mir.ValueID]map[int]bool)
	p.retLazyInfo = make(map[int]lazySiteInfo)

	if !p.needFrame || p.hasEH || p.callsSetjmp || len(p.lateRangeIdx) != 0 || len(p.activeSPSet) == 0 || p.K > 32 {
		return
	}

	reachRPO, _, idom := computeReachableDomTree(p.orig)
	inReach := make([]bool, p.nBlks)
	for _, bi := range reachRPO {
		inReach[bi] = true
	}

	hasFastPathRetWith := func(hoistBlk []bool, hoistEdge map[hoistPushEdge]bool) bool {
		fastVis := make([]bool, p.nBlks)
		fastWL := []int{0}
		fastVis[0] = true
		for len(fastWL) > 0 {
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
			if hoistBlk != nil && hoistBlk[bi] {
				continue
			}
			if p.orig.Blocks[bi].Term == mir.TermReturn {
				return true
			}
			for _, s := range p.orig.Blocks[bi].Succs {
				si := int(s)
				if si < 0 || si >= p.nBlks || !inReach[si] {
					continue
				}
				if hoistEdge != nil && hoistEdge[hoistPushEdge{from: bi, to: si}] {
					continue
				}
				if !fastVis[si] {
					fastVis[si] = true
					fastWL = append(fastWL, si)
				}
			}
		}
		return false
	}

	// Check if any TermReturn is reachable from block 0 with zero active safepoints.
	if !hasFastPathRetWith(nil, nil) {
		return
	}

	// Compute exact cycle membership (Tarjan SCC) and per-header natural loops
	// so nested loops never truncate an outer loop's backward DFS.
	inCycle := mir.ComputeCycleBlocks(p.orig)
	loopBodies := make(map[int][]bool)
	loopLatches := make(map[int][]int)
	inNatLoop := make([]bool, p.nBlks)
	for _, bi := range reachRPO {
		for _, s := range p.orig.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < p.nBlks && inReach[si] && blockDominates(idom, si, bi) {
				loopLatches[si] = append(loopLatches[si], bi)
				body := loopBodies[si]
				if body == nil {
					body = make([]bool, p.nBlks)
					loopBodies[si] = body
				}
				body[si] = true
				inNatLoop[si] = true
				if !body[bi] {
					body[bi] = true
					inNatLoop[bi] = true
					lwl := []int{bi}
					for len(lwl) > 0 {
						cur := lwl[len(lwl)-1]
						lwl = lwl[:len(lwl)-1]
						for _, pred := range p.orig.Blocks[cur].Preds {
							pi := int(pred)
							if pi >= 0 && pi < p.nBlks && inReach[pi] && !body[pi] {
								body[pi] = true
								inNatLoop[pi] = true
								lwl = append(lwl, pi)
							}
						}
					}
				}
			}
		}
	}
	// Outermost natural loop header for each block (reachRPO visits dominating
	// outer headers strictly before inner headers).
	outermostHdr := make([]int, p.nBlks)
	for i := range outermostHdr {
		outermostHdr[i] = -1
	}
	for _, hdr := range reachRPO {
		body := loopBodies[hdr]
		if body == nil {
			continue
		}
		for _, bi := range reachRPO {
			if body[bi] && outermostHdr[bi] < 0 {
				outermostHdr[bi] = hdr
			}
		}
	}

	// Precompute which natural loops have an active-safepoint-free hot path
	// (either a safepoint-free backedge to a latch, or a safepoint-free exit
	// reaching a fast-path return). Inside such loops, any safepoint in a
	// non-latch-dominating side block (e.g. cold preemption slow path, `if grown`
	// in maps.(*Iter).Next, or cold slice-grow fallback) stays lazy inside the
	// cold side block so the hot loop pays ZERO TLS / GC shadow-frame overhead
	// (exact parity with backend/llvm/cshim_gc_precise.cpp:1689).
	bbHasAnyActiveSP := make([]bool, p.nBlks)
	for _, bi := range reachRPO {
		for _, vid := range p.orig.Blocks[bi].Values {
			if p.activeSPSet[vid] {
				bbHasAnyActiveSP[bi] = true
				break
			}
		}
	}
	// Blocks from which a TermReturn is reachable without crossing any active SP.
	canReachFastRet := make([]bool, p.nBlks)
	for changed := true; changed; {
		changed = false
		for idx := len(reachRPO) - 1; idx >= 0; idx-- {
			bi := reachRPO[idx]
			if canReachFastRet[bi] || bbHasAnyActiveSP[bi] {
				continue
			}
			if p.orig.Blocks[bi].Term == mir.TermReturn {
				canReachFastRet[bi] = true
				changed = true
				continue
			}
			for _, s := range p.orig.Blocks[bi].Succs {
				si := int(s)
				if si >= 0 && si < p.nBlks && inReach[si] && canReachFastRet[si] {
					canReachFastRet[bi] = true
					changed = true
					break
				}
			}
		}
	}
	loopHasSPFreePath := make(map[int]bool, len(loopBodies))
	for _, hdr := range reachRPO {
		body := loopBodies[hdr]
		if body == nil || bbHasAnyActiveSP[hdr] {
			continue
		}
		latchSet := make(map[int]bool, len(loopLatches[hdr]))
		for _, lt := range loopLatches[hdr] {
			latchSet[lt] = true
		}
		vis := make([]bool, p.nBlks)
		vis[hdr] = true
		wl := []int{hdr}
		found := false
		for len(wl) > 0 && !found {
			cur := wl[len(wl)-1]
			wl = wl[:len(wl)-1]
			if latchSet[cur] || (cur != hdr && canReachFastRet[cur]) {
				found = true
				break
			}
			for _, s := range p.orig.Blocks[cur].Succs {
				si := int(s)
				if si >= 0 && si < p.nBlks && body[si] && inReach[si] && !bbHasAnyActiveSP[si] && !vis[si] {
					vis[si] = true
					wl = append(wl, si)
				}
			}
		}
		loopHasSPFreePath[hdr] = found
	}

	isColdLoopSideSP := func(sp mir.ValueID, sb int) bool {
		if sb < 0 || sb >= p.nBlks || !inNatLoop[sb] {
			return false
		}
		v := &p.orig.Values[sp]
		isPreemptSym := (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) &&
			(v.AuxSym == "__llgo2_gc_safepoint" || v.AuxSym == "__llgo2_yield")
		for _, hdr := range reachRPO {
			body := loopBodies[hdr]
			if body == nil || !body[sb] {
				continue
			}
			for _, latch := range loopLatches[hdr] {
				if blockDominates(idom, sb, latch) {
					return false
				}
			}
			if !isPreemptSym && !loopHasSPFreePath[hdr] {
				return false
			}
		}
		return true
	}

	mayIn := make([]bool, p.nBlks)
	mayOut := make([]bool, p.nBlks)
	mustIn := make([]bool, p.nBlks)
	mustOut := make([]bool, p.nBlks)
	bbHasSP := make([]bool, p.nBlks)
	hoistBlk := make([]bool, p.nBlks)
	hoistEdge := make(map[hoistPushEdge]bool)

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
						edgePushed := hoistEdge[hoistPushEdge{from: pi, to: bi}]
						if mayOut[pi] || edgePushed {
							mi = true
						}
						if !(mustOut[pi] || edgePushed) {
							mui = false
						}
					}
					if !anyPred {
						mui = false
					}
				}
				mo := mi || bbHasSP[bi] || hoistBlk[bi]
				muo := mui || bbHasSP[bi] || hoistBlk[bi]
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

	// Hoist lazy pushes for active safepoints inside hot loops out to the
	// outermost loop's preheader (block or preheader edge) or closest non-loop
	// dominator, falling back to eager entry push when the loop is entered
	// directly from block 0. This eliminates per-iteration `cmp prev, #1; b.ne`
	// branches inside hot loops (e.g. closure/interface dispatch loops) while
	// preserving zero-cost shrink-wrapping for guarded loops and cold branches.
	forceEagerEntry := false
	for _, sb := range reachRPO {
		if !inCycle[sb] && !inNatLoop[sb] {
			continue
		}
		if mustIn[sb] {
			continue
		}
		curMust := false
		for _, vid := range p.orig.Blocks[sb].Values {
			if !p.activeSPSet[vid] {
				continue
			}
			if !curMust && !isColdLoopSideSP(vid, sb) {
				if hdr := outermostHdr[sb]; hdr >= 0 {
					if hdr == 0 {
						// Block 0 itself is a loop header: never emit eager entry push inside it.
						break
					}
					var nonLoopPreds []int
					seenPred := make(map[int]bool, 4)
					for _, pred := range p.orig.Blocks[hdr].Preds {
						pi := int(pred)
						if pi < 0 || pi >= p.nBlks || !inReach[pi] || loopBodies[hdr][pi] || seenPred[pi] {
							continue
						}
						seenPred[pi] = true
						nonLoopPreds = append(nonLoopPreds, pi)
					}
					if len(nonLoopPreds) == 1 && !inCycle[nonLoopPreds[0]] {
						predBB := nonLoopPreds[0]
						pb := &p.orig.Blocks[predBB]
						if predBB != 0 && pb.Term == mir.TermJump && len(pb.Succs) == 1 {
							hoistBlk[predBB] = true
						} else if pb.Term == mir.TermBranch && len(pb.Succs) == 2 && pb.Succs[0] != pb.Succs[1] {
							hoistEdge[hoistPushEdge{from: predBB, to: hdr}] = true
						} else if predBB == 0 {
							forceEagerEntry = true
						} else {
							hoistBlk[predBB] = true
						}
					} else {
						cur := idom[hdr]
						for cur > 0 && inCycle[cur] {
							cur = idom[cur]
						}
						if cur <= 0 {
							forceEagerEntry = true
						} else {
							hoistBlk[cur] = true
						}
					}
				} else if !inCycle[0] {
					cur := idom[sb]
					for cur > 0 && inCycle[cur] {
						cur = idom[cur]
					}
					if cur <= 0 {
						forceEagerEntry = true
					} else {
						hoistBlk[cur] = true
					}
				}
				break
			}
			curMust = true
		}
		if forceEagerEntry {
			return
		}
	}

	hasAnyHoist := len(hoistEdge) > 0
	if !hasAnyHoist {
		for _, bi := range reachRPO {
			if hoistBlk[bi] {
				hasAnyHoist = true
				break
			}
		}
	}
	if hasAnyHoist {
		if !hasFastPathRetWith(hoistBlk, hoistEdge) {
			return
		}
		runPushDataflow()
		pruned := false
		for _, bi := range reachRPO {
			if hoistBlk[bi] && (mustIn[bi] || bbHasSP[bi]) {
				hoistBlk[bi] = false
				pruned = true
			}
		}
		for e := range hoistEdge {
			if mustOut[e.from] {
				delete(hoistEdge, e)
				pruned = true
			}
		}
		if pruned {
			runPushDataflow()
			hasAnyHoist = len(hoistEdge) > 0
			if !hasAnyHoist {
				for _, bi := range reachRPO {
					if hoistBlk[bi] {
						hasAnyHoist = true
						break
					}
				}
			}
		}
	}

	// Small functions with <= 4 cold non-loop safepoints (not in block 0, and
	// no hoisted loop pushes) can use per-site scopedPushPop with zero entry
	// sentinel store, zero .gc.tls.lazy slot, and zero exit check.
	anySPInLoop := false
	allSmallAcyclicEligible := !bbHasSP[0] && !hasAnyHoist && len(p.activeSPSet) <= 4
	for sp := range p.activeSPSet {
		if sb := p.blkOf[sp]; sb >= 0 && sb < p.nBlks && (inCycle[sb] || inNatLoop[sb]) {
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
		// zero active SPs or hoisted pushes reachable after BB, not in loop, not noreturn throw).
		futIn := make([]bool, p.nBlks)
		futOut := make([]bool, p.nBlks)
		for changed := true; changed; {
			changed = false
			for idx := len(reachRPO) - 1; idx >= 0; idx-- {
				bi := reachRPO[idx]
				fo := false
				for _, s := range p.orig.Blocks[bi].Succs {
					si := int(s)
					if si >= 0 && si < p.nBlks && inReach[si] && (futIn[si] || hoistEdge[hoistPushEdge{from: bi, to: si}]) {
						fo = true
						break
					}
				}
				fi := fo || bbHasSP[bi] || hoistBlk[bi]
				if fo != futOut[bi] || fi != futIn[bi] {
					futOut[bi] = fo
					futIn[bi] = fi
					changed = true
				}
			}
		}
		for _, bi := range reachRPO {
			if mayIn[bi] || !bbHasSP[bi] || hoistBlk[bi] || futOut[bi] || inCycle[bi] || inNatLoop[bi] {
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

	// Count lazy push sites & record per-site, hoisted, and per-return push states.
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
		if hoistBlk[bi] {
			if !curMust {
				p.hoistPushAtEnd[bi] = lazySiteInfo{mayPushed: curMay, mustPushed: curMust}
				lazySites++
			}
			curMay = true
			curMust = true
		}
		if p.orig.Blocks[bi].Term == mir.TermReturn {
			p.retLazyInfo[bi] = lazySiteInfo{mayPushed: curMay, mustPushed: curMust}
		}
	}
	for e := range hoistEdge {
		if !mustOut[e.from] {
			p.hoistPushOnEdge[e] = lazySiteInfo{mayPushed: mayOut[e.from], mustPushed: mustOut[e.from]}
			lazySites++
		}
	}

	if lazySites >= 1 && lazySites <= 32 {
		// Never leave a per-iteration conditional lazy-push check inside a hot
		// loop (unless block 0 itself is a cycle header or the only site is a
		// cold preempt slow-path call).
		anyHotLoopCheck := false
		if !inCycle[0] {
			for sp, info := range p.lazyPushAt {
				if !info.mayPushed {
					continue
				}
				sb := p.blkOf[sp]
				if sb >= 0 && sb < p.nBlks && (inCycle[sb] || inNatLoop[sb]) && !isColdLoopSideSP(sp, sb) {
					anyHotLoopCheck = true
					break
				}
			}
		}
		// Avoid sentinel-check overhead inside hot multi-safepoint loops.
		anyMayPInCycle := anyHotLoopCheck
		if !anyMayPInCycle && p.K > 4 && len(p.activeSPSet) >= 6 {
			for sp, info := range p.lazyPushAt {
				if !info.mayPushed {
					continue
				}
				startBB := p.blkOf[sp]
				if startBB >= 0 && startBB < p.nBlks && inCycle[startBB] && !isColdLoopSideSP(sp, startBB) {
					anyMayPInCycle = true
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
		for k := range p.hoistPushAtEnd {
			delete(p.hoistPushAtEnd, k)
		}
		for k := range p.hoistPushOnEdge {
			delete(p.hoistPushOnEdge, k)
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
			for _, info := range p.hoistPushAtEnd {
				if info.mayPushed {
					p.lazyNeedsSentinel = true
					break
				}
			}
		}
		if !p.lazyNeedsSentinel {
			for _, info := range p.hoistPushOnEdge {
				if info.mayPushed {
					p.lazyNeedsSentinel = true
					break
				}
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

		// Hoist provably loop-invariant sinkLazyStores root stores out of
		// natural loops into their unique preheader (or split preheader edge)
		// whenever the shadow frame is guaranteed pushed on entry and the slot
		// is never overwritten or nulled inside the loop body.
		if p.sinkLazyStores && p.K > 0 && !inCycle[0] && len(loopBodies) > 0 {
			hdrs := make([]int, 0, len(loopBodies))
			for hdr := range loopBodies {
				if hdr != 0 {
					hdrs = append(hdrs, hdr)
				}
			}
			sort.Ints(hdrs)
			usedPreEndSlot := make(map[int]map[int]rootKey)
			usedPreEdgeSlot := make(map[hoistPushEdge]map[int]rootKey)
			for _, hdr := range hdrs {
				body := loopBodies[hdr]
				var nonLoopPreds []int
				seenPred := make(map[int]bool, 4)
				for _, pred := range p.orig.Blocks[hdr].Preds {
					pi := int(pred)
					if pi < 0 || pi >= p.nBlks || !inReach[pi] || body[pi] || seenPred[pi] {
						continue
					}
					seenPred[pi] = true
					nonLoopPreds = append(nonLoopPreds, pi)
				}
				if len(nonLoopPreds) != 1 || inCycle[nonLoopPreds[0]] {
					continue
				}
				pre := nonLoopPreds[0]
				edge := hoistPushEdge{from: pre, to: hdr}
				_, hasEdgePush := p.hoistPushOnEdge[edge]
				_, hasEndPush := p.hoistPushAtEnd[pre]
				useEdge := false
				if hasEdgePush {
					useEdge = true
				} else if !hasEndPush {
					pb := &p.orig.Blocks[pre]
					if !mustOut[pre] || pb.Term != mir.TermJump || len(pb.Succs) != 1 {
						continue
					}
				}

				var bodySPs []mir.ValueID
				unsafeBody := false
				for bi, inBody := range body {
					if !inBody || !inReach[bi] {
						continue
					}
					for _, vid := range p.orig.Blocks[bi].Values {
						if !p.activeSPSet[vid] {
							continue
						}
						if p.scopedPushPop[vid] {
							unsafeBody = true
							break
						}
						if _, hasLazy := p.lazyPushAt[vid]; hasLazy {
							unsafeBody = true
							break
						}
						bodySPs = append(bodySPs, vid)
					}
					if unsafeBody {
						break
					}
				}
				if unsafeBody || len(bodySPs) == 0 {
					continue
				}

				slotCand := make(map[int]coloredExtract)
				slotBad := make(map[int]bool)
				for _, sp := range bodySPs {
					for _, ex := range p.liveExtsBySP[sp] {
						if slotBad[ex.slotIdx] {
							continue
						}
						if prev, exists := slotCand[ex.slotIdx]; exists {
							if prev.origVid != ex.origVid || formatFieldPath(prev.path) != formatFieldPath(ex.path) {
								slotBad[ex.slotIdx] = true
							}
						} else {
							slotCand[ex.slotIdx] = ex
						}
					}
				}
				for slotIdx, ex := range slotCand {
					if slotBad[slotIdx] {
						continue
					}
					defBB := p.blkOf[ex.origVid]
					if defBB < 0 || (defBB != pre && !blockDominates(idom, defBB, pre)) {
						slotBad[slotIdx] = true
						continue
					}
					for _, sp := range bodySPs {
						lc := p.liveColorsBySP[sp]
						if len(lc) <= (slotIdx>>6) || (lc[slotIdx>>6]&(uint64(1)<<uint(slotIdx&63))) == 0 {
							slotBad[slotIdx] = true
							break
						}
					}
				}

				var hoistSlots []int
				for slotIdx := range slotCand {
					if !slotBad[slotIdx] {
						hoistSlots = append(hoistSlots, slotIdx)
					}
				}
				if len(hoistSlots) == 0 {
					continue
				}
				sort.Ints(hoistSlots)
				for _, slotIdx := range hoistSlots {
					ex := slotCand[slotIdx]
					rk := rootKey{vid: ex.origVid, path: formatFieldPath(ex.path)}
					if useEdge {
						if usedPreEdgeSlot[edge] == nil {
							usedPreEdgeSlot[edge] = make(map[int]rootKey)
						}
						if prevRK, conflict := usedPreEdgeSlot[edge][slotIdx]; conflict {
							if prevRK != rk {
								continue
							}
						} else {
							usedPreEdgeSlot[edge][slotIdx] = rk
							p.hoistStoresOnEdge[edge] = append(p.hoistStoresOnEdge[edge], ex)
						}
					} else {
						if usedPreEndSlot[pre] == nil {
							usedPreEndSlot[pre] = make(map[int]rootKey)
						}
						if prevRK, conflict := usedPreEndSlot[pre][slotIdx]; conflict {
							if prevRK != rk {
								continue
							}
						} else {
							usedPreEndSlot[pre][slotIdx] = rk
							p.hoistStoresAtEnd[pre] = append(p.hoistStoresAtEnd[pre], ex)
						}
					}
					for _, sp := range bodySPs {
						if p.skipLazyStoreAtSP[sp] == nil {
							p.skipLazyStoreAtSP[sp] = make(map[int]bool)
						}
						p.skipLazyStoreAtSP[sp][slotIdx] = true
					}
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

	// Under sinkLazyStores, non-scoped active safepoints dirty liveColorsBySP[sp],
	// and hoisted preheader/edge stores dirty their hoisted slots so post-loop
	// safepoints still null them when dead (zero false retention).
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
							if len(p.hoistStoresOnEdge) > 0 {
								for _, ex := range p.hoistStoresOnEdge[hoistPushEdge{from: int(pred), to: bi}] {
									if (ex.slotIdx >> 6) == w {
										inW |= uint64(1) << uint(ex.slotIdx&63)
									}
								}
							}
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
			for _, ex := range p.hoistStoresAtEnd[bi] {
				cur[ex.slotIdx>>6] |= uint64(1) << uint(ex.slotIdx&63)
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
