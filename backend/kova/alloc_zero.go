package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/mir"
)

type sunkZeroAlloc struct {
	slot int32
	size int64
}

type allocZeroKind uint8

const (
	azSkip  allocZeroKind = iota // No zero-init needed (FlagNoZeroInit, .coro.ret*, dead, or full overwrite)
	azEntry                      // Zero-init in bb0 prefix (GC range root, EH/defer metadata, or LCA == 0)
	azSunk                       // Zero-init sunk to target MIR block (start of mirEntryBB[targetBlk])
)

type allocZeroPlan struct {
	kind      allocZeroKind
	targetBlk int
}

// planAllocZeroInits computes loop-safe, GC-safe placement for every OpAlloc's
// zero initialization (L5):
//   - `.coro.ret*` slots and dead allocas skip zero-init completely.
//   - GC-rooted range allocas (referenced by `.gc.frame` or `__llgo2_gc_push*`)
//     and EH/defer metadata stay zero-initialized in bb0 prefix so every
//     safepoint/unwind path sees deterministic zeroed pointer words.
//   - All other allocas sink their zero-init from bb0 to the dominator-tree
//     LCA of their reachable uses (walked out of any natural loop not
//     containing the OpAlloc's own block and out of absorbable switch-chain
//     dispatch blocks so O(1) jump tables stay intact).
//
// Full-overwrite zero-init elision (`isAllocFullyOverwrittenInBlock`) was
// retired once superseded by Kova K-3 SROA + per-chunk cross-block DSE
// (`slot_dse.taut` + `slot_dse_chunks.taut`).
func (fe *funcEmitter) planAllocZeroInits(allocSizes map[mir.ValueID]int64) map[mir.ValueID]allocZeroPlan {
	fn := fe.fn
	nBlks := len(fn.Blocks)
	nVals := len(fn.Values)
	plans := make(map[mir.ValueID]allocZeroPlan, len(allocSizes))
	if len(allocSizes) == 0 || nBlks == 0 {
		return plans
	}

	// 1. Map any pointer-derived value back to its root OpAlloc (covers both
	//    .gc.frame range-root stores and ordinary slot use tracking in one pass).
	rootAlloc := make([]mir.ValueID, nVals)
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc {
			rootAlloc[i] = mir.ValueID(i)
		}
	}
	for changed := true; changed; {
		changed = false
		for _, bi := range fe.rpoOrder {
			for _, vid := range fn.Blocks[bi].Values {
				if rootAlloc[vid] != mir.NoValue {
					continue
				}
				v := &fn.Values[vid]
				switch v.Op {
				case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpConvert:
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && int(args[0]) < nVals && rootAlloc[args[0]] != mir.NoValue {
						rootAlloc[vid] = rootAlloc[args[0]]
						changed = true
					}
				}
			}
		}
	}

	gcRangeAllocs := make(map[mir.ValueID]bool)
	usedInEHUnwind := make(map[mir.ValueID]bool)
	useBlocks := make(map[mir.ValueID][]int, len(allocSizes))
	addUseBlk := func(aVid mir.ValueID, bi int) {
		if aVid == mir.NoValue || bi < 0 || bi >= nBlks || !fe.reachable[bi] {
			return
		}
		ub := useBlocks[aVid]
		for _, prev := range ub {
			if prev == bi {
				return
			}
		}
		useBlocks[aVid] = append(ub, bi)
		if fe.hasDwarfEH && uint32(bi) == fe.ehUnwindBlk {
			usedInEHUnwind[aVid] = true
		}
	}

	for _, bi := range fe.rpoOrder {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			args := fn.ValueArgs(vid)
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for k, a := range args {
					if int(a) >= nVals {
						continue
					}
					if ra := rootAlloc[a]; ra != mir.NoValue {
						if k < len(b.Preds) {
							addUseBlk(ra, int(b.Preds[k]))
						} else {
							addUseBlk(ra, bi)
						}
					}
				}
				continue
			}
			scanN := len(args)
			if v.Op.RequiresMem() && scanN > 0 {
				scanN--
			}
			// Check for GC range-root registration into .gc.frame or __llgo2_gc_push*.
			if v.Op == mir.OpStore && scanN >= 2 && int(args[0]) < nVals {
				if dstRoot := rootAlloc[args[0]]; dstRoot != mir.NoValue && fn.Values[dstRoot].AuxSym == ".gc.frame" {
					if int(args[1]) < nVals {
						if ra := rootAlloc[args[1]]; ra != mir.NoValue {
							gcRangeAllocs[ra] = true
						}
					}
				}
			}
			if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && strings.HasPrefix(v.AuxSym, "__llgo2_gc_push") {
				for k := 0; k < scanN; k++ {
					if int(args[k]) < nVals {
						if ra := rootAlloc[args[k]]; ra != mir.NoValue && fn.Values[ra].AuxSym != ".gc.frame" {
							gcRangeAllocs[ra] = true
						}
					}
				}
			}
			// Pure pointer-derivation ops (`rootAlloc[vid] != NoValue`) only compute an
			// address from the bb0 OP_STACK_SLOT without reading/writing slot memory;
			// actual memory/escape uses of the derived pointer register the use block.
			if rootAlloc[vid] != mir.NoValue && v.Op != mir.OpAlloc {
				continue
			}
			for k := 0; k < scanN; k++ {
				if int(args[k]) < nVals {
					if ra := rootAlloc[args[k]]; ra != mir.NoValue {
						addUseBlk(ra, bi)
					}
				}
			}
		}
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			if ra := rootAlloc[b.Cond]; ra != mir.NoValue {
				addUseBlk(ra, bi)
			}
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			if ra := rootAlloc[b.RetVal]; ra != mir.NoValue {
				addUseBlk(ra, bi)
			}
		}
	}

	// 2. Compute immediate dominators (Cooper-Harvey-Kennedy) on fe.rpoOrder.
	rpoNum := make([]int, nBlks)
	for i := range rpoNum {
		rpoNum[i] = -1
	}
	for idx, bi := range fe.rpoOrder {
		rpoNum[bi] = idx
	}
	idom := make([]int, nBlks)
	for i := range idom {
		idom[i] = -1
	}
	idom[0] = 0
	intersect := func(a, b int) int {
		for a != b {
			for rpoNum[a] > rpoNum[b] {
				a = idom[a]
			}
			for rpoNum[b] > rpoNum[a] {
				b = idom[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for _, bi := range fe.rpoOrder {
			if bi == 0 {
				continue
			}
			newIdom := -1
			for _, p := range fn.Blocks[bi].Preds {
				pi := int(p)
				if pi < 0 || pi >= nBlks || idom[pi] == -1 {
					continue
				}
				if newIdom == -1 {
					newIdom = pi
				} else {
					newIdom = intersect(pi, newIdom)
				}
			}
			if fe.hasDwarfEH && uint32(bi) == fe.ehUnwindBlk && newIdom == -1 {
				newIdom = 0
			}
			if newIdom != -1 && idom[bi] != newIdom {
				idom[bi] = newIdom
				changed = true
			}
		}
	}
	dominates := func(a, b int) bool {
		if a == b {
			return true
		}
		if a < 0 || b < 0 || idom[b] == -1 {
			return false
		}
		cur := b
		for cur != 0 && cur != -1 {
			if cur == a {
				return true
			}
			next := idom[cur]
			if next == cur {
				break
			}
			cur = next
		}
		return cur == a
	}

	// 3. Compute natural loop membership per block (each loop identified by its header).
	loopHeadersOf := make([][]int, nBlks)
	addLoopHdr := func(bi, hdr int) {
		for _, h := range loopHeadersOf[bi] {
			if h == hdr {
				return
			}
		}
		loopHeadersOf[bi] = append(loopHeadersOf[bi], hdr)
	}
	for _, u := range fe.rpoOrder {
		for _, s := range fn.Blocks[u].Succs {
			h := int(s)
			if h < 0 || h >= nBlks || !fe.reachable[h] {
				continue
			}
			if dominates(h, u) {
				addLoopHdr(h, h)
				if u != h {
					wl := []int{u}
					seen := map[int]bool{h: true, u: true}
					addLoopHdr(u, h)
					for len(wl) > 0 {
						cur := wl[len(wl)-1]
						wl = wl[:len(wl)-1]
						for _, p := range fn.Blocks[cur].Preds {
							pi := int(p)
							if pi >= 0 && pi < nBlks && fe.reachable[pi] && !seen[pi] {
								seen[pi] = true
								addLoopHdr(pi, h)
								wl = append(wl, pi)
							}
						}
					}
				}
			}
		}
	}
	blockInLoopNotContaining := func(candBlk, defBlk int) bool {
		for _, hdr := range loopHeadersOf[candBlk] {
			inDef := false
			for _, dh := range loopHeadersOf[defBlk] {
				if dh == hdr {
					inDef = true
					break
				}
			}
			if !inDef {
				return true
			}
		}
		return false
	}

	// 4. Identify absorbable switch-chain intermediate blocks so we never sink a
	// zero-init into a block that tryEmitSwitchChain wants to fold away.
	usedOutside := fe.computeValUsedOutsideOwnBlock()
	isSwitchAbsorbCand := make([]bool, nBlks)
	for _, bi := range fe.rpoOrder {
		if bi == 0 {
			continue
		}
		b := &fn.Blocks[bi]
		if len(b.Preds) != 1 {
			continue
		}
		hasNonMemPhi := false
		for _, pvid := range b.Values {
			pv := &fn.Values[pvid]
			if pv.Op == mir.OpPhi && (pv.Flags&mir.FlagIsMem) == 0 {
				hasNonMemPhi = true
				break
			}
		}
		if hasNonMemPhi {
			continue
		}
		scrut, lPtr, _, _, _, ok := fe.matchEqIntBranch(bi)
		if !ok {
			continue
		}
		if fe.isPureSwitchChainBlock(bi, int(b.Preds[0]), usedOutside, lPtr, fn.Values[scrut].Type) {
			isSwitchAbsorbCand[bi] = true
		}
	}

	// 5. Plan each OpAlloc's zero-init placement.
	for vid, sz := range allocSizes {
		v := &fn.Values[vid]
		if (v.Flags&mir.FlagNoZeroInit) != 0 || strings.HasPrefix(v.AuxSym, ".coro.ret") || sz <= 0 {
			plans[vid] = allocZeroPlan{kind: azSkip}
			continue
		}
		ub := useBlocks[vid]
		if len(ub) == 0 {
			plans[vid] = allocZeroPlan{kind: azSkip}
			continue
		}
		if gcRangeAllocs[vid] || usedInEHUnwind[vid] ||
			v.AuxSym == ".eh.catch" || v.AuxSym == ".panic.frame" ||
			v.AuxSym == ".gc.frame" || strings.HasPrefix(v.AuxSym, ".defer") {
			plans[vid] = allocZeroPlan{kind: azEntry, targetBlk: 0}
			continue
		}
		// Compute dominator-tree LCA of all reachable use blocks.
		target := ub[0]
		for _, bIdx := range ub[1:] {
			if idom[bIdx] == -1 {
				target = 0
				break
			}
			target = intersect(target, bIdx)
		}
		// Never sink into a loop deeper than the OpAlloc's defining block,
		// nor into an absorbable switch-chain dispatch block.
		defBlk := int(v.Block)
		if defBlk < 0 || defBlk >= nBlks || !fe.reachable[defBlk] {
			defBlk = 0
		}
		for target != 0 && (blockInLoopNotContaining(target, defBlk) || isSwitchAbsorbCand[target]) {
			next := idom[target]
			if next < 0 || next == target {
				target = 0
				break
			}
			target = next
		}

		if target == 0 {
			plans[vid] = allocZeroPlan{kind: azEntry, targetBlk: 0}
		} else {
			plans[vid] = allocZeroPlan{kind: azSunk, targetBlk: target}
		}
	}
	return plans
}
