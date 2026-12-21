package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type sunkZeroAlloc struct {
	slot int32
	size int64
}

type allocZeroKind uint8

const (
	azSkip   allocZeroKind = iota // No zero-init needed (FlagNoZeroInit, .coro.ret*, dead, or full overwrite)
	azEntry                       // Zero-init in bb0 prefix (GC range root, EH/defer metadata, or LCA == 0)
	azSunk                        // Zero-init sunk to target MIR block (start of mirEntryBB[targetBlk])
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
//   - If the target block unconditionally overwrites all bytes [0, sz) of the
//     slot before any read, call, or address escape, the zero-init is elided.
func (fe *funcEmitter) planAllocZeroInits(allocSizes map[mir.ValueID]int64) map[mir.ValueID]allocZeroPlan {
	fn := fe.fn
	nBlks := len(fn.Blocks)
	nVals := len(fn.Values)
	plans := make(map[mir.ValueID]allocZeroPlan, len(allocSizes))
	if len(allocSizes) == 0 || nBlks == 0 {
		return plans
	}

	// 1. Identify GC-traced range allocas and EH-unwind-referenced allocas.
	gcFrameDerived := make(map[mir.ValueID]bool)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
			gcFrameDerived[mir.ValueID(i)] = true
		}
	}
	if len(gcFrameDerived) > 0 {
		for changed := true; changed; {
			changed = false
			for _, bi := range fe.rpoOrder {
				for _, vid := range fn.Blocks[bi].Values {
					if gcFrameDerived[vid] {
						continue
					}
					v := &fn.Values[vid]
					switch v.Op {
					case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpUnsafeAdd, mir.OpConvert:
						args := fn.ValueArgs(vid)
						if len(args) >= 1 && gcFrameDerived[args[0]] {
							gcFrameDerived[vid] = true
							changed = true
						}
					}
				}
			}
		}
	}

	// Map any pointer-derived value back to its root OpAlloc (if any).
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
			if v.Op == mir.OpStore && scanN >= 2 && gcFrameDerived[args[0]] {
				if int(args[1]) < nVals {
					if ra := rootAlloc[args[1]]; ra != mir.NoValue {
						gcRangeAllocs[ra] = true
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

		// If target unconditionally overwrites every byte [0, sz) before any
		// read, call, or address escape, elide zero-init completely!
		if fe.isAllocFullyOverwrittenInBlock(vid, sz, target) {
			plans[vid] = allocZeroPlan{kind: azSkip}
			continue
		}
		if target == 0 {
			plans[vid] = allocZeroPlan{kind: azEntry, targetBlk: 0}
		} else {
			plans[vid] = allocZeroPlan{kind: azSunk, targetBlk: target}
		}
	}
	return plans
}

// isAllocFullyOverwrittenInBlock checks whether block blkIdx unconditionally
// writes every byte in [0, allocSize) of allocVid before any load, call,
// non-constant offset access, or address escape.
func (fe *funcEmitter) isAllocFullyOverwrittenInBlock(allocVid mir.ValueID, allocSize int64, blkIdx int) bool {
	if allocSize <= 0 || blkIdx < 0 || blkIdx >= len(fe.fn.Blocks) {
		return false
	}
	fn := fe.fn
	b := &fn.Blocks[blkIdx]
	derivedOff := map[mir.ValueID]int64{allocVid: 0}
	// Resolve constant byte offset of any value derived from allocVid (even if the
	// OpFieldAddr/OpPtrIndex/OpConvert lives in a dominating block outside blkIdx).
	var resolveOffset func(id mir.ValueID, depth int) (int64, bool)
	resolveOffset = func(id mir.ValueID, depth int) (int64, bool) {
		if off, ok := derivedOff[id]; ok {
			return off, true
		}
		if depth > 16 || int(id) >= len(fn.Values) {
			return 0, false
		}
		dv := &fn.Values[id]
		dargs := fn.ValueArgs(id)
		switch dv.Op {
		case mir.OpFieldAddr:
			if len(dargs) >= 1 {
				if baseOff, ok := resolveOffset(dargs[0], depth+1); ok {
					fi := fe.e.flatOf(dv.Type)
					idx := int(dv.AuxInt)
					if idx >= 0 && idx < len(fi.FieldOff) {
						off := baseOff + fi.FieldOff[idx]
						derivedOff[id] = off
						return off, true
					}
					if dv.Type != 0 && int(dv.Type) < len(fe.e.unit.Types) {
						td := &fe.e.unit.Types[dv.Type]
						if td.Kind == hir.TypeArray && td.Elem != 0 {
							off := baseOff + int64(idx)*fe.e.flatOf(td.Elem).Size
							derivedOff[id] = off
							return off, true
						}
					}
				}
			}
		case mir.OpPtrIndex:
			if len(dargs) >= 2 && int(dargs[1]) < len(fn.Values) &&
				fn.Values[dargs[1]].Op == mir.OpConstInt && fn.Values[dargs[1]].AuxInt >= 0 {
				if baseOff, ok := resolveOffset(dargs[0], depth+1); ok {
					var stride int64 = 1
					if dv.AuxInt != 1 && dv.AuxInt != 2 {
						if sz := fe.e.flatOf(dv.Type).Size; sz > 0 {
							stride = sz
						}
					}
					off := baseOff + fn.Values[dargs[1]].AuxInt*stride
					derivedOff[id] = off
					return off, true
				}
			}
		case mir.OpConvert:
			if len(dargs) >= 1 {
				td := fe.typeDesc(dv.Type)
				if td != nil && (td.Kind == hir.TypePointer || td.Kind == hir.TypeUnsafePtr) {
					if baseOff, ok := resolveOffset(dargs[0], depth+1); ok {
						derivedOff[id] = baseOff
						return baseOff, true
					}
				}
			}
		}
		return 0, false
	}
	isDerivedFromAlloc := func(id mir.ValueID) bool {
		if _, ok := derivedOff[id]; ok {
			return true
		}
		cur := id
		for step := 0; step < 16 && int(cur) < len(fn.Values); step++ {
			if cur == allocVid {
				return true
			}
			cv := &fn.Values[cur]
			cargs := fn.ValueArgs(cur)
			switch cv.Op {
			case mir.OpFieldAddr, mir.OpPtrIndex, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpConvert:
				if len(cargs) >= 1 && cargs[0] != cur {
					cur = cargs[0]
					continue
				}
			}
			break
		}
		return false
	}

	var covered uint64
	var fullMask uint64
	if allocSize <= 64 {
		if allocSize == 64 {
			fullMask = ^uint64(0)
		} else {
			fullMask = (uint64(1) << uint(allocSize)) - 1
		}
	}
	markRange := func(off, n int64) bool {
		if n <= 0 || off < 0 {
			return false
		}
		if allocSize > 64 {
			return off == 0 && n >= allocSize
		}
		end := off + n
		if end > allocSize {
			end = allocSize
		}
		if off >= end {
			return false
		}
		width := end - off
		var mask uint64
		if width >= 64 {
			mask = ^uint64(0)
		} else {
			mask = ((uint64(1) << uint(width)) - 1) << uint(off)
		}
		covered |= mask
		return covered == fullMask
	}

	ptrSize := fe.e.tp.ptrSize
	for _, vid := range b.Values {
		v := &fn.Values[vid]
		if vid == allocVid || v.Op == mir.OpPhi {
			continue
		}
		args := fn.ValueArgs(vid)
		scanN := len(args)
		if v.Op.RequiresMem() && scanN > 0 {
			scanN--
		}

		// Track constant-offset derived pointers inside blkIdx.
		switch v.Op {
		case mir.OpFieldAddr:
			if scanN >= 1 {
				if baseOff, ok := derivedOff[args[0]]; ok {
					fi := fe.e.flatOf(v.Type)
					idx := int(v.AuxInt)
					var fOff int64
					valid := false
					if idx >= 0 && idx < len(fi.FieldOff) {
						fOff = fi.FieldOff[idx]
						valid = true
					} else if v.Type != 0 && int(v.Type) < len(fe.e.unit.Types) {
						td := &fe.e.unit.Types[v.Type]
						if td.Kind == hir.TypeArray && td.Elem != 0 {
							fOff = int64(idx) * fe.e.flatOf(td.Elem).Size
							valid = true
						}
					}
					if !valid {
						return false
					}
					derivedOff[vid] = baseOff + fOff
					continue
				}
			}
		case mir.OpPtrIndex:
			if scanN >= 2 {
				if baseOff, ok := derivedOff[args[0]]; ok {
					if int(args[1]) < len(fn.Values) && fn.Values[args[1]].Op == mir.OpConstInt && fn.Values[args[1]].AuxInt >= 0 {
						var stride int64 = 1
						if v.AuxInt != 1 && v.AuxInt != 2 {
							if sz := fe.e.flatOf(v.Type).Size; sz > 0 {
								stride = sz
							}
						}
						derivedOff[vid] = baseOff + fn.Values[args[1]].AuxInt*stride
						continue
					}
					return false
				}
			}
		case mir.OpConvert:
			if scanN >= 1 {
				if baseOff, ok := derivedOff[args[0]]; ok {
					td := fe.typeDesc(v.Type)
					if td != nil && (td.Kind == hir.TypePointer || td.Kind == hir.TypeUnsafePtr) {
						derivedOff[vid] = baseOff
						continue
					}
					return false
				}
			}
		case mir.OpStore, mir.OpWriteBarrier:
			if scanN >= 2 {
				// Pointer escaping as stored value?
				if isDerivedFromAlloc(args[1]) {
					return false
				}
				if off, ok := resolveOffset(args[0], 0); ok {
					valTid := fn.Values[args[1]].Type
					valFi := fe.e.flatOf(valTid)
					kind := fe.repKindForType(valTid, valFi)
					switch kind {
					case valNone:
						continue
					case valScalar:
						storeSz := tyByteSize(valFi.Leaves[0].Ty, ptrSize)
						if args[0] == allocVid && fn.Values[allocVid].Type != 0 {
							allocFi := fe.e.flatOf(fn.Values[allocVid].Type)
							if !allocFi.IsAgg && len(allocFi.Leaves) == 1 {
								storeSz = tyByteSize(allocFi.Leaves[0].Ty, ptrSize)
							}
						}
						if markRange(off, storeSz) {
							return true
						}
					case valTuple:
						for _, lf := range valFi.Leaves {
							if markRange(off+lf.Offset, tyByteSize(lf.Ty, ptrSize)) {
								return true
							}
						}
					case valMem:
						// emitStoreToPtr emits IntrinMemcpy of valFi.Size bytes (covers all bytes including padding).
						if markRange(off, valFi.Size) {
							return true
						}
					}
					continue
				}
			}
		case mir.OpIntrinsic:
			if v.AuxInt == -1 && scanN >= 1 {
				if off, ok := resolveOffset(args[0], 0); ok {
					switch v.AuxSym {
					case "llgo2.memcpy", "llgo2.memmove":
						if scanN >= 3 {
							if isDerivedFromAlloc(args[1]) {
								return false
							}
							if int(args[2]) < len(fn.Values) && fn.Values[args[2]].Op == mir.OpConstInt {
								if markRange(off, fn.Values[args[2]].AuxInt) {
									return true
								}
								continue
							}
						}
						return false
					case "llgo2.memzero":
						if scanN >= 2 && int(args[1]) < len(fn.Values) && fn.Values[args[1]].Op == mir.OpConstInt {
							if markRange(off, fn.Values[args[1]].AuxInt) {
								return true
							}
							continue
						}
						return false
					case "llgo2.store_zero64":
						if markRange(off, 8) {
							return true
						}
						continue
					case "llgo2.store_zero128":
						if markRange(off, 16) {
							return true
						}
						continue
					}
					return false
				}
			}
		}

		// Any other instruction referencing a derived pointer stops elision.
		for k := 0; k < scanN; k++ {
			if isDerivedFromAlloc(args[k]) {
				return false
			}
		}
	}
	return false
}
