package pass

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// runProve performs bounds-check elimination (BCE) and nil-check elimination
// using full dominator-tree control-flow and SSA value facts:
//  1. Values produced by OpAlloc, OpHeapAlloc, OpGlobalAddr, or OpFieldAddr
//     are proven non-nil (FlagNonNil).
//  2. Inside any block dominated by `idx < len(base)`, `idx + K <= len(base)`,
//     `idx <= len(base) - K`, or `idx < N` where `base = make([]T, N)` (and
//     `base` is immutable / single-store) with non-negative `idx`,
//     OpSliceIndex / OpSliceElemAddr / OpSliceSub / OpSIMD(LoadSlice/StoreSlice)
//     are tagged FlagInBounds (including across proven `len(b) >= len(a)` guards).
//  3. Bitmask indices `idx = x & maskConst` (maskConst >= 0) indexing a slice
//     whose known constant length exceeds maskConst are proven FlagInBounds.
func runProve(fn *mir.Func, types []hir.TypeDesc, stats *Stats) {
	nb := len(fn.Blocks)
	nv := len(fn.Values)
	if nb == 0 || nv == 0 {
		return
	}

	// 1. Track store counts per OpAlloc slot (and whether its address escapes)
	// so we can propagate non-nil and slice-length facts across immutable slots.
	slotStoreCount := make(map[mir.ValueID]int)
	slotSingleVal := make(map[mir.ValueID]mir.ValueID)
	slotEscapesAddr := make(map[mir.ValueID]bool)
	for i := range fn.Values {
		v := &fn.Values[i]
		args := fn.ValueArgs(mir.ValueID(i))
		if v.Op == mir.OpStore {
			if len(args) >= 2 {
				slot := args[0]
				if int(slot) < nv && fn.Values[slot].Op == mir.OpAlloc {
					slotStoreCount[slot]++
					slotSingleVal[slot] = args[1]
				}
				// Value being stored (args[1]) might be the address of an OpAlloc.
				if int(args[1]) < nv && fn.Values[args[1]].Op == mir.OpAlloc {
					slotEscapesAddr[args[1]] = true
				}
			}
			continue
		}
		if v.Op == mir.OpLoad || (v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0) {
			continue
		}
		scanArgs := args
		if v.Op.RequiresMem() && len(scanArgs) > 0 {
			scanArgs = scanArgs[:len(scanArgs)-1]
		}
		for _, a := range scanArgs {
			if int(a) < nv && fn.Values[a].Op == mir.OpAlloc {
				slotEscapesAddr[a] = true
			}
		}
	}

	// Mark guaranteed non-nil pointers and elide redundant OpNilCheck.
	nonNil := make([]bool, nv)
	for i := range fn.Values {
		v := &fn.Values[i]
		switch v.Op {
		case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpFieldAddr, mir.OpSliceElemAddr:
			nonNil[i] = true
			v.Flags |= mir.FlagNonNil
		}
	}
	// Propagate non-nil through non-address-taken OpAlloc slots whose non-init stores
	// are ALL guaranteed non-nil and which are never loaded before being stored on any
	// path from block 0 (handles both single-store `.lhs.p` temps and reassigned
	// loop pointers like `in := &instructions[pc]; ... in = &instructions[pc]` whose
	// block-0 declaration emitted an implicit dead zero-init OpConstNil store).
	slotStores := make(map[mir.ValueID][]mir.ValueID)
	isDeadZeroInit := func(storeID mir.ValueID) bool {
		sv := &fn.Values[storeID]
		if sv.Op != mir.OpStore || sv.Block != 0 {
			return false
		}
		args := fn.ValueArgs(storeID)
		return len(args) >= 2 && int(args[1]) < nv && fn.Values[args[1]].Op == mir.OpConstNil
	}
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpStore {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 && int(args[0]) < nv && fn.Values[args[0]].Op == mir.OpAlloc && !slotEscapesAddr[args[0]] {
				if !isDeadZeroInit(mir.ValueID(i)) {
					slotStores[args[0]] = append(slotStores[args[0]], args[1])
				}
			}
		}
	}
	slotDefBeforeUse := func(slot mir.ValueID) bool {
		// DFS from block 0 along blocks that do NOT execute a real (non-zero-init)
		// store to `slot` before loading it. If any load of `slot` is reachable
		// before a real store to `slot`, return false.
		visited := make([]bool, nb)
		stack := []int{0}
		visited[0] = true
		for len(stack) > 0 {
			bi := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stored := false
			for _, vid := range fn.Blocks[bi].Values {
				v := &fn.Values[vid]
				if v.Op == mir.OpLoad {
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && args[0] == slot {
						return false // Load reachable before any real store!
					}
				} else if v.Op == mir.OpStore {
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && args[0] == slot && !isDeadZeroInit(vid) {
						stored = true
						break
					}
				}
			}
			if !stored {
				for _, succ := range fn.Blocks[bi].Succs {
					si := int(succ)
					if si >= 0 && si < nb && !visited[si] {
						visited[si] = true
						stack = append(stack, si)
					}
				}
			}
		}
		return true
	}
	slotGuaranteedNonNil := make(map[mir.ValueID]bool)
	for pass := 0; pass < 2; pass++ {
		changed := false
		for slot, vals := range slotStores {
			if slotGuaranteedNonNil[slot] || len(vals) == 0 {
				continue
			}
			allNN := true
			for _, sv := range vals {
				if int(sv) >= nv || !nonNil[sv] {
					allNN = false
					break
				}
			}
			if allNN && ((slotStoreCount[slot] == 1 && len(vals) == 1) || slotDefBeforeUse(slot)) {
				slotGuaranteedNonNil[slot] = true
				changed = true
			}
		}
		if !changed {
			break
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpLoad && !nonNil[i] {
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) >= 1 && slotGuaranteedNonNil[args[0]] {
					nonNil[i] = true
					v.Flags |= mir.FlagNonNil
				}
			}
		}
	}
	for b := range fn.Blocks {
		checkedInBlock := make(map[mir.ValueID]bool)
		for _, vid := range fn.Blocks[b].Values {
			v := &fn.Values[vid]
			if v.Op != mir.OpNilCheck {
				continue
			}
			args := fn.ValueArgs(vid)
			if len(args) == 0 {
				continue
			}
			p := args[0]
			if (int(p) < len(nonNil) && nonNil[p]) || checkedInBlock[p] {
				if v.Flags&mir.FlagNonNil == 0 {
					v.Flags |= mir.FlagNonNil
					stats.NilChecksElided++
				}
			} else {
				checkedInBlock[p] = true
			}
		}
	}
	isImmutableKey := func(k mir.ValueID) bool {
		if int(k) >= nv {
			return false
		}
		if fn.Values[k].Op != mir.OpAlloc {
			return true // SSA value (OpParam, OpSliceMake, etc.)
		}
		return slotStoreCount[k] <= 1
	}

	// Track known slice lengths from OpSliceMake(len, cap, mem):
	//   knownLenVal[sliceKey] = canonical length value (or OpConstInt)
	//   knownConstLen[sliceKey] = constant int64 length (>= 0)
	knownLenVal := make(map[mir.ValueID]mir.ValueID)
	knownConstLen := make(map[mir.ValueID]int64)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpSliceMake {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 1 {
				lk := canonicalSource(fn, args[0])
				knownLenVal[mir.ValueID(i)] = lk
				if int(args[0]) < nv && fn.Values[args[0]].Op == mir.OpConstInt && fn.Values[args[0]].AuxInt >= 0 {
					knownConstLen[mir.ValueID(i)] = fn.Values[args[0]].AuxInt
				}
			}
		}
	}
	for slot, cnt := range slotStoreCount {
		if cnt != 1 {
			continue
		}
		val := slotSingleVal[slot]
		if lk, ok := knownLenVal[val]; ok {
			knownLenVal[slot] = lk
		}
		if cl, ok := knownConstLen[val]; ok {
			knownConstLen[slot] = cl
		}
	}

	// Reverse index: length-value/const -> slice keys having that exact length.
	slicesByLenKey := make(map[mir.ValueID][]mir.ValueID)
	slicesByConstLen := make(map[int64][]mir.ValueID)
	for sk, lk := range knownLenVal {
		slicesByLenKey[lk] = append(slicesByLenKey[lk], sk)
	}
	for sk, cl := range knownConstLen {
		slicesByConstLen[cl] = append(slicesByConstLen[cl], sk)
	}

	// resolveLenSlice resolves `len(s)` or a single-store local `n := len(s)` to
	// the immutable slice key `s`.
	resolveLenSlice := func(id mir.ValueID) (mir.ValueID, bool) {
		if int(id) >= nv {
			return mir.NoValue, false
		}
		cur := id
		if fn.Values[cur].Op == mir.OpLoad {
			a := fn.ValueArgs(cur)
			if len(a) >= 1 && slotStoreCount[a[0]] == 1 {
				cur = slotSingleVal[a[0]]
			}
		}
		if int(cur) < nv && fn.Values[cur].Op == mir.OpStringLen {
			a := fn.ValueArgs(cur)
			if len(a) == 1 {
				bk := canonicalSource(fn, a[0])
				if isImmutableKey(bk) {
					return bk, true
				}
			}
		}
		return mir.NoValue, false
	}

	// decomposeIdxOffset splits `id` into `(idxKey, constOff)` where `constOff >= 0`
	// (handling both `idx` and `idx + C` / `C + idx`).
	decomposeIdxOffset := func(id mir.ValueID) (mir.ValueID, int64) {
		if int(id) >= nv {
			return id, 0
		}
		v := &fn.Values[id]
		if v.Op == mir.OpAdd {
			a := fn.ValueArgs(id)
			if len(a) == 2 {
				if int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt >= 0 {
					return canonicalSource(fn, a[0]), fn.Values[a[1]].AuxInt
				}
				if int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpConstInt && fn.Values[a[0]].AuxInt >= 0 {
					return canonicalSource(fn, a[1]), fn.Values[a[0]].AuxInt
				}
			}
		}
		return canonicalSource(fn, id), 0
	}

	// 2. Compute immediate dominators over fn.Blocks (Cooper-Harvey-Kennedy).
	idom := computeIDom(fn)

	nonNegSlots := findNonNegativeSlots(fn)

	type boundFact struct {
		idxKey   mir.ValueID // canonical value or local slot (>= 0)
		baseKey  mir.ValueID // canonical slice value or local slot
		headroom int64       // proven: idxKey + headroom <= len(baseKey) (headroom >= 1)
	}
	type lenGEFact struct {
		longerKey  mir.ValueID // proven: len(longerKey) >= len(shorterKey)
		shorterKey mir.ValueID
	}
	blockFacts := make([][]boundFact, nb)
	blockLenGE := make([][]lenGEFact, nb)

	addBoundFactsForLimit := func(targetBlk mir.BlockID, idxKey mir.ValueID, lim mir.ValueID, headroom int64) {
		if headroom <= 0 || int(lim) >= nv {
			return
		}
		if bk, ok := resolveLenSlice(lim); ok {
			blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{idxKey: idxKey, baseKey: bk, headroom: headroom})
			return
		}
		// Handle `len(s) - K` (overflow-safe because len(s) >= 0 and idx >= 0).
		if fn.Values[lim].Op == mir.OpSub {
			sa := fn.ValueArgs(lim)
			if len(sa) == 2 && int(sa[1]) < nv && fn.Values[sa[1]].Op == mir.OpConstInt && fn.Values[sa[1]].AuxInt >= 0 {
				k := fn.Values[sa[1]].AuxInt
				if bk, ok := resolveLenSlice(sa[0]); ok {
					blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{idxKey: idxKey, baseKey: bk, headroom: headroom + k})
					return
				}
			}
		}
		// Match `idx < N` against any immutable slice created with `make([]T, N)`!
		limKey := canonicalSource(fn, lim)
		for _, sk := range slicesByLenKey[limKey] {
			if isImmutableKey(sk) {
				blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{idxKey: idxKey, baseKey: sk, headroom: headroom})
			}
		}
		rv := &fn.Values[lim]
		if rv.Op == mir.OpConstInt && rv.AuxInt >= 0 {
			for _, sk := range slicesByConstLen[rv.AuxInt] {
				if isImmutableKey(sk) {
					blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{idxKey: idxKey, baseKey: sk, headroom: headroom})
				}
			}
		}
	}

	canAttachEdgeFact := func(src, dst mir.BlockID) bool {
		return int(dst) < nb && len(fn.Blocks[dst].Preds) == 1 && fn.Blocks[dst].Preds[0] == src
	}

	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if b.Term != mir.TermBranch || b.Cond == mir.NoValue || len(b.Succs) < 2 {
			continue
		}
		cv := &fn.Values[b.Cond]
		cargs := fn.ValueArgs(b.Cond)
		if len(cargs) != 2 {
			continue
		}
		trueSucc := b.Succs[0]
		falseSucc := b.Succs[1]

		// Cross-slice length relationship facts:
		//   - `if len(b) < len(a) { ... }`  => falseSucc knows len(b) >= len(a)
		//   - `if len(b) >= len(a) { ... }` => trueSucc knows len(b) >= len(a)
		//   - `if len(a) <= len(b) { ... }` => trueSucc knows len(b) >= len(a)
		//   - `if len(a) == len(b) { ... }` => trueSucc knows len(a) >= len(b) && len(b) >= len(a)
		//   - `if len(a) != len(b) { ... }` => falseSucc knows len(a) >= len(b) && len(b) >= len(a)
		if lb, okL := resolveLenSlice(cargs[0]); okL {
			if rb, okR := resolveLenSlice(cargs[1]); okR && lb != rb {
				switch cv.Op {
				case mir.OpCmpLt:
					if canAttachEdgeFact(b.ID, falseSucc) {
						blockLenGE[falseSucc] = append(blockLenGE[falseSucc], lenGEFact{longerKey: lb, shorterKey: rb})
					}
				case mir.OpCmpGt:
					if canAttachEdgeFact(b.ID, falseSucc) {
						blockLenGE[falseSucc] = append(blockLenGE[falseSucc], lenGEFact{longerKey: rb, shorterKey: lb})
					}
				case mir.OpCmpGeq:
					if canAttachEdgeFact(b.ID, trueSucc) {
						blockLenGE[trueSucc] = append(blockLenGE[trueSucc], lenGEFact{longerKey: lb, shorterKey: rb})
					}
				case mir.OpCmpLeq:
					if canAttachEdgeFact(b.ID, trueSucc) {
						blockLenGE[trueSucc] = append(blockLenGE[trueSucc], lenGEFact{longerKey: rb, shorterKey: lb})
					}
				case mir.OpCmpEq:
					if canAttachEdgeFact(b.ID, trueSucc) {
						blockLenGE[trueSucc] = append(blockLenGE[trueSucc],
							lenGEFact{longerKey: lb, shorterKey: rb},
							lenGEFact{longerKey: rb, shorterKey: lb},
						)
					}
				case mir.OpCmpNeq:
					if canAttachEdgeFact(b.ID, falseSucc) {
						blockLenGE[falseSucc] = append(blockLenGE[falseSucc],
							lenGEFact{longerKey: lb, shorterKey: rb},
							lenGEFact{longerKey: rb, shorterKey: lb},
						)
					}
				}
			}
		}

		// Index-vs-length bound facts (strict `<` / `>` and non-strict `<=` / `>=`).
		var lhs, rhs mir.ValueID
		var isStrict bool
		switch cv.Op {
		case mir.OpCmpLt:
			lhs, rhs, isStrict = cargs[0], cargs[1], true
		case mir.OpCmpGt:
			lhs, rhs, isStrict = cargs[1], cargs[0], true
		case mir.OpCmpLeq:
			lhs, rhs, isStrict = cargs[0], cargs[1], false
		case mir.OpCmpGeq:
			lhs, rhs, isStrict = cargs[1], cargs[0], false
		default:
			continue
		}
		if !canAttachEdgeFact(b.ID, trueSucc) {
			continue
		}
		idxKey, addOff := decomposeIdxOffset(lhs)
		if !nonNegSlots[idxKey] && !isNonNegativeConst(fn, lhs) {
			continue
		}
		// Reject huge constant offsets to guarantee `idx + addOff` cannot wrap signed int64.
		if addOff > 4096 {
			continue
		}
		headroom := addOff
		if isStrict {
			headroom++
		}
		if headroom <= 0 {
			// `idx <= len(s)` only proves `idx <= len(s)` (valid for s[idx:] with 0 headroom),
			// NOT `idx < len(s)`. Skip unless `rhs` is `len(s) - K` with K >= 1!
			if int(rhs) < nv && fn.Values[rhs].Op == mir.OpSub {
				sa := fn.ValueArgs(rhs)
				if len(sa) == 2 && int(sa[1]) < nv && fn.Values[sa[1]].Op == mir.OpConstInt && fn.Values[sa[1]].AuxInt > 0 {
					if bk, ok := resolveLenSlice(sa[0]); ok {
						blockFacts[trueSucc] = append(blockFacts[trueSucc], boundFact{idxKey: idxKey, baseKey: bk, headroom: fn.Values[sa[1]].AuxInt})
					}
				}
			}
			continue
		}
		addBoundFactsForLimit(trueSucc, idxKey, rhs, headroom)
	}

	// Helper: check if block `bi` is dominated by `idxKey + need <= len(baseKey)`
	// (either directly or transitively via `len(baseKey) >= len(other)`).
	isProvenHeadroom := func(bi int, baseKey, idxKey mir.ValueID, need int64) bool {
		if need < 0 {
			return false
		}
		// Collect all shorter slice keys proven <= len(baseKey) along dominator chain.
		equivBases := [4]mir.ValueID{baseKey}
		nEquiv := 1
		cur := bi
		for steps := 0; steps < nb && cur >= 0; steps++ {
			for _, lg := range blockLenGE[cur] {
				if lg.longerKey == baseKey && nEquiv < len(equivBases) {
					dup := false
					for j := 0; j < nEquiv; j++ {
						if equivBases[j] == lg.shorterKey {
							dup = true
							break
						}
					}
					if !dup {
						equivBases[nEquiv] = lg.shorterKey
						nEquiv++
					}
				}
			}
			if cur == 0 {
				break
			}
			next := idom[cur]
			if next < 0 || next == cur {
				break
			}
			cur = next
		}

		cur = bi
		for steps := 0; steps < nb && cur >= 0; steps++ {
			for _, f := range blockFacts[cur] {
				if f.idxKey != idxKey || f.headroom < need {
					continue
				}
				for j := 0; j < nEquiv; j++ {
					if f.baseKey == equivBases[j] {
						return true
					}
				}
			}
			if cur == 0 {
				break
			}
			next := idom[cur]
			if next < 0 || next == cur {
				break
			}
			cur = next
		}
		return false
	}

	// 3. Apply dominating bounds facts & bitmask bounds across all blocks.
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if (v.Flags & mir.FlagInBounds) != 0 {
				continue
			}

			switch v.Op {
			case mir.OpSliceIndex, mir.OpSliceElemAddr:
				args := fn.ValueArgs(vid)
				if len(args) < 2 {
					continue
				}
				bKey := canonicalSource(fn, args[0])
				iKey, off := decomposeIdxOffset(args[1])

				// Fast check A: constant index or bitmask index against known constant length.
				if cl, ok := knownConstLen[bKey]; ok && isImmutableKey(bKey) {
					if idxVal := &fn.Values[args[1]]; idxVal.Op == mir.OpConstInt && idxVal.AuxInt >= 0 && idxVal.AuxInt < cl {
						v.Flags |= mir.FlagInBounds
						stats.BoundsElided++
						continue
					} else if maskMax, ok := bitmaskUpperBound(fn, args[1]); ok && maskMax < cl {
						v.Flags |= mir.FlagInBounds
						stats.BoundsElided++
						continue
					}
				}

				if isProvenHeadroom(bi, bKey, iKey, off+1) {
					v.Flags |= mir.FlagInBounds
					stats.BoundsElided++
				}

			case mir.OpSliceSub:
				// 2-index subslice `base[lo:]` (args: base, lo, len(base)).
				args := fn.ValueArgs(vid)
				if len(args) != 3 {
					continue
				}
				bKey := canonicalSource(fn, args[0])
				hiSlice, okHi := resolveLenSlice(args[2])
				if !okHi || hiSlice != bKey {
					continue
				}
				iKey, off := decomposeIdxOffset(args[1])
				if off == 0 && nonNegSlots[iKey] && isProvenHeadroom(bi, bKey, iKey, 1) {
					v.Flags |= mir.FlagInBounds
					stats.BoundsElided++
				} else if off > 0 && isProvenHeadroom(bi, bKey, iKey, off) {
					v.Flags |= mir.FlagInBounds
					stats.BoundsElided++
				}

			case mir.OpSIMD:
				sop := mir.SIMDOp(v.AuxInt & 0xFFFF)
				if sop != mir.SIMDLoadSlice && sop != mir.SIMDStoreSlice {
					continue
				}
				args := fn.ValueArgs(vid)
				var sliceArg mir.ValueID
				var vecTid hir.TypeID
				if sop == mir.SIMDLoadSlice {
					if len(args) < 2 {
						continue
					}
					sliceArg = args[0]
					vecTid = v.Type
				} else {
					if len(args) < 3 {
						continue
					}
					sliceArg = args[1]
					vecTid = fn.Values[args[0]].Type
				}
				if int(vecTid) >= len(types) || types[vecTid].Kind != hir.TypeVector || types[vecTid].Len <= 0 {
					continue
				}
				lanes := types[vecTid].Len
				if int(sliceArg) >= nv {
					continue
				}
				sv := &fn.Values[sliceArg]
				// Case 1: SIMDLoadSlice(base[idx+off:]) / SIMDStoreSlice(vec, base[idx+off:])
				if sv.Op == mir.OpSliceSub {
					sargs := fn.ValueArgs(sliceArg)
					if len(sargs) == 3 {
						bKey := canonicalSource(fn, sargs[0])
						hiSlice, okHi := resolveLenSlice(sargs[2])
						if okHi && hiSlice == bKey {
							iKey, off := decomposeIdxOffset(sargs[1])
							if isProvenHeadroom(bi, bKey, iKey, off+lanes) {
								v.Flags |= mir.FlagInBounds
								stats.BoundsElided++
								if (sv.Flags & mir.FlagInBounds) == 0 {
									sv.Flags |= mir.FlagInBounds
									stats.BoundsElided++
								}
							}
						}
					}
				} else {
					// Case 2: SIMDLoadSlice(base) where base has constant length >= lanes.
					bKey := canonicalSource(fn, sliceArg)
					if cl, ok := knownConstLen[bKey]; ok && isImmutableKey(bKey) && cl >= lanes {
						v.Flags |= mir.FlagInBounds
						stats.BoundsElided++
					}
				}
			}
		}
	}
}

func bitmaskUpperBound(fn *mir.Func, id mir.ValueID) (int64, bool) {
	if int(id) >= len(fn.Values) {
		return 0, false
	}
	v := &fn.Values[id]
	if v.Op != mir.OpBitAnd {
		return 0, false
	}
	args := fn.ValueArgs(id)
	if len(args) != 2 {
		return 0, false
	}
	for _, a := range args {
		if int(a) < len(fn.Values) && fn.Values[a].Op == mir.OpConstInt && fn.Values[a].AuxInt >= 0 {
			return fn.Values[a].AuxInt, true
		}
	}
	return 0, false
}

// computeIDom computes immediate dominator indices for each block in fn.Blocks
// using the iterative Cooper-Harvey-Kennedy algorithm (entry = block 0).
func computeIDom(fn *mir.Func) []int {
	nb := len(fn.Blocks)
	idom := make([]int, nb)
	for i := range idom {
		idom[i] = -1
	}
	if nb == 0 {
		return idom
	}
	// Compute RPO ordering from block 0.
	visited := make([]bool, nb)
	post := make([]int, 0, nb)
	var dfs func(int)
	dfs = func(u int) {
		visited[u] = true
		for _, s := range fn.Blocks[u].Succs {
			si := int(s)
			if si >= 0 && si < nb && !visited[si] {
				dfs(si)
			}
		}
		post = append(post, u)
	}
	dfs(0)
	rpo := make([]int, len(post))
	rpoIdx := make([]int, nb)
	for i := range rpoIdx {
		rpoIdx[i] = -1
	}
	for i := 0; i < len(post); i++ {
		b := post[len(post)-1-i]
		rpo[i] = b
		rpoIdx[b] = i
	}
	intersect := func(b1, b2 int) int {
		f1, f2 := b1, b2
		for f1 != f2 {
			for rpoIdx[f1] > rpoIdx[f2] {
				f1 = idom[f1]
			}
			for rpoIdx[f2] > rpoIdx[f1] {
				f2 = idom[f2]
			}
		}
		return f1
	}
	idom[0] = 0
	changed := true
	for changed {
		changed = false
		for _, b := range rpo {
			if b == 0 {
				continue
			}
			newIDom := -1
			for _, p := range fn.Blocks[b].Preds {
				pi := int(p)
				if pi < 0 || pi >= nb || idom[pi] == -1 {
					continue
				}
				if newIDom == -1 {
					newIDom = pi
				} else {
					newIDom = intersect(pi, newIDom)
				}
			}
			if newIDom != -1 && idom[b] != newIDom {
				idom[b] = newIDom
				changed = true
			}
		}
	}
	return idom
}

func canonicalSource(fn *mir.Func, id mir.ValueID) mir.ValueID {
	if int(id) >= len(fn.Values) {
		return id
	}
	v := &fn.Values[id]
	if v.Op == mir.OpLoad {
		args := fn.ValueArgs(id)
		if len(args) >= 1 {
			return args[0]
		}
	}
	return id
}

func isNonNegativeConst(fn *mir.Func, id mir.ValueID) bool {
	if int(id) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[id]
	return v.Op == mir.OpConstInt && v.AuxInt >= 0
}

// findNonNegativeSlots identifies local stack slots initialized to >= 0 and only
// ever incremented by a positive constant (standard `for i := 0; i < len(s); i += stride`).
func findNonNegativeSlots(fn *mir.Func) map[mir.ValueID]bool {
	okSlots := make(map[mir.ValueID]bool)
	badSlots := make(map[mir.ValueID]bool)

	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpStore {
			continue
		}
		args := fn.ValueArgs(mir.ValueID(i))
		if len(args) < 2 {
			continue
		}
		slot, val := args[0], args[1]
		if int(slot) >= len(fn.Values) || fn.Values[slot].Op != mir.OpAlloc {
			continue
		}
		if isNonNegativeConst(fn, val) {
			okSlots[slot] = true
			continue
		}
		// Check monotonic increment: slot = load(slot) + positive_const.
		vv := &fn.Values[val]
		if vv.Op == mir.OpAdd {
			a := fn.ValueArgs(val)
			if len(a) == 2 && canonicalSource(fn, a[0]) == slot && isNonNegativeConst(fn, a[1]) {
				continue
			}
		}
		badSlots[slot] = true
	}

	for s := range badSlots {
		delete(okSlots, s)
	}
	return okSlots
}
