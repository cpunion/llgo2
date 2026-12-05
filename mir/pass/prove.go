package pass

import "github.com/xgo-dev/llgo2/mir"

// runProve performs bounds-check elimination (BCE) and nil-check elimination
// using full dominator-tree control-flow and SSA value facts:
//  1. Values produced by OpAlloc, OpHeapAlloc, OpGlobalAddr, or OpFieldAddr
//     are proven non-nil (FlagNonNil).
//  2. Inside any block dominated by `idx < len(base)` or `idx < N` where
//     `base = make([]T, N)` (and `base` is immutable / single-store) with
//     non-negative `idx`, OpSliceIndex / OpSliceElemAddr is tagged FlagInBounds.
//  3. Bitmask indices `idx = x & maskConst` (maskConst >= 0) indexing a slice
//     whose known constant length exceeds maskConst are proven FlagInBounds.
func runProve(fn *mir.Func, stats *Stats) {
	nb := len(fn.Blocks)
	nv := len(fn.Values)
	if nb == 0 || nv == 0 {
		return
	}

	// 1. Mark guaranteed non-nil pointers and elide redundant OpNilCheck.
	nonNil := make([]bool, nv)
	for i := range fn.Values {
		v := &fn.Values[i]
		switch v.Op {
		case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpFieldAddr:
			nonNil[i] = true
			v.Flags |= mir.FlagNonNil
		case mir.OpNilCheck:
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) > 0 && int(args[0]) < len(nonNil) && nonNil[args[0]] {
				if v.Flags&mir.FlagNonNil == 0 {
					v.Flags |= mir.FlagNonNil
					stats.NilChecksElided++
				}
			}
		}
	}

	// Track store counts per OpAlloc slot so we only propagate facts across
	// single-store (effectively immutable) slice slots.
	slotStoreCount := make(map[mir.ValueID]int)
	slotSingleVal := make(map[mir.ValueID]mir.ValueID)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpStore {
			continue
		}
		args := fn.ValueArgs(mir.ValueID(i))
		if len(args) < 2 {
			continue
		}
		slot := args[0]
		if int(slot) < nv && fn.Values[slot].Op == mir.OpAlloc {
			slotStoreCount[slot]++
			slotSingleVal[slot] = args[1]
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

	// 2. Compute immediate dominators over fn.Blocks (Cooper-Harvey-Kennedy).
	idom := computeIDom(fn)

	nonNegSlots := findNonNegativeSlots(fn)

	type boundFact struct {
		idxKey  mir.ValueID // canonical value or local slot
		baseKey mir.ValueID // canonical value or local slot
	}
	blockFacts := make([][]boundFact, nb)
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if b.Term != mir.TermBranch || b.Cond == mir.NoValue || len(b.Succs) < 2 {
			continue
		}
		cv := &fn.Values[b.Cond]
		var lhs, rhs mir.ValueID
		switch cv.Op {
		case mir.OpCmpLt:
			cargs := fn.ValueArgs(b.Cond)
			if len(cargs) != 2 {
				continue
			}
			lhs, rhs = cargs[0], cargs[1]
		case mir.OpCmpGt:
			cargs := fn.ValueArgs(b.Cond)
			if len(cargs) != 2 {
				continue
			}
			lhs, rhs = cargs[1], cargs[0]
		default:
			continue
		}
		idxKey := canonicalSource(fn, lhs)
		if !nonNegSlots[idxKey] && !isNonNegativeConst(fn, lhs) {
			continue
		}
		trueSucc := b.Succs[0]
		if int(trueSucc) >= nb {
			continue
		}
		// Only attach branch facts to trueSucc when trueSucc has b as its unique
		// predecessor (so the edge b -> trueSucc strictly dominates trueSucc).
		if len(fn.Blocks[trueSucc].Preds) != 1 || fn.Blocks[trueSucc].Preds[0] != b.ID {
			continue
		}
		rv := &fn.Values[rhs]
		if rv.Op == mir.OpStringLen {
			rargs := fn.ValueArgs(rhs)
			if len(rargs) == 1 {
				baseKey := canonicalSource(fn, rargs[0])
				if isImmutableKey(baseKey) {
					blockFacts[trueSucc] = append(blockFacts[trueSucc], boundFact{idxKey: idxKey, baseKey: baseKey})
				}
			}
		} else {
			// Match `idx < N` against any immutable slice created with `make([]T, N)`!
			limKey := canonicalSource(fn, rhs)
			for _, sk := range slicesByLenKey[limKey] {
				if isImmutableKey(sk) {
					blockFacts[trueSucc] = append(blockFacts[trueSucc], boundFact{idxKey: idxKey, baseKey: sk})
				}
			}
			if rv.Op == mir.OpConstInt && rv.AuxInt >= 0 {
				for _, sk := range slicesByConstLen[rv.AuxInt] {
					if isImmutableKey(sk) {
						blockFacts[trueSucc] = append(blockFacts[trueSucc], boundFact{idxKey: idxKey, baseKey: sk})
					}
				}
			}
		}
	}

	// 3. Apply dominating bounds facts & bitmask bounds across all blocks.
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if (v.Op != mir.OpSliceIndex && v.Op != mir.OpSliceElemAddr) || (v.Flags&mir.FlagInBounds) != 0 {
				continue
			}
			args := fn.ValueArgs(vid)
			if len(args) < 2 {
				continue
			}
			bKey := canonicalSource(fn, args[0])
			iKey := canonicalSource(fn, args[1])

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

			// Fast check B: walk dominator chain from bi up to entry block.
			cur := bi
			matched := false
			for steps := 0; steps < nb && cur >= 0; steps++ {
				for _, f := range blockFacts[cur] {
					if f.baseKey == bKey && f.idxKey == iKey {
						v.Flags |= mir.FlagInBounds
						stats.BoundsElided++
						matched = true
						break
					}
				}
				if matched || cur == 0 {
					break
				}
				next := idom[cur]
				if next < 0 || next == cur {
					break
				}
				cur = next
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
// ever incremented by a positive constant (standard `for i := 0; i < len(s); i++`).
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
