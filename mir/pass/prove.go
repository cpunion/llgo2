package pass

import "github.com/xgo-dev/llgo2/mir"

// runProve performs bounds-check elimination (BCE) and nil-check elimination
// using dominating control-flow and SSA value facts:
//  1. Values produced by OpAlloc, OpHeapAlloc, OpGlobalAddr, or OpFieldAddr
//     are proven non-nil (FlagNonNil).
//  2. Inside a branch dominated by `idx < len(base)` (where `idx >= 0` is
//     proven via non-negative constant/loop init or unsigned type), OpSliceIndex(base, idx)
//     is tagged with FlagInBounds so the backend emits zero bounds check.
func runProve(fn *mir.Func, stats *Stats) {
	if len(fn.Blocks) == 0 {
		return
	}

	// 1. Mark guaranteed non-nil pointers and elide redundant OpNilCheck.
	nonNil := make([]bool, len(fn.Values))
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

	// 2. Collect dominating upper-bound facts: block -> {idxSlot/idxVal < len(baseSlot/baseVal)}.
	// Recognize the canonical Go loop/guard shape:
	//   cond = OpCmpLt(idx, OpStringLen(base))
	//   TermBranch(cond, trueBlk, falseBlk)
	// Any OpSliceIndex(base', idx') in trueBlk (where base' and idx' load the same slot or SSA value)
	// with non-negative idx is proven in-bounds!
	nonNegSlots := findNonNegativeSlots(fn)

	type boundFact struct {
		idxKey  mir.ValueID // canonical value or local slot
		baseKey mir.ValueID // canonical value or local slot
	}
	blockFacts := make(map[mir.BlockID][]boundFact)
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if b.Term != mir.TermBranch || b.Cond == mir.NoValue || len(b.Succs) < 2 {
			continue
		}
		cv := &fn.Values[b.Cond]
		if cv.Op != mir.OpCmpLt {
			continue
		}
		cargs := fn.ValueArgs(b.Cond)
		if len(cargs) != 2 {
			continue
		}
		lhs, rhs := cargs[0], cargs[1]
		rv := &fn.Values[rhs]
		if rv.Op != mir.OpStringLen {
			continue
		}
		rargs := fn.ValueArgs(rhs)
		if len(rargs) != 1 {
			continue
		}
		idxKey := canonicalSource(fn, lhs)
		baseKey := canonicalSource(fn, rargs[0])
		if nonNegSlots[idxKey] || isNonNegativeConst(fn, lhs) {
			trueSucc := b.Succs[0]
			blockFacts[trueSucc] = append(blockFacts[trueSucc], boundFact{idxKey: idxKey, baseKey: baseKey})
		}
	}

	// Apply proven bounds facts in true-branch blocks (and single-pred dominated blocks).
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		facts := blockFacts[b.ID]
		if len(facts) == 0 && len(b.Preds) == 1 {
			facts = blockFacts[b.Preds[0]]
		}
		if len(facts) == 0 {
			continue
		}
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
			for _, f := range facts {
				if f.baseKey == bKey && f.idxKey == iKey {
					v.Flags |= mir.FlagInBounds
					stats.BoundsElided++
					break
				}
			}
		}
	}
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
