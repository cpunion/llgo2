package mir

import "fmt"

// Verify performs formal structural, CFG, SSA dominance, Phi arity, and
// explicit memory-token verification over f. Every middle-end pass must
// preserve all invariants checked here.
func Verify(f *Func) error {
	if f == nil {
		return fmt.Errorf("mir/verify: nil func")
	}
	if len(f.Blocks) == 0 {
		return fmt.Errorf("mir/verify: func %s has no basic blocks", f.Name)
	}
	if len(f.Values) == 0 || f.Values[0].Op != OpInitMem {
		return fmt.Errorf("mir/verify: func %s must start with v0 = OpInitMem", f.Name)
	}

	// Track definition order index per block for intra-block dominance.
	valPosInBlock := make([]int, len(f.Values))
	for i := range valPosInBlock {
		valPosInBlock[i] = -1
	}

	for bi := range f.Blocks {
		b := &f.Blocks[bi]
		if b.ID != BlockID(bi) {
			return fmt.Errorf("mir/verify: block index mismatch %d != %d", b.ID, bi)
		}
		if b.Term == TermInvalid {
			return fmt.Errorf("mir/verify: block b%d (%s) has no terminator", b.ID, b.Label)
		}
		for _, succ := range b.Succs {
			if int(succ) >= len(f.Blocks) {
				return fmt.Errorf("mir/verify: block b%d has out-of-range succ b%d", b.ID, succ)
			}
		}
		switch b.Term {
		case TermJump:
			if len(b.Succs) != 1 {
				return fmt.Errorf("mir/verify: block b%d TermJump expects 1 succ, got %d", b.ID, len(b.Succs))
			}
		case TermBranch:
			if len(b.Succs) != 2 {
				return fmt.Errorf("mir/verify: block b%d TermBranch expects 2 succs, got %d", b.ID, len(b.Succs))
			}
			if !validVal(f, b.Cond) {
				return fmt.Errorf("mir/verify: block b%d TermBranch has invalid cond v%d", b.ID, b.Cond)
			}
		case TermReturn:
			if len(b.Succs) != 0 {
				return fmt.Errorf("mir/verify: block b%d TermReturn must have 0 succs", b.ID)
			}
			if !validVal(f, b.TermMem) || (f.Values[b.TermMem].Flags&FlagIsMem) == 0 {
				return fmt.Errorf("mir/verify: block b%d TermReturn requires valid Mem token (got v%d)", b.ID, b.TermMem)
			}
			if b.RetVal != NoValue && !validVal(f, b.RetVal) {
				return fmt.Errorf("mir/verify: block b%d TermReturn has invalid RetVal v%d", b.ID, b.RetVal)
			}
		}

		for pos, vid := range b.Values {
			if !validVal(f, vid) {
				return fmt.Errorf("mir/verify: block b%d contains invalid ValueID v%d", b.ID, vid)
			}
			v := &f.Values[vid]
			if v.Block != b.ID {
				return fmt.Errorf("mir/verify: v%d claims block b%d, found in b%d", vid, v.Block, b.ID)
			}
			valPosInBlock[vid] = pos
		}
	}

	// Compute immediate dominators over reachable blocks (Cooper-Harvey-Kennedy).
	idom := computeIDom(f)

	// Verify SSA dominance, Phi arity, and explicit Mem tokens.
	for bi := range f.Blocks {
		b := &f.Blocks[bi]
		if idom[bi] == NoBlock && bi != 0 {
			continue // Unreachable dead block
		}
		for pos, vid := range b.Values {
			v := &f.Values[vid]
			args := f.ValueArgs(vid)
			if v.Op == OpPhi {
				if len(args) != len(b.Preds) {
					return fmt.Errorf("mir/verify: b%d phi v%d has %d args, want %d preds", b.ID, vid, len(args), len(b.Preds))
				}
				for j, a := range args {
					if !validVal(f, a) {
						return fmt.Errorf("mir/verify: b%d phi v%d arg[%d] invalid v%d", b.ID, vid, j, a)
					}
					pred := b.Preds[j]
					if idom[pred] == NoBlock && pred != 0 {
						continue
					}
					defBlk := f.Values[a].Block
					if !dominates(idom, defBlk, pred) {
						return fmt.Errorf("mir/verify: phi v%d arg v%d (in b%d) does not dominate pred b%d", vid, a, defBlk, pred)
					}
				}
				continue
			}

			// Non-phi values: every arg must dominate this instruction.
			for j, a := range args {
				if !validVal(f, a) {
					return fmt.Errorf("mir/verify: b%d v%d (%s) arg[%d] invalid v%d", b.ID, vid, v.Op, j, a)
				}
				defBlk := f.Values[a].Block
				if defBlk == b.ID {
					if valPosInBlock[a] >= pos {
						return fmt.Errorf("mir/verify: b%d v%d uses v%d before definition", b.ID, vid, a)
					}
				} else if !dominates(idom, defBlk, b.ID) {
					return fmt.Errorf("mir/verify: b%d v%d uses v%d (in b%d) which does not dominate b%d", b.ID, vid, a, defBlk, b.ID)
				}
			}

			// Explicit Mem token invariant.
			if v.Op.RequiresMem() {
				if len(args) == 0 {
					return fmt.Errorf("mir/verify: b%d v%d (%s) missing required Mem token arg", b.ID, vid, v.Op)
				}
				memArg := args[len(args)-1]
				if (f.Values[memArg].Flags & FlagIsMem) == 0 {
					return fmt.Errorf("mir/verify: b%d v%d (%s) last arg v%d is not a Mem token", b.ID, vid, v.Op, memArg)
				}
			}
		}
	}
	return nil
}

func validVal(f *Func, id ValueID) bool {
	return id != NoValue && int(id) < len(f.Values)
}

func computeIDom(f *Func) []BlockID {
	n := len(f.Blocks)
	// Compute RPO order starting from entry block 0.
	visited := make([]bool, n)
	rpo := make([]BlockID, 0, n)
	var dfs func(BlockID)
	dfs = func(b BlockID) {
		visited[b] = true
		for _, s := range f.Blocks[b].Succs {
			if !visited[s] {
				dfs(s)
			}
		}
		rpo = append(rpo, b)
	}
	dfs(0)
	// Reverse postorder.
	for i, j := 0, len(rpo)-1; i < j; i, j = i+1, j-1 {
		rpo[i], rpo[j] = rpo[j], rpo[i]
	}
	rpoNum := make([]int, n)
	for i := range rpoNum {
		rpoNum[i] = -1
	}
	for idx, b := range rpo {
		rpoNum[b] = idx
	}

	idom := make([]BlockID, n)
	for i := range idom {
		idom[i] = NoBlock
	}
	idom[0] = 0

	intersect := func(b1, b2 BlockID) BlockID {
		for b1 != b2 {
			for rpoNum[b1] > rpoNum[b2] {
				b1 = idom[b1]
			}
			for rpoNum[b2] > rpoNum[b1] {
				b2 = idom[b2]
			}
		}
		return b1
	}

	changed := true
	for changed {
		changed = false
		for _, b := range rpo {
			if b == 0 {
				continue
			}
			newIDom := NoBlock
			for _, p := range f.Blocks[b].Preds {
				if idom[p] == NoBlock {
					continue
				}
				if newIDom == NoBlock {
					newIDom = p
				} else {
					newIDom = intersect(p, newIDom)
				}
			}
			if newIDom != NoBlock && idom[b] != newIDom {
				idom[b] = newIDom
				changed = true
			}
		}
	}
	return idom
}

func dominates(idom []BlockID, a, b BlockID) bool {
	if a == b {
		return true
	}
	cur := b
	for cur != NoBlock && cur != 0 {
		cur = idom[cur]
		if cur == a {
			return true
		}
	}
	return a == 0 && cur == 0
}
