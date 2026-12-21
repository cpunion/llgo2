package mir

import (
	"fmt"
	"os"
)

var verifyMIREnabled = os.Getenv("LLGO2_VERIFY_MIR") == "1"

// VerifyEnabled reports whether optional post-pass MIR verification is enabled
// (controlled by LLGO2_VERIFY_MIR=1). Unit tests may call Verify directly.
func VerifyEnabled() bool {
	return verifyMIREnabled
}

// ComputeCycleBlocks returns a boolean slice indicating which basic blocks belong
// to at least one CFG cycle (i.e. can execute more than once in a single call),
// computed in linear O(B + E) time via iterative Tarjan SCC.
func ComputeCycleBlocks(f *Func) []bool {
	nb := len(f.Blocks)
	inCycle := make([]bool, nb)
	if nb == 0 {
		return inCycle
	}
	disc := make([]int, nb)
	low := make([]int, nb)
	onStack := make([]bool, nb)
	sccStack := make([]int, 0, nb)
	type frame struct {
		u    int
		next int
	}
	dfs := make([]frame, 0, nb)
	timer := 0

	for root := 0; root < nb; root++ {
		if disc[root] != 0 {
			continue
		}
		timer++
		disc[root] = timer
		low[root] = timer
		onStack[root] = true
		sccStack = append(sccStack, root)
		dfs = append(dfs, frame{u: root, next: 0})

		for len(dfs) > 0 {
			top := &dfs[len(dfs)-1]
			u := top.u
			succs := f.Blocks[u].Succs
			if top.next < len(succs) {
				v := int(succs[top.next])
				top.next++
				if v < 0 || v >= nb {
					continue
				}
				if v == u {
					inCycle[u] = true
				}
				if disc[v] == 0 {
					timer++
					disc[v] = timer
					low[v] = timer
					onStack[v] = true
					sccStack = append(sccStack, v)
					dfs = append(dfs, frame{u: v, next: 0})
				} else if onStack[v] && disc[v] < low[u] {
					low[u] = disc[v]
				}
			} else {
				dfs = dfs[:len(dfs)-1]
				if len(dfs) > 0 {
					p := dfs[len(dfs)-1].u
					if low[u] < low[p] {
						low[p] = low[u]
					}
				}
				if low[u] == disc[u] {
					start := len(sccStack) - 1
					for sccStack[start] != u {
						start--
					}
					comp := sccStack[start:]
					sccStack = sccStack[:start]
					isMulti := len(comp) > 1
					for _, w := range comp {
						onStack[w] = false
						if isMulti {
							inCycle[w] = true
						}
					}
				}
			}
		}
	}
	return inCycle
}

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
		case TermSwitch:
			if len(b.Succs) < 1 {
				return fmt.Errorf("mir/verify: block b%d TermSwitch requires at least 1 succ (default)", b.ID)
			}
			if !validVal(f, b.Cond) {
				return fmt.Errorf("mir/verify: block b%d TermSwitch has invalid scrutinee v%d", b.ID, b.Cond)
			}
			if len(b.SwitchKeys) != len(b.SwitchTargets) {
				return fmt.Errorf("mir/verify: block b%d TermSwitch keys/targets length mismatch %d != %d", b.ID, len(b.SwitchKeys), len(b.SwitchTargets))
			}
			succSet := make(map[BlockID]bool, len(b.Succs))
			for _, s := range b.Succs {
				if succSet[s] {
					return fmt.Errorf("mir/verify: block b%d TermSwitch has duplicate succ b%d", b.ID, s)
				}
				succSet[s] = true
			}
			keySet := make(map[int64]bool, len(b.SwitchKeys))
			for i, k := range b.SwitchKeys {
				if keySet[k] {
					return fmt.Errorf("mir/verify: block b%d TermSwitch has duplicate key %d", b.ID, k)
				}
				keySet[k] = true
				tgt := b.SwitchTargets[i]
				if int(tgt) >= len(f.Blocks) {
					return fmt.Errorf("mir/verify: block b%d TermSwitch case %d has out-of-range target b%d", b.ID, i, tgt)
				}
				if !succSet[tgt] {
					return fmt.Errorf("mir/verify: block b%d TermSwitch case %d target b%d missing from Succs", b.ID, i, tgt)
				}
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
	dt := ComputeDomTree(f)
	idom := dt.IDom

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
					if !dt.Dominates(defBlk, pred) {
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
				} else if !dt.Dominates(defBlk, b.ID) {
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
		if b.Term == TermSwitch {
			defBlk := f.Values[b.Cond].Block
			if defBlk != b.ID && !dt.Dominates(defBlk, b.ID) {
				return fmt.Errorf("mir/verify: b%d TermSwitch scrutinee v%d (in b%d) does not dominate b%d", b.ID, b.Cond, defBlk, b.ID)
			}
		}
	}
	return nil
}

func validVal(f *Func, id ValueID) bool {
	return id != NoValue && int(id) < len(f.Values)
}
