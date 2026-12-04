package pass

import "github.com/xgo-dev/llgo2/mir"

// DefaultStripMineChunk is the inner-loop chunk stride used by ADR-06 Loop
// Strip-Mining: inner chunks execute branch-free so LLVM auto-vectorizes at
// full speed, while outer chunk boundaries poll g.preempt for microsecond-level
// anti-starvation preemption.
const DefaultStripMineChunk int64 = 4096

// runStripMining identifies simple single-header countable inner loops whose
// body contains no calls or nested loops and tags their OpPreemptCheck with
// strip-mine stride metadata (AuxInt = DefaultStripMineChunk).
//
// In cshim.cpp / backend lowering, an OpPreemptCheck with AuxInt > 0 emits a
// single bitwise check `(iter & (chunk-1)) == 0` or outer-chunk poll so the
// hot inner loop stays vectorizable while unbounded loops retain every-backedge
// preemption.
func runStripMining(fn *mir.Func, stats *Stats) {
	// Run a bounded bottom-up fixpoint so nested countable loops (e.g. nbody's
	// step -> i -> j loops) strip-mine from innermost outward once their inner
	// loops are proven bounded and call-free.
	for pass := 0; pass < 4; pass++ {
		changed := false
		for bi := range fn.Blocks {
			b := &fn.Blocks[bi]
			if b.Term != mir.TermBranch || len(b.Succs) != 2 || len(b.Preds) != 2 {
				continue
			}
			// Locate OpPreemptCheck in loop header.
			preemptID := mir.NoValue
			for _, vid := range b.Values {
				if fn.Values[vid].Op == mir.OpPreemptCheck {
					preemptID = vid
					break
				}
			}
			if preemptID == mir.NoValue || fn.Values[preemptID].AuxInt > 0 {
				continue
			}
			// Verify header condition is a simple integer comparison (<, <=, >, >=).
			if b.Cond == mir.NoValue {
				continue
			}
			condOp := fn.Values[b.Cond].Op
			if condOp != mir.OpCmpLt && condOp != mir.OpCmpLeq &&
				condOp != mir.OpCmpGt && condOp != mir.OpCmpGeq {
				continue
			}
			// Verify call-free loop body (allowing already-stripped inner countable loops).
			bodyBlk := b.Succs[0]
			if !isSimpleCallFreeLoopBody(fn, b.ID, bodyBlk) {
				continue
			}
			fn.Values[preemptID].AuxInt = DefaultStripMineChunk
			stats.LoopsStripped++
			changed = true
		}
		if !changed {
			break
		}
	}
}

func isSimpleCallFreeLoopBody(fn *mir.Func, hdr, start mir.BlockID) bool {
	if start == hdr {
		return true
	}
	visited := make(map[mir.BlockID]bool, 16)
	queue := []mir.BlockID{start}
	visited[start] = true
	reachesHdr := false
	steps := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		steps++
		if steps > 32 || int(cur) >= len(fn.Blocks) {
			return false
		}
		blk := &fn.Blocks[cur]
		for _, vid := range blk.Values {
			v := &fn.Values[vid]
			switch v.Op {
			case mir.OpCall, mir.OpForeignCall, mir.OpIfaceInvoke, mir.OpCallClosure,
				mir.OpGoSpawn, mir.OpCoroSuspend,
				mir.OpChanSend, mir.OpChanRecv, mir.OpChanTrySend, mir.OpChanTryRecv:
				return false
			case mir.OpPreemptCheck:
				// Only allow nested loops whose own header has already been proven
				// countable & call-free (AuxInt > 0).
				if v.AuxInt <= 0 {
					return false
				}
			}
		}
		switch blk.Term {
		case mir.TermJump, mir.TermBranch:
			for _, succ := range blk.Succs {
				if succ == hdr {
					reachesHdr = true
					continue
				}
				if visited[succ] {
					// Backedge to an inner loop header is allowed ONLY if that header
					// has an already-stripped OpPreemptCheck.
					if succ < cur {
						innerStripped := false
						if int(succ) < len(fn.Blocks) {
							for _, vid := range fn.Blocks[succ].Values {
								if fn.Values[vid].Op == mir.OpPreemptCheck && fn.Values[vid].AuxInt > 0 {
									innerStripped = true
									break
								}
							}
						}
						if !innerStripped {
							return false
						}
					}
					continue
				}
				visited[succ] = true
				queue = append(queue, succ)
			}
		case mir.TermReturn:
			// Early return from a call-free loop body is still bounded.
		default:
			return false
		}
	}
	return reachesHdr
}
