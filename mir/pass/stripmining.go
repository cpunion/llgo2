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
		if preemptID == mir.NoValue {
			continue
		}
		// Verify simple countable body: body block jumps directly back to header
		// (or via a single post block) and contains no calls or nested loops.
		bodyBlk := b.Succs[0]
		if !isSimpleCallFreeLoopBody(fn, b.ID, bodyBlk) {
			continue
		}
		// Verify header condition is a simple integer comparison (< or <=).
		if b.Cond == mir.NoValue {
			continue
		}
		condOp := fn.Values[b.Cond].Op
		if condOp != mir.OpCmpLt && condOp != mir.OpCmpLeq {
			continue
		}
		fn.Values[preemptID].AuxInt = DefaultStripMineChunk
		stats.LoopsStripped++
	}
}

func isSimpleCallFreeLoopBody(fn *mir.Func, hdr, start mir.BlockID) bool {
	visited := make(map[mir.BlockID]bool)
	cur := start
	for steps := 0; steps < 4; steps++ {
		if cur == hdr {
			return true
		}
		if visited[cur] || int(cur) >= len(fn.Blocks) {
			return false
		}
		visited[cur] = true
		blk := &fn.Blocks[cur]
		for _, vid := range blk.Values {
			switch fn.Values[vid].Op {
			case mir.OpCall, mir.OpForeignCall, mir.OpIfaceInvoke, mir.OpGoSpawn, mir.OpCoroSuspend:
				return false
			}
		}
		if blk.Term != mir.TermJump || len(blk.Succs) != 1 {
			return false
		}
		cur = blk.Succs[0]
	}
	return cur == hdr
}
