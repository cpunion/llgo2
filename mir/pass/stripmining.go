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
			// Verify header itself contains no calls, channels, or non-pure builtins
			// (e.g. sync/atomic loads in spin-wait loops `for ready.Load() < n`).
			if !blockValuesSafeForStripMine(fn, b, true) {
				continue
			}
			// Verify header condition is a simple integer comparison (<, <=, >, >=).
			if b.Cond == mir.NoValue {
				continue
			}
			condV := &fn.Values[b.Cond]
			condOp := condV.Op
			if condOp != mir.OpCmpLt && condOp != mir.OpCmpLeq &&
				condOp != mir.OpCmpGt && condOp != mir.OpCmpGeq {
				continue
			}
			// Verify call-free loop body (allowing already-stripped inner countable loops)
			// and collect local OpAlloc slots written inside the loop body.
			bodyBlk := b.Succs[0]
			ok, storedAlloc := isSimpleCallFreeLoopBody(fn, b.ID, bodyBlk)
			if !ok {
				continue
			}
			// Require the header comparison to depend on a local induction variable
			// (a header OpPhi or an OpLoad from a stack-local OpAlloc mutated in the
			// loop body) so shared-memory spin loops are never stripped of preemption.
			if !hasLocalInductionOperand(fn, b.ID, condV, storedAlloc) {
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
	coarsenNonBlockingLoops(fn, stats)
}

// DefaultCoarsenedPreemptStride polls __llgo2_preempt_flag every 256 iterations
// (~100 ns latency) via a 1-register countdown in call-free compound loops and
// large multi-block switch/interpreter loops without channel/foreign ops.
const DefaultCoarsenedPreemptStride int64 = -256

func coarsenNonBlockingLoops(fn *mir.Func, stats *Stats) {
	nb := len(fn.Blocks)
	if nb == 0 {
		return
	}
	// Precompute dominators or simple loop membership via backward reachability
	// from backedges (pred >= hdr) to hdr.
	for bi := range fn.Blocks {
		hdr := &fn.Blocks[bi]
		preemptID := mir.NoValue
		for _, vid := range hdr.Values {
			if fn.Values[vid].Op == mir.OpPreemptCheck {
				preemptID = vid
				break
			}
		}
		if preemptID == mir.NoValue || fn.Values[preemptID].AuxInt != 0 {
			continue
		}
		// Collect natural loop blocks from all backedges (p >= bi) reaching hdr.
		inLoop := make([]bool, nb)
		inLoop[bi] = true
		var work []int
		for _, p := range hdr.Preds {
			pi := int(p)
			if pi >= bi && pi < nb && !inLoop[pi] {
				inLoop[pi] = true
				work = append(work, pi)
			}
		}
		if len(work) == 0 {
			continue
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, p := range fn.Blocks[cur].Preds {
				pi := int(p)
				if pi > bi && pi < nb && !inLoop[pi] {
					inLoop[pi] = true
					work = append(work, pi)
				}
			}
		}
		loopBlocks := 0
		hasCall := false
		hasHeaderBlockingOrAtomic := false
		hasBlockingOrForeign := false
		hasAtomicIntrinsic := false
		hasInnerMaskGuard := false
		for k := bi; k < nb; k++ {
			if !inLoop[k] {
				continue
			}
			loopBlocks++
			for _, vid := range fn.Blocks[k].Values {
				v := &fn.Values[vid]
				switch v.Op {
				case mir.OpChanSend, mir.OpChanRecv, mir.OpChanTrySend, mir.OpChanTryRecv, mir.OpChanSelect,
					mir.OpCoroSuspend, mir.OpForeignCall:
					hasBlockingOrForeign = true
					if k == bi {
						hasHeaderBlockingOrAtomic = true
					}
				case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpGoSpawn:
					hasCall = true
				case mir.OpIntrinsic:
					if v.AuxInt >= 0 {
						hasAtomicIntrinsic = true
						if k == bi {
							hasHeaderBlockingOrAtomic = true
						}
					}
				case mir.OpBitAnd:
					// Detect bounded modular polling guards like `steps&63 != 63` in short
					// call-free coalescing loops (bounded to <= 256 iterations).
					if v.ArgLen >= 2 {
						a1 := fn.Args[v.ArgOff+1]
						if int(a1) < len(fn.Values) && fn.Values[a1].Op == mir.OpConstInt &&
							fn.Values[a1].AuxInt > 0 && fn.Values[a1].AuxInt <= 255 {
							hasInnerMaskGuard = true
						}
					}
				}
			}
		}
		// Short call-free, atomic-free loops bounded by a small bitmask guard
		// (e.g. `for in.Count != 0 && ... && steps&63 != 63` inside an interpreter
		// loop) terminate in <= 256 iterations and need zero per-iteration polling.
		if !hasCall && !hasBlockingOrForeign && !hasAtomicIntrinsic && hasInnerMaskGuard && loopBlocks <= 12 {
			fn.Values[preemptID].AuxInt = DefaultStripMineChunk
			stats.LoopsStripped++
			continue
		}
		// Large multi-block dispatch / interpreter loops (>= 12 blocks whose header
		// has no blocking/atomic op) safely coarsen to a 256-iter register countdown
		// (~100 ns latency) even when cold opcode cases invoke foreign/channel helpers
		// (which are themselves safepoints).
		if loopBlocks >= 12 && !hasHeaderBlockingOrAtomic {
			fn.Values[preemptID].AuxInt = DefaultCoarsenedPreemptStride
			stats.LoopsStripped++
			continue
		}
		if hasBlockingOrForeign {
			continue
		}
		// Coarsen multi-branch call-free inner loops (>= 4 blocks) without bloating
		// trivial 2-block loops with countdown boilerplate.
		if !hasCall && !hasAtomicIntrinsic && loopBlocks >= 4 {
			fn.Values[preemptID].AuxInt = DefaultCoarsenedPreemptStride
			stats.LoopsStripped++
		}
	}
}

func blockValuesSafeForStripMine(fn *mir.Func, blk *mir.Block, isHeader bool) bool {
	for _, vid := range blk.Values {
		v := &fn.Values[vid]
		switch v.Op {
		case mir.OpCall, mir.OpForeignCall, mir.OpIfaceInvoke, mir.OpCallClosure,
			mir.OpGoSpawn, mir.OpCoroSuspend,
			mir.OpChanSend, mir.OpChanRecv, mir.OpChanTrySend, mir.OpChanTryRecv, mir.OpChanSelect:
			return false
		case mir.OpIntrinsic:
			// Negative AuxInt denotes pure portable LLVM math/bit intrinsics
			// (llvm.sqrt, llvm.fabs, llvm.ctpop, etc.). Non-negative AuxInt denotes
			// llgo.* builtins (including atomics/runtime ops) which must retain
			// preemption polls.
			if v.AuxInt >= 0 {
				return false
			}
		case mir.OpPreemptCheck:
			// In loop body, only allow nested loops whose own header has already
			// been proven countable & call-free (AuxInt > 0).
			if !isHeader && v.AuxInt <= 0 {
				return false
			}
		}
	}
	return true
}

func hasLocalInductionOperand(fn *mir.Func, hdr mir.BlockID, condV *mir.Value, storedAlloc map[mir.ValueID]bool) bool {
	for i := uint16(0); i < condV.ArgLen; i++ {
		arg := fn.Args[condV.ArgOff+uint32(i)]
		// Unwrap simple integer conversions (e.g. int32 -> int64).
		for depth := 0; depth < 3 && arg != mir.NoValue && int(arg) < len(fn.Values); depth++ {
			av := &fn.Values[arg]
			if av.Op == mir.OpConvert && av.ArgLen > 0 {
				arg = fn.Args[av.ArgOff]
				continue
			}
			break
		}
		if arg == mir.NoValue || int(arg) >= len(fn.Values) {
			continue
		}
		av := &fn.Values[arg]
		if av.Op == mir.OpPhi && av.Block == hdr {
			return true
		}
		if av.Op == mir.OpLoad && av.ArgLen > 0 {
			ptr := fn.Args[av.ArgOff]
			if ptr != mir.NoValue && int(ptr) < len(fn.Values) &&
				fn.Values[ptr].Op == mir.OpAlloc && storedAlloc[ptr] {
				return true
			}
		}
	}
	return false
}

func isSimpleCallFreeLoopBody(fn *mir.Func, hdr, start mir.BlockID) (bool, map[mir.ValueID]bool) {
	if start == hdr {
		return false, nil
	}
	visited := make(map[mir.BlockID]bool, 16)
	storedAlloc := make(map[mir.ValueID]bool, 4)
	queue := []mir.BlockID{start}
	visited[start] = true
	reachesHdr := false
	steps := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		steps++
		if steps > 32 || int(cur) >= len(fn.Blocks) {
			return false, nil
		}
		blk := &fn.Blocks[cur]
		if !blockValuesSafeForStripMine(fn, blk, false) {
			return false, nil
		}
		for _, vid := range blk.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpStore && v.ArgLen > 0 {
				ptr := fn.Args[v.ArgOff]
				if ptr != mir.NoValue && int(ptr) < len(fn.Values) && fn.Values[ptr].Op == mir.OpAlloc {
					storedAlloc[ptr] = true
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
							return false, nil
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
			return false, nil
		}
	}
	return reachesHdr, storedAlloc
}
