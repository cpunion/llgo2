package pass

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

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
// findHeaderOrBodyPreempt returns the OpPreemptCheck belonging to a simple
// conditional loop header `b` (either in `b` itself or at the entry of `b.Succs[0]`).
func findHeaderOrBodyPreempt(fn *mir.Func, b *mir.Block) mir.ValueID {
	for _, vid := range b.Values {
		if fn.Values[vid].Op == mir.OpPreemptCheck {
			return vid
		}
	}
	if b.Term == mir.TermBranch && len(b.Succs) == 2 {
		bodyIdx := int(b.Succs[0])
		if bodyIdx >= 0 && bodyIdx < len(fn.Blocks) {
			for _, vid := range fn.Blocks[bodyIdx].Values {
				if fn.Values[vid].Op == mir.OpPreemptCheck {
					return vid
				}
			}
		}
	}
	return mir.NoValue
}

// resolveGuardSplitCondBlk follows up to 2 single-predecessor guard-check
// blocks (e.g. a div-by-zero check in `for i := 0; i < 128/width; i++`) from
// loop header `hdr` to the block that branches on the loop condition into the
// loop body. Every traversed guard block is checked by blockValuesSafeForStripMine.
func resolveGuardSplitCondBlk(fn *mir.Func, types []hir.TypeDesc, hdr *mir.Block, isPureLeaf func(string) bool) (*mir.Block, mir.ValueID) {
	if pid := findHeaderOrBodyPreempt(fn, hdr); pid != mir.NoValue {
		return hdr, pid
	}
	cur := hdr
	for hop := 0; hop < 2; hop++ {
		if cur.Term != mir.TermBranch || len(cur.Succs) != 2 {
			return nil, mir.NoValue
		}
		s0, s1 := int(cur.Succs[0]), int(cur.Succs[1])
		if s0 < 0 || s0 >= len(fn.Blocks) || s1 < 0 || s1 >= len(fn.Blocks) {
			return nil, mir.NoValue
		}
		var next *mir.Block
		if fn.Blocks[s0].Term == mir.TermUnreachable && len(fn.Blocks[s1].Preds) == 1 {
			next = &fn.Blocks[s1]
		} else if fn.Blocks[s1].Term == mir.TermUnreachable && len(fn.Blocks[s0].Preds) == 1 {
			next = &fn.Blocks[s0]
		} else {
			return nil, mir.NoValue
		}
		if !blockValuesSafeForStripMine(fn, types, next, true, mir.NoValue, isPureLeaf) {
			return nil, mir.NoValue
		}
		if pid := findHeaderOrBodyPreempt(fn, next); pid != mir.NoValue {
			return next, pid
		}
		cur = next
	}
	return nil, mir.NoValue
}

func runStripMining(fn *mir.Func, types []hir.TypeDesc, isPureLeaf func(string) bool, stats *Stats) {
	runStripMiningFiltered(fn, types, isPureLeaf, nil, stats)
}

// StripMineIncremental re-runs loop strip-mining and non-blocking loop
// coarsening ONLY for natural loops whose headers dominate at least one block
// in affectedBlocks (e.g. loops modified by post-MIR small-function inlining).
// Untouched functions (empty affectedBlocks) and untouched loops are skipped
// without rescanning the entire function.
func StripMineIncremental(
	fn *mir.Func,
	types []hir.TypeDesc,
	isPureLeaf func(string) bool,
	affectedBlocks map[mir.BlockID]bool,
	stats *Stats,
) int {
	if fn == nil || len(affectedBlocks) == 0 {
		return 0
	}
	if stats == nil {
		stats = &Stats{}
	}
	before := stats.LoopsStripped
	runStripMiningFiltered(fn, types, isPureLeaf, affectedBlocks, stats)
	return stats.LoopsStripped - before
}

func runStripMiningFiltered(
	fn *mir.Func,
	types []hir.TypeDesc,
	isPureLeaf func(string) bool,
	affectedBlocks map[mir.BlockID]bool,
	stats *Stats,
) {
	hasUnstrippedPreempt := false
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpPreemptCheck && fn.Values[i].AuxInt <= 0 {
			hasUnstrippedPreempt = true
			break
		}
	}
	if !hasUnstrippedPreempt {
		return
	}
	dt := mir.ComputeDomTree(fn)
	var affectedList []mir.BlockID
	if affectedBlocks != nil {
		affectedList = make([]mir.BlockID, 0, len(affectedBlocks))
		for ab := range affectedBlocks {
			if int(ab) < len(fn.Blocks) && dt.Reachable(ab) {
				affectedList = append(affectedList, ab)
			}
		}
		if len(affectedList) == 0 {
			return
		}
	}
	headerAffected := func(hdr mir.BlockID) bool {
		if affectedBlocks == nil {
			return true
		}
		for _, ab := range affectedList {
			if dt.Dominates(hdr, ab) {
				return true
			}
		}
		return false
	}
	// Run a bounded bottom-up fixpoint so nested countable loops (e.g. nbody's
	// step -> i -> j loops, sieve-primes) strip-mine from innermost outward once
	// their inner loops are proven bounded and call-free.
	for pass := 0; pass < 4; pass++ {
		changed := false
		for bi := range fn.Blocks {
			b := &fn.Blocks[bi]
			if b.Term != mir.TermBranch || len(b.Succs) != 2 || len(b.Preds) < 2 {
				continue
			}
			if !headerAffected(b.ID) {
				continue
			}
			// Locate OpPreemptCheck in loop header, a guard-split cond block (e.g. div0 check),
			// or its immediate body entry.
			condBlk, preemptID := resolveGuardSplitCondBlk(fn, types, b, isPureLeaf)
			if condBlk == nil || preemptID == mir.NoValue || fn.Values[preemptID].AuxInt > 0 {
				continue
			}
			if condBlk.Term != mir.TermBranch || len(condBlk.Succs) != 2 {
				continue
			}
			// Verify header itself contains no non-leaf calls, channels, or non-pure builtins
			// (e.g. sync/atomic loads in spin-wait loops `for ready.Load() < n`).
			if !blockValuesSafeForStripMine(fn, types, b, true, preemptID, isPureLeaf) {
				continue
			}
			// Verify header condition is a simple integer comparison (<, <=, >, >=).
			if condBlk.Cond == mir.NoValue {
				continue
			}
			condV := &fn.Values[condBlk.Cond]
			condOp := condV.Op
			if condOp != mir.OpCmpLt && condOp != mir.OpCmpLeq &&
				condOp != mir.OpCmpGt && condOp != mir.OpCmpGeq {
				continue
			}
			// Verify call-free (or pure-leaf-only) loop body (allowing already-stripped
			// inner countable loops) and collect local OpAlloc slots written inside the body.
			bodyBlk := condBlk.Succs[0]
			exitBlk := condBlk.Succs[1]
			ok, storedAlloc := isSimpleCallFreeLoopBody(fn, types, dt, b.ID, bodyBlk, exitBlk, preemptID, isPureLeaf)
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
	coarsenNonBlockingLoops(fn, dt, isPureLeaf, affectedBlocks, headerAffected, stats)
}

// DefaultCoarsenedPreemptStride polls __llgo2_preempt_flag every 256 iterations
// (~100 ns latency) via a 1-register countdown in call-free compound loops and
// large multi-block switch/interpreter loops without channel/foreign ops.
const DefaultCoarsenedPreemptStride int64 = -256

func coarsenNonBlockingLoops(
	fn *mir.Func,
	dt *mir.DomTree,
	isPureLeaf func(string) bool,
	affectedBlocks map[mir.BlockID]bool,
	headerAffected func(mir.BlockID) bool,
	stats *Stats,
) {
	nb := len(fn.Blocks)
	if nb == 0 {
		return
	}

	// Collect all natural loops keyed by header block index.
	type natLoop struct {
		hdr    int
		blocks []int
		inLoop []bool
	}
	var loops []natLoop
	loopByHdr := make([]int, nb)
	for i := range loopByHdr {
		loopByHdr[i] = -1
	}
	for bi := range fn.Blocks {
		if !dt.Reachable(mir.BlockID(bi)) {
			continue
		}
		if headerAffected != nil && !headerAffected(mir.BlockID(bi)) {
			continue
		}
		hdr := &fn.Blocks[bi]
		if len(hdr.Preds) == 0 {
			continue
		}
		hasBack := false
		for _, p := range hdr.Preds {
			pi := int(p)
			if pi >= 0 && pi < nb && dt.Dominates(mir.BlockID(bi), p) {
				hasBack = true
				break
			}
		}
		if !hasBack {
			continue
		}
		var work []int
		inLoop := make([]bool, nb)
		inLoop[bi] = true
		for _, p := range hdr.Preds {
			pi := int(p)
			if pi >= 0 && pi < nb && dt.Dominates(mir.BlockID(bi), p) && !inLoop[pi] {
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
				if pi >= 0 && pi < nb && pi != bi && !inLoop[pi] && dt.Dominates(mir.BlockID(bi), p) {
					inLoop[pi] = true
					work = append(work, pi)
				}
			}
		}
		blocks := make([]int, 0, 16)
		for k := 0; k < nb; k++ {
			if inLoop[k] {
				blocks = append(blocks, k)
			}
		}
		loopByHdr[bi] = len(loops)
		loops = append(loops, natLoop{hdr: bi, blocks: blocks, inLoop: inLoop})
	}
	if len(loops) == 0 {
		return
	}

	// Map each block to its innermost enclosing natural loop index (-1 if none).
	innerLoop := make([]int, nb)
	for i := range innerLoop {
		innerLoop[i] = -1
	}
	for li := range loops {
		for _, k := range loops[li].blocks {
			prev := innerLoop[k]
			if prev == -1 || len(loops[li].blocks) < len(loops[prev].blocks) {
				innerLoop[k] = li
			}
		}
	}

	for li := range loops {
		lp := &loops[li]
		bi := lp.hdr
		if affectedBlocks != nil {
			touchesLoop := false
			for _, k := range lp.blocks {
				if affectedBlocks[mir.BlockID(k)] {
					touchesLoop = true
					break
				}
			}
			if !touchesLoop {
				continue
			}
		}
		// Find OpPreemptCheck belonging directly to this loop: either in hdr itself
		// (unconditional `for {}`) or in a loop block whose innermost enclosing loop
		// is `li` (conditional `for cond { body }` body-entry check).
		preemptID := mir.NoValue
		preemptBlk := -1
		for _, vid := range fn.Blocks[bi].Values {
			if fn.Values[vid].Op == mir.OpPreemptCheck {
				preemptID = vid
				preemptBlk = bi
				break
			}
		}
		if preemptID == mir.NoValue {
			for _, k := range lp.blocks {
				if k == bi || innerLoop[k] != li {
					continue
				}
				for _, vid := range fn.Blocks[k].Values {
					if fn.Values[vid].Op == mir.OpPreemptCheck {
						preemptID = vid
						preemptBlk = k
						break
					}
				}
				if preemptID != mir.NoValue {
					break
				}
			}
		}
		if preemptID == mir.NoValue || fn.Values[preemptID].AuxInt != 0 {
			continue
		}
		loopBlocks := len(lp.blocks)
		hasCall := false
		hasHeaderBlockingOrAtomic := false
		hasBlockingOrForeign := false
		hasAtomicIntrinsic := false
		hasInnerMaskGuard := false
		for _, k := range lp.blocks {
			// A block belongs to the loop's header/condition if it is the header
			// itself, or (when OpPreemptCheck is in for.body) if it is not dominated
			// by for.body.
			isHeaderOrCond := (k == bi) || (preemptBlk != bi && !dt.Dominates(mir.BlockID(preemptBlk), mir.BlockID(k)))
			for _, vid := range fn.Blocks[k].Values {
				v := &fn.Values[vid]
				switch v.Op {
				case mir.OpChanSend, mir.OpChanRecv, mir.OpChanTrySend, mir.OpChanTryRecv, mir.OpChanSelect,
					mir.OpCoroSuspend, mir.OpForeignCall:
					hasBlockingOrForeign = true
					if isHeaderOrCond {
						hasHeaderBlockingOrAtomic = true
					}
				case mir.OpCall:
					if strings.HasPrefix(v.AuxSym, "sync/atomic.") {
						hasAtomicIntrinsic = true
						if isHeaderOrCond {
							hasHeaderBlockingOrAtomic = true
						}
					} else if isPureLeaf == nil || v.AuxSym == "" || v.AuxSym == fn.Name || !isPureLeaf(v.AuxSym) {
						hasCall = true
					}
				case mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpGoSpawn:
					hasCall = true
				case mir.OpIntrinsic:
					if v.AuxInt >= 0 {
						hasAtomicIntrinsic = true
						if isHeaderOrCond {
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
		if !hasCall && !hasBlockingOrForeign && !hasAtomicIntrinsic && hasInnerMaskGuard && loopBlocks <= 24 {
			fn.Values[preemptID].AuxInt = DefaultStripMineChunk
			stats.LoopsStripped++
			continue
		}
		// Multi-block dispatch loops (12..47 blocks whose header has no blocking/atomic
		// op) safely coarsen to a 256-iter register countdown (~100 ns latency).
		// Giant switch/bytecode interpreter loops (>= 48 blocks) have extreme register
		// pressure where an extra live countdown register spills and reloads on every
		// single iteration (2 stack ops/iter), so keep them on a zero-register direct
		// L1-cached flag poll (AuxInt == 0) instead!
		if loopBlocks >= 12 && loopBlocks < 48 && !hasHeaderBlockingOrAtomic {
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

// isStripMineStackAddr mirrors gcpass.PruneWriteBarriers's stack-address check.
func isStripMineStackAddr(fn *mir.Func, id mir.ValueID) bool {
	for depth := 0; depth < 8 && id != mir.NoValue && int(id) < len(fn.Values); depth++ {
		v := &fn.Values[id]
		switch v.Op {
		case mir.OpAlloc:
			return true
		case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpConvert, mir.OpUnsafeAdd:
			args := fn.ValueArgs(id)
			if len(args) < 1 {
				return false
			}
			id = args[0]
		default:
			return false
		}
	}
	return false
}

// isHeapPtrStore returns true when an OpStore writes a pointer-containing value
// to non-stack memory (and will therefore be lowered to OpWriteBarrier by
// gcpass.PruneWriteBarriers after mir/pass completes).
func isHeapPtrStore(fn *mir.Func, types []hir.TypeDesc, vid mir.ValueID) bool {
	if len(types) == 0 {
		return false
	}
	v := &fn.Values[vid]
	if (v.Flags & mir.FlagNoScan) != 0 {
		return false
	}
	args := fn.ValueArgs(vid)
	if len(args) < 2 {
		return false
	}
	dst, val := args[0], args[1]
	if isStripMineStackAddr(fn, dst) {
		return false
	}
	if val != mir.NoValue && int(val) < len(fn.Values) {
		if fn.Values[val].Op == mir.OpHeapAlloc {
			return true
		}
		vt := fn.Values[val].Type
		if vt != 0 && int(vt) < len(types) {
			return types[vt].HasPointers
		}
		if dst != mir.NoValue && int(dst) < len(fn.Values) {
			dt := fn.Values[dst].Type
			if dt != 0 && int(dt) < len(types) && types[dt].Kind == hir.TypePointer {
				et := types[dt].Elem
				if et != 0 && int(et) < len(types) && types[et].HasPointers {
					return true
				}
			}
		}
	}
	return false
}

// isVaryingHeapPtrLoad detects pointer-chasing loads (e.g. `nodes[i]` returning *Node
// or `n.Alt` loaded from another heap pointer) that cannot be auto-vectorized and
// can run for many milliseconds over large DRAM pointer graphs, so they must retain
// GC safepoint polls to bound concurrent GC STW entry latency.
func isVaryingHeapPtrLoad(fn *mir.Func, types []hir.TypeDesc, vid mir.ValueID) bool {
	if len(types) == 0 {
		return false
	}
	v := &fn.Values[vid]
	if v.Type == 0 || int(v.Type) >= len(types) || types[v.Type].Kind != hir.TypePointer {
		return false
	}
	if v.Op == mir.OpSliceIndex {
		return true
	}
	if v.Op != mir.OpLoad {
		return false
	}
	args := fn.ValueArgs(vid)
	if len(args) < 1 {
		return false
	}
	addr := args[0]
	if isStripMineStackAddr(fn, addr) {
		return false
	}
	for depth := 0; depth < 8 && addr != mir.NoValue && int(addr) < len(fn.Values); depth++ {
		av := &fn.Values[addr]
		switch av.Op {
		case mir.OpSliceElemAddr, mir.OpSliceIndex, mir.OpPhi:
			return true
		case mir.OpLoad:
			// Chained load through a non-stack pointer (e.g. n := nodes[i]; alt := n.Alt),
			// ignoring simple reloads of a local pointer variable from its stack OpAlloc.
			aargs := fn.ValueArgs(addr)
			if len(aargs) < 1 || isStripMineStackAddr(fn, aargs[0]) {
				return false
			}
			return true
		case mir.OpFieldAddr, mir.OpConvert, mir.OpUnsafeAdd:
			aargs := fn.ValueArgs(addr)
			if len(aargs) < 1 {
				return false
			}
			addr = aargs[0]
		default:
			return false
		}
	}
	return false
}

func blockValuesSafeForStripMine(fn *mir.Func, types []hir.TypeDesc, blk *mir.Block, isHeader bool, ownPreemptID mir.ValueID, isPureLeaf func(string) bool) bool {
	for _, vid := range blk.Values {
		v := &fn.Values[vid]
		switch v.Op {
		case mir.OpCall:
			if strings.HasPrefix(v.AuxSym, "sync/atomic.") ||
				isPureLeaf == nil || v.AuxSym == "" || v.AuxSym == fn.Name || !isPureLeaf(v.AuxSym) {
				return false
			}
		case mir.OpWriteBarrier:
			// Loops mutating heap pointers under concurrent GC must retain GC safepoint
			// polls so STW pause latency stays bounded even on large pointer-swap loops.
			return false
		case mir.OpStore:
			if isHeapPtrStore(fn, types, vid) {
				return false
			}
		case mir.OpSliceIndex, mir.OpLoad:
			if isVaryingHeapPtrLoad(fn, types, vid) {
				return false
			}
		case mir.OpForeignCall, mir.OpIfaceInvoke, mir.OpCallClosure,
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
			// In loop body, ignore this loop's own body-entry OpPreemptCheck;
			// only allow nested loops whose own check has already been proven
			// countable & call-free (AuxInt > 0).
			if !isHeader && vid != ownPreemptID && v.AuxInt <= 0 {
				return false
			}
		}
	}
	return true
}

func isLocalInductionValue(fn *mir.Func, hdr mir.BlockID, arg mir.ValueID, storedAlloc map[mir.ValueID]bool, depth int) bool {
	if depth > 4 || arg == mir.NoValue || int(arg) >= len(fn.Values) {
		return false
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
	switch av.Op {
	case mir.OpConvert:
		if av.ArgLen > 0 {
			return isLocalInductionValue(fn, hdr, fn.Args[av.ArgOff], storedAlloc, depth+1)
		}
	case mir.OpAdd:
		// Recognize shifted induction bounds like `for i := 0; i+3 < n; i += 4`.
		if av.ArgLen >= 2 {
			a0, a1 := fn.Args[av.ArgOff], fn.Args[av.ArgOff+1]
			return isLocalInductionValue(fn, hdr, a0, storedAlloc, depth+1) ||
				isLocalInductionValue(fn, hdr, a1, storedAlloc, depth+1)
		}
	case mir.OpSub:
		if av.ArgLen >= 2 {
			return isLocalInductionValue(fn, hdr, fn.Args[av.ArgOff], storedAlloc, depth+1)
		}
	}
	return false
}

func hasLocalInductionOperand(fn *mir.Func, hdr mir.BlockID, condV *mir.Value, storedAlloc map[mir.ValueID]bool) bool {
	for i := uint16(0); i < condV.ArgLen; i++ {
		if isLocalInductionValue(fn, hdr, fn.Args[condV.ArgOff+uint32(i)], storedAlloc, 0) {
			return true
		}
	}
	return false
}

func isSimpleCallFreeLoopBody(fn *mir.Func, types []hir.TypeDesc, dt *mir.DomTree, hdr, start, exitBlk mir.BlockID, ownPreemptID mir.ValueID, isPureLeaf func(string) bool) (bool, map[mir.ValueID]bool) {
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
		if steps > 80 || int(cur) >= len(fn.Blocks) {
			return false, nil
		}
		blk := &fn.Blocks[cur]
		if !blockValuesSafeForStripMine(fn, types, blk, false, ownPreemptID, isPureLeaf) {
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
		case mir.TermJump, mir.TermBranch, mir.TermSwitch:
			for _, succ := range blk.Succs {
				if succ == hdr {
					reachesHdr = true
					continue
				}
				if succ == exitBlk {
					// Early `break` exiting this loop is bounded and must not walk post-loop code.
					continue
				}
				if visited[succ] {
					// Backedge to an inner loop header (true dominator backedge, NOT
					// forward joins to a pre-allocated lower-numbered `for.post`/`if.done`
					// block!) is allowed ONLY if that inner loop is already strip-mined.
					if dt.Dominates(succ, cur) {
						innerStripped := false
						if int(succ) < len(fn.Blocks) {
							if pid := findHeaderOrBodyPreempt(fn, &fn.Blocks[succ]); pid != mir.NoValue && fn.Values[pid].AuxInt > 0 {
								innerStripped = true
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
		case mir.TermReturn, mir.TermUnreachable:
			// Early return or panic exit from a call-free loop body is still bounded.
		default:
			return false, nil
		}
	}
	return reachesHdr, storedAlloc
}
