package coro

import (
	"fmt"
	"sort"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// coroRematPlan is the single source of truth for strictly sound pure
// rematerialization across suspend points, shared identically by frame layout,
// spill interference coloring, direct per-site SSA saves, dead-pointer
// clearing, and resume code generation.
type coroRematPlan struct {
	isRemat    []bool
	leaves     [][]mir.ValueID // deduplicated sorted non-const leaf operands for each remat ValueID
	extraBases []mir.ValueID   // sorted non-remat leaves not in liveAcross that must be spilled
}

func (p *coroRematPlan) remats(vid mir.ValueID) bool {
	return p != nil && int(vid) < len(p.isRemat) && p.isRemat[vid]
}

// forEachLeaf invokes fn for every non-rematerialized leaf operand needed to
// reconstruct u (or for u itself when u is not rematerialized).
func (p *coroRematPlan) forEachLeaf(u mir.ValueID, fn func(mir.ValueID)) {
	if p == nil || int(u) >= len(p.isRemat) || !p.isRemat[u] {
		fn(u)
		return
	}
	for _, leaf := range p.leaves[u] {
		fn(leaf)
	}
}

func isZeroSizedNonPtrType(pkg *hir.Package, tid hir.TypeID) bool {
	if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return false
	}
	td := &pkg.Types[tid]
	return (td.Kind == hir.TypeStruct || td.Kind == hir.TypeArray || td.Kind == hir.TypeTuple) &&
		td.Size == 0 && !td.HasPointers
}

func isZeroLeafRematOp(pkg *hir.Package, fn *mir.Func, vid mir.ValueID) bool {
	if int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if !isAddrProducingCoroOp(v.Op) && !v.Op.RequiresMem() && !v.Op.ProducesMem() && isZeroSizedNonPtrType(pkg, v.Type) {
		return true
	}
	switch v.Op {
	case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool,
		mir.OpConstNil, mir.OpConstString, mir.OpConstComplex,
		mir.OpGlobalAddr:
		return true
	case mir.OpMakeClosure:
		args := fn.ValueArgs(vid)
		return len(args) == 1 && int(args[0]) < len(fn.Values) && fn.Values[args[0]].Op == mir.OpConstNil
	default:
		return false
	}
}

// isBackendGCPtrValue reports whether vid has a true pointer-bearing HIR type
// traced as a GC pointer by LLVM/Kova stack allocas and SSA roots (strictly
// excluding hir.TypeUintptr even under FlagUintptrEscapes, because uintptr
// lowers to integer i64 in backend IR and is NOT traced across runtime.GC()
// calls during synchronous execution between suspend points).
func isBackendGCPtrValue(pkg *hir.Package, fn *mir.Func, vid mir.ValueID, ptrSize int64) bool {
	return isPtrBearingCoroValue(pkg, fn, vid, ptrSize, false)
}

func isPtrBearingCoroValue(pkg *hir.Package, fn *mir.Func, vid mir.ValueID, ptrSize int64, uintptrEscapes bool) bool {
	if int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if isAddrProducingCoroOp(v.Op) {
		return true
	}
	if v.Type == 0 || pkg == nil || int(v.Type) >= len(pkg.Types) {
		return false
	}
	if uintptrEscapes && pkg.Types[v.Type].Kind == hir.TypeUintptr {
		return true
	}
	_, _, hasPtr := typeLayoutInfo(pkg, v.Type, ptrSize)
	return hasPtr
}

func coroValueSize(pkg *hir.Package, fn *mir.Func, vid mir.ValueID, ptrSize int64) int64 {
	if int(vid) >= len(fn.Values) {
		return ptrSize
	}
	v := &fn.Values[vid]
	if isAddrProducingCoroOp(v.Op) {
		return ptrSize
	}
	sz, _, _ := typeLayoutInfo(pkg, v.Type, ptrSize)
	return sz
}

// isRematAddrChainOp reports whether vid is a 1-base pointer/address derivation
// step (OpFieldAddr, OpUnsafeAdd/OpPtrIndex with constant offset, or pointer-to-
// pointer OpConvert) that preserves the base object's GC reachability.
func isRematAddrChainOp(pkg *hir.Package, fn *mir.Func, vid mir.ValueID, ptrSize int64, uintptrEscapes bool) (base mir.ValueID, ok bool) {
	if int(vid) >= len(fn.Values) {
		return mir.NoValue, false
	}
	v := &fn.Values[vid]
	args := fn.ValueArgs(vid)
	switch v.Op {
	case mir.OpFieldAddr:
		if len(args) >= 1 && int(args[0]) < len(fn.Values) {
			return args[0], true
		}
	case mir.OpUnsafeAdd, mir.OpPtrIndex:
		if len(args) >= 2 && int(args[0]) < len(fn.Values) && int(args[1]) < len(fn.Values) &&
			fn.Values[args[1]].Op == mir.OpConstInt &&
			isBackendGCPtrValue(pkg, fn, args[0], ptrSize) {
			return args[0], true
		}
	case mir.OpConvert:
		// Only rematerialize pointer->pointer casts when BOTH endpoints are true
		// backend-traced GC pointers. NEVER rematerialize unsafe.Pointer/*T from
		// uintptr (even under FlagUintptrEscapes), or runtime.GC() after resume
		// will lose the ptr-typed keepalive root while the value sits in an i64 slot!
		if isPureCoroConvert(pkg, fn, vid) && len(args) == 1 &&
			isBackendGCPtrValue(pkg, fn, vid, ptrSize) &&
			isBackendGCPtrValue(pkg, fn, args[0], ptrSize) {
			return args[0], true
		}
	}
	return mir.NoValue, false
}

// isRematPureExprStep reports whether vid is a strictly pure, non-trapping,
// non-memory-reading expression eligible for bounded-depth rematerialization.
// CRITICAL SOUNDNESS BOUNDARY: OpLoad and all memory/side-effecting ops are
// strictly rejected, and non-GC-pointer -> GC-pointer OpConvert (including
// uintptr -> unsafe.Pointer/*T under FlagUintptrEscapes) is strictly rejected
// so backend GC root tracing is never weakened.
func isRematPureExprStep(pkg *hir.Package, fn *mir.Func, vid mir.ValueID, ptrSize int64, uintptrEscapes bool) bool {
	if !isPureNonTrappingCoroOp(pkg, fn, vid) {
		return false
	}
	v := &fn.Values[vid]
	args := fn.ValueArgs(vid)
	switch v.Op {
	case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstNil,
		mir.OpConstString, mir.OpConstComplex, mir.OpGlobalAddr:
		return true
	case mir.OpConvert:
		// Never rematerialize a backend-traced GC pointer from a non-GC-pointer
		// (e.g. uintptr -> unsafe.Pointer / *T, even when FlagUintptrEscapes is set).
		if isBackendGCPtrValue(pkg, fn, vid, ptrSize) &&
			(len(args) < 1 || !isBackendGCPtrValue(pkg, fn, args[0], ptrSize)) {
			return false
		}
		return true
	case mir.OpFieldAddr, mir.OpUnsafeAdd, mir.OpPtrIndex, mir.OpSliceElemAddr,
		mir.OpStringLen, mir.OpSliceCap, mir.OpUnsafeData,
		mir.OpFieldExtract, mir.OpExtractTuple,
		mir.OpComplexReal, mir.OpComplexImag,
		mir.OpMakeClosure,
		mir.OpAdd, mir.OpSub, mir.OpMul,
		mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor,
		mir.OpShl, mir.OpShr,
		mir.OpNeg, mir.OpNot,
		mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
		mir.OpSelect:
		return true
	default:
		return false
	}
}

// computeLiveSitesByVal computes, for each ValueID, the exact bitmask of suspend
// sites in sites that the value crosses. Used to guarantee that rematerializing
// a non-pointer value (e.g. len(s)) from a pointer-bearing leaf (e.g. slice s)
// never extends the pointer's lifetime across a suspend site where it was dead.
func computeLiveSitesByVal(fn *mir.Func, sites []mir.ValueID) [][]uint64 {
	nVals := len(fn.Values)
	nBlks := len(fn.Blocks)
	nSites := len(sites)
	if nVals == 0 || nBlks == 0 || nSites == 0 {
		return nil
	}
	nWords := (nSites + 63) / 64
	siteIdx := make([]int, nVals)
	for i := range siteIdx {
		siteIdx[i] = -1
	}
	for si, sv := range sites {
		if int(sv) < nVals {
			siteIdx[sv] = si
		}
	}

	type blkSite struct {
		pos int
		idx int
	}
	blockSites := make([][]blkSite, nBlks)
	preds := make([][]int, nBlks)
	defBlk := make([]int, nVals)
	defPos := make([]int, nVals)
	for i := range defBlk {
		defBlk[i] = -1
		defPos[i] = -1
	}

	type valUse struct {
		blk int
		pos int
	}
	usesByVal := make([][]valUse, nVals)

	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		for _, s := range b.Succs {
			si := int(s)
			if si >= 0 && si < nBlks {
				preds[si] = append(preds[si], bi)
			}
		}
		for pos, vid := range b.Values {
			vi := int(vid)
			if vi < 0 || vi >= nVals {
				continue
			}
			defBlk[vi] = bi
			defPos[vi] = pos
			if sidx := siteIdx[vi]; sidx >= 0 {
				blockSites[bi] = append(blockSites[bi], blkSite{pos: pos, idx: sidx})
			}
			v := &fn.Values[vi]
			args := fn.ValueArgs(vid)
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for k, a := range args {
					ai := int(a)
					if ai >= 0 && ai < nVals && k < len(b.Preds) {
						pb := int(b.Preds[k])
						if pb >= 0 && pb < nBlks {
							usesByVal[ai] = append(usesByVal[ai], valUse{blk: pb, pos: len(fn.Blocks[pb].Values)})
						}
					}
				}
				continue
			}
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				ai := int(args[k])
				if ai >= 0 && ai < nVals {
					usesByVal[ai] = append(usesByVal[ai], valUse{blk: bi, pos: pos})
				}
			}
		}
		termPos := len(b.Values)
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			usesByVal[b.Cond] = append(usesByVal[b.Cond], valUse{blk: bi, pos: termPos})
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			usesByVal[b.RetVal] = append(usesByVal[b.RetVal], valUse{blk: bi, pos: termPos})
		}
	}

	unwindBlks := computeUnwindBlocks(fn)
	out := make([][]uint64, nVals)
	visited := make([]uint32, nBlks)
	var epoch uint32
	work := make([]int, 0, 32)

	for vi := 0; vi < nVals; vi++ {
		uses := usesByVal[vi]
		if len(uses) == 0 {
			continue
		}
		dBlk := defBlk[vi]
		dPos := defPos[vi]
		var mask []uint64
		markSite := func(idx int) {
			if mask == nil {
				mask = make([]uint64, nWords)
			}
			mask[idx>>6] |= uint64(1) << uint(idx&63)
		}
		markAllSites := func() {
			if mask == nil {
				mask = make([]uint64, nWords)
			}
			for si := 0; si < nSites; si++ {
				mask[si>>6] |= uint64(1) << uint(si&63)
			}
		}

		epoch++
		if epoch == 0 {
			for i := range visited {
				visited[i] = 0
			}
			epoch = 1
		}
		work = work[:0]
		allMarked := false
		for _, u := range uses {
			if unwindBlks[mir.BlockID(u.blk)] && (dBlk < 0 || !unwindBlks[mir.BlockID(dBlk)]) {
				markAllSites()
				allMarked = true
				break
			}
			if u.blk == dBlk && u.pos > dPos {
				for _, bs := range blockSites[dBlk] {
					if bs.pos > dPos && bs.pos < u.pos {
						markSite(bs.idx)
					}
				}
				continue
			}
			for _, bs := range blockSites[u.blk] {
				if bs.pos < u.pos {
					markSite(bs.idx)
				}
			}
			for _, p := range preds[u.blk] {
				if visited[p] != epoch {
					visited[p] = epoch
					work = append(work, p)
				}
			}
		}
		for !allMarked && len(work) > 0 {
			p := work[len(work)-1]
			work = work[:len(work)-1]
			if p == dBlk {
				for _, bs := range blockSites[p] {
					if bs.pos > dPos {
						markSite(bs.idx)
					}
				}
				continue
			}
			for _, bs := range blockSites[p] {
				markSite(bs.idx)
			}
			for _, pp := range preds[p] {
				if visited[pp] != epoch {
					visited[pp] = epoch
					work = append(work, pp)
				}
			}
		}
		out[vi] = mask
	}
	return out
}

func siteMaskSubset(sub, sup []uint64) bool {
	if len(sub) == 0 {
		return true
	}
	if len(sup) < len(sub) {
		return false
	}
	for i := range sub {
		if (sub[i] &^ sup[i]) != 0 {
			return false
		}
	}
	return true
}

// buildCoroRematPlan constructs the exact rematerialization plan for all
// liveAcross values in fn, balancing frame size reduction, GC reachability,
// and resume recomputation cost.
func buildCoroRematPlan(
	fn *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	liveAcross []mir.ValueID,
	liveAllocSet map[mir.ValueID]bool,
	ptrSize int64,
	uintptrEscapes bool,
) *coroRematPlan {
	nVals := len(fn.Values)
	plan := &coroRematPlan{
		isRemat: make([]bool, nVals),
		leaves:  make([][]mir.ValueID, nVals),
	}
	if nVals == 0 || len(liveAcross) == 0 {
		return plan
	}

	liveSet := make([]bool, nVals)
	for _, vid := range liveAcross {
		if int(vid) < nVals {
			liveSet[vid] = true
		}
	}

	// Phase 1: Always rematerialize 0-leaf constants/globals/nil-closures AND
	// pointer-preserving address derivation chains (OpFieldAddr, OpUnsafeAdd/
	// OpPtrIndex with const offset, ptr->ptr OpConvert) up to depth 8.
	extraBaseSet := make(map[mir.ValueID]bool)
	for _, vid := range liveAcross {
		if int(vid) >= nVals {
			continue
		}
		v := &fn.Values[vid]
		if v.Op == mir.OpAlloc || v.Op == mir.OpInitMem || ((v.Flags&mir.FlagIsMem) != 0 && v.Type == 0) {
			continue
		}
		if isZeroLeafRematOp(pkg, fn, vid) {
			plan.isRemat[vid] = true
			continue
		}
		// Walk pointer-preserving address derivation chain.
		cur := vid
		steps := 0
		for steps < 8 {
			base, ok := isRematAddrChainOp(pkg, fn, cur, ptrSize, uintptrEscapes)
			if !ok {
				break
			}
			cur = base
			steps++
		}
		if steps > 0 && cur != vid && int(cur) < nVals {
			if isZeroLeafRematOp(pkg, fn, cur) {
				plan.isRemat[vid] = true
			} else if fn.Values[cur].Op == mir.OpAlloc || coroValueSize(pkg, fn, cur, ptrSize) <= ptrSize {
				plan.isRemat[vid] = true
				plan.leaves[vid] = []mir.ValueID{cur}
				if fn.Values[cur].Op != mir.OpAlloc && !liveSet[cur] {
					extraBaseSet[cur] = true
				}
			}
		}
	}

	// Build the set of values already guaranteed to live in the frame (either
	// non-remat liveAcross values, live OpAllocs, or Phase-1 address-chain bases).
	inFrameBase := make([]bool, nVals)
	for _, vid := range liveAcross {
		if int(vid) < nVals && !plan.isRemat[vid] {
			v := &fn.Values[vid]
			if v.Op != mir.OpInitMem && !((v.Flags&mir.FlagIsMem) != 0 && v.Type == 0) && !isVoidType(pkg, v.Type) {
				inFrameBase[vid] = true
			}
		}
	}
	for aid := range liveAllocSet {
		if int(aid) < nVals {
			inFrameBase[aid] = true
		}
	}
	for base := range extraBaseSet {
		if int(base) < nVals {
			inFrameBase[base] = true
		}
	}

	// Phase 2: Bounded-depth (<= 3) pure expression rematerialization.
	// Collect candidate pure expressions and their non-const leaf operands.
	liveSites := computeLiveSitesByVal(fn, sites)

	type candInfo struct {
		vid       mir.ValueID
		leaves    []mir.ValueID
		allInBase bool
	}
	var phase2Cands []candInfo
	sharedScalarLeafCount := make(map[mir.ValueID]int)

	const maxRematDepth = 3
	var collectLeaves func(cur mir.ValueID, depth int, out *[]mir.ValueID) bool
	collectLeaves = func(cur mir.ValueID, depth int, out *[]mir.ValueID) bool {
		if int(cur) >= nVals {
			return false
		}
		if isZeroLeafRematOp(pkg, fn, cur) {
			return true
		}
		if plan.isRemat[cur] {
			for _, lf := range plan.leaves[cur] {
				*out = append(*out, lf)
			}
			return true
		}
		// Stop at an already-in-frame value (or OpAlloc/OpParam) at depth > 0 so
		// we reuse the already-spilled value directly instead of expanding further.
		if depth > 0 && (inFrameBase[cur] || fn.Values[cur].Op == mir.OpAlloc || fn.Values[cur].Op == mir.OpParam) {
			*out = append(*out, cur)
			return true
		}
		if depth >= maxRematDepth || !isRematPureExprStep(pkg, fn, cur, ptrSize, uintptrEscapes) {
			if depth == 0 {
				return false
			}
			// Leaf value that would need to be in the frame.
			v := &fn.Values[cur]
			if v.Op == mir.OpInitMem || ((v.Flags&mir.FlagIsMem) != 0 && v.Type == 0) || isVoidType(pkg, v.Type) {
				return false
			}
			*out = append(*out, cur)
			return true
		}
		args := fn.ValueArgs(cur)
		for _, a := range args {
			if !collectLeaves(a, depth+1, out) {
				return false
			}
			if len(*out) > 4 {
				return false
			}
		}
		return true
	}

	dedupLeaves := func(in []mir.ValueID) []mir.ValueID {
		if len(in) <= 1 {
			return in
		}
		sort.Slice(in, func(i, j int) bool { return in[i] < in[j] })
		out := in[:1]
		for i := 1; i < len(in); i++ {
			if in[i] != in[i-1] {
				out = append(out, in[i])
			}
		}
		return out
	}

	// Ensure no candidate rematerializes from another candidate in a cycle (DAG only,
	// automatic in valid SSA) and never violates GC lifetime bounds.
	for _, vid := range liveAcross {
		if int(vid) >= nVals || plan.isRemat[vid] {
			continue
		}
		v := &fn.Values[vid]
		if v.Op == mir.OpAlloc || v.Op == mir.OpInitMem || ((v.Flags&mir.FlagIsMem) != 0 && v.Type == 0) || isVoidType(pkg, v.Type) {
			continue
		}
		if !isRematPureExprStep(pkg, fn, vid, ptrSize, uintptrEscapes) {
			continue
		}
		var rawLeaves []mir.ValueID
		if !collectLeaves(vid, 0, &rawLeaves) {
			continue
		}
		leaves := dedupLeaves(rawLeaves)
		if len(leaves) == 0 {
			// Pure expression over constants only -> always free to rematerialize!
			plan.isRemat[vid] = true
			inFrameBase[vid] = false
			continue
		}

		// GC lifetime safety guard: if vid is non-pointer (e.g. len(s), cap(s),
		// cmp(p, nil), scalar field extract), NEVER rematerialize from a pointer-
		// bearing leaf u unless u is ALREADY live at every suspend site where vid
		// is live!
		vHasPtr := isPtrBearingCoroValue(pkg, fn, vid, ptrSize, uintptrEscapes)
		gcSafe := true
		allInBase := true
		for _, lf := range leaves {
			if !inFrameBase[lf] {
				allInBase = false
			}
			if !vHasPtr && isPtrBearingCoroValue(pkg, fn, lf, ptrSize, uintptrEscapes) {
				if !inFrameBase[lf] || liveSites == nil || !siteMaskSubset(liveSites[vid], liveSites[lf]) {
					gcSafe = false
					break
				}
			}
			// Never pull an un-spilled pointer leaf into the frame for a general
			// expression (Phase 1 already handled base-preserving address chains).
			if !inFrameBase[lf] && isPtrBearingCoroValue(pkg, fn, lf, ptrSize, uintptrEscapes) {
				gcSafe = false
				break
			}
		}
		if !gcSafe {
			continue
		}

		phase2Cands = append(phase2Cands, candInfo{
			vid:       vid,
			leaves:    leaves,
			allInBase: allInBase,
		})
		if !allInBase && len(leaves) == 1 {
			lf := leaves[0]
			if !isPtrBearingCoroValue(pkg, fn, lf, ptrSize, uintptrEscapes) &&
				coroValueSize(pkg, fn, lf, ptrSize) <= coroValueSize(pkg, fn, vid, ptrSize) {
				sharedScalarLeafCount[lf]++
			}
		}
	}

	// Commit profitable Phase-2 candidates in reverse topological order? No: if
	// candidate A uses candidate B as a leaf, we must ensure B is NOT also marked
	// remat unless A's leaves are flattened (or we simply pin any leaf of a
	// committed remat candidate so it stays in the frame!). Pinning leaves first
	// guarantees 100% consistency with zero cascading unspilled dependencies.
	pinnedLeaf := make([]bool, nVals)
	for _, vid := range liveAcross {
		if plan.isRemat[vid] {
			for _, lf := range plan.leaves[vid] {
				pinnedLeaf[lf] = true
			}
		}
	}
	for _, c := range phase2Cands {
		if pinnedLeaf[c.vid] {
			continue
		}
		profitable := false
		if c.allInBase {
			// Verify none of c.leaves was already turned into remat during Phase 2.
			leavesOK := true
			for _, lf := range c.leaves {
				if plan.isRemat[lf] {
					leavesOK = false
					break
				}
			}
			profitable = leavesOK
		} else if len(c.leaves) == 1 && sharedScalarLeafCount[c.leaves[0]] >= 2 {
			profitable = true
		}
		if !profitable {
			continue
		}
		plan.isRemat[c.vid] = true
		plan.leaves[c.vid] = c.leaves
		inFrameBase[c.vid] = false
		for _, lf := range c.leaves {
			pinnedLeaf[lf] = true
			if fn.Values[lf].Op != mir.OpAlloc && !liveSet[lf] && !extraBaseSet[lf] {
				extraBaseSet[lf] = true
			}
		}
	}

	if len(extraBaseSet) > 0 {
		plan.extraBases = make([]mir.ValueID, 0, len(extraBaseSet))
		for b := range extraBaseSet {
			plan.extraBases = append(plan.extraBases, b)
		}
		sort.Slice(plan.extraBases, func(i, j int) bool { return plan.extraBases[i] < plan.extraBases[j] })
	}
	return plan
}

// verifyNativeFrameLayout checks all structural, GC PtrData/PtrBitmap, and
// rematerialization soundness invariants on fl.
func verifyNativeFrameLayout(
	fn *mir.Func,
	pkg *hir.Package,
	fl *nativeFrameLayout,
	ptrSize int64,
	uintptrEscapes bool,
) error {
	if fl == nil {
		return fmt.Errorf("mir/coro verify: nil nativeFrameLayout")
	}
	if len(fl.Fields) < 4 {
		return fmt.Errorf("mir/coro verify: %s frame has %d fields, want >= 4 header fields", fn.Name, len(fl.Fields))
	}
	if fl.Fields[0].Offset != 0 || !fl.Fields[0].HasPointers ||
		fl.Fields[1].Offset != ptrSize || fl.Fields[1].HasPointers ||
		fl.Fields[2].Offset != ptrSize+8 || fl.Fields[2].HasPointers ||
		fl.Fields[3].Offset != ptrSize+12 || fl.Fields[3].HasPointers {
		return fmt.Errorf("mir/coro verify: %s invalid 24B frame header layout", fn.Name)
	}
	if fl.Size < 24 || fl.Align <= 0 || fl.Size%fl.Align != 0 {
		return fmt.Errorf("mir/coro verify: %s invalid frame size=%d align=%d", fn.Name, fl.Size, fl.Align)
	}
	if fl.PtrData < ptrSize || fl.PtrData > fl.Size {
		return fmt.Errorf("mir/coro verify: %s invalid PtrData=%d (Size=%d)", fn.Name, fl.PtrData, fl.Size)
	}

	// Verify all pointer-bearing payload fields precede all scalar payload fields,
	// and every scalar payload field starts at or after tight PtrData.
	seenScalarPayload := false
	for i := 4; i < len(fl.Fields); i++ {
		f := fl.Fields[i]
		if f.HasPointers {
			if seenScalarPayload {
				return fmt.Errorf("mir/coro verify: %s pointer field %q (off=%d) placed after scalar field", fn.Name, f.Name, f.Offset)
			}
			if f.Offset < 0 || f.Offset >= fl.PtrData {
				return fmt.Errorf("mir/coro verify: %s pointer field %q off=%d outside [0, PtrData=%d)", fn.Name, f.Name, f.Offset, fl.PtrData)
			}
		} else {
			seenScalarPayload = true
			if f.Offset < fl.PtrData {
				return fmt.Errorf("mir/coro verify: %s scalar field %q (off=%d) placed before PtrData=%d", fn.Name, f.Name, f.Offset, fl.PtrData)
			}
		}
	}

	// Independently recompute PtrBitmap across [0, Size) and verify exact equality
	// with both fl.PtrData and fl.PtrBitmap.
	maxWords := (fl.Size + ptrSize - 1) / ptrSize
	fullBM := make([]uint64, (maxWords+63)/64)
	for _, f := range fl.Fields {
		if !f.HasPointers {
			continue
		}
		if uintptrEscapes && int(f.Type) < len(pkg.Types) && pkg.Types[f.Type].Kind == hir.TypeUintptr {
			w := f.Offset / ptrSize
			if w >= 0 && int(w/64) < len(fullBM) {
				fullBM[w/64] |= 1 << uint(w%64)
			}
			continue
		}
		markTypePointerBits(pkg, f.Type, f.Offset, ptrSize, fullBM)
	}
	wantHighest := int64(-1)
	for wi := len(fullBM) - 1; wi >= 0; wi-- {
		if fullBM[wi] != 0 {
			for b := 63; b >= 0; b-- {
				if (fullBM[wi] & (uint64(1) << uint(b))) != 0 {
					wantHighest = int64(wi)*64 + int64(b)
					break
				}
			}
			break
		}
	}
	wantPtrData := int64(0)
	if wantHighest >= 0 {
		wantPtrData = (wantHighest + 1) * ptrSize
	}
	if wantPtrData != fl.PtrData {
		return fmt.Errorf("mir/coro verify: %s PtrData=%d, want exact %d", fn.Name, fl.PtrData, wantPtrData)
	}
	numWords := (wantPtrData + ptrSize - 1) / ptrSize
	wantBM := make([]uint64, (numWords+63)/64)
	copy(wantBM, fullBM)
	if len(wantBM) != len(fl.PtrBitmap) {
		return fmt.Errorf("mir/coro verify: %s PtrBitmap len=%d, want %d", fn.Name, len(fl.PtrBitmap), len(wantBM))
	}
	for i := range wantBM {
		if wantBM[i] != fl.PtrBitmap[i] {
			return fmt.Errorf("mir/coro verify: %s PtrBitmap[%d]=0x%x, want 0x%x", fn.Name, i, fl.PtrBitmap[i], wantBM[i])
		}
	}

	// Verify AllocField / SpillField bounds.
	for vid, fidx := range fl.AllocField {
		if fidx < 4 || int(fidx) >= len(fl.Fields) {
			return fmt.Errorf("mir/coro verify: %s AllocField[v%d]=%d out of range", fn.Name, vid, fidx)
		}
	}
	for vid, fidx := range fl.SpillField {
		if fidx < 4 || int(fidx) >= len(fl.Fields) {
			return fmt.Errorf("mir/coro verify: %s SpillField[v%d]=%d out of range", fn.Name, vid, fidx)
		}
	}

	// Verify rematerialization plan soundness: NO memory-reading or side-effecting op
	// is ever marked rematerializable, NO backend-traced GC pointer is rematerialized
	// solely from non-GC-pointer leaves (e.g. uintptr under FlagUintptrEscapes), and
	// every remat leaf is backed in the frame!
	if fl.Remat != nil {
		for vi, isR := range fl.Remat.isRemat {
			if !isR || vi >= len(fn.Values) {
				continue
			}
			vid := mir.ValueID(vi)
			v := &fn.Values[vi]
			if v.Op == mir.OpLoad || v.Op.RequiresMem() || v.Op.ProducesMem() {
				return fmt.Errorf("mir/coro verify: %s unsound remat of memory/side-effect op v%d (%v)", fn.Name, vi, v.Op)
			}
			isGCPtr := isBackendGCPtrValue(pkg, fn, vid, ptrSize)
			if v.Op == mir.OpConvert && isGCPtr {
				args := fn.ValueArgs(vid)
				if len(args) < 1 || !isBackendGCPtrValue(pkg, fn, args[0], ptrSize) {
					return fmt.Errorf("mir/coro verify: %s unsound remat of non-ptr->GC-ptr OpConvert v%d", fn.Name, vi)
				}
			}
			hasGCPtrLeaf := false
			for _, lf := range fl.Remat.leaves[vi] {
				if int(lf) >= len(fn.Values) {
					return fmt.Errorf("mir/coro verify: %s remat v%d leaf v%d out of range", fn.Name, vi, lf)
				}
				if isBackendGCPtrValue(pkg, fn, lf, ptrSize) {
					hasGCPtrLeaf = true
				}
				if fn.Values[lf].Op == mir.OpAlloc {
					continue
				}
				if _, hasSpill := fl.SpillField[lf]; !hasSpill {
					return fmt.Errorf("mir/coro verify: %s remat v%d leaf v%d missing from SpillField", fn.Name, vi, lf)
				}
			}
			if isGCPtr && len(fl.Remat.leaves[vi]) > 0 && !hasGCPtrLeaf {
				return fmt.Errorf("mir/coro verify: %s remat of GC pointer v%d has no GC-pointer-typed leaf", fn.Name, vi)
			}
		}
	}

	return nil
}
