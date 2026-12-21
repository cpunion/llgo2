package coro

import (
	"fmt"
	"math/bits"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func buildNativeFrameLayout(
	fn *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	liveAcross []mir.ValueID,
	hasDynDefer bool,
	hasDStackEH bool,
	ptrSize int64,
) *nativeFrameLayout {
	fl := &nativeFrameLayout{
		ChildFieldIdx:  0,
		ResumeFieldIdx: 1,
		StateFieldIdx:  2,
		FlagsFieldIdx:  3,
		DynDeferField:  -1,
		DStackEHField:  -1,
		AllocField:     make(map[mir.ValueID]int32),
		SpillField:     make(map[mir.ValueID]int32),
		DeferAllocSet:  make(map[mir.ValueID]bool),
	}

	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
	uint64Tid := ensureBasicType(pkg, hir.TypeUint64, 8, 8)
	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	uint32Tid := ensureBasicType(pkg, hir.TypeUint32, 4, 4)

	uintptrEscapes := false
	for i := range pkg.Funcs {
		if pkg.Str(pkg.Funcs[i].Sym) == fn.Name && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
			uintptrEscapes = true
			break
		}
	}

	// Identify blocks reachable from defer.unwind so any OpAlloc read during
	// panic unwind is marked in DeferAllocSet (restored before child->resume_fn!).
	unwindBlks := computeUnwindBlocks(fn)
	if len(unwindBlks) > 0 {
		fl.DeferAllocSet[mir.NoValue] = true // sentinel: function has OpDeferPush
	}

	var ptrFields []pendingField
	var scalarFields []pendingField

	addField := func(name string, tid hir.TypeID, bind func(int32)) {
		sz, al, hasPtr := typeLayoutInfo(pkg, tid, ptrSize)
		if uintptrEscapes && int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypeUintptr {
			hasPtr = true
		}
		if sz == 0 {
			return
		}
		pf := pendingField{
			name:        name,
			tid:         tid,
			hasPointers: hasPtr,
			size:        sz,
			align:       al,
			bind:        bind,
		}
		if hasPtr {
			ptrFields = append(ptrFields, pf)
		} else {
			scalarFields = append(scalarFields, pf)
		}
	}

	// Optional dynamic defer save slot (GC pointer).
	if hasDynDefer {
		addField(".dyn_defers", rawPtrTid, func(fidx int32) {
			fl.DynDeferField = fidx
		})
	}
	// Optional Per-G data side-stack EH unwind anchor (non-GC malloc pointer stored as uint64/ptr).
	if hasDStackEH {
		addField(".dstack_eh", rawPtrTid, func(fidx int32) {
			fl.DStackEHField = fidx
		})
	}

	// Build exact value-liveness for OpAllocs so local allocas whose stored value
	// never crosses a suspend site (e.g. loop/block temporaries stored and loaded
	// within the same segment before runtime.GC()) are excluded from the frame.
	liveAllocSet := computeLiveAllocsAcrossSuspends(fn, sites, liveAcross, unwindBlks)

	// Build unified, GC-sound rematerialization plan (constants, globals, nil-env
	// closures, pointer-preserving address chains, and profitable bounded-depth
	// pure expressions) before finalizing AllocField / SpillField.
	rematPlan := buildCoroRematPlan(fn, pkg, sites, liveAcross, liveAllocSet, ptrSize, uintptrEscapes)
	fl.Remat = rematPlan

	// Ensure any OpAlloc referenced as a leaf by a rematerialized address chain
	// (e.g. OpFieldAddr(alloc, idx)) has its backing storage saved in AllocField.
	for vi, isR := range rematPlan.isRemat {
		if !isR {
			continue
		}
		for _, lf := range rematPlan.leaves[vi] {
			if int(lf) < len(fn.Values) && fn.Values[lf].Op == mir.OpAlloc &&
				!strings.HasPrefix(fn.Values[lf].AuxSym, ".sel_v_") &&
				!strings.HasPrefix(fn.Values[lf].AuxSym, ".sel_ok_") {
				liveAllocSet[lf] = true
			}
		}
	}

	// Remaining stack OpAllocs that actually live across a suspend or enter defer.unwind.
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpAlloc {
			continue
		}
		if strings.HasPrefix(v.AuxSym, ".sel_v_") || strings.HasPrefix(v.AuxSym, ".sel_ok_") {
			continue
		}
		vid := mir.ValueID(i)
		if !liveAllocSet[vid] {
			continue
		}
		tid := v.Type
		if tid == 0 {
			tid = ensureBasicType(pkg, hir.TypeInt, ptrSize, ptrSize)
		}
		fname := v.AuxSym
		if fname == "" {
			fname = fmt.Sprintf("slot_%d", i)
		}
		addField(fname, tid, func(fidx int32) {
			fl.AllocField[vid] = fidx
		})
	}

	// Live-across-suspend SSA values (including promoted OpHeapAlloc pointers & OpParams!),
	// excluding values handled by rematPlan and including rematPlan.extraBases.
	allSpillCands := liveAcross
	if len(rematPlan.extraBases) > 0 {
		allSpillCands = make([]mir.ValueID, 0, len(liveAcross)+len(rematPlan.extraBases))
		allSpillCands = append(allSpillCands, liveAcross...)
		allSpillCands = append(allSpillCands, rematPlan.extraBases...)
	}
	type spillCand struct {
		vid mir.ValueID
		tid hir.TypeID
	}
	seenCand := make(map[mir.ValueID]bool, len(allSpillCands))
	var cands []spillCand
	for _, vid := range allSpillCands {
		if seenCand[vid] {
			continue
		}
		seenCand[vid] = true
		v := &fn.Values[vid]
		if v.Op == mir.OpAlloc || v.Op == mir.OpInitMem || ((v.Flags&mir.FlagIsMem) != 0 && v.Type == 0) {
			continue
		}
		if rematPlan.remats(vid) || isZeroLeafRematOp(pkg, fn, vid) {
			continue
		}
		if isVoidType(pkg, v.Type) {
			continue
		}
		spillTid := v.Type
		if v.Op == mir.OpHeapAlloc || v.Op == mir.OpFieldAddr || v.Op == mir.OpSliceElemAddr || v.Op == mir.OpUnsafeAdd || v.Op == mir.OpPtrIndex {
			spillTid = rawPtrTid
		}
		cands = append(cands, spillCand{vid: vid, tid: spillTid})
	}

	// Exact SSA interference-graph slot coloring (up to 256 spill candidates):
	// when two spill candidates share the exact same HIR type (identical size,
	// align, and GC pointer bitmap) and have strictly non-overlapping live ranges,
	// coalesce them into one frame slot. When defer/unwind blocks exist, any
	// candidate referenced in unwindBlks is marked interfering with all others
	// so panic-unwind slots remain isolated while normal spills still coalesce.
	if len(cands) >= 2 && len(cands) <= 256 {
		candVids := make([]mir.ValueID, len(cands))
		for i, c := range cands {
			candVids[i] = c.vid
		}
		interf := computeSpillInterference(fn, candVids, rematPlan, unwindBlks)
		type spillGroup struct {
			tid     hir.TypeID
			members [4]uint64
			vids    []mir.ValueID
		}
		var groups []spillGroup
		for ci, c := range cands {
			bitW, bitM := ci>>6, uint64(1)<<uint(ci&63)
			placed := false
			for gi := range groups {
				if groups[gi].tid != c.tid {
					continue
				}
				if (groups[gi].members[0]&interf[ci][0]) == 0 &&
					(groups[gi].members[1]&interf[ci][1]) == 0 &&
					(groups[gi].members[2]&interf[ci][2]) == 0 &&
					(groups[gi].members[3]&interf[ci][3]) == 0 {
					groups[gi].members[bitW] |= bitM
					groups[gi].vids = append(groups[gi].vids, c.vid)
					placed = true
					break
				}
			}
			if !placed {
				var g spillGroup
				g.tid = c.tid
				g.members[bitW] = bitM
				g.vids = []mir.ValueID{c.vid}
				groups = append(groups, g)
			}
		}
		for gi := range groups {
			vids := groups[gi].vids
			addField(fmt.Sprintf("spill_v%d", vids[0]), groups[gi].tid, func(fidx int32) {
				for _, mv := range vids {
					fl.SpillField[mv] = fidx
				}
			})
		}
	} else {
		for _, c := range cands {
			id := c.vid
			addField(fmt.Sprintf("spill_v%d", id), c.tid, func(fidx int32) {
				fl.SpillField[id] = fidx
			})
		}
	}

	// Uniform 24-byte llgo2_coro_frame_hdr at offset 0:
	//   +0:  .hdr.child     (unsafe.Pointer — GC-traced, bit 0 = 1)
	//   +8:  .hdr.resume_fn (uint64         — non-GC code ptr, bit 1 = 0)
	//   +16: .hdr.state     (int32          — non-GC, bit 2 = 0)
	//   +20: .hdr.flags     (uint32         — non-GC, bit 2 = 0)
	// Followed by ALL pointer-bearing fields [24..PtrData), then scalar tail [PtrData..Size).
	hdrFields := []pendingField{
		{name: ".hdr.child", tid: rawPtrTid, hasPointers: true, size: ptrSize, align: ptrSize},
		{name: ".hdr.resume_fn", tid: uint64Tid, hasPointers: false, size: 8, align: 8},
		{name: ".hdr.state", tid: int32Tid, hasPointers: false, size: 4, align: 4},
		{name: ".hdr.flags", tid: uint32Tid, hasPointers: false, size: 4, align: 4},
	}

	// Pack fields tightly with zero internal alignment padding:
	//  - Pointer-bearing fields: place pure pointer fields BEFORE mixed fields
	//    with trailing non-pointer words (string, slice, mixed structs) so tight
	//    PtrData excludes trailing scalar words; within each group sort by
	//    descending alignment then size.
	//  - Scalar fields: sort by descending alignment then size (e.g. int64, int32, bool).
	trailingNonPtr := func(pf pendingField) int64 {
		if pkg == nil || pf.tid == 0 || int(pf.tid) >= len(pkg.Types) {
			return 0
		}
		td := &pkg.Types[pf.tid]
		switch td.Kind {
		case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature, hir.TypeInterface:
			return 0
		case hir.TypeString:
			return ptrSize
		case hir.TypeSlice:
			return ptrSize * 2
		default:
			if td.PtrBytes > 0 && td.Size > td.PtrBytes {
				return td.Size - td.PtrBytes
			}
			return 0
		}
	}
	sort.SliceStable(ptrFields, func(i, j int) bool {
		ti, tj := trailingNonPtr(ptrFields[i]), trailingNonPtr(ptrFields[j])
		if (ti == 0) != (tj == 0) {
			return ti == 0
		}
		if ptrFields[i].align != ptrFields[j].align {
			return ptrFields[i].align > ptrFields[j].align
		}
		if ti != tj {
			return ti < tj
		}
		return ptrFields[i].size > ptrFields[j].size
	})
	sort.SliceStable(scalarFields, func(i, j int) bool {
		if scalarFields[i].align != scalarFields[j].align {
			return scalarFields[i].align > scalarFields[j].align
		}
		return scalarFields[i].size > scalarFields[j].size
	})

	ordered := make([]pendingField, 0, len(hdrFields)+len(ptrFields)+len(scalarFields))
	ordered = append(ordered, hdrFields...)
	ordered = append(ordered, ptrFields...)
	ordered = append(ordered, scalarFields...)

	packed := packCoroFrameStruct(pkg, fn.Name, ordered, ptrSize, ptrSize, 24, uintptrEscapes, true)
	fl.StructTypeID = packed.StructTypeID
	fl.PtrTypeID = packed.PtrTypeID
	fl.Size = packed.Size
	fl.Align = packed.Align
	fl.PtrData = packed.PtrData
	fl.PtrBitmap = packed.PtrBitmap
	fl.Fields = packed.Fields
	if mir.VerifyEnabled() {
		if err := verifyNativeFrameLayout(fn, pkg, fl, ptrSize, uintptrEscapes); err != nil {
			panic(err)
		}
	}
	return fl
}

// computeSpillInterference builds the exact symmetric SSA interference matrix
// for up to 256 spill candidates (including rematerialized expression leaves,
// predecessor-edge OpPhi inputs, and defer/unwind isolation).
func computeSpillInterference(fn *mir.Func, cands []mir.ValueID, remat *coroRematPlan, unwindBlks map[mir.BlockID]bool) [][4]uint64 {
	m := len(cands)
	interf := make([][4]uint64, m)
	nBlks := len(fn.Blocks)
	if m < 2 || nBlks == 0 {
		return interf
	}
	candIdx := make(map[mir.ValueID]int, m)
	for i, vid := range cands {
		candIdx[vid] = i
	}
	setBit := func(bs *[4]uint64, idx int) {
		bs[idx>>6] |= uint64(1) << uint(idx&63)
	}
	clrBit := func(bs *[4]uint64, idx int) {
		bs[idx>>6] &^= uint64(1) << uint(idx&63)
	}
	addInterf := func(a int, live [4]uint64) {
		aw, am := a>>6, uint64(1)<<uint(a&63)
		live[aw] &^= am
		interf[a][0] |= live[0]
		interf[a][1] |= live[1]
		interf[a][2] |= live[2]
		interf[a][3] |= live[3]
		for w := 0; w < 4; w++ {
			word := live[w]
			for word != 0 {
				b := w*64 + bits.TrailingZeros64(word)
				interf[b][aw] |= am
				word &= word - 1
			}
		}
	}

	// Any spill candidate referenced in defer/unwind blocks interferes with all
	// other candidates (because an implicit panic edge from any body instruction
	// can enter defer.unwind).
	if len(unwindBlks) > 0 {
		var allMask [4]uint64
		for i := 0; i < m; i++ {
			setBit(&allMask, i)
		}
		markUnwind := func(u mir.ValueID) {
			remat.forEachLeaf(u, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok {
					addInterf(ci, allMask)
				}
			})
		}
		for ub := range unwindBlks {
			bi := int(ub)
			if bi < 0 || bi >= nBlks {
				continue
			}
			b := &fn.Blocks[bi]
			for _, vid := range b.Values {
				for _, u := range fn.ValueArgs(vid) {
					markUnwind(u)
				}
			}
			if b.Cond != mir.NoValue {
				markUnwind(b.Cond)
			}
			if b.RetVal != mir.NoValue {
				markUnwind(b.RetVal)
			}
		}
	}

	// Precompute per-block def/use (non-phi) and per-predecessor phi uses.
	blkUse := make([][4]uint64, nBlks)
	blkDef := make([][4]uint64, nBlks)
	blkPhiDef := make([][4]uint64, nBlks)
	type phiEdge struct {
		pred int
		cidx int
	}
	var phiEdges []phiEdge

	markUseInBlk := func(bi int, u mir.ValueID) {
		remat.forEachLeaf(u, func(leaf mir.ValueID) {
			if ci, ok := candIdx[leaf]; ok {
				if (blkDef[bi][ci>>6] & (uint64(1) << uint(ci&63))) == 0 {
					setBit(&blkUse[bi], ci)
				}
			}
		})
	}

	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					setBit(&blkPhiDef[bi], ci)
				}
				args := fn.ValueArgs(vid)
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) >= 0 && int(pred) < nBlks {
						remat.forEachLeaf(args[pi], func(leaf mir.ValueID) {
							if ci, ok := candIdx[leaf]; ok {
								phiEdges = append(phiEdges, phiEdge{pred: int(pred), cidx: ci})
							}
						})
					}
				}
				continue
			}
			for _, u := range fn.ValueArgs(vid) {
				markUseInBlk(bi, u)
			}
			if ci, ok := candIdx[vid]; ok {
				setBit(&blkDef[bi], ci)
			}
		}
		if b.Cond != mir.NoValue {
			markUseInBlk(bi, b.Cond)
		}
		if b.RetVal != mir.NoValue {
			markUseInBlk(bi, b.RetVal)
		}
	}

	liveIn := make([][4]uint64, nBlks)
	liveOut := make([][4]uint64, nBlks)
	for _, pe := range phiEdges {
		setBit(&liveOut[pe.pred], pe.cidx)
	}
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			out := liveOut[bi]
			for _, s := range fn.Blocks[bi].Succs {
				si := int(s)
				if si >= 0 && si < nBlks {
					for w := 0; w < 4; w++ {
						out[w] |= liveIn[si][w] &^ blkPhiDef[si][w]
					}
				}
			}
			var in [4]uint64
			for w := 0; w < 4; w++ {
				in[w] = blkUse[bi][w] | (out[w] &^ blkDef[bi][w]) | blkPhiDef[bi][w]
			}
			if out != liveOut[bi] || in != liveIn[bi] {
				liveOut[bi] = out
				liveIn[bi] = in
				changed = true
			}
		}
	}

	// Backward pass per block to populate exact interference edges.
	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		live := liveOut[bi]
		markLive := func(u mir.ValueID) {
			remat.forEachLeaf(u, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok {
					setBit(&live, ci)
				}
			})
		}
		if b.Cond != mir.NoValue {
			markLive(b.Cond)
		}
		if b.RetVal != mir.NoValue {
			markLive(b.RetVal)
		}
		for p := len(b.Values) - 1; p >= 0; p-- {
			vid := b.Values[p]
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if ci, ok := candIdx[vid]; ok {
				addInterf(ci, live)
				clrBit(&live, ci)
			}
			for _, u := range fn.ValueArgs(vid) {
				markLive(u)
			}
		}
		// All OpPhi defs at block entry execute in parallel and interfere with
		// each other and with all remaining live-in values.
		if blkPhiDef[bi][0] != 0 || blkPhiDef[bi][1] != 0 || blkPhiDef[bi][2] != 0 || blkPhiDef[bi][3] != 0 {
			var allLive [4]uint64
			for w := 0; w < 4; w++ {
				allLive[w] = live[w] | blkPhiDef[bi][w]
			}
			for _, vid := range b.Values {
				v := &fn.Values[vid]
				if v.Op != mir.OpPhi || (v.Flags&mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					addInterf(ci, allLive)
				}
			}
		}
	}
	return interf
}

// computeLiveSpillsAtSites computes the exact list of spillable SSA values in
// fl.SpillField that are live-out strictly after each suspend site in sites, and
// verifies that every live value strictly dominates its site and no two live
// values at the same site collide on a colored frame field.
// Used by splitLoop fast bodies (omitResume == true) to eliminate all .spill_*
// stack allocas and hot-loop spill stores, saving live values directly from
// dominating SSA registers inside each site's cold coro.susp block.
func computeLiveSpillsAtSites(orig *mir.Func, fl *nativeFrameLayout, sites []mir.ValueID) (map[mir.ValueID][]mir.ValueID, bool) {
	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	if nBlks == 0 || nVals == 0 || len(sites) == 0 {
		return nil, false
	}
	if len(fl.SpillField) == 0 {
		out := make(map[mir.ValueID][]mir.ValueID, len(sites))
		for _, s := range sites {
			out[s] = nil
		}
		return out, true
	}

	cands := make([]mir.ValueID, 0, len(fl.SpillField))
	for vid := range fl.SpillField {
		cands = append(cands, vid)
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i] < cands[j] })
	m := len(cands)
	nWords := (m + 63) / 64
	candIdx := make(map[mir.ValueID]int, m)
	for i, vid := range cands {
		candIdx[vid] = i
	}
	forEachLeaf := func(u mir.ValueID, fn func(mir.ValueID)) {
		if fl.Remat != nil {
			fl.Remat.forEachLeaf(u, fn)
			return
		}
		cur := u
		for depth := 0; depth < 16 && isRematConstAddr(orig, cur); depth++ {
			fargs := orig.ValueArgs(cur)
			if len(fargs) < 1 {
				break
			}
			cur = fargs[0]
		}
		fn(cur)
	}
	setBit := func(bs []uint64, off, idx int) {
		bs[off+(idx>>6)] |= uint64(1) << uint(idx&63)
	}
	clrBit := func(bs []uint64, off, idx int) {
		bs[off+(idx>>6)] &^= uint64(1) << uint(idx&63)
	}
	hasBit := func(bs []uint64, off, idx int) bool {
		return (bs[off+(idx>>6)] & (uint64(1) << uint(idx&63))) != 0
	}

	blkUse := make([]uint64, nBlks*nWords)
	blkDef := make([]uint64, nBlks*nWords)
	blkPhiDef := make([]uint64, nBlks*nWords)
	defBlk := make([]mir.BlockID, nVals)
	defPos := make([]int, nVals)
	for i := range defBlk {
		defBlk[i] = mir.NoBlock
		defPos[i] = -1
	}

	type phiEdge struct {
		pred int
		cidx int
	}
	var phiEdges []phiEdge
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, s := range sites {
		siteSet[s] = true
	}
	siteBlks := make(map[int]bool, len(sites))

	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		off := bi * nWords
		for pos, vid := range b.Values {
			defBlk[vid] = mir.BlockID(bi)
			defPos[vid] = pos
			if siteSet[vid] {
				siteBlks[bi] = true
			}
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					setBit(blkPhiDef, off, ci)
				}
				args := orig.ValueArgs(vid)
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) >= 0 && int(pred) < nBlks {
						forEachLeaf(args[pi], func(leaf mir.ValueID) {
							if ci, ok := candIdx[leaf]; ok {
								phiEdges = append(phiEdges, phiEdge{pred: int(pred), cidx: ci})
							}
						})
					}
				}
				continue
			}
			for _, u := range orig.ValueArgs(vid) {
				forEachLeaf(u, func(leaf mir.ValueID) {
					if ci, ok := candIdx[leaf]; ok && !hasBit(blkDef, off, ci) {
						setBit(blkUse, off, ci)
					}
				})
			}
			if ci, ok := candIdx[vid]; ok {
				setBit(blkDef, off, ci)
			}
		}
		if b.Cond != mir.NoValue {
			forEachLeaf(b.Cond, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok && !hasBit(blkDef, off, ci) {
					setBit(blkUse, off, ci)
				}
			})
		}
		if b.RetVal != mir.NoValue {
			forEachLeaf(b.RetVal, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok && !hasBit(blkDef, off, ci) {
					setBit(blkUse, off, ci)
				}
			})
		}
	}

	liveIn := make([]uint64, nBlks*nWords)
	liveOut := make([]uint64, nBlks*nWords)
	for _, pe := range phiEdges {
		setBit(liveOut, pe.pred*nWords, pe.cidx)
	}
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			off := bi * nWords
			for _, succ := range orig.Blocks[bi].Succs {
				si := int(succ)
				if si < 0 || si >= nBlks {
					continue
				}
				soff := si * nWords
				for w := 0; w < nWords; w++ {
					nv := liveOut[off+w] | liveIn[soff+w]
					if nv != liveOut[off+w] {
						liveOut[off+w] = nv
						changed = true
					}
				}
			}
			for w := 0; w < nWords; w++ {
				inW := (blkUse[off+w] | (liveOut[off+w] &^ blkDef[off+w])) &^ blkPhiDef[off+w]
				if inW != liveIn[off+w] {
					liveIn[off+w] = inW
					changed = true
				}
			}
		}
	}

	dt := mir.ComputeDomTree(orig)
	out := make(map[mir.ValueID][]mir.ValueID, len(sites))
	live := make([]uint64, nWords)
	for bi := range siteBlks {
		b := &orig.Blocks[bi]
		copy(live, liveOut[bi*nWords:(bi+1)*nWords])
		if b.Cond != mir.NoValue {
			forEachLeaf(b.Cond, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok {
					setBit(live, 0, ci)
				}
			})
		}
		if b.RetVal != mir.NoValue {
			forEachLeaf(b.RetVal, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok {
					setBit(live, 0, ci)
				}
			})
		}
		for pos := len(b.Values) - 1; pos >= 0; pos-- {
			vid := b.Values[pos]
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if ci, ok := candIdx[vid]; ok {
				clrBit(live, 0, ci)
			}
			if siteSet[vid] {
				var list []mir.ValueID
				usedField := make(map[int32]bool)
				for w := 0; w < nWords; w++ {
					word := live[w]
					for word != 0 {
						ci := w*64 + bits.TrailingZeros64(word)
						word &= word - 1
						if ci >= m {
							continue
						}
						cvid := cands[ci]
						cv := &orig.Values[cvid]
						if cv.Op != mir.OpParam {
							db := defBlk[cvid]
							if db == mir.NoBlock || !dt.Dominates(db, mir.BlockID(bi)) {
								return nil, false
							}
							if db == mir.BlockID(bi) && defPos[cvid] >= pos {
								return nil, false
							}
						}
						fidx := fl.SpillField[cvid]
						if usedField[fidx] {
							return nil, false
						}
						usedField[fidx] = true
						list = append(list, cvid)
					}
				}
				out[vid] = list
			}
			for _, u := range orig.ValueArgs(vid) {
				forEachLeaf(u, func(leaf mir.ValueID) {
					if ci, ok := candIdx[leaf]; ok {
						setBit(live, 0, ci)
					}
				})
			}
		}
	}
	return out, true
}

// computeDeadPtrSpillsAtSites computes, for each suspend site in sites, the
// minimal set of pointer-bearing physical frame spill field indices (fidx) that
// may hold a non-nil pointer upon reaching the site yet are dead strictly after
// the site (and never read in defer/unwind blocks). Clearing these slots right
// before the suspend call (after resolving its arguments) prevents shared
// coro.save.common from artificially extending the lifetime of dead objects
// across subsequent GC safepoints (e.g. after runtime.KeepAlive) or retaining
// them in suspended coroutine frames.
func computeDeadPtrSpillsAtSites(
	orig *mir.Func,
	fl *nativeFrameLayout,
	sites []mir.ValueID,
	unwindBlks map[mir.BlockID]bool,
) map[mir.ValueID][]int32 {
	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	if nBlks == 0 || nVals == 0 || len(sites) == 0 || len(fl.SpillField) == 0 {
		return nil
	}

	// Collect pointer-bearing physical spill field indices and map them to compact indices.
	var ptrFields []int32
	ptrFieldIdx := make(map[int32]int)
	for _, fidx := range fl.SpillField {
		if int(fidx) < len(fl.Fields) && fl.Fields[fidx].HasPointers {
			if _, ok := ptrFieldIdx[fidx]; !ok {
				ptrFieldIdx[fidx] = -1
				ptrFields = append(ptrFields, fidx)
			}
		}
	}
	if len(ptrFields) == 0 {
		return nil
	}
	sort.Slice(ptrFields, func(i, j int) bool { return ptrFields[i] < ptrFields[j] })
	for i, fidx := range ptrFields {
		ptrFieldIdx[fidx] = i
	}
	nf := len(ptrFields)
	fWords := (nf + 63) / 64

	// Only track SSA spill candidates that belong to a pointer-bearing field.
	var cands []mir.ValueID
	for vid, fidx := range fl.SpillField {
		if _, ok := ptrFieldIdx[fidx]; ok {
			cands = append(cands, vid)
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i] < cands[j] })
	m := len(cands)
	nWords := (m + 63) / 64
	candIdx := make(map[mir.ValueID]int, m)
	for i, vid := range cands {
		candIdx[vid] = i
	}

	forEachLeaf := func(u mir.ValueID, fn func(mir.ValueID)) {
		if fl.Remat != nil {
			fl.Remat.forEachLeaf(u, fn)
			return
		}
		cur := u
		for depth := 0; depth < 16 && isRematConstAddr(orig, cur); depth++ {
			fargs := orig.ValueArgs(cur)
			if len(fargs) < 1 {
				break
			}
			cur = fargs[0]
		}
		fn(cur)
	}
	setBit := func(bs []uint64, off, idx int) { bs[off+(idx>>6)] |= uint64(1) << uint(idx&63) }
	clrBit := func(bs []uint64, off, idx int) { bs[off+(idx>>6)] &^= uint64(1) << uint(idx&63) }
	hasBit := func(bs []uint64, off, idx int) bool { return (bs[off+(idx>>6)] & (uint64(1) << uint(idx&63))) != 0 }

	// Any pointer-bearing spill field read inside defer/unwind blocks stays live everywhere.
	unwindKeep := make([]uint64, fWords)
	if len(unwindBlks) > 0 {
		markUnwindUse := func(u mir.ValueID) {
			forEachLeaf(u, func(leaf mir.ValueID) {
				if fidx, ok := fl.SpillField[leaf]; ok {
					if fi, ok2 := ptrFieldIdx[fidx]; ok2 {
						setBit(unwindKeep, 0, fi)
					}
				}
			})
		}
		for ub := range unwindBlks {
			bi := int(ub)
			if bi < 0 || bi >= nBlks {
				continue
			}
			b := &orig.Blocks[bi]
			for _, vid := range b.Values {
				for _, u := range orig.ValueArgs(vid) {
					markUnwindUse(u)
				}
			}
			if b.Cond != mir.NoValue {
				markUnwindUse(b.Cond)
			}
			if b.RetVal != mir.NoValue {
				markUnwindUse(b.RetVal)
			}
		}
	}

	blkUse := make([]uint64, nBlks*nWords)
	blkDef := make([]uint64, nBlks*nWords)
	blkPhiDef := make([]uint64, nBlks*nWords)
	type phiEdge struct {
		pred int
		cidx int
	}
	var phiEdges []phiEdge
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, s := range sites {
		siteSet[s] = true
	}
	siteBlks := make(map[int]bool, len(sites))

	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		off := bi * nWords
		for _, vid := range b.Values {
			if siteSet[vid] {
				siteBlks[bi] = true
			}
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				if ci, ok := candIdx[vid]; ok {
					setBit(blkPhiDef, off, ci)
				}
				args := orig.ValueArgs(vid)
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) >= 0 && int(pred) < nBlks {
						forEachLeaf(args[pi], func(leaf mir.ValueID) {
							if ci, ok := candIdx[leaf]; ok {
								phiEdges = append(phiEdges, phiEdge{pred: int(pred), cidx: ci})
							}
						})
					}
				}
				continue
			}
			for _, u := range orig.ValueArgs(vid) {
				forEachLeaf(u, func(leaf mir.ValueID) {
					if ci, ok := candIdx[leaf]; ok && !hasBit(blkDef, off, ci) {
						setBit(blkUse, off, ci)
					}
				})
			}
			if ci, ok := candIdx[vid]; ok {
				setBit(blkDef, off, ci)
			}
		}
		if b.Cond != mir.NoValue {
			forEachLeaf(b.Cond, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok && !hasBit(blkDef, off, ci) {
					setBit(blkUse, off, ci)
				}
			})
		}
		if b.RetVal != mir.NoValue {
			forEachLeaf(b.RetVal, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok && !hasBit(blkDef, off, ci) {
					setBit(blkUse, off, ci)
				}
			})
		}
	}

	liveIn := make([]uint64, nBlks*nWords)
	liveOut := make([]uint64, nBlks*nWords)
	for _, pe := range phiEdges {
		setBit(liveOut, pe.pred*nWords, pe.cidx)
	}
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			off := bi * nWords
			for _, succ := range orig.Blocks[bi].Succs {
				si := int(succ)
				if si < 0 || si >= nBlks {
					continue
				}
				soff := si * nWords
				for w := 0; w < nWords; w++ {
					nv := liveOut[off+w] | liveIn[soff+w]
					if nv != liveOut[off+w] {
						liveOut[off+w] = nv
						changed = true
					}
				}
			}
			for w := 0; w < nWords; w++ {
				inW := (blkUse[off+w] | (liveOut[off+w] &^ blkDef[off+w])) &^ blkPhiDef[off+w]
				if inW != liveIn[off+w] {
					liveIn[off+w] = inW
					changed = true
				}
			}
		}
	}

	// Capture live pointer-field bitmask strictly after each suspend site.
	liveFieldsAtSite := make(map[mir.ValueID][]uint64, len(sites))
	live := make([]uint64, nWords)
	for bi := range siteBlks {
		b := &orig.Blocks[bi]
		copy(live, liveOut[bi*nWords:(bi+1)*nWords])
		if b.Cond != mir.NoValue {
			forEachLeaf(b.Cond, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok {
					setBit(live, 0, ci)
				}
			})
		}
		if b.RetVal != mir.NoValue {
			forEachLeaf(b.RetVal, func(leaf mir.ValueID) {
				if ci, ok := candIdx[leaf]; ok {
					setBit(live, 0, ci)
				}
			})
		}
		for pos := len(b.Values) - 1; pos >= 0; pos-- {
			vid := b.Values[pos]
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if ci, ok := candIdx[vid]; ok {
				clrBit(live, 0, ci)
			}
			if siteSet[vid] {
				fm := make([]uint64, fWords)
				copy(fm, unwindKeep)
				for w := 0; w < nWords; w++ {
					word := live[w]
					for word != 0 {
						ci := w*64 + bits.TrailingZeros64(word)
						word &= word - 1
						if ci >= m {
							continue
						}
						fi := ptrFieldIdx[fl.SpillField[cands[ci]]]
						setBit(fm, 0, fi)
					}
				}
				liveFieldsAtSite[vid] = fm
			}
			for _, u := range orig.ValueArgs(vid) {
				forEachLeaf(u, func(leaf mir.ValueID) {
					if ci, ok := candIdx[leaf]; ok {
						setBit(live, 0, ci)
					}
				})
			}
		}
	}

	// Forward dirty-field dataflow so each pointer-bearing spill slot is cleared
	// only at the first suspend site after its value dies (zero repeated clears).
	dirtyIn := make([]uint64, nBlks*fWords)
	dirtyOut := make([]uint64, nBlks*fWords)
	cur := make([]uint64, fWords)
	for changed := true; changed; {
		changed = false
		for bi := 0; bi < nBlks; bi++ {
			b := &orig.Blocks[bi]
			for w := 0; w < fWords; w++ {
				inW := uint64(0)
				if bi != 0 {
					for _, pred := range b.Preds {
						if int(pred) >= 0 && int(pred) < nBlks {
							inW |= dirtyOut[int(pred)*fWords+w]
						}
					}
				}
				dirtyIn[bi*fWords+w] = inW
				cur[w] = inW
			}
			for _, vid := range b.Values {
				if siteSet[vid] {
					if fm, ok := liveFieldsAtSite[vid]; ok {
						for w := 0; w < fWords; w++ {
							cur[w] &= fm[w]
						}
					}
				}
				if ci, ok := candIdx[vid]; ok {
					fi := ptrFieldIdx[fl.SpillField[cands[ci]]]
					setBit(cur, 0, fi)
				}
			}
			for w := 0; w < fWords; w++ {
				if cur[w] != dirtyOut[bi*fWords+w] {
					dirtyOut[bi*fWords+w] = cur[w]
					changed = true
				}
			}
		}
	}

	out := make(map[mir.ValueID][]int32, len(sites))
	for bi := range siteBlks {
		b := &orig.Blocks[bi]
		copy(cur, dirtyIn[bi*fWords:(bi+1)*fWords])
		for _, vid := range b.Values {
			if siteSet[vid] {
				if fm, ok := liveFieldsAtSite[vid]; ok {
					var dead []int32
					for w := 0; w < fWords; w++ {
						nw := cur[w] &^ fm[w]
						for nw != 0 {
							fi := w*64 + bits.TrailingZeros64(nw)
							nw &= nw - 1
							if fi < nf {
								dead = append(dead, ptrFields[fi])
							}
						}
						cur[w] &= fm[w]
					}
					if len(dead) > 0 {
						out[vid] = dead
					}
				}
			}
			if ci, ok := candIdx[vid]; ok {
				fi := ptrFieldIdx[fl.SpillField[cands[ci]]]
				setBit(cur, 0, fi)
			}
		}
	}
	return out
}

// computeDeadPtrAllocsAtSites computes, for each suspend site in sites, the
// minimal set of simple (non-address-taken) pointer-bearing stack OpAllocs in
// fl.AllocField whose stored value may be non-nil upon reaching the site yet is
// dead strictly after the site (and never read in defer/unwind blocks).
// Clearing those allocas before the suspend call prevents shared coro.save.common
// (and direct site saves) from extending dead object lifetimes across subsequent
// GC safepoints (e.g. after runtime.KeepAlive).
func computeDeadPtrAllocsAtSites(
	orig *mir.Func,
	fl *nativeFrameLayout,
	sites []mir.ValueID,
	unwindBlks map[mir.BlockID]bool,
) (deadAtSite map[mir.ValueID][]mir.ValueID, liveAtSite map[mir.ValueID]map[mir.ValueID]bool) {
	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	if nBlks == 0 || nVals == 0 || len(sites) == 0 || len(fl.AllocField) == 0 {
		return nil, nil
	}

	// Collect candidate simple pointer-bearing OpAllocs in fl.AllocField.
	candSet := make(map[mir.ValueID]bool, len(fl.AllocField))
	for aid, fidx := range fl.AllocField {
		if int(aid) < nVals && orig.Values[aid].Op == mir.OpAlloc &&
			int(fidx) < len(fl.Fields) && fl.Fields[fidx].HasPointers {
			candSet[aid] = true
		}
	}
	if len(candSet) == 0 {
		return nil, nil
	}

	// Reject any alloca whose address is taken (used outside OpLoad/OpStore/OpWriteBarrier addr slot)
	// or referenced inside defer/unwind blocks.
	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		inUnwind := unwindBlks[b.ID]
		for _, vid := range b.Values {
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := orig.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if !candSet[a] {
					continue
				}
				if inUnwind {
					delete(candSet, a)
					continue
				}
				if v.Op == mir.OpLoad && k == 0 {
					continue
				}
				if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && k == 0 {
					continue
				}
				delete(candSet, a)
			}
		}
		if b.Cond != mir.NoValue {
			delete(candSet, b.Cond)
		}
		if b.RetVal != mir.NoValue {
			delete(candSet, b.RetVal)
		}
	}
	if len(candSet) == 0 {
		return nil, nil
	}

	cands := make([]mir.ValueID, 0, len(candSet))
	for aid := range candSet {
		cands = append(cands, aid)
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i] < cands[j] })
	m := len(cands)
	nWords := (m + 63) / 64
	candIdx := make(map[mir.ValueID]int, m)
	for i, aid := range cands {
		candIdx[aid] = i
	}

	setBit := func(bs []uint64, off, idx int) { bs[off+(idx>>6)] |= uint64(1) << uint(idx&63) }
	clrBit := func(bs []uint64, off, idx int) { bs[off+(idx>>6)] &^= uint64(1) << uint(idx&63) }
	hasBit := func(bs []uint64, off, idx int) bool { return (bs[off+(idx>>6)] & (uint64(1) << uint(idx&63))) != 0 }

	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, s := range sites {
		siteSet[s] = true
	}
	siteBlks := make(map[int]bool, len(sites))

	blkUse := make([]uint64, nBlks*nWords)
	blkDef := make([]uint64, nBlks*nWords)
	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		off := bi * nWords
		for _, vid := range b.Values {
			if siteSet[vid] {
				siteBlks[bi] = true
			}
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			if v.Op == mir.OpLoad && len(args) >= 1 {
				if ci, ok := candIdx[args[0]]; ok && !hasBit(blkDef, off, ci) {
					setBit(blkUse, off, ci)
				}
			} else if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && len(args) >= 2 {
				if ci, ok := candIdx[args[0]]; ok {
					setBit(blkDef, off, ci)
				}
			}
		}
	}

	liveIn := make([]uint64, nBlks*nWords)
	liveOut := make([]uint64, nBlks*nWords)
	for changed := true; changed; {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			off := bi * nWords
			for _, succ := range orig.Blocks[bi].Succs {
				si := int(succ)
				if si < 0 || si >= nBlks {
					continue
				}
				soff := si * nWords
				for w := 0; w < nWords; w++ {
					nv := liveOut[off+w] | liveIn[soff+w]
					if nv != liveOut[off+w] {
						liveOut[off+w] = nv
						changed = true
					}
				}
			}
			for w := 0; w < nWords; w++ {
				inW := blkUse[off+w] | (liveOut[off+w] &^ blkDef[off+w])
				if inW != liveIn[off+w] {
					liveIn[off+w] = inW
					changed = true
				}
			}
		}
	}

	liveMaskAtSite := make(map[mir.ValueID][]uint64, len(sites))
	liveAtSite = make(map[mir.ValueID]map[mir.ValueID]bool, len(sites))
	live := make([]uint64, nWords)
	for bi := range siteBlks {
		b := &orig.Blocks[bi]
		copy(live, liveOut[bi*nWords:(bi+1)*nWords])
		for pos := len(b.Values) - 1; pos >= 0; pos-- {
			vid := b.Values[pos]
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			if siteSet[vid] {
				snap := make([]uint64, nWords)
				copy(snap, live)
				liveMaskAtSite[vid] = snap
				lm := make(map[mir.ValueID]bool)
				for w := 0; w < nWords; w++ {
					word := snap[w]
					for word != 0 {
						ci := w*64 + bits.TrailingZeros64(word)
						word &= word - 1
						if ci < m {
							lm[cands[ci]] = true
						}
					}
				}
				liveAtSite[vid] = lm
			}
			if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && len(args) >= 2 {
				if ci, ok := candIdx[args[0]]; ok {
					clrBit(live, 0, ci)
				}
			} else if v.Op == mir.OpLoad && len(args) >= 1 {
				if ci, ok := candIdx[args[0]]; ok {
					setBit(live, 0, ci)
				}
			}
		}
	}

	// Forward dirty-alloca dataflow: only clear an alloca once after its stored value dies.
	dirtyIn := make([]uint64, nBlks*nWords)
	dirtyOut := make([]uint64, nBlks*nWords)
	cur := make([]uint64, nWords)
	for changed := true; changed; {
		changed = false
		for bi := 0; bi < nBlks; bi++ {
			b := &orig.Blocks[bi]
			for w := 0; w < nWords; w++ {
				inW := uint64(0)
				if bi != 0 {
					for _, pred := range b.Preds {
						if int(pred) >= 0 && int(pred) < nBlks {
							inW |= dirtyOut[int(pred)*nWords+w]
						}
					}
				}
				dirtyIn[bi*nWords+w] = inW
				cur[w] = inW
			}
			for _, vid := range b.Values {
				if siteSet[vid] {
					if lm, ok := liveMaskAtSite[vid]; ok {
						for w := 0; w < nWords; w++ {
							cur[w] &= lm[w]
						}
					}
				}
				v := &orig.Values[vid]
				args := orig.ValueArgs(vid)
				if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && len(args) >= 2 {
					if ci, ok := candIdx[args[0]]; ok {
						setBit(cur, 0, ci)
					}
				}
			}
			for w := 0; w < nWords; w++ {
				if cur[w] != dirtyOut[bi*nWords+w] {
					dirtyOut[bi*nWords+w] = cur[w]
					changed = true
				}
			}
		}
	}

	deadAtSite = make(map[mir.ValueID][]mir.ValueID, len(sites))
	for bi := range siteBlks {
		b := &orig.Blocks[bi]
		copy(cur, dirtyIn[bi*nWords:(bi+1)*nWords])
		for _, vid := range b.Values {
			if siteSet[vid] {
				if lm, ok := liveMaskAtSite[vid]; ok {
					var dead []mir.ValueID
					for w := 0; w < nWords; w++ {
						nw := cur[w] &^ lm[w]
						for nw != 0 {
							ci := w*64 + bits.TrailingZeros64(nw)
							nw &= nw - 1
							if ci < m {
								dead = append(dead, cands[ci])
							}
						}
						cur[w] &= lm[w]
					}
					if len(dead) > 0 {
						deadAtSite[vid] = dead
					}
				}
			}
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && len(args) >= 2 {
				if ci, ok := candIdx[args[0]]; ok {
					setBit(cur, 0, ci)
				}
			}
		}
	}
	return deadAtSite, liveAtSite
}
// When true, injecting resume dispatch edges into the hot loop body would create
// an irreducible CFG that disables LLVM LICM/LoopRotate and degrades RAGreedy.
func hasSuspendInLoop(orig *mir.Func, sites []mir.ValueID) bool {
	nBlks := len(orig.Blocks)
	if nBlks == 0 || len(sites) == 0 {
		return false
	}
	checked := make([]bool, nBlks)
	visited := make([]uint32, nBlks)
	var epoch uint32
	work := make([]int, 0, 16)
	for _, svid := range sites {
		if int(svid) >= len(orig.Values) {
			continue
		}
		sb := int(orig.Values[svid].Block)
		if sb < 0 || sb >= nBlks || checked[sb] {
			continue
		}
		checked[sb] = true
		epoch++
		work = work[:0]
		for _, succ := range orig.Blocks[sb].Succs {
			si := int(succ)
			if si == sb {
				return true
			}
			if si >= 0 && si < nBlks && visited[si] != epoch {
				visited[si] = epoch
				work = append(work, si)
			}
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, succ := range orig.Blocks[cur].Succs {
				si := int(succ)
				if si == sb {
					return true
				}
				if si >= 0 && si < nBlks && visited[si] != epoch {
					visited[si] = epoch
					work = append(work, si)
				}
			}
		}
	}
	return false
}
