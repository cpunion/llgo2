package lower

import (
	"math/bits"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// LowerGCShadow is an opt-in pure-Go 2B precise shadow-stack pass for non-LLVM
// backends (such as Pure-Go Tier-0 and future Kova) that need exact binary ABI
// compatibility with llgo2's runtime/c/rt_alloc_gc.c `llgo2_gc_frame` chain.
//
// The LLVM 22 backend keeps its post-inlining/post-SROA C++ pass
// (backend/llvm/cshim_gc_precise.cpp) for maximum -O2/-O3 performance and does
// NOT run LowerGCShadow.
//
// Exact C runtime ABI (runtime/c/rt_core.h):
//
//	struct llgo2_gc_range_root { void* base; uintptr_t ptrdata; uint64_t bitmap; };
//	struct llgo2_gc_frame {
//	    llgo2_gc_frame* prev;      // +0
//	    uint32_t        nslots;    // +ptrSize
//	    uint32_t        nranges;   // +ptrSize+4
//	    void*           slots[nslots];
//	    llgo2_gc_range_root ranges[nranges];
//	};
//
// LowerGCShadow is pure (does not mutate input unit) and idempotent.
func LowerGCShadow(unit *backend.Unit) *backend.Unit {
	if unit == nil || unit.GCShadowLowered {
		return unit
	}
	ti := computeTargetInfo(unit.Target)
	out := *unit
	if !ti.isNativeGoGC {
		out.GCShadowLowered = true
		return &out
	}
	out.Types = append([]hir.TypeDesc(nil), unit.Types...)
	out.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	out.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	out.Funcs = append([]*mir.Func(nil), unit.Funcs...)

	l := newOpsLowerer(&out, OpsOptions{})
	lowerGCShadowInPlace(l)
	return &out
}

func lowerGCShadowInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || l.unit.GCShadowLowered {
		return
	}
	out := l.unit
	if !l.ti.isNativeGoGC {
		out.GCShadowLowered = true
		return
	}
	rangeRootTid := l.internStruct([]hir.TypeID{l.tidUnsafePtr, l.tidUintptr, l.tidU64})
	ptrPathsCache := make(map[hir.TypeID][][]int64, 64)

	for i, fn := range out.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && decl.Synthetic {
			continue
		}
		out.Funcs[i] = rewriteFuncGCShadow(l, fn, decl, rangeRootTid, ptrPathsCache)
	}

	out.GCShadowLowered = true
}

func isGCShadowNonSafepointSym(sym string) bool {
	if strings.HasPrefix(sym, "internal/runtime/atomic.") || strings.HasPrefix(sym, "__llgo2_println_") {
		return true
	}
	switch sym {
	case "__llgo2_gc_wb_ptr", "__llgo2_gc_wb_ptr_tls", "__llgo2_gc_wb_range",
		"__llgo2_gc_push", "__llgo2_gc_push1", "__llgo2_gc_push2", "__llgo2_gc_push3",
		"__llgo2_gc_push4", "__llgo2_gc_push_r1", "__llgo2_gc_push_kr",
		"__llgo2_gc_push_nz", "__llgo2_gc_push_nz_r1", "__llgo2_gc_pop",
		"__llgo2_gc_top", "__llgo2_gc_set_top",
		"__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal", "__llgo2_slice_clear",
		"__llgo2_copy", "__llgo2_str_eq", "__llgo2_str_cmp", "__llgo2_utf8_next",
		"__llgo2_rtype_eq", "__llgo2_chan_len", "__llgo2_chan_cap",
		"__llgo2_tls_ptr", "__llgo2_eh_enter_lpad", "__llgo2_eh_end_catch",
		"__llgo2_eh_defer_pop", "__llgo2_eh_coro_defer_pop",
		"__llgo2_panic_finish", "__llgo2_panic_throw", "__llgo2_goexit",
		"__llgo2_recover", "__llgo2_recover_deferred", "__llgo2_recover_inline":
		return true
	}
	return false
}

func isGCShadowSafepointOp(v *mir.Value) bool {
	switch v.Op {
	case mir.OpCall, mir.OpForeignCall:
		return !isGCShadowNonSafepointSym(v.AuxSym)
	case mir.OpCallClosure, mir.OpCallIndirect, mir.OpIfaceInvoke,
		mir.OpGoSpawn, mir.OpPreemptCheck, mir.OpCoroSuspend,
		mir.OpHeapAlloc, mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceAppendSlice,
		mir.OpMapMake, mir.OpMapGet, mir.OpMapSet, mir.OpMapDelete,
		mir.OpChanMake, mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect:
		return true
	}
	return false
}

type shadowPtrExtract struct {
	origVid mir.ValueID
	path    []int64 // empty => direct ptr; non-empty => nested OpFieldExtract indices
	slotIdx int
}

type shadowRangeRoot struct {
	allocOrigVid mir.ValueID
	ptrData      int64
	bitmap       uint64
	late         bool
}

// collectSSAPtrPaths returns the field-extract paths (each path is a chain of
// OpFieldExtract indices; nil/empty means the value itself is a pointer) for
// all GC pointers inside an SSA value of type tid, memoized in cache.
func collectSSAPtrPaths(l *opsLowerer, tid hir.TypeID, cache map[hir.TypeID][][]int64) [][]int64 {
	if cache != nil {
		if cached, ok := cache[tid]; ok {
			return cached
		}
	}
	var out [][]int64
	var walk func(cur hir.TypeID, prefix []int64, depth int)
	walk = func(cur hir.TypeID, prefix []int64, depth int) {
		if depth > 16 {
			return
		}
		td := l.typeDesc(cur)
		if td == nil {
			return
		}
		switch td.Kind {
		case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			p := append([]int64(nil), prefix...)
			out = append(out, p)
		case hir.TypeString, hir.TypeSlice:
			p := append(append([]int64(nil), prefix...), 0)
			out = append(out, p)
		case hir.TypeInterface:
			p := append(append([]int64(nil), prefix...), 1)
			out = append(out, p)
		case hir.TypeStruct, hir.TypeTuple:
			if len(td.Fields) > 256 {
				return
			}
			for fi, f := range td.Fields {
				walk(f.Type, append(prefix, int64(fi)), depth+1)
			}
		case hir.TypeArray:
			if td.Len > 0 && td.Len <= 64 {
				for ai := int64(0); ai < td.Len; ai++ {
					walk(td.Elem, append(prefix, ai), depth+1)
				}
			}
		}
	}
	walk(tid, nil, 0)
	if cache != nil {
		cache[tid] = out
	}
	return out
}

func isDirectSSAPtrRootCandidate(l *opsLowerer, v *mir.Value, cache map[hir.TypeID][][]int64) bool {
	if (v.Flags & mir.FlagIsMem) != 0 {
		return false
	}
	switch v.Op {
	case mir.OpInitMem, mir.OpAlloc, mir.OpGlobalAddr, mir.OpFieldAddr,
		mir.OpSliceElemAddr, mir.OpPtrIndex, mir.OpUnsafeAdd, mir.OpUnsafeData,
		mir.OpConstInt, mir.OpConstBool, mir.OpConstFloat, mir.OpConstString,
		mir.OpConstNil, mir.OpConstComplex, mir.OpStore, mir.OpWriteBarrier:
		return false
	}
	return len(collectSSAPtrPaths(l, v.Type, cache)) > 0
}

func rewriteFuncGCShadow(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, rangeRootTid hir.TypeID, ptrPathsCache map[hir.TypeID][][]int64) *mir.Func {
	var ehUnwindBlk uint32
	if decl != nil {
		ehUnwindBlk = decl.EHUnwindBlock
	}

	// Determine where in block 0 all leading OpAlloc / OpParam values end.
	pushAfterIdx := 0
	b0 := &orig.Blocks[0]
	for idx, vid := range b0.Values {
		op := orig.Values[vid].Op
		if op == mir.OpInitMem || op == mir.OpParam || op == mir.OpAlloc {
			pushAfterIdx = idx + 1
			continue
		}
		break
	}
	inProlog := make(map[mir.ValueID]bool, pushAfterIdx)
	for _, vid := range b0.Values[:pushAfterIdx] {
		inProlog[vid] = true
	}

	// 1. Identify safepoints and pointer-bearing entry allocas (range roots).
	hasSafepoint := false
	isSafepoint := make([]bool, len(orig.Values))
	var ranges []shadowRangeRoot
	lateRangeIdx := make(map[mir.ValueID]int)
	for bi := range orig.Blocks {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if isGCShadowSafepointOp(v) {
				hasSafepoint = true
				isSafepoint[vid] = true
			}
			if v.Op == mir.OpAlloc && (v.Flags&mir.FlagNoGCRoot) == 0 && bi == 0 {
				pd, bm := l.typeGC(v.Type)
				if pd > 0 {
					isLate := !inProlog[vid]
					if isLate {
						lateRangeIdx[vid] = len(ranges)
					}
					ranges = append(ranges, shadowRangeRoot{
						allocOrigVid: vid,
						ptrData:      pd,
						bitmap:       bm,
						late:         isLate,
					})
				}
			}
		}
	}
	if !hasSafepoint && ehUnwindBlk == 0 {
		return orig
	}

	rangeAllocSet := make(map[mir.ValueID]bool, len(ranges))
	for _, rr := range ranges {
		rangeAllocSet[rr.allocOrigVid] = true
	}

	// 2. Compute backward liveness over candidate pointer-bearing SSA values using
	//    flat uint64 bitsets (zero per-block/per-iteration map allocations).
	nVals := len(orig.Values)
	nBlks := len(orig.Blocks)
	candIdx := make([]int32, nVals)
	var candVids []mir.ValueID
	for i := range orig.Values {
		candIdx[i] = -1
		if isDirectSSAPtrRootCandidate(l, &orig.Values[i], ptrPathsCache) {
			candIdx[i] = int32(len(candVids))
			candVids = append(candVids, mir.ValueID(i))
		}
	}

	liveAcrossSP := make([]bool, nVals)
	numCands := len(candVids)
	if hasSafepoint && numCands > 0 {
		words := (numCands + 63) / 64
		liveIn := make([]uint64, nBlks*words)
		liveOut := make([]uint64, nBlks*words)
		phiOut := make([]uint64, nBlks*words)
		for bi := 0; bi < nBlks; bi++ {
			b := &orig.Blocks[bi]
			for _, vid := range b.Values {
				v := &orig.Values[vid]
				if v.Op != mir.OpPhi || (v.Flags&mir.FlagIsMem) != 0 {
					continue
				}
				args := orig.ValueArgs(vid)
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) < nBlks {
						a := args[pi]
						if int(a) < nVals && candIdx[a] >= 0 {
							ci := uint(candIdx[a])
							phiOut[int(pred)*words+int(ci>>6)] |= uint64(1) << (ci & 63)
						}
					}
				}
			}
		}

		cur := make([]uint64, words)
		changed := true
		for changed {
			changed = false
			for bi := nBlks - 1; bi >= 0; bi-- {
				b := &orig.Blocks[bi]
				outBase := bi * words
				outChanged := false
				for w := 0; w < words; w++ {
					nw := phiOut[outBase+w]
					for _, s := range b.Succs {
						if int(s) < nBlks {
							nw |= liveIn[int(s)*words+w]
						}
					}
					if nw != liveOut[outBase+w] {
						liveOut[outBase+w] = nw
						outChanged = true
					}
					cur[w] = nw
				}
				if b.Cond != mir.NoValue && int(b.Cond) < nVals && candIdx[b.Cond] >= 0 {
					ci := uint(candIdx[b.Cond])
					cur[ci>>6] |= uint64(1) << (ci & 63)
				}
				if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && candIdx[b.RetVal] >= 0 {
					ci := uint(candIdx[b.RetVal])
					cur[ci>>6] |= uint64(1) << (ci & 63)
				}
				for j := len(b.Values) - 1; j >= 0; j-- {
					vid := b.Values[j]
					if ci := candIdx[vid]; ci >= 0 {
						cur[uint(ci)>>6] &^= uint64(1) << (uint(ci) & 63)
					}
					v := &orig.Values[vid]
					if v.Op == mir.OpPhi {
						continue
					}
					args := orig.ValueArgs(vid)
					nData := len(args)
					if v.Op.RequiresMem() && nData > 0 {
						nData--
					}
					for k := 0; k < nData; k++ {
						a := args[k]
						if int(a) < nVals && candIdx[a] >= 0 {
							ci := uint(candIdx[a])
							cur[ci>>6] |= uint64(1) << (ci & 63)
						}
					}
				}
				inBase := bi * words
				inChanged := false
				for w := 0; w < words; w++ {
					if cur[w] != liveIn[inBase+w] {
						liveIn[inBase+w] = cur[w]
						inChanged = true
					}
				}
				if inChanged || outChanged {
					changed = true
				}
			}
		}

		for bi := 0; bi < nBlks; bi++ {
			b := &orig.Blocks[bi]
			copy(cur, liveOut[bi*words:(bi+1)*words])
			if b.Cond != mir.NoValue && int(b.Cond) < nVals && candIdx[b.Cond] >= 0 {
				ci := uint(candIdx[b.Cond])
				cur[ci>>6] |= uint64(1) << (ci & 63)
			}
			if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && candIdx[b.RetVal] >= 0 {
				ci := uint(candIdx[b.RetVal])
				cur[ci>>6] |= uint64(1) << (ci & 63)
			}
			for j := len(b.Values) - 1; j >= 0; j-- {
				vid := b.Values[j]
				if isSafepoint[vid] {
					for w := 0; w < words; w++ {
						bitsW := cur[w]
						for bitsW != 0 {
							tz := bits.TrailingZeros64(bitsW)
							bitsW &= bitsW - 1
							lv := candVids[w*64+tz]
							if lv != vid {
								liveAcrossSP[lv] = true
							}
						}
					}
					// Caller-rooted-args ABI (matching cshim_gc_precise.cpp): pointer
					// arguments passed into a safepoint call must stay rooted even if
					// dead in the caller after the call returns.
					spv := &orig.Values[vid]
					spArgs := orig.ValueArgs(vid)
					nData := len(spArgs)
					if spv.Op.RequiresMem() && nData > 0 {
						nData--
					}
					for k := 0; k < nData; k++ {
						a := spArgs[k]
						if int(a) < nVals && candIdx[a] >= 0 && a != vid {
							liveAcrossSP[a] = true
						}
					}
				}
				if ci := candIdx[vid]; ci >= 0 {
					cur[uint(ci)>>6] &^= uint64(1) << (uint(ci) & 63)
				}
				v := &orig.Values[vid]
				if v.Op == mir.OpPhi {
					continue
				}
				args := orig.ValueArgs(vid)
				nData := len(args)
				if v.Op.RequiresMem() && nData > 0 {
					nData--
				}
				for k := 0; k < nData; k++ {
					a := args[k]
					if int(a) < nVals && candIdx[a] >= 0 {
						ci := uint(candIdx[a])
						cur[ci>>6] |= uint64(1) << (ci & 63)
					}
				}
			}
		}
	}

	// Assign slot indices for live-across-safepoint SSA pointers.
	var slots []shadowPtrExtract
	slotsByOrig := make(map[mir.ValueID][]shadowPtrExtract)
	for vid := mir.ValueID(0); int(vid) < nVals; vid++ {
		if !liveAcrossSP[vid] {
			continue
		}
		paths := collectSSAPtrPaths(l, orig.Values[vid].Type, ptrPathsCache)
		for _, path := range paths {
			ex := shadowPtrExtract{
				origVid: vid,
				path:    path,
				slotIdx: len(slots),
			}
			slots = append(slots, ex)
			slotsByOrig[vid] = append(slotsByOrig[vid], ex)
		}
	}

	needFrame := hasSafepoint && (len(slots) > 0 || len(ranges) > 0)
	if !needFrame && ehUnwindBlk == 0 {
		return orig
	}

	// Build exact llgo2_gc_frame layout type:
	//   { ptr prev, u32 nslots, u32 nranges, [nslots]ptr, [nranges]{ptr, uintptr, u64} }
	var frameTid hir.TypeID
	var slotsFieldIdx, rangesFieldIdx int64 = -1, -1
	if needFrame {
		fields := []hir.TypeID{l.tidUnsafePtr, l.tidU32, l.tidU32}
		if len(slots) > 0 {
			slotsFieldIdx = int64(len(fields))
			fields = append(fields, l.internArray(l.tidUnsafePtr, int64(len(slots))))
		}
		if len(ranges) > 0 {
			rangesFieldIdx = int64(len(fields))
			fields = append(fields, l.internArray(rangeRootTid, int64(len(ranges))))
		}
		frameTid = l.internStruct(fields)
	}

	rw := newFuncRewriter(l, orig, decl, false)
	var frameAlloca mir.ValueID = mir.NoValue
	var gcSlotPtr mir.ValueID = mir.NoValue
	var savedTopNoFrame mir.ValueID = mir.NoValue
	pushed := false

	emitStoreSlot := func(ex shadowPtrExtract, newVal mir.ValueID) {
		pv := newVal
		curTid := orig.Values[ex.origVid].Type
		for _, fi := range ex.path {
			var nextTid hir.TypeID = l.tidUnsafePtr
			if td := l.typeDesc(curTid); td != nil {
				switch td.Kind {
				case hir.TypeStruct, hir.TypeTuple:
					if int(fi) < len(td.Fields) {
						nextTid = td.Fields[fi].Type
					}
				case hir.TypeArray:
					nextTid = td.Elem
				}
			}
			pv = rw.emitFieldExtract(pv, fi, nextTid)
			curTid = nextTid
		}
		slotsArrPtr := rw.emitFieldAddr(frameAlloca, slotsFieldIdx, frameTid)
		slotPtr := rw.emitPtrIndex(slotsArrPtr, rw.emitConstInt(l.tidInt, int64(ex.slotIdx)), l.tidUnsafePtr)
		rw.emitStore(slotPtr, pv)
	}

	emitStoreRange := func(ri int, basePtr mir.ValueID, pd int64, bm uint64) {
		rangesArrPtr := rw.emitFieldAddr(frameAlloca, rangesFieldIdx, frameTid)
		rPtr := rw.emitPtrIndex(rangesArrPtr, rw.emitConstInt(l.tidInt, int64(ri)), rangeRootTid)
		rw.emitStore(rw.emitFieldAddr(rPtr, 0, rangeRootTid), basePtr)
		rw.emitStore(rw.emitFieldAddr(rPtr, 1, rangeRootTid), rw.emitConstInt(l.tidUintptr, pd))
		rw.emitStore(rw.emitFieldAddr(rPtr, 2, rangeRootTid), rw.emitConstInt(l.tidU64, int64(bm)))
	}

	emitPush := func() {
		if pushed {
			return
		}
		pushed = true
		if needFrame {
			frameAlloca = rw.emitEntryAllocaFlags(frameTid, 8, ".gc.frame", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
			// Populate range roots before pushing frame so GC sees valid range descriptors immediately.
			for ri, rr := range ranges {
				if rr.late {
					emitStoreRange(ri, rw.emitConstNil(l.tidUnsafePtr), 0, 0)
				} else {
					emitStoreRange(ri, rw.dataArg(rr.allocOrigVid), rr.ptrData, rr.bitmap)
				}
			}
			kr := (int64(len(ranges)) << 32) | int64(len(slots))
			gcSlotPtr = rw.emitCall("__llgo2_gc_push_kr", l.tidUnsafePtr, frameAlloca, rw.emitConstInt(l.tidU64, kr))
			// Mirror any OpParam values defined in block 0 that are live across safepoints.
			for _, vid := range b0.Values[:pushAfterIdx] {
				if exs := slotsByOrig[vid]; len(exs) > 0 {
					for _, ex := range exs {
						emitStoreSlot(ex, rw.valMap[vid])
					}
				}
			}
		} else if ehUnwindBlk != 0 {
			savedTopNoFrame = rw.emitCall("__llgo2_gc_top", l.tidUnsafePtr)
		}
	}

	order := rw.rpoOrder()
	for _, bi := range order {
		ob := &orig.Blocks[bi]
		rw.origBlk = bi
		rw.curBlk = rw.blockEntry[bi]
		rw.curMem = rw.newV0

		// Collect non-phi values defined in this block that need spilling after phis.
		var phiSpills []mir.ValueID
		didNonPhi := false

		flushPhiSpills := func() {
			if didNonPhi {
				return
			}
			didNonPhi = true
			if ehUnwindBlk != 0 && uint32(bi) == ehUnwindBlk {
				if needFrame && gcSlotPtr != mir.NoValue && frameAlloca != mir.NoValue {
					rw.emitStore(gcSlotPtr, frameAlloca)
				} else if savedTopNoFrame != mir.NoValue {
					rw.emitCall("__llgo2_gc_set_top", l.tidVoid, savedTopNoFrame)
				}
			}
			for _, origVid := range phiSpills {
				for _, ex := range slotsByOrig[origVid] {
					emitStoreSlot(ex, rw.valMap[origVid])
				}
			}
		}

		for idx, vid := range ob.Values {
			if bi == 0 && idx == pushAfterIdx {
				emitPush()
			}
			v := &orig.Values[vid]
			rw.curLine = v.Line
			origArgs := orig.ValueArgs(vid)
			if v.Op.RequiresMem() && len(origArgs) > 0 {
				rw.curMem = rw.memArg(origArgs[len(origArgs)-1])
			}

			switch v.Op {
			case mir.OpInitMem:
				id := rw.emit(mir.OpInitMem, v.Type, 0, "", mir.FlagIsMem)
				rw.newV0 = id
				rw.valMap[vid] = id
				rw.memMap[vid] = id

			case mir.OpPhi:
				isMem := (v.Flags & mir.FlagIsMem) != 0
				var flags mir.ValueFlags
				if isMem {
					flags = mir.FlagIsMem
				}
				id := rw.emit(mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, flags)
				rw.valMap[vid] = id
				if isMem {
					rw.memMap[vid] = id
				}
				rw.pendingPhis = append(rw.pendingPhis, pendingPhi{
					oldVid: vid,
					newVid: id,
					oldBlk: bi,
					isMem:  isMem,
				})
				if !isMem && len(slotsByOrig[vid]) > 0 {
					phiSpills = append(phiSpills, vid)
				}

			default:
				if bi != 0 {
					flushPhiSpills()
				}
				rw.copyOp(vid, v, origArgs)
				if needFrame && rangeAllocSet[vid] {
					// Ensure every alloca registered in llgo2_gc_frame.ranges is
					// zero-initialized at entry so GC never scans uninitialized stack
					// garbage if a safepoint occurs before its first store.
					if newID := rw.valMap[vid]; newID != mir.NoValue && int(newID) < len(rw.fn.Values) {
						rw.fn.Values[newID].Flags &^= mir.FlagNoZeroInit
					}
				}
				if needFrame && pushed {
					if ri, isLateRange := lateRangeIdx[vid]; isLateRange {
						rr := ranges[ri]
						emitStoreRange(ri, rw.valMap[vid], rr.ptrData, rr.bitmap)
					}
					if exs := slotsByOrig[vid]; len(exs) > 0 {
						for _, ex := range exs {
							emitStoreSlot(ex, rw.valMap[vid])
						}
					}
				}
			}
		}

		if bi == 0 {
			emitPush()
		} else {
			flushPhiSpills()
		}

		// Pop shadow frame before every TermReturn.
		if ob.Term == mir.TermReturn && needFrame && gcSlotPtr != mir.NoValue && frameAlloca != mir.NoValue {
			if ob.TermMem != mir.NoValue {
				rw.curMem = rw.memArg(ob.TermMem)
			}
			prevPtr := rw.emitLoad(frameAlloca, l.tidUnsafePtr)
			rw.emitStore(gcSlotPtr, prevPtr)
			if rw.termMemOverride == nil {
				rw.termMemOverride = make(map[int]mir.ValueID)
			}
			rw.termMemOverride[bi] = rw.curMem
		}
	}

	return rw.finalize()
}
