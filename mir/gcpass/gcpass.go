// Package gcpass implements llgo2's target-agnostic Go-MIR GC analysis and
// transformation passes:
//  1. Exact GC type pointer-bitmap generation (TypeGCDesc) for heap objects,
//     globals, and stackless coroutine frames.
//  2. Safepoint exact pointer liveness analysis (SafepointLiveMap) across all
//     call/alloc/preempt/suspend points (Day-1 foundation for Wasm linear-gc,
//     Tier-0 exact stackmaps, and -gc-root=precise-shadow).
//  3. Write-barrier insertion & pruning: 100% eliminates write barriers on
//     stack-slot stores and NoScan scalar stores.
package gcpass

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// TypeGCDesc holds the exact garbage-collector pointer descriptor for a Go type.
type TypeGCDesc struct {
	Size    int64
	PtrData int64    // Byte offset past the last pointer-containing word (0 if NoScan)
	Bitmap  []uint64 // 1 bit per pointer-sized word in [0, PtrData)
	NoScan  bool
}

// ComputeTypeGCDesc computes the exact pointer prefix (PtrData) and word-granularity
// pointer bitmap for tid using the canonical target pointer size.
func ComputeTypeGCDesc(types []hir.TypeDesc, tid hir.TypeID, ptrSize int64) TypeGCDesc {
	if ptrSize <= 0 {
		ptrSize = 8
	}
	if tid == 0 || int(tid) >= len(types) {
		return TypeGCDesc{Size: ptrSize, NoScan: true}
	}
	td := &types[tid]
	sz := td.Size
	if sz <= 0 {
		sz = ptrSize
	}
	maxPtrEnd := computePtrExtent(types, tid, ptrSize, 0)
	if maxPtrEnd == 0 {
		return TypeGCDesc{Size: sz, PtrData: 0, NoScan: true}
	}
	// Cap materialized bitmap to 65,536 words (512 KiB of ptrdata -> <= 8 KiB bitmap)
	// so synthetic unsafe-cast arrays such as (*[1<<28]*T)(ptr) compute exact PtrData
	// in O(1) without attempting gigabyte allocations.
	const maxExactBitmapWords = 1 << 16
	nWords := (maxPtrEnd + ptrSize - 1) / ptrSize
	if nWords > maxExactBitmapWords {
		nWords = maxExactBitmapWords
	}
	bm := make([]uint64, (nWords+63)/64)
	fillPtrBitmapWords(types, tid, 0, ptrSize, nWords*ptrSize, bm, 0)
	return TypeGCDesc{
		Size:    sz,
		PtrData: maxPtrEnd,
		Bitmap:  bm,
		NoScan:  false,
	}
}

// ComputeTypeGCInfo64 computes exact PtrData and the first 64-word bitmap in O(1)
// for arbitrarily large array types with zero heap allocations.
func ComputeTypeGCInfo64(types []hir.TypeDesc, tid hir.TypeID, ptrSize int64) (ptrData int64, bm0 uint64) {
	if ptrSize <= 0 {
		ptrSize = 8
	}
	if tid == 0 || int(tid) >= len(types) {
		return 0, 0
	}
	ptrData = computePtrExtent(types, tid, ptrSize, 0)
	if ptrData == 0 {
		return 0, 0
	}
	var bm [1]uint64
	fillPtrBitmapWords(types, tid, 0, ptrSize, 64*ptrSize, bm[:], 0)
	return ptrData, bm[0]
}

func computePtrExtent(types []hir.TypeDesc, tid hir.TypeID, ptrSize int64, depth int) int64 {
	if tid == 0 || int(tid) >= len(types) || depth > 256 {
		return 0
	}
	td := &types[tid]
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature,
		hir.TypeString, hir.TypeSlice:
		return ptrSize
	case hir.TypeInterface:
		return 2 * ptrSize
	case hir.TypeStruct, hir.TypeTuple:
		var maxEnd int64
		for _, f := range td.Fields {
			e := computePtrExtent(types, f.Type, ptrSize, depth+1)
			if e > 0 && f.Offset+e > maxEnd {
				maxEnd = f.Offset + e
			}
		}
		return maxEnd
	case hir.TypeArray:
		if td.Len <= 0 || td.Elem == 0 || int(td.Elem) >= len(types) {
			return 0
		}
		if !types[td.Elem].HasPointers {
			return 0
		}
		ep := computePtrExtent(types, td.Elem, ptrSize, depth+1)
		if ep == 0 {
			return 0
		}
		esz := types[td.Elem].Size
		if esz <= 0 {
			return ep
		}
		return (td.Len-1)*esz + ep
	default:
		return 0
	}
}

func fillPtrBitmapWords(types []hir.TypeDesc, tid hir.TypeID, baseOff, ptrSize, maxBytes int64, bm []uint64, depth int) {
	if tid == 0 || int(tid) >= len(types) || baseOff >= maxBytes || depth > 256 {
		return
	}
	setBit := func(off int64) {
		if off < 0 || off >= maxBytes {
			return
		}
		w := off / ptrSize
		idx := int(w / 64)
		if idx < len(bm) {
			bm[idx] |= 1 << uint(w%64)
		}
	}
	td := &types[tid]
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		setBit(baseOff)
	case hir.TypeString, hir.TypeSlice:
		// Word 0 is the backing array/data pointer; len/cap are integers.
		setBit(baseOff)
	case hir.TypeInterface:
		// Word 0 is static vtable ptr; Word 1 is GC-managed data ptr.
		setBit(baseOff + ptrSize)
	case hir.TypeStruct, hir.TypeTuple:
		for _, f := range td.Fields {
			if baseOff+f.Offset >= maxBytes {
				continue
			}
			fillPtrBitmapWords(types, f.Type, baseOff+f.Offset, ptrSize, maxBytes, bm, depth+1)
		}
	case hir.TypeArray:
		if td.Len > 0 && td.Elem != 0 && int(td.Elem) < len(types) && types[td.Elem].HasPointers {
			esz := types[td.Elem].Size
			if esz <= 0 {
				fillPtrBitmapWords(types, td.Elem, baseOff, ptrSize, maxBytes, bm, depth+1)
				return
			}
			for i := int64(0); i < td.Len; i++ {
				off := baseOff + i*esz
				if off >= maxBytes {
					break
				}
				fillPtrBitmapWords(types, td.Elem, off, ptrSize, maxBytes, bm, depth+1)
			}
		}
	}
}

// SafepointLiveMap maps each safepoint ValueID in a MIR function to the exact
// set of live pointer-containing SSA ValueIDs across that safepoint.
type SafepointLiveMap struct {
	Points map[mir.ValueID][]mir.ValueID
}

// AnalyzeSafepoints computes exact live pointer values at every GC safepoint
// in fn (OpCall, OpHeapAlloc, OpPreemptCheck, OpCoroSuspend, OpChanSend,
// OpChanRecv, OpSliceMake, OpSliceAppend, OpMapMake, OpMapSet).
func AnalyzeSafepoints(fn *mir.Func, types []hir.TypeDesc) *SafepointLiveMap {
	res := &SafepointLiveMap{Points: make(map[mir.ValueID][]mir.ValueID)}
	if fn == nil || len(fn.Blocks) == 0 {
		return res
	}

	hasPtr := func(vid mir.ValueID) bool {
		if int(vid) >= len(fn.Values) {
			return false
		}
		v := &fn.Values[vid]
		if v.Op == mir.OpHeapAlloc {
			return true // OpHeapAlloc always yields a GC-managed heap pointer
		}
		if v.Op == mir.OpAlloc || v.Op == mir.OpGlobalAddr || v.Op == mir.OpFieldAddr {
			return false // Stack/global derived addresses are not heap GC roots themselves
		}
		if v.Type == 0 || int(v.Type) >= len(types) {
			return false
		}
		return types[v.Type].HasPointers
	}

	nBlks := len(fn.Blocks)
	liveIn := make([]map[mir.ValueID]bool, nBlks)
	liveOut := make([]map[mir.ValueID]bool, nBlks)
	for i := 0; i < nBlks; i++ {
		liveIn[i] = make(map[mir.ValueID]bool)
		liveOut[i] = make(map[mir.ValueID]bool)
	}

	changed := true
	for changed {
		changed = false
		for bi := nBlks - 1; bi >= 0; bi-- {
			b := &fn.Blocks[bi]
			out := make(map[mir.ValueID]bool)
			for _, s := range b.Succs {
				for vid := range liveIn[s] {
					out[vid] = true
				}
			}
			cur := make(map[mir.ValueID]bool, len(out))
			for vid := range out {
				cur[vid] = true
			}
			if b.Cond != mir.NoValue && hasPtr(b.Cond) {
				cur[b.Cond] = true
			}
			if b.RetVal != mir.NoValue && hasPtr(b.RetVal) {
				cur[b.RetVal] = true
			}
			for j := len(b.Values) - 1; j >= 0; j-- {
				vid := b.Values[j]
				delete(cur, vid)
				v := &fn.Values[vid]
				args := fn.ValueArgs(vid)
				nData := len(args)
				if v.Op.RequiresMem() && nData > 0 {
					nData--
				}
				for k := 0; k < nData; k++ {
					if hasPtr(args[k]) {
						cur[args[k]] = true
					}
				}
			}
			if len(cur) != len(liveIn[bi]) || len(out) != len(liveOut[bi]) {
				liveIn[bi] = cur
				liveOut[bi] = out
				changed = true
			}
		}
	}

	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		cur := make(map[mir.ValueID]bool, len(liveOut[bi]))
		for vid := range liveOut[bi] {
			cur[vid] = true
		}
		if b.Cond != mir.NoValue && hasPtr(b.Cond) {
			cur[b.Cond] = true
		}
		if b.RetVal != mir.NoValue && hasPtr(b.RetVal) {
			cur[b.RetVal] = true
		}
		for j := len(b.Values) - 1; j >= 0; j-- {
			vid := b.Values[j]
			delete(cur, vid)
			v := &fn.Values[vid]
			if isSafepointOp(v.Op) {
				live := make([]mir.ValueID, 0, len(cur))
				for lvid := range cur {
					live = append(live, lvid)
				}
				res.Points[vid] = live
			}
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				if hasPtr(args[k]) {
					cur[args[k]] = true
				}
			}
		}
	}
	return res
}

func isSafepointOp(op mir.Op) bool {
	switch op {
	case mir.OpCall, mir.OpCallClosure, mir.OpIfaceInvoke,
		mir.OpHeapAlloc, mir.OpPreemptCheck, mir.OpCoroSuspend,
		mir.OpChanMake, mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect,
		mir.OpSliceMake, mir.OpSliceAppend, mir.OpMapMake, mir.OpMapSet:
		return true
	default:
		return false
	}
}

// WBStats summarizes write-barrier pruning decisions.
type WBStats struct {
	StackStoresElided  int // Stores to stack OpAlloc slots (no WB needed)
	NoScanStoresElided int // Stores of scalar/NoScan values (no WB needed)
	HeapPtrBarriers    int // Stores of pointer-containing values to heap/global memory
}

// PruneWriteBarriers analyzes every OpStore in fn and rewrites heap/global
// pointer-containing stores to OpWriteBarrier (when enableConcurrentWB is true),
// while eliding 100% of stack-slot stores and NoScan scalar stores.
func PruneWriteBarriers(fn *mir.Func, types []hir.TypeDesc, enableConcurrentWB bool) WBStats {
	var st WBStats
	if fn == nil {
		return st
	}
	isStackAddr := func(id mir.ValueID) bool {
		for depth := 0; depth < 8 && int(id) < len(fn.Values); depth++ {
			v := &fn.Values[id]
			switch v.Op {
			case mir.OpAlloc:
				return true
			case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpConvert:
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
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpStore {
			continue
		}
		if (v.Flags & mir.FlagNoScan) != 0 {
			st.NoScanStoresElided++
			continue
		}
		args := fn.ValueArgs(mir.ValueID(i))
		if len(args) < 2 {
			continue
		}
		dst, val := args[0], args[1]
		if isStackAddr(dst) {
			st.StackStoresElided++
			continue
		}
		valHasPtr := false
		if int(val) < len(fn.Values) {
			if fn.Values[val].Op == mir.OpHeapAlloc {
				valHasPtr = true
			} else {
				vt := fn.Values[val].Type
				if vt != 0 && int(vt) < len(types) {
					if types[vt].HasPointers {
						valHasPtr = true
					}
				} else if int(dst) < len(fn.Values) {
					// Untyped zero/nil store (e.g. p.next = nil): inspect destination pointee type
					// so Yuasa deletion barrier fires when overwriting a pointer slot with nil.
					dt := fn.Values[dst].Type
					if dt != 0 && int(dt) < len(types) && types[dt].Kind == hir.TypePointer {
						et := types[dt].Elem
						if et != 0 && int(et) < len(types) && types[et].HasPointers {
							valHasPtr = true
						}
					}
				}
			}
		}
		if !valHasPtr {
			st.NoScanStoresElided++
			continue
		}
		st.HeapPtrBarriers++
		if enableConcurrentWB {
			v.Op = mir.OpWriteBarrier
		}
	}
	return st
}
