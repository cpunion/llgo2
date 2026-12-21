package kova

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// computeLoadLeafMask computes backward demanded-leaf masks for non-volatile
// valTuple OpLoads (structs, tuples, slices, strings, interfaces with 2..64
// scalar leaves) propagating demand through OpFieldExtract, OpExtractTuple,
// OpPhi, OpSelect, and typed OpPackTuple chains (e.g. comma-ok concrete type
// assertions in type switches where only len(s) is read) so
// emitLoadFromPtrMasked skips dead field memory loads.
func (fe *funcEmitter) computeLoadLeafMask() {
	nVals := len(fe.fn.Values)
	if nVals == 0 {
		return
	}
	isCand := make([]bool, nVals)
	anyCand := false
	isTuple := make([]bool, nVals)
	for i := range fe.fn.Values {
		v := &fe.fn.Values[i]
		if v.Type == 0 {
			continue
		}
		fi := fe.e.flatOf(v.Type)
		if fe.repKindForType(v.Type, fi) == valTuple && len(fi.Leaves) > 1 && len(fi.Leaves) <= 64 && len(fi.FieldRange) > 0 {
			isTuple[i] = true
			if v.Op == mir.OpLoad && (v.Flags&mir.FlagVolatile) == 0 {
				isCand[i] = true
				anyCand = true
			}
		}
	}
	if !anyCand {
		return
	}

	const fullMask = ^uint64(0)
	need := make([]uint64, nVals)
	var structOps []mir.ValueID

	for _, bi := range fe.rpoOrder {
		b := &fe.fn.Blocks[bi]
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			need[b.Cond] = fullMask
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			need[b.RetVal] = fullMask
		}
		for _, vid := range b.Values {
			if fe.isDeadVal(vid) {
				continue
			}
			u := &fe.fn.Values[vid]
			if u.Op == mir.OpPhi && (u.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			switch u.Op {
			case mir.OpFieldExtract, mir.OpExtractTuple, mir.OpPhi, mir.OpSelect:
				structOps = append(structOps, vid)
				continue
			case mir.OpPackTuple:
				if isTuple[vid] {
					structOps = append(structOps, vid)
					continue
				}
			}
			args := fe.fn.ValueArgs(vid)
			nData := len(args)
			if u.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				if a := args[k]; int(a) < nVals {
					need[a] = fullMask
				}
			}
		}
	}

	// Backward fixpoint propagation of demanded leaf bitmasks through structural ops.
	converged := false
	for round := 0; round < 24; round++ {
		changed := false
		orNeed := func(id mir.ValueID, m uint64) {
			if int(id) >= nVals || m == 0 {
				return
			}
			old := need[id]
			nw := old | m
			if nw != old {
				need[id] = nw
				changed = true
			}
		}
		for si := len(structOps) - 1; si >= 0; si-- {
			vid := structOps[si]
			uNeed := need[vid]
			if uNeed == 0 {
				continue
			}
			u := &fe.fn.Values[vid]
			args := fe.fn.ValueArgs(vid)
			switch u.Op {
			case mir.OpFieldExtract, mir.OpExtractTuple:
				if len(args) < 1 || int(args[0]) >= nVals {
					continue
				}
				a := args[0]
				if !isTuple[a] {
					orNeed(a, fullMask)
					continue
				}
				aFi := fe.e.flatOf(fe.fn.Values[a].Type)
				idx := int(u.AuxInt)
				if idx < 0 || idx >= len(aFi.FieldRange) {
					orNeed(a, fullMask)
					continue
				}
				rng := aFi.FieldRange[idx]
				if isTuple[vid] {
					uFi := fe.e.flatOf(u.Type)
					if len(uFi.Leaves) == rng.Count {
						var sub uint64
						for j := 0; j < rng.Count && rng.Start+j < 64; j++ {
							if (uNeed & (uint64(1) << uint(j))) != 0 {
								sub |= uint64(1) << uint(rng.Start+j)
							}
						}
						orNeed(a, sub)
						continue
					}
				}
				var sub uint64
				for j := rng.Start; j < rng.Start+rng.Count && j < 64; j++ {
					sub |= uint64(1) << uint(j)
				}
				orNeed(a, sub)

			case mir.OpPhi:
				uTuple := isTuple[vid]
				var uLeaves int
				if uTuple {
					uLeaves = len(fe.e.flatOf(u.Type).Leaves)
				}
				for _, a := range args {
					if int(a) >= nVals {
						continue
					}
					if uTuple && isTuple[a] && len(fe.e.flatOf(fe.fn.Values[a].Type).Leaves) == uLeaves {
						orNeed(a, uNeed)
					} else {
						orNeed(a, fullMask)
					}
				}

			case mir.OpSelect:
				if len(args) < 3 {
					continue
				}
				orNeed(args[0], fullMask)
				uTuple := isTuple[vid]
				var uLeaves int
				if uTuple {
					uLeaves = len(fe.e.flatOf(u.Type).Leaves)
				}
				for k := 1; k <= 2; k++ {
					a := args[k]
					if int(a) >= nVals {
						continue
					}
					if uTuple && isTuple[a] && len(fe.e.flatOf(fe.fn.Values[a].Type).Leaves) == uLeaves {
						orNeed(a, uNeed)
					} else {
						orNeed(a, fullMask)
					}
				}

			case mir.OpPackTuple:
				uFi := fe.e.flatOf(u.Type)
				for k, a := range args {
					if int(a) >= nVals {
						continue
					}
					if k >= len(uFi.FieldRange) {
						orNeed(a, fullMask)
						continue
					}
					rng := uFi.FieldRange[k]
					var sub uint64
					for j := 0; j < rng.Count && rng.Start+j < 64; j++ {
						if (uNeed & (uint64(1) << uint(rng.Start+j))) != 0 {
							sub |= uint64(1) << uint(j)
						}
					}
					if sub == 0 {
						continue
					}
					if isTuple[a] && len(fe.e.flatOf(fe.fn.Values[a].Type).Leaves) == rng.Count {
						orNeed(a, sub)
					} else {
						orNeed(a, fullMask)
					}
				}
			}
		}
		if !changed {
			converged = true
			break
		}
	}

	mask := make([]uint64, nVals)
	for i := range isCand {
		if !isCand[i] {
			continue
		}
		if !converged {
			mask[i] = fullMask
		} else {
			mask[i] = need[i]
		}
	}
	fe.loadLeafMask = mask
}

func (fe *funcEmitter) emitLoadFromPtrMasked(ptr int32, tid hir.TypeID, fi typeFlatInfo, vol bool, leafMask uint64) valRep {
	kind := fe.repKindForType(tid, fi)
	if kind != valTuple || vol || leafMask == 0 || leafMask == ^uint64(0) {
		return fe.emitLoadFromPtr(ptr, tid, fi, vol)
	}
	elems := make([]kval, len(fi.Leaves))
	for k, lf := range fi.Leaves {
		if k < 64 && (leafMask&(uint64(1)<<uint(k))) == 0 {
			elems[k] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
			continue
		}
		p := fe.emitPtrAddConst(ptr, lf.Offset)
		v := fe.emitLoadScalar(p, lf.Ty, vol)
		elems[k] = kval{vid: v, ty: lf.Ty}
	}
	return valRep{kind: valTuple, elems: elems, tid: tid}
}

func (fe *funcEmitter) emitLoadFromPtr(ptr int32, tid hir.TypeID, fi typeFlatInfo, vol bool) valRep {
	kind := fe.repKindForType(tid, fi)
	switch kind {
	case valNone:
		return valRep{kind: valNone, tid: tid}
	case valScalar:
		ty := fi.Leaves[0].Ty
		v := fe.emitLoadScalar(ptr, ty, vol)
		return valRep{kind: valScalar, scalar: kval{vid: v, ty: ty}, tid: tid}
	case valTuple:
		elems := make([]kval, len(fi.Leaves))
		for k, lf := range fi.Leaves {
			p := fe.emitPtrAddConst(ptr, lf.Offset)
			v := fe.emitLoadScalar(p, lf.Ty, vol)
			elems[k] = kval{vid: v, ty: lf.Ty}
		}
		return valRep{kind: valTuple, elems: elems, tid: tid}
	default:
		slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
		n := fe.emitConstInt(TyI64, uint64(fi.Size))
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{slot, ptr, n}})
		return valRep{kind: valMem, memPtr: slot, tid: tid}
	}
}

func (fe *funcEmitter) emitStoreToPtr(ptr int32, r valRep, dstTid hir.TypeID, vol bool) {
	if r.kind == valNone {
		return
	}
	dstFi := fe.e.flatOf(dstTid)
	switch r.kind {
	case valScalar:
		ty := r.scalar.ty
		val := r.scalar.vid
		if dstTid != 0 && !dstFi.IsAgg && len(dstFi.Leaves) == 1 && dstFi.Leaves[0].Ty != ty {
			ty = dstFi.Leaves[0].Ty
			val = fe.coerceScalar(r.scalar.vid, r.scalar.ty, ty, fe.isUnsigned(r.tid), fe.isUnsigned(dstTid))
		}
		fe.emitStoreScalar(ptr, val, ty, vol)
	case valTuple:
		leaves := dstFi.Leaves
		if len(leaves) == 0 && r.tid != 0 {
			leaves = fe.e.flatOf(r.tid).Leaves
		}
		for k, el := range r.elems {
			var off int64
			ty := el.ty
			if k < len(leaves) {
				off = leaves[k].Offset
				ty = leaves[k].Ty
			} else {
				off = int64(k) * 8
			}
			v := fe.coerceScalar(el.vid, el.ty, ty, false, false)
			p := fe.emitPtrAddConst(ptr, off)
			fe.emitStoreScalar(p, v, ty, vol)
		}
	case valMem:
		sz := dstFi.Size
		if sz == 0 && r.tid != 0 {
			sz = fe.e.flatOf(r.tid).Size
		}
		if sz > 0 {
			n := fe.emitConstInt(TyI64, uint64(sz))
			fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{ptr, r.memPtr, n}})
		}
	}
}

func (fe *funcEmitter) emitZeroMem(ptr int32, size int64) {
	if size <= 0 {
		return
	}
	// Up to 256B: inline zero stores (Kova pairs into `stp xzr, xzr`, 16B/insn,
	// full byte-level slot_dse, and avoids Kova PR #53's live_scratch bug on
	// const-len <=256 INTRIN_MEMSET). Above 256B: Kova 64B/iter NEON INTRIN_MEMSET.
	if size <= 256 {
		var off int64
		for off+8 <= size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI64, 0), TyI64, false)
			off += 8
		}
		if off+4 <= size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI32, 0), TyI32, false)
			off += 4
		}
		if off+2 <= size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI16, 0), TyI16, false)
			off += 2
		}
		if off < size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI8, 0), TyI8, false)
		}
		return
	}
	// Use Kova native INTRIN_MEMSET (vectorized NEON stp q16, q17 + slot_dse-aware).
	z := fe.emitConstInt(TyI8, 0)
	n := fe.emitConstInt(TyI64, uint64(size))
	fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemset, poolArgs: []int32{ptr, z, n}})
}

// constIntOf extracts a compile-time constant integer from vid (peeling safe
// integer OpConvert chains, e.g. emitToI64 wrapping OpConstInt).
func (fe *funcEmitter) constIntOf(vid mir.ValueID) (int64, bool) {
	cur := vid
	for step := 0; step < 6 && int(cur) < len(fe.fn.Values); step++ {
		v := &fe.fn.Values[cur]
		if v.Op == mir.OpConstInt {
			return v.AuxInt, true
		}
		if v.Op == mir.OpConvert {
			args := fe.fn.ValueArgs(cur)
			if len(args) == 1 {
				cur = args[0]
				continue
			}
		}
		break
	}
	return 0, false
}

// emitInlineZeroBytes zeros size bytes at ptr using inline stores (1..64 bytes),
// avoiding out-of-line __llgo2_memclr calls on small Go struct literals.
func (fe *funcEmitter) emitInlineZeroBytes(ptr int32, size int64, align uint16) {
	if size <= 0 {
		return
	}
	if align == 0 {
		align = 1
	}
	storeChunk := func(off int64, ty uint16, chunkBytes uint16) {
		al := align
		if al > chunkBytes {
			al = chunkBytes
		}
		p := fe.emitPtrAddConst(ptr, off)
		z := fe.emitConstInt(ty, 0)
		fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: al, arg0: p, arg1: z})
	}
	var off int64
	for off+8 <= size {
		storeChunk(off, TyI64, 8)
		off += 8
	}
	if off+4 <= size {
		storeChunk(off, TyI32, 4)
		off += 4
	}
	if off+2 <= size {
		storeChunk(off, TyI16, 2)
		off += 2
	}
	if off < size {
		storeChunk(off, TyI8, 1)
	}
}

// emitInlineCopyBytes copies size bytes from src to dst using inline loads
// followed by inline stores (load-all-then-store-all is overlap-safe for memmove).
func (fe *funcEmitter) emitInlineCopyBytes(dst, src int32, size int64) {
	if size <= 0 {
		return
	}
	type chunk struct {
		off int64
		ty  uint16
		val int32
	}
	var chunks [6]chunk
	nc := 0
	var off int64
	for off+8 <= size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI64, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI64, val: v}
		nc++
		off += 8
	}
	if off+4 <= size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI32, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI32, val: v}
		nc++
		off += 4
	}
	if off+2 <= size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI16, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI16, val: v}
		nc++
		off += 2
	}
	if off < size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI8, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI8, val: v}
		nc++
	}
	for i := 0; i < nc; i++ {
		c := chunks[i]
		fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: fe.emitPtrAddConst(dst, c.off), arg1: c.val})
	}
}

func (fe *funcEmitter) isLocalAddr(vid mir.ValueID) bool {
	cur := vid
	for depth := 0; depth < 12 && int(cur) < len(fe.fn.Values); depth++ {
		v := &fe.fn.Values[cur]
		if v.Op == mir.OpAlloc {
			return true
		}
		if (v.Op == mir.OpFieldAddr || v.Op == mir.OpPtrIndex || v.Op == mir.OpNilCheck || v.Op == mir.OpConvert) && v.ArgLen >= 1 {
			cur = fe.fn.ValueArgs(cur)[0]
			continue
		}
		break
	}
	return false
}

func (fe *funcEmitter) emitLoadWBEnabled() int32 {
	wbAddr := fe.emitSymAddr("__llgo2_wb_enabled")
	// Use relaxed atomic load so LICM cannot hoist __llgo2_wb_enabled out of loops.
	fl := fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: TyI32, extra: OrdRelaxed, arg0: wbAddr})
	z := fe.emitConstInt(TyI32, 0)
	return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fl, arg1: z})
}

func (fe *funcEmitter) emitWBPtrCallRaw(slotPtr, newVal int32) {
	tlsV := fe.lookupDomTlsVid()
	if tlsV >= 0 {
		wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_ptr_tls")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{tlsV, slotPtr, newVal}})
	} else {
		wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_ptr")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{slotPtr, newVal}})
	}
}

func (fe *funcEmitter) emitWBBeforeStore(dstPtr int32, valR valRep, valTid hir.TypeID) {
	if valR.kind == valScalar && isPtrTy(valR.scalar.ty) {
		prevHasTls := fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0
		on := fe.emitLoadWBEnabled()
		slowBB := fe.newBlock()
		contBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: contBB}

		fe.curBB = slowBB
		prevCold := fe.inColdSubBlock
		fe.inColdSubBlock = true
		if prevHasTls {
			fe.cachedTlsBB = slowBB
		}
		fe.emitWBPtrCallRaw(dstPtr, valR.scalar.vid)
		fe.inColdSubBlock = prevCold
		fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

		fe.curBB = contBB
		if prevHasTls {
			fe.cachedTlsBB = contBB
		}
		return
	}
	if valTid != 0 && int(valTid) < len(fe.e.unit.TypeGC) && fe.e.unit.TypeGC[valTid].PtrData > 0 {
		sz := fe.e.flatOf(valTid).Size
		fe.emitWBRange(dstPtr, fe.emitConstInt(TyI64, uint64(sz)))
	}
}

// emitWBStore emits the full hybrid Yuasa+Dijkstra write barrier around a heap store
// (matching backend/llvm/cshim_types.cpp:emit_wb_store):
//   - Scalar pointer: single wb_ptr(dst, newVal) before store (shades old & new).
//   - Small aggregate tuple (slice/string/interface/small struct with <=4 ptr leaves):
//     single wb_enabled check -> wb_ptr(dst+off, newLeaf) per ptr leaf -> store.
//   - Large/memory aggregate with pointers: wb_enabled check -> slow path calls
//     wb_range(dst, sz) BEFORE store AND wb_range(dst, sz) AFTER store (shades old & new).
func (fe *funcEmitter) emitWBStore(dstPtr int32, valR valRep, valTid, storeTid hir.TypeID, vol bool) {
	if valR.kind == valScalar {
		if isPtrTy(valR.scalar.ty) {
			fe.emitWBBeforeStore(dstPtr, valR, valTid)
		}
		fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
		return
	}
	hasPtrs := true
	if valTid != 0 && int(valTid) < len(fe.e.unit.TypeGC) {
		hasPtrs = fe.e.unit.TypeGC[valTid].PtrData > 0
	}
	if !hasPtrs {
		fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
		return
	}
	if valR.kind == valTuple {
		leaves := fe.e.flatOf(storeTid).Leaves
		if len(leaves) == 0 && valR.tid != 0 {
			leaves = fe.e.flatOf(valR.tid).Leaves
		}
		type ptrLeaf struct {
			off int64
			vid int32
		}
		var pLeaves []ptrLeaf
		for k, el := range valR.elems {
			if k < len(leaves) && isPtrTy(leaves[k].Ty) {
				v := fe.coerceScalar(el.vid, el.ty, TyPtrAs0, false, true)
				pLeaves = append(pLeaves, ptrLeaf{off: leaves[k].Offset, vid: v})
			} else if k >= len(leaves) && isPtrTy(el.ty) {
				pLeaves = append(pLeaves, ptrLeaf{off: int64(k) * fe.e.tp.ptrSize, vid: el.vid})
			}
		}
		if len(pLeaves) == 0 {
			fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
			return
		}
		if len(pLeaves) <= 4 {
			prevHasTls := fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0
			on := fe.emitLoadWBEnabled()
			slowBB := fe.newBlock()
			contBB := fe.newBlock()
			fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: contBB}

			fe.curBB = slowBB
			prevCold := fe.inColdSubBlock
			fe.inColdSubBlock = true
			if prevHasTls {
				fe.cachedTlsBB = slowBB
			}
			for _, pl := range pLeaves {
				fp := fe.emitPtrAddConst(dstPtr, pl.off)
				fe.emitWBPtrCallRaw(fp, pl.vid)
			}
			fe.inColdSubBlock = prevCold
			fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

			fe.curBB = contBB
			if prevHasTls {
				fe.cachedTlsBB = contBB
			}
			fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
			return
		}
	}
	// General aggregate / valMem with pointers: hybrid before+after wb_range on slow path.
	sz := fe.e.flatOf(storeTid).Size
	if sz == 0 && valTid != 0 {
		sz = fe.e.flatOf(valTid).Size
	}
	if sz < fe.e.tp.ptrSize {
		fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
		return
	}
	on := fe.emitLoadWBEnabled()
	slowBB := fe.newBlock()
	fastBB := fe.newBlock()
	contBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: fastBB}

	fe.curBB = slowBB
	szV := fe.emitConstInt(TyI64, uint64(sz))
	wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_range")
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{dstPtr, szV}})
	fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{dstPtr, szV}})
	fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

	fe.curBB = fastBB
	fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
	fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: contBB}

	fe.curBB = contBB
}

func (fe *funcEmitter) emitWBRange(dstPtr, byteLen int32) {
	if !fe.e.tp.isNativeGoGC {
		return
	}
	on := fe.emitLoadWBEnabled()
	slowBB := fe.newBlock()
	contBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: contBB}

	fe.curBB = slowBB
	wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_range")
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{dstPtr, byteLen}})
	fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

	fe.curBB = contBB
}

func (fe *funcEmitter) emitPreemptCheck() {
	if fe.e.tp.isNativeGoGC {
		stwAddr := fe.emitSymAddr("__llgo2_gc_stw_active")
		fl := fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: TyI32, extra: OrdRelaxed, arg0: stwAddr})
		z := fe.emitConstInt(TyI32, 0)
		on := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fl, arg1: z})
		yBB := fe.newBlock()
		cBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: yBB, target1: cBB}

		fe.curBB = yBB
		spFn := fe.e.getOrDeclareProto("__llgo2_gc_safepoint")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(spFn.KirFuncIdx)})
		fe.blocks[yBB].term = bTerm{kind: btJmp, target0: cBB}

		fe.curBB = cBB
		fe.cachedTlsBB = -1
		fe.cachedTlsVid = -1
	} else {
		pAddr := fe.emitSymAddr("__llgo2_preempt_flag")
		fl := fe.emitLoadScalar(pAddr, TyI32, true)
		z := fe.emitConstInt(TyI32, 0)
		on := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fl, arg1: z})
		yBB := fe.newBlock()
		cBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: yBB, target1: cBB}

		fe.curBB = yBB
		yFn := fe.e.getOrDeclareProto("__llgo2_yield")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(yFn.KirFuncIdx)})
		fe.blocks[yBB].term = bTerm{kind: btJmp, target0: cBB}

		fe.curBB = cBB
	}
}
