package kova

import (
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (fe *funcEmitter) repKindForType(tid hir.TypeID, fi typeFlatInfo) valKind {
	if tid == 0 || fi.Size == 0 {
		return valNone
	}
	if !fi.IsAgg && len(fi.Leaves) == 1 {
		return valScalar
	}
	if len(fi.Leaves) > 0 && len(fi.Leaves) <= maxTupleLeaves {
		return valTuple
	}
	return valMem
}

func (fe *funcEmitter) newBlock() int {
	id := len(fe.blocks)
	fe.blocks = append(fe.blocks, &bBlock{})
	return id
}

func (fe *funcEmitter) allocVid() int32 {
	v := fe.nextVid
	fe.nextVid++
	return v
}

func (fe *funcEmitter) addBlockParam(bb int, ty uint16) int32 {
	v := fe.allocVid()
	fe.blocks[bb].params = append(fe.blocks[bb].params, bParam{vid: v, ty: ty})
	return v
}

func (fe *funcEmitter) addConst(bits uint64) int32 {
	if fe.constPoolIdx == nil {
		fe.constPoolIdx = make(map[uint64]int32, 32)
	}
	if idx, ok := fe.constPoolIdx[bits]; ok {
		return idx
	}
	idx := int32(len(fe.consts))
	fe.consts = append(fe.consts, bits)
	fe.constPoolIdx[bits] = idx
	return idx
}

func (fe *funcEmitter) emit(ins bInst) int32 {
	v := fe.allocVid()
	ins.vid = v
	if ins.srcLine == 0 {
		ins.srcLine = fe.curLine
	}
	fe.blocks[fe.curBB].insts = append(fe.blocks[fe.curBB].insts, ins)
	return v
}

func (fe *funcEmitter) emitPrefix(ins bInst) int32 {
	v := fe.allocVid()
	ins.vid = v
	bb0 := fe.mirEntryBB[0]
	fe.blocks[bb0].prefixInsts = append(fe.blocks[bb0].prefixInsts, ins)
	return v
}

func (fe *funcEmitter) emitEntryStackSlot(size, align int64) int32 {
	if size <= 0 {
		size = 1
	}
	if align <= 0 {
		align = 1
	}
	// Ensure power-of-2 alignment.
	if (align & (align - 1)) != 0 {
		p := int64(1)
		for p < align {
			p <<= 1
		}
		align = p
	}
	return fe.emitPrefix(bInst{
		kind: biPlain,
		op:   OpStackSlot,
		ty:   TyPtrAs0,
		arg0: int32(size),
		arg1: int32(align),
	})
}

func (fe *funcEmitter) resetBBConstCacheIfNeeded() {
	if fe.bbConstBB != fe.curBB {
		fe.bbConstBB = fe.curBB
		fe.bbNullPtr = -1
		if len(fe.bbConstInt) > 0 {
			for k := range fe.bbConstInt {
				delete(fe.bbConstInt, k)
			}
		}
	}
}

func (fe *funcEmitter) emitConstInt(ty uint16, val uint64) int32 {
	fe.resetBBConstCacheIfNeeded()
	k := constIntKey{ty: ty, val: val}
	if fe.bbConstInt != nil {
		if v, ok := fe.bbConstInt[k]; ok {
			return v
		}
	} else {
		fe.bbConstInt = make(map[constIntKey]int32, 16)
	}
	ci := fe.addConst(val)
	v := fe.emit(bInst{kind: biPlain, op: OpConstInt, ty: ty, arg0: ci})
	fe.bbConstInt[k] = v
	return v
}

func (fe *funcEmitter) emitConstIntPrefix(ty uint16, val uint64) int32 {
	k := constIntKey{ty: ty, val: val}
	if fe.prefixConstInt != nil {
		if v, ok := fe.prefixConstInt[k]; ok {
			return v
		}
	} else {
		fe.prefixConstInt = make(map[constIntKey]int32, 16)
	}
	ci := fe.addConst(val)
	v := fe.emitPrefix(bInst{kind: biPlain, op: OpConstInt, ty: ty, arg0: ci})
	fe.prefixConstInt[k] = v
	return v
}

func (fe *funcEmitter) emitConstFloat(ty uint16, fv float64) int32 {
	var bits uint64
	if ty == TyF32 {
		bits = uint64(math.Float32bits(float32(fv)))
	} else {
		bits = math.Float64bits(fv)
	}
	ci := fe.addConst(bits)
	return fe.emit(bInst{kind: biPlain, op: OpConstFloat, ty: ty, arg0: ci})
}

func (fe *funcEmitter) emitNullPtr() int32 {
	fe.resetBBConstCacheIfNeeded()
	if fe.bbNullPtr >= 0 {
		return fe.bbNullPtr
	}
	z := fe.emitConstInt(fe.e.tp.ptrIntTy, 0)
	v := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyPtrAs0, arg0: z})
	fe.bbNullPtr = v
	return v
}

func (fe *funcEmitter) emitZeroScalar(ty uint16) int32 {
	if isIntTy(ty) {
		return fe.emitConstInt(ty, 0)
	}
	if isFloatTy(ty) {
		return fe.emitConstFloat(ty, 0)
	}
	if isPtrTy(ty) {
		return fe.emitNullPtr()
	}
	return fe.emitConstInt(TyI64, 0)
}

func (fe *funcEmitter) emitPtrAddConst(ptr int32, off int64) int32 {
	if off == 0 {
		return ptr
	}
	c := fe.emitConstInt(fe.e.tp.ptrIntTy, uint64(off))
	return fe.emit(bInst{kind: biPlain, op: OpPtrAdd, ty: TyPtrAs0, arg0: ptr, arg1: c})
}

func (fe *funcEmitter) emitPtrAddConstPrefix(ptr int32, off int64) int32 {
	if off == 0 {
		return ptr
	}
	c := fe.emitConstIntPrefix(fe.e.tp.ptrIntTy, uint64(off))
	return fe.emitPrefix(bInst{kind: biPlain, op: OpPtrAdd, ty: TyPtrAs0, arg0: ptr, arg1: c})
}

func (fe *funcEmitter) emitLoadScalar(ptr int32, ty uint16, volatile bool) int32 {
	al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
	if al == 0 {
		al = 1
	}
	fl := FlagNone
	if volatile {
		fl = FlagVolatile
	}
	return fe.emit(bInst{kind: biPlain, op: OpLoad, flags: fl, ty: ty, extra: al, arg0: ptr})
}

func (fe *funcEmitter) emitStoreScalar(ptr int32, val int32, ty uint16, volatile bool) {
	al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
	if al == 0 {
		al = 1
	}
	fl := FlagNone
	if volatile {
		fl = FlagVolatile
	}
	fe.emit(bInst{kind: biPlain, op: OpStore, flags: fl, ty: TyVoid, extra: al, arg0: ptr, arg1: val})
}

func (fe *funcEmitter) emitStorePrefixAt(base int32, off int64, val int32, ty uint16) {
	p := fe.emitPtrAddConstPrefix(base, off)
	al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
	if al == 0 {
		al = 1
	}
	fe.emitPrefix(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: al, arg0: p, arg1: val})
}

func (fe *funcEmitter) emitZeroMemPrefix(slot int32, size int64) {
	if size <= 0 {
		return
	}
	if size <= 256 {
		var off int64
		for off+8 <= size {
			z := fe.emitConstIntPrefix(TyI64, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI64)
			off += 8
		}
		if off+4 <= size {
			z := fe.emitConstIntPrefix(TyI32, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI32)
			off += 4
		}
		if off+2 <= size {
			z := fe.emitConstIntPrefix(TyI16, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI16)
			off += 2
		}
		if off < size {
			z := fe.emitConstIntPrefix(TyI8, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI8)
		}
		return
	}
	// Use Kova native INTRIN_MEMSET in bb0 prefix (NEON vectorized + slot_dse-aware).
	z := fe.emitConstIntPrefix(TyI8, 0)
	n := fe.emitConstIntPrefix(TyI64, uint64(size))
	fe.emitPrefix(bInst{
		kind:     biIntrin,
		op:       OpIntrin,
		ty:       TyVoid,
		extra:    IntrinMemset,
		poolArgs: []int32{slot, z, n},
	})
}

func (fe *funcEmitter) loadFromPtrPrefix(ptr int32, tid hir.TypeID, fi typeFlatInfo) valRep {
	kind := fe.repKindForType(tid, fi)
	switch kind {
	case valNone:
		return valRep{kind: valNone, tid: tid}
	case valScalar:
		ty := fi.Leaves[0].Ty
		al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
		if al == 0 {
			al = 1
		}
		v := fe.emitPrefix(bInst{kind: biPlain, op: OpLoad, ty: ty, extra: al, arg0: ptr})
		return valRep{kind: valScalar, scalar: kval{vid: v, ty: ty}, tid: tid}
	case valTuple:
		elems := make([]kval, len(fi.Leaves))
		for k, lf := range fi.Leaves {
			p := fe.emitPtrAddConstPrefix(ptr, lf.Offset)
			al := uint16(tyByteSize(lf.Ty, fe.e.tp.ptrSize))
			if al == 0 {
				al = 1
			}
			v := fe.emitPrefix(bInst{kind: biPlain, op: OpLoad, ty: lf.Ty, extra: al, arg0: p})
			elems[k] = kval{vid: v, ty: lf.Ty}
		}
		return valRep{kind: valTuple, elems: elems, tid: tid}
	default:
		// Large indirect param: keep caller-provided pointer (copy to local slot for Go value semantics).
		slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
		n := fe.emitConstIntPrefix(TyI64, uint64(fi.Size))
		fe.emitPrefix(bInst{
			kind:     biIntrin,
			op:       OpIntrin,
			ty:       TyVoid,
			extra:    IntrinMemcpy,
			poolArgs: []int32{slot, ptr, n},
		})
		return valRep{kind: valMem, memPtr: slot, tid: tid}
	}
}

func (fe *funcEmitter) emitSymAddr(sym string) int32 {
	if sym == "" {
		return fe.emitNullPtr()
	}
	if dbIdx, ok := fe.e.dataIdxBySym[sym]; ok {
		return fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(dbIdx), arg0: 0})
	}
	if fnIdx, ok := fe.e.funcIdxBySym[sym]; ok && !fe.e.mod.Funcs[fnIdx].IsExtern {
		if fnIdx >= 0 && fnIdx <= 0xFFFF {
			return fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(fnIdx), arg0: 1})
		}
	} else if fe.e.tp.isAArch64 && !fe.e.tp.isWindows {
		// On AArch64 Mach-O and ELF64, Kova natively lowers OP_SYM_ADDR on an
		// external symbol to GOT_LOAD_PAGE21/GOT_LOAD_PAGEOFF12 (or ELF64
		// ADR_GOT_PAGE/LD64_GOT_LO12_NC) with zero synthetic GOT slots.
		// Guard against 16-bit extra truncation when the module has >= 65,536
		// functions; fall back cleanly to a local pointer-slot relocation above 0xFFFF.
		fe.e.ensureRelocTargetSym(sym)
		if fnIdx, ok := fe.e.funcIdxBySym[sym]; ok && fnIdx >= 0 && fnIdx <= 0xFFFF {
			return fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(fnIdx), arg0: 1})
		}
	}
	// Fallback (non-AArch64, Windows, or fnIdx > 0xFFFF): load via synthetic local GOT rodata slot.
	gotIdx := fe.e.internGOTSlot(sym)
	slotAddr := fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(gotIdx), arg0: 0})
	return fe.emitLoadScalar(slotAddr, TyPtrAs0, false)
}

func (fe *funcEmitter) isUnsigned(tid hir.TypeID) bool {
	if tid == 0 || int(tid) >= len(fe.e.unit.Types) {
		return false
	}
	switch fe.e.unit.Types[tid].Kind {
	case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr, hir.TypeBool:
		return true
	}
	return false
}

func (fe *funcEmitter) coerceScalar(v int32, srcTy, dstTy uint16, srcUns, dstUns bool) int32 {
	if srcTy == dstTy {
		return v
	}
	if dstTy == TyVoid {
		return v
	}
	if srcTy == TyVoid {
		return fe.emitZeroScalar(dstTy)
	}
	srcInt := isIntTy(srcTy)
	dstInt := isIntTy(dstTy)
	srcFP := isFloatTy(srcTy)
	dstFP := isFloatTy(dstTy)
	srcPtr := isPtrTy(srcTy)
	dstPtr := isPtrTy(dstTy)

	switch {
	case srcInt && dstInt:
		sb := intBitWidth(srcTy)
		db := intBitWidth(dstTy)
		if sb < db {
			if srcUns || srcTy == TyI1 {
				return fe.emit(bInst{kind: biPlain, op: OpZExt, ty: dstTy, arg0: v})
			}
			return fe.emit(bInst{kind: biPlain, op: OpSExt, ty: dstTy, arg0: v})
		}
		if dstTy == TyI1 {
			z := fe.emitConstInt(srcTy, 0)
			return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: v, arg1: z})
		}
		return fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: dstTy, arg0: v})

	case srcFP && dstFP:
		if srcTy == TyF32 && dstTy == TyF64 {
			return fe.emit(bInst{kind: biPlain, op: OpFExt, ty: TyF64, arg0: v})
		}
		return fe.emit(bInst{kind: biPlain, op: OpFTrunc, ty: TyF32, arg0: v})

	case srcInt && dstFP:
		// Widen sub-32-bit ints to i32 before int->float conversion on AArch64.
		inVal := v
		inTy := srcTy
		if intBitWidth(inTy) < 32 {
			if srcUns || inTy == TyI1 {
				inVal = fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: inVal})
			} else {
				inVal = fe.emit(bInst{kind: biPlain, op: OpSExt, ty: TyI32, arg0: inVal})
			}
			inTy = TyI32
		}
		_ = inTy
		if srcUns {
			return fe.emit(bInst{kind: biPlain, op: OpUIToFP, ty: dstTy, arg0: inVal})
		}
		return fe.emit(bInst{kind: biPlain, op: OpSIToFP, ty: dstTy, arg0: inVal})

	case srcFP && dstInt:
		// Convert float -> i32/i64 first, then narrow if dst < 32 bits.
		midTy := dstTy
		if intBitWidth(dstTy) < 32 {
			midTy = TyI32
		}
		var mid int32
		if dstUns {
			mid = fe.emit(bInst{kind: biPlain, op: OpFPToUI, ty: midTy, arg0: v})
		} else {
			mid = fe.emit(bInst{kind: biPlain, op: OpFPToSI, ty: midTy, arg0: v})
		}
		if midTy != dstTy {
			return fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: dstTy, arg0: mid})
		}
		return mid

	case srcPtr && dstInt:
		pInt := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: fe.e.tp.ptrIntTy, arg0: v})
		if fe.e.tp.ptrIntTy != dstTy {
			return fe.coerceScalar(pInt, fe.e.tp.ptrIntTy, dstTy, true, dstUns)
		}
		return pInt

	case srcInt && dstPtr:
		pInt := v
		if srcTy != fe.e.tp.ptrIntTy {
			pInt = fe.coerceScalar(v, srcTy, fe.e.tp.ptrIntTy, srcUns, true)
		}
		return fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: dstTy, arg0: pInt})

	case srcPtr && dstPtr:
		return v

	default:
		if tyByteSize(srcTy, fe.e.tp.ptrSize) == tyByteSize(dstTy, fe.e.tp.ptrSize) {
			return fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: dstTy, arg0: v})
		}
		return fe.emitZeroScalar(dstTy)
	}
}

// evalVal returns the valRep for a MIR value ID, materializing constants and
// zero-addend globals lazily in the current block so they always dominate use.
func (fe *funcEmitter) evalVal(vid mir.ValueID) valRep {
	if vid == mir.NoValue || int(vid) >= len(fe.fn.Values) {
		return valRep{kind: valNone}
	}
	v := &fe.fn.Values[vid]
	switch v.Op {
	case mir.OpConstInt:
		fi := fe.e.flatOf(v.Type)
		ty := fe.e.tp.wordTy
		if !fi.IsAgg && len(fi.Leaves) == 1 && isIntTy(fi.Leaves[0].Ty) {
			ty = fi.Leaves[0].Ty
		}
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: fe.emitConstInt(ty, uint64(v.AuxInt)), ty: ty},
			tid:    v.Type,
		}
	case mir.OpConstBool:
		var b uint64
		if v.AuxInt != 0 {
			b = 1
		}
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: fe.emitConstInt(TyI1, b), ty: TyI1},
			tid:    v.Type,
		}
	case mir.OpConstFloat:
		fi := fe.e.flatOf(v.Type)
		ty := TyF64
		if !fi.IsAgg && len(fi.Leaves) == 1 && isFloatTy(fi.Leaves[0].Ty) {
			ty = fi.Leaves[0].Ty
		}
		fv, _ := strconv.ParseFloat(v.AuxSym, 64)
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: fe.emitConstFloat(ty, fv), ty: ty},
			tid:    v.Type,
		}
	case mir.OpConstNil:
		return fe.materializeZero(v.Type)
	case mir.OpConstString:
		if v.AuxSym == "" {
			return valRep{
				kind: valTuple,
				elems: []kval{
					{vid: fe.emitNullPtr(), ty: TyPtrAs0},
					{vid: fe.emitConstInt(fe.e.tp.wordTy, 0), ty: fe.e.tp.wordTy},
				},
				tid: v.Type,
			}
		}
		sIdx := fe.e.internStringBlob(v.AuxSym)
		ptr := fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(sIdx), arg0: 0})
		ln := fe.emitConstInt(fe.e.tp.wordTy, uint64(len(v.AuxSym)))
		return valRep{
			kind: valTuple,
			elems: []kval{
				{vid: ptr, ty: TyPtrAs0},
				{vid: ln, ty: fe.e.tp.wordTy},
			},
			tid: v.Type,
		}
	case mir.OpConstComplex:
		fi := fe.e.flatOf(v.Type)
		ety := TyF64
		if len(fi.Leaves) == 2 && fi.Leaves[0].Ty == TyF32 {
			ety = TyF32
		}
		re, im := 0.0, 0.0
		if comma := strings.IndexByte(v.AuxSym, ','); comma >= 0 {
			re, _ = strconv.ParseFloat(v.AuxSym[:comma], 64)
			im, _ = strconv.ParseFloat(v.AuxSym[comma+1:], 64)
		}
		return valRep{
			kind: valTuple,
			elems: []kval{
				{vid: fe.emitConstFloat(ety, re), ty: ety},
				{vid: fe.emitConstFloat(ety, im), ty: ety},
			},
			tid: v.Type,
		}
	case mir.OpGlobalAddr:
		p := fe.emitSymAddr(v.AuxSym)
		if v.AuxInt != 0 {
			p = fe.emitPtrAddConst(p, v.AuxInt)
		}
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: p, ty: TyPtrAs0},
			tid:    v.Type,
		}
	}
	return fe.vals[vid]
}

func (fe *funcEmitter) materializeZero(tid hir.TypeID) valRep {
	if tid == 0 {
		return valRep{kind: valScalar, scalar: kval{vid: fe.emitNullPtr(), ty: TyPtrAs0}, tid: 0}
	}
	fi := fe.e.flatOf(tid)
	kind := fe.repKindForType(tid, fi)
	switch kind {
	case valNone:
		return valRep{kind: valNone, tid: tid}
	case valScalar:
		ty := fi.Leaves[0].Ty
		return valRep{kind: valScalar, scalar: kval{vid: fe.emitZeroScalar(ty), ty: ty}, tid: tid}
	case valTuple:
		elems := make([]kval, len(fi.Leaves))
		for k, lf := range fi.Leaves {
			elems[k] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
		}
		return valRep{kind: valTuple, elems: elems, tid: tid}
	default:
		slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
		if fe.curBB != fe.mirEntryBB[0] {
			fe.emitZeroMem(slot, fi.Size)
		} else {
			fe.emitZeroMemPrefix(slot, fi.Size)
		}
		return valRep{kind: valMem, memPtr: slot, tid: tid}
	}
}

func (fe *funcEmitter) evalScalar(vid mir.ValueID, dstTy uint16, dstUns bool) int32 {
	r := fe.evalVal(vid)
	if r.kind == valScalar {
		return fe.coerceScalar(r.scalar.vid, r.scalar.ty, dstTy, fe.isUnsigned(r.tid), dstUns)
	}
	if r.kind == valTuple && len(r.elems) > 0 {
		return fe.coerceScalar(r.elems[0].vid, r.elems[0].ty, dstTy, fe.isUnsigned(r.tid), dstUns)
	}
	if r.kind == valMem && isPtrTy(dstTy) {
		return r.memPtr
	}
	return fe.emitZeroScalar(dstTy)
}

func (fe *funcEmitter) evalCond(vid mir.ValueID) int32 {
	r := fe.evalVal(vid)
	if r.kind != valScalar {
		return fe.emitConstInt(TyI1, 0)
	}
	if r.scalar.ty == TyI1 {
		return r.scalar.vid
	}
	if isIntTy(r.scalar.ty) {
		z := fe.emitConstInt(r.scalar.ty, 0)
		return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: r.scalar.vid, arg1: z})
	}
	if isPtrTy(r.scalar.ty) {
		z := fe.emitNullPtr()
		return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: r.scalar.vid, arg1: z})
	}
	return fe.emitConstInt(TyI1, 0)
}

func (fe *funcEmitter) flattenValToLeaves(r valRep, leaves []flatLeaf) []kval {
	out := make([]kval, len(leaves))
	switch r.kind {
	case valScalar:
		if len(leaves) > 0 {
			out[0] = kval{
				vid: fe.coerceScalar(r.scalar.vid, r.scalar.ty, leaves[0].Ty, fe.isUnsigned(r.tid), false),
				ty:  leaves[0].Ty,
			}
			for i := 1; i < len(leaves); i++ {
				out[i] = kval{vid: fe.emitZeroScalar(leaves[i].Ty), ty: leaves[i].Ty}
			}
		}
	case valTuple:
		for i, lf := range leaves {
			if i < len(r.elems) {
				out[i] = kval{
					vid: fe.coerceScalar(r.elems[i].vid, r.elems[i].ty, lf.Ty, false, false),
					ty:  lf.Ty,
				}
			} else {
				out[i] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
			}
		}
	case valMem:
		for i, lf := range leaves {
			p := fe.emitPtrAddConst(r.memPtr, lf.Offset)
			v := fe.emitLoadScalar(p, lf.Ty, false)
			out[i] = kval{vid: v, ty: lf.Ty}
		}
	default:
		for i, lf := range leaves {
			out[i] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
		}
	}
	return out
}

func (fe *funcEmitter) flattenValToRetTys(r valRep, retTys []uint16) []int32 {
	out := make([]int32, len(retTys))
	switch r.kind {
	case valScalar:
		out[0] = fe.coerceScalar(r.scalar.vid, r.scalar.ty, retTys[0], fe.isUnsigned(r.tid), false)
		for i := 1; i < len(retTys); i++ {
			out[i] = fe.emitZeroScalar(retTys[i])
		}
	case valTuple:
		for i, rty := range retTys {
			if i < len(r.elems) {
				out[i] = fe.coerceScalar(r.elems[i].vid, r.elems[i].ty, rty, false, false)
			} else {
				out[i] = fe.emitZeroScalar(rty)
			}
		}
	case valMem:
		for i, rty := range retTys {
			var off int64
			if i < len(fe.fp.RetLeaves) {
				off = fe.fp.RetLeaves[i].Offset
			}
			p := fe.emitPtrAddConst(r.memPtr, off)
			out[i] = fe.emitLoadScalar(p, rty, false)
		}
	default:
		for i, rty := range retTys {
			out[i] = fe.emitZeroScalar(rty)
		}
	}
	return out
}

func (fe *funcEmitter) storeRetValToSRet(sretPtr int32, r valRep) {
	switch r.kind {
	case valNone:
		fe.emitZeroMem(sretPtr, fe.fp.RetSize)
	case valMem:
		if r.memPtr == sretPtr {
			return
		}
		n := fe.emitConstInt(TyI64, uint64(fe.fp.RetSize))
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{sretPtr, r.memPtr, n}})
	case valScalar:
		if len(fe.fp.RetLeaves) > 0 {
			lf := fe.fp.RetLeaves[0]
			cv := fe.coerceScalar(r.scalar.vid, r.scalar.ty, lf.Ty, fe.isUnsigned(r.tid), false)
			p := fe.emitPtrAddConst(sretPtr, lf.Offset)
			fe.emitStoreScalar(p, cv, lf.Ty, false)
		}
	case valTuple:
		for i, lf := range fe.fp.RetLeaves {
			p := fe.emitPtrAddConst(sretPtr, lf.Offset)
			var sv int32
			if i < len(r.elems) {
				sv = fe.coerceScalar(r.elems[i].vid, r.elems[i].ty, lf.Ty, false, false)
			} else {
				sv = fe.emitZeroScalar(lf.Ty)
			}
			fe.emitStoreScalar(p, sv, lf.Ty, false)
		}
	}
}

func (fe *funcEmitter) ensureValMemPtr(r valRep, fi typeFlatInfo) int32 {
	if r.kind == valMem {
		return r.memPtr
	}
	slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
	fe.emitStoreToPtr(slot, r, r.tid, false)
	return slot
}
