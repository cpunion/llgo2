package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (l *opsLowerer) isByteComparable(tid hir.TypeID, depth int) bool {
	if tid == 0 || int(tid) >= len(l.unit.Types) || depth > 8 {
		return true
	}
	td := &l.unit.Types[tid]
	switch td.Kind {
	case hir.TypeString, hir.TypeInterface, hir.TypeFloat32, hir.TypeFloat64,
		hir.TypeComplex64, hir.TypeComplex128:
		return false
	case hir.TypeArray:
		return l.isByteComparable(td.Elem, depth+1)
	case hir.TypeStruct:
		totalSz := l.physOf(tid).size
		var sumSz int64
		for _, fd := range td.Fields {
			if isBlankFieldName(l.strOf(fd.Name)) {
				return false
			}
			if !l.isByteComparable(fd.Type, depth+1) {
				return false
			}
			sumSz += l.physOf(fd.Type).size
		}
		return sumSz == totalSz
	default:
		return true
	}
}

func (l *opsLowerer) typeHasInterface(tid hir.TypeID, depth int) bool {
	if tid == 0 || int(tid) >= len(l.unit.Types) || depth > 8 {
		return false
	}
	td := &l.unit.Types[tid]
	switch td.Kind {
	case hir.TypeInterface:
		return true
	case hir.TypeArray:
		return l.typeHasInterface(td.Elem, depth+1)
	case hir.TypeStruct:
		for _, fd := range td.Fields {
			if !isBlankFieldName(l.strOf(fd.Name)) && l.typeHasInterface(fd.Type, depth+1) {
				return true
			}
		}
	}
	return false
}

func (rw *funcRewriter) lowerCmpOp(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	l := rw.l
	if len(origArgs) < 2 {
		return mir.NoValue, false
	}
	lid, rid := origArgs[0], origArgs[1]
	lSrc, lElided := rw.elidedLoadSrc[lid]
	rSrc, rElided := rw.elidedLoadSrc[rid]

	if (v.Op == mir.OpCmpEq || v.Op == mir.OpCmpNeq) && (lElided || rElided) {
		cmpTid := rw.orig.Values[rid].Type
		if lElided {
			cmpTid = rw.orig.Values[lid].Type
		}
		sz := l.physOf(cmpTid).size
		byteEq := l.isByteComparable(cmpTid, 0) || l.ti.isWasm
		type cmpScratch struct {
			slot mir.ValueID
			tid  hir.TypeID
		}
		var cmpScratches []cmpScratch
		getCmpPtr := func(sideId mir.ValueID, elided bool, elidedSrc mir.ValueID) mir.ValueID {
			if elided {
				return rw.dataArg(elidedSrc)
			}
			if byteEq && rw.isConstZeroOrig(sideId) {
				return rw.emitConstNil(l.tidUnsafePtr)
			}
			sideTid := rw.orig.Values[sideId].Type
			if sideTid == 0 {
				sideTid = cmpTid
			}
			var fl mir.ValueFlags = mir.FlagNoZeroInit
			if byteEq {
				fl |= mir.FlagNoGCRoot
			}
			slot := rw.emitEntryAllocaFlags(sideTid, 0, ".cmp.s", fl)
			rw.emitStore(slot, rw.dataArg(sideId))
			if !byteEq {
				if pd, _ := l.typeGC(sideTid); pd > 0 {
					cmpScratches = append(cmpScratches, cmpScratch{slot: slot, tid: sideTid})
				}
			}
			return slot
		}
		la := getCmpPtr(lid, lElided, lSrc)
		ra := getCmpPtr(rid, rElided, rSrc)
		var eq mir.ValueID
		if byteEq {
			eqByte := rw.emitCall("__llgo2_memequal", l.tidU8, la, ra, rw.emitConstInt(l.tidI64, sz))
			eq = rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, eqByte, rw.emitConstInt(l.tidU8, 0))
		} else {
			rtRef, _ := l.rtypeRef(cmpTid)
			rt := rw.emitGlobalSymRef(rtRef)
			eq = rw.emitCall("__llgo2_type_equal", l.tidBool, rt, la, ra)
			for _, cs := range cmpScratches {
				rw.clearScratch(cs.slot, cs.tid)
			}
		}
		if v.Op == mir.OpCmpNeq {
			eq = rw.emit(mir.OpNot, l.tidBool, 0, "", 0, eq)
		}
		return eq, true
	}

	if rw.isPtrOrig(lid) || rw.isPtrOrig(rid) {
		return mir.NoValue, false
	}
	lTid := rw.orig.Values[lid].Type
	rTid := rw.orig.Values[rid].Type
	lTd := l.typeDesc(lTid)
	if lTd == nil {
		return mir.NoValue, false
	}

	switch lTd.Kind {
	case hir.TypeString:
		lhs := rw.dataArg(lid)
		rhs := rw.dataArg(rid)
		lp := rw.emitFieldExtract(lhs, 0, l.tidUnsafePtr)
		ll := rw.emitToI64(rw.emitFieldExtract(lhs, 1, l.tidInt))
		rp := rw.emitFieldExtract(rhs, 0, l.tidUnsafePtr)
		rl := rw.emitToI64(rw.emitFieldExtract(rhs, 1, l.tidInt))
		if v.Op == mir.OpCmpEq || v.Op == mir.OpCmpNeq {
			rConstEmpty := rw.orig.Values[rid].Op == mir.OpConstString && len(rw.orig.Values[rid].AuxSym) == 0
			lConstEmpty := rw.orig.Values[lid].Op == mir.OpConstString && len(rw.orig.Values[lid].AuxSym) == 0
			if rConstEmpty {
				z := rw.emitConstInt(l.tidI64, 0)
				if v.Op == mir.OpCmpEq {
					return rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, ll, z), true
				}
				return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, ll, z), true
			}
			if lConstEmpty {
				z := rw.emitConstInt(l.tidI64, 0)
				if v.Op == mir.OpCmpEq {
					return rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rl, z), true
				}
				return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, rl, z), true
			}
			entryBB := rw.curBlk
			entryMem := rw.curMem
			falseC := rw.emitConstBool(false)
			lenEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, ll, rl)
			checkBB := rw.newSubBlock("streq.chk")
			slowBB := rw.newSubBlock("streq.slow")
			joinBB := rw.newSubBlock("streq.join")
			rw.setBranch(entryBB, lenEq, checkBB, joinBB)

			rw.curBlk = checkBB
			rw.curMem = entryMem
			trueC := rw.emitConstBool(true)
			trivialEq := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0,
				rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lp, rp),
				rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, ll, rw.emitConstInt(l.tidI64, 0)))
			rw.setBranch(checkBB, trivialEq, joinBB, slowBB)

			rw.curBlk = slowBB
			rw.curMem = entryMem
			callEq := rw.emitCall("__llgo2_str_eq", l.tidBool, lp, ll, rp, rl)
			slowMem := rw.curMem
			rw.setJump(slowBB, joinBB)

			rw.setCurBlock(joinBB)
			rw.emitPhiAt(joinBB, l.tidVoid, true,
				phiIncoming{entryMem, entryBB},
				phiIncoming{entryMem, checkBB},
				phiIncoming{slowMem, slowBB})
			eqPhi := rw.emitPhiAt(joinBB, l.tidBool, false,
				phiIncoming{falseC, entryBB},
				phiIncoming{trueC, checkBB},
				phiIncoming{callEq, slowBB})
			if v.Op == mir.OpCmpNeq {
				return rw.emit(mir.OpNot, l.tidBool, 0, "", 0, eqPhi), true
			}
			return eqPhi, true
		}
		cmp := rw.emitCall("__llgo2_str_cmp", l.tidI64, lp, ll, rp, rl)
		z := rw.emitConstInt(l.tidI64, 0)
		return rw.emit(v.Op, l.tidBool, 0, "", 0, cmp, z), true

	case hir.TypeSlice:
		lhs := rw.dataArg(lid)
		rhs := rw.dataArg(rid)
		lp := rw.emitFieldExtract(lhs, 0, l.tidUnsafePtr)
		rp := rw.emitFieldExtract(rhs, 0, l.tidUnsafePtr)
		if v.Op == mir.OpCmpNeq {
			return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, lp, rp), true
		}
		return rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lp, rp), true

	case hir.TypeInterface:
		lhs := rw.dataArg(lid)
		rhs := rw.dataArg(rid)
		nullP := rw.emitConstNil(l.tidUnsafePtr)
		if rw.isConstZeroOrig(rid) {
			lv := rw.emitFieldExtract(lhs, 0, l.tidUnsafePtr)
			if v.Op == mir.OpCmpNeq {
				return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, lv, nullP), true
			}
			return rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lv, nullP), true
		}
		if rw.isConstZeroOrig(lid) {
			rv := rw.emitFieldExtract(rhs, 0, l.tidUnsafePtr)
			if v.Op == mir.OpCmpNeq {
				return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, rv, nullP), true
			}
			return rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rv, nullP), true
		}
		lv := rw.emitFieldExtract(lhs, 0, l.tidUnsafePtr)
		rv := rw.emitFieldExtract(rhs, 0, l.tidUnsafePtr)
		ld := rw.emitFieldExtract(lhs, 1, l.tidUnsafePtr)
		rd := rw.emitFieldExtract(rhs, 1, l.tidUnsafePtr)
		lEmpty := int64(0)
		if len(lTd.Fields) == 0 {
			lEmpty = 1
		}
		rEmpty := int64(0)
		if rTd := l.typeDesc(rTid); rTd != nil && rTd.Kind == hir.TypeInterface && len(rTd.Fields) == 0 {
			rEmpty = 1
		}
		if lEmpty == rEmpty && l.ti.ptrSize == 8 && l.opts.OptLevel >= backend.OptO2 {
			// Inline nil + same-type direct pointer/chan/unsafe.Pointer fast-path.
			entryBB := rw.curBlk
			entryMem := rw.curMem
			lvNull := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lv, nullP)
			rvNull := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rv, nullP)
			anyNull := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, lvNull, rvNull)
			nullEq := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, lvNull, rvNull)

			nonNullBB := rw.newSubBlock("ife.nn")
			checkPtrBB := rw.newSubBlock("ife.ptr")
			checkKindBB := rw.newSubBlock("ife.kind")
			slowBB := rw.newSubBlock("ife.slow")
			joinBB := rw.newSubBlock("ife.join")
			rw.setBranch(entryBB, anyNull, joinBB, nonNullBB)

			rw.curBlk = nonNullBB
			rw.curMem = entryMem
			sameV := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lv, rv)
			rw.setBranch(nonNullBB, sameV, checkPtrBB, slowBB)

			rw.curBlk = checkPtrBB
			rw.curMem = entryMem
			rtPtr := lv
			if lEmpty == 0 {
				rtSlot := rw.emitByteGEP(lv, rw.emitConstInt(l.tidInt, 8), true)
				rtPtr = rw.emitLoad(rtSlot, l.tidUnsafePtr)
			}
			rtNonNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, rtPtr, nullP)
			rw.setBranch(checkPtrBB, rtNonNull, checkKindBB, slowBB)

			rw.curBlk = checkKindBB
			rw.curMem = entryMem
			kindSlot := rw.emitByteGEP(rtPtr, rw.emitConstInt(l.tidInt, 23), true)
			rawKind := rw.emitLoad(kindSlot, l.tidU8)
			kind5 := rw.emit(mir.OpBitAnd, l.tidU8, 0, "", 0, rawKind, rw.emitConstInt(l.tidU8, 0x1F))
			isPtrKind := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, kind5, rw.emitConstInt(l.tidU8, 22))
			isChanKind := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, kind5, rw.emitConstInt(l.tidU8, 18))
			isUPtrKind := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, kind5, rw.emitConstInt(l.tidU8, 26))
			isDirectCmp := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0,
				rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, isPtrKind, isChanKind), isUPtrKind)
			dataEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, ld, rd)
			rw.setBranch(checkKindBB, isDirectCmp, joinBB, slowBB)

			rw.curBlk = slowBB
			rw.curMem = entryMem
			slowEq := rw.emitCall("__llgo2_iface_eq", l.tidBool,
				lv, ld, rv, rd, rw.emitConstInt(l.tidI64, lEmpty), rw.emitConstInt(l.tidI64, rEmpty))
			slowMem := rw.curMem
			rw.setJump(slowBB, joinBB)

			rw.setCurBlock(joinBB)
			rw.emitPhiAt(joinBB, l.tidVoid, true,
				phiIncoming{entryMem, entryBB},
				phiIncoming{entryMem, checkKindBB},
				phiIncoming{slowMem, slowBB})
			eqPhi := rw.emitPhiAt(joinBB, l.tidBool, false,
				phiIncoming{nullEq, entryBB},
				phiIncoming{dataEq, checkKindBB},
				phiIncoming{slowEq, slowBB})
			if v.Op == mir.OpCmpNeq {
				return rw.emit(mir.OpNot, l.tidBool, 0, "", 0, eqPhi), true
			}
			return eqPhi, true
		}
		eq := rw.emitCall("__llgo2_iface_eq", l.tidBool,
			lv, ld, rv, rd, rw.emitConstInt(l.tidI64, lEmpty), rw.emitConstInt(l.tidI64, rEmpty))
		if v.Op == mir.OpCmpNeq {
			return rw.emit(mir.OpNot, l.tidBool, 0, "", 0, eq), true
		}
		return eq, true

	case hir.TypeComplex64, hir.TypeComplex128:
		lhs := rw.dataArg(lid)
		rhs := rw.dataArg(rid)
		fTid := l.tidF64
		if lTd.Kind == hir.TypeComplex64 {
			fTid = l.tidF32
		}
		lr := rw.emitFieldExtract(lhs, 0, fTid)
		li := rw.emitFieldExtract(lhs, 1, fTid)
		rr := rw.emitFieldExtract(rhs, 0, fTid)
		ri := rw.emitFieldExtract(rhs, 1, fTid)
		eq := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0,
			rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lr, rr),
			rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, li, ri))
		if v.Op == mir.OpCmpNeq {
			return rw.emit(mir.OpNot, l.tidBool, 0, "", 0, eq), true
		}
		return eq, true

	case hir.TypeStruct, hir.TypeArray:
		lhs := rw.dataArg(lid)
		rhs := rw.dataArg(rid)
		lZero := rw.isConstZeroOrig(lid)
		rZero := rw.isConstZeroOrig(rid)
		eq := rw.emitValueEq(lhs, rhs, lTid, 0, lZero, rZero)
		if v.Op == mir.OpCmpNeq {
			return rw.emit(mir.OpNot, l.tidBool, 0, "", 0, eq), true
		}
		return eq, true
	}

	return mir.NoValue, false
}

func (rw *funcRewriter) emitValueEq(lv, rv mir.ValueID, vtid hir.TypeID, depth int, lIsZero, rIsZero bool) mir.ValueID {
	l := rw.l
	td := l.typeDesc(vtid)
	if td == nil {
		return rw.emitConstBool(true)
	}
	if l.isFloatKind(vtid) || l.isIntKind(vtid) || l.isPtrKind(vtid) {
		return rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lv, rv)
	}
	if td.Kind == hir.TypeString {
		return rw.emitCall("__llgo2_str_eq", l.tidBool,
			rw.emitFieldExtract(lv, 0, l.tidUnsafePtr),
			rw.emitToI64(rw.emitFieldExtract(lv, 1, l.tidInt)),
			rw.emitFieldExtract(rv, 0, l.tidUnsafePtr),
			rw.emitToI64(rw.emitFieldExtract(rv, 1, l.tidInt)))
	}
	if td.Kind == hir.TypeInterface {
		isEmp := int64(0)
		if len(td.Fields) == 0 {
			isEmp = 1
		}
		empV := rw.emitConstInt(l.tidI64, isEmp)
		return rw.emitCall("__llgo2_iface_eq", l.tidBool,
			rw.emitFieldExtract(lv, 0, l.tidUnsafePtr),
			rw.emitFieldExtract(lv, 1, l.tidUnsafePtr),
			rw.emitFieldExtract(rv, 0, l.tidUnsafePtr),
			rw.emitFieldExtract(rv, 1, l.tidUnsafePtr),
			empV, empV)
	}
	if td.Kind == hir.TypeComplex64 || td.Kind == hir.TypeComplex128 {
		fTid := l.tidF64
		if td.Kind == hir.TypeComplex64 {
			fTid = l.tidF32
		}
		return rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0,
			rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rw.emitFieldExtract(lv, 0, fTid), rw.emitFieldExtract(rv, 0, fTid)),
			rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rw.emitFieldExtract(lv, 1, fTid), rw.emitFieldExtract(rv, 1, fTid)))
	}
	if depth < 8 && td.Kind == hir.TypeStruct && len(td.Fields) <= 32 {
		if l.typeHasInterface(vtid, 0) {
			doneBB := rw.newSubBlock("eq.st.done")
			var valIncs []phiIncoming
			var memIncs []phiIncoming
			for fi, fd := range td.Fields {
				if isBlankFieldName(l.strOf(fd.Name)) {
					continue
				}
				lf := rw.emitFieldExtract(lv, int64(fi), fd.Type)
				rf := rw.emitFieldExtract(rv, int64(fi), fd.Type)
				feq := rw.emitValueEq(lf, rf, fd.Type, depth+1, false, false)
				curB := rw.curBlk
				curM := rw.curMem
				falseC := rw.emitConstBool(false)
				nextBB := rw.newSubBlock("eq.st.next")
				valIncs = append(valIncs, phiIncoming{falseC, curB})
				memIncs = append(memIncs, phiIncoming{curM, curB})
				rw.setBranch(curB, feq, nextBB, doneBB)
				rw.curBlk = nextBB
				rw.curMem = curM
			}
			trueC := rw.emitConstBool(true)
			valIncs = append(valIncs, phiIncoming{trueC, rw.curBlk})
			memIncs = append(memIncs, phiIncoming{rw.curMem, rw.curBlk})
			rw.setJump(rw.curBlk, doneBB)
			rw.setCurBlock(doneBB)
			rw.emitPhiAt(doneBB, l.tidVoid, true, memIncs...)
			return rw.emitPhiAt(doneBB, l.tidBool, false, valIncs...)
		}
		eq := rw.emitConstBool(true)
		for fi, fd := range td.Fields {
			if isBlankFieldName(l.strOf(fd.Name)) {
				continue
			}
			lf := rw.emitFieldExtract(lv, int64(fi), fd.Type)
			rf := rw.emitFieldExtract(rv, int64(fi), fd.Type)
			feq := rw.emitValueEq(lf, rf, fd.Type, depth+1, false, false)
			eq = rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, eq, feq)
		}
		return eq
	}
	if depth < 8 && td.Kind == hir.TypeArray && td.Len >= 0 && td.Len <= 16 {
		etid := td.Elem
		if l.typeHasInterface(etid, 0) {
			doneBB := rw.newSubBlock("eq.arr.done")
			var valIncs []phiIncoming
			var memIncs []phiIncoming
			for ai := int64(0); ai < td.Len; ai++ {
				le := rw.emitFieldExtract(lv, ai, etid)
				re := rw.emitFieldExtract(rv, ai, etid)
				eeq := rw.emitValueEq(le, re, etid, depth+1, false, false)
				curB := rw.curBlk
				curM := rw.curMem
				falseC := rw.emitConstBool(false)
				nextBB := rw.newSubBlock("eq.arr.next")
				valIncs = append(valIncs, phiIncoming{falseC, curB})
				memIncs = append(memIncs, phiIncoming{curM, curB})
				rw.setBranch(curB, eeq, nextBB, doneBB)
				rw.curBlk = nextBB
				rw.curMem = curM
			}
			trueC := rw.emitConstBool(true)
			valIncs = append(valIncs, phiIncoming{trueC, rw.curBlk})
			memIncs = append(memIncs, phiIncoming{rw.curMem, rw.curBlk})
			rw.setJump(rw.curBlk, doneBB)
			rw.setCurBlock(doneBB)
			rw.emitPhiAt(doneBB, l.tidVoid, true, memIncs...)
			return rw.emitPhiAt(doneBB, l.tidBool, false, valIncs...)
		}
		eq := rw.emitConstBool(true)
		for ai := int64(0); ai < td.Len; ai++ {
			le := rw.emitFieldExtract(lv, ai, etid)
			re := rw.emitFieldExtract(rv, ai, etid)
			eeq := rw.emitValueEq(le, re, etid, depth+1, false, false)
			eq = rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, eq, eeq)
		}
		return eq
	}
	fsz := l.physOf(vtid).size
	if fsz == 0 {
		return rw.emitConstBool(true)
	}
	if !l.ti.isWasm && !l.isByteComparable(vtid, 0) {
		fla := rw.emitEntryAlloca(vtid, 0, ".eq.l", true)
		rw.emitStore(fla, lv)
		fra := rw.emitEntryAlloca(vtid, 0, ".eq.r", true)
		rw.emitStore(fra, rv)
		rtRef, _ := l.rtypeRef(vtid)
		rt := rw.emitGlobalSymRef(rtRef)
		eq := rw.emitCall("__llgo2_type_equal", l.tidBool, rt, fla, fra)
		rw.clearScratch(fla, vtid)
		rw.clearScratch(fra, vtid)
		return eq
	}
	var fla, fra mir.ValueID
	if lIsZero && fsz > 64 {
		fla = rw.emitConstNil(l.tidUnsafePtr)
	} else {
		fla = rw.emitEntryAllocaFlags(vtid, 0, ".eq.l", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		rw.emitStore(fla, lv)
	}
	if rIsZero && fsz > 64 {
		fra = rw.emitConstNil(l.tidUnsafePtr)
	} else {
		fra = rw.emitEntryAllocaFlags(vtid, 0, ".eq.r", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		rw.emitStore(fra, rv)
	}
	me := rw.emitCall("__llgo2_memequal", l.tidU8, fla, fra, rw.emitConstInt(l.tidI64, fsz))
	return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, me, rw.emitConstInt(l.tidU8, 0))
}

func (rw *funcRewriter) lowerConvertOp(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	l := rw.l
	if len(origArgs) < 1 {
		return mir.NoValue, false
	}
	sid := origArgs[0]
	if rw.isPtrOrig(sid) {
		return mir.NoValue, false
	}
	srcTid := rw.orig.Values[sid].Type
	dstTid := v.Type
	srcTd := l.typeDesc(srcTid)
	dstTd := l.typeDesc(dstTid)
	if srcTd == nil || dstTd == nil || dstTd.Kind == hir.TypeVoid {
		return mir.NoValue, false
	}

	// string -> []byte / []rune.
	if srcTd.Kind == hir.TypeString && dstTd.Kind == hir.TypeSlice {
		sv := rw.dataArg(sid)
		p := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		slen := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
		isRuneSlice := false
		if etd := l.typeDesc(dstTd.Elem); etd != nil && etd.Kind == hir.TypeInt32 {
			isRuneSlice = true
		}
		if !isRuneSlice && (v.Flags&mir.FlagZeroCopyBytes) != 0 {
			l.ensureExternGlobal("__llgo2_zerobase", l.tidU8)
			zb := rw.emitGlobalAddr("__llgo2_zerobase", l.tidUnsafePtr, 0)
			isNull := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, p, rw.emitConstNil(l.tidUnsafePtr))
			nonNullP := rw.emitSelect(isNull, zb, p, l.tidUnsafePtr)
			lw := rw.emitToWord(slen)
			return rw.emitPack(dstTid, nonNullP, lw, lw), true
		}
		if !isRuneSlice && !rw.isRes && (v.Flags&mir.FlagStackSlice) != 0 &&
			rw.orig.Values[sid].Op == mir.OpConstString &&
			len(rw.orig.Values[sid].AuxSym) > 0 && len(rw.orig.Values[sid].AuxSym) <= 4096 {
			cLen := int64(len(rw.orig.Values[sid].AuxSym))
			arrTid := l.internArray(l.tidU8, cLen)
			buf := rw.emitEntryAlloca(arrTid, 8, ".s2b.c", true)
			rw.emitIntrinsic("llgo2.memcpy", l.tidVoid, buf, p, rw.emitConstInt(l.tidI64, cLen), rw.emitConstInt(l.tidI64, 8))
			lw := rw.emitConstInt(l.tidInt, cLen)
			return rw.emitPack(dstTid, buf, lw, lw), true
		}
		if !isRuneSlice && !rw.isRes && (v.Flags&mir.FlagStackSlice) != 0 {
			arrTid := l.internArray(l.tidU8, 32)
			sbuf := rw.emitEntryAlloca(arrTid, 8, ".s2b.stk", true)
			tmp := rw.emitEntryAllocaFlags(dstTid, 0, ".s2b.tmp", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
			isSmall := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, rw.emitToU64(slen), rw.emitConstInt(l.tidU64, 32))
			entryMem := rw.curMem
			fastBB := rw.newSubBlock("s2b.stk")
			cpBB := rw.newSubBlock("s2b.stk.cp")
			fastDoneBB := rw.newSubBlock("s2b.stk.done")
			slowBB := rw.newSubBlock("s2b.heap")
			joinBB := rw.newSubBlock("s2b.join")
			rw.setBranch(rw.curBlk, isSmall, fastBB, slowBB)

			rw.curBlk = fastBB
			rw.curMem = entryMem
			nonZero := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, slen, rw.emitConstInt(l.tidI64, 0))
			rw.setBranch(fastBB, nonZero, cpBB, fastDoneBB)

			rw.curBlk = cpBB
			rw.curMem = entryMem
			rw.emitIntrinsic("llgo2.memcpy", l.tidVoid, sbuf, p, slen, rw.emitConstInt(l.tidI64, 8))
			cpMem := rw.curMem
			rw.setJump(cpBB, fastDoneBB)

			rw.curBlk = fastDoneBB
			fastMem := rw.emitPhiAt(fastDoneBB, l.tidVoid, true,
				phiIncoming{entryMem, fastBB},
				phiIncoming{cpMem, cpBB})
			lw := rw.emitToWord(slen)
			fastS := rw.emitPack(dstTid, sbuf, lw, lw)
			rw.setJump(fastDoneBB, joinBB)

			rw.curBlk = slowBB
			rw.curMem = entryMem
			rw.emitCall("__llgo2_str_to_bytes", l.tidVoid, tmp, p, slen)
			slowS := rw.emitLoad(tmp, dstTid)
			slowMem := rw.curMem
			rw.setJump(slowBB, joinBB)

			rw.setCurBlock(joinBB)
			rw.emitPhiAt(joinBB, l.tidVoid, true,
				phiIncoming{fastMem, fastDoneBB},
				phiIncoming{slowMem, slowBB})
			return rw.emitPhiAt(joinBB, dstTid, false,
				phiIncoming{fastS, fastDoneBB},
				phiIncoming{slowS, slowBB}), true
		}
		tmp := rw.emitEntryAllocaFlags(dstTid, 0, ".s2b.tmp", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		fnSym := "__llgo2_str_to_bytes"
		if isRuneSlice {
			fnSym = "__llgo2_str_to_runes"
		}
		rw.emitCall(fnSym, l.tidVoid, tmp, p, slen)
		return rw.emitLoad(tmp, dstTid), true
	}

	// []byte / []rune -> string.
	if srcTd.Kind == hir.TypeSlice && dstTd.Kind == hir.TypeString {
		sv := rw.dataArg(sid)
		p := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		slen := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
		isRuneSlice := false
		if etd := l.typeDesc(srcTd.Elem); etd != nil && etd.Kind == hir.TypeInt32 {
			isRuneSlice = true
		}
		if !isRuneSlice && (v.Flags&mir.FlagStackSlice) != 0 {
			return rw.emitPack(dstTid, p, rw.emitToWord(slen)), true
		}
		tmp := rw.emitEntryAllocaFlags(dstTid, 0, ".b2s.tmp", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		fnSym := "__llgo2_bytes_to_str"
		if isRuneSlice {
			fnSym = "__llgo2_runes_to_str"
		}
		rw.emitCall(fnSym, l.tidVoid, tmp, p, slen)
		return rw.emitLoad(tmp, dstTid), true
	}

	// complex <-> complex.
	if (srcTd.Kind == hir.TypeComplex64 || srcTd.Kind == hir.TypeComplex128) &&
		(dstTd.Kind == hir.TypeComplex64 || dstTd.Kind == hir.TypeComplex128) {
		sv := rw.dataArg(sid)
		srcFTid := l.tidF64
		if srcTd.Kind == hir.TypeComplex64 {
			srcFTid = l.tidF32
		}
		dstFTid := l.tidF64
		if dstTd.Kind == hir.TypeComplex64 {
			dstFTid = l.tidF32
		}
		re := rw.emitCoerce(rw.emitFieldExtract(sv, 0, srcFTid), dstFTid)
		im := rw.emitCoerce(rw.emitFieldExtract(sv, 1, srcFTid), dstFTid)
		return rw.emit(mir.OpComplexMake, dstTid, 0, "", 0, re, im), true
	}

	// scalar (int / float) -> complex.
	if (l.isIntKind(srcTid) || l.isFloatKind(srcTid)) &&
		(dstTd.Kind == hir.TypeComplex64 || dstTd.Kind == hir.TypeComplex128) {
		sv := rw.dataArg(sid)
		dstFTid := l.tidF64
		if dstTd.Kind == hir.TypeComplex64 {
			dstFTid = l.tidF32
		}
		re := rw.emitCoerce(sv, dstFTid)
		im := rw.emit(mir.OpConstFloat, dstFTid, 0, "0.0", 0)
		return rw.emit(mir.OpComplexMake, dstTid, 0, "", 0, re, im), true
	}

	// slice -> [N]T.
	if srcTd.Kind == hir.TypeSlice && dstTd.Kind == hir.TypeArray {
		if dstTd.Len <= 0 {
			return rw.emitConstNil(dstTid), true
		}
		sv := rw.dataArg(sid)
		p := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		slen := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
		need := rw.emitConstInt(l.tidI64, dstTd.Len)
		oob := rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, slen, need)
		rw.emitTrapIf(oob, "__llgo2_panic_slice_to_array", []mir.ValueID{slen, need}, "s2a")
		return rw.emitLoad(p, dstTid), true
	}

	// slice -> *[N]T (Go 1.17+ slice-to-array-pointer conversion).
	if srcTd.Kind == hir.TypeSlice && l.isPtrKind(dstTid) {
		sv := rw.dataArg(sid)
		p := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		var arrLen int64
		if dstTd.Kind == hir.TypePointer {
			if etd := l.typeDesc(dstTd.Elem); etd != nil && etd.Kind == hir.TypeArray {
				arrLen = etd.Len
			}
		}
		if arrLen > 0 {
			slen := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
			need := rw.emitConstInt(l.tidI64, arrLen)
			oob := rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, slen, need)
			rw.emitTrapIf(oob, "__llgo2_panic_slice_to_array", []mir.ValueID{slen, need}, "s2ap")
		}
		return rw.emitCoerce(p, dstTid), true
	}

	// int -> string (rune conversion).
	if l.isIntKind(srcTid) && dstTd.Kind == hir.TypeString {
		r := rw.emitToI64(rw.dataArg(sid))
		tmp := rw.emitEntryAllocaFlags(dstTid, 0, ".r2s.tmp", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		rw.emitCall("__llgo2_rune_to_str", l.tidVoid, tmp, r)
		return rw.emitLoad(tmp, dstTid), true
	}

	return mir.NoValue, false
}
