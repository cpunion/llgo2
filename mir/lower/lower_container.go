package lower

import (
	"math"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (rw *funcRewriter) lowerContainerOp(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	switch v.Op {
	case mir.OpStringLen:
		sv := rw.dataArg(origArgs[0])
		st := l.typeDesc(rw.orig.Values[origArgs[0]].Type)
		if st != nil && (st.Kind == hir.TypeString || st.Kind == hir.TypeSlice) {
			return rw.emitFieldExtract(sv, 1, l.tidInt)
		}
		return rw.emitConstInt(l.tidInt, 0)

	case mir.OpStringConcat:
		a := rw.dataArg(origArgs[0])
		b := rw.dataArg(origArgs[1])
		strTid := rw.orig.Values[origArgs[0]].Type
		if strTid == 0 {
			strTid = l.tidString
		}
		outSlot := rw.emitEntryAllocaFlags(strTid, 0, ".strc", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		ap := rw.emitFieldExtract(a, 0, l.tidUnsafePtr)
		al := rw.emitToI64(rw.emitFieldExtract(a, 1, l.tidInt))
		bp := rw.emitFieldExtract(b, 0, l.tidUnsafePtr)
		bl := rw.emitToI64(rw.emitFieldExtract(b, 1, l.tidInt))
		rw.emitCall("__llgo2_str_concat", l.tidVoid, outSlot, ap, al, bp, bl)
		return rw.emitLoad(outSlot, strTid)

	case mir.OpStringEq:
		a := rw.dataArg(origArgs[0])
		b := rw.dataArg(origArgs[1])
		ap := rw.emitFieldExtract(a, 0, l.tidUnsafePtr)
		al := rw.emitToI64(rw.emitFieldExtract(a, 1, l.tidInt))
		bp := rw.emitFieldExtract(b, 0, l.tidUnsafePtr)
		bl := rw.emitToI64(rw.emitFieldExtract(b, 1, l.tidInt))
		if l.opts.OptLevel >= backend.OptO2 && !l.ti.isWasm && !l.ti.isEmbedded {
			entryBB := rw.curBlk
			entryMem := rw.curMem
			lenEqBB := rw.newSubBlock("streq.len")
			cmpBB := rw.newSubBlock("streq.cmp")
			doneBB := rw.newSubBlock("streq.done")
			lenEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, al, bl)
			rw.setBranch(entryBB, lenEq, lenEqBB, doneBB)

			rw.curBlk = lenEqBB
			rw.curMem = entryMem
			zero64 := rw.emitConstInt(l.tidI64, 0)
			alZero := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, al, zero64)
			ptrEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, ap, bp)
			trivial := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, alZero, ptrEq)
			rw.setBranch(lenEqBB, trivial, doneBB, cmpBB)

			rw.curBlk = cmpBB
			rw.curMem = entryMem
			mc := rw.emitIntrinsic("llgo2.memcmp", l.tidI32, ap, bp, rw.emitToWord(al))
			mcEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, mc, rw.emitConstInt(l.tidI32, 0))
			cmpMem := rw.curMem
			rw.setJump(cmpBB, doneBB)

			rw.setCurBlock(doneBB)
			rw.emitPhiAt(doneBB, l.tidVoid, true,
				phiIncoming{entryMem, entryBB},
				phiIncoming{entryMem, lenEqBB},
				phiIncoming{cmpMem, cmpBB})
			return rw.emitPhiAt(doneBB, l.tidBool, false,
				phiIncoming{rw.emitIn(entryBB, mir.OpConstBool, l.tidBool, 0, "", 0), entryBB},
				phiIncoming{rw.emitIn(lenEqBB, mir.OpConstBool, l.tidBool, 1, "", 0), lenEqBB},
				phiIncoming{mcEq, cmpBB})
		}
		return rw.emitCall("__llgo2_str_eq", l.tidBool, ap, al, bp, bl)

	case mir.OpSliceIndex:
		return rw.lowerSliceIndex(v, origArgs)

	case mir.OpSliceElemAddr:
		return rw.lowerSliceElemAddr(v, origArgs)

	case mir.OpSliceCap:
		sv := rw.dataArg(origArgs[0])
		st := l.typeDesc(rw.orig.Values[origArgs[0]].Type)
		if st != nil && st.Kind == hir.TypeSlice {
			return rw.emitFieldExtract(sv, 2, l.tidInt)
		}
		return rw.emitConstInt(l.tidInt, 0)

	case mir.OpSliceMake:
		return rw.lowerSliceMake(v, origArgs)

	case mir.OpSliceAppend:
		return rw.lowerSliceAppend(v, origArgs)

	case mir.OpSliceSub:
		return rw.lowerSliceSub(v, origArgs)

	case mir.OpSliceAppendSlice:
		return rw.lowerSliceAppendSlice(v, origArgs)

	case mir.OpMapMake:
		return rw.lowerMapMake(v, origArgs)

	case mir.OpMapSet:
		return rw.lowerMapSet(v, origArgs)

	case mir.OpMapGet:
		return rw.lowerMapGet(v, origArgs)

	case mir.OpMapDelete:
		return rw.lowerMapDelete(v, origArgs)

	case mir.OpMapLen:
		return rw.lowerMapLen(v, origArgs)

	case mir.OpMapIterInit:
		return rw.lowerMapIterInit(v, origArgs)

	case mir.OpChanMake:
		return rw.lowerChanMake(v, origArgs)

	case mir.OpChanSend:
		return rw.lowerChanSend(v, origArgs)

	case mir.OpChanRecv, mir.OpChanTryRecv:
		return rw.lowerChanRecv(v, origArgs)

	case mir.OpChanTrySend:
		return rw.lowerChanTrySend(v, origArgs)

	case mir.OpChanSelect:
		return rw.lowerChanSelect(v, origArgs)

	case mir.OpChanClose:
		ch := rw.dataArg(origArgs[0])
		rw.emitCall("__llgo2_chan_close", l.tidVoid, ch)
		return mir.NoValue

	case mir.OpCoroSuspend:
		rw.emitCall("__llgo2_coro_select_park_blocking", l.tidVoid)
		return mir.NoValue

	case mir.OpCopy:
		return rw.lowerCopy(v, origArgs)

	case mir.OpClear:
		return rw.lowerClear(v, origArgs)

	case mir.OpUnsafeAdd:
		p := rw.dataArg(origArgs[0])
		if !rw.isPtrOrig(origArgs[0]) {
			p = rw.emitCoerce(p, l.tidUnsafePtr)
		}
		off := rw.emitToWord(rw.dataArg(origArgs[1]))
		return rw.emitByteGEP(p, off, false)

	case mir.OpUnsafeSlice:
		return rw.lowerUnsafeSlice(v, origArgs)

	case mir.OpUnsafeData:
		x := rw.dataArg(origArgs[0])
		if rw.isPtrOrig(origArgs[0]) {
			return x
		}
		xt := l.typeDesc(rw.orig.Values[origArgs[0]].Type)
		if xt != nil && (xt.Kind == hir.TypeSlice || xt.Kind == hir.TypeString) {
			return rw.emitFieldExtract(x, 0, l.tidUnsafePtr)
		}
		return x

	case mir.OpUnsafeString:
		p := rw.dataArg(origArgs[0])
		nOld := origArgs[1]
		nUns := l.isUnsigned(rw.orig.Values[nOld].Type)
		n64 := rw.emitToI64(rw.dataArg(nOld))
		var uFlag int64
		if nUns {
			uFlag = 1
		}
		rw.emitCall("__llgo2_unsafe_string_check", l.tidVoid, p, n64, rw.emitConstInt(l.tidI64, uFlag))
		nWord := rw.emitToWord(n64)
		resTid := v.Type
		if resTid == 0 {
			resTid = l.tidString
		}
		return rw.emitPack(resTid, p, nWord)
	}
	return mir.NoValue
}

func (rw *funcRewriter) emitIndexBounds(idxWord mir.ValueID, origIdxTid hir.TypeID, boundWord mir.ValueID) {
	l := rw.l
	isUns := l.isUnsigned(origIdxTid)
	pbSym := "__llgo2_panic_bounds"
	if isUns {
		pbSym = "__llgo2_panic_bounds_u"
	}
	// Preserve original signedness when widening/coercing for the panic message,
	// and use unsigned word comparison for the bounds check (catches negative indices too).
	var idxU mir.ValueID
	if isUns {
		idxU = rw.emitCoerce(idxWord, l.tidUintptr)
	} else {
		idxU = rw.emitCoerce(idxWord, l.tidUintptr)
	}
	boundU := rw.emitCoerce(boundWord, l.tidUintptr)
	oob := rw.emit(mir.OpCmpGeq, l.tidBool, 0, "", 0, idxU, boundU)
	var idx64 mir.ValueID
	if isUns {
		idx64 = rw.emitCoerce(idxU, l.tidI64)
	} else {
		idx64 = rw.emitCoerce(idxWord, l.tidI64)
	}
	bound64 := rw.emitCoerce(boundWord, l.tidI64)
	rw.emitTrapIf(oob, pbSym, []mir.ValueID{idx64, bound64}, "idx")
}

func (rw *funcRewriter) allocTypedStackBuf(elemTid hir.TypeID, elemHasPtr bool, elemSz, count, totalBytes int64) mir.ValueID {
	l := rw.l
	arrTid := l.internArray(l.tidU8, totalBytes)
	if elemHasPtr {
		if elemTid > 0 && l.physOf(elemTid).size == elemSz {
			arrTid = l.internArray(elemTid, count)
		} else {
			nPtrs := (totalBytes + l.ti.ptrSize - 1) / l.ti.ptrSize
			arrTid = l.internArray(l.tidUnsafePtr, nPtrs)
		}
		// Entry-block zero-init guarantees safe GC scanning before slice creation point.
		return rw.emitEntryAlloca(arrTid, 8, ".sbuf", false)
	}
	return rw.emitEntryAlloca(arrTid, 8, ".sbuf", true)
}

func (rw *funcRewriter) lowerSliceIndex(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	svOld := origArgs[0]
	idxOld := origArgs[1]
	sv := rw.dataArg(svOld)
	idxOrig := rw.dataArg(idxOld)
	idxOrigTid := rw.orig.Values[idxOld].Type
	var idxWord mir.ValueID
	if l.isUnsigned(idxOrigTid) {
		idxWord = rw.emitCoerce(idxOrig, l.tidUintptr)
	} else {
		idxWord = rw.emitCoerce(idxOrig, l.tidInt)
	}
	skipBounds := (v.Flags & mir.FlagInBounds) != 0
	svTid := rw.orig.Values[svOld].Type
	svTd := l.typeDesc(svTid)
	if svTd != nil && (svTd.Kind == hir.TypeSlice || svTd.Kind == hir.TypeString) {
		ptr := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
		if !skipBounds {
			slen := rw.emitFieldExtract(sv, 1, l.tidInt)
			rw.emitIndexBounds(idxWord, idxOrigTid, slen)
		}
		elemTid := v.Type
		if elemTid == 0 || (l.typeDesc(elemTid) != nil && l.typeDesc(elemTid).Kind == hir.TypeVoid) {
			elemTid = l.tidU8
		}
		gep := rw.emitPtrIndex(ptr, idxWord, elemTid)
		return rw.emitLoad(gep, elemTid)
	}
	if svTd != nil && svTd.Kind == hir.TypeArray {
		arrLen := svTd.Len
		if arrLen < 0 {
			arrLen = 0
		}
		if !skipBounds {
			rw.emitIndexBounds(idxWord, idxOrigTid, rw.emitConstInt(l.tidInt, arrLen))
		}
		tmp := rw.emitEntryAllocaFlags(svTid, 0, ".arridx", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		rw.emitStore(tmp, sv)
		elemTid := svTd.Elem
		if elemTid == 0 {
			elemTid = v.Type
		}
		gep := rw.emitPtrIndex(tmp, idxWord, elemTid)
		return rw.emitLoad(gep, elemTid)
	}
	return rw.emitConstNil(v.Type)
}

func (rw *funcRewriter) lowerSliceElemAddr(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	baseOld := origArgs[0]
	idxOld := origArgs[1]
	base := rw.dataArg(baseOld)
	idxOrig := rw.dataArg(idxOld)
	idxOrigTid := rw.orig.Values[idxOld].Type
	var idxWord mir.ValueID
	if l.isUnsigned(idxOrigTid) {
		idxWord = rw.emitCoerce(idxOrig, l.tidUintptr)
	} else {
		idxWord = rw.emitCoerce(idxOrig, l.tidInt)
	}
	skipBounds := (v.Flags & mir.FlagInBounds) != 0
	if v.AuxInt == 1 {
		td := l.typeDesc(v.Type)
		if td != nil && td.Kind == hir.TypeArray {
			arrLen := td.Len
			if arrLen < 0 {
				arrLen = 0
			}
			if !skipBounds {
				rw.emitIndexBounds(idxWord, idxOrigTid, rw.emitConstInt(l.tidInt, arrLen))
			}
			elemTid := td.Elem
			if elemTid == 0 {
				elemTid = l.tidU8
			}
			return rw.emitPtrIndex(base, idxWord, elemTid)
		}
	}
	if v.AuxInt == 2 {
		elemTid := v.Type
		if elemTid == 0 || (l.typeDesc(elemTid) != nil && l.typeDesc(elemTid).Kind == hir.TypeVoid) {
			elemTid = l.tidU8
		}
		return rw.emitPtrIndex(base, idxWord, elemTid)
	}
	baseTd := l.typeDesc(rw.orig.Values[baseOld].Type)
	if baseTd != nil && (baseTd.Kind == hir.TypeSlice || baseTd.Kind == hir.TypeString) {
		ptr := rw.emitFieldExtract(base, 0, l.tidUnsafePtr)
		if !skipBounds {
			slen := rw.emitFieldExtract(base, 1, l.tidInt)
			rw.emitIndexBounds(idxWord, idxOrigTid, slen)
		}
		elemTid := v.Type
		if elemTid == 0 || (l.typeDesc(elemTid) != nil && l.typeDesc(elemTid).Kind == hir.TypeVoid) {
			elemTid = l.tidU8
		}
		return rw.emitPtrIndex(ptr, idxWord, elemTid)
	}
	return rw.emitConstNil(l.tidUnsafePtr)
}

func (rw *funcRewriter) lowerSliceMake(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	lenOld, capOld := origArgs[0], origArgs[1]
	lenV := rw.emitToI64(rw.dataArg(lenOld))
	capV := rw.emitToI64(rw.dataArg(capOld))
	elemSz := v.AuxInt
	if elemSz < 0 {
		elemSz = 0
	}
	sliceTid := v.Type
	if sliceTid == 0 {
		sliceTid = l.sliceU8Tid()
	}

	if (v.Flags & mir.FlagZeroAppend) != 0 {
		var maxCap uint64 = math.MaxInt64
		if elemSz > 0 {
			maxCap = (uint64(1) << 48) / uint64(elemSz)
		}
		maxCapU := rw.emitConstInt(l.tidU64, int64(maxCap))
		lenU := rw.emitToU64(lenV)
		capU := rw.emitToU64(capV)
		badLen := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, lenU, maxCapU)
		badCapHi := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, capU, maxCapU)
		badLenGtCap := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, lenV, capV)
		badCap := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, badCapHi, badLenGtCap)
		bad := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, badLen, badCap)
		trapBB := rw.newSubBlock("zmake.oob")
		okBB := rw.newSubBlock("zmake.ok")
		savedMem := rw.curMem
		rw.setBranch(rw.curBlk, bad, trapBB, okBB)

		rw.curBlk = trapBB
		rw.curMem = savedMem
		panicLen := rw.emitSelect(badLen, rw.emitConstInt(l.tidI64, -1), lenV, l.tidI64)
		rw.emitCall("__llgo2_panic_makeslice", l.tidVoid, panicLen, capV)
		rw.setUnreachable(trapBB)

		rw.setCurBlock(okBB)
		rw.curMem = savedMem
		return rw.emitPack(sliceTid, rw.emitConstNil(l.tidUnsafePtr), rw.emitToWord(lenV), rw.emitToWord(capV))
	}

	// Constant (0, 0) fast path on native targets.
	origLenVal := &rw.orig.Values[lenOld]
	origCapVal := &rw.orig.Values[capOld]
	if !l.ti.isWasm && !l.ti.isEmbedded &&
		origLenVal.Op == mir.OpConstInt && origLenVal.AuxInt == 0 &&
		origCapVal.Op == mir.OpConstInt && origCapVal.AuxInt == 0 {
		l.ensureExternGlobal("__llgo2_zerobase", l.tidU8)
		zb := rw.emitGlobalAddr("__llgo2_zerobase", l.tidUnsafePtr, 0)
		zW := rw.emitConstInt(l.tidInt, 0)
		return rw.emitPack(sliceTid, zb, zW, zW)
	}

	var slElemTid hir.TypeID
	if td := l.typeDesc(v.Type); td != nil {
		slElemTid = td.Elem
	}
	slElemPD, _ := l.typeGC(slElemTid)
	slElemHasPtr := slElemTid > 0 && slElemPD > 0

	if (v.Flags&mir.FlagStackSlice) != 0 && elemSz > 0 && !rw.isRes {
		if origCapVal.Op == mir.OpConstInt {
			cval := origCapVal.AuxInt
			maxStackBytes := int64(65536)
			if l.ti.isEmbedded {
				maxStackBytes = 512
			} else if slElemHasPtr {
				maxStackBytes = 4096
			}
			if cval > 0 && cval <= maxStackBytes && cval*elemSz <= maxStackBytes {
				zero64 := rw.emitConstInt(l.tidI64, 0)
				badLen := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0,
					rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, lenV, zero64),
					rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, lenV, capV))
				rw.emitTrapIf(badLen, "__llgo2_panic_makeslice", []mir.ValueID{lenV, capV}, "smake")
				totalBytes := cval * elemSz
				buf := rw.allocTypedStackBuf(slElemTid, slElemHasPtr, elemSz, cval, totalBytes)
				rw.emitIntrinsic("llgo2.memzero", l.tidVoid, buf, rw.emitConstInt(l.tidI64, totalBytes), rw.emitConstInt(l.tidI64, 8))
				return rw.emitPack(sliceTid, buf, rw.emitToWord(lenV), rw.emitToWord(capV))
			}
		} else if elemSz <= 64 {
			dynBufBytes := int64(64)
			if l.ti.isEmbedded {
				dynBufBytes = 32
			}
			maxStackElems := dynBufBytes / elemSz
			if maxStackElems >= 1 {
				zero64 := rw.emitConstInt(l.tidI64, 0)
				badLen := rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0,
					rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, lenV, zero64),
					rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, lenV, capV))
				rw.emitTrapIf(badLen, "__llgo2_panic_makeslice", []mir.ValueID{lenV, capV}, "smake")
				totalStackBytes := maxStackElems * elemSz
				sbuf := rw.allocTypedStackBuf(slElemTid, slElemHasPtr, elemSz, maxStackElems, totalStackBytes)
				fitsStack := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0,
					rw.emitToU64(capV), rw.emitConstInt(l.tidU64, maxStackElems))
				savedMem := rw.curMem
				stkBB := rw.newSubBlock("smake.stk")
				heapBB := rw.newSubBlock("smake.heap")
				joinBB := rw.newSubBlock("smake.join")
				rw.setBranch(rw.curBlk, fitsStack, stkBB, heapBB)

				rw.curBlk = stkBB
				rw.curMem = savedMem
				if slElemHasPtr {
					rw.emitIntrinsic("llgo2.memzero", l.tidVoid, sbuf, rw.emitConstInt(l.tidI64, totalStackBytes), rw.emitConstInt(l.tidI64, 8))
				} else {
					nbytes := capV
					if elemSz != 1 {
						nbytes = rw.emit(mir.OpMul, l.tidI64, 0, "", 0, capV, rw.emitConstInt(l.tidI64, elemSz))
					}
					rw.emitIntrinsic("llgo2.memzero", l.tidVoid, sbuf, nbytes, rw.emitConstInt(l.tidI64, 8))
				}
				stkMem := rw.curMem
				rw.setJump(stkBB, joinBB)

				rw.curBlk = heapBB
				rw.curMem = savedMem
				heapPtr := rw.emitSliceMakeDataCall(slElemTid, elemSz, lenV, capV)
				heapMem := rw.curMem
				rw.setJump(heapBB, joinBB)

				rw.setCurBlock(joinBB)
				rw.emitPhiAt(joinBB, l.tidVoid, true,
					phiIncoming{stkMem, stkBB},
					phiIncoming{heapMem, heapBB})
				pphi := rw.emitPhiAt(joinBB, l.tidUnsafePtr, false,
					phiIncoming{sbuf, stkBB},
					phiIncoming{heapPtr, heapBB})
				return rw.emitPack(sliceTid, pphi, rw.emitToWord(lenV), rw.emitToWord(capV))
			}
		}
	}

	dataPtr := rw.emitSliceMakeDataCall(slElemTid, elemSz, lenV, capV)
	return rw.emitPack(sliceTid, dataPtr, rw.emitToWord(lenV), rw.emitToWord(capV))
}

func (rw *funcRewriter) emitSliceMakeDataCall(elemTid hir.TypeID, elemSz int64, lenV, capV mir.ValueID) mir.ValueID {
	l := rw.l
	pd, _ := l.typeGC(elemTid)
	makeElemHasPtr := elemTid == 0 || int(elemTid) >= len(l.unit.Types) || pd > 0
	if !l.ti.isWasm && !l.ti.isEmbedded && makeElemHasPtr && elemSz > 0 {
		if esym := l.gcElemSym(elemTid); esym != "" {
			edPtr := rw.emitGlobalAddr(esym, l.tidUnsafePtr, 0)
			return rw.emitCall("__llgo2_slice_make_data_typed", l.tidUnsafePtr,
				edPtr, rw.emitConstInt(l.tidI64, elemSz), lenV, capV)
		}
	}
	encEsz := elemSz
	if !makeElemHasPtr && elemSz > 0 && !l.ti.isWasm && !l.ti.isEmbedded {
		encEsz = -elemSz
	}
	return rw.emitCall("__llgo2_slice_make_data", l.tidUnsafePtr,
		rw.emitConstInt(l.tidI64, encEsz), lenV, capV)
}

func (rw *funcRewriter) lowerSliceAppend(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	sv := rw.dataArg(origArgs[0])
	nElems := 0
	if len(origArgs) >= 3 {
		nElems = len(origArgs) - 2
	}
	if nElems == 0 {
		return sv
	}
	sliceTid := v.Type
	if sliceTid == 0 {
		sliceTid = rw.orig.Values[origArgs[0]].Type
	}
	oldPtr := rw.emitFieldExtract(sv, 0, l.tidUnsafePtr)
	oldLen := rw.emitToI64(rw.emitFieldExtract(sv, 1, l.tidInt))
	oldCap := rw.emitToI64(rw.emitFieldExtract(sv, 2, l.tidInt))
	newLen := rw.emit(mir.OpAdd, l.tidI64, 0, "", 0, oldLen, rw.emitConstInt(l.tidI64, int64(nElems)))
	hasCap := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, rw.emitToU64(newLen), rw.emitToU64(oldCap))

	savedMem := rw.curMem
	fastBB := rw.newSubBlock("app.fast")
	growBB := rw.newSubBlock("app.grow")
	joinBB := rw.newSubBlock("app.join")
	rw.setBranch(rw.curBlk, hasCap, fastBB, growBB)

	rw.curBlk = fastBB
	rw.curMem = savedMem
	fastSlice := rw.emitPack(sliceTid, oldPtr, rw.emitToWord(newLen), rw.emitToWord(oldCap))
	rw.setJump(fastBB, joinBB)

	rw.curBlk = growBB
	rw.curMem = savedMem
	rawGrowEsz := v.AuxInt
	if rawGrowEsz < 0 {
		rawGrowEsz = 0
	}
	var growElemTid hir.TypeID
	if td := l.typeDesc(sliceTid); td != nil {
		growElemTid = td.Elem
	}
	growPD, _ := l.typeGC(growElemTid)
	growElemHasPtr := growElemTid == 0 || int(growElemTid) >= len(l.unit.Types) || growPD > 0
	encGrowEsz := rawGrowEsz
	if !growElemHasPtr && rawGrowEsz > 0 && !l.ti.isWasm && !l.ti.isEmbedded {
		encGrowEsz = -rawGrowEsz
	}
	growElemDescSym := ""
	if !l.ti.isWasm && !l.ti.isEmbedded && growElemHasPtr && rawGrowEsz > 0 {
		growElemDescSym = l.gcElemSym(growElemTid)
	}
	emitSliceGrow := func(sliceTmp mir.ValueID) {
		if growElemDescSym != "" {
			edPtr := rw.emitGlobalAddr(growElemDescSym, l.tidUnsafePtr, 0)
			rw.emitCall("__llgo2_slice_grow_typed", l.tidVoid,
				sliceTmp, edPtr, rw.emitConstInt(l.tidI64, rawGrowEsz), newLen)
		} else {
			rw.emitCall("__llgo2_slice_grow", l.tidVoid,
				sliceTmp, rw.emitConstInt(l.tidI64, encGrowEsz), newLen)
		}
	}

	var grownSlice mir.ValueID
	var growEndBB mir.BlockID = growBB
	var growEndMem mir.ValueID

	didStackAppend := false
	if !rw.isRes && (v.Flags&mir.FlagStackAppend) != 0 && rawGrowEsz > 0 && rawGrowEsz <= 64 {
		appBufBytes := int64(64)
		if l.ti.isEmbedded {
			appBufBytes = 32
		}
		maxStackElems := appBufBytes / rawGrowEsz
		if maxStackElems >= 1 {
			didStackAppend = true
			totalAppBytes := maxStackElems * rawGrowEsz
			sbuf := rw.allocTypedStackBuf(growElemTid, growElemHasPtr, rawGrowEsz, maxStackElems, totalAppBytes)
			isEmptyCap := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, oldCap, rw.emitConstInt(l.tidI64, 0))
			fitsStack := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, rw.emitToU64(newLen), rw.emitConstInt(l.tidU64, maxStackElems))
			useStk := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, isEmptyCap, fitsStack)
			stkGrowBB := rw.newSubBlock("app.stk")
			heapGrowBB := rw.newSubBlock("app.heap")
			growMergeBB := rw.newSubBlock("app.grow.m")
			rw.setBranch(growBB, useStk, stkGrowBB, heapGrowBB)

			rw.curBlk = stkGrowBB
			rw.curMem = savedMem
			if growElemHasPtr {
				rw.emitIntrinsic("llgo2.memzero", l.tidVoid, sbuf, rw.emitConstInt(l.tidI64, totalAppBytes), rw.emitConstInt(l.tidI64, 8))
			}
			stkSlice := rw.emitPack(sliceTid, sbuf, rw.emitToWord(newLen), rw.emitConstInt(l.tidInt, maxStackElems))
			stkMem := rw.curMem
			rw.setJump(stkGrowBB, growMergeBB)

			rw.curBlk = heapGrowBB
			rw.curMem = savedMem
			tmp := rw.emitEntryAlloca(sliceTid, 0, ".app.tmp", true)
			rw.emitStore(tmp, sv)
			emitSliceGrow(tmp)
			heapSlice := rw.emitLoad(tmp, sliceTid)
			rw.clearScratch(tmp, sliceTid)
			heapMem := rw.curMem
			rw.setJump(heapGrowBB, growMergeBB)

			rw.curBlk = growMergeBB
			growEndMem = rw.emitPhiAt(growMergeBB, l.tidVoid, true,
				phiIncoming{stkMem, stkGrowBB},
				phiIncoming{heapMem, heapGrowBB})
			grownSlice = rw.emitPhiAt(growMergeBB, sliceTid, false,
				phiIncoming{stkSlice, stkGrowBB},
				phiIncoming{heapSlice, heapGrowBB})
			growEndBB = growMergeBB
			rw.setJump(growMergeBB, joinBB)
		}
	}
	if !didStackAppend {
		tmp := rw.emitEntryAlloca(sliceTid, 0, ".app.tmp", true)
		rw.emitStore(tmp, sv)
		emitSliceGrow(tmp)
		grownSlice = rw.emitLoad(tmp, sliceTid)
		rw.clearScratch(tmp, sliceTid)
		growEndMem = rw.curMem
		rw.setJump(growBB, joinBB)
	}

	rw.setCurBlock(joinBB)
	rw.emitPhiAt(joinBB, l.tidVoid, true,
		phiIncoming{savedMem, fastBB},
		phiIncoming{growEndMem, growEndBB})
	slicePhi := rw.emitPhiAt(joinBB, sliceTid, false,
		phiIncoming{fastSlice, fastBB},
		phiIncoming{grownSlice, growEndBB})

	ptr := rw.emitFieldExtract(slicePhi, 0, l.tidUnsafePtr)
	elemHasPtr := growElemTid > 0 && growPD > 0
	for k := 0; k < nElems; k++ {
		evOld := origArgs[1+k]
		ev := rw.dataArg(evOld)
		elemTid := growElemTid
		if elemTid == 0 {
			elemTid = rw.orig.Values[evOld].Type
		}
		ev = rw.emitCoerce(ev, elemTid)
		idxV := rw.emitToWord(oldLen)
		if k > 0 {
			idxV = rw.emit(mir.OpAdd, l.tidInt, 0, "", 0, idxV, rw.emitConstInt(l.tidInt, int64(k)))
		}
		dst := rw.emitPtrIndex(ptr, idxV, elemTid)
		if elemHasPtr && !l.ti.isWasm && !l.ti.isEmbedded {
			rw.emitWBStore(dst, ev)
		} else {
			rw.emitStore(dst, ev)
		}
	}
	return slicePhi
}

// constSliceWidthDelta returns (K, true) when hiW - loW is algebraically equal
// to a non-negative constant K (e.g. both constants, or hiW = loW + K).
func constSliceWidthDelta(fn *mir.Func, loW, hiW mir.ValueID) (int64, bool) {
	if fn == nil || int(loW) >= len(fn.Values) || int(hiW) >= len(fn.Values) {
		return 0, false
	}
	lv := &fn.Values[loW]
	hv := &fn.Values[hiW]
	if lv.Op == mir.OpConstInt && hv.Op == mir.OpConstInt {
		if hv.AuxInt >= lv.AuxInt {
			return hv.AuxInt - lv.AuxInt, true
		}
		return 0, false
	}
	if hv.Op == mir.OpAdd {
		hargs := fn.ValueArgs(hiW)
		if len(hargs) == 2 {
			if hargs[0] == loW && int(hargs[1]) < len(fn.Values) && fn.Values[hargs[1]].Op == mir.OpConstInt && fn.Values[hargs[1]].AuxInt >= 0 {
				return fn.Values[hargs[1]].AuxInt, true
			}
			if hargs[1] == loW && int(hargs[0]) < len(fn.Values) && fn.Values[hargs[0]].Op == mir.OpConstInt && fn.Values[hargs[0]].AuxInt >= 0 {
				return fn.Values[hargs[0]].AuxInt, true
			}
		}
	}
	return 0, false
}

func (rw *funcRewriter) lowerSliceSub(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	baseOld := origArgs[0]
	loOld := origArgs[1]
	hiOld := origArgs[2]
	base := rw.dataArg(baseOld)
	loOrig := rw.dataArg(loOld)
	hiOrig := rw.dataArg(hiOld)
	loUns := l.isUnsigned(rw.orig.Values[loOld].Type)
	hiUns := l.isUnsigned(rw.orig.Values[hiOld].Type)
	var lo, hi mir.ValueID
	if loUns {
		lo = rw.emitCoerce(loOrig, l.tidUintptr)
	} else {
		lo = rw.emitCoerce(loOrig, l.tidInt)
	}
	if hiUns {
		hi = rw.emitCoerce(hiOrig, l.tidUintptr)
	} else {
		hi = rw.emitCoerce(hiOrig, l.tidInt)
	}
	loW := rw.emitToWord(lo)
	hiW := rw.emitToWord(hi)
	var newLen mir.ValueID
	constWidth, hasConstWidth := constSliceWidthDelta(rw.fn, loW, hiW)
	// Fold constant-width slices `s[lo : lo+K]` (K >= 0) directly to `ConstInt(K)`
	// (valid after emitSubBounds checks `0 <= lo <= hi <= limit`, ruling out wrap).
	if hasConstWidth && constWidth >= 0 {
		newLen = rw.emitConstInt(l.tidInt, constWidth)
	} else {
		newLen = rw.emit(mir.OpSub, l.tidInt, 0, "", 0, hiW, loW)
	}
	nonEmpty := hasConstWidth && constWidth > 0

	hasMaxCap := len(origArgs) >= 4
	var maxCap mir.ValueID = mir.NoValue
	var maxCapW mir.ValueID = mir.NoValue
	maxUns := false
	if hasMaxCap {
		maxOld := origArgs[3]
		maxUns = l.isUnsigned(rw.orig.Values[maxOld].Type)
		if maxUns {
			maxCap = rw.emitCoerce(rw.dataArg(maxOld), l.tidUintptr)
		} else {
			maxCap = rw.emitCoerce(rw.dataArg(maxOld), l.tidInt)
		}
		maxCapW = rw.emitToWord(maxCap)
	}

	loU := rw.emitToUWord(lo)
	hiU := rw.emitToUWord(hi)
	emitSubBounds := func(limitW mir.ValueID, isLenLimit bool) {
		if (v.Flags & mir.FlagInBounds) != 0 {
			return
		}
		limitU := rw.emitToUWord(limitW)
		var bad mir.ValueID
		if hasMaxCap {
			maxU := rw.emitToUWord(maxCap)
			badMax := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, maxU, limitU)
			badHi := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, hiU, maxU)
			badLo := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, loU, hiU)
			bad = rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0,
				rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, badMax, badHi), badLo)
		} else {
			badHi := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, hiU, limitU)
			badLo := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, loU, hiU)
			bad = rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, badHi, badLo)
		}
		var flags int64
		if isLenLimit {
			flags |= 1
		}
		if hasMaxCap {
			flags |= 2
		}
		if loUns {
			flags |= 4
		}
		if hiUns {
			flags |= 8
		}
		if maxUns {
			flags |= 16
		}
		maxArg := rw.emitConstInt(l.tidI64, 0)
		if hasMaxCap {
			maxArg = rw.emitCoerce(maxCap, l.tidI64)
		}
		rw.emitTrapIf(bad, "__llgo2_panic_slice_bounds", []mir.ValueID{
			rw.emitCoerce(lo, l.tidI64),
			rw.emitCoerce(hi, l.tidI64),
			maxArg,
			rw.emitCoerce(limitW, l.tidI64),
			rw.emitConstInt(l.tidI64, flags),
		}, "sub")
	}

	baseTid := rw.orig.Values[baseOld].Type
	baseTd := l.typeDesc(baseTid)
	if rw.isPtrOrig(baseOld) {
		arrLen := rw.emitConstInt(l.tidInt, v.AuxInt)
		emitSubBounds(arrLen, true)
		var elemTid hir.TypeID = l.tidU8
		if td := l.typeDesc(v.Type); td != nil && td.Elem != 0 {
			if etd := l.typeDesc(td.Elem); etd != nil && etd.Kind != hir.TypeVoid {
				elemTid = td.Elem
			}
		}
		oldCap := arrLen
		if hasMaxCap {
			oldCap = maxCapW
		}
		newCap := rw.emit(mir.OpSub, l.tidInt, 0, "", 0, oldCap, loW)
		offPtr := rw.emitPtrIndex(base, loW, elemTid)
		newPtr := offPtr
		if !nonEmpty {
			isZeroCap := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, newCap, rw.emitConstInt(l.tidInt, 0))
			newPtr = rw.emitSelect(isZeroCap, base, offPtr, l.tidUnsafePtr)
		}
		resTid := v.Type
		if resTid == 0 {
			resTid = l.sliceU8Tid()
		}
		return rw.emitPack(resTid, newPtr, newLen, newCap)
	}
	if baseTd != nil && baseTd.Kind == hir.TypeString {
		basePtr := rw.emitFieldExtract(base, 0, l.tidUnsafePtr)
		baseLen := rw.emitFieldExtract(base, 1, l.tidInt)
		emitSubBounds(baseLen, true)
		offPtr := rw.emitByteGEP(basePtr, loW, true)
		newPtr := offPtr
		if !nonEmpty {
			isEmpty := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, newLen, rw.emitConstInt(l.tidInt, 0))
			newPtr = rw.emitSelect(isEmpty, basePtr, offPtr, l.tidUnsafePtr)
		}
		resTid := v.Type
		if resTid == 0 {
			resTid = l.tidString
		}
		return rw.emitPack(resTid, newPtr, newLen)
	}
	if baseTd != nil && baseTd.Kind == hir.TypeSlice {
		basePtr := rw.emitFieldExtract(base, 0, l.tidUnsafePtr)
		baseCap := rw.emitFieldExtract(base, 2, l.tidInt)
		hiIsOwnLen := !hasMaxCap && int(hiOld) < len(rw.orig.Values) &&
			rw.orig.Values[hiOld].Op == mir.OpStringLen &&
			len(rw.orig.ValueArgs(hiOld)) >= 1 &&
			rw.orig.ValueArgs(hiOld)[0] == baseOld
		if (v.Flags & mir.FlagInBounds) == 0 {
			if hiIsOwnLen {
				var flags int64
				if loUns {
					flags |= 4
				}
				bad := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, loU, hiU)
				rw.emitTrapIf(bad, "__llgo2_panic_slice_bounds", []mir.ValueID{
					rw.emitCoerce(lo, l.tidI64),
					rw.emitCoerce(hi, l.tidI64),
					rw.emitConstInt(l.tidI64, 0),
					rw.emitCoerce(baseCap, l.tidI64),
					rw.emitConstInt(l.tidI64, flags),
				}, "sub")
			} else {
				baseLen := rw.emitFieldExtract(base, 1, l.tidInt)
				leCap := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, rw.emitToUWord(baseLen), rw.emitToUWord(baseCap))
				rw.emitIntrinsic("llgo2.assume", l.tidVoid, leCap)
				emitSubBounds(baseCap, false)
			}
		}
		var elemTid hir.TypeID = l.tidU8
		if td := l.typeDesc(v.Type); td != nil && td.Elem != 0 {
			if etd := l.typeDesc(td.Elem); etd != nil && etd.Kind != hir.TypeVoid {
				elemTid = td.Elem
			}
		}
		oldCap := baseCap
		if hasMaxCap {
			oldCap = maxCapW
		}
		newCap := rw.emit(mir.OpSub, l.tidInt, 0, "", 0, oldCap, loW)
		offPtr := rw.emitPtrIndex(basePtr, loW, elemTid)
		newPtr := offPtr
		if !nonEmpty {
			isZeroCap := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, newCap, rw.emitConstInt(l.tidInt, 0))
			newPtr = rw.emitSelect(isZeroCap, basePtr, offPtr, l.tidUnsafePtr)
		}
		resTid := v.Type
		if resTid == 0 {
			resTid = baseTid
		}
		return rw.emitPack(resTid, newPtr, newLen, newCap)
	}
	return rw.emitConstNil(v.Type)
}

func (rw *funcRewriter) lowerSliceAppendSlice(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	dst := rw.dataArg(origArgs[0])
	src := rw.dataArg(origArgs[1])
	sliceTid := v.Type
	if sliceTid == 0 {
		sliceTid = rw.orig.Values[origArgs[0]].Type
	}
	srcPtr := rw.emitFieldExtract(src, 0, l.tidUnsafePtr)
	srcLen := rw.emitToI64(rw.emitFieldExtract(src, 1, l.tidInt))
	elemSz := v.AuxInt
	if elemSz < 0 {
		elemSz = 0
	}
	if elemSz == 0 {
		tmp := rw.emitEntryAlloca(sliceTid, 0, ".apps.tmp", true)
		rw.emitStore(tmp, dst)
		rw.emitCall("__llgo2_slice_append_slice", l.tidVoid, tmp, srcPtr, srcLen, rw.emitConstInt(l.tidI64, 0))
		res := rw.emitLoad(tmp, sliceTid)
		rw.clearScratch(tmp, sliceTid)
		return res
	}
	oldPtr := rw.emitFieldExtract(dst, 0, l.tidUnsafePtr)
	oldLen := rw.emitToI64(rw.emitFieldExtract(dst, 1, l.tidInt))
	oldCap := rw.emitToI64(rw.emitFieldExtract(dst, 2, l.tidInt))
	newLen := rw.emit(mir.OpAdd, l.tidI64, 0, "", 0, oldLen, srcLen)
	fastOk := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0,
		rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, rw.emitToU64(newLen), rw.emitToU64(oldCap)),
		rw.emit(mir.OpCmpGeq, l.tidBool, 0, "", 0, srcLen, rw.emitConstInt(l.tidI64, 0)))

	savedMem := rw.curMem
	fastBB := rw.newSubBlock("apps.fast")
	copyBB := rw.newSubBlock("apps.copy")
	growBB := rw.newSubBlock("apps.grow")
	joinBB := rw.newSubBlock("apps.join")
	rw.setBranch(rw.curBlk, fastOk, fastBB, growBB)

	rw.curBlk = fastBB
	rw.curMem = savedMem
	fastSlice := rw.emitPack(sliceTid, oldPtr, rw.emitToWord(newLen), rw.emitToWord(oldCap))
	hasSrc := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, srcLen, rw.emitConstInt(l.tidI64, 0))
	rw.setBranch(fastBB, hasSrc, copyBB, joinBB)

	rw.curBlk = copyBB
	rw.curMem = savedMem
	byteOff := oldLen
	byteLen := srcLen
	if elemSz != 1 {
		eszV := rw.emitConstInt(l.tidI64, elemSz)
		byteOff = rw.emit(mir.OpMul, l.tidI64, 0, "", 0, oldLen, eszV)
		byteLen = rw.emit(mir.OpMul, l.tidI64, 0, "", 0, srcLen, eszV)
	}
	dstOff := rw.emitByteGEP(oldPtr, rw.emitToWord(byteOff), true)
	cpyMemBB := rw.newSubBlock("apps.cpy")
	zeroMemBB := rw.newSubBlock("apps.zero")
	hasSrcPtr := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, srcPtr, rw.emitConstNil(l.tidUnsafePtr))
	rw.setBranch(copyBB, hasSrcPtr, cpyMemBB, zeroMemBB)

	var appElemTid hir.TypeID
	if td := l.typeDesc(sliceTid); td != nil {
		appElemTid = td.Elem
	}
	appPD, _ := l.typeGC(appElemTid)
	appElemHasPtr := appElemTid > 0 && appPD > 0

	rw.curBlk = cpyMemBB
	rw.curMem = savedMem
	if appElemHasPtr && !l.ti.isWasm && !l.ti.isEmbedded {
		rw.emitIntrinsic("llgo2.wb_memmove", l.tidVoid, dstOff, srcPtr, byteLen)
	} else {
		rw.emitIntrinsic("llgo2.memmove", l.tidVoid, dstOff, srcPtr, byteLen)
	}
	cpyEndMem := rw.curMem
	rw.setJump(cpyMemBB, joinBB)

	rw.curBlk = zeroMemBB
	rw.curMem = savedMem
	if appElemHasPtr && !l.ti.isWasm && !l.ti.isEmbedded {
		rw.emitIntrinsic("llgo2.wb_memzero", l.tidVoid, dstOff, byteLen)
	} else {
		rw.emitIntrinsic("llgo2.memzero", l.tidVoid, dstOff, byteLen, rw.emitConstInt(l.tidI64, 1))
	}
	zeroEndMem := rw.curMem
	rw.setJump(zeroMemBB, joinBB)

	rw.curBlk = growBB
	rw.curMem = savedMem
	tmp := rw.emitEntryAlloca(sliceTid, 0, ".apps.tmp", true)
	rw.emitStore(tmp, dst)
	growAppHasPtr := appElemTid == 0 || int(appElemTid) >= len(l.unit.Types) || appPD > 0
	edSym := ""
	if !l.ti.isWasm && !l.ti.isEmbedded && growAppHasPtr && elemSz > 0 {
		edSym = l.gcElemSym(appElemTid)
	}
	if edSym != "" {
		edPtr := rw.emitGlobalAddr(edSym, l.tidUnsafePtr, 0)
		rw.emitCall("__llgo2_slice_append_slice_typed", l.tidVoid,
			tmp, edPtr, srcPtr, srcLen, rw.emitConstInt(l.tidI64, elemSz))
	} else {
		encEsz := elemSz
		if !growAppHasPtr && elemSz > 0 && !l.ti.isWasm && !l.ti.isEmbedded {
			encEsz = -elemSz
		}
		rw.emitCall("__llgo2_slice_append_slice", l.tidVoid,
			tmp, srcPtr, srcLen, rw.emitConstInt(l.tidI64, encEsz))
	}
	grownSlice := rw.emitLoad(tmp, sliceTid)
	rw.clearScratch(tmp, sliceTid)
	growEndMem := rw.curMem
	rw.setJump(growBB, joinBB)

	rw.setCurBlock(joinBB)
	rw.emitPhiAt(joinBB, l.tidVoid, true,
		phiIncoming{savedMem, fastBB},
		phiIncoming{cpyEndMem, cpyMemBB},
		phiIncoming{zeroEndMem, zeroMemBB},
		phiIncoming{growEndMem, growBB})
	return rw.emitPhiAt(joinBB, sliceTid, false,
		phiIncoming{fastSlice, fastBB},
		phiIncoming{fastSlice, cpyMemBB},
		phiIncoming{fastSlice, zeroMemBB},
		phiIncoming{grownSlice, growBB})
}

func (rw *funcRewriter) emitMapKeyCall(mapTid hir.TypeID, mapRT, mp, kv mir.ValueID, kvTid, elemFallbackTid hir.TypeID, baseSym string, splitPtrFast bool, retTid hir.TypeID) mir.ValueID {
	l := rw.l
	var ktid, etid hir.TypeID
	if mtd := l.typeDesc(mapTid); mtd != nil {
		ktid = mtd.Key
		etid = mtd.Elem
	}
	var kKind hir.TypeKind
	if ktd := l.typeDesc(ktid); ktd != nil {
		kKind = ktd.Kind
	}
	ePhys := l.physOf(elemFallbackTid)
	if etid > 0 {
		ePhys = l.physOf(etid)
	}
	kPhys := l.physOf(kvTid)
	directElem := ePhys.size <= 128
	isPtrKey := kKind == hir.TypePointer || kKind == hir.TypeUnsafePtr || kKind == hir.TypeChan
	is64IntKey := kKind == hir.TypeInt64 || kKind == hir.TypeUint64 || kKind == hir.TypeInt ||
		kKind == hir.TypeUint || kKind == hir.TypeUintptr
	is32IntKey := kKind == hir.TypeInt32 || kKind == hir.TypeUint32 ||
		(l.ti.wordSize == 4 && (kKind == hir.TypeInt || kKind == hir.TypeUint || kKind == hir.TypeUintptr))

	if directElem && kKind == hir.TypeString && ePhys.align <= 2*l.ti.ptrSize {
		sym := baseSym + "_faststr"
		l.ensureMapKeyDecl(sym, l.tidString, retTid)
		return rw.emitCall(sym, retTid, mapRT, mp, kv)
	}
	if directElem && ePhys.align <= 8 && l.ti.wordSize == 8 && kPhys.size == 8 && (is64IntKey || isPtrKey) {
		if splitPtrFast && isPtrKey {
			sym := baseSym + "_fast64ptr"
			l.ensureMapKeyDecl(sym, l.tidUnsafePtr, retTid)
			return rw.emitCall(sym, retTid, mapRT, mp, rw.emitCoerce(kv, l.tidUnsafePtr))
		}
		sym := baseSym + "_fast64"
		l.ensureMapKeyDecl(sym, l.tidI64, retTid)
		return rw.emitCall(sym, retTid, mapRT, mp, rw.emitCoerce(kv, l.tidI64))
	}
	if directElem && kPhys.size == 4 && (is32IntKey || (l.ti.wordSize == 4 && isPtrKey)) {
		if splitPtrFast && isPtrKey {
			sym := baseSym + "_fast32ptr"
			l.ensureMapKeyDecl(sym, l.tidUnsafePtr, retTid)
			return rw.emitCall(sym, retTid, mapRT, mp, rw.emitCoerce(kv, l.tidUnsafePtr))
		}
		sym := baseSym + "_fast32"
		l.ensureMapKeyDecl(sym, l.tidI32, retTid)
		return rw.emitCall(sym, retTid, mapRT, mp, rw.emitCoerce(kv, l.tidI32))
	}
	ktmp := rw.emitEntryAlloca(kvTid, 0, ".mapk", true)
	rw.emitStore(ktmp, kv)
	l.ensureMapKeyDecl(baseSym, l.tidUnsafePtr, retTid)
	res := rw.emitCall(baseSym, retTid, mapRT, mp, ktmp)
	rw.clearScratch(ktmp, kvTid)
	return res
}

func (l *opsLowerer) ensureMapKeyDecl(sym string, keyTid, retTid hir.TypeID) {
	var results []hir.TypeID
	switch retTid {
	case 0, l.tidVoid:
		results = nil
	case l.tidTuplePtrB:
		results = []hir.TypeID{l.tidUnsafePtr, l.tidBool}
	default:
		results = []hir.TypeID{l.tidUnsafePtr}
	}
	l.ensureExternDecl(sym, []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr, keyTid}, results)
}

func (rw *funcRewriter) lowerMapMake(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	if (v.Flags&mir.FlagStackMap) != 0 && !rw.isRes &&
		l.ti.wordSize == 8 && l.ti.ptrSize == 8 && !l.ti.isWasm && !l.ti.isEmbedded {
		if mtd := l.typeDesc(v.Type); mtd != nil && mtd.Kind == hir.TypeMap && mtd.Key > 0 && mtd.Elem > 0 {
			kp := l.physOf(mtd.Key)
			ep := l.physOf(mtd.Elem)
			kSlotTid := mtd.Key
			if kp.size > 128 {
				kSlotTid = l.tidUnsafePtr
			}
			eSlotTid := mtd.Elem
			if ep.size > 128 {
				eSlotTid = l.tidUnsafePtr
			}
			ksp := l.physOf(kSlotTid)
			esp := l.physOf(eSlotTid)
			ksAl := maxInt64(1, ksp.align)
			esAl := maxInt64(1, esp.align)
			elemOff := alignUp64(ksp.size, esAl)
			slotAlign := maxInt64(ksAl, esAl)
			slotSize := alignUp64(elemOff+esp.size, slotAlign)
			slotsOff := alignUp64(8, slotAlign)
			grpAlign := maxInt64(8, slotAlign)
			grpSize := alignUp64(slotsOff+8*slotSize, grpAlign)

			slotTid := l.internStruct([]hir.TypeID{kSlotTid, eSlotTid})
			slotsArrTid := l.internArray(slotTid, 8)
			groupTid := l.internStruct([]hir.TypeID{l.tidI64, slotsArrTid})
			slotP := l.physOf(slotTid)
			slotOffs := l.structFieldOffsets(slotTid)
			grpP := l.physOf(groupTid)
			grpOffs := l.structFieldOffsets(groupTid)
			if grpSize <= 512 && grpAlign <= 16 &&
				slotP.size == slotSize && len(slotOffs) >= 2 && slotOffs[1] == elemOff &&
				grpP.size == grpSize && len(grpOffs) >= 2 && grpOffs[1] == slotsOff {
				mapAI := rw.emitEntryAlloca(l.stackMapHTid(), 8, "smap.hdr", false)
				grpAI := rw.emitEntryAlloca(groupTid, grpAlign, "smap.grp", false)
				hintV := rw.emitConstInt(l.tidI64, 0)
				if len(origArgs) >= 2 {
					hintV = rw.emitToI64(rw.dataArg(origArgs[0]))
				}
				rtRef, _ := l.rtypeRef(v.Type)
				mapRT := rw.emitGlobalSymRef(rtRef)
				l.ensureExternDecl("runtime.makemap_stack", []hir.TypeID{l.tidUnsafePtr, l.tidI64, l.tidUnsafePtr, l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr})
				return rw.emitCall("runtime.makemap_stack", v.Type, mapRT, hintV, mapAI, grpAI)
			}
		}
	}
	if len(origArgs) >= 2 {
		hintV := rw.emitToI64(rw.dataArg(origArgs[0]))
		rtRef, _ := l.rtypeRef(v.Type)
		mapRT := rw.emitGlobalSymRef(rtRef)
		l.ensureExternDecl("runtime.makemap64", []hir.TypeID{l.tidUnsafePtr, l.tidI64, l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr})
		return rw.emitCall("runtime.makemap64", v.Type, mapRT, hintV, rw.emitConstNil(l.tidUnsafePtr))
	}
	l.ensureExternDecl("runtime.makemap_small", nil, []hir.TypeID{l.tidUnsafePtr})
	return rw.emitCall("runtime.makemap_small", v.Type)
}

func (rw *funcRewriter) lowerMapSet(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	mid := origArgs[0]
	mapTid := rw.orig.Values[mid].Type
	mp := rw.dataArg(mid)
	kv := rw.dataArg(origArgs[1])
	kvTid := rw.valTypeOf(origArgs[1])
	vv := rw.dataArg(origArgs[2])
	vvTid := rw.valTypeOf(origArgs[2])
	rtRef, _ := l.rtypeRef(mapTid)
	mapRT := rw.emitGlobalSymRef(rtRef)
	slotPtr := rw.emitMapKeyCall(mapTid, mapRT, mp, kv, kvTid, vvTid, "runtime.mapassign", true, l.tidUnsafePtr)
	var etid hir.TypeID
	if mtd := l.typeDesc(mapTid); mtd != nil {
		etid = mtd.Elem
	}
	epd, _ := l.typeGC(etid)
	if etid > 0 && epd > 0 && l.ti.isNativeGoGC {
		rw.emitWBStore(slotPtr, vv)
	} else {
		rw.emitStore(slotPtr, vv)
	}
	return mir.NoValue
}

func (rw *funcRewriter) lowerMapGet(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	mid := origArgs[0]
	mapTid := rw.orig.Values[mid].Type
	mp := rw.dataArg(mid)
	kv := rw.dataArg(origArgs[1])
	kvTid := rw.valTypeOf(origArgs[1])
	rtRef, _ := l.rtypeRef(mapTid)
	mapRT := rw.emitGlobalSymRef(rtRef)

	valTid := v.Type
	commaOk := v.AuxInt == 1
	if commaOk {
		if td := l.typeDesc(v.Type); td != nil && td.Kind == hir.TypeTuple && len(td.Fields) >= 2 {
			valTid = td.Fields[0].Type
		}
	}
	vSz := l.physOf(valTid).size
	if !commaOk && vSz <= 1024 {
		if !l.ti.isWasm {
			// On native targets, runtime.mapaccess1* is a 1-line wrapper around
			// runtime.mapaccess2* that discards the bool result; calling mapaccess2*
			// directly avoids an extra call frame per non-comma-ok map lookup while
			// still receiving &zeroVal[0] on miss in return register 0.
			resPair := rw.emitMapKeyCall(mapTid, mapRT, mp, kv, kvTid, valTid, "runtime.mapaccess2", false, l.tuplePtrBTid())
			elemPtr := rw.emit(mir.OpExtractTuple, l.tidUnsafePtr, 0, "", 0, resPair)
			return rw.emitLoad(elemPtr, valTid)
		}
		elemPtr := rw.emitMapKeyCall(mapTid, mapRT, mp, kv, kvTid, valTid, "runtime.mapaccess1", false, l.tidUnsafePtr)
		return rw.emitLoad(elemPtr, valTid)
	}
	resPair := rw.emitMapKeyCall(mapTid, mapRT, mp, kv, kvTid, valTid, "runtime.mapaccess2", false, l.tuplePtrBTid())
	slotPtr := rw.emit(mir.OpExtractTuple, l.tidUnsafePtr, 0, "", 0, resPair)
	found := rw.emit(mir.OpExtractTuple, l.tidBool, 1, "", 0, resPair)
	savedMem := rw.curMem
	hitBB := rw.newSubBlock("map.hit")
	missBB := rw.newSubBlock("map.miss")
	joinBB := rw.newSubBlock("map.join")
	rw.setBranch(rw.curBlk, found, hitBB, missBB)

	rw.curBlk = hitBB
	rw.curMem = savedMem
	loaded := rw.emitLoad(slotPtr, valTid)
	rw.setJump(hitBB, joinBB)

	rw.curBlk = missBB
	rw.curMem = savedMem
	zeroV := rw.emitConstNil(valTid)
	rw.setJump(missBB, joinBB)

	rw.setCurBlock(joinBB)
	rw.curMem = savedMem
	phiVal := rw.emitPhiAt(joinBB, valTid, false,
		phiIncoming{loaded, hitBB},
		phiIncoming{zeroV, missBB})
	if commaOk {
		return rw.emitPack(v.Type, phiVal, found)
	}
	return phiVal
}

func (rw *funcRewriter) lowerMapDelete(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	mid := origArgs[0]
	mapTid := rw.orig.Values[mid].Type
	rtRef, _ := l.rtypeRef(mapTid)
	mapRT := rw.emitGlobalSymRef(rtRef)
	rw.emitMapKeyCall(mapTid, mapRT, rw.dataArg(mid), rw.dataArg(origArgs[1]), rw.valTypeOf(origArgs[1]), 0, "runtime.mapdelete", false, l.tidVoid)
	return mir.NoValue
}

func (rw *funcRewriter) lowerMapLen(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	mp := rw.dataArg(origArgs[0])
	nonNil := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, mp, rw.emitConstNil(l.tidUnsafePtr))
	savedMem := rw.curMem
	nonNilBB := rw.newSubBlock("mlen.ok")
	nilBB := rw.newSubBlock("mlen.nil")
	joinBB := rw.newSubBlock("mlen.join")
	rw.setBranch(rw.curBlk, nonNil, nonNilBB, nilBB)

	rw.curBlk = nonNilBB
	rw.curMem = savedMem
	used := rw.emitLoad(mp, l.tidI64)
	rw.setJump(nonNilBB, joinBB)

	rw.curBlk = nilBB
	rw.curMem = savedMem
	zero := rw.emitConstInt(l.tidI64, 0)
	rw.setJump(nilBB, joinBB)

	rw.setCurBlock(joinBB)
	rw.curMem = savedMem
	phi := rw.emitPhiAt(joinBB, l.tidI64, false,
		phiIncoming{used, nonNilBB},
		phiIncoming{zero, nilBB})
	resTid := v.Type
	if resTid == 0 {
		resTid = l.tidInt
	}
	return rw.emitCoerce(phi, resTid)
}

func (rw *funcRewriter) lowerMapIterInit(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	mid := origArgs[0]
	mp := rw.dataArg(mid)
	rtRef, _ := l.rtypeRef(rw.orig.Values[mid].Type)
	mapRT := rw.emitGlobalSymRef(rtRef)
	if !l.ti.isWasm && !l.ti.isEmbedded && !rw.isRes && (v.Flags&mir.FlagEscapes) == 0 {
		iterBufTid := l.internArray(l.tidI64, 24)
		iterBuf := rw.emitEntryAlloca(iterBufTid, 8, ".mapiter", true)
		l.ensureExternDecl("runtime.llgo2MapIterInitInPlace", []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr, l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr})
		return rw.emitCall("runtime.llgo2MapIterInitInPlace", v.Type, mapRT, mp, iterBuf)
	}
	l.ensureExternDecl("runtime.llgo2MapIterInit", []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr})
	return rw.emitCall("runtime.llgo2MapIterInit", v.Type, mapRT, mp)
}

// analyzeMapIter inspects all OpMapIterNext instructions in rw.orig to:
//  1. Track which tuple components (key=0, val=1) are actually used so unused
//     key/elem dereferences are skipped (e.g. `for k := range m` or `for range m`).
//  2. Detect standard `for range` loop-header branches on `ok` (or `!ok`) so
//     lowerMapIterNext can branch directly to the loop body / exit block with
//     a single `kPtr != nil` test, eliminating the intermediate `miter.join`
//     block, zero-value phis, and duplicate `cbz`.
func (rw *funcRewriter) analyzeMapIter() {
	orig := rw.orig
	nv := len(orig.Values)
	var stepVids []mir.ValueID
	for vid := 0; vid < nv; vid++ {
		if orig.Values[vid].Op == mir.OpMapIterNext {
			stepVids = append(stepVids, mir.ValueID(vid))
		}
	}
	if len(stepVids) == 0 {
		return
	}

	if rw.origBlockOf == nil || rw.origPosInBlk == nil {
		rw.origBlockOf = make([]int, nv)
		rw.origPosInBlk = make([]int, nv)
		for i := range rw.origBlockOf {
			rw.origBlockOf[i] = -1
			rw.origPosInBlk[i] = -1
		}
		for bi := range orig.Blocks {
			for idx, vid := range orig.Blocks[bi].Values {
				if int(vid) < nv {
					rw.origBlockOf[vid] = bi
					rw.origPosInBlk[vid] = idx
				}
			}
		}
	}
	if rw.valUseCount == nil {
		rw.valUseCount = make([]uint32, nv)
		for vid := 0; vid < nv; vid++ {
			for _, a := range orig.ValueArgs(mir.ValueID(vid)) {
				if int(a) < nv {
					rw.valUseCount[a]++
				}
			}
		}
		for bi := range orig.Blocks {
			b := &orig.Blocks[bi]
			if b.Cond != mir.NoValue && int(b.Cond) < nv {
				rw.valUseCount[b.Cond]++
			}
			if b.RetVal != mir.NoValue && int(b.RetVal) < nv {
				rw.valUseCount[b.RetVal]++
			}
			if b.TermMem != mir.NoValue && int(b.TermMem) < nv {
				rw.valUseCount[b.TermMem]++
			}
		}
	}
	_, _, rw.idom = computeReachableDomTree(orig)

	type memPhiUse struct {
		phiBlk   int
		origPred int
	}
	type stepUses struct {
		mask        uint8 // bit0=key, bit1=val, bit2=ok, bit3=whole/unknown
		keyExtracts []mir.ValueID
		valExtracts []mir.ValueID
		okExtracts  []mir.ValueID
		memBlocks   []int
		memPhis     []memPhiUse
	}
	usesByStep := make(map[mir.ValueID]*stepUses, len(stepVids))
	for _, sv := range stepVids {
		usesByStep[sv] = &stepUses{}
	}

	for bi := range orig.Blocks {
		b := &orig.Blocks[bi]
		for _, uid := range b.Values {
			u := &orig.Values[uid]
			args := orig.ValueArgs(uid)
			if u.Op == mir.OpPhi {
				if (u.Flags & mir.FlagIsMem) != 0 {
					for pi, a := range args {
						if su := usesByStep[a]; su != nil {
							origPred := -1
							if pi < len(b.Preds) {
								origPred = int(b.Preds[pi])
							}
							su.memPhis = append(su.memPhis, memPhiUse{phiBlk: bi, origPred: origPred})
						}
					}
				} else {
					for _, a := range args {
						if su := usesByStep[a]; su != nil {
							su.mask |= 8
						}
					}
				}
				continue
			}
			reqMem := u.Op.RequiresMem()
			nData := len(args)
			if reqMem && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				su := usesByStep[a]
				if su == nil {
					continue
				}
				if u.Op == mir.OpExtractTuple && k == 0 {
					switch u.AuxInt {
					case 0:
						su.mask |= 1
						su.keyExtracts = append(su.keyExtracts, uid)
						continue
					case 1:
						su.mask |= 2
						su.valExtracts = append(su.valExtracts, uid)
						continue
					case 2:
						su.mask |= 4
						su.okExtracts = append(su.okExtracts, uid)
						continue
					}
				}
				su.mask |= 8
			}
			if reqMem && len(args) > 0 {
				if su := usesByStep[args[len(args)-1]]; su != nil {
					su.memBlocks = append(su.memBlocks, bi)
				}
			}
		}
		if b.RetVal != mir.NoValue {
			if su := usesByStep[b.RetVal]; su != nil {
				su.mask |= 8
			}
		}
		if b.Cond != mir.NoValue {
			if su := usesByStep[b.Cond]; su != nil {
				su.mask |= 8
			}
		}
		if b.TermMem != mir.NoValue {
			if su := usesByStep[b.TermMem]; su != nil {
				su.memBlocks = append(su.memBlocks, bi)
			}
		}
	}

	rw.mapIterUseMask = make(map[mir.ValueID]uint8, len(stepVids))
	for _, sv := range stepVids {
		su := usesByStep[sv]
		rw.mapIterUseMask[sv] = su.mask

		bi := rw.origBlockOf[sv]
		if bi < 0 || bi >= len(rw.idom) || rw.idom[bi] < 0 {
			continue
		}
		if (su.mask & 8) != 0 {
			continue
		}
		ob := &orig.Blocks[bi]
		if ob.Term != mir.TermBranch || len(ob.Succs) != 2 || ob.Cond == mir.NoValue {
			continue
		}
		condVid := ob.Cond
		if int(condVid) >= nv || rw.origBlockOf[condVid] != bi {
			continue
		}
		var okVid, notVid mir.ValueID
		var hitOrigBlk, endOrigBlk int
		condVal := &orig.Values[condVid]
		if condVal.Op == mir.OpExtractTuple && condVal.AuxInt == 2 {
			cArgs := orig.ValueArgs(condVid)
			if len(cArgs) < 1 || cArgs[0] != sv {
				continue
			}
			okVid = condVid
			notVid = mir.NoValue
			hitOrigBlk = int(ob.Succs[0])
			endOrigBlk = int(ob.Succs[1])
		} else if condVal.Op == mir.OpNot {
			cArgs := orig.ValueArgs(condVid)
			if len(cArgs) < 1 {
				continue
			}
			okCand := cArgs[0]
			if int(okCand) >= nv || rw.origBlockOf[okCand] != bi {
				continue
			}
			okVal := &orig.Values[okCand]
			okArgs := orig.ValueArgs(okCand)
			if okVal.Op != mir.OpExtractTuple || okVal.AuxInt != 2 || len(okArgs) < 1 || okArgs[0] != sv {
				continue
			}
			okVid = okCand
			notVid = condVid
			hitOrigBlk = int(ob.Succs[1])
			endOrigBlk = int(ob.Succs[0])
		} else {
			continue
		}

		if hitOrigBlk == endOrigBlk || hitOrigBlk == bi || endOrigBlk == bi {
			continue
		}
		if hitOrigBlk < 0 || hitOrigBlk >= len(orig.Blocks) || endOrigBlk < 0 || endOrigBlk >= len(orig.Blocks) {
			continue
		}
		// hitOrigBlk must have bi as its sole predecessor so miter.hit strictly
		// dominates hitOrigBlk and every block dominated by hitOrigBlk.
		if len(orig.Blocks[hitOrigBlk].Preds) != 1 || int(orig.Blocks[hitOrigBlk].Preds[0]) != bi {
			continue
		}
		// bi must appear once in endOrigBlk.Preds.
		endPredCnt := 0
		for _, p := range orig.Blocks[endOrigBlk].Preds {
			if int(p) == bi {
				endPredCnt++
			}
		}
		if endPredCnt != 1 {
			continue
		}
		// Every instruction after sv in bi must be strictly okVid or notVid,
		// and neither okVid nor notVid may have any other uses.
		if len(su.okExtracts) != 1 || su.okExtracts[0] != okVid {
			continue
		}
		if rw.valUseCount[okVid] != 1 {
			continue
		}
		if notVid != mir.NoValue && rw.valUseCount[notVid] != 1 {
			continue
		}
		trailingClean := true
		for idx := rw.origPosInBlk[sv] + 1; idx < len(ob.Values); idx++ {
			tv := ob.Values[idx]
			if tv != okVid && tv != notVid {
				trailingClean = false
				break
			}
		}
		if !trailingClean {
			continue
		}
		// Every key/val extract must be strictly dominated by hitOrigBlk.
		domOK := true
		for _, ke := range su.keyExtracts {
			if !blockDominates(rw.idom, hitOrigBlk, rw.origBlockOf[ke]) {
				domOK = false
				break
			}
		}
		if domOK {
			for _, ve := range su.valExtracts {
				if !blockDominates(rw.idom, hitOrigBlk, rw.origBlockOf[ve]) {
					domOK = false
					break
				}
			}
		}
		// Every Mem use of sv must be resolvable to either postCallMem (hit) or endMem (end).
		if domOK {
			for _, ub := range su.memBlocks {
				if !blockDominates(rw.idom, hitOrigBlk, ub) && !blockDominates(rw.idom, endOrigBlk, ub) {
					domOK = false
					break
				}
			}
		}
		if domOK {
			for _, mp := range su.memPhis {
				if mp.origPred == bi && (mp.phiBlk == hitOrigBlk || mp.phiBlk == endOrigBlk) {
					continue
				}
				if mp.origPred < 0 || (!blockDominates(rw.idom, hitOrigBlk, mp.origPred) && !blockDominates(rw.idom, endOrigBlk, mp.origPred)) {
					domOK = false
					break
				}
			}
		}
		if !domOK {
			continue
		}
		if rw.mapIterFused == nil {
			rw.mapIterFused = make(map[mir.ValueID]*mapIterFusion, len(stepVids))
		}
		rw.mapIterFused[sv] = &mapIterFusion{
			stepVid:     sv,
			okVid:       okVid,
			notVid:      notVid,
			hitOrigBlk:  hitOrigBlk,
			endOrigBlk:  endOrigBlk,
			useKey:      len(su.keyExtracts) > 0,
			useVal:      len(su.valExtracts) > 0,
			keyExtracts: su.keyExtracts,
			valExtracts: su.valExtracts,
		}
	}
}

func (rw *funcRewriter) lowerMapIterNext(vid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	td := l.typeDesc(v.Type)
	kTid := td.Fields[0].Type
	vTid := td.Fields[1].Type
	it := rw.dataArg(origArgs[0])
	// On native Go 1.24+ Swiss maps, call internal/runtime/maps.(*Iter).Next(it)
	// directly and read it.key (offset 0) / it.elem (offset ptrSize) per the
	// official Go compiler ABI contract in internal/runtime/maps/table.go,
	// bypassing the runtime.llgo2MapIterNext wrapper call.
	useDirect := !l.ti.isWasm && !l.ti.isEmbedded && l.gorootMinor >= 24

	if f := rw.mapIterFused[vid]; f != nil {
		preCallMem := rw.curMem
		entryBB := rw.curBlk
		hitBB := rw.newSubBlock("miter.hit")
		endBB := rw.newSubBlock("miter.end")

		var postCallMem, endMem, kPtr, vPtr mir.ValueID
		if useDirect {
			callBB := rw.newSubBlock("miter.call")
			itNonNil := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, it, rw.emitConstNil(l.tidUnsafePtr))
			rw.setBranch(entryBB, itNonNil, callBB, endBB)

			rw.curBlk = callBB
			rw.curMem = preCallMem
			l.ensureExternDecl("internal/runtime/maps.(*Iter).Next", []hir.TypeID{l.tidUnsafePtr}, nil)
			rw.emitCall("internal/runtime/maps.(*Iter).Next", l.tidVoid, it)
			postCallMem = rw.curMem
			kPtr = rw.emitLoad(it, l.tidUnsafePtr)
			if f.useVal {
				vPtrAddr := rw.emitByteGEP(it, rw.emitConstInt(l.tidI64, l.ti.ptrSize), true)
				vPtr = rw.emitLoad(vPtrAddr, l.tidUnsafePtr)
			}
			ok := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, kPtr, rw.emitConstNil(l.tidUnsafePtr))
			rw.setBranch(callBB, ok, hitBB, endBB)

			rw.curBlk = endBB
			endMem = rw.emitPhiAt(endBB, l.tidVoid, true,
				phiIncoming{val: preCallMem, blk: entryBB},
				phiIncoming{val: postCallMem, blk: callBB})
		} else {
			l.ensureExternDecl("runtime.llgo2MapIterNext", []hir.TypeID{l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr})
			pair := rw.emitCall("runtime.llgo2MapIterNext", l.tuplePtrPTid(), it)
			postCallMem = rw.curMem
			kPtr = rw.emit(mir.OpExtractTuple, l.tidUnsafePtr, 0, "", 0, pair)
			if f.useVal {
				vPtr = rw.emit(mir.OpExtractTuple, l.tidUnsafePtr, 1, "", 0, pair)
			}
			ok := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, kPtr, rw.emitConstNil(l.tidUnsafePtr))
			rw.setBranch(entryBB, ok, hitBB, endBB)
			endMem = postCallMem
		}

		rw.curBlk = hitBB
		rw.curMem = postCallMem
		var kLoaded, vLoaded mir.ValueID
		if f.useKey {
			kLoaded = rw.emitLoad(kPtr, kTid)
		}
		if f.useVal {
			vLoaded = rw.emitLoad(vPtr, vTid)
		}
		rw.fn.Blocks[hitBB].Term = mir.TermJump
		rw.fn.Blocks[hitBB].Succs = []mir.BlockID{rw.blockEntry[f.hitOrigBlk]}

		rw.curBlk = endBB
		rw.curMem = endMem
		rw.fn.Blocks[endBB].Term = mir.TermJump
		rw.fn.Blocks[endBB].Succs = []mir.BlockID{rw.blockEntry[f.endOrigBlk]}

		if rw.customTerm == nil {
			rw.customTerm = make(map[int]bool, 4)
		}
		rw.customTerm[rw.origBlk] = true
		if rw.edgeExit == nil {
			rw.edgeExit = make(map[edgeKey]mir.BlockID, 8)
		}
		rw.edgeExit[edgeKey{from: rw.origBlk, to: f.hitOrigBlk}] = hitBB
		rw.edgeExit[edgeKey{from: rw.origBlk, to: f.endOrigBlk}] = endBB
		if rw.splitMem == nil {
			rw.splitMem = make(map[mir.ValueID]splitMemInfo, 4)
		}
		rw.splitMem[vid] = splitMemInfo{
			srcBlk:    rw.origBlk,
			hitDomBlk: f.hitOrigBlk,
			endDomBlk: f.endOrigBlk,
			hitMem:    postCallMem,
			endMem:    endMem,
		}
		if rw.elidedValues == nil {
			rw.elidedValues = make(map[mir.ValueID]bool, 8)
		}
		for _, ke := range f.keyExtracts {
			rw.valMap[ke] = kLoaded
			rw.elidedValues[ke] = true
		}
		for _, ve := range f.valExtracts {
			rw.valMap[ve] = vLoaded
			rw.elidedValues[ve] = true
		}
		rw.elidedValues[f.okVid] = true
		if f.notVid != mir.NoValue {
			rw.elidedValues[f.notVid] = true
		}
		return mir.NoValue
	}

	useKey, useVal := true, true
	if mask, ok := rw.mapIterUseMask[vid]; ok {
		useKey = (mask & (1 | 8)) != 0
		useVal = (mask & (2 | 8)) != 0
	}

	if useDirect {
		preCallMem := rw.curMem
		entryBB := rw.curBlk
		callBB := rw.newSubBlock("miter.call")
		hitBB := rw.newSubBlock("miter.hit")
		endBB := rw.newSubBlock("miter.end")
		joinBB := rw.newSubBlock("miter.join")

		itNonNil := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, it, rw.emitConstNil(l.tidUnsafePtr))
		rw.setBranch(entryBB, itNonNil, callBB, endBB)

		rw.curBlk = callBB
		rw.curMem = preCallMem
		l.ensureExternDecl("internal/runtime/maps.(*Iter).Next", []hir.TypeID{l.tidUnsafePtr}, nil)
		rw.emitCall("internal/runtime/maps.(*Iter).Next", l.tidVoid, it)
		postCallMem := rw.curMem
		kPtr := rw.emitLoad(it, l.tidUnsafePtr)
		var vPtr mir.ValueID
		if useVal {
			vPtrAddr := rw.emitByteGEP(it, rw.emitConstInt(l.tidI64, l.ti.ptrSize), true)
			vPtr = rw.emitLoad(vPtrAddr, l.tidUnsafePtr)
		}
		ok := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, kPtr, rw.emitConstNil(l.tidUnsafePtr))
		rw.setBranch(callBB, ok, hitBB, endBB)

		rw.curBlk = hitBB
		rw.curMem = postCallMem
		var kLoaded, vLoaded mir.ValueID
		if useKey {
			kLoaded = rw.emitLoad(kPtr, kTid)
		} else {
			kLoaded = rw.emitConstNil(kTid)
		}
		if useVal {
			vLoaded = rw.emitLoad(vPtr, vTid)
		} else {
			vLoaded = rw.emitConstNil(vTid)
		}
		okTrue := rw.emitConstBool(true)
		rw.setJump(hitBB, joinBB)

		rw.curBlk = endBB
		endMem := rw.emitPhiAt(endBB, l.tidVoid, true,
			phiIncoming{val: preCallMem, blk: entryBB},
			phiIncoming{val: postCallMem, blk: callBB})
		rw.curMem = endMem
		kZero := rw.emitConstNil(kTid)
		vZero := rw.emitConstNil(vTid)
		okFalse := rw.emitConstBool(false)
		rw.setJump(endBB, joinBB)

		rw.setCurBlock(joinBB)
		joinMem := rw.emitPhiAt(joinBB, l.tidVoid, true,
			phiIncoming{val: postCallMem, blk: hitBB},
			phiIncoming{val: endMem, blk: endBB})
		rw.curMem = joinMem
		kPhi := rw.emitPhiAt(joinBB, kTid, false, phiIncoming{kLoaded, hitBB}, phiIncoming{kZero, endBB})
		vPhi := rw.emitPhiAt(joinBB, vTid, false, phiIncoming{vLoaded, hitBB}, phiIncoming{vZero, endBB})
		okPhi := rw.emitPhiAt(joinBB, l.tidBool, false, phiIncoming{okTrue, hitBB}, phiIncoming{okFalse, endBB})
		return rw.emitPack(v.Type, kPhi, vPhi, okPhi)
	}

	l.ensureExternDecl("runtime.llgo2MapIterNext", []hir.TypeID{l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr})
	pair := rw.emitCall("runtime.llgo2MapIterNext", l.tuplePtrPTid(), it)
	kPtr := rw.emit(mir.OpExtractTuple, l.tidUnsafePtr, 0, "", 0, pair)
	var vPtr mir.ValueID
	if useVal {
		vPtr = rw.emit(mir.OpExtractTuple, l.tidUnsafePtr, 1, "", 0, pair)
	}
	ok := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, kPtr, rw.emitConstNil(l.tidUnsafePtr))
	savedMem := rw.curMem
	hitBB := rw.newSubBlock("miter.hit")
	endBB := rw.newSubBlock("miter.end")
	joinBB := rw.newSubBlock("miter.join")
	rw.setBranch(rw.curBlk, ok, hitBB, endBB)

	rw.curBlk = hitBB
	rw.curMem = savedMem
	var kLoaded, vLoaded mir.ValueID
	if useKey {
		kLoaded = rw.emitLoad(kPtr, kTid)
	} else {
		kLoaded = rw.emitConstNil(kTid)
	}
	if useVal {
		vLoaded = rw.emitLoad(vPtr, vTid)
	} else {
		vLoaded = rw.emitConstNil(vTid)
	}
	rw.setJump(hitBB, joinBB)

	rw.curBlk = endBB
	rw.curMem = savedMem
	kZero := rw.emitConstNil(kTid)
	vZero := rw.emitConstNil(vTid)
	rw.setJump(endBB, joinBB)

	rw.setCurBlock(joinBB)
	rw.curMem = savedMem
	kPhi := rw.emitPhiAt(joinBB, kTid, false, phiIncoming{kLoaded, hitBB}, phiIncoming{kZero, endBB})
	vPhi := rw.emitPhiAt(joinBB, vTid, false, phiIncoming{vLoaded, hitBB}, phiIncoming{vZero, endBB})
	return rw.emitPack(v.Type, kPhi, vPhi, ok)
}

func (rw *funcRewriter) lowerChanMake(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	capV := rw.emitToI64(rw.dataArg(origArgs[0]))
	elemHasPtr := int64(0)
	elemSz := v.AuxInt
	if elemSz < 0 {
		elemSz = 8
	}
	if td := l.typeDesc(v.Type); td != nil && td.Elem > 0 {
		pd, _ := l.typeGC(td.Elem)
		if pd > 0 {
			elemHasPtr = 1
		}
		if etd := l.typeDesc(td.Elem); etd != nil && etd.Kind != hir.TypeVoid {
			elemSz = l.physOf(td.Elem).size
		}
	}
	return rw.emitCall("__llgo2_chan_make", v.Type,
		rw.emitConstInt(l.tidI64, elemSz),
		capV,
		rw.emitConstInt(l.tidI64, elemHasPtr))
}

func (rw *funcRewriter) lowerChanSend(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	ch := rw.dataArg(origArgs[0])
	vOld := origArgs[1]
	varg := rw.dataArg(vOld)
	vTid := rw.valTypeOf(vOld)
	valPtr := rw.emitConstNil(l.tidUnsafePtr)
	var tmp mir.ValueID = mir.NoValue
	if vTid > 0 && l.physOf(vTid).size > 0 {
		if td := l.typeDesc(vTid); td != nil && td.Kind != hir.TypeVoid {
			tmp = rw.emitEntryAlloca(vTid, 0, ".chsend", true)
			rw.emitStore(tmp, varg)
			valPtr = tmp
		}
	}
	rw.emitCall("__llgo2_chan_send_blocking", l.tidVoid, ch, valPtr)
	if tmp != mir.NoValue {
		rw.clearScratch(tmp, vTid)
	}
	return mir.NoValue
}

func (rw *funcRewriter) lowerChanRecv(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	ch := rw.dataArg(origArgs[0])
	if v.Op == mir.OpChanTryRecv && (v.Flags&mir.FlagNonBlocking) == 0 {
		return rw.emitCall("__llgo2_chan_try_recv", l.tidBool, ch, rw.dataArg(origArgs[1]), rw.dataArg(origArgs[2]))
	}
	isTryNB := v.Op == mir.OpChanTryRecv
	wantOk := isTryNB || v.AuxSym == "ok"
	elemTid := v.Type
	if wantOk {
		if td := l.typeDesc(v.Type); td != nil && len(td.Fields) >= 2 {
			elemTid = td.Fields[0].Type
		}
	}
	elemTd := l.typeDesc(elemTid)
	hasNonVoidElem := elemTid > 0 && elemTd != nil && elemTd.Kind != hir.TypeVoid
	valPtr := rw.emitConstNil(l.tidUnsafePtr)
	var valTmp mir.ValueID = mir.NoValue
	if hasNonVoidElem && (isTryNB || l.physOf(elemTid).size > 0) {
		valTmp = rw.emitEntryAlloca(elemTid, 0, ".chrecv", true)
		rw.emitStore(valTmp, rw.emitConstNil(elemTid))
		valPtr = valTmp
	}
	okPtr := rw.emitConstNil(l.tidUnsafePtr)
	var okTmp mir.ValueID = mir.NoValue
	if wantOk {
		okTmp = rw.emitEntryAlloca(l.tidU8, 0, ".chok", true)
		rw.emitStore(okTmp, rw.emitConstInt(l.tidU8, 0))
		okPtr = okTmp
	}
	fnSym := "__llgo2_chan_recv_blocking"
	retTid := l.tidVoid
	if isTryNB {
		fnSym = "__llgo2_chan_try_recv_nb"
		retTid = l.tidBool
	}
	ready := rw.emitCall(fnSym, retTid, ch, valPtr, okPtr)
	var vLd mir.ValueID = mir.NoValue
	if valTmp != mir.NoValue {
		vLd = rw.emitLoad(valTmp, elemTid)
		rw.clearScratch(valTmp, elemTid)
	} else if hasNonVoidElem {
		vLd = rw.emitConstNil(elemTid)
	}
	if wantOk {
		okByte := rw.emitLoad(okTmp, l.tidU8)
		okBool := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, okByte, rw.emitConstInt(l.tidU8, 0))
		if isTryNB {
			return rw.emitPack(v.Type, vLd, okBool, ready)
		}
		return rw.emitPack(v.Type, vLd, okBool)
	}
	return vLd
}

func (rw *funcRewriter) lowerChanTrySend(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	ch := rw.dataArg(origArgs[0])
	vOld := origArgs[1]
	varg := rw.dataArg(vOld)
	if (v.Flags & mir.FlagNonBlocking) != 0 {
		vTid := rw.valTypeOf(vOld)
		tmp := rw.emitEntryAlloca(vTid, 0, ".chtry", true)
		rw.emitStore(tmp, varg)
		res := rw.emitCall("__llgo2_chan_try_send_nb", l.tidBool, ch, tmp)
		rw.clearScratch(tmp, vTid)
		return res
	}
	return rw.emitCall("__llgo2_chan_try_send", l.tidBool, ch, varg)
}

func (rw *funcRewriter) lowerChanSelect(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	nData := 0
	if len(origArgs) > 0 {
		nData = len(origArgs) - 1
	}
	ncases := nData / 3
	casesPtr := rw.emitConstNil(l.tidUnsafePtr)
	var casesArr mir.ValueID = mir.NoValue
	var casesArrTid hir.TypeID
	type selSendScratch struct {
		slot mir.ValueID
		tid  hir.TypeID
	}
	var sendScratches []selSendScratch
	selectCaseTid := l.selectCaseTid()
	if ncases > 0 {
		arrTid := l.internArray(selectCaseTid, int64(ncases))
		casesArrTid = arrTid
		casesArr = rw.emitEntryAlloca(arrTid, 0, "sel.cases", true)
		for k := 0; k < ncases; k++ {
			isSend := ((uint64(v.AuxInt) >> uint(k)) & 1) != 0
			chV := rw.dataArg(origArgs[3*k+0])
			elemPtr := rw.emitConstNil(l.tidUnsafePtr)
			okPtr := rw.emitConstNil(l.tidUnsafePtr)
			if isSend {
				vOld := origArgs[3*k+1]
				vTid := rw.valTypeOf(vOld)
				if vTid > 0 && l.physOf(vTid).size > 0 {
					if td := l.typeDesc(vTid); td != nil && td.Kind != hir.TypeVoid {
						sendTmp := rw.emitEntryAlloca(vTid, 0, "sel.send", true)
						rw.emitStore(sendTmp, rw.dataArg(vOld))
						elemPtr = sendTmp
						if pd, _ := l.typeGC(vTid); pd > 0 {
							sendScratches = append(sendScratches, selSendScratch{slot: sendTmp, tid: vTid})
						}
					}
				}
			} else {
				eOld := origArgs[3*k+1]
				if rw.isPtrOrig(eOld) {
					elemPtr = rw.dataArg(eOld)
				}
				oOld := origArgs[3*k+2]
				if rw.isPtrOrig(oOld) {
					okPtr = rw.dataArg(oOld)
				}
			}
			cPtr := rw.emitPtrIndex(casesArr, rw.emitConstInt(l.tidInt, int64(k)), selectCaseTid)
			rw.emitStore(rw.emitFieldAddr(cPtr, 0, selectCaseTid), chV)
			rw.emitStore(rw.emitFieldAddr(cPtr, 1, selectCaseTid), elemPtr)
			rw.emitStore(rw.emitFieldAddr(cPtr, 2, selectCaseTid), okPtr)
			var sendFlag int64
			if isSend {
				sendFlag = 1
			}
			rw.emitStore(rw.emitFieldAddr(cPtr, 3, selectCaseTid), rw.emitConstInt(l.tidI64, sendFlag))
		}
		casesPtr = casesArr
	}
	chosen := rw.emitCall("__llgo2_selectgo", l.tidI64,
		casesPtr, rw.emitConstInt(l.tidI64, int64(ncases)), rw.emitConstBool(false))
	for _, ss := range sendScratches {
		rw.clearScratch(ss.slot, ss.tid)
	}
	if casesArr != mir.NoValue {
		rw.clearScratch(casesArr, casesArrTid)
	}
	resTid := v.Type
	if resTid == 0 {
		resTid = l.tidI64
	}
	return rw.emitCoerce(chosen, resTid)
}

func (rw *funcRewriter) lowerCopy(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	dst := rw.dataArg(origArgs[0])
	src := rw.dataArg(origArgs[1])
	dstPtr := rw.emitFieldExtract(dst, 0, l.tidUnsafePtr)
	dstLen := rw.emitToI64(rw.emitFieldExtract(dst, 1, l.tidInt))
	srcPtr := rw.emitFieldExtract(src, 0, l.tidUnsafePtr)
	srcLen := rw.emitToI64(rw.emitFieldExtract(src, 1, l.tidInt))
	zero64 := rw.emitConstInt(l.tidI64, 0)
	lt := rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, dstLen, srcLen)
	minLen := rw.emitSelect(lt, dstLen, srcLen, l.tidI64)
	gt0 := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, minLen, zero64)
	n := rw.emitSelect(gt0, minLen, zero64, l.tidI64)
	esz := v.AuxInt
	if esz <= 0 {
		esz = 1
	}
	nBytes := rw.emit(mir.OpMul, l.tidI64, 0, "", 0, n, rw.emitConstInt(l.tidI64, esz))
	elemHasPtr := false
	if dstTd := l.typeDesc(rw.orig.Values[origArgs[0]].Type); dstTd != nil && dstTd.Kind == hir.TypeSlice && dstTd.Elem > 0 {
		if pd, _ := l.typeGC(dstTd.Elem); pd > 0 {
			elemHasPtr = true
		}
	}
	if elemHasPtr && !l.ti.isWasm && !l.ti.isEmbedded {
		rw.emitIntrinsic("llgo2.wb_memmove", l.tidVoid, dstPtr, srcPtr, nBytes)
	} else {
		rw.emitIntrinsic("llgo2.memmove", l.tidVoid, dstPtr, srcPtr, nBytes)
	}
	resTid := v.Type
	if resTid == 0 {
		resTid = l.tidInt
	}
	return rw.emitCoerce(n, resTid)
}

func (rw *funcRewriter) lowerClear(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	aid0 := origArgs[0]
	x := rw.dataArg(aid0)
	if v.AuxSym == "map" {
		rtRef, _ := l.rtypeRef(rw.orig.Values[aid0].Type)
		mapRT := rw.emitGlobalSymRef(rtRef)
		l.ensureExternDecl("runtime.mapclear", []hir.TypeID{l.tidUnsafePtr, l.tidUnsafePtr}, nil)
		rw.emitCall("runtime.mapclear", l.tidVoid, mapRT, x)
		return mir.NoValue
	}
	xTid := rw.orig.Values[aid0].Type
	xTd := l.typeDesc(xTid)
	if xTd == nil || xTd.Kind != hir.TypeSlice {
		return mir.NoValue
	}
	ptr := rw.emitFieldExtract(x, 0, l.tidUnsafePtr)
	slen := rw.emitToI64(rw.emitFieldExtract(x, 1, l.tidInt))
	zero64 := rw.emitConstInt(l.tidI64, 0)
	posLen := rw.emitSelect(rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, slen, zero64), slen, zero64, l.tidI64)
	elemSz := v.AuxInt
	if elemSz <= 0 {
		elemSz = 1
	}
	nBytes := rw.emit(mir.OpMul, l.tidI64, 0, "", 0, posLen, rw.emitConstInt(l.tidI64, elemSz))
	clearElemTid := xTd.Elem
	clearPD, _ := l.typeGC(clearElemTid)
	clearHasPtr := clearElemTid > 0 && clearPD > 0

	if clearHasPtr && !l.ti.isWasm && !l.ti.isEmbedded {
		rw.emitIntrinsic("llgo2.wb_memzero", l.tidVoid, ptr, nBytes)
		return mir.NoValue
	}
	if !clearHasPtr && l.opts.OptLevel >= backend.OptO2 &&
		!l.ti.isWasm && !l.ti.isEmbedded &&
		elemSz >= 8 && (elemSz%8) == 0 {
		elemAlign := int64(1)
		if etd := l.typeDesc(clearElemTid); etd != nil && etd.Align > 0 {
			elemAlign = etd.Align
		} else if clearElemTid > 0 && l.physOf(clearElemTid).align > 0 {
			elemAlign = l.physOf(clearElemTid).align
		}
		stAlign8 := elemAlign
		if stAlign8 > 8 {
			stAlign8 = 8
		}
		stAlign16 := elemAlign
		if stAlign16 > 16 {
			stAlign16 = 16
		} else if stAlign16 > 8 && stAlign16 < 16 {
			stAlign16 = 8
		}

		entryBB := rw.curBlk
		entryMem := rw.curMem
		nonEmptyBB := rw.newSubBlock("clr.ne")
		le32BB := rw.newSubBlock("clr.le32")
		gt32BB := rw.newSubBlock("clr.gt32")
		le64BB := rw.newSubBlock("clr.le64")
		gt64BB := rw.newSubBlock("clr.gt64")
		le128BB := rw.newSubBlock("clr.le128")
		slowBB := rw.newSubBlock("clr.slow")
		doneBB := rw.newSubBlock("clr.done")

		nBytesU := rw.emitToU64(nBytes)
		rw.setBranch(entryBB, rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, nBytes, zero64), nonEmptyBB, doneBB)

		var memIncomings []phiIncoming
		memIncomings = append(memIncomings, phiIncoming{entryMem, entryBB})

		rw.curBlk = nonEmptyBB
		rw.curMem = entryMem
		emitZ16 := func(off mir.ValueID) {
			p := rw.emitByteGEP(ptr, rw.emitToWord(off), true)
			rw.emitIntrinsic("llgo2.store_zero128", l.tidVoid, p, rw.emitConstInt(l.tidI64, stAlign16))
		}
		if (elemSz % 16) != 0 {
			le16BB := rw.newSubBlock("clr.le16")
			gt16BB := rw.newSubBlock("clr.gt16")
			rw.setBranch(nonEmptyBB, rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, nBytesU, rw.emitConstInt(l.tidU64, 16)), le16BB, gt16BB)

			rw.curBlk = le16BB
			rw.curMem = entryMem
			rw.emitIntrinsic("llgo2.store_zero64", l.tidVoid, ptr, rw.emitConstInt(l.tidI64, stAlign8))
			pTail := rw.emitByteGEP(ptr, rw.emitToWord(rw.emit(mir.OpSub, l.tidI64, 0, "", 0, nBytes, rw.emitConstInt(l.tidI64, 8))), true)
			rw.emitIntrinsic("llgo2.store_zero64", l.tidVoid, pTail, rw.emitConstInt(l.tidI64, stAlign8))
			memIncomings = append(memIncomings, phiIncoming{rw.curMem, le16BB})
			rw.setJump(le16BB, doneBB)

			rw.curBlk = gt16BB
			rw.curMem = entryMem
		}
		rw.setBranch(rw.curBlk, rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, nBytesU, rw.emitConstInt(l.tidU64, 32)), le32BB, gt32BB)

		emitZ16Band := func(blk mir.BlockID, halfPairs int64) {
			rw.curBlk = blk
			rw.curMem = entryMem
			for k := int64(0); k < halfPairs; k++ {
				emitZ16(rw.emitConstInt(l.tidI64, k*16))
			}
			for k := halfPairs; k > 0; k-- {
				off := rw.emit(mir.OpSub, l.tidI64, 0, "", 0, nBytes, rw.emitConstInt(l.tidI64, k*16))
				emitZ16(off)
			}
			memIncomings = append(memIncomings, phiIncoming{rw.curMem, blk})
			rw.setJump(blk, doneBB)
		}
		emitZ16Band(le32BB, 1)

		rw.curBlk = gt32BB
		rw.curMem = entryMem
		rw.setBranch(gt32BB, rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, nBytesU, rw.emitConstInt(l.tidU64, 64)), le64BB, gt64BB)
		emitZ16Band(le64BB, 2)

		rw.curBlk = gt64BB
		rw.curMem = entryMem
		rw.setBranch(gt64BB, rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, nBytesU, rw.emitConstInt(l.tidU64, 128)), le128BB, slowBB)
		emitZ16Band(le128BB, 4)

		rw.curBlk = slowBB
		rw.curMem = entryMem
		rw.emitIntrinsic("llgo2.memzero", l.tidVoid, ptr, nBytes, rw.emitConstInt(l.tidI64, elemAlign))
		memIncomings = append(memIncomings, phiIncoming{rw.curMem, slowBB})
		rw.setJump(slowBB, doneBB)

		rw.setCurBlock(doneBB)
		rw.emitPhiAt(doneBB, l.tidVoid, true, memIncomings...)
		return mir.NoValue
	}
	rw.emitIntrinsic("llgo2.memzero", l.tidVoid, ptr, nBytes, rw.emitConstInt(l.tidI64, 1))
	return mir.NoValue
}

func (rw *funcRewriter) lowerUnsafeSlice(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	p := rw.dataArg(origArgs[0])
	nOld := origArgs[1]
	nUns := l.isUnsigned(rw.orig.Values[nOld].Type)
	n64 := rw.emitToI64(rw.dataArg(nOld))
	var uFlag int64
	if nUns {
		uFlag = 1
	}
	if (v.Flags & mir.FlagInBounds) == 0 {
		elemSz := v.AuxInt
		if elemSz < 0 {
			elemSz = 0
		}
		if l.opts.OptLevel >= backend.OptO2 && !l.ti.isWasm && !l.ti.isEmbedded && l.ti.ptrSize == 8 {
			zero64 := rw.emitConstInt(l.tidI64, 0)
			isZero := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, n64, zero64)
			nonNeg := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, n64, zero64)
			pNotNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, p, rw.emitConstNil(l.tidUnsafePtr))
			posOk := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, nonNeg, pNotNull)
			if elemSz > 0 {
				maxCount := (uint64(1) << 48) / uint64(elemSz)
				nU64 := rw.emitToU64(n64)
				inCount := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, nU64, rw.emitConstInt(l.tidU64, int64(maxCount)))
				memBytes := nU64
				if elemSz != 1 {
					memBytes = rw.emit(mir.OpMul, l.tidU64, 0, "", 0, nU64, rw.emitConstInt(l.tidU64, elemSz))
				}
				lastOff := rw.emit(mir.OpSub, l.tidU64, 0, "", 0, memBytes, rw.emitConstInt(l.tidU64, 1))
				pInt := rw.emitCoerce(p, l.tidU64)
				avail := rw.emit(mir.OpBitXor, l.tidU64, 0, "", 0, pInt, rw.emitConstInt(l.tidU64, -1))
				noWrap := rw.emit(mir.OpCmpLeq, l.tidBool, 0, "", 0, lastOff, avail)
				posOk = rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, posOk,
					rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, inCount, noWrap))
			}
			bad := rw.emit(mir.OpNot, l.tidBool, 0, "", 0,
				rw.emit(mir.OpBitOr, l.tidBool, 0, "", 0, isZero, posOk))
			rw.emitTrapIf(bad, "__llgo2_unsafe_slice_check", []mir.ValueID{
				p, n64, rw.emitConstInt(l.tidI64, elemSz), rw.emitConstInt(l.tidI64, uFlag),
			}, "uslice")
		} else {
			rw.emitCall("__llgo2_unsafe_slice_check", l.tidVoid,
				p, n64, rw.emitConstInt(l.tidI64, elemSz), rw.emitConstInt(l.tidI64, uFlag))
		}
	}
	nW := rw.emitToWord(n64)
	capW := nW
	// Optional 4-arg form (ptr, len, cap, mem) emitted by dstack slice packing.
	if len(origArgs) >= 4 {
		capW = rw.emitToWord(rw.dataArg(origArgs[2]))
	}
	resTid := v.Type
	if resTid == 0 {
		resTid = l.sliceU8Tid()
	}
	return rw.emitPack(resTid, p, nW, capW)
}
