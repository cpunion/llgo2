package mir

import (
	"math"
	"strconv"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/target"
)

func (mb *mirBuilder) lowerExpr(e *hir.Expr) ValueID {
	switch e.Kind {
	case hir.ExprConstInt:
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, e.IntVal, "", 0, e.Line)
	case hir.ExprConstFloat:
		return mb.fn.Emit(mb.curBlock, OpConstFloat, e.Type, 0, strconv.FormatFloat(e.FloatVal, 'g', -1, 64), 0, e.Line)
	case hir.ExprConstComplex:
		im := math.Float64frombits(uint64(e.IntVal))
		return mb.fn.Emit(mb.curBlock, OpConstComplex, e.Type, 0,
			strconv.FormatFloat(e.FloatVal, 'g', -1, 64)+","+strconv.FormatFloat(im, 'g', -1, 64), 0, e.Line)
	case hir.ExprComplex:
		vals, _ := mb.unpackArgs(e.Args, e.Line)
		return mb.fn.Emit(mb.curBlock, OpComplexMake, e.Type, 0, "", 0, e.Line, vals[0], vals[1])
	case hir.ExprReal:
		c := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpComplexReal, e.Type, 0, "", 0, e.Line, c)
	case hir.ExprImag:
		c := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpComplexImag, e.Type, 0, "", 0, e.Line, c)
	case hir.ExprConstBool:
		var b int64
		if e.BoolVal {
			b = 1
		}
		return mb.fn.Emit(mb.curBlock, OpConstBool, e.Type, b, "", 0, e.Line)
	case hir.ExprConstString:
		return mb.fn.Emit(mb.curBlock, OpConstString, e.Type, 0, mb.pkg.Str(e.StrVal), 0, e.Line)
	case hir.ExprConstNil:
		return mb.fn.Emit(mb.curBlock, OpConstNil, e.Type, 0, "", 0, e.Line)
	case hir.ExprLocal:
		slot := mb.localAddr(e.LocalIdx, e.Line)
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
	case hir.ExprGlobal:
		ptr := mb.fn.Emit(mb.curBlock, OpGlobalAddr, e.Type, 0, mb.pkg.Str(e.ExtSym), 0, e.Line)
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, ptr, mb.curMem)
	case hir.ExprAddr:
		return mb.lowerAddr(&e.Args[0])
	case hir.ExprDeref:
		if cap, ok := mb.matchInlineDeferCap(&e.Args[0]); ok && cap.isByRefLocal {
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, mb.outerLocalAddr(cap.outerLocal, e.Line), mb.curMem)
		}
		ptr := mb.lowerExpr(&e.Args[0])
		mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, ptr)
		return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, ptr, mb.curMem)
	case hir.ExprField:
		if cap, ok := mb.matchInlineDeferCap(e); ok {
			if cap.isByRefLocal {
				return mb.outerLocalAddr(cap.outerLocal, e.Line)
			}
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", FlagVolatile, e.Line, cap.valSlot, mb.curMem)
		}
		base := &e.Args[0]
		if mb.typeKind(base.Type) == hir.TypePointer {
			ptr := mb.lowerExpr(base)
			mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, ptr)
			structTid := mb.pkg.Types[base.Type].Elem
			fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, structTid, int64(e.FieldIdx), "", 0, e.Line, ptr)
			var ldFlags ValueFlags
			if e.BoolVal {
				ldFlags |= FlagNonNil
			}
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", ldFlags, e.Line, fptr, mb.curMem)
		}
		if mb.isAddressableLValue(base) {
			basePtr := mb.lowerAddr(base)
			fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, base.Type, int64(e.FieldIdx), "", 0, e.Line, basePtr)
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, fptr, mb.curMem)
		}
		val := mb.lowerExpr(base)
		return mb.fn.Emit(mb.curBlock, OpFieldExtract, e.Type, int64(e.FieldIdx), "", 0, e.Line, val)
	case hir.ExprComposite:
		switch mb.typeKind(e.Type) {
		case hir.TypeSlice:
			elemTid := mb.pkg.Types[e.Type].Elem
			elemSz := mb.typeSize(elemTid)
			n := int64(len(e.Args))
			for _, fi := range e.FieldInits {
				if int64(fi)+1 > n {
					n = int64(fi) + 1
				}
			}
			nVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, n, "", 0, e.Line)
			sVal := mb.fn.Emit(mb.curBlock, OpSliceMake, e.Type, elemSz, "", 0, e.Line, nVal, nVal, mb.curMem)
			mb.curMem = sVal
			for i := range e.Args {
				slIdx := int64(i)
				if i < len(e.FieldInits) {
					slIdx = int64(e.FieldInits[i])
				}
				elem := &e.Args[i]
				// OpSliceMake returns zeroed backing memory: skip pure zero element
				// initializers and initialize struct literal elements field-by-field
				// directly into the slice element (eliminating temp allocs and zero WBs).
				if elem.Kind == hir.ExprConstNil ||
					(elem.Kind == hir.ExprConstInt && elem.IntVal == 0) ||
					(elem.Kind == hir.ExprConstBool && !elem.BoolVal) ||
					(elem.Kind == hir.ExprConstString && elem.StrVal == 0) {
					continue
				}
				if elem.Kind == hir.ExprComposite && elem.Type == elemTid && mb.typeKind(elemTid) == hir.TypeStruct {
					if len(elem.Args) == 0 {
						continue
					}
					if len(elem.FieldInits) == len(elem.Args) {
						idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, slIdx, "", 0, e.Line)
						eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, elemTid, 0, "", FlagInBounds, e.Line, sVal, idxVal)
						for j := range elem.Args {
							fidx := int64(elem.FieldInits[j])
							fval := mb.lowerExpr(&elem.Args[j])
							if fidx >= 0 {
								fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, elemTid, fidx, "", 0, elem.Line, eptr)
								mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, elem.Line, fptr, fval, mb.curMem)
							}
						}
						continue
					}
				}
				idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, slIdx, "", 0, e.Line)
				eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, elemTid, 0, "", FlagInBounds, e.Line, sVal, idxVal)
				ev := mb.lowerExpr(elem)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, ev, mb.curMem)
			}
			return sVal
		case hir.TypeArray:
			slot := mb.fn.Emit(mb.curBlock, OpAlloc, e.Type, 0, "", 0, e.Line, mb.curMem)
			mb.curMem = slot
			for i := range e.Args {
				arrIdx := int64(i)
				if i < len(e.FieldInits) {
					arrIdx = int64(e.FieldInits[i])
				}
				idxVal := mb.fn.Emit(mb.curBlock, OpConstInt, 0, arrIdx, "", 0, e.Line)
				eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Type, 1, "", FlagInBounds, e.Line, slot, idxVal)
				ev := mb.lowerExpr(&e.Args[i])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, eptr, ev, mb.curMem)
			}
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
		case hir.TypeMap:
			valTid := mb.pkg.Types[e.Type].Elem
			valSz := mb.typeSize(valTid)
			if valSz <= 0 {
				valSz = 8
			}
			mVal := mb.fn.Emit(mb.curBlock, OpMapMake, e.Type, valSz, "", 0, e.Line, mb.curMem)
			mb.curMem = mVal
			for i := 0; i+1 < len(e.Args); i += 2 {
				kv := mb.lowerExpr(&e.Args[i])
				vv := mb.lowerExpr(&e.Args[i+1])
				mb.curMem = mb.fn.Emit(mb.curBlock, OpMapSet, e.Type, valSz, "", 0, e.Line, mVal, kv, vv, mb.curMem)
			}
			return mVal
		default:
			slot := mb.fn.Emit(mb.curBlock, OpAlloc, e.Type, 0, "", 0, e.Line, mb.curMem)
			mb.curMem = slot
			for i := range e.Args {
				fidx := int64(e.FieldInits[i])
				fval := mb.lowerExpr(&e.Args[i])
				if fidx >= 0 {
					fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, e.Type, fidx, "", 0, e.Line, slot)
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, fval, mb.curMem)
				}
			}
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, slot, mb.curMem)
		}
	case hir.ExprNew:
		elemTid := e.Type
		if mb.typeKind(elemTid) == hir.TypePointer {
			elemTid = mb.pkg.Types[elemTid].Elem
		}
		size := mb.typeSize(elemTid)
		ptr := mb.fn.Emit(mb.curBlock, OpHeapAlloc, elemTid, size, "", 0, e.Line, mb.curMem)
		mb.curMem = ptr
		// Go 1.26 new(expr): initialize allocated storage with expr's value.
		if len(e.Args) == 1 {
			v := mb.lowerExpr(&e.Args[0])
			mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, ptr, v, mb.curMem)
		}
		return ptr
	case hir.ExprLen:
		arg := &e.Args[0]
		switch mb.typeKind(arg.Type) {
		case hir.TypeMap:
			m := mb.lowerExpr(arg)
			res := mb.fn.Emit(mb.curBlock, OpMapLen, e.Type, 0, "", 0, e.Line, m, mb.curMem)
			mb.curMem = res
			return res
		case hir.TypeArray:
			mb.evalLenCapSideEffects(arg)
			arrLen := mb.pkg.Types[arg.Type].Len
			return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, arrLen, "", 0, e.Line)
		case hir.TypePointer:
			elemTid := mb.pkg.Types[arg.Type].Elem
			if mb.typeKind(elemTid) == hir.TypeArray {
				mb.evalLenCapSideEffects(arg)
				arrLen := mb.pkg.Types[elemTid].Len
				return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, arrLen, "", 0, e.Line)
			}
			x := mb.lowerExpr(arg)
			return mb.fn.Emit(mb.curBlock, OpStringLen, e.Type, 0, "", 0, e.Line, x)
		case hir.TypeChan:
			ch := mb.lowerExpr(arg)
			res := mb.fn.Emit(mb.curBlock, OpForeignCall, e.Type, 0, "__llgo2_chan_len", FlagNonBlocking, e.Line, ch, mb.curMem)
			mb.curMem = res
			return res
		default:
			x := mb.lowerExpr(arg)
			return mb.fn.Emit(mb.curBlock, OpStringLen, e.Type, 0, "", 0, e.Line, x)
		}
	case hir.ExprCap:
		arg := &e.Args[0]
		switch mb.typeKind(arg.Type) {
		case hir.TypeArray:
			mb.evalLenCapSideEffects(arg)
			arrLen := mb.pkg.Types[arg.Type].Len
			return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, arrLen, "", 0, e.Line)
		case hir.TypePointer:
			elemTid := mb.pkg.Types[arg.Type].Elem
			if mb.typeKind(elemTid) == hir.TypeArray {
				mb.evalLenCapSideEffects(arg)
				arrLen := mb.pkg.Types[elemTid].Len
				return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, arrLen, "", 0, e.Line)
			}
			x := mb.lowerExpr(arg)
			return mb.fn.Emit(mb.curBlock, OpSliceCap, e.Type, 0, "", 0, e.Line, x)
		case hir.TypeChan:
			ch := mb.lowerExpr(arg)
			res := mb.fn.Emit(mb.curBlock, OpForeignCall, e.Type, 0, "__llgo2_chan_cap", FlagNonBlocking, e.Line, ch, mb.curMem)
			mb.curMem = res
			return res
		default:
			x := mb.lowerExpr(arg)
			return mb.fn.Emit(mb.curBlock, OpSliceCap, e.Type, 0, "", 0, e.Line, x)
		}
	case hir.ExprMake:
		if mb.typeKind(e.Type) == hir.TypeChan {
			elemTid := mb.pkg.Types[e.Type].Elem
			elemSz := mb.typeSize(elemTid)
			if elemTid == 0 && elemSz <= 0 {
				elemSz = 8
			}
			var capVal ValueID
			if len(e.Args) >= 1 {
				capVal = mb.lowerExpr(&e.Args[0])
			} else {
				capVal = mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
			}
			res := mb.fn.Emit(mb.curBlock, OpChanMake, e.Type, elemSz, "", 0, e.Line, capVal, mb.curMem)
			mb.curMem = res
			return res
		}
		if mb.typeKind(e.Type) == hir.TypeMap {
			valTid := mb.pkg.Types[e.Type].Elem
			valSz := mb.typeSize(valTid)
			if valSz <= 0 {
				valSz = 8
			}
			var res ValueID
			if len(e.Args) >= 1 {
				hintVal := mb.lowerExpr(&e.Args[0])
				res = mb.fn.Emit(mb.curBlock, OpMapMake, e.Type, valSz, "", 0, e.Line, hintVal, mb.curMem)
			} else {
				res = mb.fn.Emit(mb.curBlock, OpMapMake, e.Type, valSz, "", 0, e.Line, mb.curMem)
			}
			mb.curMem = res
			return res
		}
		// make([]T, len[, cap])
		elemTid := mb.pkg.Types[e.Type].Elem
		elemSz := mb.typeSize(elemTid)
		lenVal := mb.lowerExpr(&e.Args[0])
		capVal := lenVal
		if len(e.Args) >= 2 {
			capVal = mb.lowerExpr(&e.Args[1])
		}
		res := mb.fn.Emit(mb.curBlock, OpSliceMake, e.Type, elemSz, "", 0, e.Line, lenVal, capVal, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprAppend:
		elemTid := mb.pkg.Types[e.Type].Elem
		elemSz := mb.typeSize(elemTid)
		// Go spec: evaluate slice and all appended element expressions left-to-right,
		// then check/grow capacity ONCE for len(s)+N before writing any elements
		// (prevents clobbering aliased backing storage when appending multiple elements).
		vals, _ := mb.unpackArgs(e.Args, e.Line)
		if len(vals) <= 1 {
			return vals[0]
		}
		aargs := make([]ValueID, 0, len(vals)+1)
		aargs = append(aargs, vals...)
		aargs = append(aargs, mb.curMem)
		cur := mb.fn.Emit(mb.curBlock, OpSliceAppend, e.Type, elemSz, "", 0, e.Line, aargs...)
		mb.curMem = cur
		return cur
	case hir.ExprSlice:
		var base ValueID
		isArr := mb.typeKind(e.Args[0].Type) == hir.TypeArray
		isPtrArr := mb.typeKind(e.Args[0].Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[e.Args[0].Type].Elem) == hir.TypeArray
		var arrLen int64
		if isArr {
			base = mb.lowerAddr(&e.Args[0])
			arrLen = mb.pkg.Types[e.Args[0].Type].Len
		} else if isPtrArr {
			base = mb.lowerExpr(&e.Args[0])
			mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, base)
			arrLen = mb.pkg.Types[mb.pkg.Types[e.Args[0].Type].Elem].Len
		} else {
			base = mb.lowerExpr(&e.Args[0])
		}
		var lo, hi ValueID
		if e.Args[1].Kind != hir.ExprInvalid {
			lo = mb.lowerExpr(&e.Args[1])
		} else {
			lo = mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
		}
		if e.Args[2].Kind != hir.ExprInvalid {
			hi = mb.lowerExpr(&e.Args[2])
		} else if isArr || isPtrArr {
			hi = mb.fn.Emit(mb.curBlock, OpConstInt, 0, arrLen, "", 0, e.Line)
		} else {
			hi = mb.fn.Emit(mb.curBlock, OpStringLen, 0, 0, "", 0, e.Line, base)
		}
		aux := int64(1)
		if isArr || isPtrArr {
			aux = arrLen
		} else if mb.typeKind(e.Type) == hir.TypeSlice {
			aux = mb.typeSize(mb.pkg.Types[e.Type].Elem)
		}
		if len(e.Args) >= 4 && e.Args[3].Kind != hir.ExprInvalid {
			maxV := mb.lowerExpr(&e.Args[3])
			return mb.fn.Emit(mb.curBlock, OpSliceSub, e.Type, aux, "", 0, e.Line, base, lo, hi, maxV)
		}
		return mb.fn.Emit(mb.curBlock, OpSliceSub, e.Type, aux, "", 0, e.Line, base, lo, hi)
	case hir.ExprTuple:
		vals := make([]ValueID, len(e.Args))
		for i := range e.Args {
			vals[i] = mb.lowerExpr(&e.Args[i])
		}
		return mb.fn.Emit(mb.curBlock, OpPackTuple, e.Type, 0, "", 0, e.Line, vals...)
	case hir.ExprExtract:
		tup := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpExtractTuple, e.Type, int64(e.FieldIdx), "", 0, e.Line, tup)
	case hir.ExprClosure:
		var envPtr ValueID
		if len(e.Args) > 0 {
			envStructTid := hir.TypeID(e.FieldIdx)
			envSz := mb.typeSize(envStructTid)
			if envSz <= 0 {
				envSz = int64(len(e.Args)+1) * 8
			}
			envPtr = mb.fn.Emit(mb.curBlock, OpHeapAlloc, envStructTid, envSz, ".env", 0, e.Line, mb.curMem)
			mb.curMem = envPtr
			if len(e.Args) >= 2 && e.Args[0].Kind == hir.ExprAddr && len(e.Args[0].Args) == 1 && mb.hasDeferredAddrNilCheck(&e.Args[0].Args[0]) {
				// Defer closure capturing a pointer-method receiver + arguments:
				// evaluate receiver base before args, then args, then finish receiver nil-check.
				baseVal, steps := mb.evalAddrBase(&e.Args[0].Args[0])
				for i := 1; i < len(e.Args); i++ {
					fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, envStructTid, int64(i+1), "", 0, e.Line, envPtr)
					cv := mb.lowerExpr(&e.Args[i])
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, cv, mb.curMem)
				}
				recvAddr := mb.finishDeferredAddr(baseVal, steps)
				fptr0 := mb.fn.Emit(mb.curBlock, OpFieldAddr, envStructTid, 1, "", 0, e.Line, envPtr)
				mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr0, recvAddr, mb.curMem)
			} else {
				for i := range e.Args {
					// Field 0 is .fn (populated by OpMakeClosure); captures start at field 1.
					fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, envStructTid, int64(i+1), "", 0, e.Line, envPtr)
					cv := mb.lowerExpr(&e.Args[i])
					if e.BoolVal && i == 0 && mb.typeKind(e.Args[i].Type) == hir.TypeInterface {
						mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, cv)
					}
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, e.Line, fptr, cv, mb.curMem)
				}
			}
		} else {
			envPtr = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, e.Line)
		}
		fnSym := mb.pkg.Str(mb.pkg.Funcs[e.FuncRef].Sym)
		return mb.fn.Emit(mb.curBlock, OpMakeClosure, e.Type, 0, fnSym, 0, e.Line, envPtr)
	case hir.ExprCallClosure:
		isUintptrEscapes := len(e.Args) > 0 && e.Args[0].Kind == hir.ExprClosure &&
			int(e.Args[0].FuncRef) < len(mb.pkg.Funcs) &&
			(mb.pkg.Funcs[e.Args[0].FuncRef].Flags&hir.FlagUintptrEscapes) != 0
		args := make([]ValueID, 0, len(e.Args)+1)
		var keepAlivePtrs []ValueID
		for i := range e.Args {
			if i > 0 && isUintptrEscapes && mb.typeKind(e.Args[i].Type) == hir.TypeUintptr {
				args = append(args, mb.lowerUintptrEscapeArg(&e.Args[i], e.Line, &keepAlivePtrs))
				continue
			}
			args = mb.appendCallArg(args, &e.Args[i], e.Line)
		}
		args = append(args, mb.curMem)
		sigTid := int64(e.Args[0].Type)
		res := mb.fn.Emit(mb.curBlock, OpCallClosure, e.Type, sigTid, "", 0, e.Line, args...)
		mb.curMem = res
		for _, kp := range keepAlivePtrs {
			mb.curMem = mb.fn.Emit(mb.curBlock, OpIntrinsic, 0, int64(directive.BuiltinInternalKeepAlive), "", 0, e.Line, kp, mb.curMem)
		}
		return res
	case hir.ExprMakeIface:
		val := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpMakeInterface, e.Type, e.IntVal, mb.pkg.Str(e.ExtSym), 0, e.Line, val)
	case hir.ExprIfaceCall:
		args := make([]ValueID, 0, len(e.Args)+1)
		for i := range e.Args {
			args = mb.appendCallArg(args, &e.Args[i], e.Line)
		}
		args = append(args, mb.curMem)
		res := mb.fn.Emit(mb.curBlock, OpIfaceInvoke, e.Type, int64(e.FieldIdx), mb.pkg.Str(e.StrVal), 0, e.Line, args...)
		mb.curMem = res
		return res
	case hir.ExprDelete:
		vals, types := mb.unpackArgs(e.Args, e.Line)
		mb.curMem = mb.fn.Emit(mb.curBlock, OpMapDelete, types[0], 0, "", 0, e.Line, vals[0], vals[1], mb.curMem)
		return mb.curMem
	case hir.ExprMapIndexOk:
		m := mb.lowerExpr(&e.Args[0])
		k := mb.lowerExpr(&e.Args[1])
		res := mb.fn.Emit(mb.curBlock, OpMapGet, e.Type, 1, "", 0, e.Line, m, k, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprChanRecv:
		ch := mb.lowerExpr(&e.Args[0])
		elemSz := mb.typeSize(e.Type)
		if elemSz <= 0 {
			elemSz = 8
		}
		res := mb.fn.Emit(mb.curBlock, OpChanRecv, e.Type, elemSz, "", 0, e.Line, ch, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprChanRecvOk:
		ch := mb.lowerExpr(&e.Args[0])
		elemSz := int64(8)
		if int(e.Type) < len(mb.pkg.Types) && len(mb.pkg.Types[e.Type].Fields) >= 1 {
			elemSz = mb.typeSize(mb.pkg.Types[e.Type].Fields[0].Type)
			if elemSz <= 0 {
				elemSz = 8
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpChanRecv, e.Type, elemSz, "ok", 0, e.Line, ch, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprClose:
		ch := mb.lowerExpr(&e.Args[0])
		mb.curMem = mb.fn.Emit(mb.curBlock, OpChanClose, 0, 0, "", 0, e.Line, ch, mb.curMem)
		return mb.curMem
	case hir.ExprChanTrySend:
		ch := mb.lowerExpr(&e.Args[0])
		val := mb.lowerExpr(&e.Args[1])
		elemSz := mb.typeSize(e.Args[1].Type)
		if elemSz <= 0 {
			elemSz = 8
		}
		res := mb.fn.Emit(mb.curBlock, OpChanTrySend, e.Type, elemSz, "", FlagNonBlocking, e.Line, ch, val, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprChanTryRecv:
		ch := mb.lowerExpr(&e.Args[0])
		elemSz := int64(8)
		if int(e.Type) < len(mb.pkg.Types) && len(mb.pkg.Types[e.Type].Fields) >= 1 {
			elemSz = mb.typeSize(mb.pkg.Types[e.Type].Fields[0].Type)
			if elemSz <= 0 {
				elemSz = 8
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpChanTryRecv, e.Type, elemSz, "", FlagNonBlocking, e.Line, ch, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprTypeAssert:
		iv := mb.lowerExpr(&e.Args[0])
		sym := ""
		if e.IntVal == -1 {
			req := mb.pkg.Str(e.ExtSym)
			if e.BoolVal {
				sym = "ok|iface:" + req
			} else {
				sym = "iface:" + req
			}
		} else if e.BoolVal {
			sym = "ok"
		}
		res := mb.fn.Emit(mb.curBlock, OpTypeAssert, e.Type, e.IntVal, sym, 0, e.Line, iv, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprStrNextRune:
		s := mb.lowerExpr(&e.Args[0])
		pos := mb.lowerExpr(&e.Args[1])
		res := mb.fn.Emit(mb.curBlock, OpForeignCall, e.Type, 0, "__llgo2_utf8_next", FlagNonBlocking, e.Line, s, pos, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprCopy:
		vals, types := mb.unpackArgs(e.Args, e.Line)
		dst, src := vals[0], vals[1]
		elemSz := int64(1)
		if int(types[0]) < len(mb.pkg.Types) {
			elemSz = mb.typeSize(mb.pkg.Types[types[0]].Elem)
		}
		res := mb.fn.Emit(mb.curBlock, OpCopy, e.Type, elemSz, "", 0, e.Line, dst, src, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprClear:
		x := mb.lowerExpr(&e.Args[0])
		sym := ""
		elemSz := int64(1)
		if mb.typeKind(e.Args[0].Type) == hir.TypeMap {
			sym = "map"
		} else if int(e.Args[0].Type) < len(mb.pkg.Types) {
			elemSz = mb.typeSize(mb.pkg.Types[e.Args[0].Type].Elem)
		}
		mb.curMem = mb.fn.Emit(mb.curBlock, OpClear, 0, elemSz, sym, 0, e.Line, x, mb.curMem)
		return mb.curMem
	case hir.ExprAppendSpread:
		dst := mb.lowerExpr(&e.Args[0])
		src := mb.lowerExpr(&e.Args[1])
		elemSz := mb.typeSize(mb.pkg.Types[e.Type].Elem)
		res := mb.fn.Emit(mb.curBlock, OpSliceAppendSlice, e.Type, elemSz, "", 0, e.Line, dst, src, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprUnsafeAdd:
		ptr := mb.lowerExpr(&e.Args[0])
		off := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpUnsafeAdd, e.Type, 0, "", 0, e.Line, ptr, off)
	case hir.ExprUnsafeSlice:
		ptr := mb.lowerExpr(&e.Args[0])
		ln := mb.lowerExpr(&e.Args[1])
		var elemSz int64
		if int(e.Type) < len(mb.pkg.Types) {
			elemSz = mb.typeSize(mb.pkg.Types[e.Type].Elem)
		}
		res := mb.fn.Emit(mb.curBlock, OpUnsafeSlice, e.Type, elemSz, "", 0, e.Line, ptr, ln, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprUnsafeSliceData, hir.ExprUnsafeStringData:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpUnsafeData, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprUnsafeString:
		ptr := mb.lowerExpr(&e.Args[0])
		ln := mb.lowerExpr(&e.Args[1])
		res := mb.fn.Emit(mb.curBlock, OpUnsafeString, e.Type, 0, "", 0, e.Line, ptr, ln, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprPanic:
		var v ValueID
		if len(e.Args) == 1 && e.Args[0].Kind != hir.ExprInvalid {
			v = mb.lowerExpr(&e.Args[0])
		} else {
			v = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, e.Line)
		}
		mb.curMem = mb.fn.Emit(mb.curBlock, OpPanic, 0, 0, "", 0, e.Line, v, mb.curMem)
		return mb.curMem
	case hir.ExprRecover:
		if mb.inInlineDefer {
			if !mb.inInlineDeferUnwind {
				return mb.fn.Emit(mb.curBlock, OpConstNil, e.Type, 0, "", 0, e.Line)
			}
			res := mb.fn.Emit(mb.curBlock, OpRecover, e.Type, 1, "", 0, e.Line, mb.curMem)
			mb.curMem = res
			return res
		}
		res := mb.fn.Emit(mb.curBlock, OpRecover, e.Type, 0, "", 0, e.Line, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprMapIterInit:
		m := mb.lowerExpr(&e.Args[0])
		res := mb.fn.Emit(mb.curBlock, OpMapIterInit, e.Type, 0, "", 0, e.Line, m, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprMapIterNext:
		it := mb.lowerExpr(&e.Args[0])
		keyKind := int64(0)
		if int(e.Type) < len(mb.pkg.Types) && len(mb.pkg.Types[e.Type].Fields) >= 1 {
			if mb.typeKind(mb.pkg.Types[e.Type].Fields[0].Type) == hir.TypeString {
				keyKind = 1
			}
		}
		res := mb.fn.Emit(mb.curBlock, OpMapIterNext, e.Type, keyKind, "", 0, e.Line, it, mb.curMem)
		mb.curMem = res
		return res
	case hir.ExprMin, hir.ExprMax:
		return mb.lowerMinMax(e)
	case hir.ExprBinary:
		// Short-circuit && and ||.
		if e.Op == hir.BinLogAnd || e.Op == hir.BinLogOr {
			return mb.lowerShortCircuit(e)
		}
		lhs := mb.lowerExpr(&e.Args[0])
		rhs := mb.lowerExpr(&e.Args[1])
		// String concatenation, equality, and lexicographical comparison.
		if mb.typeKind(e.Args[0].Type) == hir.TypeString {
			if e.Op == hir.BinAdd {
				if int(lhs) < len(mb.fn.Values) && int(rhs) < len(mb.fn.Values) &&
					mb.fn.Values[lhs].Op == OpConstString && mb.fn.Values[rhs].Op == OpConstString {
					return mb.fn.Emit(mb.curBlock, OpConstString, e.Type, 0, mb.fn.Values[lhs].AuxSym+mb.fn.Values[rhs].AuxSym, 0, e.Line)
				}
				res := mb.fn.Emit(mb.curBlock, OpStringConcat, e.Type, 0, "", 0, e.Line, lhs, rhs, mb.curMem)
				mb.curMem = res
				return res
			}
			// Zero-copy string([]byte) inside immediate string comparison (even at -O0,
			// matching cmd/compile's bytes.Equal == 0 allocs contract).
			markZeroCopyBytesToStr := func(arg *hir.Expr, vid ValueID) {
				if arg.Kind == hir.ExprConvert && len(arg.Args) == 1 && int(vid) < len(mb.fn.Values) {
					srcT := arg.Args[0].Type
					if int(srcT) < len(mb.pkg.Types) && mb.pkg.Types[srcT].Kind == hir.TypeSlice {
						et := mb.pkg.Types[srcT].Elem
						if int(et) < len(mb.pkg.Types) && mb.pkg.Types[et].Kind == hir.TypeUint8 {
							mb.fn.Values[vid].Flags |= FlagStackSlice
						}
					}
				}
			}
			markZeroCopyBytesToStr(&e.Args[0], lhs)
			markZeroCopyBytesToStr(&e.Args[1], rhs)
			if e.Op == hir.BinEq || e.Op == hir.BinNeq {
				eq := mb.fn.Emit(mb.curBlock, OpStringEq, e.Type, 0, "", 0, e.Line, lhs, rhs, mb.curMem)
				mb.curMem = eq
				if e.Op == hir.BinNeq {
					return mb.fn.Emit(mb.curBlock, OpNot, e.Type, 0, "", 0, e.Line, eq)
				}
				return eq
			}
			if e.Op == hir.BinLt || e.Op == hir.BinLeq || e.Op == hir.BinGt || e.Op == hir.BinGeq {
				cmp := mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_str_cmp", FlagNonBlocking, e.Line, lhs, rhs, mb.curMem)
				mb.curMem = cmp
				zero := mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
				return mb.fn.Emit(mb.curBlock, mapMirBinOp(e.Op), e.Type, 0, "", 0, e.Line, cmp, zero)
			}
		}
		return mb.fn.Emit(mb.curBlock, mapMirBinOp(e.Op), e.Type, 0, "", 0, e.Line, lhs, rhs)
	case hir.ExprUnary:
		x := mb.lowerExpr(&e.Args[0])
		switch e.Op {
		case hir.BinNot:
			return mb.fn.Emit(mb.curBlock, OpNot, e.Type, 0, "", 0, e.Line, x)
		case hir.BinAdd:
			return x
		case hir.BinXor:
			allOnes := mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, -1, "", 0, e.Line)
			return mb.fn.Emit(mb.curBlock, OpBitXor, e.Type, 0, "", 0, e.Line, x, allOnes)
		default:
			return mb.fn.Emit(mb.curBlock, OpNeg, e.Type, 0, "", 0, e.Line, x)
		}
	case hir.ExprCall, hir.ExprForeignCall, hir.ExprBuiltin, hir.ExprExtCall:
		if (e.Kind == hir.ExprCall || e.Kind == hir.ExprExtCall) && len(e.Args) == 2 &&
			mb.pkg != nil && mb.pkg.Path != "sync" &&
			mb.resolveDirectCallSym(e) == "sync.(*Once).Do" {
			return mb.lowerSyncOnceDo(e)
		}
		isUintptrEscapes := false
		if e.Kind == hir.ExprExtCall {
			for _, ex := range mb.pkg.Externals {
				if ex.Sym == e.ExtSym {
					if (ex.Flags & hir.FlagUintptrEscapes) != 0 {
						isUintptrEscapes = true
					}
					break
				}
			}
		} else if e.Kind == hir.ExprCall && int(e.FuncRef) < len(mb.pkg.Funcs) {
			if (mb.pkg.Funcs[e.FuncRef].Flags & hir.FlagUintptrEscapes) != 0 {
				isUintptrEscapes = true
			}
		}
		args := make([]ValueID, 0, len(e.Args)+1)
		var keepAlivePtrs []ValueID
		lowerCallArg := func(argExpr *hir.Expr) {
			if isUintptrEscapes && mb.typeKind(argExpr.Type) == hir.TypeUintptr {
				args = append(args, mb.lowerUintptrEscapeArg(argExpr, e.Line, &keepAlivePtrs))
				return
			}
			args = mb.appendCallArg(args, argExpr, e.Line)
		}
		if len(e.Args) >= 2 && e.Args[0].Kind == hir.ExprAddr && len(e.Args[0].Args) == 1 && mb.hasDeferredAddrNilCheck(&e.Args[0].Args[0]) {
			baseVal, steps := mb.evalAddrBase(&e.Args[0].Args[0])
			args = append(args, 0)
			for i := 1; i < len(e.Args); i++ {
				lowerCallArg(&e.Args[i])
			}
			args[0] = mb.finishDeferredAddr(baseVal, steps)
		} else {
			for i := range e.Args {
				lowerCallArg(&e.Args[i])
			}
		}
		args = append(args, mb.curMem)

		var sym string
		var flags ValueFlags
		callKind := e.Kind
		builtinOp := e.Builtin
		if callKind == hir.ExprExtCall {
			sym = mb.pkg.Str(e.ExtSym)
			// Check whether this cross-package call targets an llgo.* builtin or external C/stdcall/py symbol.
			// Never mutate e.Kind / e.Builtin in place: open-coded defer lowering visits
			// the same HIR Expr multiple times (normal return, unwind path, standalone wrapper).
			for _, ex := range mb.pkg.Externals {
				if ex.Sym == e.ExtSym {
					if ex.BuiltinOp != directive.BuiltinNone {
						callKind = hir.ExprBuiltin
						builtinOp = ex.BuiltinOp
						break
					}
					if ex.LinkNamespace != 0 && (ex.Flags&(hir.FlagHasBody|hir.FlagExport)) == 0 {
						if ex.LinkNamespace == directive.LinkLLVM {
							callKind = hir.ExprBuiltin
							builtinOp = directive.BuiltinNone
							break
						}
						callKind = hir.ExprForeignCall
						if (ex.Flags&hir.FlagNonBlocking) != 0 || (mb.spec != nil && mb.spec.DefaultCWrap == target.CWrapUnwrapped) {
							flags |= FlagNonBlocking
						} else {
							flags |= FlagCWrapSafe
						}
						if (ex.Flags & hir.FlagVariadicC) != 0 {
							flags |= FlagVariadicC
						}
						break
					}
				}
			}
		} else if int(e.FuncRef) < len(mb.pkg.Funcs) {
			callee := &mb.pkg.Funcs[e.FuncRef]
			if callee.Sym != 0 {
				sym = mb.pkg.Str(callee.Sym)
			} else if callee.LinkSymbol != 0 {
				sym = mb.pkg.Str(callee.LinkSymbol)
			} else {
				sym = mb.pkg.Str(callee.Name)
			}
			if callKind == hir.ExprForeignCall {
				if (callee.Flags&hir.FlagNonBlocking) != 0 || (mb.spec != nil && mb.spec.DefaultCWrap == target.CWrapUnwrapped) {
					flags |= FlagNonBlocking
				} else {
					flags |= FlagCWrapSafe
				}
				if (callee.Flags & hir.FlagVariadicC) != 0 {
					flags |= FlagVariadicC
				}
			}
		}
		op := OpCall
		auxInt := int64(0)
		if callKind == hir.ExprForeignCall {
			op = OpForeignCall
		} else if callKind == hir.ExprBuiltin {
			op = OpIntrinsic
			if builtinOp != 0 {
				auxInt = int64(builtinOp)
			} else {
				auxInt = -1 // Dynamic LLVM intrinsic (sym is "llvm.*")
			}
		}
		if op == OpCall {
			if mapped := MidwayArchStringSym(sym); mapped != "" {
				sym = mapped
			} else if sop, imm, ok := MatchSIMDCall(sym, mb.pkg, e.Type); ok {
				op = OpSIMD
				auxInt = int64(sop) | (imm << 16)
			}
		}
		res := mb.fn.Emit(mb.curBlock, op, e.Type, auxInt, sym, flags, e.Line, args...)
		mb.curMem = res
		for _, kp := range keepAlivePtrs {
			mb.curMem = mb.fn.Emit(mb.curBlock, OpIntrinsic, 0, int64(directive.BuiltinInternalKeepAlive), "", 0, e.Line, kp, mb.curMem)
		}
		return res
	case hir.ExprIndex:
		if mb.typeKind(e.Args[0].Type) == hir.TypeMap {
			m := mb.lowerExpr(&e.Args[0])
			k := mb.lowerExpr(&e.Args[1])
			res := mb.fn.Emit(mb.curBlock, OpMapGet, e.Type, 0, "", 0, e.Line, m, k, mb.curMem)
			mb.curMem = res
			return res
		}
		if mb.typeKind(e.Args[0].Type) == hir.TypeArray {
			arrPtr := mb.lowerAddr(&e.Args[0])
			idx := mb.lowerExpr(&e.Args[1])
			eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, e.Args[0].Type, 1, "", 0, e.Line, arrPtr, idx)
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, eptr, mb.curMem)
		}
		if mb.typeKind(e.Args[0].Type) == hir.TypePointer && mb.typeKind(mb.pkg.Types[e.Args[0].Type].Elem) == hir.TypeArray {
			arrPtr := mb.lowerExpr(&e.Args[0])
			mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, arrPtr)
			idx := mb.lowerExpr(&e.Args[1])
			arrTid := mb.pkg.Types[e.Args[0].Type].Elem
			eptr := mb.fn.Emit(mb.curBlock, OpSliceElemAddr, arrTid, 1, "", 0, e.Line, arrPtr, idx)
			return mb.fn.Emit(mb.curBlock, OpLoad, e.Type, 0, "", 0, e.Line, eptr, mb.curMem)
		}
		base := mb.lowerExpr(&e.Args[0])
		idx := mb.lowerExpr(&e.Args[1])
		return mb.fn.Emit(mb.curBlock, OpSliceIndex, e.Type, 0, "", 0, e.Line, base, idx)
	case hir.ExprConvert:
		x := mb.lowerExpr(&e.Args[0])
		return mb.fn.Emit(mb.curBlock, OpConvert, e.Type, 0, "", 0, e.Line, x)
	case hir.ExprPrintln:
		// Go spec: evaluate all arguments left-to-right BEFORE printing any of them
		// (also unpacks multi-value call arguments like `print(f())`).
		vals, argTypes := mb.unpackArgs(e.Args, e.Line)
		for i, av := range vals {
			if i > 0 && e.BoolVal {
				mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_println_space", FlagNonBlocking, e.Line, mb.curMem)
			}
			sym := printlnRuntimeSym(mb.pkg, argTypes[i])
			mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, sym, FlagNonBlocking, e.Line, av, mb.curMem)
		}
		if e.BoolVal {
			mb.curMem = mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_println_nl", FlagNonBlocking, e.Line, mb.curMem)
		}
		return mb.curMem
	default:
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, 0, "", 0, e.Line)
	}
}

func (mb *mirBuilder) ensureBasicTypeID(kind hir.TypeKind, size, align int64) hir.TypeID {
	for i := 1; i < len(mb.pkg.Types); i++ {
		td := mb.pkg.Types[i]
		if td.Kind == kind && td.Size == size {
			return hir.TypeID(i)
		}
	}
	tid := hir.TypeID(len(mb.pkg.Types))
	mb.pkg.Types = append(mb.pkg.Types, hir.TypeDesc{
		Kind:  kind,
		Size:  size,
		Align: align,
	})
	return tid
}

func (mb *mirBuilder) resolveDirectCallSym(e *hir.Expr) string {
	if e.Kind == hir.ExprExtCall {
		for _, ex := range mb.pkg.Externals {
			if ex.Sym == e.ExtSym && ex.LinkNamespace != 0 {
				return ""
			}
		}
		return mb.pkg.Str(e.ExtSym)
	}
	if e.Kind == hir.ExprCall && int(e.FuncRef) < len(mb.pkg.Funcs) {
		callee := &mb.pkg.Funcs[e.FuncRef]
		if callee.Sym != 0 {
			return mb.pkg.Str(callee.Sym)
		}
		if callee.LinkSymbol != 0 {
			return mb.pkg.Str(callee.LinkSymbol)
		}
		return mb.pkg.Str(callee.Name)
	}
	return ""
}

func isSideEffectFreeOnceClosure(f *hir.Expr) bool {
	if f == nil || f.Kind != hir.ExprClosure || f.BoolVal {
		return false
	}
	for i := range f.Args {
		ca := &f.Args[i]
		switch ca.Kind {
		case hir.ExprLocal, hir.ExprConstInt, hir.ExprConstFloat,
			hir.ExprConstBool, hir.ExprConstString, hir.ExprConstNil:
		case hir.ExprAddr:
			if len(ca.Args) != 1 || ca.Args[0].Kind != hir.ExprLocal {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// lowerSyncOnceDo inlines sync.(*Once).Do's atomic done-check fast path at MIR
// lowering time so calls whose f is a pure closure skip both closure allocation
// and calling sync.(*Once).Do on every hit.
func (mb *mirBuilder) lowerSyncOnceDo(e *hir.Expr) ValueID {
	oExpr := &e.Args[0]
	fExpr := &e.Args[1]
	pureClosure := isSideEffectFreeOnceClosure(fExpr)

	oVal := mb.lowerExpr(oExpr)
	var fVal ValueID
	if !pureClosure {
		fVal = mb.lowerExpr(fExpr)
	}
	mb.fn.Emit(mb.curBlock, OpNilCheck, 0, 0, "", 0, e.Line, oVal)

	uint32Tid := mb.ensureBasicTypeID(hir.TypeUint32, 4, 4)
	boolTid := mb.ensureBasicTypeID(hir.TypeBool, 1, 1)
	done := mb.fn.Emit(mb.curBlock, OpCall, uint32Tid, 0, "sync/atomic.LoadUint32", 0, e.Line, oVal, mb.curMem)
	mb.curMem = done
	zero := mb.fn.Emit(mb.curBlock, OpConstInt, uint32Tid, 0, "", 0, e.Line)
	needSlow := mb.fn.Emit(mb.curBlock, OpCmpEq, boolTid, 0, "", 0, e.Line, done, zero)

	slowBlk := mb.fn.NewBlock("once.slow")
	contBlk := mb.fn.NewBlock("once.cont")
	mb.fn.SetBranch(mb.curBlock, needSlow, slowBlk, contBlk)

	fastBlk := mb.curBlock
	fastMem := mb.curMem

	mb.curBlock = slowBlk
	mb.curMem = fastMem
	if pureClosure {
		fVal = mb.lowerExpr(fExpr)
	}
	mSlow := mb.fn.Emit(mb.curBlock, OpCall, 0, 0, "sync.(*Once).doSlow", 0, e.Line, oVal, fVal, mb.curMem)
	slowEndBlk := mb.curBlock
	mb.fn.SetJump(slowEndBlk, contBlk)

	mb.curBlock = contBlk
	preds := mb.fn.Blocks[contBlk].Preds
	margs := make([]ValueID, len(preds))
	for i, p := range preds {
		if p == fastBlk {
			margs[i] = fastMem
		} else {
			margs[i] = mSlow
		}
	}
	mb.curMem = mb.fn.Emit(contBlk, OpPhi, 0, 0, "mem", FlagIsMem, e.Line, margs...)
	return mb.curMem
}

func (mb *mirBuilder) lowerGoStmt(call *hir.Expr, line uint32) {
	// Go spec: evaluate goroutine arguments synchronously in the caller BEFORE spawning.
	switch call.Kind {
	case hir.ExprCall, hir.ExprExtCall:
		args := make([]ValueID, 0, len(call.Args)+1)
		if len(call.Args) >= 2 && call.Args[0].Kind == hir.ExprAddr && len(call.Args[0].Args) == 1 && mb.hasDeferredAddrNilCheck(&call.Args[0].Args[0]) {
			baseVal, steps := mb.evalAddrBase(&call.Args[0].Args[0])
			args = append(args, 0)
			for i := 1; i < len(call.Args); i++ {
				args = append(args, mb.lowerExpr(&call.Args[i]))
			}
			args[0] = mb.finishDeferredAddr(baseVal, steps)
		} else {
			for i := range call.Args {
				args = append(args, mb.lowerExpr(&call.Args[i]))
			}
		}
		args = append(args, mb.curMem)
		var sym string
		if call.Kind == hir.ExprExtCall {
			sym = mb.pkg.Str(call.ExtSym)
		} else if int(call.FuncRef) < len(mb.pkg.Funcs) {
			callee := &mb.pkg.Funcs[call.FuncRef]
			if callee.Sym != 0 {
				sym = mb.pkg.Str(callee.Sym)
			} else {
				sym = mb.pkg.Str(callee.Name)
			}
		}
		mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, sym, 0, line, args...)
	case hir.ExprCallClosure:
		// Support `go func(...) { ... }(args...)` directly by spawning the synthesized closure func with its envPtr!
		if len(call.Args) >= 1 && call.Args[0].Kind == hir.ExprClosure {
			cl := &call.Args[0]
			var envPtr ValueID
			if len(cl.Args) > 0 {
				envStructTid := hir.TypeID(cl.FieldIdx)
				envSz := mb.typeSize(envStructTid)
				if envSz <= 0 {
					envSz = int64(len(cl.Args)+1) * 8
				}
				envPtr = mb.fn.Emit(mb.curBlock, OpHeapAlloc, envStructTid, envSz, ".env", FlagEscapes, line, mb.curMem)
				mb.curMem = envPtr
				for i := range cl.Args {
					// Field 0 is .fn; captures start at field 1.
					fptr := mb.fn.Emit(mb.curBlock, OpFieldAddr, envStructTid, int64(i+1), "", 0, line, envPtr)
					cv := mb.lowerExpr(&cl.Args[i])
					mb.curMem = mb.fn.Emit(mb.curBlock, OpStore, 0, 0, "", 0, line, fptr, cv, mb.curMem)
				}
			} else {
				envPtr = mb.fn.Emit(mb.curBlock, OpConstNil, 0, 0, "", 0, line)
			}
			args := make([]ValueID, 0, len(call.Args)+1)
			args = append(args, envPtr)
			for i := 1; i < len(call.Args); i++ {
				args = append(args, mb.lowerExpr(&call.Args[i]))
			}
			args = append(args, mb.curMem)
			fnSym := mb.pkg.Str(mb.pkg.Funcs[cl.FuncRef].Sym)
			mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, fnSym, 0, line, args...)
			return
		}
		val := mb.lowerExpr(call)
		mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, "", 0, line, val, mb.curMem)
	default:
		val := mb.lowerExpr(call)
		mb.curMem = mb.fn.Emit(mb.curBlock, OpGoSpawn, 0, 0, "", 0, line, val, mb.curMem)
	}
}

func (mb *mirBuilder) findLoop(label hir.StrID) *loopCtx {
	if len(mb.loops) == 0 {
		return nil
	}
	if label == 0 {
		return mb.loops[len(mb.loops)-1]
	}
	for i := len(mb.loops) - 1; i >= 0; i-- {
		if mb.loops[i].label == label {
			return mb.loops[i]
		}
	}
	return mb.loops[len(mb.loops)-1]
}

func (mb *mirBuilder) lowerMinMax(e *hir.Expr) ValueID {
	vals, _ := mb.unpackArgs(e.Args, e.Line)
	if len(vals) == 0 {
		return mb.fn.Emit(mb.curBlock, OpConstInt, e.Type, 0, "", 0, e.Line)
	}
	cur := vals[0]
	cmpOp := OpCmpLt
	if e.Kind == hir.ExprMax {
		cmpOp = OpCmpGt
	}
	ek := mb.typeKind(e.Type)
	for i := 1; i < len(vals); i++ {
		cand := vals[i]
		if ek == hir.TypeFloat32 || ek == hir.TypeFloat64 {
			// Go 1.21+ spec: float min/max propagates NaN and orders -0.0 < +0.0,
			// which matches IEEE 754-2019 llvm.minimum / llvm.maximum (single fmin/fmax).
			intr := "llvm.minimum"
			if e.Kind == hir.ExprMax {
				intr = "llvm.maximum"
			}
			cur = mb.fn.Emit(mb.curBlock, OpIntrinsic, e.Type, -1, intr, 0, e.Line, cur, cand, mb.curMem)
			continue
		}
		var takeCand ValueID
		if ek == hir.TypeString {
			c := mb.fn.Emit(mb.curBlock, OpForeignCall, 0, 0, "__llgo2_str_cmp", FlagNonBlocking, e.Line, cand, cur, mb.curMem)
			mb.curMem = c
			z := mb.fn.Emit(mb.curBlock, OpConstInt, 0, 0, "", 0, e.Line)
			takeCand = mb.fn.Emit(mb.curBlock, cmpOp, 0, 0, "", 0, e.Line, c, z)
		} else {
			takeCand = mb.fn.Emit(mb.curBlock, cmpOp, 0, 0, "", 0, e.Line, cand, cur)
		}
		thenBlk := mb.fn.NewBlock("mm.take")
		elseBlk := mb.fn.NewBlock("mm.keep")
		mergeBlk := mb.fn.NewBlock("mm.merge")
		entryMem := mb.curMem
		mb.fn.SetBranch(mb.curBlock, takeCand, thenBlk, elseBlk)
		mb.fn.SetJump(thenBlk, mergeBlk)
		mb.fn.SetJump(elseBlk, mergeBlk)
		mb.curBlock = mergeBlk
		mb.curMem = mb.fn.Emit(mergeBlk, OpPhi, 0, 0, "mem", FlagIsMem, e.Line, entryMem, entryMem)
		cur = mb.fn.Emit(mergeBlk, OpPhi, e.Type, 0, "", 0, e.Line, cand, cur)
	}
	return cur
}

func (mb *mirBuilder) lowerShortCircuit(e *hir.Expr) ValueID {
	lhs := mb.lowerExpr(&e.Args[0])
	lhsBlk := mb.curBlock
	lhsMem := mb.curMem
	rhsBlk := mb.fn.NewBlock("sc.rhs")
	mergeBlk := mb.fn.NewBlock("sc.merge")
	if e.Op == hir.BinLogAnd {
		mb.fn.SetBranch(lhsBlk, lhs, rhsBlk, mergeBlk)
	} else {
		mb.fn.SetBranch(lhsBlk, lhs, mergeBlk, rhsBlk)
	}
	mb.curBlock = rhsBlk
	mb.curMem = lhsMem
	rhs := mb.lowerExpr(&e.Args[1])
	rhsMem := mb.curMem
	mb.fn.SetJump(mb.curBlock, mergeBlk)

	mb.curBlock = mergeBlk
	mb.curMem = mb.fn.Emit(mergeBlk, OpPhi, 0, 0, "mem", FlagIsMem, e.Line, lhsMem, rhsMem)
	return mb.fn.Emit(mergeBlk, OpPhi, e.Type, 0, "", 0, e.Line, lhs, rhs)
}

func (mb *mirBuilder) unpackArgs(exprs []hir.Expr, line uint32) ([]ValueID, []hir.TypeID) {
	vals := make([]ValueID, 0, len(exprs))
	types := make([]hir.TypeID, 0, len(exprs))
	for i := range exprs {
		arg := &exprs[i]
		if int(arg.Type) < len(mb.pkg.Types) && mb.pkg.Types[arg.Type].Kind == hir.TypeTuple {
			tupFields := mb.pkg.Types[arg.Type].Fields
			tupVal := mb.lowerExpr(arg)
			for fi, tf := range tupFields {
				vals = append(vals, mb.fn.Emit(mb.curBlock, OpExtractTuple, tf.Type, int64(fi), "", 0, line, tupVal))
				types = append(types, tf.Type)
			}
		} else {
			vals = append(vals, mb.lowerExpr(arg))
			types = append(types, arg.Type)
		}
	}
	return vals, types
}

// exprHasCallOrRecv reports whether e contains a function call or channel receive
// (Go spec: len/cap of array or pointer-to-array only evaluates e if it does).
func exprHasCallOrRecv(e *hir.Expr) bool {
	if e == nil {
		return false
	}
	switch e.Kind {
	case hir.ExprCall, hir.ExprExtCall, hir.ExprForeignCall, hir.ExprCallClosure,
		hir.ExprIfaceCall, hir.ExprBuiltin, hir.ExprChanRecv, hir.ExprChanRecvOk:
		return true
	}
	for i := range e.Args {
		if exprHasCallOrRecv(&e.Args[i]) {
			return true
		}
	}
	return false
}

func (mb *mirBuilder) evalLenCapSideEffects(e *hir.Expr) {
	if !exprHasCallOrRecv(e) {
		return
	}
	// Go spec (issue72844): when len/cap's array expression contains calls or
	// channel receives, the ENTIRE expression (including `*` deref on nil) is evaluated.
	_ = mb.lowerExpr(e)
}

func (mb *mirBuilder) appendCallArg(args []ValueID, arg *hir.Expr, line uint32) []ValueID {
	if int(arg.Type) < len(mb.pkg.Types) && mb.pkg.Types[arg.Type].Kind == hir.TypeTuple {
		tupFields := mb.pkg.Types[arg.Type].Fields
		tupVal := mb.lowerExpr(arg)
		for fi, tf := range tupFields {
			args = append(args, mb.fn.Emit(mb.curBlock, OpExtractTuple, tf.Type, int64(fi), "", 0, line, tupVal))
		}
		return args
	}
	return append(args, mb.lowerExpr(arg))
}

func (mb *mirBuilder) typeKind(tid hir.TypeID) hir.TypeKind {
	if int(tid) < len(mb.pkg.Types) {
		return mb.pkg.Types[tid].Kind
	}
	return hir.TypeInvalid
}

func (mb *mirBuilder) typeSize(tid hir.TypeID) int64 {
	if int(tid) < len(mb.pkg.Types) {
		return mb.pkg.Types[tid].Size
	}
	return 8
}

func (mb *mirBuilder) isScalarType(tid hir.TypeID) bool {
	switch mb.typeKind(tid) {
	case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
		return true
	default:
		return false
	}
}

func printlnRuntimeSym(pkg *hir.Package, tid hir.TypeID) string {
	if int(tid) < len(pkg.Types) {
		switch pkg.Types[tid].Kind {
		case hir.TypeBool:
			return "__llgo2_println_bool"
		case hir.TypeString:
			return "__llgo2_println_str"
		case hir.TypeFloat32, hir.TypeFloat64:
			return "__llgo2_println_float"
		case hir.TypeComplex64, hir.TypeComplex128:
			return "__llgo2_println_complex"
		case hir.TypeSlice:
			return "__llgo2_println_slice"
		case hir.TypeInterface:
			return "__llgo2_println_iface"
		case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
			return "__llgo2_println_ptr"
		case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
			return "__llgo2_println_uint"
		}
	}
	return "__llgo2_println_int"
}

func (mb *mirBuilder) lowerUintptrEscapeArg(argExpr *hir.Expr, line uint32, keepAlivePtrs *[]ValueID) ValueID {
	if argExpr.Kind == hir.ExprConvert && len(argExpr.Args) == 1 {
		srcKind := mb.typeKind(argExpr.Args[0].Type)
		if srcKind == hir.TypeUnsafePtr || srcKind == hir.TypePointer {
			rawP := mb.lowerExpr(&argExpr.Args[0])
			*keepAlivePtrs = append(*keepAlivePtrs, rawP)
			return mb.fn.Emit(mb.curBlock, OpConvert, argExpr.Type, 0, "", 0, line, rawP)
		}
		if srcKind >= hir.TypeInt && srcKind <= hir.TypeUint64 {
			// Converting a plain integer (fd, mode, perm, len) to uintptr cannot carry a Go pointer.
			return mb.lowerExpr(argExpr)
		}
	}
	if argExpr.Kind == hir.ExprConstInt {
		return mb.lowerExpr(argExpr)
	}
	uVal := mb.lowerExpr(argExpr)
	rawP := mb.fn.Emit(mb.curBlock, OpConvert, mb.ensureUnsafePtrTypeID(), 0, "", 0, line, uVal)
	*keepAlivePtrs = append(*keepAlivePtrs, rawP)
	return uVal
}

func mapMirBinOp(op hir.BinaryOp) Op {
	switch op {
	case hir.BinAdd:
		return OpAdd
	case hir.BinSub:
		return OpSub
	case hir.BinMul:
		return OpMul
	case hir.BinDiv:
		return OpDiv
	case hir.BinRem:
		return OpRem
	case hir.BinEq:
		return OpCmpEq
	case hir.BinNeq:
		return OpCmpNeq
	case hir.BinLt:
		return OpCmpLt
	case hir.BinLeq:
		return OpCmpLeq
	case hir.BinGt:
		return OpCmpGt
	case hir.BinGeq:
		return OpCmpGeq
	case hir.BinAnd:
		return OpBitAnd
	case hir.BinOr:
		return OpBitOr
	case hir.BinXor:
		return OpBitXor
	case hir.BinShl:
		return OpShl
	case hir.BinShr:
		return OpShr
	default:
		return OpAdd
	}
}
