package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (fe *funcEmitter) emitBinOp(vid mir.ValueID, v *mir.Value, args []mir.ValueID) {
	if len(args) < 2 {
		return
	}
	fi := fe.e.flatOf(v.Type)
	ty := fe.e.tp.wordTy
	if !fi.IsAgg && len(fi.Leaves) == 1 {
		ty = fi.Leaves[0].Ty
	}
	isUns := fe.isUnsigned(v.Type)
	lhs := fe.evalScalar(args[0], ty, isUns)
	rhs := fe.evalScalar(args[1], ty, isUns)

	if isFloatTy(ty) {
		var op uint16
		switch v.Op {
		case mir.OpAdd:
			op = OpFAdd
		case mir.OpSub:
			op = OpFSub
		case mir.OpMul:
			op = OpFMul
		case mir.OpDiv:
			op = OpFDiv
		default:
			op = OpFAdd
		}
		rv := fe.emit(bInst{kind: biPlain, op: op, ty: ty, arg0: lhs, arg1: rhs})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: ty}, tid: v.Type}
		return
	}

	// Promote sub-32-bit integers (i1/i8/i16) to i32 so AArch64 32-bit ALU/div/shift
	// never observes dirty upper bits.
	opTy := ty
	opL, opR := lhs, rhs
	narrowBack := false
	if isIntTy(ty) && intBitWidth(ty) < 32 {
		opTy = TyI32
		opL = fe.coerceScalar(lhs, ty, TyI32, isUns, isUns)
		opR = fe.coerceScalar(rhs, ty, TyI32, isUns, isUns)
		narrowBack = true
	}

	var op uint16
	fl := FlagWrap
	switch v.Op {
	case mir.OpAdd:
		op = OpAdd
	case mir.OpSub:
		op = OpSub
	case mir.OpMul:
		op = OpMul
	case mir.OpDiv:
		fl = FlagNone
		if isUns {
			op = OpUDiv
		} else {
			op = OpSDiv
		}
	case mir.OpRem:
		fl = FlagNone
		if isUns {
			op = OpURem
		} else {
			op = OpSRem
		}
	case mir.OpBitAnd:
		op = OpAnd
		fl = FlagNone
	case mir.OpBitOr:
		op = OpOr
		fl = FlagNone
	case mir.OpBitXor:
		op = OpXor
		fl = FlagNone
	case mir.OpShl:
		op = OpShl
		fl = FlagNone
	case mir.OpShr:
		fl = FlagNone
		if isUns {
			op = OpLShr
		} else {
			op = OpAShr
		}
	default:
		op = OpAdd
	}
	rv := fe.emit(bInst{kind: biPlain, op: op, flags: fl, ty: opTy, arg0: opL, arg1: opR})
	if narrowBack {
		rv = fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: ty, arg0: rv})
	}
	fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: ty}, tid: v.Type}
}

func (fe *funcEmitter) emitCmpOp(vid mir.ValueID, v *mir.Value, args []mir.ValueID) {
	if len(args) < 2 {
		return
	}
	a0Tid := fe.fn.Values[args[0]].Type
	r0 := fe.evalVal(args[0])
	r1 := fe.evalVal(args[1])
	fi := fe.e.flatOf(a0Tid)
	opTy := fe.e.tp.wordTy
	isUns := fe.isUnsigned(a0Tid)
	if (r0.kind == valScalar && isPtrTy(r0.scalar.ty)) || (r1.kind == valScalar && isPtrTy(r1.scalar.ty)) {
		opTy = TyPtrAs0
		isUns = true
	} else if !fi.IsAgg && len(fi.Leaves) == 1 {
		opTy = fi.Leaves[0].Ty
	}
	lhs := fe.evalScalar(args[0], opTy, isUns)
	rhs := fe.evalScalar(args[1], opTy, isUns)

	if isFloatTy(opTy) {
		// Go IEEE-754 float != is UNORDERED (NaN != NaN MUST be true!).
		// Kova's OP_FCMP only has ordered predicates (OEQ..OGE), so emit !(FCmpOEq).
		if v.Op == mir.OpCmpNeq {
			eq := fe.emit(bInst{kind: biPlain, op: OpFCmp, ty: TyI1, extra: FCmpOEq, arg0: lhs, arg1: rhs})
			eqw := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: eq})
			z := fe.emitConstInt(TyI32, 0)
			res := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: eqw, arg1: z})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
			return
		}
		var pred uint16
		switch v.Op {
		case mir.OpCmpEq:
			pred = FCmpOEq
		case mir.OpCmpLt:
			pred = FCmpOLt
		case mir.OpCmpLeq:
			pred = FCmpOLe
		case mir.OpCmpGt:
			pred = FCmpOGt
		case mir.OpCmpGeq:
			pred = FCmpOGe
		}
		res := fe.emit(bInst{kind: biPlain, op: OpFCmp, ty: TyI1, extra: pred, arg0: lhs, arg1: rhs})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
		return
	}

	// Promote sub-32-bit integers to i32 before comparing so upper bits are clean.
	if isIntTy(opTy) && intBitWidth(opTy) < 32 {
		lhs = fe.coerceScalar(lhs, opTy, TyI32, isUns, isUns)
		rhs = fe.coerceScalar(rhs, opTy, TyI32, isUns, isUns)
	}
	var pred uint16
	switch v.Op {
	case mir.OpCmpEq:
		pred = ICmpEq
	case mir.OpCmpNeq:
		pred = ICmpNe
	case mir.OpCmpLt:
		if isUns || isPtrTy(opTy) {
			pred = ICmpULt
		} else {
			pred = ICmpSLt
		}
	case mir.OpCmpLeq:
		if isUns || isPtrTy(opTy) {
			pred = ICmpULe
		} else {
			pred = ICmpSLe
		}
	case mir.OpCmpGt:
		if isUns || isPtrTy(opTy) {
			pred = ICmpUGt
		} else {
			pred = ICmpSGt
		}
	case mir.OpCmpGeq:
		if isUns || isPtrTy(opTy) {
			pred = ICmpUGe
		} else {
			pred = ICmpSGe
		}
	}
	res := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: pred, arg0: lhs, arg1: rhs})
	fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
}

func (fe *funcEmitter) emitIntrinsic(vid mir.ValueID, v *mir.Value, args []mir.ValueID) {
	nArgs := len(args)
	if nArgs > 0 {
		nArgs-- // drop trailing Mem token
	}
	if v.AuxInt == -1 {
		switch v.AuxSym {
		case "llgo2.memcpy":
			if nArgs >= 3 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				s := fe.evalScalar(args[1], TyPtrAs0, true)
				if sz, ok := fe.constIntOf(args[2]); ok && sz >= 0 && sz <= 32 {
					fe.emitInlineCopyBytes(d, s, sz)
					break
				}
				n := fe.evalScalar(args[2], TyI64, true)
				fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{d, s, n}})
			}
		case "llgo2.memmove":
			if nArgs >= 3 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				s := fe.evalScalar(args[1], TyPtrAs0, true)
				if sz, ok := fe.constIntOf(args[2]); ok && sz >= 0 && sz <= 16 {
					fe.emitInlineCopyBytes(d, s, sz)
					break
				}
				n := fe.evalScalar(args[2], TyI64, true)
				// llgo2.memmove is pointer-free (pointer-bearing moves use llgo2.wb_memmove):
				// call libc memmove directly on native targets (matching backend/llvm CreateMemMove),
				// avoiding __llgo2_memmove's redundant double write-barrier check.
				sym := "__llgo2_memmove"
				retTy := TyVoid
				if !fe.e.tp.isWasm && !fe.e.tp.isEmbedded {
					sym = "memmove"
					retTy = TyPtrAs0
				}
				fp := fe.e.getOrDeclareRuntimeProto(sym)
				fe.emit(bInst{kind: biCall, op: OpCall, ty: retTy, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
			}
		case "llgo2.memzero":
			if nArgs >= 2 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				if sz, ok := fe.constIntOf(args[1]); ok && sz >= 0 && sz <= 256 {
					align := uint16(1)
					if nArgs >= 3 {
						if al, okA := fe.constIntOf(args[2]); okA && al >= 1 && al <= 16 {
							align = uint16(al)
						}
					}
					fe.emitInlineZeroBytes(d, sz, align)
					break
				}
				n := fe.evalScalar(args[1], TyI64, true)
				z := fe.emitConstInt(TyI8, 0)
				fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemset, poolArgs: []int32{d, z, n}})
			}
		case "llgo2.wb_ptr":
			if nArgs >= 2 && fe.e.tp.isNativeGoGC && !fe.isLocalAddr(args[0]) {
				addr := fe.evalScalar(args[0], TyPtrAs0, true)
				nv := fe.evalScalar(args[1], TyPtrAs0, true)
				fe.emitWBBeforeStore(addr, valRep{kind: valScalar, scalar: kval{vid: nv, ty: TyPtrAs0}}, 0)
			}
		case "llgo2.wb_memmove":
			if nArgs >= 3 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				s := fe.evalScalar(args[1], TyPtrAs0, true)
				n := fe.evalScalar(args[2], TyI64, true)
				fp := fe.e.getOrDeclareProto("__llgo2_memmove")
				if !fe.e.tp.isNativeGoGC || fe.isLocalAddr(args[0]) {
					fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
					break
				}
				on := fe.emitLoadWBEnabled()
				slowBB := fe.newBlock()
				fastBB := fe.newBlock()
				contBB := fe.newBlock()
				fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: fastBB}

				fe.curBB = slowBB
				wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_range")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{d, n}})
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{d, n}})
				fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

				fe.curBB = fastBB
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
				fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: contBB}

				fe.curBB = contBB
			}
		case "llgo2.wb_memzero":
			if nArgs >= 2 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				n := fe.evalScalar(args[1], TyI64, true)
				if !fe.isLocalAddr(args[0]) {
					fe.emitWBRange(d, n)
				}
				if sz, ok := fe.constIntOf(args[1]); ok && sz >= 0 && sz <= 256 {
					fe.emitInlineZeroBytes(d, sz, 1)
					break
				}
				z := fe.emitConstInt(TyI8, 0)
				fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemset, poolArgs: []int32{d, z, n}})
			}
		case "llgo2.assume":
			if nArgs >= 1 {
				c := fe.evalCond(args[0])
				fe.emit(bInst{kind: biPlain, op: OpAssume, ty: TyVoid, arg0: c})
			}
		case "llgo2.store_zero64":
			if nArgs >= 1 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				z := fe.emitConstInt(TyI64, 0)
				fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: d, arg1: z})
			}
		case "llgo2.store_zero128":
			if nArgs >= 1 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				z := fe.emitConstInt(TyI64, 0)
				fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: d, arg1: z})
				d8 := fe.emitPtrAddConst(d, 8)
				fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: d8, arg1: z})
			}
		case "llgo2.atomic_load_ptr_acq":
			if nArgs >= 1 {
				addr := fe.evalScalar(args[0], TyPtrAs0, true)
				var lv int32
				if fe.e.tp.isWasm || fe.e.tp.isEmbedded {
					lv = fe.emitLoadScalar(addr, TyPtrAs0, false)
				} else {
					lv = fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: TyPtrAs0, extra: OrdAcquire, arg0: addr})
				}
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: lv, ty: TyPtrAs0}, tid: v.Type}
			}
		case "llgo2.memcmp":
			if nArgs >= 3 {
				a := fe.evalScalar(args[0], TyPtrAs0, true)
				b := fe.evalScalar(args[1], TyPtrAs0, true)
				n := fe.evalScalar(args[2], fe.e.tp.wordTy, true)
				fp := fe.e.getOrDeclareProto("memcmp")
				rv := fe.emit(bInst{kind: biCall, op: OpCall, ty: TyI32, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{a, b, n}})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: TyI32}, tid: v.Type}
			}
		case "llgo2.wymix":
			if nArgs >= 2 {
				x := fe.evalScalar(args[0], TyI64, true)
				y := fe.evalScalar(args[1], TyI64, true)
				lo := fe.emit(bInst{kind: biPlain, op: OpMul, flags: FlagWrap, ty: TyI64, arg0: x, arg1: y})
				hi := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI64, extra: IntrinUMulH, poolArgs: []int32{x, y}})
				res := fe.emit(bInst{kind: biPlain, op: OpXor, ty: TyI64, arg0: lo, arg1: hi})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI64}, tid: v.Type}
			}
		case "llgo2.frameaddress":
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: fe.emitNullPtr(), ty: TyPtrAs0}, tid: v.Type}
		case "llgo2.tls_ptr":
			tv := fe.getTlsPtr()
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: tv, ty: TyPtrAs0}, tid: v.Type}
		case "llgo2.bitcast":
			if nArgs >= 1 {
				dstFi := fe.e.flatOf(v.Type)
				if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
					dstTy := dstFi.Leaves[0].Ty
					srcFi := fe.e.flatOf(fe.fn.Values[args[0]].Type)
					srcTy := dstTy
					if !srcFi.IsAgg && len(srcFi.Leaves) == 1 {
						srcTy = srcFi.Leaves[0].Ty
					}
					srcV := fe.evalScalar(args[0], srcTy, fe.isUnsigned(fe.fn.Values[args[0]].Type))
					bv := srcV
					if srcTy != dstTy {
						bv = fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: dstTy, arg0: srcV})
					}
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: dstTy}, tid: v.Type}
				}
			}
		default:
			if strings.HasPrefix(v.AuxSym, "llgo2.atomic.") {
				fe.emitCoreAtomicIntrinsic(vid, v.AuxSym, args[:nArgs])
			} else if strings.HasPrefix(v.AuxSym, "llvm.") {
				fe.emitPortableLLVMIntrinsic(vid, v.AuxSym, args[:nArgs])
			}
		}
		return
	}

	switch directive.BuiltinOp(v.AuxInt) {
	case directive.BuiltinFuncAddr, directive.BuiltinFuncPCABI0:
		if nArgs >= 1 {
			a0 := args[0]
			td := fe.typeDesc(fe.fn.Values[a0].Type)
			isFuncVal := td != nil && td.Kind == hir.TypeSignature
			var fv int32
			if !isFuncVal && td != nil && td.Kind == hir.TypeInterface {
				ir := fe.evalVal(a0)
				if ir.kind == valTuple && len(ir.elems) >= 2 {
					fv = ir.elems[1].vid
				} else {
					fv = fe.emitNullPtr()
				}
				isFuncVal = true
			} else {
				fv = fe.evalScalar(a0, TyPtrAs0, true)
			}
			resPtr := fv
			if isFuncVal {
				nullP := fe.emitNullPtr()
				nonNull := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fv, arg1: nullP})
				ldBB := fe.newBlock()
				joinBB := fe.newBlock()
				pRes := fe.addBlockParam(joinBB, TyPtrAs0)
				fe.blocks[fe.curBB].term = bTerm{
					kind:    btBr,
					cond:    nonNull,
					target0: ldBB,
					target1: joinBB,
					args1:   []int32{nullP},
				}
				fe.curBB = ldBB
				loaded := fe.emitLoadScalar(fv, TyPtrAs0, false)
				fe.blocks[ldBB].term = bTerm{kind: btJmp, target0: joinBB, args0: []int32{loaded}}
				fe.curBB = joinBB
				resPtr = pRes
			}
			dstFi := fe.e.flatOf(v.Type)
			dstTy := TyPtrAs0
			if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
				dstTy = dstFi.Leaves[0].Ty
			}
			cv := fe.coerceScalar(resPtr, TyPtrAs0, dstTy, true, true)
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstTy}, tid: v.Type}
		}
	case directive.BuiltinInternalKeepAlive:
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinAsmBarrier})
	}
}

func (fe *funcEmitter) emitCoreAtomicIntrinsic(vid mir.ValueID, sym string, args []mir.ValueID) {
	parts := strings.Split(sym[len("llgo2.atomic."):], ".")
	if len(parts) != 3 || len(args) < 1 {
		return
	}
	kind, width, ord := parts[0], parts[1], parts[2]
	var valTy uint16
	switch width {
	case "8":
		valTy = TyI8
	case "32":
		valTy = TyI32
	case "64":
		valTy = TyI64
	case "word":
		valTy = fe.e.tp.wordTy
	case "ptr":
		valTy = TyPtrAs0
	default:
		return
	}
	var ordVal uint16 = OrdSeqCst
	switch ord {
	case "seqcst":
		ordVal = OrdSeqCst
	case "acq":
		ordVal = OrdAcquire
	case "rel":
		ordVal = OrdRelease
	case "mono":
		ordVal = OrdRelaxed
	}
	addr := fe.evalScalar(args[0], TyPtrAs0, true)
	dstTid := fe.fn.Values[vid].Type
	dstFi := fe.e.flatOf(dstTid)
	dstUns := fe.isUnsigned(dstTid)

	assignRes := func(raw int32, rawTy uint16) {
		if dstTid == 0 || dstFi.Size == 0 || len(dstFi.Leaves) == 0 {
			fe.vals[vid] = valRep{kind: valNone, tid: dstTid}
			return
		}
		dstTy := dstFi.Leaves[0].Ty
		cv := fe.coerceScalar(raw, rawTy, dstTy, dstUns, dstUns)
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstTy}, tid: dstTid}
	}

	switch kind {
	case "load":
		v := fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: valTy, extra: ordVal, arg0: addr})
		assignRes(v, valTy)
	case "store":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: ordVal, arg0: addr, arg1: v})
	case "add":
		if len(args) < 2 {
			return
		}
		d := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicAdd, ty: valTy, extra: ordVal, arg0: addr, arg1: d})
		// Go atomic.Add returns NEW value; Kova OP_ATOMIC_ADD returns OLD value.
		var nv int32
		if intBitWidth(valTy) < 32 {
			ow := fe.coerceScalar(oldV, valTy, TyI32, true, true)
			dw := fe.coerceScalar(d, valTy, TyI32, true, true)
			sw := fe.emit(bInst{kind: biPlain, op: OpAdd, flags: FlagWrap, ty: TyI32, arg0: ow, arg1: dw})
			nv = fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: valTy, arg0: sw})
		} else {
			nv = fe.emit(bInst{kind: biPlain, op: OpAdd, flags: FlagWrap, ty: valTy, arg0: oldV, arg1: d})
		}
		assignRes(nv, valTy)
	case "xchg":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicXchg, ty: valTy, extra: ordVal, arg0: addr, arg1: v})
		assignRes(oldV, valTy)
	case "and":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicAnd, ty: valTy, extra: ordVal, arg0: addr, arg1: v})
		assignRes(oldV, valTy)
	case "or":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicOr, ty: valTy, extra: ordVal, arg0: addr, arg1: v})
		assignRes(oldV, valTy)
	case "cas":
		if len(args) < 3 {
			return
		}
		oldV := fe.evalScalar(args[1], valTy, false)
		newV := fe.evalScalar(args[2], valTy, false)
		prev := fe.emit(bInst{kind: biAtomicCAS, op: OpAtomicCAS, ty: valTy, extra: ordVal, arg0: addr, poolArgs: []int32{oldV, newV}})
		// Go atomic.CompareAndSwap returns bool (prev == oldV).
		var cmp int32
		if isIntTy(valTy) && intBitWidth(valTy) < 32 {
			pw := fe.coerceScalar(prev, valTy, TyI32, true, true)
			ow := fe.coerceScalar(oldV, valTy, TyI32, true, true)
			cmp = fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: pw, arg1: ow})
		} else {
			cmp = fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: prev, arg1: oldV})
		}
		assignRes(cmp, TyI1)
	}
}

func (fe *funcEmitter) emitPortableLLVMIntrinsic(vid mir.ValueID, sym string, args []mir.ValueID) {
	isMem := func(pfx string) bool {
		return sym == pfx || (len(sym) > len(pfx) && strings.HasPrefix(sym, pfx) && sym[len(pfx)] == '.')
	}
	if len(args) >= 3 && (isMem("llvm.memset") || isMem("llvm.memmove") || isMem("llvm.memcpy")) {
		d := fe.evalScalar(args[0], TyPtrAs0, true)
		n := fe.evalScalar(args[2], TyI64, true)
		switch {
		case isMem("llvm.memset"):
			val := fe.evalScalar(args[1], TyI32, true)
			fp := fe.e.getOrDeclareProto("memset")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, val, n}})
		case isMem("llvm.memmove"):
			s := fe.evalScalar(args[1], TyPtrAs0, true)
			fp := fe.e.getOrDeclareProto("__llgo2_memmove")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
		default:
			s := fe.evalScalar(args[1], TyPtrAs0, true)
			fp := fe.e.getOrDeclareProto("memcpy")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
		}
		return
	}

	dstTid := fe.fn.Values[vid].Type
	dstFi := fe.e.flatOf(dstTid)
	dstTy := TyVoid
	if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
		dstTy = dstFi.Leaves[0].Ty
	}

	emit1 := func(iid uint16) {
		if len(args) < 1 || dstTy == TyVoid {
			return
		}
		a0 := fe.evalScalar(args[0], dstTy, true)
		rv := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: dstTy, extra: iid, poolArgs: []int32{a0}})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
	}
	emit2 := func(iid uint16) {
		if len(args) < 2 || dstTy == TyVoid {
			return
		}
		a0 := fe.evalScalar(args[0], dstTy, false)
		a1 := fe.evalScalar(args[1], dstTy, false)
		rv := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: dstTy, extra: iid, poolArgs: []int32{a0, a1}})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
	}

	// Normalize overloaded suffix like "llvm.sqrt.f64" -> "llvm.sqrt".
	baseSym := sym
	if idx := strings.LastIndexByte(sym, '.'); idx > 4 {
		sfx := sym[idx+1:]
		if sfx == "f32" || sfx == "f64" || sfx == "i8" || sfx == "i16" || sfx == "i32" || sfx == "i64" {
			baseSym = sym[:idx]
		}
	}

	switch baseSym {
	case "llvm.sqrt":
		emit1(IntrinFSqrt)
	case "llvm.fabs":
		emit1(IntrinFAbs)
	case "llvm.floor":
		emit1(IntrinFFloor)
	case "llvm.ceil":
		emit1(IntrinFCeil)
	case "llvm.trunc":
		emit1(IntrinFTrunc)
	case "llvm.rint":
		emit1(IntrinFRint)
	case "llvm.copysign":
		emit2(IntrinFCopysign)
	case "llvm.minnum":
		emit2(IntrinFMin)
	case "llvm.minimum":
		emit2(IntrinFMinimum)
	case "llvm.maxnum":
		emit2(IntrinFMax)
	case "llvm.maximum":
		emit2(IntrinFMaximum)
	case "llvm.fma":
		if len(args) >= 3 && dstTy != TyVoid {
			a0 := fe.evalScalar(args[0], dstTy, false)
			a1 := fe.evalScalar(args[1], dstTy, false)
			a2 := fe.evalScalar(args[2], dstTy, false)
			rv := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: dstTy, extra: IntrinFma, poolArgs: []int32{a0, a1, a2}})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
		}
	case "llvm.ctlz", "llvm.cttz", "llvm.ctpop", "llvm.bswap", "llvm.bitreverse":
		if len(args) < 1 || dstTy == TyVoid {
			return
		}
		// Kova's AArch64 (intrin_a64.taut:49-87) and x86_64 (intrin_x64.taut:124-135)
		// emitters only distinguish >=64-bit vs 32-bit for CLZ/CTZ/POPCNT/BITREV,
		// emitting 32-bit instructions for i8/i16 (e.g. `rbit w` without `lsr #16/#24`,
		// zeroing the low 16/8 bits of bits.Reverse16/Reverse8). Widen i8/i16 inputs
		// explicitly to i32 before issuing the intrinsic.
		argTid := fe.fn.Values[args[0]].Type
		argFi := fe.e.flatOf(argTid)
		argTy := dstTy
		if !argFi.IsAgg && len(argFi.Leaves) == 1 && isIntTy(argFi.Leaves[0].Ty) {
			argTy = argFi.Leaves[0].Ty
		}
		argBW := intBitWidth(argTy)
		a0 := fe.evalScalar(args[0], argTy, true)
		var res int32
		var resTy uint16
		switch baseSym {
		case "llvm.bitreverse":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				r32 := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinBitrev, poolArgs: []int32{w}})
				sh := fe.emitConstInt(TyI32, uint64(32-argBW))
				res = fe.emit(bInst{kind: biPlain, op: OpLShr, ty: TyI32, arg0: r32, arg1: sh})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinBitrev, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.ctlz":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				c32 := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinClz, poolArgs: []int32{w}})
				adj := fe.emitConstInt(TyI32, uint64(32-argBW))
				res = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI32, arg0: c32, arg1: adj})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinClz, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.cttz":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				guard := fe.emitConstInt(TyI32, uint64(1)<<uint(argBW))
				w = fe.emit(bInst{kind: biPlain, op: OpOr, ty: TyI32, arg0: w, arg1: guard})
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinCtz, poolArgs: []int32{w}})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinCtz, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.ctpop":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinPopcnt, poolArgs: []int32{w}})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinPopcnt, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.bswap":
			if argBW <= 8 {
				res = a0
				resTy = argTy
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinBswap, poolArgs: []int32{a0}})
				resTy = argTy
			}
		}
		rv := fe.coerceScalar(res, resTy, dstTy, true, true)
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
	}
}
