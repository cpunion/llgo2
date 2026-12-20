package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (fe *funcEmitter) emitDirectCall(vid mir.ValueID, v *mir.Value, args []mir.ValueID, mirBI int) {
	nCallArgs := len(args)
	if nCallArgs > 0 {
		nCallArgs-- // drop trailing Mem token
	}
	sym := v.AuxSym
	if sym == "" {
		fe.emitCallOrInvoke(fe.e.getOrDeclareProto("__llgo2_panic_nil"), nil, mirBI, nil, 0, 0)
		return
	}
	if sym == "__llgo2_tsan_acquire" || sym == "__llgo2_tsan_release" {
		return
	}
	if sym == "__llgo2_tls_ptr" {
		tv := fe.getTlsPtr()
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: tv, ty: TyPtrAs0}, tid: v.Type}
		return
	}
	if sym == "__llgo2_memclr" && nCallArgs >= 2 {
		d := fe.evalScalar(args[0], TyPtrAs0, true)
		if sz, ok := fe.constIntOf(args[1]); ok && sz >= 0 && sz <= 256 {
			fe.emitInlineZeroBytes(d, sz, 1)
			return
		}
		n := fe.evalScalar(args[1], TyI64, true)
		z := fe.emitConstInt(TyI8, 0)
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemset, poolArgs: []int32{d, z, n}})
		return
	}
	if (sym == "__llgo2_coro_nosuspend_enter" || sym == "__llgo2_coro_nosuspend_exit") &&
		!fe.e.tp.isWasm && !fe.e.tp.isEmbedded && fe.e.tp.ptrSize == 8 {
		tls := fe.getTlsPtr()
		dSlot := fe.emitPtrAddConst(tls, 48)
		eSlot := fe.emitPtrAddConst(tls, 52)
		one32 := fe.emitConstInt(TyI32, 1)
		if sym == "__llgo2_coro_nosuspend_enter" {
			dv := fe.emitLoadScalar(dSlot, TyI32, false)
			fe.emitStoreScalar(dSlot, fe.emit(bInst{kind: biPlain, op: OpAdd, flags: FlagWrap, ty: TyI32, arg0: dv, arg1: one32}), TyI32, false)
			ev := fe.emitLoadScalar(eSlot, TyI32, false)
			fe.emitStoreScalar(eSlot, fe.emit(bInst{kind: biPlain, op: OpAdd, flags: FlagWrap, ty: TyI32, arg0: ev, arg1: one32}), TyI32, false)
		} else {
			zero32 := fe.emitConstInt(TyI32, 0)
			dv := fe.emitLoadScalar(dSlot, TyI32, false)
			dPos := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpSGt, arg0: dv, arg1: zero32})
			dDec := fe.emit(bInst{kind: biPlain, op: OpSub, flags: FlagWrap, ty: TyI32, arg0: dv, arg1: one32})
			fe.emitStoreScalar(dSlot, fe.emit(bInst{kind: biSelect, op: OpSelect, ty: TyI32, poolArgs: []int32{dPos, dDec, dv}}), TyI32, false)
			ev := fe.emitLoadScalar(eSlot, TyI32, false)
			ePos := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpSGt, arg0: ev, arg1: zero32})
			eDec := fe.emit(bInst{kind: biPlain, op: OpSub, flags: FlagWrap, ty: TyI32, arg0: ev, arg1: one32})
			fe.emitStoreScalar(eSlot, fe.emit(bInst{kind: biSelect, op: OpSelect, ty: TyI32, poolArgs: []int32{ePos, eDec, ev}}), TyI32, false)
		}
		return
	}

	// L6: Direct single-instruction float<->int bitcast for math.Float*bits (even at -O0/-O1).
	if nCallArgs == 1 {
		switch sym {
		case "math.Float32bits":
			src := fe.evalScalar(args[0], TyF32, false)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI32, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyI32}, tid: v.Type}
			return
		case "math.Float32frombits":
			src := fe.evalScalar(args[0], TyI32, true)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyF32, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyF32}, tid: v.Type}
			return
		case "math.Float64bits":
			src := fe.evalScalar(args[0], TyF64, false)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyI64}, tid: v.Type}
			return
		case "math.Float64frombits":
			src := fe.evalScalar(args[0], TyI64, true)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyF64, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyF64}, tid: v.Type}
			return
		}
	}

	// Inline TLS-backed coroutine & dstack helpers identically to LLVM/Tier-0.
	if v.Op == mir.OpForeignCall {
		switch sym {
		case "__llgo2_coro_get_susp":
			tls := fe.getTlsPtr()
			slot := fe.emitPtrAddConst(tls, 8)
			p := fe.emitLoadScalar(slot, TyPtrAs0, false)
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			return
		case "__llgo2_coro_set_susp":
			if nCallArgs >= 1 {
				tls := fe.getTlsPtr()
				slot := fe.emitPtrAddConst(tls, 8)
				p := fe.evalScalar(args[0], TyPtrAs0, true)
				fe.emitStoreScalar(slot, p, TyPtrAs0, false)
			}
			return
		case "__llgo2_dstack_push":
			if nCallArgs >= 2 {
				tls := fe.getTlsPtr()
				pay := fe.evalScalar(args[0], TyI64, true)
				bm := fe.evalScalar(args[1], TyI64, true)
				if fe.e.tp.ptrSize == 8 && !fe.e.tp.isWasm && !fe.e.tp.isEmbedded &&
					fe.fn.Values[args[0]].Op == mir.OpConstInt && fe.fn.Values[args[0]].AuxInt >= 0 {
					payConst := (uint64(fe.fn.Values[args[0]].AuxInt) + 7) &^ 7
					totalAligned := (32 + payConst + 15) &^ 15
					spSlot := fe.emitPtrAddConst(tls, 56)
					endSlot := fe.emitPtrAddConst(tls, 64)
					topSlot := fe.emitPtrAddConst(tls, 72)
					sp := fe.emitLoadScalar(spSlot, TyPtrAs0, false)
					end := fe.emitLoadScalar(endSlot, TyPtrAs0, false)
					endI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: end})
					spI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: sp})
					avail := fe.emit(bInst{kind: biPlain, op: OpSub, flags: FlagWrap, ty: TyI64, arg0: endI, arg1: spI})
					needV := fe.emitConstInt(TyI64, totalAligned)
					fits := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpUGe, arg0: avail, arg1: needV})

					fastBB := fe.newBlock()
					slowBB := fe.newBlock()
					joinBB := fe.newBlock()
					resParam := fe.addBlockParam(joinBB, TyPtrAs0)
					fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: fits, target0: fastBB, target1: slowBB}

					fe.curBB = fastBB
					oldTop := fe.emitLoadScalar(topSlot, TyPtrAs0, false)
					fe.emitStoreScalar(sp, oldTop, TyPtrAs0, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(sp, 8), bm, TyI64, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(sp, 16), fe.emitConstInt(TyI64, payConst>>3), TyI64, false)
					if payConst > 0 {
						payloadP := fe.emitPtrAddConst(sp, 32)
						fe.emitZeroMem(payloadP, int64(payConst))
					}
					nextSp := fe.emitPtrAddConst(sp, int64(totalAligned))
					fe.emitStoreScalar(spSlot, nextSp, TyPtrAs0, false)
					fe.emitStoreScalar(topSlot, sp, TyPtrAs0, false)
					fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: joinBB, args0: []int32{sp}}

					fe.curBB = slowBB
					slowFn := fe.e.getOrDeclareProto("__llgo2_dstack_push_slow")
					slowFrame := fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(slowFn.KirFuncIdx), poolArgs: []int32{tls, fe.emitConstInt(TyI64, payConst), bm}})
					fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: joinBB, args0: []int32{slowFrame}}

					fe.curBB = joinBB
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: resParam, ty: TyPtrAs0}, tid: v.Type}
					return
				}
				fp := fe.e.getOrDeclareProto("__llgo2_dstack_push_slow")
				rv := fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{tls, pay, bm}})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: TyPtrAs0}, tid: v.Type}
			}
			return
		case "__llgo2_dstack_pop":
			if nCallArgs >= 1 {
				tls := fe.getTlsPtr()
				frameP := fe.evalScalar(args[0], TyPtrAs0, true)
				if fe.e.tp.ptrSize == 8 && !fe.e.tp.isWasm && !fe.e.tp.isEmbedded {
					cmPtr := fe.emitPtrAddConst(frameP, 20)
					cm := fe.emitLoadScalar(cmPtr, TyI32, false)
					isFast := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: cm, arg1: fe.emitConstInt(TyI32, 0)})
					fastBB := fe.newBlock()
					slowBB := fe.newBlock()
					joinBB := fe.newBlock()
					fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: isFast, target0: fastBB, target1: slowBB}

					fe.curBB = fastBB
					prevF := fe.emitLoadScalar(frameP, TyPtrAs0, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(tls, 72), prevF, TyPtrAs0, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(tls, 56), frameP, TyPtrAs0, false)
					fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: joinBB}

					fe.curBB = slowBB
					slowFn := fe.e.getOrDeclareProto("__llgo2_dstack_pop_slow")
					fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(slowFn.KirFuncIdx), poolArgs: []int32{tls, frameP}})
					fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: joinBB}

					fe.curBB = joinBB
					return
				}
				fp := fe.e.getOrDeclareProto("__llgo2_dstack_pop_slow")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{tls, frameP}})
			}
			return
		case "__llgo2_dstack_get_top":
			tls := fe.getTlsPtr()
			slot := fe.emitPtrAddConst(tls, 72)
			p := fe.emitLoadScalar(slot, TyPtrAs0, false)
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			return
		case "__llgo2_coro_select_resume":
			if nCallArgs >= 2 {
				childP := fe.evalScalar(args[0], TyPtrAs0, true)
				outChosenP := fe.evalScalar(args[1], TyPtrAs0, true)
				nCaseArgs := nCallArgs - 2
				ncases := nCaseArgs / 3
				arrPtr := fe.emitNullPtr()
				if nCaseArgs > 0 {
					slot := fe.emitEntryStackSlot(int64(nCaseArgs)*fe.e.tp.ptrSize, fe.e.tp.ptrSize)
					for k := 0; k < nCaseArgs; k++ {
						ar := fe.evalVal(args[2+k])
						var pv int32
						if ar.kind == valScalar && isPtrTy(ar.scalar.ty) {
							pv = ar.scalar.vid
						} else {
							pv = fe.emitNullPtr()
						}
						ep := fe.emitPtrAddConst(slot, int64(k)*fe.e.tp.ptrSize)
						fe.emitStoreScalar(ep, pv, TyPtrAs0, false)
					}
					arrPtr = slot
				}
				selResFn := fe.e.getOrDeclareProto("__llgo2_coro_select_resume")
				ncVal := fe.emitConstInt(TyI64, uint64(ncases))
				maskVal := fe.emitConstInt(TyI64, uint64(v.AuxInt))
				rv := fe.emitCallOrInvoke(selResFn, []int32{childP, outChosenP, arrPtr, ncVal, maskVal}, mirBI, selResFn.RetLeaves, selResFn.RetSize, selResFn.RetAlign)
				var rvid int32
				if len(rv) > 0 {
					rvid = rv[0]
				} else {
					rvid = fe.emitConstInt(TyI32, 0)
				}
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rvid, ty: TyI32}, tid: v.Type}
			}
			return
		case "__llgo2_dstack_eh_anchor":
			if nCallArgs >= 1 {
				anchor := fe.evalScalar(args[0], TyPtrAs0, true)
				if fe.ehCatchPtr >= 0 {
					slot := fe.emitPtrAddConst(fe.ehCatchPtr, 40)
					fe.emitStoreScalar(slot, anchor, TyPtrAs0, false)
				} else if fe.panicFramePtr >= 0 {
					slot := fe.emitPtrAddConst(fe.panicFramePtr, 16)
					fe.emitStoreScalar(slot, anchor, TyPtrAs0, false)
				}
			}
			return
		}
	}

	// Inline TLAB bump-pointer fast path for constant small Go GC allocations
	// (`__llgo2_alloc` / `__llgo2_alloc_gc`, <= 128B) matching LLVM's
	// run_inline_tlab_alloc (backend/llvm/cshim_session.cpp:1572).
	if (sym == "__llgo2_alloc" || sym == "__llgo2_alloc_gc") && fe.tryEmitInlineTLAB(vid, v, sym, args[:nCallArgs], mirBI) {
		return
	}

	fp := fe.e.getOrDeclareProto(sym)
	if fp == nil {
		// Undeclared external symbol: synthesize scalar proto from call site.
		var pTys []uint16
		var pDescs []paramSlotDesc
		for k := 0; k < nCallArgs; k++ {
			ar := fe.evalVal(args[k])
			if ar.kind == valScalar && isPtrTy(ar.scalar.ty) {
				desc := paramSlotDesc{
					KirStart: len(pTys),
					KirCount: 1,
					Leaves:   []flatLeaf{{Offset: 0, Ty: TyPtrAs0}},
				}
				pTys = append(pTys, TyPtrAs0)
				pDescs = append(pDescs, desc)
				continue
			}
			fi := fe.e.flatOf(fe.fn.Values[args[k]].Type)
			desc := paramSlotDesc{KirStart: len(pTys), Tid: fe.fn.Values[args[k]].Type}
			if !fi.IsAgg && len(fi.Leaves) == 1 {
				desc.KirCount = 1
				desc.Leaves = fi.Leaves
				pTys = append(pTys, fi.Leaves[0].Ty)
			} else {
				desc.KirCount = len(fi.Leaves)
				desc.Leaves = fi.Leaves
				for _, lf := range fi.Leaves {
					pTys = append(pTys, lf.Ty)
				}
			}
			pDescs = append(pDescs, desc)
		}
		var rTys []uint16
		var rLeaves []flatLeaf
		if v.Type != 0 {
			rfi := fe.e.flatOf(v.Type)
			rLeaves = rfi.Leaves
			for _, lf := range rfi.Leaves {
				rTys = append(rTys, lf.Ty)
			}
		}
		fp = &funcProto{
			Sym:             sym,
			CC:              CCC,
			KirParamTys:     pTys,
			KirRetTys:       rTys,
			RetLeaves:       rLeaves,
			FixedParamCount: -1,
			Params:          pDescs,
		}
		fe.e.registerExternProto(fp)
	}

	var callArgs []int32
	var goSRetSlot int32 = -1
	if fp.GoSRet {
		if fe.directSRetCall[vid] && fe.sretPtr >= 0 && fe.fp != nil && fe.fp.GoSRet && fp.RetSize == fe.fp.RetSize {
			goSRetSlot = fe.sretPtr
		} else {
			goSRetSlot = fe.emitEntryStackSlot(fp.RetSize, fp.RetAlign)
		}
		callArgs = append(callArgs, goSRetSlot)
	}

	for k := 0; k < nCallArgs; k++ {
		aid := args[k]
		if k < len(fp.Params) {
			pd := fp.Params[k]
			if v.Op == mir.OpForeignCall && fe.typeDesc(fe.fn.Values[aid].Type) != nil && fe.typeDesc(fe.fn.Values[aid].Type).Kind == hir.TypeSignature {
				fv := fe.evalScalar(aid, TyPtrAs0, true)
				rawFn := fe.emitLoadScalar(fv, TyPtrAs0, false)
				callArgs = append(callArgs, rawFn)
				continue
			}
			if pd.Indirect {
				ar := fe.evalVal(aid)
				afi := fe.e.flatOf(pd.Tid)
				slot := fe.emitEntryStackSlot(afi.Size, afi.Align)
				fe.emitStoreToPtr(slot, ar, pd.Tid, false)
				callArgs = append(callArgs, slot)
			} else if pd.KirCount == 0 {
				continue
			} else if pd.KirCount == 1 {
				pty := fp.KirParamTys[pd.KirStart]
				callArgs = append(callArgs, fe.evalScalar(aid, pty, fe.isUnsigned(fe.fn.Values[aid].Type)))
			} else {
				ar := fe.evalVal(aid)
				els := fe.flattenValToLeaves(ar, pd.Leaves)
				for _, el := range els {
					callArgs = append(callArgs, el.vid)
				}
			}
		} else if fp.Variadic {
			// C variadic argument default promotions: float->double, i1/i8/i16->i32.
			ar := fe.evalVal(aid)
			if ar.kind == valScalar {
				ty := ar.scalar.ty
				val := ar.scalar.vid
				if ty == TyF32 {
					val = fe.emit(bInst{kind: biPlain, op: OpFExt, ty: TyF64, arg0: val})
				} else if isIntTy(ty) && intBitWidth(ty) < 32 {
					val = fe.coerceScalar(val, ty, TyI32, fe.isUnsigned(fe.fn.Values[aid].Type), false)
				}
				callArgs = append(callArgs, val)
			}
		}
	}
	for len(callArgs) < len(fp.KirParamTys) {
		callArgs = append(callArgs, fe.emitZeroScalar(fp.KirParamTys[len(callArgs)]))
	}

	wrapC := v.Op == mir.OpForeignCall && (v.Flags&mir.FlagCWrapSafe) != 0
	inlineCWrap := wrapC && !fe.e.tp.isWasm && !fe.e.tp.isEmbedded && fe.e.tp.ptrSize == 8
	if wrapC && (v.Flags&mir.FlagNoEnterC) == 0 {
		if inlineCWrap {
			tls := fe.getTlsPtr()
			mPtr := fe.emitLoadScalar(fe.emitPtrAddConst(tls, 24), TyPtrAs0, false)
			fe.emitStoreScalar(mPtr, fe.emitConstInt(TyI64, 1), TyI64, false)
			fe.activeCMState = mPtr
		} else {
			ent := fe.e.getOrDeclareProto("__llgo2_enter_c")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(ent.KirFuncIdx)})
		}
	}

	retVals := fe.emitCallOrInvoke(fp, callArgs, mirBI, fp.RetLeaves, fp.RetSize, fp.RetAlign)

	if wrapC && (v.Flags&mir.FlagNoExitC) == 0 {
		if inlineCWrap {
			mPtr := fe.activeCMState
			if mPtr < 0 {
				tls := fe.getTlsPtr()
				mPtr = fe.emitLoadScalar(fe.emitPtrAddConst(tls, 24), TyPtrAs0, false)
			}
			fe.activeCMState = -1
			fe.emitStoreScalar(mPtr, fe.emitConstInt(TyI64, 0), TyI64, false)
			det := fe.emitLoadScalar(fe.emitPtrAddConst(mPtr, 8), TyI32, false)
			isDet := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: det, arg1: fe.emitConstInt(TyI32, 0)})
			slowBB := fe.newBlock()
			doneBB := fe.newBlock()
			fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: isDet, target0: slowBB, target1: doneBB}
			fe.curBB = slowBB
			slowFn := fe.e.getOrDeclareProto("__llgo2_exitsyscall_slow")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(slowFn.KirFuncIdx), poolArgs: []int32{mPtr}})
			fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: doneBB}
			fe.curBB = doneBB
		} else {
			ex := fe.e.getOrDeclareProto("__llgo2_exit_c")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(ex.KirFuncIdx)})
		}
	}

	// Cache &__llgo2_tls.gc_frame (offset 0 of llgo2_tls_state) returned by
	// preserve_all GC push helpers so subsequent write barriers / dstack pushes /
	// TLS lookups reuse it with zero extra __llgo2_tls_ptr calls.
	if len(retVals) == 1 {
		switch fp.Sym {
		case "__llgo2_gc_push", "__llgo2_gc_push1", "__llgo2_gc_push2", "__llgo2_gc_push3",
			"__llgo2_gc_push4", "__llgo2_gc_push_r1", "__llgo2_gc_push_kr",
			"__llgo2_gc_push_nz", "__llgo2_gc_push_nz_r1":
			fe.cachedTlsBB = fe.curBB
			fe.cachedTlsVid = retVals[0]
			fe.recordBlockTlsVid(retVals[0])
		}
	}

	fe.bindCallResult(vid, v.Type, goSRetSlot, fp.RetLeaves, fp.KirRetTys, retVals)
}

func (fe *funcEmitter) tryEmitInlineTLAB(vid mir.ValueID, v *mir.Value, sym string, args []mir.ValueID, mirBI int) bool {
	if fe.e.optLevel < backend.OptO2 || fe.tlabInlineCount >= 8 {
		return false
	}
	if fe.e.tp.ptrSize != 8 || !fe.e.tp.isNativeGoGC || fe.e.tp.isWasm || fe.e.tp.isEmbedded || fe.e.tp.isWindows {
		return false
	}
	if fe.decl != nil && (fe.decl.OptForSize || fe.decl.IsCoroCold || fe.decl.IsCoroResume || fe.decl.Synthetic) {
		return false
	}
	fname := fe.fn.Name
	if strings.HasPrefix(fname, "runtime.") || strings.HasPrefix(fname, "__llgo2_") ||
		strings.HasSuffix(fname, ".init") || strings.Contains(fname, ".init.") {
		return false
	}
	if mirBI >= 0 && mirBI < len(fe.fn.Blocks) {
		lbl := fe.fn.Blocks[mirBI].Label
		if strings.Contains(lbl, "panic") || strings.Contains(lbl, "unwind") || strings.Contains(lbl, "lpad") {
			return false
		}
	}
	if len(args) < 1 || fe.fn.Values[args[0]].Op != mir.OpConstInt {
		return false
	}
	sz := fe.fn.Values[args[0]].AuxInt
	if sz < 1 || sz > 128 {
		return false
	}
	var pd int64
	var bm uint64
	isScan := false
	if sym == "__llgo2_alloc_gc" {
		if len(args) < 3 || fe.fn.Values[args[1]].Op != mir.OpConstInt || fe.fn.Values[args[2]].Op != mir.OpConstInt {
			return false
		}
		pd = fe.fn.Values[args[1]].AuxInt
		if pd > sz {
			pd = sz
		}
		if pd < 0 {
			pd = 0
		}
		bm = uint64(fe.fn.Values[args[2]].AuxInt)
		isScan = pd > 0 && bm != 0
	}

	kSizes := [9]int64{8, 16, 32, 48, 64, 80, 96, 112, 128}
	sc := -1
	var elemSize int64
	for i := 0; i < 9; i++ {
		if sz <= kSizes[i] {
			sc = i
			elemSize = kSizes[i]
			break
		}
	}
	if sc < 0 {
		return false
	}
	bin := int64(sc) * 2
	if isScan {
		bin++
	}
	binOff := 16 + bin*32
	var bm8 uint8
	if isScan && sc >= 1 && sc <= 4 {
		nw := uint32((pd + 7) / 8)
		mask := uint8(0xFF)
		if nw < 8 {
			mask = uint8((uint32(1) << nw) - 1)
		}
		bm8 = uint8(bm & uint64(mask))
	}

	fe.tlabInlineCount++
	tls := fe.getTlsPtr()
	mc := fe.emitLoadScalar(fe.emitPtrAddConst(tls, 32), TyPtrAs0, false)
	mcOk := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: mc, arg1: fe.emitNullPtr()})

	tryBB := fe.newBlock()
	hitBB := fe.newBlock()
	missBB := fe.newBlock()
	slowBB := fe.newBlock()
	doneBB := fe.newBlock()
	resParam := fe.addBlockParam(doneBB, TyPtrAs0)
	fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: mcOk, target0: tryBB, target1: slowBB}

	fe.curBB = tryBB
	inAllocP := fe.emitPtrAddConst(mc, 8)
	one32 := fe.emitConstInt(TyI32, 1)
	fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: OrdRelaxed, arg0: inAllocP, arg1: one32})
	ptrP := fe.emitPtrAddConst(mc, binOff)
	endP := fe.emitPtrAddConst(mc, binOff+8)
	curP := fe.emitLoadScalar(ptrP, TyPtrAs0, false)
	endV := fe.emitLoadScalar(endP, TyPtrAs0, false)
	curI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: curP})
	endI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: endV})
	hasSlot := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpULt, arg0: curI, arg1: endI})
	fe.blocks[tryBB].term = bTerm{kind: btBr, cond: hasSlot, target0: hitBB, target1: missBB}

	fe.curBB = hitBB
	nextP := fe.emitPtrAddConst(curP, elemSize)
	fe.emitStoreScalar(ptrP, nextP, TyPtrAs0, false)
	if isScan && sc >= 1 {
		metaPP := fe.emitPtrAddConst(mc, binOff+16)
		mp := fe.emitLoadScalar(metaPP, TyPtrAs0, false)
		if sc <= 4 {
			fe.emitStoreScalar(mp, fe.emitConstInt(TyI8, uint64(bm8)), TyI8, false)
			fe.emitStoreScalar(metaPP, fe.emitPtrAddConst(mp, 1), TyPtrAs0, false)
		} else {
			fe.emitStoreScalar(mp, fe.emitConstInt(TyI64, bm), TyI64, false)
			fe.emitStoreScalar(fe.emitPtrAddConst(mp, 8), fe.emitConstInt(TyI32, uint64(pd)), TyI32, false)
			fe.emitStoreScalar(fe.emitPtrAddConst(mp, 12), fe.emitConstInt(TyI32, 0), TyI32, false)
			fe.emitStoreScalar(metaPP, fe.emitPtrAddConst(mp, 16), TyPtrAs0, false)
		}
	}
	zero32 := fe.emitConstInt(TyI32, 0)
	// Thread-local mcache.in_alloc only guards same-thread async signal/STW
	// (matching runtime/c/gc_alloc.c:1719-1720 & backend/llvm): relaxed store
	// avoids a hardware ARM64 `stlr` release barrier on every small TLAB alloc.
	fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: OrdRelaxed, arg0: inAllocP, arg1: zero32})
	fe.blocks[hitBB].term = bTerm{kind: btJmp, target0: doneBB, args0: []int32{curP}}

	fe.curBB = missBB
	fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: OrdRelaxed, arg0: inAllocP, arg1: fe.emitConstInt(TyI32, 0)})
	fe.blocks[missBB].term = bTerm{kind: btJmp, target0: slowBB}

	fe.curBB = slowBB
	slowFn := fe.e.getOrDeclareProto("__llgo2_alloc_tlab_slow")
	slowP := fe.emit(bInst{
		kind:     biCall,
		op:       OpCall,
		ty:       TyPtrAs0,
		extra:    uint16(slowFn.KirFuncIdx),
		poolArgs: []int32{fe.emitConstInt(TyI64, uint64(sz)), fe.emitConstInt(TyI64, uint64(pd)), fe.emitConstInt(TyI64, bm)},
	})
	fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: doneBB, args0: []int32{slowP}}

	fe.curBB = doneBB
	fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: resParam, ty: TyPtrAs0}, tid: v.Type}
	return true
}

func (fe *funcEmitter) emitIndirectCall(vid mir.ValueID, v *mir.Value, args []mir.ValueID, mirBI int, isClosure bool) {
	var fnPtr, leadPtr int32
	userStart := 1
	devirtDirect := false
	if isClosure {
		if len(args) < 1 {
			return
		}
		fv := fe.evalScalar(args[0], TyPtrAs0, true)
		leadPtr = fv
		userStart = 1
		if v.AuxSym != "" && (v.Flags&mir.FlagNonNil) != 0 {
			if fp := fe.e.getOrDeclareProto(v.AuxSym); fp != nil && fp.HasClosureEnv && !fp.Variadic && !fp.ReturnsTwice {
				devirtDirect = true
			}
		}
		if !devirtDirect {
			fnPtr = fe.emitLoadScalar(fv, TyPtrAs0, false)
		}
	} else {
		if len(args) < 2 {
			return
		}
		fnPtr = fe.evalScalar(args[0], TyPtrAs0, true)
		leadPtr = fe.evalScalar(args[1], TyPtrAs0, true)
		userStart = 2
	}

	sigTid := hir.TypeID(v.AuxInt)
	var paramTids, resTids []hir.TypeID
	if td := fe.typeDesc(sigTid); td != nil && td.Kind == hir.TypeSignature {
		for _, f := range td.Fields {
			if f.Offset == 0 {
				paramTids = append(paramTids, f.Type)
			} else {
				resTids = append(resTids, f.Type)
			}
		}
	}

	retLeaves, _, _, retSz, retAl, useSRet := fe.e.flattenResults(resTids)
	var kirRetTys []uint16
	if !useSRet {
		for _, lf := range retLeaves {
			kirRetTys = append(kirRetTys, lf.Ty)
		}
	}

	var userParamTys []uint16
	var userArgs []int32
	var sretSlot int32 = -1
	if useSRet {
		sretSlot = fe.emitEntryStackSlot(retSz, retAl)
		userParamTys = append(userParamTys, TyPtrAs0)
		userArgs = append(userArgs, sretSlot)
	}

	useSwiftEnv := isClosure && fe.e.tp.useSwiftSelf
	if !useSwiftEnv {
		// Interface receiver (or non-swiftself closure env) is regular GPR param 0.
		userParamTys = append(userParamTys, TyPtrAs0)
		userArgs = append(userArgs, leadPtr)
	}

	nUser := 0
	if len(args) > userStart+1 {
		nUser = len(args) - userStart - 1
	}
	for k, pt := range paramTids {
		fi := fe.e.flatOf(pt)
		if fe.e.goTypeUsesIndirectParam(pt) {
			userParamTys = append(userParamTys, TyPtrAs0)
			slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
			if k < nUser {
				ar := fe.evalVal(args[userStart+k])
				fe.emitStoreToPtr(slot, ar, pt, false)
			} else {
				fe.emitZeroMem(slot, fi.Size)
			}
			userArgs = append(userArgs, slot)
		} else {
			for _, lf := range fi.Leaves {
				userParamTys = append(userParamTys, lf.Ty)
			}
			if k < nUser {
				ar := fe.evalVal(args[userStart+k])
				els := fe.flattenValToLeaves(ar, fi.Leaves)
				for _, el := range els {
					userArgs = append(userArgs, el.vid)
				}
			} else {
				for _, lf := range fi.Leaves {
					userArgs = append(userArgs, fe.emitZeroScalar(lf.Ty))
				}
			}
		}
	}

	// Kova Track K5 direct swiftself calls (`OP_CALL` / `OP_INVOKE` +
	// `FlagCallSwiftSelf = 4096`): when `DevirtCapturedClosures` has proven
	// a non-nil closure target symbol, emit a direct `bl` instead of loading
	// `[fv]` and branching indirectly via `blr`.
	if devirtDirect && (!useSwiftEnv || fe.e.tp.isAArch64 || fe.e.tp.isX86_64) {
		fp := fe.e.getOrDeclareProto(v.AuxSym)
		if fp != nil && fp.GoSRet == useSRet && len(fp.KirRetTys) == len(kirRetTys) {
			retsMatch := true
			for j := range kirRetTys {
				if fp.KirRetTys[j] != kirRetTys[j] {
					retsMatch = false
					break
				}
			}
			var directParamTys []uint16
			var directArgs []int32
			if useSwiftEnv {
				if useSRet {
					// GoSRet callee signature: (sret, ctx(0) env, user...)
					directParamTys = make([]uint16, 0, 1+len(userParamTys))
					directParamTys = append(directParamTys, userParamTys[0], TyPtrAs0)
					directParamTys = append(directParamTys, userParamTys[1:]...)
					directArgs = make([]int32, 0, 1+len(userArgs))
					directArgs = append(directArgs, userArgs[0], leadPtr)
					directArgs = append(directArgs, userArgs[1:]...)
				} else {
					// Direct swiftself callee signature: (ctx(0) env, user...)
					directParamTys = make([]uint16, 0, 1+len(userParamTys))
					directParamTys = append(directParamTys, TyPtrAs0)
					directParamTys = append(directParamTys, userParamTys...)
					directArgs = make([]int32, 0, 1+len(userArgs))
					directArgs = append(directArgs, leadPtr)
					directArgs = append(directArgs, userArgs...)
				}
			} else {
				directParamTys = userParamTys
				directArgs = userArgs
			}
			paramsMatch := retsMatch && len(fp.KirParamTys) == len(directParamTys)
			if paramsMatch {
				for k := range directParamTys {
					if fp.KirParamTys[k] != directParamTys[k] {
						paramsMatch = false
						break
					}
				}
			}
			if paramsMatch {
				retVals := fe.emitCallOrInvoke(fp, directArgs, mirBI, retLeaves, retSz, retAl)
				fe.bindCallResult(vid, v.Type, sretSlot, retLeaves, fp.KirRetTys, retVals)
				return
			}
		}
		// Signature mismatch fallback: load fnPtr from closure header and use indirect path.
		fnPtr = fe.emitLoadScalar(leadPtr, TyPtrAs0, false)
	}

	// Kova PR #53 native indirect calls (`OP_CALL_INDIRECT` + `FlagCallSwiftSelf`
	// + multi-return `OP_RET_VAL` + `OP_INVOKE_INDIRECT` = 69): emit direct
	// `blr`/`call *%reg`/`jalr` with zero `___kova_ind_*` trampoline overhead.
	canThrow := fe.hasDwarfEH && !fe.prologueBlocks[mirBI]
	nRets := len(kirRetTys)
	if nRets <= 8 && (!useSwiftEnv || fe.e.tp.isAArch64 || fe.e.tp.isX86_64) {
		var callFlags uint16 = FlagNone
		callArgs := userArgs
		if useSwiftEnv {
			callFlags = FlagCallSwiftSelf
			callArgs = make([]int32, 0, 1+len(userArgs))
			callArgs = append(callArgs, leadPtr)
			callArgs = append(callArgs, userArgs...)
		}
		r0Ty := TyVoid
		if nRets > 0 {
			r0Ty = kirRetTys[0]
		}
		var retVals []int32
		if !canThrow {
			cVid := fe.emit(bInst{
				kind:     biCallInd,
				op:       OpCallIndirect,
				flags:    callFlags,
				ty:       r0Ty,
				arg0:     fnPtr,
				poolArgs: callArgs,
			})
			if nRets > 0 {
				retVals = make([]int32, nRets)
				retVals[0] = cVid
				for j := 1; j < nRets; j++ {
					retVals[j] = fe.emit(bInst{
						kind:  biPlain,
						op:    OpRetVal,
						ty:    kirRetTys[j],
						extra: uint16(j),
						arg0:  cVid,
					})
				}
			}
		} else {
			retVid := int32(-1)
			if nRets > 0 {
				retVid = fe.allocVid()
			}
			contBB := fe.newBlock()
			fe.blocks[fe.curBB].term = bTerm{
				kind:      btInvokeIndirect,
				target0:   contBB,
				target1:   fe.ehLpadBB,
				fnPtr:     fnPtr,
				callFlags: callFlags,
				callArgs:  callArgs,
				retVid:    retVid,
				retTy:     r0Ty,
				srcLine:   fe.curLine,
			}
			if mirBI >= 0 && mirBI < len(fe.blkHadInvoke) {
				fe.blkHadInvoke[mirBI] = true
			}
			fe.curBB = contBB
			if nRets > 0 {
				retVals = make([]int32, nRets)
				retVals[0] = retVid
				for j := 1; j < nRets; j++ {
					retVals[j] = fe.emit(bInst{
						kind:  biPlain,
						op:    OpRetVal,
						ty:    kirRetTys[j],
						extra: uint16(j),
						arg0:  retVid,
					})
				}
			}
		}
		fe.bindCallResult(vid, v.Type, sretSlot, retLeaves, kirRetTys, retVals)
		return
	}

	// Fallback for >8 register returns on AArch64: local naked `br x21` trampoline.
	if fe.e.tp.isAArch64 {
		tramp := fe.e.getOrCreateIndirectTrampoline(useSwiftEnv, userParamTys, kirRetTys)
		var trampArgs []int32
		if useSwiftEnv {
			trampArgs = append(trampArgs, leadPtr)
		}
		trampArgs = append(trampArgs, fnPtr)
		trampArgs = append(trampArgs, userArgs...)
		retVals := fe.emitCallOrInvoke(tramp, trampArgs, mirBI, retLeaves, retSz, retAl)
		fe.bindCallResult(vid, v.Type, sretSlot, retLeaves, kirRetTys, retVals)
		return
	}

	// Fallback for non-AArch64 targets: direct OP_CALL_INDIRECT (single/void return).
	rty := TyVoid
	if len(kirRetTys) > 0 {
		rty = kirRetTys[0]
	}
	rv := fe.emit(bInst{
		kind:     biCallInd,
		op:       OpCallIndirect,
		ty:       rty,
		arg0:     fnPtr,
		poolArgs: userArgs,
	})
	var retVals []int32
	if rty != TyVoid {
		retVals = []int32{rv}
	}
	fe.bindCallResult(vid, v.Type, sretSlot, retLeaves, kirRetTys, retVals)
}

func (fe *funcEmitter) bindCallResult(vid mir.ValueID, dstTid hir.TypeID, sretSlot int32, retLeaves []flatLeaf, kirRetTys []uint16, retVals []int32) {
	if dstTid == 0 {
		return
	}
	dstFi := fe.e.flatOf(dstTid)
	dstKind := fe.repKindForType(dstTid, dstFi)
	if dstKind == valNone {
		fe.vals[vid] = valRep{kind: valNone, tid: dstTid}
		return
	}
	if sretSlot >= 0 {
		fe.vals[vid] = fe.emitLoadFromPtr(sretSlot, dstTid, dstFi, false)
		return
	}
	if dstKind == valScalar {
		if len(retVals) > 0 && len(kirRetTys) > 0 {
			cv := fe.coerceScalar(retVals[0], kirRetTys[0], dstFi.Leaves[0].Ty, false, fe.isUnsigned(dstTid))
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: dstTid}
		} else {
			fe.vals[vid] = fe.materializeZero(dstTid)
		}
		return
	}
	if dstKind == valTuple {
		elems := make([]kval, len(dstFi.Leaves))
		for i, lf := range dstFi.Leaves {
			if i < len(retVals) && i < len(kirRetTys) {
				cv := fe.coerceScalar(retVals[i], kirRetTys[i], lf.Ty, false, false)
				elems[i] = kval{vid: cv, ty: lf.Ty}
			} else {
				elems[i] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
			}
		}
		fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: dstTid}
		return
	}
	// valMem returned in registers (rare): store leaves into entry stack slot.
	slot := fe.emitEntryStackSlot(dstFi.Size, dstFi.Align)
	for i, rv := range retVals {
		if i < len(retLeaves) && i < len(kirRetTys) {
			p := fe.emitPtrAddConst(slot, retLeaves[i].Offset)
			fe.emitStoreScalar(p, rv, kirRetTys[i], false)
		}
	}
	fe.vals[vid] = valRep{kind: valMem, memPtr: slot, tid: dstTid}
}

func (fe *funcEmitter) emitCallOrInvoke(fp *funcProto, callArgs []int32, mirBI int, retLeaves []flatLeaf, retSz, retAl int64) []int32 {
	if fp == nil {
		return nil
	}
	canThrow := fe.hasDwarfEH && !fe.prologueBlocks[mirBI] && !fp.NoUnwind && !fp.Variadic && !fp.ReturnsTwice && !backend.IsNoThrowRuntimeSym(fp.Sym)
	nRets := len(fp.KirRetTys)
	var callFlags uint16 = FlagNone
	if fp.HasClosureEnv && fe.e.tp.useSwiftSelf && !fp.GoSRet && len(callArgs) >= 1 && (fe.e.tp.isAArch64 || fe.e.tp.isX86_64) {
		callFlags = FlagCallSwiftSelf
	}

	if !canThrow {
		r0Ty := TyVoid
		if nRets > 0 {
			r0Ty = fp.KirRetTys[0]
		}
		cVid := fe.emit(bInst{
			kind:     biCall,
			op:       OpCall,
			flags:    callFlags,
			ty:       r0Ty,
			extra:    uint16(fp.KirFuncIdx),
			poolArgs: callArgs,
		})
		if nRets == 0 {
			return nil
		}
		out := make([]int32, nRets)
		out[0] = cVid
		for j := 1; j < nRets; j++ {
			out[j] = fe.emit(bInst{
				kind:  biPlain,
				op:    OpRetVal,
				ty:    fp.KirRetTys[j],
				extra: uint16(j),
				arg0:  cVid,
			})
		}
		return out
	}

	// Native DWARF EH OP_INVOKE path (supports arbitrary arguments, ctx(k)
	// params, and multi-return OP_RET_VAL projections in the unique normal
	// continuation block with zero ___kova_inv_* %pack bridge wrappers).
	r0Ty := TyVoid
	retVid := int32(-1)
	if nRets > 0 {
		r0Ty = fp.KirRetTys[0]
		retVid = fe.allocVid()
	}
	contBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{
		kind:      btInvoke,
		target0:   contBB,
		target1:   fe.ehLpadBB,
		calleeIdx: fp.KirFuncIdx,
		callFlags: callFlags,
		callArgs:  callArgs,
		retVid:    retVid,
		retTy:     r0Ty,
		srcLine:   fe.curLine,
	}
	if mirBI >= 0 && mirBI < len(fe.blkHadInvoke) {
		fe.blkHadInvoke[mirBI] = true
	}
	fe.curBB = contBB
	if nRets == 0 {
		return nil
	}
	out := make([]int32, nRets)
	out[0] = retVid
	for j := 1; j < nRets; j++ {
		out[j] = fe.emit(bInst{
			kind:  biPlain,
			op:    OpRetVal,
			ty:    fp.KirRetTys[j],
			extra: uint16(j),
			arg0:  retVid,
		})
	}
	return out
}
