package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// LowerDefer lowers Go exception handling and defer/panic/recover operations
// (OpPanic, OpRecover, OpDeferPush, OpDeferRun aux 0..8, and SJLJ coroutine
// panic-frame hooks) into portable Core-IR instructions and runtime calls.
//
// For native DWARF EH targets (macOS/Linux arm64/amd64), LowerDefer emits the
// .eh.catch / .eh.defers allocas, Guard-1/dstack TLS snapshots, inline catch
// guards, dynamic defer drain loops, and records EHBodyBlock / EHUnwindBlock on
// FuncDecl so each backend only needs thin invoke/landingpad synthesis.
//
// For SJLJ targets (Wasm, Windows, Embedded), LowerDefer lowers the full
// .panic.frame + setjmp/longjmp protocol directly into Core-IR.
//
// LowerDefer is pure (does not mutate input unit) and idempotent.
func LowerDefer(unit *backend.Unit) *backend.Unit {
	if unit == nil || unit.DeferLowered {
		return unit
	}
	needsAny := false
	for _, fn := range unit.Funcs {
		if fn != nil && funcHasDeferOrEHOp(fn) {
			needsAny = true
			break
		}
	}
	out := *unit
	if !needsAny {
		out.DeferLowered = true
		return &out
	}
	out.Types = append([]hir.TypeDesc(nil), unit.Types...)
	out.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	out.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	out.Funcs = append([]*mir.Func(nil), unit.Funcs...)

	l := newOpsLowerer(&out, OpsOptions{})
	lowerDeferInPlace(l)
	return &out
}

func lowerDeferInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || l.unit.DeferLowered {
		return
	}
	out := l.unit
	needsAny := false
	for _, fn := range out.Funcs {
		if fn != nil && funcHasDeferOrEHOp(fn) {
			needsAny = true
			break
		}
	}
	if !needsAny {
		out.DeferLowered = true
		return
	}

	voidSigTid := l.addType(hir.TypeDesc{Kind: hir.TypeSignature})

	for i, fn := range out.Funcs {
		if fn == nil || !funcHasDeferOrEHOp(fn) {
			continue
		}
		decl := l.findDecl(fn.Name)
		out.Funcs[i] = rewriteFuncDefer(l, fn, decl, voidSigTid)
	}

	out.DeferLowered = true
}

func funcHasDeferOrEHOp(fn *mir.Func) bool {
	for i := range fn.Values {
		switch fn.Values[i].Op {
		case mir.OpDeferPush, mir.OpDeferRun, mir.OpPanic, mir.OpRecover:
			return true
		}
	}
	return false
}

func setjmpSymForTarget(ti targetInfo) string {
	if ti.isWindows {
		return "__llgo2_setjmp"
	}
	if ti.isWasm {
		return "setjmp"
	}
	return "_setjmp"
}

func rewriteFuncDefer(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, voidSigTid hir.TypeID) *mir.Func {
	useDwarf := l.ti.useDwarfEH
	hasDeferPush := false
	hasDynDefer := false
	hasRecover := false
	var ehBodyBlk uint32
	var ehUnwindBlk uint32

	for bi := range orig.Blocks {
		b := &orig.Blocks[bi]
		for _, vid := range b.Values {
			v := &orig.Values[vid]
			switch v.Op {
			case mir.OpDeferPush:
				if !hasDeferPush {
					hasDeferPush = true
					if b.Term == mir.TermBranch && len(b.Succs) >= 2 {
						ehBodyBlk = uint32(b.Succs[0])
						ehUnwindBlk = uint32(b.Succs[1])
					}
				}
			case mir.OpDeferRun:
				if v.AuxInt == 2 || v.AuxInt == 3 || v.AuxInt == 4 || v.AuxInt == 8 {
					hasDynDefer = true
				}
			case mir.OpRecover:
				hasRecover = true
			}
		}
	}

	isCoroFn := orig.IsCoro || (decl != nil && decl.IsCoro)
	isResumeFn := orig.IsCoroResume || (decl != nil && decl.IsCoroResume)
	hasParam0 := len(orig.ParamTypes) >= 1 || (decl != nil && len(decl.ParamTypes) >= 1)
	if !hasParam0 {
		for i := range orig.Values {
			if orig.Values[i].Op == mir.OpParam && orig.Values[i].AuxInt == 0 {
				hasParam0 = true
				break
			}
		}
	}
	isResume := isResumeFn && hasParam0
	isSJLJCoro := !useDwarf && isCoroFn
	coroHasDefer := hasDeferPush && (isResume || isSJLJCoro)

	if decl != nil {
		if hasRecover {
			decl.NoInline = true
			decl.FramePointerAll = true
		}
		if hasDeferPush {
			if !useDwarf && !l.ti.isWasm && !l.ti.isEmbedded {
				decl.FramePointerAll = true
			}
			if useDwarf && ehUnwindBlk != 0 {
				decl.FramePointerAll = true
			}
			decl.EHBodyBlock = ehBodyBlk
			decl.EHUnwindBlock = ehUnwindBlk
			decl.CoroHasDefer = coroHasDefer
		}
	}

	rw := newFuncRewriter(l, orig, decl, false)
	if len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return rw.finalize()
	}

	useDwarfFrame := useDwarf && hasDeferPush && ehUnwindBlk != 0
	var ehCatchSlot mir.ValueID = mir.NoValue
	var ehDynList mir.ValueID = mir.NoValue
	var panicFrameAlloca mir.ValueID = mir.NoValue
	var param0Val mir.ValueID = mir.NoValue
	prologEmitted := false

	catchArrTid := l.internArray(l.tidI64, 6)
	dynListTid := l.internStruct([]hir.TypeID{
		l.tidUnsafePtr, l.tidI64, l.tidI64, l.internArray(l.tidUnsafePtr, 4),
	})
	frameArrTid := l.internArray(l.tidI64, 96)

	ensureParam0 := func() mir.ValueID {
		if param0Val != mir.NoValue {
			return param0Val
		}
		param0Val = rw.emitIn(rw.blockEntry[0], mir.OpParam, l.tidUnsafePtr, 0, "", 0)
		return param0Val
	}

	emitEHProlog := func() {
		if prologEmitted {
			return
		}
		prologEmitted = true
		if !hasDeferPush {
			return
		}
		if useDwarfFrame {
			ehCatchSlot = rw.emitEntryAllocaFlags(catchArrTid, 8, ".eh.catch", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
			rw.emitStore(ehCatchSlot, rw.emitConstNil(catchArrTid))
			// Save Guard-1 (no_suspend_depth, no_suspend_expected) at +48 and Per-G
			// data side-stack dstack_top at +72 of __llgo2_tls into ehCatchSlot[4..5]
			// so panics unwinding out of callees restore both.
			if l.ti.ptrSize == 8 && !l.ti.isWasm && !l.ti.isEmbedded {
				tlsP := rw.emitIntrinsic("llgo2.tls_ptr", l.tidUnsafePtr)
				nsSrc := rw.emitByteGEP(tlsP, rw.emitConstInt(l.tidI64, 48), true)
				nsPacked := rw.emitLoad(nsSrc, l.tidI64)
				nsDst := rw.emitPtrIndex(ehCatchSlot, rw.emitConstInt(l.tidI64, 4), l.tidI64)
				rw.emitStore(nsDst, nsPacked)

				dsSrc := rw.emitByteGEP(tlsP, rw.emitConstInt(l.tidI64, 72), true)
				dsTop := rw.emitLoad(dsSrc, l.tidUnsafePtr)
				dsDst := rw.emitPtrIndex(ehCatchSlot, rw.emitConstInt(l.tidI64, 5), l.tidI64)
				rw.emitStore(dsDst, dsTop)
			}
			if hasDynDefer && !coroHasDefer {
				ehDynList = rw.emitEntryAllocaFlags(dynListTid, 8, ".eh.defers", mir.FlagNoZeroInit)
				rw.emitStore(ehDynList, rw.emitConstNil(dynListTid))
			}
		} else if coroHasDefer {
			panicFrameAlloca = rw.emitEntryAllocaFlags(frameArrTid, 8, ".panic.frame", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
			// Zero header fields (prev..snap_len) so coro.dispatch can restore defers
			// and TermReturn can safely call __llgo2_panic_pop on every path.
			rw.emitIntrinsic("llgo2.memzero", l.tidVoid,
				panicFrameAlloca, rw.emitConstInt(l.tidI64, 160), rw.emitConstInt(l.tidI64, 8))
		} else {
			panicFrameAlloca = rw.emitEntryAllocaFlags(frameArrTid, 8, ".panic.frame", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
		}
	}

	// Determine where block 0's initial OpInitMem/OpParam/OpAlloc/param-spill prologue ends
	// so skipZeroInitAlloca in LLVM still skips redundant zero-init of parameter allocas.
	prologInsertIdx := 0
	if len(orig.Blocks) > 0 {
		b0 := &orig.Blocks[0]
		seenAlloc := make(map[mir.ValueID]bool)
		for idx, vid := range b0.Values {
			v := &orig.Values[vid]
			if v.Op == mir.OpInitMem || v.Op == mir.OpParam ||
				v.Op == mir.OpConstInt || v.Op == mir.OpConstBool || v.Op == mir.OpConstFloat ||
				v.Op == mir.OpConstComplex || v.Op == mir.OpConstString || v.Op == mir.OpConstNil {
				prologInsertIdx = idx + 1
				continue
			}
			if v.Op == mir.OpAlloc {
				seenAlloc[vid] = true
				prologInsertIdx = idx + 1
				continue
			}
			if v.Op == mir.OpStore {
				a := orig.ValueArgs(vid)
				if len(a) >= 2 && seenAlloc[a[0]] && int(a[1]) < len(orig.Values) && orig.Values[a[1]].Op == mir.OpParam {
					prologInsertIdx = idx + 1
					continue
				}
			}
			break
		}
	}

	isDeferRecoverFn := strings.Contains(orig.Name, ".defer_rec$")
	sjSym := setjmpSymForTarget(l.ti)

	order := rw.rpoOrder()
	for _, bi := range order {
		ob := &orig.Blocks[bi]
		rw.origBlk = bi
		rw.curBlk = rw.blockEntry[bi]
		rw.curMem = rw.newV0

		for idx, vid := range ob.Values {
			if bi == 0 && idx == prologInsertIdx {
				emitEHProlog()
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

			case mir.OpParam:
				rw.copyOp(vid, v, origArgs)
				if v.AuxInt == 0 && param0Val == mir.NoValue {
					param0Val = rw.valMap[vid]
				}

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

			case mir.OpDeferPush:
				emitEHProlog()
				var res mir.ValueID
				if useDwarfFrame {
					res = rw.emitConstInt(l.tidInt, 0)
				} else if coroHasDefer && panicFrameAlloca != mir.NoValue && !isCoroFn {
					res = rw.emitConstInt(l.tidInt, 0)
				} else {
					if panicFrameAlloca == mir.NoValue {
						panicFrameAlloca = rw.emitEntryAllocaFlags(frameArrTid, 8, ".panic.frame", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
					}
					jbuf := rw.emitCall("__llgo2_panic_push", l.tidUnsafePtr, panicFrameAlloca)
					sj := rw.emitCall(sjSym, l.tidI32, jbuf)
					res = rw.emitCoerce(sj, l.tidInt)
				}
				rw.valMap[vid] = res
				rw.memMap[vid] = rw.curMem

			case mir.OpDeferRun:
				emitEHProlog()
				var res mir.ValueID = mir.NoValue
				if v.AuxInt == 5 {
					if len(origArgs) >= 3 {
						fp := rw.dataArg(origArgs[0])
						fv := rw.dataArg(origArgs[1])
						pushSym := "__llgo2_defer_push"
						if useDwarf {
							pushSym = "__llgo2_eh_foreign_defer_push"
						}
						rw.emitCall(pushSym, l.tidVoid, fp, fv)
					}
				} else if useDwarfFrame && ehCatchSlot != mir.NoValue {
					switch v.AuxInt {
					case 0:
						// Normal return pop: zero-cost no-op under DWARF EH.
					case 1:
						activePtr := rw.emitPtrIndex(ehCatchSlot, rw.emitConstInt(l.tidI64, 2), l.tidI64)
						activeVal := rw.emitLoad(activePtr, l.tidI64)
						isActive := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, activeVal, rw.emitConstInt(l.tidI64, 0))
						entryBB := rw.curBlk
						entryMem := rw.curMem
						endBB := rw.newSubBlock("eh.end")
						doneBB := rw.newSubBlock("eh.done")
						rw.setBranch(entryBB, isActive, endBB, doneBB)

						rw.curBlk = endBB
						rw.curMem = entryMem
						rw.emitCall("__llgo2_eh_end_catch", l.tidVoid, ehCatchSlot)
						endMem := rw.curMem
						rw.setJump(endBB, doneBB)

						rw.setCurBlock(doneBB)
						rw.emitPhiAt(doneBB, l.tidVoid, true,
							phiIncoming{endMem, endBB},
							phiIncoming{entryMem, entryBB})
					case 2:
						if len(origArgs) >= 2 {
							fv := rw.dataArg(origArgs[0])
							if coroHasDefer {
								rw.emitCall("__llgo2_eh_coro_defer_push", l.tidVoid, ensureParam0(), fv)
							} else if ehDynList != mir.NoValue {
								rw.emitCall("__llgo2_eh_defer_push", l.tidVoid, ehDynList, fv)
							}
						}
					case 3:
						listArg := ehDynList
						popSym := "__llgo2_eh_defer_pop"
						if coroHasDefer {
							listArg = ensureParam0()
							popSym = "__llgo2_eh_coro_defer_pop"
						}
						if listArg != mir.NoValue {
							preBB := rw.curBlk
							preMem := rw.curMem
							loopBB := rw.newSubBlock("eh.drain.loop")
							callBB := rw.newSubBlock("eh.drain.call")
							doneBB := rw.newSubBlock("eh.drain.done")
							rw.setJump(preBB, loopBB)

							// Emit loop header with a placeholder Mem phi patched once callBB completes.
							rw.curBlk = loopBB
							memPhi := rw.emit(mir.OpPhi, l.tidVoid, 0, "", mir.FlagIsMem)
							fv := rw.emitCall(popSym, l.tidUnsafePtr, listArg)
							loopMem := rw.curMem
							hasMore := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, fv, rw.emitConstNil(l.tidUnsafePtr))
							rw.setBranch(loopBB, hasMore, callBB, doneBB)

							rw.curBlk = callBB
							rw.curMem = loopMem
							rw.emit(mir.OpCallClosure, l.tidVoid, int64(voidSigTid), "", mir.FlagNonNil, fv, rw.curMem)
							callMem := rw.curMem
							rw.setJump(callBB, loopBB)

							// Patch loopBB Preds and memPhi incoming args.
							rw.fn.Blocks[loopBB].Preds = []mir.BlockID{preBB, callBB}
							phiVal := &rw.fn.Values[memPhi]
							phiVal.ArgOff = uint32(len(rw.fn.Args))
							phiVal.ArgLen = 2
							rw.fn.Args = append(rw.fn.Args, preMem, callMem)

							rw.setCurBlock(doneBB)
							rw.curMem = loopMem
						}
					case 8:
						listArg := ehDynList
						popSym := "__llgo2_eh_defer_pop"
						if coroHasDefer {
							listArg = ensureParam0()
							popSym = "__llgo2_eh_coro_defer_pop"
						}
						if listArg != mir.NoValue {
							res = rw.emitCall(popSym, l.tidUnsafePtr, listArg)
						} else {
							res = rw.emitConstNil(l.tidUnsafePtr)
						}
					case 4:
						if coroHasDefer {
							pi := rw.emitCoerce(ensureParam0(), l.tidUintptr)
							tagged := rw.emit(mir.OpBitOr, l.tidUintptr, 0, "", 0, pi, rw.emitConstInt(l.tidUintptr, 1))
							res = rw.emitCoerce(tagged, l.tidUnsafePtr)
						} else if ehDynList != mir.NoValue {
							res = ehDynList
						} else {
							res = rw.emitConstNil(l.tidUnsafePtr)
						}
					case 6, 7:
						fpSlotPtr := rw.emitPtrIndex(ehCatchSlot, rw.emitConstInt(l.tidI64, 3), l.tidI64)
						fpPtr := rw.emitIntrinsic("llgo2.frameaddress", l.tidUnsafePtr)
						fpInt := rw.emitCoerce(fpPtr, l.tidI64)
						if v.AuxInt == 6 {
							fpInt = rw.emit(mir.OpBitOr, l.tidI64, 0, "", 0, fpInt, rw.emitConstInt(l.tidI64, 1))
						}
						rw.emitStore(fpSlotPtr, fpInt)
					}
				} else if panicFrameAlloca != mir.NoValue {
					switch v.AuxInt {
					case 0:
						rw.emitCall("__llgo2_panic_pop", l.tidVoid, panicFrameAlloca)
					case 1:
						rw.emitCall("__llgo2_panic_finish", l.tidVoid, panicFrameAlloca)
					case 2:
						if len(origArgs) >= 2 {
							fv := rw.dataArg(origArgs[0])
							rw.emitCall("__llgo2_defer_push", l.tidVoid, panicFrameAlloca, fv)
						}
					case 3:
						rw.emitCall("__llgo2_defer_drain", l.tidVoid, panicFrameAlloca)
					case 8:
						res = rw.emitCall("__llgo2_defer_pop", l.tidUnsafePtr, panicFrameAlloca)
					case 4:
						res = panicFrameAlloca
					case 6, 7:
						if !l.ti.isEmbedded {
							var flagVal int64
							if v.AuxInt == 6 {
								flagVal = 1
							}
							rw.emitCall("__llgo2_sjlj_set_inline_defer", l.tidVoid,
								panicFrameAlloca, rw.emitConstInt(l.tidI64, flagVal))
						}
					}
				}
				if res != mir.NoValue {
					rw.valMap[vid] = res
				} else {
					rw.valMap[vid] = rw.curMem
				}
				rw.memMap[vid] = rw.curMem

			case mir.OpPanic:
				var vt, dp mir.ValueID
				if len(origArgs) >= 2 {
					iv := rw.dataArg(origArgs[0])
					vt = rw.emitFieldExtract(iv, 0, l.tidUnsafePtr)
					dp = rw.emitFieldExtract(iv, 1, l.tidUnsafePtr)
				} else {
					vt = rw.emitConstNil(l.tidUnsafePtr)
					dp = rw.emitConstNil(l.tidUnsafePtr)
				}
				rw.emitCall("__llgo2_panic_throw", l.tidVoid, vt, dp)
				rw.valMap[vid] = rw.curMem
				rw.memMap[vid] = rw.curMem

			case mir.OpRecover:
				emitEHProlog()
				recTid := v.Type
				if recTid == 0 {
					recTid = l.tidIface
				}
				tmp := rw.emitEntryAllocaFlags(recTid, 0, ".rec.tmp", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
				if v.AuxInt == 1 && (ehCatchSlot != mir.NoValue || (!l.ti.isEmbedded && panicFrameAlloca != mir.NoValue)) {
					recSlot := ehCatchSlot
					if recSlot == mir.NoValue {
						recSlot = panicFrameAlloca
					}
					rw.emitCall("__llgo2_recover_inline", l.tidVoid, tmp, recSlot)
				} else {
					fpVal := rw.emitConstNil(l.tidUnsafePtr)
					if useDwarf || l.ti.isNativeGoGC {
						if !useDwarf && decl != nil {
							decl.FramePointerAll = true
						}
						fpVal = rw.emitIntrinsic("llgo2.frameaddress", l.tidUnsafePtr)
					}
					recSym := "__llgo2_recover"
					if isDeferRecoverFn {
						recSym = "__llgo2_recover_deferred"
					}
					rw.emitCall(recSym, l.tidVoid, tmp, fpVal)
				}
				res := rw.emitLoad(tmp, recTid)
				rw.valMap[vid] = res
				rw.memMap[vid] = rw.curMem

			default:
				rw.copyOp(vid, v, origArgs)
			}
		}

		if bi == 0 {
			emitEHProlog()
		}

		// Coroutine SJLJ entry arming (replaces emit_coro_sjlj_entry in cshim_emit_eh.cpp).
		if !useDwarfFrame && coroHasDefer && panicFrameAlloca != mir.NoValue {
			shouldArm := false
			if isCoroFn {
				shouldArm = ob.Label == "coro.dispatch"
			} else {
				shouldArm = bi == 0
			}
			if shouldArm {
				var jbuf mir.ValueID
				if isCoroFn {
					jbuf = rw.emitCall("__llgo2_panic_push_resume", l.tidUnsafePtr, panicFrameAlloca)
				} else {
					jbuf = rw.emitCall("__llgo2_coro_panic_enter", l.tidUnsafePtr, panicFrameAlloca, ensureParam0())
				}
				sj := rw.emitCall(sjSym, l.tidI32, jbuf)
				if ehUnwindBlk != 0 && int(ehUnwindBlk) < len(orig.Blocks) {
					dispBB := rw.newSubBlock("coro.defer.dispatch")
					isNormal := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, sj, rw.emitConstInt(l.tidI32, 0))
					preDispBB := rw.curBlk
					rw.setBranch(preDispBB, isNormal, dispBB, rw.blockEntry[ehUnwindBlk])
					if rw.extraPreds == nil {
						rw.extraPreds = make(map[mir.BlockID][]mir.BlockID)
					}
					rw.extraPreds[rw.blockEntry[ehUnwindBlk]] = append(rw.extraPreds[rw.blockEntry[ehUnwindBlk]], preDispBB)
					rw.setCurBlock(dispBB)
					if ob.Term == mir.TermReturn {
						if rw.termMemOverride == nil {
							rw.termMemOverride = make(map[int]mir.ValueID)
						}
						rw.termMemOverride[bi] = rw.curMem
					}
				}
			}
		}

		// Coroutine SJLJ return cleanup (replaces TermReturn hooks in cshim_emit.cpp:2510,2569).
		if ob.Term == mir.TermReturn && !useDwarfFrame && coroHasDefer && panicFrameAlloca != mir.NoValue {
			didMut := false
			if isCoroFn {
				if ob.TermMem != mir.NoValue {
					rw.curMem = rw.memArg(ob.TermMem)
				}
				rw.emitCall("__llgo2_panic_pop", l.tidVoid, panicFrameAlloca)
				didMut = true
			}
			if ob.RetVal != mir.NoValue && int(ob.RetVal) < len(orig.Values) &&
				orig.Values[ob.RetVal].Op == mir.OpConstInt && orig.Values[ob.RetVal].AuxInt != 0 {
				if !didMut && ob.TermMem != mir.NoValue {
					rw.curMem = rw.memArg(ob.TermMem)
				}
				rw.emitCall("__llgo2_coro_panic_suspend", l.tidVoid, panicFrameAlloca, ensureParam0())
				didMut = true
			}
			if didMut {
				if rw.termMemOverride == nil {
					rw.termMemOverride = make(map[int]mir.ValueID)
				}
				rw.termMemOverride[bi] = rw.curMem
			}
		}
	}

	return rw.finalize()
}
