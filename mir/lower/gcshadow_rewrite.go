package lower

import (
	"math/bits"
	"sort"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type gcShadowEmitter struct {
	p                 *gcShadowPlan
	rw                *funcRewriter
	frameTid          hir.TypeID
	slotsFieldIdx     int64
	rangesFieldIdx    int64
	frameAlloca       mir.ValueID
	gcSlotPtr         mir.ValueID
	lpadGcSlotAlloca  mir.ValueID
	lazyTlsAlloca     mir.ValueID
	savedTopNoFrame   mir.ValueID
	savedTopAlloca    mir.ValueID
	pushedEntry       bool
	hasNonScopedLazy  bool
	multiLazySites    bool
	lastPrologMemOrig mir.ValueID
	idom              []int
	lastMemOut        []mir.ValueID
	hoistEndNoOrigMem map[int]bool
}

// Stages 8 & 9: Build exact llgo2_gc_frame layout type and rewrite function
// with inline tls->gc_frame push/pop & optional shrink-wrapping.
func (p *gcShadowPlan) rewriteFunction() *mir.Func {
	_, _, idom := computeReachableDomTree(p.orig)
	lastMemOut := make([]mir.ValueID, p.nBlks)
	for i := range lastMemOut {
		lastMemOut[i] = mir.NoValue
	}
	em := &gcShadowEmitter{
		p:                 p,
		rw:                newFuncRewriter(p.l, p.orig, p.decl, false),
		slotsFieldIdx:     -1,
		rangesFieldIdx:    -1,
		frameAlloca:       mir.NoValue,
		gcSlotPtr:         mir.NoValue,
		lpadGcSlotAlloca:  mir.NoValue,
		lazyTlsAlloca:     mir.NoValue,
		savedTopNoFrame:   mir.NoValue,
		savedTopAlloca:    mir.NoValue,
		lastPrologMemOrig: mir.NoValue,
		idom:              idom,
		lastMemOut:        lastMemOut,
	}

	// Build exact llgo2_gc_frame layout type:
	//   { ptr prev, u32 nslots, u32 nranges, [K]ptr, [R]{ptr, uintptr, u64} }
	if p.needFrame {
		fields := []hir.TypeID{p.l.tidUnsafePtr, p.l.tidU32, p.l.tidU32}
		if p.K > 0 {
			em.slotsFieldIdx = int64(len(fields))
			fields = append(fields, p.l.internArray(p.l.tidUnsafePtr, int64(p.K)))
		}
		if len(p.ranges) > 0 {
			em.rangesFieldIdx = int64(len(fields))
			fields = append(fields, p.l.internArray(p.rangeRootTid, int64(len(p.ranges))))
		}
		em.frameTid = p.l.internStruct(fields)
	}

	nonScopedLazyCount := 0
	if p.useLazyPush {
		for sp := range p.lazyPushAt {
			if !p.scopedPushPop[sp] {
				nonScopedLazyCount++
			}
		}
		nonScopedLazyCount += len(p.hoistPushAtEnd) + len(p.hoistPushOnEdge)
	}
	em.hasNonScopedLazy = nonScopedLazyCount > 0
	em.multiLazySites = nonScopedLazyCount >= 2

	b0 := &p.orig.Blocks[0]
	for _, vid := range b0.Values[:p.pushAfterIdx] {
		ov := &p.orig.Values[vid]
		if ov.Op.ProducesMem() || (ov.Flags&mir.FlagIsMem) != 0 {
			em.lastPrologMemOrig = vid
		}
	}

	order := em.rw.rpoOrder()
	for _, bi := range order {
		em.rewriteBlock(bi)
	}

	nf := em.rw.finalize()
	em.patchHoistBlockEndMemPhis(nf)
	em.applyHoistPushEdges(nf)
	return nf
}

func (em *gcShadowEmitter) getCoroTlsNew() mir.ValueID {
	if em.p.coroTlsOrigVid != mir.NoValue && em.rw.valMap[em.p.coroTlsOrigVid] != mir.NoValue {
		return em.rw.valMap[em.p.coroTlsOrigVid]
	}
	return mir.NoValue
}

func (em *gcShadowEmitter) emitAcquireTls() mir.ValueID {
	if ct := em.getCoroTlsNew(); ct != mir.NoValue {
		return ct
	}
	return em.rw.emitIntrinsic("llgo2.tls_ptr", em.p.l.tidUnsafePtr)
}

func (em *gcShadowEmitter) emitLoadTlsForPop() mir.ValueID {
	if ct := em.getCoroTlsNew(); ct != mir.NoValue {
		return ct
	}
	if em.p.useLazyPush && em.lazyTlsAlloca != mir.NoValue {
		return em.rw.emitLoad(em.lazyTlsAlloca, em.p.l.tidUnsafePtr)
	}
	if em.lpadGcSlotAlloca != mir.NoValue {
		return em.rw.emit(mir.OpLoad, em.p.l.tidUnsafePtr, 0, "", mir.FlagVolatile, em.lpadGcSlotAlloca, em.rw.curMem)
	}
	return em.gcSlotPtr
}

func (em *gcShadowEmitter) emitStoreSlotVal(slotIdx int, ptrVal mir.ValueID) {
	slotsArrPtr := em.rw.emitFieldAddr(em.frameAlloca, em.slotsFieldIdx, em.frameTid)
	slotPtr := em.rw.emitPtrIndex(slotsArrPtr, em.rw.emitConstInt(em.p.l.tidInt, int64(slotIdx)), em.p.l.tidUnsafePtr)
	em.rw.emitStore(slotPtr, ptrVal)
}

func (em *gcShadowEmitter) emitStoreExtract(ex coloredExtract, newVal mir.ValueID) {
	pv := newVal
	curTid := em.p.orig.Values[ex.origVid].Type
	for _, fi := range ex.path {
		var nextTid hir.TypeID = em.p.l.tidUnsafePtr
		if td := em.p.l.typeDesc(curTid); td != nil {
			switch td.Kind {
			case hir.TypeStruct, hir.TypeTuple:
				if int(fi) < len(td.Fields) {
					nextTid = td.Fields[fi].Type
				}
			case hir.TypeArray:
				nextTid = td.Elem
			}
		}
		pv = em.rw.emitFieldExtract(pv, fi, nextTid)
		curTid = nextTid
	}
	em.emitStoreSlotVal(ex.slotIdx, pv)
}

func (em *gcShadowEmitter) emitZeroSlots(skipMask []uint64) {
	if em.p.K <= 0 {
		return
	}
	l := em.p.l
	if len(skipMask) == 0 && em.p.K > 6 {
		slotsArrPtr := em.rw.emitFieldAddr(em.frameAlloca, em.slotsFieldIdx, em.frameTid)
		szV := em.rw.emitConstInt(l.tidI64, int64(em.p.K)*l.ti.ptrSize)
		alV := em.rw.emitConstInt(l.tidI64, l.ti.ptrSize)
		em.rw.emitIntrinsic("llgo2.memzero", l.tidVoid, slotsArrPtr, szV, alV)
		return
	}
	nilP := em.rw.emitConstNil(l.tidUnsafePtr)
	for c := 0; c < em.p.K; c++ {
		if len(skipMask) > (c>>6) && (skipMask[c>>6]&(uint64(1)<<uint(c&63))) != 0 {
			continue
		}
		em.emitStoreSlotVal(c, nilP)
	}
}

func (em *gcShadowEmitter) emitStoreRange(ri int, basePtr mir.ValueID, pd int64, bm uint64) {
	l := em.p.l
	rangesArrPtr := em.rw.emitFieldAddr(em.frameAlloca, em.rangesFieldIdx, em.frameTid)
	rPtr := em.rw.emitPtrIndex(rangesArrPtr, em.rw.emitConstInt(l.tidInt, int64(ri)), em.p.rangeRootTid)
	em.rw.emitStore(em.rw.emitFieldAddr(rPtr, 0, em.p.rangeRootTid), basePtr)
	em.rw.emitStore(em.rw.emitFieldAddr(rPtr, 1, em.p.rangeRootTid), em.rw.emitConstInt(l.tidUintptr, pd))
	em.rw.emitStore(em.rw.emitFieldAddr(rPtr, 2, em.p.rangeRootTid), em.rw.emitConstInt(l.tidU64, int64(bm)))
}

func (em *gcShadowEmitter) emitFillRanges() {
	for ri, rr := range em.p.ranges {
		if rr.late {
			em.emitStoreRange(ri, em.rw.emitConstNil(em.p.l.tidUnsafePtr), 0, 0)
		} else {
			em.emitStoreRange(ri, em.rw.dataArg(rr.allocOrigVid), rr.ptrData, rr.bitmap)
		}
	}
}

func (em *gcShadowEmitter) emitSentinelPtr() mir.ValueID {
	l := em.p.l
	one := em.rw.emitConstInt(l.tidUintptr, 1)
	return em.rw.emit(mir.OpConvert, l.tidUnsafePtr, 0, "", 0, one)
}

// Inline `tls->gc_frame` link:
//
//	prev = *tls; frame.prev = prev; frame.nslots = K; frame.nranges = R;
//	[zero slots]; [fill ranges]; *tls = &frame
func (em *gcShadowEmitter) emitInlinePush(zeroSlots bool, skipZeroMask []uint64) mir.ValueID {
	l := em.p.l
	tlsP := em.emitAcquireTls()
	prev := em.rw.emitLoad(tlsP, l.tidUnsafePtr)
	em.rw.emitStore(em.frameAlloca, prev)
	em.rw.emitStore(em.rw.emitFieldAddr(em.frameAlloca, 1, em.frameTid), em.rw.emitConstInt(l.tidU32, int64(em.p.K)))
	em.rw.emitStore(em.rw.emitFieldAddr(em.frameAlloca, 2, em.frameTid), em.rw.emitConstInt(l.tidU32, int64(len(em.p.ranges))))
	if zeroSlots && em.p.K > 0 {
		em.emitZeroSlots(skipZeroMask)
	}
	if len(em.p.ranges) > 0 {
		em.emitFillRanges()
	}
	em.rw.emitStore(tlsP, em.frameAlloca)
	return tlsP
}

// Compact preserve_all runtime push helper (__llgo2_gc_push1..4, __llgo2_gc_push_r1,
// __llgo2_gc_push_nz, __llgo2_gc_push_nz_r1) matching cshim_gc_precise.cpp:
// replaces 8-14 inline header/zero/range/link instructions with a single
// preserve_all call returning &__llgo2_tls.gc_frame.
// Disabled for $coro (already has free param 0 .tls), EH/setjmp functions,
// late ranges, >1 range root, or masked partial-zeroing pushes.
func (em *gcShadowEmitter) emitPushFrame(zeroSlots bool, skipZeroMask []uint64) mir.ValueID {
	p := em.p
	l := p.l
	if em.getCoroTlsNew() == mir.NoValue && !p.hasEH && !p.callsSetjmp &&
		!l.ti.isWasm && !l.ti.isEmbedded && l.ti.ptrSize == 8 &&
		len(p.lateRangeIdx) == 0 && len(skipZeroMask) == 0 {
		if zeroSlots {
			if len(p.ranges) == 0 && p.K >= 1 && p.K <= 4 {
				var sym string
				switch p.K {
				case 1:
					sym = "__llgo2_gc_push1"
				case 2:
					sym = "__llgo2_gc_push2"
				case 3:
					sym = "__llgo2_gc_push3"
				case 4:
					sym = "__llgo2_gc_push4"
				}
				l.ensureExternDecl(sym, []hir.TypeID{l.tidUnsafePtr}, []hir.TypeID{l.tidUnsafePtr})
				return em.rw.emitCall(sym, l.tidUnsafePtr, em.frameAlloca)
			}
			if len(p.ranges) == 1 && p.ranges[0].ptrData < (int64(1)<<32) {
				rr := p.ranges[0]
				kpd := int64(uint64(uint32(p.K)) | (uint64(uint32(rr.ptrData)) << 32))
				l.ensureExternDecl("__llgo2_gc_push_r1", []hir.TypeID{l.tidUnsafePtr, l.tidU64, l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
				return em.rw.emitCall("__llgo2_gc_push_r1", l.tidUnsafePtr, em.frameAlloca, em.rw.emitConstInt(l.tidU64, kpd), em.rw.dataArg(rr.allocOrigVid), em.rw.emitConstInt(l.tidU64, int64(rr.bitmap)))
			}
			if em.multiLazySites || len(p.ranges) >= 2 {
				if len(p.ranges) > 0 {
					em.emitFillRanges()
				}
				kr := int64(uint64(uint32(p.K)) | (uint64(uint32(len(p.ranges))) << 32))
				l.ensureExternDecl("__llgo2_gc_push_kr", []hir.TypeID{l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
				return em.rw.emitCall("__llgo2_gc_push_kr", l.tidUnsafePtr, em.frameAlloca, em.rw.emitConstInt(l.tidU64, kr))
			}
		} else {
			if len(p.ranges) == 1 && p.ranges[0].ptrData < (int64(1)<<32) {
				rr := p.ranges[0]
				kpd := int64(uint64(uint32(p.K)) | (uint64(uint32(rr.ptrData)) << 32))
				l.ensureExternDecl("__llgo2_gc_push_nz_r1", []hir.TypeID{l.tidUnsafePtr, l.tidU64, l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
				return em.rw.emitCall("__llgo2_gc_push_nz_r1", l.tidUnsafePtr, em.frameAlloca, em.rw.emitConstInt(l.tidU64, kpd), em.rw.dataArg(rr.allocOrigVid), em.rw.emitConstInt(l.tidU64, int64(rr.bitmap)))
			}
			if len(p.ranges) > 0 {
				em.emitFillRanges()
			}
			kr := int64(uint64(uint32(p.K)) | (uint64(uint32(len(p.ranges))) << 32))
			l.ensureExternDecl("__llgo2_gc_push_nz", []hir.TypeID{l.tidUnsafePtr, l.tidU64}, []hir.TypeID{l.tidUnsafePtr})
			return em.rw.emitCall("__llgo2_gc_push_nz", l.tidUnsafePtr, em.frameAlloca, em.rw.emitConstInt(l.tidU64, kr))
		}
	}
	return em.emitInlinePush(zeroSlots, skipZeroMask)
}

func (em *gcShadowEmitter) emitInlinePop(tlsP mir.ValueID) {
	prev := em.rw.emitLoad(em.frameAlloca, em.p.l.tidUnsafePtr)
	em.rw.emitStore(tlsP, prev)
}

func (em *gcShadowEmitter) emitEntrySetup() {
	if em.pushedEntry {
		return
	}
	em.pushedEntry = true
	p := em.p
	l := p.l
	if p.needFrame {
		for _, avID := range p.hoistedB0Ranges {
			av := &p.orig.Values[avID]
			hoisted := em.rw.emit(mir.OpAlloc, av.Type, av.AuxInt, av.AuxSym, av.Flags&^mir.FlagNoZeroInit, em.rw.curMem)
			em.rw.valMap[avID] = hoisted
		}
		em.frameAlloca = em.rw.emitEntryAllocaFlags(em.frameTid, l.ti.ptrSize, ".gc.frame", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
		if p.useLazyPush {
			if em.getCoroTlsNew() == mir.NoValue && em.hasNonScopedLazy {
				em.lazyTlsAlloca = em.rw.emitEntryAllocaFlags(l.tidUnsafePtr, l.ti.ptrSize, ".gc.tls.lazy", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
			}
			if p.sinkLazyStores {
				if p.lazyNeedsSentinel {
					em.rw.emitStore(em.frameAlloca, em.emitSentinelPtr())
				}
			} else {
				if p.lazyNeedsSentinel {
					em.rw.emitStore(em.frameAlloca, em.emitSentinelPtr())
				}
				em.emitZeroSlots(nil)
			}
		} else {
			em.gcSlotPtr = em.emitPushFrame(true, nil)
			if p.hasEH || p.callsSetjmp {
				em.lpadGcSlotAlloca = em.rw.emitEntryAllocaFlags(l.tidUnsafePtr, l.ti.ptrSize, ".gc.tls.eh", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
				em.rw.emit(mir.OpStore, l.tidVoid, 0, "", mir.FlagVolatile, em.lpadGcSlotAlloca, em.gcSlotPtr, em.rw.curMem)
			}
		}
	} else if p.hasEH {
		tlsP := em.emitAcquireTls()
		em.savedTopNoFrame = em.rw.emitLoad(tlsP, l.tidUnsafePtr)
		em.savedTopAlloca = em.rw.emitEntryAllocaFlags(l.tidUnsafePtr, l.ti.ptrSize, ".gc.top.eh", mir.FlagNoGCRoot|mir.FlagNoZeroInit)
		em.rw.emit(mir.OpStore, l.tidVoid, 0, "", mir.FlagVolatile, em.savedTopAlloca, em.savedTopNoFrame, em.rw.curMem)
	}
	if em.lastPrologMemOrig != mir.NoValue {
		em.rw.memMap[em.lastPrologMemOrig] = em.rw.curMem
	}
}

func (em *gcShadowEmitter) copyOpWithCurMem(oldVid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) {
	newArgs := make([]mir.ValueID, len(origArgs))
	reqMem := v.Op.RequiresMem()
	for i, a := range origArgs {
		if reqMem && i == len(origArgs)-1 {
			newArgs[i] = em.rw.curMem
		} else {
			newArgs[i] = em.rw.dataArg(a)
		}
	}
	id := em.rw.emit(v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, newArgs...)
	em.rw.valMap[oldVid] = id
	if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
		em.rw.memMap[oldVid] = id
	}
}

func (em *gcShadowEmitter) emitNullBitsetSlots(toNull []uint64) {
	nilP := em.rw.emitConstNil(em.p.l.tidUnsafePtr)
	for w := 0; w < len(toNull); w++ {
		bw := toNull[w]
		for bw != 0 {
			tz := bits.TrailingZeros64(bw)
			bw &= bw - 1
			em.emitStoreSlotVal(w*64+tz, nilP)
		}
	}
}

func (em *gcShadowEmitter) emitLazyPushAtCurBlk(lp lazySiteInfo, updateOrigExit bool) mir.BlockID {
	p := em.p
	l := p.l
	zeroOnPush := p.sinkLazyStores
	if !lp.mayPushed {
		tlsP := em.emitPushFrame(zeroOnPush, nil)
		if em.lazyTlsAlloca != mir.NoValue {
			em.rw.emitStore(em.lazyTlsAlloca, tlsP)
		}
		return em.rw.curBlk
	}
	// Conditional lazy push: if frame.prev == 1 { push }
	fromBB := em.rw.curBlk
	prevP := em.rw.emitLoad(em.frameAlloca, l.tidUnsafePtr)
	prevU := em.rw.emit(mir.OpConvert, l.tidUintptr, 0, "", 0, prevP)
	isUnpushed := em.rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, prevU, em.rw.emitConstInt(l.tidUintptr, 1))
	preMem := em.rw.curMem
	pushBB := em.rw.newSubBlock("gc.lpush.do")
	contBB := em.rw.newSubBlock("gc.lpush.cont")
	em.rw.setBranch(fromBB, isUnpushed, pushBB, contBB)

	em.rw.curBlk = pushBB
	em.rw.curMem = preMem
	tlsP := em.emitPushFrame(zeroOnPush, nil)
	if em.lazyTlsAlloca != mir.NoValue {
		em.rw.emitStore(em.lazyTlsAlloca, tlsP)
	}
	pushMem := em.rw.curMem
	em.rw.setJump(pushBB, contBB)

	if updateOrigExit {
		em.rw.setCurBlock(contBB)
	} else {
		em.rw.curBlk = contBB
	}
	em.rw.emitPhiAt(contBB, l.tidVoid, true,
		phiIncoming{val: preMem, blk: fromBB},
		phiIncoming{val: pushMem, blk: pushBB},
	)
	return contBB
}

func (em *gcShadowEmitter) emitPreSafepoint(vid mir.ValueID) (didPreMem bool, scopedTls mir.ValueID) {
	p := em.p
	scopedTls = mir.NoValue
	if !p.needFrame || !em.pushedEntry || !p.activeSPSet[vid] {
		return false, mir.NoValue
	}
	if p.useLazyPush && p.scopedPushPop[vid] {
		didPreMem = true
		if p.sinkLazyStores {
			// Store live roots and zero only non-live slots BEFORE linking frame.
			em.emitZeroSlots(p.liveColorsBySP[vid])
			for _, ex := range p.liveExtsBySP[vid] {
				em.emitStoreExtract(ex, em.rw.dataArg(ex.origVid))
			}
			scopedTls = em.emitPushFrame(false, nil)
		} else {
			// Slots are already maintained at def sites; zero dead slots & link frame.
			if toNull := p.nullSlotsBefore[vid]; len(toNull) > 0 {
				em.emitNullBitsetSlots(toNull)
			}
			scopedTls = em.emitPushFrame(false, nil)
		}
		return didPreMem, scopedTls
	}

	if p.useLazyPush {
		if lp, isLazy := p.lazyPushAt[vid]; isLazy {
			didPreMem = true
			em.emitLazyPushAtCurBlk(lp, true)
		}
	}
	if p.useLazyPush && p.sinkLazyStores {
		if exts := p.liveExtsBySP[vid]; len(exts) > 0 {
			skipSlots := p.skipLazyStoreAtSP[vid]
			for _, ex := range exts {
				if skipSlots[ex.slotIdx] {
					continue
				}
				didPreMem = true
				em.emitStoreExtract(ex, em.rw.dataArg(ex.origVid))
			}
		}
	}
	if toNull := p.nullSlotsBefore[vid]; len(toNull) > 0 {
		didPreMem = true
		em.emitNullBitsetSlots(toNull)
	}
	return didPreMem, scopedTls
}

func (em *gcShadowEmitter) emitReturnPop(bi int, ob *mir.Block) {
	p := em.p
	l := p.l
	if ob.Term != mir.TermReturn || !p.needFrame || em.frameAlloca == mir.NoValue {
		return
	}
	if p.useLazyPush {
		ri := p.retLazyInfo[bi]
		if !ri.mayPushed {
			return
		}
		if ob.TermMem != mir.NoValue {
			em.rw.curMem = em.rw.memArg(ob.TermMem)
		}
		if ri.mustPushed {
			em.emitInlinePop(em.emitLoadTlsForPop())
		} else {
			fromBB := em.rw.curBlk
			prevP := em.rw.emitLoad(em.frameAlloca, l.tidUnsafePtr)
			prevU := em.rw.emit(mir.OpConvert, l.tidUintptr, 0, "", 0, prevP)
			isPushed := em.rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, prevU, em.rw.emitConstInt(l.tidUintptr, 1))
			preMem := em.rw.curMem
			popBB := em.rw.newSubBlock("gc.lpop.do")
			retBB := em.rw.newSubBlock("gc.lpop.ret")
			em.rw.setBranch(fromBB, isPushed, popBB, retBB)

			em.rw.curBlk = popBB
			em.rw.curMem = preMem
			em.rw.emitStore(em.emitLoadTlsForPop(), prevP)
			popMem := em.rw.curMem
			em.rw.setJump(popBB, retBB)

			em.rw.setCurBlock(retBB)
			em.rw.emitPhiAt(retBB, l.tidVoid, true,
				phiIncoming{val: preMem, blk: fromBB},
				phiIncoming{val: popMem, blk: popBB},
			)
		}
		if em.rw.termMemOverride == nil {
			em.rw.termMemOverride = make(map[int]mir.ValueID)
		}
		em.rw.termMemOverride[bi] = em.rw.curMem
		return
	}

	if ob.TermMem != mir.NoValue {
		em.rw.curMem = em.rw.memArg(ob.TermMem)
	}
	em.emitInlinePop(em.emitLoadTlsForPop())
	if em.rw.termMemOverride == nil {
		em.rw.termMemOverride = make(map[int]mir.ValueID)
	}
	em.rw.termMemOverride[bi] = em.rw.curMem
}

func (em *gcShadowEmitter) rewriteBlock(bi int) {
	p := em.p
	l := p.l
	ob := &p.orig.Blocks[bi]
	em.rw.origBlk = bi
	em.rw.curBlk = em.rw.blockEntry[bi]
	if bi != 0 && bi < len(em.idom) && em.idom[bi] >= 0 && em.lastMemOut[em.idom[bi]] != mir.NoValue {
		em.rw.curMem = em.lastMemOut[em.idom[bi]]
	} else {
		em.rw.curMem = em.rw.newV0
	}

	var phiSpills []mir.ValueID
	didNonPhi := false
	lastMemOrig := mir.NoValue

	flushPhiSpills := func() {
		if didNonPhi {
			return
		}
		didNonPhi = true
		if p.hasEH && uint32(bi) == p.ehUnwindBlk {
			if p.needFrame && em.frameAlloca != mir.NoValue {
				tlsP := em.emitLoadTlsForPop()
				em.rw.emitStore(tlsP, em.frameAlloca)
			} else if em.savedTopAlloca != mir.NoValue {
				tlsP := em.emitAcquireTls()
				topV := em.rw.emit(mir.OpLoad, l.tidUnsafePtr, 0, "", mir.FlagVolatile, em.savedTopAlloca, em.rw.curMem)
				em.rw.emitStore(tlsP, topV)
			}
		}
		if !p.sinkLazyStores {
			for _, origVid := range phiSpills {
				for _, ex := range p.slotsByOrig[origVid] {
					em.emitStoreExtract(ex, em.rw.valMap[origVid])
				}
			}
		}
	}

	for idx, vid := range ob.Values {
		if bi == 0 && idx == p.pushAfterIdx {
			em.emitEntrySetup()
		}
		v := &p.orig.Values[vid]
		em.rw.curLine = v.Line
		origArgs := p.orig.ValueArgs(vid)
		if v.Op.RequiresMem() && len(origArgs) > 0 {
			em.rw.curMem = em.rw.memArg(origArgs[len(origArgs)-1])
		}
		if bi == 0 && p.hoistedB0RangeSet[vid] {
			em.rw.memMap[vid] = em.rw.curMem
			continue
		}
		if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
			lastMemOrig = vid
		}

		switch v.Op {
		case mir.OpInitMem:
			id := em.rw.emit(mir.OpInitMem, v.Type, 0, "", mir.FlagIsMem)
			em.rw.newV0 = id
			em.rw.valMap[vid] = id
			em.rw.memMap[vid] = id

		case mir.OpPhi:
			isMem := (v.Flags & mir.FlagIsMem) != 0
			var flags mir.ValueFlags
			if isMem {
				flags = mir.FlagIsMem
			}
			id := em.rw.emit(mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, flags)
			em.rw.valMap[vid] = id
			if isMem {
				em.rw.memMap[vid] = id
			}
			em.rw.pendingPhis = append(em.rw.pendingPhis, pendingPhi{
				oldVid: vid,
				newVid: id,
				oldBlk: bi,
				isMem:  isMem,
			})
			if !isMem && !p.sinkLazyStores && len(p.slotsByOrig[vid]) > 0 {
				phiSpills = append(phiSpills, vid)
			}

		default:
			if bi != 0 {
				flushPhiSpills()
			}
			didPreMem, scopedTls := em.emitPreSafepoint(vid)
			if didPreMem {
				em.copyOpWithCurMem(vid, v, origArgs)
			} else {
				em.rw.copyOp(vid, v, origArgs)
			}

			if p.needFrame && p.rangeAllocSet[vid] {
				if newID := em.rw.valMap[vid]; newID != mir.NoValue && int(newID) < len(em.rw.fn.Values) {
					em.rw.fn.Values[newID].Flags &^= mir.FlagNoZeroInit
				}
			}
			if p.needFrame && em.pushedEntry {
				if scopedTls != mir.NoValue {
					// Immediately pop one-shot scoped push after safepoint returns.
					em.emitInlinePop(scopedTls)
					if p.lazyNeedsSentinel {
						em.rw.emitStore(em.frameAlloca, em.emitSentinelPtr())
					}
					if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
						em.rw.memMap[vid] = em.rw.curMem
					}
				}
				if ri, isLateRange := p.lateRangeIdx[vid]; isLateRange {
					rr := p.ranges[ri]
					em.emitStoreRange(ri, em.rw.valMap[vid], rr.ptrData, rr.bitmap)
					if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
						em.rw.memMap[vid] = em.rw.curMem
					}
				}
				if !p.sinkLazyStores {
					if exs := p.slotsByOrig[vid]; len(exs) > 0 {
						for _, ex := range exs {
							em.emitStoreExtract(ex, em.rw.valMap[vid])
						}
						if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
							em.rw.memMap[vid] = em.rw.curMem
						}
					}
				}
			}
		}
	}

	if bi == 0 {
		em.emitEntrySetup()
	} else {
		flushPhiSpills()
	}

	if p.needFrame && em.pushedEntry && p.useLazyPush {
		didHoistEnd := false
		if hp, ok := p.hoistPushAtEnd[bi]; ok {
			em.emitLazyPushAtCurBlk(hp, true)
			didHoistEnd = true
		}
		if exts := p.hoistStoresAtEnd[bi]; len(exts) > 0 {
			for _, ex := range exts {
				em.emitStoreExtract(ex, em.rw.dataArg(ex.origVid))
			}
			didHoistEnd = true
		}
		if didHoistEnd {
			if lastMemOrig != mir.NoValue {
				em.rw.memMap[lastMemOrig] = em.rw.curMem
			} else {
				if em.hoistEndNoOrigMem == nil {
					em.hoistEndNoOrigMem = make(map[int]bool, len(p.hoistPushAtEnd)+len(p.hoistStoresAtEnd))
				}
				em.hoistEndNoOrigMem[bi] = true
			}
		}
	}
	em.lastMemOut[bi] = em.rw.curMem

	em.emitReturnPop(bi, ob)
}

func (em *gcShadowEmitter) patchHoistBlockEndMemPhis(nf *mir.Func) {
	if len(em.hoistEndNoOrigMem) == 0 {
		return
	}
	for bi := range em.hoistEndNoOrigMem {
		pExit := em.rw.blockExit[bi]
		pushMem := em.lastMemOut[bi]
		if pushMem == mir.NoValue {
			continue
		}
		for _, succ := range nf.Blocks[pExit].Succs {
			sb := &nf.Blocks[succ]
			for _, vid := range sb.Values {
				v := &nf.Values[vid]
				if v.Op != mir.OpPhi {
					break
				}
				if (v.Flags & mir.FlagIsMem) == 0 {
					continue
				}
				for pi, pred := range sb.Preds {
					if pred == pExit && pi < int(v.ArgLen) {
						nf.Args[v.ArgOff+uint32(pi)] = pushMem
					}
				}
			}
		}
	}
}

func (em *gcShadowEmitter) applyHoistPushEdges(nf *mir.Func) {
	p := em.p
	if !p.needFrame || !p.useLazyPush || len(p.hoistPushOnEdge) == 0 {
		return
	}
	edges := make([]hoistPushEdge, 0, len(p.hoistPushOnEdge))
	for e := range p.hoistPushOnEdge {
		edges = append(edges, e)
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].from != edges[j].from {
			return edges[i].from < edges[j].from
		}
		return edges[i].to < edges[j].to
	})
	for _, e := range edges {
		info := p.hoistPushOnEdge[e]
		pExit := em.rw.blockExit[e.from]
		hEntry := em.rw.blockEntry[e.to]
		pb := &nf.Blocks[pExit]
		if pb.Term != mir.TermBranch || len(pb.Succs) != 2 {
			continue
		}
		si := -1
		for idx, s := range pb.Succs {
			if s == hEntry {
				if si >= 0 {
					si = -2
					break
				}
				si = idx
			}
		}
		if si < 0 {
			continue
		}
		hb := &nf.Blocks[hEntry]
		predIdx := -1
		for pi, pred := range hb.Preds {
			if pred == pExit {
				predIdx = pi
				break
			}
		}
		if predIdx < 0 {
			continue
		}

		// Determine incoming memory token dominating pExit.
		inMem := mir.NoValue
		for _, vid := range hb.Values {
			v := &nf.Values[vid]
			if v.Op != mir.OpPhi {
				break
			}
			if (v.Flags&mir.FlagIsMem) != 0 && predIdx < int(v.ArgLen) {
				inMem = nf.Args[v.ArgOff+uint32(predIdx)]
				break
			}
		}
		if inMem == mir.NoValue {
			if em.lastMemOut[e.from] != mir.NoValue {
				inMem = em.lastMemOut[e.from]
			} else {
				inMem = em.rw.newV0
			}
		}

		preBB := nf.NewBlock("gc.lpush.pre")
		nf.Blocks[preBB].Preds = []mir.BlockID{pExit}
		em.rw.curBlk = preBB
		em.rw.curMem = inMem
		em.rw.curLine = 0
		if len(nf.Blocks[pExit].Values) > 0 {
			lastV := nf.Blocks[pExit].Values[len(nf.Blocks[pExit].Values)-1]
			em.rw.curLine = nf.Values[lastV].Line
		}
		endBB := em.emitLazyPushAtCurBlk(info, false)
		if exts := p.hoistStoresOnEdge[e]; len(exts) > 0 {
			em.rw.curBlk = endBB
			for _, ex := range exts {
				em.emitStoreExtract(ex, em.rw.dataArg(ex.origVid))
			}
		}
		endMem := em.rw.curMem

		nf.Blocks[endBB].Term = mir.TermJump
		nf.Blocks[endBB].Succs = []mir.BlockID{hEntry}
		nf.Blocks[pExit].Succs[si] = preBB
		nf.Blocks[hEntry].Preds[predIdx] = endBB

		for _, vid := range nf.Blocks[hEntry].Values {
			v := &nf.Values[vid]
			if v.Op != mir.OpPhi {
				break
			}
			if (v.Flags&mir.FlagIsMem) != 0 && predIdx < int(v.ArgLen) {
				nf.Args[v.ArgOff+uint32(predIdx)] = endMem
			}
		}
	}
}
