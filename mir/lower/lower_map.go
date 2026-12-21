package lower

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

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
