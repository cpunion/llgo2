package lower

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (rw *funcRewriter) unwrapDirectIfaceVal(val mir.ValueID, tid hir.TypeID) mir.ValueID {
	l := rw.l
	cur := val
	curTid := tid
	for depth := 0; depth < 16; depth++ {
		td := l.typeDesc(curTid)
		if td == nil {
			break
		}
		if td.Kind == hir.TypeArray && td.Len == 1 {
			cur = rw.emitFieldExtract(cur, 0, td.Elem)
			curTid = td.Elem
		} else if td.Kind == hir.TypeStruct && len(td.Fields) == 1 {
			cur = rw.emitFieldExtract(cur, 0, td.Fields[0].Type)
			curTid = td.Fields[0].Type
		} else {
			break
		}
	}
	if l.isPtrKind(curTid) {
		return cur
	}
	return rw.emitCoerce(cur, l.tidUnsafePtr)
}

func (rw *funcRewriter) wrapDirectIfaceVal(targetTid hir.TypeID, dataPtr mir.ValueID) mir.ValueID {
	l := rw.l
	var chain []hir.TypeID
	curTid := targetTid
	for depth := 0; depth < 16; depth++ {
		td := l.typeDesc(curTid)
		if td == nil {
			break
		}
		if td.Kind == hir.TypeArray && td.Len == 1 {
			chain = append(chain, curTid)
			curTid = td.Elem
		} else if td.Kind == hir.TypeStruct && len(td.Fields) == 1 {
			chain = append(chain, curTid)
			curTid = td.Fields[0].Type
		} else {
			break
		}
	}
	v := dataPtr
	if !l.isPtrKind(curTid) && curTid != 0 {
		v = rw.emitCoerce(dataPtr, curTid)
	}
	for i := len(chain) - 1; i >= 0; i-- {
		v = rw.emitPack(chain[i], v)
	}
	return v
}

func (rw *funcRewriter) tryEmitConstBoxGlobal(valOld mir.ValueID, boxTid hir.TypeID) (string, bool) {
	l := rw.l
	p := l.physOf(boxTid)
	if p.size <= 0 {
		return "", false
	}
	buf := make([]byte, p.size)
	var relocs []backend.GlobalReloc
	if !rw.encodeConstVal(valOld, boxTid, 0, buf, &relocs) {
		return "", false
	}
	// Deduplicate identical constant box globals inside the same unit.
	var keyB strings.Builder
	keyB.Write(buf)
	for _, rel := range relocs {
		fmt.Fprintf(&keyB, "|%d:%s:%d", rel.Offset, rel.TargetSym, rel.Addend)
	}
	key := keyB.String()
	if sym, ok := l.boxConstSymByKey[key]; ok {
		return sym, true
	}
	l.privSeq++
	sym := fmt.Sprintf(".box.c.%d", l.privSeq)
	al := uint32(8)
	if uint32(p.align) > al {
		al = uint32(p.align)
	}
	l.addGlobal(backend.GlobalDecl{
		Sym:         sym,
		Type:        0,
		Linkage:     backend.GlobalPrivate,
		ReadOnly:    true,
		UnnamedAddr: true,
		Align:       al,
		InitBytes:   buf,
		InitRelocs:  relocs,
	})
	l.boxConstSymByKey[key] = sym
	return sym, true
}

func splitCommaList(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

func (rw *funcRewriter) lowerMakeInterface(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	ifaceTid := v.Type
	if ifaceTid == 0 {
		ifaceTid = l.tidIface
	}
	valOld := origArgs[0]
	boxTid := rw.orig.Values[valOld].Type
	boxTd := l.typeDesc(boxTid)

	// Non-empty interface -> empty interface (any): unwrap itab.Type (slot 1).
	if v.AuxInt == -2 && boxTd != nil && boxTd.Kind == hir.TypeInterface {
		val := rw.dataArg(valOld)
		vt := rw.emitFieldExtract(val, 0, l.tidUnsafePtr)
		dp := rw.emitFieldExtract(val, 1, l.tidUnsafePtr)
		nullP := rw.emitConstNil(l.tidUnsafePtr)
		nonNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, vt, nullP)

		entryBB := rw.curBlk
		entryMem := rw.curMem
		ldBB := rw.newSubBlock("i2e.ld")
		joinBB := rw.newSubBlock("i2e.join")
		rw.setBranch(entryBB, nonNull, ldBB, joinBB)

		rw.curBlk = ldBB
		rw.curMem = entryMem
		rtSlot := rw.emitPtrIndex(vt, rw.emitConstInt(l.tidInt, 1), l.tidUnsafePtr)
		rtPtr := rw.emitLoad(rtSlot, l.tidUnsafePtr)
		rw.setJump(ldBB, joinBB)

		rw.setCurBlock(joinBB)
		rw.curMem = entryMem
		rtPhi := rw.emitPhiAt(joinBB, l.tidUnsafePtr, false,
			phiIncoming{nullP, entryBB},
			phiIncoming{rtPtr, ldBB})
		return rw.emitPack(ifaceTid, rtPhi, dp)
	}

	// Non-empty interface -> narrower non-empty interface (nil-safe).
	if v.AuxInt == -3 && boxTd != nil && boxTd.Kind == hir.TypeInterface {
		val := rw.dataArg(valOld)
		vt := rw.emitFieldExtract(val, 0, l.tidUnsafePtr)
		dp := rw.emitFieldExtract(val, 1, l.tidUnsafePtr)
		reqNames := splitCommaList(v.AuxSym)
		reqNamesGV := rw.emitConstNil(l.tidUnsafePtr)
		reqLensGV := rw.emitConstNil(l.tidUnsafePtr)
		if len(reqNames) > 0 {
			nptrs := make([]string, len(reqNames))
			nlens := make([]int64, len(reqNames))
			for i, rn := range reqNames {
				nptrs[i] = l.getOrMakeCStrGlobal(rn, ".ic.m")
				nlens[i] = int64(len(rn))
			}
			reqNamesGV = rw.emitGlobalAddr(l.addPtrArrayGlobal(".ic.names", nptrs), l.tidUnsafePtr, 0)
			reqLensGV = rw.emitGlobalAddr(l.addI64ArrayGlobal(".ic.lens", nlens), l.tidUnsafePtr, 0)
		}
		outIface := rw.emitEntryAllocaFlags(ifaceTid, 0, ".i2i", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		nullIface := rw.emitConstNil(ifaceTid)
		nonNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, vt, rw.emitConstNil(l.tidUnsafePtr))

		entryBB := rw.curBlk
		entryMem := rw.curMem
		cvtBB := rw.newSubBlock("i2i.cvt")
		joinBB := rw.newSubBlock("i2i.join")
		rw.setBranch(entryBB, nonNull, cvtBB, joinBB)

		rw.curBlk = cvtBB
		rw.curMem = entryMem
		rtSlot := rw.emitPtrIndex(vt, rw.emitConstInt(l.tidInt, 1), l.tidUnsafePtr)
		rtPtr := rw.emitLoad(rtSlot, l.tidUnsafePtr)
		rw.emitCall("__llgo2_iface_assert", l.tidBool,
			rtPtr, dp, reqNamesGV, reqLensGV, rw.emitConstInt(l.tidI64, int64(len(reqNames))), outIface)
		cvtOut := rw.emitLoad(outIface, ifaceTid)
		cvtMem := rw.curMem
		rw.setJump(cvtBB, joinBB)

		rw.setCurBlock(joinBB)
		rw.emitPhiAt(joinBB, l.tidVoid, true,
			phiIncoming{entryMem, entryBB},
			phiIncoming{cvtMem, cvtBB})
		return rw.emitPhiAt(joinBB, ifaceTid, false,
			phiIncoming{nullIface, entryBB},
			phiIncoming{cvtOut, cvtBB})
	}

	var dataPtr mir.ValueID
	directIface := l.isDirectIface(boxTid)
	dstackBox := (v.Flags&mir.FlagDStackBox) != 0 && len(origArgs) >= 2
	stackBox := !rw.isRes && (v.Flags&mir.FlagStackBox) != 0
	elidedSrc, isElided := rw.elidedLoadSrc[valOld]

	if directIface {
		if isElided {
			dataPtr = rw.emitLoad(rw.dataArg(elidedSrc), l.tidUnsafePtr)
		} else if rw.isPtrOrig(valOld) {
			dataPtr = rw.dataArg(valOld)
		} else {
			dataPtr = rw.unwrapDirectIfaceVal(rw.dataArg(valOld), boxTid)
		}
	} else if isElided {
		srcPtr := rw.dataArg(elidedSrc)
		p := l.physOf(boxTid)
		if p.size == 0 {
			l.ensureExternGlobal("__llgo2_zerobase", l.tidU8)
			dataPtr = rw.emitGlobalAddr("__llgo2_zerobase", l.tidUnsafePtr, 0)
		} else {
			sz := p.size
			if sz <= 0 {
				sz = 8
			}
			pd, bm := l.typeGC(boxTid)
			if dstackBox {
				dataPtr = rw.dataArg(origArgs[1])
				rw.emitIntrinsic("llgo2.memmove", l.tidVoid, dataPtr, srcPtr, rw.emitConstInt(l.tidI64, sz))
			} else if stackBox {
				dataPtr = rw.emitEntryAlloca(boxTid, 0, ".sbox", pd == 0)
				rw.emitIntrinsic("llgo2.memmove", l.tidVoid, dataPtr, srcPtr, rw.emitConstInt(l.tidI64, sz))
			} else {
				dataPtr = rw.emitGCAllocForType(boxTid, sz, pd, bm)
				if pd > 0 {
					rw.emitIntrinsic("llgo2.wb_memmove", l.tidVoid, dataPtr, srcPtr, rw.emitConstInt(l.tidI64, sz))
				} else {
					rw.emitIntrinsic("llgo2.memmove", l.tidVoid, dataPtr, srcPtr, rw.emitConstInt(l.tidI64, sz))
				}
			}
		}
	} else if rw.isPtrOrig(valOld) {
		dataPtr = rw.dataArg(valOld)
	} else {
		val := rw.dataArg(valOld)
		p := l.physOf(boxTid)
		if boxTd != nil && boxTd.Size == 0 && p.size == 0 {
			l.ensureExternGlobal("__llgo2_zerobase", l.tidU8)
			dataPtr = rw.emitGlobalAddr("__llgo2_zerobase", l.tidUnsafePtr, 0)
		} else {
			sz := p.size
			if sz <= 0 {
				sz = 8
			}
			pd, bm := l.typeGC(boxTid)
			var vkind hir.TypeKind
			if boxTd != nil {
				vkind = boxTd.Kind
			}
			isSmallIntKind := vkind == hir.TypeInt || vkind == hir.TypeInt8 || vkind == hir.TypeInt16 ||
				vkind == hir.TypeInt32 || vkind == hir.TypeInt64 ||
				vkind == hir.TypeUint || vkind == hir.TypeUint16 ||
				vkind == hir.TypeUint32 || vkind == hir.TypeUint64 || vkind == hir.TypeUintptr

			if rw.isConstZeroOrig(valOld) && sz <= 64 {
				l.ensureExternGlobal("__llgo2_zero_val64", l.internArray(l.tidI64, 8))
				dataPtr = rw.emitGlobalAddr("__llgo2_zero_val64", l.tidUnsafePtr, 0)
			} else if constSym, ok := func() (string, bool) {
				if l.ti.isWasm {
					return "", false
				}
				return rw.tryEmitConstBoxGlobal(valOld, boxTid)
			}(); ok {
				dataPtr = rw.emitGlobalAddr(constSym, l.tidUnsafePtr, 0)
			} else if vkind == hir.TypeBool || vkind == hir.TypeUint8 {
				l.ensureExternGlobal("__llgo2_staticuint64s", l.internArray(l.tidI64, 256))
				tbl := rw.emitGlobalAddr("__llgo2_staticuint64s", l.tidUnsafePtr, 0)
				idx := rw.emitCoerce(val, l.tidI64)
				dataPtr = rw.emitPtrIndex(tbl, idx, l.tidI64)
			} else if dstackBox {
				dataPtr = rw.dataArg(origArgs[1])
				rw.emitStore(dataPtr, val)
			} else if stackBox {
				dataPtr = rw.emitEntryAlloca(boxTid, 0, ".sbox", pd == 0)
				rw.emitStore(dataPtr, val)
			} else if isSmallIntKind && sz <= 8 {
				l.ensureExternGlobal("__llgo2_staticuint64s", l.internArray(l.tidI64, 256))
				ext := rw.emitToU64(val)
				inRange := rw.emit(mir.OpCmpLt, l.tidBool, 0, "", 0, ext, rw.emitConstInt(l.tidU64, 256))
				savedMem := rw.curMem
				fastBB := rw.newSubBlock("box.u64.fast")
				slowBB := rw.newSubBlock("box.u64.slow")
				joinBB := rw.newSubBlock("box.u64.join")
				rw.setBranch(rw.curBlk, inRange, fastBB, slowBB)

				rw.curBlk = fastBB
				rw.curMem = savedMem
				tbl := rw.emitGlobalAddr("__llgo2_staticuint64s", l.tidUnsafePtr, 0)
				fastPtr := rw.emitPtrIndex(tbl, rw.emitCoerce(ext, l.tidInt), l.tidI64)
				rw.setJump(fastBB, joinBB)

				rw.curBlk = slowBB
				rw.curMem = savedMem
				slowPtr := rw.emitCall("__llgo2_alloc", l.tidUnsafePtr, rw.emitConstInt(l.tidI64, sz))
				rw.emitStore(slowPtr, val)
				slowMem := rw.curMem
				rw.setJump(slowBB, joinBB)

				rw.setCurBlock(joinBB)
				rw.emitPhiAt(joinBB, l.tidVoid, true,
					phiIncoming{savedMem, fastBB},
					phiIncoming{slowMem, slowBB})
				dataPtr = rw.emitPhiAt(joinBB, l.tidUnsafePtr, false,
					phiIncoming{fastPtr, fastBB},
					phiIncoming{slowPtr, slowBB})
			} else {
				dataPtr = rw.emitGCAllocForType(boxTid, sz, pd, bm)
				if pd == 0 {
					rw.emitStore(dataPtr, val)
				} else {
					rw.emitWBStore(dataPtr, val)
				}
			}
		}
	}

	vtPtr := rw.emitConstNil(l.tidUnsafePtr)
	if v.AuxInt >= 0 {
		if vtRef, ok := l.vtableRef(int(v.AuxInt)); ok {
			vtPtr = rw.emitGlobalSymRef(vtRef)
		}
	}
	return rw.emitPack(ifaceTid, vtPtr, dataPtr)
}

func (rw *funcRewriter) lowerIfaceInvoke(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	ifaceOld := origArgs[0]
	iv := rw.dataArg(ifaceOld)
	vtPtr := rw.emitFieldExtract(iv, 0, l.tidUnsafePtr)
	dataPtr := rw.emitFieldExtract(iv, 1, l.tidUnsafePtr)
	if (v.Flags & mir.FlagNonNil) == 0 {
		isNull := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, vtPtr, rw.emitConstNil(l.tidUnsafePtr))
		rw.emitTrapIf(isNull, "__llgo2_panic_nil", nil, "iface.nil")
	}
	slotPtr := rw.emitPtrIndex(vtPtr, rw.emitConstInt(l.tidInt, v.AuxInt+3), l.tidUnsafePtr)
	fnPtr := rw.emitLoad(slotPtr, l.tidUnsafePtr)

	ifaceTid := rw.orig.Values[ifaceOld].Type
	ifaceTd := l.typeDesc(ifaceTid)
	var sigTid hir.TypeID
	if ifaceTd != nil && v.AuxInt >= 0 && int(v.AuxInt) < len(ifaceTd.Fields) {
		sigTid = ifaceTd.Fields[v.AuxInt].Type
	}

	// Build canonical WPD key for ThinLTO and -O2/-O3 guarded devirtualization.
	wpdKey := ""
	if (l.opts.EmitBitcode || (l.opts.OptLevel >= backend.OptO2 && l.opts.HasWPD)) &&
		!l.ti.isWasm && !l.ti.isEmbedded &&
		ifaceTd != nil && ifaceTd.Kind == hir.TypeInterface && len(ifaceTd.Fields) > 0 && v.AuxInt >= 0 {
		var sb strings.Builder
		for mi, mf := range ifaceTd.Fields {
			if mi > 0 {
				sb.WriteByte(';')
			}
			sb.WriteString(l.strOf(mf.Name))
			sb.WriteByte('(')
			if mtd := l.typeDesc(mf.Type); mtd != nil {
				firstOut := true
				for _, pfd := range mtd.Fields {
					var pk uint8
					if ptd := l.typeDesc(pfd.Type); ptd != nil {
						pk = uint8(ptd.Kind)
					}
					if pfd.Offset == 0 {
						sb.WriteString(strconv.FormatUint(uint64(pk), 10))
						sb.WriteByte(',')
					} else {
						if firstOut {
							sb.WriteString("->")
							firstOut = false
						}
						sb.WriteString(strconv.FormatUint(uint64(pk), 10))
						sb.WriteByte(',')
					}
				}
			}
			sb.WriteByte(')')
		}
		sb.WriteByte('#')
		sb.WriteString(strconv.FormatInt(v.AuxInt, 10))
		wpdKey = sb.String()
	}

	nUserArgs := 0
	if len(origArgs) >= 2 {
		nUserArgs = len(origArgs) - 2
	}
	callArgs := make([]mir.ValueID, 0, 2+nUserArgs+1)
	callArgs = append(callArgs, fnPtr, dataPtr)
	for k := 0; k < nUserArgs; k++ {
		callArgs = append(callArgs, rw.dataArg(origArgs[1+k]))
	}
	callArgs = append(callArgs, rw.curMem)
	return rw.emit(mir.OpCallIndirect, v.Type, int64(sigTid), wpdKey, 0, callArgs...)
}

// analyzeTypeAssertFusion detects concrete comma-ok OpTypeAssert instructions
// immediately branched on via `ok = OpExtractTuple(ta, 1); TermBranch(ok, hit, miss)`
// (standard Go `switch v := x.(type)` and `if v, ok := x.(T); ok`) where every
// value extract `v = OpExtractTuple(ta, 0)` is strictly dominated by `hit`
// (single-pred). Fusing the branch eliminates the synthetic `ta.join` block,
// `(val, ok)` phis, and OpPackTuple/OpExtractTuple across both Kova and LLVM.
func (rw *funcRewriter) analyzeTypeAssertFusion() {
	orig := rw.orig
	nv := len(orig.Values)
	var taVids []mir.ValueID
	for vid := 0; vid < nv; vid++ {
		v := &orig.Values[vid]
		if v.Op == mir.OpTypeAssert && v.AuxInt != -1 &&
			(v.AuxSym == "ok" || strings.HasPrefix(v.AuxSym, "ok|")) {
			taVids = append(taVids, mir.ValueID(vid))
		}
	}
	if len(taVids) == 0 {
		return
	}
	rw.ensureOrigDomAndUses()

	type taCand struct {
		fusion         typeAssertFusion
		bi             int
		missSinglePred bool
		bad            bool
	}
	cands := make(map[mir.ValueID]*taCand, len(taVids))
	sameBlkValExt := make(map[mir.ValueID]*taCand)

	// Step 1: Validate block-local CFG & trailing instructions up front so the
	// global use scan below runs in a single O(V) pass over only viable candidates.
	for _, tv := range taVids {
		bi := rw.origBlockOf[tv]
		if bi < 0 || bi >= len(rw.idom) || rw.idom[bi] < 0 {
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
		okVid, notVid := mir.NoValue, mir.NoValue
		hitOrigBlk, missOrigBlk := int(ob.Succs[0]), int(ob.Succs[1])
		condVal := &orig.Values[condVid]
		if condVal.Op == mir.OpExtractTuple && condVal.AuxInt == 1 {
			if args := orig.ValueArgs(condVid); len(args) > 0 && args[0] == tv {
				okVid = condVid
			}
		} else if condVal.Op == mir.OpNot {
			if cArgs := orig.ValueArgs(condVid); len(cArgs) > 0 && int(cArgs[0]) < nv {
				ov := &orig.Values[cArgs[0]]
				if ov.Op == mir.OpExtractTuple && ov.AuxInt == 1 {
					if oArgs := orig.ValueArgs(cArgs[0]); len(oArgs) > 0 && oArgs[0] == tv {
						okVid, notVid = cArgs[0], condVid
						hitOrigBlk, missOrigBlk = int(ob.Succs[1]), int(ob.Succs[0])
					}
				}
			}
		}
		if okVid == mir.NoValue || rw.valUseCount[okVid] != 1 || (notVid != mir.NoValue && rw.valUseCount[notVid] != 1) {
			continue
		}
		if hitOrigBlk == missOrigBlk || hitOrigBlk == bi || missOrigBlk == bi ||
			hitOrigBlk < 0 || hitOrigBlk >= len(orig.Blocks) ||
			missOrigBlk < 0 || missOrigBlk >= len(orig.Blocks) {
			continue
		}
		if len(orig.Blocks[hitOrigBlk].Preds) != 1 || int(orig.Blocks[hitOrigBlk].Preds[0]) != bi {
			continue
		}
		missPredCnt := 0
		for _, p := range orig.Blocks[missOrigBlk].Preds {
			if int(p) == bi {
				missPredCnt++
			}
		}
		if missPredCnt != 1 {
			continue
		}
		// Every instruction after tv in bi must be okVid, notVid, or OpExtractTuple(tv, 0).
		trailingClean := true
		for idx := rw.origPosInBlk[tv] + 1; idx < len(ob.Values); idx++ {
			id := ob.Values[idx]
			if id == okVid || id == notVid {
				continue
			}
			u := &orig.Values[id]
			if u.Op == mir.OpExtractTuple && u.AuxInt == 0 {
				if uArgs := orig.ValueArgs(id); len(uArgs) > 0 && uArgs[0] == tv {
					continue
				}
			}
			trailingClean = false
			break
		}
		if !trailingClean {
			continue
		}
		c := &taCand{
			fusion: typeAssertFusion{
				taVid:       tv,
				okVid:       okVid,
				notVid:      notVid,
				hitOrigBlk:  hitOrigBlk,
				missOrigBlk: missOrigBlk,
			},
			bi:             bi,
			missSinglePred: len(orig.Blocks[missOrigBlk].Preds) == 1,
		}
		cands[tv] = c
		for idx := rw.origPosInBlk[tv] + 1; idx < len(ob.Values); idx++ {
			id := ob.Values[idx]
			u := &orig.Values[id]
			if u.Op == mir.OpExtractTuple && u.AuxInt == 0 {
				if uArgs := orig.ValueArgs(id); len(uArgs) > 0 && uArgs[0] == tv {
					sameBlkValExt[id] = c
				}
			}
		}
	}
	if len(cands) == 0 {
		return
	}

	// Step 2: Single linear O(V) pass validating all data/mem uses of each candidate
	// and all uses of same-block valExtracts.
	memUseOK := func(c *taCand, ub int) bool {
		return blockDominates(rw.idom, c.fusion.hitOrigBlk, ub) ||
			(c.missSinglePred && blockDominates(rw.idom, c.fusion.missOrigBlk, ub))
	}
	for bi := range orig.Blocks {
		b := &orig.Blocks[bi]
		for _, uid := range b.Values {
			u := &orig.Values[uid]
			args := orig.ValueArgs(uid)
			if u.Op == mir.OpPhi {
				if (u.Flags & mir.FlagIsMem) != 0 {
					for pi, a := range args {
						if c := cands[a]; c != nil && !c.bad {
							origPred := -1
							if pi < len(b.Preds) {
								origPred = int(b.Preds[pi])
							}
							if origPred == c.bi && (bi == c.fusion.hitOrigBlk || bi == c.fusion.missOrigBlk) {
								continue
							}
							if origPred < 0 || !memUseOK(c, origPred) {
								c.bad = true
							}
						}
					}
				} else {
					for pi, a := range args {
						if c := cands[a]; c != nil {
							c.bad = true
						}
						if c := sameBlkValExt[a]; c != nil && !c.bad {
							if pi >= len(b.Preds) || !blockDominates(rw.idom, c.fusion.hitOrigBlk, int(b.Preds[pi])) {
								c.bad = true
							}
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
				if c := cands[a]; c != nil && !c.bad {
					if u.Op == mir.OpExtractTuple && k == 0 {
						if uid == c.fusion.okVid {
							continue
						}
						if u.AuxInt == 0 {
							if bi == c.bi || blockDominates(rw.idom, c.fusion.hitOrigBlk, bi) {
								c.fusion.valExtracts = append(c.fusion.valExtracts, uid)
								continue
							}
						}
					}
					c.bad = true
				}
				if c := sameBlkValExt[a]; c != nil && !c.bad {
					if !blockDominates(rw.idom, c.fusion.hitOrigBlk, bi) {
						c.bad = true
					}
				}
			}
			if reqMem && len(args) > 0 {
				if c := cands[args[len(args)-1]]; c != nil && !c.bad && !memUseOK(c, bi) {
					c.bad = true
				}
			}
		}
		for _, tv := range [2]mir.ValueID{b.Cond, b.RetVal} {
			if tv == mir.NoValue {
				continue
			}
			if c := cands[tv]; c != nil {
				c.bad = true
			}
			if c := sameBlkValExt[tv]; c != nil && !c.bad && !blockDominates(rw.idom, c.fusion.hitOrigBlk, bi) {
				c.bad = true
			}
		}
		if b.TermMem != mir.NoValue {
			if c := cands[b.TermMem]; c != nil && !c.bad && !memUseOK(c, bi) {
				c.bad = true
			}
		}
	}

	for tv, c := range cands {
		if c.bad {
			continue
		}
		if rw.typeAssertFused == nil {
			rw.typeAssertFused = make(map[mir.ValueID]*typeAssertFusion, len(cands))
		}
		f := c.fusion
		rw.typeAssertFused[tv] = &f
	}
}

func (rw *funcRewriter) lowerTypeAssert(vid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	l := rw.l
	ivOld := origArgs[0]
	iv := rw.dataArg(ivOld)
	vtPtr := rw.emitFieldExtract(iv, 0, l.tidUnsafePtr)
	dataPtr := rw.emitFieldExtract(iv, 1, l.tidUnsafePtr)
	commaOk := v.AuxSym == "ok" || strings.HasPrefix(v.AuxSym, "ok|")
	isIfaceAssert := v.AuxInt == -1

	targetTid := v.Type
	if commaOk {
		if td := l.typeDesc(v.Type); td != nil && td.Kind == hir.TypeTuple && len(td.Fields) >= 2 {
			targetTid = td.Fields[0].Type
		}
	}
	srcIfaceTid := rw.orig.Values[ivOld].Type
	srcTd := l.typeDesc(srcIfaceTid)
	srcIsEmpty := srcTd != nil && len(srcTd.Fields) == 0

	makeCStr := func(s string) mir.ValueID {
		return rw.emitGlobalAddr(l.getOrMakeCStrGlobal(s, ".ta.s"), l.tidUnsafePtr, 0)
	}

	if isIfaceAssert {
		reqList := v.AuxSym
		if strings.HasPrefix(reqList, "ok|") {
			reqList = reqList[3:]
		}
		if strings.HasPrefix(reqList, "iface:") {
			reqList = reqList[6:]
		}
		reqNames := splitCommaList(reqList)
		reqNamesGV := rw.emitConstNil(l.tidUnsafePtr)
		reqLensGV := rw.emitConstNil(l.tidUnsafePtr)
		if len(reqNames) > 0 {
			nptrs := make([]string, len(reqNames))
			nlens := make([]int64, len(reqNames))
			for i, rn := range reqNames {
				nptrs[i] = l.getOrMakeCStrGlobal(rn, ".ta.m")
				nlens[i] = int64(len(rn))
			}
			reqNamesGV = rw.emitGlobalAddr(l.addPtrArrayGlobal(".ta.names", nptrs), l.tidUnsafePtr, 0)
			reqLensGV = rw.emitGlobalAddr(l.addI64ArrayGlobal(".ta.lens", nlens), l.tidUnsafePtr, 0)
		}
		nullIface := rw.emitConstNil(targetTid)
		nullP := rw.emitConstNil(l.tidUnsafePtr)
		var okVal, rtVal, outVal mir.ValueID

		if l.ti.isNativeGoGC && len(reqNames) > 0 && !rw.isInit {
			// Lock-free 2-entry call-site PIC ([rt0, vt0, rt1, vt1]).
			picSym := l.addPICGlobal()
			picGV := rw.emitGlobalAddr(picSym, l.tidUnsafePtr, 0)
			negSentinel := rw.emitCoerce(rw.emitConstInt(l.tidUintptr, 1), l.tidUnsafePtr)
			nonNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, vtPtr, nullP)

			entryBB := rw.curBlk
			entryMem := rw.curMem
			falseC := rw.emitConstBool(false)
			chk0BB := rw.newSubBlock("ta.pic0")
			chk1BB := rw.newSubBlock("ta.pic1")
			hitBB := rw.newSubBlock("ta.hit")
			slowBB := rw.newSubBlock("ta.slow")
			joinBB := rw.newSubBlock("ta.join")
			rw.setBranch(entryBB, nonNull, chk0BB, joinBB)

			rw.curBlk = chk0BB
			rw.curMem = entryMem
			rtypePtr := vtPtr
			if !srcIsEmpty {
				rtypePtr = rw.emitLoad(rw.emitPtrIndex(vtPtr, rw.emitConstInt(l.tidInt, 1), l.tidUnsafePtr), l.tidUnsafePtr)
			}
			rt0Ptr := rw.emitPtrIndex(picGV, rw.emitConstInt(l.tidInt, 0), l.tidUnsafePtr)
			rt0 := rw.emitIntrinsic("llgo2.atomic_load_ptr_acq", l.tidUnsafePtr, rt0Ptr)
			chk0Mem := rw.curMem
			c1 := rw.emitConstInt(l.tidInt, 1)
			rw.setBranch(chk0BB, rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rt0, rtypePtr), hitBB, chk1BB)

			rw.curBlk = chk1BB
			rw.curMem = chk0Mem
			rt1Ptr := rw.emitPtrIndex(picGV, rw.emitConstInt(l.tidInt, 2), l.tidUnsafePtr)
			rt1 := rw.emitIntrinsic("llgo2.atomic_load_ptr_acq", l.tidUnsafePtr, rt1Ptr)
			chk1Mem := rw.curMem
			c3 := rw.emitConstInt(l.tidInt, 3)
			rw.setBranch(chk1BB, rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rt1, rtypePtr), hitBB, slowBB)

			rw.curBlk = hitBB
			hitMem := rw.emitPhiAt(hitBB, l.tidVoid, true,
				phiIncoming{chk0Mem, chk0BB},
				phiIncoming{chk1Mem, chk1BB})
			vtSlotIdx := rw.emitPhiAt(hitBB, l.tidInt, false,
				phiIncoming{c1, chk0BB},
				phiIncoming{c3, chk1BB})
			vtHit := rw.emitLoad(rw.emitPtrIndex(picGV, vtSlotIdx, l.tidUnsafePtr), l.tidUnsafePtr)
			posHit := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, vtHit, negSentinel)
			posIface := rw.emitPack(targetTid, vtHit, dataPtr)
			outHit := rw.emitSelect(posHit, posIface, nullIface, targetTid)
			rw.setJump(hitBB, joinBB)

			rw.curBlk = slowBB
			rw.curMem = chk1Mem
			outIface := rw.emitEntryAllocaFlags(targetTid, 0, ".ta.out", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
			okRes := rw.emitCall("__llgo2_iface_assert_cached", l.tidBool,
				rtypePtr, dataPtr, reqNamesGV, reqLensGV,
				rw.emitConstInt(l.tidI64, int64(len(reqNames))), outIface, picGV)
			slowOut := rw.emitLoad(outIface, targetTid)
			slowMem := rw.curMem
			rw.setJump(slowBB, joinBB)

			rw.setCurBlock(joinBB)
			rw.emitPhiAt(joinBB, l.tidVoid, true,
				phiIncoming{entryMem, entryBB},
				phiIncoming{hitMem, hitBB},
				phiIncoming{slowMem, slowBB})
			okVal = rw.emitPhiAt(joinBB, l.tidBool, false,
				phiIncoming{falseC, entryBB},
				phiIncoming{posHit, hitBB},
				phiIncoming{okRes, slowBB})
			rtVal = rw.emitPhiAt(joinBB, l.tidUnsafePtr, false,
				phiIncoming{nullP, entryBB},
				phiIncoming{rtypePtr, hitBB},
				phiIncoming{rtypePtr, slowBB})
			outVal = rw.emitPhiAt(joinBB, targetTid, false,
				phiIncoming{nullIface, entryBB},
				phiIncoming{outHit, hitBB},
				phiIncoming{slowOut, slowBB})
		} else {
			outIface := rw.emitEntryAllocaFlags(targetTid, 0, ".ta.out", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
			nonNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, vtPtr, nullP)

			entryBB := rw.curBlk
			entryMem := rw.curMem
			falseC := rw.emitConstBool(false)
			chkBB := rw.newSubBlock("ta.chk")
			joinBB := rw.newSubBlock("ta.join")
			rw.setBranch(entryBB, nonNull, chkBB, joinBB)

			rw.curBlk = chkBB
			rw.curMem = entryMem
			rtypePtr := vtPtr
			if !srcIsEmpty {
				rtypePtr = rw.emitLoad(rw.emitPtrIndex(vtPtr, rw.emitConstInt(l.tidInt, 1), l.tidUnsafePtr), l.tidUnsafePtr)
			}
			okRes := rw.emitCall("__llgo2_iface_assert", l.tidBool,
				rtypePtr, dataPtr, reqNamesGV, reqLensGV,
				rw.emitConstInt(l.tidI64, int64(len(reqNames))), outIface)
			chkOut := rw.emitLoad(outIface, targetTid)
			chkMem := rw.curMem
			rw.setJump(chkBB, joinBB)

			rw.setCurBlock(joinBB)
			rw.emitPhiAt(joinBB, l.tidVoid, true,
				phiIncoming{entryMem, entryBB},
				phiIncoming{chkMem, chkBB})
			okVal = rw.emitPhiAt(joinBB, l.tidBool, false,
				phiIncoming{falseC, entryBB},
				phiIncoming{okRes, chkBB})
			rtVal = rw.emitPhiAt(joinBB, l.tidUnsafePtr, false,
				phiIncoming{nullP, entryBB},
				phiIncoming{rtypePtr, chkBB})
			outVal = rw.emitPhiAt(joinBB, targetTid, false,
				phiIncoming{nullIface, entryBB},
				phiIncoming{chkOut, chkBB})
		}

		if commaOk {
			return rw.emitPack(v.Type, outVal, okVal)
		}
		okBB := rw.newSubBlock("ta.ok")
		panicBB := rw.newSubBlock("ta.panic")
		savedMem := rw.curMem
		rw.setBranch(rw.curBlk, okVal, okBB, panicBB)

		rw.curBlk = panicBB
		rw.curMem = savedMem
		rw.emitCall("__llgo2_panic_type_assert", l.tidVoid,
			makeCStr(l.typeDisplayName(srcIfaceTid)),
			rtVal,
			makeCStr(l.typeDisplayName(targetTid)),
			reqNamesGV, reqLensGV,
			rw.emitConstInt(l.tidI64, int64(len(reqNames))),
			nullP)
		rw.setUnreachable(panicBB)

		rw.setCurBlock(okBB)
		rw.curMem = savedMem
		return outVal
	}

	// Concrete type assertion: x.(T) or v, ok := x.(T).
	entryBB := rw.curBlk
	entryMem := rw.curMem

	var rtRef backend.GlobalSymRef
	hasRT := false
	isCanonTarget := false
	exactPtrOnly := false
	var targetNamed bool
	var targetTd *hir.TypeDesc
	useRTypePtr := !l.ti.isWasm && targetTid > 0 && int(targetTid) < len(l.unit.Types)
	if useRTypePtr {
		rtRef, hasRT = l.rtypeRef(targetTid)
		if hasRT {
			if g := l.findGlobal(rtRef.Sym); g != nil && g.Linkage == backend.GlobalLinkOnceODR {
				isCanonTarget = true
			}
		}
		targetNamed = l.isNamedType(targetTid)
		targetTd = l.typeDesc(targetTid)
		targetPtrToNamed := targetTd != nil && targetTd.Kind == hir.TypePointer && l.isNamedType(targetTd.Elem)
		targetSliceOfNamed := targetTd != nil && targetTd.Kind == hir.TypeSlice && l.isNamedType(targetTd.Elem)
		exactPtrOnly = isCanonTarget && (targetNamed || targetPtrToNamed || targetSliceOfNamed)
	}

	fused := rw.typeAssertFused[vid]
	hitBB := rw.newSubBlock("ta.hit")
	missBB := rw.newSubBlock("ta.miss")
	var joinBB mir.BlockID
	if fused == nil {
		joinBB = rw.newSubBlock("ta.join")
	}

	var missRTypeIncs []phiIncoming
	var hitMemIncs []phiIncoming
	var missMemIncs []phiIncoming

	if srcIsEmpty && exactPtrOnly {
		// targetRT is a non-nil canonical global RTTI address, so vtPtr == targetRT
		// already implies vtPtr != nil; skip the redundant nil check and ta.chk block.
		targetRT := rw.emitGlobalSymRef(rtRef)
		ptrEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, vtPtr, targetRT)
		hitMemIncs = append(hitMemIncs, phiIncoming{entryMem, entryBB})
		missMemIncs = append(missMemIncs, phiIncoming{entryMem, entryBB})
		missRTypeIncs = append(missRTypeIncs, phiIncoming{vtPtr, entryBB})
		rw.setBranch(entryBB, ptrEq, hitBB, missBB)
	} else {
		nullP := rw.emitConstNil(l.tidUnsafePtr)
		nonNull := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, vtPtr, nullP)
		chkBB := rw.newSubBlock("ta.chk")
		rw.setBranch(entryBB, nonNull, chkBB, missBB)

		rw.curBlk = chkBB
		rw.curMem = entryMem
		rtypePtr := vtPtr
		if !srcIsEmpty {
			rtypePtr = rw.emitLoad(rw.emitPtrIndex(vtPtr, rw.emitConstInt(l.tidInt, 1), l.tidUnsafePtr), l.tidUnsafePtr)
		}
		missMemIncs = append(missMemIncs, phiIncoming{entryMem, entryBB})
		missRTypeIncs = append(missRTypeIncs, phiIncoming{nullP, entryBB})

		if useRTypePtr {
			targetRT := rw.emitGlobalSymRef(rtRef)
			ptrEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, rtypePtr, targetRT)
			if exactPtrOnly {
				hitMemIncs = append(hitMemIncs, phiIncoming{entryMem, chkBB})
				missMemIncs = append(missMemIncs, phiIncoming{entryMem, chkBB})
				missRTypeIncs = append(missRTypeIncs, phiIncoming{rtypePtr, chkBB})
				rw.setBranch(chkBB, ptrEq, hitBB, missBB)
			} else {
				kindChkBB := rw.newSubBlock("ta.kind")
				slowChkBB := rw.newSubBlock("ta.slow")
				hitMemIncs = append(hitMemIncs, phiIncoming{entryMem, chkBB})
				rw.setBranch(chkBB, ptrEq, hitBB, kindChkBB)

				rw.curBlk = kindChkBB
				rw.curMem = entryMem
				kindOff := 2*l.ti.wordSize + 7
				tflagOff := 2*l.ti.wordSize + 4
				kindVal := rw.emitLoad(rw.emitByteGEP(rtypePtr, rw.emitConstInt(l.tidInt, kindOff), true), l.tidU8)
				kindLow := rw.emit(mir.OpBitAnd, l.tidU8, 0, "", 0, kindVal, rw.emitConstInt(l.tidU8, 0x1F))
				wantKind := int64(toGoABIKind(targetTd.Kind) & 0x1F)
				kindEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, kindLow, rw.emitConstInt(l.tidU8, wantKind))

				tflagVal := rw.emitLoad(rw.emitByteGEP(rtypePtr, rw.emitConstInt(l.tidInt, tflagOff), true), l.tidU8)
				namedBit := rw.emit(mir.OpBitAnd, l.tidU8, 0, "", 0, tflagVal, rw.emitConstInt(l.tidU8, 4))
				wantNamed := int64(0)
				if targetNamed {
					wantNamed = 4
				}
				namedEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, namedBit, rw.emitConstInt(l.tidU8, wantNamed))

				actualSize := rw.emitLoad(rtypePtr, l.tidUintptr)
				targetSize := rw.emitLoad(targetRT, l.tidUintptr)
				sizeEq := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, actualSize, targetSize)

				maybeSame := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0,
					rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, kindEq, namedEq), sizeEq)
				missMemIncs = append(missMemIncs, phiIncoming{entryMem, kindChkBB})
				missRTypeIncs = append(missRTypeIncs, phiIncoming{rtypePtr, kindChkBB})
				rw.setBranch(kindChkBB, maybeSame, slowChkBB, missBB)

				rw.curBlk = slowChkBB
				rw.curMem = entryMem
				eqSlowCall := rw.emitCall("__llgo2_rtype_eq", l.tidBool, rtypePtr, targetRT)
				slowMem := rw.curMem
				hitMemIncs = append(hitMemIncs, phiIncoming{slowMem, slowChkBB})
				missMemIncs = append(missMemIncs, phiIncoming{slowMem, slowChkBB})
				missRTypeIncs = append(missRTypeIncs, phiIncoming{rtypePtr, slowChkBB})
				rw.setBranch(slowChkBB, eqSlowCall, hitBB, missBB)
			}
		} else {
			hashOff := 2 * l.ti.wordSize
			actualHash := rw.emitLoad(rw.emitByteGEP(rtypePtr, rw.emitConstInt(l.tidInt, hashOff), true), l.tidU32)
			match := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, actualHash, rw.emitConstInt(l.tidU32, int64(uint32(v.AuxInt))))
			hitMemIncs = append(hitMemIncs, phiIncoming{entryMem, chkBB})
			missMemIncs = append(missMemIncs, phiIncoming{entryMem, chkBB})
			missRTypeIncs = append(missRTypeIncs, phiIncoming{rtypePtr, chkBB})
			rw.setBranch(chkBB, match, hitBB, missBB)
		}
	}

	rw.curBlk = hitBB
	var hitMem mir.ValueID
	if len(hitMemIncs) == 1 {
		hitMem = hitMemIncs[0].val
		rw.curMem = hitMem
	} else {
		hitMem = rw.emitPhiAt(hitBB, l.tidVoid, true, hitMemIncs...)
	}
	var hitVal mir.ValueID
	if fused == nil || len(fused.valExtracts) > 0 {
		if l.isPtrKind(targetTid) {
			hitVal = dataPtr
		} else if l.isDirectIface(targetTid) {
			hitVal = rw.wrapDirectIfaceVal(targetTid, dataPtr)
		} else {
			hitVal = rw.emitLoad(dataPtr, targetTid)
		}
	}
	var trueC mir.ValueID
	if fused != nil {
		rw.fn.Blocks[hitBB].Term = mir.TermJump
		rw.fn.Blocks[hitBB].Succs = []mir.BlockID{rw.blockEntry[fused.hitOrigBlk]}
	} else {
		trueC = rw.emitConstBool(true)
		rw.setJump(hitBB, joinBB)
	}

	rw.curBlk = missBB
	var missMem mir.ValueID
	if len(missMemIncs) == 1 {
		missMem = missMemIncs[0].val
		rw.curMem = missMem
	} else {
		missMem = rw.emitPhiAt(missBB, l.tidVoid, true, missMemIncs...)
	}
	if fused != nil {
		rw.fn.Blocks[missBB].Term = mir.TermJump
		rw.fn.Blocks[missBB].Succs = []mir.BlockID{rw.blockEntry[fused.missOrigBlk]}
		if rw.customTerm == nil {
			rw.customTerm = make(map[int]bool, 4)
		}
		rw.customTerm[rw.origBlk] = true
		if rw.edgeExit == nil {
			rw.edgeExit = make(map[edgeKey]mir.BlockID, 8)
		}
		rw.edgeExit[edgeKey{from: rw.origBlk, to: fused.hitOrigBlk}] = hitBB
		rw.edgeExit[edgeKey{from: rw.origBlk, to: fused.missOrigBlk}] = missBB
		if rw.splitMem == nil {
			rw.splitMem = make(map[mir.ValueID]splitMemInfo, 4)
		}
		rw.splitMem[vid] = splitMemInfo{
			srcBlk:    rw.origBlk,
			hitDomBlk: fused.hitOrigBlk,
			endDomBlk: fused.missOrigBlk,
			hitMem:    hitMem,
			endMem:    missMem,
		}
		if rw.elidedValues == nil {
			rw.elidedValues = make(map[mir.ValueID]bool, 8)
		}
		for _, ve := range fused.valExtracts {
			rw.valMap[ve] = hitVal
			rw.elidedValues[ve] = true
		}
		rw.elidedValues[fused.okVid] = true
		if fused.notVid != mir.NoValue {
			rw.elidedValues[fused.notVid] = true
		}
		return mir.NoValue
	}
	var zeroTarget, falseC mir.ValueID
	if !commaOk {
		nullP := rw.emitConstNil(l.tidUnsafePtr)
		var missRTVal mir.ValueID
		if len(missRTypeIncs) == 1 {
			missRTVal = missRTypeIncs[0].val
		} else {
			missRTVal = rw.emitPhiAt(missBB, l.tidUnsafePtr, false, missRTypeIncs...)
		}
		panicTargetRT := nullP
		if useRTypePtr && hasRT {
			panicTargetRT = rw.emitGlobalSymRef(rtRef)
		}
		rw.emitCall("__llgo2_panic_type_assert", l.tidVoid,
			makeCStr(l.typeDisplayName(srcIfaceTid)),
			missRTVal,
			makeCStr(l.typeDisplayName(targetTid)),
			nullP, nullP,
			rw.emitConstInt(l.tidI64, 0),
			panicTargetRT)
		rw.setUnreachable(missBB)
	} else {
		zeroTarget = rw.emitConstNil(targetTid)
		falseC = rw.emitConstBool(false)
		rw.setJump(missBB, joinBB)
	}

	rw.setCurBlock(joinBB)
	if commaOk {
		rw.emitPhiAt(joinBB, l.tidVoid, true,
			phiIncoming{hitMem, hitBB},
			phiIncoming{missMem, missBB})
		valPhi := rw.emitPhiAt(joinBB, targetTid, false,
			phiIncoming{hitVal, hitBB},
			phiIncoming{zeroTarget, missBB})
		okPhi := rw.emitPhiAt(joinBB, l.tidBool, false,
			phiIncoming{trueC, hitBB},
			phiIncoming{falseC, missBB})
		return rw.emitPack(v.Type, valPhi, okPhi)
	}
	rw.curMem = hitMem
	return hitVal
}
