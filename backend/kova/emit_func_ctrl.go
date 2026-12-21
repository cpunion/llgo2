package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func (fe *funcEmitter) emitMIRBlockBody(bi int) {
	b := &fe.fn.Blocks[bi]
	fe.curMirBI = bi
	fe.inColdSubBlock = false
	fe.curBB = fe.mirEntryBB[bi]
	fe.cachedTlsBB = -1
	fe.cachedTlsVid = -1
	fe.activeCMState = -1

	// L8 / L-K1: Hoist a single __llgo2_tls_ptr() at the top of the planned
	// dominator-tree LCA block (strictly after bb0 OpStackSlot prefixInsts)
	// when pre-scan confirms >=2 TLS sites or loop-resident TLS.
	if bi == fe.tlsHoistBlk && fe.lookupDomTlsVid() < 0 {
		fp := fe.e.getOrDeclareProto("__llgo2_tls_ptr")
		v := fe.emit(bInst{
			kind:  biCall,
			op:    OpCall,
			ty:    TyPtrAs0,
			extra: uint16(fp.KirFuncIdx),
		})
		fe.cachedTlsBB = fe.curBB
		fe.cachedTlsVid = v
		fe.recordBlockTlsVid(v)
	}

	// L5: Emit any zero-initializations sunk to this block before its instructions.
	if sunk := fe.sunkZeroAllocs[bi]; len(sunk) > 0 {
		for _, za := range sunk {
			fe.emitZeroMem(za.slot, za.size)
		}
	}

	for _, vid := range b.Values {
		if fe.isDeadVal(vid) {
			continue
		}
		v := &fe.fn.Values[vid]
		if v.Line != 0 {
			fe.curLine = v.Line
		}
		args := fe.fn.ValueArgs(vid)

		switch v.Op {
		case mir.OpInitMem, mir.OpParam, mir.OpAlloc, mir.OpPhi,
			mir.OpConstInt, mir.OpConstBool, mir.OpConstFloat, mir.OpConstNil,
			mir.OpConstString, mir.OpConstComplex, mir.OpGlobalAddr:
			continue

		case mir.OpFieldAddr:
			if len(args) >= 1 {
				base := fe.evalScalar(args[0], TyPtrAs0, true)
				fi := fe.e.flatOf(v.Type)
				var off int64
				idx := int(v.AuxInt)
				if idx >= 0 && idx < len(fi.FieldOff) {
					off = fi.FieldOff[idx]
				} else if v.Type != 0 && int(v.Type) < len(fe.e.unit.Types) {
					td := &fe.e.unit.Types[v.Type]
					if td.Kind == hir.TypeArray && td.Elem != 0 {
						off = int64(idx) * fe.e.flatOf(td.Elem).Size
					}
				}
				p := fe.emitPtrAddConst(base, off)
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			}

		case mir.OpPtrIndex:
			if len(args) >= 2 {
				base := fe.evalScalar(args[0], TyPtrAs0, true)
				idxVal := fe.evalScalar(args[1], fe.e.tp.ptrIntTy, fe.isUnsigned(fe.fn.Values[args[1]].Type))
				var stride int64 = 1
				if v.AuxInt != 1 && v.AuxInt != 2 {
					if sz := fe.e.flatOf(v.Type).Size; sz > 0 {
						stride = sz
					}
				}
				byteOff := idxVal
				if stride != 1 {
					sc := fe.emitConstInt(fe.e.tp.ptrIntTy, uint64(stride))
					byteOff = fe.emit(bInst{kind: biPlain, op: OpMul, flags: FlagWrap, ty: fe.e.tp.ptrIntTy, arg0: idxVal, arg1: sc})
				}
				p := fe.emit(bInst{kind: biPlain, op: OpPtrAdd, ty: TyPtrAs0, arg0: base, arg1: byteOff})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			}

		case mir.OpFieldExtract, mir.OpExtractTuple:
			if len(args) >= 1 {
				agg := fe.evalVal(args[0])
				aggFi := fe.e.flatOf(fe.fn.Values[args[0]].Type)
				dstFi := fe.e.flatOf(v.Type)
				dstKind := fe.repKindForType(v.Type, dstFi)
				idx := int(v.AuxInt)
				switch agg.kind {
				case valTuple:
					if idx >= 0 && idx < len(aggFi.FieldRange) {
						rng := aggFi.FieldRange[idx]
						if rng.Start+rng.Count <= len(agg.elems) {
							sub := agg.elems[rng.Start : rng.Start+rng.Count]
							if dstKind == valNone || len(sub) == 0 {
								fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
							} else if dstKind == valScalar {
								cv := fe.coerceScalar(sub[0].vid, sub[0].ty, dstFi.Leaves[0].Ty, false, fe.isUnsigned(v.Type))
								fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: v.Type}
							} else {
								cp := append([]kval(nil), sub...)
								fe.vals[vid] = valRep{kind: valTuple, elems: cp, tid: v.Type}
							}
						} else {
							fe.vals[vid] = fe.materializeZero(v.Type)
						}
					} else if idx >= 0 && idx < len(agg.elems) {
						// Fallback for synthetic multi-return tuple without FieldRange.
						el := agg.elems[idx]
						if dstKind == valScalar {
							cv := fe.coerceScalar(el.vid, el.ty, dstFi.Leaves[0].Ty, false, fe.isUnsigned(v.Type))
							fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: v.Type}
						} else {
							fe.vals[vid] = valRep{kind: valScalar, scalar: el, tid: v.Type}
						}
					} else {
						fe.vals[vid] = fe.materializeZero(v.Type)
					}
				case valMem:
					var fOff int64
					if idx >= 0 && idx < len(aggFi.FieldOff) {
						fOff = aggFi.FieldOff[idx]
					} else if fe.fn.Values[args[0]].Type != 0 {
						td := &fe.e.unit.Types[fe.fn.Values[args[0]].Type]
						if td.Kind == hir.TypeArray && td.Elem != 0 {
							fOff = int64(idx) * fe.e.flatOf(td.Elem).Size
						}
					}
					fp := fe.emitPtrAddConst(agg.memPtr, fOff)
					fe.vals[vid] = fe.emitLoadFromPtr(fp, v.Type, dstFi, false)
				case valScalar:
					if idx == 0 && dstKind == valScalar {
						cv := fe.coerceScalar(agg.scalar.vid, agg.scalar.ty, dstFi.Leaves[0].Ty, fe.isUnsigned(agg.tid), fe.isUnsigned(v.Type))
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: v.Type}
					} else {
						fe.vals[vid] = fe.materializeZero(v.Type)
					}
				default:
					fe.vals[vid] = fe.materializeZero(v.Type)
				}
			}

		case mir.OpPackTuple:
			fi := fe.e.flatOf(v.Type)
			if len(args) == 0 {
				fe.vals[vid] = fe.materializeZero(v.Type)
				continue
			}
			kind := fe.repKindForType(v.Type, fi)
			if kind == valNone && v.Type == 0 {
				// Synthetic untyped multi-return pack.
				// When the enclosing function uses GoSRet or any arg is valMem
				// (e.g., returning `(largeStruct, error)`), pack into a stack slot
				// matching fe.fp.RetFieldOff / OrigRetTids so storeRetValToSRet
				// preserves all bytes instead of dropping valMem operands.
				hasMemArg := fe.fp != nil && fe.fp.GoSRet
				argReps := make([]valRep, len(args))
				for k, a := range args {
					argReps[k] = fe.evalVal(a)
					if argReps[k].kind == valMem {
						hasMemArg = true
					}
				}
				if hasMemArg {
					var totalSize, totalAlign int64 = 0, 1
					offsets := make([]int64, len(args))
					tids := make([]hir.TypeID, len(args))
					if fe.fp != nil && fe.fp.GoSRet && len(fe.fp.RetFieldOff) == len(args) {
						totalSize = fe.fp.RetSize
						totalAlign = fe.fp.RetAlign
						copy(offsets, fe.fp.RetFieldOff)
						for k := range args {
							if k < len(fe.fp.OrigRetTids) {
								tids[k] = fe.fp.OrigRetTids[k]
							}
							if tids[k] == 0 {
								tids[k] = fe.fn.Values[args[k]].Type
							}
						}
					} else {
						for k, a := range args {
							tid := fe.fn.Values[a].Type
							tids[k] = tid
							afi := fe.e.flatOf(tid)
							al := afi.Align
							if al < 1 {
								al = 1
							}
							if al > totalAlign {
								totalAlign = al
							}
							totalSize = alignUp64(totalSize, al)
							offsets[k] = totalSize
							totalSize += afi.Size
						}
						totalSize = alignUp64(totalSize, totalAlign)
					}
					var slot int32
					if fe.directSRetPack[vid] && fe.sretPtr >= 0 && fe.fp != nil && fe.fp.GoSRet && len(fe.fp.RetFieldOff) == len(args) {
						slot = fe.sretPtr
					} else {
						slot = fe.emitEntryStackSlot(totalSize, totalAlign)
					}
					for k, ar := range argReps {
						fp := fe.emitPtrAddConst(slot, offsets[k])
						fe.emitStoreToPtr(fp, ar, tids[k], false)
					}
					fe.vals[vid] = valRep{kind: valMem, memPtr: slot, tid: v.Type}
					continue
				}
				var elems []kval
				for _, ar := range argReps {
					switch ar.kind {
					case valScalar:
						elems = append(elems, ar.scalar)
					case valTuple:
						elems = append(elems, ar.elems...)
					}
				}
				if len(elems) == 1 {
					fe.vals[vid] = valRep{kind: valScalar, scalar: elems[0], tid: v.Type}
				} else if len(elems) > 1 {
					fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
				} else {
					fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
				}
				continue
			}
			switch kind {
			case valNone:
				fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
			case valScalar:
				fe.vals[vid] = valRep{
					kind:   valScalar,
					scalar: kval{vid: fe.evalScalar(args[0], fi.Leaves[0].Ty, fe.isUnsigned(v.Type)), ty: fi.Leaves[0].Ty},
					tid:    v.Type,
				}
			case valTuple:
				elems := make([]kval, 0, len(fi.Leaves))
				for k, a := range args {
					if k >= len(fi.FieldRange) {
						break
					}
					rng := fi.FieldRange[k]
					if rng.Count == 0 {
						continue
					}
					ar := fe.evalVal(a)
					targetLeaves := fi.Leaves[rng.Start : rng.Start+rng.Count]
					elems = append(elems, fe.flattenValToLeaves(ar, targetLeaves)...)
				}
				for len(elems) < len(fi.Leaves) {
					lf := fi.Leaves[len(elems)]
					elems = append(elems, kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty})
				}
				fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
			case valMem:
				var slot int32
				if fe.directSRetPack[vid] && fe.sretPtr >= 0 && fe.fp != nil && fe.fp.GoSRet && fi.Size == fe.fp.RetSize {
					slot = fe.sretPtr
				} else {
					slot = fe.emitEntryStackSlot(fi.Size, fi.Align)
				}
				td := fe.typeDesc(v.Type)
				for k, a := range args {
					var fOff int64
					var fTid hir.TypeID
					if k < len(fi.FieldOff) {
						fOff = fi.FieldOff[k]
					}
					if td != nil {
						switch td.Kind {
						case hir.TypeStruct, hir.TypeTuple:
							if k < len(td.Fields) {
								fTid = td.Fields[k].Type
							}
						case hir.TypeArray:
							fTid = td.Elem
							fOff = int64(k) * fe.e.flatOf(td.Elem).Size
						}
					}
					ar := fe.evalVal(a)
					if fTid == 0 && !(ar.kind == valScalar && isPtrTy(ar.scalar.ty)) {
						fTid = fe.fn.Values[a].Type
					}
					fp := fe.emitPtrAddConst(slot, fOff)
					fe.emitStoreToPtr(fp, ar, fTid, false)
				}
				fe.vals[vid] = valRep{kind: valMem, memPtr: slot, tid: v.Type}
			}

		case mir.OpSelect:
			if len(args) >= 3 {
				cond := fe.evalCond(args[0])
				tr := fe.evalVal(args[1])
				fr := fe.evalVal(args[2])
				fi := fe.e.flatOf(v.Type)
				kind := fe.repKindForType(v.Type, fi)
				switch kind {
				case valNone:
					fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
				case valScalar:
					ty := fi.Leaves[0].Ty
					tv := fe.evalScalar(args[1], ty, fe.isUnsigned(v.Type))
					fv := fe.evalScalar(args[2], ty, fe.isUnsigned(v.Type))
					sv := fe.emit(bInst{kind: biSelect, op: OpSelect, ty: ty, poolArgs: []int32{cond, tv, fv}})
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: sv, ty: ty}, tid: v.Type}
				case valTuple:
					tl := fe.flattenValToLeaves(tr, fi.Leaves)
					fl := fe.flattenValToLeaves(fr, fi.Leaves)
					elems := make([]kval, len(fi.Leaves))
					for k, lf := range fi.Leaves {
						sv := fe.emit(bInst{kind: biSelect, op: OpSelect, ty: lf.Ty, poolArgs: []int32{cond, tl[k].vid, fl[k].vid}})
						elems[k] = kval{vid: sv, ty: lf.Ty}
					}
					fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
				case valMem:
					tp := fe.ensureValMemPtr(tr, fi)
					fp := fe.ensureValMemPtr(fr, fi)
					sv := fe.emit(bInst{kind: biSelect, op: OpSelect, ty: TyPtrAs0, poolArgs: []int32{cond, tp, fp}})
					fe.vals[vid] = valRep{kind: valMem, memPtr: sv, tid: v.Type}
				}
			}

		case mir.OpLoad:
			if len(args) >= 1 {
				ptr := fe.evalScalar(args[0], TyPtrAs0, true)
				vol := false
				if (v.Flags & mir.FlagVolatile) != 0 {
					isIntDefer := fe.fn.Values[args[0]].Op == mir.OpAlloc && strings.HasPrefix(fe.fn.Values[args[0]].AuxSym, ".defer_")
					if !fe.wasDwarfEH || !isIntDefer {
						vol = true
					}
				}
				if v.Type == 0 {
					lv := fe.emitLoadScalar(ptr, fe.e.tp.wordTy, vol)
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: lv, ty: fe.e.tp.wordTy}, tid: 0}
				} else {
					fi := fe.e.flatOf(v.Type)
					var mask uint64
					if int(vid) < len(fe.loadLeafMask) {
						mask = fe.loadLeafMask[vid]
					}
					fe.vals[vid] = fe.emitLoadFromPtrMasked(ptr, v.Type, fi, vol, mask)
				}
			}

		case mir.OpStore, mir.OpWriteBarrier:
			if len(args) >= 2 {
				ptr := fe.evalScalar(args[0], TyPtrAs0, true)
				valTid := fe.fn.Values[args[1]].Type
				valR := fe.evalVal(args[1])
				if valR.kind == valNone {
					continue
				}
				isWB := v.Op == mir.OpWriteBarrier && fe.e.tp.isNativeGoGC && !fe.isLocalAddr(args[0])
				vol := false
				if (v.Flags & mir.FlagVolatile) != 0 {
					isIntDefer := fe.fn.Values[args[0]].Op == mir.OpAlloc && strings.HasPrefix(fe.fn.Values[args[0]].AuxSym, ".defer_")
					if !fe.wasDwarfEH || !isIntDefer {
						vol = true
					}
				}
				var storeTid hir.TypeID
				if valR.kind == valScalar {
					if fe.fn.Values[args[0]].Op == mir.OpAlloc && fe.fn.Values[args[0]].Type != 0 {
						allocFi := fe.e.flatOf(fe.fn.Values[args[0]].Type)
						if !allocFi.IsAgg && len(allocFi.Leaves) == 1 {
							storeTid = fe.fn.Values[args[0]].Type
						}
					}
				} else {
					storeTid = valTid
				}
				if isWB {
					fe.emitWBStore(ptr, valR, valTid, storeTid, vol)
				} else {
					fe.emitStoreToPtr(ptr, valR, storeTid, vol)
				}
			}

		case mir.OpConvert:
			if len(args) >= 1 {
				dstFi := fe.e.flatOf(v.Type)
				if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
					dstTy := dstFi.Leaves[0].Ty
					cv := fe.evalScalar(args[0], dstTy, fe.isUnsigned(v.Type))
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstTy}, tid: v.Type}
				} else {
					fe.vals[vid] = fe.evalVal(args[0])
				}
			}

		case mir.OpAdd, mir.OpSub, mir.OpMul, mir.OpDiv, mir.OpRem,
			mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpShl, mir.OpShr:
			fe.emitBinOp(vid, v, args)

		case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq:
			fe.emitCmpOp(vid, v, args)

		case mir.OpNeg:
			if len(args) >= 1 {
				fi := fe.e.flatOf(v.Type)
				if !fi.IsAgg && len(fi.Leaves) == 1 {
					ty := fi.Leaves[0].Ty
					x := fe.evalScalar(args[0], ty, fe.isUnsigned(v.Type))
					if isFloatTy(ty) {
						nv := fe.emit(bInst{kind: biPlain, op: OpFNeg, ty: ty, arg0: x})
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: nv, ty: ty}, tid: v.Type}
					} else if intBitWidth(ty) < 32 {
						xw := fe.coerceScalar(x, ty, TyI32, false, false)
						nw := fe.emit(bInst{kind: biPlain, op: OpNeg, flags: FlagWrap, ty: TyI32, arg0: xw})
						nv := fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: ty, arg0: nw})
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: nv, ty: ty}, tid: v.Type}
					} else {
						nv := fe.emit(bInst{kind: biPlain, op: OpNeg, flags: FlagWrap, ty: ty, arg0: x})
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: nv, ty: ty}, tid: v.Type}
					}
				}
			}

		case mir.OpNot:
			if len(args) >= 1 {
				c := fe.evalCond(args[0])
				cw := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: c})
				z := fe.emitConstInt(TyI32, 0)
				res := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: cw, arg1: z})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
			}

		case mir.OpPreemptCheck:
			if v.AuxInt <= 0 || fe.e.optLevel < backend.OptO2 {
				fe.emitPreemptCheck()
			}

		case mir.OpGoSpawn:
			if len(args) >= 3 {
				fv := fe.evalScalar(args[0], TyPtrAs0, true)
				env := fe.evalScalar(args[1], TyPtrAs0, true)
				fnPtr := fe.emitLoadScalar(fv, TyPtrAs0, false)
				fp := fe.e.getOrDeclareProto("__llgo2_g_spawn")
				fe.emitCallOrInvoke(fp, []int32{fnPtr, env}, bi, nil, 0, 0)
			}

		case mir.OpIntrinsic:
			fe.emitIntrinsic(vid, v, args)

		case mir.OpCall, mir.OpForeignCall:
			fe.emitDirectCall(vid, v, args, bi)

		case mir.OpCallClosure:
			fe.emitIndirectCall(vid, v, args, bi, true)

		case mir.OpCallIndirect:
			fe.emitIndirectCall(vid, v, args, bi, false)
		}
	}

	fe.mirExitBB[bi] = fe.curBB
}

func (fe *funcEmitter) emitMIRBlockTerm(bi int, entryParams []int32) {
	if fe.skippedSwitchBlks[bi] {
		return
	}
	b := &fe.fn.Blocks[bi]
	fe.curBB = fe.mirExitBB[bi]

	switch b.Term {
	case mir.TermJump:
		tgt := int(b.Succs[0])
		eArgs := fe.resolvePhiEdgeArgs(bi, tgt)
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btJmp,
			target0: fe.mirEntryBB[tgt],
			args0:   eArgs,
		}
	case mir.TermBranch:
		if taken, ok := evalStaticMIRBranchCond(fe.fn, b.Cond); ok {
			tgt := int(b.Succs[1])
			if taken {
				tgt = int(b.Succs[0])
			}
			eArgs := fe.resolvePhiEdgeArgs(bi, tgt)
			fe.blocks[fe.curBB].term = bTerm{
				kind:    btJmp,
				target0: fe.mirEntryBB[tgt],
				args0:   eArgs,
			}
			return
		}
		if fe.tryEmitRangeGuardedSwitch(bi) || fe.tryEmitSwitchChain(bi) {
			return
		}
		cond := fe.evalCond(b.Cond)
		t0 := int(b.Succs[0])
		t1 := int(b.Succs[1])
		a0 := fe.resolvePhiEdgeArgs(bi, t0)
		a1 := fe.resolvePhiEdgeArgs(bi, t1)
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btBr,
			cond:    cond,
			target0: fe.mirEntryBB[t0],
			target1: fe.mirEntryBB[t1],
			args0:   a0,
			args1:   a1,
		}
	case mir.TermSwitch:
		fe.emitMIRSwitchTerm(bi)
	case mir.TermReturn:
		if fe.fp.GoSRet {
			sretPtr := entryParams[0]
			if b.RetVal != mir.NoValue {
				rv := fe.evalVal(b.RetVal)
				fe.storeRetValToSRet(sretPtr, rv)
			} else {
				fe.emitZeroMem(sretPtr, fe.fp.RetSize)
			}
			fe.blocks[fe.curBB].term = bTerm{kind: btRet}
		} else if len(fe.fp.KirRetTys) == 0 {
			fe.blocks[fe.curBB].term = bTerm{kind: btRet}
		} else if b.RetVal != mir.NoValue {
			rv := fe.evalVal(b.RetVal)
			retVals := fe.flattenValToRetTys(rv, fe.fp.KirRetTys)
			fe.blocks[fe.curBB].term = bTerm{kind: btRet, args0: retVals}
		} else {
			retVals := make([]int32, len(fe.fp.KirRetTys))
			for i, rty := range fe.fp.KirRetTys {
				retVals[i] = fe.emitZeroScalar(rty)
			}
			fe.blocks[fe.curBB].term = bTerm{kind: btRet, args0: retVals}
		}
	default:
		fe.blocks[fe.curBB].term = bTerm{kind: btUnreachable}
	}
}

func (fe *funcEmitter) emitMIRSwitchTerm(bi int) {
	b := &fe.fn.Blocks[bi]
	if len(b.Succs) < 1 {
		fe.blocks[fe.curBB].term = bTerm{kind: btUnreachable}
		return
	}
	sTid := fe.fn.Values[b.Cond].Type
	sFi := fe.e.flatOf(sTid)
	sTy := TyI64
	if !sFi.IsAgg && len(sFi.Leaves) == 1 && isIntTy(sFi.Leaves[0].Ty) {
		sTy = sFi.Leaves[0].Ty
	}
	scrut := fe.evalScalar(b.Cond, sTy, fe.isUnsigned(sTid))

	// Normalize keys into Kova's canonical signless domain (kova/ir/switch.taut)
	// and deduplicate modulo scrutinee bit width.
	normKey := func(k int64) (val int64, uniq uint64) {
		switch sTy {
		case TyI1:
			u := uint64(k) & 1
			return int64(u), u
		case TyI8:
			u := uint64(uint8(k))
			return int64(u), u
		case TyI16:
			u := uint64(uint16(k))
			return int64(u), u
		case TyI32:
			u := uint64(uint32(k))
			return int64(int32(u)), u
		default:
			return k, uint64(k)
		}
	}

	type rawArm struct {
		val       int64
		targetMIR int
	}
	nc := len(b.SwitchKeys)
	if len(b.SwitchTargets) < nc {
		nc = len(b.SwitchTargets)
	}
	arms := make([]rawArm, 0, nc)
	seenKeys := make(map[uint64]bool, nc)
	armCount := make(map[int]int, len(b.Succs))
	defMIR := int(b.Succs[0])
	armCount[defMIR]++
	for k := 0; k < nc; k++ {
		kv, uq := normKey(b.SwitchKeys[k])
		if seenKeys[uq] {
			continue
		}
		seenKeys[uq] = true
		tgt := int(b.SwitchTargets[k])
		arms = append(arms, rawArm{val: kv, targetMIR: tgt})
		armCount[tgt]++
	}

	// Kova OP_SWITCH targets must have 0 block params and must not be join blocks
	// where Kova mem2reg could later insert block params.
	trampCache := make(map[int]int, len(b.Succs))
	getTarget := func(targetMIR int) int {
		if kb, ok := trampCache[targetMIR]; ok {
			return kb
		}
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			tb := fe.newBlock()
			fe.blocks[tb].term = bTerm{kind: btUnreachable}
			trampCache[targetMIR] = tb
			return tb
		}
		hasPhis := len(fe.phisByMIR[targetMIR]) > 0
		if !hasPhis && len(fe.fn.Blocks[targetMIR].Preds) == 1 && !fe.skippedSwitchBlks[targetMIR] && armCount[targetMIR] == 1 {
			trampCache[targetMIR] = fe.mirEntryBB[targetMIR]
			return fe.mirEntryBB[targetMIR]
		}
		tb := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = tb
		eArgs := fe.resolvePhiEdgeArgs(bi, targetMIR)
		fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR], args0: eArgs}
		fe.curBB = savedBB
		trampCache[targetMIR] = tb
		return tb
	}

	if len(arms) == 0 {
		eArgs := fe.resolvePhiEdgeArgs(bi, defMIR)
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btJmp,
			target0: fe.mirEntryBB[defMIR],
			args0:   eArgs,
		}
		return
	}

	defBB := getTarget(defMIR)
	swCases := make([]bSwitchCase, len(arms))
	for i, a := range arms {
		swCases[i] = bSwitchCase{
			val:    a.val,
			target: getTarget(a.targetMIR),
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   scrut,
		target0:     defBB,
		switchCases: swCases,
	}
}

func (fe *funcEmitter) resolvePhiEdgeArgs(predMIR, succMIR int) []int32 {
	phis := fe.phisByMIR[succMIR]
	if len(phis) == 0 {
		return nil
	}
	var out []int32
	for _, ph := range phis {
		var argVid mir.ValueID = mir.NoValue
		for pi, p := range ph.preds {
			if int(p) == predMIR && pi < len(ph.origArgs) {
				argVid = ph.origArgs[pi]
				break
			}
		}
		var ar valRep
		if argVid != mir.NoValue {
			ar = fe.evalVal(argVid)
		}
		switch ph.kind {
		case valScalar:
			ty := ph.leaves[0].Ty
			if ar.kind == valScalar {
				out = append(out, fe.coerceScalar(ar.scalar.vid, ar.scalar.ty, ty, fe.isUnsigned(ar.tid), fe.isUnsigned(ph.tid)))
			} else {
				out = append(out, fe.emitZeroScalar(ty))
			}
		case valTuple:
			els := fe.flattenValToLeaves(ar, ph.leaves)
			for _, el := range els {
				out = append(out, el.vid)
			}
		case valMem:
			fi := fe.e.flatOf(ph.tid)
			out = append(out, fe.ensureValMemPtr(ar, fi))
		}
	}
	return out
}

func (fe *funcEmitter) emitEHLpadBlock() {
	fe.curBB = fe.ehLpadBB
	excPtr := fe.emit(bInst{kind: biPlain, op: OpLandingPad, flags: LPadCatchAll, ty: TyPtrAs0, extra: 0})
	sel := fe.emit(bInst{kind: biPlain, op: OpLandingPad, flags: 0, ty: TyI32, extra: 1})
	// Pass NULL for defer_fp (see design note: Kova AArch64 prologue saves x29
	// without chaining `mov x29, sp`, and rt_panic_eh.c skips FP chain check
	// cleanly when defer_fp == NULL).
	nullFP := fe.emitNullPtr()
	enterFP := fe.e.getOrDeclareProto("__llgo2_eh_enter_lpad")
	fe.emit(bInst{
		kind:     biCall,
		op:       OpCall,
		ty:       TyVoid,
		extra:    uint16(enterFP.KirFuncIdx),
		poolArgs: []int32{fe.ehCatchPtr, excPtr, nullFP, sel},
	})

	// Pass zero arguments for any block params on ehUnwindBlk.
	unwMIR := int(fe.ehUnwindBlk)
	unwBB := fe.mirEntryBB[unwMIR]
	var zArgs []int32
	for _, bp := range fe.blocks[unwBB].params {
		zArgs = append(zArgs, fe.emitZeroScalar(bp.ty))
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:    btJmp,
		target0: unwBB,
		args0:   zArgs,
	}
}
