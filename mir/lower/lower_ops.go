package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// LowerOps lowers all high-level Go container, interface, deep-comparison,
// high-level conversion, heap allocation, closure construction, and nil-check
// operations in unit into Core-IR primitives and runtime calls.
//
// It is pure (does not mutate the caller's Unit/Funcs) and idempotent (calling
// it on an already-lowered unit returns unit unchanged). LowerRTTI must have
// been run before LowerOps (or LowerOps runs it automatically if !unit.RTTILowered).
func LowerOps(unit *backend.Unit, opts OpsOptions) *backend.Unit {
	if unit == nil || unit.OpsLowered {
		return unit
	}
	if !unit.RTTILowered {
		unit = LowerRTTI(unit, Options{})
	}
	out := *unit
	out.Types = append([]hir.TypeDesc(nil), unit.Types...)
	out.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	out.Globals = append([]backend.GlobalDecl(nil), unit.Globals...)
	out.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	out.Funcs = append([]*mir.Func(nil), unit.Funcs...)

	l := newOpsLowerer(&out, opts)
	lowerOpsInPlace(l)
	return &out
}

func lowerOpsInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || l.unit.OpsLowered {
		return
	}
	out := l.unit

	// 1. Compute pre-lowering optimization & TBAA hints on every defined function
	//    before expanding high-level ops (so LLVM InlineHint / OptNone / Cold /
	//    Go TBAA decisions stay 100% identical to pre-lowering MIR).
	for _, fn := range out.Funcs {
		if fn == nil {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil {
			l.computePreLowerHints(fn, decl)
		}
	}

	// 2. Rewrite only functions that contain high-level Go ops into Core-IR.
	for i, fn := range out.Funcs {
		if fn == nil || !funcNeedsOpsLowering(l, fn) {
			continue
		}
		decl := l.findDecl(fn.Name)
		rw := newFuncRewriter(l, fn, decl, true)
		out.Funcs[i] = rw.rewrite()
	}

	out.OpsLowered = true
}

func funcNeedsOpsLowering(l *opsLowerer, fn *mir.Func) bool {
	for i := range fn.Values {
		v := &fn.Values[i]
		switch v.Op {
		case mir.OpHeapAlloc, mir.OpNilCheck, mir.OpMakeClosure,
			mir.OpMakeInterface, mir.OpIfaceInvoke, mir.OpTypeAssert,
			mir.OpComplexMake, mir.OpComplexReal, mir.OpComplexImag,
			mir.OpStringLen, mir.OpStringConcat, mir.OpStringEq,
			mir.OpSliceIndex, mir.OpSliceElemAddr, mir.OpSliceCap,
			mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceSub, mir.OpSliceAppendSlice,
			mir.OpMapMake, mir.OpMapSet, mir.OpMapGet, mir.OpMapDelete, mir.OpMapLen,
			mir.OpMapIterInit, mir.OpMapIterNext,
			mir.OpChanMake, mir.OpChanSend, mir.OpChanRecv,
			mir.OpChanTrySend, mir.OpChanTryRecv, mir.OpChanSelect, mir.OpChanClose,
			mir.OpCoroSuspend, mir.OpCopy, mir.OpClear,
			mir.OpUnsafeAdd, mir.OpUnsafeSlice, mir.OpUnsafeData, mir.OpUnsafeString:
			return true
		case mir.OpPreemptCheck:
			if l.opts.LowerPreemptCheck && l.ti.isNativeGoGC {
				return true
			}
		case mir.OpAdd, mir.OpSub, mir.OpMul:
			if _, isC := l.complexElemTid(v.Type); isC {
				return true
			}
		case mir.OpNeg:
			if _, isC := l.complexElemTid(v.Type); isC {
				return true
			}
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 1 && int(args[0]) < len(fn.Values) {
				if _, isC := l.complexElemTid(fn.Values[args[0]].Type); isC {
					return true
				}
			}
		case mir.OpDiv, mir.OpRem:
			if _, isC := l.complexElemTid(v.Type); isC {
				return true
			}
			if (v.Flags&mir.FlagInBounds) == 0 && l.isArithIntKind(v.Type) {
				return true
			}
		case mir.OpShl, mir.OpShr:
			if (v.Flags&mir.FlagInBounds) == 0 && l.isArithIntKind(v.Type) {
				return true
			}
		case mir.OpCall, mir.OpForeignCall:
			nCallArgs := int(v.ArgLen)
			if v.Op.RequiresMem() && nCallArgs > 0 {
				nCallArgs--
			}
			if isRuntimeUnpackCall(v.AuxSym, nCallArgs) || l.isLoweredAtomicOrRuntimeCall(v.Op, v.AuxSym, nCallArgs) {
				return true
			}
		case mir.OpCallClosure:
			if (v.Flags & mir.FlagNonNil) == 0 {
				return true
			}
		case mir.OpStore:
			if (v.Flags & mir.FlagVolatile) == 0 {
				if args := fn.ValueArgs(mir.ValueID(i)); len(args) >= 2 && int(args[0]) < len(fn.Values) && int(args[1]) < len(fn.Values) {
					av := &fn.Values[args[0]]
					rhs := &fn.Values[args[1]]
					if av.Op == mir.OpAlloc && av.Block == 0 && (av.Flags&mir.FlagNoZeroInit) == 0 &&
						av.Type != 0 && rhs.Type == av.Type && !strings.HasPrefix(av.AuxSym, ".") &&
						(rhs.Op == mir.OpConstNil || rhs.Op == mir.OpConstInt || rhs.Op == mir.OpConstBool || rhs.Op == mir.OpConstFloat) {
						if td := l.typeDesc(av.Type); td != nil && !td.HasPointers {
							return true
						}
					}
				}
			}
		case mir.OpSIMD:
			if (v.AuxInt & 0xFFFF) == int64(mir.SIMDToArch) {
				return true
			}
		case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq:
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 {
				for side := 0; side < 2; side++ {
					if int(args[side]) < len(fn.Values) {
						if td := l.typeDesc(fn.Values[args[side]].Type); td != nil {
							switch td.Kind {
							case hir.TypeString, hir.TypeSlice, hir.TypeInterface,
								hir.TypeComplex64, hir.TypeComplex128,
								hir.TypeStruct, hir.TypeArray:
								return true
							}
						}
					}
				}
			}
		case mir.OpConvert:
			if dstTd := l.typeDesc(v.Type); dstTd != nil {
				switch dstTd.Kind {
				case hir.TypeString, hir.TypeSlice, hir.TypeComplex64, hir.TypeComplex128, hir.TypeArray:
					return true
				}
			}
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 1 && int(args[0]) < len(fn.Values) {
				if srcTd := l.typeDesc(fn.Values[args[0]].Type); srcTd != nil {
					switch srcTd.Kind {
					case hir.TypeString, hir.TypeSlice, hir.TypeComplex64, hir.TypeComplex128, hir.TypeArray:
						return true
					}
				}
			}
		}
	}
	return false
}

// computePreLowerHints reproduces backend/llvm/cshim_emit.cpp's pre-lowering
// InlineHint, init-size, giant-setjmp, giant-single-BB, and has_unsafe_op
// heuristics directly on pre-lowered MIR so ops expansion never perturbs LLVM
// inlining or Go TBAA decisions.
func (l *opsLowerer) computePreLowerHints(fn *mir.Func, decl *backend.FuncDecl) {
	if decl.Synthetic {
		return
	}
	// Check unsafe ops for Go TBAA gating and caller-introspection calls.
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpCall && backend.IsCallerIntrospectSym(v.AuxSym) {
			decl.HasCallerIntrospect = true
		}
		if !decl.HasUnsafeOp {
			if v.Op == mir.OpUnsafeAdd || v.Op == mir.OpUnsafeSlice ||
				v.Op == mir.OpUnsafeData || v.Op == mir.OpUnsafeString ||
				v.Op == mir.OpForeignCall {
				decl.HasUnsafeOp = true
			} else if td := l.typeDesc(v.Type); td != nil && (td.Kind == hir.TypeUnsafePtr || td.Kind == hir.TypeUintptr) {
				decl.HasUnsafeOp = true
			}
		}
	}

	// Compute init-size / giant-setjmp / giant-single-BB opt-level guards.
	hasDeferPush := false
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpDeferPush {
			hasDeferPush = true
			break
		}
	}
	maxBBVals := 0
	for bi := range fn.Blocks {
		if len(fn.Blocks[bi].Values) > maxBBVals {
			maxBBVals = len(fn.Blocks[bi].Values)
		}
	}
	isSpeedOpt := l.opts.OptLevel >= backend.OptO1 && l.opts.OptLevel <= backend.OptO3
	isPkgInit := isPkgInitSymLocal(fn.Name)
	if isPkgInit && len(fn.Values) > 2500 {
		decl.HugeInit = true
	} else if isPkgInit && isSpeedOpt && len(fn.Values) > 64 {
		decl.MedInit = true
	}
	if !l.ti.useDwarfEH && hasDeferPush && len(fn.Values) > 500 {
		decl.GiantSetjmp = true
	}
	if maxBBVals > 4000 {
		decl.GiantSingleBB = true
	}

	// Compute InlineHint (matching cshim_emit.cpp:1205-1326).
	optLevel := l.opts.OptLevel
	if optLevel < backend.OptO2 || optLevel > backend.OptO3 || decl.NoInline {
		return
	}
	hintLimit := 36
	if optLevel == backend.OptO3 {
		hintLimit = 48
	}
	if decl.AvailableExternally && len(fn.Values) <= hintLimit {
		decl.InlineHint = true
		return
	}
	fnName := decl.Sym
	if fnName == "" {
		fnName = fn.Name
	}
	isCompactCoro := decl.IsCoro && !decl.IsCoroCold && strings.HasSuffix(fnName, "$coro")
	isCoroBridge := isCompactCoro && len(fn.Name) >= 5 && !l.hasDecl(fn.Name[:len(fn.Name)-5]+"$resume")
	isCoroAux := strings.Contains(fnName, "$gentry") || strings.Contains(fnName, "$alloc") || strings.Contains(fnName, "$gspawn")
	isInitLike := isInitLikeSym(fn.Name, decl)
	if (decl.IsCoro && !isCompactCoro) || decl.IsCoroResume || isInitLike || isCoroAux {
		return
	}

	addHint := false
	if !isCompactCoro && len(fn.Values) <= hintLimit {
		for i := range fn.Values {
			if fn.Values[i].Op == mir.OpHeapAlloc || fn.Values[i].Op == mir.OpSliceMake {
				addHint = true
				break
			}
		}
	}
	if !addHint {
		isColdCoroLabel := func(lbl string) bool {
			return strings.HasPrefix(lbl, "coro.dispatch") ||
				strings.HasPrefix(lbl, "coro.save.") ||
				strings.HasPrefix(lbl, "coro.alloc.") ||
				strings.HasPrefix(lbl, "coro.susp.") ||
				strings.HasPrefix(lbl, "coro.resume.") ||
				lbl == "coro.resusp" ||
				strings.HasPrefix(lbl, "coro.done.") ||
				strings.HasPrefix(lbl, "coro.scrub.") ||
				strings.HasPrefix(lbl, "coro.loadret.") ||
				strings.HasPrefix(lbl, "coro.restore.") ||
				strings.HasPrefix(lbl, "coro.preempt.")
		}
		hotVals := 0
		hotBlks := 0
		for bi := range fn.Blocks {
			if isCompactCoro && isColdCoroLabel(fn.Blocks[bi].Label) {
				continue
			}
			hotBlks++
			hotVals += len(fn.Blocks[bi].Values)
		}
		maxHotVals := 0
		maxHotBlks := 0
		if isCompactCoro {
			if optLevel == backend.OptO3 {
				maxHotVals = 180
				maxHotBlks = 24
			} else {
				maxHotVals = 112
				maxHotBlks = 14
			}
		} else if optLevel == backend.OptO3 {
			maxHotVals = 160
			maxHotBlks = 28
		}
		if maxHotVals > 0 && hotVals <= maxHotVals && hotBlks <= maxHotBlks {
			hasBackedge := hasCFGBackedge(fn)
			allowLoop := !isCompactCoro && optLevel == backend.OptO3 && len(fn.Values) <= 128 && len(fn.Blocks) <= 16
			allowSingleIface := !hasBackedge && ((isCoroBridge && len(fn.Values) <= 48 && len(fn.Blocks) <= 10) || isCompactCoro)
			hasHeavyOp := false
			ifaceCount := 0
			if !hasBackedge || allowLoop {
				for i := range fn.Values {
					v := &fn.Values[i]
					switch v.Op {
					case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover,
						mir.OpGoSpawn, mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect:
						hasHeavyOp = true
					case mir.OpForeignCall:
						if (v.Flags & mir.FlagNonBlocking) == 0 {
							// Allow tiny acyclic single-C-call anonymous closures (e.g.
							// cgo pointer-check wrappers) to receive InlineHint so callers
							// eliminate the stack closure and wrapper frame.
							if hasBackedge || !strings.Contains(fnName, ".func") || len(fn.Values) > 48 {
								hasHeavyOp = true
							}
						}
					case mir.OpIfaceInvoke:
						ifaceCount++
						if !allowSingleIface || ifaceCount > 1 {
							hasHeavyOp = true
						}
					}
					if hasHeavyOp {
						break
					}
				}
			}
			if (!hasBackedge || allowLoop) && !hasHeavyOp {
				addHint = true
			}
		}
	}
	if addHint {
		decl.InlineHint = true
	}
}

func hasCFGBackedge(fn *mir.Func) bool {
	nb := len(fn.Blocks)
	color := make([]uint8, nb)
	type frame struct {
		u   int
		idx int
	}
	stk := make([]frame, 0, nb)
	for root := 0; root < nb; root++ {
		if color[root] != 0 {
			continue
		}
		color[root] = 1
		stk = append(stk, frame{u: root, idx: 0})
		for len(stk) > 0 {
			top := &stk[len(stk)-1]
			succs := fn.Blocks[top.u].Succs
			if top.idx < len(succs) {
				s := int(succs[top.idx])
				top.idx++
				if s < 0 || s >= nb {
					continue
				}
				if color[s] == 1 {
					return true
				}
				if color[s] == 0 {
					color[s] = 1
					stk = append(stk, frame{u: s, idx: 0})
				}
			} else {
				color[top.u] = 2
				stk = stk[:len(stk)-1]
			}
		}
	}
	return false
}

func (rw *funcRewriter) rewrite() *mir.Func {
	orig := rw.orig
	order := rw.rpoOrder()

	// Ensure v0 (OpInitMem) is always at index 0 of newFn.
	if len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return rw.finalize()
	}

	for _, bi := range order {
		ob := &orig.Blocks[bi]
		rw.origBlk = bi
		rw.curBlk = rw.blockEntry[bi]
		rw.curMem = rw.newV0

		for _, vid := range ob.Values {
			v := &orig.Values[vid]
			rw.curLine = v.Line

			// Skip values elided by fused lowering (e.g. map-iter range-header extracts).
			if rw.elidedValues[vid] {
				continue
			}

			// Skip elided large-aggregate OpLoads (their consumers read elidedLoadSrc directly).
			if v.Op == mir.OpLoad {
				if _, elided := rw.elidedLoadSrc[vid]; elided {
					continue
				}
			}

			// Thread explicit Mem token from original op if it requires one.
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

			case mir.OpPhi:
				isMem := (v.Flags & mir.FlagIsMem) != 0
				var flags mir.ValueFlags
				if isMem {
					flags = mir.FlagIsMem
				}
				// Emit placeholder Phi (args patched in finalize once all blocks are lowered).
				id := rw.fn.Emit(rw.curBlk, mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, flags, v.Line)
				rw.valMap[vid] = id
				if isMem {
					rw.memMap[vid] = id
					rw.curMem = id
				}
				rw.pendingPhis = append(rw.pendingPhis, pendingPhi{
					oldVid: vid,
					newVid: id,
					oldBlk: bi,
					isMem:  isMem,
				})

			case mir.OpHeapAlloc:
				res := rw.lowerHeapAlloc(v)
				rw.valMap[vid] = res
				rw.memMap[vid] = rw.curMem

			case mir.OpNilCheck:
				if !rw.elidedNilChecks[vid] {
					rw.lowerNilCheck(v, origArgs, bi)
				}

			case mir.OpMakeClosure:
				res := rw.lowerMakeClosure(v, origArgs)
				rw.valMap[vid] = res

			case mir.OpMakeInterface:
				res := rw.lowerMakeInterface(v, origArgs)
				rw.valMap[vid] = res

			case mir.OpIfaceInvoke:
				res := rw.lowerIfaceInvoke(v, origArgs)
				rw.valMap[vid] = res
				rw.memMap[vid] = rw.curMem

			case mir.OpAlloc:
				if rw.elidedAllocZero[vid] {
					vc := *v
					vc.Flags |= mir.FlagNoZeroInit
					rw.copyOp(vid, &vc, origArgs)
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpTypeAssert:
				res := rw.lowerTypeAssert(vid, v, origArgs)
				if res != mir.NoValue {
					rw.valMap[vid] = res
				}
				if _, isSplit := rw.splitMem[vid]; !isSplit {
					rw.memMap[vid] = rw.curMem
				}

			case mir.OpComplexMake:
				rw.valMap[vid] = rw.lowerComplexMake(v, origArgs)

			case mir.OpComplexReal:
				rw.valMap[vid] = rw.lowerComplexPart(v, origArgs, 0)

			case mir.OpComplexImag:
				rw.valMap[vid] = rw.lowerComplexPart(v, origArgs, 1)

			case mir.OpNeg:
				if res, handled := rw.lowerComplexNeg(v, origArgs); handled {
					rw.valMap[vid] = res
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpAdd, mir.OpSub, mir.OpMul:
				if res, handled := rw.lowerComplexBinOp(v, origArgs); handled {
					rw.valMap[vid] = res
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpDiv, mir.OpRem:
				if res, handled := rw.lowerComplexBinOp(v, origArgs); handled {
					rw.valMap[vid] = res
				} else if res, handled := rw.lowerIntDivRem(v, origArgs); handled {
					rw.valMap[vid] = res
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpShl, mir.OpShr:
				if res, handled := rw.lowerIntShift(vid, v, origArgs); handled {
					rw.valMap[vid] = res
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpCall, mir.OpForeignCall:
				if res, handled := rw.lowerRuntimeUnpackCall(v, origArgs); handled {
					if res != mir.NoValue {
						rw.valMap[vid] = res
					}
					rw.memMap[vid] = rw.curMem
				} else if res, handled := rw.lowerAtomicOrRuntimeCall(v, origArgs); handled {
					if res != mir.NoValue {
						rw.valMap[vid] = res
					}
					rw.memMap[vid] = rw.curMem
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpCallClosure:
				if rw.elidedNilChecks[vid] {
					vc := *v
					vc.Flags |= mir.FlagNonNil
					rw.copyOp(vid, &vc, origArgs)
				} else if res, handled := rw.lowerCallClosure(v, origArgs); handled {
					if res != mir.NoValue {
						rw.valMap[vid] = res
					}
					rw.memMap[vid] = rw.curMem
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpSIMD:
				if res, handled := rw.lowerSIMDToArch(v, origArgs); handled {
					rw.valMap[vid] = res
					rw.memMap[vid] = rw.curMem
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq:
				if res, handled := rw.lowerCmpOp(v, origArgs); handled {
					rw.valMap[vid] = res
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpConvert:
				if res, handled := rw.lowerConvertOp(v, origArgs); handled {
					rw.valMap[vid] = res
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			case mir.OpMapIterNext:
				res := rw.lowerMapIterNext(vid, v, origArgs)
				if res != mir.NoValue {
					rw.valMap[vid] = res
				}
				if _, isSplit := rw.splitMem[vid]; !isSplit {
					rw.memMap[vid] = rw.curMem
				}

			case mir.OpStringLen, mir.OpStringConcat, mir.OpStringEq,
				mir.OpSliceIndex, mir.OpSliceElemAddr, mir.OpSliceCap,
				mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceSub, mir.OpSliceAppendSlice,
				mir.OpMapMake, mir.OpMapSet, mir.OpMapGet, mir.OpMapDelete, mir.OpMapLen,
				mir.OpMapIterInit,
				mir.OpChanMake, mir.OpChanSend, mir.OpChanRecv,
				mir.OpChanTrySend, mir.OpChanTryRecv, mir.OpChanSelect, mir.OpChanClose,
				mir.OpCoroSuspend,
				mir.OpCopy, mir.OpClear,
				mir.OpUnsafeAdd, mir.OpUnsafeSlice, mir.OpUnsafeData, mir.OpUnsafeString:
				res := rw.lowerContainerOp(v, origArgs)
				if res != mir.NoValue {
					rw.valMap[vid] = res
				}
				if v.Op.ProducesMem() {
					rw.memMap[vid] = rw.curMem
				}

			case mir.OpPreemptCheck:
				if rw.l.opts.LowerPreemptCheck && rw.l.ti.isNativeGoGC {
					// Proven call-free countable inner loops (tagged by mir/pass
					// StripMining with AuxInt > 0) omit per-iteration preemption
					// polls at -O2+ (parity with backend/llvm/cshim_emit.cpp:2113).
					if v.AuxInt > 0 && rw.l.opts.OptLevel >= backend.OptO2 {
						rw.memMap[vid] = rw.curMem
					} else {
						rw.lowerPreemptCheck()
						rw.memMap[vid] = rw.curMem
					}
				} else {
					rw.copyOp(vid, v, origArgs)
				}

			default:
				rw.copyOp(vid, v, origArgs)
			}
		}
	}

	return rw.finalize()
}

func (rw *funcRewriter) copyOp(oldVid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) {
	newArgs := make([]mir.ValueID, len(origArgs))
	reqMem := v.Op.RequiresMem()
	for i, a := range origArgs {
		if reqMem && i == len(origArgs)-1 {
			newArgs[i] = rw.memArg(a)
		} else {
			newArgs[i] = rw.dataArg(a)
		}
	}
	id := rw.emit(v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, newArgs...)
	rw.valMap[oldVid] = id
	if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
		rw.memMap[oldVid] = id
	}
}

func (rw *funcRewriter) lowerHeapAlloc(v *mir.Value) mir.ValueID {
	p := rw.l.physOf(v.Type)
	td := rw.l.typeDesc(v.Type)
	if v.AuxInt == 0 && td != nil && td.Size == 0 && p.size == 0 {
		rw.l.ensureExternGlobal("__llgo2_zerobase", rw.l.tidU8)
		return rw.emitGlobalAddr("__llgo2_zerobase", rw.l.tidUnsafePtr, 0)
	}
	allocSize := v.AuxInt
	if allocSize <= 0 {
		allocSize = 8
	}
	if td != nil && td.Kind != hir.TypeVoid && p.size > allocSize {
		allocSize = p.size
	}
	pd, bm := rw.l.typeGC(v.Type)
	return rw.emitGCAllocForType(v.Type, allocSize, pd, bm)
}

func (rw *funcRewriter) lowerNilCheck(v *mir.Value, origArgs []mir.ValueID, origBi int) {
	if (v.Flags&mir.FlagNonNil) != 0 || len(origArgs) == 0 {
		return
	}
	pOld := origArgs[0]
	p := rw.dataArg(pOld)
	pTid := rw.valTypeOf(pOld)
	pTd := rw.l.typeDesc(pTid)
	var chkPtr mir.ValueID = mir.NoValue
	isPtrVal := false
	if rw.isPtrOrig(pOld) {
		chkPtr = p
		isPtrVal = true
	} else if pTd != nil && pTd.Kind == hir.TypeInterface {
		chkPtr = rw.emitFieldExtract(p, 0, rw.l.tidUnsafePtr)
	}
	if chkPtr == mir.NoValue {
		return
	}
	nullP := rw.emitConstNil(rw.l.tidUnsafePtr)
	isNull := rw.emit(mir.OpCmpEq, rw.l.tidBool, 0, "", 0, chkPtr, nullP)
	trapSym := "__llgo2_panic_nil"
	fnName := rw.orig.Name
	declName := fnName
	if rw.decl != nil && rw.decl.Sym != "" {
		declName = rw.decl.Sym
	}
	isIfaceWrap := strings.HasSuffix(fnName, "$iface") || strings.HasSuffix(declName, "$iface")
	isPromIface := isIfaceWrap && strings.Contains(fnName, "$prom$")
	if isIfaceWrap && !isPromIface && origBi == 0 && isPtrVal {
		trapSym = "__llgo2_panic_wrap"
	}
	rw.emitTrapIf(isNull, trapSym, nil, "nil")
}

// lowerPreemptCheck lowers OpPreemptCheck on native Go GC targets into an inline
// relaxed atomic load of __llgo2_gc_stw_active guarding a cold __llgo2_gc_safepoint
// call BEFORE LowerGCShadow runs. This keeps the hot loop free of active safepoints
// so LowerGCShadow sinks dead-slot nulling and GC root stores into the cold slow block.
func (rw *funcRewriter) lowerPreemptCheck() {
	l := rw.l
	l.ensureExternGlobal("__llgo2_gc_stw_active", l.tidI32)
	l.ensureExternDecl("__llgo2_gc_safepoint", nil, nil)
	stwAddr := rw.emitGlobalAddr("__llgo2_gc_stw_active", l.tidUnsafePtr, 0)
	stwVal := rw.emitIntrinsic("llgo2.atomic.load.32.mono", l.tidI32, stwAddr)
	nz := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, stwVal, rw.emitConstInt(l.tidI32, 0))

	fastBB := rw.curBlk
	fastMem := rw.curMem
	slowBB := rw.newSubBlock("preempt.slow")
	contBB := rw.newSubBlock("preempt.cont")
	rw.setBranch(fastBB, nz, slowBB, contBB)

	rw.curBlk = slowBB
	rw.curMem = fastMem
	rw.emitCall("__llgo2_gc_safepoint", l.tidVoid)
	slowMem := rw.curMem
	rw.setJump(slowBB, contBB)

	rw.setCurBlock(contBB)
	rw.curMem = rw.emitPhiAt(contBB, 0, true,
		phiIncoming{blk: fastBB, val: fastMem},
		phiIncoming{blk: slowBB, val: slowMem},
	)
}

func (rw *funcRewriter) lowerMakeClosure(v *mir.Value, origArgs []mir.ValueID) mir.ValueID {
	retTid := v.Type
	if retTid == 0 {
		retTid = rw.l.tidUnsafePtr
	}
	if len(origArgs) == 0 {
		return rw.emitConstNil(retTid)
	}
	envOld := origArgs[0]
	envIsNil := int(envOld) < len(rw.orig.Values) && rw.orig.Values[envOld].Op == mir.OpConstNil
	if envIsNil {
		fvSym := rw.l.ensureFuncValGlobal(v.AuxSym)
		return rw.emitGlobalAddr(fvSym, retTid, 0)
	}
	envPtr := rw.dataArg(envOld)
	var fnPtr mir.ValueID
	if rw.l.hasDecl(v.AuxSym) {
		fnPtr = rw.emitGlobalAddr(v.AuxSym, rw.l.tidUnsafePtr, 0)
	} else {
		fnPtr = rw.emitConstNil(rw.l.tidUnsafePtr)
	}
	rw.emitStore(envPtr, fnPtr)
	return rw.emitCoerce(envPtr, retTid)
}
