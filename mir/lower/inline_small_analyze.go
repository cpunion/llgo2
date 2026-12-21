package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// isEntryAllocaOverwrittenBeforeRead reports whether a block-0 OpAlloc in cal
// is unconditionally overwritten by a full-slot OpStore in block 0 before any
// other instruction references it (true for Go parameter copy allocas).
func isEntryAllocaOverwrittenBeforeRead(cal *mir.Func, avID mir.ValueID) bool {
	if cal == nil || len(cal.Blocks) == 0 {
		return false
	}
	seenDef := false
	for _, vid := range cal.Blocks[0].Values {
		if vid == avID {
			seenDef = true
			continue
		}
		if !seenDef {
			continue
		}
		v := &cal.Values[vid]
		args := cal.ValueArgs(vid)
		if v.Op == mir.OpStore && len(args) >= 2 && args[0] == avID && args[1] != avID {
			return true
		}
		for _, a := range args {
			if a == avID {
				return false
			}
		}
	}
	return false
}

func isColdInlineSkipSym(sym string) bool {
	if backend.IsColdCalleeSym(sym) || backend.IsThrowOnlyRuntimeSym(sym) {
		return true
	}
	if strings.HasSuffix(sym, "Slow") || strings.HasSuffix(sym, ".fatal") ||
		strings.Contains(sym, ".panic") || strings.Contains(sym, "Trap") {
		return true
	}
	return false
}

// computeAlwaysPanicsBlocks returns a per-block slice marking every reachable
// block in an acyclic callee whose every execution path from entry has already
// executed OpPanic or a noreturn throw helper. This covers both single-block
// (`OpPanic; ret void`) and multi-block (`bbPanic: OpPanic; jmp bbExit` ->
// `bbExit: ret void`) post-panic dead returns emitted by Go's SSA-to-MIR builder
// for value-returning switch helpers with a `default: panic(...)` arm.
func computeAlwaysPanicsBlocks(fn *mir.Func, rpo []int, inRPO []bool, forced map[int]mir.BlockID) []bool {
	alwaysPanics := make([]bool, len(fn.Blocks))
	for _, bi := range rpo {
		b := &fn.Blocks[bi]
		direct := false
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPanic || ((v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isNoReturnThrowSym(v.AuxSym)) {
				direct = true
				break
			}
		}
		if direct {
			alwaysPanics[bi] = true
			continue
		}
		if bi == 0 {
			continue
		}
		hasReachPred := false
		allPredsPanic := true
		for _, p := range b.Preds {
			pi := int(p)
			if pi < len(inRPO) && inRPO[pi] {
				if forced != nil {
					if fs, ok := forced[pi]; ok && int(fs) != bi {
						continue
					}
				}
				hasReachPred = true
				if !alwaysPanics[pi] {
					allPredsPanic = false
					break
				}
			}
		}
		if hasReachPred && allPredsPanic {
			alwaysPanics[bi] = true
		}
	}
	return alwaysPanics
}

// hasCallFreePathToReturn reports whether there exists at least one execution
// path from block 0 to a normal (non-panic, non-cold-suspend) TermReturn block
// that executes ZERO non-lowered calls. Used to distinguish fast-path call-free
// wrappers (e.g. `if m.sharedSize == nil { leaf } else { slowCall() }`, or
// `writeBits$coro` when `w.nbits < 48`) from always-calling wrappers.
func hasCallFreePathToReturn(fn *mir.Func, inRPO, alwaysPanics, hasCallBlk, excludeBlk []bool, forced map[int]mir.BlockID) bool {
	if len(fn.Blocks) == 0 || hasCallBlk[0] || alwaysPanics[0] || (excludeBlk != nil && excludeBlk[0]) {
		return false
	}
	vis := make([]bool, len(fn.Blocks))
	vis[0] = true
	queue := []int{0}
	var singleSucc [1]mir.BlockID
	for len(queue) > 0 {
		bi := queue[0]
		queue = queue[1:]
		b := &fn.Blocks[bi]
		if b.Term == mir.TermReturn && !alwaysPanics[bi] && (excludeBlk == nil || !excludeBlk[bi]) {
			return true
		}
		var succs []mir.BlockID
		if forced != nil {
			if fs, ok := forced[bi]; ok {
				singleSucc[0] = fs
				succs = singleSucc[:]
			} else {
				succs = b.Succs
			}
		} else {
			succs = b.Succs
		}
		for _, s := range succs {
			si := int(s)
			if si >= 0 && si < len(fn.Blocks) && !vis[si] && inRPO[si] && !alwaysPanics[si] && !hasCallBlk[si] && (excludeBlk == nil || !excludeBlk[si]) {
				vis[si] = true
				queue = append(queue, si)
			}
		}
	}
	return false
}

func analyzeSmallInlineCand(l *opsLowerer, fn *mir.Func, maxLeafVals, maxCoroVals int) *smallInlineCand {
	if fn == nil || len(fn.Blocks) == 0 {
		return nil
	}
	if fn.NoInline || fn.IsCoroResume {
		return nil
	}
	if isColdInlineSkipSym(fn.Name) {
		return nil
	}
	decl := l.findDecl(fn.Name)
	isCoro := fn.IsCoro
	isClosure := false
	if decl != nil {
		if decl.NoInline || decl.Weak || decl.Synthetic || decl.HasCallerIntrospect ||
			decl.VariadicC || decl.IsCoroResume || decl.IsCoroCold ||
			decl.CSRetType != 0 || len(decl.CByValTypes) > 0 || decl.EHUnwindBlock != 0 ||
			decl.CallConv == cabi.CallConvC || decl.CallConv == cabi.CallConvStdcall ||
			decl.LinkNamespace == directive.LinkC || decl.LinkNamespace == directive.LinkStdcall {
			return nil
		}
		if decl.HasClosureEnv {
			isClosure = true
		}
		if decl.IsCoro {
			isCoro = true
		}
	}
	if isClosure && isCoro {
		return nil
	}
	if isInitLikeSym(fn.Name, decl) {
		return nil
	}
	// Detect resumable $coro functions eligible for fresh-entry (frame == nil)
	// fast-path specialization: when called with frame == nil, the entire
	// coro.dispatch / coro.resume.common / coro.scrub.common resume state machine
	// is statically unreachable and pruned before measuring callee size.
	var coroForcedSucc map[int]mir.BlockID
	isFreshCoro := false
	if isCoro && !strings.HasSuffix(fn.Name, "$rescoro") {
		if forced, ok := detectFreshCoroSpec(fn); ok {
			coroForcedSucc = forced
			isFreshCoro = true
		}
	}
	// Coarse O(1) pre-filter before RPO / dominator scan.
	if isFreshCoro {
		if len(fn.Values) > 420 || len(fn.Blocks) > 40 {
			return nil
		}
	} else if isCoro {
		if len(fn.Values) > maxCoroVals || len(fn.Blocks) > 8 {
			return nil
		}
	} else {
		if len(fn.Values) > maxLeafVals+96 || len(fn.Blocks) > 42 {
			return nil
		}
	}

	// Compute reachable RPO blocks of callee (pruning unreachable resume blocks for isFreshCoro).
	rpo, _, idom := computeReachableDomTreeForced(fn, coroForcedSucc)
	if len(rpo) == 0 {
		return nil
	}
	if isFreshCoro && len(rpo) > 18 {
		return nil
	}
	inRPO := make([]bool, len(fn.Blocks))
	for _, bi := range rpo {
		inRPO[bi] = true
	}
	isActiveEdge := func(from, to int) bool {
		if coroForcedSucc != nil {
			if fs, ok := coroForcedSucc[from]; ok {
				return int(fs) == to
			}
		}
		return true
	}
	// Detect natural loops. Ordinary loop-bearing callees stay out-of-line to
	// avoid code bloat, EXCEPT small single-loop higher-order functions (HOFs)
	// that invoke a closure parameter (`OpCallClosure(param_k, ...)`) which we
	// specialize only at call sites passing a compile-time constant OpMakeClosure.
	hasLoop := false
	for _, bi := range rpo {
		for _, s := range fn.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < len(inRPO) && inRPO[si] && isActiveEdge(bi, si) && blockDominates(idom, si, bi) {
				hasLoop = true
				break
			}
		}
		if hasLoop {
			break
		}
	}
	if hasLoop && (isCoro || len(fn.Values) > 64 || len(rpo) > 10) {
		return nil
	}

	// Track which OpParam indices directly (or via single-store block-0 param alloca)
	// feed an OpCallClosure callee operand.
	var closureParamMask uint64
	paramSlotIdx := make(map[mir.ValueID]int)
	if hasLoop {
		slotStores := make(map[mir.ValueID]int)
		slotParam := make(map[mir.ValueID]int)
		for _, bi := range rpo {
			for _, vid := range fn.Blocks[bi].Values {
				v := &fn.Values[vid]
				if v.Op == mir.OpStore {
					a := fn.ValueArgs(vid)
					if len(a) >= 2 && int(a[0]) < len(fn.Values) && fn.Values[a[0]].Op == mir.OpAlloc {
						slotStores[a[0]]++
						if int(a[1]) < len(fn.Values) && fn.Values[a[1]].Op == mir.OpParam {
							slotParam[a[0]] = int(fn.Values[a[1]].AuxInt)
						} else {
							slotParam[a[0]] = -1
						}
					}
				}
			}
		}
		for slot, cnt := range slotStores {
			if cnt == 1 && slotParam[slot] >= 0 {
				paramSlotIdx[slot] = slotParam[slot]
			}
		}
	}

	maxParam := -1
	paramTids := make(map[int]hir.TypeID)
	var entryAllocs []mir.ValueID
	entryAllocSet := make(map[mir.ValueID]bool)
	var deadEntryAllocSet map[mir.ValueID]bool
	var totalAllocBytes int64
	hasRet := false
	nonLoweredCalls := 0
	nonUnreachBlks := 0
	freshVals := 0
	hotVals := 0
	hasRTTIOp := false
	b0HasPred := false
	for _, p := range fn.Blocks[0].Preds {
		pi := int(p)
		if pi < len(inRPO) && inRPO[pi] && isActiveEdge(pi, 0) {
			b0HasPred = true
			break
		}
	}

	var usedDataInFresh map[mir.ValueID]bool
	var coldCoroSave []bool
	if isFreshCoro {
		deadEntryAllocSet = make(map[mir.ValueID]bool)
		usedDataInFresh = make(map[mir.ValueID]bool, len(fn.Values)/2)
		coldCoroSave = make([]bool, len(fn.Blocks))
		for _, bi := range rpo {
			b := &fn.Blocks[bi]
			_, isForced := coroForcedSucc[bi]
			for _, vid := range b.Values {
				v := &fn.Values[vid]
				if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isCoroColdSaveStartSym(v.AuxSym) {
					coldCoroSave[bi] = true
				}
				if v.Op == mir.OpPhi {
					if (v.Flags & mir.FlagIsMem) != 0 {
						continue
					}
					args := fn.ValueArgs(vid)
					for pi, p := range b.Preds {
						ppi := int(p)
						if pi < len(args) && ppi < len(inRPO) && inRPO[ppi] && isActiveEdge(ppi, bi) {
							usedDataInFresh[args[pi]] = true
						}
					}
					continue
				}
				if isForced && vid == b.Cond {
					continue
				}
				args := fn.ValueArgs(vid)
				nData := len(args)
				if v.Op.RequiresMem() && nData > 0 {
					nData--
				}
				for j := 0; j < nData; j++ {
					usedDataInFresh[args[j]] = true
				}
			}
			if b.Term == mir.TermReturn && b.RetVal != mir.NoValue {
				usedDataInFresh[b.RetVal] = true
			} else if (b.Term == mir.TermBranch || b.Term == mir.TermSwitch) && !isForced && b.Cond != mir.NoValue {
				usedDataInFresh[b.Cond] = true
			}
		}
		// Back-propagate cold suspend-save blocks (e.g. coro.susp.* -> coro.save.common -> alloc -> save.body).
		for ri := len(rpo) - 1; ri >= 0; ri-- {
			bi := rpo[ri]
			if bi == 0 || coldCoroSave[bi] {
				continue
			}
			b := &fn.Blocks[bi]
			if b.Term == mir.TermReturn || b.Term == mir.TermUnreachable {
				continue
			}
			hasSucc := false
			allCold := true
			for _, s := range b.Succs {
				si := int(s)
				if si >= 0 && si < len(inRPO) && inRPO[si] && isActiveEdge(bi, si) {
					hasSucc = true
					if !coldCoroSave[si] {
						allCold = false
						break
					}
				}
			}
			if hasSucc && allCold {
				coldCoroSave[bi] = true
			}
		}
	}

	alwaysPanics := computeAlwaysPanicsBlocks(fn, rpo, inRPO, coroForcedSucc)
	hasNonLoweredCallBlk := make([]bool, len(fn.Blocks))

	for _, bi := range rpo {
		b := &fn.Blocks[bi]
		isPostPanic := alwaysPanics[bi]
		if b.Term != mir.TermUnreachable && !isPostPanic {
			nonUnreachBlks++
		}
		if b.Term == mir.TermReturn && !isPostPanic {
			hasRet = true
		}
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			switch v.Op {
			case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover, mir.OpCoroSuspend, mir.OpGoSpawn,
				mir.OpSliceMake,
				mir.OpStringConcat, mir.OpMapMake, mir.OpChanMake, mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect:
				return nil
			case mir.OpHeapAlloc:
				// Allow cold panic-object allocations inside always-panicking blocks
				// (e.g. `panic(&reflect.ValueError{...})` in reflect.Value.{Field,Int,Float}).
				if !isPostPanic || isCoro {
					return nil
				}
				hasRTTIOp = true
			case mir.OpSliceAppend, mir.OpSliceAppendSlice:
				// Allow small non-coro, non-loop append wrappers (e.g. strings.Builder.WriteByte/WriteString);
				// count as 1 slow-path call and enforce RTTI preservation fail-closed.
				if isCoro || hasLoop {
					return nil
				}
				hasRTTIOp = true
				nonLoweredCalls++
				hasNonLoweredCallBlk[bi] = true
			case mir.OpMakeClosure:
				if isFreshCoro && v.AuxSym != "" && l.findDecl(v.AuxSym) == nil {
					// Fail closed if cross-package $resume decl is not visible in this unit.
					return nil
				}
			case mir.OpCall, mir.OpForeignCall:
				if v.AuxSym == fn.Name || isSetjmpSym(v.AuxSym) {
					return nil
				}
				if isFreshCoro {
					if isCoroResumeOnlyHelperSym(v.AuxSym) {
						return nil
					}
					if isCoroFreshSaveHelperSym(v.AuxSym) {
						break
					}
				} else if isResumableCoroHelperSym(v.AuxSym) {
					return nil
				}
				nArgs := int(v.ArgLen)
				if nArgs > 0 {
					nArgs--
				}
				_, isLEBin := matchLittleEndianBinaryCall(l, fn, vid)
				isUnreachTrap := isPostPanic || (b.Term == mir.TermUnreachable && isNoReturnThrowSym(v.AuxSym))
				if !isUnreachTrap && !(v.Op == mir.OpCall && (isMathBitcastSym(v.AuxSym) || isLEBin || l.isLoweredAtomicOrRuntimeCall(v.Op, v.AuxSym, nArgs))) {
					nonLoweredCalls++
					hasNonLoweredCallBlk[bi] = true
				}
			case mir.OpCallClosure, mir.OpCallIndirect, mir.OpIfaceInvoke:
				nonLoweredCalls += 2
				hasNonLoweredCallBlk[bi] = true
				if hasLoop && v.Op == mir.OpCallClosure {
					cargs := fn.ValueArgs(vid)
					if len(cargs) >= 2 && int(cargs[0]) < len(fn.Values) {
						fv := &fn.Values[cargs[0]]
						if fv.Op == mir.OpParam && fv.AuxInt >= 0 && fv.AuxInt < 64 {
							closureParamMask |= uint64(1) << uint(fv.AuxInt)
						} else if fv.Op == mir.OpLoad {
							la := fn.ValueArgs(cargs[0])
							if len(la) >= 1 {
								if pi, ok := paramSlotIdx[la[0]]; ok && pi >= 0 && pi < 64 {
									closureParamMask |= uint64(1) << uint(pi)
								}
							}
						}
					}
				}
			case mir.OpClear:
				// OpClear lowers into a clearing loop + memzero/wb_range call, not a 0-call leaf.
				hasRTTIOp = true
				nonLoweredCalls += 2
				hasNonLoweredCallBlk[bi] = true
			case mir.OpWriteBarrier:
				// Each heap write barrier expands into a guarded call diamond
				// (adrp/ldr/cbz/bl __llgo2_gc_wb_*); reflect its real lowered cost
				// so heavy cleanup/error-state helpers do not bloat hot callers.
				freshVals += 6
				if !isPostPanic && b.Term != mir.TermUnreachable {
					hotVals += 6
				}
			case mir.OpMakeInterface, mir.OpTypeAssert,
				mir.OpMapSet, mir.OpMapGet, mir.OpMapDelete, mir.OpMapIterInit,
				mir.OpSIMD:
				hasRTTIOp = true
			case mir.OpCmpEq, mir.OpCmpNeq:
				cargs := fn.ValueArgs(vid)
				if len(cargs) >= 1 {
					if td := l.typeDesc(fn.Values[cargs[0]].Type); td != nil &&
						(td.Kind == hir.TypeStruct || td.Kind == hir.TypeArray) {
						hasRTTIOp = true
					}
				}
			case mir.OpAlloc:
				if isFreshCoro {
					if bi != 0 || b0HasPred {
						return nil
					}
					if !usedDataInFresh[vid] {
						// Dead resume-only alloca (e.g. .coro.ret_t*) — omit on fresh-entry path.
						deadEntryAllocSet[vid] = true
						continue
					}
				} else if isCoro || b0HasPred || (bi != 0 && hasLoop) {
					// Keep non-specialized coro inline candidates alloca-free; allow
					// small acyclic non-entry allocas (e.g. struct literals returned
					// inside branches such as reflect.Value.Field) to hoist their slot
					// to caller entry while zero-initializing at their original block.
					return nil
				}
				// Reject callees with large local buffers (>32B) to avoid caller frame bloat.
				asz := l.physOf(v.Type).size
				if asz > 32 {
					return nil
				}
				totalAllocBytes += asz
				entryAllocs = append(entryAllocs, vid)
				entryAllocSet[vid] = true
			case mir.OpParam:
				if bi != 0 {
					return nil
				}
				pi := int(v.AuxInt)
				if pi < 0 || pi > 32 {
					return nil
				}
				if pi > maxParam {
					maxParam = pi
				}
				paramTids[pi] = v.Type
			}
			freshVals++
			if !isPostPanic && b.Term != mir.TermUnreachable {
				hotVals++
			}
		}
	}
	if !hasRet || b0HasPred {
		return nil
	}
	if !isFreshCoro && !isCoro && hotVals > maxLeafVals {
		return nil
	}
	if isFreshCoro {
		maxFreshVals := 96
		if maxLeafVals >= 140 {
			maxFreshVals = 112
		}
		if hasLoop || freshVals > maxFreshVals || len(entryAllocs) > 4 || totalAllocBytes > 64 || nonUnreachBlks > 14 {
			return nil
		}
		if nonLoweredCalls == 0 {
			// Rare: suspend site was only on dead/folded path.
		} else if nonLoweredCalls <= 2 && hasCallFreePathToReturn(fn, inRPO, alwaysPanics, hasNonLoweredCallBlk, coldCoroSave, coroForcedSucc) {
			// Fast-path call-free $coro helper (e.g. flate writeBits/writeCode/flushBits,
			// bufio.Writer.WriteByte, WASI P3 fast-path helpers): inlining exposes the
			// 0-call fast path directly into the caller and avoids call/frame overhead.
		} else if nonLoweredCalls == 1 && freshVals <= 64 && len(entryAllocs) <= 2 && totalAllocBytes <= 32 {
			// Tiny single-call $coro helper (e.g. flate moreBits$coro).
		} else {
			return nil
		}
	} else if hasLoop {
		// Only allow small single-loop HOFs that invoke a closure parameter
		// (and have no other non-lowered calls besides that closure call).
		if closureParamMask == 0 || len(entryAllocs) > 4 || totalAllocBytes > 48 || nonLoweredCalls > 2 {
			return nil
		}
	} else if nonLoweredCalls == 0 {
		// Pure 0-call leaf helpers (e.g. (*groupReference).key, (*groupsReference).group,
		// math/bits.Mul64, (*frame).activeCode, simd.pureOpcode, switch-on-width helpers,
		// reflect.Value.Field/Int/Float): allow up to 8 small scalar/param allocas (<=96B
		// total) and up to 18 non-unreachable/non-panic blocks (cold panic blocks discounted).
		if len(entryAllocs) > 8 || totalAllocBytes > 96 || nonUnreachBlks > 18 || len(rpo) > 36 {
			return nil
		}
	} else if len(entryAllocs) <= 2 && totalAllocBytes <= 32 && hotVals <= 44 && nonUnreachBlks <= 8 && len(rpo) <= 12 && nonLoweredCalls <= 3 {
		// Tiny small-alloca fast-path/slow-path dispatch wrapper (e.g. if fast { return leaf() }; slow(); check()):
		// inline top-down BEFORE cold callees bloat it, so the hot leaf call can inline next round!
	} else if nonLoweredCalls <= 2 && len(entryAllocs) <= 4 && totalAllocBytes <= 64 &&
		nonUnreachBlks <= 18 && len(rpo) <= 36 &&
		hasCallFreePathToReturn(fn, inRPO, alwaysPanics, hasNonLoweredCallBlk, nil, nil) {
		// Fast-path call-free leaf paired with 1-2 cold slow-path calls (e.g. after a
		// switch-based leaf helper inlines into its fast-path/slow-path wrapper):
		// inlining exposes the 0-call fast path directly to the caller and lets
		// LowerGCShadow sink GC frame pushes strictly into the cold branch.
	} else {
		// Keep call-bearing wrappers strictly small at both -O2 and -O3 so we
		// inline thin guards (Mutex.Lock/Unlock, fast-path atomic/nil guards)
		// without bloating medium functions or regressing -O3 register pressure.
		if len(entryAllocs) > 2 || hotVals > 48 || nonUnreachBlks > 8 || len(rpo) > 12 {
			return nil
		}
		if nonLoweredCalls > 1 && !(nonLoweredCalls == 2 && hotVals <= 44 && nonUnreachBlks <= 8 && len(rpo) <= 12) {
			return nil
		}
	}

	numParams := maxParam + 1
	if len(fn.ParamTypes) > numParams {
		numParams = len(fn.ParamTypes)
	}
	if decl != nil && len(decl.ParamTypes) > numParams {
		numParams = len(decl.ParamTypes)
	}
	pTids := make([]hir.TypeID, numParams)
	for i := 0; i < numParams; i++ {
		if t, ok := paramTids[i]; ok && t != 0 {
			pTids[i] = t
		} else if i < len(fn.ParamTypes) && fn.ParamTypes[i] != 0 {
			pTids[i] = fn.ParamTypes[i]
		} else if decl != nil && i < len(decl.ParamTypes) {
			pTids[i] = decl.ParamTypes[i]
		}
	}

	var retTid hir.TypeID
	var retTids []hir.TypeID
	if len(fn.ResultTypes) == 1 {
		retTid = fn.ResultTypes[0]
	} else if len(fn.ResultTypes) > 1 {
		retTids = fn.ResultTypes
	} else if decl != nil && len(decl.ResultTypes) == 1 {
		retTid = decl.ResultTypes[0]
	} else if decl != nil && len(decl.ResultTypes) > 1 {
		retTids = decl.ResultTypes
	}
	// Verify all reachable TermReturns agree on void / single-return / multi-return.
	// Post-panic void return blocks (e.g. `default: panic("..."); ret void` in a
	// value-returning switch helper) are unreachable after OpPanic and are lowered
	// to TermUnreachable during inlining, so they must not block inlining.
	sawValRet := false
	sawVoidRet := false
	retParamIdx := -1
	for _, bi := range rpo {
		b := &fn.Blocks[bi]
		if b.Term != mir.TermReturn {
			continue
		}
		if alwaysPanics[bi] {
			continue
		}
		if len(retTids) > 1 {
			if b.RetVal == mir.NoValue {
				return nil
			}
			rv := &fn.Values[b.RetVal]
			if rv.Type == 0 {
				if rv.Op != mir.OpPackTuple || len(fn.ValueArgs(b.RetVal)) != len(retTids) {
					return nil
				}
			} else {
				rtd := l.typeDesc(rv.Type)
				if rtd == nil || rtd.Kind != hir.TypeTuple || len(rtd.Fields) != len(retTids) {
					return nil
				}
				if retTid == 0 {
					retTid = rv.Type
				}
			}
			continue
		}
		if b.RetVal != mir.NoValue {
			sawValRet = true
			rv := &fn.Values[b.RetVal]
			rt := rv.Type
			if retTid == 0 {
				retTid = rt
			}
			if rv.Op == mir.OpParam {
				retParamIdx = int(rv.AuxInt)
			}
		} else {
			sawVoidRet = true
		}
	}
	if len(retTids) <= 1 && sawValRet && sawVoidRet {
		return nil
	}

	var rttiParamMask uint64
	if hasRTTIOp && l.unit.RTTILowered {
		calSens := computeRTTISensitiveVals(fn, l)
		for _, vid := range fn.Blocks[0].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpParam && v.AuxInt >= 0 && v.AuxInt < 64 && int(vid) < len(calSens) && calSens[vid] {
				rttiParamMask |= uint64(1) << uint(v.AuxInt)
			}
		}
	}

	isTinyLeaf := !hasLoop && !isFreshCoro && nonLoweredCalls == 0 && len(entryAllocs) <= 4 && totalAllocBytes <= 48 &&
		len(fn.Values) <= 64 && nonUnreachBlks <= 10

	return &smallInlineCand{
		fn:                fn,
		decl:              decl,
		rpo:               rpo,
		inRPO:             inRPO,
		numParams:         numParams,
		paramTids:         pTids,
		retTid:            retTid,
		retTids:           retTids,
		entryAllocs:       entryAllocs,
		entryAllocSet:     entryAllocSet,
		deadEntryAllocSet: deadEntryAllocSet,
		hasRet:            hasRet,
		b0HasPred:         b0HasPred,
		isTinyLeaf:        isTinyLeaf,
		isClosure:         isClosure,
		isFreshCoro:       isFreshCoro,
		freshVals:         freshVals,
		coroForcedSucc:    coroForcedSucc,
		hasRTTIOp:         hasRTTIOp,
		rttiParamMask:     rttiParamMask,
		hasLoop:           hasLoop,
		closureParamMask:  closureParamMask,
		retParamIdx:       retParamIdx,
		alwaysPanics:      alwaysPanics,
	}
}

func isVoidTypeForInline(l *opsLowerer, tid hir.TypeID) bool {
	if tid == 0 {
		return true
	}
	td := l.typeDesc(tid)
	if td == nil {
		return true
	}
	return td.Kind == hir.TypeVoid || td.Kind == hir.TypeInvalid || (td.Kind == hir.TypeTuple && len(td.Fields) == 0)
}

func typesCompatForInline(l *opsLowerer, a, b hir.TypeID, requireSameName bool) bool {
	return typesCompatForInlineSeen(l, a, b, requireSameName, nil)
}

func typesCompatForInlineSeen(l *opsLowerer, a, b hir.TypeID, requireSameName bool, seen map[[2]hir.TypeID]bool) bool {
	if a == b {
		return true
	}
	if a == 0 || b == 0 {
		return false
	}
	ta := l.typeDesc(a)
	tb := l.typeDesc(b)
	if ta == nil || tb == nil {
		return false
	}
	if ta.Kind == tb.Kind {
		switch ta.Kind {
		case hir.TypeVoid, hir.TypeBool, hir.TypeInt8, hir.TypeUint8,
			hir.TypeInt16, hir.TypeUint16, hir.TypeInt32, hir.TypeUint32,
			hir.TypeInt64, hir.TypeUint64, hir.TypeInt, hir.TypeUint, hir.TypeUintptr,
			hir.TypeFloat32, hir.TypeFloat64, hir.TypeString, hir.TypeUnsafePtr,
			hir.TypeComplex64, hir.TypeComplex128:
			if requireSameName && l.strOf(ta.Name) != l.strOf(tb.Name) {
				return false
			}
			return true
		}
		if requireSameName && l.strOf(ta.Name) != l.strOf(tb.Name) {
			return false
		}
		pair := [2]hir.TypeID{a, b}
		if seen != nil && seen[pair] {
			return true
		}
		if seen == nil {
			seen = make(map[[2]hir.TypeID]bool, 8)
		}
		seen[pair] = true
		switch ta.Kind {
		case hir.TypePointer:
			if ta.Elem == 0 && tb.Elem == 0 {
				return true
			}
			return typesCompatForInlineSeen(l, ta.Elem, tb.Elem, requireSameName, seen)
		case hir.TypeSlice:
			return typesCompatForInlineSeen(l, ta.Elem, tb.Elem, requireSameName, seen)
		case hir.TypeArray:
			return ta.Len == tb.Len && typesCompatForInlineSeen(l, ta.Elem, tb.Elem, requireSameName, seen)
		case hir.TypeVector:
			return ta.Len == tb.Len && ta.IsMask == tb.IsMask && typesCompatForInlineSeen(l, ta.Elem, tb.Elem, requireSameName, seen)
		case hir.TypeStruct:
			pa := l.physOf(a)
			pb := l.physOf(b)
			if pa.size != pb.size || pa.align != pb.align || len(ta.Fields) != len(tb.Fields) {
				return false
			}
			for i := range ta.Fields {
				if !typesCompatForInlineSeen(l, ta.Fields[i].Type, tb.Fields[i].Type, requireSameName, seen) {
					return false
				}
			}
			return true
		case hir.TypeTuple:
			if len(ta.Fields) != len(tb.Fields) {
				return false
			}
			for i := range ta.Fields {
				if !typesCompatForInlineSeen(l, ta.Fields[i].Type, tb.Fields[i].Type, requireSameName, seen) {
					return false
				}
			}
			return true
		case hir.TypeInterface:
			if len(ta.Fields) != len(tb.Fields) {
				return false
			}
			for i := range ta.Fields {
				if l.strOf(ta.Fields[i].Name) != l.strOf(tb.Fields[i].Name) {
					return false
				}
			}
			return true
		case hir.TypeMap:
			if ta.Key == 0 && tb.Key == 0 && ta.Elem == 0 && tb.Elem == 0 {
				return true
			}
			return typesCompatForInlineSeen(l, ta.Key, tb.Key, requireSameName, seen) &&
				typesCompatForInlineSeen(l, ta.Elem, tb.Elem, requireSameName, seen)
		case hir.TypeChan:
			if ta.Elem == 0 && tb.Elem == 0 {
				return true
			}
			return typesCompatForInlineSeen(l, ta.Elem, tb.Elem, requireSameName, seen)
		case hir.TypeSignature:
			if len(ta.Fields) != len(tb.Fields) {
				return false
			}
			for i := range ta.Fields {
				if ta.Fields[i].Offset != tb.Fields[i].Offset ||
					!typesCompatForInlineSeen(l, ta.Fields[i].Type, tb.Fields[i].Type, requireSameName, seen) {
					return false
				}
			}
			return true
		}
	}
	// UnsafePtr <-> Pointer
	if !requireSameName &&
		((ta.Kind == hir.TypeUnsafePtr && tb.Kind == hir.TypePointer) ||
			(ta.Kind == hir.TypePointer && tb.Kind == hir.TypeUnsafePtr)) {
		return true
	}
	return false
}

// rttiMetaPreserved reports whether substituting replTid where lowerOpsInPlace
// expects wantTid preserves every RTTI/GC metadata reference already lowered
// onto wantTid (unit.RTypeRefs, GCDataRefs, GCElemRefs), recursively across
// composite fields/elements. This prevents cross-package inlining from turning
// a populated map/eq/interface TypeID into a structurally-equal TypeID whose
// unit.RTypeRefs slot was never materialized (which would emit NULL rtype).
func rttiMetaPreserved(l *opsLowerer, replTid, wantTid hir.TypeID, seen map[[2]hir.TypeID]bool) bool {
	if replTid == wantTid || wantTid == 0 || !l.unit.RTTILowered {
		return true
	}
	if pRef, ok := l.rtypeRef(wantTid); ok {
		aRef, aok := l.rtypeRef(replTid)
		if !aok || aRef != pRef {
			return false
		}
	}
	if pGC := l.gcDataSym(wantTid); pGC != "" && l.gcDataSym(replTid) != pGC {
		return false
	}
	if pGE := l.gcElemSym(wantTid); pGE != "" && l.gcElemSym(replTid) != pGE {
		return false
	}
	tb := l.typeDesc(wantTid)
	if tb == nil {
		return true
	}
	pair := [2]hir.TypeID{replTid, wantTid}
	if seen != nil && seen[pair] {
		return true
	}
	if seen == nil {
		seen = make(map[[2]hir.TypeID]bool, 4)
	}
	seen[pair] = true
	ta := l.typeDesc(replTid)
	switch tb.Kind {
	case hir.TypeStruct, hir.TypeTuple:
		if ta == nil || ta.Kind != tb.Kind || len(ta.Fields) != len(tb.Fields) {
			return !typeTreeHasRTTIMeta(l, wantTid, nil)
		}
		for i := range tb.Fields {
			if !rttiMetaPreserved(l, ta.Fields[i].Type, tb.Fields[i].Type, seen) {
				return false
			}
		}
	case hir.TypeArray, hir.TypeSlice, hir.TypePointer:
		if tb.Elem != 0 {
			if ta == nil || ta.Kind != tb.Kind {
				return !typeTreeHasRTTIMeta(l, tb.Elem, nil)
			}
			if !rttiMetaPreserved(l, ta.Elem, tb.Elem, seen) {
				return false
			}
		}
	case hir.TypeMap:
		if ta == nil || ta.Kind != hir.TypeMap {
			return !typeTreeHasRTTIMeta(l, wantTid, nil)
		}
		if (tb.Key != 0 && !rttiMetaPreserved(l, ta.Key, tb.Key, seen)) ||
			(tb.Elem != 0 && !rttiMetaPreserved(l, ta.Elem, tb.Elem, seen)) {
			return false
		}
	}
	return true
}

func typeTreeHasRTTIMeta(l *opsLowerer, tid hir.TypeID, seen map[hir.TypeID]bool) bool {
	if tid == 0 {
		return false
	}
	if _, ok := l.rtypeRef(tid); ok {
		return true
	}
	if l.gcDataSym(tid) != "" || l.gcElemSym(tid) != "" {
		return true
	}
	if seen != nil && seen[tid] {
		return false
	}
	if seen == nil {
		seen = make(map[hir.TypeID]bool, 4)
	}
	seen[tid] = true
	td := l.typeDesc(tid)
	if td == nil {
		return false
	}
	switch td.Kind {
	case hir.TypeStruct, hir.TypeTuple:
		for i := range td.Fields {
			if typeTreeHasRTTIMeta(l, td.Fields[i].Type, seen) {
				return true
			}
		}
	case hir.TypeArray, hir.TypeSlice, hir.TypePointer:
		return typeTreeHasRTTIMeta(l, td.Elem, seen)
	case hir.TypeMap:
		return typeTreeHasRTTIMeta(l, td.Key, seen) || typeTreeHasRTTIMeta(l, td.Elem, seen)
	}
	return false
}

// computeRTTISensitiveVals marks every ValueID in fn whose TypeID (or nested
// element/field TypeIDs) may be inspected for RTTI/GC metadata (unit.RTypeRefs,
// GCDataRefs, GCElemRefs) by downstream lowerOpsInPlace. Used by canInlineCallSite
// so cross-package inlining enforces rttiMetaPreserved fail-closed whenever a
// call result can reach an RTTI-consuming op, without blocking ordinary calls
// whose return values only flow into loads, arithmetic, branches, or calls.
func computeRTTISensitiveVals(fn *mir.Func, l *opsLowerer) []bool {
	n := len(fn.Values)
	sens := make([]bool, n)
	if n == 0 || !l.unit.RTTILowered {
		return sens
	}
	var wl []mir.ValueID
	mark := func(id mir.ValueID) {
		if int(id) < n && !sens[id] {
			sens[id] = true
			wl = append(wl, id)
		}
	}
	// Track stores into stack slots so RTTI sensitivity propagates Load(slot) -> Store(slot, val).
	slotStores := make(map[mir.ValueID][]mir.ValueID)
	for i := range fn.Values {
		v := &fn.Values[i]
		args := fn.ValueArgs(mir.ValueID(i))
		switch v.Op {
		case mir.OpStore:
			if len(args) >= 2 {
				slotStores[args[0]] = append(slotStores[args[0]], args[1])
			}
		case mir.OpMakeInterface, mir.OpTypeAssert,
			mir.OpMapMake, mir.OpMapSet, mir.OpMapGet, mir.OpMapDelete, mir.OpMapIterInit,
			mir.OpChanMake, mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceAppendSlice,
			mir.OpHeapAlloc, mir.OpClear, mir.OpSIMD:
			mark(mir.ValueID(i))
			for _, a := range args {
				mark(a)
			}
		case mir.OpCmpEq, mir.OpCmpNeq:
			if len(args) >= 2 {
				for side := 0; side < 2; side++ {
					if int(args[side]) < n {
						if td := l.typeDesc(fn.Values[args[side]].Type); td != nil &&
							(td.Kind == hir.TypeStruct || td.Kind == hir.TypeArray || td.Kind == hir.TypeInterface) {
							mark(args[0])
							mark(args[1])
							break
						}
					}
				}
			}
		case mir.OpConvert:
			if td := l.typeDesc(v.Type); td != nil && (td.Kind == hir.TypeInterface || td.Kind == hir.TypeMap) {
				for _, a := range args {
					mark(a)
				}
			} else if len(args) >= 1 && int(args[0]) < n {
				if atd := l.typeDesc(fn.Values[args[0]].Type); atd != nil && (atd.Kind == hir.TypeInterface || atd.Kind == hir.TypeMap) {
					mark(args[0])
				}
			}
		}
	}
	for len(wl) > 0 {
		id := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		v := &fn.Values[id]
		args := fn.ValueArgs(id)
		switch v.Op {
		case mir.OpPhi, mir.OpPackTuple:
			for _, a := range args {
				mark(a)
			}
		case mir.OpSelect:
			if len(args) >= 3 {
				mark(args[1])
				mark(args[2])
			}
		case mir.OpFieldExtract, mir.OpExtractTuple, mir.OpFieldAddr:
			if len(args) >= 1 {
				mark(args[0])
			}
		case mir.OpLoad:
			if len(args) >= 1 {
				for _, sv := range slotStores[args[0]] {
					mark(sv)
				}
			}
		}
	}
	return sens
}

func canInlineCallSite(l *opsLowerer, caller *mir.Func, cdecl *backend.FuncDecl, bi int, vid mir.ValueID, cands map[string]*smallInlineCand, callerHasDefer bool, rttiSens []bool) *smallInlineCand {
	// Never inline into block 0 of a defer-bearing function (keeps EH prologue clean).
	if callerHasDefer && bi == 0 {
		return nil
	}
	v := &caller.Values[vid]
	args := caller.ValueArgs(vid)
	if len(args) == 0 {
		return nil
	}
	var targetSym string
	isClosureCall := false
	switch v.Op {
	case mir.OpCall:
		targetSym = v.AuxSym
	case mir.OpCallClosure:
		isClosureCall = true
		targetSym = v.AuxSym
		if targetSym == "" {
			if int(args[0]) < len(caller.Values) && caller.Values[args[0]].Op == mir.OpMakeClosure {
				targetSym = caller.Values[args[0]].AuxSym
			}
		} else if (v.Flags & mir.FlagNonNil) == 0 {
			// Require guaranteed non-nil closure (or direct OpMakeClosure) before inlining
			// so Go's nil-func panic semantics are always preserved.
			if int(args[0]) >= len(caller.Values) || caller.Values[args[0]].Op != mir.OpMakeClosure {
				return nil
			}
		}
	default:
		return nil
	}
	if targetSym == "" || targetSym == caller.Name {
		return nil
	}
	cand := cands[targetSym]
	if cand == nil {
		return nil
	}
	if cdecl != nil && cdecl.AvailableExternally && !cand.isTinyLeaf {
		return nil
	}
	if cand.isClosure != isClosureCall {
		return nil
	}
	if cand.fn.TargetFeatures != caller.TargetFeatures {
		return nil
	}
	nData := len(args) - 1 // trailing Mem token
	if nData != cand.numParams {
		return nil
	}
	if cand.isFreshCoro {
		// Fresh-entry $coro specialization requires a $coro caller (already holding .tls
		// and checking __llgo2_coro_get_susp after the call) and a compile-time nil frame.
		if !(caller.IsCoro || (cdecl != nil && cdecl.IsCoro)) {
			return nil
		}
		if nData < 2 || int(args[1]) >= len(caller.Values) || caller.Values[args[1]].Op != mir.OpConstNil {
			return nil
		}
	}
	if cand.hasLoop {
		matchedClosure := false
		for k := 0; k < nData && k < 64; k++ {
			if (cand.closureParamMask & (uint64(1) << uint(k))) == 0 {
				continue
			}
			a := args[k]
			if int(a) < len(caller.Values) && caller.Values[a].Op == mir.OpMakeClosure && caller.Values[a].AuxSym != "" {
				matchedClosure = true
				break
			}
		}
		if !matchedClosure {
			return nil
		}
	}
	for k := 0; k < nData; k++ {
		argTid := caller.Values[args[k]].Type
		if isClosureCall && k == 0 {
			// Closure funcval (TypeSignature) is passed as .env pointer (param 0).
			argTid = l.tidUnsafePtr
		} else if caller.Values[args[k]].Op == mir.OpAlloc || caller.Values[args[k]].Op == mir.OpGlobalAddr ||
			caller.Values[args[k]].Op == mir.OpFieldAddr || caller.Values[args[k]].Op == mir.OpPtrIndex ||
			caller.Values[args[k]].Op == mir.OpSliceElemAddr || caller.Values[args[k]].Op == mir.OpUnsafeAdd ||
			caller.Values[args[k]].Op == mir.OpUnsafeData || caller.Values[args[k]].Op == mir.OpHeapAlloc {
			argTid = l.tidUnsafePtr
		}
		pTid := cand.paramTids[k]
		if pTid != 0 {
			paramNeedsRTTI := k < 64 && (cand.rttiParamMask&(uint64(1)<<uint(k))) != 0
			if !typesCompatForInline(l, argTid, pTid, paramNeedsRTTI) {
				return nil
			}
			if paramNeedsRTTI && !rttiMetaPreserved(l, argTid, pTid, nil) {
				return nil
			}
		}
	}
	needRetRTTI := int(vid) < len(rttiSens) && rttiSens[vid]
	callIsVoid := isVoidTypeForInline(l, v.Type)
	if len(cand.retTids) > 1 {
		if callIsVoid {
			return nil
		}
		ctd := l.typeDesc(v.Type)
		if ctd == nil || ctd.Kind != hir.TypeTuple || len(ctd.Fields) != len(cand.retTids) {
			return nil
		}
		for i, rt := range cand.retTids {
			if !typesCompatForInline(l, ctd.Fields[i].Type, rt, needRetRTTI) {
				return nil
			}
			if needRetRTTI && !rttiMetaPreserved(l, rt, ctd.Fields[i].Type, nil) {
				return nil
			}
		}
		_ = cdecl
		return cand
	}
	calIsVoid := isVoidTypeForInline(l, cand.retTid)
	if callIsVoid != calIsVoid {
		return nil
	}
	if !callIsVoid {
		if !typesCompatForInline(l, v.Type, cand.retTid, needRetRTTI) {
			return nil
		}
		if needRetRTTI && !rttiMetaPreserved(l, cand.retTid, v.Type, nil) {
			return nil
		}
		if needRetRTTI && cand.retParamIdx >= 0 && cand.retParamIdx < nData {
			retArgTid := caller.Values[args[cand.retParamIdx]].Type
			if !rttiMetaPreserved(l, retArgTid, v.Type, nil) {
				return nil
			}
		}
	}
	_ = cdecl
	return cand
}

// resolveClosureTarget inspects fv in fn: if fv is a compile-time OpMakeClosure(sym, env),
// returns (sym, stateless) where stateless is true iff env == OpConstNil and sym is a
// direct non-closure, non-coro, non-variadic function taking nUserArgs parameters.
func resolveClosureTarget(l *opsLowerer, fn *mir.Func, fv mir.ValueID, nUserArgs int) (string, bool) {
	if int(fv) >= len(fn.Values) || fn.Values[fv].Op != mir.OpMakeClosure || fn.Values[fv].AuxSym == "" {
		return "", false
	}
	mkSym := fn.Values[fv].AuxSym
	mkArgs := fn.ValueArgs(fv)
	if len(mkArgs) >= 1 && int(mkArgs[0]) < len(fn.Values) && fn.Values[mkArgs[0]].Op == mir.OpConstNil {
		if tdecl := l.findDecl(mkSym); tdecl != nil && !tdecl.HasClosureEnv && !tdecl.IsCoro && !tdecl.VariadicC && len(tdecl.ParamTypes) == nUserArgs {
			return mkSym, true
		}
	}
	return mkSym, false
}

// matchStatelessClosureCall reports whether vid is an OpCallClosure whose callee
// operand is a compile-time constant stateless OpMakeClosure(sym, nil) eligible
// for direct OpCall devirtualization (so subsequent inline rounds can inline sym).
func matchStatelessClosureCall(l *opsLowerer, fn *mir.Func, vid mir.ValueID) (string, bool) {
	v := &fn.Values[vid]
	if v.Op != mir.OpCallClosure {
		return "", false
	}
	args := fn.ValueArgs(vid)
	if len(args) < 2 {
		return "", false
	}
	mkSym, stateless := resolveClosureTarget(l, fn, args[0], len(args)-2)
	return mkSym, stateless
}

func funcHasDeferPrologue(fn *mir.Func) bool {
	for i := range fn.Values {
		switch fn.Values[i].Op {
		case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover:
			return true
		}
	}
	return false
}

func callerHasEligibleCall(l *opsLowerer, caller *mir.Func, cdecl *backend.FuncDecl, cands map[string]*smallInlineCand) bool {
	hasDefer := funcHasDeferPrologue(caller)
	rttiSens := computeRTTISensitiveVals(caller, l)
	for bi := range caller.Blocks {
		for _, vid := range caller.Blocks[bi].Values {
			if canLowerMathBitcastCall(l, caller, vid) {
				return true
			}
			if _, ok := matchLittleEndianBinaryCall(l, caller, vid); ok {
				return true
			}
			if _, ok := matchStatelessClosureCall(l, caller, vid); ok {
				return true
			}
			if canInlineCallSite(l, caller, cdecl, bi, vid, cands, hasDefer, rttiSens) != nil {
				return true
			}
		}
	}
	return false
}
