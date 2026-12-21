package coro

import (
	"fmt"
	"sort"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// lowerSingleBodyNativeCoro synthesizes F$coro (reducible fast-path body, or
// single shared body when no suspend lies in a loop), optional cold F$rescoro
// (full resume state machine for loop coroutines), F$resume (uniform 2-arg
// resume trampoline), and F (thin public entry wrapper).
func lowerSingleBodyNativeCoro(
	orig *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	paramTypes []hir.TypeID,
	resultType hir.TypeID,
	hasEnv bool,
	ptrSize int64,
	optSize bool,
	dstackEHAnchor mir.ValueID,
	directCoroSet map[string]bool,
	unitCoroSites map[string][]mir.ValueID,
	calledExtCoros map[string]bool,
	dbgSnap []origCoroDbgVar,
) (*NativeCoroFunc, error) {
	hasDynDefer := false
	for i := range orig.Values {
		v := &orig.Values[i]
		if v.Op == mir.OpDeferRun && (v.AuxInt == 2 || v.AuxInt == 3 || v.AuxInt == 4 || v.AuxInt == 8) {
			hasDynDefer = true
			break
		}
	}

	liveAcross := computeLiveAcrossSuspends(orig, sites)
	fl := buildNativeFrameLayout(orig, pkg, sites, liveAcross, hasDynDefer, dstackEHAnchor != mir.NoValue, ptrSize)

	// Build deterministic sorted lists of AllocField / SpillField entries so IR is reproducible.
	type slotEntry struct {
		origVid mir.ValueID
		fidx    int32
	}
	allocEntries := make([]slotEntry, 0, len(fl.AllocField))
	for ov, fi := range fl.AllocField {
		allocEntries = append(allocEntries, slotEntry{ov, fi})
	}
	sort.Slice(allocEntries, func(i, j int) bool { return allocEntries[i].origVid < allocEntries[j].origVid })

	spillEntries := make([]slotEntry, 0, len(fl.SpillField))
	for ov, fi := range fl.SpillField {
		spillEntries = append(spillEntries, slotEntry{ov, fi})
	}
	sort.Slice(spillEntries, func(i, j int) bool { return spillEntries[i].origVid < spillEntries[j].origVid })

	bodyName := orig.Name + "$coro"
	resumeName := orig.Name + "$resume"
	// Split fast-path F$coro (omitResume=true) from cold resume state-machine F$rescoro
	// (MinSize+Cold) when suspend sites lie inside a loop so hot loop CFGs stay 100%
	// reducible (enabling LLVM LICM, LoopRotate, switch threading, and clean RAGreedy
	// allocation — critical for large bytecode interpreter & decoder loops!).
	splitLoop := !optSize && hasSuspendInLoop(orig, sites) &&
		((len(sites) <= 20 && len(orig.Values) <= 32000) || (len(sites) <= 8 && len(orig.Values) <= 48000))
	resumeBodyName := ""
	resumeTarget := bodyName
	if splitLoop {
		resumeBodyName = orig.Name + "$rescoro"
		resumeTarget = resumeBodyName
	}

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	int64Tid := ensureBasicType(pkg, hir.TypeInt64, 8, 8)
	uint64Tid := ensureBasicType(pkg, hir.TypeUint64, 8, 8)
	boolTid := ensureBasicType(pkg, hir.TypeBool, 1, 1)
	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
	hasRet := !isVoidType(pkg, resultType)
	useCFrame := canUseDStack(orig, ptrSize) && fl.Size > 0 && fl.Size <= 512 && fl.PtrData <= 512 && fl.Align <= 16
	var frameBM uint64
	if len(fl.PtrBitmap) > 0 {
		frameBM = fl.PtrBitmap[0]
	}

	// Visit original CFG blocks in Reverse Post-Order (RPO) from entry block 0 so
	// every dominating SSA definition (including promoted OpHeapAllocs) is lowered
	// into valMap strictly before any dominated use — even when pre-registered goto
	// label blocks have smaller block indices than their dominating predecessors.
	blockOrder := make([]int, 0, len(orig.Blocks))
	if len(orig.Blocks) > 0 {
		seenBlk := make([]bool, len(orig.Blocks))
		var postOrder []int
		var dfs func(bi int)
		dfs = func(bi int) {
			seenBlk[bi] = true
			for _, succ := range orig.Blocks[bi].Succs {
				si := int(succ)
				if si >= 0 && si < len(orig.Blocks) && !seenBlk[si] {
					dfs(si)
				}
			}
			postOrder = append(postOrder, bi)
		}
		dfs(0)
		for i := len(postOrder) - 1; i >= 0; i-- {
			blockOrder = append(blockOrder, postOrder[i])
		}
		for bi := range orig.Blocks {
			if !seenBlk[bi] {
				blockOrder = append(blockOrder, bi)
			}
		}
	}

	// Precompute deterministic 1-based stateIdx per suspend site in exact RPO order
	// so split F$coro (save-only) and F$rescoro (full-resume) share identical state IDs.
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, svid := range sites {
		siteSet[svid] = true
	}
	siteStateIdx := make(map[mir.ValueID]int64, len(sites))
	var nextStateIdx int64 = 1
	for _, bi := range blockOrder {
		for _, vid := range orig.Blocks[bi].Values {
			if siteSet[vid] {
				siteStateIdx[vid] = nextStateIdx
				nextStateIdx++
			}
		}
	}

	buildBody := func(fnName string, omitResume bool) (*mir.Func, error) {
		// Build body(tls *llgo2_tls_state, frame *Frame, p0..pN-1) -> R.
		// Passing tls in a register eliminates `_tlv_get_addr` across `$coro -> $coro`
		// calls, while returning R directly in CPU registers eliminates `retOut` stack
		// stores/loads/scrubs and frees a callee-saved register on every `$coro` frame!
		bf := mir.NewFunc(fnName, orig.Target)
		bf.Line = orig.Line
		bf.NoInline = orig.NoInline
		if splitLoop && !omitResume {
			// Cold resume body must never inline into wrapper F$resume (which is omitted from pclntab).
			bf.NoInline = true
		}
		bf.TargetFeatures = orig.TargetFeatures
		bf.IsCoro = true
		entryMem := mir.ValueID(0)

		tlsParam := bf.Emit(0, mir.OpParam, rawPtrTid, 0, ".tls", 0, orig.Line)
		frameParam := bf.Emit(0, mir.OpParam, fl.PtrTypeID, 1, ".frame", 0, orig.Line)
		origParams := make([]mir.ValueID, len(paramTypes))
		for pi, pt := range paramTypes {
			origParams[pi] = bf.Emit(0, mir.OpParam, pt, int64(pi+2), fmt.Sprintf("p%d", pi), 0, orig.Line)
		}

		// Keep every live local & spill as an independent, non-address-taken stack
		// OpAlloc so LLVM SROA/Mem2Reg promotes them to CPU registers on the 99.99%
		// synchronous fast path, and cshim_gc_precise emits lazy push_nz ONLY at real
		// safepoints (zero entry memset, zero entry __llgo2_gc_push_r1!).
		var localFrame mir.ValueID = mir.NoValue
		localAlloc := make(map[mir.ValueID]mir.ValueID, len(allocEntries)+8)
		for i := range orig.Values {
			ov := &orig.Values[i]
			if ov.Op != mir.OpAlloc {
				continue
			}
			vid := mir.ValueID(i)
			if fidx, inFrame := fl.AllocField[vid]; inFrame && localFrame != mir.NoValue {
				localAlloc[vid] = bf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), ov.AuxSym, 0, ov.Line, localFrame)
				continue
			}
			tid := ov.Type
			if tid == 0 {
				tid = ensureBasicType(pkg, hir.TypeInt, ptrSize, ptrSize)
			}
			la := bf.Emit(0, mir.OpAlloc, tid, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, entryMem)
			localAlloc[vid] = la
			entryMem = la
		}

		var localDStackEH mir.ValueID = mir.NoValue
		if fl.DStackEHField >= 0 {
			localDStackEH = bf.Emit(0, mir.OpAlloc, rawPtrTid, 0, ".dstack_eh", 0, orig.Line, entryMem)
			entryMem = localDStackEH
		}

		unwindBlks := computeUnwindBlocks(orig)

		// Direct per-site SSA save for fast-path splitLoop bodies (omitResume == true):
		// eliminates ALL .spill_* stack allocas, ALL hot-loop spill stores, and the
		// shared saveCommonBlk merge, leaving the hot loop with zero coroutine frame
		// overhead on non-suspending iterations!
		var directLiveAtSite map[mir.ValueID][]mir.ValueID
		useDirectSiteSave := false
		if omitResume && len(sites) <= 12 && len(unwindBlks) == 0 {
			if m, ok := computeLiveSpillsAtSites(orig, fl, sites); ok {
				directLiveAtSite = m
				useDirectSiteSave = true
			}
		}

		// Build deduplicated physical spill slots so colored disjoint-lifetime
		// SSA values share a single OpAlloc/OpFieldAddr and copy once per suspend.
		var uniqueSpillFields []int32
		localSpillByField := make(map[int32]mir.ValueID, len(spillEntries))
		localSpill := make(map[mir.ValueID]mir.ValueID, len(spillEntries))
		if !useDirectSiteSave {
			for _, se := range spillEntries {
				ls, ok := localSpillByField[se.fidx]
				if !ok {
					if localFrame != mir.NoValue {
						ls = bf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(se.fidx), "", 0, orig.Line, localFrame)
					} else {
						ff := fl.Fields[se.fidx]
						ls = bf.Emit(0, mir.OpAlloc, ff.Type, 0, fmt.Sprintf(".spill_%d", se.fidx), 0, orig.Line, entryMem)
						entryMem = ls
					}
					localSpillByField[se.fidx] = ls
					uniqueSpillFields = append(uniqueSpillFields, se.fidx)
				}
				localSpill[se.origVid] = ls
			}
			sort.Slice(uniqueSpillFields, func(i, j int) bool { return uniqueSpillFields[i] < uniqueSpillFields[j] })
		}

		var deadPtrSpillsAtSite map[mir.ValueID][]int32
		if !useDirectSiteSave && len(uniqueSpillFields) > 0 {
			deadPtrSpillsAtSite = computeDeadPtrSpillsAtSites(orig, fl, sites, unwindBlks)
		}
		deadPtrAllocsAtSite, liveSimpleAllocsAtSite := computeDeadPtrAllocsAtSites(orig, fl, sites, unwindBlks)
		simpleAllocCand := make(map[mir.ValueID]bool)
		if liveSimpleAllocsAtSite != nil {
			for _, ae := range allocEntries {
				if int(ae.fidx) < len(fl.Fields) && fl.Fields[ae.fidx].HasPointers {
					// Check if ae.origVid was tracked as a simple pointer alloca by verifying
					// whether it appears in liveSimpleAllocsAtSite or deadPtrAllocsAtSite.
					for _, lm := range liveSimpleAllocsAtSite {
						if lm[ae.origVid] {
							simpleAllocCand[ae.origVid] = true
							break
						}
					}
					if !simpleAllocCand[ae.origVid] {
						for _, dm := range deadPtrAllocsAtSite {
							for _, d := range dm {
								if d == ae.origVid {
									simpleAllocCand[ae.origVid] = true
									break
								}
							}
							if simpleAllocCand[ae.origVid] {
								break
							}
						}
					}
				}
			}
		}
		clearDeadPtrSpills := func(blk mir.BlockID, mem mir.ValueID, siteVid mir.ValueID) mir.ValueID {
			if deadPtrSpillsAtSite != nil {
				for _, fidx := range deadPtrSpillsAtSite[siteVid] {
					if ls, ok := localSpillByField[fidx]; ok {
						zv := bf.Emit(blk, mir.OpConstNil, fl.Fields[fidx].Type, 0, "", 0, 0)
						mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, 0, ls, zv, mem)
					}
				}
			}
			if !useDirectSiteSave && deadPtrAllocsAtSite != nil {
				for _, aid := range deadPtrAllocsAtSite[siteVid] {
					if la, ok := localAlloc[aid]; ok {
						if fidx, ok2 := fl.AllocField[aid]; ok2 && int(fidx) < len(fl.Fields) {
							zv := bf.Emit(blk, mir.OpConstNil, fl.Fields[fidx].Type, 0, "", 0, 0)
							mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, 0, la, zv, mem)
						}
					}
				}
			}
			return mem
		}

		// Pre-allocate ONE reusable resume return-buffer stack slot per distinct return type
		// (only needed in bodies that include resume dispatch).
		siteRetSlot := make(map[mir.ValueID]mir.ValueID)
		if !omitResume {
			retSlotByType := make(map[hir.TypeID]mir.ValueID)
			for _, svid := range sites {
				sv := &orig.Values[svid]
				var slotTy hir.TypeID
				if sv.Op == mir.OpChanSelect {
					slotTy = int64Tid
				} else if !isVoidType(pkg, sv.Type) {
					slotTy = sv.Type
				}
				if slotTy != 0 {
					rs, ok := retSlotByType[slotTy]
					if !ok {
						rs = bf.Emit(0, mir.OpAlloc, slotTy, 0, fmt.Sprintf(".coro.ret_t%d", slotTy), 0, sv.Line, entryMem)
						retSlotByType[slotTy] = rs
						entryMem = rs
					}
					siteRetSlot[svid] = rs
				}
			}
		}

		// Pre-allocate entry blocks for each original CFG block.
		origEntry := make([]mir.BlockID, len(orig.Blocks))
		origExit := make([]mir.BlockID, len(orig.Blocks))
		for bi := range orig.Blocks {
			nb := bf.NewBlock("coro." + orig.Blocks[bi].Label)
			origEntry[bi] = nb
			origExit[bi] = nb
		}
		var dispatchBlk mir.BlockID
		if omitResume {
			// Fresh-call fast body: jump straight into origEntry[0] with zero resume edges,
			// preserving 100% loop reducibility for LLVM LICM/LoopRotate/RAGreedy.
			bf.SetJump(0, origEntry[0])
		} else {
			dispatchBlk = bf.NewBlock("coro.dispatch")
			nilFrame := bf.Emit(0, mir.OpConstNil, fl.PtrTypeID, 0, "", 0, orig.Line)
			isResume := bf.Emit(0, mir.OpCmpNeq, boolTid, 0, "", 0, orig.Line, frameParam, nilFrame)
			bf.SetBranch(0, isResume, dispatchBlk, origEntry[0])
		}

		origDefBlk := make([]int, len(orig.Values))
		for i := range origDefBlk {
			origDefBlk[i] = -1
		}
		for bi := range orig.Blocks {
			for _, vid := range orig.Blocks[bi].Values {
				if int(vid) < len(origDefBlk) {
					origDefBlk[vid] = bi
				}
			}
		}
		curInUnwind := false

		// Map original values -> emitted values within the current segment.
		valMap := make([]mir.ValueID, len(orig.Values))
		for i := range valMap {
			valMap[i] = mir.NoValue
		}
		for ov, la := range localAlloc {
			valMap[ov] = la
		}

		segID := 0
		valSeg := make([]int, len(orig.Values))
		for i := range valSeg {
			valSeg[i] = -1
		}

		var resolveVal func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID) (mir.ValueID, mir.ValueID)
		var emitRematNode func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID, depth int, memo map[mir.ValueID]mir.ValueID) (mir.ValueID, mir.ValueID)
		emitRematNode = func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID, depth int, memo map[mir.ValueID]mir.ValueID) (mir.ValueID, mir.ValueID) {
			if origVid == mir.NoValue || int(origVid) >= len(orig.Values) {
				return mir.NoValue, curMem
			}
			if v, ok := memo[origVid]; ok {
				return v, curMem
			}
			if la, ok := localAlloc[origVid]; ok {
				return la, curMem
			}
			ov := &orig.Values[origVid]
			// Zero-sized non-pointer values (struct{}, [0]T) carry 0 bits of state.
			if !isAddrProducingCoroOp(ov.Op) && !ov.Op.RequiresMem() && !ov.Op.ProducesMem() && isZeroSizedNonPtrType(pkg, ov.Type) {
				z := bf.Emit(curBlk, mir.OpConstNil, ov.Type, 0, "", 0, ov.Line)
				memo[origVid] = z
				return z, curMem
			}
			// Zero-leaf constants / globals / nil-env closures are always emitted directly.
			switch ov.Op {
			case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString,
				mir.OpConstNil, mir.OpConstComplex, mir.OpGlobalAddr:
				c := bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
				memo[origVid] = c
				return c, curMem
			case mir.OpMakeClosure:
				oargs := orig.ValueArgs(origVid)
				if len(oargs) == 1 && int(oargs[0]) < len(orig.Values) && orig.Values[oargs[0]].Op == mir.OpConstNil {
					envOv := &orig.Values[oargs[0]]
					nilEnv := bf.Emit(curBlk, mir.OpConstNil, envOv.Type, envOv.AuxInt, envOv.AuxSym, envOv.Flags, envOv.Line)
					cl := bf.Emit(curBlk, mir.OpMakeClosure, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, nilEnv)
					memo[origVid] = cl
					return cl, curMem
				}
			}
			// At depth > 0, stop at spilled leaves or already-dominating values.
			if depth > 0 {
				if omitResume && valMap[origVid] != mir.NoValue {
					return valMap[origVid], curMem
				}
				if !omitResume {
					if ls, hasSpill := localSpill[origVid]; hasSpill {
						dBlk := origDefBlk[origVid]
						crossesUnwind := curInUnwind && (dBlk < 0 || !unwindBlks[mir.BlockID(dBlk)])
						if valSeg[origVid] == segID && valMap[origVid] != mir.NoValue && !crossesUnwind {
							return valMap[origVid], curMem
						}
						ff := fl.Fields[fl.SpillField[origVid]]
						ld := bf.Emit(curBlk, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, curMem)
						memo[origVid] = ld
						return ld, curMem
					}
					dBlk := origDefBlk[origVid]
					crossesUnwind := curInUnwind && (dBlk < 0 || !unwindBlks[mir.BlockID(dBlk)])
					if valSeg[origVid] == segID && valMap[origVid] != mir.NoValue && !crossesUnwind {
						return valMap[origVid], curMem
					}
				}
				if ov.Op == mir.OpParam {
					pi := int(ov.AuxInt)
					if pi >= 0 && pi < len(origParams) {
						return origParams[pi], curMem
					}
				}
				if ls, hasSpill := localSpill[origVid]; hasSpill {
					ff := fl.Fields[fl.SpillField[origVid]]
					ld := bf.Emit(curBlk, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, curMem)
					memo[origVid] = ld
					return ld, curMem
				}
			}
			// Recursively rematerialize pure intermediate operations up to bounded depth.
			if depth < 16 && !ov.Op.RequiresMem() && !ov.Op.ProducesMem() && ov.Op != mir.OpPhi && ov.Op != mir.OpParam {
				oargs := orig.ValueArgs(origVid)
				newArgs := make([]mir.ValueID, len(oargs))
				for k, a := range oargs {
					av, cm := emitRematNode(curBlk, curMem, a, depth+1, memo)
					curMem = cm
					if av == mir.NoValue {
						return mir.NoValue, curMem
					}
					newArgs[k] = av
				}
				em := bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, newArgs...)
				memo[origVid] = em
				return em, curMem
			}
			if valMap[origVid] != mir.NoValue {
				return valMap[origVid], curMem
			}
			return mir.NoValue, curMem
		}

		resolveVal = func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID) (mir.ValueID, mir.ValueID) {
			if origVid == mir.NoValue || int(origVid) >= len(orig.Values) {
				return mir.NoValue, curMem
			}
			if la, ok := localAlloc[origVid]; ok {
				return la, curMem
			}
			ov := &orig.Values[origVid]
			if isZeroLeafRematOp(pkg, orig, origVid) {
				return emitRematNode(curBlk, curMem, origVid, 0, make(map[mir.ValueID]mir.ValueID, 4))
			}
			if ov.Op == mir.OpFieldAddr {
				fargs := orig.ValueArgs(origVid)
				if len(fargs) >= 1 {
					if la, ok := localAlloc[fargs[0]]; ok {
						fa := bf.Emit(curBlk, mir.OpFieldAddr, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, la)
						return fa, curMem
					}
				}
			}
			if fl.Remat.remats(origVid) {
				if omitResume && valMap[origVid] != mir.NoValue {
					return valMap[origVid], curMem
				}
				dBlk := origDefBlk[origVid]
				crossesUnwind := curInUnwind && (dBlk < 0 || !unwindBlks[mir.BlockID(dBlk)])
				if !omitResume && valSeg[origVid] == segID && valMap[origVid] != mir.NoValue && !crossesUnwind {
					return valMap[origVid], curMem
				}
				return emitRematNode(curBlk, curMem, origVid, 0, make(map[mir.ValueID]mir.ValueID, 8))
			}
			// In full-resume bodies, values crossing a suspend site must reload from
			// localSpill because afterBlk (and coro.defer.unwind on SJLJ resume) can
			// be entered directly from coro.dispatch bypassing coro.entry.
			// In omitResume fast bodies, original SSA dominance holds everywhere!
			if !omitResume {
				if ls, hasSpill := localSpill[origVid]; hasSpill {
					dBlk := origDefBlk[origVid]
					crossesUnwind := curInUnwind && (dBlk < 0 || !unwindBlks[mir.BlockID(dBlk)])
					if valSeg[origVid] != segID || crossesUnwind {
						ff := fl.Fields[fl.SpillField[origVid]]
						ld := bf.Emit(curBlk, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, curMem)
						return ld, curMem
					}
				}
			}
			if ov.Op == mir.OpParam {
				pi := int(ov.AuxInt)
				if pi >= 0 && pi < len(origParams) {
					return origParams[pi], curMem
				}
			}
			if valMap[origVid] != mir.NoValue {
				return valMap[origVid], curMem
			}
			if ls, hasSpill := localSpill[origVid]; hasSpill {
				ff := fl.Fields[fl.SpillField[origVid]]
				ld := bf.Emit(curBlk, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, curMem)
				return ld, curMem
			}
			return mir.NoValue, curMem
		}

		// Emit frame save (stack locals & spills -> heap frame). Frame pointer fields
		// [0..PtrData) are guaranteed zero before save (fresh alloc or post-scrub),
		// so plain OpStore + a single trailing __llgo2_coro_set_susp_wb(frame, PtrData)
		// replaces O(N) inline write barriers with ONE cold call!
		emitStoreFrameField := func(blk mir.BlockID, mem mir.ValueID, fPtr mir.ValueID, fidx int32, val mir.ValueID, line uint32) mir.ValueID {
			fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, line, fPtr)
			return bf.Emit(blk, mir.OpStore, 0, 0, "", mir.FlagNoScan, line, fptr, val, mem)
		}

		emitSaveAllToFrame := func(blk mir.BlockID, mem mir.ValueID, fPtr mir.ValueID, line uint32) mir.ValueID {
			if localFrame != mir.NoValue && fl.Size > 24 {
				nbytes := bf.Emit(blk, mir.OpConstInt, int64Tid, fl.Size-24, "", 0, line)
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_coro_copy_payload", mir.FlagNonBlocking, line, fPtr, localFrame, nbytes, mem)
			} else {
				for _, ae := range allocEntries {
					ff := fl.Fields[ae.fidx]
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, localAlloc[ae.origVid], mem)
					mem = emitStoreFrameField(blk, mem, fPtr, ae.fidx, lv, line)
				}
				for _, fidx := range uniqueSpillFields {
					ff := fl.Fields[fidx]
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, localSpillByField[fidx], mem)
					mem = emitStoreFrameField(blk, mem, fPtr, fidx, lv, line)
				}
			}
			if fl.DynDeferField >= 0 {
				defPtr := bf.Emit(blk, mir.OpDeferRun, rawPtrTid, 4, "", 0, line, mem)
				mem = defPtr
				saved := bf.Emit(blk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_eh_dyn_defer_save", mir.FlagNonBlocking, line, defPtr, mem)
				mem = saved
				mem = emitStoreFrameField(blk, mem, fPtr, fl.DynDeferField, saved, line)
			}
			if fl.DStackEHField >= 0 && localDStackEH != mir.NoValue {
				lv := bf.Emit(blk, mir.OpLoad, rawPtrTid, 0, "", 0, line, localDStackEH, mem)
				mem = emitStoreFrameField(blk, mem, fPtr, fl.DStackEHField, lv, line)
			}
			return mem
		}

		emitRestoreAllFromFrame := func(blk mir.BlockID, mem mir.ValueID, fPtr mir.ValueID, line uint32) mir.ValueID {
			// Restore ALL locals, spills, and dynamic defers ONCE in coro.dispatch BEFORE
			// calling child->resume_fn!
			if localFrame != mir.NoValue && fl.Size > 24 {
				nbytes := bf.Emit(blk, mir.OpConstInt, int64Tid, fl.Size-24, "", 0, line)
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_coro_copy_payload", mir.FlagNonBlocking, line, localFrame, fPtr, nbytes, mem)
			} else {
				for _, ae := range allocEntries {
					ff := fl.Fields[ae.fidx]
					fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(ae.fidx), "", 0, line, fPtr)
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, fptr, mem)
					mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, localAlloc[ae.origVid], lv, mem)
				}
				for _, fidx := range uniqueSpillFields {
					ff := fl.Fields[fidx]
					fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, line, fPtr)
					lv := bf.Emit(blk, mir.OpLoad, ff.Type, 0, "", 0, line, fptr, mem)
					mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, localSpillByField[fidx], lv, mem)
				}
			}
			if fl.DynDeferField >= 0 {
				fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.DynDeferField), "", 0, line, fPtr)
				saved := bf.Emit(blk, mir.OpLoad, rawPtrTid, 0, "", 0, line, fptr, mem)
				defPtr := bf.Emit(blk, mir.OpDeferRun, rawPtrTid, 4, "", 0, line, mem)
				mem = defPtr
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_eh_dyn_defer_restore", mir.FlagNonBlocking, line, defPtr, saved, mem)
			}
			if fl.DStackEHField >= 0 {
				fptr := bf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.DStackEHField), "", 0, line, fPtr)
				savedAnchor := bf.Emit(blk, mir.OpLoad, rawPtrTid, 0, "", 0, line, fptr, mem)
				if localDStackEH != mir.NoValue {
					mem = bf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, localDStackEH, savedAnchor, mem)
				}
				mem = bf.Emit(blk, mir.OpForeignCall, 0, 0, "__llgo2_dstack_eh_anchor", mir.FlagNonBlocking, line, savedAnchor, mem)
			}
			return mem
		}

		// Shared cold suspend (and optional re-suspend/done-return) blocks emitted ONCE per body.
		var saveCommonBlk mir.BlockID = mir.NoBlock
		if !useDirectSiteSave {
			saveCommonBlk = bf.NewBlock("coro.save.common")
		}
		var allocCommonBlk, saveBodyBlk, reSuspCommonBlk, doneCommonBlk mir.BlockID
		if !omitResume {
			allocCommonBlk = bf.NewBlock("coro.alloc.common")
			saveBodyBlk = bf.NewBlock("coro.save.body")
			reSuspCommonBlk = bf.NewBlock("coro.resusp")
			if hasRet {
				rsRet := bf.Emit(reSuspCommonBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
				bf.SetReturn(reSuspCommonBlk, rsRet, entryMem)
			} else {
				bf.SetReturn(reSuspCommonBlk, mir.NoValue, entryMem)
			}
			doneCommonBlk = bf.NewBlock("coro.done.common")
			if hasRet {
				dnRet := bf.Emit(doneCommonBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
				bf.SetReturn(doneCommonBlk, dnRet, entryMem)
			} else {
				bf.SetReturn(doneCommonBlk, mir.NoValue, entryMem)
			}
		}
		type suspEdge struct {
			suspPtr mir.ValueID
			stateV  mir.ValueID
		}
		suspIncoming := make(map[mir.BlockID]suspEdge, len(sites))

		type resumeSiteInfo struct {
			stateIdx      int64
			isSelect      bool
			selResumeBlk  mir.BlockID
			retSlot       mir.ValueID
			postResumeBlk mir.BlockID
		}
		var resumeSites []resumeSiteInfo
		var pendingPhis []pendingResumePhi
		var deferredPhiSpills []mir.ValueID

		for _, bi := range blockOrder {
			ob := &orig.Blocks[bi]
			curBlk := origEntry[bi]
			curInUnwind = unwindBlks[mir.BlockID(bi)]
			curMem := entryMem
			segID++
			deferredPhiSpills = deferredPhiSpills[:0]
			flushedPhis := false

			flushPhiSpills := func() {
				if flushedPhis {
					return
				}
				flushedPhis = true
				for _, pvid := range deferredPhiSpills {
					if ls, ok := localSpill[pvid]; ok {
						curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, orig.Values[pvid].Line, ls, valMap[pvid], curMem)
					}
				}
			}

			// At start of origEntry[0], spill any OpParam that lives across a suspend point.
			if bi == 0 {
				for i := range orig.Values {
					ov := &orig.Values[i]
					if ov.Op == mir.OpParam {
						vid := mir.ValueID(i)
						pi := int(ov.AuxInt)
						if pi >= 0 && pi < len(origParams) {
							valMap[vid] = origParams[pi]
							valSeg[vid] = segID
							if ls, ok := localSpill[vid]; ok {
								curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, ls, origParams[pi], curMem)
							}
						}
					}
				}
			}

			for _, vid := range ob.Values {
				ov := &orig.Values[vid]
				switch ov.Op {
				case mir.OpInitMem, mir.OpAlloc, mir.OpParam:
					continue
				case mir.OpPhi:
					if (ov.Flags & mir.FlagIsMem) != 0 {
						continue
					}
					phiVid := bf.Emit(curBlk, mir.OpPhi, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
					valMap[vid] = phiVid
					valSeg[vid] = segID
					pendingPhis = append(pendingPhis, pendingResumePhi{origVid: vid, newVid: phiVid, origBlk: ob.ID})
					if _, ok := localSpill[vid]; ok {
						deferredPhiSpills = append(deferredPhiSpills, vid)
					}
					continue
				}
				flushPhiSpills()

				// Suspend site! Emit fast path + cold susp_k + optional resume/scrub dispatch.
				if siteSet[vid] {
					stateIdx := siteStateIdx[vid]
					origArgs := orig.ValueArgs(vid)
					nData := len(origArgs)
					if ov.Op.RequiresMem() && nData > 0 {
						nData--
					}

					suspBlk := bf.NewBlock(fmt.Sprintf("coro.susp.%d", stateIdx))
					afterBlk := bf.NewBlock(fmt.Sprintf("coro.after.%d", stateIdx))

					var fastRes mir.ValueID = mir.NoValue
					var fastPredBlk mir.BlockID
					var suspPtrFast mir.ValueID

					if ov.Op == mir.OpPreemptCheck {
						// Zero-overhead fast path: check __llgo2_preempt_flag == 0 first;
						// only enter cold preemptBlk when flag != 0!
						preemptBlk := bf.NewBlock(fmt.Sprintf("coro.preempt.%d", stateIdx))
						flagPtr := bf.Emit(curBlk, mir.OpGlobalAddr, int32Tid, 0, "__llgo2_preempt_flag", 0, 0)
						flagVal := bf.Emit(curBlk, mir.OpLoad, int32Tid, 0, "", 0, 0, flagPtr, curMem)
						zero32 := bf.Emit(curBlk, mir.OpConstInt, int32Tid, 0, "", 0, 0)
						needPoll := bf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, flagVal, zero32)
						bf.SetBranch(curBlk, needPoll, preemptBlk, afterBlk)

						pMem := curMem
						pMem = clearDeadPtrSpills(preemptBlk, pMem, vid)
						pMem = bf.Emit(preemptBlk, mir.OpForeignCall, 0, 0, "__llgo2_yield", mir.FlagNonBlocking, 0, pMem)
						suspPtrFast = bf.Emit(preemptBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, pMem)
						pMem = suspPtrFast
						nilP := bf.Emit(preemptBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						isSusp := bf.Emit(preemptBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, suspPtrFast, nilP)
						bf.SetBranch(preemptBlk, isSusp, suspBlk, afterBlk)
						fastPredBlk = curBlk
					} else if ov.Op == mir.OpCall && ov.AuxSym != "" && directCoroSet[ov.AuxSym] {
						// Direct intra-unit or closed-world cross-package MaySuspend -> MaySuspend call:
						// bypass wrapper B and call B$coro(tls, nil, args...) -> R directly in registers!
						// Check suspension via 1-insn L1 load [tlsParam + 8] (`__llgo2_coro_get_susp`).
						if unitCoroSites == nil || len(unitCoroSites[ov.AuxSym]) == 0 {
							if calledExtCoros != nil {
								calledExtCoros[ov.AuxSym] = true
							}
						}
						callArgs := make([]mir.ValueID, 0, 2+nData+1)
						callArgs = append(callArgs, tlsParam, bf.Emit(curBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0))
						for k := 0; k < nData; k++ {
							av, cm := resolveVal(curBlk, curMem, origArgs[k])
							curMem = cm
							callArgs = append(callArgs, av)
						}
						curMem = clearDeadPtrSpills(curBlk, curMem, vid)
						callArgs = append(callArgs, curMem)
						fastRes = bf.Emit(curBlk, mir.OpCall, ov.Type, 0, ov.AuxSym+"$coro", ov.Flags, ov.Line, callArgs...)
						curMem = fastRes
						suspPtrFast = bf.Emit(curBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, curMem)
						curMem = suspPtrFast
						nilP := bf.Emit(curBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						isSusp := bf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, suspPtrFast, nilP)
						bf.SetBranch(curBlk, isSusp, suspBlk, afterBlk)
						fastPredBlk = curBlk
					} else {
						// Resolve args and emit the exact original instruction on M's OS stack!
						newArgs := make([]mir.ValueID, 0, len(origArgs))
						for k := 0; k < nData; k++ {
							av, cm := resolveVal(curBlk, curMem, origArgs[k])
							curMem = cm
							newArgs = append(newArgs, av)
						}
						curMem = clearDeadPtrSpills(curBlk, curMem, vid)
						if ov.Op.RequiresMem() {
							newArgs = append(newArgs, curMem)
						}
						if ov.Op == mir.OpCoroSuspend {
							curMem = bf.Emit(curBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_select_park_blocking", mir.FlagNonBlocking, ov.Line, curMem)
						} else {
							fastRes = bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, newArgs...)
							if ov.Op.ProducesMem() {
								curMem = fastRes
							}
						}
						suspPtrFast = bf.Emit(curBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, curMem)
						curMem = suspPtrFast
						nilP := bf.Emit(curBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						isSusp := bf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, suspPtrFast, nilP)
						bf.SetBranch(curBlk, isSusp, suspBlk, afterBlk)
						fastPredBlk = curBlk
					}

					if useDirectSiteSave {
						// Direct cold per-site frame save directly from dominating SSA values:
						// zero .spill_* allocas and zero hot-loop spill stores!
						svMem := curMem
						var fPtr mir.ValueID
						nilEnv := bf.Emit(suspBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
						resumeRef := bf.Emit(suspBlk, mir.OpMakeClosure, rawPtrTid, 0, resumeName, 0, 0, nilEnv)
						if useCFrame {
							szC := bf.Emit(suspBlk, mir.OpConstInt, int64Tid, fl.Size, "", 0, 0)
							pdC := bf.Emit(suspBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
							bmC := bf.Emit(suspBlk, mir.OpConstInt, uint64Tid, int64(frameBM), "", 0, 0)
							fPtr = bf.Emit(suspBlk, mir.OpForeignCall, fl.PtrTypeID, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 0, szC, pdC, bmC, resumeRef, svMem)
							svMem = fPtr
						} else {
							fPtr = bf.Emit(suspBlk, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".coro.frame", mir.FlagEscapes, 0, svMem)
							svMem = fPtr
							svMem = bf.Emit(suspBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_init_hdr", mir.FlagNonBlocking, 0, fPtr, resumeRef, svMem)
						}
						stC := bf.Emit(suspBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, 0)
						svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.ChildFieldIdx, suspPtrFast, 0)
						svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.StateFieldIdx, stC, 0)
						for _, ae := range allocEntries {
							if simpleAllocCand[ae.origVid] && liveSimpleAllocsAtSite != nil && !liveSimpleAllocsAtSite[vid][ae.origVid] {
								continue
							}
							ff := fl.Fields[ae.fidx]
							lv := bf.Emit(suspBlk, mir.OpLoad, ff.Type, 0, "", 0, 0, localAlloc[ae.origVid], svMem)
							svMem = emitStoreFrameField(suspBlk, svMem, fPtr, ae.fidx, lv, 0)
						}
						for _, lvOrig := range directLiveAtSite[vid] {
							sv, cm := resolveVal(suspBlk, svMem, lvOrig)
							svMem = cm
							svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.SpillField[lvOrig], sv, 0)
						}
						if fl.DynDeferField >= 0 {
							defPtr := bf.Emit(suspBlk, mir.OpDeferRun, rawPtrTid, 4, "", 0, 0, svMem)
							svMem = defPtr
							saved := bf.Emit(suspBlk, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_eh_dyn_defer_save", mir.FlagNonBlocking, 0, defPtr, svMem)
							svMem = saved
							svMem = emitStoreFrameField(suspBlk, svMem, fPtr, fl.DynDeferField, saved, 0)
						}
						ptrDataC := bf.Emit(suspBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
						svMem = bf.Emit(suspBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_set_susp_wb", mir.FlagNonBlocking, 0, fPtr, ptrDataC, svMem)
						if hasRet {
							sRet := bf.Emit(suspBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
							bf.SetReturn(suspBlk, sRet, svMem)
						} else {
							bf.SetReturn(suspBlk, mir.NoValue, svMem)
						}
					} else {
						// --- Tiny suspBlk: pass (suspPtrFast, stateIdx) to ONE shared coro.save.common! ---
						stC := bf.Emit(suspBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, 0)
						suspIncoming[suspBlk] = suspEdge{suspPtr: suspPtrFast, stateV: stC}
						bf.SetJump(suspBlk, saveCommonBlk)
					}

					var resFromResume mir.ValueID = mir.NoValue
					if !omitResume {
						if ov.Op == mir.OpChanSelect {
							// OpChanSelect uses its dedicated select-resume helper.
							selResumeBlk := bf.NewBlock(fmt.Sprintf("coro.resume.sel.%d", stateIdx))
							restoreBlk := bf.NewBlock(fmt.Sprintf("coro.restore.sel.%d", stateIdx))
							rMem := entryMem
							childSlot := bf.Emit(selResumeBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ChildFieldIdx), "", 0, 0, frameParam)
							childPtr := bf.Emit(selResumeBlk, mir.OpLoad, rawPtrTid, 0, "", 0, 0, childSlot, rMem)
							selArgs := make([]mir.ValueID, 0, 2+nData+1)
							selArgs = append(selArgs, childPtr, siteRetSlot[vid])
							for k := 0; k < nData; k++ {
								oa := origArgs[k]
								if la, ok := localAlloc[oa]; ok {
									selArgs = append(selArgs, la)
								} else {
									selArgs = append(selArgs, bf.Emit(selResumeBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0))
								}
							}
							selArgs = append(selArgs, rMem)
							stVal := bf.Emit(selResumeBlk, mir.OpForeignCall, int32Tid, ov.AuxInt, "__llgo2_coro_select_resume", mir.FlagNonBlocking, ov.Line, selArgs...)
							zero32 := bf.Emit(selResumeBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
							childDone := bf.Emit(selResumeBlk, mir.OpCmpEq, boolTid, 0, "", 0, 0, stVal, zero32)
							bf.SetBranch(selResumeBlk, childDone, restoreBlk, reSuspCommonBlk)

							rstMem := entryMem
							pdConst := bf.Emit(restoreBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
							rstMem = bf.Emit(restoreBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_scrub", mir.FlagNonBlocking, 0, frameParam, pdConst, rstMem)
							resFromResume = bf.Emit(restoreBlk, mir.OpLoad, int64Tid, 0, "", 0, 0, siteRetSlot[vid], rstMem)
							bf.SetJump(restoreBlk, afterBlk)
							resumeSites = append(resumeSites, resumeSiteInfo{
								stateIdx:     stateIdx,
								isSelect:     true,
								selResumeBlk: selResumeBlk,
							})
						} else if rs, ok := siteRetSlot[vid]; ok {
							// Non-void standard site: shared coro.resume.common + coro.scrub.common
							// jumps to this tiny 2-instruction loadret block before joining afterBlk.
							loadRetBlk := bf.NewBlock(fmt.Sprintf("coro.loadret.%d", stateIdx))
							lrMem := entryMem
							resTy := ov.Type
							resFromResume = bf.Emit(loadRetBlk, mir.OpLoad, resTy, 0, "", 0, 0, rs, lrMem)
							if _, _, retHasPtr := typeLayoutInfo(pkg, resTy, ptrSize); retHasPtr {
								zeroRet := bf.Emit(loadRetBlk, mir.OpConstNil, resTy, 0, "", 0, 0)
								lrMem = bf.Emit(loadRetBlk, mir.OpStore, 0, 0, "", 0, 0, rs, zeroRet, lrMem)
							}
							bf.SetJump(loadRetBlk, afterBlk)
							resumeSites = append(resumeSites, resumeSiteInfo{
								stateIdx:      stateIdx,
								retSlot:       rs,
								postResumeBlk: loadRetBlk,
							})
						} else {
							// Void standard site: shared coro.scrub.common jumps directly to afterBlk!
							resumeSites = append(resumeSites, resumeSiteInfo{
								stateIdx:      stateIdx,
								retSlot:       mir.NoValue,
								postResumeBlk: afterBlk,
							})
						}
					}

					// --- afterBlk: continue fast path (or rejoin fast + resume path) ---
					curBlk = afterBlk
					curMem = entryMem
					segID++
					_ = fastPredBlk
					if omitResume {
						if fastRes != mir.NoValue {
							valMap[vid] = fastRes
							valSeg[vid] = segID
							if ls, hasSpill := localSpill[vid]; hasSpill {
								curMem = bf.Emit(afterBlk, mir.OpStore, 0, 0, "", 0, 0, ls, fastRes, curMem)
							}
						}
					} else if _, ok := siteRetSlot[vid]; ok && fastRes != mir.NoValue && resFromResume != mir.NoValue {
						phiTy := ov.Type
						if ov.Op == mir.OpChanSelect {
							phiTy = int64Tid
						}
						// Predecessors of afterBlk are [fastPredBlk/fastTargetBlk, loadRetBlk/restoreBlk] in exact emission order.
						merged := bf.Emit(afterBlk, mir.OpPhi, phiTy, 0, "", 0, 0, fastRes, resFromResume)
						valMap[vid] = merged
						valSeg[vid] = segID
						if ls, hasSpill := localSpill[vid]; hasSpill {
							curMem = bf.Emit(afterBlk, mir.OpStore, 0, 0, "", 0, 0, ls, merged, curMem)
						}
					}
					continue
				}

				// Normal (non-suspending) instruction: translate args and emit into curBlk.
				origArgs := orig.ValueArgs(vid)
				nData := len(origArgs)
				if ov.Op.RequiresMem() && nData > 0 {
					nData--
				}
				newArgs := make([]mir.ValueID, 0, len(origArgs))
				for k := 0; k < nData; k++ {
					av, cm := resolveVal(curBlk, curMem, origArgs[k])
					curMem = cm
					newArgs = append(newArgs, av)
				}
				if ov.Op.RequiresMem() {
					newArgs = append(newArgs, curMem)
				}
				nvid := bf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, newArgs...)
				if ov.Op.ProducesMem() {
					curMem = nvid
				}
				valMap[vid] = nvid
				valSeg[vid] = segID
				if ls, hasSpill := localSpill[vid]; hasSpill {
					curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, ls, nvid, curMem)
				}
				if dstackEHAnchor != mir.NoValue && vid == dstackEHAnchor && localDStackEH != mir.NoValue {
					curMem = bf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, localDStackEH, nvid, curMem)
				}
			}
			flushPhiSpills()

			origExit[bi] = curBlk

			// Lower original block terminator.
			switch ob.Term {
			case mir.TermJump:
				bf.SetJump(curBlk, origEntry[ob.Succs[0]])
			case mir.TermBranch:
				cv, cm := resolveVal(curBlk, curMem, ob.Cond)
				curMem = cm
				bf.SetBranch(curBlk, cv, origEntry[ob.Succs[0]], origEntry[ob.Succs[1]])
			case mir.TermSwitch:
				sv, cm := resolveVal(curBlk, curMem, ob.Cond)
				curMem = cm
				tgts := make([]mir.BlockID, len(ob.SwitchTargets))
				for k, t := range ob.SwitchTargets {
					tgts[k] = origEntry[t]
				}
				bf.SetSwitch(curBlk, sv, origEntry[ob.Succs[0]], ob.SwitchKeys, tgts)
			case mir.TermReturn:
				if hasRet && ob.RetVal != mir.NoValue {
					rv, cm := resolveVal(curBlk, curMem, ob.RetVal)
					curMem = cm
					bf.SetReturn(curBlk, rv, curMem)
				} else if hasRet {
					zr := bf.Emit(curBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
					bf.SetReturn(curBlk, zr, curMem)
				} else {
					bf.SetReturn(curBlk, mir.NoValue, curMem)
				}
			case mir.TermUnreachable:
				bf.Blocks[curBlk].Term = mir.TermUnreachable
			}
		}

		// Build ONE shared cold save block per body (when not using direct per-site SSA saves)!
		if !useDirectSiteSave {
			preds := bf.Blocks[saveCommonBlk].Preds
			suspArgs := make([]mir.ValueID, len(preds))
			stateArgs := make([]mir.ValueID, len(preds))
			for pi, pb := range preds {
				se := suspIncoming[pb]
				suspArgs[pi] = se.suspPtr
				stateArgs[pi] = se.stateV
			}
			suspPtrPhi := bf.Emit(saveCommonBlk, mir.OpPhi, rawPtrTid, 0, ".susp.child", 0, 0, suspArgs...)
			stateIdxPhi := bf.Emit(saveCommonBlk, mir.OpPhi, int32Tid, 0, ".susp.state", 0, 0, stateArgs...)

			var targetSaveBlk mir.BlockID
			var svMem, fPtr mir.ValueID
			if omitResume {
				// Fast body always enters with frame == nil, so unconditionally allocate a fresh frame.
				targetSaveBlk = saveCommonBlk
				svMem = entryMem
				nilEnv := bf.Emit(saveCommonBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
				resumeRef := bf.Emit(saveCommonBlk, mir.OpMakeClosure, rawPtrTid, 0, resumeName, 0, 0, nilEnv)
				if useCFrame {
					szC := bf.Emit(saveCommonBlk, mir.OpConstInt, int64Tid, fl.Size, "", 0, 0)
					pdC := bf.Emit(saveCommonBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
					bmC := bf.Emit(saveCommonBlk, mir.OpConstInt, uint64Tid, int64(frameBM), "", 0, 0)
					fPtr = bf.Emit(saveCommonBlk, mir.OpForeignCall, fl.PtrTypeID, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 0, szC, pdC, bmC, resumeRef, svMem)
					svMem = fPtr
				} else {
					fPtr = bf.Emit(saveCommonBlk, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".coro.frame", mir.FlagEscapes, 0, svMem)
					svMem = fPtr
					svMem = bf.Emit(saveCommonBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_init_hdr", mir.FlagNonBlocking, 0, fPtr, resumeRef, svMem)
				}
			} else {
				nilF := bf.Emit(saveCommonBlk, mir.OpConstNil, fl.PtrTypeID, 0, "", 0, 0)
				needAlloc := bf.Emit(saveCommonBlk, mir.OpCmpEq, boolTid, 0, "", 0, 0, frameParam, nilF)
				bf.SetBranch(saveCommonBlk, needAlloc, allocCommonBlk, saveBodyBlk)

				aMem := entryMem
				var newF mir.ValueID
				nilEnv := bf.Emit(allocCommonBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
				resumeRef := bf.Emit(allocCommonBlk, mir.OpMakeClosure, rawPtrTid, 0, resumeName, 0, 0, nilEnv)
				if useCFrame {
					szC := bf.Emit(allocCommonBlk, mir.OpConstInt, int64Tid, fl.Size, "", 0, 0)
					pdC := bf.Emit(allocCommonBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
					bmC := bf.Emit(allocCommonBlk, mir.OpConstInt, uint64Tid, int64(frameBM), "", 0, 0)
					newF = bf.Emit(allocCommonBlk, mir.OpForeignCall, fl.PtrTypeID, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 0, szC, pdC, bmC, resumeRef, aMem)
					aMem = newF
				} else {
					newF = bf.Emit(allocCommonBlk, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".coro.frame", mir.FlagEscapes, 0, aMem)
					aMem = newF
					aMem = bf.Emit(allocCommonBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_init_hdr", mir.FlagNonBlocking, 0, newF, resumeRef, aMem)
				}
				bf.SetJump(allocCommonBlk, saveBodyBlk)

				// Predecessors of saveBodyBlk are [saveCommonBlk, allocCommonBlk] in exact order.
				targetSaveBlk = saveBodyBlk
				svMem = bf.Emit(saveBodyBlk, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 0, entryMem, aMem)
				fPtr = bf.Emit(saveBodyBlk, mir.OpPhi, fl.PtrTypeID, 0, ".coro.f", 0, 0, frameParam, newF)
			}

			svMem = emitStoreFrameField(targetSaveBlk, svMem, fPtr, fl.ChildFieldIdx, suspPtrPhi, 0)
			svMem = emitStoreFrameField(targetSaveBlk, svMem, fPtr, fl.StateFieldIdx, stateIdxPhi, 0)
			if localFrame != mir.NoValue && fl.Size > 24 && fl.DynDeferField < 0 && fl.DStackEHField < 0 {
				// Single combined save_frame call: memcpy payload + bulk WB + set tls.susp_frame!
				nbytesC := bf.Emit(targetSaveBlk, mir.OpConstInt, int64Tid, fl.Size-24, "", 0, 0)
				ptrDataC := bf.Emit(targetSaveBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
				svMem = bf.Emit(targetSaveBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_save_frame", mir.FlagNonBlocking, 0, fPtr, localFrame, nbytesC, ptrDataC, svMem)
			} else {
				svMem = emitSaveAllToFrame(targetSaveBlk, svMem, fPtr, 0)
				ptrDataC := bf.Emit(targetSaveBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
				svMem = bf.Emit(targetSaveBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_set_susp_wb", mir.FlagNonBlocking, 0, fPtr, ptrDataC, svMem)
			}
			if hasRet {
				sRet := bf.Emit(targetSaveBlk, mir.OpConstNil, resultType, 0, "", 0, 0)
				bf.SetReturn(targetSaveBlk, sRet, svMem)
			} else {
				bf.SetReturn(targetSaveBlk, mir.NoValue, svMem)
			}
		}

		// Build ONCE-per-function restore + single shared coro.resume.common + coro.scrub.common!
		if !omitResume {
			dispMem := emitRestoreAllFromFrame(dispatchBlk, entryMem, frameParam, 0)
			stPtr := bf.Emit(dispatchBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.StateFieldIdx), ".state", 0, 0, frameParam)
			curState := bf.Emit(dispatchBlk, mir.OpLoad, int32Tid, 0, "", 0, 0, stPtr, dispMem)

			var selSites, stdSites []resumeSiteInfo
			for _, rs := range resumeSites {
				if rs.isSelect {
					selSites = append(selSites, rs)
				} else {
					stdSites = append(stdSites, rs)
				}
			}

			curDisp := dispatchBlk
			for _, ss := range selSites {
				nextDisp := bf.NewBlock(fmt.Sprintf("coro.disp.sel.%d", ss.stateIdx))
				kConst := bf.Emit(curDisp, mir.OpConstInt, int32Tid, ss.stateIdx, "", 0, 0)
				eq := bf.Emit(curDisp, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
				bf.SetBranch(curDisp, eq, ss.selResumeBlk, nextDisp)
				curDisp = nextDisp
			}

			if len(stdSites) == 0 {
				bf.SetJump(curDisp, doneCommonBlk)
			} else {
				resumeCommonBlk := bf.NewBlock("coro.resume.common")
				scrubCommonBlk := bf.NewBlock("coro.scrub.common")

				// Collect unique non-nil return slots used across standard sites.
				var uniqueSlots []mir.ValueID
				seenSlot := make(map[mir.ValueID]bool)
				for _, ss := range stdSites {
					if ss.retSlot != mir.NoValue && !seenSlot[ss.retSlot] {
						seenSlot[ss.retSlot] = true
						uniqueSlots = append(uniqueSlots, ss.retSlot)
					}
				}

				var retBufArg mir.ValueID
				if len(uniqueSlots) == 0 {
					bf.SetJump(curDisp, resumeCommonBlk)
					retBufArg = bf.Emit(resumeCommonBlk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
				} else if len(uniqueSlots) == 1 {
					bf.SetJump(curDisp, resumeCommonBlk)
					retBufArg = uniqueSlots[0]
				} else {
					// Multiple return types: pick the matching slot for each state before resumeCommonBlk.
					defaultSlot := uniqueSlots[0]
					retBufByPred := make(map[mir.BlockID]mir.ValueID)
					for _, ss := range stdSites {
						if ss.retSlot == mir.NoValue || ss.retSlot == defaultSlot {
							continue
						}
						pickBlk := bf.NewBlock(fmt.Sprintf("coro.retbuf.%d", ss.stateIdx))
						nextDisp := bf.NewBlock(fmt.Sprintf("coro.disp.rb.%d", ss.stateIdx))
						kConst := bf.Emit(curDisp, mir.OpConstInt, int32Tid, ss.stateIdx, "", 0, 0)
						eq := bf.Emit(curDisp, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
						bf.SetBranch(curDisp, eq, pickBlk, nextDisp)
						bf.SetJump(pickBlk, resumeCommonBlk)
						retBufByPred[pickBlk] = ss.retSlot
						curDisp = nextDisp
					}
					bf.SetJump(curDisp, resumeCommonBlk)
					retBufByPred[curDisp] = defaultSlot
					rbPreds := bf.Blocks[resumeCommonBlk].Preds
					rbArgs := make([]mir.ValueID, len(rbPreds))
					for pi, pb := range rbPreds {
						rbArgs[pi] = retBufByPred[pb]
					}
					retBufArg = bf.Emit(resumeCommonBlk, mir.OpPhi, rawPtrTid, 0, ".coro.retbuf", 0, 0, rbArgs...)
				}

				// ONE child resume call per function (1 DWARF EH invoke, 1 branch!).
				rMem := entryMem
				childSlot := bf.Emit(resumeCommonBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ChildFieldIdx), "", 0, 0, frameParam)
				childPtr := bf.Emit(resumeCommonBlk, mir.OpLoad, rawPtrTid, 0, "", 0, 0, childSlot, rMem)
				stVal := bf.Emit(resumeCommonBlk, mir.OpForeignCall, int32Tid, 0, "__llgo2_coro_resume_child", mir.FlagNonBlocking, 0, childPtr, retBufArg, rMem)
				zero32 := bf.Emit(resumeCommonBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
				childDone := bf.Emit(resumeCommonBlk, mir.OpCmpEq, boolTid, 0, "", 0, 0, stVal, zero32)
				bf.SetBranch(resumeCommonBlk, childDone, scrubCommonBlk, reSuspCommonBlk)

				// ONE __llgo2_coro_scrub per function, then dispatch to postResumeBlk!
				scMem := entryMem
				pdConst := bf.Emit(scrubCommonBlk, mir.OpConstInt, int64Tid, fl.PtrData, "", 0, 0)
				scMem = bf.Emit(scrubCommonBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_scrub", mir.FlagNonBlocking, 0, frameParam, pdConst, scMem)
				if len(stdSites) == 1 {
					bf.SetJump(scrubCommonBlk, stdSites[0].postResumeBlk)
				} else {
					curScrub := scrubCommonBlk
					for k, ss := range stdSites {
						if k+1 == len(stdSites) {
							bf.SetJump(curScrub, ss.postResumeBlk)
						} else {
							nextScrub := bf.NewBlock(fmt.Sprintf("coro.after.disp.%d", ss.stateIdx))
							kConst := bf.Emit(curScrub, mir.OpConstInt, int32Tid, ss.stateIdx, "", 0, 0)
							eq := bf.Emit(curScrub, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
							bf.SetBranch(curScrub, eq, ss.postResumeBlk, nextScrub)
							curScrub = nextScrub
						}
					}
				}
			}
		}

		// Wire pending non-memory OpPhis matching exact predecessor order.
		// In full-resume bodies, reload spilled values at the end of predecessor blocks
		// so values crossing a suspend remain valid on resume.
		for _, pp := range pendingPhis {
			origPhiArgs := orig.ValueArgs(pp.origVid)
			origPreds := orig.Blocks[pp.origBlk].Preds
			newBlk := &bf.Blocks[bf.Values[pp.newVid].Block]
			matchedArgs := make([]mir.ValueID, 0, len(newBlk.Preds))
			for _, newPred := range newBlk.Preds {
				var origArg mir.ValueID = mir.NoValue
				for pi, op := range origPreds {
					if origExit[op] == newPred && pi < len(origPhiArgs) {
						origArg = origPhiArgs[pi]
						break
					}
				}
				if origArg == mir.NoValue && len(origPhiArgs) > 0 {
					origArg = origPhiArgs[0]
				}
				var matched mir.ValueID = mir.NoValue
				if origArg != mir.NoValue && int(origArg) < len(orig.Values) {
					ov := &orig.Values[origArg]
					if isZeroLeafRematOp(pkg, orig, origArg) {
						matched, _ = emitRematNode(newPred, entryMem, origArg, 0, make(map[mir.ValueID]mir.ValueID, 4))
					} else if fl.Remat.remats(origArg) || ov.Op == mir.OpFieldAddr {
						if omitResume && valMap[origArg] != mir.NoValue {
							matched = valMap[origArg]
						} else {
							segID++
							matched, _ = resolveVal(newPred, entryMem, origArg)
						}
					} else if !omitResume {
						if ls, hasSpill := localSpill[origArg]; hasSpill {
							ff := fl.Fields[fl.SpillField[origArg]]
							matched = bf.Emit(newPred, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, entryMem)
						} else if la, ok := localAlloc[origArg]; ok {
							matched = la
						} else if valMap[origArg] != mir.NoValue {
							matched = valMap[origArg]
						}
					} else {
						if la, ok := localAlloc[origArg]; ok {
							matched = la
						} else if valMap[origArg] != mir.NoValue {
							matched = valMap[origArg]
						} else if ls, hasSpill := localSpill[origArg]; hasSpill {
							ff := fl.Fields[fl.SpillField[origArg]]
							matched = bf.Emit(newPred, mir.OpLoad, ff.Type, 0, "", 0, ov.Line, ls, entryMem)
						}
					}
				}
				matchedArgs = append(matchedArgs, matched)
			}
			argOff := uint32(len(bf.Args))
			bf.Args = append(bf.Args, matchedArgs...)
			bf.Values[pp.newVid].ArgOff = argOff
			bf.Values[pp.newVid].ArgLen = uint16(len(matchedArgs))
		}

		if mir.VerifyEnabled() {
			if err := mir.Verify(bf); err != nil {
				return nil, fmt.Errorf("mir/coro: verify stackless body %s: %w\n%s", bf.Name, err, bf.Format())
			}
		}
		return bf, nil
	}

	bf, err := buildBody(bodyName, splitLoop)
	if err != nil {
		return nil, err
	}
	var rbf *mir.Func
	if splitLoop {
		rbf, err = buildBody(resumeBodyName, false)
		if err != nil {
			return nil, err
		}
	}

	// Build 2-arg uniform resume trampoline `F$resume(frame *Frame, retOut unsafe.Pointer) -> int32`
	// forwarding `&__llgo2_tls` into `resumeTarget(tls, frame, zeroParams...) -> R` and storing R
	// into `*retOut` only on StatusDone (cold path).
	rf := mir.NewFunc(resumeName, orig.Target)
	rf.Line = orig.Line
	rf.IsCoroResume = true
	rMem := mir.ValueID(0)
	rFrame := rf.Emit(0, mir.OpParam, fl.PtrTypeID, 0, ".frame", 0, orig.Line)
	rRetOut := rf.Emit(0, mir.OpParam, rawPtrTid, 1, ".retout", 0, orig.Line)
	rTls := rf.Emit(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_tls_ptr", mir.FlagNonBlocking, orig.Line, rMem)
	rMem = rTls
	rcArgs := make([]mir.ValueID, 0, 2+len(paramTypes)+1)
	rcArgs = append(rcArgs, rTls, rFrame)
	for _, pt := range paramTypes {
		rcArgs = append(rcArgs, rf.Emit(0, mir.OpConstNil, pt, 0, "", 0, orig.Line))
	}
	rcArgs = append(rcArgs, rMem)
	var rRes mir.ValueID = mir.NoValue
	if hasRet {
		rRes = rf.Emit(0, mir.OpCall, resultType, 0, resumeTarget, 0, orig.Line, rcArgs...)
		rMem = rRes
	} else {
		rMem = rf.Emit(0, mir.OpCall, 0, 0, resumeTarget, 0, orig.Line, rcArgs...)
	}
	rSusp := rf.Emit(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, rMem)
	rMem = rSusp
	rNilP := rf.Emit(0, mir.OpConstNil, rawPtrTid, 0, "", 0, 0)
	rIsSusp := rf.Emit(0, mir.OpCmpNeq, boolTid, 0, "", 0, 0, rSusp, rNilP)
	rSuspBlk := rf.NewBlock("resume.susp")
	rDoneBlk := rf.NewBlock("resume.done")
	rf.SetBranch(0, rIsSusp, rSuspBlk, rDoneBlk)
	rSRet := rf.Emit(rSuspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, 0)
	rf.SetReturn(rSuspBlk, rSRet, rMem)
	if hasRet {
		rHasOut := rf.Emit(rDoneBlk, mir.OpCmpNeq, boolTid, 0, "", 0, 0, rRetOut, rNilP)
		rStoreBlk := rf.NewBlock("resume.store")
		rFinBlk := rf.NewBlock("resume.fin")
		rf.SetBranch(rDoneBlk, rHasOut, rStoreBlk, rFinBlk)
		rStMem := rf.Emit(rStoreBlk, mir.OpStore, 0, 0, "", mir.FlagNoScan, 0, rRetOut, rRes, rMem)
		rf.SetJump(rStoreBlk, rFinBlk)
		rFinMem := rf.Emit(rFinBlk, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 0, rMem, rStMem)
		rDRet := rf.Emit(rFinBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
		rf.SetReturn(rFinBlk, rDRet, rFinMem)
	} else {
		rDRet := rf.Emit(rDoneBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
		rf.SetReturn(rDoneBlk, rDRet, rMem)
	}
	if mir.VerifyEnabled() {
		if err := mir.Verify(rf); err != nil {
			return nil, fmt.Errorf("mir/coro: verify stackless resume %s: %w\n%s", rf.Name, err, rf.Format())
		}
	}

	// Build thin tail-call entry wrapper `F(p0..pN-1) -> R`:
	// zero stack frame, zero `.coro.ret` slot, returns R straight in CPU registers!
	wf := mir.NewFunc(orig.Name, orig.Target)
	wf.Line = orig.Line
	wMem := mir.ValueID(0)
	wcArgs := make([]mir.ValueID, 0, 2+len(paramTypes)+1)
	wTls := wf.Emit(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_tls_ptr", mir.FlagNonBlocking, orig.Line, wMem)
	wMem = wTls
	wNilFrame := wf.Emit(0, mir.OpConstNil, fl.PtrTypeID, 0, "", 0, orig.Line)
	wcArgs = append(wcArgs, wTls, wNilFrame)
	for pi, pt := range paramTypes {
		wcArgs = append(wcArgs, wf.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, orig.Line))
	}
	wcArgs = append(wcArgs, wMem)
	if hasRet {
		rv := wf.Emit(0, mir.OpCall, resultType, 0, bodyName, 0, orig.Line, wcArgs...)
		wf.SetReturn(0, rv, rv)
	} else {
		wMem = wf.Emit(0, mir.OpCall, 0, 0, bodyName, 0, orig.Line, wcArgs...)
		wf.SetReturn(0, mir.NoValue, wMem)
	}
	if mir.VerifyEnabled() {
		if err := mir.Verify(wf); err != nil {
			return nil, fmt.Errorf("mir/coro: verify stackless wrapper %s: %w\n%s", wf.Name, err, wf.Format())
		}
	}

	if len(dbgSnap) > 0 {
		allFrameDbg, promotedFrameDbg := buildCoroFrameDbgVars(orig, fl, dbgSnap)
		if len(allFrameDbg) > 0 {
			rf.FrameDbgVars = withFrameParam(allFrameDbg, 0)
			if rbf != nil {
				rbf.FrameDbgVars = withFrameParam(allFrameDbg, 1)
			}
		}
		if len(promotedFrameDbg) > 0 {
			bf.FrameDbgVars = withFrameParam(promotedFrameDbg, 1)
		}
	}

	return &NativeCoroFunc{
		OrigName:       orig.Name,
		BodyName:       bodyName,
		ResumeBodyName: resumeBodyName,
		ResumeName:     resumeName,
		HasClosureEnv:  hasEnv,
		ParamTypes:     paramTypes,
		ResultType:     resultType,
		FramePtrTid:    fl.PtrTypeID,
		FrameStructID:  fl.StructTypeID,
		WrapperFunc:    wf,
		BodyFunc:       bf,
		ResumeBodyFunc: rbf,
		ResumeFunc:     rf,
	}, nil
}
