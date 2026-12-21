package coro

import (
	"fmt"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// LoweredFunc holds the standard MIR functions synthesized from one Async or
// Spawned source function. All produced functions are ordinary flat-arena MIR
// functions that pass mir.Verify and compile on every backend.
type LoweredFunc struct {
	OrigName   string
	AllocName  string // F$alloc(params...) -> *Frame
	ResumeName string // F$resume(frame *Frame) -> int32
	SpawnName  string // F$spawn(params...) -> void

	Layout     *FrameLayout
	ParamTypes []hir.TypeID
	ResultType hir.TypeID

	AllocFunc  *mir.Func
	ResumeFunc *mir.Func
	SpawnFunc  *mir.Func
}

// LowerUnit runs the complete 4-stage stackless coroutine lowering pipeline
// over all functions in a compilation unit, returning:
//   - the updated list of MIR functions (Plain functions preserved untouched +
//     synthesized $alloc/$resume/$spawn functions + rewritten OpGoSpawn callers)
//   - metadata for every lowered coroutine (for backend prototype declarations
//     and entry main$spawn synthesis).
func LowerUnit(
	funcs []*mir.Func,
	pkg *hir.Package,
	paramTypesBySym map[string][]hir.TypeID,
	resultTypeBySym map[string]hir.TypeID,
	ptrSize int64,
) ([]*mir.Func, map[string]*LoweredFunc, *Analysis, error) {
	analysis := AnalyzeUnit(funcs)
	lowered := make(map[string]*LoweredFunc)

	// Stage 2 & 3: Build ptrdata-prefix frame layouts for all Async/Spawned functions first
	// (so async callers know each callee's ResultFieldIdx and Frame StructTypeID).
	for _, fn := range funcs {
		if !analysis.NeedsLowering(fn.Name) {
			continue
		}
		pTypes := paramTypesBySym[fn.Name]
		rType := resultTypeBySym[fn.Name]
		layout := BuildFrameLayout(fn, pkg, analysis, pTypes, rType, ptrSize)
		lowered[fn.Name] = &LoweredFunc{
			OrigName:   fn.Name,
			AllocName:  fn.Name + "$alloc",
			ResumeName: fn.Name + "$resume",
			SpawnName:  fn.Name + "$spawn",
			Layout:     layout,
			ParamTypes: pTypes,
			ResultType: rType,
		}
	}

	// Stage 4: Lower each Async/Spawned function to F$alloc, F$resume, F$spawn,
	// and rewrite OpGoSpawn calls in all functions (both Plain and Async).
	var out []*mir.Func
	for _, fn := range funcs {
		lf, isLowered := lowered[fn.Name]
		if !isLowered {
			rewriteGoSpawns(fn, lowered)
			if err := mir.Verify(fn); err != nil {
				return nil, nil, analysis, fmt.Errorf("mir/coro: verify plain func %s: %w", fn.Name, err)
			}
			out = append(out, fn)
			continue
		}

		allocFn := buildAllocFunc(fn, pkg, lf)
		resumeFn, err := buildResumeFunc(fn, pkg, lf, analysis, lowered)
		if err != nil {
			return nil, nil, analysis, err
		}
		spawnFn := buildSpawnFunc(fn, pkg, lf)

		rewriteGoSpawns(resumeFn, lowered)

		for _, f := range []*mir.Func{allocFn, resumeFn, spawnFn} {
			if err := mir.Verify(f); err != nil {
				return nil, nil, analysis, fmt.Errorf("mir/coro: verify %s: %w\n%s", f.Name, err, f.Format())
			}
		}

		lf.AllocFunc = allocFn
		lf.ResumeFunc = resumeFn
		lf.SpawnFunc = spawnFn

		// Keep original function for any direct non-async reference (cross-package
		// calls or interface vtables!). Spawned-only functions keep their body;
		// MaySuspend functions emit a thin synchronous bridge F -> F$alloc +
		// __llgo2_coro_run_sync(F$resume, frame) -> frame.result.
		if !analysis.IsAsync(fn.Name) {
			rewriteGoSpawns(fn, lowered)
			out = append(out, fn)
		} else {
			syncFn := buildSyncWrapperFunc(fn, pkg, lf)
			if err := mir.Verify(syncFn); err != nil {
				return nil, nil, analysis, fmt.Errorf("mir/coro: verify sync wrapper %s: %w\n%s", syncFn.Name, err, syncFn.Format())
			}
			out = append(out, syncFn)
		}
		out = append(out, allocFn, resumeFn, spawnFn)
	}

	return out, lowered, analysis, nil
}

// rewriteGoSpawns converts `OpGoSpawn(callee, args..., mem)` into a direct
// `OpCall(callee$spawn, args..., mem)` call.
func rewriteGoSpawns(fn *mir.Func, lowered map[string]*LoweredFunc) {
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpGoSpawn {
			continue
		}
		if lf, ok := lowered[v.AuxSym]; ok {
			v.Op = mir.OpCall
			v.AuxSym = lf.SpawnName
		}
	}
}

// buildAllocFunc generates `F$alloc(params...) -> *Frame`:
// allocates the ptrdata-prefix coroutine frame on the GC heap, stores all
// initial parameters, sets state = 0, and returns the frame pointer.
func buildAllocFunc(orig *mir.Func, pkg *hir.Package, lf *LoweredFunc) *mir.Func {
	fl := lf.Layout
	f := mir.NewFunc(lf.AllocName, orig.Target)
	f.Line = orig.Line
	curMem := mir.ValueID(0)

	framePtr := f.Emit(0, mir.OpHeapAlloc, fl.StructTypeID, fl.Size, ".frame", mir.FlagEscapes, 0, curMem)
	curMem = framePtr

	for pi, pt := range lf.ParamTypes {
		pv := f.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, 0)
		if pi < len(fl.ParamFieldIdx) && fl.ParamFieldIdx[pi] >= 0 {
			fptr := f.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ParamFieldIdx[pi]), "", 0, 0, framePtr)
			curMem = f.Emit(0, mir.OpStore, 0, 0, "", 0, 0, fptr, pv, curMem)
		}
	}

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	statePtr := f.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fl.StateFieldIdx), ".state", 0, 0, framePtr)
	zero := f.Emit(0, mir.OpConstInt, int32Tid, 0, "", 0, 0)
	curMem = f.Emit(0, mir.OpStore, 0, 0, "", 0, 0, statePtr, zero, curMem)

	f.SetReturn(0, framePtr, curMem)
	return f
}

// buildSpawnFunc generates `F$spawn(params...)`:
// calls `frame = F$alloc(params...)` and enqueues `{@F$resume, frame}` onto the
// stackless scheduler via `__llgo2_coro_spawn`.
func buildSpawnFunc(orig *mir.Func, pkg *hir.Package, lf *LoweredFunc) *mir.Func {
	fl := lf.Layout
	f := mir.NewFunc(lf.SpawnName, orig.Target)
	f.Line = orig.Line
	curMem := mir.ValueID(0)

	allocArgs := make([]mir.ValueID, 0, len(lf.ParamTypes)+1)
	for pi, pt := range lf.ParamTypes {
		pv := f.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, 0)
		allocArgs = append(allocArgs, pv)
	}
	allocArgs = append(allocArgs, curMem)
	framePtr := f.Emit(0, mir.OpCall, fl.PtrTypeID, 0, lf.AllocName, 0, 0, allocArgs...)
	curMem = framePtr

	// Pass resume function symbol via AuxSym on OpMakeClosure (zero-env code ptr)
	// or directly via OpForeignCall("__llgo2_coro_spawn", resumeClosure, framePtr, mem).
	nilEnv := f.Emit(0, mir.OpConstNil, 0, 0, "", 0, 0)
	resumeRef := f.Emit(0, mir.OpMakeClosure, 0, 0, lf.ResumeName, 0, 0, nilEnv)
	curMem = f.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_coro_spawn", mir.FlagNonBlocking, 0, resumeRef, framePtr, curMem)

	f.SetReturn(0, mir.NoValue, curMem)
	return f
}

// buildSyncWrapperFunc generates a synchronous entry point under the original
// Go symbol name `F(params...) Result` so cross-package callers and interface
// vtables can invoke an async-lowered function seamlessly via
// `frame := F$alloc(params...); __llgo2_coro_run_sync(F$resume, frame); return frame.result`.
func buildSyncWrapperFunc(orig *mir.Func, pkg *hir.Package, lf *LoweredFunc) *mir.Func {
	fl := lf.Layout
	f := mir.NewFunc(lf.OrigName, orig.Target)
	f.Line = orig.Line
	curMem := mir.ValueID(0)

	allocArgs := make([]mir.ValueID, 0, len(lf.ParamTypes)+1)
	for pi, pt := range lf.ParamTypes {
		pv := f.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, 0)
		allocArgs = append(allocArgs, pv)
	}
	allocArgs = append(allocArgs, curMem)
	framePtr := f.Emit(0, mir.OpCall, fl.PtrTypeID, 0, lf.AllocName, 0, 0, allocArgs...)
	curMem = framePtr

	nilEnv := f.Emit(0, mir.OpConstNil, 0, 0, "", 0, 0)
	resumeRef := f.Emit(0, mir.OpMakeClosure, 0, 0, lf.ResumeName, 0, 0, nilEnv)
	curMem = f.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_coro_run_sync", mir.FlagNonBlocking, 0, resumeRef, framePtr, curMem)

	if fl.ResultFieldIdx >= 0 && lf.ResultType != 0 {
		resPtr := f.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ResultFieldIdx), ".result", 0, 0, framePtr)
		resVal := f.Emit(0, mir.OpLoad, lf.ResultType, 0, "", 0, 0, resPtr, curMem)
		f.SetReturn(0, resVal, curMem)
		return f
	}
	f.SetReturn(0, mir.NoValue, curMem)
	return f
}

type pendingResumePhi struct {
	origVid mir.ValueID
	newVid  mir.ValueID
	origBlk mir.BlockID
}

// buildResumeFunc generates `F$resume(frame *Frame) -> int32`:
// a pure flat-arena MIR state machine with zero dependency on LLVM coro-split.
func buildResumeFunc(
	orig *mir.Func,
	pkg *hir.Package,
	lf *LoweredFunc,
	analysis *Analysis,
	lowered map[string]*LoweredFunc,
) (*mir.Func, error) {
	fl := lf.Layout
	rf := mir.NewFunc(lf.ResumeName, orig.Target)
	rf.Line = orig.Line
	rf.IsCoroResume = true

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	boolTid := ensureBasicType(pkg, hir.TypeBool, 1, 1)
	entryMem := mir.ValueID(0)

	// Entry block b0: bind frame param and materialize dominating field addresses
	// for state, result (if non-void), and every promoted local slot & spill slot.
	frameParam := rf.Emit(0, mir.OpParam, fl.PtrTypeID, 0, ".frame", 0, 0)
	statePtr := rf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fl.StateFieldIdx), ".state", 0, 0, frameParam)
	curState := rf.Emit(0, mir.OpLoad, int32Tid, 0, "", 0, 0, statePtr, entryMem)

	var resultPtr mir.ValueID = mir.NoValue
	if fl.ResultFieldIdx >= 0 {
		resultPtr = rf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fl.ResultFieldIdx), ".result", 0, 0, frameParam)
	}

	allocAddr := make(map[mir.ValueID]mir.ValueID, len(fl.AllocSlotField))
	for origAlloc, fidx := range fl.AllocSlotField {
		allocAddr[origAlloc] = rf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, 0, frameParam)
	}
	paramAddr := make(map[int]mir.ValueID, len(fl.ParamFieldIdx))
	for pi, fidx := range fl.ParamFieldIdx {
		if fidx >= 0 {
			paramAddr[pi] = rf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, 0, frameParam)
		}
	}
	spillAddr := make(map[mir.ValueID]mir.ValueID, len(fl.SpillField))
	for origVal, fidx := range fl.SpillField {
		spillAddr[origVal] = rf.Emit(0, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, 0, frameParam)
	}

	// Pre-allocate entry blocks for each original CFG block.
	origEntry := make([]mir.BlockID, len(orig.Blocks))
	origExit := make([]mir.BlockID, len(orig.Blocks))
	for bi := range orig.Blocks {
		nb := rf.NewBlock("coro." + orig.Blocks[bi].Label)
		origEntry[bi] = nb
		origExit[bi] = nb
	}

	// Track resume target blocks indexed by state id (state 1..K).
	var resumeTargets []mir.BlockID

	valMap := make([]mir.ValueID, len(orig.Values))
	for i := range valMap {
		valMap[i] = mir.NoValue
	}
	for origAlloc, addrVid := range allocAddr {
		valMap[origAlloc] = addrVid
	}

	// Track which values were emitted in the current non-split segment so we know
	// when a value crosses a suspend boundary and must be reloaded from its spill slot.
	segID := 0
	valSeg := make([]int, len(orig.Values))
	for i := range valSeg {
		valSeg[i] = -1
	}

	resolveVal := func(curBlk mir.BlockID, curMem mir.ValueID, origVid mir.ValueID) (mir.ValueID, mir.ValueID) {
		if origVid == mir.NoValue || int(origVid) >= len(orig.Values) {
			return mir.NoValue, curMem
		}
		if addr, ok := allocAddr[origVid]; ok {
			return addr, curMem
		}
		ov := &orig.Values[origVid]
		// Re-materialize pure constants, link-time global addresses, and frame-saved
		// parameters (needed when an escaping/captured parameter is stored into an
		// OpHeapAlloc box inside $resume).
		switch ov.Op {
		case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString, mir.OpConstNil, mir.OpGlobalAddr:
			c := rf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
			return c, curMem
		case mir.OpParam:
			if pAddr, ok := paramAddr[int(ov.AuxInt)]; ok {
				ld := rf.Emit(curBlk, mir.OpLoad, ov.Type, 0, "", 0, ov.Line, pAddr, curMem)
				return ld, curMem
			}
		}
		// If value has a spill slot and wasn't defined in this post-suspend segment, reload it!
		if sAddr, hasSpill := spillAddr[origVid]; hasSpill && valSeg[origVid] != segID {
			spillTy := fl.Fields[fl.SpillField[origVid]].Type
			ld := rf.Emit(curBlk, mir.OpLoad, spillTy, 0, "", 0, ov.Line, sAddr, curMem)
			return ld, curMem
		}
		if valMap[origVid] != mir.NoValue {
			return valMap[origVid], curMem
		}
		return mir.NoValue, curMem
	}

	var pendingPhis []pendingResumePhi
	deadFieldsAtSusp := computeDeadFrameFieldsAtSuspends(orig, fl, collectSuspendSites(orig, analysis))

	emitZeroFrameField := func(blk mir.BlockID, mem mir.ValueID, fidx int32, line uint32) mir.ValueID {
		if fidx < 0 || int(fidx) >= len(fl.Fields) {
			return mem
		}
		ff := fl.Fields[fidx]
		if !ff.HasPointers {
			return mem
		}
		fptr := rf.Emit(blk, mir.OpFieldAddr, fl.StructTypeID, int64(fidx), "", 0, line, frameParam)
		zval := rf.Emit(blk, mir.OpConstNil, ff.Type, 0, "", 0, line)
		return rf.Emit(blk, mir.OpStore, 0, 0, "", 0, line, fptr, zval, mem)
	}
	emitZeroDeadFields := func(blk mir.BlockID, mem mir.ValueID, svid mir.ValueID, line uint32) mir.ValueID {
		for _, fidx := range deadFieldsAtSusp[svid] {
			mem = emitZeroFrameField(blk, mem, fidx, line)
		}
		return mem
	}

	// Lower each original basic block, splitting cleanly at every suspend point.
	for bi := range orig.Blocks {
		ob := &orig.Blocks[bi]
		curBlk := origEntry[bi]
		curMem := entryMem
		segID++

		for _, vid := range ob.Values {
			ov := &orig.Values[vid]

			// Skip entry InitMem, OpAlloc (promoted to frame), OpParam (already stored by $alloc),
			// and entry stores of OpParam into OpAlloc (already done by $alloc!).
			switch ov.Op {
			case mir.OpInitMem, mir.OpAlloc, mir.OpParam:
				continue
			case mir.OpStore:
				args := orig.ValueArgs(vid)
				// Only skip the entry store of OpParam into a promoted OpAlloc slot
				// (already initialized by $alloc). Escaping OpHeapAlloc parameter boxes
				// MUST still be initialized from frame.param_i inside $resume!
				if len(args) >= 2 && int(args[1]) < len(orig.Values) && orig.Values[args[1]].Op == mir.OpParam {
					if _, promoted := fl.AllocSlotField[args[0]]; promoted {
						continue
					}
				}
			case mir.OpPhi:
				if (ov.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				// Reserve value phi; incoming edges wired after all blocks are lowered.
				phiVid := rf.Emit(curBlk, mir.OpPhi, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line)
				valMap[vid] = phiVid
				valSeg[vid] = segID
				pendingPhis = append(pendingPhis, pendingResumePhi{origVid: vid, newVid: phiVid, origBlk: ob.ID})
				if sAddr, hasSpill := spillAddr[vid]; hasSpill {
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, sAddr, phiVid, curMem)
				}
				continue
			}

			// Handle suspend points: split block into before -> retry -> (after | suspend).
			if isSuspendOp(ov, analysis) {
				stateIdx := int64(len(resumeTargets) + 1)
				args := orig.ValueArgs(vid)

				switch ov.Op {
				case mir.OpChanSend:
					chVal, cm := resolveVal(curBlk, curMem, args[0])
					curMem = cm
					sendVal, cm2 := resolveVal(curBlk, curMem, args[1])
					curMem = cm2

					chPtr := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChField[vid]), "", 0, ov.Line, frameParam)
					valPtr := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendValFld[vid]), "", 0, ov.Line, frameParam)
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, chPtr, chVal, curMem)
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, valPtr, sendVal, curMem)
					curMem = emitZeroDeadFields(curBlk, curMem, vid, ov.Line)
					stConst := rf.Emit(curBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, ov.Line)
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, statePtr, stConst, curMem)

					retryBlk := rf.NewBlock(fmt.Sprintf("coro.send.try.%d", stateIdx))
					suspBlk := rf.NewBlock(fmt.Sprintf("coro.send.susp.%d", stateIdx))
					afterBlk := rf.NewBlock(fmt.Sprintf("coro.send.ok.%d", stateIdx))
					rf.SetJump(curBlk, retryBlk)
					resumeTargets = append(resumeTargets, retryBlk)

					// Retry block: try non-blocking send; on false, suspend!
					rMem := entryMem
					rChPtr := rf.Emit(retryBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChField[vid]), "", 0, ov.Line, frameParam)
					rCh := rf.Emit(retryBlk, mir.OpLoad, orig.Values[args[0]].Type, 0, "", 0, ov.Line, rChPtr, rMem)
					rValPtr := rf.Emit(retryBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendValFld[vid]), "", 0, ov.Line, frameParam)
					okVal := rf.Emit(retryBlk, mir.OpChanTrySend, boolTid, ov.AuxInt, "", 0, ov.Line, rCh, rValPtr, rMem)
					rf.SetBranch(retryBlk, okVal, afterBlk, suspBlk)

					// Suspend block: return StatusSuspended (1).
					sRet := rf.Emit(suspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, ov.Line)
					rf.SetReturn(suspBlk, sRet, entryMem)

					curBlk = afterBlk
					curMem = entryMem
					curMem = emitZeroFrameField(curBlk, curMem, fl.SuspendChField[vid], ov.Line)
					curMem = emitZeroFrameField(curBlk, curMem, fl.SuspendValFld[vid], ov.Line)
					segID++
					continue

				case mir.OpChanRecv:
					chVal, cm := resolveVal(curBlk, curMem, args[0])
					curMem = cm

					chPtr := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChField[vid]), "", 0, ov.Line, frameParam)
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, chPtr, chVal, curMem)
					curMem = emitZeroDeadFields(curBlk, curMem, vid, ov.Line)
					stConst := rf.Emit(curBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, ov.Line)
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, statePtr, stConst, curMem)

					retryBlk := rf.NewBlock(fmt.Sprintf("coro.recv.try.%d", stateIdx))
					suspBlk := rf.NewBlock(fmt.Sprintf("coro.recv.susp.%d", stateIdx))
					afterBlk := rf.NewBlock(fmt.Sprintf("coro.recv.ok.%d", stateIdx))
					rf.SetJump(curBlk, retryBlk)
					resumeTargets = append(resumeTargets, retryBlk)

					// Retry block: try non-blocking recv into frame scratch slots.
					rMem := entryMem
					rChPtr := rf.Emit(retryBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChField[vid]), "", 0, ov.Line, frameParam)
					rCh := rf.Emit(retryBlk, mir.OpLoad, orig.Values[args[0]].Type, 0, "", 0, ov.Line, rChPtr, rMem)
					rValPtr := rf.Emit(retryBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendValFld[vid]), "", 0, ov.Line, frameParam)
					rOkPtr := rf.Emit(retryBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendOkFld[vid]), "", 0, ov.Line, frameParam)
					doneVal := rf.Emit(retryBlk, mir.OpChanTryRecv, boolTid, ov.AuxInt, "", 0, ov.Line, rCh, rValPtr, rOkPtr, rMem)
					rf.SetBranch(retryBlk, doneVal, afterBlk, suspBlk)

					// Suspend block: return StatusSuspended (1).
					sRet := rf.Emit(suspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, ov.Line)
					rf.SetReturn(suspBlk, sRet, entryMem)

					// After block: materialize received value (or (val, ok) tuple).
					curBlk = afterBlk
					curMem = entryMem
					segID++
					aValPtr := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendValFld[vid]), "", 0, ov.Line, frameParam)
					var resVal mir.ValueID
					if ov.AuxSym == "ok" && int(ov.Type) < len(pkg.Types) && len(pkg.Types[ov.Type].Fields) >= 2 {
						elemTid := pkg.Types[ov.Type].Fields[0].Type
						vLd := rf.Emit(curBlk, mir.OpLoad, elemTid, 0, "", 0, ov.Line, aValPtr, curMem)
						aOkPtr := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendOkFld[vid]), "", 0, ov.Line, frameParam)
						okLd := rf.Emit(curBlk, mir.OpLoad, boolTid, 0, "", 0, ov.Line, aOkPtr, curMem)
						resVal = rf.Emit(curBlk, mir.OpPackTuple, ov.Type, 0, "", 0, ov.Line, vLd, okLd)
					} else {
						resVal = rf.Emit(curBlk, mir.OpLoad, ov.Type, 0, "", 0, ov.Line, aValPtr, curMem)
					}
					curMem = emitZeroFrameField(curBlk, curMem, fl.SuspendChField[vid], ov.Line)
					curMem = emitZeroFrameField(curBlk, curMem, fl.SuspendValFld[vid], ov.Line)
					valMap[vid] = resVal
					valSeg[vid] = segID
					if sAddr, hasSpill := spillAddr[vid]; hasSpill {
						curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, sAddr, resVal, curMem)
					}
					continue

				case mir.OpCoroSuspend:
					curMem = emitZeroDeadFields(curBlk, curMem, vid, ov.Line)
					stConst := rf.Emit(curBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, ov.Line)
					curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, statePtr, stConst, curMem)
					curMem = rf.Emit(curBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_select_park", mir.FlagNonBlocking, ov.Line, curMem)
					sRet := rf.Emit(curBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, ov.Line)
					rf.SetReturn(curBlk, sRet, curMem)

					afterBlk := rf.NewBlock(fmt.Sprintf("coro.resume.%d", stateIdx))
					resumeTargets = append(resumeTargets, afterBlk)
					curBlk = afterBlk
					curMem = entryMem
					segID++
					continue

				case mir.OpPreemptCheck:
					// Cooperative loop preemption with zero-allocation fast path:
					// Only yield & suspend if __llgo2_preempt_flag != 0!
					flagPtr := rf.Emit(curBlk, mir.OpGlobalAddr, int32Tid, 0, "__llgo2_preempt_flag", 0, ov.Line)
					flagVal := rf.Emit(curBlk, mir.OpLoad, int32Tid, 0, "", 0, ov.Line, flagPtr, curMem)
					zero32 := rf.Emit(curBlk, mir.OpConstInt, int32Tid, 0, "", 0, ov.Line)
					needYield := rf.Emit(curBlk, mir.OpCmpNeq, boolTid, 0, "", 0, ov.Line, flagVal, zero32)

					yieldBlk := rf.NewBlock(fmt.Sprintf("coro.preempt.%d", stateIdx))
					afterBlk := rf.NewBlock(fmt.Sprintf("coro.preempt.cont.%d", stateIdx))
					rf.SetBranch(curBlk, needYield, yieldBlk, afterBlk)
					resumeTargets = append(resumeTargets, afterBlk)

					// Slow path: save state, clear dead frame slots, reset/requeue self, return StatusSuspended (1).
					yMem := entryMem
					yMem = emitZeroDeadFields(yieldBlk, yMem, vid, ov.Line)
					stConst := rf.Emit(yieldBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, ov.Line)
					yMem = rf.Emit(yieldBlk, mir.OpStore, 0, 0, "", 0, ov.Line, statePtr, stConst, yMem)
					yMem = rf.Emit(yieldBlk, mir.OpForeignCall, 0, 0, "__llgo2_yield", mir.FlagNonBlocking, ov.Line, yMem)
					yMem = rf.Emit(yieldBlk, mir.OpForeignCall, 0, 0, "__llgo2_coro_requeue_self", mir.FlagNonBlocking, ov.Line, yMem)
					sRet := rf.Emit(yieldBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, ov.Line)
					rf.SetReturn(yieldBlk, sRet, yMem)

					curBlk = afterBlk
					curMem = entryMem
					segID++
					continue

				case mir.OpCall:
					// Async callee invocation: allocate child frame, drive child$resume until Done (0).
					calleeLF := lowered[ov.AuxSym]
					if calleeLF != nil {
						nData := len(args) - 1 // exclude trailing mem
						cargs := make([]mir.ValueID, 0, nData+1)
						for k := 0; k < nData; k++ {
							av, cm := resolveVal(curBlk, curMem, args[k])
							curMem = cm
							cargs = append(cargs, av)
						}
						cargs = append(cargs, curMem)
						childPtr := rf.Emit(curBlk, mir.OpCall, calleeLF.Layout.PtrTypeID, 0, calleeLF.AllocName, 0, ov.Line, cargs...)
						curMem = childPtr

						cSlot := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChild[vid]), "", 0, ov.Line, frameParam)
						curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, cSlot, childPtr, curMem)
						curMem = emitZeroDeadFields(curBlk, curMem, vid, ov.Line)
						stConst := rf.Emit(curBlk, mir.OpConstInt, int32Tid, stateIdx, "", 0, ov.Line)
						curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, statePtr, stConst, curMem)

						retryBlk := rf.NewBlock(fmt.Sprintf("coro.await.try.%d", stateIdx))
						suspBlk := rf.NewBlock(fmt.Sprintf("coro.await.susp.%d", stateIdx))
						afterBlk := rf.NewBlock(fmt.Sprintf("coro.await.ok.%d", stateIdx))
						rf.SetJump(curBlk, retryBlk)
						resumeTargets = append(resumeTargets, retryBlk)

						// Retry block: call child$resume(childFrame).
						rMem := entryMem
						rSlot := rf.Emit(retryBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChild[vid]), "", 0, ov.Line, frameParam)
						rChild := rf.Emit(retryBlk, mir.OpLoad, calleeLF.Layout.PtrTypeID, 0, "", 0, ov.Line, rSlot, rMem)
						st := rf.Emit(retryBlk, mir.OpCall, int32Tid, 0, calleeLF.ResumeName, 0, ov.Line, rChild, rMem)
						zero32 := rf.Emit(retryBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, ov.Line)
						isDone := rf.Emit(retryBlk, mir.OpCmpEq, boolTid, 0, "", 0, ov.Line, st, zero32)
						rf.SetBranch(retryBlk, isDone, afterBlk, suspBlk)

						sRet := rf.Emit(suspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, ov.Line)
						rf.SetReturn(suspBlk, sRet, entryMem)

						// After block: extract child return value from childFrame.result if non-void,
						// then clear sp_child so the parent frame never pins finished child frames.
						curBlk = afterBlk
						curMem = entryMem
						segID++
						if calleeLF.Layout.ResultFieldIdx >= 0 && ov.Type != 0 {
							aSlot := rf.Emit(curBlk, mir.OpFieldAddr, fl.StructTypeID, int64(fl.SuspendChild[vid]), "", 0, ov.Line, frameParam)
							aChild := rf.Emit(curBlk, mir.OpLoad, calleeLF.Layout.PtrTypeID, 0, "", 0, ov.Line, aSlot, curMem)
							resFieldPtr := rf.Emit(curBlk, mir.OpFieldAddr, calleeLF.Layout.StructTypeID, int64(calleeLF.Layout.ResultFieldIdx), "", 0, ov.Line, aChild)
							resVal := rf.Emit(curBlk, mir.OpLoad, ov.Type, 0, "", 0, ov.Line, resFieldPtr, curMem)
							valMap[vid] = resVal
							valSeg[vid] = segID
							if sAddr, hasSpill := spillAddr[vid]; hasSpill {
								curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, sAddr, resVal, curMem)
							}
						}
						curMem = emitZeroFrameField(curBlk, curMem, fl.SuspendChild[vid], ov.Line)
						continue
					}
				}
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

			nvid := rf.Emit(curBlk, ov.Op, ov.Type, ov.AuxInt, ov.AuxSym, ov.Flags, ov.Line, newArgs...)
			if ov.Op.ProducesMem() {
				curMem = nvid
			}
			valMap[vid] = nvid
			valSeg[vid] = segID

			if sAddr, hasSpill := spillAddr[vid]; hasSpill {
				curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, ov.Line, sAddr, nvid, curMem)
			}
		}

		// Record exit block for predecessor/phi mapping.
		origExit[bi] = curBlk

		// Lower original block terminator.
		switch ob.Term {
		case mir.TermJump:
			rf.SetJump(curBlk, origEntry[ob.Succs[0]])
		case mir.TermBranch:
			cv, cm := resolveVal(curBlk, curMem, ob.Cond)
			curMem = cm
			rf.SetBranch(curBlk, cv, origEntry[ob.Succs[0]], origEntry[ob.Succs[1]])
		case mir.TermSwitch:
			sv, cm := resolveVal(curBlk, curMem, ob.Cond)
			curMem = cm
			tgts := make([]mir.BlockID, len(ob.SwitchTargets))
			for k, t := range ob.SwitchTargets {
				tgts[k] = origEntry[t]
			}
			rf.SetSwitch(curBlk, sv, origEntry[ob.Succs[0]], ob.SwitchKeys, tgts)
		case mir.TermReturn:
			if ob.RetVal != mir.NoValue && resultPtr != mir.NoValue {
				rv, cm := resolveVal(curBlk, curMem, ob.RetVal)
				curMem = cm
				curMem = rf.Emit(curBlk, mir.OpStore, 0, 0, "", 0, 0, resultPtr, rv, curMem)
			}
			doneVal := rf.Emit(curBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
			rf.SetReturn(curBlk, doneVal, curMem)
		case mir.TermUnreachable:
			rf.Blocks[curBlk].Term = mir.TermUnreachable
		}
	}

	// Build entry state-dispatch chain from b0 -> origEntry[0] | resumeTargets[0..K-1].
	if len(resumeTargets) == 0 {
		rf.SetJump(0, origEntry[0])
	} else {
		curDisp := mir.BlockID(0)
		// State 0 -> origEntry[0]
		for k := 0; k <= len(resumeTargets); k++ {
			var targetBlk mir.BlockID
			if k == 0 {
				targetBlk = origEntry[0]
			} else {
				targetBlk = resumeTargets[k-1]
			}
			var nextDisp mir.BlockID
			if k == len(resumeTargets) {
				nextDisp = rf.NewBlock("coro.dispatch.done")
				doneVal := rf.Emit(nextDisp, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
				rf.SetReturn(nextDisp, doneVal, entryMem)
			} else {
				nextDisp = rf.NewBlock(fmt.Sprintf("coro.dispatch.%d", k+1))
			}
			kConst := rf.Emit(curDisp, mir.OpConstInt, int32Tid, int64(k), "", 0, 0)
			eq := rf.Emit(curDisp, mir.OpCmpEq, boolTid, 0, "", 0, 0, curState, kConst)
			rf.SetBranch(curDisp, eq, targetBlk, nextDisp)
			curDisp = nextDisp
		}
	}

	// Wire pending non-memory OpPhi incoming arguments matching exact predecessor order.
	for _, pp := range pendingPhis {
		origPhiArgs := orig.ValueArgs(pp.origVid)
		origPreds := orig.Blocks[pp.origBlk].Preds
		newBlk := &rf.Blocks[rf.Values[pp.newVid].Block]
		argOff := uint32(len(rf.Args))
		for _, newPred := range newBlk.Preds {
			// Match newPred back to original predecessor index.
			var matched mir.ValueID = mir.NoValue
			for pi, op := range origPreds {
				if origExit[op] == newPred && pi < len(origPhiArgs) {
					matched = valMap[origPhiArgs[pi]]
					break
				}
			}
			if matched == mir.NoValue && len(origPhiArgs) > 0 {
				matched = valMap[origPhiArgs[0]]
			}
			rf.Args = append(rf.Args, matched)
		}
		rf.Values[pp.newVid].ArgOff = argOff
		rf.Values[pp.newVid].ArgLen = uint16(len(newBlk.Preds))
	}

	return rf, nil
}
