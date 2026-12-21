package coro

import (
	"fmt"
	"sort"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// LowerCrossPkgCoroBridge materializes an available_externally F$coro(tls, frame, args...) -> R
// fast-path body for a tiny cross-package tail-suspend passthrough (e.g. sync.(*Mutex).Lock)
// without mutating pkg.Types (caller passes rawPtrTid in unit.Types space or candidate pkg).
func LowerCrossPkgCoroBridge(
	orig *mir.Func,
	pkg *hir.Package,
	paramTypes []hir.TypeID,
	resultType hir.TypeID,
	rawPtrTid hir.TypeID,
	ext *ExternalMaySuspend,
) (*mir.Func, bool) {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Blocks) > 16 || len(orig.Values) > 96 {
		return nil, false
	}
	if ext == nil || !ext.WholeProgram {
		return nil, false
	}
	// Reject loops (keep bridge strictly acyclic and tiny for inline profitability).
	for bi := range orig.Blocks {
		for _, succ := range orig.Blocks[bi].Succs {
			if int(succ) <= bi {
				return nil, false
			}
		}
	}
	var sites []mir.ValueID
	for i := range orig.Values {
		v := &orig.Values[i]
		switch v.Op {
		case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover, mir.OpGoSpawn,
			mir.OpChanSend, mir.OpChanRecv, mir.OpChanSelect, mir.OpPreemptCheck,
			mir.OpCoroSuspend, mir.OpIfaceInvoke, mir.OpCallClosure:
			return nil, false
		case mir.OpCall:
			if v.AuxSym != "" && v.AuxSym != orig.Name {
				isLeaf := IsLeafSuspendSym(v.AuxSym)
				isExtMS := ext.Funcs[v.AuxSym]
				if (isLeaf || isExtMS) && !ext.DirectCoroSyms[v.AuxSym] {
					return nil, false
				}
				if (isLeaf || isExtMS) && !IsNeverSuspendSym(v.AuxSym) {
					sites = append(sites, mir.ValueID(i))
				}
			}
		case mir.OpForeignCall:
			if IsLeafSuspendSym(v.AuxSym) {
				return nil, false
			}
		}
	}
	isSkipLower := func(sym string) bool {
		return isSkipLowerSym(sym) || (ext != nil && ext.NoSuspendWrappers[sym])
	}
	if len(sites) > 0 && !isTailSuspendPassthrough(orig, pkg, sites, resultType, isSkipLower) {
		return nil, false
	}
	return cloneAsCoroBridge(orig, paramTypes, rawPtrTid, ext.DirectCoroSyms, nil)
}

// cloneAsCoroBridge clones orig directly into `F$coro(tls, frame, args...) -> R`,
// rewriting direct calls to symbols in directCoroSet to `$coro` tail-passing calls.
func cloneAsCoroBridge(
	orig *mir.Func,
	paramTypes []hir.TypeID,
	rawPtrTid hir.TypeID,
	directCoroSet map[string]bool,
	onDirectCoroCall func(sym string),
) (*mir.Func, bool) {
	bodyName := orig.Name + "$coro"
	bf := mir.NewFunc(bodyName, orig.Target)
	bf.Line = orig.Line
	bf.NoInline = orig.NoInline
	bf.TargetFeatures = orig.TargetFeatures
	bf.IsCoro = true
	for bi := 1; bi < len(orig.Blocks); bi++ {
		bf.NewBlock(orig.Blocks[bi].Label)
	}
	tlsP := bf.Emit(0, mir.OpParam, rawPtrTid, 0, ".tls", 0, orig.Line)
	_ = bf.Emit(0, mir.OpParam, rawPtrTid, 1, ".frame", 0, orig.Line)
	pMap := make(map[int]mir.ValueID, len(paramTypes))
	for pi, pt := range paramTypes {
		pMap[pi] = bf.Emit(0, mir.OpParam, pt, int64(pi+2), fmt.Sprintf("p%d", pi), 0, orig.Line)
	}
	vMap := make([]mir.ValueID, len(orig.Values))
	for i := range vMap {
		vMap[i] = mir.NoValue
	}
	type pendingPhi struct {
		origID mir.ValueID
		newID  mir.ValueID
	}
	var phis []pendingPhi
	for bi := range orig.Blocks {
		blk := mir.BlockID(bi)
		ob := &orig.Blocks[bi]
		for _, vid := range ob.Values {
			v := &orig.Values[vid]
			switch v.Op {
			case mir.OpInitMem:
				vMap[vid] = 0
			case mir.OpParam:
				pid, ok := pMap[int(v.AuxInt)]
				if !ok {
					return nil, false
				}
				vMap[vid] = pid
			case mir.OpPhi:
				oargs := orig.ValueArgs(vid)
				placeholder := make([]mir.ValueID, len(oargs))
				nv := bf.Emit(blk, mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, placeholder...)
				vMap[vid] = nv
				phis = append(phis, pendingPhi{origID: vid, newID: nv})
			default:
				oargs := orig.ValueArgs(vid)
				if v.Op == mir.OpCall && v.AuxSym != "" && v.AuxSym != orig.Name && directCoroSet[v.AuxSym] {
					if onDirectCoroCall != nil {
						onDirectCoroCall(v.AuxSym)
					}
					nd := len(oargs)
					var memArg mir.ValueID
					if v.Op.RequiresMem() && nd > 0 {
						nd--
						memArg = vMap[oargs[nd]]
					}
					cArgs := make([]mir.ValueID, 0, 2+nd+1)
					cArgs = append(cArgs, tlsP, bf.Emit(blk, mir.OpConstNil, rawPtrTid, 0, "", 0, 0))
					for k := 0; k < nd; k++ {
						cArgs = append(cArgs, vMap[oargs[k]])
					}
					if v.Op.RequiresMem() {
						cArgs = append(cArgs, memArg)
					}
					vMap[vid] = bf.Emit(blk, mir.OpCall, v.Type, v.AuxInt, v.AuxSym+"$coro", v.Flags, v.Line, cArgs...)
				} else {
					nargs := make([]mir.ValueID, len(oargs))
					for k, a := range oargs {
						nargs[k] = vMap[a]
					}
					vMap[vid] = bf.Emit(blk, v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, nargs...)
				}
			}
		}
		switch ob.Term {
		case mir.TermJump:
			bf.SetJump(blk, ob.Succs[0])
		case mir.TermBranch:
			bf.SetBranch(blk, vMap[ob.Cond], ob.Succs[0], ob.Succs[1])
		case mir.TermSwitch:
			bf.SetSwitch(blk, vMap[ob.Cond], ob.Succs[0], ob.SwitchKeys, ob.SwitchTargets)
		case mir.TermReturn:
			rv := mir.NoValue
			if ob.RetVal != mir.NoValue {
				rv = vMap[ob.RetVal]
			}
			rm := mir.NoValue
			if ob.TermMem != mir.NoValue {
				rm = vMap[ob.TermMem]
			}
			bf.SetReturn(blk, rv, rm)
		case mir.TermUnreachable:
			bf.Blocks[blk].Term = mir.TermUnreachable
		default:
			return nil, false
		}
	}
	for _, pp := range phis {
		oargs := orig.ValueArgs(pp.origID)
		pv := &bf.Values[pp.newID]
		for k, a := range oargs {
			bf.Args[pv.ArgOff+uint32(k)] = vMap[a]
		}
	}
	if err := mir.Verify(bf); err != nil {
		return nil, false
	}
	return bf, true
}

// buildCoroBridge synthesizes a tiny tail-call F$coro(tls, frame, args...) -> R
// bridge for a DirectCoroSyms function that was skipped by tail-call passthrough
// or whose MIR suspend sites were DCE'd, with zero TLS get_susp overhead.
func buildCoroBridge(
	orig *mir.Func,
	pkg *hir.Package,
	paramTypes []hir.TypeID,
	resultType hir.TypeID,
	ptrSize int64,
	directCoroSet map[string]bool,
	unitCoroSites map[string][]mir.ValueID,
	calledExtCoros map[string]bool,
) (*NativeCoroFunc, error) {
	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
	hasRet := !isVoidType(pkg, resultType)

	// Clone orig directly into `F$coro(tls, frame, args...) -> R` so coro-to-coro
	// calls into tail-passthrough functions (single-block or multi-block, e.g.
	// slog.(*Logger).Info, sync.(*Mutex).Lock) execute directly with zero extra
	// bridge stack frame and zero redundant TLS lookup (and never double-count
	// runtime.Callers skip frames!).
	if len(orig.Blocks) <= 32 && len(orig.Values) <= 256 {
		var pendingExt []string
		if bf, ok := cloneAsCoroBridge(orig, paramTypes, rawPtrTid, directCoroSet, func(sym string) {
			if unitCoroSites == nil || len(unitCoroSites[sym]) == 0 {
				pendingExt = append(pendingExt, sym)
			}
		}); ok {
			if calledExtCoros != nil {
				for _, sym := range pendingExt {
					calledExtCoros[sym] = true
				}
			}
			return &NativeCoroFunc{
				OrigName:    orig.Name,
				BodyName:    bf.Name,
				ParamTypes:  paramTypes,
				ResultType:  resultType,
				FramePtrTid: rawPtrTid,
				WrapperFunc: orig,
				BodyFunc:    bf,
			}, nil
		}
	}

	bodyName := orig.Name + "$coro"
	bf := mir.NewFunc(bodyName, orig.Target)
	bf.Line = orig.Line
	bf.NoInline = orig.NoInline
	bf.TargetFeatures = orig.TargetFeatures
	bf.IsCoro = true
	mem := mir.ValueID(0)
	_ = bf.Emit(0, mir.OpParam, rawPtrTid, 0, ".tls", 0, orig.Line)
	_ = bf.Emit(0, mir.OpParam, rawPtrTid, 1, ".frame", 0, orig.Line)
	cArgs := make([]mir.ValueID, 0, len(paramTypes)+1)
	for pi, pt := range paramTypes {
		cArgs = append(cArgs, bf.Emit(0, mir.OpParam, pt, int64(pi+2), fmt.Sprintf("p%d", pi), 0, orig.Line))
	}
	cArgs = append(cArgs, mem)
	if hasRet {
		rv := bf.Emit(0, mir.OpCall, resultType, 0, orig.Name, 0, orig.Line, cArgs...)
		bf.SetReturn(0, rv, rv)
	} else {
		mem = bf.Emit(0, mir.OpCall, 0, 0, orig.Name, 0, orig.Line, cArgs...)
		bf.SetReturn(0, mir.NoValue, mem)
	}
	if mir.VerifyEnabled() {
		if err := mir.Verify(bf); err != nil {
			return nil, fmt.Errorf("mir/coro: verify bridge %s: %w", bodyName, err)
		}
	}
	return &NativeCoroFunc{
		OrigName:    orig.Name,
		BodyName:    bodyName,
		ParamTypes:  paramTypes,
		ResultType:  resultType,
		FramePtrTid: rawPtrTid,
		WrapperFunc: orig,
		BodyFunc:    bf,
	}, nil
}

// buildStacklessSpawnTrampolines lowers OpGoSpawn sites (and mainSym if MaySuspend)
// into zero-alloc F$gspawn + stackless F$gentry(argPtr) -> int32 trampolines.
// Unlike stackful mode, F$gentry checks `__llgo2_coro_get_susp() != nil` after
// calling F(...) and returns StatusSuspended (1) if F suspended or StatusDone (0).
func buildStacklessSpawnTrampolines(
	funcs []*mir.Func,
	pkg *hir.Package,
	paramTypesBySym map[string][]hir.TypeID,
	resultTypeBySym map[string]hir.TypeID,
	ptrSize int64,
	mainSym string,
	maySuspend map[string]bool,
) ([]*StackfulTrampoline, error) {
	spawnTargets := make(map[string][]hir.TypeID)
	var targetOrder []string
	var sampleTarget *mir.Func

	for _, fn := range funcs {
		if sampleTarget == nil {
			sampleTarget = fn
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpGoSpawn || v.AuxSym == "" {
				continue
			}
			sym := v.AuxSym
			if _, seen := spawnTargets[sym]; seen {
				continue
			}
			var pTypes []hir.TypeID
			if known, ok := paramTypesBySym[sym]; ok {
				pTypes = known
			} else {
				args := fn.ValueArgs(mir.ValueID(i))
				nData := len(args)
				if nData > 0 {
					nData--
				}
				pTypes = make([]hir.TypeID, nData)
				for k := 0; k < nData; k++ {
					aid := args[k]
					if int(aid) < len(fn.Values) {
						pTypes[k] = fn.Values[aid].Type
					}
				}
			}
			spawnTargets[sym] = pTypes
			targetOrder = append(targetOrder, sym)
		}
	}

	// If mainSym exists in this unit and may suspend (or spawns goroutines),
	// synthesize main.main$gentry so M0 can suspend main and drive the scheduler!
	needMainEntry := false
	if mainSym != "" && sampleTarget != nil {
		for _, fn := range funcs {
			if fn.Name == mainSym {
				if maySuspend[mainSym] || len(targetOrder) > 0 {
					needMainEntry = true
				}
				break
			}
		}
		if needMainEntry {
			if _, seen := spawnTargets[mainSym]; !seen {
				spawnTargets[mainSym] = nil
				targetOrder = append(targetOrder, mainSym)
			}
		}
	}

	if len(targetOrder) == 0 || sampleTarget == nil {
		return nil, nil
	}
	sort.Strings(targetOrder)

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	boolTid := ensureBasicType(pkg, hir.TypeBool, 1, 1)
	unsafePtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)

	tramps := make([]*StackfulTrampoline, 0, len(targetOrder))
	spawnNameBySym := make(map[string]string, len(targetOrder))

	for _, sym := range targetOrder {
		pTypes := spawnTargets[sym]
		rType := resultTypeBySym[sym]

		// For //go:uintptrescapes goroutine targets (e.g. `go consumeUintptrEscapes(..., uintptr(p))`),
		// store uintptr arguments as unsafe.Pointer inside the heap-allocated `.gargs` box
		// so GC scans them even after the spawning caller has returned!
		isUintptrEsc := false
		for i := range pkg.Funcs {
			if pkg.Str(pkg.Funcs[i].Sym) == sym && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
				isUintptrEsc = true
				break
			}
		}
		if !isUintptrEsc {
			for i := range pkg.Externals {
				if pkg.Str(pkg.Externals[i].Sym) == sym && (pkg.Externals[i].Flags&hir.FlagUintptrEscapes) != 0 {
					isUintptrEsc = true
					break
				}
			}
		}
		boxTypes := pTypes
		if isUintptrEsc && len(pTypes) > 0 {
			boxTypes = make([]hir.TypeID, len(pTypes))
			for pi, pt := range pTypes {
				if int(pt) < len(pkg.Types) && pkg.Types[pt].Kind == hir.TypeUintptr {
					boxTypes[pi] = unsafePtrTid
				} else {
					boxTypes[pi] = pt
				}
			}
		}

		spawnName := sym + "$gspawn"
		entryName := sym + "$gentry"
		spawnNameBySym[sym] = spawnName

		directZero := len(pTypes) == 0
		directOnePtr := len(pTypes) == 1 && isDirectPointerParam(pkg, boxTypes[0])

		var boxStructTid, boxPtrTid hir.TypeID
		var boxSize int64
		var paramFieldIdx []int

		if !directZero && !directOnePtr {
			boxStructTid, boxPtrTid, boxSize, paramFieldIdx = buildStackfulArgBoxType(pkg, sym, boxTypes, ptrSize)
		} else if directOnePtr {
			boxPtrTid = boxTypes[0]
		} else {
			boxPtrTid = unsafePtrTid
		}

		// Build F$gspawn(p0, p1, ...):
		sf := mir.NewFunc(spawnName, sampleTarget.Target)
		curMem := mir.ValueID(0)
		var argPtr mir.ValueID
		switch {
		case directZero:
			argPtr = sf.Emit(0, mir.OpConstNil, unsafePtrTid, 0, "", 0, 0)
		case directOnePtr:
			pv := sf.Emit(0, mir.OpParam, pTypes[0], 0, "p0", 0, 0)
			if boxTypes[0] != pTypes[0] {
				argPtr = sf.Emit(0, mir.OpConvert, boxTypes[0], 0, "", 0, 0, pv)
			} else {
				argPtr = pv
			}
		default:
			boxPtr := sf.Emit(0, mir.OpHeapAlloc, boxStructTid, boxSize, ".gargs", mir.FlagEscapes, 0, curMem)
			curMem = boxPtr
			for pi, pt := range pTypes {
				pv := sf.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, 0)
				if boxTypes[pi] != pt {
					pv = sf.Emit(0, mir.OpConvert, boxTypes[pi], 0, "", 0, 0, pv)
				}
				fptr := sf.Emit(0, mir.OpFieldAddr, boxStructTid, int64(paramFieldIdx[pi]), "", 0, 0, boxPtr)
				curMem = sf.Emit(0, mir.OpStore, 0, 0, "", 0, 0, fptr, pv, curMem)
			}
			argPtr = boxPtr
		}
		nilEnv := sf.Emit(0, mir.OpConstNil, 0, 0, "", 0, 0)
		entryRef := sf.Emit(0, mir.OpMakeClosure, 0, 0, entryName, 0, 0, nilEnv)
		curMem = sf.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_g_spawn", mir.FlagNonBlocking, 0, entryRef, argPtr, curMem)
		sf.SetReturn(0, mir.NoValue, curMem)
		if mir.VerifyEnabled() {
			if err := mir.Verify(sf); err != nil {
				return nil, fmt.Errorf("mir/coro: verify stackless spawn %s: %w\n%s", spawnName, err, sf.Format())
			}
		}

		// Build stackless F$gentry(argPtr) -> int32:
		// Calls F(args...) and returns StatusSuspended (1) iff __llgo2_coro_get_susp() != nil!
		ef := mir.NewFunc(entryName, sampleTarget.Target)
		eMem := mir.ValueID(0)
		eArg := ef.Emit(0, mir.OpParam, boxPtrTid, 0, "arg", 0, 0)
		callArgs := make([]mir.ValueID, 0, len(pTypes)+1)
		switch {
		case directZero:
		case directOnePtr:
			av := eArg
			if boxTypes[0] != pTypes[0] {
				av = ef.Emit(0, mir.OpConvert, pTypes[0], 0, "", 0, 0, av)
			}
			callArgs = append(callArgs, av)
		default:
			for pi, pt := range pTypes {
				fptr := ef.Emit(0, mir.OpFieldAddr, boxStructTid, int64(paramFieldIdx[pi]), "", 0, 0, eArg)
				lv := ef.Emit(0, mir.OpLoad, boxTypes[pi], 0, "", 0, 0, fptr, eMem)
				if boxTypes[pi] != pt {
					lv = ef.Emit(0, mir.OpConvert, pt, 0, "", 0, 0, lv)
				}
				callArgs = append(callArgs, lv)
			}
		}
		callArgs = append(callArgs, eMem)
		eMem = ef.Emit(0, mir.OpCall, rType, 0, sym, 0, 0, callArgs...)
		susp := ef.Emit(0, mir.OpForeignCall, unsafePtrTid, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 0, eMem)
		eMem = susp
		nilP := ef.Emit(0, mir.OpConstNil, unsafePtrTid, 0, "", 0, 0)
		isSusp := ef.Emit(0, mir.OpCmpNeq, boolTid, 0, "", 0, 0, susp, nilP)
		doneBlk := ef.NewBlock("gentry.done")
		suspBlk := ef.NewBlock("gentry.susp")
		ef.SetBranch(0, isSusp, suspBlk, doneBlk)
		zero32 := ef.Emit(doneBlk, mir.OpConstInt, int32Tid, StatusDone, "", 0, 0)
		ef.SetReturn(doneBlk, zero32, eMem)
		one32 := ef.Emit(suspBlk, mir.OpConstInt, int32Tid, StatusSuspended, "", 0, 0)
		ef.SetReturn(suspBlk, one32, eMem)
		if mir.VerifyEnabled() {
			if err := mir.Verify(ef); err != nil {
				return nil, fmt.Errorf("mir/coro: verify stackless entry %s: %w\n%s", entryName, err, ef.Format())
			}
		}

		tramps = append(tramps, &StackfulTrampoline{
			OrigName:   sym,
			SpawnName:  spawnName,
			EntryName:  entryName,
			ParamTypes: pTypes,
			ArgPtrType: boxPtrTid,
			SpawnFunc:  sf,
			EntryFunc:  ef,
		})
	}

	// Rewrite all OpGoSpawn sites to direct OpCall(F$gspawn).
	for _, fn := range funcs {
		changed := false
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpGoSpawn && v.AuxSym != "" {
				if sname, ok := spawnNameBySym[v.AuxSym]; ok {
					v.Op = mir.OpCall
					v.AuxSym = sname
					changed = true
				}
			}
		}
		if changed && mir.VerifyEnabled() {
			if err := mir.Verify(fn); err != nil {
				return nil, fmt.Errorf("mir/coro: verify rewritten spawn in %s: %w", fn.Name, err)
			}
		}
	}

	return tramps, nil
}

// promoteAsyncLoopPreemptSites upgrades loop OpPreemptCheck sites inside an
// already-MaySuspend function from GC-only safepoints (`FlagBoundedLoop`) to
// cooperative preemption suspend sites (`__llgo2_yield`) whenever the enclosing
// natural loop (< 48 blocks) already contains another suspend site. This adds
// zero new `$coro` functions while ensuring busy-polling event loops (such as
// `for !ready() { stepTasks(); if !progress { select {...} } }`) still preempt
// fairly under `GOMAXPROCS=1` even when their inner suspend sites stay on their
// non-blocking fast paths.
func promoteAsyncLoopPreemptSites(fn *mir.Func, sites []mir.ValueID) []mir.ValueID {
	if fn == nil || len(sites) == 0 || len(fn.Blocks) == 0 {
		return sites
	}
	hasCandidate := false
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPreemptCheck &&
				(v.Flags&mir.FlagInLoop) != 0 &&
				(v.Flags&mir.FlagBoundedLoop) != 0 &&
				v.AuxInt <= 0 {
				hasCandidate = true
				break
			}
		}
		if hasCandidate {
			break
		}
	}
	if !hasCandidate {
		return sites
	}
	siteSet := make(map[mir.ValueID]bool, len(sites)+4)
	for _, s := range sites {
		siteSet[s] = true
	}
	dt := mir.ComputeDomTree(fn)
	nb := len(fn.Blocks)
	type natLoop struct {
		hdr    int
		blocks []int
	}
	var loops []natLoop
	for bi := range fn.Blocks {
		if !dt.Reachable(mir.BlockID(bi)) {
			continue
		}
		hdr := &fn.Blocks[bi]
		var work []int
		inLoop := make([]bool, nb)
		inLoop[bi] = true
		for _, p := range hdr.Preds {
			pi := int(p)
			if pi >= 0 && pi < nb && dt.Dominates(mir.BlockID(bi), p) && !inLoop[pi] {
				inLoop[pi] = true
				work = append(work, pi)
			}
		}
		if len(work) == 0 {
			continue
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, p := range fn.Blocks[cur].Preds {
				pi := int(p)
				if pi >= 0 && pi < nb && pi != bi && !inLoop[pi] && dt.Dominates(mir.BlockID(bi), p) {
					inLoop[pi] = true
					work = append(work, pi)
				}
			}
		}
		blocks := make([]int, 0, 16)
		for k := 0; k < nb; k++ {
			if inLoop[k] {
				blocks = append(blocks, k)
			}
		}
		loops = append(loops, natLoop{hdr: bi, blocks: blocks})
	}
	if len(loops) == 0 {
		return sites
	}
	innerLoop := make([]int, nb)
	for i := range innerLoop {
		innerLoop[i] = -1
	}
	for li := range loops {
		for _, k := range loops[li].blocks {
			prev := innerLoop[k]
			if prev == -1 || len(loops[li].blocks) < len(loops[prev].blocks) {
				innerLoop[k] = li
			}
		}
	}
	added := false
	for li := range loops {
		lp := &loops[li]
		if len(lp.blocks) >= 48 {
			continue
		}
		hasSuspend := false
		for _, k := range lp.blocks {
			for _, vid := range fn.Blocks[k].Values {
				if siteSet[vid] {
					hasSuspend = true
					break
				}
			}
			if hasSuspend {
				break
			}
		}
		if !hasSuspend {
			continue
		}
		preemptID := mir.NoValue
		for _, vid := range fn.Blocks[lp.hdr].Values {
			if fn.Values[vid].Op == mir.OpPreemptCheck {
				preemptID = vid
				break
			}
		}
		if preemptID == mir.NoValue {
			for _, k := range lp.blocks {
				if k == lp.hdr || innerLoop[k] != li {
					continue
				}
				for _, vid := range fn.Blocks[k].Values {
					if fn.Values[vid].Op == mir.OpPreemptCheck {
						preemptID = vid
						break
					}
				}
				if preemptID != mir.NoValue {
					break
				}
			}
		}
		if preemptID == mir.NoValue || siteSet[preemptID] {
			continue
		}
		pv := &fn.Values[preemptID]
		if (pv.Flags&mir.FlagInLoop) != 0 && pv.AuxInt <= 0 {
			siteSet[preemptID] = true
			added = true
		}
	}
	if !added {
		return sites
	}
	out := make([]mir.ValueID, 0, len(siteSet))
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			if siteSet[vid] {
				out = append(out, vid)
			}
		}
	}
	return out
}
