package coro

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// compressFuncBeforeCoroSplit runs lightweight, provably sound pre-split frame
// compression on a MaySuspend function before alloca promotion and live-across-
// suspend analysis:
//  1. Safe non-address-taken alloca compression: dead-alloca elimination,
//     single-dominating-store SSA forwarding, and Cytron SSA promotion for
//     non-unwind register-sized allocas (preserving user-named locals when
//     preserveNamedLocals is true for DWARF debug info).
//  2. Pre-split pure MIR DCE: eliminates dead non-trapping pure SSA values so
//     unused temporaries never leak into spill candidates or escape promotion.
//  3. Dominator-scoped pure CSE: deduplicates equivalent pure expressions in
//     dominator order without extending non-rematerializable live ranges across
//     new suspend points.
//
// All transformations are strictly fail-closed: memory reads (OpLoad), traps
// (OpDiv/OpRem/checked shifts/bounds checks), volatile ops, defer/unwind slots,
// and address-taken allocas are never reordered or folded across suspend sites.
func compressFuncBeforeCoroSplit(
	orig *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	preserveNamedLocals bool,
) (*mir.Func, []mir.ValueID) {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Values) == 0 || len(sites) == 0 {
		return orig, sites
	}

	fn := orig
	curSites := sites

	// 1. Safe non-address-taken OpAlloc compression (dead allocs, single-store
	//    forwarding, and bounded Cytron SSA promotion for multi-store scalar/ref slots).
	if nf, ns, changed := compressCoroAllocas(fn, pkg, curSites, preserveNamedLocals); changed {
		fn = nf
		curSites = ns
	}

	// 2. Dominator-scoped pure CSE + pure DCE (two quick passes if CSE exposes
	//    newly dead pure operands).
	for round := 0; round < 2; round++ {
		cseChanged := csePureCoroValues(fn, pkg, curSites)
		dceChanged := false
		if nf, ns, changed := dceAndCompactCoroFunc(fn, pkg, curSites); changed {
			fn = nf
			curSites = ns
			dceChanged = true
		}
		if !cseChanged && !dceChanged {
			break
		}
	}

	return fn, curSites
}

func isUserDebugVarName(name string) bool {
	return name != "" && name[0] != '.' && name != "_"
}

func isProtectedCoroAllocSym(sym string) bool {
	if sym == "" {
		return false
	}
	return strings.HasPrefix(sym, ".sel_v_") ||
		strings.HasPrefix(sym, ".sel_ok_") ||
		strings.HasPrefix(sym, ".eh.") ||
		strings.HasPrefix(sym, ".panic.") ||
		strings.HasPrefix(sym, ".gc.") ||
		strings.HasPrefix(sym, ".coro.") ||
		strings.HasPrefix(sym, ".defer")
}

func isAddrProducingCoroOp(op mir.Op) bool {
	switch op {
	case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr,
		mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpPtrIndex, mir.OpUnsafeAdd:
		return true
	default:
		return false
	}
}

func isPureCoroConvert(pkg *hir.Package, fn *mir.Func, vid mir.ValueID) bool {
	if pkg == nil || int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.Op != mir.OpConvert {
		return false
	}
	args := fn.ValueArgs(vid)
	if len(args) != 1 || int(args[0]) >= len(fn.Values) {
		return false
	}
	dstTid := v.Type
	if dstTid == 0 || int(dstTid) >= len(pkg.Types) {
		return false
	}
	dstKind := pkg.Types[dstTid].Kind
	isPureKind := func(k hir.TypeKind) bool {
		switch k {
		case hir.TypeBool,
			hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
			hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr,
			hir.TypeFloat32, hir.TypeFloat64,
			hir.TypePointer, hir.TypeUnsafePtr:
			return true
		default:
			return false
		}
	}
	if !isPureKind(dstKind) {
		return false
	}
	src := &fn.Values[args[0]]
	// Address-producing ops carry their pointee/container TypeID in src.Type while
	// producing a raw pointer at runtime; converting them to TypePointer/TypeUnsafePtr
	// is a zero-cost pointer type cast (except string/slice/array/complex which
	// lowerConvert treats specially before OpsLowered).
	if isAddrProducingCoroOp(src.Op) && (dstKind == hir.TypePointer || dstKind == hir.TypeUnsafePtr) {
		if src.Type != 0 && int(src.Type) < len(pkg.Types) {
			switch pkg.Types[src.Type].Kind {
			case hir.TypeString, hir.TypeSlice, hir.TypeComplex64, hir.TypeComplex128, hir.TypeArray:
				return false
			}
		}
		return true
	}
	if src.Type == 0 || int(src.Type) >= len(pkg.Types) {
		return false
	}
	return isPureKind(pkg.Types[src.Type].Kind)
}

func isSafePureShift(pkg *hir.Package, fn *mir.Func, vid mir.ValueID) bool {
	args := fn.ValueArgs(vid)
	if len(args) != 2 || int(args[1]) >= len(fn.Values) {
		return false
	}
	sh := &fn.Values[args[1]]
	if sh.Op == mir.OpConstInt && sh.AuxInt >= 0 {
		return true
	}
	if pkg != nil && sh.Type != 0 && int(sh.Type) < len(pkg.Types) {
		switch pkg.Types[sh.Type].Kind {
		case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
			return true
		}
	}
	return false
}

// isPureNonTrappingCoroOp reports whether instruction vid is strictly pure
// (reads no mutable memory, has no side effects, and cannot trap/panic/allocate).
func isPureNonTrappingCoroOp(pkg *hir.Package, fn *mir.Func, vid mir.ValueID) bool {
	if int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.Op.RequiresMem() || v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
		return false
	}
	switch v.Op {
	case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstString,
		mir.OpConstNil, mir.OpConstComplex, mir.OpGlobalAddr,
		mir.OpAdd, mir.OpSub, mir.OpMul,
		mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
		mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpNeg, mir.OpNot,
		mir.OpFieldAddr, mir.OpFieldExtract,
		mir.OpStringLen, mir.OpSliceCap,
		mir.OpPackTuple, mir.OpExtractTuple,
		mir.OpMakeClosure,
		mir.OpUnsafeAdd, mir.OpUnsafeData,
		mir.OpComplexMake, mir.OpComplexReal, mir.OpComplexImag,
		mir.OpSelect, mir.OpPtrIndex:
		return true
	case mir.OpShl, mir.OpShr:
		return isSafePureShift(pkg, fn, vid)
	case mir.OpConvert:
		return isPureCoroConvert(pkg, fn, vid)
	case mir.OpSliceElemAddr:
		return (v.Flags & mir.FlagInBounds) != 0
	default:
		return false
	}
}

func coroStoreValMatches(pkg *hir.Package, fn *mir.Func, valVid mir.ValueID, wantTid hir.TypeID) bool {
	if int(valVid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[valVid]
	if v.Type == wantTid {
		return true
	}
	if pkg == nil || wantTid == 0 || int(wantTid) >= len(pkg.Types) || !isAddrProducingCoroOp(v.Op) {
		return false
	}
	// Avoid OpConvert collisions with slice/string/array/complex before OpsLowered.
	if v.Type != 0 && int(v.Type) < len(pkg.Types) {
		switch pkg.Types[v.Type].Kind {
		case hir.TypeString, hir.TypeSlice, hir.TypeComplex64, hir.TypeComplex128, hir.TypeArray:
			return false
		}
	}
	wantTd := &pkg.Types[wantTid]
	if wantTd.Kind == hir.TypeUnsafePtr {
		return true
	}
	if wantTd.Kind != hir.TypePointer {
		return false
	}
	if v.Op == mir.OpFieldAddr {
		if v.Type == 0 || int(v.Type) >= len(pkg.Types) {
			return false
		}
		ctd := &pkg.Types[v.Type]
		idx := int(v.AuxInt)
		return (ctd.Kind == hir.TypeStruct || ctd.Kind == hir.TypeTuple) &&
			idx >= 0 && idx < len(ctd.Fields) && ctd.Fields[idx].Type == wantTd.Elem
	}
	return v.Type == wantTd.Elem
}

func isCoroZeroableScalarOrRefType(pkg *hir.Package, tid hir.TypeID) bool {
	if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return false
	}
	td := &pkg.Types[tid]
	if td.Size <= 0 || td.Size > 32 {
		return false
	}
	switch td.Kind {
	case hir.TypeBool,
		hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr,
		hir.TypeFloat32, hir.TypeFloat64,
		hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature,
		hir.TypeString, hir.TypeSlice, hir.TypeInterface,
		hir.TypeComplex64, hir.TypeComplex128:
		return true
	default:
		return false
	}
}

func emitCoroTypedZeroInB0(nf *mir.Func, pkg *hir.Package, tid hir.TypeID) mir.ValueID {
	if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return nf.Emit(0, mir.OpConstNil, tid, 0, "", 0, 0)
	}
	switch pkg.Types[tid].Kind {
	case hir.TypeBool:
		return nf.Emit(0, mir.OpConstBool, tid, 0, "", 0, 0)
	case hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
		return nf.Emit(0, mir.OpConstInt, tid, 0, "", 0, 0)
	case hir.TypeFloat32, hir.TypeFloat64:
		return nf.Emit(0, mir.OpConstFloat, tid, 0, "0", 0, 0)
	case hir.TypeString:
		return nf.Emit(0, mir.OpConstString, tid, 0, "", 0, 0)
	case hir.TypeComplex64, hir.TypeComplex128:
		return nf.Emit(0, mir.OpConstComplex, tid, 0, "0,0", 0, 0)
	default:
		return nf.Emit(0, mir.OpConstNil, tid, 0, "", 0, 0)
	}
}

// compressCoroAllocas eliminates dead non-address-taken OpAllocs, forwards
// single-dominating-store OpAllocs directly to SSA values, and runs bounded
// Cytron SSA promotion for multi-store non-unwind register-sized OpAllocs.
func compressCoroAllocas(
	orig *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
	preserveNamedLocals bool,
) (*mir.Func, []mir.ValueID, bool) {
	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	if nBlks == 0 || nVals == 0 {
		return orig, sites, false
	}

	dt := mir.ComputeDomTree(orig)
	if len(dt.RPO) == 0 {
		return orig, sites, false
	}
	// Bail out if entry block 0 has a reachable backedge predecessor.
	for _, p := range orig.Blocks[0].Preds {
		if dt.Reachable(p) {
			return orig, sites, false
		}
	}

	unwindBlks := computeUnwindBlocks(orig)

	// Record value positions per block and scan for setjmp hazard.
	valPos := make([]int, nVals)
	for i := range valPos {
		valPos[i] = -1
	}
	for bi := 0; bi < nBlks; bi++ {
		for pos, vid := range orig.Blocks[bi].Values {
			if int(vid) < nVals {
				valPos[vid] = pos
			}
		}
	}

	candAlloc := make(map[mir.ValueID]bool)
	var candOrder []mir.ValueID
	for bi := 0; bi < nBlks; bi++ {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) &&
				(v.AuxSym == "setjmp" || v.AuxSym == "_setjmp" || v.AuxSym == "sigsetjmp" || v.AuxSym == "__llgo2_setjmp") {
				return orig, sites, false
			}
			if v.Op != mir.OpAlloc {
				continue
			}
			if !dt.Reachable(mir.BlockID(bi)) || unwindBlks[mir.BlockID(bi)] {
				continue
			}
			if (v.Flags&(mir.FlagEscapes|mir.FlagVolatile|mir.FlagNoGCRoot)) != 0 || v.AuxInt != 0 {
				continue
			}
			if isProtectedCoroAllocSym(v.AuxSym) {
				continue
			}
			if preserveNamedLocals && isUserDebugVarName(v.AuxSym) {
				continue
			}
			if v.Type == 0 {
				continue
			}
			candAlloc[vid] = true
			candOrder = append(candOrder, vid)
		}
	}
	if len(candOrder) == 0 {
		return orig, sites, false
	}

	// Verify ALL uses of candidate OpAllocs across ALL blocks (fail-closed).
	escaped := make(map[mir.ValueID]bool)
	loadsByAlloc := make(map[mir.ValueID][]mir.ValueID)
	storesByAlloc := make(map[mir.ValueID][]mir.ValueID)

	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		inReach := dt.Reachable(b.ID)
		inUnwind := unwindBlks[b.ID]
		if b.Cond != mir.NoValue && candAlloc[b.Cond] {
			escaped[b.Cond] = true
		}
		if b.RetVal != mir.NoValue && candAlloc[b.RetVal] {
			escaped[b.RetVal] = true
		}
		for _, vid := range b.Values {
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := orig.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if !candAlloc[a] || escaped[a] {
					continue
				}
				if inUnwind {
					escaped[a] = true
					continue
				}
				aTid := orig.Values[a].Type
				switch {
				case v.Op == mir.OpLoad && k == 0 && (v.Flags&mir.FlagVolatile) == 0 && v.Type == aTid:
					if inReach {
						loadsByAlloc[a] = append(loadsByAlloc[a], vid)
					}
				case (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && k == 0 && (v.Flags&mir.FlagVolatile) == 0 &&
					len(args) >= 2 && args[1] != a && coroStoreValMatches(pkg, orig, args[1], aTid):
					if inReach {
						storesByAlloc[a] = append(storesByAlloc[a], vid)
					}
				default:
					escaped[a] = true
				}
			}
		}
	}

	dominatesVal := func(a, b mir.ValueID) bool {
		ba, bb := orig.Values[a].Block, orig.Values[b].Block
		if ba == bb {
			return valPos[a] >= 0 && valPos[b] >= 0 && valPos[a] < valPos[b]
		}
		return dt.Dominates(ba, bb)
	}

	// Partition eligible allocas into:
	//  - deadAllocs (0 reachable loads -> drop alloc + all stores)
	//  - singleStoreAllocs (1 reachable store dominating all reachable loads -> direct SSA forward)
	//  - multiStoreVars (entry-block allocas of register-sized zeroable types -> Cytron SSA promotion)
	deadAllocs := make(map[mir.ValueID]bool)
	singleStoreAllocs := make(map[mir.ValueID]bool)
	var multiVars []mir.ValueID
	multiVarIdx := make(map[mir.ValueID]int)

	allowMultiSSA := len(dt.RPO) <= 1024
	for _, aid := range candOrder {
		if escaped[aid] {
			continue
		}
		lds := loadsByAlloc[aid]
		sts := storesByAlloc[aid]
		if len(lds) == 0 {
			deadAllocs[aid] = true
			continue
		}
		if len(sts) == 1 {
			st := sts[0]
			allDom := true
			for _, ld := range lds {
				if !dominatesVal(st, ld) {
					allDom = false
					break
				}
			}
			if allDom {
				singleStoreAllocs[aid] = true
				continue
			}
		}
		// Multi-store (or non-dominating single-store relying on zero-init) entry alloca:
		// promote via Cytron SSA if it is a clean zeroable scalar/ref type.
		if allowMultiSSA && orig.Values[aid].Block == 0 && isCoroZeroableScalarOrRefType(pkg, orig.Values[aid].Type) {
			multiVarIdx[aid] = len(multiVars)
			multiVars = append(multiVars, aid)
		}
	}

	if len(deadAllocs) == 0 && len(singleStoreAllocs) == 0 && len(multiVars) == 0 {
		return orig, sites, false
	}

	// Build dominator tree children + dominance frontiers (only if multiVars non-empty).
	domChildren := make([][]int, nBlks)
	for _, b := range dt.RPO {
		bi := int(b)
		if bi == 0 {
			continue
		}
		id := int(dt.IDom[bi])
		if id >= 0 && id < nBlks && id != bi {
			domChildren[id] = append(domChildren[id], bi)
		}
	}

	type phiRec struct {
		varIdx int
		phiVid mir.ValueID
	}
	blockPhis := make([][]phiRec, nBlks)

	if len(multiVars) > 0 {
		df := make([][]int, nBlks)
		for _, b := range dt.RPO {
			bi := int(b)
			preds := orig.Blocks[bi].Preds
			if len(preds) < 2 {
				continue
			}
			id := int(dt.IDom[bi])
			for _, p := range preds {
				if !dt.Reachable(p) {
					continue
				}
				runner := int(p)
				for runner != id && runner >= 0 {
					df[runner] = append(df[runner], bi)
					if runner == 0 {
						break
					}
					runner = int(dt.IDom[runner])
				}
			}
		}
		hasPhi := make([]int, nBlks)
		inWork := make([]int, nBlks)
		for vi, aid := range multiVars {
			tag := vi + 1
			var wl []int
			for _, st := range storesByAlloc[aid] {
				sb := int(orig.Values[st].Block)
				if inWork[sb] != tag {
					inWork[sb] = tag
					wl = append(wl, sb)
				}
			}
			var ys []int
			for len(wl) > 0 {
				x := wl[len(wl)-1]
				wl = wl[:len(wl)-1]
				for _, y := range df[x] {
					if unwindBlks[mir.BlockID(y)] {
						// Fail-closed: never insert a new Phi into defer.unwind.
						delete(multiVarIdx, aid)
						ys = nil
						wl = nil
						break
					}
					if hasPhi[y] != tag {
						hasPhi[y] = tag
						ys = append(ys, y)
						if inWork[y] != tag {
							inWork[y] = tag
							wl = append(wl, y)
						}
					}
				}
			}
			sort.Ints(ys)
			for _, y := range ys {
				blockPhis[y] = append(blockPhis[y], phiRec{varIdx: vi})
			}
		}
	}

	// Build promotedAlloc + load/store action maps.
	promotedAlloc := make(map[mir.ValueID]bool, len(deadAllocs)+len(singleStoreAllocs)+len(multiVarIdx))
	for aid := range deadAllocs {
		promotedAlloc[aid] = true
	}
	for aid := range singleStoreAllocs {
		promotedAlloc[aid] = true
	}
	for aid := range multiVarIdx {
		promotedAlloc[aid] = true
	}
	if len(promotedAlloc) == 0 {
		return orig, sites, false
	}

	// Build fresh compacted mir.Func via dominator-tree DFS renaming.
	nf := &mir.Func{
		Name:           orig.Name,
		Line:           orig.Line,
		Target:         orig.Target,
		TargetFeatures: orig.TargetFeatures,
		NoInline:       orig.NoInline,
		IsCoro:         orig.IsCoro,
		IsCoroResume:   orig.IsCoroResume,
		ParamTypes:     append([]hir.TypeID(nil), orig.ParamTypes...),
		ResultTypes:    append([]hir.TypeID(nil), orig.ResultTypes...),
		FrameDbgVars:   append([]mir.FrameDbgVar(nil), orig.FrameDbgVars...),
		Blocks:         make([]mir.Block, nBlks),
		Values:         make([]mir.Value, 0, nVals),
		Args:           make([]mir.ValueID, 0, len(orig.Args)),
	}
	for bi := 0; bi < nBlks; bi++ {
		ob := &orig.Blocks[bi]
		nf.Blocks[bi] = mir.Block{
			ID:            ob.ID,
			Label:         ob.Label,
			Preds:         append([]mir.BlockID(nil), ob.Preds...),
			Succs:         append([]mir.BlockID(nil), ob.Succs...),
			Term:          ob.Term,
			Cond:          mir.NoValue,
			RetVal:        mir.NoValue,
			TermMem:       mir.NoValue,
			SwitchKeys:    append([]int64(nil), ob.SwitchKeys...),
			SwitchTargets: append([]mir.BlockID(nil), ob.SwitchTargets...),
		}
	}

	valMap := make([]mir.ValueID, nVals)
	for i := range valMap {
		valMap[i] = mir.NoValue
	}

	v0 := orig.Values[0]
	nf.Emit(0, v0.Op, v0.Type, v0.AuxInt, v0.AuxSym, v0.Flags, v0.Line)
	valMap[0] = 0

	zeroVals := make([]mir.ValueID, len(multiVars))
	zeroCache := make(map[hir.TypeID]mir.ValueID)
	for vi, aid := range multiVars {
		if _, ok := multiVarIdx[aid]; !ok {
			continue
		}
		tid := orig.Values[aid].Type
		if zv, ok := zeroCache[tid]; ok {
			zeroVals[vi] = zv
		} else {
			zv = emitCoroTypedZeroInB0(nf, pkg, tid)
			zeroCache[tid] = zv
			zeroVals[vi] = zv
		}
	}

	// Pre-emit existing OpPhis and newly placed promoted OpPhis at block heads.
	type origPhiEntry struct {
		oldVid mir.ValueID
		newVid mir.ValueID
	}
	var origPhis []origPhiEntry
	for bi := 0; bi < nBlks; bi++ {
		if !dt.Reachable(mir.BlockID(bi)) {
			continue
		}
		nPreds := len(orig.Blocks[bi].Preds)
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if v.Op != mir.OpPhi {
				continue
			}
			ph := make([]mir.ValueID, len(orig.ValueArgs(vid)))
			nvid := nf.Emit(mir.BlockID(bi), mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, ph...)
			valMap[vid] = nvid
			origPhis = append(origPhis, origPhiEntry{oldVid: vid, newVid: nvid})
		}
		for pi := range blockPhis[bi] {
			vi := blockPhis[bi][pi].varIdx
			aid := multiVars[vi]
			if _, ok := multiVarIdx[aid]; !ok {
				continue
			}
			initArgs := make([]mir.ValueID, nPreds)
			for j := range initArgs {
				initArgs[j] = zeroVals[vi]
			}
			blockPhis[bi][pi].phiVid = nf.Emit(mir.BlockID(bi), mir.OpPhi, orig.Values[aid].Type, 0, orig.Values[aid].AuxSym, 0, orig.Values[aid].Line, initArgs...)
		}
	}

	// Track forwarded value for single-store allocas and renaming stacks for multi-store allocas.
	singleVal := make(map[mir.ValueID]mir.ValueID, len(singleStoreAllocs))
	stacks := make([][]mir.ValueID, len(multiVars))
	for vi, aid := range multiVars {
		if _, ok := multiVarIdx[aid]; ok {
			stacks[vi] = []mir.ValueID{zeroVals[vi]}
		}
	}

	failed := false
	resolve := func(oldVid mir.ValueID) (mir.ValueID, bool) {
		if oldVid == mir.NoValue {
			return mir.NoValue, true
		}
		if int(oldVid) < 0 || int(oldVid) >= nVals || valMap[oldVid] == mir.NoValue {
			return mir.NoValue, false
		}
		return valMap[oldVid], true
	}

	var renameDFS func(bi int)
	renameDFS = func(bi int) {
		if failed {
			return
		}
		savedLen := make([]int, len(multiVars))
		for vi := range multiVars {
			savedLen[vi] = len(stacks[vi])
		}
		for _, pe := range blockPhis[bi] {
			if pe.phiVid != 0 {
				stacks[pe.varIdx] = append(stacks[pe.varIdx], pe.phiVid)
			}
		}

		ob := &orig.Blocks[bi]
		for _, vid := range ob.Values {
			if vid == 0 {
				continue
			}
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if promotedAlloc[vid] {
				args := orig.ValueArgs(vid)
				if len(args) == 0 {
					failed = true
					return
				}
				inMem, ok := resolve(args[len(args)-1])
				if !ok {
					failed = true
					return
				}
				valMap[vid] = inMem
				continue
			}
			if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && len(orig.ValueArgs(vid)) >= 3 {
				args := orig.ValueArgs(vid)
				dst := args[0]
				if promotedAlloc[dst] {
					inMem, ok := resolve(args[len(args)-1])
					if !ok {
						failed = true
						return
					}
					valMap[vid] = inMem
					if deadAllocs[dst] {
						continue
					}
					sv, ok := resolve(args[1])
					if !ok {
						failed = true
						return
					}
					wantTid := orig.Values[dst].Type
					if nf.Values[sv].Type != wantTid {
						sv = nf.Emit(mir.BlockID(bi), mir.OpConvert, wantTid, 0, "", 0, v.Line, sv)
					}
					if singleStoreAllocs[dst] {
						singleVal[dst] = sv
					} else if vi, ok := multiVarIdx[dst]; ok {
						stacks[vi] = append(stacks[vi], sv)
					}
					continue
				}
			}
			if v.Op == mir.OpLoad && len(orig.ValueArgs(vid)) >= 1 {
				src := orig.ValueArgs(vid)[0]
				if singleStoreAllocs[src] {
					sv, ok := singleVal[src]
					if !ok {
						failed = true
						return
					}
					valMap[vid] = sv
					continue
				}
				if vi, ok := multiVarIdx[src]; ok {
					st := stacks[vi]
					valMap[vid] = st[len(st)-1]
					continue
				}
			}

			origArgs := orig.ValueArgs(vid)
			newArgs := make([]mir.ValueID, len(origArgs))
			for k, a := range origArgs {
				na, ok := resolve(a)
				if !ok {
					failed = true
					return
				}
				newArgs[k] = na
			}
			valMap[vid] = nf.Emit(mir.BlockID(bi), v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, newArgs...)
		}

		// Patch terminators.
		nb := &nf.Blocks[bi]
		if ob.Cond != mir.NoValue {
			nc, ok := resolve(ob.Cond)
			if !ok {
				failed = true
				return
			}
			nb.Cond = nc
		}
		if ob.RetVal != mir.NoValue {
			nr, ok := resolve(ob.RetVal)
			if !ok {
				failed = true
				return
			}
			nb.RetVal = nr
		}
		if ob.TermMem != mir.NoValue {
			nm, ok := resolve(ob.TermMem)
			if !ok {
				failed = true
				return
			}
			nb.TermMem = nm
		}

		// Patch newly inserted Phi inputs in successors.
		for _, succ := range ob.Succs {
			si := int(succ)
			if si < 0 || si >= nBlks || len(blockPhis[si]) == 0 {
				continue
			}
			sPreds := orig.Blocks[si].Preds
			for pi, p := range sPreds {
				if int(p) != bi {
					continue
				}
				for _, pe := range blockPhis[si] {
					if pe.phiVid == 0 {
						continue
					}
					st := stacks[pe.varIdx]
					pv := &nf.Values[pe.phiVid]
					nf.Args[pv.ArgOff+uint32(pi)] = st[len(st)-1]
				}
			}
		}

		for _, ch := range domChildren[bi] {
			renameDFS(ch)
			if failed {
				return
			}
		}
		for vi := range multiVars {
			stacks[vi] = stacks[vi][:savedLen[vi]]
		}
	}

	renameDFS(0)
	if failed {
		return orig, sites, false
	}

	// Patch original OpPhi arguments.
	for _, op := range origPhis {
		oargs := orig.ValueArgs(op.oldVid)
		ob := &orig.Blocks[orig.Values[op.oldVid].Block]
		pv := &nf.Values[op.newVid]
		for k, a := range oargs {
			if k < len(ob.Preds) && !dt.Reachable(ob.Preds[k]) {
				// Unreachable predecessor: pick a valid dummy dominating value (v0 for mem, else first reachable arg).
				if (pv.Flags & mir.FlagIsMem) != 0 {
					nf.Args[pv.ArgOff+uint32(k)] = 0
				} else {
					rep := mir.NoValue
					for j, a2 := range oargs {
						if j < len(ob.Preds) && dt.Reachable(ob.Preds[j]) && valMap[a2] != mir.NoValue {
							rep = valMap[a2]
							break
						}
					}
					if rep == mir.NoValue {
						return orig, sites, false
					}
					nf.Args[pv.ArgOff+uint32(k)] = rep
				}
				continue
			}
			na, ok := resolve(a)
			if !ok {
				return orig, sites, false
			}
			nf.Args[pv.ArgOff+uint32(k)] = na
		}
	}

	// Mark unreachable blocks cleanly as TermUnreachable (empty) so mir.Verify stays valid.
	for bi := 1; bi < nBlks; bi++ {
		if !dt.Reachable(mir.BlockID(bi)) {
			nf.Blocks[bi].Term = mir.TermUnreachable
			nf.Blocks[bi].Succs = nil
			nf.Blocks[bi].SwitchKeys = nil
			nf.Blocks[bi].SwitchTargets = nil
		}
	}

	// Remap suspend sites.
	newSites := make([]mir.ValueID, 0, len(sites))
	for _, s := range sites {
		if int(s) < nVals && valMap[s] != mir.NoValue {
			newSites = append(newSites, valMap[s])
		}
	}
	if len(newSites) == 0 {
		return orig, sites, false
	}
	if mir.VerifyEnabled() {
		if err := mir.Verify(nf); err != nil {
			return orig, sites, false
		}
	}
	return nf, newSites, true
}

// csePureCoroValues performs dominator-tree-scoped CSE over strictly pure,
// non-trapping SSA expressions. To guarantee CSE never enlarges the coroutine
// frame, a cross-suspend replacement is only performed if the dominating value
// is either rematerializable or already live across the separating suspend(s).
func csePureCoroValues(fn *mir.Func, pkg *hir.Package, sites []mir.ValueID) bool {
	nBlks := len(fn.Blocks)
	nVals := len(fn.Values)
	if nBlks == 0 || nVals == 0 || len(sites) == 0 {
		return false
	}

	dt := mir.ComputeDomTree(fn)
	if len(dt.RPO) == 0 {
		return false
	}

	domChildren := make([][]int, nBlks)
	for _, b := range dt.RPO {
		bi := int(b)
		if bi == 0 {
			continue
		}
		id := int(dt.IDom[bi])
		if id >= 0 && id < nBlks && id != bi {
			domChildren[id] = append(domChildren[id], bi)
		}
	}

	// Compute suspend-block reachability and values already live across suspends.
	siteSet := make([]bool, nVals)
	blkHasSite := make([]bool, nBlks)
	valPos := make([]int, nVals)
	for i := range valPos {
		valPos[i] = -1
	}
	for bi := 0; bi < nBlks; bi++ {
		for pos, vid := range fn.Blocks[bi].Values {
			if int(vid) < nVals {
				valPos[vid] = pos
			}
		}
	}
	for _, s := range sites {
		if int(s) < nVals {
			siteSet[s] = true
			if int(fn.Values[s].Block) < nBlks {
				blkHasSite[fn.Values[s].Block] = true
			}
		}
	}

	liveAcross := computeLiveAcrossSuspends(fn, sites)
	liveAcrossSet := make([]bool, nVals)
	for _, vid := range liveAcross {
		if int(vid) < nVals {
			liveAcrossSet[vid] = true
		}
	}

	// Compute block suspend epoch along dominator tree: if a dominator path from
	// domBlk to curBlk contains NO suspend sites (and no cycles with suspends),
	// CSE is guaranteed within the same suspend-free segment.
	hasSuspendInSameBlockBetween := func(bi, posA, posB int) bool {
		if !blkHasSite[bi] {
			return false
		}
		bv := fn.Blocks[bi].Values
		for p := posA + 1; p < posB && p < len(bv); p++ {
			if siteSet[bv[p]] {
				return true
			}
		}
		return false
	}

	isAlwaysRematCheap := func(vid mir.ValueID) bool {
		v := &fn.Values[vid]
		switch v.Op {
		case mir.OpConstInt, mir.OpConstFloat, mir.OpConstBool, mir.OpConstNil,
			mir.OpConstString, mir.OpConstComplex, mir.OpGlobalAddr, mir.OpFieldAddr:
			return true
		case mir.OpUnsafeAdd, mir.OpPtrIndex:
			args := fn.ValueArgs(vid)
			return len(args) >= 2 && int(args[1]) < nVals && fn.Values[args[1]].Op == mir.OpConstInt
		default:
			return false
		}
	}

	isIntOrBoolOrPtr := func(tid hir.TypeID) bool {
		if pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
			return false
		}
		switch pkg.Types[tid].Kind {
		case hir.TypeBool,
			hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
			hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr,
			hir.TypePointer, hir.TypeUnsafePtr:
			return true
		default:
			return false
		}
	}

	type cseKey struct {
		op     mir.Op
		typ    hir.TypeID
		auxInt int64
		auxSym string
		flags  mir.ValueFlags
		nArgs  uint8
		a0     mir.ValueID
		a1     mir.ValueID
		a2     mir.ValueID
	}

	const relFlagsMask = mir.FlagInBounds | mir.FlagNonNil

	repl := make([]mir.ValueID, nVals)
	for i := range repl {
		repl[i] = mir.NoValue
	}
	resolveRepl := func(v mir.ValueID) mir.ValueID {
		for int(v) < nVals && repl[v] != mir.NoValue {
			v = repl[v]
		}
		return v
	}

	avail := make(map[cseKey]mir.ValueID, 128)
	type undoEntry struct {
		key  cseKey
		prev mir.ValueID
		had  bool
	}
	changed := false

	var dfs func(bi int)
	dfs = func(bi int) {
		var undo []undoEntry
		b := &fn.Blocks[bi]

		for pos, vid := range b.Values {
			v := &fn.Values[vid]
			// Rewrite arguments in-place for already-CSE'd values.
			if v.Op != mir.OpPhi {
				for k := uint32(0); k < uint32(v.ArgLen); k++ {
					idx := v.ArgOff + k
					a := fn.Args[idx]
					if ra := resolveRepl(a); ra != a {
						fn.Args[idx] = ra
						changed = true
					}
				}
			}

			if !isPureNonTrappingCoroOp(pkg, fn, vid) {
				continue
			}
			args := fn.ValueArgs(vid)
			if len(args) > 3 {
				continue
			}
			key := cseKey{
				op:     v.Op,
				typ:    v.Type,
				auxInt: v.AuxInt,
				auxSym: v.AuxSym,
				flags:  v.Flags & relFlagsMask,
				nArgs:  uint8(len(args)),
			}
			if len(args) >= 1 {
				key.a0 = args[0]
			}
			if len(args) >= 2 {
				key.a1 = args[1]
			}
			if len(args) >= 3 {
				key.a2 = args[2]
			}
			// Canonicalize commutative integer/bool/pointer ops.
			if len(args) == 2 && isIntOrBoolOrPtr(v.Type) {
				switch v.Op {
				case mir.OpAdd, mir.OpMul, mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpCmpEq, mir.OpCmpNeq:
					if key.a0 > key.a1 {
						key.a0, key.a1 = key.a1, key.a0
					}
				}
			}

			if domVal, ok := avail[key]; ok {
				domBlk := int(fn.Values[domVal].Block)
				// Decide whether replacing vid with domVal is frame-safe:
				//  1. Same block with no suspend between domVal and vid -> always safe.
				//  2. Cheaply rematerializable -> always safe (0 extra frame bytes).
				//  3. domVal is ALREADY live across suspends -> reusing it adds 0 slots.
				safe := false
				if domBlk == bi && !hasSuspendInSameBlockBetween(bi, valPos[domVal], pos) {
					safe = true
				} else if isAlwaysRematCheap(domVal) || liveAcrossSet[domVal] {
					safe = true
				}
				if safe {
					repl[vid] = domVal
					changed = true
					continue
				}
			}

			prev, had := avail[key]
			undo = append(undo, undoEntry{key: key, prev: prev, had: had})
			avail[key] = vid
		}

		if b.Cond != mir.NoValue {
			if rc := resolveRepl(b.Cond); rc != b.Cond {
				b.Cond = rc
				changed = true
			}
		}
		if b.RetVal != mir.NoValue {
			if rr := resolveRepl(b.RetVal); rr != b.RetVal {
				b.RetVal = rr
				changed = true
			}
		}

		for _, ch := range domChildren[bi] {
			dfs(ch)
		}
		for i := len(undo) - 1; i >= 0; i-- {
			u := undo[i]
			if u.had {
				avail[u.key] = u.prev
			} else {
				delete(avail, u.key)
			}
		}
	}

	dfs(0)

	// Rewrite non-memory OpPhi arguments for CSE'd values across all reachable blocks.
	if changed {
		for _, bID := range dt.RPO {
			b := &fn.Blocks[bID]
			for _, vid := range b.Values {
				v := &fn.Values[vid]
				if v.Op != mir.OpPhi || (v.Flags&mir.FlagIsMem) != 0 {
					continue
				}
				for k := uint32(0); k < uint32(v.ArgLen); k++ {
					idx := v.ArgOff + k
					a := fn.Args[idx]
					if ra := resolveRepl(a); ra != a {
						fn.Args[idx] = ra
					}
				}
			}
		}
	}
	return changed
}

// dceAndCompactCoroFunc iteratively eliminates unused pure non-trapping SSA
// values (including dead non-memory OpPhis) and compacts the surviving reachable
// IR into a clean flat-arena Func with remapped suspend site IDs.
func dceAndCompactCoroFunc(
	orig *mir.Func,
	pkg *hir.Package,
	sites []mir.ValueID,
) (*mir.Func, []mir.ValueID, bool) {
	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	if nBlks == 0 || nVals == 0 {
		return orig, sites, false
	}

	dt := mir.ComputeDomTree(orig)
	if len(dt.RPO) == 0 {
		return orig, sites, false
	}

	siteSet := make([]bool, nVals)
	for _, s := range sites {
		if int(s) < nVals {
			siteSet[s] = true
		}
	}

	// Mark root-live instructions (all non-pure ops, memory ops, suspend sites,
	// params, allocs, terminator operands) and trace backward through uses.
	live := make([]bool, nVals)
	var wl []mir.ValueID
	mark := func(v mir.ValueID) {
		if v == mir.NoValue || int(v) >= nVals || live[v] {
			return
		}
		live[v] = true
		wl = append(wl, v)
	}
	mark(0) // v0 = OpInitMem

	for _, bID := range dt.RPO {
		b := &orig.Blocks[bID]
		mark(b.Cond)
		mark(b.RetVal)
		mark(b.TermMem)
		for _, vid := range b.Values {
			v := &orig.Values[vid]
			if siteSet[vid] {
				mark(vid)
				continue
			}
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					mark(vid)
				}
				continue
			}
			if v.Op == mir.OpParam || !isPureNonTrappingCoroOp(pkg, orig, vid) {
				mark(vid)
			}
		}
	}

	for len(wl) > 0 {
		cur := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		v := &orig.Values[cur]
		args := orig.ValueArgs(cur)
		if v.Op == mir.OpPhi {
			ob := &orig.Blocks[v.Block]
			for k, a := range args {
				if k < len(ob.Preds) && !dt.Reachable(ob.Preds[k]) {
					continue
				}
				mark(a)
			}
			continue
		}
		for _, a := range args {
			mark(a)
		}
	}

	// Count eliminated reachable instructions.
	elimCount := 0
	for _, bID := range dt.RPO {
		for _, vid := range orig.Blocks[bID].Values {
			if !live[vid] {
				elimCount++
			}
		}
	}
	if elimCount == 0 {
		return orig, sites, false
	}

	nf := &mir.Func{
		Name:           orig.Name,
		Line:           orig.Line,
		Target:         orig.Target,
		TargetFeatures: orig.TargetFeatures,
		NoInline:       orig.NoInline,
		IsCoro:         orig.IsCoro,
		IsCoroResume:   orig.IsCoroResume,
		ParamTypes:     append([]hir.TypeID(nil), orig.ParamTypes...),
		ResultTypes:    append([]hir.TypeID(nil), orig.ResultTypes...),
		FrameDbgVars:   append([]mir.FrameDbgVar(nil), orig.FrameDbgVars...),
		Blocks:         make([]mir.Block, nBlks),
		Values:         make([]mir.Value, 0, nVals-elimCount),
		Args:           make([]mir.ValueID, 0, len(orig.Args)),
	}
	for bi := 0; bi < nBlks; bi++ {
		ob := &orig.Blocks[bi]
		if !dt.Reachable(mir.BlockID(bi)) {
			nf.Blocks[bi] = mir.Block{
				ID:      ob.ID,
				Label:   ob.Label,
				Term:    mir.TermUnreachable,
				Cond:    mir.NoValue,
				RetVal:  mir.NoValue,
				TermMem: mir.NoValue,
			}
			continue
		}
		nf.Blocks[bi] = mir.Block{
			ID:            ob.ID,
			Label:         ob.Label,
			Preds:         append([]mir.BlockID(nil), ob.Preds...),
			Succs:         append([]mir.BlockID(nil), ob.Succs...),
			Term:          ob.Term,
			Cond:          mir.NoValue,
			RetVal:        mir.NoValue,
			TermMem:       mir.NoValue,
			SwitchKeys:    append([]int64(nil), ob.SwitchKeys...),
			SwitchTargets: append([]mir.BlockID(nil), ob.SwitchTargets...),
		}
	}

	valMap := make([]mir.ValueID, nVals)
	for i := range valMap {
		valMap[i] = mir.NoValue
	}
	v0 := orig.Values[0]
	nf.Emit(0, v0.Op, v0.Type, v0.AuxInt, v0.AuxSym, v0.Flags, v0.Line)
	valMap[0] = 0

	type phiPatch struct {
		oldVid mir.ValueID
		newVid mir.ValueID
	}
	var phis []phiPatch

	// Emit in RPO order so every non-Phi operand is mapped before use.
	for _, bID := range dt.RPO {
		ob := &orig.Blocks[bID]
		for _, vid := range ob.Values {
			if vid == 0 || !live[vid] {
				continue
			}
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				ph := make([]mir.ValueID, len(orig.ValueArgs(vid)))
				nv := nf.Emit(bID, mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, ph...)
				valMap[vid] = nv
				phis = append(phis, phiPatch{oldVid: vid, newVid: nv})
				continue
			}
			oargs := orig.ValueArgs(vid)
			nargs := make([]mir.ValueID, len(oargs))
			for k, a := range oargs {
				if valMap[a] == mir.NoValue {
					return orig, sites, false
				}
				nargs[k] = valMap[a]
			}
			valMap[vid] = nf.Emit(bID, v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, nargs...)
		}
	}

	for _, pp := range phis {
		oargs := orig.ValueArgs(pp.oldVid)
		ob := &orig.Blocks[orig.Values[pp.oldVid].Block]
		pv := &nf.Values[pp.newVid]
		for k, a := range oargs {
			if k < len(ob.Preds) && !dt.Reachable(ob.Preds[k]) {
				if (pv.Flags & mir.FlagIsMem) != 0 {
					nf.Args[pv.ArgOff+uint32(k)] = 0
				} else {
					rep := mir.NoValue
					for j, a2 := range oargs {
						if j < len(ob.Preds) && dt.Reachable(ob.Preds[j]) && valMap[a2] != mir.NoValue {
							rep = valMap[a2]
							break
						}
					}
					if rep == mir.NoValue {
						return orig, sites, false
					}
					nf.Args[pv.ArgOff+uint32(k)] = rep
				}
				continue
			}
			if valMap[a] == mir.NoValue {
				return orig, sites, false
			}
			nf.Args[pv.ArgOff+uint32(k)] = valMap[a]
		}
	}

	for _, bID := range dt.RPO {
		ob := &orig.Blocks[bID]
		nb := &nf.Blocks[bID]
		if ob.Cond != mir.NoValue {
			nb.Cond = valMap[ob.Cond]
		}
		if ob.RetVal != mir.NoValue {
			nb.RetVal = valMap[ob.RetVal]
		}
		if ob.TermMem != mir.NoValue {
			nb.TermMem = valMap[ob.TermMem]
		}
	}

	newSites := make([]mir.ValueID, 0, len(sites))
	for _, s := range sites {
		if int(s) < nVals && valMap[s] != mir.NoValue {
			newSites = append(newSites, valMap[s])
		}
	}
	if len(newSites) == 0 {
		return orig, sites, false
	}
	if mir.VerifyEnabled() {
		if err := mir.Verify(nf); err != nil {
			return orig, sites, false
		}
	}
	return nf, newSites, true
}
