package coro

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/pass"
)

func canUseDStack(fn *mir.Func, ptrSize int64) bool {
	if fn == nil || fn.Target == nil || ptrSize != 8 || fn.Target.PointerSize != 8 {
		return false
	}
	if fn.Target.Embedded || fn.Target.WasmProfile != 0 ||
		fn.Target.GOOS == "wasip1" || fn.Target.GOOS == "js" || fn.Target.GOARCH == "wasm" {
		return false
	}
	return os.Getenv("LLGO2_NO_DSTACK") == ""
}

func fillDStackPtrBitmap(pkg *hir.Package, tid hir.TypeID, baseOff int64, ptrSize int64, uintptrEscapes bool, bm *uint64, depth int) bool {
	if depth > 16 || pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return false
	}
	td := &pkg.Types[tid]
	setBit := func(off int64) bool {
		if off < 0 || off%ptrSize != 0 {
			return false
		}
		w := off / ptrSize
		if w < 0 || w >= 64 {
			return false
		}
		*bm |= uint64(1) << uint(w)
		return true
	}
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature, hir.TypeString, hir.TypeSlice:
		return setBit(baseOff)
	case hir.TypeInterface:
		return setBit(baseOff) && setBit(baseOff+ptrSize)
	case hir.TypeStruct, hir.TypeTuple:
		for _, f := range td.Fields {
			if !fillDStackPtrBitmap(pkg, f.Type, baseOff+f.Offset, ptrSize, uintptrEscapes, bm, depth+1) {
				return false
			}
		}
		return true
	case hir.TypeArray:
		if td.Len <= 0 || !td.HasPointers {
			return true
		}
		if td.Elem == 0 || int(td.Elem) >= len(pkg.Types) {
			return false
		}
		esz := pkg.Types[td.Elem].Size
		if esz <= 0 {
			return false
		}
		for i := int64(0); i < td.Len; i++ {
			if !fillDStackPtrBitmap(pkg, td.Elem, baseOff+i*esz, ptrSize, uintptrEscapes, bm, depth+1) {
				return false
			}
		}
		return true
	case hir.TypeUintptr:
		if uintptrEscapes {
			return setBit(baseOff)
		}
		return true
	case hir.TypeBool, hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64,
		hir.TypeFloat32, hir.TypeFloat64, hir.TypeComplex64, hir.TypeComplex128:
		return true
	default:
		return !td.HasPointers
	}
}

func isDirectIfaceKind(pkg *hir.Package, tid hir.TypeID, depth int) bool {
	if depth > 16 || pkg == nil || tid == 0 || int(tid) >= len(pkg.Types) {
		return false
	}
	td := &pkg.Types[tid]
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		return true
	case hir.TypeArray:
		return td.Len == 1 && isDirectIfaceKind(pkg, td.Elem, depth+1)
	case hir.TypeStruct:
		return len(td.Fields) == 1 && isDirectIfaceKind(pkg, td.Fields[0].Type, depth+1)
	default:
		return false
	}
}

func computeCycleBlocks(fn *mir.Func) []bool {
	return mir.ComputeCycleBlocks(fn)
}

func isRematConstAddr(fn *mir.Func, vid mir.ValueID) bool {
	if int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.Op == mir.OpFieldAddr {
		return true
	}
	if v.Op == mir.OpUnsafeAdd {
		args := fn.ValueArgs(vid)
		return len(args) >= 2 && int(args[1]) < len(fn.Values) && fn.Values[args[1]].Op == mir.OpConstInt
	}
	return false
}

func promoteUnsafeAllocasForStackless(fn *mir.Func, pkg *hir.Package, sites []mir.ValueID, ptrSize int64, ext *ExternalMaySuspend, debugOut io.Writer, allowDStack bool) mir.ValueID {
	nVals := len(fn.Values)
	if nVals == 0 || len(sites) == 0 {
		return mir.NoValue
	}

	isSelScratch := func(v *mir.Value) bool {
		return strings.HasPrefix(v.AuxSym, ".sel_v_") || strings.HasPrefix(v.AuxSym, ".sel_ok_")
	}

	// Track which OpAlloc each pointer value is derived from.
	rootAlloc := make([]mir.ValueID, nVals)
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc && !isSelScratch(&fn.Values[i]) {
			rootAlloc[i] = mir.ValueID(i)
		}
	}
	// Propagate through pointer-derivation ops until fixpoint.
	for changed := true; changed; {
		changed = false
		for i := range fn.Values {
			if rootAlloc[i] != mir.NoValue {
				continue
			}
			v := &fn.Values[i]
			switch v.Op {
			case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpMakeClosure:
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) >= 1 && int(args[0]) < nVals && rootAlloc[args[0]] != mir.NoValue {
					rootAlloc[i] = rootAlloc[args[0]]
					changed = true
				}
			case mir.OpCall:
				if v.AuxSym == "internal/abi.NoEscape" || v.AuxSym == "runtime.noescape" {
					args := fn.ValueArgs(mir.ValueID(i))
					if len(args) >= 1 && int(args[0]) < nVals && rootAlloc[args[0]] != mir.NoValue {
						rootAlloc[i] = rootAlloc[args[0]]
						changed = true
					}
				}
			case mir.OpPhi:
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for _, a := range fn.ValueArgs(mir.ValueID(i)) {
					if int(a) < nVals && rootAlloc[a] != mir.NoValue {
						rootAlloc[i] = rootAlloc[a]
						changed = true
						break
					}
				}
			}
		}
	}

	liveAcross := computeLiveAcrossSuspends(fn, sites)
	liveSet := make(map[mir.ValueID]bool, len(liveAcross))
	for _, vid := range liveAcross {
		liveSet[vid] = true
	}
	unwindBlks := computeUnwindBlocks(fn)
	liveAllocSet := computeLiveAllocsAcrossSuspends(fn, sites, liveAcross, unwindBlks)
	siteSet := make(map[mir.ValueID]bool, len(sites))
	for _, s := range sites {
		siteSet[s] = true
	}

	nBlks := len(fn.Blocks)
	hasUnwindSuspend := false
	preds := make([][]mir.BlockID, nBlks)
	for bi := range fn.Blocks {
		for _, succ := range fn.Blocks[bi].Succs {
			if int(succ) < nBlks {
				preds[succ] = append(preds[succ], mir.BlockID(bi))
			}
		}
	}
	blockCanReachSite := make([]bool, nBlks)
	lastSitePosInBlock := make([]int, nBlks)
	for i := range lastSitePosInBlock {
		lastSitePosInBlock[i] = -1
	}
	valPosInBlock := make([]int, nVals)
	for bi := range fn.Blocks {
		for pos, vid := range fn.Blocks[bi].Values {
			if int(vid) < nVals {
				valPosInBlock[vid] = pos
			}
		}
	}
	var siteQ []mir.BlockID
	for _, s := range sites {
		if int(s) >= nVals {
			continue
		}
		sb := fn.Values[s].Block
		if int(sb) < nBlks {
			if unwindBlks[sb] {
				hasUnwindSuspend = true
			}
			if valPosInBlock[s] > lastSitePosInBlock[sb] {
				lastSitePosInBlock[sb] = valPosInBlock[s]
			}
			if !blockCanReachSite[sb] {
				blockCanReachSite[sb] = true
				siteQ = append(siteQ, sb)
			}
		}
	}
	for head := 0; head < len(siteQ); head++ {
		cur := siteQ[head]
		for _, p := range preds[cur] {
			if !blockCanReachSite[p] {
				blockCanReachSite[p] = true
				siteQ = append(siteQ, p)
			}
		}
	}
	blockCanReachSiteAfter := make([]bool, nBlks)
	for bi := range fn.Blocks {
		for _, succ := range fn.Blocks[bi].Succs {
			if int(succ) < nBlks && blockCanReachSite[succ] {
				blockCanReachSiteAfter[bi] = true
				break
			}
		}
	}
	canReachSuspendAfter := func(uid mir.ValueID) bool {
		if hasUnwindSuspend || int(uid) >= nVals {
			return true
		}
		b := fn.Values[uid].Block
		if int(b) >= nBlks {
			return true
		}
		if blockCanReachSiteAfter[b] {
			return true
		}
		return lastSitePosInBlock[b] > valPosInBlock[uid]
	}

	// Build lightweight data-use index to recognize short-lived HIR multi-assign
	// temp pointer slots (`t0 = OpAlloc(*Field); OpStore(t0, &local.f); ...; OpStore(OpLoad(t0), val)`)
	// that never survive across a suspend site!
	dataUses := make([][]mir.ValueID, nVals)
	for i := range fn.Values {
		uv := &fn.Values[i]
		if uv.Op == mir.OpPhi && (uv.Flags&mir.FlagIsMem) != 0 {
			continue
		}
		uargs := fn.ValueArgs(mir.ValueID(i))
		nd := len(uargs)
		if uv.Op.RequiresMem() && nd > 0 {
			nd--
		}
		for k := 0; k < nd; k++ {
			if a := uargs[k]; int(a) < nVals {
				dataUses[a] = append(dataUses[a], mir.ValueID(i))
			}
		}
	}
	callArgProvenNoSelfPtr := func(uv *mir.Value, argIdx int, nData int) bool {
		if argIdx < 0 || argIdx >= 63 || ext == nil {
			return false
		}
		bit := uint64(1) << uint(argIdx)
		switch uv.Op {
		case mir.OpCall, mir.OpForeignCall:
			if ext.NoSelfPtrMask != nil && uv.AuxSym != "" {
				return (ext.NoSelfPtrMask(uv.AuxSym) & bit) != 0
			}
		case mir.OpIfaceInvoke:
			if ext.IfaceNoSelfPtrMask != nil && uv.AuxSym != "" && nData > 0 {
				return (ext.IfaceNoSelfPtrMask(stripPkgQualMethod(uv.AuxSym), nData) & bit) != 0
			}
		}
		return false
	}
	isSafeNonSuspendingCallUse := func(ra, uid mir.ValueID, uv *mir.Value, argIdx int, nData int) bool {
		if siteSet[uid] {
			return false
		}
		if uv.Op == mir.OpCall || uv.Op == mir.OpForeignCall {
			switch uv.AuxSym {
			case "runtime.mapaccess1", "runtime.mapaccess2",
				"runtime.mapaccess1_fast32", "runtime.mapaccess2_fast32",
				"runtime.mapaccess1_fast64", "runtime.mapaccess2_fast64",
				"runtime.mapaccess1_faststr", "runtime.mapaccess2_faststr",
				"__llgo2_str_eq", "__llgo2_str_concat", "__llgo2_str_cmp", "__llgo2_rtype_eq",
				"runtime.memequal", "runtime.strequal":
				return true
			}
		}
		isKnownNoSelfPtrHelper := func(op mir.Op, sym string) bool {
			if op != mir.OpCall && op != mir.OpForeignCall {
				return false
			}
			switch sym {
			case "reflect.(*abiSeq).stepsForValue",
				"reflect.storeRcvr",
				"reflect.intToReg", "reflect.intFromReg",
				"reflect.floatToReg", "reflect.floatFromReg",
				"reflect.call", "runtime.reflectcall",
				"internal/abi.(*RegArgs).Dump",
				"reflect.typedmemmove", "reflect.typedmemclr",
				"reflect.typedmemclrpartial", "reflect.memmove":
				return true
			}
			return false
		}
		provenNoSelfPtr := callArgProvenNoSelfPtr(uv, argIdx, nData)
		// If &ra (where ra is pointer-containing and live across a suspend site)
		// is passed to a mutating call BEFORE a reachable suspend site, that call
		// can initialize self-pointers inside ra which break on suspend/resume.
		// Whole-program NoSelfPtrMask (and known stdlib helpers) prove no self-pointer
		// can be installed and &ra cannot escape or alias into the return value.
		if int(ra) < nVals && liveAllocSet[ra] && canReachSuspendAfter(uid) &&
			!provenNoSelfPtr && !isKnownNoSelfPtrHelper(uv.Op, uv.AuxSym) {
			if _, _, raHasPtr := typeLayoutInfo(pkg, fn.Values[ra].Type, ptrSize); raHasPtr {
				return false
			}
		}
		if provenNoSelfPtr {
			return true
		}
		if !liveSet[uid] {
			return true
		}
		_, _, retHasPtr := typeLayoutInfo(pkg, uv.Type, ptrSize)
		if !retHasPtr {
			return true
		}
		if uv.Op == mir.OpCall || uv.Op == mir.OpForeignCall {
			switch uv.AuxSym {
			case "runtime.mapassign", "runtime.mapassign_fast32",
				"runtime.mapassign_fast64", "runtime.mapassign_faststr",
				"runtime.mapdelete", "runtime.mapdelete_fast32",
				"runtime.mapdelete_fast64", "runtime.mapdelete_faststr",
				"runtime.llgo2MapIterNext",
				"internal/runtime/maps.(*Iter).Next":
				return true
			}
		}
		return false
	}
	var isSafeTempSlot func(dst mir.ValueID, visiting map[mir.ValueID]bool) bool
	var checkAddrUses func(addr mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool
	var checkLoadedUses func(val mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool

	checkLoadedUses = func(val mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool {
		if int(val) >= nVals || liveSet[val] {
			return false
		}
		if visitedVal[val] {
			return true
		}
		visitedVal[val] = true
		for _, uid := range dataUses[val] {
			uv := &fn.Values[uid]
			uargs := fn.ValueArgs(uid)
			nd := len(uargs)
			if uv.Op.RequiresMem() && nd > 0 {
				nd--
			}
			for k := 0; k < nd; k++ {
				if uargs[k] != val {
					continue
				}
				switch uv.Op {
				case mir.OpLoad, mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpFieldExtract, mir.OpSliceIndex:
					if k != 0 || !checkLoadedUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpPhi:
					if (uv.Flags&mir.FlagIsMem) != 0 || !checkLoadedUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpStringLen, mir.OpSliceCap, mir.OpNilCheck:
					if k != 0 {
						return false
					}
				case mir.OpStore, mir.OpWriteBarrier:
					if k == 0 {
						if len(uargs) >= 2 && uargs[1] == val {
							return false
						}
						continue
					}
					if k == 1 && len(uargs) >= 2 && isSafeTempSlot(uargs[0], visiting) {
						continue
					}
					return false
				case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
					if !isSafeNonSuspendingCallUse(mir.NoValue, uid, uv, k, nd) {
						return false
					}
				default:
					return false
				}
			}
		}
		return true
	}

	checkAddrUses = func(addr mir.ValueID, visiting map[mir.ValueID]bool, visitedVal map[mir.ValueID]bool) bool {
		if int(addr) >= nVals {
			return false
		}
		for _, uid := range dataUses[addr] {
			uv := &fn.Values[uid]
			uargs := fn.ValueArgs(uid)
			nd := len(uargs)
			if uv.Op.RequiresMem() && nd > 0 {
				nd--
			}
			for k := 0; k < nd; k++ {
				if uargs[k] != addr {
					continue
				}
				switch uv.Op {
				case mir.OpStore, mir.OpWriteBarrier:
					if k == 0 {
						if len(uargs) >= 2 && uargs[1] == addr {
							return false
						}
						continue
					}
					if k == 1 && len(uargs) >= 2 && isSafeTempSlot(uargs[0], visiting) {
						continue
					}
					return false
				case mir.OpLoad:
					if k != 0 || !checkLoadedUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert:
					if k != 0 || liveSet[uid] || !checkAddrUses(uid, visiting, visitedVal) {
						return false
					}
				case mir.OpStringLen, mir.OpSliceCap, mir.OpNilCheck, mir.OpClear:
					if k != 0 {
						return false
					}
				case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
					if uv.Op == mir.OpCall && (uv.AuxSym == "internal/abi.NoEscape" || uv.AuxSym == "runtime.noescape") && k == 0 {
						if liveSet[uid] || !checkAddrUses(uid, visiting, visitedVal) {
							return false
						}
						continue
					}
					if !isSafeNonSuspendingCallUse(rootAlloc[addr], uid, uv, k, nd) {
						return false
					}
				default:
					return false
				}
			}
		}
		return true
	}

	isSafeTempSlot = func(dst mir.ValueID, visiting map[mir.ValueID]bool) bool {
		if int(dst) >= nVals || fn.Values[dst].Op != mir.OpAlloc || isSelScratch(&fn.Values[dst]) || liveAllocSet[dst] {
			return false
		}
		if visiting[dst] {
			return true
		}
		visiting[dst] = true
		defer delete(visiting, dst)
		return checkAddrUses(dst, visiting, make(map[mir.ValueID]bool))
	}

	safeTempSlotCache := make(map[mir.ValueID]bool)
	isSafeShortTempPtrSlot := func(dst mir.ValueID) bool {
		if res, ok := safeTempSlotCache[dst]; ok {
			return res
		}
		res := isSafeTempSlot(dst, make(map[mir.ValueID]bool))
		safeTempSlotCache[dst] = res
		return res
	}

	unsafeAlloc := make(map[mir.ValueID]bool)
	unsafeUseBlks := make(map[mir.ValueID][]mir.BlockID)
	dbgPromote := debugOut != nil
	unsafeWhy := make(map[mir.ValueID]string)
	markUnsafe := func(ra mir.ValueID, blk mir.BlockID, why string) {
		unsafeAlloc[ra] = true
		unsafeUseBlks[ra] = append(unsafeUseBlks[ra], blk)
		if dbgPromote && unsafeWhy[ra] == "" {
			unsafeWhy[ra] = why
		}
	}

	// Rule 1: Any derived pointer live across a suspend site forces promotion,
	// EXCEPT direct `OpFieldAddr(OpAlloc, idx)` (which is a pure constant-offset
	// address of a stack local that resolveVal re-materializes cheaply on demand!).
	for _, vid := range liveAcross {
		if int(vid) < nVals && rootAlloc[vid] != mir.NoValue {
			v := &fn.Values[vid]
			if v.Op == mir.OpAlloc {
				continue
			}
			if v.Op == mir.OpFieldAddr {
				fargs := fn.ValueArgs(vid)
				if len(fargs) >= 1 && int(fargs[0]) < nVals && fn.Values[fargs[0]].Op == mir.OpAlloc {
					continue
				}
			}
			if dbgPromote {
				markUnsafe(rootAlloc[vid], v.Block, fmt.Sprintf("rule1:live_v%d(%v)", vid, v.Op))
			} else {
				markUnsafe(rootAlloc[vid], v.Block, "")
			}
		}
	}

	// Rule 2: Any use of an OpAlloc or derived pointer other than direct OpLoad/OpStore dst
	// (or non-suspending call whose result does not live across a suspend).
	for i := range fn.Values {
		vid := mir.ValueID(i)
		v := &fn.Values[i]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
			continue
		}
		args := fn.ValueArgs(vid)
		nData := len(args)
		if v.Op.RequiresMem() && nData > 0 {
			nData--
		}
		for k := 0; k < nData; k++ {
			a := args[k]
			if int(a) >= nVals || rootAlloc[a] == mir.NoValue {
				continue
			}
			ra := rootAlloc[a]
			switch v.Op {
			case mir.OpLoad:
				if k == 0 {
					continue
				}
			case mir.OpStore, mir.OpWriteBarrier:
				if k == 0 {
					continue
				}
				if k == 1 && len(args) >= 2 && isSafeShortTempPtrSlot(args[0]) {
					continue
				}
			case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpUnsafeAdd, mir.OpSliceSub, mir.OpConvert, mir.OpNilCheck, mir.OpMakeClosure:
				if k == 0 {
					continue
				}
			case mir.OpMapGet, mir.OpMapSet, mir.OpMapDelete, mir.OpMapLen, mir.OpCopy, mir.OpClear:
				continue
			case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
				if v.Op == mir.OpCall && (v.AuxSym == "internal/abi.NoEscape" || v.AuxSym == "runtime.noescape") && k == 0 {
					continue
				}
				// Passing &local to a suspend site is unsafe; passing &local to a
				// non-suspending call is safe if its result does not survive a suspend,
				// OR its return type cannot carry a pointer, OR it is a known non-aliasing
				// runtime map/string/rtti lookup (never returns &key).
				if isSafeNonSuspendingCallUse(ra, vid, v, k, nData) {
					continue
				}
			}
			if dbgPromote {
				markUnsafe(ra, v.Block, fmt.Sprintf("rule2:use_v%d(%v,%s,k=%d,site=%v,live=%v)", vid, v.Op, v.AuxSym, k, siteSet[vid], liveSet[vid]))
			} else {
				markUnsafe(ra, v.Block, "")
			}
		}
	}

	// Promote unsafe OpAllocs:
	// 1. Cold-exit-only allocas stay on stack via TrySplitColdPromotedAlloc.
	// 2. Remaining non-escaping <=512B allocas on native 64-bit targets pack into
	//    ONE Per-G LIFO data side-stack frame (`__llgo2_dstack_push` / `pop`) —
	//    0 GC heap allocations, 0 write barriers, exact 64-bit GC bitmap scanning,
	//    100% suspend/resume + thread-migration + panic/recover safe!
	// 3. Any remaining ineligible allocas (>512B, unaligned ptrs, wasm/embedded,
	//    or tail-suspend passthroughs) promote to OpHeapAlloc + SinkColdHeapAllocs.
	promotedIDs := make([]mir.ValueID, 0, len(unsafeAlloc))
	for aid := range unsafeAlloc {
		promotedIDs = append(promotedIDs, aid)
	}
	sort.Slice(promotedIDs, func(i, j int) bool { return promotedIDs[i] < promotedIDs[j] })

	useDStack := allowDStack && canUseDStack(fn, ptrSize)
	uintptrEscapes := false
	if useDStack && pkg != nil {
		for i := range pkg.Funcs {
			if pkg.Str(pkg.Funcs[i].Sym) == fn.Name && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
				uintptrEscapes = true
				break
			}
		}
	}

	var returnedRoot map[mir.ValueID]bool
	var inCycle []bool
	if useDStack {
		inCycle = computeCycleBlocks(fn)
		if len(promotedIDs) > 0 {
			for bi := range fn.Blocks {
				rv := fn.Blocks[bi].RetVal
				if rv != mir.NoValue && int(rv) < nVals && rootAlloc[rv] != mir.NoValue {
					if returnedRoot == nil {
						returnedRoot = make(map[mir.ValueID]bool)
					}
					returnedRoot[rootAlloc[rv]] = true
				}
			}
		}
	}

	type dstackItem struct {
		aid     mir.ValueID
		blk     mir.BlockID
		sz      int64
		slotOff int64
		offC    mir.ValueID
		inCycle bool
	}
	type dstackSliceItem struct {
		sid     mir.ValueID
		blk     mir.BlockID
		lenID   mir.ValueID
		capID   mir.ValueID
		elemSz  int64
		totalSz int64
		slotOff int64
		offC    mir.ValueID
		ptrV    mir.ValueID
		inCycle bool
	}
	type dstackBoxItem struct {
		bid     mir.ValueID
		valID   mir.ValueID
		slotOff int64
		offC    mir.ValueID
		ptrV    mir.ValueID
	}
	var dstackItems []dstackItem
	var dstackSliceItems []dstackSliceItem
	var dstackBoxItems []dstackBoxItem
	var dstackSlabSize int64
	var dstackBitmap uint64
	inPlacePromoted := false

	for _, aid := range promotedIDs {
		v := &fn.Values[aid]
		sz, al, hasPtr := typeLayoutInfo(pkg, v.Type, ptrSize)

		// 1. Prefer Per-G LIFO data side-stack over GC heap promotion (including
		//    TrySplitColdPromotedAlloc, which still heap-allocates inside hot
		//    non-entry blocks such as post-guard function bodies!).
		if useDStack && !returnedRoot[aid] && v.Type != 0 && int(v.Type) < len(pkg.Types) {
			tdSz := pkg.Types[v.Type].Size
			if tdSz > 0 && tdSz <= 512 && al <= 16 {
				slotAlign := al
				if hasPtr && slotAlign < ptrSize {
					slotAlign = ptrSize
				}
				if slotAlign < 1 {
					slotAlign = 1
				}
				slotOff := alignUp(dstackSlabSize, slotAlign)
				if slotOff+tdSz <= 512 {
					candBM := dstackBitmap
					if fillDStackPtrBitmap(pkg, v.Type, slotOff, ptrSize, uintptrEscapes, &candBM, 0) {
						origBlk := v.Block
						cy := int(origBlk) < len(inCycle) && inCycle[origBlk]
						dstackItems = append(dstackItems, dstackItem{
							aid:     aid,
							blk:     origBlk,
							sz:      tdSz,
							slotOff: slotOff,
							inCycle: cy,
						})
						dstackSlabSize = slotOff + tdSz
						dstackBitmap = candBM
						if dbgPromote {
							fmt.Fprintf(debugOut, "[PROMOTE-DSTACK] %s: v%d (%s, sz=%d, off=%d, cy=%v) <= %s\n", fn.Name, aid, v.AuxSym, tdSz, slotOff, cy, unsafeWhy[aid])
						}
						continue
					}
				}
			}
		}

		// 2. Fallback for ineligible allocas (>512B, unaligned ptrs, wasm/embedded,
		//    or tail-suspend passthroughs): split cold-only exits first, else heap.
		if pass.TrySplitColdPromotedAlloc(fn, aid, sz, unsafeUseBlks[aid], rootAlloc) {
			if dbgPromote {
				fmt.Fprintf(debugOut, "[PROMOTE-SPLIT] %s: v%d (%s, sz=%d) <= %s\n", fn.Name, aid, v.AuxSym, sz, unsafeWhy[aid])
			}
			continue
		}

		if dbgPromote {
			fmt.Fprintf(debugOut, "[PROMOTE] %s: v%d (%s, sz=%d) <= %s\n", fn.Name, aid, v.AuxSym, sz, unsafeWhy[aid])
		}
		v = &fn.Values[aid]
		v.Op = mir.OpHeapAlloc
		v.AuxInt = sz
		v.Flags |= mir.FlagEscapes
		inPlacePromoted = true
	}

	// Exact per-instruction stack-buffer safety for $coro functions:
	// Short-lived stack-boxed interfaces (FlagStackBox), stack slices (FlagStackSlice),
	// stack appends (FlagStackAppend), stack maps (FlagStackMap), and stack map
	// iterators (OpMapIterInit) stay 0-alloc on M's OS stack UNLESS their value
	// (or any value derived from or stored into an alloca from them) can survive
	// across a suspend site!
	// When a non-loop constant-cap FlagStackSlice crosses a suspend site, pack its
	// backing array into the Per-G LIFO dstack slab (0 GC heap allocs!) instead of
	// falling back to GC heap allocation.
	nVals = len(fn.Values)
	hasStackProd := false
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpMapIterInit ||
			(v.Flags&(mir.FlagStackBox|mir.FlagStackSlice|mir.FlagStackAppend|mir.FlagStackMap)) != 0 {
			hasStackProd = true
			break
		}
	}
	if hasStackProd {
		for pid := range fn.Values {
			pv := &fn.Values[pid]
			isStackBuf := pv.Op == mir.OpMapIterInit ||
				(pv.Flags&(mir.FlagStackBox|mir.FlagStackSlice|mir.FlagStackAppend|mir.FlagStackMap)) != 0
			if !isStackBuf {
				continue
			}
			tainted := make([]bool, nVals)
			tainted[pid] = true
			crosses := liveSet[mir.ValueID(pid)]
			for changed := true; changed && !crosses; {
				changed = false
				for i := range fn.Values {
					v := &fn.Values[i]
					if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
						continue
					}
					vid := mir.ValueID(i)
					args := fn.ValueArgs(vid)
					nData := len(args)
					if v.Op.RequiresMem() && nData > 0 {
						nData--
					}
					usesTainted := false
					for k := 0; k < nData; k++ {
						if int(args[k]) < nVals && tainted[args[k]] {
							usesTainted = true
							break
						}
					}
					if !usesTainted {
						continue
					}
					if siteSet[vid] {
						crosses = true
						break
					}
					switch v.Op {
					case mir.OpStore, mir.OpWriteBarrier:
						if len(args) >= 2 && int(args[1]) < nVals && tainted[args[1]] {
							dst := args[0]
							if int(dst) < nVals && fn.Values[dst].Op == mir.OpAlloc && !unsafeAlloc[dst] {
								if !tainted[dst] {
									tainted[dst] = true
									changed = true
									if liveAllocSet[dst] {
										crosses = true
									}
								}
							} else {
								crosses = true
							}
						}
					case mir.OpLoad:
						if len(args) >= 1 && int(args[0]) < nVals && tainted[args[0]] {
							if !tainted[vid] {
								tainted[vid] = true
								changed = true
								if liveSet[vid] {
									crosses = true
								}
							}
						}
					case mir.OpFieldAddr, mir.OpSliceElemAddr, mir.OpSliceSub, mir.OpSliceIndex,
						mir.OpUnsafeAdd, mir.OpUnsafeData, mir.OpUnsafeSlice, mir.OpUnsafeString,
						mir.OpConvert, mir.OpPackTuple, mir.OpExtractTuple, mir.OpFieldExtract,
						mir.OpMakeInterface, mir.OpTypeAssert, mir.OpSliceAppend, mir.OpSliceAppendSlice,
						mir.OpMapIterInit, mir.OpPhi:
						if !tainted[vid] {
							tainted[vid] = true
							changed = true
							if liveSet[vid] {
								crosses = true
							}
						}
					case mir.OpCall, mir.OpIfaceInvoke, mir.OpCallClosure, mir.OpForeignCall:
						if liveSet[vid] {
							_, _, retHasPtr := typeLayoutInfo(pkg, v.Type, ptrSize)
							if retHasPtr {
								crosses = true
							}
						}
					}
				}
			}
			if !crosses {
				for aid := range fn.Values {
					if tainted[aid] && fn.Values[aid].Op == mir.OpAlloc {
						if liveAllocSet[mir.ValueID(aid)] || unsafeAlloc[mir.ValueID(aid)] {
							crosses = true
							break
						}
					}
				}
			}
			if !crosses {
				continue
			}
			// Try packing a constant-cap FlagStackSlice (including loop-body non-escaping
			// variadic slices, zeroed per iteration via __llgo2_memclr) into the Per-G dstack slab!
			if useDStack && pkg != nil && pv.Op == mir.OpSliceMake && (pv.Flags&mir.FlagStackSlice) != 0 &&
				pv.Type != 0 && int(pv.Type) < len(pkg.Types) {
				sargs := fn.ValueArgs(mir.ValueID(pid))
				elemTid := pkg.Types[pv.Type].Elem
				if len(sargs) >= 3 && elemTid != 0 && int(elemTid) < len(pkg.Types) {
					lenID, capID := sargs[0], sargs[1]
					if int(lenID) < nVals && int(capID) < nVals &&
						fn.Values[lenID].Op == mir.OpConstInt && fn.Values[capID].Op == mir.OpConstInt &&
						fn.Values[lenID].AuxInt >= 0 && fn.Values[lenID].AuxInt <= fn.Values[capID].AuxInt &&
						fn.Values[capID].AuxInt > 0 {
						capVal := fn.Values[capID].AuxInt
						elemSz, elemAl, elemHasPtr := typeLayoutInfo(pkg, elemTid, ptrSize)
						if elemSz > 0 && elemAl <= 16 && capVal <= 64 && capVal*elemSz <= 256 {
							totalSz := capVal * elemSz
							slotAlign := elemAl
							if elemHasPtr && slotAlign < ptrSize {
								slotAlign = ptrSize
							}
							if slotAlign < 1 {
								slotAlign = 1
							}
							slotOff := alignUp(dstackSlabSize, slotAlign)
							if slotOff+totalSz <= 512 {
								candBM := dstackBitmap
								bmOK := true
								for k := int64(0); k < capVal; k++ {
									if !fillDStackPtrBitmap(pkg, elemTid, slotOff+k*elemSz, ptrSize, uintptrEscapes, &candBM, 0) {
										bmOK = false
										break
									}
								}
								if bmOK {
									cy := int(pv.Block) < len(inCycle) && inCycle[pv.Block]
									dstackSliceItems = append(dstackSliceItems, dstackSliceItem{
										sid:     mir.ValueID(pid),
										blk:     pv.Block,
										lenID:   lenID,
										capID:   capID,
										elemSz:  elemSz,
										totalSz: totalSz,
										slotOff: slotOff,
										inCycle: cy,
									})
									dstackSlabSize = slotOff + totalSz
									dstackBitmap = candBM
									if dbgPromote {
										fmt.Fprintf(debugOut, "[PROMOTE-DSTACK-SLICE] %s: v%d (len=%d, cap=%d, elemSz=%d, off=%d, cy=%v)\n", fn.Name, pid, fn.Values[lenID].AuxInt, capVal, elemSz, slotOff, cy)
									}
									continue
								}
							}
						}
					}
				}
			}
			// Try packing a non-escaping FlagStackBox (OpMakeInterface) crossing a suspend site
			// into the Per-G dstack slab (0 GC heap allocs, 0 write barriers)!
			if useDStack && pkg != nil && pv.Op == mir.OpMakeInterface && pv.AuxInt >= 0 &&
				(pv.Flags&mir.FlagStackBox) != 0 {
				margs := fn.ValueArgs(mir.ValueID(pid))
				if len(margs) == 1 && int(margs[0]) < nVals {
					valID := margs[0]
					boxTid := fn.Values[valID].Type
					if boxTid != 0 && int(boxTid) < len(pkg.Types) && !isDirectIfaceKind(pkg, boxTid, 0) {
						boxSz, boxAl, boxHasPtr := typeLayoutInfo(pkg, boxTid, ptrSize)
						if boxSz > 0 && boxSz <= 512 && boxAl <= 16 {
							slotAlign := boxAl
							if boxHasPtr && slotAlign < ptrSize {
								slotAlign = ptrSize
							}
							if slotAlign < 1 {
								slotAlign = 1
							}
							slotOff := alignUp(dstackSlabSize, slotAlign)
							if slotOff+boxSz <= 512 {
								candBM := dstackBitmap
								if fillDStackPtrBitmap(pkg, boxTid, slotOff, ptrSize, uintptrEscapes, &candBM, 0) {
									dstackBoxItems = append(dstackBoxItems, dstackBoxItem{
										bid:     mir.ValueID(pid),
										valID:   valID,
										slotOff: slotOff,
									})
									dstackSlabSize = slotOff + boxSz
									dstackBitmap = candBM
									if dbgPromote {
										fmt.Fprintf(debugOut, "[PROMOTE-DSTACK-BOX] %s: v%d (sz=%d, off=%d)\n", fn.Name, pid, boxSz, slotOff)
									}
									continue
								}
							}
						}
					}
				}
			}
			pv.Flags &^= mir.FlagStackBox | mir.FlagStackSlice | mir.FlagStackAppend | mir.FlagStackMap
			if pv.Op == mir.OpMapIterInit {
				pv.Flags |= mir.FlagEscapes
			}
		}
	}

	// Emit Per-G data side-stack push/pop and rewrite packed OpAllocs + FlagStackSlices + FlagStackBoxes in-place.
	dstackEHAnchor := mir.NoValue
	if useDStack && (len(dstackItems) > 0 || len(dstackSliceItems) > 0 || len(dstackBoxItems) > 0 || len(unwindBlks) > 0) && len(fn.Blocks) > 0 {
		rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)
		int64Tid := ensureBasicType(pkg, hir.TypeInt64, 8, 8)
		uint64Tid := ensureBasicType(pkg, hir.TypeUint64, 8, 8)

		emitDetached := func(blk mir.BlockID, op mir.Op, typ hir.TypeID, auxInt int64, auxSym string, flags mir.ValueFlags, line uint32, args ...mir.ValueID) mir.ValueID {
			if op.ProducesMem() {
				flags |= mir.FlagIsMem
			}
			id := mir.ValueID(len(fn.Values))
			argOff := uint32(len(fn.Args))
			if len(args) > 0 {
				fn.Args = append(fn.Args, args...)
			}
			fn.Values = append(fn.Values, mir.Value{
				ID:     id,
				Block:  blk,
				Op:     op,
				Type:   typ,
				AuxInt: auxInt,
				AuxSym: auxSym,
				ArgOff: argOff,
				ArgLen: uint16(len(args)),
				Flags:  flags,
				Line:   line,
			})
			return id
		}

		rewireMemUses := func(oldMem, newMem, skipID mir.ValueID) {
			for u := range fn.Values {
				uid := mir.ValueID(u)
				if uid == skipID || uid == newMem {
					continue
				}
				uv := &fn.Values[u]
				if uv.ArgLen == 0 {
					continue
				}
				if uv.Op == mir.OpPhi && (uv.Flags&mir.FlagIsMem) != 0 {
					for k := uint32(0); k < uint32(uv.ArgLen); k++ {
						if fn.Args[uv.ArgOff+k] == oldMem {
							fn.Args[uv.ArgOff+k] = newMem
						}
					}
				} else if uv.Op.RequiresMem() {
					last := uv.ArgOff + uint32(uv.ArgLen) - 1
					if fn.Args[last] == oldMem {
						fn.Args[last] = newMem
					}
				}
			}
			for b2 := range fn.Blocks {
				if fn.Blocks[b2].TermMem == oldMem {
					fn.Blocks[b2].TermMem = newMem
				}
			}
		}

		// Find splice point in Block 0 immediately after OpInitMem and leading OpParams.
		b0Vals := fn.Blocks[0].Values
		insertPos := 0
		for insertPos < len(b0Vals) {
			op := fn.Values[b0Vals[insertPos]].Op
			if op == mir.OpInitMem || op == mir.OpParam {
				insertPos++
				continue
			}
			break
		}

		if len(dstackItems) > 0 || len(dstackSliceItems) > 0 || len(dstackBoxItems) > 0 {
			const hdrSize = int64(32)
			payAligned := (dstackSlabSize + 7) &^ 7
			payC := emitDetached(0, mir.OpConstInt, int64Tid, payAligned, "", 0, 0)
			bmC := emitDetached(0, mir.OpConstInt, uint64Tid, int64(dstackBitmap), "", 0, 0)
			dsFrame := emitDetached(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_dstack_push", mir.FlagNonBlocking|mir.FlagNonNil, 0, payC, bmC, 0)
			curPrefixMem := dsFrame
			prefix := make([]mir.ValueID, 0, 4+len(dstackItems)+2*len(dstackSliceItems)+2*len(dstackBoxItems))
			prefix = append(prefix, payC, bmC, dsFrame)
			if len(unwindBlks) > 0 {
				dstackEHAnchor = dsFrame
				ehAncCall := emitDetached(0, mir.OpForeignCall, 0, 0, "__llgo2_dstack_eh_anchor", mir.FlagNonBlocking, 0, dsFrame, curPrefixMem)
				curPrefixMem = ehAncCall
				prefix = append(prefix, ehAncCall)
			}
			for i := range dstackItems {
				offC := emitDetached(0, mir.OpConstInt, int64Tid, hdrSize+dstackItems[i].slotOff, "", 0, 0)
				dstackItems[i].offC = offC
				prefix = append(prefix, offC)
			}
			for i := range dstackSliceItems {
				offC := emitDetached(0, mir.OpConstInt, int64Tid, hdrSize+dstackSliceItems[i].slotOff, "", 0, 0)
				ptrV := emitDetached(0, mir.OpUnsafeAdd, rawPtrTid, 0, "", mir.FlagNonNil, 0, dsFrame, offC)
				dstackSliceItems[i].offC = offC
				dstackSliceItems[i].ptrV = ptrV
				prefix = append(prefix, offC, ptrV)
			}
			for i := range dstackBoxItems {
				offC := emitDetached(0, mir.OpConstInt, int64Tid, hdrSize+dstackBoxItems[i].slotOff, "", 0, 0)
				ptrV := emitDetached(0, mir.OpUnsafeAdd, rawPtrTid, 0, "", mir.FlagNonNil, 0, dsFrame, offC)
				dstackBoxItems[i].offC = offC
				dstackBoxItems[i].ptrV = ptrV
				prefix = append(prefix, offC, ptrV)
			}
			rewireMemUses(0, curPrefixMem, dsFrame)
			newB0 := make([]mir.ValueID, 0, len(b0Vals)+len(prefix))
			newB0 = append(newB0, b0Vals[:insertPos]...)
			newB0 = append(newB0, prefix...)
			newB0 = append(newB0, b0Vals[insertPos:]...)
			fn.Blocks[0].Values = newB0

			// Rewrite each packed suspend-crossing FlagStackSlice in-place to
			// OpUnsafeSlice(ptrV, len, mem) (or 4-arg (ptrV, len, cap, mem) when len != cap).
			// For loop-body slices, zero-clear the slot before OpUnsafeSlice via __llgo2_memclr.
			type beforeSplice struct {
				szC mir.ValueID
				clr mir.ValueID
			}
			var spliceBefore map[mir.ValueID]beforeSplice
			for i := range dstackSliceItems {
				it := dstackSliceItems[i]
				sv := &fn.Values[it.sid]
				oldMem := fn.Args[sv.ArgOff+uint32(sv.ArgLen)-1]
				origLine := sv.Line
				sliceMem := oldMem
				if it.inCycle {
					szC := emitDetached(it.blk, mir.OpConstInt, int64Tid, it.totalSz, "", 0, origLine)
					clr := emitDetached(it.blk, mir.OpForeignCall, 0, 0, "__llgo2_memclr", mir.FlagNonBlocking, origLine, it.ptrV, szC, oldMem)
					sliceMem = clr
					if spliceBefore == nil {
						spliceBefore = make(map[mir.ValueID]beforeSplice)
					}
					spliceBefore[it.sid] = beforeSplice{szC: szC, clr: clr}
				}
				argOff := uint32(len(fn.Args))
				if it.capID != mir.NoValue && it.capID != it.lenID && fn.Values[it.lenID].AuxInt != fn.Values[it.capID].AuxInt {
					fn.Args = append(fn.Args, it.ptrV, it.lenID, it.capID, sliceMem)
					sv = &fn.Values[it.sid]
					sv.ArgLen = 4
				} else {
					fn.Args = append(fn.Args, it.ptrV, it.lenID, sliceMem)
					sv = &fn.Values[it.sid]
					sv.ArgLen = 3
				}
				sv.Op = mir.OpUnsafeSlice
				sv.AuxInt = it.elemSz
				sv.ArgOff = argOff
				sv.Flags = mir.FlagInBounds | mir.FlagNonNil | mir.FlagIsMem
			}
			if len(spliceBefore) > 0 {
				for bi := range fn.Blocks {
					bv := fn.Blocks[bi].Values
					need := false
					for _, vid := range bv {
						if _, ok := spliceBefore[vid]; ok {
							need = true
							break
						}
					}
					if !need {
						continue
					}
					nbv := make([]mir.ValueID, 0, len(bv)+4)
					for _, vid := range bv {
						if sp, ok := spliceBefore[vid]; ok {
							nbv = append(nbv, sp.szC, sp.clr)
						}
						nbv = append(nbv, vid)
					}
					fn.Blocks[bi].Values = nbv
				}
			}

			// Rewrite each packed suspend-crossing FlagStackBox in-place to FlagDStackBox
			// with args = [valID, ptrV] so lowerMakeInterface stores directly into dstack.
			for i := range dstackBoxItems {
				it := dstackBoxItems[i]
				argOff := uint32(len(fn.Args))
				fn.Args = append(fn.Args, it.valID, it.ptrV)
				bv := &fn.Values[it.bid]
				bv.ArgOff = argOff
				bv.ArgLen = 2
				bv.Flags = (bv.Flags &^ mir.FlagStackBox) | mir.FlagDStackBox
			}

			// Rewrite each packed OpAlloc in-place to OpUnsafeAdd(dsFrame, 32+slotOff).
			// For loop-body allocas, zero-clear the slot on each loop iteration via
			// inline __llgo2_memclr (LLVM DSE eliminates dead zero stores).
			type afterSplice struct {
				szC mir.ValueID
				clr mir.ValueID
			}
			var spliceAfter map[mir.ValueID]afterSplice
			for i := range dstackItems {
				it := dstackItems[i]
				av := &fn.Values[it.aid]
				oldMem := fn.Args[av.ArgOff+uint32(av.ArgLen)-1]
				origLine := av.Line
				argOff := uint32(len(fn.Args))
				fn.Args = append(fn.Args, dsFrame, it.offC)
				av = &fn.Values[it.aid]
				av.Op = mir.OpUnsafeAdd
				av.Type = rawPtrTid
				av.AuxInt = 0
				av.ArgOff = argOff
				av.ArgLen = 2
				av.Flags = mir.FlagNonNil
				if it.inCycle {
					szC := emitDetached(it.blk, mir.OpConstInt, int64Tid, it.sz, "", 0, origLine)
					clr := emitDetached(it.blk, mir.OpForeignCall, 0, 0, "__llgo2_memclr", mir.FlagNonBlocking, origLine, it.aid, szC, oldMem)
					rewireMemUses(it.aid, clr, mir.NoValue)
					if spliceAfter == nil {
						spliceAfter = make(map[mir.ValueID]afterSplice)
					}
					spliceAfter[it.aid] = afterSplice{szC: szC, clr: clr}
				} else {
					rewireMemUses(it.aid, oldMem, mir.NoValue)
				}
			}
			if len(spliceAfter) > 0 {
				for bi := range fn.Blocks {
					bv := fn.Blocks[bi].Values
					need := false
					for _, vid := range bv {
						if _, ok := spliceAfter[vid]; ok {
							need = true
							break
						}
					}
					if !need {
						continue
					}
					nbv := make([]mir.ValueID, 0, len(bv)+4)
					for _, vid := range bv {
						nbv = append(nbv, vid)
						if sp, ok := spliceAfter[vid]; ok {
							nbv = append(nbv, sp.szC, sp.clr)
						}
					}
					fn.Blocks[bi].Values = nbv
				}
			}

			// Emit __llgo2_dstack_pop(dsFrame) before TermReturn in every reachable return block.
			dt := mir.ComputeDomTree(fn)
			for bi := range fn.Blocks {
				if bi != 0 && dt.IDom[bi] == mir.NoBlock {
					continue
				}
				b := &fn.Blocks[bi]
				if b.Term == mir.TermReturn {
					popID := emitDetached(b.ID, mir.OpForeignCall, 0, 0, "__llgo2_dstack_pop", mir.FlagNonBlocking, 0, dsFrame, b.TermMem)
					b.Values = append(b.Values, popID)
					b.TermMem = popID
				}
			}
		} else if len(unwindBlks) > 0 {
			// No dstack slab in this function, but it has defer/unwind and may suspend
			// with a child's dstack frame on top: capture entry dstack_top so coro.dispatch
			// restores the exact EH unwind anchor before resuming any child!
			ehAnchor := emitDetached(0, mir.OpForeignCall, rawPtrTid, 0, "__llgo2_dstack_get_top", mir.FlagNonBlocking, 0, 0)
			dstackEHAnchor = ehAnchor
			rewireMemUses(0, ehAnchor, ehAnchor)
			newB0 := make([]mir.ValueID, 0, len(b0Vals)+1)
			newB0 = append(newB0, b0Vals[:insertPos]...)
			newB0 = append(newB0, ehAnchor)
			newB0 = append(newB0, b0Vals[insertPos:]...)
			fn.Blocks[0].Values = newB0
		}
	}

	// Sink any promoted Block-0 OpHeapAlloc that is only used inside a cold/non-loop
	// branch (e.g. error cleanup or guest-event path) down to its LCA dominator block
	// so the hot fast path never allocates it!
	if inPlacePromoted {
		pass.SinkColdHeapAllocs(fn)
	}
	return dstackEHAnchor
}

// computeLiveAllocsAcrossSuspends determines the exact set of OpAlloc slots whose
// stored value can cross a suspend site or be read during defer panic unwind.
//
// For simple direct-Load/Store allocas (the common case for Go local variables
// that remain stack allocas), a backward search from each OpLoad stopping at
// dominating full overwrites (OpStore/OpWriteBarrier to the exact alloca) or the
// OpAlloc itself proves whether ANY stored value actually crosses a suspend.
// This eliminates false GC retention when a temporary pointer alloca is written
// and read strictly before runtime.GC() / a subsequent suspend site.
func computeLiveAllocsAcrossSuspends(
	fn *mir.Func,
	sites []mir.ValueID,
	liveAcross []mir.ValueID,
	unwindBlks map[mir.BlockID]bool,
) map[mir.ValueID]bool {
	nVals := len(fn.Values)
	nBlks := len(fn.Blocks)
	live := make(map[mir.ValueID]bool)
	if nVals == 0 || nBlks == 0 {
		return live
	}

	isSelScratch := func(v *mir.Value) bool {
		return strings.HasPrefix(v.AuxSym, ".sel_v_") || strings.HasPrefix(v.AuxSym, ".sel_ok_")
	}

	isAlloc := make([]bool, nVals)
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc && !isSelScratch(&fn.Values[i]) {
			isAlloc[i] = true
		}
	}

	liveAcrossSet := make(map[mir.ValueID]bool, len(liveAcross))
	for _, vid := range liveAcross {
		liveAcrossSet[vid] = true
	}

	isSuspend := make([]bool, nVals)
	for _, s := range sites {
		if int(s) < nVals {
			isSuspend[s] = true
		}
	}

	// Track predecessor CFG edges and classify every use of each OpAlloc.
	preds := make([][]int, nBlks)
	complexAlloc := make([]bool, nVals)
	type loadLoc struct {
		blk int
		pos int
	}
	allocLoads := make([][]loadLoc, nVals)

	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		inUnwind := unwindBlks[b.ID]
		for _, s := range b.Succs {
			si := int(s)
			if si >= 0 && si < nBlks {
				preds[si] = append(preds[si], bi)
			}
		}
		for pos, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if int(a) >= nVals || !isAlloc[a] {
					continue
				}
				if inUnwind {
					live[a] = true
				}
				if v.Op == mir.OpLoad && k == 0 {
					allocLoads[a] = append(allocLoads[a], loadLoc{blk: bi, pos: pos})
				} else if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && k == 0 {
					// Full overwrite of the alloca slot — tracked during backward scan.
				} else {
					complexAlloc[a] = true
				}
			}
		}
		if b.Cond != mir.NoValue && int(b.Cond) < nVals && isAlloc[b.Cond] {
			complexAlloc[b.Cond] = true
			if inUnwind {
				live[b.Cond] = true
			}
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && isAlloc[b.RetVal] {
			complexAlloc[b.RetVal] = true
			if inUnwind {
				live[b.RetVal] = true
			}
		}
	}

	visited := make([]uint32, nBlks)
	var epoch uint32
	work := make([]int, 0, 32)

	isFullStoreTo := func(vid, aid mir.ValueID) bool {
		v := &fn.Values[vid]
		if v.Op != mir.OpStore && v.Op != mir.OpWriteBarrier {
			return false
		}
		args := fn.ValueArgs(vid)
		return len(args) >= 2 && args[0] == aid
	}

	for i := 0; i < nVals; i++ {
		if !isAlloc[i] {
			continue
		}
		aid := mir.ValueID(i)
		if live[aid] {
			continue
		}
		if complexAlloc[i] {
			if liveAcrossSet[aid] {
				live[aid] = true
			}
			continue
		}
		loads := allocLoads[i]
		if len(loads) == 0 {
			continue
		}
		// Backward search from each direct OpLoad(aid) stopping at full stores or aid itself.
		epoch++
		if epoch == 0 {
			for k := range visited {
				visited[k] = 0
			}
			epoch = 1
		}
		work = work[:0]
		crossed := false
		for _, ld := range loads {
			b := &fn.Blocks[ld.blk]
			killed := false
			for p := ld.pos - 1; p >= 0; p-- {
				pvid := b.Values[p]
				if pvid == aid || isFullStoreTo(pvid, aid) {
					killed = true
					break
				}
				if isSuspend[pvid] {
					crossed = true
					break
				}
			}
			if crossed {
				break
			}
			if !killed {
				for _, pr := range preds[ld.blk] {
					if visited[pr] != epoch {
						visited[pr] = epoch
						work = append(work, pr)
					}
				}
			}
		}
		for !crossed && len(work) > 0 {
			bi := work[len(work)-1]
			work = work[:len(work)-1]
			b := &fn.Blocks[bi]
			killed := false
			for p := len(b.Values) - 1; p >= 0; p-- {
				pvid := b.Values[p]
				if pvid == aid || isFullStoreTo(pvid, aid) {
					killed = true
					break
				}
				if isSuspend[pvid] {
					crossed = true
					break
				}
			}
			if crossed {
				break
			}
			if !killed {
				for _, pr := range preds[bi] {
					if visited[pr] != epoch {
						visited[pr] = epoch
						work = append(work, pr)
					}
				}
			}
		}
		if crossed {
			live[aid] = true
		}
	}
	return live
}

// computeUnwindBlocks identifies blocks reachable from defer.unwind so any OpAlloc
// read or surviving across panic unwind can be tracked accurately.
func computeUnwindBlocks(fn *mir.Func) map[mir.BlockID]bool {
	unwindBlks := make(map[mir.BlockID]bool)
	if len(fn.Blocks) == 0 {
		return unwindBlks
	}
	hasDeferPush := false
	for _, vid := range fn.Blocks[0].Values {
		if fn.Values[vid].Op == mir.OpDeferPush {
			hasDeferPush = true
			break
		}
	}
	if hasDeferPush && fn.Blocks[0].Term == mir.TermBranch && len(fn.Blocks[0].Succs) >= 2 {
		uw := fn.Blocks[0].Succs[1]
		unwindBlks[uw] = true
		q := []mir.BlockID{uw}
		for len(q) > 0 {
			cur := q[len(q)-1]
			q = q[:len(q)-1]
			for _, s := range fn.Blocks[cur].Succs {
				if !unwindBlks[s] {
					unwindBlks[s] = true
					q = append(q, s)
				}
			}
		}
	}
	return unwindBlks
}
