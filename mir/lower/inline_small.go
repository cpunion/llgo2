package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// inlineSmallFuncsInPlace runs a conservative, pure-Go MIR small-function
// inliner before LowerOps / LowerGCShadow (opt-in via UnitOptions.EnableSmallInline
// for non-LLVM backends such as Kova).
//
// Why this matters for non-LLVM backends:
//  1. Cross-package `AvailableExternally` helpers materialized by driver/inline.go
//     (e.g. binary.littleEndian.Uint32, sync.(*Mutex).Lock/Unlock, maps.(*Map).Used,
//     groupReference.ctrls, bits.*) are discarded by backends without LLVM's
//     available_externally linkage unless inlined at MIR level first.
//  2. Small multi-return / stack-slot Go helpers (e.g. (*Memory).load/readAccess,
//     FinishNativeAllocationsCount) are flattened before LowerGCShadow runs,
//     eliminating call boundaries and shadow frames across hot loops.
func inlineSmallFuncsInPlace(l *opsLowerer, optLevel backend.OptLevel) map[int]map[mir.BlockID]bool {
	if l == nil || l.unit == nil || optLevel < backend.OptO2 {
		return nil
	}
	unit := l.unit
	maxLeafVals := 124
	maxCoroVals := 32
	maxAddPerCaller := 1200
	if optLevel >= backend.OptO3 {
		maxLeafVals = 140
		maxAddPerCaller = 1500
	}
	var affectedByIdx map[int]map[mir.BlockID]bool

	// Run up to 4 rounds (early exit when unchanged) so 2-3 level helper chains
	// (e.g. Memory.load -> readAccess -> read -> Uint32, or access -> Address + size)
	// collapse cleanly into hot callers.
	for round := 0; round < 4; round++ {
		cands := make(map[string]*smallInlineCand, len(unit.Funcs))
		for _, fn := range unit.Funcs {
			if fn == nil || len(fn.Blocks) == 0 {
				continue
			}
			if cand := analyzeSmallInlineCand(l, fn, maxLeafVals, maxCoroVals); cand != nil {
				cands[fn.Name] = cand
			}
		}
		if len(cands) == 0 && round > 0 {
			break
		}

		changedAny := false
		for i, caller := range unit.Funcs {
			if caller == nil || len(caller.Blocks) == 0 {
				continue
			}
			cdecl := l.findDecl(caller.Name)
			isAvailExtCaller := false
			if cdecl != nil {
				if cdecl.Synthetic || cdecl.IsCoroResume || cdecl.HugeInit || cdecl.GiantSingleBB || cdecl.GiantSetjmp {
					continue
				}
				isAvailExtCaller = cdecl.AvailableExternally
			}
			if caller.IsCoroResume {
				continue
			}
			if isAvailExtCaller && len(caller.Values) > maxLeafVals+96 {
				continue
			}
			if !callerHasEligibleCall(l, caller, cdecl, cands) {
				continue
			}
			callerBudget := maxAddPerCaller
			if isAvailExtCaller {
				callerBudget = 128
			}
			nf, did, roundAffected, blkMap := inlineCallsIntoFunc(l, caller, cdecl, cands, callerBudget)
			if did && nf != nil {
				nf = promoteFuncAllocasToSSA(l, nf, cdecl)
				unit.Funcs[i] = nf
				changedAny = true
				if affectedByIdx == nil {
					affectedByIdx = make(map[int]map[mir.BlockID]bool)
				}
				if prev := affectedByIdx[i]; len(prev) > 0 {
					for ob := range prev {
						if int(ob) < len(blkMap) {
							roundAffected[blkMap[ob]] = true
						}
					}
				}
				affectedByIdx[i] = roundAffected
			}
		}
		if !changedAny {
			break
		}
	}
	return affectedByIdx
}

type smallInlineCand struct {
	fn                *mir.Func
	decl              *backend.FuncDecl
	rpo               []int
	inRPO             []bool
	numParams         int
	paramTids         []hir.TypeID
	retTid            hir.TypeID   // 0 => void or untyped multi-return OpPackTuple
	retTids           []hir.TypeID // non-empty for multi-return functions (len > 1)
	entryAllocs       []mir.ValueID
	entryAllocSet     map[mir.ValueID]bool
	hasRet            bool
	b0HasPred         bool
	isTinyLeaf        bool
	isClosure         bool // true iff callee has param 0 = .env (invoked via devirtualized OpCallClosure)
	isFreshCoro       bool // true iff resumable $coro specialized for frame == nil fresh entry
	freshVals         int  // count of emitted values in freshRPO (used for caller budget accounting)
	coroForcedSucc    map[int]mir.BlockID
	deadEntryAllocSet map[mir.ValueID]bool
	hasRTTIOp         bool
	rttiParamMask     uint64 // bit k set iff OpParam(k) reaches an RTTI/GC-metadata-consuming op in callee
	hasLoop           bool
	closureParamMask  uint64 // bit k set iff callee invokes OpCallClosure on OpParam(k)
	retParamIdx       int    // >= 0 if any non-panic return returns OpParam(idx) directly; -1 otherwise
	alwaysPanics      []bool
}

func isMathBitcastSym(sym string) bool {
	switch sym {
	case "math.Float32bits", "math.Float32frombits",
		"math.Float64bits", "math.Float64frombits":
		return true
	}
	return false
}

func isResumableCoroHelperSym(sym string) bool {
	switch sym {
	case "__llgo2_coro_alloc_frame", "__llgo2_coro_save_frame",
		"__llgo2_coro_init_hdr", "__llgo2_coro_resume_child",
		"__llgo2_coro_requeue_self", "__llgo2_coro_select_park",
		"__llgo2_coro_select_park_blocking", "__llgo2_coro_select_resume":
		return true
	}
	return false
}

func isCoroFreshSaveHelperSym(sym string) bool {
	switch sym {
	case "__llgo2_coro_get_susp", "__llgo2_coro_alloc_frame",
		"__llgo2_coro_init_hdr", "__llgo2_coro_save_frame",
		"__llgo2_coro_set_susp_wb":
		return true
	}
	return false
}

func isCoroColdSaveStartSym(sym string) bool {
	switch sym {
	case "__llgo2_coro_alloc_frame", "__llgo2_coro_init_hdr",
		"__llgo2_coro_save_frame", "__llgo2_coro_set_susp_wb":
		return true
	}
	return false
}

func isCoroResumeOnlyHelperSym(sym string) bool {
	switch sym {
	case "__llgo2_coro_resume_child", "__llgo2_coro_requeue_self",
		"__llgo2_coro_select_park", "__llgo2_coro_select_park_blocking",
		"__llgo2_coro_select_resume", "__llgo2_coro_scrub":
		return true
	}
	return false
}

// freshCoroBranchTarget checks whether block bi ends in a branch comparing
// frameParam against OpConstNil. Under fresh-entry specialization (frame == nil),
// such branches collapse statically to a single successor.
func freshCoroBranchTarget(fn *mir.Func, bi int, frameParam mir.ValueID) (mir.BlockID, bool) {
	b := &fn.Blocks[bi]
	if b.Term != mir.TermBranch || len(b.Succs) < 2 || b.Cond == mir.NoValue || int(b.Cond) >= len(fn.Values) {
		return 0, false
	}
	cv := &fn.Values[b.Cond]
	if cv.Op != mir.OpCmpNeq && cv.Op != mir.OpCmpEq {
		return 0, false
	}
	cargs := fn.ValueArgs(b.Cond)
	if len(cargs) < 2 {
		return 0, false
	}
	a0, a1 := cargs[0], cargs[1]
	matches := (a0 == frameParam && int(a1) < len(fn.Values) && fn.Values[a1].Op == mir.OpConstNil) ||
		(a1 == frameParam && int(a0) < len(fn.Values) && fn.Values[a0].Op == mir.OpConstNil)
	if !matches {
		return 0, false
	}
	if cv.Op == mir.OpCmpNeq {
		// (nil != nil) is false -> take Succs[1]
		return b.Succs[1], true
	}
	// (nil == nil) is true -> take Succs[0]
	return b.Succs[0], true
}

// detectFreshCoroSpec identifies resumable stackless $coro bodies whose block 0
// branches on `frameParam != nil` (param 0 = .tls, param 1 = .frame) and collects
// all `frameParam == nil` / `frameParam != nil` branches that fold statically
// when called with a compile-time nil frame.
func detectFreshCoroSpec(fn *mir.Func) (map[int]mir.BlockID, bool) {
	if len(fn.Blocks) < 2 {
		return nil, false
	}
	hasTls := false
	frameParam := mir.NoValue
	for _, vid := range fn.Blocks[0].Values {
		v := &fn.Values[vid]
		if v.Op == mir.OpParam {
			if v.AuxInt == 0 {
				hasTls = true
			} else if v.AuxInt == 1 {
				frameParam = vid
			}
		}
	}
	if !hasTls || frameParam == mir.NoValue {
		return nil, false
	}
	t0, ok0 := freshCoroBranchTarget(fn, 0, frameParam)
	if !ok0 {
		return nil, false
	}
	forced := make(map[int]mir.BlockID, 2)
	forced[0] = t0
	for bi := 1; bi < len(fn.Blocks); bi++ {
		if t, ok := freshCoroBranchTarget(fn, bi, frameParam); ok {
			forced[bi] = t
		}
	}
	return forced, true
}

// computeReachableDomTreeForced computes RPO and immediate dominators for fn
// when blocks in `forced` take only their statically known successor.
func computeReachableDomTreeForced(orig *mir.Func, forced map[int]mir.BlockID) (rpo []int, rpoIdx []int, idom []int) {
	if len(forced) == 0 {
		return computeReachableDomTree(orig)
	}
	nb := len(orig.Blocks)
	rpoIdx = make([]int, nb)
	idom = make([]int, nb)
	for i := 0; i < nb; i++ {
		rpoIdx[i] = -1
		idom[i] = -1
	}
	if nb == 0 {
		return nil, rpoIdx, idom
	}
	vis := make([]bool, nb)
	type frame struct {
		b   int
		idx int
	}
	stk := make([]frame, 0, nb)
	vis[0] = true
	stk = append(stk, frame{b: 0, idx: 0})
	var singleSucc [1]mir.BlockID
	for len(stk) > 0 {
		top := &stk[len(stk)-1]
		var succs []mir.BlockID
		if fs, ok := forced[top.b]; ok {
			singleSucc[0] = fs
			succs = singleSucc[:]
		} else {
			succs = orig.Blocks[top.b].Succs
		}
		if top.idx < len(succs) {
			s := int(succs[top.idx])
			top.idx++
			if s >= 0 && s < nb && !vis[s] {
				vis[s] = true
				stk = append(stk, frame{b: s, idx: 0})
			}
		} else {
			rpo = append(rpo, top.b)
			stk = stk[:len(stk)-1]
		}
	}
	for i, j := 0, len(rpo)-1; i < j; i, j = i+1, j-1 {
		rpo[i], rpo[j] = rpo[j], rpo[i]
	}
	for idx, b := range rpo {
		rpoIdx[b] = idx
	}
	idom[0] = 0
	intersect := func(b1, b2 int) int {
		f1, f2 := b1, b2
		for f1 != f2 {
			for rpoIdx[f1] > rpoIdx[f2] {
				f1 = idom[f1]
			}
			for rpoIdx[f2] > rpoIdx[f1] {
				f2 = idom[f2]
			}
		}
		return f1
	}
	changed := true
	for changed {
		changed = false
		for i := 1; i < len(rpo); i++ {
			b := rpo[i]
			newIDom := -1
			for _, p := range orig.Blocks[b].Preds {
				pi := int(p)
				if pi < 0 || pi >= nb || idom[pi] < 0 {
					continue
				}
				if fs, ok := forced[pi]; ok && int(fs) != b {
					continue
				}
				if newIDom < 0 {
					newIDom = pi
				} else {
					newIDom = intersect(pi, newIDom)
				}
			}
			if newIDom >= 0 && idom[b] != newIDom {
				idom[b] = newIDom
				changed = true
			}
		}
	}
	return rpo, rpoIdx, idom
}

func canLowerMathBitcastCall(l *opsLowerer, fn *mir.Func, vid mir.ValueID) bool {
	v := &fn.Values[vid]
	if v.Op != mir.OpCall || !isMathBitcastSym(v.AuxSym) || v.Type == 0 {
		return false
	}
	args := fn.ValueArgs(vid)
	if len(args) != 2 { // 1 data arg + trailing Mem token
		return false
	}
	srcTd := l.typeDesc(fn.Values[args[0]].Type)
	dstTd := l.typeDesc(v.Type)
	if srcTd == nil || dstTd == nil {
		return false
	}
	switch v.AuxSym {
	case "math.Float32bits":
		return srcTd.Kind == hir.TypeFloat32 && dstTd.Kind == hir.TypeUint32
	case "math.Float32frombits":
		return srcTd.Kind == hir.TypeUint32 && dstTd.Kind == hir.TypeFloat32
	case "math.Float64bits":
		return srcTd.Kind == hir.TypeFloat64 && dstTd.Kind == hir.TypeUint64
	case "math.Float64frombits":
		return srcTd.Kind == hir.TypeUint64 && dstTd.Kind == hir.TypeFloat64
	}
	return false
}

type leBinaryCallInfo struct {
	size     int64 // 2, 4, or 8 bytes
	isPut    bool
	isBE     bool
	sliceArg mir.ValueID
	valArg   mir.ValueID // valid only when isPut == true
	memArg   mir.ValueID
}

// matchLittleEndianBinaryCall recognizes direct calls to Go's stdlib
// encoding/binary.{littleEndian,bigEndian}.{Uint16,Uint32,Uint64,PutUint16,PutUint32,PutUint64}
// and internal/byteorder.{LE,BE}{Uint16,Uint32,Uint64,PutUint16,PutUint32,PutUint64}
// on little-endian architectures with native unaligned loads/stores (arm64/amd64).
// Lowering these directly to OpSliceElemAddr(b, N-1) + single N-byte load/store
// (with llvm.bswap for big-endian) matches Go's and LLVM's codegen and eliminates
// both call overhead and 8-byte shift-or reassembly chains in hot loops.
func matchLittleEndianBinaryCall(l *opsLowerer, fn *mir.Func, vid mir.ValueID) (leBinaryCallInfo, bool) {
	if l == nil || l.unit == nil || l.unit.Target == nil {
		return leBinaryCallInfo{}, false
	}
	arch := l.unit.Target.GOARCH
	if arch != "arm64" && arch != "amd64" {
		return leBinaryCallInfo{}, false
	}
	v := &fn.Values[vid]
	if v.Op != mir.OpCall {
		return leBinaryCallInfo{}, false
	}
	var size int64
	var isPut, isBE bool
	var wantKind hir.TypeKind
	switch v.AuxSym {
	case "encoding/binary.littleEndian.Uint16", "internal/byteorder.LEUint16":
		size, isPut, isBE, wantKind = 2, false, false, hir.TypeUint16
	case "encoding/binary.littleEndian.Uint32", "internal/byteorder.LEUint32":
		size, isPut, isBE, wantKind = 4, false, false, hir.TypeUint32
	case "encoding/binary.littleEndian.Uint64", "internal/byteorder.LEUint64":
		size, isPut, isBE, wantKind = 8, false, false, hir.TypeUint64
	case "encoding/binary.littleEndian.PutUint16", "internal/byteorder.LEPutUint16":
		size, isPut, isBE, wantKind = 2, true, false, hir.TypeUint16
	case "encoding/binary.littleEndian.PutUint32", "internal/byteorder.LEPutUint32":
		size, isPut, isBE, wantKind = 4, true, false, hir.TypeUint32
	case "encoding/binary.littleEndian.PutUint64", "internal/byteorder.LEPutUint64":
		size, isPut, isBE, wantKind = 8, true, false, hir.TypeUint64
	case "encoding/binary.bigEndian.Uint16", "internal/byteorder.BEUint16":
		size, isPut, isBE, wantKind = 2, false, true, hir.TypeUint16
	case "encoding/binary.bigEndian.Uint32", "internal/byteorder.BEUint32":
		size, isPut, isBE, wantKind = 4, false, true, hir.TypeUint32
	case "encoding/binary.bigEndian.Uint64", "internal/byteorder.BEUint64":
		size, isPut, isBE, wantKind = 8, false, true, hir.TypeUint64
	case "encoding/binary.bigEndian.PutUint16", "internal/byteorder.BEPutUint16":
		size, isPut, isBE, wantKind = 2, true, true, hir.TypeUint16
	case "encoding/binary.bigEndian.PutUint32", "internal/byteorder.BEPutUint32":
		size, isPut, isBE, wantKind = 4, true, true, hir.TypeUint32
	case "encoding/binary.bigEndian.PutUint64", "internal/byteorder.BEPutUint64":
		size, isPut, isBE, wantKind = 8, true, true, hir.TypeUint64
	default:
		return leBinaryCallInfo{}, false
	}
	args := fn.ValueArgs(vid)
	if len(args) < 2 {
		return leBinaryCallInfo{}, false
	}
	memArg := args[len(args)-1]
	dataArgs := args[:len(args)-1]

	isByteSlice := func(aid mir.ValueID) bool {
		td := l.typeDesc(fn.Values[aid].Type)
		if td == nil || td.Kind != hir.TypeSlice {
			return false
		}
		etd := l.typeDesc(td.Elem)
		return etd != nil && etd.Kind == hir.TypeUint8
	}
	isZeroRecv := func(aid mir.ValueID) bool {
		td := l.typeDesc(fn.Values[aid].Type)
		return td != nil && td.Kind == hir.TypeStruct && l.physOf(fn.Values[aid].Type).size == 0
	}

	if !isPut {
		dstTd := l.typeDesc(v.Type)
		if dstTd == nil || dstTd.Kind != wantKind {
			return leBinaryCallInfo{}, false
		}
		var sArg mir.ValueID
		if len(dataArgs) == 2 && isZeroRecv(dataArgs[0]) && isByteSlice(dataArgs[1]) {
			sArg = dataArgs[1]
		} else if len(dataArgs) == 1 && isByteSlice(dataArgs[0]) {
			sArg = dataArgs[0]
		} else {
			return leBinaryCallInfo{}, false
		}
		return leBinaryCallInfo{size: size, isPut: false, isBE: isBE, sliceArg: sArg, memArg: memArg}, true
	}

	if !isVoidTypeForInline(l, v.Type) {
		return leBinaryCallInfo{}, false
	}
	var sArg, vArg mir.ValueID
	if len(dataArgs) == 3 && isZeroRecv(dataArgs[0]) && isByteSlice(dataArgs[1]) {
		sArg, vArg = dataArgs[1], dataArgs[2]
	} else if len(dataArgs) == 2 && isByteSlice(dataArgs[0]) {
		sArg, vArg = dataArgs[0], dataArgs[1]
	} else {
		return leBinaryCallInfo{}, false
	}
	vtd := l.typeDesc(fn.Values[vArg].Type)
	if vtd == nil || vtd.Kind != wantKind {
		return leBinaryCallInfo{}, false
	}
	return leBinaryCallInfo{size: size, isPut: true, isBE: isBE, sliceArg: sArg, valArg: vArg, memArg: memArg}, true
}

func emitLoweredLittleEndianBinary(rw *funcRewriter, l *opsLowerer, resTid hir.TypeID, info leBinaryCallInfo, sliceVal, valVal, memVal mir.ValueID) (mir.ValueID, mir.ValueID) {
	// Exact Go bounds check (`_ = b[size-1]`), lowered by lowerOpsInPlace.
	lastIdx := rw.emitConstInt(l.tidInt, info.size-1)
	_ = rw.emit(mir.OpSliceElemAddr, l.tidU8, 0, "", 0, sliceVal, lastIdx)
	ptr := rw.emitFieldExtract(sliceVal, 0, l.tidUnsafePtr)
	if !info.isPut {
		ld := rw.emit(mir.OpLoad, resTid, 0, "", 0, ptr, memVal)
		if info.isBE {
			bs := rw.emit(mir.OpIntrinsic, resTid, -1, "llvm.bswap", 0, ld, memVal)
			return bs, bs
		}
		return ld, memVal
	}
	storeVal := valVal
	storeMem := memVal
	if info.isBE {
		vTid := rw.fn.Values[valVal].Type
		bs := rw.emit(mir.OpIntrinsic, vTid, -1, "llvm.bswap", 0, valVal, memVal)
		storeVal = bs
		storeMem = bs
	}
	st := rw.emit(mir.OpStore, l.tidVoid, 0, "", mir.FlagIsMem, ptr, storeVal, storeMem)
	rw.curMem = st
	return mir.NoValue, st
}

func inlineCallsIntoFunc(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, cands map[string]*smallInlineCand, maxAdd int) (*mir.Func, bool, map[mir.BlockID]bool, []mir.BlockID) {
	hasDefer := funcHasDeferPrologue(orig)
	rttiSens := computeRTTISensitiveVals(orig, l)
	rw := newFuncRewriter(l, orig, decl, false)
	addedVals := 0
	didAny := false
	var affected map[mir.BlockID]bool

	zeroHoistedAlloca := func(hoisted mir.ValueID, typ hir.TypeID) {
		p := l.physOf(typ)
		if p.size <= 0 {
			return
		}
		if p.size <= 64 {
			rw.emitStore(hoisted, rw.emitConstNil(typ))
			return
		}
		szV := rw.emitConstInt(l.tidI64, p.size)
		alV := rw.emitConstInt(l.tidI64, p.align)
		rw.emitIntrinsic("llgo2.memzero", l.tidVoid, hoisted, szV, alV)
	}

	inlineAtSite := func(callVid mir.ValueID, callVal *mir.Value, origArgs []mir.ValueID, cand *smallInlineCand) {
		if affected == nil {
			affected = make(map[mir.BlockID]bool, 8)
		}
		affected[rw.curBlk] = true
		cal := cand.fn
		entryMem := rw.curMem
		nData := len(origArgs) - 1
		callArgs := make([]mir.ValueID, nData)
		for k := 0; k < nData; k++ {
			callArgs[k] = rw.dataArg(origArgs[k])
		}

		// Map callee ValueIDs -> rewritten ValueIDs in caller.
		calValMap := make([]mir.ValueID, len(cal.Values))
		calMemMap := make([]mir.ValueID, len(cal.Values))
		for i := range calValMap {
			calValMap[i] = mir.NoValue
			calMemMap[i] = mir.NoValue
		}

		// Hoist callee OpAlloc slots to caller entry block. Block-0 allocas are
		// zero-initialized at the call site (critical when inside a caller loop);
		// non-block-0 allocas from acyclic callees are zero-initialized at their
		// original block site so untaken cold branches pay zero work.
		for _, avID := range cand.entryAllocs {
			av := &cal.Values[avID]
			var align int64
			if av.AuxInt < 0 {
				align = -av.AuxInt
			}
			// Since we explicitly zero-init hoisted allocas at the call/block site, mark
			// FlagNoZeroInit to prevent a redundant bb0 zero-init (LowerGCShadow
			// will clear FlagNoZeroInit automatically if it becomes a GC range root).
			hoistFlags := av.Flags
			if (av.Flags & mir.FlagNoZeroInit) == 0 {
				hoistFlags |= mir.FlagNoZeroInit
			}
			hoisted := rw.emitEntryAllocaFlags(av.Type, align, av.AuxSym, hoistFlags)
			calValMap[avID] = hoisted
			if av.Block == 0 && (av.Flags&mir.FlagNoZeroInit) == 0 && !isEntryAllocaOverwrittenBeforeRead(cal, avID) {
				zeroHoistedAlloca(hoisted, av.Type)
			}
			calMemMap[avID] = rw.curMem
		}
		entryMemAfterZero := rw.curMem

		calDataArg := func(cv mir.ValueID) mir.ValueID {
			if int(cv) < len(calValMap) && calValMap[cv] != mir.NoValue {
				return calValMap[cv]
			}
			var typ hir.TypeID
			if int(cv) < len(cal.Values) {
				typ = cal.Values[cv].Type
			}
			return rw.emitConstNil(typ)
		}
		calMemArg := func(cv mir.ValueID) mir.ValueID {
			if int(cv) < len(calMemMap) && calMemMap[cv] != mir.NoValue {
				return calMemMap[cv]
			}
			return rw.curMem
		}

		callIsVoid := isVoidTypeForInline(l, callVal.Type)
		stampRetTupleType := func(rv mir.ValueID) {
			if !callIsVoid && rv != mir.NoValue && int(rv) < len(rw.fn.Values) &&
				rw.fn.Values[rv].Op == mir.OpPackTuple && rw.fn.Values[rv].Type == 0 {
				rw.fn.Values[rv].Type = callVal.Type
			}
		}

		emitInlinedOp := func(cvid mir.ValueID, cv *mir.Value) {
			cargs := cal.ValueArgs(cvid)
			if canLowerMathBitcastCall(l, cal, cvid) {
				bc := rw.emit(mir.OpIntrinsic, cv.Type, -1, "llgo2.bitcast", 0, calDataArg(cargs[0]), calMemArg(cargs[1]))
				calValMap[cvid] = bc
				calMemMap[cvid] = bc
				return
			}
			if leInfo, ok := matchLittleEndianBinaryCall(l, cal, cvid); ok {
				var vv mir.ValueID
				if leInfo.isPut {
					vv = calDataArg(leInfo.valArg)
				}
				rv, rm := emitLoweredLittleEndianBinary(rw, l, cv.Type, leInfo, calDataArg(leInfo.sliceArg), vv, calMemArg(leInfo.memArg))
				calValMap[cvid] = rv
				calMemMap[cvid] = rm
				return
			}
			if cv.Op == mir.OpCallClosure && len(cargs) >= 2 {
				fvNew := calDataArg(cargs[0])
				if int(fvNew) < len(rw.fn.Values) && rw.fn.Values[fvNew].Op == mir.OpMakeClosure && rw.fn.Values[fvNew].AuxSym != "" {
					mkSym := rw.fn.Values[fvNew].AuxSym
					mkArgs := rw.fn.ValueArgs(fvNew)
					if len(mkArgs) >= 1 && int(mkArgs[0]) < len(rw.fn.Values) && rw.fn.Values[mkArgs[0]].Op == mir.OpConstNil {
						if tdecl := l.findDecl(mkSym); tdecl != nil && !tdecl.HasClosureEnv && !tdecl.IsCoro && !tdecl.VariadicC && len(tdecl.ParamTypes) == len(cargs)-2 {
							directArgs := make([]mir.ValueID, len(cargs)-1)
							for j := 1; j < len(cargs)-1; j++ {
								directArgs[j-1] = calDataArg(cargs[j])
							}
							directArgs[len(directArgs)-1] = calMemArg(cargs[len(cargs)-1])
							id := rw.emit(mir.OpCall, cv.Type, 0, mkSym, cv.Flags, directArgs...)
							calValMap[cvid] = id
							calMemMap[cvid] = id
							return
						}
					}
					// Closure with captures: stamp known AuxSym + FlagNonNil for direct call.
					newArgs := make([]mir.ValueID, len(cargs))
					for j, a := range cargs {
						if j == len(cargs)-1 {
							newArgs[j] = calMemArg(a)
						} else {
							newArgs[j] = calDataArg(a)
						}
					}
					id := rw.emit(mir.OpCallClosure, cv.Type, cv.AuxInt, mkSym, cv.Flags|mir.FlagNonNil, newArgs...)
					calValMap[cvid] = id
					calMemMap[cvid] = id
					return
				}
			}
			newArgs := make([]mir.ValueID, len(cargs))
			reqMem := cv.Op.RequiresMem()
			for j, a := range cargs {
				if reqMem && j == len(cargs)-1 {
					newArgs[j] = calMemArg(a)
				} else {
					newArgs[j] = calDataArg(a)
				}
			}
			id := rw.emit(cv.Op, cv.Type, cv.AuxInt, cv.AuxSym, cv.Flags, newArgs...)
			calValMap[cvid] = id
			if cv.Op.ProducesMem() || (cv.Flags&mir.FlagIsMem) != 0 {
				calMemMap[cvid] = id
			}
		}

		// Fast path: single-block callee ending in TermReturn -> splice straight into rw.curBlk!
		if len(cand.rpo) == 1 && !cand.b0HasPred && !cand.isFreshCoro && cal.Blocks[0].Term == mir.TermReturn {
			cb := &cal.Blocks[0]
			for _, cvid := range cb.Values {
				cv := &cal.Values[cvid]
				if cand.entryAllocSet[cvid] {
					cargs := cal.ValueArgs(cvid)
					if len(cargs) > 0 {
						calMemMap[cvid] = calMemArg(cargs[len(cargs)-1])
					} else {
						calMemMap[cvid] = entryMemAfterZero
					}
					continue
				}
				switch cv.Op {
				case mir.OpInitMem:
					calValMap[cvid] = entryMemAfterZero
					calMemMap[cvid] = entryMemAfterZero
				case mir.OpParam:
					pi := int(cv.AuxInt)
					if pi >= 0 && pi < len(callArgs) {
						calValMap[cvid] = callArgs[pi]
					}
				default:
					emitInlinedOp(cvid, cv)
				}
			}
			retMem := entryMemAfterZero
			if cb.TermMem != mir.NoValue {
				retMem = calMemArg(cb.TermMem)
			}
			rw.curMem = retMem
			rw.memMap[callVid] = retMem
			if cb.RetVal != mir.NoValue {
				rv := calDataArg(cb.RetVal)
				stampRetTupleType(rv)
				rw.valMap[callVid] = rv
			} else {
				rw.valMap[callVid] = mir.NoValue
			}
			return
		}

		// Multi-block callee splicing.
		calBlkMap := make([]mir.BlockID, len(cal.Blocks))
		for _, cbi := range cand.rpo {
			if cbi == 0 && !cand.b0HasPred {
				calBlkMap[0] = rw.curBlk
			} else {
				calBlkMap[cbi] = rw.newSubBlock("inl." + cal.Blocks[cbi].Label)
			}
			affected[calBlkMap[cbi]] = true
		}
		if cand.b0HasPred {
			rw.setJump(rw.curBlk, calBlkMap[0])
		}
		afterBB := rw.newSubBlock("inl.cont")
		affected[afterBB] = true

		type calPendingPhi struct {
			calVid mir.ValueID
			newVid mir.ValueID
			calBlk int
			isMem  bool
		}
		var calPhis []calPendingPhi
		type retSite struct {
			blk    mir.BlockID
			retVal mir.ValueID
			retMem mir.ValueID
		}
		var retSites []retSite

		for _, cbi := range cand.rpo {
			cb := &cal.Blocks[cbi]
			rw.curBlk = calBlkMap[cbi]
			if cbi == 0 {
				rw.curMem = entryMemAfterZero
			} else {
				rw.curMem = entryMem
			}
			for _, cvid := range cb.Values {
				cv := &cal.Values[cvid]
				if cand.entryAllocSet[cvid] || cand.deadEntryAllocSet[cvid] {
					cargs := cal.ValueArgs(cvid)
					inMem := entryMemAfterZero
					if len(cargs) > 0 {
						inMem = calMemArg(cargs[len(cargs)-1])
					}
					if cand.entryAllocSet[cvid] && cv.Block != 0 && (cv.Flags&mir.FlagNoZeroInit) == 0 && !isEntryAllocaOverwrittenBeforeRead(cal, cvid) {
						rw.curMem = inMem
						zeroHoistedAlloca(calValMap[cvid], cv.Type)
						calMemMap[cvid] = rw.curMem
					} else {
						calMemMap[cvid] = inMem
					}
					continue
				}
				if _, isForced := cand.coroForcedSucc[cbi]; isForced && cvid == cb.Cond {
					continue
				}
				switch cv.Op {
				case mir.OpInitMem:
					calValMap[cvid] = entryMemAfterZero
					calMemMap[cvid] = entryMemAfterZero
				case mir.OpParam:
					pi := int(cv.AuxInt)
					if pi >= 0 && pi < len(callArgs) {
						calValMap[cvid] = callArgs[pi]
					}
				case mir.OpPhi:
					isMem := (cv.Flags & mir.FlagIsMem) != 0
					var flags mir.ValueFlags
					if isMem {
						flags = mir.FlagIsMem
					}
					id := rw.emit(mir.OpPhi, cv.Type, cv.AuxInt, cv.AuxSym, flags)
					calValMap[cvid] = id
					if isMem {
						calMemMap[cvid] = id
					}
					calPhis = append(calPhis, calPendingPhi{
						calVid: cvid,
						newVid: id,
						calBlk: cbi,
						isMem:  isMem,
					})
				default:
					emitInlinedOp(cvid, cv)
				}
			}

			if forcedSucc, ok := cand.coroForcedSucc[cbi]; ok {
				rw.setJump(calBlkMap[cbi], calBlkMap[forcedSucc])
			} else {
				switch cb.Term {
				case mir.TermJump:
					if len(cb.Succs) >= 1 {
						rw.setJump(calBlkMap[cbi], calBlkMap[cb.Succs[0]])
					}
				case mir.TermBranch:
					if len(cb.Succs) >= 2 {
						s0 := cb.Succs[0]
						s1 := cb.Succs[1]
						if s0 == s1 {
							rw.setJump(calBlkMap[cbi], calBlkMap[s0])
						} else {
							rw.setBranch(calBlkMap[cbi], calDataArg(cb.Cond), calBlkMap[s0], calBlkMap[s1])
						}
					}
				case mir.TermSwitch:
					if len(cb.Succs) >= 1 {
						tgts := make([]mir.BlockID, len(cb.SwitchTargets))
						for k, t := range cb.SwitchTargets {
							tgts[k] = calBlkMap[t]
						}
						rw.setSwitch(calBlkMap[cbi], calDataArg(cb.Cond), calBlkMap[cb.Succs[0]], cb.SwitchKeys, tgts)
					}
				case mir.TermReturn:
					if cbi < len(cand.alwaysPanics) && cand.alwaysPanics[cbi] {
						rw.setUnreachable(calBlkMap[cbi])
						break
					}
					rm := entryMemAfterZero
					if cb.TermMem != mir.NoValue {
						rm = calMemArg(cb.TermMem)
					}
					rv := mir.NoValue
					if cb.RetVal != mir.NoValue {
						rv = calDataArg(cb.RetVal)
						stampRetTupleType(rv)
					}
					retSites = append(retSites, retSite{blk: calBlkMap[cbi], retVal: rv, retMem: rm})
					rw.setJump(calBlkMap[cbi], afterBB)
				case mir.TermUnreachable:
					rw.setUnreachable(calBlkMap[cbi])
				}
			}
		}

		// Patch callee OpPhi arguments matching the exact Preds order on calBlkMap[cp.calBlk].
		for _, cp := range calPhis {
			cb := &cal.Blocks[cp.calBlk]
			origPhiArgs := cal.ValueArgs(cp.calVid)
			newPreds := rw.fn.Blocks[calBlkMap[cp.calBlk]].Preds
			newArgs := make([]mir.ValueID, len(newPreds))
			// Build lookup from mapped predecessor BlockID -> callee incoming arg.
			// Track matched indices in case of multiple edges.
			used := make([]bool, len(cb.Preds))
			for ni, np := range newPreds {
				found := false
				for oi, op := range cb.Preds {
					if used[oi] || int(op) >= len(cand.inRPO) || !cand.inRPO[op] {
						continue
					}
					if fs, ok := cand.coroForcedSucc[int(op)]; ok && int(fs) != cp.calBlk {
						continue
					}
					if calBlkMap[op] == np && oi < len(origPhiArgs) {
						used[oi] = true
						if cp.isMem {
							newArgs[ni] = calMemArg(origPhiArgs[oi])
						} else {
							newArgs[ni] = calDataArg(origPhiArgs[oi])
						}
						found = true
						break
					}
				}
				if !found {
					if cp.isMem {
						newArgs[ni] = entryMemAfterZero
					} else {
						newArgs[ni] = rw.emitIn(np, mir.OpConstNil, rw.fn.Values[cp.newVid].Type, 0, "", 0)
					}
				}
			}
			pv := &rw.fn.Values[cp.newVid]
			pv.ArgOff = uint32(len(rw.fn.Args))
			pv.ArgLen = uint16(len(newArgs))
			rw.fn.Args = append(rw.fn.Args, newArgs...)
		}

		// Wire afterBB continuation.
		rw.setCurBlock(afterBB)
		switch len(retSites) {
		case 0:
			rw.setUnreachable(afterBB)
			rw.curMem = entryMemAfterZero
			rw.memMap[callVid] = entryMemAfterZero
			if !callIsVoid {
				rw.valMap[callVid] = rw.emitConstNil(callVal.Type)
			}
		case 1:
			rw.curMem = retSites[0].retMem
			rw.memMap[callVid] = retSites[0].retMem
			if !callIsVoid {
				v := retSites[0].retVal
				if v == mir.NoValue {
					v = rw.emitConstNil(callVal.Type)
				}
				rw.valMap[callVid] = v
			}
		default:
			memIncs := make([]phiIncoming, len(retSites))
			for k, rs := range retSites {
				memIncs[k] = phiIncoming{val: rs.retMem, blk: rs.blk}
			}
			mPhi := rw.emitPhiAt(afterBB, l.tidVoid, true, memIncs...)
			rw.curMem = mPhi
			rw.memMap[callVid] = mPhi
			if !callIsVoid {
				valIncs := make([]phiIncoming, len(retSites))
				for k, rs := range retSites {
					v := rs.retVal
					if v == mir.NoValue {
						v = rw.emitIn(rs.blk, mir.OpConstNil, callVal.Type, 0, "", 0)
					}
					valIncs[k] = phiIncoming{val: v, blk: rs.blk}
				}
				vPhi := rw.emitPhiAt(afterBB, callVal.Type, false, valIncs...)
				rw.valMap[callVid] = vPhi
			}
		}
	}

	tryInlineCall := func(bi int, vid mir.ValueID, v *mir.Value, origArgs []mir.ValueID) bool {
		cand := canInlineCallSite(l, orig, decl, bi, vid, cands, hasDefer, rttiSens)
		if cand == nil {
			return false
		}
		allowTiny := cand.isTinyLeaf && addedVals < maxAdd*3 && len(rw.fn.Values) < 16000
		if !allowTiny && (addedVals >= maxAdd || len(rw.fn.Values) >= 12000) {
			return false
		}
		inlineAtSite(vid, v, origArgs, cand)
		if cand.isTinyLeaf {
			addedVals += 4
		} else if cand.isFreshCoro {
			addedVals += cand.freshVals
		} else {
			addedVals += len(cand.fn.Values)
		}
		didAny = true
		return true
	}

	order := rw.rpoOrder()
	for _, bi := range order {
		ob := &orig.Blocks[bi]
		rw.origBlk = bi
		rw.curBlk = rw.blockEntry[bi]
		rw.curMem = rw.newV0

		for _, vid := range ob.Values {
			v := &orig.Values[vid]
			rw.curLine = v.Line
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
				id := rw.emit(mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, flags)
				rw.valMap[vid] = id
				if isMem {
					rw.memMap[vid] = id
				}
				rw.pendingPhis = append(rw.pendingPhis, pendingPhi{
					oldVid: vid,
					newVid: id,
					oldBlk: bi,
					isMem:  isMem,
				})

			case mir.OpCall:
				if canLowerMathBitcastCall(l, orig, vid) {
					bc := rw.emitIntrinsic("llgo2.bitcast", v.Type, rw.dataArg(origArgs[0]))
					rw.valMap[vid] = bc
					rw.memMap[vid] = bc
					didAny = true
					continue
				}
				if leInfo, ok := matchLittleEndianBinaryCall(l, orig, vid); ok {
					var vv mir.ValueID
					if leInfo.isPut {
						vv = rw.dataArg(leInfo.valArg)
					}
					rv, rm := emitLoweredLittleEndianBinary(rw, l, v.Type, leInfo, rw.dataArg(leInfo.sliceArg), vv, rw.memArg(leInfo.memArg))
					rw.valMap[vid] = rv
					rw.memMap[vid] = rm
					didAny = true
					continue
				}
				if tryInlineCall(bi, vid, v, origArgs) {
					continue
				}
				rw.copyOp(vid, v, origArgs)

			case mir.OpCallClosure:
				if mkSym, ok := matchStatelessClosureCall(l, orig, vid); ok {
					directArgs := make([]mir.ValueID, len(origArgs)-1)
					for j := 1; j < len(origArgs)-1; j++ {
						directArgs[j-1] = rw.dataArg(origArgs[j])
					}
					directArgs[len(directArgs)-1] = rw.memArg(origArgs[len(origArgs)-1])
					id := rw.emit(mir.OpCall, v.Type, 0, mkSym, v.Flags, directArgs...)
					rw.valMap[vid] = id
					rw.memMap[vid] = id
					rw.curMem = id
					didAny = true
					continue
				}
				if tryInlineCall(bi, vid, v, origArgs) {
					continue
				}
				rw.copyOp(vid, v, origArgs)

			default:
				rw.copyOp(vid, v, origArgs)
			}
		}
	}

	if !didAny {
		return orig, false, nil, nil
	}
	return rw.finalize(), true, affected, rw.blockEntry
}
