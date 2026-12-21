package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/directive"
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
		bySym := make(map[string]*mir.Func, len(unit.Funcs))
		cands := make(map[string]*smallInlineCand, len(unit.Funcs))
		for _, fn := range unit.Funcs {
			if fn == nil || len(fn.Blocks) == 0 {
				continue
			}
			bySym[fn.Name] = fn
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
	fn            *mir.Func
	decl          *backend.FuncDecl
	rpo           []int
	inRPO         []bool
	numParams     int
	paramTids     []hir.TypeID
	retTid        hir.TypeID   // 0 => void or untyped multi-return OpPackTuple
	retTids       []hir.TypeID // non-empty for multi-return functions (len > 1)
	entryAllocs   []mir.ValueID
	entryAllocSet map[mir.ValueID]bool
	hasRet        bool
	b0HasPred     bool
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
	fv := args[0]
	if int(fv) >= len(fn.Values) || fn.Values[fv].Op != mir.OpMakeClosure || fn.Values[fv].AuxSym == "" {
		return "", false
	}
	mkSym := fn.Values[fv].AuxSym
	mkArgs := fn.ValueArgs(fv)
	if len(mkArgs) < 1 || int(mkArgs[0]) >= len(fn.Values) || fn.Values[mkArgs[0]].Op != mir.OpConstNil {
		return "", false
	}
	tdecl := l.findDecl(mkSym)
	if tdecl == nil || tdecl.HasClosureEnv || tdecl.IsCoro || tdecl.VariadicC || len(tdecl.ParamTypes) != len(args)-2 {
		return "", false
	}
	return mkSym, true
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

func inlineCallsIntoFunc(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, cands map[string]*smallInlineCand, maxAdd int) (*mir.Func, bool, map[mir.BlockID]bool, []mir.BlockID) {
	hasDefer := funcHasDeferPrologue(orig)
	rttiSens := computeRTTISensitiveVals(orig, l)
	rw := newFuncRewriter(l, orig, decl, false)
	addedVals := 0
	didAny := false
	var affected map[mir.BlockID]bool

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
				p := l.physOf(av.Type)
				if p.size > 0 {
					if p.size <= 64 {
						z := rw.emitConstNil(av.Type)
						rw.emitStore(hoisted, z)
					} else {
						szV := rw.emitConstInt(l.tidI64, p.size)
						alV := rw.emitConstInt(l.tidI64, p.align)
						rw.emitIntrinsic("llgo2.memzero", l.tidVoid, hoisted, szV, alV)
					}
				}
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
						hoisted := calValMap[cvid]
						p := l.physOf(cv.Type)
						if p.size > 0 {
							if p.size <= 64 {
								z := rw.emitConstNil(cv.Type)
								rw.emitStore(hoisted, z)
							} else {
								szV := rw.emitConstInt(l.tidI64, p.size)
								alV := rw.emitConstInt(l.tidI64, p.align)
								rw.emitIntrinsic("llgo2.memzero", l.tidVoid, hoisted, szV, alV)
							}
						}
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
				if cand := canInlineCallSite(l, orig, decl, bi, vid, cands, hasDefer, rttiSens); cand != nil {
					allowTiny := cand.isTinyLeaf && addedVals < maxAdd*3 && len(rw.fn.Values) < 16000
					if allowTiny || (addedVals < maxAdd && len(rw.fn.Values) < 12000) {
						inlineAtSite(vid, v, origArgs, cand)
						if cand.isTinyLeaf {
							addedVals += 4
						} else if cand.isFreshCoro {
							addedVals += cand.freshVals
						} else {
							addedVals += len(cand.fn.Values)
						}
						didAny = true
						continue
					}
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
				if cand := canInlineCallSite(l, orig, decl, bi, vid, cands, hasDefer, rttiSens); cand != nil {
					allowTiny := cand.isTinyLeaf && addedVals < maxAdd*3 && len(rw.fn.Values) < 16000
					if allowTiny || (addedVals < maxAdd && len(rw.fn.Values) < 12000) {
						inlineAtSite(vid, v, origArgs, cand)
						if cand.isTinyLeaf {
							addedVals += 4
						} else if cand.isFreshCoro {
							addedVals += cand.freshVals
						} else {
							addedVals += len(cand.fn.Values)
						}
						didAny = true
						continue
					}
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
