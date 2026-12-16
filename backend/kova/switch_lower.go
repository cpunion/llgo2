package kova

import (
	"sort"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type bSwitchCase struct {
	val    int32
	target int // KIR block ID (guaranteed 0 block params and single predecessor)
}

type mirSwitchCase struct {
	val       int64
	targetMIR int
	predMIR   int // MIR chain block that originally branched to targetMIR (for phi resolution)
}

type switchCluster struct {
	cases []mirSwitchCase // sorted ascending by val
	loVal int64
	hiVal int64
	isJT  bool // true => dense jump-table eligible (nc >= 3, span <= 256, span <= nc*4)
}

// isPureSwitchChainBlock reports whether MIR block blkIdx is an intermediate
// `else-if` dispatch block that can be absorbed into an enclosing switch:
//   - single predecessor == expectedPred
//   - zero non-mem OpPhi nodes
//   - not the DWARF EH unwind block
//   - all instructions are pure comparison/const/convert ops (or a non-volatile
//     OpLoad of the exact same scrutinee address scrutPtr with zero intervening
//     memory writes) unused outside blkIdx
func (fe *funcEmitter) isPureSwitchChainBlock(blkIdx, expectedPred int, usedOutside []bool, scrutPtr mir.ValueID, scrutType hir.TypeID) bool {
	if blkIdx < 0 || blkIdx >= len(fe.fn.Blocks) || blkIdx == 0 {
		return false
	}
	if fe.hasDwarfEH && uint32(blkIdx) == fe.ehUnwindBlk {
		return false
	}
	if len(fe.phisByMIR[blkIdx]) > 0 {
		return false
	}
	if len(fe.sunkZeroAllocs[blkIdx]) > 0 {
		return false
	}
	b := &fe.fn.Blocks[blkIdx]
	if len(b.Preds) != 1 || int(b.Preds[0]) != expectedPred {
		return false
	}
	if b.Term != mir.TermBranch || len(b.Succs) < 2 {
		return false
	}
	for _, vid := range b.Values {
		v := &fe.fn.Values[vid]
		switch v.Op {
		case mir.OpConstInt, mir.OpConstBool, mir.OpCmpEq, mir.OpCmpNeq, mir.OpConvert:
			if int(vid) < len(usedOutside) && usedOutside[vid] {
				return false
			}
		case mir.OpLoad:
			if scrutPtr == mir.NoValue || (v.Flags&mir.FlagVolatile) != 0 || v.Type != scrutType {
				return false
			}
			largs := fe.fn.ValueArgs(vid)
			if len(largs) < 1 || largs[0] != scrutPtr {
				return false
			}
			if int(vid) < len(usedOutside) && usedOutside[vid] {
				return false
			}
		case mir.OpPhi:
			// Only memory-token OpPhi is allowed (non-mem phis already rejected above).
			if (v.Flags & mir.FlagIsMem) == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// matchEqIntBranch recognizes `if scrut == C { goto matchMIR } else { goto elseMIR }`
// (or !=). When scrut is a non-volatile OpLoad inside blkIdx with no subsequent
// memory-modifying instruction in blkIdx, it also returns loadPtr so chains that
// reload the switch tag from an unpromoted `.sw` stack alloca (common in `$coro`
// functions like runSlotsLoop$coro) still fold into O(1) OpSwitch jump tables.
func (fe *funcEmitter) matchEqIntBranch(blkIdx int) (scrut mir.ValueID, loadPtr mir.ValueID, cVal int64, matchMIR, elseMIR int, ok bool) {
	b := &fe.fn.Blocks[blkIdx]
	if b.Term != mir.TermBranch || len(b.Succs) < 2 || b.Cond == mir.NoValue || int(b.Cond) >= len(fe.fn.Values) {
		return 0, mir.NoValue, 0, -1, -1, false
	}
	cv := &fe.fn.Values[b.Cond]
	if cv.Op != mir.OpCmpEq && cv.Op != mir.OpCmpNeq {
		return 0, mir.NoValue, 0, -1, -1, false
	}
	args := fe.fn.ValueArgs(b.Cond)
	if len(args) < 2 {
		return 0, mir.NoValue, 0, -1, -1, false
	}
	a0, a1 := args[0], args[1]
	v0, v1 := &fe.fn.Values[a0], &fe.fn.Values[a1]
	var sVid mir.ValueID
	var constRaw int64
	if v1.Op == mir.OpConstInt && v0.Op != mir.OpConstInt {
		sVid = a0
		constRaw = v1.AuxInt
	} else if v0.Op == mir.OpConstInt && v1.Op != mir.OpConstInt {
		sVid = a1
		constRaw = v0.AuxInt
	} else {
		return 0, mir.NoValue, 0, -1, -1, false
	}
	sTid := fe.fn.Values[sVid].Type
	sFi := fe.e.flatOf(sTid)
	if sFi.IsAgg || len(sFi.Leaves) != 1 || !isIntTy(sFi.Leaves[0].Ty) {
		return 0, mir.NoValue, 0, -1, -1, false
	}
	ty := sFi.Leaves[0].Ty
	if ty == TyI1 {
		return 0, mir.NoValue, 0, -1, -1, false
	}
	// Normalize constant to match zero-/sign-extended TyI64 representation of scrutinee.
	uns := fe.isUnsigned(sTid)
	var norm int64
	switch ty {
	case TyI8:
		if uns {
			norm = int64(uint8(constRaw))
		} else {
			norm = int64(int8(constRaw))
		}
	case TyI16:
		if uns {
			norm = int64(uint16(constRaw))
		} else {
			norm = int64(int16(constRaw))
		}
	case TyI32:
		if uns {
			norm = int64(uint32(constRaw))
		} else {
			norm = int64(int32(constRaw))
		}
	case TyI64:
		norm = constRaw
	default:
		return 0, mir.NoValue, 0, -1, -1, false
	}
	lPtr := fe.matchLoadScrutPtr(blkIdx, sVid)
	if cv.Op == mir.OpCmpEq {
		return sVid, lPtr, norm, int(b.Succs[0]), int(b.Succs[1]), true
	}
	return sVid, lPtr, norm, int(b.Succs[1]), int(b.Succs[0]), true
}

// matchLoadScrutPtr returns largs[0] if sVid is a non-volatile OpLoad defined
// inside blkIdx with no subsequent memory-modifying instruction in blkIdx.
func (fe *funcEmitter) matchLoadScrutPtr(blkIdx int, sVid mir.ValueID) mir.ValueID {
	if sVid == mir.NoValue || int(sVid) >= len(fe.fn.Values) {
		return mir.NoValue
	}
	sv := &fe.fn.Values[sVid]
	if sv.Op != mir.OpLoad || (sv.Flags&mir.FlagVolatile) != 0 || int(sv.Block) != blkIdx {
		return mir.NoValue
	}
	largs := fe.fn.ValueArgs(sVid)
	if len(largs) < 1 {
		return mir.NoValue
	}
	b := &fe.fn.Blocks[blkIdx]
	seenLoad := false
	for _, vid := range b.Values {
		if vid == sVid {
			seenLoad = true
			continue
		}
		if !seenLoad {
			continue
		}
		iv := &fe.fn.Values[vid]
		if iv.Op.ProducesMem() || (iv.Flags&mir.FlagIsMem) != 0 {
			return mir.NoValue
		}
	}
	return largs[0]
}

func (fe *funcEmitter) computeValUsedOutsideOwnBlock() []bool {
	if fe.valUsedOutsideBlock != nil {
		return fe.valUsedOutsideBlock
	}
	nVals := len(fe.fn.Values)
	used := make([]bool, nVals)
	for bi := range fe.fn.Blocks {
		b := &fe.fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if int(a) < nVals && int(fe.fn.Values[a].Block) != bi {
					used[a] = true
				}
			}
		}
		if b.Cond != mir.NoValue && int(b.Cond) < nVals && int(fe.fn.Values[b.Cond].Block) != bi {
			used[b.Cond] = true
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && int(fe.fn.Values[b.RetVal].Block) != bi {
			used[b.RetVal] = true
		}
	}
	fe.valUsedOutsideBlock = used
	return used
}

// normalizeIntConst normalizes a constant integer value into the TyI64
// comparison domain of scalar integer type tid (zero- or sign-extended).
func (fe *funcEmitter) normalizeIntConst(tid mir.ValueID, constRaw int64) (int64, uint16, bool, bool) {
	sTid := fe.fn.Values[tid].Type
	sFi := fe.e.flatOf(sTid)
	if sFi.IsAgg || len(sFi.Leaves) != 1 || !isIntTy(sFi.Leaves[0].Ty) {
		return 0, 0, false, false
	}
	ty := sFi.Leaves[0].Ty
	if ty == TyI1 {
		return 0, 0, false, false
	}
	uns := fe.isUnsigned(sTid)
	switch ty {
	case TyI8:
		if uns {
			return int64(uint8(constRaw)), ty, uns, true
		}
		return int64(int8(constRaw)), ty, uns, true
	case TyI16:
		if uns {
			return int64(uint16(constRaw)), ty, uns, true
		}
		return int64(int16(constRaw)), ty, uns, true
	case TyI32:
		if uns {
			return int64(uint32(constRaw)), ty, uns, true
		}
		return int64(int32(constRaw)), ty, uns, true
	case TyI64:
		return constRaw, ty, uns, true
	default:
		return 0, 0, false, false
	}
}

// matchBoundCmp inspects comparison value cmpVid and extracts
// (scrut, isLowerBound, inclusiveBound, ok) for `scrut >= lo` / `scrut > lo-1`
// (isLowerBound=true) or `scrut <= hi` / `scrut < hi+1` (isLowerBound=false).
func (fe *funcEmitter) matchBoundCmp(cmpVid mir.ValueID) (scrut mir.ValueID, isLower bool, bound int64, ok bool) {
	if cmpVid == mir.NoValue || int(cmpVid) >= len(fe.fn.Values) {
		return 0, false, 0, false
	}
	cv := &fe.fn.Values[cmpVid]
	op := cv.Op
	if op != mir.OpCmpGeq && op != mir.OpCmpGt && op != mir.OpCmpLeq && op != mir.OpCmpLt {
		return 0, false, 0, false
	}
	args := fe.fn.ValueArgs(cmpVid)
	if len(args) < 2 {
		return 0, false, 0, false
	}
	a0, a1 := args[0], args[1]
	v0, v1 := &fe.fn.Values[a0], &fe.fn.Values[a1]
	var sVid mir.ValueID
	var cRaw int64
	if v1.Op == mir.OpConstInt && v0.Op != mir.OpConstInt {
		sVid = a0
		cRaw = v1.AuxInt
	} else if v0.Op == mir.OpConstInt && v1.Op != mir.OpConstInt {
		sVid = a1
		cRaw = v0.AuxInt
		// Flip operator when constant is on the LHS: C op scrut <=> scrut flip(op) C.
		switch op {
		case mir.OpCmpGeq:
			op = mir.OpCmpLeq
		case mir.OpCmpGt:
			op = mir.OpCmpLt
		case mir.OpCmpLeq:
			op = mir.OpCmpGeq
		case mir.OpCmpLt:
			op = mir.OpCmpGt
		}
	} else {
		return 0, false, 0, false
	}
	norm, ty, uns, okNorm := fe.normalizeIntConst(sVid, cRaw)
	if !okNorm {
		return 0, false, 0, false
	}
	isU64 := ty == TyI64 && uns
	if !isInt32ClusterVal(norm, isU64) {
		return 0, false, 0, false
	}
	switch op {
	case mir.OpCmpGeq:
		return sVid, true, norm, true
	case mir.OpCmpGt:
		return sVid, true, norm + 1, true
	case mir.OpCmpLeq:
		return sVid, false, norm, true
	case mir.OpCmpLt:
		return sVid, false, norm - 1, true
	default:
		return 0, false, 0, false
	}
}

type scrutAddrKey struct {
	base       mir.ValueID
	fieldIdx   int64      // -1 if direct pointer, >=0 if OpFieldAddr(base, fieldIdx)
	structType hir.TypeID // container struct TypeID when fieldIdx >= 0 (0 otherwise)
	loadType   hir.TypeID // exact OpLoad result TypeID (prevents equating distinct load widths)
}

func (k scrutAddrKey) valid() bool {
	return k.base != mir.NoValue && k.loadType != 0
}

func (fe *funcEmitter) addrKeyOfLoad(ptr mir.ValueID, loadType hir.TypeID) scrutAddrKey {
	if ptr == mir.NoValue || int(ptr) >= len(fe.fn.Values) || loadType == 0 {
		return scrutAddrKey{base: mir.NoValue, fieldIdx: -1}
	}
	pv := &fe.fn.Values[ptr]
	if pv.Op == mir.OpFieldAddr {
		fargs := fe.fn.ValueArgs(ptr)
		if len(fargs) >= 1 && fargs[0] != mir.NoValue {
			return scrutAddrKey{
				base:       fargs[0],
				fieldIdx:   pv.AuxInt,
				structType: pv.Type,
				loadType:   loadType,
			}
		}
	}
	return scrutAddrKey{base: ptr, fieldIdx: -1, loadType: loadType}
}

func (fe *funcEmitter) matchLoadScrutKey(blkIdx int, sVid mir.ValueID) (scrutAddrKey, mir.ValueID) {
	ptr := fe.matchLoadScrutPtr(blkIdx, sVid)
	if ptr == mir.NoValue {
		return scrutAddrKey{base: mir.NoValue, fieldIdx: -1}, mir.NoValue
	}
	return fe.addrKeyOfLoad(ptr, fe.fn.Values[sVid].Type), ptr
}

type rangeGuardMatch struct {
	headBlk     int
	scrut       mir.ValueID
	scrutPtr    mir.ValueID
	scrutKey    scrutAddrKey
	lo          int64
	hi          int64
	bbSecond    int
	bbJoin      int
	inRangeMIR  int
	outRangeMIR int
}

// skipPureJumpTrampolines follows up to 4 single-predecessor, side-effect-free,
// 0-phi TermJump trampoline blocks starting from blkIdx (coming from expectedPred).
func (fe *funcEmitter) skipPureJumpTrampolines(blkIdx, expectedPred int) (landMIR, landPred int, tramps []int) {
	cur := blkIdx
	pred := expectedPred
	for step := 0; step < 4; step++ {
		if cur <= 0 || cur >= len(fe.fn.Blocks) {
			break
		}
		if fe.hasDwarfEH && uint32(cur) == fe.ehUnwindBlk {
			break
		}
		if len(fe.phisByMIR[cur]) > 0 || len(fe.sunkZeroAllocs[cur]) > 0 {
			break
		}
		b := &fe.fn.Blocks[cur]
		if len(b.Preds) != 1 || int(b.Preds[0]) != pred || b.Term != mir.TermJump || len(b.Succs) != 1 {
			break
		}
		pure := true
		for _, vid := range b.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			pure = false
			break
		}
		if !pure {
			break
		}
		next := int(b.Succs[0])
		if next == cur {
			break
		}
		tramps = append(tramps, cur)
		pred = cur
		cur = next
	}
	return cur, pred, tramps
}

// isPureDispatchBody reports whether blkIdx is a pure dispatch block (zero side
// effects, zero non-mem phis, TermBranch) whose instructions are strictly
// constants, comparisons, converts, OpFieldAddr(scrutKey), or non-volatile
// OpLoads of scrutKey, without constraining len(b.Preds).
func (fe *funcEmitter) isPureDispatchBody(blkIdx int, scrutKey scrutAddrKey) bool {
	if blkIdx <= 0 || blkIdx >= len(fe.fn.Blocks) {
		return false
	}
	if fe.hasDwarfEH && uint32(blkIdx) == fe.ehUnwindBlk {
		return false
	}
	if len(fe.phisByMIR[blkIdx]) > 0 || len(fe.sunkZeroAllocs[blkIdx]) > 0 {
		return false
	}
	b := &fe.fn.Blocks[blkIdx]
	if b.Term != mir.TermBranch || len(b.Succs) < 2 {
		return false
	}
	for _, vid := range b.Values {
		v := &fe.fn.Values[vid]
		switch v.Op {
		case mir.OpConstInt, mir.OpConstBool,
			mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
			mir.OpConvert:
		case mir.OpFieldAddr:
			if !scrutKey.valid() || scrutKey.fieldIdx < 0 {
				return false
			}
			fargs := fe.fn.ValueArgs(vid)
			if len(fargs) < 1 || fargs[0] != scrutKey.base || v.AuxInt != scrutKey.fieldIdx || v.Type != scrutKey.structType {
				return false
			}
		case mir.OpLoad:
			if !scrutKey.valid() || (v.Flags&mir.FlagVolatile) != 0 {
				return false
			}
			largs := fe.fn.ValueArgs(vid)
			if len(largs) < 1 || fe.addrKeyOfLoad(largs[0], v.Type) != scrutKey {
				return false
			}
		case mir.OpPhi:
			if (v.Flags & mir.FlagIsMem) == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isPureDispatchHeadBlock reports whether blkIdx (entered strictly from expectedPred)
// is a single-predecessor pure dispatch block on scrutKey.
func (fe *funcEmitter) isPureDispatchHeadBlock(blkIdx, expectedPred int, scrutKey scrutAddrKey) bool {
	if blkIdx <= 0 || blkIdx >= len(fe.fn.Blocks) {
		return false
	}
	b := &fe.fn.Blocks[blkIdx]
	if len(b.Preds) != 1 || int(b.Preds[0]) != expectedPred {
		return false
	}
	return fe.isPureDispatchBody(blkIdx, scrutKey)
}

// matchRangeGuard recognizes Go's short-circuit range guard rooted at blkIdx:
//
//	if x >= lo && x <= hi { goto inRangeMIR } else { goto outRangeMIR }
//
// supporting both SSA scrutinee reuse and non-volatile OpLoad reloads from the
// exact same canonical scrutinee address (scrutKey) with zero intervening writes.
func (fe *funcEmitter) matchRangeGuard(blkIdx int, wantScrut mir.ValueID, wantKey scrutAddrKey) (rangeGuardMatch, bool) {
	var zero rangeGuardMatch
	if blkIdx < 0 || blkIdx >= len(fe.fn.Blocks) {
		return zero, false
	}
	b0 := &fe.fn.Blocks[blkIdx]
	if b0.Term != mir.TermBranch || len(b0.Succs) < 2 || b0.Cond == mir.NoValue {
		return zero, false
	}
	scrut0, isLower0, bound0, ok0 := fe.matchBoundCmp(b0.Cond)
	if !ok0 {
		return zero, false
	}
	key0, ptr0 := fe.matchLoadScrutKey(blkIdx, scrut0)
	if wantScrut != mir.NoValue {
		if scrut0 != wantScrut && (!wantKey.valid() || key0 != wantKey) {
			return zero, false
		}
	}
	bbSecond := int(b0.Succs[0])
	bbJoin := int(b0.Succs[1])
	if bbSecond == blkIdx || bbJoin == blkIdx || bbSecond == bbJoin ||
		bbSecond <= 0 || bbJoin <= 0 ||
		bbSecond >= len(fe.fn.Blocks) || bbJoin >= len(fe.fn.Blocks) {
		return zero, false
	}
	if fe.hasDwarfEH && (uint32(bbSecond) == fe.ehUnwindBlk || uint32(bbJoin) == fe.ehUnwindBlk) {
		return zero, false
	}
	if len(fe.phisByMIR[bbSecond]) > 0 || len(fe.sunkZeroAllocs[bbSecond]) > 0 || len(fe.sunkZeroAllocs[bbJoin]) > 0 {
		return zero, false
	}
	bSec := &fe.fn.Blocks[bbSecond]
	if len(bSec.Preds) != 1 || int(bSec.Preds[0]) != blkIdx || bSec.Term != mir.TermJump || len(bSec.Succs) < 1 || int(bSec.Succs[0]) != bbJoin {
		return zero, false
	}
	bJoin := &fe.fn.Blocks[bbJoin]
	if len(bJoin.Preds) != 2 || bJoin.Term != mir.TermBranch || len(bJoin.Succs) < 2 || bJoin.Cond == mir.NoValue {
		return zero, false
	}
	if len(fe.phisByMIR[bbJoin]) != 1 || fe.phisByMIR[bbJoin][0].mirVid != bJoin.Cond {
		return zero, false
	}
	for _, vid := range bJoin.Values {
		if vid == bJoin.Cond {
			continue
		}
		v := &fe.fn.Values[vid]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
			continue
		}
		return zero, false
	}
	joinPhiArgs := fe.fn.ValueArgs(bJoin.Cond)
	if len(joinPhiArgs) != 2 {
		return zero, false
	}
	var argFromBi, argFromSec mir.ValueID
	if int(bJoin.Preds[0]) == blkIdx && int(bJoin.Preds[1]) == bbSecond {
		argFromBi, argFromSec = joinPhiArgs[0], joinPhiArgs[1]
	} else if int(bJoin.Preds[0]) == bbSecond && int(bJoin.Preds[1]) == blkIdx {
		argFromBi, argFromSec = joinPhiArgs[1], joinPhiArgs[0]
	} else {
		return zero, false
	}
	if argFromBi != b0.Cond {
		fv := &fe.fn.Values[argFromBi]
		if fv.Op != mir.OpConstBool || fv.AuxInt != 0 {
			return zero, false
		}
	}
	// Verify bbSecond contains only pure const/cmp/convert ops, OpFieldAddr(key0), or non-volatile OpLoad(key0).
	foundSecCond := false
	for _, vid := range bSec.Values {
		v := &fe.fn.Values[vid]
		if vid == argFromSec {
			foundSecCond = true
			continue
		}
		switch v.Op {
		case mir.OpConstInt, mir.OpConstBool, mir.OpConvert:
		case mir.OpFieldAddr:
			if !key0.valid() || key0.fieldIdx < 0 {
				return zero, false
			}
			fargs := fe.fn.ValueArgs(vid)
			if len(fargs) < 1 || fargs[0] != key0.base || v.AuxInt != key0.fieldIdx || v.Type != key0.structType {
				return zero, false
			}
		case mir.OpLoad:
			if !key0.valid() || (v.Flags&mir.FlagVolatile) != 0 {
				return zero, false
			}
			largs := fe.fn.ValueArgs(vid)
			if len(largs) < 1 || fe.addrKeyOfLoad(largs[0], v.Type) != key0 {
				return zero, false
			}
		case mir.OpPhi:
			if (v.Flags & mir.FlagIsMem) == 0 {
				return zero, false
			}
		default:
			return zero, false
		}
	}
	if !foundSecCond {
		return zero, false
	}
	scrut1, isLower1, bound1, ok1 := fe.matchBoundCmp(argFromSec)
	if !ok1 || isLower1 == isLower0 {
		return zero, false
	}
	key1, _ := fe.matchLoadScrutKey(bbSecond, scrut1)
	if scrut1 != scrut0 && (!key0.valid() || key1 != key0) {
		return zero, false
	}
	lo, hi := bound0, bound1
	if !isLower0 {
		lo, hi = bound1, bound0
	}
	if hi < lo {
		return zero, false
	}
	return rangeGuardMatch{
		headBlk:     blkIdx,
		scrut:       scrut0,
		scrutPtr:    ptr0,
		scrutKey:    key0,
		lo:          lo,
		hi:          hi,
		bbSecond:    bbSecond,
		bbJoin:      bbJoin,
		inRangeMIR:  int(bJoin.Succs[0]),
		outRangeMIR: int(bJoin.Succs[1]),
	}, true
}

// collectPureSwitchChain collects a contiguous chain of pure equality branches
// on (scrut, scrutKey) starting at headMIR (with single predecessor headPred,
// unless allowMultiPredHead is true for read-only multi-pred inspection).
func (fe *funcEmitter) collectPureSwitchChain(
	headMIR, headPred int,
	scrut, altScrut mir.ValueID,
	scrutKey scrutAddrKey,
	seenBlks map[int]bool,
	maxCases int,
	allowMultiPredHead bool,
) (cases []mirSwitchCase, defMIR, defPred int, absorbed []int, ok bool) {
	chainScrut := mir.NoValue
	sameScrut := func(s, sp mir.ValueID) bool {
		if s == scrut || (altScrut != mir.NoValue && s == altScrut) || (chainScrut != mir.NoValue && s == chainScrut) {
			return true
		}
		if scrutKey.valid() && sp != mir.NoValue {
			return fe.addrKeyOfLoad(sp, fe.fn.Values[s].Type) == scrutKey
		}
		return false
	}
	cur := headMIR
	prev := headPred
	localSeen := make(map[int]bool, 16)
	for len(cases) < maxCases {
		if seenBlks[cur] || localSeen[cur] {
			break
		}
		if allowMultiPredHead && len(cases) == 0 {
			if !fe.isPureDispatchBody(cur, scrutKey) {
				break
			}
		} else if !fe.isPureDispatchHeadBlock(cur, prev, scrutKey) {
			break
		}
		sc, scPtr, cv, mt, nextElse, okN := fe.matchEqIntBranch(cur)
		if !okN || !sameScrut(sc, scPtr) {
			break
		}
		if chainScrut == mir.NoValue && sc != scrut {
			chainScrut = sc
		}
		localSeen[cur] = true
		absorbed = append(absorbed, cur)
		cases = append(cases, mirSwitchCase{val: cv, targetMIR: mt, predMIR: cur})
		prev = cur
		cur = nextElse
	}
	if len(cases) < 2 {
		return nil, -1, -1, nil, false
	}
	return cases, cur, prev, absorbed, true
}

type absorbedRangeDef struct {
	lo, hi  int64
	defMIR  int
	defPred int
}

type pendingRangeGuard struct {
	lo, hi    int64
	targetMIR int
	predMIR   int
}

// tryEmitRangeGuardedSwitch detects Go's range-guarded and chained multi-range
// switch dispatch idioms:
//
//	if x >= lo && x <= hi { switch x { ... } } else { outerElse }
//
// as well as chained trees combining disjoint outer range guards (e.g. cold
// prefix ranges) with one or more dense range-guarded switches and a trailing
// switch chain on the exact same scrutinee (or non-volatile reload from the
// exact same scrutinee address):
//
//	if x >= gLo && x <= gHi { coldRange }
//	else if x >= rLo && x <= rHi { switch x { ... } }
//	else { switch x { ... } }
//
// When the merged dense cluster [dLo..dHi] (span <= 256) is provably disjoint
// from every preceding unexpanded range guard [gLo..gHi], emits ONE SINGLE O(1)
// KIR OpSwitch(x - dLo) covering [dLo..dHi] directly in bi, dispatching holes
// to their exact enclosing innerDef/finalDef and routing out-of-range values
// (`default`) through the remaining range guards and outlier BST.
func (fe *funcEmitter) tryEmitRangeGuardedSwitch(bi int) bool {
	if fe.e.optLevel < backend.OptO2 {
		return false
	}
	rg0, ok0 := fe.matchRangeGuard(bi, mir.NoValue, scrutAddrKey{base: mir.NoValue, fieldIdx: -1})
	if !ok0 {
		return false
	}

	scrut := rg0.scrut
	scrutPtr := rg0.scrutPtr
	scrutKey := rg0.scrutKey
	sTid := fe.fn.Values[scrut].Type
	sFi := fe.e.flatOf(sTid)
	if sFi.IsAgg || len(sFi.Leaves) != 1 || !isIntTy(sFi.Leaves[0].Ty) {
		return false
	}
	sTy := sFi.Leaves[0].Ty
	uns := fe.isUnsigned(sTid)
	isU64 := sTy == TyI64 && uns

	seenBlks := map[int]bool{bi: true}
	absorbed := make([]int, 0, 64)
	markAbsorbed := func(blks ...int) {
		for _, b := range blks {
			if !seenBlks[b] {
				seenBlks[b] = true
				absorbed = append(absorbed, b)
			}
		}
	}

	var rangeDefs []absorbedRangeDef
	var outerGuards []pendingRangeGuard
	var allCases []mirSwitchCase
	seenVals := make(map[int64]bool, 128)

	shadowedByEarlierRange := func(v int64) bool {
		for _, g := range outerGuards {
			if v >= g.lo && v <= g.hi {
				return true
			}
		}
		for _, rd := range rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				return true
			}
		}
		return false
	}
	addCases := func(list []mirSwitchCase) {
		for _, c := range list {
			if seenVals[c.val] || shadowedByEarlierRange(c.val) {
				continue
			}
			seenVals[c.val] = true
			allCases = append(allCases, c)
		}
	}

	finalDefMIR := -1
	finalDefPred := -1
	curRG := &rg0
	for step := 0; step < 8 && curRG != nil; step++ {
		rg := *curRG
		curRG = nil
		markAbsorbed(rg.bbSecond, rg.bbJoin)

		// Check if rg.inRangeMIR is a dense switch chain contained inside [rg.lo, rg.hi].
		inLand, inPred, inTramps := fe.skipPureJumpTrampolines(rg.inRangeMIR, rg.bbJoin)
		expandedSwitch := false
		if rg.hi-rg.lo+1 >= 3 && rg.hi-rg.lo+1 <= 256 {
			if subCases, subDefMIR, subDefPred, subAbs, okSw := fe.collectPureSwitchChain(inLand, inPred, scrut, rg.scrut, scrutKey, seenBlks, 512, false); okSw && len(subCases) >= 3 {
				allInBounds := true
				for _, c := range subCases {
					if c.val < rg.lo || c.val > rg.hi {
						allInBounds = false
						break
					}
				}
				if allInBounds {
					markAbsorbed(inTramps...)
					markAbsorbed(subAbs...)
					addCases(subCases)
					rangeDefs = append(rangeDefs, absorbedRangeDef{
						lo:      rg.lo,
						hi:      rg.hi,
						defMIR:  subDefMIR,
						defPred: subDefPred,
					})
					expandedSwitch = true
				}
			}
		}
		if !expandedSwitch {
			if len(outerGuards) >= 4 {
				return false
			}
			outerGuards = append(outerGuards, pendingRangeGuard{
				lo:        rg.lo,
				hi:        rg.hi,
				targetMIR: rg.inRangeMIR,
				predMIR:   rg.bbJoin,
			})
		}

		// Inspect rg.outRangeMIR (through any pure jump trampolines) for chained range
		// guards or a trailing equality switch chain on the exact same scrutinee.
		outLand, outPred, outTramps := fe.skipPureJumpTrampolines(rg.outRangeMIR, rg.bbJoin)
		if !seenBlks[outLand] && fe.isPureDispatchHeadBlock(outLand, outPred, scrutKey) {
			if nextRG, okNext := fe.matchRangeGuard(outLand, scrut, scrutKey); okNext &&
				!seenBlks[nextRG.bbSecond] && !seenBlks[nextRG.bbJoin] {
				markAbsorbed(outTramps...)
				markAbsorbed(outLand)
				curRG = &nextRG
				continue
			}
			if tailCases, tailDefMIR, tailDefPred, tailAbs, okTail := fe.collectPureSwitchChain(outLand, outPred, scrut, rg.scrut, scrutKey, seenBlks, 4096, false); okTail {
				markAbsorbed(outTramps...)
				markAbsorbed(tailAbs...)
				addCases(tailCases)
				finalDefMIR = tailDefMIR
				finalDefPred = tailDefPred
				break
			}
		}
		finalDefMIR = rg.outRangeMIR
		finalDefPred = rg.bbJoin
	}

	if len(allCases) < 4 || finalDefMIR < 0 {
		if len(allCases) == 0 && len(outerGuards) >= 1 && finalDefMIR >= 0 {
			return fe.tryHoistMultiPredDisjointSwitch(
				bi, scrut, scrutPtr, scrutKey, uns, isU64,
				outerGuards, absorbed, seenBlks, finalDefMIR, finalDefPred,
			)
		}
		return false
	}

	// Formal safety check: verify ZERO values defined inside absorbed blocks are
	// used outside the absorbed dispatch tree, EXCEPT identical-type non-volatile
	// OpLoads of scrutPtr (which are provably equal to root scrut and aliased below).
	absorbedSet := make(map[int]bool, len(absorbed))
	for _, ab := range absorbed {
		absorbedSet[ab] = true
	}
	aliasScrutLoads := make([]mir.ValueID, 0, 8)
	aliasFieldAddrs := make([]mir.ValueID, 0, 8)
	isAliasVal := make(map[mir.ValueID]bool, 16)
	rootVal := fe.vals[scrut]
	var rootPtrVal valRep
	if scrutPtr != mir.NoValue {
		rootPtrVal = fe.vals[scrutPtr]
	}
	if scrutKey.valid() && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
		for _, ab := range absorbed {
			for _, vid := range fe.fn.Blocks[ab].Values {
				v := &fe.fn.Values[vid]
				if v.Op == mir.OpLoad && (v.Flags&mir.FlagVolatile) == 0 && v.Type == sTid {
					largs := fe.fn.ValueArgs(vid)
					ov := fe.vals[vid]
					if len(largs) >= 1 && fe.addrKeyOfLoad(largs[0], v.Type) == scrutKey &&
						ov.kind == valScalar && ov.scalar.vid >= 0 && ov.scalar.ty == rootVal.scalar.ty {
						isAliasVal[vid] = true
						aliasScrutLoads = append(aliasScrutLoads, vid)
					}
				} else if v.Op == mir.OpFieldAddr && scrutPtr != mir.NoValue && scrutKey.fieldIdx >= 0 &&
					v.Type == scrutKey.structType && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
					fargs := fe.fn.ValueArgs(vid)
					ov := fe.vals[vid]
					if len(fargs) >= 1 && fargs[0] == scrutKey.base && v.AuxInt == scrutKey.fieldIdx &&
						ov.kind == valScalar && ov.scalar.vid >= 0 && ov.scalar.ty == rootPtrVal.scalar.ty {
						isAliasVal[vid] = true
						aliasFieldAddrs = append(aliasFieldAddrs, vid)
					}
				}
			}
		}
	}
	isForbiddenEscape := func(a mir.ValueID) bool {
		if a == mir.NoValue || int(a) >= len(fe.fn.Values) {
			return false
		}
		defBlk := int(fe.fn.Values[a].Block)
		if !absorbedSet[defBlk] {
			return false
		}
		if (fe.fn.Values[a].Flags & mir.FlagIsMem) != 0 {
			return false
		}
		if isAliasVal[a] {
			return false
		}
		return true
	}
	for bIdx := range fe.fn.Blocks {
		if absorbedSet[bIdx] {
			continue
		}
		blk := &fe.fn.Blocks[bIdx]
		if isForbiddenEscape(blk.Cond) || isForbiddenEscape(blk.RetVal) {
			return false
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isForbiddenEscape(a) {
					return false
				}
			}
		}
	}

	// Sort all collected single-value cases and find the primary dense cluster.
	sort.Slice(allCases, func(i, j int) bool {
		if isU64 {
			return uint64(allCases[i].val) < uint64(allCases[j].val)
		}
		return allCases[i].val < allCases[j].val
	})
	clusters := partitionSwitchClusters(allCases, isU64)
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	if domIdx < 0 {
		return false
	}

	dom := clusters[domIdx]
	dLo, dHi := dom.loVal, dom.hiVal
	for _, rd := range rangeDefs {
		if rd.hi >= dLo && rd.lo <= dHi {
			if rd.lo < dLo {
				dLo = rd.lo
			}
			if rd.hi > dHi {
				dHi = rd.hi
			}
		}
	}
	span := dHi - dLo + 1
	if span < 4 || span > 256 {
		return false
	}
	// Every absorbed range-guarded switch must fit completely inside [dLo, dHi]
	// so its hole semantics (innerDef) are preserved verbatim.
	for _, rd := range rangeDefs {
		if rd.lo < dLo || rd.hi > dHi {
			return false
		}
	}
	// Formal disjointness proof: every unexpanded outer range guard [g.lo, g.hi]
	// MUST be strictly disjoint from [dLo, dHi] so hoisting OpSwitch([dLo..dHi])
	// ahead of outerGuards is 100% semantically identical for every integer value!
	for _, g := range outerGuards {
		if !(g.hi < dLo || g.lo > dHi) {
			return false
		}
		// Ensure uint64(g.hi - g.lo) fits safely in unsigned range comparison.
		if uint64(g.hi-g.lo) >= (uint64(1) << 62) {
			return false
		}
	}

	// Partition cases into in-cluster [dLo, dHi] and remaining outlier clusters.
	caseByVal := make(map[int64]mirSwitchCase, len(dom.cases)+16)
	var restClusters []switchCluster
	for i, cl := range clusters {
		if i == domIdx {
			for _, c := range cl.cases {
				caseByVal[c.val] = c
			}
			continue
		}
		var kept []mirSwitchCase
		for _, c := range cl.cases {
			if c.val >= dLo && c.val <= dHi {
				caseByVal[c.val] = c
			} else {
				kept = append(kept, c)
			}
		}
		if len(kept) > 0 {
			restClusters = append(restClusters, partitionSwitchClusters(kept, isU64)...)
		}
	}

	// Commit fusion: mark all absorbed blocks skipped and alias identical scrutPtr reloads.
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(absorbed))
	}
	for _, ab := range absorbed {
		fe.skippedSwitchBlks[ab] = true
	}
	if len(aliasScrutLoads) > 0 || len(aliasFieldAddrs) > 0 {
		if fe.valAlias == nil {
			fe.valAlias = make(map[int32]int32, len(aliasScrutLoads)+len(aliasFieldAddrs))
		}
		for _, lv := range aliasScrutLoads {
			old := fe.vals[lv]
			if old.kind == valScalar && old.scalar.vid >= 0 && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
				fe.valAlias[old.scalar.vid] = rootVal.scalar.vid
			}
			fe.vals[lv] = rootVal
		}
		if scrutPtr != mir.NoValue && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
			for _, fv := range aliasFieldAddrs {
				old := fe.vals[fv]
				if old.kind == valScalar && old.scalar.vid >= 0 {
					fe.valAlias[old.scalar.vid] = rootPtrVal.scalar.vid
				}
				fe.vals[fv] = rootPtrVal
			}
		}
	}

	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	type trampKey struct {
		targetMIR int
		predMIR   int
	}
	trampCache := make(map[trampKey]int, int(span)+8)
	noPhiTramp := make(map[int]int, int(span)+8)
	getSwitchTarget := func(targetMIR, predMIR int, forceTramp bool) int {
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			return fe.newBlock()
		}
		hasPhis := len(fe.phisByMIR[targetMIR]) > 0
		if !hasPhis {
			if !forceTramp && len(fe.fn.Blocks[targetMIR].Preds) == 1 && !fe.skippedSwitchBlks[targetMIR] {
				return fe.mirEntryBB[targetMIR]
			}
			if kb, ok := noPhiTramp[targetMIR]; ok {
				return kb
			}
			tb := fe.newBlock()
			fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR]}
			noPhiTramp[targetMIR] = tb
			return tb
		}
		tk := trampKey{targetMIR: targetMIR, predMIR: predMIR}
		if kb, ok := trampCache[tk]; ok {
			return kb
		}
		tb := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = tb
		eArgs := fe.resolvePhiEdgeArgs(predMIR, targetMIR)
		fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR], args0: eArgs}
		fe.curBB = savedBB
		trampCache[tk] = tb
		return tb
	}
	getSafeTarget := func(targetMIR, predMIR int) int {
		return getSwitchTarget(targetMIR, predMIR, true)
	}

	// Build out-of-range default path: outerGuards (in original order) -> restClusters BST -> finalDef.
	finalDefBB := getSafeTarget(finalDefMIR, finalDefPred)
	defaultBB := finalDefBB
	if len(restClusters) > 0 {
		bstBB := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = bstBB
		fe.emitSwitchBST(scrut64, isU64, restClusters, defaultBB, getSafeTarget)
		fe.curBB = savedBB
		defaultBB = bstBB
	}
	for i := len(outerGuards) - 1; i >= 0; i-- {
		g := outerGuards[i]
		gBB := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = gBB
		diff := scrut64
		if g.lo != 0 {
			loV := fe.emitConstInt(TyI64, uint64(g.lo))
			diff = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: loV})
		}
		spanV := fe.emitConstInt(TyI64, uint64(g.hi-g.lo))
		inR := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpULe, arg0: diff, arg1: spanV})
		fe.blocks[gBB].term = bTerm{
			kind:    btBr,
			cond:    inR,
			target0: getSafeTarget(g.targetMIR, g.predMIR),
			target1: defaultBB,
		}
		fe.curBB = savedBB
		defaultBB = gBB
	}

	// Emit ONE SINGLE dense O(1) OpSwitch(scrut64 - dLo) covering [dLo..dHi] in bi!
	swVal := scrut64
	if dLo != 0 {
		baseV := fe.emitConstInt(TyI64, uint64(dLo))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	swCases := make([]bSwitchCase, 0, int(span))
	for v := dLo; v <= dHi; v++ {
		if c, ok := caseByVal[v]; ok {
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: getSwitchTarget(c.targetMIR, c.predMIR, false),
			})
			continue
		}
		// Hole inside [dLo, dHi]: route to matching absorbed rangeDef.
		// Holes not covered by any rangeDef fall through to defaultBB, which checks
		// disjoint outerGuards (false) and out-of-range restClusters (false) before
		// landing in finalDefBB — omitting those redundant hole entries keeps
		// finalDefBB's predecessor count at 1 for accurate switch-arm frequency weighting.
		holeTgt := finalDefBB
		hasRangeDef := false
		for _, rd := range rangeDefs {
			if v >= rd.lo && v <= rd.hi {
				holeTgt = getSafeTarget(rd.defMIR, rd.defPred)
				hasRangeDef = true
				break
			}
		}
		if hasRangeDef && holeTgt != defaultBB {
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: holeTgt,
			})
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defaultBB,
		switchCases: swCases,
	}
	return true
}

// tryHoistMultiPredDisjointSwitch handles outer unexpanded range guards whose
// `else` continuation (`outLand`) has multiple predecessors (e.g. a cold
// fallthrough from inside an outer range body) and therefore cannot be absorbed:
//
//	if x >= gLo && x <= gHi { ... /* may fall through to outLand */ }
//	outLand: // Preds > 1
//	  if x >= rLo && x <= rHi { switch x { ... } } else { switch x { ... } }
//
// Read-only inspects `outLand`'s dispatch tree (leaving `outLand` and every
// block in `outBlks` 100% intact and unskipped!), verifies the dominant dense
// cluster [dLo..dHi] is strictly disjoint from all `outerGuards`, computes exact
// SSA dominance safety (`badBlks`/`badPhiEdges`) for values defined inside
// `outBlks`, and hoists ONE single O(1) OpSwitch([dLo..dHi]) directly into `bi`:
//   - Every safe case jumps directly to its case body (0-param) or phi tramp;
//   - Any case reading a value defined in `outBlks` routes safely via `outLand`;
//   - Out-of-range values (`default`) evaluate `outerGuards` then jump to `outLand`.
func (fe *funcEmitter) tryHoistMultiPredDisjointSwitch(
	bi int,
	scrut, scrutPtr mir.ValueID,
	scrutKey scrutAddrKey,
	uns, isU64 bool,
	outerGuards []pendingRangeGuard,
	outerAbsorbed []int,
	outerSeen map[int]bool,
	finalDefMIR, finalDefPred int,
) bool {
	outLand, outPred, outTramps := fe.skipPureJumpTrampolines(finalDefMIR, finalDefPred)
	if outLand <= 0 || outLand >= len(fe.fn.Blocks) || outerSeen[outLand] {
		return false
	}
	if len(fe.fn.Blocks[outLand].Preds) <= 1 || !fe.isPureDispatchBody(outLand, scrutKey) {
		return false
	}

	// Copy outer absorbed list + pure jump trampolines leading exclusively into outLand.
	extAbs := make([]int, 0, len(outerAbsorbed)+len(outTramps))
	extAbs = append(extAbs, outerAbsorbed...)
	extAbsSet := make(map[int]bool, len(outerAbsorbed)+len(outTramps)+1)
	for _, ab := range outerAbsorbed {
		extAbsSet[ab] = true
	}
	for _, tb := range outTramps {
		if !extAbsSet[tb] {
			extAbsSet[tb] = true
			extAbs = append(extAbs, tb)
		}
	}

	// Formal safety check on outerAbsorbed (+ outTramps): zero non-mem values
	// defined inside extAbs may escape outside extAbs, except identical-type
	// non-volatile reloads of scrutKey (which are aliased to root scrut/scrutPtr).
	sTid := fe.fn.Values[scrut].Type
	rootVal := fe.vals[scrut]
	var rootPtrVal valRep
	if scrutPtr != mir.NoValue {
		rootPtrVal = fe.vals[scrutPtr]
	}
	aliasScrutLoads := make([]mir.ValueID, 0, 4)
	aliasFieldAddrs := make([]mir.ValueID, 0, 4)
	isAliasVal := make(map[mir.ValueID]bool, 8)
	if scrutKey.valid() && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
		for _, ab := range extAbs {
			for _, vid := range fe.fn.Blocks[ab].Values {
				v := &fe.fn.Values[vid]
				if v.Op == mir.OpLoad && (v.Flags&mir.FlagVolatile) == 0 && v.Type == sTid {
					largs := fe.fn.ValueArgs(vid)
					ov := fe.vals[vid]
					if len(largs) >= 1 && fe.addrKeyOfLoad(largs[0], v.Type) == scrutKey &&
						ov.kind == valScalar && ov.scalar.vid >= 0 && ov.scalar.ty == rootVal.scalar.ty {
						isAliasVal[vid] = true
						aliasScrutLoads = append(aliasScrutLoads, vid)
					}
				} else if v.Op == mir.OpFieldAddr && scrutPtr != mir.NoValue && scrutKey.fieldIdx >= 0 &&
					v.Type == scrutKey.structType && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
					fargs := fe.fn.ValueArgs(vid)
					ov := fe.vals[vid]
					if len(fargs) >= 1 && fargs[0] == scrutKey.base && v.AuxInt == scrutKey.fieldIdx &&
						ov.kind == valScalar && ov.scalar.vid >= 0 && ov.scalar.ty == rootPtrVal.scalar.ty {
						isAliasVal[vid] = true
						aliasFieldAddrs = append(aliasFieldAddrs, vid)
					}
				}
			}
		}
	}
	isForbiddenOuterEscape := func(a mir.ValueID) bool {
		if a == mir.NoValue || int(a) >= len(fe.fn.Values) {
			return false
		}
		defBlk := int(fe.fn.Values[a].Block)
		if !extAbsSet[defBlk] || (fe.fn.Values[a].Flags&mir.FlagIsMem) != 0 || isAliasVal[a] {
			return false
		}
		return true
	}
	for bIdx := range fe.fn.Blocks {
		if extAbsSet[bIdx] {
			continue
		}
		blk := &fe.fn.Blocks[bIdx]
		if isForbiddenOuterEscape(blk.Cond) || isForbiddenOuterEscape(blk.RetVal) {
			return false
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isForbiddenOuterEscape(a) {
					return false
				}
			}
		}
	}

	// Read-only inspection of outLand's dispatch tree (NEVER skipped!).
	outSeen := make(map[int]bool, len(outerSeen)+64)
	for k := range outerSeen {
		outSeen[k] = true
	}
	for k := range extAbsSet {
		outSeen[k] = true
	}
	outBlks := make(map[int]bool, 64)
	markOutBlk := func(blks ...int) {
		for _, b := range blks {
			outSeen[b] = true
			outBlks[b] = true
		}
	}

	var subRangeDefs []absorbedRangeDef
	var subOuterGuards []pendingRangeGuard
	var subCases []mirSwitchCase
	subSeenVals := make(map[int64]bool, 128)
	subShadowed := func(v int64) bool {
		for _, g := range subOuterGuards {
			if v >= g.lo && v <= g.hi {
				return true
			}
		}
		for _, rd := range subRangeDefs {
			if v >= rd.lo && v <= rd.hi {
				return true
			}
		}
		return false
	}
	addSubCases := func(list []mirSwitchCase) {
		for _, c := range list {
			if subSeenVals[c.val] || subShadowed(c.val) {
				continue
			}
			subSeenVals[c.val] = true
			subCases = append(subCases, c)
		}
	}

	if subRG0, okSubRG := fe.matchRangeGuard(outLand, scrut, scrutKey); okSubRG &&
		!outSeen[subRG0.bbSecond] && !outSeen[subRG0.bbJoin] {
		markOutBlk(outLand)
		curRG := &subRG0
		for step := 0; step < 8 && curRG != nil; step++ {
			rg := *curRG
			curRG = nil
			markOutBlk(rg.bbSecond, rg.bbJoin)

			inLand, inPred, inTramps := fe.skipPureJumpTrampolines(rg.inRangeMIR, rg.bbJoin)
			expandedSwitch := false
			if rg.hi-rg.lo+1 >= 3 && rg.hi-rg.lo+1 <= 256 {
				if scs, sDefMIR, sDefPred, sAbs, okSw := fe.collectPureSwitchChain(inLand, inPred, scrut, rg.scrut, scrutKey, outSeen, 512, false); okSw && len(scs) >= 3 {
					allInBounds := true
					for _, c := range scs {
						if c.val < rg.lo || c.val > rg.hi {
							allInBounds = false
							break
						}
					}
					if allInBounds {
						markOutBlk(inTramps...)
						markOutBlk(sAbs...)
						addSubCases(scs)
						subRangeDefs = append(subRangeDefs, absorbedRangeDef{
							lo:      rg.lo,
							hi:      rg.hi,
							defMIR:  sDefMIR,
							defPred: sDefPred,
						})
						expandedSwitch = true
					}
				}
			}
			if !expandedSwitch {
				subOuterGuards = append(subOuterGuards, pendingRangeGuard{
					lo:        rg.lo,
					hi:        rg.hi,
					targetMIR: rg.inRangeMIR,
					predMIR:   rg.bbJoin,
				})
			}

			nextLand, nextPred, nextTramps := fe.skipPureJumpTrampolines(rg.outRangeMIR, rg.bbJoin)
			if !outSeen[nextLand] && fe.isPureDispatchHeadBlock(nextLand, nextPred, scrutKey) {
				if nextRG, okNext := fe.matchRangeGuard(nextLand, scrut, scrutKey); okNext &&
					!outSeen[nextRG.bbSecond] && !outSeen[nextRG.bbJoin] {
					markOutBlk(nextTramps...)
					markOutBlk(nextLand)
					curRG = &nextRG
					continue
				}
				if tcs, _, _, tAbs, okTail := fe.collectPureSwitchChain(nextLand, nextPred, scrut, rg.scrut, scrutKey, outSeen, 4096, false); okTail {
					markOutBlk(nextTramps...)
					markOutBlk(tAbs...)
					addSubCases(tcs)
					break
				}
			}
			break
		}
	} else if tcs, _, _, tAbs, okTail := fe.collectPureSwitchChain(outLand, outPred, scrut, mir.NoValue, scrutKey, outSeen, 4096, true); okTail {
		markOutBlk(tAbs...)
		addSubCases(tcs)
	}

	if len(subCases) < 4 {
		return false
	}

	// Find dominant dense jump-table cluster [dLo, dHi].
	sort.Slice(subCases, func(i, j int) bool {
		if isU64 {
			return uint64(subCases[i].val) < uint64(subCases[j].val)
		}
		return subCases[i].val < subCases[j].val
	})
	clusters := partitionSwitchClusters(subCases, isU64)
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	if domIdx < 0 {
		return false
	}
	dom := clusters[domIdx]
	dLo, dHi := dom.loVal, dom.hiVal
	for _, rd := range subRangeDefs {
		if rd.hi >= dLo && rd.lo <= dHi {
			if rd.lo < dLo {
				dLo = rd.lo
			}
			if rd.hi > dHi {
				dHi = rd.hi
			}
		}
	}
	span := dHi - dLo + 1
	if span < 4 || span > 256 {
		return false
	}
	// Formal disjointness proof: every outerGuard [g.lo, g.hi] MUST be strictly
	// disjoint from [dLo, dHi] so hoisting OpSwitch([dLo..dHi]) ahead of
	// outerGuards is 100% semantically identical for every integer value!
	for _, g := range outerGuards {
		if !(g.hi < dLo || g.lo > dHi) {
			return false
		}
		if uint64(g.hi-g.lo) >= (uint64(1) << 62) {
			return false
		}
	}

	caseByVal := make(map[int64]mirSwitchCase, len(dom.cases)+16)
	for _, c := range subCases {
		if c.val >= dLo && c.val <= dHi {
			caseByVal[c.val] = c
		}
	}

	// Exact SSA dominance safety analysis for bypassing outBlks:
	// Every value defined in D ∈ outBlks is dominated by outLand. Therefore any
	// use U ∉ outBlks of a non-mem value defined in outBlks is strictly dominated
	// by outLand, so a backward BFS from all such U stopping at outBlks visits
	// EXACTLY the set `badBlks` from which an outBlks-free path can reach a use
	// of an outBlks-defined value (and never escapes Dom(outLand)).
	isOutVal := func(a mir.ValueID) bool {
		if a == mir.NoValue || int(a) >= len(fe.fn.Values) {
			return false
		}
		v := &fe.fn.Values[a]
		return outBlks[int(v.Block)] && (v.Flags&mir.FlagIsMem) == 0
	}
	badBlks := make(map[int]bool, 32)
	badPhiEdges := make(map[[2]int]bool, 8)
	wl := make([]int, 0, 32)
	markBad := func(b int) {
		if b >= 0 && b < len(fe.fn.Blocks) && !outBlks[b] && !badBlks[b] {
			badBlks[b] = true
			wl = append(wl, b)
		}
	}
	for u := range fe.fn.Blocks {
		if outBlks[u] {
			continue
		}
		blk := &fe.fn.Blocks[u]
		if isOutVal(blk.Cond) || isOutVal(blk.RetVal) {
			markBad(u)
		}
		for _, vid := range blk.Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				args := fe.fn.ValueArgs(vid)
				for k, a := range args {
					if isOutVal(a) && k < len(blk.Preds) {
						p := int(blk.Preds[k])
						if outBlks[p] {
							badPhiEdges[[2]int{p, u}] = true
						} else {
							markBad(p)
						}
					}
				}
				continue
			}
			for _, a := range fe.fn.ValueArgs(vid) {
				if isOutVal(a) {
					markBad(u)
					break
				}
			}
		}
	}
	for len(wl) > 0 {
		cur := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		for _, p := range fe.fn.Blocks[cur].Preds {
			markBad(int(p))
		}
	}

	inSubOuterGuard := func(v int64) bool {
		for _, sg := range subOuterGuards {
			if v >= sg.lo && v <= sg.hi {
				return true
			}
		}
		return false
	}
	isTargetSafe := func(targetMIR, predMIR int) bool {
		if targetMIR < 0 || targetMIR >= len(fe.fn.Blocks) {
			return false
		}
		if outBlks[targetMIR] || badBlks[targetMIR] || badPhiEdges[[2]int{predMIR, targetMIR}] {
			return false
		}
		if fe.skippedSwitchBlks[targetMIR] {
			return false
		}
		return true
	}

	safeCases := 0
	for _, c := range caseByVal {
		if !inSubOuterGuard(c.val) && isTargetSafe(c.targetMIR, c.predMIR) {
			safeCases++
		}
	}
	if safeCases < 4 {
		return false
	}

	// Commit ONLY outerAbsorbed (+ outTramps) — outLand & outBlks stay 100% live!
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(extAbs))
	}
	for _, ab := range extAbs {
		fe.skippedSwitchBlks[ab] = true
	}
	if len(aliasScrutLoads) > 0 || len(aliasFieldAddrs) > 0 {
		if fe.valAlias == nil {
			fe.valAlias = make(map[int32]int32, len(aliasScrutLoads)+len(aliasFieldAddrs))
		}
		for _, lv := range aliasScrutLoads {
			old := fe.vals[lv]
			if old.kind == valScalar && old.scalar.vid >= 0 && rootVal.kind == valScalar && rootVal.scalar.vid >= 0 {
				fe.valAlias[old.scalar.vid] = rootVal.scalar.vid
			}
			fe.vals[lv] = rootVal
		}
		if scrutPtr != mir.NoValue && rootPtrVal.kind == valScalar && rootPtrVal.scalar.vid >= 0 {
			for _, fv := range aliasFieldAddrs {
				old := fe.vals[fv]
				if old.kind == valScalar && old.scalar.vid >= 0 {
					fe.valAlias[old.scalar.vid] = rootPtrVal.scalar.vid
				}
				fe.vals[fv] = rootPtrVal
			}
		}
	}

	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	type trampKey struct {
		targetMIR int
		predMIR   int
	}
	trampCache := make(map[trampKey]int, int(span)+8)
	getHoistTarget := func(targetMIR, predMIR int) int {
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			return fe.newBlock()
		}
		// Kova OP_SWITCH only requires 0 block params on targets; jump directly
		// to 0-param targets (zero trampoline overhead on every hot dispatch!).
		if len(fe.phisByMIR[targetMIR]) == 0 {
			return fe.mirEntryBB[targetMIR]
		}
		tk := trampKey{targetMIR: targetMIR, predMIR: predMIR}
		if kb, ok := trampCache[tk]; ok {
			return kb
		}
		tb := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = tb
		eArgs := fe.resolvePhiEdgeArgs(predMIR, targetMIR)
		fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR], args0: eArgs}
		fe.curBB = savedBB
		trampCache[tk] = tb
		return tb
	}

	// outLand has 0 non-mem phis (verified by isPureDispatchBody), so fe.mirEntryBB[outLand]
	// has 0 block params and can be targeted directly by both btBr and btSwitch.
	outLandBB := fe.mirEntryBB[outLand]
	defaultBB := outLandBB
	for i := len(outerGuards) - 1; i >= 0; i-- {
		g := outerGuards[i]
		gBB := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = gBB
		diff := scrut64
		if g.lo != 0 {
			loV := fe.emitConstInt(TyI64, uint64(g.lo))
			diff = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: loV})
		}
		spanV := fe.emitConstInt(TyI64, uint64(g.hi-g.lo))
		inR := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpULe, arg0: diff, arg1: spanV})
		fe.blocks[gBB].term = bTerm{
			kind:    btBr,
			cond:    inR,
			target0: getHoistTarget(g.targetMIR, g.predMIR),
			target1: defaultBB,
		}
		fe.curBB = savedBB
		defaultBB = gBB
	}

	swVal := scrut64
	if dLo != 0 {
		baseV := fe.emitConstInt(TyI64, uint64(dLo))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	swCases := make([]bSwitchCase, 0, int(span))
	for v := dLo; v <= dHi; v++ {
		if inSubOuterGuard(v) {
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: outLandBB,
			})
			continue
		}
		if c, ok := caseByVal[v]; ok {
			tgt := outLandBB
			if isTargetSafe(c.targetMIR, c.predMIR) {
				tgt = getHoistTarget(c.targetMIR, c.predMIR)
			}
			swCases = append(swCases, bSwitchCase{
				val:    int32(v - dLo),
				target: tgt,
			})
			continue
		}
		for _, rd := range subRangeDefs {
			if v >= rd.lo && v <= rd.hi {
				tgt := outLandBB
				if isTargetSafe(rd.defMIR, rd.defPred) {
					tgt = getHoistTarget(rd.defMIR, rd.defPred)
				}
				if tgt != defaultBB {
					swCases = append(swCases, bSwitchCase{
						val:    int32(v - dLo),
						target: tgt,
					})
				}
				break
			}
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defaultBB,
		switchCases: swCases,
	}
	return true
}

// tryEmitSwitchChain detects a multi-case constant-integer if-else chain rooted
// at MIR block bi and lowers it to dense-cluster Kova OpSwitch jump tables
// (matching emit_a64.taut's span <= 256 && span <= nc*4 native O(1) `br` jump
// table threshold) plus a balanced binary search tree for sparse/outlier cases.
func (fe *funcEmitter) tryEmitSwitchChain(bi int) bool {
	if fe.e.optLevel < backend.OptO2 {
		return false
	}
	scrut, scrutPtr, c0, m0, e0, ok := fe.matchEqIntBranch(bi)
	if !ok {
		return false
	}
	scrutType := fe.fn.Values[scrut].Type
	sameScrut := func(s mir.ValueID, sp mir.ValueID) bool {
		return s == scrut || (scrutPtr != mir.NoValue && sp == scrutPtr && fe.fn.Values[s].Type == scrutType)
	}
	// Quick pre-check before allocating: see if e0 is also a matching branch on scrut.
	usedOutside := fe.computeValUsedOutsideOwnBlock()
	if !fe.isPureSwitchChainBlock(e0, bi, usedOutside, scrutPtr, scrutType) {
		return false
	}
	s1, s1Ptr, c1, m1, e1, ok1 := fe.matchEqIntBranch(e0)
	if !ok1 || !sameScrut(s1, s1Ptr) {
		return false
	}

	seenVals := make(map[int64]bool, 16)
	seenBlks := make(map[int]bool, 16)
	seenBlks[bi] = true
	seenBlks[e0] = true

	var cases []mirSwitchCase
	addCase := func(val int64, targetMIR, predMIR int) {
		if seenVals[val] {
			return
		}
		seenVals[val] = true
		cases = append(cases, mirSwitchCase{val: val, targetMIR: targetMIR, predMIR: predMIR})
	}
	addCase(c0, m0, bi)
	addCase(c1, m1, e0)

	absorbed := []int{e0}
	prevBlk := e0
	curElse := e1
	for len(cases) < 4096 {
		if seenBlks[curElse] || !fe.isPureSwitchChainBlock(curElse, prevBlk, usedOutside, scrutPtr, scrutType) {
			break
		}
		sc, scPtr, cv, mt, nextElse, okN := fe.matchEqIntBranch(curElse)
		if !okN || !sameScrut(sc, scPtr) {
			break
		}
		seenBlks[curElse] = true
		absorbed = append(absorbed, curElse)
		addCase(cv, mt, curElse)
		prevBlk = curElse
		curElse = nextElse
	}

	if len(cases) < 4 {
		return false
	}

	// Mark absorbed intermediate else-blocks so emitMIRBlockTerm skips them and
	// finalize()'s RPO prunes them completely.
	if fe.skippedSwitchBlks == nil {
		fe.skippedSwitchBlks = make(map[int]bool, len(absorbed))
	}
	for _, ab := range absorbed {
		fe.skippedSwitchBlks[ab] = true
	}

	sTid := fe.fn.Values[scrut].Type
	sFi := fe.e.flatOf(sTid)
	sTy := sFi.Leaves[0].Ty
	uns := fe.isUnsigned(sTid)
	isU64 := sTy == TyI64 && uns

	// Sort cases ascending in the scrutinee's comparison domain.
	sort.Slice(cases, func(i, j int) bool {
		if isU64 {
			return uint64(cases[i].val) < uint64(cases[j].val)
		}
		return cases[i].val < cases[j].val
	})

	// Evaluate scrutinee once as TyI64 in the head block.
	scrut64 := fe.evalScalar(scrut, TyI64, uns)

	// Build mem2reg-safe, 0-block-param KIR target blocks for each (targetMIR, predMIR).
	// If targetMIR has 0 block params and only 1 MIR predecessor, jump directly;
	// otherwise emit a 0-param single-predecessor trampoline block so Kova's
	// OP_SWITCH verifier (0 block args) and mem2reg (no IDF touching switch targets)
	// are both 100% satisfied!
	type trampKey struct {
		targetMIR int
		predMIR   int
	}
	trampCache := make(map[trampKey]int, len(cases)+1)
	noPhiTramp := make(map[int]int, len(cases)+1)

	getSwitchTarget := func(targetMIR, predMIR int) int {
		if targetMIR < 0 || targetMIR >= len(fe.mirEntryBB) {
			return fe.newBlock()
		}
		hasPhis := len(fe.phisByMIR[targetMIR]) > 0
		if !hasPhis {
			// Single-predecessor block with 0 params -> jump directly.
			if len(fe.fn.Blocks[targetMIR].Preds) == 1 && !fe.skippedSwitchBlks[targetMIR] {
				return fe.mirEntryBB[targetMIR]
			}
			if kb, ok := noPhiTramp[targetMIR]; ok {
				return kb
			}
			tb := fe.newBlock()
			fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR]}
			noPhiTramp[targetMIR] = tb
			return tb
		}
		tk := trampKey{targetMIR: targetMIR, predMIR: predMIR}
		if kb, ok := trampCache[tk]; ok {
			return kb
		}
		tb := fe.newBlock()
		savedBB := fe.curBB
		fe.curBB = tb
		eArgs := fe.resolvePhiEdgeArgs(predMIR, targetMIR)
		fe.blocks[tb].term = bTerm{kind: btJmp, target0: fe.mirEntryBB[targetMIR], args0: eArgs}
		fe.curBB = savedBB
		trampCache[tk] = tb
		return tb
	}

	defBB := getSwitchTarget(curElse, prevBlk)

	// Partition sorted cases into dense jump-table clusters (span <= 256, span <= nc*4,
	// fits comfortably in int32) and singletons.
	clusters := partitionSwitchClusters(cases, isU64)

	// If one dominant dense cluster holds >= 8 cases (or >= half of all cases, e.g.
	// Wasm 0x00..0xFD opcodes in runSlotsLoop), place its O(1) OpSwitch jump table
	// directly at the root! Its out-of-range default branches straight into the BST
	// for the remaining clusters (e.g. 0xFC/0xFD prefix opcodes) -> ZERO extra
	// comparisons on the hot 99% primary opcode path!
	domIdx := -1
	for i := range clusters {
		if clusters[i].isJT {
			if domIdx < 0 || len(clusters[i].cases) > len(clusters[domIdx].cases) {
				domIdx = i
			}
		}
	}
	if domIdx >= 0 && (len(clusters[domIdx].cases) >= 8 || len(clusters[domIdx].cases)*2 >= len(cases)) {
		dom := clusters[domIdx]
		rest := make([]switchCluster, 0, len(clusters)-1)
		rest = append(rest, clusters[:domIdx]...)
		rest = append(rest, clusters[domIdx+1:]...)

		fallbackBB := defBB
		if len(rest) > 0 {
			fallbackBB = fe.newBlock()
			savedBB := fe.curBB
			fe.curBB = fallbackBB
			fe.emitSwitchBST(scrut64, isU64, rest, defBB, getSwitchTarget)
			fe.curBB = savedBB
		}
		fe.emitDenseOpSwitch(scrut64, dom, fallbackBB, getSwitchTarget)
		return true
	}

	fe.emitSwitchBST(scrut64, isU64, clusters, defBB, getSwitchTarget)
	return true
}

func isInt32ClusterVal(v int64, isU64 bool) bool {
	if isU64 {
		return uint64(v) <= uint64(1<<30)
	}
	return v >= -(1<<30) && v <= (1<<30)
}

func partitionSwitchClusters(cases []mirSwitchCase, isU64 bool) []switchCluster {
	n := len(cases)
	var out []switchCluster
	i := 0
	for i < n {
		if !isInt32ClusterVal(cases[i].val, isU64) {
			out = append(out, switchCluster{
				cases: cases[i : i+1],
				loVal: cases[i].val,
				hiVal: cases[i].val,
				isJT:  false,
			})
			i++
			continue
		}
		// Grow maximal dense jump-table cluster starting at i:
		// Kova emit_a64.taut:1164 requires nc >= 3, span > 0, span <= 256, span <= nc*4.
		bestEnd := i
		for j := i + 1; j < n; j++ {
			if !isInt32ClusterVal(cases[j].val, isU64) {
				break
			}
			span := cases[j].val - cases[i].val + 1
			if span <= 0 || span > 256 {
				break
			}
			// Don't bridge huge empty holes (> 24 missing values) into one table
			// if we already have a solid cluster.
			if bestEnd >= i+2 && cases[j].val-cases[j-1].val > 24 {
				break
			}
			nc := int64(j - i + 1)
			if nc >= 3 && span <= nc*4 {
				bestEnd = j
			}
		}
		if bestEnd >= i+2 {
			out = append(out, switchCluster{
				cases: cases[i : bestEnd+1],
				loVal: cases[i].val,
				hiVal: cases[bestEnd].val,
				isJT:  true,
			})
			i = bestEnd + 1
		} else {
			out = append(out, switchCluster{
				cases: cases[i : i+1],
				loVal: cases[i].val,
				hiVal: cases[i].val,
				isJT:  false,
			})
			i++
		}
	}
	return out
}

func (fe *funcEmitter) emitDenseOpSwitch(scrut64 int32, cl switchCluster, defBB int, getTarget func(int, int) int) {
	swVal := scrut64
	base := int64(0)
	if cl.loVal != 0 {
		// Normalize dense cluster to [0, span-1] via `idx = scrut64 - loVal`.
		// Besides giving emit_a64/emit_x64 a 0-based table index directly, using
		// a distinct SSA scrutinee per non-zero cluster prevents Kova's
		// merge_chained_switches from coalescing disjoint clusters across a huge
		// gap into a sparse >256-span switch that degrades to linear compares.
		base = cl.loVal
		baseV := fe.emitConstInt(TyI64, uint64(base))
		swVal = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI64, arg0: scrut64, arg1: baseV})
	}
	swCases := make([]bSwitchCase, len(cl.cases))
	for i, c := range cl.cases {
		swCases[i] = bSwitchCase{
			val:    int32(c.val - base),
			target: getTarget(c.targetMIR, c.predMIR),
		}
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:        btSwitch,
		switchVal:   swVal,
		target0:     defBB,
		switchCases: swCases,
	}
}

func (fe *funcEmitter) emitSwitchBST(scrut64 int32, isU64 bool, clusters []switchCluster, defBB int, getTarget func(int, int) int) {
	m := len(clusters)
	if m == 0 {
		fe.blocks[fe.curBB].term = bTerm{kind: btJmp, target0: defBB}
		return
	}
	if m == 1 {
		cl := clusters[0]
		if cl.isJT {
			fe.emitDenseOpSwitch(scrut64, cl, defBB, getTarget)
			return
		}
		c := cl.cases[0]
		cv := fe.emitConstInt(TyI64, uint64(c.val))
		eq := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: scrut64, arg1: cv})
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btBr,
			cond:    eq,
			target0: getTarget(c.targetMIR, c.predMIR),
			target1: defBB,
		}
		return
	}
	if m == 2 && !clusters[0].isJT && !clusters[1].isJT {
		c0 := clusters[0].cases[0]
		c1 := clusters[1].cases[0]
		nextBB := fe.newBlock()
		cv0 := fe.emitConstInt(TyI64, uint64(c0.val))
		eq0 := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: scrut64, arg1: cv0})
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btBr,
			cond:    eq0,
			target0: getTarget(c0.targetMIR, c0.predMIR),
			target1: nextBB,
		}
		fe.curBB = nextBB
		cv1 := fe.emitConstInt(TyI64, uint64(c1.val))
		eq1 := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: scrut64, arg1: cv1})
		fe.blocks[nextBB].term = bTerm{
			kind:    btBr,
			cond:    eq1,
			target0: getTarget(c1.targetMIR, c1.predMIR),
			target1: defBB,
		}
		return
	}

	// Binary split: pick midpoint by cluster index (or weight by case count).
	totalW := 0
	for _, cl := range clusters {
		totalW += len(cl.cases)
	}
	mid := 1
	acc := len(clusters[0].cases)
	for mid < m-1 && acc*2 < totalW {
		acc += len(clusters[mid].cases)
		mid++
	}
	pivot := clusters[mid].loVal
	ltPred := ICmpSLt
	if isU64 {
		ltPred = ICmpULt
	}
	pv := fe.emitConstInt(TyI64, uint64(pivot))
	isLt := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ltPred, arg0: scrut64, arg1: pv})
	leftBB := fe.newBlock()
	rightBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{
		kind:    btBr,
		cond:    isLt,
		target0: leftBB,
		target1: rightBB,
	}

	fe.curBB = leftBB
	fe.emitSwitchBST(scrut64, isU64, clusters[:mid], defBB, getTarget)

	fe.curBB = rightBB
	fe.emitSwitchBST(scrut64, isU64, clusters[mid:], defBB, getTarget)
}
