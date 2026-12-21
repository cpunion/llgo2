package kova

import (
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type bSwitchCase struct {
	val    int64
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
	if len(fe.sunkZeroAllocs[blkIdx]) > 0 || fe.blockHasEmittedTls(blkIdx) {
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
		if len(fe.phisByMIR[cur]) > 0 || len(fe.sunkZeroAllocs[cur]) > 0 || fe.blockHasEmittedTls(cur) {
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
	if len(fe.phisByMIR[blkIdx]) > 0 || len(fe.sunkZeroAllocs[blkIdx]) > 0 || fe.blockHasEmittedTls(blkIdx) {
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
	if len(fe.phisByMIR[bbSecond]) > 0 || len(fe.sunkZeroAllocs[bbSecond]) > 0 || len(fe.sunkZeroAllocs[bbJoin]) > 0 ||
		fe.blockHasEmittedTls(bbSecond) || fe.blockHasEmittedTls(bbJoin) {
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
		if curBlk := &fe.fn.Blocks[cur]; curBlk.Term == mir.TermSwitch && len(curBlk.Succs) >= 1 && curBlk.Cond != mir.NoValue && int(curBlk.Cond) < len(fe.fn.Values) {
			sc := curBlk.Cond
			scPtr := fe.matchLoadScrutPtr(cur, sc)
			if !sameScrut(sc, scPtr) {
				break
			}
			if chainScrut == mir.NoValue && sc != scrut {
				chainScrut = sc
			}
			localSeen[cur] = true
			absorbed = append(absorbed, cur)
			for k := 0; k < len(curBlk.SwitchKeys) && k < len(curBlk.SwitchTargets) && len(cases) < maxCases; k++ {
				cv, _, _, okNorm := fe.normalizeIntConst(sc, curBlk.SwitchKeys[k])
				if !okNorm {
					return nil, -1, -1, nil, false
				}
				cases = append(cases, mirSwitchCase{
					val:       cv,
					targetMIR: int(curBlk.SwitchTargets[k]),
					predMIR:   cur,
				})
			}
			prev = cur
			cur = int(curBlk.Succs[0])
			continue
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
