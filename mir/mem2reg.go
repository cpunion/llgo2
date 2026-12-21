package mir

import (
	"sort"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
)

// Mem2RegOptions configures PromoteAllocasToSSA so both pre-coroutine frame
// compression (mir/coro) and Core-IR lowering (mir/lower) share one canonical,
// fail-closed pruned-SSA implementation.
type Mem2RegOptions struct {
	// SkipDeferFuncs bails out on any function containing OpDeferPush,
	// OpDeferRun, or OpRecover (used by mir/lower before EH lowering).
	SkipDeferFuncs bool

	// SkipBlocks excludes OpAllocs defined or used in these blocks (e.g.
	// defer.unwind blocks in mir/coro) and refuses to insert new Phis there.
	SkipBlocks map[BlockID]bool

	// PreserveNamedLocals keeps user-named Go local OpAllocs untouched (used
	// when DebugInfo is enabled so source-level DWARF variables remain intact).
	PreserveNamedLocals bool

	// EnableFieldSROA splits field-addressed non-escaping small structs/tuples
	// into per-field SSA variables.
	EnableFieldSROA bool

	// AllowStructWhole allows whole-value Cytron SSA promotion for small
	// zeroable structs (<= 32B, <= 6 leaves).
	AllowStructWhole bool

	// AllowTupleMaxBlocks permits promoting TypeTuple allocas when the number
	// of reachable blocks is <= AllowTupleMaxBlocks (0 disables tuple allocas).
	AllowTupleMaxBlocks int

	// AllowDeadAndSingleStoreAnyType eliminates dead non-address-taken OpAllocs
	// (0 reachable loads) and forwards single-dominating-store OpAllocs in any
	// reachable non-skipped block regardless of struct size.
	AllowDeadAndSingleStoreAnyType bool

	// MaxMultiSSABlocks caps Cytron SSA promotion for multi-store allocas when
	// > 0 (0 = unlimited).
	MaxMultiSSABlocks int

	// DeferExitOnlyNonGCLoopPhis defers non-GC allocas whose loop-header OpPhi
	// feeds only cold loop-exit loads (marking those exit loads FlagVolatile),
	// preventing dead-in-loop backedge spill copies in non-LLVM backends.
	DeferExitOnlyNonGCLoopPhis bool

	// RequireZeroAuxInt rejects OpAllocs with AuxInt != 0 (when false, only
	// AuxInt > 0 is rejected).
	RequireZeroAuxInt bool

	// RejectEscapesFlag skips OpAllocs carrying FlagEscapes or FlagVolatile.
	RejectEscapesFlag bool

	// OpsLowered indicates Core-IR OpConvert lowering has already completed.
	OpsLowered bool

	// VerifyResult runs mir.Verify on the transformed function when
	// VerifyEnabled() is true, falling back to orig on any verification error.
	VerifyResult bool

	// BoolTypeID is the HIR bool TypeID used for unreachable branch-cond fallback.
	BoolTypeID hir.TypeID

	// Optional callbacks for exact physical size & GC pointer presence (when
	// nil, defaults to types[tid].Size and types[tid].HasPointers).
	TypeSize   func(hir.TypeID) int64
	TypeHasPtr func(hir.TypeID) bool

	// TrackedValues lists original ValueIDs (e.g. coroutine suspend sites) to
	// remap through the promotion's old->new value map.
	TrackedValues []ValueID
}

// IsUserDebugVarName reports whether name is a Go source-level variable name
// (non-empty, not blank "_", and not a compiler-synthesized "." temporary).
func IsUserDebugVarName(name string) bool {
	return name != "" && name[0] != '.' && name != "_"
}

// IsProtectedAllocSym reports whether sym names an internal runtime/compiler
// stack slot that must never be eliminated or promoted to SSA.
func IsProtectedAllocSym(sym string) bool {
	if sym == "" {
		return false
	}
	switch sym {
	case ".eh.catch", ".panic.frame", ".gc.frame", ".coro.ret", ".coro.frame":
		return true
	}
	return strings.HasPrefix(sym, ".gc.") ||
		strings.HasPrefix(sym, ".eh.") ||
		strings.HasPrefix(sym, ".panic.") ||
		strings.HasPrefix(sym, ".coro.") ||
		strings.HasPrefix(sym, ".defer") ||
		strings.HasPrefix(sym, ".sel_v_") ||
		strings.HasPrefix(sym, ".sel_ok_")
}

// IsAddrProducingOp reports whether op produces a runtime pointer while
// carrying its pointee/container TypeID in Value.Type (rather than *Elem).
func IsAddrProducingOp(op Op) bool {
	switch op {
	case OpAlloc, OpHeapAlloc, OpGlobalAddr,
		OpFieldAddr, OpSliceElemAddr, OpPtrIndex, OpUnsafeAdd, OpUnsafeData:
		return true
	default:
		return false
	}
}

func isMem2RegSetjmpSym(sym string) bool {
	return sym == "_setjmp" || sym == "setjmp" || sym == "sigsetjmp" || sym == "__llgo2_setjmp"
}

type mem2regFieldAddr struct {
	allocVid ValueID
	fieldIdx int
	fieldTid hir.TypeID
}

type mem2regVar struct {
	allocVid   ValueID
	fieldIdx   int // -1 for whole-value promotion; >=0 for struct field SROA
	tid        hir.TypeID
	noZeroInit bool // true for dead / single-dominating-store allocas needing no bb0 zero constant
}

type mem2regPhiEntry struct {
	varIdx int
	phiVid ValueID
}

func mem2regTypeDesc(types []hir.TypeDesc, tid hir.TypeID) *hir.TypeDesc {
	if tid == 0 || int(tid) >= len(types) {
		return nil
	}
	return &types[tid]
}

// isMem2RegZeroableType reports whether tid can be represented as an SSA value
// (scalar or small register-representable aggregate <= 32B and <= 6 leaves)
// and zero-initialized with an explicit typed constant in bb0.
func isMem2RegZeroableType(types []hir.TypeDesc, typeSize func(hir.TypeID) int64, allowStruct bool, tid hir.TypeID, depth int) (int, bool) {
	if tid == 0 || depth > 4 {
		return 0, false
	}
	td := mem2regTypeDesc(types, tid)
	if td == nil {
		return 0, false
	}
	sz := td.Size
	if typeSize != nil {
		sz = typeSize(tid)
	}
	if sz <= 0 || sz > 32 {
		return 0, false
	}
	switch td.Kind {
	case hir.TypeBool,
		hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr,
		hir.TypeFloat32, hir.TypeFloat64,
		hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		return 1, true
	case hir.TypeString, hir.TypeInterface, hir.TypeComplex64, hir.TypeComplex128:
		return 2, true
	case hir.TypeSlice:
		return 3, true
	case hir.TypeStruct, hir.TypeTuple:
		if !allowStruct || len(td.Fields) == 0 || len(td.Fields) > 6 {
			return 0, false
		}
		total := 0
		for _, f := range td.Fields {
			n, fok := isMem2RegZeroableType(types, typeSize, allowStruct, f.Type, depth+1)
			if !fok {
				return 0, false
			}
			total += n
			if total > 6 {
				return 0, false
			}
		}
		return total, total > 0
	default:
		return 0, false
	}
}

func emitMem2RegTypedZeroInB0(nf *Func, types []hir.TypeDesc, tid hir.TypeID) ValueID {
	td := mem2regTypeDesc(types, tid)
	if td == nil {
		return nf.Emit(0, OpConstNil, tid, 0, "", 0, 0)
	}
	switch td.Kind {
	case hir.TypeBool:
		return nf.Emit(0, OpConstBool, tid, 0, "", 0, 0)
	case hir.TypeInt, hir.TypeInt8, hir.TypeInt16, hir.TypeInt32, hir.TypeInt64,
		hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
		return nf.Emit(0, OpConstInt, tid, 0, "", 0, 0)
	case hir.TypeFloat32, hir.TypeFloat64:
		return nf.Emit(0, OpConstFloat, tid, 0, "0", 0, 0)
	case hir.TypeString:
		return nf.Emit(0, OpConstString, tid, 0, "", 0, 0)
	case hir.TypeComplex64, hir.TypeComplex128:
		return nf.Emit(0, OpConstComplex, tid, 0, "0,0", 0, 0)
	default:
		// Pointer, UnsafePtr, Map, Chan, Signature, Slice, Interface, Struct:
		// OpConstNil is llgo2's universal typed zero value across mir/lower and Kova.
		return nf.Emit(0, OpConstNil, tid, 0, "", 0, 0)
	}
}

// mem2regStoreValMatches reports whether stored value valVid matches wantTid
// without silently erasing TypeMap/TypeChan/TypeSignature/pointer TypeIDs.
// The only permitted TypeID mismatch is address-producing ops whose Value.Type
// holds the pointee/container TypeID while producing a pointer matching *Elem
// or unsafe.Pointer.
func mem2regStoreValMatches(types []hir.TypeDesc, opsLowered bool, orig *Func, valVid ValueID, wantTid hir.TypeID) bool {
	if int(valVid) >= len(orig.Values) {
		return false
	}
	v := &orig.Values[valVid]
	if v.Type == wantTid {
		return true
	}
	wantTd := mem2regTypeDesc(types, wantTid)
	if wantTd == nil || !IsAddrProducingOp(v.Op) {
		return false
	}
	// Before OpsLowered, emitting OpConvert(wantTid, v) must never collide with
	// lowerConvert's aggregate/slice-to-pointer conversions.
	if !opsLowered {
		if srcTd := mem2regTypeDesc(types, v.Type); srcTd != nil {
			switch srcTd.Kind {
			case hir.TypeString, hir.TypeSlice, hir.TypeComplex64, hir.TypeComplex128, hir.TypeArray:
				return false
			}
		}
	}
	if wantTd.Kind == hir.TypeUnsafePtr {
		return true
	}
	if wantTd.Kind != hir.TypePointer {
		return false
	}
	if v.Op == OpFieldAddr {
		ctd := mem2regTypeDesc(types, v.Type)
		idx := int(v.AuxInt)
		return ctd != nil && (ctd.Kind == hir.TypeStruct || ctd.Kind == hir.TypeTuple) &&
			idx >= 0 && idx < len(ctd.Fields) && ctd.Fields[idx].Type == wantTd.Elem
	}
	return v.Type == wantTd.Elem
}

// PromoteAllocasToSSA promotes eligible non-address-taken OpAllocs in orig to
// pruned SSA form (optionally with small-struct Field SROA, dead-alloca removal,
// single-dominating-store forwarding, and tracked ValueID remapping).
//
// Soundness (fail-closed):
//   - Bails out on setjmp, loop-header entry blocks, and (when SkipDeferFuncs)
//     OpDeferPush/OpDeferRun/OpRecover.
//   - Skips metadata/protected allocas, volatile/type-punned accesses, allocas
//     escaping across ANY block, and allocas touching SkipBlocks.
//   - Preserves Go zero-initialization semantics via explicit typed constants.
func PromoteAllocasToSSA(orig *Func, types []hir.TypeDesc, opts Mem2RegOptions) (*Func, []ValueID, bool) {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return orig, opts.TrackedValues, false
	}

	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)

	dt := ComputeDomTree(orig)
	if len(dt.RPO) == 0 {
		return orig, opts.TrackedValues, false
	}
	inReach := make([]bool, nBlks)
	for _, b := range dt.RPO {
		inReach[b] = true
	}
	// Bail out if bb0 has a reachable backedge predecessor.
	for _, p := range orig.Blocks[0].Preds {
		if int(p) < nBlks && inReach[p] {
			return orig, opts.TrackedValues, false
		}
	}

	typeHasPtr := func(tid hir.TypeID) bool {
		if opts.TypeHasPtr != nil {
			return opts.TypeHasPtr(tid)
		}
		if td := mem2regTypeDesc(types, tid); td != nil {
			return td.HasPointers
		}
		return false
	}

	allowTupleAlloca := opts.AllowTupleMaxBlocks > 0 && len(dt.RPO) <= opts.AllowTupleMaxBlocks
	allowMultiSSA := opts.MaxMultiSSABlocks <= 0 || len(dt.RPO) <= opts.MaxMultiSSABlocks

	valPos := make([]int, nVals)
	for i := range valPos {
		valPos[i] = -1
	}

	// Scan for function-level hazards and collect candidate OpAllocs.
	candAlloc := make(map[ValueID]bool)
	var candOrder []ValueID
	for bi := 0; bi < nBlks; bi++ {
		for pos, vid := range orig.Blocks[bi].Values {
			if int(vid) < nVals {
				valPos[vid] = pos
			}
			v := &orig.Values[vid]
			switch v.Op {
			case OpDeferPush, OpDeferRun, OpRecover:
				if opts.SkipDeferFuncs {
					return orig, opts.TrackedValues, false
				}
			case OpCall, OpForeignCall:
				if isMem2RegSetjmpSym(v.AuxSym) {
					return orig, opts.TrackedValues, false
				}
			case OpAlloc:
				if !inReach[bi] || opts.SkipBlocks[BlockID(bi)] {
					continue
				}
				if (v.Flags & FlagNoGCRoot) != 0 {
					continue
				}
				if opts.RejectEscapesFlag && (v.Flags&(FlagEscapes|FlagVolatile)) != 0 {
					continue
				}
				if opts.RequireZeroAuxInt {
					if v.AuxInt != 0 {
						continue
					}
				} else if v.AuxInt > 0 {
					continue
				}
				if IsProtectedAllocSym(v.AuxSym) {
					continue
				}
				if opts.PreserveNamedLocals && IsUserDebugVarName(v.AuxSym) {
					continue
				}
				if v.Type == 0 {
					continue
				}
				if !opts.AllowDeadAndSingleStoreAnyType {
					if bi != 0 {
						continue
					}
					if td := mem2regTypeDesc(types, v.Type); td != nil && td.Kind == hir.TypeTuple && !allowTupleAlloca {
						continue
					}
					if _, ok := isMem2RegZeroableType(types, opts.TypeSize, opts.AllowStructWhole, v.Type, 0); !ok {
						continue
					}
				}
				candAlloc[vid] = true
				candOrder = append(candOrder, vid)
			}
		}
	}
	if len(candOrder) == 0 {
		return orig, opts.TrackedValues, false
	}

	// Pass 1 (optional): Collect constant OpFieldAddr uses on candidate TypeStruct/TypeTuple allocas.
	fieldAddrs := make(map[ValueID]mem2regFieldAddr)
	hasFieldAddr := make(map[ValueID]bool)
	escaped := make(map[ValueID]bool)
	if opts.EnableFieldSROA {
		for bi := 0; bi < nBlks; bi++ {
			for _, vid := range orig.Blocks[bi].Values {
				v := &orig.Values[vid]
				if v.Op != OpFieldAddr {
					continue
				}
				args := orig.ValueArgs(vid)
				if len(args) != 1 || !candAlloc[args[0]] {
					continue
				}
				a := args[0]
				aTid := orig.Values[a].Type
				td := mem2regTypeDesc(types, aTid)
				idx := int(v.AuxInt)
				if td != nil && (td.Kind == hir.TypeStruct || td.Kind == hir.TypeTuple) && v.Type == aTid && idx >= 0 && idx < len(td.Fields) {
					fieldAddrs[vid] = mem2regFieldAddr{
						allocVid: a,
						fieldIdx: idx,
						fieldTid: td.Fields[idx].Type,
					}
					hasFieldAddr[a] = true
				} else {
					escaped[a] = true
				}
			}
		}
	}

	// Pass 2: Verify ALL uses across ALL blocks (fail-closed escape + exact type match).
	hasReachLoad := make(map[ValueID]bool)
	var loadsByAlloc map[ValueID][]ValueID
	var storesByAlloc map[ValueID][]ValueID
	if opts.AllowDeadAndSingleStoreAnyType {
		loadsByAlloc = make(map[ValueID][]ValueID)
		storesByAlloc = make(map[ValueID][]ValueID)
	}

	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		inSkip := opts.SkipBlocks[b.ID]
		if b.RetVal != NoValue {
			if candAlloc[b.RetVal] {
				escaped[b.RetVal] = true
			} else if fa, ok := fieldAddrs[b.RetVal]; ok {
				escaped[fa.allocVid] = true
			}
		}
		if b.Cond != NoValue {
			if candAlloc[b.Cond] {
				escaped[b.Cond] = true
			} else if fa, ok := fieldAddrs[b.Cond]; ok {
				escaped[fa.allocVid] = true
			}
		}
		for _, vid := range b.Values {
			v := &orig.Values[vid]
			if v.Op == OpPhi && (v.Flags&FlagIsMem) != 0 {
				continue
			}
			args := orig.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				arg := args[k]
				if candAlloc[arg] {
					if escaped[arg] {
						continue
					}
					if inSkip {
						escaped[arg] = true
						continue
					}
					aTid := orig.Values[arg].Type
					switch {
					case opts.EnableFieldSROA && v.Op == OpFieldAddr && k == 0:
						if _, ok := fieldAddrs[vid]; !ok {
							escaped[arg] = true
						}
					case v.Op == OpLoad && k == 0 && (v.Flags&FlagVolatile) == 0 && v.Type == aTid:
						if inReach[bi] {
							hasReachLoad[arg] = true
							if loadsByAlloc != nil {
								loadsByAlloc[arg] = append(loadsByAlloc[arg], vid)
							}
						}
					case (v.Op == OpStore || v.Op == OpWriteBarrier) && k == 0 && (v.Flags&FlagVolatile) == 0 &&
						len(args) >= 2 && args[1] != arg && mem2regStoreValMatches(types, opts.OpsLowered, orig, args[1], aTid):
						if inReach[bi] && storesByAlloc != nil {
							storesByAlloc[arg] = append(storesByAlloc[arg], vid)
						}
					case v.Op == OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" && k == 0 &&
						len(args) >= 2 && args[1] != arg:
						// Write-barrier intrinsic on a non-escaping local stack alloca is a no-op.
					default:
						escaped[arg] = true
					}
				} else if fa, isFA := fieldAddrs[arg]; isFA {
					if escaped[fa.allocVid] {
						continue
					}
					if inSkip {
						escaped[fa.allocVid] = true
						continue
					}
					switch {
					case v.Op == OpLoad && k == 0 && (v.Flags&FlagVolatile) == 0 && v.Type == fa.fieldTid:
						if inReach[bi] {
							hasReachLoad[fa.allocVid] = true
						}
					case (v.Op == OpStore || v.Op == OpWriteBarrier) && k == 0 && (v.Flags&FlagVolatile) == 0 &&
						len(args) >= 2 && args[1] != arg && args[1] != fa.allocVid && mem2regStoreValMatches(types, opts.OpsLowered, orig, args[1], fa.fieldTid):
					case v.Op == OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" && k == 0 &&
						len(args) >= 2 && args[1] != arg && args[1] != fa.allocVid:
					default:
						escaped[fa.allocVid] = true
					}
				}
			}
		}
	}

	dominatesVal := func(a, b ValueID) bool {
		ba, bb := orig.Values[a].Block, orig.Values[b].Block
		if ba == bb {
			return valPos[a] >= 0 && valPos[b] >= 0 && valPos[a] < valPos[b]
		}
		return dt.Dominates(ba, bb)
	}

	// Partition non-escaped candidates into unified SSA variables (dead / single-
	// dominating-store allocas use noZeroInit=true; multi-store entry allocas use
	// pruned-IDF Cytron SSA, whole or field-SROA).
	promotedAlloc := make(map[ValueID]bool)
	allocWholeVar := make(map[ValueID]int)
	allocFieldBase := make(map[ValueID]int)
	allocFieldCount := make(map[ValueID]int)
	var vars []mem2regVar

	for _, a := range candOrder {
		if escaped[a] {
			continue
		}
		aTid := orig.Values[a].Type
		noZeroInit := false
		if opts.AllowDeadAndSingleStoreAnyType && !hasFieldAddr[a] {
			lds := loadsByAlloc[a]
			sts := storesByAlloc[a]
			if len(lds) == 0 {
				noZeroInit = true
			} else if len(sts) == 1 {
				st := sts[0]
				allDom := true
				for _, ld := range lds {
					if !dominatesVal(st, ld) {
						allDom = false
						break
					}
				}
				if allDom {
					noZeroInit = true
				}
			}
			if !noZeroInit {
				// Fall through to Cytron SSA promotion only if block 0, zeroable, and within block cap.
				if !allowMultiSSA || orig.Values[a].Block != 0 {
					continue
				}
				if td := mem2regTypeDesc(types, aTid); td != nil && td.Kind == hir.TypeTuple && !allowTupleAlloca {
					continue
				}
				if _, ok := isMem2RegZeroableType(types, opts.TypeSize, opts.AllowStructWhole, aTid, 0); !ok {
					continue
				}
			}
		}

		promotedAlloc[a] = true
		if hasFieldAddr[a] {
			td := mem2regTypeDesc(types, aTid)
			base := len(vars)
			allocFieldBase[a] = base
			allocFieldCount[a] = len(td.Fields)
			for fi, f := range td.Fields {
				vars = append(vars, mem2regVar{
					allocVid: a,
					fieldIdx: fi,
					tid:      f.Type,
				})
			}
		} else {
			allocWholeVar[a] = len(vars)
			vars = append(vars, mem2regVar{
				allocVid:   a,
				fieldIdx:   -1,
				tid:        aTid,
				noZeroInit: noZeroInit,
			})
		}
	}
	if len(vars) == 0 {
		return orig, opts.TrackedValues, false
	}

	// Identify eliminated FieldAddr values (only for promoted allocas).
	elimFieldAddr := make(map[ValueID]mem2regFieldAddr)
	for faVid, fa := range fieldAddrs {
		if promotedAlloc[fa.allocVid] {
			elimFieldAddr[faVid] = fa
		}
	}

	// Classify promoted loads/stores and record per-var def & upward-exposed live-in blocks.
	type loadAction struct {
		isWholeStructPack bool
		varIdx            int
		fieldCount        int
		structTid         hir.TypeID
	}
	type storeAction struct {
		isWholeStructSplit bool
		varIdx             int
		fieldCount         int
	}
	loadActs := make(map[ValueID]loadAction)
	storeActs := make(map[ValueID]storeAction)
	elimWBPtr := make(map[ValueID]ValueID)
	defBlocks := make([][]int, len(vars))
	defBlockSeen := make([]map[int]bool, len(vars))
	liveInBlocks := make([][]int, len(vars))
	liveInSeeded := make([]map[int]bool, len(vars))
	markDef := func(vi, bi int) {
		if !inReach[bi] {
			return
		}
		if defBlockSeen[vi] == nil {
			defBlockSeen[vi] = make(map[int]bool, 4)
		}
		if !defBlockSeen[vi][bi] {
			defBlockSeen[vi][bi] = true
			defBlocks[vi] = append(defBlocks[vi], bi)
		}
	}
	markUse := func(vi, bi int) {
		if !inReach[bi] {
			return
		}
		if defBlockSeen[vi] != nil && defBlockSeen[vi][bi] {
			return
		}
		if liveInSeeded[vi] == nil {
			liveInSeeded[vi] = make(map[int]bool, 4)
		}
		if !liveInSeeded[vi][bi] {
			liveInSeeded[vi][bi] = true
			liveInBlocks[vi] = append(liveInBlocks[vi], bi)
		}
	}

	for bi := 0; bi < nBlks; bi++ {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			if v.Op == OpLoad && len(args) >= 1 {
				ptr := args[0]
				if promotedAlloc[ptr] {
					if base, isSROA := allocFieldBase[ptr]; isSROA {
						cnt := allocFieldCount[ptr]
						loadActs[vid] = loadAction{
							isWholeStructPack: true,
							varIdx:            base,
							fieldCount:        cnt,
							structTid:         orig.Values[ptr].Type,
						}
						for k := 0; k < cnt; k++ {
							markUse(base+k, bi)
						}
					} else {
						vi := allocWholeVar[ptr]
						loadActs[vid] = loadAction{varIdx: vi}
						markUse(vi, bi)
					}
				} else if fa, ok := elimFieldAddr[ptr]; ok {
					vi := allocFieldBase[fa.allocVid] + fa.fieldIdx
					loadActs[vid] = loadAction{varIdx: vi}
					markUse(vi, bi)
				}
			} else if (v.Op == OpStore || v.Op == OpWriteBarrier) && len(args) >= 2 {
				ptr := args[0]
				if promotedAlloc[ptr] {
					if base, isSROA := allocFieldBase[ptr]; isSROA {
						cnt := allocFieldCount[ptr]
						storeActs[vid] = storeAction{
							isWholeStructSplit: true,
							varIdx:             base,
							fieldCount:         cnt,
						}
						for k := 0; k < cnt; k++ {
							markDef(base+k, bi)
						}
					} else {
						vi := allocWholeVar[ptr]
						storeActs[vid] = storeAction{varIdx: vi}
						markDef(vi, bi)
					}
				} else if fa, ok := elimFieldAddr[ptr]; ok {
					vi := allocFieldBase[fa.allocVid] + fa.fieldIdx
					storeActs[vid] = storeAction{varIdx: vi}
					markDef(vi, bi)
				}
			} else if v.Op == OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" && len(args) >= 2 {
				ptr := args[0]
				if promotedAlloc[ptr] {
					elimWBPtr[vid] = ptr
				} else if fa, ok := elimFieldAddr[ptr]; ok {
					elimWBPtr[vid] = fa.allocVid
				}
			}
		}
	}

	// Build dominator tree children, natural loop membership, and dominance frontiers.
	domChildren := make([][]int, nBlks)
	for _, b := range dt.RPO {
		bi := int(b)
		if bi == 0 {
			continue
		}
		p := int(dt.IDom[bi])
		if p >= 0 && p < nBlks && p != bi {
			domChildren[p] = append(domChildren[p], bi)
		}
	}

	var inLoop []bool
	if opts.DeferExitOnlyNonGCLoopPhis && len(vars) > 0 {
		inLoop = make([]bool, nBlks)
		for _, b := range dt.RPO {
			bi := int(b)
			for _, s := range orig.Blocks[bi].Succs {
				si := int(s)
				if si >= 0 && si < nBlks && inReach[si] && dt.Dominates(BlockID(si), BlockID(bi)) {
					inLoop[si] = true
					if !inLoop[bi] {
						inLoop[bi] = true
						lwl := []int{bi}
						for len(lwl) > 0 {
							cur := lwl[len(lwl)-1]
							lwl = lwl[:len(lwl)-1]
							for _, p := range orig.Blocks[cur].Preds {
								pi := int(p)
								if pi >= 0 && pi < nBlks && inReach[pi] && !inLoop[pi] {
									inLoop[pi] = true
									lwl = append(lwl, pi)
								}
							}
						}
					}
				}
			}
		}
	}

	perVarPhis := make([][]int, len(vars))
	deferredAlloc := make(map[ValueID]bool)
	deferredExitOnlyAlloc := make(map[ValueID]bool)

	if len(vars) > 0 {
		domFrontier := make([][]int, nBlks)
		dfSeen := make([]map[int]bool, nBlks)
		for _, b := range dt.RPO {
			bi := int(b)
			preds := orig.Blocks[bi].Preds
			reachPredCnt := 0
			for _, p := range preds {
				if int(p) < nBlks && inReach[p] {
					reachPredCnt++
				}
			}
			if reachPredCnt < 2 {
				continue
			}
			id := int(dt.IDom[bi])
			for _, p := range preds {
				runner := int(p)
				if runner < 0 || runner >= nBlks || !inReach[runner] {
					continue
				}
				for runner != id && runner >= 0 {
					if dfSeen[runner] == nil {
						dfSeen[runner] = make(map[int]bool, 4)
					}
					if !dfSeen[runner][bi] {
						dfSeen[runner][bi] = true
						domFrontier[runner] = append(domFrontier[runner], bi)
					}
					if runner == 0 {
						break
					}
					runner = int(dt.IDom[runner])
				}
			}
		}

		// Pruned iterated dominance frontier phi placement (LLVM ComputeLiveInBlocks).
		computeLiveIn := func(seeds []int, defSeen map[int]bool) map[int]bool {
			res := make(map[int]bool, len(seeds)*2)
			wl := make([]int, 0, len(seeds)*2)
			for _, b := range seeds {
				res[b] = true
				wl = append(wl, b)
			}
			for len(wl) > 0 {
				b := wl[len(wl)-1]
				wl = wl[:len(wl)-1]
				for _, p := range orig.Blocks[b].Preds {
					pi := int(p)
					if pi < 0 || pi >= nBlks || !inReach[pi] || res[pi] || defSeen[pi] {
						continue
					}
					res[pi] = true
					wl = append(wl, pi)
				}
			}
			return res
		}
		for vi, sv := range vars {
			if sv.noZeroInit || !hasReachLoad[sv.allocVid] || len(defBlocks[vi]) == 0 || len(liveInBlocks[vi]) == 0 {
				continue
			}
			liveIn := computeLiveIn(liveInBlocks[vi], defBlockSeen[vi])
			var liveInLoop map[int]bool
			if inLoop != nil {
				var loopSeeds []int
				for _, b := range liveInBlocks[vi] {
					if inLoop[b] {
						loopSeeds = append(loopSeeds, b)
					}
				}
				liveInLoop = computeLiveIn(loopSeeds, defBlockSeen[vi])
			}

			hasPhi := make(map[int]bool, len(defBlocks[vi]))
			everInWL := make(map[int]bool, len(defBlocks[vi]))
			wl := make([]int, 0, len(defBlocks[vi]))
			for _, b := range defBlocks[vi] {
				everInWL[b] = true
				wl = append(wl, b)
			}
			placesExitOnlyLoopPhi := false
			placesSkipBlockPhi := false
			for len(wl) > 0 {
				x := wl[len(wl)-1]
				wl = wl[:len(wl)-1]
				for _, y := range domFrontier[x] {
					if !hasPhi[y] && liveIn[y] {
						if opts.SkipBlocks[BlockID(y)] {
							placesSkipBlockPhi = true
							wl = nil
							break
						}
						hasPhi[y] = true
						perVarPhis[vi] = append(perVarPhis[vi], y)
						if inLoop != nil && inLoop[y] && !liveInLoop[y] {
							placesExitOnlyLoopPhi = true
						}
						if !everInWL[y] {
							everInWL[y] = true
							wl = append(wl, y)
						}
					}
				}
			}
			if placesSkipBlockPhi {
				deferredAlloc[sv.allocVid] = true
				perVarPhis[vi] = nil
			} else if placesExitOnlyLoopPhi && !typeHasPtr(orig.Values[sv.allocVid].Type) {
				deferredAlloc[sv.allocVid] = true
				deferredExitOnlyAlloc[sv.allocVid] = true
			} else if len(perVarPhis[vi]) > 1 {
				sort.Ints(perVarPhis[vi])
			}
		}
	}

	deferredExitLoads := make(map[ValueID]bool)
	if len(deferredAlloc) > 0 {
		for faVid, fa := range elimFieldAddr {
			if deferredAlloc[fa.allocVid] {
				delete(elimFieldAddr, faVid)
			}
		}
		for lVid, la := range loadActs {
			aVid := vars[la.varIdx].allocVid
			if deferredAlloc[aVid] {
				if deferredExitOnlyAlloc[aVid] && inLoop != nil && !inLoop[orig.Values[lVid].Block] {
					deferredExitLoads[lVid] = true
				}
				delete(loadActs, lVid)
			}
		}
		for sVid, sa := range storeActs {
			if deferredAlloc[vars[sa.varIdx].allocVid] {
				delete(storeActs, sVid)
			}
		}
		for wbVid, aVid := range elimWBPtr {
			if deferredAlloc[aVid] {
				delete(elimWBPtr, wbVid)
			}
		}
		anyLeft := false
		for a := range promotedAlloc {
			if deferredAlloc[a] {
				delete(promotedAlloc, a)
			} else {
				anyLeft = true
			}
		}
		if !anyLeft && len(deferredExitLoads) == 0 {
			return orig, opts.TrackedValues, false
		}
	}

	blockPhis := make([][]mem2regPhiEntry, nBlks)
	for vi, ys := range perVarPhis {
		if deferredAlloc[vars[vi].allocVid] {
			continue
		}
		for _, y := range ys {
			blockPhis[y] = append(blockPhis[y], mem2regPhiEntry{varIdx: vi})
		}
	}

	// Build fresh mir.Func preserving BlockIDs and CFG topology.
	nf := &Func{
		Name:           orig.Name,
		Line:           orig.Line,
		Target:         orig.Target,
		TargetFeatures: orig.TargetFeatures,
		NoInline:       orig.NoInline,
		IsCoro:         orig.IsCoro,
		IsCoroResume:   orig.IsCoroResume,
		ParamTypes:     append([]hir.TypeID(nil), orig.ParamTypes...),
		ResultTypes:    append([]hir.TypeID(nil), orig.ResultTypes...),
		FrameDbgVars:   append([]FrameDbgVar(nil), orig.FrameDbgVars...),
		Blocks:         make([]Block, nBlks),
		Values:         make([]Value, 0, nVals+len(vars)*2),
		Args:           make([]ValueID, 0, len(orig.Args)+len(vars)*4),
	}
	for bi := 0; bi < nBlks; bi++ {
		ob := &orig.Blocks[bi]
		nf.Blocks[bi] = Block{
			ID:            ob.ID,
			Label:         ob.Label,
			Preds:         append([]BlockID(nil), ob.Preds...),
			Succs:         append([]BlockID(nil), ob.Succs...),
			Term:          ob.Term,
			Cond:          NoValue,
			RetVal:        NoValue,
			TermMem:       NoValue,
			SwitchKeys:    append([]int64(nil), ob.SwitchKeys...),
			SwitchTargets: append([]BlockID(nil), ob.SwitchTargets...),
		}
	}

	valMap := make([]ValueID, nVals)
	for i := range valMap {
		valMap[i] = NoValue
	}

	// Emit v0 = OpInitMem first (required by mir.Verify), followed by typed entry zero constants.
	v0 := orig.Values[0]
	nf.Emit(0, v0.Op, v0.Type, v0.AuxInt, v0.AuxSym, v0.Flags, v0.Line)
	valMap[0] = 0

	zeroVals := make([]ValueID, len(vars))
	for i := range zeroVals {
		zeroVals[i] = NoValue
	}
	zeroCache := make(map[hir.TypeID]ValueID, len(vars))
	for vi, sv := range vars {
		if deferredAlloc[sv.allocVid] || sv.noZeroInit {
			continue
		}
		if zv, ok := zeroCache[sv.tid]; ok {
			zeroVals[vi] = zv
		} else {
			zv = emitMem2RegTypedZeroInB0(nf, types, sv.tid)
			zeroCache[sv.tid] = zv
			zeroVals[vi] = zv
		}
	}

	// Phase A: Pre-emit all existing OpPhis + newly inserted promoted OpPhis at block heads.
	type origPhiRec struct {
		oldVid ValueID
		newVid ValueID
	}
	var origPhis []origPhiRec
	for bi := 0; bi < nBlks; bi++ {
		nPreds := len(orig.Blocks[bi].Preds)
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if v.Op != OpPhi {
				continue
			}
			placeholder := make([]ValueID, len(orig.ValueArgs(vid)))
			nvid := nf.Emit(BlockID(bi), OpPhi, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, placeholder...)
			valMap[vid] = nvid
			origPhis = append(origPhis, origPhiRec{oldVid: vid, newVid: nvid})
		}
		if len(blockPhis[bi]) > 0 {
			for pi := range blockPhis[bi] {
				vi := blockPhis[bi][pi].varIdx
				initArgs := make([]ValueID, nPreds)
				for j := range initArgs {
					initArgs[j] = zeroVals[vi]
				}
				pvid := nf.Emit(BlockID(bi), OpPhi, vars[vi].tid, 0, "", 0, 0, initArgs...)
				blockPhis[bi][pi].phiVid = pvid
			}
		}
	}

	resolve := func(oldVid ValueID) (ValueID, bool) {
		if oldVid == NoValue {
			return NoValue, true
		}
		if int(oldVid) < 0 || int(oldVid) >= nVals {
			return NoValue, false
		}
		nv := valMap[oldVid]
		if nv == NoValue {
			return NoValue, false
		}
		return nv, true
	}

	// Phase B: Dominator-tree DFS renaming from bb0.
	stacks := make([][]ValueID, len(vars))
	for vi, sv := range vars {
		if !deferredAlloc[sv.allocVid] && !sv.noZeroInit {
			stacks[vi] = []ValueID{zeroVals[vi]}
		}
	}
	failed := false

	var renameDFS func(bi int)
	renameDFS = func(bi int) {
		if failed {
			return
		}
		savedLen := make([]int, len(vars))
		for vi := range vars {
			savedLen[vi] = len(stacks[vi])
		}
		for _, pe := range blockPhis[bi] {
			stacks[pe.varIdx] = append(stacks[pe.varIdx], pe.phiVid)
		}

		ob := &orig.Blocks[bi]
		for _, vid := range ob.Values {
			if vid == 0 {
				continue
			}
			v := &orig.Values[vid]
			if v.Op == OpPhi {
				continue
			}
			if promotedAlloc[vid] || elimWBPtr[vid] != 0 {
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
			if _, isElimFA := elimFieldAddr[vid]; isElimFA {
				continue
			}
			if la, isLoad := loadActs[vid]; isLoad {
				if la.isWholeStructPack {
					elems := make([]ValueID, la.fieldCount)
					for k := 0; k < la.fieldCount; k++ {
						st := stacks[la.varIdx+k]
						if len(st) == 0 {
							failed = true
							return
						}
						elems[k] = st[len(st)-1]
					}
					valMap[vid] = nf.Emit(BlockID(bi), OpPackTuple, la.structTid, 0, "", 0, v.Line, elems...)
				} else {
					st := stacks[la.varIdx]
					if len(st) == 0 {
						failed = true
						return
					}
					valMap[vid] = st[len(st)-1]
				}
				continue
			}
			if sa, isStore := storeActs[vid]; isStore {
				args := orig.ValueArgs(vid)
				if len(args) < 3 {
					failed = true
					return
				}
				inMem, ok := resolve(args[len(args)-1])
				if !ok {
					failed = true
					return
				}
				valMap[vid] = inMem
				if !hasReachLoad[vars[sa.varIdx].allocVid] {
					continue
				}
				storedVal, ok := resolve(args[1])
				if !ok {
					failed = true
					return
				}
				if sa.isWholeStructSplit {
					for k := 0; k < sa.fieldCount; k++ {
						vi := sa.varIdx + k
						fv := nf.Emit(BlockID(bi), OpFieldExtract, vars[vi].tid, int64(k), "", 0, v.Line, storedVal)
						stacks[vi] = append(stacks[vi], fv)
					}
				} else {
					wantTid := vars[sa.varIdx].tid
					if nf.Values[storedVal].Type != wantTid {
						storedVal = nf.Emit(BlockID(bi), OpConvert, wantTid, 0, "", 0, v.Line, storedVal)
					}
					stacks[sa.varIdx] = append(stacks[sa.varIdx], storedVal)
				}
				continue
			}

			origArgs := orig.ValueArgs(vid)
			var mappedArgs []ValueID
			if len(origArgs) > 0 {
				mappedArgs = make([]ValueID, len(origArgs))
				for k, a := range origArgs {
					na, ok := resolve(a)
					if !ok {
						failed = true
						return
					}
					mappedArgs[k] = na
				}
			}
			flags := v.Flags
			if deferredExitLoads[vid] {
				flags |= FlagVolatile
			}
			valMap[vid] = nf.Emit(BlockID(bi), v.Op, v.Type, v.AuxInt, v.AuxSym, flags, v.Line, mappedArgs...)
		}

		nb := &nf.Blocks[bi]
		if ob.Cond != NoValue {
			c, ok := resolve(ob.Cond)
			if !ok {
				failed = true
				return
			}
			nb.Cond = c
		}
		if ob.RetVal != NoValue {
			r, ok := resolve(ob.RetVal)
			if !ok {
				failed = true
				return
			}
			nb.RetVal = r
		}
		if ob.TermMem != NoValue {
			tm, ok := resolve(ob.TermMem)
			if !ok {
				failed = true
				return
			}
			nb.TermMem = tm
		}

		// Populate newly inserted promoted OpPhi incoming edges for all successors.
		seenSucc := make(map[int]bool, len(ob.Succs))
		for _, s := range ob.Succs {
			si := int(s)
			if si < 0 || si >= nBlks || seenSucc[si] {
				continue
			}
			seenSucc[si] = true
			if len(blockPhis[si]) == 0 {
				continue
			}
			sPreds := orig.Blocks[si].Preds
			for j, p := range sPreds {
				if int(p) != bi {
					continue
				}
				for _, pe := range blockPhis[si] {
					st := stacks[pe.varIdx]
					pOff := nf.Values[pe.phiVid].ArgOff
					nf.Args[pOff+uint32(j)] = st[len(st)-1]
				}
			}
		}

		for _, child := range domChildren[bi] {
			renameDFS(child)
			if failed {
				return
			}
		}
		for vi := range vars {
			stacks[vi] = stacks[vi][:savedLen[vi]]
		}
	}
	renameDFS(0)
	if failed {
		return orig, opts.TrackedValues, false
	}

	// Emit unreachable blocks conservatively so mir.Verify block/value integrity holds.
	for bi := 0; bi < nBlks; bi++ {
		if inReach[bi] {
			continue
		}
		ob := &orig.Blocks[bi]
		for _, vid := range ob.Values {
			v := &orig.Values[vid]
			if v.Op == OpPhi {
				continue
			}
			if promotedAlloc[vid] || elimWBPtr[vid] != 0 {
				args := orig.ValueArgs(vid)
				if len(args) > 0 && valMap[args[len(args)-1]] != NoValue {
					valMap[vid] = valMap[args[len(args)-1]]
				} else {
					valMap[vid] = 0
				}
				continue
			}
			if _, isElimFA := elimFieldAddr[vid]; isElimFA {
				continue
			}
			if la, isLoad := loadActs[vid]; isLoad {
				if la.isWholeStructPack {
					valMap[vid] = emitMem2RegTypedZeroInB0(nf, types, la.structTid)
				} else if zeroVals[la.varIdx] != NoValue {
					valMap[vid] = zeroVals[la.varIdx]
				} else {
					valMap[vid] = emitMem2RegTypedZeroInB0(nf, types, v.Type)
				}
				continue
			}
			if _, isStore := storeActs[vid]; isStore {
				args := orig.ValueArgs(vid)
				if len(args) > 0 && valMap[args[len(args)-1]] != NoValue {
					valMap[vid] = valMap[args[len(args)-1]]
				} else {
					valMap[vid] = 0
				}
				continue
			}
			origArgs := orig.ValueArgs(vid)
			mappedArgs := make([]ValueID, len(origArgs))
			for k, a := range origArgs {
				if int(a) >= 0 && int(a) < nVals && valMap[a] != NoValue {
					mappedArgs[k] = valMap[a]
				} else if k == len(origArgs)-1 && v.Op.RequiresMem() {
					mappedArgs[k] = 0
				} else if int(a) >= 0 && int(a) < nVals {
					mappedArgs[k] = emitMem2RegTypedZeroInB0(nf, types, orig.Values[a].Type)
				} else {
					mappedArgs[k] = 0
				}
			}
			valMap[vid] = nf.Emit(BlockID(bi), v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, mappedArgs...)
		}
		nb := &nf.Blocks[bi]
		if ob.Cond != NoValue {
			if int(ob.Cond) < nVals && valMap[ob.Cond] != NoValue {
				nb.Cond = valMap[ob.Cond]
			} else if ob.Term == TermSwitch && int(ob.Cond) < nVals {
				nb.Cond = emitMem2RegTypedZeroInB0(nf, types, orig.Values[ob.Cond].Type)
			} else {
				nb.Cond = emitMem2RegTypedZeroInB0(nf, types, opts.BoolTypeID)
			}
		}
		if ob.RetVal != NoValue {
			if int(ob.RetVal) < nVals && valMap[ob.RetVal] != NoValue {
				nb.RetVal = valMap[ob.RetVal]
			} else if int(ob.RetVal) < nVals {
				nb.RetVal = emitMem2RegTypedZeroInB0(nf, types, orig.Values[ob.RetVal].Type)
			}
		}
		if ob.TermMem != NoValue {
			if int(ob.TermMem) < nVals && valMap[ob.TermMem] != NoValue {
				nb.TermMem = valMap[ob.TermMem]
			} else {
				nb.TermMem = 0
			}
		}
	}

	// Phase C: Patch args of all pre-existing OpPhis.
	for _, rec := range origPhis {
		origArgs := orig.ValueArgs(rec.oldVid)
		nv := &nf.Values[rec.newVid]
		isMemPhi := (nv.Flags & FlagIsMem) != 0
		for j, a := range origArgs {
			if int(a) >= 0 && int(a) < nVals && valMap[a] != NoValue {
				nf.Args[nv.ArgOff+uint32(j)] = valMap[a]
			} else if isMemPhi {
				nf.Args[nv.ArgOff+uint32(j)] = 0
			} else {
				nf.Args[nv.ArgOff+uint32(j)] = emitMem2RegTypedZeroInB0(nf, types, nv.Type)
			}
		}
	}

	// Phase D: Eliminate trivial newly-inserted OpPhis (all non-self args identical).
	phiRepl := simplifyTrivialPromotedPhis(nf, blockPhis, inReach)

	// Remap tracked ValueIDs (e.g. coroutine suspend sites).
	var remapped []ValueID
	if len(opts.TrackedValues) > 0 {
		remapped = make([]ValueID, 0, len(opts.TrackedValues))
		for _, s := range opts.TrackedValues {
			if int(s) < nVals && valMap[s] != NoValue {
				ns := valMap[s]
				if len(phiRepl) > 0 {
					for step := 0; step <= len(phiRepl); step++ {
						next, ok := phiRepl[ns]
						if !ok || next == ns {
							break
						}
						ns = next
					}
				}
				remapped = append(remapped, ns)
			}
		}
		if len(remapped) == 0 {
			return orig, opts.TrackedValues, false
		}
	}

	if opts.VerifyResult && VerifyEnabled() {
		if err := Verify(nf); err != nil {
			return orig, opts.TrackedValues, false
		}
	}
	return nf, remapped, true
}

// simplifyTrivialPromotedPhis removes newly inserted OpPhis whose non-self
// reachable incoming operands all resolve to a single dominating SSA value
// (e.g., loop-invariant variables stored once before the loop).
func simplifyTrivialPromotedPhis(nf *Func, blockPhis [][]mem2regPhiEntry, inReach []bool) map[ValueID]ValueID {
	var candPhis []ValueID
	for bi := range blockPhis {
		if !inReach[bi] {
			continue
		}
		for _, pe := range blockPhis[bi] {
			if pe.phiVid != NoValue {
				candPhis = append(candPhis, pe.phiVid)
			}
		}
	}
	if len(candPhis) == 0 {
		return nil
	}

	repl := make(map[ValueID]ValueID)
	resolve := func(v ValueID) ValueID {
		cur := v
		limit := len(repl) + 1
		for step := 0; step < limit; step++ {
			next, ok := repl[cur]
			if !ok || next == cur {
				break
			}
			cur = next
		}
		for v != cur {
			next, ok := repl[v]
			if !ok || next == v {
				break
			}
			repl[v] = cur
			v = next
		}
		return cur
	}

	changed := true
	for changed {
		changed = false
		for _, pvid := range candPhis {
			if _, done := repl[pvid]; done {
				continue
			}
			pv := &nf.Values[pvid]
			preds := nf.Blocks[pv.Block].Preds
			args := nf.ValueArgs(pvid)
			if len(args) != len(preds) {
				continue
			}
			unique := NoValue
			trivial := true
			for j, a := range args {
				p := int(preds[j])
				if p < 0 || p >= len(inReach) || !inReach[p] {
					continue
				}
				ra := resolve(a)
				if ra == pvid {
					continue
				}
				if unique == NoValue {
					unique = ra
				} else if unique != ra {
					trivial = false
					break
				}
			}
			if trivial && unique != NoValue {
				repl[pvid] = unique
				changed = true
			}
		}
	}
	if len(repl) == 0 {
		return nil
	}

	for i, a := range nf.Args {
		if _, ok := repl[a]; ok {
			nf.Args[i] = resolve(a)
		}
	}
	for bi := range nf.Blocks {
		b := &nf.Blocks[bi]
		if b.Cond != NoValue {
			if _, ok := repl[b.Cond]; ok {
				b.Cond = resolve(b.Cond)
			}
		}
		if b.RetVal != NoValue {
			if _, ok := repl[b.RetVal]; ok {
				b.RetVal = resolve(b.RetVal)
			}
		}
		w := 0
		for _, vid := range b.Values {
			if _, dead := repl[vid]; dead {
				continue
			}
			b.Values[w] = vid
			w++
		}
		b.Values = b.Values[:w]
	}
	return repl
}
