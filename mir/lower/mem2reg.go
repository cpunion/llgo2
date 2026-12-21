package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// promoteAllocasToSSAInPlace runs a general pure-Go MIR Mem2Reg + small-struct
// field SROA pass over all non-synthetic functions in l.unit.
//
// Why this matters for non-LLVM backends (Kova / Pure-Go Tier-0):
//  1. Before small-function inlining: eliminates parameter-copy and local
//     OpAllocs so small helpers shrink ~35-45% and drop entryAllocs to 0.
//  2. Before LowerOps: exposes pure SSA pointers to nilcheck_elim.go, removing
//     redundant nil checks inside hot loops.
//  3. Before LowerGCShadow: eliminates non-escaping scalar, pointer, slice,
//     string, interface, and small-struct OpAllocs BEFORE LowerGCShadow would
//     otherwise register them into gc_frame.ranges[] (escaping their addresses
//     into memory and permanently blocking backend mem2reg). Live promoted
//     pointers remain precisely rooted via gc_frame.slots[] across safepoints.
//
// Soundness (fail-closed):
//   - Skips functions with setjmp, OpDeferPush/OpDeferRun/OpRecover, or DWARF
//     EH unwind blocks (decl.EHUnwindBlock != 0), or loop-header entry blocks.
//   - Skips metadata allocas (FlagNoGCRoot, .gc.*, .eh.*, .panic.*, .coro.*, .defer*).
//   - Requires exact hir.TypeID match on every OpLoad/OpStore (zero type punning),
//     non-volatile accesses only, and zero address escapes across ALL blocks.
//   - Preserves Go's zero-initialization semantics by seeding entry definitions
//     with explicit typed zero constants (never undef).
func promoteAllocasToSSAInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil {
		return
	}
	for i, fn := range l.unit.Funcs {
		if fn == nil || len(fn.Blocks) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && decl.Synthetic {
			continue
		}
		if nf := promoteFuncAllocasToSSA(l, fn, decl); nf != fn {
			l.unit.Funcs[i] = nf
		}
	}
}

type mem2regFieldAddr struct {
	allocVid mir.ValueID
	fieldIdx int
	fieldTid hir.TypeID
}

type mem2regVar struct {
	allocVid mir.ValueID
	fieldIdx int // -1 for whole-value promotion; >=0 for struct field SROA
	tid      hir.TypeID
}

type mem2regPhiEntry struct {
	varIdx int
	phiVid mir.ValueID
}

// isMem2RegZeroableType reports whether tid can be represented as an SSA value
// (scalar or small register-representable aggregate <= 32B and <= 4 scalar leaves)
// and zero-initialized with an explicit typed constant in bb0.
func isMem2RegZeroableType(l *opsLowerer, tid hir.TypeID, depth int) (leafCount int, ok bool) {
	if tid == 0 || depth > 4 {
		return 0, false
	}
	td := l.typeDesc(tid)
	if td == nil {
		return 0, false
	}
	phys := l.physOf(tid)
	if phys.size <= 0 || phys.size > 32 {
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
		if len(td.Fields) == 0 || len(td.Fields) > 6 {
			return 0, false
		}
		total := 0
		for _, f := range td.Fields {
			n, fok := isMem2RegZeroableType(l, f.Type, depth+1)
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

func isProtectedAllocSym(sym string) bool {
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
		strings.HasPrefix(sym, ".defer")
}

func emitTypedZeroInB0(nf *mir.Func, l *opsLowerer, tid hir.TypeID) mir.ValueID {
	td := l.typeDesc(tid)
	if td == nil {
		return nf.Emit(0, mir.OpConstNil, tid, 0, "", 0, 0)
	}
	switch td.Kind {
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
		// Pointer, UnsafePtr, Map, Chan, Signature, Slice, Interface, Struct:
		// OpConstNil is llgo2's universal typed zero value across mir/lower and Kova.
		return nf.Emit(0, mir.OpConstNil, tid, 0, "", 0, 0)
	}
}

// mem2regStoreValMatches reports whether stored value valVid is type-identical
// to wantTid (never silently erasing hir.TypeMap / hir.TypeChan / hir.TypeSignature
// / mismatched pointer TypeIDs needed by LowerOps RTTI/container lowering).
// The ONLY permitted TypeID mismatch is llgo2 MIR's address-producing ops
// (OpSliceElemAddr, OpFieldAddr, OpPtrIndex, OpAlloc, OpHeapAlloc, OpGlobalAddr),
// which carry their pointee/container TypeID in v.Type while producing a typed
// pointer matching wantTid = *Elem (or unsafe.Pointer).
func mem2regStoreValMatches(l *opsLowerer, orig *mir.Func, valVid mir.ValueID, wantTid hir.TypeID) bool {
	v := &orig.Values[valVid]
	if v.Type == wantTid {
		return true
	}
	wantTd := l.typeDesc(wantTid)
	if wantTd == nil || !isAddrProducingOp(v.Op) {
		return false
	}
	// Before OpsLowered, emitting OpConvert(wantTid, v) to preserve exact TypeID
	// must never collide with lowerConvert's aggregate/slice-to-pointer conversions.
	if !l.unit.OpsLowered {
		if srcTd := l.typeDesc(v.Type); srcTd != nil {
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
	if v.Op == mir.OpFieldAddr {
		ctd := l.typeDesc(v.Type)
		idx := int(v.AuxInt)
		return ctd != nil && (ctd.Kind == hir.TypeStruct || ctd.Kind == hir.TypeTuple) &&
			idx >= 0 && idx < len(ctd.Fields) && ctd.Fields[idx].Type == wantTd.Elem
	}
	return v.Type == wantTd.Elem
}

func mem2regLoadTypeMatches(l *opsLowerer, loadTid, wantTid hir.TypeID) bool {
	return loadTid == wantTid
}

func promoteFuncAllocasToSSA(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl) *mir.Func {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return orig
	}
	if decl != nil && (decl.Synthetic || decl.EHUnwindBlock != 0) {
		return orig
	}

	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)

	// Compute reachable dominator tree; bail out if bb0 is a loop header.
	rpo, _, idom := computeReachableDomTree(orig)
	if len(rpo) == 0 {
		return orig
	}
	inReach := make([]bool, nBlks)
	for _, bi := range rpo {
		inReach[bi] = true
	}
	for _, p := range orig.Blocks[0].Preds {
		if int(p) < nBlks && inReach[p] {
			return orig
		}
	}

	// Scan for function-level hazards (setjmp / defer / recover) and collect
	// entry-block OpAlloc candidates.
	// Guard TypeTuple promotion to non-coro, bounded-CFG functions: in tiny/medium
	// helpers (e.g. Memory.load/store) promoting (T, bool) multi-return tuple
	// allocas eliminates all stack writes, whereas in giant coroutine dispatch
	// loops promoting dozens of cold error-path tuple allocas inflates SSA live
	// ranges and perturbs backend linear-scan register allocation.
	isCoroFn := orig.IsCoro || orig.IsCoroResume ||
		(decl != nil && (decl.IsCoro || decl.IsCoroResume || decl.IsCoroCold))
	allowTupleAlloca := !isCoroFn && len(rpo) <= 128

	candAlloc := make(map[mir.ValueID]bool)
	var candOrder []mir.ValueID
	for bi := 0; bi < nBlks; bi++ {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			switch v.Op {
			case mir.OpDeferPush, mir.OpDeferRun, mir.OpRecover:
				return orig
			case mir.OpCall, mir.OpForeignCall:
				if isSetjmpSym(v.AuxSym) {
					return orig
				}
			case mir.OpAlloc:
				if bi != 0 || (v.Flags&mir.FlagNoGCRoot) != 0 || v.AuxInt > 0 || isProtectedAllocSym(v.AuxSym) {
					continue
				}
				if td := l.typeDesc(v.Type); td != nil && td.Kind == hir.TypeTuple && !allowTupleAlloca {
					continue
				}
				if _, ok := isMem2RegZeroableType(l, v.Type, 0); !ok {
					continue
				}
				candAlloc[vid] = true
				candOrder = append(candOrder, vid)
			}
		}
	}
	if len(candOrder) == 0 {
		return orig
	}

	// Pass 1: Collect constant OpFieldAddr uses on candidate TypeStruct allocas.
	fieldAddrs := make(map[mir.ValueID]mem2regFieldAddr)
	hasFieldAddr := make(map[mir.ValueID]bool)
	escaped := make(map[mir.ValueID]bool)
	for bi := 0; bi < nBlks; bi++ {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if v.Op != mir.OpFieldAddr {
				continue
			}
			args := orig.ValueArgs(vid)
			if len(args) != 1 || !candAlloc[args[0]] {
				continue
			}
			a := args[0]
			aTid := orig.Values[a].Type
			td := l.typeDesc(aTid)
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

	// Pass 2: Verify ALL uses across ALL blocks (fail-closed escape + exact type match).
	hasReachLoad := make(map[mir.ValueID]bool)
	for bi := 0; bi < nBlks; bi++ {
		b := &orig.Blocks[bi]
		if b.RetVal != mir.NoValue {
			if candAlloc[b.RetVal] {
				escaped[b.RetVal] = true
			} else if fa, ok := fieldAddrs[b.RetVal]; ok {
				escaped[fa.allocVid] = true
			}
		}
		if b.Cond != mir.NoValue {
			if candAlloc[b.Cond] {
				escaped[b.Cond] = true
			} else if fa, ok := fieldAddrs[b.Cond]; ok {
				escaped[fa.allocVid] = true
			}
		}
		for _, vid := range b.Values {
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue // Mem phis carry memory tokens, not pointer data.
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
					aTid := orig.Values[arg].Type
					switch {
					case v.Op == mir.OpFieldAddr && k == 0:
						if _, ok := fieldAddrs[vid]; !ok {
							escaped[arg] = true
						}
					case v.Op == mir.OpLoad && k == 0 && (v.Flags&mir.FlagVolatile) == 0 && mem2regLoadTypeMatches(l, v.Type, aTid):
						if inReach[bi] {
							hasReachLoad[arg] = true
						}
					case (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && k == 0 && (v.Flags&mir.FlagVolatile) == 0 &&
						len(args) >= 2 && args[1] != arg && mem2regStoreValMatches(l, orig, args[1], aTid):
						// Valid whole-value store (stack write barriers are no-ops for non-escaping stack allocas).
					case v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" && k == 0 &&
						len(args) >= 2 && args[1] != arg:
						// Heap write-barrier intrinsic on a non-escaping local stack alloca is a no-op.
					default:
						escaped[arg] = true
					}
				} else if fa, isFA := fieldAddrs[arg]; isFA {
					if escaped[fa.allocVid] {
						continue
					}
					switch {
					case v.Op == mir.OpLoad && k == 0 && (v.Flags&mir.FlagVolatile) == 0 && mem2regLoadTypeMatches(l, v.Type, fa.fieldTid):
						if inReach[bi] {
							hasReachLoad[fa.allocVid] = true
						}
					case (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && k == 0 && (v.Flags&mir.FlagVolatile) == 0 &&
						len(args) >= 2 && args[1] != arg && args[1] != fa.allocVid && mem2regStoreValMatches(l, orig, args[1], fa.fieldTid):
						// Valid field store (stack write barriers are no-ops for non-escaping stack allocas).
					case v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" && k == 0 &&
						len(args) >= 2 && args[1] != arg && args[1] != fa.allocVid:
						// Heap write-barrier intrinsic on a non-escaping local stack field is a no-op.
					default:
						escaped[fa.allocVid] = true
					}
				}
			}
		}
	}

	// Build promoted SSA variable table.
	promotedAlloc := make(map[mir.ValueID]bool)
	allocWholeVar := make(map[mir.ValueID]int)   // allocVid -> varIdx (whole mode)
	allocFieldBase := make(map[mir.ValueID]int)  // allocVid -> first varIdx (field-SROA mode)
	allocFieldCount := make(map[mir.ValueID]int) // allocVid -> field count (field-SROA mode)
	var vars []mem2regVar

	for _, a := range candOrder {
		if escaped[a] {
			continue
		}
		promotedAlloc[a] = true
		aTid := orig.Values[a].Type
		if hasFieldAddr[a] {
			td := l.typeDesc(aTid)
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
				allocVid: a,
				fieldIdx: -1,
				tid:      aTid,
			})
		}
	}
	if len(vars) == 0 {
		return orig
	}

	// Identify eliminated FieldAddr values (only for promoted allocas).
	elimFieldAddr := make(map[mir.ValueID]mem2regFieldAddr)
	for faVid, fa := range fieldAddrs {
		if promotedAlloc[fa.allocVid] {
			elimFieldAddr[faVid] = fa
		}
	}

	// Classify promoted loads/stores and record per-var store blocks + upward-exposed
	// load blocks in reachable CFG so we emit strictly PRUNED SSA (never threading
	// dead branch-local variables through enclosing loop headers!).
	type loadAction struct {
		isWholeStructPack bool
		varIdx            int // single varIdx, or base varIdx if isWholeStructPack
		fieldCount        int
		structTid         hir.TypeID
	}
	type storeAction struct {
		isWholeStructSplit bool
		varIdx             int
		fieldCount         int
	}
	loadActs := make(map[mir.ValueID]loadAction)
	storeActs := make(map[mir.ValueID]storeAction)
	elimWBPtr := make(map[mir.ValueID]mir.ValueID) // wb_ptr vid -> owning allocVid
	defBlocks := make([][]int, len(vars))
	defBlockSeen := make([]map[int]bool, len(vars))
	// firstAccessInBlk tracks for each (varIdx, blk) whether a store occurred
	// before any load in that block (false => upward-exposed load => live-in).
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
		// Only upward-exposed if this block has NOT already stored to vi before this load!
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
			if v.Op == mir.OpLoad && len(args) >= 1 {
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
			} else if (v.Op == mir.OpStore || v.Op == mir.OpWriteBarrier) && len(args) >= 2 {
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
			} else if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" && len(args) >= 2 {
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
	for _, bi := range rpo {
		if bi == 0 {
			continue
		}
		p := idom[bi]
		if p >= 0 && p < nBlks {
			domChildren[p] = append(domChildren[p], bi)
		}
	}
	inLoop := make([]bool, nBlks)
	for _, bi := range rpo {
		for _, s := range orig.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < nBlks && inReach[si] && blockDominates(idom, si, bi) {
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
	domFrontier := make([][]int, nBlks)
	dfSeen := make([]map[int]bool, nBlks)
	for _, bi := range rpo {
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
		for _, p := range preds {
			runner := int(p)
			if runner < 0 || runner >= nBlks || !inReach[runner] {
				continue
			}
			for runner != idom[bi] && runner >= 0 {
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
				runner = idom[runner]
			}
		}
	}

	// Pruned iterated dominance frontier phi placement (LLVM ComputeLiveInBlocks):
	// Place an OpPhi for var vi in block y ONLY if y is in IDF(defBlocks[vi])
	// AND vi is actually live-in to y (there exists a def-free path from y's entry
	// to an upward-exposed load of vi). This prevents cold branch/switch-case
	// locals from ever being threaded through enclosing loop headers!
	//
	// Loop-pressure guard (general): for non-GC allocas (pd == 0, which LowerGCShadow
	// never escapes into gc_frame.ranges[]), if promoting the alloca would introduce
	// a loop-header OpPhi even though the variable has ZERO upward-exposed loads
	// inside any loop block (i.e. it is only read on cold loop exits such as
	// coroutine suspend saves or error returns), defer that alloca to its stack slot
	// so we never create dead-in-loop backedge spill copies.
	perVarPhis := make([][]int, len(vars))
	deferredAlloc := make(map[mir.ValueID]bool)
	for vi, sv := range vars {
		if !hasReachLoad[sv.allocVid] || len(defBlocks[vi]) == 0 || len(liveInBlocks[vi]) == 0 {
			continue
		}
		// Backward BFS to compute exact live-in block set for var vi (all uses)
		// AND loop-only live-in set (seeded strictly from in-loop upward-exposed loads).
		// If a non-GC var places an OpPhi at a loop block y where !liveInLoop[y],
		// that loop-header phi exists ONLY to feed a cold loop-exit load (e.g.
		// coroutine suspend save), never loop-carried dataflow — deferring it avoids
		// dead-in-loop backedge spill copies!
		liveIn := make(map[int]bool, len(liveInBlocks[vi])*2)
		liveWL := make([]int, 0, len(liveInBlocks[vi])*2)
		liveInLoop := make(map[int]bool, len(liveInBlocks[vi]))
		liveLoopWL := make([]int, 0, len(liveInBlocks[vi]))
		for _, b := range liveInBlocks[vi] {
			liveIn[b] = true
			liveWL = append(liveWL, b)
			if inLoop[b] {
				liveInLoop[b] = true
				liveLoopWL = append(liveLoopWL, b)
			}
		}
		for len(liveWL) > 0 {
			b := liveWL[len(liveWL)-1]
			liveWL = liveWL[:len(liveWL)-1]
			for _, p := range orig.Blocks[b].Preds {
				pi := int(p)
				if pi < 0 || pi >= nBlks || !inReach[pi] || liveIn[pi] {
					continue
				}
				if defBlockSeen[vi][pi] {
					continue
				}
				liveIn[pi] = true
				liveWL = append(liveWL, pi)
			}
		}
		for len(liveLoopWL) > 0 {
			b := liveLoopWL[len(liveLoopWL)-1]
			liveLoopWL = liveLoopWL[:len(liveLoopWL)-1]
			for _, p := range orig.Blocks[b].Preds {
				pi := int(p)
				if pi < 0 || pi >= nBlks || !inReach[pi] || liveInLoop[pi] {
					continue
				}
				if defBlockSeen[vi][pi] {
					continue
				}
				liveInLoop[pi] = true
				liveLoopWL = append(liveLoopWL, pi)
			}
		}

		hasPhi := make(map[int]bool, len(defBlocks[vi]))
		everInWL := make(map[int]bool, len(defBlocks[vi]))
		wl := make([]int, 0, len(defBlocks[vi]))
		for _, b := range defBlocks[vi] {
			everInWL[b] = true
			wl = append(wl, b)
		}
		placesExitOnlyLoopPhi := false
		for len(wl) > 0 {
			x := wl[len(wl)-1]
			wl = wl[:len(wl)-1]
			for _, y := range domFrontier[x] {
				if !hasPhi[y] && liveIn[y] {
					hasPhi[y] = true
					perVarPhis[vi] = append(perVarPhis[vi], y)
					if inLoop[y] && !liveInLoop[y] {
						placesExitOnlyLoopPhi = true
					}
					if !everInWL[y] {
						everInWL[y] = true
						wl = append(wl, y)
					}
				}
			}
		}
		if placesExitOnlyLoopPhi {
			pd, _ := l.typeGC(orig.Values[sv.allocVid].Type)
			if pd <= 0 {
				deferredAlloc[sv.allocVid] = true
			}
		}
	}
	deferredExitLoads := make(map[mir.ValueID]bool)
	if len(deferredAlloc) > 0 {
		for faVid, fa := range elimFieldAddr {
			if deferredAlloc[fa.allocVid] {
				delete(elimFieldAddr, faVid)
			}
		}
		for lVid, la := range loadActs {
			if deferredAlloc[vars[la.varIdx].allocVid] {
				if !inLoop[orig.Values[lVid].Block] {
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
			return orig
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
		Values:         make([]mir.Value, 0, nVals+len(vars)*2),
		Args:           make([]mir.ValueID, 0, len(orig.Args)+len(vars)*4),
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

	// Emit v0 = OpInitMem first (required by mir.Verify), followed by typed entry zero constants.
	v0 := orig.Values[0]
	nf.Emit(0, v0.Op, v0.Type, v0.AuxInt, v0.AuxSym, v0.Flags, v0.Line)
	valMap[0] = 0

	zeroVals := make([]mir.ValueID, len(vars))
	zeroCache := make(map[hir.TypeID]mir.ValueID, len(vars))
	for vi, sv := range vars {
		if zv, ok := zeroCache[sv.tid]; ok {
			zeroVals[vi] = zv
		} else {
			zv = emitTypedZeroInB0(nf, l, sv.tid)
			zeroCache[sv.tid] = zv
			zeroVals[vi] = zv
		}
	}

	// Phase A: Pre-emit all existing OpPhis + newly inserted promoted OpPhis at block heads.
	type origPhiRec struct {
		oldVid mir.ValueID
		newVid mir.ValueID
	}
	var origPhis []origPhiRec
	for bi := 0; bi < nBlks; bi++ {
		nPreds := len(orig.Blocks[bi].Preds)
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if v.Op != mir.OpPhi {
				continue
			}
			placeholder := make([]mir.ValueID, len(orig.ValueArgs(vid)))
			nvid := nf.Emit(mir.BlockID(bi), mir.OpPhi, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, placeholder...)
			valMap[vid] = nvid
			origPhis = append(origPhis, origPhiRec{oldVid: vid, newVid: nvid})
		}
		if len(blockPhis[bi]) > 0 {
			for pi := range blockPhis[bi] {
				vi := blockPhis[bi][pi].varIdx
				initArgs := make([]mir.ValueID, nPreds)
				for j := range initArgs {
					initArgs[j] = zeroVals[vi]
				}
				pvid := nf.Emit(mir.BlockID(bi), mir.OpPhi, vars[vi].tid, 0, "", 0, 0, initArgs...)
				blockPhis[bi][pi].phiVid = pvid
			}
		}
	}

	resolve := func(oldVid mir.ValueID) (mir.ValueID, bool) {
		if oldVid == mir.NoValue {
			return mir.NoValue, true
		}
		if int(oldVid) < 0 || int(oldVid) >= nVals {
			return mir.NoValue, false
		}
		nv := valMap[oldVid]
		if nv == mir.NoValue {
			return mir.NoValue, false
		}
		return nv, true
	}

	// Phase B: Dominator-tree DFS renaming from bb0.
	stacks := make([][]mir.ValueID, len(vars))
	for vi := range vars {
		stacks[vi] = []mir.ValueID{zeroVals[vi]}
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
				continue // OpInitMem already emitted at index 0.
			}
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				continue // Pre-emitted in Phase A.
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
					elems := make([]mir.ValueID, la.fieldCount)
					for k := 0; k < la.fieldCount; k++ {
						st := stacks[la.varIdx+k]
						elems[k] = st[len(st)-1]
					}
					valMap[vid] = nf.Emit(mir.BlockID(bi), mir.OpPackTuple, la.structTid, 0, "", 0, v.Line, elems...)
				} else {
					st := stacks[la.varIdx]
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
				storedVal, ok := resolve(args[1])
				if !ok {
					failed = true
					return
				}
				valMap[vid] = inMem
				if sa.isWholeStructSplit {
					for k := 0; k < sa.fieldCount; k++ {
						vi := sa.varIdx + k
						fv := nf.Emit(mir.BlockID(bi), mir.OpFieldExtract, vars[vi].tid, int64(k), "", 0, v.Line, storedVal)
						stacks[vi] = append(stacks[vi], fv)
					}
				} else {
					wantTid := vars[sa.varIdx].tid
					if nf.Values[storedVal].Type != wantTid {
						// Preserve exact promoted slot TypeID (e.g. *F vs F from OpPtrIndex<F>)
						// via a zero-cost pointer OpConvert so downstream ForeignCall/LowerOps
						// consumers always observe wantTid.
						storedVal = nf.Emit(mir.BlockID(bi), mir.OpConvert, wantTid, 0, "", 0, v.Line, storedVal)
					}
					stacks[sa.varIdx] = append(stacks[sa.varIdx], storedVal)
				}
				continue
			}

			// Normal surviving instruction: map args and emit.
			origArgs := orig.ValueArgs(vid)
			var mappedArgs []mir.ValueID
			if len(origArgs) > 0 {
				mappedArgs = make([]mir.ValueID, len(origArgs))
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
				// Prevent downstream backend mem2reg from re-promoting a deferred
				// non-GC exit-only alloca into a dead loop-header phi.
				flags |= mir.FlagVolatile
			}
			valMap[vid] = nf.Emit(mir.BlockID(bi), v.Op, v.Type, v.AuxInt, v.AuxSym, flags, v.Line, mappedArgs...)
		}

		// Map block terminator operands.
		nb := &nf.Blocks[bi]
		if ob.Cond != mir.NoValue {
			c, ok := resolve(ob.Cond)
			if !ok {
				failed = true
				return
			}
			nb.Cond = c
		}
		if ob.RetVal != mir.NoValue {
			r, ok := resolve(ob.RetVal)
			if !ok {
				failed = true
				return
			}
			nb.RetVal = r
		}
		if ob.TermMem != mir.NoValue {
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
		return orig
	}

	// Emit unreachable blocks conservatively so mir.Verify block/value integrity holds.
	for bi := 0; bi < nBlks; bi++ {
		if inReach[bi] {
			continue
		}
		ob := &orig.Blocks[bi]
		for _, vid := range ob.Values {
			v := &orig.Values[vid]
			if v.Op == mir.OpPhi {
				continue
			}
			if promotedAlloc[vid] || elimWBPtr[vid] != 0 {
				args := orig.ValueArgs(vid)
				if len(args) > 0 && valMap[args[len(args)-1]] != mir.NoValue {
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
					valMap[vid] = emitTypedZeroInB0(nf, l, la.structTid)
				} else {
					valMap[vid] = zeroVals[la.varIdx]
				}
				continue
			}
			if _, isStore := storeActs[vid]; isStore {
				args := orig.ValueArgs(vid)
				if len(args) > 0 && valMap[args[len(args)-1]] != mir.NoValue {
					valMap[vid] = valMap[args[len(args)-1]]
				} else {
					valMap[vid] = 0
				}
				continue
			}
			origArgs := orig.ValueArgs(vid)
			mappedArgs := make([]mir.ValueID, len(origArgs))
			for k, a := range origArgs {
				if int(a) >= 0 && int(a) < nVals && valMap[a] != mir.NoValue {
					mappedArgs[k] = valMap[a]
				} else if k == len(origArgs)-1 && v.Op.RequiresMem() {
					mappedArgs[k] = 0
				} else if int(a) >= 0 && int(a) < nVals {
					mappedArgs[k] = emitTypedZeroInB0(nf, l, orig.Values[a].Type)
				} else {
					mappedArgs[k] = 0
				}
			}
			valMap[vid] = nf.Emit(mir.BlockID(bi), v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, mappedArgs...)
		}
		nb := &nf.Blocks[bi]
		if ob.Cond != mir.NoValue {
			if int(ob.Cond) < nVals && valMap[ob.Cond] != mir.NoValue {
				nb.Cond = valMap[ob.Cond]
			} else if ob.Term == mir.TermSwitch && int(ob.Cond) < nVals {
				nb.Cond = emitTypedZeroInB0(nf, l, orig.Values[ob.Cond].Type)
			} else {
				nb.Cond = emitTypedZeroInB0(nf, l, l.tidBool)
			}
		}
		if ob.RetVal != mir.NoValue {
			if int(ob.RetVal) < nVals && valMap[ob.RetVal] != mir.NoValue {
				nb.RetVal = valMap[ob.RetVal]
			} else if int(ob.RetVal) < nVals {
				nb.RetVal = emitTypedZeroInB0(nf, l, orig.Values[ob.RetVal].Type)
			}
		}
		if ob.TermMem != mir.NoValue {
			if int(ob.TermMem) < nVals && valMap[ob.TermMem] != mir.NoValue {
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
		isMemPhi := (nv.Flags & mir.FlagIsMem) != 0
		for j, a := range origArgs {
			if int(a) >= 0 && int(a) < nVals && valMap[a] != mir.NoValue {
				nf.Args[nv.ArgOff+uint32(j)] = valMap[a]
			} else if isMemPhi {
				nf.Args[nv.ArgOff+uint32(j)] = 0
			} else {
				nf.Args[nv.ArgOff+uint32(j)] = emitTypedZeroInB0(nf, l, nv.Type)
			}
		}
	}

	// Phase D: Eliminate trivial newly-inserted OpPhis (all non-self args identical).
	simplifyTrivialPromotedPhis(nf, blockPhis, inReach)

	return nf
}

// simplifyTrivialPromotedPhis removes newly inserted OpPhis whose non-self
// reachable incoming operands all resolve to a single dominating SSA value
// (e.g., loop-invariant variables stored once before the loop).
func simplifyTrivialPromotedPhis(nf *mir.Func, blockPhis [][]mem2regPhiEntry, inReach []bool) {
	var candPhis []mir.ValueID
	for bi := range blockPhis {
		if !inReach[bi] {
			continue
		}
		for _, pe := range blockPhis[bi] {
			if pe.phiVid != mir.NoValue {
				candPhis = append(candPhis, pe.phiVid)
			}
		}
	}
	if len(candPhis) == 0 {
		return
	}

	repl := make(map[mir.ValueID]mir.ValueID)
	resolve := func(v mir.ValueID) mir.ValueID {
		cur := v
		limit := len(repl) + 1
		for step := 0; step < limit; step++ {
			next, ok := repl[cur]
			if !ok || next == cur {
				break
			}
			cur = next
		}
		// Path compression so arbitrarily deep trivial-phi chains resolve in O(1) amortized.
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
			unique := mir.NoValue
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
				if unique == mir.NoValue {
					unique = ra
				} else if unique != ra {
					trivial = false
					break
				}
			}
			if trivial && unique != mir.NoValue {
				repl[pvid] = unique
				changed = true
			}
		}
	}
	if len(repl) == 0 {
		return
	}

	// Rewrite all references in nf.Args and block terminators.
	for i, a := range nf.Args {
		if _, ok := repl[a]; ok {
			nf.Args[i] = resolve(a)
		}
	}
	for bi := range nf.Blocks {
		b := &nf.Blocks[bi]
		if b.Cond != mir.NoValue {
			if _, ok := repl[b.Cond]; ok {
				b.Cond = resolve(b.Cond)
			}
		}
		if b.RetVal != mir.NoValue {
			if _, ok := repl[b.RetVal]; ok {
				b.RetVal = resolve(b.RetVal)
			}
		}
		// Strip replaced trivial phis from block value list.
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
}
