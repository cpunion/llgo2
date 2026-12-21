package pass

import (
	"fmt"
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// RunUnitFMV implements ADR-07 MIR-level Function Multi-Versioning (FMV).
// It scans Go-MIR functions for CPU-feature-guarded branches (such as
// `if archsimd.X86.AVX2() { ... }` or `if archsimd.X86.AVX512() { ... }`)
// containing OpSIMD operations, outlines each guarded return-terminated
// subgraph into a sibling `*mir.Func` tagged with LLVM `TargetFeatures` and
// `NoInline=true`, and rewrites the guarded branch in the caller to invoke
// the outlined FMV function.
func RunUnitFMV(funcs []*mir.Func, pkg *hir.Package, spec *target.Spec, stats *Stats) []*mir.Func {
	if len(funcs) == 0 || pkg == nil {
		return nil
	}
	var ptrTid hir.TypeID
	for i := 1; i < len(pkg.Types); i++ {
		if pkg.Types[i].Kind == hir.TypeUnsafePtr {
			ptrTid = hir.TypeID(i)
			break
		}
	}
	if ptrTid == 0 {
		ptrTid = hir.TypeID(len(pkg.Types))
		ws := int64(8)
		if spec != nil && spec.PointerSize > 0 {
			ws = int64(spec.PointerSize)
		}
		pkg.Types = append(pkg.Types, hir.TypeDesc{
			Kind:  hir.TypeUnsafePtr,
			Size:  ws,
			Align: ws,
		})
	}

	var outlined []*mir.Func
	for _, fn := range funcs {
		if fn == nil || len(fn.Blocks) < 2 || fn.TargetFeatures != "" {
			continue
		}
		clones := outlineFMVInFunc(fn, pkg, ptrTid, spec)
		outlined = append(outlined, clones...)
	}
	return outlined
}

func matchFeatureGuard(fn *mir.Func, cond mir.ValueID) (tag, features string, ok bool) {
	if cond == mir.NoValue || int(cond) >= len(fn.Values) {
		return "", "", false
	}
	v := &fn.Values[cond]
	// Trace through a single OpLoad from a local slot if stored immediately before.
	if v.Op == mir.OpLoad {
		args := fn.ValueArgs(cond)
		if len(args) >= 1 {
			slot := args[0]
			for i := int(cond) - 1; i >= 0; i-- {
				pv := &fn.Values[i]
				if pv.Op == mir.OpStore {
					sargs := fn.ValueArgs(mir.ValueID(i))
					if len(sargs) >= 2 && sargs[0] == slot {
						v = &fn.Values[sargs[1]]
						break
					}
				}
			}
		}
	}
	if v.Op == mir.OpCall {
		switch v.AuxSym {
		case "simd/archsimd.X86Features.AVX", "simd/archsimd.(*X86Features).AVX":
			return "avx", "+avx", true
		case "simd/archsimd.X86Features.AVX2", "simd/archsimd.(*X86Features).AVX2":
			return "avx2", "+avx2,+avx", true
		case "simd/archsimd.X86Features.AVX512", "simd/archsimd.(*X86Features).AVX512":
			return "avx512", "+avx512f,+avx512cd,+avx512bw,+avx512dq,+avx512vl,+avx2,+avx", true
		case "simd/archsimd.X86Features.FMA", "simd/archsimd.(*X86Features).FMA":
			return "fma", "+fma,+avx", true
		case "simd/archsimd.X86Features.AVXAES", "simd/archsimd.(*X86Features).AVXAES":
			return "avx_aes", "+aes,+avx", true
		case "simd/archsimd.X86Features.VAES", "simd/archsimd.(*X86Features).VAES":
			return "vaes", "+vaes,+avx", true
		case "simd/archsimd.X86Features.AVXVNNI", "simd/archsimd.(*X86Features).AVXVNNI":
			return "avxvnni", "+avxvnni,+avx2,+avx", true
		case "simd/archsimd.X86Features.AVX512VNNI", "simd/archsimd.(*X86Features).AVX512VNNI":
			return "avx512vnni", "+avx512vnni,+avx512f,+avx512cd,+avx512bw,+avx512dq,+avx512vl,+avx2,+avx", true
		case "simd/archsimd.X86Features.AVX512GFNI", "simd/archsimd.(*X86Features).AVX512GFNI":
			return "avx512gfni", "+gfni,+avx512f,+avx512cd,+avx512bw,+avx512dq,+avx512vl,+avx2,+avx", true
		case "simd/archsimd.X86Features.AVX512VBMI", "simd/archsimd.(*X86Features).AVX512VBMI":
			return "avx512vbmi", "+avx512vbmi,+avx512f,+avx512cd,+avx512bw,+avx512dq,+avx512vl,+avx2,+avx", true
		case "simd/archsimd.X86Features.AVX512VPOPCNTDQ", "simd/archsimd.(*X86Features).AVX512VPOPCNTDQ":
			return "avx512vpopcntdq", "+avx512vpopcntdq,+avx512f,+avx512cd,+avx512bw,+avx512dq,+avx512vl,+avx2,+avx", true
		case "simd/archsimd.X86Features.AVX512VPCLMULQDQ", "simd/archsimd.(*X86Features).AVX512VPCLMULQDQ":
			return "avx512vpclmulqdq", "+vpclmulqdq,+avx512f,+avx512cd,+avx512bw,+avx512dq,+avx512vl,+avx2,+avx", true
		case "simd/archsimd.X86Features.SHA", "simd/archsimd.(*X86Features).SHA":
			return "sha", "+sha", true
		}
	}
	return "", "", false
}

func outlineFMVInFunc(fn *mir.Func, pkg *hir.Package, ptrTid hir.TypeID, spec *target.Spec) []*mir.Func {
	// Skip functions that use defers (stack-unwinding frames cannot cross outlined boundaries).
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpDeferPush || fn.Values[i].Op == mir.OpDeferRun {
			return nil
		}
	}

	var clones []*mir.Func
	cloneSeq := 0
	for bi := 0; bi < len(fn.Blocks); bi++ {
		blk := &fn.Blocks[bi]
		if blk.Term != mir.TermBranch || len(blk.Succs) != 2 {
			continue
		}
		tag, features, ok := matchFeatureGuard(fn, blk.Cond)
		if !ok {
			continue
		}
		thenBlk := blk.Succs[0]
		elseBlk := blk.Succs[1]
		if thenBlk == elseBlk || int(thenBlk) >= len(fn.Blocks) {
			continue
		}

		// Collect blocks reachable from elseBlk so we never pull merge/fallback blocks into the region.
		elseReach := make(map[mir.BlockID]bool)
		eq := []mir.BlockID{elseBlk}
		elseReach[elseBlk] = true
		for len(eq) > 0 {
			cur := eq[0]
			eq = eq[1:]
			if int(cur) >= len(fn.Blocks) {
				continue
			}
			for _, s := range fn.Blocks[cur].Succs {
				if !elseReach[s] {
					elseReach[s] = true
					eq = append(eq, s)
				}
			}
		}

		// Collect the guarded region starting at thenBlk.
		region := make(map[mir.BlockID]bool)
		var regionOrder []mir.BlockID
		rq := []mir.BlockID{thenBlk}
		region[thenBlk] = true
		validRegion := true
		hasSIMD := false
		var retType hir.TypeID
		hasRetVal := false

		for len(rq) > 0 {
			cur := rq[0]
			rq = rq[1:]
			if elseReach[cur] {
				validRegion = false
				break
			}
			regionOrder = append(regionOrder, cur)
			cb := &fn.Blocks[cur]
			for _, vid := range cb.Values {
				op := fn.Values[vid].Op
				if op == mir.OpSIMD || op == mir.OpIntrinsic {
					hasSIMD = true
				}
				if op == mir.OpCall && strings.HasPrefix(fn.Values[vid].AuxSym, "simd/") {
					hasSIMD = true
				}
			}
			if cb.Term == mir.TermReturn {
				if cb.RetVal != mir.NoValue && int(cb.RetVal) < len(fn.Values) {
					hasRetVal = true
					retType = fn.Values[cb.RetVal].Type
				}
			} else if cb.Term == mir.TermJump || cb.Term == mir.TermBranch || cb.Term == mir.TermSwitch {
				for _, s := range cb.Succs {
					if !region[s] {
						region[s] = true
						rq = append(rq, s)
					}
				}
			}
		}
		if !validRegion || !hasSIMD || len(regionOrder) == 0 {
			continue
		}

		// Ensure no external block (other than `blk -> thenBlk`) enters the region,
		// and no value defined inside the region is used outside the region.
		for _, rid := range regionOrder {
			for _, p := range fn.Blocks[rid].Preds {
				if rid == thenBlk && p == mir.BlockID(bi) {
					continue
				}
				if !region[p] {
					validRegion = false
					break
				}
			}
			if !validRegion {
				break
			}
		}
		if !validRegion {
			continue
		}

		inRegionVal := make(map[mir.ValueID]bool)
		for _, rid := range regionOrder {
			for _, vid := range fn.Blocks[rid].Values {
				inRegionVal[vid] = true
			}
		}
		for i := range fn.Values {
			vid := mir.ValueID(i)
			if inRegionVal[vid] {
				continue
			}
			for _, a := range fn.ValueArgs(vid) {
				if inRegionVal[a] {
					validRegion = false
					break
				}
			}
			if !validRegion {
				break
			}
		}
		if !validRegion {
			continue
		}

		// Collect live-in non-Mem SSA values defined outside the region and used inside.
		var liveIns []mir.ValueID
		liveInSeen := make(map[mir.ValueID]bool)
		addLiveIn := func(a mir.ValueID) {
			if a == mir.NoValue || int(a) >= len(fn.Values) || inRegionVal[a] || liveInSeen[a] {
				return
			}
			if isMemValue(fn, a) {
				return
			}
			liveInSeen[a] = true
			liveIns = append(liveIns, a)
		}
		for _, rid := range regionOrder {
			rb := &fn.Blocks[rid]
			for _, vid := range rb.Values {
				v := &fn.Values[vid]
				if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
					continue
				}
				args := fn.ValueArgs(vid)
				dataEnd := len(args)
				if v.Op.RequiresMem() && dataEnd > 0 {
					dataEnd--
				}
				for k := 0; k < dataEnd; k++ {
					addLiveIn(args[k])
				}
			}
			if rb.Term == mir.TermBranch || rb.Term == mir.TermSwitch {
				addLiveIn(rb.Cond)
			} else if rb.Term == mir.TermReturn {
				addLiveIn(rb.RetVal)
			}
		}

		// Find memory token entering thenBlk from blk.
		entryMem := mir.ValueID(0)
		for k := len(blk.Values) - 1; k >= 0; k-- {
			vid := blk.Values[k]
			if fn.Values[vid].Op.ProducesMem() || (fn.Values[vid].Flags&mir.FlagIsMem) != 0 {
				entryMem = vid
				break
			}
		}

		// Synthesize outlined sibling *mir.Func.
		cloneSeq++
		cloneName := fmt.Sprintf("%s$fmv$%s.%d", fn.Name, tag, cloneSeq)
		cf := mir.NewFunc(cloneName, spec)
		cf.Line = fn.Line
		cf.TargetFeatures = features
		cf.NoInline = true
		cf.ParamTypes = make([]hir.TypeID, len(liveIns))
		if hasRetVal && retType != 0 {
			cf.ResultTypes = []hir.TypeID{retType}
		}

		valMap := make(map[mir.ValueID]mir.ValueID, len(liveIns)+64)
		for idx, lv := range liveIns {
			pt := fn.Values[lv].Type
			if fn.Values[lv].Op == mir.OpAlloc || fn.Values[lv].Op == mir.OpHeapAlloc ||
				fn.Values[lv].Op == mir.OpGlobalAddr || fn.Values[lv].Op == mir.OpFieldAddr ||
				fn.Values[lv].Op == mir.OpSliceElemAddr {
				pt = ptrTid
			}
			if pt == 0 {
				pt = ptrTid
			}
			cf.ParamTypes[idx] = pt
			pv := cf.Emit(0, mir.OpParam, pt, int64(idx), fmt.Sprintf("fmv.p%d", idx), 0, 0)
			valMap[lv] = pv
		}

		blkMap := make(map[mir.BlockID]mir.BlockID, len(regionOrder))
		for _, rid := range regionOrder {
			blkMap[rid] = cf.NewBlock(fn.Blocks[rid].Label)
		}
		cf.SetJump(0, blkMap[thenBlk])

		// Clone instructions block-by-block.
		mapArg := func(a mir.ValueID, isMemSlot bool) mir.ValueID {
			if a == mir.NoValue {
				return mir.NoValue
			}
			if mapped, ok := valMap[a]; ok {
				return mapped
			}
			if isMemSlot || isMemValue(fn, a) {
				return 0 // Outlined entry OpInitMem
			}
			return 0
		}

		// First pass: emit all values (Phi args patched in second pass for loop backedges).
		type pendingPhi struct {
			origID mir.ValueID
			newID  mir.ValueID
		}
		var pendingPhis []pendingPhi
		for _, rid := range regionOrder {
			origB := &fn.Blocks[rid]
			newB := blkMap[rid]
			for _, vid := range origB.Values {
				v := &fn.Values[vid]
				origArgs := fn.ValueArgs(vid)
				newArgs := make([]mir.ValueID, len(origArgs))
				if v.Op == mir.OpPhi {
					for k := range origArgs {
						newArgs[k] = 0
					}
					nid := cf.Emit(newB, v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, newArgs...)
					valMap[vid] = nid
					pendingPhis = append(pendingPhis, pendingPhi{origID: vid, newID: nid})
					continue
				}
				for k, a := range origArgs {
					isMem := v.Op.RequiresMem() && k == len(origArgs)-1
					newArgs[k] = mapArg(a, isMem)
				}
				nid := cf.Emit(newB, v.Op, v.Type, v.AuxInt, v.AuxSym, v.Flags, v.Line, newArgs...)
				valMap[vid] = nid
			}
		}
		for _, pp := range pendingPhis {
			origArgs := fn.ValueArgs(pp.origID)
			isMemPhi := (fn.Values[pp.origID].Flags & mir.FlagIsMem) != 0
			nv := &cf.Values[pp.newID]
			for k, a := range origArgs {
				cf.Args[nv.ArgOff+uint32(k)] = mapArg(a, isMemPhi)
			}
		}
		for _, rid := range regionOrder {
			origB := &fn.Blocks[rid]
			newB := blkMap[rid]
			switch origB.Term {
			case mir.TermJump:
				cf.SetJump(newB, blkMap[origB.Succs[0]])
			case mir.TermBranch:
				cf.SetBranch(newB, mapArg(origB.Cond, false), blkMap[origB.Succs[0]], blkMap[origB.Succs[1]])
			case mir.TermSwitch:
				tgts := make([]mir.BlockID, len(origB.SwitchTargets))
				for k, t := range origB.SwitchTargets {
					tgts[k] = blkMap[t]
				}
				cf.SetSwitch(newB, mapArg(origB.Cond, false), blkMap[origB.Succs[0]], origB.SwitchKeys, tgts)
			case mir.TermReturn:
				rv := mir.NoValue
				if origB.RetVal != mir.NoValue {
					rv = mapArg(origB.RetVal, false)
				}
				cf.SetReturn(newB, rv, mapArg(origB.TermMem, true))
			case mir.TermUnreachable:
				cf.Blocks[newB].Term = mir.TermUnreachable
			}
		}

		if err := mir.Verify(cf); err != nil {
			continue
		}

		// Rewrite parent's thenBlk to call the outlined FMV function and return!
		tb := &fn.Blocks[thenBlk]
		tb.Values = nil
		tb.Succs = nil
		tb.Term = mir.TermInvalid
		tb.Cond = mir.NoValue
		tb.RetVal = mir.NoValue
		tb.TermMem = mir.NoValue

		callArgs := make([]mir.ValueID, 0, len(liveIns)+1)
		callArgs = append(callArgs, liveIns...)
		callArgs = append(callArgs, entryMem)
		var callType hir.TypeID
		if hasRetVal {
			callType = retType
		}
		callRes := fn.Emit(thenBlk, mir.OpCall, callType, 0, cloneName, 0, 0, callArgs...)
		if hasRetVal {
			fn.SetReturn(thenBlk, callRes, callRes)
		} else {
			fn.SetReturn(thenBlk, mir.NoValue, callRes)
		}

		// Disconnect remaining cloned interior blocks cleanly.
		for _, rid := range regionOrder {
			if rid == thenBlk {
				continue
			}
			rb := &fn.Blocks[rid]
			rb.Values = nil
			rb.Preds = nil
			rb.Succs = nil
			rb.Term = mir.TermUnreachable
			rb.Cond = mir.NoValue
			rb.RetVal = mir.NoValue
			rb.TermMem = mir.NoValue
		}

		clones = append(clones, cf)
	}
	return clones
}

func isMemValue(fn *mir.Func, vid mir.ValueID) bool {
	if vid == mir.NoValue || int(vid) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[vid]
	if v.Op == mir.OpInitMem || v.Op == mir.OpStore {
		return true
	}
	if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
		return true
	}
	// OpAlloc / OpHeapAlloc carry a pointer value (even though they produce a mem token).
	if v.Op == mir.OpAlloc || v.Op == mir.OpHeapAlloc {
		return false
	}
	// Any other mem-producing op with a non-void Go result type carries a data value.
	return (v.Flags&mir.FlagIsMem) != 0 && v.Type == 0
}
