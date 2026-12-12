package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type cabiCallPlan struct {
	sym             string
	variadicC       bool
	retKind         cabi.RetKind
	origRetTid      hir.TypeID
	retCoerceTid    hir.TypeID
	origParamTids   []hir.TypeID
	paramKinds      []cabi.PassKind
	paramCoerceTids []hir.TypeID
	newParamTids    []hir.TypeID
	newResultTids   []hir.TypeID
	csretType       hir.TypeID
	cbyvalTypes     []hir.TypeID
}

// LowerCABI lowers aggregate C-ABI parameter and return packing/unpacking
// (PassCoerce, PassIndirect, PassByVal, PassIgnore, RetSRet, RetCoerce)
// directly in pure-Go MIR so backends (LLVM, Tier-0, future Kova) only need to
// honor scalar calling conventions, variadic C promotion, and minimal sret/byval
// parameter attributes on declarations and call sites.
//
// LowerCABI is pure (does not mutate input unit) and idempotent.
func LowerCABI(unit *backend.Unit) *backend.Unit {
	if unit == nil || unit.CABILowered {
		return unit
	}
	needsAny := false
	for i := range unit.Decls {
		if declNeedsCABIWrap(&unit.Decls[i]) {
			needsAny = true
			break
		}
	}
	out := *unit
	if !needsAny {
		out.CABILowered = true
		return &out
	}
	out.Types = append([]hir.TypeDesc(nil), unit.Types...)
	out.TypeGC = append([]backend.TypeGCInfo(nil), unit.TypeGC...)
	out.Decls = append([]backend.FuncDecl(nil), unit.Decls...)
	out.Funcs = append([]*mir.Func(nil), unit.Funcs...)

	l := newOpsLowerer(&out, OpsOptions{})
	lowerCABIInPlace(l)
	return &out
}

func lowerCABIInPlace(l *opsLowerer) {
	if l == nil || l.unit == nil || l.unit.CABILowered {
		return
	}
	out := l.unit
	needsAny := false
	for i := range out.Decls {
		if declNeedsCABIWrap(&out.Decls[i]) {
			needsAny = true
			break
		}
	}
	if !needsAny {
		out.CABILowered = true
		return
	}

	plansBySym := make(map[string]*cabiCallPlan)
	plansByName := make(map[string]*cabiCallPlan)

	for i := range out.Decls {
		d := &out.Decls[i]
		if existing, ok := plansBySym[d.Sym]; ok {
			applyCABIPlanToDecl(d, existing)
			continue
		}
		if !declNeedsCABIWrap(d) {
			continue
		}
		plan := buildCABIPlan(l, d)
		plansBySym[d.Sym] = plan
		plansByName[d.Sym] = plan
		if d.GoName != "" {
			if _, ok := plansByName[d.GoName]; !ok {
				plansByName[d.GoName] = plan
			}
		}
		applyCABIPlanToDecl(d, plan)
	}

	// Rewrite only functions that actually call at least one C-ABI-wrapped callee.
	for i, fn := range out.Funcs {
		if fn == nil || !funcCallsAnyPlan(fn, plansByName) {
			continue
		}
		decl := l.findDecl(fn.Name)
		out.Funcs[i] = rewriteFuncCABI(l, fn, decl, plansByName)
	}

	out.CABILowered = true
}

func declNeedsCABIWrap(d *backend.FuncDecl) bool {
	if d == nil || !d.IsExternal || d.ABI == nil {
		return false
	}
	if d.CallConv != cabi.CallConvC && d.CallConv != cabi.CallConvStdcall {
		return false
	}
	if d.ABI.Return.Kind == cabi.RetCoerce || d.ABI.Return.Kind == cabi.RetSRet {
		return true
	}
	for _, pa := range d.ABI.Params {
		if pa.Kind == cabi.PassCoerce || pa.Kind == cabi.PassIndirect ||
			pa.Kind == cabi.PassByVal || pa.Kind == cabi.PassIgnore {
			return true
		}
	}
	return false
}

func cabiCoerceHIRType(l *opsLowerer, regs []cabi.RegKind) hir.TypeID {
	regTid := func(rk cabi.RegKind) hir.TypeID {
		switch rk {
		case cabi.RegI8:
			return l.tidI8
		case cabi.RegI16:
			return l.tidI16
		case cabi.RegI32:
			return l.tidI32
		case cabi.RegI64:
			return l.tidI64
		case cabi.RegF32:
			return l.tidF32
		case cabi.RegF64:
			return l.tidF64
		default:
			return l.tidI64
		}
	}
	if len(regs) == 0 {
		return l.tidVoid
	}
	if len(regs) == 1 {
		return regTid(regs[0])
	}
	allSame := true
	for k := 1; k < len(regs); k++ {
		if regs[k] != regs[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return l.internArray(regTid(regs[0]), int64(len(regs)))
	}
	elts := make([]hir.TypeID, len(regs))
	for k, rk := range regs {
		elts[k] = regTid(rk)
	}
	return l.internStruct(elts)
}

func buildCABIPlan(l *opsLowerer, d *backend.FuncDecl) *cabiCallPlan {
	plan := &cabiCallPlan{
		sym:             d.Sym,
		variadicC:       d.VariadicC,
		retKind:         d.ABI.Return.Kind,
		origParamTids:   append([]hir.TypeID(nil), d.ParamTypes...),
		paramKinds:      make([]cabi.PassKind, len(d.ParamTypes)),
		paramCoerceTids: make([]hir.TypeID, len(d.ParamTypes)),
	}
	if len(d.ResultTypes) > 0 {
		plan.origRetTid = d.ResultTypes[0]
	}

	var newParams []hir.TypeID
	var byvals []hir.TypeID
	hasByVal := false

	if plan.retKind == cabi.RetSRet && plan.origRetTid != 0 && l.typeDesc(plan.origRetTid) != nil && l.typeDesc(plan.origRetTid).Kind != hir.TypeVoid {
		plan.csretType = plan.origRetTid
		newParams = append(newParams, l.tidUnsafePtr)
		byvals = append(byvals, 0)
		plan.newResultTids = nil
	} else if plan.retKind == cabi.RetCoerce {
		ctid := cabiCoerceHIRType(l, d.ABI.Return.CoerceRegs)
		plan.retCoerceTid = ctid
		if ctid != 0 && ctid != l.tidVoid {
			plan.newResultTids = []hir.TypeID{ctid}
		}
	} else if len(d.ResultTypes) > 0 {
		plan.newResultTids = append([]hir.TypeID(nil), d.ResultTypes...)
	}

	for j, pt := range d.ParamTypes {
		pk := cabi.PassDirect
		if j < len(d.ABI.Params) {
			pk = d.ABI.Params[j].Kind
		}
		plan.paramKinds[j] = pk
		switch pk {
		case cabi.PassIgnore:
			continue
		case cabi.PassCoerce:
			ctid := cabiCoerceHIRType(l, d.ABI.Params[j].CoerceRegs)
			plan.paramCoerceTids[j] = ctid
			newParams = append(newParams, ctid)
			byvals = append(byvals, 0)
		case cabi.PassIndirect:
			newParams = append(newParams, l.tidUnsafePtr)
			byvals = append(byvals, 0)
		case cabi.PassByVal:
			newParams = append(newParams, l.tidUnsafePtr)
			byvals = append(byvals, pt)
			hasByVal = true
		default:
			newParams = append(newParams, pt)
			byvals = append(byvals, 0)
		}
	}
	plan.newParamTids = newParams
	if hasByVal {
		plan.cbyvalTypes = byvals
	}
	return plan
}

func applyCABIPlanToDecl(d *backend.FuncDecl, plan *cabiCallPlan) {
	d.ParamTypes = append([]hir.TypeID(nil), plan.newParamTids...)
	d.ResultTypes = append([]hir.TypeID(nil), plan.newResultTids...)
	d.CSRetType = plan.csretType
	if len(plan.cbyvalTypes) > 0 {
		d.CByValTypes = append([]hir.TypeID(nil), plan.cbyvalTypes...)
	} else {
		d.CByValTypes = nil
	}
	d.ABI = nil
}

func funcCallsAnyPlan(fn *mir.Func, plans map[string]*cabiCallPlan) bool {
	for i := range fn.Values {
		op := fn.Values[i].Op
		if op == mir.OpCall || op == mir.OpForeignCall {
			if _, ok := plans[fn.Values[i].AuxSym]; ok {
				return true
			}
		}
	}
	return false
}

func rewriteFuncCABI(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, plans map[string]*cabiCallPlan) *mir.Func {
	rw := newFuncRewriter(l, orig, decl, false)
	if len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return rw.finalize()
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

			case mir.OpCall, mir.OpForeignCall:
				plan, ok := plans[v.AuxSym]
				if !ok {
					rw.copyOp(vid, v, origArgs)
					continue
				}
				res := rw.lowerCABICall(v, origArgs, plan)
				rw.valMap[vid] = res
				rw.memMap[vid] = rw.curMem

			default:
				rw.copyOp(vid, v, origArgs)
			}
		}
	}
	return rw.finalize()
}

func (rw *funcRewriter) lowerCABICall(v *mir.Value, origArgs []mir.ValueID, plan *cabiCallPlan) mir.ValueID {
	l := rw.l
	nCallArgs := len(origArgs)
	if nCallArgs > 0 {
		nCallArgs-- // trailing Mem token
	}

	var callArgs []mir.ValueID
	var sretSlot mir.ValueID = mir.NoValue
	retTid := v.Type
	if retTid == 0 {
		retTid = plan.origRetTid
	}
	retIsVoid := retTid == 0 || (l.typeDesc(retTid) != nil && l.typeDesc(retTid).Kind == hir.TypeVoid)

	if plan.csretType != 0 && !retIsVoid {
		sretSlot = rw.emitEntryAllocaFlags(plan.csretType, 0, ".cabi.sret", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		callArgs = append(callArgs, sretSlot)
	}
	type cabiIndScratch struct {
		slot mir.ValueID
		tid  hir.TypeID
	}
	var indScratches []cabiIndScratch

	for k := 0; k < nCallArgs; k++ {
		aid := origArgs[k]
		av := rw.dataArg(aid)
		if k >= len(plan.paramKinds) {
			if plan.variadicC {
				callArgs = append(callArgs, av)
			}
			continue
		}
		pk := plan.paramKinds[k]
		switch pk {
		case cabi.PassIgnore:
			continue
		case cabi.PassCoerce:
			srcTid := rw.valTypeOf(aid)
			if srcTid == 0 {
				srcTid = plan.origParamTids[k]
			}
			targetTid := plan.paramCoerceTids[k]
			allocSz := maxInt64(l.physOf(srcTid).size, l.physOf(targetTid).size)
			if allocSz <= 0 {
				allocSz = 8
			}
			tmp := rw.emitEntryAllocaFlags(l.internArray(l.tidU8, allocSz), 8, ".cabi.arg", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
			rw.emitStore(tmp, av)
			coerced := rw.emitLoad(tmp, targetTid)
			callArgs = append(callArgs, coerced)
		case cabi.PassIndirect, cabi.PassByVal:
			srcTid := rw.valTypeOf(aid)
			if srcTid == 0 {
				srcTid = plan.origParamTids[k]
			}
			var fl mir.ValueFlags = mir.FlagNoZeroInit
			hasGC := false
			if pd, _ := l.typeGC(srcTid); pd == 0 {
				fl |= mir.FlagNoGCRoot
			} else {
				hasGC = true
			}
			tmp := rw.emitEntryAllocaFlags(srcTid, 0, ".cabi.ind", fl)
			rw.emitStore(tmp, av)
			if hasGC {
				indScratches = append(indScratches, cabiIndScratch{slot: tmp, tid: srcTid})
			}
			callArgs = append(callArgs, tmp)
		default:
			callArgs = append(callArgs, av)
		}
	}

	callArgs = append(callArgs, rw.curMem)
	callRetTid := retTid
	if sretSlot != mir.NoValue {
		callRetTid = l.tidVoid
	} else if plan.retKind == cabi.RetCoerce && !retIsVoid {
		callRetTid = plan.retCoerceTid
	}
	rawCall := rw.emit(v.Op, callRetTid, v.AuxInt, v.AuxSym, v.Flags, callArgs...)
	for _, sc := range indScratches {
		rw.clearScratch(sc.slot, sc.tid)
	}

	if sretSlot != mir.NoValue {
		return rw.emitLoad(sretSlot, retTid)
	}
	if plan.retKind == cabi.RetCoerce && !retIsVoid {
		allocSz := maxInt64(l.physOf(retTid).size, l.physOf(plan.retCoerceTid).size)
		if allocSz <= 0 {
			allocSz = 8
		}
		tmp := rw.emitEntryAllocaFlags(l.internArray(l.tidU8, allocSz), 8, ".cabi.ret", mir.FlagNoZeroInit|mir.FlagNoGCRoot)
		rw.emitStore(tmp, rawCall)
		return rw.emitLoad(tmp, retTid)
	}
	return rawCall
}
