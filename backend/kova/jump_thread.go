package kova

import "github.com/xgo-dev/llgo2/backend"

func forEachInstValOperand(ins bInst, fn func(int32)) {
	switch ins.kind {
	case biPlain:
		switch ins.op {
		case OpConstInt, OpConstFloat, OpStackSlot, OpSymAddr, OpBarrier,
			OpLandingPad, OpPoison, OpTrap, OpUnreachable:
		case OpLoad, OpAtomicLoad, OpNeg, OpFNeg, OpZExt, OpSExt, OpTrunc,
			OpSIToFP, OpUIToFP, OpFPToSI, OpFPToUI, OpFExt, OpFTrunc, OpBitcast,
			OpFreeze, OpAssume, OpRetVal, OpResume:
			if ins.arg0 >= 0 {
				fn(ins.arg0)
			}
		default:
			if ins.arg0 >= 0 {
				fn(ins.arg0)
			}
			if ins.arg1 >= 0 {
				fn(ins.arg1)
			}
		}
	case biSelect, biCall, biIntrin:
		for _, a := range ins.poolArgs {
			if a >= 0 {
				fn(a)
			}
		}
	case biCallInd, biAtomicCAS:
		if ins.arg0 >= 0 {
			fn(ins.arg0)
		}
		for _, a := range ins.poolArgs {
			if a >= 0 {
				fn(a)
			}
		}
	}
}

func forEachBlockValOperand(blk *bBlock, fn func(int32)) {
	for _, ins := range blk.prefixInsts {
		forEachInstValOperand(ins, fn)
	}
	for _, ins := range blk.insts {
		forEachInstValOperand(ins, fn)
	}
	t := &blk.term
	for _, a := range t.args0 {
		if a >= 0 {
			fn(a)
		}
	}
	for _, a := range t.args1 {
		if a >= 0 {
			fn(a)
		}
	}
	for _, a := range t.callArgs {
		if a >= 0 {
			fn(a)
		}
	}
	if t.kind == btBr && t.cond >= 0 {
		fn(t.cond)
	} else if t.kind == btInvokeIndirect && t.fnPtr >= 0 {
		fn(t.fnPtr)
	} else if t.kind == btSwitch && t.switchVal >= 0 {
		fn(t.switchVal)
	}
}

func kirIntBitWidth(ty uint16) (uint, bool) {
	switch ty {
	case TyI1:
		return 1, true
	case TyI8:
		return 8, true
	case TyI16:
		return 16, true
	case TyI32:
		return 32, true
	case TyI64, TyPtrAs0:
		return 64, true
	default:
		return 0, false
	}
}

func maskKirInt(v uint64, ty uint16) (uint64, bool) {
	w, ok := kirIntBitWidth(ty)
	if !ok {
		return 0, false
	}
	if w == 64 {
		return v, true
	}
	return v & ((uint64(1) << w) - 1), true
}

func signExtKirInt(v uint64, ty uint16) (int64, bool) {
	w, ok := kirIntBitWidth(ty)
	if !ok {
		return 0, false
	}
	if w == 64 {
		return int64(v), true
	}
	shift := 64 - w
	return int64(v<<shift) >> shift, true
}

func evalKirICmp(pred uint16, lhs, rhs uint64, opTy uint16) (uint64, bool) {
	lu, okL := maskKirInt(lhs, opTy)
	ru, okR := maskKirInt(rhs, opTy)
	if !okL || !okR {
		return 0, false
	}
	var b bool
	switch pred {
	case ICmpEq:
		b = lu == ru
	case ICmpNe:
		b = lu != ru
	case ICmpULt:
		b = lu < ru
	case ICmpULe:
		b = lu <= ru
	case ICmpUGt:
		b = lu > ru
	case ICmpUGe:
		b = lu >= ru
	case ICmpSLt, ICmpSLe, ICmpSGt, ICmpSGe:
		ls, ok1 := signExtKirInt(lu, opTy)
		rs, ok2 := signExtKirInt(ru, opTy)
		if !ok1 || !ok2 {
			return 0, false
		}
		b = (pred == ICmpSLt && ls < rs) || (pred == ICmpSLe && ls <= rs) ||
			(pred == ICmpSGt && ls > rs) || (pred == ICmpSGe && ls >= rs)
	default:
		return 0, false
	}
	if b {
		return 1, true
	}
	return 0, true
}

// threadConstBranchJumps runs pre-compaction CFG cleanup & constant-phi branch
// jump-threading on fe.blocks at OptO2+.
//
// Retained specifically for two gaps not yet covered by kova@fcf55b7:
//  1. `kova/opt/cfg_opt.taut` does not thread OP_SWITCH case/default targets
//     through empty forwarding trampolines (keeps vm-switch-64 at parity).
//  2. `kova/opt/cfg_switch_thread.taut` rejects any merge block if any block
//     param escapes (`used_out[p]`), missing Go's `(val, ok)` type-switch &
//     comma-ok diamonds where only the `ok=true` arm uses `val`; Step 3's
//     per-exit backward-BFS dominance check threads the `ok=false` edge safely
//     past the check block (keeps type-assert-switch +53% faster).
func (fe *funcEmitter) threadConstBranchJumps() {
	if fe.e.optLevel < backend.OptO2 || len(fe.blocks) <= 2 || fe.nextVid <= 0 {
		return
	}
	nb := len(fe.blocks)
	isEH := func(bb int) bool { return fe.hasDwarfEH && bb == fe.ehLpadBB }
	resolveAlias := func(v int32) int32 {
		if len(fe.valAlias) == 0 || v < 0 {
			return v
		}
		for step := 0; step < 8; step++ {
			nv, ok := fe.valAlias[v]
			if !ok || nv == v || nv < 0 {
				break
			}
			v = nv
		}
		return v
	}
	buildPreds := func() ([][]int, []int) {
		preds := make([][]int, nb)
		inDeg := make([]int, nb)
		add := func(from, to int) {
			if to >= 0 && to < nb {
				inDeg[to]++
				preds[to] = append(preds[to], from)
			}
		}
		for bb, blk := range fe.blocks {
			if blk == nil {
				continue
			}
			t := &blk.term
			switch t.kind {
			case btJmp:
				add(bb, t.target0)
			case btBr, btInvoke, btInvokeIndirect:
				add(bb, t.target0)
				add(bb, t.target1)
			case btSwitch:
				add(bb, t.target0)
				for _, sc := range t.switchCases {
					add(bb, sc.target)
				}
			}
		}
		return preds, inDeg
	}

	// Step 1: Merge single-predecessor 0-param btJmp chains (A -> B).
	{
		_, inDeg := buildPreds()
		merged := make([]bool, nb)
		for bb, blk := range fe.blocks {
			if merged[bb] || blk == nil {
				continue
			}
			for hops := 0; hops < 8 && blk.term.kind == btJmp && len(blk.term.args0) == 0; hops++ {
				nxt := blk.term.target0
				if nxt <= 0 || nxt >= nb || nxt == bb || merged[nxt] || isEH(nxt) {
					break
				}
				nblk := fe.blocks[nxt]
				if nblk == nil || inDeg[nxt] != 1 || len(nblk.params) != 0 || len(nblk.prefixInsts) != 0 {
					break
				}
				blk.insts = append(blk.insts, nblk.insts...)
				blk.term = nblk.term
				nblk.insts = nil
				nblk.term = bTerm{kind: btUnreachable}
				merged[nxt] = true
			}
		}
	}

	// Build ValID definition block, type, and constant table (propagating trivial casts).
	valDefBlk := make([]int, fe.nextVid)
	for i := range valDefBlk {
		valDefBlk[i] = -1
	}
	valTy := make([]uint16, fe.nextVid)
	hasConst := make([]bool, fe.nextVid)
	constVal := make([]uint64, fe.nextVid)
	for bb, blk := range fe.blocks {
		if blk == nil {
			continue
		}
		for _, p := range blk.params {
			if p.vid >= 0 && p.vid < fe.nextVid {
				valDefBlk[p.vid], valTy[p.vid] = bb, p.ty
			}
		}
		scan := func(ins bInst) {
			if ins.vid < 0 || ins.vid >= fe.nextVid {
				return
			}
			valDefBlk[ins.vid], valTy[ins.vid] = bb, ins.ty
			if ins.kind != biPlain {
				return
			}
			if ins.op == OpConstInt && ins.arg0 >= 0 && int(ins.arg0) < len(fe.consts) {
				if mv, ok := maskKirInt(fe.consts[ins.arg0], ins.ty); ok {
					hasConst[ins.vid], constVal[ins.vid] = true, mv
				}
			} else if a0 := resolveAlias(ins.arg0); a0 >= 0 && a0 < fe.nextVid && hasConst[a0] {
				switch ins.op {
				case OpBitcast, OpZExt, OpTrunc:
					if mv, ok := maskKirInt(constVal[a0], ins.ty); ok {
						hasConst[ins.vid], constVal[ins.vid] = true, mv
					}
				case OpSExt:
					if sv, ok := signExtKirInt(constVal[a0], valTy[a0]); ok {
						if mv, ok2 := maskKirInt(uint64(sv), ins.ty); ok2 {
							hasConst[ins.vid], constVal[ins.vid] = true, mv
						}
					}
				}
			}
		}
		for _, ins := range blk.prefixInsts {
			scan(ins)
		}
		for _, ins := range blk.insts {
			scan(ins)
		}
		if (blk.term.kind == btInvoke || blk.term.kind == btInvokeIndirect) && blk.term.retVid >= 0 && blk.term.retVid < fe.nextVid {
			valDefBlk[blk.term.retVid], valTy[blk.term.retVid] = bb, blk.term.retTy
		}
	}

	// Step 2: Collapse pure empty forwarding trampolines (including btSwitch targets).
	collapseForwarding := func() {
		usedOut := make([]bool, fe.nextVid)
		for bb, blk := range fe.blocks {
			if blk == nil {
				continue
			}
			forEachBlockValOperand(blk, func(v int32) {
				if v = resolveAlias(v); v >= 0 && v < fe.nextVid && valDefBlk[v] >= 0 && valDefBlk[v] != bb {
					usedOut[v] = true
				}
			})
		}
		isPureFwd := func(bb int) bool {
			if bb <= 0 || bb >= nb || isEH(bb) {
				return false
			}
			blk := fe.blocks[bb]
			if blk == nil || len(blk.prefixInsts) != 0 || len(blk.insts) != 0 ||
				blk.term.kind != btJmp || blk.term.target0 == bb {
				return false
			}
			for _, p := range blk.params {
				if p.vid >= 0 && p.vid < fe.nextVid && usedOut[p.vid] {
					return false
				}
			}
			return true
		}
		followFwd := func(dst int, args []int32, zeroFinal bool) (int, []int32, bool) {
			cur, curArgs, changed := dst, args, false
			for hops := 0; hops < 8 && isPureFwd(cur); hops++ {
				blk := fe.blocks[cur]
				if len(blk.params) != len(curArgs) {
					break
				}
				nxt := blk.term.target0
				if nxt == cur || nxt < 0 || nxt >= nb {
					break
				}
				var nxtArgs []int32
				if len(blk.term.args0) > 0 {
					nxtArgs = make([]int32, len(blk.term.args0))
					for i, a := range blk.term.args0 {
						ra := resolveAlias(a)
						nxtArgs[i] = a
						for pi, p := range blk.params {
							if p.vid == ra {
								nxtArgs[i] = curArgs[pi]
								break
							}
						}
					}
				}
				cur, curArgs, changed = nxt, nxtArgs, true
			}
			if !changed || (zeroFinal && len(curArgs) != 0) {
				return dst, args, false
			}
			return cur, curArgs, true
		}
		for bb, blk := range fe.blocks {
			if blk == nil {
				continue
			}
			t := &blk.term
			switch t.kind {
			case btJmp:
				if nt, na, ok := followFwd(t.target0, t.args0, false); ok && nt != bb {
					t.target0, t.args0 = nt, na
				}
			case btBr:
				if nt, na, ok := followFwd(t.target0, t.args0, false); ok {
					t.target0, t.args0 = nt, na
				}
				if nt, na, ok := followFwd(t.target1, t.args1, false); ok {
					t.target1, t.args1 = nt, na
				}
			case btSwitch:
				if nt, _, ok := followFwd(t.target0, nil, true); ok {
					t.target0 = nt
				}
				for i := range t.switchCases {
					if nt, _, ok := followFwd(t.switchCases[i].target, nil, true); ok {
						t.switchCases[i].target = nt
					}
				}
			}
		}
	}
	collapseForwarding()

	// Step 3: Constant-Phi Branch Jump Threading with per-exit backward-BFS dominance safety.
	candOK := make([]bool, nb)
	anyCand := false
	for bb := 1; bb < nb; bb++ {
		blk := fe.blocks[bb]
		if blk == nil || isEH(bb) || len(blk.prefixInsts) != 0 || len(blk.params) == 0 ||
			blk.term.kind != btBr || len(blk.insts) > 16 {
			continue
		}
		pure := true
		for _, ins := range blk.insts {
			if ins.kind == biPlain {
				switch ins.op {
				case OpConstInt, OpZExt, OpSExt, OpTrunc, OpBitcast, OpICmp, OpAnd, OpOr, OpXor:
				default:
					pure = false
				}
			} else if ins.kind != biSelect {
				pure = false
			}
			if !pure {
				break
			}
		}
		if pure {
			candOK[bb], anyCand = true, true
		}
	}
	if !anyCand {
		return
	}

	preds, _ := buildPreds()
	usersOfBlk := make(map[int][]int, 32)
	for u, blk := range fe.blocks {
		if blk == nil {
			continue
		}
		seenDef := make(map[int]bool, 4)
		forEachBlockValOperand(blk, func(v int32) {
			if v = resolveAlias(v); v >= 0 && v < fe.nextVid {
				if db := valDefBlk[v]; db > 0 && db != u && !seenDef[db] {
					seenDef[db] = true
					usersOfBlk[db] = append(usersOfBlk[db], u)
				}
			}
		})
	}
	badCache := make(map[int]map[int]bool, 16)
	getBadForB := func(b int) map[int]bool {
		if m, ok := badCache[b]; ok {
			return m
		}
		bad := make(map[int]bool, 8)
		wl := make([]int, 0, 8)
		for _, u := range usersOfBlk[b] {
			if u != b && !bad[u] {
				bad[u] = true
				wl = append(wl, u)
			}
		}
		for len(wl) > 0 {
			cur := wl[len(wl)-1]
			wl = wl[:len(wl)-1]
			for _, p := range preds[cur] {
				if p != b && !bad[p] {
					bad[p] = true
					wl = append(wl, p)
				}
			}
		}
		badCache[b] = bad
		return bad
	}

	tryThreadEdge := func(srcBB, dst int, pArgs []int32) (int, []int32, bool) {
		if dst <= 0 || dst >= nb || !candOK[dst] || srcBB == dst {
			return dst, pArgs, false
		}
		B := fe.blocks[dst]
		if len(B.params) != len(pArgs) {
			return dst, pArgs, false
		}
		env := make(map[int32]uint64, len(B.params)+len(B.insts))
		anyConstArg := false
		for i, p := range B.params {
			if ra := resolveAlias(pArgs[i]); ra >= 0 && ra < fe.nextVid && hasConst[ra] {
				if mv, ok := maskKirInt(constVal[ra], p.ty); ok {
					env[p.vid], anyConstArg = mv, true
				}
			}
		}
		if !anyConstArg {
			return dst, pArgs, false
		}
		lookup := func(v int32) (uint64, bool) {
			v = resolveAlias(v)
			if cv, ok := env[v]; ok {
				return cv, true
			}
			if v >= 0 && v < fe.nextVid && hasConst[v] {
				return constVal[v], true
			}
			return 0, false
		}
		for _, ins := range B.insts {
			if ins.kind == biSelect && len(ins.poolArgs) == 3 {
				if vc, okC := lookup(ins.poolArgs[0]); okC {
					pick := ins.poolArgs[2]
					if (vc & 1) != 0 {
						pick = ins.poolArgs[1]
					}
					if vp, okP := lookup(pick); okP {
						if mv, okM := maskKirInt(vp, ins.ty); okM {
							env[ins.vid] = mv
						}
					}
				}
				continue
			}
			switch ins.op {
			case OpConstInt:
				if ins.arg0 >= 0 && int(ins.arg0) < len(fe.consts) {
					if mv, ok := maskKirInt(fe.consts[ins.arg0], ins.ty); ok {
						env[ins.vid] = mv
					}
				}
			case OpZExt, OpTrunc, OpBitcast:
				if v0, ok := lookup(ins.arg0); ok {
					if mv, ok2 := maskKirInt(v0, ins.ty); ok2 {
						env[ins.vid] = mv
					}
				}
			case OpSExt:
				a0 := resolveAlias(ins.arg0)
				if v0, ok := lookup(a0); ok && a0 >= 0 && a0 < fe.nextVid {
					if sv, ok2 := signExtKirInt(v0, valTy[a0]); ok2 {
						if mv, ok3 := maskKirInt(uint64(sv), ins.ty); ok3 {
							env[ins.vid] = mv
						}
					}
				}
			case OpICmp:
				a0, a1 := resolveAlias(ins.arg0), resolveAlias(ins.arg1)
				v0, ok0 := lookup(a0)
				v1, ok1 := lookup(a1)
				if ok0 && ok1 && a0 >= 0 && a0 < fe.nextVid && a1 >= 0 && a1 < fe.nextVid && valTy[a0] == valTy[a1] {
					if res, okR := evalKirICmp(ins.extra, v0, v1, valTy[a0]); okR {
						env[ins.vid] = res
					}
				}
			case OpAnd, OpOr, OpXor:
				v0, ok0 := lookup(ins.arg0)
				v1, ok1 := lookup(ins.arg1)
				if ok0 && ok1 {
					r := v0 ^ v1
					if ins.op == OpAnd {
						r = v0 & v1
					} else if ins.op == OpOr {
						r = v0 | v1
					}
					if mv, okR := maskKirInt(r, ins.ty); okR {
						env[ins.vid] = mv
					}
				}
			}
		}

		condVal, okCond := lookup(B.term.cond)
		if !okCond {
			return dst, pArgs, false
		}
		cur, curArgs := B.term.target1, B.term.args1
		if (condVal & 1) != 0 {
			cur, curArgs = B.term.target0, B.term.args0
		}
		for hops := 0; hops < 8 && cur > 0 && cur < nb && cur != dst && !isEH(cur); hops++ {
			cb := fe.blocks[cur]
			if cb == nil || len(cb.params) != 0 || len(cb.prefixInsts) != 0 || len(cb.insts) != 0 ||
				cb.term.kind != btJmp || cb.term.target0 == cur {
				break
			}
			cur, curArgs = cb.term.target0, cb.term.args0
		}
		if cur <= 0 || cur >= nb || cur == dst || cur == srcBB || isEH(cur) || getBadForB(dst)[cur] {
			return dst, pArgs, false
		}
		finalBlk := fe.blocks[cur]
		if finalBlk == nil || len(finalBlk.params) != len(curArgs) {
			return dst, pArgs, false
		}
		var mapped []int32
		if len(curArgs) > 0 {
			mapped = make([]int32, len(curArgs))
			for i, a := range curArgs {
				ra := resolveAlias(a)
				replaced := false
				for pi, p := range B.params {
					if p.vid == ra {
						mapped[i], replaced = pArgs[pi], true
						break
					}
				}
				if !replaced {
					if ra >= 0 && ra < fe.nextVid && valDefBlk[ra] == dst {
						return dst, pArgs, false
					}
					mapped[i] = a
				}
			}
		}
		return cur, mapped, true
	}

	changed := false
	for bb, blk := range fe.blocks {
		if blk == nil {
			continue
		}
		t := &blk.term
		switch t.kind {
		case btJmp:
			if nt, na, ok := tryThreadEdge(bb, t.target0, t.args0); ok {
				t.target0, t.args0, changed = nt, na, true
			}
		case btBr:
			if nt, na, ok := tryThreadEdge(bb, t.target0, t.args0); ok {
				t.target0, t.args0, changed = nt, na, true
			}
			if nt, na, ok := tryThreadEdge(bb, t.target1, t.args1); ok {
				t.target1, t.args1, changed = nt, na, true
			}
		}
	}
	if changed {
		collapseForwarding()
	}
}
