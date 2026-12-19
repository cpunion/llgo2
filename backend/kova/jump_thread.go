package kova

import "github.com/xgo-dev/llgo2/backend"

// forEachInstValOperand invokes fn for every virtual ValID operand read by ins
// (strictly excluding immediate / pool / symbol indices, mirroring finalize()).
func forEachInstValOperand(ins bInst, fn func(int32)) {
	switch ins.kind {
	case biPlain:
		switch ins.op {
		case OpConstInt, OpConstFloat, OpStackSlot, OpSymAddr, OpBarrier,
			OpLandingPad, OpPoison, OpTrap, OpUnreachable:
			// Immediate / pool / index operands, not ValIDs.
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

func forEachTermValOperand(t *bTerm, fn func(int32)) {
	switch t.kind {
	case btJmp:
		for _, a := range t.args0 {
			if a >= 0 {
				fn(a)
			}
		}
	case btBr:
		if t.cond >= 0 {
			fn(t.cond)
		}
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
	case btInvoke, btInvokeIndirect:
		if t.kind == btInvokeIndirect && t.fnPtr >= 0 {
			fn(t.fnPtr)
		}
		for _, a := range t.callArgs {
			if a >= 0 {
				fn(a)
			}
		}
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
	case btSwitch:
		if t.switchVal >= 0 {
			fn(t.switchVal)
		}
	case btRet:
		for _, a := range t.args0 {
			if a >= 0 {
				fn(a)
			}
		}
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
		switch pred {
		case ICmpSLt:
			b = ls < rs
		case ICmpSLe:
			b = ls <= rs
		case ICmpSGt:
			b = ls > rs
		case ICmpSGe:
			b = ls >= rs
		}
	default:
		return 0, false
	}
	if b {
		return 1, true
	}
	return 0, true
}

// threadConstBranchJumps runs a general, SSA-dominance-verified pre-compaction
// CFG cleanup & constant-phi branch jump-threading pass on fe.blocks at OptO2+:
//
//  1. Single-predecessor 0-param btJmp block merging (fuses trivial lowering
//     splits like bMid(v,err) -> bChk(err!=0) into one block).
//  2. Pure forwarding trampoline collapse (rewrites incoming jmp/br/switch edges
//     through empty forwarding blocks whose params never escape their own block).
//  3. Constant-phi branch jump threading (when a predecessor passes constant
//     block args to a pure conditional branch `if tag != 0 { slow } else { done }`,
//     threads the edge directly to the statically taken continuation after
//     verifying exact backward-BFS SSA dominance safety).
func (fe *funcEmitter) threadConstBranchJumps() {
	if fe.e.optLevel < backend.OptO2 || len(fe.blocks) <= 2 || fe.nextVid <= 0 {
		return
	}
	nb := len(fe.blocks)
	isEH := func(bb int) bool {
		return fe.hasDwarfEH && bb == fe.ehLpadBB
	}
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

	// Build predecessor lists + edge counts for all reachable/current blocks.
	buildPreds := func() ([][]int, []int) {
		preds := make([][]int, nb)
		inDeg := make([]int, nb)
		addEdge := func(from, to int) {
			if to < 0 || to >= nb {
				return
			}
			inDeg[to]++
			preds[to] = append(preds[to], from)
		}
		for bb, blk := range fe.blocks {
			if blk == nil {
				continue
			}
			t := &blk.term
			switch t.kind {
			case btJmp:
				addEdge(bb, t.target0)
			case btBr, btInvoke, btInvokeIndirect:
				addEdge(bb, t.target0)
				addEdge(bb, t.target1)
			case btSwitch:
				addEdge(bb, t.target0)
				for _, sc := range t.switchCases {
					addEdge(bb, sc.target)
				}
			}
		}
		return preds, inDeg
	}

	// Step 1: Merge single-predecessor 0-param btJmp chains (A -> B).
	{
		_, inDeg := buildPreds()
		merged := make([]bool, nb)
		for bb := 0; bb < nb; bb++ {
			if merged[bb] {
				continue
			}
			blk := fe.blocks[bb]
			if blk == nil {
				continue
			}
			for hops := 0; hops < 8; hops++ {
				if blk.term.kind != btJmp || len(blk.term.args0) != 0 {
					break
				}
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

	// Build ValID definition block, type, constant table, and cross-block use set.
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
				valDefBlk[p.vid] = bb
				valTy[p.vid] = p.ty
			}
		}
		scanInst := func(ins bInst) {
			if ins.vid < 0 || ins.vid >= fe.nextVid {
				return
			}
			valDefBlk[ins.vid] = bb
			valTy[ins.vid] = ins.ty
			if ins.kind == biPlain && ins.op == OpConstInt && ins.arg0 >= 0 && int(ins.arg0) < len(fe.consts) {
				if mv, ok := maskKirInt(fe.consts[ins.arg0], ins.ty); ok {
					hasConst[ins.vid] = true
					constVal[ins.vid] = mv
				}
			}
		}
		for _, ins := range blk.prefixInsts {
			scanInst(ins)
		}
		for _, ins := range blk.insts {
			scanInst(ins)
		}
		if (blk.term.kind == btInvoke || blk.term.kind == btInvokeIndirect) && blk.term.retVid >= 0 && blk.term.retVid < fe.nextVid {
			valDefBlk[blk.term.retVid] = bb
			valTy[blk.term.retVid] = blk.term.retTy
		}
	}
	// Propagate constants through trivial casts (e.g. bitcast.ptr(const.i64 0)).
	for _, blk := range fe.blocks {
		if blk == nil {
			continue
		}
		propInst := func(ins bInst) {
			if ins.vid < 0 || ins.vid >= fe.nextVid || hasConst[ins.vid] || ins.kind != biPlain {
				return
			}
			a0 := resolveAlias(ins.arg0)
			if a0 < 0 || a0 >= fe.nextVid || !hasConst[a0] {
				return
			}
			switch ins.op {
			case OpBitcast, OpZExt, OpTrunc:
				if mv, ok := maskKirInt(constVal[a0], ins.ty); ok {
					hasConst[ins.vid] = true
					constVal[ins.vid] = mv
				}
			case OpSExt:
				if sv, ok := signExtKirInt(constVal[a0], valTy[a0]); ok {
					if mv, ok2 := maskKirInt(uint64(sv), ins.ty); ok2 {
						hasConst[ins.vid] = true
						constVal[ins.vid] = mv
					}
				}
			}
		}
		for _, ins := range blk.prefixInsts {
			propInst(ins)
		}
		for _, ins := range blk.insts {
			propInst(ins)
		}
	}

	// Compute cross-block uses (for safe forwarding trampoline collapse).
	computeUsedOutside := func() []bool {
		usedOut := make([]bool, fe.nextVid)
		for bb, blk := range fe.blocks {
			if blk == nil {
				continue
			}
			markUse := func(v int32) {
				v = resolveAlias(v)
				if v >= 0 && v < fe.nextVid && valDefBlk[v] >= 0 && valDefBlk[v] != bb {
					usedOut[v] = true
				}
			}
			for _, ins := range blk.prefixInsts {
				forEachInstValOperand(ins, markUse)
			}
			for _, ins := range blk.insts {
				forEachInstValOperand(ins, markUse)
			}
			forEachTermValOperand(&blk.term, markUse)
		}
		return usedOut
	}

	// Step 2 helper: collapse pure empty forwarding trampolines (including param-forwarding
	// trampolines whose own params are never used outside the trampoline itself).
	collapseForwarding := func() {
		usedOut := computeUsedOutside()
		isPureFwd := func(bb int) bool {
			if bb <= 0 || bb >= nb || isEH(bb) {
				return false
			}
			blk := fe.blocks[bb]
			if blk == nil || len(blk.prefixInsts) != 0 || len(blk.insts) != 0 {
				return false
			}
			if blk.term.kind != btJmp || blk.term.target0 == bb {
				return false
			}
			for _, p := range blk.params {
				if p.vid >= 0 && p.vid < fe.nextVid && usedOut[p.vid] {
					return false
				}
			}
			return true
		}
		followFwd := func(dst int, args []int32, requireZeroFinalArgs bool) (int, []int32, bool) {
			cur := dst
			curArgs := args
			changed := false
			for hops := 0; hops < 8; hops++ {
				if !isPureFwd(cur) {
					break
				}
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
						replaced := false
						for pi, p := range blk.params {
							if p.vid == ra {
								nxtArgs[i] = curArgs[pi]
								replaced = true
								break
							}
						}
						if !replaced {
							nxtArgs[i] = a
						}
					}
				}
				cur = nxt
				curArgs = nxtArgs
				changed = true
			}
			if !changed {
				return dst, args, false
			}
			if requireZeroFinalArgs && len(curArgs) != 0 {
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
					t.target0 = nt
					t.args0 = na
				}
			case btBr:
				if nt, na, ok := followFwd(t.target0, t.args0, false); ok {
					t.target0 = nt
					t.args0 = na
				}
				if nt, na, ok := followFwd(t.target1, t.args1, false); ok {
					t.target1 = nt
					t.args1 = na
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

	// Step 3: Constant-Phi Branch Jump Threading.
	// Identify pure conditional-branch blocks B(p_0..p_{k-1}) that can be evaluated
	// purely from constant incoming block arguments.
	isPureThreadCand := func(bb int) bool {
		if bb <= 0 || bb >= nb || isEH(bb) {
			return false
		}
		blk := fe.blocks[bb]
		if blk == nil || len(blk.prefixInsts) != 0 || len(blk.params) == 0 ||
			blk.term.kind != btBr || len(blk.insts) > 16 {
			return false
		}
		for _, ins := range blk.insts {
			switch ins.kind {
			case biPlain:
				switch ins.op {
				case OpConstInt, OpZExt, OpSExt, OpTrunc, OpBitcast, OpICmp, OpAnd, OpOr, OpXor:
				default:
					return false
				}
			case biSelect:
			default:
				return false
			}
		}
		return true
	}

	// Precompute reverse-dominance bad-block sets lazily per candidate block B:
	// badForB[u] is true iff block u != B can reach a use of ANY value defined in B
	// without re-entering B (via exact backward BFS over preds stopping at B).
	preds, _ := buildPreds()
	// Record which blocks use values defined in each block B.
	usersOfBlk := make(map[int][]int, 32)
	for u, blk := range fe.blocks {
		if blk == nil {
			continue
		}
		seenDef := make(map[int]bool, 4)
		markDef := func(v int32) {
			v = resolveAlias(v)
			if v >= 0 && v < fe.nextVid {
				db := valDefBlk[v]
				if db > 0 && db != u && !seenDef[db] {
					seenDef[db] = true
					usersOfBlk[db] = append(usersOfBlk[db], u)
				}
			}
		}
		for _, ins := range blk.prefixInsts {
			forEachInstValOperand(ins, markDef)
		}
		for _, ins := range blk.insts {
			forEachInstValOperand(ins, markDef)
		}
		forEachTermValOperand(&blk.term, markDef)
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

	candOK := make([]bool, nb)
	anyCand := false
	for bb := 1; bb < nb; bb++ {
		if isPureThreadCand(bb) {
			candOK[bb] = true
			anyCand = true
		}
	}
	if !anyCand {
		return
	}

	// Evaluate B's pure branch condition given incoming args; if statically decided
	// and the taken continuation (through empty 0-param btJmp blocks) is dominance-safe
	// to enter directly, return (finalTgt, remappedArgs, true).
	tryThreadEdge := func(srcBB, dst int, pArgs []int32) (int, []int32, bool) {
		if dst <= 0 || dst >= nb || !candOK[dst] || srcBB == dst {
			return dst, pArgs, false
		}
		B := fe.blocks[dst]
		if len(B.params) != len(pArgs) {
			return dst, pArgs, false
		}
		// Quick check: at least one incoming argument must be a known constant.
		env := make(map[int32]uint64, len(B.params)+len(B.insts))
		anyConstArg := false
		for i, p := range B.params {
			ra := resolveAlias(pArgs[i])
			if ra >= 0 && ra < fe.nextVid && hasConst[ra] {
				if mv, ok := maskKirInt(constVal[ra], p.ty); ok {
					env[p.vid] = mv
					anyConstArg = true
				}
			}
		}
		if !anyConstArg {
			return dst, pArgs, false
		}
		lookupConst := func(v int32) (uint64, bool) {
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
			switch ins.kind {
			case biPlain:
				switch ins.op {
				case OpConstInt:
					if ins.arg0 >= 0 && int(ins.arg0) < len(fe.consts) {
						if mv, ok := maskKirInt(fe.consts[ins.arg0], ins.ty); ok {
							env[ins.vid] = mv
						}
					}
				case OpZExt, OpTrunc, OpBitcast:
					if v0, ok := lookupConst(ins.arg0); ok {
						if mv, ok2 := maskKirInt(v0, ins.ty); ok2 {
							env[ins.vid] = mv
						}
					}
				case OpSExt:
					a0 := resolveAlias(ins.arg0)
					if v0, ok := lookupConst(a0); ok && a0 >= 0 && a0 < fe.nextVid {
						if sv, ok2 := signExtKirInt(v0, valTy[a0]); ok2 {
							if mv, ok3 := maskKirInt(uint64(sv), ins.ty); ok3 {
								env[ins.vid] = mv
							}
						}
					}
				case OpICmp:
					a0 := resolveAlias(ins.arg0)
					a1 := resolveAlias(ins.arg1)
					v0, ok0 := lookupConst(a0)
					v1, ok1 := lookupConst(a1)
					if ok0 && ok1 && a0 >= 0 && a0 < fe.nextVid && a1 >= 0 && a1 < fe.nextVid && valTy[a0] == valTy[a1] {
						if res, okR := evalKirICmp(ins.extra, v0, v1, valTy[a0]); okR {
							env[ins.vid] = res
						}
					}
				case OpAnd, OpOr, OpXor:
					v0, ok0 := lookupConst(ins.arg0)
					v1, ok1 := lookupConst(ins.arg1)
					if ok0 && ok1 {
						var r uint64
						switch ins.op {
						case OpAnd:
							r = v0 & v1
						case OpOr:
							r = v0 | v1
						case OpXor:
							r = v0 ^ v1
						}
						if mv, okR := maskKirInt(r, ins.ty); okR {
							env[ins.vid] = mv
						}
					}
				}
			case biSelect:
				if len(ins.poolArgs) == 3 {
					if vc, okC := lookupConst(ins.poolArgs[0]); okC {
						pick := ins.poolArgs[2]
						if (vc & 1) != 0 {
							pick = ins.poolArgs[1]
						}
						if vp, okP := lookupConst(pick); okP {
							if mv, okM := maskKirInt(vp, ins.ty); okM {
								env[ins.vid] = mv
							}
						}
					}
				}
			}
		}

		condVal, okCond := lookupConst(B.term.cond)
		if !okCond {
			return dst, pArgs, false
		}
		var nextTgt int
		var nextArgs []int32
		if (condVal & 1) != 0 {
			nextTgt = B.term.target0
			nextArgs = B.term.args0
		} else {
			nextTgt = B.term.target1
			nextArgs = B.term.args1
		}

		// Follow empty 0-param btJmp trampolines out of B (e.g. bb1248 -> bb1249 -> bb1273(p0, p1)).
		cur := nextTgt
		curArgs := nextArgs
		for hops := 0; hops < 8; hops++ {
			if cur <= 0 || cur >= nb || cur == dst || isEH(cur) {
				break
			}
			cb := fe.blocks[cur]
			if cb == nil || len(cb.params) != 0 || len(cb.prefixInsts) != 0 || len(cb.insts) != 0 ||
				cb.term.kind != btJmp || cb.term.target0 == cur {
				break
			}
			cur = cb.term.target0
			curArgs = cb.term.args0
		}
		if cur <= 0 || cur >= nb || cur == dst || cur == srcBB || isEH(cur) {
			return dst, pArgs, false
		}
		// Never thread directly into another candidate block being bypassed in the same round
		// unless it's safe; check exact dominance safety via backward BFS!
		bad := getBadForB(dst)
		if bad[cur] {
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
						mapped[i] = pArgs[pi]
						replaced = true
						break
					}
				}
				if replaced {
					continue
				}
				// Any remaining arg MUST NOT be defined inside B (fail closed).
				if ra >= 0 && ra < fe.nextVid && valDefBlk[ra] == dst {
					return dst, pArgs, false
				}
				mapped[i] = a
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
				t.target0 = nt
				t.args0 = na
				changed = true
			}
		case btBr:
			if nt, na, ok := tryThreadEdge(bb, t.target0, t.args0); ok {
				t.target0 = nt
				t.args0 = na
				changed = true
			}
			if nt, na, ok := tryThreadEdge(bb, t.target1, t.args1); ok {
				t.target1 = nt
				t.args1 = na
				changed = true
			}
		}
	}
	if changed {
		collapseForwarding()
	}
}
