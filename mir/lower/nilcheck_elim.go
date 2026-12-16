package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// computeElidedNilChecks performs a sound dominator-tree non-nil analysis over
// orig (after small-function inlining) and returns the set of OpNilCheck and
// OpCallClosure ValueIDs whose target is provably non-nil along all paths from
// function entry.
//
// Proved sources:
//  1. Values carrying mir.FlagNonNil or inherently non-nil ops (OpAlloc,
//     OpHeapAlloc, OpGlobalAddr, OpSliceElemAddr, OpMakeClosure, OpMapMake,
//     OpChanMake, OpMapIterInit, non-i2e OpMakeInterface, closure .env param).
//  2. Non-mem OpPhi whose reachable incoming operands are all base non-nil.
//  3. OpFieldAddr, OpPtrIndex, and pointer-to-pointer OpConvert of any
//     provably non-nil base pointer.
//  4. OpLoad from a non-escaping single-store OpAlloc whose dominating store
//     writes a provably non-nil value.
//  5. Dominating OpNilCheck / OpCallClosure / OpIfaceInvoke (if control falls
//     through, the checked pointer/interface is guaranteed non-nil).
//  6. Single-predecessor conditional branch edges refining `p != nil`,
//     `!(p == nil)`, `iface.tab != nil`, and their inverses.
func computeElidedNilChecks(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl) map[mir.ValueID]bool {
	if orig == nil || len(orig.Blocks) == 0 || len(orig.Values) == 0 {
		return nil
	}
	hasCheck := false
	for i := range orig.Values {
		v := &orig.Values[i]
		if (v.Op == mir.OpNilCheck || v.Op == mir.OpCallClosure) && (v.Flags&mir.FlagNonNil) == 0 {
			hasCheck = true
			break
		}
	}
	if !hasCheck {
		return nil
	}

	nBlks := len(orig.Blocks)
	nVals := len(orig.Values)
	reachRPO, _, idom := computeReachableDomTree(orig)
	if len(reachRPO) == 0 {
		return nil
	}
	inReach := make([]bool, nBlks)
	for _, bi := range reachRPO {
		inReach[bi] = true
	}

	domChildren := make([][]int, nBlks)
	for _, bi := range reachRPO {
		if bi == 0 {
			continue
		}
		p := idom[bi]
		if p >= 0 && p < nBlks {
			domChildren[p] = append(domChildren[p], bi)
		}
	}

	blkOf := make([]int, nVals)
	posOf := make([]int, nVals)
	for i := range blkOf {
		blkOf[i] = -1
		posOf[i] = -1
	}
	for _, bi := range reachRPO {
		for pos, vid := range orig.Blocks[bi].Values {
			blkOf[vid] = bi
			posOf[vid] = pos
		}
	}

	isPtrLike := func(vid mir.ValueID) bool {
		if int(vid) < 0 || int(vid) >= nVals {
			return false
		}
		v := &orig.Values[vid]
		switch v.Op {
		case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpFieldAddr,
			mir.OpSliceElemAddr, mir.OpPtrIndex, mir.OpUnsafeAdd, mir.OpUnsafeData,
			mir.OpMakeClosure, mir.OpMapMake, mir.OpChanMake, mir.OpMapIterInit:
			return true
		}
		return l.isPtrKind(v.Type)
	}

	isIfaceVal := func(vid mir.ValueID) bool {
		if int(vid) < 0 || int(vid) >= nVals {
			return false
		}
		if isPtrLike(vid) {
			return false
		}
		td := l.typeDesc(orig.Values[vid].Type)
		return td != nil && td.Kind == hir.TypeInterface
	}

	isNilOrZeroConst := func(vid mir.ValueID) bool {
		if int(vid) < 0 || int(vid) >= nVals {
			return false
		}
		v := &orig.Values[vid]
		return v.Op == mir.OpConstNil || (v.Op == mir.OpConstInt && v.AuxInt == 0)
	}

	// Find non-escaping single-store OpAlloc slots so loads from locally assigned
	// non-nil pointers can also propagate non-nilness safely.
	type singleStoreInfo struct {
		src   mir.ValueID
		stBlk int
		stPos int
	}
	storeCnt := make(map[mir.ValueID]int)
	storeInfo := make(map[mir.ValueID]singleStoreInfo)
	allocBad := make(map[mir.ValueID]bool)
	for _, bi := range reachRPO {
		b := &orig.Blocks[bi]
		if b.RetVal != mir.NoValue && orig.Values[b.RetVal].Op == mir.OpAlloc {
			allocBad[b.RetVal] = true
		}
		for pos, vid := range b.Values {
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if int(a) >= nVals || orig.Values[a].Op != mir.OpAlloc {
					continue
				}
				if v.Op == mir.OpLoad && k == 0 {
					continue
				}
				if v.Op == mir.OpStore && k == 0 && nData >= 2 {
					storeCnt[a]++
					if storeCnt[a] == 1 {
						storeInfo[a] = singleStoreInfo{src: args[1], stBlk: bi, stPos: pos}
					} else {
						allocBad[a] = true
					}
					continue
				}
				allocBad[a] = true
			}
		}
	}
	singleStore := make(map[mir.ValueID]singleStoreInfo, len(storeInfo))
	for allocVid, info := range storeInfo {
		if storeCnt[allocVid] == 1 && !allocBad[allocVid] {
			singleStore[allocVid] = info
		}
	}

	// Seed base non-nil facts (valid anywhere the SSA value is defined).
	basePtrNonNil := make([]bool, nVals)
	baseIfaceNonNil := make([]bool, nVals)
	hasClosureEnv := decl != nil && decl.HasClosureEnv && !strings.HasSuffix(orig.Name, "$iface")

	for _, bi := range reachRPO {
		for _, vid := range orig.Blocks[bi].Values {
			v := &orig.Values[vid]
			if (v.Flags & mir.FlagNonNil) != 0 {
				if isIfaceVal(vid) {
					baseIfaceNonNil[vid] = true
				} else if isPtrLike(vid) {
					basePtrNonNil[vid] = true
				}
			}
			switch v.Op {
			case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpSliceElemAddr,
				mir.OpMakeClosure, mir.OpMapMake, mir.OpChanMake, mir.OpMapIterInit:
				basePtrNonNil[vid] = true
			case mir.OpMakeInterface:
				// AuxInt == -2 is interface->eface conversion (preserves nil); concrete boxing is always non-nil.
				if v.AuxInt != -2 && isIfaceVal(vid) {
					baseIfaceNonNil[vid] = true
				}
			case mir.OpParam:
				if hasClosureEnv && v.AuxInt == 0 && isPtrLike(vid) {
					basePtrNonNil[vid] = true
				}
			}
		}
	}

	// Propagate base non-nil through OpFieldAddr, OpPtrIndex, ptr OpConvert, and all-non-nil OpPhi.
	for changed := true; changed; {
		changed = false
		for _, bi := range reachRPO {
			b := &orig.Blocks[bi]
			for _, vid := range b.Values {
				if basePtrNonNil[vid] || baseIfaceNonNil[vid] {
					continue
				}
				v := &orig.Values[vid]
				args := orig.ValueArgs(vid)
				switch v.Op {
				case mir.OpFieldAddr, mir.OpPtrIndex:
					if len(args) >= 1 && int(args[0]) < nVals && basePtrNonNil[args[0]] {
						basePtrNonNil[vid] = true
						changed = true
					}
				case mir.OpConvert:
					if len(args) >= 1 && int(args[0]) < nVals && l.isPtrKind(v.Type) && isPtrLike(args[0]) && basePtrNonNil[args[0]] {
						basePtrNonNil[vid] = true
						changed = true
					}
				case mir.OpPhi:
					if (v.Flags&mir.FlagIsMem) != 0 || len(args) == 0 {
						continue
					}
					if isPtrLike(vid) {
						allNN := true
						anyPred := false
						for pi, pred := range b.Preds {
							if int(pred) >= nBlks || !inReach[pred] || pi >= len(args) {
								continue
							}
							anyPred = true
							if !basePtrNonNil[args[pi]] {
								allNN = false
								break
							}
						}
						if anyPred && allNN {
							basePtrNonNil[vid] = true
							changed = true
						}
					} else if isIfaceVal(vid) {
						allNN := true
						anyPred := false
						for pi, pred := range b.Preds {
							if int(pred) >= nBlks || !inReach[pred] || pi >= len(args) {
								continue
							}
							anyPred = true
							if !baseIfaceNonNil[args[pi]] {
								allNN = false
								break
							}
						}
						if anyPred && allNN {
							baseIfaceNonNil[vid] = true
							changed = true
						}
					}
				}
			}
		}
	}

	domPtr := make([]bool, nVals)
	domIface := make([]bool, nVals)
	copy(domPtr, basePtrNonNil)
	copy(domIface, baseIfaceNonNil)

	var ptrTrail []mir.ValueID
	var ifaceTrail []mir.ValueID

	markPtr := func(vid mir.ValueID) {
		for depth := 0; depth < 8 && int(vid) >= 0 && int(vid) < nVals; depth++ {
			if !domPtr[vid] {
				domPtr[vid] = true
				ptrTrail = append(ptrTrail, vid)
			}
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			if v.Op == mir.OpConvert && len(args) >= 1 && l.isPtrKind(v.Type) && isPtrLike(args[0]) {
				vid = args[0]
				continue
			}
			// iface.tab != nil implies iface != nil.
			if v.Op == mir.OpFieldExtract && v.AuxInt == 0 && len(args) >= 1 && isIfaceVal(args[0]) {
				if !domIface[args[0]] {
					domIface[args[0]] = true
					ifaceTrail = append(ifaceTrail, args[0])
				}
			}
			break
		}
	}

	markIface := func(vid mir.ValueID) {
		if int(vid) >= 0 && int(vid) < nVals && !domIface[vid] {
			domIface[vid] = true
			ifaceTrail = append(ifaceTrail, vid)
		}
	}

	var isKnownNonNilPtr func(vid mir.ValueID, curBlk, curPos, depth int) bool
	isKnownNonNilPtr = func(vid mir.ValueID, curBlk, curPos, depth int) bool {
		if depth > 8 || int(vid) < 0 || int(vid) >= nVals {
			return false
		}
		if domPtr[vid] {
			return true
		}
		v := &orig.Values[vid]
		args := orig.ValueArgs(vid)
		switch v.Op {
		case mir.OpFieldAddr, mir.OpPtrIndex:
			if len(args) >= 1 {
				return isKnownNonNilPtr(args[0], curBlk, curPos, depth+1)
			}
		case mir.OpConvert:
			if len(args) >= 1 && l.isPtrKind(v.Type) && isPtrLike(args[0]) {
				return isKnownNonNilPtr(args[0], curBlk, curPos, depth+1)
			}
		case mir.OpLoad:
			if (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 1 {
				if info, ok := singleStore[args[0]]; ok {
					dominates := (info.stBlk == curBlk && info.stPos < curPos) ||
						(info.stBlk != curBlk && blockDominates(idom, info.stBlk, curBlk))
					if dominates {
						return isKnownNonNilPtr(info.src, curBlk, curPos, depth+1)
					}
				}
			}
		}
		return false
	}

	isKnownNonNilIface := func(vid mir.ValueID, curBlk, curPos int) bool {
		if int(vid) < 0 || int(vid) >= nVals {
			return false
		}
		if domIface[vid] {
			return true
		}
		v := &orig.Values[vid]
		args := orig.ValueArgs(vid)
		if v.Op == mir.OpLoad && (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 1 {
			if info, ok := singleStore[args[0]]; ok {
				dominates := (info.stBlk == curBlk && info.stPos < curPos) ||
					(info.stBlk != curBlk && blockDominates(idom, info.stBlk, curBlk))
				if dominates && int(info.src) < nVals && domIface[info.src] {
					return true
				}
			}
		}
		return false
	}

	refineCond := func(cond mir.ValueID, truth bool) {
		for depth := 0; depth < 6 && int(cond) >= 0 && int(cond) < nVals; depth++ {
			cv := &orig.Values[cond]
			cargs := orig.ValueArgs(cond)
			if cv.Op == mir.OpNot && len(cargs) >= 1 {
				cond = cargs[0]
				truth = !truth
				continue
			}
			wantNeq := truth
			if (wantNeq && cv.Op == mir.OpCmpNeq) || (!wantNeq && cv.Op == mir.OpCmpEq) {
				if len(cargs) >= 2 {
					var target mir.ValueID = mir.NoValue
					if isNilOrZeroConst(cargs[1]) {
						target = cargs[0]
					} else if isNilOrZeroConst(cargs[0]) {
						target = cargs[1]
					}
					if target != mir.NoValue && int(target) < nVals {
						if isPtrLike(target) {
							markPtr(target)
						} else if isIfaceVal(target) {
							markIface(target)
						}
					}
				}
			}
			break
		}
	}

	var elided map[mir.ValueID]bool

	var dfs func(bi int)
	dfs = func(bi int) {
		pMark := len(ptrTrail)
		iMark := len(ifaceTrail)

		b := &orig.Blocks[bi]
		// Refine from single reachable predecessor's conditional branch edge.
		if bi != 0 {
			predBlk := -1
			predCount := 0
			for _, p := range b.Preds {
				pi := int(p)
				if pi >= 0 && pi < nBlks && inReach[pi] {
					predBlk = pi
					predCount++
				}
			}
			if predCount == 1 && predBlk >= 0 {
				pb := &orig.Blocks[predBlk]
				if pb.Term == mir.TermBranch && pb.Cond != mir.NoValue && len(pb.Succs) >= 2 && pb.Succs[0] != pb.Succs[1] {
					if int(pb.Succs[0]) == bi {
						refineCond(pb.Cond, true)
					} else if int(pb.Succs[1]) == bi {
						refineCond(pb.Cond, false)
					}
				}
			}
		}

		for pos, vid := range b.Values {
			v := &orig.Values[vid]
			args := orig.ValueArgs(vid)
			switch v.Op {
			case mir.OpFieldAddr, mir.OpPtrIndex:
				if len(args) >= 1 && isKnownNonNilPtr(args[0], bi, pos, 0) {
					markPtr(vid)
				}
			case mir.OpConvert:
				if len(args) >= 1 && l.isPtrKind(v.Type) && isPtrLike(args[0]) && isKnownNonNilPtr(args[0], bi, pos, 0) {
					markPtr(vid)
				}
			case mir.OpLoad:
				if (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 1 {
					if isPtrLike(vid) && isKnownNonNilPtr(vid, bi, pos, 0) {
						markPtr(vid)
					} else if isIfaceVal(vid) && isKnownNonNilIface(vid, bi, pos) {
						markIface(vid)
					}
				}
			case mir.OpNilCheck:
				if len(args) == 0 {
					continue
				}
				pOld := args[0]
				if isPtrLike(pOld) {
					if (v.Flags&mir.FlagNonNil) == 0 && isKnownNonNilPtr(pOld, bi, pos, 0) {
						if elided == nil {
							elided = make(map[mir.ValueID]bool)
						}
						elided[vid] = true
					} else {
						markPtr(pOld)
					}
				} else if isIfaceVal(pOld) {
					if (v.Flags&mir.FlagNonNil) == 0 && isKnownNonNilIface(pOld, bi, pos) {
						if elided == nil {
							elided = make(map[mir.ValueID]bool)
						}
						elided[vid] = true
					} else {
						markIface(pOld)
					}
				}
			case mir.OpCallClosure:
				if len(args) >= 1 {
					fv := args[0]
					if (v.Flags&mir.FlagNonNil) == 0 && isKnownNonNilPtr(fv, bi, pos, 0) {
						if elided == nil {
							elided = make(map[mir.ValueID]bool)
						}
						elided[vid] = true
					} else if isPtrLike(fv) {
						markPtr(fv)
					}
				}
			case mir.OpIfaceInvoke:
				if len(args) >= 1 && isIfaceVal(args[0]) {
					markIface(args[0])
				}
			}
		}

		for _, child := range domChildren[bi] {
			dfs(child)
		}

		for len(ptrTrail) > pMark {
			last := ptrTrail[len(ptrTrail)-1]
			ptrTrail = ptrTrail[:len(ptrTrail)-1]
			domPtr[last] = false
		}
		for len(ifaceTrail) > iMark {
			last := ifaceTrail[len(ifaceTrail)-1]
			ifaceTrail = ifaceTrail[:len(ifaceTrail)-1]
			domIface[last] = false
		}
	}

	dfs(0)
	return elided
}
