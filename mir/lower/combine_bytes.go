package lower

import (
	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// combineByteLoadsStoresInPlace runs a general MIR byte-load and byte-store
// combining pass (analogous to Go SSA's combinedLoads/combinedStores and LLVM's
// LoadStoreVectorizer) on little-endian architectures with native unaligned
// loads/stores (arm64, amd64) right after post-inline BCE (`pass.ProveFuncs`)
// and right before `lowerOpsInPlace`.
//
// Patterns combined:
//  1. Byte loads: associative `OpBitOr` tree of N in {2, 4, 8} zero-extended
//     uint8 loads from consecutive offsets `base+0..base+(N-1)` of the same
//     `[]byte` slice, shifted by LE `{0,8,...,(N-1)*8}` or BE `{(N-1)*8,...,0}`
//     -> single N-byte `OpLoad` (+ `llvm.bswap` for BE).
//  2. Byte stores: N in {2, 4, 8} consecutive `OpStore` of `uint8(v >> shift)`
//     to `OpSliceElemAddr(s, base+0..base+(N-1))` with LE or BE shifts
//     -> single N-byte `OpStore` (+ `llvm.bswap` for BE).
func combineByteLoadsStoresInPlace(l *opsLowerer, optLevel backend.OptLevel) {
	if l == nil || l.unit == nil || l.unit.Target == nil || optLevel < backend.OptO2 {
		return
	}
	arch := l.unit.Target.GOARCH
	if arch != "arm64" && arch != "amd64" {
		return
	}
	for i, fn := range l.unit.Funcs {
		if fn == nil || len(fn.Blocks) == 0 || len(fn.Values) == 0 {
			continue
		}
		decl := l.findDecl(fn.Name)
		if decl != nil && (decl.AvailableExternally || decl.IsCoroResume || decl.HugeInit || decl.GiantSingleBB || decl.GiantSetjmp) {
			continue
		}
		if nf, changed := combineByteLoadsStoresFunc(l, fn, decl); changed && nf != nil {
			l.unit.Funcs[i] = nf
		}
	}
}

type byteLoadPlan struct {
	rootVid     mir.ValueID
	resTid      hir.TypeID
	size        int // 2, 4, or 8
	isBE        bool
	sliceVal    mir.ValueID
	baseVal     mir.ValueID // mir.NoValue if pure constant offset
	minOff      int64
	allInBounds bool
	nodes       []mir.ValueID // all ops strictly internal to this combined tree
}

type byteStorePlan struct {
	lastStore   mir.ValueID
	skipStores  []mir.ValueID
	size        int // 2, 4, or 8
	isBE        bool
	sliceVal    mir.ValueID
	baseVal     mir.ValueID
	minOff      int64
	srcVal      mir.ValueID
	wideTid     hir.TypeID
	allInBounds bool
	nodes       []mir.ValueID // helper ops (OpSliceElemAddr/OpShr/OpConvert) used only by this group
}

func isByteSliceTid(l *opsLowerer, tid hir.TypeID) bool {
	td := l.typeDesc(tid)
	if td == nil || td.Kind != hir.TypeSlice {
		return false
	}
	etd := l.typeDesc(td.Elem)
	return etd != nil && etd.Kind == hir.TypeUint8
}

func wideUintWidth(l *opsLowerer, tid hir.TypeID) (int, bool) {
	td := l.typeDesc(tid)
	if td == nil {
		return 0, false
	}
	switch td.Kind {
	case hir.TypeUint16:
		return 2, true
	case hir.TypeUint32:
		return 4, true
	case hir.TypeUint64:
		return 8, true
	}
	return 0, false
}

func intBitWidth(l *opsLowerer, tid hir.TypeID) (int, bool) {
	td := l.typeDesc(tid)
	if td == nil {
		return 0, false
	}
	switch td.Kind {
	case hir.TypeInt8, hir.TypeUint8:
		return 8, true
	case hir.TypeInt16, hir.TypeUint16:
		return 16, true
	case hir.TypeInt32, hir.TypeUint32:
		return 32, true
	case hir.TypeInt64, hir.TypeUint64:
		return 64, true
	case hir.TypeInt, hir.TypeUint, hir.TypeUintptr:
		return int(l.ti.wordSize * 8), true
	}
	return 0, false
}

func decomposeByteIdx(fn *mir.Func, idxVid mir.ValueID) (base mir.ValueID, off int64) {
	if int(idxVid) >= len(fn.Values) {
		return idxVid, 0
	}
	v := &fn.Values[idxVid]
	if v.Op == mir.OpConstInt {
		return mir.NoValue, v.AuxInt
	}
	if v.Op == mir.OpAdd {
		args := fn.ValueArgs(idxVid)
		if len(args) == 2 {
			a0, a1 := args[0], args[1]
			if int(a1) < len(fn.Values) && fn.Values[a1].Op == mir.OpConstInt {
				return a0, fn.Values[a1].AuxInt
			}
			if int(a0) < len(fn.Values) && fn.Values[a0].Op == mir.OpConstInt {
				return a1, fn.Values[a0].AuxInt
			}
		}
	}
	return idxVid, 0
}

type byteLeaf struct {
	loadVid  mir.ValueID
	addrVid  mir.ValueID // mir.NoValue if OpSliceIndex
	sliceVal mir.ValueID
	baseVal  mir.ValueID
	off      int64
	shift    int64
	inBounds bool
	pos      int
	internal []mir.ValueID
}

func combineByteLoadsStoresFunc(l *opsLowerer, fn *mir.Func, decl *backend.FuncDecl) (*mir.Func, bool) {
	// Quick pre-scan: only proceed if the function has OpBitOr or OpStore on bytes.
	hasCand := false
	for i := range fn.Values {
		op := fn.Values[i].Op
		if op == mir.OpBitOr || op == mir.OpStore {
			hasCand = true
			break
		}
	}
	if !hasCand {
		return fn, false
	}

	nv := len(fn.Values)
	valPos := make([]int, nv)
	valBlk := make([]int, nv)
	for i := range valPos {
		valPos[i] = -1
		valBlk[i] = -1
	}
	for bi := range fn.Blocks {
		for pos, vid := range fn.Blocks[bi].Values {
			if int(vid) < nv {
				valPos[vid] = pos
				valBlk[vid] = bi
			}
		}
	}

	// Count data uses of each ValueID across the function (to safely drop dead combined leaves).
	useCount := make([]int, nv)
	parentBitOr := make([]bool, nv)
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for j := 0; j < nData; j++ {
				a := args[j]
				if int(a) < nv {
					useCount[a]++
					if v.Op == mir.OpBitOr && valBlk[a] == bi && fn.Values[a].Type == v.Type {
						parentBitOr[a] = true
					}
				}
			}
		}
		if (b.Term == mir.TermBranch || b.Term == mir.TermSwitch) && b.Cond != mir.NoValue && int(b.Cond) < nv {
			useCount[b.Cond]++
		} else if b.Term == mir.TermReturn && b.RetVal != mir.NoValue && int(b.RetVal) < nv {
			useCount[b.RetVal]++
		}
	}

	loadPlans := make(map[mir.ValueID]*byteLoadPlan)
	storePlans := make(map[mir.ValueID]*byteStorePlan)
	skipStoreSet := make(map[mir.ValueID]bool)
	skipDeadSet := make(map[mir.ValueID]bool)

	// Match byte-load combining trees per block.
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		for rootPos, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op != mir.OpBitOr || parentBitOr[vid] {
				continue
			}
			width, ok := wideUintWidth(l, v.Type)
			if !ok {
				continue
			}
			plan := matchByteLoadTree(l, fn, bi, rootPos, vid, width, valBlk, valPos)
			if plan == nil {
				continue
			}
			loadPlans[vid] = plan
			// Mark internal nodes dead if all their uses are inside this combined tree.
			inTree := make(map[mir.ValueID]int, len(plan.nodes)+1)
			inTree[vid] = 1 // root itself is replaced
			for _, nid := range plan.nodes {
				inTree[nid] = 0
			}
			for _, nid := range append(plan.nodes, vid) {
				nvVal := &fn.Values[nid]
				nargs := fn.ValueArgs(nid)
				nd := len(nargs)
				if nvVal.Op.RequiresMem() && nd > 0 {
					nd--
				}
				for j := 0; j < nd; j++ {
					if _, exists := inTree[nargs[j]]; exists {
						inTree[nargs[j]]++
					}
				}
			}
			for _, nid := range plan.nodes {
				if inTree[nid] == useCount[nid] {
					skipDeadSet[nid] = true
				}
			}
		}
	}

	// Match consecutive byte-store runs per block.
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		matchByteStoreRuns(l, fn, bi, b, valBlk, useCount, storePlans, skipStoreSet, skipDeadSet)
	}

	if len(loadPlans) == 0 && len(storePlans) == 0 {
		return fn, false
	}

	rw := newFuncRewriter(l, fn, decl, false)
	emitWideAddr := func(sliceV, baseV mir.ValueID, minOff int64, size int, allInBounds bool) mir.ValueID {
		if !allInBounds {
			// Preserve exact Go panic semantics for both upper bound and (if non-const or <0) lower bound.
			hiOff := minOff + int64(size-1)
			var hiIdx mir.ValueID
			if baseV == mir.NoValue {
				hiIdx = rw.emitConstInt(l.tidInt, hiOff)
			} else if hiOff == 0 {
				hiIdx = baseV
			} else {
				hiIdx = rw.emit(mir.OpAdd, l.tidInt, 0, "", 0, baseV, rw.emitConstInt(l.tidInt, hiOff))
			}
			_ = rw.emit(mir.OpSliceElemAddr, l.tidU8, 0, "", 0, sliceV, hiIdx)
		}
		if baseV == mir.NoValue && minOff == 0 {
			return rw.emitFieldExtract(sliceV, 0, l.tidUnsafePtr)
		}
		var loIdx mir.ValueID
		if baseV == mir.NoValue {
			loIdx = rw.emitConstInt(l.tidInt, minOff)
		} else if minOff == 0 {
			loIdx = baseV
		} else {
			loIdx = rw.emit(mir.OpAdd, l.tidInt, 0, "", 0, baseV, rw.emitConstInt(l.tidInt, minOff))
		}
		var flags mir.ValueFlags
		if allInBounds || (baseV == mir.NoValue && minOff >= 0) {
			flags = mir.FlagInBounds
		}
		return rw.emit(mir.OpSliceElemAddr, l.tidU8, 0, "", flags, sliceV, loIdx)
	}

	order := rw.rpoOrder()
	for _, bi := range order {
		ob := &fn.Blocks[bi]
		rw.origBlk = bi
		rw.curBlk = rw.blockEntry[bi]
		rw.curMem = rw.newV0

		for _, vid := range ob.Values {
			v := &fn.Values[vid]
			rw.curLine = v.Line
			origArgs := fn.ValueArgs(vid)
			if v.Op.RequiresMem() && len(origArgs) > 0 {
				rw.curMem = rw.memArg(origArgs[len(origArgs)-1])
			}

			if skipStoreSet[vid] {
				rw.memMap[vid] = rw.curMem
				continue
			}
			if skipDeadSet[vid] {
				if v.Op.ProducesMem() || (v.Flags&mir.FlagIsMem) != 0 {
					rw.memMap[vid] = rw.curMem
				}
				continue
			}

			if lp := loadPlans[vid]; lp != nil {
				sVal := rw.dataArg(lp.sliceVal)
				bVal := mir.NoValue
				if lp.baseVal != mir.NoValue {
					bVal = rw.dataArg(lp.baseVal)
				}
				ptr := emitWideAddr(sVal, bVal, lp.minOff, lp.size, lp.allInBounds)
				ld := rw.emit(mir.OpLoad, lp.resTid, 0, "", 0, ptr, rw.curMem)
				if lp.isBE {
					bs := rw.emit(mir.OpIntrinsic, lp.resTid, -1, "llvm.bswap", 0, ld, rw.curMem)
					rw.curMem = bs
					rw.valMap[vid] = bs
				} else {
					rw.valMap[vid] = ld
				}
				continue
			}

			if sp := storePlans[vid]; sp != nil {
				sVal := rw.dataArg(sp.sliceVal)
				bVal := mir.NoValue
				if sp.baseVal != mir.NoValue {
					bVal = rw.dataArg(sp.baseVal)
				}
				ptr := emitWideAddr(sVal, bVal, sp.minOff, sp.size, sp.allInBounds)
				sv := rw.dataArg(sp.srcVal)
				if rw.fn.Values[sv].Type != sp.wideTid {
					sv = rw.emit(mir.OpConvert, sp.wideTid, 0, "", 0, sv)
				}
				if sp.isBE {
					bs := rw.emit(mir.OpIntrinsic, sp.wideTid, -1, "llvm.bswap", 0, sv, rw.curMem)
					rw.curMem = bs
					sv = bs
				}
				st := rw.emit(mir.OpStore, l.tidVoid, 0, "", mir.FlagIsMem, ptr, sv, rw.curMem)
				rw.curMem = st
				rw.memMap[vid] = st
				continue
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
			default:
				rw.copyOp(vid, v, origArgs)
			}
		}
	}
	return rw.finalize(), true
}

func matchByteLoadTree(l *opsLowerer, fn *mir.Func, bi, rootPos int, rootVid mir.ValueID, width int, valBlk, valPos []int) *byteLoadPlan {
	var leaves []byteLeaf
	var orNodes []mir.ValueID

	var collect func(vid mir.ValueID) bool
	collect = func(vid mir.ValueID) bool {
		if len(leaves) > width || int(vid) >= len(fn.Values) || valBlk[vid] != bi {
			return false
		}
		v := &fn.Values[vid]
		if v.Op == mir.OpBitOr && v.Type == fn.Values[rootVid].Type {
			if vid != rootVid {
				orNodes = append(orNodes, vid)
			}
			args := fn.ValueArgs(vid)
			if len(args) != 2 {
				return false
			}
			return collect(args[0]) && collect(args[1])
		}
		// Leaf: OpShl(OpConvert(byteLoad), ConstInt(shift)) OR OpConvert(byteLoad) (shift=0)
		var shift int64
		cur := vid
		var internal []mir.ValueID
		if v.Op == mir.OpShl {
			args := fn.ValueArgs(vid)
			if len(args) != 2 || int(args[1]) >= len(fn.Values) || fn.Values[args[1]].Op != mir.OpConstInt {
				return false
			}
			shift = fn.Values[args[1]].AuxInt
			if shift < 0 || shift >= int64(width*8) || (shift&7) != 0 {
				return false
			}
			internal = append(internal, vid)
			cur = args[0]
			if int(cur) >= len(fn.Values) || valBlk[cur] != bi {
				return false
			}
		}
		cv := &fn.Values[cur]
		if cv.Op != mir.OpConvert {
			return false
		}
		cargs := fn.ValueArgs(cur)
		if len(cargs) != 1 || int(cargs[0]) >= len(fn.Values) {
			return false
		}
		internal = append(internal, cur)
		ldVid := cargs[0]
		if valBlk[ldVid] != bi {
			return false
		}
		ldv := &fn.Values[ldVid]
		ldTd := l.typeDesc(ldv.Type)
		if ldTd == nil || ldTd.Kind != hir.TypeUint8 {
			return false
		}
		var sliceVal, idxVal, addrVid mir.ValueID
		var inBounds bool
		addrVid = mir.NoValue
		if ldv.Op == mir.OpSliceIndex {
			largs := fn.ValueArgs(ldVid)
			if len(largs) < 2 {
				return false
			}
			sliceVal, idxVal = largs[0], largs[1]
			inBounds = (ldv.Flags & mir.FlagInBounds) != 0
			internal = append(internal, ldVid)
		} else if ldv.Op == mir.OpLoad {
			largs := fn.ValueArgs(ldVid)
			if len(largs) < 1 || int(largs[0]) >= len(fn.Values) {
				return false
			}
			av := largs[0]
			if valBlk[av] != bi || fn.Values[av].Op != mir.OpSliceElemAddr {
				return false
			}
			aargs := fn.ValueArgs(av)
			if len(aargs) < 2 {
				return false
			}
			sliceVal, idxVal = aargs[0], aargs[1]
			addrVid = av
			inBounds = (fn.Values[av].Flags & mir.FlagInBounds) != 0
			internal = append(internal, ldVid, av)
		} else {
			return false
		}
		if int(sliceVal) >= len(fn.Values) || !isByteSliceTid(l, fn.Values[sliceVal].Type) {
			return false
		}
		baseVal, off := decomposeByteIdx(fn, idxVal)
		leaves = append(leaves, byteLeaf{
			loadVid:  ldVid,
			addrVid:  addrVid,
			sliceVal: sliceVal,
			baseVal:  baseVal,
			off:      off,
			shift:    shift,
			inBounds: inBounds,
			pos:      valPos[ldVid],
			internal: internal,
		})
		return len(leaves) <= width
	}

	if !collect(rootVid) || len(leaves) != width {
		return nil
	}

	sliceVal := leaves[0].sliceVal
	baseVal := leaves[0].baseVal
	minOff := leaves[0].off
	minPos := leaves[0].pos
	allInBounds := true
	for i := range leaves {
		lf := &leaves[i]
		if lf.sliceVal != sliceVal || lf.baseVal != baseVal {
			return nil
		}
		if lf.off < minOff {
			minOff = lf.off
		}
		if lf.pos < minPos {
			minPos = lf.pos
		}
		if !lf.inBounds {
			allInBounds = false
		}
	}

	// Verify no memory-modifying instruction intervenes between earliest byte load and root.
	bVals := fn.Blocks[bi].Values
	if minPos < 0 || rootPos >= len(bVals) || minPos > rootPos {
		return nil
	}
	for p := minPos; p < rootPos; p++ {
		ov := &fn.Values[bVals[p]]
		if ov.Op.ProducesMem() {
			return nil
		}
	}

	// Verify offsets are exact permutation of [minOff, minOff+width-1] and match LE or BE shifts.
	var seen [8]bool
	isLE := true
	isBE := true
	for i := range leaves {
		d := leaves[i].off - minOff
		if d < 0 || d >= int64(width) || seen[d] {
			return nil
		}
		seen[d] = true
		if leaves[i].shift != d*8 {
			isLE = false
		}
		if leaves[i].shift != int64(width-1-int(d))*8 {
			isBE = false
		}
	}
	if !isLE && !isBE {
		return nil
	}

	nodes := make([]mir.ValueID, 0, len(orNodes)+width*4)
	nodes = append(nodes, orNodes...)
	for i := range leaves {
		nodes = append(nodes, leaves[i].internal...)
	}
	return &byteLoadPlan{
		rootVid:     rootVid,
		resTid:      fn.Values[rootVid].Type,
		size:        width,
		isBE:        isBE,
		sliceVal:    sliceVal,
		baseVal:     baseVal,
		minOff:      minOff,
		allInBounds: allInBounds,
		nodes:       nodes,
	}
}

type byteStoreItem struct {
	storeVid mir.ValueID
	addrVid  mir.ValueID
	sliceVal mir.ValueID
	baseVal  mir.ValueID
	off      int64
	srcVal   mir.ValueID
	shift    int64
	inBounds bool
	helpers  []mir.ValueID
}

func matchSingleByteStore(l *opsLowerer, fn *mir.Func, bi int, vid mir.ValueID, valBlk []int) (byteStoreItem, bool) {
	v := &fn.Values[vid]
	if v.Op != mir.OpStore {
		return byteStoreItem{}, false
	}
	args := fn.ValueArgs(vid)
	if len(args) < 2 {
		return byteStoreItem{}, false
	}
	addrVid, valVid := args[0], args[1]
	if int(addrVid) >= len(fn.Values) || int(valVid) >= len(fn.Values) {
		return byteStoreItem{}, false
	}
	av := &fn.Values[addrVid]
	if av.Op != mir.OpSliceElemAddr {
		return byteStoreItem{}, false
	}
	aargs := fn.ValueArgs(addrVid)
	if len(aargs) < 2 || int(aargs[0]) >= len(fn.Values) || !isByteSliceTid(l, fn.Values[aargs[0]].Type) {
		return byteStoreItem{}, false
	}
	vv := &fn.Values[valVid]
	vtd := l.typeDesc(vv.Type)
	if vtd == nil || vtd.Kind != hir.TypeUint8 || vv.Op != mir.OpConvert {
		return byteStoreItem{}, false
	}
	cargs := fn.ValueArgs(valVid)
	if len(cargs) != 1 || int(cargs[0]) >= len(fn.Values) {
		return byteStoreItem{}, false
	}
	var helpers []mir.ValueID
	if valBlk[addrVid] == bi {
		helpers = append(helpers, addrVid)
	}
	if valBlk[valVid] == bi {
		helpers = append(helpers, valVid)
	}
	srcVid := cargs[0]
	var shift int64
	if fn.Values[srcVid].Op == mir.OpShr {
		sargs := fn.ValueArgs(srcVid)
		if len(sargs) != 2 || int(sargs[1]) >= len(fn.Values) || fn.Values[sargs[1]].Op != mir.OpConstInt {
			return byteStoreItem{}, false
		}
		shift = fn.Values[sargs[1]].AuxInt
		if shift < 0 || shift >= 64 || (shift&7) != 0 {
			return byteStoreItem{}, false
		}
		if valBlk[srcVid] == bi {
			helpers = append(helpers, srcVid)
		}
		srcVid = sargs[0]
	}
	if int(srcVid) >= len(fn.Values) {
		return byteStoreItem{}, false
	}
	if bw, ok := intBitWidth(l, fn.Values[srcVid].Type); !ok || bw < 16 {
		return byteStoreItem{}, false
	}
	baseVal, off := decomposeByteIdx(fn, aargs[1])
	return byteStoreItem{
		storeVid: vid,
		addrVid:  addrVid,
		sliceVal: aargs[0],
		baseVal:  baseVal,
		off:      off,
		srcVal:   srcVid,
		shift:    shift,
		inBounds: (av.Flags & mir.FlagInBounds) != 0,
		helpers:  helpers,
	}, true
}

func matchByteStoreRuns(
	l *opsLowerer,
	fn *mir.Func,
	bi int,
	b *mir.Block,
	valBlk []int,
	useCount []int,
	storePlans map[mir.ValueID]*byteStorePlan,
	skipStoreSet map[mir.ValueID]bool,
	skipDeadSet map[mir.ValueID]bool,
) {
	var run []byteStoreItem

	flushRun := func() {
		if len(run) < 2 {
			run = run[:0]
			return
		}
		// Try largest valid power-of-2 prefix/window (8, 4, 2) greedily.
		for start := 0; start < len(run); {
			matched := false
			for _, width := range []int{8, 4, 2} {
				if start+width > len(run) {
					continue
				}
				seg := run[start : start+width]
				if plan := validateByteStoreGroup(l, fn, seg, width); plan != nil {
					storePlans[plan.lastStore] = plan
					for _, ss := range plan.skipStores {
						skipStoreSet[ss] = true
					}
					// Only skip helper ops whose uses are strictly confined to this store group.
					inGrp := make(map[mir.ValueID]int, len(plan.nodes)+width)
					for _, nid := range plan.nodes {
						inGrp[nid] = 0
					}
					for _, st := range seg {
						sargs := fn.ValueArgs(st.storeVid)
						if len(sargs) >= 2 {
							if _, ok := inGrp[sargs[0]]; ok {
								inGrp[sargs[0]]++
							}
							if _, ok := inGrp[sargs[1]]; ok {
								inGrp[sargs[1]]++
							}
						}
					}
					for _, nid := range plan.nodes {
						nvVal := &fn.Values[nid]
						nargs := fn.ValueArgs(nid)
						nd := len(nargs)
						if nvVal.Op.RequiresMem() && nd > 0 {
							nd--
						}
						for j := 0; j < nd; j++ {
							if _, ok := inGrp[nargs[j]]; ok {
								inGrp[nargs[j]]++
							}
						}
					}
					for _, nid := range plan.nodes {
						if inGrp[nid] == useCount[nid] {
							skipDeadSet[nid] = true
						}
					}
					start += width
					matched = true
					break
				}
			}
			if !matched {
				start++
			}
		}
		run = run[:0]
	}

	for _, vid := range b.Values {
		v := &fn.Values[vid]
		if v.Op == mir.OpStore {
			if item, ok := matchSingleByteStore(l, fn, bi, vid, valBlk); ok {
				if len(run) > 0 && (run[0].sliceVal != item.sliceVal || run[0].baseVal != item.baseVal || run[0].srcVal != item.srcVal) {
					flushRun()
				}
				run = append(run, item)
				continue
			}
			flushRun()
			continue
		}
		// Any memory-reading/writing or side-effecting op breaks a contiguous store run,
		// EXCEPT pure address/arithmetic/convert helpers computing store operands.
		if v.Op.RequiresMem() || v.Op.ProducesMem() || v.Op == mir.OpPanic || v.Op == mir.OpNilCheck {
			flushRun()
		}
	}
	flushRun()
}

func validateByteStoreGroup(l *opsLowerer, fn *mir.Func, seg []byteStoreItem, width int) *byteStorePlan {
	bw, ok := intBitWidth(l, fn.Values[seg[0].srcVal].Type)
	if !ok || bw < width*8 {
		return nil
	}
	minOff := seg[0].off
	allInBounds := true
	for i := range seg {
		if seg[i].off < minOff {
			minOff = seg[i].off
		}
		if !seg[i].inBounds {
			allInBounds = false
		}
	}
	var seen [8]bool
	isLE := true
	isBE := true
	for i := range seg {
		d := seg[i].off - minOff
		if d < 0 || d >= int64(width) || seen[d] {
			return nil
		}
		seen[d] = true
		if seg[i].shift != d*8 {
			isLE = false
		}
		if seg[i].shift != int64(width-1-int(d))*8 {
			isBE = false
		}
	}
	if !isLE && !isBE {
		return nil
	}
	var wideTid hir.TypeID
	switch width {
	case 2:
		wideTid = l.tidU16
	case 4:
		wideTid = l.tidU32
	case 8:
		wideTid = l.tidU64
	default:
		return nil
	}
	skipStores := make([]mir.ValueID, 0, width-1)
	nodes := make([]mir.ValueID, 0, width*3)
	for i := 0; i < width; i++ {
		if i < width-1 {
			skipStores = append(skipStores, seg[i].storeVid)
		}
		nodes = append(nodes, seg[i].helpers...)
	}
	return &byteStorePlan{
		lastStore:   seg[width-1].storeVid,
		skipStores:  skipStores,
		size:        width,
		isBE:        isBE,
		sliceVal:    seg[0].sliceVal,
		baseVal:     seg[0].baseVal,
		minOff:      minOff,
		srcVal:      seg[0].srcVal,
		wideTid:     wideTid,
		allInBounds: allInBounds,
		nodes:       nodes,
	}
}
