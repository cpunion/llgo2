package lower

import (
	"math/bits"
	"sort"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func newGCShadowPlan(l *opsLowerer, orig *mir.Func, decl *backend.FuncDecl, rangeRootTid hir.TypeID, ptrPathsCache map[hir.TypeID][][]int64, spSum *unitSafepointSummary) *gcShadowPlan {
	var ehUnwindBlk uint32
	if decl != nil {
		ehUnwindBlk = decl.EHUnwindBlock
	}
	nVals := len(orig.Values)
	nBlks := len(orig.Blocks)
	blkOf := make([]int, nVals)
	posOf := make([]int, nVals)
	for i := 0; i < nVals; i++ {
		blkOf[i] = -1
		posOf[i] = -1
	}

	// Determine where in block 0 all leading OpAlloc / OpParam values end, and locate
	// `$coro` param 0 (`.tls`) if present.
	pushAfterIdx := 0
	b0 := &orig.Blocks[0]
	for idx, vid := range b0.Values {
		op := orig.Values[vid].Op
		if op == mir.OpInitMem || op == mir.OpParam || op == mir.OpAlloc {
			pushAfterIdx = idx + 1
			continue
		}
		break
	}
	inProlog := make(map[mir.ValueID]bool, pushAfterIdx)
	for _, vid := range b0.Values[:pushAfterIdx] {
		inProlog[vid] = true
	}

	var coroTlsOrigVid mir.ValueID = mir.NoValue
	isCoroFn := (orig.IsCoro || (decl != nil && decl.IsCoro)) && !l.ti.isWasm
	if isCoroFn {
		for _, vid := range b0.Values[:pushAfterIdx] {
			v := &orig.Values[vid]
			if v.Op == mir.OpParam && v.AuxInt == 0 && l.isPtrKind(v.Type) {
				coroTlsOrigVid = vid
				break
			}
		}
	}

	return &gcShadowPlan{
		l:              l,
		orig:           orig,
		decl:           decl,
		rangeRootTid:   rangeRootTid,
		ptrPathsCache:  ptrPathsCache,
		spSum:          spSum,
		ehUnwindBlk:    ehUnwindBlk,
		hasEH:          ehUnwindBlk != 0,
		nVals:          nVals,
		nBlks:          nBlks,
		blkOf:          blkOf,
		posOf:          posOf,
		pushAfterIdx:   pushAfterIdx,
		inProlog:       inProlog,
		coroTlsOrigVid: coroTlsOrigVid,
		b0HasPred:      len(orig.Blocks[0].Preds) > 0,
	}
}

// Stage 1: Identify safepoints, setjmp presence, and block/position maps.
func (p *gcShadowPlan) analyzeSafepoints() bool {
	p.isSafepoint = make([]bool, p.nVals)
	for bi := 0; bi < p.nBlks; bi++ {
		for pos, vid := range p.orig.Blocks[bi].Values {
			p.blkOf[vid] = bi
			p.posOf[vid] = pos
			v := &p.orig.Values[vid]
			if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && isSetjmpSym(v.AuxSym) {
				p.callsSetjmp = true
			}
			if p.spSum.isSafepointOp(v, p.hasEH) {
				p.hasSafepoint = true
				p.isSafepoint[vid] = true
				p.safepoints = append(p.safepoints, vid)
			}
		}
	}
	return p.hasSafepoint || p.hasEH
}

// Stage 1b: Analyze non-escaping local OpAlloc slots (especially unpromoted
// parameter copy allocas `alloc; store(a, param); load(a)` produced before
// backend mem2reg). Forwarding loads through entry single-store allocas and
// identifying immutable non-GC/caller-borrowed allocas avoids bogus shadow
// frames and redundant TLS lookups in wrappers like sync.(*Mutex).Unlock.
func (p *gcShadowPlan) analyzeNonGCAllocs() {
	p.nonGCAlloc = make(map[mir.ValueID]bool)
	p.singleStoreSrc = make(map[mir.ValueID]mir.ValueID)
	p.singleFieldStoreSrc = make(map[fieldStoreKey]mir.ValueID)
	p.fieldInitZeroAllocs = make(map[mir.ValueID]bool)
	if !p.hasSafepoint || p.callsSetjmp {
		return
	}
	type allocStoreSite struct {
		bi  int
		pos int
		src mir.ValueID
	}
	type fieldStoreSite struct {
		bi  int
		pos int
		fi  int64
		src mir.ValueID
	}
	type loadSite struct {
		bi  int
		pos int
	}
	type fieldAddrRef struct {
		alloc mir.ValueID
		fi    int64
	}
	isCandAlloc := make(map[mir.ValueID]bool)
	isStructCand := make(map[mir.ValueID]int) // alloc -> num struct fields
	escapedAlloc := make(map[mir.ValueID]bool)
	allocStores := make(map[mir.ValueID][]allocStoreSite)
	fieldStores := make(map[mir.ValueID][]fieldStoreSite)
	allocLoads := make(map[mir.ValueID][]loadSite)
	fieldAddrOf := make(map[mir.ValueID]fieldAddrRef)

	for bi := 0; bi < p.nBlks; bi++ {
		for _, vid := range p.orig.Blocks[bi].Values {
			v := &p.orig.Values[vid]
			if v.Op != mir.OpAlloc || (v.Flags&mir.FlagNoGCRoot) != 0 {
				continue
			}
			if v.AuxSym == ".eh.catch" || v.AuxSym == ".panic.frame" ||
				v.AuxSym == ".coro.ret" || v.AuxSym == ".gc.frame" {
				continue
			}
			// Guard against giant pointer-bearing arrays/structs skipped by collectSSAPtrPaths.
			pd, _ := p.l.typeGC(v.Type)
			if pd > 0 && len(collectSSAPtrPaths(p.l, v.Type, p.ptrPathsCache)) == 0 {
				continue
			}
			isCandAlloc[vid] = true
			if td := p.l.typeDesc(v.Type); td != nil && td.Kind == hir.TypeStruct && len(td.Fields) > 0 {
				isStructCand[vid] = len(td.Fields)
			}
		}
	}
	if len(isCandAlloc) == 0 {
		return
	}
	// Pre-pass: identify single-level OpFieldAddr(candStructAlloc, fi) values.
	for bi := 0; bi < p.nBlks; bi++ {
		for _, vid := range p.orig.Blocks[bi].Values {
			v := &p.orig.Values[vid]
			if v.Op != mir.OpFieldAddr {
				continue
			}
			args := p.orig.ValueArgs(vid)
			if len(args) < 1 {
				continue
			}
			a := args[0]
			if nFields, ok := isStructCand[a]; ok && v.AuxInt >= 0 && int(v.AuxInt) < nFields {
				fieldAddrOf[vid] = fieldAddrRef{alloc: a, fi: v.AuxInt}
			}
		}
	}
	for bi := 0; bi < p.nBlks; bi++ {
		b := &p.orig.Blocks[bi]
		if b.RetVal != mir.NoValue {
			if isCandAlloc[b.RetVal] {
				escapedAlloc[b.RetVal] = true
			}
			if fa, ok := fieldAddrOf[b.RetVal]; ok {
				escapedAlloc[fa.alloc] = true
			}
		}
		if b.Cond != mir.NoValue {
			if isCandAlloc[b.Cond] {
				escapedAlloc[b.Cond] = true
			}
			if fa, ok := fieldAddrOf[b.Cond]; ok {
				escapedAlloc[fa.alloc] = true
			}
		}
		for pos, vid := range b.Values {
			v := &p.orig.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := p.orig.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if isCandAlloc[a] && !escapedAlloc[a] {
					if v.Op == mir.OpLoad && k == 0 && (v.Flags&mir.FlagVolatile) == 0 {
						allocLoads[a] = append(allocLoads[a], loadSite{bi: bi, pos: pos})
						continue
					}
					if v.Op == mir.OpStore && k == 0 && (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 2 && args[1] != a {
						allocStores[a] = append(allocStores[a], allocStoreSite{bi: bi, pos: pos, src: args[1]})
						continue
					}
					if v.Op == mir.OpFieldAddr && k == 0 {
						if _, ok := fieldAddrOf[vid]; ok {
							continue
						}
					}
					escapedAlloc[a] = true
					continue
				}
				if fa, ok := fieldAddrOf[a]; ok && !escapedAlloc[fa.alloc] {
					if v.Op == mir.OpLoad && k == 0 && (v.Flags&mir.FlagVolatile) == 0 {
						allocLoads[fa.alloc] = append(allocLoads[fa.alloc], loadSite{bi: bi, pos: pos})
						continue
					}
					if v.Op == mir.OpStore && k == 0 && (v.Flags&mir.FlagVolatile) == 0 && len(args) >= 2 && args[1] != fa.alloc && args[1] != a {
						fieldStores[fa.alloc] = append(fieldStores[fa.alloc], fieldStoreSite{bi: bi, pos: pos, fi: fa.fi, src: args[1]})
						continue
					}
					escapedAlloc[fa.alloc] = true
				}
			}
		}
	}

	var idom []int
	getIDom := func() []int {
		if idom == nil {
			_, _, idom = computeReachableDomTree(p.orig)
		}
		return idom
	}

	for a := range isCandAlloc {
		if escapedAlloc[a] {
			continue
		}
		sts := allocStores[a]
		fsts := fieldStores[a]
		if len(sts) == 0 && len(fsts) == 0 {
			p.nonGCAlloc[a] = true
			continue
		}
		if len(fsts) == 0 {
			if !p.b0HasPred && len(sts) == 1 && sts[0].bi == 0 {
				okOrder := true
				stPos := sts[0].pos
				for _, ls := range allocLoads[a] {
					if ls.bi == 0 && ls.pos <= stPos {
						okOrder = false
						break
					}
				}
				if okOrder && p.blkOf[sts[0].src] == 0 && p.posOf[sts[0].src] < stPos {
					p.singleStoreSrc[a] = sts[0].src
				}
			}
			continue
		}
		if len(sts) > 0 {
			// Mixed whole-struct and per-field stores: stay conservative.
			continue
		}
		// Per-field initialized struct alloca (e.g. Go struct literal `T{A: ..., P: p}`):
		// Verify <= 1 store per field, all stores and loads occur in the same single
		// block `sameBlk` with every store strictly preceding every load, ZERO
		// safepoints between the first store and last load (so the alloca itself is
		// never live across a safepoint), and every stored source dominates `sameBlk`.
		seenField := make(map[int64]bool, len(fsts))
		dupField := false
		sameBlk := fsts[0].bi
		allStoresSameBlk := true
		minStorePos := fsts[0].pos
		maxStorePos := fsts[0].pos
		for _, st := range fsts {
			if seenField[st.fi] {
				dupField = true
				break
			}
			seenField[st.fi] = true
			if st.bi != sameBlk {
				allStoresSameBlk = false
			}
			if st.pos < minStorePos {
				minStorePos = st.pos
			}
			if st.pos > maxStorePos {
				maxStorePos = st.pos
			}
		}
		if dupField || !allStoresSameBlk {
			continue
		}
		loads := allocLoads[a]
		okFieldInit := len(loads) > 0
		maxLoadPos := -1
		for _, ls := range loads {
			if ls.bi != sameBlk || ls.pos <= maxStorePos {
				okFieldInit = false
				break
			}
			if ls.pos > maxLoadPos {
				maxLoadPos = ls.pos
			}
		}
		if okFieldInit {
			// Ensure no safepoint intervenes between the first store and last load.
			blkVals := p.orig.Blocks[sameBlk].Values
			for pos := minStorePos + 1; pos < maxLoadPos && pos < len(blkVals); pos++ {
				if p.isSafepoint[blkVals[pos]] {
					okFieldInit = false
					break
				}
			}
		}
		if okFieldInit {
			fnIDom := getIDom()
			for _, st := range fsts {
				srcBB := p.blkOf[st.src]
				if srcBB < 0 {
					okFieldInit = false
					break
				}
				if srcBB == sameBlk {
					if p.posOf[st.src] >= st.pos {
						okFieldInit = false
						break
					}
				} else if !blockDominates(fnIDom, srcBB, sameBlk) {
					okFieldInit = false
					break
				}
			}
		}
		if okFieldInit {
			for _, st := range fsts {
				p.singleFieldStoreSrc[fieldStoreKey{alloc: a, field: st.fi}] = st.src
			}
			if (p.orig.Values[a].Flags & mir.FlagNoZeroInit) == 0 {
				p.fieldInitZeroAllocs[a] = true
			}
		}
	}
	immArgs := collectImmutableRootedArgs(p.l, p.orig, p.decl)
	ctx := rootUnwrapCtx{
		nonGCAlloc:          p.nonGCAlloc,
		singleStoreSrc:      p.singleStoreSrc,
		singleFieldStoreSrc: p.singleFieldStoreSrc,
		fieldInitZeroAllocs: p.fieldInitZeroAllocs,
		immArgs:             immArgs,
	}
	// Fixpoint: mark unescaped allocas whose every stored value unwraps to non-GC / OpParam.
	valAllNonGC := func(valVid mir.ValueID) bool {
		if int(valVid) < 0 || int(valVid) >= p.nVals {
			return true
		}
		if isNonGCBaseOp(p.l, p.orig, valVid) {
			return true
		}
		vv := &p.orig.Values[valVid]
		if isAddrProducingOp(vv.Op) {
			b, _ := unwrapRoot(p.l, p.orig, valVid, nil, ctx, nil, p.posOf)
			return b == mir.NoValue
		}
		paths := collectSSAPtrPaths(p.l, vv.Type, p.ptrPathsCache)
		for _, pt := range paths {
			b, _ := unwrapRoot(p.l, p.orig, valVid, pt, ctx, nil, p.posOf)
			if b != mir.NoValue {
				return false
			}
		}
		return true
	}
	for changed := true; changed; {
		changed = false
		for a := range isCandAlloc {
			if escapedAlloc[a] || p.nonGCAlloc[a] {
				continue
			}
			sts := allocStores[a]
			fsts := fieldStores[a]
			if len(fsts) > 0 && (p.orig.Values[a].Flags&mir.FlagNoZeroInit) != 0 {
				continue
			}
			allNon := true
			for _, st := range sts {
				if !valAllNonGC(st.src) {
					allNon = false
					break
				}
			}
			if allNon {
				for _, st := range fsts {
					if !valAllNonGC(st.src) {
						allNon = false
						break
					}
				}
			}
			if allNon {
				p.nonGCAlloc[a] = true
				changed = true
			}
		}
	}
}

// Stage 2: Collect surviving pointer-bearing OpAlloc range roots (skipping
// unneeded allocas). Block-0 OpAlloc range roots appearing after pushAfterIdx
// (commonly appended by mir/builder.go for locals declared in switch/if
// branches) have no data operands, so hoist them into block 0's prologue before
// emitEntrySetup when block 0 is not a loop header. This keeps lateRangeIdx
// empty and unlocks lazyPush / scopedPushPop and compact preserve_all
// __llgo2_gc_push_r1 / __llgo2_gc_push_nz_r1 helpers.
func (p *gcShadowPlan) collectShadowRanges() {
	p.lateRangeIdx = make(map[mir.ValueID]int)
	p.hoistedB0RangeSet = make(map[mir.ValueID]bool)
	if p.hasSafepoint {
		for bi := 0; bi < p.nBlks; bi++ {
			for _, vid := range p.orig.Blocks[bi].Values {
				v := &p.orig.Values[vid]
				if v.Op != mir.OpAlloc || (v.Flags&mir.FlagNoGCRoot) != 0 {
					continue
				}
				if v.AuxSym == ".eh.catch" || v.AuxSym == ".panic.frame" ||
					v.AuxSym == ".coro.ret" || v.AuxSym == ".gc.frame" {
					continue
				}
				if p.nonGCAlloc[vid] {
					continue
				}
				if _, isSingle := p.singleStoreSrc[vid]; isSingle {
					continue
				}
				if p.fieldInitZeroAllocs[vid] {
					continue
				}
				pd, bm := p.l.typeGC(v.Type)
				if pd <= 0 {
					continue
				}
				if !p.callsSetjmp && !isAllocaNeededForGC(p.orig, vid, p.isSafepoint, p.blkOf, p.posOf) {
					continue
				}
				isLate := bi != 0 || (p.b0HasPred && !p.inProlog[vid])
				if bi == 0 && !p.b0HasPred && !p.inProlog[vid] {
					p.hoistedB0Ranges = append(p.hoistedB0Ranges, vid)
					p.hoistedB0RangeSet[vid] = true
				}
				if isLate {
					p.lateRangeIdx[vid] = len(p.ranges)
				}
				p.ranges = append(p.ranges, shadowRangeRoot{
					allocOrigVid: vid,
					ptrData:      pd,
					bitmap:       bm,
					late:         isLate,
				})
			}
		}
	}
	p.rangeAllocSet = make(map[mir.ValueID]bool, len(p.ranges))
	for _, rr := range p.ranges {
		p.rangeAllocSet[rr.allocOrigVid] = true
	}
}

// Stage 3: Collect canonical unwrapped SSA roots (excluding non-GC and
// caller-rooted OpParams).
func (p *gcShadowPlan) collectCanonicalRoots() {
	_, _, fnIDom := computeReachableDomTree(p.orig)
	rootMap := make(map[rootKey]int, 32)
	p.defRoots = make([][]int, p.nVals)
	p.useRoots = make([][]int, p.nVals)
	p.phiPredUses = make([][]int, p.nBlks)
	p.termUses = make([][]int, p.nBlks)

	immArgs := collectImmutableRootedArgs(p.l, p.orig, p.decl)
	ctx := rootUnwrapCtx{
		nonGCAlloc:          p.nonGCAlloc,
		singleStoreSrc:      p.singleStoreSrc,
		singleFieldStoreSrc: p.singleFieldStoreSrc,
		fieldInitZeroAllocs: p.fieldInitZeroAllocs,
		immArgs:             immArgs,
	}
	getOrAddRoot := func(vid mir.ValueID, path []int64) int {
		baseVid, basePath := unwrapRoot(p.l, p.orig, vid, path, ctx, fnIDom, p.posOf)
		if baseVid == mir.NoValue {
			return -1
		}
		k := rootKey{vid: baseVid, path: formatFieldPath(basePath)}
		if id, ok := rootMap[k]; ok {
			return id
		}
		id := len(p.roots)
		pCopy := append([]int64(nil), basePath...)
		p.roots = append(p.roots, rootInfo{vid: baseVid, path: pCopy})
		rootMap[k] = id
		p.defRoots[baseVid] = append(p.defRoots[baseVid], id)
		return id
	}

	addUnique := func(dst *[]int, id int) {
		for _, x := range *dst {
			if x == id {
				return
			}
		}
		*dst = append(*dst, id)
	}

	collectValueRoots := func(vid mir.ValueID, dst *[]int) {
		if int(vid) < 0 || int(vid) >= p.nVals {
			return
		}
		v := &p.orig.Values[vid]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
			return
		}
		if isNonGCBaseOp(p.l, p.orig, vid) {
			return
		}
		if isAddrProducingOp(v.Op) {
			if id := getOrAddRoot(vid, nil); id >= 0 {
				addUnique(dst, id)
			}
			return
		}
		paths := collectSSAPtrPaths(p.l, v.Type, p.ptrPathsCache)
		for _, pt := range paths {
			if id := getOrAddRoot(vid, pt); id >= 0 {
				addUnique(dst, id)
			}
		}
	}

	if !p.hasSafepoint {
		return
	}
	for bi := 0; bi < p.nBlks; bi++ {
		b := &p.orig.Blocks[bi]
		for _, vid := range b.Values {
			v := &p.orig.Values[vid]
			args := p.orig.ValueArgs(vid)
			if v.Op == mir.OpPhi {
				if (v.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				for pi, pred := range b.Preds {
					if pi < len(args) && int(pred) < p.nBlks {
						collectValueRoots(args[pi], &p.phiPredUses[pred])
					}
				}
				continue
			}
			// Pointer -> uintptr conversion does not keep object alive per Go spec.
			if v.Op == mir.OpConvert && !p.l.isPtrKind(v.Type) && len(collectSSAPtrPaths(p.l, v.Type, p.ptrPathsCache)) == 0 {
				continue
			}
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				// OpCallIndirect args[0] is the target function code pointer
				// (loaded from static rodata itab/vtable), never a GC heap pointer.
				// OpCallClosure args[0] IS the heap closure env pointer and stays rooted.
				if v.Op == mir.OpCallIndirect && k == 0 {
					continue
				}
				collectValueRoots(args[k], &p.useRoots[vid])
			}
		}
		if b.Cond != mir.NoValue {
			collectValueRoots(b.Cond, &p.termUses[bi])
		}
		if b.RetVal != mir.NoValue {
			collectValueRoots(b.RetVal, &p.termUses[bi])
		}
	}
}

// Stage 4: Backward liveness fixpoint over canonical roots (flat uint64 bitsets).
func (p *gcShadowPlan) computeRootLiveness() {
	numRoots := len(p.roots)
	words := (numRoots + 63) / 64
	p.activeRootMask = make([]uint64, words)
	p.liveAtSP = make(map[mir.ValueID][]uint64, len(p.safepoints))
	p.liveAfterDef = make(map[mir.ValueID][]uint64, numRoots)
	p.liveAfterPhis = make([][]uint64, p.nBlks)

	if !p.hasSafepoint || numRoots == 0 {
		return
	}
	liveIn := make([]uint64, p.nBlks*words)
	liveOut := make([]uint64, p.nBlks*words)
	phiOut := make([]uint64, p.nBlks*words)
	for bi := 0; bi < p.nBlks; bi++ {
		for _, r := range p.phiPredUses[bi] {
			phiOut[bi*words+(r>>6)] |= uint64(1) << uint(r&63)
		}
	}

	cur := make([]uint64, words)
	for changed := true; changed; {
		changed = false
		for bi := p.nBlks - 1; bi >= 0; bi-- {
			b := &p.orig.Blocks[bi]
			outBase := bi * words
			outChanged := false
			for w := 0; w < words; w++ {
				nw := phiOut[outBase+w]
				for _, s := range b.Succs {
					if int(s) < p.nBlks {
						nw |= liveIn[int(s)*words+w]
					}
				}
				if nw != liveOut[outBase+w] {
					liveOut[outBase+w] = nw
					outChanged = true
				}
				cur[w] = nw
			}
			for _, r := range p.termUses[bi] {
				cur[r>>6] |= uint64(1) << uint(r&63)
			}
			for j := len(b.Values) - 1; j >= 0; j-- {
				vid := b.Values[j]
				if p.orig.Values[vid].Op == mir.OpPhi {
					for _, r := range p.defRoots[vid] {
						cur[r>>6] &^= uint64(1) << uint(r&63)
					}
					continue
				}
				for _, r := range p.defRoots[vid] {
					cur[r>>6] &^= uint64(1) << uint(r&63)
				}
				for _, r := range p.useRoots[vid] {
					cur[r>>6] |= uint64(1) << uint(r&63)
				}
			}
			inBase := bi * words
			inChanged := false
			for w := 0; w < words; w++ {
				if cur[w] != liveIn[inBase+w] {
					liveIn[inBase+w] = cur[w]
					inChanged = true
				}
			}
			if inChanged || outChanged {
				changed = true
			}
		}
	}

	// Exact backward replay: capture liveAtSP (including caller-rooted-args!)
	// and liveAfterDef / liveAfterPhis for sound interference coloring.
	for bi := 0; bi < p.nBlks; bi++ {
		b := &p.orig.Blocks[bi]
		copy(cur, liveOut[bi*words:(bi+1)*words])
		for _, r := range p.termUses[bi] {
			cur[r>>6] |= uint64(1) << uint(r&63)
		}
		for j := len(b.Values) - 1; j >= 0; j-- {
			vid := b.Values[j]
			if p.orig.Values[vid].Op == mir.OpPhi {
				continue
			}
			if len(p.defRoots[vid]) > 0 {
				snap := make([]uint64, words)
				copy(snap, cur)
				p.liveAfterDef[vid] = snap
			}
			for _, r := range p.defRoots[vid] {
				cur[r>>6] &^= uint64(1) << uint(r&63)
			}
			for _, r := range p.useRoots[vid] {
				cur[r>>6] |= uint64(1) << uint(r&63)
			}
			if p.isSafepoint[vid] {
				// Snapshot AFTER removing vid's return value and AFTER adding vid's
				// arguments -> guarantees caller roots all pointer arguments across vid!
				snap := make([]uint64, words)
				copy(snap, cur)
				p.liveAtSP[vid] = snap
				for w := 0; w < words; w++ {
					p.activeRootMask[w] |= snap[w]
				}
			}
		}
		snapPhis := make([]uint64, words)
		copy(snapPhis, cur)
		p.liveAfterPhis[bi] = snapPhis
	}
}

// Stage 5: Compact active roots & Welsh-Powell interference graph coloring into
// K slots, and compute activeSPSet / liveColorsBySP / liveExtsBySP.
func (p *gcShadowPlan) colorActiveRoots() bool {
	numRoots := len(p.roots)
	var activeRoots []int
	rootToActive := make([]int, numRoots)
	for r := 0; r < numRoots; r++ {
		if (p.activeRootMask[r>>6] & (uint64(1) << uint(r&63))) != 0 {
			rootToActive[r] = len(activeRoots)
			activeRoots = append(activeRoots, r)
		} else {
			rootToActive[r] = -1
		}
	}
	numActive := len(activeRoots)

	p.needFrame = p.hasSafepoint && (numActive > 0 || len(p.ranges) > 0)
	if !p.needFrame && !p.hasEH {
		return false
	}

	colorOfActive := make([]int, numActive)
	K := 0
	if numActive > 0 {
		aw := (numActive + 63) / 64
		adj := make([]uint64, numActive*aw)
		setEdge := func(a, b int) {
			if a == b {
				return
			}
			adj[a*aw+(b>>6)] |= uint64(1) << uint(b&63)
			adj[b*aw+(a>>6)] |= uint64(1) << uint(a&63)
		}
		var members []int
		addClique := func(bv []uint64) {
			members = members[:0]
			for w := 0; w < len(bv); w++ {
				bw := bv[w]
				for bw != 0 {
					tz := bits.TrailingZeros64(bw)
					bw &= bw - 1
					if ai := rootToActive[w*64+tz]; ai >= 0 {
						members = append(members, ai)
					}
				}
			}
			for i := 0; i < len(members); i++ {
				for j := i + 1; j < len(members); j++ {
					setEdge(members[i], members[j])
				}
			}
		}
		addStar := func(ai int, bv []uint64) {
			for w := 0; w < len(bv); w++ {
				bw := bv[w]
				for bw != 0 {
					tz := bits.TrailingZeros64(bw)
					bw &= bw - 1
					if bi := rootToActive[w*64+tz]; bi >= 0 && bi != ai {
						setEdge(ai, bi)
					}
				}
			}
		}
		for _, sp := range p.safepoints {
			if bv := p.liveAtSP[sp]; len(bv) > 0 {
				addClique(bv)
			}
		}
		for ai, r := range activeRoots {
			dv := p.roots[r].vid
			if p.orig.Values[dv].Op == mir.OpPhi {
				if bi := p.blkOf[dv]; bi >= 0 && len(p.liveAfterPhis[bi]) > 0 {
					addStar(ai, p.liveAfterPhis[bi])
				}
			} else if bv := p.liveAfterDef[dv]; len(bv) > 0 {
				addStar(ai, bv)
			}
		}

		deg := make([]int, numActive)
		orderV := make([]int, numActive)
		for i := 0; i < numActive; i++ {
			orderV[i] = i
			d := 0
			for w := 0; w < aw; w++ {
				d += bits.OnesCount64(adj[i*aw+w])
			}
			deg[i] = d
		}
		sort.Slice(orderV, func(i, j int) bool {
			if deg[orderV[i]] != deg[orderV[j]] {
				return deg[orderV[i]] > deg[orderV[j]]
			}
			return orderV[i] < orderV[j]
		})
		colored := make([]bool, numActive)
		for _, u := range orderV {
			used := make([]bool, K+1)
			for w := 0; w < aw; w++ {
				bw := adj[u*aw+w]
				for bw != 0 {
					tz := bits.TrailingZeros64(bw)
					bw &= bw - 1
					v := w*64 + tz
					if colored[v] {
						used[colorOfActive[v]] = true
					}
				}
			}
			c := 0
			for c < K && used[c] {
				c++
			}
			colorOfActive[u] = c
			colored[u] = true
			if c+1 > K {
				K = c + 1
			}
		}
	}

	p.K = K
	p.cWords = (K + 63) / 64
	p.slotsByOrig = make(map[mir.ValueID][]coloredExtract, numActive)
	for ai, r := range activeRoots {
		ri := p.roots[r]
		ce := coloredExtract{
			rootID:  r,
			origVid: ri.vid,
			path:    ri.path,
			slotIdx: colorOfActive[ai],
		}
		p.slotsByOrig[ri.vid] = append(p.slotsByOrig[ri.vid], ce)
	}

	// Build activeSPSet (safepoints with R > 0 or >= 1 live active root).
	p.activeSPSet = make(map[mir.ValueID]bool, len(p.safepoints))
	p.liveColorsBySP = make(map[mir.ValueID][]uint64, len(p.safepoints))
	p.liveExtsBySP = make(map[mir.ValueID][]coloredExtract, len(p.safepoints))
	if p.needFrame {
		for _, sp := range p.safepoints {
			bv := p.liveAtSP[sp]
			hasLive := len(p.ranges) > 0
			var lc []uint64
			var exts []coloredExtract
			if K > 0 && len(bv) > 0 {
				lc = make([]uint64, p.cWords)
				for w := 0; w < len(bv); w++ {
					bw := bv[w]
					for bw != 0 {
						tz := bits.TrailingZeros64(bw)
						bw &= bw - 1
						r := w*64 + tz
						if ai := rootToActive[r]; ai >= 0 {
							hasLive = true
							c := colorOfActive[ai]
							lc[c>>6] |= uint64(1) << uint(c&63)
							ri := p.roots[r]
							exts = append(exts, coloredExtract{
								rootID:  r,
								origVid: ri.vid,
								path:    ri.path,
								slotIdx: c,
							})
						}
					}
				}
			}
			if hasLive {
				p.activeSPSet[sp] = true
				p.liveColorsBySP[sp] = lc
				p.liveExtsBySP[sp] = exts
			}
		}
	}
	return true
}
