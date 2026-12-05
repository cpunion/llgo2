package coro

import (
	"fmt"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// FrameField describes one slot inside a stackless coroutine heap frame.
type FrameField struct {
	Name        string
	Type        hir.TypeID
	FieldIdx    int32 // Index in the generated hir.TypeStruct (pointer fields come first!)
	Offset      int64
	Size        int64
	Align       int64
	HasPointers bool
}

// FrameLayout describes the exact GC-aware layout of a lowered coroutine frame.
// All pointer-containing fields are packed contiguously at offsets [0, PtrData)
// so GoGC scans only the exact pointer prefix and skips all trailing scalar fields.
type FrameLayout struct {
	StructTypeID hir.TypeID
	PtrTypeID    hir.TypeID
	Size         int64
	Align        int64
	PtrData        int64
	PtrBitmap      []uint64 // 1 bit per pointer-sized word in [0, PtrData)
	UintptrEscapes bool
	Fields         []FrameField

	StateFieldIdx  int32 // Field index of resume state discriminator (int32)
	ResultFieldIdx int32 // Field index of return value (-1 if void)

	// Mappings from original MIR values / suspend sites to frame field indices.
	AllocSlotField map[mir.ValueID]int32 // Original OpAlloc -> frame field idx
	ParamFieldIdx  []int32               // Param i -> frame field idx
	SpillField     map[mir.ValueID]int32 // Live SSA temporary -> frame field idx
	SuspendChField map[mir.ValueID]int32 // Suspend site -> saved channel handle field idx
	SuspendValFld  map[mir.ValueID]int32 // Suspend site -> channel value buffer field idx
	SuspendOkFld   map[mir.ValueID]int32 // Suspend site -> channel comma-ok bool field idx
	SuspendChild   map[mir.ValueID]int32 // Async call site -> child coroutine frame ptr field idx
}

type pendingField struct {
	name        string
	tid         hir.TypeID
	hasPointers bool
	size        int64
	align       int64
	bind        func(fieldIdx int32)
}

// BuildFrameLayout computes Stage 3 exact liveness and constructs a compact
// ptrdata-prefix coroutine frame struct registered in pkg.Types.
func BuildFrameLayout(fn *mir.Func, pkg *hir.Package, analysis *Analysis, paramTypes []hir.TypeID, resultType hir.TypeID, ptrSize int64) *FrameLayout {
	if ptrSize <= 0 {
		ptrSize = 8
	}
	fl := &FrameLayout{
		ResultFieldIdx: -1,
		AllocSlotField: make(map[mir.ValueID]int32),
		ParamFieldIdx:  make([]int32, len(paramTypes)),
		SpillField:     make(map[mir.ValueID]int32),
		SuspendChField: make(map[mir.ValueID]int32),
		SuspendValFld:  make(map[mir.ValueID]int32),
		SuspendOkFld:   make(map[mir.ValueID]int32),
		SuspendChild:   make(map[mir.ValueID]int32),
	}
	for i := range fl.ParamFieldIdx {
		fl.ParamFieldIdx[i] = -1
	}

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	boolTid := ensureBasicType(pkg, hir.TypeBool, 1, 1)
	rawPtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)

	uintptrEscapes := false
	for i := range pkg.Funcs {
		if pkg.Str(pkg.Funcs[i].Sym) == fn.Name && (pkg.Funcs[i].Flags&hir.FlagUintptrEscapes) != 0 {
			uintptrEscapes = true
			break
		}
	}
	fl.UintptrEscapes = uintptrEscapes

	var ptrFields []pendingField
	var scalarFields []pendingField

	addField := func(name string, tid hir.TypeID, bind func(int32)) {
		sz, al, hasPtr := typeLayoutInfo(pkg, tid, ptrSize)
		if uintptrEscapes && int(tid) < len(pkg.Types) && pkg.Types[tid].Kind == hir.TypeUintptr {
			hasPtr = true
		}
		pf := pendingField{
			name:        name,
			tid:         tid,
			hasPointers: hasPtr,
			size:        sz,
			align:       al,
			bind:        bind,
		}
		if hasPtr {
			ptrFields = append(ptrFields, pf)
		} else {
			scalarFields = append(scalarFields, pf)
		}
	}

	// 1. Promote all local OpAlloc slots into the coroutine frame so local
	//    variables persist naturally across every suspension point.
	//    Also track which OpAlloc holds each OpParam (via entry OpStore(slot, param)).
	paramToSlot := make(map[int]mir.ValueID)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpStore {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 {
				dst, src := args[0], args[1]
				if int(src) < len(fn.Values) && fn.Values[src].Op == mir.OpParam &&
					int(dst) < len(fn.Values) && fn.Values[dst].Op == mir.OpAlloc {
					paramToSlot[int(fn.Values[src].AuxInt)] = dst
				}
			}
		}
	}

	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpAlloc {
			continue
		}
		vid := mir.ValueID(i)
		tid := v.Type
		if tid == 0 {
			tid = ensureBasicType(pkg, hir.TypeInt, ptrSize, ptrSize)
		}
		fname := v.AuxSym
		if fname == "" {
			fname = fmt.Sprintf("slot_%d", i)
		}
		addField(fname, tid, func(fidx int32) {
			fl.AllocSlotField[vid] = fidx
		})
	}

	// Ensure every parameter has a frame field (even if unused in body).
	for pi, pt := range paramTypes {
		if _, hasSlot := paramToSlot[pi]; !hasSlot {
			idx := pi
			addField(fmt.Sprintf("param_%d", pi), pt, func(fidx int32) {
				fl.ParamFieldIdx[idx] = fidx
			})
		}
	}

	// 2. Add dedicated scratch fields for each suspend site (channel send/recv/async call).
	suspendSites := collectSuspendSites(fn, analysis)
	for _, svid := range suspendSites {
		sv := &fn.Values[svid]
		args := fn.ValueArgs(svid)
		id := svid
		switch sv.Op {
		case mir.OpChanSend:
			if len(args) >= 2 {
				chTid := fn.Values[args[0]].Type
				valTid := fn.Values[args[1]].Type
				addField(fmt.Sprintf("sp_ch_%d", id), chTid, func(fidx int32) {
					fl.SuspendChField[id] = fidx
				})
				addField(fmt.Sprintf("sp_val_%d", id), valTid, func(fidx int32) {
					fl.SuspendValFld[id] = fidx
				})
			}
		case mir.OpChanRecv:
			if len(args) >= 1 {
				chTid := fn.Values[args[0]].Type
				elemTid := sv.Type
				if sv.AuxSym == "ok" && int(sv.Type) < len(pkg.Types) && len(pkg.Types[sv.Type].Fields) >= 1 {
					elemTid = pkg.Types[sv.Type].Fields[0].Type
				}
				addField(fmt.Sprintf("sp_ch_%d", id), chTid, func(fidx int32) {
					fl.SuspendChField[id] = fidx
				})
				addField(fmt.Sprintf("sp_val_%d", id), elemTid, func(fidx int32) {
					fl.SuspendValFld[id] = fidx
				})
				addField(fmt.Sprintf("sp_ok_%d", id), boolTid, func(fidx int32) {
					fl.SuspendOkFld[id] = fidx
				})
			}
		case mir.OpCall:
			// Async callee child coroutine frame pointer (tracked in exact ptrdata prefix!).
			addField(fmt.Sprintf("sp_child_%d", id), rawPtrTid, func(fidx int32) {
				fl.SuspendChild[id] = fidx
			})
		}
	}

	// 3. Compute exact SSA values live across any suspend point (excluding OpAlloc,
	//    constants, Mem tokens, and suspend site results themselves) and allocate spill slots.
	liveAcross := computeLiveAcrossSuspends(fn, suspendSites)
	for _, vid := range liveAcross {
		v := &fn.Values[vid]
		if v.Op == mir.OpAlloc || v.Op == mir.OpInitMem || (v.Flags&mir.FlagIsMem) != 0 && v.Type == 0 {
			continue
		}
		if v.Op == mir.OpConstInt || v.Op == mir.OpConstBool || v.Op == mir.OpConstFloat || v.Op == mir.OpConstNil || v.Op == mir.OpGlobalAddr {
			continue
		}
		if v.Type == 0 {
			continue
		}
		id := vid
		spillTid := v.Type
		if v.Op == mir.OpHeapAlloc || v.Op == mir.OpFieldAddr || v.Op == mir.OpSliceElemAddr {
			spillTid = ensureBasicType(pkg, hir.TypeUnsafePtr, fn.Target.PointerSize, fn.Target.PointerSize)
		}
		addField(fmt.Sprintf("spill_v%d", id), spillTid, func(fidx int32) {
			fl.SpillField[id] = fidx
		})
	}

	// 4. Optional return value slot for non-void async functions.
	if resultType != 0 && int(resultType) < len(pkg.Types) && pkg.Types[resultType].Kind != hir.TypeVoid {
		addField(".result", resultType, func(fidx int32) {
			fl.ResultFieldIdx = fidx
		})
	}

	// 5. Resume state discriminator (scalar int32 -> placed in NoScan tail!).
	addField(".state", int32Tid, func(fidx int32) {
		fl.StateFieldIdx = fidx
	})

	// 6. Pack ALL pointer-containing fields FIRST ([0..PtrData)), then scalar NoScan fields!
	ordered := make([]pendingField, 0, len(ptrFields)+len(scalarFields))
	ordered = append(ordered, ptrFields...)
	ordered = append(ordered, scalarFields...)

	var offset int64
	var maxAlign int64 = 1
	var ptrData int64
	hirFields := make([]hir.FieldDesc, len(ordered))
	fl.Fields = make([]FrameField, len(ordered))

	for i, pf := range ordered {
		al := pf.align
		if al <= 0 {
			al = 1
		}
		if al > maxAlign {
			maxAlign = al
		}
		offset = alignUp(offset, al)
		fidx := int32(i)
		if pf.bind != nil {
			pf.bind(fidx)
		}
		fl.Fields[i] = FrameField{
			Name:        pf.name,
			Type:        pf.tid,
			FieldIdx:    fidx,
			Offset:      offset,
			Size:        pf.size,
			Align:       al,
			HasPointers: pf.hasPointers,
		}
		hirFields[i] = hir.FieldDesc{
			Name:   pkg.Intern(pf.name),
			Type:   pf.tid,
			Offset: offset,
		}
		endOff := offset + pf.size
		if pf.hasPointers {
			ptrData = endOff
		}
		offset = endOff
	}

	// Bind parameter indices whose backing storage is an OpAlloc slot.
	for pi, slotVid := range paramToSlot {
		if pi >= 0 && pi < len(fl.ParamFieldIdx) {
			if fidx, ok := fl.AllocSlotField[slotVid]; ok {
				fl.ParamFieldIdx[pi] = fidx
			}
		}
	}

	totalSize := alignUp(offset, maxAlign)
	if totalSize == 0 {
		totalSize = 8
	}

	// Build exact GC pointer bitmap (1 bit per pointer-sized word in [0, ptrData)).
	numPtrWords := (ptrData + ptrSize - 1) / ptrSize
	bitmap := make([]uint64, (numPtrWords+63)/64)
	for _, f := range fl.Fields {
		if !f.HasPointers {
			continue
		}
		if uintptrEscapes && int(f.Type) < len(pkg.Types) && pkg.Types[f.Type].Kind == hir.TypeUintptr {
			word := f.Offset / ptrSize
			if word >= 0 && int(word/64) < len(bitmap) {
				bitmap[word/64] |= 1 << uint(word%64)
			}
			continue
		}
		markTypePointerBits(pkg, f.Type, f.Offset, ptrSize, bitmap)
	}

	// Register the coroutine frame struct & pointer types in pkg.Types.
	structTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind:        hir.TypeStruct,
		Name:        pkg.Intern(fn.Name + "$frame"),
		Size:        totalSize,
		Align:       maxAlign,
		PtrBytes:    ptrData,
		HasPointers: ptrData > 0,
		Fields:      hirFields,
	})
	ptrTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind:        hir.TypePointer,
		Size:        ptrSize,
		Align:       ptrSize,
		PtrBytes:    ptrSize,
		HasPointers: true,
		Elem:        structTid,
	})

	fl.StructTypeID = structTid
	fl.PtrTypeID = ptrTid
	fl.Size = totalSize
	fl.Align = maxAlign
	fl.PtrData = ptrData
	fl.PtrBitmap = bitmap
	return fl
}

func collectSuspendSites(fn *mir.Func, analysis *Analysis) []mir.ValueID {
	var sites []mir.ValueID
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if isSuspendOp(v, analysis) {
				sites = append(sites, vid)
			}
		}
	}
	return sites
}

func isSuspendOp(v *mir.Value, analysis *Analysis) bool {
	switch v.Op {
	case mir.OpCoroSuspend, mir.OpChanSend, mir.OpChanRecv:
		return true
	case mir.OpPreemptCheck:
		return (v.Flags & mir.FlagInLoop) != 0
	case mir.OpCall:
		return analysis != nil && analysis.IsAsync(v.AuxSym)
	default:
		return false
	}
}

// computeLiveAcrossSuspends performs exact backward liveness across all suspend
// points and returns the sorted list of SSA ValueIDs that cross at least one suspend.
//
// Uses per-variable SSA backward DFS over predecessors with an epoch marker so
// large functions with thousands of blocks/suspends (e.g. chan/select5.go) run
// in linear time and O(N) memory instead of quadratic per-block map copying.
func computeLiveAcrossSuspends(fn *mir.Func, suspendSites []mir.ValueID) []mir.ValueID {
	if len(suspendSites) == 0 {
		return nil
	}
	nBlks := len(fn.Blocks)
	nVals := len(fn.Values)
	isSuspend := make([]bool, nVals)
	for _, s := range suspendSites {
		if int(s) < nVals {
			isSuspend[s] = true
		}
	}

	// Record per-block suspend positions, per-value def (block, pos), and predecessors.
	blockSuspends := make([][]int, nBlks)
	firstSuspend := make([]int, nBlks)
	lastSuspend := make([]int, nBlks)
	preds := make([][]int, nBlks)
	defBlk := make([]int, nVals)
	defPos := make([]int, nVals)
	for i := 0; i < nVals; i++ {
		defBlk[i] = -1
		defPos[i] = -1
	}

	type valUse struct {
		blk int
		pos int
	}
	usesByVal := make([][]valUse, nVals)

	for bi := 0; bi < nBlks; bi++ {
		b := &fn.Blocks[bi]
		firstSuspend[bi] = -1
		lastSuspend[bi] = -1
		for _, s := range b.Succs {
			si := int(s)
			if si >= 0 && si < nBlks {
				preds[si] = append(preds[si], bi)
			}
		}
		for j, vid := range b.Values {
			vi := int(vid)
			if vi < 0 || vi >= nVals {
				continue
			}
			defBlk[vi] = bi
			defPos[vi] = j
			if isSuspend[vi] {
				if firstSuspend[bi] < 0 {
					firstSuspend[bi] = j
				}
				lastSuspend[bi] = j
				blockSuspends[bi] = append(blockSuspends[bi], j)
			}
			v := &fn.Values[vi]
			if v.Op == mir.OpPhi {
				continue
			}
			args := fn.ValueArgs(vid)
			nData := len(args)
			if v.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				ai := int(args[k])
				if ai >= 0 && ai < nVals {
					usesByVal[ai] = append(usesByVal[ai], valUse{blk: bi, pos: j})
				}
			}
		}
		termPos := len(b.Values)
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			usesByVal[b.Cond] = append(usesByVal[b.Cond], valUse{blk: bi, pos: termPos})
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			usesByVal[b.RetVal] = append(usesByVal[b.RetVal], valUse{blk: bi, pos: termPos})
		}
	}

	hasSuspendBetween := func(bi, lo, hi int) bool {
		sp := blockSuspends[bi]
		if len(sp) == 0 {
			return false
		}
		// sp is strictly increasing; binary search for first element > lo.
		l, r := 0, len(sp)
		for l < r {
			m := int(uint(l+r) >> 1)
			if sp[m] <= lo {
				l = m + 1
			} else {
				r = m
			}
		}
		return l < len(sp) && sp[l] < hi
	}

	visited := make([]uint32, nBlks)
	var epoch uint32
	work := make([]int, 0, 64)
	var out []mir.ValueID

	for vi := 0; vi < nVals; vi++ {
		uses := usesByVal[vi]
		if len(uses) == 0 {
			continue
		}
		dBlk := defBlk[vi]
		dPos := defPos[vi]
		crossed := false
		epoch++
		if epoch == 0 {
			for i := range visited {
				visited[i] = 0
			}
			epoch = 1
		}
		work = work[:0]

		for _, u := range uses {
			if u.blk == dBlk && u.pos > dPos {
				if hasSuspendBetween(dBlk, dPos, u.pos) {
					crossed = true
					break
				}
				continue
			}
			if firstSuspend[u.blk] >= 0 && firstSuspend[u.blk] < u.pos {
				crossed = true
				break
			}
			for _, p := range preds[u.blk] {
				if visited[p] != epoch {
					visited[p] = epoch
					work = append(work, p)
				}
			}
		}

		for !crossed && len(work) > 0 {
			p := work[len(work)-1]
			work = work[:len(work)-1]
			if p == dBlk {
				if lastSuspend[p] > dPos {
					crossed = true
					break
				}
				continue
			}
			if firstSuspend[p] >= 0 {
				crossed = true
				break
			}
			for _, pp := range preds[p] {
				if visited[pp] != epoch {
					visited[pp] = epoch
					work = append(work, pp)
				}
			}
		}

		if crossed {
			out = append(out, mir.ValueID(vi))
		}
	}
	return out
}

func typeLayoutInfo(pkg *hir.Package, tid hir.TypeID, ptrSize int64) (size, align int64, hasPointers bool) {
	if int(tid) >= len(pkg.Types) || tid == 0 {
		return ptrSize, ptrSize, false
	}
	td := &pkg.Types[tid]
	size = td.Size
	align = td.Align
	hasPointers = td.HasPointers
	if align <= 0 {
		align = 1
	}
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		return ptrSize, ptrSize, true
	case hir.TypeString:
		return ptrSize * 2, ptrSize, true
	case hir.TypeSlice:
		return ptrSize * 3, ptrSize, true
	case hir.TypeInterface:
		return ptrSize * 2, ptrSize, true
	}
	if size <= 0 {
		size = ptrSize
	}
	return size, align, hasPointers
}

func markTypePointerBits(pkg *hir.Package, tid hir.TypeID, baseOff, ptrSize int64, bitmap []uint64) {
	if int(tid) >= len(pkg.Types) || tid == 0 {
		return
	}
	td := &pkg.Types[tid]
	setBit := func(byteOff int64) {
		word := byteOff / ptrSize
		if word >= 0 && int(word/64) < len(bitmap) {
			bitmap[word/64] |= 1 << uint(word%64)
		}
	}
	switch td.Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeMap, hir.TypeChan, hir.TypeSignature:
		setBit(baseOff)
	case hir.TypeString, hir.TypeSlice:
		// First word is data pointer; len/cap are integers.
		setBit(baseOff)
	case hir.TypeInterface:
		// Word 0 is vtable pointer (static); Word 1 is heap data pointer!
		setBit(baseOff + ptrSize)
	case hir.TypeStruct, hir.TypeTuple:
		for _, f := range td.Fields {
			markTypePointerBits(pkg, f.Type, baseOff+f.Offset, ptrSize, bitmap)
		}
	case hir.TypeArray:
		if td.Elem != 0 && int(td.Elem) < len(pkg.Types) && pkg.Types[td.Elem].HasPointers {
			esz := pkg.Types[td.Elem].Size
			for i := int64(0); i < td.Len; i++ {
				markTypePointerBits(pkg, td.Elem, baseOff+i*esz, ptrSize, bitmap)
			}
		}
	}
}

func ensureBasicType(pkg *hir.Package, kind hir.TypeKind, size, align int64) hir.TypeID {
	for i := 1; i < len(pkg.Types); i++ {
		if pkg.Types[i].Kind == kind && pkg.Types[i].Name == 0 {
			return hir.TypeID(i)
		}
	}
	id := hir.TypeID(len(pkg.Types))
	hasPtr := kind == hir.TypeUnsafePtr
	var ptrBytes int64
	if hasPtr {
		ptrBytes = size
	}
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind:        kind,
		Size:        size,
		Align:       align,
		PtrBytes:    ptrBytes,
		HasPointers: hasPtr,
	})
	return id
}

func alignUp(v, align int64) int64 {
	if align <= 1 {
		return v
	}
	return (v + align - 1) &^ (align - 1)
}
