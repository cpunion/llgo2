package kova

import (
	"math"
	"strconv"
	"strings"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/directive"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

const maxTupleLeaves = 32

type valKind uint8

const (
	valNone valKind = iota
	valScalar
	valTuple
	valMem
)

type kval struct {
	vid int32
	ty  uint16
}

type valRep struct {
	kind   valKind
	scalar kval     // valid when kind == valScalar
	elems  []kval   // valid when kind == valTuple
	memPtr int32    // TyPtrAs0 ValID valid when kind == valMem
	tid    hir.TypeID
}

// Builder-level instruction and block representations finalized into contiguous KirFunc.
type bInstKind uint8

const (
	biPlain    bInstKind = iota // Direct 16B KirInst with virtual ValIDs in Arg0/Arg1 (per opcode)
	biSelect                    // OP_SELECT: poolArgs = [cond, tv, fv]
	biCall                      // OP_CALL: extra = calleeIdx, poolArgs = call args
	biCallInd                   // OP_CALL_INDIRECT: Arg0 = fnPtr, poolArgs = call args
	biIntrin                    // OP_INTRIN: extra = intrinID, poolArgs = intrin args
	biAtomicCAS                 // OP_ATOMIC_CAS: Arg0 = ptr, extra = ord, poolArgs = [exp, des]
)

type bInst struct {
	vid      int32
	kind     bInstKind
	op       uint16
	flags    uint16
	ty       uint16
	extra    uint16
	arg0     int32
	arg1     int32
	poolArgs []int32
}

type bParam struct {
	vid int32
	ty  uint16
}

type bTermKind uint8

const (
	btNone bTermKind = iota
	btJmp
	btBr
	btInvoke
	btSwitch
	btRet
	btUnreachable
)

type bTerm struct {
	kind        bTermKind
	cond        int32         // btBr
	target0     int           // btJmp target, btBr trueTarget, btInvoke normTarget, btSwitch defaultTarget
	target1     int           // btBr falseTarget, btInvoke unwindTarget
	args0       []int32       // block args for target0 (or ret values for btRet)
	args1       []int32       // block args for target1
	calleeIdx   int           // btInvoke
	callArgs    []int32       // btInvoke
	retVid      int32         // btInvoke result virtual ID (-1 if void)
	retTy       uint16        // btInvoke result KIR type
	switchVal   int32         // btSwitch scrutinee (TyI64)
	switchCases []bSwitchCase // btSwitch dense cases
}

type bBlock struct {
	params      []bParam
	prefixInsts []bInst // Only used on bb0 for entry OP_STACK_SLOT + zero-init
	insts       []bInst
	term        bTerm
}

type phiSlot struct {
	mirVid   mir.ValueID
	tid      hir.TypeID
	kind     valKind
	leaves   []flatLeaf
	paramIdx int // Starting index in mirEntryBB[bi].params
	preds    []mir.BlockID
	origArgs []mir.ValueID
}

type funcEmitter struct {
	e    *moduleEmitter
	fn   *mir.Func
	decl *backend.FuncDecl
	fp   *funcProto
	kf   *KirFunc

	blocks  []*bBlock
	curBB   int
	nextVid int32
	consts  []uint64

	vals      []valRep
	reachable []bool
	rpoOrder  []int

	mirEntryBB []int
	mirExitBB  []int
	phisByMIR  [][]phiSlot

	// DWARF EH state
	hasDwarfEH     bool
	ehBodyBlk      uint32
	ehUnwindBlk    uint32
	ehCatchPtr     int32
	panicFramePtr  int32
	ehLpadBB       int
	prologueBlocks map[int]bool

	// Cached function-level TLS pointer (__llgo2_tls_ptr or $coro param 0 .tls).
	coroTlsVid      int32
	cachedTlsBB     int
	cachedTlsVid    int32
	entryTlsVid     int32
	curMirBI        int
	inColdSubBlock  bool
	hoistEntryTls   bool
	isCoroFunc      bool
	tlabInlineCount int

	// Direct SRet optimization (write return aggregate directly into caller sretPtr).
	sretPtr        int32
	directSRetPack map[mir.ValueID]bool
	directSRetCall map[mir.ValueID]bool

	// Switch-chain -> dense OpSwitch / BST lowering state.
	valUsedOutsideBlock []bool
	skippedSwitchBlks   map[int]bool
	valAlias            map[int32]int32 // pruned KIR ValID -> dominating equivalent KIR ValID

	// Narrowed leaf masks for non-volatile aggregate OpLoads whose ONLY uses are
	// OpFieldExtract / OpExtractTuple (0 => unused or non-candidate, ^uint64(0) => full load).
	loadLeafMask []uint64

	// L5: Sunk per-block OpAlloc zero-initializations (non-GC-rooted allocas).
	sunkZeroAllocs map[int][]sunkZeroAlloc
}

func (e *moduleEmitter) emitFunctionBody(fn *mir.Func, decl *backend.FuncDecl) error {
	fp := e.protos[fn.Name]
	kf := e.mod.Funcs[fp.KirFuncIdx]

	fe := &funcEmitter{
		e:            e,
		fn:           fn,
		decl:         decl,
		fp:           fp,
		kf:           kf,
		vals:         make([]valRep, len(fn.Values)),
		reachable:    make([]bool, len(fn.Blocks)),
		mirEntryBB:   make([]int, len(fn.Blocks)),
		mirExitBB:    make([]int, len(fn.Blocks)),
		phisByMIR:    make([][]phiSlot, len(fn.Blocks)),
		ehCatchPtr:    -1,
		panicFramePtr: -1,
		ehLpadBB:      -1,
		coroTlsVid:    -1,
		cachedTlsBB:   -1,
		cachedTlsVid:  -1,
		entryTlsVid:   -1,
		sretPtr:       -1,
		isCoroFunc:    decl != nil && (decl.IsCoro || decl.IsCoroResume || decl.IsCoroCold),
	}
	for i := range fe.mirEntryBB {
		fe.mirEntryBB[i] = -1
		fe.mirExitBB[i] = -1
	}

	if decl != nil && decl.EHUnwindBlock != 0 && int(decl.EHUnwindBlock) < len(fn.Blocks) {
		fe.ehBodyBlk = decl.EHBodyBlock
		fe.ehUnwindBlk = decl.EHUnwindBlock
		if e.tp.useDwarfEH {
			fe.hasDwarfEH = true
			fe.prologueBlocks = fe.computePrologueBlocks()
		}
	}

	// Pre-scan for .eh.catch and .panic.frame allocas before checking EH.
	hasEHCatch := false
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == ".eh.catch" {
			hasEHCatch = true
			break
		}
	}
	if fe.hasDwarfEH && !hasEHCatch {
		fe.hasDwarfEH = false
	}

	// Compute reachable MIR blocks in RPO order (including ehUnwindBlk if DWARF EH).
	fe.computeReachableRPO()
	fe.computeLoadLeafMask()
	if len(fe.rpoOrder) == 0 {
		// Degenerate empty function: emit single trap/ret block.
		bb0 := fe.newBlock()
		for _, pt := range fp.KirParamTys {
			fe.addBlockParam(bb0, pt)
		}
		fe.blocks[bb0].term = bTerm{kind: btUnreachable}
		fe.finalize()
		return nil
	}

	// Create one KIR entry block per reachable MIR block (with mir block 0 as KIR bb0).
	for _, bi := range fe.rpoOrder {
		fe.mirEntryBB[bi] = fe.newBlock()
	}

	// Populate entry block bb0 parameters matching KirFunc.ParamTys.
	bb0 := fe.mirEntryBB[0]
	entryParams := make([]int32, len(fp.KirParamTys))
	for i, pt := range fp.KirParamTys {
		entryParams[i] = fe.addBlockParam(bb0, pt)
	}
	if fp.GoSRet && len(entryParams) > 0 {
		fe.sretPtr = entryParams[0]
		fe.computeDirectSRetCandidates()
	}
	// Stackless `$coro` bodies receive `&__llgo2_tls` (offset 0 == gc_frame)
	// directly in MIR param 0 (`.tls`). Reuse it across the entire function to
	// eliminate all `_tlv_get_addr` / `__llgo2_tls_ptr` calls!
	if decl != nil && decl.IsCoro && !e.tp.isWasm && len(fp.Params) >= 2 &&
		fp.Params[0].KirCount == 1 && !fp.Params[0].Indirect &&
		fp.Params[0].KirStart < len(entryParams) &&
		isPtrTy(fp.KirParamTys[fp.Params[0].KirStart]) {
		fe.coroTlsVid = entryParams[fp.Params[0].KirStart]
		fe.entryTlsVid = fe.coroTlsVid
	}
	fe.hoistEntryTls = fe.shouldHoistEntryTls()

	// Pre-compute OpAlloc sizes and plan L5 loop-safe / GC-safe zero-init placement
	// before binding entry stack slots (keeping all OP_STACK_SLOT in bb0 prefix).
	allocSizes := make(map[mir.ValueID]int64)
	allocAligns := make(map[mir.ValueID]int64)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpAlloc {
			continue
		}
		var sz, al int64
		if v.Type == 0 || (int(v.Type) < len(e.unit.Types) && e.unit.Types[v.Type].Kind == hir.TypeVoid) {
			sz = e.tp.wordSize
			al = e.tp.wordSize
		} else {
			fi := e.flatOf(v.Type)
			sz = fi.Size
			al = fi.Align
			if sz <= 0 {
				sz = 1
			}
			if al <= 0 {
				al = 1
			}
		}
		if v.AuxInt < 0 {
			explicitAl := -v.AuxInt
			if explicitAl > al && (explicitAl&(explicitAl-1)) == 0 {
				al = explicitAl
			}
		}
		allocSizes[mir.ValueID(i)] = sz
		allocAligns[mir.ValueID(i)] = al
	}
	zeroPlans := fe.planAllocZeroInits(allocSizes)

	// Pre-bind all OpParam and OpAlloc values in bb0 prefix so every stack slot
	// strictly dominates all blocks (including eh.lpad and ehUnwindBlk).
	fe.curBB = bb0
	for i := range fn.Values {
		v := &fn.Values[i]
		switch v.Op {
		case mir.OpParam:
			pIdx := int(v.AuxInt)
			if pIdx < 0 || pIdx >= len(fp.Params) {
				fe.vals[i] = valRep{kind: valNone, tid: v.Type}
				continue
			}
			pd := fp.Params[pIdx]
			fi := e.flatOf(v.Type)
			if pd.Indirect {
				pPtr := entryParams[pd.KirStart]
				fe.vals[i] = fe.loadFromPtrPrefix(pPtr, v.Type, fi)
			} else if pd.KirCount == 0 {
				fe.vals[i] = valRep{kind: valNone, tid: v.Type}
			} else if !fi.IsAgg && pd.KirCount == 1 {
				fe.vals[i] = valRep{
					kind:   valScalar,
					scalar: kval{vid: entryParams[pd.KirStart], ty: fp.KirParamTys[pd.KirStart]},
					tid:    v.Type,
				}
			} else if len(fi.Leaves) <= maxTupleLeaves && pd.KirCount == len(fi.Leaves) {
				elems := make([]kval, pd.KirCount)
				for k := 0; k < pd.KirCount; k++ {
					elems[k] = kval{
						vid: entryParams[pd.KirStart+k],
						ty:  fp.KirParamTys[pd.KirStart+k],
					}
				}
				fe.vals[i] = valRep{kind: valTuple, elems: elems, tid: v.Type}
			} else {
				// Large aggregate passed flattened: spill into entry stack slot.
				slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
				for k := 0; k < pd.KirCount && k < len(fi.Leaves); k++ {
					lf := fi.Leaves[k]
					fe.emitStorePrefixAt(slot, lf.Offset, entryParams[pd.KirStart+k], lf.Ty)
				}
				fe.vals[i] = valRep{kind: valMem, memPtr: slot, tid: v.Type}
			}
		case mir.OpAlloc:
			vid := mir.ValueID(i)
			sz := allocSizes[vid]
			al := allocAligns[vid]
			slot := fe.emitEntryStackSlot(sz, al)
			zp := zeroPlans[vid]
			switch zp.kind {
			case azEntry:
				fe.emitZeroMemPrefix(slot, sz)
			case azSunk:
				if fe.sunkZeroAllocs == nil {
					fe.sunkZeroAllocs = make(map[int][]sunkZeroAlloc)
				}
				fe.sunkZeroAllocs[zp.targetBlk] = append(fe.sunkZeroAllocs[zp.targetBlk], sunkZeroAlloc{
					slot: slot,
					size: sz,
				})
			}
			fe.vals[i] = valRep{
				kind:   valScalar,
				scalar: kval{vid: slot, ty: TyPtrAs0},
				tid:    v.Type,
			}
			if v.AuxSym == ".eh.catch" {
				fe.ehCatchPtr = slot
			} else if v.AuxSym == ".panic.frame" {
				fe.panicFramePtr = slot
			}
		}
	}

	// Pre-allocate KIR block parameters for every non-mem OpPhi in reachable blocks.
	for _, bi := range fe.rpoOrder {
		if bi == 0 {
			continue
		}
		b := &fn.Blocks[bi]
		kbb := fe.mirEntryBB[bi]
		for _, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op != mir.OpPhi {
				continue
			}
			if (v.Flags & mir.FlagIsMem) != 0 {
				continue
			}
			args := fn.ValueArgs(vid)
			if len(args) == 0 {
				continue
			}
			fi := e.flatOf(v.Type)
			kind := fe.repKindForType(v.Type, fi)
			if kind == valNone {
				fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
				continue
			}
			pStart := len(fe.blocks[kbb].params)
			switch kind {
			case valScalar:
				ty := fi.Leaves[0].Ty
				pvid := fe.addBlockParam(kbb, ty)
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: pvid, ty: ty}, tid: v.Type}
			case valTuple:
				elems := make([]kval, len(fi.Leaves))
				for k, lf := range fi.Leaves {
					pvid := fe.addBlockParam(kbb, lf.Ty)
					elems[k] = kval{vid: pvid, ty: lf.Ty}
				}
				fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
			case valMem:
				pvid := fe.addBlockParam(kbb, TyPtrAs0)
				fe.vals[vid] = valRep{kind: valMem, memPtr: pvid, tid: v.Type}
			}
			fe.phisByMIR[bi] = append(fe.phisByMIR[bi], phiSlot{
				mirVid:   vid,
				tid:      v.Type,
				kind:     kind,
				leaves:   fi.Leaves,
				paramIdx: pStart,
				preds:    b.Preds,
				origArgs: args,
			})
		}
	}

	// Prepare eh.lpad block if DWARF EH is active.
	if fe.hasDwarfEH {
		e.getOrDeclareProto("__llgo2_eh_personality")
		kf.PersonalitySym = "__llgo2_eh_personality"
		fe.ehLpadBB = fe.newBlock()
	}

	// Emit instructions for all reachable MIR blocks in RPO order.
	for _, bi := range fe.rpoOrder {
		fe.emitMIRBlockBody(bi)
	}

	// Now resolve and emit terminators for all reachable MIR blocks (with all
	// MIR values defined so loop backedges and forward phis resolve cleanly).
	for _, bi := range fe.rpoOrder {
		fe.emitMIRBlockTerm(bi, entryParams)
	}

	// Populate eh.lpad body (landingpad -> __llgo2_eh_enter_lpad -> jmp ehUnwindBlk).
	if fe.hasDwarfEH && fe.ehLpadBB >= 0 {
		fe.emitEHLpadBlock()
	}

	fe.finalize()
	return nil
}

func (fe *funcEmitter) computePrologueBlocks() map[int]bool {
	prolog := make(map[int]bool)
	if len(fe.fn.Blocks) == 0 {
		return prolog
	}
	body := int(fe.ehBodyBlk)
	unwind := int(fe.ehUnwindBlk)
	if body == 0 || unwind == 0 {
		return prolog
	}
	prolog[0] = true
	work := []int{0}
	for len(work) > 0 {
		cur := work[len(work)-1]
		work = work[:len(work)-1]
		for _, s := range fe.fn.Blocks[cur].Succs {
			si := int(s)
			if si == body || si == unwind || strings.HasPrefix(fe.fn.Blocks[si].Label, "coro.resume.") {
				continue
			}
			if !prolog[si] {
				prolog[si] = true
				work = append(work, si)
			}
		}
	}
	return prolog
}

func (fe *funcEmitter) computeReachableRPO() {
	n := len(fe.fn.Blocks)
	if n == 0 {
		return
	}
	vis := make([]bool, n)
	post := make([]int, 0, n)
	type frame struct {
		b   int
		idx int
	}
	dfs := func(root int) {
		if root < 0 || root >= n || vis[root] {
			return
		}
		vis[root] = true
		stk := []frame{{b: root, idx: 0}}
		for len(stk) > 0 {
			top := &stk[len(stk)-1]
			succs := fe.fn.Blocks[top.b].Succs
			if top.idx < len(succs) {
				si := int(succs[top.idx])
				top.idx++
				if si >= 0 && si < n && !vis[si] {
					vis[si] = true
					stk = append(stk, frame{b: si, idx: 0})
				}
			} else {
				post = append(post, top.b)
				stk = stk[:len(stk)-1]
			}
		}
	}
	dfs(0)
	if fe.hasDwarfEH && int(fe.ehUnwindBlk) < n {
		dfs(int(fe.ehUnwindBlk))
	}
	fe.rpoOrder = make([]int, len(post))
	for i := range post {
		bi := post[len(post)-1-i]
		fe.rpoOrder[i] = bi
		fe.reachable[bi] = true
	}
	// Guarantee MIR block 0 is first in rpoOrder so it becomes KIR bb0.
	if len(fe.rpoOrder) > 0 && fe.rpoOrder[0] != 0 {
		for i, bi := range fe.rpoOrder {
			if bi == 0 {
				copy(fe.rpoOrder[1:i+1], fe.rpoOrder[0:i])
				fe.rpoOrder[0] = 0
				break
			}
		}
	}
}

func (fe *funcEmitter) repKindForType(tid hir.TypeID, fi typeFlatInfo) valKind {
	if tid == 0 || fi.Size == 0 {
		return valNone
	}
	if !fi.IsAgg && len(fi.Leaves) == 1 {
		return valScalar
	}
	if len(fi.Leaves) > 0 && len(fi.Leaves) <= maxTupleLeaves {
		return valTuple
	}
	return valMem
}

func (fe *funcEmitter) newBlock() int {
	id := len(fe.blocks)
	fe.blocks = append(fe.blocks, &bBlock{})
	return id
}

func (fe *funcEmitter) allocVid() int32 {
	v := fe.nextVid
	fe.nextVid++
	return v
}

func (fe *funcEmitter) addBlockParam(bb int, ty uint16) int32 {
	v := fe.allocVid()
	fe.blocks[bb].params = append(fe.blocks[bb].params, bParam{vid: v, ty: ty})
	return v
}

func (fe *funcEmitter) addConst(bits uint64) int32 {
	idx := int32(len(fe.consts))
	fe.consts = append(fe.consts, bits)
	return idx
}

func (fe *funcEmitter) emit(ins bInst) int32 {
	v := fe.allocVid()
	ins.vid = v
	fe.blocks[fe.curBB].insts = append(fe.blocks[fe.curBB].insts, ins)
	return v
}

func (fe *funcEmitter) emitPrefix(ins bInst) int32 {
	v := fe.allocVid()
	ins.vid = v
	bb0 := fe.mirEntryBB[0]
	fe.blocks[bb0].prefixInsts = append(fe.blocks[bb0].prefixInsts, ins)
	return v
}

func (fe *funcEmitter) emitEntryStackSlot(size, align int64) int32 {
	if size <= 0 {
		size = 1
	}
	if align <= 0 {
		align = 1
	}
	// Ensure power-of-2 alignment.
	if (align & (align - 1)) != 0 {
		p := int64(1)
		for p < align {
			p <<= 1
		}
		align = p
	}
	return fe.emitPrefix(bInst{
		kind: biPlain,
		op:   OpStackSlot,
		ty:   TyPtrAs0,
		arg0: int32(size),
		arg1: int32(align),
	})
}

func (fe *funcEmitter) emitConstInt(ty uint16, val uint64) int32 {
	ci := fe.addConst(val)
	return fe.emit(bInst{kind: biPlain, op: OpConstInt, ty: ty, arg0: ci})
}

func (fe *funcEmitter) emitConstIntPrefix(ty uint16, val uint64) int32 {
	ci := fe.addConst(val)
	return fe.emitPrefix(bInst{kind: biPlain, op: OpConstInt, ty: ty, arg0: ci})
}

func (fe *funcEmitter) emitConstFloat(ty uint16, fv float64) int32 {
	var bits uint64
	if ty == TyF32 {
		bits = uint64(math.Float32bits(float32(fv)))
	} else {
		bits = math.Float64bits(fv)
	}
	ci := fe.addConst(bits)
	return fe.emit(bInst{kind: biPlain, op: OpConstFloat, ty: ty, arg0: ci})
}

func (fe *funcEmitter) emitNullPtr() int32 {
	z := fe.emitConstInt(fe.e.tp.ptrIntTy, 0)
	return fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyPtrAs0, arg0: z})
}

func (fe *funcEmitter) emitZeroScalar(ty uint16) int32 {
	if isIntTy(ty) {
		return fe.emitConstInt(ty, 0)
	}
	if isFloatTy(ty) {
		return fe.emitConstFloat(ty, 0)
	}
	if isPtrTy(ty) {
		return fe.emitNullPtr()
	}
	return fe.emitConstInt(TyI64, 0)
}

func (fe *funcEmitter) emitPtrAddConst(ptr int32, off int64) int32 {
	if off == 0 {
		return ptr
	}
	c := fe.emitConstInt(fe.e.tp.ptrIntTy, uint64(off))
	return fe.emit(bInst{kind: biPlain, op: OpPtrAdd, ty: TyPtrAs0, arg0: ptr, arg1: c})
}

func (fe *funcEmitter) emitPtrAddConstPrefix(ptr int32, off int64) int32 {
	if off == 0 {
		return ptr
	}
	c := fe.emitConstIntPrefix(fe.e.tp.ptrIntTy, uint64(off))
	return fe.emitPrefix(bInst{kind: biPlain, op: OpPtrAdd, ty: TyPtrAs0, arg0: ptr, arg1: c})
}

func (fe *funcEmitter) emitLoadScalar(ptr int32, ty uint16, volatile bool) int32 {
	al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
	if al == 0 {
		al = 1
	}
	fl := FlagNone
	if volatile {
		fl = FlagVolatile
	}
	return fe.emit(bInst{kind: biPlain, op: OpLoad, flags: fl, ty: ty, extra: al, arg0: ptr})
}

func (fe *funcEmitter) emitStoreScalar(ptr int32, val int32, ty uint16, volatile bool) {
	al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
	if al == 0 {
		al = 1
	}
	fl := FlagNone
	if volatile {
		fl = FlagVolatile
	}
	fe.emit(bInst{kind: biPlain, op: OpStore, flags: fl, ty: TyVoid, extra: al, arg0: ptr, arg1: val})
}

func (fe *funcEmitter) emitStorePrefixAt(base int32, off int64, val int32, ty uint16) {
	p := fe.emitPtrAddConstPrefix(base, off)
	al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
	if al == 0 {
		al = 1
	}
	fe.emitPrefix(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: al, arg0: p, arg1: val})
}

func (fe *funcEmitter) emitZeroMemPrefix(slot int32, size int64) {
	if size <= 0 {
		return
	}
	if size <= 64 {
		var off int64
		for off+8 <= size {
			z := fe.emitConstIntPrefix(TyI64, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI64)
			off += 8
		}
		if off+4 <= size {
			z := fe.emitConstIntPrefix(TyI32, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI32)
			off += 4
		}
		if off+2 <= size {
			z := fe.emitConstIntPrefix(TyI16, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI16)
			off += 2
		}
		if off < size {
			z := fe.emitConstIntPrefix(TyI8, 0)
			fe.emitStorePrefixAt(slot, off, z, TyI8)
		}
		return
	}
	fp := fe.e.getOrDeclareProto("__llgo2_memclr")
	n := fe.emitConstIntPrefix(TyI64, uint64(size))
	fe.emitPrefix(bInst{
		kind:     biCall,
		op:       OpCall,
		ty:       TyVoid,
		extra:    uint16(fp.KirFuncIdx),
		poolArgs: []int32{slot, n},
	})
}

func (fe *funcEmitter) loadFromPtrPrefix(ptr int32, tid hir.TypeID, fi typeFlatInfo) valRep {
	kind := fe.repKindForType(tid, fi)
	switch kind {
	case valNone:
		return valRep{kind: valNone, tid: tid}
	case valScalar:
		ty := fi.Leaves[0].Ty
		al := uint16(tyByteSize(ty, fe.e.tp.ptrSize))
		if al == 0 {
			al = 1
		}
		v := fe.emitPrefix(bInst{kind: biPlain, op: OpLoad, ty: ty, extra: al, arg0: ptr})
		return valRep{kind: valScalar, scalar: kval{vid: v, ty: ty}, tid: tid}
	case valTuple:
		elems := make([]kval, len(fi.Leaves))
		for k, lf := range fi.Leaves {
			p := fe.emitPtrAddConstPrefix(ptr, lf.Offset)
			al := uint16(tyByteSize(lf.Ty, fe.e.tp.ptrSize))
			if al == 0 {
				al = 1
			}
			v := fe.emitPrefix(bInst{kind: biPlain, op: OpLoad, ty: lf.Ty, extra: al, arg0: p})
			elems[k] = kval{vid: v, ty: lf.Ty}
		}
		return valRep{kind: valTuple, elems: elems, tid: tid}
	default:
		// Large indirect param: keep caller-provided pointer (copy to local slot for Go value semantics).
		slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
		n := fe.emitConstIntPrefix(TyI64, uint64(fi.Size))
		fe.emitPrefix(bInst{
			kind:     biIntrin,
			op:       OpIntrin,
			ty:       TyVoid,
			extra:    IntrinMemcpy,
			poolArgs: []int32{slot, ptr, n},
		})
		return valRep{kind: valMem, memPtr: slot, tid: tid}
	}
}

func (fe *funcEmitter) emitSymAddr(sym string) int32 {
	if sym == "" {
		return fe.emitNullPtr()
	}
	if dbIdx, ok := fe.e.dataIdxBySym[sym]; ok {
		return fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(dbIdx), arg0: 0})
	}
	if fnIdx, ok := fe.e.funcIdxBySym[sym]; ok && !fe.e.mod.Funcs[fnIdx].IsExtern {
		return fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(fnIdx), arg0: 1})
	}
	// External global or external function: load via synthetic local GOT rodata slot.
	gotIdx := fe.e.internGOTSlot(sym)
	slotAddr := fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(gotIdx), arg0: 0})
	return fe.emitLoadScalar(slotAddr, TyPtrAs0, false)
}

func (fe *funcEmitter) isUnsigned(tid hir.TypeID) bool {
	if tid == 0 || int(tid) >= len(fe.e.unit.Types) {
		return false
	}
	switch fe.e.unit.Types[tid].Kind {
	case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr, hir.TypeBool:
		return true
	}
	return false
}

func (fe *funcEmitter) coerceScalar(v int32, srcTy, dstTy uint16, srcUns, dstUns bool) int32 {
	if srcTy == dstTy {
		return v
	}
	if dstTy == TyVoid {
		return v
	}
	if srcTy == TyVoid {
		return fe.emitZeroScalar(dstTy)
	}
	srcInt := isIntTy(srcTy)
	dstInt := isIntTy(dstTy)
	srcFP := isFloatTy(srcTy)
	dstFP := isFloatTy(dstTy)
	srcPtr := isPtrTy(srcTy)
	dstPtr := isPtrTy(dstTy)

	switch {
	case srcInt && dstInt:
		sb := intBitWidth(srcTy)
		db := intBitWidth(dstTy)
		if sb < db {
			if srcUns || srcTy == TyI1 {
				return fe.emit(bInst{kind: biPlain, op: OpZExt, ty: dstTy, arg0: v})
			}
			return fe.emit(bInst{kind: biPlain, op: OpSExt, ty: dstTy, arg0: v})
		}
		if dstTy == TyI1 {
			z := fe.emitConstInt(srcTy, 0)
			return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: v, arg1: z})
		}
		return fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: dstTy, arg0: v})

	case srcFP && dstFP:
		if srcTy == TyF32 && dstTy == TyF64 {
			return fe.emit(bInst{kind: biPlain, op: OpFExt, ty: TyF64, arg0: v})
		}
		return fe.emit(bInst{kind: biPlain, op: OpFTrunc, ty: TyF32, arg0: v})

	case srcInt && dstFP:
		// Widen sub-32-bit ints to i32 before int->float conversion on AArch64.
		inVal := v
		inTy := srcTy
		if intBitWidth(inTy) < 32 {
			if srcUns || inTy == TyI1 {
				inVal = fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: inVal})
			} else {
				inVal = fe.emit(bInst{kind: biPlain, op: OpSExt, ty: TyI32, arg0: inVal})
			}
			inTy = TyI32
		}
		_ = inTy
		if srcUns {
			return fe.emit(bInst{kind: biPlain, op: OpUIToFP, ty: dstTy, arg0: inVal})
		}
		return fe.emit(bInst{kind: biPlain, op: OpSIToFP, ty: dstTy, arg0: inVal})

	case srcFP && dstInt:
		// Convert float -> i32/i64 first, then narrow if dst < 32 bits.
		midTy := dstTy
		if intBitWidth(dstTy) < 32 {
			midTy = TyI32
		}
		var mid int32
		if dstUns {
			mid = fe.emit(bInst{kind: biPlain, op: OpFPToUI, ty: midTy, arg0: v})
		} else {
			mid = fe.emit(bInst{kind: biPlain, op: OpFPToSI, ty: midTy, arg0: v})
		}
		if midTy != dstTy {
			return fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: dstTy, arg0: mid})
		}
		return mid

	case srcPtr && dstInt:
		pInt := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: fe.e.tp.ptrIntTy, arg0: v})
		if fe.e.tp.ptrIntTy != dstTy {
			return fe.coerceScalar(pInt, fe.e.tp.ptrIntTy, dstTy, true, dstUns)
		}
		return pInt

	case srcInt && dstPtr:
		pInt := v
		if srcTy != fe.e.tp.ptrIntTy {
			pInt = fe.coerceScalar(v, srcTy, fe.e.tp.ptrIntTy, srcUns, true)
		}
		return fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: dstTy, arg0: pInt})

	case srcPtr && dstPtr:
		return v

	default:
		if tyByteSize(srcTy, fe.e.tp.ptrSize) == tyByteSize(dstTy, fe.e.tp.ptrSize) {
			return fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: dstTy, arg0: v})
		}
		return fe.emitZeroScalar(dstTy)
	}
}

// evalVal returns the valRep for a MIR value ID, materializing constants and
// zero-addend globals lazily in the current block so they always dominate use.
func (fe *funcEmitter) evalVal(vid mir.ValueID) valRep {
	if vid == mir.NoValue || int(vid) >= len(fe.fn.Values) {
		return valRep{kind: valNone}
	}
	v := &fe.fn.Values[vid]
	switch v.Op {
	case mir.OpConstInt:
		fi := fe.e.flatOf(v.Type)
		ty := fe.e.tp.wordTy
		if !fi.IsAgg && len(fi.Leaves) == 1 && isIntTy(fi.Leaves[0].Ty) {
			ty = fi.Leaves[0].Ty
		}
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: fe.emitConstInt(ty, uint64(v.AuxInt)), ty: ty},
			tid:    v.Type,
		}
	case mir.OpConstBool:
		var b uint64
		if v.AuxInt != 0 {
			b = 1
		}
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: fe.emitConstInt(TyI1, b), ty: TyI1},
			tid:    v.Type,
		}
	case mir.OpConstFloat:
		fi := fe.e.flatOf(v.Type)
		ty := TyF64
		if !fi.IsAgg && len(fi.Leaves) == 1 && isFloatTy(fi.Leaves[0].Ty) {
			ty = fi.Leaves[0].Ty
		}
		fv, _ := strconv.ParseFloat(v.AuxSym, 64)
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: fe.emitConstFloat(ty, fv), ty: ty},
			tid:    v.Type,
		}
	case mir.OpConstNil:
		return fe.materializeZero(v.Type)
	case mir.OpConstString:
		if v.AuxSym == "" {
			return valRep{
				kind: valTuple,
				elems: []kval{
					{vid: fe.emitNullPtr(), ty: TyPtrAs0},
					{vid: fe.emitConstInt(fe.e.tp.wordTy, 0), ty: fe.e.tp.wordTy},
				},
				tid: v.Type,
			}
		}
		sIdx := fe.e.internStringBlob(v.AuxSym)
		ptr := fe.emit(bInst{kind: biPlain, op: OpSymAddr, ty: TyPtrAs0, extra: uint16(sIdx), arg0: 0})
		ln := fe.emitConstInt(fe.e.tp.wordTy, uint64(len(v.AuxSym)))
		return valRep{
			kind: valTuple,
			elems: []kval{
				{vid: ptr, ty: TyPtrAs0},
				{vid: ln, ty: fe.e.tp.wordTy},
			},
			tid: v.Type,
		}
	case mir.OpConstComplex:
		fi := fe.e.flatOf(v.Type)
		ety := TyF64
		if len(fi.Leaves) == 2 && fi.Leaves[0].Ty == TyF32 {
			ety = TyF32
		}
		re, im := 0.0, 0.0
		if comma := strings.IndexByte(v.AuxSym, ','); comma >= 0 {
			re, _ = strconv.ParseFloat(v.AuxSym[:comma], 64)
			im, _ = strconv.ParseFloat(v.AuxSym[comma+1:], 64)
		}
		return valRep{
			kind: valTuple,
			elems: []kval{
				{vid: fe.emitConstFloat(ety, re), ty: ety},
				{vid: fe.emitConstFloat(ety, im), ty: ety},
			},
			tid: v.Type,
		}
	case mir.OpGlobalAddr:
		p := fe.emitSymAddr(v.AuxSym)
		if v.AuxInt != 0 {
			p = fe.emitPtrAddConst(p, v.AuxInt)
		}
		return valRep{
			kind:   valScalar,
			scalar: kval{vid: p, ty: TyPtrAs0},
			tid:    v.Type,
		}
	}
	return fe.vals[vid]
}

func (fe *funcEmitter) materializeZero(tid hir.TypeID) valRep {
	if tid == 0 {
		return valRep{kind: valScalar, scalar: kval{vid: fe.emitNullPtr(), ty: TyPtrAs0}, tid: 0}
	}
	fi := fe.e.flatOf(tid)
	kind := fe.repKindForType(tid, fi)
	switch kind {
	case valNone:
		return valRep{kind: valNone, tid: tid}
	case valScalar:
		ty := fi.Leaves[0].Ty
		return valRep{kind: valScalar, scalar: kval{vid: fe.emitZeroScalar(ty), ty: ty}, tid: tid}
	case valTuple:
		elems := make([]kval, len(fi.Leaves))
		for k, lf := range fi.Leaves {
			elems[k] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
		}
		return valRep{kind: valTuple, elems: elems, tid: tid}
	default:
		slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
		if fe.curBB != fe.mirEntryBB[0] {
			fe.emitZeroMem(slot, fi.Size)
		} else {
			fe.emitZeroMemPrefix(slot, fi.Size)
		}
		return valRep{kind: valMem, memPtr: slot, tid: tid}
	}
}

func (fe *funcEmitter) evalScalar(vid mir.ValueID, dstTy uint16, dstUns bool) int32 {
	r := fe.evalVal(vid)
	if r.kind == valScalar {
		return fe.coerceScalar(r.scalar.vid, r.scalar.ty, dstTy, fe.isUnsigned(r.tid), dstUns)
	}
	if r.kind == valTuple && len(r.elems) > 0 {
		return fe.coerceScalar(r.elems[0].vid, r.elems[0].ty, dstTy, fe.isUnsigned(r.tid), dstUns)
	}
	if r.kind == valMem && isPtrTy(dstTy) {
		return r.memPtr
	}
	return fe.emitZeroScalar(dstTy)
}

func (fe *funcEmitter) evalCond(vid mir.ValueID) int32 {
	r := fe.evalVal(vid)
	if r.kind != valScalar {
		return fe.emitConstInt(TyI1, 0)
	}
	if r.scalar.ty == TyI1 {
		return r.scalar.vid
	}
	if isIntTy(r.scalar.ty) {
		z := fe.emitConstInt(r.scalar.ty, 0)
		return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: r.scalar.vid, arg1: z})
	}
	if isPtrTy(r.scalar.ty) {
		z := fe.emitNullPtr()
		return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: r.scalar.vid, arg1: z})
	}
	return fe.emitConstInt(TyI1, 0)
}

// shouldHoistEntryTls reports whether a non-coro, non-EH function should emit
// a single function-level __llgo2_tls_ptr() at the top of bb0 so multiple TLS
// users (lazy GC shadow-frame pushes, inline TLAB, dstack, and write barriers)
// share one TLS lookup instead of repeating __llgo2_tls_ptr / __llgo2_gc_wb_ptr.
// Functions with an eager entry __llgo2_gc_push* return TLS directly and do not
// need a separate pre-call; functions with only a single cold non-loop TLS site
// (e.g. (*operationContext).Err) keep their hot path TLS-free.
func (fe *funcEmitter) shouldHoistEntryTls() bool {
	if fe.isCoroFunc || fe.hasDwarfEH || fe.coroTlsVid >= 0 || fe.e.tp.isWasm || fe.e.tp.isEmbedded {
		return false
	}
	rpoPos := make([]int, len(fe.fn.Blocks))
	for i := range rpoPos {
		rpoPos[i] = -1
	}
	for pos, bi := range fe.rpoOrder {
		rpoPos[bi] = pos
	}
	inLoop := make([]bool, len(fe.fn.Blocks))
	for _, bi := range fe.rpoOrder {
		for _, s := range fe.fn.Blocks[bi].Succs {
			si := int(s)
			if si >= 0 && si < len(rpoPos) && rpoPos[si] >= 0 && rpoPos[si] <= rpoPos[bi] {
				// Mark blocks in [rpoPos[si]..rpoPos[bi]] as loop-resident (conservative RPO interval).
				for p := rpoPos[si]; p <= rpoPos[bi]; p++ {
					inLoop[fe.rpoOrder[p]] = true
				}
			}
		}
	}

	tlsSites := 0
	tlsInBB0 := false
	tlsInLoop := false
	wbSites := 0
	hasEntryGCPush := false
	blkHasTls := make([]bool, len(fe.fn.Blocks))

	for _, bi := range fe.rpoOrder {
		b := &fe.fn.Blocks[bi]
		if strings.Contains(b.Label, "panic") || strings.Contains(b.Label, "unwind") || strings.Contains(b.Label, "lpad") {
			continue
		}
		for _, vid := range b.Values {
			v := &fe.fn.Values[vid]
			switch v.Op {
			case mir.OpIntrinsic:
				if v.AuxSym == "llgo2.tls_ptr" || v.AuxSym == "llgo2.dstack_push" || v.AuxSym == "llgo2.dstack_pop" {
					tlsSites++
					blkHasTls[bi] = true
					if bi == 0 {
						tlsInBB0 = true
					}
					if inLoop[bi] {
						tlsInLoop = true
					}
				} else if v.AuxSym == "llgo2.wb_ptr" {
					args := fe.fn.ValueArgs(vid)
					if len(args) == 0 || !fe.isLocalAddr(args[0]) {
						wbSites++
					}
				}
			case mir.OpCall:
				if bi == 0 && strings.HasPrefix(v.AuxSym, "__llgo2_gc_push") {
					hasEntryGCPush = true
				} else if (v.AuxSym == "__llgo2_alloc_gc" || v.AuxSym == "__llgo2_alloc_gc_ext") && fe.e.optLevel >= backend.OptO2 {
					args := fe.fn.ValueArgs(vid)
					if len(args) >= 1 && fe.fn.Values[args[0]].Op == mir.OpConstInt &&
						fe.fn.Values[args[0]].AuxInt > 0 && fe.fn.Values[args[0]].AuxInt <= 128 {
						tlsSites++
						blkHasTls[bi] = true
						if bi == 0 {
							tlsInBB0 = true
						}
						if inLoop[bi] {
							tlsInLoop = true
						}
					}
				}
			case mir.OpWriteBarrier:
				args := fe.fn.ValueArgs(vid)
				if len(args) == 0 || !fe.isLocalAddr(args[0]) {
					wbSites++
				}
			}
		}
	}
	if hasEntryGCPush {
		return false
	}
	if tlsInBB0 || (tlsSites >= 1 && tlsInLoop) {
		return true
	}
	if tlsSites == 0 || tlsSites+wbSites < 2 {
		return false
	}
	// Hoist TLS to bb0 only when EVERY normal return path from bb0 passes through
	// a TLS site (i.e. hoisting never penalizes a TLS-free fast return path).
	nBlks := len(fe.fn.Blocks)
	vis := make([]bool, nBlks)
	vis[0] = true
	wl := []int{0}
	for len(wl) > 0 {
		cur := wl[len(wl)-1]
		wl = wl[:len(wl)-1]
		if blkHasTls[cur] {
			continue
		}
		b := &fe.fn.Blocks[cur]
		if b.Term == mir.TermReturn {
			return false
		}
		for _, s := range b.Succs {
			si := int(s)
			if si >= 0 && si < nBlks && !vis[si] {
				vis[si] = true
				wl = append(wl, si)
			}
		}
	}
	return true
}

func (fe *funcEmitter) getTlsPtr() int32 {
	if fe.coroTlsVid >= 0 {
		return fe.coroTlsVid
	}
	if fe.entryTlsVid >= 0 {
		return fe.entryTlsVid
	}
	if fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0 {
		return fe.cachedTlsVid
	}
	fp := fe.e.getOrDeclareProto("__llgo2_tls_ptr")
	// Cache at function level when executing along bb0's straight-line dominator
	// chain (even after OpNilCheck / WB fallthrough splits in mir block 0).
	if !fe.isCoroFunc && !fe.hasDwarfEH && fe.curMirBI == 0 && !fe.inColdSubBlock {
		v := fe.emit(bInst{
			kind:  biCall,
			op:    OpCall,
			ty:    TyPtrAs0,
			extra: uint16(fp.KirFuncIdx),
		})
		fe.entryTlsVid = v
		fe.cachedTlsBB = fe.curBB
		fe.cachedTlsVid = v
		return v
	}
	v := fe.emit(bInst{
		kind:  biCall,
		op:    OpCall,
		ty:    TyPtrAs0,
		extra: uint16(fp.KirFuncIdx),
	})
	fe.cachedTlsBB = fe.curBB
	fe.cachedTlsVid = v
	return v
}

func (fe *funcEmitter) computeDirectSRetCandidates() {
	if fe.sretPtr < 0 || fe.fp == nil || !fe.fp.GoSRet {
		return
	}
	nVals := len(fe.fn.Values)
	uses := make([]int, nVals)
	for vid := 0; vid < nVals; vid++ {
		for _, a := range fe.fn.ValueArgs(mir.ValueID(vid)) {
			if int(a) < nVals {
				uses[a]++
			}
		}
	}
	for bi := range fe.fn.Blocks {
		b := &fe.fn.Blocks[bi]
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			uses[b.Cond]++
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			uses[b.RetVal]++
		}
	}
	for bi := range fe.fn.Blocks {
		b := &fe.fn.Blocks[bi]
		if b.Term != mir.TermReturn || b.RetVal == mir.NoValue || int(b.RetVal) >= nVals {
			continue
		}
		rv := b.RetVal
		if uses[rv] != 1 {
			continue
		}
		v := &fe.fn.Values[rv]
		if int(v.Block) != bi {
			continue
		}
		// Ensure no later call/invoke in block bi could throw or alias sretPtr
		// after rv is produced (allow trailing GC pop load/store before return).
		pos := -1
		for idx, id := range b.Values {
			if id == rv {
				pos = idx
				break
			}
		}
		if pos < 0 {
			continue
		}
		safe := true
		for idx := pos + 1; idx < len(b.Values); idx++ {
			op := fe.fn.Values[b.Values[idx]].Op
			switch op {
			case mir.OpCall, mir.OpForeignCall, mir.OpCallClosure, mir.OpCallIndirect, mir.OpIfaceInvoke, mir.OpCoroSuspend:
				safe = false
			}
			if !safe {
				break
			}
		}
		if !safe {
			continue
		}
		if v.Op == mir.OpPackTuple {
			if fe.directSRetPack == nil {
				fe.directSRetPack = make(map[mir.ValueID]bool)
			}
			fe.directSRetPack[rv] = true
		} else if v.Op == mir.OpCall {
			if fe.directSRetCall == nil {
				fe.directSRetCall = make(map[mir.ValueID]bool)
			}
			fe.directSRetCall[rv] = true
		}
	}
}

func (fe *funcEmitter) emitMIRBlockBody(bi int) {
	b := &fe.fn.Blocks[bi]
	fe.curMirBI = bi
	fe.inColdSubBlock = false
	fe.curBB = fe.mirEntryBB[bi]
	fe.cachedTlsBB = -1
	fe.cachedTlsVid = -1

	// L8: Hoist a single __llgo2_tls_ptr() at the top of bb0's instruction body
	// (strictly after all OpStackSlot prefixInsts) when pre-scan confirms >=2 TLS
	// sites, loop-resident TLS, or TLS + write barriers.
	if bi == 0 && fe.hoistEntryTls && fe.entryTlsVid < 0 {
		fp := fe.e.getOrDeclareProto("__llgo2_tls_ptr")
		v := fe.emit(bInst{
			kind:  biCall,
			op:    OpCall,
			ty:    TyPtrAs0,
			extra: uint16(fp.KirFuncIdx),
		})
		fe.entryTlsVid = v
		fe.cachedTlsBB = fe.curBB
		fe.cachedTlsVid = v
	}

	// L5: Emit any zero-initializations sunk to this block before its instructions.
	if sunk := fe.sunkZeroAllocs[bi]; len(sunk) > 0 {
		for _, za := range sunk {
			fe.emitZeroMem(za.slot, za.size)
		}
	}

	for _, vid := range b.Values {
		v := &fe.fn.Values[vid]
		args := fe.fn.ValueArgs(vid)

		switch v.Op {
		case mir.OpInitMem, mir.OpParam, mir.OpAlloc, mir.OpPhi,
			mir.OpConstInt, mir.OpConstBool, mir.OpConstFloat, mir.OpConstNil,
			mir.OpConstString, mir.OpConstComplex, mir.OpGlobalAddr:
			continue

		case mir.OpFieldAddr:
			if len(args) >= 1 {
				base := fe.evalScalar(args[0], TyPtrAs0, true)
				fi := fe.e.flatOf(v.Type)
				var off int64
				idx := int(v.AuxInt)
				if idx >= 0 && idx < len(fi.FieldOff) {
					off = fi.FieldOff[idx]
				} else if v.Type != 0 && int(v.Type) < len(fe.e.unit.Types) {
					td := &fe.e.unit.Types[v.Type]
					if td.Kind == hir.TypeArray && td.Elem != 0 {
						off = int64(idx) * fe.e.flatOf(td.Elem).Size
					}
				}
				p := fe.emitPtrAddConst(base, off)
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			}

		case mir.OpPtrIndex:
			if len(args) >= 2 {
				base := fe.evalScalar(args[0], TyPtrAs0, true)
				idxVal := fe.evalScalar(args[1], fe.e.tp.ptrIntTy, fe.isUnsigned(fe.fn.Values[args[1]].Type))
				var stride int64 = 1
				if v.AuxInt != 1 && v.AuxInt != 2 {
					if sz := fe.e.flatOf(v.Type).Size; sz > 0 {
						stride = sz
					}
				}
				byteOff := idxVal
				if stride != 1 {
					sc := fe.emitConstInt(fe.e.tp.ptrIntTy, uint64(stride))
					byteOff = fe.emit(bInst{kind: biPlain, op: OpMul, flags: FlagWrap, ty: fe.e.tp.ptrIntTy, arg0: idxVal, arg1: sc})
				}
				p := fe.emit(bInst{kind: biPlain, op: OpPtrAdd, ty: TyPtrAs0, arg0: base, arg1: byteOff})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			}

		case mir.OpFieldExtract, mir.OpExtractTuple:
			if len(args) >= 1 {
				agg := fe.evalVal(args[0])
				aggFi := fe.e.flatOf(fe.fn.Values[args[0]].Type)
				dstFi := fe.e.flatOf(v.Type)
				dstKind := fe.repKindForType(v.Type, dstFi)
				idx := int(v.AuxInt)
				switch agg.kind {
				case valTuple:
					if idx >= 0 && idx < len(aggFi.FieldRange) {
						rng := aggFi.FieldRange[idx]
						if rng.Start+rng.Count <= len(agg.elems) {
							sub := agg.elems[rng.Start : rng.Start+rng.Count]
							if dstKind == valNone || len(sub) == 0 {
								fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
							} else if dstKind == valScalar {
								cv := fe.coerceScalar(sub[0].vid, sub[0].ty, dstFi.Leaves[0].Ty, false, fe.isUnsigned(v.Type))
								fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: v.Type}
							} else {
								cp := append([]kval(nil), sub...)
								fe.vals[vid] = valRep{kind: valTuple, elems: cp, tid: v.Type}
							}
						} else {
							fe.vals[vid] = fe.materializeZero(v.Type)
						}
					} else if idx >= 0 && idx < len(agg.elems) {
						// Fallback for synthetic multi-return tuple without FieldRange.
						el := agg.elems[idx]
						if dstKind == valScalar {
							cv := fe.coerceScalar(el.vid, el.ty, dstFi.Leaves[0].Ty, false, fe.isUnsigned(v.Type))
							fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: v.Type}
						} else {
							fe.vals[vid] = valRep{kind: valScalar, scalar: el, tid: v.Type}
						}
					} else {
						fe.vals[vid] = fe.materializeZero(v.Type)
					}
				case valMem:
					var fOff int64
					if idx >= 0 && idx < len(aggFi.FieldOff) {
						fOff = aggFi.FieldOff[idx]
					} else if fe.fn.Values[args[0]].Type != 0 {
						td := &fe.e.unit.Types[fe.fn.Values[args[0]].Type]
						if td.Kind == hir.TypeArray && td.Elem != 0 {
							fOff = int64(idx) * fe.e.flatOf(td.Elem).Size
						}
					}
					fp := fe.emitPtrAddConst(agg.memPtr, fOff)
					fe.vals[vid] = fe.emitLoadFromPtr(fp, v.Type, dstFi, false)
				case valScalar:
					if idx == 0 && dstKind == valScalar {
						cv := fe.coerceScalar(agg.scalar.vid, agg.scalar.ty, dstFi.Leaves[0].Ty, fe.isUnsigned(agg.tid), fe.isUnsigned(v.Type))
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: v.Type}
					} else {
						fe.vals[vid] = fe.materializeZero(v.Type)
					}
				default:
					fe.vals[vid] = fe.materializeZero(v.Type)
				}
			}

		case mir.OpPackTuple:
			fi := fe.e.flatOf(v.Type)
			if len(args) == 0 {
				fe.vals[vid] = fe.materializeZero(v.Type)
				continue
			}
			kind := fe.repKindForType(v.Type, fi)
			if kind == valNone && v.Type == 0 {
				// Synthetic untyped multi-return pack.
				// When the enclosing function uses GoSRet or any arg is valMem
				// (e.g., returning `(largeStruct, error)`), pack into a stack slot
				// matching fe.fp.RetFieldOff / OrigRetTids so storeRetValToSRet
				// preserves all bytes instead of dropping valMem operands.
				hasMemArg := fe.fp != nil && fe.fp.GoSRet
				argReps := make([]valRep, len(args))
				for k, a := range args {
					argReps[k] = fe.evalVal(a)
					if argReps[k].kind == valMem {
						hasMemArg = true
					}
				}
				if hasMemArg {
					var totalSize, totalAlign int64 = 0, 1
					offsets := make([]int64, len(args))
					tids := make([]hir.TypeID, len(args))
					if fe.fp != nil && fe.fp.GoSRet && len(fe.fp.RetFieldOff) == len(args) {
						totalSize = fe.fp.RetSize
						totalAlign = fe.fp.RetAlign
						copy(offsets, fe.fp.RetFieldOff)
						for k := range args {
							if k < len(fe.fp.OrigRetTids) {
								tids[k] = fe.fp.OrigRetTids[k]
							}
							if tids[k] == 0 {
								tids[k] = fe.fn.Values[args[k]].Type
							}
						}
					} else {
						for k, a := range args {
							tid := fe.fn.Values[a].Type
							tids[k] = tid
							afi := fe.e.flatOf(tid)
							al := afi.Align
							if al < 1 {
								al = 1
							}
							if al > totalAlign {
								totalAlign = al
							}
							totalSize = alignUp64(totalSize, al)
							offsets[k] = totalSize
							totalSize += afi.Size
						}
						totalSize = alignUp64(totalSize, totalAlign)
					}
					var slot int32
					if fe.directSRetPack[vid] && fe.sretPtr >= 0 && fe.fp != nil && fe.fp.GoSRet && len(fe.fp.RetFieldOff) == len(args) {
						slot = fe.sretPtr
					} else {
						slot = fe.emitEntryStackSlot(totalSize, totalAlign)
					}
					for k, ar := range argReps {
						fp := fe.emitPtrAddConst(slot, offsets[k])
						fe.emitStoreToPtr(fp, ar, tids[k], false)
					}
					fe.vals[vid] = valRep{kind: valMem, memPtr: slot, tid: v.Type}
					continue
				}
				var elems []kval
				for _, ar := range argReps {
					switch ar.kind {
					case valScalar:
						elems = append(elems, ar.scalar)
					case valTuple:
						elems = append(elems, ar.elems...)
					}
				}
				if len(elems) == 1 {
					fe.vals[vid] = valRep{kind: valScalar, scalar: elems[0], tid: v.Type}
				} else if len(elems) > 1 {
					fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
				} else {
					fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
				}
				continue
			}
			switch kind {
			case valNone:
				fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
			case valScalar:
				fe.vals[vid] = valRep{
					kind:   valScalar,
					scalar: kval{vid: fe.evalScalar(args[0], fi.Leaves[0].Ty, fe.isUnsigned(v.Type)), ty: fi.Leaves[0].Ty},
					tid:    v.Type,
				}
			case valTuple:
				elems := make([]kval, 0, len(fi.Leaves))
				for k, a := range args {
					if k >= len(fi.FieldRange) {
						break
					}
					rng := fi.FieldRange[k]
					if rng.Count == 0 {
						continue
					}
					ar := fe.evalVal(a)
					targetLeaves := fi.Leaves[rng.Start : rng.Start+rng.Count]
					elems = append(elems, fe.flattenValToLeaves(ar, targetLeaves)...)
				}
				for len(elems) < len(fi.Leaves) {
					lf := fi.Leaves[len(elems)]
					elems = append(elems, kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty})
				}
				fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
			case valMem:
				var slot int32
				if fe.directSRetPack[vid] && fe.sretPtr >= 0 && fe.fp != nil && fe.fp.GoSRet && fi.Size == fe.fp.RetSize {
					slot = fe.sretPtr
				} else {
					slot = fe.emitEntryStackSlot(fi.Size, fi.Align)
				}
				td := fe.typeDesc(v.Type)
				for k, a := range args {
					var fOff int64
					var fTid hir.TypeID
					if k < len(fi.FieldOff) {
						fOff = fi.FieldOff[k]
					}
					if td != nil {
						switch td.Kind {
						case hir.TypeStruct, hir.TypeTuple:
							if k < len(td.Fields) {
								fTid = td.Fields[k].Type
							}
						case hir.TypeArray:
							fTid = td.Elem
							fOff = int64(k) * fe.e.flatOf(td.Elem).Size
						}
					}
					ar := fe.evalVal(a)
					if fTid == 0 && !(ar.kind == valScalar && isPtrTy(ar.scalar.ty)) {
						fTid = fe.fn.Values[a].Type
					}
					fp := fe.emitPtrAddConst(slot, fOff)
					fe.emitStoreToPtr(fp, ar, fTid, false)
				}
				fe.vals[vid] = valRep{kind: valMem, memPtr: slot, tid: v.Type}
			}

		case mir.OpSelect:
			if len(args) >= 3 {
				cond := fe.evalCond(args[0])
				tr := fe.evalVal(args[1])
				fr := fe.evalVal(args[2])
				fi := fe.e.flatOf(v.Type)
				kind := fe.repKindForType(v.Type, fi)
				switch kind {
				case valNone:
					fe.vals[vid] = valRep{kind: valNone, tid: v.Type}
				case valScalar:
					ty := fi.Leaves[0].Ty
					tv := fe.evalScalar(args[1], ty, fe.isUnsigned(v.Type))
					fv := fe.evalScalar(args[2], ty, fe.isUnsigned(v.Type))
					sv := fe.emit(bInst{kind: biSelect, op: OpSelect, ty: ty, poolArgs: []int32{cond, tv, fv}})
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: sv, ty: ty}, tid: v.Type}
				case valTuple:
					tl := fe.flattenValToLeaves(tr, fi.Leaves)
					fl := fe.flattenValToLeaves(fr, fi.Leaves)
					elems := make([]kval, len(fi.Leaves))
					for k, lf := range fi.Leaves {
						sv := fe.emit(bInst{kind: biSelect, op: OpSelect, ty: lf.Ty, poolArgs: []int32{cond, tl[k].vid, fl[k].vid}})
						elems[k] = kval{vid: sv, ty: lf.Ty}
					}
					fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: v.Type}
				case valMem:
					tp := fe.ensureValMemPtr(tr, fi)
					fp := fe.ensureValMemPtr(fr, fi)
					sv := fe.emit(bInst{kind: biSelect, op: OpSelect, ty: TyPtrAs0, poolArgs: []int32{cond, tp, fp}})
					fe.vals[vid] = valRep{kind: valMem, memPtr: sv, tid: v.Type}
				}
			}

		case mir.OpLoad:
			if len(args) >= 1 {
				ptr := fe.evalScalar(args[0], TyPtrAs0, true)
				vol := false
				if (v.Flags & mir.FlagVolatile) != 0 {
					isIntDefer := fe.fn.Values[args[0]].Op == mir.OpAlloc && strings.HasPrefix(fe.fn.Values[args[0]].AuxSym, ".defer_")
					if !fe.hasDwarfEH || !isIntDefer {
						vol = true
					}
				}
				if v.Type == 0 {
					lv := fe.emitLoadScalar(ptr, fe.e.tp.wordTy, vol)
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: lv, ty: fe.e.tp.wordTy}, tid: 0}
				} else {
					fi := fe.e.flatOf(v.Type)
					var mask uint64
					if int(vid) < len(fe.loadLeafMask) {
						mask = fe.loadLeafMask[vid]
					}
					fe.vals[vid] = fe.emitLoadFromPtrMasked(ptr, v.Type, fi, vol, mask)
				}
			}

		case mir.OpStore, mir.OpWriteBarrier:
			if len(args) >= 2 {
				ptr := fe.evalScalar(args[0], TyPtrAs0, true)
				valTid := fe.fn.Values[args[1]].Type
				valR := fe.evalVal(args[1])
				if valR.kind == valNone {
					continue
				}
				isWB := v.Op == mir.OpWriteBarrier && fe.e.tp.isNativeGoGC && !fe.isLocalAddr(args[0])
				vol := false
				if (v.Flags & mir.FlagVolatile) != 0 {
					isIntDefer := fe.fn.Values[args[0]].Op == mir.OpAlloc && strings.HasPrefix(fe.fn.Values[args[0]].AuxSym, ".defer_")
					if !fe.hasDwarfEH || !isIntDefer {
						vol = true
					}
				}
				var storeTid hir.TypeID
				if valR.kind == valScalar {
					if fe.fn.Values[args[0]].Op == mir.OpAlloc && fe.fn.Values[args[0]].Type != 0 {
						allocFi := fe.e.flatOf(fe.fn.Values[args[0]].Type)
						if !allocFi.IsAgg && len(allocFi.Leaves) == 1 {
							storeTid = fe.fn.Values[args[0]].Type
						}
					}
				} else {
					storeTid = valTid
				}
				if isWB {
					fe.emitWBStore(ptr, valR, valTid, storeTid, vol)
				} else {
					fe.emitStoreToPtr(ptr, valR, storeTid, vol)
				}
			}

		case mir.OpConvert:
			if len(args) >= 1 {
				dstFi := fe.e.flatOf(v.Type)
				if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
					dstTy := dstFi.Leaves[0].Ty
					cv := fe.evalScalar(args[0], dstTy, fe.isUnsigned(v.Type))
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstTy}, tid: v.Type}
				} else {
					fe.vals[vid] = fe.evalVal(args[0])
				}
			}

		case mir.OpAdd, mir.OpSub, mir.OpMul, mir.OpDiv, mir.OpRem,
			mir.OpBitAnd, mir.OpBitOr, mir.OpBitXor, mir.OpShl, mir.OpShr:
			fe.emitBinOp(vid, v, args)

		case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq:
			fe.emitCmpOp(vid, v, args)

		case mir.OpNeg:
			if len(args) >= 1 {
				fi := fe.e.flatOf(v.Type)
				if !fi.IsAgg && len(fi.Leaves) == 1 {
					ty := fi.Leaves[0].Ty
					x := fe.evalScalar(args[0], ty, fe.isUnsigned(v.Type))
					if isFloatTy(ty) {
						nv := fe.emit(bInst{kind: biPlain, op: OpFNeg, ty: ty, arg0: x})
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: nv, ty: ty}, tid: v.Type}
					} else if intBitWidth(ty) < 32 {
						xw := fe.coerceScalar(x, ty, TyI32, false, false)
						nw := fe.emit(bInst{kind: biPlain, op: OpNeg, flags: FlagWrap, ty: TyI32, arg0: xw})
						nv := fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: ty, arg0: nw})
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: nv, ty: ty}, tid: v.Type}
					} else {
						nv := fe.emit(bInst{kind: biPlain, op: OpNeg, flags: FlagWrap, ty: ty, arg0: x})
						fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: nv, ty: ty}, tid: v.Type}
					}
				}
			}

		case mir.OpNot:
			if len(args) >= 1 {
				c := fe.evalCond(args[0])
				cw := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: c})
				z := fe.emitConstInt(TyI32, 0)
				res := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: cw, arg1: z})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
			}

		case mir.OpPreemptCheck:
			if v.AuxInt <= 0 || fe.e.optLevel < backend.OptO2 {
				fe.emitPreemptCheck()
			}

		case mir.OpGoSpawn:
			if len(args) >= 3 {
				fv := fe.evalScalar(args[0], TyPtrAs0, true)
				env := fe.evalScalar(args[1], TyPtrAs0, true)
				fnPtr := fe.emitLoadScalar(fv, TyPtrAs0, false)
				fp := fe.e.getOrDeclareProto("__llgo2_g_spawn")
				fe.emitCallOrInvoke(fp, []int32{fnPtr, env}, bi, nil, 0, 0)
			}

		case mir.OpIntrinsic:
			fe.emitIntrinsic(vid, v, args)

		case mir.OpCall, mir.OpForeignCall:
			fe.emitDirectCall(vid, v, args, bi)

		case mir.OpCallClosure:
			fe.emitIndirectCall(vid, v, args, bi, true)

		case mir.OpCallIndirect:
			fe.emitIndirectCall(vid, v, args, bi, false)
		}
	}

	fe.mirExitBB[bi] = fe.curBB
}

func (fe *funcEmitter) emitMIRBlockTerm(bi int, entryParams []int32) {
	if fe.skippedSwitchBlks[bi] {
		return
	}
	b := &fe.fn.Blocks[bi]
	fe.curBB = fe.mirExitBB[bi]

	switch b.Term {
	case mir.TermJump:
		tgt := int(b.Succs[0])
		eArgs := fe.resolvePhiEdgeArgs(bi, tgt)
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btJmp,
			target0: fe.mirEntryBB[tgt],
			args0:   eArgs,
		}
	case mir.TermBranch:
		if fe.tryEmitRangeGuardedSwitch(bi) || fe.tryEmitSwitchChain(bi) {
			return
		}
		cond := fe.evalCond(b.Cond)
		t0 := int(b.Succs[0])
		t1 := int(b.Succs[1])
		a0 := fe.resolvePhiEdgeArgs(bi, t0)
		a1 := fe.resolvePhiEdgeArgs(bi, t1)
		fe.blocks[fe.curBB].term = bTerm{
			kind:    btBr,
			cond:    cond,
			target0: fe.mirEntryBB[t0],
			target1: fe.mirEntryBB[t1],
			args0:   a0,
			args1:   a1,
		}
	case mir.TermReturn:
		if fe.fp.GoSRet {
			sretPtr := entryParams[0]
			if b.RetVal != mir.NoValue {
				rv := fe.evalVal(b.RetVal)
				fe.storeRetValToSRet(sretPtr, rv)
			} else {
				fe.emitZeroMem(sretPtr, fe.fp.RetSize)
			}
			fe.blocks[fe.curBB].term = bTerm{kind: btRet}
		} else if len(fe.fp.KirRetTys) == 0 {
			fe.blocks[fe.curBB].term = bTerm{kind: btRet}
		} else if b.RetVal != mir.NoValue {
			rv := fe.evalVal(b.RetVal)
			retVals := fe.flattenValToRetTys(rv, fe.fp.KirRetTys)
			fe.blocks[fe.curBB].term = bTerm{kind: btRet, args0: retVals}
		} else {
			retVals := make([]int32, len(fe.fp.KirRetTys))
			for i, rty := range fe.fp.KirRetTys {
				retVals[i] = fe.emitZeroScalar(rty)
			}
			fe.blocks[fe.curBB].term = bTerm{kind: btRet, args0: retVals}
		}
	default:
		fe.blocks[fe.curBB].term = bTerm{kind: btUnreachable}
	}
}

func (fe *funcEmitter) resolvePhiEdgeArgs(predMIR, succMIR int) []int32 {
	phis := fe.phisByMIR[succMIR]
	if len(phis) == 0 {
		return nil
	}
	var out []int32
	for _, ph := range phis {
		var argVid mir.ValueID = mir.NoValue
		for pi, p := range ph.preds {
			if int(p) == predMIR && pi < len(ph.origArgs) {
				argVid = ph.origArgs[pi]
				break
			}
		}
		var ar valRep
		if argVid != mir.NoValue {
			ar = fe.evalVal(argVid)
		}
		switch ph.kind {
		case valScalar:
			ty := ph.leaves[0].Ty
			if ar.kind == valScalar {
				out = append(out, fe.coerceScalar(ar.scalar.vid, ar.scalar.ty, ty, fe.isUnsigned(ar.tid), fe.isUnsigned(ph.tid)))
			} else {
				out = append(out, fe.emitZeroScalar(ty))
			}
		case valTuple:
			els := fe.flattenValToLeaves(ar, ph.leaves)
			for _, el := range els {
				out = append(out, el.vid)
			}
		case valMem:
			fi := fe.e.flatOf(ph.tid)
			out = append(out, fe.ensureValMemPtr(ar, fi))
		}
	}
	return out
}

func (fe *funcEmitter) emitEHLpadBlock() {
	fe.curBB = fe.ehLpadBB
	excPtr := fe.emit(bInst{kind: biPlain, op: OpLandingPad, flags: LPadCatchAll, ty: TyPtrAs0, extra: 0})
	sel := fe.emit(bInst{kind: biPlain, op: OpLandingPad, flags: 0, ty: TyI32, extra: 1})
	// Pass NULL for defer_fp (see design note: Kova AArch64 prologue saves x29
	// without chaining `mov x29, sp`, and rt_panic_eh.c skips FP chain check
	// cleanly when defer_fp == NULL).
	nullFP := fe.emitNullPtr()
	enterFP := fe.e.getOrDeclareProto("__llgo2_eh_enter_lpad")
	fe.emit(bInst{
		kind:     biCall,
		op:       OpCall,
		ty:       TyVoid,
		extra:    uint16(enterFP.KirFuncIdx),
		poolArgs: []int32{fe.ehCatchPtr, excPtr, nullFP, sel},
	})

	// Pass zero arguments for any block params on ehUnwindBlk.
	unwMIR := int(fe.ehUnwindBlk)
	unwBB := fe.mirEntryBB[unwMIR]
	var zArgs []int32
	for _, bp := range fe.blocks[unwBB].params {
		zArgs = append(zArgs, fe.emitZeroScalar(bp.ty))
	}
	fe.blocks[fe.curBB].term = bTerm{
		kind:    btJmp,
		target0: unwBB,
		args0:   zArgs,
	}
}

func (fe *funcEmitter) flattenValToLeaves(r valRep, leaves []flatLeaf) []kval {
	out := make([]kval, len(leaves))
	switch r.kind {
	case valScalar:
		if len(leaves) > 0 {
			out[0] = kval{
				vid: fe.coerceScalar(r.scalar.vid, r.scalar.ty, leaves[0].Ty, fe.isUnsigned(r.tid), false),
				ty:  leaves[0].Ty,
			}
			for i := 1; i < len(leaves); i++ {
				out[i] = kval{vid: fe.emitZeroScalar(leaves[i].Ty), ty: leaves[i].Ty}
			}
		}
	case valTuple:
		for i, lf := range leaves {
			if i < len(r.elems) {
				out[i] = kval{
					vid: fe.coerceScalar(r.elems[i].vid, r.elems[i].ty, lf.Ty, false, false),
					ty:  lf.Ty,
				}
			} else {
				out[i] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
			}
		}
	case valMem:
		for i, lf := range leaves {
			p := fe.emitPtrAddConst(r.memPtr, lf.Offset)
			v := fe.emitLoadScalar(p, lf.Ty, false)
			out[i] = kval{vid: v, ty: lf.Ty}
		}
	default:
		for i, lf := range leaves {
			out[i] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
		}
	}
	return out
}

func (fe *funcEmitter) flattenValToRetTys(r valRep, retTys []uint16) []int32 {
	out := make([]int32, len(retTys))
	switch r.kind {
	case valScalar:
		out[0] = fe.coerceScalar(r.scalar.vid, r.scalar.ty, retTys[0], fe.isUnsigned(r.tid), false)
		for i := 1; i < len(retTys); i++ {
			out[i] = fe.emitZeroScalar(retTys[i])
		}
	case valTuple:
		for i, rty := range retTys {
			if i < len(r.elems) {
				out[i] = fe.coerceScalar(r.elems[i].vid, r.elems[i].ty, rty, false, false)
			} else {
				out[i] = fe.emitZeroScalar(rty)
			}
		}
	case valMem:
		for i, rty := range retTys {
			var off int64
			if i < len(fe.fp.RetLeaves) {
				off = fe.fp.RetLeaves[i].Offset
			}
			p := fe.emitPtrAddConst(r.memPtr, off)
			out[i] = fe.emitLoadScalar(p, rty, false)
		}
	default:
		for i, rty := range retTys {
			out[i] = fe.emitZeroScalar(rty)
		}
	}
	return out
}

func (fe *funcEmitter) storeRetValToSRet(sretPtr int32, r valRep) {
	switch r.kind {
	case valNone:
		fe.emitZeroMem(sretPtr, fe.fp.RetSize)
	case valMem:
		if r.memPtr == sretPtr {
			return
		}
		n := fe.emitConstInt(TyI64, uint64(fe.fp.RetSize))
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{sretPtr, r.memPtr, n}})
	case valScalar:
		if len(fe.fp.RetLeaves) > 0 {
			lf := fe.fp.RetLeaves[0]
			cv := fe.coerceScalar(r.scalar.vid, r.scalar.ty, lf.Ty, fe.isUnsigned(r.tid), false)
			p := fe.emitPtrAddConst(sretPtr, lf.Offset)
			fe.emitStoreScalar(p, cv, lf.Ty, false)
		}
	case valTuple:
		for i, lf := range fe.fp.RetLeaves {
			p := fe.emitPtrAddConst(sretPtr, lf.Offset)
			var sv int32
			if i < len(r.elems) {
				sv = fe.coerceScalar(r.elems[i].vid, r.elems[i].ty, lf.Ty, false, false)
			} else {
				sv = fe.emitZeroScalar(lf.Ty)
			}
			fe.emitStoreScalar(p, sv, lf.Ty, false)
		}
	}
}

func (fe *funcEmitter) ensureValMemPtr(r valRep, fi typeFlatInfo) int32 {
	if r.kind == valMem {
		return r.memPtr
	}
	slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
	fe.emitStoreToPtr(slot, r, r.tid, false)
	return slot
}

// computeLoadLeafMask identifies non-volatile valTuple OpLoads (structs, tuples,
// slices, strings, interfaces with 2..64 scalar leaves) whose ONLY uses in the
// entire function are OpFieldExtract / OpExtractTuple, recording the bitmask of
// leaf slots actually read so emitLoadFromPtrMasked skips dead field memory loads.
func (fe *funcEmitter) computeLoadLeafMask() {
	nVals := len(fe.fn.Values)
	if nVals == 0 {
		return
	}
	mask := make([]uint64, nVals)
	isCand := make([]bool, nVals)
	anyCand := false
	for i := range fe.fn.Values {
		v := &fe.fn.Values[i]
		if v.Op != mir.OpLoad || (v.Flags&mir.FlagVolatile) != 0 || v.Type == 0 {
			continue
		}
		fi := fe.e.flatOf(v.Type)
		if fe.repKindForType(v.Type, fi) == valTuple && len(fi.Leaves) > 1 && len(fi.Leaves) <= 64 && len(fi.FieldRange) > 0 {
			isCand[i] = true
			anyCand = true
		}
	}
	if !anyCand {
		return
	}
	// Precompute liveness of each SSA value so dead OpFieldExtract/OpExtractTuple
	// nodes (e.g. from mem2reg whole-struct splits where only 1 field is read) do
	// not pull unused struct fields into mask[a].
	valUsed := make([]bool, nVals)
	for bi := range fe.fn.Blocks {
		b := &fe.fn.Blocks[bi]
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			valUsed[b.Cond] = true
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			valUsed[b.RetVal] = true
		}
		for _, vid := range b.Values {
			u := &fe.fn.Values[vid]
			if u.Op == mir.OpPhi && (u.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fe.fn.ValueArgs(vid)
			nData := len(args)
			if u.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				if a := args[k]; int(a) < nVals {
					valUsed[a] = true
				}
			}
		}
	}
	const fullMask = ^uint64(0)
	for bi := range fe.fn.Blocks {
		b := &fe.fn.Blocks[bi]
		if b.Cond != mir.NoValue && int(b.Cond) < nVals && isCand[b.Cond] {
			mask[b.Cond] = fullMask
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals && isCand[b.RetVal] {
			mask[b.RetVal] = fullMask
		}
		for _, vid := range b.Values {
			u := &fe.fn.Values[vid]
			if u.Op == mir.OpPhi && (u.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fe.fn.ValueArgs(vid)
			nData := len(args)
			if u.Op.RequiresMem() && nData > 0 {
				nData--
			}
			for k := 0; k < nData; k++ {
				a := args[k]
				if int(a) >= nVals || !isCand[a] || mask[a] == fullMask {
					continue
				}
				if (u.Op == mir.OpFieldExtract || u.Op == mir.OpExtractTuple) && k == 0 {
					if !valUsed[vid] {
						continue
					}
					fi := fe.e.flatOf(fe.fn.Values[a].Type)
					idx := int(u.AuxInt)
					if idx >= 0 && idx < len(fi.FieldRange) {
						rng := fi.FieldRange[idx]
						for j := rng.Start; j < rng.Start+rng.Count && j < 64; j++ {
							mask[a] |= uint64(1) << uint(j)
						}
						continue
					}
				}
				mask[a] = fullMask
			}
		}
	}
	fe.loadLeafMask = mask
}

func (fe *funcEmitter) emitLoadFromPtrMasked(ptr int32, tid hir.TypeID, fi typeFlatInfo, vol bool, leafMask uint64) valRep {
	kind := fe.repKindForType(tid, fi)
	if kind != valTuple || vol || leafMask == 0 || leafMask == ^uint64(0) {
		return fe.emitLoadFromPtr(ptr, tid, fi, vol)
	}
	elems := make([]kval, len(fi.Leaves))
	for k, lf := range fi.Leaves {
		if k < 64 && (leafMask&(uint64(1)<<uint(k))) == 0 {
			elems[k] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
			continue
		}
		p := fe.emitPtrAddConst(ptr, lf.Offset)
		v := fe.emitLoadScalar(p, lf.Ty, vol)
		elems[k] = kval{vid: v, ty: lf.Ty}
	}
	return valRep{kind: valTuple, elems: elems, tid: tid}
}

func (fe *funcEmitter) emitLoadFromPtr(ptr int32, tid hir.TypeID, fi typeFlatInfo, vol bool) valRep {
	kind := fe.repKindForType(tid, fi)
	switch kind {
	case valNone:
		return valRep{kind: valNone, tid: tid}
	case valScalar:
		ty := fi.Leaves[0].Ty
		v := fe.emitLoadScalar(ptr, ty, vol)
		return valRep{kind: valScalar, scalar: kval{vid: v, ty: ty}, tid: tid}
	case valTuple:
		elems := make([]kval, len(fi.Leaves))
		for k, lf := range fi.Leaves {
			p := fe.emitPtrAddConst(ptr, lf.Offset)
			v := fe.emitLoadScalar(p, lf.Ty, vol)
			elems[k] = kval{vid: v, ty: lf.Ty}
		}
		return valRep{kind: valTuple, elems: elems, tid: tid}
	default:
		slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
		n := fe.emitConstInt(TyI64, uint64(fi.Size))
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{slot, ptr, n}})
		return valRep{kind: valMem, memPtr: slot, tid: tid}
	}
}

func (fe *funcEmitter) emitStoreToPtr(ptr int32, r valRep, dstTid hir.TypeID, vol bool) {
	if r.kind == valNone {
		return
	}
	dstFi := fe.e.flatOf(dstTid)
	switch r.kind {
	case valScalar:
		ty := r.scalar.ty
		val := r.scalar.vid
		if dstTid != 0 && !dstFi.IsAgg && len(dstFi.Leaves) == 1 && dstFi.Leaves[0].Ty != ty {
			ty = dstFi.Leaves[0].Ty
			val = fe.coerceScalar(r.scalar.vid, r.scalar.ty, ty, fe.isUnsigned(r.tid), fe.isUnsigned(dstTid))
		}
		fe.emitStoreScalar(ptr, val, ty, vol)
	case valTuple:
		leaves := dstFi.Leaves
		if len(leaves) == 0 && r.tid != 0 {
			leaves = fe.e.flatOf(r.tid).Leaves
		}
		for k, el := range r.elems {
			var off int64
			ty := el.ty
			if k < len(leaves) {
				off = leaves[k].Offset
				ty = leaves[k].Ty
			} else {
				off = int64(k) * 8
			}
			v := fe.coerceScalar(el.vid, el.ty, ty, false, false)
			p := fe.emitPtrAddConst(ptr, off)
			fe.emitStoreScalar(p, v, ty, vol)
		}
	case valMem:
		sz := dstFi.Size
		if sz == 0 && r.tid != 0 {
			sz = fe.e.flatOf(r.tid).Size
		}
		if sz > 0 {
			n := fe.emitConstInt(TyI64, uint64(sz))
			fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinMemcpy, poolArgs: []int32{ptr, r.memPtr, n}})
		}
	}
}

func (fe *funcEmitter) emitZeroMem(ptr int32, size int64) {
	if size <= 0 {
		return
	}
	if size <= 64 {
		var off int64
		for off+8 <= size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI64, 0), TyI64, false)
			off += 8
		}
		if off+4 <= size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI32, 0), TyI32, false)
			off += 4
		}
		if off+2 <= size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI16, 0), TyI16, false)
			off += 2
		}
		if off < size {
			fe.emitStoreScalar(fe.emitPtrAddConst(ptr, off), fe.emitConstInt(TyI8, 0), TyI8, false)
		}
		return
	}
	fp := fe.e.getOrDeclareProto("__llgo2_memclr")
	n := fe.emitConstInt(TyI64, uint64(size))
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{ptr, n}})
}

// constIntOf extracts a compile-time constant integer from vid (peeling safe
// integer OpConvert chains, e.g. emitToI64 wrapping OpConstInt).
func (fe *funcEmitter) constIntOf(vid mir.ValueID) (int64, bool) {
	cur := vid
	for step := 0; step < 6 && int(cur) < len(fe.fn.Values); step++ {
		v := &fe.fn.Values[cur]
		if v.Op == mir.OpConstInt {
			return v.AuxInt, true
		}
		if v.Op == mir.OpConvert {
			args := fe.fn.ValueArgs(cur)
			if len(args) == 1 {
				cur = args[0]
				continue
			}
		}
		break
	}
	return 0, false
}

// emitInlineZeroBytes zeros size bytes at ptr using inline stores (1..64 bytes),
// avoiding out-of-line __llgo2_memclr calls on small Go struct literals.
func (fe *funcEmitter) emitInlineZeroBytes(ptr int32, size int64, align uint16) {
	if size <= 0 {
		return
	}
	if align == 0 {
		align = 1
	}
	storeChunk := func(off int64, ty uint16, chunkBytes uint16) {
		al := align
		if al > chunkBytes {
			al = chunkBytes
		}
		p := fe.emitPtrAddConst(ptr, off)
		z := fe.emitConstInt(ty, 0)
		fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: al, arg0: p, arg1: z})
	}
	var off int64
	for off+8 <= size {
		storeChunk(off, TyI64, 8)
		off += 8
	}
	if off+4 <= size {
		storeChunk(off, TyI32, 4)
		off += 4
	}
	if off+2 <= size {
		storeChunk(off, TyI16, 2)
		off += 2
	}
	if off < size {
		storeChunk(off, TyI8, 1)
	}
}

// emitInlineCopyBytes copies size bytes from src to dst using inline loads
// followed by inline stores (load-all-then-store-all is overlap-safe for memmove).
func (fe *funcEmitter) emitInlineCopyBytes(dst, src int32, size int64) {
	if size <= 0 {
		return
	}
	type chunk struct {
		off int64
		ty  uint16
		val int32
	}
	var chunks [6]chunk
	nc := 0
	var off int64
	for off+8 <= size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI64, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI64, val: v}
		nc++
		off += 8
	}
	if off+4 <= size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI32, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI32, val: v}
		nc++
		off += 4
	}
	if off+2 <= size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI16, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI16, val: v}
		nc++
		off += 2
	}
	if off < size {
		v := fe.emit(bInst{kind: biPlain, op: OpLoad, ty: TyI8, extra: 1, arg0: fe.emitPtrAddConst(src, off)})
		chunks[nc] = chunk{off: off, ty: TyI8, val: v}
		nc++
	}
	for i := 0; i < nc; i++ {
		c := chunks[i]
		fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: fe.emitPtrAddConst(dst, c.off), arg1: c.val})
	}
}

func (fe *funcEmitter) emitBinOp(vid mir.ValueID, v *mir.Value, args []mir.ValueID) {
	if len(args) < 2 {
		return
	}
	fi := fe.e.flatOf(v.Type)
	ty := fe.e.tp.wordTy
	if !fi.IsAgg && len(fi.Leaves) == 1 {
		ty = fi.Leaves[0].Ty
	}
	isUns := fe.isUnsigned(v.Type)
	lhs := fe.evalScalar(args[0], ty, isUns)
	rhs := fe.evalScalar(args[1], ty, isUns)

	if isFloatTy(ty) {
		var op uint16
		switch v.Op {
		case mir.OpAdd:
			op = OpFAdd
		case mir.OpSub:
			op = OpFSub
		case mir.OpMul:
			op = OpFMul
		case mir.OpDiv:
			op = OpFDiv
		default:
			op = OpFAdd
		}
		rv := fe.emit(bInst{kind: biPlain, op: op, ty: ty, arg0: lhs, arg1: rhs})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: ty}, tid: v.Type}
		return
	}

	// Promote sub-32-bit integers (i1/i8/i16) to i32 so AArch64 32-bit ALU/div/shift
	// never observes dirty upper bits.
	opTy := ty
	opL, opR := lhs, rhs
	narrowBack := false
	if isIntTy(ty) && intBitWidth(ty) < 32 {
		opTy = TyI32
		opL = fe.coerceScalar(lhs, ty, TyI32, isUns, isUns)
		opR = fe.coerceScalar(rhs, ty, TyI32, isUns, isUns)
		narrowBack = true
	}

	var op uint16
	fl := FlagWrap
	switch v.Op {
	case mir.OpAdd:
		op = OpAdd
	case mir.OpSub:
		op = OpSub
	case mir.OpMul:
		op = OpMul
	case mir.OpDiv:
		fl = FlagNone
		if isUns {
			op = OpUDiv
		} else {
			op = OpSDiv
		}
	case mir.OpRem:
		fl = FlagNone
		if isUns {
			op = OpURem
		} else {
			op = OpSRem
		}
	case mir.OpBitAnd:
		op = OpAnd
		fl = FlagNone
	case mir.OpBitOr:
		op = OpOr
		fl = FlagNone
	case mir.OpBitXor:
		op = OpXor
		fl = FlagNone
	case mir.OpShl:
		op = OpShl
		fl = FlagNone
	case mir.OpShr:
		fl = FlagNone
		if isUns {
			op = OpLShr
		} else {
			op = OpAShr
		}
	default:
		op = OpAdd
	}
	rv := fe.emit(bInst{kind: biPlain, op: op, flags: fl, ty: opTy, arg0: opL, arg1: opR})
	if narrowBack {
		rv = fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: ty, arg0: rv})
	}
	fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: ty}, tid: v.Type}
}

func (fe *funcEmitter) emitCmpOp(vid mir.ValueID, v *mir.Value, args []mir.ValueID) {
	if len(args) < 2 {
		return
	}
	a0Tid := fe.fn.Values[args[0]].Type
	r0 := fe.evalVal(args[0])
	r1 := fe.evalVal(args[1])
	fi := fe.e.flatOf(a0Tid)
	opTy := fe.e.tp.wordTy
	isUns := fe.isUnsigned(a0Tid)
	if (r0.kind == valScalar && isPtrTy(r0.scalar.ty)) || (r1.kind == valScalar && isPtrTy(r1.scalar.ty)) {
		opTy = TyPtrAs0
		isUns = true
	} else if !fi.IsAgg && len(fi.Leaves) == 1 {
		opTy = fi.Leaves[0].Ty
	}
	lhs := fe.evalScalar(args[0], opTy, isUns)
	rhs := fe.evalScalar(args[1], opTy, isUns)

	if isFloatTy(opTy) {
		// Go IEEE-754 float != is UNORDERED (NaN != NaN MUST be true!).
		// Kova's OP_FCMP only has ordered predicates (OEQ..OGE), so emit !(FCmpOEq).
		if v.Op == mir.OpCmpNeq {
			eq := fe.emit(bInst{kind: biPlain, op: OpFCmp, ty: TyI1, extra: FCmpOEq, arg0: lhs, arg1: rhs})
			eqw := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: eq})
			z := fe.emitConstInt(TyI32, 0)
			res := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: eqw, arg1: z})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
			return
		}
		var pred uint16
		switch v.Op {
		case mir.OpCmpEq:
			pred = FCmpOEq
		case mir.OpCmpLt:
			pred = FCmpOLt
		case mir.OpCmpLeq:
			pred = FCmpOLe
		case mir.OpCmpGt:
			pred = FCmpOGt
		case mir.OpCmpGeq:
			pred = FCmpOGe
		}
		res := fe.emit(bInst{kind: biPlain, op: OpFCmp, ty: TyI1, extra: pred, arg0: lhs, arg1: rhs})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
		return
	}

	// Promote sub-32-bit integers to i32 before comparing so upper bits are clean.
	if isIntTy(opTy) && intBitWidth(opTy) < 32 {
		lhs = fe.coerceScalar(lhs, opTy, TyI32, isUns, isUns)
		rhs = fe.coerceScalar(rhs, opTy, TyI32, isUns, isUns)
	}
	var pred uint16
	switch v.Op {
	case mir.OpCmpEq:
		pred = ICmpEq
	case mir.OpCmpNeq:
		pred = ICmpNe
	case mir.OpCmpLt:
		if isUns || isPtrTy(opTy) {
			pred = ICmpULt
		} else {
			pred = ICmpSLt
		}
	case mir.OpCmpLeq:
		if isUns || isPtrTy(opTy) {
			pred = ICmpULe
		} else {
			pred = ICmpSLe
		}
	case mir.OpCmpGt:
		if isUns || isPtrTy(opTy) {
			pred = ICmpUGt
		} else {
			pred = ICmpSGt
		}
	case mir.OpCmpGeq:
		if isUns || isPtrTy(opTy) {
			pred = ICmpUGe
		} else {
			pred = ICmpSGe
		}
	}
	res := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: pred, arg0: lhs, arg1: rhs})
	fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI1}, tid: v.Type}
}

func (fe *funcEmitter) isLocalAddr(vid mir.ValueID) bool {
	cur := vid
	for depth := 0; depth < 12 && int(cur) < len(fe.fn.Values); depth++ {
		v := &fe.fn.Values[cur]
		if v.Op == mir.OpAlloc {
			return true
		}
		if (v.Op == mir.OpFieldAddr || v.Op == mir.OpPtrIndex || v.Op == mir.OpNilCheck || v.Op == mir.OpConvert) && v.ArgLen >= 1 {
			cur = fe.fn.ValueArgs(cur)[0]
			continue
		}
		break
	}
	return false
}

func (fe *funcEmitter) emitLoadWBEnabled() int32 {
	wbAddr := fe.emitSymAddr("__llgo2_wb_enabled")
	// Use relaxed atomic load so LICM cannot hoist __llgo2_wb_enabled out of loops.
	fl := fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: TyI32, extra: OrdRelaxed, arg0: wbAddr})
	z := fe.emitConstInt(TyI32, 0)
	return fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fl, arg1: z})
}

func (fe *funcEmitter) emitWBPtrCallRaw(slotPtr, newVal int32) {
	tlsV := int32(-1)
	if fe.coroTlsVid >= 0 {
		tlsV = fe.coroTlsVid
	} else if fe.entryTlsVid >= 0 {
		tlsV = fe.entryTlsVid
	} else if fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0 {
		tlsV = fe.cachedTlsVid
	}
	if tlsV >= 0 {
		wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_ptr_tls")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{tlsV, slotPtr, newVal}})
	} else {
		wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_ptr")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{slotPtr, newVal}})
	}
}

func (fe *funcEmitter) emitWBBeforeStore(dstPtr int32, valR valRep, valTid hir.TypeID) {
	if valR.kind == valScalar && isPtrTy(valR.scalar.ty) {
		prevHasTls := fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0
		on := fe.emitLoadWBEnabled()
		slowBB := fe.newBlock()
		contBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: contBB}

		fe.curBB = slowBB
		prevCold := fe.inColdSubBlock
		fe.inColdSubBlock = true
		if prevHasTls {
			fe.cachedTlsBB = slowBB
		}
		fe.emitWBPtrCallRaw(dstPtr, valR.scalar.vid)
		fe.inColdSubBlock = prevCold
		fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

		fe.curBB = contBB
		if prevHasTls {
			fe.cachedTlsBB = contBB
		}
		return
	}
	if valTid != 0 && int(valTid) < len(fe.e.unit.TypeGC) && fe.e.unit.TypeGC[valTid].PtrData > 0 {
		sz := fe.e.flatOf(valTid).Size
		fe.emitWBRange(dstPtr, fe.emitConstInt(TyI64, uint64(sz)))
	}
}

// emitWBStore emits the full hybrid Yuasa+Dijkstra write barrier around a heap store
// (matching backend/llvm/cshim_types.cpp:emit_wb_store):
//   - Scalar pointer: single wb_ptr(dst, newVal) before store (shades old & new).
//   - Small aggregate tuple (slice/string/interface/small struct with <=4 ptr leaves):
//     single wb_enabled check -> wb_ptr(dst+off, newLeaf) per ptr leaf -> store.
//   - Large/memory aggregate with pointers: wb_enabled check -> slow path calls
//     wb_range(dst, sz) BEFORE store AND wb_range(dst, sz) AFTER store (shades old & new).
func (fe *funcEmitter) emitWBStore(dstPtr int32, valR valRep, valTid, storeTid hir.TypeID, vol bool) {
	if valR.kind == valScalar {
		if isPtrTy(valR.scalar.ty) {
			fe.emitWBBeforeStore(dstPtr, valR, valTid)
		}
		fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
		return
	}
	hasPtrs := true
	if valTid != 0 && int(valTid) < len(fe.e.unit.TypeGC) {
		hasPtrs = fe.e.unit.TypeGC[valTid].PtrData > 0
	}
	if !hasPtrs {
		fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
		return
	}
	if valR.kind == valTuple {
		leaves := fe.e.flatOf(storeTid).Leaves
		if len(leaves) == 0 && valR.tid != 0 {
			leaves = fe.e.flatOf(valR.tid).Leaves
		}
		type ptrLeaf struct {
			off int64
			vid int32
		}
		var pLeaves []ptrLeaf
		for k, el := range valR.elems {
			if k < len(leaves) && isPtrTy(leaves[k].Ty) {
				v := fe.coerceScalar(el.vid, el.ty, TyPtrAs0, false, true)
				pLeaves = append(pLeaves, ptrLeaf{off: leaves[k].Offset, vid: v})
			} else if k >= len(leaves) && isPtrTy(el.ty) {
				pLeaves = append(pLeaves, ptrLeaf{off: int64(k) * fe.e.tp.ptrSize, vid: el.vid})
			}
		}
		if len(pLeaves) == 0 {
			fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
			return
		}
		if len(pLeaves) <= 4 {
			prevHasTls := fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0
			on := fe.emitLoadWBEnabled()
			slowBB := fe.newBlock()
			contBB := fe.newBlock()
			fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: contBB}

			fe.curBB = slowBB
			prevCold := fe.inColdSubBlock
			fe.inColdSubBlock = true
			if prevHasTls {
				fe.cachedTlsBB = slowBB
			}
			for _, pl := range pLeaves {
				fp := fe.emitPtrAddConst(dstPtr, pl.off)
				fe.emitWBPtrCallRaw(fp, pl.vid)
			}
			fe.inColdSubBlock = prevCold
			fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

			fe.curBB = contBB
			if prevHasTls {
				fe.cachedTlsBB = contBB
			}
			fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
			return
		}
	}
	// General aggregate / valMem with pointers: hybrid before+after wb_range on slow path.
	sz := fe.e.flatOf(storeTid).Size
	if sz == 0 && valTid != 0 {
		sz = fe.e.flatOf(valTid).Size
	}
	if sz < fe.e.tp.ptrSize {
		fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
		return
	}
	on := fe.emitLoadWBEnabled()
	slowBB := fe.newBlock()
	fastBB := fe.newBlock()
	contBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: fastBB}

	fe.curBB = slowBB
	szV := fe.emitConstInt(TyI64, uint64(sz))
	wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_range")
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{dstPtr, szV}})
	fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{dstPtr, szV}})
	fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

	fe.curBB = fastBB
	fe.emitStoreToPtr(dstPtr, valR, storeTid, vol)
	fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: contBB}

	fe.curBB = contBB
}

func (fe *funcEmitter) emitWBRange(dstPtr, byteLen int32) {
	if !fe.e.tp.isNativeGoGC {
		return
	}
	on := fe.emitLoadWBEnabled()
	slowBB := fe.newBlock()
	contBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: contBB}

	fe.curBB = slowBB
	wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_range")
	fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{dstPtr, byteLen}})
	fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

	fe.curBB = contBB
}

func (fe *funcEmitter) emitPreemptCheck() {
	if fe.e.tp.isNativeGoGC {
		stwAddr := fe.emitSymAddr("__llgo2_gc_stw_active")
		fl := fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: TyI32, extra: OrdRelaxed, arg0: stwAddr})
		z := fe.emitConstInt(TyI32, 0)
		on := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fl, arg1: z})
		yBB := fe.newBlock()
		cBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: yBB, target1: cBB}

		fe.curBB = yBB
		spFn := fe.e.getOrDeclareProto("__llgo2_gc_safepoint")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(spFn.KirFuncIdx)})
		fe.blocks[yBB].term = bTerm{kind: btJmp, target0: cBB}

		fe.curBB = cBB
		fe.cachedTlsBB = -1
		fe.cachedTlsVid = -1
	} else {
		pAddr := fe.emitSymAddr("__llgo2_preempt_flag")
		fl := fe.emitLoadScalar(pAddr, TyI32, true)
		z := fe.emitConstInt(TyI32, 0)
		on := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fl, arg1: z})
		yBB := fe.newBlock()
		cBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: yBB, target1: cBB}

		fe.curBB = yBB
		yFn := fe.e.getOrDeclareProto("__llgo2_yield")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(yFn.KirFuncIdx)})
		fe.blocks[yBB].term = bTerm{kind: btJmp, target0: cBB}

		fe.curBB = cBB
	}
}

func (fe *funcEmitter) emitIntrinsic(vid mir.ValueID, v *mir.Value, args []mir.ValueID) {
	nArgs := len(args)
	if nArgs > 0 {
		nArgs-- // drop trailing Mem token
	}
	if v.AuxInt == -1 {
		switch v.AuxSym {
		case "llgo2.memcpy":
			if nArgs >= 3 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				s := fe.evalScalar(args[1], TyPtrAs0, true)
				if sz, ok := fe.constIntOf(args[2]); ok && sz >= 0 && sz <= 32 {
					fe.emitInlineCopyBytes(d, s, sz)
					break
				}
				n := fe.evalScalar(args[2], TyI64, true)
				fp := fe.e.getOrDeclareProto("memcpy")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
			}
		case "llgo2.memmove":
			if nArgs >= 3 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				s := fe.evalScalar(args[1], TyPtrAs0, true)
				if sz, ok := fe.constIntOf(args[2]); ok && sz >= 0 && sz <= 16 {
					fe.emitInlineCopyBytes(d, s, sz)
					break
				}
				n := fe.evalScalar(args[2], TyI64, true)
				fp := fe.e.getOrDeclareProto("__llgo2_memmove")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
			}
		case "llgo2.memzero":
			if nArgs >= 2 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				if sz, ok := fe.constIntOf(args[1]); ok && sz >= 0 && sz <= 64 {
					align := uint16(1)
					if nArgs >= 3 {
						if al, okA := fe.constIntOf(args[2]); okA && al >= 1 && al <= 16 {
							align = uint16(al)
						}
					}
					fe.emitInlineZeroBytes(d, sz, align)
					break
				}
				n := fe.evalScalar(args[1], TyI64, true)
				fp := fe.e.getOrDeclareProto("__llgo2_memclr")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, n}})
			}
		case "llgo2.wb_ptr":
			if nArgs >= 2 && fe.e.tp.isNativeGoGC && !fe.isLocalAddr(args[0]) {
				addr := fe.evalScalar(args[0], TyPtrAs0, true)
				nv := fe.evalScalar(args[1], TyPtrAs0, true)
				fe.emitWBBeforeStore(addr, valRep{kind: valScalar, scalar: kval{vid: nv, ty: TyPtrAs0}}, 0)
			}
		case "llgo2.wb_memmove":
			if nArgs >= 3 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				s := fe.evalScalar(args[1], TyPtrAs0, true)
				n := fe.evalScalar(args[2], TyI64, true)
				fp := fe.e.getOrDeclareProto("__llgo2_memmove")
				if !fe.e.tp.isNativeGoGC || fe.isLocalAddr(args[0]) {
					fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
					break
				}
				on := fe.emitLoadWBEnabled()
				slowBB := fe.newBlock()
				fastBB := fe.newBlock()
				contBB := fe.newBlock()
				fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: on, target0: slowBB, target1: fastBB}

				fe.curBB = slowBB
				wbFn := fe.e.getOrDeclareProto("__llgo2_gc_wb_range")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{d, n}})
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(wbFn.KirFuncIdx), poolArgs: []int32{d, n}})
				fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: contBB}

				fe.curBB = fastBB
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
				fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: contBB}

				fe.curBB = contBB
			}
		case "llgo2.wb_memzero":
			if nArgs >= 2 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				n := fe.evalScalar(args[1], TyI64, true)
				if !fe.isLocalAddr(args[0]) {
					fe.emitWBRange(d, n)
				}
				if sz, ok := fe.constIntOf(args[1]); ok && sz >= 0 && sz <= 64 {
					fe.emitInlineZeroBytes(d, sz, 1)
					break
				}
				fp := fe.e.getOrDeclareProto("__llgo2_memclr")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, n}})
			}
		case "llgo2.assume":
			if nArgs >= 1 {
				c := fe.evalCond(args[0])
				fe.emit(bInst{kind: biPlain, op: OpAssume, ty: TyVoid, arg0: c})
			}
		case "llgo2.store_zero64":
			if nArgs >= 1 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				z := fe.emitConstInt(TyI64, 0)
				fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: d, arg1: z})
			}
		case "llgo2.store_zero128":
			if nArgs >= 1 {
				d := fe.evalScalar(args[0], TyPtrAs0, true)
				z := fe.emitConstInt(TyI64, 0)
				fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: d, arg1: z})
				d8 := fe.emitPtrAddConst(d, 8)
				fe.emit(bInst{kind: biPlain, op: OpStore, ty: TyVoid, extra: 1, arg0: d8, arg1: z})
			}
		case "llgo2.atomic_load_ptr_acq":
			if nArgs >= 1 {
				addr := fe.evalScalar(args[0], TyPtrAs0, true)
				var lv int32
				if fe.e.tp.isWasm || fe.e.tp.isEmbedded {
					lv = fe.emitLoadScalar(addr, TyPtrAs0, false)
				} else {
					lv = fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: TyPtrAs0, extra: OrdAcquire, arg0: addr})
				}
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: lv, ty: TyPtrAs0}, tid: v.Type}
			}
		case "llgo2.memcmp":
			if nArgs >= 3 {
				a := fe.evalScalar(args[0], TyPtrAs0, true)
				b := fe.evalScalar(args[1], TyPtrAs0, true)
				n := fe.evalScalar(args[2], fe.e.tp.wordTy, true)
				fp := fe.e.getOrDeclareProto("memcmp")
				rv := fe.emit(bInst{kind: biCall, op: OpCall, ty: TyI32, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{a, b, n}})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: TyI32}, tid: v.Type}
			}
		case "llgo2.wymix":
			if nArgs >= 2 {
				x := fe.evalScalar(args[0], TyI64, true)
				y := fe.evalScalar(args[1], TyI64, true)
				lo := fe.emit(bInst{kind: biPlain, op: OpMul, flags: FlagWrap, ty: TyI64, arg0: x, arg1: y})
				hi := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI64, extra: IntrinUMulH, poolArgs: []int32{x, y}})
				res := fe.emit(bInst{kind: biPlain, op: OpXor, ty: TyI64, arg0: lo, arg1: hi})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: res, ty: TyI64}, tid: v.Type}
			}
		case "llgo2.frameaddress":
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: fe.emitNullPtr(), ty: TyPtrAs0}, tid: v.Type}
		case "llgo2.tls_ptr":
			tv := fe.getTlsPtr()
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: tv, ty: TyPtrAs0}, tid: v.Type}
		case "llgo2.bitcast":
			if nArgs >= 1 {
				dstFi := fe.e.flatOf(v.Type)
				if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
					dstTy := dstFi.Leaves[0].Ty
					srcFi := fe.e.flatOf(fe.fn.Values[args[0]].Type)
					srcTy := dstTy
					if !srcFi.IsAgg && len(srcFi.Leaves) == 1 {
						srcTy = srcFi.Leaves[0].Ty
					}
					srcV := fe.evalScalar(args[0], srcTy, fe.isUnsigned(fe.fn.Values[args[0]].Type))
					bv := srcV
					if srcTy != dstTy {
						bv = fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: dstTy, arg0: srcV})
					}
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: dstTy}, tid: v.Type}
				}
			}
		default:
			if strings.HasPrefix(v.AuxSym, "llgo2.atomic.") {
				fe.emitCoreAtomicIntrinsic(vid, v.AuxSym, args[:nArgs])
			} else if strings.HasPrefix(v.AuxSym, "llvm.") {
				fe.emitPortableLLVMIntrinsic(vid, v.AuxSym, args[:nArgs])
			}
		}
		return
	}

	switch directive.BuiltinOp(v.AuxInt) {
	case directive.BuiltinFuncAddr, directive.BuiltinFuncPCABI0:
		if nArgs >= 1 {
			a0 := args[0]
			td := fe.typeDesc(fe.fn.Values[a0].Type)
			isFuncVal := td != nil && td.Kind == hir.TypeSignature
			var fv int32
			if !isFuncVal && td != nil && td.Kind == hir.TypeInterface {
				ir := fe.evalVal(a0)
				if ir.kind == valTuple && len(ir.elems) >= 2 {
					fv = ir.elems[1].vid
				} else {
					fv = fe.emitNullPtr()
				}
				isFuncVal = true
			} else {
				fv = fe.evalScalar(a0, TyPtrAs0, true)
			}
			resPtr := fv
			if isFuncVal {
				nullP := fe.emitNullPtr()
				nonNull := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: fv, arg1: nullP})
				ldBB := fe.newBlock()
				joinBB := fe.newBlock()
				pRes := fe.addBlockParam(joinBB, TyPtrAs0)
				fe.blocks[fe.curBB].term = bTerm{
					kind:    btBr,
					cond:    nonNull,
					target0: ldBB,
					target1: joinBB,
					args1:   []int32{nullP},
				}
				fe.curBB = ldBB
				loaded := fe.emitLoadScalar(fv, TyPtrAs0, false)
				fe.blocks[ldBB].term = bTerm{kind: btJmp, target0: joinBB, args0: []int32{loaded}}
				fe.curBB = joinBB
				resPtr = pRes
			}
			dstFi := fe.e.flatOf(v.Type)
			dstTy := TyPtrAs0
			if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
				dstTy = dstFi.Leaves[0].Ty
			}
			cv := fe.coerceScalar(resPtr, TyPtrAs0, dstTy, true, true)
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstTy}, tid: v.Type}
		}
	case directive.BuiltinInternalKeepAlive:
		fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyVoid, extra: IntrinAsmBarrier})
	}
}

func (fe *funcEmitter) emitCoreAtomicIntrinsic(vid mir.ValueID, sym string, args []mir.ValueID) {
	parts := strings.Split(sym[len("llgo2.atomic."):], ".")
	if len(parts) != 3 || len(args) < 1 {
		return
	}
	kind, width, ord := parts[0], parts[1], parts[2]
	var valTy uint16
	switch width {
	case "8":
		valTy = TyI8
	case "32":
		valTy = TyI32
	case "64":
		valTy = TyI64
	case "word":
		valTy = fe.e.tp.wordTy
	case "ptr":
		valTy = TyPtrAs0
	default:
		return
	}
	var ordVal uint16 = OrdSeqCst
	switch ord {
	case "seqcst":
		ordVal = OrdSeqCst
	case "acq":
		ordVal = OrdAcquire
	case "rel":
		ordVal = OrdRelease
	case "mono":
		ordVal = OrdRelaxed
	}
	addr := fe.evalScalar(args[0], TyPtrAs0, true)
	dstTid := fe.fn.Values[vid].Type
	dstFi := fe.e.flatOf(dstTid)
	dstUns := fe.isUnsigned(dstTid)

	assignRes := func(raw int32, rawTy uint16) {
		if dstTid == 0 || dstFi.Size == 0 || len(dstFi.Leaves) == 0 {
			fe.vals[vid] = valRep{kind: valNone, tid: dstTid}
			return
		}
		dstTy := dstFi.Leaves[0].Ty
		cv := fe.coerceScalar(raw, rawTy, dstTy, dstUns, dstUns)
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstTy}, tid: dstTid}
	}

	switch kind {
	case "load":
		v := fe.emit(bInst{kind: biPlain, op: OpAtomicLoad, ty: valTy, extra: ordVal, arg0: addr})
		assignRes(v, valTy)
	case "store":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: ordVal, arg0: addr, arg1: v})
	case "add":
		if len(args) < 2 {
			return
		}
		d := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicAdd, ty: valTy, extra: ordVal, arg0: addr, arg1: d})
		// Go atomic.Add returns NEW value; Kova OP_ATOMIC_ADD returns OLD value.
		var nv int32
		if intBitWidth(valTy) < 32 {
			ow := fe.coerceScalar(oldV, valTy, TyI32, true, true)
			dw := fe.coerceScalar(d, valTy, TyI32, true, true)
			sw := fe.emit(bInst{kind: biPlain, op: OpAdd, flags: FlagWrap, ty: TyI32, arg0: ow, arg1: dw})
			nv = fe.emit(bInst{kind: biPlain, op: OpTrunc, ty: valTy, arg0: sw})
		} else {
			nv = fe.emit(bInst{kind: biPlain, op: OpAdd, flags: FlagWrap, ty: valTy, arg0: oldV, arg1: d})
		}
		assignRes(nv, valTy)
	case "xchg":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicXchg, ty: valTy, extra: ordVal, arg0: addr, arg1: v})
		assignRes(oldV, valTy)
	case "and":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicAnd, ty: valTy, extra: ordVal, arg0: addr, arg1: v})
		assignRes(oldV, valTy)
	case "or":
		if len(args) < 2 {
			return
		}
		v := fe.evalScalar(args[1], valTy, false)
		oldV := fe.emit(bInst{kind: biPlain, op: OpAtomicOr, ty: valTy, extra: ordVal, arg0: addr, arg1: v})
		assignRes(oldV, valTy)
	case "cas":
		if len(args) < 3 {
			return
		}
		oldV := fe.evalScalar(args[1], valTy, false)
		newV := fe.evalScalar(args[2], valTy, false)
		prev := fe.emit(bInst{kind: biAtomicCAS, op: OpAtomicCAS, ty: valTy, extra: ordVal, arg0: addr, poolArgs: []int32{oldV, newV}})
		// Go atomic.CompareAndSwap returns bool (prev == oldV).
		var cmp int32
		if isIntTy(valTy) && intBitWidth(valTy) < 32 {
			pw := fe.coerceScalar(prev, valTy, TyI32, true, true)
			ow := fe.coerceScalar(oldV, valTy, TyI32, true, true)
			cmp = fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: pw, arg1: ow})
		} else {
			cmp = fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: prev, arg1: oldV})
		}
		assignRes(cmp, TyI1)
	}
}

func (fe *funcEmitter) emitPortableLLVMIntrinsic(vid mir.ValueID, sym string, args []mir.ValueID) {
	isMem := func(pfx string) bool {
		return sym == pfx || (len(sym) > len(pfx) && strings.HasPrefix(sym, pfx) && sym[len(pfx)] == '.')
	}
	if len(args) >= 3 && (isMem("llvm.memset") || isMem("llvm.memmove") || isMem("llvm.memcpy")) {
		d := fe.evalScalar(args[0], TyPtrAs0, true)
		n := fe.evalScalar(args[2], TyI64, true)
		switch {
		case isMem("llvm.memset"):
			val := fe.evalScalar(args[1], TyI32, true)
			fp := fe.e.getOrDeclareProto("memset")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, val, n}})
		case isMem("llvm.memmove"):
			s := fe.evalScalar(args[1], TyPtrAs0, true)
			fp := fe.e.getOrDeclareProto("__llgo2_memmove")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
		default:
			s := fe.evalScalar(args[1], TyPtrAs0, true)
			fp := fe.e.getOrDeclareProto("memcpy")
			fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{d, s, n}})
		}
		return
	}

	dstTid := fe.fn.Values[vid].Type
	dstFi := fe.e.flatOf(dstTid)
	dstTy := TyVoid
	if !dstFi.IsAgg && len(dstFi.Leaves) == 1 {
		dstTy = dstFi.Leaves[0].Ty
	}

	emit1 := func(iid uint16) {
		if len(args) < 1 || dstTy == TyVoid {
			return
		}
		a0 := fe.evalScalar(args[0], dstTy, true)
		rv := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: dstTy, extra: iid, poolArgs: []int32{a0}})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
	}
	emit2 := func(iid uint16) {
		if len(args) < 2 || dstTy == TyVoid {
			return
		}
		a0 := fe.evalScalar(args[0], dstTy, false)
		a1 := fe.evalScalar(args[1], dstTy, false)
		rv := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: dstTy, extra: iid, poolArgs: []int32{a0, a1}})
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
	}

	// Normalize overloaded suffix like "llvm.sqrt.f64" -> "llvm.sqrt".
	baseSym := sym
	if idx := strings.LastIndexByte(sym, '.'); idx > 4 {
		sfx := sym[idx+1:]
		if sfx == "f32" || sfx == "f64" || sfx == "i8" || sfx == "i16" || sfx == "i32" || sfx == "i64" {
			baseSym = sym[:idx]
		}
	}

	switch baseSym {
	case "llvm.sqrt":
		emit1(IntrinFSqrt)
	case "llvm.fabs":
		emit1(IntrinFAbs)
	case "llvm.floor":
		emit1(IntrinFFloor)
	case "llvm.ceil":
		emit1(IntrinFCeil)
	case "llvm.trunc":
		emit1(IntrinFTrunc)
	case "llvm.rint":
		emit1(IntrinFRint)
	case "llvm.copysign":
		emit2(IntrinFCopysign)
	case "llvm.minnum", "llvm.minimum":
		emit2(IntrinFMin)
	case "llvm.maxnum", "llvm.maximum":
		emit2(IntrinFMax)
	case "llvm.fma":
		if len(args) >= 3 && dstTy != TyVoid {
			a0 := fe.evalScalar(args[0], dstTy, false)
			a1 := fe.evalScalar(args[1], dstTy, false)
			a2 := fe.evalScalar(args[2], dstTy, false)
			rv := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: dstTy, extra: IntrinFma, poolArgs: []int32{a0, a1, a2}})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
		}
	case "llvm.ctlz", "llvm.cttz", "llvm.ctpop", "llvm.bswap", "llvm.bitreverse":
		if len(args) < 1 || dstTy == TyVoid {
			return
		}
		// Kova's AArch64 (intrin_a64.taut:49-87) and x86_64 (intrin_x64.taut:124-135)
		// emitters only distinguish >=64-bit vs 32-bit for CLZ/CTZ/POPCNT/BITREV,
		// emitting 32-bit instructions for i8/i16 (e.g. `rbit w` without `lsr #16/#24`,
		// zeroing the low 16/8 bits of bits.Reverse16/Reverse8). Widen i8/i16 inputs
		// explicitly to i32 before issuing the intrinsic.
		argTid := fe.fn.Values[args[0]].Type
		argFi := fe.e.flatOf(argTid)
		argTy := dstTy
		if !argFi.IsAgg && len(argFi.Leaves) == 1 && isIntTy(argFi.Leaves[0].Ty) {
			argTy = argFi.Leaves[0].Ty
		}
		argBW := intBitWidth(argTy)
		a0 := fe.evalScalar(args[0], argTy, true)
		var res int32
		var resTy uint16
		switch baseSym {
		case "llvm.bitreverse":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				r32 := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinBitrev, poolArgs: []int32{w}})
				sh := fe.emitConstInt(TyI32, uint64(32-argBW))
				res = fe.emit(bInst{kind: biPlain, op: OpLShr, ty: TyI32, arg0: r32, arg1: sh})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinBitrev, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.ctlz":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				c32 := fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinClz, poolArgs: []int32{w}})
				adj := fe.emitConstInt(TyI32, uint64(32-argBW))
				res = fe.emit(bInst{kind: biPlain, op: OpSub, ty: TyI32, arg0: c32, arg1: adj})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinClz, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.cttz":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				guard := fe.emitConstInt(TyI32, uint64(1)<<uint(argBW))
				w = fe.emit(bInst{kind: biPlain, op: OpOr, ty: TyI32, arg0: w, arg1: guard})
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinCtz, poolArgs: []int32{w}})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinCtz, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.ctpop":
			if argBW < 32 {
				w := fe.emit(bInst{kind: biPlain, op: OpZExt, ty: TyI32, arg0: a0})
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: TyI32, extra: IntrinPopcnt, poolArgs: []int32{w}})
				resTy = TyI32
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinPopcnt, poolArgs: []int32{a0}})
				resTy = argTy
			}
		case "llvm.bswap":
			if argBW <= 8 {
				res = a0
				resTy = argTy
			} else {
				res = fe.emit(bInst{kind: biIntrin, op: OpIntrin, ty: argTy, extra: IntrinBswap, poolArgs: []int32{a0}})
				resTy = argTy
			}
		}
		rv := fe.coerceScalar(res, resTy, dstTy, true, true)
		fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: dstTy}, tid: dstTid}
	}
}

func (fe *funcEmitter) emitDirectCall(vid mir.ValueID, v *mir.Value, args []mir.ValueID, mirBI int) {
	nCallArgs := len(args)
	if nCallArgs > 0 {
		nCallArgs-- // drop trailing Mem token
	}
	sym := v.AuxSym
	if sym == "" {
		fe.emitCallOrInvoke(fe.e.getOrDeclareProto("__llgo2_panic_nil"), nil, mirBI, nil, 0, 0)
		return
	}
	if sym == "__llgo2_tsan_acquire" || sym == "__llgo2_tsan_release" {
		return
	}

	// L6: Direct single-instruction float<->int bitcast for math.Float*bits (even at -O0/-O1).
	if nCallArgs == 1 {
		switch sym {
		case "math.Float32bits":
			src := fe.evalScalar(args[0], TyF32, false)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI32, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyI32}, tid: v.Type}
			return
		case "math.Float32frombits":
			src := fe.evalScalar(args[0], TyI32, true)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyF32, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyF32}, tid: v.Type}
			return
		case "math.Float64bits":
			src := fe.evalScalar(args[0], TyF64, false)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyI64}, tid: v.Type}
			return
		case "math.Float64frombits":
			src := fe.evalScalar(args[0], TyI64, true)
			bv := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyF64, arg0: src})
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: bv, ty: TyF64}, tid: v.Type}
			return
		}
	}

	// Inline TLS-backed coroutine & dstack helpers identically to LLVM/Tier-0.
	if v.Op == mir.OpForeignCall {
		switch sym {
		case "__llgo2_coro_get_susp":
			tls := fe.getTlsPtr()
			slot := fe.emitPtrAddConst(tls, 8)
			p := fe.emitLoadScalar(slot, TyPtrAs0, false)
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			return
		case "__llgo2_coro_set_susp":
			if nCallArgs >= 1 {
				tls := fe.getTlsPtr()
				slot := fe.emitPtrAddConst(tls, 8)
				p := fe.evalScalar(args[0], TyPtrAs0, true)
				fe.emitStoreScalar(slot, p, TyPtrAs0, false)
			}
			return
		case "__llgo2_dstack_push":
			if nCallArgs >= 2 {
				tls := fe.getTlsPtr()
				pay := fe.evalScalar(args[0], TyI64, true)
				bm := fe.evalScalar(args[1], TyI64, true)
				if fe.e.tp.ptrSize == 8 && !fe.e.tp.isWasm && !fe.e.tp.isEmbedded &&
					fe.fn.Values[args[0]].Op == mir.OpConstInt && fe.fn.Values[args[0]].AuxInt >= 0 {
					payConst := (uint64(fe.fn.Values[args[0]].AuxInt) + 7) &^ 7
					totalAligned := (32 + payConst + 15) &^ 15
					spSlot := fe.emitPtrAddConst(tls, 56)
					endSlot := fe.emitPtrAddConst(tls, 64)
					topSlot := fe.emitPtrAddConst(tls, 72)
					sp := fe.emitLoadScalar(spSlot, TyPtrAs0, false)
					end := fe.emitLoadScalar(endSlot, TyPtrAs0, false)
					endI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: end})
					spI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: sp})
					avail := fe.emit(bInst{kind: biPlain, op: OpSub, flags: FlagWrap, ty: TyI64, arg0: endI, arg1: spI})
					needV := fe.emitConstInt(TyI64, totalAligned)
					fits := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpUGe, arg0: avail, arg1: needV})

					fastBB := fe.newBlock()
					slowBB := fe.newBlock()
					joinBB := fe.newBlock()
					resParam := fe.addBlockParam(joinBB, TyPtrAs0)
					fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: fits, target0: fastBB, target1: slowBB}

					fe.curBB = fastBB
					oldTop := fe.emitLoadScalar(topSlot, TyPtrAs0, false)
					fe.emitStoreScalar(sp, oldTop, TyPtrAs0, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(sp, 8), bm, TyI64, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(sp, 16), fe.emitConstInt(TyI64, payConst>>3), TyI64, false)
					if payConst > 0 {
						payloadP := fe.emitPtrAddConst(sp, 32)
						fe.emitZeroMem(payloadP, int64(payConst))
					}
					nextSp := fe.emitPtrAddConst(sp, int64(totalAligned))
					fe.emitStoreScalar(spSlot, nextSp, TyPtrAs0, false)
					fe.emitStoreScalar(topSlot, sp, TyPtrAs0, false)
					fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: joinBB, args0: []int32{sp}}

					fe.curBB = slowBB
					slowFn := fe.e.getOrDeclareProto("__llgo2_dstack_push_slow")
					slowFrame := fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(slowFn.KirFuncIdx), poolArgs: []int32{tls, fe.emitConstInt(TyI64, payConst), bm}})
					fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: joinBB, args0: []int32{slowFrame}}

					fe.curBB = joinBB
					fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: resParam, ty: TyPtrAs0}, tid: v.Type}
					return
				}
				fp := fe.e.getOrDeclareProto("__llgo2_dstack_push_slow")
				rv := fe.emit(bInst{kind: biCall, op: OpCall, ty: TyPtrAs0, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{tls, pay, bm}})
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rv, ty: TyPtrAs0}, tid: v.Type}
			}
			return
		case "__llgo2_dstack_pop":
			if nCallArgs >= 1 {
				tls := fe.getTlsPtr()
				frameP := fe.evalScalar(args[0], TyPtrAs0, true)
				if fe.e.tp.ptrSize == 8 && !fe.e.tp.isWasm && !fe.e.tp.isEmbedded {
					cmPtr := fe.emitPtrAddConst(frameP, 20)
					cm := fe.emitLoadScalar(cmPtr, TyI32, false)
					isFast := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpEq, arg0: cm, arg1: fe.emitConstInt(TyI32, 0)})
					fastBB := fe.newBlock()
					slowBB := fe.newBlock()
					joinBB := fe.newBlock()
					fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: isFast, target0: fastBB, target1: slowBB}

					fe.curBB = fastBB
					prevF := fe.emitLoadScalar(frameP, TyPtrAs0, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(tls, 72), prevF, TyPtrAs0, false)
					fe.emitStoreScalar(fe.emitPtrAddConst(tls, 56), frameP, TyPtrAs0, false)
					fe.blocks[fastBB].term = bTerm{kind: btJmp, target0: joinBB}

					fe.curBB = slowBB
					slowFn := fe.e.getOrDeclareProto("__llgo2_dstack_pop_slow")
					fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(slowFn.KirFuncIdx), poolArgs: []int32{tls, frameP}})
					fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: joinBB}

					fe.curBB = joinBB
					return
				}
				fp := fe.e.getOrDeclareProto("__llgo2_dstack_pop_slow")
				fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(fp.KirFuncIdx), poolArgs: []int32{tls, frameP}})
			}
			return
		case "__llgo2_dstack_get_top":
			tls := fe.getTlsPtr()
			slot := fe.emitPtrAddConst(tls, 72)
			p := fe.emitLoadScalar(slot, TyPtrAs0, false)
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: p, ty: TyPtrAs0}, tid: v.Type}
			return
		case "__llgo2_coro_select_resume":
			if nCallArgs >= 2 {
				childP := fe.evalScalar(args[0], TyPtrAs0, true)
				outChosenP := fe.evalScalar(args[1], TyPtrAs0, true)
				nCaseArgs := nCallArgs - 2
				ncases := nCaseArgs / 3
				arrPtr := fe.emitNullPtr()
				if nCaseArgs > 0 {
					slot := fe.emitEntryStackSlot(int64(nCaseArgs)*fe.e.tp.ptrSize, fe.e.tp.ptrSize)
					for k := 0; k < nCaseArgs; k++ {
						ar := fe.evalVal(args[2+k])
						var pv int32
						if ar.kind == valScalar && isPtrTy(ar.scalar.ty) {
							pv = ar.scalar.vid
						} else {
							pv = fe.emitNullPtr()
						}
						ep := fe.emitPtrAddConst(slot, int64(k)*fe.e.tp.ptrSize)
						fe.emitStoreScalar(ep, pv, TyPtrAs0, false)
					}
					arrPtr = slot
				}
				selResFn := fe.e.getOrDeclareProto("__llgo2_coro_select_resume")
				ncVal := fe.emitConstInt(TyI64, uint64(ncases))
				maskVal := fe.emitConstInt(TyI64, uint64(v.AuxInt))
				rv := fe.emitCallOrInvoke(selResFn, []int32{childP, outChosenP, arrPtr, ncVal, maskVal}, mirBI, selResFn.RetLeaves, selResFn.RetSize, selResFn.RetAlign)
				var rvid int32
				if len(rv) > 0 {
					rvid = rv[0]
				} else {
					rvid = fe.emitConstInt(TyI32, 0)
				}
				fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: rvid, ty: TyI32}, tid: v.Type}
			}
			return
		case "__llgo2_dstack_eh_anchor":
			if nCallArgs >= 1 {
				anchor := fe.evalScalar(args[0], TyPtrAs0, true)
				if fe.ehCatchPtr >= 0 {
					slot := fe.emitPtrAddConst(fe.ehCatchPtr, 40)
					fe.emitStoreScalar(slot, anchor, TyPtrAs0, false)
				} else if fe.panicFramePtr >= 0 {
					slot := fe.emitPtrAddConst(fe.panicFramePtr, 16)
					fe.emitStoreScalar(slot, anchor, TyPtrAs0, false)
				}
			}
			return
		}
	}

	// Inline TLAB bump-pointer fast path for constant small Go GC allocations
	// (`__llgo2_alloc` / `__llgo2_alloc_gc`, <= 128B) matching LLVM's
	// run_inline_tlab_alloc (backend/llvm/cshim_session.cpp:1572).
	if (sym == "__llgo2_alloc" || sym == "__llgo2_alloc_gc") && fe.tryEmitInlineTLAB(vid, v, sym, args[:nCallArgs], mirBI) {
		return
	}

	fp := fe.e.getOrDeclareProto(sym)
	if fp == nil {
		// Undeclared external symbol: synthesize scalar proto from call site.
		var pTys []uint16
		var pDescs []paramSlotDesc
		for k := 0; k < nCallArgs; k++ {
			ar := fe.evalVal(args[k])
			if ar.kind == valScalar && isPtrTy(ar.scalar.ty) {
				desc := paramSlotDesc{
					KirStart: len(pTys),
					KirCount: 1,
					Leaves:   []flatLeaf{{Offset: 0, Ty: TyPtrAs0}},
				}
				pTys = append(pTys, TyPtrAs0)
				pDescs = append(pDescs, desc)
				continue
			}
			fi := fe.e.flatOf(fe.fn.Values[args[k]].Type)
			desc := paramSlotDesc{KirStart: len(pTys), Tid: fe.fn.Values[args[k]].Type}
			if !fi.IsAgg && len(fi.Leaves) == 1 {
				desc.KirCount = 1
				desc.Leaves = fi.Leaves
				pTys = append(pTys, fi.Leaves[0].Ty)
			} else {
				desc.KirCount = len(fi.Leaves)
				desc.Leaves = fi.Leaves
				for _, lf := range fi.Leaves {
					pTys = append(pTys, lf.Ty)
				}
			}
			pDescs = append(pDescs, desc)
		}
		var rTys []uint16
		var rLeaves []flatLeaf
		if v.Type != 0 {
			rfi := fe.e.flatOf(v.Type)
			rLeaves = rfi.Leaves
			for _, lf := range rfi.Leaves {
				rTys = append(rTys, lf.Ty)
			}
		}
		fp = &funcProto{
			Sym:             sym,
			CC:              CCC,
			KirParamTys:     pTys,
			KirRetTys:       rTys,
			RetLeaves:       rLeaves,
			FixedParamCount: -1,
			Params:          pDescs,
		}
		fe.e.registerExternProto(fp)
	}

	var callArgs []int32
	var goSRetSlot int32 = -1
	if fp.GoSRet {
		if fe.directSRetCall[vid] && fe.sretPtr >= 0 && fe.fp != nil && fe.fp.GoSRet && fp.RetSize == fe.fp.RetSize {
			goSRetSlot = fe.sretPtr
		} else {
			goSRetSlot = fe.emitEntryStackSlot(fp.RetSize, fp.RetAlign)
		}
		callArgs = append(callArgs, goSRetSlot)
	}

	for k := 0; k < nCallArgs; k++ {
		aid := args[k]
		if k < len(fp.Params) {
			pd := fp.Params[k]
			if v.Op == mir.OpForeignCall && fe.typeDesc(fe.fn.Values[aid].Type) != nil && fe.typeDesc(fe.fn.Values[aid].Type).Kind == hir.TypeSignature {
				fv := fe.evalScalar(aid, TyPtrAs0, true)
				rawFn := fe.emitLoadScalar(fv, TyPtrAs0, false)
				callArgs = append(callArgs, rawFn)
				continue
			}
			if pd.Indirect {
				ar := fe.evalVal(aid)
				afi := fe.e.flatOf(pd.Tid)
				slot := fe.emitEntryStackSlot(afi.Size, afi.Align)
				fe.emitStoreToPtr(slot, ar, pd.Tid, false)
				callArgs = append(callArgs, slot)
			} else if pd.KirCount == 0 {
				continue
			} else if pd.KirCount == 1 {
				pty := fp.KirParamTys[pd.KirStart]
				callArgs = append(callArgs, fe.evalScalar(aid, pty, fe.isUnsigned(fe.fn.Values[aid].Type)))
			} else {
				ar := fe.evalVal(aid)
				els := fe.flattenValToLeaves(ar, pd.Leaves)
				for _, el := range els {
					callArgs = append(callArgs, el.vid)
				}
			}
		} else if fp.Variadic {
			// C variadic argument default promotions: float->double, i1/i8/i16->i32.
			ar := fe.evalVal(aid)
			if ar.kind == valScalar {
				ty := ar.scalar.ty
				val := ar.scalar.vid
				if ty == TyF32 {
					val = fe.emit(bInst{kind: biPlain, op: OpFExt, ty: TyF64, arg0: val})
				} else if isIntTy(ty) && intBitWidth(ty) < 32 {
					val = fe.coerceScalar(val, ty, TyI32, fe.isUnsigned(fe.fn.Values[aid].Type), false)
				}
				callArgs = append(callArgs, val)
			}
		}
	}
	for len(callArgs) < len(fp.KirParamTys) {
		callArgs = append(callArgs, fe.emitZeroScalar(fp.KirParamTys[len(callArgs)]))
	}

	wrapC := v.Op == mir.OpForeignCall && (v.Flags&mir.FlagCWrapSafe) != 0
	if wrapC {
		ent := fe.e.getOrDeclareProto("__llgo2_enter_c")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(ent.KirFuncIdx)})
	}

	retVals := fe.emitCallOrInvoke(fp, callArgs, mirBI, fp.RetLeaves, fp.RetSize, fp.RetAlign)

	if wrapC {
		ex := fe.e.getOrDeclareProto("__llgo2_exit_c")
		fe.emit(bInst{kind: biCall, op: OpCall, ty: TyVoid, extra: uint16(ex.KirFuncIdx)})
	}

	if fe.isCoroFunc && !fp.NoUnwind && !backend.IsNoThrowRuntimeSym(fp.Sym) {
		fe.cachedTlsBB = -1
		fe.cachedTlsVid = -1
	}

	// Cache &__llgo2_tls.gc_frame (offset 0 of llgo2_tls_state) returned by
	// preserve_all GC push helpers so subsequent write barriers / dstack pushes
	// reuse it with zero extra __llgo2_tls_ptr calls.
	if len(retVals) == 1 {
		switch fp.Sym {
		case "__llgo2_gc_push", "__llgo2_gc_push1", "__llgo2_gc_push2", "__llgo2_gc_push3",
			"__llgo2_gc_push4", "__llgo2_gc_push_r1", "__llgo2_gc_push_kr",
			"__llgo2_gc_push_nz", "__llgo2_gc_push_nz_r1":
			fe.cachedTlsBB = fe.curBB
			fe.cachedTlsVid = retVals[0]
			if !fe.isCoroFunc && !fe.hasDwarfEH && fe.curMirBI == 0 && !fe.inColdSubBlock && fe.entryTlsVid < 0 {
				fe.entryTlsVid = retVals[0]
			}
		}
	}

	fe.bindCallResult(vid, v.Type, goSRetSlot, fp.RetLeaves, fp.KirRetTys, retVals)
}

func (fe *funcEmitter) tryEmitInlineTLAB(vid mir.ValueID, v *mir.Value, sym string, args []mir.ValueID, mirBI int) bool {
	if fe.e.optLevel < backend.OptO2 || fe.tlabInlineCount >= 8 {
		return false
	}
	if fe.e.tp.ptrSize != 8 || !fe.e.tp.isNativeGoGC || fe.e.tp.isWasm || fe.e.tp.isEmbedded || fe.e.tp.isWindows {
		return false
	}
	if fe.decl != nil && (fe.decl.OptForSize || fe.decl.IsCoroCold || fe.decl.IsCoroResume || fe.decl.Synthetic) {
		return false
	}
	fname := fe.fn.Name
	if strings.HasPrefix(fname, "runtime.") || strings.HasPrefix(fname, "__llgo2_") ||
		strings.HasSuffix(fname, ".init") || strings.Contains(fname, ".init.") {
		return false
	}
	if mirBI >= 0 && mirBI < len(fe.fn.Blocks) {
		lbl := fe.fn.Blocks[mirBI].Label
		if strings.Contains(lbl, "panic") || strings.Contains(lbl, "unwind") || strings.Contains(lbl, "lpad") {
			return false
		}
	}
	if len(args) < 1 || fe.fn.Values[args[0]].Op != mir.OpConstInt {
		return false
	}
	sz := fe.fn.Values[args[0]].AuxInt
	if sz < 1 || sz > 128 {
		return false
	}
	var pd int64
	var bm uint64
	isScan := false
	if sym == "__llgo2_alloc_gc" {
		if len(args) < 3 || fe.fn.Values[args[1]].Op != mir.OpConstInt || fe.fn.Values[args[2]].Op != mir.OpConstInt {
			return false
		}
		pd = fe.fn.Values[args[1]].AuxInt
		if pd > sz {
			pd = sz
		}
		if pd < 0 {
			pd = 0
		}
		bm = uint64(fe.fn.Values[args[2]].AuxInt)
		isScan = pd > 0 && bm != 0
	}

	kSizes := [9]int64{8, 16, 32, 48, 64, 80, 96, 112, 128}
	sc := -1
	var elemSize int64
	for i := 0; i < 9; i++ {
		if sz <= kSizes[i] {
			sc = i
			elemSize = kSizes[i]
			break
		}
	}
	if sc < 0 {
		return false
	}
	bin := int64(sc)*2
	if isScan {
		bin++
	}
	binOff := 16 + bin*32
	var bm8 uint8
	if isScan && sc >= 1 && sc <= 4 {
		nw := uint32((pd + 7) / 8)
		mask := uint8(0xFF)
		if nw < 8 {
			mask = uint8((uint32(1) << nw) - 1)
		}
		bm8 = uint8(bm & uint64(mask))
	}

	fe.tlabInlineCount++
	tls := fe.getTlsPtr()
	mc := fe.emitLoadScalar(fe.emitPtrAddConst(tls, 32), TyPtrAs0, false)
	mcOk := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpNe, arg0: mc, arg1: fe.emitNullPtr()})

	tryBB := fe.newBlock()
	hitBB := fe.newBlock()
	missBB := fe.newBlock()
	slowBB := fe.newBlock()
	doneBB := fe.newBlock()
	resParam := fe.addBlockParam(doneBB, TyPtrAs0)
	fe.blocks[fe.curBB].term = bTerm{kind: btBr, cond: mcOk, target0: tryBB, target1: slowBB}

	fe.curBB = tryBB
	inAllocP := fe.emitPtrAddConst(mc, 8)
	one32 := fe.emitConstInt(TyI32, 1)
	fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: OrdRelaxed, arg0: inAllocP, arg1: one32})
	ptrP := fe.emitPtrAddConst(mc, binOff)
	endP := fe.emitPtrAddConst(mc, binOff+8)
	curP := fe.emitLoadScalar(ptrP, TyPtrAs0, false)
	endV := fe.emitLoadScalar(endP, TyPtrAs0, false)
	curI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: curP})
	endI := fe.emit(bInst{kind: biPlain, op: OpBitcast, ty: TyI64, arg0: endV})
	hasSlot := fe.emit(bInst{kind: biPlain, op: OpICmp, ty: TyI1, extra: ICmpULt, arg0: curI, arg1: endI})
	fe.blocks[tryBB].term = bTerm{kind: btBr, cond: hasSlot, target0: hitBB, target1: missBB}

	fe.curBB = hitBB
	nextP := fe.emitPtrAddConst(curP, elemSize)
	fe.emitStoreScalar(ptrP, nextP, TyPtrAs0, false)
	if isScan && sc >= 1 {
		metaPP := fe.emitPtrAddConst(mc, binOff+16)
		mp := fe.emitLoadScalar(metaPP, TyPtrAs0, false)
		if sc <= 4 {
			fe.emitStoreScalar(mp, fe.emitConstInt(TyI8, uint64(bm8)), TyI8, false)
			fe.emitStoreScalar(metaPP, fe.emitPtrAddConst(mp, 1), TyPtrAs0, false)
		} else {
			fe.emitStoreScalar(mp, fe.emitConstInt(TyI64, bm), TyI64, false)
			fe.emitStoreScalar(fe.emitPtrAddConst(mp, 8), fe.emitConstInt(TyI32, uint64(pd)), TyI32, false)
			fe.emitStoreScalar(fe.emitPtrAddConst(mp, 12), fe.emitConstInt(TyI32, 0), TyI32, false)
			fe.emitStoreScalar(metaPP, fe.emitPtrAddConst(mp, 16), TyPtrAs0, false)
		}
	}
	zero32 := fe.emitConstInt(TyI32, 0)
	fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: OrdRelease, arg0: inAllocP, arg1: zero32})
	fe.blocks[hitBB].term = bTerm{kind: btJmp, target0: doneBB, args0: []int32{curP}}

	fe.curBB = missBB
	fe.emit(bInst{kind: biPlain, op: OpAtomicStore, ty: TyVoid, extra: OrdRelaxed, arg0: inAllocP, arg1: fe.emitConstInt(TyI32, 0)})
	fe.blocks[missBB].term = bTerm{kind: btJmp, target0: slowBB}

	fe.curBB = slowBB
	slowFn := fe.e.getOrDeclareProto("__llgo2_alloc_tlab_slow")
	slowP := fe.emit(bInst{
		kind:     biCall,
		op:       OpCall,
		ty:       TyPtrAs0,
		extra:    uint16(slowFn.KirFuncIdx),
		poolArgs: []int32{fe.emitConstInt(TyI64, uint64(sz)), fe.emitConstInt(TyI64, uint64(pd)), fe.emitConstInt(TyI64, bm)},
	})
	fe.blocks[slowBB].term = bTerm{kind: btJmp, target0: doneBB, args0: []int32{slowP}}

	fe.curBB = doneBB
	fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: resParam, ty: TyPtrAs0}, tid: v.Type}
	return true
}

func (fe *funcEmitter) emitIndirectCall(vid mir.ValueID, v *mir.Value, args []mir.ValueID, mirBI int, isClosure bool) {
	var fnPtr, leadPtr int32
	userStart := 1
	if isClosure {
		if len(args) < 1 {
			return
		}
		fv := fe.evalScalar(args[0], TyPtrAs0, true)
		fnPtr = fe.emitLoadScalar(fv, TyPtrAs0, false)
		leadPtr = fv
		userStart = 1
	} else {
		if len(args) < 2 {
			return
		}
		fnPtr = fe.evalScalar(args[0], TyPtrAs0, true)
		leadPtr = fe.evalScalar(args[1], TyPtrAs0, true)
		userStart = 2
	}

	sigTid := hir.TypeID(v.AuxInt)
	var paramTids, resTids []hir.TypeID
	if td := fe.typeDesc(sigTid); td != nil && td.Kind == hir.TypeSignature {
		for _, f := range td.Fields {
			if f.Offset == 0 {
				paramTids = append(paramTids, f.Type)
			} else {
				resTids = append(resTids, f.Type)
			}
		}
	}

	retLeaves, _, _, retSz, retAl, useSRet := fe.e.flattenResults(resTids)
	var kirRetTys []uint16
	if !useSRet {
		for _, lf := range retLeaves {
			kirRetTys = append(kirRetTys, lf.Ty)
		}
	}

	var userParamTys []uint16
	var userArgs []int32
	var sretSlot int32 = -1
	if useSRet {
		sretSlot = fe.emitEntryStackSlot(retSz, retAl)
		userParamTys = append(userParamTys, TyPtrAs0)
		userArgs = append(userArgs, sretSlot)
	}

	useSwiftEnv := isClosure && fe.e.tp.useSwiftSelf
	if !useSwiftEnv {
		// Interface receiver (or non-swiftself closure env) is regular GPR param 0.
		userParamTys = append(userParamTys, TyPtrAs0)
		userArgs = append(userArgs, leadPtr)
	}

	nUser := 0
	if len(args) > userStart+1 {
		nUser = len(args) - userStart - 1
	}
	for k, pt := range paramTids {
		fi := fe.e.flatOf(pt)
		if fe.e.goTypeUsesIndirectParam(pt) {
			userParamTys = append(userParamTys, TyPtrAs0)
			slot := fe.emitEntryStackSlot(fi.Size, fi.Align)
			if k < nUser {
				ar := fe.evalVal(args[userStart+k])
				fe.emitStoreToPtr(slot, ar, pt, false)
			} else {
				fe.emitZeroMem(slot, fi.Size)
			}
			userArgs = append(userArgs, slot)
		} else {
			for _, lf := range fi.Leaves {
				userParamTys = append(userParamTys, lf.Ty)
			}
			if k < nUser {
				ar := fe.evalVal(args[userStart+k])
				els := fe.flattenValToLeaves(ar, fi.Leaves)
				for _, el := range els {
					userArgs = append(userArgs, el.vid)
				}
			} else {
				for _, lf := range fi.Leaves {
					userArgs = append(userArgs, fe.emitZeroScalar(lf.Ty))
				}
			}
		}
	}

	// On AArch64, invoke via 1-instruction naked `br x21` trampoline so ctx(0)
	// swiftself, multi-value returns, arbitrary stack args, and DWARF OP_INVOKE
	// all work seamlessly.
	if fe.e.tp.isAArch64 {
		tramp := fe.e.getOrCreateIndirectTrampoline(useSwiftEnv, userParamTys, kirRetTys)
		var trampArgs []int32
		if useSwiftEnv {
			trampArgs = append(trampArgs, leadPtr)
		}
		trampArgs = append(trampArgs, fnPtr)
		trampArgs = append(trampArgs, userArgs...)
		retVals := fe.emitCallOrInvoke(tramp, trampArgs, mirBI, retLeaves, retSz, retAl)
		if fe.isCoroFunc {
			fe.cachedTlsBB = -1
			fe.cachedTlsVid = -1
		}
		fe.bindCallResult(vid, v.Type, sretSlot, retLeaves, kirRetTys, retVals)
		return
	}

	// Fallback for non-AArch64 targets: direct OP_CALL_INDIRECT (single/void return).
	rty := TyVoid
	if len(kirRetTys) > 0 {
		rty = kirRetTys[0]
	}
	rv := fe.emit(bInst{
		kind:     biCallInd,
		op:       OpCallIndirect,
		ty:       rty,
		arg0:     fnPtr,
		poolArgs: userArgs,
	})
	var retVals []int32
	if rty != TyVoid {
		retVals = []int32{rv}
	}
	fe.bindCallResult(vid, v.Type, sretSlot, retLeaves, kirRetTys, retVals)
}

func (fe *funcEmitter) bindCallResult(vid mir.ValueID, dstTid hir.TypeID, sretSlot int32, retLeaves []flatLeaf, kirRetTys []uint16, retVals []int32) {
	if dstTid == 0 {
		return
	}
	dstFi := fe.e.flatOf(dstTid)
	dstKind := fe.repKindForType(dstTid, dstFi)
	if dstKind == valNone {
		fe.vals[vid] = valRep{kind: valNone, tid: dstTid}
		return
	}
	if sretSlot >= 0 {
		fe.vals[vid] = fe.emitLoadFromPtr(sretSlot, dstTid, dstFi, false)
		return
	}
	if dstKind == valScalar {
		if len(retVals) > 0 && len(kirRetTys) > 0 {
			cv := fe.coerceScalar(retVals[0], kirRetTys[0], dstFi.Leaves[0].Ty, false, fe.isUnsigned(dstTid))
			fe.vals[vid] = valRep{kind: valScalar, scalar: kval{vid: cv, ty: dstFi.Leaves[0].Ty}, tid: dstTid}
		} else {
			fe.vals[vid] = fe.materializeZero(dstTid)
		}
		return
	}
	if dstKind == valTuple {
		elems := make([]kval, len(dstFi.Leaves))
		for i, lf := range dstFi.Leaves {
			if i < len(retVals) && i < len(kirRetTys) {
				cv := fe.coerceScalar(retVals[i], kirRetTys[i], lf.Ty, false, false)
				elems[i] = kval{vid: cv, ty: lf.Ty}
			} else {
				elems[i] = kval{vid: fe.emitZeroScalar(lf.Ty), ty: lf.Ty}
			}
		}
		fe.vals[vid] = valRep{kind: valTuple, elems: elems, tid: dstTid}
		return
	}
	// valMem returned in registers (rare): store leaves into entry stack slot.
	slot := fe.emitEntryStackSlot(dstFi.Size, dstFi.Align)
	for i, rv := range retVals {
		if i < len(retLeaves) && i < len(kirRetTys) {
			p := fe.emitPtrAddConst(slot, retLeaves[i].Offset)
			fe.emitStoreScalar(p, rv, kirRetTys[i], false)
		}
	}
	fe.vals[vid] = valRep{kind: valMem, memPtr: slot, tid: dstTid}
}

func (fe *funcEmitter) emitCallOrInvoke(fp *funcProto, callArgs []int32, mirBI int, retLeaves []flatLeaf, retSz, retAl int64) []int32 {
	if fp == nil {
		return nil
	}
	// On AArch64, route direct calls to ctx(0) closures through a local naked
	// trampoline carrying trailing RetAttrs ctx(0)/ctx(1) so Kova 1.3.4's
	// regalloc marks x20/x21 clobbered at the call site without stripping x20
	// callee-save preservation from the Go closure itself.
	if fe.e.tp.isAArch64 && hasCtxParamAttr(fp.KirParamAttrs) && !strings.HasPrefix(fp.Sym, "__kova_ind_") {
		ctxIdx := -1
		for i, a := range fp.KirParamAttrs {
			if (a & PAttrHasCtx) != 0 {
				ctxIdx = i
				break
			}
		}
		if ctxIdx >= 0 && ctxIdx < len(callArgs) {
			envArg := callArgs[ctxIdx]
			userTys := make([]uint16, 0, len(fp.KirParamTys)-1)
			userArgs := make([]int32, 0, len(callArgs)-1)
			for i, pt := range fp.KirParamTys {
				if i == ctxIdx {
					continue
				}
				userTys = append(userTys, pt)
			}
			for i, ca := range callArgs {
				if i == ctxIdx {
					continue
				}
				userArgs = append(userArgs, ca)
			}
			fnPtr := fe.emitSymAddr(fp.Sym)
			tramp := fe.e.getOrCreateIndirectTrampoline(true, userTys, fp.KirRetTys)
			trampArgs := make([]int32, 0, 2+len(userArgs))
			trampArgs = append(trampArgs, envArg, fnPtr)
			trampArgs = append(trampArgs, userArgs...)
			fp = tramp
			callArgs = trampArgs
		}
	}

	canThrow := fe.hasDwarfEH && !fe.prologueBlocks[mirBI] && !fp.NoUnwind && !fp.Variadic && !backend.IsNoThrowRuntimeSym(fp.Sym)
	nRets := len(fp.KirRetTys)

	if !canThrow {
		r0Ty := TyVoid
		if nRets > 0 {
			r0Ty = fp.KirRetTys[0]
		}
		cVid := fe.emit(bInst{
			kind:     biCall,
			op:       OpCall,
			ty:       r0Ty,
			extra:    uint16(fp.KirFuncIdx),
			poolArgs: callArgs,
		})
		if nRets == 0 {
			return nil
		}
		out := make([]int32, nRets)
		out[0] = cVid
		for j := 1; j < nRets; j++ {
			out[j] = fe.emit(bInst{
				kind:  biPlain,
				op:    OpRetVal,
				ty:    fp.KirRetTys[j],
				extra: uint16(j),
				arg0:  cVid,
			})
		}
		return out
	}

	// DWARF EH OP_INVOKE path.
	// Zero-arg single/void return invokes can go straight to OP_INVOKE.
	// Any multi-return, ctx(k), or parameterized OP_INVOKE goes through a
	// cached local %pack bridge (so OP_INVOKE only passes OP_STACK_SLOT ptrs,
	// avoiding Kova 1.3.4's missing OP_INVOKE isel_fusion total_uses count and
	// missing M_INVOKE prologue ctx-save).
	needsBridge := nRets > 1 || hasCtxParamAttr(fp.KirParamAttrs) || len(callArgs) > 0
	if !needsBridge {
		r0Ty := TyVoid
		retVid := int32(-1)
		if nRets == 1 {
			r0Ty = fp.KirRetTys[0]
			retVid = fe.allocVid()
		}
		contBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{
			kind:      btInvoke,
			target0:   contBB,
			target1:   fe.ehLpadBB,
			calleeIdx: fp.KirFuncIdx,
			callArgs:  nil,
			retVid:    retVid,
			retTy:     r0Ty,
		}
		fe.curBB = contBB
		if nRets == 1 {
			return []int32{retVid}
		}
		return nil
	}

	ib := fe.e.getOrCreateInvokeBridge(fp, retLeaves)
	packSlot := fe.emitEntryStackSlot(ib.packSize, ib.packAl)
	for i, argVid := range callArgs {
		if i < len(ib.argOffs) && i < len(fp.KirParamTys) {
			p := fe.emitPtrAddConst(packSlot, ib.argOffs[i])
			fe.emitStoreScalar(p, argVid, fp.KirParamTys[i], false)
		}
	}

	if nRets <= 1 {
		r0Ty := TyVoid
		retVid := int32(-1)
		if nRets == 1 {
			r0Ty = fp.KirRetTys[0]
			retVid = fe.allocVid()
		}
		contBB := fe.newBlock()
		fe.blocks[fe.curBB].term = bTerm{
			kind:      btInvoke,
			target0:   contBB,
			target1:   fe.ehLpadBB,
			calleeIdx: ib.proto.KirFuncIdx,
			callArgs:  []int32{packSlot},
			retVid:    retVid,
			retTy:     r0Ty,
		}
		fe.curBB = contBB
		if nRets == 1 {
			return []int32{retVid}
		}
		return nil
	}

	rSz := retSz
	rAl := retAl
	if rSz <= 0 {
		rSz = int64(nRets) * 8
		rAl = 8
	}
	slot := fe.emitEntryStackSlot(rSz, rAl)
	bArgs := []int32{slot, packSlot}

	contBB := fe.newBlock()
	fe.blocks[fe.curBB].term = bTerm{
		kind:      btInvoke,
		target0:   contBB,
		target1:   fe.ehLpadBB,
		calleeIdx: ib.proto.KirFuncIdx,
		callArgs:  bArgs,
		retVid:    -1,
		retTy:     TyVoid,
	}
	fe.curBB = contBB

	out := make([]int32, nRets)
	for j, rty := range fp.KirRetTys {
		var off int64
		if j < len(retLeaves) {
			off = retLeaves[j].Offset
		} else {
			off = int64(j) * 8
		}
		p := fe.emitPtrAddConst(slot, off)
		out[j] = fe.emitLoadScalar(p, rty, false)
	}
	return out
}

func (fe *funcEmitter) typeDesc(tid hir.TypeID) *hir.TypeDesc {
	if tid == 0 || int(tid) >= len(fe.e.unit.Types) {
		return nil
	}
	return &fe.e.unit.Types[tid]
}

// finalize lowers the dynamic bBlock CFG into a verified contiguous KirFunc:
// prunes unreachable helper blocks, numbers final ValIDs sequentially, and
// remaps all operand / block / arg_pool references.
func (fe *funcEmitter) finalize() {
	fe.threadConstBranchJumps()
	nb := len(fe.blocks)
	// RPO walk over KIR blocks starting from bb0 (following jmp, br, invoke normal+unwind).
	vis := make([]bool, nb)
	post := make([]int, 0, nb)
	type frame struct {
		b   int
		idx int
	}
	succsOf := func(bb int) []int {
		t := &fe.blocks[bb].term
		switch t.kind {
		case btJmp:
			return []int{t.target0}
		case btBr, btInvoke:
			return []int{t.target0, t.target1}
		case btSwitch:
			ss := make([]int, 0, 1+len(t.switchCases))
			ss = append(ss, t.target0)
			for _, sc := range t.switchCases {
				ss = append(ss, sc.target)
			}
			return ss
		default:
			return nil
		}
	}
	if nb > 0 {
		vis[0] = true
		stk := []frame{{b: 0, idx: 0}}
		for len(stk) > 0 {
			top := &stk[len(stk)-1]
			ss := succsOf(top.b)
			if top.idx < len(ss) {
				si := ss[top.idx]
				top.idx++
				if si >= 0 && si < nb && !vis[si] {
					vis[si] = true
					stk = append(stk, frame{b: si, idx: 0})
				}
			} else {
				post = append(post, top.b)
				stk = stk[:len(stk)-1]
			}
		}
	}
	order := make([]int, len(post))
	bmap := make([]int, nb)
	for i := range bmap {
		bmap[i] = -1
	}
	for i := range post {
		bb := post[len(post)-1-i]
		order[i] = bb
		bmap[bb] = i
	}

	// Pass 1: assign final sequential ValIDs for every param, instruction, and terminator.
	vmap := make([]int32, fe.nextVid)
	for i := range vmap {
		vmap[i] = -1
	}
	curIdx := int32(0)
	for _, bb := range order {
		blk := fe.blocks[bb]
		for _, p := range blk.params {
			vmap[p.vid] = curIdx
			curIdx++
		}
		for _, ins := range blk.prefixInsts {
			vmap[ins.vid] = curIdx
			curIdx++
		}
		for _, ins := range blk.insts {
			vmap[ins.vid] = curIdx
			curIdx++
		}
		if blk.term.kind == btInvoke && blk.term.retVid >= 0 {
			vmap[blk.term.retVid] = curIdx
		}
		// Every block has exactly 1 terminator instruction.
		curIdx++
	}
	for oldVid, targetVid := range fe.valAlias {
		if oldVid >= 0 && int(oldVid) < len(vmap) && vmap[oldVid] < 0 {
			cur := targetVid
			for hops := 0; hops < 8; hops++ {
				if next, ok := fe.valAlias[cur]; ok {
					cur = next
				} else {
					break
				}
			}
			if cur >= 0 && int(cur) < len(vmap) && vmap[cur] >= 0 {
				vmap[oldVid] = vmap[cur]
			}
		}
	}

	remap := func(v int32) int32 {
		if v >= 0 && int(v) < len(vmap) {
			return vmap[v]
		}
		return v
	}

	kf := fe.kf
	kf.Consts = fe.consts
	kf.Blocks = make([]KirBlock, 0, len(order))
	kf.Insts = make([]KirInst, 0, curIdx)
	kf.ArgPool = nil

	pushPool := func(vs []int32) int32 {
		st := int32(len(kf.ArgPool))
		for _, v := range vs {
			kf.ArgPool = append(kf.ArgPool, remap(v))
		}
		return st
	}

	emitOneInst := func(ins bInst) {
		switch ins.kind {
		case biPlain:
			a0, a1 := ins.arg0, ins.arg1
			switch ins.op {
			case OpConstInt, OpConstFloat, OpStackSlot, OpSymAddr, OpBarrier, OpLandingPad, OpPoison, OpTrap, OpUnreachable:
				// Immediate / pool / index operands, not ValIDs.
			case OpLoad, OpAtomicLoad, OpNeg, OpFNeg, OpZExt, OpSExt, OpTrunc,
				OpSIToFP, OpUIToFP, OpFPToSI, OpFPToUI, OpFExt, OpFTrunc, OpBitcast,
				OpFreeze, OpAssume, OpRetVal, OpResume:
				a0 = remap(a0)
			default:
				// Binary ops, OpStore, OpAtomicStore, OpAtomicAdd/Xchg/And/Or, OpPtrAdd, OpICmp, OpFCmp.
				a0 = remap(a0)
				a1 = remap(a1)
			}
			kf.Insts = append(kf.Insts, makeInst(ins.op, ins.flags, ins.ty, ins.extra, a0, a1))
		case biSelect:
			st := pushPool(ins.poolArgs)
			kf.Insts = append(kf.Insts, makeInst(OpSelect, ins.flags, ins.ty, 0, st, int32(len(ins.poolArgs))))
		case biCall:
			st := pushPool(ins.poolArgs)
			kf.Insts = append(kf.Insts, makeInst(OpCall, ins.flags, ins.ty, ins.extra, st, int32(len(ins.poolArgs))))
		case biCallInd:
			st := pushPool(ins.poolArgs)
			kf.Insts = append(kf.Insts, makeInst(OpCallIndirect, ins.flags, ins.ty, uint16(len(ins.poolArgs)), remap(ins.arg0), st))
		case biIntrin:
			st := pushPool(ins.poolArgs)
			kf.Insts = append(kf.Insts, makeInst(OpIntrin, ins.flags, ins.ty, ins.extra, st, int32(len(ins.poolArgs))))
		case biAtomicCAS:
			st := pushPool(ins.poolArgs)
			kf.Insts = append(kf.Insts, makeInst(OpAtomicCAS, ins.flags, ins.ty, ins.extra, remap(ins.arg0), st))
		}
	}

	// Pass 2: materialize contiguous blocks and instructions.
	for _, bb := range order {
		blk := fe.blocks[bb]
		bStart := uint32(len(kf.Insts))
		for pi, p := range blk.params {
			kf.Insts = append(kf.Insts, makeInst(OpParam, FlagNone, p.ty, uint16(pi), 0, 0))
		}
		for _, ins := range blk.prefixInsts {
			emitOneInst(ins)
		}
		for _, ins := range blk.insts {
			emitOneInst(ins)
		}
		t := &blk.term
		switch t.kind {
		case btJmp:
			st := pushPool(t.args0)
			kf.Insts = append(kf.Insts, makeInst(OpJmp, FlagNone, TyVoid, uint16(bmap[t.target0]), st, int32(len(t.args0))))
		case btBr:
			a0St := pushPool(t.args0)
			a1St := pushPool(t.args1)
			descSt := int32(len(kf.ArgPool))
			kf.ArgPool = append(kf.ArgPool,
				int32(bmap[t.target0]), a0St, int32(len(t.args0)),
				int32(bmap[t.target1]), a1St, int32(len(t.args1)),
			)
			kf.Insts = append(kf.Insts, makeInst(OpBr, FlagNone, TyVoid, 0, remap(t.cond), descSt))
		case btInvoke:
			nSt := pushPool(t.args0)
			uSt := pushPool(t.args1)
			callSt := pushPool(t.callArgs)
			kf.ArgPool = append(kf.ArgPool,
				int32(bmap[t.target0]), nSt, int32(len(t.args0)),
				int32(bmap[t.target1]), uSt, int32(len(t.args1)),
			)
			kf.Insts = append(kf.Insts, makeInst(OpInvoke, FlagNone, t.retTy, uint16(t.calleeIdx), callSt, int32(len(t.callArgs))))
		case btSwitch:
			poolStart := int32(len(kf.ArgPool))
			kf.ArgPool = append(kf.ArgPool, int32(bmap[t.target0]))
			for _, sc := range t.switchCases {
				kf.ArgPool = append(kf.ArgPool, sc.val, int32(bmap[sc.target]))
			}
			kf.Insts = append(kf.Insts, makeInst(OpSwitch, FlagNone, TyVoid, uint16(len(t.switchCases)), remap(t.switchVal), poolStart))
		case btRet:
			st := pushPool(t.args0)
			kf.Insts = append(kf.Insts, makeInst(OpRet, FlagNone, TyVoid, 0, st, int32(len(t.args0))))
		default:
			kf.Insts = append(kf.Insts, makeInst(OpUnreachable, FlagNone, TyVoid, 0, 0, 0))
		}
		kf.Blocks = append(kf.Blocks, KirBlock{
			InstStart:  bStart,
			InstCount:  uint32(len(kf.Insts)) - bStart,
			ParamCount: uint32(len(blk.params)),
		})
	}
}
