package kova

import (
	"strings"

	"github.com/xgo-dev/llgo2/backend"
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
	scalar kval   // valid when kind == valScalar
	elems  []kval // valid when kind == valTuple
	memPtr int32  // TyPtrAs0 ValID valid when kind == valMem
	tid    hir.TypeID
}

// Builder-level instruction and block representations finalized into contiguous KirFunc.
type bInstKind uint8

const (
	biPlain     bInstKind = iota // Direct 16B KirInst with virtual ValIDs in Arg0/Arg1 (per opcode)
	biSelect                     // OP_SELECT: poolArgs = [cond, tv, fv]
	biCall                       // OP_CALL: extra = calleeIdx, poolArgs = call args
	biCallInd                    // OP_CALL_INDIRECT: Arg0 = fnPtr, poolArgs = call args
	biIntrin                     // OP_INTRIN: extra = intrinID, poolArgs = intrin args
	biAtomicCAS                  // OP_ATOMIC_CAS: Arg0 = ptr, extra = ord, poolArgs = [exp, des]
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
	btInvokeIndirect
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
	fnPtr       int32         // btInvokeIndirect
	callFlags   uint16        // btInvokeIndirect (FlagNone or FlagCallSwiftSelf)
	callArgs    []int32       // btInvoke / btInvokeIndirect
	retVid      int32         // btInvoke / btInvokeIndirect result virtual ID (-1 if void)
	retTy       uint16        // btInvoke / btInvokeIndirect result KIR type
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
	activeCMState   int32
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
		e:             e,
		fn:            fn,
		decl:          decl,
		fp:            fp,
		kf:            kf,
		vals:          make([]valRep, len(fn.Values)),
		reachable:     make([]bool, len(fn.Blocks)),
		mirEntryBB:    make([]int, len(fn.Blocks)),
		mirExitBB:     make([]int, len(fn.Blocks)),
		phisByMIR:     make([][]phiSlot, len(fn.Blocks)),
		ehCatchPtr:    -1,
		panicFramePtr: -1,
		ehLpadBB:      -1,
		coroTlsVid:    -1,
		cachedTlsBB:   -1,
		cachedTlsVid:  -1,
		entryTlsVid:   -1,
		activeCMState: -1,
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
	fe.hoistEntryTls = fe.shouldHoistEntryTls()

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

// shouldHoistEntryTls reports whether a non-coro, non-SJLJ function should emit
// a single function-level __llgo2_tls_ptr() at the top of bb0 so multiple TLS
// users (lazy GC shadow-frame pushes, inline TLAB, dstack, ADR-09 C calls,
// nosuspend guards, and write barriers) share one TLS lookup instead of
// repeating __llgo2_tls_ptr / __llgo2_gc_wb_ptr.
// Functions with an eager entry __llgo2_gc_push* return TLS directly and do not
// need a separate pre-call; functions with only a single cold non-loop TLS site
// (e.g. (*operationContext).Err) keep their hot path TLS-free.
func (fe *funcEmitter) shouldHoistEntryTls() bool {
	if fe.isCoroFunc || fe.panicFramePtr >= 0 || fe.coroTlsVid >= 0 || fe.e.tp.isWasm || fe.e.tp.isEmbedded {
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
			case mir.OpCall, mir.OpForeignCall:
				if bi == 0 && strings.HasPrefix(v.AuxSym, "__llgo2_gc_push") {
					hasEntryGCPush = true
				} else if v.AuxSym == "__llgo2_dstack_push" || v.AuxSym == "__llgo2_dstack_pop" ||
					v.AuxSym == "__llgo2_dstack_get_top" || v.AuxSym == "__llgo2_coro_get_susp" ||
					v.AuxSym == "__llgo2_coro_set_susp" || v.AuxSym == "__llgo2_coro_nosuspend_enter" ||
					v.AuxSym == "__llgo2_coro_nosuspend_exit" ||
					(v.Op == mir.OpForeignCall && (v.Flags&mir.FlagCWrapSafe) != 0 && fe.e.tp.ptrSize == 8) {
					tlsSites++
					blkHasTls[bi] = true
					if bi == 0 {
						tlsInBB0 = true
					}
					if inLoop[bi] {
						tlsInLoop = true
					}
				} else if (v.AuxSym == "__llgo2_alloc" || v.AuxSym == "__llgo2_alloc_gc" || v.AuxSym == "__llgo2_alloc_gc_ext") && fe.e.optLevel >= backend.OptO2 {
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
	// chain (even after OpNilCheck / WB fallthrough splits in mir block 0;
	// for DWARF EH functions, mir block 0 is strictly inside prologueBlocks[0]
	// with zero OP_INVOKE so bb0 dominates ehLpadBB as well).
	if !fe.isCoroFunc && fe.panicFramePtr < 0 && fe.curMirBI == 0 && !fe.inColdSubBlock {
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
		case btBr, btInvoke, btInvokeIndirect:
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
		if (blk.term.kind == btInvoke || blk.term.kind == btInvokeIndirect) && blk.term.retVid >= 0 {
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
		case btInvokeIndirect:
			nSt := pushPool(t.args0)
			uSt := pushPool(t.args1)
			callSt := pushPool(t.callArgs)
			kf.ArgPool = append(kf.ArgPool,
				int32(bmap[t.target0]), nSt, int32(len(t.args0)),
				int32(bmap[t.target1]), uSt, int32(len(t.args1)),
			)
			kf.Insts = append(kf.Insts, makeInst(OpInvokeIndirect, t.callFlags, t.retTy, uint16(len(t.callArgs)), remap(t.fnPtr), callSt))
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
