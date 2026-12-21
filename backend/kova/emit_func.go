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
	srcLine  uint32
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
	callFlags   uint16        // btInvoke / btInvokeIndirect (FlagNone or FlagCallSwiftSelf)
	callArgs    []int32       // btInvoke / btInvokeIndirect
	retVid      int32         // btInvoke / btInvokeIndirect result virtual ID (-1 if void)
	retTy       uint16        // btInvoke / btInvokeIndirect result KIR type
	switchVal   int32         // btSwitch scrutinee (TyI64)
	switchCases []bSwitchCase // btSwitch dense cases
	srcLine     uint32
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
	wasDwarfEH     bool
	hasSetjmp      bool
	ehBodyBlk      uint32
	ehUnwindBlk    uint32
	ehCatchPtr     int32
	panicFramePtr  int32
	ehLpadBB       int
	prologueBlocks map[int]bool
	deadVal        []bool

	// Cached function-level / dominator-tree TLS pointer (__llgo2_tls_ptr or $coro param 0 .tls).
	coroTlsVid      int32
	cachedTlsBB     int
	cachedTlsVid    int32
	entryTlsVid     int32
	curMirBI        int
	inColdSubBlock  bool
	tlsHoistBlk     int
	mirIdom         []int
	inEHUnwind      []bool
	mirBlkTlsVid    []int32
	blkHadInvoke    []bool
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

	// Block-local and bb0-prefix constant deduplication to avoid bloating KIR
	// instructions and constant pools on large functions.
	constPoolIdx   map[uint64]int32
	prefixConstInt map[constIntKey]int32
	bbConstBB      int
	bbConstInt     map[constIntKey]int32
	bbNullPtr      int32
	curLine        uint32
}

type constIntKey struct {
	ty  uint16
	val uint64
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
		tlsHoistBlk:   -1,
		mirBlkTlsVid:  make([]int32, len(fn.Blocks)),
		blkHadInvoke:  make([]bool, len(fn.Blocks)),
		activeCMState: -1,
		sretPtr:       -1,
		bbConstBB:     -1,
		bbNullPtr:     -1,
	}
	for i := range fe.mirEntryBB {
		fe.mirEntryBB[i] = -1
		fe.mirExitBB[i] = -1
		fe.mirBlkTlsVid[i] = -1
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
	fe.wasDwarfEH = fe.hasDwarfEH
	if fe.hasDwarfEH && !fe.hasAnyThrowingSiteInNormalCFG() {
		fe.hasDwarfEH = false
	}

	// Compute reachable MIR blocks in RPO order (including ehUnwindBlk if DWARF EH).
	fe.computeReachableRPO()
	if fe.wasDwarfEH && !fe.hasDwarfEH {
		fe.markDeadEHPrologueOps()
	}
	fe.computeLoadLeafMask()
	fe.computeMIRDomInfo()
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

	// Identify OpAlloc values referenced by at least one reachable non-dead
	// data operand so dead allocas skip zero-init even at -O0/-Oz. Live
	// allocas emit zero-init in bb0 prefix (preserving GC/EH safepoint
	// invariants), while Kova Stage 1.5 (`slot_dse` + `slot_sink`) eliminates
	// overwritten stores and sinks cold-branch zero-inits automatically.
	usedAllocs := fe.computeUsedAllocs()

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
			if fe.isDeadVal(vid) {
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
			slot := fe.emitEntryStackSlot(sz, al)
			if usedAllocs[i] && sz > 0 && (v.Flags&mir.FlagNoZeroInit) == 0 && !strings.HasPrefix(v.AuxSym, ".coro.ret") {
				fe.emitZeroMemPrefix(slot, sz)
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

	fe.tlsHoistBlk = fe.planTlsHoist()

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
			succs := mirBlockActiveSuccs(fe.fn, top.b)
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
	normalCount := len(post)
	if fe.hasDwarfEH && int(fe.ehUnwindBlk) < n {
		dfs(int(fe.ehUnwindBlk))
	}
	fe.rpoOrder = make([]int, 0, len(post))
	// Emit normal CFG blocks in RPO first (block 0 is guaranteed first because
	// it is the root of dfs(0), and every multi-block prologue such as
	// dstack_push completes before any EH-only ehUnwindBlk is emitted).
	for i := normalCount - 1; i >= 0; i-- {
		bi := post[i]
		fe.rpoOrder = append(fe.rpoOrder, bi)
		fe.reachable[bi] = true
	}
	// Emit EH-only unwind blocks in RPO after all normal blocks so values
	// defined in non-zero prologue blocks are already materialized in fe.vals.
	for i := len(post) - 1; i >= normalCount; i-- {
		bi := post[i]
		fe.rpoOrder = append(fe.rpoOrder, bi)
		fe.reachable[bi] = true
	}
}

func (fe *funcEmitter) isDeadVal(vid mir.ValueID) bool {
	return int(vid) < len(fe.deadVal) && fe.deadVal[vid]
}

func (fe *funcEmitter) blockHasEmittedTls(blkIdx int) bool {
	if blkIdx < 0 {
		return false
	}
	if blkIdx == fe.tlsHoistBlk {
		return true
	}
	return blkIdx < len(fe.mirBlkTlsVid) && fe.mirBlkTlsVid[blkIdx] >= 0
}

func (fe *funcEmitter) computeMIRDomInfo() {
	nBlks := len(fe.fn.Blocks)
	if nBlks == 0 || len(fe.rpoOrder) == 0 {
		return
	}
	rpoNum := make([]int, nBlks)
	for i := range rpoNum {
		rpoNum[i] = -1
	}
	for idx, bi := range fe.rpoOrder {
		rpoNum[bi] = idx
	}
	idom := make([]int, nBlks)
	for i := range idom {
		idom[i] = -1
	}
	idom[0] = 0
	intersect := func(a, b int) int {
		for a != b {
			for rpoNum[a] > rpoNum[b] {
				a = idom[a]
			}
			for rpoNum[b] > rpoNum[a] {
				b = idom[b]
			}
		}
		return a
	}
	for changed := true; changed; {
		changed = false
		for _, bi := range fe.rpoOrder {
			if bi == 0 {
				continue
			}
			newIdom := -1
			for _, p := range fe.fn.Blocks[bi].Preds {
				pi := int(p)
				if pi < 0 || pi >= nBlks || idom[pi] == -1 {
					continue
				}
				if newIdom == -1 {
					newIdom = pi
				} else {
					newIdom = intersect(pi, newIdom)
				}
			}
			if fe.hasDwarfEH && uint32(bi) == fe.ehUnwindBlk && newIdom == -1 {
				newIdom = 0
			}
			if newIdom != -1 && idom[bi] != newIdom {
				idom[bi] = newIdom
				changed = true
			}
		}
	}
	fe.mirIdom = idom

	// Mark blocks reachable from ehUnwindBlk when DWARF EH is active.
	if fe.hasDwarfEH && int(fe.ehUnwindBlk) < nBlks {
		inUnw := make([]bool, nBlks)
		inUnw[fe.ehUnwindBlk] = true
		wl := []int{int(fe.ehUnwindBlk)}
		for len(wl) > 0 {
			cur := wl[len(wl)-1]
			wl = wl[:len(wl)-1]
			for _, s := range fe.fn.Blocks[cur].Succs {
				si := int(s)
				if si >= 0 && si < nBlks && !inUnw[si] {
					inUnw[si] = true
					wl = append(wl, si)
				}
			}
		}
		fe.inEHUnwind = inUnw
	}

	// Scan reachable blocks for setjmp / returns_twice calls.
	for _, bi := range fe.rpoOrder {
		for _, vid := range fe.fn.Blocks[bi].Values {
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpCall || v.Op == mir.OpForeignCall {
				if v.AuxSym == "setjmp" || v.AuxSym == "_setjmp" || v.AuxSym == "__llgo2_setjmp" {
					fe.hasSetjmp = true
					return
				}
			}
		}
	}
}

func (fe *funcEmitter) mirDominates(a, b int) bool {
	if a == b {
		return true
	}
	if a < 0 || b < 0 || b >= len(fe.mirIdom) || fe.mirIdom[b] == -1 {
		return false
	}
	cur := b
	for cur != 0 && cur != -1 {
		if cur == a {
			return true
		}
		next := fe.mirIdom[cur]
		if next == cur {
			break
		}
		cur = next
	}
	return cur == a
}

// planTlsHoist selects the dominating MIR block (dominator-tree LCA walked out
// of natural loops and switch-dispatch blocks) where a single __llgo2_tls_ptr()
// call should be hoisted so multiple TLS sites or loop-resident TLS users share
// one lookup without penalizing TLS-free leaf fast paths (e.g. cold single-error
// paths like (*operationContext).Err or cold-branch helpers).
// Returns -1 when no hoisting should be performed.
func (fe *funcEmitter) planTlsHoist() int {
	if fe.panicFramePtr >= 0 || fe.hasSetjmp || fe.coroTlsVid >= 0 || fe.e.tp.isWasm || fe.e.tp.isEmbedded {
		return -1
	}
	nBlks := len(fe.fn.Blocks)
	if nBlks == 0 || len(fe.mirIdom) != nBlks {
		return -1
	}

	// Compute exact natural loop membership via dominator backedges.
	inLoop := make([]bool, nBlks)
	for _, u := range fe.rpoOrder {
		for _, s := range mirBlockActiveSuccs(fe.fn, u) {
			h := int(s)
			if h >= 0 && h < nBlks && fe.reachable[h] && fe.mirDominates(h, u) {
				inLoop[h] = true
				if u != h {
					wl := []int{u}
					seen := map[int]bool{h: true, u: true}
					inLoop[u] = true
					for len(wl) > 0 {
						cur := wl[len(wl)-1]
						wl = wl[:len(wl)-1]
						for _, p := range fe.fn.Blocks[cur].Preds {
							pi := int(p)
							if pi >= 0 && pi < nBlks && fe.reachable[pi] && !seen[pi] {
								seen[pi] = true
								inLoop[pi] = true
								wl = append(wl, pi)
							}
						}
					}
				}
			}
		}
	}

	// Check whether inline TLAB is eligible for this function (matches tryEmitInlineTLAB).
	tlabFuncOK := fe.e.optLevel >= backend.OptO2 &&
		fe.e.tp.ptrSize == 8 && fe.e.tp.isNativeGoGC &&
		!fe.e.tp.isWasm && !fe.e.tp.isEmbedded && !fe.e.tp.isWindows &&
		(fe.decl == nil || (!fe.decl.OptForSize && !fe.decl.IsCoroCold && !fe.decl.IsCoroResume && !fe.decl.Synthetic)) &&
		!strings.HasPrefix(fe.fn.Name, "runtime.") && !strings.HasPrefix(fe.fn.Name, "__llgo2_") &&
		!strings.HasSuffix(fe.fn.Name, ".init") && !strings.Contains(fe.fn.Name, ".init.")

	tlsSites := 0
	tlsInBB0 := false
	tlsInLoop := false
	wbSites := 0
	hasEntryGCPush := false
	blkHasTls := make([]bool, nBlks)
	tlsBlks := make([]int, 0, 8)
	recordTls := func(bi int) {
		tlsSites++
		if !blkHasTls[bi] {
			blkHasTls[bi] = true
			tlsBlks = append(tlsBlks, bi)
		}
		if bi == 0 {
			tlsInBB0 = true
		}
		if inLoop[bi] {
			tlsInLoop = true
		}
	}

	for _, bi := range fe.rpoOrder {
		b := &fe.fn.Blocks[bi]
		if strings.Contains(b.Label, "panic") || strings.Contains(b.Label, "unwind") || strings.Contains(b.Label, "lpad") {
			continue
		}
		if fe.hasDwarfEH && bi < len(fe.inEHUnwind) && fe.inEHUnwind[bi] {
			continue
		}
		for _, vid := range b.Values {
			if fe.isDeadVal(vid) {
				continue
			}
			v := &fe.fn.Values[vid]
			switch v.Op {
			case mir.OpIntrinsic:
				if v.AuxSym == "llgo2.tls_ptr" || v.AuxSym == "llgo2.dstack_push" || v.AuxSym == "llgo2.dstack_pop" {
					recordTls(bi)
				} else if v.AuxSym == "llgo2.wb_ptr" && fe.e.tp.isNativeGoGC {
					args := fe.fn.ValueArgs(vid)
					if len(args) == 0 || !fe.isLocalAddr(args[0]) {
						wbSites++
					}
				}
			case mir.OpCall, mir.OpForeignCall:
				if bi == 0 && strings.HasPrefix(v.AuxSym, "__llgo2_gc_push") {
					hasEntryGCPush = true
				} else if v.AuxSym == "__llgo2_tls_ptr" ||
					v.AuxSym == "__llgo2_coro_nosuspend_enter" || v.AuxSym == "__llgo2_coro_nosuspend_exit" ||
					(v.Op == mir.OpForeignCall && (v.AuxSym == "__llgo2_dstack_push" || v.AuxSym == "__llgo2_dstack_pop" ||
						v.AuxSym == "__llgo2_dstack_get_top" || v.AuxSym == "__llgo2_coro_get_susp" ||
						v.AuxSym == "__llgo2_coro_set_susp" ||
						((v.Flags&mir.FlagCWrapSafe) != 0 && fe.e.tp.ptrSize == 8 &&
							(v.Flags&(mir.FlagNoEnterC|mir.FlagNoExitC)) != (mir.FlagNoEnterC|mir.FlagNoExitC)))) {
					recordTls(bi)
				} else if tlabFuncOK && (v.AuxSym == "__llgo2_alloc" || v.AuxSym == "__llgo2_alloc_gc") {
					args := fe.fn.ValueArgs(vid)
					nCallArgs := len(args)
					if nCallArgs > 0 {
						nCallArgs--
					}
					if nCallArgs >= 1 && fe.fn.Values[args[0]].Op == mir.OpConstInt &&
						fe.fn.Values[args[0]].AuxInt >= 1 && fe.fn.Values[args[0]].AuxInt <= 128 {
						okGC := v.AuxSym == "__llgo2_alloc" ||
							(nCallArgs >= 3 && fe.fn.Values[args[1]].Op == mir.OpConstInt && fe.fn.Values[args[2]].Op == mir.OpConstInt)
						if okGC {
							recordTls(bi)
						}
					}
				}
			case mir.OpWriteBarrier:
				if fe.e.tp.isNativeGoGC {
					args := fe.fn.ValueArgs(vid)
					if len(args) == 0 || !fe.isLocalAddr(args[0]) {
						wbSites++
					}
				}
			}
		}
	}

	if tlsSites == 0 {
		return -1
	}
	if tlsInBB0 {
		if hasEntryGCPush {
			return -1
		}
		return 0
	}

	// allReturnViaTls reports whether EVERY normal TermReturn path reachable from
	// `start` passes through at least one block in blkHasTls (PRE anticipability).
	allReturnViaTls := func(start int) bool {
		if start < 0 || start >= nBlks {
			return false
		}
		vis := make([]bool, nBlks)
		vis[start] = true
		wl := []int{start}
		sawTls := false
		for len(wl) > 0 {
			cur := wl[len(wl)-1]
			wl = wl[:len(wl)-1]
			if blkHasTls[cur] {
				sawTls = true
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
		return sawTls
	}

	// Find natural loop headers whose back-edges ALWAYS pass through a TLS block
	// (every iteration of the loop executes TLS, as opposed to a hot TLS-free loop
	// like maps.(*Iter).Next with a rare cold TLS branch inside it).
	dom := func(a, b int) bool {
		for cur := b; cur >= 0; cur = fe.mirIdom[cur] {
			if cur == a {
				return true
			}
			if cur == 0 {
				break
			}
		}
		return false
	}
	hotLoopTlsBlks := make([]int, 0, 4)
	hasHotTlsLoop := false
	if tlsInLoop {
		loopHdrs := make(map[int]bool)
		for _, bi := range fe.rpoOrder {
			for _, s := range fe.fn.Blocks[bi].Succs {
				si := int(s)
				if si >= 0 && si < nBlks && dom(si, bi) {
					loopHdrs[si] = true
				}
			}
		}
		for hdr := range loopHdrs {
			// Check whether hdr can reach a back-edge to hdr without hitting blkHasTls.
			if blkHasTls[hdr] {
				hasHotTlsLoop = true
				hotLoopTlsBlks = append(hotLoopTlsBlks, hdr)
				continue
			}
			vis := make([]bool, nBlks)
			wl := make([]int, 0, 8)
			sawTlsInLoop := false
			hasTlsFreeIter := false
			for _, s := range fe.fn.Blocks[hdr].Succs {
				si := int(s)
				if si == hdr {
					hasTlsFreeIter = true
					break
				}
				if si >= 0 && si < nBlks && dom(hdr, si) && !vis[si] {
					vis[si] = true
					wl = append(wl, si)
				}
			}
			for len(wl) > 0 && !hasTlsFreeIter {
				cur := wl[len(wl)-1]
				wl = wl[:len(wl)-1]
				if blkHasTls[cur] {
					sawTlsInLoop = true
					continue
				}
				for _, s := range fe.fn.Blocks[cur].Succs {
					si := int(s)
					if si == hdr {
						hasTlsFreeIter = true
						break
					}
					if si >= 0 && si < nBlks && dom(hdr, si) && !vis[si] {
						vis[si] = true
						wl = append(wl, si)
					}
				}
			}
			if sawTlsInLoop && !hasTlsFreeIter {
				hasHotTlsLoop = true
				hotLoopTlsBlks = append(hotLoopTlsBlks, hdr)
			}
		}
	}

	shouldHoist := hasHotTlsLoop || tlsSites >= 2
	if !shouldHoist && tlsSites+wbSites >= 2 {
		// Single non-loop TLS site + write barrier(s): hoist only when EVERY normal
		// return path from bb0 passes through a TLS site.
		shouldHoist = allReturnViaTls(0)
	}
	if !shouldHoist {
		return -1
	}

	// Compute dominator-tree LCA of the target TLS-using blocks.
	// If we have hot TLS loops (every iteration hits TLS) alongside unrelated cold
	// TLS sites, anchor the LCA on the hot loops first if the combined LCA would
	// drag hoisting onto a TLS-free fast path.
	rpoNum := make([]int, nBlks)
	for i := range rpoNum {
		rpoNum[i] = -1
	}
	for idx, bi := range fe.rpoOrder {
		rpoNum[bi] = idx
	}
	intersect := func(a, b int) int {
		for a != b {
			for rpoNum[a] > rpoNum[b] {
				a = fe.mirIdom[a]
			}
			for rpoNum[b] > rpoNum[a] {
				b = fe.mirIdom[b]
			}
		}
		return a
	}
	computeLCA := func(blks []int) int {
		l := blks[0]
		for _, bIdx := range blks[1:] {
			if fe.mirIdom[bIdx] == -1 {
				return 0
			}
			l = intersect(l, bIdx)
		}
		return l
	}

	// Avoid hoisting into a loop or into a pure switch/range-guard/trampoline
	// block that switch_lower wants to absorb into an O(1) OpSwitch.
	isSwitchBlockCand := func(bi int) bool {
		if bi <= 0 || bi >= nBlks {
			return false
		}
		b := &fe.fn.Blocks[bi]
		if len(b.Preds) == 1 && b.Term == mir.TermJump && len(b.Values) == 0 {
			return true
		}
		if b.Term == mir.TermBranch && b.Cond != mir.NoValue {
			if _, _, _, _, _, ok := fe.matchEqIntBranch(bi); ok {
				return true
			}
			if _, _, _, ok := fe.matchBoundCmp(b.Cond); ok {
				return true
			}
			if len(b.Preds) == 2 && len(fe.phisByMIR[bi]) == 1 && fe.phisByMIR[bi][0].mirVid == b.Cond {
				return true
			}
		}
		return false
	}

	liftOutOfLoopAndSwitch := func(l int) int {
		for l != 0 && (inLoop[l] || isSwitchBlockCand(l)) {
			next := fe.mirIdom[l]
			if next < 0 || next == l {
				return 0
			}
			l = next
		}
		return l
	}

	lca := liftOutOfLoopAndSwitch(computeLCA(tlsBlks))
	// PRE anticipability guard: never hoist __llgo2_tls_ptr to a block that has a
	// TLS-free normal return path unless it hoists above a hot TLS loop.
	if !allReturnViaTls(lca) {
		if hasHotTlsLoop {
			lca = liftOutOfLoopAndSwitch(computeLCA(hotLoopTlsBlks))
		} else {
			return -1
		}
	}
	if lca == 0 && hasEntryGCPush {
		return -1
	}
	return lca
}

func (fe *funcEmitter) lookupDomTlsVid() int32 {
	if fe.coroTlsVid >= 0 {
		return fe.coroTlsVid
	}
	if fe.entryTlsVid >= 0 {
		return fe.entryTlsVid
	}
	if fe.cachedTlsBB == fe.curBB && fe.cachedTlsVid >= 0 {
		return fe.cachedTlsVid
	}
	if fe.panicFramePtr < 0 && !fe.hasSetjmp && fe.curMirBI >= 0 && fe.curMirBI < len(fe.mirIdom) {
		inCurUnw := fe.hasDwarfEH && fe.curMirBI < len(fe.inEHUnwind) && fe.inEHUnwind[fe.curMirBI]
		d := fe.curMirBI
		for steps := 0; steps < 64 && d >= 0 && d < len(fe.mirBlkTlsVid); steps++ {
			if inCurUnw && d != 0 && (d >= len(fe.inEHUnwind) || !fe.inEHUnwind[d]) {
				break
			}
			if fe.mirBlkTlsVid[d] >= 0 {
				return fe.mirBlkTlsVid[d]
			}
			if d == 0 {
				break
			}
			next := fe.mirIdom[d]
			if next == d {
				break
			}
			d = next
		}
	}
	return -1
}

func (fe *funcEmitter) recordBlockTlsVid(v int32) {
	if fe.panicFramePtr >= 0 || fe.hasSetjmp || fe.inColdSubBlock {
		return
	}
	if fe.curMirBI < 0 || fe.curMirBI >= len(fe.mirBlkTlsVid) {
		return
	}
	if fe.blkHadInvoke[fe.curMirBI] {
		return
	}
	if fe.mirBlkTlsVid[fe.curMirBI] < 0 {
		fe.mirBlkTlsVid[fe.curMirBI] = v
	}
	if fe.curMirBI == 0 && fe.entryTlsVid < 0 {
		fe.entryTlsVid = v
	}
}

func (fe *funcEmitter) getTlsPtr() int32 {
	if v := fe.lookupDomTlsVid(); v >= 0 {
		return v
	}
	fp := fe.e.getOrDeclareProto("__llgo2_tls_ptr")
	v := fe.emit(bInst{
		kind:  biCall,
		op:    OpCall,
		ty:    TyPtrAs0,
		extra: uint16(fp.KirFuncIdx),
	})
	fe.cachedTlsBB = fe.curBB
	fe.cachedTlsVid = v
	fe.recordBlockTlsVid(v)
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

func (fe *funcEmitter) computeUsedAllocs() []bool {
	nVals := len(fe.fn.Values)
	used := make([]bool, nVals)
	for _, bi := range fe.rpoOrder {
		b := &fe.fn.Blocks[bi]
		for _, vid := range b.Values {
			if fe.isDeadVal(vid) {
				continue
			}
			v := &fe.fn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				continue
			}
			args := fe.fn.ValueArgs(vid)
			scanN := len(args)
			if v.Op.RequiresMem() && scanN > 0 {
				scanN--
			}
			for k := 0; k < scanN; k++ {
				if int(args[k]) < nVals {
					used[args[k]] = true
				}
			}
		}
		if b.Cond != mir.NoValue && int(b.Cond) < nVals {
			used[b.Cond] = true
		}
		if b.RetVal != mir.NoValue && int(b.RetVal) < nVals {
			used[b.RetVal] = true
		}
	}
	return used
}

// finalize lowers the dynamic bBlock CFG into a verified contiguous KirFunc:
// prunes unreachable helper blocks, numbers final ValIDs sequentially, and
// remaps all operand / block / arg_pool references.
func (fe *funcEmitter) finalize() {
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

	// Go semantics forbid sibling tail-call elimination on real Go functions so
	// runtime.Caller / runtime.Callers / panic tracebacks preserve every Go frame
	// (matching LLVM backend/llvm/cshim_emit.cpp). Compiler-generated forwarding
	// trampolines keep sibling tail calls enabled.
	if !fe.isTailWrapper() {
		for _, bb := range order {
			blk := fe.blocks[bb]
			if blk.term.kind != btRet || len(blk.insts) == 0 {
				continue
			}
			k := len(blk.insts) - 1
			for k > 0 && blk.insts[k].kind == biPlain && blk.insts[k].op == OpRetVal {
				k--
			}
			if blk.insts[k].kind == biCall && int(blk.insts[k].extra) != fe.fp.KirFuncIdx {
				blk.insts = append(blk.insts, bInst{
					vid:   fe.allocVid(),
					kind:  biIntrin,
					op:    OpIntrin,
					ty:    TyVoid,
					extra: IntrinAsmBarrier,
				})
			}
		}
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
	var callSites []kovaCallSite
	recordCall := func(callee string, srcLine uint32) {
		if srcLine == 0 {
			return
		}
		callSites = append(callSites, kovaCallSite{callee: callee, pos: srcLine})
	}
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
			if ins.kind == biCall && int(ins.extra) < len(fe.e.mod.Funcs) {
				recordCall(fe.e.mod.Funcs[ins.extra].Name, ins.srcLine)
			} else if ins.kind == biCallInd {
				recordCall("", ins.srcLine)
			}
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
			if t.calleeIdx >= 0 && t.calleeIdx < len(fe.e.mod.Funcs) {
				recordCall(fe.e.mod.Funcs[t.calleeIdx].Name, t.srcLine)
			}
			nSt := pushPool(t.args0)
			uSt := pushPool(t.args1)
			callSt := pushPool(t.callArgs)
			kf.ArgPool = append(kf.ArgPool,
				int32(bmap[t.target0]), nSt, int32(len(t.args0)),
				int32(bmap[t.target1]), uSt, int32(len(t.args1)),
			)
			kf.Insts = append(kf.Insts, makeInst(OpInvoke, t.callFlags, t.retTy, uint16(t.calleeIdx), callSt, int32(len(t.callArgs))))
		case btInvokeIndirect:
			recordCall("", t.srcLine)
			nSt := pushPool(t.args0)
			uSt := pushPool(t.args1)
			callSt := pushPool(t.callArgs)
			kf.ArgPool = append(kf.ArgPool,
				int32(bmap[t.target0]), nSt, int32(len(t.args0)),
				int32(bmap[t.target1]), uSt, int32(len(t.args1)),
			)
			kf.Insts = append(kf.Insts, makeInst(OpInvokeIndirect, t.callFlags, t.retTy, uint16(len(t.callArgs)), remap(t.fnPtr), callSt))
		case btSwitch:
			needConst := false
			for _, sc := range t.switchCases {
				if sc.val < -2147483648 || sc.val > 2147483647 {
					needConst = true
					break
				}
			}
			poolStart := int32(len(kf.ArgPool))
			kf.ArgPool = append(kf.ArgPool, int32(bmap[t.target0]))
			swFlags := FlagNone
			if needConst {
				swFlags = FlagSwConstKeys
			}
			for _, sc := range t.switchCases {
				var keySlot int32
				if needConst {
					keySlot = fe.addConst(uint64(sc.val))
				} else {
					keySlot = int32(sc.val)
				}
				kf.ArgPool = append(kf.ArgPool, keySlot, int32(bmap[sc.target]))
			}
			kf.Insts = append(kf.Insts, makeInst(OpSwitch, swFlags, TyVoid, uint16(len(t.switchCases)), remap(t.switchVal), poolStart))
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
	kf.Consts = fe.consts
	if fe.e.fnDebug != nil {
		var declPos uint32
		if fe.fn != nil && fe.fn.Line != 0 {
			declPos = fe.fn.Line
		}
		if declPos == 0 {
			for i := range fe.fn.Values {
				if fe.fn.Values[i].Line != 0 {
					declPos = fe.fn.Values[i].Line
					break
				}
			}
		}
		fe.e.fnDebug[kf.Name] = &kovaFnDebug{
			declPos:   declPos,
			callSites: callSites,
		}
	}
}

func (fe *funcEmitter) isTailWrapper() bool {
	if fe.decl != nil && fe.decl.Synthetic {
		return true
	}
	name := fe.fn.Name
	if strings.HasSuffix(name, "$iface") ||
		strings.HasSuffix(name, "$thunk") ||
		strings.HasSuffix(name, "$bound") ||
		strings.HasSuffix(name, "$tfn") ||
		strings.HasSuffix(name, "$cl") ||
		strings.HasSuffix(name, "$gentry") ||
		strings.HasSuffix(name, "$resume") {
		return true
	}
	// Full-coro entry wrappers (F when companion F$resume exists) keep tail calls enabled.
	if fe.e.declBySym[name+"$resume"] != nil || fe.e.definedSyms[name+"$resume"] {
		return true
	}
	return false
}
