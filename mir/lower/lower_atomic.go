package lower

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

type atomicSpec struct {
	intr string // "llgo2.atomic.<op>.<width>.<ord>"
	args int    // expected non-mem argument count
	wb   bool   // emit llgo2.wb_ptr(addr, newVal) before atomic write
}

var syncAtomicTable = map[string]atomicSpec{
	"LoadInt32":             {intr: "llgo2.atomic.load.32.seqcst", args: 1},
	"LoadUint32":            {intr: "llgo2.atomic.load.32.seqcst", args: 1},
	"LoadInt64":             {intr: "llgo2.atomic.load.64.seqcst", args: 1},
	"LoadUint64":            {intr: "llgo2.atomic.load.64.seqcst", args: 1},
	"LoadUintptr":           {intr: "llgo2.atomic.load.word.seqcst", args: 1},
	"LoadPointer":           {intr: "llgo2.atomic.load.ptr.seqcst", args: 1},
	"StoreInt32":            {intr: "llgo2.atomic.store.32.seqcst", args: 2},
	"StoreUint32":           {intr: "llgo2.atomic.store.32.seqcst", args: 2},
	"StoreInt64":            {intr: "llgo2.atomic.store.64.seqcst", args: 2},
	"StoreUint64":           {intr: "llgo2.atomic.store.64.seqcst", args: 2},
	"StoreUintptr":          {intr: "llgo2.atomic.store.word.seqcst", args: 2},
	"StorePointer":          {intr: "llgo2.atomic.store.ptr.seqcst", args: 2, wb: true},
	"AddInt32":              {intr: "llgo2.atomic.add.32.seqcst", args: 2},
	"AddUint32":             {intr: "llgo2.atomic.add.32.seqcst", args: 2},
	"AddInt64":              {intr: "llgo2.atomic.add.64.seqcst", args: 2},
	"AddUint64":             {intr: "llgo2.atomic.add.64.seqcst", args: 2},
	"AddUintptr":            {intr: "llgo2.atomic.add.word.seqcst", args: 2},
	"SwapInt32":             {intr: "llgo2.atomic.xchg.32.seqcst", args: 2},
	"SwapUint32":            {intr: "llgo2.atomic.xchg.32.seqcst", args: 2},
	"SwapInt64":             {intr: "llgo2.atomic.xchg.64.seqcst", args: 2},
	"SwapUint64":            {intr: "llgo2.atomic.xchg.64.seqcst", args: 2},
	"SwapUintptr":           {intr: "llgo2.atomic.xchg.word.seqcst", args: 2},
	"SwapPointer":           {intr: "llgo2.atomic.xchg.ptr.seqcst", args: 2, wb: true},
	"CompareAndSwapInt32":   {intr: "llgo2.atomic.cas.32.seqcst", args: 3},
	"CompareAndSwapUint32":  {intr: "llgo2.atomic.cas.32.seqcst", args: 3},
	"CompareAndSwapInt64":   {intr: "llgo2.atomic.cas.64.seqcst", args: 3},
	"CompareAndSwapUint64":  {intr: "llgo2.atomic.cas.64.seqcst", args: 3},
	"CompareAndSwapUintptr": {intr: "llgo2.atomic.cas.word.seqcst", args: 3},
	"CompareAndSwapPointer": {intr: "llgo2.atomic.cas.ptr.seqcst", args: 3, wb: true},
	"AndInt32":              {intr: "llgo2.atomic.and.32.seqcst", args: 2},
	"AndUint32":             {intr: "llgo2.atomic.and.32.seqcst", args: 2},
	"AndInt64":              {intr: "llgo2.atomic.and.64.seqcst", args: 2},
	"AndUint64":             {intr: "llgo2.atomic.and.64.seqcst", args: 2},
	"AndUintptr":            {intr: "llgo2.atomic.and.word.seqcst", args: 2},
	"OrInt32":               {intr: "llgo2.atomic.or.32.seqcst", args: 2},
	"OrUint32":              {intr: "llgo2.atomic.or.32.seqcst", args: 2},
	"OrInt64":               {intr: "llgo2.atomic.or.64.seqcst", args: 2},
	"OrUint64":              {intr: "llgo2.atomic.or.64.seqcst", args: 2},
	"OrUintptr":             {intr: "llgo2.atomic.or.word.seqcst", args: 2},
}

var rtAtomicTable = map[string]atomicSpec{
	"Load":           {intr: "llgo2.atomic.load.32.seqcst", args: 1},
	"Loadint32":      {intr: "llgo2.atomic.load.32.seqcst", args: 1},
	"LoadAcq":        {intr: "llgo2.atomic.load.32.acq", args: 1},
	"Load64":         {intr: "llgo2.atomic.load.64.seqcst", args: 1},
	"Loadint64":      {intr: "llgo2.atomic.load.64.seqcst", args: 1},
	"LoadAcq64":      {intr: "llgo2.atomic.load.64.acq", args: 1},
	"Loaduintptr":    {intr: "llgo2.atomic.load.word.seqcst", args: 1},
	"Loaduint":       {intr: "llgo2.atomic.load.word.seqcst", args: 1},
	"LoadAcquintptr": {intr: "llgo2.atomic.load.word.acq", args: 1},
	"Loadp":          {intr: "llgo2.atomic.load.ptr.seqcst", args: 1},
	"Load8":          {intr: "llgo2.atomic.load.8.seqcst", args: 1},
	"Store":          {intr: "llgo2.atomic.store.32.seqcst", args: 2},
	"Storeint32":     {intr: "llgo2.atomic.store.32.seqcst", args: 2},
	"StoreRel":       {intr: "llgo2.atomic.store.32.rel", args: 2},
	"Store64":        {intr: "llgo2.atomic.store.64.seqcst", args: 2},
	"Storeint64":     {intr: "llgo2.atomic.store.64.seqcst", args: 2},
	"StoreRel64":     {intr: "llgo2.atomic.store.64.rel", args: 2},
	"Storeuintptr":   {intr: "llgo2.atomic.store.word.seqcst", args: 2},
	"StoreReluintptr": {intr: "llgo2.atomic.store.word.rel", args: 2},
	"StorepNoWB":     {intr: "llgo2.atomic.store.ptr.seqcst", args: 2},
	"Store8":         {intr: "llgo2.atomic.store.8.seqcst", args: 2},
	"Xadd":           {intr: "llgo2.atomic.add.32.seqcst", args: 2},
	"Xaddint32":      {intr: "llgo2.atomic.add.32.seqcst", args: 2},
	"Xadd64":         {intr: "llgo2.atomic.add.64.seqcst", args: 2},
	"Xaddint64":      {intr: "llgo2.atomic.add.64.seqcst", args: 2},
	"Xadduintptr":    {intr: "llgo2.atomic.add.word.seqcst", args: 2},
	"Xchg":           {intr: "llgo2.atomic.xchg.32.seqcst", args: 2},
	"Xchgint32":      {intr: "llgo2.atomic.xchg.32.seqcst", args: 2},
	"Xchg64":         {intr: "llgo2.atomic.xchg.64.seqcst", args: 2},
	"Xchgint64":      {intr: "llgo2.atomic.xchg.64.seqcst", args: 2},
	"Xchguintptr":    {intr: "llgo2.atomic.xchg.word.seqcst", args: 2},
	"Xchg8":          {intr: "llgo2.atomic.xchg.8.seqcst", args: 2},
	"Cas":            {intr: "llgo2.atomic.cas.32.seqcst", args: 3},
	"Casint32":       {intr: "llgo2.atomic.cas.32.seqcst", args: 3},
	"CasRel":         {intr: "llgo2.atomic.cas.32.seqcst", args: 3},
	"Cas64":          {intr: "llgo2.atomic.cas.64.seqcst", args: 3},
	"Casint64":       {intr: "llgo2.atomic.cas.64.seqcst", args: 3},
	"Casuintptr":     {intr: "llgo2.atomic.cas.word.seqcst", args: 3},
	"Casp1":          {intr: "llgo2.atomic.cas.ptr.seqcst", args: 3},
	"And":            {intr: "llgo2.atomic.and.32.seqcst", args: 2},
	"And32":          {intr: "llgo2.atomic.and.32.seqcst", args: 2},
	"And64":          {intr: "llgo2.atomic.and.64.seqcst", args: 2},
	"Anduintptr":     {intr: "llgo2.atomic.and.word.seqcst", args: 2},
	"And8":           {intr: "llgo2.atomic.and.8.seqcst", args: 2},
	"Or":             {intr: "llgo2.atomic.or.32.seqcst", args: 2},
	"Or32":           {intr: "llgo2.atomic.or.32.seqcst", args: 2},
	"Or64":           {intr: "llgo2.atomic.or.64.seqcst", args: 2},
	"Oruintptr":      {intr: "llgo2.atomic.or.word.seqcst", args: 2},
	"Or8":            {intr: "llgo2.atomic.or.8.seqcst", args: 2},
}

// isLoweredAtomicOrRuntimeCall reports whether a direct OpCall should trigger
// function-level ops lowering via lowerAtomicOrRuntimeCall.
func (l *opsLowerer) isLoweredAtomicOrRuntimeCall(op mir.Op, sym string, nArgs int) bool {
	if op != mir.OpCall {
		return false
	}
	switch sym {
	case "runtime.cgoCheckPointer", "runtime.cgoCheckResult":
		return true
	case "runtime.llgo2WBEnabled":
		return nArgs == 0
	case "__llgo2_memclr":
		return nArgs == 2
	case "__llgo2_memmove":
		return nArgs >= 3
	case "sync.runtime_procPin", "sync/atomic.runtime_procPin",
		"sync.runtime_procUnpin", "sync/atomic.runtime_procUnpin":
		return !l.ti.isWasm && !l.ti.isEmbedded && l.ti.ptrSize == 8 && nArgs == 0
	}
	if strings.HasPrefix(sym, "sync/atomic.") {
		spec, ok := syncAtomicTable[sym[len("sync/atomic."):]]
		return ok && nArgs == spec.args
	}
	if strings.HasPrefix(sym, "internal/runtime/atomic.") {
		spec, ok := rtAtomicTable[sym[len("internal/runtime/atomic."):]]
		return ok && nArgs == spec.args
	}
	if strings.HasPrefix(sym, "runtime/internal/atomic.") {
		spec, ok := rtAtomicTable[sym[len("runtime/internal/atomic."):]]
		return ok && nArgs == spec.args
	}
	return false
}

// lowerAtomicOrRuntimeCall lowers Go-level atomic calls and runtime hooks
// (sync/atomic.*, internal/runtime/atomic.*, runtime.llgo2WBEnabled,
// runtime.cgoCheckPointer/Result, sync.runtime_procPin/Unpin, __llgo2_memclr,
// __llgo2_memmove) into backend-agnostic Core-IR intrinsics so neither
// backend/llvm nor backend/tier0 needs Go stdlib symbol tables.
func (rw *funcRewriter) lowerAtomicOrRuntimeCall(v *mir.Value, origArgs []mir.ValueID) (mir.ValueID, bool) {
	if v.Op != mir.OpCall {
		return mir.NoValue, false
	}
	l := rw.l
	sym := v.AuxSym
	nArgs := 0
	if len(origArgs) > 0 {
		nArgs = len(origArgs) - 1
	}

	// 1. Elide no-op cgo pointer check hooks.
	if sym == "runtime.cgoCheckPointer" || sym == "runtime.cgoCheckResult" {
		return mir.NoValue, true
	}

	// 2. Fast inline load of @__llgo2_wb_enabled for runtime typedmemmove/typedmemclr.
	if sym == "runtime.llgo2WBEnabled" && nArgs == 0 {
		if l.ti.isWasm || l.ti.isEmbedded {
			return rw.emitConstBool(false), true
		}
		l.ensureExternGlobal("__llgo2_wb_enabled", l.tidI32)
		wbAddr := rw.emitGlobalAddr("__llgo2_wb_enabled", l.tidUnsafePtr, 0)
		wbVal := rw.emitIntrinsic("llgo2.atomic.load.32.mono", l.tidI32, wbAddr)
		return rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, wbVal, rw.emitConstInt(l.tidI32, 0)), true
	}

	// 3. Lower runtime memory helpers directly to Core-IR intrinsics.
	if sym == "__llgo2_memclr" && nArgs == 2 {
		dst := rw.dataArg(origArgs[0])
		sz := rw.emitToI64(rw.dataArg(origArgs[1]))
		rw.emitIntrinsic("llgo2.memzero", l.tidVoid, dst, sz, rw.emitConstInt(l.tidI64, 1))
		return mir.NoValue, true
	}
	if sym == "__llgo2_memmove" && nArgs >= 3 {
		dst := rw.dataArg(origArgs[0])
		src := rw.dataArg(origArgs[1])
		sz := rw.emitToI64(rw.dataArg(origArgs[2]))
		rw.emitIntrinsic("llgo2.memmove", l.tidVoid, dst, src, sz)
		return mir.NoValue, true
	}

	// 4. Lower Go sync/atomic & internal/runtime/atomic calls to Core-IR atomics.
	var spec atomicSpec
	var ok bool
	if strings.HasPrefix(sym, "sync/atomic.") {
		spec, ok = syncAtomicTable[sym[len("sync/atomic."):]]
	} else if strings.HasPrefix(sym, "internal/runtime/atomic.") {
		spec, ok = rtAtomicTable[sym[len("internal/runtime/atomic."):]]
	} else if strings.HasPrefix(sym, "runtime/internal/atomic.") {
		spec, ok = rtAtomicTable[sym[len("runtime/internal/atomic."):]]
	}
	if ok && nArgs == spec.args {
		addr := rw.dataArg(origArgs[0])
		if addr != mir.NoValue {
			atd := l.typeDesc(rw.valTypeOf(origArgs[0]))
			if atd != nil && (atd.Kind == hir.TypePointer || atd.Kind == hir.TypeUnsafePtr) {
				callArgs := make([]mir.ValueID, nArgs)
				callArgs[0] = addr
				for i := 1; i < nArgs; i++ {
					callArgs[i] = rw.dataArg(origArgs[i])
				}
				if spec.wb {
					// For Store/Swap, newVal is arg 1; for CAS, newVal is arg 2.
					newIdx := nArgs - 1
					rw.emitIntrinsic("llgo2.wb_ptr", l.tidVoid, addr, callArgs[newIdx])
				}
				retTid := v.Type
				if retTid == 0 {
					retTid = l.tidVoid
				}
				res := rw.emitIntrinsic(spec.intr, retTid, callArgs...)
				if v.Type == 0 || retTid == l.tidVoid {
					return mir.NoValue, true
				}
				return res, true
			}
		}
	}

	// 5. Inline sync.runtime_procPin / runtime_procUnpin fast paths directly from
	//    tls->cur_m (ABI offsets verified by _Static_assert in runtime/c/rt_core.h)
	//    so sync.Pool.Get/Put execute zero-call, zero-TLS-lookup P pinning across
	//    all native 64-bit backends (LLVM, Tier-0, future backends).
	if !l.ti.isWasm && !l.ti.isEmbedded && l.ti.ptrSize == 8 && nArgs == 0 {
		if sym == "sync.runtime_procPin" || sym == "sync/atomic.runtime_procPin" {
			return rw.lowerProcPin(v.Type), true
		}
		if sym == "sync.runtime_procUnpin" || sym == "sync/atomic.runtime_procUnpin" {
			rw.lowerProcUnpin()
			return mir.NoValue, true
		}
	}

	return mir.NoValue, false
}

func (rw *funcRewriter) lowerProcPin(retTid hir.TypeID) mir.ValueID {
	l := rw.l
	l.ensureExternDecl("__llgo2_proc_pin", nil, []hir.TypeID{l.tidI64})

	tlsP := rw.emitIntrinsic("llgo2.tls_ptr", l.tidUnsafePtr)
	mSlot := rw.emitByteGEP(tlsP, rw.emitConstInt(l.tidInt, 24), true)
	mPtr := rw.emitLoad(mSlot, l.tidUnsafePtr)

	chkBB := rw.newSubBlock("pin.chk")
	fastZeroBB := rw.newSubBlock("pin.z")
	fastPinBB := rw.newSubBlock("pin.fast")
	repinOrSlowBB := rw.newSubBlock("pin.nz")
	repinBB := rw.newSubBlock("pin.re")
	slowBB := rw.newSubBlock("pin.slow")
	doneBB := rw.newSubBlock("pin.done")

	entryBlk := rw.curBlk
	entryMem := rw.curMem
	mNonNil := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, mPtr, rw.emitConstNil(l.tidUnsafePtr))
	rw.setBranch(entryBlk, mNonNil, chkBB, slowBB)

	// pin.chk: load depth = *(int32*)(m + 32)
	rw.setCurBlock(chkBB)
	rw.curMem = entryMem
	depthP := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 32), true)
	d := rw.emitLoad(depthP, l.tidI32)
	chkMem := rw.curMem
	dIsZero := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, d, rw.emitConstInt(l.tidI32, 0))
	rw.setBranch(chkBB, dIsZero, fastZeroBB, repinOrSlowBB)

	// pin.z: curP = atomic_load_mono(*(ptr*)(m + 24))
	rw.setCurBlock(fastZeroBB)
	rw.curMem = chkMem
	curPSlot := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 24), true)
	curP := rw.emitIntrinsic("llgo2.atomic.load.ptr.mono", l.tidUnsafePtr, curPSlot)
	zMem := rw.curMem
	pNonNil := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, curP, rw.emitConstNil(l.tidUnsafePtr))
	rw.setBranch(fastZeroBB, pNonNil, fastPinBB, slowBB)

	// pin.fast: pid = *(int32*)curP; depth = 1; pinned_pid = pid; locked = 0
	rw.setCurBlock(fastPinBB)
	rw.curMem = zMem
	pid32 := rw.emitLoad(curP, l.tidI32)
	rw.emitStore(depthP, rw.emitConstInt(l.tidI32, 1))
	pinPidSlot := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 36), true)
	rw.emitStore(pinPidSlot, pid32)
	lckSlot := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 40), true)
	rw.emitStore(lckSlot, rw.emitConstInt(l.tidI8, 0))
	pidFast := rw.emitCoerce(pid32, l.tidInt)
	fastMem := rw.curMem
	rw.setJump(fastPinBB, doneBB)

	// pin.nz: if d > 0 -> repin else slow
	rw.setCurBlock(repinOrSlowBB)
	rw.curMem = chkMem
	dPos := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, d, rw.emitConstInt(l.tidI32, 0))
	rw.setBranch(repinOrSlowBB, dPos, repinBB, slowBB)

	// pin.re: depth = d + 1; return *(int32*)(m + 36)
	rw.setCurBlock(repinBB)
	rw.curMem = chkMem
	rePinSlot := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 36), true)
	pidRepin32 := rw.emitLoad(rePinSlot, l.tidI32)
	dNext := rw.emit(mir.OpAdd, l.tidI32, 0, "", 0, d, rw.emitConstInt(l.tidI32, 1))
	rw.emitStore(depthP, dNext)
	pidRepin := rw.emitCoerce(pidRepin32, l.tidInt)
	repinMem := rw.curMem
	rw.setJump(repinBB, doneBB)

	// pin.slow: __llgo2_proc_pin()
	rw.setCurBlock(slowBB)
	rw.emitPhiAt(slowBB, l.tidVoid, true,
		phiIncoming{entryMem, entryBlk},
		phiIncoming{zMem, fastZeroBB},
		phiIncoming{chkMem, repinOrSlowBB})
	slowRaw := rw.emitCall("__llgo2_proc_pin", l.tidI64)
	slowVal := rw.emitCoerce(slowRaw, l.tidInt)
	slowMem := rw.curMem
	rw.setJump(slowBB, doneBB)

	// pin.done
	rw.setCurBlock(doneBB)
	rw.emitPhiAt(doneBB, l.tidVoid, true,
		phiIncoming{fastMem, fastPinBB},
		phiIncoming{repinMem, repinBB},
		phiIncoming{slowMem, slowBB})
	res := rw.emitPhiAt(doneBB, l.tidInt, false,
		phiIncoming{pidFast, fastPinBB},
		phiIncoming{pidRepin, repinBB},
		phiIncoming{slowVal, slowBB})
	if retTid == 0 || retTid == l.tidVoid {
		return mir.NoValue
	}
	return rw.emitCoerce(res, retTid)
}

func (rw *funcRewriter) lowerProcUnpin() {
	l := rw.l
	l.ensureExternDecl("__llgo2_proc_unpin", nil, nil)

	tlsP := rw.emitIntrinsic("llgo2.tls_ptr", l.tidUnsafePtr)
	mSlot := rw.emitByteGEP(tlsP, rw.emitConstInt(l.tidInt, 24), true)
	mPtr := rw.emitLoad(mSlot, l.tidUnsafePtr)

	chkBB := rw.newSubBlock("unpin.chk")
	fastBB := rw.newSubBlock("unpin.fast")
	slowBB := rw.newSubBlock("unpin.slow")
	doneBB := rw.newSubBlock("unpin.done")

	entryBlk := rw.curBlk
	entryMem := rw.curMem
	mNonNil := rw.emit(mir.OpCmpNeq, l.tidBool, 0, "", 0, mPtr, rw.emitConstNil(l.tidUnsafePtr))
	rw.setBranch(entryBlk, mNonNil, chkBB, doneBB)

	rw.setCurBlock(chkBB)
	rw.curMem = entryMem
	depthP := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 32), true)
	d := rw.emitLoad(depthP, l.tidI32)
	lckSlot := rw.emitByteGEP(mPtr, rw.emitConstInt(l.tidInt, 40), true)
	lck := rw.emitLoad(lckSlot, l.tidI8)
	chkMem := rw.curMem
	dPos := rw.emit(mir.OpCmpGt, l.tidBool, 0, "", 0, d, rw.emitConstInt(l.tidI32, 0))
	lckZero := rw.emit(mir.OpCmpEq, l.tidBool, 0, "", 0, lck, rw.emitConstInt(l.tidI8, 0))
	fastOK := rw.emit(mir.OpBitAnd, l.tidBool, 0, "", 0, dPos, lckZero)
	rw.setBranch(chkBB, fastOK, fastBB, slowBB)

	rw.setCurBlock(fastBB)
	rw.curMem = chkMem
	dDec := rw.emit(mir.OpSub, l.tidI32, 0, "", 0, d, rw.emitConstInt(l.tidI32, 1))
	rw.emitStore(depthP, dDec)
	fastMem := rw.curMem
	rw.setJump(fastBB, doneBB)

	rw.setCurBlock(slowBB)
	rw.curMem = chkMem
	rw.emitCall("__llgo2_proc_unpin", l.tidVoid)
	slowMem := rw.curMem
	rw.setJump(slowBB, doneBB)

	rw.setCurBlock(doneBB)
	rw.emitPhiAt(doneBB, l.tidVoid, true,
		phiIncoming{entryMem, entryBlk},
		phiIncoming{fastMem, fastBB},
		phiIncoming{slowMem, slowBB})
}
