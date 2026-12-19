package pass

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestEscapePromotesNonEscapingHeapAllocAndTagsNoScan(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8, HasPointers: false},
	}

	fn := mir.NewFunc("localNew", spec)
	// Non-escaping heap alloc: p := new(42); return *p
	p := fn.Emit(0, mir.OpHeapAlloc, 1, 8, "p", 0, 1, 0)
	c := fn.Emit(0, mir.OpConstInt, 1, 42, "", 0, 1)
	st := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, p, c, p)
	ld := fn.Emit(0, mir.OpLoad, 1, 0, "", 0, 1, p, st)
	fn.SetReturn(0, ld, st)

	var stats Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if stats.StackPromoted != 1 || fn.Values[p].Op != mir.OpAlloc {
		t.Fatalf("expected non-escaping OpHeapAlloc promoted to OpAlloc, got op=%v stats=%+v", fn.Values[p].Op, stats)
	}
	if stats.NoScanTagged != 1 || (fn.Values[p].Flags&mir.FlagNoScan) == 0 {
		t.Fatalf("expected FlagNoScan on int64 alloc, flags=%v", fn.Values[p].Flags)
	}

	// Escaping heap alloc (returned directly) MUST stay OpHeapAlloc.
	fnEsc := mir.NewFunc("escNew", spec)
	p2 := fnEsc.Emit(0, mir.OpHeapAlloc, 1, 8, "p2", 0, 1, 0)
	fnEsc.SetReturn(0, p2, p2)
	var statsEsc Stats
	if err := RunFunc(fnEsc, types, DefaultOptions(2), &statsEsc); err != nil {
		t.Fatalf("RunFunc(esc) failed: %v", err)
	}
	if statsEsc.StackPromoted != 0 || fnEsc.Values[p2].Op != mir.OpHeapAlloc {
		t.Fatalf("escaping OpHeapAlloc must NOT be promoted: op=%v", fnEsc.Values[p2].Op)
	}

	// Local array subsliced into bytes.(*Buffer).Write or append(dst, src...) MUST promote to stack!
	fnIO := mir.NewFunc("writeBuf", spec)
	wParam := fnIO.Emit(0, mir.OpParam, 1, 0, "w", 0, 1)
	buf := fnIO.Emit(0, mir.OpHeapAlloc, 1, 22, "buf", 0, 1, 0)
	lo := fnIO.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
	hi := fnIO.Emit(0, mir.OpConstInt, 1, 22, "", 0, 1)
	sub := fnIO.Emit(0, mir.OpSliceSub, 1, 1, "", 0, 1, buf, lo, hi)
	call := fnIO.Emit(0, mir.OpCall, 1, 0, "bytes.(*Buffer).Write", 0, 1, wParam, sub, buf)
	fnIO.SetReturn(0, mir.NoValue, call)
	var statsIO Stats
	if err := RunFunc(fnIO, types, DefaultOptions(2), &statsIO); err != nil {
		t.Fatalf("RunFunc(io) failed: %v", err)
	}
	if statsIO.StackPromoted != 1 || fnIO.Values[buf].Op != mir.OpAlloc {
		t.Fatalf("expected non-retaining bytes.(*Buffer).Write buffer promoted to stack, got op=%v stats=%+v", fnIO.Values[buf].Op, statsIO)
	}

	// Local array subsliced into append(dst, tmp[i:]...) as src MUST promote to stack!
	fnApp := mir.NewFunc("appendTmp", spec)
	dstParam := fnApp.Emit(0, mir.OpParam, 1, 0, "dst", 0, 1)
	tmp := fnApp.Emit(0, mir.OpHeapAlloc, 1, 24, "tmp", 0, 1, 0)
	lo2 := fnApp.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
	hi2 := fnApp.Emit(0, mir.OpConstInt, 1, 24, "", 0, 1)
	sub2 := fnApp.Emit(0, mir.OpSliceSub, 1, 1, "", 0, 1, tmp, lo2, hi2)
	app := fnApp.Emit(0, mir.OpSliceAppendSlice, 1, 1, "", 0, 1, dstParam, sub2, tmp)
	fnApp.SetReturn(0, app, app)
	var statsApp Stats
	if err := RunFunc(fnApp, types, DefaultOptions(2), &statsApp); err != nil {
		t.Fatalf("RunFunc(app) failed: %v", err)
	}
	if statsApp.StackPromoted != 1 || fnApp.Values[tmp].Op != mir.OpAlloc {
		t.Fatalf("expected append(dst, tmp[:]...) src buffer promoted to stack, got op=%v stats=%+v", fnApp.Values[tmp].Op, statsApp)
	}

	// Soundness test 1: OpHeapAlloc inside a loop stored into a local slot (prev = p)
	// MUST NOT be promoted to a single entry-block stack slot (would alias across iterations!).
	fnLoop := mir.NewFunc("loopCarriedAlloc", spec)
	prevSlot := fnLoop.Emit(0, mir.OpAlloc, 1, 0, "prev", 0, 1, 0)
	hdr := fnLoop.NewBlock("loop.hdr")
	exit := fnLoop.NewBlock("loop.exit")
	fnLoop.SetJump(0, hdr)
	memPhi := fnLoop.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, prevSlot, prevSlot)
	pLoop := fnLoop.Emit(hdr, mir.OpHeapAlloc, 1, 8, "p", 0, 3, memPhi)
	stPrev := fnLoop.Emit(hdr, mir.OpStore, 0, 0, "", 0, 4, prevSlot, pLoop, pLoop)
	fnLoop.Args[fnLoop.Values[memPhi].ArgOff+1] = stPrev
	cond := fnLoop.Emit(hdr, mir.OpConstBool, 1, 0, "", 0, 5)
	fnLoop.SetBranch(hdr, cond, hdr, exit)
	fnLoop.SetReturn(exit, mir.NoValue, stPrev)
	var statsLoop Stats
	if err := RunFunc(fnLoop, types, DefaultOptions(2), &statsLoop); err != nil {
		t.Fatalf("RunFunc(loop) failed: %v", err)
	}
	if fnLoop.Values[pLoop].Op != mir.OpHeapAlloc {
		t.Fatalf("loop-carried OpHeapAlloc MUST NOT be promoted to stack: op=%v", fnLoop.Values[pLoop].Op)
	}

	// Soundness test 2: Oversized OpHeapAlloc (> 64 KiB) MUST stay on heap to avoid stack overflow.
	fnHuge := mir.NewFunc("hugeAlloc", spec)
	pHuge := fnHuge.Emit(0, mir.OpHeapAlloc, 1, 128*1024, "huge", 0, 1, 0)
	ldHuge := fnHuge.Emit(0, mir.OpLoad, 1, 0, "", 0, 1, pHuge, pHuge)
	fnHuge.SetReturn(0, ldHuge, pHuge)
	var statsHuge Stats
	if err := RunFunc(fnHuge, types, DefaultOptions(2), &statsHuge); err != nil {
		t.Fatalf("RunFunc(huge) failed: %v", err)
	}
	if fnHuge.Values[pHuge].Op != mir.OpHeapAlloc {
		t.Fatalf("oversized OpHeapAlloc (>64KiB) MUST stay on heap: op=%v", fnHuge.Values[pHuge].Op)
	}
}

func TestProveBoundsCheckElimination(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	fn := mir.NewFunc("sumStr", spec)
	sParam := fn.Emit(0, mir.OpParam, 1, 0, "s", 0, 1)
	iSlot := fn.Emit(0, mir.OpAlloc, 2, 0, "i", 0, 1, 0)
	z := fn.Emit(0, mir.OpConstInt, 2, 0, "", 0, 1)
	st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, iSlot, z, iSlot)

	hdr := fn.NewBlock("for.hdr")
	body := fn.NewBlock("for.body")
	exit := fn.NewBlock("for.exit")
	fn.SetJump(0, hdr)

	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, st0, st0)
	preempt := fn.Emit(hdr, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 2, memPhi)
	iVal := fn.Emit(hdr, mir.OpLoad, 2, 0, "", 0, 2, iSlot, preempt)
	sLen := fn.Emit(hdr, mir.OpStringLen, 2, 0, "", 0, 2, sParam)
	cond := fn.Emit(hdr, mir.OpCmpLt, 3, 0, "", 0, 2, iVal, sLen)
	fn.SetBranch(hdr, cond, body, exit)

	iBody := fn.Emit(body, mir.OpLoad, 2, 0, "", 0, 3, iSlot, preempt)
	idxOp := fn.Emit(body, mir.OpSliceIndex, 4, 0, "", 0, 3, sParam, iBody)
	one := fn.Emit(body, mir.OpConstInt, 2, 1, "", 0, 3)
	iNext := fn.Emit(body, mir.OpAdd, 2, 0, "", 0, 3, iBody, one)
	stBack := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 3, iSlot, iNext, preempt)
	fn.SetJump(body, hdr)
	fn.Args[fn.Values[memPhi].ArgOff+1] = stBack

	fn.SetReturn(exit, idxOp, preempt) // Use a dominating return value instead.
	fn.Blocks[exit].RetVal = sLen

	var stats Stats
	if err := RunFunc(fn, nil, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if stats.BoundsElided != 1 || (fn.Values[idxOp].Flags&mir.FlagInBounds) == 0 {
		t.Fatalf("expected BCE to mark OpSliceIndex FlagInBounds, stats=%+v", stats)
	}
	if stats.LoopsStripped != 1 || fn.Values[preempt].AuxInt != DefaultStripMineChunk {
		t.Fatalf("expected StripMining to tag countable loop header, stats=%+v aux=%d", stats, fn.Values[preempt].AuxInt)
	}
}

func TestDevirtIntrinsicsAndDeadMethodPruning(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")

	// Function with MakeInterface + IfaceInvoke + math.Sqrt call.
	mainFn := mir.NewFunc("main.main", spec)
	c := mainFn.Emit(0, mir.OpConstInt, 1, 7, "", 0, 1)
	mk := mainFn.Emit(0, mir.OpMakeInterface, 2, 0, "main.Dog", 0, 1, c)
	inv := mainFn.Emit(0, mir.OpIfaceInvoke, 1, 0, "Speak", 0, 2, mk, 0)
	fval := mainFn.Emit(0, mir.OpConstFloat, 3, 0, "9.0", 0, 3)
	sq := mainFn.Emit(0, mir.OpCall, 3, 0, "math.Sqrt", 0, 3, fval, inv)
	mainFn.SetReturn(0, mir.NoValue, sq)

	dogSpeak := mir.NewFunc("main.Dog.Speak", spec)
	dogSpeak.SetReturn(0, mir.NoValue, 0)

	unusedFn := mir.NewFunc("main.UnusedHelper", spec)
	unusedFn.SetReturn(0, mir.NoValue, 0)

	var stats Stats
	if err := RunFunc(mainFn, nil, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if stats.Devirtualized != 1 || mainFn.Values[inv].Op != mir.OpCall || mainFn.Values[inv].AuxSym != "main.Dog.Speak" {
		t.Fatalf("expected Devirt to rewrite IfaceInvoke -> direct Call main.Dog.Speak, got op=%v sym=%q", mainFn.Values[inv].Op, mainFn.Values[inv].AuxSym)
	}
	if stats.IntrinsicsFound != 1 || mainFn.Values[sq].Op != mir.OpIntrinsic || mainFn.Values[sq].AuxSym != "llvm.sqrt" {
		t.Fatalf("expected math.Sqrt -> OpIntrinsic(llvm.sqrt), got op=%v sym=%q", mainFn.Values[sq].Op, mainFn.Values[sq].AuxSym)
	}

	kept := PruneDeadFuncs([]*mir.Func{mainFn, dogSpeak, unusedFn}, []string{"main.main"}, &stats)
	if len(kept) != 2 || stats.DeadFuncsPruned != 1 {
		t.Fatalf("expected DeadMethod pruning to keep 2 and prune 1, kept=%d stats=%+v", len(kept), stats)
	}
}

func TestM20StackSliceAndCrossPkgNoEscapeAndMakeSliceBCE(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	fn := mir.NewFunc("m20Opt", spec)

	// buf := make([]byte, 64) passed to a non-escaping cross-pkg helper;
	// indexed by (x & 31) and in a loop `for i := 0; i < 64; i++`.
	xParam := fn.Emit(0, mir.OpParam, 1, 0, "x", 0, 1)
	c64 := fn.Emit(0, mir.OpConstInt, 1, 64, "", 0, 1)
	buf := fn.Emit(0, mir.OpSliceMake, 2, 1, "", 0, 1, c64, c64, 0)
	call := fn.Emit(0, mir.OpCall, 1, 0, "otherpkg.Inspect", 0, 2, buf, buf)
	c31 := fn.Emit(0, mir.OpConstInt, 1, 31, "", 0, 3)
	masked := fn.Emit(0, mir.OpBitAnd, 1, 0, "", 0, 3, xParam, c31)
	idxMask := fn.Emit(0, mir.OpSliceIndex, 3, 0, "", 0, 3, buf, masked)

	iSlot := fn.Emit(0, mir.OpAlloc, 1, 0, "i", 0, 4, call)
	z := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 4)
	st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 4, iSlot, z, iSlot)

	hdr := fn.NewBlock("hdr")
	body := fn.NewBlock("body")
	inner := fn.NewBlock("inner")
	exit := fn.NewBlock("exit")
	fn.SetJump(0, hdr)

	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 5, st0, st0)
	iVal := fn.Emit(hdr, mir.OpLoad, 1, 0, "", 0, 5, iSlot, memPhi)
	cond := fn.Emit(hdr, mir.OpCmpLt, 4, 0, "", 0, 5, iVal, c64)
	fn.SetBranch(hdr, cond, body, exit)

	// Nested dominated block (`body -> inner`) should inherit `i < 64 == len(buf)`!
	fn.SetJump(body, inner)
	iInner := fn.Emit(inner, mir.OpLoad, 1, 0, "", 0, 6, iSlot, memPhi)
	idxDom := fn.Emit(inner, mir.OpSliceIndex, 3, 0, "", 0, 6, buf, iInner)
	one := fn.Emit(inner, mir.OpConstInt, 1, 1, "", 0, 6)
	iNext := fn.Emit(inner, mir.OpAdd, 1, 0, "", 0, 6, iInner, one)
	stBack := fn.Emit(inner, mir.OpStore, 0, 0, "", 0, 6, iSlot, iNext, memPhi)
	fn.SetJump(inner, hdr)
	fn.Args[fn.Values[memPhi].ArgOff+1] = stBack

	fn.SetReturn(exit, idxMask, memPhi)
	_ = idxDom

	opts := DefaultOptions(2)
	opts.NoEscapeParamMask = func(sym string) uint64 {
		if sym == "otherpkg.Inspect" {
			return 1 << 0
		}
		return 0
	}
	var stats Stats
	if err := RunFunc(fn, nil, opts, &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if (fn.Values[buf].Flags & mir.FlagStackSlice) == 0 {
		t.Fatalf("expected non-escaping make([]byte, 64) to be tagged FlagStackSlice")
	}
	if (fn.Values[idxMask].Flags & mir.FlagInBounds) == 0 {
		t.Fatalf("expected bitmask index (x & 31) on len-64 slice to be FlagInBounds")
	}
	if (fn.Values[idxDom].Flags & mir.FlagInBounds) == 0 {
		t.Fatalf("expected dominator-tree BCE to prove buf[i] FlagInBounds across nested block")
	}
}

func TestProveSIMDSliceHeadroomBCE(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{},                                                           // 0
		{Kind: hir.TypeBool, Size: 1, Align: 1},                      // 1
		{Kind: hir.TypeInt, Size: 8, Align: 8},                       // 2
		{Kind: hir.TypeFloat32, Size: 4, Align: 4},                   // 3
		{Kind: hir.TypeSlice, Elem: 3, Size: 24, Align: 8},           // 4: []float32
		{Kind: hir.TypeVector, Elem: 3, Len: 4, Size: 16, Align: 16}, // 5: Float32x4
	}

	fn := mir.NewFunc("simd.bce", spec)
	pA := fn.Emit(0, mir.OpParam, 4, 0, "a", 0, 1)
	pB := fn.Emit(0, mir.OpParam, 4, 1, "b", 0, 1)
	lenA := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 2, pA)
	lenB := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 2, pB)
	ltLen := fn.Emit(0, mir.OpCmpLt, 1, 0, "", 0, 3, lenB, lenA)

	earlyRet := fn.NewBlock("early.ret")
	okLen := fn.NewBlock("len.ok")
	hdr := fn.NewBlock("loop.hdr")
	body := fn.NewBlock("loop.body")
	exit := fn.NewBlock("loop.exit")

	fn.SetBranch(0, ltLen, earlyRet, okLen)
	z0 := fn.Emit(earlyRet, mir.OpConstInt, 2, 0, "", 0, 4)
	fn.SetReturn(earlyRet, z0, 0)

	iSlot := fn.Emit(okLen, mir.OpAlloc, 2, 8, "i", 0, 5, 0)
	c0 := fn.Emit(okLen, mir.OpConstInt, 2, 0, "", 0, 5)
	st0 := fn.Emit(okLen, mir.OpStore, 0, 0, "", 0, 5, iSlot, c0, iSlot)
	fn.SetJump(okLen, hdr)

	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 6, st0, st0)
	iVal := fn.Emit(hdr, mir.OpLoad, 2, 0, "", 0, 6, iSlot, memPhi)
	c16 := fn.Emit(hdr, mir.OpConstInt, 2, 16, "", 0, 6)
	iPlus16 := fn.Emit(hdr, mir.OpAdd, 2, 0, "", 0, 6, iVal, c16)
	cond := fn.Emit(hdr, mir.OpCmpLeq, 1, 0, "", 0, 6, iPlus16, lenA)
	fn.SetBranch(hdr, cond, body, exit)

	iB := fn.Emit(body, mir.OpLoad, 2, 0, "", 0, 7, iSlot, memPhi)
	c12 := fn.Emit(body, mir.OpConstInt, 2, 12, "", 0, 7)
	i12 := fn.Emit(body, mir.OpAdd, 2, 0, "", 0, 7, iB, c12)
	subA := fn.Emit(body, mir.OpSliceSub, 4, 0, "", 0, 7, pA, i12, lenA)
	subB := fn.Emit(body, mir.OpSliceSub, 4, 0, "", 0, 7, pB, i12, lenB)
	ldA := fn.Emit(body, mir.OpSIMD, 5, int64(mir.SIMDLoadSlice), "simd/archsimd.LoadFloat32x4", 0, 7, subA, memPhi)
	ldB := fn.Emit(body, mir.OpSIMD, 5, int64(mir.SIMDLoadSlice), "simd/archsimd.LoadFloat32x4", 0, 7, subB, ldA)
	iNext := fn.Emit(body, mir.OpAdd, 2, 0, "", 0, 8, iB, c16)
	stNext := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 8, iSlot, iNext, ldB)
	fn.Args[fn.Values[memPhi].ArgOff+1] = stNext
	fn.SetJump(body, hdr)

	cRet := fn.Emit(exit, mir.OpConstInt, 2, 1, "", 0, 9)
	fn.SetReturn(exit, cRet, memPhi)

	var stats Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	for name, vid := range map[string]mir.ValueID{"subA": subA, "subB": subB, "ldA": ldA, "ldB": ldB} {
		if (fn.Values[vid].Flags & mir.FlagInBounds) == 0 {
			t.Errorf("expected %s to be tagged FlagInBounds; stats=%+v", name, stats)
		}
	}
}

func TestPromoteNonEscapingLoopCellPtrs(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{},                                      // 0
		{Kind: hir.TypeInt, Size: 8, Align: 8},  // 1: int
		{Kind: hir.TypePointer, Elem: 1, Size: 8, Align: 8}, // 2: *int
	}

	buildLoopCellFn := func(name string, escapeInLoop bool) (*mir.Func, mir.ValueID, mir.ValueID) {
		fn := mir.NewFunc(name, spec)
		slotPtr := fn.Emit(0, mir.OpAlloc, 2, 0, "g.cellp", 0, 1, 0)
		initCell := fn.Emit(0, mir.OpHeapAlloc, 1, 8, "g", mir.FlagEscapes, 1, slotPtr)
		stInit := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotPtr, initCell, initCell)
		prevSlot := fn.Emit(0, mir.OpAlloc, 2, 0, "prev", 0, 1, stInit)
		hdr := fn.NewBlock("for.hdr")
		body := fn.NewBlock("for.body")
		exit := fn.NewBlock("for.exit")
		fn.SetJump(0, hdr)

		memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, prevSlot, prevSlot)
		c0 := fn.Emit(hdr, mir.OpConstInt, 1, 0, "", 0, 2)
		cond := fn.Emit(hdr, mir.OpCmpEq, 1, 0, "", 0, 2, c0, c0)
		fn.SetBranch(hdr, cond, body, exit)

		cell := fn.Emit(body, mir.OpHeapAlloc, 1, 8, "g", mir.FlagEscapes, 3, memPhi)
		stCell := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 3, slotPtr, cell, cell)
		ldPtr := fn.Emit(body, mir.OpLoad, 2, 0, "", 0, 4, slotPtr, stCell)
		var backMem mir.ValueID
		if escapeInLoop {
			// Saving &g into another local slot inside a loop must NOT promote!
			backMem = fn.Emit(body, mir.OpStore, 0, 0, "", 0, 5, prevSlot, ldPtr, stCell)
		} else {
			backMem = fn.Emit(body, mir.OpCall, 1, 0, "pkg.readOnly", 0, 5, ldPtr, stCell)
		}
		fn.Args[fn.Values[memPhi].ArgOff+1] = backMem
		fn.SetJump(body, hdr)
		fn.SetReturn(exit, mir.NoValue, memPhi)
		return fn, initCell, cell
	}

	opts := DefaultOptions(2)
	opts.NoEscapeParamMask = func(sym string) uint64 {
		if sym == "pkg.readOnly" {
			return 1 << 0
		}
		return 0
	}

	// Non-escaping loop cell MUST promote initCell to OpAlloc and eliminate loop cell.
	fnOK, initOK, cellOK := buildLoopCellFn("loop.noesc", false)
	var statsOK Stats
	if err := RunFunc(fnOK, types, opts, &statsOK); err != nil {
		t.Fatalf("RunFunc(noesc) failed: %v", err)
	}
	if fnOK.Values[initOK].Op != mir.OpAlloc {
		t.Fatalf("expected non-escaping loop initCell promoted to OpAlloc, got %v", fnOK.Values[initOK].Op)
	}
	if fnOK.Values[cellOK].Op == mir.OpHeapAlloc {
		t.Fatalf("expected redundant loop cell OpHeapAlloc to be eliminated")
	}

	// Loop-aliasing cell (prev = &g) MUST remain OpHeapAlloc!
	fnEsc, initEsc, cellEsc := buildLoopCellFn("loop.esc", true)
	var statsEsc Stats
	if err := RunFunc(fnEsc, types, opts, &statsEsc); err != nil {
		t.Fatalf("RunFunc(esc) failed: %v", err)
	}
	if fnEsc.Values[initEsc].Op != mir.OpHeapAlloc || fnEsc.Values[cellEsc].Op != mir.OpHeapAlloc {
		t.Fatalf("escaping loop cell must NOT be promoted: init=%v cell=%v", fnEsc.Values[initEsc].Op, fnEsc.Values[cellEsc].Op)
	}
}

func TestStripMiningSkipsSpinWaitAndHeaderCalls(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	fn := mir.NewFunc("spinWait", spec)
	readyPtr := fn.Emit(0, mir.OpParam, 1, 0, "ready", 0, 1)
	limit := fn.Emit(0, mir.OpConstInt, 2, 10000, "", 0, 1)
	initMem := fn.Emit(0, mir.OpAlloc, 2, 0, "tmp", 0, 1, 0)

	hdr := fn.NewBlock("for.hdr")
	body := fn.NewBlock("for.body")
	exit := fn.NewBlock("for.exit")
	fn.SetJump(0, hdr)

	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, initMem, initMem)
	preempt := fn.Emit(hdr, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 2, memPhi)
	// Atomic load builtin (AuxInt >= 0) in header must prevent strip-mining!
	cur := fn.Emit(hdr, mir.OpIntrinsic, 2, 1, "llgo.atomicLoadInt64", 0, 2, readyPtr, preempt)
	cond := fn.Emit(hdr, mir.OpCmpLt, 3, 0, "", 0, 2, cur, limit)
	fn.SetBranch(hdr, cond, body, exit)

	fn.SetJump(body, hdr)
	fn.Args[fn.Values[memPhi].ArgOff+1] = cur
	fn.SetReturn(exit, mir.NoValue, cur)

	var stats Stats
	if err := RunFunc(fn, nil, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if stats.LoopsStripped != 0 || fn.Values[preempt].AuxInt != 0 {
		t.Fatalf("spin-wait loop with header atomic load MUST NOT be strip-mined: stats=%+v aux=%d", stats, fn.Values[preempt].AuxInt)
	}
}

func TestEscapeStackBoxMakeInterface(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{}, // 0
		{Kind: hir.TypeInt, Size: 8, Align: 8},       // 1: int
		{Kind: hir.TypeInterface, Size: 16, Align: 8}, // 2: any
	}

	buildFn := func(name string, escapeRet bool) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc(name, spec)
		x := fn.Emit(0, mir.OpParam, 1, 0, "x", 0, 1)
		initMem := fn.Emit(0, mir.OpAlloc, 1, 0, "m", 0, 1, 0)
		boxed := fn.Emit(0, mir.OpMakeInterface, 2, 0, "", 0, 2, x)
		if escapeRet {
			fn.SetReturn(0, boxed, initMem)
		} else {
			c := fn.Emit(0, mir.OpCall, 1, 0, "pkg.consumeAny", 0, 3, boxed, initMem)
			fn.SetReturn(0, c, c)
		}
		return fn, boxed
	}

	opts := DefaultOptions(2)
	opts.NoEscapeParamMask = func(sym string) uint64 {
		if sym == "pkg.consumeAny" {
			return 1 << 0
		}
		return 0
	}

	fnLocal, boxLocal := buildFn("iface.local", false)
	var st1 Stats
	if err := RunFunc(fnLocal, types, opts, &st1); err != nil {
		t.Fatalf("RunFunc(local) failed: %v", err)
	}
	if (fnLocal.Values[boxLocal].Flags & mir.FlagStackBox) == 0 {
		t.Fatalf("expected non-escaping OpMakeInterface to be tagged FlagStackBox")
	}

	fnEsc, boxEsc := buildFn("iface.esc", true)
	var st2 Stats
	if err := RunFunc(fnEsc, types, opts, &st2); err != nil {
		t.Fatalf("RunFunc(esc) failed: %v", err)
	}
	if (fnEsc.Values[boxEsc].Flags & mir.FlagStackBox) != 0 {
		t.Fatalf("expected escaping OpMakeInterface NOT to be tagged FlagStackBox")
	}
}

func TestEscapeZeroAppendDuplicateUse(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{}, // 0
		{Kind: hir.TypeUint8, Size: 1, Align: 1},        // 1: byte
		{Kind: hir.TypeSlice, Elem: 1, Size: 24, Align: 8}, // 2: []byte
		{Kind: hir.TypeInt, Size: 8, Align: 8},          // 3: int
	}

	// Mirrors `buf = append(buf, make([]byte, n)...)` / `io.ReadAll` where the
	// OpSliceMake result is referenced in two operand positions of OpSliceAppendSlice.
	fn := mir.NewFunc("zeroAppendDupUse", spec)
	dst := fn.Emit(0, mir.OpParam, 2, 0, "dst", 0, 1)
	n := fn.Emit(0, mir.OpParam, 3, 0, "n", 0, 1)
	initMem := fn.Emit(0, mir.OpAlloc, 3, 0, "m", 0, 1, 0)
	mk := fn.Emit(0, mir.OpSliceMake, 2, 0, "", 0, 2, n, n, initMem)
	app := fn.Emit(0, mir.OpSliceAppendSlice, 2, 0, "", 0, 3, dst, mk, mk)
	fn.SetReturn(0, app, app)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if (fn.Values[mk].Flags & mir.FlagZeroAppend) == 0 {
		t.Fatalf("expected OpSliceMake with duplicate operand use in OpSliceAppendSlice to be tagged FlagZeroAppend")
	}
}

func TestEscapeDynamicStringToBytesStackSlice(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{}, // 0
		{Kind: hir.TypeUint8, Size: 1, Align: 1},        // 1: byte
		{Kind: hir.TypeSlice, Elem: 1, Size: 24, Align: 8}, // 2: []byte
		{Kind: hir.TypeString, Size: 16, Align: 8},      // 3: string
		{Kind: hir.TypeInt, Size: 8, Align: 8},          // 4: int
	}

	buildFn := func(name string, escapeRet bool) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc(name, spec)
		s := fn.Emit(0, mir.OpParam, 3, 0, "s", 0, 1)
		initMem := fn.Emit(0, mir.OpAlloc, 4, 0, "m", 0, 1, 0)
		conv := fn.Emit(0, mir.OpConvert, 2, 0, "", 0, 2, s)
		if escapeRet {
			fn.SetReturn(0, conv, initMem)
		} else {
			c := fn.Emit(0, mir.OpCall, 4, 0, "pkg.crcBytes", 0, 3, conv, initMem)
			fn.SetReturn(0, c, c)
		}
		return fn, conv
	}

	opts := DefaultOptions(2)
	opts.NoEscapeParamMask = func(sym string) uint64 {
		if sym == "pkg.crcBytes" {
			return 1 << 0
		}
		return 0
	}

	fnOK, convOK := buildFn("str2bytes.noesc", false)
	var st1 Stats
	if err := RunFunc(fnOK, types, opts, &st1); err != nil {
		t.Fatalf("RunFunc(noesc) failed: %v", err)
	}
	if (fnOK.Values[convOK].Flags & mir.FlagStackSlice) == 0 {
		t.Fatalf("expected non-escaping dynamic string->[]byte to be tagged FlagStackSlice")
	}

	fnEsc, convEsc := buildFn("str2bytes.esc", true)
	var st2 Stats
	if err := RunFunc(fnEsc, types, opts, &st2); err != nil {
		t.Fatalf("RunFunc(esc) failed: %v", err)
	}
	if (fnEsc.Values[convEsc].Flags & mir.FlagStackSlice) != 0 {
		t.Fatalf("expected escaping string->[]byte NOT to be tagged FlagStackSlice")
	}
}

func TestM27ProveMultiStoreNonNilSlot(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{},                                               // 0
		{Kind: hir.TypeInt, Size: 8, Align: 8},           // 1: int
		{Kind: hir.TypePointer, Elem: 1, Size: 8, Align: 8}, // 2: *int
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: **int
		{Kind: hir.TypeBool, Size: 1, Align: 1},          // 4: bool
	}

	build := func(secondIsNilable bool) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc("multiStoreSlot", spec)
		bThen := fn.NewBlock("then")
		bElse := fn.NewBlock("else")
		bJoin := fn.NewBlock("join")

		cond := fn.Emit(0, mir.OpParam, 4, 0, "cond", 0, 1)
		maybeNil := fn.Emit(0, mir.OpParam, 2, 0, "p", 0, 1)
		slot := fn.Emit(0, mir.OpAlloc, 3, 0, "slot", 0, 1, 0)
		a1 := fn.Emit(0, mir.OpAlloc, 2, 0, "a1", 0, 1, slot)
		a2 := fn.Emit(0, mir.OpAlloc, 2, 0, "a2", 0, 1, a1)
		fn.SetBranch(0, cond, bThen, bElse)

		st1 := fn.Emit(bThen, mir.OpStore, 0, 0, "", 0, 2, slot, a1, a2)
		fn.SetJump(bThen, bJoin)

		var st2 mir.ValueID
		if secondIsNilable {
			st2 = fn.Emit(bElse, mir.OpStore, 0, 0, "", 0, 3, slot, maybeNil, a2)
		} else {
			st2 = fn.Emit(bElse, mir.OpStore, 0, 0, "", 0, 3, slot, a2, a2)
		}
		fn.SetJump(bElse, bJoin)

		joinMem := fn.Emit(bJoin, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 4, st1, st2)
		ld := fn.Emit(bJoin, mir.OpLoad, 2, 0, "", 0, 4, slot, joinMem)
		nc := fn.Emit(bJoin, mir.OpNilCheck, 2, 0, "", 0, 4, ld)
		val := fn.Emit(bJoin, mir.OpLoad, 1, 0, "", 0, 5, nc, joinMem)
		fn.SetReturn(bJoin, val, joinMem)
		return fn, nc
	}

	fnOK, ncOK := build(false)
	var st1 Stats
	if err := RunFunc(fnOK, types, DefaultOptions(2), &st1); err != nil {
		t.Fatalf("RunFunc(non-nil multi-store) failed: %v", err)
	}
	if (fnOK.Values[ncOK].Flags & mir.FlagNonNil) == 0 {
		t.Fatalf("expected multi-store non-nil slot OpNilCheck to be tagged FlagNonNil, got flags=%v", fnOK.Values[ncOK].Flags)
	}

	fnBad, ncBad := build(true)
	var st2 Stats
	if err := RunFunc(fnBad, types, DefaultOptions(2), &st2); err != nil {
		t.Fatalf("RunFunc(nilable multi-store) failed: %v", err)
	}
	if (fnBad.Values[ncBad].Flags & mir.FlagNonNil) != 0 {
		t.Fatalf("expected nilable multi-store OpNilCheck NOT to be tagged FlagNonNil")
	}
}

func TestM27StripMiningCoarsenedCountdown(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	// Build a 4-block call-free dispatch loop (hdr -> b1 / b2 -> latch -> hdr)
	// with no single-block countable header: should be coarsened to DefaultCoarsenedPreemptStride.
	fn := mir.NewFunc("interpLoop", spec)
	hdr := fn.NewBlock("hdr")
	b1 := fn.NewBlock("case1")
	b2 := fn.NewBlock("case2")
	latch := fn.NewBlock("latch")
	exit := fn.NewBlock("exit")

	cond := fn.Emit(0, mir.OpParam, 2, 0, "cond", 0, 1)
	initMem := fn.Emit(0, mir.OpAlloc, 1, 0, "m", 0, 1, 0)
	fn.SetJump(0, hdr)

	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, initMem, initMem)
	poll := fn.Emit(hdr, mir.OpPreemptCheck, 0, 0, "", 0, 2, memPhi)
	fn.Args[fn.Values[memPhi].ArgOff+1] = poll
	fn.SetBranch(hdr, cond, b1, b2)

	fn.SetJump(b1, latch)
	fn.SetJump(b2, latch)
	fn.SetBranch(latch, cond, hdr, exit)

	zero := fn.Emit(exit, mir.OpConstInt, 1, 0, "", 0, 3)
	fn.SetReturn(exit, zero, poll)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc(interpLoop) failed: %v", err)
	}
	if fn.Values[poll].AuxInt != DefaultCoarsenedPreemptStride {
		t.Fatalf("expected coarsened countdown stride %d, got %d", DefaultCoarsenedPreemptStride, fn.Values[poll].AuxInt)
	}
}

func TestM28RetAliasEscapeAndFieldExtract(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypePointer, Elem: 1, Size: 8, Align: 8, HasPointers: true, PtrBytes: 8},
		{Kind: hir.TypeStruct, Size: 16, Align: 8, HasPointers: true, PtrBytes: 8, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 1, Offset: 8},
		}},
	}

	build := func(escapeRet bool) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc("retAliasCaller", spec)
		initMem := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		obj := fn.Emit(0, mir.OpHeapAlloc, 2, 0, "x", 0, 2, initMem)
		// Call wrap(obj) returning value struct { ptr *int, tag int } where param 0 aliases return only.
		res := fn.Emit(0, mir.OpCall, 3, 0, "pkg.wrap", 0, 3, obj, obj)
		if escapeRet {
			ptrField := fn.Emit(0, mir.OpFieldExtract, 2, 0, "", 0, 4, res)
			fn.SetReturn(0, ptrField, res)
		} else {
			tagField := fn.Emit(0, mir.OpFieldExtract, 1, 1, "", 0, 4, res)
			ptrField := fn.Emit(0, mir.OpFieldExtract, 2, 0, "", 0, 5, res)
			v := fn.Emit(0, mir.OpLoad, 1, 0, "", 0, 6, ptrField, res)
			sum := fn.Emit(0, mir.OpAdd, 1, 0, "", 0, 7, tagField, v)
			fn.SetReturn(0, sum, res)
		}
		return fn, obj
	}

	opts := DefaultOptions(2)
	opts.RetAliasParamMask = func(sym string) uint64 {
		if sym == "pkg.wrap" {
			return 1 << 0
		}
		return 0
	}

	fnLocal, objLocal := build(false)
	var stLocal Stats
	if err := RunFunc(fnLocal, types, opts, &stLocal); err != nil {
		t.Fatalf("RunFunc(local) failed: %v", err)
	}
	if fnLocal.Values[objLocal].Op != mir.OpAlloc {
		t.Fatalf("expected non-escaping ret-alias arg to promote to stack OpAlloc, got %v", fnLocal.Values[objLocal].Op)
	}

	fnEsc, objEsc := build(true)
	var stEsc Stats
	if err := RunFunc(fnEsc, types, opts, &stEsc); err != nil {
		t.Fatalf("RunFunc(escape) failed: %v", err)
	}
	if fnEsc.Values[objEsc].Op != mir.OpHeapAlloc {
		t.Fatalf("expected returned ret-alias arg to remain OpHeapAlloc, got %v", fnEsc.Values[objEsc].Op)
	}
}

func TestTrySplitColdPromotedAlloc(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	fn := mir.NewFunc("splitCold", spec)
	bFast := fn.NewBlock("fast")
	bSlow := fn.NewBlock("slow")

	cond := fn.Emit(0, mir.OpParam, 4, 0, "cond", 0, 1)
	p := fn.Emit(0, mir.OpParam, 1, 1, "x", 0, 1)
	slot := fn.Emit(0, mir.OpAlloc, 1, 0, "slot", 0, 1, 0)
	st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slot, p, slot)
	fn.SetBranch(0, cond, bFast, bSlow)

	// Fast path reads slot without taking its address.
	fastVal := fn.Emit(bFast, mir.OpLoad, 1, 0, "", 0, 2, slot, st0)
	fn.SetReturn(bFast, fastVal, st0)

	// Cold slow path escapes slot in a closed exit region.
	slowCall := fn.Emit(bSlow, mir.OpCall, 1, 0, "pkg.slow", 0, 3, slot, st0)
	fn.SetReturn(bSlow, slowCall, slowCall)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("initial MIR invalid: %v", err)
	}
	rootAlloc := make([]mir.ValueID, len(fn.Values))
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	rootAlloc[slot] = slot
	if !TrySplitColdPromotedAlloc(fn, slot, 8, []mir.BlockID{bSlow}, rootAlloc) {
		t.Fatalf("expected TrySplitColdPromotedAlloc to succeed for closed cold exit branch")
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("split MIR invalid: %v\n%s", err, fn.Format())
	}
	if fn.Values[slot].Op != mir.OpAlloc {
		t.Fatalf("expected fast-path Block-0 slot to remain stack OpAlloc, got %v", fn.Values[slot].Op)
	}
	foundColdHeap := false
	for _, vid := range fn.Blocks[bSlow].Values {
		if fn.Values[vid].Op == mir.OpHeapAlloc {
			foundColdHeap = true
			break
		}
	}
	if !foundColdHeap {
		t.Fatalf("expected OpHeapAlloc to be materialized inside cold exit block:\n%s", fn.Format())
	}
}

func TestTrySplitColdPromotedAllocDeferUnwind(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	fn := mir.NewFunc("splitDeferUnwind", spec)
	bBody := fn.NewBlock("defer.body")
	bUnwind := fn.NewBlock("defer.unwind")

	slot := fn.Emit(0, mir.OpAlloc, 1, 0, "didPanic", 0, 1, 0)
	cTrue := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
	st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slot, cTrue, slot)
	dp := fn.Emit(0, mir.OpDeferPush, 0, 0, "", 0, 1, st0)
	cZero := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
	cmp := fn.Emit(0, mir.OpCmpEq, 4, 0, "", 0, 1, dp, cZero)
	fn.SetBranch(0, cmp, bBody, bUnwind)

	// defer.body captures &slot on heap/closure path and resets it before normal return.
	cFalse := fn.Emit(bBody, mir.OpConstInt, 1, 0, "", 0, 2)
	bodyCall := fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.capture", 0, 2, slot, dp)
	st1 := fn.Emit(bBody, mir.OpStore, 0, 0, "", 0, 2, slot, cFalse, bodyCall)
	ldBody := fn.Emit(bBody, mir.OpLoad, 1, 0, "", 0, 2, slot, st1)
	fn.SetReturn(bBody, ldBody, st1)

	// defer.unwind loads named result slot after OpDeferRun; must NOT split slot into defer.body.
	dr := fn.Emit(bUnwind, mir.OpDeferRun, 0, 1, "", 0, 3, dp)
	ldUnwind := fn.Emit(bUnwind, mir.OpLoad, 1, 0, "", 0, 3, slot, dr)
	fn.SetReturn(bUnwind, ldUnwind, dr)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("initial MIR invalid: %v", err)
	}
	rootAlloc := make([]mir.ValueID, len(fn.Values))
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	rootAlloc[slot] = slot
	if TrySplitColdPromotedAlloc(fn, slot, 8, []mir.BlockID{bBody}, rootAlloc) {
		t.Fatalf("TrySplitColdPromotedAlloc must not split slot used in defer.unwind:\n%s", fn.Format())
	}
}

func TestTrySplitColdPromotedAllocMultiBranchClosed(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	fn := mir.NewFunc("splitMultiBranch", spec)
	bSwitch := fn.NewBlock("switch.hdr")
	bList := fn.NewBlock("case.list")
	bMapHdr := fn.NewBlock("case.map.check")
	bMap := fn.NewBlock("case.map")
	bFast := fn.NewBlock("case.default")

	slot := fn.Emit(0, mir.OpAlloc, 1, 0, "x", 0, 1, 0)
	cInit := fn.Emit(0, mir.OpConstInt, 1, 7, "", 0, 1)
	st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slot, cInit, slot)
	cFast := fn.Emit(0, mir.OpParam, 4, 0, "cond0", 0, 1)
	fn.SetBranch(0, cFast, bFast, bSwitch)

	cIsList := fn.Emit(bSwitch, mir.OpParam, 4, 1, "isList", 0, 2)
	fn.SetBranch(bSwitch, cIsList, bList, bMapHdr)

	listCall := fn.Emit(bList, mir.OpCall, 1, 0, "pkg.useList", 0, 3, slot, st0)
	fn.SetReturn(bList, listCall, listCall)

	cIsMap := fn.Emit(bMapHdr, mir.OpParam, 4, 2, "isMap", 0, 4)
	fn.SetBranch(bMapHdr, cIsMap, bMap, bFast)

	mapCall := fn.Emit(bMap, mir.OpCall, 1, 0, "pkg.useMap", 0, 5, slot, st0)
	fn.SetReturn(bMap, mapCall, mapCall)

	fastRet := fn.Emit(bFast, mir.OpLoad, 1, 0, "", 0, 6, slot, st0)
	fn.SetReturn(bFast, fastRet, st0)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("initial MIR invalid: %v", err)
	}
	rootAlloc := make([]mir.ValueID, len(fn.Values))
	for i := range rootAlloc {
		rootAlloc[i] = mir.NoValue
	}
	rootAlloc[slot] = slot
	if !TrySplitColdPromotedAlloc(fn, slot, 48, []mir.BlockID{bList, bMap}, rootAlloc) {
		t.Fatalf("expected multi-branch disjoint closed split to succeed")
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("split MIR invalid: %v\n%s", err, fn.Format())
	}
	hasHeap := func(b mir.BlockID) bool {
		for _, vid := range fn.Blocks[b].Values {
			if fn.Values[vid].Op == mir.OpHeapAlloc {
				return true
			}
		}
		return false
	}
	if hasHeap(0) || hasHeap(bSwitch) || hasHeap(bMapHdr) || hasHeap(bFast) {
		t.Fatalf("unexpected OpHeapAlloc outside cold branches:\n%s", fn.Format())
	}
	if !hasHeap(bList) || !hasHeap(bMap) {
		t.Fatalf("expected OpHeapAlloc inside BOTH cold branches bList and bMap:\n%s", fn.Format())
	}
}

func TestEscapeCopyingOpConvertBytesString(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeUint8, Size: 1, Align: 1},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeArray, Size: 24, Align: 1, Elem: 1, Len: 24, HasPointers: false},
		{Kind: hir.TypeSlice, Size: 24, Align: 8, Elem: 1, HasPointers: true},
		{Kind: hir.TypeString, Size: 16, Align: 8, HasPointers: true},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 3, HasPointers: true},
	}

	// Case 1: Copying []byte -> string (no FlagStackSlice) leaves [24]byte on stack.
	fnCopy := mir.NewFunc("formatBufCopy", spec)
	buf := fnCopy.Emit(0, mir.OpHeapAlloc, 6, 24, "a", 0, 1, 0)
	lo := fnCopy.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
	hi := fnCopy.Emit(0, mir.OpConstInt, 2, 10, "", 0, 1)
	sl := fnCopy.Emit(0, mir.OpSliceSub, 4, 0, "", 0, 1, buf, lo, hi)
	str := fnCopy.Emit(0, mir.OpConvert, 5, 0, "", 0, 2, sl)
	fnCopy.SetReturn(0, str, buf)

	var stCopy Stats
	if err := RunFunc(fnCopy, types, DefaultOptions(2), &stCopy); err != nil {
		t.Fatalf("RunFunc(copy) failed: %v", err)
	}
	if fnCopy.Values[buf].Op != mir.OpAlloc {
		t.Fatalf("expected copying []byte->string to promote [24]byte to OpAlloc, got %v", fnCopy.Values[buf].Op)
	}

	// Case 2: Zero-copy OpConvert (FlagStackSlice) returning string MUST keep [24]byte on heap.
	fnZC := mir.NewFunc("formatBufZeroCopy", spec)
	buf2 := fnZC.Emit(0, mir.OpHeapAlloc, 6, 24, "a", 0, 1, 0)
	lo2 := fnZC.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
	hi2 := fnZC.Emit(0, mir.OpConstInt, 2, 10, "", 0, 1)
	sl2 := fnZC.Emit(0, mir.OpSliceSub, 4, 0, "", 0, 1, buf2, lo2, hi2)
	str2 := fnZC.Emit(0, mir.OpConvert, 5, 0, "", mir.FlagStackSlice, 2, sl2)
	fnZC.SetReturn(0, str2, buf2)

	var stZC Stats
	if err := RunFunc(fnZC, types, DefaultOptions(2), &stZC); err != nil {
		t.Fatalf("RunFunc(zerocopy) failed: %v", err)
	}
	if fnZC.Values[buf2].Op != mir.OpHeapAlloc {
		t.Fatalf("expected FlagStackSlice zero-copy returning string to keep OpHeapAlloc, got %v", fnZC.Values[buf2].Op)
	}
}

func TestSinkColdHeapAllocAboveColdLoop(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, HasPointers: true},
	}

	fn := mir.NewFunc("sinkAboveColdLoop", spec)
	bCold := fn.NewBlock("cold")
	bLoopHdr := fn.NewBlock("loop.hdr")
	bLoopBody := fn.NewBlock("loop.body")
	bFast := fn.NewBlock("fast")

	p := fn.Emit(0, mir.OpHeapAlloc, 3, 32, "cold_val", mir.FlagEscapes, 1, 0)
	cond := fn.Emit(0, mir.OpParam, 2, 0, "cond", 0, 1)
	fn.SetBranch(0, cond, bCold, bFast)

	fn.SetJump(bCold, bLoopHdr)

	loopCond := fn.Emit(bLoopHdr, mir.OpParam, 2, 1, "loopCond", 0, 2)
	fn.SetBranch(bLoopHdr, loopCond, bLoopBody, bFast)

	callUse := fn.Emit(bLoopBody, mir.OpCall, 1, 0, "pkg.escUse", 0, 3, p, p)
	fn.SetJump(bLoopBody, bLoopHdr)
	_ = callUse

	ret0 := fn.Emit(bFast, mir.OpConstInt, 1, 0, "", 0, 4)
	fn.SetReturn(bFast, ret0, p)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("Verify failed: %v\n%s", err, fn.Format())
	}
	if fn.Values[p].Block != bCold {
		t.Fatalf("expected cold OpHeapAlloc to sink from block 0 into bCold (%d), got block %d:\n%s", bCold, fn.Values[p].Block, fn.Format())
	}
}

func TestPromoteNonEscapingLoopCellPtrsEliminatesSlotPtr(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeStruct, Size: 48, Align: 8, HasPointers: true},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, HasPointers: true},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	fn := mir.NewFunc("collapseLoopCellPtr", spec)
	hdr := fn.NewBlock("hdr")
	body := fn.NewBlock("body")
	exit := fn.NewBlock("exit")

	slotPtr := fn.Emit(0, mir.OpAlloc, 2, 0, "x.cellp", 0, 1, 0)
	initCell := fn.Emit(0, mir.OpHeapAlloc, 1, 48, "x", mir.FlagEscapes, 1, slotPtr)
	st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotPtr, initCell, initCell)
	fn.SetJump(0, hdr)

	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, st0, st0)
	cond := fn.Emit(hdr, mir.OpParam, 3, 0, "cond", 0, 2)
	fn.SetBranch(hdr, cond, body, exit)

	loopCell := fn.Emit(body, mir.OpHeapAlloc, 1, 48, "x", mir.FlagEscapes, 3, memPhi)
	stLoop := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 3, slotPtr, loopCell, loopCell)
	ld := fn.Emit(body, mir.OpLoad, 2, 0, "", 0, 4, slotPtr, stLoop)
	zero := fn.Emit(body, mir.OpConstInt, 3, 0, "", 0, 4)
	_ = fn.Emit(body, mir.OpStore, 0, 0, "", 0, 4, ld, zero, stLoop)
	fn.SetJump(body, hdr)
	fn.Args[fn.Values[memPhi].ArgOff+1] = stLoop

	fn.SetReturn(exit, mir.NoValue, memPhi)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("Verify failed: %v\n%s", err, fn.Format())
	}
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpHeapAlloc {
				t.Fatalf("expected zero OpHeapAlloc after collapsing loop cell, remaining v%d in b%d:\n%s", vid, bi, fn.Format())
			}
			if v.Op == mir.OpAlloc && v.AuxSym == "x.cellp" {
				t.Fatalf("expected redundant slotPtr x.cellp to be eliminated:\n%s", fn.Format())
			}
			if v.Op == mir.OpStore {
				args := fn.ValueArgs(vid)
				if len(args) >= 2 && args[1] == initCell {
					t.Fatalf("expected OpStore(slotPtr, initCell) to be eliminated:\n%s", fn.Format())
				}
			}
		}
	}
}

func TestDevirtKeepsIfaceWrapperForOpAllocPointerReceiver(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := hir.NewPackage("main", "main", "go1.26", "darwin/arm64")
	// Type 0: T struct, Type 1: *T, Type 2: I interface, Type 3: int
	pkg.Types = []hir.TypeDesc{
		{Kind: hir.TypeStruct, Size: 8, Align: 8},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 0, HasPointers: true},
		{Kind: hir.TypeInterface, Size: 16, Align: 8, HasPointers: true},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
	}
	pkg.VTables = []hir.VTableDesc{
		{
			ConcreteType: 1,
			IfaceType:    2,
			Methods:      []hir.StrID{pkg.Intern("main.T.Demo1$iface")},
		},
	}

	fn := mir.NewFunc("main.testNamed1", spec)
	slot := fn.Emit(0, mir.OpAlloc, 0, 8, "t", 0, 1, 0) // OpAlloc holds pointee Type 0, yields ptr at LLVM level!
	mk := fn.Emit(0, mir.OpMakeInterface, 2, 0, "*main.T", 0, 2, slot)
	inv := fn.Emit(0, mir.OpIfaceInvoke, 3, 0, "Demo1", 0, 3, mk, slot)
	fn.SetReturn(0, inv, inv)

	opts := DefaultOptions(2)
	opts.Pkg = pkg
	var stats Stats
	if err := RunFunc(fn, pkg.Types, opts, &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if fn.Values[inv].Op != mir.OpCall || fn.Values[inv].AuxSym != "main.T.Demo1$iface" {
		t.Fatalf("expected devirt to preserve $iface wrapper for OpAlloc, got op=%v sym=%q", fn.Values[inv].Op, fn.Values[inv].AuxSym)
	}
}

func TestProvePreservesFlagNonNilOnCaptureCellLoad(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := hir.NewPackage("main", "main", "go1.26", "darwin/arm64")
	// Type 0: int, Type 1: *int, Type 2: struct{fn, cell *int}, Type 3: *env
	pkg.Types = []hir.TypeDesc{
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 0, HasPointers: true},
		{Kind: hir.TypeStruct, Size: 16, Align: 8, HasPointers: true, Fields: []hir.FieldDesc{
			{Name: pkg.Intern("fn"), Type: 1, Offset: 0},
			{Name: pkg.Intern("cell"), Type: 1, Offset: 8},
		}},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 2, HasPointers: true},
	}

	fn := mir.NewFunc("main.closure.func1", spec)
	env := fn.Emit(0, mir.OpParam, 3, 0, ".env", 0, 1)
	fp := fn.Emit(0, mir.OpFieldAddr, 2, 1, "", 0, 1, env)
	cell := fn.Emit(0, mir.OpLoad, 1, 0, "", mir.FlagNonNil, 1, fp, 0)
	chk := fn.Emit(0, mir.OpNilCheck, 0, 0, "", 0, 1, cell)
	val := fn.Emit(0, mir.OpLoad, 0, 0, "", 0, 1, cell, 0)
	fn.SetReturn(0, val, 0)

	var stats Stats
	if err := RunFunc(fn, pkg.Types, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if fn.Values[chk].Flags&mir.FlagNonNil == 0 {
		t.Fatalf("expected OpNilCheck on FlagNonNil capture cell load to be elided")
	}
}

func TestPromoteNonEscapingLoopCellPtrWithConstNilInit(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := hir.NewPackage("main", "main", "go1.26", "darwin/arm64")
	// Type 0: int, Type 1: *int
	pkg.Types = []hir.TypeDesc{
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 0, HasPointers: true},
	}

	fn := mir.NewFunc("main.loopCellNilInit", spec)
	slotPtr := fn.Emit(0, mir.OpAlloc, 1, 0, "x.cellp", 0, 1, 0)
	nilCell := fn.Emit(0, mir.OpConstNil, 1, 0, "", 0, 1)
	mem := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotPtr, nilCell, slotPtr)
	bLoop := fn.NewBlock("loop")
	fn.SetJump(0, bLoop)
	reallocCell := fn.Emit(bLoop, mir.OpHeapAlloc, 0, 8, "x", mir.FlagEscapes, 2, mem)
	mem = fn.Emit(bLoop, mir.OpStore, 0, 0, "", 0, 2, slotPtr, reallocCell, reallocCell)
	loadedCell := fn.Emit(bLoop, mir.OpLoad, 1, 0, "", 0, 3, slotPtr, mem)
	v := fn.Emit(bLoop, mir.OpLoad, 0, 0, "", 0, 3, loadedCell, mem)
	fn.SetReturn(bLoop, v, mem)

	var stats Stats
	if err := RunFunc(fn, pkg.Types, DefaultOptions(2), &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if fn.Values[slotPtr].Op != mir.OpAlloc || fn.Values[slotPtr].Type != 0 {
		t.Fatalf("expected slotPtr to be repurposed to direct stack OpAlloc of Type 0, got op=%v type=%d", fn.Values[slotPtr].Op, fn.Values[slotPtr].Type)
	}
	if fn.Values[reallocCell].Op == mir.OpHeapAlloc {
		t.Fatalf("expected non-escaping loop OpHeapAlloc to be promoted off the heap")
	}
}

func TestWave3ClosedWorldRTADevirt(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := hir.NewPackage("main", "main", "go1.26", "darwin/arm64")
	// Type 0: invalid, Type 1: int, Type 2: *int, Type 3: func(int) int, Type 4: interface{ Add(int) int }
	pkg.Types = []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 1, HasPointers: true},
		{
			Kind: hir.TypeSignature,
			Size: 8,
			Align: 8,
			Fields: []hir.FieldDesc{
				{Name: pkg.Intern("x"), Type: 1, Offset: 0},
				{Name: pkg.Intern("r"), Type: 1, Offset: 1},
			},
		},
		{
			Kind:        hir.TypeInterface,
			Size:        16,
			Align:       8,
			HasPointers: true,
			Fields: []hir.FieldDesc{
				{Name: pkg.Intern("Add"), Type: 3},
			},
		},
	}
	origTypesLen := len(pkg.Types)

	fn := mir.NewFunc("main.callIface", spec)
	recv := fn.Emit(0, mir.OpParam, 4, 0, "a", 0, 1)
	x := fn.Emit(0, mir.OpParam, 1, 1, "x", 0, 1)
	inv := fn.Emit(0, mir.OpIfaceInvoke, 1, 0, "Add", 0, 2, recv, x, 0)
	fn.SetReturn(0, inv, inv)

	wantKey := CanonicalIfaceSlotKey(pkg, 4, 0)
	opts := DefaultOptions(2)
	opts.Pkg = pkg
	opts.UniqueIfaceImpl = func(k string) string {
		if k == wantKey {
			return "otherpkg.(*Counter).Add"
		}
		return ""
	}
	var stats Stats
	if err := RunFunc(fn, pkg.Types, opts, &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if len(pkg.Types) != origTypesLen {
		t.Fatalf("runDevirt must not mutate pkg.Types (data race hazard): was %d, now %d", origTypesLen, len(pkg.Types))
	}
	if stats.Devirtualized != 1 {
		t.Fatalf("expected Devirtualized=1, got %d", stats.Devirtualized)
	}
	vInv := fn.Values[inv]
	if vInv.Op != mir.OpCall || vInv.AuxSym != "otherpkg.(*Counter).Add" {
		t.Fatalf("expected direct OpCall to otherpkg.(*Counter).Add, got op=%v sym=%q", vInv.Op, vInv.AuxSym)
	}
	args := fn.ValueArgs(inv)
	if len(args) != 3 {
		t.Fatalf("expected 3 args (dataPtr, x, mem), got %d", len(args))
	}
	dataPtr := args[0]
	if fn.Values[dataPtr].Op != mir.OpFieldExtract || fn.Values[dataPtr].AuxInt != 1 {
		t.Fatalf("expected first call arg to be OpFieldExtract(recv, 1), got op=%v aux=%d", fn.Values[dataPtr].Op, fn.Values[dataPtr].AuxInt)
	}
	if fn.Values[dataPtr].Flags&mir.FlagNonNil != 0 {
		t.Fatalf("dataPtr must NOT be marked FlagNonNil (typed-nil receiver preservation)")
	}
	// Verify nil check on interface receiver precedes inv in block 0.
	sawNilChk := false
	sawExtract := false
	for _, vid := range fn.Blocks[0].Values {
		if vid == inv {
			break
		}
		if fn.Values[vid].Op == mir.OpNilCheck && len(fn.ValueArgs(vid)) == 1 && fn.ValueArgs(vid)[0] == recv {
			sawNilChk = true
		}
		if vid == dataPtr {
			sawExtract = true
		}
	}
	if !sawNilChk || !sawExtract {
		t.Fatalf("expected OpNilCheck(recv) and OpFieldExtract(recv,1) before devirted call (nilChk=%v extract=%v)", sawNilChk, sawExtract)
	}
}

func TestWave3ProveBCEExpandedPatterns(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	// Types: 0=invalid, 1=bool, 2=int, 3=byte, 4=[]byte, 5=uint64, 6=uint32
	types := []hir.TypeDesc{
		{},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeUint8, Size: 1, Align: 1},
		{Kind: hir.TypeSlice, Elem: 3, Size: 24, Align: 8},
		{Kind: hir.TypeUint64, Size: 8, Align: 8},
		{Kind: hir.TypeUint32, Size: 4, Align: 4},
	}

	t.Run("countdown_loop", func(t *testing.T) {
		fn := mir.NewFunc("bce.countdown", spec)
		s := fn.Emit(0, mir.OpParam, 4, 0, "s", 0, 1)
		sLen := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 1, s)
		c1 := fn.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
		initI := fn.Emit(0, mir.OpSub, 2, 0, "", 0, 1, sLen, c1)
		iSlot := fn.Emit(0, mir.OpAlloc, 2, 8, "i", 0, 1, 0)
		st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, iSlot, initI, iSlot)
		hdr := fn.NewBlock("hdr")
		body := fn.NewBlock("body")
		exit := fn.NewBlock("exit")
		fn.SetJump(0, hdr)

		memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, st0, st0)
		iHdr := fn.Emit(hdr, mir.OpLoad, 2, 0, "", 0, 2, iSlot, memPhi)
		c0 := fn.Emit(hdr, mir.OpConstInt, 2, 0, "", 0, 2)
		cond := fn.Emit(hdr, mir.OpCmpGeq, 1, 0, "", 0, 2, iHdr, c0)
		fn.SetBranch(hdr, cond, body, exit)

		iBody := fn.Emit(body, mir.OpLoad, 2, 0, "", 0, 3, iSlot, memPhi)
		elem := fn.Emit(body, mir.OpSliceIndex, 3, 0, "", 0, 3, s, iBody)
		iNext := fn.Emit(body, mir.OpSub, 2, 0, "", 0, 4, iBody, c1)
		stBack := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 4, iSlot, iNext, memPhi)
		fn.Args[fn.Values[memPhi].ArgOff+1] = stBack
		fn.SetJump(body, hdr)
		fn.SetReturn(exit, c0, memPhi)
		_ = elem

		var stats Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
			t.Fatal(err)
		}
		if fn.Values[elem].Flags&mir.FlagInBounds == 0 {
			t.Fatalf("expected countdown loop s[i] to be FlagInBounds")
		}
	})

	t.Run("negated_early_return_and_offset_and_subslice", func(t *testing.T) {
		fn := mir.NewFunc("bce.negated", spec)
		s := fn.Emit(0, mir.OpParam, 4, 0, "s", 0, 1)
		i := fn.Emit(0, mir.OpParam, 2, 1, "i", 0, 1)
		c1 := fn.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
		lt1 := fn.Emit(0, mir.OpCmpLt, 1, 0, "", 0, 1, i, c1)
		ret1 := fn.NewBlock("ret1")
		chk2 := fn.NewBlock("chk2")
		ret2 := fn.NewBlock("ret2")
		ok := fn.NewBlock("ok")
		fn.SetBranch(0, lt1, ret1, chk2)
		fn.SetReturn(ret1, c1, 0)

		sLen := fn.Emit(chk2, mir.OpStringLen, 2, 0, "", 0, 2, s)
		geqLen := fn.Emit(chk2, mir.OpCmpGeq, 1, 0, "", 0, 2, i, sLen)
		fn.SetBranch(chk2, geqLen, ret2, ok)
		fn.SetReturn(ret2, c1, 0)

		iMinus1 := fn.Emit(ok, mir.OpSub, 2, 0, "", 0, 3, i, c1)
		idxPrev := fn.Emit(ok, mir.OpSliceIndex, 3, 0, "", 0, 3, s, iMinus1)
		c0 := fn.Emit(ok, mir.OpConstInt, 2, 0, "", 0, 3)
		sub := fn.Emit(ok, mir.OpSliceSub, 4, 0, "", 0, 3, s, c0, i)
		fn.SetReturn(ok, idxPrev, 0)
		_ = sub

		var stats Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
			t.Fatal(err)
		}
		if fn.Values[idxPrev].Flags&mir.FlagInBounds == 0 {
			t.Fatalf("expected s[i-1] under i>=1 && i<len(s) to be FlagInBounds")
		}
		if fn.Values[sub].Flags&mir.FlagInBounds == 0 {
			t.Fatalf("expected s[0:i] under i>=1 && i<len(s) to be FlagInBounds")
		}
	})

	t.Run("dominating_access_hint", func(t *testing.T) {
		fn := mir.NewFunc("bce.hint", spec)
		b := fn.Emit(0, mir.OpParam, 4, 0, "b", 0, 1)
		c7 := fn.Emit(0, mir.OpConstInt, 2, 7, "", 0, 1)
		c0 := fn.Emit(0, mir.OpConstInt, 2, 0, "", 0, 1)
		c6 := fn.Emit(0, mir.OpConstInt, 2, 6, "", 0, 1)
		c8 := fn.Emit(0, mir.OpConstInt, 2, 8, "", 0, 1)
		hint := fn.Emit(0, mir.OpSliceIndex, 3, 0, "", 0, 1, b, c7)
		i0 := fn.Emit(0, mir.OpSliceIndex, 3, 0, "", 0, 2, b, c0)
		i6 := fn.Emit(0, mir.OpSliceIndex, 3, 0, "", 0, 2, b, c6)
		i8 := fn.Emit(0, mir.OpSliceIndex, 3, 0, "", 0, 2, b, c8)
		fn.SetReturn(0, i0, 0)
		_, _, _ = hint, i6, i8

		var stats Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
			t.Fatal(err)
		}
		if fn.Values[hint].Flags&mir.FlagInBounds != 0 {
			t.Fatalf("initial hint b[7] must remain bounds-checked")
		}
		if fn.Values[i0].Flags&mir.FlagInBounds == 0 || fn.Values[i6].Flags&mir.FlagInBounds == 0 {
			t.Fatalf("expected b[0] and b[6] after _ = b[7] to be FlagInBounds")
		}
		if fn.Values[i8].Flags&mir.FlagInBounds != 0 {
			t.Fatalf("b[8] must NOT be marked FlagInBounds after _ = b[7]")
		}
	})

	t.Run("unsigned_and_wide_wraparound_guard", func(t *testing.T) {
		fn := mir.NewFunc("bce.unsigned", spec)
		s := fn.Emit(0, mir.OpParam, 4, 0, "s", 0, 1)
		u := fn.Emit(0, mir.OpParam, 5, 1, "u", 0, 1) // uint64
		sLen := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 1, s)
		c1 := fn.Emit(0, mir.OpConstInt, 5, 1, "", 0, 1)
		uPlus1 := fn.Emit(0, mir.OpAdd, 5, 0, "", 0, 1, u, c1)
		cond1 := fn.Emit(0, mir.OpCmpLt, 1, 0, "", 0, 1, u, sLen)
		bOk := fn.NewBlock("ok")
		bWrap := fn.NewBlock("wrap")
		bWrapOk := fn.NewBlock("wrapok")
		bExit := fn.NewBlock("exit")
		fn.SetBranch(0, cond1, bOk, bWrap)

		elOk := fn.Emit(bOk, mir.OpSliceIndex, 3, 0, "", 0, 2, s, u)
		fn.SetReturn(bOk, elOk, 0)

		cond2 := fn.Emit(bWrap, mir.OpCmpLt, 1, 0, "", 0, 3, uPlus1, sLen)
		fn.SetBranch(bWrap, cond2, bWrapOk, bExit)
		elWrap := fn.Emit(bWrapOk, mir.OpSliceIndex, 3, 0, "", 0, 4, s, u)
		fn.SetReturn(bWrapOk, elWrap, 0)
		fn.SetReturn(bExit, c1, 0)

		var stats Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
			t.Fatal(err)
		}
		if fn.Values[elOk].Flags&mir.FlagInBounds == 0 {
			t.Fatalf("expected s[u] under u < len(s) to be FlagInBounds")
		}
		if fn.Values[elWrap].Flags&mir.FlagInBounds != 0 {
			t.Fatalf("wide uint64 wraparound: s[u] under (u+1) < len(s) must NOT be elided!")
		}
	})

	t.Run("mutable_slot_sibling_branch_soundness", func(t *testing.T) {
		fn := mir.NewFunc("bce.mutslot", spec)
		s := fn.Emit(0, mir.OpParam, 4, 0, "s", 0, 1)
		condP := fn.Emit(0, mir.OpParam, 1, 1, "cond", 0, 1)
		iSlot := fn.Emit(0, mir.OpAlloc, 2, 8, "i", 0, 1, 0)
		c0 := fn.Emit(0, mir.OpConstInt, 2, 0, "", 0, 1)
		st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, iSlot, c0, iSlot)
		i0 := fn.Emit(0, mir.OpLoad, 2, 0, "", 0, 1, iSlot, st0)
		sLen := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 1, s)
		inRng := fn.Emit(0, mir.OpCmpLt, 1, 0, "", 0, 1, i0, sLen)

		bIn := fn.NewBlock("in")
		bMut := fn.NewBlock("mut")
		bUse := fn.NewBlock("use")
		bExit := fn.NewBlock("exit")
		fn.SetBranch(0, inRng, bIn, bExit)
		fn.SetBranch(bIn, condP, bMut, bUse)

		c10 := fn.Emit(bMut, mir.OpConstInt, 2, 10, "", 0, 2)
		stMut := fn.Emit(bMut, mir.OpStore, 0, 0, "", 0, 2, iSlot, c10, st0)
		fn.SetJump(bMut, bUse)

		memPhi := fn.Emit(bUse, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 3, st0, stMut)
		iUse := fn.Emit(bUse, mir.OpLoad, 2, 0, "", 0, 3, iSlot, memPhi)
		el := fn.Emit(bUse, mir.OpSliceIndex, 3, 0, "", 0, 3, s, iUse)
		fn.SetReturn(bUse, el, memPhi)
		fn.SetReturn(bExit, c0, st0)

		var stats Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &stats); err != nil {
			t.Fatal(err)
		}
		if fn.Values[el].Flags&mir.FlagInBounds != 0 {
			t.Fatalf("SOUNDNESS BUG: s[i] must NOT be FlagInBounds when i was modified on sibling branch!")
		}
	})
}

func TestStripMiningPureLeafAndGuardSplit(t *testing.T) {
	spec := &target.Spec{PointerSize: 8}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
	}

	buildLoop := func(callee string, guardSplit bool) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc("pkg.eval", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		n := fn.Emit(0, mir.OpParam, 2, 0, "n", 0, 1)
		c0 := fn.Emit(0, mir.OpConstInt, 2, 0, "", 0, 1)
		c1 := fn.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)

		hdr := fn.NewBlock("for.hdr")
		var trap, condBlk mir.BlockID
		if guardSplit {
			trap = fn.NewBlock("div.trap")
			condBlk = fn.NewBlock("div.ok")
		} else {
			condBlk = hdr
		}
		body := fn.NewBlock("for.body")
		exit := fn.NewBlock("for.exit")
		fn.SetJump(0, hdr)

		iPhi := fn.Emit(hdr, mir.OpPhi, 2, 0, "i", 0, 2, c0, c0)
		memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, m0, m0)
		if guardSplit {
			isZero := fn.Emit(hdr, mir.OpCmpEq, 1, 0, "", 0, 2, n, c0)
			fn.SetBranch(hdr, isZero, trap, condBlk)
			fn.Blocks[trap].Term = mir.TermUnreachable
		}
		cond := fn.Emit(condBlk, mir.OpCmpLt, 1, 0, "", 0, 2, iPhi, n)
		fn.SetBranch(condBlk, cond, body, exit)

		preempt := fn.Emit(body, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 3, memPhi)
		curMem := preempt
		if callee != "" {
			curMem = fn.Emit(body, mir.OpCall, 2, 0, callee, 0, 3, iPhi, curMem)
		}
		iNext := fn.Emit(body, mir.OpAdd, 2, 0, "", 0, 4, iPhi, c1)
		fn.SetJump(body, hdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[memPhi].ArgOff+1] = curMem
		fn.SetReturn(exit, iPhi, memPhi)
		return fn, preempt
	}

	t.Run("pure_leaf_and_guard_split_stripped", func(t *testing.T) {
		fn, preempt := buildLoop("pkg.leafHelper", true)
		opts := DefaultOptions(2)
		opts.NoNormalSafepoint = func(sym string) bool { return sym == "pkg.leafHelper" }
		var stats Stats
		if err := RunFunc(fn, types, opts, &stats); err != nil {
			t.Fatal(err)
		}
		if fn.Values[preempt].AuxInt <= 0 {
			t.Fatalf("expected guard-split pure-leaf loop to strip-mine, got AuxInt=%d", fn.Values[preempt].AuxInt)
		}
	})

	t.Run("non_leaf_and_self_recursive_not_stripped", func(t *testing.T) {
		for _, callee := range []string{"pkg.unknownCall", "pkg.eval"} {
			fn, preempt := buildLoop(callee, true)
			opts := DefaultOptions(2)
			opts.NoNormalSafepoint = func(sym string) bool { return sym == "pkg.eval" }
			var stats Stats
			if err := RunFunc(fn, types, opts, &stats); err != nil {
				t.Fatal(err)
			}
			if fn.Values[preempt].AuxInt > 0 {
				t.Fatalf("callee %q must NOT be strip-mined, got AuxInt=%d", callee, fn.Values[preempt].AuxInt)
			}
		}
	})
}

func TestWave6WideUnsignedBCEAndUnderflowGuard(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeUint32, Size: 4, Align: 4},
		{Kind: hir.TypeUint64, Size: 8, Align: 8},
		{Kind: hir.TypeSlice, Size: 24, Align: 8, Elem: 4, HasPointers: true},
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 4, HasPointers: true},
	}

	t.Run("uint64_widened_from_uint32_mul_add_safe", func(t *testing.T) {
		fn := mir.NewFunc("wideUnsignedBCE", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		sl := fn.Emit(0, mir.OpParam, 5, 0, "s", 0, 1)
		rawIdx := fn.Emit(0, mir.OpParam, 3, 1, "i", 0, 1) // uint32
		wide := fn.Emit(0, mir.OpConvert, 4, 0, "", 0, 1, rawIdx)
		c4 := fn.Emit(0, mir.OpConstInt, 4, 4, "", 0, 1)
		c2 := fn.Emit(0, mir.OpConstInt, 4, 2, "", 0, 1)
		at := fn.Emit(0, mir.OpMul, 4, 0, "", 0, 1, wide, c4)
		atPlus4 := fn.Emit(0, mir.OpAdd, 4, 0, "", 0, 1, at, c4)
		slen := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 1, sl)
		ulen := fn.Emit(0, mir.OpConvert, 4, 0, "", 0, 1, slen)
		// Guard: at+4 <= uint64(len(s)) -> proves both `at` and `at+2` are in bounds!
		ok := fn.Emit(0, mir.OpCmpLeq, 1, 0, "", 0, 1, atPlus4, ulen)
		bIn := fn.NewBlock("in")
		bOut := fn.NewBlock("out")
		fn.SetBranch(0, ok, bIn, bOut)

		atPlus2 := fn.Emit(bIn, mir.OpAdd, 4, 0, "", 0, 2, at, c2)
		elem0 := fn.Emit(bIn, mir.OpSliceElemAddr, 6, 0, "", 0, 2, sl, at, m0)
		elem2 := fn.Emit(bIn, mir.OpSliceElemAddr, 6, 0, "", 0, 2, sl, atPlus2, m0)
		v0 := fn.Emit(bIn, mir.OpLoad, 4, 0, "", 0, 2, elem0, m0)
		v2 := fn.Emit(bIn, mir.OpLoad, 4, 0, "", 0, 2, elem2, m0)
		sum := fn.Emit(bIn, mir.OpAdd, 4, 0, "", 0, 2, v0, v2)
		fn.SetReturn(bIn, sum, m0)

		z := fn.Emit(bOut, mir.OpConstInt, 4, 0, "", 0, 3)
		fn.SetReturn(bOut, z, m0)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		if (fn.Values[elem0].Flags & mir.FlagInBounds) == 0 {
			t.Fatalf("expected elem0 (at) to have FlagInBounds")
		}
		if (fn.Values[elem2].Flags & mir.FlagInBounds) == 0 {
			t.Fatalf("expected elem2 (at+2) to have FlagInBounds")
		}
	})

	t.Run("unsigned_len_minus_k_underflow_rejected", func(t *testing.T) {
		fn := mir.NewFunc("unsignedUnderflow", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		sl := fn.Emit(0, mir.OpParam, 5, 0, "s", 0, 1)
		idx := fn.Emit(0, mir.OpParam, 4, 1, "i", 0, 1) // uint64
		c2 := fn.Emit(0, mir.OpConstInt, 4, 2, "", 0, 1)
		slen := fn.Emit(0, mir.OpStringLen, 2, 0, "", 0, 1, sl)
		ulen := fn.Emit(0, mir.OpConvert, 4, 0, "", 0, 1, slen)
		// Unsigned ulen - 2 wraps to 0xFFFFFFFFFFFFFFFE when len(s) == 0!
		lim := fn.Emit(0, mir.OpSub, 4, 0, "", 0, 1, ulen, c2)
		ok := fn.Emit(0, mir.OpCmpLt, 1, 0, "", 0, 1, idx, lim)
		bIn := fn.NewBlock("in")
		bOut := fn.NewBlock("out")
		fn.SetBranch(0, ok, bIn, bOut)

		elem := fn.Emit(bIn, mir.OpSliceElemAddr, 6, 0, "", 0, 2, sl, idx, m0)
		v := fn.Emit(bIn, mir.OpLoad, 4, 0, "", 0, 2, elem, m0)
		fn.SetReturn(bIn, v, m0)

		z := fn.Emit(bOut, mir.OpConstInt, 4, 0, "", 0, 3)
		fn.SetReturn(bOut, z, m0)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		if (fn.Values[elem].Flags & mir.FlagInBounds) != 0 {
			t.Fatalf("unsigned len(s)-2 underflow MUST NOT set FlagInBounds")
		}
	})
}

func TestWave6GiantLoopZeroRegPreempt(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}
	fn := mir.NewFunc("giantSwitchLoop", spec)
	hdr := fn.NewBlock("hdr")
	exit := fn.NewBlock("exit")
	m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
	op := fn.Emit(0, mir.OpParam, 1, 0, "op", 0, 1)
	fn.SetJump(0, hdr)

	// Build a 52-block dispatch loop (>= 48 blocks) that must keep AuxInt == 0 (zero-reg L1 flag poll).
	poll := fn.Emit(hdr, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 2, m0)
	cur := hdr
	for i := 0; i < 52; i++ {
		c := fn.Emit(cur, mir.OpConstInt, 1, int64(i), "", 0, 2)
		cmp := fn.Emit(cur, mir.OpCmpEq, 2, 0, "", 0, 2, op, c)
		arm := fn.NewBlock("arm")
		next := exit
		if i < 51 {
			next = fn.NewBlock("chk")
		}
		fn.SetBranch(cur, cmp, arm, next)
		_ = fn.Emit(arm, mir.OpCall, 1, 0, "pkg.step", 0, 3, c, poll)
		fn.SetJump(arm, hdr)
		cur = next
	}
	zero := fn.Emit(exit, mir.OpConstInt, 1, 0, "", 0, 4)
	fn.SetReturn(exit, zero, poll)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if fn.Values[poll].AuxInt != 0 {
		t.Fatalf("expected giant (>=48 blocks) loop to keep AuxInt=0, got %d", fn.Values[poll].AuxInt)
	}
}

func TestWave6StackMapEscape(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeMap, Size: 8, Align: 8, Key: 1, Elem: 1, HasPointers: true, PtrBytes: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	build := func(hint int64, escapeRet, inLoop bool) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc("mapEsc", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		h := fn.Emit(0, mir.OpConstInt, 1, hint, "", 0, 1)
		k := fn.Emit(0, mir.OpConstInt, 1, 7, "", 0, 1)
		v := fn.Emit(0, mir.OpConstInt, 1, 42, "", 0, 1)
		if inLoop {
			hdr := fn.NewBlock("hdr")
			exit := fn.NewBlock("exit")
			cond := fn.Emit(0, mir.OpParam, 3, 0, "c", 0, 1)
			fn.SetJump(0, hdr)
			mp := fn.Emit(hdr, mir.OpMapMake, 2, 0, "", 0, 2, h, m0)
			st := fn.Emit(hdr, mir.OpMapSet, 0, 0, "", 0, 2, mp, k, v, mp)
			fn.SetBranch(hdr, cond, hdr, exit)
			fn.SetReturn(exit, k, st)
			return fn, mp
		}
		mp := fn.Emit(0, mir.OpMapMake, 2, 0, "", 0, 1, h, m0)
		st := fn.Emit(0, mir.OpMapSet, 0, 0, "", 0, 2, mp, k, v, mp)
		if escapeRet {
			fn.SetReturn(0, mp, st)
		} else {
			got := fn.Emit(0, mir.OpMapGet, 1, 0, "", 0, 3, mp, k, st)
			fn.SetReturn(0, got, st)
		}
		return fn, mp
	}

	// Non-escaping hint <= 8 outside loop -> FlagStackMap set!
	for _, hint := range []int64{0, 4, 8} {
		fn, mp := build(hint, false, false)
		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc(hint=%d) failed: %v", hint, err)
		}
		if (fn.Values[mp].Flags & mir.FlagStackMap) == 0 {
			t.Fatalf("expected non-escaping map(hint=%d) to set FlagStackMap", hint)
		}
	}
	// Escaping, hint > 8, or inside loop -> FlagStackMap MUST NOT be set!
	cases := []struct {
		name      string
		hint      int64
		escapeRet bool
		inLoop    bool
	}{
		{"escaping", 4, true, false},
		{"large_hint", 16, false, false},
		{"in_loop", 4, false, true},
	}
	for _, tc := range cases {
		fn, mp := build(tc.hint, tc.escapeRet, tc.inLoop)
		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc(%s) failed: %v", tc.name, err)
		}
		if (fn.Values[mp].Flags & mir.FlagStackMap) != 0 {
			t.Fatalf("case %s MUST NOT set FlagStackMap", tc.name)
		}
	}
}

func TestProveMinLenClampBCEAndShiftedIVStripMine(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeSlice, Size: 24, Align: 8, Elem: 1, HasPointers: true, PtrBytes: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	fn := mir.NewFunc("sumMin", spec)
	m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
	pa := fn.Emit(0, mir.OpParam, 2, 0, "a", 0, 1)
	pb := fn.Emit(0, mir.OpParam, 2, 1, "b", 0, 1)
	slotN := fn.Emit(0, mir.OpAlloc, 1, 0, "n", 0, 1, m0)
	slotI := fn.Emit(0, mir.OpAlloc, 1, 0, "i", 0, 1, slotN)
	c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
	c3 := fn.Emit(0, mir.OpConstInt, 1, 3, "", 0, 1)
	c4 := fn.Emit(0, mir.OpConstInt, 1, 4, "", 0, 1)

	lenA := fn.Emit(0, mir.OpStringLen, 1, 0, "", 0, 1, pa)
	stN0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotN, lenA, slotI)
	lenB0 := fn.Emit(0, mir.OpStringLen, 1, 0, "", 0, 1, pb)
	ldN0 := fn.Emit(0, mir.OpLoad, 1, 0, "", 0, 1, slotN, stN0)
	cmpMin := fn.Emit(0, mir.OpCmpLt, 3, 0, "", 0, 1, lenB0, ldN0)

	thenBlk := fn.NewBlock("if.then")
	elseBlk := fn.NewBlock("if.else")
	mergeBlk := fn.NewBlock("if.merge")
	condBlk := fn.NewBlock("for.cond")
	bodyBlk := fn.NewBlock("for.body")
	exitBlk := fn.NewBlock("for.exit")

	fn.SetBranch(0, cmpMin, thenBlk, elseBlk)
	lenB1 := fn.Emit(thenBlk, mir.OpStringLen, 1, 0, "", 0, 2, pb)
	stN1 := fn.Emit(thenBlk, mir.OpStore, 0, 0, "", 0, 2, slotN, lenB1, stN0)
	fn.SetJump(thenBlk, mergeBlk)
	fn.SetJump(elseBlk, mergeBlk)

	mMerge := fn.Emit(mergeBlk, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 3, stN1, stN0)
	stI0 := fn.Emit(mergeBlk, mir.OpStore, 0, 0, "", 0, 3, slotI, c0, mMerge)
	fn.SetJump(mergeBlk, condBlk)

	mLoop := fn.Emit(condBlk, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, stI0, m0)
	ldI := fn.Emit(condBlk, mir.OpLoad, 1, 0, "", 0, 4, slotI, mLoop)
	ldN := fn.Emit(condBlk, mir.OpLoad, 1, 0, "", 0, 4, slotN, mLoop)
	iPlus3Cond := fn.Emit(condBlk, mir.OpAdd, 1, 0, "", 0, 4, ldI, c3)
	cmpLoop := fn.Emit(condBlk, mir.OpCmpLt, 3, 0, "", 0, 4, iPlus3Cond, ldN)
	fn.SetBranch(condBlk, cmpLoop, bodyBlk, exitBlk)

	poll := fn.Emit(bodyBlk, mir.OpPreemptCheck, 0, 0, "", 0, 5, mLoop)
	ldIB := fn.Emit(bodyBlk, mir.OpLoad, 1, 0, "", 0, 5, slotI, poll)
	iPlus3Body := fn.Emit(bodyBlk, mir.OpAdd, 1, 0, "", 0, 5, ldIB, c3)
	idxA := fn.Emit(bodyBlk, mir.OpSliceIndex, 1, 0, "", 0, 5, pa, iPlus3Body, poll)
	idxB := fn.Emit(bodyBlk, mir.OpSliceIndex, 1, 0, "", 0, 5, pb, iPlus3Body, poll)
	iNext := fn.Emit(bodyBlk, mir.OpAdd, 1, 0, "", 0, 5, ldIB, c4)
	stI1 := fn.Emit(bodyBlk, mir.OpStore, 0, 0, "", 0, 5, slotI, iNext, poll)
	fn.SetJump(bodyBlk, condBlk)
	fn.Args[fn.Values[mLoop].ArgOff+1] = stI1

	fn.SetReturn(exitBlk, c0, mLoop)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if (fn.Values[idxA].Flags & mir.FlagInBounds) == 0 {
		t.Fatalf("expected a[i+3] to be proven FlagInBounds via min(len(a),len(b))")
	}
	if (fn.Values[idxB].Flags & mir.FlagInBounds) == 0 {
		t.Fatalf("expected b[i+3] to be proven FlagInBounds via min(len(a),len(b))")
	}
	if fn.Values[poll].AuxInt != DefaultStripMineChunk {
		t.Fatalf("expected shifted IV loop `i+3 < n` to strip-mine (AuxInt=%d), got %d", DefaultStripMineChunk, fn.Values[poll].AuxInt)
	}
}

func TestStripMiningNestedLoopWithLowerNumberedPostBlock(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	fn := mir.NewFunc("nestedSieveShape", spec)
	m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
	slotP := fn.Emit(0, mir.OpAlloc, 1, 0, "p", 0, 1, m0)
	slotM := fn.Emit(0, mir.OpAlloc, 1, 0, "m", 0, 1, slotP)
	c2 := fn.Emit(0, mir.OpConstInt, 1, 2, "", 0, 1)
	c1 := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
	cLim := fn.Emit(0, mir.OpConstInt, 1, 1000, "", 0, 1)
	stP0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotP, c2, slotM)

	outerCond := fn.NewBlock("outer.cond")
	outerBody := fn.NewBlock("outer.body")
	outerPost := fn.NewBlock("outer.post")
	outerExit := fn.NewBlock("outer.exit")
	innerCond := fn.NewBlock("inner.cond")
	innerBody := fn.NewBlock("inner.body")
	innerDone := fn.NewBlock("inner.done")

	fn.SetJump(0, outerCond)
	ldP := fn.Emit(outerCond, mir.OpLoad, 1, 0, "", 0, 2, slotP, stP0)
	cmpOuter := fn.Emit(outerCond, mir.OpCmpLeq, 2, 0, "", 0, 2, ldP, cLim)
	fn.SetBranch(outerCond, cmpOuter, outerBody, outerExit)

	outerPoll := fn.Emit(outerBody, mir.OpPreemptCheck, 0, 0, "", 0, 3, stP0)
	stM0 := fn.Emit(outerBody, mir.OpStore, 0, 0, "", 0, 3, slotM, ldP, outerPoll)
	condIf := fn.Emit(outerBody, mir.OpCmpLt, 2, 0, "", 0, 3, ldP, cLim)
	fn.SetBranch(outerBody, condIf, innerCond, outerPost)

	ldM := fn.Emit(innerCond, mir.OpLoad, 1, 0, "", 0, 4, slotM, stM0)
	cmpInner := fn.Emit(innerCond, mir.OpCmpLeq, 2, 0, "", 0, 4, ldM, cLim)
	fn.SetBranch(innerCond, cmpInner, innerBody, innerDone)

	innerPoll := fn.Emit(innerBody, mir.OpPreemptCheck, 0, 0, "", 0, 5, stM0)
	mNext := fn.Emit(innerBody, mir.OpAdd, 1, 0, "", 0, 5, ldM, ldP)
	_ = fn.Emit(innerBody, mir.OpStore, 0, 0, "", 0, 5, slotM, mNext, innerPoll)
	fn.SetJump(innerBody, innerCond)

	fn.SetJump(innerDone, outerPost)
	pNext := fn.Emit(outerPost, mir.OpAdd, 1, 0, "", 0, 6, ldP, c1)
	_ = fn.Emit(outerPost, mir.OpStore, 0, 0, "", 0, 6, slotP, pNext, outerPoll)
	fn.SetJump(outerPost, outerCond)

	fn.SetReturn(outerExit, c2, stP0)

	var st Stats
	if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if fn.Values[innerPoll].AuxInt != DefaultStripMineChunk {
		t.Fatalf("expected inner loop to strip-mine, got AuxInt=%d", fn.Values[innerPoll].AuxInt)
	}
	if fn.Values[outerPoll].AuxInt != DefaultStripMineChunk {
		t.Fatalf("expected outer loop with lower-numbered post block to strip-mine, got AuxInt=%d", fn.Values[outerPoll].AuxInt)
	}
}

func TestDevirtFactoryReturn(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := hir.NewPackage("example.com/fac", "fac", "", "")
	ptrTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, HasPointers: true})
	_ = ptrTid
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt64, Size: 8, Align: 8})
	sigTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind: hir.TypeSignature,
		Fields: []hir.FieldDesc{
			{Name: pkg.Intern("x"), Type: intTid, Offset: 0},
			{Name: pkg.Intern("r"), Type: intTid, Offset: 1},
		},
	})
	ifaceTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind: hir.TypeInterface,
		Size: 16, Align: 8, HasPointers: true,
		Fields: []hir.FieldDesc{
			{Name: pkg.Intern("Work"), Type: sigTid, Offset: 0},
		},
	})
	slotKey := CanonicalIfaceSlotKey(pkg, ifaceTid, 0)
	if slotKey == "" {
		t.Fatalf("CanonicalIfaceSlotKey returned empty")
	}

	fn := mir.NewFunc("useFactory", spec)
	m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
	slotH := fn.Emit(0, mir.OpAlloc, ifaceTid, 0, "h", 0, 1, m0)
	hVal := fn.Emit(0, mir.OpCall, ifaceTid, 0, "example.com/fac.New", 0, 2, slotH)
	st := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 2, slotH, hVal, hVal)
	ld := fn.Emit(0, mir.OpLoad, ifaceTid, 0, "", 0, 3, slotH, st)
	arg := fn.Emit(0, mir.OpConstInt, intTid, 42, "", 0, 3)
	inv := fn.Emit(0, mir.OpIfaceInvoke, intTid, 0, "Work", 0, 3, ld, arg, st)
	fn.SetReturn(0, inv, inv)

	opts := DefaultOptions(2)
	opts.Pkg = pkg
	opts.FactoryIfaceMethod = func(callSym, key string) string {
		if callSym == "example.com/fac.New" && key == slotKey {
			return "example.com/fac.(*impl).Work"
		}
		return ""
	}
	var stStats Stats
	if err := RunFunc(fn, pkg.Types, opts, &stStats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("Verify failed: %v\n%s", err, fn.Format())
	}
	if stStats.Devirtualized != 1 {
		t.Fatalf("Devirtualized = %d, want 1", stStats.Devirtualized)
	}
	if fn.Values[inv].Op != mir.OpCall || fn.Values[inv].AuxSym != "example.com/fac.(*impl).Work" {
		t.Fatalf("expected OpCall example.com/fac.(*impl).Work, got %v %q", fn.Values[inv].Op, fn.Values[inv].AuxSym)
	}
}

func TestEscapeMakeInterfacePtrNoEscapeSoundness(t *testing.T) {
	spec := &target.Spec{GOOS: "linux", GOARCH: "amd64", PointerSize: 8, GoWordSize: 8}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeUint8, Size: 1, Align: 1},
		{Kind: hir.TypeSlice, Elem: 1, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeInterface, Size: 16, Align: 8, PtrBytes: 16, HasPointers: true},
		{Kind: hir.TypeStruct, Size: 32, Align: 8, HasPointers: false},
	}

	// Case 1: Boxed scalar struct passed to PtrNoEscapeMask-only callee (like encoding/binary.Write):
	// the interface box itself does NOT escape -> FlagStackBox must be set.
	// Case 2: Non-escaping make([]byte, 16) boxed into OpMakeInterface and passed to the same
	// PtrNoEscapeMask-only callee: the boxed slice content MAY leak -> FlagStackSlice MUST NOT be set!
	fn := mir.NewFunc("testBoxPtrNoEsc", spec)
	m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "m0", mir.FlagIsMem, 1)
	pkt := fn.Emit(0, mir.OpParam, 4, 0, "pkt", 0, 1)
	boxPkt := fn.Emit(0, mir.OpMakeInterface, 3, 0, "pkt", 0, 2, pkt)
	c1 := fn.Emit(0, mir.OpCall, 0, 0, "encoding/binary.Write", 0, 2, boxPkt, m0)

	n16 := fn.Emit(0, mir.OpConstInt, 0, 16, "", 0, 3)
	sl := fn.Emit(0, mir.OpSliceMake, 2, 1, "", 0, 3, n16, n16, c1)
	boxSl := fn.Emit(0, mir.OpMakeInterface, 3, 1, "[]byte", 0, 4, sl)
	c2 := fn.Emit(0, mir.OpCall, 0, 0, "encoding/binary.Write", 0, 4, boxSl, sl)
	fn.SetReturn(0, mir.NoValue, c2)

	opts := DefaultOptions(2)
	opts.EscapeSummary = func(sym string) FuncEscapeSummary {
		if sym == "encoding/binary.Write" {
			return FuncEscapeSummary{PtrNoEscapeMask: 1}
		}
		return FuncEscapeSummary{}
	}
	var stats Stats
	if err := RunFunc(fn, types, opts, &stats); err != nil {
		t.Fatalf("RunFunc failed: %v", err)
	}
	if (fn.Values[boxPkt].Flags & mir.FlagStackBox) == 0 {
		t.Fatalf("expected scalar OpMakeInterface passed to PtrNoEscapeMask callee to get FlagStackBox")
	}
	if (fn.Values[boxSl].Flags & mir.FlagStackBox) == 0 {
		t.Fatalf("expected slice-header OpMakeInterface box itself to get FlagStackBox")
	}
	if (fn.Values[sl].Flags & mir.FlagStackSlice) != 0 {
		t.Fatalf("unsound: make([]byte, 16) boxed into OpMakeInterface passed to PtrNoEscapeMask-only callee MUST NOT get FlagStackSlice")
	}
}

func TestStripMiningRetainsSafepointOnHeapPtrStoreAndChase(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                                         // 1: int64
		{Kind: hir.TypeBool, Size: 1, Align: 1},                                          // 2: bool
		{Kind: hir.TypeStruct, Size: 24, Align: 8, PtrBytes: 16, HasPointers: true},      // 3: Node
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true}, // 4: *Node
		{Kind: hir.TypeSlice, Elem: 4, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true},  // 5: []*Node
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true}, // 6: **Node
		{Kind: hir.TypeSlice, Elem: 1, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true},  // 7: []int64
		{Kind: hir.TypePointer, Elem: 1, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true}, // 8: *int64
	}

	buildLoop := func(mode string) (*mir.Func, mir.ValueID) {
		fn := mir.NewFunc("loop_"+mode, spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		pSlice := fn.Emit(0, mir.OpParam, 5, 0, "nodes", 0, 1)
		pInts := fn.Emit(0, mir.OpParam, 7, 1, "ints", 0, 1)
		pNode := fn.Emit(0, mir.OpParam, 4, 2, "val", 0, 1)
		c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		c1 := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
		cN := fn.Emit(0, mir.OpConstInt, 1, 1000000, "", 0, 1)

		hdr := fn.NewBlock("for.cond")
		body := fn.NewBlock("for.body")
		exit := fn.NewBlock("for.exit")
		fn.SetJump(0, hdr)

		iPhi := fn.Emit(hdr, mir.OpPhi, 1, 0, "i", 0, 2, c0, c0)
		mPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "m", mir.FlagIsMem, 2, m0, m0)
		cmp := fn.Emit(hdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, cN)
		fn.SetBranch(hdr, cmp, body, exit)

		poll := fn.Emit(body, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 3, mPhi)
		curMem := poll
		switch mode {
		case "heap_ptr_store":
			ea := fn.Emit(body, mir.OpSliceElemAddr, 6, 8, "", 0, 4, pSlice, iPhi, curMem)
			curMem = fn.Emit(body, mir.OpStore, 0, 0, "", 0, 4, ea, pNode, curMem)
		case "heap_ptr_chase":
			elem := fn.Emit(body, mir.OpSliceIndex, 4, 8, "", 0, 4, pSlice, iPhi, curMem)
			fa := fn.Emit(body, mir.OpFieldAddr, 8, 0, "", 0, 4, elem)
			_ = fn.Emit(body, mir.OpLoad, 1, 0, "", 0, 4, fa, curMem)
		case "scalar_store":
			ea := fn.Emit(body, mir.OpSliceElemAddr, 8, 8, "", 0, 4, pInts, iPhi, curMem)
			curMem = fn.Emit(body, mir.OpStore, 0, 0, "", mir.FlagNoScan, 4, ea, iPhi, curMem)
		}
		iNext := fn.Emit(body, mir.OpAdd, 1, 0, "", 0, 5, iPhi, c1)
		fn.SetJump(body, hdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = curMem
		fn.SetReturn(exit, mir.NoValue, mPhi)
		return fn, poll
	}

	fnStore, pollStore := buildLoop("heap_ptr_store")
	if err := RunFunc(fnStore, types, DefaultOptions(2), nil); err != nil {
		t.Fatalf("heap_ptr_store RunFunc: %v", err)
	}
	if fnStore.Values[pollStore].AuxInt > 0 {
		t.Fatalf("heap pointer OpStore loop must NOT strip-mine to AuxInt > 0, got %d", fnStore.Values[pollStore].AuxInt)
	}

	fnChase, pollChase := buildLoop("heap_ptr_chase")
	if err := RunFunc(fnChase, types, DefaultOptions(2), nil); err != nil {
		t.Fatalf("heap_ptr_chase RunFunc: %v", err)
	}
	if fnChase.Values[pollChase].AuxInt > 0 {
		t.Fatalf("heap pointer-chasing OpSliceIndex loop must NOT strip-mine to AuxInt > 0, got %d", fnChase.Values[pollChase].AuxInt)
	}

	fnScalar, pollScalar := buildLoop("scalar_store")
	if err := RunFunc(fnScalar, types, DefaultOptions(2), nil); err != nil {
		t.Fatalf("scalar_store RunFunc: %v", err)
	}
	if fnScalar.Values[pollScalar].AuxInt != DefaultStripMineChunk {
		t.Fatalf("scalar NoScan OpStore loop should still strip-mine to %d, got %d", DefaultStripMineChunk, fnScalar.Values[pollScalar].AuxInt)
	}
}

func TestProveSliceSubConstLenAndEnvRangeBCE(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                                                    // 0
		{Kind: hir.TypeInt, Size: 8, Align: 8},                                                     // 1: int
		{Kind: hir.TypeBool, Size: 1, Align: 1},                                                    // 2: bool
		{Kind: hir.TypeFloat64, Size: 8, Align: 8},                                                 // 3: float64
		{Kind: hir.TypeSlice, Elem: 3, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true},         // 4: []float64
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},        // 5: *float64
		{Kind: hir.TypeInt8, Size: 1, Align: 1},                                                    // 6: int8
		{Kind: hir.TypeStruct, Size: 32, Align: 8, PtrBytes: 16, HasPointers: true, Fields: []hir.FieldDesc{ // 7: .env struct
			{Type: 5, Offset: 0},
			{Type: 4, Offset: 8},
		}},
		{Kind: hir.TypePointer, Elem: 7, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true}, // 8: *.env
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true}, // 9: *[]float64
	}

	t.Run("scaled_stride_matmul_commuted_shift_and_leq", func(t *testing.T) {
		fn := mir.NewFunc("matmulStride", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		pC := fn.Emit(0, mir.OpParam, 4, 0, "c", 0, 1)
		pA := fn.Emit(0, mir.OpParam, 4, 1, "a", 0, 1)
		pB := fn.Emit(0, mir.OpParam, 4, 2, "b", 0, 1)
		iSlot := fn.Emit(0, mir.OpAlloc, 1, 0, "i", 0, 1, m0)
		jSlot := fn.Emit(0, mir.OpAlloc, 1, 0, "j", 0, 1, iSlot)
		ciSlot := fn.Emit(0, mir.OpAlloc, 4, 0, "ci", 0, 1, jSlot)
		aiSlot := fn.Emit(0, mir.OpAlloc, 4, 0, "ai", 0, 1, ciSlot)
		biSlot := fn.Emit(0, mir.OpAlloc, 4, 0, "bi", 0, 1, aiSlot)
		c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		c1 := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
		c7 := fn.Emit(0, mir.OpConstInt, 1, 7, "", 0, 1)
		c128 := fn.Emit(0, mir.OpConstInt, 1, 128, "", 0, 1)
		c159 := fn.Emit(0, mir.OpConstInt, 1, 159, "", 0, 1)
		c160 := fn.Emit(0, mir.OpConstInt, 1, 160, "", 0, 1)

		stI0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, iSlot, c0, biSlot)
		iHdr := fn.NewBlock("i.hdr")
		iBody := fn.NewBlock("i.body")
		iExit := fn.NewBlock("i.exit")
		jHdr := fn.NewBlock("j.hdr")
		jBody := fn.NewBlock("j.body")
		jExit := fn.NewBlock("j.exit")
		leqBlk := fn.NewBlock("j.leq")
		shBlk := fn.NewBlock("j.sh")
		fn.SetJump(0, iHdr)

		mI := fn.Emit(iHdr, mir.OpPhi, 0, 0, "mI", mir.FlagIsMem, 2, stI0, stI0)
		iCondVal := fn.Emit(iHdr, mir.OpLoad, 1, 0, "", 0, 2, iSlot, mI)
		iCmp := fn.Emit(iHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iCondVal, c160)
		fn.SetBranch(iHdr, iCmp, iBody, iExit)

		// ci := c[i*160 : (i+1)*160] with two separate OpLoad(iSlot) (pre-mem2reg shape!)
		iLo1 := fn.Emit(iBody, mir.OpLoad, 1, 0, "", 0, 3, iSlot, mI)
		lo1 := fn.Emit(iBody, mir.OpMul, 1, 0, "", 0, 3, iLo1, c160)
		iHi1 := fn.Emit(iBody, mir.OpLoad, 1, 0, "", 0, 3, iSlot, mI)
		iPlus1 := fn.Emit(iBody, mir.OpAdd, 1, 0, "", 0, 3, iHi1, c1)
		hi1 := fn.Emit(iBody, mir.OpMul, 1, 0, "", 0, 3, iPlus1, c160)
		subC := fn.Emit(iBody, mir.OpSliceSub, 4, 8, "", 0, 3, pC, lo1, hi1)
		stCI := fn.Emit(iBody, mir.OpStore, 0, 0, "", 0, 3, ciSlot, subC, mI)

		// ai := a[160*i : 160*(i+1)] (commuted!)
		iLo2 := fn.Emit(iBody, mir.OpLoad, 1, 0, "", 0, 4, iSlot, stCI)
		lo2 := fn.Emit(iBody, mir.OpMul, 1, 0, "", 0, 4, c160, iLo2)
		iHi2 := fn.Emit(iBody, mir.OpLoad, 1, 0, "", 0, 4, iSlot, stCI)
		iPlus1b := fn.Emit(iBody, mir.OpAdd, 1, 0, "", 0, 4, c1, iHi2)
		hi2 := fn.Emit(iBody, mir.OpMul, 1, 0, "", 0, 4, c160, iPlus1b)
		subA := fn.Emit(iBody, mir.OpSliceSub, 4, 8, "", 0, 4, pA, lo2, hi2)
		stAI := fn.Emit(iBody, mir.OpStore, 0, 0, "", 0, 4, aiSlot, subA, stCI)

		// bi := b[i<<7 : (i+1)<<7] (length 128!)
		iLo3 := fn.Emit(iBody, mir.OpLoad, 1, 0, "", 0, 5, iSlot, stAI)
		lo3 := fn.Emit(iBody, mir.OpShl, 1, 0, "", 0, 5, iLo3, c7)
		iHi3 := fn.Emit(iBody, mir.OpLoad, 1, 0, "", 0, 5, iSlot, stAI)
		iPlus1c := fn.Emit(iBody, mir.OpAdd, 1, 0, "", 0, 5, iHi3, c1)
		hi3 := fn.Emit(iBody, mir.OpShl, 1, 0, "", 0, 5, iPlus1c, c7)
		subB := fn.Emit(iBody, mir.OpSliceSub, 4, 8, "", 0, 5, pB, lo3, hi3)
		stBI := fn.Emit(iBody, mir.OpStore, 0, 0, "", 0, 5, biSlot, subB, stAI)

		stJ0 := fn.Emit(iBody, mir.OpStore, 0, 0, "", 0, 5, jSlot, c0, stBI)
		fn.SetJump(iBody, jHdr)

		mJ := fn.Emit(jHdr, mir.OpPhi, 0, 0, "mJ", mir.FlagIsMem, 6, stJ0, stJ0)
		jCond := fn.Emit(jHdr, mir.OpLoad, 1, 0, "", 0, 6, jSlot, mJ)
		jCmp := fn.Emit(jHdr, mir.OpCmpLt, 2, 0, "", 0, 6, jCond, c160)
		fn.SetBranch(jHdr, jCmp, jBody, jExit)

		ciLd := fn.Emit(jBody, mir.OpLoad, 4, 0, "", 0, 7, ciSlot, mJ)
		aiLd := fn.Emit(jBody, mir.OpLoad, 4, 0, "", 0, 7, aiSlot, mJ)
		jLd := fn.Emit(jBody, mir.OpLoad, 1, 0, "", 0, 7, jSlot, mJ)
		idxA := fn.Emit(jBody, mir.OpSliceIndex, 3, 8, "", 0, 7, aiLd, jLd)
		idxC := fn.Emit(jBody, mir.OpSliceIndex, 3, 8, "", 0, 7, ciLd, jLd)
		eaC := fn.Emit(jBody, mir.OpSliceElemAddr, 5, 8, "", 0, 7, ciLd, jLd)
		jPlus1 := fn.Emit(jBody, mir.OpAdd, 1, 0, "", 0, 7, jLd, c1)
		// Negative check: ci[j+1] under j < 160 MUST NOT get FlagInBounds!
		idxCOOB := fn.Emit(jBody, mir.OpSliceIndex, 3, 8, "", 0, 7, ciLd, jPlus1)
		stElem := fn.Emit(jBody, mir.OpStore, 0, 0, "", mir.FlagNoScan, 7, eaC, idxA, mJ)
		_ = idxC
		_ = idxCOOB

		// Also test `j <= 159` and `j < 128` inside nested guards.
		cmpLeq := fn.Emit(jBody, mir.OpCmpLeq, 2, 0, "", 0, 8, jLd, c159)
		fn.SetBranch(jBody, cmpLeq, leqBlk, shBlk)

		ciLeq := fn.Emit(leqBlk, mir.OpLoad, 4, 0, "", 0, 9, ciSlot, stElem)
		jLeq := fn.Emit(leqBlk, mir.OpLoad, 1, 0, "", 0, 9, jSlot, stElem)
		idxCLeq := fn.Emit(leqBlk, mir.OpSliceIndex, 3, 8, "", 0, 9, ciLeq, jLeq)
		_ = idxCLeq
		cmpSh := fn.Emit(leqBlk, mir.OpCmpLt, 2, 0, "", 0, 9, jLeq, c128)
		jPost := fn.NewBlock("j.post")
		fn.SetBranch(leqBlk, cmpSh, shBlk, jPost)

		// shBlk has 2 preds if jBody also jumps there; give shift its own single-pred block.
		shBlk2 := fn.NewBlock("j.sh2")
		fn.Blocks[leqBlk].Succs[0] = shBlk2
		fn.Blocks[shBlk2].Preds = []mir.BlockID{leqBlk}
		fn.Blocks[shBlk].Preds = []mir.BlockID{jBody}
		fn.SetJump(shBlk, jPost)

		biLd := fn.Emit(shBlk2, mir.OpLoad, 4, 0, "", 0, 10, biSlot, stElem)
		jSh := fn.Emit(shBlk2, mir.OpLoad, 1, 0, "", 0, 10, jSlot, stElem)
		idxBSh := fn.Emit(shBlk2, mir.OpSliceIndex, 3, 8, "", 0, 10, biLd, jSh)
		_ = idxBSh
		fn.SetJump(shBlk2, jPost)

		mPost := fn.Emit(jPost, mir.OpPhi, 0, 0, "mPost", mir.FlagIsMem, 11, stElem, stElem, stElem)
		jCur := fn.Emit(jPost, mir.OpLoad, 1, 0, "", 0, 11, jSlot, mPost)
		jNext := fn.Emit(jPost, mir.OpAdd, 1, 0, "", 0, 11, jCur, c1)
		stJNext := fn.Emit(jPost, mir.OpStore, 0, 0, "", 0, 11, jSlot, jNext, mPost)
		fn.SetJump(jPost, jHdr)
		fn.Args[fn.Values[mJ].ArgOff+1] = stJNext

		iCur := fn.Emit(jExit, mir.OpLoad, 1, 0, "", 0, 12, iSlot, mJ)
		iNext := fn.Emit(jExit, mir.OpAdd, 1, 0, "", 0, 12, iCur, c1)
		stINext := fn.Emit(jExit, mir.OpStore, 0, 0, "", 0, 12, iSlot, iNext, mJ)
		fn.SetJump(jExit, iHdr)
		fn.Args[fn.Values[mI].ArgOff+1] = stINext

		fn.SetReturn(iExit, mir.NoValue, mI)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		for name, vid := range map[string]mir.ValueID{
			"idxA":    idxA,
			"idxC":    idxC,
			"eaC":     eaC,
			"idxCLeq": idxCLeq,
			"idxBSh":  idxBSh,
		} {
			if (fn.Values[vid].Flags & mir.FlagInBounds) == 0 {
				t.Errorf("expected %s to be tagged FlagInBounds", name)
			}
		}
		if (fn.Values[idxCOOB].Flags & mir.FlagInBounds) != 0 {
			t.Errorf("SOUNDNESS: ci[j+1] under j < 160 MUST NOT be tagged FlagInBounds")
		}
	})

	t.Run("offset_and_direct_const_subslice_and_k_plus_1_negative", func(t *testing.T) {
		fn := mir.NewFunc("offsetSub", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		pS := fn.Emit(0, mir.OpParam, 4, 0, "s", 0, 1)
		lo := fn.Emit(0, mir.OpParam, 1, 1, "lo", 0, 1)
		j := fn.Emit(0, mir.OpParam, 1, 2, "j", 0, 1)
		c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		c10 := fn.Emit(0, mir.OpConstInt, 1, 10, "", 0, 1)
		c16 := fn.Emit(0, mir.OpConstInt, 1, 16, "", 0, 1)
		c17 := fn.Emit(0, mir.OpConstInt, 1, 17, "", 0, 1)
		c26 := fn.Emit(0, mir.OpConstInt, 1, 26, "", 0, 1)

		hiOff := fn.Emit(0, mir.OpAdd, 1, 0, "", 0, 1, lo, c16)
		subOff := fn.Emit(0, mir.OpSliceSub, 4, 8, "", 0, 1, pS, lo, hiOff)
		subConst := fn.Emit(0, mir.OpSliceSub, 4, 8, "", 0, 1, pS, c10, c26)

		bNN := fn.NewBlock("nn")
		bLt16 := fn.NewBlock("lt16")
		bLt17 := fn.NewBlock("lt17")
		bExit := fn.NewBlock("exit")

		cmpNN := fn.Emit(0, mir.OpCmpGeq, 2, 0, "", 0, 2, j, c0)
		fn.SetBranch(0, cmpNN, bNN, bExit)

		cmp16 := fn.Emit(bNN, mir.OpCmpLt, 2, 0, "", 0, 3, j, c16)
		bElse16 := fn.NewBlock("else16")
		fn.SetBranch(bNN, cmp16, bLt16, bElse16)

		idxOff := fn.Emit(bLt16, mir.OpSliceIndex, 3, 8, "", 0, 4, subOff, j)
		eaOff := fn.Emit(bLt16, mir.OpSliceElemAddr, 5, 8, "", 0, 4, subOff, j)
		idxConst := fn.Emit(bLt16, mir.OpSliceIndex, 3, 8, "", 0, 4, subConst, j)
		_ = eaOff
		_ = idxConst
		fn.SetReturn(bLt16, idxOff, m0)

		cmp17 := fn.Emit(bElse16, mir.OpCmpLt, 2, 0, "", 0, 5, j, c17)
		fn.SetBranch(bElse16, cmp17, bLt17, bExit)

		// Negative: j < 17 (= K+1) on length-16 subslice MUST NOT get FlagInBounds!
		// Use distinct subslices so idxOOB1 does not act as a dominating bounds check for eaOOB1.
		subOff2 := fn.Emit(bLt17, mir.OpSliceSub, 4, 8, "", 0, 6, pS, lo, hiOff)
		idxOOB1 := fn.Emit(bLt17, mir.OpSliceIndex, 3, 8, "", 0, 6, subOff, j)
		eaOOB1 := fn.Emit(bLt17, mir.OpSliceElemAddr, 5, 8, "", 0, 6, subOff2, j)
		idxOOB2 := fn.Emit(bLt17, mir.OpSliceIndex, 3, 8, "", 0, 6, subConst, j)
		_ = eaOOB1
		_ = idxOOB2
		fn.SetReturn(bLt17, idxOOB1, m0)

		z := fn.Emit(bExit, mir.OpConstFloat, 3, 0, "0.0", 0, 7)
		fn.SetReturn(bExit, z, m0)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		for name, vid := range map[string]mir.ValueID{"idxOff": idxOff, "eaOff": eaOff, "idxConst": idxConst} {
			if (fn.Values[vid].Flags & mir.FlagInBounds) == 0 {
				t.Errorf("expected %s under 0 <= j < 16 to be FlagInBounds", name)
			}
		}
		for name, vid := range map[string]mir.ValueID{"idxOOB1": idxOOB1, "eaOOB1": eaOOB1, "idxOOB2": idxOOB2} {
			if (fn.Values[vid].Flags & mir.FlagInBounds) != 0 {
				t.Errorf("SOUNDNESS: %s under j < K+1 (17) MUST NOT be FlagInBounds", name)
			}
		}
	})

	t.Run("negative_mutated_slot_between_lo_and_hi", func(t *testing.T) {
		fn := mir.NewFunc("mutBetweenLoHi", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		pC := fn.Emit(0, mir.OpParam, 4, 0, "c", 0, 1)
		pI := fn.Emit(0, mir.OpParam, 1, 1, "i", 0, 1)
		iSlot := fn.Emit(0, mir.OpAlloc, 1, 0, "iSlot", 0, 1, m0)
		c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		c1 := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
		c160 := fn.Emit(0, mir.OpConstInt, 1, 160, "", 0, 1)

		st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, iSlot, pI, iSlot)
		ld1 := fn.Emit(0, mir.OpLoad, 1, 0, "", 0, 2, iSlot, st0)
		lo := fn.Emit(0, mir.OpMul, 1, 0, "", 0, 2, ld1, c160)
		// Mutate iSlot between lo and hi: i = i - 1 => hi = lo, so actual len is 0!
		iDec := fn.Emit(0, mir.OpSub, 1, 0, "", 0, 3, ld1, c1)
		st1 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 3, iSlot, iDec, st0)
		ld2 := fn.Emit(0, mir.OpLoad, 1, 0, "", 0, 4, iSlot, st1)
		iPlus1 := fn.Emit(0, mir.OpAdd, 1, 0, "", 0, 4, ld2, c1)
		hi := fn.Emit(0, mir.OpMul, 1, 0, "", 0, 4, iPlus1, c160)
		sub := fn.Emit(0, mir.OpSliceSub, 4, 8, "", 0, 5, pC, lo, hi)
		el := fn.Emit(0, mir.OpSliceIndex, 3, 8, "", 0, 6, sub, c0)
		fn.SetReturn(0, el, st1)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		if (fn.Values[el].Flags & mir.FlagInBounds) != 0 {
			t.Fatalf("SOUNDNESS: mutated index slot between lo and hi MUST NOT deduce constant subslice length")
		}
	})

	t.Run("negative_non_dominating_conditional_subslice_store", func(t *testing.T) {
		fn := mir.NewFunc("condSubStore", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		pC := fn.Emit(0, mir.OpParam, 4, 0, "c", 0, 1)
		cond := fn.Emit(0, mir.OpParam, 2, 1, "cond", 0, 1)
		sSlot := fn.Emit(0, mir.OpAlloc, 4, 0, "s", 0, 1, m0)
		c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		c160 := fn.Emit(0, mir.OpConstInt, 1, 160, "", 0, 1)

		bThen := fn.NewBlock("then")
		bElse := fn.NewBlock("else")
		bJoin := fn.NewBlock("join")
		fn.SetBranch(0, cond, bThen, bElse)

		sub := fn.Emit(bThen, mir.OpSliceSub, 4, 8, "", 0, 2, pC, c0, c160)
		stThen := fn.Emit(bThen, mir.OpStore, 0, 0, "", 0, 2, sSlot, sub, sSlot)
		fn.SetJump(bThen, bJoin)
		fn.SetJump(bElse, bJoin)

		mJoin := fn.Emit(bJoin, mir.OpPhi, 0, 0, "mJ", mir.FlagIsMem, 3, stThen, sSlot)
		sLd := fn.Emit(bJoin, mir.OpLoad, 4, 0, "", 0, 3, sSlot, mJoin)
		el := fn.Emit(bJoin, mir.OpSliceIndex, 3, 8, "", 0, 4, sLd, c0)
		fn.SetReturn(bJoin, el, mJoin)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		if (fn.Values[el].Flags & mir.FlagInBounds) != 0 {
			t.Fatalf("SOUNDNESS: conditional non-dominating OpSliceSub store MUST NOT prove s[0] FlagInBounds at join")
		}
	})

	t.Run("negative_int8_wrap_subslice_and_index_offset", func(t *testing.T) {
		fn := mir.NewFunc("int8Wrap", spec)
		m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
		pC := fn.Emit(0, mir.OpParam, 4, 0, "c", 0, 1)
		x := fn.Emit(0, mir.OpParam, 6, 1, "x", 0, 1) // int8
		c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		c1i8 := fn.Emit(0, mir.OpConstInt, 6, 1, "", 0, 1)
		c127i8 := fn.Emit(0, mir.OpConstInt, 6, 127, "", 0, 1)
		c128i8 := fn.Emit(0, mir.OpConstInt, 6, 128, "", 0, 1)
		c300 := fn.Emit(0, mir.OpConstInt, 1, 300, "", 0, 1)

		// int8(x) - 128 == int8(x) + 128 (mod 256) => actual subslice length is 0, NOT 256!
		lo := fn.Emit(0, mir.OpSub, 6, 0, "", 0, 2, x, c128i8)
		hi := fn.Emit(0, mir.OpAdd, 6, 0, "", 0, 2, x, c128i8)
		sub := fn.Emit(0, mir.OpSliceSub, 4, 8, "", 0, 2, pC, lo, hi)
		elSub := fn.Emit(0, mir.OpSliceIndex, 3, 8, "", 0, 3, sub, c0)

		// make([]float64, 300) indexed by int8(x+1) under 0 <= x <= 127: when x==127, int8(x+1)==-128!
		big := fn.Emit(0, mir.OpSliceMake, 4, 8, "", 0, 4, c300, c300, m0)
		bNN := fn.NewBlock("nn")
		bLeq := fn.NewBlock("leq")
		bExit := fn.NewBlock("exit")
		c0i8 := fn.Emit(0, mir.OpConstInt, 6, 0, "", 0, 4)
		cmp0 := fn.Emit(0, mir.OpCmpGeq, 2, 0, "", 0, 4, x, c0i8)
		fn.SetBranch(0, cmp0, bNN, bExit)
		cmp127 := fn.Emit(bNN, mir.OpCmpLeq, 2, 0, "", 0, 5, x, c127i8)
		fn.SetBranch(bNN, cmp127, bLeq, bExit)

		xPlus1 := fn.Emit(bLeq, mir.OpAdd, 6, 0, "", 0, 6, x, c1i8)
		elWrap := fn.Emit(bLeq, mir.OpSliceIndex, 3, 8, "", 0, 6, big, xPlus1)
		fn.SetReturn(bLeq, elWrap, big)
		fn.SetReturn(bExit, elSub, big)

		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("RunFunc failed: %v", err)
		}
		if (fn.Values[elSub].Flags & mir.FlagInBounds) != 0 {
			t.Fatalf("SOUNDNESS: int8 delta=256 wrap MUST NOT deduce positive subslice length")
		}
		if (fn.Values[elWrap].Flags & mir.FlagInBounds) != 0 {
			t.Fatalf("SOUNDNESS: int8(x+1) under x <= 127 wraps to -128 and MUST NOT get FlagInBounds")
		}
	})

	t.Run("closure_env_range_bce_and_mutated_negative", func(t *testing.T) {
		buildEnvRange := func(mutateEnvField bool) (*mir.Func, mir.ValueID) {
			fn := mir.NewFunc("closureRange", spec)
			m0 := fn.Emit(0, mir.OpInitMem, 0, 0, "mem0", mir.FlagIsMem, 1)
			envP := fn.Emit(0, mir.OpParam, 8, 0, ".env", 0, 1)
			envSlot := fn.Emit(0, mir.OpAlloc, 8, 0, ".env", 0, 1, m0)
			stEnv := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, envSlot, envP, envSlot)
			seqSlot := fn.Emit(0, mir.OpAlloc, 4, 0, ".range.seq", 0, 1, stEnv)
			rISlot := fn.Emit(0, mir.OpAlloc, 1, 0, ".range.i", 0, 1, seqSlot)
			uISlot := fn.Emit(0, mir.OpAlloc, 1, 0, "i", 0, 1, rISlot)
			c0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
			c1 := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
			f0 := fn.Emit(0, mir.OpConstFloat, 3, 0, "0.0", 0, 1)

			envLd0 := fn.Emit(0, mir.OpLoad, 8, 0, "", 0, 2, envSlot, uISlot)
			_ = fn.Emit(0, mir.OpNilCheck, 0, 0, "", 0, 2, envLd0)
			fa0 := fn.Emit(0, mir.OpFieldAddr, 7, 1, "", 0, 2, envLd0)
			cVal0 := fn.Emit(0, mir.OpLoad, 4, 0, "", 0, 2, fa0, uISlot)
			stSeq := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 2, seqSlot, cVal0, uISlot)
			stRI0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 2, rISlot, c0, stSeq)

			hdr := fn.NewBlock("for.cond")
			body := fn.NewBlock("for.body")
			exit := fn.NewBlock("for.exit")
			fn.SetJump(0, hdr)

			mPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "m", mir.FlagIsMem, 3, stRI0, stRI0)
			riCond := fn.Emit(hdr, mir.OpLoad, 1, 0, "", 0, 3, rISlot, mPhi)
			seqLd := fn.Emit(hdr, mir.OpLoad, 4, 0, "", 0, 3, seqSlot, mPhi)
			seqLen := fn.Emit(hdr, mir.OpStringLen, 1, 0, "", 0, 3, seqLd)
			cmp := fn.Emit(hdr, mir.OpCmpLt, 2, 0, "", 0, 3, riCond, seqLen)
			fn.SetBranch(hdr, cmp, body, exit)

			riBody := fn.Emit(body, mir.OpLoad, 1, 0, "", 0, 4, rISlot, mPhi)
			stUI := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 4, uISlot, riBody, mPhi)
			curMem := stUI
			if mutateEnvField {
				envLdMut := fn.Emit(body, mir.OpLoad, 8, 0, "", 0, 4, envSlot, curMem)
				faMut := fn.Emit(body, mir.OpFieldAddr, 7, 1, "", 0, 4, envLdMut)
				nilSl := fn.Emit(body, mir.OpConstNil, 4, 0, "", 0, 4)
				curMem = fn.Emit(body, mir.OpStore, 0, 0, "", 0, 4, faMut, nilSl, curMem)
			}
			envLd1 := fn.Emit(body, mir.OpLoad, 8, 0, "", 0, 5, envSlot, curMem)
			_ = fn.Emit(body, mir.OpNilCheck, 0, 0, "", 0, 5, envLd1)
			fa1 := fn.Emit(body, mir.OpFieldAddr, 7, 1, "", 0, 5, envLd1)
			cVal1 := fn.Emit(body, mir.OpLoad, 4, 0, "", 0, 5, fa1, curMem)
			uiLd := fn.Emit(body, mir.OpLoad, 1, 0, "", 0, 5, uISlot, curMem)
			ea := fn.Emit(body, mir.OpSliceElemAddr, 5, 8, "", 0, 5, cVal1, uiLd)
			stEl := fn.Emit(body, mir.OpStore, 0, 0, "", mir.FlagNoScan, 5, ea, f0, curMem)
			riNext := fn.Emit(body, mir.OpAdd, 1, 0, "", 0, 6, riBody, c1)
			stRINext := fn.Emit(body, mir.OpStore, 0, 0, "", 0, 6, rISlot, riNext, stEl)
			fn.SetJump(body, hdr)
			fn.Args[fn.Values[mPhi].ArgOff+1] = stRINext

			fn.SetReturn(exit, mir.NoValue, mPhi)
			return fn, ea
		}

		fnRO, eaRO := buildEnvRange(false)
		var st1 Stats
		if err := RunFunc(fnRO, types, DefaultOptions(2), &st1); err != nil {
			t.Fatalf("RunFunc(env read-only) failed: %v", err)
		}
		if (fnRO.Values[eaRO].Flags & mir.FlagInBounds) == 0 {
			t.Fatalf("expected closure `for i := range c { c[i] = 0 }` to tag OpSliceElemAddr FlagInBounds")
		}

		fnMut, eaMut := buildEnvRange(true)
		var st2 Stats
		if err := RunFunc(fnMut, types, DefaultOptions(2), &st2); err != nil {
			t.Fatalf("RunFunc(env mutated) failed: %v", err)
		}
		if (fnMut.Values[eaMut].Flags & mir.FlagInBounds) != 0 {
			t.Fatalf("SOUNDNESS: mutated .env slice field MUST NOT tag OpSliceElemAddr FlagInBounds")
		}
	})
}

func TestMatchHardwareBitIntrinsics(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeUint64, Size: 8, Align: 8},
		{Kind: hir.TypeUint32, Size: 4, Align: 4},
		{Kind: hir.TypeUint16, Size: 2, Align: 2},
		{Kind: hir.TypeUint8, Size: 1, Align: 1},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeUint, Size: 8, Align: 8},
	}
	cases := []struct {
		sym  string
		want string
		argT hir.TypeID
		retT hir.TypeID
	}{
		{"internal/runtime/sys.TrailingZeros64", "llvm.cttz", 1, 5},
		{"internal/runtime/sys.TrailingZeros32", "llvm.cttz", 2, 5},
		{"internal/runtime/sys.TrailingZeros8", "llvm.cttz", 4, 5},
		{"internal/runtime/sys.LeadingZeros64", "llvm.ctlz", 1, 5},
		{"internal/runtime/sys.LeadingZeros8", "llvm.ctlz", 4, 5},
		{"internal/runtime/sys.OnesCount64", "llvm.ctpop", 1, 5},
		{"internal/runtime/sys.Bswap64", "llvm.bswap", 1, 1},
		{"internal/runtime/sys.Bswap32", "llvm.bswap", 2, 2},
		{"math/bits.TrailingZeros", "llvm.cttz", 6, 5},
		{"math/bits.TrailingZeros64", "llvm.cttz", 1, 5},
		{"math/bits.TrailingZeros32", "llvm.cttz", 2, 5},
		{"math/bits.TrailingZeros16", "llvm.cttz", 3, 5},
		{"math/bits.TrailingZeros8", "llvm.cttz", 4, 5},
		{"math/bits.LeadingZeros", "llvm.ctlz", 6, 5},
		{"math/bits.LeadingZeros64", "llvm.ctlz", 1, 5},
		{"math/bits.LeadingZeros32", "llvm.ctlz", 2, 5},
		{"math/bits.LeadingZeros16", "llvm.ctlz", 3, 5},
		{"math/bits.LeadingZeros8", "llvm.ctlz", 4, 5},
		{"math/bits.OnesCount", "llvm.ctpop", 6, 5},
		{"math/bits.Reverse", "llvm.bitreverse", 6, 6},
		{"math/bits.ReverseBytes", "llvm.bswap", 6, 6},
	}
	for _, tc := range cases {
		fn := mir.NewFunc("test."+tc.sym, spec)
		p0 := fn.Emit(0, mir.OpParam, tc.argT, 0, "x", 0, 1)
		c := fn.Emit(0, mir.OpCall, tc.retT, 0, tc.sym, 0, 2, p0, 0)
		fn.SetReturn(0, c, c)
		var st Stats
		if err := RunFunc(fn, types, DefaultOptions(2), &st); err != nil {
			t.Fatalf("%s: RunFunc failed: %v", tc.sym, err)
		}
		v := fn.Values[c]
		if v.Op != mir.OpIntrinsic || v.AuxSym != tc.want || v.AuxInt != -1 {
			t.Fatalf("%s: got op=%v sym=%q aux=%d, want OpIntrinsic %q -1", tc.sym, v.Op, v.AuxSym, v.AuxInt, tc.want)
		}
	}
}
