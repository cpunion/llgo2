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
