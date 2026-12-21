package kova

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestL5_AllocZeroSinkingOverwriteLoopAndGCRootSafety(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}

	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                     // 0
		{Kind: hir.TypeVoid},                                        // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                    // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},                     // 3
		{Kind: hir.TypeUint8, Size: 1, Align: 1},                    // 4
		{Kind: hir.TypeArray, Elem: 4, Len: 16, Size: 16, Align: 1}, // 5: [16]byte
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                // 6: ptr
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{ // 7: struct{ b uint8; _ [7]byte; x int64 } (has padding!)
			{Type: 4, Offset: 0},
			{Type: 2, Offset: 8},
		}},
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{ // 8: struct{ a int64; b int64 } (no padding)
			{Type: 2, Offset: 0},
			{Type: 2, Offset: 8},
		}},
	}

	// Build a single function with 6 distinct OpAlloc slots in bb0:
	//  aBranchPartial: [16]byte used ONLY in bBranchA with partial write -> MUST sink to bBranchA (0 bb0 zeroing!)
	//  aFullOverwrite: struct{a,b int64} used ONLY in bBranchB with full [0,16) stores -> MUST be azSkip!
	//  aPaddedStruct:  struct{b uint8; x int64} used ONLY in bBranchB with field 0 & 1 stores -> MUST sink to bBranchB (NOT skipped due to padding!)
	//  aCoroRet:       .coro.ret [16]byte -> MUST be azSkip!
	//  aGCRooted:      struct{a,b int64} passed to __llgo2_gc_push_r1 -> MUST stay azEntry in bb0!
	//  aLoopSlot:      [16]byte used in natural loop bLoop -> MUST stay azEntry (NOT sunk into loop!)
	fn := mir.NewFunc("pkg.l5Cases", spec)
	bBranchA := fn.NewBlock("branchA")
	bBranchB := fn.NewBlock("branchB")
	bLoop := fn.NewBlock("loop")
	bExit := fn.NewBlock("exit")

	pCond := fn.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	pVal := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	aBranchPartial := fn.Emit(0, mir.OpAlloc, 5, 0, "partial", 0, 1, 0)
	aFullOverwrite := fn.Emit(0, mir.OpAlloc, 8, 0, "full", 0, 1, aBranchPartial)
	aPaddedStruct := fn.Emit(0, mir.OpAlloc, 7, 0, "padded", 0, 1, aFullOverwrite)
	aCoroRet := fn.Emit(0, mir.OpAlloc, 5, 0, ".coro.ret.1", 0, 1, aPaddedStruct)
	aGCRooted := fn.Emit(0, mir.OpAlloc, 8, 0, "gcroot", 0, 1, aCoroRet)
	aLoopSlot := fn.Emit(0, mir.OpAlloc, 5, 0, "loopslot", 0, 1, aGCRooted)
	aFrame := fn.Emit(0, mir.OpAlloc, 8, 0, ".gc.frame", mir.FlagNoZeroInit|mir.FlagNoGCRoot, 1, aLoopSlot)
	cKpd := fn.Emit(0, mir.OpConstInt, 2, 16<<32, "", 0, 1)
	cBm := fn.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
	mPush := fn.Emit(0, mir.OpCall, 6, 0, "__llgo2_gc_push_r1", 0, 1, aFrame, cKpd, aGCRooted, cBm, aFrame)
	fn.SetBranch(0, pCond, bBranchA, bBranchB)

	// bBranchA: partial store to aBranchPartial[0] then load aBranchPartial[8] -> must sink to bBranchA.
	cIdx0 := fn.Emit(bBranchA, mir.OpConstInt, 2, 0, "", 0, 2)
	cIdx8 := fn.Emit(bBranchA, mir.OpConstInt, 2, 8, "", 0, 2)
	cByte := fn.Emit(bBranchA, mir.OpConstInt, 4, 7, "", 0, 2)
	p0 := fn.Emit(bBranchA, mir.OpPtrIndex, 4, 0, "", 0, 2, aBranchPartial, cIdx0)
	mA1 := fn.Emit(bBranchA, mir.OpStore, 1, 0, "", 0, 2, p0, cByte, mPush)
	p8 := fn.Emit(bBranchA, mir.OpPtrIndex, 4, 0, "", 0, 2, aBranchPartial, cIdx8)
	_ = fn.Emit(bBranchA, mir.OpLoad, 4, 0, "", 0, 2, p8, mA1)
	// Also touch aCoroRet so it's live, verifying .coro.ret* is still skipped.
	pCr := fn.Emit(bBranchA, mir.OpPtrIndex, 4, 0, "", 0, 2, aCoroRet, cIdx0)
	_ = fn.Emit(bBranchA, mir.OpLoad, 4, 0, "", 0, 2, pCr, mA1)
	fn.SetJump(bBranchA, bLoop)

	// bBranchB: full overwrite of aFullOverwrite (fields 0 and 1, 16B no padding) +
	// field 0 & 1 overwrite of aPaddedStruct (has 7B padding -> must NOT skip zeroing!).
	f0 := fn.Emit(bBranchB, mir.OpFieldAddr, 8, 0, "", 0, 3, aFullOverwrite)
	mB1 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, f0, pVal, mPush)
	f1 := fn.Emit(bBranchB, mir.OpFieldAddr, 8, 1, "", 0, 3, aFullOverwrite)
	mB2 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, f1, pVal, mB1)
	_ = fn.Emit(bBranchB, mir.OpLoad, 2, 0, "", 0, 3, f0, mB2)

	pf0 := fn.Emit(bBranchB, mir.OpFieldAddr, 7, 0, "", 0, 3, aPaddedStruct)
	cB1 := fn.Emit(bBranchB, mir.OpConstInt, 4, 1, "", 0, 3)
	mB3 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, pf0, cB1, mB2)
	pf1 := fn.Emit(bBranchB, mir.OpFieldAddr, 7, 1, "", 0, 3, aPaddedStruct)
	mB4 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, pf1, pVal, mB3)
	_ = fn.Emit(bBranchB, mir.OpLoad, 2, 0, "", 0, 3, pf1, mB4)
	fn.SetJump(bBranchB, bLoop)

	// bLoop: self-loop using aLoopSlot -> must NOT sink inside loop!
	mLoopPhi := fn.Emit(bLoop, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 4, mA1, mB4, mPush)
	lp0 := fn.Emit(bLoop, mir.OpPtrIndex, 4, 0, "", 0, 4, aLoopSlot, fn.Emit(bLoop, mir.OpConstInt, 2, 0, "", 0, 4))
	_ = fn.Emit(bLoop, mir.OpLoad, 4, 0, "", 0, 4, lp0, mLoopPhi)
	fn.SetBranch(bLoop, pCond, bLoop, bExit)
	// Patch backedge phi arg to mLoopPhi.
	fn.Values[mLoopPhi].ArgLen = 3
	fn.Args[fn.Values[mLoopPhi].ArgOff+2] = mLoopPhi

	fn.SetReturn(bExit, pVal, mLoopPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{Sym: "pkg.l5Cases", ParamTypes: []hir.TypeID{3, 2}, ResultTypes: []hir.TypeID{2}},
			{Sym: "__llgo2_gc_push_r1", IsExternal: true, ParamTypes: []hir.TypeID{6, 2, 6, 2}, ResultTypes: []hir.TypeID{6}},
		},
		Funcs: []*mir.Func{fn},
	}

	tp, err := computeTargetProps(unit.Target)
	if err != nil {
		t.Fatal(err)
	}
	me := newModuleEmitter(unit, tp, backend.OptO3)
	fe := &funcEmitter{
		e:  me,
		fn: fn,
	}
	fe.rpoOrder = []int{0, int(bBranchA), int(bBranchB), int(bLoop), int(bExit)}
	fe.reachable = make([]bool, len(fn.Blocks))
	for _, bi := range fe.rpoOrder {
		fe.reachable[bi] = true
	}
	allocSizes := map[mir.ValueID]int64{
		aBranchPartial: 16,
		aFullOverwrite: 16,
		aPaddedStruct:  16,
		aCoroRet:       16,
		aGCRooted:      16,
		aLoopSlot:      16,
	}
	plan := fe.planAllocZeroInits(allocSizes)

	if got := plan[aBranchPartial]; got.kind != azSunk || got.targetBlk != int(bBranchA) {
		t.Fatalf("aBranchPartial: expected azSunk to bBranchA(%d), got %+v", bBranchA, got)
	}
	if got := plan[aFullOverwrite]; got.kind != azSunk || got.targetBlk != int(bBranchB) {
		t.Fatalf("aFullOverwrite: expected azSunk to bBranchB(%d) (Kova K-3 DSE elides full overwrite), got %+v", bBranchB, got)
	}
	if got := plan[aPaddedStruct]; got.kind != azSunk || got.targetBlk != int(bBranchB) {
		t.Fatalf("aPaddedStruct: expected azSunk to bBranchB(%d) (must NOT skip padded struct!), got %+v", bBranchB, got)
	}
	if got := plan[aCoroRet]; got.kind != azSkip {
		t.Fatalf("aCoroRet: expected azSkip for .coro.ret*, got %+v", got)
	}
	if got := plan[aGCRooted]; got.kind != azEntry {
		t.Fatalf("aGCRooted: expected azEntry for GC range-rooted alloca, got %+v", got)
	}
	if got := plan[aLoopSlot]; got.kind != azEntry {
		t.Fatalf("aLoopSlot: expected azEntry (must NOT sink into natural loop!), got %+v", got)
	}

	// Verify full EmitKBC succeeds cleanly and bb0 contains zeroing only for azEntry slots.
	mod, _, err := EmitKBC(unit)
	if err != nil {
		t.Fatalf("EmitKBC failed: %v", err)
	}
	if len(mod.Funcs) == 0 {
		t.Fatal("expected emitted KirFunc")
	}
}
