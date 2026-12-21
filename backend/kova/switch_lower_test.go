package kova

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// verifyKBCIfLibKovaLoaded runs full libkova KIR verification & codegen when
// libkova is available on the host, while skipping only the native libkova
// sub-step on pure-Go runners (so all pure-Go KIR lowering assertions still run).
func verifyKBCIfLibKovaLoaded(t *testing.T, kbc []byte, spec *target.Spec) {
	t.Helper()
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil && !errors.Is(err, ErrLibKovaNotLoaded) {
		t.Fatalf("Kova KIR verify/codegen failed: %v", err)
	}
}

// TestFPD015_RangeGuardedDenseSwitchFusesToSingleOpSwitch verifies that Go's
// `if x >= lo && x <= hi { switch x { ... } } else { outerElse }` pattern fuses
// into a SINGLE O(1) KIR OpSwitch with default = outerElse (and explicit hole
// entries pointing to innerDef), eliminating the redundant range-guard branch
// before the jump table.
func TestFPD015_RangeGuardedDenseSwitchFusesToSingleOpSwitch(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 4
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	// Build:
	//   if op >= 69 && op <= 73 {
	//     switch op {
	//     case 69: return 100
	//     case 70: return 200
	//     case 71: return 300
	//     // 72 is a hole -> innerDef (return 999)
	//     case 73: return 400
	//     default: return 999
	//     }
	//   }
	//   return -1 // outerElse
	fn := mir.NewFunc("pkg.rangeSwitch", spec)
	b0 := mir.BlockID(0)
	bHi := fn.NewBlock("hi_chk")
	bJoin := fn.NewBlock("and_join")
	bSw0 := fn.NewBlock("sw0")
	bSw1 := fn.NewBlock("sw1")
	bSw2 := fn.NewBlock("sw2")
	bSw3 := fn.NewBlock("sw3")
	bC0 := fn.NewBlock("c69")
	bC1 := fn.NewBlock("c70")
	bC2 := fn.NewBlock("c71")
	bC3 := fn.NewBlock("c73")
	bInnerDef := fn.NewBlock("inner_def")
	bOuterElse := fn.NewBlock("outer_else")

	m := mir.ValueID(0)
	pOp := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	cLo := fn.Emit(b0, mir.OpConstInt, 3, 69, "", 0, 2)
	geLo := fn.Emit(b0, mir.OpCmpGeq, 2, 0, "", 0, 2, pOp, cLo)
	fn.SetBranch(b0, geLo, bHi, bJoin)

	cHi := fn.Emit(bHi, mir.OpConstInt, 3, 73, "", 0, 3)
	leHi := fn.Emit(bHi, mir.OpCmpLeq, 2, 0, "", 0, 3, pOp, cHi)
	fn.SetJump(bHi, bJoin)

	andPhi := fn.Emit(bJoin, mir.OpPhi, 2, 0, "", 0, 4, geLo, leHi)
	fn.SetBranch(bJoin, andPhi, bSw0, bOuterElse)

	k69 := fn.Emit(bSw0, mir.OpConstInt, 3, 69, "", 0, 5)
	eq69 := fn.Emit(bSw0, mir.OpCmpEq, 2, 0, "", 0, 5, pOp, k69)
	fn.SetBranch(bSw0, eq69, bC0, bSw1)

	k70 := fn.Emit(bSw1, mir.OpConstInt, 3, 70, "", 0, 6)
	eq70 := fn.Emit(bSw1, mir.OpCmpEq, 2, 0, "", 0, 6, pOp, k70)
	fn.SetBranch(bSw1, eq70, bC1, bSw2)

	k71 := fn.Emit(bSw2, mir.OpConstInt, 3, 71, "", 0, 7)
	eq71 := fn.Emit(bSw2, mir.OpCmpEq, 2, 0, "", 0, 7, pOp, k71)
	fn.SetBranch(bSw2, eq71, bC2, bSw3)

	k73 := fn.Emit(bSw3, mir.OpConstInt, 3, 73, "", 0, 8)
	eq73 := fn.Emit(bSw3, mir.OpCmpEq, 2, 0, "", 0, 8, pOp, k73)
	fn.SetBranch(bSw3, eq73, bC3, bInnerDef)

	r0 := fn.Emit(bC0, mir.OpConstInt, 4, 100, "", 0, 9)
	fn.SetReturn(bC0, r0, m)
	r1 := fn.Emit(bC1, mir.OpConstInt, 4, 200, "", 0, 10)
	fn.SetReturn(bC1, r1, m)
	r2 := fn.Emit(bC2, mir.OpConstInt, 4, 300, "", 0, 11)
	fn.SetReturn(bC2, r2, m)
	r3 := fn.Emit(bC3, mir.OpConstInt, 4, 400, "", 0, 12)
	fn.SetReturn(bC3, r3, m)
	rIn := fn.Emit(bInnerDef, mir.OpConstInt, 4, 999, "", 0, 13)
	fn.SetReturn(bInnerDef, rIn, m)
	rOut := fn.Emit(bOuterElse, mir.OpConstInt, 4, -1, "", 0, 14)
	fn.SetReturn(bOuterElse, rOut, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.rangeSwitch", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.rangeSwitch" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.rangeSwitch in KIR module")
	}

	// Entry block bb0 MUST terminate directly in OpSwitch (5 cases: 0,1,2,3(hole->innerDef),4)!
	if len(kf.Blocks) == 0 || kf.Blocks[0].InstCount == 0 {
		t.Fatalf("empty KIR blocks")
	}
	bb0 := &kf.Blocks[0]
	termInst := kf.Insts[bb0.InstStart+bb0.InstCount-1]
	termOp := uint16(termInst.OpFlags & 0xffff)
	nCases := uint16(termInst.TyExtra >> 16)
	if termOp != OpSwitch {
		t.Fatalf("FPD-015 violation: range-guarded dense switch did NOT fuse into entry OpSwitch! bb0 term op=%d, total blocks=%d", termOp, len(kf.Blocks))
	}
	if nCases != 5 {
		t.Fatalf("expected 5 switch cases covering [69..73] (including hole 72->innerDef), got %d", nCases)
	}
}

// TestFPD015_SmallConstMemzeroInlinesStoresZeroCalls verifies that
// `llgo2.memzero(dst, 16, 1)` (emitted for 16-byte struct literal zeroing such
// as `values[i] = Value{Lo: x}`) lowers to inline zero OpStores instead of an
// out-of-line `call @__llgo2_memclr` function call.
func TestFPD015_SmallConstMemzeroInlinesStoresZeroCalls(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid}, // 0
		{Kind: hir.TypeVoid},    // 1
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.zero16", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	dst := fn.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	c16 := fn.Emit(b0, mir.OpConstInt, 3, 16, "", 0, 2)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 2)
	m = fn.Emit(b0, mir.OpIntrinsic, 1, -1, "llgo2.memzero", 0, 2, dst, c16, c1, m)
	fn.SetReturn(b0, mir.NoValue, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.zero16", ParamTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.zero16" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.zero16 in KIR module")
	}
	stores := 0
	for _, inst := range kf.Insts {
		op := uint16(inst.OpFlags & 0xffff)
		if op == OpCall {
			t.Fatalf("FPD-015 violation: small constant llgo2.memzero(dst, 16) emitted OpCall instead of inline zero stores!")
		}
		if op == OpStore {
			stores++
		}
	}
	if stores != 2 {
		t.Fatalf("expected 2 inline 8-byte OpStore instructions for 16-byte memzero, got %d", stores)
	}
}

// TestFPD015_LocalStackAllocaElidesWBPtrThroughConvert verifies that
// `llgo2.wb_ptr` and `OpWriteBarrier` targeting a local stack OpAlloc through
// `unsafe.Pointer` / struct-pointer `OpConvert` + `OpFieldAddr` (the Go stdlib
// `atomic.Value.Load` -> `(*efaceWords)(unsafe.Pointer(&val))` pattern) elide
// heap GC write barriers completely so the stack slot does NOT escape to
// `@__llgo2_gc_wb_ptr` calls.
func TestFPD015_LocalStackAllocaElidesWBPtrThroughConvert(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 2: unsafe.Pointer
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 2, Offset: 8},
		}}, // 3: efaceWords
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *efaceWords
		{Kind: hir.TypeInterface, Size: 16, Align: 8},       // 5: any
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[2] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[3] = backend.TypeGCInfo{PtrData: 16, Bitmap: 3}
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 16, Bitmap: 3}

	fn := mir.NewFunc("pkg.atomicValueLoadLike", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pTyp := fn.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	pData := fn.Emit(b0, mir.OpParam, 2, 1, "", 0, 1)
	valSlot := fn.Emit(b0, mir.OpAlloc, 5, 0, "val", 0, 2, m)
	m = valSlot
	up := fn.Emit(b0, mir.OpConvert, 2, 0, "", 0, 3, valSlot)
	vlp := fn.Emit(b0, mir.OpConvert, 4, 0, "", 0, 3, up)
	f0 := fn.Emit(b0, mir.OpFieldAddr, 3, 0, "", 0, 4, vlp)
	f1 := fn.Emit(b0, mir.OpFieldAddr, 3, 1, "", 0, 4, vlp)
	m = fn.Emit(b0, mir.OpIntrinsic, 1, -1, "llgo2.wb_ptr", 0, 5, f0, pTyp, m)
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 5, f0, pTyp, m)
	m = fn.Emit(b0, mir.OpWriteBarrier, 1, 0, "", 0, 6, f1, pData, m)
	res := fn.Emit(b0, mir.OpLoad, 5, 0, "", 0, 7, valSlot, m)
	fn.SetReturn(b0, res, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.atomicValueLoadLike", ParamTypes: []hir.TypeID{2, 2}, ResultTypes: []hir.TypeID{5}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.atomicValueLoadLike" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.atomicValueLoadLike in KIR module")
	}
	for _, inst := range kf.Insts {
		op := uint16(inst.OpFlags & 0xffff)
		if op == OpCall {
			t.Fatalf("FPD-015 violation: local stack OpAlloc accessed via OpConvert emitted heap GC write-barrier OpCall!")
		}
	}
}

// TestFPD015_ChainedRangeSwitchAndDisjointOuterGuardFuseToSingleOpSwitch
// verifies that a pure dispatch tree combining:
//   - an outer disjoint range guard `if op >= 0xe0 && op <= 0xffffff { simd }`
//   - a range-guarded dense switch `else if op >= 0x45 && op <= 0x48 { switch op { ... } }`
//   - a trailing switch chain `else { switch op { 0x01..0x04, 0x50..0x52, 0xfc0000 } }`
//
// fuses into ONE SINGLE O(1) entry OpSwitch covering the merged dense cluster
// [0x01..0x52] (disjoint from [0xe0..0xffffff]), with the disjoint outer guard
// and sparse outlier dispatched strictly on OpSwitch's default path.
func TestFPD015_ChainedRangeSwitchAndDisjointOuterGuardFuseToSingleOpSwitch(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4},           // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 4
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 5: *uint32
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.mergedDispatch", spec)
	b0 := mir.BlockID(0)
	bSimdHi := fn.NewBlock("simd_hi")
	bSimdJoin := fn.NewBlock("simd_join")
	bSimdBody := fn.NewBlock("simd_body")
	bSimdElseTramp := fn.NewBlock("simd_else_tramp")
	bNumHead := fn.NewBlock("num_head")
	bNumHi := fn.NewBlock("num_hi")
	bNumJoin := fn.NewBlock("num_join")
	bNumSw := make([]mir.BlockID, 4)
	bNumCase := make([]mir.BlockID, 4)
	for i := 0; i < 4; i++ {
		bNumSw[i] = fn.NewBlock("num_sw")
		bNumCase[i] = fn.NewBlock("num_case")
	}
	bNumDef := fn.NewBlock("num_def")
	bNumElseTramp := fn.NewBlock("num_else_tramp")
	// Trailing switch chain cases: 50, 51, 52, 53, 80, 81, 82, 0xfc0000
	tailVals := []int64{50, 51, 52, 53, 80, 81, 82, 0xfc0000}
	bTailSw := make([]mir.BlockID, len(tailVals))
	bTailCase := make([]mir.BlockID, len(tailVals))
	for i := range tailVals {
		bTailSw[i] = fn.NewBlock("tail_sw")
		bTailCase[i] = fn.NewBlock("tail_case")
	}
	bFinalDef := fn.NewBlock("final_def")

	m := mir.ValueID(0)
	pOpPtr := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)

	// Outer disjoint range guard: if *pOpPtr >= 224 && *pOpPtr < 16777216 { goto bSimdBody } else { goto bSimdElseTramp -> bNumHead }
	op0 := fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 2, pOpPtr, m)
	c224 := fn.Emit(b0, mir.OpConstInt, 3, 224, "", 0, 2)
	ge224 := fn.Emit(b0, mir.OpCmpGeq, 2, 0, "", 0, 2, op0, c224)
	fn.SetBranch(b0, ge224, bSimdHi, bSimdJoin)

	op0b := fn.Emit(bSimdHi, mir.OpLoad, 3, 0, "", 0, 3, pOpPtr, m)
	cMax := fn.Emit(bSimdHi, mir.OpConstInt, 3, 16777216, "", 0, 3)
	ltMax := fn.Emit(bSimdHi, mir.OpCmpLt, 2, 0, "", 0, 3, op0b, cMax)
	fn.SetJump(bSimdHi, bSimdJoin)

	simdPhi := fn.Emit(bSimdJoin, mir.OpPhi, 2, 0, "", 0, 4, ge224, ltMax)
	fn.SetBranch(bSimdJoin, simdPhi, bSimdBody, bSimdElseTramp)

	rSimd := fn.Emit(bSimdBody, mir.OpConstInt, 4, 9000, "", 0, 5)
	fn.SetReturn(bSimdBody, rSimd, m)
	fn.SetJump(bSimdElseTramp, bNumHead)

	// Inner range-guarded switch: if *pOpPtr >= 69 && *pOpPtr <= 73 { switch {69,70,71,73} } else { goto bNumElseTramp -> bTailSw[0] }
	op1 := fn.Emit(bNumHead, mir.OpLoad, 3, 0, "", 0, 6, pOpPtr, m)
	c69 := fn.Emit(bNumHead, mir.OpConstInt, 3, 69, "", 0, 6)
	ge69 := fn.Emit(bNumHead, mir.OpCmpGeq, 2, 0, "", 0, 6, op1, c69)
	fn.SetBranch(bNumHead, ge69, bNumHi, bNumJoin)

	op1b := fn.Emit(bNumHi, mir.OpLoad, 3, 0, "", 0, 7, pOpPtr, m)
	c73 := fn.Emit(bNumHi, mir.OpConstInt, 3, 73, "", 0, 7)
	le73 := fn.Emit(bNumHi, mir.OpCmpLeq, 2, 0, "", 0, 7, op1b, c73)
	fn.SetJump(bNumHi, bNumJoin)

	numPhi := fn.Emit(bNumJoin, mir.OpPhi, 2, 0, "", 0, 8, ge69, le73)
	fn.SetBranch(bNumJoin, numPhi, bNumSw[0], bNumElseTramp)

	numVals := []int64{69, 70, 71, 73}
	for i, nv := range numVals {
		opN := fn.Emit(bNumSw[i], mir.OpLoad, 3, 0, "", 0, uint32(10+i), pOpPtr, m)
		ck := fn.Emit(bNumSw[i], mir.OpConstInt, 3, nv, "", 0, uint32(10+i))
		eq := fn.Emit(bNumSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(10+i), opN, ck)
		nextB := bNumDef
		if i+1 < len(numVals) {
			nextB = bNumSw[i+1]
		}
		fn.SetBranch(bNumSw[i], eq, bNumCase[i], nextB)
		rv := fn.Emit(bNumCase[i], mir.OpConstInt, 4, nv*10, "", 0, uint32(20+i))
		fn.SetReturn(bNumCase[i], rv, m)
	}
	rNDef := fn.Emit(bNumDef, mir.OpConstInt, 4, 777, "", 0, 29)
	fn.SetReturn(bNumDef, rNDef, m)
	fn.SetJump(bNumElseTramp, bTailSw[0])

	for i, tv := range tailVals {
		opT := fn.Emit(bTailSw[i], mir.OpLoad, 3, 0, "", 0, uint32(30+i), pOpPtr, m)
		ck := fn.Emit(bTailSw[i], mir.OpConstInt, 3, tv, "", 0, uint32(30+i))
		eq := fn.Emit(bTailSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(30+i), opT, ck)
		nextB := bFinalDef
		if i+1 < len(tailVals) {
			nextB = bTailSw[i+1]
		}
		fn.SetBranch(bTailSw[i], eq, bTailCase[i], nextB)
		rv := fn.Emit(bTailCase[i], mir.OpConstInt, 4, tv*100, "", 0, uint32(40+i))
		fn.SetReturn(bTailCase[i], rv, m)
	}
	rFDef := fn.Emit(bFinalDef, mir.OpConstInt, 4, -1, "", 0, 50)
	fn.SetReturn(bFinalDef, rFDef, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.mergedDispatch", ParamTypes: []hir.TypeID{5}, ResultTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.mergedDispatch" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.mergedDispatch in KIR module")
	}
	bb0 := &kf.Blocks[0]
	termInst := kf.Insts[bb0.InstStart+bb0.InstCount-1]
	termOp := uint16(termInst.OpFlags & 0xffff)
	nCases := uint16(termInst.TyExtra >> 16)
	if termOp != OpSwitch {
		t.Fatalf("FPD-015 violation: chained range-switch + disjoint outer guard did NOT fuse into entry OpSwitch! bb0 term op=%d", termOp)
	}
	// Combined dense cluster covers [1..82] (span 82) with 11 explicit cases + hole 72->bNumDef!
	if nCases < 12 {
		t.Fatalf("expected merged dense OpSwitch covering [1..82] (>=12 entries including hole 72->num_def), got %d", nCases)
	}
}

// TestFPD015_ColdBranchTLSDoesNotHoistToEntry verifies that a fast-path leaf
// function whose only `llgo2.tls_ptr` calls live inside non-entry, non-loop
// cold branches does NOT hoist an unconditional `call @__llgo2_tls_ptr` into bb0.
func TestFPD015_ColdBranchTLSDoesNotHoistToEntry(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 4
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.fastLeafColdTLS", spec)
	b0 := mir.BlockID(0)
	bFast := fn.NewBlock("fast")
	bSlowA := fn.NewBlock("slowA")
	bSlowB := fn.NewBlock("slowB")
	bSlowSel := fn.NewBlock("slowSel")
	m := mir.ValueID(0)
	pFast := fn.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	pSel := fn.Emit(b0, mir.OpParam, 2, 1, "", 0, 1)
	fn.SetBranch(b0, pFast, bFast, bSlowSel)

	r0 := fn.Emit(bFast, mir.OpConstInt, 3, 1, "", 0, 2)
	fn.SetReturn(bFast, r0, m)

	fn.SetBranch(bSlowSel, pSel, bSlowA, bSlowB)

	_ = fn.Emit(bSlowA, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 3, m)
	rA := fn.Emit(bSlowA, mir.OpConstInt, 3, 2, "", 0, 3)
	fn.SetReturn(bSlowA, rA, m)

	_ = fn.Emit(bSlowB, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 4, m)
	rB := fn.Emit(bSlowB, mir.OpConstInt, 3, 3, "", 0, 4)
	fn.SetReturn(bSlowB, rB, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.fastLeafColdTLS", ParamTypes: []hir.TypeID{2, 2}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.fastLeafColdTLS" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.fastLeafColdTLS")
	}
	bb0 := &kf.Blocks[0]
	for idx := bb0.InstStart; idx < bb0.InstStart+bb0.InstCount; idx++ {
		if uint16(kf.Insts[idx].OpFlags&0xffff) == OpCall {
			t.Fatalf("FPD-015 violation: hoisted cold-branch __llgo2_tls_ptr call unconditionally into entry bb0!")
		}
	}
}

// TestFPD015_DeadStructFieldLoadNarrowing verifies that loading a multi-field
// struct (or slice) when only a single field is consumed by OpFieldExtract emits
// ONLY the memory load for that used field, eliding all dead field loads.
func TestFPD015_DeadStructFieldLoadNarrowing(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint64, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeStruct, Size: 40, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 8},
			{Type: 2, Offset: 16},
			{Type: 2, Offset: 17},
			{Type: 2, Offset: 18},
			{Type: 3, Offset: 24},
		}}, // 4: 6-field struct (like module.Limits)
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5: *Limits
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.readOneField", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	p := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	whole := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 2, p, m)
	// Emit dead OpFieldExtracts for unused fields (matching mem2reg whole-struct
	// split output!) — only field 3 is actually returned/used!
	_ = fn.Emit(b0, mir.OpFieldExtract, 3, 0, "", 0, 3, whole)
	_ = fn.Emit(b0, mir.OpFieldExtract, 3, 1, "", 0, 3, whole)
	_ = fn.Emit(b0, mir.OpFieldExtract, 2, 2, "", 0, 3, whole)
	f3 := fn.Emit(b0, mir.OpFieldExtract, 2, 3, "", 0, 3, whole)
	_ = fn.Emit(b0, mir.OpFieldExtract, 2, 4, "", 0, 3, whole)
	_ = fn.Emit(b0, mir.OpFieldExtract, 3, 5, "", 0, 3, whole)
	fn.SetReturn(b0, f3, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.readOneField", ParamTypes: []hir.TypeID{5}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.readOneField" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.readOneField")
	}
	loads := 0
	for _, inst := range kf.Insts {
		if uint16(inst.OpFlags&0xffff) == OpLoad {
			loads++
		}
	}
	if loads != 1 {
		t.Fatalf("FPD-015 violation: expected 1 narrowed OpLoad for single extracted struct field, got %d loads!", loads)
	}
}

// TestFPD015_ChainedFieldAddrReloadSwitchFusesToSingleOpSwitch verifies that
// chained range guards and switches reloading a struct field via distinct
// `OpFieldAddr(structPtr, 0)` + `OpLoad` instructions (the exact Go MIR pattern
// for `if inst.Op >= ... { ... } else if inst.Op >= ... { switch inst.Op ... }`)
// still recognize canonical `(base, fieldIdx)` equivalence and fuse into ONE
// single entry OpSwitch.
func TestFPD015_ChainedFieldAddrReloadSwitchFusesToSingleOpSwitch(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 4
		{Kind: hir.TypeStruct, Size: 8, Align: 4, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 4},
		}}, // 5: struct{ Op uint32; Arg uint32 }
		{Kind: hir.TypePointer, Elem: 5, Size: 8, Align: 8}, // 6: *Inst
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.fieldReloadDispatch", spec)
	b0 := mir.BlockID(0)
	bOutHi := fn.NewBlock("out_hi")
	bOutJoin := fn.NewBlock("out_join")
	bOutBody := fn.NewBlock("out_body")
	bNumHead := fn.NewBlock("num_head")
	bNumHi := fn.NewBlock("num_hi")
	bNumJoin := fn.NewBlock("num_join")
	numVals := []int64{69, 70, 71, 72}
	bNumSw := make([]mir.BlockID, len(numVals))
	bNumCase := make([]mir.BlockID, len(numVals))
	for i := range numVals {
		bNumSw[i] = fn.NewBlock("num_sw")
		bNumCase[i] = fn.NewBlock("num_case")
	}
	bNumDef := fn.NewBlock("num_def")
	tailVals := []int64{65, 66, 67, 68}
	bTailSw := make([]mir.BlockID, len(tailVals))
	bTailCase := make([]mir.BlockID, len(tailVals))
	for i := range tailVals {
		bTailSw[i] = fn.NewBlock("tail_sw")
		bTailCase[i] = fn.NewBlock("tail_case")
	}
	bFinalDef := fn.NewBlock("final_def")

	m := mir.ValueID(0)
	pInst := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)
	loadOp := func(blk mir.BlockID, line uint32) mir.ValueID {
		fa := fn.Emit(blk, mir.OpFieldAddr, 5, 0, "", 0, line, pInst)
		return fn.Emit(blk, mir.OpLoad, 3, 0, "", 0, line, fa, m)
	}

	op0 := loadOp(b0, 2)
	c224 := fn.Emit(b0, mir.OpConstInt, 3, 224, "", 0, 2)
	ge224 := fn.Emit(b0, mir.OpCmpGeq, 2, 0, "", 0, 2, op0, c224)
	fn.SetBranch(b0, ge224, bOutHi, bOutJoin)

	op0b := loadOp(bOutHi, 3)
	cMax := fn.Emit(bOutHi, mir.OpConstInt, 3, 16777216, "", 0, 3)
	ltMax := fn.Emit(bOutHi, mir.OpCmpLt, 2, 0, "", 0, 3, op0b, cMax)
	fn.SetJump(bOutHi, bOutJoin)

	outPhi := fn.Emit(bOutJoin, mir.OpPhi, 2, 0, "", 0, 4, ge224, ltMax)
	fn.SetBranch(bOutJoin, outPhi, bOutBody, bNumHead)
	rOut := fn.Emit(bOutBody, mir.OpConstInt, 4, 999, "", 0, 5)
	fn.SetReturn(bOutBody, rOut, m)

	op1 := loadOp(bNumHead, 6)
	c69 := fn.Emit(bNumHead, mir.OpConstInt, 3, 69, "", 0, 6)
	ge69 := fn.Emit(bNumHead, mir.OpCmpGeq, 2, 0, "", 0, 6, op1, c69)
	fn.SetBranch(bNumHead, ge69, bNumHi, bNumJoin)

	op1b := loadOp(bNumHi, 7)
	c72 := fn.Emit(bNumHi, mir.OpConstInt, 3, 72, "", 0, 7)
	le72 := fn.Emit(bNumHi, mir.OpCmpLeq, 2, 0, "", 0, 7, op1b, c72)
	fn.SetJump(bNumHi, bNumJoin)

	numPhi := fn.Emit(bNumJoin, mir.OpPhi, 2, 0, "", 0, 8, ge69, le72)
	fn.SetBranch(bNumJoin, numPhi, bNumSw[0], bTailSw[0])

	for i, nv := range numVals {
		opN := loadOp(bNumSw[i], uint32(10+i))
		ck := fn.Emit(bNumSw[i], mir.OpConstInt, 3, nv, "", 0, uint32(10+i))
		eq := fn.Emit(bNumSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(10+i), opN, ck)
		nextB := bNumDef
		if i+1 < len(numVals) {
			nextB = bNumSw[i+1]
		}
		fn.SetBranch(bNumSw[i], eq, bNumCase[i], nextB)
		rv := fn.Emit(bNumCase[i], mir.OpConstInt, 4, nv, "", 0, uint32(20+i))
		fn.SetReturn(bNumCase[i], rv, m)
	}
	rNDef := fn.Emit(bNumDef, mir.OpConstInt, 4, -2, "", 0, 29)
	fn.SetReturn(bNumDef, rNDef, m)

	// In real Go `switch op := in.Op; op { ... }`, the head block loads `in.Op`
	// ONCE into SSA `opT`, and all subsequent `case` blocks reuse `opT` directly!
	opT := loadOp(bTailSw[0], 30)
	for i, tv := range tailVals {
		ck := fn.Emit(bTailSw[i], mir.OpConstInt, 3, tv, "", 0, uint32(30+i))
		eq := fn.Emit(bTailSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(30+i), opT, ck)
		nextB := bFinalDef
		if i+1 < len(tailVals) {
			nextB = bTailSw[i+1]
		}
		fn.SetBranch(bTailSw[i], eq, bTailCase[i], nextB)
		// Case 0 consumes opT inside its body (matching `switch op := in.Op; op { case ...: use(op) }`),
		// verifying that valAlias remaps pruned absorbed-block reload ValIDs cleanly to root scrut!
		if i == 0 {
			ext := fn.Emit(bTailCase[i], mir.OpConvert, 4, 0, "", 0, uint32(40+i), opT)
			fn.SetReturn(bTailCase[i], ext, m)
		} else {
			rv := fn.Emit(bTailCase[i], mir.OpConstInt, 4, tv, "", 0, uint32(40+i))
			fn.SetReturn(bTailCase[i], rv, m)
		}
	}
	rFDef := fn.Emit(bFinalDef, mir.OpConstInt, 4, -1, "", 0, 50)
	fn.SetReturn(bFinalDef, rFDef, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.fieldReloadDispatch", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.fieldReloadDispatch" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.fieldReloadDispatch")
	}
	bb0 := &kf.Blocks[0]
	termInst := kf.Insts[bb0.InstStart+bb0.InstCount-1]
	if uint16(termInst.OpFlags&0xffff) != OpSwitch {
		t.Fatalf("FPD-015 violation: chained OpFieldAddr-reload switch did NOT fuse into single entry OpSwitch!")
	}
	if nCases := uint16(termInst.TyExtra >> 16); nCases != 8 {
		t.Fatalf("expected 8 merged switch cases covering [65..72], got %d", nCases)
	}
}

// TestFPD015_MultiPredDisjointOuterGuardHoistsDenseSwitch verifies that even
// when the `else` target (`bNumHead`) of an outer disjoint range guard
// (`if op >= 224 && op < 16777216`) has MULTIPLE predecessors (e.g. a cold
// fallthrough from inside the range-guard body), entry block bb0 STILL hoists
// the provably disjoint dense switch cluster [65..72] into a single O(1) entry
// OpSwitch ahead of the outer guard while keeping `bNumHead` intact for the
// fallthrough and for any case that reads values defined inside `bNumHead`.
func TestFPD015_MultiPredDisjointOuterGuardHoistsDenseSwitch(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 4
		{Kind: hir.TypeStruct, Size: 8, Align: 4, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 4},
		}}, // 5
		{Kind: hir.TypePointer, Elem: 5, Size: 8, Align: 8}, // 6: *Inst
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.multiPredOuterHoist", spec)
	b0 := mir.BlockID(0)
	bOutHi := fn.NewBlock("out_hi")
	bOutJoin := fn.NewBlock("out_join")
	bOutBody := fn.NewBlock("out_body")
	bOutRet := fn.NewBlock("out_ret")
	bNumHead := fn.NewBlock("num_head")
	bNumHi := fn.NewBlock("num_hi")
	bNumJoin := fn.NewBlock("num_join")
	numVals := []int64{69, 70, 71, 72}
	bNumSw := make([]mir.BlockID, len(numVals))
	bNumCase := make([]mir.BlockID, len(numVals))
	for i := range numVals {
		bNumSw[i] = fn.NewBlock("num_sw")
		bNumCase[i] = fn.NewBlock("num_case")
	}
	bNumDef := fn.NewBlock("num_def")
	tailVals := []int64{65, 66, 67, 68}
	bTailSw := make([]mir.BlockID, len(tailVals))
	bTailCase := make([]mir.BlockID, len(tailVals))
	for i := range tailVals {
		bTailSw[i] = fn.NewBlock("tail_sw")
		bTailCase[i] = fn.NewBlock("tail_case")
	}
	bFinalDef := fn.NewBlock("final_def")

	m := mir.ValueID(0)
	pInst := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)
	loadOp := func(blk mir.BlockID, line uint32) mir.ValueID {
		fa := fn.Emit(blk, mir.OpFieldAddr, 5, 0, "", 0, line, pInst)
		return fn.Emit(blk, mir.OpLoad, 3, 0, "", 0, line, fa, m)
	}

	op0 := loadOp(b0, 2)
	c224 := fn.Emit(b0, mir.OpConstInt, 3, 224, "", 0, 2)
	ge224 := fn.Emit(b0, mir.OpCmpGeq, 2, 0, "", 0, 2, op0, c224)
	fn.SetBranch(b0, ge224, bOutHi, bOutJoin)

	op0b := loadOp(bOutHi, 3)
	cMax := fn.Emit(bOutHi, mir.OpConstInt, 3, 16777216, "", 0, 3)
	ltMax := fn.Emit(bOutHi, mir.OpCmpLt, 2, 0, "", 0, 3, op0b, cMax)
	fn.SetJump(bOutHi, bOutJoin)

	outPhi := fn.Emit(bOutJoin, mir.OpPhi, 2, 0, "", 0, 4, ge224, ltMax)
	fn.SetBranch(bOutJoin, outPhi, bOutBody, bNumHead)

	// Cold range body conditionally falls through to bNumHead -> bNumHead has 2 preds!
	cSpecial := fn.Emit(bOutBody, mir.OpConstInt, 3, 0xfd000c, "", 0, 5)
	isSpec := fn.Emit(bOutBody, mir.OpCmpEq, 2, 0, "", 0, 5, op0, cSpecial)
	fn.SetBranch(bOutBody, isSpec, bOutRet, bNumHead)
	rOut := fn.Emit(bOutRet, mir.OpConstInt, 4, 999, "", 0, 6)
	fn.SetReturn(bOutRet, rOut, m)

	op1 := loadOp(bNumHead, 7)
	c69 := fn.Emit(bNumHead, mir.OpConstInt, 3, 69, "", 0, 7)
	ge69 := fn.Emit(bNumHead, mir.OpCmpGeq, 2, 0, "", 0, 7, op1, c69)
	fn.SetBranch(bNumHead, ge69, bNumHi, bNumJoin)

	op1b := loadOp(bNumHi, 8)
	c72 := fn.Emit(bNumHi, mir.OpConstInt, 3, 72, "", 0, 8)
	le72 := fn.Emit(bNumHi, mir.OpCmpLeq, 2, 0, "", 0, 8, op1b, c72)
	fn.SetJump(bNumHi, bNumJoin)

	numPhi := fn.Emit(bNumJoin, mir.OpPhi, 2, 0, "", 0, 9, ge69, le72)
	fn.SetBranch(bNumJoin, numPhi, bNumSw[0], bTailSw[0])

	for i, nv := range numVals {
		ck := fn.Emit(bNumSw[i], mir.OpConstInt, 3, nv, "", 0, uint32(10+i))
		eq := fn.Emit(bNumSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(10+i), op1, ck)
		nextB := bNumDef
		if i+1 < len(numVals) {
			nextB = bNumSw[i+1]
		}
		fn.SetBranch(bNumSw[i], eq, bNumCase[i], nextB)
		// Case 3 reads op1 (defined in bNumHead) to ensure badBlks safely routes it via bNumHead!
		if i == 3 {
			ext := fn.Emit(bNumCase[i], mir.OpConvert, 4, 0, "", 0, uint32(20+i), op1)
			fn.SetReturn(bNumCase[i], ext, m)
		} else {
			rv := fn.Emit(bNumCase[i], mir.OpConstInt, 4, nv, "", 0, uint32(20+i))
			fn.SetReturn(bNumCase[i], rv, m)
		}
	}
	rNDef := fn.Emit(bNumDef, mir.OpConstInt, 4, -2, "", 0, 29)
	fn.SetReturn(bNumDef, rNDef, m)

	opT := loadOp(bTailSw[0], 30)
	for i, tv := range tailVals {
		ck := fn.Emit(bTailSw[i], mir.OpConstInt, 3, tv, "", 0, uint32(30+i))
		eq := fn.Emit(bTailSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(30+i), opT, ck)
		nextB := bFinalDef
		if i+1 < len(tailVals) {
			nextB = bTailSw[i+1]
		}
		fn.SetBranch(bTailSw[i], eq, bTailCase[i], nextB)
		rv := fn.Emit(bTailCase[i], mir.OpConstInt, 4, tv, "", 0, uint32(40+i))
		fn.SetReturn(bTailCase[i], rv, m)
	}
	rFDef := fn.Emit(bFinalDef, mir.OpConstInt, 4, -1, "", 0, 50)
	fn.SetReturn(bFinalDef, rFDef, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.multiPredOuterHoist", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.multiPredOuterHoist" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.multiPredOuterHoist")
	}
	bb0 := &kf.Blocks[0]
	termInst := kf.Insts[bb0.InstStart+bb0.InstCount-1]
	if uint16(termInst.OpFlags&0xffff) != OpSwitch {
		t.Fatalf("FPD-015 violation: multi-pred outer disjoint range guard did NOT hoist dense [65..72] OpSwitch to bb0!")
	}
	if nCases := uint16(termInst.TyExtra >> 16); nCases != 8 {
		t.Fatalf("expected 8 hoisted switch cases covering [65..72], got %d", nCases)
	}
}

// TestFPD015_ConstantPhiBranchJumpThreading is the Formal-Discovery-First
// invariant for general constant-phi branch jump threading + empty-jump
// forwarding in backend/kova/emit_func.go:
//
// When a hot predecessor passes a constant tag/error code (e.g. err=0) through
// a forwarding block to a pure conditional branch `if err != 0 { trap } else { done(val) }`,
// the constant-tag predecessor MUST jump-thread directly to `done(val)` with ZERO
// redundant compare/branch on the hot path, while dynamic-tag predecessors still
// branch through the error check.
func TestFPD015_ConstantPhiBranchJumpThreading(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                  // 0
		{Kind: hir.TypeVoid},                     // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},  // 2
		{Kind: hir.TypeUint8, Size: 1, Align: 1}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8}, // 4
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.constPhiThread", spec)
	b0 := mir.BlockID(0)
	bBranch := fn.NewBlock("branch")
	bFast := fn.NewBlock("fast")
	bSlow := fn.NewBlock("slow")
	bDirect := fn.NewBlock("direct")
	bMid := fn.NewBlock("mid")
	bChk := fn.NewBlock("chk")
	bTrap := fn.NewBlock("trap")
	bOk := fn.NewBlock("ok")
	bDone := fn.NewBlock("done")

	m := mir.ValueID(0)
	pSel := fn.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	pX := fn.Emit(b0, mir.OpParam, 4, 1, "", 0, 1)
	cZero := fn.Emit(b0, mir.OpConstInt, 4, 0, "", 0, 1)
	isNeg := fn.Emit(b0, mir.OpCmpLt, 2, 0, "", 0, 1, pX, cZero)
	fn.SetBranch(b0, isNeg, bDirect, bBranch)

	fn.SetBranch(bBranch, pSel, bFast, bSlow)

	c1 := fn.Emit(bFast, mir.OpConstInt, 4, 1, "", 0, 2)
	v1 := fn.Emit(bFast, mir.OpAdd, 4, 0, "", 0, 2, pX, c1)
	e0 := fn.Emit(bFast, mir.OpConstInt, 3, 0, "", 0, 2)
	fn.SetJump(bFast, bMid)

	e1 := fn.Emit(bSlow, mir.OpCall, 3, 0, "pkg.getErr", 0, 3, m)
	fn.SetJump(bSlow, bMid)

	c2 := fn.Emit(bDirect, mir.OpConstInt, 4, 2, "", 0, 3)
	v2 := fn.Emit(bDirect, mir.OpAdd, 4, 0, "", 0, 3, pX, c2)
	fn.SetJump(bDirect, bDone)

	mMid := fn.Emit(bMid, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, m, e1)
	vPhi := fn.Emit(bMid, mir.OpPhi, 4, 0, "", 0, 4, v1, pX)
	ePhi := fn.Emit(bMid, mir.OpPhi, 3, 0, "", 0, 4, e0, e1)
	fn.SetJump(bMid, bChk)

	z8 := fn.Emit(bChk, mir.OpConstInt, 3, 0, "", 0, 5)
	nz := fn.Emit(bChk, mir.OpCmpNeq, 2, 0, "", 0, 5, ePhi, z8)
	fn.SetBranch(bChk, nz, bTrap, bOk)

	neg1 := fn.Emit(bTrap, mir.OpConstInt, 4, -1, "", 0, 6)
	fn.SetReturn(bTrap, neg1, mMid)

	fn.SetJump(bOk, bDone)

	mDone := fn.Emit(bDone, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 7, m, mMid)
	doneVal := fn.Emit(bDone, mir.OpPhi, 4, 0, "", 0, 7, v2, vPhi)
	c10 := fn.Emit(bDone, mir.OpConstInt, 4, 10, "", 0, 7)
	res := fn.Emit(bDone, mir.OpAdd, 4, 0, "", 0, 7, doneVal, c10)
	fn.SetReturn(bDone, res, mDone)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.constPhiThread", ParamTypes: []hir.TypeID{2, 4}, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.getErr", IsExternal: true, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.constPhiThread" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.constPhiThread")
	}

	// 1. Follow bb0 false -> bBranch true -> bFast in emitted KIR and verify it reaches OpRet with
	// ZERO OpICmp / OpBr (threaded directly past bMid & bChk to bDone!).
	bb0 := &kf.Blocks[0]
	b0Term := kf.Insts[bb0.InstStart+bb0.InstCount-1]
	if uint16(b0Term.OpFlags&0xffff) != OpBr {
		t.Fatalf("expected OpBr in bb0, got op=%d", b0Term.OpFlags&0xffff)
	}
	branchBB := int(kf.ArgPool[b0Term.Arg1+3])
	brBlk := &kf.Blocks[branchBB]
	brTerm := kf.Insts[brBlk.InstStart+brBlk.InstCount-1]
	if uint16(brTerm.OpFlags&0xffff) != OpBr {
		t.Fatalf("expected OpBr in branchBB, got op=%d", brTerm.OpFlags&0xffff)
	}
	fastBB := int(kf.ArgPool[brTerm.Arg1])
	cur := fastBB
	for steps := 0; steps < 8; steps++ {
		blk := &kf.Blocks[cur]
		for i := uint32(0); i < blk.InstCount; i++ {
			op := uint16(kf.Insts[blk.InstStart+i].OpFlags & 0xffff)
			if op == OpICmp || op == OpBr {
				t.Fatalf("FPD-015 violation: constant-err fast path still hits OpICmp/OpBr (bb%d op=%d) instead of jump-threading directly to done!", cur, op)
			}
		}
		term := kf.Insts[blk.InstStart+blk.InstCount-1]
		top := uint16(term.OpFlags & 0xffff)
		if top == OpRet {
			break
		}
		if top != OpJmp {
			t.Fatalf("unexpected terminator %d on fast path at bb%d", top, cur)
		}
		cur = int(term.TyExtra >> 16)
	}

	// 2. Verify Kova's -O2 arm64 codegen keeps <=3 conditional branches end-to-end.
	if HasReentrantLibKova("") && runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		bk := New(spec)
		defer bk.Close()
		res, cerr := bk.CompileUnit(unit, backend.Options{OptLevel: backend.OptO2, EmitObject: true})
		if cerr != nil {
			t.Fatalf("kova CompileUnit(-O2): %v", cerr)
		}
		objPath := filepath.Join(t.TempDir(), "constphi.o")
		if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
			t.Fatal(err)
		}
		out, oerr := exec.Command("otool", "-tv", objPath).CombinedOutput()
		if oerr != nil {
			t.Fatalf("otool -tv: %v", oerr)
		}
		condBr := 0
		for _, ln := range strings.Split(string(out), "\n") {
			fields := strings.Fields(ln)
			if len(fields) < 2 {
				continue
			}
			mnem := fields[1]
			if mnem == "cbz" || mnem == "cbnz" || mnem == "tbz" || mnem == "tbnz" || strings.HasPrefix(mnem, "b.") {
				condBr++
			}
		}
		if condBr > 3 {
			t.Fatalf("FPD-015 violation: expected <=3 conditional branches after Kova constant-phi jump threading, got %d:\n%s", condBr, string(out))
		}
	}
}

// TestFPD015_SwitchChainDoesNotEquateDifferentWidthLoads reproduces P1 #4:
//
//	if Load<u32>(p) == 0 ... else if Load<u8>(p) == 1 ... else if Load<u32>(p) == 2 ...
//
// Equating Load<u32>(p) and Load<u8>(p) miscompiles *p = 0x00000101.
// Neither tryEmitSwitchChain nor tryEmitRangeGuardedSwitch may fuse mismatched-width loads.
func TestFPD015_SwitchChainDoesNotEquateDifferentWidthLoads(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeUint8, Size: 1, Align: 1},            // 3
		{Kind: hir.TypeUint32, Size: 4, Align: 4},           // 4
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 5
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 6: *uint32
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.mixedWidthSwitch", spec)
	b0 := mir.BlockID(0)
	b1 := fn.NewBlock("c1")
	b2 := fn.NewBlock("c2")
	b3 := fn.NewBlock("c3")
	bCase := [4]mir.BlockID{fn.NewBlock("t0"), fn.NewBlock("t1"), fn.NewBlock("t2"), fn.NewBlock("t3")}
	bDef := fn.NewBlock("def")

	m := mir.ValueID(0)
	p := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)

	// b0: Load<u32>(p) == 0
	l0 := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 2, p, m)
	k0 := fn.Emit(b0, mir.OpConstInt, 4, 0, "", 0, 2)
	e0 := fn.Emit(b0, mir.OpCmpEq, 2, 0, "", 0, 2, l0, k0)
	fn.SetBranch(b0, e0, bCase[0], b1)

	// b1: Load<u8>(p) == 1 (DIFFERENT WIDTH!)
	l1 := fn.Emit(b1, mir.OpLoad, 3, 0, "", 0, 3, p, m)
	k1 := fn.Emit(b1, mir.OpConstInt, 3, 1, "", 0, 3)
	e1 := fn.Emit(b1, mir.OpCmpEq, 2, 0, "", 0, 3, l1, k1)
	fn.SetBranch(b1, e1, bCase[1], b2)

	// b2: Load<u32>(p) == 2
	l2 := fn.Emit(b2, mir.OpLoad, 4, 0, "", 0, 4, p, m)
	k2 := fn.Emit(b2, mir.OpConstInt, 4, 2, "", 0, 4)
	e2 := fn.Emit(b2, mir.OpCmpEq, 2, 0, "", 0, 4, l2, k2)
	fn.SetBranch(b2, e2, bCase[2], b3)

	// b3: Load<u32>(p) == 3
	l3 := fn.Emit(b3, mir.OpLoad, 4, 0, "", 0, 5, p, m)
	k3 := fn.Emit(b3, mir.OpConstInt, 4, 3, "", 0, 5)
	e3 := fn.Emit(b3, mir.OpCmpEq, 2, 0, "", 0, 5, l3, k3)
	fn.SetBranch(b3, e3, bCase[3], bDef)

	for i := 0; i < 4; i++ {
		rv := fn.Emit(bCase[i], mir.OpConstInt, 5, int64(i+10), "", 0, uint32(10+i))
		fn.SetReturn(bCase[i], rv, m)
	}
	rDef := fn.Emit(bDef, mir.OpConstInt, 5, -1, "", 0, 20)
	fn.SetReturn(bDef, rDef, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.mixedWidthSwitch", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{5}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	for _, f := range mod.Funcs {
		if f.Name == "pkg.mixedWidthSwitch" {
			bb0 := &f.Blocks[0]
			term := f.Insts[bb0.InstStart+bb0.InstCount-1]
			if uint16(term.OpFlags&0xffff) == OpSwitch {
				t.Fatalf("P1 WIDTH-ALIASING BUG: mixed-width Load<u32>/Load<u8> chain was fused into a single OpSwitch in bb0!")
			}
		}
	}
}

// TestFPD015_RangeGuardDoesNotEquateDistinctStructFieldAddrs reproduces P1 #5:
//
//	A = struct{ u32, u32 } (field 1 at offset 4)
//	B = struct{ u64, u32 } (field 1 at offset 8)
//	if Load<u32>(FieldAddr<A>(p, 1)) >= 10 && Load<u32>(FieldAddr<B>(p, 1)) <= 13 { switch ... }
//
// addrKeyOfPtr MUST NOT equate FieldAddr<A>(p, 1) with FieldAddr<B>(p, 1).
func TestFPD015_RangeGuardDoesNotEquateDistinctStructFieldAddrs(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4},    // 3
		{Kind: hir.TypeUint64, Size: 8, Align: 8},    // 4
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 5
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 6: raw base ptr
		{Kind: hir.TypeStruct, Size: 8, Align: 4, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 4},
		}}, // 7: struct A { u32, u32 } -> field 1 @ +4
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 4, Offset: 0},
			{Type: 3, Offset: 8},
		}}, // 8: struct B { u64, u32 } -> field 1 @ +8
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.distinctStructFieldGuard", spec)
	b0 := mir.BlockID(0)
	bSec := fn.NewBlock("sec")
	bJoin := fn.NewBlock("join")
	bSw := make([]mir.BlockID, 4)
	bCase := make([]mir.BlockID, 4)
	for i := 0; i < 4; i++ {
		bSw[i] = fn.NewBlock("sw")
		bCase[i] = fn.NewBlock("case")
	}
	bInDef := fn.NewBlock("indef")
	bOutDef := fn.NewBlock("outdef")

	m := mir.ValueID(0)
	p := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)

	// b0: FieldAddr<A>(p, 1) (offset +4) >= 10
	faA := fn.Emit(b0, mir.OpFieldAddr, 7, 1, "", 0, 2, p)
	vA := fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 2, faA, m)
	c10 := fn.Emit(b0, mir.OpConstInt, 3, 10, "", 0, 2)
	ge10 := fn.Emit(b0, mir.OpCmpGeq, 2, 0, "", 0, 2, vA, c10)
	fn.SetBranch(b0, ge10, bSec, bJoin)

	// bSec: FieldAddr<B>(p, 1) (offset +8, DISTINCT STRUCT!) <= 13
	faB := fn.Emit(bSec, mir.OpFieldAddr, 8, 1, "", 0, 3, p)
	vB := fn.Emit(bSec, mir.OpLoad, 3, 0, "", 0, 3, faB, m)
	c13 := fn.Emit(bSec, mir.OpConstInt, 3, 13, "", 0, 3)
	le13 := fn.Emit(bSec, mir.OpCmpLeq, 2, 0, "", 0, 3, vB, c13)
	fn.SetJump(bSec, bJoin)

	jPhi := fn.Emit(bJoin, mir.OpPhi, 2, 0, "", 0, 4, ge10, le13)
	fn.SetBranch(bJoin, jPhi, bSw[0], bOutDef)

	for i := 0; i < 4; i++ {
		fa := fn.Emit(bSw[i], mir.OpFieldAddr, 7, 1, "", 0, uint32(10+i), p)
		ld := fn.Emit(bSw[i], mir.OpLoad, 3, 0, "", 0, uint32(10+i), fa, m)
		ck := fn.Emit(bSw[i], mir.OpConstInt, 3, int64(10+i), "", 0, uint32(10+i))
		eq := fn.Emit(bSw[i], mir.OpCmpEq, 2, 0, "", 0, uint32(10+i), ld, ck)
		nxt := bInDef
		if i+1 < 4 {
			nxt = bSw[i+1]
		}
		fn.SetBranch(bSw[i], eq, bCase[i], nxt)
		rv := fn.Emit(bCase[i], mir.OpConstInt, 5, int64(100+i), "", 0, uint32(20+i))
		fn.SetReturn(bCase[i], rv, m)
	}
	rIn := fn.Emit(bInDef, mir.OpConstInt, 5, -2, "", 0, 30)
	fn.SetReturn(bInDef, rIn, m)
	rOut := fn.Emit(bOutDef, mir.OpConstInt, 5, -1, "", 0, 31)
	fn.SetReturn(bOutDef, rOut, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.distinctStructFieldGuard", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{5}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	for _, f := range mod.Funcs {
		if f.Name == "pkg.distinctStructFieldGuard" {
			bb0 := &f.Blocks[0]
			term := f.Insts[bb0.InstStart+bb0.InstCount-1]
			if uint16(term.OpFlags&0xffff) == OpSwitch {
				t.Fatalf("P1 FIELD-OFFSET BUG: distinct struct FieldAddr<A>(p,1) (+4) and FieldAddr<B>(p,1) (+8) were fused into a single OpSwitch in bb0!")
			}
		}
	}
}

// TestFPD015_RangeGuardedTermSwitchFusesToSingleOpSwitch verifies that an IR-1B
// mir.TermSwitch nested inside a Go range guard `if x >= 10 && x <= 14 { switch x { ... } }`
// fuses directly into ONE entry OpSwitch covering [10..14] with explicit hole routing.
func TestFPD015_RangeGuardedTermSwitchFusesToSingleOpSwitch(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeUint32, Size: 4, Align: 4},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	fn := mir.NewFunc("pkg.rangeGuardedTermSwitch", spec)
	b0 := mir.BlockID(0)
	bSec := fn.NewBlock("rg.sec")
	bJoin := fn.NewBlock("rg.join")
	bSw := fn.NewBlock("sw.head")
	bC10 := fn.NewBlock("c10")
	bC11 := fn.NewBlock("c11")
	bC12 := fn.NewBlock("c12")
	bC14 := fn.NewBlock("c14")
	bInDef := fn.NewBlock("in.def")
	bOutDef := fn.NewBlock("out.def")

	m := mir.ValueID(0)
	x := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	c10 := fn.Emit(b0, mir.OpConstInt, 3, 10, "", 0, 2)
	ge10 := fn.Emit(b0, mir.OpCmpGeq, 2, 0, "", 0, 2, x, c10)
	fn.SetBranch(b0, ge10, bSec, bJoin)

	c14 := fn.Emit(bSec, mir.OpConstInt, 3, 14, "", 0, 3)
	le14 := fn.Emit(bSec, mir.OpCmpLeq, 2, 0, "", 0, 3, x, c14)
	fn.SetJump(bSec, bJoin)

	jPhi := fn.Emit(bJoin, mir.OpPhi, 2, 0, "", 0, 4, ge10, le14)
	fn.SetBranch(bJoin, jPhi, bSw, bOutDef)

	// Inner IR-1B TermSwitch with hole at 13 -> bInDef.
	fn.SetSwitch(bSw, x, bInDef, []int64{10, 11, 12, 14}, []mir.BlockID{bC10, bC11, bC12, bC14})
	fn.SetReturn(bC10, fn.Emit(bC10, mir.OpConstInt, 4, 100, "", 0, 10), m)
	fn.SetReturn(bC11, fn.Emit(bC11, mir.OpConstInt, 4, 110, "", 0, 11), m)
	fn.SetReturn(bC12, fn.Emit(bC12, mir.OpConstInt, 4, 120, "", 0, 12), m)
	fn.SetReturn(bC14, fn.Emit(bC14, mir.OpConstInt, 4, 140, "", 0, 14), m)
	fn.SetReturn(bInDef, fn.Emit(bInDef, mir.OpConstInt, 4, -2, "", 0, 15), m)
	fn.SetReturn(bOutDef, fn.Emit(bOutDef, mir.OpConstInt, 4, -1, "", 0, 16), m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.rangeGuardedTermSwitch", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}
	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	for _, f := range mod.Funcs {
		if f.Name == "pkg.rangeGuardedTermSwitch" {
			bb0 := &f.Blocks[0]
			term := f.Insts[bb0.InstStart+bb0.InstCount-1]
			if uint16(term.OpFlags&0xffff) != OpSwitch {
				t.Fatalf("range-guarded IR-1B TermSwitch did NOT fuse into entry OpSwitch! term op=%d", uint16(term.OpFlags&0xffff))
			}
			if nCases := uint16(term.TyExtra >> 16); nCases != 5 {
				t.Fatalf("expected 5 switch entries covering [10..14] including hole 13->inDef, got %d", nCases)
			}
			return
		}
	}
	t.Fatal("pkg.rangeGuardedTermSwitch not found in emitted KBC")
}
