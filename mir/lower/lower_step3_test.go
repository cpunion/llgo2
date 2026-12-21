package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/cabi"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestLowerCABI_CoerceIndirectByValSRetAndVerify(t *testing.T) {
	spec, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatal(err)
	}

	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeInt32, Size: 4, Align: 4},     // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 4
		{Kind: hir.TypeStruct, Size: 0, Align: 1},    // 5: empty struct{} (PassIgnore)
		{Kind: hir.TypeStruct, Size: 8, Align: 4, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 2, Offset: 4},
		}}, // 6: Pair32 (PassCoerce -> i64)
		{Kind: hir.TypeStruct, Size: 24, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 8},
			{Type: 3, Offset: 16},
		}}, // 7: Big3 (PassByVal / PassIndirect / RetSRet)
	}

	fn := mir.NewFunc("pkg.callCABI", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pEmpty := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pPair := fn.Emit(b0, mir.OpParam, 6, 1, "", 0, 2)
	pBig := fn.Emit(b0, mir.OpParam, 7, 2, "", 0, 3)

	// Call 1: PassIgnore + PassCoerce + PassByVal + RetSRet
	resBig := fn.Emit(b0, mir.OpForeignCall, 7, 0, "c_fn_sret", 0, 4, pEmpty, pPair, pBig, m)
	m = resBig
	// Call 2: PassIndirect + RetCoerce
	resPair := fn.Emit(b0, mir.OpForeignCall, 6, 0, "c_fn_coerce", 0, 5, resBig, m)
	m = resPair
	fn.SetReturn(b0, resPair, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{
				Sym:         "pkg.callCABI",
				ParamTypes:  []hir.TypeID{5, 6, 7},
				ResultTypes: []hir.TypeID{6},
			},
			{
				Sym:         "c_fn_sret",
				IsExternal:  true,
				CallConv:    cabi.CallConvC,
				ParamTypes:  []hir.TypeID{5, 6, 7},
				ResultTypes: []hir.TypeID{7},
				ABI: &cabi.Signature{
					CallConv: cabi.CallConvC,
					UsesCABI: true,
					Params: []cabi.ParamABI{
						{Kind: cabi.PassIgnore},
						{Kind: cabi.PassCoerce, CoerceRegs: []cabi.RegKind{cabi.RegI64}},
						{Kind: cabi.PassByVal, Align: 8, Size: 24},
					},
					Return: cabi.ReturnABI{Kind: cabi.RetSRet, Size: 24, Align: 8},
				},
			},
			{
				Sym:         "c_fn_coerce",
				IsExternal:  true,
				CallConv:    cabi.CallConvC,
				ParamTypes:  []hir.TypeID{7},
				ResultTypes: []hir.TypeID{6},
				ABI: &cabi.Signature{
					CallConv: cabi.CallConvC,
					UsesCABI: true,
					Params: []cabi.ParamABI{
						{Kind: cabi.PassIndirect, Size: 24, Align: 8},
					},
					Return: cabi.ReturnABI{Kind: cabi.RetCoerce, CoerceRegs: []cabi.RegKind{cabi.RegI64}},
				},
			},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerCABI(unit)
	if !low.CABILowered {
		t.Fatal("expected CABILowered=true")
	}
	// Verify original unit was not mutated.
	if unit.CABILowered || unit.Decls[1].ABI == nil {
		t.Fatal("LowerCABI mutated original unit")
	}
	// Verify decl 1 transformed: sret ptr + coerced i64 + byval ptr, void result.
	d1 := low.Decls[1]
	if d1.ABI != nil {
		t.Fatalf("expected decl 1 ABI cleared, got %+v", d1.ABI)
	}
	if d1.CSRetType != 7 {
		t.Fatalf("expected CSRetType=7, got %d", d1.CSRetType)
	}
	if len(d1.ParamTypes) != 3 || len(d1.ResultTypes) != 0 {
		t.Fatalf("unexpected decl 1 signature: params=%v results=%v", d1.ParamTypes, d1.ResultTypes)
	}
	if len(d1.CByValTypes) != 3 || d1.CByValTypes[2] != 7 {
		t.Fatalf("expected CByValTypes[2]=7, got %v", d1.CByValTypes)
	}
	// Verify decl 2 transformed: indirect ptr param, coerced i64 result.
	d2 := low.Decls[2]
	if d2.ABI != nil || d2.CSRetType != 0 {
		t.Fatalf("unexpected decl 2 ABI/CSRetType: %+v", d2)
	}
	if len(d2.ParamTypes) != 1 || low.Types[d2.ParamTypes[0]].Kind != hir.TypeUnsafePtr {
		t.Fatalf("expected indirect pointer param, got %v", d2.ParamTypes)
	}
	if len(d2.ResultTypes) != 1 || low.Types[d2.ResultTypes[0]].Kind != hir.TypeInt64 {
		t.Fatalf("expected coerced int64 result, got %v", d2.ResultTypes)
	}

	// Verify lowered MIR passes strict verification and has FlagNoGCRoot staging allocas.
	if err := mir.Verify(low.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify failed after LowerCABI: %v", err)
	}
	noGCRootAllocas := 0
	for i := range low.Funcs[0].Values {
		v := &low.Funcs[0].Values[i]
		if v.Op == mir.OpAlloc && (v.Flags&mir.FlagNoGCRoot) != 0 {
			noGCRootAllocas++
		}
	}
	if noGCRootAllocas < 4 {
		t.Fatalf("expected >=4 FlagNoGCRoot staging allocas, got %d", noGCRootAllocas)
	}

	// Idempotency check.
	if again := LowerCABI(low); again != low {
		t.Fatal("expected LowerCABI to be idempotent")
	}
}

func buildDeferTestUnit(t *testing.T, goos, goarch string) *backend.Unit {
	t.Helper()
	spec, err := target.Resolve(goos, goarch, "")
	if err != nil {
		t.Fatal(err)
	}
	wordSz := int64(spec.GoWordSize)
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                 // 0
		{Kind: hir.TypeVoid},                                    // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                 // 2
		{Kind: hir.TypeInt, Size: wordSz, Align: wordSz},        // 3
		{Kind: hir.TypeInt32, Size: 4, Align: 4},                // 4
		{Kind: hir.TypeUnsafePtr, Size: wordSz, Align: wordSz},  // 5
		{Kind: hir.TypeInterface, Size: 2 * wordSz, Align: wordSz}, // 6: any
		{Kind: hir.TypeSignature},                               // 7: func()
	}

	fn := mir.NewFunc("pkg.withDefer", spec)
	bEntry := mir.BlockID(0)
	bBody := fn.NewBlock("defer.body")
	bUnwind := fn.NewBlock("defer.unwind")
	bRet := fn.NewBlock("ret")

	m := mir.ValueID(0)
	// Block 0: OpDeferPush branches to bBody (normal) and bUnwind (unwind).
	push := fn.Emit(bEntry, mir.OpDeferPush, 1, 0, "", 0, 1, m)
	fn.SetBranch(bEntry, push, bBody, bUnwind)

	// bBody: register a dynamic defer (aux=2), trigger OpPanic, then branch to bRet.
	nilPtr := fn.Emit(bBody, mir.OpConstNil, 5, 0, "", 0, 2)
	cOne := fn.Emit(bBody, mir.OpConstInt, 3, 1, "", 0, 3)
	mBody := fn.Emit(bBody, mir.OpDeferRun, 1, 2, "", 0, 4, nilPtr, push)
	anyNil := fn.Emit(bBody, mir.OpConstNil, 6, 0, "", 0, 5)
	mBody = fn.Emit(bBody, mir.OpPanic, 1, 0, "", 0, 6, anyNil, mBody)
	fn.SetJump(bBody, bRet)

	// bUnwind: drain dynamic defers (aux=3), OpRecover (inline + regular), end unwind (aux=1), jump to bRet.
	mUnw := fn.Emit(bUnwind, mir.OpDeferRun, 1, 3, "", 0, 7, push)
	rec := fn.Emit(bUnwind, mir.OpRecover, 6, 0, "", 0, 8, mUnw)
	recInline := fn.Emit(bUnwind, mir.OpRecover, 6, 1, "", 0, 9, rec)
	_ = recInline
	mUnw = fn.Emit(bUnwind, mir.OpDeferRun, 1, 1, "", 0, 10, recInline)
	fn.SetJump(bUnwind, bRet)

	// bRet: OpDeferRun aux=0 (normal pop) + return.
	mPhi := fn.Emit(bRet, mir.OpPhi, 1, 0, "", 0, 10, mBody, mUnw)
	mRet := fn.Emit(bRet, mir.OpDeferRun, 1, 0, "", 0, 11, mPhi)
	fn.SetReturn(bRet, cOne, mRet)

	return &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{
				Sym:         "pkg.withDefer",
				ParamTypes:  nil,
				ResultTypes: []hir.TypeID{3},
			},
		},
		Funcs: []*mir.Func{fn},
	}
}

func TestLowerDefer_DwarfEHAndSJLJVerify(t *testing.T) {
	t.Run("dwarf_eh_darwin_arm64", func(t *testing.T) {
		unit := buildDeferTestUnit(t, "darwin", "arm64")
		low := LowerDefer(unit)
		if !low.DeferLowered {
			t.Fatal("expected DeferLowered=true")
		}
		fn := low.Funcs[0]
		for _, forbidden := range []mir.Op{mir.OpDeferPush, mir.OpDeferRun, mir.OpPanic, mir.OpRecover} {
			if hasOp(fn, forbidden) {
				t.Fatalf("unexpected residual op %v after LowerDefer (DWARF EH)", forbidden)
			}
		}
		if low.Decls[0].EHBodyBlock == 0 || low.Decls[0].EHUnwindBlock == 0 {
			t.Fatalf("expected EHBodyBlock & EHUnwindBlock recorded, got body=%d unwind=%d",
				low.Decls[0].EHBodyBlock, low.Decls[0].EHUnwindBlock)
		}
		for _, wantSym := range []string{"__llgo2_panic_throw", "__llgo2_recover_inline", "__llgo2_eh_end_catch", "__llgo2_eh_defer_push", "__llgo2_eh_defer_pop"} {
			if !hasCallSym(fn, wantSym) {
				t.Fatalf("expected call to %s in DWARF EH lowered MIR", wantSym)
			}
		}
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed after DWARF LowerDefer: %v", err)
		}
		if again := LowerDefer(low); again != low {
			t.Fatal("expected LowerDefer to be idempotent")
		}
	})

	t.Run("sjlj_wasip1_wasm", func(t *testing.T) {
		unit := buildDeferTestUnit(t, "wasip1", "wasm")
		low := LowerDefer(unit)
		fn := low.Funcs[0]
		for _, forbidden := range []mir.Op{mir.OpDeferPush, mir.OpDeferRun, mir.OpPanic, mir.OpRecover} {
			if hasOp(fn, forbidden) {
				t.Fatalf("unexpected residual op %v after LowerDefer (SJLJ)", forbidden)
			}
		}
		if low.Decls[0].EHUnwindBlock == 0 {
			t.Fatal("expected EHUnwindBlock recorded on SJLJ target for volatile alloca marking")
		}
		for _, wantSym := range []string{"__llgo2_panic_push", "setjmp", "__llgo2_panic_throw", "__llgo2_recover", "__llgo2_panic_pop", "__llgo2_panic_finish"} {
			if !hasCallSym(fn, wantSym) {
				t.Fatalf("expected call to %s in SJLJ lowered MIR", wantSym)
			}
		}
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed after SJLJ LowerDefer: %v", err)
		}
	})

	t.Run("sjlj_windows_amd64", func(t *testing.T) {
		unit := buildDeferTestUnit(t, "windows", "amd64")
		low := LowerDefer(unit)
		fn := low.Funcs[0]
		if !hasCallSym(fn, "__llgo2_setjmp") {
			t.Fatal("expected __llgo2_setjmp on windows/amd64")
		}
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed on windows/amd64 SJLJ: %v", err)
		}
	})
}

func TestLowerGCShadow_SSASpillsRangeRootsAndEHRestore(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 2
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeString, Size: 16, Align: 8},   // 4: string (ptr at offset 0)
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 2, Offset: 8},
		}}, // 5: struct { p unsafe.Pointer; n int64 }
	}
	typeGC := []backend.TypeGCInfo{
		{}, {}, {},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 8, Bitmap: 1},
	}

	fn := mir.NewFunc("pkg.withGC", spec)
	b0 := mir.BlockID(0)
	bUnw := fn.NewBlock("defer.unwind")
	bRet := fn.NewBlock("ret")

	m := mir.ValueID(0)
	pStr := fn.Emit(b0, mir.OpCall, 4, 0, "pkg.allocStr", 0, 1, m)
	m = pStr
	// Stack local struct with a pointer field used across pkg.mayGC -> should become a gc_range_root.
	localBox := fn.Emit(b0, mir.OpAlloc, 5, 0, "localBox", 0, 2, m)
	m = localBox
	// FlagNoGCRoot scratch alloca -> must NOT become a gc_range_root.
	scratch := fn.Emit(b0, mir.OpAlloc, 5, 0, ".scratch", mir.FlagNoGCRoot, 3, m)
	m = scratch
	// Store to localBox before safepoint and load after so it is genuinely live across pkg.mayGC.
	fPtr := fn.Emit(b0, mir.OpFieldAddr, 5, 0, "", 0, 3, localBox)
	sData := fn.Emit(b0, mir.OpFieldExtract, 3, 0, "", 0, 3, pStr)
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 3, fPtr, sData, m)
	// Safepoint call while pStr and localBox are live across it!
	mCall := fn.Emit(b0, mir.OpCall, 1, 0, "pkg.mayGC", 0, 4, m)
	_ = fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 4, fPtr, mCall)
	fn.SetJump(b0, bRet)

	// Unwind block should get *gcSlotPtr = frame restoration.
	mUnw := fn.Emit(bUnw, mir.OpCall, 1, 0, "pkg.onUnwind", 0, 5, mCall)
	fn.SetJump(bUnw, bRet)

	// Return pStr (keeps pStr live across pkg.mayGC!).
	mPhi := fn.Emit(bRet, mir.OpPhi, 1, 0, "", 0, 6, mCall, mUnw)
	fn.SetReturn(bRet, pStr, mPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{
				Sym:           "pkg.withGC",
				ResultTypes:   []hir.TypeID{4},
				EHBodyBlock:   0,
				EHUnwindBlock: uint32(bUnw),
			},
			{Sym: "pkg.allocStr", IsExternal: true, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.mayGC", IsExternal: true},
			{Sym: "pkg.onUnwind", IsExternal: true},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	if !low.GCShadowLowered {
		t.Fatal("expected GCShadowLowered=true")
	}
	if unit.GCShadowLowered {
		t.Fatal("LowerGCShadow mutated original unit")
	}
	lfn := low.Funcs[0]
	hasTlsIntrin := false
	for i := range lfn.Values {
		if lfn.Values[i].Op == mir.OpIntrinsic && lfn.Values[i].AuxSym == "llgo2.tls_ptr" {
			hasTlsIntrin = true
			break
		}
	}
	if !hasTlsIntrin {
		t.Fatal("expected inline llgo2.tls_ptr shadow push in lowered function")
	}
	if hasCallSym(lfn, "__llgo2_gc_push_kr") {
		t.Fatal("did not expect out-of-line __llgo2_gc_push_kr call after inline push upgrade")
	}
	hasFrame := false
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
			hasFrame = true
			// Expect inline { prev, nslots, nranges, [1]ptr, [1]gc_range_root } -> 5 fields
			// (localBox included, .scratch with FlagNoGCRoot excluded).
			ftd := low.Types[v.Type]
			if len(ftd.Fields) != 5 {
				t.Fatalf("expected 5 fields in .gc.frame (hdr + slots + ranges), got %d", len(ftd.Fields))
			}
			slotsArr := low.Types[ftd.Fields[3].Type]
			rangesArr := low.Types[ftd.Fields[4].Type]
			if slotsArr.Len != 1 || rangesArr.Len != 1 {
				t.Fatalf("expected 1 SSA slot and 1 range root (excluding FlagNoGCRoot), got slots=%d ranges=%d",
					slotsArr.Len, rangesArr.Len)
			}
		}
	}
	if !hasFrame {
		t.Fatal("expected .gc.frame alloca")
	}
	// Verify bUnw has a store restoring the frame pointer to *gcSlotPtr.
	unwStores := 0
	for _, vid := range lfn.Blocks[bUnw].Values {
		if lfn.Values[vid].Op == mir.OpStore {
			unwStores++
		}
	}
	if unwStores == 0 {
		t.Fatal("expected gc_frame restoration store in ehUnwindBlk")
	}
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed after LowerGCShadow: %v", err)
	}
	if again := LowerGCShadow(low); again != low {
		t.Fatal("expected LowerGCShadow to be idempotent")
	}
}

func TestWaveA_CopyWBandGCShadowNoZeroInitAndCallerRootedArgs(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                           // 0
		{Kind: hir.TypeVoid},                              // 1
		{Kind: hir.TypeInt, Size: 8, Align: 8},            // 2
		{Kind: hir.TypeUint8, Size: 1, Align: 1},          // 3
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 4: *int
		{Kind: hir.TypeSlice, Elem: 4, Size: 24, Align: 8},  // 5: []*int
		{Kind: hir.TypeSlice, Elem: 3, Size: 24, Align: 8},  // 6: []byte
	}
	fn := mir.NewFunc("pkg.copyTest", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pDst := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pSrc := fn.Emit(b0, mir.OpParam, 5, 1, "", 0, 2)
	n1 := fn.Emit(b0, mir.OpCopy, 2, 8, "", 0, 3, pDst, pSrc, m)
	m = n1
	bDst := fn.Emit(b0, mir.OpParam, 6, 2, "", 0, 4)
	bSrc := fn.Emit(b0, mir.OpParam, 6, 3, "", 0, 5)
	n2 := fn.Emit(b0, mir.OpCopy, 2, 1, "", 0, 6, bDst, bSrc, m)
	m = n2
	sum := fn.Emit(b0, mir.OpAdd, 2, 0, "", 0, 7, n1, n2)
	fn.SetReturn(b0, sum, m)

	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{{
			Sym:         "pkg.copyTest",
			ParamTypes:  []hir.TypeID{5, 5, 6, 6},
			ResultTypes: []hir.TypeID{2},
		}},
		Funcs: []*mir.Func{fn},
	}
	low := LowerOps(unit, OpsOptions{})
	if !hasCallSym(low.Funcs[0], "llgo2.wb_memmove") {
		t.Fatal("expected llgo2.wb_memmove for pointer-slice OpCopy")
	}
	if !hasCallSym(low.Funcs[0], "llgo2.memmove") {
		t.Fatal("expected llgo2.memmove for scalar-slice OpCopy")
	}
	if err := mir.Verify(low.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify failed after LowerOps copyTest: %v", err)
	}

	// Verify LowerGCShadow clears FlagNoZeroInit on live ranged allocas and roots dead-after-call pointer args.
	fn2 := mir.NewFunc("pkg.gcShadowArgTest", spec)
	b0 = mir.BlockID(0)
	m = mir.ValueID(0)
	// FlagNoZeroInit pointer alloca without FlagNoGCRoot, passed to safepoint -> must have FlagNoZeroInit cleared!
	slot := fn2.Emit(b0, mir.OpAlloc, 4, 0, "ptrSlot", mir.FlagNoZeroInit, 1, m)
	m = slot
	pLocal := fn2.Emit(b0, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 2, m)
	m = pLocal
	// pLocal is passed to safepoint call and dead afterward -> must still be rooted in .gc.frame slots!
	m = fn2.Emit(b0, mir.OpCall, 1, 0, "pkg.sink", 0, 3, pLocal, slot, m)
	fn2.SetReturn(b0, mir.NoValue, m)
	unit2 := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.gcShadowArgTest"},
			{Sym: "pkg.allocPtr", IsExternal: true, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.sink", IsExternal: true, ParamTypes: []hir.TypeID{4, 4}},
		},
		Funcs: []*mir.Func{fn2},
	}
	low2 := LowerGCShadow(unit2)
	lfn2 := low2.Funcs[0]
	foundSlot := false
	foundFrame := false
	for i := range lfn2.Values {
		v := &lfn2.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == "ptrSlot" {
			foundSlot = true
			if (v.Flags & mir.FlagNoZeroInit) != 0 {
				t.Fatal("expected FlagNoZeroInit cleared on ranged alloca ptrSlot")
			}
		}
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
			foundFrame = true
			ftd := low2.Types[v.Type]
			if len(ftd.Fields) != 5 {
				t.Fatalf("expected 5 fields (hdr + 1 arg slot + 1 range root), got %d", len(ftd.Fields))
			}
		}
	}
	if !foundSlot || !foundFrame {
		t.Fatalf("missing ptrSlot (%v) or .gc.frame (%v)", foundSlot, foundFrame)
	}
	if err := mir.Verify(lfn2); err != nil {
		t.Fatalf("mir.Verify failed after LowerGCShadow: %v", err)
	}
}

func TestLowerGCShadow_RootsCallReturnedPointersWithFlagIsMem(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeInt, Size: 8, Align: 8},              // 2
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: *int
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.callRetRoot", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	// OpCall has ProducesMem()==true, so fn.Emit automatically sets FlagIsMem on p.
	// LowerGCShadow must still recognize p as a GC pointer root live across the second call.
	p := fn.Emit(b0, mir.OpCall, 3, 0, "pkg.allocPtr", 0, 1, m)
	if (fn.Values[p].Flags & mir.FlagIsMem) == 0 {
		t.Fatalf("expected fn.Emit to set FlagIsMem on OpCall result")
	}
	m = p
	m = fn.Emit(b0, mir.OpCall, 1, 0, "pkg.mayGC", 0, 2, m)
	fn.SetReturn(b0, p, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.callRetRoot", ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.allocPtr", IsExternal: true, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.mayGC", IsExternal: true},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	lfn := low.Funcs[0]
	foundFrame := false
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
			foundFrame = true
			ftd := low.Types[v.Type]
			// Header has 3 fields (prev, count, rcount) + 1 SSA slot for p = 4 fields.
			if len(ftd.Fields) != 4 {
				t.Fatalf("expected 4 fields in .gc.frame (hdr + 1 slot for OpCall ptr), got %d", len(ftd.Fields))
			}
		}
	}
	if !foundFrame {
		t.Fatal("expected .gc.frame to root OpCall-returned pointer live across safepoint")
	}
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed after LowerGCShadow: %v", err)
	}
}

func TestLowerGCShadow_ThrowOnlyColoringScopedPushAndCoroTls(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeInt, Size: 8, Align: 8},              // 2
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: *int
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 4: bool
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 5: unsafe.Pointer
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// 1. Throw-only + NoNormalSafepoint function must emit ZERO .gc.frame!
	fnThrow := mir.NewFunc("pkg.throwOnly", spec)
	m := mir.ValueID(0)
	p0 := fnThrow.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	m = fnThrow.Emit(0, mir.OpCall, 1, 0, "__llgo2_panic_bounds", 0, 2, m)
	m = fnThrow.Emit(0, mir.OpCall, 2, 0, "pkg.pureLeaf", 0, 3, p0, m)
	fnThrow.SetReturn(0, p0, m)

	// 2. Three sequential non-overlapping live pointers -> Welsh-Powell colors to K=1 slot!
	fnColor := mir.NewFunc("pkg.color3to1", spec)
	m = mir.ValueID(0)
	a := fnColor.Emit(0, mir.OpCall, 3, 0, "pkg.allocPtr", 0, 1, m)
	m = fnColor.Emit(0, mir.OpCall, 1, 0, "pkg.sink", 0, 2, a, a)
	b := fnColor.Emit(0, mir.OpCall, 3, 0, "pkg.allocPtr", 0, 3, m)
	m = fnColor.Emit(0, mir.OpCall, 1, 0, "pkg.sink", 0, 4, b, b)
	c := fnColor.Emit(0, mir.OpCall, 3, 0, "pkg.allocPtr", 0, 5, m)
	m = fnColor.Emit(0, mir.OpCall, 1, 0, "pkg.sink", 0, 6, c, c)
	fnColor.SetReturn(0, mir.NoValue, m)

	// 3. Fast-path return vs one-shot cold safepoint -> scopedPushPop (zero entry TLS/stores)!
	fnScoped := mir.NewFunc("pkg.scopedFast", spec)
	bFast := fnScoped.NewBlock("fast")
	bSlow := fnScoped.NewBlock("slow")
	cond := fnScoped.Emit(0, mir.OpParam, 4, 0, "", 0, 1)
	fnScoped.SetBranch(0, cond, bFast, bSlow)
	fnScoped.SetReturn(bFast, mir.NoValue, 0)
	ps := fnScoped.Emit(bSlow, mir.OpCall, 3, 0, "pkg.allocPtr", 0, 2, 0)
	ms := fnScoped.Emit(bSlow, mir.OpCall, 1, 0, "pkg.sink", 0, 3, ps, ps)
	fnScoped.SetReturn(bSlow, mir.NoValue, ms)

	// 4. $coro body reuses OpParam 0 (.tls) with zero llgo2.tls_ptr intrinsic calls!
	fnCoro := mir.NewFunc("pkg.coroFn$coro", spec)
	fnCoro.IsCoro = true
	_ = fnCoro.Emit(0, mir.OpParam, 5, 0, ".tls", 0, 1)
	_ = fnCoro.Emit(0, mir.OpParam, 5, 1, ".frame", 0, 1)
	pc := fnCoro.Emit(0, mir.OpCall, 3, 0, "pkg.allocPtr", 0, 2, 0)
	mc := fnCoro.Emit(0, mir.OpCall, 1, 0, "pkg.sink", 0, 3, pc, pc)
	fnCoro.SetReturn(0, pc, mc)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.throwOnly", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.color3to1"},
			{Sym: "pkg.scopedFast", ParamTypes: []hir.TypeID{4}},
			{Sym: "pkg.coroFn$coro", IsCoro: true, ParamTypes: []hir.TypeID{5, 5}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.pureLeaf", IsExternal: true, NoNormalSafepoint: true, ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.allocPtr", IsExternal: true, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.sink", IsExternal: true, ParamTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fnThrow, fnColor, fnScoped, fnCoro},
	}

	low := LowerGCShadow(unit)
	for _, fn := range low.Funcs {
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed on %s: %v", fn.Name, err)
		}
	}

	// Assert 1: pkg.throwOnly has no .gc.frame
	for i := range low.Funcs[0].Values {
		if low.Funcs[0].Values[i].AuxSym == ".gc.frame" {
			t.Fatalf("pkg.throwOnly should not emit .gc.frame for throw-only / NoNormalSafepoint callees")
		}
	}

	// Assert 2: pkg.color3to1 colored 3 non-overlapping roots into 1 slot
	foundColorFrame := false
	for i := range low.Funcs[1].Values {
		v := &low.Funcs[1].Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
			foundColorFrame = true
			ftd := low.Types[v.Type]
			if len(ftd.Fields) != 4 {
				t.Fatalf("expected 4 fields in color3to1 .gc.frame, got %d", len(ftd.Fields))
			}
			slotsArr := low.Types[ftd.Fields[3].Type]
			if slotsArr.Len != 1 {
				t.Fatalf("expected 3 non-overlapping pointers colored into K=1 slot, got K=%d", slotsArr.Len)
			}
		}
	}
	if !foundColorFrame {
		t.Fatal("missing .gc.frame in pkg.color3to1")
	}

	// Assert 3: pkg.scopedFast has zero llgo2.tls_ptr and zero OpStore in entry block 0
	for _, vid := range low.Funcs[2].Blocks[0].Values {
		v := &low.Funcs[2].Values[vid]
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.tls_ptr" {
			t.Fatal("scopedFast should not call llgo2.tls_ptr on fast entry block")
		}
		if v.Op == mir.OpStore {
			t.Fatal("scopedFast should not emit any OpStore on fast entry block")
		}
	}

	// Assert 4: pkg.coroFn$coro reuses OpParam 0 (.tls) with zero llgo2.tls_ptr calls
	for i := range low.Funcs[3].Values {
		v := &low.Funcs[3].Values[i]
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.tls_ptr" {
			t.Fatal("coroFn$coro should reuse OpParam 0 (.tls) instead of calling llgo2.tls_ptr")
		}
	}
}

func TestLowerUnit_SmallInlineCrossPkgAndAlloca(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                // 0
		{Kind: hir.TypeVoid},                   // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8}, // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},  // 3
	}

	// Callee 1: AvailableExternally single-block helper addOne(x) = x + 1
	cal1 := mir.NewFunc("other.addOne", spec)
	px := cal1.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	c1 := cal1.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
	sum := cal1.Emit(0, mir.OpAdd, 2, 0, "", 0, 1, px, c1)
	cal1.SetReturn(0, sum, 0)

	// Callee 2: Multi-block helper with block-0 OpAlloc: absInc(x)
	cal2 := mir.NewFunc("pkg.absInc", spec)
	bPos := cal2.NewBlock("pos")
	bNeg := cal2.NewBlock("neg")
	p2 := cal2.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	tmp := cal2.Emit(0, mir.OpAlloc, 2, 0, "tmp", 0, 1, 0)
	z0 := cal2.Emit(0, mir.OpConstInt, 2, 0, "", 0, 1)
	lt := cal2.Emit(0, mir.OpCmpLt, 3, 0, "", 0, 1, p2, z0)
	cal2.SetBranch(0, lt, bNeg, bPos)
	mPos := cal2.Emit(bPos, mir.OpStore, 1, 0, "", 0, 2, tmp, p2, tmp)
	rPos := cal2.Emit(bPos, mir.OpLoad, 2, 0, "", 0, 2, tmp, mPos)
	cal2.SetReturn(bPos, rPos, mPos)
	neg := cal2.Emit(bNeg, mir.OpNeg, 2, 0, "", 0, 3, p2)
	mNeg := cal2.Emit(bNeg, mir.OpStore, 1, 0, "", 0, 3, tmp, neg, tmp)
	rNeg := cal2.Emit(bNeg, mir.OpLoad, 2, 0, "", 0, 3, tmp, mNeg)
	cal2.SetReturn(bNeg, rNeg, mNeg)

	// Caller invokes both cal1 and cal2
	caller := mir.NewFunc("pkg.mainCalc", spec)
	cp := caller.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	v1 := caller.Emit(0, mir.OpCall, 2, 0, "other.addOne", 0, 2, cp, 0)
	v2 := caller.Emit(0, mir.OpCall, 2, 0, "pkg.absInc", 0, 3, v1, v1)
	caller.SetReturn(0, v2, v2)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{Sym: "other.addOne", AvailableExternally: true, ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.absInc", ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.mainCalc", ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{cal1, cal2, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	mainFn := low.Funcs[2]
	if err := mir.Verify(mainFn); err != nil {
		t.Fatalf("mir.Verify failed after small inline: %v", err)
	}
	if hasCallSym(mainFn, "other.addOne") || hasCallSym(mainFn, "pkg.absInc") {
		t.Fatalf("expected both other.addOne and pkg.absInc to be inlined into pkg.mainCalc:\n%s", mainFn.Format())
	}
}

func TestLowerGCShadow_LazyPushFallbackNoDoublePush(t *testing.T) {
	// Regression test: when hasFastPathRet == true and K > 6 with !sinkLazyStores,
	// useLazyPush falls back to false (entry push). Ensure stale lazyPushAt entries
	// are cleared so the shadow frame is NEVER pushed a second time (which would
	// create a self-loop frame.prev == &frame).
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
	fn := mir.NewFunc("pkg.lazyFallback", spec)
	bFast := fn.NewBlock("fast")
	bSlow := fn.NewBlock("slow")
	bSlow2 := fn.NewBlock("slow2")
	bJoin := fn.NewBlock("join")
	cond := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	fn.SetBranch(0, cond, bFast, bSlow)
	fn.SetReturn(bFast, fn.Emit(bFast, mir.OpConstInt, 3, 0, "", 0, 2), 0)

	// In bSlow, produce 8 simultaneously-live GC pointers (K = 8 > 6) and a Phi in bJoin
	// (so a live root at bJoin's safepoint does not dominate via simple single def -> or
	// simply use >32 safepoints? Wait: Phi def in bJoin DOES dominate bJoin! To force
	// !sinkLazyStores, make a root live at bJoin whose def is in bSlow while bFast also
	// jumps? No, easiest: bSlow2 and bSlow merge via bJoin with a live root defined in bSlow
	// AND K=8 with a loop backedge so allDom is false OR >32 activeSPs? Actually, an OpPhi
	// in bJoin DOES dominate bJoin, whereas a loop where p0..p7 are all live across a call
	// and bSlow has 7 calls in a cycle triggers anyMayPInCycle -> useLazyPush=false!).
	ptrs := make([]mir.ValueID, 8)
	curMem := mir.ValueID(0)
	for i := 0; i < 8; i++ {
		p := fn.Emit(bSlow, mir.OpCall, 4, 0, "ext.alloc", mir.FlagIsMem, 3, curMem)
		ptrs[i] = p
		curMem = p
	}
	fn.SetJump(bSlow, bSlow2)
	// Loop bSlow2 -> bSlow2 with 1 call keeping all 8 pointers live so K=8, len(activeSPSet)>=6,
	// and bSlow2 is in a cycle -> anyMayPInCycle forces useLazyPush=false after lazyPushAt is populated!
	cLoop := fn.Emit(bSlow2, mir.OpCall, 3, 0, "ext.use8", mir.FlagIsMem, 4,
		ptrs[0], ptrs[1], ptrs[2], ptrs[3], ptrs[4], ptrs[5], ptrs[6], ptrs[7], curMem)
	zero := fn.Emit(bSlow2, mir.OpConstInt, 3, 0, "", 0, 4)
	again := fn.Emit(bSlow2, mir.OpCmpNeq, 2, 0, "", 0, 4, cLoop, zero)
	fn.SetBranch(bSlow2, again, bSlow2, bJoin)
	fn.SetReturn(bJoin, cLoop, cLoop)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{Sym: "ext.alloc", ResultTypes: []hir.TypeID{4}},
			{Sym: "ext.use8", ParamTypes: []hir.TypeID{4, 4, 4, 4, 4, 4, 4, 4}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.lazyFallback", ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	outFn := low.Funcs[0]
	if err := mir.Verify(outFn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, outFn.Format())
	}

	// Find .gc.frame alloca and count how many OpStore instructions write frameAlloca as the VALUE
	// (i.e. `*tls = &frame`, which is emitInlinePush). Must be EXACTLY 1 (at entry), never 2+!
	var frameVid mir.ValueID = mir.NoValue
	for i := range outFn.Values {
		if outFn.Values[i].Op == mir.OpAlloc && outFn.Values[i].AuxSym == ".gc.frame" {
			frameVid = mir.ValueID(i)
			break
		}
	}
	if frameVid == mir.NoValue {
		t.Fatal("expected .gc.frame alloca in pkg.lazyFallback")
	}
	pushCount := 0
	for i := range outFn.Values {
		v := &outFn.Values[i]
		if v.Op == mir.OpStore {
			args := outFn.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 && args[1] == frameVid {
				pushCount++
			}
		}
	}
	if pushCount != 1 {
		t.Fatalf("expected exactly 1 shadow frame push (*tls = &frame), got %d:\n%s", pushCount, outFn.Format())
	}
}

func TestLowerGCShadow_ParamCopyAllocSkipsFrame(t *testing.T) {
	// Unpromoted parameter copy allocas (`alloc; store(a, param0); load(a)`) and
	// transitive copies of them must be recognized as caller-rooted OpParams so
	// thin wrappers like sync.(*Mutex).Unlock emit ZERO shadow frame and ZERO TLS lookup.
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 2
	}
	fn := mir.NewFunc("pkg.unlockWrap", spec)
	a1 := fn.Emit(0, mir.OpAlloc, 2, 0, "m", 0, 1, 0)
	a2 := fn.Emit(0, mir.OpAlloc, 2, 0, "m2", 0, 1, a1)
	p0 := fn.Emit(0, mir.OpParam, 2, 0, "m", 0, 1)
	st1 := fn.Emit(0, mir.OpStore, 1, 0, "", 0, 1, a1, p0, a2)
	ld1 := fn.Emit(0, mir.OpLoad, 2, 0, "", 0, 1, a1, st1)
	st2 := fn.Emit(0, mir.OpStore, 1, 0, "", 0, 1, a2, ld1, st1)
	ld2 := fn.Emit(0, mir.OpLoad, 2, 0, "", 0, 1, a2, st2)
	c := fn.Emit(0, mir.OpCall, 1, 0, "ext.unlock", mir.FlagIsMem, 2, ld2, st2)
	fn.SetReturn(0, mir.NoValue, c)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC: []backend.TypeGCInfo{
			{},
			{},
			{PtrData: 8, Bitmap: 1},
		},
		Decls: []backend.FuncDecl{
			{Sym: "ext.unlock", ParamTypes: []hir.TypeID{2}},
			{Sym: "pkg.unlockWrap", ParamTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	outFn := low.Funcs[0]
	if err := mir.Verify(outFn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	for i := range outFn.Values {
		v := &outFn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
			t.Fatalf("expected ZERO .gc.frame for param-copy wrapper, got:\n%s", outFn.Format())
		}
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.tls_ptr" {
			t.Fatalf("expected ZERO llgo2.tls_ptr for param-copy wrapper, got:\n%s", outFn.Format())
		}
	}
}

func TestL6_SmallInlineCrossPkgStructMultiRetBitcastAndCABI(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 3
		{Kind: hir.TypeUint32, Size: 4, Align: 4}, // 4
		{Kind: hir.TypeFloat32, Size: 4, Align: 4}, // 5
		{Kind: hir.TypeStruct, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 2, Offset: 0}}}, // 6: pkgA.Box
		{Kind: hir.TypeStruct, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 2, Offset: 0}}}, // 7: pkgB.Box (distinct TypeID!)
		{Kind: hir.TypeTuple, Size: 16, Align: 8, Fields: []hir.FieldDesc{{Type: 2, Offset: 0}, {Type: 3, Offset: 8}}}, // 8: (int64, bool)
		{Kind: hir.TypeTuple}, // 9: empty tuple (MIR void call type!)
		{Kind: hir.TypePointer, Elem: 6, Size: 8, Align: 8}, // 10: *pkgA.Box
		{Kind: hir.TypePointer, Elem: 7, Size: 8, Align: 8}, // 11: *pkgB.Box
	}

	// Callee 1: cross-pkg struct-receiver multi-return leaf returning untyped OpPackTuple (Type==0).
	calMulti := mir.NewFunc("pkgB.(*Box).Get", spec)
	calMulti.ParamTypes = []hir.TypeID{11}
	calMulti.ResultTypes = []hir.TypeID{2, 3}
	pm := calMulti.Emit(0, mir.OpParam, 11, 0, "", 0, 1)
	fa := calMulti.Emit(0, mir.OpFieldAddr, 7, 0, "", 0, 1, pm)
	lv := calMulti.Emit(0, mir.OpLoad, 2, 0, "", 0, 1, fa, 0)
	ok := calMulti.Emit(0, mir.OpConstBool, 3, 1, "", 0, 1)
	pack := calMulti.Emit(0, mir.OpPackTuple, 0, 0, "", 0, 1, lv, ok) // Type==0 untyped!
	calMulti.SetReturn(0, pack, lv)

	// Callee 2: cross-pkg void helper (caller emits TypeTuple{} on OpCall!).
	calVoid := mir.NewFunc("pkgB.(*Box).Inc", spec)
	calVoid.ParamTypes = []hir.TypeID{11}
	pv := calVoid.Emit(0, mir.OpParam, 11, 0, "", 0, 1)
	fva := calVoid.Emit(0, mir.OpFieldAddr, 7, 0, "", 0, 1, pv)
	oldv := calVoid.Emit(0, mir.OpLoad, 2, 0, "", 0, 1, fva, 0)
	one := calVoid.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
	nv := calVoid.Emit(0, mir.OpAdd, 2, 0, "", 0, 1, oldv, one)
	st := calVoid.Emit(0, mir.OpStore, 1, 0, "", 0, 1, fva, nv, oldv)
	calVoid.SetReturn(0, mir.NoValue, st)

	// Callee 3: cold *Slow helper -> MUST NOT be inlined!
	calSlow := mir.NewFunc("pkgB.(*Box).lockSlow", spec)
	calSlow.ParamTypes = []hir.TypeID{11}
	_ = calSlow.Emit(0, mir.OpParam, 11, 0, "", 0, 1)
	calSlow.SetReturn(0, mir.NoValue, 0)

	// Caller invokes calMulti, calVoid (empty tuple type 9), math.Float32frombits, and calSlow.
	caller := mir.NewFunc("pkgA.useBox", spec)
	caller.ParamTypes = []hir.TypeID{10, 4}
	caller.ResultTypes = []hir.TypeID{5}
	cp := caller.Emit(0, mir.OpParam, 10, 0, "", 0, 1)
	cu := caller.Emit(0, mir.OpParam, 4, 1, "", 0, 1)
	cVoid := caller.Emit(0, mir.OpCall, 9, 0, "pkgB.(*Box).Inc", mir.FlagIsMem, 2, cp, 0)
	cGet := caller.Emit(0, mir.OpCall, 8, 0, "pkgB.(*Box).Get", mir.FlagIsMem, 3, cp, cVoid)
	_ = caller.Emit(0, mir.OpExtractTuple, 2, 0, "", 0, 3, cGet)
	cSlow := caller.Emit(0, mir.OpCall, 9, 0, "pkgB.(*Box).lockSlow", mir.FlagIsMem, 4, cp, cGet)
	cF32 := caller.Emit(0, mir.OpCall, 5, 0, "math.Float32frombits", mir.FlagIsMem, 5, cu, cSlow)
	caller.SetReturn(0, cF32, cF32)

	decls := []backend.FuncDecl{
		{Sym: "pkgB.(*Box).Get", AvailableExternally: true, ParamTypes: []hir.TypeID{11}, ResultTypes: []hir.TypeID{2, 3}},
		{Sym: "pkgB.(*Box).Inc", AvailableExternally: true, ParamTypes: []hir.TypeID{11}},
		{Sym: "pkgB.(*Box).lockSlow", AvailableExternally: true, ParamTypes: []hir.TypeID{11}},
		{Sym: "math.Float32frombits", IsExternal: true, ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{5}},
		{Sym: "pkgA.useBox", ParamTypes: []hir.TypeID{10, 4}, ResultTypes: []hir.TypeID{5}},
	}
	// Classify with PolicyUnifiedCABI (Sets ABI.UsesCABI=true on CallConvGo!) — must NOT block inlining!
	for i := range decls {
		backend.ClassifyFuncDecl(spec, types, &decls[i])
	}

	unit := &backend.Unit{
		PkgPath: "pkgA",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls:   decls,
		Funcs:   []*mir.Func{calMulti, calVoid, calSlow, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
	})
	outCaller := low.Funcs[3]
	if err := mir.Verify(outCaller); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, outCaller.Format())
	}
	if hasCallSym(outCaller, "pkgB.(*Box).Get") {
		t.Fatalf("expected cross-pkg struct multi-return Get to be inlined:\n%s", outCaller.Format())
	}
	if hasCallSym(outCaller, "pkgB.(*Box).Inc") {
		t.Fatalf("expected cross-pkg void Inc (TypeTuple{}) to be inlined:\n%s", outCaller.Format())
	}
	if hasCallSym(outCaller, "math.Float32frombits") {
		t.Fatalf("expected math.Float32frombits to lower to llgo2.bitcast:\n%s", outCaller.Format())
	}
	if !hasCallSym(outCaller, "pkgB.(*Box).lockSlow") {
		t.Fatalf("expected cold lockSlow NOT to be inlined:\n%s", outCaller.Format())
	}
	sawBitcast := false
	sawTypedPack := false
	for i := range outCaller.Values {
		v := &outCaller.Values[i]
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.bitcast" {
			sawBitcast = true
		}
		if v.Op == mir.OpPackTuple {
			if v.Type != 8 {
				t.Fatalf("expected inlined multi-return OpPackTuple to be stamped with caller TypeTuple(8), got %d", v.Type)
			}
			sawTypedPack = true
		}
	}
	if !sawBitcast {
		t.Fatalf("expected llgo2.bitcast intrinsic in lowered caller:\n%s", outCaller.Format())
	}
	if !sawTypedPack {
		t.Fatalf("expected stamped OpPackTuple in lowered caller:\n%s", outCaller.Format())
	}
}

func TestL7_DominatorNilCheckEliminationAndInlinedChain(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 4
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{{Type: 2, Offset: 0}, {Type: 2, Offset: 8}}}, // 5
		{Kind: hir.TypePointer, Elem: 5, Size: 8, Align: 8}, // 6: *S
	}

	fn := mir.NewFunc("pkg.nilChecks", spec)
	bNonNil := fn.NewBlock("nonnil")
	bMaybeNil := fn.NewBlock("maybenil")
	bJoin := fn.NewBlock("join")

	p := fn.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
	g := fn.Emit(0, mir.OpGlobalAddr, 4, 0, "pkg.g", 0, 1)
	// Redundant 1: OpGlobalAddr is always non-nil.
	fn.Emit(0, mir.OpNilCheck, 0, 0, "", 0, 1, g)
	loc := fn.Emit(0, mir.OpAlloc, 5, 0, "loc", 0, 1, 0)
	// Redundant 2: OpFieldAddr of OpAlloc is always non-nil.
	lf1 := fn.Emit(0, mir.OpFieldAddr, 5, 1, "", 0, 1, loc)
	fn.Emit(0, mir.OpNilCheck, 0, 0, "", 0, 1, lf1)

	nilC := fn.Emit(0, mir.OpConstNil, 6, 0, "", 0, 2)
	isNN := fn.Emit(0, mir.OpCmpNeq, 3, 0, "", 0, 2, p, nilC)
	fn.SetBranch(0, isNN, bNonNil, bMaybeNil)

	// bNonNil: p != nil on true edge -> BOTH OpNilCheck(p) and OpNilCheck(&p.f1) MUST be elided!
	fn.Emit(bNonNil, mir.OpNilCheck, 0, 0, "", 0, 3, p)
	pf1 := fn.Emit(bNonNil, mir.OpFieldAddr, 5, 1, "", 0, 3, p)
	fn.Emit(bNonNil, mir.OpNilCheck, 0, 0, "", 0, 3, pf1)
	v1 := fn.Emit(bNonNil, mir.OpLoad, 2, 0, "", 0, 3, pf1, loc)
	fn.SetJump(bNonNil, bJoin)

	// bMaybeNil: p IS nil on false edge -> first OpNilCheck(p) MUST BE KEPT; second OpNilCheck(p) MUST be elided!
	fn.Emit(bMaybeNil, mir.OpNilCheck, 0, 0, "", 0, 4, p)
	fn.Emit(bMaybeNil, mir.OpNilCheck, 0, 0, "", 0, 4, p)
	v2 := fn.Emit(bMaybeNil, mir.OpConstInt, 2, 0, "", 0, 4)
	fn.SetJump(bMaybeNil, bJoin)

	res := fn.Emit(bJoin, mir.OpPhi, 2, 0, "", 0, 5, v1, v2)
	fn.SetReturn(bJoin, res, loc)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Globals: []backend.GlobalDecl{{Sym: "pkg.g", Type: 2}},
		Decls:   []backend.FuncDecl{{Sym: "pkg.nilChecks", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{2}}},
		Funcs:   []*mir.Func{fn},
	}

	low := LowerOps(unit, OpsOptions{OptLevel: backend.OptO3})
	outFn := low.Funcs[0]
	if err := mir.Verify(outFn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	nilPanics := 0
	for i := range outFn.Values {
		v := &outFn.Values[i]
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && v.AuxSym == "__llgo2_panic_nil" {
			nilPanics++
		}
	}
	if nilPanics != 1 {
		t.Fatalf("expected exactly 1 surviving __llgo2_panic_nil (6 checks -> 5 elided), got %d:\n%s", nilPanics, outFn.Format())
	}
}

func TestL7_GCShadowMultiColdScopedPushHoistedB0RangeAndImmutableArg(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeString, Size: 16, Align: 8},   // 4
		{Kind: hir.TypeInterface, Size: 16, Align: 8}, // 5: error
	}
	typeGC := []backend.TypeGCInfo{
		{},
		{},
		{},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 16, Bitmap: 3},
	}

	// Func 1: 2 sequential cold safepoints + block-0 late OpAlloc range root (emitted AFTER OpCmpEq in b0!).
	// Verifies: block-0 range hoisting eliminates lateRangeIdx, multi-cold-SP acyclic scopedPushPop
	// eliminates block-0 sentinel store & .gc.tls.lazy, and cold sites call __llgo2_gc_push_nz_r1!
	fn1 := mir.NewFunc("pkg.multiCold", spec)
	bCold1 := fn1.NewBlock("cold1")
	bMid := fn1.NewBlock("mid")
	bCold2 := fn1.NewBlock("cold2")
	bRet := fn1.NewBlock("ret")

	c1 := fn1.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	c2 := fn1.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
	// Put a non-alloc instruction BEFORE the block-0 OpAlloc (simulating mir/builder.go!).
	notC1 := fn1.Emit(0, mir.OpNot, 2, 0, "", 0, 1, c1)
	lateErrSlot := fn1.Emit(0, mir.OpAlloc, 5, 0, "err", 0, 1, 0)
	fn1.SetBranch(0, notC1, bMid, bCold1)

	// bCold1: calls cold1(), stores result into lateErrSlot -> jumps to bMid.
	e1 := fn1.Emit(bCold1, mir.OpCall, 5, 0, "ext.cold1", mir.FlagIsMem, 2, lateErrSlot)
	st1 := fn1.Emit(bCold1, mir.OpStore, 1, 0, "", 0, 2, lateErrSlot, e1, e1)
	fn1.SetJump(bCold1, bMid)

	mMid := fn1.Emit(bMid, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 3, lateErrSlot, st1)
	fn1.SetBranch(bMid, c2, bCold2, bRet)

	// bCold2: calls cold2() while lateErrSlot is live -> jumps to bRet.
	m2 := fn1.Emit(bCold2, mir.OpCall, 1, 0, "ext.cold2", mir.FlagIsMem, 4, mMid)
	fn1.SetJump(bCold2, bRet)

	mRet := fn1.Emit(bRet, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 5, mMid, m2)
	ldErr := fn1.Emit(bRet, mir.OpLoad, 5, 0, "", 0, 5, lateErrSlot, mRet)
	fn1.SetReturn(bRet, ldErr, ldErr)

	// Func 2: $iface wrapper loading from immutable boxed arg0 + OpSelect of 2 constant strings across a safepoint.
	// Verifies ZERO .gc.frame is needed!
	fn2 := mir.NewFunc("pkg.T.Method$iface", spec)
	pBox := fn2.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	pFlag := fn2.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
	ldFromBox := fn2.Emit(0, mir.OpLoad, 3, 0, "", 0, 1, pBox, 0)
	sA := fn2.Emit(0, mir.OpConstString, 4, 0, "a", 0, 1)
	sB := fn2.Emit(0, mir.OpConstString, 4, 0, "b", 0, 1)
	sel := fn2.Emit(0, mir.OpSelect, 4, 0, "", 0, 1, pFlag, sA, sB)
	mCall := fn2.Emit(0, mir.OpCall, 1, 0, "ext.cold2", mir.FlagIsMem, 2, ldFromBox, sel, 0)
	fn2.SetReturn(0, sel, mCall)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.multiCold", ParamTypes: []hir.TypeID{2, 2}, ResultTypes: []hir.TypeID{5}},
			{Sym: "pkg.T.Method$iface", ParamTypes: []hir.TypeID{3, 2}, ResultTypes: []hir.TypeID{4}},
			{Sym: "ext.cold1", IsExternal: true, ResultTypes: []hir.TypeID{5}},
			{Sym: "ext.cold2", IsExternal: true},
		},
		Funcs: []*mir.Func{fn1, fn2},
	}

	low := LowerGCShadow(unit)
	out1 := low.Funcs[0]
	if err := mir.Verify(out1); err != nil {
		t.Fatalf("mir.Verify(multiCold) failed: %v\n%s", err, out1.Format())
	}
	// Block 0 of multiCold must have ZERO OpStore, ZERO llgo2.tls_ptr, and ZERO .gc.tls.lazy!
	for _, vid := range out1.Blocks[0].Values {
		v := &out1.Values[vid]
		if v.Op == mir.OpStore {
			t.Fatalf("expected ZERO OpStore in fast entry block 0 of multiCold, got:\n%s", out1.Format())
		}
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.tls_ptr" {
			t.Fatalf("expected ZERO llgo2.tls_ptr in fast entry block 0 of multiCold, got:\n%s", out1.Format())
		}
		if v.Op == mir.OpAlloc && v.AuxSym == ".gc.tls.lazy" {
			t.Fatalf("expected ZERO .gc.tls.lazy alloca under all-scoped multi-cold push:\n%s", out1.Format())
		}
	}
	if !hasCallSym(out1, "__llgo2_gc_push_nz_r1") {
		t.Fatalf("expected cold scoped push in multiCold to call __llgo2_gc_push_nz_r1:\n%s", out1.Format())
	}

	out2 := low.Funcs[1]
	if err := mir.Verify(out2); err != nil {
		t.Fatalf("mir.Verify($iface) failed: %v\n%s", err, out2.Format())
	}
	for i := range out2.Values {
		if out2.Values[i].Op == mir.OpAlloc && out2.Values[i].AuxSym == ".gc.frame" {
			t.Fatalf("expected ZERO .gc.frame for immutable $iface arg + const-string OpSelect:\n%s", out2.Format())
		}
	}
}

func TestL9_LittleEndianBinaryAndMultiAllocLeafInline(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                           // 0
		{Kind: hir.TypeVoid},                              // 1
		{Kind: hir.TypeUint8, Size: 1, Align: 1},          // 2
		{Kind: hir.TypeUint64, Size: 8, Align: 8},         // 3
		{Kind: hir.TypeUintptr, Size: 8, Align: 8},        // 4
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},      // 5
		{Kind: hir.TypeSlice, Elem: 2, Size: 24, Align: 8}, // 6: []byte
		{Kind: hir.TypeStruct, Size: 0, Align: 1},         // 7: littleEndian (0-size)
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Pure 0-call 3-param leaf with 4 small entry allocas (mirrors (*groupReference).key).
	callee := mir.NewFunc("pkg.keyLeaf", spec)
	cp0 := callee.Emit(0, mir.OpParam, 5, 0, "", 0, 1)
	cp1 := callee.Emit(0, mir.OpParam, 4, 1, "", 0, 1)
	cp2 := callee.Emit(0, mir.OpParam, 4, 2, "", 0, 1)
	ca0 := callee.Emit(0, mir.OpAlloc, 5, 0, "p", 0, 1, 0)
	ca1 := callee.Emit(0, mir.OpAlloc, 4, 0, "off", 0, 1, ca0)
	ca2 := callee.Emit(0, mir.OpAlloc, 4, 0, "stride", 0, 1, ca1)
	ca3 := callee.Emit(0, mir.OpAlloc, 4, 0, "res", 0, 1, ca2)
	s0 := callee.Emit(0, mir.OpStore, 1, 0, "", mir.FlagIsMem, 1, ca0, cp0, ca3)
	s1 := callee.Emit(0, mir.OpStore, 1, 0, "", mir.FlagIsMem, 1, ca1, cp1, s0)
	s2 := callee.Emit(0, mir.OpStore, 1, 0, "", mir.FlagIsMem, 1, ca2, cp2, s1)
	l0 := callee.Emit(0, mir.OpLoad, 5, 0, "", 0, 1, ca0, s2)
	l1 := callee.Emit(0, mir.OpLoad, 4, 0, "", 0, 1, ca1, s2)
	l2 := callee.Emit(0, mir.OpLoad, 4, 0, "", 0, 1, ca2, s2)
	sum := callee.Emit(0, mir.OpAdd, 4, 0, "", 0, 1, l1, l2)
	s3 := callee.Emit(0, mir.OpStore, 1, 0, "", mir.FlagIsMem, 1, ca3, sum, s2)
	l3 := callee.Emit(0, mir.OpLoad, 4, 0, "", 0, 1, ca3, s3)
	u0 := callee.Emit(0, mir.OpConvert, 4, 0, "", 0, 1, l0)
	u1 := callee.Emit(0, mir.OpAdd, 4, 0, "", 0, 1, u0, l3)
	outP := callee.Emit(0, mir.OpConvert, 5, 0, "", 0, 1, u1)
	callee.SetReturn(0, outP, s3)

	// Caller calls both encoding/binary.littleEndian.Uint64 + PutUint64 AND pkg.keyLeaf.
	caller := mir.NewFunc("pkg.caller", spec)
	bArg := caller.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
	pArg := caller.Emit(0, mir.OpParam, 5, 1, "", 0, 1)
	recv := caller.Emit(0, mir.OpConstNil, 7, 0, "", 0, 1)
	u64 := caller.Emit(0, mir.OpCall, 3, 0, "encoding/binary.littleEndian.Uint64", mir.FlagIsMem, 2, recv, bArg, 0)
	c1 := caller.Emit(0, mir.OpConstInt, 3, 1, "", 0, 2)
	u64p1 := caller.Emit(0, mir.OpAdd, 3, 0, "", 0, 2, u64, c1)
	putM := caller.Emit(0, mir.OpCall, 1, 0, "encoding/binary.littleEndian.PutUint64", mir.FlagIsMem, 3, recv, bArg, u64p1, u64)
	offC := caller.Emit(0, mir.OpConstInt, 4, 8, "", 0, 4)
	strC := caller.Emit(0, mir.OpConstInt, 4, 16, "", 0, 4)
	kp := caller.Emit(0, mir.OpCall, 5, 0, "pkg.keyLeaf", mir.FlagIsMem, 4, pArg, offC, strC, putM)
	_ = kp
	caller.SetReturn(0, u64p1, kp)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.keyLeaf", ParamTypes: []hir.TypeID{5, 4, 4}, ResultTypes: []hir.TypeID{5}},
			{Sym: "pkg.caller", ParamTypes: []hir.TypeID{6, 5}, ResultTypes: []hir.TypeID{3}},
			{Sym: "encoding/binary.littleEndian.Uint64", IsExternal: true, ParamTypes: []hir.TypeID{7, 6}, ResultTypes: []hir.TypeID{3}},
			{Sym: "encoding/binary.littleEndian.PutUint64", IsExternal: true, ParamTypes: []hir.TypeID{7, 6, 3}},
		},
		Funcs: []*mir.Func{callee, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		RTTI:              Options{DisableRel32: true, OptLevel: backend.OptO2},
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
	})
	outCaller := low.Funcs[1]
	if err := mir.Verify(outCaller); err != nil {
		t.Fatalf("mir.Verify(caller) failed: %v\n%s", err, outCaller.Format())
	}
	for i := range outCaller.Values {
		v := &outCaller.Values[i]
		if v.Op == mir.OpCall {
			if v.AuxSym == "encoding/binary.littleEndian.Uint64" ||
				v.AuxSym == "encoding/binary.littleEndian.PutUint64" ||
				v.AuxSym == "pkg.keyLeaf" {
				t.Fatalf("expected %s to be lowered/inlined, but call remained:\n%s", v.AuxSym, outCaller.Format())
			}
		}
	}
	if !hasCallSym(outCaller, "__llgo2_panic_bounds") {
		t.Fatalf("expected lowered littleEndian Uint64/PutUint64 to retain bounds check:\n%s", outCaller.Format())
	}
}

func TestLowerGCShadow_MultiLazySiteUsesCompactPushHelper(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
	}
	typeGC := []backend.TypeGCInfo{{}, {}, {}, {}, {PtrData: 8, Bitmap: 1}}

	// Function with a call-free fast path and 2 cold branches that each hold a live
	// pointer root across a safepoint call (multiLazySites == true, K=1, R=0).
	// Must emit compact preserve_all __llgo2_gc_push1/nz instead of duplicating
	// inline llgo2.tls_ptr push sequences at every cold site.
	fn := mir.NewFunc("pkg.multiLazyCompact", spec)
	b0 := mir.BlockID(0)
	bFast := fn.NewBlock("fast")
	bSlowA := fn.NewBlock("slowA")
	bSlowB := fn.NewBlock("slowB")
	bJoin := fn.NewBlock("join")

	c0 := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	pArg := fn.Emit(b0, mir.OpParam, 4, 2, "", 0, 1)
	fn.SetBranch(b0, c0, bFast, bSlowA)

	zFast := fn.Emit(bFast, mir.OpConstInt, 2, 0, "", 0, 2)
	fn.SetReturn(bFast, zFast, 0)

	// slowA allocates a GC pointer, branches to slowB or calls directly, keeping it live across calls.
	pa := fn.Emit(bSlowA, mir.OpCall, 4, 0, "ext.alloc", mir.FlagIsMem, 3, pArg, 0)
	ca := fn.Emit(bSlowA, mir.OpCall, 2, 0, "ext.use", mir.FlagIsMem, 4, pa, pa)
	fn.SetBranch(bSlowA, c1, bSlowB, bJoin)

	cb := fn.Emit(bSlowB, mir.OpCall, 2, 0, "ext.use", mir.FlagIsMem, 5, pa, ca)
	fn.SetJump(bSlowB, bJoin)

	mPhi := fn.Emit(bJoin, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 6, ca, cb)
	vPhi := fn.Emit(bJoin, mir.OpPhi, 2, 0, "", 0, 6, ca, cb)
	fn.SetReturn(bJoin, vPhi, mPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.multiLazyCompact", ParamTypes: []hir.TypeID{3, 3, 4}, ResultTypes: []hir.TypeID{2}},
			{Sym: "ext.alloc", IsExternal: true, ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{4}},
			{Sym: "ext.use", IsExternal: true, ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:            OpsOptions{OptLevel: backend.OptO2},
		EnableGCShadow: true,
	})
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	hasCompactPush := hasCallSym(out, "__llgo2_gc_push1") ||
		hasCallSym(out, "__llgo2_gc_push_nz") ||
		hasCallSym(out, "__llgo2_gc_push_kr")
	if !hasCompactPush {
		t.Fatalf("expected compact preserve_all __llgo2_gc_push* call in multi-lazy function:\n%s", out.Format())
	}
	for i := range out.Values {
		if out.Values[i].Op == mir.OpIntrinsic && out.Values[i].AuxSym == "llgo2.tls_ptr" {
			t.Fatalf("unexpected inline llgo2.tls_ptr when compact __llgo2_gc_push* helper applies:\n%s", out.Format())
		}
	}
}

func TestSmallInline_SkipsHeavyClearAndWriteBarrierCleanup(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	// Type 4: []unsafe.Pointer slice, Type 5: *[]unsafe.Pointer
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeSlice, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true, Elem: 3},
		{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: 4},
	}
	typeGC := []backend.TypeGCInfo{
		{}, {}, {},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 8, Bitmap: 1},
	}

	// Callee performs OpClear (lowers to loop + wb_range) and should NOT be
	// misclassified as a 0-call leaf helper for aggressive inlining.
	cleanup := mir.NewFunc("pkg.failCleanup", spec)
	sp := cleanup.Emit(0, mir.OpParam, 4, 0, "", 0, 1)
	p := cleanup.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
	m := cleanup.Emit(0, mir.OpClear, 1, 0, "", mir.FlagIsMem, 2, sp, 0)
	m = cleanup.Emit(0, mir.OpClear, 1, 0, "", mir.FlagIsMem, 2, sp, m)
	for k := 0; k < 6; k++ {
		m = cleanup.Emit(0, mir.OpWriteBarrier, 1, 0, "", mir.FlagIsMem, 3, p, p, m)
	}
	rc := cleanup.Emit(0, mir.OpConstInt, 2, 3, "", 0, 4)
	cleanup.SetReturn(0, rc, m)

	caller := mir.NewFunc("pkg.hotLoopCaller", spec)
	cp0 := caller.Emit(0, mir.OpParam, 4, 0, "", 0, 1)
	cp1 := caller.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
	res := caller.Emit(0, mir.OpCall, 2, 0, "pkg.failCleanup", mir.FlagIsMem, 2, cp0, cp1, 0)
	caller.SetReturn(0, res, res)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.failCleanup", ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.hotLoopCaller", ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{cleanup, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
	})
	outCaller := low.Funcs[1]
	if !hasCallSym(outCaller, "pkg.failCleanup") {
		t.Fatalf("expected OpClear+multi-WB cleanup helper to remain out-of-line:\n%s", outCaller.Format())
	}
}


