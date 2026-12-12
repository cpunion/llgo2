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
	pStr := fn.Emit(b0, mir.OpParam, 4, 0, "", 0, 1)
	// Stack local struct with a pointer field -> should become a gc_range_root.
	localBox := fn.Emit(b0, mir.OpAlloc, 5, 0, "localBox", 0, 2, m)
	m = localBox
	// FlagNoGCRoot scratch alloca -> must NOT become a gc_range_root.
	scratch := fn.Emit(b0, mir.OpAlloc, 5, 0, ".scratch", mir.FlagNoGCRoot, 3, m)
	m = scratch
	// Safepoint call while pStr is live across it!
	mCall := fn.Emit(b0, mir.OpCall, 1, 0, "pkg.mayGC", 0, 4, m)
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
				ParamTypes:    []hir.TypeID{4},
				ResultTypes:   []hir.TypeID{4},
				EHBodyBlock:   0,
				EHUnwindBlock: uint32(bUnw),
			},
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
	if !hasCallSym(lfn, "__llgo2_gc_push_kr") {
		t.Fatal("expected __llgo2_gc_push_kr call in lowered function")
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

	// Verify LowerGCShadow clears FlagNoZeroInit on ranged allocas and roots dead-after-call pointer args.
	fn2 := mir.NewFunc("pkg.gcShadowArgTest", spec)
	b0 = mir.BlockID(0)
	m = mir.ValueID(0)
	pArg := fn2.Emit(b0, mir.OpParam, 4, 0, "", 0, 1)
	// FlagNoZeroInit pointer alloca without FlagNoGCRoot -> must have FlagNoZeroInit cleared!
	slot := fn2.Emit(b0, mir.OpAlloc, 4, 0, "ptrSlot", mir.FlagNoZeroInit, 2, m)
	m = slot
	// pArg is passed to safepoint call and dead afterward -> must still be rooted in .gc.frame slots!
	m = fn2.Emit(b0, mir.OpCall, 1, 0, "pkg.sink", 0, 3, pArg, m)
	fn2.SetReturn(b0, mir.NoValue, m)
	unit2 := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.gcShadowArgTest", ParamTypes: []hir.TypeID{4}},
			{Sym: "pkg.sink", IsExternal: true, ParamTypes: []hir.TypeID{4}},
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

