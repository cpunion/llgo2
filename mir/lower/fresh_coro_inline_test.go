package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestFreshEntryCoroFastPathInline(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeInt32, Size: 4, Align: 4},     // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 4
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 5
		{Kind: hir.TypeStruct, Size: 24, Align: 8, Fields: []hir.FieldDesc{
			{Type: 5, Offset: 0},  // child
			{Type: 5, Offset: 8},  // resume
			{Type: 3, Offset: 16}, // state
			{Type: 3, Offset: 20}, // flags
		}}, // 6: coro frame
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 6}, // 7: *Frame
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[7] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Build a resumable callee `pkg.fastWrite$coro(tls, frame, x int64) int64`:
	//   b0: dead .coro.ret_t4 alloca; if frame != nil goto dispatch else goto fresh
	//   fresh: if x < 48 goto fastRet else goto slowCall
	//   fastRet: return x + 1
	//   slowCall: r := pkg.flush$coro(tls, nil, x); susp := get_susp(); if susp != nil goto suspBlk else goto afterSlow
	//   afterSlow: m := phi(r [slowCall], resumeRet [loadRet]); return m
	//   suspBlk: goto saveCommon
	//   saveCommon: if frame == nil goto allocCommon else goto saveBody
	//   allocCommon: f := alloc_frame(..., pkg.fastWrite$resume); goto saveBody
	//   saveBody: fPtr := phi(frame [saveCommon], f [allocCommon]); store child+state; set_susp_wb; return 0
	//   dispatch: resume_child -> scrub -> loadRet -> afterSlow (100% dead on fresh entry!)
	cal := mir.NewFunc("pkg.fastWrite$coro", spec)
	cal.IsCoro = true
	cTls := cal.Emit(0, mir.OpParam, 5, 0, ".tls", 0, 1)
	cFrame := cal.Emit(0, mir.OpParam, 7, 1, ".frame", 0, 1)
	cX := cal.Emit(0, mir.OpParam, 4, 2, "x", 0, 1)
	deadRetSlot := cal.Emit(0, mir.OpAlloc, 4, 0, ".coro.ret_t4", 0, 1, 0)
	cNilF := cal.Emit(0, mir.OpConstNil, 7, 0, "", 0, 1)
	cIsRes := cal.Emit(0, mir.OpCmpNeq, 2, 0, "", 0, 1, cFrame, cNilF)

	bDisp := cal.NewBlock("coro.dispatch")
	bLoadRet := cal.NewBlock("coro.loadret.1")
	bFresh := cal.NewBlock("coro.entry")
	bFastRet := cal.NewBlock("coro.fastret")
	bSlow := cal.NewBlock("coro.slow")
	bAfter := cal.NewBlock("coro.after.1")
	bSusp := cal.NewBlock("coro.susp.1")
	bSaveCommon := cal.NewBlock("coro.save.common")
	bAllocCommon := cal.NewBlock("coro.alloc.common")
	bSaveBody := cal.NewBlock("coro.save.body")

	cal.SetBranch(0, cIsRes, bDisp, bFresh)

	// Dead resume path referencing deadRetSlot + __llgo2_coro_resume_child + __llgo2_coro_scrub
	dChildPtr := cal.Emit(bDisp, mir.OpFieldAddr, 6, 0, "", 0, 1, cFrame)
	dChild := cal.Emit(bDisp, mir.OpLoad, 5, 0, "", 0, 1, dChildPtr, deadRetSlot)
	dSt := cal.Emit(bDisp, mir.OpForeignCall, 3, 0, "__llgo2_coro_resume_child", mir.FlagNonBlocking, 1, dChild, deadRetSlot, deadRetSlot)
	dScrub := cal.Emit(bDisp, mir.OpForeignCall, 0, 0, "__llgo2_coro_scrub", mir.FlagNonBlocking, 1, cFrame, cal.Emit(bDisp, mir.OpConstInt, 4, 8, "", 0, 1), dSt)
	cal.SetJump(bDisp, bLoadRet)
	dResVal := cal.Emit(bLoadRet, mir.OpLoad, 4, 0, "", 0, 1, deadRetSlot, dScrub)
	cal.SetJump(bLoadRet, bAfter)

	// Fresh fast path: x < 48 -> return x + 1
	c48 := cal.Emit(bFresh, mir.OpConstInt, 4, 48, "", 0, 2)
	cLt := cal.Emit(bFresh, mir.OpCmpLt, 2, 0, "", 0, 2, cX, c48)
	cal.SetBranch(bFresh, cLt, bFastRet, bSlow)

	cOne := cal.Emit(bFastRet, mir.OpConstInt, 4, 1, "", 0, 2)
	cFastVal := cal.Emit(bFastRet, mir.OpAdd, 4, 0, "", 0, 2, cX, cOne)
	cal.SetReturn(bFastRet, cFastVal, deadRetSlot)

	// Slow path: call pkg.flush$coro(tls, nil, x)
	cNilP := cal.Emit(bSlow, mir.OpConstNil, 5, 0, "", 0, 3)
	cSlowRes := cal.Emit(bSlow, mir.OpCall, 4, 0, "pkg.flush$coro", 0, 3, cTls, cNilP, cX, deadRetSlot)
	cSuspPtr := cal.Emit(bSlow, mir.OpForeignCall, 5, 0, "__llgo2_coro_get_susp", mir.FlagNonBlocking, 3, cSlowRes)
	cIsSusp := cal.Emit(bSlow, mir.OpCmpNeq, 2, 0, "", 0, 3, cSuspPtr, cNilP)
	cal.SetBranch(bSlow, cIsSusp, bSusp, bAfter)

	// afterSlow joins bLoadRet (pred 0) and bSlow (pred 1) in exact emission order!
	cMerged := cal.Emit(bAfter, mir.OpPhi, 4, 0, "", 0, 4, dResVal, cSlowRes)
	cal.SetReturn(bAfter, cMerged, deadRetSlot)

	// Cold suspend save: susp -> saveCommon -> (frame == nil ? allocCommon : saveBody) -> saveBody
	cState1 := cal.Emit(bSusp, mir.OpConstInt, 3, 1, "", 0, 5)
	cal.SetJump(bSusp, bSaveCommon)
	cSuspPhi := cal.Emit(bSaveCommon, mir.OpPhi, 5, 0, "", 0, 5, cSuspPtr)
	cStatePhi := cal.Emit(bSaveCommon, mir.OpPhi, 3, 0, "", 0, 5, cState1)
	cNilF2 := cal.Emit(bSaveCommon, mir.OpConstNil, 7, 0, "", 0, 5)
	cNeedAlloc := cal.Emit(bSaveCommon, mir.OpCmpEq, 2, 0, "", 0, 5, cFrame, cNilF2)
	cal.SetBranch(bSaveCommon, cNeedAlloc, bAllocCommon, bSaveBody)

	cNilEnv := cal.Emit(bAllocCommon, mir.OpConstNil, 5, 0, "", 0, 5)
	cResRef := cal.Emit(bAllocCommon, mir.OpMakeClosure, 5, 0, "pkg.fastWrite$resume", 0, 5, cNilEnv)
	cNewF := cal.Emit(bAllocCommon, mir.OpForeignCall, 7, 0, "__llgo2_coro_alloc_frame", mir.FlagNonBlocking|mir.FlagNonNil, 5,
		cal.Emit(bAllocCommon, mir.OpConstInt, 4, 24, "", 0, 5),
		cal.Emit(bAllocCommon, mir.OpConstInt, 4, 8, "", 0, 5),
		cal.Emit(bAllocCommon, mir.OpConstInt, 4, 1, "", 0, 5),
		cResRef, deadRetSlot)
	cal.SetJump(bAllocCommon, bSaveBody)

	// saveBody preds are [bSaveCommon, bAllocCommon]
	cSvMem := cal.Emit(bSaveBody, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 5, deadRetSlot, cNewF)
	cFPtr := cal.Emit(bSaveBody, mir.OpPhi, 7, 0, ".coro.f", 0, 5, cFrame, cNewF)
	fChildAddr := cal.Emit(bSaveBody, mir.OpFieldAddr, 6, 0, "", 0, 5, cFPtr)
	cSvMem = cal.Emit(bSaveBody, mir.OpStore, 0, 0, "", mir.FlagNoScan, 5, fChildAddr, cSuspPhi, cSvMem)
	fStateAddr := cal.Emit(bSaveBody, mir.OpFieldAddr, 6, 2, "", 0, 5, cFPtr)
	cSvMem = cal.Emit(bSaveBody, mir.OpStore, 0, 0, "", mir.FlagNoScan, 5, fStateAddr, cStatePhi, cSvMem)
	cSvMem = cal.Emit(bSaveBody, mir.OpForeignCall, 0, 0, "__llgo2_coro_set_susp_wb", mir.FlagNonBlocking, 5, cFPtr, cal.Emit(bSaveBody, mir.OpConstInt, 4, 8, "", 0, 5), cSvMem)
	cal.SetReturn(bSaveBody, cal.Emit(bSaveBody, mir.OpConstInt, 4, 0, "", 0, 5), cSvMem)

	// 1. Fresh-entry $coro caller: passes nil frame -> MUST inline!
	callerFresh := mir.NewFunc("pkg.callerFresh$coro", spec)
	callerFresh.IsCoro = true
	fTls := callerFresh.Emit(0, mir.OpParam, 5, 0, ".tls", 0, 10)
	_ = callerFresh.Emit(0, mir.OpParam, 7, 1, ".frame", 0, 10)
	fX := callerFresh.Emit(0, mir.OpParam, 4, 2, "x", 0, 10)
	fNil := callerFresh.Emit(0, mir.OpConstNil, 7, 0, "", 0, 10)
	fRes := callerFresh.Emit(0, mir.OpCall, 4, 0, "pkg.fastWrite$coro", 0, 10, fTls, fNil, fX, 0)
	callerFresh.SetReturn(0, fRes, fRes)

	// 2. Non-nil frame $coro caller: passes non-nil frame -> MUST NOT inline!
	callerNonNil := mir.NewFunc("pkg.callerNonNil$coro", spec)
	callerNonNil.IsCoro = true
	nTls := callerNonNil.Emit(0, mir.OpParam, 5, 0, ".tls", 0, 20)
	nFrame := callerNonNil.Emit(0, mir.OpParam, 7, 1, ".frame", 0, 20)
	nX := callerNonNil.Emit(0, mir.OpParam, 4, 2, "x", 0, 20)
	nRes := callerNonNil.Emit(0, mir.OpCall, 4, 0, "pkg.fastWrite$coro", 0, 20, nTls, nFrame, nX, 0)
	callerNonNil.SetReturn(0, nRes, nRes)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.fastWrite$coro", IsCoro: true, ParamTypes: []hir.TypeID{5, 7, 4}, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.fastWrite$resume", IsExternal: true, IsCoroResume: true, ParamTypes: []hir.TypeID{7, 5}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.flush$coro", IsExternal: true, IsCoro: true, ParamTypes: []hir.TypeID{5, 5, 4}, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.callerFresh$coro", IsCoro: true, ParamTypes: []hir.TypeID{5, 7, 4}, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.callerNonNil$coro", IsCoro: true, ParamTypes: []hir.TypeID{5, 7, 4}, ResultTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{cal, callerFresh, callerNonNil},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})

	byName := make(map[string]*mir.Func, len(low.Funcs))
	for _, fn := range low.Funcs {
		byName[fn.Name] = fn
	}

	cf := byName["pkg.callerFresh$coro"]
	if cf == nil {
		t.Fatalf("missing pkg.callerFresh$coro")
	}
	if err := mir.Verify(cf); err != nil {
		t.Fatalf("mir.Verify(callerFresh$coro): %v\n%s", err, cf.Format())
	}
	sawFlush := false
	for i := range cf.Values {
		v := &cf.Values[i]
		if v.Op == mir.OpCall && v.AuxSym == "pkg.fastWrite$coro" {
			t.Fatalf("expected pkg.fastWrite$coro to inline into fresh caller, still found call:\n%s", cf.Format())
		}
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && (v.AuxSym == "__llgo2_coro_resume_child" || v.AuxSym == "__llgo2_coro_scrub") {
			t.Fatalf("expected dead resume path to be pruned on fresh-entry inline, found %s:\n%s", v.AuxSym, cf.Format())
		}
		if v.Op == mir.OpAlloc && v.AuxSym == ".coro.ret_t4" {
			t.Fatalf("expected dead .coro.ret_t4 alloca to be omitted on fresh-entry inline:\n%s", cf.Format())
		}
		if v.Op == mir.OpCall && v.AuxSym == "pkg.flush$coro" {
			sawFlush = true
		}
	}
	if !sawFlush {
		t.Fatalf("expected inlined slow path call pkg.flush$coro in callerFresh$coro:\n%s", cf.Format())
	}

	cn := byName["pkg.callerNonNil$coro"]
	if cn == nil {
		t.Fatalf("missing pkg.callerNonNil$coro")
	}
	if err := mir.Verify(cn); err != nil {
		t.Fatalf("mir.Verify(callerNonNil$coro): %v\n%s", err, cn.Format())
	}
	stillCalls := false
	for i := range cn.Values {
		v := &cn.Values[i]
		if v.Op == mir.OpCall && v.AuxSym == "pkg.fastWrite$coro" {
			stillCalls = true
			break
		}
	}
	if !stillCalls {
		t.Fatalf("expected non-nil frame caller NOT to inline fresh-only $coro:\n%s", cn.Format())
	}
}

func TestByteLoadStoreCombineAndPostInlineBCE(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                          // 0
		{Kind: hir.TypeVoid},                             // 1
		{Kind: hir.TypeUint8, Size: 1, Align: 1},         // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4},        // 3
		{Kind: hir.TypeUint64, Size: 8, Align: 8},        // 4
		{Kind: hir.TypeInt, Size: 8, Align: 8},           // 5
		{Kind: hir.TypeSlice, Size: 24, Align: 8, Elem: 2}, // 6: []byte
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// 1. LE 64-bit load after `s = b[i : i+8]` (stored through a parameter alloca
	//    so mem2reg + post-inline ProveFuncs proves all 8 accesses in-bounds, then
	//    combineByteLoadsStores collapses all 8 loads + 7 shifts + 7 ors into ONE OpLoad(u64)!).
	fnLE := mir.NewFunc("pkg.loadLE64", spec)
	pB := fnLE.Emit(0, mir.OpParam, 6, 0, "b", 0, 1)
	pI := fnLE.Emit(0, mir.OpParam, 5, 1, "i", 0, 1)
	slotB := fnLE.Emit(0, mir.OpAlloc, 6, 0, "b.addr", 0, 1, 0)
	m := fnLE.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotB, pB, slotB)
	lb := fnLE.Emit(0, mir.OpLoad, 6, 0, "", 0, 1, slotB, m)
	c8 := fnLE.Emit(0, mir.OpConstInt, 5, 8, "", 0, 1)
	hi := fnLE.Emit(0, mir.OpAdd, 5, 0, "", 0, 1, pI, c8)
	sub := fnLE.Emit(0, mir.OpSliceSub, 6, 0, "", 0, 1, lb, pI, hi)
	m = fnLE.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotB, sub, m)
	var acc mir.ValueID
	for k := int64(0); k < 8; k++ {
		sb := fnLE.Emit(0, mir.OpLoad, 6, 0, "", 0, 2, slotB, m)
		idx := fnLE.Emit(0, mir.OpConstInt, 5, k, "", 0, 2)
		bv := fnLE.Emit(0, mir.OpSliceIndex, 2, 0, "", 0, 2, sb, idx, m)
		w := fnLE.Emit(0, mir.OpConvert, 4, 0, "", 0, 2, bv)
		if k > 0 {
			sh := fnLE.Emit(0, mir.OpConstInt, 4, k*8, "", 0, 2)
			w = fnLE.Emit(0, mir.OpShl, 4, 0, "", 0, 2, w, sh)
			acc = fnLE.Emit(0, mir.OpBitOr, 4, 0, "", 0, 2, acc, w)
		} else {
			acc = w
		}
	}
	fnLE.SetReturn(0, acc, m)

	// 2. BE 32-bit store: `_ = b[3]; b[0]=byte(v>>24); b[1]=byte(v>>16); b[2]=byte(v>>8); b[3]=byte(v)`
	fnBEStore := mir.NewFunc("pkg.storeBE32", spec)
	sbB := fnBEStore.Emit(0, mir.OpParam, 6, 0, "b", 0, 10)
	sbV := fnBEStore.Emit(0, mir.OpParam, 3, 1, "v", 0, 10)
	_ = fnBEStore.Emit(0, mir.OpSliceElemAddr, 2, 0, "", 0, 10, sbB, fnBEStore.Emit(0, mir.OpConstInt, 5, 3, "", 0, 10))
	sm := mir.ValueID(0)
	for k := int64(0); k < 4; k++ {
		ea := fnBEStore.Emit(0, mir.OpSliceElemAddr, 2, 0, "", 0, 11, sbB, fnBEStore.Emit(0, mir.OpConstInt, 5, k, "", 0, 11))
		val := sbV
		shift := (3 - k) * 8
		if shift > 0 {
			val = fnBEStore.Emit(0, mir.OpShr, 3, 0, "", 0, 11, sbV, fnBEStore.Emit(0, mir.OpConstInt, 3, shift, "", 0, 11))
		}
		by := fnBEStore.Emit(0, mir.OpConvert, 2, 0, "", 0, 11, val)
		sm = fnBEStore.Emit(0, mir.OpStore, 0, 0, "", 0, 11, ea, by, sm)
	}
	fnBEStore.SetReturn(0, mir.NoValue, sm)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.loadLE64", ParamTypes: []hir.TypeID{6, 5}, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.storeBE32", ParamTypes: []hir.TypeID{6, 3}},
		},
		Funcs: []*mir.Func{fnLE, fnBEStore},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})

	byName := make(map[string]*mir.Func, len(low.Funcs))
	for _, fn := range low.Funcs {
		byName[fn.Name] = fn
	}

	outLE := byName["pkg.loadLE64"]
	if err := mir.Verify(outLE); err != nil {
		t.Fatalf("mir.Verify(loadLE64): %v\n%s", err, outLE.Format())
	}
	u64Loads := 0
	u8Loads := 0
	boundsPanics := 0
	for i := range outLE.Values {
		v := &outLE.Values[i]
		if v.Op == mir.OpLoad {
			k := low.Types[v.Type].Kind
			if k == hir.TypeUint64 {
				u64Loads++
			} else if k == hir.TypeUint8 {
				u8Loads++
			}
		}
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && v.AuxSym == "__llgo2_panic_bounds" {
			boundsPanics++
		}
	}
	if u64Loads != 1 || u8Loads != 0 || boundsPanics != 0 {
		t.Fatalf("expected loadLE64 to combine into 1 uint64 load, 0 uint8 loads, 0 panic_bounds; got u64=%d u8=%d bounds=%d\n%s",
			u64Loads, u8Loads, boundsPanics, outLE.Format())
	}

	outBE := byName["pkg.storeBE32"]
	if err := mir.Verify(outBE); err != nil {
		t.Fatalf("mir.Verify(storeBE32): %v\n%s", err, outBE.Format())
	}
	u32Stores := 0
	u8Stores := 0
	bswaps := 0
	for i := range outBE.Values {
		v := &outBE.Values[i]
		if v.Op == mir.OpStore {
			args := outBE.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 {
				k := low.Types[outBE.Values[args[1]].Type].Kind
				if k == hir.TypeUint32 {
					u32Stores++
				} else if k == hir.TypeUint8 {
					u8Stores++
				}
			}
		}
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llvm.bswap" {
			bswaps++
		}
	}
	if u32Stores != 1 || u8Stores != 0 || bswaps != 1 {
		t.Fatalf("expected storeBE32 to combine into 1 bswap + 1 uint32 store, 0 uint8 stores; got u32=%d u8=%d bswap=%d\n%s",
			u32Stores, u8Stores, bswaps, outBE.Format())
	}
}

func TestSmallInlineDiscountsAlwaysPanicsBlocks(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                           // 0
		{Kind: hir.TypeVoid},                              // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},           // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},          // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},      // 4
		{Kind: hir.TypeInterface, Size: 16, Align: 8},     // 5: any
	}

	// Callee has a tiny 4-value hot path (`if x < 0 { panic(...) }; return x + 1`)
	// paired with a large cold always-panicking block (~145 values total > maxLeafVals=140),
	// so it ONLY qualifies when alwaysPanics blocks are discounted from hotVals.
	cal := mir.NewFunc("pkg.checkedInc", spec)
	px := cal.Emit(0, mir.OpParam, 3, 0, "x", 0, 1)
	c0 := cal.Emit(0, mir.OpConstInt, 3, 0, "", 0, 1)
	isNeg := cal.Emit(0, mir.OpCmpLt, 2, 0, "", 0, 1, px, c0)
	bPanic := cal.NewBlock("panic.cold")
	bOk := cal.NewBlock("fast.ok")
	cal.SetBranch(0, isNeg, bPanic, bOk)

	// Pad cold panic block with ~160 pure values before OpPanic so total len(cal.Values) > 140
	// while remaining under the maxLeafVals+96 hard cap.
	acc := px
	for k := 0; k < 80; k++ {
		c := cal.Emit(bPanic, mir.OpConstInt, 3, int64(k+1), "", 0, 2)
		acc = cal.Emit(bPanic, mir.OpAdd, 3, 0, "", 0, 2, acc, c)
	}
	_ = acc
	nilAny := cal.Emit(bPanic, mir.OpConstNil, 5, 0, "", 0, 2)
	pm := cal.Emit(bPanic, mir.OpPanic, 0, 0, "", 0, 2, nilAny, 0)
	cal.SetReturn(bPanic, mir.NoValue, pm)

	c1 := cal.Emit(bOk, mir.OpConstInt, 3, 1, "", 0, 3)
	res := cal.Emit(bOk, mir.OpAdd, 3, 0, "", 0, 3, px, c1)
	cal.SetReturn(bOk, res, 0)

	caller := mir.NewFunc("pkg.caller", spec)
	cx := caller.Emit(0, mir.OpParam, 3, 0, "x", 0, 10)
	got := caller.Emit(0, mir.OpCall, 3, 0, "pkg.checkedInc", 0, 10, cx, 0)
	caller.SetReturn(0, got, got)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.checkedInc", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.caller", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{cal, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	var outCaller *mir.Func
	for _, fn := range low.Funcs {
		if fn.Name == "pkg.caller" {
			outCaller = fn
		}
	}
	if outCaller == nil {
		t.Fatal("missing pkg.caller")
	}
	if err := mir.Verify(outCaller); err != nil {
		t.Fatalf("mir.Verify(pkg.caller): %v\n%s", err, outCaller.Format())
	}
	for i := range outCaller.Values {
		if outCaller.Values[i].Op == mir.OpCall && outCaller.Values[i].AuxSym == "pkg.checkedInc" {
			t.Fatalf("expected pkg.checkedInc (hotVals <= maxLeafVals despite large cold panic block) to inline:\n%s", outCaller.Format())
		}
	}
}
