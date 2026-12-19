package lower

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// TestFPD015_CoroLoopLocalAllocaSSAPromotionAndZeroGCRanges is the
// Formal-Discovery-First invariant for FPD-015:
//
// In coroutine / multi-block loop functions where bb0 branches before locals
// are initialized (e.g. coro entry vs resume) and locals are updated inside a
// loop across GC safepoints, non-escaping local pointer, slice, and small
// field-addressed struct OpAllocs MUST be promoted to SSA before LowerGCShadow:
//  1. Zero surviving local OpAllocs and zero gc_frame range roots (nranges == 0).
//  2. Live promoted heap pointers MUST still be rooted in gc_frame.slots[]
//     (nslots >= 1) so GC shadow-frame soundness is strictly preserved.
//  3. Resulting MIR passes mir.Verify with zero errors.
func TestFPD015_CoroLoopLocalAllocaSSAPromotionAndZeroGCRanges(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                 // 0
		{Kind: hir.TypeVoid},                                    // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                 // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},            // 4
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8},     // 5: *int64
		{Kind: hir.TypeSlice, Elem: 3, Size: 24, Align: 8},      // 6: []int64
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 5, Offset: 0},
			{Type: 3, Offset: 8},
		}}, // 7: struct{ p *int64; n int64 }
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[7] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.coroLoop", spec)
	b0 := mir.BlockID(0)
	bInit := fn.NewBlock("init")
	bLoop := fn.NewBlock("loop")
	bBody := fn.NewBlock("body")
	bExit := fn.NewBlock("exit")

	m := mir.ValueID(0)
	pFlag := fn.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	pCount := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	// Non-escaping local allocas: pointer, slice, small field-addressed struct, counter.
	aPtr := fn.Emit(b0, mir.OpAlloc, 5, 0, "curPtr", 0, 2, m)
	m = aPtr
	aSlice := fn.Emit(b0, mir.OpAlloc, 6, 0, "slots", 0, 3, m)
	m = aSlice
	aPair := fn.Emit(b0, mir.OpAlloc, 7, 0, "pair", 0, 4, m)
	m = aPair
	aIdx := fn.Emit(b0, mir.OpAlloc, 3, 0, "idx", mir.FlagNoScan, 5, m)
	m = aIdx
	fn.SetBranch(b0, pFlag, bInit, bLoop)

	// bInit: initialize locals (NOT bb0, mimicking $coro fresh-entry block!).
	initPtr := fn.Emit(bInit, mir.OpCall, 5, 0, "pkg.allocNode", 0, 6, m)
	mInit := initPtr
	mInit = fn.Emit(bInit, mir.OpStore, 1, 0, "", 0, 7, aPtr, initPtr, mInit)
	initSl := fn.Emit(bInit, mir.OpCall, 6, 0, "pkg.allocSlice", 0, 8, mInit)
	mInit = initSl
	mInit = fn.Emit(bInit, mir.OpStore, 1, 0, "", 0, 9, aSlice, initSl, mInit)
	fP := fn.Emit(bInit, mir.OpFieldAddr, 7, 0, "", 0, 10, aPair)
	mInit = fn.Emit(bInit, mir.OpStore, 1, 0, "", 0, 11, fP, initPtr, mInit)
	fN := fn.Emit(bInit, mir.OpFieldAddr, 7, 1, "", 0, 12, aPair)
	mInit = fn.Emit(bInit, mir.OpStore, 1, 0, "", 0, 13, fN, pCount, mInit)
	fn.SetJump(bInit, bLoop)

	// bLoop: loop header; Preds = [b0, bInit, bBody].
	// Mem phi placeholder updated after bBody is built.
	mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 14, m, mInit, m)
	curIdx := fn.Emit(bLoop, mir.OpLoad, 3, 0, "", 0, 15, aIdx, mLoop)
	cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 16, curIdx, pCount)
	fn.SetBranch(bLoop, cond, bBody, bExit)

	// bBody: read slice/ptr/pair, call safepoint, update curPtr + idx.
	mBody := mLoop
	slVal := fn.Emit(bBody, mir.OpLoad, 6, 0, "", 0, 17, aSlice, mBody)
	ptrVal := fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 18, aPtr, mBody)
	fPBody := fn.Emit(bBody, mir.OpFieldAddr, 7, 0, "", 0, 19, aPair)
	pairP := fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 20, fPBody, mBody)
	// GC safepoint call while slVal, ptrVal, pairP remain live across the call!
	nextPtr := fn.Emit(bBody, mir.OpCall, 5, 0, "pkg.stepSafepoint", 0, 21, ptrVal, mBody)
	mBody = nextPtr
	// Use slVal & pairP after the safepoint so they MUST stay GC-rooted across the call!
	slLen := fn.Emit(bBody, mir.OpFieldExtract, 3, 1, "", 0, 22, slVal)
	pairPVal := fn.Emit(bBody, mir.OpLoad, 3, 0, "", 0, 23, pairP, mBody)
	sum := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 24, slLen, pairPVal)
	fNBody := fn.Emit(bBody, mir.OpFieldAddr, 7, 1, "", 0, 25, aPair)
	mBody = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 26, fNBody, sum, mBody)
	mBody = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 27, aPtr, nextPtr, mBody)
	one := fn.Emit(bBody, mir.OpConstInt, 3, 1, "", 0, 28)
	inc := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 29, curIdx, one)
	mBody = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 30, aIdx, inc, mBody)
	fn.SetJump(bBody, bLoop)
	// Patch backedge mem phi arg.
	fn.Args[fn.Values[mLoop].ArgOff+2] = mBody

	// bExit: return loaded pair.n + *curPtr
	fNExit := fn.Emit(bExit, mir.OpFieldAddr, 7, 1, "", 0, 31, aPair)
	outN := fn.Emit(bExit, mir.OpLoad, 3, 0, "", 0, 32, fNExit, mLoop)
	fn.SetReturn(bExit, outN, mLoop)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("input MIR invalid: %v", err)
	}

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.coroLoop", ParamTypes: []hir.TypeID{2, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.allocNode", IsExternal: true, ResultTypes: []hir.TypeID{5}},
			{Sym: "pkg.allocSlice", IsExternal: true, ResultTypes: []hir.TypeID{6}},
			{Sym: "pkg.stepSafepoint", IsExternal: true, ParamTypes: []hir.TypeID{5}, ResultTypes: []hir.TypeID{5}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("LowerUnit produced invalid MIR: %v\n%s", err, lfn.Format())
	}

	// Invariant 1: ZERO non-frame local allocas survive.
	var hasGCFrame bool
	var nSlots, nRanges int64
	for _, b := range lfn.Blocks {
		for _, vid := range b.Values {
			v := &lfn.Values[vid]
			if v.Op != mir.OpAlloc {
				continue
			}
			if v.AuxSym == ".gc.frame" {
				hasGCFrame = true
				ftd := low.Types[v.Type]
				if len(ftd.Fields) >= 4 {
					nSlots = low.Types[ftd.Fields[3].Type].Len
				}
				if len(ftd.Fields) >= 5 {
					nRanges = low.Types[ftd.Fields[4].Type].Len
				}
				continue
			}
			if (v.Flags & mir.FlagNoGCRoot) != 0 {
				continue // Internal LowerGCShadow metadata (e.g. .gc.tls.lazy)
			}
			t.Errorf("FPD-015 violation: non-escaping local OpAlloc %q (v%d) survived instead of SSA promotion", v.AuxSym, vid)
		}
	}
	if nRanges != 0 {
		t.Fatalf("FPD-015 violation: expected nranges == 0 after SSA promotion, got nranges=%d (nslots=%d)\n%s", nRanges, nSlots, lfn.Format())
	}
	// Invariant 2: GC shadow-frame soundness — live promoted heap pointers MUST still be rooted in slots[]!
	if !hasGCFrame || nSlots < 2 {
		t.Fatalf("GC soundness violation: expected .gc.frame with nslots >= 2 for live promoted ptr+slice across safepoint, got hasFrame=%v nslots=%d\n%s",
			hasGCFrame, nSlots, lfn.Format())
	}
}

// TestFPD015_Mem2RegPreservesZeroInitAndFailClosedOnHazards verifies:
//  1. Uninitialized CFG paths receive explicit zero constants (never undef).
//  2. Escaping, volatile, type-punned, FlagNoGCRoot, setjmp, and EH-unwind
//     allocas are NEVER promoted (fail-closed soundness).
func TestFPD015_Mem2RegPreservesZeroInitAndFailClosedOnHazards(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypeFloat64, Size: 8, Align: 8},          // 4
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 5: *int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Case A: Uninitialized branch must produce phi(storedVal, const0).
	fnZero := mir.NewFunc("pkg.partialInit", spec)
	b0 := mir.BlockID(0)
	bThen := fnZero.NewBlock("then")
	bElse := fnZero.NewBlock("else")
	bJoin := fnZero.NewBlock("join")
	m := mir.ValueID(0)
	pCond := fnZero.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	pVal := fnZero.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	aX := fnZero.Emit(b0, mir.OpAlloc, 3, 0, "x", mir.FlagNoScan, 2, m)
	m = aX
	fnZero.SetBranch(b0, pCond, bThen, bElse)
	mThen := fnZero.Emit(bThen, mir.OpStore, 1, 0, "", 0, 3, aX, pVal, m)
	fnZero.SetJump(bThen, bJoin)
	fnZero.SetJump(bElse, bJoin)
	mJoin := fnZero.Emit(bJoin, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, mThen, m)
	ldX := fnZero.Emit(bJoin, mir.OpLoad, 3, 0, "", 0, 5, aX, mJoin)
	fnZero.SetReturn(bJoin, ldX, mJoin)

	// Case B: Hazards (escaped, volatile, type-punned, FlagNoGCRoot) MUST NOT be promoted.
	fnHaz := mir.NewFunc("pkg.hazards", spec)
	hb0 := mir.BlockID(0)
	hm := mir.ValueID(0)
	hp := fnHaz.Emit(hb0, mir.OpParam, 3, 0, "", 0, 1)
	aEsc := fnHaz.Emit(hb0, mir.OpAlloc, 3, 0, "esc", mir.FlagNoScan, 2, hm)
	hm = aEsc
	aVol := fnHaz.Emit(hb0, mir.OpAlloc, 3, 0, "vol", mir.FlagNoScan, 3, hm)
	hm = aVol
	aPun := fnHaz.Emit(hb0, mir.OpAlloc, 3, 0, "pun", mir.FlagNoScan, 4, hm)
	hm = aPun
	aMeta := fnHaz.Emit(hb0, mir.OpAlloc, 3, 0, ".meta", mir.FlagNoGCRoot, 5, hm)
	hm = aMeta
	hm = fnHaz.Emit(hb0, mir.OpCall, 1, 0, "pkg.takeAddr", 0, 6, aEsc, hm)
	hm = fnHaz.Emit(hb0, mir.OpStore, 1, 0, "", mir.FlagVolatile, 7, aVol, hp, hm)
	hm = fnHaz.Emit(hb0, mir.OpStore, 1, 0, "", 0, 8, aPun, hp, hm)
	_ = fnHaz.Emit(hb0, mir.OpLoad, 4, 0, "", 0, 9, aPun, hm) // type-punned float64 load from int64 alloc!
	hm = fnHaz.Emit(hb0, mir.OpStore, 1, 0, "", 0, 10, aMeta, hp, hm)
	r1 := fnHaz.Emit(hb0, mir.OpLoad, 3, 0, "", mir.FlagVolatile, 11, aVol, hm)
	r2 := fnHaz.Emit(hb0, mir.OpLoad, 3, 0, "", 0, 12, aMeta, hm)
	rSum := fnHaz.Emit(hb0, mir.OpAdd, 3, 0, "", 0, 13, r1, r2)
	fnHaz.SetReturn(hb0, rSum, hm)

	// Case C: Function with setjmp MUST NOT promote any alloca.
	fnSJ := mir.NewFunc("pkg.withSetjmp", spec)
	sjb0 := mir.BlockID(0)
	sjm := mir.ValueID(0)
	sjp := fnSJ.Emit(sjb0, mir.OpParam, 3, 0, "", 0, 1)
	aSJ := fnSJ.Emit(sjb0, mir.OpAlloc, 3, 0, "sj", mir.FlagNoScan, 2, sjm)
	sjm = aSJ
	sjm = fnSJ.Emit(sjb0, mir.OpForeignCall, 3, 0, "_setjmp", 0, 3, sjm)
	sjm = fnSJ.Emit(sjb0, mir.OpStore, 1, 0, "", 0, 4, aSJ, sjp, sjm)
	sjv := fnSJ.Emit(sjb0, mir.OpLoad, 3, 0, "", 0, 5, aSJ, sjm)
	fnSJ.SetReturn(sjb0, sjv, sjm)

	// Case D: Function with EHUnwindBlock != 0 MUST NOT promote any alloca.
	fnEH := mir.NewFunc("pkg.withEH", spec)
	ehb0 := mir.BlockID(0)
	ehUnw := fnEH.NewBlock("eh.unwind")
	ehm := mir.ValueID(0)
	ehp := fnEH.Emit(ehb0, mir.OpParam, 3, 0, "", 0, 1)
	aEH := fnEH.Emit(ehb0, mir.OpAlloc, 3, 0, "ehVar", mir.FlagNoScan, 2, ehm)
	ehm = aEH
	ehm = fnEH.Emit(ehb0, mir.OpStore, 1, 0, "", 0, 3, aEH, ehp, ehm)
	ehv := fnEH.Emit(ehb0, mir.OpLoad, 3, 0, "", 0, 4, aEH, ehm)
	fnEH.SetReturn(ehb0, ehv, ehm)
	ehv2 := fnEH.Emit(ehUnw, mir.OpLoad, 3, 0, "", 0, 5, aEH, ehm)
	fnEH.SetReturn(ehUnw, ehv2, ehm)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.partialInit", ParamTypes: []hir.TypeID{2, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.hazards", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.takeAddr", IsExternal: true, ParamTypes: []hir.TypeID{5}},
			{Sym: "pkg.withSetjmp", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "_setjmp", IsExternal: true, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.withEH", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}, EHUnwindBlock: uint32(ehUnw)},
		},
		Funcs: []*mir.Func{fnZero, fnHaz, fnSJ, fnEH},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})

	// Check Case A: promoted with OpPhi(pVal, OpConstInt(0)).
	outZero := low.Funcs[0]
	if err := mir.Verify(outZero); err != nil {
		t.Fatalf("partialInit mir.Verify failed: %v\n%s", err, outZero.Format())
	}
	for _, b := range outZero.Blocks {
		for _, vid := range b.Values {
			if outZero.Values[vid].Op == mir.OpAlloc {
				t.Fatalf("partialInit: expected OpAlloc promoted away:\n%s", outZero.Format())
			}
		}
	}
	foundZeroPhi := false
	for _, vid := range outZero.Blocks[bJoin].Values {
		v := &outZero.Values[vid]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) == 0 {
			args := outZero.ValueArgs(vid)
			if len(args) == 2 && outZero.Values[args[1]].Op == mir.OpConstInt && outZero.Values[args[1]].AuxInt == 0 {
				foundZeroPhi = true
			}
		}
	}
	if !foundZeroPhi {
		t.Fatalf("partialInit: expected OpPhi with explicit 0 on uninitialized branch:\n%s", outZero.Format())
	}

	// Check Case B: all 4 hazardous allocas MUST survive.
	outHaz := low.Funcs[1]
	if err := mir.Verify(outHaz); err != nil {
		t.Fatalf("hazards mir.Verify failed: %v\n%s", err, outHaz.Format())
	}
	kept := map[string]bool{}
	for _, b := range outHaz.Blocks {
		for _, vid := range b.Values {
			v := &outHaz.Values[vid]
			if v.Op == mir.OpAlloc {
				kept[v.AuxSym] = true
			}
		}
	}
	for _, want := range []string{"esc", "vol", "pun", ".meta"} {
		if !kept[want] {
			t.Errorf("hazard soundness failure: %q alloca was unexpectedly promoted!", want)
		}
	}

	// Check Case C (setjmp) and Case D (EH): allocas MUST survive.
	for idx, wantSym := range map[int]string{2: "sj", 3: "ehVar"} {
		f := low.Funcs[idx]
		found := false
		for _, b := range f.Blocks {
			for _, vid := range b.Values {
				if f.Values[vid].Op == mir.OpAlloc && f.Values[vid].AuxSym == wantSym {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("func %s: expected %q alloca to be preserved (fail-closed)", f.Name, wantSym)
		}
	}
}

// TestFPD015_FastPathGuardWithIfaceInvokeInlinesAfterMem2Reg verifies that a
// small fast-path guard wrapper with parameter-copy allocas and a cold-path
// OpIfaceInvoke (e.g. `if p != nil && !p.Load() { return nil }; return ctx.Err()`)
// is promoted by Mem2Reg and inlined cleanly into its caller.
func TestFPD015_FastPathGuardWithIfaceInvokeInlinesAfterMem2Reg(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                              // 0
		{Kind: hir.TypeVoid},                                 // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},              // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4},            // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},         // 4
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8},  // 5: *uint32 (atomic flag)
		{Kind: hir.TypeInterface, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 4, Offset: 0},
			{Type: 4, Offset: 8},
		}}, // 6: error / ctx interface
		{Kind: hir.TypeStruct, Size: 24, Align: 8, Fields: []hir.FieldDesc{
			{Type: 5, Offset: 0},
			{Type: 6, Offset: 8},
		}}, // 7: GuardHolder
		{Kind: hir.TypePointer, Elem: 7, Size: 8, Align: 8}, // 8: *GuardHolder
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 16, Bitmap: 2}
	typeGC[7] = backend.TypeGCInfo{PtrData: 24, Bitmap: 5}
	typeGC[8] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Build callee: func (h *GuardHolder) fastPoll() error
	// Has param copy alloca + 6 reachable blocks + 1 OpIfaceInvoke on slow path.
	cal := mir.NewFunc("pkg.(*GuardHolder).fastPoll", spec)
	cb0 := mir.BlockID(0)
	cbCheck := cal.NewBlock("check_flag")
	cbFast := cal.NewBlock("fast_nil")
	cbSlow := cal.NewBlock("slow_iface")
	cbNilPanic := cal.NewBlock("nil_panic")

	cm := mir.ValueID(0)
	cpH := cal.Emit(cb0, mir.OpParam, 8, 0, "", 0, 1)
	// Parameter copy alloca + 2 local allocas (previously rejected by len(entryAllocs) > 2!)
	caH := cal.Emit(cb0, mir.OpAlloc, 8, 0, "h", 0, 1, cm)
	cm = caH
	caFlag := cal.Emit(cb0, mir.OpAlloc, 5, 0, "fp", 0, 1, cm)
	cm = caFlag
	caRes := cal.Emit(cb0, mir.OpAlloc, 6, 0, "res", 0, 1, cm)
	cm = caRes
	cm = cal.Emit(cb0, mir.OpStore, 1, 0, "", 0, 1, caH, cpH, cm)
	lh := cal.Emit(cb0, mir.OpLoad, 8, 0, "", 0, 2, caH, cm)
	nilH := cal.Emit(cb0, mir.OpConstNil, 8, 0, "", 0, 2)
	isNilH := cal.Emit(cb0, mir.OpCmpEq, 2, 0, "", 0, 2, lh, nilH)
	cal.SetBranch(cb0, isNilH, cbNilPanic, cbCheck)

	// cbNilPanic: unreachable trap
	pm := cal.Emit(cbNilPanic, mir.OpCall, 1, 0, "__llgo2_panic_nil", 0, 2, cm)
	_ = pm
	cal.Blocks[cbNilPanic].Term = mir.TermUnreachable

	// cbCheck: load h.flag; if flag != nil && atomic.LoadUint32(flag) == 0 -> fast_nil
	fFlagAddr := cal.Emit(cbCheck, mir.OpFieldAddr, 7, 0, "", 0, 3, lh)
	flagPtr := cal.Emit(cbCheck, mir.OpLoad, 5, 0, "", 0, 3, fFlagAddr, cm)
	cmChk := cal.Emit(cbCheck, mir.OpStore, 1, 0, "", 0, 3, caFlag, flagPtr, cm)
	flagPtr2 := cal.Emit(cbCheck, mir.OpLoad, 5, 0, "", 0, 4, caFlag, cmChk)
	nilFlag := cal.Emit(cbCheck, mir.OpConstNil, 5, 0, "", 0, 4)
	hasFlag := cal.Emit(cbCheck, mir.OpCmpNeq, 2, 0, "", 0, 4, flagPtr2, nilFlag)
	cbLoad := cal.NewBlock("atomic_load")
	cal.SetBranch(cbCheck, hasFlag, cbLoad, cbSlow)

	// cbLoad: atomic.LoadUint32(flagPtr2) == 0
	av := cal.Emit(cbLoad, mir.OpCall, 3, 0, "sync/atomic.LoadUint32", 0, 5, flagPtr2, cmChk)
	cmLd := av
	z32 := cal.Emit(cbLoad, mir.OpConstInt, 3, 0, "", 0, 5)
	isZero := cal.Emit(cbLoad, mir.OpCmpEq, 2, 0, "", 0, 5, av, z32)
	cal.SetBranch(cbLoad, isZero, cbFast, cbSlow)

	// cbFast: return nil error
	nilErr := cal.Emit(cbFast, mir.OpConstNil, 6, 0, "", 0, 6)
	cmFast := cal.Emit(cbFast, mir.OpStore, 1, 0, "", 0, 6, caRes, nilErr, cmLd)
	rFast := cal.Emit(cbFast, mir.OpLoad, 6, 0, "", 0, 6, caRes, cmFast)
	cal.SetReturn(cbFast, rFast, cmFast)

	// cbSlow: return h.ctx.Err()
	cmSlow := cal.Emit(cbSlow, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 7, cmChk, cmLd)
	fCtxAddr := cal.Emit(cbSlow, mir.OpFieldAddr, 7, 1, "", 0, 7, lh)
	ctxVal := cal.Emit(cbSlow, mir.OpLoad, 6, 0, "", 0, 7, fCtxAddr, cmSlow)
	errVal := cal.Emit(cbSlow, mir.OpIfaceInvoke, 6, 0, "Err", 0, 8, ctxVal, cmSlow)
	cmSlow = errVal
	cal.SetReturn(cbSlow, errVal, cmSlow)

	// Build caller calling fastPoll.
	caller := mir.NewFunc("pkg.caller", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pH := caller.Emit(b0, mir.OpParam, 8, 0, "", 0, 1)
	res := caller.Emit(b0, mir.OpCall, 6, 0, "pkg.(*GuardHolder).fastPoll", 0, 2, pH, m)
	m = res
	caller.SetReturn(b0, res, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.(*GuardHolder).fastPoll", ParamTypes: []hir.TypeID{8}, ResultTypes: []hir.TypeID{6}},
			{Sym: "pkg.caller", ParamTypes: []hir.TypeID{8}, ResultTypes: []hir.TypeID{6}},
			{Sym: "sync/atomic.LoadUint32", IsExternal: true, ParamTypes: []hir.TypeID{5}, ResultTypes: []hir.TypeID{3}},
			{Sym: "__llgo2_panic_nil", IsExternal: true},
		},
		Funcs: []*mir.Func{cal, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	outCaller := low.Funcs[1]
	if err := mir.Verify(outCaller); err != nil {
		t.Fatalf("caller mir.Verify failed: %v\n%s", err, outCaller.Format())
	}
	for _, b := range outCaller.Blocks {
		for _, vid := range b.Values {
			v := &outCaller.Values[vid]
			if v.Op == mir.OpCall && v.AuxSym == "pkg.(*GuardHolder).fastPoll" {
				t.Fatalf("FPD-015 violation: fast-path guard wrapper with cold OpIfaceInvoke was NOT inlined into caller:\n%s", outCaller.Format())
			}
		}
	}
}

// TestFPD015_PrunedSSANoDeadLoopHeaderPhis verifies that a local variable stored
// and loaded ONLY inside a single loop branch (dead at the loop header) MUST NOT
// receive an OpPhi at the enclosing loop header (pruned SSA invariant).
func TestFPD015_PrunedSSANoDeadLoopHeaderPhis(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.switchLoop", spec)
	b0 := mir.BlockID(0)
	bLoop := fn.NewBlock("loop")
	bCold := fn.NewBlock("cold_case")
	bHot := fn.NewBlock("hot_case")
	bExit := fn.NewBlock("exit")

	m := mir.ValueID(0)
	pN := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	aIdx := fn.Emit(b0, mir.OpAlloc, 3, 0, "idx", mir.FlagNoScan, 1, m)
	m = aIdx
	aColdTmp := fn.Emit(b0, mir.OpAlloc, 4, 0, "coldTmp", 0, 1, m)
	m = aColdTmp
	fn.SetJump(b0, bLoop)

	// bLoop: preds = [b0, bCold, bHot]
	mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, m, m, m)
	idx := fn.Emit(bLoop, mir.OpLoad, 3, 0, "", 0, 2, aIdx, mLoop)
	cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 2, idx, pN)
	bDispatch := fn.NewBlock("dispatch")
	fn.SetBranch(bLoop, cond, bDispatch, bExit)

	zero := fn.Emit(bDispatch, mir.OpConstInt, 3, 0, "", 0, 3)
	isCold := fn.Emit(bDispatch, mir.OpCmpEq, 2, 0, "", 0, 3, idx, zero)
	fn.SetBranch(bDispatch, isCold, bCold, bHot)

	// bCold: stores & loads coldTmp strictly inside bCold (dead on backedge!).
	cPtr := fn.Emit(bCold, mir.OpCall, 4, 0, "pkg.makePtr", 0, 4, mLoop)
	mCold := fn.Emit(bCold, mir.OpStore, 1, 0, "", 0, 4, aColdTmp, cPtr, cPtr)
	ldCold := fn.Emit(bCold, mir.OpLoad, 4, 0, "", 0, 4, aColdTmp, mCold)
	mCold = fn.Emit(bCold, mir.OpCall, 1, 0, "pkg.usePtr", 0, 4, ldCold, mCold)
	one1 := fn.Emit(bCold, mir.OpConstInt, 3, 1, "", 0, 4)
	inc1 := fn.Emit(bCold, mir.OpAdd, 3, 0, "", 0, 4, idx, one1)
	mCold = fn.Emit(bCold, mir.OpStore, 1, 0, "", 0, 4, aIdx, inc1, mCold)
	fn.SetJump(bCold, bLoop)

	// bHot: never touches coldTmp!
	one2 := fn.Emit(bHot, mir.OpConstInt, 3, 1, "", 0, 5)
	inc2 := fn.Emit(bHot, mir.OpAdd, 3, 0, "", 0, 5, idx, one2)
	mHot := fn.Emit(bHot, mir.OpStore, 1, 0, "", 0, 5, aIdx, inc2, mLoop)
	fn.SetJump(bHot, bLoop)

	fn.Args[fn.Values[mLoop].ArgOff+1] = mCold
	fn.Args[fn.Values[mLoop].ArgOff+2] = mHot

	fn.SetReturn(bExit, idx, mLoop)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.switchLoop", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.makePtr", IsExternal: true, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.usePtr", IsExternal: true, ParamTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	// bLoop MUST have ONLY 1 non-mem OpPhi (for idx, Type==3), NEVER for coldTmp (Type==4)!
	nonMemPhis := 0
	for _, vid := range lfn.Blocks[bLoop].Values {
		v := &lfn.Values[vid]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) == 0 {
			nonMemPhis++
			if v.Type == 4 {
				t.Fatalf("FPD-015 Pruned-SSA violation: dead branch-local pointer coldTmp received an OpPhi at loop header bLoop!\n%s", lfn.Format())
			}
		}
	}
	if nonMemPhis != 1 {
		t.Fatalf("expected exactly 1 non-mem OpPhi (idx) at bLoop, got %d\n%s", nonMemPhis, lfn.Format())
	}
}

// TestFPD015_PtrLocalFromAddrProducingOpPromotes verifies that a local pointer
// OpAlloc (*T) assigned from an address-producing op (OpSliceElemAddr / OpPtrIndex /
// OpFieldAddr whose .Type carries pointee/container T rather than *T) is promoted
// cleanly to SSA with zero GC range roots while remaining GC-sound.
func TestFPD015_PtrLocalFromAddrProducingOpPromotes(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 2
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: *int64
		{Kind: hir.TypeSlice, Elem: 2, Size: 24, Align: 8},  // 4: []int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.ptrFromSliceElem", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pSl := fn.Emit(b0, mir.OpParam, 4, 0, "", 0, 1)
	pIdx := fn.Emit(b0, mir.OpParam, 2, 1, "", 0, 1)
	aCur := fn.Emit(b0, mir.OpAlloc, 3, 0, "cur", 0, 2, m) // *int64
	m = aCur
	// OpSliceElemAddr carries element TypeID=2 (int64), NOT TypeID=3 (*int64)!
	elemPtr := fn.Emit(b0, mir.OpSliceElemAddr, 2, 0, "", mir.FlagInBounds, 3, pSl, pIdx)
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 4, aCur, elemPtr, m)
	// GC safepoint while cur is live!
	m = fn.Emit(b0, mir.OpCall, 1, 0, "pkg.gcSafepoint", 0, 5, m)
	curLoaded := fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 6, aCur, m)
	val := fn.Emit(b0, mir.OpLoad, 2, 0, "", 0, 7, curLoaded, m)
	fn.SetReturn(b0, val, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.ptrFromSliceElem", ParamTypes: []hir.TypeID{4, 2}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.gcSafepoint", IsExternal: true},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}
	for _, b := range lfn.Blocks {
		for _, vid := range b.Values {
			v := &lfn.Values[vid]
			if v.Op == mir.OpAlloc && v.AuxSym == "cur" {
				t.Fatalf("FPD-015 violation: pointer local assigned from OpSliceElemAddr was NOT promoted:\n%s", lfn.Format())
			}
			if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
				ftd := low.Types[v.Type]
				if len(ftd.Fields) >= 5 {
					t.Fatalf("FPD-015 violation: expected 0 GC range roots, got nranges=%d\n%s", low.Types[ftd.Fields[4].Type].Len, lfn.Format())
				}
			}
		}
	}
}

// TestFPD015_PreemptCheckSinksGCNullingOutOfHotLoop verifies that OpPreemptCheck
// is split into an inline relaxed load of __llgo2_gc_stw_active guarding a cold
// __llgo2_gc_safepoint call BEFORE LowerGCShadow runs, so dead-slot nulling
// (store nil -> gc_frame.slots[k]) is placed strictly inside preempt.slow and
// NEVER executes on the hot loop fast path.
func TestFPD015_PreemptCheckSinksGCNullingOutOfHotLoop(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.preemptHotLoop", spec)
	b0 := mir.BlockID(0)
	bLoop := fn.NewBlock("loop")
	bExit := fn.NewBlock("exit")
	m := mir.ValueID(0)
	pN := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	// First safepoint in b0 creates a dirty GC root slot for tmpPtr, which is dead inside bLoop!
	tmpPtr := fn.Emit(b0, mir.OpCall, 4, 0, "pkg.allocTmp", 0, 2, m)
	m = tmpPtr
	m = fn.Emit(b0, mir.OpCall, 1, 0, "pkg.useTmp", 0, 3, tmpPtr, m)
	// Use tmpPtr once more after useTmp so it is live across useTmp (occupies slots[0]), then dead in bLoop!
	initSum := fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 4, tmpPtr, m)
	fn.SetJump(b0, bLoop)

	mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, m, m)
	sumPhi := fn.Emit(bLoop, mir.OpPhi, 3, 0, "", 0, 5, initSum, initSum)
	one := fn.Emit(bLoop, mir.OpConstInt, 3, 1, "", 0, 6)
	nextSum := fn.Emit(bLoop, mir.OpAdd, 3, 0, "", 0, 6, sumPhi, one)
	mAfterPreempt := fn.Emit(bLoop, mir.OpPreemptCheck, 1, 0, "", mir.FlagBoundedLoop, 7, mLoop)
	cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 8, nextSum, pN)
	fn.SetBranch(bLoop, cond, bLoop, bExit)
	fn.Args[fn.Values[mLoop].ArgOff+1] = mAfterPreempt
	fn.Args[fn.Values[sumPhi].ArgOff+1] = nextSum

	fn.SetReturn(bExit, nextSum, mAfterPreempt)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.preemptHotLoop", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.allocTmp", IsExternal: true, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.useTmp", IsExternal: true, ParamTypes: []hir.TypeID{4}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	// Verify OpPreemptCheck was lowered into preempt.slow containing __llgo2_gc_safepoint
	// AND zero OpStore instructions exist in the hot loop block itself!
	foundSlow := false
	for _, b := range lfn.Blocks {
		if b.Label == "loop" {
			for _, vid := range b.Values {
				if lfn.Values[vid].Op == mir.OpStore {
					t.Fatalf("FPD-015 violation: GC dead-slot nulling OpStore leaked into hot loop block instead of preempt.slow!\n%s", lfn.Format())
				}
				if lfn.Values[vid].Op == mir.OpPreemptCheck {
					t.Fatalf("FPD-015 violation: unlowered OpPreemptCheck remained before LowerGCShadow!\n%s", lfn.Format())
				}
			}
		}
		if b.Label == "preempt.slow" {
			for _, vid := range b.Values {
				if lfn.Values[vid].Op == mir.OpCall && lfn.Values[vid].AuxSym == "__llgo2_gc_safepoint" {
					foundSlow = true
				}
			}
		}
	}
	if !foundSlow {
		t.Fatalf("expected preempt.slow block calling __llgo2_gc_safepoint:\n%s", lfn.Format())
	}
}

// TestFPD015_GCShadowUnwrapsHomogeneousBasePhiToZeroLoopRootStore verifies that
// a loop-carried interior pointer OpPhi(OpPtrIndex(base, i0), OpPtrIndex(base, i1))
// unwraps to the dominating base pointer (which is already rooted once before the
// loop) and emits ZERO per-iteration GC slot stores inside the hot loop block.
func TestFPD015_GCShadowUnwrapsHomogeneousBasePhiToZeroLoopRootStore(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.interiorPhiLoop", spec)
	b0 := mir.BlockID(0)
	bLoop := fn.NewBlock("loop")
	bExit := fn.NewBlock("exit")

	m := mir.ValueID(0)
	pN := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	base := fn.Emit(b0, mir.OpCall, 4, 0, "pkg.allocBuf", 0, 2, m)
	m = base
	z0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 3)
	p0 := fn.Emit(b0, mir.OpPtrIndex, 3, 0, "", 0, 3, base, z0)
	fn.SetJump(b0, bLoop)

	mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, m, m)
	idxPhi := fn.Emit(bLoop, mir.OpPhi, 3, 0, "", 0, 4, z0, z0)
	curPhi := fn.Emit(bLoop, mir.OpPhi, 4, 0, "", 0, 4, p0, p0)
	mSP := fn.Emit(bLoop, mir.OpCall, 1, 0, "pkg.safepoint", 0, 5, mLoop)
	v := fn.Emit(bLoop, mir.OpLoad, 3, 0, "", 0, 6, curPhi, mSP)
	one := fn.Emit(bLoop, mir.OpConstInt, 3, 1, "", 0, 7)
	nextIdx := fn.Emit(bLoop, mir.OpAdd, 3, 0, "", 0, 7, idxPhi, one)
	nextPtr := fn.Emit(bLoop, mir.OpPtrIndex, 3, 0, "", 0, 8, base, nextIdx)
	cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 9, nextIdx, pN)
	fn.SetBranch(bLoop, cond, bLoop, bExit)
	fn.Args[fn.Values[mLoop].ArgOff+1] = mSP
	fn.Args[fn.Values[idxPhi].ArgOff+1] = nextIdx
	fn.Args[fn.Values[curPhi].ArgOff+1] = nextPtr

	fn.SetReturn(bExit, v, mSP)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.interiorPhiLoop", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.allocBuf", IsExternal: true, ResultTypes: []hir.TypeID{4}},
			{Sym: "pkg.safepoint", IsExternal: true},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	// Only 1 GC slot (for base, stored once in b0) and ZERO OpStore in bLoop!
	for _, b := range lfn.Blocks {
		if b.Label == "loop" {
			for _, vid := range b.Values {
				if lfn.Values[vid].Op == mir.OpStore {
					t.Fatalf("FPD-015 violation: homogeneous-base interior OpPhi caused redundant GC slot OpStore inside loop!\n%s", lfn.Format())
				}
			}
		}
	}
}

// TestFPD015_NonGCExitOnlyLocalSkipsLoopHeaderPhi verifies that a non-GC local
// (pd == 0) stored in a cold loop branch and loaded ONLY on a loop exit (e.g.
// coroutine suspend save) does NOT introduce a dead-in-loop OpPhi at the loop header.
func TestFPD015_NonGCExitOnlyLocalSkipsLoopHeaderPhi(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                  // 0
		{Kind: hir.TypeVoid},                     // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},  // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8}, // 3
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.exitOnlyNoGC", spec)
	b0 := mir.BlockID(0)
	bLoop := fn.NewBlock("loop")
	bStore := fn.NewBlock("cold_store")
	bBack := fn.NewBlock("back")
	bExit := fn.NewBlock("exit")

	m := mir.ValueID(0)
	pN := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	aIdx := fn.Emit(b0, mir.OpAlloc, 3, 0, "idx", mir.FlagNoScan, 1, m)
	m = aIdx
	aExitOnly := fn.Emit(b0, mir.OpAlloc, 3, 0, "exitOnly", mir.FlagNoScan, 1, m)
	m = aExitOnly
	fn.SetJump(b0, bLoop)

	mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, m, m)
	idx := fn.Emit(bLoop, mir.OpLoad, 3, 0, "", 0, 2, aIdx, mLoop)
	cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 2, idx, pN)
	bBody := fn.NewBlock("body")
	fn.SetBranch(bLoop, cond, bBody, bExit)

	zero := fn.Emit(bBody, mir.OpConstInt, 3, 0, "", 0, 3)
	isZero := fn.Emit(bBody, mir.OpCmpEq, 2, 0, "", 0, 3, idx, zero)
	fn.SetBranch(bBody, isZero, bStore, bBack)

	// bStore writes aExitOnly inside the loop, but NEVER loads it inside the loop!
	c42 := fn.Emit(bStore, mir.OpConstInt, 3, 42, "", 0, 4)
	mStore := fn.Emit(bStore, mir.OpStore, 1, 0, "", 0, 4, aExitOnly, c42, mLoop)
	fn.SetJump(bStore, bBack)

	mBack := fn.Emit(bBack, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, mLoop, mStore)
	one := fn.Emit(bBack, mir.OpConstInt, 3, 1, "", 0, 5)
	inc := fn.Emit(bBack, mir.OpAdd, 3, 0, "", 0, 5, idx, one)
	mBack = fn.Emit(bBack, mir.OpStore, 1, 0, "", 0, 5, aIdx, inc, mBack)
	fn.SetJump(bBack, bLoop)
	fn.Args[fn.Values[mLoop].ArgOff+1] = mBack

	// bExit (outside the loop!) is the ONLY place that loads aExitOnly.
	out := fn.Emit(bExit, mir.OpLoad, 3, 0, "", 0, 6, aExitOnly, mLoop)
	fn.SetReturn(bExit, out, mLoop)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.exitOnlyNoGC", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	// bLoop MUST have ONLY 1 non-mem OpPhi (idx); exitOnly MUST NOT get a loop-header OpPhi!
	nonMemPhis := 0
	for _, vid := range lfn.Blocks[bLoop].Values {
		v := &lfn.Values[vid]
		if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) == 0 {
			nonMemPhis++
		}
	}
	if nonMemPhis != 1 {
		t.Fatalf("expected exactly 1 non-mem OpPhi (idx) at bLoop (exitOnly deferred), got %d\n%s", nonMemPhis, lfn.Format())
	}
}

// TestFPD015_ValueReturningSwitchWithPanicDefaultInlines verifies that a
// value-returning callee with a `default: OpPanic; TermReturn(NoValue)` block
// (standard Go compiler pattern for exhaustive switch-with-panic helpers like
// typed memory readers) is NOT rejected by sawValRet && sawVoidRet and inlines
// cleanly into its caller with the panic block lowered to TermUnreachable.
func TestFPD015_ValueReturningSwitchWithPanicDefaultInlines(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint64, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 4
		{Kind: hir.TypeString, Size: 16, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	// Callee: func readSized(v uint64, sz int64) uint64 {
	//   if sz == 4 { return v }
	//   panic("bad size") // emits cbPanic(OpPanic; jmp cbExit) -> cbExit(TermReturn NoValue)
	// }
	// Go's SSA-to-MIR builder places the dead `ret <NoValue>` in a separate exit block
	// reachable ONLY from the panic block (matching wasmvm/internal/engine/memory.read).
	callee := mir.NewFunc("pkg.readSized", spec)
	cb0 := mir.BlockID(0)
	cbOk := callee.NewBlock("sz4")
	cbPanic := callee.NewBlock("bad")
	cbDeadExit := callee.NewBlock("dead_exit")
	cm := mir.ValueID(0)
	cpV := callee.Emit(cb0, mir.OpParam, 3, 0, "", 0, 1)
	cpSz := callee.Emit(cb0, mir.OpParam, 4, 1, "", 0, 1)
	c4 := callee.Emit(cb0, mir.OpConstInt, 4, 4, "", 0, 2)
	is4 := callee.Emit(cb0, mir.OpCmpEq, 2, 0, "", 0, 2, cpSz, c4)
	callee.SetBranch(cb0, is4, cbOk, cbPanic)

	callee.SetReturn(cbOk, cpV, cm)

	msg := callee.Emit(cbPanic, mir.OpConstString, 5, 0, "bad size", 0, 3)
	cmP := callee.Emit(cbPanic, mir.OpPanic, 1, 0, "", 0, 3, msg, cm)
	callee.SetJump(cbPanic, cbDeadExit)
	callee.SetReturn(cbDeadExit, mir.NoValue, cmP)

	// Caller: func loadVal(v uint64, sz int64) uint64 { return readSized(v, sz) }
	caller := mir.NewFunc("pkg.loadVal", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pV := caller.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	pSz := caller.Emit(b0, mir.OpParam, 4, 1, "", 0, 1)
	res := caller.Emit(b0, mir.OpCall, 3, 0, "pkg.readSized", 0, 2, pV, pSz, m)
	caller.SetReturn(b0, res, res)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.readSized", ParamTypes: []hir.TypeID{3, 4}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.loadVal", ParamTypes: []hir.TypeID{3, 4}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{callee, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lCaller := low.Funcs[1]
	if err := mir.Verify(lCaller); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lCaller.Format())
	}
	for i := range lCaller.Values {
		v := &lCaller.Values[i]
		if v.Op == mir.OpCall && v.AuxSym == "pkg.readSized" {
			t.Fatalf("FPD-015 violation: value-returning callee with post-panic void return failed to inline!\n%s", lCaller.Format())
		}
	}
}

// TestFPD015_StripMinedPreemptCheckElidedAtO2PreservedAtO0 verifies that an
// OpPreemptCheck tagged with AuxInt > 0 by mir/pass StripMining (proven call-free
// countable inner loop) is elided at OptO2 (matching LLVM cshim_emit.cpp:2113)
// so zero __llgo2_gc_safepoint calls and zero GC shadow-stack root stores are
// emitted for that loop, while AuxInt == 0 or OptO0 preserves the poll.
func TestFPD015_StripMinedPreemptCheckElidedAtO2PreservedAtO0(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	buildUnit := func(auxInt int64) *backend.Unit {
		fn := mir.NewFunc("pkg.stripLoop", spec)
		b0 := mir.BlockID(0)
		bLoop := fn.NewBlock("loop")
		bExit := fn.NewBlock("exit")
		m := mir.ValueID(0)
		pPtr := fn.Emit(b0, mir.OpParam, 4, 0, "", 0, 1)
		pN := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
		z0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		fn.SetJump(b0, bLoop)

		mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, m, m)
		iPhi := fn.Emit(bLoop, mir.OpPhi, 3, 0, "", 0, 2, z0, z0)
		mP := fn.Emit(bLoop, mir.OpPreemptCheck, 1, auxInt, "", mir.FlagInLoop, 3, mLoop)
		el := fn.Emit(bLoop, mir.OpPtrIndex, 3, 0, "", 0, 4, pPtr, iPhi)
		val := fn.Emit(bLoop, mir.OpLoad, 3, 0, "", 0, 4, el, mP)
		one := fn.Emit(bLoop, mir.OpConstInt, 3, 1, "", 0, 5)
		nextI := fn.Emit(bLoop, mir.OpAdd, 3, 0, "", 0, 5, iPhi, one)
		cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 6, nextI, pN)
		fn.SetBranch(bLoop, cond, bLoop, bExit)
		fn.Args[fn.Values[mLoop].ArgOff+1] = mP
		fn.Args[fn.Values[iPhi].ArgOff+1] = nextI
		fn.SetReturn(bExit, val, mP)

		return &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: "pkg.stripLoop", ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}},
			},
			Funcs: []*mir.Func{fn},
		}
	}

	hasSafepoint := func(fn *mir.Func) bool {
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpCall && v.AuxSym == "__llgo2_gc_safepoint" {
				return true
			}
		}
		return false
	}

	// Case 1: AuxInt > 0 at OptO2 -> MUST elide safepoint (and emit zero GC frame push!).
	lowO2 := LowerUnit(buildUnit(4096), UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	if err := mir.Verify(lowO2.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify(O2) failed: %v\n%s", err, lowO2.Funcs[0].Format())
	}
	if hasSafepoint(lowO2.Funcs[0]) {
		t.Fatalf("FPD-015 violation: strip-mined OpPreemptCheck (AuxInt=4096) was NOT elided at OptO2!\n%s", lowO2.Funcs[0].Format())
	}

	// Case 2: AuxInt > 0 at OptO0 -> MUST preserve safepoint.
	lowO0 := LowerUnit(buildUnit(4096), UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO0},
		EnableSmallInline: false,
		EnableGCShadow:    true,
	})
	if err := mir.Verify(lowO0.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify(O0) failed: %v", err)
	}
	if !hasSafepoint(lowO0.Funcs[0]) {
		t.Fatalf("expected OpPreemptCheck preserved at OptO0")
	}

	// Case 3: AuxInt == 0 at OptO2 -> MUST preserve safepoint.
	lowZero := LowerUnit(buildUnit(0), UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	if err := mir.Verify(lowZero.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify(AuxInt=0) failed: %v", err)
	}
	if !hasSafepoint(lowZero.Funcs[0]) {
		t.Fatalf("expected non-strip-mined OpPreemptCheck (AuxInt=0) preserved at OptO2")
	}
}

// TestFPD015_UnsignedRotateBitOrElidesShiftBoundsGuards verifies that Go's
// standard unsigned rotate idiom `x<<s | x>>(W-s)` where `s = uint(k) & (W-1)`
// (used by math/bits.RotateLeft32/64 and RotateRight32/64) lowers without any
// OpSelect / shift-bounds comparisons by rewriting the complementary shift count
// to `(-s) & (W-1)` (exact for all s in [0, W-1], including s == 0).
func TestFPD015_UnsignedRotateBitOrElidesShiftBoundsGuards(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint32, Size: 4, Align: 4}, // 3
		{Kind: hir.TypeUint64, Size: 8, Align: 8}, // 4
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 5
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.rotl32", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pX := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	pK := fn.Emit(b0, mir.OpParam, 5, 1, "", 0, 1)
	kU := fn.Emit(b0, mir.OpConvert, 4, 0, "", 0, 2, pK)
	c31 := fn.Emit(b0, mir.OpConstInt, 4, 31, "", 0, 2)
	s := fn.Emit(b0, mir.OpBitAnd, 4, 0, "", 0, 2, kU, c31)
	shL := fn.Emit(b0, mir.OpShl, 3, 0, "", 0, 3, pX, s)
	c32 := fn.Emit(b0, mir.OpConstInt, 4, 32, "", 0, 3)
	rem := fn.Emit(b0, mir.OpSub, 4, 0, "", 0, 3, c32, s)
	shR := fn.Emit(b0, mir.OpShr, 3, 0, "", 0, 3, pX, rem)
	res := fn.Emit(b0, mir.OpBitOr, 3, 0, "", 0, 4, shL, shR)
	fn.SetReturn(b0, res, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.rotl32", ParamTypes: []hir.TypeID{3, 5}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops: OpsOptions{OptLevel: backend.OptO2},
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	// Zero OpSelect / OpCmpGeq shift-bounds guards should remain!
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpSelect || v.Op == mir.OpCmpGeq {
			t.Fatalf("FPD-015 violation: rotate left emitted redundant shift-bounds guard %v!\n%s", v.Op, lfn.Format())
		}
		if (v.Op == mir.OpShl || v.Op == mir.OpShr) && (v.Flags&mir.FlagInBounds) == 0 {
			t.Fatalf("lowered rotate shift missing FlagInBounds: %v\n%s", v.Op, lfn.Format())
		}
	}
}

// TestFPD015_FastPathCallFreeWrapperInlinesDespiteColdSlowCall verifies that a
// medium-sized (50..124 value) fast-path/slow-path wrapper (e.g. a switch-based
// leaf fast path paired with a cold slow-path call such as (*Memory).readAccess
// after memory.read has inlined into it) still inlines into its caller because
// its fast path has a call-free path from entry to return.
func TestFPD015_FastPathCallFreeWrapperInlinesDespiteColdSlowCall(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint64, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 4
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Build wrapper (~60 values, >48 old limit, <=124 leaf limit) with:
	//   if p == nil { fast switch-like pure chain returning uint64 } else { return slowCall(p) }
	wrapper := mir.NewFunc("pkg.readAccess", spec)
	wb0 := mir.BlockID(0)
	wbFast := wrapper.NewBlock("fast")
	wbSlow := wrapper.NewBlock("slow")
	wm := mir.ValueID(0)
	wpPtr := wrapper.Emit(wb0, mir.OpParam, 5, 0, "", 0, 1)
	wpX := wrapper.Emit(wb0, mir.OpParam, 3, 1, "", 0, 1)
	nilP := wrapper.Emit(wb0, mir.OpConstNil, 5, 0, "", 0, 1)
	isNil := wrapper.Emit(wb0, mir.OpCmpEq, 2, 0, "", 0, 1, wpPtr, nilP)
	wrapper.SetBranch(wb0, isNil, wbFast, wbSlow)

	// Pad wbFast with pure arithmetic to simulate an already-inlined leaf (~56 values total).
	acc := wpX
	for k := 0; k < 24; k++ {
		c := wrapper.Emit(wbFast, mir.OpConstInt, 3, int64(k+1), "", 0, uint32(k+2))
		acc = wrapper.Emit(wbFast, mir.OpAdd, 3, 0, "", 0, uint32(k+2), acc, c)
	}
	wrapper.SetReturn(wbFast, acc, wm)

	slowRes := wrapper.Emit(wbSlow, mir.OpCall, 3, 0, "pkg.sharedLoad", 0, 30, wpPtr, wm)
	wrapper.SetReturn(wbSlow, slowRes, slowRes)

	// Caller invokes pkg.readAccess.
	caller := mir.NewFunc("pkg.memLoad", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pPtr := caller.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pX := caller.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	r := caller.Emit(b0, mir.OpCall, 3, 0, "pkg.readAccess", 0, 2, pPtr, pX, m)
	caller.SetReturn(b0, r, r)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.readAccess", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.memLoad", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.sharedLoad", IsExternal: true, ParamTypes: []hir.TypeID{5}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{wrapper, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lCaller := low.Funcs[1]
	if err := mir.Verify(lCaller); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lCaller.Format())
	}
	for i := range lCaller.Values {
		v := &lCaller.Values[i]
		if v.Op == mir.OpCall && v.AuxSym == "pkg.readAccess" {
			t.Fatalf("FPD-015 violation: fast-path call-free wrapper (len=%d vals, 1 cold call) failed to inline!\n%s", len(wrapper.Values), lCaller.Format())
		}
	}
}

// TestFPD015_SmallAllocFastPathWrapperInlinesTopDown verifies that a small
// 3-call fast-path/slow-path dispatch wrapper holding a small entry alloca
// (<= 32B, e.g. for a multi-return call on the cold slow path) is eligible
// for Round-0 top-down inlining BEFORE its fast/slow callees bloat it past
// the block limit, so its fast-path leaf subsequently inlines into the caller.
func TestFPD015_SmallAllocFastPathWrapperInlinesTopDown(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint64, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},  // 4
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 5: *uint64
		{Kind: hir.TypeStruct, Size: 24, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 4, Offset: 8},
			{Type: 4, Offset: 16},
		}}, // 6: 24-byte multi-return tuple slot
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Fast leaf with 17 blocks (<= 18 non-unreach limit, so if it inlined into
	// wrapper first, wrapper would reach 20 blocks > 18 and stop inlining!).
	fastLeaf := mir.NewFunc("pkg.fastLeaf", spec)
	fl0 := mir.BlockID(0)
	flm := mir.ValueID(0)
	flX := fastLeaf.Emit(fl0, mir.OpParam, 3, 0, "", 0, 1)
	curB := fl0
	for k := 0; k < 8; k++ {
		bHit := fastLeaf.NewBlock("hit")
		bNext := fastLeaf.NewBlock("next")
		ck := fastLeaf.Emit(curB, mir.OpConstInt, 3, int64(k+1), "", 0, uint32(k+2))
		eq := fastLeaf.Emit(curB, mir.OpCmpEq, 2, 0, "", 0, uint32(k+2), flX, ck)
		fastLeaf.SetBranch(curB, eq, bHit, bNext)
		retv := fastLeaf.Emit(bHit, mir.OpAdd, 3, 0, "", 0, uint32(k+2), flX, ck)
		fastLeaf.SetReturn(bHit, retv, flm)
		curB = bNext
	}
	fastLeaf.SetReturn(curB, flX, flm)

	// Wrapper: 1 small 24B entry alloca (escapes to external slow call so mem2reg keeps it),
	// 3 calls total (fastLeaf on fast path, slowFill + slowCheck on slow path).
	wrapper := mir.NewFunc("pkg.dispatch3", spec)
	wb0 := mir.BlockID(0)
	wbFast := wrapper.NewBlock("fast")
	wbSlow := wrapper.NewBlock("slow")
	wm := mir.ValueID(0)
	wpPtr := wrapper.Emit(wb0, mir.OpParam, 5, 0, "", 0, 1)
	wpX := wrapper.Emit(wb0, mir.OpParam, 3, 1, "", 0, 1)
	slot := wrapper.Emit(wb0, mir.OpAlloc, 6, 0, "res", 0, 1, wm)
	wm = slot
	nilP := wrapper.Emit(wb0, mir.OpConstNil, 5, 0, "", 0, 2)
	isNil := wrapper.Emit(wb0, mir.OpCmpEq, 2, 0, "", 0, 2, wpPtr, nilP)
	wrapper.SetBranch(wb0, isNil, wbFast, wbSlow)

	fRes := wrapper.Emit(wbFast, mir.OpCall, 3, 0, "pkg.fastLeaf", 0, 3, wpX, wm)
	wrapper.SetReturn(wbFast, fRes, fRes)

	mS1 := wrapper.Emit(wbSlow, mir.OpCall, 1, 0, "pkg.slowFill", 0, 4, wpPtr, slot, wm)
	fa0 := wrapper.Emit(wbSlow, mir.OpFieldAddr, 6, 0, "", 0, 5, slot)
	sv := wrapper.Emit(wbSlow, mir.OpLoad, 3, 0, "", 0, 5, fa0, mS1)
	mS2 := wrapper.Emit(wbSlow, mir.OpCall, 1, 0, "pkg.slowCheck", 0, 6, sv, mS1)
	wrapper.SetReturn(wbSlow, sv, mS2)

	// Caller invokes wrapper.
	caller := mir.NewFunc("pkg.hotCaller", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pPtr := caller.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pX := caller.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	res := caller.Emit(b0, mir.OpCall, 3, 0, "pkg.dispatch3", 0, 2, pPtr, pX, m)
	caller.SetReturn(b0, res, res)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.fastLeaf", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.dispatch3", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.hotCaller", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.slowFill", IsExternal: true, ParamTypes: []hir.TypeID{5, 6}},
			{Sym: "pkg.slowCheck", IsExternal: true, ParamTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fastLeaf, wrapper, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lCaller := low.Funcs[2]
	if err := mir.Verify(lCaller); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lCaller.Format())
	}
	for i := range lCaller.Values {
		v := &lCaller.Values[i]
		if v.Op == mir.OpCall && (v.AuxSym == "pkg.dispatch3" || v.AuxSym == "pkg.fastLeaf") {
			t.Fatalf("FPD-015 violation: small-alloca 3-call wrapper (%s) failed to inline top-down into caller!\n%s", v.AuxSym, lCaller.Format())
		}
	}
}

// TestFPD015_CallIndirectSkipsFnPtrCodeRoot verifies that LowerGCShadow does
// NOT treat args[0] (the static machine-code function pointer) of OpCallIndirect
// as a GC heap root, while still properly rooting heap receiver args[1:] across
// the call safepoint (caller-rooted-args ABI).
func TestFPD015_CallIndirectSkipsFnPtrCodeRoot(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 2
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: *int64 (heap obj)
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 4: unsafe.Pointer (fnPtr)
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.callIface", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pSlot := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1) // pointer holding recv
	pVtab := fn.Emit(b0, mir.OpParam, 4, 1, "", 0, 1) // pointer holding fnPtr
	// Load fnPtr and recv inside the function (non-OpParam so gcshadow considers rooting them).
	fnPtr := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 2, pVtab, m)
	recv := fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 2, pSlot, m)
	res := fn.Emit(b0, mir.OpCallIndirect, 2, 0, "", 0, 3, fnPtr, recv, m)
	fn.SetReturn(b0, res, res)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.callIface", ParamTypes: []hir.TypeID{3, 4}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:            OpsOptions{OptLevel: backend.OptO2},
		EnableGCShadow: true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}
	// Expect exactly 1 GC root slot (for recv) — fnPtr (code addr) MUST NOT be rooted!
	for _, b := range lfn.Blocks {
		for _, vid := range b.Values {
			v := &lfn.Values[vid]
			if v.Op == mir.OpAlloc && v.AuxSym == ".gc.frame" {
				ftd := low.Types[v.Type]
				if len(ftd.Fields) < 4 {
					t.Fatalf("unexpected .gc.frame layout: %+v", ftd)
				}
				slotsArr := low.Types[ftd.Fields[3].Type]
				if slotsArr.Len != 1 {
					t.Fatalf("FPD-015 violation: OpCallIndirect rooted fnPtr code address! expected nslots=1 (recv only), got %d\n%s", slotsArr.Len, lfn.Format())
				}
				return
			}
		}
	}
	t.Fatalf("expected .gc.frame with 1 slot for recv:\n%s", lfn.Format())
}

// TestFPD015_LocalAllocaElidesWriteBarrierAndPromotes verifies that a
// non-escaping local stack OpAlloc written via OpWriteBarrier (or accompanied
// by llgo2.wb_ptr) is NOT marked escaped by mem2reg: the redundant stack write
// barrier is elided and the alloca promotes cleanly to SSA registers.
func TestFPD015_LocalAllocaElidesWriteBarrierAndPromotes(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 2
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: *int64
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 8},
		}}, // 4: 2-ptr struct
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[4] = backend.TypeGCInfo{PtrData: 16, Bitmap: 3}

	fn := mir.NewFunc("pkg.localWB", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pA := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	pB := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	a := fn.Emit(b0, mir.OpAlloc, 4, 0, "localPair", 0, 2, m)
	m = a
	fa0 := fn.Emit(b0, mir.OpFieldAddr, 4, 0, "", 0, 3, a)
	fa1 := fn.Emit(b0, mir.OpFieldAddr, 4, 1, "", 0, 3, a)
	m = fn.Emit(b0, mir.OpWriteBarrier, 1, 0, "", 0, 4, fa0, pA, m)
	m = fn.Emit(b0, mir.OpIntrinsic, 1, -1, "llgo2.wb_ptr", 0, 5, fa1, pB, m)
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 5, fa1, pB, m)
	v0 := fn.Emit(b0, mir.OpLoad, 3, 0, "", 0, 6, fa0, m)
	fn.SetReturn(b0, v0, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.localWB", ParamTypes: []hir.TypeID{3, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:            OpsOptions{OptLevel: backend.OptO2},
		EnableGCShadow: true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == "localPair" {
			t.Fatalf("FPD-015 violation: local non-escaping OpAlloc blocked from mem2reg by OpWriteBarrier/llgo2.wb_ptr!\n%s", lfn.Format())
		}
		if v.Op == mir.OpWriteBarrier || (v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.wb_ptr") {
			t.Fatalf("FPD-015 violation: redundant write barrier %v survived on promoted stack alloca!\n%s", v.Op, lfn.Format())
		}
	}
}

// TestFPD015_TupleAllocaPromotesToSSAWithZeroStackSlot verifies that a
// non-escaping multi-return TypeTuple alloca (e.g. `([]byte, bool)` 32 bytes,
// produced when a multi-return helper inlines into its caller) promotes cleanly
// to SSA in mem2reg with zero surviving stack OpAlloc and zero GC range roots.
func TestFPD015_TupleAllocaPromotesToSSAWithZeroStackSlot(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                   // 0
		{Kind: hir.TypeVoid},                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},   // 2
		{Kind: hir.TypeUint8, Size: 1, Align: 1},  // 3
		{Kind: hir.TypeSlice, Elem: 3, Size: 24, Align: 8}, // 4: []byte
		{Kind: hir.TypeTuple, Size: 32, Align: 8, Fields: []hir.FieldDesc{
			{Type: 4, Offset: 0},
			{Type: 2, Offset: 24},
		}}, // 5: ([]byte, bool)
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.tupleSlot", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pSlice := fn.Emit(b0, mir.OpParam, 4, 0, "", 0, 1)
	pOk := fn.Emit(b0, mir.OpParam, 2, 1, "", 0, 1)
	slot := fn.Emit(b0, mir.OpAlloc, 5, 0, "ret.tuple", 0, 2, m)
	m = slot
	packed := fn.Emit(b0, mir.OpPackTuple, 5, 0, "", 0, 3, pSlice, pOk)
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 3, slot, packed, m)
	loaded := fn.Emit(b0, mir.OpLoad, 5, 0, "", 0, 4, slot, m)
	okVal := fn.Emit(b0, mir.OpExtractTuple, 2, 1, "", 0, 5, loaded)
	fn.SetReturn(b0, okVal, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.tupleSlot", ParamTypes: []hir.TypeID{4, 2}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:            OpsOptions{OptLevel: backend.OptO2},
		EnableGCShadow: true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym == "ret.tuple" {
			t.Fatalf("FPD-015 violation: 32-byte TypeTuple alloca was NOT promoted to SSA!\n%s", lfn.Format())
		}
	}
}

// TestFPD015_Mem2RegPreservesMapTypeIDFailClosed verifies that Mem2Reg NEVER
// replaces a typed hir.TypeMap (or TypeChan / TypeSignature / mismatched pointer)
// alloca load with a value of a DIFFERENT hir.TypeID (e.g. unsafe.Pointer from
// a generic parameter), because downstream LowerOps (OpMapGet/Set/Delete/Iter)
// inspects the operand's hir.TypeID to emit the runtime RTTI map type descriptor.
func TestFPD015_Mem2RegPreservesMapTypeIDFailClosed(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                   // 0
		{Kind: hir.TypeVoid},                                      // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                   // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                  // 3
		{Kind: hir.TypeString, Size: 16, Align: 8},                // 4
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},              // 5: unsafe.Pointer
		{Kind: hir.TypeMap, Key: 4, Elem: 3, Size: 8, Align: 8},   // 6: map[string]int64
		{Kind: hir.TypeTuple, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 2, Offset: 8},
		}}, // 7: (int64, bool)
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.genericMapLookup", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	// Generic parameter arrives as unsafe.Pointer (TypeID 5), stored into a
	// concrete map[string]int64 local alloca (TypeID 6) before OpMapGet.
	pRaw := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pKey := fn.Emit(b0, mir.OpParam, 4, 1, "", 0, 1)
	aMap := fn.Emit(b0, mir.OpAlloc, 6, 0, "items", 0, 2, m)
	m = aMap
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 2, aMap, pRaw, m)
	mVal := fn.Emit(b0, mir.OpLoad, 6, 0, "", 0, 3, aMap, m)
	mg := fn.Emit(b0, mir.OpMapGet, 7, 1, "", 0, 4, mVal, pKey, m)
	m = mg
	v0 := fn.Emit(b0, mir.OpExtractTuple, 3, 0, "", 0, 5, mg)
	fn.SetReturn(b0, v0, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.genericMapLookup", ParamTypes: []hir.TypeID{5, 4}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	foundCall := false
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpCall && (v.AuxSym == "runtime.mapaccess2_faststr" || v.AuxSym == "runtime.mapaccess2") {
			foundCall = true
			args := lfn.ValueArgs(mir.ValueID(i))
			if len(args) < 1 {
				t.Fatalf("mapaccess call missing map type descriptor arg")
			}
			tdArg := &lfn.Values[args[0]]
			if tdArg.Op == mir.OpConstNil {
				t.Fatalf("SOUNDNESS BUG: Mem2Reg erased hir.TypeMap TypeID, causing %s to receive NULL map type descriptor!\n%s", v.AuxSym, lfn.Format())
			}
		}
	}
	if !foundCall {
		t.Fatalf("expected runtime.mapaccess2* call in lowered MIR\n%s", lfn.Format())
	}
}

// TestFPD015_GCShadowDoesNotCollapseLoopCarriedPhiToInLoopAlloc reproduces the
// loop-carried phi counterexample for unwrapHomogeneousBase:
//   bLoop: H = phi(nil, q); q = HeapAlloc(); if i==0 { J = q } else { J = H };
//   GC(); use(J); use(q)
// On iteration 2, J holds iteration 1's allocation while q holds iteration 2's
// allocation. unwrapHomogeneousBase MUST NOT collapse J to q (which would drop
// iteration 1's GC root across GC()).
func TestFPD015_GCShadowDoesNotCollapseLoopCarriedPhiToInLoopAlloc(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.loopCarriedPhiGC", spec)
	b0 := mir.BlockID(0)
	bLoop := fn.NewBlock("loop")
	bThen := fn.NewBlock("then")
	bElse := fn.NewBlock("else")
	bJoin := fn.NewBlock("join")
	bExit := fn.NewBlock("exit")

	m0 := mir.ValueID(0)
	pN := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	cZero := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	cOne := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	nilPtr := fn.Emit(b0, mir.OpConstNil, 4, 0, "", 0, 1)
	fn.SetJump(b0, bLoop)

	// bLoop: Preds = [b0, bJoin]
	mLoop := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, m0, m0)
	iPhi := fn.Emit(bLoop, mir.OpPhi, 3, 0, "", 0, 2, cZero, cZero)
	hPhi := fn.Emit(bLoop, mir.OpPhi, 4, 0, "", 0, 2, nilPtr, nilPtr)
	q := fn.Emit(bLoop, mir.OpHeapAlloc, 4, 0, "", 0, 3, mLoop)
	mQ := q
	isZero := fn.Emit(bLoop, mir.OpCmpEq, 2, 0, "", 0, 4, iPhi, cZero)
	fn.SetBranch(bLoop, isZero, bThen, bElse)

	fn.SetJump(bThen, bJoin)
	fn.SetJump(bElse, bJoin)

	// bJoin: Preds = [bThen, bElse]; J = phi(q, H)
	jPhi := fn.Emit(bJoin, mir.OpPhi, 4, 0, "", 0, 5, q, hPhi)
	mAfterGC := fn.Emit(bJoin, mir.OpCall, 1, 0, "runtime.GC", 0, 6, mQ)
	// Use BOTH J and q after GC so BOTH allocations must be distinctly rooted!
	vJ := fn.Emit(bJoin, mir.OpLoad, 3, 0, "", 0, 7, jPhi, mAfterGC)
	vQ := fn.Emit(bJoin, mir.OpLoad, 3, 0, "", 0, 8, q, mAfterGC)
	sum := fn.Emit(bJoin, mir.OpAdd, 3, 0, "", 0, 8, vJ, vQ)
	nextI := fn.Emit(bJoin, mir.OpAdd, 3, 0, "", 0, 9, iPhi, cOne)
	cont := fn.Emit(bJoin, mir.OpCmpLt, 2, 0, "", 0, 10, nextI, pN)
	fn.SetBranch(bJoin, cont, bLoop, bExit)

	// Patch bLoop backedge phis.
	fn.Args[fn.Values[mLoop].ArgOff+1] = mAfterGC
	fn.Args[fn.Values[iPhi].ArgOff+1] = nextI
	fn.Args[fn.Values[hPhi].ArgOff+1] = q

	fn.SetReturn(bExit, sum, mAfterGC)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("input MIR invalid: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.loopCarriedPhiGC", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "runtime.GC", IsExternal: true},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:            OpsOptions{OptLevel: backend.OptO2},
		EnableGCShadow: true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("LowerUnit produced invalid MIR: %v\n%s", err, lfn.Format())
	}

	// Verify that the join OpPhi J (holding the previous iteration's allocation
	// on iteration >= 2) is explicitly stored into .gc.frame.slots[] rather than
	// being collapsed to q!
	storedJPhi := false
	for _, b := range lfn.Blocks {
		if b.Label != "join" {
			continue
		}
		var lJPhi mir.ValueID = mir.NoValue
		for _, vid := range b.Values {
			v := &lfn.Values[vid]
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) == 0 && v.Type == 4 {
				lJPhi = vid
			}
			if v.Op == mir.OpStore && lJPhi != mir.NoValue {
				args := lfn.ValueArgs(vid)
				if len(args) >= 2 && args[1] == lJPhi {
					storedJPhi = true
				}
			}
		}
	}
	if !storedJPhi {
		t.Fatalf("P1 GC SOUNDNESS BUG: loop-carried phi J was NOT rooted in .gc.frame before runtime.GC() (collapsed to in-loop alloc q)!\n%s",
			lfn.Format())
	}
}

// TestFPD015_Mem2RegPreservesPtrTypeIDOnPtrIndexToFuncPtr reproduces the
// TypeSignature pointer counterexample:
//   F = func(), a = Alloc(*F), x = PtrIndex<F>(base, 0), Store(a, x),
//   p = Load<*F>(a), ForeignCall is_nonnull(p)
// Substituting x directly for p would replace TypeID *F with F (TypeSignature),
// causing backend ForeignCall lowering to dereference the function cell instead
// of passing the pointer. Promoted SSA value MUST retain exact TypeID == *F.
func TestFPD015_Mem2RegPreservesPtrTypeIDOnPtrIndexToFuncPtr(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 2
		{Kind: hir.TypeSignature, Size: 8, Align: 8},        // 3: F = func()
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *F
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.funcPtrForeign", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pBase := fn.Emit(b0, mir.OpParam, 4, 0, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 2, 0, "", 0, 1)
	a := fn.Emit(b0, mir.OpAlloc, 4, 0, "pSlot", 0, 2, m)
	m = a
	// OpPtrIndex carries element type F (3), producing a *F runtime pointer.
	x := fn.Emit(b0, mir.OpPtrIndex, 3, 0, "", 0, 3, pBase, c0)
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 4, a, x, m)
	p := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 5, a, m)
	res := fn.Emit(b0, mir.OpForeignCall, 2, 0, "is_nonnull", 0, 6, p, m)
	m = res
	fn.SetReturn(b0, res, m)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("input MIR invalid: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.funcPtrForeign", ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{2}},
			{Sym: "is_nonnull", IsExternal: true, ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, lfn.Format())
	}

	foundCall := false
	for i := range lfn.Values {
		v := &lfn.Values[i]
		if v.Op == mir.OpForeignCall && v.AuxSym == "is_nonnull" {
			foundCall = true
			args := lfn.ValueArgs(mir.ValueID(i))
			if len(args) < 1 {
				t.Fatalf("missing arg to is_nonnull")
			}
			argTid := lfn.Values[args[0]].Type
			if argTid != 4 {
				t.Fatalf("P1 TYPEID BUG: ForeignCall is_nonnull arg TypeID became %d (%v), want 4 (*F)!\n%s",
					argTid, low.Types[argTid].Kind, lfn.Format())
			}
		}
	}
	if !foundCall {
		t.Fatalf("expected ForeignCall is_nonnull in lowered MIR\n%s", lfn.Format())
	}
}

// TestFPD015_Mem2RegEliminatesDeepTrivialPhiChainOver32 reproduces the >32-step
// trivial-phi resolution counterexample (35 sequential diamonds on a promoted
// alloca where every branch preserves the constant 7).
func TestFPD015_Mem2RegEliminatesDeepTrivialPhiChainOver32(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                  // 0
		{Kind: hir.TypeVoid},                     // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},  // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8}, // 3
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.deepDiamonds35", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)
	pCond := fn.Emit(b0, mir.OpParam, 2, 0, "", 0, 1)
	c7 := fn.Emit(b0, mir.OpConstInt, 3, 7, "", 0, 1)
	a := fn.Emit(b0, mir.OpAlloc, 3, 0, "x", mir.FlagNoScan, 2, m)
	m = a
	m = fn.Emit(b0, mir.OpStore, 1, 0, "", 0, 2, a, c7, m)

	const depth = 36
	// Allocate diamond join blocks in REVERSE BlockID order so eliminateTrivialMem2RegPhis
	// visits p[depth-1] -> p[depth-2] -> ... -> p[0], creating a depth-36 chain in repl[].
	bJoins := make([]mir.BlockID, depth)
	bLefts := make([]mir.BlockID, depth)
	bRights := make([]mir.BlockID, depth)
	for d := depth - 1; d >= 0; d-- {
		bJoins[d] = fn.NewBlock("J")
		bLefts[d] = fn.NewBlock("L")
		bRights[d] = fn.NewBlock("R")
	}
	curBlk := b0
	curMem := m
	for d := 0; d < depth; d++ {
		bLeft, bRight, bJoin := bLefts[d], bRights[d], bJoins[d]
		fn.SetBranch(curBlk, pCond, bLeft, bRight)
		// Store Load(a) back into a on bLeft so IDF places p[d] = phi(p[d-1], p[d-1])
		// at every bJoin[d] without referencing c7 directly!
		lv := fn.Emit(bLeft, mir.OpLoad, 3, 0, "", 0, uint32(10+d), a, curMem)
		mL := fn.Emit(bLeft, mir.OpStore, 1, 0, "", 0, uint32(10+d), a, lv, curMem)
		fn.SetJump(bLeft, bJoin)
		fn.SetJump(bRight, bJoin)
		curMem = fn.Emit(bJoin, mir.OpPhi, 0, 0, "", mir.FlagIsMem, uint32(10+d), mL, curMem)
		curBlk = bJoin
	}
	res := fn.Emit(curBlk, mir.OpLoad, 3, 0, "", 0, 99, a, curMem)
	fn.SetReturn(curBlk, res, curMem)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("input MIR invalid: %v", err)
	}
	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.deepDiamonds35", ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	lfn := low.Funcs[0]
	if err := mir.Verify(lfn); err != nil {
		t.Fatalf("P1 TRIVIAL-PHI DEPTH BUG: mir.Verify failed on %d-deep diamond chain: %v\n%s", depth, err, lfn.Format())
	}
	// Verify ZERO references in block terminators or instruction args point to
	// deleted (zombie) ValueIDs omitted from all block Value lists!
	alive := make(map[mir.ValueID]bool, len(lfn.Values))
	for _, b := range lfn.Blocks {
		for _, vid := range b.Values {
			alive[vid] = true
		}
	}
	for bi, b := range lfn.Blocks {
		if b.RetVal != mir.NoValue && !alive[b.RetVal] {
			t.Fatalf("P1 TRIVIAL-PHI DEPTH BUG: block b%d RetVal v%d points to a DELETED phi (exceeded 32-step resolve cap)!\n%s",
				bi, b.RetVal, lfn.Format())
		}
		if b.Cond != mir.NoValue && !alive[b.Cond] {
			t.Fatalf("P1 TRIVIAL-PHI DEPTH BUG: block b%d Cond v%d points to a DELETED phi!", bi, b.Cond)
		}
		for _, vid := range b.Values {
			for _, a := range lfn.ValueArgs(vid) {
				if a != mir.NoValue && !alive[a] {
					t.Fatalf("P1 TRIVIAL-PHI DEPTH BUG: inst v%d arg v%d points to a DELETED phi!", vid, a)
				}
			}
		}
	}
}

// TestSmallInlinePreservesMapRTTIMetadata reproduces the wasmvm preview3 P0
// crash where cross-package small-function inlining of MIMEHeader.Get into a
// caller passing a structurally identical map TypeID (either a distinct named
// map like net/http.Header or a duplicate TypeID for net/textproto.MIMEHeader
// whose unit.RTypeRefs slot was never populated) caused lowerMapGet to emit
// OpConstNil (NULL) as the *abi.SwissMapType argument to runtime.mapaccess1_faststr.
func TestSmallInlinePreservesMapRTTIMetadata(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	// Strings table:
	// 0: "", 1: "net/http.Header", 2: "net/textproto.MIMEHeader"
	stringsTbl := []string{"", "net/http.Header", "net/textproto.MIMEHeader"}
	// Types:
	// 1: void, 2: bool, 3: int64, 4: string, 5: unsafe.Pointer,
	// 6: net/http.Header (map[string]int64, never directly OpMapGet'd -> empty RTypeRefs),
	// 7: net/textproto.MIMEHeader copy A (same name as 8, never directly OpMapGet'd -> empty RTypeRefs),
	// 8: net/textproto.MIMEHeader copy B (used in callee OpMapGet -> populated RTypeRefs).
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeString, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeMap, Name: 1, Key: 4, Elem: 3, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeMap, Name: 2, Key: 4, Elem: 3, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeMap, Name: 2, Key: 4, Elem: 3, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[7] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[8] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Callee: MIMEHeader.Get(h tid8, key string) int64 { return h[key] }
	callee := mir.NewFunc("net/textproto.MIMEHeader.Get", spec)
	callee.ParamTypes = []hir.TypeID{8, 4}
	callee.ResultTypes = []hir.TypeID{3}
	cb0 := mir.BlockID(0)
	cm := mir.ValueID(0)
	cpH := callee.Emit(cb0, mir.OpParam, 8, 0, "", 0, 1)
	cpK := callee.Emit(cb0, mir.OpParam, 4, 1, "", 0, 1)
	cmg := callee.Emit(cb0, mir.OpMapGet, 3, 0, "", 0, 2, cpH, cpK, cm)
	callee.SetReturn(cb0, cmg, cmg)

	// Caller 1: passes net/http.Header (tid6) directly into MIMEHeader.Get (tid8).
	caller1 := mir.NewFunc("pkg.callerNamedMap", spec)
	caller1.ParamTypes = []hir.TypeID{6, 4}
	caller1.ResultTypes = []hir.TypeID{3}
	b0 := mir.BlockID(0)
	m1 := mir.ValueID(0)
	p1H := caller1.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)
	p1K := caller1.Emit(b0, mir.OpParam, 4, 1, "", 0, 1)
	c1 := caller1.Emit(b0, mir.OpCall, 3, 0, "net/textproto.MIMEHeader.Get", 0, 2, p1H, p1K, m1)
	caller1.SetReturn(b0, c1, c1)

	// Caller 2: passes duplicate TypeID tid7 (same name as tid8, empty RTypeRefs) into MIMEHeader.Get.
	caller2 := mir.NewFunc("pkg.callerDupTidMap", spec)
	caller2.ParamTypes = []hir.TypeID{7, 4}
	caller2.ResultTypes = []hir.TypeID{3}
	m2 := mir.ValueID(0)
	p2H := caller2.Emit(b0, mir.OpParam, 7, 0, "", 0, 1)
	p2K := caller2.Emit(b0, mir.OpParam, 4, 1, "", 0, 1)
	c2 := caller2.Emit(b0, mir.OpCall, 3, 0, "net/textproto.MIMEHeader.Get", 0, 2, p2H, p2K, m2)
	caller2.SetReturn(b0, c2, c2)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Strings: stringsTbl,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "net/textproto.MIMEHeader.Get", ParamTypes: []hir.TypeID{8, 4}, ResultTypes: []hir.TypeID{3}, AvailableExternally: true},
			{Sym: "pkg.callerNamedMap", ParamTypes: []hir.TypeID{6, 4}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.callerDupTidMap", ParamTypes: []hir.TypeID{7, 4}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{callee, caller1, caller2},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	for _, fn := range low.Funcs {
		if fn == nil {
			continue
		}
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v\n%s", fn.Name, err, fn.Format())
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpCall && strings.HasPrefix(v.AuxSym, "runtime.mapaccess") {
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) < 1 {
					t.Fatalf("%s: %s missing map type descriptor arg", fn.Name, v.AuxSym)
				}
				if fn.Values[args[0]].Op == mir.OpConstNil {
					t.Fatalf("SOUNDNESS BUG: %s passes NULL map type descriptor to %s!\n%s", fn.Name, v.AuxSym, fn.Format())
				}
			}
		}
	}
}
