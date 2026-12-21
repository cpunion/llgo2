package lower

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestAnalyzeTypeAssertFusion_ConcreteSwitchAndNegatives(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                         // 0
		{Kind: hir.TypeVoid},                                            // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                        // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},                         // 3
		{Kind: hir.TypeInterface, Size: 16, Align: 8, HasPointers: true}, // 4: any
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 3, Offset: 8},
		}, Size: 16, Align: 8}, // 5: (int64, bool)
	}

	buildAndLower := func(name string, useNot, valInMiss, sideEffectAfter, multiPredHit bool) *mir.Func {
		fn := mir.NewFunc(name, spec)
		bHit := fn.NewBlock("hit")
		bMiss := fn.NewBlock("miss")
		var bExtra mir.BlockID
		if multiPredHit {
			bExtra = fn.NewBlock("extra")
		}
		pAny := fn.Emit(0, mir.OpParam, 4, 0, "", 0, 1)
		pCond := fn.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
		ta := fn.Emit(0, mir.OpTypeAssert, 5, 2, "ok", 0, 2, pAny, 0)
		valExt := fn.Emit(0, mir.OpExtractTuple, 2, 0, "", 0, 2, ta)
		okExt := fn.Emit(0, mir.OpExtractTuple, 3, 1, "", 0, 2, ta)
		mem := ta
		if sideEffectAfter {
			mem = fn.Emit(0, mir.OpCall, 1, 0, "pkg.sideEffect", 0, 3, ta)
		}
		if useNot {
			notOk := fn.Emit(0, mir.OpNot, 3, 0, "", 0, 2, okExt)
			fn.SetBranch(0, notOk, bMiss, bHit)
		} else {
			fn.SetBranch(0, okExt, bHit, bMiss)
		}
		if multiPredHit {
			// Give bHit a second predecessor via bExtra <- bMiss.
			fn.SetBranch(bMiss, pCond, bExtra, bMiss)
			fn.SetJump(bExtra, bHit)
			c0 := fn.Emit(bHit, mir.OpConstInt, 2, 0, "", 0, 4)
			fn.SetReturn(bHit, c0, mem)
		} else {
			fn.SetReturn(bHit, valExt, mem)
			if valInMiss {
				fn.SetReturn(bMiss, valExt, mem)
			} else {
				c0 := fn.Emit(bMiss, mir.OpConstInt, 2, 0, "", 0, 5)
				fn.SetReturn(bMiss, c0, mem)
			}
		}

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  make([]backend.TypeGCInfo, len(types)),
			Decls: []backend.FuncDecl{
				{Sym: name, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{2}},
				{Sym: "pkg.sideEffect", IsExternal: true},
			},
			Funcs: []*mir.Func{fn},
		}
		low := LowerOps(unit, OpsOptions{OptLevel: backend.OptO3})
		if err := mir.Verify(low.Funcs[0]); err != nil {
			t.Fatalf("%s: mir.Verify failed: %v", name, err)
		}
		return low.Funcs[0]
	}

	hasBlockPrefix := func(fn *mir.Func, pfx string) bool {
		for bi := range fn.Blocks {
			if strings.HasPrefix(fn.Blocks[bi].Label, pfx) {
				return true
			}
		}
		return false
	}

	// Positive 1: standard comma-ok type assert -> fused (no ta.join block).
	if fn := buildAndLower("pkg.taFused", false, false, false, false); hasBlockPrefix(fn, "ta.join") {
		t.Fatalf("expected ta.join eliminated for fused concrete comma-ok OpTypeAssert")
	}
	// Positive 2: inverted `if !ok` -> fused (no ta.join block).
	if fn := buildAndLower("pkg.taFusedNot", true, false, false, false); hasBlockPrefix(fn, "ta.join") {
		t.Fatalf("expected ta.join eliminated for fused `if !ok` OpTypeAssert")
	}
	// Negative 1: value extract used in miss path -> MUST NOT fuse.
	if fn := buildAndLower("pkg.taValInMiss", false, true, false, false); !hasBlockPrefix(fn, "ta.join") {
		t.Fatalf("expected unfused ta.join when val extract is used in miss block")
	}
	// Negative 2: side-effecting call after OpTypeAssert before TermBranch -> MUST NOT fuse.
	if fn := buildAndLower("pkg.taSideEffect", false, false, true, false); !hasBlockPrefix(fn, "ta.join") {
		t.Fatalf("expected unfused ta.join when trailing side-effect precedes branch")
	}
	// Negative 3: hit block has multiple predecessors -> MUST NOT fuse.
	if fn := buildAndLower("pkg.taMultiPredHit", false, false, false, true); !hasBlockPrefix(fn, "ta.join") {
		t.Fatalf("expected unfused ta.join when hit block has multiple predecessors")
	}
}

func TestAnalyzeDominatingAllocStores_AndNegatives(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                       // 0
		{Kind: hir.TypeVoid},                                          // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                      // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},                       // 3
		{Kind: hir.TypeUint8, Size: 1, Align: 1},                      // 4
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, HasPointers: true}, // 5
		{Kind: hir.TypeArray, Elem: 4, Len: 128, Size: 128, Align: 8}, // 6: [128]byte (non-pointer)
		{Kind: hir.TypeStruct, Size: 16, Align: 8, HasPointers: true, Fields: []hir.FieldDesc{
			{Type: 5, Offset: 0},
			{Type: 2, Offset: 8},
		}}, // 7: struct with pointer
	}

	fn := mir.NewFunc("pkg.allocZeroDom", spec)
	bFast := fn.NewBlock("fast")
	bSlow := fn.NewBlock("slow")
	bJoin := fn.NewBlock("join")

	pCond := fn.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	// aDomZero: non-pointer [128]byte only used in bSlow starting with full-slot OpConstNil store -> FlagNoZeroInit!
	aDomZero := fn.Emit(0, mir.OpAlloc, 6, 0, "domzero", 0, 1, 0)
	// aPtrStruct: pointer-containing struct -> MUST NOT get FlagNoZeroInit!
	aPtrStruct := fn.Emit(0, mir.OpAlloc, 7, 0, "ptrstruct", 0, 1, aDomZero)
	// aReadBefore: read in bFast (not dominated by bSlow store) -> MUST NOT get FlagNoZeroInit!
	aReadBefore := fn.Emit(0, mir.OpAlloc, 6, 0, "readbefore", 0, 1, aPtrStruct)
	// aPhiEscape: flows into non-mem OpPhi from bFast (not dominated by bSlow store) -> MUST NOT get FlagNoZeroInit!
	aPhiEscape := fn.Emit(0, mir.OpAlloc, 6, 0, "phiescape", 0, 1, aReadBefore)
	fn.SetBranch(0, pCond, bFast, bSlow)

	c0 := fn.Emit(bFast, mir.OpConstInt, 2, 0, "", 0, 2)
	pRB := fn.Emit(bFast, mir.OpPtrIndex, 4, 0, "", 0, 2, aReadBefore, c0)
	_ = fn.Emit(bFast, mir.OpLoad, 4, 0, "", 0, 2, pRB, aPhiEscape)
	fn.SetJump(bFast, bJoin)

	zBuf := fn.Emit(bSlow, mir.OpConstNil, 6, 0, "", 0, 3)
	m1 := fn.Emit(bSlow, mir.OpStore, 1, 0, "", 0, 3, aDomZero, zBuf, aPhiEscape)
	zPtr := fn.Emit(bSlow, mir.OpConstNil, 7, 0, "", 0, 3)
	m2 := fn.Emit(bSlow, mir.OpStore, 1, 0, "", 0, 3, aPtrStruct, zPtr, m1)
	m3 := fn.Emit(bSlow, mir.OpStore, 1, 0, "", 0, 3, aReadBefore, zBuf, m2)
	m4 := fn.Emit(bSlow, mir.OpStore, 1, 0, "", 0, 3, aPhiEscape, zBuf, m3)
	c0s := fn.Emit(bSlow, mir.OpConstInt, 2, 0, "", 0, 4)
	pDZ := fn.Emit(bSlow, mir.OpPtrIndex, 4, 0, "", 0, 4, aDomZero, c0s)
	_ = fn.Emit(bSlow, mir.OpLoad, 4, 0, "", 0, 4, pDZ, m4)
	fn.SetJump(bSlow, bJoin)

	mJoin := fn.Emit(bJoin, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 5, aPhiEscape, m4)
	phiPtr := fn.Emit(bJoin, mir.OpPhi, 5, 0, "", 0, 5, aPhiEscape, aPhiEscape)
	_ = fn.Emit(bJoin, mir.OpLoad, 4, 0, "", 0, 5, phiPtr, mJoin)
	cRet := fn.Emit(bJoin, mir.OpConstInt, 2, 0, "", 0, 5)
	fn.SetReturn(bJoin, cRet, mJoin)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{Sym: "pkg.allocZeroDom", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerOps(unit, OpsOptions{OptLevel: backend.OptO3})
	if err := mir.Verify(low.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	got := map[string]bool{}
	for i := range low.Funcs[0].Values {
		v := &low.Funcs[0].Values[i]
		if v.Op == mir.OpAlloc && v.AuxSym != "" {
			got[v.AuxSym] = (v.Flags & mir.FlagNoZeroInit) != 0
		}
	}
	if !got["domzero"] {
		t.Fatalf("expected domzero to receive FlagNoZeroInit, got %+v", got)
	}
	for _, neg := range []string{"ptrstruct", "readbefore", "phiescape"} {
		if got[neg] {
			t.Fatalf("expected %s NOT to receive FlagNoZeroInit, got %+v", neg, got)
		}
	}
}
