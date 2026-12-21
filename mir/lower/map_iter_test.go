package lower

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func buildMapRangeUnit(t *testing.T, goos, goarch string, useKey, useVal, pureBreak bool) *backend.Unit {
	t.Helper()
	spec, err := target.Resolve(goos, goarch, "")
	if err != nil {
		t.Fatalf("target.Resolve(%s/%s): %v", goos, goarch, err)
	}
	ptrSz := computeTargetInfo(spec).ptrSize
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                        // 0
		{Kind: hir.TypeVoid},                                           // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                        // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                       // 3
		{Kind: hir.TypeUnsafePtr, Size: ptrSz, Align: ptrSz},           // 4
		{Kind: hir.TypeMap, Key: 3, Elem: 3, Size: ptrSz, Align: ptrSz}, // 5: map[int64]int64
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{ // 6: (int64, int64, bool)
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 8},
			{Type: 2, Offset: 16},
		}, Size: 24, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: ptrSz, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: ptrSz, Bitmap: 1}

	fn := mir.NewFunc("pkg.sumMap", spec)
	bEntry := mir.BlockID(0)
	bHdr := fn.NewBlock("for.body")
	bBreak := fn.NewBlock("if.then")
	bBody := fn.NewBlock("if.end")
	bExit := fn.NewBlock("for.end")
	var bPureBrk mir.BlockID
	if pureBreak {
		bPureBrk = fn.NewBlock("pure.brk")
	}

	m0 := mir.ValueID(0)
	pMap := fn.Emit(bEntry, mir.OpParam, 5, 0, "m", 0, 1)
	c0 := fn.Emit(bEntry, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(bEntry, mir.OpConstInt, 3, 1, "", 0, 1)
	it := fn.Emit(bEntry, mir.OpMapIterInit, 4, 0, "", 0, 2, pMap, m0)
	fn.SetJump(bEntry, bHdr)

	sumPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 3, c0, c0)
	memPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 3, it, it)
	step := fn.Emit(bHdr, mir.OpMapIterNext, 6, 0, "", 0, 3, it, memPhi)
	ok := fn.Emit(bHdr, mir.OpExtractTuple, 2, 2, "", 0, 3, step)
	notOk := fn.Emit(bHdr, mir.OpNot, 2, 0, "", 0, 3, ok)
	fn.SetBranch(bHdr, notOk, bBreak, bBody)

	fn.SetJump(bBreak, bExit)

	acc := sumPhi
	if useKey {
		k := fn.Emit(bBody, mir.OpExtractTuple, 3, 0, "", 0, 4, step)
		acc = fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 4, acc, k)
	}
	if useVal {
		v := fn.Emit(bBody, mir.OpExtractTuple, 3, 1, "", 0, 4, step)
		acc = fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 4, acc, v)
	}
	if !useKey && !useVal {
		acc = fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 4, acc, c1)
	}
	if pureBreak {
		c5 := fn.Emit(bBody, mir.OpConstInt, 3, 5, "", 0, 5)
		is5 := fn.Emit(bBody, mir.OpCmpEq, 2, 0, "", 0, 5, acc, c5)
		bCont := fn.NewBlock("loop.cont")
		fn.SetBranch(bBody, is5, bPureBrk, bCont)
		fn.SetJump(bPureBrk, bExit)
		fn.SetJump(bCont, bHdr)
		fn.Args[fn.Values[sumPhi].ArgOff+1] = acc
		fn.Args[fn.Values[memPhi].ArgOff+1] = step
		// Pure-memory break joins at bExit without a mem phi, using `step` directly!
		exitSum := fn.Emit(bExit, mir.OpPhi, 3, 0, "", 0, 6, sumPhi, acc)
		fn.SetReturn(bExit, exitSum, step)
	} else {
		fn.SetJump(bBody, bHdr)
		fn.Args[fn.Values[sumPhi].ArgOff+1] = acc
		fn.Args[fn.Values[memPhi].ArgOff+1] = step
		fn.SetReturn(bExit, sumPhi, step)
	}

	return &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.sumMap", ParamTypes: []hir.TypeID{5}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}
}

func TestLowerMapIterNext_DirectSwissAndSingleBranchFusion(t *testing.T) {
	unit := buildMapRangeUnit(t, "darwin", "arm64", true, true, false)
	low := LowerUnit(unit, UnitOptions{
		RTTI:           Options{OptLevel: backend.OptO3, GOROOTMinor: 27},
		Ops:            OpsOptions{OptLevel: backend.OptO3},
		EnableGCShadow: true,
	})
	fn := low.Funcs[0]
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, fn.Format())
	}
	if !hasCallSym(fn, "internal/runtime/maps.(*Iter).Next") {
		t.Fatalf("expected direct call to internal/runtime/maps.(*Iter).Next on native Go 1.24+:\n%s", fn.Format())
	}
	if hasCallSym(fn, "runtime.llgo2MapIterNext") {
		t.Fatalf("did not expect wrapper call to runtime.llgo2MapIterNext on native Go 1.24+:\n%s", fn.Format())
	}
	// Fused range header MUST eliminate miter.join (and thus duplicate cbz + zero-value phis).
	for _, b := range fn.Blocks {
		if strings.HasPrefix(b.Label, "miter.join") {
			t.Fatalf("expected miter.join to be eliminated by range-header branch fusion:\n%s", fn.Format())
		}
	}
	// Verify miter.call loads BOTH kPtr (offset 0) and vPtr (offset 8) adjacently.
	callLoads := 0
	for _, b := range fn.Blocks {
		if strings.HasPrefix(b.Label, "miter.call") {
			for _, vid := range b.Values {
				if fn.Values[vid].Op == mir.OpLoad {
					callLoads++
				}
			}
		}
	}
	if callLoads != 2 {
		t.Fatalf("expected 2 adjacent loads (it.key + it.elem) in miter.call, got %d:\n%s", callLoads, fn.Format())
	}
}

func TestLowerMapIterNext_SkipsUnusedKeyOrValLoads(t *testing.T) {
	t.Run("key_only", func(t *testing.T) {
		unit := buildMapRangeUnit(t, "darwin", "arm64", true, false, false)
		low := LowerUnit(unit, UnitOptions{
			RTTI: Options{OptLevel: backend.OptO3, GOROOTMinor: 27},
			Ops:  OpsOptions{OptLevel: backend.OptO3},
		})
		fn := low.Funcs[0]
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, fn.Format())
		}
		callLoads, hitLoads := 0, 0
		for _, b := range fn.Blocks {
			for _, vid := range b.Values {
				if fn.Values[vid].Op == mir.OpLoad {
					if strings.HasPrefix(b.Label, "miter.call") {
						callLoads++
					} else if strings.HasPrefix(b.Label, "miter.hit") {
						hitLoads++
					}
				}
			}
		}
		if callLoads != 1 || hitLoads != 1 {
			t.Fatalf("for k := range m expected 1 load in miter.call (kPtr) and 1 load in miter.hit (*kPtr), got call=%d hit=%d:\n%s",
				callLoads, hitLoads, fn.Format())
		}
	})

	t.Run("blank_range", func(t *testing.T) {
		unit := buildMapRangeUnit(t, "darwin", "arm64", false, false, false)
		low := LowerUnit(unit, UnitOptions{
			RTTI: Options{OptLevel: backend.OptO3, GOROOTMinor: 27},
			Ops:  OpsOptions{OptLevel: backend.OptO3},
		})
		fn := low.Funcs[0]
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, fn.Format())
		}
		callLoads, hitLoads := 0, 0
		for _, b := range fn.Blocks {
			for _, vid := range b.Values {
				if fn.Values[vid].Op == mir.OpLoad {
					if strings.HasPrefix(b.Label, "miter.call") {
						callLoads++
					} else if strings.HasPrefix(b.Label, "miter.hit") {
						hitLoads++
					}
				}
			}
		}
		if callLoads != 1 || hitLoads != 0 {
			t.Fatalf("for range m expected 1 load in miter.call (kPtr) and 0 loads in miter.hit, got call=%d hit=%d:\n%s",
				callLoads, hitLoads, fn.Format())
		}
	})
}

func TestLowerMapIterNext_FallbacksAndNegativeControls(t *testing.T) {
	t.Run("wasm32_uses_wrapper", func(t *testing.T) {
		unit := buildMapRangeUnit(t, "wasip1", "wasm", true, true, false)
		low := LowerUnit(unit, UnitOptions{
			RTTI: Options{OptLevel: backend.OptO2, GOROOTMinor: 27},
			Ops:  OpsOptions{OptLevel: backend.OptO2},
		})
		fn := low.Funcs[0]
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, fn.Format())
		}
		if !hasCallSym(fn, "runtime.llgo2MapIterNext") {
			t.Fatalf("expected wasm32 to keep runtime.llgo2MapIterNext:\n%s", fn.Format())
		}
		if hasCallSym(fn, "internal/runtime/maps.(*Iter).Next") {
			t.Fatalf("wasm32 must not call internal/runtime/maps.(*Iter).Next directly:\n%s", fn.Format())
		}
	})

	t.Run("go123_legacy_uses_wrapper", func(t *testing.T) {
		unit := buildMapRangeUnit(t, "darwin", "arm64", true, true, false)
		low := LowerUnit(unit, UnitOptions{
			RTTI: Options{OptLevel: backend.OptO2, GOROOTMinor: 23},
			Ops:  OpsOptions{OptLevel: backend.OptO2},
		})
		fn := low.Funcs[0]
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, fn.Format())
		}
		if !hasCallSym(fn, "runtime.llgo2MapIterNext") {
			t.Fatalf("expected Go 1.23 to keep runtime.llgo2MapIterNext:\n%s", fn.Format())
		}
	})

	t.Run("pure_break_without_mem_phi_falls_back_cleanly", func(t *testing.T) {
		unit := buildMapRangeUnit(t, "darwin", "arm64", true, true, true)
		low := LowerUnit(unit, UnitOptions{
			RTTI:           Options{OptLevel: backend.OptO3, GOROOTMinor: 27},
			Ops:            OpsOptions{OptLevel: backend.OptO3},
			EnableGCShadow: true,
		})
		fn := low.Funcs[0]
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify failed on pure-break fallback: %v\n%s", err, fn.Format())
		}
		// Still calls (*Iter).Next directly, and safely keeps miter.join for valid SSA mem dominance.
		if !hasCallSym(fn, "internal/runtime/maps.(*Iter).Next") {
			t.Fatalf("expected direct (*Iter).Next even on non-fused fallback:\n%s", fn.Format())
		}
		hasJoin := false
		for _, b := range fn.Blocks {
			if strings.HasPrefix(b.Label, "miter.join") {
				hasJoin = true
				break
			}
		}
		if !hasJoin {
			t.Fatalf("expected non-dominated pure-break mem use to fall back to miter.join:\n%s", fn.Format())
		}
	})
}
