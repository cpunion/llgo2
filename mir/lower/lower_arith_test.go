package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestLowerArith_ComplexDivShiftClosureUnpack(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                          // 0
		{Kind: hir.TypeVoid},                             // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},          // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},         // 3
		{Kind: hir.TypeUint64, Size: 8, Align: 8},        // 4
		{Kind: hir.TypeFloat64, Size: 8, Align: 8},       // 5
		{Kind: hir.TypeComplex128, Size: 16, Align: 8},   // 6
		{Kind: hir.TypeString, Size: 16, Align: 8},       // 7
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},     // 8
		{Kind: hir.TypeSignature, Size: 8, Align: 8},     // 9
		{Kind: hir.TypeInt32, Size: 4, Align: 4},         // 10
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 10, Offset: 0}, {Type: 3, Offset: 8}}, Size: 16, Align: 8}, // 11: (rune, int)
	}
	const (
		tidVoid = 1
		tidI64  = 3
		tidU64  = 4
		tidF64  = 5
		tidC128 = 6
		tidStr  = 7
		tidPtr  = 8
		tidSig  = 9
		tidUTF8 = 11
	)

	// 1. Complex arithmetic function.
	fnC := mir.NewFunc("test.complexOps", spec)
	fnC.ParamTypes = []hir.TypeID{tidF64, tidF64}
	fnC.ResultTypes = []hir.TypeID{tidF64}
	{
		a := fnC.Emit(0, mir.OpParam, tidF64, 0, "a", 0, 1)
		b := fnC.Emit(0, mir.OpParam, tidF64, 1, "b", 0, 1)
		c1 := fnC.Emit(0, mir.OpComplexMake, tidC128, 0, "", 0, 2, a, b)
		c2 := fnC.Emit(0, mir.OpNeg, tidC128, 0, "", 0, 3, c1)
		c3 := fnC.Emit(0, mir.OpAdd, tidC128, 0, "", 0, 4, c1, c2)
		c4 := fnC.Emit(0, mir.OpMul, tidC128, 0, "", 0, 5, c3, c1)
		c5 := fnC.Emit(0, mir.OpDiv, tidC128, 0, "", 0, 6, c4, c1)
		re := fnC.Emit(0, mir.OpComplexReal, tidF64, 0, "", 0, 7, c5)
		im := fnC.Emit(0, mir.OpComplexImag, tidF64, 0, "", 0, 8, c5)
		sum := fnC.Emit(0, mir.OpAdd, tidF64, 0, "", 0, 9, re, im)
		fnC.SetReturn(0, sum, mir.ValueID(0))
	}

	// 2. Const div/rem + shift fast paths (zero panic calls).
	fnFast := mir.NewFunc("test.fastDivShift", spec)
	fnFast.ParamTypes = []hir.TypeID{tidI64}
	fnFast.ResultTypes = []hir.TypeID{tidI64}
	{
		x := fnFast.Emit(0, mir.OpParam, tidI64, 0, "x", 0, 1)
		c10 := fnFast.Emit(0, mir.OpConstInt, tidI64, 10, "", 0, 2)
		cm1 := fnFast.Emit(0, mir.OpConstInt, tidI64, -1, "", 0, 2)
		c3 := fnFast.Emit(0, mir.OpConstInt, tidU64, 3, "", 0, 2)
		q := fnFast.Emit(0, mir.OpDiv, tidI64, 0, "", 0, 3, x, c10)
		neg := fnFast.Emit(0, mir.OpDiv, tidI64, 0, "", 0, 4, q, cm1)
		sh := fnFast.Emit(0, mir.OpShl, tidI64, 0, "", 0, 5, neg, c3)
		fnFast.SetReturn(0, sh, mir.ValueID(0))
	}

	// 3. Variable div, signed shift, closure nil-check, and runtime unpackers.
	fnVar := mir.NewFunc("test.varOps", spec)
	fnVar.ParamTypes = []hir.TypeID{tidI64, tidI64, tidStr, tidSig}
	fnVar.ResultTypes = []hir.TypeID{tidI64}
	{
		m := mir.ValueID(0)
		x := fnVar.Emit(0, mir.OpParam, tidI64, 0, "x", 0, 1)
		y := fnVar.Emit(0, mir.OpParam, tidI64, 1, "y", 0, 1)
		s := fnVar.Emit(0, mir.OpParam, tidStr, 2, "s", 0, 1)
		cl := fnVar.Emit(0, mir.OpParam, tidSig, 3, "cl", 0, 1)
		q := fnVar.Emit(0, mir.OpDiv, tidI64, 0, "", 0, 2, x, y)
		sh := fnVar.Emit(0, mir.OpShr, tidI64, 0, "", 0, 3, q, y)
		m = fnVar.Emit(0, mir.OpForeignCall, tidVoid, 0, "__llgo2_println_str", mir.FlagNonBlocking, 4, s, m)
		cmp := fnVar.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_str_cmp", mir.FlagNonBlocking, 5, s, s, m)
		m = cmp
		u8 := fnVar.Emit(0, mir.OpForeignCall, tidUTF8, 0, "__llgo2_utf8_next", mir.FlagNonBlocking, 6, s, sh, m)
		m = u8
		nilEnv := fnVar.Emit(0, mir.OpConstNil, tidPtr, 0, "", 0, 7)
		resRef := fnVar.Emit(0, mir.OpMakeClosure, tidPtr, 0, "test.resume", 0, 7, nilEnv)
		m = fnVar.Emit(0, mir.OpForeignCall, tidVoid, 0, "__llgo2_coro_spawn", mir.FlagNonBlocking, 7, resRef, nilEnv, m)
		m = fnVar.Emit(0, mir.OpCallClosure, tidVoid, int64(tidSig), "", 0, 8, cl, m)
		fnVar.SetReturn(0, cmp, m)
	}

	unit := &backend.Unit{
		PkgPath: "test",
		Target:  spec,
		Types:   types,
		Decls: []backend.FuncDecl{
			{Sym: "test.complexOps", ParamTypes: fnC.ParamTypes, ResultTypes: fnC.ResultTypes},
			{Sym: "test.fastDivShift", ParamTypes: fnFast.ParamTypes, ResultTypes: fnFast.ResultTypes},
			{Sym: "test.varOps", ParamTypes: fnVar.ParamTypes, ResultTypes: fnVar.ResultTypes},
			{Sym: "test.resume", ParamTypes: []hir.TypeID{tidPtr}, ResultTypes: []hir.TypeID{tidI64}},
		},
		Funcs: []*mir.Func{fnC, fnFast, fnVar},
	}

	out := LowerUnit(unit, UnitOptions{})
	if out == nil || !out.OpsLowered {
		t.Fatalf("expected OpsLowered=true")
	}

	for _, fn := range out.Funcs {
		if fn == nil {
			continue
		}
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v\n%s", fn.Name, err, fn.Format())
		}
		if hasOp(fn, mir.OpComplexMake) || hasOp(fn, mir.OpComplexReal) || hasOp(fn, mir.OpComplexImag) {
			t.Fatalf("%s still contains unlowered OpComplex*", fn.Name)
		}
	}

	// Verify complex div lowered to __llgo2_complex128_div.
	if !hasCallSym(out.Funcs[0], "__llgo2_complex128_div") {
		t.Fatalf("test.complexOps missing __llgo2_complex128_div")
	}
	// Verify const fast paths omit div0/shift panic traps.
	if hasCallSym(out.Funcs[1], "__llgo2_panic_div0") || hasCallSym(out.Funcs[1], "__llgo2_panic_shift") {
		t.Fatalf("test.fastDivShift unexpectedly emitted div/shift trap:\n%s", out.Funcs[1].Format())
	}
	// Verify variable ops emit traps, FlagInBounds/FlagNonNil, and flat unpacked calls.
	fnV := out.Funcs[2]
	if !hasCallSym(fnV, "__llgo2_panic_div0") || !hasCallSym(fnV, "__llgo2_panic_shift") || !hasCallSym(fnV, "__llgo2_panic_nil") {
		t.Fatalf("test.varOps missing expected panic traps:\n%s", fnV.Format())
	}

	// Verify emitTrapIf preserves defer.call / defer.unwind.run labels so DWARF EH
	// stage tracking and defer noinline enforcement remain intact after closure nil-check.
	fnDef := mir.NewFunc("test.deferClosureNil", spec)
	fnDef.ParamTypes = []hir.TypeID{tidSig}
	{
		cl := fnDef.Emit(0, mir.OpParam, tidSig, 0, "cl", 0, 1)
		dc := fnDef.NewBlock("defer.call")
		fnDef.SetJump(0, dc)
		m := fnDef.Emit(dc, mir.OpCallClosure, tidVoid, int64(tidSig), "", 0, 2, cl, mir.ValueID(0))
		fnDef.SetReturn(dc, mir.NoValue, m)
	}
	defUnit := LowerUnit(&backend.Unit{
		PkgPath: "test",
		Target:  spec,
		Types:   types,
		Decls:   []backend.FuncDecl{{Sym: "test.deferClosureNil", ParamTypes: fnDef.ParamTypes}},
		Funcs:   []*mir.Func{fnDef},
	}, UnitOptions{})
	foundDeferCallBlk := false
	for i := range defUnit.Funcs[0].Values {
		v := &defUnit.Funcs[0].Values[i]
		if v.Op == mir.OpCallClosure {
			lbl := defUnit.Funcs[0].Blocks[v.Block].Label
			if lbl != "defer.call" {
				t.Fatalf("lowered OpCallClosure landed in block %q, want %q", lbl, "defer.call")
			}
			foundDeferCallBlk = true
		}
	}
	if !foundDeferCallBlk {
		t.Fatalf("missing OpCallClosure in lowered test.deferClosureNil")
	}
	for i := range fnV.Values {
		v := &fnV.Values[i]
		switch v.Op {
		case mir.OpDiv, mir.OpRem, mir.OpShl, mir.OpShr:
			if (v.Flags & mir.FlagInBounds) == 0 {
				t.Fatalf("lowered %v missing FlagInBounds", v.Op)
			}
		case mir.OpCallClosure:
			if (v.Flags & mir.FlagNonNil) == 0 {
				t.Fatalf("lowered OpCallClosure missing FlagNonNil")
			}
		case mir.OpForeignCall:
			switch v.AuxSym {
			case "__llgo2_println_str":
				if v.ArgLen != 3 { // ptr, len, mem
					t.Fatalf("__llgo2_println_str expected 3 args (2+mem), got %d", v.ArgLen)
				}
			case "__llgo2_str_cmp":
				if v.ArgLen != 5 { // ap, al, bp, bl, mem
					t.Fatalf("__llgo2_str_cmp expected 5 args (4+mem), got %d", v.ArgLen)
				}
			case "__llgo2_utf8_next":
				if v.ArgLen != 5 { // sp, sl, pos, &rune, mem
					t.Fatalf("__llgo2_utf8_next expected 5 args (4+mem), got %d", v.ArgLen)
				}
			}
		}
	}
}
