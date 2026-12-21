package tier0_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/backend/tier0"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestTier0EvalAndEmitTermSwitch(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeUint8, Size: 1, Align: 1},
	}

	// Build a TermSwitch with negative, multi-key, and wide i64 keys + PHI join.
	fn := mir.NewFunc("pkg.sw64", spec)
	fn.ParamTypes = []hir.TypeID{1}
	fn.ResultTypes = []hir.TypeID{1}
	bCaseA := fn.NewBlock("case.a")
	bCaseWide := fn.NewBlock("case.wide")
	bDef := fn.NewBlock("case.def")
	bJoin := fn.NewBlock("join")

	p := fn.Emit(0, mir.OpParam, 1, 0, "x", 0, 0)
	const widePos int64 = int64(1) << 50
	const wideNeg int64 = -(int64(1) << 50)
	fn.SetSwitch(0, p, bDef, []int64{-5, 1, 2, widePos, wideNeg}, []mir.BlockID{bCaseA, bCaseA, bCaseA, bCaseWide, bCaseWide})

	vA := fn.Emit(bCaseA, mir.OpConstInt, 1, 100, "", 0, 0)
	fn.SetJump(bCaseA, bJoin)
	vW := fn.Emit(bCaseWide, mir.OpConstInt, 1, 200, "", 0, 0)
	fn.SetJump(bCaseWide, bJoin)
	vD := fn.Emit(bDef, mir.OpConstInt, 1, 300, "", 0, 0)
	fn.SetJump(bDef, bJoin)

	phi := fn.Emit(bJoin, mir.OpPhi, 1, 0, "res", 0, 0, vA, vW, vD)
	fn.SetReturn(bJoin, phi, 0)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify(sw64): %v", err)
	}

	// Also test uint8 255 / int8 -1 width masking in Eval.
	fn8 := mir.NewFunc("pkg.sw8", spec)
	fn8.ParamTypes = []hir.TypeID{2}
	fn8.ResultTypes = []hir.TypeID{1}
	bHit := fn8.NewBlock("hit")
	bMiss := fn8.NewBlock("miss")
	p8 := fn8.Emit(0, mir.OpParam, 2, 0, "x", 0, 0)
	fn8.SetSwitch(0, p8, bMiss, []int64{255, 0}, []mir.BlockID{bHit, bMiss})
	vHit := fn8.Emit(bHit, mir.OpConstInt, 1, 77, "", 0, 0)
	fn8.SetReturn(bHit, vHit, 0)
	vMiss := fn8.Emit(bMiss, mir.OpConstInt, 1, 11, "", 0, 0)
	fn8.SetReturn(bMiss, vMiss, 0)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.sw64", ParamTypes: []hir.TypeID{1}, ResultTypes: []hir.TypeID{1}},
			{Sym: "pkg.sw8", ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{1}},
		},
		Funcs: []*mir.Func{fn, fn8},
	}

	for _, tc := range []struct {
		in, want int64
	}{
		{-5, 100},
		{1, 100},
		{2, 100},
		{widePos, 200},
		{wideNeg, 200},
		{99, 300},
	} {
		got, _, err := tier0.Eval(unit, "pkg.sw64", tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("Eval(sw64, %d) = (%d, %v), want %d", tc.in, got, err, tc.want)
		}
	}
	if got, _, err := tier0.Eval(unit, "pkg.sw8", -1); err != nil || got != 77 {
		t.Fatalf("Eval(sw8, -1) = (%d, %v), want 77 (masked uint8(255))", got, err)
	}

	bk := tier0.New(spec)
	defer bk.Close()
	res, err := bk.CompileUnit(unit, backend.Options{OptLevel: backend.OptO0, EmitIR: true})
	if err != nil {
		t.Fatalf("tier0 CompileUnit failed: %v", err)
	}
	if !strings.Contains(res.IR, "switch i64 ") || !strings.Contains(res.IR, "1125899906842624") {
		t.Fatalf("expected textual LLVM switch with wide i64 key in Tier-0 IR:\n%s", res.IR)
	}
}
