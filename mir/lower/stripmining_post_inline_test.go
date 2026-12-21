package lower_test

import (
	"runtime"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/mir/lower"
	"github.com/xgo-dev/llgo2/target"
)

func TestPostInlineIncrementalStripMiningElidesSafepointInNewlyCallFreeLoop(t *testing.T) {
	spec, err := target.Resolve(runtime.GOOS, runtime.GOARCH, "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	// Small callee `pkg.step(acc, i) int64`: NOT marked NoNormalSafepoint,
	// so pre-inline StripMining left the caller's loop un-stripped (AuxInt == 0).
	callee := mir.NewFunc("pkg.step", spec)
	callee.ParamTypes = []hir.TypeID{1, 1}
	callee.ResultTypes = []hir.TypeID{1}
	ca := callee.Emit(0, mir.OpParam, 1, 0, "acc", 0, 0)
	ci := callee.Emit(0, mir.OpParam, 1, 1, "i", 0, 0)
	csum := callee.Emit(0, mir.OpAdd, 1, 0, "", 0, 0, ca, ci)
	callee.SetReturn(0, csum, 0)

	// Caller 1: loop calling pkg.step -> after inlining, becomes call-free -> incremental StripMining elides safepoint!
	caller1 := mir.NewFunc("pkg.loopInlined", spec)
	caller1.ParamTypes = []hir.TypeID{1}
	caller1.ResultTypes = []hir.TypeID{1}
	bHdr1 := caller1.NewBlock("hdr")
	bBody1 := caller1.NewBlock("body")
	bExit1 := caller1.NewBlock("exit")
	n1 := caller1.Emit(0, mir.OpParam, 1, 0, "n", 0, 0)
	z1 := caller1.Emit(0, mir.OpConstInt, 1, 0, "", 0, 0)
	one1 := caller1.Emit(0, mir.OpConstInt, 1, 1, "", 0, 0)
	caller1.SetJump(0, bHdr1)
	i1 := caller1.Emit(bHdr1, mir.OpPhi, 1, 0, "i", 0, 0, z1, z1)
	acc1 := caller1.Emit(bHdr1, mir.OpPhi, 1, 0, "acc", 0, 0, z1, z1)
	mHdr1 := caller1.Emit(bHdr1, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 0, 0, 0)
	cmp1 := caller1.Emit(bHdr1, mir.OpCmpLt, 2, 0, "", 0, 0, i1, n1)
	caller1.SetBranch(bHdr1, cmp1, bBody1, bExit1)
	mP1 := caller1.Emit(bBody1, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 0, mHdr1)
	nextAcc1 := caller1.Emit(bBody1, mir.OpCall, 1, 0, "pkg.step", 0, 0, acc1, i1, mP1)
	nextI1 := caller1.Emit(bBody1, mir.OpAdd, 1, 0, "", 0, 0, i1, one1)
	caller1.SetJump(bBody1, bHdr1)
	caller1.Args[caller1.Values[i1].ArgOff+1] = nextI1
	caller1.Args[caller1.Values[acc1].ArgOff+1] = nextAcc1
	caller1.Args[caller1.Values[mHdr1].ArgOff+1] = nextAcc1
	caller1.SetReturn(bExit1, acc1, mHdr1)

	// Caller 2 (negative control): loop calling opaque external func -> safepoint MUST remain!
	caller2 := mir.NewFunc("pkg.loopOpaque", spec)
	caller2.ParamTypes = []hir.TypeID{1}
	caller2.ResultTypes = []hir.TypeID{1}
	bHdr2 := caller2.NewBlock("hdr")
	bBody2 := caller2.NewBlock("body")
	bExit2 := caller2.NewBlock("exit")
	n2 := caller2.Emit(0, mir.OpParam, 1, 0, "n", 0, 0)
	z2 := caller2.Emit(0, mir.OpConstInt, 1, 0, "", 0, 0)
	one2 := caller2.Emit(0, mir.OpConstInt, 1, 1, "", 0, 0)
	caller2.SetJump(0, bHdr2)
	i2 := caller2.Emit(bHdr2, mir.OpPhi, 1, 0, "i", 0, 0, z2, z2)
	acc2 := caller2.Emit(bHdr2, mir.OpPhi, 1, 0, "acc", 0, 0, z2, z2)
	mHdr2 := caller2.Emit(bHdr2, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 0, 0, 0)
	cmp2 := caller2.Emit(bHdr2, mir.OpCmpLt, 2, 0, "", 0, 0, i2, n2)
	caller2.SetBranch(bHdr2, cmp2, bBody2, bExit2)
	mP2 := caller2.Emit(bBody2, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 0, mHdr2)
	nextAcc2 := caller2.Emit(bBody2, mir.OpCall, 1, 0, "ext.opaque", 0, 0, acc2, i2, mP2)
	nextI2 := caller2.Emit(bBody2, mir.OpAdd, 1, 0, "", 0, 0, i2, one2)
	caller2.SetJump(bBody2, bHdr2)
	caller2.Args[caller2.Values[i2].ArgOff+1] = nextI2
	caller2.Args[caller2.Values[acc2].ArgOff+1] = nextAcc2
	caller2.Args[caller2.Values[mHdr2].ArgOff+1] = nextAcc2
	caller2.SetReturn(bExit2, acc2, mHdr2)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.step", ParamTypes: []hir.TypeID{1, 1}, ResultTypes: []hir.TypeID{1}},
			{Sym: "pkg.loopInlined", ParamTypes: []hir.TypeID{1}, ResultTypes: []hir.TypeID{1}},
			{Sym: "pkg.loopOpaque", ParamTypes: []hir.TypeID{1}, ResultTypes: []hir.TypeID{1}},
			{Sym: "ext.opaque", ParamTypes: []hir.TypeID{1, 1}, ResultTypes: []hir.TypeID{1}, IsExternal: true},
		},
		Funcs: []*mir.Func{callee, caller1, caller2},
	}

	out := lower.LowerUnit(unit, lower.UnitOptions{
		Ops:               lower.OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})

	hasSafepointCall := func(fn *mir.Func) bool {
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpCall && (v.AuxSym == "__llgo2_gc_safepoint" || v.AuxSym == "__llgo2_yield") {
				return true
			}
		}
		return false
	}

	var fnInl, fnOpaque *mir.Func
	for _, f := range out.Funcs {
		if f.Name == "pkg.loopInlined" {
			fnInl = f
		} else if f.Name == "pkg.loopOpaque" {
			fnOpaque = f
		}
	}
	if fnInl == nil || fnOpaque == nil {
		t.Fatalf("missing lowered functions")
	}
	if hasSafepointCall(fnInl) {
		t.Fatalf("expected post-inline incremental StripMining to elide safepoint in call-free inlined loop:\n%s", fnInl.Format())
	}
	if !hasSafepointCall(fnOpaque) {
		t.Fatalf("expected opaque-call loop to retain safepoint poll:\n%s", fnOpaque.Format())
	}
}
