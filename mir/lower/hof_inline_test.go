package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestHOFSingleLoopSpecializationAndClosureInline(t *testing.T) {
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
		{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 1},
		}}, // 5: func(int64, int64) int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Stateless combiner lambda: add(a, b int64) int64 { return a + b }
	fnAdd := mir.NewFunc("pkg.addLambda", spec)
	a0 := fnAdd.Emit(0, mir.OpParam, 3, 0, "a", 0, 1)
	a1 := fnAdd.Emit(0, mir.OpParam, 3, 1, "b", 0, 1)
	aSum := fnAdd.Emit(0, mir.OpAdd, 3, 0, "", 0, 1, a0, a1)
	fnAdd.SetReturn(0, aSum, 0)

	// Small single-loop HOF: reduce(n int64, init int64, f func(int64, int64) int64) int64
	fnReduce := mir.NewFunc("pkg.reduce", spec)
	pN := fnReduce.Emit(0, mir.OpParam, 3, 0, "n", 0, 1)
	pInit := fnReduce.Emit(0, mir.OpParam, 3, 1, "init", 0, 1)
	pFn := fnReduce.Emit(0, mir.OpParam, 5, 2, "f", 0, 1)
	z := fnReduce.Emit(0, mir.OpConstInt, 3, 0, "", 0, 1)
	one := fnReduce.Emit(0, mir.OpConstInt, 3, 1, "", 0, 1)
	hdr := fnReduce.NewBlock("hdr")
	body := fnReduce.NewBlock("body")
	exit := fnReduce.NewBlock("exit")
	fnReduce.SetJump(0, hdr)
	iPhi := fnReduce.Emit(hdr, mir.OpPhi, 3, 0, "i", 0, 2, z, z)
	accPhi := fnReduce.Emit(hdr, mir.OpPhi, 3, 0, "acc", 0, 2, pInit, pInit)
	mPhi := fnReduce.Emit(hdr, mir.OpPhi, 0, 0, "m", mir.FlagIsMem, 2, 0, 0)
	cond := fnReduce.Emit(hdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, pN)
	fnReduce.SetBranch(hdr, cond, body, exit)
	accNext := fnReduce.Emit(body, mir.OpCallClosure, 3, 5, "", 0, 3, pFn, accPhi, iPhi, mPhi)
	iNext := fnReduce.Emit(body, mir.OpAdd, 3, 0, "", 0, 3, iPhi, one)
	fnReduce.SetJump(body, hdr)
	fnReduce.Args[fnReduce.Values[iPhi].ArgOff+1] = iNext
	fnReduce.Args[fnReduce.Values[accPhi].ArgOff+1] = accNext
	fnReduce.Args[fnReduce.Values[mPhi].ArgOff+1] = accNext
	fnReduce.SetReturn(exit, accPhi, mPhi)

	// Caller passing stateless OpMakeClosure("pkg.addLambda", nil) into pkg.reduce!
	fnCaller := mir.NewFunc("pkg.caller", spec)
	cN := fnCaller.Emit(0, mir.OpParam, 3, 0, "n", 0, 1)
	cZero := fnCaller.Emit(0, mir.OpConstInt, 3, 0, "", 0, 1)
	cNil := fnCaller.Emit(0, mir.OpConstNil, 4, 0, "", 0, 1)
	cMk := fnCaller.Emit(0, mir.OpMakeClosure, 5, 0, "pkg.addLambda", 0, 1, cNil)
	cRes := fnCaller.Emit(0, mir.OpCall, 3, 0, "pkg.reduce", 0, 2, cN, cZero, cMk, 0)
	fnCaller.SetReturn(0, cRes, cRes)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.addLambda", ParamTypes: []hir.TypeID{3, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.reduce", ParamTypes: []hir.TypeID{3, 3, 5}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.caller", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fnAdd, fnReduce, fnCaller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO3},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})
	var callerFn *mir.Func
	for _, fn := range low.Funcs {
		if fn.Name == "pkg.caller" {
			callerFn = fn
			break
		}
	}
	if callerFn == nil {
		t.Fatalf("missing pkg.caller")
	}
	if err := mir.Verify(callerFn); err != nil {
		t.Fatalf("mir.Verify(caller): %v\n%s", err, callerFn.Format())
	}
	for i := range callerFn.Values {
		v := &callerFn.Values[i]
		if v.Op == mir.OpCallClosure || (v.Op == mir.OpCall && (v.AuxSym == "pkg.reduce" || v.AuxSym == "pkg.addLambda")) {
			t.Fatalf("expected HOF loop + stateless lambda to specialize and inline completely, found v%d: op=%v sym=%q", i, v.Op, v.AuxSym)
		}
	}
}
