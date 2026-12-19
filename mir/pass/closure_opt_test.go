package pass

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestHoistImmutableEnvLoads(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 1, Offset: 8},
		}},
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8},
	}

	buildClosure := func(mutateField bool) *mir.Func {
		fn := mir.NewFunc("pkg.f.func1", spec)
		envP := fn.Emit(0, mir.OpParam, 5, 0, ".env", 0, 1)
		nP := fn.Emit(0, mir.OpParam, 1, 1, "n", 0, 1)
		z := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 1)
		one := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)

		hdr := fn.NewBlock("hdr")
		body := fn.NewBlock("body")
		exit := fn.NewBlock("exit")
		fn.SetJump(0, hdr)

		iPhi := fn.Emit(hdr, mir.OpPhi, 1, 0, "i", 0, 2, z, z)
		sumPhi := fn.Emit(hdr, mir.OpPhi, 1, 0, "sum", 0, 2, z, z)
		mPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "m", mir.FlagIsMem, 2, 0, 0)
		cond := fn.Emit(hdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, nP)
		fn.SetBranch(hdr, cond, body, exit)

		fa := fn.Emit(body, mir.OpFieldAddr, 4, 1, "", 0, 3, envP)
		curMem := mPhi
		if mutateField {
			curMem = fn.Emit(body, mir.OpStore, 0, 0, "", 0, 3, fa, one, curMem)
		}
		ld := fn.Emit(body, mir.OpLoad, 1, 0, "", 0, 3, fa, curMem)
		sumNext := fn.Emit(body, mir.OpAdd, 1, 0, "", 0, 3, sumPhi, ld)
		iNext := fn.Emit(body, mir.OpAdd, 1, 0, "", 0, 3, iPhi, one)
		fn.SetJump(body, hdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[sumPhi].ArgOff+1] = sumNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = curMem

		fn.SetReturn(exit, sumPhi, mPhi)
		return fn
	}

	// Immutable .env field loaded inside loop MUST be hoisted to block 0.
	fnRO := buildClosure(false)
	if err := RunFunc(fnRO, types, DefaultOptions(2), nil); err != nil {
		t.Fatalf("RunFunc(ro): %v", err)
	}
	HoistImmutableEnvLoads(fnRO)
	if err := mir.Verify(fnRO); err != nil {
		t.Fatalf("mir.Verify(ro): %v", err)
	}
	for _, vid := range fnRO.Blocks[2].Values {
		if fnRO.Values[vid].Op == mir.OpLoad {
			t.Fatalf("expected immutable .env field load to be hoisted out of loop body, found v%d in body", vid)
		}
	}

	// Mutated .env field MUST NOT be hoisted out of loop body.
	fnMut := buildClosure(true)
	if err := RunFunc(fnMut, types, DefaultOptions(2), nil); err != nil {
		t.Fatalf("RunFunc(mut): %v", err)
	}
	HoistImmutableEnvLoads(fnMut)
	if err := mir.Verify(fnMut); err != nil {
		t.Fatalf("mir.Verify(mut): %v", err)
	}
	foundBodyLoad := false
	for _, vid := range fnMut.Blocks[2].Values {
		if fnMut.Values[vid].Op == mir.OpLoad {
			foundBodyLoad = true
		}
	}
	if !foundBodyLoad {
		t.Fatalf("SOUNDNESS: mutated .env field load must remain inside loop body")
	}
}

func TestDevirtCapturedStatelessClosure(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	// Stateless helper: evalA(i, j int) int
	fnEval := mir.NewFunc("pkg.bench.func1", spec)
	pi := fnEval.Emit(0, mir.OpParam, 1, 0, "i", 0, 1)
	pj := fnEval.Emit(0, mir.OpParam, 1, 1, "j", 0, 1)
	sum := fnEval.Emit(0, mir.OpAdd, 1, 0, "", 0, 1, pi, pj)
	fnEval.SetReturn(0, sum, 0)

	// Child closure capturing evalA in .env field 1:
	fnChild := mir.NewFunc("pkg.bench.func2", spec)
	cEnv := fnChild.Emit(0, mir.OpParam, 5, 0, ".env", 0, 1)
	cx := fnChild.Emit(0, mir.OpParam, 1, 1, "x", 0, 1)
	cFa := fnChild.Emit(0, mir.OpFieldAddr, 4, 1, "", 0, 2, cEnv)
	cFv := fnChild.Emit(0, mir.OpLoad, 3, 0, "", 0, 2, cFa, 0)
	cCall := fnChild.Emit(0, mir.OpCallClosure, 1, 0, "", 0, 2, cFv, cx, cx, 0)
	fnChild.SetReturn(0, cCall, cCall)

	// Parent function building evalA + child closure:
	fnParent := mir.NewFunc("pkg.bench", spec)
	nilEnv := fnParent.Emit(0, mir.OpConstNil, 3, 0, "", 0, 1)
	mkEval := fnParent.Emit(0, mir.OpMakeClosure, 3, 0, "pkg.bench.func1", 0, 1, nilEnv)
	slotEval := fnParent.Emit(0, mir.OpAlloc, 3, 0, "evalA", 0, 1, 0)
	zeroEval := fnParent.Emit(0, mir.OpConstNil, 3, 0, "", 0, 1)
	m := fnParent.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotEval, zeroEval, slotEval)
	m = fnParent.Emit(0, mir.OpStore, 0, 0, "", 0, 1, slotEval, mkEval, m)
	envAlloc := fnParent.Emit(0, mir.OpHeapAlloc, 4, 16, ".env", 0, 2, m)
	m = envAlloc
	fa1 := fnParent.Emit(0, mir.OpFieldAddr, 4, 1, "", 0, 2, envAlloc)
	ldEval := fnParent.Emit(0, mir.OpLoad, 3, 0, "", 0, 2, slotEval, m)
	m = fnParent.Emit(0, mir.OpStore, 0, 0, "", 0, 2, fa1, ldEval, m)
	mkChild := fnParent.Emit(0, mir.OpMakeClosure, 3, 0, "pkg.bench.func2", 0, 3, envAlloc)
	arg := fnParent.Emit(0, mir.OpConstInt, 1, 7, "", 0, 3)
	res := fnParent.Emit(0, mir.OpCallClosure, 1, 0, "", 0, 3, mkChild, arg, m)
	fnParent.SetReturn(0, res, res)

	var st Stats
	n := DevirtCapturedClosures([]*mir.Func{fnParent, fnEval, fnChild}, &st)
	if n != 1 || st.Devirtualized != 1 {
		t.Fatalf("expected 1 devirtualized captured closure call, got n=%d stats=%d", n, st.Devirtualized)
	}
	v := fnChild.Values[cCall]
	if v.Op != mir.OpCall || v.AuxSym != "pkg.bench.func1" {
		t.Fatalf("expected OpCall pkg.bench.func1, got op=%v sym=%q", v.Op, v.AuxSym)
	}
	if err := mir.Verify(fnChild); err != nil {
		t.Fatalf("mir.Verify(child): %v", err)
	}
}
