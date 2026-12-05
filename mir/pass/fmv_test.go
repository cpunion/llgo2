package pass

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestRunUnitFMVOutlinesAVX2AndAVX512Subgraphs(t *testing.T) {
	spec, err := target.Resolve("linux", "amd64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	pkg := &hir.Package{
		Types: []hir.TypeDesc{
			{},                                                                      // 0: invalid
			{Kind: hir.TypeBool, Size: 1, Align: 1},                                 // 1: bool
			{Kind: hir.TypeInt, Size: 8, Align: 8},                                  // 2: int
			{Kind: hir.TypeFloat32, Size: 4, Align: 4},                              // 3: float32
			{Kind: hir.TypeVector, Elem: 3, Len: 8, Size: 32, Align: 32},            // 4: Float32x8
			{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                            // 5: ptr
		},
	}

	fn := mir.NewFunc("demo.dot", spec)
	pA := fn.Emit(0, mir.OpParam, 5, 0, "a", 0, 1)
	pB := fn.Emit(0, mir.OpParam, 5, 1, "b", 0, 1)
	cond := fn.Emit(0, mir.OpCall, 1, 0, "simd/archsimd.X86Features.AVX2", 0, 2, 0)

	thenBlk := fn.NewBlock("avx2.then")
	elseBlk := fn.NewBlock("scalar.else")
	fn.SetBranch(0, cond, thenBlk, elseBlk)

	// Guarded AVX2 path: load two <8 x float>, add, return 1.
	va := fn.Emit(thenBlk, mir.OpSIMD, 4, int64(mir.SIMDLoadArray), "simd/archsimd.LoadFloat32x8Array", 0, 3, pA, cond)
	vb := fn.Emit(thenBlk, mir.OpSIMD, 4, int64(mir.SIMDLoadArray), "simd/archsimd.LoadFloat32x8Array", 0, 4, pB, va)
	vc := fn.Emit(thenBlk, mir.OpSIMD, 4, int64(mir.SIMDAdd), "simd/archsimd.Float32x8.Add", 0, 5, va, vb, vb)
	_ = vc
	c1 := fn.Emit(thenBlk, mir.OpConstInt, 2, 1, "", 0, 6)
	fn.SetReturn(thenBlk, c1, vc)

	// Scalar fallback path: return 0.
	c0 := fn.Emit(elseBlk, mir.OpConstInt, 2, 0, "", 0, 10)
	fn.SetReturn(elseBlk, c0, cond)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("initial Verify(fn): %v", err)
	}

	// Non-SIMD guarded function should NOT be outlined.
	plain := mir.NewFunc("demo.plain", spec)
	pCond := plain.Emit(0, mir.OpCall, 1, 0, "simd/archsimd.X86Features.AVX512", 0, 1, 0)
	pThen := plain.NewBlock("then")
	pElse := plain.NewBlock("else")
	plain.SetBranch(0, pCond, pThen, pElse)
	pc1 := plain.Emit(pThen, mir.OpConstInt, 2, 1, "", 0, 2)
	plain.SetReturn(pThen, pc1, pCond)
	pc0 := plain.Emit(pElse, mir.OpConstInt, 2, 0, "", 0, 3)
	plain.SetReturn(pElse, pc0, pCond)

	clones := RunUnitFMV([]*mir.Func{fn, plain}, pkg, spec, nil)
	if len(clones) != 1 {
		t.Fatalf("expected exactly 1 FMV clone, got %d", len(clones))
	}
	cf := clones[0]
	if cf.Name != "demo.dot$fmv$avx2.1" {
		t.Errorf("clone name = %q, want demo.dot$fmv$avx2.1", cf.Name)
	}
	if cf.TargetFeatures != "+avx2,+avx" {
		t.Errorf("clone TargetFeatures = %q, want +avx2,+avx", cf.TargetFeatures)
	}
	if !cf.NoInline {
		t.Errorf("clone NoInline = false, want true")
	}
	if len(cf.ParamTypes) != 2 {
		t.Errorf("clone ParamTypes = %v, want 2 live-in params", cf.ParamTypes)
	}
	if err := mir.Verify(cf); err != nil {
		t.Fatalf("Verify(clone): %v", err)
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("Verify(parent after FMV): %v", err)
	}

	// Parent's thenBlk must now invoke the outlined clone and contain no OpSIMD.
	foundCall := false
	for _, vid := range fn.Blocks[thenBlk].Values {
		v := fn.Values[vid]
		if v.Op == mir.OpSIMD {
			t.Errorf("parent thenBlk still contains OpSIMD after FMV outlining")
		}
		if v.Op == mir.OpCall && strings.Contains(v.AuxSym, "$fmv$avx2.1") {
			foundCall = true
		}
	}
	if !foundCall {
		t.Errorf("parent thenBlk missing call to demo.dot$fmv$avx2.1")
	}
}
