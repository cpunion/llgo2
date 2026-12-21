package pass

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

func TestStripMineIncrementalOnlyAffectsTargetedLoopAndSupportsTermSwitch(t *testing.T) {
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
	}

	fn := mir.NewFunc("pkg.twoLoops", nil)
	bHdrA := fn.NewBlock("hdrA")
	bBodyA := fn.NewBlock("bodyA")
	bCase0 := fn.NewBlock("case0")
	bCase1 := fn.NewBlock("case1")
	bLatchA := fn.NewBlock("latchA")
	bHdrB := fn.NewBlock("hdrB")
	bBodyB := fn.NewBlock("bodyB")
	bExit := fn.NewBlock("exit")

	n := fn.Emit(0, mir.OpParam, 1, 0, "n", 0, 0)
	z0 := fn.Emit(0, mir.OpConstInt, 1, 0, "", 0, 0)
	one := fn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 0)
	fn.SetJump(0, bHdrA)

	// Loop A (contains a TermSwitch inside its body).
	iA := fn.Emit(bHdrA, mir.OpPhi, 1, 0, "iA", 0, 0, z0, z0)
	cmpA := fn.Emit(bHdrA, mir.OpCmpLt, 2, 0, "", 0, 0, iA, n)
	fn.SetBranch(bHdrA, cmpA, bBodyA, bHdrB)

	pollA := fn.Emit(bBodyA, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 0, 0)
	fn.SetSwitch(bBodyA, iA, bLatchA, []int64{0, 1}, []mir.BlockID{bCase0, bCase1})
	fn.SetJump(bCase0, bLatchA)
	fn.SetJump(bCase1, bLatchA)
	nextA := fn.Emit(bLatchA, mir.OpAdd, 1, 0, "", 0, 0, iA, one)
	fn.SetJump(bLatchA, bHdrA)
	fn.Args[fn.Values[iA].ArgOff+1] = nextA

	// Loop B (completely untouched by inlining).
	iB := fn.Emit(bHdrB, mir.OpPhi, 1, 0, "iB", 0, 0, z0, z0)
	cmpB := fn.Emit(bHdrB, mir.OpCmpLt, 2, 0, "", 0, 0, iB, n)
	fn.SetBranch(bHdrB, cmpB, bBodyB, bExit)

	pollB := fn.Emit(bBodyB, mir.OpPreemptCheck, 0, 0, "", mir.FlagInLoop, 0, 0)
	nextB := fn.Emit(bBodyB, mir.OpAdd, 1, 0, "", 0, 0, iB, one)
	fn.SetJump(bBodyB, bHdrB)
	fn.Args[fn.Values[iB].ArgOff+1] = nextB

	fn.SetReturn(bExit, n, 0)
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify: %v", err)
	}

	var stats Stats
	stripped := StripMineIncremental(fn, types, nil, map[mir.BlockID]bool{bCase0: true}, &stats)
	if stripped != 1 || stats.LoopsStripped != 1 {
		t.Fatalf("expected exactly 1 stripped loop, got stripped=%d stats=%d", stripped, stats.LoopsStripped)
	}
	if fn.Values[pollA].AuxInt != DefaultStripMineChunk {
		t.Fatalf("expected Loop A (with TermSwitch) to strip-mine to %d, got %d", DefaultStripMineChunk, fn.Values[pollA].AuxInt)
	}
	if fn.Values[pollB].AuxInt != 0 {
		t.Fatalf("expected untouched Loop B to be skipped (AuxInt=0), got %d", fn.Values[pollB].AuxInt)
	}
}
