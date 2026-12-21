package mir

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/hir"
)

func TestVerifyTermSwitchValidAndNegativeControls(t *testing.T) {
	t.Run("valid_multi_key_and_wide_i64", func(t *testing.T) {
		f := NewFunc("sw.ok", nil)
		bCase1 := f.NewBlock("case1")
		bCase2 := f.NewBlock("case2")
		bDef := f.NewBlock("def")

		p := f.Emit(0, OpParam, hir.TypeID(1), 0, "x", 0, 0)
		// Multiple keys (1, 2) target the same block bCase1; wide int64 key targets bCase2.
		f.SetSwitch(0, p, bDef, []int64{1, 2, -1 << 50, 1 << 50}, []BlockID{bCase1, bCase1, bCase2, bCase2})
		r1 := f.Emit(bCase1, OpConstInt, hir.TypeID(1), 10, "", 0, 0)
		f.SetReturn(bCase1, r1, 0)
		r2 := f.Emit(bCase2, OpConstInt, hir.TypeID(1), 20, "", 0, 0)
		f.SetReturn(bCase2, r2, 0)
		rd := f.Emit(bDef, OpConstInt, hir.TypeID(1), 30, "", 0, 0)
		f.SetReturn(bDef, rd, 0)

		if err := Verify(f); err != nil {
			t.Fatalf("expected valid TermSwitch, got error: %v", err)
		}
		// Succs must be deduplicated so Preds has no duplicate b0 entries.
		if len(f.Blocks[0].Succs) != 3 {
			t.Fatalf("expected 3 deduplicated Succs, got %d: %v", len(f.Blocks[0].Succs), f.Blocks[0].Succs)
		}
		if len(f.Blocks[bCase1].Preds) != 1 || f.Blocks[bCase1].Preds[0] != 0 {
			t.Fatalf("expected single pred b0 on bCase1, got %v", f.Blocks[bCase1].Preds)
		}
		if !strings.Contains(f.Format(), "switch v1 default b3") {
			t.Fatalf("unexpected Format() output:\n%s", f.Format())
		}
	})

	t.Run("reject_duplicate_key", func(t *testing.T) {
		f := NewFunc("sw.dup", nil)
		b1 := f.NewBlock("c1")
		bDef := f.NewBlock("def")
		p := f.Emit(0, OpParam, hir.TypeID(1), 0, "x", 0, 0)
		f.SetSwitch(0, p, bDef, []int64{42, 42}, []BlockID{b1, b1})
		f.SetReturn(b1, NoValue, 0)
		f.SetReturn(bDef, NoValue, 0)
		if err := Verify(f); err == nil || !strings.Contains(err.Error(), "duplicate key") {
			t.Fatalf("expected duplicate key error, got: %v", err)
		}
	})

	t.Run("reject_length_mismatch", func(t *testing.T) {
		f := NewFunc("sw.mismatch", nil)
		b1 := f.NewBlock("c1")
		bDef := f.NewBlock("def")
		p := f.Emit(0, OpParam, hir.TypeID(1), 0, "x", 0, 0)
		f.SetSwitch(0, p, bDef, []int64{1, 2}, []BlockID{b1})
		f.SetReturn(b1, NoValue, 0)
		f.SetReturn(bDef, NoValue, 0)
		if err := Verify(f); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatalf("expected keys/targets mismatch error, got: %v", err)
		}
	})

	t.Run("reject_non_dominating_scrutinee", func(t *testing.T) {
		f := NewFunc("sw.nondom", nil)
		bLeft := f.NewBlock("left")
		bRight := f.NewBlock("right")
		bDef := f.NewBlock("def")
		bCase := f.NewBlock("case")
		c := f.Emit(0, OpParam, hir.TypeID(1), 0, "c", 0, 0)
		f.SetBranch(0, c, bLeft, bRight)
		vLeft := f.Emit(bLeft, OpConstInt, hir.TypeID(1), 7, "", 0, 0)
		f.SetReturn(bLeft, vLeft, 0)
		// bRight switches on vLeft which is defined in sibling bLeft!
		f.SetSwitch(bRight, vLeft, bDef, []int64{7}, []BlockID{bCase})
		f.SetReturn(bCase, NoValue, 0)
		f.SetReturn(bDef, NoValue, 0)
		if err := Verify(f); err == nil || !strings.Contains(err.Error(), "does not dominate") {
			t.Fatalf("expected dominance error, got: %v", err)
		}
	})
}
