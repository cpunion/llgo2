package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func countSymInBlock(fn *mir.Func, bi int, sym string) int {
	n := 0
	for _, vid := range fn.Blocks[bi].Values {
		v := &fn.Values[vid]
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && v.AuxSym == sym {
			n++
		}
	}
	return n
}

func countSymInFunc(fn *mir.Func, sym string) int {
	n := 0
	for bi := range fn.Blocks {
		n += countSymInBlock(fn, bi, sym)
	}
	return n
}

func noSuspendTestTypes() ([]hir.TypeDesc, []backend.TypeGCInfo) {
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt32, Size: 4, Align: 4},            // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 4
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 5
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 6: *int32
		{Kind: hir.TypeSignature, Size: 8, Align: 8},        // 7: func()
	}
	return types, make([]backend.TypeGCInfo, len(types))
}

func TestNoSuspendSink_MutexDiamondFastSlowPath(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types, typeGC := noSuspendTestTypes()

	// Models inlined sync.(*Mutex).Lock with a trampoline fast block (matching inline_small.go):
	//   b0: enter; ok = cas(p, 0, 1); br ok, bFast, bSlow
	//   bFast: jmp bJoin
	//   bSlow: call lockSlow(p); jmp bJoin
	//   bJoin: mPhi = phi(bFast, bSlow); exit(mPhi); ret
	fn := mir.NewFunc("pkg.runLocked", spec)
	b0 := mir.BlockID(0)
	bFast := fn.NewBlock("inl.if.then")
	bSlow := fn.NewBlock("inl.if.done")
	bJoin := fn.NewBlock("inl.cont")

	pMu := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	mEnter := fn.Emit(b0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
	okCas := fn.Emit(b0, mir.OpIntrinsic, 2, -1, "llgo2.atomic.cas.32.seqcst", mir.FlagIsMem, 3, pMu, c0, c1, mEnter)
	fn.SetBranch(b0, okCas, bFast, bSlow)

	fn.SetJump(bFast, bJoin)

	mSlow := fn.Emit(bSlow, mir.OpCall, 1, 0, "internal/sync.(*Mutex).lockSlow", mir.FlagIsMem, 4, pMu, okCas)
	fn.SetJump(bSlow, bJoin)

	mPhi := fn.Emit(bJoin, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, okCas, mSlow)
	mExit := fn.Emit(bJoin, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 6, mPhi)
	fn.SetReturn(bJoin, mir.NoValue, mExit)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.runLocked", ParamTypes: []hir.TypeID{6}},
			{Sym: "internal/sync.(*Mutex).lockSlow", IsExternal: true, ParamTypes: []hir.TypeID{6}},
		},
		Funcs: []*mir.Func{fn},
	}

	outUnit := SinkNoSuspendGuards(unit)
	if outUnit == unit {
		t.Fatal("expected SinkNoSuspendGuards to transform diamond and return cloned unit")
	}
	out := outUnit.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}

	// Fast path blocks (b0, inl.if.then, inl.cont) must have ZERO nosuspend calls!
	for bi, b := range out.Blocks {
		if b.Label == "entry" || b.Label == "inl.if.then" || b.Label == "inl.cont" {
			if countSymInBlock(out, bi, symNoSuspendEnter) != 0 || countSymInBlock(out, bi, symNoSuspendExit) != 0 {
				t.Fatalf("L-K5 violation: fast-path block %s still contains nosuspend guard:\n%s", b.Label, out.Format())
			}
		}
		if b.Label == "inl.if.done" {
			enterIdx, callIdx, exitIdx := -1, -1, -1
			for idx, vid := range b.Values {
				v := &out.Values[vid]
				if isNoSuspendEnter(v) {
					enterIdx = idx
				} else if v.AuxSym == "internal/sync.(*Mutex).lockSlow" {
					callIdx = idx
				} else if isNoSuspendExit(v) {
					exitIdx = idx
				}
			}
			if !(enterIdx >= 0 && callIdx > enterIdx && exitIdx > callIdx) {
				t.Fatalf("expected enter < lockSlow < exit in slow block, got (%d, %d, %d):\n%s", enterIdx, callIdx, exitIdx, out.Format())
			}
		}
	}

	// Verify idempotency (and composability with LLVM's later pass).
	again := SinkNoSuspendGuards(outUnit)
	if again != outUnit {
		t.Fatalf("expected SinkNoSuspendGuards to be idempotent:\n%s", again.Funcs[0].Format())
	}
}

func TestNoSuspendSink_WithLeadingNilCheckGuard(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types, typeGC := noSuspendTestTypes()

	fn := mir.NewFunc("pkg.nilGuardLock", spec)
	b0 := mir.BlockID(0)
	bPanic := fn.NewBlock("nil.oob")
	bCas := fn.NewBlock("nil.ok")
	bSlow := fn.NewBlock("lock.slow")
	bExit := fn.NewBlock("lock.exit")

	pMu := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)
	cNil := fn.Emit(b0, mir.OpConstNil, 6, 0, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	mEnter := fn.Emit(b0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
	isNil := fn.Emit(b0, mir.OpCmpEq, 2, 0, "", 0, 2, pMu, cNil)
	fn.SetBranch(b0, isNil, bPanic, bCas)

	fn.Emit(bPanic, mir.OpCall, 1, 0, "__llgo2_panic_nil", mir.FlagIsMem, 3, mEnter)
	fn.Blocks[bPanic].Term = mir.TermUnreachable

	okCas := fn.Emit(bCas, mir.OpIntrinsic, 2, -1, "llgo2.atomic.cas.32.seqcst", mir.FlagIsMem, 4, pMu, c0, c1, mEnter)
	fn.SetBranch(bCas, okCas, bExit, bSlow)

	mSlow := fn.Emit(bSlow, mir.OpCall, 1, 0, "internal/sync.(*Mutex).lockSlow", mir.FlagIsMem, 5, pMu, okCas)
	fn.SetJump(bSlow, bExit)

	mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 6, okCas, mSlow)
	mExit := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 7, mPhi)
	fn.SetReturn(bExit, mir.NoValue, mExit)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls:   []backend.FuncDecl{{Sym: "pkg.nilGuardLock", ParamTypes: []hir.TypeID{6}}},
		Funcs:   []*mir.Func{fn},
	}

	out := SinkNoSuspendGuards(unit).Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if countSymInBlock(out, 0, symNoSuspendEnter) != 0 || countSymInBlock(out, int(bExit), symNoSuspendExit) != 0 {
		t.Fatalf("expected enter/exit sunk past nil guard into lock.slow:\n%s", out.Format())
	}
	if countSymInBlock(out, int(bSlow), symNoSuspendEnter) != 1 || countSymInBlock(out, int(bSlow), symNoSuspendExit) != 1 {
		t.Fatalf("expected exactly 1 enter and 1 exit in lock.slow:\n%s", out.Format())
	}
}

func TestNoSuspendSink_SlowRegionBranchEdgeSplit(t *testing.T) {
	// Slow block conditionally exits early to bExit OR calls slow2 then jumps to bExit.
	// Sinking MUST split edge bSlow -> bExit into ns.exit.slow with cloned exit AND
	// insert cloned exit at end of bSlow2 so every slow path is strictly balanced!
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types, typeGC := noSuspendTestTypes()

	fn := mir.NewFunc("pkg.slowBranchExit", spec)
	b0 := mir.BlockID(0)
	bSlow := fn.NewBlock("slow1")
	bSlow2 := fn.NewBlock("slow2")
	bExit := fn.NewBlock("exit")

	pMu := fn.Emit(b0, mir.OpParam, 6, 0, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	mEnter := fn.Emit(b0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
	okCas := fn.Emit(b0, mir.OpIntrinsic, 2, -1, "llgo2.atomic.cas.32.seqcst", mir.FlagIsMem, 3, pMu, c0, c1, mEnter)
	fn.SetBranch(b0, okCas, bExit, bSlow)

	got := fn.Emit(bSlow, mir.OpCall, 2, 0, "ext.trySlow", mir.FlagIsMem, 4, pMu, okCas)
	fn.SetBranch(bSlow, got, bExit, bSlow2)

	mSlow2 := fn.Emit(bSlow2, mir.OpCall, 1, 0, "ext.parkSlow", mir.FlagIsMem, 5, pMu, got)
	fn.SetJump(bSlow2, bExit)

	mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 6, okCas, got, mSlow2)
	mExit := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 7, mPhi)
	fn.SetReturn(bExit, mir.NoValue, mExit)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls:   []backend.FuncDecl{{Sym: "pkg.slowBranchExit", ParamTypes: []hir.TypeID{6}}},
		Funcs:   []*mir.Func{fn},
	}

	out := SinkNoSuspendGuards(unit).Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if countSymInFunc(out, symNoSuspendEnter) != 1 {
		t.Fatalf("expected 1 sunk enter in slow1, got %d:\n%s", countSymInFunc(out, symNoSuspendEnter), out.Format())
	}
	if countSymInFunc(out, symNoSuspendExit) != 2 {
		t.Fatalf("expected 2 balanced exits (ns.exit.slow + slow2), got %d:\n%s", countSymInFunc(out, symNoSuspendExit), out.Format())
	}
	if countSymInBlock(out, int(bExit), symNoSuspendExit) != 0 {
		t.Fatalf("expected original exit removed from bExit:\n%s", out.Format())
	}
	foundSplit := false
	for bi, b := range out.Blocks {
		if b.Label == "ns.exit.slow" && countSymInBlock(out, bi, symNoSuspendExit) == 1 {
			foundSplit = true
		}
	}
	if !foundSplit {
		t.Fatalf("expected ns.exit.slow edge-split block with cloned exit:\n%s", out.Format())
	}
}

func TestNoSuspendSink_PureEliminationSingleAndMultiBlock(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types, typeGC := noSuspendTestTypes()

	// Func 1: same-block pure call-free atomic region.
	fn1 := mir.NewFunc("pkg.pureSingle", spec)
	p := fn1.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
	c1 := fn1.Emit(0, mir.OpConstInt, 3, 1, "", 0, 1)
	mEn := fn1.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
	mAdd := fn1.Emit(0, mir.OpIntrinsic, 3, -1, "llgo2.atomic.add.32.seqcst", mir.FlagIsMem, 3, p, c1, mEn)
	mEx := fn1.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 4, mAdd)
	fn1.SetReturn(0, mAdd, mEx)

	// Func 2: multi-block call-free diamond region.
	fn2 := mir.NewFunc("pkg.pureDiamond", spec)
	bL := fn2.NewBlock("left")
	bR := fn2.NewBlock("right")
	bJ := fn2.NewBlock("join")
	p2 := fn2.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
	cond := fn2.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
	k1 := fn2.Emit(0, mir.OpConstInt, 3, 1, "", 0, 1)
	k2 := fn2.Emit(0, mir.OpConstInt, 3, 2, "", 0, 1)
	mEn2 := fn2.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
	fn2.SetBranch(0, cond, bL, bR)

	mL := fn2.Emit(bL, mir.OpStore, 1, 0, "", mir.FlagIsMem, 3, p2, k1, mEn2)
	fn2.SetJump(bL, bJ)
	mR := fn2.Emit(bR, mir.OpStore, 1, 0, "", mir.FlagIsMem, 4, p2, k2, mEn2)
	fn2.SetJump(bR, bJ)

	mJ := fn2.Emit(bJ, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, mL, mR)
	mEx2 := fn2.Emit(bJ, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 6, mJ)
	fn2.SetReturn(bJ, mir.NoValue, mEx2)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.pureSingle", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.pureDiamond", ParamTypes: []hir.TypeID{6, 2}},
		},
		Funcs: []*mir.Func{fn1, fn2},
	}

	outUnit := SinkNoSuspendGuards(unit)
	for _, f := range outUnit.Funcs {
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v\n%s", f.Name, err, f.Format())
		}
		if countSymInFunc(f, symNoSuspendEnter) != 0 || countSymInFunc(f, symNoSuspendExit) != 0 {
			t.Fatalf("expected all call-free nosuspend pairs deleted in %s:\n%s", f.Name, f.Format())
		}
	}
}

func TestNoSuspendSink_RejectsUnsafePatterns(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types, typeGC := noSuspendTestTypes()

	runAndAssertUnchanged := func(t *testing.T, fn *mir.Func) {
		t.Helper()
		if err := mir.Verify(fn); err != nil {
			t.Fatalf("input MIR invalid: %v\n%s", err, fn.Format())
		}
		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls:   []backend.FuncDecl{{Sym: fn.Name}},
			Funcs:   []*mir.Func{fn},
		}
		out := SinkNoSuspendGuards(unit)
		if out != unit {
			t.Fatalf("expected unsafe pattern %s to remain untouched, but was modified:\n%s", fn.Name, out.Funcs[0].Format())
		}
	}

	t.Run("call_before_branch", func(t *testing.T) {
		fn := mir.NewFunc("pkg.callBeforeBranch", spec)
		bSlow := fn.NewBlock("slow")
		bExit := fn.NewBlock("exit")
		p := fn.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
		mEn := fn.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
		cond := fn.Emit(0, mir.OpCall, 2, 0, "ext.check", mir.FlagIsMem, 3, p, mEn)
		fn.SetBranch(0, cond, bExit, bSlow)
		mS := fn.Emit(bSlow, mir.OpCall, 1, 0, "ext.slow", mir.FlagIsMem, 4, p, cond)
		fn.SetJump(bSlow, bExit)
		mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, cond, mS)
		mEx := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 6, mPhi)
		fn.SetReturn(bExit, mir.NoValue, mEx)
		runAndAssertUnchanged(t, fn)
	})

	t.Run("indirect_and_closure_and_suspend_not_call_free", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			op   mir.Op
		}{
			{"call_indirect", mir.OpCallIndirect},
			{"call_closure", mir.OpCallClosure},
			{"coro_suspend", mir.OpCoroSuspend},
		} {
			fn := mir.NewFunc("pkg."+tc.name, spec)
			pFn := fn.Emit(0, mir.OpParam, 5, 0, "", 0, 1)
			mEn := fn.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
			var mMid mir.ValueID
			if tc.op == mir.OpCoroSuspend {
				mMid = fn.Emit(0, tc.op, 1, 0, "", mir.FlagIsMem, 3, mEn)
			} else {
				mMid = fn.Emit(0, tc.op, 1, 7, "", mir.FlagIsMem, 3, pFn, mEn)
			}
			mEx := fn.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 4, mMid)
			fn.SetReturn(0, mir.NoValue, mEx)
			runAndAssertUnchanged(t, fn)
		}
	})

	t.Run("external_pred_into_slow", func(t *testing.T) {
		fn := mir.NewFunc("pkg.extPredSlow", spec)
		bA := fn.NewBlock("a")
		bSlow := fn.NewBlock("slow")
		bExit := fn.NewBlock("exit")
		cOuter := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
		cInner := fn.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
		fn.SetBranch(0, cOuter, bA, bSlow)

		mEn := fn.Emit(bA, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
		fn.SetBranch(bA, cInner, bExit, bSlow)

		mSlowIn := fn.Emit(bSlow, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 3, 0, mEn)
		mS := fn.Emit(bSlow, mir.OpCall, 1, 0, "ext.slow", mir.FlagIsMem, 4, mSlowIn)
		fn.SetJump(bSlow, bExit)

		mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, mEn, mS)
		mEx := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 6, mPhi)
		fn.SetReturn(bExit, mir.NoValue, mEx)
		runAndAssertUnchanged(t, fn)
	})

	t.Run("external_pred_into_exit", func(t *testing.T) {
		fn := mir.NewFunc("pkg.extPredExit", spec)
		bA := fn.NewBlock("a")
		bSlow := fn.NewBlock("slow")
		bExit := fn.NewBlock("exit")
		cOuter := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
		cInner := fn.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
		fn.SetBranch(0, cOuter, bA, bExit)

		mEn := fn.Emit(bA, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
		fn.SetBranch(bA, cInner, bExit, bSlow)

		mS := fn.Emit(bSlow, mir.OpCall, 1, 0, "ext.slow", mir.FlagIsMem, 3, mEn)
		fn.SetJump(bSlow, bExit)

		mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, 0, mEn, mS)
		mEx := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 5, mPhi)
		fn.SetReturn(bExit, mir.NoValue, mEx)
		runAndAssertUnchanged(t, fn)
	})

	t.Run("early_return_in_slow", func(t *testing.T) {
		fn := mir.NewFunc("pkg.earlyRetSlow", spec)
		bSlow := fn.NewBlock("slow")
		bSlowRet := fn.NewBlock("slow.ret")
		bExit := fn.NewBlock("exit")
		c1 := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
		c2 := fn.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
		mEn := fn.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
		fn.SetBranch(0, c1, bExit, bSlow)

		mS := fn.Emit(bSlow, mir.OpCall, 1, 0, "ext.slow", mir.FlagIsMem, 3, mEn)
		fn.SetBranch(bSlow, c2, bExit, bSlowRet)
		fn.SetReturn(bSlowRet, mir.NoValue, mS)

		mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, mEn, mS)
		mEx := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 5, mPhi)
		fn.SetReturn(bExit, mir.NoValue, mEx)
		runAndAssertUnchanged(t, fn)
	})

	t.Run("unsafe_user_call_in_unreachable_guard", func(t *testing.T) {
		fn := mir.NewFunc("pkg.userCallBeforePanic", spec)
		bBad := fn.NewBlock("bad.panic")
		bCas := fn.NewBlock("cas")
		bSlow := fn.NewBlock("slow")
		bExit := fn.NewBlock("exit")
		c1 := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
		c2 := fn.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
		mEn := fn.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
		fn.SetBranch(0, c1, bBad, bCas)

		// User call before panic: MUST NOT lose nosuspend protection!
		mU := fn.Emit(bBad, mir.OpCall, 1, 0, "pkg.blockingCleanup", mir.FlagIsMem, 3, mEn)
		fn.Emit(bBad, mir.OpCall, 1, 0, "__llgo2_panic_nil", mir.FlagIsMem, 3, mU)
		fn.Blocks[bBad].Term = mir.TermUnreachable

		fn.SetBranch(bCas, c2, bExit, bSlow)
		mS := fn.Emit(bSlow, mir.OpCall, 1, 0, "ext.slow", mir.FlagIsMem, 4, mEn)
		fn.SetJump(bSlow, bExit)

		mPhi := fn.Emit(bExit, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, mEn, mS)
		mEx := fn.Emit(bExit, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 6, mPhi)
		fn.SetReturn(bExit, mir.NoValue, mEx)
		runAndAssertUnchanged(t, fn)
	})
}

func TestNoSuspendSink_EndToEndLowerUnitInlineMutexLock(t *testing.T) {
	// End-to-end test through LowerUnit(OptO2, EnableSmallInline=true, EnableGCShadow=true):
	// Caller wraps sync.(*Mutex).Lock in Guard-1 nosuspend_enter/exit.
	// InlineSmall inlines Lock -> LowerOps lowers internal/runtime/atomic.Cas ->
	// SinkNoSuspendGuards sinks enter/exit strictly into lockSlow -> zero nosuspend on fast path!
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types, typeGC := noSuspendTestTypes()

	// Callee: sync.(*Mutex).Lock(m *int32)
	lockFn := mir.NewFunc("sync.(*Mutex).Lock", spec)
	bThen := lockFn.NewBlock("if.then")
	bDone := lockFn.NewBlock("if.done")
	pM := lockFn.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
	z0 := lockFn.Emit(0, mir.OpConstInt, 3, 0, "", 0, 1)
	z1 := lockFn.Emit(0, mir.OpConstInt, 3, 1, "", 0, 1)
	casOk := lockFn.Emit(0, mir.OpCall, 2, 0, "internal/runtime/atomic.Cas", mir.FlagIsMem, 2, pM, z0, z1, 0)
	lockFn.SetBranch(0, casOk, bThen, bDone)
	lockFn.SetReturn(bThen, mir.NoValue, casOk)
	mLS := lockFn.Emit(bDone, mir.OpCall, 1, 0, "internal/sync.(*Mutex).lockSlow", mir.FlagIsMem, 3, pM, casOk)
	lockFn.SetReturn(bDone, mir.NoValue, mLS)

	// Caller: pkg.guardInc(m *int32)
	caller := mir.NewFunc("pkg.guardInc", spec)
	cMu := caller.Emit(0, mir.OpParam, 6, 0, "", 0, 1)
	mEn := caller.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendEnter, mir.FlagIsMem, 2, 0)
	mLock := caller.Emit(0, mir.OpCall, 1, 0, "sync.(*Mutex).Lock", mir.FlagIsMem, 3, cMu, mEn)
	mEx := caller.Emit(0, mir.OpForeignCall, 1, 0, symNoSuspendExit, mir.FlagIsMem, 4, mLock)
	caller.SetReturn(0, mir.NoValue, mEx)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "sync.(*Mutex).Lock", AvailableExternally: true, ParamTypes: []hir.TypeID{6}},
			{Sym: "pkg.guardInc", ParamTypes: []hir.TypeID{6}},
			{Sym: "internal/runtime/atomic.Cas", IsExternal: true, ParamTypes: []hir.TypeID{6, 3, 3}, ResultTypes: []hir.TypeID{2}},
			{Sym: "internal/sync.(*Mutex).lockSlow", IsExternal: true, ParamTypes: []hir.TypeID{6}},
		},
		Funcs: []*mir.Func{lockFn, caller},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:               OpsOptions{OptLevel: backend.OptO2},
		EnableSmallInline: true,
		EnableGCShadow:    true,
	})

	outCaller := low.Funcs[1]
	if err := mir.Verify(outCaller); err != nil {
		t.Fatalf("mir.Verify(caller) failed: %v\n%s", err, outCaller.Format())
	}
	if hasCallSym(outCaller, "sync.(*Mutex).Lock") {
		t.Fatalf("expected sync.(*Mutex).Lock to be inlined into pkg.guardInc:\n%s", outCaller.Format())
	}
	if countSymInBlock(outCaller, 0, symNoSuspendEnter) != 0 {
		t.Fatalf("L-K5 violation: entry block 0 still has nosuspend_enter after LowerUnit:\n%s", outCaller.Format())
	}
	if countSymInFunc(outCaller, symNoSuspendEnter) != 1 || countSymInFunc(outCaller, symNoSuspendExit) != 1 {
		t.Fatalf("expected exactly 1 enter and 1 exit on slow path:\n%s", outCaller.Format())
	}
	// Verify enter, lockSlow, exit are all in the SAME cold slow block!
	foundSlow := false
	for bi := range outCaller.Blocks {
		if countSymInBlock(outCaller, bi, "internal/sync.(*Mutex).lockSlow") == 1 {
			foundSlow = true
			if countSymInBlock(outCaller, bi, symNoSuspendEnter) != 1 || countSymInBlock(outCaller, bi, symNoSuspendExit) != 1 {
				t.Fatalf("expected nosuspend_enter and nosuspend_exit co-located with lockSlow in block b%d:\n%s", bi, outCaller.Format())
			}
		}
	}
	if !foundSlow {
		t.Fatalf("expected internal/sync.(*Mutex).lockSlow call in pkg.guardInc:\n%s", outCaller.Format())
	}
}
