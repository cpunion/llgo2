package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func hasGCPushInBlock(fn *mir.Func, bi int) bool {
	for _, vid := range fn.Blocks[bi].Values {
		v := &fn.Values[vid]
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && len(v.AuxSym) >= 15 && v.AuxSym[:15] == "__llgo2_gc_push" {
			return true
		}
	}
	return false
}

func hasLazyCheckBlock(fn *mir.Func, inCycle []bool, onlyInCycle bool) bool {
	for bi := range fn.Blocks {
		if onlyInCycle && !inCycle[bi] {
			continue
		}
		lbl := fn.Blocks[bi].Label
		if lbl == "gc.lpush.do" || lbl == "gc.lpush.cont" {
			return true
		}
	}
	return false
}

func hasAnyPushInCycle(fn *mir.Func) bool {
	inCycle := mir.ComputeCycleBlocks(fn)
	for bi := range fn.Blocks {
		if !inCycle[bi] {
			continue
		}
		if hasGCPushInBlock(fn, bi) {
			return true
		}
		lbl := fn.Blocks[bi].Label
		if lbl == "gc.lpush.do" || lbl == "gc.lpush.cont" {
			return true
		}
	}
	return false
}

func TestGCShadow_UnguardedNestedLoopHoistsOutOfLoop(t *testing.T) {
	// Mirrors langbench.applyClosures:
	//   for r := 0; r < reps; r++ {
	//       for i := 0; i < n; i++ {
	//           fn := fns[i]   // loaded GC pointer live across call -> K=1
	//           x = fn(x)
	//       }
	//   }
	// Because reps <= 0 returns directly without calling fn, hasFastPathRet is true,
	// yet the loop is entered directly from block 0. LowerGCShadow MUST hoist the push
	// out of the loop (eager entry push) instead of checking `frame.prev == 1` every iter.
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 4: closure/obj ptr
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5: *ptr (base array)
		{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{
			{Type: 3, Offset: 0},
			{Type: 3, Offset: 1},
		}}, // 6: func(int64) int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.applyClosures", spec)
	b0 := mir.BlockID(0)
	bOuterHdr := fn.NewBlock("outer.hdr")
	bOuterBody := fn.NewBlock("outer.body")
	bInnerHdr := fn.NewBlock("inner.hdr")
	bInnerBody := fn.NewBlock("inner.body")
	bOuterLatch := fn.NewBlock("outer.latch")
	bRet := fn.NewBlock("ret")

	pBase := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pLen := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	pReps := fn.Emit(b0, mir.OpParam, 3, 2, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	c13 := fn.Emit(b0, mir.OpConstInt, 3, 13, "", 0, 1)
	fn.SetJump(b0, bOuterHdr)

	// Outer loop header.
	rPhi := fn.Emit(bOuterHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
	xOuterPhi := fn.Emit(bOuterHdr, mir.OpPhi, 3, 0, "", 0, 2, c13, c13)
	mOuterPhi := fn.Emit(bOuterHdr, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, 0, 0)
	outerCond := fn.Emit(bOuterHdr, mir.OpCmpLt, 2, 0, "", 0, 2, rPhi, pReps)
	fn.SetBranch(bOuterHdr, outerCond, bOuterBody, bRet)

	// Outer loop body jumps into inner loop.
	fn.SetJump(bOuterBody, bInnerHdr)

	// Inner loop header.
	iPhi := fn.Emit(bInnerHdr, mir.OpPhi, 3, 0, "", 0, 3, c0, c0)
	xInnerPhi := fn.Emit(bInnerHdr, mir.OpPhi, 3, 0, "", 0, 3, xOuterPhi, xOuterPhi)
	mInnerPhi := fn.Emit(bInnerHdr, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 3, mOuterPhi, mOuterPhi)
	innerCond := fn.Emit(bInnerHdr, mir.OpCmpLt, 2, 0, "", 0, 3, iPhi, pLen)
	fn.SetBranch(bInnerHdr, innerCond, bInnerBody, bOuterLatch)

	// Inner loop body: load closure ptr and invoke OpCallClosure (active SP!).
	elemPtr := fn.Emit(bInnerBody, mir.OpPtrIndex, 4, 0, "", 0, 4, pBase, iPhi)
	clos := fn.Emit(bInnerBody, mir.OpLoad, 4, 0, "", 0, 4, elemPtr, mInnerPhi)
	xNext := fn.Emit(bInnerBody, mir.OpCallClosure, 3, 6, "", mir.FlagNonNil, 5, clos, xInnerPhi, mInnerPhi)
	iNext := fn.Emit(bInnerBody, mir.OpAdd, 3, 0, "", 0, 6, iPhi, c1)
	fn.SetJump(bInnerBody, bInnerHdr)
	fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
	fn.Args[fn.Values[xInnerPhi].ArgOff+1] = xNext
	fn.Args[fn.Values[mInnerPhi].ArgOff+1] = xNext

	// Outer latch.
	rNext := fn.Emit(bOuterLatch, mir.OpAdd, 3, 0, "", 0, 7, rPhi, c1)
	fn.SetJump(bOuterLatch, bOuterHdr)
	fn.Args[fn.Values[rPhi].ArgOff+1] = rNext
	fn.Args[fn.Values[xOuterPhi].ArgOff+1] = xInnerPhi
	fn.Args[fn.Values[mOuterPhi].ArgOff+1] = mInnerPhi

	fn.SetReturn(bRet, xOuterPhi, mOuterPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.applyClosures", ParamTypes: []hir.TypeID{5, 3, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if hasAnyPushInCycle(out) {
		t.Fatalf("L-K3 violation: GC push or lazy check remained inside loop cycle!\n%s", out.Format())
	}
	if !hasGCPushInBlock(out, 0) {
		t.Fatalf("expected eager __llgo2_gc_push1 at entry block 0:\n%s", out.Format())
	}
	for _, b := range out.Blocks {
		if b.Label == "gc.lpop.do" {
			t.Fatalf("expected unconditional return pop (no gc.lpop.do):\n%s", out.Format())
		}
	}
}

func TestGCShadow_GuardedLoopHoistsToPreheaderBlock(t *testing.T) {
	// if n <= 0 { return 0 }  (fast path: 0 push, 0 pop, 0 TLS!)
	// // preheader block (outside loop): hoisted unconditional push!
	// for i := 0; i < n; i++ { call(load(p)) }  (0 per-iteration check!)
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 4
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.guardedLoopPreheader", spec)
	b0 := mir.BlockID(0)
	bFastRet := fn.NewBlock("fast.ret")
	bPre := fn.NewBlock("loop.pre")
	bLoopHdr := fn.NewBlock("loop.hdr")
	bLoopBody := fn.NewBlock("loop.body")
	bLoopExit := fn.NewBlock("loop.exit")

	pBase := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pN := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	isEmpty := fn.Emit(b0, mir.OpCmpLeq, 2, 0, "", 0, 1, pN, c0)
	fn.SetBranch(b0, isEmpty, bFastRet, bPre)

	fn.SetReturn(bFastRet, c0, 0)

	// Pure preheader block (zero memory ops of its own, testing mem-phi patching too!).
	fn.SetJump(bPre, bLoopHdr)

	iPhi := fn.Emit(bLoopHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
	accPhi := fn.Emit(bLoopHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
	mPhi := fn.Emit(bLoopHdr, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, 0, 0)
	cond := fn.Emit(bLoopHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, pN)
	fn.SetBranch(bLoopHdr, cond, bLoopBody, bLoopExit)

	elemPtr := fn.Emit(bLoopBody, mir.OpPtrIndex, 4, 0, "", 0, 3, pBase, iPhi)
	obj := fn.Emit(bLoopBody, mir.OpLoad, 4, 0, "", 0, 3, elemPtr, mPhi)
	res := fn.Emit(bLoopBody, mir.OpCall, 3, 0, "ext.step", mir.FlagIsMem, 4, obj, accPhi, mPhi)
	iNext := fn.Emit(bLoopBody, mir.OpAdd, 3, 0, "", 0, 5, iPhi, c1)
	fn.SetJump(bLoopBody, bLoopHdr)
	fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
	fn.Args[fn.Values[accPhi].ArgOff+1] = res
	fn.Args[fn.Values[mPhi].ArgOff+1] = res

	fn.SetReturn(bLoopExit, accPhi, mPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.guardedLoopPreheader", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "ext.step", IsExternal: true, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if hasGCPushInBlock(out, 0) {
		t.Fatalf("expected ZERO GC push in entry b0 on guarded loop:\n%s", out.Format())
	}
	if hasAnyPushInCycle(out) {
		t.Fatalf("L-K3 violation: GC push or lazy check remained inside guarded loop cycle!\n%s", out.Format())
	}
	foundPrePush := false
	for bi, b := range out.Blocks {
		if b.Label == "loop.pre" && hasGCPushInBlock(out, bi) {
			foundPrePush = true
		}
		if b.Label == "fast.ret" {
			for _, vid := range b.Values {
				if out.Values[vid].Op == mir.OpStore || out.Values[vid].Op == mir.OpCall {
					t.Fatalf("expected fast.ret to have zero GC push/pop overhead:\n%s", out.Format())
				}
			}
		}
		if b.Label == "gc.lpop.do" {
			t.Fatalf("expected unconditional pop at loop.exit (no gc.lpop.do):\n%s", out.Format())
		}
	}
	if !foundPrePush {
		t.Fatalf("expected hoisted __llgo2_gc_push1 in loop.pre preheader block:\n%s", out.Format())
	}
}

func TestGCShadow_GuardedLoopDirectEdgeHoistsToPreheaderEdge(t *testing.T) {
	// Entry block b0 branches DIRECTLY to (bLoopHdr, bFastRet) with no intermediate
	// preheader block. LowerGCShadow splits edge b0 -> bLoopHdr into gc.lpush.pre so
	// bFastRet pays 0 push/pop/TLS AND the loop pays 0 per-iteration check!
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 4
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.guardedLoopDirectEdge", spec)
	b0 := mir.BlockID(0)
	bFastRet := fn.NewBlock("fast.ret")
	bLoopHdr := fn.NewBlock("loop.hdr")
	bLoopExit := fn.NewBlock("loop.exit")

	pBase := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pN := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	hasWork := fn.Emit(b0, mir.OpCmpGt, 2, 0, "", 0, 1, pN, c0)
	fn.SetBranch(b0, hasWork, bLoopHdr, bFastRet)

	fn.SetReturn(bFastRet, c0, 0)

	iPhi := fn.Emit(bLoopHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
	accPhi := fn.Emit(bLoopHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
	mPhi := fn.Emit(bLoopHdr, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, 0, 0)
	elemPtr := fn.Emit(bLoopHdr, mir.OpPtrIndex, 4, 0, "", 0, 3, pBase, iPhi)
	obj := fn.Emit(bLoopHdr, mir.OpLoad, 4, 0, "", 0, 3, elemPtr, mPhi)
	res := fn.Emit(bLoopHdr, mir.OpCall, 3, 0, "ext.step", mir.FlagIsMem, 4, obj, accPhi, mPhi)
	iNext := fn.Emit(bLoopHdr, mir.OpAdd, 3, 0, "", 0, 5, iPhi, c1)
	again := fn.Emit(bLoopHdr, mir.OpCmpLt, 2, 0, "", 0, 5, iNext, pN)
	fn.SetBranch(bLoopHdr, again, bLoopHdr, bLoopExit)
	fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
	fn.Args[fn.Values[accPhi].ArgOff+1] = res
	fn.Args[fn.Values[mPhi].ArgOff+1] = res

	fn.SetReturn(bLoopExit, res, res)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.guardedLoopDirectEdge", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "ext.step", IsExternal: true, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if hasGCPushInBlock(out, 0) {
		t.Fatalf("expected ZERO GC push in entry b0:\n%s", out.Format())
	}
	if hasAnyPushInCycle(out) {
		t.Fatalf("L-K3 violation: GC push or lazy check remained inside loop cycle!\n%s", out.Format())
	}
	foundPreEdge := false
	for bi, b := range out.Blocks {
		if b.Label == "gc.lpush.pre" && hasGCPushInBlock(out, bi) {
			foundPreEdge = true
		}
	}
	if !foundPreEdge {
		t.Fatalf("expected edge-hoisted gc.lpush.pre block calling __llgo2_gc_push1:\n%s", out.Format())
	}
}

func TestGCShadow_ColdNonLoopBranchStaysLazy(t *testing.T) {
	// Genuine cold-safepoint function (no loop): fast path MUST stay 0-push / 0-TLS!
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 4
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.coldErrBranch", spec)
	b0 := mir.BlockID(0)
	bFast := fn.NewBlock("fast")
	bSlow := fn.NewBlock("slow")

	pHolder := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pErr := fn.Emit(b0, mir.OpParam, 2, 1, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	fn.SetBranch(b0, pErr, bSlow, bFast)

	fn.SetReturn(bFast, c0, 0)

	obj := fn.Emit(bSlow, mir.OpLoad, 4, 0, "", 0, 2, pHolder, 0)
	res := fn.Emit(bSlow, mir.OpCall, 3, 0, "ext.handleErr", mir.FlagIsMem, 3, obj, 0)
	fn.SetReturn(bSlow, res, res)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.coldErrBranch", ParamTypes: []hir.TypeID{5, 2}, ResultTypes: []hir.TypeID{3}},
			{Sym: "ext.handleErr", IsExternal: true, ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if hasGCPushInBlock(out, 0) {
		t.Fatalf("expected ZERO GC push in entry b0 for cold non-loop safepoint:\n%s", out.Format())
	}
	for _, vid := range out.Blocks[0].Values {
		v := &out.Values[vid]
		if v.Op == mir.OpStore || (v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.tls_ptr") {
			t.Fatalf("expected zero store/TLS in fast entry block b0:\n%s", out.Format())
		}
	}
	foundSlowPush := false
	for bi, b := range out.Blocks {
		if b.Label == "slow" && hasGCPushInBlock(out, bi) {
			foundSlowPush = true
		}
	}
	if !foundSlowPush {
		t.Fatalf("expected lazy/scoped push inside cold slow block:\n%s", out.Format())
	}
}

func TestGCShadow_TwoSequentialGuardedLoopsNoDoublePush(t *testing.T) {
	// if a { for ... { call(load(p)) } }
	// if b { for ... { call(load(p)) } }
	// Both loops hoist to their preheaders: pre1 pushes unconditionally, pre2 checks
	// sentinel `frame.prev == 1` ONCE outside loop 2 (preventing double-push when a&&b),
	// fast path (!a && !b) pays 0 push/pop/TLS, and neither loop contains any push/check!
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 4
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.twoGuardedLoops", spec)
	b0 := mir.BlockID(0)
	bPre1 := fn.NewBlock("pre1")
	bLoop1 := fn.NewBlock("loop1")
	bMid := fn.NewBlock("mid")
	bPre2 := fn.NewBlock("pre2")
	bLoop2 := fn.NewBlock("loop2")
	bRet := fn.NewBlock("ret")

	pBase := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pN1 := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	pN2 := fn.Emit(b0, mir.OpParam, 3, 2, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	do1 := fn.Emit(b0, mir.OpCmpGt, 2, 0, "", 0, 1, pN1, c0)
	fn.SetBranch(b0, do1, bPre1, bMid)

	fn.SetJump(bPre1, bLoop1)

	i1 := fn.Emit(bLoop1, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
	m1 := fn.Emit(bLoop1, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, 0, 0)
	ep1 := fn.Emit(bLoop1, mir.OpPtrIndex, 4, 0, "", 0, 3, pBase, i1)
	o1 := fn.Emit(bLoop1, mir.OpLoad, 4, 0, "", 0, 3, ep1, m1)
	r1 := fn.Emit(bLoop1, mir.OpCall, 3, 0, "ext.step", mir.FlagIsMem, 3, o1, i1, m1)
	i1Next := fn.Emit(bLoop1, mir.OpAdd, 3, 0, "", 0, 3, i1, c1)
	again1 := fn.Emit(bLoop1, mir.OpCmpLt, 2, 0, "", 0, 3, i1Next, pN1)
	fn.SetBranch(bLoop1, again1, bLoop1, bMid)
	fn.Args[fn.Values[i1].ArgOff+1] = i1Next
	fn.Args[fn.Values[m1].ArgOff+1] = r1

	mMid := fn.Emit(bMid, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 4, 0, r1)
	do2 := fn.Emit(bMid, mir.OpCmpGt, 2, 0, "", 0, 4, pN2, c0)
	fn.SetBranch(bMid, do2, bPre2, bRet)

	fn.SetJump(bPre2, bLoop2)

	i2 := fn.Emit(bLoop2, mir.OpPhi, 3, 0, "", 0, 5, c0, c0)
	m2 := fn.Emit(bLoop2, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 5, mMid, mMid)
	ep2 := fn.Emit(bLoop2, mir.OpPtrIndex, 4, 0, "", 0, 6, pBase, i2)
	o2 := fn.Emit(bLoop2, mir.OpLoad, 4, 0, "", 0, 6, ep2, m2)
	r2 := fn.Emit(bLoop2, mir.OpCall, 3, 0, "ext.step", mir.FlagIsMem, 6, o2, i2, m2)
	i2Next := fn.Emit(bLoop2, mir.OpAdd, 3, 0, "", 0, 6, i2, c1)
	again2 := fn.Emit(bLoop2, mir.OpCmpLt, 2, 0, "", 0, 6, i2Next, pN2)
	fn.SetBranch(bLoop2, again2, bLoop2, bRet)
	fn.Args[fn.Values[i2].ArgOff+1] = i2Next
	fn.Args[fn.Values[m2].ArgOff+1] = r2

	mRet := fn.Emit(bRet, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 7, mMid, r2)
	fn.SetReturn(bRet, c0, mRet)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.twoGuardedLoops", ParamTypes: []hir.TypeID{5, 3, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "ext.step", IsExternal: true, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerGCShadow(unit)
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if hasGCPushInBlock(out, 0) {
		t.Fatalf("expected ZERO GC push in entry b0:\n%s", out.Format())
	}
	if hasAnyPushInCycle(out) {
		t.Fatalf("L-K3 violation: GC push or lazy check remained inside a loop cycle!\n%s", out.Format())
	}
	// pre2 must be guarded by a conditional push (gc.lpush.do outside cycles) so
	// running both loops never double-pushes the shadow frame!
	inCycle := mir.ComputeCycleBlocks(out)
	if !hasLazyCheckBlock(out, inCycle, false) {
		t.Fatalf("expected conditional lazy-push guard (gc.lpush.do) at pre2 to prevent double-push:\n%s", out.Format())
	}
	if hasLazyCheckBlock(out, inCycle, true) {
		t.Fatalf("expected gc.lpush.do to live strictly OUTSIDE loop cycles:\n%s", out.Format())
	}
}

func TestGCShadow_ColdPreemptSlowInsideLoopStaysLazy(t *testing.T) {
	// A tight loop with a local heap pointer whose ONLY active safepoint is
	// __llgo2_gc_safepoint in a cold preempt.slow side block MUST keep the push
	// inside preempt.slow so STW-free calls pay 0 __llgo2_gc_push / TLS overhead.
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 3
		{Kind: hir.TypePointer, Elem: 3, Size: 8, Align: 8}, // 4: *int64
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 5: **int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	fn := mir.NewFunc("pkg.sumWithColdPreempt", spec)
	b0 := mir.BlockID(0)
	bLoop := fn.NewBlock("loop")
	bBody := fn.NewBlock("body")
	bExit := fn.NewBlock("exit")

	pHolder := fn.Emit(b0, mir.OpParam, 5, 0, "", 0, 1)
	pN := fn.Emit(b0, mir.OpParam, 3, 1, "", 0, 1)
	c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
	c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
	// Load local pointer from mutable holder (not caller-rooted OpParam -> active root!).
	localPtr := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 2, pHolder, 0)
	fn.SetJump(b0, bLoop)

	iPhi := fn.Emit(bLoop, mir.OpPhi, 3, 0, "", 0, 3, c0, c0)
	sumPhi := fn.Emit(bLoop, mir.OpPhi, 3, 0, "", 0, 3, c0, c0)
	mPhi := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 3, 0, 0)
	cond := fn.Emit(bLoop, mir.OpCmpLt, 2, 0, "", 0, 3, iPhi, pN)
	fn.SetBranch(bLoop, cond, bBody, bExit)

	mAfterPreempt := fn.Emit(bBody, mir.OpPreemptCheck, 1, 0, "", mir.FlagBoundedLoop, 4, mPhi)
	val := fn.Emit(bBody, mir.OpLoad, 3, 0, "", 0, 5, localPtr, mAfterPreempt)
	sumNext := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 5, sumPhi, val)
	iNext := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 6, iPhi, c1)
	fn.SetJump(bBody, bLoop)
	fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
	fn.Args[fn.Values[sumPhi].ArgOff+1] = sumNext
	fn.Args[fn.Values[mPhi].ArgOff+1] = mAfterPreempt

	fn.SetReturn(bExit, sumPhi, mPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.sumWithColdPreempt", ParamTypes: []hir.TypeID{5, 3}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	low := LowerUnit(unit, UnitOptions{
		Ops:            OpsOptions{OptLevel: backend.OptO2},
		EnableGCShadow: true,
	})
	out := low.Funcs[0]
	if err := mir.Verify(out); err != nil {
		t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
	}
	if hasGCPushInBlock(out, 0) {
		t.Fatalf("expected cold preempt.slow inside loop to NOT force eager push in b0:\n%s", out.Format())
	}
	// Verify hot loop/body blocks contain zero GC push calls (push stays strictly off the hot path in gc.lpush.do reachable from preempt.slow).
	for bi, b := range out.Blocks {
		if (b.Label == "loop" || b.Label == "body" || b.Label == "preempt.cont") && hasGCPushInBlock(out, bi) {
			t.Fatalf("unexpected GC push in hot loop block %s:\n%s", b.Label, out.Format())
		}
	}
}
