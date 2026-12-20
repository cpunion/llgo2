package lower

import (
	"strings"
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

// countGCSlotStoresInBlock counts OpStore instructions inside block bi whose
// destination address traces back to the `.gc.frame` alloca's slots array.
func countGCSlotStoresInBlock(fn *mir.Func, bi int) int {
	frameVid := mir.NoValue
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc && fn.Values[i].AuxSym == ".gc.frame" {
			frameVid = mir.ValueID(i)
			break
		}
	}
	if frameVid == mir.NoValue {
		return 0
	}
	isSlotAddr := func(addr mir.ValueID) bool {
		cur := addr
		for step := 0; step < 6 && int(cur) < len(fn.Values); step++ {
			v := &fn.Values[cur]
			if v.Op == mir.OpFieldAddr && v.AuxInt == 3 {
				args := fn.ValueArgs(cur)
				if len(args) >= 1 && args[0] == frameVid {
					return true
				}
			}
			if v.Op == mir.OpPtrIndex || v.Op == mir.OpFieldAddr {
				args := fn.ValueArgs(cur)
				if len(args) >= 1 && args[0] != cur {
					cur = args[0]
					continue
				}
			}
			break
		}
		return false
	}
	n := 0
	for _, vid := range fn.Blocks[bi].Values {
		v := &fn.Values[vid]
		if v.Op == mir.OpStore {
			args := fn.ValueArgs(vid)
			if len(args) >= 2 && isSlotAddr(args[0]) {
				n++
			}
		}
	}
	return n
}

func countNonNilGCSlotStoresInBlock(fn *mir.Func, bi int) int {
	frameVid := mir.NoValue
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpAlloc && fn.Values[i].AuxSym == ".gc.frame" {
			frameVid = mir.ValueID(i)
			break
		}
	}
	if frameVid == mir.NoValue {
		return 0
	}
	isSlotAddr := func(addr mir.ValueID) bool {
		cur := addr
		for step := 0; step < 6 && int(cur) < len(fn.Values); step++ {
			v := &fn.Values[cur]
			if v.Op == mir.OpFieldAddr && v.AuxInt == 3 {
				args := fn.ValueArgs(cur)
				if len(args) >= 1 && args[0] == frameVid {
					return true
				}
			}
			if v.Op == mir.OpPtrIndex || v.Op == mir.OpFieldAddr {
				args := fn.ValueArgs(cur)
				if len(args) >= 1 && args[0] != cur {
					cur = args[0]
					continue
				}
			}
			break
		}
		return false
	}
	n := 0
	for _, vid := range fn.Blocks[bi].Values {
		v := &fn.Values[vid]
		if v.Op == mir.OpStore {
			args := fn.ValueArgs(vid)
			if len(args) >= 2 && isSlotAddr(args[0]) && fn.Values[args[1]].Op != mir.OpConstNil {
				n++
			}
		}
	}
	return n
}

func countNilGCSlotStoresInBlock(fn *mir.Func, bi int) int {
	return countGCSlotStoresInBlock(fn, bi) - countNonNilGCSlotStoresInBlock(fn, bi)
}

// TestGCShadow_FieldInitStructLiteralUnwrapsToEnvAndPreLoopRoot verifies Part 2A:
//   - A local struct literal `smallRec{K: i, P: envPtr}` constructed inside a loop
//     with a caller-rooted `.env` pointer unwraps to mir.NoValue (0 GC slots, no frame).
//   - Negative controls: escaping struct alloca, store-after-load, two stores to the
//     same field, and FlagNoZeroInit with unstored pointer field MUST NOT drop rooting.
func TestGCShadow_FieldInitStructLiteralUnwrapsToEnvAndPreLoopRoot(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	// Type 5: struct{ K int64; P unsafe.Pointer; Q unsafe.Pointer }
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 4
		{Kind: hir.TypeStruct, Fields: []hir.FieldDesc{ // 5
			{Type: 3, Offset: 0},
			{Type: 4, Offset: 8},
			{Type: 4, Offset: 16},
		}, Size: 24, Align: 8},
		{Kind: hir.TypeStruct, Fields: []hir.FieldDesc{ // 6: closure .env { ptr }
			{Type: 4, Offset: 0},
		}, Size: 8, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 24, Bitmap: (1 << 1) | (1 << 2)}
	typeGC[6] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	buildStructLitLoop := func(mode string) *mir.Func {
		fn := mir.NewFunc("pkg.structLit_"+mode, spec)
		b0 := mir.BlockID(0)
		bHdr := fn.NewBlock("loop.hdr")
		bBody := fn.NewBlock("loop.body")
		bExit := fn.NewBlock("exit")

		m := mir.ValueID(0)
		envP := fn.Emit(b0, mir.OpParam, 4, 0, ".env", 0, 1)
		pN := fn.Emit(b0, mir.OpParam, 3, 1, "n", 0, 1)
		c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
		envFld := fn.Emit(b0, mir.OpFieldAddr, 6, 0, "", 0, 1, envP)
		envAnchor := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 1, envFld, m)
		var allocFlags mir.ValueFlags
		if mode == "nozero_unstored" {
			allocFlags = mir.FlagNoZeroInit
		}
		recSlot := fn.Emit(b0, mir.OpAlloc, 5, 0, ".rec", allocFlags, 1, m)
		m = recSlot
		fn.SetJump(b0, bHdr)

		iPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
		mPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 2, m, m)
		cond := fn.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, pN)
		fn.SetBranch(bHdr, cond, bBody, bExit)

		bm := mPhi
		fK := fn.Emit(bBody, mir.OpFieldAddr, 5, 0, "", 0, 3, recSlot)
		fP := fn.Emit(bBody, mir.OpFieldAddr, 5, 1, "", 0, 3, recSlot)
		var loaded mir.ValueID
		switch mode {
		case "env_clean":
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fK, iPhi, bm)
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fP, envAnchor, bm)
			loaded = fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 3, recSlot, bm)
		case "nozero_unstored":
			// Q (field 2) is unstored and FlagNoZeroInit is set -> Q cannot be assumed nil!
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fK, iPhi, bm)
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fP, envAnchor, bm)
			loaded = fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 3, recSlot, bm)
		case "two_stores":
			pNew := fn.Emit(bBody, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 3, bm)
			bm = pNew
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fP, envAnchor, bm)
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fP, pNew, bm)
			loaded = fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 3, recSlot, bm)
		case "escape_alloc":
			pNew := fn.Emit(bBody, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 3, bm)
			bm = pNew
			bm = fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 3, fP, pNew, bm)
			bm = fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.escape", 0, 3, recSlot, bm)
			loaded = fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 3, recSlot, bm)
		}
		bm = fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.mayGC", 0, 4, bm)
		bm = fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.consumeRec", 0, 5, loaded, bm)
		iNext := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 6, iPhi, c1)
		fn.SetJump(bBody, bHdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = bm

		fn.SetReturn(bExit, iPhi, mPhi)

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: fn.Name, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}, HasClosureEnv: true},
				{Sym: "pkg.allocPtr", IsExternal: true, ResultTypes: []hir.TypeID{4}},
				{Sym: "pkg.escape", IsExternal: true, ParamTypes: []hir.TypeID{4}},
				{Sym: "pkg.mayGC", IsExternal: true},
				{Sym: "pkg.consumeRec", IsExternal: true, ParamTypes: []hir.TypeID{5}},
			},
			Funcs: []*mir.Func{fn},
		}
		// Run LowerGCShadow directly (without prior mem2reg) so the unpromoted
		// field-initialized struct alloca `.rec` exercises singleFieldStoreSrc.
		low := LowerGCShadow(unit)
		out := low.Funcs[0]
		if err := mir.Verify(out); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v\n%s", mode, err, out.Format())
		}
		return out
	}

	// Positive: `.rec` with `.env` pointer & zero-init unstored Q requires ZERO GC frame!
	clean := buildStructLitLoop("env_clean")
	for i := range clean.Values {
		if clean.Values[i].Op == mir.OpAlloc && clean.Values[i].AuxSym == ".gc.frame" {
			t.Fatalf("expected env_clean struct literal to require ZERO .gc.frame:\n%s", clean.Format())
		}
	}

	// Negative controls MUST keep `.gc.frame` so unstored/overwritten/escaped pointers stay rooted!
	for _, neg := range []string{"nozero_unstored", "two_stores", "escape_alloc"} {
		out := buildStructLitLoop(neg)
		hasFrame := false
		for i := range out.Values {
			if out.Values[i].Op == mir.OpAlloc && out.Values[i].AuxSym == ".gc.frame" {
				hasFrame = true
				break
			}
		}
		if !hasFrame {
			t.Fatalf("negative control %s MUST retain .gc.frame to keep pointers rooted:\n%s", neg, out.Format())
		}
	}
}

// TestGCShadow_LoopInvariantSinkLazyStoreHoistingAndPostLoopNulling verifies Part 2B:
//   - Under useLazyPush + sinkLazyStores, a loop-invariant heap pointer `p` live across
//     every safepoint inside a guarded loop is stored ONCE in the split preheader edge
//     (zero non-nil GC slot stores inside the loop body!).
//   - A post-loop safepoint where `p` is dead STILL nulls `p`'s GC slot (zero false retention).
//   - Negative control: if a second safepoint inside the loop does NOT keep `p` live
//     (so `p`'s slot gets nulled inside the loop), `p` MUST NOT be skipped before the first SP!
func TestGCShadow_LoopInvariantSinkLazyStoreHoistingAndPostLoopNulling(t *testing.T) {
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
		{Kind: hir.TypeStruct, Fields: []hir.FieldDesc{ // 5: struct{ ptr *int64 }
			{Type: 4, Offset: 0},
		}, Size: 8, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[5] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	t.Run("hoist_preheader_edge_and_null_post_loop", func(t *testing.T) {
		fn := mir.NewFunc("pkg.hoistLoopInvRoot", spec)
		b0 := mir.BlockID(0)
		bFast := fn.NewBlock("fast.ret")
		bPre := fn.NewBlock("pre.alloc")
		bHdr := fn.NewBlock("loop.hdr")
		bBody := fn.NewBlock("loop.body")
		bAfter := fn.NewBlock("after.loop")

		m0 := mir.ValueID(0)
		_ = fn.Emit(b0, mir.OpParam, 4, 0, "unused", 0, 1)
		pN := fn.Emit(b0, mir.OpParam, 3, 1, "n", 0, 1)
		c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
		isZero := fn.Emit(b0, mir.OpCmpLeq, 2, 0, "", 0, 1, pN, c0)
		fn.SetBranch(b0, isZero, bFast, bPre)

		fn.SetReturn(bFast, c0, m0)

		// Pre-loop heap pointers allocated in bPre:
		//  - pHeap is live across the loop (and wrapped in a struct literal inside loop)
		//  - pPost is live across the post-loop safepoint `pkg.afterGC` (where pHeap is DEAD!)
		pHeap := fn.Emit(bPre, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 2, m0)
		pPost := fn.Emit(bPre, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 2, pHeap)
		fn.SetJump(bPre, bHdr)

		iPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 3, c0, c0)
		mPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 3, pPost, pPost)
		cond := fn.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 3, iPhi, pN)
		fn.SetBranch(bHdr, cond, bBody, bAfter)

		// Inside loop: struct literal {P: pHeap} + safepoint `mayGC` + use of struct.
		rec := fn.Emit(bBody, mir.OpAlloc, 5, 0, ".rec", 0, 4, mPhi)
		fP := fn.Emit(bBody, mir.OpFieldAddr, 5, 0, "", 0, 4, rec)
		bm := fn.Emit(bBody, mir.OpStore, 1, 0, "", 0, 4, fP, pHeap, rec)
		ld := fn.Emit(bBody, mir.OpLoad, 5, 0, "", 0, 4, rec, bm)
		bm = fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.mayGC", 0, 5, bm)
		bm = fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.useRec", 0, 6, ld, bm)
		iNext := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 7, iPhi, c1)
		fn.SetJump(bBody, bHdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = bm

		// Post-loop active safepoint where pPost is live and pHeap is DEAD ->
		// pHeap's hoisted slot MUST be nulled before pkg.afterGC (zero false retention!).
		mAfter := fn.Emit(bAfter, mir.OpCall, 1, 0, "pkg.afterGC", 0, 8, mPhi)
		mAfter2 := fn.Emit(bAfter, mir.OpCall, 1, 0, "pkg.usePtr", 0, 9, pPost, mAfter)
		fn.SetReturn(bAfter, iPhi, mAfter2)

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: fn.Name, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}},
				{Sym: "pkg.allocPtr", IsExternal: true, ResultTypes: []hir.TypeID{4}},
				{Sym: "pkg.mayGC", IsExternal: true},
				{Sym: "pkg.useRec", IsExternal: true, ParamTypes: []hir.TypeID{5}},
				{Sym: "pkg.usePtr", IsExternal: true, ParamTypes: []hir.TypeID{4}},
				{Sym: "pkg.afterGC", IsExternal: true},
			},
			Funcs: []*mir.Func{fn},
		}
		low := LowerUnit(unit, UnitOptions{
			Ops:            OpsOptions{OptLevel: backend.OptO3},
			EnableGCShadow: true,
		})
		out := low.Funcs[0]
		if err := mir.Verify(out); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
		}
		// 1. Inside loop.body: ZERO non-nil GC slot stores!
		for bi, b := range out.Blocks {
			if b.Label == "loop.body" {
				if got := countNonNilGCSlotStoresInBlock(out, bi); got != 0 {
					t.Fatalf("expected 0 non-nil GC slot stores inside loop.body (hoisted to pre.alloc), got %d:\n%s", got, out.Format())
				}
			}
		}
		// 2. In pre.alloc: at least 1 non-nil GC slot store (the hoisted store of pHeap!).
		preStores := 0
		for bi, b := range out.Blocks {
			if b.Label == "pre.alloc" || strings.HasPrefix(b.Label, "gc.lpush.") {
				preStores += countNonNilGCSlotStoresInBlock(out, bi)
			}
		}
		if preStores == 0 {
			t.Fatalf("expected hoisted non-nil GC slot store in pre.alloc:\n%s", out.Format())
		}
		// 3. In after.loop: slot MUST be nulled before pkg.afterGC (zero false retention!).
		afterNulls := 0
		for bi, b := range out.Blocks {
			if b.Label == "after.loop" {
				afterNulls += countNilGCSlotStoresInBlock(out, bi)
			}
		}
		if afterNulls == 0 {
			t.Fatalf("expected post-loop safepoint after.loop to null hoisted dead slot (zero false retention):\n%s", out.Format())
		}
	})

	t.Run("negative_slot_nulled_in_loop_not_hoisted", func(t *testing.T) {
		// In this loop, `pHeap` is live at sp1 (pkg.mayGC1) on branch A, NOT live at
		// sp2 (pkg.mayGC2) which always runs later in the same iteration and nulls slot 0.
		// Therefore pHeap MUST NOT be skipped at sp1!
		fn := mir.NewFunc("pkg.slotNulledInLoop", spec)
		b0 := mir.BlockID(0)
		bFast := fn.NewBlock("fast.ret")
		bPre := fn.NewBlock("pre.alloc")
		bHdr := fn.NewBlock("loop.hdr")
		bIf := fn.NewBlock("if.live")
		bJoin := fn.NewBlock("loop.join")
		bAfter := fn.NewBlock("after.loop")

		m0 := mir.ValueID(0)
		pN := fn.Emit(b0, mir.OpParam, 3, 0, "n", 0, 1)
		c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
		isZero := fn.Emit(b0, mir.OpCmpLeq, 2, 0, "", 0, 1, pN, c0)
		fn.SetBranch(b0, isZero, bFast, bPre)

		fn.SetReturn(bFast, c0, m0)

		pHeap := fn.Emit(bPre, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 2, m0)
		fn.SetJump(bPre, bHdr)

		iPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 3, c0, c0)
		mPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 3, pHeap, pHeap)
		cond := fn.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 3, iPhi, pN)
		fn.SetBranch(bHdr, cond, bIf, bAfter)

		// First safepoint in loop: pHeap is live across sp1, used by usePtr, then DEAD at sp2!
		// Wait: to keep pHeap live across loop iterations AND dead at sp2, only branch to bJoin
		// where sp2 runs BEFORE looping back? No, if pHeap is used on next iteration it would
		// also be live at sp2! Instead, allocate a SECOND pointer q inside the loop that is live
		// at sp2 while pHeap is only used inside bIf BEFORE sp2? Wait: if pHeap is used on the
		// NEXT iteration's bIf, backward liveness keeps pHeap live at sp2 too!
		// What makes a slot nulled inside a loop is a loop-local pointer `q` defined in bIf,
		// live at sp1, dead at sp2 — OR a different pre-loop pointer `p2` sharing slot 0 at sp2!
		qLocal := fn.Emit(bIf, mir.OpCall, 4, 0, "pkg.allocPtr", 0, 4, mPhi)
		m1 := fn.Emit(bIf, mir.OpCall, 1, 0, "pkg.mayGC1", 0, 5, qLocal)
		m2 := fn.Emit(bIf, mir.OpCall, 1, 0, "pkg.usePtr", 0, 6, qLocal, m1)
		fn.SetJump(bIf, bJoin)

		m3 := fn.Emit(bJoin, mir.OpCall, 1, 0, "pkg.mayGC2", 0, 7, m2)
		iNext := fn.Emit(bJoin, mir.OpAdd, 3, 0, "", 0, 8, iPhi, c1)
		fn.SetJump(bJoin, bHdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = m3

		mAfter := fn.Emit(bAfter, mir.OpCall, 1, 0, "pkg.usePtr", 0, 9, pHeap, mPhi)
		fn.SetReturn(bAfter, iPhi, mAfter)

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: fn.Name, ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
				{Sym: "pkg.allocPtr", IsExternal: true, ResultTypes: []hir.TypeID{4}},
				{Sym: "pkg.mayGC1", IsExternal: true},
				{Sym: "pkg.mayGC2", IsExternal: true},
				{Sym: "pkg.usePtr", IsExternal: true, ParamTypes: []hir.TypeID{4}},
			},
			Funcs: []*mir.Func{fn},
		}
		low := LowerUnit(unit, UnitOptions{
			Ops:            OpsOptions{OptLevel: backend.OptO3},
			EnableGCShadow: true,
		})
		out := low.Funcs[0]
		if err := mir.Verify(out); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
		}
		// Loop-variant `qLocal` MUST still be stored inside `if.live` (NOT hoisted out!).
		ifStores := 0
		for bi, b := range out.Blocks {
			if b.Label == "if.live" {
				ifStores += countNonNilGCSlotStoresInBlock(out, bi)
			}
		}
		if ifStores == 0 {
			t.Fatalf("loop-variant pointer qLocal MUST remain stored inside if.live:\n%s", out.Format())
		}
	})

	t.Run("hoist_push_on_edge_split_preheader", func(t *testing.T) {
		// Guarded loop entered directly from b0 (TermBranch -> bFast / bHdr) where
		// `pLoaded` is loaded from a mutable holder in b0 (active root, not OpParam)
		// and live across `pkg.mayGC` inside loop.body. Shrink-wrapping splits edge
		// b0 -> bHdr into `gc.lpush.pre`, and Part 2B hoists `pLoaded`'s store into
		// `gc.lpush.pre` -> 0 non-nil GC slot stores inside loop.body, and 0 in b0!
		fn := mir.NewFunc("pkg.hoistEdgePreheader", spec)
		b0 := mir.BlockID(0)
		bFast := fn.NewBlock("fast.ret")
		bHdr := fn.NewBlock("loop.hdr")
		bBody := fn.NewBlock("loop.body")
		bAfter := fn.NewBlock("after.loop")

		m0 := mir.ValueID(0)
		pHolder := fn.Emit(b0, mir.OpParam, 4, 0, "holder", 0, 1)
		pN := fn.Emit(b0, mir.OpParam, 3, 1, "n", 0, 1)
		c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
		pLoaded := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 1, pHolder, m0)
		isZero := fn.Emit(b0, mir.OpCmpLeq, 2, 0, "", 0, 1, pN, c0)
		fn.SetBranch(b0, isZero, bFast, bHdr)

		fn.SetReturn(bFast, c0, m0)

		iPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
		mPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 2, m0, m0)
		cond := fn.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, pN)
		fn.SetBranch(bHdr, cond, bBody, bAfter)

		m1 := fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.mayGC", 0, 3, mPhi)
		m2 := fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.usePtr", 0, 4, pLoaded, m1)
		iNext := fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 5, iPhi, c1)
		fn.SetJump(bBody, bHdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = m2

		fn.SetReturn(bAfter, iPhi, mPhi)

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: fn.Name, ParamTypes: []hir.TypeID{4, 3}, ResultTypes: []hir.TypeID{3}},
				{Sym: "pkg.mayGC", IsExternal: true},
				{Sym: "pkg.usePtr", IsExternal: true, ParamTypes: []hir.TypeID{4}},
			},
			Funcs: []*mir.Func{fn},
		}
		low := LowerUnit(unit, UnitOptions{
			Ops:            OpsOptions{OptLevel: backend.OptO3},
			EnableGCShadow: true,
		})
		out := low.Funcs[0]
		if err := mir.Verify(out); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
		}
		// 1. Entry b0 must stay 100% fast-path (0 GC slot stores).
		if got := countNonNilGCSlotStoresInBlock(out, 0); got != 0 {
			t.Fatalf("expected 0 non-nil GC slot stores on fast-path entry b0, got %d:\n%s", got, out.Format())
		}
		// 2. Inside loop.body: 0 non-nil GC slot stores!
		for bi, b := range out.Blocks {
			if b.Label == "loop.body" {
				if got := countNonNilGCSlotStoresInBlock(out, bi); got != 0 {
					t.Fatalf("expected 0 non-nil GC slot stores inside loop.body (hoisted to gc.lpush.pre), got %d:\n%s", got, out.Format())
				}
			}
		}
		// 3. Split edge block `gc.lpush.pre` must hold the hoisted store!
		edgeStores := 0
		for bi, b := range out.Blocks {
			if b.Label == "gc.lpush.pre" {
				edgeStores += countNonNilGCSlotStoresInBlock(out, bi)
			}
		}
		if edgeStores == 0 {
			t.Fatalf("expected hoisted non-nil GC slot store in gc.lpush.pre:\n%s", out.Format())
		}
	})
}

// TestGCShadow_ColdNonLatchLoopSideSafepointStaysLazy verifies L1:
//   - Positive (maps.(*Iter).Next pattern): a loop with an SP-free hot path and
//     a cold non-latch-dominating side branch calling a slow safepoint keeps the
//     GC shadow push strictly lazy inside the cold side branch (0 push in entry
//     or loop preheader!).
//   - Negative (50/50 if/else where BOTH arms call a safepoint -> NO SP-free
//     backedge or fast return): push MUST still hoist out to the preheader!
func TestGCShadow_ColdNonLatchLoopSideSafepointStaysLazy(t *testing.T) {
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
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	t.Run("cold_side_branch_in_sp_free_loop_stays_lazy", func(t *testing.T) {
		fn := mir.NewFunc("pkg.iterLikeFastLoop", spec)
		b0 := mir.BlockID(0)
		bHdr := fn.NewBlock("loop.hdr")
		bCheck := fn.NewBlock("loop.check")
		bCold := fn.NewBlock("loop.cold")
		bLatch := fn.NewBlock("loop.latch")
		bExit := fn.NewBlock("exit")

		m0 := mir.ValueID(0)
		pHolder := fn.Emit(b0, mir.OpParam, 4, 0, "holder", 0, 1)
		pN := fn.Emit(b0, mir.OpParam, 3, 1, "n", 0, 1)
		pFlag := fn.Emit(b0, mir.OpParam, 2, 2, "grown", 0, 1)
		c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
		pRoot := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 1, pHolder, m0)
		fn.SetJump(b0, bHdr)

		iPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
		mPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 2, m0, m0)
		cond := fn.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, pN)
		fn.SetBranch(bHdr, cond, bCheck, bExit)

		fn.SetBranch(bCheck, pFlag, bCold, bLatch)

		mCold := fn.Emit(bCold, mir.OpCall, 1, 0, "pkg.coldSlow", 0, 3, pRoot, mPhi)
		fn.SetJump(bCold, bLatch)

		mJoin := fn.Emit(bLatch, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 4, mPhi, mCold)
		iNext := fn.Emit(bLatch, mir.OpAdd, 3, 0, "", 0, 4, iPhi, c1)
		fn.SetJump(bLatch, bHdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = mJoin

		fn.SetReturn(bExit, iPhi, mPhi)

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: fn.Name, ParamTypes: []hir.TypeID{4, 3, 2}, ResultTypes: []hir.TypeID{3}},
				{Sym: "pkg.coldSlow", IsExternal: true, ParamTypes: []hir.TypeID{4}},
			},
			Funcs: []*mir.Func{fn},
		}
		low := LowerUnit(unit, UnitOptions{
			Ops:            OpsOptions{OptLevel: backend.OptO3},
			EnableGCShadow: true,
		})
		out := low.Funcs[0]
		if err := mir.Verify(out); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
		}
		// Entry block b0 MUST NOT perform an eager GC push or TLS call!
		if hasGCPushInBlock(out, 0) {
			t.Fatalf("expected cold non-latch side branch to NOT force eager push in b0:\n%s", out.Format())
		}
		for _, vid := range out.Blocks[0].Values {
			if out.Values[vid].Op == mir.OpIntrinsic && out.Values[vid].AuxSym == "llgo2.tls_ptr" {
				t.Fatalf("unexpected llgo2.tls_ptr in entry b0 for cold-side loop:\n%s", out.Format())
			}
		}
		// Hot loop blocks (loop.hdr, loop.check, loop.latch) MUST NOT push!
		for bi, b := range out.Blocks {
			if b.Label == "loop.hdr" || b.Label == "loop.check" || b.Label == "loop.latch" || b.Label == "gc.lpush.pre" {
				if hasGCPushInBlock(out, bi) {
					t.Fatalf("unexpected GC push in hot block %s:\n%s", b.Label, out.Format())
				}
			}
		}
	})

	t.Run("negative_both_arms_have_sp_hoists_push", func(t *testing.T) {
		fn := mir.NewFunc("pkg.bothArmsHaveSP", spec)
		b0 := mir.BlockID(0)
		bFast := fn.NewBlock("fast.ret")
		bHdr := fn.NewBlock("loop.hdr")
		bCheck := fn.NewBlock("loop.check")
		bA := fn.NewBlock("arm.a")
		bB := fn.NewBlock("arm.b")
		bLatch := fn.NewBlock("loop.latch")
		bExit := fn.NewBlock("exit")

		m0 := mir.ValueID(0)
		pHolder := fn.Emit(b0, mir.OpParam, 4, 0, "holder", 0, 1)
		pN := fn.Emit(b0, mir.OpParam, 3, 1, "n", 0, 1)
		pFlag := fn.Emit(b0, mir.OpParam, 2, 2, "flag", 0, 1)
		c0 := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 1)
		c1 := fn.Emit(b0, mir.OpConstInt, 3, 1, "", 0, 1)
		pRoot := fn.Emit(b0, mir.OpLoad, 4, 0, "", 0, 1, pHolder, m0)
		isZero := fn.Emit(b0, mir.OpCmpLeq, 2, 0, "", 0, 1, pN, c0)
		fn.SetBranch(b0, isZero, bFast, bHdr)

		fn.SetReturn(bFast, c0, m0)

		iPhi := fn.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 2, c0, c0)
		mPhi := fn.Emit(bHdr, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 2, m0, m0)
		cond := fn.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iPhi, pN)
		fn.SetBranch(bHdr, cond, bCheck, bExit)

		fn.SetBranch(bCheck, pFlag, bA, bB)

		mA := fn.Emit(bA, mir.OpCall, 1, 0, "pkg.spA", 0, 3, pRoot, mPhi)
		fn.SetJump(bA, bLatch)
		mB := fn.Emit(bB, mir.OpCall, 1, 0, "pkg.spB", 0, 4, pRoot, mPhi)
		fn.SetJump(bB, bLatch)

		mJoin := fn.Emit(bLatch, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 5, mA, mB)
		iNext := fn.Emit(bLatch, mir.OpAdd, 3, 0, "", 0, 5, iPhi, c1)
		fn.SetJump(bLatch, bHdr)
		fn.Args[fn.Values[iPhi].ArgOff+1] = iNext
		fn.Args[fn.Values[mPhi].ArgOff+1] = mJoin

		fn.SetReturn(bExit, iPhi, mPhi)

		unit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  typeGC,
			Decls: []backend.FuncDecl{
				{Sym: fn.Name, ParamTypes: []hir.TypeID{4, 3, 2}, ResultTypes: []hir.TypeID{3}},
				{Sym: "pkg.spA", IsExternal: true, ParamTypes: []hir.TypeID{4}},
				{Sym: "pkg.spB", IsExternal: true, ParamTypes: []hir.TypeID{4}},
			},
			Funcs: []*mir.Func{fn},
		}
		low := LowerUnit(unit, UnitOptions{
			Ops:            OpsOptions{OptLevel: backend.OptO3},
			EnableGCShadow: true,
		})
		out := low.Funcs[0]
		if err := mir.Verify(out); err != nil {
			t.Fatalf("mir.Verify failed: %v\n%s", err, out.Format())
		}
		// Because BOTH arms of the loop have active SPs (no SP-free backedge),
		// the push MUST still be hoisted out to `gc.lpush.pre` (not left per-iter inside arm.a/arm.b).
		hasPre := false
		for _, b := range out.Blocks {
			if b.Label == "gc.lpush.pre" {
				hasPre = true
			}
			if b.Label == "gc.lpush.do" {
				t.Fatalf("expected push to hoist to gc.lpush.pre when loop has no SP-free path:\n%s", out.Format())
			}
		}
		if !hasPre {
			t.Fatalf("expected gc.lpush.pre hoisted preheader when both loop arms have SPs:\n%s", out.Format())
		}
	})
}

