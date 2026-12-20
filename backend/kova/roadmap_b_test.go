package kova

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func countKirCallsTo(mod *KirModule, kf *KirFunc, sym string) int {
	targetIdx := -1
	for i, f := range mod.Funcs {
		if f.Name == sym {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return 0
	}
	n := 0
	for _, ins := range kf.Insts {
		op := uint16(ins.OpFlags & 0xffff)
		if (op == OpCall || op == OpInvoke) && int(ins.TyExtra>>16) == targetIdx {
			n++
		}
	}
	return n
}

func countKirOp(kf *KirFunc, wantOp uint16) int {
	n := 0
	for _, ins := range kf.Insts {
		if uint16(ins.OpFlags&0xffff) == wantOp {
			n++
		}
	}
	return n
}

// TestLK1_TlsHoistMultiSiteLoopResumeAndSingleCold verifies L-K1 TLS hoisting:
//   - multi-site TLS with an early TLS-free return collapses N -> 1 call
//   - loop-resident TLS hoists outside the loop (1 call total, 0 inside loop)
//   - single cold non-loop TLS stays unhoisted (0 calls in entry bb0)
//   - stackless $resume function caches __llgo2_tls_ptr across $coro call (1 call)
func TestLK1_TlsHoistMultiSiteLoopResumeAndSingleCold(t *testing.T) {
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

	// 1. Multi-site TLS with an early TLS-free return: LCA is bb0 -> 1 total call.
	fnMulti := mir.NewFunc("pkg.multiTlsEarlyRet", spec)
	bFast := fnMulti.NewBlock("fast")
	bSlow := fnMulti.NewBlock("slow")
	bA := fnMulti.NewBlock("armA")
	bB := fnMulti.NewBlock("armB")
	c0 := fnMulti.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	c1 := fnMulti.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
	fnMulti.SetBranch(0, c0, bFast, bSlow)
	fnMulti.SetReturn(bFast, fnMulti.Emit(bFast, mir.OpConstInt, 3, 0, "", 0, 2), 0)
	fnMulti.SetBranch(bSlow, c1, bA, bB)
	tA := fnMulti.Emit(bA, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 3, 0)
	fnMulti.SetReturn(bA, fnMulti.Emit(bA, mir.OpConvert, 3, 0, "", 0, 3, tA), 0)
	tB := fnMulti.Emit(bB, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 4, 0)
	fnMulti.SetReturn(bB, fnMulti.Emit(bB, mir.OpConvert, 3, 0, "", 0, 4, tB), 0)

	// 2. Single TLS inside a loop: hoists above loop into bb0 (1 call total).
	fnLoop := mir.NewFunc("pkg.loopTls", spec)
	bHdr := fnLoop.NewBlock("hdr")
	bBody := fnLoop.NewBlock("body")
	bExit := fnLoop.NewBlock("exit")
	nPar := fnLoop.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	zero := fnLoop.Emit(0, mir.OpConstInt, 3, 0, "", 0, 1)
	fnLoop.SetJump(0, bHdr)
	iv := fnLoop.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 2, zero, zero) // patched below
	cmp := fnLoop.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iv, nPar)
	fnLoop.SetBranch(bHdr, cmp, bBody, bExit)
	_ = fnLoop.Emit(bBody, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 3, 0)
	one := fnLoop.Emit(bBody, mir.OpConstInt, 3, 1, "", 0, 3)
	ivNext := fnLoop.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 3, iv, one)
	fnLoop.SetJump(bBody, bHdr)
	fnLoop.Args[fnLoop.Values[iv].ArgOff+1] = ivNext
	fnLoop.SetReturn(bExit, iv, 0)

	// 3. Single cold non-loop TLS (e.g. (*operationContext).Err): MUST NOT hoist to bb0.
	fnSingleCold := mir.NewFunc("pkg.singleColdTls", spec)
	bOk := fnSingleCold.NewBlock("ok")
	bErr := fnSingleCold.NewBlock("err")
	okP := fnSingleCold.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	fnSingleCold.SetBranch(0, okP, bOk, bErr)
	fnSingleCold.SetReturn(bOk, fnSingleCold.Emit(bOk, mir.OpConstInt, 3, 0, "", 0, 2), 0)
	tErr := fnSingleCold.Emit(bErr, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 3, 0)
	fnSingleCold.SetReturn(bErr, fnSingleCold.Emit(bErr, mir.OpConvert, 3, 0, "", 0, 3, tErr), 0)

	// 4. Stackless $resume: OpForeignCall __llgo2_tls_ptr -> call $coro -> __llgo2_coro_get_susp
	//    MUST share ONE __llgo2_tls_ptr across the $coro call!
	fnResume := mir.NewFunc("pkg.work$resume", spec)
	fnResume.IsCoroResume = true
	fParam := fnResume.Emit(0, mir.OpParam, 4, 0, "", 0, 1)
	rTls := fnResume.Emit(0, mir.OpForeignCall, 4, 0, "__llgo2_tls_ptr", 0, 2, 0)
	cCall := fnResume.Emit(0, mir.OpCall, 1, 0, "pkg.work$coro", 0, 3, rTls, fParam, rTls)
	susp := fnResume.Emit(0, mir.OpForeignCall, 4, 0, "__llgo2_coro_get_susp", 0, 4, cCall)
	fnResume.SetReturn(0, fnResume.Emit(0, mir.OpConvert, 3, 0, "", 0, 5, susp), susp)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.multiTlsEarlyRet", ParamTypes: []hir.TypeID{2, 2}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.loopTls", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.singleColdTls", ParamTypes: []hir.TypeID{2}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.work$resume", ParamTypes: []hir.TypeID{4}, ResultTypes: []hir.TypeID{3}, IsCoroResume: true},
			{Sym: "pkg.work$coro", ParamTypes: []hir.TypeID{4, 4}, IsExternal: true, IsCoro: true},
		},
		Funcs: []*mir.Func{fnMulti, fnLoop, fnSingleCold, fnResume},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil {
		t.Fatalf("Kova compile failed: %v", err)
	}

	byName := make(map[string]*KirFunc, len(mod.Funcs))
	for _, f := range mod.Funcs {
		byName[f.Name] = f
	}

	// multiTlsEarlyRet: LCA is bSlow (not bb0!), 1 total call and 0 calls in bb0.
	if got := countKirCallsTo(mod, byName["pkg.multiTlsEarlyRet"], "__llgo2_tls_ptr"); got != 1 {
		t.Fatalf("pkg.multiTlsEarlyRet: want 1 __llgo2_tls_ptr call, got %d", got)
	}
	if bb0 := &byName["pkg.multiTlsEarlyRet"].Blocks[0]; countKirCallsInBlock(mod, byName["pkg.multiTlsEarlyRet"], bb0, "__llgo2_tls_ptr") != 0 {
		t.Fatalf("pkg.multiTlsEarlyRet: expected LCA hoist at bSlow (0 calls in entry bb0)")
	}

	// loopTls: hoisted out of loop into bb0 (1 total call, located in bb0).
	if got := countKirCallsTo(mod, byName["pkg.loopTls"], "__llgo2_tls_ptr"); got != 1 {
		t.Fatalf("pkg.loopTls: want 1 hoisted __llgo2_tls_ptr call, got %d", got)
	}
	if bb0 := &byName["pkg.loopTls"].Blocks[0]; countKirCallsInBlock(mod, byName["pkg.loopTls"], bb0, "__llgo2_tls_ptr") != 1 {
		t.Fatalf("pkg.loopTls: expected 1 __llgo2_tls_ptr hoisted to entry bb0")
	}

	// singleColdTls: 1 call total, NOT in bb0.
	if got := countKirCallsTo(mod, byName["pkg.singleColdTls"], "__llgo2_tls_ptr"); got != 1 {
		t.Fatalf("pkg.singleColdTls: want 1 __llgo2_tls_ptr call, got %d", got)
	}
	if bb0 := &byName["pkg.singleColdTls"].Blocks[0]; countKirCallsInBlock(mod, byName["pkg.singleColdTls"], bb0, "__llgo2_tls_ptr") != 0 {
		t.Fatalf("pkg.singleColdTls: cold single non-loop TLS must not hoist to bb0")
	}

	// work$resume: 1 call total (reused across $coro call).
	if got := countKirCallsTo(mod, byName["pkg.work$resume"], "__llgo2_tls_ptr"); got != 1 {
		t.Fatalf("pkg.work$resume: want 1 cached __llgo2_tls_ptr call across $coro, got %d", got)
	}
}

func TestPlanTlsHoistPREAnticipability(t *testing.T) {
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

	// 1. Two separated cold branches whose LCA is bb0, with a TLS-free fast path
	//    between them -> MUST NOT hoist __llgo2_tls_ptr into bb0!
	fnSep := mir.NewFunc("pkg.sepColdTls", spec)
	bC1 := fnSep.NewBlock("cold1")
	bMid := fnSep.NewBlock("mid")
	bFast := fnSep.NewBlock("fast")
	bC2 := fnSep.NewBlock("cold2")
	p0 := fnSep.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	p1 := fnSep.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
	fnSep.SetBranch(0, p0, bC1, bMid)
	t1 := fnSep.Emit(bC1, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 2, 0)
	fnSep.SetReturn(bC1, fnSep.Emit(bC1, mir.OpConvert, 3, 0, "", 0, 2, t1), 0)
	fnSep.SetBranch(bMid, p1, bFast, bC2)
	fnSep.SetReturn(bFast, fnSep.Emit(bFast, mir.OpConstInt, 3, 42, "", 0, 3), 0)
	t2 := fnSep.Emit(bC2, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 4, 0)
	fnSep.SetReturn(bC2, fnSep.Emit(bC2, mir.OpConvert, 3, 0, "", 0, 4, t2), 0)

	// 2. Hot TLS-free loop (like maps.(*Iter).Next) with a rare cold TLS branch
	//    inside the loop -> MUST NOT hoist __llgo2_tls_ptr into bb0!
	fnHotLoop := mir.NewFunc("pkg.hotLoopColdTls", spec)
	bHdr := fnHotLoop.NewBlock("hdr")
	bHot := fnHotLoop.NewBlock("hot")
	bRare := fnHotLoop.NewBlock("rare")
	bDone := fnHotLoop.NewBlock("done")
	lim := fnHotLoop.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	rareFlag := fnHotLoop.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
	z := fnHotLoop.Emit(0, mir.OpConstInt, 3, 0, "", 0, 1)
	fnHotLoop.SetJump(0, bHdr)
	iv := fnHotLoop.Emit(bHdr, mir.OpPhi, 3, 0, "", 0, 2, z, z)
	cond := fnHotLoop.Emit(bHdr, mir.OpCmpLt, 2, 0, "", 0, 2, iv, lim)
	fnHotLoop.SetBranch(bHdr, cond, bHot, bDone)
	one := fnHotLoop.Emit(bHot, mir.OpConstInt, 3, 1, "", 0, 3)
	ivN := fnHotLoop.Emit(bHot, mir.OpAdd, 3, 0, "", 0, 3, iv, one)
	fnHotLoop.SetBranch(bHot, rareFlag, bRare, bHdr)
	fnHotLoop.Args[fnHotLoop.Values[iv].ArgOff+1] = ivN
	tR := fnHotLoop.Emit(bRare, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 4, 0)
	fnHotLoop.SetReturn(bRare, fnHotLoop.Emit(bRare, mir.OpConvert, 3, 0, "", 0, 4, tR), 0)
	fnHotLoop.SetReturn(bDone, iv, 0)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.sepColdTls", ParamTypes: []hir.TypeID{2, 2}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.hotLoopColdTls", ParamTypes: []hir.TypeID{3, 2}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fnSep, fnHotLoop},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil {
		t.Fatalf("Kova compile failed: %v", err)
	}
	for _, f := range mod.Funcs {
		if f.Name == "pkg.sepColdTls" || f.Name == "pkg.hotLoopColdTls" {
			if got := countKirCallsInBlock(mod, f, &f.Blocks[0], "__llgo2_tls_ptr"); got != 0 {
				t.Fatalf("%s: PRE anticipability violation: hoisted %d __llgo2_tls_ptr call(s) into bb0", f.Name, got)
			}
		}
	}
}

func countKirCallsInBlock(mod *KirModule, kf *KirFunc, blk *KirBlock, sym string) int {
	targetIdx := -1
	for i, f := range mod.Funcs {
		if f.Name == sym {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return 0
	}
	n := 0
	for idx := blk.InstStart; idx < blk.InstStart+blk.InstCount; idx++ {
		ins := kf.Insts[idx]
		op := uint16(ins.OpFlags & 0xffff)
		if (op == OpCall || op == OpInvoke) && int(ins.TyExtra>>16) == targetIdx {
			n++
		}
	}
	return n
}

// TestLK2_DirectOpInvokeZeroBridgesAndNoUnwindDeadEH verifies L-K2:
//  1. Throwing multi-arg multi-return call inside a DWARF EH function emits
//     native OP_INVOKE + entry OP_RET_VAL with ZERO __kova_inv_* bridges.
//  2. DWARF EH function calling ONLY a proven-NoUnwind same-unit callee drops
//     PersonalitySym, emits ZERO OpInvoke/OpLandingPad/__llgo2_tls_ptr, and
//     elides dead .eh.catch/.gc.top.eh prologue saves.
//  3. Soundness negative cases (OpPanic, OpCallIndirect, non-const OpDiv,
//     non-FlagNonNil OpNilCheck, non-FlagInBounds OpSliceIndex, unknown extern)
//     are NEVER marked NoUnwind and retain full DWARF EH.
func TestLK2_DirectOpInvokeZeroBridgesAndNoUnwindDeadEH(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                            // 0
		{Kind: hir.TypeVoid},                                               // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                            // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                           // 3
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                       // 4
		{Kind: hir.TypeArray, Elem: 3, Len: 6, Size: 48, Align: 8},         // 5: [6]int64 (.eh.catch)
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 3}, {Type: 3}}}, // 6: (int64, int64)
		{Kind: hir.TypeSignature, Fields: []hir.FieldDesc{{Type: 3, Offset: 1}}}, // 7: func() int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	// Helper to build a lowered DWARF EH caller invoking `calleeSym(x, y)`.
	buildDeferCaller := func(name, calleeSym string, multiRet bool) (*mir.Func, backend.FuncDecl) {
		fn := mir.NewFunc(name, spec)
		bBody := fn.NewBlock("defer.body")
		bUnw := fn.NewBlock("defer.unwind")

		x := fn.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
		y := fn.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
		ehCatch := fn.Emit(0, mir.OpAlloc, 5, 0, ".eh.catch", mir.FlagNoZeroInit|mir.FlagNoGCRoot, 2, 0)
		m := fn.Emit(0, mir.OpStore, 1, 0, "", 0, 2, ehCatch, fn.Emit(0, mir.OpConstNil, 5, 0, "", 0, 2), ehCatch)
		tlsP := fn.Emit(0, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 3, m)
		nsSrc := fn.Emit(0, mir.OpPtrIndex, 4, 2, "", 0, 3, tlsP, fn.Emit(0, mir.OpConstInt, 3, 48, "", 0, 3))
		nsVal := fn.Emit(0, mir.OpLoad, 3, 0, "", 0, 3, nsSrc, tlsP)
		nsDst := fn.Emit(0, mir.OpPtrIndex, 3, 0, "", 0, 3, ehCatch, fn.Emit(0, mir.OpConstInt, 3, 4, "", 0, 3))
		m = fn.Emit(0, mir.OpStore, 1, 0, "", 0, 3, nsDst, nsVal, nsVal)
		gcTop := fn.Emit(0, mir.OpLoad, 4, 0, "", 0, 4, tlsP, m)
		gcTopSlot := fn.Emit(0, mir.OpAlloc, 4, 0, ".gc.top.eh", mir.FlagNoZeroInit|mir.FlagNoGCRoot, 4, gcTop)
		m = fn.Emit(0, mir.OpStore, 1, 0, "", mir.FlagVolatile, 4, gcTopSlot, gcTop, gcTopSlot)

		c0 := fn.Emit(0, mir.OpConstInt, 3, 0, "", 0, 5)
		isNorm := fn.Emit(0, mir.OpCmpEq, 2, 0, "", 0, 5, c0, c0)
		fn.SetBranch(0, isNorm, bBody, bUnw)

		var retV mir.ValueID
		if multiRet {
			callV := fn.Emit(bBody, mir.OpCall, 6, 0, calleeSym, 0, 6, x, y, m)
			r0 := fn.Emit(bBody, mir.OpExtractTuple, 3, 0, "", 0, 6, callV)
			r1 := fn.Emit(bBody, mir.OpExtractTuple, 3, 1, "", 0, 6, callV)
			retV = fn.Emit(bBody, mir.OpAdd, 3, 0, "", 0, 6, r0, r1)
			m = callV
		} else {
			callV := fn.Emit(bBody, mir.OpCall, 3, 0, calleeSym, 0, 6, x, y, m)
			retV = callV
			m = callV
		}
		fn.SetReturn(bBody, retV, m)

		// Unwind block reads .gc.top.eh and calls __llgo2_eh_end_catch(.eh.catch).
		savedTop := fn.Emit(bUnw, mir.OpLoad, 4, 0, "", mir.FlagVolatile, 7, gcTopSlot, m)
		unwTls := fn.Emit(bUnw, mir.OpIntrinsic, 4, -1, "llgo2.tls_ptr", 0, 7, savedTop)
		mU := fn.Emit(bUnw, mir.OpStore, 1, 0, "", 0, 7, unwTls, savedTop, unwTls)
		mU = fn.Emit(bUnw, mir.OpCall, 1, 0, "__llgo2_eh_end_catch", 0, 8, ehCatch, mU)
		fn.SetReturn(bUnw, fn.Emit(bUnw, mir.OpConstInt, 3, 0, "", 0, 8), mU)

		decl := backend.FuncDecl{
			Sym:           name,
			ParamTypes:    []hir.TypeID{3, 3},
			ResultTypes:   []hir.TypeID{3},
			EHBodyBlock:   uint32(bBody),
			EHUnwindBlock: uint32(bUnw),
		}
		return fn, decl
	}

	// Callee 1: provably NoUnwind pure arithmetic (like releaseToken).
	fnPure := mir.NewFunc("pkg.pureHelper", spec)
	px := fnPure.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	py := fnPure.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
	fnPure.SetReturn(0, fnPure.Emit(0, mir.OpAdd, 3, 0, "", 0, 2, px, py), 0)

	// Callee 2: throwing callee (calls unknown external) returning (int64, int64).
	fnThrowMulti := mir.NewFunc("pkg.throwMulti", spec)
	tx := fnThrowMulti.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	ty := fnThrowMulti.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
	ext := fnThrowMulti.Emit(0, mir.OpCall, 3, 0, "pkg.extUnknown", 0, 2, tx, 0)
	pk := fnThrowMulti.Emit(0, mir.OpPackTuple, 6, 0, "", 0, 3, ext, ty)
	fnThrowMulti.SetReturn(0, pk, ext)

	// Callee 3: unsafe OpDiv by non-constant divisor -> MUST NOT be marked NoUnwind!
	fnUnsafeDiv := mir.NewFunc("pkg.unsafeDiv", spec)
	dx := fnUnsafeDiv.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	dy := fnUnsafeDiv.Emit(0, mir.OpParam, 3, 1, "", 0, 1)
	fnUnsafeDiv.SetReturn(0, fnUnsafeDiv.Emit(0, mir.OpDiv, 3, 0, "", 0, 2, dx, dy), 0)

	// Callee 4: OpCallIndirect -> MUST NOT be marked NoUnwind!
	fnInd := mir.NewFunc("pkg.callsIndirect", spec)
	ix := fnInd.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	ip := fnInd.Emit(0, mir.OpConvert, 4, 0, "", 0, 1, ix)
	ic := fnInd.Emit(0, mir.OpCallIndirect, 3, 7, "", 0, 2, ip, ip, 0)
	fnInd.SetReturn(0, ic, ic)

	callerPure, dCallerPure := buildDeferCaller("pkg.callerPureDefer", "pkg.pureHelper", false)
	callerThrow, dCallerThrow := buildDeferCaller("pkg.callerThrowMulti", "pkg.throwMulti", true)
	callerDiv, dCallerDiv := buildDeferCaller("pkg.callerUnsafeDiv", "pkg.unsafeDiv", false)
	callerInd, dCallerInd := buildDeferCaller("pkg.callerIndirect", "pkg.callsIndirect", false)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.pureHelper", ParamTypes: []hir.TypeID{3, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.throwMulti", ParamTypes: []hir.TypeID{3, 3}, ResultTypes: []hir.TypeID{3, 3}},
			{Sym: "pkg.unsafeDiv", ParamTypes: []hir.TypeID{3, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.callsIndirect", ParamTypes: []hir.TypeID{3, 3}, ResultTypes: []hir.TypeID{3}},
			{Sym: "pkg.extUnknown", ParamTypes: []hir.TypeID{3}, ResultTypes: []hir.TypeID{3}, IsExternal: true},
			dCallerPure,
			dCallerThrow,
			dCallerDiv,
			dCallerInd,
		},
		Funcs: []*mir.Func{fnPure, fnThrowMulti, fnUnsafeDiv, fnInd, callerPure, callerThrow, callerDiv, callerInd},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO3)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil {
		t.Fatalf("Kova compile failed: %v", err)
	}

	byName := make(map[string]*KirFunc, len(mod.Funcs))
	for _, f := range mod.Funcs {
		if strings.HasPrefix(f.Name, "__kova_inv_") {
			t.Fatalf("unexpected legacy %%pack invoke bridge synthesized: %s", f.Name)
		}
		byName[f.Name] = f
	}

	// 1. callerPureDefer: NoUnwind callee -> dead EH completely stripped!
	kfPure := byName["pkg.callerPureDefer"]
	if kfPure.PersonalitySym != "" {
		t.Fatalf("pkg.callerPureDefer kept PersonalitySym=%q despite calling only NoUnwind callee", kfPure.PersonalitySym)
	}
	if got := countKirOp(kfPure, OpInvoke); got != 0 {
		t.Fatalf("pkg.callerPureDefer: want 0 OpInvoke, got %d", got)
	}
	if got := countKirOp(kfPure, OpLandingPad); got != 0 {
		t.Fatalf("pkg.callerPureDefer: want 0 OpLandingPad, got %d", got)
	}
	if got := countKirCallsTo(mod, kfPure, "__llgo2_tls_ptr"); got != 0 {
		t.Fatalf("pkg.callerPureDefer: want 0 __llgo2_tls_ptr calls after dead EH pruning, got %d", got)
	}

	// 2. callerThrowMulti: direct OP_INVOKE + OP_RET_VAL (zero bridges!).
	kfThrow := byName["pkg.callerThrowMulti"]
	if kfThrow.PersonalitySym != "__llgo2_eh_personality" {
		t.Fatalf("pkg.callerThrowMulti lost PersonalitySym: %q", kfThrow.PersonalitySym)
	}
	if got := countKirOp(kfThrow, OpInvoke); got != 1 {
		t.Fatalf("pkg.callerThrowMulti: want 1 direct OpInvoke, got %d", got)
	}
	if got := countKirOp(kfThrow, OpRetVal); got != 1 {
		t.Fatalf("pkg.callerThrowMulti: want 1 OpRetVal on multi-return OpInvoke, got %d", got)
	}

	// 3. Soundness negative cases MUST keep full DWARF EH.
	for _, name := range []string{"pkg.callerUnsafeDiv", "pkg.callerIndirect"} {
		kf := byName[name]
		if kf.PersonalitySym != "__llgo2_eh_personality" || countKirOp(kf, OpInvoke) != 1 || countKirOp(kf, OpLandingPad) == 0 {
			t.Fatalf("%s MUST retain full DWARF EH (personality=%q, invokes=%d, lpads=%d)",
				name, kf.PersonalitySym, countKirOp(kf, OpInvoke), countKirOp(kf, OpLandingPad))
		}
	}
}

// TestSwitchAny_LoadLeafMaskThroughPhiPackExtract verifies backward demanded-leaf
// propagation through OpPhi -> OpPackTuple -> OpExtractTuple -> OpFieldExtract
// (exact shape lowered for `switch v := it.(type) { case []byte: sum += len(v) }`),
// ensuring ONLY the single demanded leaf (`len` at offset +8) is loaded from memory.
func TestSwitchAny_LoadLeafMaskThroughPhiPackExtract(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                            // 0
		{Kind: hir.TypeVoid},                                               // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                            // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                           // 3
		{Kind: hir.TypeUint8, Size: 1, Align: 1},                           // 4
		{Kind: hir.TypeSlice, Elem: 4, Size: 24, Align: 8},                 // 5: []byte (3 leaves: ptr, len, cap)
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                       // 6
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 5}, {Type: 2}}}, // 7: ([]byte, bool)
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.sliceLenAssert", spec)
	bHit := fn.NewBlock("ta.hit")
	bMiss := fn.NewBlock("ta.miss")
	bJoin := fn.NewBlock("ta.join")
	bUse := fn.NewBlock("use")
	bDone := fn.NewBlock("done")

	isMatch := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	dataPtr := fn.Emit(0, mir.OpParam, 6, 1, "", 0, 1)
	fn.SetBranch(0, isMatch, bHit, bMiss)

	hitVal := fn.Emit(bHit, mir.OpLoad, 5, 0, "", 0, 2, dataPtr, 0)
	tC := fn.Emit(bHit, mir.OpConstBool, 2, 1, "", 0, 2)
	fn.SetJump(bHit, bJoin)

	missVal := fn.Emit(bMiss, mir.OpConstNil, 5, 0, "", 0, 3)
	fC := fn.Emit(bMiss, mir.OpConstBool, 2, 0, "", 0, 3)
	fn.SetJump(bMiss, bJoin)

	valPhi := fn.Emit(bJoin, mir.OpPhi, 5, 0, "", 0, 4, hitVal, missVal)
	okPhi := fn.Emit(bJoin, mir.OpPhi, 2, 0, "", 0, 4, tC, fC)
	packed := fn.Emit(bJoin, mir.OpPackTuple, 7, 0, "", 0, 4, valPhi, okPhi)
	extSlice := fn.Emit(bJoin, mir.OpExtractTuple, 5, 0, "", 0, 4, packed)
	extOk := fn.Emit(bJoin, mir.OpExtractTuple, 2, 1, "", 0, 4, packed)
	fn.SetBranch(bJoin, extOk, bUse, bDone)

	slen := fn.Emit(bUse, mir.OpFieldExtract, 3, 1, "", 0, 5, extSlice)
	fn.SetReturn(bUse, slen, 0)
	fn.SetReturn(bDone, fn.Emit(bDone, mir.OpConstInt, 3, 0, "", 0, 6), 0)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.sliceLenAssert", ParamTypes: []hir.TypeID{2, 6}, ResultTypes: []hir.TypeID{3}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil {
		t.Fatalf("Kova compile failed: %v", err)
	}
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.sliceLenAssert" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.sliceLenAssert")
	}
	if got := countKirOp(kf, OpLoad); got != 1 {
		t.Fatalf("expected exactly 1 narrowed OpLoad (slice.len only), got %d OpLoad instructions", got)
	}
}

// TestEHRPOEmitsPrologueBeforeEHUnwind guards against a regression where
// computeReachableRPO placed an EH-only ehUnwindBlk ahead of non-zero prologue
// blocks, causing values defined in non-zero prologue blocks (e.g. dstack_push)
// to be evaluated as valNone -> literal 0 inside eh.unwind.
func TestEHRPOEmitsPrologueBeforeEHUnwind(t *testing.T) {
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
		{Kind: hir.TypePointer, Size: 8, Align: 8, Elem: 3},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))

	fn := mir.NewFunc("pkg.ehPrologueDom", spec)
	bPrologue1 := fn.NewBlock("prologue.1")
	bBody := fn.NewBlock("eh.body")
	bUnwind := fn.NewBlock("eh.unwind")

	p := fn.Emit(0, mir.OpParam, 5, 0, "", 0, 1)
	_ = fn.Emit(0, mir.OpAlloc, 4, 0, ".eh.catch", 0, 1)
	fn.SetJump(0, bPrologue1)

	// Define a non-zero pointer in non-zero prologue block bPrologue1.
	off := fn.Emit(bPrologue1, mir.OpConstInt, 3, 1, "", 0, 2)
	pShifted := fn.Emit(bPrologue1, mir.OpPtrIndex, 5, 0, "", 0, 2, p, off)
	fn.SetJump(bPrologue1, bBody)

	// Body performs a potentially throwing call.
	m1 := fn.Emit(bBody, mir.OpCall, 1, 0, "pkg.mayPanic", 0, 3, 0)
	vNorm := fn.Emit(bBody, mir.OpLoad, 3, 0, "", 0, 3, pShifted, m1)
	fn.SetReturn(bBody, vNorm, m1)

	// EH-only unwind block (unreachable via normal CFG edges) loads *pShifted.
	vUnw := fn.Emit(bUnwind, mir.OpLoad, 3, 0, "", 0, 4, pShifted, 0)
	fn.SetReturn(bUnwind, vUnw, 0)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.mayPanic"},
			{
				Sym:           "pkg.ehPrologueDom",
				ParamTypes:    []hir.TypeID{5},
				ResultTypes:   []hir.TypeID{3},
				EHBodyBlock:   uint32(bBody),
				EHUnwindBlock: uint32(bUnwind),
			},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil {
		t.Fatalf("Kova compile failed: %v", err)
	}
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.ehPrologueDom" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatalf("missing pkg.ehPrologueDom")
	}
	// Verify both OpLoad instructions (body + eh.unwind) load from the exact
	// same shifted pointer defined in non-zero prologue block prologue.1.
	// Before the fix, eh.unwind was emitted before prologue.1 so pShifted had
	// valNone and evalScalar materialized a separate null-pointer OpBitcast.
	var loadPtrs []int32
	for _, ins := range kf.Insts {
		if uint16(ins.OpFlags&0xffff) == OpLoad {
			loadPtrs = append(loadPtrs, ins.Arg0)
		}
	}
	if len(loadPtrs) != 2 {
		t.Fatalf("expected exactly 2 OpLoad instructions (body + unwind), got %d", len(loadPtrs))
	}
	if loadPtrs[0] != loadPtrs[1] {
		t.Fatalf("OpLoad in eh.unwind used different pointer vid (%d vs body %d): ehUnwindBlk was emitted before prologue block!", loadPtrs[1], loadPtrs[0])
	}
}

func TestKovaFMinMaxNaNIntrinsics(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeVoid},
		{Kind: hir.TypeFloat64, Size: 8, Align: 8},
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	fn := mir.NewFunc("pkg.fminmax", spec)
	a := fn.Emit(0, mir.OpParam, 2, 0, "a", 0, 1)
	b := fn.Emit(0, mir.OpParam, 2, 1, "b", 0, 1)
	vMax := fn.Emit(0, mir.OpIntrinsic, 2, -1, "llvm.maximum.f64", 0, 2, a, b, 0)
	vMin := fn.Emit(0, mir.OpIntrinsic, 2, -1, "llvm.minimum.f64", 0, 3, vMax, b, 0)
	vMaxNum := fn.Emit(0, mir.OpIntrinsic, 2, -1, "llvm.maxnum.f64", 0, 4, vMin, a, 0)
	vMinNum := fn.Emit(0, mir.OpIntrinsic, 2, -1, "llvm.minnum.f64", 0, 5, vMaxNum, b, 0)
	fn.SetReturn(0, vMinNum, 0)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.fminmax", ParamTypes: []hir.TypeID{2, 2}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fn},
	}
	mod, _, err := EmitKBCWithOpts(unit, backend.OptO2)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.fminmax" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatal("missing pkg.fminmax")
	}
	var intrinIDs []uint16
	for _, ins := range kf.Insts {
		if uint16(ins.OpFlags&0xffff) == OpIntrin {
			intrinIDs = append(intrinIDs, uint16(ins.TyExtra>>16))
		}
	}
	want := []uint16{IntrinFMaximum, IntrinFMinimum, IntrinFMax, IntrinFMin}
	if len(intrinIDs) != len(want) {
		t.Fatalf("intrinsic IDs = %v, want %v", intrinIDs, want)
	}
	for i := range want {
		if intrinIDs[i] != want[i] {
			t.Fatalf("intrinsic[%d] = %d, want %d (all=%v)", i, intrinIDs[i], want[i], intrinIDs)
		}
	}
}

func TestDirectCallSwiftSelfDevirtClosure(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 2
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 3
		{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 2, Offset: 1},
		}}, // 4: func(int64) int64
	}
	typeGC := make([]backend.TypeGCInfo, len(types))
	typeGC[3] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}
	typeGC[4] = backend.TypeGCInfo{PtrData: 8, Bitmap: 1}

	// Closure callee with HasClosureEnv=true (param 0 = ctx(0) env).
	fnClos := mir.NewFunc("pkg.closAdd", spec)
	fnClos.NoInline = true
	env := fnClos.Emit(0, mir.OpParam, 3, 0, ".env", 0, 1)
	x := fnClos.Emit(0, mir.OpParam, 2, 1, "x", 0, 1)
	envVal := fnClos.Emit(0, mir.OpLoad, 2, 0, "", 0, 2, env, 0)
	sum := fnClos.Emit(0, mir.OpAdd, 2, 0, "", 0, 2, envVal, x)
	fnClos.SetReturn(0, sum, 0)

	// Caller invoking OpCallClosure with devirtualized AuxSym + FlagNonNil.
	fnCaller := mir.NewFunc("pkg.caller", spec)
	cFv := fnCaller.Emit(0, mir.OpParam, 4, 0, "fv", 0, 10)
	cX := fnCaller.Emit(0, mir.OpParam, 2, 1, "x", 0, 10)
	cRes := fnCaller.Emit(0, mir.OpCallClosure, 2, 4, "pkg.closAdd", mir.FlagNonNil, 11, cFv, cX, 0)
	fnCaller.SetReturn(0, cRes, cRes)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.closAdd", HasClosureEnv: true, NoInline: true, ParamTypes: []hir.TypeID{3, 2}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.caller", ParamTypes: []hir.TypeID{4, 2}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fnClos, fnCaller},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO3)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	if err := CompileRawKBCForTest(kbc, spec, ""); err != nil {
		t.Fatalf("Kova compile failed: %v", err)
	}
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.caller" {
			kf = f
			break
		}
	}
	if kf == nil {
		t.Fatal("missing pkg.caller")
	}
	sawDirectSwift := false
	for _, ins := range kf.Insts {
		op := uint16(ins.OpFlags & 0xffff)
		fl := uint16((ins.OpFlags >> 16) & 0xffff)
		if op == OpCallIndirect || op == OpInvokeIndirect {
			t.Fatalf("expected direct OpCall.swiftself, found indirect call op=%d", op)
		}
		if op == OpCall && (fl&FlagCallSwiftSelf) != 0 {
			sawDirectSwift = true
		}
	}
	if !sawDirectSwift {
		t.Fatalf("expected direct OpCall with FlagCallSwiftSelf in pkg.caller")
	}
}
