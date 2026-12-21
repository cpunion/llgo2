package kova

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// TestL5_AllocZeroEntrySafetyAndKovaSlotSink verifies that after retiring
// backend/kova's frontend alloc-zero sinking (`azSunk`), the KIR emitter:
//  1. Skips zero-init for FlagNoZeroInit, `.coro.ret*`, and dead/unused OpAlloc.
//  2. Keeps every live OpAlloc (including GC range-rooted and loop allocas)
//     zero-initialized in bb0 prefix for deterministic GC/EH safety.
//  3. Delegates cold-branch zero-init sinking + overwrite DSE end-to-end to Kova
//     Phase B3 (`opt/slot_sink.taut` + `opt/slot_dse.taut`), keeping the hot
//     fast path free of cold-slot zero stores.
func TestL5_AllocZeroEntrySafetyAndKovaSlotSink(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}

	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                     // 0
		{Kind: hir.TypeVoid},                                        // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                    // 2
		{Kind: hir.TypeBool, Size: 1, Align: 1},                     // 3
		{Kind: hir.TypeUint8, Size: 1, Align: 1},                    // 4
		{Kind: hir.TypeArray, Elem: 4, Len: 16, Size: 16, Align: 1}, // 5: [16]byte
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                // 6: ptr
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{ // 7: struct{ b uint8; _ [7]byte; x int64 } (has padding!)
			{Type: 4, Offset: 0},
			{Type: 2, Offset: 8},
		}},
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{ // 8: struct{ a int64; b int64 } (no padding)
			{Type: 2, Offset: 0},
			{Type: 2, Offset: 8},
		}},
		{Kind: hir.TypeArray, Elem: 4, Len: 32, Size: 32, Align: 8}, // 9: [32]byte
	}

	// 1. Entry zero-init filtering & GC/loop safety check (pure-Go KIR + KBC verify).
	fn := mir.NewFunc("pkg.l5Cases", spec)
	bBranchA := fn.NewBlock("branchA")
	bBranchB := fn.NewBlock("branchB")
	bLoop := fn.NewBlock("loop")
	bExit := fn.NewBlock("exit")

	pCond := fn.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
	pVal := fn.Emit(0, mir.OpParam, 2, 0, "", 0, 1)
	aBranchPartial := fn.Emit(0, mir.OpAlloc, 5, 0, "partial", 0, 1, 0)
	aFullOverwrite := fn.Emit(0, mir.OpAlloc, 8, 0, "full", 0, 1, aBranchPartial)
	aPaddedStruct := fn.Emit(0, mir.OpAlloc, 7, 0, "padded", 0, 1, aFullOverwrite)
	aCoroRet := fn.Emit(0, mir.OpAlloc, 5, 0, ".coro.ret.1", 0, 1, aPaddedStruct)
	aDeadSlot := fn.Emit(0, mir.OpAlloc, 5, 0, "deadslot", 0, 1, aCoroRet)
	aGCRooted := fn.Emit(0, mir.OpAlloc, 8, 0, "gcroot", 0, 1, aDeadSlot)
	aLoopSlot := fn.Emit(0, mir.OpAlloc, 5, 0, "loopslot", 0, 1, aGCRooted)
	aFrame := fn.Emit(0, mir.OpAlloc, 8, 0, ".gc.frame", mir.FlagNoZeroInit|mir.FlagNoGCRoot, 1, aLoopSlot)
	cKpd := fn.Emit(0, mir.OpConstInt, 2, 16<<32, "", 0, 1)
	cBm := fn.Emit(0, mir.OpConstInt, 2, 1, "", 0, 1)
	mPush := fn.Emit(0, mir.OpCall, 6, 0, "__llgo2_gc_push_r1", 0, 1, aFrame, cKpd, aGCRooted, cBm, aFrame)
	fn.SetBranch(0, pCond, bBranchA, bBranchB)

	cIdx0 := fn.Emit(bBranchA, mir.OpConstInt, 2, 0, "", 0, 2)
	cIdx8 := fn.Emit(bBranchA, mir.OpConstInt, 2, 8, "", 0, 2)
	cByte := fn.Emit(bBranchA, mir.OpConstInt, 4, 7, "", 0, 2)
	p0 := fn.Emit(bBranchA, mir.OpPtrIndex, 4, 0, "", 0, 2, aBranchPartial, cIdx0)
	mA1 := fn.Emit(bBranchA, mir.OpStore, 1, 0, "", 0, 2, p0, cByte, mPush)
	p8 := fn.Emit(bBranchA, mir.OpPtrIndex, 4, 0, "", 0, 2, aBranchPartial, cIdx8)
	_ = fn.Emit(bBranchA, mir.OpLoad, 4, 0, "", 0, 2, p8, mA1)
	pCr := fn.Emit(bBranchA, mir.OpPtrIndex, 4, 0, "", 0, 2, aCoroRet, cIdx0)
	_ = fn.Emit(bBranchA, mir.OpLoad, 4, 0, "", 0, 2, pCr, mA1)
	fn.SetJump(bBranchA, bLoop)

	f0 := fn.Emit(bBranchB, mir.OpFieldAddr, 8, 0, "", 0, 3, aFullOverwrite)
	mB1 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, f0, pVal, mPush)
	f1 := fn.Emit(bBranchB, mir.OpFieldAddr, 8, 1, "", 0, 3, aFullOverwrite)
	mB2 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, f1, pVal, mB1)
	_ = fn.Emit(bBranchB, mir.OpLoad, 2, 0, "", 0, 3, f0, mB2)

	pf0 := fn.Emit(bBranchB, mir.OpFieldAddr, 7, 0, "", 0, 3, aPaddedStruct)
	cB1 := fn.Emit(bBranchB, mir.OpConstInt, 4, 1, "", 0, 3)
	mB3 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, pf0, cB1, mB2)
	pf1 := fn.Emit(bBranchB, mir.OpFieldAddr, 7, 1, "", 0, 3, aPaddedStruct)
	mB4 := fn.Emit(bBranchB, mir.OpStore, 1, 0, "", 0, 3, pf1, pVal, mB3)
	_ = fn.Emit(bBranchB, mir.OpLoad, 2, 0, "", 0, 3, pf1, mB4)
	fn.SetJump(bBranchB, bLoop)

	mLoopPhi := fn.Emit(bLoop, mir.OpPhi, 1, 0, "", mir.FlagIsMem, 4, mA1, mB4, mPush)
	lp0 := fn.Emit(bLoop, mir.OpPtrIndex, 4, 0, "", 0, 4, aLoopSlot, fn.Emit(bLoop, mir.OpConstInt, 2, 0, "", 0, 4))
	_ = fn.Emit(bLoop, mir.OpLoad, 4, 0, "", 0, 4, lp0, mLoopPhi)
	fn.SetBranch(bLoop, pCond, bLoop, bExit)
	fn.Values[mLoopPhi].ArgLen = 3
	fn.Args[fn.Values[mLoopPhi].ArgOff+2] = mLoopPhi
	fn.SetReturn(bExit, pVal, mLoopPhi)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{Sym: "pkg.l5Cases", ParamTypes: []hir.TypeID{3, 2}, ResultTypes: []hir.TypeID{2}},
			{Sym: "__llgo2_gc_push_r1", IsExternal: true, ParamTypes: []hir.TypeID{6, 2, 6, 2}, ResultTypes: []hir.TypeID{6}},
		},
		Funcs: []*mir.Func{fn},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO3)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)
	var kf *KirFunc
	for _, f := range mod.Funcs {
		if f.Name == "pkg.l5Cases" {
			kf = f
			break
		}
	}
	if kf == nil || len(kf.Blocks) == 0 {
		t.Fatal("expected emitted KirFunc pkg.l5Cases")
	}
	// 5 live 16B allocas (partial, full, padded, gcroot, loopslot) -> 10 i64 zero stores in bb0;
	// aCoroRet (.coro.ret*), aDeadSlot (unused), and aFrame (FlagNoZeroInit) emit 0 stores!
	bb0 := kf.Blocks[0]
	bb0Stores := 0
	for i := uint32(0); i < bb0.InstCount; i++ {
		if uint16(kf.Insts[bb0.InstStart+i].OpFlags&0xffff) == OpStore {
			bb0Stores++
		}
	}
	if bb0Stores != 10 {
		t.Fatalf("expected 10 bb0 prefix zero stores for 5 live 16B allocas (skipping .coro.ret*, dead, FlagNoZeroInit), got %d", bb0Stores)
	}

	// 2. End-to-end Kova Phase B3 slot_sink verification: a hot fast path returning
	//    immediately while a cold branch touches a 32B local buffer MUST have zero
	//    zero-init stores before the fast-path branch in compiled arm64 code.
	if HasReentrantLibKova("") && runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" {
		fnSink := mir.NewFunc("pkg.coldSlotSink", spec)
		bFast := fnSink.NewBlock("fast")
		bCold := fnSink.NewBlock("cold")
		cond := fnSink.Emit(0, mir.OpParam, 3, 0, "", 0, 1)
		x := fnSink.Emit(0, mir.OpParam, 2, 1, "", 0, 1)
		buf := fnSink.Emit(0, mir.OpAlloc, 9, 0, "coldbuf", 0, 1, 0)
		fnSink.SetBranch(0, cond, bFast, bCold)
		fnSink.SetReturn(bFast, x, buf)
		c0 := fnSink.Emit(bCold, mir.OpConstInt, 2, 0, "", 0, 2)
		c24 := fnSink.Emit(bCold, mir.OpConstInt, 2, 24, "", 0, 2)
		c7 := fnSink.Emit(bCold, mir.OpConstInt, 4, 7, "", 0, 2)
		bp0 := fnSink.Emit(bCold, mir.OpPtrIndex, 4, 0, "", 0, 2, buf, c0)
		ms := fnSink.Emit(bCold, mir.OpStore, 1, 0, "", 0, 2, bp0, c7, buf)
		bp24 := fnSink.Emit(bCold, mir.OpPtrIndex, 4, 0, "", 0, 2, buf, c24)
		ld := fnSink.Emit(bCold, mir.OpLoad, 4, 0, "", 0, 2, bp24, ms)
		ext := fnSink.Emit(bCold, mir.OpConvert, 2, 0, "", 0, 2, ld)
		fnSink.SetReturn(bCold, ext, ms)

		sinkUnit := &backend.Unit{
			PkgPath: "pkg",
			Target:  spec,
			Types:   types,
			TypeGC:  make([]backend.TypeGCInfo, len(types)),
			Decls: []backend.FuncDecl{
				{Sym: "pkg.coldSlotSink", ParamTypes: []hir.TypeID{3, 2}, ResultTypes: []hir.TypeID{2}},
			},
			Funcs: []*mir.Func{fnSink},
		}
		bk := New(spec)
		defer bk.Close()
		res, cerr := bk.CompileUnit(sinkUnit, backend.Options{OptLevel: backend.OptO3, EmitObject: true})
		if cerr != nil {
			t.Fatalf("kova CompileUnit(-O3) coldSlotSink: %v", cerr)
		}
		objPath := filepath.Join(t.TempDir(), "cold_sink.o")
		if err := os.WriteFile(objPath, res.Object, 0o644); err != nil {
			t.Fatal(err)
		}
		out, oerr := exec.Command("otool", "-tv", objPath).CombinedOutput()
		if oerr != nil {
			t.Fatalf("otool -tv: %v", oerr)
		}
		// Before the first conditional branch (testing cond), there must be zero
		// xzr/wzr zero-init stores (Kova opt/slot_sink.taut sunk them into bCold).
		for _, ln := range strings.Split(string(out), "\n") {
			fields := strings.Fields(ln)
			if len(fields) < 2 {
				continue
			}
			mnem := fields[1]
			if mnem == "cbz" || mnem == "cbnz" || mnem == "tbz" || mnem == "tbnz" || strings.HasPrefix(mnem, "b.") {
				break
			}
			if (mnem == "str" || mnem == "stp" || mnem == "stur") && strings.Contains(ln, "xzr") {
				t.Fatalf("expected Kova slot_sink.taut to sink coldbuf zero-init out of bb0 fast path, found %q:\n%s", ln, string(out))
			}
		}
	}
}

// TestKovaDirectZeroStoreAndInitNoInline verifies:
//  1. OpStore(ptr, OpConstNil) on a FlagNoZeroInit large valMem alloca emits a
//     direct zero-init (`OP_MEMSET` / zero stores) into the target slot without
//     allocating a second temporary stack slot via materializeZero.
//  2. Package initializer symbols (`pkg.init`, `pkg.init.0`) receive SymNoInline
//     so Thin-LTO never loads unrelated peer KBCs solely for one-shot init calls.
func TestKovaDirectZeroStoreAndInitNoInline(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                      // 0
		{Kind: hir.TypeVoid},                                         // 1
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                     // 2
		{Kind: hir.TypeUint8, Size: 1, Align: 1},                     // 3
		{Kind: hir.TypeArray, Elem: 3, Len: 320, Size: 320, Align: 8}, // 4: [320]byte (valMem > 256B -> INTRIN_MEMSET)
	}

	fnZero := mir.NewFunc("pkg.directZero", spec)
	slot := fnZero.Emit(0, mir.OpAlloc, 4, 0, "bigbuf", mir.FlagNoZeroInit, 1, 0)
	zVal := fnZero.Emit(0, mir.OpConstNil, 4, 0, "", 0, 2)
	mSt := fnZero.Emit(0, mir.OpStore, 1, 0, "", 0, 2, slot, zVal, slot)
	c0 := fnZero.Emit(0, mir.OpConstInt, 2, 0, "", 0, 3)
	p0 := fnZero.Emit(0, mir.OpPtrIndex, 3, 0, "", 0, 3, slot, c0)
	ld := fnZero.Emit(0, mir.OpLoad, 3, 0, "", 0, 3, p0, mSt)
	ret := fnZero.Emit(0, mir.OpConvert, 2, 0, "", 0, 3, ld)
	fnZero.SetReturn(0, ret, mSt)

	fnInit := mir.NewFunc("pkg.init", spec)
	fnInit.SetReturn(0, mir.NoValue, 0)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  make([]backend.TypeGCInfo, len(types)),
		Decls: []backend.FuncDecl{
			{Sym: "pkg.directZero", ParamTypes: nil, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.init", ParamTypes: nil, ResultTypes: nil},
		},
		Funcs: []*mir.Func{fnZero, fnInit},
	}

	mod, kbc, err := EmitKBCWithOpts(unit, backend.OptO3)
	if err != nil {
		t.Fatalf("EmitKBCWithOpts failed: %v", err)
	}
	verifyKBCIfLibKovaLoaded(t, kbc, spec)

	var kfZero, kfInit *KirFunc
	for _, f := range mod.Funcs {
		switch f.Name {
		case "pkg.directZero":
			kfZero = f
		case "pkg.init":
			kfInit = f
		}
	}
	if kfZero == nil || kfInit == nil {
		t.Fatal("missing emitted functions")
	}
	stackSlots, memsets, memcpys := 0, 0, 0
	for _, ins := range kfZero.Insts {
		op := uint16(ins.OpFlags & 0xffff)
		extra := uint16((ins.TyExtra >> 16) & 0xffff)
		if op == OpStackSlot {
			stackSlots++
		} else if op == OpIntrin && extra == IntrinMemset {
			memsets++
		} else if op == OpIntrin && extra == IntrinMemcpy {
			memcpys++
		}
	}
	if stackSlots != 1 || memsets != 1 || memcpys != 0 {
		t.Fatalf("expected 1 OP_STACK_SLOT, 1 OP_MEMSET, 0 OP_MEMCPY for direct OpConstNil store; got slots=%d memsets=%d memcpys=%d",
			stackSlots, memsets, memcpys)
	}
	if (kfInit.SymFlags & SymNoInline) == 0 {
		t.Fatalf("expected pkg.init to have SymNoInline set, got SymFlags=0x%x", kfInit.SymFlags)
	}
}
