package coro

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestCoroAnalysisAndPtrDataFrameLowering(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	chanTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})
	ptrIntTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})

	// 1. Plain leaf function (must NOT be lowered!).
	plainFn := mir.NewFunc("demo.add", spec)
	p0 := plainFn.Emit(0, mir.OpParam, intTid, 0, "a", 0, 1)
	p1 := plainFn.Emit(0, mir.OpParam, intTid, 1, "b", 0, 1)
	sum := plainFn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 1, p0, p1)
	plainFn.SetReturn(0, sum, 0)

	// 2. Async function holding BOTH a pointer (chan + *int) and scalar ints across OpChanSend.
	workerFn := mir.NewFunc("demo.worker", spec)
	mem := mir.ValueID(0)
	chParam := workerFn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	chSlot := workerFn.Emit(0, mir.OpAlloc, chanTid, 0, "ch", 0, 1, mem)
	mem = chSlot
	mem = workerFn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, chSlot, chParam, mem)

	xParam := workerFn.Emit(0, mir.OpParam, intTid, 1, "x", 0, 1)
	xSlot := workerFn.Emit(0, mir.OpAlloc, intTid, 0, "x", 0, 1, mem)
	mem = xSlot
	mem = workerFn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, xSlot, xParam, mem)

	pSlot := workerFn.Emit(0, mir.OpAlloc, ptrIntTid, 0, "ptr", 0, 1, mem)
	mem = pSlot

	// Load ch & x, send x on ch (suspension point 1!).
	chLd := workerFn.Emit(0, mir.OpLoad, chanTid, 0, "", 0, 2, chSlot, mem)
	xLd := workerFn.Emit(0, mir.OpLoad, intTid, 0, "", 0, 2, xSlot, mem)
	mem = workerFn.Emit(0, mir.OpChanSend, 0, 8, "", 0, 2, chLd, xLd, mem)
	workerFn.SetReturn(0, mir.NoValue, mem)

	// 3. Caller spawning worker via OpGoSpawn and calling plainFn.
	mainFn := mir.NewFunc("demo.main", spec)
	m := mir.ValueID(0)
	chVal := mainFn.Emit(0, mir.OpChanMake, chanTid, 8, "", 0, 1, mainFn.Emit(0, mir.OpConstInt, intTid, 1, "", 0, 1), m)
	m = chVal
	c42 := mainFn.Emit(0, mir.OpConstInt, intTid, 42, "", 0, 1)
	m = mainFn.Emit(0, mir.OpGoSpawn, 0, 0, "demo.worker", 0, 2, chVal, c42, m)
	recvVal := mainFn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 3, chVal, m)
	m = recvVal
	m = mainFn.Emit(0, mir.OpCall, intTid, 0, "demo.add", 0, 4, recvVal, c42, m)
	mainFn.SetReturn(0, mir.NoValue, m)

	paramTypes := map[string][]hir.TypeID{
		"demo.add":    {intTid, intTid},
		"demo.worker": {chanTid, intTid},
		"demo.main":   nil,
	}
	resTypes := map[string]hir.TypeID{
		"demo.add": intTid,
	}

	outFuncs, lowered, analysis, err := LowerUnit([]*mir.Func{plainFn, workerFn, mainFn}, pkg, paramTypes, resTypes, 8)
	if err != nil {
		t.Fatalf("LowerUnit failed: %v", err)
	}

	// Verify Plain function was NOT lowered!
	if analysis.NeedsLowering("demo.add") {
		t.Fatalf("expected plain leaf demo.add to remain Plain")
	}
	if _, ok := lowered["demo.add"]; ok {
		t.Fatalf("demo.add must not be in lowered map")
	}

	// Verify worker & main WERE lowered and verified!
	wlf := lowered["demo.worker"]
	if wlf == nil || wlf.AllocFunc == nil || wlf.ResumeFunc == nil || wlf.SpawnFunc == nil {
		t.Fatalf("expected demo.worker to be lowered to $alloc/$resume/$spawn")
	}

	// Verify ptrdata-prefix invariant: ALL pointer-containing fields precede ALL scalar fields!
	seenScalar := false
	for _, f := range wlf.Layout.Fields {
		if !f.HasPointers {
			seenScalar = true
		} else if seenScalar {
			t.Fatalf("ptrdata-prefix violated: pointer field %q (off=%d) placed after scalar field", f.Name, f.Offset)
		}
	}
	if wlf.Layout.PtrData <= 0 || wlf.Layout.PtrData >= wlf.Layout.Size {
		t.Fatalf("expected 0 < PtrData (%d) < Size (%d)", wlf.Layout.PtrData, wlf.Layout.Size)
	}
	if len(wlf.Layout.PtrBitmap) == 0 || wlf.Layout.PtrBitmap[0] == 0 {
		t.Fatalf("expected non-zero exact PtrBitmap for pointer-holding frame")
	}

	// Verify OpGoSpawn in main$resume was rewritten to direct call to demo.worker$spawn!
	mlf := lowered["demo.main"]
	foundSpawnCall := false
	for i := range mlf.ResumeFunc.Values {
		v := &mlf.ResumeFunc.Values[i]
		if v.Op == mir.OpCall && v.AuxSym == "demo.worker$spawn" {
			foundSpawnCall = true
		}
		if v.Op == mir.OpGoSpawn {
			t.Fatalf("found un-rewritten OpGoSpawn in %s", mlf.ResumeFunc.Name)
		}
	}
	if !foundSpawnCall {
		t.Fatalf("expected demo.main$resume to call demo.worker$spawn:\n%s", mlf.ResumeFunc.Format())
	}

	t.Logf("Lowered %d total MIR funcs; demo.worker frame: size=%d ptrdata=%d bitmap=0x%x",
		len(outFuncs), wlf.Layout.Size, wlf.Layout.PtrData, wlf.Layout.PtrBitmap[0])
}

func TestComputeDeadFrameFieldsAtSuspends(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	ptrIntTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})
	chanTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})

	// Build an async function with:
	// - param 0 (pUnwind *int): backed by OpAlloc slot, read ONLY in defer.unwind (must NOT be cleared!)
	// - param 1 (pDead *int): backed by OpAlloc slot, never read after suspend (MUST be cleared!)
	// - param 2 (ch chan int): read at suspend, not after (MUST be cleared!)
	// - local liveSlot (*int): written before suspend, read after suspend (must NOT be cleared!)
	// - local addrTakenSlot (*int): address passed to a call (must NOT be cleared!)
	fn := mir.NewFunc("demo.deadfields", spec)
	bodyBlk := fn.NewBlock("body")
	unwindBlk := fn.NewBlock("defer.unwind")

	mem := mir.ValueID(0)
	p0 := fn.Emit(0, mir.OpParam, ptrIntTid, 0, "pUnwind", 0, 1)
	p0Slot := fn.Emit(0, mir.OpAlloc, ptrIntTid, 0, "pUnwind", 0, 1, mem)
	mem = p0Slot
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, p0Slot, p0, mem)

	p1 := fn.Emit(0, mir.OpParam, ptrIntTid, 1, "pDead", 0, 1)
	p1Slot := fn.Emit(0, mir.OpAlloc, ptrIntTid, 0, "pDead", 0, 1, mem)
	mem = p1Slot
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, p1Slot, p1, mem)

	chParam := fn.Emit(0, mir.OpParam, chanTid, 2, "ch", 0, 1)
	chSlot := fn.Emit(0, mir.OpAlloc, chanTid, 0, "ch", 0, 1, mem)
	mem = chSlot
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, chSlot, chParam, mem)

	liveSlot := fn.Emit(0, mir.OpAlloc, ptrIntTid, 0, "live", 0, 1, mem)
	mem = liveSlot
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, liveSlot, p1, mem)

	addrSlot := fn.Emit(0, mir.OpAlloc, ptrIntTid, 0, "addrTaken", 0, 1, mem)
	mem = addrSlot
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, addrSlot, p1, mem)

	deferCond := fn.Emit(0, mir.OpDeferPush, 0, 0, "", 0, 1, mem)
	mem = deferCond
	fn.SetBranch(0, deferCond, bodyBlk, unwindBlk)

	// Body block: pass addrSlot's address to a non-suspending call, then suspend on ch.
	bMem := mem
	bMem = fn.Emit(bodyBlk, mir.OpForeignCall, 0, 0, "escape_slot", mir.FlagNonBlocking, 2, addrSlot, bMem)
	chVal := fn.Emit(bodyBlk, mir.OpLoad, chanTid, 0, "", 0, 2, chSlot, bMem)
	suspRecv := fn.Emit(bodyBlk, mir.OpChanRecv, intTid, 8, "", 0, 3, chVal, bMem)
	bMem = suspRecv
	// Read liveSlot after suspend so it stays live across the suspend point.
	liveAfter := fn.Emit(bodyBlk, mir.OpLoad, ptrIntTid, 0, "", 0, 4, liveSlot, bMem)
	bMem = fn.Emit(bodyBlk, mir.OpForeignCall, 0, 0, "use_ptr", mir.FlagNonBlocking, 4, liveAfter, bMem)
	fn.SetReturn(bodyBlk, mir.NoValue, bMem)

	// Unwind block: reads p0Slot during panic unwind!
	uMem := mem
	uVal := fn.Emit(unwindBlk, mir.OpLoad, ptrIntTid, 0, "", 0, 5, p0Slot, uMem)
	uMem = fn.Emit(unwindBlk, mir.OpForeignCall, 0, 0, "defer_use", mir.FlagNonBlocking, 5, uVal, uMem)
	fn.SetReturn(unwindBlk, mir.NoValue, uMem)

	analysis := AnalyzeUnit([]*mir.Func{fn})
	suspendSites := collectSuspendSites(fn, analysis)
	fl := BuildFrameLayout(fn, pkg, analysis, []hir.TypeID{ptrIntTid, ptrIntTid, chanTid}, 0, 8)
	deadMap := computeDeadFrameFieldsAtSuspends(fn, fl, suspendSites)

	deadSet := make(map[int32]bool)
	for _, fidx := range deadMap[suspRecv] {
		deadSet[fidx] = true
	}

	p0Field := fl.AllocSlotField[p0Slot]
	p1Field := fl.AllocSlotField[p1Slot]
	chField := fl.AllocSlotField[chSlot]
	liveField := fl.AllocSlotField[liveSlot]
	addrField := fl.AllocSlotField[addrSlot]

	if deadSet[p0Field] {
		t.Fatalf("pUnwind (field %d, aliases ParamFieldIdx[0]=%d) must NOT be cleared before suspend because defer.unwind reads it", p0Field, fl.ParamFieldIdx[0])
	}
	if !deadSet[p1Field] {
		t.Fatalf("pDead (field %d) MUST be cleared before suspend", p1Field)
	}
	if !deadSet[chField] {
		t.Fatalf("ch (field %d) MUST be cleared before suspend", chField)
	}
	if deadSet[liveField] {
		t.Fatalf("liveSlot (field %d) must NOT be cleared before suspend because it is read after suspend", liveField)
	}
	if deadSet[addrField] {
		t.Fatalf("addrTakenSlot (field %d) must NOT be cleared before suspend because its address was taken", addrField)
	}
}
