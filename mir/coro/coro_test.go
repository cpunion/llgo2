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
