package coro

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

// TestGuard2HIRMIRDriftCaughtAtCompileTime verifies Guard 2: in WholeProgram
// mode, if MIR discovers a suspend site inside a function that HIR's
// ExternalMaySuspend omitted, LowerNativeStacklessUnit MUST fail compilation
// immediately rather than silently leaving cross-package callers unlowered.
func TestGuard2HIRMIRDriftCaughtAtCompileTime(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	chanTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})

	fn := mir.NewFunc("demo.missedByHIR", spec)
	chParam := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	rv := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 2, chParam, mir.ValueID(0))
	fn.SetReturn(0, rv, rv)

	// Intentionally omit demo.missedByHIR from ext.Funcs while setting WholeProgram=true.
	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	_, err = LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.missedByHIR": {chanTid}},
		map[string]hir.TypeID{"demo.missedByHIR": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err == nil {
		t.Fatalf("expected Guard 2 error for HIR/MIR MaySuspend drift, got nil")
	}
	if !strings.Contains(err.Error(), "mir/coro guard2") {
		t.Fatalf("expected error mentioning 'mir/coro guard2', got: %v", err)
	}
}

// TestGuard3TailCallPassthroughElimination verifies that pure tail-call wrappers
// (such as $iface / $prom$iface thunks and forwarding wrappers with matching
// return ABI, no defers, and no escaping stack allocas) skip $coro/$resume
// lowering while remaining marked in MaySuspend, whereas wrappers with defers
// or escaping stack allocas ARE lowered.
func TestGuard3TailCallPassthroughElimination(t *testing.T) {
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

	// 1. Real suspending leaf-calling function: demo.recv(ch) int.
	recvFn := mir.NewFunc("demo.recv", spec)
	chP := recvFn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	rv := recvFn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 2, chP, mir.ValueID(0))
	recvFn.SetReturn(0, rv, rv)

	// 2. Pure tail-call passthrough wrapper: demo.recv$iface(ch) int { return demo.recv(ch) }
	tailFn := mir.NewFunc("demo.recv$iface", spec)
	tCh := tailFn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	tCall := tailFn.Emit(0, mir.OpCall, intTid, 0, "demo.recv", 0, 2, tCh, mir.ValueID(0))
	tailFn.SetReturn(0, tCall, tCall)

	// 3. Pure void tail-call passthrough: demo.recvDiscard(ch) { _ = demo.recv(ch) }
	voidTailFn := mir.NewFunc("demo.recvDiscard", spec)
	vCh := voidTailFn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	vCall := voidTailFn.Emit(0, mir.OpCall, intTid, 0, "demo.recv", 0, 2, vCh, mir.ValueID(0))
	voidTailFn.SetReturn(0, mir.NoValue, vCall)

	// 4. Escaping stack alloca passed to suspending callee -> MUST NOT be passthrough!
	takePtrFn := mir.NewFunc("demo.recvInto", spec)
	tpCh := takePtrFn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	tpDst := takePtrFn.Emit(0, mir.OpParam, ptrIntTid, 1, "dst", 0, 1)
	tpVal := takePtrFn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 2, tpCh, mir.ValueID(0))
	tpMem := takePtrFn.Emit(0, mir.OpStore, 0, 0, "", 0, 3, tpDst, tpVal, tpVal)
	takePtrFn.SetReturn(0, mir.NoValue, tpMem)

	escFn := mir.NewFunc("demo.escapeAllocaTail", spec)
	eCh := escFn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	eSlot := escFn.Emit(0, mir.OpAlloc, intTid, 0, "local", 0, 2, mir.ValueID(0))
	eCall := escFn.Emit(0, mir.OpCall, 0, 0, "demo.recvInto", 0, 3, eCh, eSlot, eSlot)
	escFn.SetReturn(0, mir.NoValue, eCall)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs: map[string]bool{
			"demo.recv":            true,
			"demo.recv$iface":      true,
			"demo.recvDiscard":     true,
			"demo.recvInto":        true,
			"demo.escapeAllocaTail": true,
		},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}

	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{recvFn, tailFn, voidTailFn, takePtrFn, escFn},
		pkg,
		map[string][]hir.TypeID{
			"demo.recv":            {chanTid},
			"demo.recv$iface":      {chanTid},
			"demo.recvDiscard":     {chanTid},
			"demo.recvInto":        {chanTid, ptrIntTid},
			"demo.escapeAllocaTail": {chanTid},
		},
		map[string]hir.TypeID{
			"demo.recv":       intTid,
			"demo.recv$iface": intTid,
		},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}

	lowered := make(map[string]bool)
	for _, nc := range res.Coros {
		lowered[nc.OrigName] = true
	}
	if !lowered["demo.recv"] {
		t.Errorf("demo.recv should be lowered to $coro")
	}
	if lowered["demo.recv$iface"] {
		t.Errorf("demo.recv$iface is a pure tail-call passthrough and should NOT be lowered to $coro")
	}
	if lowered["demo.recvDiscard"] {
		t.Errorf("demo.recvDiscard is a pure void tail-call passthrough and should NOT be lowered to $coro")
	}
	if !lowered["demo.escapeAllocaTail"] {
		t.Errorf("demo.escapeAllocaTail passes &local to suspending call and MUST be lowered to $coro")
	}
	// Both passthrough functions MUST remain marked MaySuspend for callers!
	if !res.MaySuspend["demo.recv$iface"] || !res.MaySuspend["demo.recvDiscard"] {
		t.Errorf("tail-call passthrough functions must stay marked in res.MaySuspend")
	}
}

// TestRegisterReturnABIAndMemPhiNonPromotion verifies:
//  1. Lowered F$coro uses register-return ABI `(tls, frame, p0..pN-1) -> R`
//     with no hidden retOut parameter.
//  2. Memory OpPhis (FlagIsMem) inside loops crossing a suspend site are NEVER
//     promoted into frame spill fields.
func TestRegisterReturnABIAndMemPhiNonPromotion(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	boolTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeBool, Size: 1, Align: 1})
	chanTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})

	fn := mir.NewFunc("demo.loopRecv", spec)
	chP := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	nP := fn.Emit(0, mir.OpParam, intTid, 1, "n", 0, 1)
	zero := fn.Emit(0, mir.OpConstInt, intTid, 0, "", 0, 1)
	one := fn.Emit(0, mir.OpConstInt, intTid, 1, "", 0, 1)

	loopHdr := fn.NewBlock("loop.hdr")
	loopBody := fn.NewBlock("loop.body")
	loopExit := fn.NewBlock("loop.exit")
	fn.SetJump(0, loopHdr)

	memPhi := fn.Emit(loopHdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2)
	iPhi := fn.Emit(loopHdr, mir.OpPhi, intTid, 0, "i", 0, 2)
	sumPhi := fn.Emit(loopHdr, mir.OpPhi, intTid, 0, "sum", 0, 2)
	cond := fn.Emit(loopHdr, mir.OpCmpLt, boolTid, 0, "", 0, 2, iPhi, nP)
	fn.SetBranch(loopHdr, cond, loopBody, loopExit)

	rv := fn.Emit(loopBody, mir.OpChanRecv, intTid, 8, "", 0, 3, chP, memPhi)
	nextSum := fn.Emit(loopBody, mir.OpAdd, intTid, 0, "", 0, 3, sumPhi, rv)
	nextI := fn.Emit(loopBody, mir.OpAdd, intTid, 0, "", 0, 3, iPhi, one)
	fn.SetJump(loopBody, loopHdr)

	// Wire loop header Phis (preds: [0, loopBody]).
	fn.Values[memPhi].ArgOff = uint32(len(fn.Args))
	fn.Values[memPhi].ArgLen = 2
	fn.Args = append(fn.Args, mir.ValueID(0), rv)
	fn.Values[iPhi].ArgOff = uint32(len(fn.Args))
	fn.Values[iPhi].ArgLen = 2
	fn.Args = append(fn.Args, zero, nextI)
	fn.Values[sumPhi].ArgOff = uint32(len(fn.Args))
	fn.Values[sumPhi].ArgLen = 2
	fn.Args = append(fn.Args, zero, nextSum)

	fn.SetReturn(loopExit, sumPhi, memPhi)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.loopRecv": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.loopRecv": {chanTid, intTid}},
		map[string]hir.TypeID{"demo.loopRecv": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	if len(res.Coros) != 1 {
		t.Fatalf("expected 1 lowered coro, got %d", len(res.Coros))
	}
	nc := res.Coros[0]
	if !nc.BodyFunc.IsCoro || nc.BodyFunc.IsCoroResume {
		t.Fatalf("expected BodyFunc IsCoro=true IsCoroResume=false, got IsCoro=%v IsCoroResume=%v", nc.BodyFunc.IsCoro, nc.BodyFunc.IsCoroResume)
	}
	if nc.ResumeFunc == nil || !nc.ResumeFunc.IsCoroResume || nc.ResumeFunc.IsCoro {
		t.Fatalf("expected ResumeFunc IsCoroResume=true IsCoro=false")
	}
	if nc.ResultType != intTid {
		t.Fatalf("expected register-return ResultType=%d, got %d", intTid, nc.ResultType)
	}
	// Verify body params are (tls, frame, ch, n) — 4 params total (no retOut!).
	paramCnt := 0
	for i := range nc.BodyFunc.Values {
		if nc.BodyFunc.Values[i].Op == mir.OpParam {
			paramCnt++
		}
	}
	if paramCnt != 4 {
		t.Fatalf("expected 4 params (tls, frame, ch, n) for register-return $coro, got %d", paramCnt)
	}
	// Verify no zero-type memory phi was promoted into the frame struct.
	frameTD := pkg.Types[nc.FrameStructID]
	for _, f := range frameTD.Fields {
		if f.Type == 0 || pkg.Types[f.Type].Kind == hir.TypeVoid {
			t.Errorf("invalid void/mem field %q promoted into coro frame", pkg.Str(f.Name))
		}
	}
}

func TestStacklessNativePreservesNoInlineAndMidwaySym(t *testing.T) {
	if got := hir.MidwayArchStringSym("simd.Uint8s.String"); got != "simd/archsimd.Uint8x16.String" {
		t.Fatalf("MidwayArchStringSym(simd.Uint8s.String) = %q, want simd/archsimd.Uint8x16.String", got)
	}
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := &hir.Package{Path: "demo", Name: "demo"}
	pkg.Types = []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeChan, Elem: 1, Size: 8, Align: 8},
	}
	intTid := hir.TypeID(1)
	chanTid := hir.TypeID(2)

	fn := mir.NewFunc("demo.noinlineRecv", spec)
	fn.NoInline = true
	fn.TargetFeatures = "+neon"
	chP := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	rv := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 2, chP, mir.ValueID(0))
	fn.SetReturn(0, rv, rv)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.noinlineRecv": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.noinlineRecv": {chanTid}},
		map[string]hir.TypeID{"demo.noinlineRecv": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	if len(res.Coros) != 1 {
		t.Fatalf("expected 1 coro, got %d", len(res.Coros))
	}
	bf := res.Coros[0].BodyFunc
	if !bf.NoInline {
		t.Fatalf("expected BodyFunc to preserve NoInline=true")
	}
	if bf.TargetFeatures != "+neon" {
		t.Fatalf("expected BodyFunc to preserve TargetFeatures=+neon, got %q", bf.TargetFeatures)
	}
	if res.Coros[0].ResumeBodyFunc != nil {
		t.Fatalf("straight-line coroutine should not split out ResumeBodyFunc")
	}
}

func TestStacklessNativeLoopReducibilitySplit(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := &hir.Package{Path: "demo", Name: "demo"}
	pkg.Types = []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeBool, Size: 1, Align: 1},
		{Kind: hir.TypeChan, Elem: 1, Size: 8, Align: 8},
	}
	intTid := hir.TypeID(1)
	boolTid := hir.TypeID(2)
	chanTid := hir.TypeID(3)

	// func loopRecv(ch chan int, n int) int {
	//   acc := 0
	//   for i := 0; i < n; i++ { acc += <-ch }
	//   return acc
	// }
	fn := mir.NewFunc("demo.loopRecv", spec)
	chP := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	nP := fn.Emit(0, mir.OpParam, intTid, 1, "n", 0, 1)
	zero := fn.Emit(0, mir.OpConstInt, intTid, 0, "", 0, 1)
	one := fn.Emit(0, mir.OpConstInt, intTid, 1, "", 0, 1)

	hdr := fn.NewBlock("loop.hdr")
	body := fn.NewBlock("loop.body")
	exit := fn.NewBlock("loop.exit")
	fn.SetJump(0, hdr)

	iPhi := fn.Emit(hdr, mir.OpPhi, intTid, 0, "i", 0, 2, zero, zero)
	accPhi := fn.Emit(hdr, mir.OpPhi, intTid, 0, "acc", 0, 2, zero, zero)
	memPhi := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 2, mir.ValueID(0), mir.ValueID(0))
	cond := fn.Emit(hdr, mir.OpCmpLt, boolTid, 0, "", 0, 2, iPhi, nP)
	fn.SetBranch(hdr, cond, body, exit)

	rv := fn.Emit(body, mir.OpChanRecv, intTid, 8, "", 0, 3, chP, memPhi)
	nextAcc := fn.Emit(body, mir.OpAdd, intTid, 0, "", 0, 3, accPhi, rv)
	nextI := fn.Emit(body, mir.OpAdd, intTid, 0, "", 0, 3, iPhi, one)
	fn.SetJump(body, hdr)

	// Patch backedge phi args.
	fn.Args[fn.Values[iPhi].ArgOff+1] = nextI
	fn.Args[fn.Values[accPhi].ArgOff+1] = nextAcc
	fn.Args[fn.Values[memPhi].ArgOff+1] = rv

	fn.SetReturn(exit, accPhi, memPhi)
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("input MIR verify failed: %v", err)
	}

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.loopRecv": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.loopRecv": {chanTid, intTid}},
		map[string]hir.TypeID{"demo.loopRecv": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	if len(res.Coros) != 1 {
		t.Fatalf("expected 1 coro, got %d", len(res.Coros))
	}
	nc := res.Coros[0]
	if nc.ResumeBodyFunc == nil || nc.ResumeBodyName != "demo.loopRecv$rescoro" {
		t.Fatalf("expected loop coroutine to emit ResumeBodyFunc demo.loopRecv$rescoro, got %v (%q)", nc.ResumeBodyFunc, nc.ResumeBodyName)
	}
	if !nc.ResumeBodyFunc.IsCoro || !nc.ResumeBodyFunc.NoInline {
		t.Fatalf("expected ResumeBodyFunc IsCoro=true NoInline=true, got IsCoro=%v NoInline=%v", nc.ResumeBodyFunc.IsCoro, nc.ResumeBodyFunc.NoInline)
	}
	// Fast body F$coro must have NO coro.dispatch block (100% reducible loop).
	for bi := range nc.BodyFunc.Blocks {
		if nc.BodyFunc.Blocks[bi].Label == "coro.dispatch" {
			t.Fatalf("fast body %s must not contain coro.dispatch:\n%s", nc.BodyFunc.Name, nc.BodyFunc.Format())
		}
	}
	// Cold resume body F$rescoro must contain coro.dispatch.
	hasDisp := false
	for bi := range nc.ResumeBodyFunc.Blocks {
		if nc.ResumeBodyFunc.Blocks[bi].Label == "coro.dispatch" {
			hasDisp = true
			break
		}
	}
	if !hasDisp {
		t.Fatalf("resume body %s missing coro.dispatch", nc.ResumeBodyFunc.Name)
	}
	// F$resume must call demo.loopRecv$rescoro (not demo.loopRecv$coro).
	callsResCoro := false
	for i := range nc.ResumeFunc.Values {
		v := &nc.ResumeFunc.Values[i]
		if v.Op == mir.OpCall && v.AuxSym == "demo.loopRecv$rescoro" {
			callsResCoro = true
			break
		}
	}
	if !callsResCoro {
		t.Fatalf("F$resume did not call demo.loopRecv$rescoro:\n%s", nc.ResumeFunc.Format())
	}
}

func TestStacklessNonEscapingSliceTempNonPromotion(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	boolTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeBool, Size: 1, Align: 1})
	chanTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})
	arrTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeArray, Size: 128, Align: 8, Elem: intTid, Len: 16})
	sliceTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeSlice, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})

	fn := mir.NewFunc("demo.sliceLoop", spec)
	chP := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	slowB := fn.Emit(0, mir.OpParam, boolTid, 1, "slow", 0, 1)
	zero := fn.Emit(0, mir.OpConstInt, intTid, 0, "", 0, 1)
	one := fn.Emit(0, mir.OpConstInt, intTid, 1, "", 0, 1)
	sixteen := fn.Emit(0, mir.OpConstInt, intTid, 16, "", 0, 1)

	slots := fn.Emit(0, mir.OpAlloc, arrTid, 128, "slots", mir.FlagNoScan, 1, mir.ValueID(0))
	flat := fn.Emit(0, mir.OpAlloc, sliceTid, 24, "flat", 0, 1, slots)
	initSlice := fn.Emit(0, mir.OpSliceSub, sliceTid, 8, "", 0, 1, slots, zero, sixteen)
	st0 := fn.Emit(0, mir.OpStore, 0, 24, "", 0, 1, flat, initSlice, flat)

	slowBlk := fn.NewBlock("slow")
	fastBlk := fn.NewBlock("fast")
	loopHdr := fn.NewBlock("loop.hdr")
	loopBody := fn.NewBlock("loop.body")
	doneBlk := fn.NewBlock("done")
	fn.SetBranch(0, slowB, slowBlk, fastBlk)

	rv := fn.Emit(slowBlk, mir.OpChanRecv, intTid, 8, "", 0, 2, chP, st0)
	fn.SetReturn(slowBlk, rv, rv)

	fn.SetJump(fastBlk, loopHdr)
	memPhi := fn.Emit(loopHdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 3)
	iPhi := fn.Emit(loopHdr, mir.OpPhi, intTid, 0, "i", 0, 3)
	cond := fn.Emit(loopHdr, mir.OpCmpLt, boolTid, 0, "", 0, 3, iPhi, sixteen)
	fn.SetBranch(loopHdr, cond, loopBody, doneBlk)

	ld := fn.Emit(loopBody, mir.OpLoad, sliceTid, 0, "", 0, 4, flat, memPhi)
	ln := fn.Emit(loopBody, mir.OpStringLen, intTid, 0, "", 0, 4, ld)
	subHead := fn.Emit(loopBody, mir.OpSliceSub, sliceTid, 8, "", 0, 4, ld, zero, one)
	callUse := fn.Emit(loopBody, mir.OpCall, 0, 0, "demo.nonSuspendingUse", 0, 4, subHead, memPhi)
	subTail := fn.Emit(loopBody, mir.OpSliceSub, sliceTid, 8, "", 0, 4, ld, one, ln)
	st1 := fn.Emit(loopBody, mir.OpStore, 0, 24, "", 0, 4, flat, subTail, callUse)
	nextI := fn.Emit(loopBody, mir.OpAdd, intTid, 0, "", 0, 4, iPhi, one)
	fn.SetJump(loopBody, loopHdr)

	fn.Values[memPhi].ArgOff = uint32(len(fn.Args))
	fn.Values[memPhi].ArgLen = 2
	fn.Args = append(fn.Args, st0, st1)
	fn.Values[iPhi].ArgOff = uint32(len(fn.Args))
	fn.Values[iPhi].ArgLen = 2
	fn.Args = append(fn.Args, zero, nextI)

	fn.SetReturn(doneBlk, zero, memPhi)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.sliceLoop": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.sliceLoop": {chanTid, boolTid}},
		map[string]hir.TypeID{"demo.sliceLoop": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	if len(res.Coros) != 1 {
		t.Fatalf("expected 1 lowered coro, got %d", len(res.Coros))
	}
	for i := range res.Coros[0].BodyFunc.Values {
		v := &res.Coros[0].BodyFunc.Values[i]
		if v.Op == mir.OpHeapAlloc && (v.AuxSym == "slots" || v.AuxSym == "flat") {
			t.Fatalf("expected non-escaping %s to remain OpAlloc on stack, got OpHeapAlloc in:\n%s",
				v.AuxSym, res.Coros[0].BodyFunc.Format())
		}
	}
}
