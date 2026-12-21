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

// TestRuntimeRtHelperCallingMaySuspendIsLowered verifies that pure-Go runtime.rt*
// functions (such as runtime.rtSynctestBubbleNew calling lockSynctest -> Gosched)
// are properly coroutine-lowered rather than blanket-skipped, and that non-leaf
// skipped functions calling a suspending function are caught by Guard 2.
func TestRuntimeRtHelperCallingMaySuspendIsLowered(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("runtime", "runtime", "go1.26", spec.Fingerprint())
	voidTid := hir.TypeID(0)

	lockFn := mir.NewFunc("runtime.lockSynctest", spec)
	m1 := lockFn.Emit(0, mir.OpCall, voidTid, 0, "runtime.Gosched", 0, 1, mir.ValueID(0))
	lockFn.SetReturn(0, mir.NoValue, m1)

	rtFn := mir.NewFunc("runtime.rtSynctestBubbleNew", spec)
	m2 := rtFn.Emit(0, mir.OpCall, voidTid, 0, "runtime.lockSynctest", 0, 1, mir.ValueID(0))
	m3 := rtFn.Emit(0, mir.OpCall, voidTid, 0, "runtime.unlockSynctest", 0, 2, m2)
	rtFn.SetReturn(0, mir.NoValue, m3)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs: map[string]bool{
			"runtime.lockSynctest":        true,
			"runtime.rtSynctestBubbleNew": true,
		},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{lockFn, rtFn}, pkg,
		map[string][]hir.TypeID{"runtime.lockSynctest": nil, "runtime.rtSynctestBubbleNew": nil},
		map[string]hir.TypeID{"runtime.lockSynctest": voidTid, "runtime.rtSynctestBubbleNew": voidTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	foundLowered := false
	for _, c := range res.Coros {
		if c.OrigName == "runtime.rtSynctestBubbleNew" {
			foundLowered = true
			break
		}
	}
	if !foundLowered {
		t.Fatalf("expected runtime.rtSynctestBubbleNew to be coro-lowered (not blanket-skipped)")
	}

	// Non-leaf skipped function calling a suspending callee must be rejected by Guard 2.
	badAtomic := mir.NewFunc("internal/runtime/atomic.BadSusp", spec)
	mBad := badAtomic.Emit(0, mir.OpCall, voidTid, 0, "runtime.Gosched", 0, 1, mir.ValueID(0))
	badAtomic.SetReturn(0, mir.NoValue, mBad)
	_, err = LowerNativeStacklessUnit(
		[]*mir.Func{badAtomic}, pkg,
		map[string][]hir.TypeID{"internal/runtime/atomic.BadSusp": nil},
		map[string]hir.TypeID{"internal/runtime/atomic.BadSusp": voidTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err == nil || !strings.Contains(err.Error(), "mir/coro guard2") {
		t.Fatalf("expected Guard 2 error for skipped non-leaf func calling Gosched, got: %v", err)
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
			"demo.recv":             true,
			"demo.recv$iface":       true,
			"demo.recvDiscard":      true,
			"demo.recvInto":         true,
			"demo.escapeAllocaTail": true,
		},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}

	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{recvFn, tailFn, voidTailFn, takePtrFn, escFn},
		pkg,
		map[string][]hir.TypeID{
			"demo.recv":             {chanTid},
			"demo.recv$iface":       {chanTid},
			"demo.recvDiscard":      {chanTid},
			"demo.recvInto":         {chanTid, ptrIntTid},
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

func TestStacklessLoopSplitSiteCap(t *testing.T) {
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

	fn := mir.NewFunc("demo.manySiteLoop", spec)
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

	curMem := memPhi
	curAcc := accPhi
	for k := 0; k < 21; k++ {
		rv := fn.Emit(body, mir.OpChanRecv, intTid, 8, "", 0, uint32(3+k), chP, curMem)
		curMem = rv
		curAcc = fn.Emit(body, mir.OpAdd, intTid, 0, "", 0, uint32(3+k), curAcc, rv)
	}
	nextI := fn.Emit(body, mir.OpAdd, intTid, 0, "", 0, 25, iPhi, one)
	fn.SetJump(body, hdr)

	fn.Args[fn.Values[iPhi].ArgOff+1] = nextI
	fn.Args[fn.Values[accPhi].ArgOff+1] = curAcc
	fn.Args[fn.Values[memPhi].ArgOff+1] = curMem
	fn.SetReturn(exit, accPhi, memPhi)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("input MIR verify failed: %v", err)
	}
	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.manySiteLoop": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.manySiteLoop": {chanTid, intTid}},
		map[string]hir.TypeID{"demo.manySiteLoop": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	if len(res.Coros) != 1 {
		t.Fatalf("expected 1 coro, got %d", len(res.Coros))
	}
	if res.Coros[0].ResumeBodyFunc != nil {
		t.Fatalf("expected loop with 21 suspend sites to suppress $rescoro split, got %q", res.Coros[0].ResumeBodyName)
	}
}

func TestStacklessPostSuspendMapIterAndBoxStayStack(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	pkg := &hir.Package{Path: "demo", Name: "demo"}
	pkg.Types = []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},
		{Kind: hir.TypeMap, Size: 8, Align: 8},
		{Kind: hir.TypeInterface, Size: 16, Align: 8},
		{Kind: hir.TypeChan, Elem: 1, Size: 8, Align: 8},
	}
	intTid := hir.TypeID(1)
	ptrTid := hir.TypeID(2)
	mapTid := hir.TypeID(3)
	ifaceTid := hir.TypeID(4)
	chanTid := hir.TypeID(5)

	fn := mir.NewFunc("demo.postSuspendMapAndBox", spec)
	chP := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	mpP := fn.Emit(0, mir.OpParam, mapTid, 1, "m", 0, 1)
	xP := fn.Emit(0, mir.OpParam, intTid, 2, "x", 0, 1)
	itSlot := fn.Emit(0, mir.OpAlloc, ptrTid, 0, "it", 0, 1, mir.ValueID(0))
	boxSlot := fn.Emit(0, mir.OpAlloc, ifaceTid, 0, "boxed", 0, 1, itSlot)

	// Suspend happens BEFORE both the map iter init and stack-boxed interface.
	rv := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 2, chP, boxSlot)
	itVal := fn.Emit(0, mir.OpMapIterInit, ptrTid, 0, "", 0, 3, mpP, rv)
	stIt := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 3, itSlot, itVal, itVal)
	ldIt := fn.Emit(0, mir.OpLoad, ptrTid, 0, "", 0, 4, itSlot, stIt)
	boxVal := fn.Emit(0, mir.OpMakeInterface, ifaceTid, 0, "", mir.FlagStackBox, 5, xP, ldIt)
	stBox := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 5, boxSlot, boxVal, stIt)
	_ = fn.Emit(0, mir.OpLoad, ifaceTid, 0, "", 0, 6, boxSlot, stBox)
	fn.SetReturn(0, rv, stBox)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.postSuspendMapAndBox": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.postSuspendMapAndBox": {chanTid, mapTid, intTid}},
		map[string]hir.TypeID{"demo.postSuspendMapAndBox": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	body := res.Coros[0].BodyFunc
	foundIter := false
	foundBox := false
	for i := range body.Values {
		v := &body.Values[i]
		if v.Op == mir.OpMapIterInit {
			foundIter = true
			if (v.Flags & mir.FlagEscapes) != 0 {
				t.Fatalf("post-suspend OpMapIterInit must not get FlagEscapes:\n%s", body.Format())
			}
		}
		if v.Op == mir.OpMakeInterface {
			foundBox = true
			if (v.Flags & mir.FlagStackBox) == 0 {
				t.Fatalf("post-suspend OpMakeInterface must keep FlagStackBox:\n%s", body.Format())
			}
		}
	}
	if !foundIter || !foundBox {
		t.Fatalf("missing OpMapIterInit (%v) or OpMakeInterface (%v) in:\n%s", foundIter, foundBox, body.Format())
	}
}

func TestStacklessNoEscapePostSuspendStaysStack(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := &hir.Package{Path: "demo", Name: "demo"}
	pkg.Types = []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, HasPointers: true},
		{Kind: hir.TypeInterface, Size: 16, Align: 8, HasPointers: true},
		{Kind: hir.TypeChan, Size: 8, Align: 8, Elem: 1, HasPointers: true},
		{Kind: hir.TypeSignature, Size: 8, Align: 8, HasPointers: true, Elem: 1, Fields: []hir.FieldDesc{{Type: 2}}},
	}
	intTid := hir.TypeID(1)
	uptrTid := hir.TypeID(2)
	anyTid := hir.TypeID(3)
	chanTid := hir.TypeID(4)
	sigTid := hir.TypeID(5)

	buildAndLower := func(name string, suspendAfter bool) *mir.Func {
		fn := mir.NewFunc(name, spec)
		bInit := fn.NewBlock("init")
		bUse := fn.NewBlock("use")
		var bAfter mir.BlockID
		if suspendAfter {
			bAfter = fn.NewBlock("after_susp")
		}
		keySlot := fn.Emit(0, mir.OpAlloc, anyTid, 16, "key", 0, 1, mir.ValueID(0))
		inKey := fn.Emit(0, mir.OpParam, anyTid, 0, "key", 0, 1)
		st0 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, keySlot, inKey, keySlot)
		ch := fn.Emit(0, mir.OpParam, chanTid, 1, "ch", 0, 1)
		hashFn := fn.Emit(0, mir.OpParam, sigTid, 2, "hashFn", 0, 1)
		fn.SetJump(0, bInit)

		// Suspend site runs BEFORE abi.NoEscape(&key) + hashFn(ne).
		rvInit := fn.Emit(bInit, mir.OpChanRecv, intTid, 8, "", 0, 2, ch, st0)
		fn.SetJump(bInit, bUse)

		ne := fn.Emit(bUse, mir.OpCall, uptrTid, 0, "internal/abi.NoEscape", 0, 3, keySlot, rvInit)
		h := fn.Emit(bUse, mir.OpCallClosure, intTid, int64(sigTid), "", 0, 4, hashFn, ne, ne)
		_ = fn.Emit(bUse, mir.OpLoad, anyTid, 0, "", 0, 5, keySlot, h)
		if !suspendAfter {
			fn.SetReturn(bUse, h, h)
		} else {
			fn.SetJump(bUse, bAfter)
			rvAfter := fn.Emit(bAfter, mir.OpChanRecv, intTid, 8, "", 0, 6, ch, h)
			_ = fn.Emit(bAfter, mir.OpLoad, anyTid, 0, "", 0, 7, keySlot, rvAfter)
			fn.SetReturn(bAfter, rvAfter, rvAfter)
		}

		ext := &ExternalMaySuspend{
			WholeProgram: true,
			Funcs:        map[string]bool{name: true},
			IfaceMethods: map[string]bool{},
			ClosureSigs:  map[string]bool{},
		}
		res, err := LowerNativeStacklessUnit(
			[]*mir.Func{fn}, pkg,
			map[string][]hir.TypeID{name: {anyTid, chanTid, sigTid}},
			map[string]hir.TypeID{name: intTid},
			map[string]bool{},
			ext, 8, "",
		)
		if err != nil {
			t.Fatalf("LowerNativeStacklessUnit(%s) failed: %v", name, err)
		}
		return res.Coros[0].BodyFunc
	}

	hasKeyPromoted := func(f *mir.Func) bool {
		for i := range f.Values {
			v := &f.Values[i]
			if v.AuxSym != "key" {
				continue
			}
			if v.Op == mir.OpHeapAlloc || v.Op == mir.OpUnsafeAdd {
				return true
			}
		}
		return false
	}

	posBody := buildAndLower("demo.noescapePostSuspend", false)
	if hasKeyPromoted(posBody) {
		t.Fatalf("expected abi.NoEscape(&key) after last suspend to keep key on OS stack:\n%s", posBody.Format())
	}

	negBody := buildAndLower("demo.noescapeBeforeSuspend", true)
	if !hasKeyPromoted(negBody) {
		t.Fatalf("expected abi.NoEscape(&key) with live pointer alloc before reachable suspend to promote off OS stack (dstack/heap):\n%s", negBody.Format())
	}
}

func TestStacklessNoSelfPtrHelperKeepsAllocOnStack(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := &hir.Package{Path: "demo", Name: "demo"}
	pkg.Types = []hir.TypeDesc{
		{},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeStruct, Size: 184, Align: 8, HasPointers: true, Fields: []hir.FieldDesc{{Offset: 0, Type: 2}}},
		{Kind: hir.TypeChan, Size: 8, Align: 8, Elem: 1, HasPointers: true},
	}
	pkg.Types[2].Fields[0].Type = 3 // pointer-containing field inside struct
	intTid := hir.TypeID(1)
	abidTid := hir.TypeID(2)
	chanTid := hir.TypeID(3)

	fn := mir.NewFunc("demo.useNoSelfPtrHelper", spec)
	bCall := fn.NewBlock("call")
	bSusp := fn.NewBlock("susp")
	abidSlot := fn.Emit(0, mir.OpAlloc, abidTid, 184, "abid", 0, 1, mir.ValueID(0))
	ch := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	zero := fn.Emit(0, mir.OpConstInt, intTid, 0, "", 0, 1)
	fn.SetJump(0, bCall)

	// Pure helper call before a suspend site where abidSlot stays live across suspend,
	// while the helper return value does not cross the suspend site.
	stepRes := fn.Emit(bCall, mir.OpCall, intTid, 0, "reflect.(*abiSeq).stepsForValue", 0, 2, abidSlot, zero, abidSlot)
	fn.SetJump(bCall, bSusp)

	rv := fn.Emit(bSusp, mir.OpChanRecv, intTid, 8, "", 0, 3, ch, stepRes)
	_ = fn.Emit(bSusp, mir.OpLoad, abidTid, 0, "", 0, 4, abidSlot, rv)
	fn.SetReturn(bSusp, rv, rv)

	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{"demo.useNoSelfPtrHelper": true},
		IfaceMethods: map[string]bool{},
		ClosureSigs:  map[string]bool{},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"demo.useNoSelfPtrHelper": {chanTid}},
		map[string]hir.TypeID{"demo.useNoSelfPtrHelper": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit failed: %v", err)
	}
	body := res.Coros[0].BodyFunc
	for i := range body.Values {
		if body.Values[i].Op == mir.OpHeapAlloc && body.Values[i].AuxSym == "abid" {
			t.Fatalf("expected non-self-ptr helper reflect.(*abiSeq).stepsForValue to keep abid on stack:\n%s", body.Format())
		}
	}
}

func TestCanonicalTypeKeyRecursiveInterface(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	ifaceTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInterface, Size: 16, Align: 8})
	sigTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind: hir.TypeSignature,
		Fields: []hir.FieldDesc{
			{Offset: 0, Type: ifaceTid},
			{Offset: 1, Type: ifaceTid},
		},
	})
	pkg.Types[ifaceTid].Fields = []hir.FieldDesc{
		{Name: pkg.Intern("A"), Type: sigTid},
		{Name: pkg.Intern("B"), Type: sigTid},
		{Name: pkg.Intern("C"), Type: sigTid},
		{Name: pkg.Intern("D"), Type: sigTid},
	}

	got := CanonicalTypeKey(pkg, ifaceTid)
	want := "I{A:F(I^1)->(I^1);B:F(I^1)->(I^1);C:F(I^1)->(I^1);D:F(I^1)->(I^1)}"
	if got != want {
		t.Fatalf("CanonicalTypeKey recursive interface mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestNativeCoroSpillSlotColoring(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	chanTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})

	fn := mir.NewFunc("demo.seqSuspends", spec)
	ch := fn.Emit(0, mir.OpParam, chanTid, 0, "ch", 0, 1)
	c1 := fn.Emit(0, mir.OpConstInt, intTid, 1, "", 0, 1)

	// Three strictly sequential suspend sites with disjoint int spill values a1, a2, a3.
	r1 := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 2, ch, mir.ValueID(0))
	a1 := fn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 2, r1, c1)
	r2 := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 3, ch, r1)
	s1 := fn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 3, a1, r2) // a1 dies here!
	a2 := fn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 4, s1, c1)
	r3 := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 5, ch, r2)
	s2 := fn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 5, a2, r3) // a2 dies here!
	a3 := fn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 6, s2, c1)
	r4 := fn.Emit(0, mir.OpChanRecv, intTid, 8, "", 0, 7, ch, r3)
	s3 := fn.Emit(0, mir.OpAdd, intTid, 0, "", 0, 7, a3, r4) // a3 dies here!
	fn.SetReturn(0, s3, r4)

	sites := []mir.ValueID{r1, r2, r3, r4}
	liveAcross := computeLiveAcrossSuspends(fn, sites)
	fl := buildNativeFrameLayout(fn, pkg, sites, liveAcross, false, false, 8)

	f1, ok1 := fl.SpillField[a1]
	f2, ok2 := fl.SpillField[a2]
	f3, ok3 := fl.SpillField[a3]
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("expected a1, a2, a3 to be spilled, got ok=(%v,%v,%v)", ok1, ok2, ok3)
	}
	if f1 != f2 || f2 != f3 {
		t.Fatalf("expected disjoint-lifetime spills a1, a2, a3 to coalesce into 1 frame slot, got fields (%d, %d, %d)", f1, f2, f3)
	}
	// Frame should have 4 header fields + 1 chan param + 1 coalesced int slot = 6 fields (40 bytes).
	if len(fl.Fields) != 6 {
		t.Fatalf("expected 6 packed frame fields (4 hdr + ch + 1 colored int), got %d (size=%d)", len(fl.Fields), fl.Size)
	}
}

func TestPromoteUnsafeAllocasUsesDStackAndVerifies(t *testing.T) {
	pkg := &hir.Package{
		Types: []hir.TypeDesc{
			{Kind: hir.TypeInvalid},
			{Kind: hir.TypeInt64, Size: 8, Align: 8},
			{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
			{
				Kind: hir.TypeStruct, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true,
				Fields: []hir.FieldDesc{
					{Type: 2, Offset: 0},
					{Type: 1, Offset: 8},
				},
			},
		},
	}
	spec := &target.Spec{GOOS: "linux", GOARCH: "amd64", PointerSize: 8, GoWordSize: 8}
	fn := mir.NewFunc("test.dstackCaller", spec)
	pPtr := fn.Emit(0, mir.OpParam, 2, 0, "p", 0, 1)
	slot := fn.Emit(0, mir.OpAlloc, 3, 0, "guard", 0, 1, 0)
	f0 := fn.Emit(0, mir.OpFieldAddr, 3, 0, "", 0, 1, slot)
	m1 := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, f0, pPtr, slot)
	call := fn.Emit(0, mir.OpCall, 0, 0, "test.maySuspend", 0, 2, slot, m1)
	fn.SetReturn(0, mir.NoValue, call)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("initial mir.Verify failed: %v", err)
	}

	promoteUnsafeAllocasForStackless(fn, pkg, []mir.ValueID{call}, 8, nil, nil, true)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("post-dstack mir.Verify failed: %v", err)
	}
	hasPush, hasPop, hasHeap := false, false, false
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpForeignCall && v.AuxSym == "__llgo2_dstack_push" {
			hasPush = true
			// Verify bitmap arg (arg 1) marks word 0 (bit 0 = 1) and NOT word 1.
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) < 2 || fn.Values[args[1]].AuxInt != 1 {
				t.Fatalf("expected exact dstack bitmap=1, got %d", fn.Values[args[1]].AuxInt)
			}
		}
		if v.Op == mir.OpForeignCall && v.AuxSym == "__llgo2_dstack_pop" {
			hasPop = true
		}
		if v.Op == mir.OpHeapAlloc {
			hasHeap = true
		}
	}
	if !hasPush || !hasPop || hasHeap {
		t.Fatalf("expected dstack push=%v pop=%v heap=%v", hasPush, hasPop, hasHeap)
	}
}

func TestPromoteDStackBoxLoopSliceAndTailPassthrough(t *testing.T) {
	pkg := &hir.Package{
		Types: []hir.TypeDesc{
			{Kind: hir.TypeInvalid},
			{Kind: hir.TypeInt64, Size: 8, Align: 8},
			{Kind: hir.TypeInterface, Size: 16, Align: 8, PtrBytes: 16, HasPointers: true},
			{Kind: hir.TypeSlice, Elem: 2, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true},
			{
				Kind: hir.TypeStruct, Size: 24, Align: 8, HasPointers: false,
				Fields: []hir.FieldDesc{
					{Type: 1, Offset: 0},
					{Type: 1, Offset: 8},
					{Type: 1, Offset: 16},
				},
			},
		},
	}
	spec := &target.Spec{GOOS: "linux", GOARCH: "amd64", PointerSize: 8, GoWordSize: 8}

	// 1. Tail-suspend passthrough must reject functions passing a FlagStackSlice so dstack can pack it.
	tailFn := mir.NewFunc("test.jsonMarshalWrap", spec)
	n1 := tailFn.Emit(0, mir.OpConstInt, 1, 1, "", 0, 1)
	sl := tailFn.Emit(0, mir.OpSliceMake, 3, 16, "", mir.FlagStackSlice, 1, n1, n1, 0)
	tcall := tailFn.Emit(0, mir.OpCall, 0, 0, "test.v2Marshal", 0, 2, sl, sl)
	tailFn.SetReturn(0, mir.NoValue, tcall)
	if isTailSuspendPassthrough(tailFn, pkg, []mir.ValueID{tcall}, 0, nil) {
		t.Fatalf("expected isTailSuspendPassthrough to reject FlagStackSlice passed to suspend call")
	}

	// 2. Loop-body FlagStackSlice + FlagStackBox both pack into dstack and verify cleanly.
	fn := mir.NewFunc("test.loopBoxAndSlice", spec)
	bLoop := fn.NewBlock("loop")
	bExit := fn.NewBlock("exit")
	pkt := fn.Emit(0, mir.OpParam, 4, 0, "pkt", 0, 1)
	cond := fn.Emit(0, mir.OpParam, 1, 0, "cond", 0, 1)
	fn.SetJump(0, bLoop)

	mPhi := fn.Emit(bLoop, mir.OpPhi, 0, 0, "", mir.FlagIsMem, 2, 0, 0)
	c1 := fn.Emit(bLoop, mir.OpConstInt, 1, 1, "", 0, 2)
	loopSl := fn.Emit(bLoop, mir.OpSliceMake, 3, 16, "", mir.FlagStackSlice, 2, c1, c1, mPhi)
	loopBox := fn.Emit(bLoop, mir.OpMakeInterface, 2, 0, "pkt", mir.FlagStackBox, 3, pkt)
	loopCall := fn.Emit(bLoop, mir.OpCall, 0, 0, "test.maySuspend", 0, 4, loopSl, loopBox, loopSl)
	fn.Args[fn.Values[mPhi].ArgOff+1] = loopCall
	fn.SetBranch(bLoop, cond, bLoop, bExit)
	fn.SetReturn(bExit, mir.NoValue, loopCall)

	if err := mir.Verify(fn); err != nil {
		t.Fatalf("initial mir.Verify failed: %v", err)
	}
	promoteUnsafeAllocasForStackless(fn, pkg, []mir.ValueID{loopCall}, 8, nil, nil, true)
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("post-dstack mir.Verify failed: %v\n%s", err, fn.Format())
	}

	if fn.Values[loopSl].Op != mir.OpUnsafeSlice {
		t.Fatalf("expected loop FlagStackSlice to rewrite to OpUnsafeSlice, got %v", fn.Values[loopSl].Op)
	}
	if (fn.Values[loopBox].Flags & mir.FlagDStackBox) == 0 {
		t.Fatalf("expected FlagStackBox to rewrite to FlagDStackBox, flags=%#x", fn.Values[loopBox].Flags)
	}
	if len(fn.ValueArgs(loopBox)) != 2 {
		t.Fatalf("expected FlagDStackBox OpMakeInterface to have 2 args [val, dstackPtr], got %d", len(fn.ValueArgs(loopBox)))
	}
	hasMemclr := false
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpForeignCall && fn.Values[i].AuxSym == "__llgo2_memclr" {
			hasMemclr = true
			break
		}
	}
	if !hasMemclr {
		t.Fatalf("expected loop-body dstack slice to emit __llgo2_memclr per iteration")
	}
}

func TestGuard2FactoryIfaceNoDriftWithoutDevirt(t *testing.T) {
	// Models crypto/x509.rfc1423Algo.deriveKey at -O0 (when mir/pass/devirt is off):
	//   h := md5.New()  // factory returning non-suspending *md5.digest
	//   h.Write(...)    // remains OpIfaceInvoke in MIR at -O0
	// HIR BuildMaySuspendIndex excluded deriveKey from ext.Funcs via FactoryIfaces;
	// LowerNativeStacklessUnit MUST mirror FactoryIfaces so Guard 2 never fires.
	pkg := hir.NewPackage("example.com/x509", "x509", "", "")
	intTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	sigTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind: hir.TypeSignature,
		Fields: []hir.FieldDesc{
			{Type: intTid, Offset: 0},
			{Type: intTid, Offset: 1},
		},
	})
	ifaceTid := hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind: hir.TypeInterface, Size: 16, Align: 8, PtrBytes: 16, HasPointers: true,
		Fields: []hir.FieldDesc{
			{Name: pkg.Intern("Write"), Type: sigTid, Offset: 0},
		},
	})

	spec := &target.Spec{GOOS: "linux", GOARCH: "amd64", PointerSize: 8, GoWordSize: 8}
	fn := mir.NewFunc("example.com/x509.deriveKey", spec)
	slot := fn.Emit(0, mir.OpAlloc, ifaceTid, 0, "h", 0, 1, 0)
	facCall := fn.Emit(0, mir.OpCall, ifaceTid, 0, "crypto/md5.New", 0, 2, slot)
	st := fn.Emit(0, mir.OpStore, 0, 0, "", 0, 2, slot, facCall, facCall)
	ld := fn.Emit(0, mir.OpLoad, ifaceTid, 0, "", 0, 3, slot, st)
	arg := fn.Emit(0, mir.OpConstInt, intTid, 1, "", 0, 3)
	inv := fn.Emit(0, mir.OpIfaceInvoke, intTid, 0, "Write", 0, 3, ld, arg, st)
	fn.SetReturn(0, inv, inv)

	ifaceKey := CanonicalTypeKey(pkg, ifaceTid)
	methodKey := CanonicalIfaceMethodKey(pkg, ifaceTid, "Write", 0, []hir.TypeID{intTid}, intTid)
	ext := &ExternalMaySuspend{
		WholeProgram: true,
		Funcs:        map[string]bool{}, // deriveKey and *md5.digest.Write are NOT suspending
		IfaceMethods: map[string]bool{methodKey: true},
		ClosureSigs:  map[string]bool{},
		FactoryIfaces: map[string]FactoryIfaceInfo{
			"crypto/md5.New": {
				IfaceKey: ifaceKey,
				MNames:   []string{"Write"},
				MSyms:    []string{"crypto/md5.(*digest).Write"},
			},
		},
	}
	res, err := LowerNativeStacklessUnit(
		[]*mir.Func{fn}, pkg,
		map[string][]hir.TypeID{"example.com/x509.deriveKey": nil},
		map[string]hir.TypeID{"example.com/x509.deriveKey": intTid},
		map[string]bool{},
		ext, 8, "",
	)
	if err != nil {
		t.Fatalf("expected no Guard 2 drift for FactoryIfaces call at -O0, got: %v", err)
	}
	if len(res.Coros) != 0 {
		t.Fatalf("expected deriveKey to remain non-coro, got %d coros", len(res.Coros))
	}
}
