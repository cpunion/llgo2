package coro

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func newTestCoroTypes(t *testing.T) (*target.Spec, *hir.Package, map[string]hir.TypeID) {
	t.Helper()
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	pkg := hir.NewPackage("demo", "demo", "go1.26", spec.Fingerprint())
	addTy := func(td hir.TypeDesc) hir.TypeID {
		id := hir.TypeID(len(pkg.Types))
		pkg.Types = append(pkg.Types, td)
		return id
	}
	intTid := addTy(hir.TypeDesc{Kind: hir.TypeInt, Size: 8, Align: 8})
	int32Tid := addTy(hir.TypeDesc{Kind: hir.TypeInt32, Size: 4, Align: 4})
	boolTid := addTy(hir.TypeDesc{Kind: hir.TypeBool, Size: 1, Align: 1})
	uptrTid := addTy(hir.TypeDesc{Kind: hir.TypeUintptr, Size: 8, Align: 8})
	rawPtrTid := addTy(hir.TypeDesc{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true})
	ptrIntTid := addTy(hir.TypeDesc{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})
	chanTid := addTy(hir.TypeDesc{Kind: hir.TypeChan, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})
	strTid := addTy(hir.TypeDesc{Kind: hir.TypeString, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true})
	sliceIntTid := addTy(hir.TypeDesc{Kind: hir.TypeSlice, Size: 24, Align: 8, PtrBytes: 8, HasPointers: true, Elem: intTid})
	emptyStructTid := addTy(hir.TypeDesc{Kind: hir.TypeStruct, Size: 0, Align: 1})
	pairStructTid := addTy(hir.TypeDesc{
		Kind:        hir.TypeStruct,
		Size:        16,
		Align:       8,
		PtrBytes:    8,
		HasPointers: true,
		Fields: []hir.FieldDesc{
			{Name: pkg.Intern("P"), Type: ptrIntTid, Offset: 0},
			{Name: pkg.Intern("N"), Type: intTid, Offset: 8},
		},
	})
	ptrPairTid := addTy(hir.TypeDesc{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true, Elem: pairStructTid})
	sigTid := addTy(hir.TypeDesc{Kind: hir.TypeSignature, Size: 16, Align: 8, PtrBytes: 16, HasPointers: true})

	return spec, pkg, map[string]hir.TypeID{
		"int":         intTid,
		"int32":       int32Tid,
		"bool":        boolTid,
		"uintptr":     uptrTid,
		"unsafePtr":   rawPtrTid,
		"ptrInt":      ptrIntTid,
		"chanInt":     chanTid,
		"string":      strTid,
		"sliceInt":    sliceIntTid,
		"emptyStruct": emptyStructTid,
		"pairStruct":  pairStructTid,
		"ptrPair":     ptrPairTid,
		"sig":         sigTid,
	}
}

func TestCompressPreSplitDeadAllocsAndPureDCE(t *testing.T) {
	spec, pkg, tys := newTestCoroTypes(t)

	fn := mir.NewFunc("demo.deadAndForward", spec)
	mem := mir.ValueID(0)
	ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
	x := fn.Emit(0, mir.OpParam, tys["int"], 1, "x", 0, 1)

	// Dead unnamed temp alloca (stored, never loaded).
	deadSlot := fn.Emit(0, mir.OpAlloc, tys["int"], 0, ".tmp.dead", 0, 1, mem)
	mem = deadSlot
	c99 := fn.Emit(0, mir.OpConstInt, tys["int"], 99, "", 0, 1)
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, deadSlot, c99, mem)

	// Dead pure SSA chain (unused after computation).
	deadAdd := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 1, x, c99)
	_ = fn.Emit(0, mir.OpBitXor, tys["int"], 0, "", 0, 1, deadAdd, c99)

	// Single-store temp alloca holding a constant (forwarded -> rematerialized -> 0 slots!).
	constSlot := fn.Emit(0, mir.OpAlloc, tys["int"], 0, ".tmp.const", 0, 1, mem)
	mem = constSlot
	c42 := fn.Emit(0, mir.OpConstInt, tys["int"], 42, "", 0, 1)
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 1, constSlot, c42, mem)

	// Suspend site.
	recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
	mem = recv

	// Use forwarded constant temp after suspend.
	ldConst := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 3, constSlot, mem)
	res := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, recv, ldConst)
	fn.SetReturn(0, res, mem)

	sites := []mir.ValueID{recv}
	compFn, compSites := compressFuncBeforeCoroSplit(fn, pkg, sites, false)
	if len(compSites) != 1 {
		t.Fatalf("expected 1 suspend site after compression, got %d", len(compSites))
	}
	if err := mir.Verify(compFn); err != nil {
		t.Fatalf("mir.Verify(compFn) failed: %v\n%s", err, compFn.Format())
	}
	for i := range compFn.Values {
		op := compFn.Values[i].Op
		if op == mir.OpAlloc || op == mir.OpBitXor {
			t.Fatalf("expected dead alloc/pure temp eliminated, found v%d (%v) in:\n%s", i, op, compFn.Format())
		}
	}

	liveAcross := computeLiveAcrossSuspends(compFn, compSites)
	fl := buildNativeFrameLayout(compFn, pkg, compSites, liveAcross, false, false, 8)
	if err := verifyNativeFrameLayout(compFn, pkg, fl, 8, false); err != nil {
		t.Fatalf("verifyNativeFrameLayout failed: %v", err)
	}
	// Only the 24-byte header is needed (c42 is rematerialized, recv is post-suspend)!
	if fl.Size != 24 || len(fl.AllocField) != 0 || len(fl.SpillField) != 0 {
		t.Fatalf("expected minimal 24B header-only frame, got Size=%d Allocs=%d Spills=%d",
			fl.Size, len(fl.AllocField), len(fl.SpillField))
	}
}

func TestCompressDominatorPureCSEAndNegativeSuspendGuard(t *testing.T) {
	spec, pkg, tys := newTestCoroTypes(t)

	// Case 1: Dominator-scoped pure CSE merges duplicate pure expressions that both
	// already cross a suspend point (or occur in the same segment).
	fn := mir.NewFunc("demo.csePositive", spec)
	b1 := fn.NewBlock("after_branch")
	mem := mir.ValueID(0)
	ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
	a := fn.Emit(0, mir.OpParam, tys["int"], 1, "a", 0, 1)
	b := fn.Emit(0, mir.OpParam, tys["int"], 2, "b", 0, 1)

	e1 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 1, a, b)
	// Commutative duplicate (b + a) in entry block before suspend.
	e2 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 1, b, a)
	fn.SetJump(0, b1)

	recv := fn.Emit(b1, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
	mem = recv
	// Use both e1 and e2 after suspend; CSE collapses e2 -> e1 so only ONE value survives!
	sum1 := fn.Emit(b1, mir.OpAdd, tys["int"], 0, "", 0, 3, e1, e2)
	sum2 := fn.Emit(b1, mir.OpAdd, tys["int"], 0, "", 0, 3, sum1, recv)
	fn.SetReturn(b1, sum2, mem)

	compFn, compSites := compressFuncBeforeCoroSplit(fn, pkg, []mir.ValueID{recv}, false)
	if err := mir.Verify(compFn); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	liveAcross := computeLiveAcrossSuspends(compFn, compSites)
	fl := buildNativeFrameLayout(compFn, pkg, compSites, liveAcross, false, false, 8)
	if err := verifyNativeFrameLayout(compFn, pkg, fl, 8, false); err != nil {
		t.Fatalf("verifyNativeFrameLayout failed: %v", err)
	}
	if len(fl.SpillField) != 1 {
		t.Fatalf("expected CSE to collapse commutative a+b and b+a into 1 spill slot, got %d spills (Size=%d)",
			len(fl.SpillField), fl.Size)
	}

	// Case 2 (Negative control): Pure expression computed BEFORE suspend (dead before
	// suspend) and identically recomputed AFTER suspend from two distinct live params.
	// CSE MUST NOT reuse the pre-suspend expr if doing so would force spilling a NEW
	// value across the suspend that didn't already cross!
	fn2 := mir.NewFunc("demo.cseNegativeSuspendGuard", spec)
	mem2 := mir.ValueID(0)
	ch2 := fn2.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
	x := fn2.Emit(0, mir.OpParam, tys["int"], 1, "x", 0, 1)
	y := fn2.Emit(0, mir.OpParam, tys["int"], 2, "y", 0, 1)
	// Multiply x * y BEFORE suspend and send it on ch (ePre dies at the send!).
	ePre := fn2.Emit(0, mir.OpMul, tys["int"], 0, "", 0, 1, x, y)
	mem2 = fn2.Emit(0, mir.OpChanSend, 0, 8, "", 0, 2, ch2, ePre, mem2)
	// After suspend, we need x, y, AND x * y again.
	// Keeping x and y spilled and NOT forcing ePre to also spill keeps spills == 2 (not 3).
	ePost := fn2.Emit(0, mir.OpMul, tys["int"], 0, "", 0, 3, x, y)
	s1 := fn2.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, x, y)
	s2 := fn2.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, s1, ePost)
	fn2.SetReturn(0, s2, mem2)

	compFn2, compSites2 := compressFuncBeforeCoroSplit(fn2, pkg, []mir.ValueID{mem2}, false)
	if err := mir.Verify(compFn2); err != nil {
		t.Fatalf("mir.Verify(fn2) failed: %v", err)
	}
	live2 := computeLiveAcrossSuspends(compFn2, compSites2)
	fl2 := buildNativeFrameLayout(compFn2, pkg, compSites2, live2, false, false, 8)
	if err := verifyNativeFrameLayout(compFn2, pkg, fl2, 8, false); err != nil {
		t.Fatalf("verifyNativeFrameLayout(fn2) failed: %v", err)
	}
	if len(fl2.SpillField) > 2 {
		t.Fatalf("CSE extended pre-suspend expression across suspend: got %d spills, want <= 2", len(fl2.SpillField))
	}
}

func TestRematConstantsAddrChainsAndSharedScalarLeaf(t *testing.T) {
	spec, pkg, tys := newTestCoroTypes(t)

	fn := mir.NewFunc("demo.rematFull", spec)
	mem := mir.ValueID(0)
	ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
	id := fn.Emit(0, mir.OpParam, tys["int"], 1, "id", 0, 1)
	pairPtr := fn.Emit(0, mir.OpParam, tys["ptrPair"], 2, "pair", 0, 1)
	s := fn.Emit(0, mir.OpParam, tys["string"], 3, "s", 0, 1)

	// 0-leaf remat values: constants, global addr, nil-env closure.
	c8 := fn.Emit(0, mir.OpConstInt, tys["int"], 8, "", 0, 1)
	c16 := fn.Emit(0, mir.OpConstInt, tys["int"], 16, "", 0, 1)
	c255 := fn.Emit(0, mir.OpConstInt, tys["int"], 255, "", 0, 1)
	gAddr := fn.Emit(0, mir.OpGlobalAddr, tys["int"], 0, "demo.globalCounter", 0, 1)
	nilEnv := fn.Emit(0, mir.OpConstNil, tys["unsafePtr"], 0, "", 0, 1)
	nilClos := fn.Emit(0, mir.OpMakeClosure, tys["sig"], 0, "demo.helper", 0, 1, nilEnv)

	// Pointer-preserving address chain: OpFieldAddr + OpUnsafeAdd(const) + ptr->ptr OpConvert.
	fldAddr := fn.Emit(0, mir.OpFieldAddr, tys["pairStruct"], 1, "", 0, 1, pairPtr)
	offAddr := fn.Emit(0, mir.OpUnsafeAdd, tys["unsafePtr"], 0, "", 0, 1, fldAddr, c8)
	castAddr := fn.Emit(0, mir.OpConvert, tys["ptrInt"], 0, "", 0, 1, offAddr)

	// Two derived scalar expressions sharing one unspilled leaf `id`:
	// eA = id*8 + 16, eB = (id & 255) | 16 -> should spill ONLY `id` (1 slot instead of 2!).
	mul := fn.Emit(0, mir.OpMul, tys["int"], 0, "", 0, 1, id, c8)
	eA := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 1, mul, c16)
	band := fn.Emit(0, mir.OpBitAnd, tys["int"], 0, "", 0, 1, id, c255)
	eB := fn.Emit(0, mir.OpBitOr, tys["int"], 0, "", 0, 1, band, c16)

	// Header extract OpStringLen(s) where `s` itself is ALSO live across the same suspend!
	sLen := fn.Emit(0, mir.OpStringLen, tys["int"], 0, "", 0, 1, s)

	// Suspend site.
	recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
	mem = recv

	// Use all values after suspend!
	gVal := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 3, gAddr, mem)
	cVal := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 3, castAddr, mem)
	sLen2 := fn.Emit(0, mir.OpStringLen, tys["int"], 0, "", 0, 3, s) // keeps `s` live across recv!
	_ = nilClos
	mem = fn.Emit(0, mir.OpCall, 0, 0, "demo.sinkClosure", 0, 3, nilClos, mem)
	t1 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, eA, eB)
	t2 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, t1, sLen)
	t3 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, t2, sLen2)
	t4 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, t3, gVal)
	t5 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, t4, cVal)
	t6 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, t5, recv)
	fn.SetReturn(0, t6, mem)

	sites := []mir.ValueID{recv}
	liveAcross := computeLiveAcrossSuspends(fn, sites)
	fl := buildNativeFrameLayout(fn, pkg, sites, liveAcross, false, false, 8)
	if err := verifyNativeFrameLayout(fn, pkg, fl, 8, false); err != nil {
		t.Fatalf("verifyNativeFrameLayout failed: %v", err)
	}

	for name, vid := range map[string]mir.ValueID{
		"gAddr":    gAddr,
		"nilClos":  nilClos,
		"castAddr": castAddr,
		"eA":       eA,
		"eB":       eB,
		"sLen":     sLen,
	} {
		if !fl.Remat.remats(vid) {
			t.Errorf("expected %s (v%d) to be rematerialized", name, vid)
		}
		if _, spilled := fl.SpillField[vid]; spilled {
			t.Errorf("rematerialized %s (v%d) must not occupy a SpillField", name, vid)
		}
	}
	// Only pairPtr, s, and shared leaf id should be spilled (3 slots instead of 8!).
	for name, vid := range map[string]mir.ValueID{
		"pairPtr": pairPtr,
		"s":       s,
		"id":      id,
	} {
		if _, ok := fl.SpillField[vid]; !ok {
			t.Errorf("expected leaf %s (v%d) to be spilled in frame", name, vid)
		}
	}
	if len(fl.SpillField) != 3 {
		t.Fatalf("expected exactly 3 spilled leaves (pairPtr, s, id), got %d", len(fl.SpillField))
	}

	// Verify full stackless lowering + mir.Verify passes cleanly with recursive remat!
	nc, err := lowerSingleBodyNativeCoro(fn, pkg, sites,
		[]hir.TypeID{tys["chanInt"], tys["int"], tys["ptrPair"], tys["string"]},
		tys["int"], false, 8, false, mir.NoValue, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("lowerSingleBodyNativeCoro failed: %v", err)
	}
	for _, f := range []*mir.Func{nc.WrapperFunc, nc.BodyFunc, nc.ResumeFunc} {
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v\n%s", f.Name, err, f.Format())
		}
	}
}

func TestRematSoundnessNegativeControls(t *testing.T) {
	spec, pkg, tys := newTestCoroTypes(t)

	// Negative Control 1: Mutable OpLoad across suspend MUST NEVER be rematerialized!
	t.Run("MutableLoadNeverRemat", func(t *testing.T) {
		fn := mir.NewFunc("demo.negLoad", spec)
		mem := mir.ValueID(0)
		ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
		p := fn.Emit(0, mir.OpParam, tys["ptrInt"], 1, "p", 0, 1)
		before := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 1, p, mem)
		recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
		mem = recv
		after := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 3, p, mem)
		diff := fn.Emit(0, mir.OpSub, tys["int"], 0, "", 0, 3, after, before)
		fn.SetReturn(0, diff, mem)

		sites := []mir.ValueID{recv}
		live := computeLiveAcrossSuspends(fn, sites)
		fl := buildNativeFrameLayout(fn, pkg, sites, live, false, false, 8)
		if err := verifyNativeFrameLayout(fn, pkg, fl, 8, false); err != nil {
			t.Fatalf("verifyNativeFrameLayout failed: %v", err)
		}
		if fl.Remat.remats(before) {
			t.Fatalf("SOUNDNESS VIOLATION: OpLoad v%d was rematerialized across suspend!", before)
		}
		if _, ok := fl.SpillField[before]; !ok {
			t.Fatalf("expected OpLoad v%d to be spilled in frame so pre-suspend value is preserved", before)
		}
	})

	// Negative Control 2: GC lifetime guard — len(s) used after suspend 2 while s dies
	// BEFORE suspend 2 MUST NOT rematerialize len(s) from s (would extend s's GC lifetime!).
	t.Run("GCLifetimeNeverExtendedByRemat", func(t *testing.T) {
		fn := mir.NewFunc("demo.negGCLife", spec)
		mem := mir.ValueID(0)
		ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
		sl := fn.Emit(0, mir.OpParam, tys["sliceInt"], 1, "sl", 0, 1)
		capV := fn.Emit(0, mir.OpSliceCap, tys["int"], 0, "", 0, 1, sl)
		// Suspend 1: both sl and capV are live.
		r1 := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
		mem = r1
		// Last use of sl is BEFORE suspend 2!
		c0 := fn.Emit(0, mir.OpConstInt, tys["int"], 0, "", 0, 2)
		elemPtr := fn.Emit(0, mir.OpSliceElemAddr, tys["int"], 8, "", mir.FlagInBounds, 2, sl, c0)
		v0 := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 2, elemPtr, mem)
		// Suspend 2: sl is DEAD, only capV and v0 are live!
		r2 := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 3, ch, mem)
		mem = r2
		sum := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 4, capV, v0)
		sum2 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 4, sum, r1)
		sum3 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 4, sum2, r2)
		fn.SetReturn(0, sum3, mem)

		sites := []mir.ValueID{r1, r2}
		live := computeLiveAcrossSuspends(fn, sites)
		fl := buildNativeFrameLayout(fn, pkg, sites, live, false, false, 8)
		if err := verifyNativeFrameLayout(fn, pkg, fl, 8, false); err != nil {
			t.Fatalf("verifyNativeFrameLayout failed: %v", err)
		}
		if fl.Remat.remats(capV) {
			t.Fatalf("GC LIFETIME VIOLATION: cap(sl) was rematerialized from sl even though sl dies before suspend 2!")
		}
		if _, ok := fl.SpillField[capV]; !ok {
			t.Fatalf("expected capV to be spilled directly as scalar so sl can be collected at suspend 2")
		}
	})

	// Negative Control 3: uintptr -> *T OpConvert MUST NEVER be rematerialized across
	// suspend (hiding a live GC pointer inside a non-pointer uintptr slot!).
	t.Run("UintptrToPtrNeverRemat", func(t *testing.T) {
		fn := mir.NewFunc("demo.negUptrConv", spec)
		mem := mir.ValueID(0)
		ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
		u := fn.Emit(0, mir.OpParam, tys["uintptr"], 1, "u", 0, 1)
		p := fn.Emit(0, mir.OpConvert, tys["ptrInt"], 0, "", 0, 1, u)
		recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
		mem = recv
		v := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 3, p, mem)
		out := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, v, recv)
		fn.SetReturn(0, out, mem)

		sites := []mir.ValueID{recv}
		live := computeLiveAcrossSuspends(fn, sites)
		fl := buildNativeFrameLayout(fn, pkg, sites, live, false, false, 8)
		if err := verifyNativeFrameLayout(fn, pkg, fl, 8, false); err != nil {
			t.Fatalf("verifyNativeFrameLayout failed: %v", err)
		}
		if fl.Remat.remats(p) {
			t.Fatalf("GC SAFETY VIOLATION: uintptr->*int OpConvert v%d was rematerialized!", p)
		}
		fidx, ok := fl.SpillField[p]
		if !ok {
			t.Fatalf("expected converted *int pointer v%d to be spilled in frame", p)
		}
		if !fl.Fields[fidx].HasPointers || fl.Fields[fidx].Offset >= fl.PtrData {
			t.Fatalf("expected *int field to be GC-traced within [0, PtrData=%d), got off=%d HasPointers=%v",
				fl.PtrData, fl.Fields[fidx].Offset, fl.Fields[fidx].HasPointers)
		}
	})

	// Negative Control 4: FlagUintptrEscapes keepalive OpConvert(unsafe.Pointer, uintptr)
	// MUST NEVER be rematerialized from the uintptr param — otherwise after resume from
	// suspend, localSpill only holds an i64 (uintptr) while runtime.GC() runs!
	t.Run("UintptrEscapesKeepAliveNeverRemat", func(t *testing.T) {
		pkg.Funcs = append(pkg.Funcs, hir.FuncSummary{
			Sym:   pkg.Intern("demo.consumeUintptrEscapes"),
			Flags: hir.FlagUintptrEscapes,
		})
		fn := mir.NewFunc("demo.consumeUintptrEscapes", spec)
		mem := mir.ValueID(0)
		ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "gate", 0, 1)
		pv := fn.Emit(0, mir.OpParam, tys["uintptr"], 1, "ptr", 0, 1)
		// Matches mir/builder.go FlagUintptrEscapes prologue: kp = OpConvert(unsafe.Pointer, pv).
		kp := fn.Emit(0, mir.OpConvert, tys["unsafePtr"], 0, "", 0, 1, pv)
		recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
		mem = recv
		// Simulated runtime.GC() + deref after resume + keepalive(kp) at exit.
		mem = fn.Emit(0, mir.OpCall, 0, 0, "runtime.GC", 0, 3, mem)
		pObj := fn.Emit(0, mir.OpConvert, tys["ptrInt"], 0, "", 0, 4, pv)
		val := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 4, pObj, mem)
		mem = fn.Emit(0, mir.OpIntrinsic, 0, 5, "llgo.internal_keepalive", 0, 5, kp, mem)
		out := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 5, val, recv)
		fn.SetReturn(0, out, mem)

		sites := []mir.ValueID{recv}
		live := computeLiveAcrossSuspends(fn, sites)
		fl := buildNativeFrameLayout(fn, pkg, sites, live, false, false, 8)
		if err := verifyNativeFrameLayout(fn, pkg, fl, 8, true); err != nil {
			t.Fatalf("verifyNativeFrameLayout failed: %v", err)
		}
		if fl.Remat.remats(kp) {
			t.Fatalf("GC SAFETY VIOLATION: FlagUintptrEscapes keepalive kp (unsafe.Pointer) v%d was rematerialized from uintptr!", kp)
		}
		fidx, ok := fl.SpillField[kp]
		if !ok {
			t.Fatalf("expected FlagUintptrEscapes keepalive kp v%d to be spilled as unsafe.Pointer in frame", kp)
		}
		if !fl.Fields[fidx].HasPointers || fl.Fields[fidx].Offset >= fl.PtrData {
			t.Fatalf("expected kp field to be GC-traced in [0, PtrData=%d), got off=%d HasPointers=%v",
				fl.PtrData, fl.Fields[fidx].Offset, fl.Fields[fidx].HasPointers)
		}
		// Verify verifyNativeFrameLayout rejects synthetic remat of kp from uintptr!
		bad := *fl
		badRemat := *fl.Remat
		badRemat.isRemat = append([]bool(nil), fl.Remat.isRemat...)
		badRemat.leaves = append([][]mir.ValueID(nil), fl.Remat.leaves...)
		badRemat.isRemat[kp] = true
		badRemat.leaves[kp] = []mir.ValueID{pv}
		bad.Remat = &badRemat
		if err := verifyNativeFrameLayout(fn, pkg, &bad, 8, true); err == nil {
			t.Fatalf("expected verifyNativeFrameLayout to reject remat of unsafe.Pointer from uintptr under FlagUintptrEscapes")
		}
	})

	// Negative Control 5: Address-producing ops pointing to zero-sized struct{} MUST
	// remain pointers (never turned into OpConstNil(struct{})!).
	t.Run("ZeroSizedStructAddrNotTurnedIntoValue", func(t *testing.T) {
		fn := mir.NewFunc("demo.negZeroStructAddr", spec)
		mem := mir.ValueID(0)
		ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
		ga := fn.Emit(0, mir.OpGlobalAddr, tys["emptyStruct"], 0, "demo.emptyGlobal", 0, 1)
		recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
		mem = recv
		_ = fn.Emit(0, mir.OpLoad, tys["emptyStruct"], 0, "", 0, 3, ga, mem)
		fn.SetReturn(0, recv, mem)

		nc, err := lowerSingleBodyNativeCoro(fn, pkg, []mir.ValueID{recv},
			[]hir.TypeID{tys["chanInt"]}, tys["int"], false, 8, false, mir.NoValue, nil, nil, nil, nil)
		if err != nil {
			t.Fatalf("lowerSingleBodyNativeCoro failed: %v", err)
		}
		// Verify every OpLoad in BodyFunc still receives an OpGlobalAddr (pointer), NOT OpConstNil(struct{})!
		for i := range nc.BodyFunc.Values {
			v := &nc.BodyFunc.Values[i]
			if v.Op == mir.OpLoad && v.Type == tys["emptyStruct"] {
				args := nc.BodyFunc.ValueArgs(mir.ValueID(i))
				if len(args) < 1 || nc.BodyFunc.Values[args[0]].Op != mir.OpGlobalAddr {
					t.Fatalf("OpLoad(struct{}) received non-GlobalAddr operand %v:\n%s",
						nc.BodyFunc.Values[args[0]].Op, nc.BodyFunc.Format())
				}
			}
		}
	})
}

func TestVerifyNativeFrameLayoutInvariantsAndNegativeReject(t *testing.T) {
	spec, pkg, tys := newTestCoroTypes(t)

	// Valid frame with a slice (24B, ptr only at word 0 -> trailing 16B excluded from PtrData!)
	// and a scalar int.
	fn := mir.NewFunc("demo.tightPtrData", spec)
	mem := mir.ValueID(0)
	ch := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 1)
	sl := fn.Emit(0, mir.OpParam, tys["sliceInt"], 1, "sl", 0, 1)
	n := fn.Emit(0, mir.OpParam, tys["int"], 2, "n", 0, 1)
	recv := fn.Emit(0, mir.OpChanRecv, tys["int"], 8, "", 0, 2, ch, mem)
	mem = recv
	c0 := fn.Emit(0, mir.OpConstInt, tys["int"], 0, "", 0, 3)
	ep := fn.Emit(0, mir.OpSliceElemAddr, tys["int"], 8, "", mir.FlagInBounds, 3, sl, c0)
	v0 := fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 3, ep, mem)
	s1 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, v0, n)
	s2 := fn.Emit(0, mir.OpAdd, tys["int"], 0, "", 0, 3, s1, recv)
	fn.SetReturn(0, s2, mem)

	sites := []mir.ValueID{recv}
	live := computeLiveAcrossSuspends(fn, sites)
	fl := buildNativeFrameLayout(fn, pkg, sites, live, false, false, 8)
	if err := verifyNativeFrameLayout(fn, pkg, fl, 8, false); err != nil {
		t.Fatalf("valid frame failed verification: %v", err)
	}
	// Header is 24B (ptr at +0); slice starts at +24 (ptr at +24, len at +32, cap at +40);
	// scalar n starts at +48 -> total Size = 56B, tight PtrData = 32B (NOT 48B!).
	if fl.Size != 56 || fl.PtrData != 32 {
		t.Fatalf("expected Size=56 tight PtrData=32, got Size=%d PtrData=%d (bm=%#x)",
			fl.Size, fl.PtrData, fl.PtrBitmap)
	}
	// Bit 0 (child @ +0) and bit 3 (sl.ptr @ +24) set -> 0b1001 = 0x9.
	if len(fl.PtrBitmap) != 1 || fl.PtrBitmap[0] != 0x9 {
		t.Fatalf("expected exact PtrBitmap [0x9], got %#x", fl.PtrBitmap)
	}

	// Negative rejection 1: Corrupted PtrData.
	bad1 := *fl
	bad1.PtrData = 48
	if err := verifyNativeFrameLayout(fn, pkg, &bad1, 8, false); err == nil {
		t.Fatalf("expected verifyNativeFrameLayout to reject mismatched PtrData")
	}

	// Negative rejection 2: Corrupted PtrBitmap.
	bad2 := *fl
	bad2.PtrBitmap = []uint64{0x1}
	if err := verifyNativeFrameLayout(fn, pkg, &bad2, 8, false); err == nil {
		t.Fatalf("expected verifyNativeFrameLayout to reject missing PtrBitmap bit")
	}

	// Negative rejection 3: Unsound remat of OpLoad.
	bad3 := *fl
	badRemat := *fl.Remat
	badRemat.isRemat = append([]bool(nil), fl.Remat.isRemat...)
	badRemat.isRemat[v0] = true
	bad3.Remat = &badRemat
	if err := verifyNativeFrameLayout(fn, pkg, &bad3, 8, false); err == nil {
		t.Fatalf("expected verifyNativeFrameLayout to reject remat of OpLoad")
	}
}

func TestCoroFrameDbgVarsMappingDirectAndPromoted(t *testing.T) {
	spec, pkg, tys := newTestCoroTypes(t)

	buildLoopFn := func() *mir.Func {
		fn := mir.NewFunc("demo.loopWork", spec)
		hdr := fn.NewBlock("loop.hdr")
		body := fn.NewBlock("loop.body")
		exit := fn.NewBlock("loop.exit")

		mem := mir.ValueID(0)
		chParam := fn.Emit(0, mir.OpParam, tys["chanInt"], 0, "ch", 0, 10)
		alphaParam := fn.Emit(0, mir.OpParam, tys["int"], 1, "alpha", 0, 10)

		chSlot := fn.Emit(0, mir.OpAlloc, tys["chanInt"], 0, "ch", 0, 10, mem)
		mem = chSlot
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 10, chSlot, chParam, mem)

		alphaSlot := fn.Emit(0, mir.OpAlloc, tys["int"], 0, "alpha", 0, 10, mem)
		mem = alphaSlot
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 10, alphaSlot, alphaParam, mem)

		accSlot := fn.Emit(0, mir.OpAlloc, tys["int"], 0, "acc", 0, 11, mem)
		mem = accSlot
		c0 := fn.Emit(0, mir.OpConstInt, tys["int"], 0, "", 0, 11)
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 11, accSlot, c0, mem)

		// 1) Heap-promoted local (as emitted by EscapeAnalysis before coro lowering).
		escSlot := fn.Emit(0, mir.OpHeapAlloc, tys["int"], 8, "escaped", mir.FlagEscapes, 12, mem)
		mem = escSlot
		c7 := fn.Emit(0, mir.OpConstInt, tys["int"], 7, "", 0, 12)
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 12, escSlot, c7, mem)

		// 2) Address-taken stack OpAlloc whose address crosses suspend -> promoted to Per-G dstack!
		dsSlot := fn.Emit(0, mir.OpAlloc, tys["int"], 0, "dstackVar", 0, 13, mem)
		mem = dsSlot
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 13, dsSlot, c7, mem)
		dsPtrSlot := fn.Emit(0, mir.OpAlloc, tys["ptrInt"], 0, ".ds.ptr", 0, 13, mem)
		mem = dsPtrSlot
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 13, dsPtrSlot, dsSlot, mem)

		// Short-lived local that does NOT cross suspend -> not in frame.
		tmpSlot := fn.Emit(0, mir.OpAlloc, tys["int"], 0, "shortTmp", 0, 14, mem)
		mem = tmpSlot
		mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 14, tmpSlot, c7, mem)
		_ = fn.Emit(0, mir.OpLoad, tys["int"], 0, "", 0, 14, tmpSlot, mem)

		fn.SetJump(0, hdr)

		hdrMem := fn.Emit(hdr, mir.OpPhi, 0, 0, "mem", mir.FlagIsMem, 15, mem, mir.NoValue)
		accLd := fn.Emit(hdr, mir.OpLoad, tys["int"], 0, "", 0, 15, accSlot, hdrMem)
		alphaLd := fn.Emit(hdr, mir.OpLoad, tys["int"], 0, "", 0, 15, alphaSlot, hdrMem)
		cond := fn.Emit(hdr, mir.OpCmpLt, tys["bool"], 0, "", 0, 15, accLd, alphaLd)
		fn.SetBranch(hdr, cond, body, exit)

		chLd := fn.Emit(body, mir.OpLoad, tys["chanInt"], 0, "", 0, 16, chSlot, hdrMem)
		recv := fn.Emit(body, mir.OpChanRecv, tys["int"], 8, "", 0, 16, chLd, hdrMem)
		bMem := recv
		accCur := fn.Emit(body, mir.OpLoad, tys["int"], 0, "", 0, 17, accSlot, bMem)
		escCur := fn.Emit(body, mir.OpLoad, tys["int"], 0, "", 0, 17, escSlot, bMem)
		dsPtrLd := fn.Emit(body, mir.OpLoad, tys["ptrInt"], 0, "", 0, 17, dsPtrSlot, bMem)
		dsCur := fn.Emit(body, mir.OpLoad, tys["int"], 0, "", 0, 17, dsPtrLd, bMem)
		s1 := fn.Emit(body, mir.OpAdd, tys["int"], 0, "", 0, 17, accCur, recv)
		s2 := fn.Emit(body, mir.OpAdd, tys["int"], 0, "", 0, 17, s1, escCur)
		s3 := fn.Emit(body, mir.OpAdd, tys["int"], 0, "", 0, 17, s2, dsCur)
		bMem = fn.Emit(body, mir.OpStore, 0, 0, "", 0, 17, accSlot, s3, bMem)
		fn.SetJump(body, hdr)

		// Patch backedge memory Phi arg.
		phiArgs := fn.ValueArgs(hdrMem)
		phiArgs[1] = bMem

		retV := fn.Emit(exit, mir.OpLoad, tys["int"], 0, "", 0, 20, accSlot, hdrMem)
		fn.SetReturn(exit, retV, hdrMem)
		return fn
	}

	pTypes := map[string][]hir.TypeID{"demo.loopWork": {tys["chanInt"], tys["int"]}}
	rTypes := map[string]hir.TypeID{"demo.loopWork": tys["int"]}

	// 1. DebugInfo == false -> strictly ZERO FrameDbgVars on all synthesized functions.
	resNoDbg, err := LowerNativeStacklessUnit(
		[]*mir.Func{buildLoopFn()}, pkg, pTypes, rTypes, nil,
		&ExternalMaySuspend{
			WholeProgram: true,
			DebugInfo:    false,
			Funcs:        map[string]bool{"demo.loopWork": true},
		}, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit(DebugInfo=false) failed: %v", err)
	}
	for _, f := range resNoDbg.Funcs {
		if len(f.FrameDbgVars) != 0 {
			t.Fatalf("DebugInfo=false produced %d FrameDbgVars on %s", len(f.FrameDbgVars), f.Name)
		}
	}

	// 2. DebugInfo == true -> exact FrameDbgVars on F$resume, F$rescoro, and promoted slots on F$coro.
	resDbg, err := LowerNativeStacklessUnit(
		[]*mir.Func{buildLoopFn()}, pkg, pTypes, rTypes, nil,
		&ExternalMaySuspend{
			WholeProgram: true,
			DebugInfo:    true,
			Funcs:        map[string]bool{"demo.loopWork": true},
		}, 8, "",
	)
	if err != nil {
		t.Fatalf("LowerNativeStacklessUnit(DebugInfo=true) failed: %v", err)
	}
	if len(resDbg.Coros) != 1 {
		t.Fatalf("expected 1 lowered coro, got %d", len(resDbg.Coros))
	}
	nc := resDbg.Coros[0]
	if nc.ResumeFunc == nil || nc.ResumeBodyFunc == nil || nc.BodyFunc == nil {
		t.Fatalf("expected loop coro to produce BodyFunc, ResumeBodyFunc ($rescoro), and ResumeFunc ($resume)")
	}
	frameTd := &pkg.Types[nc.FrameStructID]
	fieldOffByName := make(map[string]int64, len(frameTd.Fields))
	for _, f := range frameTd.Fields {
		fieldOffByName[pkg.Str(f.Name)] = f.Offset
	}

	checkAllVars := func(fn *mir.Func, wantParam uint32) {
		t.Helper()
		byName := make(map[string]mir.FrameDbgVar)
		for _, dv := range fn.FrameDbgVars {
			if dv.FrameParam != wantParam {
				t.Errorf("%s var %q FrameParam=%d, want %d", fn.Name, dv.Name, dv.FrameParam, wantParam)
			}
			byName[dv.Name] = dv
		}
		for _, want := range []struct {
			name       string
			argIdx     uint16
			isIndirect bool
			wantIndOff bool
		}{
			{"ch", 1, false, false},
			{"alpha", 2, false, false},
			{"acc", 0, false, false},
			{"escaped", 0, true, false},
			{"dstackVar", 0, true, true},
		} {
			dv, ok := byName[want.name]
			if !ok {
				t.Fatalf("%s missing FrameDbgVar %q (got %+v)", fn.Name, want.name, fn.FrameDbgVars)
			}
			if dv.ArgIndex != want.argIdx {
				t.Errorf("%s var %q ArgIndex=%d, want %d", fn.Name, want.name, dv.ArgIndex, want.argIdx)
			}
			if dv.IsIndirect != want.isIndirect {
				t.Errorf("%s var %q IsIndirect=%v, want %v", fn.Name, want.name, dv.IsIndirect, want.isIndirect)
			}
			if want.wantIndOff && dv.IndirectOffset <= 0 {
				t.Errorf("%s var %q IndirectOffset=%d, want > 0 for dstack slot", fn.Name, want.name, dv.IndirectOffset)
			}
			if dv.FrameOffset < 24 || dv.FrameOffset >= frameTd.Size {
				t.Errorf("%s var %q FrameOffset=%d out of frame payload [24, %d)", fn.Name, want.name, dv.FrameOffset, frameTd.Size)
			}
			if !want.isIndirect {
				if wantOff, ok := fieldOffByName[want.name]; !ok || dv.FrameOffset != wantOff {
					t.Errorf("%s var %q FrameOffset=%d != FrameStruct field offset %d (ok=%v)", fn.Name, want.name, dv.FrameOffset, wantOff, ok)
				}
			}
		}
		if _, found := byName["shortTmp"]; found {
			t.Errorf("%s should not include non-crossing local shortTmp in FrameDbgVars", fn.Name)
		}
	}

	checkAllVars(nc.ResumeFunc, 0)
	checkAllVars(nc.ResumeBodyFunc, 1)

	// BodyFunc ($coro) should carry ONLY promoted frame slots (escaped + dstackVar), not duplicate unpromoted OpAllocs.
	if len(nc.BodyFunc.FrameDbgVars) != 2 {
		t.Fatalf("expected 2 promoted FrameDbgVars on BodyFunc, got: %+v", nc.BodyFunc.FrameDbgVars)
	}
	for _, dv := range nc.BodyFunc.FrameDbgVars {
		if (dv.Name != "escaped" && dv.Name != "dstackVar") || !dv.IsIndirect || dv.FrameParam != 1 {
			t.Fatalf("unexpected BodyFunc FrameDbgVar: %+v", dv)
		}
	}
}
