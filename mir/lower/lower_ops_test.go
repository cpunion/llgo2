package lower

import (
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func hasOp(fn *mir.Func, op mir.Op) bool {
	for i := range fn.Values {
		if fn.Values[i].Op == op {
			return true
		}
	}
	return false
}

func hasCallSym(fn *mir.Func, sym string) bool {
	for i := range fn.Values {
		v := &fn.Values[i]
		if (v.Op == mir.OpCall || v.Op == mir.OpIntrinsic) && v.AuxSym == sym {
			return true
		}
	}
	return false
}

func TestLowerOps_ContainersAndVerify(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	var strs []string
	intern := func(s string) hir.StrID {
		id := hir.StrID(len(strs))
		strs = append(strs, s)
		return id
	}
	intern("")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                             // 0
		{Kind: hir.TypeVoid},                                // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},             // 2
		{Kind: hir.TypeInt, Size: 8, Align: 8},              // 3
		{Kind: hir.TypeInt64, Size: 8, Align: 8},            // 4
		{Kind: hir.TypeUint8, Size: 1, Align: 1},            // 5
		{Kind: hir.TypeString, Size: 16, Align: 8},          // 6
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},        // 7
		{Kind: hir.TypeSlice, Elem: 4, Size: 24, Align: 8},  // 8: []int64
		{Kind: hir.TypeSlice, Elem: 5, Size: 24, Align: 8},  // 9: []byte
		{Kind: hir.TypeMap, Key: 6, Elem: 4, Size: 8, Align: 8}, // 10: map[string]int64
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 4}, {Type: 2}}}, // 11: (int64, bool)
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 6}, {Type: 4}, {Type: 2}}}, // 12: (string, int64, bool)
		{Kind: hir.TypeChan, Elem: 4, Len: 3, Size: 8, Align: 8}, // 13: chan int64
		{Kind: hir.TypeArray, Elem: 5, Len: 16, Size: 16, Align: 1}, // 14: [16]byte
	}

	fn := mir.NewFunc("pkg.testContainers", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)

	// Dynamic FlagStackSlice + FlagStackAppend + OpSliceSub + OpClear (<=128B fast path).
	nParam := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 1)
	s0 := fn.Emit(b0, mir.OpSliceMake, 8, 8, "", mir.FlagStackSlice, 2, nParam, nParam, m)
	m = s0
	c42 := fn.Emit(b0, mir.OpConstInt, 4, 42, "", 0, 3)
	s1 := fn.Emit(b0, mir.OpSliceAppend, 8, 8, "", mir.FlagStackAppend, 4, s0, c42, m)
	m = s1
	lo := fn.Emit(b0, mir.OpConstInt, 3, 0, "", 0, 5)
	hi := fn.Emit(b0, mir.OpStringLen, 3, 0, "", 0, 6, s1)
	sub := fn.Emit(b0, mir.OpSliceSub, 8, 8, "", 0, 7, s1, lo, hi)
	clr := fn.Emit(b0, mir.OpClear, 1, 8, "", 0, 8, sub, m)
	m = clr

	// FlagStackMap + OpMapSet + OpMapGet (comma-ok) + OpMapLen + OpMapIterInit/Next.
	mp := fn.Emit(b0, mir.OpMapMake, 10, 8, "", mir.FlagStackMap, 9, m)
	m = mp
	kStr := fn.Emit(b0, mir.OpConstString, 6, 0, "hello", 0, 10)
	m = fn.Emit(b0, mir.OpMapSet, 1, 8, "", 0, 11, mp, kStr, c42, m)
	mg := fn.Emit(b0, mir.OpMapGet, 11, 1, "", 0, 12, mp, kStr, m)
	m = mg
	ml := fn.Emit(b0, mir.OpMapLen, 3, 0, "", 0, 13, mp, m)
	m = ml
	it := fn.Emit(b0, mir.OpMapIterInit, 7, 0, "", 0, 14, mp, m)
	m = it
	mn := fn.Emit(b0, mir.OpMapIterNext, 12, 0, "", 0, 15, it, m)
	m = mn
	_ = mn

	// OpChanMake + OpChanSend + OpChanSelect (1 send + 1 recv).
	ch := fn.Emit(b0, mir.OpChanMake, 13, 8, "", 0, 16, lo, m)
	m = ch
	m = fn.Emit(b0, mir.OpChanSend, 1, 8, "", 0, 17, ch, c42, m)
	selV := fn.Emit(b0, mir.OpAlloc, 4, 0, ".sel_v", 0, 18, m)
	m = selV
	selOk := fn.Emit(b0, mir.OpAlloc, 2, 0, ".sel_ok", 0, 19, m)
	m = selOk
	nilP := fn.Emit(b0, mir.OpConstNil, 7, 0, "", 0, 20)
	selRes := fn.Emit(b0, mir.OpChanSelect, 4, 1, "", 0, 21, ch, c42, nilP, ch, selV, selOk, m)
	m = selRes

	// OpUnsafeSlice + array OpSliceSub + OpCopy.
	arrSlot := fn.Emit(b0, mir.OpAlloc, 14, 0, "arr", 0, 22, m)
	m = arrSlot
	arrLen := fn.Emit(b0, mir.OpConstInt, 3, 16, "", 0, 23)
	arrSl := fn.Emit(b0, mir.OpSliceSub, 9, 16, "", 0, 24, arrSlot, lo, arrLen)
	uSl := fn.Emit(b0, mir.OpUnsafeSlice, 9, 1, "", 0, 25, arrSlot, arrLen, m)
	m = uSl
	cpN := fn.Emit(b0, mir.OpCopy, 3, 1, "", 0, 26, arrSl, uSl, m)
	m = cpN
	_ = ml
	_ = cpN
	fn.SetReturn(b0, selRes, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Strings: strs,
		Decls: []backend.FuncDecl{{
			Sym:         "pkg.testContainers",
			ParamTypes:  []hir.TypeID{3},
			ResultTypes: []hir.TypeID{4},
		}},
		Funcs: []*mir.Func{fn},
	}

	lowered := LowerOps(LowerRTTI(unit, Options{OptLevel: backend.OptO2}), OpsOptions{OptLevel: backend.OptO2})
	if !lowered.OpsLowered {
		t.Fatalf("expected OpsLowered=true")
	}
	// Verify idempotency.
	if LowerOps(lowered, OpsOptions{OptLevel: backend.OptO2}) != lowered {
		t.Fatalf("expected LowerOps to be idempotent")
	}
	var outFn *mir.Func
	for _, f := range lowered.Funcs {
		if f.Name == "pkg.testContainers" {
			outFn = f
		}
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed:\n%v\n%s", f.Name, err, f.Format())
		}
	}
	if outFn == nil {
		t.Fatalf("missing pkg.testContainers")
	}
	// Ensure zero high-level container ops remain.
	for _, op := range []mir.Op{
		mir.OpSliceMake, mir.OpSliceAppend, mir.OpSliceSub, mir.OpClear,
		mir.OpMapMake, mir.OpMapSet, mir.OpMapGet, mir.OpMapLen, mir.OpMapIterInit, mir.OpMapIterNext,
		mir.OpChanMake, mir.OpChanSend, mir.OpChanSelect, mir.OpCopy, mir.OpUnsafeSlice,
	} {
		if hasOp(outFn, op) {
			t.Fatalf("expected %s to be lowered away", op)
		}
	}
	// Ensure key fast paths were emitted.
	for _, sym := range []string{
		"runtime.makemap_stack",
		"runtime.mapassign_faststr",
		"runtime.mapaccess2_faststr",
		"runtime.llgo2MapIterInitInPlace",
		"__llgo2_selectgo",
		"llgo2.store_zero128",
		"llgo2.memmove",
	} {
		if !hasCallSym(outFn, sym) {
			t.Fatalf("expected fast-path call/intrinsic %q in lowered MIR", sym)
		}
	}
	// Ensure pre-lowering HasUnsafeOp was preserved on decl for Go TBAA gating.
	var foundDecl *backend.FuncDecl
	for i := range lowered.Decls {
		if lowered.Decls[i].Sym == "pkg.testContainers" {
			foundDecl = &lowered.Decls[i]
			break
		}
	}
	if foundDecl == nil || !foundDecl.HasUnsafeOp {
		t.Fatalf("expected HasUnsafeOp=true preserved from OpUnsafeSlice")
	}
}

func TestLowerOps_InterfacesCmpsConvertsAndVerify(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	var strs []string
	intern := func(s string) hir.StrID {
		id := hir.StrID(len(strs))
		strs = append(strs, s)
		return id
	}
	intern("")
	mRead := intern("Read")
	namedMyT := intern("pkg\x1fpkg.MyT")

	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                           // 0
		{Kind: hir.TypeVoid},                                              // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                           // 2
		{Kind: hir.TypeInt, Size: 8, Align: 8},                            // 3
		{Kind: hir.TypeUint8, Size: 1, Align: 1},                          // 4
		{Kind: hir.TypeString, Size: 16, Align: 8},                        // 5
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                      // 6
		{Kind: hir.TypeInterface, Size: 16, Align: 8},                     // 7: any
		{Kind: hir.TypeSignature, Fields: []hir.FieldDesc{{Type: 3, Offset: 1}}}, // 8: func() int
		{Kind: hir.TypeInterface, Size: 16, Align: 8, Fields: []hir.FieldDesc{{Name: mRead, Type: 8}}}, // 9: interface{ Read() int }
		{Kind: hir.TypeStruct, Name: namedMyT, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Name: intern("A"), Type: 3, Offset: 0},
			{Name: intern("B"), Type: 5, Offset: 8},
		}}, // 10: pkg.MyT
		{Kind: hir.TypeSlice, Elem: 4, Size: 24, Align: 8},                // 11: []byte
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 9}, {Type: 2}}}, // 12: (Reader, bool)
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 10}, {Type: 2}}}, // 13: (MyT, bool)
		{Kind: hir.TypeComplex128, Size: 16, Align: 8},                    // 14: complex128
		{Kind: hir.TypeComplex64, Size: 8, Align: 4},                      // 15: complex64
		{Kind: hir.TypeArray, Elem: 4, Len: 4, Size: 4, Align: 1},         // 16: [4]byte
		{Kind: hir.TypePointer, Elem: 16, Size: 8, Align: 8},              // 17: *[4]byte
	}

	fn := mir.NewFunc("pkg.testIfaceCmp", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)

	// Box constant string -> any, box small int -> any, i2e, OpIfaceInvoke with WPD key,
	// OpTypeAssert interface (2-entry PIC) + concrete canonical named exact-ptr.
	sLit := fn.Emit(b0, mir.OpConstString, 5, 0, "hello", 0, 1)
	anyStr := fn.Emit(b0, mir.OpMakeInterface, 7, 0, "", 0, 2, sLit)
	iParam := fn.Emit(b0, mir.OpParam, 3, 0, "", 0, 3)
	anyInt := fn.Emit(b0, mir.OpMakeInterface, 7, 1, "", 0, 4, iParam)

	// Interface equality (-O2 direct-ptr inline fast path).
	ieq := fn.Emit(b0, mir.OpCmpEq, 2, 0, "", 0, 5, anyStr, anyInt)
	_ = ieq

	// Interface type assertion with 2-entry PIC.
	taIface := fn.Emit(b0, mir.OpTypeAssert, 12, -1, "ok|iface:Read", 0, 6, anyStr, m)
	m = taIface
	rdr := fn.Emit(b0, mir.OpExtractTuple, 9, 0, "", 0, 7, taIface)
	invRes := fn.Emit(b0, mir.OpIfaceInvoke, 3, 0, "", 0, 8, rdr, m)
	m = invRes

	// Concrete canonical named type assertion.
	taConc := fn.Emit(b0, mir.OpTypeAssert, 13, 12345, "ok", 0, 9, anyStr, m)
	m = taConc
	_ = taConc

	// Conversions: zero-copy []byte(s), dynamic stack []byte(s), slice->[4]byte, slice->*[4]byte, complex128->complex64.
	zcB := fn.Emit(b0, mir.OpConvert, 11, 0, "", mir.FlagZeroCopyBytes, 10, sLit)
	sParam := fn.Emit(b0, mir.OpParam, 5, 1, "", 0, 11)
	stkB := fn.Emit(b0, mir.OpConvert, 11, 0, "", mir.FlagStackSlice, 12, sParam)
	arr4 := fn.Emit(b0, mir.OpConvert, 16, 0, "", 0, 13, zcB)
	arr4p := fn.Emit(b0, mir.OpConvert, 17, 0, "", 0, 14, stkB)
	_ = arr4
	_ = arr4p
	c128 := fn.Emit(b0, mir.OpConstComplex, 14, 0, "1.0,2.0", 0, 15)
	c64 := fn.Emit(b0, mir.OpConvert, 15, 0, "", 0, 16, c128)
	_ = c64
	fn.SetReturn(b0, invRes, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Strings: strs,
		VTables: []backend.VTableDecl{
			{Sym: "vt.str", ConcreteType: 5, TypeHash: 1},
			{Sym: "vt.int", ConcreteType: 3, TypeHash: 2},
		},
		Decls: []backend.FuncDecl{{
			Sym:         "pkg.testIfaceCmp",
			ParamTypes:  []hir.TypeID{3, 5},
			ResultTypes: []hir.TypeID{3},
		}},
		Funcs: []*mir.Func{fn},
	}

	lowered := LowerOps(
		LowerRTTI(unit, Options{OptLevel: backend.OptO2}),
		OpsOptions{OptLevel: backend.OptO2, EmitBitcode: true},
	)
	var outFn *mir.Func
	for _, f := range lowered.Funcs {
		if f.Name == "pkg.testIfaceCmp" {
			outFn = f
		}
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed:\n%v\n%s", f.Name, err, f.Format())
		}
	}
	if outFn == nil {
		t.Fatalf("missing pkg.testIfaceCmp")
	}
	for _, op := range []mir.Op{mir.OpMakeInterface, mir.OpIfaceInvoke, mir.OpTypeAssert} {
		if hasOp(outFn, op) {
			t.Fatalf("expected %s to be lowered away", op)
		}
	}
	if !hasOp(outFn, mir.OpCallIndirect) {
		t.Fatalf("expected OpCallIndirect emitted for OpIfaceInvoke")
	}
	foundWPDKey := false
	for i := range outFn.Values {
		if outFn.Values[i].Op == mir.OpCallIndirect && outFn.Values[i].AuxSym != "" {
			foundWPDKey = true
			break
		}
	}
	if !foundWPDKey {
		t.Fatalf("expected WPD key on OpCallIndirect when EmitBitcode=true")
	}
	if !hasCallSym(outFn, "llgo2.atomic_load_ptr_acq") {
		t.Fatalf("expected lock-free 2-entry PIC atomic acquire load for interface type assertion")
	}
	if !hasCallSym(outFn, "__llgo2_iface_assert_cached") {
		t.Fatalf("expected cached PIC slow-path call for interface type assertion")
	}
}

func TestLowerOpsWasm32WideGoPhysicalTypeGC(t *testing.T) {
	spec, err := target.Resolve("wasip1", "wasm", "")
	if err != nil {
		t.Fatal(err)
	}
	if spec.PointerSize != 4 || spec.GoWordSize != 8 {
		t.Fatalf("unexpected wasi target layout: ptr=%d word=%d", spec.PointerSize, spec.GoWordSize)
	}
	// Struct { A any (8B phys: ptr@0, ptr@4), B any (8B phys: ptr@8, ptr@12), C int32 (4B@16), D *int32 (4B@20) }
	// Logical 64-bit TypeGC would say PtrData=44, Bitmap=0x...; physical 4-byte ptr layout is PtrData=24, Bitmap=0x2F (bits 0,1,2,3,5).
	types := []hir.TypeDesc{
		{Kind: hir.TypeVoid},                               // 0
		{Kind: hir.TypeInterface, Size: 16, Align: 8},      // 1: any
		{Kind: hir.TypeInt32, Size: 4, Align: 4},           // 2: int32
		{Kind: hir.TypePointer, Elem: 2, Size: 8, Align: 8}, // 3: *int32
		{
			Kind: hir.TypeStruct, Size: 48, Align: 8,
			Fields: []hir.FieldDesc{
				{Type: 1, Offset: 0},
				{Type: 1, Offset: 16},
				{Type: 2, Offset: 32},
				{Type: 3, Offset: 40},
			},
		}, // 4: struct
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 5: unsafe.Pointer
	}
	// Intentionally populate logical 64-bit TypeGC (as unit_build.go does before physical lowering).
	typeGC := []backend.TypeGCInfo{
		{},
		{PtrData: 8, Bitmap: 2},
		{},
		{PtrData: 4, Bitmap: 1},
		{PtrData: 44, Bitmap: 0x0422}, // stale logical offsets
		{PtrData: 4, Bitmap: 1},
	}

	fn := mir.NewFunc("pkg.allocMatcher", spec)
	b0 := mir.BlockID(0)
	m := fn.Emit(b0, mir.OpInitMem, 0, 0, "", mir.FlagIsMem, 1)
	p := fn.Emit(b0, mir.OpHeapAlloc, 4, 48, "", 0, 2, m)
	fn.SetReturn(b0, p, p)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		TypeGC:  typeGC,
		Decls: []backend.FuncDecl{{
			Sym:         "pkg.allocMatcher",
			ResultTypes: []hir.TypeID{5},
		}},
		Funcs: []*mir.Func{fn},
	}

	lowered := LowerOps(LowerRTTI(unit, Options{OptLevel: backend.OptO2}), OpsOptions{OptLevel: backend.OptO2})
	var outFn *mir.Func
	for _, f := range lowered.Funcs {
		if f.Name == "pkg.allocMatcher" {
			outFn = f
		}
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v", f.Name, err)
		}
	}
	if outFn == nil {
		t.Fatalf("missing pkg.allocMatcher")
	}
	found := false
	for i := range outFn.Values {
		v := &outFn.Values[i]
		if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) && v.AuxSym == "__llgo2_alloc_gc" {
			args := outFn.ValueArgs(mir.ValueID(i))
			if len(args) < 3 {
				t.Fatalf("short __llgo2_alloc_gc args: %d", len(args))
			}
			pd := outFn.Values[args[1]].AuxInt
			bm := uint64(outFn.Values[args[2]].AuxInt)
			if pd != 24 || bm != 0x2F {
				t.Fatalf("wasm32 physical TypeGC mismatch: got ptrData=%d bitmap=%#x, want ptrData=24 bitmap=0x2f", pd, bm)
			}
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected __llgo2_alloc_gc call in lowered function:\n%s", outFn.Format())
	}
}

func TestLowerDStackBoxAndExactByteSliceTypeAssert(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeVoid},                                 // 0
		{Kind: hir.TypeUint8, Size: 1, Align: 1},             // 1: byte
		{Kind: hir.TypeSlice, Elem: 1, Size: 24, Align: 8},   // 2: []byte
		{Kind: hir.TypeInterface, Size: 16, Align: 8},        // 3: any
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},         // 4: unsafe.Pointer
		{Kind: hir.TypeInt64, Size: 8, Align: 8},             // 5: int64
		{Kind: hir.TypeStruct, Size: 16, Align: 8, Fields: []hir.FieldDesc{
			{Type: 5, Offset: 0},
			{Type: 5, Offset: 8},
		}}, // 6: struct{int64; int64}
		{Kind: hir.TypeBool, Size: 1, Align: 1}, // 7: bool
		{Kind: hir.TypeTuple, Size: 32, Align: 8, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 7, Offset: 24},
		}}, // 8: ([]byte, bool)
	}

	fn := mir.NewFunc("pkg.boxAndAssert", spec)
	b0 := mir.BlockID(0)
	m := fn.Emit(b0, mir.OpInitMem, 0, 0, "", mir.FlagIsMem, 1)
	pkt := fn.Emit(b0, mir.OpParam, 6, 0, "pkt", 0, 1)
	dptr := fn.Emit(b0, mir.OpParam, 4, 0, "dptr", 0, 1)
	boxed := fn.Emit(b0, mir.OpMakeInterface, 3, 0, "", mir.FlagDStackBox, 2, pkt, dptr)
	ta := fn.Emit(b0, mir.OpTypeAssert, 8, 0, "ok", 0, 3, boxed, m)
	okVal := fn.Emit(b0, mir.OpExtractTuple, 7, 1, "", 0, 3, ta)
	fn.SetReturn(b0, okVal, ta)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		VTables: []backend.VTableDecl{{Sym: "vt.pkt", ConcreteType: 6, TypeHash: 1}},
		Decls: []backend.FuncDecl{{
			Sym:         "pkg.boxAndAssert",
			ParamTypes:  []hir.TypeID{6, 4},
			ResultTypes: []hir.TypeID{7},
		}},
		Funcs: []*mir.Func{fn},
	}
	lowered := LowerOps(LowerRTTI(unit, Options{OptLevel: backend.OptO2}), OpsOptions{OptLevel: backend.OptO2})
	for _, f := range lowered.Funcs {
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed: %v", f.Name, err)
		}
		if f.Name == "pkg.boxAndAssert" {
			for i := range f.Values {
				v := &f.Values[i]
				if (v.Op == mir.OpCall || v.Op == mir.OpForeignCall) &&
					(v.AuxSym == "__llgo2_alloc_gc" || v.AuxSym == "__llgo2_alloc" || v.AuxSym == "__llgo2_rtype_eq") {
					t.Fatalf("unexpected slow runtime call %s in lowered pkg.boxAndAssert:\n%s", v.AuxSym, f.Format())
				}
			}
		}
	}
}

func TestLowerTypeAssertExactEmptyIfaceSkipsNilCheck(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatalf("target.Resolve: %v", err)
	}
	var strs []string
	intern := func(s string) hir.StrID {
		id := hir.StrID(len(strs))
		strs = append(strs, s)
		return id
	}
	intern("")
	mRead := intern("Read")
	namedMyT := intern("pkg\x1fpkg.MyT")

	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                                                                    // 0
		{Kind: hir.TypeVoid},                                                                       // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},                                                    // 2
		{Kind: hir.TypeInt64, Size: 8, Align: 8},                                                   // 3
		{Kind: hir.TypeString, Size: 16, Align: 8},                                                 // 4
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8},                                               // 5
		{Kind: hir.TypeInterface, Size: 16, Align: 8},                                              // 6: any
		{Kind: hir.TypeSignature, Fields: []hir.FieldDesc{{Type: 3, Offset: 1}}},                   // 7: func() int64
		{Kind: hir.TypeInterface, Size: 16, Align: 8, Fields: []hir.FieldDesc{{Name: mRead, Type: 7}}}, // 8: Reader
		{Kind: hir.TypeStruct, Name: namedMyT, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Name: intern("X"), Type: 3, Offset: 0}}}, // 9: MyT
		{Kind: hir.TypeStruct, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Name: intern("X"), Type: 3, Offset: 0}}},                 // 10: anon struct{X int64}
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 4}, {Type: 2}}},                       // 11: (string, bool)
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 9}, {Type: 2}}},                       // 12: (MyT, bool)
		{Kind: hir.TypeTuple, Fields: []hir.FieldDesc{{Type: 10}, {Type: 2}}},                      // 13: (anon, bool)
	}

	makeFn := func(name string, srcTid, outTid, retTid hir.TypeID, auxSym string, extractField int64) *mir.Func {
		fn := mir.NewFunc(name, spec)
		b0 := mir.BlockID(0)
		m := fn.Emit(b0, mir.OpInitMem, 0, 0, "", mir.FlagIsMem, 1)
		p := fn.Emit(b0, mir.OpParam, srcTid, 0, "x", 0, 1)
		ta := fn.Emit(b0, mir.OpTypeAssert, outTid, 1, auxSym, 0, 2, p, m)
		retV := ta
		if extractField >= 0 {
			retV = fn.Emit(b0, mir.OpExtractTuple, retTid, extractField, "", 0, 3, ta)
		}
		fn.SetReturn(b0, retV, ta)
		return fn
	}

	// 1. any.(string) comma-ok (canonical exactPtrOnly): MUST skip ta.chk and OpCmpNeq(vtPtr, nil).
	fEmptyOk := makeFn("pkg.emptyExactOk", 6, 11, 2, "ok", 1)
	// 2. any.(MyT) panicking (canonical exactPtrOnly): MUST skip ta.chk and OpCmpNeq(vtPtr, nil).
	fEmptyPanic := makeFn("pkg.emptyExactPanic", 6, 9, 9, "", -1)
	// 3. Reader.(MyT) non-empty source: MUST keep ta.chk + nil check before dereferencing itab[1].
	fNonEmpty := makeFn("pkg.nonEmptyExactOk", 8, 12, 2, "ok", 1)
	// 4. any.(struct{X int64}) non-canonical: MUST keep ta.chk + nil check before dereferencing rtype fields.
	fAnon := makeFn("pkg.emptyAnonOk", 6, 13, 2, "ok", 1)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Strings: strs,
		Decls: []backend.FuncDecl{
			{Sym: "pkg.emptyExactOk", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.emptyExactPanic", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{9}},
			{Sym: "pkg.nonEmptyExactOk", ParamTypes: []hir.TypeID{8}, ResultTypes: []hir.TypeID{2}},
			{Sym: "pkg.emptyAnonOk", ParamTypes: []hir.TypeID{6}, ResultTypes: []hir.TypeID{2}},
		},
		Funcs: []*mir.Func{fEmptyOk, fEmptyPanic, fNonEmpty, fAnon},
	}

	lowered := LowerOps(LowerRTTI(unit, Options{OptLevel: backend.OptO2}), OpsOptions{OptLevel: backend.OptO2})
	byName := make(map[string]*mir.Func, len(lowered.Funcs))
	for _, f := range lowered.Funcs {
		if err := mir.Verify(f); err != nil {
			t.Fatalf("mir.Verify(%s) failed:\n%v\n%s", f.Name, err, f.Format())
		}
		byName[f.Name] = f
	}

	hasBlockPrefix := func(fn *mir.Func, pfx string) bool {
		for bi := range fn.Blocks {
			if strings.HasPrefix(fn.Blocks[bi].Label, pfx) {
				return true
			}
		}
		return false
	}

	for _, name := range []string{"pkg.emptyExactOk", "pkg.emptyExactPanic"} {
		fn := byName[name]
		if hasBlockPrefix(fn, "ta.chk") {
			t.Fatalf("%s unexpectedly emitted redundant ta.chk block:\n%s", name, fn.Format())
		}
		if hasOp(fn, mir.OpCmpNeq) {
			t.Fatalf("%s unexpectedly emitted redundant OpCmpNeq nil check:\n%s", name, fn.Format())
		}
		if !hasOp(fn, mir.OpCmpEq) {
			t.Fatalf("%s missing direct OpCmpEq against canonical rtype global:\n%s", name, fn.Format())
		}
	}

	for _, name := range []string{"pkg.nonEmptyExactOk", "pkg.emptyAnonOk"} {
		fn := byName[name]
		if !hasBlockPrefix(fn, "ta.chk") {
			t.Fatalf("%s MUST retain ta.chk nil-guard block before pointer dereference:\n%s", name, fn.Format())
		}
		if !hasOp(fn, mir.OpCmpNeq) {
			t.Fatalf("%s MUST retain OpCmpNeq nil check before pointer dereference:\n%s", name, fn.Format())
		}
	}
}
