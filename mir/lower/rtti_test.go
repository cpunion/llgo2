package lower

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func findGlobal(u *backend.Unit, sym string) *backend.GlobalDecl {
	for i := range u.Globals {
		if u.Globals[i].Sym == sym {
			return &u.Globals[i]
		}
	}
	return nil
}

func findDecl(u *backend.Unit, sym string) *backend.FuncDecl {
	for i := range u.Decls {
		if u.Decls[i].Sym == sym {
			return &u.Decls[i]
		}
	}
	return nil
}

func findFunc(u *backend.Unit, sym string) *mir.Func {
	for _, fn := range u.Funcs {
		if fn != nil && fn.Name == sym {
			return fn
		}
	}
	return nil
}

func TestLowerRTTI_LayoutsAcrossTargetsAndGoVersions(t *testing.T) {
	darwin64 := &target.Spec{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8, MaxAlign: 8}
	linux64 := &target.Spec{Triple: "x86_64-unknown-linux-gnu", PointerSize: 8, GoWordSize: 8, MaxAlign: 8}
	win32 := &target.Spec{Triple: "i386-pc-windows-msvc", PointerSize: 4, GoWordSize: 4, MaxAlign: 4}
	wasm32 := &target.Spec{Triple: "wasm32-unknown-wasip1", PointerSize: 4, GoWordSize: 8, MaxAlign: 8}

	for _, tc := range []struct {
		name      string
		spec      *target.Spec
		goMinor   int
		wantMeta  int64
		wantBase  int64
		wantRel32 bool
	}{
		{"darwin-arm64-go127", darwin64, 27, 48, 48, true},
		{"linux-amd64-go127", linux64, 27, 48, 48, false},
		{"linux-amd64-go124", linux64, 24, 48, 48, false},
		{"linux-amd64-go122", linux64, 22, 48, 48, false},
		{"windows-386-go127", win32, 27, 48, 32, false},
		{"wasm32-wide-go127", wasm32, 27, 48, 40, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ti := computeTargetInfo(tc.spec)
			if got := ti.metaLayoutSize(); got != tc.wantMeta {
				t.Fatalf("metaLayoutSize=%d, want %d", got, tc.wantMeta)
			}
			if got, _ := ti.rtypeBaseLayout(); got != tc.wantBase {
				t.Fatalf("rtypeBaseLayout size=%d, want %d", got, tc.wantBase)
			}
			if ti.useRelMachO != tc.wantRel32 {
				t.Fatalf("useRelMachO=%v, want %v", ti.useRelMachO, tc.wantRel32)
			}

			// Construct a unit with int, string, map[string]int, and a vtable.
			strs := []string{"", "main.Foo", "Bar", "k", "v"}
			types := []hir.TypeDesc{
				{Kind: hir.TypeInvalid},
				{Kind: hir.TypeInt, Size: tc.spec.GoWordSize, Align: tc.spec.GoWordSize},
				{Kind: hir.TypeString, Size: tc.spec.PointerSize + tc.spec.GoWordSize, Align: tc.spec.GoWordSize, HasPointers: true, PtrBytes: tc.spec.PointerSize},
				{Kind: hir.TypeMap, Size: tc.spec.PointerSize, Align: tc.spec.PointerSize, Key: 2, Elem: 1, HasPointers: true, PtrBytes: tc.spec.PointerSize},
				{Kind: hir.TypePointer, Size: tc.spec.PointerSize, Align: tc.spec.PointerSize, Elem: 5, HasPointers: true, PtrBytes: tc.spec.PointerSize},
				{Kind: hir.TypeStruct, Name: 1, Size: 16, Align: 8, Fields: []hir.FieldDesc{
					{Name: 3, Type: 1, Offset: 0},
					{Name: 4, Type: 2, Offset: 8},
				}, Methods: []hir.StrID{2}, MethodTypes: []hir.TypeID{6}, HasPointers: true, PtrBytes: 8 + tc.spec.PointerSize},
				{Kind: hir.TypeSignature, Size: tc.spec.PointerSize, Align: tc.spec.PointerSize},
			}
			typeGC := []backend.TypeGCInfo{
				{},
				{},
				{PtrData: tc.spec.PointerSize, Bitmap: 1},
				{PtrData: tc.spec.PointerSize, Bitmap: 1},
				{PtrData: tc.spec.PointerSize, Bitmap: 1},
				{PtrData: 8 + tc.spec.PointerSize, Bitmap: 2},
				{},
			}
			fn := mir.NewFunc("main.use", tc.spec)
			mem := mir.ValueID(0)
			_ = fn.Emit(0, mir.OpMapMake, 3, 8, "", 0, 0, mem)
			fn.SetReturn(0, mir.NoValue, mem)

			unit := &backend.Unit{
				PkgPath: "main",
				Target:  tc.spec,
				Types:   types,
				Strings: strs,
				TypeGC:  typeGC,
				VTables: []backend.VTableDecl{{
					Sym:                 "__llgo2_vt.0",
					ConcreteSym:         "main.Foo",
					ConcreteType:        5,
					TypeHash:            0x12345678,
					Methods:             []string{"main.Foo.Bar$iface"},
					AllMethodNames:      []string{"Bar"},
					AllMethodSyms:       []string{"main.Foo.Bar$iface"},
					AllMethodDirectSyms: []string{"main.Foo.Bar"},
				}},
				Funcs:     []*mir.Func{fn},
				EntryMain: "main.main",
				InitSyms:  []string{"main.init"},
			}

			lowered := LowerRTTI(unit, Options{OptLevel: backend.OptO3, GOROOTMinor: tc.goMinor})
			if !lowered.RTTILowered {
				t.Fatalf("expected RTTILowered=true")
			}
			// Idempotency check.
			if LowerRTTI(lowered, Options{OptLevel: backend.OptO3, GOROOTMinor: tc.goMinor}) != lowered {
				t.Fatalf("expected LowerRTTI to be idempotent")
			}
			// Verify map rtype emitted and indexed in RTypeRefs[3].
			mapRef := lowered.RTypeRefs[3]
			if mapRef.Sym == "" || mapRef.Addend != tc.wantMeta {
				t.Fatalf("bad map RTypeRef: %+v, want addend %d", mapRef, tc.wantMeta)
			}
			mapGV := findGlobal(lowered, mapRef.Sym)
			if mapGV == nil || len(mapGV.InitBytes) < int(tc.wantMeta+tc.wantBase) {
				t.Fatalf("missing/short map global %s", mapRef.Sym)
			}
			if gotMagic := binary.LittleEndian.Uint64(mapGV.InitBytes[0:8]); gotMagic != rtypeMagic {
				t.Fatalf("bad magic: %#x", gotMagic)
			}
			// Verify Mach-O uses RelocRel32 in rtype meta name field, non-Mach-O uses RelocAbsPtr.
			hasRel32 := false
			for _, rel := range mapGV.InitRelocs {
				if rel.Offset == 16 && rel.Kind == backend.RelocRel32 {
					hasRel32 = true
				}
			}
			if hasRel32 != tc.wantRel32 {
				t.Fatalf("mapGV meta name rel32=%v, want %v", hasRel32, tc.wantRel32)
			}
			// Verify vtable ref emitted.
			if lowered.VTableRefs[0].Sym != "__llgo2_vt.0" {
				t.Fatalf("unexpected VTableRefs[0]: %+v", lowered.VTableRefs[0])
			}
			// Verify synthesized MIR functions pass mir.Verify cleanly.
			for _, f := range lowered.Funcs {
				if err := mir.Verify(f); err != nil {
					t.Fatalf("mir.Verify(%s) failed: %v", f.Name, err)
				}
			}
			if findFunc(lowered, "main") == nil || findFunc(lowered, "runtime.main") == nil || findFunc(lowered, "runtime.goexit") == nil {
				t.Fatalf("missing synthesized entry functions")
			}
			if !tc.spec.IsWasm() {
				if ctor := findDecl(lowered, "__llgo2_pkg_ctor"); ctor == nil || ctor.CtorPriority != 65534 || !ctor.Synthetic || !ctor.Internal {
					t.Fatalf("bad __llgo2_pkg_ctor decl: %+v", ctor)
				}
			}
		})
	}
}

func TestLowerRTTI_SpecializedStructEqHashAndExtendedGCData(t *testing.T) {
	spec := &target.Spec{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8, MaxAlign: 8}
	strs := []string{"", "main.Key", "a", "b", "c", "main.Big"}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt64, Size: 8, Align: 8},
		{Kind: hir.TypeString, Size: 16, Align: 8, HasPointers: true, PtrBytes: 8},
		{Kind: hir.TypeStruct, Name: 1, Size: 24, Align: 8, Fields: []hir.FieldDesc{
			{Name: 2, Type: 1, Offset: 0},
			{Name: 3, Type: 2, Offset: 8},
		}, HasPointers: true, PtrBytes: 16},
		{Kind: hir.TypeMap, Size: 8, Align: 8, Key: 3, Elem: 1, HasPointers: true, PtrBytes: 8},
		{Kind: hir.TypeArray, Size: 1600, Align: 8, Elem: 2, Len: 100, HasPointers: true, PtrBytes: 1592},
	}
	typeGC := []backend.TypeGCInfo{
		{},
		{},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 16, Bitmap: 2},
		{PtrData: 8, Bitmap: 1},
		{PtrData: 1592, Bitmap: 0x5555555555555555},
	}
	fn := mir.NewFunc("main.f", spec)
	mem := mir.ValueID(0)
	_ = fn.Emit(0, mir.OpMapMake, 4, 8, "", 0, 0, mem)
	_ = fn.Emit(0, mir.OpHeapAlloc, 5, 1600, "", 0, 0, mem)
	fn.SetReturn(0, mir.NoValue, mem)

	unit := &backend.Unit{
		PkgPath: "main",
		Target:  spec,
		Types:   types,
		Strings: strs,
		TypeGC:  typeGC,
		Funcs:   []*mir.Func{fn},
	}
	lowered := LowerRTTI(unit, Options{OptLevel: backend.OptO3, GOROOTMinor: 27})

	// Check specialized struct .eq and .hash functions & funcvals.
	eqFn := findFunc(lowered, "__llgo2_rt.main.Key.eq")
	hashFn := findFunc(lowered, "__llgo2_rt.main.Key.hash")
	if eqFn == nil || hashFn == nil {
		t.Fatalf("expected specialized .eq and .hash MIR funcs, got eq=%v hash=%v", eqFn != nil, hashFn != nil)
	}
	if err := mir.Verify(eqFn); err != nil {
		t.Fatalf("mir.Verify(.eq) failed: %v", err)
	}
	if err := mir.Verify(hashFn); err != nil {
		t.Fatalf("mir.Verify(.hash) failed: %v", err)
	}
	if findGlobal(lowered, "__llgo2_rt.main.Key.eqfv") == nil || findGlobal(lowered, "__llgo2_rt.main.Key.hashfv") == nil {
		t.Fatalf("missing .eqfv / .hashfv funcval globals")
	}
	// Check extended >512B gcdata and repeated element descriptor for [100]string.
	if !strings.HasPrefix(lowered.GCDataRefs[5], "__llgo2_gcdata.x.") {
		t.Fatalf("expected extended gcdata for [100]string, got %q", lowered.GCDataRefs[5])
	}
	if !strings.HasPrefix(lowered.GCElemRefs[2], "__llgo2_gcelem.16.8.") {
		t.Fatalf("expected gcelem descriptor for string, got %q", lowered.GCElemRefs[2])
	}
}

func TestLowerRTTI_InterfaceMethodODRAndRecursion(t *testing.T) {
	// Ensure canonical LinkOnceODR interface types (e.g. `error` discovered inside
	// another concrete type's method signature, or self-recursive interfaces) always
	// emit complete method signatures without stub 0x7fffffff ODR violations.
	for _, spec := range []*target.Spec{
		{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8, MaxAlign: 8},
		{Triple: "x86_64-unknown-linux-gnu", PointerSize: 8, GoWordSize: 8, MaxAlign: 8},
	} {
		strs := []string{"", "error", "Error", "main.S", "Do", "main.Rec", "Next"}
		types := []hir.TypeDesc{
			{Kind: hir.TypeInvalid},
			{Kind: hir.TypeString, Size: 16, Align: 8, HasPointers: true, PtrBytes: 8},
			// 2: func() string
			{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 1, Offset: 1}}},
			// 3: error interface { Error() string }
			{Kind: hir.TypeInterface, Name: 1, Size: 16, Align: 8, Fields: []hir.FieldDesc{{Name: 2, Type: 2}}},
			// 4: func() error
			{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 3, Offset: 1}}},
			// 5: main.S struct with method Do() error (discovers `error` at inMethodSigDepth==1!)
			{Kind: hir.TypeStruct, Name: 3, Size: 8, Align: 8, Methods: []hir.StrID{4}, MethodTypes: []hir.TypeID{4}},
			// 6: main.Rec interface { Next() main.Rec } (self-recursive interface)
			{Kind: hir.TypeInterface, Name: 5, Size: 16, Align: 8, Fields: []hir.FieldDesc{{Name: 6, Type: 7}}},
			// 7: func() main.Rec
			{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 6, Offset: 1}}},
		}
		unit := &backend.Unit{
			PkgPath: "main",
			Target:  spec,
			Types:   types,
			Strings: strs,
			VTables: []backend.VTableDecl{
				{Sym: "__llgo2_vt.0", ConcreteSym: "main.S", ConcreteType: 5, TypeHash: 0x1111},
				{Sym: "__llgo2_vt.1", ConcreteSym: "main.Rec", ConcreteType: 6, TypeHash: 0x2222},
			},
		}
		lowered := LowerRTTI(unit, Options{OptLevel: backend.OptO2, GOROOTMinor: 27})
		errGV := findGlobal(lowered, "__llgo2_rt.error")
		if errGV == nil {
			t.Fatalf("%s: missing __llgo2_rt.error", spec.Triple)
		}
		// Find the imethods global referenced by __llgo2_rt.error.
		var imSym string
		for _, rel := range errGV.InitRelocs {
			if strings.HasPrefix(rel.TargetSym, "__llgo2_imethods.") {
				imSym = rel.TargetSym
				break
			}
		}
		if imSym == "" {
			t.Fatalf("%s: __llgo2_rt.error missing imethods reloc", spec.Triple)
		}
		imGV := findGlobal(lowered, imSym)
		if imGV == nil {
			t.Fatalf("%s: missing %s", spec.Triple, imSym)
		}
		if strings.Contains(spec.Triple, "apple") {
			// On Mach-O, imethods[0].Typ must be baked via RelocRel32 to func()(string), NOT stub 0x7fffffff.
			foundRel := false
			for _, rel := range imGV.InitRelocs {
				if rel.Offset == 4 && rel.Kind == backend.RelocRel32 && rel.TargetSym == "__llgo2_rt.func()(string)" {
					foundRel = true
				}
			}
			if !foundRel || !imGV.ReadOnly {
				t.Fatalf("%s: expected baked read-only rel32 for error.Error, got ro=%v relocs=%+v", spec.Triple, imGV.ReadOnly, imGV.InitRelocs)
			}
		} else {
			// On ELF, __llgo2_typeoff_regs must register patching imSym+4 -> __llgo2_rt.func()(string).
			toGV := findGlobal(lowered, "__llgo2_typeoff_regs")
			if toGV == nil {
				t.Fatalf("%s: expected __llgo2_typeoff_regs to patch %s", spec.Triple, imSym)
			}
			foundSlot := false
			for _, rel := range toGV.InitRelocs {
				if rel.TargetSym == imSym && rel.Addend == 4 {
					foundSlot = true
				}
			}
			if !foundSlot {
				t.Fatalf("%s: __llgo2_typeoff_regs missing slot %s+4: %+v", spec.Triple, imSym, toGV.InitRelocs)
			}
		}
		if findGlobal(lowered, "__llgo2_rt.main.Rec") == nil {
			t.Fatalf("%s: missing recursive interface __llgo2_rt.main.Rec", spec.Triple)
		}
	}
}

func TestLowerRTTI_UncommonMethodODRAndRecursion(t *testing.T) {
	// Ensure canonical LinkOnceODR concrete types discovered inside another
	// type's method signature (inMethodSigDepth > 0) still emit complete
	// abi.Method.Mtyp offsets (not stub 0x7fffffff), preventing cross-package
	// non-LTO LinkOnceODR coalescing from breaking reflect.Type.Implements / errors.As.
	for _, spec := range []*target.Spec{
		{Triple: "arm64-apple-macosx14.0.0", PointerSize: 8, GoWordSize: 8, MaxAlign: 8},
		{Triple: "x86_64-unknown-linux-gnu", PointerSize: 8, GoWordSize: 8, MaxAlign: 8},
	} {
		strs := []string{"", "main.Exception", "Error", "Reset", "main.Caller", "Fail", "main.Node", "Next"}
		types := []hir.TypeDesc{
			{Kind: hir.TypeInvalid},
			// 1: string
			{Kind: hir.TypeString, Size: 16, Align: 8, HasPointers: true, PtrBytes: 8},
			// 2: func() string
			{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 1, Offset: 1}}},
			// 3: func() (empty signature; canonically uses 0x7fffffff sentinel)
			{Kind: hir.TypeSignature, Size: 8, Align: 8},
			// 4: main.Exception struct
			{Kind: hir.TypeStruct, Name: 1, Size: 16, Align: 8, HasPointers: true, PtrBytes: 8,
				Fields: []hir.FieldDesc{{Type: 1, Offset: 0}}},
			// 5: *main.Exception with methods Error() string and Reset()
			{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8, HasPointers: true, PtrBytes: 8,
				Methods: []hir.StrID{2, 3}, MethodTypes: []hir.TypeID{2, 3}},
			// 6: func() *main.Exception
			{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 5, Offset: 1}}},
			// 7: main.Caller struct with method Fail() *main.Exception (discovers *main.Exception at inMethodSigDepth==1!)
			{Kind: hir.TypeStruct, Name: 4, Size: 8, Align: 8,
				Methods: []hir.StrID{5}, MethodTypes: []hir.TypeID{6}},
			// 8: main.Node struct
			{Kind: hir.TypeStruct, Name: 6, Size: 8, Align: 8},
			// 9: *main.Node with self-recursive method Next() *main.Node
			{Kind: hir.TypePointer, Elem: 8, Size: 8, Align: 8, HasPointers: true, PtrBytes: 8,
				Methods: []hir.StrID{7}, MethodTypes: []hir.TypeID{10}},
			// 10: func() *main.Node
			{Kind: hir.TypeSignature, Size: 8, Align: 8, Fields: []hir.FieldDesc{{Type: 9, Offset: 1}}},
		}
		unit := &backend.Unit{
			PkgPath: "main",
			Target:  spec,
			Types:   types,
			Strings: strs,
			VTables: []backend.VTableDecl{
				{Sym: "__llgo2_vt.0", ConcreteSym: "main.Caller", ConcreteType: 7, TypeHash: 0x3333},
				{Sym: "__llgo2_vt.1", ConcreteSym: "*main.Node", ConcreteType: 9, TypeHash: 0x4444},
			},
		}
		lowered := LowerRTTI(unit, Options{OptLevel: backend.OptO2, GOROOTMinor: 27})

		exGV := findGlobal(lowered, "__llgo2_rt.*main.Exception")
		if exGV == nil {
			t.Fatalf("%s: missing __llgo2_rt.*main.Exception", spec.Triple)
		}
		if exGV.Linkage != backend.GlobalLinkOnceODR {
			t.Fatalf("%s: expected LinkOnceODR for __llgo2_rt.*main.Exception, got %v", spec.Triple, exGV.Linkage)
		}
		// Layout on 64-bit: meta(48) + abi.Type(48) + Elem*(8) = 104 -> abi.UncommonType(16) -> methods at 104 + moff.
		const uncommonOff = 48 + 48 + 8
		mcount := binary.LittleEndian.Uint16(exGV.InitBytes[uncommonOff+4 : uncommonOff+6])
		moff := binary.LittleEndian.Uint32(exGV.InitBytes[uncommonOff+8 : uncommonOff+12])
		if mcount != 2 || moff == 0 {
			t.Fatalf("%s: unexpected uncommon header mcount=%d moff=%d", spec.Triple, mcount, moff)
		}
		errMtypOff := int64(uncommonOff) + int64(moff) + 4
		resetMtypOff := int64(uncommonOff) + int64(moff) + 16 + 4
		resetVal := binary.LittleEndian.Uint32(exGV.InitBytes[resetMtypOff : resetMtypOff+4])
		if resetVal != 0x7fffffff {
			t.Fatalf("%s: expected 0x7fffffff sentinel for empty-sig Reset(), got 0x%x", spec.Triple, resetVal)
		}

		if strings.Contains(spec.Triple, "apple") {
			foundErrRel := false
			for _, rel := range exGV.InitRelocs {
				if rel.Offset == uint32(errMtypOff) && rel.Kind == backend.RelocRel32 && rel.TargetSym == "__llgo2_rt.func()(string)" {
					foundErrRel = true
				}
				if rel.Offset == uint32(resetMtypOff) {
					t.Fatalf("%s: unexpected reloc on empty-sig Reset() slot: %+v", spec.Triple, rel)
				}
			}
			if !foundErrRel {
				t.Fatalf("%s: expected baked RelocRel32 for Error() at offset %d, got relocs=%+v", spec.Triple, errMtypOff, exGV.InitRelocs)
			}
		} else {
			toGV := findGlobal(lowered, "__llgo2_typeoff_regs")
			if toGV == nil {
				t.Fatalf("%s: expected __llgo2_typeoff_regs to patch __llgo2_rt.*main.Exception", spec.Triple)
			}
			foundSlot := false
			for _, rel := range toGV.InitRelocs {
				if rel.TargetSym == "__llgo2_rt.*main.Exception" && rel.Addend == errMtypOff {
					foundSlot = true
				}
				if rel.TargetSym == "__llgo2_rt.*main.Exception" && rel.Addend == resetMtypOff {
					t.Fatalf("%s: unexpected typeoff registration for empty-sig Reset()", spec.Triple)
				}
			}
			if !foundSlot {
				t.Fatalf("%s: __llgo2_typeoff_regs missing slot __llgo2_rt.*main.Exception+%d: %+v", spec.Triple, errMtypOff, toGV.InitRelocs)
			}
		}

		nodeGV := findGlobal(lowered, "__llgo2_rt.*main.Node")
		if nodeGV == nil {
			t.Fatalf("%s: missing recursive concrete type __llgo2_rt.*main.Node", spec.Triple)
		}
		if findGlobal(lowered, "__llgo2_rt.func()(*main.Node)") == nil {
			t.Fatalf("%s: missing recursive method signature __llgo2_rt.func()(*main.Node)", spec.Triple)
		}
	}
}
