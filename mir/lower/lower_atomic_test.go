package lower

import (
	"testing"

	"github.com/xgo-dev/llgo2/backend"
	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestLowerOps_AtomicsAndRuntimeHooks(t *testing.T) {
	spec, err := target.Resolve("darwin", "arm64", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                      // 0
		{Kind: hir.TypeVoid},                         // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1},      // 2
		{Kind: hir.TypeInt, Size: 8, Align: 8},       // 3
		{Kind: hir.TypeInt32, Size: 4, Align: 4},     // 4
		{Kind: hir.TypeInt64, Size: 8, Align: 8},     // 5
		{Kind: hir.TypeUintptr, Size: 8, Align: 8},   // 6
		{Kind: hir.TypeUnsafePtr, Size: 8, Align: 8}, // 7
		{Kind: hir.TypePointer, Elem: 4, Size: 8, Align: 8}, // 8: *int32
		{Kind: hir.TypePointer, Elem: 7, Size: 8, Align: 8}, // 9: *unsafe.Pointer
	}

	fn := mir.NewFunc("pkg.testAtomics", spec)
	b0 := mir.BlockID(0)
	m := mir.ValueID(0)

	p32 := fn.Emit(b0, mir.OpParam, 8, 0, "", 0, 1)
	pPtr := fn.Emit(b0, mir.OpParam, 9, 1, "", 0, 2)
	valPtr := fn.Emit(b0, mir.OpParam, 7, 2, "", 0, 3)
	c1 := fn.Emit(b0, mir.OpConstInt, 4, 1, "", 0, 4)
	c2 := fn.Emit(b0, mir.OpConstInt, 4, 2, "", 0, 5)
	c16 := fn.Emit(b0, mir.OpConstInt, 3, 16, "", 0, 6)

	// sync/atomic scalar + pointer ops
	ld := fn.Emit(b0, mir.OpCall, 4, 0, "sync/atomic.LoadInt32", 0, 7, p32, m)
	m = ld
	m = fn.Emit(b0, mir.OpCall, 1, 0, "sync/atomic.StoreInt32", 0, 8, p32, c1, m)
	add := fn.Emit(b0, mir.OpCall, 4, 0, "sync/atomic.AddInt32", 0, 9, p32, c2, m)
	m = add
	swp := fn.Emit(b0, mir.OpCall, 4, 0, "sync/atomic.SwapInt32", 0, 10, p32, c1, m)
	m = swp
	cas := fn.Emit(b0, mir.OpCall, 2, 0, "sync/atomic.CompareAndSwapInt32", 0, 11, p32, c1, c2, m)
	m = cas
	and := fn.Emit(b0, mir.OpCall, 4, 0, "sync/atomic.AndInt32", 0, 12, p32, c1, m)
	m = and
	or := fn.Emit(b0, mir.OpCall, 4, 0, "sync/atomic.OrInt32", 0, 13, p32, c2, m)
	m = or
	// Pointer store/swap/cas must emit llgo2.wb_ptr before the atomic op.
	m = fn.Emit(b0, mir.OpCall, 1, 0, "sync/atomic.StorePointer", 0, 14, pPtr, valPtr, m)
	pswp := fn.Emit(b0, mir.OpCall, 7, 0, "sync/atomic.SwapPointer", 0, 15, pPtr, valPtr, m)
	m = pswp
	pcas := fn.Emit(b0, mir.OpCall, 2, 0, "sync/atomic.CompareAndSwapPointer", 0, 16, pPtr, pswp, valPtr, m)
	m = pcas

	// internal/runtime/atomic ordering ops (StorepNoWB must NOT emit wb_ptr)
	acq := fn.Emit(b0, mir.OpCall, 4, 0, "internal/runtime/atomic.LoadAcq", 0, 17, p32, m)
	m = acq
	m = fn.Emit(b0, mir.OpCall, 1, 0, "internal/runtime/atomic.StoreRel", 0, 18, p32, acq, m)
	m = fn.Emit(b0, mir.OpCall, 1, 0, "internal/runtime/atomic.StorepNoWB", 0, 19, pPtr, valPtr, m)

	// Runtime hooks: cgoCheckPointer elided, llgo2WBEnabled inlined, memclr/memmove lowered, procPin/Unpin inlined.
	m = fn.Emit(b0, mir.OpCall, 1, 0, "runtime.cgoCheckPointer", 0, 20, valPtr, valPtr, m)
	m = fn.Emit(b0, mir.OpCall, 1, 0, "runtime.cgoCheckResult", 0, 21, valPtr, m)
	wb := fn.Emit(b0, mir.OpCall, 2, 0, "runtime.llgo2WBEnabled", 0, 22, m)
	m = wb
	m = fn.Emit(b0, mir.OpCall, 1, 0, "__llgo2_memclr", 0, 23, valPtr, c16, m)
	m = fn.Emit(b0, mir.OpCall, 1, 0, "__llgo2_memmove", 0, 24, valPtr, valPtr, c16, m)
	pid := fn.Emit(b0, mir.OpCall, 3, 0, "sync.runtime_procPin", 0, 25, m)
	m = pid
	m = fn.Emit(b0, mir.OpCall, 1, 0, "sync.runtime_procUnpin", 0, 26, m)

	_, _, _, _, _ = swp, cas, and, or, pcas
	fn.SetReturn(b0, pid, m)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Strings: []string{""},
		Funcs:   []*mir.Func{fn},
		Decls: []backend.FuncDecl{
			{Sym: "pkg.testAtomics", ParamTypes: []hir.TypeID{8, 9, 7}, ResultTypes: []hir.TypeID{3}},
		},
	}

	lowered := LowerOps(unit, OpsOptions{})
	if err := mir.Verify(lowered.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify failed after atomic lowering: %v\n%s", err, lowered.Funcs[0].Format())
	}

	got := lowered.Funcs[0]
	wantIntr := []string{
		"llgo2.atomic.load.32.seqcst",
		"llgo2.atomic.store.32.seqcst",
		"llgo2.atomic.add.32.seqcst",
		"llgo2.atomic.xchg.32.seqcst",
		"llgo2.atomic.cas.32.seqcst",
		"llgo2.atomic.and.32.seqcst",
		"llgo2.atomic.or.32.seqcst",
		"llgo2.atomic.store.ptr.seqcst",
		"llgo2.atomic.xchg.ptr.seqcst",
		"llgo2.atomic.cas.ptr.seqcst",
		"llgo2.atomic.load.32.acq",
		"llgo2.atomic.store.32.rel",
		"llgo2.atomic.load.32.mono",
		"llgo2.atomic.load.ptr.mono",
		"llgo2.wb_ptr",
		"llgo2.memzero",
		"llgo2.memmove",
		"llgo2.tls_ptr",
	}
	for _, sym := range wantIntr {
		if !hasCallSym(got, sym) {
			t.Errorf("expected intrinsic %q after LowerOps", sym)
		}
	}
	// Exactly 3 llgo2.wb_ptr calls (StorePointer, SwapPointer, CompareAndSwapPointer; NOT StorepNoWB).
	wbCount := 0
	for i := range got.Values {
		v := &got.Values[i]
		if v.Op == mir.OpIntrinsic && v.AuxSym == "llgo2.wb_ptr" {
			wbCount++
		}
		if v.Op == mir.OpCall {
			switch v.AuxSym {
			case "runtime.cgoCheckPointer", "runtime.cgoCheckResult",
				"runtime.llgo2WBEnabled", "sync.runtime_procPin", "sync.runtime_procUnpin",
				"__llgo2_memclr", "__llgo2_memmove", "sync/atomic.LoadInt32":
				t.Errorf("expected call %q to be lowered away", v.AuxSym)
			}
		}
	}
	if wbCount != 3 {
		t.Errorf("llgo2.wb_ptr count = %d, want 3", wbCount)
	}
	if hasOp(got, mir.OpUnsafeAdd) {
		t.Errorf("expected zero unlowered OpUnsafeAdd remaining after LowerOps")
	}
	// Verify __llgo2_proc_pin / __llgo2_proc_unpin extern decls were registered with NoUnwind.
	var sawPin, sawUnpin bool
	for _, d := range lowered.Decls {
		if d.Sym == "__llgo2_proc_pin" {
			sawPin = true
			if !d.NoUnwind {
				t.Errorf("__llgo2_proc_pin decl missing NoUnwind")
			}
		}
		if d.Sym == "__llgo2_proc_unpin" {
			sawUnpin = true
			if !d.NoUnwind {
				t.Errorf("__llgo2_proc_unpin decl missing NoUnwind")
			}
		}
	}
	if !sawPin || !sawUnpin {
		t.Errorf("expected extern decls for __llgo2_proc_pin (%v) and __llgo2_proc_unpin (%v)", sawPin, sawUnpin)
	}
}

func TestLowerOps_WBEnabledWasmConstFalse(t *testing.T) {
	spec, err := target.Resolve("wasip1", "wasm", "")
	if err != nil {
		t.Fatal(err)
	}
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},                 // 0
		{Kind: hir.TypeVoid},                    // 1
		{Kind: hir.TypeBool, Size: 1, Align: 1}, // 2
	}
	fn := mir.NewFunc("pkg.wbWasm", spec)
	b0 := mir.BlockID(0)
	wb := fn.Emit(b0, mir.OpCall, 2, 0, "runtime.llgo2WBEnabled", 0, 1, mir.ValueID(0))
	fn.SetReturn(b0, wb, wb)

	unit := &backend.Unit{
		PkgPath: "pkg",
		Target:  spec,
		Types:   types,
		Strings: []string{""},
		Funcs:   []*mir.Func{fn},
		Decls:   []backend.FuncDecl{{Sym: "pkg.wbWasm", ResultTypes: []hir.TypeID{2}}},
	}
	lowered := LowerOps(unit, OpsOptions{})
	if err := mir.Verify(lowered.Funcs[0]); err != nil {
		t.Fatalf("mir.Verify failed: %v", err)
	}
	if hasCallSym(lowered.Funcs[0], "llgo2.atomic.load.32.mono") || hasCallSym(lowered.Funcs[0], "runtime.llgo2WBEnabled") {
		t.Fatalf("expected wasm runtime.llgo2WBEnabled to fold to const false")
	}
}
