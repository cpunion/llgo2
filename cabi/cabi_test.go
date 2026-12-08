package cabi

import (
	"reflect"
	"testing"

	"github.com/xgo-dev/llgo2/target"
)

func TestAAPCS64Classification(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	f64 := Type{Kind: KindFloat, Size: 8, Align: 8}
	i64 := Type{Kind: KindInt, Size: 8, Align: 8}
	ptr := Type{Kind: KindPtr, Size: 8, Align: 8}

	// HFA: struct { X, Y float64 } -> 2x f64 (v0, v1)
	point := Type{Kind: KindStruct, Size: 16, Align: 8, Fields: []Field{{0, f64}, {8, f64}}}
	// 16B Go string { ptr, int64 } -> 2x i64 (x0, x1)
	goStr := Type{Kind: KindStruct, Size: 16, Align: 8, Fields: []Field{{0, ptr}, {8, i64}}}
	// 24B Go slice { ptr, int64, int64 } -> Indirect param / SRet return
	goSlice := Type{Kind: KindStruct, Size: 24, Align: 8, Fields: []Field{{0, ptr}, {8, i64}, {16, i64}}}
	// Zero-sized struct{}
	empty := Type{Kind: KindStruct, Size: 0, Align: 1}

	sig := ClassifySignature(spec, CallConvC, PolicyUnifiedCABI,
		[]Type{point, goStr, goSlice, empty},
		[]Type{goSlice},
	)
	if !sig.UsesCABI {
		t.Fatalf("expected UsesCABI=true")
	}
	if sig.Params[0].Kind != PassCoerce || !reflect.DeepEqual(sig.Params[0].CoerceRegs, []RegKind{RegF64, RegF64}) {
		t.Fatalf("point HFA param mismatch: %+v", sig.Params[0])
	}
	if sig.Params[1].Kind != PassCoerce || !reflect.DeepEqual(sig.Params[1].CoerceRegs, []RegKind{RegI64, RegI64}) {
		t.Fatalf("string param mismatch: %+v", sig.Params[1])
	}
	if sig.Params[2].Kind != PassIndirect {
		t.Fatalf("slice param expected PassIndirect, got %+v", sig.Params[2])
	}
	if sig.Params[3].Kind != PassIgnore {
		t.Fatalf("empty struct expected PassIgnore, got %+v", sig.Params[3])
	}
	if sig.Return.Kind != RetSRet {
		t.Fatalf("24B slice return expected RetSRet, got %+v", sig.Return)
	}
}

func TestSysVAMD64MixedEightbytes(t *testing.T) {
	spec, _ := target.Resolve("linux", "amd64", "")
	f64 := Type{Kind: KindFloat, Size: 8, Align: 8}
	i64 := Type{Kind: KindInt, Size: 8, Align: 8}
	// struct { A int64; B float64 } -> {i64, f64}
	mixed := Type{Kind: KindStruct, Size: 16, Align: 8, Fields: []Field{{0, i64}, {8, f64}}}
	// 24B struct -> ByVal param, SRet return
	big := Type{Kind: KindStruct, Size: 24, Align: 8, Fields: []Field{{0, i64}, {8, i64}, {16, i64}}}

	sig := ClassifySignature(spec, CallConvGo, PolicyUnifiedCABI, []Type{mixed, big}, []Type{mixed})
	if sig.Params[0].Kind != PassCoerce || !reflect.DeepEqual(sig.Params[0].CoerceRegs, []RegKind{RegI64, RegF64}) {
		t.Fatalf("SysV mixed param mismatch: %+v", sig.Params[0])
	}
	if sig.Params[1].Kind != PassByVal {
		t.Fatalf("SysV 24B param expected PassByVal, got %+v", sig.Params[1])
	}
	if sig.Return.Kind != RetCoerce || !reflect.DeepEqual(sig.Return.CoerceRegs, []RegKind{RegI64, RegF64}) {
		t.Fatalf("SysV mixed return mismatch: %+v", sig.Return)
	}
}

func TestWin64AndWasm32AndSplitPolicy(t *testing.T) {
	winSpec, _ := target.Resolve("windows", "amd64", "")
	i32 := Type{Kind: KindInt, Size: 4, Align: 4}
	pair6 := Type{Kind: KindStruct, Size: 6, Align: 2, Fields: []Field{
		{0, Type{Kind: KindInt, Size: 4, Align: 4}},
		{4, Type{Kind: KindInt, Size: 2, Align: 2}},
	}}
	pair8 := Type{Kind: KindStruct, Size: 8, Align: 4, Fields: []Field{{0, i32}, {4, i32}}}

	sigWin := ClassifySignature(winSpec, CallConvC, PolicySplitGoFast, []Type{pair6, pair8}, []Type{pair8})
	if !sigWin.UsesCABI {
		t.Fatalf("CallConvC must ALWAYS use CABI even under PolicySplitGoFast")
	}
	if sigWin.Params[0].Kind != PassIndirect {
		t.Fatalf("Win64 6-byte struct must pass indirect, got %+v", sigWin.Params[0])
	}
	if sigWin.Params[1].Kind != PassCoerce || !reflect.DeepEqual(sigWin.Params[1].CoerceRegs, []RegKind{RegI64}) {
		t.Fatalf("Win64 8-byte struct must coerce to i64, got %+v", sigWin.Params[1])
	}

	// Verify CallConvGo cleanly decouples under PolicySplitGoFast!
	sigGo := ClassifySignature(winSpec, CallConvGo, PolicySplitGoFast, []Type{pair6}, []Type{pair8})
	if sigGo.UsesCABI {
		t.Fatalf("CallConvGo under PolicySplitGoFast should not force CABI")
	}

	// Verify Wasm32 single-scalar unwrap vs multi-field indirect.
	wasmSpec, _ := target.Resolve("wasip1", "wasm", "")
	wrap := Type{Kind: KindStruct, Size: 4, Align: 4, Fields: []Field{{0, i32}}}
	sigWasm := ClassifySignature(wasmSpec, CallConvC, PolicyUnifiedCABI, []Type{wrap, pair8}, []Type{pair8})
	if sigWasm.Params[0].Kind != PassCoerce || !reflect.DeepEqual(sigWasm.Params[0].CoerceRegs, []RegKind{RegI32}) {
		t.Fatalf("Wasm32 single-field struct should unwrap to i32, got %+v", sigWasm.Params[0])
	}
	if sigWasm.Params[1].Kind != PassIndirect || sigWasm.Return.Kind != RetSRet {
		t.Fatalf("Wasm32 multi-field struct should be indirect/sret, got %+v / %+v", sigWasm.Params[1], sigWasm.Return)
	}
}

func TestEmbedded32Targets(t *testing.T) {
	i32 := Type{Kind: KindInt, Size: 4, Align: 4}
	s8 := Type{Kind: KindStruct, Size: 8, Align: 4, Fields: []Field{{0, i32}, {4, i32}}}
	s12 := Type{Kind: KindStruct, Size: 12, Align: 4, Fields: []Field{{0, i32}, {4, i32}, {8, i32}}}

	armSpec, _ := target.Resolve("", "", "cortex-m4")
	sigArm := ClassifySignature(armSpec, CallConvC, PolicyUnifiedCABI, []Type{s8}, []Type{s8})
	if sigArm.Params[0].Kind != PassCoerce || !reflect.DeepEqual(sigArm.Params[0].CoerceRegs, []RegKind{RegI32, RegI32}) {
		t.Fatalf("ARM32 8B param mismatch: %+v", sigArm.Params[0])
	}
	if sigArm.Return.Kind != RetSRet {
		t.Fatalf("ARM32 8B return expected RetSRet, got %+v", sigArm.Return)
	}

	rvSpec, _ := target.Resolve("", "", "esp32c3")
	sigRV := ClassifySignature(rvSpec, CallConvC, PolicyUnifiedCABI, []Type{s8, s12}, []Type{s8})
	if sigRV.Params[0].Kind != PassCoerce || sigRV.Params[1].Kind != PassIndirect {
		t.Fatalf("RISCV32 params mismatch: %+v", sigRV.Params)
	}
	if sigRV.Return.Kind != RetCoerce || !reflect.DeepEqual(sigRV.Return.CoerceRegs, []RegKind{RegI32, RegI32}) {
		t.Fatalf("RISCV32 8B return mismatch: %+v", sigRV.Return)
	}
}

func TestCallConvStdcall(t *testing.T) {
	if CallConvStdcall.String() != "stdcall" {
		t.Fatalf("CallConvStdcall.String() = %q, want stdcall", CallConvStdcall.String())
	}
	if !UsesCABI(CallConvStdcall, PolicyUnifiedCABI) || !UsesCABI(CallConvStdcall, PolicySplitGoFast) {
		t.Fatalf("CallConvStdcall must always use CABI")
	}
	win32, err := target.Resolve("windows", "386", "")
	if err != nil {
		t.Fatalf("Resolve windows/386: %v", err)
	}
	i32 := Type{Kind: KindInt, Size: 4, Align: 4}
	sig := ClassifySignature(win32, CallConvStdcall, PolicySplitGoFast, []Type{i32, i32}, []Type{i32})
	if sig.CallConv != CallConvStdcall || !sig.UsesCABI || sig.Return.Kind != RetDirect {
		t.Fatalf("unexpected win32 stdcall signature: %+v", sig)
	}
}
