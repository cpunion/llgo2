package gcpass

import (
	"testing"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
	"github.com/xgo-dev/llgo2/target"
)

func TestExactTypeBitmapSafepointsAndWBPruning(t *testing.T) {
	spec, _ := target.Resolve("darwin", "arm64", "")
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt, Size: 8, Align: 8}, // 1: int (NoScan)
		{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true}, // 2: *int
		{Kind: hir.TypeString, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true}, // 3: string (word 0 = ptr, word 1 = len)
		{Kind: hir.TypeStruct, Size: 32, Align: 8, PtrBytes: 24, HasPointers: true, Fields: []hir.FieldDesc{ // 4: struct{p *int; s string; n int}
			{Type: 2, Offset: 0},  // word 0 = ptr (bit 0)
			{Type: 3, Offset: 8},  // word 1 = str.ptr (bit 1), word 2 = str.len (0)
			{Type: 1, Offset: 24}, // word 3 = n (0)
		}},
	}

	// 1. Exact bitmap verification: bits 0 and 1 set (0b0011 = 0x3), PtrData = 16!
	desc := ComputeTypeGCDesc(types, 4, 8)
	if desc.NoScan || desc.PtrData != 16 || len(desc.Bitmap) != 1 || desc.Bitmap[0] != 0x3 {
		t.Fatalf("unexpected GCDesc: %+v (want PtrData=16, Bitmap=[0x3])", desc)
	}
	intDesc := ComputeTypeGCDesc(types, 1, 8)
	if !intDesc.NoScan || intDesc.PtrData != 0 {
		t.Fatalf("expected int to be NoScan, got %+v", intDesc)
	}

	// 2. Safepoint liveness & write-barrier pruning.
	fn := mir.NewFunc("demo.gc", spec)
	mem := mir.ValueID(0)
	stackSlot := fn.Emit(0, mir.OpAlloc, 2, 0, "local", 0, 1, mem)
	mem = stackSlot
	heapObj := fn.Emit(0, mir.OpHeapAlloc, 4, 32, "obj", 0, 2, mem)
	mem = heapObj
	ptrVal := fn.Emit(0, mir.OpHeapAlloc, 1, 8, "leaf", 0, 3, mem)
	mem = ptrVal
	// Store 1: stack slot store -> MUST be elided!
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 4, stackSlot, ptrVal, mem)
	// Store 2: scalar int to heap field -> MUST be elided!
	intVal := fn.Emit(0, mir.OpConstInt, 1, 7, "", 0, 5)
	fInt := fn.Emit(0, mir.OpFieldAddr, 4, 2, "", 0, 5, heapObj)
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 5, fInt, intVal, mem)
	// Store 3: pointer to heap field -> MUST require write barrier!
	fPtr := fn.Emit(0, mir.OpFieldAddr, 4, 0, "", 0, 6, heapObj)
	mem = fn.Emit(0, mir.OpStore, 0, 0, "", 0, 6, fPtr, ptrVal, mem)
	// Safepoint call while ptrVal is still live afterwards!
	callID := fn.Emit(0, mir.OpCall, 0, 0, "demo.noop", 0, 7, mem)
	mem = callID
	fn.SetReturn(0, ptrVal, mem)

	spMap := AnalyzeSafepoints(fn, types)
	liveAtCall := spMap.Points[callID]
	foundPtr := false
	for _, lv := range liveAtCall {
		if lv == ptrVal {
			foundPtr = true
		}
	}
	if !foundPtr {
		t.Fatalf("expected ptrVal v%d to be live across safepoint call v%d, got %v", ptrVal, callID, liveAtCall)
	}

	wb := PruneWriteBarriers(fn, types, true)
	if wb.StackStoresElided != 1 || wb.NoScanStoresElided != 1 || wb.HeapPtrBarriers != 1 {
		t.Fatalf("unexpected WB stats: %+v (want stack=1, noscan=1, heapPtr=1)", wb)
	}
	if err := mir.Verify(fn); err != nil {
		t.Fatalf("mir.Verify failed after WB pruning: %v", err)
	}
}

func TestHugeUnsafeCastArrayGCDescNoOOM(t *testing.T) {
	const hugeLen = int64(1 << 28)
	types := []hir.TypeDesc{
		{Kind: hir.TypeInvalid},
		{Kind: hir.TypeInt, Size: 8, Align: 8},
		{Kind: hir.TypePointer, Size: 8, Align: 8, PtrBytes: 8, HasPointers: true},
		{Kind: hir.TypeStruct, Size: 16, Align: 8, PtrBytes: 8, HasPointers: true, Fields: []hir.FieldDesc{
			{Type: 2, Offset: 0},
			{Type: 1, Offset: 8},
		}},
		{Kind: hir.TypeArray, Size: hugeLen * 16, Align: 8, PtrBytes: (hugeLen-1)*16 + 8, HasPointers: true, Elem: 3, Len: hugeLen},
	}
	wantPtrData := (hugeLen-1)*16 + 8
	ptrData, bm0 := ComputeTypeGCInfo64(types, 4, 8)
	if ptrData != wantPtrData {
		t.Fatalf("ComputeTypeGCInfo64 PtrData = %d, want %d", ptrData, wantPtrData)
	}
	// Alternating pointer/scalar words -> bits 0, 2, 4, ..., 62 set = 0x5555555555555555
	const wantBM = uint64(0x5555555555555555)
	if bm0 != wantBM {
		t.Fatalf("ComputeTypeGCInfo64 bm0 = %#x, want %#x", bm0, wantBM)
	}
	desc := ComputeTypeGCDesc(types, 4, 8)
	if desc.NoScan || desc.PtrData != wantPtrData || len(desc.Bitmap) == 0 || desc.Bitmap[0] != wantBM {
		t.Fatalf("ComputeTypeGCDesc unexpected: NoScan=%v PtrData=%d len(bm)=%d bm0=%#x",
			desc.NoScan, desc.PtrData, len(desc.Bitmap), desc.Bitmap[0])
	}
}
