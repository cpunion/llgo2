package coro

import (
	"fmt"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// StackfulTrampoline describes the synthesized pair of helper functions for one
// `go f(args...)` target under native M:N stackful goroutines:
//   - SpawnName (`F$gspawn`): packs args (zero-alloc for 0 args or single pointer arg)
//     and invokes `__llgo2_g_spawn(F$gentry, argPtr)`.
//   - EntryName (`F$gentry`): executes on the new goroutine's stack (inside DWARF EH
//     `__llgo2_coro_call_resume`), unpacks args, calls `F(...)`, and returns 0.
type StackfulTrampoline struct {
	OrigName   string
	SpawnName  string
	EntryName  string
	ParamTypes []hir.TypeID
	ArgPtrType hir.TypeID
	SpawnFunc  *mir.Func
	EntryFunc  *mir.Func
}

func isDirectPointerParam(pkg *hir.Package, tid hir.TypeID) bool {
	if pkg == nil || int(tid) >= len(pkg.Types) || tid == 0 {
		return false
	}
	switch pkg.Types[tid].Kind {
	case hir.TypePointer, hir.TypeUnsafePtr, hir.TypeChan, hir.TypeMap:
		return true
	}
	return false
}

// buildStackfulArgBoxType creates a ptrdata-prefix HIR struct for goroutine spawn
// arguments (pointer-bearing fields sorted first for exact GC scanning).
func buildStackfulArgBoxType(pkg *hir.Package, sym string, pTypes []hir.TypeID, ptrSize int64) (structTid, ptrTid hir.TypeID, totalSize int64, paramFieldIdx []int) {
	type argSlot struct {
		paramIdx int
		tid      hir.TypeID
		size     int64
		align    int64
		hasPtr   bool
	}
	var ptrSlots, scalarSlots []argSlot
	for pi, pt := range pTypes {
		sz, al, hp := typeLayoutInfo(pkg, pt, ptrSize)
		if sz == 0 {
			sz = 1
		}
		if al <= 0 {
			al = 1
		}
		s := argSlot{paramIdx: pi, tid: pt, size: sz, align: al, hasPtr: hp}
		if hp {
			ptrSlots = append(ptrSlots, s)
		} else {
			scalarSlots = append(scalarSlots, s)
		}
	}
	ordered := append(ptrSlots, scalarSlots...)
	paramFieldIdx = make([]int, len(pTypes))
	hirFields := make([]hir.FieldDesc, len(ordered))
	var off int64
	var maxAlign int64 = 1
	var ptrEnd int64
	hasPointers := false
	for fi, s := range ordered {
		if s.align > maxAlign {
			maxAlign = s.align
		}
		off = alignUp(off, s.align)
		hirFields[fi] = hir.FieldDesc{
			Name:   pkg.Intern(fmt.Sprintf("p%d", s.paramIdx)),
			Type:   s.tid,
			Offset: off,
		}
		paramFieldIdx[s.paramIdx] = fi
		if s.hasPtr {
			hasPointers = true
			if off+s.size > ptrEnd {
				ptrEnd = off + s.size
			}
		}
		off += s.size
	}
	totalSize = alignUp(off, maxAlign)
	if totalSize == 0 {
		totalSize = ptrSize
	}
	structTid = hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind:        hir.TypeStruct,
		Name:        pkg.Intern(sym + "$gargs"),
		Size:        totalSize,
		Align:       maxAlign,
		PtrBytes:    ptrEnd,
		HasPointers: hasPointers,
		Fields:      hirFields,
	})
	ptrTid = hir.TypeID(len(pkg.Types))
	pkg.Types = append(pkg.Types, hir.TypeDesc{
		Kind:        hir.TypePointer,
		Size:        ptrSize,
		Align:       ptrSize,
		PtrBytes:    ptrSize,
		HasPointers: true,
		Elem:        structTid,
	})
	return structTid, ptrTid, totalSize, paramFieldIdx
}
