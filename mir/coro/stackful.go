package coro

import (
	"fmt"
	"sort"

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

// LowerStackfulUnit lowers ONLY `OpGoSpawn` sites in a native compilation unit.
// Unlike stackless `LowerUnit`, functions containing channel/select/suspend ops
// are NEVER transformed into `$alloc`/`$resume` heap state machines — they remain
// zero-allocation ordinary native functions that block directly on their M:N stack.
func LowerStackfulUnit(
	funcs []*mir.Func,
	pkg *hir.Package,
	paramTypesBySym map[string][]hir.TypeID,
	resultTypeBySym map[string]hir.TypeID,
	ptrSize int64,
) ([]*mir.Func, []*StackfulTrampoline, error) {
	// Discover every unique OpGoSpawn target symbol in deterministic order.
	spawnTargets := make(map[string][]hir.TypeID)
	var targetOrder []string
	var sampleTarget *mir.Func

	for _, fn := range funcs {
		if sampleTarget == nil {
			sampleTarget = fn
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpGoSpawn || v.AuxSym == "" {
				continue
			}
			sym := v.AuxSym
			if _, seen := spawnTargets[sym]; seen {
				continue
			}
			var pTypes []hir.TypeID
			if known, ok := paramTypesBySym[sym]; ok {
				pTypes = known
			} else {
				args := fn.ValueArgs(mir.ValueID(i))
				nData := len(args)
				if nData > 0 {
					nData-- // strip trailing Mem token
				}
				pTypes = make([]hir.TypeID, nData)
				for k := 0; k < nData; k++ {
					aid := args[k]
					if int(aid) < len(fn.Values) {
						pTypes[k] = fn.Values[aid].Type
					}
				}
			}
			spawnTargets[sym] = pTypes
			targetOrder = append(targetOrder, sym)
		}
	}

	if len(targetOrder) == 0 {
		return funcs, nil, nil
	}
	sort.Strings(targetOrder)

	int32Tid := ensureBasicType(pkg, hir.TypeInt32, 4, 4)
	unsafePtrTid := ensureBasicType(pkg, hir.TypeUnsafePtr, ptrSize, ptrSize)

	tramps := make([]*StackfulTrampoline, 0, len(targetOrder))
	spawnNameBySym := make(map[string]string, len(targetOrder))

	for _, sym := range targetOrder {
		pTypes := spawnTargets[sym]
		rType := resultTypeBySym[sym]

		spawnName := sym + "$gspawn"
		entryName := sym + "$gentry"
		spawnNameBySym[sym] = spawnName

		// Case 1: 0 params -> zero allocation; Case 2: 1 pointer param -> pass directly (zero extra box!).
		directZero := len(pTypes) == 0
		directOnePtr := len(pTypes) == 1 && isDirectPointerParam(pkg, pTypes[0])

		var boxStructTid, boxPtrTid hir.TypeID
		var boxSize int64
		var paramFieldIdx []int

		if !directZero && !directOnePtr {
			boxStructTid, boxPtrTid, boxSize, paramFieldIdx = buildStackfulArgBoxType(pkg, sym, pTypes, ptrSize)
		} else if directOnePtr {
			boxPtrTid = pTypes[0]
		} else {
			boxPtrTid = unsafePtrTid
		}

		// Build F$gspawn(p0, p1, ...):
		sf := mir.NewFunc(spawnName, sampleTarget.Target)
		curMem := mir.ValueID(0)
		var argPtr mir.ValueID
		switch {
		case directZero:
			argPtr = sf.Emit(0, mir.OpConstNil, unsafePtrTid, 0, "", 0, 0)
		case directOnePtr:
			argPtr = sf.Emit(0, mir.OpParam, pTypes[0], 0, "p0", 0, 0)
		default:
			boxPtr := sf.Emit(0, mir.OpHeapAlloc, boxStructTid, boxSize, ".gargs", mir.FlagEscapes, 0, curMem)
			curMem = boxPtr
			for pi, pt := range pTypes {
				pv := sf.Emit(0, mir.OpParam, pt, int64(pi), fmt.Sprintf("p%d", pi), 0, 0)
				fptr := sf.Emit(0, mir.OpFieldAddr, boxStructTid, int64(paramFieldIdx[pi]), "", 0, 0, boxPtr)
				curMem = sf.Emit(0, mir.OpStore, 0, 0, "", 0, 0, fptr, pv, curMem)
			}
			argPtr = boxPtr
		}
		nilEnv := sf.Emit(0, mir.OpConstNil, 0, 0, "", 0, 0)
		entryRef := sf.Emit(0, mir.OpMakeClosure, 0, 0, entryName, 0, 0, nilEnv)
		curMem = sf.Emit(0, mir.OpForeignCall, 0, 0, "__llgo2_g_spawn", mir.FlagNonBlocking, 0, entryRef, argPtr, curMem)
		sf.SetReturn(0, mir.NoValue, curMem)
		if err := mir.Verify(sf); err != nil {
			return nil, nil, fmt.Errorf("mir/coro: verify stackful spawn %s: %w\n%s", spawnName, err, sf.Format())
		}

		// Build F$gentry(argPtr) -> int32:
		ef := mir.NewFunc(entryName, sampleTarget.Target)
		eMem := mir.ValueID(0)
		eArg := ef.Emit(0, mir.OpParam, boxPtrTid, 0, "arg", 0, 0)
		callArgs := make([]mir.ValueID, 0, len(pTypes)+1)
		switch {
		case directZero:
			// no data args
		case directOnePtr:
			callArgs = append(callArgs, eArg)
		default:
			for pi, pt := range pTypes {
				fptr := ef.Emit(0, mir.OpFieldAddr, boxStructTid, int64(paramFieldIdx[pi]), "", 0, 0, eArg)
				lv := ef.Emit(0, mir.OpLoad, pt, 0, "", 0, 0, fptr, eMem)
				callArgs = append(callArgs, lv)
			}
		}
		callArgs = append(callArgs, eMem)
		eMem = ef.Emit(0, mir.OpCall, rType, 0, sym, 0, 0, callArgs...)
		zero := ef.Emit(0, mir.OpConstInt, int32Tid, 0, "", 0, 0)
		ef.SetReturn(0, zero, eMem)
		if err := mir.Verify(ef); err != nil {
			return nil, nil, fmt.Errorf("mir/coro: verify stackful entry %s: %w\n%s", entryName, err, ef.Format())
		}

		tramps = append(tramps, &StackfulTrampoline{
			OrigName:   sym,
			SpawnName:  spawnName,
			EntryName:  entryName,
			ParamTypes: pTypes,
			ArgPtrType: boxPtrTid,
			SpawnFunc:  sf,
			EntryFunc:  ef,
		})
	}

	// Rewrite all OpGoSpawn calls to direct OpCall to F$gspawn.
	for _, fn := range funcs {
		changed := false
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpGoSpawn && v.AuxSym != "" {
				if sname, ok := spawnNameBySym[v.AuxSym]; ok {
					v.Op = mir.OpCall
					v.AuxSym = sname
					changed = true
				}
			}
		}
		if changed {
			if err := mir.Verify(fn); err != nil {
				return nil, nil, fmt.Errorf("mir/coro: verify rewritten %s: %w", fn.Name, err)
			}
		}
	}

	out := make([]*mir.Func, 0, len(funcs)+len(tramps)*2)
	out = append(out, funcs...)
	for _, tr := range tramps {
		out = append(out, tr.SpawnFunc, tr.EntryFunc)
	}
	return out, tramps, nil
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
