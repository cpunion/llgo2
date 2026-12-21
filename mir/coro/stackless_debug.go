package coro

import (
	"sort"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// origCoroDbgVar captures the source-level identity of a Go formal parameter or
// local variable before promoteUnsafeAllocasForStackless rewrites escaping/
// address-taken OpAllocs into OpHeapAlloc or Per-G dstack OpUnsafeAdd nodes.
type origCoroDbgVar struct {
	vid      mir.ValueID
	name     string
	typ      hir.TypeID
	argIndex uint16 // 1-based Go formal parameter index; 0 for local variables
	line     uint32
	wasAlloc bool
}

// snapshotCoroDebugVars records user-named local variables and formal parameters
// from fn prior to stackless alloca promotion. It is only invoked when
// DebugInfo is enabled so release builds incur zero work or allocations.
func snapshotCoroDebugVars(fn *mir.Func) []origCoroDbgVar {
	if fn == nil || len(fn.Values) == 0 {
		return nil
	}
	nVals := len(fn.Values)

	// Identify which OpAlloc slots hold incoming Go formal parameters by scanning
	// entry-block OpStore(alloc, OpParam(idx)) stores (with full-func fallback,
	// matching cshim_emit.cpp's slotParamIdx detection).
	paramIdxByAlloc := make(map[mir.ValueID]uint16)
	paramStoredIntoNamed := make(map[int64]bool)
	scanStore := func(vid mir.ValueID) {
		v := &fn.Values[vid]
		if v.Op != mir.OpStore || v.ArgLen < 2 {
			return
		}
		args := fn.ValueArgs(vid)
		dst, src := args[0], args[1]
		if int(dst) >= nVals || int(src) >= nVals {
			return
		}
		dv := &fn.Values[dst]
		sv := &fn.Values[src]
		if (dv.Op == mir.OpAlloc || dv.Op == mir.OpHeapAlloc) && sv.Op == mir.OpParam && sv.AuxInt >= 0 {
			if _, exists := paramIdxByAlloc[dst]; !exists {
				paramIdxByAlloc[dst] = uint16(sv.AuxInt + 1)
			}
			if isUserDebugVarName(dv.AuxSym) {
				paramStoredIntoNamed[sv.AuxInt] = true
			}
		}
	}
	if len(fn.Blocks) > 0 {
		for _, vid := range fn.Blocks[0].Values {
			scanStore(vid)
		}
	}
	if len(paramIdxByAlloc) == 0 {
		for i := range fn.Values {
			scanStore(mir.ValueID(i))
		}
	}

	var out []origCoroDbgVar
	for i := range fn.Values {
		v := &fn.Values[i]
		vid := mir.ValueID(i)
		switch v.Op {
		case mir.OpAlloc, mir.OpHeapAlloc:
			if !isUserDebugVarName(v.AuxSym) || v.Type == 0 {
				continue
			}
			out = append(out, origCoroDbgVar{
				vid:      vid,
				name:     v.AuxSym,
				typ:      v.Type,
				argIndex: paramIdxByAlloc[vid],
				line:     v.Line,
				wasAlloc: true,
			})
		case mir.OpParam:
			if !isUserDebugVarName(v.AuxSym) || v.Type == 0 || v.AuxInt < 0 {
				continue
			}
			if paramStoredIntoNamed[v.AuxInt] {
				continue
			}
			out = append(out, origCoroDbgVar{
				vid:      vid,
				name:     v.AuxSym,
				typ:      v.Type,
				argIndex: uint16(v.AuxInt + 1),
				line:     v.Line,
				wasAlloc: false,
			})
		default:
			if (v.Flags&mir.FlagIsMem) != 0 && v.Type == 0 {
				continue
			}
			if !isUserDebugVarName(v.AuxSym) || v.Type == 0 {
				continue
			}
			out = append(out, origCoroDbgVar{
				vid:      vid,
				name:     v.AuxSym,
				typ:      v.Type,
				argIndex: 0,
				line:     v.Line,
				wasAlloc: false,
			})
		}
	}
	return out
}

// buildCoroFrameDbgVars maps snapshotted Go source variables to their exact
// byte offsets inside fl's coroutine frame layout.
//
// It returns:
//   - allVars: every user-named variable residing in the coroutine frame
//     (direct AllocField slots, direct named SpillField slots, heap-promoted
//     indirect SpillField slots, and dstack-promoted indirect slots), for use
//     on F$resume and F$rescoro.
//   - promotedOnly: the subset whose original OpAlloc is no longer present in
//     F$coro (heap/dstack-promoted locals and SSA-only named spills), for use
//     on F$coro without duplicating localAlloc DWARF declarations.
func buildCoroFrameDbgVars(
	orig *mir.Func,
	fl *nativeFrameLayout,
	snap []origCoroDbgVar,
) (allVars []mir.FrameDbgVar, promotedOnly []mir.FrameDbgVar) {
	if orig == nil || fl == nil || len(snap) == 0 {
		return nil, nil
	}
	nVals := len(orig.Values)
	type dedupKey struct {
		name           string
		frameOffset    int64
		indirectOffset int64
		isIndirect     bool
	}
	seenAll := make(map[dedupKey]bool, len(snap))
	seenProm := make(map[dedupKey]bool, len(snap))

	addVar := func(entry mir.FrameDbgVar, isPromoted bool) {
		if entry.FrameOffset < 0 || !isUserDebugVarName(entry.Name) {
			return
		}
		k := dedupKey{
			name:           entry.Name,
			frameOffset:    entry.FrameOffset,
			indirectOffset: entry.IndirectOffset,
			isIndirect:     entry.IsIndirect,
		}
		if !seenAll[k] {
			seenAll[k] = true
			allVars = append(allVars, entry)
		}
		if isPromoted && !seenProm[k] {
			seenProm[k] = true
			promotedOnly = append(promotedOnly, entry)
		}
	}

	for _, dv := range snap {
		if int(dv.vid) >= nVals {
			continue
		}
		curOp := orig.Values[dv.vid].Op

		// 1. Unpromoted OpAlloc stored directly inside *Frame.
		if fidx, ok := fl.AllocField[dv.vid]; ok && int(fidx) < len(fl.Fields) {
			addVar(mir.FrameDbgVar{
				Name:        dv.name,
				Type:        dv.typ,
				FrameOffset: fl.Fields[fidx].Offset,
				ArgIndex:    dv.argIndex,
				Line:        dv.line,
				IsIndirect:  false,
			}, curOp != mir.OpAlloc)
			continue
		}

		// 2. Spilled SSA value (either a promoted OpHeapAlloc/dstack pointer
		//    from an original OpAlloc -> IsIndirect=true, or a direct named
		//    OpParam/SSA value -> IsIndirect=false).
		if fidx, ok := fl.SpillField[dv.vid]; ok && int(fidx) < len(fl.Fields) {
			addVar(mir.FrameDbgVar{
				Name:        dv.name,
				Type:        dv.typ,
				FrameOffset: fl.Fields[fidx].Offset,
				ArgIndex:    dv.argIndex,
				Line:        dv.line,
				IsIndirect:  dv.wasAlloc,
			}, curOp != mir.OpAlloc)
			continue
		}

		// 3. Per-G dstack-promoted OpAlloc rewritten in-place to
		//    OpUnsafeAdd(dsFrame, ConstInt(32+slotOff)) where dsFrame is
		//    saved in the coroutine frame.
		if dv.wasAlloc && curOp == mir.OpUnsafeAdd {
			args := orig.ValueArgs(dv.vid)
			if len(args) >= 2 && int(args[0]) < nVals && int(args[1]) < nVals &&
				orig.Values[args[1]].Op == mir.OpConstInt && orig.Values[args[1]].AuxInt >= 0 {
				dsFrame := args[0]
				if fidx, ok := fl.SpillField[dsFrame]; ok && int(fidx) < len(fl.Fields) {
					addVar(mir.FrameDbgVar{
						Name:           dv.name,
						Type:           dv.typ,
						FrameOffset:    fl.Fields[fidx].Offset,
						IndirectOffset: orig.Values[args[1]].AuxInt,
						ArgIndex:       dv.argIndex,
						Line:           dv.line,
						IsIndirect:     true,
					}, true)
					continue
				}
			}
		}
	}

	sortFrameDbgVars := func(s []mir.FrameDbgVar) {
		sort.Slice(s, func(i, j int) bool {
			ai, aj := s[i].ArgIndex, s[j].ArgIndex
			if (ai > 0) != (aj > 0) {
				return ai > 0
			}
			if ai != aj {
				return ai < aj
			}
			if s[i].FrameOffset != s[j].FrameOffset {
				return s[i].FrameOffset < s[j].FrameOffset
			}
			if s[i].IndirectOffset != s[j].IndirectOffset {
				return s[i].IndirectOffset < s[j].IndirectOffset
			}
			if s[i].Name != s[j].Name {
				return s[i].Name < s[j].Name
			}
			return s[i].Line < s[j].Line
		})
	}
	sortFrameDbgVars(allVars)
	sortFrameDbgVars(promotedOnly)
	return allVars, promotedOnly
}

func withFrameParam(vars []mir.FrameDbgVar, frameParam uint32) []mir.FrameDbgVar {
	if len(vars) == 0 {
		return nil
	}
	out := make([]mir.FrameDbgVar, len(vars))
	copy(out, vars)
	for i := range out {
		out[i].FrameParam = frameParam
	}
	return out
}
