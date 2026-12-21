package pass

import (
	"strings"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// Stack promotion size limits (matching Go's MaxImplicitStackVarSize and
// protecting 512 KiB macOS worker pthread stacks from stack overflow).
const (
	maxStackPromoteBytes = 64 * 1024  // 64 KiB max single promoted object
	maxStackSliceBytes   = 64 * 1024  // 64 KiB max stack-promoted OpSliceMake backing array (matches Go)
	maxFuncStackBudget   = 128 * 1024 // 128 KiB max cumulative promoted bytes per function
)

// computeLoopBlocks returns a boolean slice indicating which basic blocks belong
// to at least one CFG cycle (i.e. can execute more than once in a single call).
func computeLoopBlocks(fn *mir.Func) []bool {
	return mir.ComputeCycleBlocks(fn)
}

// runEscape performs intra-function (with optional cross-package parameter
// no-escape summaries) escape analysis over Flat Arena Go-MIR:
//  1. Tags all allocations whose Go type contains no pointers with FlagNoScan.
//  2. Promotes non-escaping OpHeapAlloc (such as local &T{...} or new(expr)
//     whose address never leaves the function via return, store into escaping
//     memory, loop-carried aliasing, or escaping call) to stack OpAlloc,
//     subject to per-object and per-function stack budgets.
//  3. Tags non-escaping small constant-cap OpSliceMake with FlagStackSlice so
//     the backend lowers them directly to stack alloca (zero heap allocation).
func runEscape(fn *mir.Func, types []hir.TypeDesc, noEscapeMask func(sym string) uint64, retAliasMask func(sym string) uint64, envFieldNoEscapeMask func(sym string) uint64, escSummary func(sym string) FuncEscapeSummary, ifaceEscSummary func(methodName string, numParams int) FuncEscapeSummary, stats *Stats) {
	n := len(fn.Values)
	if n == 0 {
		return
	}

	// Tag NoScan on all stack/heap allocations whose Go type has no GC pointers,
	// and check whether the function contains any escapable candidate ops.
	hasCandidate := false
	for i := range fn.Values {
		v := &fn.Values[i]
		switch v.Op {
		case mir.OpAlloc:
			if int(v.Type) < len(types) && v.Type != 0 && !types[v.Type].HasPointers {
				if v.Flags&mir.FlagNoScan == 0 {
					v.Flags |= mir.FlagNoScan
					stats.NoScanTagged++
				}
			}
			hasCandidate = true
		case mir.OpHeapAlloc:
			if int(v.Type) < len(types) && v.Type != 0 && !types[v.Type].HasPointers {
				if v.Flags&mir.FlagNoScan == 0 {
					v.Flags |= mir.FlagNoScan
					stats.NoScanTagged++
				}
			}
			hasCandidate = true
		case mir.OpSliceMake, mir.OpSliceAppend, mir.OpMapMake, mir.OpMakeInterface,
			mir.OpMakeClosure, mir.OpConvert:
			hasCandidate = true
		}
	}
	if !hasCandidate {
		return
	}

	// Build use lists and block ownership over flat arena values.
	uses := make([][]mir.ValueID, n)
	valBlock := make([]int, n)
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			if int(vid) < n {
				valBlock[vid] = bi
			}
		}
	}
	for i := range fn.Values {
		vid := mir.ValueID(i)
		for _, a := range fn.ValueArgs(vid) {
			if int(a) < n {
				uses[a] = append(uses[a], vid)
			}
		}
	}

	inLoopBlock := computeLoopBlocks(fn)

	// Track values returned directly from any block.
	returned := make([]bool, n)
	for i := range fn.Blocks {
		rv := fn.Blocks[i].RetVal
		if rv != mir.NoValue && int(rv) < n {
			returned[rv] = true
		}
	}

	// Track which OpHeapAlloc and OpSliceMake values escape.
	// Reuse generation-stamped visited arrays across all valueEscapes calls to
	// avoid O(N^2) allocation on large functions (e.g. unicode/strconv inits).
	es := escapeScratch{
		visitedPtr:           make([]uint32, n),
		visitedBoxed:         make([]uint32, n),
		visitedSlot:          make([]uint32, n),
		slotNoPtrOnly:        make([]uint32, n),
		visitedFieldGen:      make([]uint32, n),
		visitedFieldMask:     make([]uint64, n),
		visitedTupleGen:      make([]uint32, n),
		visitedTupleMask:     make([]uint8, n),
		visitedSlotTupleGen:  make([]uint32, n),
		visitedSlotTupleMask: make([]uint8, n),
		inLoopBlock:          inLoopBlock,
		selfAppendID:         mir.NoValue,
		ifaceEscSummary:      ifaceEscSummary,
	}
	var promotedBytes int64
	initialEscapes := make([]bool, n)
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpHeapAlloc && (fn.Values[i].Flags&(mir.FlagInLoop|mir.FlagEscapes)) != 0 {
			initialEscapes[i] = true
		}
	}

	// Promote non-escaping Go 1.22 per-iteration loop variable cells (.cellp):
	// When a loop-declared local variable's address is taken (e.g., passing &g
	// to a non-escaping pointer-receiver method inside a loop), mir/builder
	// emits a block-0 slotPtr ("name.cellp") + initCell + per-iteration cell
	// OpHeapAllocs with FlagEscapes. If NO loaded cell pointer escapes even
	// conservatively with inLoop=true (never stored into another local, closure,
	// heap, phi, or escaping callee), no pointer can outlive or alias across
	// iterations, so all cells collapse into a single stack OpAlloc (0 allocs!).
	if promoteNonEscapingLoopCellPtrs(fn, types, uses, valBlock, returned, &es, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary, initialEscapes, &promotedBytes, stats) {
		// Rebuild use lists since dead loop cell OpHeapAllocs were removed.
		for i := range uses {
			uses[i] = uses[i][:0]
		}
		for bi := range fn.Blocks {
			for _, vid := range fn.Blocks[bi].Values {
				for _, a := range fn.ValueArgs(vid) {
					if int(a) < n {
						uses[a] = append(uses[a], vid)
					}
				}
			}
		}
	}

	// Multi-pass fixed-point over OpHeapAlloc so captured locals stored into a
	// stack-promoted closure .env (promoted in pass 1) promote in pass 2.
	for pass := 0; pass < 3; pass++ {
		passPromoted := 0
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpHeapAlloc {
				continue
			}
			// Never promote allocations already marked escaping (e.g. explicit FlagInLoop/FlagEscapes).
			if initialEscapes[i] {
				v.Flags |= mir.FlagEscapes
				continue
			}
			// Enforce per-object and per-function stack frame size budgets.
			allocSz := v.AuxInt
			if allocSz <= 0 && int(v.Type) < len(types) && v.Type != 0 {
				allocSz = types[v.Type].Size
			}
			if allocSz > maxStackPromoteBytes || promotedBytes+allocSz > maxFuncStackBudget {
				v.Flags |= mir.FlagEscapes
				continue
			}
			inLoop := valBlock[i] < len(inLoopBlock) && inLoopBlock[valBlock[i]]
			if es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, inLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
				v.Flags |= mir.FlagEscapes
				continue
			}
			// Safe to promote to stack OpAlloc!
			v.Op = mir.OpAlloc
			v.Flags &^= mir.FlagEscapes
			v.Flags |= mir.FlagNonNil
			promotedBytes += allocSz
			stats.StackPromoted++
			passPromoted++
		}
		if passPromoted == 0 {
			break
		}
	}
	// Sink any remaining Block-0 escaping OpHeapAlloc (such as branch-local
	// variables declared inside cold `if` / error paths) down to the nearest
	// common dominator of its data uses outside loops so hot fast paths perform
	// zero allocations.
	sinkColdHeapAllocs(fn, inLoopBlock)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpHeapAlloc {
			continue
		}

		// Fused zero-fill append(s, make([]E, n)...): if OpSliceMake's ONLY data use
		// is as the src (args[1]) of a single OpSliceAppendSlice, skip allocating the
		// temporary slice and zero-fill directly in OpSliceAppendSlice (1 alloc total!).
		if v.Op == mir.OpSliceMake {
			vid := mir.ValueID(i)
			dataUses := 0
			onlyAppendSrc := false
			lastU := mir.NoValue
			for _, u := range uses[i] {
				if u == lastU {
					continue
				}
				lastU = u
				uv := &fn.Values[u]
				uargs := fn.ValueArgs(u)
				dataEnd := len(uargs)
				if uv.Op.RequiresMem() && dataEnd > 0 && uargs[dataEnd-1] == vid {
					dataEnd--
				}
				usedAsData := false
				for k := 0; k < dataEnd; k++ {
					if uargs[k] == vid {
						usedAsData = true
						break
					}
				}
				if !usedAsData {
					continue
				}
				dataUses++
				if uv.Op == mir.OpSliceAppendSlice && dataEnd >= 2 && uargs[1] == vid && uargs[0] != vid {
					onlyAppendSrc = true
				} else {
					onlyAppendSrc = false
				}
			}
			if dataUses == 1 && onlyAppendSrc {
				v.Flags |= mir.FlagZeroAppend
				stats.StackPromoted++
				continue
			}

			if v.Flags&(mir.FlagInLoop|mir.FlagEscapes) != 0 {
				continue
			}
			inLoop := valBlock[i] < len(inLoopBlock) && inLoopBlock[valBlock[i]]
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) < 2 {
				continue
			}
			capID := args[1]
			if int(capID) >= n {
				continue
			}
			elemSz := v.AuxInt
			if elemSz <= 0 {
				elemSz = 1
			}
			if fn.Values[capID].Op != mir.OpConstInt {
				// Non-escaping dynamic-cap make([]T, n): 64-byte stack buffer fast path
				// (matching Go 1.25+ variable-size non-escaping slice stack allocation).
				const maxStackDynSliceBytes = 64
				if elemSz > maxStackDynSliceBytes || promotedBytes+maxStackDynSliceBytes > maxFuncStackBudget {
					continue
				}
				if es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, inLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
					continue
				}
				v.Flags |= mir.FlagStackSlice
				promotedBytes += maxStackDynSliceBytes
				stats.StackPromoted++
				continue
			}
			capVal := fn.Values[capID].AuxInt
			if capVal <= 0 || capVal > maxStackSliceBytes || capVal*elemSz > maxStackSliceBytes {
				continue
			}
			totalSz := capVal * elemSz
			if promotedBytes+totalSz > maxFuncStackBudget {
				continue
			}
			if es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, inLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
				continue
			}
			v.Flags |= mir.FlagStackSlice
			promotedBytes += totalSz
			stats.StackPromoted++
			continue
		}

		// Non-escaping append from nil: 64-byte stack buffer fast path (Go 1.25+ / appendstack).
		if v.Op == mir.OpSliceAppend && !returned[i] {
			elemSz := v.AuxInt
			if elemSz > 0 && elemSz <= 64 && promotedBytes+64 <= maxFuncStackBudget {
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) >= 3 && int(args[0]) < n {
					inID := args[0]
					for int(inID) < n && fn.Values[inID].Op == mir.OpConvert {
						cargs := fn.ValueArgs(inID)
						if len(cargs) < 1 {
							break
						}
						inID = cargs[0]
					}
					inSlice := &fn.Values[inID]
					inLoop := valBlock[i] < len(inLoopBlock) && inLoopBlock[valBlock[i]]
					eligible := false
					checkInLoop := inLoop
					if inSlice.Op == mir.OpConstNil {
						eligible = true
					} else if inSlice.Op == mir.OpLoad {
						largs := fn.ValueArgs(inID)
						if len(largs) >= 1 && int(largs[0]) < n && fn.Values[largs[0]].Op == mir.OpAlloc {
							slot := largs[0]
							if valBlock[slot] < len(inLoopBlock) && !inLoopBlock[valBlock[slot]] {
								// Classic `var b []T; for ... { b = append(b, x) }` where slot is
								// only ever written by OpConstNil or this exact OpSliceAppend.
								onlyNilOrSelf := true
								for _, su := range uses[slot] {
									suv := &fn.Values[su]
									if suv.Op == mir.OpStore {
										sargs := fn.ValueArgs(su)
										if len(sargs) >= 2 && sargs[0] == slot {
											svid := sargs[1]
											if svid != mir.ValueID(i) && (int(svid) >= n || fn.Values[svid].Op != mir.OpConstNil || (valBlock[su] < len(inLoopBlock) && inLoopBlock[valBlock[su]])) {
												onlyNilOrSelf = false
												break
											}
										}
									}
								}
								if onlyNilOrSelf {
									eligible = true
									checkInLoop = false
								}
							}
						}
					}
					if eligible {
						es.selfAppendID = mir.ValueID(i)
						escapes := es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, checkInLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary)
						es.selfAppendID = mir.NoValue
						if !escapes {
							v.Flags |= mir.FlagStackAppend
							promotedBytes += 64
							stats.StackPromoted++
						}
					}
				}
			}
			continue
		}

		// Non-escaping small OpMapMake: stack-allocate maps.Map + 1 inline 8-slot Swiss group
		// (matching Go 1.24+ compiler stack-allocated maps, zero heap allocations when <= 8 entries).
		if v.Op == mir.OpMapMake && !returned[i] {
			if v.Flags&(mir.FlagInLoop|mir.FlagEscapes) == 0 {
				inLoop := valBlock[i] < len(inLoopBlock) && inLoopBlock[valBlock[i]]
				if !inLoop && promotedBytes+256 <= maxFuncStackBudget {
					margs := fn.ValueArgs(mir.ValueID(i))
					// Only stack-allocate 0-hint maps or small constant/dynamic hints:
					// if hint > 8 at runtime, makemap_stack still reuses stack maps.Map and allocates
					// the heap directory directly (saving 1 alloc), while hint <= 8 does 0 allocs!
					hintOK := len(margs) < 2 // 0-hint: args = [mem]
					if !hintOK {
						hid := margs[0]
						if int(hid) < n && fn.Values[hid].Op == mir.OpConstInt {
							hv := fn.Values[hid].AuxInt
							hintOK = hv >= 0 && hv <= 8
						}
					}
					if hintOK && !es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, false, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
						v.Flags |= mir.FlagStackMap
						promotedBytes += 256
						stats.StackPromoted++
					}
				}
			}
			continue
		}

		// Stack-boxed non-escaping concrete-to-interface conversion (0 heap alloc!):
		if v.Op == mir.OpMakeInterface && v.AuxInt >= 0 {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 1 && int(args[0]) < n {
				srcTid := fn.Values[args[0]].Type
				var boxSz int64 = 8
				if int(srcTid) < len(types) && srcTid != 0 {
					if types[srcTid].Kind == hir.TypePointer || types[srcTid].Kind == hir.TypeUnsafePtr {
						continue // Pointer boxing already stores pointer directly (0 alloc).
					}
					if types[srcTid].Size > 0 {
						boxSz = types[srcTid].Size
					}
				}
				inLoop := valBlock[i] < len(inLoopBlock) && inLoopBlock[valBlock[i]]
				if boxSz <= maxStackPromoteBytes && promotedBytes+boxSz <= maxFuncStackBudget &&
					!es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, inLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
					v.Flags |= mir.FlagStackBox
					promotedBytes += boxSz
					stats.StackPromoted++
				}
			}
			continue
		}

		// Zero-copy string([]byte) & stack-promoted []byte("const"):
		if v.Op == mir.OpConvert && int(v.Type) < len(types) && v.Type != 0 {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 1 && int(args[0]) < n {
				srcV := &fn.Values[args[0]]
				dstTd := types[v.Type]
				srcTd := hir.TypeDesc{}
				if int(srcV.Type) < len(types) {
					srcTd = types[srcV.Type]
				}
				// Case A: []byte -> string (NOT []rune -> string) used only in immediate read-only ops or single non-escaping call.
				if dstTd.Kind == hir.TypeString && srcTd.Kind == hir.TypeSlice &&
					int(srcTd.Elem) < len(types) && types[srcTd.Elem].Kind == hir.TypeUint8 {
					vid := mir.ValueID(i)
					if !returned[i] && len(uses[i]) > 0 {
						canZeroCopy := true
						for _, u := range uses[i] {
							uv := &fn.Values[u]
							switch uv.Op {
							case mir.OpCmpEq, mir.OpCmpNeq, mir.OpCmpLt, mir.OpCmpLeq, mir.OpCmpGt, mir.OpCmpGeq,
								mir.OpStringEq, mir.OpStringLen, mir.OpSliceIndex, mir.OpMapGet:
								// Immediate read-only consumer in same expression: zero-copy view is safe!
							case mir.OpCall:
								// Safe when this string is only consumed by this single non-escaping call
								// and the source []byte is not also passed to the same call.
								if len(uses[i]) != 1 {
									canZeroCopy = false
									break
								}
								uargs := fn.ValueArgs(u)
								dataEnd := len(uargs)
								if uv.Op.RequiresMem() && dataEnd > 0 {
									dataEnd--
								}
								mask := builtinNoEscapeParamMask(uv.AuxSym)
								if noEscapeMask != nil {
									mask |= noEscapeMask(uv.AuxSym)
								}
								for k := 0; k < dataEnd; k++ {
									if uargs[k] == args[0] {
										canZeroCopy = false
										break
									}
									if uargs[k] == vid && (k >= 64 || (mask&(uint64(1)<<uint(k))) == 0) {
										canZeroCopy = false
										break
									}
								}
							default:
								canZeroCopy = false
							}
							if !canZeroCopy {
								break
							}
						}
						if canZeroCopy {
							v.Flags |= mir.FlagStackSlice
							stats.StackPromoted++
							continue
						}
					}
				}
				// Case B: []byte(s) non-escaping string -> []byte conversion:
				// 1. Read-only uses (direct reads, copy/append src, or ReadOnlyMask callee params):
				//    zero-copy alias to string backing bytes (FlagZeroCopyBytes, 0 alloc, 0 copy).
				// 2. Otherwise constant small strings use exact stack copy; dynamic strings use a
				//    32-byte stack buffer fast path (matching Go runtime.stringtoslicebyte(&tmpBuf, s)).
				if dstTd.Kind == hir.TypeSlice && int(dstTd.Elem) < len(types) && types[dstTd.Elem].Kind == hir.TypeUint8 &&
					srcTd.Kind == hir.TypeString {
					vid := mir.ValueID(i)
					if !returned[i] && len(uses[i]) > 0 {
						allRO := true
						for _, u := range uses[i] {
							uv := &fn.Values[u]
							uargs := fn.ValueArgs(u)
							dataEnd := len(uargs)
							if uv.Op.RequiresMem() && dataEnd > 0 && uargs[dataEnd-1] == vid {
								dataEnd--
							}
							usedAsData := false
							for k := 0; k < dataEnd; k++ {
								if uargs[k] == vid {
									usedAsData = true
									break
								}
							}
							if !usedAsData {
								continue
							}
							switch uv.Op {
							case mir.OpSliceIndex, mir.OpStringLen, mir.OpSliceCap, mir.OpNilCheck, mir.OpCmpEq, mir.OpCmpNeq:
							case mir.OpCopy, mir.OpSliceAppendSlice:
								if dataEnd < 2 || uargs[0] == vid {
									allRO = false
								}
							case mir.OpCall, mir.OpForeignCall:
								var roMask uint64
								if escSummary != nil {
									roMask = escSummary(uv.AuxSym).ReadOnlyMask
								}
								for k := 0; k < dataEnd; k++ {
									if uargs[k] == vid && (k >= 64 || (roMask&(uint64(1)<<uint(k))) == 0) {
										allRO = false
										break
									}
								}
							case mir.OpIfaceInvoke:
								var roMask uint64
								if ifaceEscSummary != nil {
									roMask = ifaceEscSummary(uv.AuxSym, dataEnd).ReadOnlyMask
								}
								for k := 0; k < dataEnd; k++ {
									if uargs[k] == vid && (k >= 64 || (roMask&(uint64(1)<<uint(k))) == 0) {
										allRO = false
										break
									}
								}
							default:
								allRO = false
							}
							if !allRO {
								break
							}
						}
						if allRO {
							v.Flags |= mir.FlagZeroCopyBytes
							stats.StackPromoted++
							continue
						}
					}
					inLoop := valBlock[i] < len(inLoopBlock) && inLoopBlock[valBlock[i]]
					if srcV.Op == mir.OpConstString && len(srcV.AuxSym) > 0 && len(srcV.AuxSym) <= maxStackSliceBytes {
						totalSz := int64(len(srcV.AuxSym))
						if promotedBytes+totalSz <= maxFuncStackBudget &&
							!es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, inLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
							v.Flags |= mir.FlagStackSlice
							promotedBytes += totalSz
							stats.StackPromoted++
						}
					} else if promotedBytes+32 <= maxFuncStackBudget &&
						!es.valueEscapes(fn, types, mir.ValueID(i), uses, returned, inLoop, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
						v.Flags |= mir.FlagStackSlice
						promotedBytes += 32
						stats.StackPromoted++
					}
				}
			}
		}
	}
}

type escapeNode struct {
	id            mir.ValueID
	isSlot        bool  // true if node is a local stack slot holding the tracked pointer
	noPtrOnly     bool  // true if tracked pointer is stored inside an interface box (PtrNoEscapeMask insufficient)
	fieldIdx      int32 // >=0 if tracked pointer is stored only in fieldIdx of slot; -1 = whole slot
	tupleSlotMask uint8 // non-zero bitmask (bits 0..3) when only specific tuple slots carry our pointer
}

// isLoopLocalDominatedSlot returns true iff local stack slot `slot` (OpAlloc) has
// `storeID` as its ONLY store in the function and every other data use is an
// OpLoad strictly dominated by `storeID` (same block strictly after `storeID`, or
// a block strictly dominated by `storeID`'s block — covering multi-block if/else/switch
// bodies inside loops with zero cross-iteration aliasing).
func isLoopLocalDominatedSlot(fn *mir.Func, dt **mir.DomTree, slot, storeID mir.ValueID, slotUses []mir.ValueID) bool {
	if int(storeID) >= len(fn.Values) {
		return false
	}
	sblk := fn.Values[storeID].Block
	if int(sblk) >= len(fn.Blocks) {
		return false
	}
	bvals := fn.Blocks[sblk].Values
	storePos := -1
	for idx, vid := range bvals {
		if vid == storeID {
			storePos = idx
			break
		}
	}
	if storePos < 0 {
		return false
	}
	for _, uid := range slotUses {
		if uid == storeID {
			continue
		}
		uv := &fn.Values[uid]
		uargs := fn.ValueArgs(uid)
		// Ignore trailing Mem-token-only uses of OpAlloc.
		if uv.Op.RequiresMem() && len(uargs) > 0 && uargs[len(uargs)-1] == slot {
			usedAsData := false
			for k := 0; k < len(uargs)-1; k++ {
				if uargs[k] == slot {
					usedAsData = true
					break
				}
			}
			if !usedAsData {
				continue
			}
		}
		if uv.Op != mir.OpLoad || len(uargs) < 1 || uargs[0] != slot {
			return false
		}
		if uv.Block == sblk {
			loadPos := -1
			for idx := storePos + 1; idx < len(bvals); idx++ {
				if bvals[idx] == uid {
					loadPos = idx
					break
				}
			}
			if loadPos < 0 {
				return false
			}
			continue
		}
		if *dt == nil {
			*dt = mir.ComputeDomTree(fn)
		}
		if !(*dt).Dominates(sblk, uv.Block) {
			return false
		}
	}
	return true
}

type escapeScratch struct {
	visitedPtr           []uint32
	visitedBoxed         []uint32
	visitedSlot          []uint32
	slotNoPtrOnly        []uint32
	visitedFieldGen      []uint32
	visitedFieldMask     []uint64
	visitedTupleGen      []uint32
	visitedTupleMask     []uint8
	visitedSlotTupleGen  []uint32
	visitedSlotTupleMask []uint8
	inLoopBlock          []bool
	selfAppendID         mir.ValueID
	ifaceEscSummary      func(methodName string, numParams int) FuncEscapeSummary
	domTree              *mir.DomTree
	gen                  uint32
	stack                []escapeNode
}

func (es *escapeScratch) valueEscapes(fn *mir.Func, types []hir.TypeDesc, root mir.ValueID, uses [][]mir.ValueID, returned []bool, inLoop bool, noEscapeMask func(sym string) uint64, retAliasMask func(sym string) uint64, envFieldNoEscapeMask func(sym string) uint64, escSummary func(sym string) FuncEscapeSummary) bool {
	es.gen++
	g := es.gen
	if g == 0 {
		for i := range es.visitedPtr {
			es.visitedPtr[i] = 0
			es.visitedBoxed[i] = 0
			es.visitedSlot[i] = 0
			es.slotNoPtrOnly[i] = 0
			es.visitedFieldGen[i] = 0
			es.visitedFieldMask[i] = 0
			es.visitedTupleGen[i] = 0
			es.visitedTupleMask[i] = 0
			es.visitedSlotTupleGen[i] = 0
			es.visitedSlotTupleMask[i] = 0
		}
		es.gen = 1
		g = 1
	}
	es.stack = append(es.stack[:0], escapeNode{id: root, isSlot: false, fieldIdx: -1})
	es.visitedPtr[root] = g

	pushPtr := func(id mir.ValueID, noPtrOnly bool) {
		if noPtrOnly {
			if es.visitedBoxed[id] != g {
				es.visitedBoxed[id] = g
				es.stack = append(es.stack, escapeNode{id: id, isSlot: false, noPtrOnly: true, fieldIdx: -1})
			}
			return
		}
		if es.visitedPtr[id] != g {
			es.visitedPtr[id] = g
			es.stack = append(es.stack, escapeNode{id: id, isSlot: false, fieldIdx: -1})
		}
	}
	push := func(id mir.ValueID, isSlot bool, fieldIdx int32) {
		if isSlot {
			if es.visitedSlot[id] == g {
				return
			}
			if fieldIdx >= 0 && fieldIdx < 64 {
				bit := uint64(1) << uint(fieldIdx)
				if es.visitedFieldGen[id] == g && (es.visitedFieldMask[id]&bit) != 0 {
					return
				}
				if es.visitedFieldGen[id] != g {
					es.visitedFieldGen[id] = g
					es.visitedFieldMask[id] = 0
				}
				es.visitedFieldMask[id] |= bit
				es.stack = append(es.stack, escapeNode{id: id, isSlot: true, fieldIdx: fieldIdx})
				return
			}
			es.visitedSlot[id] = g
			es.stack = append(es.stack, escapeNode{id: id, isSlot: true, fieldIdx: -1})
		} else {
			pushPtr(id, false)
		}
	}
	pushTuple := func(id mir.ValueID, slotMask uint8) {
		if slotMask == 0 {
			push(id, false, -1)
			return
		}
		if es.visitedPtr[id] == g {
			return
		}
		if es.visitedTupleGen[id] == g && (es.visitedTupleMask[id]&slotMask) == slotMask {
			return
		}
		if es.visitedTupleGen[id] != g {
			es.visitedTupleGen[id] = g
			es.visitedTupleMask[id] = 0
		}
		newBits := slotMask &^ es.visitedTupleMask[id]
		es.visitedTupleMask[id] |= newBits
		es.stack = append(es.stack, escapeNode{id: id, isSlot: false, fieldIdx: -1, tupleSlotMask: newBits})
	}
	pushSlotTuple := func(id mir.ValueID, slotMask uint8) {
		if slotMask == 0 {
			push(id, true, -1)
			return
		}
		if es.visitedSlot[id] == g {
			return
		}
		if es.visitedSlotTupleGen[id] == g && (es.visitedSlotTupleMask[id]&slotMask) == slotMask {
			return
		}
		if es.visitedSlotTupleGen[id] != g {
			es.visitedSlotTupleGen[id] = g
			es.visitedSlotTupleMask[id] = 0
		}
		newBits := slotMask &^ es.visitedSlotTupleMask[id]
		es.visitedSlotTupleMask[id] |= newBits
		es.stack = append(es.stack, escapeNode{id: id, isSlot: true, fieldIdx: -1, tupleSlotMask: newBits})
	}

	for len(es.stack) > 0 {
		cur := es.stack[len(es.stack)-1]
		es.stack = es.stack[:len(es.stack)-1]
		if !cur.isSlot && returned[cur.id] {
			return true
		}
		for _, u := range uses[cur.id] {
			uv := &fn.Values[u]
			args := fn.ValueArgs(u)
			if cur.isSlot {
				// Any load of a pointer-containing value from a slot holding our pointer
				// yields a copy of the pointer; loading a pure scalar field (e.g. v.Tag int)
				// cannot carry a GC pointer.
				if uv.Op == mir.OpLoad && len(args) >= 1 && args[0] == cur.id {
					if uv.Type != 0 && int(uv.Type) < len(types) && !types[uv.Type].HasPointers && types[uv.Type].Kind != hir.TypeUintptr {
						continue
					}
					if cur.tupleSlotMask != 0 && es.slotNoPtrOnly[cur.id] != g {
						pushTuple(u, cur.tupleSlotMask)
					} else {
						pushPtr(u, es.slotNoPtrOnly[cur.id] == g)
					}
					continue
				}
				// Storing into the slot overwrites it; does not escape our pointer.
				if uv.Op == mir.OpStore && len(args) >= 1 && args[0] == cur.id {
					continue
				}
				// Interior field address of a stack struct/env slot is itself a sub-slot;
				// skip unrelated fields when our pointer is known to live only in cur.fieldIdx or cur.tupleSlotMask.
				if uv.Op == mir.OpFieldAddr && len(args) >= 1 && args[0] == cur.id {
					if cur.fieldIdx >= 0 && int32(uv.AuxInt) != cur.fieldIdx {
						continue
					}
					if cur.tupleSlotMask != 0 && uv.AuxInt >= 0 && uv.AuxInt < 4 && (cur.tupleSlotMask&(uint8(1)<<uint(uv.AuxInt))) == 0 {
						continue
					}
					if es.slotNoPtrOnly[cur.id] == g && es.slotNoPtrOnly[u] != g {
						es.slotNoPtrOnly[u] = g
						es.visitedSlot[u] = 0
					}
					push(u, true, -1)
					continue
				}
				// Building a closure from a stack-promoted .env slot does not escape captured
				// pointers stored inside field f if the closure body does not escape field f
				// and the closure value itself does not escape (including across loop iterations)!
				if uv.Op == mir.OpMakeClosure && len(args) >= 1 && args[0] == cur.id {
					fieldSafe := false
					if cur.fieldIdx >= 1 && cur.fieldIdx < 64 && envFieldNoEscapeMask != nil {
						fieldSafe = (envFieldNoEscapeMask(uv.AuxSym) & (uint64(1) << uint(cur.fieldIdx))) != 0
					} else if noEscapeMask != nil {
						fieldSafe = (noEscapeMask(uv.AuxSym) & 1) != 0
					}
					if !fieldSafe {
						return true
					}
					push(u, false, -1)
					continue
				}
				// Passing a stack slot's address (&slot) to a call whose NoEscapeMask proves
				// neither &slot nor *slot escapes keeps pointers stored inside slot on stack!
				if uv.Op == mir.OpCall || uv.Op == mir.OpForeignCall {
					dataEnd := len(args)
					if uv.Op.RequiresMem() && dataEnd > 0 {
						dataEnd--
					}
					mask := builtinNoEscapeParamMask(uv.AuxSym)
					if noEscapeMask != nil {
						mask |= noEscapeMask(uv.AuxSym)
					}
					if escSummary != nil {
						mask |= escSummary(uv.AuxSym).NoEscapeMask
					}
					if uv.Op == mir.OpForeignCall && dataEnd > 0 && dataEnd <= 64 &&
						strings.HasPrefix(uv.AuxSym, "_llgo2__cgo_") && strings.Contains(uv.AuxSym, "_C2func_") {
						mask |= uint64(1) << uint(dataEnd-1)
					}
					slotEsc := false
					for k := 0; k < dataEnd; k++ {
						if args[k] == cur.id && (k >= 64 || (mask&(uint64(1)<<uint(k))) == 0) {
							slotEsc = true
							break
						}
					}
					if !slotEsc {
						continue
					}
				}
				// Passing a stack slot's address (&slot) to a closed-world non-escaping interface method.
				if uv.Op == mir.OpIfaceInvoke && es.ifaceEscSummary != nil {
					dataEnd := len(args)
					if uv.Op.RequiresMem() && dataEnd > 0 {
						dataEnd--
					}
					mask := es.ifaceEscSummary(uv.AuxSym, dataEnd).NoEscapeMask
					if mask != 0 {
						slotEsc := false
						for k := 0; k < dataEnd; k++ {
							if args[k] == cur.id && (k >= 64 || (mask&(uint64(1)<<uint(k))) == 0) {
								slotEsc = true
								break
							}
						}
						if !slotEsc {
							continue
						}
					}
				}
				// Passing the slot's address anywhere else escapes whatever is stored in it.
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			}

			switch uv.Op {
			case mir.OpLoad, mir.OpNilCheck, mir.OpSliceIndex, mir.OpStringLen, mir.OpSliceCap, mir.OpCopy,
				mir.OpClear, mir.OpCmpEq, mir.OpCmpNeq,
				mir.OpMapGet, mir.OpMapDelete, mir.OpMapLen, mir.OpMapIterInit:
				// Reading contents, length/cap, nil-checking, clearing, comparing, copying,
				// or querying/deleting/iterating a map never escapes the handle or key.
				continue
			case mir.OpStore:
				// Store(dst, val, mem): using cur as dst does NOT escape cur;
				// storing cur as val DOES escape cur unless dst is a known local stack slot
				// AND the allocation is not inside a loop (where storing into a local slot
				// could keep the pointer alive across iterations, aliasing a reused stack slot!).
				if len(args) >= 2 && args[1] == cur.id {
					dst := args[0]
					if inLoop {
						// Sound loop-local single-block slot rule: if dst is a pure local OpAlloc
						// whose ONLY store is this instruction u and every other use is an OpLoad
						// strictly after u in the same basic block, dst cannot carry a pointer
						// across loop iterations (zero cross-iteration aliasing).
						if int(dst) < len(fn.Values) && fn.Values[dst].Op == mir.OpAlloc &&
							isLoopLocalDominatedSlot(fn, &es.domTree, dst, u, uses[dst]) {
							if cur.noPtrOnly && es.slotNoPtrOnly[dst] != g {
								es.slotNoPtrOnly[dst] = g
								es.visitedSlot[dst] = 0
							}
							push(dst, true, -1)
							continue
						}
						return true
					}
					// Preserve exact single-level struct/env field index so storing into env.field_k
					// checks per-field closure capture escape instead of coarse whole-env escape!
					if int(dst) < len(fn.Values) && fn.Values[dst].Op == mir.OpFieldAddr {
						fargs := fn.ValueArgs(dst)
						if len(fargs) > 0 && int(fargs[0]) < len(fn.Values) && fn.Values[fargs[0]].Op == mir.OpAlloc {
							fidx := int32(fn.Values[dst].AuxInt)
							if fidx >= 0 && fidx < 64 {
								if cur.noPtrOnly && es.slotNoPtrOnly[fargs[0]] != g {
									es.slotNoPtrOnly[fargs[0]] = g
									es.visitedSlot[fargs[0]] = 0
									es.visitedFieldGen[fargs[0]] = 0
								}
								push(fargs[0], true, fidx)
								continue
							}
						}
					}
					for int(dst) < len(fn.Values) && fn.Values[dst].Op == mir.OpFieldAddr {
						fargs := fn.ValueArgs(dst)
						if len(fargs) == 0 {
							break
						}
						dst = fargs[0]
					}
					if int(dst) < len(fn.Values) && fn.Values[dst].Op == mir.OpAlloc {
						if cur.noPtrOnly && es.slotNoPtrOnly[dst] != g {
							es.slotNoPtrOnly[dst] = g
							es.visitedSlot[dst] = 0
						}
						if cur.tupleSlotMask != 0 && dst == args[0] && !cur.noPtrOnly {
							pushSlotTuple(dst, cur.tupleSlotMask)
						} else {
							push(dst, true, -1)
						}
						continue
					}
					return true
				}
				continue
			case mir.OpFieldAddr, mir.OpSliceSub, mir.OpSliceElemAddr,
				mir.OpUnsafeAdd, mir.OpUnsafeSlice, mir.OpUnsafeData, mir.OpUnsafeString:
				// If cur is only passed as the trailing Mem token (OpUnsafeSlice/OpUnsafeString), ignore.
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id && args[0] != cur.id {
					continue
				}
				// Derived interior pointer, subslice, or unsafe slice/string view: follow its uses transitively.
				pushPtr(u, cur.noPtrOnly)
				continue
			case mir.OpConvert:
				// Pointer-to-pointer conversions (e.g. *T -> unsafe.Pointer -> *U)
				// preserve pointer tracking without escaping unless converted to uintptr
				// or passed to an escaping sink. Copying []byte<->string conversions
				// never retain the source backing buffer unless marked zero-copy.
				if uv.Type != 0 && int(uv.Type) < len(types) {
					dk := types[uv.Type].Kind
					if dk == hir.TypePointer || dk == hir.TypeUnsafePtr {
						pushPtr(u, cur.noPtrOnly)
						continue
					}
					srcTid := fn.Values[cur.id].Type
					if srcTid != 0 && int(srcTid) < len(types) {
						sk := types[srcTid].Kind
						if dk == hir.TypeString && sk == hir.TypeSlice {
							if (uv.Flags & mir.FlagStackSlice) != 0 {
								pushPtr(u, cur.noPtrOnly)
							}
							continue
						}
						if dk == hir.TypeSlice && sk == hir.TypeString {
							if (uv.Flags & mir.FlagZeroCopyBytes) != 0 {
								pushPtr(u, cur.noPtrOnly)
							}
							continue
						}
					}
				}
				return true
			case mir.OpSliceAppendSlice:
				// append(dst, src..., mem) copies elements out of src (args[1]) without
				// retaining src's backing array pointer. Only dst (args[0]) flows to result u.
				if len(args) >= 2 && args[0] != cur.id {
					continue
				}
				if len(args) >= 1 && args[0] == cur.id && !cur.isSlot {
					pushPtr(u, cur.noPtrOnly)
					continue
				}
				return true
			case mir.OpPhi:
				if (uv.Flags & mir.FlagIsMem) != 0 {
					continue
				}
				if inLoop {
					return true
				}
				pushPtr(u, cur.noPtrOnly)
				continue
			case mir.OpMakeInterface:
				// Boxing into an interface stores cur inside the interface box (content level):
				// a PtrNoEscapeMask-only callee may still leak boxed content (e.g. binary.Write
				// leaking a boxed []byte via w.Write), so require full NoEscapeMask downstream.
				if len(args) >= 1 && args[0] == cur.id {
					pushPtr(u, true)
					continue
				}
				continue
			case mir.OpTypeAssert:
				// Type assertion x.(T) / v, ok := x.(T): if cur is only trailing Mem, ignore.
				if len(args) > 0 && args[len(args)-1] == cur.id && args[0] != cur.id {
					continue
				}
				// Extracting a non-pointer value (e.g. int, bool, uint64, scalar struct) copies
				// by value and never retains the interface box pointer!
				assertTid := uv.Type
				if int(assertTid) < len(types) && assertTid != 0 {
					td := types[assertTid]
					if td.Kind == hir.TypeTuple && len(td.Fields) > 0 {
						assertTid = td.Fields[0].Type
					}
					if int(assertTid) < len(types) && assertTid != 0 && !types[assertTid].HasPointers && types[assertTid].Kind != hir.TypeUintptr {
						continue
					}
				}
				pushPtr(u, cur.noPtrOnly)
				continue
			case mir.OpExtractTuple, mir.OpFieldExtract:
				// Follow extracted pointer/interface/slice element from a tuple or value struct.
				if len(args) >= 1 && args[0] == cur.id {
					if uv.Op == mir.OpExtractTuple && cur.tupleSlotMask != 0 {
						if uv.AuxInt >= 0 && uv.AuxInt < 4 && (cur.tupleSlotMask&(uint8(1)<<uint(uv.AuxInt))) == 0 {
							continue
						}
					}
					if uv.Type != 0 && int(uv.Type) < len(types) && !types[uv.Type].HasPointers && types[uv.Type].Kind != hir.TypeUintptr {
						continue
					}
					pushPtr(u, cur.noPtrOnly)
					continue
				}
				continue
			case mir.OpPackTuple:
				var slotMask uint8
				dataEnd := len(args)
				if uv.Op.RequiresMem() && dataEnd > 0 {
					dataEnd--
				}
				overflow := false
				for k := 0; k < dataEnd; k++ {
					if args[k] == cur.id {
						if k < 4 {
							slotMask |= uint8(1) << uint(k)
						} else {
							overflow = true
						}
					}
				}
				if overflow || cur.noPtrOnly {
					pushPtr(u, cur.noPtrOnly)
				} else if slotMask != 0 {
					pushTuple(u, slotMask)
				}
				continue
			case mir.OpCall, mir.OpForeignCall:
				// Exclude trailing Mem token from data argument scan.
				dataEnd := len(args)
				if uv.Op.RequiresMem() && dataEnd > 0 {
					dataEnd--
				}
				mask := builtinNoEscapeParamMask(uv.AuxSym)
				if noEscapeMask != nil {
					mask |= noEscapeMask(uv.AuxSym)
				}
				retMask := builtinRetAliasParamMask(uv.AuxSym)
				if retAliasMask != nil {
					retMask |= retAliasMask(uv.AuxSym)
				}
				var sum FuncEscapeSummary
				if escSummary != nil {
					sum = escSummary(uv.AuxSym)
					mask |= sum.NoEscapeMask
					retMask |= sum.RetAliasMask
				}
				// ADR-09 direct C2func errno out-pointer (last data arg) never escapes.
				if uv.Op == mir.OpForeignCall && dataEnd > 0 && dataEnd <= 64 &&
					strings.HasPrefix(uv.AuxSym, "_llgo2__cgo_") && strings.Contains(uv.AuxSym, "_C2func_") {
					mask |= uint64(1) << uint(dataEnd-1)
				}
				// PtrNoEscapeMask (derefs >= 1): valid for direct pointer objects (isSlot == false)
				// whose own address is passed to a callee that only leaks dereferenced content.
				ptrOnlyMask := sum.PtrNoEscapeMask
				escapesInCall := false
				flowsToRet := false
				var retSlotBits uint8
				retSlotUnknown := false
				for k := 0; k < dataEnd; k++ {
					if args[k] != cur.id {
						continue
					}
					if k < 64 && (mask&(uint64(1)<<uint(k))) != 0 {
						continue
					}
					if !cur.noPtrOnly && k < 64 && (ptrOnlyMask&(uint64(1)<<uint(k))) != 0 {
						continue
					}
					if !inLoop && k < 64 && (retMask&(uint64(1)<<uint(k))) != 0 {
						flowsToRet = true
						bit := uint64(1) << uint(k)
						var matched uint8
						for r := 0; r < 4; r++ {
							if (sum.RetSlotMask[r] & bit) != 0 {
								matched |= uint8(1) << uint(r)
							}
						}
						if matched != 0 {
							retSlotBits |= matched
						} else {
							retSlotUnknown = true
						}
						continue
					}
					escapesInCall = true
					break
				}
				if !escapesInCall {
					if flowsToRet {
						if retSlotUnknown || retSlotBits == 0 || cur.noPtrOnly {
							pushPtr(u, cur.noPtrOnly)
						} else {
							pushTuple(u, retSlotBits)
						}
					}
					continue
				}
				return true
			case mir.OpMakeClosure:
				// Closure {code=@AuxSym, env=args[0]} does not escape the .env struct itself
				// if the closure body AuxSym does not escape .env (bit 0 or bit 63) and the
				// closure value itself does not escape (checked with inLoop preserved).
				if len(args) >= 1 && args[0] == cur.id {
					var cmask uint64
					if noEscapeMask != nil {
						cmask |= noEscapeMask(uv.AuxSym)
					}
					if escSummary != nil {
						cmask |= escSummary(uv.AuxSym).NoEscapeMask
					}
					if (cmask & ((uint64(1) << 0) | (uint64(1) << 63))) == 0 {
						return true
					}
					pushPtr(u, cur.noPtrOnly)
					continue
				}
				continue
			case mir.OpCallClosure:
				// Calling closure args[0](args[1:]...) does not escape the callee closure args[0] itself.
				// When runDevirt resolved uv.AuxSym, also honor the closure body's escape summary on args[1:]!
				dataEnd := len(args)
				if uv.Op.RequiresMem() && dataEnd > 0 {
					dataEnd--
				}
				var cmask, cretMask, cptrMask uint64
				if uv.AuxSym != "" {
					if noEscapeMask != nil {
						cmask |= noEscapeMask(uv.AuxSym)
					}
					if retAliasMask != nil {
						cretMask |= retAliasMask(uv.AuxSym)
					}
					if escSummary != nil {
						cs := escSummary(uv.AuxSym)
						cmask |= cs.NoEscapeMask
						cretMask |= cs.RetAliasMask
						cptrMask |= cs.PtrNoEscapeMask
					}
				}
				escapesInClosure := false
				flowsToRet := false
				for k := 1; k < dataEnd; k++ {
					if args[k] != cur.id {
						continue
					}
					if cur.noPtrOnly {
						cptrMask = 0
					}
					if k < 64 && ((cmask|cptrMask)&(uint64(1)<<uint(k))) != 0 {
						continue
					}
					if !inLoop && k < 64 && (cretMask&(uint64(1)<<uint(k))) != 0 {
						flowsToRet = true
						continue
					}
					escapesInClosure = true
					break
				}
				if !escapesInClosure {
					if flowsToRet {
						pushPtr(u, cur.noPtrOnly)
					}
					continue
				}
				return true
			case mir.OpDeferRun:
				// Dynamic defer push (AuxInt == 2) outside loops runs before function exit!
				if uv.AuxInt == 2 && !inLoop && (int(uv.Block) >= len(es.inLoopBlock) || !es.inLoopBlock[uv.Block]) {
					if len(args) >= 1 && args[0] == cur.id {
						continue
					}
				}
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			case mir.OpSliceAppend:
				// Append to a local non-escaping slice (e.g. `chunks := make([][]byte, 0, 4);
				// chunks = append(chunks, b)` in io.ReadAll): if our tracked slice flows ONLY
				// as args[0] (the destination slice, NOT an element being stored into another
				// slice), trace whether the resulting slice `u` escapes! When append overflows
				// the initial stack backing array, slice_grow_ex copies elements into a new heap
				// buffer and never leaks the stack backing array.
				if len(args) >= 1 && args[0] == cur.id {
					usedAsElem := false
					dataEnd := len(args)
					if uv.Op.RequiresMem() && dataEnd > 0 {
						dataEnd--
					}
					for k := 1; k < dataEnd; k++ {
						if args[k] == cur.id {
							usedAsElem = true
							break
						}
					}
					if !usedAsElem {
						if es.selfAppendID != mir.NoValue && u == es.selfAppendID {
							continue
						}
						if !cur.isSlot {
							push(u, false, -1)
							continue
						}
					}
				}
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			case mir.OpIfaceInvoke:
				dataEnd := len(args)
				if uv.Op.RequiresMem() && dataEnd > 0 {
					dataEnd--
				}
				usedAsData := false
				for k := 0; k < dataEnd; k++ {
					if args[k] == cur.id {
						usedAsData = true
						break
					}
				}
				if !usedAsData {
					continue
				}
				if es.ifaceEscSummary != nil {
					isum := es.ifaceEscSummary(uv.AuxSym, dataEnd)
					safeMask := isum.NoEscapeMask
					if !cur.noPtrOnly {
						safeMask |= isum.PtrNoEscapeMask
					}
					if safeMask != 0 {
						esc := false
						for k := 0; k < dataEnd; k++ {
							if args[k] == cur.id && (k >= 64 || (safeMask&(uint64(1)<<uint(k))) == 0) {
								esc = true
								break
							}
						}
						if !esc {
							continue
						}
					}
				}
				return true
			case mir.OpMapSet:
				// OpMapSet(map, key, val, mem): writing into `map` does not escape the map
				// handle itself (args[0]); keys/values (args[1], args[2]) conservatively escape
				// in case the map grows to heap or is retained elsewhere.
				if len(args) >= 3 && args[0] == cur.id && args[1] != cur.id && args[2] != cur.id {
					continue
				}
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			case mir.OpGoSpawn, mir.OpDeferPush:
				// If cur is ONLY passed as the trailing Mem token, it does not escape!
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			default:
				if uv.Op.RequiresMem() && len(args) > 0 && args[len(args)-1] == cur.id {
					passedAsData := false
					for k := 0; k < len(args)-1; k++ {
						if args[k] == cur.id {
							passedAsData = true
							break
						}
					}
					if !passedAsData {
						continue
					}
				}
				return true
			}
		}
	}
	return false
}

// promoteNonEscapingLoopCellPtrs collapses non-escaping Go 1.22 loop-variable
// indirect cell pointers (name.cellp -> initCell / per-iteration cell) into a
// single block-0 stack OpAlloc whenever every loaded cell pointer is proven not
// to escape (checked with inLoop=true so cross-iteration aliasing is impossible).
func promoteNonEscapingLoopCellPtrs(
	fn *mir.Func,
	types []hir.TypeDesc,
	uses [][]mir.ValueID,
	valBlock []int,
	returned []bool,
	es *escapeScratch,
	noEscapeMask func(sym string) uint64,
	retAliasMask func(sym string) uint64,
	envFieldNoEscapeMask func(sym string) uint64,
	escSummary func(sym string) FuncEscapeSummary,
	initialEscapes []bool,
	promotedBytes *int64,
	stats *Stats,
) bool {
	n := len(fn.Values)
	var dataSub map[mir.ValueID]mir.ValueID
	var memSub map[mir.ValueID]mir.ValueID
	var deadCells map[mir.ValueID]bool

	for i := range fn.Values {
		sv := &fn.Values[i]
		if sv.Op != mir.OpAlloc || valBlock[i] != 0 || !strings.HasSuffix(sv.AuxSym, ".cellp") {
			continue
		}
		slotPtr := mir.ValueID(i)
		if returned[slotPtr] || sv.ArgLen < 1 {
			continue
		}
		var cells []mir.ValueID
		var loads []mir.ValueID
		var stores []mir.ValueID
		initCell := mir.NoValue
		hasNilInit := false
		valid := true
		for _, u := range uses[slotPtr] {
			uv := &fn.Values[u]
			args := fn.ValueArgs(u)
			dataEnd := len(args)
			if uv.Op.RequiresMem() && dataEnd > 0 && args[dataEnd-1] == slotPtr {
				dataEnd--
			}
			usedAsData := false
			for k := 0; k < dataEnd; k++ {
				if args[k] == slotPtr {
					usedAsData = true
					break
				}
			}
			if !usedAsData {
				continue
			}
			if uv.Op == mir.OpLoad && dataEnd >= 1 && args[0] == slotPtr {
				loads = append(loads, u)
				continue
			}
			if uv.Op == mir.OpStore && dataEnd >= 2 && args[0] == slotPtr && args[1] != slotPtr {
				cell := args[1]
				if int(cell) >= n {
					valid = false
					break
				}
				if fn.Values[cell].Op == mir.OpConstNil && valBlock[cell] == 0 && valBlock[u] == 0 {
					hasNilInit = true
					stores = append(stores, u)
					continue
				}
				if fn.Values[cell].Op != mir.OpHeapAlloc {
					valid = false
					break
				}
				cells = append(cells, cell)
				stores = append(stores, u)
				if valBlock[cell] == 0 {
					if initCell != mir.NoValue && initCell != cell {
						valid = false
						break
					}
					initCell = cell
				}
				continue
			}
			valid = false
			break
		}
		if !valid || (initCell == mir.NoValue && !hasNilInit) || len(cells) == 0 {
			continue
		}

		// Verify size budget on the cell type.
		sampleCell := initCell
		if sampleCell == mir.NoValue {
			sampleCell = cells[0]
		}
		iv := &fn.Values[sampleCell]
		allocSz := iv.AuxInt
		if allocSz <= 0 && int(iv.Type) < len(types) && iv.Type != 0 {
			allocSz = types[iv.Type].Size
		}
		if allocSz > maxStackPromoteBytes || *promotedBytes+allocSz > maxFuncStackBudget {
			continue
		}

		// Verify each cell OpHeapAlloc is ONLY used by OpStore(slotPtr, cell) or
		// OpStore(cell, copyVal) and never escapes directly.
		for _, c := range cells {
			if returned[c] {
				valid = false
				break
			}
			cargs := fn.ValueArgs(c)
			if len(cargs) != 1 {
				valid = false
				break
			}
			for _, u := range uses[c] {
				uv := &fn.Values[u]
				uargs := fn.ValueArgs(u)
				dataEnd := len(uargs)
				if uv.Op.RequiresMem() && dataEnd > 0 && uargs[dataEnd-1] == c {
					dataEnd--
				}
				usedAsData := false
				for k := 0; k < dataEnd; k++ {
					if uargs[k] == c {
						usedAsData = true
						break
					}
				}
				if !usedAsData {
					continue
				}
				if uv.Op == mir.OpStore && dataEnd >= 2 {
					if (uargs[0] == slotPtr && uargs[1] == c) || (uargs[0] == c && uargs[1] != c) {
						continue
					}
				}
				valid = false
				break
			}
			if !valid {
				break
			}
		}
		if !valid {
			continue
		}

		// Check every OpLoad(slotPtr) with inLoop=true so no loaded cell pointer
		// can escape or be saved into another local/phi/closure across iterations.
		for _, ld := range loads {
			if es.valueEscapes(fn, types, ld, uses, returned, true, noEscapeMask, retAliasMask, envFieldNoEscapeMask, escSummary) {
				valid = false
				break
			}
		}
		if !valid {
			continue
		}

		// Safe! Promote to a single block-0 stack OpAlloc and collapse all loop cells.
		var targetSlot mir.ValueID
		if initCell != mir.NoValue {
			iv.Op = mir.OpAlloc
			iv.Flags &^= mir.FlagEscapes
			iv.Flags |= mir.FlagNonNil
			initialEscapes[initCell] = false
			targetSlot = initCell
		} else {
			// Block 0 initialized slotPtr with OpConstNil: repurpose slotPtr itself
			// in-place as the single promoted stack OpAlloc for the loop variable.
			sv.Type = iv.Type
			sv.AuxInt = 0
			sv.AuxSym = iv.AuxSym
			sv.Flags = (iv.Flags &^ mir.FlagEscapes) | mir.FlagNonNil
			if int(sv.Type) < len(types) && sv.Type != 0 && !types[sv.Type].HasPointers {
				sv.Flags |= mir.FlagNoScan
			}
			targetSlot = slotPtr
		}
		*promotedBytes += allocSz
		stats.StackPromoted++

		if dataSub == nil {
			dataSub = make(map[mir.ValueID]mir.ValueID)
			memSub = make(map[mir.ValueID]mir.ValueID)
			deadCells = make(map[mir.ValueID]bool)
		}
		for _, c := range cells {
			if c == targetSlot {
				continue
			}
			dataSub[c] = targetSlot
			memSub[c] = fn.ValueArgs(c)[0]
			deadCells[c] = true
			initialEscapes[c] = false
			stats.StackPromoted++
		}
		// Also eliminate the now-redundant .cellp slotPtr (when initCell was kept),
		// stores into slotPtr, and OpLoad(slotPtr) indirections so targetSlot has zero
		// spilling/storing via slotPtr and downstream stackless promotion sees direct
		// stack reads instead of OpStore(slotPtr, targetSlot).
		for _, ld := range loads {
			dataSub[ld] = targetSlot
			deadCells[ld] = true
		}
		for _, st := range stores {
			stArgs := fn.ValueArgs(st)
			if len(stArgs) > 0 {
				memSub[st] = stArgs[len(stArgs)-1]
				deadCells[st] = true
			}
		}
		if targetSlot != slotPtr {
			memSub[slotPtr] = fn.ValueArgs(slotPtr)[0]
			deadCells[slotPtr] = true
		}
	}

	if len(deadCells) == 0 {
		return false
	}

	resolveData := func(id mir.ValueID) mir.ValueID {
		for {
			next, ok := dataSub[id]
			if !ok {
				return id
			}
			id = next
		}
	}
	resolveMem := func(id mir.ValueID) mir.ValueID {
		for {
			next, ok := memSub[id]
			if !ok {
				return id
			}
			id = next
		}
	}

	// Rewrite all references to collapsed loop cells and strip dead cells from blocks.
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		kept := b.Values[:0]
		for _, vid := range b.Values {
			if deadCells[vid] {
				v := &fn.Values[vid]
				v.Op = mir.OpConstInt
				v.AuxInt = 0
				v.ArgLen = 0
				v.Flags = 0
				continue
			}
			v := &fn.Values[vid]
			args := fn.ValueArgs(vid)
			if v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0 {
				for k := range args {
					if _, dead := memSub[args[k]]; dead {
						args[k] = resolveMem(args[k])
					}
				}
			} else {
				dataEnd := len(args)
				if v.Op.RequiresMem() && dataEnd > 0 {
					last := dataEnd - 1
					if _, dead := memSub[args[last]]; dead {
						args[last] = resolveMem(args[last])
					}
					dataEnd--
				}
				for k := 0; k < dataEnd; k++ {
					if _, sub := dataSub[args[k]]; sub {
						args[k] = resolveData(args[k])
					}
				}
			}
			kept = append(kept, vid)
		}
		b.Values = kept
		if b.Cond != mir.NoValue {
			if _, sub := dataSub[b.Cond]; sub {
				b.Cond = resolveData(b.Cond)
			}
		}
		if b.RetVal != mir.NoValue {
			if _, sub := dataSub[b.RetVal]; sub {
				b.RetVal = resolveData(b.RetVal)
			}
		}
		if b.TermMem != mir.NoValue {
			if _, dead := memSub[b.TermMem]; dead {
				b.TermMem = resolveMem(b.TermMem)
			}
		}
	}
	return true
}

// SinkColdHeapAllocs sinks escaping Block-0 OpHeapAlloc instructions down to
// the nearest common dominator of their non-mem data uses outside all loops.
func SinkColdHeapAllocs(fn *mir.Func) {
	if fn == nil || len(fn.Blocks) <= 1 || len(fn.Blocks[0].Values) == 0 {
		return
	}
	sinkColdHeapAllocs(fn, computeLoopBlocks(fn))
}

// TrySplitColdPromotedAlloc keeps a Block-0 stack OpAlloc `aid` on the stack for
// the fast path and materializes a heap copy (`OpHeapAlloc` + load/store) ONLY
// at the entry of the lowest closed non-loop exit region dominated by a block
// `domBlk != 0` covering all `unsafeUseBlks`. Returns true if the split succeeded.
func TrySplitColdPromotedAlloc(fn *mir.Func, aid mir.ValueID, sz int64, unsafeUseBlks []mir.BlockID, rootAlloc []mir.ValueID) bool {
	if fn == nil || len(fn.Blocks) <= 1 || int(aid) >= len(fn.Values) || len(unsafeUseBlks) == 0 {
		return false
	}
	av := fn.Values[aid]
	if av.Op != mir.OpAlloc || av.Block != 0 {
		return false
	}
	nBlks := len(fn.Blocks)
	dt := mir.ComputeDomTree(fn)
	idom := dt.IDom
	inLoop := computeLoopBlocks(fn)
	nca := dt.NCA

	domBlk := mir.NoBlock
	for _, ub := range unsafeUseBlks {
		if int(ub) >= nBlks || (ub != 0 && idom[ub] == mir.NoBlock) {
			return false
		}
		domBlk = nca(domBlk, ub)
		if domBlk == 0 {
			return false
		}
	}
	if domBlk == 0 || domBlk == mir.NoBlock {
		return false
	}

	// Never widen past an OpDeferPush defer.body block (Block 0's true successor)
	// unless origDomBlk itself was already defer.body.
	// Also, panic unwinding in MIR transfers control implicitly from defer.body
	// to Block 0's false successor (defer.unwind) without explicit CFG edges.
	// If aid (or any derived pointer) has any non-mem data use reachable from
	// defer.unwind, splitting aid into a sub-block leaves defer.unwind reading
	// stale uninitialized Block-0 stack memory.
	origDomBlk := domBlk
	deferBodyBlk := mir.NoBlock
	deferUnwindBlk := mir.NoBlock
	if fn.Blocks[0].Term == mir.TermBranch && len(fn.Blocks[0].Succs) >= 2 {
		for _, vid := range fn.Blocks[0].Values {
			if fn.Values[vid].Op == mir.OpDeferPush {
				deferBodyBlk = fn.Blocks[0].Succs[0]
				deferUnwindBlk = fn.Blocks[0].Succs[1]
				break
			}
		}
	}
	var unwindReach []bool
	if deferUnwindBlk != mir.NoBlock && int(deferUnwindBlk) < nBlks {
		unwindReach = make([]bool, nBlks)
		wq := []mir.BlockID{deferUnwindBlk}
		unwindReach[deferUnwindBlk] = true
		for len(wq) > 0 {
			cur := wq[0]
			wq = wq[1:]
			for _, s := range fn.Blocks[cur].Succs {
				if int(s) < nBlks && !unwindReach[s] {
					unwindReach[s] = true
					wq = append(wq, s)
				}
			}
		}
		isAidUse := func(a mir.ValueID) bool {
			return a != mir.NoValue && (a == aid || (int(a) < len(rootAlloc) && rootAlloc[a] == aid))
		}
		for bi := 0; bi < nBlks; bi++ {
			if !unwindReach[bi] {
				continue
			}
			b := &fn.Blocks[bi]
			if isAidUse(b.Cond) || isAidUse(b.RetVal) {
				return false
			}
			for _, uid := range b.Values {
				uv := &fn.Values[uid]
				args := fn.ValueArgs(uid)
				if uv.Op == mir.OpPhi {
					if (uv.Flags & mir.FlagIsMem) != 0 {
						continue
					}
					for _, a := range args {
						if isAidUse(a) {
							return false
						}
					}
					continue
				}
				nData := len(args)
				if uv.Op.RequiresMem() && nData > 0 {
					nData--
				}
				for k := 0; k < nData; k++ {
					if isAidUse(args[k]) {
						return false
					}
				}
			}
		}
	}

	buildDomSet := func(root mir.BlockID) []bool {
		ds := make([]bool, nBlks)
		ds[root] = true
		for bi := 1; bi < nBlks; bi++ {
			cur := mir.BlockID(bi)
			for steps := 0; cur != 0 && cur != mir.NoBlock && steps <= nBlks; steps++ {
				if cur == root {
					ds[bi] = true
					break
				}
				cur = idom[cur]
			}
		}
		return ds
	}

	// Common structural & SSA safety checks for splitting aid at candidate domBlk/ds:
	// no loop header/inLoop, no backedge into domBlk, no OpPhi in domBlk using aid,
	// and no external derived pointer crossing into ds.
	checkEntryAndDerived := func(candBlk mir.BlockID, ds []bool) bool {
		if candBlk == 0 || candBlk == mir.NoBlock || inLoop[candBlk] {
			return false
		}
		for _, p := range fn.Blocks[candBlk].Preds {
			if int(p) < nBlks && ds[p] {
				return false
			}
		}
		tb := &fn.Blocks[candBlk]
		for _, uid := range tb.Values {
			uv := &fn.Values[uid]
			if uv.Op != mir.OpPhi {
				break
			}
			for _, a := range fn.ValueArgs(uid) {
				if a == aid || (int(a) < len(rootAlloc) && rootAlloc[a] == aid) {
					return false
				}
			}
		}
		for bi := 0; bi < nBlks; bi++ {
			if !ds[bi] {
				continue
			}
			b := &fn.Blocks[bi]
			checkExternalDerived := func(a mir.ValueID) bool {
				if a == mir.NoValue || a == aid || int(a) >= len(rootAlloc) || rootAlloc[a] != aid {
					return true
				}
				return ds[fn.Values[a].Block]
			}
			if !checkExternalDerived(b.Cond) || !checkExternalDerived(b.RetVal) {
				return false
			}
			for _, uid := range b.Values {
				for _, a := range fn.ValueArgs(uid) {
					if !checkExternalDerived(a) {
						return false
					}
				}
			}
		}
		return true
	}

	findEntryMem := func(candBlk mir.BlockID, ds []bool) (int, mir.ValueID, bool) {
		tb := &fn.Blocks[candBlk]
		insPos := 0
		memIn := mir.NoValue
		for insPos < len(tb.Values) && fn.Values[tb.Values[insPos]].Op == mir.OpPhi {
			if (fn.Values[tb.Values[insPos]].Flags & mir.FlagIsMem) != 0 {
				memIn = tb.Values[insPos]
			}
			insPos++
		}
		if memIn == mir.NoValue {
			for k := insPos; k < len(tb.Values); k++ {
				uv := &fn.Values[tb.Values[k]]
				if uv.Op.RequiresMem() && uv.ArgLen > 0 {
					m := fn.Args[uv.ArgOff+uint32(uv.ArgLen-1)]
					if int(m) < len(fn.Values) && (fn.Values[m].Flags&mir.FlagIsMem) != 0 {
						memIn = m
						break
					}
				}
			}
		}
		if memIn == mir.NoValue && tb.TermMem != mir.NoValue && int(tb.TermMem) < len(fn.Values) &&
			(fn.Values[tb.TermMem].Flags&mir.FlagIsMem) != 0 {
			memIn = tb.TermMem
		}
		if memIn == mir.NoValue {
			return 0, mir.NoValue, false
		}
		// Ensure memIn is defined strictly before insPos (outside ds, or as a phi in candBlk).
		memInBlk := fn.Values[memIn].Block
		if ds[memInBlk] && memInBlk != candBlk {
			return 0, mir.NoValue, false
		}
		return insPos, memIn, true
	}

	materializeRegion := func(candBlk mir.BlockID, ds []bool, insPos int, memIn mir.ValueID, isLocal bool) (mir.ValueID, mir.ValueID) {
		// Emit heap clone (`h = OpHeapAlloc`, plus `ld = OpLoad(aid); st = OpStore(h, ld)`
		// when aid could hold pre-existing writes outside ds) and splice at insPos.
		h := fn.Emit(candBlk, mir.OpHeapAlloc, av.Type, sz, av.AuxSym, mir.FlagEscapes, av.Line, memIn)
		entryMem := h
		insertN := 1
		if !isLocal {
			ld := fn.Emit(candBlk, mir.OpLoad, av.Type, 0, "", 0, av.Line, aid, h)
			st := fn.Emit(candBlk, mir.OpStore, 0, 0, "", 0, av.Line, h, ld, h)
			entryMem = st
			insertN = 3
			tb := &fn.Blocks[candBlk]
			nAfter := len(tb.Values)
			copy(tb.Values[insPos+3:nAfter], tb.Values[insPos:nAfter-3])
			tb.Values[insPos+0] = h
			tb.Values[insPos+1] = ld
			tb.Values[insPos+2] = st
		} else {
			tb := &fn.Blocks[candBlk]
			nAfter := len(tb.Values)
			copy(tb.Values[insPos+1:nAfter], tb.Values[insPos:nAfter-1])
			tb.Values[insPos] = h
		}

		// Rewire every reference to `aid` -> `h` (except memory-token args!) and
		// incoming `memIn` -> `entryMem` inside ds.
		for bi := 0; bi < nBlks; bi++ {
			if !ds[bi] {
				continue
			}
			b := &fn.Blocks[bi]
			if b.Cond == aid {
				b.Cond = h
			}
			if b.RetVal == aid {
				b.RetVal = h
			}
			if b.TermMem == memIn {
				b.TermMem = entryMem
			}
			startK := 0
			if mir.BlockID(bi) == candBlk {
				startK = insPos + insertN
			}
			for k := startK; k < len(b.Values); k++ {
				uid := b.Values[k]
				uv := &fn.Values[uid]
				memPos := -1
				if uv.Op.RequiresMem() && uv.ArgLen > 0 {
					memPos = int(uv.ArgLen) - 1
				}
				isMemPhi := uv.Op == mir.OpPhi && (uv.Flags&mir.FlagIsMem) != 0
				for j := 0; j < int(uv.ArgLen); j++ {
					ai := int(uv.ArgOff) + j
					a := fn.Args[ai]
					if j == memPos || isMemPhi {
						if a == memIn {
							fn.Args[ai] = entryMem
						}
					} else if a == aid {
						fn.Args[ai] = h
					}
				}
			}
		}
		return h, entryMem
	}

	isClosedSet := func(ds []bool) bool {
		for bi := 0; bi < nBlks; bi++ {
			if !ds[bi] {
				continue
			}
			for _, s := range fn.Blocks[bi].Succs {
				if int(s) >= nBlks || !ds[s] {
					return false
				}
			}
		}
		return true
	}

	// If bad uses span >= 2 disjoint cold branches that each form a self-contained
	// closed exit region (e.g. `switch { case xd.IsList(): ...; case xd.IsMap(): ... }`
	// in google.golang.org/protobuf (*extensionMap).Has), materialize independent
	// heap clones inside each cold branch instead of hoisting to their switch header.
	if len(unsafeUseBlks) > 1 {
		uniqBlks := make([]mir.BlockID, 0, len(unsafeUseBlks))
		seenU := make(map[mir.BlockID]bool, len(unsafeUseBlks))
		allValid := true
		for _, ub := range unsafeUseBlks {
			if ub == 0 || int(ub) >= nBlks {
				allValid = false
				break
			}
			if !seenU[ub] {
				seenU[ub] = true
				uniqBlks = append(uniqBlks, ub)
			}
		}
		if allValid && len(uniqBlks) >= 2 {
			strictDom := func(a, b mir.BlockID) bool {
				cur := b
				for steps := 0; cur != 0 && cur != mir.NoBlock && steps <= nBlks; steps++ {
					cur = idom[cur]
					if cur == a {
						return true
					}
				}
				return false
			}
			var roots []mir.BlockID
			for _, b := range uniqBlks {
				dominated := false
				for _, other := range uniqBlks {
					if other != b && strictDom(other, b) {
						dominated = true
						break
					}
				}
				if !dominated {
					roots = append(roots, b)
				}
			}
			if len(roots) >= 2 {
				type splitPlan struct {
					blk    mir.BlockID
					ds     []bool
					insPos int
					memIn  mir.ValueID
				}
				plans := make([]splitPlan, 0, len(roots))
				seenDom := make([]bool, nBlks)
				allOK := true
				for _, r := range roots {
					if r == deferBodyBlk {
						allOK = false
						break
					}
					ds := buildDomSet(r)
					for bi := 0; bi < nBlks; bi++ {
						if ds[bi] {
							if seenDom[bi] || (unwindReach != nil && unwindReach[bi]) {
								allOK = false
								break
							}
							seenDom[bi] = true
						}
					}
					if !allOK || !isClosedSet(ds) || !checkEntryAndDerived(r, ds) {
						allOK = false
						break
					}
					insPos, memIn, ok := findEntryMem(r, ds)
					if !ok {
						allOK = false
						break
					}
					plans = append(plans, splitPlan{blk: r, ds: ds, insPos: insPos, memIn: memIn})
				}
				if allOK {
					for _, pl := range plans {
						materializeRegion(pl.blk, pl.ds, pl.insPos, pl.memIn, false)
					}
					return true
				}
			}
		}
	}

	// Inspect all reachable uses of aid / derived pointers outside ds to distinguish:
	// - splitModeLocal: zero data uses outside ds (non-closed regions allowed, no copy needed!)
	// - splitModeClosed: closed exit region with no external derived pointers
	// - splitModeWriteback: external data uses are exclusively direct OpLoad/OpStore/OpWriteBarrier
	//   on aid AND every exiting block in ds has all successors outside ds.
	const (
		splitNone = iota
		splitLocal
		splitClosed
		splitWriteback
	)
	splitMode := splitNone
	var domSet []bool
	var exitingBlks []mir.BlockID

	if ds := buildDomSet(origDomBlk); checkEntryAndDerived(origDomBlk, ds) {
		isClosed := true
		var exBlks []mir.BlockID
		allExitClean := true
		for bi := 0; bi < nBlks; bi++ {
			if !ds[bi] {
				continue
			}
			hasOut := false
			hasIn := false
			for _, s := range fn.Blocks[bi].Succs {
				if int(s) >= nBlks || !ds[s] {
					isClosed = false
					hasOut = true
				} else {
					hasIn = true
				}
			}
			if hasOut {
				exBlks = append(exBlks, mir.BlockID(bi))
				term := fn.Blocks[bi].Term
				if hasIn || (term != mir.TermJump && term != mir.TermBranch) {
					allExitClean = false
				}
			}
		}
		if isClosed {
			splitMode = splitClosed
			domSet = ds
		} else {
			extDataUses := 0
			extLoadStoreOnly := true
			isAidRef := func(a mir.ValueID) bool {
				return a != mir.NoValue && (a == aid || (int(a) < len(rootAlloc) && rootAlloc[a] == aid))
			}
			for bi := 0; bi < nBlks; bi++ {
				if ds[bi] || (bi != 0 && idom[bi] == mir.NoBlock) {
					continue
				}
				b := &fn.Blocks[bi]
				if isAidRef(b.Cond) || isAidRef(b.RetVal) {
					extDataUses++
					extLoadStoreOnly = false
					break
				}
				for _, uid := range b.Values {
					uv := &fn.Values[uid]
					args := fn.ValueArgs(uid)
					if uv.Op == mir.OpPhi {
						if (uv.Flags & mir.FlagIsMem) != 0 {
							continue
						}
						for _, a := range args {
							if isAidRef(a) {
								extDataUses++
								extLoadStoreOnly = false
								break
							}
						}
						if !extLoadStoreOnly {
							break
						}
						continue
					}
					nData := len(args)
					if uv.Op.RequiresMem() && nData > 0 {
						nData--
					}
					for k := 0; k < nData; k++ {
						if !isAidRef(args[k]) {
							continue
						}
						extDataUses++
						if args[k] == aid && k == 0 &&
							(uv.Op == mir.OpLoad || uv.Op == mir.OpStore || uv.Op == mir.OpWriteBarrier) {
							continue
						}
						extLoadStoreOnly = false
						break
					}
					if !extLoadStoreOnly {
						break
					}
				}
				if !extLoadStoreOnly {
					break
				}
			}
			if extDataUses == 0 {
				splitMode = splitLocal
				domSet = ds
				exitingBlks = exBlks
			} else if extLoadStoreOnly && allExitClean && len(exBlks) > 0 {
				splitMode = splitWriteback
				domSet = ds
				exitingBlks = exBlks
			}
		}
	}

	if splitMode == splitNone {
		for domBlk != 0 && domBlk != mir.NoBlock {
			if domBlk == deferBodyBlk && origDomBlk != deferBodyBlk {
				break
			}
			ds := buildDomSet(domBlk)
			isClosed := true
			for bi := 0; bi < nBlks && isClosed; bi++ {
				if !ds[bi] {
					continue
				}
				for _, s := range fn.Blocks[bi].Succs {
					if int(s) >= nBlks || !ds[s] {
						isClosed = false
						break
					}
				}
			}
			if isClosed && checkEntryAndDerived(domBlk, ds) {
				splitMode = splitClosed
				domSet = ds
				break
			}
			domBlk = idom[domBlk]
		}
	} else {
		domBlk = origDomBlk
	}
	if splitMode == splitNone || domBlk == 0 || domBlk == mir.NoBlock || domSet == nil {
		return false
	}

	insPos, memIn, ok := findEntryMem(domBlk, domSet)
	if !ok {
		return false
	}
	h, entryMem := materializeRegion(domBlk, domSet, insPos, memIn, splitMode == splitLocal)

	// For splitLocal with outgoing edges, update any outgoing OpPhi(FlagIsMem)
	// taking memIn from a block in domSet to entryMem.
	if splitMode == splitLocal {
		for _, eb := range exitingBlks {
			for _, succ := range fn.Blocks[eb].Succs {
				if int(succ) >= nBlks || domSet[succ] {
					continue
				}
				sb := &fn.Blocks[succ]
				for _, pvid := range sb.Values {
					pv := &fn.Values[pvid]
					if pv.Op != mir.OpPhi {
						break
					}
					if (pv.Flags & mir.FlagIsMem) == 0 {
						continue
					}
					for pj, pred := range sb.Preds {
						if pred == eb && pj < int(pv.ArgLen) && fn.Args[int(pv.ArgOff)+pj] == memIn {
							fn.Args[int(pv.ArgOff)+pj] = entryMem
						}
					}
				}
			}
		}
	}

	// For splitWriteback, store the updated value from heap h back into stack aid
	// right before leaving each exiting block in domSet.
	if splitMode == splitWriteback {
		for _, eb := range exitingBlks {
			b := &fn.Blocks[eb]
			exitMem := mir.NoValue
			if b.TermMem != mir.NoValue && int(b.TermMem) < len(fn.Values) &&
				(fn.Values[b.TermMem].Flags&mir.FlagIsMem) != 0 {
				exitMem = b.TermMem
			} else {
				for k := len(b.Values) - 1; k >= 0; k-- {
					vid := b.Values[k]
					if (fn.Values[vid].Flags & mir.FlagIsMem) != 0 {
						exitMem = vid
						break
					}
				}
				if exitMem == mir.NoValue {
					exitMem = entryMem
				}
			}
			ldOut := fn.Emit(eb, mir.OpLoad, av.Type, 0, "", 0, av.Line, h, exitMem)
			stOut := fn.Emit(eb, mir.OpStore, 0, 0, "", 0, av.Line, aid, ldOut, exitMem)
			b = &fn.Blocks[eb]
			b.TermMem = stOut
			for _, succ := range b.Succs {
				if int(succ) >= nBlks || domSet[succ] {
					continue
				}
				sb := &fn.Blocks[succ]
				for _, pvid := range sb.Values {
					pv := &fn.Values[pvid]
					if pv.Op != mir.OpPhi {
						break
					}
					if (pv.Flags & mir.FlagIsMem) == 0 {
						continue
					}
					for pj, pred := range sb.Preds {
						if pred == eb && pj < int(pv.ArgLen) {
							pa := fn.Args[int(pv.ArgOff)+pj]
							if pa == exitMem || domSet[fn.Values[pa].Block] {
								fn.Args[int(pv.ArgOff)+pj] = stOut
							}
						}
					}
				}
			}
		}
	}
	return true
}

// sinkColdHeapAllocs moves escaping Block-0 OpHeapAlloc instructions down to
// the nearest common dominator of their non-mem data uses whenever that target
// block is strictly dominated by Block 0 and outside all loops. This eliminates
// eager entry-block heap allocations for variables only used on cold branches
// (e.g. error paths, slow paths, `if frame == nil`, `if !handled`).
func sinkColdHeapAllocs(fn *mir.Func, inLoopBlock []bool) {
	if len(fn.Blocks) <= 1 || len(fn.Blocks[0].Values) == 0 {
		return
	}
	// Quick check: any Block-0 OpHeapAlloc at all?
	hasCand := false
	for _, vid := range fn.Blocks[0].Values {
		if fn.Values[vid].Op == mir.OpHeapAlloc {
			hasCand = true
			break
		}
	}
	if !hasCand {
		return
	}

	dt := mir.ComputeDomTree(fn)
	idom := dt.IDom
	nca := dt.NCA

	// Collect all data uses and pure-mem uses for Block-0 OpHeapAlloc candidates.
	type useRef struct {
		blk    mir.BlockID
		val    mir.ValueID // NoValue for block terminator uses
		argIdx int         // index into fn.Args (or -1 for TermMem)
	}
	isCand := make(map[mir.ValueID]bool)
	for _, vid := range fn.Blocks[0].Values {
		v := &fn.Values[vid]
		if v.Op == mir.OpHeapAlloc && v.ArgLen >= 1 {
			isCand[vid] = true
		}
	}
	dataUseBlks := make(map[mir.ValueID][]mir.BlockID, len(isCand))
	pureMemUses := make(map[mir.ValueID][]useRef, len(isCand))
	hasUnreachableUse := make(map[mir.ValueID]bool)

	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		reachable := (bi == 0 || idom[bi] != mir.NoBlock)
		if b.Cond != mir.NoValue && isCand[b.Cond] {
			if !reachable {
				hasUnreachableUse[b.Cond] = true
			} else {
				dataUseBlks[b.Cond] = append(dataUseBlks[b.Cond], b.ID)
			}
		}
		if b.RetVal != mir.NoValue && isCand[b.RetVal] {
			if !reachable {
				hasUnreachableUse[b.RetVal] = true
			} else {
				dataUseBlks[b.RetVal] = append(dataUseBlks[b.RetVal], b.ID)
			}
		}
		if b.TermMem != mir.NoValue && isCand[b.TermMem] {
			pureMemUses[b.TermMem] = append(pureMemUses[b.TermMem], useRef{blk: b.ID, val: mir.NoValue, argIdx: -1})
		}
		for _, uid := range b.Values {
			uv := &fn.Values[uid]
			args := fn.ValueArgs(uid)
			if uv.Op == mir.OpPhi {
				isMemPhi := (uv.Flags & mir.FlagIsMem) != 0
				for j, a := range args {
					if !isCand[a] {
						continue
					}
					if isMemPhi {
						pureMemUses[a] = append(pureMemUses[a], useRef{blk: b.ID, val: uid, argIdx: int(uv.ArgOff) + j})
					} else if !reachable || j >= len(b.Preds) || (b.Preds[j] != 0 && idom[b.Preds[j]] == mir.NoBlock) {
						hasUnreachableUse[a] = true
					} else {
						dataUseBlks[a] = append(dataUseBlks[a], b.Preds[j])
					}
				}
				continue
			}
			memPos := -1
			if uv.Op.RequiresMem() && len(args) > 0 {
				memPos = len(args) - 1
			}
			for j, a := range args {
				if !isCand[a] {
					continue
				}
				if j == memPos {
					// Check if a is ALSO passed as a non-mem data arg of the same op.
					alsoData := false
					for k := 0; k < memPos; k++ {
						if args[k] == a {
							alsoData = true
							break
						}
					}
					if !alsoData {
						pureMemUses[a] = append(pureMemUses[a], useRef{blk: b.ID, val: uid, argIdx: int(uv.ArgOff) + j})
						continue
					}
				}
				if !reachable {
					hasUnreachableUse[a] = true
				} else {
					dataUseBlks[a] = append(dataUseBlks[a], b.ID)
				}
			}
		}
	}

	// Process Block-0 values in forward order so chained pure-mem rewrites stay
	// strictly dominating (each sunk OpHeapAlloc replaces its pure-mem uses with
	// its own dominating prevMem before any subsequent OpHeapAlloc is checked).
	b0Vals := fn.Blocks[0].Values
	kept0 := make([]mir.ValueID, 0, len(b0Vals))
	for _, vid := range b0Vals {
		if !isCand[vid] || hasUnreachableUse[vid] {
			kept0 = append(kept0, vid)
			continue
		}
		dblks := dataUseBlks[vid]
		if len(dblks) == 0 {
			kept0 = append(kept0, vid)
			continue
		}
		domBlk := mir.NoBlock
		for _, ub := range dblks {
			domBlk = nca(domBlk, ub)
			if domBlk == 0 {
				break
			}
		}
		for domBlk != 0 && domBlk != mir.NoBlock && int(domBlk) < len(inLoopBlock) && inLoopBlock[domBlk] {
			domBlk = idom[domBlk]
		}
		if domBlk == 0 || domBlk == mir.NoBlock {
			kept0 = append(kept0, vid)
			continue
		}

		v := &fn.Values[vid]
		prevMem := fn.Args[v.ArgOff+uint32(v.ArgLen-1)]
		if (fn.Values[prevMem].Flags & mir.FlagIsMem) == 0 {
			kept0 = append(kept0, vid)
			continue
		}

		// Rewire every pure-mem use of vid to prevMem.
		for _, ur := range pureMemUses[vid] {
			if ur.argIdx < 0 {
				fn.Blocks[ur.blk].TermMem = prevMem
			} else {
				fn.Args[ur.argIdx] = prevMem
			}
		}

		// Find insertion point in domBlk: after all OpPhis, and strictly before
		// the first value in domBlk that uses vid as data.
		tb := &fn.Blocks[domBlk]
		insPos := 0
		for insPos < len(tb.Values) && fn.Values[tb.Values[insPos]].Op == mir.OpPhi {
			insPos++
		}
		// Pick the nearest dominating Mem token at insPos (either a mem-phi in
		// domBlk or prevMem from Block 0).
		memIn := prevMem
		for k := insPos - 1; k >= 0; k-- {
			if (fn.Values[tb.Values[k]].Flags & mir.FlagIsMem) != 0 {
				memIn = tb.Values[k]
				break
			}
		}
		fn.Args[v.ArgOff+uint32(v.ArgLen-1)] = memIn
		v.Block = domBlk
		tb.Values = append(tb.Values, 0)
		copy(tb.Values[insPos+1:], tb.Values[insPos:])
		tb.Values[insPos] = vid
	}
	fn.Blocks[0].Values = kept0
}

var builtinNoEscapeTable = func() map[string]uint64 {
	m := make(map[string]uint64, 140)
	add := func(mask uint64, syms ...string) {
		for _, s := range syms {
			m[s] = mask
		}
	}
	add(1<<1,
		"bytes.(*Buffer).Write",
		"bytes.(*Buffer).Read",
		"strings.(*Builder).Write",
		"os.(*File).Write",
		"os.(*File).Read",
		"bufio.(*Writer).Write",
		"bufio.(*Reader).Read",
	)
	add(1<<0,
		"sync/atomic.StorePointer",
		"sync/atomic.SwapPointer",
		"sync/atomic.CompareAndSwapPointer",
	)
	add(^uint64(0),
		"sync.(*Mutex).Lock", "sync.(*Mutex).Unlock", "sync.(*Mutex).TryLock",
		"sync.(*RWMutex).RLock", "sync.(*RWMutex).RUnlock",
		"sync.(*RWMutex).Lock", "sync.(*RWMutex).Unlock",
		"sync.(*RWMutex).TryLock", "sync.(*RWMutex).TryRLock",
		"sync.(*WaitGroup).Add", "sync.(*WaitGroup).Done", "sync.(*WaitGroup).Wait",
		"sync.(*Once).Do", "sync.(*Once).doSlow",
		"internal/sync.(*Mutex).Lock", "internal/sync.(*Mutex).Unlock",
		"internal/sync.(*Mutex).TryLock", "internal/sync.(*Mutex).lockSlow", "internal/sync.(*Mutex).unlockSlow",
		"context.(*cancelCtx).Err",
		"runtime.sync_runtime_Semacquire", "runtime.sync_runtime_SemacquireMutex",
		"runtime.sync_runtime_SemacquireRWMutex", "runtime.sync_runtime_SemacquireRWMutexR",
		"runtime.sync_runtime_Semrelease",
		"sync/atomic.LoadInt32", "sync/atomic.LoadInt64", "sync/atomic.LoadUint32", "sync/atomic.LoadUint64", "sync/atomic.LoadUintptr", "sync/atomic.LoadPointer",
		"sync/atomic.StoreInt32", "sync/atomic.StoreInt64", "sync/atomic.StoreUint32", "sync/atomic.StoreUint64", "sync/atomic.StoreUintptr",
		"sync/atomic.AddInt32", "sync/atomic.AddInt64", "sync/atomic.AddUint32", "sync/atomic.AddUint64", "sync/atomic.AddUintptr",
		"sync/atomic.SwapInt32", "sync/atomic.SwapInt64", "sync/atomic.SwapUint32", "sync/atomic.SwapUint64", "sync/atomic.SwapUintptr",
		"sync/atomic.CompareAndSwapInt32", "sync/atomic.CompareAndSwapInt64", "sync/atomic.CompareAndSwapUint32", "sync/atomic.CompareAndSwapUint64", "sync/atomic.CompareAndSwapUintptr",
		"sync/atomic.(*Bool).Load", "sync/atomic.(*Bool).Store", "sync/atomic.(*Bool).Swap", "sync/atomic.(*Bool).CompareAndSwap",
		"sync/atomic.(*Int32).Load", "sync/atomic.(*Int32).Store", "sync/atomic.(*Int32).Add", "sync/atomic.(*Int32).Swap", "sync/atomic.(*Int32).CompareAndSwap",
		"sync/atomic.(*Int64).Load", "sync/atomic.(*Int64).Store", "sync/atomic.(*Int64).Add", "sync/atomic.(*Int64).Swap", "sync/atomic.(*Int64).CompareAndSwap",
		"sync/atomic.(*Uint32).Load", "sync/atomic.(*Uint32).Store", "sync/atomic.(*Uint32).Add", "sync/atomic.(*Uint32).Swap", "sync/atomic.(*Uint32).CompareAndSwap",
		"sync/atomic.(*Uint64).Load", "sync/atomic.(*Uint64).Store", "sync/atomic.(*Uint64).Add", "sync/atomic.(*Uint64).Swap", "sync/atomic.(*Uint64).CompareAndSwap",
		"sync/atomic.(*Uintptr).Load", "sync/atomic.(*Uintptr).Store", "sync/atomic.(*Uintptr).Add", "sync/atomic.(*Uintptr).Swap", "sync/atomic.(*Uintptr).CompareAndSwap",
		"bytes.Equal", "bytes.Compare", "bytes.Index", "bytes.IndexByte",
		"bytes.Contains", "bytes.HasPrefix", "bytes.HasSuffix", "bytes.Count",
		"strings.Index", "strings.IndexByte", "strings.Contains", "strings.HasPrefix", "strings.HasSuffix",
		"strings.Count", "strings.EqualFold",
		"unicode/utf8.DecodeRune", "unicode/utf8.DecodeRuneInString",
		"unicode/utf8.Valid", "unicode/utf8.ValidString",
		"unicode/utf8.RuneCount", "unicode/utf8.RuneCountInString",
		"unicode/utf8.EncodeRune", "crypto/sha256.Sum256", "crypto/sha512.Sum512",
		"crypto/md5.Sum", "crypto/sha1.Sum", "hash/crc32.ChecksumIEEE", "hash/crc32.Update",
		"strlen", "strnlen", "strcmp", "strncmp", "memcmp", "memchr", "memcpy", "memmove", "memset",
		"__llgo2_memclr", "__llgo2_memmove", "__llgo2_memequal",
		"__llgo2_darwin_syscalln", "__llgo2_darwin_rawsyscalln",
		"__llgo2_linux_syscall6", "__llgo2_linux_rawsyscall6", "__llgo2_linux_raw_vfork_syscall",
		"__llgo2_realtime_now", "__llgo2_arg_ptr", "__llgo2_env_ptr",
		"__llgo2_setenv", "__llgo2_unsetenv", "__llgo2_gc_pause_stats",
		"__llgo2_backtrace", "__llgo2_dladdr_name", "__llgo2_pc_file_line",
		"__llgo2_cur_goroutine_info", "__llgo2_stack_all_capture",
		"runtime.rtBacktrace", "runtime.rtDladdrName", "runtime.rtPCFileLine",
		"runtime.rtCurGoroutineInfo", "runtime.rtStackAllCapture",
		"runtime.cgoCheckPointer", "runtime.cgoCheckResult",
		"runtime.isSchedTrampolineName", "runtime.isCBottomFrameName", "runtime.isSpawnWrapperName",
		"syscall.syscalln", "syscall.rawsyscalln",
		"syscall.rawSyscall", "syscall.rawSyscall6",
		"syscall.syscall", "syscall.syscall6", "syscall.syscallX", "syscall.syscall6X", "syscall.syscall9",
		"internal/abi.NoEscape", "internal/abi.(*RegArgs).Dump",
		"reflect.Value.Int", "reflect.Value.Uint", "reflect.Value.Float", "reflect.Value.Bool",
		"reflect.Value.Kind", "reflect.Value.Len", "reflect.Value.Cap",
		"reflect.Value.IsNil", "reflect.Value.IsZero", "reflect.Value.IsValid",
		"reflect.Value.CanAddr", "reflect.Value.CanSet", "reflect.Value.CanInterface",
		"reflect.typedmemclr", "reflect.typedmemclrpartial",
		"reflect.mapaccess", "reflect.mapaccess_faststr",
		"reflect.mapdelete", "reflect.mapdelete_faststr",
		"reflect.mapassign0", "reflect.mapassign_faststr0",
		"reflect.mapassign", "reflect.mapassign_faststr",
		"reflect.contentEscapes",
	)
	return m
}()

// BuiltinNoEscapeParamMask returns a bitmask (bit k = 1 iff parameter k is
// guaranteed not to be retained past return) for well-known stdlib/runtime calls.
func BuiltinNoEscapeParamMask(sym string) uint64 {
	return builtinNoEscapeTable[sym]
}

// SeedBuiltinNoEscapeMasks copies all canonical built-in no-escape parameter
// masks into m without overwriting existing entries.
func SeedBuiltinNoEscapeMasks(m map[string]uint64) {
	for sym, mask := range builtinNoEscapeTable {
		if _, exists := m[sym]; !exists {
			m[sym] = mask
		}
	}
}

func builtinNoEscapeParamMask(sym string) uint64 {
	return builtinNoEscapeTable[sym]
}

// builtinRetAliasParamMask returns a bitmask (bit k = 1 iff parameter k does not
// escape to heap and ONLY aliases into the return value) for stdlib pass-throughs.
func builtinRetAliasParamMask(sym string) uint64 {
	switch sym {
	case "bytes.Trim", "bytes.TrimSpace", "bytes.TrimLeft", "bytes.TrimRight",
		"bytes.TrimPrefix", "bytes.TrimSuffix", "bytes.TrimFunc", "bytes.TrimLeftFunc", "bytes.TrimRightFunc",
		"bytes.Cut", "bytes.CutPrefix", "bytes.CutSuffix":
		return 1 << 0
	}
	return 0
}
