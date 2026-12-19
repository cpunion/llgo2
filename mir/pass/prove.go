package pass

import (
	"math"

	"github.com/xgo-dev/llgo2/hir"
	"github.com/xgo-dev/llgo2/mir"
)

// runProve performs bounds-check elimination (BCE) and nil-check elimination
// using full dominator-tree control-flow and SSA value facts:
//  1. Values produced by OpAlloc, OpHeapAlloc, OpGlobalAddr, or OpFieldAddr
//     are proven non-nil (FlagNonNil).
//  2. Inside any block dominated by `idx < len(base)`, `idx + K <= len(base)`,
//     `idx <= len(base) - K`, `len(base) >= C`, `idx >= K`, unsigned comparisons,
//     countdown loops (`for i := len(s)-1; i >= 0; i--`), SSA phi induction vars,
//     or dominating slice accesses (`_ = b[7]` BCE hints), OpSliceIndex /
//     OpSliceElemAddr / OpSliceSub (`s[lo:]`, `s[:hi]`, `s[i+a:i+b]`) /
//     OpSIMD(LoadSlice/StoreSlice) are tagged FlagInBounds (including across
//     transitive `len(b) >= len(a)` guards).
//  3. Bitmask indices `idx = x & maskConst` (maskConst >= 0) indexing a slice
//     whose known length exceeds maskConst are proven FlagInBounds.
func runProve(fn *mir.Func, types []hir.TypeDesc, stats *Stats) {
	nb := len(fn.Blocks)
	nv := len(fn.Values)
	if nb == 0 || nv == 0 {
		return
	}
	hasCheckable := false
	for i := range fn.Values {
		switch fn.Values[i].Op {
		case mir.OpNilCheck, mir.OpSliceIndex, mir.OpSliceElemAddr, mir.OpSliceSub, mir.OpSIMD, mir.OpLoad:
			hasCheckable = true
		}
		if hasCheckable {
			break
		}
	}
	if !hasCheckable {
		return
	}

	// 1. Track store counts per OpAlloc slot (and whether its address escapes)
	// so we can propagate non-nil and slice-length facts across immutable slots.
	slotStoreCount := make(map[mir.ValueID]int)
	slotSingleVal := make(map[mir.ValueID]mir.ValueID)
	slotSingleStoreID := make(map[mir.ValueID]mir.ValueID)
	slotEscapesAddr := make(map[mir.ValueID]bool)
	valPos := make([]int, nv)
	for bi := range fn.Blocks {
		for pos, vid := range fn.Blocks[bi].Values {
			if int(vid) < nv {
				valPos[vid] = pos
			}
		}
	}
	for i := range fn.Values {
		v := &fn.Values[i]
		args := fn.ValueArgs(mir.ValueID(i))
		if v.Op == mir.OpStore {
			if len(args) >= 2 {
				slot := args[0]
				if int(slot) < nv && fn.Values[slot].Op == mir.OpAlloc {
					slotStoreCount[slot]++
					slotSingleVal[slot] = args[1]
					slotSingleStoreID[slot] = mir.ValueID(i)
				}
				// Value being stored (args[1]) might be the address of an OpAlloc.
				if int(args[1]) < nv && fn.Values[args[1]].Op == mir.OpAlloc {
					slotEscapesAddr[args[1]] = true
				}
			}
			continue
		}
		if v.Op == mir.OpLoad || (v.Op == mir.OpPhi && (v.Flags&mir.FlagIsMem) != 0) {
			continue
		}
		scanArgs := args
		if v.Op.RequiresMem() && len(scanArgs) > 0 {
			scanArgs = scanArgs[:len(scanArgs)-1]
		}
		for _, a := range scanArgs {
			if int(a) < nv && fn.Values[a].Op == mir.OpAlloc {
				slotEscapesAddr[a] = true
			}
		}
	}

	// Mark guaranteed non-nil pointers and elide redundant OpNilCheck.
	nonNil := make([]bool, nv)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Flags&mir.FlagNonNil != 0 {
			nonNil[i] = true
		}
		switch v.Op {
		case mir.OpAlloc, mir.OpHeapAlloc, mir.OpGlobalAddr, mir.OpFieldAddr, mir.OpSliceElemAddr:
			nonNil[i] = true
			v.Flags |= mir.FlagNonNil
		case mir.OpParam:
			if v.AuxInt == 0 && v.AuxSym == ".env" {
				nonNil[i] = true
				v.Flags |= mir.FlagNonNil
			}
		}
	}
	// Propagate non-nil through non-address-taken OpAlloc slots whose non-init stores
	// are ALL guaranteed non-nil and which are never loaded before being stored on any
	// path from block 0 (handles both single-store `.lhs.p` temps and reassigned
	// loop pointers like `in := &instructions[pc]; ... in = &instructions[pc]` whose
	// block-0 declaration emitted an implicit dead zero-init OpConstNil store).
	slotStores := make(map[mir.ValueID][]mir.ValueID)
	isDeadZeroInit := func(storeID mir.ValueID) bool {
		sv := &fn.Values[storeID]
		if sv.Op != mir.OpStore || sv.Block != 0 {
			return false
		}
		args := fn.ValueArgs(storeID)
		return len(args) >= 2 && int(args[1]) < nv && fn.Values[args[1]].Op == mir.OpConstNil
	}
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpStore {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 2 && int(args[0]) < nv && fn.Values[args[0]].Op == mir.OpAlloc && !slotEscapesAddr[args[0]] {
				if !isDeadZeroInit(mir.ValueID(i)) {
					slotStores[args[0]] = append(slotStores[args[0]], args[1])
				}
			}
		}
	}
	slotDefBeforeUse := func(slot mir.ValueID) bool {
		// DFS from block 0 along blocks that do NOT execute a real (non-zero-init)
		// store to `slot` before loading it. If any load of `slot` is reachable
		// before a real store to `slot`, return false.
		visited := make([]bool, nb)
		stack := []int{0}
		visited[0] = true
		for len(stack) > 0 {
			bi := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stored := false
			for _, vid := range fn.Blocks[bi].Values {
				v := &fn.Values[vid]
				if v.Op == mir.OpLoad {
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && args[0] == slot {
						return false // Load reachable before any real store!
					}
				} else if v.Op == mir.OpStore {
					args := fn.ValueArgs(vid)
					if len(args) >= 1 && args[0] == slot && !isDeadZeroInit(vid) {
						stored = true
						break
					}
				}
			}
			if !stored {
				for _, succ := range fn.Blocks[bi].Succs {
					si := int(succ)
					if si >= 0 && si < nb && !visited[si] {
						visited[si] = true
						stack = append(stack, si)
					}
				}
			}
		}
		return true
	}
	slotGuaranteedNonNil := make(map[mir.ValueID]bool)
	for pass := 0; pass < 2; pass++ {
		changed := false
		for slot, vals := range slotStores {
			if slotGuaranteedNonNil[slot] || len(vals) == 0 {
				continue
			}
			allNN := true
			for _, sv := range vals {
				if int(sv) >= nv || !nonNil[sv] {
					allNN = false
					break
				}
			}
			if allNN && ((slotStoreCount[slot] == 1 && len(vals) == 1) || slotDefBeforeUse(slot)) {
				slotGuaranteedNonNil[slot] = true
				changed = true
			}
		}
		if !changed {
			break
		}
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpLoad && !nonNil[i] {
				args := fn.ValueArgs(mir.ValueID(i))
				if len(args) >= 1 && slotGuaranteedNonNil[args[0]] {
					nonNil[i] = true
					v.Flags |= mir.FlagNonNil
				}
			}
		}
	}
	for b := range fn.Blocks {
		checkedInBlock := make(map[mir.ValueID]bool)
		for _, vid := range fn.Blocks[b].Values {
			v := &fn.Values[vid]
			if v.Op != mir.OpNilCheck {
				continue
			}
			args := fn.ValueArgs(vid)
			if len(args) == 0 {
				continue
			}
			p := args[0]
			if (int(p) < len(nonNil) && nonNil[p]) || checkedInBlock[p] {
				if v.Flags&mir.FlagNonNil == 0 {
					v.Flags |= mir.FlagNonNil
					stats.NilChecksElided++
				}
			} else {
				checkedInBlock[p] = true
			}
		}
	}
	isImmutableKey := func(k mir.ValueID) bool {
		if int(k) >= nv {
			return false
		}
		if fn.Values[k].Op != mir.OpAlloc {
			return true // SSA value (OpParam, OpSliceMake, etc.)
		}
		return slotStoreCount[k] <= 1
	}

	defBeforeUseCache := make(map[mir.ValueID]bool)
	isSlotDefBeforeUse := func(slot mir.ValueID) bool {
		if v, ok := defBeforeUseCache[slot]; ok {
			return v
		}
		res := slotDefBeforeUse(slot)
		defBeforeUseCache[slot] = res
		return res
	}

	// Canonicalize read-only closure `.env` fields so repeated loads from the
	// same immutable captured-by-value field (e.g. `for i := range c { c[i] = 0 }`
	// inside a closure) share one canonical slice/value key.
	envFieldCanon := make(map[mir.ValueID]mir.ValueID)
	{
		envParamID := mir.NoValue
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op == mir.OpParam && v.AuxInt == 0 && v.AuxSym == ".env" {
				envParamID = mir.ValueID(i)
				break
			}
		}
		if envParamID != mir.NoValue {
			envSlot := mir.NoValue
			for slot, cnt := range slotStoreCount {
				if cnt == 1 && !slotEscapesAddr[slot] && slotSingleVal[slot] == envParamID {
					if stID, ok := slotSingleStoreID[slot]; ok && fn.Values[stID].Block == 0 {
						envSlot = slot
						break
					}
				}
			}
			isEnvVal := make([]bool, nv)
			isEnvVal[envParamID] = true
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpLoad && envSlot != mir.NoValue {
					a := fn.ValueArgs(mir.ValueID(i))
					if len(a) >= 1 && a[0] == envSlot {
						isEnvVal[i] = true
					}
				}
			}
			for i := range fn.Values {
				v := &fn.Values[i]
				if v.Op == mir.OpNilCheck {
					a := fn.ValueArgs(mir.ValueID(i))
					if len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
						isEnvVal[i] = true
					}
				}
			}
			envEscapes := false
			envFieldIdx := make(map[mir.ValueID]int64)
			for i := range fn.Values {
				v := &fn.Values[i]
				a := fn.ValueArgs(mir.ValueID(i))
				if v.Op == mir.OpFieldAddr && len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
					envFieldIdx[mir.ValueID(i)] = v.AuxInt
					continue
				}
				if v.Op == mir.OpNilCheck && len(a) >= 1 && int(a[0]) < nv && isEnvVal[a[0]] {
					continue
				}
				if v.Op == mir.OpStore && len(a) >= 2 && envSlot != mir.NoValue && a[0] == envSlot && a[1] == envParamID {
					continue
				}
				scanArgs := a
				if v.Op.RequiresMem() && len(scanArgs) > 0 {
					scanArgs = scanArgs[:len(scanArgs)-1]
				}
				for _, arg := range scanArgs {
					if int(arg) < nv && isEnvVal[arg] {
						envEscapes = true
						break
					}
				}
				if envEscapes {
					break
				}
			}
			if !envEscapes && len(envFieldIdx) > 0 {
				badField := make(map[int64]bool)
				for i := range fn.Values {
					v := &fn.Values[i]
					a := fn.ValueArgs(mir.ValueID(i))
					if v.Op == mir.OpLoad && len(a) >= 1 {
						if _, ok := envFieldIdx[a[0]]; ok {
							continue
						}
					}
					scanArgs := a
					if v.Op.RequiresMem() && len(scanArgs) > 0 {
						scanArgs = scanArgs[:len(scanArgs)-1]
					}
					for _, arg := range scanArgs {
						if fidx, ok := envFieldIdx[arg]; ok {
							badField[fidx] = true
						}
					}
				}
				firstByField := make(map[int64]mir.ValueID)
				for i := range fn.Values {
					vid := mir.ValueID(i)
					fidx, ok := envFieldIdx[vid]
					if !ok || badField[fidx] {
						continue
					}
					canon, exists := firstByField[fidx]
					if !exists {
						canon = vid
						firstByField[fidx] = canon
					}
					envFieldCanon[vid] = canon
				}
			}
		}
	}

	// canonicalSliceKey resolves a slice value to a canonical immutable key,
	// unifying read-only closure `.env` field loads and single-store slice copies
	// (such as `.range.seq = c` emitted by Go `for i := range c`).
	canonicalSliceKey := func(id mir.ValueID) mir.ValueID {
		cur := id
		for step := 0; step < 4 && int(cur) < nv; step++ {
			v := &fn.Values[cur]
			if v.Op == mir.OpLoad {
				a := fn.ValueArgs(cur)
				if len(a) < 1 || int(a[0]) >= nv {
					return cur
				}
				ptr := a[0]
				if canon, ok := envFieldCanon[ptr]; ok {
					return canon
				}
				if fn.Values[ptr].Op == mir.OpAlloc && slotStoreCount[ptr] == 1 && !slotEscapesAddr[ptr] && isSlotDefBeforeUse(ptr) {
					sv := slotSingleVal[ptr]
					if int(sv) < nv {
						svOp := fn.Values[sv].Op
						if svOp == mir.OpParam {
							return sv
						}
						if svOp == mir.OpLoad {
							sa := fn.ValueArgs(sv)
							if len(sa) >= 1 && int(sa[0]) < nv {
								if canon, ok := envFieldCanon[sa[0]]; ok {
									return canon
								}
								if fn.Values[sa[0]].Op == mir.OpAlloc && slotStoreCount[sa[0]] == 1 && !slotEscapesAddr[sa[0]] && isSlotDefBeforeUse(sa[0]) {
									cur = sv
									continue
								}
							}
						}
					}
				}
				return ptr
			}
			break
		}
		return cur
	}

	// Track known slice lengths from OpSliceMake(len, cap, mem):
	//   knownLenVal[sliceKey] = canonical length value (or OpConstInt)
	//   knownConstLen[sliceKey] = constant int64 length (>= 0)
	knownLenVal := make(map[mir.ValueID]mir.ValueID)
	knownConstLen := make(map[mir.ValueID]int64)
	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op == mir.OpSliceMake {
			args := fn.ValueArgs(mir.ValueID(i))
			if len(args) >= 1 {
				lk := canonicalSource(fn, args[0])
				knownLenVal[mir.ValueID(i)] = lk
				if int(args[0]) < nv && fn.Values[args[0]].Op == mir.OpConstInt && fn.Values[args[0]].AuxInt >= 0 {
					knownConstLen[mir.ValueID(i)] = fn.Values[args[0]].AuxInt
				}
			}
		}
	}
	for slot, cnt := range slotStoreCount {
		if cnt != 1 {
			continue
		}
		val := slotSingleVal[slot]
		if lk, ok := knownLenVal[val]; ok {
			knownLenVal[slot] = lk
		}
		if cl, ok := knownConstLen[val]; ok {
			knownConstLen[slot] = cl
		}
	}

	// Reverse index: length-value/const -> slice keys having that exact length.
	slicesByLenKey := make(map[mir.ValueID][]mir.ValueID)
	slicesByConstLen := make(map[int64][]mir.ValueID)
	for sk, lk := range knownLenVal {
		slicesByLenKey[lk] = append(slicesByLenKey[lk], sk)
	}
	for sk, cl := range knownConstLen {
		slicesByConstLen[cl] = append(slicesByConstLen[cl], sk)
	}

	isUnsignedKind := func(tid hir.TypeID) bool {
		if int(tid) >= len(types) || tid == 0 {
			return false
		}
		switch types[tid].Kind {
		case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
			return true
		}
		return false
	}
	isNarrowUnsignedKind := func(tid hir.TypeID) bool {
		if int(tid) >= len(types) || tid == 0 {
			return false
		}
		switch types[tid].Kind {
		case hir.TypeUint8, hir.TypeUint16, hir.TypeUint32:
			return true
		}
		return false
	}
	isWideUnsignedKind := func(tid hir.TypeID) bool {
		if int(tid) >= len(types) || tid == 0 {
			return false
		}
		switch types[tid].Kind {
		case hir.TypeUint, hir.TypeUint64, hir.TypeUintptr:
			return true
		}
		return false
	}
	// isWideningValuePreservingConv reports whether converting srcTid -> dstTid
	// preserves every mathematical integer value across both 32-bit and 64-bit targets.
	isWideningValuePreservingConv := func(srcTid, dstTid hir.TypeID) bool {
		if srcTid == 0 || dstTid == 0 || int(srcTid) >= len(types) || int(dstTid) >= len(types) {
			return false
		}
		sk, dk := types[srcTid].Kind, types[dstTid].Kind
		if sk == dk {
			return true
		}
		switch sk {
		case hir.TypeUint8:
			switch dk {
			case hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUint, hir.TypeUintptr,
				hir.TypeInt16, hir.TypeInt32, hir.TypeInt64, hir.TypeInt:
				return true
			}
		case hir.TypeUint16:
			switch dk {
			case hir.TypeUint32, hir.TypeUint64, hir.TypeUint, hir.TypeUintptr,
				hir.TypeInt32, hir.TypeInt64, hir.TypeInt:
				return true
			}
		case hir.TypeUint32:
			switch dk {
			case hir.TypeUint64, hir.TypeUint, hir.TypeUintptr, hir.TypeInt64:
				return true
			}
		case hir.TypeInt8:
			switch dk {
			case hir.TypeInt16, hir.TypeInt32, hir.TypeInt64, hir.TypeInt:
				return true
			}
		case hir.TypeInt16:
			switch dk {
			case hir.TypeInt32, hir.TypeInt64, hir.TypeInt:
				return true
			}
		case hir.TypeInt32:
			switch dk {
			case hir.TypeInt64, hir.TypeInt:
				return true
			}
		case hir.TypeInt:
			return dk == hir.TypeInt64
		case hir.TypeUint:
			return dk == hir.TypeUint64
		}
		return false
	}
	// canonicalIdxSource unwraps value-preserving widening conversions (e.g.
	// uint64(index) where index is uint32) before canonicalSource so guards like
	// `uint64(index) >= uint64(len(heap))` match `heap[index]`.
	canonicalIdxSource := func(id mir.ValueID) mir.ValueID {
		cur := id
		for step := 0; step < 3 && int(cur) < nv; step++ {
			v := &fn.Values[cur]
			if v.Op != mir.OpConvert {
				break
			}
			a := fn.ValueArgs(cur)
			if len(a) < 1 || int(a[0]) >= nv {
				break
			}
			if !isWideningValuePreservingConv(fn.Values[a[0]].Type, v.Type) {
				break
			}
			cur = a[0]
		}
		return canonicalSource(fn, cur)
	}

	// resolveLenSlice resolves `len(s)`, value-preserving casts like `uint64(len(s))`,
	// or a single-store local `n := len(s)` to the immutable slice key `s`.
	resolveLenSlice := func(id mir.ValueID) (mir.ValueID, bool) {
		if int(id) >= nv {
			return mir.NoValue, false
		}
		cur := id
		for step := 0; step < 4 && int(cur) < nv; step++ {
			v := &fn.Values[cur]
			if v.Op == mir.OpLoad {
				a := fn.ValueArgs(cur)
				if len(a) >= 1 && slotStoreCount[a[0]] == 1 && !slotEscapesAddr[a[0]] {
					cur = slotSingleVal[a[0]]
					continue
				}
				break
			}
			if v.Op == mir.OpConvert {
				a := fn.ValueArgs(cur)
				if len(a) < 1 || int(a[0]) >= nv {
					break
				}
				// len(s) is always in [0, MaxInt], so widening/signedness conversions to
				// int/int64/uint/uint64/uintptr are 100% value-preserving.
				srcTid, dstTid := fn.Values[a[0]].Type, v.Type
				if srcTid == 0 || dstTid == 0 || int(srcTid) >= len(types) || int(dstTid) >= len(types) {
					break
				}
				sk, dk := types[srcTid].Kind, types[dstTid].Kind
				if (sk == hir.TypeInt || sk == hir.TypeInt64) &&
					(dk == hir.TypeInt || dk == hir.TypeInt64 || dk == hir.TypeUint || dk == hir.TypeUint64 || dk == hir.TypeUintptr) {
					cur = a[0]
					continue
				}
				break
			}
			break
		}
		if int(cur) < nv && fn.Values[cur].Op == mir.OpStringLen {
			a := fn.ValueArgs(cur)
			if len(a) == 1 {
				bk := canonicalSliceKey(a[0])
				if isImmutableKey(bk) {
					return bk, true
				}
			}
		}
		return mir.NoValue, false
	}

	// decomposeIdxOffset splits `id` into `(idxKey, constOff)` where:
	//   - `idx + C` / `C + idx` (0 <= C <= 4096) -> `(idxKey, +C)`
	//   - `idx - C` (0 < C <= 4096)             -> `(idxKey, -C)`
	decomposeIdxOffset := func(id mir.ValueID) (mir.ValueID, int64) {
		if int(id) >= nv {
			return id, 0
		}
		v := &fn.Values[id]
		if v.Op == mir.OpAdd {
			a := fn.ValueArgs(id)
			if len(a) == 2 {
				if int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt >= 0 && fn.Values[a[1]].AuxInt <= 4096 {
					return canonicalIdxSource(a[0]), fn.Values[a[1]].AuxInt
				}
				if int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpConstInt && fn.Values[a[0]].AuxInt >= 0 && fn.Values[a[0]].AuxInt <= 4096 {
					return canonicalIdxSource(a[1]), fn.Values[a[0]].AuxInt
				}
			}
		}
		if v.Op == mir.OpSub {
			a := fn.ValueArgs(id)
			if len(a) == 2 && int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt > 0 && fn.Values[a[1]].AuxInt <= 4096 {
				return canonicalIdxSource(a[0]), -fn.Values[a[1]].AuxInt
			}
		}
		return canonicalIdxSource(id), 0
	}

	// 2. Compute immediate dominators over fn.Blocks (Cooper-Harvey-Kennedy).
	dt := mir.ComputeDomTree(fn)
	idom := dt.IDom

	// Track which OpAlloc slots are written in each block so mutable-slot facts
	// are never relied upon after an in-block reassignment (e.g. `i--; s[i]`).
	slotWrittenInBlock := make([]map[mir.ValueID]bool, nb)
	for bi := range fn.Blocks {
		for _, vid := range fn.Blocks[bi].Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpStore {
				a := fn.ValueArgs(vid)
				if len(a) >= 1 && int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpAlloc {
					if slotWrittenInBlock[bi] == nil {
						slotWrittenInBlock[bi] = make(map[mir.ValueID]bool)
					}
					slotWrittenInBlock[bi][a[0]] = true
				}
			}
		}
	}

	// Deduce exact non-negative constant lengths for OpSliceSub(base, lo, hi [, max])
	// whenever `hi - lo == K` holds algebraically mod 2^W (and thus exactly in
	// post-OpSliceSub code where `0 <= lo <= hi <= limit` is enforced by the trap):
	//   - Direct constants: `s[a : b]` -> `b - a`
	//   - Offset form: `s[x+c0 : x+c1]` / `s[lo : lo+K]` -> `c1 - c0`
	//   - Scaled-stride form: `c[i*N : (i+1)*N]`, `c[(i+c0)*N : (i+c1)*N]`,
	//     commuted `c[N*i : N*(i+1)]`, and shift-scaled `c[i<<S : (i+1)<<S]`.
	wordBits := 64
	if fn.Target != nil && fn.Target.GoWordSize == 4 {
		wordBits = 32
	}
	maxWordSigned := int64((uint64(1) << (wordBits - 1)) - 1)
	intTypeBounds := func(tid hir.TypeID) (bits int, signed bool, maxDelta int64, ok bool) {
		if tid == 0 || int(tid) >= len(types) {
			return wordBits, true, maxWordSigned, true
		}
		switch types[tid].Kind {
		case hir.TypeInt8:
			return 8, true, 127, true
		case hir.TypeUint8:
			return 8, false, 255, true
		case hir.TypeInt16:
			return 16, true, 32767, true
		case hir.TypeUint16:
			return 16, false, 65535, true
		case hir.TypeInt32:
			return 32, true, (1 << 31) - 1, true
		case hir.TypeUint32:
			m := int64(0xffffffff)
			if m > maxWordSigned {
				m = maxWordSigned
			}
			return 32, false, m, true
		case hir.TypeInt:
			return wordBits, true, maxWordSigned, true
		case hir.TypeUint, hir.TypeUintptr:
			return wordBits, false, maxWordSigned, true
		case hir.TypeInt64:
			return 64, true, maxWordSigned, true
		case hir.TypeUint64:
			return 64, false, maxWordSigned, true
		}
		return 0, false, 0, false
	}
	dominatesVal := func(defID, useID mir.ValueID) bool {
		if int(defID) >= nv || int(useID) >= nv {
			return false
		}
		db := fn.Values[defID].Block
		ub := fn.Values[useID].Block
		if db == ub {
			return valPos[defID] < valPos[useID]
		}
		return dt.Dominates(db, ub)
	}
	var sameRuntimeIntVal func(a, b mir.ValueID, depth int) bool
	sameRuntimeIntVal = func(a, b mir.ValueID, depth int) bool {
		if depth > 4 || int(a) >= nv || int(b) >= nv {
			return false
		}
		if a == b {
			return true
		}
		va, vb := &fn.Values[a], &fn.Values[b]
		if va.Op == mir.OpConvert && vb.Op == mir.OpConvert && va.Type == vb.Type {
			aa, ab := fn.ValueArgs(a), fn.ValueArgs(b)
			if len(aa) == 1 && len(ab) == 1 && int(aa[0]) < nv && int(ab[0]) < nv &&
				fn.Values[aa[0]].Type == fn.Values[ab[0]].Type {
				return sameRuntimeIntVal(aa[0], ab[0], depth+1)
			}
		}
		if va.Op == mir.OpLoad && vb.Op == mir.OpLoad {
			aa, ab := fn.ValueArgs(a), fn.ValueArgs(b)
			if len(aa) < 1 || len(ab) < 1 {
				return false
			}
			pa, pb := aa[0], ab[0]
			if ca, okA := envFieldCanon[pa]; okA {
				if cb, okB := envFieldCanon[pb]; okB && ca == cb {
					return true
				}
			}
			if pa == pb && int(pa) < nv && fn.Values[pa].Op == mir.OpAlloc && !slotEscapesAddr[pa] {
				if len(aa) >= 2 && len(ab) >= 2 && aa[1] == ab[1] {
					return true
				}
				if va.Block == vb.Block {
					loP, hiP := valPos[a], valPos[b]
					if loP > hiP {
						loP, hiP = hiP, loP
					}
					vals := fn.Blocks[va.Block].Values
					for p := loP + 1; p < hiP; p++ {
						vid := vals[p]
						if fn.Values[vid].Op == mir.OpStore {
							sa := fn.ValueArgs(vid)
							if len(sa) >= 1 && sa[0] == pa {
								return false
							}
						}
					}
					return true
				}
				first, second := a, b
				if dt.Dominates(vb.Block, va.Block) {
					first, second = b, a
				} else if !dt.Dominates(va.Block, vb.Block) {
					return false
				}
				b1 := int(fn.Values[first].Block)
				b2 := int(fn.Values[second].Block)
				if slotWrittenInBlock[b2][pa] {
					return false
				}
				vals1 := fn.Blocks[b1].Values
				for p := valPos[first] + 1; p < len(vals1); p++ {
					vid := vals1[p]
					if fn.Values[vid].Op == mir.OpStore {
						sa := fn.ValueArgs(vid)
						if len(sa) >= 1 && sa[0] == pa {
							return false
						}
					}
				}
				visited := make([]bool, nb)
				visited[b1] = true
				visited[b2] = true
				work := make([]int, 0, 8)
				for _, p := range fn.Blocks[b2].Preds {
					pi := int(p)
					if pi >= 0 && pi < nb && !visited[pi] {
						if slotWrittenInBlock[pi][pa] {
							return false
						}
						visited[pi] = true
						work = append(work, pi)
					}
				}
				for len(work) > 0 {
					cur := work[len(work)-1]
					work = work[:len(work)-1]
					for _, p := range fn.Blocks[cur].Preds {
						pi := int(p)
						if pi >= 0 && pi < nb && !visited[pi] {
							if slotWrittenInBlock[pi][pa] {
								return false
							}
							visited[pi] = true
							work = append(work, pi)
						}
					}
				}
				return true
			}
		}
		return false
	}
	type affineExpr struct {
		hasVar bool
		varVal mir.ValueID
		scale  int64
		offset int64
	}
	var parseAffineExpr func(id mir.ValueID, expectedBits int, depth int) (affineExpr, bool)
	parseAffineExpr = func(id mir.ValueID, expectedBits int, depth int) (affineExpr, bool) {
		if int(id) >= nv {
			return affineExpr{}, false
		}
		v := &fn.Values[id]
		if v.Op == mir.OpConstInt {
			return affineExpr{hasVar: false, offset: v.AuxInt}, true
		}
		bits, _, _, ok := intTypeBounds(v.Type)
		if !ok || bits != expectedBits {
			return affineExpr{}, false
		}
		if depth < 4 {
			args := fn.ValueArgs(id)
			switch v.Op {
			case mir.OpLoad:
				if len(args) >= 1 && int(args[0]) < nv {
					slot := args[0]
					if fn.Values[slot].Op == mir.OpAlloc && slotStoreCount[slot] == 1 && !slotEscapesAddr[slot] {
						if stID, hasSt := slotSingleStoreID[slot]; hasSt && dominatesVal(stID, id) {
							sv := slotSingleVal[slot]
							if int(sv) < nv {
								if fn.Values[sv].Op == mir.OpConstInt {
									return affineExpr{hasVar: false, offset: fn.Values[sv].AuxInt}, true
								}
								if svBits, _, _, svOK := intTypeBounds(fn.Values[sv].Type); svOK && svBits == expectedBits {
									if ae, ok := parseAffineExpr(sv, expectedBits, depth+1); ok {
										return ae, true
									}
								}
							}
						}
					}
				}
			case mir.OpAdd:
				if len(args) == 2 {
					a0, ok0 := parseAffineExpr(args[0], expectedBits, depth+1)
					a1, ok1 := parseAffineExpr(args[1], expectedBits, depth+1)
					if ok0 && ok1 {
						if !a0.hasVar {
							if off, ok := checkedAdd64(a1.offset, a0.offset); ok {
								return affineExpr{hasVar: a1.hasVar, varVal: a1.varVal, scale: a1.scale, offset: off}, true
							}
						} else if !a1.hasVar {
							if off, ok := checkedAdd64(a0.offset, a1.offset); ok {
								return affineExpr{hasVar: a0.hasVar, varVal: a0.varVal, scale: a0.scale, offset: off}, true
							}
						} else if sameRuntimeIntVal(a0.varVal, a1.varVal, 0) {
							sc, okS := checkedAdd64(a0.scale, a1.scale)
							off, okO := checkedAdd64(a0.offset, a1.offset)
							if okS && okO {
								return affineExpr{hasVar: sc != 0, varVal: a0.varVal, scale: sc, offset: off}, true
							}
						}
					}
				}
			case mir.OpSub:
				if len(args) == 2 {
					a0, ok0 := parseAffineExpr(args[0], expectedBits, depth+1)
					a1, ok1 := parseAffineExpr(args[1], expectedBits, depth+1)
					if ok0 && ok1 {
						if !a1.hasVar {
							if off, ok := checkedSub64(a0.offset, a1.offset); ok {
								return affineExpr{hasVar: a0.hasVar, varVal: a0.varVal, scale: a0.scale, offset: off}, true
							}
						} else if a0.hasVar && sameRuntimeIntVal(a0.varVal, a1.varVal, 0) {
							sc, okS := checkedSub64(a0.scale, a1.scale)
							off, okO := checkedSub64(a0.offset, a1.offset)
							if okS && okO {
								return affineExpr{hasVar: sc != 0, varVal: a0.varVal, scale: sc, offset: off}, true
							}
						}
					}
				}
			case mir.OpMul:
				if len(args) == 2 {
					a0, ok0 := parseAffineExpr(args[0], expectedBits, depth+1)
					a1, ok1 := parseAffineExpr(args[1], expectedBits, depth+1)
					if ok0 && ok1 {
						var k int64
						var other affineExpr
						haveConst := false
						if !a1.hasVar {
							k, other, haveConst = a1.offset, a0, true
						} else if !a0.hasVar {
							k, other, haveConst = a0.offset, a1, true
						}
						if haveConst {
							if k == 0 {
								return affineExpr{hasVar: false, offset: 0}, true
							}
							sc, okS := checkedMul64(other.scale, k)
							off, okO := checkedMul64(other.offset, k)
							if okS && okO {
								return affineExpr{hasVar: other.hasVar && sc != 0, varVal: other.varVal, scale: sc, offset: off}, true
							}
						}
					}
				}
			case mir.OpShl:
				if len(args) == 2 {
					a0, ok0 := parseAffineExpr(args[0], expectedBits, depth+1)
					a1, ok1 := parseAffineExpr(args[1], expectedBits, depth+1)
					if ok0 && ok1 && !a1.hasVar && a1.offset >= 0 && a1.offset < 62 {
						k := int64(1) << uint(a1.offset)
						sc, okS := checkedMul64(a0.scale, k)
						off, okO := checkedMul64(a0.offset, k)
						if okS && okO {
							return affineExpr{hasVar: a0.hasVar && sc != 0, varVal: a0.varVal, scale: sc, offset: off}, true
						}
					}
				}
			}
		}
		return affineExpr{hasVar: true, varVal: id, scale: 1, offset: 0}, true
	}
	deduceSliceSubConstLen := func(subID mir.ValueID) (int64, bool) {
		args := fn.ValueArgs(subID)
		if len(args) < 3 {
			return 0, false
		}
		lo, hi := args[1], args[2]
		if int(lo) >= nv || int(hi) >= nv {
			return 0, false
		}
		loBits, loSigned, loMax, loOK := intTypeBounds(fn.Values[lo].Type)
		hiBits, hiSigned, hiMax, hiOK := intTypeBounds(fn.Values[hi].Type)
		if !loOK || !hiOK {
			return 0, false
		}
		aLo, okL := parseAffineExpr(lo, loBits, 0)
		aHi, okH := parseAffineExpr(hi, hiBits, 0)
		if !okL || !okH {
			return 0, false
		}
		if !aLo.hasVar && !aHi.hasVar {
			maxD := loMax
			if hiMax < maxD {
				maxD = hiMax
			}
			if aLo.offset >= 0 && aHi.offset >= aLo.offset && aHi.offset <= maxD {
				if delta, ok := checkedSub64(aHi.offset, aLo.offset); ok && delta >= 0 && delta <= maxD {
					return delta, true
				}
			}
			return 0, false
		}
		if aLo.hasVar && aHi.hasVar {
			if loBits != hiBits || loSigned != hiSigned {
				return 0, false
			}
			if aLo.scale != aHi.scale || aLo.scale == 0 {
				return 0, false
			}
			if !sameRuntimeIntVal(aLo.varVal, aHi.varVal, 0) {
				return 0, false
			}
			if delta, ok := checkedSub64(aHi.offset, aLo.offset); ok && delta >= 0 && delta <= loMax {
				return delta, true
			}
		}
		return 0, false
	}
	subConstLen := make(map[mir.ValueID]int64)
	for i := range fn.Values {
		if fn.Values[i].Op == mir.OpSliceSub {
			if cl, ok := deduceSliceSubConstLen(mir.ValueID(i)); ok {
				subConstLen[mir.ValueID(i)] = cl
			}
		}
	}

	nonNegSlots := findNonNegativeSlots(fn, slotEscapesAddr)
	nonNegPhis := findNonNegativePhis(fn, types, nonNegSlots)

	isAlwaysNonNegVal := func(id mir.ValueID) bool {
		if int(id) >= nv {
			return false
		}
		v := &fn.Values[id]
		if v.Op == mir.OpConstInt {
			return v.AuxInt >= 0
		}
		if v.Op == mir.OpStringLen || v.Op == mir.OpSliceCap {
			return true
		}
		if isUnsignedKind(v.Type) {
			return true
		}
		if v.Op == mir.OpConvert {
			a := fn.ValueArgs(id)
			if len(a) >= 1 && int(a[0]) < nv && isNarrowUnsignedKind(fn.Values[a[0]].Type) {
				return true
			}
		}
		if _, ok := bitmaskUpperBound(fn, id); ok {
			return true
		}
		k := canonicalIdxSource(id)
		if nonNegSlots[k] || nonNegPhis[k] {
			return true
		}
		if int(k) < nv && k != id && isUnsignedKind(fn.Values[k].Type) {
			return true
		}
		return false
	}

	// maxUnsignedVal derives a sound upper bound for an integer expression to
	// prove that `u + addOff` cannot wrap unsigned arithmetic (e.g.
	// `at := uint64(uint32(ref)) * 4; at + 4 <= uint64(len(views))`).
	var maxUnsignedVal func(id mir.ValueID, depth int) (uint64, bool)
	maxUnsignedVal = func(id mir.ValueID, depth int) (uint64, bool) {
		if depth > 4 || int(id) >= nv {
			return 0, false
		}
		v := &fn.Values[id]
		if v.Op == mir.OpConstInt {
			if v.AuxInt >= 0 {
				return uint64(v.AuxInt), true
			}
			return 0, false
		}
		if v.Op == mir.OpStringLen || v.Op == mir.OpSliceCap {
			return (1 << 63) - 1, true
		}
		if v.Op == mir.OpLoad {
			a := fn.ValueArgs(id)
			if len(a) >= 1 && int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpAlloc &&
				slotStoreCount[a[0]] == 1 && !slotEscapesAddr[a[0]] {
				if ub, ok := maxUnsignedVal(slotSingleVal[a[0]], depth+1); ok {
					return ub, true
				}
			}
		}
		if v.Op == mir.OpConvert {
			a := fn.ValueArgs(id)
			if len(a) >= 1 && int(a[0]) < nv {
				src := a[0]
				if isWideningValuePreservingConv(fn.Values[src].Type, v.Type) {
					if ub, ok := maxUnsignedVal(src, depth+1); ok {
						return ub, true
					}
				}
				if isAlwaysNonNegVal(src) && isUnsignedKind(v.Type) {
					if ub, ok := maxUnsignedVal(src, depth+1); ok {
						return ub, true
					}
					return (1 << 63) - 1, true
				}
			}
		}
		switch v.Op {
		case mir.OpBitAnd:
			if maskMax, ok := bitmaskUpperBound(fn, id); ok {
				return uint64(maskMax), true
			}
		case mir.OpMul:
			a := fn.ValueArgs(id)
			if len(a) == 2 && isUnsignedKind(v.Type) {
				var c int64 = -1
				var other mir.ValueID
				if int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt >= 0 && fn.Values[a[1]].AuxInt <= (1<<24) {
					c, other = fn.Values[a[1]].AuxInt, a[0]
				} else if int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpConstInt && fn.Values[a[0]].AuxInt >= 0 && fn.Values[a[0]].AuxInt <= (1<<24) {
					c, other = fn.Values[a[0]].AuxInt, a[1]
				}
				if c >= 0 {
					if ub, ok := maxUnsignedVal(other, depth+1); ok && ub <= (1<<38) {
						return ub * uint64(c), true
					}
				}
			}
		case mir.OpShl:
			a := fn.ValueArgs(id)
			if len(a) == 2 && isUnsignedKind(v.Type) && int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt {
				sh := fn.Values[a[1]].AuxInt
				if sh >= 0 && sh <= 24 {
					if ub, ok := maxUnsignedVal(a[0], depth+1); ok && ub <= (1<<38) {
						return ub << uint(sh), true
					}
				}
			}
		case mir.OpShr:
			a := fn.ValueArgs(id)
			if len(a) == 2 && isUnsignedKind(v.Type) && int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt {
				sh := fn.Values[a[1]].AuxInt
				if sh >= 1 && sh < 64 {
					return (^uint64(0)) >> uint(sh), true
				}
			}
		case mir.OpRem:
			a := fn.ValueArgs(id)
			if len(a) == 2 && isUnsignedKind(v.Type) && int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt >= 2 {
				return uint64(fn.Values[a[1]].AuxInt - 1), true
			}
		case mir.OpDiv:
			a := fn.ValueArgs(id)
			if len(a) == 2 && isUnsignedKind(v.Type) && int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt >= 2 {
				return (^uint64(0)) / uint64(fn.Values[a[1]].AuxInt), true
			}
		case mir.OpAdd:
			a := fn.ValueArgs(id)
			if len(a) == 2 && isUnsignedKind(v.Type) {
				if ub0, ok0 := maxUnsignedVal(a[0], depth+1); ok0 {
					if ub1, ok1 := maxUnsignedVal(a[1], depth+1); ok1 && ub0 <= (^uint64(0))-ub1 {
						return ub0 + ub1, true
					}
				}
			}
		}
		if int(v.Type) < len(types) && v.Type != 0 {
			switch types[v.Type].Kind {
			case hir.TypeUint8:
				return 0xff, true
			case hir.TypeUint16:
				return 0xffff, true
			case hir.TypeUint32:
				return 0xffffffff, true
			case hir.TypeInt8:
				if isAlwaysNonNegVal(id) {
					return 0x7f, true
				}
			case hir.TypeInt16:
				if isAlwaysNonNegVal(id) {
					return 0x7fff, true
				}
			case hir.TypeInt32:
				if isAlwaysNonNegVal(id) {
					return 0x7fffffff, true
				}
			}
		}
		return 0, false
	}
	// isWideUnsignedAddSafe verifies that an OpAdd `base + addOff` of wide unsigned
	// type cannot wrap around its bit width (64 bits for uint64; conservative 32 bits
	// for uint/uintptr so proof holds on both 32-bit and 64-bit targets).
	isWideUnsignedAddSafe := func(addID mir.ValueID, addOff int64) bool {
		if addOff <= 0 || int(addID) >= nv {
			return true
		}
		v := &fn.Values[addID]
		if v.Op != mir.OpAdd || int(v.Type) >= len(types) || v.Type == 0 {
			return false
		}
		var maxLimit uint64
		switch types[v.Type].Kind {
		case hir.TypeUint64:
			maxLimit = (^uint64(0)) - uint64(addOff)
		case hir.TypeUint, hir.TypeUintptr:
			maxLimit = 0xffffffff - uint64(addOff)
		default:
			return false
		}
		a := fn.ValueArgs(addID)
		if len(a) != 2 {
			return false
		}
		var base mir.ValueID = mir.NoValue
		if int(a[1]) < nv && fn.Values[a[1]].Op == mir.OpConstInt && fn.Values[a[1]].AuxInt == addOff {
			base = a[0]
		} else if int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpConstInt && fn.Values[a[0]].AuxInt == addOff {
			base = a[1]
		}
		if base == mir.NoValue {
			return false
		}
		ub, ok := maxUnsignedVal(base, 0)
		return ok && ub <= maxLimit
	}

	// Identify countdown loop slots (`for i := len(s)-1; i >= 0; i--`):
	// initialized to `len(s) - K` (K >= 1, s immutable) and only ever decremented by C >= 1.
	type countdownInfo struct {
		baseKey mir.ValueID
		minDrop int64 // >= 1
	}
	countdownSlots := make(map[mir.ValueID]countdownInfo)
	{
		badCD := make(map[mir.ValueID]bool)
		for i := range fn.Values {
			v := &fn.Values[i]
			if v.Op != mir.OpStore {
				continue
			}
			a := fn.ValueArgs(mir.ValueID(i))
			if len(a) < 2 {
				continue
			}
			slot, val := a[0], a[1]
			if int(slot) >= nv || fn.Values[slot].Op != mir.OpAlloc || slotEscapesAddr[slot] {
				continue
			}
			if badCD[slot] {
				continue
			}
			vv := &fn.Values[val]
			if vv.Op == mir.OpSub {
				sa := fn.ValueArgs(val)
				if len(sa) == 2 && int(sa[1]) < nv && fn.Values[sa[1]].Op == mir.OpConstInt && fn.Values[sa[1]].AuxInt >= 1 {
					c := fn.Values[sa[1]].AuxInt
					if canonicalSource(fn, sa[0]) == slot {
						continue // monotonic decrement `slot = load(slot) - c`
					}
					if bk, ok := resolveLenSlice(sa[0]); ok {
						if prev, exists := countdownSlots[slot]; !exists {
							countdownSlots[slot] = countdownInfo{baseKey: bk, minDrop: c}
						} else if prev.baseKey == bk {
							if c < prev.minDrop {
								prev.minDrop = c
								countdownSlots[slot] = prev
							}
						} else {
							badCD[slot] = true
						}
						continue
					}
				}
			}
			badCD[slot] = true
		}
		for s := range badCD {
			delete(countdownSlots, s)
		}
	}

	type boundFact struct {
		factBlk  int
		factPos  int         // 0 = block entry; >0 = instruction pos+1 within factBlk
		idxKey   mir.ValueID // canonical value or local slot
		baseKey  mir.ValueID // canonical slice value or local slot
		headroom int64       // proven: idxKey + headroom <= len(baseKey) (headroom >= 0)
	}
	type maxValFact struct {
		factBlk int
		factPos int         // 0 = block entry; >0 = instruction pos+1 within factBlk
		idxKey  mir.ValueID // proven: 0 <= idxKey <= maxVal (maxVal >= 0)
		maxVal  int64
	}
	type lenGEFact struct {
		longerKey  mir.ValueID // proven: len(longerKey) >= len(shorterKey)
		shorterKey mir.ValueID
	}
	type minValFact struct {
		factBlk int
		idxKey  mir.ValueID // proven: idxKey >= minVal (minVal >= 0)
		minVal  int64
	}
	type minLenFact struct {
		baseKey mir.ValueID // proven: len(baseKey) >= minLen
		minLen  int64
	}
	type slotLELenFact struct {
		slot    mir.ValueID // proven: load(slot) <= len(baseKey) at and under this block
		baseKey mir.ValueID
	}
	blockFacts := make([][]boundFact, nb)
	blockMaxVal := make([][]maxValFact, nb)
	blockLenGE := make([][]lenGEFact, nb)
	blockMinVal := make([][]minValFact, nb)
	blockMinLen := make([][]minLenFact, nb)
	blockSlotLELen := make([][]slotLELenFact, nb)

	// Detect `min(len(a), len(b), ...)` length-clamping patterns on non-escaping OpAlloc slots:
	//   n := len(a)
	//   if len(b) < n { n = len(b) }   (and N-way chains / 2-arm min(len(a), len(b)))
	// Every guarded store only decreases `n`, so after the merge block `n <= len(a)` and `n <= len(b)`.
	{
		type slotStoreInfo struct {
			blk int
			pos int
			val mir.ValueID
		}
		storesBySlot := make(map[mir.ValueID][]slotStoreInfo)
		for bi := range fn.Blocks {
			for pos, vid := range fn.Blocks[bi].Values {
				v := &fn.Values[vid]
				if v.Op != mir.OpStore {
					continue
				}
				a := fn.ValueArgs(vid)
				if len(a) < 2 || int(a[0]) >= nv || fn.Values[a[0]].Op != mir.OpAlloc || slotEscapesAddr[a[0]] {
					continue
				}
				if slotStoreCount[a[0]] < 2 {
					continue
				}
				storesBySlot[a[0]] = append(storesBySlot[a[0]], slotStoreInfo{blk: bi, pos: pos, val: a[1]})
			}
		}
		// Helper: check if branch `pb` tests `len(bk) <(=) load(slot)` (or `load(slot) >(=) len(bk)`)
		// on edge `pb -> updBlk`, where `otherBlk` is the opposite branch target.
		isClampGuard := func(pb *mir.Block, updBlk mir.BlockID, slot, bk mir.ValueID) bool {
			if pb.Term != mir.TermBranch || pb.Cond == mir.NoValue || len(pb.Succs) < 2 {
				return false
			}
			cv := &fn.Values[pb.Cond]
			ca := fn.ValueArgs(pb.Cond)
			if len(ca) != 2 {
				return false
			}
			isTrueEdge := (pb.Succs[0] == updBlk)
			isFalseEdge := (pb.Succs[1] == updBlk)
			if !isTrueEdge && !isFalseEdge {
				return false
			}
			// Check whether operand `id` loads `slot` (possibly after a value-preserving convert).
			isSlotLoad := func(id mir.ValueID) bool {
				return canonicalIdxSource(id) == slot
			}
			// Check whether operand `id` is `len(bk)`.
			isLenOf := func(id mir.ValueID) bool {
				rbk, ok := resolveLenSlice(id)
				return ok && rbk == bk
			}
			// On edge pb -> updBlk we need: len(bk) <= load(slot), AND on the opposite edge: load(slot) <= len(bk).
			// True for `len(bk) < load(slot)` / `len(bk) <= load(slot)` on true edge,
			// or `load(slot) > len(bk)` / `load(slot) >= len(bk)` on true edge (and inverted on false edge).
			op := cv.Op
			if isFalseEdge {
				switch op {
				case mir.OpCmpLt:
					op = mir.OpCmpGeq
				case mir.OpCmpLeq:
					op = mir.OpCmpGt
				case mir.OpCmpGt:
					op = mir.OpCmpLeq
				case mir.OpCmpGeq:
					op = mir.OpCmpLt
				default:
					return false
				}
			}
			if (op == mir.OpCmpLt || op == mir.OpCmpLeq) && isLenOf(ca[0]) && isSlotLoad(ca[1]) {
				return true
			}
			if (op == mir.OpCmpGt || op == mir.OpCmpGeq) && isSlotLoad(ca[0]) && isLenOf(ca[1]) {
				return true
			}
			return false
		}
		for slot, sts := range storesBySlot {
			// Ignore a dead block-0 zero-init store if overwritten in block 0 before any load of `slot`.
			if len(sts) >= 2 && sts[0].blk == 0 && sts[1].blk == 0 &&
				int(sts[0].val) < nv && fn.Values[sts[0].val].Op == mir.OpConstInt && fn.Values[sts[0].val].AuxInt == 0 {
				loadedBetween := false
				for p := sts[0].pos + 1; p < sts[1].pos; p++ {
					vid := fn.Blocks[0].Values[p]
					if fn.Values[vid].Op == mir.OpLoad {
						la := fn.ValueArgs(vid)
						if len(la) >= 1 && la[0] == slot {
							loadedBetween = true
							break
						}
					}
				}
				if !loadedBetween {
					sts = sts[1:]
				}
			}
			if len(sts) < 2 {
				continue
			}
			// Find a single dominating init store `sts[initIdx]` to `len(bk0)`.
			initIdx := -1
			var initBK mir.ValueID
			for idx, st := range sts {
				bk, ok := resolveLenSlice(st.val)
				if !ok {
					continue
				}
				domAll := true
				for j, other := range sts {
					if j == idx {
						continue
					}
					if other.blk == st.blk || !dt.Dominates(mir.BlockID(st.blk), mir.BlockID(other.blk)) {
						domAll = false
						break
					}
				}
				if domAll {
					initIdx = idx
					initBK = bk
					break
				}
			}
			if initIdx >= 0 {
				initBlk := mir.BlockID(sts[initIdx].blk)
				type clampMerge struct {
					mergeBlk mir.BlockID
					bk       mir.ValueID
				}
				var merges []clampMerge
				allClamps := true
				for idx, st := range sts {
					if idx == initIdx {
						continue
					}
					bk, ok := resolveLenSlice(st.val)
					if !ok {
						allClamps = false
						break
					}
					ub := &fn.Blocks[st.blk]
					if len(ub.Preds) != 1 || ub.Term != mir.TermJump || len(ub.Succs) != 1 {
						allClamps = false
						break
					}
					pbID := ub.Preds[0]
					pb := &fn.Blocks[pbID]
					mergeID := ub.Succs[0]
					if !isClampGuard(pb, ub.ID, slot, bk) {
						allClamps = false
						break
					}
					otherSucc := pb.Succs[0]
					if otherSucc == ub.ID {
						otherSucc = pb.Succs[1]
					}
					otherPred := pbID
					if otherSucc != mergeID {
						// mir/builder always emits an empty `if.else` block jumping to `if.merge`.
						ob := &fn.Blocks[otherSucc]
						if len(ob.Preds) != 1 || ob.Preds[0] != pbID ||
							ob.Term != mir.TermJump || len(ob.Succs) != 1 || ob.Succs[0] != mergeID ||
							slotWrittenInBlock[otherSucc][slot] {
							allClamps = false
							break
						}
						otherPred = otherSucc
					}
					mb := &fn.Blocks[mergeID]
					if len(mb.Preds) != 2 ||
						!((mb.Preds[0] == otherPred && mb.Preds[1] == ub.ID) || (mb.Preds[0] == ub.ID && mb.Preds[1] == otherPred)) {
						allClamps = false
						break
					}
					merges = append(merges, clampMerge{mergeBlk: mergeID, bk: bk})
				}
				if allClamps && len(merges) > 0 {
					// Every update only decreases `slot`, so `slot <= len(initBK)` holds at every merge
					// (and post-init), and `slot <= len(m.bk)` holds at and under `m.mergeBlk`!
					for _, m := range merges {
						blockSlotLELen[m.mergeBlk] = append(blockSlotLELen[m.mergeBlk],
							slotLELenFact{slot: slot, baseKey: initBK},
							slotLELenFact{slot: slot, baseKey: m.bk},
						)
					}
					_ = initBlk
				}
				continue
			}
			// Also handle 2-arm `if len(a) < len(b) { n = len(a) } else { n = len(b) }` (Go builtin min).
			if len(sts) == 2 {
				bk0, ok0 := resolveLenSlice(sts[0].val)
				bk1, ok1 := resolveLenSlice(sts[1].val)
				b0, b1 := &fn.Blocks[sts[0].blk], &fn.Blocks[sts[1].blk]
				if ok0 && ok1 && bk0 != bk1 &&
					len(b0.Preds) == 1 && len(b1.Preds) == 1 && b0.Preds[0] == b1.Preds[0] &&
					b0.Term == mir.TermJump && b1.Term == mir.TermJump &&
					len(b0.Succs) == 1 && len(b1.Succs) == 1 && b0.Succs[0] == b1.Succs[0] {
					pb := &fn.Blocks[b0.Preds[0]]
					mb := &fn.Blocks[b0.Succs[0]]
					if pb.Term == mir.TermBranch && pb.Cond != mir.NoValue && len(pb.Succs) == 2 &&
						len(mb.Preds) == 2 &&
						((mb.Preds[0] == b0.ID && mb.Preds[1] == b1.ID) || (mb.Preds[0] == b1.ID && mb.Preds[1] == b0.ID)) {
						// Check pb compares len(bk0) vs len(bk1) and selects the smaller on each arm.
						cv := &fn.Values[pb.Cond]
						ca := fn.ValueArgs(pb.Cond)
						if len(ca) == 2 {
							l0, lok0 := resolveLenSlice(ca[0])
							l1, lok1 := resolveLenSlice(ca[1])
							if lok0 && lok1 {
								trueBK, falseBK := bk0, bk1
								if pb.Succs[0] == b1.ID {
									trueBK, falseBK = bk1, bk0
								}
								okMin := ((cv.Op == mir.OpCmpLt || cv.Op == mir.OpCmpLeq) && l0 == trueBK && l1 == falseBK) ||
									((cv.Op == mir.OpCmpGt || cv.Op == mir.OpCmpGeq) && l0 == falseBK && l1 == trueBK)
								if okMin {
									blockSlotLELen[mb.ID] = append(blockSlotLELen[mb.ID],
										slotLELenFact{slot: slot, baseKey: bk0},
										slotLELenFact{slot: slot, baseKey: bk1},
									)
								}
							}
						}
					}
				}
			}
		}
	}

	// isSlotUnmodifiedFrom verifies that a mutable OpAlloc slot `slot` cannot be
	// overwritten on ANY control-flow path from `factBlk` to entry of `useBlk`.
	// Immutable SSA values and single-store slots return true in O(1).
	isSlotUnmodifiedFrom := func(factBlk, useBlk int, slot mir.ValueID) bool {
		if int(slot) >= nv || fn.Values[slot].Op != mir.OpAlloc || slotStoreCount[slot] <= 1 {
			return true
		}
		if useBlk == factBlk {
			return true
		}
		if slotWrittenInBlock[factBlk][slot] {
			return false
		}
		visited := make([]bool, nb)
		visited[factBlk] = true
		visited[useBlk] = true
		work := make([]int, 0, 8)
		for _, p := range fn.Blocks[useBlk].Preds {
			pi := int(p)
			if pi >= 0 && pi < nb && !visited[pi] {
				if slotWrittenInBlock[pi][slot] {
					return false
				}
				visited[pi] = true
				work = append(work, pi)
			}
		}
		for len(work) > 0 {
			cur := work[len(work)-1]
			work = work[:len(work)-1]
			for _, p := range fn.Blocks[cur].Preds {
				pi := int(p)
				if pi >= 0 && pi < nb && !visited[pi] {
					if slotWrittenInBlock[pi][slot] {
						return false
					}
					visited[pi] = true
					work = append(work, pi)
				}
			}
		}
		return true
	}

	// Allow headroom >= 0 so `idx <= len(s)` is tracked for OpSliceSub (`s[:idx]`),
	// while OpSliceIndex / OpSliceElemAddr still require headroom >= 1.
	addBoundFactsForLimit := func(srcBlk int, targetBlk mir.BlockID, idxKey mir.ValueID, lim mir.ValueID, headroom int64) {
		if headroom < 0 || int(lim) >= nv {
			return
		}
		if bk, ok := resolveLenSlice(lim); ok {
			blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{factBlk: int(targetBlk), idxKey: idxKey, baseKey: bk, headroom: headroom})
			return
		}
		// Match `lim` against dominating `min(len(a), len(b), ...)` length-clamped slots!
		emitSlotLELenFacts := func(v mir.ValueID, extraHeadroom int64) bool {
			lk := canonicalIdxSource(v)
			found := false
			cur := srcBlk
			for steps := 0; steps < nb && cur >= 0; steps++ {
				for _, sf := range blockSlotLELen[cur] {
					if sf.slot == lk {
						blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{
							factBlk: int(targetBlk), idxKey: idxKey, baseKey: sf.baseKey, headroom: extraHeadroom,
						})
						found = true
					}
				}
				if cur == 0 {
					break
				}
				next := idom[cur]
				if next == mir.NoBlock || int(next) == cur {
					break
				}
				cur = int(next)
			}
			return found
		}
		if emitSlotLELenFacts(lim, headroom) {
			return
		}
		// Handle signed `len(s) - K` or `minLen - K` (overflow-safe because len(s) >= 0 and idx >= 0;
		// reject unsigned `uint64(len(s)) - K` which could underflow when len(s) < K).
		if fn.Values[lim].Op == mir.OpSub && !isUnsignedKind(fn.Values[lim].Type) {
			sa := fn.ValueArgs(lim)
			if len(sa) == 2 && int(sa[1]) < nv && fn.Values[sa[1]].Op == mir.OpConstInt && fn.Values[sa[1]].AuxInt >= 0 {
				k := fn.Values[sa[1]].AuxInt
				if bk, ok := resolveLenSlice(sa[0]); ok {
					blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{factBlk: int(targetBlk), idxKey: idxKey, baseKey: bk, headroom: headroom + k})
					return
				}
				if emitSlotLELenFacts(sa[0], headroom+k) {
					return
				}
			}
		}
		// Match `idx < N` against any immutable slice created with `make([]T, N)`!
		limKey := canonicalSource(fn, lim)
		for _, sk := range slicesByLenKey[limKey] {
			if isImmutableKey(sk) {
				blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{factBlk: int(targetBlk), idxKey: idxKey, baseKey: sk, headroom: headroom})
			}
		}
		rv := &fn.Values[lim]
		if rv.Op == mir.OpConstInt && rv.AuxInt >= 0 {
			for _, sk := range slicesByConstLen[rv.AuxInt] {
				if isImmutableKey(sk) {
					blockFacts[targetBlk] = append(blockFacts[targetBlk], boundFact{factBlk: int(targetBlk), idxKey: idxKey, baseKey: sk, headroom: headroom})
				}
			}
		}
	}

	canAttachEdgeFact := func(src, dst mir.BlockID) bool {
		return int(dst) < nb && len(fn.Blocks[dst].Preds) == 1 && fn.Blocks[dst].Preds[0] == src
	}

	// Pass 2a: Collect lower-bound (`idx >= C`) and constant-length (`len(s) >= C`) facts
	// FIRST so Pass 2b can recognize `if i >= 0 && i < len(s)` across two sequential branches!
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if b.Term != mir.TermBranch || b.Cond == mir.NoValue || len(b.Succs) < 2 {
			continue
		}
		cv := &fn.Values[b.Cond]
		cargs := fn.ValueArgs(b.Cond)
		if len(cargs) != 2 {
			continue
		}
		trueSucc := b.Succs[0]
		falseSucc := b.Succs[1]

		attachMinVal := func(dst mir.BlockID, valID mir.ValueID, minC int64) {
			if minC < 0 || !canAttachEdgeFact(b.ID, dst) {
				return
			}
			ik := canonicalIdxSource(valID)
			blockMinVal[dst] = append(blockMinVal[dst], minValFact{factBlk: int(dst), idxKey: ik, minVal: minC})
		}
		attachMinLen := func(dst mir.BlockID, lenID mir.ValueID, minC int64) {
			if minC <= 0 || !canAttachEdgeFact(b.ID, dst) {
				return
			}
			if bk, ok := resolveLenSlice(lenID); ok {
				blockMinLen[dst] = append(blockMinLen[dst], minLenFact{baseKey: bk, minLen: minC})
			}
		}

		// Record `val >= C`, `val > C`, `!(val < C)`, `!(val <= C)` lower bounds and `len(s) >= C`.
		if int(cargs[1]) < nv && fn.Values[cargs[1]].Op == mir.OpConstInt {
			c := fn.Values[cargs[1]].AuxInt
			switch cv.Op {
			case mir.OpCmpGeq:
				attachMinVal(trueSucc, cargs[0], c)
				attachMinLen(trueSucc, cargs[0], c)
			case mir.OpCmpGt:
				if c < (1<<62) {
					attachMinVal(trueSucc, cargs[0], c+1)
					attachMinLen(trueSucc, cargs[0], c+1)
				}
			case mir.OpCmpLt:
				attachMinVal(falseSucc, cargs[0], c)
				attachMinLen(falseSucc, cargs[0], c)
			case mir.OpCmpLeq:
				if c < (1<<62) {
					attachMinVal(falseSucc, cargs[0], c+1)
					attachMinLen(falseSucc, cargs[0], c+1)
				}
			case mir.OpCmpEq:
				attachMinVal(trueSucc, cargs[0], c)
				attachMinLen(trueSucc, cargs[0], c)
				if c >= 0 && canAttachEdgeFact(b.ID, trueSucc) {
					blockMaxVal[trueSucc] = append(blockMaxVal[trueSucc], maxValFact{
						factBlk: int(trueSucc),
						idxKey:  canonicalIdxSource(cargs[0]),
						maxVal:  c,
					})
				}
			}
		}
		if int(cargs[0]) < nv && fn.Values[cargs[0]].Op == mir.OpConstInt {
			c := fn.Values[cargs[0]].AuxInt
			switch cv.Op {
			case mir.OpCmpLeq:
				attachMinVal(trueSucc, cargs[1], c)
				attachMinLen(trueSucc, cargs[1], c)
			case mir.OpCmpLt:
				if c < (1<<62) {
					attachMinVal(trueSucc, cargs[1], c+1)
					attachMinLen(trueSucc, cargs[1], c+1)
				}
			case mir.OpCmpGt:
				attachMinVal(falseSucc, cargs[1], c)
				attachMinLen(falseSucc, cargs[1], c)
			case mir.OpCmpGeq:
				if c < (1<<62) {
					attachMinVal(falseSucc, cargs[1], c+1)
					attachMinLen(falseSucc, cargs[1], c+1)
				}
			case mir.OpCmpEq:
				attachMinVal(trueSucc, cargs[1], c)
				attachMinLen(trueSucc, cargs[1], c)
				if c >= 0 && canAttachEdgeFact(b.ID, trueSucc) {
					blockMaxVal[trueSucc] = append(blockMaxVal[trueSucc], maxValFact{
						factBlk: int(trueSucc),
						idxKey:  canonicalIdxSource(cargs[1]),
						maxVal:  c,
					})
				}
			}
		}
	}

	// Helper: check whether `idxKey >= minNeed` is proven at entry of block `bi`.
	isProvenMinVal := func(bi int, idxKey mir.ValueID, minNeed int64) bool {
		if minNeed <= 0 && isAlwaysNonNegVal(idxKey) {
			return true
		}
		cur := bi
		for steps := 0; steps < nb && cur >= 0; steps++ {
			for _, mv := range blockMinVal[cur] {
				if mv.idxKey == idxKey && mv.minVal >= minNeed &&
					(nonNegSlots[idxKey] || isSlotUnmodifiedFrom(mv.factBlk, bi, idxKey)) {
					return true
				}
			}
			if cur == 0 {
				break
			}
			next := idom[cur]
			if next == mir.NoBlock || int(next) == cur {
				break
			}
			cur = int(next)
		}
		return false
	}

	// Pass 2b: Cross-slice length relations and index-vs-length upper bounds.
	for bi := range fn.Blocks {
		b := &fn.Blocks[bi]
		if b.Term != mir.TermBranch || b.Cond == mir.NoValue || len(b.Succs) < 2 {
			continue
		}
		cv := &fn.Values[b.Cond]
		cargs := fn.ValueArgs(b.Cond)
		if len(cargs) != 2 {
			continue
		}
		trueSucc := b.Succs[0]
		falseSucc := b.Succs[1]

		// Cross-slice length relationship facts:
		//   - `if len(b) < len(a) { ... }`  => falseSucc knows len(b) >= len(a)
		//   - `if len(b) >= len(a) { ... }` => trueSucc knows len(b) >= len(a)
		//   - `if len(a) <= len(b) { ... }` => trueSucc knows len(b) >= len(a)
		//   - `if len(a) == len(b) { ... }` => trueSucc knows len(a) >= len(b) && len(b) >= len(a)
		//   - `if len(a) != len(b) { ... }` => falseSucc knows len(a) >= len(b) && len(b) >= len(a)
		if lb, okL := resolveLenSlice(cargs[0]); okL {
			if rb, okR := resolveLenSlice(cargs[1]); okR && lb != rb {
				switch cv.Op {
				case mir.OpCmpLt:
					if canAttachEdgeFact(b.ID, falseSucc) {
						blockLenGE[falseSucc] = append(blockLenGE[falseSucc], lenGEFact{longerKey: lb, shorterKey: rb})
					}
				case mir.OpCmpGt:
					if canAttachEdgeFact(b.ID, falseSucc) {
						blockLenGE[falseSucc] = append(blockLenGE[falseSucc], lenGEFact{longerKey: rb, shorterKey: lb})
					}
				case mir.OpCmpGeq:
					if canAttachEdgeFact(b.ID, trueSucc) {
						blockLenGE[trueSucc] = append(blockLenGE[trueSucc], lenGEFact{longerKey: lb, shorterKey: rb})
					}
				case mir.OpCmpLeq:
					if canAttachEdgeFact(b.ID, trueSucc) {
						blockLenGE[trueSucc] = append(blockLenGE[trueSucc], lenGEFact{longerKey: rb, shorterKey: lb})
					}
				case mir.OpCmpEq:
					if canAttachEdgeFact(b.ID, trueSucc) {
						blockLenGE[trueSucc] = append(blockLenGE[trueSucc],
							lenGEFact{longerKey: lb, shorterKey: rb},
							lenGEFact{longerKey: rb, shorterKey: lb},
						)
					}
				case mir.OpCmpNeq:
					if canAttachEdgeFact(b.ID, falseSucc) {
						blockLenGE[falseSucc] = append(blockLenGE[falseSucc],
							lenGEFact{longerKey: lb, shorterKey: rb},
							lenGEFact{longerKey: rb, shorterKey: lb},
						)
					}
				}
			}
		}

		// Index-vs-length bound facts (strict `<` / `>` and non-strict `<=` / `>=`,
		// plus negated false-edge guards like `if i >= len(s) { return }` -> falseSucc knows `i < len(s)`!).
		type cmpCheck struct {
			dst      mir.BlockID
			lhs, rhs mir.ValueID
			isStrict bool
		}
		var checks [2]cmpCheck
		nChecks := 0
		switch cv.Op {
		case mir.OpCmpLt:
			checks[0] = cmpCheck{trueSucc, cargs[0], cargs[1], true}
			nChecks = 1
		case mir.OpCmpGt:
			checks[0] = cmpCheck{trueSucc, cargs[1], cargs[0], true}
			nChecks = 1
		case mir.OpCmpLeq:
			checks[0] = cmpCheck{trueSucc, cargs[0], cargs[1], false}
			nChecks = 1
		case mir.OpCmpGeq:
			checks[0] = cmpCheck{trueSucc, cargs[1], cargs[0], false}
			nChecks = 1
		}
		// Negated false-edge guards (`if i >= len(s) { return }` -> falseSucc has `i < len(s)`!).
		switch cv.Op {
		case mir.OpCmpGeq:
			checks[nChecks] = cmpCheck{falseSucc, cargs[0], cargs[1], true}
			nChecks++
		case mir.OpCmpLeq:
			checks[nChecks] = cmpCheck{falseSucc, cargs[1], cargs[0], true}
			nChecks++
		case mir.OpCmpGt:
			checks[nChecks] = cmpCheck{falseSucc, cargs[0], cargs[1], false}
			nChecks++
		case mir.OpCmpLt:
			checks[nChecks] = cmpCheck{falseSucc, cargs[1], cargs[0], false}
			nChecks++
		}

		for ci := 0; ci < nChecks; ci++ {
			ck := checks[ci]
			if !canAttachEdgeFact(b.ID, ck.dst) {
				continue
			}
			idxKey, addOff := decomposeIdxOffset(ck.lhs)
			if addOff < 0 || addOff > 4096 {
				continue
			}
			// Guard against unsigned wraparound on `u + addOff < len(s)` unless proven overflow-safe.
			if addOff > 0 && int(ck.lhs) < nv && isWideUnsignedKind(fn.Values[ck.lhs].Type) &&
				!isWideUnsignedAddSafe(ck.lhs, addOff) {
				continue
			}
			if !isProvenMinVal(bi, idxKey, 0) && !isAlwaysNonNegVal(ck.lhs) {
				continue
			}
			headroom := addOff
			if ck.isStrict {
				headroom++
			}
			addBoundFactsForLimit(bi, ck.dst, idxKey, ck.rhs, headroom)
			// Record constant upper bound `0 <= idxKey <= C - headroom` for matching against
			// slices with proven constant/minimum lengths (OpSliceSub, OpSliceMake, len(s) >= K).
			constLim := int64(-1)
			if int(ck.rhs) < nv {
				rv := &fn.Values[ck.rhs]
				if rv.Op == mir.OpConstInt && rv.AuxInt >= 0 {
					constLim = rv.AuxInt
				} else if rv.Op == mir.OpLoad {
					ra := fn.ValueArgs(ck.rhs)
					if len(ra) >= 1 && int(ra[0]) < nv && fn.Values[ra[0]].Op == mir.OpAlloc &&
						slotStoreCount[ra[0]] == 1 && !slotEscapesAddr[ra[0]] {
						if stID, ok := slotSingleStoreID[ra[0]]; ok && dominatesVal(stID, ck.rhs) {
							sv := slotSingleVal[ra[0]]
							if int(sv) < nv && fn.Values[sv].Op == mir.OpConstInt && fn.Values[sv].AuxInt >= 0 {
								constLim = fn.Values[sv].AuxInt
							}
						}
					}
				}
			}
			if constLim >= headroom {
				constSafe := addOff == 0
				if !constSafe && int(ck.lhs) < nv {
					lhsTyp := fn.Values[ck.lhs].Type
					if isUnsignedKind(lhsTyp) {
						if isWideUnsignedKind(lhsTyp) {
							constSafe = isWideUnsignedAddSafe(ck.lhs, addOff)
						} else if bits, _, _, ok := intTypeBounds(lhsTyp); ok && bits < 64 {
							maxU := (uint64(1) << uint(bits)) - 1
							la := fn.ValueArgs(ck.lhs)
							var base mir.ValueID = mir.NoValue
							if len(la) == 2 {
								if int(la[1]) < nv && fn.Values[la[1]].Op == mir.OpConstInt && fn.Values[la[1]].AuxInt == addOff {
									base = la[0]
								} else if int(la[0]) < nv && fn.Values[la[0]].Op == mir.OpConstInt && fn.Values[la[0]].AuxInt == addOff {
									base = la[1]
								}
							}
							if base != mir.NoValue {
								if ub, ok := maxUnsignedVal(base, 0); ok && ub <= maxU-uint64(addOff) {
									constSafe = true
								}
							}
						}
					} else if nonNegSlots[idxKey] || nonNegPhis[idxKey] {
						constSafe = true
					}
				}
				if constSafe {
					blockMaxVal[ck.dst] = append(blockMaxVal[ck.dst], maxValFact{
						factBlk: int(ck.dst),
						idxKey:  idxKey,
						maxVal:  constLim - headroom,
					})
				}
			}
		}
	}

	// Build dominator tree children for pre-order walk so dominating slice
	// accesses (`_ = b[7]`, `s[i+k]`) propagate proven length/headroom facts
	// to all subsequent ops in the same block and all strictly dominated blocks!
	domChildren := make([][]int, nb)
	for bi := 1; bi < nb; bi++ {
		if p := idom[bi]; p != mir.NoBlock && int(p) < nb && int(p) != bi {
			domChildren[p] = append(domChildren[p], bi)
		}
	}

	// Active dominating facts during pre-order DFS.
	activeMinLen := make(map[mir.ValueID]int64, len(knownConstLen)+8)
	for bk, cl := range knownConstLen {
		if isImmutableKey(bk) {
			activeMinLen[bk] = cl
		}
	}
	var activeBounds []boundFact
	var activeMaxVal []maxValFact

	// 3. Dominator pre-order pass: apply & propagate bounds facts, countdown loops,
	//    dominating `_ = b[7]` hints, subslice bounds, and bitmask bounds.
	var visitDom func(bi int)
	visitDom = func(bi int) {
		savedBoundsLen := len(activeBounds)
		savedMaxValLen := len(activeMaxVal)
		type minLenUndo struct {
			key  mir.ValueID
			prev int64
			had  bool
		}
		var mlUndos []minLenUndo
		pushMinLen := func(bk mir.ValueID, ml int64) {
			if !isImmutableKey(bk) || ml <= 0 {
				return
			}
			prev, had := activeMinLen[bk]
			if had && prev >= ml {
				return
			}
			mlUndos = append(mlUndos, minLenUndo{key: bk, prev: prev, had: had})
			activeMinLen[bk] = ml
		}

		// Activate block-entry branch facts.
		for _, bf := range blockFacts[bi] {
			activeBounds = append(activeBounds, bf)
		}
		for _, mf := range blockMaxVal[bi] {
			activeMaxVal = append(activeMaxVal, mf)
		}
		for _, ml := range blockMinLen[bi] {
			pushMinLen(ml.baseKey, ml.minLen)
		}

		// Track 1-based instruction position (pos+1) of most recent OpStore to
		// each OpAlloc slot within block `bi` (0 = not yet mutated in `bi`).
		var lastMutPos map[mir.ValueID]int
		isValidFactAt := func(factBlk, factPos int, idxKey mir.ValueID) bool {
			if factBlk == bi {
				return lastMutPos[idxKey] <= factPos
			}
			if lastMutPos[idxKey] != 0 {
				return false
			}
			return isSlotUnmodifiedFrom(factBlk, bi, idxKey)
		}

		// Check if block `bi` at the current instruction is dominated by
		// `idxKey + need <= len(baseKey)` (directly or transitively via `len(baseKey) >= len(other)`).
		isProvenHeadroom := func(baseKey, idxKey mir.ValueID, need int64) bool {
			if need < 0 {
				return false
			}
			equivBases := [8]mir.ValueID{baseKey}
			nEquiv := 1
			for changed := true; changed && nEquiv < len(equivBases); {
				changed = false
				cur := bi
				for steps := 0; steps < nb && cur >= 0; steps++ {
					for _, lg := range blockLenGE[cur] {
						matchLonger := false
						for j := 0; j < nEquiv; j++ {
							if equivBases[j] == lg.longerKey {
								matchLonger = true
								break
							}
						}
						if !matchLonger {
							continue
						}
						dup := false
						for j := 0; j < nEquiv; j++ {
							if equivBases[j] == lg.shorterKey {
								dup = true
								break
							}
						}
						if !dup && nEquiv < len(equivBases) {
							equivBases[nEquiv] = lg.shorterKey
							nEquiv++
							changed = true
						}
					}
					if cur == 0 {
						break
					}
					next := idom[cur]
					if next == mir.NoBlock || int(next) == cur {
						break
					}
					cur = int(next)
				}
			}

			for _, f := range activeBounds {
				if f.idxKey != idxKey || f.headroom < need {
					continue
				}
				if !isValidFactAt(f.factBlk, f.factPos, idxKey) {
					continue
				}
				for j := 0; j < nEquiv; j++ {
					if f.baseKey == equivBases[j] {
						return true
					}
				}
			}
			return false
		}

		// Check if `0 <= idxKey <= needMax` is proven at the current instruction.
		isProvenMaxVal := func(idxKey mir.ValueID, needMax int64) bool {
			if needMax < 0 {
				return false
			}
			for _, mf := range activeMaxVal {
				if mf.idxKey == idxKey && mf.maxVal <= needMax && isValidFactAt(mf.factBlk, mf.factPos, idxKey) {
					return true
				}
			}
			return false
		}

		b := &fn.Blocks[bi]
		for pos, vid := range b.Values {
			v := &fn.Values[vid]
			if v.Op == mir.OpStore {
				a := fn.ValueArgs(vid)
				if len(a) >= 1 && int(a[0]) < nv && fn.Values[a[0]].Op == mir.OpAlloc {
					slot := a[0]
					if len(a) >= 2 && !slotEscapesAddr[slot] {
						val := a[1]
						// Propagate deduced constant length into single-store local slice slots
						// (e.g. `ci := c[i*N : (i+1)*N]`) strictly at the dominating store site.
						if slotStoreCount[slot] == 1 {
							if cl, ok := subConstLen[val]; ok && cl > 0 {
								pushMinLen(slot, cl)
							} else if bk := canonicalSliceKey(val); bk != slot {
								if cl, ok := activeMinLen[bk]; ok && cl > 0 {
									pushMinLen(slot, cl)
								}
							}
						}
						// Propagate active index bounds across local copy stores (`i := .range.i`).
						srcKey := canonicalIdxSource(val)
						if srcKey != slot && int(srcKey) < nv {
							var addB []boundFact
							for _, f := range activeBounds {
								if f.idxKey == srcKey && isValidFactAt(f.factBlk, f.factPos, srcKey) {
									addB = append(addB, boundFact{
										factBlk:  bi,
										factPos:  pos + 1,
										idxKey:   slot,
										baseKey:  f.baseKey,
										headroom: f.headroom,
									})
								}
							}
							var addM []maxValFact
							for _, mf := range activeMaxVal {
								if mf.idxKey == srcKey && isValidFactAt(mf.factBlk, mf.factPos, srcKey) {
									addM = append(addM, maxValFact{
										factBlk: bi,
										factPos: pos + 1,
										idxKey:  slot,
										maxVal:  mf.maxVal,
									})
								}
							}
							if len(addB) > 0 {
								activeBounds = append(activeBounds, addB...)
							}
							if len(addM) > 0 {
								activeMaxVal = append(activeMaxVal, addM...)
							}
						}
					}
					if lastMutPos == nil {
						lastMutPos = make(map[mir.ValueID]int)
					}
					lastMutPos[slot] = pos + 1
				}
				continue
			}

			switch v.Op {
			case mir.OpSliceIndex, mir.OpSliceElemAddr:
				args := fn.ValueArgs(vid)
				if len(args) < 2 {
					continue
				}
				bKey := canonicalSliceKey(args[0])
				iKey, off := decomposeIdxOffset(args[1])

				elided := (v.Flags & mir.FlagInBounds) != 0
				if !elided {
					// Fast check A: constant index, bitmask index, or constant-bounded index against proven min length.
					if ml, ok := activeMinLen[bKey]; ok && isImmutableKey(bKey) {
						if idxVal := &fn.Values[args[1]]; idxVal.Op == mir.OpConstInt && idxVal.AuxInt >= 0 && idxVal.AuxInt < ml {
							elided = true
						} else if maskMax, ok := bitmaskUpperBound(fn, args[1]); ok && maskMax < ml {
							elided = true
						} else if off >= 0 {
							upper := ml - 1
							okUpper := true
							if off > 0 {
								if _, _, maxIdxVal, okIdx := intTypeBounds(fn.Values[args[1]].Type); okIdx {
									if maxIdxVal < upper {
										upper = maxIdxVal
									}
								} else {
									okUpper = false
								}
							}
							if okUpper && upper >= off && isProvenMaxVal(iKey, upper-off) {
								elided = true
							}
						} else if lastMutPos[iKey] == 0 && isProvenMinVal(bi, iKey, -off) {
							lim := ml - 1
							if lim <= math.MaxInt64+off {
								lim -= off
							} else {
								lim = math.MaxInt64
							}
							if isProvenMaxVal(iKey, lim) {
								elided = true
							}
						}
					}
					// Fast check B: countdown loop (`for i := len(s)-1; i >= 0; i--`).
					if !elided && off <= 0 && lastMutPos[iKey] == 0 {
						if cd, ok := countdownSlots[iKey]; ok && cd.baseKey == bKey {
							minNeed := int64(0)
							if off < 0 {
								minNeed = -off
							}
							if isProvenMinVal(bi, iKey, minNeed) {
								elided = true
							}
						}
					}
					// Fast check C: dominating symbolic headroom (`i + off < len(s)` or `i - K < len(s)`).
					if !elided {
						if off >= 0 {
							if isProvenHeadroom(bKey, iKey, off+1) {
								elided = true
							}
						} else if lastMutPos[iKey] == 0 {
							// `s[i - K]` (K = -off > 0): safe when `i >= K` and `i < len(s)`.
							if isProvenMinVal(bi, iKey, -off) && isProvenHeadroom(bKey, iKey, 1) {
								elided = true
							}
						}
					}
					if elided {
						v.Flags |= mir.FlagInBounds
						stats.BoundsElided++
					}
				}

				// Propagate proven length/headroom from this executed bounds-checked access
				// (classic Go `_ = b[7]` BCE hint and repeated `s[i+k]` -> `s[i]`!).
				if isImmutableKey(bKey) {
					if idxVal := &fn.Values[args[1]]; idxVal.Op == mir.OpConstInt && idxVal.AuxInt >= 0 && idxVal.AuxInt < (1<<60) {
						pushMinLen(bKey, idxVal.AuxInt+1)
					} else if off >= 0 && isImmutableKey(iKey) && isProvenMinVal(bi, iKey, 0) &&
						(off == 0 || !isWideUnsignedKind(fn.Values[args[1]].Type) || isWideUnsignedAddSafe(args[1], off)) {
						activeBounds = append(activeBounds, boundFact{factBlk: bi, factPos: pos + 1, idxKey: iKey, baseKey: bKey, headroom: off + 1})
					}
				}

			case mir.OpSliceSub:
				// Activate algebraically deduced constant length for this subslice
				// (valid at every point dominated by OpSliceSub, which traps if lo > hi).
				if cl, ok := subConstLen[vid]; ok && cl > 0 {
					pushMinLen(vid, cl)
				}
				if (v.Flags & mir.FlagInBounds) != 0 {
					continue
				}
				args := fn.ValueArgs(vid)
				if len(args) != 3 {
					continue
				}
				bKey := canonicalSliceKey(args[0])
				if !isImmutableKey(bKey) {
					continue
				}
				elided := false
				// Case 1: `base[lo:]` (args: base, lo, len(base)).
				if hiSlice, okHi := resolveLenSlice(args[2]); okHi && hiSlice == bKey {
					iKey, off := decomposeIdxOffset(args[1])
					if off >= 0 {
						if isProvenHeadroom(bKey, iKey, off) {
							elided = true
						} else if ml, ok := activeMinLen[bKey]; ok {
							upper := ml
							okUpper := true
							if off > 0 {
								if _, _, maxIdxVal, okIdx := intTypeBounds(fn.Values[args[1]].Type); okIdx {
									if maxIdxVal < upper {
										upper = maxIdxVal
									}
								} else {
									okUpper = false
								}
							}
							if okUpper && upper >= off && isProvenMaxVal(iKey, upper-off) {
								elided = true
							}
						}
					}
				}
				// Case 2: `base[:hi]` (args: base, 0, hi).
				if !elided && int(args[1]) < nv && fn.Values[args[1]].Op == mir.OpConstInt && fn.Values[args[1]].AuxInt == 0 {
					if int(args[2]) < nv && fn.Values[args[2]].Op == mir.OpConstInt {
						hc := fn.Values[args[2]].AuxInt
						if hc >= 0 && activeMinLen[bKey] >= hc {
							elided = true
						}
					} else {
						hKey, hOff := decomposeIdxOffset(args[2])
						if hOff >= 0 {
							if isProvenHeadroom(bKey, hKey, hOff) {
								elided = true
							} else if ml, ok := activeMinLen[bKey]; ok {
								upper := ml
								okUpper := true
								if hOff > 0 {
									if _, _, maxIdxVal, okIdx := intTypeBounds(fn.Values[args[2]].Type); okIdx {
										if maxIdxVal < upper {
											upper = maxIdxVal
										}
									} else {
										okUpper = false
									}
								}
								if okUpper && upper >= hOff && isProvenMaxVal(hKey, upper-hOff) {
									elided = true
								}
							}
						}
					}
				}
				// Case 3: `base[loC:hiC]` with constant bounds 0 <= loC <= hiC <= activeMinLen[bKey].
				if !elided && int(args[1]) < nv && int(args[2]) < nv &&
					fn.Values[args[1]].Op == mir.OpConstInt && fn.Values[args[2]].Op == mir.OpConstInt {
					loC := fn.Values[args[1]].AuxInt
					hiC := fn.Values[args[2]].AuxInt
					if loC >= 0 && loC <= hiC && activeMinLen[bKey] >= hiC {
						elided = true
					}
				}
				// Case 4: `base[i+off1 : i+off2]` where 0 <= off1 <= off2 and `i + off2 <= len(base)`.
				if !elided {
					lKey, lOff := decomposeIdxOffset(args[1])
					hKey, hOff := decomposeIdxOffset(args[2])
					if lKey == hKey && lOff >= 0 && lOff <= hOff {
						if isProvenHeadroom(bKey, lKey, hOff) {
							elided = true
						} else if ml, ok := activeMinLen[bKey]; ok {
							upper := ml
							okUpper := true
							if hOff > 0 {
								if _, _, maxIdxVal, okIdx := intTypeBounds(fn.Values[args[2]].Type); okIdx {
									if maxIdxVal < upper {
										upper = maxIdxVal
									}
								} else {
									okUpper = false
								}
							}
							if okUpper && upper >= hOff && isProvenMaxVal(lKey, upper-hOff) {
								elided = true
							}
						}
					}
				}
				if elided {
					v.Flags |= mir.FlagInBounds
					stats.BoundsElided++
				}

			case mir.OpSIMD:
				if (v.Flags & mir.FlagInBounds) != 0 {
					continue
				}
				sop := mir.SIMDOp(v.AuxInt & 0xFFFF)
				if sop != mir.SIMDLoadSlice && sop != mir.SIMDStoreSlice {
					continue
				}
				args := fn.ValueArgs(vid)
				var sliceArg mir.ValueID
				var vecTid hir.TypeID
				if sop == mir.SIMDLoadSlice {
					if len(args) < 2 {
						continue
					}
					sliceArg = args[0]
					vecTid = v.Type
				} else {
					if len(args) < 3 {
						continue
					}
					sliceArg = args[1]
					vecTid = fn.Values[args[0]].Type
				}
				if int(vecTid) >= len(types) || types[vecTid].Kind != hir.TypeVector || types[vecTid].Len <= 0 {
					continue
				}
				lanes := types[vecTid].Len
				if int(sliceArg) >= nv {
					continue
				}
				sv := &fn.Values[sliceArg]
				// Case 1: SIMDLoadSlice(base[idx+off:]) / SIMDStoreSlice(vec, base[idx+off:])
				if sv.Op == mir.OpSliceSub {
					sargs := fn.ValueArgs(sliceArg)
					if len(sargs) == 3 {
						bKey := canonicalSliceKey(sargs[0])
						hiSlice, okHi := resolveLenSlice(sargs[2])
						if okHi && hiSlice == bKey {
							iKey, off := decomposeIdxOffset(sargs[1])
							if off >= 0 && isProvenHeadroom(bKey, iKey, off+lanes) {
								v.Flags |= mir.FlagInBounds
								stats.BoundsElided++
								if (sv.Flags & mir.FlagInBounds) == 0 {
									sv.Flags |= mir.FlagInBounds
									stats.BoundsElided++
								}
							}
						}
					}
				} else {
					// Case 2: SIMDLoadSlice(base) where base has proven length >= lanes.
					bKey := canonicalSliceKey(sliceArg)
					if ml, ok := activeMinLen[bKey]; ok && isImmutableKey(bKey) && ml >= lanes {
						v.Flags |= mir.FlagInBounds
						stats.BoundsElided++
					}
				}
			}
		}

		for _, child := range domChildren[bi] {
			visitDom(child)
		}

		activeBounds = activeBounds[:savedBoundsLen]
		activeMaxVal = activeMaxVal[:savedMaxValLen]
		for i := len(mlUndos) - 1; i >= 0; i-- {
			u := mlUndos[i]
			if u.had {
				activeMinLen[u.key] = u.prev
			} else {
				delete(activeMinLen, u.key)
			}
		}
	}
	if nb > 0 {
		visitDom(0)
	}
}

func bitmaskUpperBound(fn *mir.Func, id mir.ValueID) (int64, bool) {
	if int(id) >= len(fn.Values) {
		return 0, false
	}
	v := &fn.Values[id]
	if v.Op != mir.OpBitAnd {
		return 0, false
	}
	args := fn.ValueArgs(id)
	if len(args) != 2 {
		return 0, false
	}
	for _, a := range args {
		if int(a) < len(fn.Values) && fn.Values[a].Op == mir.OpConstInt && fn.Values[a].AuxInt >= 0 {
			return fn.Values[a].AuxInt, true
		}
	}
	return 0, false
}

func canonicalSource(fn *mir.Func, id mir.ValueID) mir.ValueID {
	if int(id) >= len(fn.Values) {
		return id
	}
	v := &fn.Values[id]
	if v.Op == mir.OpLoad {
		args := fn.ValueArgs(id)
		if len(args) >= 1 {
			return args[0]
		}
	}
	return id
}

func isNonNegativeConst(fn *mir.Func, id mir.ValueID) bool {
	if int(id) >= len(fn.Values) {
		return false
	}
	v := &fn.Values[id]
	return v.Op == mir.OpConstInt && v.AuxInt >= 0
}

// findNonNegativeSlots identifies non-address-taken local stack slots
// initialized to >= 0 and only ever incremented by a positive constant
// (standard `for i := 0; i < len(s); i += stride`).
func findNonNegativeSlots(fn *mir.Func, slotEscapesAddr map[mir.ValueID]bool) map[mir.ValueID]bool {
	okSlots := make(map[mir.ValueID]bool)
	badSlots := make(map[mir.ValueID]bool)

	for i := range fn.Values {
		v := &fn.Values[i]
		if v.Op != mir.OpStore {
			continue
		}
		args := fn.ValueArgs(mir.ValueID(i))
		if len(args) < 2 {
			continue
		}
		slot, val := args[0], args[1]
		if int(slot) >= len(fn.Values) || fn.Values[slot].Op != mir.OpAlloc || slotEscapesAddr[slot] {
			continue
		}
		if isNonNegativeConst(fn, val) {
			okSlots[slot] = true
			continue
		}
		// Check monotonic increment: slot = load(slot) + positive_const.
		vv := &fn.Values[val]
		if vv.Op == mir.OpAdd {
			a := fn.ValueArgs(val)
			if len(a) == 2 && canonicalSource(fn, a[0]) == slot && isNonNegativeConst(fn, a[1]) {
				continue
			}
		}
		badSlots[slot] = true
	}

	for s := range badSlots {
		delete(okSlots, s)
	}
	return okSlots
}

// findNonNegativePhis identifies non-memory SSA OpPhi induction variables whose
// incoming edges are all proven non-negative or monotonic increments of themselves.
func findNonNegativePhis(fn *mir.Func, types []hir.TypeDesc, nonNegSlots map[mir.ValueID]bool) map[mir.ValueID]bool {
	nv := len(fn.Values)
	ok := make(map[mir.ValueID]bool)
	isBaseNonNeg := func(id mir.ValueID) bool {
		if int(id) >= nv {
			return false
		}
		v := &fn.Values[id]
		if v.Op == mir.OpConstInt && v.AuxInt >= 0 {
			return true
		}
		if v.Op == mir.OpStringLen || v.Op == mir.OpSliceCap {
			return true
		}
		if int(v.Type) < len(types) && v.Type != 0 {
			switch types[v.Type].Kind {
			case hir.TypeUint, hir.TypeUint8, hir.TypeUint16, hir.TypeUint32, hir.TypeUint64, hir.TypeUintptr:
				return true
			}
		}
		if _, isMask := bitmaskUpperBound(fn, id); isMask {
			return true
		}
		return nonNegSlots[canonicalSource(fn, id)]
	}
	for iter := 0; iter < 4; iter++ {
		changed := false
		for i := range fn.Values {
			pid := mir.ValueID(i)
			v := &fn.Values[i]
			if v.Op != mir.OpPhi || (v.Flags&mir.FlagIsMem) != 0 || ok[pid] {
				continue
			}
			args := fn.ValueArgs(pid)
			if len(args) == 0 {
				continue
			}
			allOK := true
			for _, a := range args {
				if isBaseNonNeg(a) || ok[a] {
					continue
				}
				if int(a) < nv && fn.Values[a].Op == mir.OpAdd {
					aa := fn.ValueArgs(a)
					if len(aa) == 2 && ((aa[0] == pid && isNonNegativeConst(fn, aa[1])) || (aa[1] == pid && isNonNegativeConst(fn, aa[0]))) {
						continue
					}
				}
				allOK = false
				break
			}
			if allOK {
				ok[pid] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return ok
}

func checkedAdd64(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

func checkedSub64(a, b int64) (int64, bool) {
	if b < 0 && a > math.MaxInt64+b {
		return 0, false
	}
	if b > 0 && a < math.MinInt64+b {
		return 0, false
	}
	return a - b, true
}

func checkedMul64(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	if (a == -1 && b == math.MinInt64) || (b == -1 && a == math.MinInt64) {
		return 0, false
	}
	res := a * b
	if res/b != a {
		return 0, false
	}
	return res, true
}
